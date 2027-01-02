use std::collections::{HashMap, HashSet};
use std::time::Duration;

use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

use crate::audit::SchedulerSkipReason;
use crate::server::state::AppState;
use crate::server::supabase::{SchedulerLease, SchedulerRunOutcome};
use crate::types::SourceEventAt;

use super::SchedulerConfig;
use super::audit::{
    record_scheduler_completed, record_scheduler_failed, record_scheduler_failure_incident,
    record_scheduler_skipped, record_scheduler_started,
};
use super::catalog::{
    SCHEDULED_JOB_SPECS, SCHEDULER_LOCK_TTL_SECONDS, ScheduledJobName, ScheduledJobSpec,
};
use super::jobs::{JobExecutionSummary, run_job_body_for_lease};

const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(15 * 60);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SCHEDULER_POLL_INTERVAL: Duration = Duration::from_secs(5);
const MAX_SLOT_GRACE: Duration = Duration::from_secs(30);

pub async fn run_scheduler_loop(
    state: AppState,
    config: SchedulerConfig,
    mut shutdown_receiver: watch::Receiver<bool>,
) {
    state.scheduler_status.register_jobs(SCHEDULED_JOB_SPECS);
    if sleep_until_first_run(config.startup_delay, &mut shutdown_receiver).await {
        return;
    }
    let scheduler_started_at = OffsetDateTime::now_utc();

    let poll_interval = config
        .poll_interval
        .min(MAX_SCHEDULER_POLL_INTERVAL)
        .max(Duration::from_secs(1));
    let mut tick = tokio::time::interval(poll_interval);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut jobs = SchedulerJobs::default();

    loop {
        tokio::select! {
            result = shutdown_receiver.changed() => {
                if result.is_err() || *shutdown_receiver.borrow() {
                    break;
                }
            }
            _ = tick.tick() => {
                let now = OffsetDateTime::now_utc();
                for &spec in SCHEDULED_JOB_SPECS {
                    jobs.poll_job(&state, &config, spec, scheduler_started_at, now, poll_interval);
                }
            }
            result = jobs.tasks.join_next(), if !jobs.tasks.is_empty() => {
                match result {
                    Some(Ok(job_name)) => { jobs.active.remove(&job_name); }
                    Some(Err(error)) => tracing::error!(error = %error, "scheduler job wrapper failed"),
                    None => {}
                }
            }
        }
    }

    drain_jobs(&mut jobs.tasks).await;
    tracing::info!("scheduler loop stopped");
}

#[derive(Default)]
struct SchedulerJobs {
    observed_slots: HashMap<ScheduledJobName, OffsetDateTime>,
    active: HashSet<ScheduledJobName>,
    tasks: JoinSet<ScheduledJobName>,
}

impl SchedulerJobs {
    fn poll_job(
        &mut self,
        state: &AppState,
        config: &SchedulerConfig,
        spec: ScheduledJobSpec,
        started_at: OffsetDateTime,
        now: OffsetDateTime,
        poll_interval: Duration,
    ) {
        let Some(scheduled_at) = spec.schedule.due_slot(now) else {
            return;
        };
        if self.active.contains(&spec.name)
            || self
                .observed_slots
                .get(&spec.name)
                .is_some_and(|last| *last >= scheduled_at)
        {
            return;
        }
        self.observed_slots.insert(spec.name, scheduled_at);
        self.active.insert(spec.name);
        let state = state.clone();
        let config = config.clone();
        self.tasks.spawn(async move {
            if should_dispatch(spec, scheduled_at, started_at, now, poll_interval) {
                run_scheduled_job(state, config, spec, scheduled_at).await;
            } else if let Some(at) = source_event_at(scheduled_at) {
                record_job_skipped(
                    &state,
                    spec,
                    &at,
                    SchedulerSkipReason::MissedSlotNotReconcilable,
                )
                .await;
            }
            spec.name
        });
    }
}

fn should_dispatch(
    spec: ScheduledJobSpec,
    scheduled_at: OffsetDateTime,
    started_at: OffsetDateTime,
    now: OffsetDateTime,
    poll_interval: Duration,
) -> bool {
    let grace = poll_interval
        .saturating_mul(2)
        .clamp(Duration::from_secs(5), MAX_SLOT_GRACE);
    scheduled_at <= now
        && (spec.catch_up || (scheduled_at >= started_at && now - scheduled_at <= grace))
}

async fn drain_jobs(jobs: &mut JoinSet<ScheduledJobName>) {
    let deadline = tokio::time::sleep(SHUTDOWN_DRAIN_TIMEOUT);
    tokio::pin!(deadline);
    while !jobs.is_empty() {
        tokio::select! {
            _ = &mut deadline => {
                tracing::warn!(
                    error_code = "scheduler_shutdown_timeout",
                    "scheduler shutdown timed out while jobs were still running"
                );
                jobs.abort_all();
                while jobs.join_next().await.is_some() {}
                return;
            }
            result = jobs.join_next() => {
                if let Some(Err(error)) = result {
                    tracing::error!(error = %error, "scheduler job wrapper failed during shutdown");
                }
            }
        }
    }
}

fn new_scheduler_owner_id() -> Result<Uuid, ()> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ())?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

enum JobLockOutcome {
    Acquired(SchedulerLease),
    Skipped,
    Failed,
}

async fn run_scheduled_job(
    state: AppState,
    config: SchedulerConfig,
    spec: ScheduledJobSpec,
    scheduled_at: OffsetDateTime,
) {
    let Some(scheduled_at_source) = source_event_at(scheduled_at) else {
        return;
    };
    let owner_id = match super::recovery_scope::server_owner(spec.name.as_str(), scheduled_at)
        .map_err(|_| ())
        .and_then(|bound| bound.map_or_else(new_scheduler_owner_id, Ok))
    {
        Ok(owner_id) => owner_id,
        Err(()) => {
            tracing::error!(
                job_name = spec.name.as_str(),
                "scheduler owner id generation failed"
            );
            return;
        }
    };

    let lease = match acquire_job_lock(&state, spec, owner_id, scheduled_at).await {
        JobLockOutcome::Acquired(lease) => lease,
        JobLockOutcome::Skipped => {
            record_job_skipped(
                &state,
                spec,
                &scheduled_at_source,
                SchedulerSkipReason::LockNotAcquired,
            )
            .await;
            return;
        }
        JobLockOutcome::Failed => return,
    };

    let started_at = source_event_at_or(&scheduled_at_source);
    let result = match mark_job_started(&state, spec, lease, &started_at).await {
        Ok(()) => run_job_with_lease(&state, &config, spec, lease, scheduled_at).await,
        Err(error_code) => {
            tracing::error!(
                job_name = spec.name.as_str(),
                error_code,
                "scheduler started audit recording failed"
            );
            Err(JobFailure::Uncertain(error_code))
        }
    };

    match result {
        Ok(summary) => {
            let completed_at = source_event_at_or(&started_at);
            match record_scheduler_completed(
                &state,
                spec,
                Some(lease),
                &started_at,
                &completed_at,
                &summary,
            )
            .await
            {
                Ok(()) => {
                    match state
                        .supabase_client
                        .complete_scheduler_run(
                            spec.name.as_str(),
                            lease,
                            SchedulerRunOutcome::Completed,
                        )
                        .await
                    {
                        Ok(true) => state.scheduler_status.mark_completed(spec, &completed_at),
                        Ok(false) => mark_completion_uncertain(&state, spec, &completed_at),
                        Err(error) => {
                            tracing::error!(
                                job_name = spec.name.as_str(),
                                error = %error,
                                "scheduler completion receipt failed; slot remains held"
                            );
                            mark_completion_uncertain(&state, spec, &completed_at);
                        }
                    }
                }
                Err(error) => {
                    tracing::error!(
                        job_name = spec.name.as_str(),
                        error_code = "scheduler_job_completion_audit_failed",
                        error = %error,
                        "scheduler success audit or ledger failed; slot remains held"
                    );
                    record_job_failed(
                        &state,
                        spec,
                        Some(lease),
                        &started_at,
                        &completed_at,
                        "scheduler_job_completion_audit_failed",
                    )
                    .await;
                }
            }
        }
        Err(failure) => {
            let failed_at = source_event_at_or(&started_at);
            let audited = record_job_failed(
                &state,
                spec,
                Some(lease),
                &started_at,
                &failed_at,
                failure.code(),
            )
            .await;
            if audited && failure.can_close_slot(spec) {
                let receipt = state
                    .supabase_client
                    .complete_scheduler_run(spec.name.as_str(), lease, SchedulerRunOutcome::Failed)
                    .await;
                if !matches!(receipt, Ok(true)) {
                    tracing::error!(
                        job_name = spec.name.as_str(),
                        "scheduler failure receipt unconfirmed"
                    );
                }
            } else {
                tracing::error!(
                    job_name = spec.name.as_str(),
                    error_code = failure.code(),
                    "scheduler run requires reconciliation before later slots"
                );
            }
        }
    }

    release_job_lock(&state, spec, lease).await;
}

fn mark_completion_uncertain(state: &AppState, spec: ScheduledJobSpec, at: &SourceEventAt) {
    let streak = state.scheduler_status.mark_failed(spec, at);
    tracing::error!(
        job_name = spec.name.as_str(),
        failure_streak = streak,
        "scheduler completion state is ambiguous; future slots remain blocked"
    );
}

async fn acquire_job_lock(
    state: &AppState,
    spec: ScheduledJobSpec,
    owner_id: Uuid,
    scheduled_at: OffsetDateTime,
) -> JobLockOutcome {
    match state
        .supabase_client
        .acquire_scheduler_lock(
            spec.name.as_str(),
            owner_id,
            scheduled_at,
            SCHEDULER_LOCK_TTL_SECONDS,
        )
        .await
    {
        Ok(Some(lease)) => JobLockOutcome::Acquired(lease),
        Ok(None) => JobLockOutcome::Skipped,
        Err(error) => {
            let scheduled_at = source_event_at(scheduled_at);
            if let Some(scheduled_at) = scheduled_at {
                let failed_at = source_event_at_or(&scheduled_at);
                record_job_failed(
                    state,
                    spec,
                    None,
                    &scheduled_at,
                    &failed_at,
                    "scheduler_lock_acquire_failed",
                )
                .await;
            }
            tracing::error!(
                job_name = spec.name.as_str(),
                error = %error,
                "scheduler lease acquire RPC failed"
            );
            JobLockOutcome::Failed
        }
    }
}

async fn record_job_skipped(
    state: &AppState,
    spec: ScheduledJobSpec,
    scheduled_at: &SourceEventAt,
    reason: SchedulerSkipReason,
) {
    let skipped_at = source_event_at_or(scheduled_at);
    state.scheduler_status.mark_skipped(spec, &skipped_at);
    if let Err(error) = record_scheduler_skipped(state, spec, &skipped_at, reason).await {
        tracing::error!(
            job_name = spec.name.as_str(),
            error_code = error,
            "scheduler skip audit recording failed"
        );
    }
}

async fn mark_job_started(
    state: &AppState,
    spec: ScheduledJobSpec,
    lease: SchedulerLease,
    started_at: &SourceEventAt,
) -> Result<(), &'static str> {
    state.scheduler_status.mark_started(spec, started_at);
    record_scheduler_started(state, spec, lease, started_at).await
}

pub(super) async fn renew_lease(
    state: &AppState,
    spec: ScheduledJobSpec,
    lease: SchedulerLease,
) -> Result<(), &'static str> {
    let renewal = state.supabase_client.renew_scheduler_lock(
        spec.name.as_str(),
        lease,
        SCHEDULER_LOCK_TTL_SECONDS,
    );
    match tokio::time::timeout(Duration::from_secs(30), renewal).await {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => Err("scheduler_lease_lost"),
        Ok(Err(_)) | Err(_) => Err("scheduler_lease_renewal_failed"),
    }
}

enum JobFailure {
    Finished(&'static str),
    Uncertain(&'static str),
}

impl JobFailure {
    fn code(&self) -> &'static str {
        match self {
            Self::Finished(code) | Self::Uncertain(code) => code,
        }
    }

    fn can_close_slot(&self, spec: ScheduledJobSpec) -> bool {
        matches!(self, Self::Finished(_)) && spec.catch_up
    }
}

async fn run_job_with_lease(
    state: &AppState,
    config: &SchedulerConfig,
    spec: ScheduledJobSpec,
    lease: SchedulerLease,
    scheduled_at: OffsetDateTime,
) -> Result<JobExecutionSummary, JobFailure> {
    let mut renewals = tokio::time::interval(LEASE_RENEW_INTERVAL);
    renewals.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tokio::time::timeout(spec.timeout, async {
        // A biased select can poll the body while the first tick is still pending.
        renewals.tick().await;
        renew_lease(state, spec, lease).await.map_err(JobFailure::Uncertain)?;
        let body = run_job_body_for_lease(state, config, spec, scheduled_at,Some(lease));
        tokio::pin!(body);
        loop {
            tokio::select! {
                biased;
                _ = renewals.tick() => renew_lease(state, spec, lease).await.map_err(JobFailure::Uncertain)?,
                result = &mut body => {
                    renew_lease(state, spec, lease).await.map_err(JobFailure::Uncertain)?;
                    return result.map_err(JobFailure::Finished);
                }
            }
        }
    })
    .await
    .map_err(|_| JobFailure::Uncertain("scheduler_job_timeout"))?
}

async fn record_job_failed(
    state: &AppState,
    spec: ScheduledJobSpec,
    lease: Option<SchedulerLease>,
    started_at: &SourceEventAt,
    failed_at: &SourceEventAt,
    error_code: &'static str,
) -> bool {
    let failure_streak = state.scheduler_status.mark_failed(spec, failed_at);
    let recorded =
        record_scheduler_failed(state, spec, lease, started_at, failed_at, error_code).await;
    if failure_streak >= 3 {
        record_scheduler_failure_incident(state, spec, failure_streak, error_code).await;
    }
    recorded.is_ok()
}

async fn release_job_lock(state: &AppState, spec: ScheduledJobSpec, lease: SchedulerLease) {
    if let Err(error) = state
        .supabase_client
        .release_scheduler_lock(spec.name.as_str(), lease)
        .await
    {
        tracing::error!(
            job_name = spec.name.as_str(),
            upstream_status = error.upstream_status(),
            "scheduler lease release RPC failed"
        );
    }
}

fn source_event_at(timestamp: OffsetDateTime) -> Option<SourceEventAt> {
    timestamp
        .format(&Rfc3339)
        .ok()
        .and_then(|value| SourceEventAt::parse(&value).ok())
}

fn source_event_at_or(fallback: &SourceEventAt) -> SourceEventAt {
    SourceEventAt::now_utc().unwrap_or_else(|_| fallback.clone())
}

async fn sleep_until_first_run(
    startup_delay: Duration,
    shutdown_receiver: &mut watch::Receiver<bool>,
) -> bool {
    if startup_delay.is_zero() {
        return false;
    }

    tokio::select! {
        result = shutdown_receiver.changed() => {
            if result.is_err() || *shutdown_receiver.borrow() {
                tracing::info!("scheduler loop stopped before first run");
                true
            } else {
                false
            }
        }
        _ = tokio::time::sleep(startup_delay) => false,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/server/scheduler/start_audit_tests.rs"]
mod start_audit_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn only_finished_verification_failures_allow_the_next_slot() {
        use super::super::catalog::ScheduledJobName;
        for &spec in SCHEDULED_JOB_SPECS {
            let verification = matches!(
                spec.name,
                ScheduledJobName::MonthlyHashChainVerify | ScheduledJobName::MonthlySignatureVerify
            );
            assert_eq!(
                JobFailure::Finished("ledger_export_failed").can_close_slot(spec),
                verification
            );
            assert!(!JobFailure::Uncertain("scheduler_job_timeout").can_close_slot(spec));
            assert!(!JobFailure::Uncertain("scheduler_lease_lost").can_close_slot(spec));
        }
    }

    #[test]
    fn restart_and_clock_jumps_only_allow_reconcilable_missed_jobs() {
        let now = datetime!(2026-12-19 04:00 UTC);
        let before = now - Duration::from_secs(1);
        let old = now - Duration::from_secs(3600);
        let poll = Duration::from_secs(5);
        for &spec in SCHEDULED_JOB_SPECS {
            let can_reconcile = matches!(
                spec.name,
                super::super::catalog::ScheduledJobName::MonthlyHashChainVerify
                    | super::super::catalog::ScheduledJobName::MonthlySignatureVerify
            );
            assert_eq!(should_dispatch(spec, before, now, now, poll), can_reconcile);
            assert_eq!(should_dispatch(spec, old, old, now, poll), can_reconcile);
            assert!(should_dispatch(spec, before, old, now, poll));
            assert!(!should_dispatch(spec, now, old, before, poll));
        }
    }
}

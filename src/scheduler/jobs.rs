use std::time::Instant;

use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::archive::{
    ArchiveBackend, ArchiveObjectKey, ArchiveOpaqueObject, LocalFileArchiveBackend,
};
use crate::audit::{AuditTrigger, RequestId};
use crate::incident::{
    IncidentRecordInput, dedupe_key, ledger_payload_contains_forbidden_key,
    monthly_digest_incident_type, severity_for_incident,
};
use crate::ledger::{
    LedgerChainHead, LedgerHash, LedgerSequenceNo, MonthlyDigestPeriod, SignedLedgerEntry,
    SignedMonthlyDigest,
};
use crate::server::incident::{
    DetectedIncident, record_and_dispatch_incident, record_siem_long_failure_incident,
};
use crate::server::key_rotation::{
    KeyRotationCliError, envelope_migration::run_scheduled_envelope_migration,
};
use crate::server::restore_test;
use crate::server::state::AppState;
use crate::server::supabase::{
    LedgerVerificationMaterialRow, MonthlyDigestVerificationMaterials, SupabaseClient,
};
use crate::server::use_cases::export_digest_to_archive::export_digest_to_archive_with_incident;
use crate::server::use_cases::generate_monthly_digest::{
    GenerateMonthlyDigestInput, generate_monthly_digest, record_monthly_digest_failure_audit,
    record_monthly_digest_success_audit,
};
use crate::server::use_cases::request_timestamping_for_digest::{
    acquire_token, record_digest_timestamping_failure_audit, record_digest_timestamping_success,
    record_timestamping_incident,
};
use crate::server::use_cases::verify_monthly_digest::{
    VerifyMonthlyDigestError, verify_digest_hash_and_signature_materials,
};
use crate::siem::SIEM_MAX_BATCH_SIZE;
use crate::timestamping::{
    AnyTimestampingProvider, InMemoryTimestampingService, TimestampVerification,
    TimestampingService, TimestampingToken, TimestampingTokenHash,
};
use crate::types::SourceEventAt;

use super::SchedulerConfig;
use super::catalog::{ScheduledJobName, ScheduledJobSpec};

/// The already successful business operation's exact request and selected
/// backend, carried forward without any additional I/O inside the job body.
pub(crate) struct ArchiveRecoveryContext {
    pub(crate) backend: crate::archive::s3::S3ImmutableArchiveBackend,
    pub(crate) digest: SignedMonthlyDigest,
    pub(crate) request_id: RequestId,
    pub(crate) key: ArchiveObjectKey,
    pub(crate) observation: crate::archive::s3::recovery::AwsArchiveRecoveryEvidence,
}

pub(crate) struct TimestampRecoveryContext {
    pub(crate) backend: crate::archive::s3::S3ImmutableArchiveBackend,
    pub(crate) digest: SignedMonthlyDigest,
    pub(crate) request_id: RequestId,
    pub(crate) token: TimestampingToken,
    pub(crate) verifier: crate::timestamping::rfc3161::TsaRecoveryVerifier,
}

pub(crate) struct MigrationRecoveryContext {
    pub(crate) identity: crate::types::MigrationRunIdentity,
    pub(crate) reference: crate::types::SchedulerMigrationReference,
}

pub(crate) struct JobExecutionSummary {
    pub(crate) result_summary: Value,
    pub(crate) target_year_month: Option<MonthlyDigestPeriod>,
    pub(crate) duration_ms: u64,
    pub(crate) archive_context: Option<ArchiveRecoveryContext>,
    pub(crate) timestamp_context: Option<TimestampRecoveryContext>,
    pub(crate) restore_context: Option<restore_test::RestoreTestCompletion>,
    pub(crate) migration_context: Option<MigrationRecoveryContext>,
}

impl JobExecutionSummary {
    fn new(
        result_summary: Value,
        target_year_month: Option<MonthlyDigestPeriod>,
        started: Instant,
    ) -> Self {
        Self {
            result_summary,
            target_year_month,
            duration_ms: elapsed_ms(started),
            archive_context: None,
            timestamp_context: None,
            restore_context: None,
            migration_context: None,
        }
    }
}

#[cfg(test)]
pub(crate) async fn run_job_body_for_slot(
    state: &AppState,
    config: &SchedulerConfig,
    spec: ScheduledJobSpec,
    scheduled_at: OffsetDateTime,
) -> Result<JobExecutionSummary, &'static str> {
    run_job_body_for_lease(state, config, spec, scheduled_at, None).await
}

pub(crate) async fn run_job_body_for_lease(
    state: &AppState,
    config: &SchedulerConfig,
    spec: ScheduledJobSpec,
    scheduled_at: OffsetDateTime,
    lease: Option<crate::server::supabase::SchedulerLease>,
) -> Result<JobExecutionSummary, &'static str> {
    let started = Instant::now();
    match spec.name {
        ScheduledJobName::MonthlyHashChainVerify => run_hash_chain_verify_job(state, started).await,
        ScheduledJobName::MonthlySignatureVerify => run_signature_verify_job(state, started).await,
        ScheduledJobName::MonthlyDigestGenerate => {
            run_monthly_digest_scheduler_job(state, scheduled_at, started).await
        }
        ScheduledJobName::MonthlyArchiveUpload => {
            run_monthly_archive_scheduler_job(state, config, scheduled_at, started, lease).await
        }
        ScheduledJobName::MonthlyTimestampingObtain => {
            run_monthly_timestamping_scheduler_job(state, config, scheduled_at, started).await
        }
        ScheduledJobName::DailyEnvelopeLazyMigration => {
            run_daily_envelope_scheduler_job(state, config, started, lease).await
        }
        ScheduledJobName::QuarterlyRestoreDrillReminder
        | ScheduledJobName::QuarterlySigningKeyReviewReminder
        | ScheduledJobName::QuarterlyAuditorPrivilegeReviewReminder => {
            run_quarterly_scheduler_job(state, config, spec.name, started).await
        }
        ScheduledJobName::SiemBufferFlush => run_siem_buffer_flush_job(state, started).await,
    }
}

async fn run_hash_chain_verify_job(
    state: &AppState,
    started: Instant,
) -> Result<JobExecutionSummary, &'static str> {
    let summary = verify_full_ledger_hash_chain(state.supabase_client.as_ref()).await?;
    if !summary.valid {
        record_ledger_anomaly_incident(
            state,
            "monthly_hash_chain_verify",
            summary.error_code.unwrap_or("ledger_verification_failed"),
        )
        .await;
    }
    ledger_verification_job_summary(summary, "ledger_verification_failed", started)
}

async fn run_signature_verify_job(
    state: &AppState,
    started: Instant,
) -> Result<JobExecutionSummary, &'static str> {
    let summary = verify_full_ledger_signatures(state.supabase_client.as_ref()).await?;
    if !summary.valid {
        record_ledger_anomaly_incident(
            state,
            "monthly_signature_verify",
            summary
                .error_code
                .unwrap_or("ledger_signature_verification_failed"),
        )
        .await;
    }
    ledger_verification_job_summary(summary, "ledger_signature_verification_failed", started)
}

async fn run_monthly_digest_scheduler_job(
    state: &AppState,
    scheduled_at: OffsetDateTime,
    started: Instant,
) -> Result<JobExecutionSummary, &'static str> {
    let period = previous_month_period_from_slot(scheduled_at)?;
    ensure_monthly_verification_preconditions(state).await?;
    let digest = run_monthly_digest_generate_job(state, period.clone()).await?;
    Ok(monthly_digest_summary(digest, period, started))
}

async fn run_monthly_archive_scheduler_job(
    state: &AppState,
    config: &SchedulerConfig,
    scheduled_at: OffsetDateTime,
    started: Instant,
    lease: Option<crate::server::supabase::SchedulerLease>,
) -> Result<JobExecutionSummary, &'static str> {
    let period = previous_month_period_from_slot(scheduled_at)?;
    let digest = fetch_required_verified_signed_digest(
        state,
        &period,
        ScheduledJobName::MonthlyArchiveUpload.as_str(),
    )
    .await?;
    let (request_id, key, storage_proof) = if let Some(crate::archive::AnyArchiveBackend::S3(
        backend,
    )) = config.archive_backend.as_deref()
    {
        #[cfg(unix)]
        {
            let request_id = RequestId::generate().map_err(|_| "scheduler_request_id_failed")?;
            let archived_at =
                SourceEventAt::now_utc().map_err(|_| "scheduler_source_event_at_failed")?;
            let saved = super::archive_queue::run(
                state,
                backend,
                &digest,
                scheduled_at,
                lease,
                &request_id,
            )
            .await;
            let proof = saved.as_ref().ok().cloned();
            let result = crate::server::use_cases::export_digest_to_archive::finish_queued_archive_export_with_incident(&state.audit_recorder, &state.ledger_appender, state.incident_recorder.as_ref(), &digest, request_id.clone(), archived_at, saved).await;
            match result {
                Ok(key) => {
                    state.incident_detector.clear_archive_failure();
                    (request_id, key, proof)
                }
                Err(error) => {
                    record_archive_persistent_incident(state, error.as_error_code()).await;
                    return Err("archive_export_failed");
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (backend, lease);
            return Err("archive_export_queue_unsupported");
        }
    } else {
        let (request_id, key) =
            run_archive_export_job_with_reference(state, config, &digest).await?;
        (request_id, key, None)
    };
    let mut summary = monthly_archive_summary(period, started);
    if let (Some(crate::archive::AnyArchiveBackend::S3(backend)), Some(observation)) =
        (config.archive_backend.as_deref(), storage_proof)
    {
        summary.archive_context = Some(ArchiveRecoveryContext {
            backend: backend.as_ref().clone(),
            digest,
            request_id,
            key,
            observation,
        });
    }
    Ok(summary)
}

async fn run_monthly_timestamping_scheduler_job(
    state: &AppState,
    config: &SchedulerConfig,
    scheduled_at: OffsetDateTime,
    started: Instant,
) -> Result<JobExecutionSummary, &'static str> {
    let period = previous_month_period_from_slot(scheduled_at)?;
    let digest = fetch_required_verified_signed_digest(
        state,
        &period,
        ScheduledJobName::MonthlyTimestampingObtain.as_str(),
    )
    .await?;
    let (token, request_id) =
        run_monthly_timestamping_obtain_job_with_reference(state, config, &digest).await?;
    let mut summary = monthly_timestamping_summary(period, &token, started);
    if let (Some(crate::archive::AnyArchiveBackend::S3(backend)), Some(verifier)) = (
        config.archive_backend.as_deref(),
        config
            .timestamping_provider
            .as_deref()
            .and_then(AnyTimestampingProvider::recovery_verifier),
    ) {
        summary.timestamp_context = Some(TimestampRecoveryContext {
            backend: backend.as_ref().clone(),
            digest,
            request_id,
            token,
            verifier,
        });
    }
    Ok(summary)
}

async fn run_daily_envelope_scheduler_job(
    state: &AppState,
    config: &SchedulerConfig,
    started: Instant,
    lease: Option<crate::server::supabase::SchedulerLease>,
) -> Result<JobExecutionSummary, &'static str> {
    let identity = lease.and_then(|lease| {
        if super::recovery_scope::server_owner(
            ScheduledJobName::DailyEnvelopeLazyMigration.as_str(),
            lease.scheduled_at,
        )
        .ok()
        .flatten()
            != Some(lease.owner_id)
        {
            return None;
        }
        crate::types::MigrationRunIdentity::new(
            lease
                .scheduled_at
                .format(&time::format_description::well_known::Rfc3339)
                .ok()?,
            lease.owner_id.hyphenated().to_string(),
            lease.fencing_token,
        )
    });
    let outcome =
        run_daily_envelope_lazy_migration_job_with_outcome(state, config, identity.as_ref())
            .await?;
    let mut summary = daily_envelope_summary(config, started);
    if let (Some(identity), Some(rows)) = (identity, outcome.recovery_receipts)
        && let Some(reference) = crate::types::SchedulerMigrationReference::from_rows(
            &identity,
            rows,
            outcome.batches_executed,
            outcome.selected_count,
            outcome.success_count,
            outcome.failure_count,
        )
    {
        summary.migration_context = Some(MigrationRecoveryContext {
            identity,
            reference,
        });
    }
    Ok(summary)
}

async fn run_quarterly_scheduler_job(
    state: &AppState,
    config: &SchedulerConfig,
    job_name: ScheduledJobName,
    started: Instant,
) -> Result<JobExecutionSummary, &'static str> {
    if job_name == ScheduledJobName::QuarterlyRestoreDrillReminder {
        let completion = match restore_test::run_restore_test_once_with_completion(
            state,
            config.restore_test_sample_limit,
            AuditTrigger::Background,
        )
        .await
        {
            Ok(completion) => completion,
            Err(restore_test::RestoreTestOutcome::Failure { error_code }) => {
                return Err(error_code);
            }
            Err(restore_test::RestoreTestOutcome::Success) => {
                return Err("restore_test_completion_unavailable");
            }
        };
        let mut summary = quarterly_reminder_summary(job_name, started);
        // Keep the existing reminder result; only add a non-secret count when
        // the exact successful business result can be bound for recovery.
        summary.restore_context = Some(completion);
        Ok(summary)
    } else {
        run_quarterly_job(state, config, job_name).await?;
        Ok(quarterly_reminder_summary(job_name, started))
    }
}

async fn run_siem_buffer_flush_job(
    state: &AppState,
    started: Instant,
) -> Result<JobExecutionSummary, &'static str> {
    let summary = state
        .siem_forwarding
        .resend_pending_batch(SIEM_MAX_BATCH_SIZE)
        .await;
    let now = OffsetDateTime::now_utc();
    if state
        .siem_forwarding
        .status()
        .is_long_failure(now, state.siem_long_failure_threshold)
    {
        record_siem_long_failure_incident(state, "siem_buffer_flush").await;
    }
    match state.siem_forwarding.total_buffer_size_bytes() {
        Ok(total_size_bytes) => {
            if let Ok(Some(notification)) = state
                .incident_detector
                .siem_buffer_threshold(total_size_bytes)
            {
                let detected = DetectedIncident::from_notification(
                    notification,
                    "siem_buffer_flush",
                    "siem_buffer_threshold",
                );
                record_and_dispatch_incident(state, detected).await;
            }
        }
        Err(error) => {
            tracing::warn!(
                error = %error,
                "failed to read SIEM buffer total size for scheduler incident detection"
            );
        }
    }
    Ok(siem_buffer_flush_summary(summary, started))
}

fn ledger_verification_job_summary(
    summary: LedgerVerificationSummary,
    default_error_code: &'static str,
    started: Instant,
) -> Result<JobExecutionSummary, &'static str> {
    if summary.valid {
        Ok(JobExecutionSummary::new(
            json!({ "checked_count": summary.checked_count, "valid": true }),
            None,
            started,
        ))
    } else {
        Err(summary.error_code.unwrap_or(default_error_code))
    }
}

fn monthly_digest_summary(
    digest: SignedMonthlyDigest,
    period: MonthlyDigestPeriod,
    started: Instant,
) -> JobExecutionSummary {
    JobExecutionSummary::new(
        json!({
            "digest_hash": digest.digest_hash.to_hex(),
            "target_year_month": period.as_str()
        }),
        Some(period),
        started,
    )
}

fn monthly_archive_summary(period: MonthlyDigestPeriod, started: Instant) -> JobExecutionSummary {
    JobExecutionSummary::new(
        json!({ "target_year_month": period.as_str() }),
        Some(period),
        started,
    )
}

fn monthly_timestamping_summary(
    period: MonthlyDigestPeriod,
    token: &TimestampingToken,
    started: Instant,
) -> JobExecutionSummary {
    JobExecutionSummary::new(
        json!({
            "target_year_month": period.as_str(),
            "timestamp_token_hash": TimestampingTokenHash::from_token(token).to_hex()
        }),
        Some(period),
        started,
    )
}

fn daily_envelope_summary(config: &SchedulerConfig, started: Instant) -> JobExecutionSummary {
    JobExecutionSummary::new(
        json!({
            "batch_size": config.envelope_migration_batch_size,
            "max_batches": config.envelope_migration_max_batches
        }),
        None,
        started,
    )
}

fn quarterly_reminder_summary(job_name: ScheduledJobName, started: Instant) -> JobExecutionSummary {
    JobExecutionSummary::new(json!({ "reminder": job_name.as_str() }), None, started)
}

fn siem_buffer_flush_summary(
    summary: crate::siem::SiemResendSummary,
    started: Instant,
) -> JobExecutionSummary {
    JobExecutionSummary::new(
        json!({
            "attempted": summary.attempted,
            "sent": summary.sent,
            "failed": summary.failed
        }),
        None,
        started,
    )
}

fn previous_month_period_from_slot(
    scheduled_at: OffsetDateTime,
) -> Result<MonthlyDigestPeriod, &'static str> {
    previous_month_period(scheduled_at).map_err(|_| "scheduler_previous_month_failed")
}

async fn fetch_required_signed_digest(
    client: &SupabaseClient,
    period: &MonthlyDigestPeriod,
) -> Result<SignedMonthlyDigest, &'static str> {
    fetch_signed_digest(client, period)
        .await
        .map_err(|error_code| {
            if error_code == "monthly_digest_not_found" {
                "scheduler_precondition_monthly_digest_missing"
            } else {
                error_code
            }
        })
}

async fn fetch_required_verified_signed_digest(
    state: &AppState,
    period: &MonthlyDigestPeriod,
    detection_source: &'static str,
) -> Result<SignedMonthlyDigest, &'static str> {
    match fetch_required_signed_digest(state.supabase_client.as_ref(), period).await {
        Ok(digest) => Ok(digest),
        Err(error_code) => {
            record_monthly_digest_externalization_incident(
                state,
                detection_source,
                period,
                error_code,
            )
            .await;
            Err(error_code)
        }
    }
}

async fn ensure_monthly_verification_preconditions(state: &AppState) -> Result<(), &'static str> {
    let hash = verify_full_ledger_hash_chain(state.supabase_client.as_ref()).await?;
    if !hash.valid {
        return Err(hash
            .error_code
            .unwrap_or("scheduler_precondition_hash_verify_failed"));
    }
    let signatures = verify_full_ledger_signatures(state.supabase_client.as_ref()).await?;
    if !signatures.valid {
        return Err(signatures
            .error_code
            .unwrap_or("scheduler_precondition_signature_verify_failed"));
    }
    Ok(())
}

pub(crate) async fn run_monthly_digest_generate_job(
    state: &AppState,
    period: MonthlyDigestPeriod,
) -> Result<SignedMonthlyDigest, &'static str> {
    let request_id = RequestId::generate().map_err(|_| "scheduler_request_id_failed")?;
    let source_event_at =
        SourceEventAt::now_utc().map_err(|_| "scheduler_source_event_at_failed")?;
    let input = GenerateMonthlyDigestInput {
        period: period.clone(),
        generated_at: source_event_at.clone(),
        request_id: request_id.clone(),
    };

    let signed_digest = match generate_monthly_digest(
        &state.supabase_client,
        &state.ledger_appender,
        input,
    )
    .await
    {
        Ok(digest) => {
            if let Err(error) =
                record_monthly_digest_success_audit(&state.ledger_appender, &request_id, &digest)
                    .await
            {
                record_monthly_digest_failure_audit(
                    &state.audit_recorder,
                    &request_id,
                    &period,
                    &error,
                    &source_event_at,
                )
                .await;
                return Err("monthly_digest_success_audit_failed");
            }
            digest
        }
        Err(error) => {
            if error.as_error_code() == "monthly_digest_duplicate" {
                match fetch_signed_digest(state.supabase_client.as_ref(), &period).await {
                    Ok(digest) => digest,
                    Err(_) => return Err("monthly_digest_existing_fetch_failed"),
                }
            } else {
                record_monthly_digest_failure_audit(
                    &state.audit_recorder,
                    &request_id,
                    &period,
                    &error,
                    &source_event_at,
                )
                .await;
                return Err("monthly_digest_generate_failed");
            }
        }
    };

    Ok(signed_digest)
}

#[cfg(test)]
pub(crate) async fn run_archive_export_job(
    state: &AppState,
    config: &SchedulerConfig,
    signed_digest: SignedMonthlyDigest,
) -> Result<(), &'static str> {
    run_archive_export_job_with_reference(state, config, &signed_digest)
        .await
        .map(|_| ())
}

async fn run_archive_export_job_with_reference(
    state: &AppState,
    config: &SchedulerConfig,
    signed_digest: &SignedMonthlyDigest,
) -> Result<(RequestId, ArchiveObjectKey), &'static str> {
    let archive_request_id = RequestId::generate().map_err(|_| "scheduler_request_id_failed")?;
    let archived_at = SourceEventAt::now_utc().map_err(|_| "scheduler_source_event_at_failed")?;
    let export_result = if let Some(archive_backend) = config.archive_backend.as_deref() {
        export_digest_to_archive_with_incident(
            archive_backend,
            &state.audit_recorder,
            &state.ledger_appender,
            state.incident_recorder.as_ref(),
            signed_digest,
            archive_request_id.clone(),
            archived_at,
        )
        .await
    } else {
        let archive_backend = LocalFileArchiveBackend::new(config.local_archive_dir.clone());
        export_digest_to_archive_with_incident(
            &archive_backend,
            &state.audit_recorder,
            &state.ledger_appender,
            state.incident_recorder.as_ref(),
            signed_digest,
            archive_request_id.clone(),
            archived_at,
        )
        .await
    };

    match export_result {
        Ok(key) => {
            state.incident_detector.clear_archive_failure();
            Ok((archive_request_id, key))
        }
        Err(error) => {
            record_archive_persistent_incident(state, error.as_error_code()).await;
            Err("archive_export_failed")
        }
    }
}

#[cfg(test)]
pub(crate) async fn run_monthly_timestamping_obtain_job(
    state: &AppState,
    config: &SchedulerConfig,
    signed_digest: SignedMonthlyDigest,
) -> Result<TimestampingToken, &'static str> {
    run_monthly_timestamping_obtain_job_with_reference(state, config, &signed_digest)
        .await
        .map(|(token, _)| token)
}

async fn run_monthly_timestamping_obtain_job_with_reference(
    state: &AppState,
    config: &SchedulerConfig,
    signed_digest: &SignedMonthlyDigest,
) -> Result<(TimestampingToken, RequestId), &'static str> {
    let period = signed_digest.period.clone();
    let request_id = RequestId::generate().map_err(|_| "scheduler_request_id_failed")?;
    let requested_at = SourceEventAt::now_utc().map_err(|_| "scheduler_source_event_at_failed")?;
    let local;
    let service = match config.timestamping_provider.as_deref() {
        Some(service) => service,
        None => {
            local = AnyTimestampingProvider::LocalDummy(InMemoryTimestampingService::new());
            &local
        }
    };
    let outcome = async {
        let stored = stored_timestamping_token(config, &period).await?;
        let already_stored = stored.is_some();
        let token = match stored {
            Some(bytes) => TimestampingToken::new(bytes)
                .map_err(|_| "digest_timestamping_stored_token_invalid")?,
            None => match acquire_token(
                service,
                &state.audit_recorder,
                signed_digest,
                request_id.clone(),
                requested_at.clone(),
            )
            .await
            {
                Ok(token) => token,
                Err(error) => {
                    record_timestamping_incident(
                        &state.incident_recorder,
                        signed_digest,
                        error.as_error_code(),
                    )
                    .await;
                    record_timestamping_persistent_incident(state, error.as_error_code()).await;
                    return Err("monthly_timestamping_obtain_failed");
                }
            },
        };
        if !matches!(
            service
                .verify_timestamp(&token, &signed_digest.digest_hash)
                .await,
            Ok(TimestampVerification::Valid(_))
        ) {
            return Err("digest_timestamping_stored_token_invalid");
        }
        if !already_stored {
            persist_timestamping_token_to_archive(config, &period, &token).await?;
            let saved = stored_timestamping_token(config, &period).await?;
            if saved.as_deref() != Some(token.as_bytes()) {
                return Err("digest_timestamping_token_persist_mismatch");
            }
        }
        Ok(token)
    }
    .await;
    let token = match outcome {
        Ok(token) => token,
        Err("monthly_timestamping_obtain_failed") => {
            return Err("monthly_timestamping_obtain_failed");
        }
        Err(code) => {
            record_digest_timestamping_failure_audit(
                &state.audit_recorder,
                &request_id,
                &period,
                &signed_digest.digest_hash.to_hex(),
                code,
                &requested_at,
            )
            .await;
            record_timestamping_persistent_incident(state, code).await;
            return Err(code);
        }
    };
    record_digest_timestamping_success(
        &state.audit_recorder,
        &state.ledger_appender,
        signed_digest,
        &token,
        &request_id,
        &requested_at,
    )
    .await
    .map_err(|_| "monthly_timestamping_success_audit_failed")?;
    state.incident_detector.clear_timestamping_failure();
    Ok((token, request_id))
}

async fn stored_timestamping_token(
    config: &SchedulerConfig,
    period: &MonthlyDigestPeriod,
) -> Result<Option<Vec<u8>>, &'static str> {
    let key = ArchiveObjectKey::for_timestamping_token(period)
        .map_err(|_| "timestamping_token_archive_key_failed")?;
    match config.archive_backend.as_deref() {
        Some(backend) => backend.get_opaque_object(&key).await,
        None => {
            LocalFileArchiveBackend::new(config.local_archive_dir.clone())
                .get_opaque_object(&key)
                .await
        }
    }
    .map_err(|_| "timestamping_token_archive_persist_failed")
}

pub(crate) async fn persist_timestamping_token_to_archive(
    config: &SchedulerConfig,
    period: &MonthlyDigestPeriod,
    token: &TimestampingToken,
) -> Result<(), &'static str> {
    let object_key = ArchiveObjectKey::for_timestamping_token(period)
        .map_err(|_| "timestamping_token_archive_key_failed")?;
    let object = ArchiveOpaqueObject::from_timestamping_token(token);

    if let Some(backend) = config.archive_backend.as_deref() {
        backend
            .put_opaque_object(&object_key, &object)
            .await
            .map_err(|_| "timestamping_token_archive_persist_failed")
    } else {
        let backend = LocalFileArchiveBackend::new(config.local_archive_dir.clone());
        backend
            .put_opaque_object(&object_key, &object)
            .await
            .map_err(|_| "timestamping_token_archive_persist_failed")
    }
}

#[cfg(test)]
pub(crate) async fn run_daily_envelope_lazy_migration_job(
    state: &AppState,
    config: &SchedulerConfig,
) -> Result<(), &'static str> {
    run_daily_envelope_lazy_migration_job_with_outcome(state, config, None)
        .await
        .map(|_| ())
}
async fn run_daily_envelope_lazy_migration_job_with_outcome(
    state: &AppState,
    config: &SchedulerConfig,
    identity: Option<&crate::types::MigrationRunIdentity>,
) -> Result<
    crate::server::key_rotation::envelope_migration::RunScheduledEnvelopeMigrationOutcome,
    &'static str,
> {
    let outcome = run_scheduled_envelope_migration(
        state.supabase_client.clone(),
        state.ledger_appender.clone(),
        state.master_key_ring.clone(),
        config.envelope_migration_batch_size,
        config.envelope_migration_max_batches,
        identity,
    )
    .await;

    match outcome {
        Ok(summary) => {
            tracing::info!(
                job_name = ScheduledJobName::DailyEnvelopeLazyMigration.as_str(),
                selected_count = summary.selected_count,
                success_count = summary.success_count,
                failure_count = summary.failure_count,
                remaining_legacy_rows = summary.remaining_legacy_rows,
                migratable_legacy_rows = summary.migratable_legacy_rows,
                blocked_failure_rows = summary.blocked_failure_rows,
                batches_executed = summary.batches_executed,
                "daily envelope lazy migration completed"
            );
            if summary.failure_count == 0 {
                Ok(summary)
            } else {
                record_envelope_migration_failure_incident(
                    state,
                    "envelope_migration_partial_failure",
                )
                .await;
                Err("envelope_migration_partial_failure")
            }
        }
        Err(error) => {
            tracing::error!(
                job_name = ScheduledJobName::DailyEnvelopeLazyMigration.as_str(),
                error = %error,
                "daily envelope lazy migration failed"
            );
            let error_code = map_envelope_migration_error(&error);
            record_envelope_migration_failure_incident(state, error_code).await;
            Err(error_code)
        }
    }
}

async fn record_ledger_anomaly_incident(
    state: &AppState,
    detection_source: &'static str,
    error_code: &'static str,
) {
    match state
        .incident_detector
        .ledger_anomaly(detection_source, error_code)
    {
        Ok(notification) => {
            let detected =
                DetectedIncident::from_notification(notification, detection_source, error_code);
            record_and_dispatch_incident(state, detected).await;
        }
        Err(error) => {
            tracing::error!(
                error = %error,
                detection_source,
                "ledger anomaly incident detection failed"
            );
        }
    }
}

async fn record_monthly_digest_externalization_incident(
    state: &AppState,
    detection_source: &'static str,
    period: &MonthlyDigestPeriod,
    error_code: &'static str,
) {
    let Some(incident_type) = monthly_digest_incident_type(error_code) else {
        return;
    };
    let input = IncidentRecordInput::new(
        incident_type,
        severity_for_incident(incident_type),
        detection_source,
        dedupe_key(incident_type, detection_source, Some(period)),
        error_code,
    )
    .with_target_year_month(period.clone());

    if let Err(error) = state.incident_recorder.record(input).await {
        tracing::error!(
            period = period.as_str(),
            detection_source,
            error_code,
            incident_type = incident_type.as_str(),
            error = %error,
            "monthly digest externalization incident recording failed"
        );
    }
}

async fn record_archive_persistent_incident(state: &AppState, error_code: &str) {
    match state.incident_detector.record_archive_failure(error_code) {
        Ok(Some(notification)) => {
            let detected = DetectedIncident::from_notification(
                notification,
                "monthly_archive_upload",
                error_code,
            );
            record_and_dispatch_incident(state, detected).await;
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(
                error = %error,
                "archive persistent incident detection failed"
            );
        }
    }
}

async fn record_timestamping_persistent_incident(state: &AppState, error_code: &str) {
    match state
        .incident_detector
        .record_timestamping_failure(error_code)
    {
        Ok(Some(notification)) => {
            let detected = DetectedIncident::from_notification(
                notification,
                "monthly_timestamping_obtain",
                error_code,
            );
            record_and_dispatch_incident(state, detected).await;
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(
                error = %error,
                "timestamping persistent incident detection failed"
            );
        }
    }
}

async fn record_envelope_migration_failure_incident(state: &AppState, error_code: &str) {
    match state
        .incident_detector
        .record_envelope_migration_failure(error_code)
    {
        Ok(Some(notification)) => {
            let detected = DetectedIncident::from_notification(
                notification,
                "daily_envelope_lazy_migration",
                error_code,
            );
            record_and_dispatch_incident(state, detected).await;
        }
        Ok(None) => {}
        Err(error) => {
            tracing::error!(
                error = %error,
                "envelope migration incident detection failed"
            );
        }
    }
}

pub(crate) fn map_envelope_migration_error(error: &KeyRotationCliError) -> &'static str {
    match error {
        KeyRotationCliError::Config(_) => "envelope_migration_config_invalid",
        KeyRotationCliError::Supabase(_) => "envelope_migration_supabase_failed",
        KeyRotationCliError::Audit(_) => "envelope_migration_audit_failed",
        KeyRotationCliError::Crypto(_) => "envelope_migration_crypto_failed",
        KeyRotationCliError::EnvelopeMigrationConflict => "envelope_migration_conflict_retryable",
        KeyRotationCliError::Usage(_) => "envelope_migration_failed",
    }
}

pub(crate) async fn run_quarterly_job(
    state: &AppState,
    config: &SchedulerConfig,
    job_name: ScheduledJobName,
) -> Result<(), &'static str> {
    match job_name {
        ScheduledJobName::QuarterlyRestoreDrillReminder => {
            match restore_test::run_restore_test_once(
                state,
                config.restore_test_sample_limit,
                AuditTrigger::Background,
            )
            .await
            {
                restore_test::RestoreTestOutcome::Success => Ok(()),
                restore_test::RestoreTestOutcome::Failure { error_code } => Err(error_code),
            }
        }
        ScheduledJobName::QuarterlySigningKeyReviewReminder
        | ScheduledJobName::QuarterlyAuditorPrivilegeReviewReminder => Ok(()),
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct LedgerVerificationSummary {
    pub(crate) valid: bool,
    pub(crate) checked_count: u64,
    pub(crate) error_code: Option<&'static str>,
}

impl LedgerVerificationSummary {
    fn valid(checked_count: u64) -> Self {
        Self {
            valid: true,
            checked_count,
            error_code: None,
        }
    }

    fn invalid(checked_count: u64, error_code: &'static str) -> Self {
        Self {
            valid: false,
            checked_count,
            error_code: Some(error_code),
        }
    }
}

pub(crate) async fn verify_full_ledger_hash_chain(
    client: &SupabaseClient,
) -> Result<LedgerVerificationSummary, &'static str> {
    let (chain_head, rows) = fetch_full_ledger_material_rows(client).await?;

    tokio::task::spawn_blocking(move || verify_hash_chain_rows(chain_head, rows))
        .await
        .map_err(|_| "ledger_verification_join_failed")?
}

pub(crate) async fn verify_full_ledger_signatures(
    client: &SupabaseClient,
) -> Result<LedgerVerificationSummary, &'static str> {
    let (_chain_head, rows) = fetch_full_ledger_material_rows(client).await?;

    tokio::task::spawn_blocking(move || verify_signature_rows(rows))
        .await
        .map_err(|_| "ledger_verification_join_failed")?
}

async fn fetch_full_ledger_material_rows(
    client: &SupabaseClient,
) -> Result<(LedgerChainHead, Vec<LedgerVerificationMaterialRow>), &'static str> {
    let chain_head = client
        .fetch_ledger_chain_head()
        .await
        .map_err(|_| "ledger_chain_head_fetch_failed")?;
    if chain_head.last_sequence_no() == 0 {
        return Ok((chain_head, Vec::new()));
    }

    let end = LedgerSequenceNo::new(chain_head.last_sequence_no())
        .map_err(|_| "ledger_sequence_invalid")?;
    let start = LedgerSequenceNo::new(1).map_err(|_| "ledger_sequence_invalid")?;
    let rows = client
        .export_ledger_verification_materials(start, end)
        .await
        .map_err(|_| "ledger_export_failed")?;

    Ok((chain_head, rows))
}

pub(crate) fn verify_hash_chain_rows(
    chain_head: LedgerChainHead,
    rows: Vec<LedgerVerificationMaterialRow>,
) -> Result<LedgerVerificationSummary, &'static str> {
    let entries = match restore_entries_checking_forbidden_keys(&rows)? {
        RestoreResult::Restored(entries) => entries,
        RestoreResult::ForbiddenKey(summary) => return Ok(summary),
    };
    verify_chain_links(&entries, chain_head)
}

enum RestoreResult {
    Restored(Vec<SignedLedgerEntry>),
    ForbiddenKey(LedgerVerificationSummary),
}

fn restore_entries_checking_forbidden_keys(
    rows: &[LedgerVerificationMaterialRow],
) -> Result<RestoreResult, &'static str> {
    let mut entries: Vec<SignedLedgerEntry> = Vec::with_capacity(rows.len());
    for row in rows {
        if ledger_payload_contains_forbidden_key(&row.payload) {
            return Ok(RestoreResult::ForbiddenKey(
                LedgerVerificationSummary::invalid(
                    entry_count(entries.len()),
                    "ledger_payload_forbidden_key",
                ),
            ));
        }

        let entry = row
            .try_restore_signed_ledger_entry()
            .map_err(|_| "ledger_entry_restore_failed")?;
        entries.push(entry);
    }

    Ok(RestoreResult::Restored(entries))
}

pub(crate) fn verify_chain_links(
    entries: &[SignedLedgerEntry],
    chain_head: LedgerChainHead,
) -> Result<LedgerVerificationSummary, &'static str> {
    let mut previous_sequence_no = LedgerChainHead::genesis().last_sequence_no();
    let mut previous_hash = LedgerChainHead::genesis().last_entry_hash();
    let mut checked_count: u64 = 0;
    for entry in entries {
        let expected_sequence_no = previous_sequence_no
            .checked_add(1)
            .ok_or("ledger_sequence_overflow")?;

        if let Some(error_code) = chain_link_error(entry, expected_sequence_no, previous_hash) {
            return Ok(LedgerVerificationSummary::invalid(
                checked_count,
                error_code,
            ));
        }

        previous_sequence_no = entry.sequence_no().get();
        previous_hash = entry.entry_hash();
        checked_count += 1;
    }

    if previous_sequence_no != chain_head.last_sequence_no()
        || previous_hash != chain_head.last_entry_hash()
    {
        return Ok(LedgerVerificationSummary::invalid(
            checked_count,
            "ledger_chain_head_mismatch",
        ));
    }

    Ok(LedgerVerificationSummary::valid(checked_count))
}

fn chain_link_error(
    entry: &SignedLedgerEntry,
    expected_sequence_no: u64,
    previous_hash: LedgerHash,
) -> Option<&'static str> {
    if entry.sequence_no().get() != expected_sequence_no {
        Some("ledger_sequence_gap")
    } else if entry.previous_entry_hash() != previous_hash {
        Some("ledger_previous_hash_mismatch")
    } else if entry.recompute_entry_hash() != entry.entry_hash() {
        Some("ledger_entry_hash_mismatch")
    } else {
        None
    }
}

pub(crate) fn verify_signature_rows(
    rows: Vec<LedgerVerificationMaterialRow>,
) -> Result<LedgerVerificationSummary, &'static str> {
    let mut checked_count = 0;
    for row in &rows {
        if ledger_payload_contains_forbidden_key(&row.payload) {
            return Ok(LedgerVerificationSummary::invalid(
                checked_count,
                "ledger_payload_forbidden_key",
            ));
        }

        let entry = row
            .try_restore_signed_ledger_entry()
            .map_err(|_| "ledger_entry_restore_failed")?;
        let Some(key) = row
            .try_restore_verifying_key()
            .map_err(|_| "ledger_key_restore_failed")?
        else {
            return Ok(LedgerVerificationSummary::invalid(
                checked_count,
                "ledger_signature_key_missing",
            ));
        };

        if entry.verify_signature(&key).is_err() {
            return Ok(LedgerVerificationSummary::invalid(
                checked_count,
                "ledger_signature_invalid",
            ));
        }

        checked_count += 1;
    }

    Ok(LedgerVerificationSummary::valid(checked_count))
}

fn entry_count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

pub(crate) async fn fetch_signed_digest(
    client: &SupabaseClient,
    period: &MonthlyDigestPeriod,
) -> Result<SignedMonthlyDigest, &'static str> {
    let materials = client
        .fetch_monthly_digest_for_verification(period.as_str())
        .await
        .map_err(|_| "monthly_digest_fetch_failed")?
        .ok_or("monthly_digest_not_found")?;
    signed_digest_from_materials(period, materials)
}

fn signed_digest_from_materials(
    period: &MonthlyDigestPeriod,
    materials: MonthlyDigestVerificationMaterials,
) -> Result<SignedMonthlyDigest, &'static str> {
    let verified = verify_digest_hash_and_signature_materials(period, &materials)
        .map_err(monthly_digest_verification_error_code)?;

    Ok(SignedMonthlyDigest {
        period: period.clone(),
        start_sequence_no: materials.start_sequence_no,
        end_sequence_no: materials.end_sequence_no,
        start_entry_hash: materials.start_entry_hash,
        end_entry_hash: materials.end_entry_hash,
        entry_count: materials.stored_entry_count,
        digest_generated_at: materials.digest_generated_at,
        signature_key_version: materials.signature_key_version,
        canonical_bytes: verified.canonical_bytes,
        digest_hash: verified.digest_hash,
        sbc_signature: materials.sbc_signature,
    })
}

fn monthly_digest_verification_error_code(error: VerifyMonthlyDigestError) -> &'static str {
    match error {
        VerifyMonthlyDigestError::UnknownSignatureKey => "monthly_digest_unknown_signature_key",
        VerifyMonthlyDigestError::DigestHashMismatch => "monthly_digest_hash_mismatch",
        VerifyMonthlyDigestError::DigestSignatureInvalid => "monthly_digest_signature_invalid",
        VerifyMonthlyDigestError::FetchFailed { code } => code,
        VerifyMonthlyDigestError::DigestNotFound
        | VerifyMonthlyDigestError::ChainContinuityError { .. }
        | VerifyMonthlyDigestError::EndHashMismatch
        | VerifyMonthlyDigestError::RangeModifiedAfterDigest => {
            "monthly_digest_verification_failed"
        }
    }
}

pub(crate) fn previous_month_period(
    now: OffsetDateTime,
) -> Result<MonthlyDigestPeriod, crate::ledger::LedgerError> {
    let mut year = now.year();
    let mut month = u8::from(now.month()) - 1;
    if month == 0 {
        year -= 1;
        month = 12;
    }
    MonthlyDigestPeriod::parse(&format!("{year:04}-{month:02}"))
}

pub(crate) fn elapsed_ms(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

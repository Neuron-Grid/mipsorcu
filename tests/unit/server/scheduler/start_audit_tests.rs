use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use time::macros::datetime;
use wiremock::matchers::{body_partial_json, method, path};
use wiremock::{Mock, MockBuilder, MockServer, ResponseTemplate};

use self::Call::*;
use super::super::catalog::ScheduledJobName::{self, *};
use super::super::tests::{
    mock_scheduler_with_digest, test_app_state, test_scheduler_config, unique_temp_path,
};
use super::{
    AppState, SCHEDULED_JOB_SPECS, ScheduledJobSpec, SchedulerConfig, SchedulerJobs,
    run_scheduled_job,
};
use crate::audit::{AuditAction, SchedulerSkipReason};
use crate::timestamping::{AnyTimestampingProvider, InMemoryTimestampingService};
use crate::types::SourceEventAt;

const JOBS: [ScheduledJobName; 3] = [
    MonthlyHashChainVerify,
    MonthlySignatureVerify,
    MonthlyTimestampingObtain,
];
const FENCE: i64 = 71;

#[derive(Debug, PartialEq, Eq)]
enum Call {
    Acquire,
    Start,
    Skip,
    Renew,
    Head,
    Export,
    Digest,
    Timestamp,
    Completion,
    Failure,
    SettleCompleted,
    SettleFailed,
    Release,
}

fn spec(name: ScheduledJobName) -> ScheduledJobSpec {
    SCHEDULED_JOB_SPECS
        .iter()
        .copied()
        .find(|s| s.name == name)
        .expect("job spec")
}

fn rpc(name: &str) -> MockBuilder {
    Mock::given(method("POST")).and(path(format!("/rest/v1/rpc/{name}")))
}

fn ok(value: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(value)
}

struct Job {
    dir: PathBuf,
    server: MockServer,
    state: AppState,
    config: SchedulerConfig,
    tsa: InMemoryTimestampingService,
}

impl Drop for Job {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Job {
    async fn new() -> Self {
        let server = mock_scheduler_with_digest().await;
        rpc("rpc_acquire_scheduler_lock")
            .respond_with(ok(json!({"acquired": true, "fencing_token": FENCE})))
            .mount(&server)
            .await;
        for name in [
            "rpc_renew_scheduler_lock",
            "rpc_complete_scheduler_run",
            "rpc_release_scheduler_lock",
        ] {
            rpc(name).respond_with(ok(json!(true))).mount(&server).await;
        }

        // A nonempty chain forces both verification jobs to call export.
        // Fail there so only an actually finished verification may send failed.
        Mock::given(method("GET"))
            .and(path("/rest/v1/ledger_chain_state"))
            .respond_with(ok(json!([{
                "last_sequence_no": 1,
                "last_entry_hash": format!("\\x{}", "11".repeat(32)),
            }])))
            .with_priority(1)
            .mount(&server)
            .await;
        rpc("rpc_export_ledger_verification_materials")
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let dir = unique_temp_path("start-audit");
        fs::create_dir(&dir).expect("unique scheduler test directory");
        let state = test_app_state(&server.uri(), dir.join("fallback.jsonl")).expect("test state");
        let tsa = InMemoryTimestampingService::new();
        let config = test_scheduler_config(
            dir.join("archive"),
            None,
            Some(Arc::new(AnyTimestampingProvider::LocalDummy(tsa.clone()))),
        );
        Self {
            dir,
            server,
            state,
            config,
            tsa,
        }
    }

    async fn fail_audit(&self, action: AuditAction, response: ResponseTemplate) {
        rpc("rpc_append_audit_event")
            .and(body_partial_json(json!({"p_action": action.as_str()})))
            .respond_with(response)
            .with_priority(1)
            .mount(&self.server)
            .await;
    }

    fn block_fallback(&self) {
        // Opening a directory for append fails regardless of the process's permissions.
        fs::create_dir(self.state.audit_fallback_store.path()).expect("unused fallback path");
    }

    fn pending(&self) -> Vec<AuditAction> {
        self.state
            .audit_fallback_store
            .pending_events()
            .expect("valid test fallback")
            .iter()
            .map(|event| event.action())
            .collect()
    }

    async fn run(&self, name: ScheduledJobName) -> Vec<Call> {
        self.run_slot(spec(name)).await
    }

    async fn deny_lease(&self) {
        rpc("rpc_acquire_scheduler_lock")
            .respond_with(ok(json!({"acquired": false, "fencing_token": null})))
            .with_priority(1)
            .mount(&self.server)
            .await;
    }

    async fn poll_missed_slot(&self, started_at: time::OffsetDateTime, now: time::OffsetDateTime) {
        let mut jobs = SchedulerJobs::default();
        let spec = spec(MonthlyTimestampingObtain);
        let poll = Duration::from_secs(5);
        jobs.poll_job(&self.state, &self.config, spec, started_at, now, poll);
        let name = jobs
            .tasks
            .join_next()
            .await
            .expect("scheduled task")
            .expect("task completed");
        assert_eq!(name, spec.name);
        // Recheck after the task finishes so that only observed_slots can suppress it.
        assert!(jobs.active.remove(&name));
        jobs.poll_job(
            &self.state,
            &self.config,
            spec,
            started_at,
            now + poll,
            poll,
        );
        assert!(jobs.tasks.is_empty());
        assert_eq!(self.calls(spec.name).await, [Skip]);
    }

    async fn run_slot(&self, spec: ScheduledJobSpec) -> Vec<Call> {
        let slot = spec
            .schedule
            .due_slot(datetime!(2026-06-01 04:00 UTC))
            .expect("June slot");
        run_scheduled_job(self.state.clone(), self.config.clone(), spec, slot).await;
        self.calls(spec.name).await
    }

    async fn calls(&self, name: ScheduledJobName) -> Vec<Call> {
        // Compare only safe operation names. Never dump a request on assertion failure.
        let mut owner = None;
        let mut scheduled_at = None;
        let mut calls = Vec::new();
        for request in self
            .server
            .received_requests()
            .await
            .expect("request recording enabled")
        {
            if request.url.path() == "/rest/v1/ledger_chain_state" {
                calls.push(Head);
                continue;
            }
            let body = request.body_json::<Value>().expect("JSON RPC");
            let call = match request.url.path().strip_prefix("/rest/v1/rpc/") {
                Some("rpc_acquire_scheduler_lock") => {
                    assert!(body["p_job_name"] == name.as_str());
                    owner = Some(body["p_owner_id"].as_str().expect("owner").to_owned());
                    scheduled_at = Some(body["p_scheduled_at"].as_str().expect("slot").to_owned());
                    Acquire
                }
                Some("rpc_renew_scheduler_lock") => Renew,
                Some("rpc_release_scheduler_lock") => Release,
                Some("rpc_complete_scheduler_run") => match body["p_outcome"].as_str() {
                    Some("completed") => SettleCompleted,
                    Some("failed") => SettleFailed,
                    _ => panic!("unexpected scheduler outcome"),
                },
                Some("rpc_append_audit_event") => match body["p_action"].as_str() {
                    Some("scheduler_job_started") => Start,
                    Some("scheduler_job_skipped") => Skip,
                    Some("scheduler_job_failed") => Failure,
                    _ => panic!("unexpected standalone audit"),
                },
                Some("rpc_append_audit_event_with_ledger") => match body["p_action"].as_str() {
                    Some("scheduler_job_completed") => Completion,
                    Some("digest_timestamping") => Timestamp,
                    _ => panic!("unexpected paired audit"),
                },
                Some("rpc_export_ledger_verification_materials") => Export,
                Some("rpc_fetch_monthly_digest_for_verification") => Digest,
                _ => panic!("unexpected scheduler request"),
            };
            if matches!(call, Renew | Release | SettleCompleted | SettleFailed) {
                assert!(body["p_job_name"] == name.as_str());
                assert!(owner.is_some() && body["p_owner_id"].as_str() == owner.as_deref());
                assert!(body["p_fencing_token"] == FENCE);
            }
            if matches!(call, Start | Completion | Failure) {
                let meta = &body["p_metadata_json"];
                let unclaimed =
                    call == Failure && meta["error_code"] == "scheduler_lock_acquire_failed";
                if unclaimed {
                    assert!(meta.get("scheduler_generation").is_none());
                    assert!(meta.get("scheduled_at").is_none());
                    assert!(meta.get("scheduler_owner_id").is_none());
                } else {
                    assert!(meta["job_name"] == name.as_str());
                    assert_eq!(meta["scheduled_at"].as_str(), scheduled_at.as_deref());
                    assert_eq!(meta["scheduler_owner_id"].as_str(), owner.as_deref());
                    assert_eq!(meta["scheduler_generation"], FENCE);
                    if call == Completion {
                        if matches!(
                            name,
                            QuarterlySigningKeyReviewReminder
                                | QuarterlyAuditorPrivilegeReviewReminder
                        ) {
                            assert_eq!(meta["result_summary"], json!({"reminder":name.as_str()}));
                            assert!(body["p_payload"].get("target_year_month").is_none());
                        }
                        for key in [
                            "job_name",
                            "scheduled_at",
                            "scheduler_owner_id",
                            "scheduler_generation",
                            "duration_ms",
                        ] {
                            assert_eq!(body["p_payload"][key], meta[key]);
                        }
                    }
                }
            }
            calls.push(call);
        }
        calls
    }

    async fn assert_skipped(&self, name: ScheduledJobName, reason: &str) -> Vec<String> {
        let snapshot = self.state.scheduler_status.snapshot();
        assert_eq!(snapshot.jobs.len(), 1);
        let status = &snapshot.jobs[0];
        assert_eq!(status.job_name, name.as_str());
        assert_eq!(status.last_status, Some("skipped"));
        assert!(!status.running);
        assert!(status.last_started_at.is_none());
        assert!(status.last_completed_at.is_none());
        assert!(status.last_failed_at.is_none());
        assert_eq!(status.failure_streak, 0);
        assert_eq!(self.tsa.issued_count(), 0);
        assert!(!self.config.local_archive_dir.exists());

        let at = status.last_skipped_at.as_deref().expect("skip time");
        assert!(SourceEventAt::parse(at).is_ok());
        let mut ids = Vec::new();
        for request in self
            .server
            .received_requests()
            .await
            .expect("recorded requests")
        {
            if request.url.path() != "/rest/v1/rpc/rpc_append_audit_event" {
                continue;
            }
            let body = request.body_json::<Value>().expect("audit RPC");
            assert!(body["p_action"] == "scheduler_job_skipped");
            assert!(body["p_result"] == "success");
            let metadata = &body["p_metadata_json"];
            assert!(metadata["job_name"] == name.as_str());
            assert!(metadata["reason"] == reason);
            assert!(metadata["skipped_at"] == at);
            assert!(metadata["source_event_at"] == at);
            ids.push(
                body["p_audit_event_id"]
                    .as_str()
                    .expect("event id")
                    .to_owned(),
            );
        }
        assert!(!ids.is_empty());
        ids
    }

    async fn assert_failed_once(&self, code: &str) {
        let snapshot = self.state.scheduler_status.snapshot();
        assert_eq!(snapshot.jobs.len(), 1);
        let job = &snapshot.jobs[0];
        assert!(!job.running);
        assert_eq!(job.last_status, Some("failed"));
        assert_eq!(job.failure_streak, 1);
        assert!(job.last_completed_at.is_none());
        let requests = self
            .server
            .received_requests()
            .await
            .expect("request recording enabled");
        let failure = requests
            .iter()
            .filter(|request| request.url.path() == "/rest/v1/rpc/rpc_append_audit_event")
            .filter_map(|request| request.body_json::<Value>().ok())
            .find(|body| body["p_action"] == "scheduler_job_failed")
            .expect("failure audit attempted");
        assert!(failure["p_metadata_json"]["error_code"] == code);
        if let Some(start) = &job.last_started_at {
            assert!(failure["p_metadata_json"]["started_at"].as_str() == Some(start.as_str()));
        }
    }

    async fn assert_start_blocked(&self, name: ScheduledJobName) {
        let calls = self.run(name).await;
        assert_eq!(calls, [Acquire, Start, Failure, Release], "{name:?}");
        self.assert_failed_once("scheduler_audit_record_failed")
            .await;
        assert_eq!(self.tsa.issued_count(), 0);
        assert!(!self.config.local_archive_dir.exists());
    }
}

async fn both_failed(name: ScheduledJobName) {
    let job = Job::new().await;
    job.block_fallback();
    job.fail_audit(AuditAction::SchedulerJobStarted, ResponseTemplate::new(503))
        .await;
    job.assert_start_blocked(name).await;
}

#[tokio::test]
async fn unavailable_start_audit_blocks_hash_chain_verification() {
    both_failed(MonthlyHashChainVerify).await;
}

#[tokio::test]
async fn unavailable_start_audit_blocks_signature_verification() {
    both_failed(MonthlySignatureVerify).await;
}

#[tokio::test]
async fn unavailable_start_audit_blocks_timestamping() {
    both_failed(MonthlyTimestampingObtain).await;
}

#[tokio::test]
async fn start_conflict_never_settles_even_when_failure_audit_succeeds() {
    for name in JOBS {
        let job = Job::new().await;
        job.fail_audit(
            AuditAction::SchedulerJobStarted,
            ResponseTemplate::new(409).set_body_json(json!({"details":"audit_event_id_conflict"})),
        )
        .await;
        job.assert_start_blocked(name).await;
        assert!(job.pending().is_empty());
    }
}

#[tokio::test]
async fn failed_cleanup_does_not_retry_or_resume_the_job() {
    for name in JOBS {
        let job = Job::new().await;
        job.block_fallback();
        for action in [
            AuditAction::SchedulerJobStarted,
            AuditAction::SchedulerJobFailed,
        ] {
            job.fail_audit(action, ResponseTemplate::new(503)).await;
        }
        rpc("rpc_release_scheduler_lock")
            .respond_with(ResponseTemplate::new(503))
            .with_priority(1)
            .mount(&job.server)
            .await;
        job.assert_start_blocked(name).await;
    }
}

#[tokio::test]
async fn quarterly_review_reminders_only_use_scheduler_audit_and_lease_rpcs() {
    for name in [
        QuarterlySigningKeyReviewReminder,
        QuarterlyAuditorPrivilegeReviewReminder,
    ] {
        let job = Job::new().await;
        assert!(!spec(name).catch_up);
        assert_eq!(
            job.run(name).await,
            [
                Acquire,
                Start,
                Renew,
                Renew,
                Head,
                Completion,
                SettleCompleted,
                Release
            ]
        );
    }
}

#[tokio::test]
async fn recorded_start_allows_one_execution_after_renewal() {
    for name in JOBS {
        for fallback in [false, true] {
            let job = Job::new().await;
            if fallback {
                job.fail_audit(AuditAction::SchedulerJobStarted, ResponseTemplate::new(503))
                    .await;
            }
            let calls = job.run(name).await;
            if fallback {
                assert_eq!(job.pending(), [AuditAction::SchedulerJobStarted]);
            } else {
                assert!(job.pending().is_empty());
            }
            if name == MonthlyTimestampingObtain {
                assert_eq!(
                    calls,
                    [
                        Acquire,
                        Start,
                        Renew,
                        Digest,
                        Head,
                        Timestamp,
                        Renew,
                        Head,
                        Completion,
                        SettleCompleted,
                        Release
                    ]
                );
                assert_eq!(job.tsa.issued_count(), 1);
            } else {
                assert_eq!(
                    calls,
                    [
                        Acquire,
                        Start,
                        Renew,
                        Head,
                        Export,
                        Renew,
                        Failure,
                        SettleFailed,
                        Release
                    ]
                );
                job.assert_failed_once("ledger_export_failed").await;
            }
        }
    }
}

#[tokio::test]
async fn initial_renewal_rejection_prevents_even_the_first_body_request() {
    for name in JOBS {
        let job = Job::new().await;
        rpc("rpc_renew_scheduler_lock")
            .respond_with(ok(json!(false)))
            .with_priority(1)
            .mount(&job.server)
            .await;
        assert_eq!(
            job.run(name).await,
            [Acquire, Start, Renew, Failure, Release]
        );
        job.assert_failed_once("scheduler_lease_lost").await;
        assert_eq!(job.tsa.issued_count(), 0);
    }
}

#[tokio::test]
async fn fallback_only_failure_audit_keeps_the_verification_unsettled() {
    let job = Job::new().await;
    job.fail_audit(AuditAction::SchedulerJobFailed, ResponseTemplate::new(503))
        .await;
    assert_eq!(
        job.run(MonthlyHashChainVerify).await,
        [Acquire, Start, Renew, Head, Export, Renew, Failure, Release]
    );
    assert_eq!(job.pending(), [AuditAction::SchedulerJobFailed]);
    job.assert_failed_once("ledger_export_failed").await;
}

#[tokio::test]
async fn lost_final_renewal_keeps_the_verification_unsettled() {
    let job = Job::new().await;
    rpc("rpc_renew_scheduler_lock")
        .respond_with(ok(json!(true)))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&job.server)
        .await;
    rpc("rpc_renew_scheduler_lock")
        .respond_with(ok(json!(false)))
        .with_priority(2)
        .mount(&job.server)
        .await;
    assert_eq!(
        job.run(MonthlySignatureVerify).await,
        [Acquire, Start, Renew, Head, Export, Renew, Failure, Release]
    );
    job.assert_failed_once("scheduler_lease_lost").await;
}

#[tokio::test]
async fn denied_lease_skips_without_start_or_release() {
    let job = Job::new().await;
    job.deny_lease().await;
    assert_eq!(job.run(MonthlyHashChainVerify).await, [Acquire, Skip]);
    assert_eq!(
        job.assert_skipped(MonthlyHashChainVerify, "lock_not_acquired")
            .await
            .len(),
        1
    );
    assert!(job.pending().is_empty());
}

#[tokio::test]
async fn missed_slot_skips_once_without_acquiring_a_lease() {
    let slot = datetime!(2026-06-01 04:00 UTC);
    for (started_at, now) in [
        (slot + Duration::from_secs(1), slot + Duration::from_secs(2)),
        (
            slot - Duration::from_secs(1),
            slot + Duration::from_secs(11),
        ),
    ] {
        let job = Job::new().await;
        job.poll_missed_slot(started_at, now).await;
        assert_eq!(
            job.assert_skipped(MonthlyTimestampingObtain, "missed_slot_not_reconcilable")
                .await
                .len(),
            1
        );
        assert!(job.pending().is_empty());
    }
}

#[tokio::test]
async fn skip_audit_is_queued_and_resent_with_the_same_id_and_time() {
    let job = Job::new().await;
    rpc("rpc_append_audit_event")
        .and(body_partial_json(
            json!({"p_action": "scheduler_job_skipped"}),
        ))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&job.server)
        .await;
    let now = datetime!(2026-06-01 04:01 UTC);
    job.poll_missed_slot(now, now).await;
    let name = MonthlyTimestampingObtain;
    let reason = "missed_slot_not_reconcilable";
    let ids = job.assert_skipped(name, reason).await;
    let pending = job
        .state
        .audit_fallback_store
        .pending_events()
        .expect("valid fallback");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].action(), AuditAction::SchedulerJobSkipped);
    let id = pending[0].audit_event_id().as_canonical_string();
    assert_eq!(ids, [id.as_str()]);

    let sent = job
        .state
        .audit_recorder
        .resend_pending()
        .await
        .expect("resend");
    assert_eq!((sent.attempted, sent.sent, sent.failed), (1, 1, 0));
    assert!(job.pending().is_empty());
    assert_eq!(job.calls(name).await, [Skip, Skip]);
    assert_eq!(
        job.assert_skipped(name, reason).await,
        [id.as_str(), id.as_str()]
    );
}

#[tokio::test]
async fn skip_recording_failure_or_conflict_never_starts_the_job() {
    for conflict in [false, true] {
        let job = Job::new().await;
        job.deny_lease().await;
        let response = if conflict {
            ResponseTemplate::new(409).set_body_json(json!({"details":"audit_event_id_conflict"}))
        } else {
            job.block_fallback();
            ResponseTemplate::new(503)
        };
        job.fail_audit(AuditAction::SchedulerJobSkipped, response)
            .await;
        assert_eq!(job.run(MonthlyHashChainVerify).await, [Acquire, Skip]);
        assert_eq!(
            job.assert_skipped(MonthlyHashChainVerify, "lock_not_acquired")
                .await
                .len(),
            1
        );
        if conflict {
            assert!(job.pending().is_empty());
        }
    }
}

#[tokio::test]
async fn skip_audit_reports_record_failure_when_both_stores_fail() {
    let job = Job::new().await;
    job.block_fallback();
    job.fail_audit(AuditAction::SchedulerJobSkipped, ResponseTemplate::new(503))
        .await;
    let skipped_at = SourceEventAt::parse("2026-06-01T04:00:02Z").expect("skip time");
    let result = super::record_scheduler_skipped(
        &job.state,
        spec(MonthlyHashChainVerify),
        &skipped_at,
        SchedulerSkipReason::LockNotAcquired,
    )
    .await;
    assert_eq!(result, Err("scheduler_audit_record_failed"));
    assert_eq!(job.calls(MonthlyHashChainVerify).await, [Skip]);
}

#[tokio::test]
async fn acquire_error_records_failure_without_start_or_release() {
    for response in [
        ResponseTemplate::new(503),
        ok(json!({"acquired": false, "fencing_token": FENCE})),
    ] {
        let job = Job::new().await;
        rpc("rpc_acquire_scheduler_lock")
            .respond_with(response)
            .with_priority(1)
            .mount(&job.server)
            .await;
        assert_eq!(job.run(MonthlyHashChainVerify).await, [Acquire, Failure]);
        job.assert_failed_once("scheduler_lock_acquire_failed")
            .await;
    }
}

#[tokio::test(start_paused = true)]
async fn verification_timeout_cannot_settle_even_with_a_recorded_failure() {
    let job = Job::new().await;
    let mut verification = spec(MonthlySignatureVerify);
    verification.timeout = std::time::Duration::ZERO;
    let calls = job.run_slot(verification).await;
    assert!(calls.starts_with(&[Acquire, Start]));
    assert!(calls.ends_with(&[Failure, Release]));
    assert!(!calls.contains(&SettleFailed));
    assert!(!calls.contains(&SettleCompleted));
    job.assert_failed_once("scheduler_job_timeout").await;
}

#[tokio::test]
async fn optional_digest_proof_timeout_or_absence_does_not_change_successful_completion() {
    for delayed in [false, true] {
        let job = Job::new().await;
        let response = if delayed {
            ok(json!([])).set_delay(Duration::from_secs(3))
        } else {
            ok(json!([]))
        };
        rpc("rpc_scheduler_monthly_digest_reference")
            .respond_with(response)
            .expect(1)
            .mount(&job.server)
            .await;
        let source = SourceEventAt::parse("2026-06-01T03:00:01Z").unwrap();
        let lease = crate::server::supabase::SchedulerLease {
            owner_id: uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
            fencing_token: 1,
            scheduled_at: datetime!(2026-06-01 03:00 UTC),
        };
        let summary = super::super::jobs::JobExecutionSummary {
            result_summary: json!({"target_year_month":"2026-05","digest_hash":"ab".repeat(32)}),
            target_year_month: Some(crate::ledger::MonthlyDigestPeriod::parse("2026-05").unwrap()),
            duration_ms: 1000,
            archive_context: None,
            timestamp_context: None,
            restore_context: None,
            migration_context: None,
        };
        super::super::audit::record_scheduler_completed(
            &job.state,
            spec(MonthlyDigestGenerate),
            Some(lease),
            &source,
            &source,
            &summary,
        )
        .await
        .unwrap();
        let requests = job.server.received_requests().await.unwrap();
        let mut append = requests
            .iter()
            .filter(|r| r.url.path().ends_with("rpc_append_audit_event_with_ledger"));
        let body: Value = append.next().unwrap().body_json().unwrap();
        assert!(append.next().is_none());
        assert_eq!(body["p_result"], "success");
        assert_eq!(body["p_payload"]["target_year_month"], "2026-05");
        assert!(body["p_payload"].get("completion_ack_binding").is_none());
        assert!(body["p_payload"].get("digest_ledger_entry_id").is_none());
        assert!(
            body["p_metadata_json"]
                .get("completion_ack_binding")
                .is_none()
        );
    }
}

#[tokio::test]
async fn archive_without_recovery_proof_remains_normal_success_but_has_no_ack() {
    let job = Job::new().await;
    let source = SourceEventAt::parse("2026-06-01T03:30:01Z").unwrap();
    let lease = crate::server::supabase::SchedulerLease {
        owner_id: uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
        fencing_token: 1,
        scheduled_at: datetime!(2026-06-01 03:30 UTC),
    };
    let summary = super::super::jobs::JobExecutionSummary {
        result_summary: json!({"target_year_month":"2026-05"}),
        target_year_month: Some(crate::ledger::MonthlyDigestPeriod::parse("2026-05").unwrap()),
        duration_ms: 1000,
        archive_context: None,
        timestamp_context: None,
        restore_context: None,
        migration_context: None,
    };
    super::super::audit::record_scheduler_completed(
        &job.state,
        spec(MonthlyArchiveUpload),
        Some(lease),
        &source,
        &source,
        &summary,
    )
    .await
    .unwrap();
    let requests = job.server.received_requests().await.unwrap();
    let mut append = requests
        .iter()
        .filter(|r| r.url.path().ends_with("rpc_append_audit_event_with_ledger"));
    let body: Value = append.next().unwrap().body_json().unwrap();
    assert!(append.next().is_none());
    assert_eq!(body["p_result"], "success");
    assert_eq!(body["p_payload"]["target_year_month"], "2026-05");
    assert!(body["p_payload"].get("completion_ack_binding").is_none());
    assert!(body["p_payload"].get("archive_version_binding").is_none());
    assert!(
        !requests
            .iter()
            .any(|r| r.url.path().ends_with("rpc_scheduler_archive_reference"))
    );
}

#[tokio::test]
async fn timestamp_without_recovery_proof_remains_normal_success_but_has_no_ack() {
    let job = Job::new().await;
    let source = SourceEventAt::parse("2026-06-01T04:00:01Z").unwrap();
    let lease = crate::server::supabase::SchedulerLease {
        owner_id: uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
        fencing_token: 1,
        scheduled_at: datetime!(2026-06-01 04:00 UTC),
    };
    let summary = super::super::jobs::JobExecutionSummary {
        result_summary: json!({"target_year_month":"2026-05","timestamp_token_hash":"ab".repeat(32)}),
        target_year_month: Some(crate::ledger::MonthlyDigestPeriod::parse("2026-05").unwrap()),
        duration_ms: 1000,
        archive_context: None,
        timestamp_context: None,
        restore_context: None,
        migration_context: None,
    };
    super::super::audit::record_scheduler_completed(
        &job.state,
        spec(MonthlyTimestampingObtain),
        Some(lease),
        &source,
        &source,
        &summary,
    )
    .await
    .unwrap();
    let requests = job.server.received_requests().await.unwrap();
    let mut append = requests
        .iter()
        .filter(|r| r.url.path().ends_with("rpc_append_audit_event_with_ledger"));
    let body: Value = append.next().unwrap().body_json().unwrap();
    assert!(append.next().is_none());
    assert_eq!(body["p_result"], "success");
    assert_eq!(body["p_payload"]["target_year_month"], "2026-05");
    assert!(body["p_payload"].get("completion_ack_binding").is_none());
    assert!(body["p_payload"].get("timestamp_version_binding").is_none());
    assert!(
        !requests
            .iter()
            .any(|r| r.url.path().ends_with("rpc_scheduler_timestamp_reference"))
    );
}

#[tokio::test]
async fn restore_without_business_proof_remains_normal_success_but_has_no_ack() {
    let job = Job::new().await;
    let source = SourceEventAt::parse("2026-04-01T05:00:01Z").unwrap();
    let lease = crate::server::supabase::SchedulerLease {
        owner_id: uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
        fencing_token: 1,
        scheduled_at: datetime!(2026-04-01 05:00 UTC),
    };
    let summary = super::super::jobs::JobExecutionSummary {
        result_summary: json!({"reminder":"quarterly_restore_drill_reminder"}),
        target_year_month: None,
        duration_ms: 1000,
        archive_context: None,
        timestamp_context: None,
        restore_context: None,
        migration_context: None,
    };
    super::super::audit::record_scheduler_completed(
        &job.state,
        spec(QuarterlyRestoreDrillReminder),
        Some(lease),
        &source,
        &source,
        &summary,
    )
    .await
    .unwrap();
    let requests = job.server.received_requests().await.unwrap();
    let mut append = requests
        .iter()
        .filter(|r| r.url.path().ends_with("rpc_append_audit_event_with_ledger"));
    let body: Value = append.next().unwrap().body_json().unwrap();
    assert!(append.next().is_none());
    assert_eq!(body["p_result"], "success");
    assert!(body["p_payload"].get("completion_ack_binding").is_none());
    assert!(body["p_payload"].get("restore_ledger_entry_id").is_none());
    assert!(
        !requests
            .iter()
            .any(|r| r.url.path().ends_with("rpc_scheduler_restore_reference"))
    );
}

#[tokio::test]
async fn migration_without_complete_workset_proof_remains_normal_success_but_has_no_ack() {
    let job = Job::new().await;
    let source = SourceEventAt::parse("2026-06-01T04:00:01Z").unwrap();
    let lease = crate::server::supabase::SchedulerLease {
        owner_id: uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap(),
        fencing_token: 1,
        scheduled_at: datetime!(2026-06-01 04:00 UTC),
    };
    let summary = super::super::jobs::JobExecutionSummary {
        result_summary: json!({"batch_size":10,"max_batches":100}),
        target_year_month: None,
        duration_ms: 1000,
        archive_context: None,
        timestamp_context: None,
        restore_context: None,
        migration_context: None,
    };
    super::super::audit::record_scheduler_completed(
        &job.state,
        spec(DailyEnvelopeLazyMigration),
        Some(lease),
        &source,
        &source,
        &summary,
    )
    .await
    .unwrap();
    let requests = job.server.received_requests().await.unwrap();
    let mut append = requests
        .iter()
        .filter(|r| r.url.path().ends_with("rpc_append_audit_event_with_ledger"));
    let body: Value = append.next().unwrap().body_json().unwrap();
    assert!(append.next().is_none());
    assert_eq!(body["p_result"], "success");
    assert!(body["p_payload"].get("completion_ack_binding").is_none());
    assert!(body["p_payload"].get("migration_batch_manifest").is_none());
    assert!(
        !requests
            .iter()
            .any(|r| r.url.path().ends_with("rpc_scheduler_migration_receipts"))
    );
}

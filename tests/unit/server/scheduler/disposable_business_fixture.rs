//! Non-production libtest entry point, invoked only by the explicitly
//! selected disposable runner. It does not run the natural scheduler loop.
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::audit::{AuditRecorder, LocalAuditFallbackStore};
use crate::incident::IncidentRecorder;
use crate::server::config::{
    DotenvVars, IncidentNotifierConfig, SiemExporterConfig, load_config_from_sources,
};
use crate::server::siem_forwarding::SiemForwardingService;
use crate::server::supabase::{SupabaseAuditAppender, SupabaseClient};
use crate::siem::{AnySiemSink, InMemorySiemSink, LocalSiemFallbackBuffer, SiemForwarder};
use crate::types::SourceEventAt;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::audit::{record_scheduler_completed, record_scheduler_started};
use super::catalog::{SCHEDULED_JOB_SPECS, ScheduledJobName};
use super::jobs::run_job_body_for_lease;
use super::recovery_scope::{init_server_scope, server_owner};
use super::tests::{test_app_state, test_scheduler_config};

fn isolated_synthetic_gate() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    let unprivileged = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .is_some_and(|line| {
            line.split_whitespace().count() == 4
                && line
                    .split_whitespace()
                    .all(|value| value.parse::<u32>().is_ok_and(|uid| uid != 0))
        });
    let Ok(interfaces) = std::fs::read_dir("/sys/class/net") else {
        return false;
    };
    let names = interfaces
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<BTreeSet<_>, _>>();
    unprivileged
        && names.is_ok_and(|names| names == BTreeSet::from(["lo".into()]))
        && Path::new("/.dockerenv").is_file()
        && std::env::var("MIPSORCU_DISPOSABLE_SCHEDULER_FIXTURE").as_deref()
            == Ok("business-recovery-v1")
}

#[tokio::test]
#[ignore = "only the explicit non-root network-none disposable business recovery harness"]
async fn disposable_linked_business_runs() {
    assert!(
        isolated_synthetic_gate(),
        "disposable fixture boundary rejected"
    );
    let scratch = std::env::current_dir().expect("fixture scratch");
    assert!(
        scratch.is_absolute()
            && scratch.starts_with("/tmp")
            && std::env::var_os("TMPDIR").is_some_and(|p| Path::new(&p) == scratch.as_path())
    );
    assert_eq!(
        std::env::var_os("MIPSORCU_SCHEDULER_RECOVERY_SCOPE").as_deref(),
        Some(scratch.join("business-scope/scope").as_os_str())
    );
    let expected: BTreeSet<String> = serde_json::from_str(
        &std::env::var("MIPSORCU_DISPOSABLE_LEGACY_IDS").expect("synthetic IDs"),
    )
    .expect("synthetic ID set");
    let canonical =
        |value: &str| Uuid::parse_str(value).is_ok_and(|id| id.hyphenated().to_string() == value);
    assert!(expected.len() == 3 && expected.iter().all(|id| canonical(id)));
    let owner = std::env::var("MIPSORCU_DISPOSABLE_OWNER").expect("synthetic owner");
    assert!(canonical(&owner));
    // Never consult a dotenv file or use a proxy. Only the synthetic harness
    // supplies ephemeral values; no production binary has this test entry.
    let config = load_config_from_sources(&|key| std::env::var(key).ok(), &DotenvVars::new())
        .expect("disposable configuration");
    assert!(
        config.supabase_url == "http://127.0.0.1:54321"
            && config.jwks_url.starts_with("http://127.0.0.1:54321/")
            && config.auxiliary_runtime_pin.is_some()
            && !config.scheduler_enabled
            && matches!(config.siem_exporter, SiemExporterConfig::Disabled)
            && matches!(config.incident_notifier, IncidentNotifierConfig::None)
    );
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .expect("isolated client");
    let client = Arc::new(SupabaseClient::new(
        http,
        config.supabase_url.clone(),
        config.supabase_service_role_key.clone(),
        config.supabase_publishable_key.clone(),
    ));
    // Prove all three legacy rows precisely match the generated fixture
    // before any business write; never select an unknown legacy workset.
    let before = client
        .call_envelope_migration_status(None)
        .await
        .expect("legacy status");
    let rows = client
        .call_list_envelope_migration_batch(10, None, false)
        .await
        .expect("legacy set");
    assert!(
        before.total_legacy_rows == 3
            && before.migratable_legacy_rows == 3
            && before.blocked_failure_rows == 0
            && rows.len() == 3
            && rows
                .iter()
                .all(|r| r.owner_user_id == owner && r.classification == "mixed-rotation-e2e")
            && rows.iter().map(|r| r.id.clone()).collect::<BTreeSet<_>>() == expected
    );
    let appender = config.ledger_appender(client.clone());
    let mut state = test_app_state(
        &config.supabase_url,
        scratch.join("unused-test-audit.jsonl"),
    )
    .expect("fixture state");
    state.master_key_ring = Arc::new(config.master_key_ring);
    state.supabase_client = client.clone();
    state.ledger_appender = appender.clone();
    state.audit_fallback_store = LocalAuditFallbackStore::new(scratch.join("fixture-audit.jsonl"));
    state.audit_recorder = Arc::new(AuditRecorder::new(
        SupabaseAuditAppender::new(client.clone()),
        state.audit_fallback_store.clone(),
    ));
    state.incident_recorder = Arc::new(IncidentRecorder::new(client.clone(), appender, "none"));
    state.incident_dispatcher = None;
    state.siem_forwarding = Arc::new(SiemForwardingService::new(
        SiemForwarder::new(
            AnySiemSink::InMemory(InMemorySiemSink::new()),
            LocalSiemFallbackBuffer::new(scratch.join("fixture-siem.jsonl")),
        ),
        state.audit_recorder.clone(),
        state.readiness_state.clone(),
    ));
    let mut scheduler = test_scheduler_config(scratch.join("archive"), None, None);
    scheduler.envelope_migration_batch_size = 1;
    scheduler.envelope_migration_max_batches = 3;
    scheduler.restore_test_sample_limit = 10;
    init_server_scope().expect("new disposable scope");
    // Explicit historical synthetic slots, not scheduling or clock
    // manipulation. Deliberately omit terminal RPC to model held successful
    // runs. The full real business body, signed receipt and ACK still execute.
    for (name, slot_text) in [
        (
            ScheduledJobName::DailyEnvelopeLazyMigration,
            "2026-04-08T04:00:00Z",
        ),
        (
            ScheduledJobName::QuarterlyRestoreDrillReminder,
            "2026-04-01T05:00:00Z",
        ),
    ] {
        let spec = *SCHEDULED_JOB_SPECS
            .iter()
            .find(|s| s.name == name)
            .expect("job spec");
        assert!(!spec.catch_up);
        let slot = OffsetDateTime::parse(slot_text, &Rfc3339).expect("synthetic slot");
        let scope_owner = server_owner(name.as_str(), slot)
            .expect("scope owner")
            .expect("scope");
        let lease = client
            .acquire_scheduler_lock(name.as_str(), scope_owner, slot, 3600)
            .await
            .expect("claim")
            .expect("fresh synthetic run");
        let started = SourceEventAt::now_utc().expect("start time");
        record_scheduler_started(&state, spec, lease, &started)
            .await
            .expect("start audit");
        let summary = run_job_body_for_lease(&state, &scheduler, spec, slot, Some(lease))
            .await
            .expect("synthetic business body");
        match name {
            ScheduledJobName::DailyEnvelopeLazyMigration => {
                let proof = summary
                    .migration_context
                    .as_ref()
                    .expect("linked migration body proof");
                assert!(
                    proof.reference.batch_count == 3
                        && proof.reference.selected_count == 3
                        && proof.reference.success_count == 3
                        && proof.reference.failure_count == 0
                );
            }
            ScheduledJobName::QuarterlyRestoreDrillReminder => {
                assert!(
                    summary
                        .restore_context
                        .as_ref()
                        .is_some_and(|proof| proof.sample_count == 3)
                );
            }
            _ => unreachable!(),
        }
        assert!(
            client
                .renew_scheduler_lock(name.as_str(), lease, 3600)
                .await
                .expect("renew")
        );
        let completed = SourceEventAt::now_utc().expect("completion time");
        record_scheduler_completed(&state, spec, Some(lease), &started, &completed, &summary)
            .await
            .expect("signed completion");
        assert!(
            client
                .release_scheduler_lock(name.as_str(), lease)
                .await
                .expect("release")
        );
    }
    // The fixture process exits before the real CLI obtains the scope.
}

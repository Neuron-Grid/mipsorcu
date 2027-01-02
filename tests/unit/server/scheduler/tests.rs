use crate::timestamping::TimestampingService;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use time::{Date, Time};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::jobs::{
    fetch_signed_digest, map_envelope_migration_error, persist_timestamping_token_to_archive,
    run_job_body_for_slot, run_monthly_timestamping_obtain_job,
};
use super::*;
use crate::archive::{AnyArchiveBackend, LocalFileArchiveBackend};
use crate::audit::{AuditRecorder, LocalAuditFallbackStore};
use crate::auth::{Jwk, Jwks, JwtVerifier, JwtVerifierConfig};
use crate::crypto::MasterKeyRing;
use crate::incident::{
    AnyNotificationSink, DummyNotificationSink, IncidentDetector, IncidentDispatcher,
    IncidentRecorder,
};
use crate::ledger::{
    DigestHash, LEDGER_ED25519_SECRET_KEY_LENGTH, LedgerHash, LedgerSequenceNo, LedgerSignature,
    LedgerSignatureKeyVersion, LedgerSigningKey, MonthlyDigestPeriod, SignedMonthlyDigest,
    build_monthly_digest_canonical_form,
};
use crate::server::ledger_appender::LedgerAppender;
use crate::server::siem_forwarding::SiemForwardingService;
use crate::server::state::{AppState, ReadinessState};
use crate::server::supabase::{SupabaseAuditAppender, SupabaseClient};
use crate::siem::{AnySiemSink, InMemorySiemSink, LocalSiemFallbackBuffer, SiemForwarder};
use crate::timestamping::{
    AnyTimestampingProvider, InMemoryTimestampingService, TimestampingToken,
};
use crate::types::{
    AliasEncryptionKey, AliasFingerprintKey, KeyVersion, MASTER_KEY_LENGTH, MasterKey,
    SourceEventAt,
};

const JWT_ISSUER: &str = "issuer";
const JWT_AUDIENCE: &str = "audience";

fn dt(year: i32, month: Month, day: u8, hour: u8) -> OffsetDateTime {
    let date = Date::from_calendar_date(year, month, day).expect("valid test date");
    let time = Time::from_hms(hour, 0, 0).expect("valid test time");
    date.with_time(time).assume_utc()
}

pub(super) fn unique_temp_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after UNIX_EPOCH for tests")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "mipsorcu-scheduler-{label}-{}-{nanos}",
        std::process::id()
    ))
}

fn token_path(base_dir: &Path, period: &MonthlyDigestPeriod) -> PathBuf {
    base_dir
        .join("timestamping")
        .join(period.as_str())
        .join("token.tsr")
}

pub(super) fn test_scheduler_config(
    local_archive_dir: PathBuf,
    archive_backend: Option<Arc<AnyArchiveBackend>>,
    timestamping_provider: Option<Arc<AnyTimestampingProvider>>,
) -> SchedulerConfig {
    SchedulerConfig {
        startup_delay: Duration::from_secs(0),
        poll_interval: Duration::from_secs(60),
        monthly_day: 1,
        monthly_hour_utc: 4,
        quarterly_hour_utc: 5,
        daily_hour_utc: 4,
        envelope_migration_batch_size: 100,
        envelope_migration_max_batches: 1,
        restore_test_sample_limit: 10,
        local_archive_dir,
        archive_backend,
        timestamping_provider,
    }
}

fn test_period() -> MonthlyDigestPeriod {
    MonthlyDigestPeriod::parse("2026-05").expect("valid test period")
}

fn test_token() -> TimestampingToken {
    TimestampingToken::new(b"DUMMY-TST-V1:scheduler-regression".to_vec())
        .expect("valid non-empty timestamping token")
}

fn sample_master_key() -> MasterKey {
    MasterKey::from_bytes([11u8; MASTER_KEY_LENGTH])
}

fn test_signed_monthly_digest() -> SignedMonthlyDigest {
    let period = test_period();
    let start_hash = LedgerHash::from_bytes(&[0xaa; 32]).expect("valid hash");
    let end_hash = LedgerHash::from_bytes(&[0xbb; 32]).expect("valid hash");
    let generated_at = SourceEventAt::parse("2026-06-01T00:00:00Z").expect("valid timestamp");
    let key_version = LedgerSignatureKeyVersion::new(1).expect("valid key version");
    let start_seq = LedgerSequenceNo::new(1).expect("valid seq");
    let end_seq = LedgerSequenceNo::new(42).expect("valid seq");

    let canonical_bytes = build_monthly_digest_canonical_form(
        &period,
        start_seq,
        end_seq,
        start_hash,
        end_hash,
        42,
        &generated_at,
        key_version,
    )
    .expect("canonical form build must succeed");

    let digest_hash = DigestHash::from_canonical_bytes(&canonical_bytes);
    let sbc_signature = LedgerSignature::from_bytes(&[0u8; 64]).expect("valid signature");

    SignedMonthlyDigest {
        period,
        start_sequence_no: start_seq,
        end_sequence_no: end_seq,
        start_entry_hash: start_hash,
        end_entry_hash: end_hash,
        entry_count: 42,
        digest_generated_at: generated_at,
        signature_key_version: key_version,
        canonical_bytes,
        digest_hash,
        sbc_signature,
    }
}

struct DigestFetchFixture {
    period: MonthlyDigestPeriod,
    start_hash: LedgerHash,
    end_hash: LedgerHash,
    generated_at: SourceEventAt,
    key_version: LedgerSignatureKeyVersion,
    start_sequence_no: LedgerSequenceNo,
    end_sequence_no: LedgerSequenceNo,
    entry_count: u64,
    digest_hash_hex: String,
    sbc_signature_hex: String,
    public_key_hex: String,
}

fn digest_fetch_fixture() -> DigestFetchFixture {
    let period = test_period();
    let start_hash = LedgerHash::from_bytes(&[0xaa; 32]).expect("valid hash");
    let end_hash = LedgerHash::from_bytes(&[0xbb; 32]).expect("valid hash");
    let generated_at = SourceEventAt::parse("2026-06-01T00:00:00Z").expect("valid timestamp");
    let key_version = LedgerSignatureKeyVersion::new(1).expect("valid key version");
    let start_sequence_no = LedgerSequenceNo::new(1).expect("valid seq");
    let end_sequence_no = LedgerSequenceNo::new(42).expect("valid seq");
    let entry_count = 42;
    let signing_key = LedgerSigningKey::from_secret_key_bytes(
        key_version,
        &[9u8; LEDGER_ED25519_SECRET_KEY_LENGTH],
    )
    .expect("valid signing key");

    let canonical_bytes = build_monthly_digest_canonical_form(
        &period,
        start_sequence_no,
        end_sequence_no,
        start_hash,
        end_hash,
        entry_count,
        &generated_at,
        key_version,
    )
    .expect("canonical form build must succeed");
    let digest_hash_hex = DigestHash::from_canonical_bytes(&canonical_bytes).to_hex();
    let sbc_signature = signing_key
        .sign_raw_bytes(key_version, canonical_bytes.as_bytes())
        .expect("digest signing must succeed");
    let public_key_hex = format!(
        "\\x{}",
        hex::encode(signing_key.verification_key().as_bytes())
    );

    DigestFetchFixture {
        period,
        start_hash,
        end_hash,
        generated_at,
        key_version,
        start_sequence_no,
        end_sequence_no,
        entry_count,
        digest_hash_hex,
        sbc_signature_hex: sbc_signature.to_lower_hex(),
        public_key_hex,
    }
}

fn digest_fetch_body(fixture: &DigestFetchFixture) -> Value {
    json!([{
        "start_sequence_no": fixture.start_sequence_no.get(),
        "end_sequence_no": fixture.end_sequence_no.get(),
        "stored_entry_count": fixture.entry_count,
        "stored_digest_hash": fixture.digest_hash_hex,
        "target_year_month": fixture.period.as_str(),
        "digest_generated_at": fixture.generated_at.as_str(),
        "signature": format!("\\x{}", "11".repeat(64)),
        "sbc_signature": fixture.sbc_signature_hex,
        "signature_key_version": fixture.key_version.get(),
        "public_key": fixture.public_key_hex,
        "start_entry_hash": fixture.start_hash.to_bytea_hex(),
        "end_entry_hash": fixture.end_hash.to_bytea_hex()
    }])
}

fn digest_fetch_body_with_hash(fixture: &DigestFetchFixture, stored_digest_hash: &str) -> Value {
    let mut body = digest_fetch_body(fixture);
    body[0]["stored_digest_hash"] = Value::String(stored_digest_hash.to_owned());
    body
}

fn digest_fetch_body_with_signature(fixture: &DigestFetchFixture, sbc_signature: &str) -> Value {
    let mut body = digest_fetch_body(fixture);
    body[0]["sbc_signature"] = Value::String(sbc_signature.to_owned());
    body
}

fn digest_fetch_body_without_public_key(fixture: &DigestFetchFixture) -> Value {
    let mut body = digest_fetch_body(fixture);
    body[0]["public_key"] = Value::Null;
    body
}

fn corrupt_signature_hex(signature_hex: &str) -> String {
    let mut corrupted = signature_hex.to_owned();
    let replacement = if signature_hex.starts_with("00") {
        "01"
    } else {
        "00"
    };
    corrupted.replace_range(0..2, replacement);
    corrupted
}

async fn mount_digest_fetch(server: &MockServer, body: Value) {
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_fetch_monthly_digest_for_verification",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

async fn mock_digest_fetch(body: Value) -> MockServer {
    let server = MockServer::start().await;
    mount_digest_fetch(&server, body).await;
    server
}

pub(super) fn test_app_state(
    supabase_url: &str,
    audit_fallback_path: PathBuf,
) -> Result<AppState, Box<dyn std::error::Error>> {
    let http_client = reqwest::Client::builder().no_proxy().build()?;
    let supabase_client = Arc::new(SupabaseClient::new(
        http_client,
        supabase_url.to_owned(),
        "service-role-key",
        "publishable-key",
    ));
    let audit_appender = SupabaseAuditAppender::new(supabase_client.clone());
    let audit_fallback_store = LocalAuditFallbackStore::new(audit_fallback_path);
    let audit_recorder = Arc::new(AuditRecorder::new(
        audit_appender,
        audit_fallback_store.clone(),
    ));
    let ledger_signing_key = LedgerSigningKey::from_secret_key_bytes(
        LedgerSignatureKeyVersion::new(1)?,
        &[9u8; LEDGER_ED25519_SECRET_KEY_LENGTH],
    )?;
    let ledger_appender = Arc::new(LedgerAppender::new(
        supabase_client.clone(),
        ledger_signing_key,
    ));
    let notification_sink = AnyNotificationSink::Dummy(DummyNotificationSink::new());
    let incident_recorder = Arc::new(IncidentRecorder::new(
        supabase_client.clone(),
        ledger_appender.clone(),
        "dummy",
    ));
    let incident_dispatcher = Arc::new(IncidentDispatcher::new(
        Arc::new(notification_sink),
        audit_recorder.clone(),
    ));
    let readiness_state = ReadinessState::new();
    let siem_forwarding = Arc::new(SiemForwardingService::new(
        SiemForwarder::new(
            AnySiemSink::InMemory(InMemorySiemSink::new()),
            LocalSiemFallbackBuffer::new(unique_temp_path("siem-buffer")),
        ),
        audit_recorder.clone(),
        readiness_state.clone(),
    ));
    let jwt_verifier = JwtVerifier::new(
        JwtVerifierConfig::new(JWT_ISSUER, JWT_AUDIENCE)?,
        Jwks::new(vec![Jwk::new(
            "RSA",
            "test-key",
            Some("RS256".to_owned()),
            Some("sig".to_owned()),
            "abc",
            "AQAB",
        )])?,
    );

    Ok(AppState {
        master_key_ring: Arc::new(MasterKeyRing::single(
            KeyVersion::new(1)?,
            sample_master_key(),
        )?),
        alias_encryption_key: Arc::new(AliasEncryptionKey::from_bytes([11u8; MASTER_KEY_LENGTH])),
        alias_encryption_key_version: KeyVersion::new(1)?,
        alias_fingerprint_key: Arc::new(AliasFingerprintKey::from_bytes([12u8; MASTER_KEY_LENGTH])),
        alias_fingerprint_key_version: KeyVersion::new(1)?,
        jwt_verifier: Arc::new(jwt_verifier),
        supabase_client,
        audit_recorder,
        ledger_appender,
        incident_recorder,
        incident_dispatcher: Some(incident_dispatcher),
        incident_detector: IncidentDetector::new(),
        siem_forwarding,
        audit_fallback_store,
        readiness_state,
        health_readiness_poll_interval: Duration::from_secs(30),
        siem_long_failure_threshold: Duration::from_secs(900),
        http_handler_timeout: Duration::from_secs(75),
        http_rate_limit_requests: 300,
        http_rate_limit_window: Duration::from_secs(60),
        scheduler_status: SchedulerStatusState::default(),
    })
}

pub(super) async fn mock_scheduler_with_digest() -> MockServer {
    let server = mock_scheduler_supabase().await;
    mount_digest_fetch(&server, digest_fetch_body(&digest_fetch_fixture())).await;
    server
}

async fn mock_scheduler_supabase() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "last_sequence_no": 0,
            "last_entry_hash": "\\x0000000000000000000000000000000000000000000000000000000000000000"
        }])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_append_ledger_entry"))
        .respond_with(|request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).expect("signed append request");
            ResponseTemplate::new(200).set_body_json(json!([{
                "ledger_entry_id": body["p_ledger_entry_id"],
                "sequence_no": body["p_sequence_no"],
                "entry_hash": body["p_entry_hash"],
                "chain_last_sequence_no": body["p_sequence_no"],
                "chain_last_entry_hash": body["p_entry_hash"],
                "replayed": false,
            }]))
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_append_audit_event"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_append_audit_event_with_ledger"))
        .respond_with(|request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).expect("signed append request");
            ResponseTemplate::new(200).set_body_json(json!([{
                "ledger_entry_id": body["p_ledger_entry_id"],
                "sequence_no": body["p_sequence_no"],
                "entry_hash": body["p_entry_hash"],
                "chain_last_sequence_no": body["p_sequence_no"],
                "chain_last_entry_hash": body["p_entry_hash"],
                "replayed": false,
            }]))
        })
        .mount(&server)
        .await;
    server
}

#[test]
fn monthly_due_respects_day_and_hour() {
    assert!(monthly_due(dt(2026, Month::June, 1, 3), 1, 3));
    assert!(monthly_due(dt(2026, Month::June, 1, 4), 1, 3));
    assert!(!monthly_due(dt(2026, Month::June, 1, 2), 1, 3));
    assert!(!monthly_due(dt(2026, Month::June, 2, 3), 1, 3));
}

#[test]
fn quarterly_due_only_runs_on_quarter_boundary_months() {
    assert!(quarterly_due(dt(2026, Month::April, 1, 4), 1, 4));
    assert!(!quarterly_due(dt(2026, Month::May, 1, 4), 1, 4));
    assert!(!quarterly_due(dt(2026, Month::April, 1, 3), 1, 4));
}

#[test]
fn daily_due_respects_hour_boundary() {
    assert!(!daily_due(dt(2026, Month::June, 1, 3), 4));
    assert!(daily_due(dt(2026, Month::June, 1, 4), 4));
    assert!(daily_due(dt(2026, Month::June, 1, 5), 4));
    assert!(daily_due(dt(2026, Month::June, 1, 23), 4));
}

#[test]
fn daily_period_key_encodes_year_month_day() {
    assert_eq!(daily_period_key(dt(2026, Month::June, 1, 4)), "2026-06-01");
    assert_eq!(
        daily_period_key(dt(2025, Month::December, 31, 23)),
        "2025-12-31"
    );
}

#[test]
fn scheduled_job_name_includes_new_v02_jobs() {
    assert_eq!(
        ScheduledJobName::MonthlyTimestampingObtain.as_str(),
        "monthly_timestamping_obtain"
    );
    assert_eq!(
        ScheduledJobName::DailyEnvelopeLazyMigration.as_str(),
        "daily_envelope_lazy_migration"
    );
    assert_eq!(
        ScheduledJobName::SiemBufferFlush.as_str(),
        "siem_buffer_flush"
    );
}

#[test]
fn map_envelope_migration_error_classifies_retryable_conflict() {
    use crate::server::key_rotation::KeyRotationCliError;
    use crate::server::supabase::SupabaseRpcError;

    // 1340 abort 契約の 40001 retryable conflict は専用 error_code に分類し、
    // 汎用 Supabase 失敗 (`envelope_migration_supabase_failed`) と区別する。
    assert_eq!(
        map_envelope_migration_error(&KeyRotationCliError::EnvelopeMigrationConflict),
        "envelope_migration_conflict_retryable"
    );
    assert_ne!(
        map_envelope_migration_error(&KeyRotationCliError::EnvelopeMigrationConflict),
        map_envelope_migration_error(&KeyRotationCliError::Supabase(
            SupabaseRpcError::EmptyResult
        ))
    );

    // 残りのバリアントのマッピングも回帰固定する（網羅性の担保）。
    assert_eq!(
        map_envelope_migration_error(&KeyRotationCliError::Supabase(
            SupabaseRpcError::EmptyResult
        )),
        "envelope_migration_supabase_failed"
    );
    assert_eq!(
        map_envelope_migration_error(&KeyRotationCliError::Config("boom".to_owned())),
        "envelope_migration_config_invalid"
    );
    assert_eq!(
        map_envelope_migration_error(&KeyRotationCliError::Audit("boom".to_owned())),
        "envelope_migration_audit_failed"
    );
    assert_eq!(
        map_envelope_migration_error(&KeyRotationCliError::Crypto("boom".to_owned())),
        "envelope_migration_crypto_failed"
    );
    assert_eq!(
        map_envelope_migration_error(&KeyRotationCliError::Usage("boom".to_owned())),
        "envelope_migration_failed"
    );
}

#[test]
fn scheduled_job_specs_use_task_12_cron_and_timeouts() {
    let specs = SCHEDULED_JOB_SPECS
        .iter()
        .map(|spec| (spec.name.as_str(), spec.cron, spec.timeout.as_secs()))
        .collect::<Vec<_>>();

    assert_eq!(
        specs,
        vec![
            ("monthly_hash_chain_verify", "0 0 2 1 * *", 30 * 60),
            ("monthly_signature_verify", "0 30 2 1 * *", 30 * 60),
            ("monthly_digest_generate", "0 0 3 1 * *", 30 * 60),
            ("monthly_archive_upload", "0 30 3 1 * *", 30 * 60),
            ("monthly_timestamping_obtain", "0 0 4 1 * *", 30 * 60),
            ("daily_envelope_lazy_migration", "0 0 4 * * *", 2 * 60 * 60),
            (
                "quarterly_restore_drill_reminder",
                "0 0 5 1 1,4,7,10 *",
                30 * 60
            ),
            (
                "quarterly_signing_key_review_reminder",
                "0 10 5 1 1,4,7,10 *",
                5 * 60
            ),
            (
                "quarterly_auditor_privilege_review_reminder",
                "0 20 5 1 1,4,7,10 *",
                5 * 60
            ),
            ("siem_buffer_flush", "0 */5 * * * *", 2 * 60),
        ]
    );
}

#[tokio::test]
async fn fetch_signed_digest_accepts_verified_materials() {
    let fixture = digest_fetch_fixture();
    let server = mock_digest_fetch(digest_fetch_body(&fixture)).await;
    let client = SupabaseClient::new(
        reqwest::Client::new(),
        server.uri(),
        "service-role-key",
        "publishable-key",
    );

    let digest = fetch_signed_digest(&client, &fixture.period)
        .await
        .expect("valid digest materials should be accepted");

    assert_eq!(digest.period.as_str(), fixture.period.as_str());
    assert_eq!(digest.digest_hash.to_hex(), fixture.digest_hash_hex);
    assert_eq!(
        digest.sbc_signature.to_lower_hex(),
        fixture.sbc_signature_hex
    );
}

#[tokio::test]
async fn fetch_signed_digest_rejects_stored_hash_mismatch() {
    let fixture = digest_fetch_fixture();
    let server = mock_digest_fetch(digest_fetch_body_with_hash(&fixture, &"00".repeat(32))).await;
    let client = SupabaseClient::new(
        reqwest::Client::new(),
        server.uri(),
        "service-role-key",
        "publishable-key",
    );

    let result = fetch_signed_digest(&client, &fixture.period).await;

    assert!(matches!(result, Err("monthly_digest_hash_mismatch")));
}

#[tokio::test]
async fn fetch_signed_digest_rejects_invalid_sbc_signature() {
    let fixture = digest_fetch_fixture();
    let corrupted_signature = corrupt_signature_hex(&fixture.sbc_signature_hex);
    let server = mock_digest_fetch(digest_fetch_body_with_signature(
        &fixture,
        &corrupted_signature,
    ))
    .await;
    let client = SupabaseClient::new(
        reqwest::Client::new(),
        server.uri(),
        "service-role-key",
        "publishable-key",
    );

    let result = fetch_signed_digest(&client, &fixture.period).await;

    assert!(matches!(result, Err("monthly_digest_signature_invalid")));
}

#[tokio::test]
async fn fetch_signed_digest_rejects_missing_public_key() {
    let fixture = digest_fetch_fixture();
    let server = mock_digest_fetch(digest_fetch_body_without_public_key(&fixture)).await;
    let client = SupabaseClient::new(
        reqwest::Client::new(),
        server.uri(),
        "service-role-key",
        "publishable-key",
    );

    let result = fetch_signed_digest(&client, &fixture.period).await;

    assert!(matches!(
        result,
        Err("monthly_digest_unknown_signature_key")
    ));
}

#[tokio::test]
async fn fetch_signed_digest_invalid_hash_prevents_timestamping_externalization()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = digest_fetch_fixture();
    let server = mock_digest_fetch(digest_fetch_body_with_hash(&fixture, &"00".repeat(32))).await;
    let state = test_app_state(
        &server.uri(),
        unique_temp_path("invalid-digest-timestamp-audit"),
    )?;
    let local_archive_dir = unique_temp_path("invalid-digest-token-archive");
    let config = test_scheduler_config(
        local_archive_dir.clone(),
        None,
        Some(Arc::new(AnyTimestampingProvider::LocalDummy(
            InMemoryTimestampingService::new(),
        ))),
    );
    let spec = SCHEDULED_JOB_SPECS
        .iter()
        .copied()
        .find(|spec| spec.name == ScheduledJobName::MonthlyTimestampingObtain)
        .expect("timestamping spec exists");

    let result = run_job_body_for_slot(&state, &config, spec, dt(2026, Month::June, 1, 3)).await;

    assert!(matches!(result, Err("monthly_digest_hash_mismatch")));
    assert!(
        !local_archive_dir.try_exists()?,
        "timestamping token archive must not be created for unverified digest"
    );
    Ok(())
}

#[tokio::test]
async fn fetch_signed_digest_invalid_hash_prevents_archive_externalization()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = digest_fetch_fixture();
    let server = mock_digest_fetch(digest_fetch_body_with_hash(&fixture, &"00".repeat(32))).await;
    let state = test_app_state(
        &server.uri(),
        unique_temp_path("invalid-digest-archive-audit"),
    )?;
    let archive_dir = unique_temp_path("invalid-digest-archive-backend");
    let archive_backend =
        AnyArchiveBackend::LocalFile(LocalFileArchiveBackend::new(archive_dir.clone()));
    let config = test_scheduler_config(
        unique_temp_path("invalid-digest-archive-local-fallback"),
        Some(Arc::new(archive_backend)),
        None,
    );
    let spec = SCHEDULED_JOB_SPECS
        .iter()
        .copied()
        .find(|spec| spec.name == ScheduledJobName::MonthlyArchiveUpload)
        .expect("archive spec exists");

    let result = run_job_body_for_slot(&state, &config, spec, dt(2026, Month::June, 1, 3)).await;

    assert!(matches!(result, Err("monthly_digest_hash_mismatch")));
    assert!(
        !archive_dir.try_exists()?,
        "archive backend must not be created for unverified digest"
    );
    Ok(())
}

#[test]
fn scheduler_runtime_state_assigns_distinct_locks_for_new_jobs() {
    let runtime_state = SchedulerRuntimeState::new();
    let timestamping_lock_ptr = std::ptr::from_ref::<JobLock>(
        runtime_state.lock_for(ScheduledJobName::MonthlyTimestampingObtain),
    );
    let envelope_lock_ptr = std::ptr::from_ref::<JobLock>(
        runtime_state.lock_for(ScheduledJobName::DailyEnvelopeLazyMigration),
    );
    let archive_lock_ptr = std::ptr::from_ref::<JobLock>(
        runtime_state.lock_for(ScheduledJobName::MonthlyArchiveUpload),
    );
    let siem_flush_lock_ptr =
        std::ptr::from_ref::<JobLock>(runtime_state.lock_for(ScheduledJobName::SiemBufferFlush));
    assert_ne!(timestamping_lock_ptr, envelope_lock_ptr);
    assert_ne!(timestamping_lock_ptr, archive_lock_ptr);
    assert_ne!(envelope_lock_ptr, archive_lock_ptr);
    assert_ne!(siem_flush_lock_ptr, archive_lock_ptr);
    assert_ne!(siem_flush_lock_ptr, envelope_lock_ptr);
}

#[test]
fn siem_buffer_flush_long_failure_incident_uses_scheduler_source() {
    let input = crate::server::incident::siem_long_failure_incident_input("siem_buffer_flush");

    assert_eq!(
        input.incident_type,
        crate::incident::IncidentType::SiemLongFailure
    );
    assert_eq!(input.detection_source, "siem_buffer_flush");
    assert_eq!(input.dedupe_key, "siem-long-failure");
    assert_eq!(input.error_code, "siem_long_outage");
}

#[tokio::test]
async fn archive_backend_none_persists_timestamping_token_to_local_file()
-> Result<(), Box<dyn std::error::Error>> {
    let local_archive_dir = unique_temp_path("local-token-fallback");
    let config = test_scheduler_config(local_archive_dir.clone(), None, None);
    let period = test_period();
    let token = test_token();

    persist_timestamping_token_to_archive(&config, &period, &token)
        .await
        .map_err(std::io::Error::other)?;

    let stored = fs::read(token_path(&local_archive_dir, &period))?;
    assert_eq!(stored, token.as_bytes());
    Ok(())
}

#[tokio::test]
async fn configured_archive_backend_takes_precedence_over_local_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    let configured_archive_dir = unique_temp_path("configured-token-archive");
    let fallback_archive_dir = unique_temp_path("fallback-token-archive");
    let archive_backend =
        AnyArchiveBackend::LocalFile(LocalFileArchiveBackend::new(configured_archive_dir.clone()));
    let config = test_scheduler_config(
        fallback_archive_dir.clone(),
        Some(Arc::new(archive_backend)),
        None,
    );
    let period = test_period();
    let token = test_token();

    persist_timestamping_token_to_archive(&config, &period, &token)
        .await
        .map_err(std::io::Error::other)?;

    let configured_stored = fs::read(token_path(&configured_archive_dir, &period))?;
    assert_eq!(configured_stored, token.as_bytes());
    assert!(
        !token_path(&fallback_archive_dir, &period).try_exists()?,
        "fallback local archive must not be used when archive_backend is configured"
    );
    Ok(())
}

#[tokio::test]
async fn local_fallback_persist_error_is_not_silent_success()
-> Result<(), Box<dyn std::error::Error>> {
    let parent = unique_temp_path("local-token-fallback-parent");
    fs::create_dir_all(&parent)?;
    let local_archive_file = parent.join("archive-file");
    fs::write(&local_archive_file, b"not a directory")?;
    let config = test_scheduler_config(local_archive_file, None, None);
    let period = test_period();
    let token = test_token();

    let result = persist_timestamping_token_to_archive(&config, &period, &token).await;

    assert_eq!(result, Err("timestamping_token_archive_persist_failed"));
    Ok(())
}

#[tokio::test]
async fn monthly_timestamping_job_with_no_archive_backend_persists_token_to_local_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    let supabase = mock_scheduler_supabase().await;
    let state = test_app_state(&supabase.uri(), unique_temp_path("job-audit-fallback"))?;
    let local_archive_dir = unique_temp_path("job-token-fallback");
    let config = test_scheduler_config(
        local_archive_dir.clone(),
        None,
        Some(Arc::new(AnyTimestampingProvider::LocalDummy(
            InMemoryTimestampingService::new(),
        ))),
    );
    let signed_digest = test_signed_monthly_digest();
    let period = signed_digest.period.clone();

    let token = run_monthly_timestamping_obtain_job(&state, &config, signed_digest)
        .await
        .map_err(std::io::Error::other)?;

    let stored = fs::read(token_path(&local_archive_dir, &period))?;
    assert_eq!(stored, token.as_bytes());
    Ok(())
}

#[tokio::test]
async fn timestamping_restart_reuses_verified_token_and_rejects_changed_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let supabase = mock_scheduler_supabase().await;
    let state = test_app_state(&supabase.uri(), unique_temp_path("job-restart-audit"))?;
    let archive = unique_temp_path("job-restart");
    let digest = test_signed_monthly_digest();
    let period = digest.period.clone();
    let service = Arc::new(AnyTimestampingProvider::LocalDummy(
        InMemoryTimestampingService::new(),
    ));
    let config = test_scheduler_config(archive.clone(), None, Some(service.clone()));
    let token = InMemoryTimestampingService::new()
        .request_timestamp(&digest.digest_hash)
        .await?;
    persist_timestamping_token_to_archive(&config, &period, &token)
        .await
        .map_err(std::io::Error::other)?;
    let resumed = run_monthly_timestamping_obtain_job(&state, &config, digest.clone())
        .await
        .map_err(std::io::Error::other)?;
    assert_eq!(token, resumed);
    fs::write(token_path(&archive, &period), b"invalid")?;
    assert_eq!(
        run_monthly_timestamping_obtain_job(&state, &config, digest).await,
        Err("digest_timestamping_stored_token_invalid")
    );
    let AnyTimestampingProvider::LocalDummy(provider) = service.as_ref() else {
        unreachable!()
    };
    assert_eq!(provider.issued_count(), 0);
    Ok(())
}

#[tokio::test]
async fn timestamping_resumes_after_atomic_db_recording_failure_without_issuing_again()
-> Result<(), Box<dyn std::error::Error>> {
    let server = mock_scheduler_supabase().await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_append_audit_event_with_ledger"))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(json!({"message": "invalid_rpc_input"})),
        )
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    let state = test_app_state(&server.uri(), unique_temp_path("job-db-retry-audit"))?;
    let archive = unique_temp_path("job-db-retry");
    let digest = test_signed_monthly_digest();
    let period = digest.period.clone();
    let service = Arc::new(AnyTimestampingProvider::LocalDummy(
        InMemoryTimestampingService::new(),
    ));
    let config = test_scheduler_config(archive.clone(), None, Some(service.clone()));
    assert_eq!(
        run_monthly_timestamping_obtain_job(&state, &config, digest.clone()).await,
        Err("monthly_timestamping_success_audit_failed")
    );
    let stored = fs::read(token_path(&archive, &period))?;
    let recovered = run_monthly_timestamping_obtain_job(&state, &config, digest)
        .await
        .map_err(std::io::Error::other)?;
    assert_eq!(recovered.as_bytes(), stored.as_slice());
    assert_eq!(fs::read(token_path(&archive, &period))?, stored);
    let AnyTimestampingProvider::LocalDummy(provider) = service.as_ref() else {
        unreachable!()
    };
    assert_eq!(provider.issued_count(), 1);
    let requests = server.received_requests().await.expect("captured requests");
    let commits: Vec<Value> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("rpc_append_audit_event_with_ledger"))
        .map(|r| serde_json::from_slice(&r.body).expect("JSON body"))
        .collect();
    assert_eq!(commits.len(), 2);
    assert_eq!(commits[0]["p_payload"], commits[1]["p_payload"]);
    assert_eq!(
        commits[1]["p_payload"]["timestamp_token_hash"],
        crate::timestamping::TimestampingTokenHash::from_token(&recovered).to_hex()
    );
    fs::remove_dir_all(archive)?;
    Ok(())
}

#[tokio::test]
async fn monthly_timestamping_job_archive_persist_error_is_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let supabase = mock_scheduler_supabase().await;
    let state = test_app_state(&supabase.uri(), unique_temp_path("job-persist-fail-audit"))?;
    let parent = unique_temp_path("job-persist-fail-parent");
    fs::create_dir_all(&parent)?;
    let local_archive_file = parent.join("archive-file");
    fs::write(&local_archive_file, b"not a directory")?;
    let config = test_scheduler_config(
        local_archive_file,
        None,
        Some(Arc::new(AnyTimestampingProvider::LocalDummy(
            InMemoryTimestampingService::new(),
        ))),
    );

    let result =
        run_monthly_timestamping_obtain_job(&state, &config, test_signed_monthly_digest()).await;

    assert_eq!(result, Err("timestamping_token_archive_persist_failed"));
    Ok(())
}

#[tokio::test]
async fn run_once_per_period_marks_new_jobs_distinctly() {
    let mut runtime_state = SchedulerRuntimeState::new();
    let timestamping_key = JobRunKey {
        job_name: ScheduledJobName::MonthlyTimestampingObtain,
        period_key: "2026-05".to_owned(),
    };
    let envelope_key = JobRunKey {
        job_name: ScheduledJobName::DailyEnvelopeLazyMigration,
        period_key: "2026-05-29".to_owned(),
    };

    let first = run_once_per_period(&mut runtime_state, timestamping_key.clone(), async {
        Ok::<_, &str>("ok")
    })
    .await;
    let second = run_once_per_period(&mut runtime_state, envelope_key.clone(), async {
        Ok::<_, &str>("ok")
    })
    .await;
    let third = run_once_per_period(&mut runtime_state, timestamping_key.clone(), async {
        Ok::<_, &str>("ok")
    })
    .await;

    assert_eq!(first, Ok(Some("ok")));
    assert_eq!(second, Ok(Some("ok")));
    assert_eq!(third, Ok(None));
    assert!(runtime_state.completed.contains(&timestamping_key));
    assert!(runtime_state.completed.contains(&envelope_key));
}

#[test]
fn previous_month_period_wraps_year() {
    assert_eq!(
        previous_month_period(dt(2026, Month::June, 1, 3))
            .unwrap()
            .as_str(),
        "2026-05"
    );
    assert_eq!(
        previous_month_period(dt(2026, Month::January, 1, 3))
            .unwrap()
            .as_str(),
        "2025-12"
    );
}

#[test]
fn job_lock_prevents_reentry_until_guard_drops() {
    let lock = JobLock::new();
    let first = lock.try_enter();
    assert!(first.is_some());
    assert!(lock.try_enter().is_none());
    drop(first);
    assert!(lock.try_enter().is_some());
}

#[tokio::test]
async fn run_once_per_period_does_not_complete_failed_job() {
    let mut runtime_state = SchedulerRuntimeState::new();
    let key = JobRunKey {
        job_name: ScheduledJobName::MonthlyDigestGenerate,
        period_key: "2026-05".to_owned(),
    };

    let result = run_once_per_period(&mut runtime_state, key.clone(), async {
        Err::<(), _>("synthetic_failure")
    })
    .await;

    assert_eq!(result, Err("synthetic_failure"));
    assert!(!runtime_state.completed.contains(&key));
}

#[tokio::test]
async fn run_once_per_period_returns_none_for_completed_job() {
    let mut runtime_state = SchedulerRuntimeState::new();
    let key = JobRunKey {
        job_name: ScheduledJobName::MonthlyArchiveUpload,
        period_key: "2026-05".to_owned(),
    };

    let first =
        run_once_per_period(&mut runtime_state, key.clone(), async { Ok::<_, &str>(7) }).await;
    let second = run_once_per_period(&mut runtime_state, key, async { Ok::<_, &str>(11) }).await;

    assert_eq!(first, Ok(Some(7)));
    assert_eq!(second, Ok(None));
}

async fn assert_stored_digest_range_externalization(
    case: &str,
    timestamp: bool,
    valid: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = digest_fetch_fixture();
    match case {
        "reversed" => {
            fixture.start_sequence_no = LedgerSequenceNo::new(43)?;
            fixture.entry_count = 2;
        }
        "over_span" => fixture.entry_count = 43,
        "one_distinct" => fixture.entry_count = 1,
        "singleton_hash_mismatch" => {
            fixture.end_sequence_no = fixture.start_sequence_no;
            fixture.entry_count = 1;
        }
        "singleton_overcount" => {
            fixture.end_sequence_no = fixture.start_sequence_no;
            fixture.end_hash = fixture.start_hash;
            fixture.entry_count = 2;
        }
        "singleton_valid" => {
            fixture.end_sequence_no = fixture.start_sequence_no;
            fixture.end_hash = fixture.start_hash;
            fixture.entry_count = 1;
        }
        "gapped_valid" => fixture.entry_count = 3,
        _ => unreachable!("unknown synthetic case"),
    }
    // The synthetic producer really signs these values; do not simulate a
    // signature bypass. The old consumer verifies this exact canonical digest.
    let signing_key = LedgerSigningKey::from_secret_key_bytes(
        fixture.key_version,
        &[9u8; LEDGER_ED25519_SECRET_KEY_LENGTH],
    )?;
    let canonical = build_monthly_digest_canonical_form(
        &fixture.period,
        fixture.start_sequence_no,
        fixture.end_sequence_no,
        fixture.start_hash,
        fixture.end_hash,
        fixture.entry_count,
        &fixture.generated_at,
        fixture.key_version,
    )?;
    fixture.digest_hash_hex = DigestHash::from_canonical_bytes(&canonical).to_hex();
    fixture.sbc_signature_hex = signing_key
        .sign_raw_bytes(fixture.key_version, canonical.as_bytes())?
        .to_lower_hex();

    let server = mock_scheduler_supabase().await;
    mount_digest_fetch(&server, digest_fetch_body(&fixture)).await;
    let root = unique_temp_path("stored-digest-range");
    let state = test_app_state(&server.uri(), root.join("audit.jsonl"))?;
    let archive_dir = root.join("archive");
    let service = Arc::new(AnyTimestampingProvider::LocalDummy(
        InMemoryTimestampingService::new(),
    ));
    let backend = Arc::new(AnyArchiveBackend::LocalFile(LocalFileArchiveBackend::new(
        archive_dir.clone(),
    )));
    let config = test_scheduler_config(
        root.join("unused-local"),
        Some(backend),
        Some(service.clone()),
    );
    let job = if timestamp {
        ScheduledJobName::MonthlyTimestampingObtain
    } else {
        ScheduledJobName::MonthlyArchiveUpload
    };
    let spec = SCHEDULED_JOB_SPECS
        .iter()
        .copied()
        .find(|spec| spec.name == job)
        .expect("scheduler job");
    let result = run_job_body_for_slot(&state, &config, spec, dt(2026, Month::June, 1, 3)).await;

    let token_file = token_path(&archive_dir, &fixture.period);
    let digest_file = archive_dir
        .join("digests")
        .join(fixture.period.as_str())
        .join("digest.json");
    let token_exists = token_file.try_exists()?;
    let archive_exists = digest_file.try_exists()?;
    let archive_root_exists = archive_dir.try_exists()?;
    let AnyTimestampingProvider::LocalDummy(provider) = service.as_ref() else {
        unreachable!()
    };
    let issued = provider.issued_count();
    let requests = server.received_requests().await.expect("captured RPCs");
    let count = |suffix: &str| {
        requests
            .iter()
            .filter(|r| r.url.path().ends_with(suffix))
            .count()
    };
    let fetch = count("/rpc_fetch_monthly_digest_for_verification");
    let head = count("/ledger_chain_state");
    let append = count("/rpc_append_audit_event_with_ledger");
    let error = result.as_ref().err().copied();
    eprintln!(
        "stored range {case} timestamp={timestamp}: accepted={} error={error:?} archive={archive_exists} token={token_exists} issued={issued} fetch={fetch} head={head} append={append}",
        result.is_ok()
    );
    // All directories belong to this synthetic fixture, including on old false success.
    if root.try_exists()? {
        fs::remove_dir_all(&root)?;
    }
    assert_eq!(fetch, 1);
    assert_eq!(count("/rpc_fetch_ledger_range_for_month"), 0);
    if valid {
        assert!(result.is_ok(), "valid signed summary must externalize");
        assert_eq!(token_exists, timestamp);
        assert_eq!(archive_exists, !timestamp);
        assert_eq!(issued, usize::from(timestamp));
        assert_eq!((head, append), (1, 1));
    } else {
        assert_eq!(error, Some("monthly_digest_fetch_failed"));
        assert!(!archive_root_exists);
        assert!(!token_exists && !archive_exists);
        assert_eq!(issued, 0);
        assert_eq!((head, append), (0, 0));
        assert_eq!(requests.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn stored_digest_range_archive_reversed() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("reversed", false, false).await
}

#[tokio::test]
async fn stored_digest_range_timestamp_over_span() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("over_span", true, false).await
}

#[tokio::test]
async fn stored_digest_range_archive_over_span() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("over_span", false, false).await
}

#[tokio::test]
async fn stored_digest_range_archive_one_distinct() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("one_distinct", false, false).await
}

#[tokio::test]
async fn stored_digest_range_timestamp_singleton_hash_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("singleton_hash_mismatch", true, false).await
}

#[tokio::test]
async fn stored_digest_range_archive_singleton_overcount() -> Result<(), Box<dyn std::error::Error>>
{
    assert_stored_digest_range_externalization("singleton_overcount", false, false).await
}

#[tokio::test]
async fn stored_digest_range_timestamp_singleton_valid() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("singleton_valid", true, true).await
}

#[tokio::test]
async fn stored_digest_range_archive_singleton_valid() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("singleton_valid", false, true).await
}

#[tokio::test]
async fn stored_digest_range_timestamp_gapped_valid() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("gapped_valid", true, true).await
}

#[tokio::test]
async fn stored_digest_range_archive_gapped_valid() -> Result<(), Box<dyn std::error::Error>> {
    assert_stored_digest_range_externalization("gapped_valid", false, true).await
}

#[tokio::test]
async fn migration_body_explicit_zero_receipts_is_distinct_from_all_legacy_migrated() {
    let mock = MockServer::start().await;
    let state = test_app_state(&mock.uri(), unique_temp_path("migration-empty-proof")).unwrap();
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_list_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&mock)
        .await;
    Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_envelope_migration_status"))
        .respond_with(ResponseTemplate::new(200).set_body_json([json!({"total_legacy_rows":3,"migratable_legacy_rows":0,"blocked_failure_rows":3,
            "last_run_at":null,"last_batch_size":null,"last_success_count":null,"last_failure_count":null})])).expect(1).mount(&mock).await;
    let identity = crate::types::MigrationRunIdentity::new(
        "2027-01-01T04:00:00Z".into(),
        "11111111-1111-4111-8111-111111111111".into(),
        1,
    )
    .unwrap();
    let outcome =
        crate::server::key_rotation::envelope_migration::run_scheduled_envelope_migration(
            state.supabase_client.clone(),
            state.ledger_appender.clone(),
            state.master_key_ring.clone(),
            100,
            10,
            Some(&identity),
        )
        .await
        .unwrap();
    assert_eq!(outcome.batches_executed, 0);
    assert_eq!(outcome.selected_count, 0);
    assert_eq!(outcome.success_count, 0);
    assert_eq!(outcome.failure_count, 0);
    assert_eq!(outcome.remaining_legacy_rows, 3);
    assert_eq!(outcome.recovery_receipts, Some(vec![]));
    assert_eq!(mock.received_requests().await.unwrap().len(), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn monthly_s3_missing_lease_holds_without_legacy_or_local_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::archive::s3::{S3ArchiveBackendConfig, S3ImmutableArchiveBackend, S3ObjectLockMode};
    let server = mock_scheduler_with_digest().await;
    let storage = MockServer::start().await;
    let config = S3ArchiveBackendConfig::new(
        storage.uri(),
        "us-east-1".into(),
        "archive-test".into(),
        "synthetic-id".into(),
        "synthetic-test-key".into(),
        None,
        S3ObjectLockMode::Compliance,
        30,
    )?;
    let root = unique_temp_path("archive-queue-hold");
    let state = test_app_state(&server.uri(), root.join("audit.jsonl"))?;
    let runtime = test_scheduler_config(
        root.join("local-fallback"),
        Some(Arc::new(AnyArchiveBackend::S3(Box::new(
            S3ImmutableArchiveBackend::new(config, reqwest::Client::new()),
        )))),
        None,
    );
    let spec = SCHEDULED_JOB_SPECS
        .iter()
        .copied()
        .find(|spec| spec.name == ScheduledJobName::MonthlyArchiveUpload)
        .unwrap();
    assert!(matches!(
        run_job_body_for_slot(&state, &runtime, spec, dt(2026, Month::June, 1, 3)).await,
        Err("archive_export_failed")
    ));
    let slot = dt(2026, Month::June, 1, 3);
    // Even a syntactically valid lease without the independent server-held
    // persistent scope (or with an unrelated owner) cannot send.
    let lease = crate::server::supabase::SchedulerLease {
        owner_id: uuid::Uuid::parse_str("00000000-0000-4000-8000-000000000001")?,
        fencing_token: 1,
        scheduled_at: slot,
    };
    assert!(matches!(
        super::jobs::run_job_body_for_lease(&state, &runtime, spec, slot, Some(lease)).await,
        Err("archive_export_failed")
    ));
    assert!(!root.join("local-fallback").exists());
    assert!(storage.received_requests().await.unwrap().is_empty());
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests
            .iter()
            .all(|r| !r.url.path().ends_with("rpc_append_audit_event_with_ledger"))
    );
    assert!(
        requests
            .iter()
            .any(|r| r.url.path().ends_with("rpc_append_audit_event"))
    );
    Ok(())
}

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mipsorcu::{
    ALGORITHM_XCHACHA20_POLY1305, AuditAction, AuditResult, Ciphertext,
    KeyRotationEnvelopeFailedMetadata, KeyRotationEnvelopeMigratedMetadata,
    LEDGER_ED25519_SECRET_KEY_LENGTH, LedgerEntryType, LedgerPayload, LedgerSignatureKeyVersion,
    LedgerSigningKey, MASTER_KEY_LENGTH, MasterKey, Nonce, SecretVersion, SecretVersionId,
    SourceEventAt, WrappedDek, open_v02,
};
use serde::Deserialize;
use serde_json::{Value, json};

const SERVICE_ROLE_KEY: &str = "service-role-key";
const PUBLISHABLE_KEY: &str = "publishable-key";
const V01_FIXTURE_JSON: &str = include_str!("fixtures/v01_envelope/expected.json");
const MASTER_KEY_V1_BYTES: [u8; MASTER_KEY_LENGTH] = [11u8; MASTER_KEY_LENGTH];
const MASTER_KEY_V2_BYTES: [u8; MASTER_KEY_LENGTH] = [12u8; MASTER_KEY_LENGTH];
const LEDGER_SIGNING_KEY_BYTES: [u8; LEDGER_ED25519_SECRET_KEY_LENGTH] =
    [9u8; LEDGER_ED25519_SECRET_KEY_LENGTH];

#[derive(Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    body: Option<Value>,
}

type TestServerHandle = (
    String,
    mpsc::Receiver<CapturedRequest>,
    thread::JoinHandle<std::io::Result<()>>,
);

struct KeyRotationCliRun {
    output: Output,
    temp_dir: PathBuf,
    fallback_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct LegacyEnvelopeFixture {
    secret_id: String,
    owner_user_id: String,
    classification: String,
    created_at: String,
    version: u32,
    key_version: u32,
    plaintext_utf8: String,
    ciphertext_hex: String,
    nonce_hex: String,
    encrypted_data_key_hex: String,
    aad_context: Value,
}

#[test]
fn envelope_migration_audit_and_ledger_vocabulary_is_accepted()
-> Result<(), Box<dyn std::error::Error>> {
    let source_event_at = SourceEventAt::parse("2026-04-08T12:00:00Z")?;
    let migrated = KeyRotationEnvelopeMigratedMetadata::new(100, 99, 1)
        .with_source_event_at(source_event_at.clone())
        .build()?;
    migrated.validate_allowlist_for_action(
        AuditAction::KeyRotationEnvelopeMigrated,
        AuditResult::Success,
    )?;

    let secret_version_id = SecretVersionId::parse("550e8400-e29b-41d4-a716-446655440000")?;
    let failed = KeyRotationEnvelopeFailedMetadata::new(
        secret_version_id,
        SecretVersion::new(7)?,
        "aad_context_mismatch",
    )
    .with_source_event_at(source_event_at)
    .build()?;
    failed.validate_allowlist_for_action(
        AuditAction::KeyRotationEnvelopeFailed,
        AuditResult::Failure,
    )?;

    let payload = LedgerPayload::new(
        LedgerEntryType::EnvelopeMigrationBatchCompleted,
        json!({
            "batch_size": 100,
            "success_count": 99,
            "failure_count": 1,
        }),
    )?;
    assert_eq!(payload.as_value()["success_count"], 99);

    Ok(())
}

#[test]
fn envelope_migration_cli_converts_legacy_fixture_to_decryptable_v02_apply_row()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = legacy_fixture()?;
    let (supabase_url, receiver, server_thread) = spawn_envelope_migration_apply_server(&fixture)?;

    let run = run_key_rotation_migrate(&supabase_url, "envelope-apply")?;
    let public_key_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let list_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let chain_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let apply_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let status_request = receiver.recv_timeout(Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("envelope apply server thread panicked"))??;

    assert!(run.output.status.success());
    assert_eq!(
        public_key_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(
        list_request.path,
        "/rest/v1/rpc/rpc_list_envelope_migration_batch"
    );
    assert_eq!(chain_request.method, "GET");
    assert!(
        chain_request
            .path
            .starts_with("/rest/v1/ledger_chain_state")
    );
    assert_eq!(
        apply_request.path,
        "/rest/v1/rpc/rpc_apply_envelope_migration_batch"
    );
    assert_eq!(
        status_request.path,
        "/rest/v1/rpc/rpc_envelope_migration_status"
    );

    let list_body = list_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("list request body should be JSON"))?;
    assert_eq!(list_body["p_limit"], 1);
    assert_eq!(list_body["p_secret_id"], Value::Null);
    assert_eq!(list_body["p_include_failed"], false);

    let apply_body = apply_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("apply request body should be JSON"))?;
    let rows = apply_body["p_rows"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("p_rows should be an array"))?;
    let failure_rows = apply_body["p_failure_rows"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("p_failure_rows should be an array"))?;
    assert_eq!(rows.len(), 1);
    assert!(failure_rows.is_empty());
    assert_eq!(rows[0]["dek_wrap_algorithm"], "envvar-xchacha-v2");
    assert_eq!(rows[0]["secret_id"], fixture.secret_id);
    assert_eq!(rows[0]["version"], fixture.version);
    assert_eq!(rows[0]["kek_version"], 2);
    assert!(rows[0].get("encrypted_data_key").is_none());
    assert!(rows[0].get("wrapped_dek").is_some());
    assert!(
        apply_body["p_ledger_entry"]["p_payload"]
            .get("wrapped_dek")
            .is_none()
    );
    assert!(
        apply_body["p_ledger_entry"]["p_payload"]
            .get("encrypted_data_key")
            .is_none()
    );

    let decrypted = decrypt_apply_row(&rows[0], &fixture)?;
    assert_eq!(decrypted.as_bytes(), fixture.plaintext_utf8.as_bytes());

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert!(stdout.contains("\"success_count\": 1"));
    assert!(
        stderr.is_empty(),
        "migration success stderr should be empty: {stderr}"
    );
    assert_no_cli_secret_material(&format!("{stdout}{stderr}"), &fixture)?;
    assert!(!run.fallback_path.exists());

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

#[test]
fn envelope_migration_dry_run_skips_apply_rpc_in_task08_suite()
-> Result<(), Box<dyn std::error::Error>> {
    let (supabase_url, receiver, server_thread) = spawn_envelope_migration_dry_run_server()?;

    let run = run_key_rotation_migrate_dry_run(&supabase_url, "envelope-dry-run-task08")?;
    let public_key_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let status_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let list_request = receiver.recv_timeout(Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("dry-run server thread panicked"))??;

    assert!(run.output.status.success());
    assert_eq!(
        public_key_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(
        status_request.path,
        "/rest/v1/rpc/rpc_envelope_migration_status"
    );
    assert_eq!(
        list_request.path,
        "/rest/v1/rpc/rpc_list_envelope_migration_batch"
    );
    let list_body = list_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("dry-run list request body should be JSON"))?;
    assert_eq!(list_body["p_include_failed"], false);
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["envelope_migration"]["dry_run"], true);
    assert_eq!(parsed["envelope_migration"]["remaining_legacy_rows"], 1);
    assert_eq!(parsed["envelope_migration"]["migratable_legacy_rows"], 1);
    assert_eq!(parsed["envelope_migration"]["blocked_failure_rows"], 0);
    assert!(!stdout.contains("rpc_apply_envelope_migration_batch"));
    assert!(!run.fallback_path.exists());

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

#[test]
fn envelope_migration_cli_continues_after_preparation_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = legacy_fixture()?;
    let (supabase_url, receiver, server_thread) =
        spawn_envelope_migration_failure_skip_server(&fixture)?;

    let run = run_key_rotation_migrate_with_args(
        &supabase_url,
        "envelope-failure-skip",
        &[
            "key-rotation",
            "--migrate-envelope",
            "--batch-size",
            "1",
            "--max-batches",
            "2",
            "--format",
            "json",
        ],
    )?;
    let public_key_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let first_list_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let first_chain_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let first_apply_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let second_list_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let second_chain_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let second_apply_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let status_request = receiver.recv_timeout(Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("failure skip server thread panicked"))??;

    assert!(run.output.status.success());
    assert_eq!(
        public_key_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(
        first_list_request.path,
        "/rest/v1/rpc/rpc_list_envelope_migration_batch"
    );
    assert_eq!(first_chain_request.method, "GET");
    assert_eq!(
        first_apply_request.path,
        "/rest/v1/rpc/rpc_apply_envelope_migration_batch"
    );
    assert_eq!(
        second_list_request.path,
        "/rest/v1/rpc/rpc_list_envelope_migration_batch"
    );
    assert_eq!(second_chain_request.method, "GET");
    assert_eq!(
        second_apply_request.path,
        "/rest/v1/rpc/rpc_apply_envelope_migration_batch"
    );
    assert_eq!(
        status_request.path,
        "/rest/v1/rpc/rpc_envelope_migration_status"
    );

    let first_list_body = first_list_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("first list body should be JSON"))?;
    assert_eq!(first_list_body["p_include_failed"], false);
    let second_list_body = second_list_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("second list body should be JSON"))?;
    assert_eq!(second_list_body["p_include_failed"], false);

    let first_apply_body = first_apply_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("first apply body should be JSON"))?;
    assert!(
        first_apply_body["p_rows"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("first p_rows should be an array"))?
            .is_empty()
    );
    let first_failure_rows = first_apply_body["p_failure_rows"]
        .as_array()
        .ok_or_else(|| std::io::Error::other("first p_failure_rows should be an array"))?;
    assert_eq!(first_failure_rows.len(), 1);
    assert_eq!(first_failure_rows[0]["error_code"], "aad_context_mismatch");

    let second_apply_body = second_apply_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("second apply body should be JSON"))?;
    assert_eq!(
        second_apply_body["p_rows"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("second p_rows should be an array"))?
            .len(),
        1
    );
    assert!(
        second_apply_body["p_failure_rows"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("second p_failure_rows should be an array"))?
            .is_empty()
    );

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["envelope_migration"]["selected_count"], 2);
    assert_eq!(parsed["envelope_migration"]["success_count"], 1);
    assert_eq!(parsed["envelope_migration"]["failure_count"], 1);
    assert_eq!(parsed["envelope_migration"]["remaining_legacy_rows"], 1);
    assert_eq!(parsed["envelope_migration"]["migratable_legacy_rows"], 0);
    assert_eq!(parsed["envelope_migration"]["blocked_failure_rows"], 1);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert!(
        stderr.is_empty(),
        "migration failure-skip stderr should be empty: {stderr}"
    );
    assert_no_cli_secret_material(&format!("{stdout}{stderr}"), &fixture)?;
    assert!(!run.fallback_path.exists());

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

#[test]
fn envelope_migration_retry_failed_sets_list_retry_flag() -> Result<(), Box<dyn std::error::Error>>
{
    let (supabase_url, receiver, server_thread) = spawn_envelope_migration_dry_run_server()?;

    let run = run_key_rotation_migrate_with_args(
        &supabase_url,
        "envelope-retry-failed-dry-run",
        &[
            "key-rotation",
            "--migrate-envelope",
            "--batch-size",
            "1",
            "--max-batches",
            "1",
            "--retry-failed",
            "--dry-run",
            "--format",
            "json",
        ],
    )?;
    let public_key_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let status_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let list_request = receiver.recv_timeout(Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("retry dry-run server thread panicked"))??;

    assert!(run.output.status.success());
    assert_eq!(
        public_key_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(
        status_request.path,
        "/rest/v1/rpc/rpc_envelope_migration_status"
    );
    assert_eq!(
        list_request.path,
        "/rest/v1/rpc/rpc_list_envelope_migration_batch"
    );
    let list_body = list_request
        .body
        .as_ref()
        .ok_or_else(|| std::io::Error::other("retry list request body should be JSON"))?;
    assert_eq!(list_body["p_include_failed"], true);

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

#[test]
fn envelope_migration_cli_aborts_run_when_apply_returns_40001_conflict()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = legacy_fixture()?;
    let (supabase_url, receiver, server_thread) =
        spawn_envelope_migration_apply_conflict_server(&fixture)?;

    let run = run_key_rotation_migrate(&supabase_url, "envelope-apply-conflict")?;
    let public_key_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let list_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let chain_request = receiver.recv_timeout(Duration::from_secs(2))?;
    let apply_request = receiver.recv_timeout(Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("apply conflict server thread panicked"))??;

    // 1340 契約: apply RPC が 40001 を返すとバッチ全体が中断・ロールバックする。
    // run/apply_prepared_batch は EnvelopeMigrationConflict を返し、runtime が exit(2) する。
    assert!(!run.output.status.success());
    assert_eq!(run.output.status.code(), Some(2));
    assert_eq!(
        public_key_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(
        list_request.path,
        "/rest/v1/rpc/rpc_list_envelope_migration_batch"
    );
    assert_eq!(chain_request.method, "GET");
    assert_eq!(
        apply_request.path,
        "/rest/v1/rpc/rpc_apply_envelope_migration_batch"
    );

    // conflict で run が即終端するため、status RPC など後続の集計呼び出しは発行されない。
    assert!(
        receiver.recv_timeout(Duration::from_millis(200)).is_err(),
        "no further RPC should be issued after the apply conflict aborts the run"
    );

    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert!(
        stderr.contains("envelope migration batch aborted on a retryable conflict"),
        "stderr should surface the retryable conflict via KeyRotationCliError::EnvelopeMigrationConflict: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    assert!(
        !stdout.contains("success_count"),
        "aborted run must not print a completion summary: {stdout}"
    );
    assert_no_cli_secret_material(&format!("{stdout}{stderr}"), &fixture)?;

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

fn legacy_fixture() -> Result<LegacyEnvelopeFixture, Box<dyn std::error::Error>> {
    Ok(serde_json::from_str(V01_FIXTURE_JSON)?)
}

fn spawn_envelope_migration_apply_server(
    fixture: &LegacyEnvelopeFixture,
) -> Result<TestServerHandle, Box<dyn std::error::Error>> {
    let batch_body = legacy_batch_body(fixture)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        for _ in 0..5 {
            let (mut stream, _) = listener.accept()?;
            let request = read_http_request(&mut stream)?;
            let path = request.path.clone();
            sender.send(request).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "captured request receiver was dropped",
                )
            })?;

            if path == "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    &ledger_signing_public_key_status_body(),
                )?;
            } else if path == "/rest/v1/rpc/rpc_list_envelope_migration_batch" {
                write_http_response(&mut stream, 200, "OK", &batch_body)?;
            } else if path.starts_with("/rest/v1/ledger_chain_state") {
                write_http_response(&mut stream, 200, "OK", &ledger_chain_head_body())?;
            } else if path == "/rest/v1/rpc/rpc_apply_envelope_migration_batch" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    r#"[{"success_count":1,"failure_count":0,"remaining_legacy_rows":0}]"#,
                )?;
            } else if path == "/rest/v1/rpc/rpc_envelope_migration_status" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    r#"[{"total_legacy_rows":0,"migratable_legacy_rows":0,"blocked_failure_rows":0,"last_run_at":"2026-04-08T12:10:00Z","last_batch_size":1,"last_success_count":1,"last_failure_count":0}]"#,
                )?;
            } else {
                write_http_response(&mut stream, 500, "Unexpected Request", r#""unexpected""#)?;
            }
        }

        Ok(())
    });

    Ok((format!("http://{addr}"), receiver, thread))
}

fn spawn_envelope_migration_dry_run_server() -> Result<TestServerHandle, Box<dyn std::error::Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept()?;
            let request = read_http_request(&mut stream)?;
            let path = request.path.clone();
            sender.send(request).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "captured request receiver was dropped",
                )
            })?;

            if path == "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    &ledger_signing_public_key_status_body(),
                )?;
            } else if path == "/rest/v1/rpc/rpc_envelope_migration_status" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    r#"[{"total_legacy_rows":1,"migratable_legacy_rows":1,"blocked_failure_rows":0,"last_run_at":null,"last_batch_size":null,"last_success_count":null,"last_failure_count":null}]"#,
                )?;
            } else if path == "/rest/v1/rpc/rpc_list_envelope_migration_batch" {
                write_http_response(&mut stream, 200, "OK", r#"[]"#)?;
            } else {
                write_http_response(&mut stream, 500, "Unexpected Request", r#""unexpected""#)?;
            }
        }

        Ok(())
    });

    Ok((format!("http://{addr}"), receiver, thread))
}

fn spawn_envelope_migration_failure_skip_server(
    fixture: &LegacyEnvelopeFixture,
) -> Result<TestServerHandle, Box<dyn std::error::Error>> {
    let first_batch_body = legacy_batch_body_with_id_and_aad_context(
        fixture,
        "650e8400-e29b-41d4-a716-446655440011",
        mismatched_aad_context(fixture),
    )?;
    let second_batch_body = legacy_batch_body_with_id_and_aad_context(
        fixture,
        "650e8400-e29b-41d4-a716-446655440012",
        fixture.aad_context.clone(),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        let mut list_count = 0;
        let mut apply_count = 0;
        for _ in 0..8 {
            let (mut stream, _) = listener.accept()?;
            let request = read_http_request(&mut stream)?;
            let path = request.path.clone();
            sender.send(request).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "captured request receiver was dropped",
                )
            })?;

            if path == "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    &ledger_signing_public_key_status_body(),
                )?;
            } else if path == "/rest/v1/rpc/rpc_list_envelope_migration_batch" {
                list_count += 1;
                let body = if list_count == 1 {
                    &first_batch_body
                } else {
                    &second_batch_body
                };
                write_http_response(&mut stream, 200, "OK", body)?;
            } else if path.starts_with("/rest/v1/ledger_chain_state") {
                write_http_response(&mut stream, 200, "OK", &ledger_chain_head_body())?;
            } else if path == "/rest/v1/rpc/rpc_apply_envelope_migration_batch" {
                apply_count += 1;
                if apply_count == 1 {
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        r#"[{"success_count":0,"failure_count":1,"remaining_legacy_rows":2}]"#,
                    )?;
                } else {
                    write_http_response(
                        &mut stream,
                        200,
                        "OK",
                        r#"[{"success_count":1,"failure_count":0,"remaining_legacy_rows":1}]"#,
                    )?;
                }
            } else if path == "/rest/v1/rpc/rpc_envelope_migration_status" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    r#"[{"total_legacy_rows":1,"migratable_legacy_rows":0,"blocked_failure_rows":1,"last_run_at":"2026-04-08T12:11:00Z","last_batch_size":1,"last_success_count":1,"last_failure_count":0}]"#,
                )?;
            } else {
                write_http_response(&mut stream, 500, "Unexpected Request", r#""unexpected""#)?;
            }
        }

        Ok(())
    });

    Ok((format!("http://{addr}"), receiver, thread))
}

fn spawn_envelope_migration_apply_conflict_server(
    fixture: &LegacyEnvelopeFixture,
) -> Result<TestServerHandle, Box<dyn std::error::Error>> {
    let batch_body = legacy_batch_body(fixture)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        // 決定的なプレフィックスのみ応答する: public-key / list / chain / apply(40001)。
        // apply の 40001 で run が終端するため status RPC は来ない。終端後の
        // best-effort なインシデント記録要求は listener drop で接続拒否され握り潰される。
        for _ in 0..4 {
            let (mut stream, _) = listener.accept()?;
            let request = read_http_request(&mut stream)?;
            let path = request.path.clone();
            sender.send(request).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "captured request receiver was dropped",
                )
            })?;

            if path == "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status" {
                write_http_response(
                    &mut stream,
                    200,
                    "OK",
                    &ledger_signing_public_key_status_body(),
                )?;
            } else if path == "/rest/v1/rpc/rpc_list_envelope_migration_batch" {
                write_http_response(&mut stream, 200, "OK", &batch_body)?;
            } else if path.starts_with("/rest/v1/ledger_chain_state") {
                write_http_response(&mut stream, 200, "OK", &ledger_chain_head_body())?;
            } else if path == "/rest/v1/rpc/rpc_apply_envelope_migration_batch" {
                // PostgREST は 1340 の `raise exception ... errcode '40001'` を
                // message フィールドに marker を載せた error object として返す。
                write_http_response(
                    &mut stream,
                    500,
                    "Internal Server Error",
                    r#"{"code":"40001","message":"envelope_migration_nonce_reuse"}"#,
                )?;
            } else {
                write_http_response(&mut stream, 500, "Unexpected Request", r#""unexpected""#)?;
            }
        }

        Ok(())
    });

    Ok((format!("http://{addr}"), receiver, thread))
}

fn legacy_batch_body(
    fixture: &LegacyEnvelopeFixture,
) -> Result<String, Box<dyn std::error::Error>> {
    legacy_batch_body_with_id_and_aad_context(
        fixture,
        "650e8400-e29b-41d4-a716-446655440001",
        fixture.aad_context.clone(),
    )
}

fn legacy_batch_body_with_id_and_aad_context(
    fixture: &LegacyEnvelopeFixture,
    id: &str,
    aad_context: Value,
) -> Result<String, Box<dyn std::error::Error>> {
    let version = i32::try_from(fixture.version)?;
    let key_version = i32::try_from(fixture.key_version)?;
    Ok(json!([{
        "id": id,
        "secret_id": fixture.secret_id,
        "version": version,
        "ciphertext": format!("\\x{}", fixture.ciphertext_hex),
        "encrypted_data_key": format!("\\x{}", fixture.encrypted_data_key_hex),
        "key_version": key_version,
        "algorithm": ALGORITHM_XCHACHA20_POLY1305,
        "classification": fixture.classification,
        "nonce_or_iv": format!("\\x{}", fixture.nonce_hex),
        "aad_context": aad_context,
        "created_at": fixture.created_at,
        "owner_user_id": fixture.owner_user_id,
    }])
    .to_string())
}

fn mismatched_aad_context(fixture: &LegacyEnvelopeFixture) -> Value {
    let mut aad_context = fixture.aad_context.clone();
    aad_context["classification"] = json!("restricted");
    aad_context
}

fn run_key_rotation_migrate(
    supabase_url: &str,
    test_name: &str,
) -> Result<KeyRotationCliRun, Box<dyn std::error::Error>> {
    run_key_rotation_migrate_with_args(
        supabase_url,
        test_name,
        &[
            "key-rotation",
            "--migrate-envelope",
            "--batch-size",
            "1",
            "--max-batches",
            "1",
            "--format",
            "json",
        ],
    )
}

fn run_key_rotation_migrate_dry_run(
    supabase_url: &str,
    test_name: &str,
) -> Result<KeyRotationCliRun, Box<dyn std::error::Error>> {
    run_key_rotation_migrate_with_args(
        supabase_url,
        test_name,
        &[
            "key-rotation",
            "--migrate-envelope",
            "--batch-size",
            "1",
            "--max-batches",
            "1",
            "--dry-run",
            "--format",
            "json",
        ],
    )
}

fn run_key_rotation_migrate_with_args(
    supabase_url: &str,
    test_name: &str,
    args: &[&str],
) -> Result<KeyRotationCliRun, Box<dyn std::error::Error>> {
    let temp_dir = temp_dir(test_name);
    let key_dir = temp_dir.join("keys");
    let fallback_path = temp_dir.join("audit-fallback-current.jsonl");
    let fallback_archive_dir = temp_dir.join("audit-fallback-archive");
    fs::create_dir_all(&key_dir)?;
    fs::write(key_dir.join("1.key"), hex::encode(MASTER_KEY_V1_BYTES))?;
    fs::write(key_dir.join("2.key"), hex::encode(MASTER_KEY_V2_BYTES))?;

    let output = Command::new(env!("CARGO_BIN_EXE_mipsorcu"))
        .current_dir(&temp_dir)
        .env_clear()
        .env("MIPSORCU_MASTER_KEY_DIR", &key_dir)
        .env("MIPSORCU_ACTIVE_KEY_VERSION", "2")
        .env(
            "MIPSORCU_ALIAS_ENCRYPTION_KEY",
            hex::encode([3u8; MASTER_KEY_LENGTH]),
        )
        .env("MIPSORCU_ALIAS_ENCRYPTION_KEY_VERSION", "1")
        .env(
            "MIPSORCU_ALIAS_FINGERPRINT_KEY",
            hex::encode([4u8; MASTER_KEY_LENGTH]),
        )
        .env("MIPSORCU_ALIAS_FINGERPRINT_KEY_VERSION", "1")
        .env("MIPSORCU_SUPABASE_URL", supabase_url)
        .env("MIPSORCU_SUPABASE_SERVICE_ROLE_KEY", SERVICE_ROLE_KEY)
        .env("MIPSORCU_SUPABASE_PUBLISHABLE_KEY", PUBLISHABLE_KEY)
        .env(
            "MIPSORCU_LEDGER_SIGNING_KEY",
            hex::encode(LEDGER_SIGNING_KEY_BYTES),
        )
        .env("MIPSORCU_LEDGER_SIGNATURE_KEY_VERSION", "1")
        .env("MIPSORCU_JWT_ISSUER", "issuer")
        .env("MIPSORCU_JWT_AUDIENCE", "authenticated")
        .env("MIPSORCU_JWKS_URL", "http://127.0.0.1:1/jwks")
        .env("MIPSORCU_AUDIT_FALLBACK_PATH", &fallback_path)
        .env("MIPSORCU_AUDIT_FALLBACK_ARCHIVE_DIR", &fallback_archive_dir)
        .args(args)
        .output()?;

    Ok(KeyRotationCliRun {
        output,
        temp_dir,
        fallback_path,
    })
}

fn temp_dir(test_name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);

    std::env::temp_dir().join(format!("mipsorcu-envelope-migration-{test_name}-{unique}"))
}

fn decrypt_apply_row(
    row: &Value,
    fixture: &LegacyEnvelopeFixture,
) -> Result<mipsorcu::Plaintext, Box<dyn std::error::Error>> {
    let kek_version = row["kek_version"]
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| std::io::Error::other("kek_version should be a u32"))?;
    let ciphertext = Ciphertext::new(decode_bytea(required_str(
        &row["ciphertext"],
        "ciphertext",
    )?)?)?;
    let nonce = Nonce::parse(&decode_bytea(required_str(
        &row["nonce_or_iv"],
        "nonce_or_iv",
    )?)?)?;
    let wrapped_dek = WrappedDek::parse(
        mipsorcu::KekVersion::new(kek_version)?,
        &decode_bytea(required_str(&row["wrapped_dek"], "wrapped_dek")?)?,
    )?;
    let aad = mipsorcu::AadV1::from_stored_context(&fixture.aad_context)?;
    let kek = mipsorcu::EnvVarKek::single(
        mipsorcu::KekVersion::new(2)?,
        MasterKey::from_bytes(MASTER_KEY_V2_BYTES),
    )?;

    Ok(open_v02(&kek, &wrapped_dek, &ciphertext, &nonce, &aad)?)
}

fn decode_bytea(value: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let hex_value = value
        .strip_prefix("\\x")
        .ok_or_else(|| std::io::Error::other("bytea value should use \\x prefix"))?;

    Ok(hex::decode(hex_value)?)
}

fn ledger_chain_head_body() -> String {
    json!([{
        "last_sequence_no": 0,
        "last_entry_hash": "\\x0000000000000000000000000000000000000000000000000000000000000000",
    }])
    .to_string()
}

fn ledger_signing_public_key_status_body() -> String {
    let key = LedgerSigningKey::from_secret_key_bytes(
        LedgerSignatureKeyVersion::new(1).expect("valid key version"),
        &LEDGER_SIGNING_KEY_BYTES,
    )
    .expect("valid signing key")
    .verification_key();

    json!([{
        "key_version": 1,
        "public_key": format!("\\x{}", hex::encode(key.as_bytes())),
        "public_key_fingerprint": key.fingerprint_hex(),
        "algorithm": "ed25519",
        "status": "active",
        "created_at": "2026-05-13T00:00:00Z",
        "activated_at": "2026-05-13T00:00:00Z",
        "retired_at": null
    }])
    .to_string()
}

fn required_str<'a>(
    value: &'a Value,
    field: &'static str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    value
        .as_str()
        .ok_or_else(|| std::io::Error::other(format!("{field} should be a string")).into())
}

fn assert_no_cli_secret_material(
    output: &str,
    fixture: &LegacyEnvelopeFixture,
) -> Result<(), Box<dyn std::error::Error>> {
    for forbidden in [
        fixture.plaintext_utf8.as_str(),
        fixture.encrypted_data_key_hex.as_str(),
        &hex::encode(MASTER_KEY_V1_BYTES),
        &hex::encode(MASTER_KEY_V2_BYTES),
        &hex::encode(LEDGER_SIGNING_KEY_BYTES),
        SERVICE_ROLE_KEY,
        PUBLISHABLE_KEY,
        "master_key",
        "data_key",
        "encrypted_data_key",
        "wrapped_dek",
        "plaintext",
    ] {
        assert!(
            !output.contains(forbidden),
            "CLI output should not contain {forbidden}"
        );
    }

    Ok(())
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<CapturedRequest> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        let bytes_read = stream.read(&mut chunk)?;
        if bytes_read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before headers were complete",
            ));
        }
        buffer.extend_from_slice(&chunk[..bytes_read]);

        if let Some(index) = find_header_end(&buffer) {
            break index;
        }
    };

    let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let content_length = content_length(&headers)?.unwrap_or(0);
    let body_start = header_end + 4;
    let body_end = body_start + content_length;

    while buffer.len() < body_end {
        let bytes_read = stream.read(&mut chunk)?;
        if bytes_read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before body was complete",
            ));
        }
        buffer.extend_from_slice(&chunk[..bytes_read]);
    }

    let request_line = headers.lines().next().unwrap_or_default();
    let method = request_line
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    let body = if content_length == 0 {
        None
    } else {
        Some(serde_json::from_slice(&buffer[body_start..body_end])?)
    };

    Ok(CapturedRequest { method, path, body })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn content_length(headers: &str) -> std::io::Result<Option<usize>> {
    headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                Some(value.trim().parse::<usize>())
            } else {
                None
            }
        })
        .transpose()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes())
}

async fn assert_envelope_apply_receipt(
    response: Value,
    success: bool,
    label: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let fixture = legacy_fixture()?;
    let server = MockServer::start().await;
    let success_id = "650e8400-e29b-41d4-a716-446655440011";
    let failure_id = "650e8400-e29b-41d4-a716-446655440012";
    let good_body = legacy_batch_body_with_id_and_aad_context(
        &fixture,
        success_id,
        fixture.aad_context.clone(),
    )?;
    let fail_body = legacy_batch_body_with_id_and_aad_context(
        &fixture,
        failure_id,
        mismatched_aad_context(&fixture),
    )?;
    let mut good: Vec<Value> = serde_json::from_str(&good_body)?;
    let mut bad: Vec<Value> = serde_json::from_str(&fail_body)?;
    let failure_version = fixture.version + 1;
    bad[0]["version"] = json!(failure_version);
    good.extend(bad);
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ledger_signing_public_key_status_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(ledger_chain_head_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_list_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(good))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_list_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .with_priority(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_apply_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response.clone()))
        .mount(&server)
        .await;
    // Global remaining from the apply receipt need not equal a later scoped status.
    Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_envelope_migration_status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"total_legacy_rows":1,"migratable_legacy_rows":0,"blocked_failure_rows":1,"last_run_at":null,"last_batch_size":null,"last_success_count":null,"last_failure_count":null}]))).mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_incident_recently_seen"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({"message":"synthetic incident failure"})),
        )
        .mount(&server)
        .await;
    let url = server.uri();
    let scope = fixture.secret_id.clone();
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_migrate_with_args(
            &url,
            label,
            &[
                "key-rotation",
                "--migrate-envelope",
                "--batch-size",
                "2",
                "--max-batches",
                "2",
                "--secret-id",
                &scope,
                "--format",
                "json",
            ],
        )
        .expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let applies: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_apply_envelope_migration_batch")
        .collect();
    let lists: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_list_envelope_migration_batch")
        .collect();
    let statuses: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_envelope_migration_status")
        .collect();
    let chains = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/ledger_chain_state")
        .count();
    let incidents = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout.contains("\"envelope_migration\":");
    eprintln!(
        "envelope apply {label}: exit={:?}, result={result}, apply_rpc={}, list_rpc={}, status_rpc={}, chain_rpc={chains}, incident_rpc={incidents}, stdout_bytes={}, stderr_bytes={}",
        run.output.status.code(),
        applies.len(),
        lists.len(),
        statuses.len(),
        run.output.stdout.len(),
        run.output.stderr.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(applies.len(), 1);
    assert_eq!(chains, 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&lists[0].body)?,
        json!({"p_limit":2,"p_secret_id":fixture.secret_id,"p_include_failed":false})
    );
    let body: Value = serde_json::from_slice(&applies[0].body)?;
    let success_rows = body["p_rows"].as_array().expect("success rows");
    let failure_rows = body["p_failure_rows"].as_array().expect("failure rows");
    assert_eq!(success_rows.len(), 1);
    assert_eq!(failure_rows.len(), 1);
    assert_eq!(success_rows[0]["id"], success_id);
    assert_eq!(failure_rows[0]["id"], failure_id);
    assert_eq!(failure_rows[0]["version"], failure_version);
    assert_eq!(failure_rows[0]["error_code"], "aad_context_mismatch");
    let plaintext = decrypt_apply_row(&success_rows[0], &fixture)?;
    assert!(
        plaintext.as_bytes() == fixture.plaintext_utf8.as_bytes(),
        "synthetic migrated plaintext mismatch"
    );
    assert_eq!(
        body["p_ledger_entry"]["p_entry_type"],
        "envelope_migration_batch_completed"
    );
    assert_eq!(
        body["p_ledger_entry"]["p_payload"],
        json!({"batch_size":2,"success_count":1,"failure_count":1})
    );
    assert_eq!(body["p_ledger_entry"]["p_request_id"], body["p_request_id"]);
    assert_eq!(
        body["p_ledger_entry"]["p_source_event_id"],
        body["p_audit_event_id"]
    );
    assert_no_cli_secret_material(&format!("{stdout}{stderr}"), &fixture)?;
    if success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert_eq!(lists.len(), 2);
        assert_eq!(statuses.len(), 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&statuses[0].body)?,
            json!({"p_secret_id":fixture.secret_id})
        );
        let summary: Value = serde_json::from_str(&stdout)?;
        let summary = &summary["envelope_migration"];
        assert_eq!(summary["selected_count"], 2);
        assert_eq!(summary["success_count"], 1);
        assert_eq!(summary["failure_count"], 1);
        assert_eq!(summary["remaining_legacy_rows"], 1);
        assert_eq!(incidents, 0);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert_eq!(lists.len(), 1);
        assert!(statuses.is_empty());
        if response.as_array().is_some_and(|r| !r.is_empty()) {
            assert!(stderr.contains("envelope migration apply RPC returned inconsistent receipt"));
        } else {
            assert!(stderr.contains("supabase RPC returned no rows"));
        }
        assert_eq!(incidents, 1);
        assert!(stdout.contains("key rotation incident recording failed"));
    }
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_mixed() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([{"success_count":1,"failure_count":1,"remaining_legacy_rows":7,"retry_secret_version_ids":[]}]),true,"mixed").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([]), false, "empty").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_success_excess() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([{"success_count":2,"failure_count":1,"remaining_legacy_rows":7,"retry_secret_version_ids":[]}]),false,"success_excess").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_failure_short() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([{"success_count":1,"failure_count":0,"remaining_legacy_rows":7,"retry_secret_version_ids":[]}]),false,"failure_short").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_same_sum_wrong_split() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([{"success_count":2,"failure_count":0,"remaining_legacy_rows":7,"retry_secret_version_ids":[]}]),false,"same_sum_wrong_split").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_remaining_negative() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([{"success_count":1,"failure_count":1,"remaining_legacy_rows":-1,"retry_secret_version_ids":[]}]),false,"remaining_negative").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([{"success_count":1,"failure_count":1,"remaining_legacy_rows":7,"retry_secret_version_ids":[]},{"success_count":1,"failure_count":1,"remaining_legacy_rows":7,"retry_secret_version_ids":[]}]),false,"duplicate").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_apply_receipt_conflicting() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_apply_receipt(json!([{"success_count":1,"failure_count":1,"remaining_legacy_rows":7,"retry_secret_version_ids":[]},{"success_count":2,"failure_count":0,"remaining_legacy_rows":7,"retry_secret_version_ids":[]}]),false,"conflicting").await
}

async fn assert_envelope_status_partition(
    response: Value,
    expected: Option<(i64, i64, i64)>,
    label: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ledger_signing_public_key_status_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_envelope_migration_status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response.clone()))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_list_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_incident_recently_seen"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({"message":"synthetic incident failure"})),
        )
        .mount(&server)
        .await;
    let url = server.uri();
    let scope = "550e8400-e29b-41d4-a716-446655440000";
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_migrate_with_args(
            &url,
            label,
            &[
                "key-rotation",
                "--migrate-envelope",
                "--batch-size",
                "2",
                "--max-batches",
                "2",
                "--dry-run",
                "--secret-id",
                scope,
                "--format",
                "json",
            ],
        )
        .expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let statuses: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_envelope_migration_status")
        .collect();
    let lists: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_list_envelope_migration_batch")
        .collect();
    let applies = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_apply_envelope_migration_batch")
        .count();
    let incidents = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout.contains("\"envelope_migration\":");
    eprintln!(
        "envelope status {label}: exit={:?}, result={result}, status_rpc={}, list_rpc={}, apply_rpc={applies}, incident_rpc={incidents}, stdout_bytes={}, stderr_bytes={}",
        run.output.status.code(),
        statuses.len(),
        lists.len(),
        run.output.stdout.len(),
        run.output.stderr.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(statuses.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&statuses[0].body)?,
        json!({"p_secret_id":scope})
    );
    assert_eq!(applies, 0);
    if let Some((total, migratable, blocked)) = expected {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert_eq!(lists.len(), 1);
        assert_eq!(
            serde_json::from_slice::<Value>(&lists[0].body)?,
            json!({"p_limit":2,"p_secret_id":scope,"p_include_failed":false})
        );
        let parsed: Value = serde_json::from_str(&stdout)?;
        let summary = &parsed["envelope_migration"];
        assert_eq!(summary["remaining_legacy_rows"], total);
        assert_eq!(summary["migratable_legacy_rows"], migratable);
        assert_eq!(summary["blocked_failure_rows"], blocked);
        assert_eq!(summary["dry_run"], true);
        assert_eq!(summary["selected_count"], 0);
        assert_eq!(incidents, 0);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert!(lists.is_empty());
        if response.as_array().is_some_and(|r| !r.is_empty()) {
            assert!(stderr.contains("envelope migration status RPC returned inconsistent summary"));
        } else {
            assert!(stderr.contains("supabase RPC returned no rows"));
        }
        assert_eq!(incidents, 1);
        assert!(stdout.contains("key rotation incident recording failed"));
    }
    let fixture = legacy_fixture()?;
    assert_no_cli_secret_material(&format!("{stdout}{stderr}"), &fixture)?;
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_split() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"migratable_legacy_rows":5,"blocked_failure_rows":2}]),
        Some((7, 5, 2)),
        "split",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_zero() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":0,"migratable_legacy_rows":0,"blocked_failure_rows":0}]),
        Some((0, 0, 0)),
        "zero",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_legacy_missing() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7}]),
        Some((7, 7, 0)),
        "legacy_missing",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_legacy_null() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"migratable_legacy_rows":null,"blocked_failure_rows":null}]),
        Some((7, 7, 0)),
        "legacy_null",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_partial_consistent() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"migratable_legacy_rows":7}]),
        Some((7, 7, 0)),
        "partial_consistent",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_partial_consistent_other()
-> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"blocked_failure_rows":0}]),
        Some((7, 7, 0)),
        "partial_consistent_other",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_max_valid() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(json!([{"total_legacy_rows":9223372036854775807i64,"migratable_legacy_rows":9223372036854775806i64,"blocked_failure_rows":1}]),Some((9223372036854775807i64,9223372036854775806i64,1)),"max_valid").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_negative_total() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":-1,"migratable_legacy_rows":-1,"blocked_failure_rows":0}]),
        None,
        "negative_total",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_negative_migratable() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"migratable_legacy_rows":-1,"blocked_failure_rows":8}]),
        None,
        "negative_migratable",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_negative_blocked() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"migratable_legacy_rows":8,"blocked_failure_rows":-1}]),
        None,
        "negative_blocked",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_mismatch_sum() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"migratable_legacy_rows":5,"blocked_failure_rows":1}]),
        None,
        "mismatch_sum",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_overflow() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(json!([{"total_legacy_rows":9223372036854775807i64,"migratable_legacy_rows":9223372036854775807i64,"blocked_failure_rows":1}]),None,"overflow").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_partial_conflict() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"blocked_failure_rows":2}]),
        None,
        "partial_conflict",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_partial_conflict_other() -> Result<(), Box<dyn std::error::Error>>
{
    assert_envelope_status_partition(
        json!([{"total_legacy_rows":7,"migratable_legacy_rows":5}]),
        None,
        "partial_conflict_other",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(json!([{"total_legacy_rows":7,"migratable_legacy_rows":5,"blocked_failure_rows":2},{"total_legacy_rows":7,"migratable_legacy_rows":5,"blocked_failure_rows":2}]),None,"duplicate").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_conflicting() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(json!([{"total_legacy_rows":0,"migratable_legacy_rows":0,"blocked_failure_rows":0},{"total_legacy_rows":7,"migratable_legacy_rows":5,"blocked_failure_rows":2}]),None,"conflicting").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_status_partition_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_status_partition(json!([]), None, "empty").await
}

#[derive(Clone, Copy)]
enum ScopedListCase {
    Exact,
    Uppercase,
    Unscoped,
    Foreign,
    Mixed,
    MalformedDryRun,
}

async fn assert_envelope_list_scope(
    case: ScopedListCase,
    label: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let fixture = legacy_fixture()?;
    let foreign_scope = "850e8400-e29b-41d4-a716-446655440000";
    assert_ne!(fixture.secret_id, foreign_scope);
    let server = MockServer::start().await;
    let batch_body = legacy_batch_body(&fixture)?;
    let mut batch: Vec<Value> = serde_json::from_str(&batch_body)?;
    let scope = match case {
        ScopedListCase::Unscoped => None,
        ScopedListCase::Foreign => Some(foreign_scope.to_owned()),
        _ => Some(fixture.secret_id.clone()),
    };
    match case {
        ScopedListCase::Uppercase => {
            batch[0]["secret_id"] = json!(fixture.secret_id.to_uppercase())
        }
        ScopedListCase::Mixed => {
            let mut other = batch[0].clone();
            other["id"] = json!("650e8400-e29b-41d4-a716-446655440012");
            other["secret_id"] = json!(foreign_scope);
            // Well-formed foreign identity with mismatched AAD would be recorded as a preparation failure.
            batch.push(other);
        }
        ScopedListCase::MalformedDryRun => batch[0]["secret_id"] = json!("not-a-uuid"),
        _ => {}
    }
    let expected_success = matches!(
        case,
        ScopedListCase::Exact | ScopedListCase::Uppercase | ScopedListCase::Unscoped
    );
    let dry_run = matches!(case, ScopedListCase::MalformedDryRun);
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ledger_signing_public_key_status_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(ledger_chain_head_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_list_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(batch))
        .mount(&server)
        .await;
    let fail_count = u64::from(matches!(case, ScopedListCase::Mixed));
    Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_apply_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"success_count":1,"failure_count":fail_count,"remaining_legacy_rows":fail_count}]))).mount(&server).await;
    Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_envelope_migration_status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"total_legacy_rows":fail_count,"migratable_legacy_rows":0,"blocked_failure_rows":fail_count}]))).mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_incident_recently_seen"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({"message":"synthetic incident failure"})),
        )
        .mount(&server)
        .await;
    let url = server.uri();
    let cli_scope = scope.clone();
    let run = tokio::task::spawn_blocking(move || {
        let mut args = vec![
            "key-rotation",
            "--migrate-envelope",
            "--batch-size",
            "2",
            "--max-batches",
            "1",
            "--format",
            "json",
        ];
        if let Some(ref scope) = cli_scope {
            args.extend(["--secret-id", scope.as_str()]);
        }
        if dry_run {
            args.push("--dry-run");
        }
        run_key_rotation_migrate_with_args(&url, label, &args).expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let lists: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_list_envelope_migration_batch")
        .collect();
    let applies: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_apply_envelope_migration_batch")
        .collect();
    let statuses = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_envelope_migration_status")
        .count();
    let chains = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/ledger_chain_state")
        .count();
    let incidents = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout.contains("\"envelope_migration\":");
    let mut foreign_success = 0;
    let mut foreign_failure = 0;
    for apply in &applies {
        let body: Value = serde_json::from_slice(&apply.body)?;
        if let Some(expected) = scope.as_deref() {
            foreign_success += body["p_rows"]
                .as_array()
                .expect("row array")
                .iter()
                .filter(|r| r["secret_id"] != expected)
                .count();
            foreign_failure += body["p_failure_rows"]
                .as_array()
                .expect("failure array")
                .iter()
                .filter(|r| r["secret_id"] != expected)
                .count();
        }
        // Confirm that any accepted valid synthetic row is actually migrated and decryptable.
        let success_rows = body["p_rows"].as_array().expect("success rows");
        assert_eq!(success_rows.len(), 1);
        let plaintext = decrypt_apply_row(&success_rows[0], &fixture)?;
        assert!(
            plaintext.as_bytes() == fixture.plaintext_utf8.as_bytes(),
            "synthetic migrated plaintext mismatch"
        );
    }
    eprintln!(
        "envelope list {label}: exit={:?}, result={result}, list_rpc={}, apply_rpc={}, foreign_success={foreign_success}, foreign_failure={foreign_failure}, status_rpc={statuses}, chain_rpc={chains}, incident_rpc={incidents}, stdout_bytes={}, stderr_bytes={}",
        run.output.status.code(),
        lists.len(),
        applies.len(),
        run.output.stdout.len(),
        run.output.stderr.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(lists.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&lists[0].body)?,
        json!({"p_limit":2,"p_secret_id":scope,"p_include_failed":false})
    );
    assert_no_cli_secret_material(&format!("{stdout}{stderr}"), &fixture)?;
    if expected_success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert_eq!(applies.len(), 1);
        assert_eq!(chains, 1);
        assert_eq!(statuses, 1);
        assert_eq!(incidents, 0);
        assert_eq!(foreign_success + foreign_failure, 0);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert!(applies.is_empty());
        assert_eq!(chains, 0);
        assert_eq!(statuses, usize::from(dry_run));
        assert_eq!(incidents, 1);
        assert!(stdout.contains("key rotation incident recording failed"));
        assert!(
            stderr.contains("envelope migration list RPC returned row outside requested scope")
        );
        assert!(!stderr.contains(foreign_scope));
        assert!(!stderr.contains("not-a-uuid"));
    }
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_scope_exact() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_scope(ScopedListCase::Exact, "exact").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_scope_uppercase() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_scope(ScopedListCase::Uppercase, "uppercase").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_scope_unscoped() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_scope(ScopedListCase::Unscoped, "unscoped").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_scope_foreign() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_scope(ScopedListCase::Foreign, "foreign").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_scope_mixed() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_scope(ScopedListCase::Mixed, "mixed").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_scope_malformed_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_scope(ScopedListCase::MalformedDryRun, "malformed_dry_run").await
}

#[derive(Clone, Copy)]
enum ListSetCase {
    ScopedTwo,
    UnscopedDistinct,
    Empty,
    OverLimit,
    Duplicate,
    DuplicateIdCase,
    DuplicateLogical,
    InvalidIdDryRun,
    InvalidSecretDryRun,
    InvalidVersionDryRun,
}

fn second_legacy_row(
    fixture: &LegacyEnvelopeFixture,
    secret_id: &str,
    version: u32,
) -> Result<Value, Box<dyn std::error::Error>> {
    use mipsorcu::{
        AadV1, DATA_KEY_LENGTH, DataKey, KeyVersion, KeyWrapContext, Plaintext, SecretId,
        encrypt_secret, wrap_data_key,
    };
    let aad = AadV1::parse(
        secret_id,
        version,
        &fixture.owner_user_id,
        &fixture.classification,
        &fixture.created_at,
    )?;
    let data_key = DataKey::from_bytes([8; DATA_KEY_LENGTH]);
    let encrypted = encrypt_secret(
        &data_key,
        &aad,
        &Plaintext::new(fixture.plaintext_utf8.as_bytes().to_vec()),
    )?;
    let context = KeyWrapContext::new(
        SecretId::parse(secret_id)?,
        KeyVersion::new(fixture.key_version)?,
    );
    let wrapped = wrap_data_key(
        &MasterKey::from_bytes(MASTER_KEY_V1_BYTES),
        &context,
        &data_key,
    )?;
    let mut row: Vec<Value> = serde_json::from_str(&legacy_batch_body_with_id_and_aad_context(
        fixture,
        "650e8400-e29b-41d4-a716-4466554400ab",
        encrypted.aad_context().clone(),
    )?)?;
    row[0]["secret_id"] = json!(secret_id);
    row[0]["version"] = json!(version);
    row[0]["ciphertext"] = json!(format!(
        "\\x{}",
        hex::encode(encrypted.ciphertext().as_bytes())
    ));
    row[0]["nonce_or_iv"] = json!(format!("\\x{}", hex::encode(encrypted.nonce().as_bytes())));
    row[0]["encrypted_data_key"] = json!(format!("\\x{}", hex::encode(wrapped.as_bytes())));
    Ok(row.remove(0))
}

async fn assert_envelope_list_set(
    case: ListSetCase,
    label: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let fixture = legacy_fixture()?;
    let server = MockServer::start().await;
    let mut rows: Vec<Value> = serde_json::from_str(&legacy_batch_body_with_id_and_aad_context(
        &fixture,
        "650e8400-e29b-41d4-a716-4466554400aa",
        fixture.aad_context.clone(),
    )?)?;
    let mut second = second_legacy_row(&fixture, &fixture.secret_id, fixture.version + 1)?;
    let limit = if matches!(case, ListSetCase::OverLimit) {
        1
    } else {
        2
    };
    let scoped = matches!(
        case,
        ListSetCase::ScopedTwo
            | ListSetCase::OverLimit
            | ListSetCase::Duplicate
            | ListSetCase::DuplicateIdCase
            | ListSetCase::DuplicateLogical
    );
    let dry_run = matches!(
        case,
        ListSetCase::InvalidIdDryRun
            | ListSetCase::InvalidSecretDryRun
            | ListSetCase::InvalidVersionDryRun
    );
    let expected_success = matches!(
        case,
        ListSetCase::ScopedTwo | ListSetCase::UnscopedDistinct | ListSetCase::Empty
    );
    match case {
        ListSetCase::Empty => rows.clear(),
        ListSetCase::UnscopedDistinct => rows.push(second_legacy_row(
            &fixture,
            "850e8400-e29b-41d4-a716-446655440000",
            fixture.version,
        )?),
        ListSetCase::Duplicate => rows.push(rows[0].clone()),
        ListSetCase::DuplicateIdCase => {
            second["id"] = json!(rows[0]["id"].as_str().expect("id").to_uppercase());
            rows.push(second);
        }
        ListSetCase::DuplicateLogical => {
            second = second_legacy_row(&fixture, &fixture.secret_id, fixture.version)?;
            second["secret_id"] = json!(fixture.secret_id.to_uppercase());
            rows.push(second);
        }
        ListSetCase::InvalidIdDryRun => rows[0]["id"] = json!("invalid-version-id"),
        ListSetCase::InvalidSecretDryRun => rows[0]["secret_id"] = json!("invalid-secret-id"),
        ListSetCase::InvalidVersionDryRun => rows[0]["version"] = json!(0),
        _ => rows.push(second),
    }
    let expected_rows = rows.clone();
    let count = rows.len();
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ledger_signing_public_key_status_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(ledger_chain_head_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_list_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(rows))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_apply_envelope_migration_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!([{"success_count":count,"failure_count":0,"remaining_legacy_rows":0}]),
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_envelope_migration_status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(
            json!([{"total_legacy_rows":0,"migratable_legacy_rows":0,"blocked_failure_rows":0}]),
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_incident_recently_seen"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({"message":"synthetic incident failure"})),
        )
        .mount(&server)
        .await;
    let url = server.uri();
    let scope = scoped.then(|| fixture.secret_id.clone());
    let cli_scope = scope.clone();
    let run = tokio::task::spawn_blocking(move || {
        let limit_text = limit.to_string();
        let mut args = vec![
            "key-rotation",
            "--migrate-envelope",
            "--batch-size",
            &limit_text,
            "--max-batches",
            "1",
            "--format",
            "json",
        ];
        if let Some(ref scope) = cli_scope {
            args.extend(["--secret-id", scope.as_str()]);
        }
        if dry_run {
            args.push("--dry-run");
        }
        run_key_rotation_migrate_with_args(&url, label, &args).expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let lists: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_list_envelope_migration_batch")
        .collect();
    let applies: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_apply_envelope_migration_batch")
        .collect();
    let statuses = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_envelope_migration_status")
        .count();
    let chains = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/ledger_chain_state")
        .count();
    let incidents = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout.contains("\"envelope_migration\":");
    let mut submitted = 0;
    for apply in &applies {
        let body: Value = serde_json::from_slice(&apply.body)?;
        let migrated = body["p_rows"].as_array().expect("rows");
        submitted += migrated.len();
        assert_eq!(migrated.len(), count);
        assert!(
            body["p_failure_rows"]
                .as_array()
                .expect("failure rows")
                .is_empty()
        );
        for (row, expected) in migrated.iter().zip(&expected_rows) {
            assert_eq!(
                row["id"].as_str().expect("id"),
                expected["id"].as_str().expect("id").to_ascii_lowercase()
            );
            assert_eq!(
                row["secret_id"].as_str().expect("secret id"),
                expected["secret_id"]
                    .as_str()
                    .expect("secret id")
                    .to_ascii_lowercase()
            );
            assert_eq!(row["version"], expected["version"]);
            let mut row_fixture = legacy_fixture()?;
            row_fixture.aad_context = expected["aad_context"].clone();
            let plaintext = decrypt_apply_row(row, &row_fixture)?;
            assert!(
                plaintext.as_bytes() == fixture.plaintext_utf8.as_bytes(),
                "synthetic migrated plaintext mismatch"
            );
        }
        assert_eq!(
            body["p_ledger_entry"]["p_payload"],
            json!({"batch_size":count,"success_count":count,"failure_count":0})
        );
    }
    eprintln!(
        "envelope list set {label}: exit={:?}, result={result}, list_rpc={}, apply_rpc={}, submitted={submitted}, status_rpc={statuses}, chain_rpc={chains}, incident_rpc={incidents}, stdout_bytes={}, stderr_bytes={}",
        run.output.status.code(),
        lists.len(),
        applies.len(),
        run.output.stdout.len(),
        run.output.stderr.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(lists.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&lists[0].body)?,
        json!({"p_limit":limit,"p_secret_id":scope,"p_include_failed":false})
    );
    assert_no_cli_secret_material(&format!("{stdout}{stderr}"), &fixture)?;
    if expected_success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert_eq!(applies.len(), usize::from(count > 0));
        assert_eq!(chains, usize::from(count > 0));
        assert_eq!(statuses, 1);
        assert_eq!(incidents, 0);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert!(applies.is_empty());
        assert_eq!(chains, 0);
        assert_eq!(statuses, usize::from(dry_run));
        assert_eq!(incidents, 1);
        assert!(stdout.contains("key rotation incident recording failed"));
        assert!(stderr.contains("envelope migration list RPC returned inconsistent batch"));
        assert!(!stderr.contains("invalid-version-id"));
        assert!(!stderr.contains("invalid-secret-id"));
    }
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_scoped_two() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::ScopedTwo, "scoped_two").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_unscoped_distinct() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::UnscopedDistinct, "unscoped_distinct").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::Empty, "empty").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_over_limit() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::OverLimit, "over_limit").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::Duplicate, "duplicate").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_duplicate_id_case() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::DuplicateIdCase, "duplicate_id_case").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_duplicate_logical() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::DuplicateLogical, "duplicate_logical").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_invalid_id_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::InvalidIdDryRun, "invalid_id_dry_run").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_invalid_secret_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::InvalidSecretDryRun, "invalid_secret_dry_run").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn envelope_list_set_invalid_version_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_envelope_list_set(ListSetCase::InvalidVersionDryRun, "invalid_version_dry_run").await
}

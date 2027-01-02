use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use mipsorcu::{
    LEDGER_CANONICALIZATION_VERSION_V1, LEDGER_ED25519_SECRET_KEY_LENGTH,
    LEDGER_HASH_ALGORITHM_SHA3_256, LEDGER_HASH_LENGTH, LEDGER_SIGNATURE_ALGORITHM_ED25519,
    LEDGER_SIGNATURE_LENGTH, LedgerSignatureKeyVersion, LedgerSigningKey, MASTER_KEY_LENGTH,
    SourceEventAt,
};
use serde_json::{Value, json};

const SERVICE_ROLE_KEY: &str = "service-role-key";
const PUBLISHABLE_KEY: &str = "publishable-key";
const OLD_MASTER_KEY_BYTES: [u8; MASTER_KEY_LENGTH] = [11u8; MASTER_KEY_LENGTH];
const NEW_MASTER_KEY_BYTES: [u8; MASTER_KEY_LENGTH] = [12u8; MASTER_KEY_LENGTH];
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

fn temp_dir(test_name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);

    std::env::temp_dir().join(format!("mipsorcu-key-rotation-cli-{test_name}-{unique}"))
}

fn spawn_key_rotation_start_server(
    append_status: u16,
    append_body: &'static str,
) -> Result<TestServerHandle, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept()?;
            let request = read_http_request(&mut stream)?;
            let path = request.path.clone();
            let append_success_body = if path == "/rest/v1/rpc/rpc_append_audit_event_with_ledger"
                && append_status == 200
            {
                Some(ledger_append_success_body(&request)?)
            } else {
                None
            };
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
            } else if path.starts_with("/rest/v1/ledger_chain_state") {
                write_http_response(&mut stream, 200, "OK", &ledger_chain_head_body())?;
            } else if append_status == 200 {
                let body = append_success_body.as_deref().unwrap_or(r#""ok""#);
                write_http_response(&mut stream, 200, "OK", body)?;
            } else {
                write_http_response(
                    &mut stream,
                    append_status,
                    "Internal Server Error",
                    append_body,
                )?;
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
                    r#"[{"total_legacy_rows":7,"migratable_legacy_rows":5,"blocked_failure_rows":2,"last_run_at":null,"last_batch_size":null,"last_success_count":null,"last_failure_count":null}]"#,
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

fn run_key_rotation_start(
    supabase_url: &str,
    test_name: &str,
) -> Result<KeyRotationCliRun, Box<dyn std::error::Error>> {
    run_key_rotation_with_args(
        supabase_url,
        test_name,
        &[
            "key-rotation",
            "start",
            "--old-key-version",
            "1",
            "--new-key-version",
            "2",
        ],
    )
}

fn run_key_rotation_with_args(
    supabase_url: &str,
    test_name: &str,
    args: &[&str],
) -> Result<KeyRotationCliRun, Box<dyn std::error::Error>> {
    let temp_dir = temp_dir(test_name);
    let key_dir = temp_dir.join("keys");
    let fallback_path = temp_dir.join("audit-fallback-current.jsonl");
    let fallback_archive_dir = temp_dir.join("audit-fallback-archive");
    fs::create_dir_all(&key_dir)?;
    fs::write(key_dir.join("1.key"), hex::encode(OLD_MASTER_KEY_BYTES))?;
    fs::write(key_dir.join("2.key"), hex::encode(NEW_MASTER_KEY_BYTES))?;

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

fn run_key_rotation_migrate_dry_run(
    supabase_url: &str,
    test_name: &str,
) -> Result<KeyRotationCliRun, Box<dyn std::error::Error>> {
    let temp_dir = temp_dir(test_name);
    let key_dir = temp_dir.join("keys");
    let fallback_path = temp_dir.join("audit-fallback-current.jsonl");
    let fallback_archive_dir = temp_dir.join("audit-fallback-archive");
    fs::create_dir_all(&key_dir)?;
    fs::write(key_dir.join("1.key"), hex::encode(OLD_MASTER_KEY_BYTES))?;

    let output = Command::new(env!("CARGO_BIN_EXE_mipsorcu"))
        .current_dir(&temp_dir)
        .env_clear()
        .env("MIPSORCU_MASTER_KEY_DIR", &key_dir)
        .env("MIPSORCU_ACTIVE_KEY_VERSION", "1")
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
        .args([
            "key-rotation",
            "--migrate-envelope",
            "--batch-size",
            "100",
            "--max-batches",
            "10",
            "--dry-run",
            "--format",
            "json",
        ])
        .output()?;

    Ok(KeyRotationCliRun {
        output,
        temp_dir,
        fallback_path,
    })
}

#[test]
fn key_rotation_start_appends_audit_event_with_signed_ledger_entry()
-> Result<(), Box<dyn std::error::Error>> {
    let (supabase_url, receiver, server_thread) = spawn_key_rotation_start_server(200, r#""ok""#)?;

    let run = run_key_rotation_start(&supabase_url, "success")?;
    let status_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    let chain_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    let audit_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("key rotation server thread panicked"))??;

    assert!(run.output.status.success());
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    assert!(stdout.contains("key_rotation_start"));
    assert!(stdout.contains("old_key_version=1"));
    assert!(stdout.contains("new_key_version=2"));
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert!(
        stderr.is_empty(),
        "success stderr should be empty: {stderr}"
    );

    assert_eq!(status_request.method, "POST");
    assert_eq!(
        status_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(chain_request.method, "GET");
    assert!(
        chain_request
            .path
            .starts_with("/rest/v1/ledger_chain_state")
    );
    assert_eq!(audit_request.method, "POST");
    assert_eq!(
        audit_request.path,
        "/rest/v1/rpc/rpc_append_audit_event_with_ledger"
    );

    let body = audit_request
        .body
        .ok_or_else(|| std::io::Error::other("audit request body should be JSON"))?;
    assert_eq!(body["p_action"], "key_rotation_start");
    assert_eq!(body["p_entry_type"], "key_rotation_started");
    assert_eq!(body["p_result"], "success");
    assert_eq!(body["p_key_version"], 2);
    assert_eq!(body["p_metadata_json"]["old_key_version"], 1);
    assert_eq!(body["p_metadata_json"]["new_key_version"], 2);
    assert_eq!(body["p_payload"]["old_key_version"], 1);
    assert_eq!(body["p_payload"]["new_key_version"], 2);
    let source_event_at = body["p_metadata_json"]["source_event_at"]
        .as_str()
        .ok_or_else(|| std::io::Error::other("source_event_at should be present"))?;
    assert!(SourceEventAt::parse(source_event_at).is_ok());
    assert_eq!(
        required_str(&body["p_source_event_at"], "p_source_event_at")?,
        source_event_at
    );
    assert_eq!(
        required_str(&body["p_source_event_id"], "p_source_event_id")?,
        required_str(&body["p_audit_event_id"], "p_audit_event_id")?
    );
    assert_uuid(&body["p_request_id"], "p_request_id")?;
    assert_uuid(&body["p_audit_event_id"], "p_audit_event_id")?;
    assert_uuid(&body["p_source_event_id"], "p_source_event_id")?;
    assert_uuid(&body["p_ledger_entry_id"], "p_ledger_entry_id")?;
    assert_eq!(body["p_target_secret_id"], Value::Null);
    assert_eq!(body["p_target_secret_version_id"], Value::Null);
    assert_eq!(body["p_actor_user_id"], Value::Null);
    assert_eq!(body["p_actor_device_id"], Value::Null);
    assert_eq!(body["p_error_code"], Value::Null);
    assert_eq!(body["p_sequence_no"], 1);
    assert_eq!(
        body["p_canonicalization_version"],
        Value::from(LEDGER_CANONICALIZATION_VERSION_V1)
    );
    assert_eq!(body["p_hash_algorithm"], LEDGER_HASH_ALGORITHM_SHA3_256);
    assert_eq!(
        body["p_signature_algorithm"],
        LEDGER_SIGNATURE_ALGORITHM_ED25519
    );
    assert_eq!(body["p_signature_key_version"], 1);
    assert_bytea_hex(
        &body["p_previous_entry_hash"],
        "p_previous_entry_hash",
        LEDGER_HASH_LENGTH,
    )?;
    assert_bytea_hex(&body["p_entry_hash"], "p_entry_hash", LEDGER_HASH_LENGTH)?;
    assert_bytea_hex(&body["p_signature"], "p_signature", LEDGER_SIGNATURE_LENGTH)?;

    assert_no_secret_material(&body, "append request body")?;
    assert_no_secret_material(&body["p_metadata_json"], "append metadata")?;
    assert_no_secret_material(&body["p_payload"], "append ledger payload")?;

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

#[test]
fn key_rotation_start_fails_when_append_audit_event_with_ledger_fails()
-> Result<(), Box<dyn std::error::Error>> {
    let (supabase_url, receiver, server_thread) =
        spawn_key_rotation_start_server(500, r#"{"message":"secret internal upstream details"}"#)?;

    let run = run_key_rotation_start(&supabase_url, "append-failure")?;
    let status_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    let chain_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    let audit_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("key rotation server thread panicked"))??;

    assert!(!run.output.status.success());
    assert_eq!(run.output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    assert!(!stdout.contains("key_rotation_start request_id="));
    assert_eq!(status_request.method, "POST");
    assert_eq!(
        status_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(chain_request.method, "GET");
    assert!(
        chain_request
            .path
            .starts_with("/rest/v1/ledger_chain_state")
    );
    assert_eq!(audit_request.method, "POST");
    assert_eq!(
        audit_request.path,
        "/rest/v1/rpc/rpc_append_audit_event_with_ledger"
    );
    let body = audit_request
        .body
        .ok_or_else(|| std::io::Error::other("audit request body should be JSON"))?;
    assert_eq!(body["p_action"], "key_rotation_start");
    assert_eq!(body["p_entry_type"], "key_rotation_started");
    assert_eq!(body["p_result"], "success");
    assert_eq!(body["p_key_version"], 2);
    assert_eq!(body["p_metadata_json"]["old_key_version"], 1);
    assert_eq!(body["p_metadata_json"]["new_key_version"], 2);
    assert_eq!(body["p_payload"]["old_key_version"], 1);
    assert_eq!(body["p_payload"]["new_key_version"], 2);
    assert_no_secret_material(&body, "failed append request body")?;
    assert_no_secret_material(&body["p_metadata_json"], "failed append metadata")?;
    assert_no_secret_material(&body["p_payload"], "failed append ledger payload")?;

    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let combined_output = format!("{stdout}{stderr}");
    assert!(combined_output.contains("supabase returned status 500"));
    assert!(combined_output.contains("response body length"));
    assert!(!combined_output.contains("secret internal upstream details"));
    assert!(!combined_output.contains(SERVICE_ROLE_KEY));
    assert!(!combined_output.contains(PUBLISHABLE_KEY));
    assert!(!run.fallback_path.exists());

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

#[test]
fn envelope_migration_dry_run_does_not_call_apply_rpc() -> Result<(), Box<dyn std::error::Error>> {
    let (supabase_url, receiver, server_thread) = spawn_envelope_migration_dry_run_server()?;

    let run = run_key_rotation_migrate_dry_run(&supabase_url, "envelope-dry-run")?;
    let status_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    let migration_status_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    let list_request = receiver.recv_timeout(std::time::Duration::from_secs(2))?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("dry-run server thread panicked"))??;

    assert!(run.output.status.success());
    assert_eq!(
        status_request.path,
        "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
    );
    assert_eq!(
        migration_status_request.path,
        "/rest/v1/rpc/rpc_envelope_migration_status"
    );
    assert_eq!(
        list_request.path,
        "/rest/v1/rpc/rpc_list_envelope_migration_batch"
    );

    let status_body = migration_status_request
        .body
        .ok_or_else(|| std::io::Error::other("status body should be JSON"))?;
    assert_eq!(status_body["p_secret_id"], Value::Null);
    let list_body = list_request
        .body
        .ok_or_else(|| std::io::Error::other("list body should be JSON"))?;
    assert_eq!(list_body["p_limit"], 100);
    assert_eq!(list_body["p_secret_id"], Value::Null);
    assert_eq!(list_body["p_include_failed"], false);

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["envelope_migration"]["dry_run"], true);
    assert_eq!(parsed["envelope_migration"]["selected_count"], 0);
    assert_eq!(parsed["envelope_migration"]["remaining_legacy_rows"], 7);
    assert_eq!(parsed["envelope_migration"]["migratable_legacy_rows"], 5);
    assert_eq!(parsed["envelope_migration"]["blocked_failure_rows"], 2);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert!(
        stderr.is_empty(),
        "dry-run stderr should be empty: {stderr}"
    );
    assert_no_secret_material(&parsed, "dry-run stdout")?;
    assert!(!run.fallback_path.exists());

    fs::remove_dir_all(run.temp_dir)?;

    Ok(())
}

fn assert_no_secret_material(
    value: &Value,
    label: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    let serialized = serde_json::to_string(value)?;
    let old_master_key_hex = hex::encode(OLD_MASTER_KEY_BYTES);
    let new_master_key_hex = hex::encode(NEW_MASTER_KEY_BYTES);
    let ledger_signing_key_hex = hex::encode(LEDGER_SIGNING_KEY_BYTES);

    for forbidden in [
        "master_key",
        "data_key",
        "encrypted_data_key",
        "ciphertext",
        "jwt",
        "service_role_key",
        SERVICE_ROLE_KEY,
        PUBLISHABLE_KEY,
        "secret_key",
        "plaintext",
        old_master_key_hex.as_str(),
        new_master_key_hex.as_str(),
        ledger_signing_key_hex.as_str(),
    ] {
        assert!(
            !serialized.contains(forbidden),
            "{label} should not contain {forbidden}"
        );
    }

    Ok(())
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

fn ledger_append_success_body(request: &CapturedRequest) -> std::io::Result<String> {
    let body = request.body.as_ref().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "ledger append request body is missing",
        )
    })?;
    Ok(json!([{
        "ledger_entry_id": body["p_ledger_entry_id"].clone(),
        "sequence_no": body["p_sequence_no"].clone(),
        "entry_hash": body["p_entry_hash"].clone(),
        "chain_last_sequence_no": body["p_sequence_no"].clone(),
        "chain_last_entry_hash": body["p_entry_hash"].clone(),
        "replayed": false,
    }])
    .to_string())
}

fn required_str<'a>(
    value: &'a Value,
    field: &'static str,
) -> Result<&'a str, Box<dyn std::error::Error>> {
    value
        .as_str()
        .ok_or_else(|| std::io::Error::other(format!("{field} should be a string")).into())
}

fn assert_uuid(value: &Value, field: &'static str) -> Result<(), Box<dyn std::error::Error>> {
    let text = required_str(value, field)?;
    uuid::Uuid::parse_str(text)?;

    Ok(())
}

fn assert_bytea_hex(
    value: &Value,
    field: &'static str,
    expected_byte_len: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let text = required_str(value, field)?;
    let hex_value = text
        .strip_prefix("\\x")
        .ok_or_else(|| std::io::Error::other(format!("{field} should use bytea hex format")))?;

    assert_eq!(hex_value.len(), expected_byte_len * 2, "{field} length");
    assert!(
        hex_value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{field} should contain only hex digits"
    );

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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_status_contract_cli_rejects_wrong_key_and_skips_next_rpc()
-> Result<(), Box<dyn std::error::Error>> {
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
        .and(path("/rest/v1/rpc/rpc_key_rotation_status"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"key_version":2,"remaining_count":0}])),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_envelope_migration_status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"total_legacy_rows":0,"migratable_legacy_rows":0,"blocked_failure_rows":0,"last_run_at":null,"last_batch_size":null,"last_success_count":null}])))
        .mount(&server).await;
    // Existing incident recording is independent from the status result.
    // An explicitly failing synthetic dedupe RPC exercises its error log.
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_incident_recently_seen"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_json(json!({"message":"synthetic incident failure"})),
        )
        .mount(&server)
        .await;
    let url = server.uri();
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_with_args(
            &url,
            "wrong-status-key",
            &[
                "key-rotation",
                "status",
                "--key-version",
                "1",
                "--format",
                "json",
            ],
        )
        .expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let status_requests: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_key_rotation_status")
        .collect();
    let next = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_envelope_migration_status")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let reported_wrong_version = serde_json::from_str::<Value>(&stdout)
        .ok()
        .is_some_and(|v| v["key_rotation"]["key_version"] == 2);
    eprintln!(
        "CLI status exit={:?}, stdout_bytes={}, reported_wrong_version={}, followup_rpc={next}",
        run.output.status.code(),
        run.output.stdout.len(),
        reported_wrong_version
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(status_requests.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&status_requests[0].body)?,
        json!({"p_key_version":1})
    );
    let incident_attempts = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let status_result_emitted = stdout.contains("\"key_rotation\":");
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    eprintln!(
        "CLI status result emitted={status_result_emitted}, incident_attempts={incident_attempts}, incident_log={}",
        stdout.contains("key rotation incident recording failed")
    );
    assert_eq!(run.output.status.code(), Some(2));
    assert!(!status_result_emitted);
    assert!(!reported_wrong_version);
    assert_eq!(next, 0);
    assert_eq!(incident_attempts, 1);
    assert!(stdout.contains("key rotation incident recording failed"));
    assert!(stderr.contains("key rotation status RPC returned inconsistent summary"));
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

async fn assert_key_rotation_complete_receipt(
    response: Value,
    success: bool,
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
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(ledger_chain_head_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_complete_key_rotation"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response.clone()))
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
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_with_args(
            &url,
            label,
            &[
                "key-rotation",
                "complete",
                "--old-key-version",
                "1",
                "--new-key-version",
                "2",
            ],
        )
        .expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let complete: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_complete_key_rotation")
        .collect();
    let incident = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let completion = stdout
        .lines()
        .any(|line| line.starts_with("key_rotation_complete request_id="));
    eprintln!(
        "complete {label}: exit={:?}, completion={completion}, complete_rpc={}, incident_rpc={incident}, stdout_bytes={}, stderr_bytes={}",
        run.output.status.code(),
        complete.len(),
        run.output.stdout.len(),
        run.output.stderr.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(complete.len(), 1);
    let body: Value = serde_json::from_slice(&complete[0].body)?;
    assert_eq!(body["p_old_key_version"], 1);
    assert_eq!(body["p_new_key_version"], 2);
    assert_eq!(
        body["p_ledger_entry"]["p_entry_type"],
        "key_rotation_completed"
    );
    assert_eq!(
        body["p_ledger_entry"]["p_payload"],
        json!({"old_key_version":1,"new_key_version":2,"remaining_count":0})
    );
    assert_eq!(body["p_ledger_entry"]["p_request_id"], body["p_request_id"]);
    assert_eq!(
        body["p_ledger_entry"]["p_source_event_id"],
        body["p_audit_event_id"]
    );
    if success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(completion);
        assert!(stdout.contains("remaining_count=0"));
        assert_eq!(incident, 0);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!completion);
        if response.as_array().is_some_and(|r| !r.is_empty()) {
            assert!(stderr.contains("key rotation completion RPC returned inconsistent receipt"));
        } else {
            assert!(stderr.contains("supabase RPC returned no rows"));
        }
        assert_eq!(incident, 1);
        assert!(stdout.contains("key rotation incident recording failed"));
    }
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_complete_receipt_zero() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_complete_receipt(json!([{"remaining_count":0}]), true, "zero").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_complete_receipt_positive() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_complete_receipt(json!([{"remaining_count":3}]), false, "positive").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_complete_receipt_negative() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_complete_receipt(json!([{"remaining_count":-1}]), false, "negative").await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_complete_receipt_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_complete_receipt(
        json!([{"remaining_count":0},{"remaining_count":0}]),
        false,
        "duplicate",
    )
    .await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_complete_receipt_conflicting() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_complete_receipt(
        json!([{"remaining_count":0},{"remaining_count":3}]),
        false,
        "conflicting",
    )
    .await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_complete_receipt_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_complete_receipt(json!([]), false, "empty").await
}

async fn assert_key_rotation_apply_receipt(
    response: Value,
    before_count: u64,
    success: bool,
    label: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    use mipsorcu::{
        DekPlaintext, EnvVarKek, KekProvider, KekVersion, MasterKey, SecretId, WrappedDek,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let old_key = EnvVarKek::single(
        KekVersion::new(1)?,
        MasterKey::from_bytes(OLD_MASTER_KEY_BYTES),
    )?;
    let new_key = EnvVarKek::single(
        KekVersion::new(2)?,
        MasterKey::from_bytes(NEW_MASTER_KEY_BYTES),
    )?;
    let secret_id = SecretId::parse("550e8400-e29b-41d4-a716-446655440000")?;
    let ids = [
        "750e8400-e29b-41d4-a716-446655440000",
        "850e8400-e29b-41d4-a716-446655440000",
    ];
    let mut batch = Vec::new();
    for (index, id) in ids.iter().enumerate() {
        let data_key = DekPlaintext::generate()?;
        let wrapped = old_key.wrap_dek(&data_key)?;
        batch.push(json!({"id":id,"secret_id":secret_id.as_canonical_string(),"version":index+1,"wrapped_dek":format!("\\x{}",hex::encode(wrapped.as_bytes())),"key_version":1,"kek_version":1,"dek_wrap_algorithm":"envvar-xchacha-v2"}));
    }
    let original_batch = batch.clone();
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
        .and(path("/rest/v1/rpc/rpc_list_v02_key_rotation_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(batch))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_key_rotation_status"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"key_version":1,"remaining_count":before_count}])),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_apply_v02_key_rotation_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(response.clone()))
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
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_with_args(
            &url,
            label,
            &[
                "key-rotation",
                "rewrap-v02",
                "--old-key-version",
                "1",
                "--new-key-version",
                "2",
                "--batch-limit",
                "3",
            ],
        )
        .expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let apply: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_apply_v02_key_rotation_batch")
        .collect();
    let incident = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let list: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_list_v02_key_rotation_batch")
        .collect();
    let status: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_key_rotation_status")
        .collect();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout
        .lines()
        .any(|line| line.starts_with("key_rotation_rewrap_v02 request_id="));
    eprintln!(
        "apply {label}: exit={:?}, rewrap_result={result}, apply_rpc={}, incident_rpc={incident}, stdout_bytes={}, stderr_bytes={}",
        run.output.status.code(),
        apply.len(),
        run.output.stdout.len(),
        run.output.stderr.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(apply.len(), 1);
    assert_eq!(list.len(), 1);
    assert_eq!(status.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&list[0].body)?,
        json!({"p_old_key_version":1,"p_limit":3})
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&status[0].body)?,
        json!({"p_key_version":1})
    );
    let body: Value = serde_json::from_slice(&apply[0].body)?;
    assert_eq!(body["p_old_key_version"], 1);
    assert_eq!(body["p_new_key_version"], 2);
    let rows = body["p_rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(row["id"], ids[index]);
        assert_eq!(row["old_wrapped_dek"], original_batch[index]["wrapped_dek"]);
        let encoded = required_str(&row["new_wrapped_dek"], "new_wrapped_dek")?;
        let wrapped = WrappedDek::parse(
            KekVersion::new(2)?,
            &hex::decode(encoded.strip_prefix("\\x").expect("bytea prefix"))?,
        )?;
        let actual = new_key.unwrap_dek(&wrapped)?;
        let old_encoded = required_str(&original_batch[index]["wrapped_dek"], "wrapped_dek")?;
        let expected = old_key.unwrap_dek(&WrappedDek::parse(
            KekVersion::new(1)?,
            &hex::decode(old_encoded.strip_prefix("\\x").expect("bytea prefix"))?,
        )?)?;
        assert!(
            actual.as_bytes() == expected.as_bytes(),
            "rewrapped synthetic data key mismatch"
        );
    }
    assert_eq!(
        body["p_ledger_entry"]["p_entry_type"],
        "key_rotation_reencrypted"
    );
    assert_eq!(
        body["p_ledger_entry"]["p_payload"],
        json!({"old_key_version":1,"new_key_version":2,"batch_size":2,"processed_count":2,"remaining_count":before_count-2})
    );
    assert_eq!(body["p_ledger_entry"]["p_request_id"], body["p_request_id"]);
    assert_eq!(
        body["p_ledger_entry"]["p_source_event_id"],
        body["p_audit_event_id"]
    );
    if success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert!(stdout.contains(&format!(
            "processed_count=2 remaining_count={}",
            before_count - 2
        )));
        assert_eq!(incident, 0);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        if response.as_array().is_some_and(|r| !r.is_empty()) {
            assert!(stderr.contains("key rotation apply RPC returned inconsistent receipt"));
        } else {
            assert!(stderr.contains("supabase RPC returned no rows"));
        }
        assert_eq!(incident, 1);
        assert!(stdout.contains("key rotation incident recording failed"));
    }
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_partial() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(
        json!([{"processed_count":2,"remaining_count":3}]),
        5,
        true,
        "partial",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_finished() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(
        json!([{"processed_count":2,"remaining_count":0}]),
        2,
        true,
        "finished",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(json!([]), 5, false, "empty").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_processed_short() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(
        json!([{"processed_count":1,"remaining_count":3}]),
        5,
        false,
        "processed_short",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_processed_excess() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(
        json!([{"processed_count":3,"remaining_count":3}]),
        5,
        false,
        "processed_excess",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_processed_negative() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(
        json!([{"processed_count":-1,"remaining_count":3}]),
        5,
        false,
        "processed_negative",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_remaining_wrong() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(
        json!([{"processed_count":2,"remaining_count":0}]),
        5,
        false,
        "remaining_wrong",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_remaining_negative() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(
        json!([{"processed_count":2,"remaining_count":-1}]),
        5,
        false,
        "remaining_negative",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(json!([{"processed_count":2,"remaining_count":3},{"processed_count":2,"remaining_count":3}]),5,false,"duplicate").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_apply_receipt_conflicting() -> Result<(), Box<dyn std::error::Error>> {
    assert_key_rotation_apply_receipt(json!([{"processed_count":2,"remaining_count":3},{"processed_count":1,"remaining_count":4}]),5,false,"conflicting").await
}

async fn assert_rotation_list_set(
    label: &'static str,
    success: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use mipsorcu::{
        DekPlaintext, EnvVarKek, KekProvider, KekVersion, MasterKey, SecretId, WrappedDek,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let old_key = EnvVarKek::single(
        KekVersion::new(1)?,
        MasterKey::from_bytes(OLD_MASTER_KEY_BYTES),
    )?;
    let new_key = EnvVarKek::single(
        KekVersion::new(2)?,
        MasterKey::from_bytes(NEW_MASTER_KEY_BYTES),
    )?;
    let secret_id = SecretId::parse("550e8400-e29b-41d4-a716-446655440000")?;
    let ids = [
        "750e8400-e29b-41d4-a716-4466554400aa",
        "850e8400-e29b-41d4-a716-4466554400bb",
    ];
    let mut batch = Vec::new();
    for (index, id) in ids.iter().enumerate() {
        let data_key = DekPlaintext::generate()?;
        let wrapped = old_key.wrap_dek(&data_key)?;
        batch.push(json!({"id":id,"secret_id":secret_id.as_canonical_string(),"version":index+1,"wrapped_dek":format!("\\x{}",hex::encode(wrapped.as_bytes())),"key_version":1,"kek_version":1,"dek_wrap_algorithm":"envvar-xchacha-v2"}));
    }
    let limit = if label == "over_limit" { 1 } else { 2 };
    match label {
        "duplicate_id" => batch[1]["id"] = json!(ids[0].to_uppercase()),
        "duplicate_logical" => {
            batch[1]["version"] = json!(1);
            batch[1]["secret_id"] = json!(secret_id.as_canonical_string().to_uppercase());
        }
        "invalid_id" => batch[1]["id"] = json!("invalid-version-id"),
        "wrong_key" => batch[1]["key_version"] = json!(2),
        "empty" => batch.clear(),
        _ => {}
    }
    let expected = batch.clone();
    let count = batch.len();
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
        .and(path("/rest/v1/rpc/rpc_list_v02_key_rotation_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(batch))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_key_rotation_status"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"key_version":1,"remaining_count":5}])),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_apply_v02_key_rotation_batch"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"processed_count":count,"remaining_count":5-count}])),
        )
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
    let run = tokio::task::spawn_blocking(move || {
        let limit_text = limit.to_string();
        let mut args = vec![
            "key-rotation",
            "rewrap-v02",
            "--batch-limit",
            &limit_text,
            "--new-key-version",
            "2",
            "--old-key-version",
            "1",
        ];
        if label == "dry_run_extra" {
            args.extend(["--dry-run", "true"]);
        }
        run_key_rotation_with_args(&url, label, &args).expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let lists: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_list_v02_key_rotation_batch")
        .collect();
    let applies: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_apply_v02_key_rotation_batch")
        .collect();
    let status = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_key_rotation_status")
        .count();
    let chain = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/ledger_chain_state")
        .count();
    let incident = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_incident_recently_seen")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout
        .lines()
        .any(|line| line.starts_with("key_rotation_rewrap_v02 "));
    let mut submitted = 0;
    for apply in &applies {
        let body: Value = serde_json::from_slice(&apply.body)?;
        let rows = body["p_rows"].as_array().expect("rows");
        submitted += rows.len();
        assert_eq!(rows.len(), count);
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row["id"], expected[index]["id"]);
            assert_eq!(row["old_wrapped_dek"], expected[index]["wrapped_dek"]);
            let encoded = required_str(&row["new_wrapped_dek"], "new_wrapped_dek")?;
            let wrapped = WrappedDek::parse(
                KekVersion::new(2)?,
                &hex::decode(encoded.strip_prefix("\\x").expect("bytea prefix"))?,
            )?;
            let actual = new_key.unwrap_dek(&wrapped)?;
            let old_encoded = required_str(&expected[index]["wrapped_dek"], "wrapped_dek")?;
            let expected = old_key.unwrap_dek(&WrappedDek::parse(
                KekVersion::new(1)?,
                &hex::decode(old_encoded.strip_prefix("\\x").expect("bytea prefix"))?,
            )?)?;
            assert!(
                actual.as_bytes() == expected.as_bytes(),
                "synthetic rewrapped data key mismatch"
            );
        }
        assert_eq!(
            body["p_ledger_entry"]["p_payload"],
            json!({"old_key_version":1,"new_key_version":2,"batch_size":count,"processed_count":count,"remaining_count":5-count})
        );
    }
    eprintln!(
        "rotation list {label}: exit={:?}, result={result}, list_rpc={}, apply_rpc={}, submitted={submitted}, status_rpc={status}, chain_rpc={chain}, incident_rpc={incident}",
        run.output.status.code(),
        lists.len(),
        applies.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    if label == "dry_run_extra" {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert!(
            requests.is_empty(),
            "unsupported flag must be refused before any RPC"
        );
        assert!(stderr.contains("unsupported option for key rotation command"));
        return Ok(());
    }
    assert_eq!(lists.len(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&lists[0].body)?,
        json!({"p_old_key_version":1,"p_limit":limit})
    );
    if success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert_eq!(applies.len(), usize::from(count > 0));
        assert_eq!(status, 1);
        if count == 0 {
            assert!(stdout.contains("processed_count=0 remaining_count=5"));
        }
        assert_eq!(chain, usize::from(count > 0));
        assert_eq!(incident, 0);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert!(applies.is_empty());
        assert_eq!(status, 0);
        assert_eq!(chain, 0);
        assert_eq!(incident, 1);
        assert!(
            stderr.contains("v0.2 key rotation list RPC returned inconsistent batch")
                || (label == "wrong_key"
                    && stderr.contains(
                        "rotation row key_version does not match requested old key version"
                    ))
        );
        assert!(!stderr.contains("invalid-version-id"));
    }
    assert!(!stdout.contains("synthetic incident failure"));
    assert!(!stderr.contains("synthetic incident failure"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_list_set_normal() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("normal", true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_list_set_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("empty", true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_list_set_over_limit() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("over_limit", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_list_set_duplicate_id() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("duplicate_id", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_list_set_duplicate_logical() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("duplicate_logical", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_list_set_invalid_id() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("invalid_id", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_list_set_wrong_key() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("wrong_key", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_unknown_flag_rewrap_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_list_set("dry_run_extra", false).await
}

async fn assert_rotation_command_options(
    command: &'static str,
    extra: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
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
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(ledger_chain_head_body(), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_append_audit_event_with_ledger"))
       .respond_with(|request:&Request| {
           let body:Value=serde_json::from_slice(&request.body).expect("request JSON");
           let entry=&body;
           ResponseTemplate::new(200).set_body_json(json!([{"ledger_entry_id":entry["p_ledger_entry_id"],"sequence_no":entry["p_sequence_no"],"entry_hash":entry["p_entry_hash"],"chain_last_sequence_no":entry["p_sequence_no"],"chain_last_entry_hash":entry["p_entry_hash"],"replayed":false}]))
       }).mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_complete_key_rotation"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"remaining_count":0}])))
        .mount(&server)
        .await;
    let url = server.uri();
    let run = tokio::task::spawn_blocking(move || {
        let mut args = vec![
            "key-rotation",
            command,
            "--new-key-version",
            "2",
            "--old-key-version",
            "1",
        ];
        if extra {
            args.extend(["--batch-limit", "1"]);
        }
        run_key_rotation_with_args(&url, command, &args).expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| {
            matches!(
                r.url.path(),
                "/rest/v1/rpc/rpc_append_audit_event_with_ledger"
                    | "/rest/v1/rpc/rpc_complete_key_rotation"
            )
        })
        .collect();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout
        .lines()
        .any(|line| line.starts_with(&format!("key_rotation_{command} request_id=")));
    eprintln!(
        "rotation options {command} extra={extra}: exit={:?}, result={result}, all_rpc={}, write_rpc={}",
        run.output.status.code(),
        requests.len(),
        writes.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    if extra {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert!(requests.is_empty());
        assert!(stderr.contains("unsupported option for key rotation command"));
    } else {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert_eq!(writes.len(), 1);
    }
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_unknown_flag_start() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_command_options("start", true).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_unknown_flag_complete() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_command_options("complete", true).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_unknown_flag_normal_start() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_command_options("start", false).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_unknown_flag_normal_complete() -> Result<(), Box<dyn std::error::Error>> {
    assert_rotation_command_options("complete", false).await
}

async fn assert_signature_write_options(
    command: &'static str,
    case: &'static str,
    success: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    let server = MockServer::start().await;
    let mut bytes = [0u8; LEDGER_ED25519_SECRET_KEY_LENGTH];
    getrandom::fill(&mut bytes)?;
    let new_key =
        LedgerSigningKey::from_secret_key_bytes(LedgerSignatureKeyVersion::new(2)?, &bytes)?
            .verification_key();
    let target_hex = hex::encode(new_key.as_bytes());
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
        ))
        .and(body_json(json!({"p_key_version":1})))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(ledger_signing_public_key_status_body(), "application/json"),
        )
        .mount(&server)
        .await;
    let status = if command == "activate" {
        "created"
    } else {
        "active"
    };
    Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_get_ledger_signing_public_key_status")).and(body_json(json!({"p_key_version":2})))
       .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"key_version":2,"public_key":format!("\\x{target_hex}"),"public_key_fingerprint":new_key.fingerprint_hex(),"algorithm":"ed25519","status":status,"created_at":"2026-05-13T00:00:00Z","activated_at":null,"retired_at":null}]))).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200).set_body_raw(ledger_chain_head_body(), "application/json"),
        )
        .mount(&server)
        .await;
    let write_path = format!("/rest/v1/rpc/rpc_{command}_ledger_signing_public_key_with_ledger");
    Mock::given(method("POST")).and(path(&write_path))
       .respond_with(move |r:&Request|{
           let body:Value=serde_json::from_slice(&r.body).expect("request JSON");
           let mut row = json!({"ledger_entry_id":body["p_ledger_entry_id"],"sequence_no":body["p_sequence_no"],"entry_hash":body["p_entry_hash"],"chain_last_sequence_no":body["p_sequence_no"],"chain_last_entry_hash":body["p_entry_hash"],"replayed":false});
           let seq=body["p_sequence_no"].as_u64().expect("sequence");
           let wrong_hash=json!(format!("\\x{}", "ab".repeat(32)));
           match case {
               "receipt_id" => row["ledger_entry_id"]=json!("00000000-0000-4000-8000-000000000001"),
               "receipt_sequence" => { row["sequence_no"]=json!(seq+1); row["chain_last_sequence_no"]=json!(seq+1); }
               "receipt_hash" => { row["entry_hash"]=wrong_hash.clone(); row["chain_last_entry_hash"]=wrong_hash.clone(); }
               "receipt_later_head" => { row["chain_last_sequence_no"]=json!(seq+1); row["chain_last_entry_hash"]=wrong_hash.clone(); }
               "receipt_bad_head" => row["chain_last_entry_hash"]=wrong_hash.clone(),
               "receipt_replay_later" => { row["replayed"]=json!(true); row["chain_last_sequence_no"]=json!(seq+1); row["chain_last_entry_hash"]=wrong_hash.clone(); }
               "receipt_replay_earlier" => { row["replayed"]=json!(true); row["chain_last_sequence_no"]=json!(seq-1); row["chain_last_entry_hash"]=json!(format!("\\x{}", "00".repeat(32))); }
               "receipt_replay_bad_hash" => { row["replayed"]=json!(true); row["chain_last_entry_hash"]=wrong_hash.clone(); }
               _ => {}
           }
           let rows=match case {
               "receipt_empty" => json!([]),
               "receipt_duplicate" => json!([row.clone(),row]),
               "receipt_conflict" => { let mut second=row.clone(); second["entry_hash"]=wrong_hash; json!([row,second]) },
               _ => json!([row])
           };
           ResponseTemplate::new(200).set_body_json(rows)
       }).mount(&server).await;
    let url = server.uri();
    let run = tokio::task::spawn_blocking(move || {
        let mut args = vec!["signature-key", command];
        if case == "duplicate_version" {
            args.extend(["--key-version", "1"])
        }
        if command == "create" {
            args.extend(["--public-key-hex", target_hex.as_str()]);
        }
        args.extend(["--key-version", "2"]);
        match case {
            "dry_run" => args.extend(["--dry-run", "true"]),
            "duplicate_public" => args.extend(["--public-key-hex", target_hex.as_str()]),
            "inapplicable" => args.extend(["--public-key-hex", target_hex.as_str()]),
            _ => {}
        }
        run_key_rotation_with_args(&url, case, &args).expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == write_path)
        .collect();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let result = stdout
        .lines()
        .any(|line| line.starts_with("signature_key_") && line.contains("key_version=2"));
    for req in &writes {
        let body: Value = serde_json::from_slice(&req.body)?;
        assert_eq!(body["p_payload"]["signature_key_version"], 2);
        assert_eq!(body["p_metadata_json"]["signature_key_version"], 2);
        assert_eq!(
            body["p_payload"]["public_key_fingerprint"],
            new_key.fingerprint_hex()
        );
    }
    eprintln!(
        "signature write {command}/{case}: exit={:?}, result={result}, rpc={}, write_rpc={}",
        run.output.status.code(),
        requests.len(),
        writes.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    if success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        assert_eq!(writes.len(), 1);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        if case.starts_with("receipt_") {
            assert_eq!(writes.len(), 1);
            let expected = match case {
                "receipt_empty" => "no rows",
                "receipt_duplicate" | "receipt_conflict" => "multiple rows",
                "receipt_id" | "receipt_sequence" | "receipt_hash" => {
                    "does not match submitted entry"
                }
                _ => "inconsistent chain head",
            };
            assert!(
                stderr.to_ascii_lowercase().contains(expected),
                "unexpected diagnostic: {stderr}"
            );
        } else {
            assert!(requests.is_empty());
            assert!(stderr.contains("invalid option for signature key command"));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_create_normal() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("create", "normal", true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_activate_normal() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("activate", "normal", true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_retire_normal() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("retire", "normal", true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_create_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("create", "dry_run", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_activate_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("activate", "dry_run", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_retire_dry_run() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("retire", "dry_run", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_retire_duplicate_version() -> Result<(), Box<dyn std::error::Error>>
{
    assert_signature_write_options("retire", "duplicate_version", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_create_duplicate_public() -> Result<(), Box<dyn std::error::Error>>
{
    assert_signature_write_options("create", "duplicate_public", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_write_options_activate_inapplicable() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("activate", "inapplicable", false).await
}

async fn assert_signature_status_contract(
    case: &'static str,
    success: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    let server = MockServer::start().await;
    let mut good: Vec<Value> = serde_json::from_str(&ledger_signing_public_key_status_body())?;
    let fingerprint = good[0]["public_key_fingerprint"]
        .as_str()
        .expect("fingerprint")
        .to_owned();
    let wrong_fp = "00".repeat(32);
    assert_ne!(fingerprint, wrong_fp);
    let mut response = good.clone();
    match case {
        "wrong_version" | "active_wrong_version" => response[0]["key_version"] = json!(2),
        "wrong_fingerprint" => response[0]["public_key_fingerprint"] = json!(wrong_fp),
        "uppercase_fingerprint" => {
            response[0]["public_key_fingerprint"] = json!(fingerprint.to_uppercase())
        }
        "duplicate" => response.push(response[0].clone()),
        "conflicting" => {
            let mut other = response[0].clone();
            other["key_version"] = json!(2);
            response.push(other);
        }
        "empty" => response.clear(),
        _ => {}
    }
    let retire = case == "retire_bad_fingerprint";
    if retire {
        response = good.clone();
    }
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
        ))
        .and(body_json(json!({"p_key_version":1})))
        .respond_with(ResponseTemplate::new(200).set_body_json(response))
        .mount(&server)
        .await;
    if retire {
        // The target row claims an unrelated fingerprint for the decoded public key.
        good[0]["key_version"] = json!(2);
        good[0]["public_key_fingerprint"] = json!(wrong_fp);
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
            ))
            .and(body_json(json!({"p_key_version":2})))
            .respond_with(ResponseTemplate::new(200).set_body_json(good))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/rest/v1/ledger_chain_state"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(ledger_chain_head_body(), "application/json"),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_retire_ledger_signing_public_key_with_ledger"))
          .respond_with(|r:&Request|{
              let body:Value=serde_json::from_slice(&r.body).expect("request JSON");
              ResponseTemplate::new(200).set_body_json(json!([{"ledger_entry_id":body["p_ledger_entry_id"],"sequence_no":body["p_sequence_no"],"entry_hash":body["p_entry_hash"],"chain_last_sequence_no":body["p_sequence_no"],"chain_last_entry_hash":body["p_entry_hash"],"replayed":false}]))
          }).mount(&server).await;
    }
    let active = case == "active_wrong_version";
    if active {
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_list_v02_key_rotation_batch"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_incident_recently_seen"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
    }
    let url = server.uri();
    let run = tokio::task::spawn_blocking(move || {
        let args = if retire {
            vec!["signature-key", "retire", "--key-version", "2"]
        } else if active {
            vec![
                "key-rotation",
                "rewrap-v02",
                "--old-key-version",
                "1",
                "--new-key-version",
                "2",
                "--batch-limit",
                "1",
            ]
        } else {
            vec![
                "signature-key",
                "status",
                "--key-version",
                "1",
                "--format",
                "json",
            ]
        };
        run_key_rotation_with_args(&url, case, &args).expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let statuses: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status")
        .collect();
    let writes: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_retire_ledger_signing_public_key_with_ledger")
        .collect();
    let lists = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_list_v02_key_rotation_batch")
        .count();
    let chains = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/ledger_chain_state")
        .count();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let parsed = serde_json::from_str::<Value>(&stdout).ok();
    let result = parsed
        .as_ref()
        .is_some_and(|v| v.get("key_version").is_some())
        || stdout.lines().any(|line| {
            line.starts_with("signature_key_retired ")
                || line.starts_with("key_rotation_rewrap_v02 ")
        });
    for write in &writes {
        let body: Value = serde_json::from_slice(&write.body)?;
        assert_eq!(body["p_payload"]["signature_key_version"], 2);
        assert_eq!(body["p_payload"]["public_key_fingerprint"], wrong_fp);
        assert_eq!(body["p_metadata_json"]["public_key_fingerprint"], wrong_fp);
    }
    eprintln!(
        "signature status {case}: exit={:?}, result={result}, status_rpc={}, list_rpc={lists}, chain_rpc={chains}, write_rpc={}",
        run.output.status.code(),
        statuses.len(),
        writes.len()
    );
    fs::remove_dir_all(&run.temp_dir)?;
    assert_eq!(statuses.len(), if retire { 2 } else { 1 });
    assert_eq!(
        serde_json::from_slice::<Value>(&statuses[0].body)?,
        json!({"p_key_version":1})
    );
    if success {
        assert_eq!(run.output.status.code(), Some(0));
        assert!(result);
        let parsed = parsed.expect("status JSON");
        assert_eq!(parsed["key_version"], 1);
        assert_eq!(parsed["public_key_fingerprint"], fingerprint);
    } else {
        assert_eq!(run.output.status.code(), Some(2));
        assert!(!result);
        assert_eq!(lists, 0);
        assert_eq!(chains, 0);
        assert!(writes.is_empty());
        if case == "empty" {
            assert!(stderr.contains("supabase RPC returned no rows"));
        } else {
            assert!(
                stderr.contains("ledger signing public key status returned inconsistent summary")
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_normal() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_status_contract("normal", true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_wrong_version() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_status_contract("wrong_version", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_wrong_fingerprint() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_status_contract("wrong_fingerprint", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_uppercase_fingerprint() -> Result<(), Box<dyn std::error::Error>>
{
    assert_signature_status_contract("uppercase_fingerprint", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_status_contract("duplicate", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_conflicting() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_status_contract("conflicting", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_status_contract("empty", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_active_wrong_version() -> Result<(), Box<dyn std::error::Error>>
{
    assert_signature_status_contract("active_wrong_version", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_status_contract_retire_bad_fingerprint() -> Result<(), Box<dyn std::error::Error>>
{
    assert_signature_status_contract("retire_bad_fingerprint", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_id() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("create", "receipt_id", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_sequence() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("activate", "receipt_sequence", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_hash() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("retire", "receipt_hash", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_later_head() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("create", "receipt_later_head", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_bad_head() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("activate", "receipt_bad_head", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("retire", "receipt_duplicate", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_conflict() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("create", "receipt_conflict", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("activate", "receipt_empty", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_replay_later() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("retire", "receipt_replay_later", true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_replay_earlier() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("activate", "receipt_replay_earlier", false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_lifecycle_receipt_replay_bad_hash() -> Result<(), Box<dyn std::error::Error>> {
    assert_signature_write_options("create", "receipt_replay_bad_hash", false).await
}

#[derive(Clone, Copy)]
enum V02RotationCase {
    Success,
    WrongVersion,
    DuplicateReceipt,
    EmptyBatch,
}

async fn assert_v02_rotation(case: V02RotationCase) -> Result<(), Box<dyn std::error::Error>> {
    use mipsorcu::{DekPlaintext, EnvVarKek, KekProvider, KekVersion, MasterKey, WrappedDek};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let old_version = KekVersion::new(1)?;
    let new_version = KekVersion::new(2)?;
    let old = EnvVarKek::single(old_version, MasterKey::from_bytes(OLD_MASTER_KEY_BYTES))?;
    let new = EnvVarKek::single(new_version, MasterKey::from_bytes(NEW_MASTER_KEY_BYTES))?;
    let dek = DekPlaintext::generate()?;
    let original = old.wrap_dek(&dek)?;
    let old_bytea = format!("\\x{}", hex::encode(original.as_bytes()));
    let mut batch = json!([{"id":"750e8400-e29b-41d4-a716-446655440000",
        "secret_id":"550e8400-e29b-41d4-a716-446655440000","version":1,
        "wrapped_dek":old_bytea,"dek_wrap_algorithm":"envvar-xchacha-v2","key_version":1,"kek_version":1}]);
    if matches!(case, V02RotationCase::WrongVersion) {
        batch[0]["kek_version"] = json!(2);
    }
    if matches!(case, V02RotationCase::EmptyBatch) {
        batch = json!([]);
    }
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
        .and(path("/rest/v1/rpc/rpc_list_v02_key_rotation_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(batch))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_key_rotation_status"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"key_version":1,"remaining_count":2}])),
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
    let result = if matches!(case, V02RotationCase::DuplicateReceipt) {
        json!([{"processed_count":1,"remaining_count":1},{"processed_count":1,"remaining_count":1}])
    } else {
        json!([{"processed_count":1,"remaining_count":1}])
    };
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_apply_v02_key_rotation_batch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(result))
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
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_with_args(
            &url,
            "v02-rotation",
            &[
                "key-rotation",
                "rewrap-v02",
                "--old-key-version",
                "1",
                "--new-key-version",
                "2",
                "--batch-limit",
                "3",
            ],
        )
        .expect("test CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured requests");
    let applies: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/rest/v1/rpc/rpc_apply_v02_key_rotation_batch")
        .collect();
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    assert_eq!(
        run.output.status.success(),
        matches!(case, V02RotationCase::Success | V02RotationCase::EmptyBatch)
    );
    assert!(!stdout.contains(&old_bytea));
    match case {
        V02RotationCase::Success | V02RotationCase::DuplicateReceipt => {
            assert_eq!(applies.len(), 1);
            let body: Value = serde_json::from_slice(&applies[0].body)?;
            assert_eq!(body["p_rows"][0]["old_wrapped_dek"], old_bytea);
            assert_eq!(
                body["p_rows"][0]["id"],
                "750e8400-e29b-41d4-a716-446655440000"
            );
            let new_bytea = required_str(&body["p_rows"][0]["new_wrapped_dek"], "new wrapped DEK")?;
            let wrapped = WrappedDek::parse(
                new_version,
                &hex::decode(
                    new_bytea
                        .strip_prefix("\\x")
                        .ok_or_else(|| std::io::Error::other("missing bytea prefix"))?,
                )?,
            )?;
            assert_eq!(new.unwrap_dek(&wrapped)?.as_bytes(), dek.as_bytes());
            assert_eq!(
                body["p_ledger_entry"]["p_payload"],
                json!({"old_key_version":1,"new_key_version":2,"batch_size":1,"processed_count":1,"remaining_count":1})
            );
            assert!(!serde_json::to_string(&body["p_ledger_entry"])?.contains(new_bytea));
            assert!(!stdout.contains(new_bytea));
            assert_eq!(
                stdout.contains("key_rotation_rewrap_v02 request_id="),
                matches!(case, V02RotationCase::Success)
            );
        }
        V02RotationCase::WrongVersion => {
            assert!(applies.is_empty());
            assert!(!stdout.contains("key_rotation_rewrap_v02"));
        }
        V02RotationCase::EmptyBatch => {
            assert!(applies.is_empty());
            assert!(stdout.contains("processed_count=0 remaining_count=2"));
        }
    }
    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_v02_cli_rewraps_and_checks_audited_receipt()
-> Result<(), Box<dyn std::error::Error>> {
    assert_v02_rotation(V02RotationCase::Success).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_v02_cli_rejects_wrong_version_without_apply()
-> Result<(), Box<dyn std::error::Error>> {
    assert_v02_rotation(V02RotationCase::WrongVersion).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_v02_cli_rejects_duplicate_receipt() -> Result<(), Box<dyn std::error::Error>>
{
    assert_v02_rotation(V02RotationCase::DuplicateReceipt).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_rotation_v02_cli_empty_batch_reports_global_remaining_count()
-> Result<(), Box<dyn std::error::Error>> {
    assert_v02_rotation(V02RotationCase::EmptyBatch).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_key_bootstrap_plan_is_retired_and_offline()
-> Result<(), Box<dyn std::error::Error>> {
    let server = wiremock::MockServer::start().await;
    let url = server.uri();
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_with_args(
            &url,
            "bootstrap-plan",
            &["signature-key", "bootstrap-plan", "--format", "sql"],
        )
        .expect("test CLI")
    })
    .await?;
    assert_eq!(run.output.status.code(), Some(2));
    assert!(run.output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&run.output.stderr).contains("bootstrap-plan"));
    assert!(
        server
            .received_requests()
            .await
            .expect("captured requests")
            .is_empty()
    );
    assert!(!run.fallback_path.exists());
    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_key_bootstrap_requires_both_bound_receipts()
-> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    for case in [
        "success",
        "wrong_second_hash",
        "duplicate_rows",
        "unavailable",
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_bootstrap_ledger_signing_public_key_with_ledger",
            ))
            .respond_with(move |request: &Request| {
                if case == "unavailable" {
                    return ResponseTemplate::new(503);
                }
                let value: Value = serde_json::from_slice(&request.body).expect("request JSON");
                let receipt = |v: &Value| {
                    json!({
                        "ledger_entry_id":v["p_ledger_entry_id"],
                        "sequence_no":v["p_sequence_no"],
                        "entry_hash":v["p_entry_hash"],
                        "chain_last_sequence_no":v["p_sequence_no"],
                        "chain_last_entry_hash":v["p_entry_hash"],
                        "replayed":false, "auxiliary_receipt":null,
                    })
                };
                let mut row = json!({
                    "out_key_version":value["p_key_version"],
                    "out_public_key":value["p_public_key"],
                    "created_entry":receipt(&value["p_created"]),
                    "activated_entry":receipt(&value["p_activated"]),
                    "replayed":false,
                });
                if case == "wrong_second_hash" {
                    row["activated_entry"]["entry_hash"] = json!(format!("\\x{}", "ff".repeat(32)));
                }
                ResponseTemplate::new(200).set_body_json(if case == "duplicate_rows" {
                    json!([row.clone(), row])
                } else {
                    json!([row])
                })
            })
            .expect(1)
            .mount(&server)
            .await;
        let url = server.uri();
        let run = tokio::task::spawn_blocking(move || {
            run_key_rotation_with_args(
                &url,
                case,
                &["signature-key", "bootstrap", "--key-version", "1"],
            )
            .expect("test CLI")
        })
        .await?;
        assert_eq!(run.output.status.success(), case == "success");
        if case != "success" {
            assert!(run.output.stdout.is_empty());
        }
        let requests = server.received_requests().await.expect("captured requests");
        assert_eq!(
            requests.len(),
            1,
            "no active-key lookup, head query or retry"
        );
        let captured: Value = serde_json::from_slice(&requests[0].body)?;
        assert_eq!(captured.as_object().expect("RPC object").len(), 4);
        let key = LedgerSigningKey::from_secret_key_bytes(
            LedgerSignatureKeyVersion::new(1)?,
            &LEDGER_SIGNING_KEY_BYTES,
        )?
        .verification_key();
        assert_eq!(
            captured["p_public_key"],
            json!(format!("\\x{}", hex::encode(key.as_bytes())))
        );
        assert_eq!(captured["p_key_version"], 1);
        let first = &captured["p_created"];
        let second = &captured["p_activated"];
        assert_eq!(first["p_entry_type"], "signature_key_created");
        assert_eq!(second["p_entry_type"], "signature_key_activated");
        assert_eq!(first["p_sequence_no"], 1);
        assert_eq!(second["p_sequence_no"], 2);
        assert_eq!(
            first["p_previous_entry_hash"],
            json!(format!("\\x{}", "00".repeat(32)))
        );
        assert_eq!(second["p_previous_entry_hash"], first["p_entry_hash"]);
        for record in [first, second] {
            assert_eq!(record["p_source_event_id"], record["p_audit_event_id"]);
            assert_eq!(record["p_signature_key_version"], 1);
            assert_eq!(
                record["p_payload"]["public_key_fingerprint"],
                key.fingerprint_hex()
            );
            assert_eq!(record["p_result"], "success");
            assert!(record["p_actor_user_id"].is_null());
            assert_eq!(
                record["p_signature"].as_str().expect("signature").len(),
                130
            );
        }
        let raw = String::from_utf8(requests[0].body.clone())?;
        assert!(!raw.contains(&hex::encode(LEDGER_SIGNING_KEY_BYTES)));
        assert!(!run.fallback_path.exists());
        fs::remove_dir_all(run.temp_dir)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signature_key_bootstrap_plan_rejects_wrong_options_offline()
-> Result<(), Box<dyn std::error::Error>> {
    let server = wiremock::MockServer::start().await;
    for args in [
        vec!["signature-key", "bootstrap-plan"],
        vec!["signature-key", "bootstrap-plan", "--format", "json"],
        vec![
            "signature-key",
            "bootstrap-plan",
            "--format",
            "sql",
            "--key-version",
            "2",
        ],
        vec![
            "signature-key",
            "bootstrap-plan",
            "--format",
            "sql",
            "--format",
            "sql",
        ],
    ] {
        let url = server.uri();
        let run = tokio::task::spawn_blocking(move || {
            run_key_rotation_with_args(&url, "bootstrap-invalid", &args).expect("test CLI")
        })
        .await?;
        assert_eq!(run.output.status.code(), Some(2));
        assert!(run.output.stdout.is_empty());
        fs::remove_dir_all(run.temp_dir)?;
    }
    assert!(
        server
            .received_requests()
            .await
            .expect("captured requests")
            .is_empty()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_legacy_rewrap_rejects_before_any_rpc() -> Result<(), Box<dyn std::error::Error>> {
    let server = wiremock::MockServer::start().await;
    let url = server.uri();
    let run = tokio::task::spawn_blocking(move || {
        run_key_rotation_with_args(
            &url,
            "retired-legacy-rewrap",
            &[
                "key-rotation",
                "rewrap",
                "--old-key-version",
                "1",
                "--new-key-version",
                "2",
                "--batch-limit",
                "2",
            ],
        )
        .expect("CLI")
    })
    .await?;
    assert_eq!(run.output.status.code(), Some(2));
    assert!(run.output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&run.output.stderr).contains("legacy rewrap has been retired"));
    assert!(server.received_requests().await.unwrap().is_empty());
    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

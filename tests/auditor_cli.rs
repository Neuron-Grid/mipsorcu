use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use mipsorcu::{
    LEDGER_ED25519_SECRET_KEY_LENGTH, LedgerEntryDraft, LedgerEntryDraftParts, LedgerEntryId,
    LedgerEntryType, LedgerHash, LedgerPayload, LedgerResult, LedgerSequenceNo,
    LedgerSignatureKeyVersion, LedgerSigningKey, MASTER_KEY_LENGTH, RequestId, SourceEventAt,
};
use serde_json::{Value, json};

const SERVICE_ROLE_KEY: &str = "service-role-key";
const PUBLISHABLE_KEY: &str = "publishable-key";
const MASTER_KEY_BYTES: [u8; MASTER_KEY_LENGTH] = [11u8; MASTER_KEY_LENGTH];
const LEDGER_SIGNING_KEY_BYTES: [u8; LEDGER_ED25519_SECRET_KEY_LENGTH] =
    [9u8; LEDGER_ED25519_SECRET_KEY_LENGTH];

#[derive(Debug)]
#[expect(
    dead_code,
    reason = "fields retained for HTTP request capture consistency with key_rotation_cli tests"
)]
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

struct AuditorCliRun {
    output: Output,
    temp_dir: PathBuf,
    #[expect(
        dead_code,
        reason = "retained for cleanup audit check parity with key_rotation_cli tests"
    )]
    fallback_path: PathBuf,
}

fn temp_dir(test_name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("mipsorcu-auditor-cli-{test_name}-{unique}"))
}

fn spawn_auditor_server(
    status: u16,
    body: &'static str,
) -> Result<TestServerHandle, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        let mut attempts = 0;
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false)?;
                    let request = read_http_request(&mut stream)?;
                    sender.send(request).map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::BrokenPipe,
                            "captured request receiver was dropped",
                        )
                    })?;
                    write_http_response(&mut stream, status, "OK", body)?;
                    return Ok(());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    attempts += 1;
                    if attempts > 200 {
                        // Give up after ~2 seconds (200 * 10ms)
                        return Ok(());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
    });
    Ok((format!("http://{addr}"), receiver, thread))
}

fn run_auditor_verify(
    supabase_url: &str,
    test_name: &str,
    from_seq: u64,
    to_seq: u64,
) -> Result<AuditorCliRun, Box<dyn std::error::Error>> {
    let temp_dir = temp_dir(test_name);
    let key_dir = temp_dir.join("keys");
    let fallback_path = temp_dir.join("audit-fallback-current.jsonl");
    let fallback_archive_dir = temp_dir.join("audit-fallback-archive");
    fs::create_dir_all(&key_dir)?;
    fs::write(key_dir.join("1.key"), hex::encode(MASTER_KEY_BYTES))?;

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
            "auditor",
            "verify",
            "--from-sequence",
            &from_seq.to_string(),
            "--to-sequence",
            &to_seq.to_string(),
            "--format",
            "json",
        ])
        .output()?;

    Ok(AuditorCliRun {
        output,
        temp_dir,
        fallback_path,
    })
}

fn run_mipsorcu_args_without_server(
    args: &[&str],
    test_name: &str,
) -> Result<AuditorCliRun, Box<dyn std::error::Error>> {
    let temp_dir = temp_dir(test_name);
    let key_dir = temp_dir.join("keys");
    let fallback_path = temp_dir.join("audit-fallback-current.jsonl");
    let fallback_archive_dir = temp_dir.join("audit-fallback-archive");
    fs::create_dir_all(&key_dir)?;
    fs::write(key_dir.join("1.key"), hex::encode(MASTER_KEY_BYTES))?;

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
        .env("MIPSORCU_SUPABASE_URL", "http://127.0.0.1:9")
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

    Ok(AuditorCliRun {
        output,
        temp_dir,
        fallback_path,
    })
}

fn hash_mismatch_single_entry_body(public_key: [u8; 32]) -> &'static str {
    Box::leak(
        json!([{
            "ledger_entry_id": "00000000-0000-4000-8000-000000000000",
            "sequence_no": 1,
            "entry_hash": "\\x0000000000000000000000000000000000000000000000000000000000000000",
            "previous_entry_hash": "\\x0000000000000000000000000000000000000000000000000000000000000000",
            "signature": "\\x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            "signature_key_version": 1,
            "entry_type": "integrity_check_completed",
            "source_event_at": "2026-04-08T12:00:00Z",
            "request_id": "00000000-0000-4000-8000-000000000000",
            "source_event_id": null,
            "target_secret_id": null,
            "target_secret_version_id": null,
            "actor_user_id": null,
            "actor_device_id": null,
            "result": "success",
            "error_code": null,
            "payload": {},
            "canonicalization_version": 1,
            "hash_algorithm": "sha3-256",
            "signature_algorithm": "ed25519",
            "pk_key_version": 1,
            "pk_public_key": format!("\\x{}", hex::encode(public_key)),
            "pk_algorithm": "ed25519",
            "pk_status": "active",
            "pk_created_at": null,
            "pk_retired_at": null
        }])
        .to_string()
        .into_boxed_str(),
    )
}

fn make_missing_key_test_body() -> &'static str {
    let entry_type = LedgerEntryType::IntegrityCheckCompleted;
    let payload = LedgerPayload::empty(entry_type).expect("valid empty payload");
    let source_event_at =
        SourceEventAt::parse("2026-04-08T12:00:00Z").expect("valid source_event_at");
    let request_id =
        RequestId::parse("00000000-0000-4000-8000-000000000000").expect("valid request_id");
    let previous_hash = LedgerHash::genesis();

    let draft = LedgerEntryDraft::new(LedgerEntryDraftParts {
        ledger_entry_id: LedgerEntryId::parse("00000000-0000-4000-8000-000000000000")
            .expect("valid ledger_entry_id"),
        sequence_no: LedgerSequenceNo::new(1).expect("valid sequence_no"),
        entry_type,
        source_event_at,
        request_id,
        source_event_id: None,
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: LedgerResult::Success,
        error_code: None,
        payload,
        previous_entry_hash: previous_hash,
        signature_key_version: LedgerSignatureKeyVersion::new(99).expect("valid key_version"),
    })
    .expect("valid draft");

    let canonical = draft.canonical_payload().expect("valid canonical");
    let entry_hash = LedgerHash::from_canonical_payload(&canonical);

    let body = json!([{
        "ledger_entry_id": "00000000-0000-4000-8000-000000000000",
        "sequence_no": 1i64,
        "entry_hash": format!("\\x{}", entry_hash.to_hex()),
        "previous_entry_hash": format!("\\x{}", previous_hash.to_hex()),
        "signature": "\\x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "signature_key_version": 99,
        "entry_type": "integrity_check_completed",
        "source_event_at": "2026-04-08T12:00:00Z",
        "request_id": "00000000-0000-4000-8000-000000000000",
        "source_event_id": null,
        "target_secret_id": null,
        "target_secret_version_id": null,
        "actor_user_id": null,
        "actor_device_id": null,
        "result": "success",
        "error_code": null,
        "payload": {},
        "canonicalization_version": 1,
        "hash_algorithm": "sha3-256",
        "signature_algorithm": "ed25519",
        "pk_key_version": null,
        "pk_public_key": null,
        "pk_algorithm": null,
        "pk_status": null,
        "pk_created_at": null,
        "pk_retired_at": null
    }]);

    Box::leak(body.to_string().into_boxed_str())
}

// A normal two-entry chain both signed by the existing synthetic signer, with
// the second exported public-key projection controlled independently.
fn two_entry_chain_body(
    second_key: Option<[u8; 32]>,
    second_status: Option<&str>,
    uppercase_second_key: bool,
) -> Result<&'static str, Box<dyn std::error::Error>> {
    let version = LedgerSignatureKeyVersion::new(1)?;
    let signer = LedgerSigningKey::from_secret_key_bytes(version, &LEDGER_SIGNING_KEY_BYTES)?;
    let first_key = signer.verification_key().as_bytes();
    let mut previous_hash = LedgerHash::genesis();
    let mut rows = Vec::new();
    for sequence in 1..=2u64 {
        let id = format!("00000000-0000-4000-8000-{sequence:012}");
        let draft = LedgerEntryDraft::new(LedgerEntryDraftParts {
            ledger_entry_id: LedgerEntryId::parse(&id)?,
            sequence_no: LedgerSequenceNo::new(sequence)?,
            entry_type: LedgerEntryType::IntegrityCheckCompleted,
            source_event_at: SourceEventAt::parse("2026-04-08T12:00:00Z")?,
            request_id: RequestId::parse(&id)?,
            source_event_id: None,
            target_secret_id: None,
            target_secret_version_id: None,
            actor_user_id: None,
            actor_device_id: None,
            result: LedgerResult::Success,
            error_code: None,
            payload: LedgerPayload::empty(LedgerEntryType::IntegrityCheckCompleted)?,
            previous_entry_hash: previous_hash,
            signature_key_version: version,
        })?;
        let entry = draft.sign(&signer)?;
        let key = if sequence == 1 {
            Some(first_key)
        } else {
            second_key
        };
        let status = if sequence == 1 {
            Some("active")
        } else {
            second_status
        };
        let encoded_key = key.map(|bytes| {
            let hex = if sequence == 2 && uppercase_second_key {
                hex::encode_upper(bytes)
            } else {
                hex::encode(bytes)
            };
            format!("\\x{hex}")
        });
        rows.push(json!({
            "ledger_entry_id": id,
            "sequence_no": sequence,
            "entry_hash": format!("\\x{}", entry.entry_hash().to_hex()),
            "previous_entry_hash": format!("\\x{}", previous_hash.to_hex()),
            "signature": entry.signature().to_bytea_hex(),
            "signature_key_version": 1,
            "entry_type": "integrity_check_completed",
            "source_event_at": "2026-04-08T12:00:00Z",
            "request_id": id,
            "source_event_id": null,
            "target_secret_id": null,
            "target_secret_version_id": null,
            "actor_user_id": null,
            "actor_device_id": null,
            "result": "success",
            "error_code": null,
            "payload": {},
            "canonicalization_version": 1,
            "hash_algorithm": "sha3-256",
            "signature_algorithm": "ed25519",
            "pk_key_version": key.map(|_| 1),
            "pk_public_key": encoded_key,
            "pk_algorithm": key.map(|_| "ed25519"),
            "pk_status": status,
            "pk_created_at": null,
            "pk_activated_at": null,
            "pk_retired_at": null
        }));
        previous_hash = entry.entry_hash();
    }
    Ok(Box::leak(json!(rows).to_string().into_boxed_str()))
}

fn test_public_key() -> Result<[u8; 32], Box<dyn std::error::Error>> {
    Ok(LedgerSigningKey::from_secret_key_bytes(
        LedgerSignatureKeyVersion::new(1)?,
        &LEDGER_SIGNING_KEY_BYTES,
    )?
    .verification_key()
    .as_bytes())
}

fn assert_auditor_rejects_conflicting_projection(
    body: &'static str,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (url, _receiver, thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&url, name, 1, 2)?;
    thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert_no_secret_material(
        &Value::String(format!("{stdout}{stderr}")),
        "conflicting key material CLI output",
    )?;
    let parsed = serde_json::from_str::<Value>(&stdout).ok();
    let conflict_error = stderr.contains("conflicting key material for signature_key_version");
    // Keep negative-control diagnostics non-sensitive.
    println!(
        "{name}: exit={:?}, stdout_bytes={}, stderr_bytes={}, valid={:?}, checked_count={:?}, conflicting_material_error={conflict_error}",
        run.output.status.code(),
        run.output.stdout.len(),
        run.output.stderr.len(),
        parsed.as_ref().and_then(|value| value["valid"].as_bool()),
        parsed
            .as_ref()
            .and_then(|value| value["checked_count"].as_u64())
    );
    assert_eq!(run.output.status.code(), Some(2));
    assert!(stdout.is_empty());
    assert!(conflict_error);
    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_rejects_conflicting_public_keys_in_same_export()
-> Result<(), Box<dyn std::error::Error>> {
    let other_key =
        LedgerSigningKey::from_secret_key_bytes(LedgerSignatureKeyVersion::new(1)?, &[7u8; 32])?
            .verification_key()
            .as_bytes();
    assert_ne!(test_public_key()?, other_key);
    assert_auditor_rejects_conflicting_projection(
        two_entry_chain_body(Some(other_key), Some("active"), false)?,
        "conflicting-public-keys",
    )
}

#[test]
fn auditor_verify_rejects_missing_key_in_second_row_for_known_version()
-> Result<(), Box<dyn std::error::Error>> {
    assert_auditor_rejects_conflicting_projection(
        two_entry_chain_body(None, None, false)?,
        "conflicting-key-presence",
    )
}

#[test]
fn auditor_verify_rejects_conflicting_status_for_same_export_key()
-> Result<(), Box<dyn std::error::Error>> {
    assert_auditor_rejects_conflicting_projection(
        two_entry_chain_body(Some(test_public_key()?), Some("retired"), false)?,
        "conflicting-key-status",
    )
}

#[test]
fn auditor_verify_accepts_identical_key_material_in_multiple_rows()
-> Result<(), Box<dyn std::error::Error>> {
    // Hex letter case is not a difference in the underlying public key bytes.
    let body = two_entry_chain_body(Some(test_public_key()?), Some("active"), true)?;
    let (url, _receiver, thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&url, "identical-repeated-keys", 1, 2)?;
    thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;
    assert!(run.output.status.success());
    let parsed: Value = serde_json::from_slice(&run.output.stdout)?;
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["checked_count"], 2);
    assert_no_secret_material(&parsed, "identical key material CLI output")?;
    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

//  Tests
#[test]
fn auditor_top_level_help_exit_code_0_without_rpc() -> Result<(), Box<dyn std::error::Error>> {
    let run = run_mipsorcu_args_without_server(&["auditor", "--help"], "top-level-help")?;

    assert!(run.output.status.success(), "expected --help to exit 0");
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert!(stdout.contains("mipsorcu auditor verify"));
    assert!(!stderr.contains("auditor Supabase RPC error"));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_help_exit_code_0_without_rpc() -> Result<(), Box<dyn std::error::Error>> {
    let run = run_mipsorcu_args_without_server(&["auditor", "verify", "--help"], "verify-help")?;

    assert!(
        run.output.status.success(),
        "expected verify --help to exit 0"
    );
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert!(stdout.contains("mipsorcu auditor verify"));
    assert!(!stderr.contains("auditor Supabase RPC error"));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_empty_valid_chain_exit_code_0() -> Result<(), Box<dyn std::error::Error>> {
    let body: &'static str = Box::leak(json!([]).to_string().into_boxed_str());
    let (supabase_url, _receiver, server_thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&supabase_url, "empty-valid", 1, 10)?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        run.output.status.success(),
        "expected exit 0 for valid empty chain"
    );

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["checked_count"], 0);
    assert_eq!(parsed["first_sequence_no"], 1);
    assert_eq!(parsed["last_sequence_no"], 10);
    assert_eq!(parsed["first_error"], Value::Null);

    assert_no_secret_material(&parsed, "auditor verify output")?;
    assert!(!stdout.contains(SERVICE_ROLE_KEY));
    assert!(!stdout.contains(PUBLISHABLE_KEY));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_rpc_failure_non_zero_exit() -> Result<(), Box<dyn std::error::Error>> {
    let (supabase_url, _receiver, server_thread) =
        spawn_auditor_server(500, r#"{"message":"internal server error"}"#)?;
    let run = run_auditor_verify(&supabase_url, "rpc-failure", 1, 10)?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        !run.output.status.success(),
        "expected non-zero exit for RPC failure"
    );
    assert_eq!(run.output.status.code(), Some(2));

    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let combined = format!("{stdout}{stderr}");

    assert!(!combined.contains(SERVICE_ROLE_KEY));
    assert!(!combined.contains(PUBLISHABLE_KEY));
    assert!(!combined.contains("internal server error"));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_invalid_range_non_zero_exit() -> Result<(), Box<dyn std::error::Error>> {
    let body: &'static str = Box::leak(json!([]).to_string().into_boxed_str());
    let (supabase_url, _receiver, server_thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&supabase_url, "invalid-range", 10, 5)?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        !run.output.status.success(),
        "expected non-zero exit for invalid range"
    );
    assert_eq!(run.output.status.code(), Some(2));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_json_output_is_parseable() -> Result<(), Box<dyn std::error::Error>> {
    let body: &'static str = Box::leak(json!([]).to_string().into_boxed_str());
    let (supabase_url, _receiver, server_thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&supabase_url, "parseable", 1, 5)?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;

    assert!(parsed["valid"].is_boolean());
    assert!(parsed["checked_count"].is_u64());
    assert!(parsed["first_sequence_no"].is_u64());
    assert!(parsed["last_sequence_no"].is_u64());

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_no_secret_bearing_fields_in_output() -> Result<(), Box<dyn std::error::Error>> {
    // Keep the invalid entry hash/signature for the JSON error-report test,
    // but provide a normal public key derived from the existing test signer.
    let signing_key = LedgerSigningKey::from_secret_key_bytes(
        LedgerSignatureKeyVersion::new(1)?,
        &LEDGER_SIGNING_KEY_BYTES,
    )?;
    let body = hash_mismatch_single_entry_body(signing_key.verification_key().as_bytes());
    let (supabase_url, _receiver, server_thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&supabase_url, "no-secrets", 1, 1)?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let combined = format!("{stdout}{stderr}");

    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(run.output.status.code(), Some(2));
    assert_eq!(parsed["valid"], false);
    assert_eq!(parsed["first_error"]["code"], "entry_hash_mismatch");
    assert_no_secret_material(&parsed, "auditor verify output")?;

    let ledger_signing_key_hex = hex::encode(LEDGER_SIGNING_KEY_BYTES);
    assert!(!combined.contains("plaintext"));
    assert!(!combined.contains("ciphertext"));
    assert!(!combined.contains("encrypted_data_key"));
    assert!(!combined.contains("nonce_or_iv"));
    assert!(!combined.contains("aad_context"));
    assert!(!combined.contains(SERVICE_ROLE_KEY));
    assert!(!combined.contains(PUBLISHABLE_KEY));
    assert!(!combined.contains(&ledger_signing_key_hex));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_weak_key_fails_before_json_report_without_secret_material()
-> Result<(), Box<dyn std::error::Error>> {
    // The original no-secrets fixture used this all-zero, small-order key.
    // Keep it as a dedicated negative control of the key restoration boundary.
    let body = hash_mismatch_single_entry_body([0u8; 32]);
    let (supabase_url, _receiver, server_thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&supabase_url, "weak-key", 1, 1)?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    assert_no_secret_material(
        &Value::String(format!("{stdout}{stderr}")),
        "weak key CLI output",
    )?;
    let parsed = serde_json::from_str::<Value>(&stdout).ok();
    let export_failure =
        stderr.contains("auditor export failure: ledger verification key is invalid");
    // Non-sensitive diagnostic only: no raw output, key material, or input rows.
    println!(
        "weak-key CLI: exit={:?}, stdout_bytes={}, stderr_bytes={}, valid={:?}, first_error={:?}, invalid_key_export_failure={}",
        run.output.status.code(),
        run.output.stdout.len(),
        run.output.stderr.len(),
        parsed.as_ref().and_then(|value| value["valid"].as_bool()),
        parsed
            .as_ref()
            .and_then(|value| value["first_error"]["code"].as_str()),
        export_failure,
    );
    assert_eq!(run.output.status.code(), Some(2));
    assert!(
        stdout.is_empty(),
        "invalid key must not produce a verification report"
    );
    assert!(
        export_failure,
        "weak verification key must fail during export restoration"
    );
    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn auditor_verify_missing_key_non_zero_exit() -> Result<(), Box<dyn std::error::Error>> {
    let body: &'static str = make_missing_key_test_body();
    let (supabase_url, _receiver, server_thread) = spawn_auditor_server(200, body)?;
    let run = run_auditor_verify(&supabase_url, "missing-key", 1, 1)?;
    server_thread
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        !run.output.status.success(),
        "expected non-zero exit for missing key"
    );
    assert_eq!(run.output.status.code(), Some(2));

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["valid"], false);
    let error_code = parsed["first_error"]["code"].as_str().unwrap_or("");
    assert!(!error_code.is_empty(), "first_error.code must be present");
    // Integration test requirement 7: missing key must produce UnknownSignatureKey
    assert_eq!(
        error_code, "unknown_signature_key",
        "expected error code 'unknown_signature_key' for missing key, got '{error_code}'"
    );
    assert!(parsed["first_error"]["sequence_no"].is_u64());

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

//  Helpers

fn assert_no_secret_material(
    value: &Value,
    label: &'static str,
) -> Result<(), Box<dyn std::error::Error>> {
    let serialized = serde_json::to_string(value)?;
    let master_key_hex = hex::encode(MASTER_KEY_BYTES);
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
        "nonce_or_iv",
        "aad_context",
        master_key_hex.as_str(),
        ledger_signing_key_hex.as_str(),
    ] {
        assert!(
            !serialized.contains(forbidden),
            "{label} should not contain {forbidden}"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auxiliary_auditor_cli_verifies_all_pages_and_nonselected_chains()
-> Result<(), Box<dyn std::error::Error>> {
    use mipsorcu::ledger::{AuxiliaryActivation, LedgerChainHead, ObservedAuxiliarySnapshot};
    use mipsorcu::server::ledger_appender::{
        AuxiliaryWriteExpectation, LedgerAppendDraft, LedgerAppendDraftParts, LedgerAppender,
        auxiliary_head_request,
    };
    use mipsorcu::server::supabase::SupabaseClient;
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    use zeroize::{Zeroize, Zeroizing};
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)?;
    let version = LedgerSignatureKeyVersion::new(1)?;
    let signer = LedgerSigningKey::from_secret_key_bytes(version, &seed)?;
    let signing_hex = Zeroizing::new(hex::encode(seed));
    seed.zeroize();
    let key = signer.verification_key();
    let mut wrong_seed = [0u8; 32];
    getrandom::fill(&mut wrong_seed)?;
    let wrong_key =
        LedgerSigningKey::from_secret_key_bytes(version, &wrong_seed)?.verification_key();
    wrong_seed.zeroize();
    let wrong_public_key = wrong_key.as_bytes();
    let global_first = LedgerEntryDraft::new(LedgerEntryDraftParts {
        ledger_entry_id: LedgerEntryId::generate()?,
        sequence_no: LedgerSequenceNo::new(1)?,
        entry_type: LedgerEntryType::IntegrityCheckCompleted,
        source_event_at: SourceEventAt::parse("2026-04-08T12:00:00Z")?,
        request_id: RequestId::generate()?,
        source_event_id: None,
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: LedgerResult::Success,
        error_code: None,
        payload: LedgerPayload::empty(LedgerEntryType::IntegrityCheckCompleted)?,
        previous_entry_hash: LedgerHash::genesis(),
        signature_key_version: version,
    })?
    .sign(&signer)?;
    let prior = LedgerChainHead::new(1, global_first.entry_hash())?;
    let activation = AuxiliaryActivation::sign(prior, &signer).unwrap();
    let digest = activation.digest().unwrap();
    let drafts = (0..65)
        .map(|i| {
            let entry_type = if i == 1 {
                LedgerEntryType::AuditFallbackResent
            } else {
                LedgerEntryType::IntegrityCheckCompleted
            };
            LedgerAppendDraft::new(LedgerAppendDraftParts {
                ledger_entry_id: LedgerEntryId::generate().unwrap(),
                entry_type,
                source_event_at: SourceEventAt::parse("2026-04-08T12:00:00Z").unwrap(),
                request_id: RequestId::generate().unwrap(),
                source_event_id: if i == 0 {
                    Some(mipsorcu::AuditEventId::generate().unwrap())
                } else {
                    None
                },
                target_secret_id: None,
                target_secret_version_id: None,
                actor_user_id: None,
                actor_device_id: None,
                result: LedgerResult::Success,
                error_code: None,
                payload: LedgerPayload::empty(entry_type).unwrap(),
            })
            .unwrap()
        })
        .collect::<Vec<_>>();
    let heads = auxiliary_head_request(&drafts)
        .unwrap()
        .chains()
        .iter()
        .cloned()
        .map(|chain| (chain, LedgerChainHead::genesis()))
        .collect();
    let appender = LedgerAppender::new(
        Arc::new(SupabaseClient::new(
            reqwest::Client::new(),
            "http://127.0.0.1:1".to_owned(),
            SERVICE_ROLE_KEY,
            PUBLISHABLE_KEY,
        )),
        signer,
    );
    let prepared = appender
        .prepare_entries_with_auxiliary(
            &drafts,
            ObservedAuxiliarySnapshot::Active {
                global_head: prior,
                activation: activation.clone(),
                observed_activation_digest: digest,
                heads,
            },
            AuxiliaryWriteExpectation::Active {
                activation_digest: digest,
                activation_prior_head: prior,
                activation_key: &key,
            },
            Some(prior),
        )
        .unwrap();
    let global_head = prepared.last().unwrap().entry().entry_hash();
    let to_global = |entry: &mipsorcu::SignedLedgerEntry| json!({"ledger_entry_id":entry.ledger_entry_id().as_canonical_string(),"sequence_no":entry.sequence_no().get(),"entry_hash":entry.entry_hash().to_bytea_hex(),"previous_entry_hash":entry.previous_entry_hash().to_bytea_hex(),"signature":entry.signature().to_bytea_hex(),"signature_key_version":1,"entry_type":entry.entry_type().as_str(),"source_event_at":entry.source_event_at().as_str(),"request_id":entry.request_id().as_canonical_string(),"source_event_id":entry.source_event_id().map(|id|id.as_canonical_string()),"target_secret_id":null,"target_secret_version_id":null,"actor_user_id":null,"actor_device_id":null,"result":"success","error_code":null,"payload":entry.payload().as_value(),"canonicalization_version":1,"hash_algorithm":"sha3-256","signature_algorithm":"ed25519","pk_key_version":1,"pk_public_key":format!("\\x{}",hex::encode(key.as_bytes())),"pk_algorithm":"ed25519","pk_status":"active","pk_created_at":null,"pk_activated_at":null,"pk_retired_at":null});
    let global = std::iter::once(&global_first)
        .chain(prepared.iter().map(|p| p.entry()))
        .map(to_global)
        .collect::<Vec<_>>();
    let sets=prepared.iter().map(|p|{let e=p.auxiliary_envelope().unwrap();let b=&e["bundle"];json!({"global_ledger_entry_id":b["global_ledger_entry_id"],"global_sequence_no":b["global_sequence_no"],"global_entry_hash":b["global_entry_hash"],"activation_digest":b["activation_digest"],"schema_version":1,"signature_key_version":1,"signature":b["signature"],"link_count":b["chain_links"].as_array().unwrap().len(),"bundle_digest":e["bundle_digest"],"chain_links":b["chain_links"]})}).collect::<Vec<_>>();
    let head_rows = vec![
        json!({"activation_digest":digest.to_hex(),"chain_type":"audit","chain_id":"audit","last_sequence_no":1,"last_global_entry_hash":prepared[0].entry().entry_hash().to_hex()}),
        json!({"activation_digest":digest.to_hex(),"chain_type":"restore_integrity","chain_id":"restore_integrity","last_sequence_no":64,"last_global_entry_hash":global_head.to_hex()}),
    ];
    let summary = json!({"global_head":{"last_sequence_no":66,"last_entry_hash":global_head.to_hex()},"activation":{"schema":"mipsorcu.ledger.auxiliary.activation.v1","prior_global_sequence_no":1,"prior_global_entry_hash":prior.last_entry_hash().to_hex(),"signature_key_version":1,"activation_digest":digest.to_hex(),"signature":activation.signature().to_lower_hex()},"set_count":65,"link_count":65,"head_count":2});
    for case in 0..11 {
        let mock = MockServer::start().await;
        let mut summary_value = summary.clone();
        if case == 8 {
            summary_value["global_head"]["last_sequence_no"] = json!(1000001);
        }
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_auxiliary_verification_summary"))
            .respond_with(move |_: &Request| {
                let mut s = summary_value.clone();
                if case == 7 && calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                    s["global_head"]["last_sequence_no"] = json!(67);
                }
                ResponseTemplate::new(200).set_body_json(s)
            })
            .mount(&mock)
            .await;
        let rows = global.clone();
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_export_ledger_verification_materials",
            ))
            .respond_with(move |request: &Request| {
                let p: Value = request.body_json().unwrap();
                let s = p["p_start_sequence_no"].as_u64().unwrap();
                let e = p["p_end_sequence_no"].as_u64().unwrap();
                assert!(e - s < 64);
                let mut page = rows[(s - 1) as usize..e as usize].to_vec();
                if case == 4 && s == 65 {
                    page[0]["entry_hash"] = json!(format!("\\x{}", "0".repeat(64)));
                }
                if case == 5 && s == 65 {
                    // A second valid public key at the same version across pages
                    // is rejected by the independently pinned registry, not merely
                    // by key decoding or within-page duplicate detection.
                    for row in &mut page {
                        row["pk_public_key"] =
                            json!(format!("\\x{}", hex::encode(wrong_public_key)));
                    }
                }
                ResponseTemplate::new(200).set_body_json(page)
            })
            .mount(&mock)
            .await;
        let rows = sets.clone();
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_auxiliary_verification_sets"))
            .respond_with(move |request: &Request| {
                let p: Value = request.body_json().unwrap();
                let s = p["p_start_sequence_no"].as_u64().unwrap();
                let e = p["p_end_sequence_no"].as_u64().unwrap();
                assert!(e - s < 64 && s >= 2);
                let mut page = rows[(s - 2) as usize..(e - 1) as usize].to_vec();
                if case == 1 && s == 2 {
                    page.remove(1);
                }
                if case == 2 && s == 2 {
                    page[0]["chain_links"].as_array_mut().unwrap().remove(0);
                    page[0]["link_count"] = json!(1);
                }
                if case == 3 && s == 65 {
                    page[0]["bundle_digest"] = json!("0".repeat(64));
                }
                if case == 9 && s == 65 {
                    page.swap(0, 1);
                }
                ResponseTemplate::new(200).set_body_json(page)
            })
            .mount(&mock)
            .await;
        let rows = head_rows.clone();
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_auxiliary_verification_heads"))
            .respond_with(move |request: &Request| {
                let body: Value = request.body_json().unwrap();
                assert_eq!(body["p_limit"], 64);
                let mut page = if body["p_after_chain_id"].is_null() {
                    rows.clone()
                } else {
                    Vec::new()
                };
                if case == 6 && !page.is_empty() {
                    page[0]["last_sequence_no"] = json!(2);
                }
                ResponseTemplate::new(200).set_body_json(page)
            })
            .mount(&mock)
            .await;
        let dir = temp_dir(&format!("aux-verifier-{case}"));
        fs::create_dir_all(&dir)?;
        let url = mock.uri();
        let pin=json!({"schema":"mipsorcu.ledger.auxiliary.operator-pin.v1","deployment_url":url,"activation_digest":digest.to_hex(),"prior_global_sequence_no":1,"prior_global_entry_hash":prior.last_entry_hash().to_hex(),"signature_key_version":1,"public_key":hex::encode(key.as_bytes())}).to_string();
        let registry=json!({"schema":"mipsorcu.ledger.auxiliary.operator-keys.v1","deployment_url":url,"keys":[{"signature_key_version":1,"public_key":hex::encode(key.as_bytes())}]}).to_string();
        let seed = signing_hex.clone();
        let cwd = dir.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_mipsorcu"))
                .current_dir(&cwd)
                .env_clear()
                .env("MIPSORCU_MASTER_KEY", hex::encode(MASTER_KEY_BYTES))
                .env("MIPSORCU_KEY_VERSION", "1")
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
                .env("MIPSORCU_SUPABASE_URL", url)
                .env("MIPSORCU_SUPABASE_SERVICE_ROLE_KEY", SERVICE_ROLE_KEY)
                .env("MIPSORCU_SUPABASE_PUBLISHABLE_KEY", PUBLISHABLE_KEY)
                .env("MIPSORCU_LEDGER_SIGNING_KEY", seed.as_str())
                .env("MIPSORCU_LEDGER_SIGNATURE_KEY_VERSION", "1")
                .env("MIPSORCU_JWT_ISSUER", "issuer")
                .env("MIPSORCU_JWT_AUDIENCE", "authenticated")
                .env("MIPSORCU_JWKS_URL", "http://127.0.0.1:1/jwks")
                .env("MIPSORCU_AUXILIARY_ACTIVATION_PIN", pin)
                .env("MIPSORCU_AUXILIARY_VERIFICATION_KEYS", registry)
                .args([
                    "auditor",
                    "verify-auxiliary",
                    "--chain-type",
                    if case == 10 {
                        "secret"
                    } else {
                        "restore_integrity"
                    },
                    "--chain-id",
                    if case == 10 {
                        "secret:550e8400-e29b-41d4-a716-446655440000"
                    } else {
                        "restore_integrity"
                    },
                    "--format",
                    "json",
                ])
                .output()
        })
        .await??;
        fs::remove_dir_all(dir)?;
        assert_eq!(
            output.status.success(),
            case == 0 || case == 10,
            "auxiliary CLI case {case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if case == 0 || case == 10 {
            let result: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(result["valid"], true);
            assert_eq!(result["global_checked_count"], 66);
            assert_eq!(result["auxiliary_checked_count"], 65);
            assert_eq!(result["checked_chain_count"], 2);
            assert_eq!(result["chain_present"], case != 10);
            assert_eq!(result["chain_entry_count"], if case == 10 { 0 } else { 64 });
        } else {
            assert!(output.stdout.is_empty());
        }
        let requests = mock.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| matches!(
            r.url.path(),
            "/rest/v1/rpc/rpc_auxiliary_verification_summary"
                | "/rest/v1/rpc/rpc_export_ledger_verification_materials"
                | "/rest/v1/rpc/rpc_auxiliary_verification_sets"
                | "/rest/v1/rpc/rpc_auxiliary_verification_heads"
        )));
        if case == 0 {
            assert_eq!(requests.len(), 8);
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auxiliary_operator_plan_emits_only_exact_signed_owner_sql_after_full_prefix_verification()
-> Result<(), Box<dyn std::error::Error>> {
    use mipsorcu::ledger::{AuxiliaryActivation, LedgerChainHead, LedgerSignature};
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    let signer = LedgerSigningKey::from_secret_key_bytes(
        LedgerSignatureKeyVersion::new(1)?,
        &LEDGER_SIGNING_KEY_BYTES,
    )?;
    let key = signer.verification_key();
    let key_hex = hex::encode(key.as_bytes());
    let global: Value = serde_json::from_str(two_entry_chain_body(
        Some(key.as_bytes()),
        Some("active"),
        false,
    )?)?;
    let nonempty_hash = LedgerHash::from_bytea_hex(global[1]["entry_hash"].as_str().unwrap())?;
    for case in 0..9 {
        let mock = MockServer::start().await;
        let n = if case == 8 { 0 } else { 2 };
        let expected_hash = if case == 8 {
            LedgerHash::genesis()
        } else {
            nonempty_hash
        };
        let mut summary = json!({"global_head":{"last_sequence_no":n,"last_entry_hash":expected_hash.to_hex()},"activation":null,"set_count":0,"link_count":0,"head_count":0});
        if case == 1 {
            summary["global_head"]["last_sequence_no"] = json!(3);
        }
        if case == 2 {
            summary["activation"] = json!({"unexpected":"already-active"});
        }
        if case == 3 {
            summary["set_count"] = json!(1);
        }
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_auxiliary_verification_summary"))
            .respond_with(move |_: &Request| {
                let mut s = summary.clone();
                if case == 7 && calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 {
                    s["global_head"]["last_sequence_no"] = json!(3);
                }
                ResponseTemplate::new(200).set_body_json(s)
            })
            .mount(&mock)
            .await;
        let mut status = json!([{"key_version":1,"public_key":format!("\\x{key_hex}"),"public_key_fingerprint":key.fingerprint_hex(),"algorithm":"ed25519","status":"active","created_at":"2026-04-08T12:00:00Z","activated_at":"2026-04-08T12:00:00Z","retired_at":null}]);
        if case == 4 {
            status[0]["status"] = json!("retired");
            status[0]["retired_at"] = json!("2026-04-08T12:01:00Z");
        }
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(status))
            .mount(&mock)
            .await;
        let mut rows = global.clone();
        if case == 5 {
            rows.as_array_mut().unwrap().pop();
        }
        if case == 6 {
            rows[0]["entry_hash"] = json!(format!("\\x{}", "0".repeat(64)));
        }
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_export_ledger_verification_materials",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(rows))
            .mount(&mock)
            .await;
        let dir = temp_dir(&format!("aux-plan-{case}"));
        fs::create_dir_all(&dir)?;
        let url = mock.uri();
        let registry=json!({"schema":"mipsorcu.ledger.auxiliary.operator-keys.v1","deployment_url":url,"keys":[{"signature_key_version":1,"public_key":key_hex}]}).to_string();
        let cwd = dir.clone();
        let expected = expected_hash.to_hex();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_mipsorcu"))
                .current_dir(&cwd)
                .env_clear()
                .env("MIPSORCU_MASTER_KEY", hex::encode(MASTER_KEY_BYTES))
                .env("MIPSORCU_KEY_VERSION", "1")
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
                .env("MIPSORCU_SUPABASE_URL", url)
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
                .env("MIPSORCU_AUXILIARY_VERIFICATION_KEYS", registry)
                .args([
                    "auxiliary",
                    "activation-plan",
                    "--expected-global-sequence",
                    &n.to_string(),
                    "--expected-global-hash",
                    &expected,
                    "--format",
                    "json",
                ])
                .output()
        })
        .await??;
        fs::remove_dir_all(dir)?;
        assert_eq!(
            output.status.success(),
            case == 0 || case == 8,
            "plan case {case}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if case == 0 || case == 8 {
            let result: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(result["database_mutated"], false);
            assert_eq!(result["requires_owner_execution"], true);
            assert_eq!(result["global_checked_count"], n);
            let activation = &result["activation"];
            let pin = &result["operator_pin"];
            let prior = LedgerChainHead::new(n, expected_hash)?;
            let digest = LedgerHash::from_hex(activation["activation_digest"].as_str().unwrap())?;
            let signature =
                LedgerSignature::from_lower_hex(activation["signature"].as_str().unwrap())?;
            let signed = AuxiliaryActivation::from_stored_parts(
                prior,
                LedgerSignatureKeyVersion::new(1)?,
                signature,
            );
            assert!(signed.verify(digest, prior, &key).is_ok());
            assert_eq!(pin["activation_digest"], activation["activation_digest"]);
            assert_eq!(pin["public_key"], key_hex);
            assert_eq!(
                result["owner_sql"],
                format!(
                    "select public.ledger_activate_auxiliary(1,{n},decode('{}','hex'),decode('{}','hex'),1,decode('{key_hex}','hex'),decode('{}','hex'));",
                    expected_hash.to_hex(),
                    digest.to_hex(),
                    signature.to_lower_hex()
                )
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(!stdout.contains(SERVICE_ROLE_KEY));
            assert!(!stdout.contains(PUBLISHABLE_KEY));
            assert!(!stdout.contains(&hex::encode(LEDGER_SIGNING_KEY_BYTES)));
            assert!(!stdout.contains(&hex::encode(MASTER_KEY_BYTES)));
        } else {
            assert!(output.stdout.is_empty());
        }
        let requests = mock.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| matches!(
            r.url.path(),
            "/rest/v1/rpc/rpc_auxiliary_verification_summary"
                | "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
                | "/rest/v1/rpc/rpc_export_ledger_verification_materials"
        )));
        if case == 0 {
            assert_eq!(requests.len(), 4);
        }
        if case == 8 {
            assert_eq!(requests.len(), 3);
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirement_plan_binds_signed_completion_and_read_only_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    use mipsorcu::{AuditEventId, LedgerSignature};
    use sha3::{Digest, Sha3_256};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let version = LedgerSignatureKeyVersion::new(1)?;
    let signer = LedgerSigningKey::from_secret_key_bytes(version, &LEDGER_SIGNING_KEY_BYTES)?;
    let key = signer.verification_key();
    let key_hex = hex::encode(key.as_bytes());
    let id = "00000000-0000-4000-8000-000000000001";
    let audit_id = "00000000-0000-4000-8000-000000000002";
    let payload = json!({"old_key_version":1,"new_key_version":2,"remaining_count":0});
    let entry = LedgerEntryDraft::new(LedgerEntryDraftParts {
        ledger_entry_id: LedgerEntryId::parse(id)?,
        sequence_no: LedgerSequenceNo::new(1)?,
        entry_type: LedgerEntryType::KeyRotationCompleted,
        source_event_at: SourceEventAt::parse("2026-04-08T12:00:00Z")?,
        request_id: RequestId::parse(id)?,
        source_event_id: Some(AuditEventId::parse(audit_id)?),
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: LedgerResult::Success,
        error_code: None,
        payload: LedgerPayload::new(LedgerEntryType::KeyRotationCompleted, payload.clone())?,
        previous_entry_hash: LedgerHash::genesis(),
        signature_key_version: version,
    })?
    .sign(&signer)?;
    let hash = entry.entry_hash().to_hex();
    let global = json!([{
        "ledger_entry_id":id,"sequence_no":1,"entry_hash":format!("\\x{hash}"),
        "previous_entry_hash":format!("\\x{}",LedgerHash::genesis().to_hex()),
        "signature":entry.signature().to_bytea_hex(),"signature_key_version":1,
        "entry_type":"key_rotation_completed","source_event_at":"2026-04-08T12:00:00Z",
        "request_id":id,"source_event_id":audit_id,
        "target_secret_id":null,"target_secret_version_id":null,
        "actor_user_id":null,"actor_device_id":null,"result":"success","error_code":null,
        "payload":payload,"canonicalization_version":1,"hash_algorithm":"sha3-256",
        "signature_algorithm":"ed25519","pk_key_version":1,
        "pk_public_key":format!("\\x{key_hex}"),"pk_algorithm":"ed25519","pk_status":"active",
        "pk_created_at":null,"pk_activated_at":null,"pk_retired_at":null
    }]);
    for case in 0..7 {
        let mock = MockServer::start().await;
        let head = json!({"last_sequence_no":1,"last_entry_hash":hash});
        let mut snapshot = json!({"schema":"mipsorcu.key-rotation.retirement-snapshot.v1","global_head":head,
            "activation_digest":null,"old_key_dependencies":0,"legacy_rows":0,"migration_failures":0,
            "inconsistent_rows":0,"completion":{"id":id,"sequence_no":1,"entry_hash":hash,"request_id":id,"source_event_id":audit_id},
            "old_list_execute":true,"old_apply_execute":true,"other_old_execute_count":0,"remaining_service_grants":8});
        if case == 1 {
            snapshot["legacy_rows"] = json!(1);
        }
        if case == 2 {
            snapshot["completion"]["entry_hash"] = json!("0".repeat(64));
        }
        if case == 3 {
            snapshot
                .as_object_mut()
                .unwrap()
                .remove("activation_digest");
        }
        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/rest/v1/rpc/rpc_key_rotation_retirement_snapshot"))
            .respond_with(move |_: &Request| {
                let mut s = snapshot.clone();
                if case == 4 && calls.fetch_add(1, Ordering::SeqCst) > 0 {
                    s["migration_failures"] = json!(1);
                }
                ResponseTemplate::new(200).set_body_json(s)
            })
            .mount(&mock)
            .await;
        Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_auxiliary_verification_summary"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"global_head":head,"activation":null,"set_count":0,"link_count":0,"head_count":0}))).mount(&mock).await;
        Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"key_version":1,"public_key":format!("\\x{key_hex}"),"public_key_fingerprint":key.fingerprint_hex(),"algorithm":"ed25519","status":"active","created_at":"2026-04-08T12:00:00Z","activated_at":"2026-04-08T12:00:00Z","retired_at":null}]))).mount(&mock).await;
        let mut rows = global.clone();
        if case == 5 {
            rows[0]["signature"] = json!(format!("\\x{}", "00".repeat(64)));
        }
        Mock::given(method("POST"))
            .and(path(
                "/rest/v1/rpc/rpc_export_ledger_verification_materials",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(rows))
            .mount(&mock)
            .await;
        let dir = temp_dir(&format!("retirement-plan-{case}"));
        fs::create_dir_all(&dir)?;
        let cwd = dir.clone();
        let url = mock.uri();
        let registry=json!({"schema":"mipsorcu.ledger.auxiliary.operator-keys.v1","deployment_url":url,"keys":[{"signature_key_version":1,"public_key":key_hex}]}).to_string();
        let expected = hash.clone();
        let output = tokio::task::spawn_blocking(move || {
            let mut command = Command::new(env!("CARGO_BIN_EXE_mipsorcu"));
            command
                .current_dir(&cwd)
                .env_clear()
                .env("MIPSORCU_MASTER_KEY", hex::encode(MASTER_KEY_BYTES))
                .env("MIPSORCU_KEY_VERSION", "1")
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
                .env("MIPSORCU_SUPABASE_URL", url)
                .env("MIPSORCU_SUPABASE_SERVICE_ROLE_KEY", SERVICE_ROLE_KEY)
                .env("MIPSORCU_SUPABASE_PUBLISHABLE_KEY", PUBLISHABLE_KEY)
                .env(
                    "MIPSORCU_LEDGER_SIGNING_KEY",
                    hex::encode(LEDGER_SIGNING_KEY_BYTES),
                )
                .env("MIPSORCU_LEDGER_SIGNATURE_KEY_VERSION", "1")
                .env("MIPSORCU_JWT_ISSUER", "issuer")
                .env("MIPSORCU_JWT_AUDIENCE", "authenticated")
                .env("MIPSORCU_JWKS_URL", "http://127.0.0.1:1/jwks");
            if case != 6 {
                command.env("MIPSORCU_AUXILIARY_VERIFICATION_KEYS", registry);
            }
            command
                .args([
                    "key-rotation",
                    "retirement-plan",
                    "--old-key-version",
                    "1",
                    "--new-key-version",
                    "2",
                    "--expected-global-sequence",
                    "1",
                    "--expected-global-hash",
                    &expected,
                    "--completion-entry-id",
                    id,
                    "--format",
                    "json",
                ])
                .output()
        })
        .await??;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.success(), case == 0, "case {case}: {stderr}");
        if case == 0 {
            let value: Value = serde_json::from_slice(&output.stdout)?;
            assert_eq!(value["database_mutated"], false);
            assert_eq!(value["requires_owner_execution"], true);
            assert_eq!(value["requires_independent_operator_qualification"], true);
            let bytes = hex::decode(value["canonical_plan_hex"].as_str().unwrap())?;
            assert_eq!(value["plan_digest"], hex::encode(Sha3_256::digest(&bytes)));
            let signature = LedgerSignature::from_lower_hex(value["signature"].as_str().unwrap())?;
            key.verify_digest_bytes(&bytes, &signature)?;
            assert_eq!(value["plan"]["snapshot"]["completion"]["id"], id);
        } else {
            assert!(output.stdout.is_empty());
        }
        for value in [&stdout, &stderr] {
            assert!(!value.contains(SERVICE_ROLE_KEY));
            assert!(!value.contains(PUBLISHABLE_KEY));
            assert!(!value.contains(&hex::encode(LEDGER_SIGNING_KEY_BYTES)));
            assert!(!value.contains(&hex::encode(MASTER_KEY_BYTES)));
        }
        let requests = mock.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| matches!(
            r.url.path(),
            "/rest/v1/rpc/rpc_key_rotation_retirement_snapshot"
                | "/rest/v1/rpc/rpc_auxiliary_verification_summary"
                | "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status"
                | "/rest/v1/rpc/rpc_export_ledger_verification_materials"
        )));
        if case == 0 {
            assert_eq!(requests.len(), 6);
        }
        if case == 6 {
            assert!(requests.is_empty());
        }
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}

//! 月次 digest CLI（`generate` / `list`）の integration test。
//!
//! verify サブコマンドは `tests/digest_verify_cli.rs` が担保するため、本ファイルは
//! `list`（Task 09 で追加）と `generate` の重複失敗パスを対象とする。
//!
//! 信頼境界ノート: 出力に署名鍵・service role key・平文が漏れないことを検証する。

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mipsorcu::{
    LEDGER_ED25519_SECRET_KEY_LENGTH, LedgerSignatureKeyVersion, LedgerSigningKey,
    MASTER_KEY_LENGTH,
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
    reason = "fields retained for HTTP request capture consistency with other CLI tests"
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

struct DigestCliRun {
    output: Output,
    temp_dir: PathBuf,
}

fn temp_dir(test_name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("mipsorcu-monthly-digest-cli-{test_name}-{unique}"))
}

const ECHO_LEDGER_RECEIPT: &str = "synthetic-echo-ledger-receipt";

/// Scripted mock server: serves each response in order, one connection per response.
fn spawn_scripted_server(
    responses: Vec<(u16, String)>,
) -> Result<TestServerHandle, Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        for (status, body) in responses {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "missing monthly digest RPC",
                            ));
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => return Err(err),
                }
            };
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            let request = read_http_request(&mut stream)?;
            let body = if body == ECHO_LEDGER_RECEIPT {
                assert_eq!(status, 200);
                assert!(
                    request
                        .path
                        .ends_with("/rpc_append_audit_event_with_ledger")
                );
                let submitted = request.body.as_ref().expect("signed append request");
                json!([{
                    "ledger_entry_id": submitted["p_ledger_entry_id"],
                    "sequence_no": submitted["p_sequence_no"],
                    "entry_hash": submitted["p_entry_hash"],
                    "chain_last_sequence_no": submitted["p_sequence_no"],
                    "chain_last_entry_hash": submitted["p_entry_hash"],
                    "replayed": false,
                }])
                .to_string()
            } else {
                body
            };
            sender.send(request).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "captured request receiver was dropped",
                )
            })?;
            write_http_response(&mut stream, status, "OK", &body)?;
        }
        Ok(())
    });
    Ok((format!("http://{addr}"), receiver, thread))
}

/// Runs `mipsorcu digest <args...>` against the given mock Supabase URL.
fn run_digest(
    supabase_url: &str,
    test_name: &str,
    digest_args: &[&str],
) -> Result<DigestCliRun, Box<dyn std::error::Error>> {
    let temp_dir = temp_dir(test_name);
    let key_dir = temp_dir.join("keys");
    let fallback_path = temp_dir.join("audit-fallback-current.jsonl");
    let fallback_archive_dir = temp_dir.join("audit-fallback-archive");
    fs::create_dir_all(&key_dir)?;
    fs::write(key_dir.join("1.key"), hex::encode(MASTER_KEY_BYTES))?;

    let mut args = vec!["digest"];
    args.extend_from_slice(digest_args);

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
        .args(&args)
        .output()?;

    Ok(DigestCliRun { output, temp_dir })
}

/// Hex of the configured ledger signing key's public (verification) key.
fn configured_public_key_hex() -> Result<String, Box<dyn std::error::Error>> {
    let key_version = LedgerSignatureKeyVersion::new(1)?;
    let signing_key =
        LedgerSigningKey::from_secret_key_bytes(key_version, &LEDGER_SIGNING_KEY_BYTES)?;
    Ok(hex::encode(signing_key.verification_key().as_bytes()))
}

/// JSON body for `rpc_get_ledger_signing_public_key_status` (active, matching key).
fn active_key_status_body(public_key_hex: &str) -> String {
    use sha2::{Digest, Sha256};
    let fingerprint = hex::encode(Sha256::digest(
        hex::decode(public_key_hex).expect("public key hex"),
    ));
    json!([{
        "key_version": 1i32,
        "public_key": format!("\\x{public_key_hex}"),
        "public_key_fingerprint": fingerprint,
        "algorithm": "ed25519",
        "status": "active",
        "created_at": "2026-01-01T00:00:00Z",
        "activated_at": "2026-01-01T00:00:00Z",
        "retired_at": Value::Null,
    }])
    .to_string()
}

/// JSON body for `rpc_list_monthly_digests` with two recorded digests.
fn list_body_two_rows() -> String {
    json!([
        {
            "target_year_month": "2026-03",
            "start_sequence_no": 1i64,
            "end_sequence_no": 40i64,
            "entry_count": 40i64,
            "signature_key_version": 1i32,
            "digest_generated_at": "2026-03-31T23:59:59Z",
        },
        {
            "target_year_month": "2026-04",
            "start_sequence_no": 41i64,
            "end_sequence_no": 90i64,
            "entry_count": 50i64,
            "signature_key_version": 1i32,
            "digest_generated_at": "2026-04-30T23:59:59Z",
        }
    ])
    .to_string()
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[test]
fn list_returns_recorded_digests() -> Result<(), Box<dyn std::error::Error>> {
    let (url, _receiver, server) = spawn_scripted_server(vec![(200, list_body_two_rows())])?;

    let run = run_digest(&url, "list-two", &["list", "--format", "json"])?;
    server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        run.output.status.success(),
        "expected exit 0 for digest list, stderr={}",
        String::from_utf8_lossy(&run.output.stderr)
    );

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;
    let digests = parsed["digests"]
        .as_array()
        .ok_or("digests should be an array")?;
    assert_eq!(digests.len(), 2);

    assert_eq!(digests[0]["period"], "2026-03");
    assert_eq!(digests[0]["start_sequence_no"], 1);
    assert_eq!(digests[0]["end_sequence_no"], 40);
    assert_eq!(digests[0]["entry_count"], 40);
    assert_eq!(digests[0]["signature_key_version"], 1);
    assert_eq!(digests[0]["digest_generated_at"], "2026-03-31T23:59:59Z");

    assert_eq!(digests[1]["period"], "2026-04");
    assert_eq!(digests[1]["entry_count"], 50);

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn list_empty_returns_empty_array() -> Result<(), Box<dyn std::error::Error>> {
    let (url, _receiver, server) = spawn_scripted_server(vec![(200, "[]".to_owned())])?;

    let run = run_digest(&url, "list-empty", &["list", "--format", "json"])?;
    server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        run.output.status.success(),
        "expected exit 0 for empty list"
    );

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let parsed: Value = serde_json::from_str(&stdout)?;
    assert_eq!(parsed["digests"], json!([]));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn list_does_not_leak_secret_material() -> Result<(), Box<dyn std::error::Error>> {
    let (url, _receiver, server) = spawn_scripted_server(vec![(200, list_body_two_rows())])?;

    let run = run_digest(&url, "list-no-secrets", &["list", "--format", "json"])?;
    server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let stderr = String::from_utf8_lossy(&run.output.stderr);
    let combined = format!("{stdout}{stderr}");

    let ledger_signing_key_hex = hex::encode(LEDGER_SIGNING_KEY_BYTES);
    assert!(!combined.contains(&ledger_signing_key_hex));
    assert!(!combined.contains(SERVICE_ROLE_KEY));
    assert!(!combined.contains(PUBLISHABLE_KEY));
    assert!(!combined.contains("plaintext"));
    assert!(!combined.contains("master_key"));
    // list は hash / signature を返さない
    assert!(!combined.contains("digest_hash"));
    assert!(!combined.contains("sbc_signature"));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn list_rpc_error_exit_2() -> Result<(), Box<dyn std::error::Error>> {
    let (url, _receiver, server) = spawn_scripted_server(vec![(
        500,
        r#"{"message":"internal server error"}"#.to_owned(),
    )])?;

    let run = run_digest(&url, "list-error", &["list", "--format", "json"])?;
    server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        !run.output.status.success(),
        "expected non-zero exit on list RPC failure"
    );
    assert_eq!(run.output.status.code(), Some(2));

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&run.output.stdout),
        String::from_utf8_lossy(&run.output.stderr)
    );
    // 上流のレスポンス本文を漏らさない
    assert!(!combined.contains("internal server error"));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn generate_duplicate_month_exit_2() -> Result<(), Box<dyn std::error::Error>> {
    let public_key_hex = configured_public_key_hex()?;

    // 1. 署名鍵 status（active・一致）→ 2. 重複チェック exists=true → 3. 失敗 audit
    let (url, _receiver, server) = spawn_scripted_server(vec![
        (200, active_key_status_body(&public_key_hex)),
        (200, r#"[{"exists":true}]"#.to_owned()),
        (200, r#""ok""#.to_owned()),
    ])?;

    let run = run_digest(
        &url,
        "generate-duplicate",
        &["generate", "--year-month", "2026-04", "--format", "json"],
    )?;
    server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        !run.output.status.success(),
        "expected non-zero exit when digest already exists for the month"
    );
    assert_eq!(run.output.status.code(), Some(2));

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&run.output.stdout),
        String::from_utf8_lossy(&run.output.stderr)
    );
    let ledger_signing_key_hex = hex::encode(LEDGER_SIGNING_KEY_BYTES);
    assert!(!combined.contains(&ledger_signing_key_hex));
    assert!(!combined.contains(SERVICE_ROLE_KEY));

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn generate_append_time_duplicate_month_exit_2() -> Result<(), Box<dyn std::error::Error>> {
    let public_key_hex = configured_public_key_hex()?;
    let hash_hex = "ab".repeat(32);
    let range_body = json!([{
        "start_sequence_no": 1i64,
        "end_sequence_no": 40i64,
        "start_entry_hash": format!("\\x{hash_hex}"),
        "end_entry_hash": format!("\\x{hash_hex}"),
        "entry_count": 40i64,
    }])
    .to_string();
    let chain_state_body = json!([{
        "last_sequence_no": 40i64,
        "last_entry_hash": format!("\\x{hash_hex}"),
    }])
    .to_string();

    // 事前チェックは exists=false だが、append 時点で DB invariant が同一月重複を拒否する。
    let (url, receiver, server) = spawn_scripted_server(vec![
        (200, active_key_status_body(&public_key_hex)),
        (200, r#"[{"exists":false}]"#.to_owned()),
        (200, range_body),
        (200, chain_state_body),
        (
            409,
            r#"{"message":"monthly_digest_already_exists"}"#.to_owned(),
        ),
        (200, r#""ok""#.to_owned()),
    ])?;

    let run = run_digest(
        &url,
        "generate-append-duplicate",
        &["generate", "--year-month", "2026-05", "--format", "json"],
    )?;
    server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        !run.output.status.success(),
        "expected non-zero exit when append rejects duplicate month"
    );
    assert_eq!(run.output.status.code(), Some(2));

    let requests: Vec<CapturedRequest> = receiver.try_iter().collect();
    let audit_request = requests
        .iter()
        .find(|request| request.path.ends_with("/rpc_append_audit_event"))
        .expect("append-time duplicate should record failure audit");
    let body = audit_request
        .body
        .as_ref()
        .expect("audit request should carry a JSON body");
    assert_eq!(body["p_action"], "monthly_digest_generate");
    assert_eq!(body["p_result"], "failure");
    assert_eq!(body["p_metadata_json"]["target_year_month"], "2026-05");
    assert_eq!(
        body["p_metadata_json"]["error_code"],
        "monthly_digest_duplicate"
    );

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

#[test]
fn generate_success_records_success_audit_without_poison() -> Result<(), Box<dyn std::error::Error>>
{
    let public_key_hex = configured_public_key_hex()?;
    let hash_hex = "ab".repeat(32);
    let range_body = json!([{
        "start_sequence_no": 1i64,
        "end_sequence_no": 40i64,
        "start_entry_hash": format!("\\x{hash_hex}"),
        "end_entry_hash": format!("\\x{hash_hex}"),
        "entry_count": 40i64,
    }])
    .to_string();
    let chain_state_body = json!([{
        "last_sequence_no": 40i64,
        "last_entry_hash": format!("\\x{hash_hex}"),
    }])
    .to_string();
    // 1. 署名鍵 status（active・一致）→ 2. 重複チェック exists=false →
    // 3. 範囲取得 → 4. chain head 取得 → 5. 成功監査と ledger の同時記録
    let (url, receiver, server) = spawn_scripted_server(vec![
        (200, active_key_status_body(&public_key_hex)),
        (200, r#"[{"exists":false}]"#.to_owned()),
        (200, range_body),
        (200, chain_state_body),
        (200, ECHO_LEDGER_RECEIPT.to_owned()),
    ])?;

    let run = run_digest(
        &url,
        "generate-success",
        &["generate", "--year-month", "2026-05", "--format", "json"],
    )?;
    server
        .join()
        .map_err(|_| std::io::Error::other("server thread panicked"))??;

    assert!(
        run.output.status.success(),
        "expected exit 0 for successful generate, stderr={}",
        String::from_utf8_lossy(&run.output.stderr)
    );

    let requests: Vec<CapturedRequest> = receiver.try_iter().collect();
    assert_eq!(requests.len(), 5);
    let audit_request = requests.last().expect("atomic success receipt");
    assert!(
        audit_request
            .path
            .ends_with("/rpc_append_audit_event_with_ledger")
    );
    let body = audit_request
        .body
        .as_ref()
        .expect("audit request should carry a JSON body");
    assert_eq!(body["p_action"], "monthly_digest_generate");
    assert_eq!(body["p_result"], "success");
    assert_eq!(body["p_entry_type"], "monthly_digest");
    assert!(body["p_audit_event_id"].is_string());
    assert_eq!(body["p_audit_event_id"], body["p_source_event_id"]);
    assert_eq!(
        body["p_source_event_at"],
        body["p_metadata_json"]["source_event_at"]
    );
    assert_eq!(body["p_metadata_json"]["target_year_month"], "2026-05");

    // 成功時は audit fallback の poison entry が書かれないこと。
    let fallback_path = run.temp_dir.join("audit-fallback-current.jsonl");
    let fallback_empty = match fs::read_to_string(&fallback_path) {
        Ok(contents) => contents.trim().is_empty(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => return Err(error.into()),
    };
    assert!(
        fallback_empty,
        "no audit fallback poison entry should be written on generate success"
    );

    fs::remove_dir_all(run.temp_dir)?;
    Ok(())
}

// ─── HTTP mock server helpers ─────────────────────────────────────────────────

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

async fn assert_digest_preflight_cardinality(
    case: &'static str,
    expected_error: Option<&'static str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    let server = MockServer::start().await;
    let public_key = configured_public_key_hex()?;
    Mock::given(method("POST"))
        .and(path(
            "/rest/v1/rpc/rpc_get_ledger_signing_public_key_status",
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(active_key_status_body(&public_key), "application/json"),
        )
        .mount(&server)
        .await;
    let exists = match case {
        "exists_empty" => json!([]),
        "exists_duplicate" => json!([{"exists":false},{"exists":false}]),
        "exists_conflict" => json!([{"exists":false},{"exists":true}]),
        "exists_true_conflict" => json!([{"exists":true},{"exists":false}]),
        "exists_true" => json!([{"exists":true}]),
        _ => json!([{"exists":false}]),
    };
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_check_monthly_digest_exists"))
        .respond_with(ResponseTemplate::new(200).set_body_json(exists))
        .mount(&server)
        .await;
    let hash = format!("\\x{}", "ab".repeat(32));
    let mut row = json!({
        "start_sequence_no": 1, "end_sequence_no":40,
        "start_entry_hash": hash, "end_entry_hash":hash, "entry_count":40,
    });
    match case {
        "range_reversed" => {
            row["start_sequence_no"] = json!(41);
            row["entry_count"] = json!(2);
        }
        "range_count_over_span" => row["entry_count"] = json!(41),
        "range_one_count_distinct" => row["entry_count"] = json!(1),
        "range_singleton_hash_mismatch" => {
            row["start_sequence_no"] = json!(40);
            row["entry_count"] = json!(1);
            row["start_entry_hash"] = json!(format!("\\x{}", "cd".repeat(32)));
        }
        "range_singleton_valid" => {
            row["start_sequence_no"] = json!(40);
            row["entry_count"] = json!(1);
        }
        "range_singleton_overcount" => {
            row["start_sequence_no"] = json!(40);
            row["entry_count"] = json!(2);
        }
        "range_interleaved_valid" => {
            row["entry_count"] = json!(3);
            row["start_entry_hash"] = json!(format!("\\x{}", "cd".repeat(32)));
        }
        "range_max_with_append" => {
            row["start_sequence_no"] = json!(i64::MAX - 2);
            row["end_sequence_no"] = json!(i64::MAX - 1);
            row["entry_count"] = json!(2);
            row["start_entry_hash"] = json!(format!("\\x{}", "cd".repeat(32)));
        }
        _ => {}
    }
    let range = match case {
        "range_empty" => json!([]),
        "range_duplicate" => json!([row.clone(), row]),
        "range_conflict" => {
            let mut second = row.clone();
            second["entry_count"] = json!(39);
            json!([row, second])
        }
        _ => json!([row]),
    };
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_fetch_ledger_range_for_month"))
        .respond_with(ResponseTemplate::new(200).set_body_json(range))
        .mount(&server)
        .await;
    let head_sequence = if case == "range_max_with_append" {
        i64::MAX - 1
    } else {
        40
    };
    Mock::given(method("GET"))
        .and(path("/rest/v1/ledger_chain_state"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([{"last_sequence_no":head_sequence,"last_entry_hash":hash}])),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_append_audit_event_with_ledger"))
        .respond_with(|request: &Request| {
            let submitted: Value = serde_json::from_slice(&request.body).expect("request JSON");
            ResponseTemplate::new(200).set_body_json(json!([{
                "ledger_entry_id":submitted["p_ledger_entry_id"],
                "sequence_no":submitted["p_sequence_no"],
                "entry_hash":submitted["p_entry_hash"],
                "chain_last_sequence_no":submitted["p_sequence_no"],
                "chain_last_entry_hash":submitted["p_entry_hash"],
                "replayed":false,
            }]))
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/rest/v1/rpc/rpc_append_audit_event"))
        .respond_with(ResponseTemplate::new(200).set_body_json("ok"))
        .mount(&server)
        .await;
    let url = server.uri();
    let run = tokio::task::spawn_blocking(move || {
        run_digest(
            &url,
            case,
            &["generate", "--year-month", "2026-05", "--format", "json"],
        )
        .expect("run synthetic CLI")
    })
    .await?;
    let requests = server.received_requests().await.expect("captured RPCs");
    let count = |suffix: &str| {
        requests
            .iter()
            .filter(|r| r.url.path().ends_with(suffix))
            .count()
    };
    let exists_count = count("/rpc_check_monthly_digest_exists");
    let range_count = count("/rpc_fetch_ledger_range_for_month");
    let head_count = count("/ledger_chain_state");
    let append_count = count("/rpc_append_audit_event_with_ledger");
    let audits: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path().ends_with("/rpc_append_audit_event"))
        .collect();
    let audit_error=audits.first().map(|r|serde_json::from_slice::<Value>(&r.body).expect("audit JSON")["p_metadata_json"]["error_code"].clone());
    let stdout = String::from_utf8_lossy(&run.output.stdout);
    let result = serde_json::from_str::<Value>(&stdout)
        .ok()
        .is_some_and(|v| v["period"] == "2026-05");
    eprintln!(
        "digest preflight {case}: exit={:?} result={result} exists={exists_count} range={range_count} head={head_count} append={append_count} failure_audit={} error={audit_error:?}",
        run.output.status.code(),
        audits.len()
    );
    fs::remove_dir_all(run.temp_dir)?;
    assert_eq!(exists_count, 1);
    match expected_error {
        None => {
            assert_eq!(run.output.status.code(), Some(0));
            assert!(result);
            assert_eq!(
                (range_count, head_count, append_count, audits.len()),
                (1, 1, 1, 0)
            );
            if case == "range_max_with_append" {
                let output: Value = serde_json::from_str(&stdout)?;
                assert_eq!(output["end_sequence_no"], json!(i64::MAX - 1));
                let append = requests
                    .iter()
                    .find(|r| {
                        r.url
                            .path()
                            .ends_with("/rpc_append_audit_event_with_ledger")
                    })
                    .unwrap();
                let request: Value = serde_json::from_slice(&append.body)?;
                assert_eq!(request["p_sequence_no"], json!(i64::MAX));
                assert_eq!(output["entry_count"], 2);
            }
        }
        Some(code) => {
            assert_eq!(run.output.status.code(), Some(2));
            assert!(!result);
            let expected_range = usize::from(case.starts_with("range_"));
            assert_eq!(
                (range_count, head_count, append_count, audits.len()),
                (expected_range, 0, 0, 1)
            );
            assert_eq!(audit_error, Some(json!(code)));
            let audit: Value = serde_json::from_slice(&audits[0].body)?;
            assert_eq!(audit["p_action"], "monthly_digest_generate");
            assert_eq!(audit["p_result"], "failure");
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_normal() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("normal", None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_exists_true() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("exists_true", Some("monthly_digest_duplicate")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_range_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("range_empty", Some("monthly_digest_no_entries")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_exists_empty() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "exists_empty",
        Some("monthly_digest_duplicate_check_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_exists_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "exists_duplicate",
        Some("monthly_digest_duplicate_check_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_exists_conflict() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "exists_conflict",
        Some("monthly_digest_duplicate_check_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_exists_true_conflict()
-> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "exists_true_conflict",
        Some("monthly_digest_duplicate_check_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_range_duplicate() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "range_duplicate",
        Some("monthly_digest_range_fetch_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_preflight_cardinality_range_conflict() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("range_conflict", Some("monthly_digest_range_fetch_failed"))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_reversed() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("range_reversed", Some("monthly_digest_range_fetch_failed"))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_count_over_span() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "range_count_over_span",
        Some("monthly_digest_range_fetch_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_one_count_distinct() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "range_one_count_distinct",
        Some("monthly_digest_range_fetch_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_singleton_hash_mismatch() -> Result<(), Box<dyn std::error::Error>>
{
    assert_digest_preflight_cardinality(
        "range_singleton_hash_mismatch",
        Some("monthly_digest_range_fetch_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_singleton_overcount() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality(
        "range_singleton_overcount",
        Some("monthly_digest_range_fetch_failed"),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_singleton_valid() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("range_singleton_valid", None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_interleaved_valid() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("range_interleaved_valid", None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn digest_range_semantics_max_with_append() -> Result<(), Box<dyn std::error::Error>> {
    assert_digest_preflight_cardinality("range_max_with_append", None).await
}

use std::process::Command;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path},
};

const ID: &str = "11111111-1111-4111-8111-111111111111";
const TOKEN: &str = "synthetic.jwt.value";

#[test]
fn help_needs_no_server_config() {
    let r = Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"))
        .env_clear()
        .arg("--help")
        .output()
        .unwrap();
    assert!(r.status.success());
    assert!(String::from_utf8_lossy(&r.stdout).contains("mipsorcu-cli get"));
    assert!(r.stderr.is_empty());
}

#[tokio::test]
async fn get_writes_only_secret_bytes() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/secrets/{ID}/decrypt").as_str()))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .set_body_json(serde_json::json!({
                    "secret_id": ID, "version":1, "plaintext_hex":"7465737400", "encoding":"hex"
                })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let uri = server.uri();
    let r = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"))
            .env_clear()
            .env("MIPSORCU_SERVER_URL", uri)
            .env("MIPSORCU_USER_JWT", TOKEN)
            .args(["get", ID])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(r.status.success());
    assert_eq!(r.stdout, b"test\0");
    assert!(r.stderr.is_empty());
}

#[tokio::test]
async fn failure_does_not_print_server_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/secrets/{ID}/decrypt").as_str()))
        .respond_with(ResponseTemplate::new(403).set_body_string("synthetic secret never print"))
        .expect(1)
        .mount(&server)
        .await;
    let uri = server.uri();
    let r = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"))
            .env_clear()
            .env("MIPSORCU_SERVER_URL", uri)
            .env("MIPSORCU_USER_JWT", TOKEN)
            .args(["get", ID])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!r.status.success());
    assert!(r.stdout.is_empty());
    let stderr = String::from_utf8(r.stderr).unwrap();
    assert!(stderr.contains("HTTP 403"));
    assert!(!stderr.contains("synthetic"));
}

const VERSION_ID: &str = "22222222-2222-4222-8222-222222222222";
const OTHER: &str = "33333333-3333-4333-8333-333333333333";

fn write_receipt(id: &str, version: u32) -> serde_json::Value {
    serde_json::json!({"secret_id":id,"version":version,"secret_version_id":VERSION_ID})
}

async fn write_command(
    uri: String,
    args: Vec<&'static str>,
    bytes: Vec<u8>,
) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        use std::process::Stdio;
        let mut child = Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"))
            .env_clear()
            .env("MIPSORCU_SERVER_URL", uri)
            .env("MIPSORCU_USER_JWT", TOKEN)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&bytes).unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn create_reads_exact_stdin_and_outputs_only_receipt() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/secrets"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(wiremock::matchers::body_json(serde_json::json!({
            "classification":"confidential","device_id":"synthetic-dev","plaintext_hex":"00610aff"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(write_receipt(ID, 1)))
        .expect(1)
        .mount(&server)
        .await;
    let r = write_command(
        server.uri(),
        vec![
            "create",
            "--classification",
            "confidential",
            "--device-id",
            "synthetic-dev",
        ],
        vec![0, 97, 10, 255],
    )
    .await;
    assert!(r.status.success(), "{:?}", r.stderr);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap(),
        write_receipt(ID, 1)
    );
    assert!(r.stderr.is_empty());
}

#[tokio::test]
async fn rotate_checks_receipt_and_never_retries() {
    for (status, receipt, accepted) in [
        (201, write_receipt(ID, 2), true),
        (200, write_receipt(ID, 2), false),
        (201, write_receipt(OTHER, 2), false),
        (201, write_receipt(ID, 1), false),
        (
            201,
            serde_json::json!({"secret_id":ID,"version":2,"secret_version_id":ID}),
            false,
        ),
        (
            201,
            serde_json::json!({"secret_id":ID,"version":2,"secret_version_id":VERSION_ID,"plaintext_hex":"synthetic_not_a_receipt"}),
            false,
        ),
        (500, write_receipt(ID, 2), false),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/secrets/{ID}/versions").as_str()))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .and(wiremock::matchers::body_json(serde_json::json!({
                "device_id":"synthetic-dev","plaintext_hex":"746573740a"
            })))
            .respond_with(ResponseTemplate::new(status).set_body_json(receipt.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let r = write_command(
            server.uri(),
            vec!["rotate", ID, "--device-id", "synthetic-dev"],
            b"test\n".to_vec(),
        )
        .await;
        assert_eq!(r.status.success(), accepted);
        if accepted {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap(),
                receipt
            );
            assert!(r.stderr.is_empty());
        } else {
            assert!(r.stdout.is_empty());
            assert_eq!(
                String::from_utf8(r.stderr).unwrap(),
                "mipsorcu-cli: write outcome not confirmed; do not retry blindly\n"
            );
        }
    }
}

#[tokio::test]
async fn oversized_input_and_invalid_metadata_never_send_a_request() {
    let server = MockServer::start().await;
    let r = write_command(
        server.uri(),
        vec!["rotate", ID, "--device-id", "synthetic-dev"],
        vec![0; 512 * 1024 + 1],
    )
    .await;
    assert!(!r.status.success());
    assert!(r.stdout.is_empty());
    let r = write_command(
        server.uri(),
        vec![
            "create",
            "--classification",
            " ",
            "--device-id",
            "synthetic-dev",
        ],
        vec![],
    )
    .await;
    assert!(!r.status.success());
    assert!(r.stdout.is_empty());
    assert!(server.received_requests().await.unwrap().is_empty());
}

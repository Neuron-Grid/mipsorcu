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

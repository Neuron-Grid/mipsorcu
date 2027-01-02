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

#[cfg(unix)]
async fn run_command(uri: String, args: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"))
            .env_clear()
            .env("MIPSORCU_SERVER_URL", uri)
            .env("MIPSORCU_USER_JWT", TOKEN)
            .env("UNRELATED_PARENT", "not-inherited")
            .args(args)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

#[cfg(unix)]
async fn mock_get(server: &MockServer, id: &str, hex: &str, code: u16) {
    Mock::given(method("POST"))
        .and(path(format!("/v1/secrets/{id}/decrypt").as_str()))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .respond_with(
            ResponseTemplate::new(code)
                .insert_header("Cache-Control", "no-store")
                .set_body_json(serde_json::json!({
                    "secret_id":id,"version":1,"plaintext_hex":hex,"encoding":"hex"
                })),
        )
        .expect(1)
        .mount(server)
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn run_supplies_only_selected_environment_to_trusted_child() {
    let server = MockServer::start().await;
    mock_get(&server, ID, "6f6e65", 200).await;
    Mock::given(method("POST"))
        .and(path("/v1/aliases/resolve"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(wiremock::matchers::body_json(
            serde_json::json!({"alias":"second"}),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .set_body_json(serde_json::json!({"secret_alias_id":VERSION_ID,"secret_id":OTHER})),
        )
        .expect(1)
        .mount(&server)
        .await;
    mock_get(&server, OTHER, "74776f", 200).await;
    let r = run_command(
        server.uri(),
        vec![
            "run".into(),
            "--env".into(),
            format!("FIRST={ID}"),
            "--env".into(),
            "SECOND=alias:second".into(),
            "--".into(),
            "/usr/bin/env".into(),
        ],
    )
    .await;
    assert!(r.status.success());
    let output = String::from_utf8(r.stdout).unwrap();
    let vars: std::collections::BTreeSet<&str> = output.lines().collect();
    assert_eq!(vars, ["FIRST=one", "SECOND=two"].into_iter().collect());
    assert!(r.stderr.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn run_never_starts_child_when_any_fetch_or_value_is_invalid() {
    for (hex, code) in [("74657374", 403), ("610062", 200), ("ff", 200)] {
        let server = MockServer::start().await;
        mock_get(&server, ID, "6f6e65", 200).await;
        mock_get(&server, OTHER, hex, code).await;
        let r = run_command(
            server.uri(),
            vec![
                "run".into(),
                "--env".into(),
                format!("FIRST={ID}"),
                "--env".into(),
                format!("SECOND={OTHER}"),
                "--".into(),
                "/usr/bin/printf".into(),
                "CHILD_STARTED".into(),
            ],
        )
        .await;
        assert!(!r.status.success());
        assert!(r.stdout.is_empty());
        assert!(!String::from_utf8(r.stderr).unwrap().contains("one"));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn run_rejects_bad_mappings_before_contacting_server() {
    let server = MockServer::start().await;
    for args in [
        vec![
            "run".into(),
            "--env".into(),
            format!("MIPSORCU_USER_JWT={ID}"),
            "--".into(),
            "/usr/bin/env".into(),
        ],
        vec![
            "run".into(),
            "--env".into(),
            format!("A={ID}"),
            "--env".into(),
            format!("A={OTHER}"),
            "--".into(),
            "/usr/bin/env".into(),
        ],
        vec![
            "run".into(),
            "--env".into(),
            format!("bad={ID}"),
            "--".into(),
            "/usr/bin/env".into(),
        ],
        vec![
            "run".into(),
            "--env".into(),
            format!("A={ID}"),
            "--".into(),
            "env".into(),
        ],
        vec!["run".into(), "--".into(), "/usr/bin/env".into()],
        vec![
            "run".into(),
            "--env".into(),
            "A=alias:../bad".into(),
            "--".into(),
            "/usr/bin/env".into(),
        ],
    ] {
        let r = run_command(server.uri(), args).await;
        assert!(!r.status.success());
        assert!(r.stdout.is_empty());
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn run_preserves_child_nonzero_status() {
    let server = MockServer::start().await;
    mock_get(&server, ID, "6f6e65", 200).await;
    let r = run_command(
        server.uri(),
        vec![
            "run".into(),
            "--env".into(),
            format!("FIRST={ID}"),
            "--".into(),
            "/usr/bin/false".into(),
        ],
    )
    .await;
    assert_eq!(r.status.code(), Some(1));
    assert!(r.stdout.is_empty());
    assert!(r.stderr.is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn run_rejects_total_environment_limit_before_start() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/secrets/{ID}/decrypt").as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Cache-Control", "no-store")
                .set_body_json(serde_json::json!({
                    "secret_id":ID,"version":1,"plaintext_hex":"61".repeat(32*1024),"encoding":"hex"
                })),
        )
        .expect(4)
        .mount(&server)
        .await;
    let mut args = vec!["run".to_owned()];
    for i in 0..4 {
        args.extend(["--env".to_owned(), format!("VAR_{i}={ID}")]);
    }
    args.extend([
        "--".to_owned(),
        "/usr/bin/printf".to_owned(),
        "CHILD_STARTED".to_owned(),
    ]);
    let r = run_command(server.uri(), args).await;
    assert!(!r.status.success());
    assert!(r.stdout.is_empty());
}

async fn alias_command(uri: String, args: Vec<&'static str>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"))
            .env_clear()
            .env("MIPSORCU_SERVER_URL", uri)
            .env("MIPSORCU_USER_JWT", TOKEN)
            .args(args)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn alias_page() -> serde_json::Value {
    serde_json::json!({
        "limit": 2, "offset": 4, "total_returned": 1,
        "aliases": [{
            "secret_alias_id": OTHER, "secret_id": ID, "alias": "Synthetic_alias",
            "created_at": "2026-12-17T12:00:00+00:00",
            "updated_at": "2026-12-17T12:01:00+00:00"
        }]
    })
}

#[tokio::test]
async fn alias_list_uses_exact_page_and_prints_only_checked_metadata() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/aliases"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(wiremock::matchers::query_param("limit", "2"))
        .and(wiremock::matchers::query_param("offset", "4"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(alias_page())
                .insert_header("Cache-Control", "no-store"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let r = alias_command(
        server.uri(),
        vec!["alias", "list", "--limit", "2", "--offset", "4"],
    )
    .await;
    assert!(r.status.success(), "{:?}", r.stderr);
    assert!(r.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap(),
        alias_page()
    );
}

#[tokio::test]
async fn alias_list_rejects_invalid_pages_without_printing_partial_metadata() {
    let mut cases = vec![];
    for (key, value) in [
        ("limit", serde_json::json!(3)),
        ("offset", serde_json::json!(5)),
        ("total_returned", serde_json::json!(2)),
        ("unexpected", serde_json::json!("synthetic")),
    ] {
        let mut page = alias_page();
        page[key] = value;
        cases.push(page);
    }
    for (key, value) in [
        ("secret_alias_id", serde_json::json!("bad-id")),
        ("secret_id", serde_json::json!("bad-id")),
        ("alias", serde_json::json!("bad\nname")),
        ("updated_at", serde_json::json!("")),
        ("plaintext_hex", serde_json::json!("synthetic")),
    ] {
        let mut page = alias_page();
        page["aliases"][0][key] = value;
        cases.push(page);
    }
    let mut duplicate = alias_page();
    let row = duplicate["aliases"][0].clone();
    duplicate["aliases"].as_array_mut().unwrap().push(row);
    duplicate["total_returned"] = serde_json::json!(2);
    cases.push(duplicate);
    let mut duplicate_name = alias_page();
    let mut row = duplicate_name["aliases"][0].clone();
    row["secret_alias_id"] = serde_json::json!(VERSION_ID);
    row["secret_id"] = serde_json::json!("44444444-4444-4444-8444-444444444444");
    duplicate_name["aliases"].as_array_mut().unwrap().push(row);
    duplicate_name["total_returned"] = serde_json::json!(2);
    cases.push(duplicate_name);
    let mut duplicate_secret = alias_page();
    let mut row = duplicate_secret["aliases"][0].clone();
    row["secret_alias_id"] = serde_json::json!(VERSION_ID);
    row["alias"] = serde_json::json!("Second_alias");
    duplicate_secret["aliases"]
        .as_array_mut()
        .unwrap()
        .push(row);
    duplicate_secret["total_returned"] = serde_json::json!(2);
    cases.push(duplicate_secret);
    for page in cases {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/aliases"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(page)
                    .insert_header("Cache-Control", "no-store"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let r = alias_command(
            server.uri(),
            vec!["alias", "list", "--limit", "2", "--offset", "4"],
        )
        .await;
        assert!(!r.status.success());
        assert!(r.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&r.stderr).contains("Synthetic_alias"));
    }
}

#[tokio::test]
async fn alias_list_requires_no_store_and_valid_arguments() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/aliases"))
        .respond_with(ResponseTemplate::new(200).set_body_json(alias_page()))
        .expect(1)
        .mount(&server)
        .await;
    for args in [
        vec!["alias", "list", "--limit", "0", "--offset", "0"],
        vec!["alias", "list", "--limit", "1001", "--offset", "0"],
        vec!["alias", "list", "--limit", "2", "--offset", "2147483648"],
        vec!["alias", "list", "--limit", "02", "--offset", "0"],
        vec!["alias", "list", "--limit", "1"],
    ] {
        let r = alias_command(server.uri(), args).await;
        assert!(!r.status.success());
        assert!(r.stdout.is_empty());
    }
    assert!(server.received_requests().await.unwrap().is_empty());
    let r = alias_command(
        server.uri(),
        vec!["alias", "list", "--limit", "2", "--offset", "4"],
    )
    .await;
    assert!(!r.status.success());
    assert!(r.stdout.is_empty());
}

#[tokio::test]
async fn alias_list_empty_page_and_default_bounds() {
    let server = MockServer::start().await;
    let page = serde_json::json!({"aliases":[],"limit":100,"offset":0,"total_returned":0});
    Mock::given(method("GET"))
        .and(path("/v1/aliases"))
        .and(wiremock::matchers::query_param("limit", "100"))
        .and(wiremock::matchers::query_param("offset", "0"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(page.clone())
                .insert_header("Cache-Control", "no-store"),
        )
        .expect(1)
        .mount(&server)
        .await;
    let r = alias_command(server.uri(), vec!["alias", "list"]).await;
    assert!(r.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap(),
        page
    );
}

#[tokio::test]
async fn alias_create_checks_secret_and_receipt() {
    for (status, body, accepted) in [
        (
            201,
            serde_json::json!({"secret_alias_id":OTHER,"secret_id":ID}),
            true,
        ),
        (
            200,
            serde_json::json!({"secret_alias_id":OTHER,"secret_id":ID}),
            false,
        ),
        (
            201,
            serde_json::json!({"secret_alias_id":OTHER,"secret_id":VERSION_ID}),
            false,
        ),
        (
            201,
            serde_json::json!({"secret_alias_id":ID,"secret_id":ID}),
            false,
        ),
        (
            201,
            serde_json::json!({"secret_alias_id":"bad","secret_id":ID}),
            false,
        ),
        (
            201,
            serde_json::json!({"secret_alias_id":OTHER,"secret_id":ID,"unexpected":true}),
            false,
        ),
        (
            409,
            serde_json::json!({"message":"synthetic server details"}),
            false,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/secrets/{ID}/aliases").as_str()))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .and(wiremock::matchers::body_json(
                serde_json::json!({"alias":"SyntheticNew"}),
            ))
            .respond_with(ResponseTemplate::new(status).set_body_json(body.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let r = alias_command(server.uri(), vec!["alias", "create", ID, "SyntheticNew"]).await;
        assert_eq!(r.status.success(), accepted);
        if accepted {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap(),
                body
            );
            assert!(r.stderr.is_empty());
        } else {
            assert!(r.stdout.is_empty());
            let err = String::from_utf8_lossy(&r.stderr);
            assert!(err.contains("do not retry blindly"));
            assert!(!err.contains("synthetic server details"));
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn alias_rename_checks_alias_id_and_exact_receipt_shape() {
    for (status, body, accepted) in [
        (200, serde_json::json!({"secret_alias_id":OTHER}), true),
        (201, serde_json::json!({"secret_alias_id":OTHER}), false),
        (200, serde_json::json!({"secret_alias_id":ID}), false),
        (
            200,
            serde_json::json!({"secret_alias_id":OTHER,"secret_id":ID}),
            false,
        ),
        (
            403,
            serde_json::json!({"message":"synthetic server details"}),
            false,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path(format!("/v1/aliases/{OTHER}").as_str()))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .and(wiremock::matchers::body_json(
                serde_json::json!({"alias":"RenamedAlias"}),
            ))
            .respond_with(ResponseTemplate::new(status).set_body_json(body.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let r = alias_command(server.uri(), vec!["alias", "rename", OTHER, "RenamedAlias"]).await;
        assert_eq!(r.status.success(), accepted);
        if accepted {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap(),
                body
            );
            assert!(r.stderr.is_empty());
        } else {
            assert!(r.stdout.is_empty());
            assert!(String::from_utf8_lossy(&r.stderr).contains("do not retry blindly"));
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn alias_delete_requires_confirmation_and_204_without_retry() {
    for status in [204, 200, 404, 500] {
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path(format!("/v1/aliases/{OTHER}").as_str()))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;
        for args in [
            vec!["alias", "delete", OTHER],
            vec!["alias", "delete", "alias-name", "--confirm"],
        ] {
            let r = alias_command(server.uri(), args).await;
            assert!(!r.status.success());
            assert!(r.stdout.is_empty());
        }
        assert!(server.received_requests().await.unwrap().is_empty());
        let r = alias_command(server.uri(), vec!["alias", "delete", OTHER, "--confirm"]).await;
        assert_eq!(r.status.success(), status == 204);
        assert!(r.stdout.is_empty());
        if status == 204 {
            assert!(r.stderr.is_empty());
        } else {
            assert!(String::from_utf8_lossy(&r.stderr).contains("do not retry blindly"));
        }
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].body.is_empty());
    }
}

#[tokio::test]
async fn invalid_alias_write_arguments_never_contact_server() {
    let server = MockServer::start().await;
    for args in [
        vec!["alias", "create", "not-uuid", "Name"],
        vec!["alias", "create", ID, "bad/name"],
        vec!["alias", "create", ID, OTHER],
        vec!["alias", "rename", OTHER, "bad name"],
        vec!["alias", "rename", "bad", "New"],
        vec!["alias", "delete", OTHER, "--force"],
    ] {
        let r = alias_command(server.uri(), args).await;
        assert!(!r.status.success());
        assert!(r.stdout.is_empty());
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

async fn status_command(uri: String, token_present: bool) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"));
        command.env_clear().env("MIPSORCU_SERVER_URL", uri);
        if token_present {
            command.env("MIPSORCU_USER_JWT", TOKEN);
        }
        command.arg("status").output().unwrap()
    })
    .await
    .unwrap()
}

fn ready_body() -> serde_json::Value {
    serde_json::json!({
        "status":"ready","supabase":"ok","master_key":"loaded","disk_free_mb":123
    })
}

#[tokio::test]
async fn status_reads_readiness_without_jwt_and_distinguishes_unready() {
    let not_ready = serde_json::json!({
        "status":"not_ready","supabase":"ng","master_key":"loaded","disk_free_mb":null
    });
    for (http, body, exit, token_present) in
        [(200, ready_body(), 0, false), (503, not_ready, 1, true)]
    {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ready"))
            .respond_with(ResponseTemplate::new(http).set_body_json(body.clone()))
            .expect(1)
            .mount(&server)
            .await;
        let r = status_command(server.uri(), token_present).await;
        assert_eq!(r.status.code(), Some(exit));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&r.stdout).unwrap(),
            body
        );
        assert!(r.stderr.is_empty());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].headers.contains_key("authorization"));
        assert!(requests[0].body.is_empty());
    }
}

#[tokio::test]
async fn status_rejects_inconsistent_and_malformed_reports() {
    let mut cases = vec![(503, ready_body()), (201, ready_body())];
    for (key, value) in [
        ("status", serde_json::json!("up")),
        ("supabase", serde_json::json!("ng")),
        ("master_key", serde_json::json!("not_loaded")),
        ("disk_free_mb", serde_json::json!(-1)),
        ("disk_free_mb", serde_json::json!(0.5)),
        ("disk_free_mb", serde_json::json!("unknown")),
        (
            "unexpected",
            serde_json::json!("synthetic internal details"),
        ),
    ] {
        let mut body = ready_body();
        body[key] = value;
        cases.push((200, body));
    }
    let mut missing = ready_body();
    missing.as_object_mut().unwrap().remove("disk_free_mb");
    cases.push((200, missing));
    for (http, body) in cases {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ready"))
            .respond_with(ResponseTemplate::new(http).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
        let r = status_command(server.uri(), true).await;
        assert_eq!(r.status.code(), Some(2));
        assert!(r.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&r.stderr).contains("synthetic internal details"));
        assert!(
            !server.received_requests().await.unwrap()[0]
                .headers
                .contains_key("authorization")
        );
    }
}

#[tokio::test]
async fn status_rejects_wrong_content_type_and_oversize() {
    for template in [
        ResponseTemplate::new(200).set_body_string(ready_body().to_string()),
        ResponseTemplate::new(200).set_body_json(serde_json::json!({"status":"x".repeat(4097)})),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ready"))
            .respond_with(template)
            .expect(1)
            .mount(&server)
            .await;
        let r = status_command(server.uri(), false).await;
        assert_eq!(r.status.code(), Some(2));
        assert!(r.stdout.is_empty());
    }
}

#[tokio::test]
async fn auth_check_accepts_checked_owner_page_without_metadata_output() {
    for empty in [false, true] {
        let server = MockServer::start().await;
        let mut page = alias_page();
        page["limit"] = serde_json::json!(1);
        page["offset"] = serde_json::json!(0);
        if empty {
            page["total_returned"] = serde_json::json!(0);
            page["aliases"] = serde_json::json!([]);
        }
        Mock::given(method("GET"))
            .and(path("/v1/aliases"))
            .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
            .and(wiremock::matchers::query_param("limit", "1"))
            .and(wiremock::matchers::query_param("offset", "0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(page)
                    .insert_header("Cache-Control", "no-store"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let result = alias_command(server.uri(), vec!["auth", "check"]).await;
        assert!(result.status.success());
        assert_eq!(result.stdout, b"authenticated\n");
        assert!(result.stderr.is_empty());
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn auth_check_rejects_denial_invalid_page_and_missing_no_store() {
    for response in [
        ResponseTemplate::new(401).set_body_string("sensitive response"),
        ResponseTemplate::new(403).set_body_string("sensitive response"),
        ResponseTemplate::new(200)
            .set_body_json(alias_page())
            .insert_header("Cache-Control", "no-store"),
        ResponseTemplate::new(200).set_body_json(
            serde_json::json!({"limit":1,"offset":0,"total_returned":0,"aliases":[]}),
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/aliases"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let result = alias_command(server.uri(), vec!["auth", "check"]).await;
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        let err = String::from_utf8_lossy(&result.stderr);
        for private in [TOKEN, "sensitive response", "Synthetic_alias"] {
            assert!(!err.contains(private));
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}

#[tokio::test]
async fn auth_check_missing_token_or_wrong_arguments_does_not_contact_server() {
    let server = MockServer::start().await;
    let uri = server.uri();
    let result = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_mipsorcu-cli"))
            .env_clear()
            .env("MIPSORCU_SERVER_URL", uri)
            .args(["auth", "check"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    let result = alias_command(server.uri(), vec!["auth", "check", "extra"]).await;
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(server.received_requests().await.unwrap().is_empty());
}

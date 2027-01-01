use super::*;
use crate::archive::s3::object_lock::S3ObjectLockMode;

fn make_config(path_style: bool) -> S3ArchiveBackendConfig {
    S3ArchiveBackendConfig::new(
        "https://s3.example.com".to_owned(),
        "us-east-1".to_owned(),
        "mipsorcu-archive".to_owned(),
        "AKIA".to_owned(),
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_owned(),
        None,
        S3ObjectLockMode::Compliance,
        30,
    )
    .unwrap()
    .with_path_style(path_style)
}

#[test]
fn build_url_path_style_includes_bucket() {
    let config = make_config(true);
    let http = reqwest::Client::new();
    let client = S3HttpClient {
        config: &config,
        http: &http,
    };
    let (url, host) = client
        .build_url_and_host("digests/2026-05/digest.json")
        .unwrap();
    assert_eq!(
        url,
        "https://s3.example.com/mipsorcu-archive/digests/2026-05/digest.json"
    );
    assert_eq!(host, "s3.example.com");
}

#[test]
fn build_url_virtual_hosted_style_includes_bucket_in_host() {
    let config = make_config(false);
    let http = reqwest::Client::new();
    let client = S3HttpClient {
        config: &config,
        http: &http,
    };
    let (url, host) = client
        .build_url_and_host("digests/2026-05/digest.json")
        .unwrap();
    assert_eq!(
        url,
        "https://mipsorcu-archive.s3.example.com/digests/2026-05/digest.json"
    );
    assert_eq!(host, "mipsorcu-archive.s3.example.com");
}

#[test]
fn canonical_uri_path_style_includes_bucket() {
    let config = make_config(true);
    let http = reqwest::Client::new();
    let client = S3HttpClient {
        config: &config,
        http: &http,
    };
    assert_eq!(
        client.canonical_uri("digests/2026-05/digest.json"),
        "/mipsorcu-archive/digests/2026-05/digest.json"
    );
}

#[test]
fn classify_failure_status_maps_codes() {
    assert!(matches!(
        classify_failure_status(401),
        Err(S3BackendError::Unauthenticated)
    ));
    assert!(matches!(
        classify_failure_status(403),
        Err(S3BackendError::Unauthenticated)
    ));
    assert!(matches!(
        classify_failure_status(412),
        Err(S3BackendError::OverwriteRejected)
    ));
    assert!(matches!(
        classify_failure_status(404),
        Err(S3BackendError::NotFound)
    ));
    assert!(matches!(
        classify_failure_status(503),
        Err(S3BackendError::ServerError { status: 503 })
    ));
    assert!(matches!(
        classify_failure_status(429),
        Err(S3BackendError::ServerError { status: 429 })
    ));
    assert!(matches!(
        classify_failure_status(418),
        Err(S3BackendError::Unexpected { status: 418 })
    ));
}

#[test]
fn parse_endpoint_requires_scheme() {
    assert!(parse_endpoint("s3.example.com").is_err());
    let parsed = parse_endpoint("https://s3.example.com").unwrap();
    assert_eq!(parsed.scheme, "https");
    assert_eq!(parsed.host, "s3.example.com");
}

#[test]
fn parse_endpoint_rejects_unsupported_or_ambiguous_values() {
    for endpoint in [
        "ftp://s3.example.com",
        "https://user:pass@s3.example.com",
        "https://s3.example.com/archive",
        "https://s3.example.com?debug=true",
        "https://s3.example.com#fragment",
    ] {
        assert!(
            parse_endpoint(endpoint).is_err(),
            "endpoint must be rejected: {endpoint}"
        );
    }
}

#[test]
fn parse_list_objects_v2_response_extracts_keys_and_token() {
    let xml = r#"<ListBucketResult><Contents><Key>digests/2026-05/digest.json</Key></Contents><Contents><Key>digests/2026-06/digest.json</Key></Contents><NextContinuationToken>next-token</NextContinuationToken></ListBucketResult>"#;
    let parsed = parse_list_objects_v2_response(xml).unwrap();
    assert_eq!(
        parsed.keys,
        vec![
            "digests/2026-05/digest.json".to_owned(),
            "digests/2026-06/digest.json".to_owned()
        ]
    );
    assert_eq!(
        parsed.next_continuation_token.as_deref(),
        Some("next-token")
    );
}

#[test]
fn parse_list_objects_v2_response_unescapes_xml_values() {
    let xml = r#"<ListBucketResult><Contents><Key>digests/a&amp;b/digest.json</Key></Contents></ListBucketResult>"#;
    let parsed = parse_list_objects_v2_response(xml).unwrap();
    assert_eq!(parsed.keys, vec!["digests/a&b/digest.json".to_owned()]);
}

#[test]
fn parse_endpoint_handles_port() {
    let parsed = parse_endpoint("http://localhost:9000").unwrap();
    assert_eq!(parsed.host, "localhost:9000");
}

#[tokio::test]
async fn recovery_get_requires_signed_owner_and_exact_qualified_object_response() {
    use crate::archive::ArchiveObjectKey;
    use crate::archive::s3::recovery::AwsRecoveryTarget;
    use time::macros::datetime;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };
    let server = MockServer::start().await;
    let config = S3ArchiveBackendConfig::new(
        "https://s3.ap-northeast-1.amazonaws.com".into(),
        "ap-northeast-1".into(),
        "archive-test".into(),
        "synthetic-id".into(),
        "synthetic-key".into(),
        None,
        crate::archive::s3::S3ObjectLockMode::Compliance,
        30,
    )
    .unwrap()
    .with_recovery_expected_bucket_owner("123456789012");
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let client = S3HttpClient {
        config: &config,
        http: &http,
    };
    let key = ArchiveObjectKey::new("digests/2026-12/digest.json").unwrap();
    let expected = b"synthetic package";
    let headers = |response: ResponseTemplate| {
        response
            .insert_header("x-amz-version-id", "version-1")
            .insert_header("x-amz-object-lock-mode", "COMPLIANCE")
            .insert_header(
                "x-amz-object-lock-retain-until-date",
                "2027-02-01T00:00:00Z",
            )
    };
    Mock::given(method("GET"))
        .and(path("/archive-test/digests/2026-12/digest.json"))
        .and(header("x-amz-expected-bucket-owner", "123456789012"))
        .respond_with(headers(
            ResponseTemplate::new(200).set_body_bytes(expected.to_vec()),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let plan = |url: String| super::RecoveryGetPlan {
        url,
        host: "s3.ap-northeast-1.amazonaws.com".into(),
        canonical_uri: "/archive-test/digests/2026-12/digest.json".into(),
        target: AwsRecoveryTarget::from_config(&config, &key).unwrap(),
        expected: Some(expected),
        now: datetime!(2027-01-01 00:00 UTC),
    };
    let request_url = format!("{}/archive-test/digests/2026-12/digest.json", server.uri());
    assert!(
        client
            .send_recovery_get(&http, plan(request_url))
            .await
            .is_some()
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let authorization = requests[0]
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(authorization.contains("x-amz-expected-bucket-owner"));
    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "https://example.invalid/"),
        )
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        client
            .send_recovery_get(&http, plan(format!("{}/redirect", server.uri())))
            .await
            .is_none()
    );
    Mock::given(method("GET"))
        .and(path("/oversize"))
        .respond_with(headers(
            ResponseTemplate::new(200).set_body_bytes(vec![0; expected.len() + 1]),
        ))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        client
            .send_recovery_get(&http, plan(format!("{}/oversize", server.uri())))
            .await
            .is_none()
    );
    // The saved-token path accepts unknown raw bytes only as an untrusted
    // bounded observation. Actual token verification occurs in recovery.
    for (name, body, want) in [
        ("saved-token", vec![0x42; 31], true),
        (
            "over-limit",
            vec![0x42; MAX_RECOVERY_PACKAGE_BYTES + 1],
            false,
        ),
        ("empty", Vec::new(), false),
    ] {
        let path_name = format!("/{name}");
        Mock::given(method("GET"))
            .and(path(path_name.as_str()))
            .respond_with(headers(
                ResponseTemplate::new(200).set_body_bytes(body.clone()),
            ))
            .expect(1)
            .mount(&server)
            .await;
        let mut request = plan(format!("{}{path_name}", server.uri()));
        request.expected = None;
        let result = client.send_recovery_get(&http, request).await;
        assert_eq!(result.is_some(), want, "{name}");
        if let Some((actual, observation)) = result {
            assert_eq!(actual, body);
            assert!(observation.is_valid());
        }
    }
}

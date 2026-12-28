use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use flate2::{Compression, write::GzEncoder};
use mipsorcu::{Jwk, Jwks, JwksFetchError, JwtVerificationError, fetch_jwks};
use serde_json::{Value, json};

const BODY_LIMIT: usize = 1024 * 1024;
const VALID_JWKS: &str = r#"{"keys":[{"kty":"RSA","kid":"key-a","n":"abc","e":"AQAB"}]}"#;

fn key(kid: &str, modulus: &str, exponent: &str) -> Jwk {
    Jwk::new("RSA", kid, None, None, modulus, exponent)
}

fn key_json(kid: &str, modulus: &str, exponent: &str) -> Value {
    json!({"kty":"RSA", "kid":kid, "n":modulus, "e":exponent})
}

#[test]
fn constructor_rejects_duplicate_ids_even_for_identical_keys() {
    for second_modulus in ["abc", "abdA"] {
        assert!(matches!(
            Jwks::new(vec![
                key("same", "abc", "AQAB"),
                key("same", second_modulus, "AQAB")
            ]),
            Err(JwtVerificationError::InvalidJwks)
        ));
    }
}

#[test]
fn constructor_rejects_invalid_base64url_components() {
    for (modulus, exponent) in [("abc!", "AQAB"), ("abc", "AQAB!")] {
        assert!(matches!(
            Jwks::new(vec![key("bad", modulus, exponent)]),
            Err(JwtVerificationError::InvalidJwks)
        ));
    }
}

#[test]
fn deserialization_enforces_the_constructor_invariants() {
    let valid = key_json("key-a", "abc", "AQAB");
    let duplicate = key_json("key-a", "abdA", "AQAB");
    let wrong_type = json!({"kty":"oct", "kid":"wrong", "n":"abc", "e":"AQAB"});
    let wrong_algorithm = json!({"kty":"RSA", "kid":"wrong", "n":"abc", "e":"AQAB", "alg":"RS384"});
    let wrong_use = json!({"kty":"RSA", "kid":"wrong", "n":"abc", "e":"AQAB", "use":"enc"});
    for invalid in [
        json!({"keys":[]}),
        json!({"keys":[valid.clone(),duplicate]}),
        json!({"keys":[valid.clone(),key_json("bad", "abc!", "AQAB")]}),
        json!({"keys":[valid.clone(),key_json("bad", "abc", "AQAB!")]}),
        json!({"keys":[key_json(" ", "abc", "AQAB")]}),
        json!({"keys":[wrong_type]}),
        json!({"keys":[wrong_algorithm]}),
        json!({"keys":[wrong_use]}),
    ] {
        assert!(serde_json::from_value::<Jwks>(invalid).is_err());
    }

    let raw = json!({"keys":[valid,key_json("key-b", "abdA", "AQAB")]});
    let jwks: Jwks = serde_json::from_value(raw).expect("distinct IDs permit rotation");
    assert_eq!(jwks.keys().len(), 2);
    assert_eq!(jwks.keys()[0].key_id(), "key-a");
    assert_eq!(jwks.keys()[1].key_id(), "key-b");
}

async fn fetch_response(response: Vec<u8>) -> Result<Jwks, JwksFetchError> {
    fetch_response_with_identity_check(response, false).await
}

async fn fetch_response_with_identity_check(
    response: Vec<u8>,
    require_identity: bool,
) -> Result<Jwks, JwksFetchError> {
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback test listener");
    let address = listener.local_addr().expect("loopback address");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let server = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("test request missing: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .expect("write timeout");
        let mut headers = Vec::new();
        let mut buffer = [0u8; 1024];
        while !headers.ends_with(b"\r\n\r\n") {
            let count = stream.read(&mut buffer).expect("read test request");
            assert!(count > 0 && headers.len() < 16 * 1024);
            headers.extend_from_slice(&buffer[..count]);
        }
        if require_identity {
            assert!(
                String::from_utf8_lossy(&headers)
                    .to_ascii_lowercase()
                    .contains("accept-encoding: identity\r\n")
            );
        }
        // Rejection as soon as headers or excess bytes arrive may close the
        // socket before the test response is completely sent.
        let _ = stream.write_all(&response);
    });
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .expect("test client");
    let result = fetch_jwks(&client, &format!("http://{address}/jwks")).await;
    server.join().expect("test server should finish");
    result
}

fn fixed_response(body: &[u8], extra_headers: &str) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len(),
    ).into_bytes();
    response.extend_from_slice(body);
    response
}

fn chunked_response(chunks: &[&[u8]], complete: bool) -> Vec<u8> {
    let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    for chunk in chunks {
        write!(&mut response, "{:x}\r\n", chunk.len()).expect("write chunk length");
        response.extend_from_slice(chunk);
        response.extend_from_slice(b"\r\n");
    }
    if complete {
        response.extend_from_slice(b"0\r\n\r\n");
    }
    response
}

fn padded_body(length: usize) -> Vec<u8> {
    let mut body = VALID_JWKS.as_bytes().to_vec();
    body.resize(length, b' ');
    body
}

#[tokio::test]
async fn fetch_requests_identity_encoding() {
    let response = fixed_response(VALID_JWKS.as_bytes(), "");
    fetch_response_with_identity_check(response, true)
        .await
        .expect("identity encoded response accepted");
}

#[tokio::test]
async fn fetch_accepts_exact_byte_limit_in_fixed_and_chunked_responses() {
    let body = padded_body(BODY_LIMIT);
    for response in [
        fixed_response(&body, ""),
        chunked_response(&[&body[..256], &body[256..]], true),
    ] {
        let jwks = fetch_response(response).await.expect("valid bounded JWKS");
        assert_eq!(jwks.keys()[0].key_id(), "key-a");
    }
}

#[tokio::test]
async fn fetch_rejects_large_declared_length_before_reading_body() {
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        BODY_LIMIT + 1
    )
    .into_bytes();
    let error = fetch_response(response)
        .await
        .expect_err("oversized declared length");
    assert!(
        matches!(error, JwksFetchError::InvalidResponse(message) if message.contains("byte limit"))
    );
}

#[tokio::test]
async fn fetch_rejects_chunked_body_over_limit_even_with_valid_json_prefix() {
    let body = padded_body(BODY_LIMIT + 1);
    let response = chunked_response(&[&body[..BODY_LIMIT], &body[BODY_LIMIT..]], true);
    let error = fetch_response(response)
        .await
        .expect_err("oversized chunked body");
    assert!(
        matches!(error, JwksFetchError::InvalidResponse(message) if message.contains("byte limit"))
    );
}

#[tokio::test]
async fn fetch_rejects_incomplete_chunked_body_even_with_valid_json_prefix() {
    let response = chunked_response(&[VALID_JWKS.as_bytes()], false);
    let error = fetch_response(response)
        .await
        .expect_err("missing final chunk");
    assert!(matches!(error, JwksFetchError::InvalidResponse(_)));
}

#[tokio::test]
async fn fetch_rejects_unsupported_encoding() {
    let response = fixed_response(VALID_JWKS.as_bytes(), "Content-Encoding: made-up\r\n");
    let error = fetch_response(response)
        .await
        .expect_err("unsupported encoding");
    assert!(matches!(error, JwksFetchError::InvalidResponse(_)));
}

#[tokio::test]
async fn fetch_rejects_compressed_oversize() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&padded_body(BODY_LIMIT + 1))
        .expect("compress synthetic body");
    let encoded = encoder.finish().expect("finish synthetic gzip");
    assert!(encoded.len() < BODY_LIMIT);
    let response = fixed_response(&encoded, "Content-Encoding: gzip\r\n");
    let error = fetch_response(response)
        .await
        .expect_err("oversized decoded or unsupported encoded body");
    assert!(matches!(error, JwksFetchError::InvalidResponse(_)));
}

#[tokio::test]
async fn fetch_preserves_semantic_error_classification() {
    for (raw, expected) in [
        (
            json!({"keys":[key_json("same", "abc", "AQAB"),key_json("same", "abdA", "AQAB")]}),
            JwtVerificationError::InvalidJwks,
        ),
        (
            json!({"keys":[key_json("bad", "abc!", "AQAB")]}),
            JwtVerificationError::InvalidJwks,
        ),
        (
            json!({"keys":[{"kty":"RSA","kid":"key-a","n":"abc","e":"AQAB","alg":"RS384"}]}),
            JwtVerificationError::UnsupportedAlgorithm,
        ),
    ] {
        let response = fixed_response(&serde_json::to_vec(&raw).expect("serialize test value"), "");
        let error = fetch_response(response)
            .await
            .expect_err("invalid semantic JWKS");
        assert!(
            matches!(error, JwksFetchError::InvalidJwks(actual) if std::mem::discriminant(&actual) == std::mem::discriminant(&expected))
        );
    }
}

#[tokio::test]
async fn fetch_redacts_json_values_from_diagnostics() {
    let response = fixed_response(br#"{"keys":"upstream-sensitive-test-marker"}"#, "");
    let error = fetch_response(response)
        .await
        .expect_err("invalid JSON shape");
    assert!(matches!(error, JwksFetchError::InvalidResponse(_)));
    assert!(!error.to_string().contains("upstream-sensitive-test-marker"));
}

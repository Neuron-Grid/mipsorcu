#[path = "common/test_rsa.rs"]
mod test_rsa;
use test_rsa::test_rsa;

use std::error::Error;

use jsonwebtoken::{Algorithm, Header, encode};
use mipsorcu::{
    Jwk, Jwks, JwksCache, JwksFetchError, JwtVerificationError, JwtVerifier, JwtVerifierConfig,
    OwnerUserId, RawJwt,
};
use serde::Serialize;

const KEY_ID: &str = "test-key-1";
const ISSUER: &str = "https://project-ref.supabase.co/auth/v1";
const AUDIENCE: &str = "authenticated";
const SUBJECT_USER_ID: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const OTHER_KEY_ID: &str = "other-key";

type TestResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Clone, Serialize)]
struct TestClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: u64,
}

fn jwks_with_key_id(key_id: &str) -> TestResult<Jwks> {
    Ok(Jwks::new(vec![Jwk::new(
        "RSA",
        key_id,
        Some("RS256".to_owned()),
        Some("sig".to_owned()),
        test_rsa().modulus(),
        test_rsa().exponent(),
    )])?)
}

fn verifier() -> TestResult<JwtVerifier> {
    Ok(JwtVerifier::new(
        JwtVerifierConfig::new(ISSUER, AUDIENCE)?,
        jwks_with_key_id(KEY_ID)?,
    ))
}

fn claims(sub: &str, iss: &str, aud: &str, exp: u64) -> TestClaims {
    TestClaims {
        sub: sub.to_owned(),
        iss: iss.to_owned(),
        aud: aud.to_owned(),
        exp,
    }
}

fn signed_token_with_key_id(
    key_id: Option<&str>,
    algorithm: Algorithm,
    claims: impl Serialize,
) -> TestResult<String> {
    let mut header = Header::new(algorithm);
    header.kid = key_id.map(str::to_owned);
    let key = test_rsa().encoding_key();

    Ok(encode(&header, &claims, key)?)
}

fn valid_token() -> TestResult<String> {
    signed_token_with_key_id(
        Some(KEY_ID),
        Algorithm::RS256,
        claims(SUBJECT_USER_ID, ISSUER, AUDIENCE, 4_102_444_800),
    )
}

#[test]
fn verifier_accepts_valid_rs256_jwt_from_matching_jwks() -> TestResult<()> {
    let raw_jwt = RawJwt::new(&valid_token()?)?;

    let verified = verifier()?.verify(&raw_jwt)?;

    assert_eq!(
        verified.subject_user_id(),
        &OwnerUserId::parse(SUBJECT_USER_ID)?
    );
    assert_eq!(verified.issuer(), ISSUER);
    assert_eq!(verified.audience(), AUDIENCE);
    assert_eq!(verified.expires_at(), 4_102_444_800);

    Ok(())
}

#[test]
fn raw_jwt_rejects_empty_and_redacts_debug_output() -> TestResult<()> {
    assert!(matches!(
        RawJwt::new(""),
        Err(JwtVerificationError::EmptyToken)
    ));
    assert!(matches!(
        RawJwt::new("   "),
        Err(JwtVerificationError::EmptyToken)
    ));

    let token = valid_token()?;
    let raw_jwt = RawJwt::new(&token)?;
    let debug = format!("{raw_jwt:?}");

    assert!(debug.contains("len"));
    assert!(!debug.contains(&token));

    Ok(())
}

#[test]
fn verifier_rejects_missing_key_id() -> TestResult<()> {
    let token = signed_token_with_key_id(
        None,
        Algorithm::RS256,
        claims(SUBJECT_USER_ID, ISSUER, AUDIENCE, 4_102_444_800),
    )?;
    let raw_jwt = RawJwt::new(&token)?;

    let result = verifier()?.verify(&raw_jwt);

    assert!(matches!(result, Err(JwtVerificationError::MissingKeyId)));

    Ok(())
}

#[test]
fn verifier_rejects_unknown_key_id() -> TestResult<()> {
    let raw_jwt = RawJwt::new(&valid_token()?)?;
    let verifier = JwtVerifier::new(
        JwtVerifierConfig::new(ISSUER, AUDIENCE)?,
        jwks_with_key_id(OTHER_KEY_ID)?,
    );

    let result = verifier.verify(&raw_jwt);

    assert!(matches!(result, Err(JwtVerificationError::KeyNotFound)));

    Ok(())
}

#[test]
fn verifier_rejects_unsupported_algorithm() -> TestResult<()> {
    let token = signed_token_with_key_id(
        Some(KEY_ID),
        Algorithm::RS384,
        claims(SUBJECT_USER_ID, ISSUER, AUDIENCE, 4_102_444_800),
    )?;
    let raw_jwt = RawJwt::new(&token)?;

    let result = verifier()?.verify(&raw_jwt);

    assert!(matches!(
        result,
        Err(JwtVerificationError::UnsupportedAlgorithm)
    ));

    Ok(())
}

#[test]
fn verifier_rejects_tampered_signature() -> TestResult<()> {
    let token = valid_token()?;
    let mut segments = token.split('.').map(str::to_owned).collect::<Vec<_>>();
    if segments.len() != 3 {
        return Err(JwtVerificationError::InvalidToken.into());
    }
    let first = segments[2]
        .get(0..1)
        .ok_or(JwtVerificationError::InvalidToken)?;
    let replacement = if first == "A" { "B" } else { "A" };
    segments[2].replace_range(0..1, replacement);
    let token = segments.join(".");
    let raw_jwt = RawJwt::new(&token)?;

    let result = verifier()?.verify(&raw_jwt);

    assert!(matches!(
        result,
        Err(JwtVerificationError::InvalidSignature)
    ));

    Ok(())
}

#[test]
fn verifier_rejects_expired_token() -> TestResult<()> {
    let token = signed_token_with_key_id(
        Some(KEY_ID),
        Algorithm::RS256,
        claims(SUBJECT_USER_ID, ISSUER, AUDIENCE, 1),
    )?;
    let raw_jwt = RawJwt::new(&token)?;

    let result = verifier()?.verify(&raw_jwt);

    assert!(matches!(result, Err(JwtVerificationError::Expired)));

    Ok(())
}

fn token_with_nbf(nbf: serde_json::Value) -> TestResult<RawJwt> {
    let mut c = serde_json::to_value(claims(SUBJECT_USER_ID, ISSUER, AUDIENCE, 4_102_444_800))?;
    c["nbf"] = nbf;
    let token = signed_token_with_key_id(Some(KEY_ID), Algorithm::RS256, c)?;
    Ok(RawJwt::new(&token)?)
}

fn assert_nbf_rejected(nbf: serde_json::Value, scenario: &str) -> TestResult<()> {
    let token = token_with_nbf(nbf)?;
    let result = verifier()?.verify(&token);
    eprintln!("{scenario}: authenticated={}", result.is_ok());
    assert!(
        result.is_err(),
        "signed JWT with invalid or future nbf was accepted"
    );
    Ok(())
}

#[test]
fn verifier_nbf_rejects_future_activation() -> TestResult<()> {
    assert_nbf_rejected(
        serde_json::json!(jsonwebtoken::get_current_timestamp() + 3600),
        "future nbf",
    )
}

#[test]
fn verifier_nbf_rejects_string_activation() -> TestResult<()> {
    assert_nbf_rejected(serde_json::json!("1"), "string nbf")
}

#[test]
fn verifier_nbf_rejects_null_activation() -> TestResult<()> {
    assert_nbf_rejected(serde_json::Value::Null, "null nbf")
}

#[test]
fn verifier_nbf_rejects_negative_activation() -> TestResult<()> {
    assert_nbf_rejected(serde_json::json!(-1), "negative nbf")
}

#[test]
fn verifier_nbf_rejects_object_activation() -> TestResult<()> {
    assert_nbf_rejected(serde_json::json!({"seconds": 1}), "object nbf")
}

#[test]
fn verifier_nbf_accepts_missing_past_and_current_activation() -> TestResult<()> {
    assert!(verifier()?.verify(&RawJwt::new(&valid_token()?)?).is_ok());
    for nbf in [
        serde_json::json!(1),
        serde_json::json!(1.25),
        serde_json::json!(jsonwebtoken::get_current_timestamp()),
    ] {
        assert!(verifier()?.verify(&token_with_nbf(nbf)?).is_ok());
    }
    Ok(())
}

#[test]
fn verifier_nbf_applies_configured_leeway() -> TestResult<()> {
    let now = jsonwebtoken::get_current_timestamp();
    let verifier = JwtVerifier::new(
        JwtVerifierConfig::with_leeway_seconds(ISSUER, AUDIENCE, 120)?,
        jwks_with_key_id(KEY_ID)?,
    );
    assert!(
        verifier
            .verify(&token_with_nbf(serde_json::json!(now + 60))?)
            .is_ok()
    );
    assert!(
        verifier
            .verify(&token_with_nbf(serde_json::json!(now + 3600))?)
            .is_err()
    );
    Ok(())
}

#[test]
fn verifier_rejects_invalid_issuer() -> TestResult<()> {
    let token = signed_token_with_key_id(
        Some(KEY_ID),
        Algorithm::RS256,
        claims(
            SUBJECT_USER_ID,
            "https://other-project.supabase.co/auth/v1",
            AUDIENCE,
            4_102_444_800,
        ),
    )?;
    let raw_jwt = RawJwt::new(&token)?;

    let result = verifier()?.verify(&raw_jwt);

    assert!(matches!(result, Err(JwtVerificationError::InvalidIssuer)));

    Ok(())
}

#[test]
fn verifier_rejects_invalid_audience() -> TestResult<()> {
    let token = signed_token_with_key_id(
        Some(KEY_ID),
        Algorithm::RS256,
        claims(SUBJECT_USER_ID, ISSUER, "anon", 4_102_444_800),
    )?;
    let raw_jwt = RawJwt::new(&token)?;

    let result = verifier()?.verify(&raw_jwt);

    assert!(matches!(result, Err(JwtVerificationError::InvalidAudience)));

    Ok(())
}

#[test]
fn verifier_rejects_invalid_subject() -> TestResult<()> {
    let token = signed_token_with_key_id(
        Some(KEY_ID),
        Algorithm::RS256,
        claims("not-a-uuid", ISSUER, AUDIENCE, 4_102_444_800),
    )?;
    let raw_jwt = RawJwt::new(&token)?;

    let result = verifier()?.verify(&raw_jwt);

    assert!(matches!(result, Err(JwtVerificationError::InvalidSubject)));

    Ok(())
}

#[test]
fn verifier_uses_updated_jwks_cache() -> TestResult<()> {
    let cache = JwksCache::new(jwks_with_key_id(KEY_ID)?);
    let verifier =
        JwtVerifier::with_cache(JwtVerifierConfig::new(ISSUER, AUDIENCE)?, cache.clone());
    let new_key_token = signed_token_with_key_id(
        Some(OTHER_KEY_ID),
        Algorithm::RS256,
        claims(SUBJECT_USER_ID, ISSUER, AUDIENCE, 4_102_444_800),
    )?;
    let raw_jwt = RawJwt::new(&new_key_token)?;

    let before_update = verifier.verify(&raw_jwt);
    assert!(matches!(
        before_update,
        Err(JwtVerificationError::KeyNotFound)
    ));

    cache.replace(jwks_with_key_id(OTHER_KEY_ID)?)?;
    let verified = verifier.verify(&raw_jwt)?;

    assert_eq!(
        verified.subject_user_id(),
        &OwnerUserId::parse(SUBJECT_USER_ID)?
    );

    Ok(())
}

#[test]
fn jwks_new_rejects_empty_and_invalid_keys() -> TestResult<()> {
    assert!(matches!(
        Jwks::new(Vec::new()),
        Err(JwtVerificationError::InvalidJwks)
    ));

    let invalid_key = Jwk::new(
        "oct",
        KEY_ID,
        Some("RS256".to_owned()),
        Some("sig".to_owned()),
        test_rsa().modulus(),
        test_rsa().exponent(),
    );

    assert!(matches!(
        Jwks::new(vec![invalid_key]),
        Err(JwtVerificationError::InvalidJwks)
    ));

    let invalid_algorithm = Jwk::new(
        "RSA",
        KEY_ID,
        Some("RS384".to_owned()),
        Some("sig".to_owned()),
        test_rsa().modulus(),
        test_rsa().exponent(),
    );

    assert!(matches!(
        Jwks::new(vec![invalid_algorithm]),
        Err(JwtVerificationError::UnsupportedAlgorithm)
    ));

    Ok(())
}

#[test]
fn jwks_fetch_error_display_does_not_expose_response_body() {
    let error = JwksFetchError::NonSuccessStatus { status: 500 };
    let rendered = error.to_string();

    assert!(rendered.contains("status 500"));
    assert!(!rendered.contains("upstream secret"));
}

#[test]
fn jwks_preserves_distinct_key_ids_during_rotation() -> TestResult<()> {
    let jwks = Jwks::new(vec![
        jwks_with_key_id(KEY_ID)?.keys()[0].clone(),
        jwks_with_key_id(OTHER_KEY_ID)?.keys()[0].clone(),
    ])?;
    let verifier = JwtVerifier::new(JwtVerifierConfig::new(ISSUER, AUDIENCE)?, jwks);
    for key_id in [KEY_ID, OTHER_KEY_ID] {
        let token = signed_token_with_key_id(
            Some(key_id),
            Algorithm::RS256,
            claims(SUBJECT_USER_ID, ISSUER, AUDIENCE, 4_102_444_800),
        )?;
        assert_eq!(
            verifier.verify(&RawJwt::new(&token)?)?.subject_user_id(),
            &OwnerUserId::parse(SUBJECT_USER_ID)?
        );
    }
    Ok(())
}

#[test]
fn generated_rsa_fixtures_are_distinct_and_signatures_bind_the_public_key() -> TestResult<()> {
    let first = test_rsa();
    let second = test_rsa::TestRsa::generate();
    assert_ne!(
        first.modulus(),
        second.modulus(),
        "fresh RSA public keys must differ"
    );
    let raw = RawJwt::new(&valid_token()?)?;
    assert!(verifier()?.verify(&raw).is_ok());
    let other = JwtVerifier::new(
        JwtVerifierConfig::new(ISSUER, AUDIENCE)?,
        Jwks::new(vec![Jwk::new(
            "RSA",
            KEY_ID,
            Some("RS256".to_owned()),
            Some("sig".to_owned()),
            second.modulus(),
            second.exponent(),
        )])?,
    );
    assert!(other.verify(&raw).is_err());
    Ok(())
}

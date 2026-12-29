#[path = "common/test_rsa.rs"]
mod test_rsa;
use test_rsa::test_rsa;

use jsonwebtoken::{Algorithm, Header, encode};
use mipsorcu::{
    AuthorizationError, Jwk, Jwks, JwtVerifier, JwtVerifierConfig, OwnerUserId, RawJwt,
    VerifiedJwtClaims, authorize_existing_secret_version_write, authorize_new_secret_create,
};
use serde::Serialize;

const OWNER_USER_ID: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const OTHER_USER_ID: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d480";
const KEY_ID: &str = "test-key-1";
const ISSUER: &str = "https://project-ref.supabase.co/auth/v1";
const AUDIENCE: &str = "authenticated";

#[derive(Clone, Serialize)]
struct TestClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: u64,
}

fn claims_for(user_id: &str) -> VerifiedJwtClaims {
    let key = test_rsa().encoding_key();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(KEY_ID.to_owned());
    let token = encode(
        &header,
        &TestClaims {
            sub: user_id.to_owned(),
            iss: ISSUER.to_owned(),
            aud: AUDIENCE.to_owned(),
            exp: 4_102_444_800,
        },
        key,
    )
    .expect("test jwt should encode");
    let raw_jwt = RawJwt::new(&token).expect("test jwt should parse");
    let verifier = JwtVerifier::new(
        JwtVerifierConfig::new(ISSUER, AUDIENCE).expect("test verifier config should parse"),
        Jwks::new(vec![Jwk::new(
            "RSA",
            KEY_ID,
            Some("RS256".to_owned()),
            Some("sig".to_owned()),
            test_rsa().modulus(),
            test_rsa().exponent(),
        )])
        .expect("test jwks should parse"),
    );

    verifier.verify(&raw_jwt).expect("test jwt should verify")
}

#[test]
fn existing_secret_version_write_allows_owner() {
    let owner_user_id = OwnerUserId::parse(OWNER_USER_ID).expect("owner id should parse");

    let result =
        authorize_existing_secret_version_write(&claims_for(OWNER_USER_ID), &owner_user_id);

    assert!(result.is_ok());
}

#[test]
fn new_secret_create_allows_verified_user() {
    let result = authorize_new_secret_create(&claims_for(OWNER_USER_ID));

    assert!(result.is_ok());
}

#[test]
fn existing_secret_version_write_rejects_non_owner() {
    let owner_user_id = OwnerUserId::parse(OWNER_USER_ID).expect("owner id should parse");

    let result =
        authorize_existing_secret_version_write(&claims_for(OTHER_USER_ID), &owner_user_id);

    assert!(matches!(result, Err(AuthorizationError::OwnerMismatch)));
}

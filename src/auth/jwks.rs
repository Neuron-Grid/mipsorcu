use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, RwLock};

use jsonwebtoken::{Algorithm, DecodingKey};
use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING};
use serde::Deserialize;

use crate::error::JwtVerificationError;

pub(super) const SUPPORTED_JWT_ALGORITHM: Algorithm = Algorithm::RS256;
const SUPPORTED_JWT_ALGORITHM_NAME: &str = "RS256";
// A generous limit for a rotating RSA key set; applies to the actual body bytes
// exposed by reqwest, not only a server-supplied Content-Length.
const MAX_JWKS_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawJwks")]
pub struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct RawJwks {
    keys: Vec<Jwk>,
}

impl TryFrom<RawJwks> for Jwks {
    type Error = JwtVerificationError;

    fn try_from(raw: RawJwks) -> Result<Self, Self::Error> {
        Self::new(raw.keys)
    }
}

impl Jwks {
    pub fn new(keys: Vec<Jwk>) -> Result<Self, JwtVerificationError> {
        if keys.is_empty() {
            return Err(JwtVerificationError::InvalidJwks);
        }

        let mut key_ids = HashSet::new();
        for key in &keys {
            key.validate_for_rs256()?;
            if !key_ids.insert(key.key_id()) {
                return Err(JwtVerificationError::InvalidJwks);
            }
            // Reject malformed base64url RSA components before installing a key
            // set. This does not replace signature verification or RSA validation
            // by the cryptographic backend.
            key.decoding_key()?;
        }

        Ok(Self { keys })
    }

    pub fn keys(&self) -> &[Jwk] {
        &self.keys
    }

    pub(super) fn find_signing_key(&self, key_id: &str) -> Result<&Jwk, JwtVerificationError> {
        self.keys
            .iter()
            .find(|key| key.kid == key_id)
            .ok_or(JwtVerificationError::KeyNotFound)
            .and_then(|key| {
                key.validate_for_rs256()?;
                Ok(key)
            })
    }
}

#[derive(Clone)]
pub struct JwksCache {
    inner: Arc<RwLock<Jwks>>,
}

impl JwksCache {
    pub fn new(jwks: Jwks) -> Self {
        Self {
            inner: Arc::new(RwLock::new(jwks)),
        }
    }

    pub fn snapshot(&self) -> Result<Jwks, JwtVerificationError> {
        self.inner
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| JwtVerificationError::InvalidJwks)
    }

    pub fn replace(&self, jwks: Jwks) -> Result<(), JwtVerificationError> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| JwtVerificationError::InvalidJwks)?;
        *guard = jwks;
        Ok(())
    }
}

impl fmt::Debug for JwksCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.snapshot() {
            Ok(jwks) => formatter
                .debug_struct("JwksCache")
                .field("key_count", &jwks.keys().len())
                .finish(),
            Err(_) => formatter
                .debug_struct("JwksCache")
                .field("state", &"unavailable")
                .finish(),
        }
    }
}

#[derive(Debug)]
pub enum JwksFetchError {
    Network(reqwest::Error),
    NonSuccessStatus { status: u16 },
    InvalidResponse(String),
    InvalidJwks(JwtVerificationError),
}

impl fmt::Display for JwksFetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(error) => write!(formatter, "jwks fetch network error: {error}"),
            Self::NonSuccessStatus { status } => {
                write!(formatter, "jwks endpoint returned status {status}")
            }
            Self::InvalidResponse(message) => {
                write!(
                    formatter,
                    "jwks endpoint returned invalid response: {message}"
                )
            }
            Self::InvalidJwks(error) => write!(formatter, "jwks validation failed: {error}"),
        }
    }
}

impl std::error::Error for JwksFetchError {}

pub async fn fetch_jwks(
    http_client: &reqwest::Client,
    jwks_url: &str,
) -> Result<Jwks, JwksFetchError> {
    let mut response = http_client
        .get(jwks_url)
        .header(ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(JwksFetchError::Network)?;
    let status = response.status();

    if !status.is_success() {
        return Err(JwksFetchError::NonSuccessStatus {
            status: status.as_u16(),
        });
    }

    // An unsupported encoding left intact by the HTTP client must not be
    // mistaken for an identity-encoded JSON representation.
    if response
        .headers()
        .get_all(CONTENT_ENCODING)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(JwksFetchError::InvalidResponse(
            "unsupported content encoding".to_owned(),
        ));
    }

    let too_large =
        || JwksFetchError::InvalidResponse("JWKS response exceeds byte limit".to_owned());
    if response
        .content_length()
        .is_some_and(|length| length > MAX_JWKS_RESPONSE_BYTES as u64)
    {
        return Err(too_large());
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        JwksFetchError::InvalidResponse("failed to read JWKS response body".to_owned())
    })? {
        if chunk.len() > MAX_JWKS_RESPONSE_BYTES - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }

    // Do not include upstream-controlled JSON values in diagnostics.
    let raw: RawJwks = serde_json::from_slice(&body)
        .map_err(|_| JwksFetchError::InvalidResponse("invalid JWKS JSON".to_owned()))?;
    Jwks::try_from(raw).map_err(JwksFetchError::InvalidJwks)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Jwk {
    kty: String,
    kid: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    public_key_use: Option<String>,
    n: String,
    e: String,
}

impl Jwk {
    pub fn new(
        kty: impl Into<String>,
        kid: impl Into<String>,
        alg: Option<String>,
        public_key_use: Option<String>,
        n: impl Into<String>,
        e: impl Into<String>,
    ) -> Self {
        Self {
            kty: kty.into(),
            kid: kid.into(),
            alg,
            public_key_use,
            n: n.into(),
            e: e.into(),
        }
    }

    pub fn key_id(&self) -> &str {
        &self.kid
    }

    pub(super) fn validate_for_rs256(&self) -> Result<(), JwtVerificationError> {
        if self.kty != "RSA" {
            return Err(JwtVerificationError::InvalidJwks);
        }

        if self
            .public_key_use
            .as_deref()
            .is_some_and(|value| value != "sig")
        {
            return Err(JwtVerificationError::InvalidJwks);
        }

        if self
            .alg
            .as_deref()
            .is_some_and(|value| value != SUPPORTED_JWT_ALGORITHM_NAME)
        {
            return Err(JwtVerificationError::UnsupportedAlgorithm);
        }

        if self.kid.trim().is_empty() || self.n.trim().is_empty() || self.e.trim().is_empty() {
            return Err(JwtVerificationError::InvalidJwks);
        }

        Ok(())
    }

    pub(super) fn decoding_key(&self) -> Result<DecodingKey, JwtVerificationError> {
        DecodingKey::from_rsa_components(&self.n, &self.e)
            .map_err(|_| JwtVerificationError::InvalidJwks)
    }
}

//! Ephemeral per-test-binary RSA fixture. No key material is checked in or
//! written to disk. Both the signing key and public JWK come from one
//! generated RSA-2048 key; the cached key exists only in this test process.

use std::sync::OnceLock;

use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
use aws_lc_rs::rsa::{KeyPair, KeySize};
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk};
use jsonwebtoken::{Algorithm, EncodingKey};
use pkcs8::PrivateKeyInfoRef;

pub struct TestRsa {
    encoding_key: EncodingKey,
    n: String,
    e: String,
}

impl TestRsa {
    pub fn generate() -> Self {
        let key = KeyPair::generate(KeySize::Rsa2048).expect("synthetic RSA generation failed");
        // AWS-LC emits PKCS#8. jsonwebtoken's RSA provider expects the
        // inner PKCS#1 DER; borrow it from the generated buffer, not PEM.
        let der: Pkcs8V1Der<'static> = key.as_der().expect("synthetic RSA encoding failed");
        let info = PrivateKeyInfoRef::try_from(der.as_ref())
            .expect("generated RSA PKCS#8 decoding failed");
        let encoding_key = EncodingKey::from_rsa_der(info.private_key.as_bytes());
        let jwk = Jwk::from_encoding_key(&encoding_key, Algorithm::RS256)
            .expect("generated RSA public JWK extraction failed");
        let AlgorithmParameters::RSA(public) = jwk.algorithm else {
            panic!("generated key did not produce an RSA JWK");
        };
        Self {
            encoding_key,
            n: public.n,
            e: public.e,
        }
    }

    pub fn encoding_key(&self) -> &EncodingKey {
        &self.encoding_key
    }

    pub fn modulus(&self) -> &str {
        &self.n
    }

    pub fn exponent(&self) -> &str {
        &self.e
    }
}

pub fn test_rsa() -> &'static TestRsa {
    static FIXTURE: OnceLock<TestRsa> = OnceLock::new();
    FIXTURE.get_or_init(TestRsa::generate)
}

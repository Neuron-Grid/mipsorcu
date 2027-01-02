//! RFC 3161 mock TSA: runtime-generated CA/intermediate/signer keys, signed
//! TSTInfo, actual provider HTTP request/response and offline verification.
//! No real TSA connection, persistent test key or trust-store access.

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair, RSA_PKCS1_SHA256,
};
use cmpv2::status::{PkiStatus, PkiStatusInfo};
use cms::cert::{
    CertificateChoices, IssuerAndSerialNumber,
    x509::{
        Certificate,
        attr::Attribute,
        certificate::{TbsCertificate, Version},
        ext::{
            Extension,
            pkix::{
                BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectKeyIdentifier,
                name::GeneralName,
            },
        },
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
    },
};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{BitString, GeneralizedTime, Int, OctetString, SetOfVec, UtcTime};
use der::oid::ObjectIdentifier;
use der::{Any, DateTime, Decode as _, Encode, Sequence};
use sha2::{Digest as _, Sha256};
use spki::{AlgorithmIdentifier, AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_tsp::{MessageImprint, TimeStampReq, TimeStampResp, TspVersion, TstInfo};

use wiremock::matchers::{header_exists, method};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use mipsorcu::{
    DigestHash, LedgerHash, LedgerSequenceNo, LedgerSignatureKeyVersion, MonthlyDigestPeriod,
    RetryingTimestampingService, Rfc3161TimestampingService, SecretString, SourceEventAt,
    TimestampVerification, TimestampVerificationFailureKind, TimestampingRetryPolicy,
    TimestampingService, TimestampingServiceError, TimestampingToken, TsaCredentials,
    TsaTrustStore, build_monthly_digest_canonical_form,
};

include!("support/tsa_generated_fixture.rs");

struct MockTsa {
    signer: Arc<SignedTsa>,
    variant: Variant,
}

impl Respond for MockTsa {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let parsed = TimeStampReq::from_der(&request.body)
            .expect("mock TSA received an invalid TimeStampReq");
        let mut nonce = parsed.nonce.as_ref().map(|n| n.as_bytes().to_vec());
        if self.variant == Variant::WrongNonce {
            nonce.as_mut().unwrap()[1] ^= 1;
        }
        let der = self
            .signer
            .response(parsed.message_imprint, nonce.as_deref(), self.variant);
        ResponseTemplate::new(200)
            .insert_header("content-type", "application/timestamp-reply")
            .set_body_bytes(der)
    }
}

fn fast_policy() -> TimestampingRetryPolicy {
    TimestampingRetryPolicy {
        max_attempts_per_url: 2,
        base_delay: Duration::from_millis(1),
        max_total: Duration::from_secs(30),
    }
}

fn service(url: String, tsa: &SignedTsa) -> Rfc3161TimestampingService {
    Rfc3161TimestampingService::new(reqwest::Client::new(), url, None, tsa.trust())
}

fn imprint(hash: &DigestHash) -> MessageImprint {
    MessageImprint {
        hash_algorithm: alg(SHA3_256),
        hashed_message: OctetString::new(hash.as_bytes().as_slice()).unwrap(),
    }
}

#[tokio::test]
async fn obtain_then_verify_against_mock_tsa_succeeds() {
    let mock = MockServer::start().await;
    let signer = Arc::new(SignedTsa::new(CertProfile::Valid));
    Mock::given(method("POST"))
        .respond_with(MockTsa {
            signer: signer.clone(),
            variant: Variant::Valid,
        })
        .mount(&mock)
        .await;

    let service = service(mock.uri(), &signer);
    let digest = test_digest_hash(0xaa);
    let token = service.request_timestamp(&digest).await.unwrap();
    assert!(
        matches!(service.verify_timestamp(&token, &digest).await.unwrap(),
        TimestampVerification::Valid(meta) if meta.tsa_serial_hex == "2a"
            && meta.gen_time.as_deref() == Some("2026-05-31T12:00:00Z"))
    );
    assert_eq!(
        mock.received_requests().await.unwrap().len(),
        1,
        "offline verification must not call TSA"
    );
}

#[tokio::test]
async fn falls_back_from_failing_tsa_to_working_tsa() {
    let bad = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&bad)
        .await;
    let good = MockServer::start().await;
    let signer = Arc::new(SignedTsa::new(CertProfile::Valid));
    Mock::given(method("POST"))
        .respond_with(MockTsa {
            signer: signer.clone(),
            variant: Variant::Valid,
        })
        .mount(&good)
        .await;
    let inner = RetryingTimestampingService::new(
        vec![service(bad.uri(), &signer), service(good.uri(), &signer)],
        fast_policy(),
    );
    let digest = test_digest_hash(0xaa);
    let token = inner.request_timestamp(&digest).await.unwrap();
    assert!(matches!(
        inner.verify_timestamp(&token, &digest).await.unwrap(),
        TimestampVerification::Valid(_)
    ));
}

#[tokio::test]
async fn rejected_status_returns_backend_failure() {
    let mock = MockServer::start().await;
    let signer = Arc::new(SignedTsa::new(CertProfile::Valid));
    Mock::given(method("POST"))
        .respond_with(MockTsa {
            signer: signer.clone(),
            variant: Variant::NotGranted,
        })
        .mount(&mock)
        .await;
    let error = service(mock.uri(), &signer)
        .request_timestamp(&test_digest_hash(0xaa))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        TimestampingServiceError::BackendFailed { .. }
    ));
}

#[tokio::test]
async fn sends_basic_auth_header_when_credentials_configured() {
    let mock = MockServer::start().await;
    let signer = Arc::new(SignedTsa::new(CertProfile::Valid));
    Mock::given(method("POST"))
        .and(header_exists("authorization"))
        .respond_with(MockTsa {
            signer: signer.clone(),
            variant: Variant::Valid,
        })
        .mount(&mock)
        .await;
    let credentials = TsaCredentials::new(
        "tsa-user",
        SecretString::new("synthetic-credential").unwrap(),
    );
    let service = Rfc3161TimestampingService::new(
        reqwest::Client::new(),
        mock.uri(),
        Some(credentials),
        signer.trust(),
    );
    assert!(
        service
            .request_timestamp(&test_digest_hash(0xaa))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn rejects_wrong_nonce_and_unsigned_or_bad_signature_before_returning_token() {
    for variant in [
        Variant::WrongNonce,
        Variant::Unsigned,
        Variant::BadSignature,
    ] {
        let mock = MockServer::start().await;
        let signer = Arc::new(SignedTsa::new(CertProfile::Valid));
        Mock::given(method("POST"))
            .respond_with(MockTsa {
                signer: signer.clone(),
                variant,
            })
            .mount(&mock)
            .await;
        assert!(
            matches!(
                service(mock.uri(), &signer)
                    .request_timestamp(&test_digest_hash(0xaa))
                    .await,
                Err(TimestampingServiceError::InvalidResponse { .. })
            ),
            "{variant:?} must not return a token"
        );
    }
}

#[tokio::test]
async fn offline_verification_rejects_invalid_cms_evidence() {
    let signer = SignedTsa::new(CertProfile::Valid);
    // No network will be used by verify_timestamp.
    let service = service("https://unused.invalid".to_owned(), &signer);
    let digest = test_digest_hash(0xaa);
    for variant in [
        Variant::Unsigned,
        Variant::BadSignature,
        Variant::WrongMessageDigest,
        Variant::WrongContentType,
        Variant::WrongEss,
        Variant::WrongEssIssuer,
        Variant::MissingEss,
        Variant::DuplicateMessageDigest,
        Variant::WrongSid,
        Variant::WrongSignatureAlgorithm,
        Variant::MultipleSigners,
        Variant::MissingIntermediate,
    ] {
        let token =
            TimestampingToken::new(signer.response(imprint(&digest), Some(&[1; 16]), variant))
                .unwrap();
        assert_eq!(
            service.verify_timestamp(&token, &digest).await.unwrap(),
            TimestampVerification::Invalid {
                failure_kind: TimestampVerificationFailureKind::SignatureInvalid
            },
            "{variant:?}"
        );
    }
}

#[tokio::test]
async fn offline_verification_rejects_wrong_imprint_or_imprint_algorithm() {
    let signer = SignedTsa::new(CertProfile::Valid);
    let service = service("https://unused.invalid".to_owned(), &signer);
    let digest = test_digest_hash(0xaa);
    let other = test_digest_hash(0xbb);
    let token =
        TimestampingToken::new(signer.response(imprint(&other), Some(&[1; 16]), Variant::Valid))
            .unwrap();
    assert_eq!(
        service.verify_timestamp(&token, &digest).await.unwrap(),
        TimestampVerification::Invalid {
            failure_kind: TimestampVerificationFailureKind::ImprintMismatch
        }
    );
    let mut bad_imprint = imprint(&digest);
    bad_imprint.hash_algorithm = alg(SHA256);
    let token =
        TimestampingToken::new(signer.response(bad_imprint, Some(&[1; 16]), Variant::Valid))
            .unwrap();
    assert_eq!(
        service.verify_timestamp(&token, &digest).await.unwrap(),
        TimestampVerification::Invalid {
            failure_kind: TimestampVerificationFailureKind::ImprintMismatch
        }
    );
}

#[tokio::test]
async fn offline_verification_rejects_untrusted_embedded_root() {
    let signer = SignedTsa::new(CertProfile::Valid);
    let unrelated = SignedTsa::new(CertProfile::Valid);
    let service = service("https://unused.invalid".to_owned(), &unrelated);
    let digest = test_digest_hash(0xaa);
    let token =
        TimestampingToken::new(signer.response(imprint(&digest), Some(&[1; 16]), Variant::Valid))
            .unwrap();
    assert_eq!(
        service.verify_timestamp(&token, &digest).await.unwrap(),
        TimestampVerification::Invalid {
            failure_kind: TimestampVerificationFailureKind::SignatureInvalid
        }
    );
}

#[tokio::test]
async fn offline_verification_rejects_wrong_certificate_usage_or_validity() {
    let digest = test_digest_hash(0xaa);
    for profile in [
        CertProfile::NonCriticalEku,
        CertProfile::WrongEku,
        CertProfile::ExtraEku,
        CertProfile::ExpiredLeaf,
        CertProfile::FutureLeaf,
        CertProfile::ExpiredIntermediate,
        CertProfile::ExpiredAnchor,
        CertProfile::WrongKeyUsage,
        CertProfile::WrongIntermediateKeyUsage,
        CertProfile::WrongIntermediateEku,
        CertProfile::AnchorPathLenZero,
    ] {
        let signer = SignedTsa::new(profile);
        let service = service("https://unused.invalid".to_owned(), &signer);
        let token = TimestampingToken::new(signer.response(
            imprint(&digest),
            Some(&[1; 16]),
            Variant::Valid,
        ))
        .unwrap();
        assert_eq!(
            service.verify_timestamp(&token, &digest).await.unwrap(),
            TimestampVerification::Invalid {
                failure_kind: TimestampVerificationFailureKind::SignatureInvalid
            },
            "{profile:?}"
        );
    }
}

#[test]
fn independent_anchor_configuration_rejects_absent_malformed_leaf_and_duplicates() {
    let signer = SignedTsa::new(CertProfile::Valid);
    assert!(TsaTrustStore::from_der_certificates(vec![]).is_err());
    assert!(TsaTrustStore::from_der_certificates(vec![vec![1, 2, 3]]).is_err());
    assert!(TsaTrustStore::from_der_certificates(vec![signer.leaf.to_der().unwrap()]).is_err());
    let invalid_anchor = SignedTsa::new(CertProfile::WrongAnchorKeyUsage);
    assert!(
        TsaTrustStore::from_der_certificates(vec![invalid_anchor.root.to_der().unwrap()]).is_err()
    );
    let invalid_anchor = SignedTsa::new(CertProfile::UnknownCriticalAnchor);
    assert!(
        TsaTrustStore::from_der_certificates(vec![invalid_anchor.root.to_der().unwrap()]).is_err()
    );
    let root = signer.root.to_der().unwrap();
    assert!(TsaTrustStore::from_der_certificates(vec![root.clone(), root]).is_err());
}

#[tokio::test]
async fn verifies_subject_key_identifier_and_ess_issuer_identity() {
    let signer = SignedTsa::new(CertProfile::Valid);
    let service = service("https://unused.invalid".to_owned(), &signer);
    let digest = test_digest_hash(0xaa);
    for variant in [Variant::SubjectKeyId, Variant::WithEssIssuer] {
        let token =
            TimestampingToken::new(signer.response(imprint(&digest), Some(&[1; 16]), variant))
                .unwrap();
        assert!(
            matches!(
                service.verify_timestamp(&token, &digest).await.unwrap(),
                TimestampVerification::Valid(_)
            ),
            "{variant:?}"
        );
    }
}

#[tokio::test]
async fn verifies_rsa_pkcs1_cms_signature_with_independent_chain() {
    let signer = SignedTsa::new_with_rsa(CertProfile::Valid, true);
    let service = service("https://unused.invalid".to_owned(), &signer);
    let digest = test_digest_hash(0xaa);
    for variant in [Variant::Valid, Variant::RsaCombinedSignature] {
        let token =
            TimestampingToken::new(signer.response(imprint(&digest), Some(&[1; 16]), variant))
                .unwrap();
        assert!(
            matches!(
                service.verify_timestamp(&token, &digest).await.unwrap(),
                TimestampVerification::Valid(_)
            ),
            "{variant:?}"
        );
    }
    let token = TimestampingToken::new(signer.response(
        imprint(&digest),
        Some(&[1; 16]),
        Variant::BadSignature,
    ))
    .unwrap();
    assert_eq!(
        service.verify_timestamp(&token, &digest).await.unwrap(),
        TimestampVerification::Invalid {
            failure_kind: TimestampVerificationFailureKind::SignatureInvalid
        }
    );
}

#[tokio::test]
async fn offline_verification_rejects_missing_or_wrong_nonce_profile() {
    let signer = SignedTsa::new(CertProfile::Valid);
    let service = service("https://unused.invalid".to_owned(), &signer);
    let digest = test_digest_hash(0xaa);
    for nonce in [None, Some(&[1, 2][..])] {
        let token =
            TimestampingToken::new(signer.response(imprint(&digest), nonce, Variant::Valid))
                .unwrap();
        assert_eq!(
            service.verify_timestamp(&token, &digest).await.unwrap(),
            TimestampVerification::Invalid {
                failure_kind: TimestampVerificationFailureKind::Malformed
            }
        );
    }
}

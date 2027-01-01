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

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const SKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const TIMESTAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");

fn test_digest_hash(seed: u8) -> DigestHash {
    let period = MonthlyDigestPeriod::parse("2026-05").unwrap();
    let canonical = build_monthly_digest_canonical_form(
        &period,
        LedgerSequenceNo::new(1).unwrap(),
        LedgerSequenceNo::new(42).unwrap(),
        LedgerHash::from_bytes(&[seed; 32]).unwrap(),
        LedgerHash::from_bytes(&[0xbb; 32]).unwrap(),
        42,
        &SourceEventAt::parse("2026-06-01T00:00:00Z").unwrap(),
        LedgerSignatureKeyVersion::new(1).unwrap(),
    )
    .unwrap();
    DigestHash::from_canonical_bytes(&canonical)
}

fn alg(oid: ObjectIdentifier) -> AlgorithmIdentifierOwned {
    AlgorithmIdentifier {
        oid,
        parameters: None,
    }
}

fn time_at(year: u16) -> Time {
    Time::UtcTime(UtcTime::from_date_time(DateTime::new(year, 1, 1, 0, 0, 0).unwrap()).unwrap())
}

fn extension(oid: ObjectIdentifier, critical: bool, value: &impl Encode) -> Extension {
    Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value.to_der().unwrap()).unwrap(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertProfile {
    Valid,
    NonCriticalEku,
    WrongEku,
    ExtraEku,
    ExpiredLeaf,
    FutureLeaf,
    ExpiredIntermediate,
    ExpiredAnchor,
    WrongKeyUsage,
    WrongIntermediateKeyUsage,
    WrongIntermediateEku,
    AnchorPathLenZero,
    WrongAnchorKeyUsage,
    UnknownCriticalAnchor,
}

fn make_key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn make_certificate(
    serial: u8,
    name: &str,
    key: &EcdsaKeyPair,
    issuer: Option<(&Certificate, &EcdsaKeyPair)>,
    profile: CertProfile,
    is_ca: bool,
) -> Certificate {
    let subject: Name = format!("CN={name}").parse().unwrap();
    let (issuer_name, signing_key) = issuer
        .map(|(cert, key)| (&cert.tbs_certificate.subject, key))
        .unwrap_or((&subject, key));
    let expires = match (serial, profile) {
        (1, CertProfile::ExpiredAnchor)
        | (2, CertProfile::ExpiredIntermediate)
        | (3, CertProfile::ExpiredLeaf) => 2025,
        _ => 2030,
    };
    let starts = if serial == 3 && profile == CertProfile::FutureLeaf {
        2027
    } else {
        2020
    };
    let usage = if (serial == 2 && profile == CertProfile::WrongIntermediateKeyUsage)
        || (serial == 1 && profile == CertProfile::WrongAnchorKeyUsage)
    {
        KeyUsages::DigitalSignature.into()
    } else if is_ca {
        KeyUsages::KeyCertSign | KeyUsages::CRLSign
    } else if profile == CertProfile::WrongKeyUsage {
        KeyUsages::KeyEncipherment.into()
    } else {
        KeyUsages::DigitalSignature.into()
    };
    let mut extensions = vec![
        extension(
            BASIC_CONSTRAINTS,
            true,
            &BasicConstraints {
                ca: is_ca,
                path_len_constraint: is_ca.then_some(
                    if serial == 1 && profile != CertProfile::AnchorPathLenZero {
                        1
                    } else {
                        0
                    },
                ),
            },
        ),
        extension(KEY_USAGE, true, &KeyUsage(usage)),
    ];
    if serial == 1 && profile == CertProfile::UnknownCriticalAnchor {
        extensions.push(extension(
            ObjectIdentifier::new_unwrap("1.2.3.4.5"),
            true,
            &OctetString::new(vec![1]).unwrap(),
        ));
    }
    if serial == 2 && profile == CertProfile::WrongIntermediateEku {
        extensions.push(extension(EKU, false, &ExtendedKeyUsage(vec![SERVER_AUTH])));
    }
    if !is_ca {
        extensions.push(extension(
            SKI,
            false,
            &SubjectKeyIdentifier(
                OctetString::new(Sha256::digest(key.public_key().as_ref())[..20].to_vec()).unwrap(),
            ),
        ));
        let eku = match profile {
            CertProfile::WrongEku => vec![SERVER_AUTH],
            CertProfile::ExtraEku => vec![TIMESTAMPING, SERVER_AUTH],
            _ => vec![TIMESTAMPING],
        };
        extensions.push(extension(
            EKU,
            profile != CertProfile::NonCriticalEku,
            &ExtendedKeyUsage(eku),
        ));
    }
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).unwrap(),
        signature: alg(ECDSA_SHA256),
        issuer: issuer_name.clone(),
        validity: Validity {
            not_before: time_at(starts),
            not_after: time_at(expires),
        },
        subject,
        subject_public_key_info: SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifier {
                oid: EC_PUBLIC_KEY,
                parameters: Some(Any::encode_from(&P256).unwrap()),
            },
            subject_public_key: BitString::from_bytes(key.public_key().as_ref()).unwrap(),
        },
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let signature = signing_key
        .sign(&SystemRandom::new(), &tbs.to_der().unwrap())
        .unwrap();
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg(ECDSA_SHA256),
        signature: BitString::from_bytes(signature.as_ref()).unwrap(),
    }
}

struct SignedTsa {
    root: Certificate,
    intermediate: Certificate,
    leaf: Certificate,
    key: EcdsaKeyPair,
    rsa_key: Option<RsaKeyPair>,
}

impl SignedTsa {
    fn new(profile: CertProfile) -> Self {
        Self::new_with_rsa(profile, false)
    }

    fn new_with_rsa(profile: CertProfile, use_rsa: bool) -> Self {
        let root_key = make_key();
        let root = make_certificate(1, "Dedicated test TSA CA", &root_key, None, profile, true);
        let intermediate_key = make_key();
        let intermediate = make_certificate(
            2,
            "Test TSA issuing CA",
            &intermediate_key,
            Some((&root, &root_key)),
            profile,
            true,
        );
        let key = make_key();
        let mut leaf = make_certificate(
            3,
            "Test timestamping signer",
            &key,
            Some((&intermediate, &intermediate_key)),
            profile,
            false,
        );
        let rsa_key = use_rsa.then(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap());
        if let Some(rsa) = &rsa_key {
            leaf.tbs_certificate.subject_public_key_info = SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifier {
                    oid: RSA,
                    parameters: Some(Any::null()),
                },
                subject_public_key: BitString::from_bytes(rsa.public_key().as_ref()).unwrap(),
            };
            let signature = intermediate_key
                .sign(
                    &SystemRandom::new(),
                    &leaf.tbs_certificate.to_der().unwrap(),
                )
                .unwrap();
            leaf.signature = BitString::from_bytes(signature.as_ref()).unwrap();
        }
        Self {
            root,
            intermediate,
            leaf,
            key,
            rsa_key,
        }
    }

    fn trust(&self) -> TsaTrustStore {
        TsaTrustStore::from_der_certificates(vec![self.root.to_der().unwrap()]).unwrap()
    }

    fn response(
        &self,
        message_imprint: MessageImprint,
        nonce: Option<&[u8]>,
        variant: Variant,
    ) -> Vec<u8> {
        let tst_info = TstInfo {
            version: TspVersion::V1,
            policy: ObjectIdentifier::new_unwrap("1.2.3.4.1"),
            message_imprint,
            serial_number: Int::new(&[0x2a]).unwrap(),
            gen_time: GeneralizedTime::from_date_time(
                DateTime::new(2026, 5, 31, 12, 0, 0).unwrap(),
            ),
            accuracy: None,
            ordering: false,
            nonce: nonce.map(|bytes| Int::new(bytes).unwrap()),
            tsa: None,
            extensions: None,
        };
        let tst_der = tst_info.to_der().unwrap();
        let mut cert_hash = Sha256::digest(self.leaf.to_der().unwrap()).to_vec();
        if variant == Variant::WrongEss {
            cert_hash[0] ^= 1;
        }
        let ess = SigningCertV2 {
            certs: vec![EssIdV2 {
                cert_hash: OctetString::new(cert_hash).unwrap(),
                issuer_serial: if matches!(
                    variant,
                    Variant::WithEssIssuer | Variant::WrongEssIssuer
                ) {
                    Some(EssIssuer {
                        issuer: vec![GeneralName::DirectoryName(
                            self.leaf.tbs_certificate.issuer.clone(),
                        )],
                        serial_number: if variant == Variant::WrongEssIssuer {
                            SerialNumber::new(&[42]).unwrap()
                        } else {
                            self.leaf.tbs_certificate.serial_number.clone()
                        },
                    })
                } else {
                    None
                },
            }],
        };
        let mut message_digest = Sha256::digest(&tst_der).to_vec();
        if variant == Variant::WrongMessageDigest {
            message_digest[0] ^= 1;
        }
        let attrs_content_type = if variant == Variant::WrongContentType {
            SIGNED_DATA
        } else {
            TST_INFO
        };
        let mut attrs = vec![
            attribute(CONTENT_TYPE, &attrs_content_type),
            attribute(MESSAGE_DIGEST, &OctetString::new(message_digest).unwrap()),
        ];
        if variant != Variant::MissingEss {
            attrs.push(attribute(SIGNING_CERT_V2, &ess));
        }
        if variant == Variant::DuplicateMessageDigest {
            attrs.push(attribute(
                MESSAGE_DIGEST,
                &OctetString::new(vec![0; 32]).unwrap(),
            ));
        }
        let attrs = SetOfVec::try_from(attrs).unwrap();
        let mut signature = if let Some(rsa) = &self.rsa_key {
            let mut signature = vec![0; rsa.public_key().modulus_len()];
            rsa.sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                &attrs.to_der().unwrap(),
                &mut signature,
            )
            .unwrap();
            signature
        } else {
            self.key
                .sign(&SystemRandom::new(), &attrs.to_der().unwrap())
                .unwrap()
                .as_ref()
                .to_vec()
        };
        if variant == Variant::BadSignature {
            let last = signature.last_mut().unwrap();
            *last ^= 1;
        }
        let mut signer = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: self.leaf.tbs_certificate.issuer.clone(),
                serial_number: self.leaf.tbs_certificate.serial_number.clone(),
            }),
            digest_alg: alg(SHA256),
            signed_attrs: Some(attrs),
            signature_algorithm: if self.rsa_key.is_some() {
                AlgorithmIdentifier {
                    oid: if variant == Variant::RsaCombinedSignature {
                        RSA_SHA256
                    } else {
                        RSA
                    },
                    parameters: Some(Any::null()),
                }
            } else {
                alg(ECDSA_SHA256)
            },
            signature: OctetString::new(signature).unwrap(),
            unsigned_attrs: None,
        };
        if variant == Variant::SubjectKeyId {
            signer.version = CmsVersion::V3;
            signer.sid = SignerIdentifier::SubjectKeyIdentifier(
                self.leaf
                    .tbs_certificate
                    .get::<SubjectKeyIdentifier>()
                    .unwrap()
                    .unwrap()
                    .1,
            );
        }
        if variant == Variant::WrongSid {
            signer.sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: self.leaf.tbs_certificate.issuer.clone(),
                serial_number: SerialNumber::new(&[42]).unwrap(),
            });
        }
        if variant == Variant::WrongSignatureAlgorithm {
            signer.signature_algorithm = alg(ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"));
        }
        let mut signer_infos = vec![signer.clone()];
        if variant == Variant::MultipleSigners {
            signer.sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: self.leaf.tbs_certificate.issuer.clone(),
                serial_number: SerialNumber::new(&[42]).unwrap(),
            });
            signer_infos.push(signer);
        }
        if variant == Variant::Unsigned {
            signer_infos.clear();
        }
        let mut certs = vec![
            CertificateChoices::Certificate(self.root.clone()), // untrusted until configured
            CertificateChoices::Certificate(self.leaf.clone()),
        ];
        if variant != Variant::MissingIntermediate {
            certs.push(CertificateChoices::Certificate(self.intermediate.clone()));
        }
        let signed_data = SignedData {
            version: CmsVersion::V3,
            digest_algorithms: SetOfVec::try_from(vec![alg(SHA256)]).unwrap(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: TST_INFO,
                econtent: Some(Any::encode_from(&OctetString::new(tst_der).unwrap()).unwrap()),
            },
            certificates: Some(CertificateSet::try_from(certs).unwrap()),
            crls: None,
            signer_infos: SignerInfos::try_from(signer_infos).unwrap(),
        };
        let content_info = ContentInfo {
            content_type: SIGNED_DATA,
            content: Any::encode_from(&signed_data).unwrap(),
        };
        let granted = variant != Variant::NotGranted;
        TimeStampResp {
            status: PkiStatusInfo {
                status: if granted {
                    PkiStatus::Accepted
                } else {
                    PkiStatus::Rejection
                },
                status_string: None,
                fail_info: None,
            },
            time_stamp_token: granted.then_some(content_info),
        }
        .to_der()
        .unwrap()
    }
}

// Independently encoded test profile: ESSCertIDv2 default SHA-256 is omitted.
#[derive(Sequence)]
struct SigningCertV2 {
    certs: Vec<EssIdV2>,
}
#[derive(Sequence)]
struct EssIdV2 {
    cert_hash: OctetString,
    #[asn1(optional = "true")]
    issuer_serial: Option<EssIssuer>,
}

#[derive(Sequence)]
struct EssIssuer {
    issuer: Vec<GeneralName>,
    serial_number: SerialNumber,
}

fn attribute(oid: ObjectIdentifier, value: &impl Encode) -> Attribute {
    Attribute {
        oid,
        values: SetOfVec::try_from(vec![Any::from_der(&value.to_der().unwrap()).unwrap()]).unwrap(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Valid,
    NotGranted,
    Unsigned,
    BadSignature,
    WrongMessageDigest,
    WrongContentType,
    WrongEss,
    MissingEss,
    DuplicateMessageDigest,
    WrongSid,
    WrongSignatureAlgorithm,
    MultipleSigners,
    MissingIntermediate,
    WrongNonce,
    SubjectKeyId,
    WithEssIssuer,
    WrongEssIssuer,
    RsaCombinedSignature,
}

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

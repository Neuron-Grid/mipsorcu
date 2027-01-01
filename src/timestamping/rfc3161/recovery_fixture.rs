//! Test-only shared certificate generator. This subset exercises stored-token
//! recovery, while the integration target exercises every response variant.
// Only the fixture's unused variants/helpers are suppressed in this subset.
#![allow(dead_code)]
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
use x509_tsp::{MessageImprint, TimeStampResp, TspVersion, TstInfo};

use super::TsaRecoveryVerifier;
use crate::{
    DigestHash, LedgerHash, LedgerSequenceNo, LedgerSignatureKeyVersion, MonthlyDigestPeriod,
    SourceEventAt, TimestampingToken, TsaTrustStore, build_monthly_digest_canonical_form,
};

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/support/tsa_generated_fixture.rs"
));

pub(crate) fn signed_token_and_verifier(
    digest: &DigestHash,
) -> (TimestampingToken, TsaRecoveryVerifier) {
    let signer = SignedTsa::new(CertProfile::Valid);
    let imprint = MessageImprint {
        hash_algorithm: alg(SHA3_256),
        hashed_message: OctetString::new(digest.as_bytes().to_vec()).unwrap(),
    };
    let token = TimestampingToken::new(signer.response_at(
        imprint,
        Some(&[1; 16]),
        Variant::Valid,
        DateTime::new(2027, 1, 1, 4, 0, 3).unwrap(),
    ))
    .unwrap();
    (token, TsaRecoveryVerifier::new(signer.trust()))
}

#[test]
fn recovery_verifier_is_offline_and_pins_the_full_ca_set() {
    let digest = test_digest_hash(0xaa);
    let wrong_digest = test_digest_hash(0xbb);
    let (token, verifier) = signed_token_and_verifier(&digest);
    assert!(verifier.verifies(&token, &digest));
    assert!(!verifier.verifies(&token, &wrong_digest));
    let (_, wrong_verifier) = signed_token_and_verifier(&digest);
    assert_ne!(verifier.trust_binding(), wrong_verifier.trust_binding());
    assert!(!wrong_verifier.verifies(&token, &digest));
    let first = SignedTsa::new(CertProfile::Valid).root.to_der().unwrap();
    let second = SignedTsa::new(CertProfile::Valid).root.to_der().unwrap();
    let store =
        |roots| TsaRecoveryVerifier::new(TsaTrustStore::from_der_certificates(roots).unwrap());
    assert_eq!(
        store(vec![first.clone(), second.clone()]).trust_binding(),
        store(vec![second.clone(), first.clone()]).trust_binding()
    );
    assert_ne!(
        store(vec![first.clone()]).trust_binding(),
        store(vec![first, second]).trust_binding()
    );
}

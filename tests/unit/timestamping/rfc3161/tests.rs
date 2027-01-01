//! RFC 3161 backend の parse ユニットテスト。未署名tokenは構造解析のみ。
//! 署名検証と未署名tokenの拒否は動的生成証明書による統合テストで確認する。

use super::*;

use cmpv2::status::{PkiStatus, PkiStatusInfo};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{EncapsulatedContentInfo, SignedData, SignerInfos};
use der::asn1::{GeneralizedTime, Int, OctetString, SetOfVec};
use der::{Any, DateTime};

use crate::ledger::{
    DigestHash, LedgerHash, LedgerSequenceNo, LedgerSignatureKeyVersion, MonthlyDigestPeriod,
    build_monthly_digest_canonical_form,
};
use crate::types::SourceEventAt;

fn test_digest_hash(seed: u8) -> DigestHash {
    let period = MonthlyDigestPeriod::parse("2026-05").unwrap();
    let start_hash = LedgerHash::from_bytes(&[seed; 32]).unwrap();
    let end_hash = LedgerHash::from_bytes(&[seed ^ 0xff; 32]).unwrap();
    let generated_at = SourceEventAt::parse("2026-06-01T00:00:00Z").unwrap();
    let key_version = LedgerSignatureKeyVersion::new(1).unwrap();
    let canonical = build_monthly_digest_canonical_form(
        &period,
        LedgerSequenceNo::new(1).unwrap(),
        LedgerSequenceNo::new(42).unwrap(),
        start_hash,
        end_hash,
        42,
        &generated_at,
        key_version,
    )
    .unwrap();
    DigestHash::from_canonical_bytes(&canonical)
}

/// 構造的に妥当な `TimeStampResp` DER を組み立てる（署名なし: parse 用）。
fn build_response(
    imprint_oid: ObjectIdentifier,
    imprint_hash: &[u8],
    nonce: &[u8],
    serial: &[u8],
    granted: bool,
) -> Vec<u8> {
    let message_imprint = MessageImprint {
        hash_algorithm: AlgorithmIdentifier::<Any> {
            oid: imprint_oid,
            parameters: None,
        },
        hashed_message: OctetString::new(imprint_hash.to_vec()).unwrap(),
    };
    let tst_info = TstInfo {
        version: TspVersion::V1,
        policy: ObjectIdentifier::new_unwrap("1.2.3.4.1"),
        message_imprint,
        serial_number: Int::new(serial).unwrap(),
        gen_time: GeneralizedTime::from_date_time(DateTime::new(2026, 5, 31, 12, 0, 0).unwrap()),
        accuracy: None,
        ordering: false,
        nonce: Some(Int::new(nonce).unwrap()),
        tsa: None,
        extensions: None,
    };
    let tst_der = tst_info.to_der().unwrap();
    let signed_data = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: SetOfVec::new(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_CT_TST_INFO,
            econtent: Some(Any::encode_from(&OctetString::new(tst_der).unwrap()).unwrap()),
        },
        certificates: None,
        crls: None,
        signer_infos: SignerInfos(SetOfVec::new()),
    };
    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).unwrap(),
    };
    let response = TimeStampResp {
        status: PkiStatusInfo {
            status: if granted {
                PkiStatus::Accepted
            } else {
                PkiStatus::Rejection
            },
            status_string: None,
            fail_info: None,
        },
        time_stamp_token: Some(content_info),
    };
    response.to_der().unwrap()
}

#[test]
fn parses_metadata_without_claiming_signature_validity() {
    let digest = test_digest_hash(0xaa);
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let der = build_response(SHA3_256_OID, digest.as_bytes(), &nonce, &[0x2a], true);
    let ParseOutcome::Granted(parsed) = parse_timestamp_response(&der) else {
        panic!("expected structurally valid response");
    };
    assert_eq!(parsed.serial_hex, "2a");
    assert_eq!(parsed.gen_time, "2026-05-31T12:00:00Z");
    assert_eq!(parsed.imprint_oid, SHA3_256_OID);
    assert_eq!(parsed.imprint_hash, digest.as_bytes());
    assert_eq!(parsed.nonce.as_deref(), Some(nonce.as_slice()));
    assert!(parsed.signed_data.signer_infos.0.is_empty());
}

#[test]
fn parses_wrong_imprint_without_claiming_validity() {
    let digest = test_digest_hash(0xaa);
    let other = test_digest_hash(0xbb);
    let der = build_response(SHA3_256_OID, digest.as_bytes(), &[1, 2], &[0x2a], true);
    let ParseOutcome::Granted(parsed) = parse_timestamp_response(&der) else {
        panic!("expected structurally valid response");
    };
    assert_ne!(parsed.imprint_hash, other.as_bytes());
}

#[test]
fn parses_non_sha3_imprint_without_claiming_validity() {
    let digest = test_digest_hash(0xaa);
    let sha256_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let der = build_response(sha256_oid, digest.as_bytes(), &[1, 2], &[0x2a], true);
    let ParseOutcome::Granted(parsed) = parse_timestamp_response(&der) else {
        panic!("expected structurally valid response");
    };
    assert_ne!(parsed.imprint_oid, SHA3_256_OID);
}

#[test]
fn parse_rejected_status() {
    let digest = test_digest_hash(0xaa);
    let der = build_response(SHA3_256_OID, digest.as_bytes(), &[1, 2], &[0x2a], false);
    assert!(matches!(
        parse_timestamp_response(&der),
        ParseOutcome::NotGranted
    ));
}

#[test]
fn parse_malformed_token() {
    assert!(matches!(
        parse_timestamp_response(&[0, 1, 2, 3]),
        ParseOutcome::Malformed
    ));
}

use mipsorcu::{
    AuditAction, AuditEvent, AuditMetadata, AuditResult, KeyVersion, OwnerUserId,
    PrePrepareWriteFailureCode, PrePrepareWriteFailureMetadata, RequestId, SecretId,
};
use serde_json::{Value, json};

const TARGET: &str = "550e8400-e29b-41d4-a716-446655440000";
const ACTOR: &str = "f47ac10b-58cc-4372-a567-0e02b2c3d479";
const SOURCE: &str = "2026-04-08T12:00:00Z";
fn validate(action: AuditAction, result: AuditResult, mut obj: Value) -> bool {
    obj["source_event_at"] = json!(SOURCE);
    AuditMetadata::new(obj)
        .and_then(|m| m.validate_allowlist_for_action(action, result))
        .is_ok()
}

#[test]
fn phase_is_an_explicit_separate_schema() {
    for action in [AuditAction::EncryptCreate, AuditAction::EncryptRotate] {
        for code in mipsorcu::WRITE_PRE_PREPARE_ERROR_CODES {
            let expected = action == AuditAction::EncryptRotate
                || matches!(*code, "write_authorization_failed" | "write_prepare_failed");
            assert_eq!(
                validate(
                    action,
                    AuditResult::Failure,
                    json!({"phase":"pre_prepare", "error_code":code})
                ),
                expected,
                "action={action:?} code={code}"
            );
        }
        for invalid in [
            json!({"error_code":"write_prepare_failed"}),
            json!({"phase":"pre_prepare"}),
            json!({"phase":"verify", "error_code":"write_prepare_failed"}),
            json!({"phase":null, "error_code":"write_prepare_failed"}),
            json!({"phase":"pre_prepare", "error_code":"arbitrary_detail"}),
            json!({"phase":"pre_prepare", "error_code":null}),
            json!({"phase":"pre_prepare", "error_code":"write_prepare_failed", "version":1}),
            json!({"phase":"pre_prepare", "error_code":"write_prepare_failed", "secret_version_id":TARGET}),
            json!({"phase":"pre_prepare", "error_code":"write_prepare_failed", "unexpected":"bad"}),
        ] {
            assert!(!validate(action, AuditResult::Failure, invalid));
        }
        assert!(!validate(
            action,
            AuditResult::Success,
            json!({"phase":"pre_prepare", "error_code":"write_prepare_failed"})
        ));
        for result in [AuditResult::Failure, AuditResult::Success] {
            assert!(validate(
                action,
                result,
                json!({"version":1, "secret_version_id":TARGET})
            ));
        }
    }
    assert!(!validate(
        AuditAction::VersionPurge,
        AuditResult::Failure,
        json!({"phase":"pre_prepare", "error_code":"write_prepare_failed"})
    ));
}

#[test]
fn attempted_id_is_optional_canonical_rfc_uuid_for_rotate_only() {
    for invalid in [
        json!(null),
        json!(1),
        json!(TARGET.to_uppercase()),
        json!("550e8400-e29b-31d4-a716-446655440000"),
        json!("550e8400-e29b-41d4-1716-446655440000"),
        json!("not-an-id"),
    ] {
        assert!(!validate(
            AuditAction::EncryptRotate,
            AuditResult::Failure,
            json!({"phase":"pre_prepare", "error_code":"write_current_state_rejected", "attempted_secret_id":invalid})
        ));
    }
    let valid = json!({"phase":"pre_prepare", "error_code":"write_current_state_rejected", "attempted_secret_id":TARGET});
    assert!(validate(
        AuditAction::EncryptRotate,
        AuditResult::Failure,
        valid.clone()
    ));
    assert!(!validate(
        AuditAction::EncryptCreate,
        AuditResult::Failure,
        valid
    ));
    assert!(validate(
        AuditAction::Decrypt,
        AuditResult::Failure,
        json!({"attempted_secret_id":TARGET})
    ));
}

#[test]
fn pre_prepare_stage_target_attempted_and_key_contract() {
    use PrePrepareWriteFailureCode as Code;
    let target = SecretId::parse(TARGET).unwrap();
    let actor = OwnerUserId::parse(ACTOR).unwrap();
    let request = RequestId::parse(TARGET).unwrap();
    let mut mismatches = Vec::new();
    for action in [AuditAction::EncryptCreate, AuditAction::EncryptRotate] {
        for code in [
            Code::AuthorizationFailed,
            Code::SecretRefResolutionFailed,
            Code::CurrentStateFetchFailed,
            Code::CurrentStateRejected,
            Code::RetentionSnapshotFetchFailed,
            Code::PrepareFailed,
        ] {
            for resolved in [false, true] {
                for attempted in [false, true] {
                    for claims_known in [false, true] {
                        for key_known in [false, true] {
                            let mut metadata = PrePrepareWriteFailureMetadata::new(code);
                            if attempted {
                                metadata = metadata.with_attempted_secret_id(target.clone());
                            }
                            let actual = AuditEvent::build_with_current_source_event_at(
                                request.clone(),
                                claims_known.then(|| actor.clone()),
                                None,
                                action,
                                resolved.then(|| target.clone()),
                                AuditResult::Failure,
                                key_known.then(|| KeyVersion::new(1).unwrap()),
                                metadata.build().unwrap(),
                            )
                            .is_ok();
                            let expected = !key_known
                                && match action {
                                    AuditAction::EncryptCreate => {
                                        matches!(
                                            code,
                                            Code::AuthorizationFailed | Code::PrepareFailed
                                        ) && !resolved
                                            && !attempted
                                    }
                                    AuditAction::EncryptRotate => match code {
                                        Code::SecretRefResolutionFailed => !resolved && !attempted,
                                        Code::AuthorizationFailed
                                        | Code::CurrentStateFetchFailed
                                        | Code::CurrentStateRejected => !resolved,
                                        Code::RetentionSnapshotFetchFailed
                                        | Code::PrepareFailed => {
                                            resolved && claims_known && !attempted
                                        }
                                    },
                                    _ => unreachable!(),
                                };
                            if actual != expected {
                                mismatches.push(format!("{action:?}/{code:?}: resolved={resolved}, attempted={attempted}, actor={claims_known}, key={key_known}: expected {expected}, got {actual}"));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} mismatches out of 192: {:?}",
        mismatches.len(),
        mismatches
    );
}

#[test]
fn pre_prepare_key_version_rejected_but_legacy_prepared_pair_still_valid() {
    let target = SecretId::parse(TARGET).unwrap();
    let actor = OwnerUserId::parse(ACTOR).unwrap();
    let request = RequestId::parse(TARGET).unwrap();
    let key = KeyVersion::new(1).unwrap();
    let phased = PrePrepareWriteFailureMetadata::new(PrePrepareWriteFailureCode::PrepareFailed)
        .build()
        .unwrap();
    assert!(
        AuditEvent::build_with_current_source_event_at(
            request.clone(),
            Some(actor.clone()),
            None,
            AuditAction::EncryptRotate,
            Some(target.clone()),
            AuditResult::Failure,
            Some(key),
            phased
        )
        .is_err()
    );
    let legacy = AuditMetadata::new(json!({"version":1,"secret_version_id":TARGET})).unwrap();
    assert!(
        AuditEvent::build_with_current_source_event_at(
            request,
            Some(actor),
            None,
            AuditAction::EncryptRotate,
            Some(target),
            AuditResult::Failure,
            Some(key),
            legacy
        )
        .is_ok()
    );
}

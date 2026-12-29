use serde_json::{Map, Value};

use crate::types::SourceEventAt;

use super::super::error::AuditEventError;
use super::action::{AuditAction, AuditResult};
use super::metadata::{
    SOURCE_EVENT_AT_KEY, WRITE_PRE_PREPARE_RESOLVED_ROTATE_ERROR_CODES,
    is_pre_prepare_write_failure,
};
use super::model::AuditEventParts;

pub(super) fn validate_event_parts(parts: &AuditEventParts) -> Result<(), AuditEventError> {
    if parts.result == AuditResult::Success && parts.action.is_write_success_only() {
        return Err(AuditEventError::WriteSuccessActionNotAllowed {
            action: parts.action,
        });
    }
    if parts.result == AuditResult::Success && parts.action.is_failure_only() {
        return Err(AuditEventError::FailureOnlyActionSuccessNotAllowed {
            action: parts.action,
        });
    }
    if parts.result == AuditResult::Failure && parts.action.is_success_only() {
        return Err(AuditEventError::SuccessOnlyActionFailureNotAllowed {
            action: parts.action,
        });
    }
    if parts.action == AuditAction::AuthFailure {
        validate_auth_failure_parts(parts)?;
    }

    parts.metadata_json.require_source_event_at()?;
    parts
        .metadata_json
        .validate_allowlist_for_action(parts.action, parts.result)?;

    let metadata = parts.metadata_json.as_value();
    if is_pre_prepare_write_failure(parts.action, parts.result, metadata.get("phase").is_some()) {
        if parts.key_version.is_some() {
            return Err(AuditEventError::InvalidMetadataValue { key: "key_version" });
        }
        let resolved_rotate = parts.action == AuditAction::EncryptRotate
            && metadata
                .get("error_code")
                .and_then(Value::as_str)
                .is_some_and(|code| WRITE_PRE_PREPARE_RESOLVED_ROTATE_ERROR_CODES.contains(&code));
        if resolved_rotate != parts.target_secret_id.is_some()
            || (parts.target_secret_id.is_some() && parts.actor_user_id.is_none())
        {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "target_secret_id",
            });
        }
        if parts.target_secret_id.is_some() && metadata.get("attempted_secret_id").is_some() {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "attempted_secret_id",
            });
        }
    }
    Ok(())
}

pub(super) fn canonicalize_source_event_at(
    object: &mut Map<String, Value>,
) -> Result<(), AuditEventError> {
    let Some(value) = object.get(SOURCE_EVENT_AT_KEY) else {
        return Ok(());
    };
    let text = value
        .as_str()
        .ok_or(AuditEventError::InvalidSourceEventAt)?;
    let canonical =
        SourceEventAt::parse(text).map_err(|_| AuditEventError::InvalidSourceEventAt)?;
    object.insert(
        SOURCE_EVENT_AT_KEY.to_owned(),
        Value::String(canonical.as_str().to_owned()),
    );

    Ok(())
}

fn validate_auth_failure_parts(parts: &AuditEventParts) -> Result<(), AuditEventError> {
    if parts.actor_user_id.is_some() {
        return Err(AuditEventError::AuthFailureFieldMustBeNull {
            field: "actor_user_id",
        });
    }
    if parts.actor_device_id.is_some() {
        return Err(AuditEventError::AuthFailureFieldMustBeNull {
            field: "actor_device_id",
        });
    }
    if parts.target_secret_id.is_some() {
        return Err(AuditEventError::AuthFailureFieldMustBeNull {
            field: "target_secret_id",
        });
    }
    if parts.key_version.is_some() {
        return Err(AuditEventError::AuthFailureFieldMustBeNull {
            field: "key_version",
        });
    }

    Ok(())
}

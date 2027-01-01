use std::fmt;

use serde_json::{Map, Value};

use crate::audit::AuditTrigger;
use crate::types::SourceEventAt;
use crate::{INCIDENT_SEVERITY_ALLOWLIST, INCIDENT_TYPE_ALLOWLIST, NOTIFICATION_RESULT_ALLOWLIST};

use super::canonical::CanonicalPayloadObject;
use super::constants::{
    FORBIDDEN_LEDGER_PAYLOAD_KEYS, LEDGER_I64_MAX_U64, LEDGER_PAYLOAD_MAX_CANONICAL_BYTES,
    LEDGER_SIGNATURE_LENGTH,
};
use super::entry_type::LedgerEntryType;
use super::error::LedgerError;

#[derive(Clone, PartialEq, Eq)]
pub struct LedgerPayload {
    entry_type: LedgerEntryType,
    object: Map<String, Value>,
}

impl LedgerPayload {
    pub fn new(entry_type: LedgerEntryType, value: Value) -> Result<Self, LedgerError> {
        let object = value
            .as_object()
            .cloned()
            .ok_or(LedgerError::PayloadMustBeObject)?;

        reject_forbidden_payload_keys(&Value::Object(object.clone()))?;
        validate_payload_object(entry_type, &object)?;
        ensure_payload_size(entry_type, &object)?;

        Ok(Self { entry_type, object })
    }

    pub fn empty(entry_type: LedgerEntryType) -> Result<Self, LedgerError> {
        Self::new(entry_type, Value::Object(Map::new()))
    }

    pub fn entry_type(&self) -> LedgerEntryType {
        self.entry_type
    }

    pub fn as_value(&self) -> Value {
        Value::Object(self.object.clone())
    }

    pub(super) fn canonical_serializer(&self) -> CanonicalPayloadObject<'_> {
        CanonicalPayloadObject {
            entry_type: self.entry_type,
            object: &self.object,
        }
    }

    fn key_count(&self) -> usize {
        self.object.len()
    }
}

impl fmt::Debug for LedgerPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LedgerPayload")
            .field("entry_type", &self.entry_type)
            .field("key_count", &self.key_count())
            .field("contents", &"<redacted>")
            .finish()
    }
}

fn reject_forbidden_payload_keys(value: &Value) -> Result<(), LedgerError> {
    match value {
        Value::Object(object) => {
            for (key, nested) in object {
                if is_forbidden_payload_key(key) {
                    return Err(LedgerError::ForbiddenPayloadKey {
                        key: key.to_owned(),
                    });
                }

                reject_forbidden_payload_keys(nested)?;
            }

            Ok(())
        }
        Value::Array(values) => {
            for nested in values {
                reject_forbidden_payload_keys(nested)?;
            }

            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

fn is_forbidden_payload_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase();
    FORBIDDEN_LEDGER_PAYLOAD_KEYS
        .iter()
        .any(|forbidden| normalized == *forbidden)
}

fn validate_payload_object(
    entry_type: LedgerEntryType,
    object: &Map<String, Value>,
) -> Result<(), LedgerError> {
    for (key, value) in object {
        if !entry_type.allowed_payload_keys().contains(&key.as_str()) {
            return Err(LedgerError::UnknownPayloadKey {
                key: key.to_owned(),
                entry_type,
            });
        }

        if matches!(value, Value::Object(_) | Value::Array(_)) {
            return Err(LedgerError::PayloadValueMustBeScalar {
                key: key.to_owned(),
            });
        }

        validate_payload_field(entry_type, key, value)?;
    }

    validate_required_payload_keys(entry_type, object)?;
    if entry_type == LedgerEntryType::SchedulerJobCompleted
        && (!crate::types::scheduler_identity_is_valid(object, false)
            || (object.contains_key("scheduler_generation")
                && (!object.contains_key("duration_ms")
                    || object.get("trigger").and_then(Value::as_str) != Some("background"))))
    {
        return Err(LedgerError::InvalidPayloadField {
            key: "scheduler_generation".to_owned(),
            expected: "complete scheduler identity with background completion metadata",
        });
    }
    if entry_type == LedgerEntryType::SchedulerJobReconciled
        && (!crate::types::scheduler_identity_is_valid(object, false)
            || !object
                .get("job_name")
                .and_then(Value::as_str)
                .is_some_and(crate::types::scheduler_success_recovery_job_allowed))
    {
        return Err(LedgerError::InvalidPayloadField {
            key: "scheduler_generation".to_owned(),
            expected: "exact identity of a recoverable verification job",
        });
    }
    if object.contains_key("completion_ack_binding")
        && (!matches!(
            entry_type,
            LedgerEntryType::SchedulerJobCompleted | LedgerEntryType::SchedulerJobReconciled
        ) || !object
            .get("job_name")
            .and_then(Value::as_str)
            .is_some_and(crate::types::scheduler_success_recovery_job_allowed)
            || !object.contains_key("scheduler_generation")
            || !object.contains_key("scheduler_owner_id")
            || !object.contains_key("scheduled_at"))
    {
        return Err(LedgerError::InvalidPayloadField {
            key: "completion_ack_binding".into(),
            expected: "bound recoverable scheduler completion",
        });
    }
    if matches!(
        entry_type,
        LedgerEntryType::SchedulerJobCompleted | LedgerEntryType::SchedulerJobReconciled
    ) && !crate::types::scheduler_digest_reference_is_valid(
        object,
        entry_type == LedgerEntryType::SchedulerJobReconciled,
    ) {
        return Err(LedgerError::InvalidPayloadField {
            key: "digest_hash".into(),
            expected: "complete scheduler digest reference",
        });
    }
    if matches!(
        entry_type,
        LedgerEntryType::SchedulerJobCompleted | LedgerEntryType::SchedulerJobReconciled
    ) && !crate::types::scheduler_archive_reference_is_valid(
        object,
        entry_type == LedgerEntryType::SchedulerJobReconciled,
    ) {
        return Err(LedgerError::InvalidPayloadField {
            key: "archive_key".into(),
            expected: "exact archive business and external reference",
        });
    }
    if matches!(
        entry_type,
        LedgerEntryType::SchedulerJobCompleted | LedgerEntryType::SchedulerJobReconciled
    ) && !crate::types::scheduler_timestamp_reference_is_valid(
        object,
        entry_type == LedgerEntryType::SchedulerJobReconciled,
    ) {
        return Err(LedgerError::InvalidPayloadField {
            key: "timestamp_key".into(),
            expected: "exact timestamp business and external reference",
        });
    }
    if matches!(
        entry_type,
        LedgerEntryType::SchedulerJobCompleted | LedgerEntryType::SchedulerJobReconciled
    ) && !crate::types::scheduler_restore_reference_is_valid(
        object,
        entry_type == LedgerEntryType::SchedulerJobReconciled,
    ) {
        return Err(LedgerError::InvalidPayloadField {
            key: "restore_sample_count".into(),
            expected: "exact restore business reference",
        });
    }
    if matches!(
        entry_type,
        LedgerEntryType::SchedulerJobCompleted | LedgerEntryType::SchedulerJobReconciled
    ) && !crate::types::scheduler_migration_reference_is_valid(
        object,
        entry_type == LedgerEntryType::SchedulerJobReconciled,
    ) {
        return Err(LedgerError::InvalidPayloadField {
            key: "migration_batch_manifest".into(),
            expected: "exact migration workset",
        });
    }

    if entry_type == LedgerEntryType::EnvelopeMigrationBatchCompleted
        && !crate::types::scheduler_migration_batch_link_is_valid(object)
    {
        return Err(LedgerError::InvalidPayloadField {
            key: "migration_batch_ordinal".into(),
            expected: "complete optional exact scheduler batch identity",
        });
    }
    validate_old_new_key_versions(object)
}

fn validate_payload_field(
    entry_type: LedgerEntryType,
    key: &str,
    value: &Value,
) -> Result<(), LedgerError> {
    match key {
        "version"
        | "key_version"
        | "old_key_version"
        | "new_key_version"
        | "signature_key_version"
        | "retention_limit"
        | "start_sequence_no"
        | "end_sequence_no"
        | "entry_count"
        | "target_sequence_no" => {
            let parsed = require_positive_json_u64(key, value)?;
            if key == "retention_limit" && parsed != 4 {
                return Err(LedgerError::InvalidPayloadField {
                    key: key.to_owned(),
                    expected: "the integer 4",
                });
            }
            Ok(())
        }
        "batch_size"
        | "checked_audit_event_count"
        | "checked_count"
        | "checked_secret_count"
        | "checked_secret_version_count"
        | "duration_ms"
        | "failed_count"
        | "failure_count"
        | "processed_count"
        | "remaining_count"
        | "resent_count"
        | "sample_count"
        | "restore_sample_count"
        | "migration_batch_count"
        | "migration_selected_count"
        | "migration_success_count"
        | "migration_failure_count"
        | "success_count"
        | "violation_count" => require_non_negative_json_u64(key, value).map(|_| ()),
        "algorithm" => require_string_value(key, value, "xchacha20-poly1305"),
        "classification" => validate_classification_value(key, value),
        "trigger" => validate_trigger_value(key, value),
        "error_code" | "reason_code" | "archive_key" | "timestamp_key" | "job_name"
        | "detection_source" | "dedupe_key" | "notification_sink" => {
            validate_non_blank_short_string(key, value)
        }
        "incident_type" => validate_string_enum_value(key, value, INCIDENT_TYPE_ALLOWLIST),
        "severity" => validate_string_enum_value(key, value, INCIDENT_SEVERITY_ALLOWLIST),
        "notification_result" => {
            validate_string_enum_value(key, value, NOTIFICATION_RESULT_ALLOWLIST)
        }
        // monthly_digest 専用フィールド
        "target_year_month" => validate_year_month_value(key, value),
        "digest_hash"
        | "timestamp_token_hash"
        | "public_key_fingerprint"
        | "reconciled_entry_hash"
        | "digest_ledger_entry_hash"
        | "archive_ledger_entry_hash"
        | "archive_destination_binding"
        | "archive_version_binding"
        | "archive_package_binding"
        | "timestamp_ledger_entry_hash"
        | "restore_ledger_entry_hash"
        | "migration_manifest_sha3"
        | "timestamp_destination_binding"
        | "timestamp_version_binding"
        | "timestamp_package_binding"
        | "timestamp_trust_binding"
        | "completion_ack_binding" => validate_digest_hash_value(key, value),
        "migration_batch_manifest"
            if value
                .as_str()
                .is_some_and(|s| s.is_ascii() && s.len() <= 6000) =>
        {
            Ok(())
        }
        "migration_batch_manifest" => Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "bounded canonical migration manifest",
        }),
        "sbc_signature" => validate_signature_hex_value(key, value),
        "created_at"
        | "activated_at"
        | "retired_at"
        | "scheduled_at"
        | "archive_retain_until"
        | "timestamp_retain_until" => validate_source_event_at_value(key, value),
        "scheduler_generation"
        | "digest_ledger_sequence_no"
        | "archive_ledger_sequence_no"
        | "timestamp_ledger_sequence_no"
        | "restore_ledger_sequence_no"
        | "migration_batch_ordinal" => require_positive_json_u64(key, value).map(|_| ()),
        "scheduler_owner_id"
        | "start_audit_event_id"
        | "digest_ledger_entry_id"
        | "digest_audit_event_id"
        | "digest_request_id"
        | "archive_ledger_entry_id"
        | "archive_audit_event_id"
        | "archive_request_id"
        | "timestamp_ledger_entry_id"
        | "timestamp_audit_event_id"
        | "timestamp_request_id"
        | "restore_request_id"
        | "restore_audit_event_id"
        | "restore_ledger_entry_id"
            if crate::types::scheduler_owner_is_canonical(value) =>
        {
            Ok(())
        }
        "scheduler_owner_id"
        | "start_audit_event_id"
        | "digest_ledger_entry_id"
        | "digest_audit_event_id"
        | "digest_request_id"
        | "archive_ledger_entry_id"
        | "archive_audit_event_id"
        | "archive_request_id"
        | "timestamp_ledger_entry_id"
        | "timestamp_audit_event_id"
        | "timestamp_request_id"
        | "restore_request_id"
        | "restore_audit_event_id"
        | "restore_ledger_entry_id" => Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a canonical lower-case UUID",
        }),
        _ => Err(LedgerError::UnknownPayloadKey {
            key: key.to_owned(),
            entry_type,
        }),
    }
}

fn validate_required_payload_keys(
    entry_type: LedgerEntryType,
    object: &Map<String, Value>,
) -> Result<(), LedgerError> {
    let required_keys: &[&str] = match entry_type {
        LedgerEntryType::IncidentDetected => &[
            "incident_type",
            "severity",
            "detection_source",
            "dedupe_key",
            "notification_sink",
            "notification_result",
        ],
        LedgerEntryType::SchedulerJobReconciled => &[
            "job_name",
            "reconciled_entry_hash",
            "scheduled_at",
            "scheduler_generation",
            "scheduler_owner_id",
            "target_sequence_no",
        ],
        LedgerEntryType::MonthlyDigest => &[
            "digest_hash",
            "end_sequence_no",
            "entry_count",
            "sbc_signature",
            "start_sequence_no",
            "target_year_month",
        ],
        _ => return Ok(()),
    };

    for &key in required_keys {
        if !object.contains_key(key) {
            return Err(LedgerError::InvalidPayloadField {
                key: key.to_owned(),
                expected: "a required payload key for this entry type",
            });
        }
    }

    Ok(())
}

/// `YYYY-MM` 形式の文字列値を検証する。
fn validate_year_month_value(key: &str, value: &Value) -> Result<(), LedgerError> {
    let Some(text) = value.as_str() else {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a string in YYYY-MM format",
        });
    };

    let bytes = text.as_bytes();
    let is_valid = bytes.len() == 7
        && bytes[4] == b'-'
        && bytes[..4].iter().all(|b| b.is_ascii_digit())
        && bytes[5..].iter().all(|b| b.is_ascii_digit())
        && {
            let month: u8 = text[5..].parse().unwrap_or(0);
            (1u8..=12).contains(&month)
        };

    if !is_valid {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a string in YYYY-MM format",
        });
    }

    Ok(())
}

fn validate_source_event_at_value(key: &str, value: &Value) -> Result<(), LedgerError> {
    let Some(text) = value.as_str() else {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "an RFC3339 UTC timestamp ending with Z",
        });
    };

    SourceEventAt::parse(text).map_err(|_| LedgerError::InvalidPayloadField {
        key: key.to_owned(),
        expected: "an RFC3339 UTC timestamp ending with Z",
    })?;

    Ok(())
}

/// 64文字の小文字 hex 文字列を検証する（digest_hash フィールド用）。
fn validate_digest_hash_value(key: &str, value: &Value) -> Result<(), LedgerError> {
    let Some(text) = value.as_str() else {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a 64-character lowercase hex string",
        });
    };

    if text.len() != 64
        || !text
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
    {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a 64-character lowercase hex string",
        });
    }

    Ok(())
}

/// 128文字の小文字 hex 文字列を検証する（Ed25519 `sbc_signature` 用）。
fn validate_signature_hex_value(key: &str, value: &Value) -> Result<(), LedgerError> {
    let Some(text) = value.as_str() else {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a 128-character lowercase hex string",
        });
    };

    if text.len() != LEDGER_SIGNATURE_LENGTH * 2
        || !text
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
    {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a 128-character lowercase hex string",
        });
    }

    Ok(())
}

fn require_positive_json_u64(key: &str, value: &Value) -> Result<u64, LedgerError> {
    let parsed = require_json_u64(key, value, "a positive integer")?;
    if parsed == 0 {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a positive integer",
        });
    }

    Ok(parsed)
}

fn require_non_negative_json_u64(key: &str, value: &Value) -> Result<u64, LedgerError> {
    require_json_u64(key, value, "a non-negative integer")
}

fn require_json_u64(key: &str, value: &Value, expected: &'static str) -> Result<u64, LedgerError> {
    let parsed = value
        .as_u64()
        .ok_or_else(|| LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected,
        })?;

    if parsed > LEDGER_I64_MAX_U64 {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected,
        });
    }

    Ok(parsed)
}

fn require_string_value(
    key: &str,
    value: &Value,
    expected_value: &'static str,
) -> Result<(), LedgerError> {
    if value.as_str() == Some(expected_value) {
        return Ok(());
    }

    Err(LedgerError::InvalidPayloadField {
        key: key.to_owned(),
        expected: expected_value,
    })
}

fn validate_classification_value(key: &str, value: &Value) -> Result<(), LedgerError> {
    let Some(text) = value.as_str() else {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a non-blank string at most 128 bytes",
        });
    };

    if text.trim().is_empty() || text.len() > 128 {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a non-blank string at most 128 bytes",
        });
    }

    Ok(())
}

fn validate_trigger_value(key: &str, value: &Value) -> Result<(), LedgerError> {
    let trigger = value
        .as_str()
        .ok_or_else(|| invalid_trigger_payload_field(key))?;

    AuditTrigger::parse(trigger)
        .map(|_| ())
        .map_err(|_| invalid_trigger_payload_field(key))
}

fn invalid_trigger_payload_field(key: &str) -> LedgerError {
    LedgerError::InvalidPayloadField {
        key: key.to_owned(),
        expected: "one of background, cli, startup",
    }
}

fn validate_non_blank_short_string(key: &str, value: &Value) -> Result<(), LedgerError> {
    let Some(text) = value.as_str() else {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a non-blank string at most 128 bytes",
        });
    };

    if text.trim().is_empty() || text.len() > 128 {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "a non-blank string at most 128 bytes",
        });
    }

    Ok(())
}

fn validate_string_enum_value(
    key: &str,
    value: &Value,
    allowed: &[&str],
) -> Result<(), LedgerError> {
    let Some(text) = value.as_str() else {
        return Err(LedgerError::InvalidPayloadField {
            key: key.to_owned(),
            expected: "an allowed string value",
        });
    };

    if allowed.contains(&text) {
        return Ok(());
    }

    Err(LedgerError::InvalidPayloadField {
        key: key.to_owned(),
        expected: "an allowed string value",
    })
}

fn validate_old_new_key_versions(object: &Map<String, Value>) -> Result<(), LedgerError> {
    let Some(old_value) = object.get("old_key_version") else {
        return Ok(());
    };
    let Some(new_value) = object.get("new_key_version") else {
        return Ok(());
    };

    let old_key_version = require_positive_json_u64("old_key_version", old_value)?;
    let new_key_version = require_positive_json_u64("new_key_version", new_value)?;

    if old_key_version == new_key_version {
        return Err(LedgerError::InvalidPayloadField {
            key: "new_key_version".to_owned(),
            expected: "a different value from old_key_version",
        });
    }

    Ok(())
}

fn ensure_payload_size(
    entry_type: LedgerEntryType,
    object: &Map<String, Value>,
) -> Result<(), LedgerError> {
    let bytes = serde_json::to_vec(&CanonicalPayloadObject { entry_type, object })
        .map_err(|error| LedgerError::SerializationFailed(error.to_string()))?;

    if bytes.len() > LEDGER_PAYLOAD_MAX_CANONICAL_BYTES {
        return Err(LedgerError::PayloadTooLarge {
            max_bytes: LEDGER_PAYLOAD_MAX_CANONICAL_BYTES,
        });
    }

    Ok(())
}

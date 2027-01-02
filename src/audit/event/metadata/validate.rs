//! `AuditMetadata` の action 別 allowlist / 必須キー / 値検証ロジック。
//!
//! `AuditMetadata::validate_allowlist_for_action` から呼び出される検証関数を
//! まとめている。`metadata.rs` 本体（構築・正規化・禁止キー排除）から検証の
//! 詳細を分離するための内部モジュール。allowlist / 必須キーのデータ定義自体は
//! `allowlists.rs` に分離している。

use serde_json::{Map, Value};

use super::allowlists::{
    WRITE_PRE_PREPARE_ATTEMPTED_ERROR_CODES, WRITE_PRE_PREPARE_CREATE_ALLOWED_KEYS,
    WRITE_PRE_PREPARE_CREATE_ERROR_CODES, WRITE_PRE_PREPARE_ERROR_CODES, WRITE_PRE_PREPARE_PHASE,
    WRITE_PRE_PREPARE_REQUIRED_KEYS, WRITE_PRE_PREPARE_ROTATE_ALLOWED_KEYS, allowed_metadata_keys,
    is_pre_prepare_write_failure, required_metadata_keys,
};
use super::{
    AuditAction, AuditEventError, AuditEventId, AuditResult, SOURCE_EVENT_AT_KEY,
    SchedulerSkipReason, SecretVersionId, SourceEventAt,
};

/// Validates that all top-level keys in `object` are in the allowlist for the
/// given action and result. Also checks `violation_summary` sub-object keys for
/// the `integrity_check` action.
pub(super) fn validate_allowlist_for_action(
    object: &Map<String, Value>,
    action: AuditAction,
    result: AuditResult,
) -> Result<(), AuditEventError> {
    // ── 1. IntegrityCheck の violation_summary サブオブジェクトキーを検証 ──
    validate_violation_summary_allowlist(action, object)?;

    // ── 2. action/result 別 allowlist でトップレベルキーを検証 ──
    let allowed = if is_pre_prepare_write_failure(action, result, object.contains_key("phase")) {
        if action == AuditAction::EncryptRotate {
            WRITE_PRE_PREPARE_ROTATE_ALLOWED_KEYS
        } else {
            WRITE_PRE_PREPARE_CREATE_ALLOWED_KEYS
        }
    } else {
        allowed_metadata_keys(action, result)
    };
    for key in object.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(AuditEventError::UnknownMetadataKey { key: key.clone() });
        }
    }

    // ── 3. 必須キー・値の検証へ委譲 ──
    validate_required_metadata_keys(action, result, object, true)?;
    validate_metadata_values(action, result, object)?;

    Ok(())
}

/// IntegrityCheck の `violation_summary` サブオブジェクトのキーが allowlist 内かを検証する。
///
/// IntegrityCheck 以外の action では何もしない。`violation_summary` が存在するが
/// オブジェクトでない場合は `ViolationSummaryMustBeObject` を返す。
fn validate_violation_summary_allowlist(
    action: AuditAction,
    object: &Map<String, Value>,
) -> Result<(), AuditEventError> {
    if action != AuditAction::IntegrityCheck {
        return Ok(());
    }

    if let Some(summary) = object.get("violation_summary")
        && let Some(summary_obj) = summary.as_object()
    {
        for key in summary_obj.keys() {
            if !INTEGRITY_CHECK_VIOLATION_SUMMARY_ALLOWLIST.contains(&key.as_str()) {
                return Err(AuditEventError::UnknownMetadataKey { key: key.clone() });
            }
        }
    } else if object.get("violation_summary").is_some() {
        return Err(AuditEventError::ViolationSummaryMustBeObject);
    }

    Ok(())
}

fn validate_required_metadata_keys(
    action: AuditAction,
    result: AuditResult,
    object: &Map<String, Value>,
    require_source_event_at: bool,
) -> Result<(), AuditEventError> {
    // ── 1. action/result 別の必須トップレベルキーを突合 ──
    let required = if is_pre_prepare_write_failure(action, result, object.contains_key("phase")) {
        WRITE_PRE_PREPARE_REQUIRED_KEYS
    } else {
        required_metadata_keys(action, result)
    };
    for key in required {
        if !object.contains_key(*key) {
            return Err(AuditEventError::MissingMetadataKey { key });
        }
    }

    if require_source_event_at && !object.contains_key(SOURCE_EVENT_AT_KEY) {
        return Err(AuditEventError::MissingMetadataKey {
            key: SOURCE_EVENT_AT_KEY,
        });
    }

    // ── 2. IntegrityCheck の violation_summary 必須サブフィールドを突合 ──
    validate_required_violation_summary_keys(action, object)
}

/// IntegrityCheck の `violation_summary` に必須サブフィールドが揃っているか検証する。
fn validate_required_violation_summary_keys(
    action: AuditAction,
    object: &Map<String, Value>,
) -> Result<(), AuditEventError> {
    if action != AuditAction::IntegrityCheck {
        return Ok(());
    }

    let summary = object
        .get("violation_summary")
        .and_then(Value::as_object)
        .ok_or(AuditEventError::ViolationSummaryMustBeObject)?;
    for key in INTEGRITY_CHECK_VIOLATION_SUMMARY_ALLOWLIST {
        if !summary.contains_key(*key) {
            return Err(AuditEventError::MissingMetadataKey { key });
        }
    }

    Ok(())
}

fn validate_metadata_values(
    action: AuditAction,
    result: AuditResult,
    object: &Map<String, Value>,
) -> Result<(), AuditEventError> {
    validate_numeric_metadata_values(result, object)?;
    validate_id_metadata_values(action, result, object)?;
    validate_string_metadata_values(action, result, object)?;
    validate_timestamp_metadata_values(object)?;
    if matches!(
        action,
        AuditAction::SchedulerJobStarted
            | AuditAction::SchedulerJobCompleted
            | AuditAction::SchedulerJobReconciled
            | AuditAction::SchedulerJobFailed
    ) && !crate::types::scheduler_identity_is_valid(
        object,
        action == AuditAction::SchedulerJobStarted,
    ) {
        return Err(AuditEventError::InvalidMetadataValue {
            key: "scheduler_generation",
        });
    }
    if action == AuditAction::SchedulerJobReconciled {
        if !object
            .get("job_name")
            .and_then(Value::as_str)
            .is_some_and(crate::types::scheduler_success_recovery_job_allowed)
        {
            return Err(AuditEventError::InvalidMetadataValue { key: "job_name" });
        }
        if object
            .get("start_audit_event_id")
            .is_some_and(|value| !crate::types::scheduler_owner_is_canonical(value))
        {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "start_audit_event_id",
            });
        }
        if let Some(value) = object.get("reconciled_entry_hash") {
            validate_hex_string("reconciled_entry_hash", value, 64)?;
        }
    }
    if let Some(binding) = object.get("completion_ack_binding") {
        if !matches!(
            action,
            AuditAction::SchedulerJobCompleted | AuditAction::SchedulerJobReconciled
        ) || !object
            .get("job_name")
            .and_then(Value::as_str)
            .is_some_and(crate::types::scheduler_success_recovery_job_allowed)
            || !object.contains_key("scheduler_generation")
            || !object.contains_key("scheduler_owner_id")
            || !object.contains_key("scheduled_at")
        {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "completion_ack_binding",
            });
        }
        validate_hex_string("completion_ack_binding", binding, 64)?;
    }
    if matches!(
        action,
        AuditAction::SchedulerJobCompleted | AuditAction::SchedulerJobReconciled
    ) && !crate::types::scheduler_digest_reference_is_valid(
        object,
        action == AuditAction::SchedulerJobReconciled,
    ) {
        return Err(AuditEventError::InvalidMetadataValue { key: "digest_hash" });
    }
    if matches!(
        action,
        AuditAction::SchedulerJobCompleted | AuditAction::SchedulerJobReconciled
    ) && !crate::types::scheduler_archive_reference_is_valid(
        object,
        action == AuditAction::SchedulerJobReconciled,
    ) {
        return Err(AuditEventError::InvalidMetadataValue { key: "archive_key" });
    }
    if matches!(
        action,
        AuditAction::SchedulerJobCompleted | AuditAction::SchedulerJobReconciled
    ) && !crate::types::scheduler_timestamp_reference_is_valid(
        object,
        action == AuditAction::SchedulerJobReconciled,
    ) {
        return Err(AuditEventError::InvalidMetadataValue {
            key: "timestamp_key",
        });
    }
    if matches!(
        action,
        AuditAction::SchedulerJobCompleted | AuditAction::SchedulerJobReconciled
    ) && !crate::types::scheduler_restore_reference_is_valid(
        object,
        action == AuditAction::SchedulerJobReconciled,
    ) {
        return Err(AuditEventError::InvalidMetadataValue {
            key: "restore_sample_count",
        });
    }
    if matches!(
        action,
        AuditAction::SchedulerJobCompleted | AuditAction::SchedulerJobReconciled
    ) && !crate::types::scheduler_migration_reference_is_valid(
        object,
        action == AuditAction::SchedulerJobReconciled,
    ) {
        return Err(AuditEventError::InvalidMetadataValue {
            key: "migration_batch_manifest",
        });
    }

    if action == AuditAction::KeyRotationEnvelopeMigrated
        && !crate::types::scheduler_migration_batch_link_is_valid(object)
    {
        return Err(AuditEventError::InvalidMetadataValue {
            key: "migration_batch_ordinal",
        });
    }
    validate_object_metadata_values(object)?;
    validate_bool_metadata_values(object)?;
    validate_integrity_violation_summary_values(action, object)?;
    Ok(())
}

/// 数値メタデータ（u64 / 正の u64 / failed_version）の値域を検証する。
fn validate_numeric_metadata_values(
    result: AuditResult,
    object: &Map<String, Value>,
) -> Result<(), AuditEventError> {
    for key in [
        "checked_secret_count",
        "checked_secret_version_count",
        "checked_audit_event_count",
        "duration_ms",
        "violation_count",
        "sample_count",
        "processed_count",
        "remaining_count",
        "result_count",
        "success_count",
        "failure_count",
        "flushed_count",
        "buffer_remaining_bytes",
        "retry_count",
        "suppressed_count",
        "window_remaining_sec",
    ] {
        if let Some(value) = object.get(key) {
            validate_u64_value(key, value)?;
        }
    }

    for key in [
        "version",
        "old_key_version",
        "new_key_version",
        "signature_key_version",
        "batch_size",
        "target_sequence_no",
        "start_sequence_no",
        "end_sequence_no",
        "entry_count",
        "signature_key_version",
        "alias_fingerprint_key_version",
        "alias_fingerprint_schema_version",
    ] {
        if let Some(value) = object.get(key) {
            validate_positive_u64_value(key, value)?;
        }
    }

    if let Some(value) = object.get("failed_version") {
        if !value.is_null() {
            validate_positive_u64_value("failed_version", value)?;
        }
        if result == AuditResult::Success {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "failed_version",
            });
        }
    }

    Ok(())
}

/// ID 系メタデータの解析と、action/result に依存する出現可否を検証する。
fn validate_id_metadata_values(
    action: AuditAction,
    result: AuditResult,
    object: &Map<String, Value>,
) -> Result<(), AuditEventError> {
    if let Some(value) = object.get("secret_version_id") {
        let key = "secret_version_id";
        let text = value
            .as_str()
            .ok_or(AuditEventError::InvalidMetadataValue { key })?;
        SecretVersionId::parse(text).map_err(|_| AuditEventError::InvalidMetadataValue { key })?;
    }

    if let Some(value) = object.get("source_event_id") {
        let text = value
            .as_str()
            .ok_or(AuditEventError::InvalidMetadataValue {
                key: "source_event_id",
            })?;
        AuditEventId::parse(text).map_err(|_| AuditEventError::InvalidMetadataValue {
            key: "source_event_id",
        })?;
    }

    if let Some(value) = object.get("incident_id") {
        let text = value
            .as_str()
            .ok_or(AuditEventError::InvalidMetadataValue { key: "incident_id" })?;
        crate::incident::IncidentId::parse(text)
            .map_err(|_| AuditEventError::InvalidMetadataValue { key: "incident_id" })?;
    }

    if object.contains_key("source_event_id") && action != AuditAction::IncidentDetected {
        return Err(AuditEventError::InvalidMetadataValue {
            key: "source_event_id",
        });
    }

    if let Some(value) = object.get("attempted_secret_id") {
        if action == AuditAction::EncryptRotate
            && is_pre_prepare_write_failure(action, result, object.contains_key("phase"))
        {
            let text = value
                .as_str()
                .ok_or(AuditEventError::InvalidMetadataValue {
                    key: "attempted_secret_id",
                })?;
            let id = super::SecretId::parse(text).map_err(|_| {
                AuditEventError::InvalidMetadataValue {
                    key: "attempted_secret_id",
                }
            })?;
            if id.as_canonical_string() != text
                || !matches!(text.as_bytes().get(19), Some(b'8' | b'9' | b'a' | b'b'))
            {
                return Err(AuditEventError::InvalidMetadataValue {
                    key: "attempted_secret_id",
                });
            }
        } else if action == AuditAction::Decrypt && result == AuditResult::Failure {
            // Preserve the legacy decrypt failure schema and parser.
            let text = value
                .as_str()
                .ok_or(AuditEventError::InvalidMetadataValue {
                    key: "attempted_secret_id",
                })?;
            SecretVersionId::parse(text).map_err(|_| AuditEventError::InvalidMetadataValue {
                key: "attempted_secret_id",
            })?;
        } else {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "attempted_secret_id",
            });
        }
    }

    Ok(())
}

/// 文字列・列挙・hex 系メタデータの形式と、result に依存する出現可否を検証する。
fn validate_string_metadata_values(
    action: AuditAction,
    result: AuditResult,
    object: &Map<String, Value>,
) -> Result<(), AuditEventError> {
    if let Some(value) = object.get("error_code") {
        if result != AuditResult::Failure {
            return Err(AuditEventError::InvalidMetadataValue { key: "error_code" });
        }
        if is_pre_prepare_write_failure(action, result, object.contains_key("phase")) {
            let allowed = if action == AuditAction::EncryptCreate {
                WRITE_PRE_PREPARE_CREATE_ERROR_CODES
            } else {
                WRITE_PRE_PREPARE_ERROR_CODES
            };
            validate_enum_metadata_value("error_code", value, allowed)?;
            if object.contains_key("attempted_secret_id")
                && !value
                    .as_str()
                    .is_some_and(|code| WRITE_PRE_PREPARE_ATTEMPTED_ERROR_CODES.contains(&code))
            {
                return Err(AuditEventError::InvalidMetadataValue {
                    key: "attempted_secret_id",
                });
            }
        } else {
            validate_non_blank_short_string("error_code", value, 64)?;
        }
    }

    if let Some(value) = object.get("job_name") {
        validate_non_blank_short_string("job_name", value, 96)?;
    }

    for key in ["endpoint", "resource"] {
        if let Some(value) = object.get(key) {
            validate_non_blank_short_string(key, value, 128)?;
        }
    }

    if let Some(value) = object.get("method") {
        validate_exact_string("method", value, "GET")?;
    }

    if let Some(value) = object.get("public_key_fingerprint") {
        validate_hex_string("public_key_fingerprint", value, 64)?;
    }

    if let Some(value) = object.get("digest_hash") {
        validate_hex_string("digest_hash", value, 64)?;
    }

    if let Some(value) = object.get("verify_result") {
        let text = value
            .as_str()
            .ok_or(AuditEventError::InvalidMetadataValue {
                key: "verify_result",
            })?;
        let expected = if result == AuditResult::Success {
            "valid"
        } else {
            "invalid"
        };
        if text != expected {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "verify_result",
            });
        }
    }

    for key in [
        "alias_fingerprint",
        "old_alias_fingerprint",
        "new_alias_fingerprint",
    ] {
        if let Some(value) = object.get(key) {
            validate_hex_string(key, value, 64)?;
        }
    }

    for key in ["detection_source", "dedupe_key", "notification_sink"] {
        if let Some(value) = object.get(key) {
            validate_non_blank_short_string(key, value, 128)?;
        }
    }

    if let Some(value) = object.get("incident_type") {
        let text = value
            .as_str()
            .ok_or(AuditEventError::InvalidMetadataValue {
                key: "incident_type",
            })?;
        if !incident_type_allowed(text) {
            return Err(AuditEventError::InvalidMetadataValue {
                key: "incident_type",
            });
        }
    }

    if let Some(value) = object.get("severity") {
        validate_enum_metadata_value("severity", value, INCIDENT_SEVERITY_ALLOWLIST)?;
    }

    if let Some(value) = object.get("category") {
        validate_enum_metadata_value("category", value, INCIDENT_NOTIFICATION_CATEGORY_ALLOWLIST)?;
    }

    if let Some(value) = object.get("notifier_kind") {
        validate_enum_metadata_value("notifier_kind", value, NOTIFIER_KIND_ALLOWLIST)?;
    }

    if let Some(value) = object.get("notification_result") {
        validate_enum_metadata_value("notification_result", value, NOTIFICATION_RESULT_ALLOWLIST)?;
    }

    if let Some(value) = object.get("format") {
        validate_enum_metadata_value("format", value, &["json", "markdown"])?;
    }

    if let Some(value) = object.get("exporter_kind") {
        validate_enum_metadata_value("exporter_kind", value, &["in_memory", "otlp", "splunk_hec"])?;
    }

    if let Some(value) = object.get("archive_key") {
        if result == AuditResult::Failure {
            return Err(AuditEventError::InvalidMetadataValue { key: "archive_key" });
        }
        validate_non_blank_short_string("archive_key", value, 256)?;
    }

    if let Some(value) = object.get("check_name") {
        validate_exact_string("check_name", value, "mvp_integrity_check")?;
    }

    if let Some(value) = object.get("phase") {
        let phase = if is_pre_prepare_write_failure(action, result, object.contains_key("phase")) {
            WRITE_PRE_PREPARE_PHASE
        } else {
            "verify"
        };
        validate_exact_string("phase", value, phase)?;
    }

    if let Some(value) = object.get("reason") {
        if action == AuditAction::SchedulerJobSkipped {
            validate_enum_metadata_value("reason", value, SchedulerSkipReason::ALLOWED)?;
        } else if action == AuditAction::IncidentNotificationSuppressed {
            validate_enum_metadata_value("reason", value, &["rate_limited"])?;
        } else {
            validate_exact_string("reason", value, "no_current_secret_versions")?;
        }
    }

    Ok(())
}

/// 時刻・期間系メタデータ（タイムスタンプ / 年月）の形式を検証する。
fn validate_timestamp_metadata_values(object: &Map<String, Value>) -> Result<(), AuditEventError> {
    for key in [
        "created_at",
        "activated_at",
        "retired_at",
        "scheduled_at",
        "started_at",
        "completed_at",
        "failed_at",
        "skipped_at",
    ] {
        if let Some(value) = object.get(key) {
            let text = value
                .as_str()
                .ok_or(AuditEventError::InvalidMetadataValue { key })?;
            SourceEventAt::parse(text)
                .map_err(|_| AuditEventError::InvalidMetadataValue { key })?;
        }
    }

    if let Some(value) = object.get("target_year_month") {
        let text = value
            .as_str()
            .ok_or(AuditEventError::InvalidMetadataValue {
                key: "target_year_month",
            })?;
        crate::ledger::MonthlyDigestPeriod::parse(text).map_err(|_| {
            AuditEventError::InvalidMetadataValue {
                key: "target_year_month",
            }
        })?;
    }

    for key in ["period_start", "period_end"] {
        if let Some(value) = object.get(key) {
            let text = value
                .as_str()
                .ok_or(AuditEventError::InvalidMetadataValue { key })?;
            SourceEventAt::parse(text)
                .map_err(|_| AuditEventError::InvalidMetadataValue { key })?;
        }
    }

    Ok(())
}

fn validate_object_metadata_values(object: &Map<String, Value>) -> Result<(), AuditEventError> {
    if let Some(value) = object.get("result_summary")
        && !value.is_object()
    {
        return Err(AuditEventError::InvalidMetadataValue {
            key: "result_summary",
        });
    }

    Ok(())
}

fn validate_bool_metadata_values(object: &Map<String, Value>) -> Result<(), AuditEventError> {
    if let Some(value) = object.get("buffered")
        && !value.is_boolean()
    {
        return Err(AuditEventError::InvalidMetadataValue { key: "buffered" });
    }

    Ok(())
}

/// IntegrityCheck の violation_summary 内の各カウンタ値を検証する。
fn validate_integrity_violation_summary_values(
    action: AuditAction,
    object: &Map<String, Value>,
) -> Result<(), AuditEventError> {
    if action == AuditAction::IntegrityCheck
        && let Some(summary_value) = object.get("violation_summary")
    {
        let summary = summary_value
            .as_object()
            .ok_or(AuditEventError::ViolationSummaryMustBeObject)?;
        for (key, value) in summary {
            validate_u64_value(
                INTEGRITY_CHECK_VIOLATION_SUMMARY_ALLOWLIST
                    .iter()
                    .copied()
                    .find(|allowed| *allowed == key.as_str())
                    .unwrap_or("violation_summary"),
                value,
            )?;
        }
    }

    Ok(())
}

fn validate_u64_value(key: &'static str, value: &Value) -> Result<(), AuditEventError> {
    value
        .as_u64()
        .map(|_| ())
        .ok_or(AuditEventError::InvalidMetadataValue { key })
}

fn validate_positive_u64_value(key: &'static str, value: &Value) -> Result<(), AuditEventError> {
    let parsed = value
        .as_u64()
        .ok_or(AuditEventError::InvalidMetadataValue { key })?;
    if parsed == 0 {
        return Err(AuditEventError::InvalidMetadataValue { key });
    }

    Ok(())
}

fn validate_non_blank_short_string(
    key: &'static str,
    value: &Value,
    max_len: usize,
) -> Result<(), AuditEventError> {
    let text = value
        .as_str()
        .ok_or(AuditEventError::InvalidMetadataValue { key })?;
    if text.trim().is_empty() || text.len() > max_len {
        return Err(AuditEventError::InvalidMetadataValue { key });
    }

    Ok(())
}

fn validate_hex_string(
    key: &'static str,
    value: &Value,
    expected_len: usize,
) -> Result<(), AuditEventError> {
    let text = value
        .as_str()
        .ok_or(AuditEventError::InvalidMetadataValue { key })?;

    if text.len() != expected_len
        || !text
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
    {
        return Err(AuditEventError::InvalidMetadataValue { key });
    }

    Ok(())
}

fn validate_exact_string(
    key: &'static str,
    value: &Value,
    expected: &'static str,
) -> Result<(), AuditEventError> {
    let text = value
        .as_str()
        .ok_or(AuditEventError::InvalidMetadataValue { key })?;
    if text != expected {
        return Err(AuditEventError::InvalidMetadataValue { key });
    }

    Ok(())
}

/// 文字列メタデータが許可値リストのいずれかに一致するかを検証する。
fn validate_enum_metadata_value(
    key: &'static str,
    value: &Value,
    allowed: &[&str],
) -> Result<(), AuditEventError> {
    let text = value
        .as_str()
        .ok_or(AuditEventError::InvalidMetadataValue { key })?;
    if !allowed.contains(&text) {
        return Err(AuditEventError::InvalidMetadataValue { key });
    }

    Ok(())
}

fn incident_type_allowed(value: &str) -> bool {
    INCIDENT_TYPE_ALLOWLIST.contains(&value)
}

pub const INTEGRITY_CHECK_VIOLATION_SUMMARY_ALLOWLIST: &[&str] = &[
    "current_version_invalid",
    "version_invalid",
    "retention_exceeded",
    "ciphertext_empty",
    "encrypted_data_key_empty",
    "nonce_length_invalid",
    "algorithm_invalid",
    "nonce_duplicate",
    "aad_keys_invalid",
    "aad_row_mismatch",
    "created_at_mismatch",
    "audit_action_invalid",
    "audit_result_invalid",
    "audit_metadata_not_object",
    "audit_metadata_forbidden_key",
    "audit_source_event_at_invalid",
];

/// incident 監査・ledger が受理する非秘密の incident_type 語彙。
/// SQL 正本は `incident_type_allowed`（最新定義は 1430）の
/// `-- INCIDENT_TYPE_ALLOWLIST_START/END` で囲まれたリテラルリストであり、
/// 一致は `audit_metadata_forbidden_keys_parity` の値 enum parity テストで保証する。
pub const INCIDENT_TYPE_ALLOWLIST: &[&str] = &[
    "hash_chain_mismatch",
    "signature_mismatch",
    "monthly_digest_mismatch",
    "digest_timestamping_mismatch",
    "archive_export_mismatch",
    "sequence_gap",
    "unknown_signature_key",
    "non_auditor_ledger_read",
    "ledger_secret_leak_suspected",
    "siem_long_failure",
    "audit_ui_forbidden_operation",
    "scheduler_failure",
    "ledger_anomaly",
    "archive_failure_persistent",
    "timestamping_failure_persistent",
    "siem_buffer_threshold",
    "siem_buffer_overflow",
    "envelope_migration_failure_burst",
    "auth_failure_burst",
    "key_rotation_failure",
];

/// incident_notification_* 監査メタデータの `category` 許可値。
/// SQL 正本は `audit_metadata_has_invalid_value_for_action`（最新定義は 1430）の
/// `-- INCIDENT_CATEGORY_ALLOWLIST_START/END` リテラルリスト。
pub const INCIDENT_NOTIFICATION_CATEGORY_ALLOWLIST: &[&str] = &[
    "ledger_anomaly",
    "scheduler_failure",
    "archive_failure_persistent",
    "timestamping_failure_persistent",
    "siem_buffer_threshold",
    "siem_buffer_overflow",
    "envelope_migration_failure_burst",
    "auth_failure_burst",
    "key_rotation_failure",
];

/// incident_notification_* 監査メタデータの `notifier_kind` 許可値。
/// SQL 正本は `audit_metadata_has_invalid_value_for_action`（最新定義は 1430）の
/// `-- NOTIFIER_KIND_ALLOWLIST_START/END` リテラルリスト。
pub const NOTIFIER_KIND_ALLOWLIST: &[&str] = &["dummy", "webhook"];

/// incident 監査・ledger が受理する `severity` 許可値。
/// SQL 正本は `incident_severity_allowed`（最新定義は 1450）の
/// `-- SEVERITY_ALLOWLIST_START/END` リテラルリストであり、一致は
/// `audit_metadata_forbidden_keys_parity` の値 enum parity テストで保証する。
/// 監査メタデータ（本ファイル）と ledger payload（`src/ledger/payload.rs`）の双方が
/// この単一 const を参照し、手動同期コピーを持たない。
pub const INCIDENT_SEVERITY_ALLOWLIST: &[&str] = &["critical", "high", "medium", "low"];

/// incident 監査・ledger が受理する `notification_result` 許可値。
/// SQL 正本は `incident_notification_result_allowed`（最新定義は 1450）の
/// `-- NOTIFICATION_RESULT_ALLOWLIST_START/END` リテラルリスト。監査メタデータと
/// ledger payload の双方がこの単一 const を参照する。
pub const NOTIFICATION_RESULT_ALLOWLIST: &[&str] =
    &["sent", "failed", "suppressed", "not_configured"];

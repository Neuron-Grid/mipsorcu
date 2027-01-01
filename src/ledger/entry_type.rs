use super::error::LedgerError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LedgerEntryType {
    SecretCreated,
    SecretVersionCreated,
    SecretDecrypted,
    SecretVersionPurged,
    IntegrityCheckCompleted,
    RestoreTestCompleted,
    KeyRotationStarted,
    KeyRotationReencrypted,
    KeyRotationCompleted,
    KeyRotationAborted,
    /// legacy envelope 行を v0.2 envelope 形式へ batch migration した。
    EnvelopeMigrationBatchCompleted,
    SignatureKeyCreated,
    SignatureKeyActivated,
    SignatureKeyRetired,
    LedgerVerified,
    LedgerVerificationFailed,
    AuditFallbackResent,
    MonthlyDigest,
    /// 外部アーカイブへの export 完了。
    ArchiveExported,
    /// 外部 timestamping への要求が完了し token を取得。
    DigestTimestamped,
    /// 定期実行スケジューラ job の実行結果。
    SchedulerJobCompleted,
    SchedulerJobReconciled,
    /// インシデント検知結果。
    IncidentDetected,
}

impl LedgerEntryType {
    pub fn parse(value: &str) -> Result<Self, LedgerError> {
        match value {
            "secret_created" => Ok(Self::SecretCreated),
            "secret_version_created" => Ok(Self::SecretVersionCreated),
            "secret_decrypted" => Ok(Self::SecretDecrypted),
            "secret_version_purged" => Ok(Self::SecretVersionPurged),
            "integrity_check_completed" => Ok(Self::IntegrityCheckCompleted),
            "restore_test_completed" => Ok(Self::RestoreTestCompleted),
            "key_rotation_started" => Ok(Self::KeyRotationStarted),
            "key_rotation_reencrypted" => Ok(Self::KeyRotationReencrypted),
            "key_rotation_completed" => Ok(Self::KeyRotationCompleted),
            "key_rotation_aborted" => Ok(Self::KeyRotationAborted),
            "envelope_migration_batch_completed" => Ok(Self::EnvelopeMigrationBatchCompleted),
            "signature_key_created" => Ok(Self::SignatureKeyCreated),
            "signature_key_activated" => Ok(Self::SignatureKeyActivated),
            "signature_key_retired" => Ok(Self::SignatureKeyRetired),
            "ledger_verified" => Ok(Self::LedgerVerified),
            "ledger_verification_failed" => Ok(Self::LedgerVerificationFailed),
            "audit_fallback_resent" => Ok(Self::AuditFallbackResent),
            "monthly_digest" => Ok(Self::MonthlyDigest),
            "archive_exported" => Ok(Self::ArchiveExported),
            "digest_timestamped" => Ok(Self::DigestTimestamped),
            "scheduler_job_completed" => Ok(Self::SchedulerJobCompleted),
            "scheduler_job_reconciled" => Ok(Self::SchedulerJobReconciled),
            "incident_detected" => Ok(Self::IncidentDetected),
            _ => Err(LedgerError::UnknownEntryType {
                value: value.to_owned(),
            }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SecretCreated => "secret_created",
            Self::SecretVersionCreated => "secret_version_created",
            Self::SecretDecrypted => "secret_decrypted",
            Self::SecretVersionPurged => "secret_version_purged",
            Self::IntegrityCheckCompleted => "integrity_check_completed",
            Self::RestoreTestCompleted => "restore_test_completed",
            Self::KeyRotationStarted => "key_rotation_started",
            Self::KeyRotationReencrypted => "key_rotation_reencrypted",
            Self::KeyRotationCompleted => "key_rotation_completed",
            Self::KeyRotationAborted => "key_rotation_aborted",
            Self::EnvelopeMigrationBatchCompleted => "envelope_migration_batch_completed",
            Self::SignatureKeyCreated => "signature_key_created",
            Self::SignatureKeyActivated => "signature_key_activated",
            Self::SignatureKeyRetired => "signature_key_retired",
            Self::LedgerVerified => "ledger_verified",
            Self::LedgerVerificationFailed => "ledger_verification_failed",
            Self::AuditFallbackResent => "audit_fallback_resent",
            Self::MonthlyDigest => "monthly_digest",
            Self::ArchiveExported => "archive_exported",
            Self::DigestTimestamped => "digest_timestamped",
            Self::SchedulerJobCompleted => "scheduler_job_completed",
            Self::SchedulerJobReconciled => "scheduler_job_reconciled",
            Self::IncidentDetected => "incident_detected",
        }
    }

    pub(super) fn allowed_payload_keys(self) -> &'static [&'static str] {
        match self {
            Self::SecretCreated | Self::SecretVersionCreated => {
                &["algorithm", "classification", "key_version", "version"]
            }
            Self::SecretDecrypted => &["algorithm", "key_version", "version"],
            Self::SecretVersionPurged => &["key_version", "retention_limit", "version"],
            Self::IntegrityCheckCompleted => &[
                "checked_audit_event_count",
                "checked_secret_count",
                "checked_secret_version_count",
                "duration_ms",
                "violation_count",
            ],
            Self::RestoreTestCompleted => &[
                "duration_ms",
                "failure_count",
                "sample_count",
                "success_count",
                "trigger",
            ],
            Self::KeyRotationStarted => &["new_key_version", "old_key_version"],
            Self::KeyRotationReencrypted => &[
                "batch_size",
                "new_key_version",
                "old_key_version",
                "processed_count",
                "remaining_count",
            ],
            Self::KeyRotationCompleted => {
                &["new_key_version", "old_key_version", "remaining_count"]
            }
            Self::KeyRotationAborted => &["new_key_version", "old_key_version", "reason_code"],
            Self::EnvelopeMigrationBatchCompleted => {
                &["batch_size", "success_count", "failure_count"]
            }
            Self::SignatureKeyCreated => &[
                "created_at",
                "public_key_fingerprint",
                "signature_key_version",
            ],
            Self::SignatureKeyActivated => &[
                "activated_at",
                "public_key_fingerprint",
                "signature_key_version",
            ],
            Self::SignatureKeyRetired => &[
                "public_key_fingerprint",
                "retired_at",
                "signature_key_version",
            ],
            Self::LedgerVerified => &[
                "checked_count",
                "duration_ms",
                "end_sequence_no",
                "start_sequence_no",
            ],
            Self::LedgerVerificationFailed => &[
                "end_sequence_no",
                "error_code",
                "failed_count",
                "start_sequence_no",
            ],
            Self::AuditFallbackResent => &["duration_ms", "failed_count", "resent_count"],
            // monthly_digest payload keys（アルファベット順）
            Self::MonthlyDigest => &[
                "digest_hash",
                "end_sequence_no",
                "entry_count",
                "sbc_signature",
                "start_sequence_no",
                "target_year_month",
            ],
            // archive_exported payload keys（アルファベット順）
            Self::ArchiveExported => &["archive_key", "digest_hash", "target_year_month"],
            // digest_timestamped payload keys（アルファベット順）
            Self::DigestTimestamped => {
                &["digest_hash", "target_year_month", "timestamp_token_hash"]
            }
            Self::SchedulerJobCompleted => &[
                "archive_audit_event_id",
                "archive_destination_binding",
                "archive_key",
                "archive_ledger_entry_hash",
                "archive_ledger_entry_id",
                "archive_ledger_sequence_no",
                "archive_package_binding",
                "archive_request_id",
                "archive_retain_until",
                "archive_version_binding",
                "completion_ack_binding",
                "digest_audit_event_id",
                "digest_hash",
                "digest_ledger_entry_hash",
                "digest_ledger_entry_id",
                "digest_ledger_sequence_no",
                "digest_request_id",
                "duration_ms",
                "job_name",
                "scheduled_at",
                "scheduler_generation",
                "scheduler_owner_id",
                "target_year_month",
                "timestamp_audit_event_id",
                "timestamp_destination_binding",
                "timestamp_key",
                "timestamp_ledger_entry_hash",
                "timestamp_ledger_entry_id",
                "timestamp_ledger_sequence_no",
                "timestamp_package_binding",
                "timestamp_request_id",
                "timestamp_retain_until",
                "timestamp_token_hash",
                "timestamp_trust_binding",
                "timestamp_version_binding",
                "trigger",
            ],
            Self::SchedulerJobReconciled => &[
                "archive_audit_event_id",
                "archive_destination_binding",
                "archive_key",
                "archive_ledger_entry_hash",
                "archive_ledger_entry_id",
                "archive_ledger_sequence_no",
                "archive_package_binding",
                "archive_request_id",
                "archive_retain_until",
                "archive_version_binding",
                "completion_ack_binding",
                "digest_audit_event_id",
                "digest_hash",
                "digest_ledger_entry_hash",
                "digest_ledger_entry_id",
                "digest_ledger_sequence_no",
                "digest_request_id",
                "job_name",
                "reconciled_entry_hash",
                "scheduled_at",
                "scheduler_generation",
                "scheduler_owner_id",
                "start_audit_event_id",
                "target_sequence_no",
                "target_year_month",
                "timestamp_audit_event_id",
                "timestamp_destination_binding",
                "timestamp_key",
                "timestamp_ledger_entry_hash",
                "timestamp_ledger_entry_id",
                "timestamp_ledger_sequence_no",
                "timestamp_package_binding",
                "timestamp_request_id",
                "timestamp_retain_until",
                "timestamp_token_hash",
                "timestamp_trust_binding",
                "timestamp_version_binding",
            ],
            Self::IncidentDetected => &[
                "dedupe_key",
                "detection_source",
                "incident_type",
                "notification_result",
                "notification_sink",
                "severity",
                "target_sequence_no",
                "target_year_month",
            ],
        }
    }
}

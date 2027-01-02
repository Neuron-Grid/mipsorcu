mod error;
mod event;
mod fallback;
mod recorder;

pub use error::{AuditAppendError, AuditEventError, AuditRecordError, LocalAuditStoreError};
pub(crate) use event::SchedulerSkipReason;
pub use event::{
    ArchiveExportMetadata, AuditAction, AuditEvent, AuditEventAppender, AuditEventId,
    AuditEventParts, AuditMetadata, AuditReportGenerateMetadata, AuditResult, AuditTrigger,
    AuditUiReadMetadata, AuthFailureMetadata, DecryptMetadata, DigestTimestampingMetadata,
    EncryptCreateMetadata, EncryptRotateMetadata, FORBIDDEN_AUDIT_METADATA_KEYS,
    INCIDENT_NOTIFICATION_CATEGORY_ALLOWLIST, INCIDENT_SEVERITY_ALLOWLIST, INCIDENT_TYPE_ALLOWLIST,
    INTEGRITY_CHECK_VIOLATION_SUMMARY_ALLOWLIST, IncidentDetectedMetadata,
    IncidentNotificationFailedMetadata, IncidentNotificationSentMetadata,
    IncidentNotificationSuppressedMetadata, IntegrityCheckMetadata, KeyRotationCompleteMetadata,
    KeyRotationEnvelopeFailedMetadata, KeyRotationEnvelopeMigratedMetadata,
    KeyRotationReencryptMetadata, KeyRotationStartMetadata, MonthlyDigestGenerateMetadata,
    MonthlyDigestVerifyMetadata, NOTIFICATION_RESULT_ALLOWLIST, NOTIFIER_KIND_ALLOWLIST,
    PrePrepareWriteFailureCode, PrePrepareWriteFailureMetadata, RequestId, RestoreTestMetadata,
    SchedulerJobMetadata, SecretAliasCreateMetadata, SecretAliasDeleteMetadata,
    SecretAliasListMetadata, SecretAliasUpdateMetadata, SiemBufferFlushedMetadata,
    SiemEventFailedMetadata, SiemEventForwardedMetadata, SiemForwardFailureMetadata,
    SignatureKeyActivatedMetadata, SignatureKeyCreatedMetadata, SignatureKeyRetiredMetadata,
    VersionPurgeMetadata, WRITE_PRE_PREPARE_ATTEMPTED_ERROR_CODES,
    WRITE_PRE_PREPARE_CREATE_ALLOWED_KEYS, WRITE_PRE_PREPARE_CREATE_ERROR_CODES,
    WRITE_PRE_PREPARE_ERROR_CODES, WRITE_PRE_PREPARE_PHASE, WRITE_PRE_PREPARE_REQUIRED_KEYS,
    WRITE_PRE_PREPARE_RESOLVED_ROTATE_ERROR_CODES, WRITE_PRE_PREPARE_ROTATE_ALLOWED_KEYS,
    required_metadata_keys,
};
pub use fallback::{
    ArchiveSweepOutcome, LocalAuditFallbackStore, RolloverArchive, RolloverOutcome, SweptArchive,
};
pub use recorder::{AuditRecordOutcome, AuditRecorder, ResendAuditSummary};

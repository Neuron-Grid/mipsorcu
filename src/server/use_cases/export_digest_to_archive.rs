//! 月次 digest 外部アーカイブ export use case。
//!
//! SBC 内で完結する処理:
//! 1. `ArchiveExportPackage::from_digest` — 型安全パッケージ構築
//! 2. `ArchiveObjectKey::for_monthly_digest` — 決定的キー生成
//! 3. 保存済みの内容を照合し、未保存なら PUT 後に再照合する
//! 4. 失敗: `archive_export` 失敗監査を記録し `Err(BackendFailed)` を返す
//! 5. 成功: `archive_exported` ledger entry と成功監査を同一 RPC で記録する
//!    - DB への記録失敗: 失敗監査を記録し `Err(LedgerAppendFailed)` を返す
//!
//! 信頼境界ノート: `ArchiveExportPackage` は `SignedMonthlyDigest` からのみ構築可能。
//! 平文・Master Key・Data Key・JWT が型レベルでアーカイブバックエンドに渡せない。

use std::sync::Arc;

use crate::archive::backend::{
    ArchiveBackend, ArchiveBackendError, ArchiveObjectKey, ArchiveVerifyOutcome,
};
use crate::archive::export::ArchiveExportPackage;
use crate::audit::{
    ArchiveExportMetadata, AuditAction, AuditEventId, AuditRecorder, AuditResult, RequestId,
};
use crate::incident::{IncidentRecorder, archive_incident_input};
use crate::ledger::{
    LedgerEntryId, LedgerEntryType, LedgerPayload, LedgerResult, MonthlyDigestPeriod,
    SignedMonthlyDigest,
};
use crate::server::audit_reporter::{OperationalAuditEvent, build_operational_audit_event};
use crate::server::ledger_appender::{LedgerAppendDraft, LedgerAppendDraftParts, LedgerAppender};
use crate::server::supabase::SupabaseAuditAppender;
use crate::types::SourceEventAt;

/// 外部アーカイブ export 失敗の原因分類。
///
/// `LedgerAppendFailed` は archive 保存後の付随的失敗であり、
/// archive 保全自体が成功していることに注意。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportDigestToArchiveError {
    /// 保存または受領の検証が成立しなかった（送信結果不明なら保存済みの可能性あり）。
    BackendFailed { code: String },
    /// archive は保存済みだが ledger への追記が失敗した（付随的失敗）。
    LedgerAppendFailed { code: &'static str },
}

impl ExportDigestToArchiveError {
    pub fn as_error_code(&self) -> &str {
        match self {
            Self::BackendFailed { code } => code.as_str(),
            Self::LedgerAppendFailed { code } => code,
        }
    }
}

impl std::fmt::Display for ExportDigestToArchiveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BackendFailed { code } => write!(formatter, "archive backend failed: {code}"),
            Self::LedgerAppendFailed { code } => {
                write!(formatter, "archive ledger append failed: {code}")
            }
        }
    }
}

impl std::error::Error for ExportDigestToArchiveError {}

/// 月次 digest を外部アーカイブへ export する。
///
/// 成功時は `archive_exported` ledger entry と `archive_export` 成功監査を記録する。
/// 失敗時は `archive_export` 失敗監査のみを記録し、他の操作には伝播しない。
pub async fn export_digest_to_archive<B: ArchiveBackend>(
    backend: &B,
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    ledger_appender: &Arc<LedgerAppender>,
    digest: &SignedMonthlyDigest,
    request_id: RequestId,
    exported_at: SourceEventAt,
) -> Result<ArchiveObjectKey, ExportDigestToArchiveError> {
    let period = &digest.period;

    // ── 1–2. パッケージとキーを構築 ──
    let package = ArchiveExportPackage::from_digest(digest).map_err(|error| {
        ExportDigestToArchiveError::BackendFailed {
            code: error.to_string(),
        }
    })?;
    let key = ArchiveObjectKey::for_monthly_digest(period).map_err(|error| {
        ExportDigestToArchiveError::BackendFailed {
            code: error.to_string(),
        }
    })?;
    // 既存オブジェクトを上書きせず再利用する。未保存の場合だけ PUT し、再照合する。
    // 競合時の原子的な上書き拒否は本番 S3 の条件付き PUT に依存する。
    let saved = match backend.verify_object(&key, &package).await {
        Ok(ArchiveVerifyOutcome::Valid) => Ok(()),
        Ok(ArchiveVerifyOutcome::NotFound) => match backend.put_object(&key, &package).await {
            Ok(()) => verify_archived_object(backend, &key, &package, &request_id, period).await,
            Err(error) => Err(backend_error_code(&error)),
        },
        Ok(ArchiveVerifyOutcome::ContentMismatch) => {
            Err("archive_export_content_mismatch".to_owned())
        }
        Err(error) => Err(backend_error_code(&error)),
    };
    finish_archive_export(
        audit_recorder,
        ledger_appender,
        digest,
        request_id,
        exported_at,
        key,
        saved,
    )
    .await
}

/// Shared audit/ledger completion boundary for both storage paths.
async fn finish_archive_export(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    ledger_appender: &Arc<LedgerAppender>,
    digest: &SignedMonthlyDigest,
    request_id: RequestId,
    exported_at: SourceEventAt,
    key: ArchiveObjectKey,
    saved: Result<(), String>,
) -> Result<ArchiveObjectKey, ExportDigestToArchiveError> {
    let period = &digest.period;
    let digest_hash_hex = digest.digest_hash.to_hex();
    if let Err(error_code) = saved {
        tracing::error!(
            request_id = %request_id.as_canonical_string(),
            period = period.as_str(),
            error_code = %error_code,
            "archive export storage or verification failed"
        );
        record_archive_export_failure_audit(
            audit_recorder,
            &request_id,
            period,
            &error_code,
            &exported_at,
        )
        .await;
        return Err(ExportDigestToArchiveError::BackendFailed { code: error_code });
    }

    // ── 4. 成功監査と ledger entry を同じ DB transaction に追記 ──
    let event = match build_archive_export_success_event(
        &request_id,
        period,
        &key,
        &digest_hash_hex,
        &exported_at,
    ) {
        Ok(event) => event,
        Err(code) => {
            record_archive_export_failure_audit(
                audit_recorder,
                &request_id,
                period,
                code,
                &exported_at,
            )
            .await;
            return Err(ExportDigestToArchiveError::LedgerAppendFailed { code });
        }
    };
    let draft = match build_archive_export_ledger_draft(digest, &key, &event) {
        Ok(draft) => draft,
        Err(code) => {
            record_archive_export_failure_audit(
                audit_recorder,
                &request_id,
                period,
                code,
                &exported_at,
            )
            .await;
            return Err(ExportDigestToArchiveError::LedgerAppendFailed { code });
        }
    };
    if let Err(error) = ledger_appender
        .append_with_audit_event(&event, &draft)
        .await
    {
        let code = error.as_error_code();
        tracing::error!(
            request_id = %request_id.as_canonical_string(),
            error_code = code,
            "archive export audit and ledger append failed (archive was saved)"
        );
        record_archive_export_failure_audit(
            audit_recorder,
            &request_id,
            period,
            code,
            &exported_at,
        )
        .await;
        return Err(ExportDigestToArchiveError::LedgerAppendFailed { code });
    }

    tracing::info!(
        request_id = %request_id.as_canonical_string(),
        period = period.as_str(),
        archive_key = key.as_str(),
        digest_hash = %digest_hash_hex,
        "archive export succeeded"
    );
    Ok(key)
}

/// PUT 済みオブジェクトを `verify_object` で検証し、未検出・内容不一致・検証失敗を
/// error_code(String) に正規化する。各 outcome のログ出力もここで担う。
/// `Ok(())` は検証成功（一致）を表す。
async fn verify_archived_object<B: ArchiveBackend>(
    backend: &B,
    key: &ArchiveObjectKey,
    package: &ArchiveExportPackage,
    request_id: &RequestId,
    period: &MonthlyDigestPeriod,
) -> Result<(), String> {
    match backend.verify_object(key, package).await {
        Ok(crate::archive::ArchiveVerifyOutcome::Valid) => Ok(()),
        Ok(crate::archive::ArchiveVerifyOutcome::NotFound) => {
            let error_code = "archive_export_not_found".to_owned();
            tracing::error!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                archive_key = key.as_str(),
                error_code = %error_code,
                "archive export verification did not find the stored object"
            );
            Err(error_code)
        }
        Ok(crate::archive::ArchiveVerifyOutcome::ContentMismatch) => {
            let error_code = "archive_export_content_mismatch".to_owned();
            tracing::error!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                archive_key = key.as_str(),
                error_code = %error_code,
                "archive export verification detected content mismatch without auto-repair"
            );
            Err(error_code)
        }
        Err(error) => {
            let error_code = backend_error_code(&error);
            tracing::error!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                archive_key = key.as_str(),
                error = %error,
                error_code = %error_code,
                "archive export verification failed"
            );
            Err(error_code)
        }
    }
}

pub async fn export_digest_to_archive_with_incident<B>(
    backend: &B,
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    ledger_appender: &Arc<LedgerAppender>,
    incident_recorder: &IncidentRecorder,
    digest: &SignedMonthlyDigest,
    request_id: RequestId,
    exported_at: SourceEventAt,
) -> Result<ArchiveObjectKey, ExportDigestToArchiveError>
where
    B: ArchiveBackend,
{
    let result = export_digest_to_archive(
        backend,
        audit_recorder,
        ledger_appender,
        digest,
        request_id,
        exported_at,
    )
    .await;

    report_archive_export_incident(incident_recorder, digest, &result).await;

    result
}

/// The qualified scheduler storage path is the sole caller of this helper.
/// Only independently verified readback can provide its successful receipt.
#[cfg(unix)]
pub(crate) async fn finish_queued_archive_export_with_incident(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    ledger_appender: &Arc<LedgerAppender>,
    incident_recorder: &IncidentRecorder,
    digest: &SignedMonthlyDigest,
    request_id: RequestId,
    exported_at: SourceEventAt,
    saved: Result<crate::archive::s3::recovery::AwsArchiveRecoveryEvidence, &'static str>,
) -> Result<ArchiveObjectKey, ExportDigestToArchiveError> {
    let key = ArchiveObjectKey::for_monthly_digest(&digest.period).map_err(|error| {
        ExportDigestToArchiveError::BackendFailed {
            code: error.to_string(),
        }
    })?;
    let result = finish_archive_export(
        audit_recorder,
        ledger_appender,
        digest,
        request_id,
        exported_at,
        key,
        saved.map(|_| ()).map_err(str::to_owned),
    )
    .await;
    report_archive_export_incident(incident_recorder, digest, &result).await;
    result
}

async fn report_archive_export_incident(
    incident_recorder: &IncidentRecorder,
    digest: &SignedMonthlyDigest,
    result: &Result<ArchiveObjectKey, ExportDigestToArchiveError>,
) {
    if let Err(error) = result {
        let error_code = error.as_error_code();
        if let Some(input) =
            archive_incident_input("archive_export_verify", error_code, &digest.period)
            && let Err(record_error) = incident_recorder.record(input).await
        {
            tracing::error!(
                period = digest.period.as_str(),
                error_code,
                error = %record_error,
                "archive incident recording failed"
            );
        }
    }
}

/// `ArchiveBackendError` を `audit_events.metadata_json.error_code` 用の
/// 文字列に変換する。
///
/// `BackendFailed { code }` の `code` が `archive_export_*` プレフィクスで
/// 始まる場合は backend 固有の細粒度コードとして透過する（S3 backend が
/// 返す `archive_export_unauthenticated` / `archive_export_overwrite_rejected`
/// 等を audit にそのまま記録するため）。それ以外は固定文字列に丸める。
fn backend_error_code(error: &ArchiveBackendError) -> String {
    match error {
        ArchiveBackendError::InvalidKey { .. } => "archive_export_invalid_key".to_owned(),
        ArchiveBackendError::SerializationFailed(_) => {
            "archive_export_serialization_failed".to_owned()
        }
        ArchiveBackendError::BackendFailed { code } => {
            if code.starts_with("archive_export_") {
                code.clone()
            } else {
                "archive_export_backend_failed".to_owned()
            }
        }
        ArchiveBackendError::IoError(_) => "archive_export_io_error".to_owned(),
    }
}

fn build_archive_export_ledger_draft(
    digest: &SignedMonthlyDigest,
    key: &ArchiveObjectKey,
    event: &crate::audit::AuditEvent,
) -> Result<LedgerAppendDraft, &'static str> {
    let entry_type = LedgerEntryType::ArchiveExported;
    let payload = LedgerPayload::new(
        entry_type,
        serde_json::json!({
            "archive_key": key.as_str(),
            "digest_hash": digest.digest_hash.to_hex(),
            "target_year_month": digest.period.as_str(),
        }),
    )
    .map_err(|error| {
        tracing::error!(
            request_id = %event.request_id().as_canonical_string(),
            error = %error,
            "archive export ledger payload build failed"
        );
        "archive_exported_payload_build_failed"
    })?;

    let ledger_entry_id =
        LedgerEntryId::generate().map_err(|_| "archive_exported_id_generate_failed")?;

    let draft = LedgerAppendDraft::new(LedgerAppendDraftParts {
        ledger_entry_id,
        entry_type,
        source_event_at: event
            .source_event_at()
            .map_err(|_| "archive_exported_event_time_invalid")?,
        request_id: event.request_id().clone(),
        source_event_id: Some(event.audit_event_id().clone()),
        target_secret_id: None,
        target_secret_version_id: None,
        actor_user_id: None,
        actor_device_id: None,
        result: LedgerResult::Success,
        error_code: None,
        payload,
    })
    .map_err(|error| {
        tracing::error!(
            request_id = %event.request_id().as_canonical_string(),
            error = %error,
            "archive export ledger draft build failed"
        );
        "archive_exported_draft_build_failed"
    })?;

    Ok(draft)
}

fn build_archive_export_success_event(
    request_id: &RequestId,
    period: &MonthlyDigestPeriod,
    key: &ArchiveObjectKey,
    digest_hash_hex: &str,
    exported_at: &SourceEventAt,
) -> Result<crate::audit::AuditEvent, &'static str> {
    let audit_event_id = AuditEventId::generate().map_err(|_| "archive_export_audit_id_failed")?;
    let metadata = ArchiveExportMetadata::new(period, exported_at.clone())
        .with_archive_key(key)
        .with_digest_hash(digest_hash_hex)
        .build()
        .map_err(|_| "archive_export_audit_metadata_failed")?;
    build_operational_audit_event(OperationalAuditEvent {
        audit_event_id,
        request_id: request_id.clone(),
        actor_user_id: None,
        action: AuditAction::ArchiveExport,
        result: AuditResult::Success,
        key_version: None,
        metadata,
    })
    .map_err(|_| "archive_export_audit_event_failed")
}

/// archive export 失敗を `audit_events` に同期記録するヘルパー（non-propagating）。
pub async fn record_archive_export_failure_audit(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    request_id: &RequestId,
    period: &MonthlyDigestPeriod,
    error_code: &str,
    exported_at: &SourceEventAt,
) {
    record_archive_export_audit(
        audit_recorder,
        request_id,
        period,
        AuditResult::Failure,
        ArchiveExportMetadata::new(period, exported_at.clone()).with_error_code(error_code),
    )
    .await;
}

async fn record_archive_export_audit(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    request_id: &RequestId,
    period: &MonthlyDigestPeriod,
    result: AuditResult,
    builder: ArchiveExportMetadata,
) {
    let audit_event_id = match AuditEventId::generate() {
        Ok(id) => id,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to generate audit event id for archive_export audit"
            );
            return;
        }
    };

    let metadata = match builder.build() {
        Ok(m) => m,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit metadata for archive_export audit"
            );
            return;
        }
    };

    let event = match build_operational_audit_event(OperationalAuditEvent {
        audit_event_id,
        request_id: request_id.clone(),
        actor_user_id: None,
        action: AuditAction::ArchiveExport,
        result,
        key_version: None,
        metadata,
    }) {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit event for archive_export audit"
            );
            return;
        }
    };

    match audit_recorder.record(&event).await {
        Ok(outcome) => {
            tracing::info!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                result = result.as_str(),
                audit_record_outcome = ?outcome,
                "archive export audit recorded"
            );
        }
        Err(record_error) => {
            tracing::error!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                error = %record_error,
                "archive export audit primary and fallback recording failed"
            );
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/server/use_cases/export_digest_to_archive/tests.rs"]
mod tests;

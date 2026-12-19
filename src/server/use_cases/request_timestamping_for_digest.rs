//! 月次 digest hash に対する外部 timestamping 要求 use case（Phase 2 §8、ADR 0040）。
//!
//! SBC 内で完結する処理:
//! 1. `service.request_timestamp(&digest.digest_hash)` を呼び `TimestampingToken` を取得
//!    - 失敗: `digest_timestamping` 失敗監査を記録し `Err(BackendFailed)` を返す
//! 2. CLI と scheduler は保存内容を照合し、成功監査と ledger を同じ RPC で記録する。
//!
//! 信頼境界ノート: `TimestampingService::request_timestamp` の引数型は
//! `&DigestHash` のみ。`LedgerEntry` 全件・平文・鍵・JWT が型レベルで送信不可。
//! 失敗は `encrypt` / `decrypt` / `rotate` / `archive_export` の主要経路に伝播しない。

use std::sync::Arc;

use crate::audit::{
    AuditAction, AuditEventId, AuditRecorder, AuditResult, DigestTimestampingMetadata, RequestId,
};
use crate::incident::{IncidentRecorder, digest_timestamping_incident_input};
use crate::ledger::{
    LedgerEntryId, LedgerEntryType, LedgerPayload, LedgerResult, MonthlyDigestPeriod,
    SignedMonthlyDigest,
};
use crate::server::audit_reporter::{OperationalAuditEvent, build_operational_audit_event};
use crate::server::ledger_appender::{LedgerAppendDraft, LedgerAppendDraftParts, LedgerAppender};
use crate::server::supabase::SupabaseAuditAppender;
use crate::timestamping::{
    TimestampingService, TimestampingServiceError, TimestampingToken, TimestampingTokenHash,
};
use crate::types::SourceEventAt;

/// digest timestamping 失敗の原因分類。
///
/// `LedgerAppendFailed` は timestamping 成功後の付随的失敗であり、
/// token 取得自体は成功していることに注意（呼び出し側で token を保持できる）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestTimestampingError {
    /// timestamping backend からの応答取得が失敗した（主要エラー。token 未取得）。
    BackendFailed { code: String },
    /// token は取得済みだが ledger への追記が失敗した（付随的失敗）。
    LedgerAppendFailed { code: &'static str },
}

impl RequestTimestampingError {
    pub fn as_error_code(&self) -> &str {
        match self {
            Self::BackendFailed { code } => code.as_str(),
            Self::LedgerAppendFailed { code } => code,
        }
    }
}

impl std::fmt::Display for RequestTimestampingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BackendFailed { code } => {
                write!(formatter, "timestamping backend failed: {code}")
            }
            Self::LedgerAppendFailed { code } => {
                write!(formatter, "timestamping ledger append failed: {code}")
            }
        }
    }
}

impl std::error::Error for RequestTimestampingError {}

/// Rust API の呼び出し側が token を保管する。CLI と scheduler は保管先を先に確認する。
///
/// 成功時は `digest_timestamped` ledger entry と `digest_timestamping` 成功監査を記録し、
/// 取得した `TimestampingToken` を返却する（呼び出し側で永続化）。
/// 失敗時は `digest_timestamping` 失敗監査のみを記録し、他の操作には伝播しない。
pub async fn request_timestamping_for_digest<S: TimestampingService>(
    service: &S,
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    ledger_appender: &Arc<LedgerAppender>,
    digest: &SignedMonthlyDigest,
    request_id: RequestId,
    requested_at: SourceEventAt,
) -> Result<TimestampingToken, RequestTimestampingError> {
    let token = acquire_token(
        service,
        audit_recorder,
        digest,
        request_id.clone(),
        requested_at.clone(),
    )
    .await?;
    record_digest_timestamping_success(
        audit_recorder,
        ledger_appender,
        digest,
        &token,
        &request_id,
        &requested_at,
    )
    .await?;
    Ok(token)
}

pub(crate) async fn acquire_token<S: TimestampingService>(
    service: &S,
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    digest: &SignedMonthlyDigest,
    request_id: RequestId,
    requested_at: SourceEventAt,
) -> Result<TimestampingToken, RequestTimestampingError> {
    let period = &digest.period;
    let digest_hash_hex = digest.digest_hash.to_hex();

    // ── 1. timestamping 要求 ──
    let token = match service.request_timestamp(&digest.digest_hash).await {
        Ok(token) => token,
        Err(error) => {
            let error_code = backend_error_code(&error);
            tracing::error!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                error = %error,
                error_code = %error_code,
                "digest timestamping request failed"
            );
            record_digest_timestamping_failure_audit(
                audit_recorder,
                &request_id,
                period,
                &digest_hash_hex,
                &error_code,
                &requested_at,
            )
            .await;
            return Err(RequestTimestampingError::BackendFailed { code: error_code });
        }
    };

    Ok(token)
}

pub async fn request_timestamping_for_digest_with_incident<T>(
    service: &T,
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    ledger_appender: &Arc<LedgerAppender>,
    incident_recorder: &IncidentRecorder,
    digest: &SignedMonthlyDigest,
    request_id: RequestId,
    requested_at: SourceEventAt,
) -> Result<TimestampingToken, RequestTimestampingError>
where
    T: TimestampingService,
{
    let result = request_timestamping_for_digest(
        service,
        audit_recorder,
        ledger_appender,
        digest,
        request_id,
        requested_at,
    )
    .await;

    if let Err(error) = &result {
        record_timestamping_incident(incident_recorder, digest, error.as_error_code()).await;
    }
    result
}

pub(crate) async fn record_timestamping_incident(
    incident_recorder: &IncidentRecorder,
    digest: &SignedMonthlyDigest,
    error_code: &str,
) {
    if let Some(input) =
        digest_timestamping_incident_input("digest_timestamping_verify", error_code, &digest.period)
        && let Err(record_error) = incident_recorder.record(input).await
    {
        tracing::error!(
            period = digest.period.as_str(),
            error_code,
            error = %record_error,
            "digest timestamping incident recording failed"
        );
    }
}

/// `TimestampingServiceError` を `audit_events.metadata_json.error_code` 用の
/// 文字列に変換する。
///
/// `BackendFailed { code }` の `code` が `digest_timestamping_` プレフィクスで
/// 始まる場合は backend 固有の細粒度コードとして透過する。それ以外は固定
/// 文字列に丸める（実行ログ・監査に未知の文字列が漏れないため）。
fn backend_error_code(error: &TimestampingServiceError) -> String {
    match error {
        TimestampingServiceError::BackendFailed { code } => {
            if code.starts_with("digest_timestamping_") {
                code.clone()
            } else {
                "digest_timestamping_backend_failed".to_owned()
            }
        }
        TimestampingServiceError::InvalidResponse { .. } => {
            "digest_timestamping_invalid_response".to_owned()
        }
    }
}

pub async fn record_digest_timestamping_success(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    ledger_appender: &Arc<LedgerAppender>,
    digest: &SignedMonthlyDigest,
    token: &TimestampingToken,
    request_id: &RequestId,
    requested_at: &SourceEventAt,
) -> Result<(), RequestTimestampingError> {
    let token_hash_hex = TimestampingTokenHash::from_token(token).to_hex();
    let period = &digest.period;
    let digest_hash_hex = digest.digest_hash.to_hex();
    let audit_event_id =
        AuditEventId::generate().map_err(|_| RequestTimestampingError::LedgerAppendFailed {
            code: "digest_timestamping_audit_id_failed",
        })?;
    let metadata = DigestTimestampingMetadata::new(period, requested_at.clone())
        .with_digest_hash(&digest_hash_hex)
        .with_timestamp_token_hash(&token_hash_hex)
        .build()
        .map_err(|_| RequestTimestampingError::LedgerAppendFailed {
            code: "digest_timestamping_audit_metadata_failed",
        })?;
    let event = build_operational_audit_event(OperationalAuditEvent {
        audit_event_id,
        request_id: request_id.clone(),
        actor_user_id: None,
        action: AuditAction::DigestTimestamping,
        result: AuditResult::Success,
        key_version: None,
        metadata,
    })
    .map_err(|_| RequestTimestampingError::LedgerAppendFailed {
        code: "digest_timestamping_audit_event_failed",
    })?;

    let draft = build_digest_timestamped_ledger_draft(&event, digest, &token_hash_hex)?;
    if let Err(error) = ledger_appender
        .append_with_audit_event(&event, &draft)
        .await
    {
        let code = error.as_error_code();
        tracing::error!(
            request_id = %request_id.as_canonical_string(),
            error_code = code,
            "digest timestamping audit and ledger append failed"
        );
        record_digest_timestamping_failure_audit(
            audit_recorder,
            request_id,
            period,
            &digest_hash_hex,
            code,
            requested_at,
        )
        .await;
        return Err(RequestTimestampingError::LedgerAppendFailed { code });
    }

    tracing::info!(
        request_id = %request_id.as_canonical_string(),
        period = period.as_str(),
        digest_hash = %digest_hash_hex,
        timestamp_token_hash = %token_hash_hex,
        "digest timestamping audit and ledger recorded"
    );
    Ok(())
}

fn build_digest_timestamped_ledger_draft(
    event: &crate::audit::AuditEvent,
    digest: &SignedMonthlyDigest,
    token_hash_hex: &str,
) -> Result<LedgerAppendDraft, RequestTimestampingError> {
    let entry_type = LedgerEntryType::DigestTimestamped;
    let payload = LedgerPayload::new(
        entry_type,
        serde_json::json!({
            "digest_hash": digest.digest_hash.to_hex(),
            "target_year_month": digest.period.as_str(),
            "timestamp_token_hash": token_hash_hex,
        }),
    )
    .map_err(|_| RequestTimestampingError::LedgerAppendFailed {
        code: "digest_timestamped_payload_build_failed",
    })?;

    let ledger_entry_id =
        LedgerEntryId::generate().map_err(|_| RequestTimestampingError::LedgerAppendFailed {
            code: "digest_timestamped_id_generate_failed",
        })?;

    let draft = LedgerAppendDraft::new(LedgerAppendDraftParts {
        ledger_entry_id,
        entry_type,
        source_event_at: event.source_event_at().map_err(|_| {
            RequestTimestampingError::LedgerAppendFailed {
                code: "digest_timestamped_event_time_invalid",
            }
        })?,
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
    .map_err(|_| RequestTimestampingError::LedgerAppendFailed {
        code: "digest_timestamped_draft_build_failed",
    })?;
    Ok(draft)
}

/// digest timestamping 失敗を `audit_events` に同期記録するヘルパー（non-propagating）。
pub async fn record_digest_timestamping_failure_audit(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    request_id: &RequestId,
    period: &MonthlyDigestPeriod,
    digest_hash_hex: &str,
    error_code: &str,
    requested_at: &SourceEventAt,
) {
    record_digest_timestamping_audit(
        audit_recorder,
        request_id,
        period,
        AuditResult::Failure,
        DigestTimestampingMetadata::new(period, requested_at.clone())
            .with_digest_hash(digest_hash_hex)
            .with_error_code(error_code),
    )
    .await;
}

async fn record_digest_timestamping_audit(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    request_id: &RequestId,
    period: &MonthlyDigestPeriod,
    result: AuditResult,
    builder: DigestTimestampingMetadata,
) {
    let audit_event_id = match AuditEventId::generate() {
        Ok(id) => id,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to generate audit event id for digest_timestamping audit"
            );
            return;
        }
    };

    let metadata = match builder.build() {
        Ok(m) => m,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit metadata for digest_timestamping audit"
            );
            return;
        }
    };

    let event = match build_operational_audit_event(OperationalAuditEvent {
        audit_event_id,
        request_id: request_id.clone(),
        actor_user_id: None,
        action: AuditAction::DigestTimestamping,
        result,
        key_version: None,
        metadata,
    }) {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit event for digest_timestamping audit"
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
                "digest timestamping audit recorded"
            );
        }
        Err(record_error) => {
            tracing::error!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                error = %record_error,
                "digest timestamping audit primary and fallback recording failed"
            );
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/server/use_cases/request_timestamping_for_digest/tests.rs"]
mod tests;

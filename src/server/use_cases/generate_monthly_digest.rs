//! 月次 digest 生成 use case。
//!
//! SBC 内で完結する処理:
//! 1. 重複チェック（同一年月の digest が既に存在しないか確認）
//! 2. 対象月の `ledger_entries` 範囲情報を Supabase から取得
//! 3. 定義済み canonical form を生成（単一関数）
//! 4. digest hash を計算
//! 5. Ed25519 署名
//! 6. `monthly_digest_generate` 成功監査と `monthly_digest` ledger entry を同一RPCで記録
//! 7. 失敗時は呼び出し側が `monthly_digest_generate` failure audit を記録する。
//!
//! 信頼境界ノート: Master Key・Data Key・平文・JWT を使用しない。
//! サービスロールキーは非秘密メタデータの読み書きにのみ使用する。

use std::sync::Arc;

use crate::audit::{
    AuditAction, AuditRecorder, AuditResult, MonthlyDigestGenerateMetadata, RequestId,
};
use crate::ledger::{
    DigestHash, LedgerEntryId, LedgerEntryType, LedgerPayload, LedgerResult, MonthlyDigestPeriod,
    SignedMonthlyDigest, build_monthly_digest_canonical_form,
};
use crate::server::audit_reporter::{OperationalAuditEvent, build_operational_audit_event};
use crate::server::ledger_appender::{LedgerAppendDraft, LedgerAppendDraftParts, LedgerAppender};
use crate::server::supabase::{LedgerRangeForMonth, SupabaseAuditAppender, SupabaseClient};
use crate::types::SourceEventAt;

/// 月次 digest 生成の入力パラメータ。
pub struct GenerateMonthlyDigestInput {
    /// 対象年月（YYYY-MM 形式）。
    pub period: MonthlyDigestPeriod,
    /// digest 生成時刻。SBC が決定。
    pub generated_at: SourceEventAt,
    /// 生成元を示すリクエスト ID。
    pub request_id: RequestId,
}

/// 月次 digest 生成失敗の原因分類。
///
/// 注意: 監査記録の失敗（`record_monthly_digest_failure_audit` RPC 失敗）は
/// エラーとして伝播せず、ログに記録するのみとする。
/// CLI 実行者にはログを確認するよう促す。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerateMonthlyDigestError {
    /// 同一年月の digest が既に存在する（重複防止）。
    DuplicateDigest,
    /// 対象月に `ledger_entries` が存在しない。
    NoEntriesForPeriod,
    /// Supabase RPC の失敗（期間取得・重複確認）。
    FetchFailed { code: &'static str },
    /// digest の構築・署名エラー。
    BuildFailed { code: String },
    /// ledger entry への追記エラー。
    AppendFailed { code: &'static str },
}

impl GenerateMonthlyDigestError {
    pub fn as_error_code(&self) -> &str {
        match self {
            Self::DuplicateDigest => "monthly_digest_duplicate",
            Self::NoEntriesForPeriod => "monthly_digest_no_entries",
            Self::FetchFailed { code } => code,
            Self::BuildFailed { code } => code.as_str(),
            Self::AppendFailed { code } => code,
        }
    }
}

impl std::fmt::Display for GenerateMonthlyDigestError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateDigest => {
                write!(formatter, "monthly digest already exists for this period")
            }
            Self::NoEntriesForPeriod => {
                write!(formatter, "no ledger entries found for the target period")
            }
            Self::FetchFailed { code } => write!(formatter, "monthly digest fetch failed: {code}"),
            Self::BuildFailed { code } => write!(formatter, "monthly digest build failed: {code}"),
            Self::AppendFailed { code } => {
                write!(formatter, "monthly digest ledger append failed: {code}")
            }
        }
    }
}

impl std::error::Error for GenerateMonthlyDigestError {}

/// 月次 digest を生成する。成功監査と ledger の記録は呼び出し側で同じ RPC に渡す。
///
/// 失敗時は `audit_events` に同期で記録する。
///
/// # 返り値
/// 成功時: `Ok(SignedMonthlyDigest)` — 署名済み digest 情報
/// 失敗時: `Err(GenerateMonthlyDigestError)` — 失敗原因
pub async fn generate_monthly_digest(
    supabase_client: &Arc<SupabaseClient>,
    ledger_appender: &Arc<LedgerAppender>,
    input: GenerateMonthlyDigestInput,
) -> Result<SignedMonthlyDigest, GenerateMonthlyDigestError> {
    let period = &input.period;

    // 1. 重複チェック
    let already_exists = supabase_client
        .check_monthly_digest_exists(period.as_str())
        .await
        .map_err(|error| {
            tracing::error!(
                request_id = %input.request_id.as_canonical_string(),
                period = period.as_str(),
                error = %error,
                error_code = "monthly_digest_duplicate_check_failed",
                "monthly digest duplicate check failed"
            );
            GenerateMonthlyDigestError::FetchFailed {
                code: "monthly_digest_duplicate_check_failed",
            }
        })?;

    if already_exists {
        tracing::warn!(
            request_id = %input.request_id.as_canonical_string(),
            period = period.as_str(),
            "monthly digest already exists for period"
        );
        return Err(GenerateMonthlyDigestError::DuplicateDigest);
    }

    // 2. 対象月のエントリ範囲を取得
    let range = fetch_ledger_range(supabase_client, &input).await?;

    // 3-5. canonical form 生成・hash 計算・Ed25519 署名を行い署名済み digest を組み立てる
    let signed_digest = build_signed_monthly_digest(ledger_appender, period, &range, &input)?;

    tracing::info!(
        request_id = %input.request_id.as_canonical_string(),
        period = period.as_str(),
        start_sequence_no = range.start_sequence_no.get(),
        end_sequence_no = range.end_sequence_no.get(),
        entry_count = range.entry_count,
        digest_hash = %signed_digest.digest_hash.to_hex(),
        "monthly digest generated and signed"
    );

    Ok(signed_digest)
}

/// canonical form 生成・digest hash 計算・Ed25519 署名を行い、署名済み digest を組み立てる。
fn build_signed_monthly_digest(
    ledger_appender: &LedgerAppender,
    period: &MonthlyDigestPeriod,
    range: &LedgerRangeForMonth,
    input: &GenerateMonthlyDigestInput,
) -> Result<SignedMonthlyDigest, GenerateMonthlyDigestError> {
    let signature_key_version = ledger_appender.signing_key_version();
    let canonical_bytes = build_monthly_digest_canonical_form(
        period,
        range.start_sequence_no,
        range.end_sequence_no,
        range.start_entry_hash,
        range.end_entry_hash,
        range.entry_count,
        &input.generated_at,
        signature_key_version,
    )
    .map_err(|error| {
        tracing::error!(
            request_id = %input.request_id.as_canonical_string(),
            period = period.as_str(),
            error = %error,
            "monthly digest canonical form build failed"
        );
        GenerateMonthlyDigestError::BuildFailed {
            code: error.to_string(),
        }
    })?;

    let digest_hash = DigestHash::from_canonical_bytes(&canonical_bytes);

    let sbc_signature = ledger_appender
        .sign_digest_bytes(canonical_bytes.as_bytes())
        .map_err(|error| {
            tracing::error!(
                request_id = %input.request_id.as_canonical_string(),
                period = period.as_str(),
                error = %error,
                "monthly digest signing failed"
            );
            GenerateMonthlyDigestError::BuildFailed {
                code: error.to_string(),
            }
        })?;

    Ok(SignedMonthlyDigest {
        period: period.clone(),
        start_sequence_no: range.start_sequence_no,
        end_sequence_no: range.end_sequence_no,
        start_entry_hash: range.start_entry_hash,
        end_entry_hash: range.end_entry_hash,
        entry_count: range.entry_count,
        digest_generated_at: input.generated_at.clone(),
        signature_key_version,
        canonical_bytes,
        digest_hash,
        sbc_signature,
    })
}

/// 対象月のエントリ範囲を Supabase から取得する。
/// エントリが存在しない場合は `NoEntriesForPeriod` を返す。
async fn fetch_ledger_range(
    supabase_client: &SupabaseClient,
    input: &GenerateMonthlyDigestInput,
) -> Result<LedgerRangeForMonth, GenerateMonthlyDigestError> {
    match supabase_client
        .fetch_ledger_range_for_month(input.period.as_str())
        .await
    {
        Ok(Some(range)) => Ok(range),
        Ok(None) => {
            tracing::warn!(
                request_id = %input.request_id.as_canonical_string(),
                period = input.period.as_str(),
                "no ledger entries found for period"
            );
            Err(GenerateMonthlyDigestError::NoEntriesForPeriod)
        }
        Err(error) => {
            tracing::error!(
                request_id = %input.request_id.as_canonical_string(),
                period = input.period.as_str(),
                error = %error,
                error_code = "monthly_digest_range_fetch_failed",
                "monthly digest ledger range fetch failed"
            );
            Err(GenerateMonthlyDigestError::FetchFailed {
                code: "monthly_digest_range_fetch_failed",
            })
        }
    }
}

/// 月次 digest の成功イベントに対応する ledger entry を構築する。
fn build_digest_ledger_draft(
    signed_digest: &SignedMonthlyDigest,
    event: &crate::audit::AuditEvent,
) -> Result<LedgerAppendDraft, GenerateMonthlyDigestError> {
    let entry_type = LedgerEntryType::MonthlyDigest;

    let payload = LedgerPayload::new(
        entry_type,
        serde_json::json!({
            "digest_hash": signed_digest.digest_hash.to_hex(),
            "end_sequence_no": signed_digest.end_sequence_no.get(),
            "entry_count": signed_digest.entry_count,
            "sbc_signature": signed_digest.sbc_signature.to_lower_hex(),
            "start_sequence_no": signed_digest.start_sequence_no.get(),
            "target_year_month": signed_digest.period.as_str(),
        }),
    )
    .map_err(|error| {
        tracing::error!(
            request_id = %event.request_id().as_canonical_string(),
            period = signed_digest.period.as_str(),
            error = %error,
            "monthly digest ledger payload build failed"
        );
        GenerateMonthlyDigestError::BuildFailed {
            code: error.to_string(),
        }
    })?;

    let ledger_entry_id =
        LedgerEntryId::generate().map_err(|error| GenerateMonthlyDigestError::BuildFailed {
            code: error.to_string(),
        })?;

    let draft = LedgerAppendDraft::new(LedgerAppendDraftParts {
        ledger_entry_id,
        entry_type,
        source_event_at: event.source_event_at().map_err(|error| {
            GenerateMonthlyDigestError::BuildFailed {
                code: error.to_string(),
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
    .map_err(|error| GenerateMonthlyDigestError::BuildFailed {
        code: error.to_string(),
    })?;

    Ok(draft)
}

/// 月次 digest 生成成功を `audit_events` に同期記録するヘルパー。
///
/// 成功は `monthly_digest` ledger entry に加えて `audit_events` にも記録する
/// （「成功・失敗に関係なく全操作を記録する」方針。`monthly_digest_generate` は
/// success+failure 両方を受け付ける action）。
/// 成功監査とledgerのいずれかが失敗した場合、成功を返さない。
pub async fn record_monthly_digest_success_audit(
    ledger_appender: &Arc<LedgerAppender>,
    request_id: &RequestId,
    signed_digest: &SignedMonthlyDigest,
) -> Result<(), GenerateMonthlyDigestError> {
    let audit_event_id = match crate::audit::AuditEventId::generate() {
        Ok(id) => id,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to generate audit event id for monthly_digest_generate success audit"
            );
            return Err(GenerateMonthlyDigestError::BuildFailed {
                code: err.to_string(),
            });
        }
    };

    let metadata = match MonthlyDigestGenerateMetadata::success(
        &signed_digest.period,
        signed_digest.start_sequence_no,
        signed_digest.end_sequence_no,
        signed_digest.entry_count,
        signed_digest.signature_key_version,
        signed_digest.digest_hash,
        signed_digest.digest_generated_at.clone(),
    )
    .build()
    {
        Ok(m) => m,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit metadata for monthly_digest_generate success audit"
            );
            return Err(GenerateMonthlyDigestError::BuildFailed {
                code: err.to_string(),
            });
        }
    };

    let event = match build_operational_audit_event(OperationalAuditEvent {
        audit_event_id,
        request_id: request_id.clone(),
        actor_user_id: None,
        action: AuditAction::MonthlyDigestGenerate,
        result: AuditResult::Success,
        key_version: None,
        metadata,
    }) {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit event for monthly_digest_generate success audit"
            );
            return Err(GenerateMonthlyDigestError::BuildFailed {
                code: err.to_string(),
            });
        }
    };

    let draft = build_digest_ledger_draft(signed_digest, &event)?;
    ledger_appender
        .append_with_audit_event(&event, &draft)
        .await
        .map_err(|error| match error {
            crate::server::ledger_appender::LedgerAppendError::Conflict {
                failure: crate::types::supabase::LedgerAppendRpcFailure::MonthlyDigestDuplicate,
                ..
            } => GenerateMonthlyDigestError::DuplicateDigest,
            other => GenerateMonthlyDigestError::AppendFailed {
                code: other.as_error_code(),
            },
        })?;

    tracing::info!(
        request_id = %request_id.as_canonical_string(),
        period = signed_digest.period.as_str(),
        audit_record_outcome = "primary_succeeded",
        "monthly digest success audit and ledger recorded"
    );
    Ok(())
}

/// 月次 digest 生成失敗を `audit_events` に同期記録するヘルパー。
///
/// 失敗時は `audit_events` への記録を試みる。
/// 監査記録自体の失敗はログに記録するが、元の失敗を上書きしない。
pub async fn record_monthly_digest_failure_audit(
    audit_recorder: &Arc<AuditRecorder<SupabaseAuditAppender>>,
    request_id: &RequestId,
    period: &MonthlyDigestPeriod,
    error: &GenerateMonthlyDigestError,
    generated_at: &SourceEventAt,
) {
    let audit_event_id = match crate::audit::AuditEventId::generate() {
        Ok(id) => id,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to generate audit event id for monthly_digest_generate failure audit"
            );
            return;
        }
    };

    let metadata = match MonthlyDigestGenerateMetadata::new(
        period,
        error.as_error_code(),
        generated_at.clone(),
    )
    .build()
    {
        Ok(m) => m,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit metadata for monthly_digest_generate failure audit"
            );
            return;
        }
    };

    let event = match build_operational_audit_event(OperationalAuditEvent {
        audit_event_id,
        request_id: request_id.clone(),
        actor_user_id: None,
        action: AuditAction::MonthlyDigestGenerate,
        result: AuditResult::Failure,
        key_version: None,
        metadata,
    }) {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(
                error = %err,
                "failed to build audit event for monthly_digest_generate failure audit"
            );
            return;
        }
    };

    match audit_recorder.record(&event).await {
        Ok(outcome) => {
            tracing::info!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                audit_record_outcome = ?outcome,
                "monthly digest failure audit recorded"
            );
        }
        Err(record_error) => {
            tracing::error!(
                request_id = %request_id.as_canonical_string(),
                period = period.as_str(),
                error = %record_error,
                error_code = "monthly_digest_failure_audit_record_failed",
                "monthly digest failure audit primary and fallback recording failed"
            );
        }
    }
}

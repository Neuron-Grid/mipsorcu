use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::ledger_rpc::{AppendLedgerEntryResponse, validate_optional_write_entry_receipt};
use crate::audit::AuditEvent;
use crate::server::ledger_appender::LedgerWriteEntry;
use crate::types::supabase::{
    EnvelopeMigrationApplyOutcome, EnvelopeMigrationApplyRow, EnvelopeMigrationBatchRow,
    EnvelopeMigrationFailureRow, EnvelopeMigrationStatus, KeyRotationApplyOutcome,
    KeyRotationApplyRow, KeyRotationBatchRow, KeyRotationCompleteOutcome, KeyRotationStatus,
    LedgerEntryRpcParams, V02KeyRotationApplyRow, V02KeyRotationBatchRow,
};
use crate::{KeyVersion, SecretId, SecretVersionId};

use super::response::{ensure_success, response_contains_marker};
use super::{SupabaseClient, SupabaseRpcError};

/// 1340 契約で envelope migration の適用 RPC が errcode 40001 でバッチ全体を中断する
/// 際の marker。いずれも retryable conflict（次回スケジューラ実行で残存 legacy 行を
/// 再処理）であり、汎用 Supabase 失敗と区別する。
const ENVELOPE_MIGRATION_CONFLICT_MARKERS: [&str; 5] = [
    "envelope_migration_nonce_reuse",
    "envelope_migration_row_conflict",
    "envelope_migration_row_locked",
    "envelope_migration_failure_row_conflict",
    "envelope_migration_failure_row_locked",
];

impl SupabaseClient {
    pub async fn call_key_rotation_status(
        &self,
        key_version: KeyVersion,
    ) -> Result<KeyRotationStatus, SupabaseRpcError> {
        let params = KeyRotationStatusParams {
            p_key_version: key_version.get(),
        };
        let response = self.post_rpc("rpc_key_rotation_status", &params).await?;
        let rows: Vec<KeyRotationStatusResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        let mut rows = rows.into_iter();
        let row = rows.next().ok_or(SupabaseRpcError::EmptyResult)?;
        // The RPC returns one aggregate for the requested key version.
        // An unrelated or ambiguous result is not evidence of key retirement.
        if rows.next().is_some()
            || u32::try_from(row.key_version).ok() != Some(key_version.get())
            || row.remaining_count < 0
        {
            return Err(SupabaseRpcError::InvalidResponse(
                "key rotation status RPC returned inconsistent summary".to_owned(),
            ));
        }
        Ok(KeyRotationStatus::from(row))
    }

    pub async fn call_list_key_rotation_batch(
        &self,
        old_key_version: KeyVersion,
        batch_limit: u32,
    ) -> Result<Vec<KeyRotationBatchRow>, SupabaseRpcError> {
        let params = KeyRotationBatchParams {
            p_old_key_version: old_key_version.get(),
            p_limit: batch_limit,
        };
        let response = self
            .post_rpc("rpc_list_key_rotation_batch", &params)
            .await?;

        let rows: Vec<KeyRotationBatchRow> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        // SQL 0700 bounds the result and selects distinct old-key versions.
        let inconsistent_batch = || {
            SupabaseRpcError::InvalidResponse(
                "key rotation list RPC returned inconsistent batch".to_owned(),
            )
        };
        if rows.len() > batch_limit as usize {
            return Err(inconsistent_batch());
        }
        let mut version_ids = HashSet::with_capacity(rows.len());
        let mut secret_versions = HashSet::with_capacity(rows.len());
        for row in &rows {
            let version_id = SecretVersionId::parse(&row.id).map_err(|_| inconsistent_batch())?;
            let secret = SecretId::parse(&row.secret_id).map_err(|_| inconsistent_batch())?;
            if row.version <= 0
                || u32::try_from(row.key_version).ok() != Some(old_key_version.get())
                || !version_ids.insert(version_id)
                || !secret_versions.insert((secret, row.version))
            {
                return Err(inconsistent_batch());
            }
        }
        Ok(rows)
    }

    pub async fn call_list_v02_key_rotation_batch(
        &self,
        old_key_version: KeyVersion,
        batch_limit: u32,
    ) -> Result<Vec<V02KeyRotationBatchRow>, SupabaseRpcError> {
        let inconsistent_batch = || {
            SupabaseRpcError::InvalidResponse(
                "v0.2 key rotation list RPC returned inconsistent batch".to_owned(),
            )
        };
        if batch_limit == 0 || batch_limit > 1000 || i32::try_from(old_key_version.get()).is_err() {
            return Err(inconsistent_batch());
        }
        let params = KeyRotationBatchParams {
            p_old_key_version: old_key_version.get(),
            p_limit: batch_limit,
        };
        let response = self
            .post_rpc("rpc_list_v02_key_rotation_batch", &params)
            .await?;
        let rows: Vec<V02KeyRotationBatchRow> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        if rows.len() > batch_limit as usize {
            return Err(inconsistent_batch());
        }
        let mut version_ids = HashSet::with_capacity(rows.len());
        let mut secret_versions = HashSet::with_capacity(rows.len());
        for row in &rows {
            let version_id = SecretVersionId::parse(&row.id).map_err(|_| inconsistent_batch())?;
            let secret = SecretId::parse(&row.secret_id).map_err(|_| inconsistent_batch())?;
            if row.version <= 0
                || u32::try_from(row.key_version).ok() != Some(old_key_version.get())
                || u32::try_from(row.kek_version).ok() != Some(old_key_version.get())
                || row.dek_wrap_algorithm != "envvar-xchacha-v2"
                || !valid_v02_wrapped_dek(&row.wrapped_dek)
                || !version_ids.insert(version_id)
                || !secret_versions.insert((secret, row.version))
            {
                return Err(inconsistent_batch());
            }
        }
        Ok(rows)
    }

    pub async fn call_apply_key_rotation_batch<'a>(
        &self,
        event: &AuditEvent,
        ledger_entry: impl Into<LedgerWriteEntry<'a>>,
        old_key_version: KeyVersion,
        new_key_version: KeyVersion,
        rows: Vec<KeyRotationApplyRow>,
    ) -> Result<KeyRotationApplyOutcome, SupabaseRpcError> {
        self.call_apply_rotation_batch(
            "rpc_apply_key_rotation_batch",
            event,
            ledger_entry.into(),
            old_key_version,
            new_key_version,
            rows,
        )
        .await
    }

    pub async fn call_apply_v02_key_rotation_batch<'a>(
        &self,
        event: &AuditEvent,
        ledger_entry: impl Into<LedgerWriteEntry<'a>>,
        old_key_version: KeyVersion,
        new_key_version: KeyVersion,
        rows: Vec<V02KeyRotationApplyRow>,
    ) -> Result<KeyRotationApplyOutcome, SupabaseRpcError> {
        let invalid = || {
            SupabaseRpcError::InvalidResponse(
                "v0.2 rotation apply input is inconsistent".to_owned(),
            )
        };
        if rows.is_empty()
            || rows.len() > 1000
            || old_key_version == new_key_version
            || i32::try_from(old_key_version.get()).is_err()
            || i32::try_from(new_key_version.get()).is_err()
        {
            return Err(invalid());
        }
        let mut ids = HashSet::with_capacity(rows.len());
        for row in &rows {
            let id = SecretVersionId::parse(&row.id).map_err(|_| invalid())?;
            if !ids.insert(id)
                || !valid_v02_wrapped_dek(&row.old_wrapped_dek)
                || !valid_v02_wrapped_dek(&row.new_wrapped_dek)
                || row
                    .old_wrapped_dek
                    .eq_ignore_ascii_case(&row.new_wrapped_dek)
            {
                return Err(invalid());
            }
        }
        self.call_apply_rotation_batch(
            "rpc_apply_v02_key_rotation_batch",
            event,
            ledger_entry.into(),
            old_key_version,
            new_key_version,
            rows,
        )
        .await
    }

    async fn call_apply_rotation_batch<Row: Serialize>(
        &self,
        rpc: &str,
        event: &AuditEvent,
        ledger_entry: LedgerWriteEntry<'_>,
        old_key_version: KeyVersion,
        new_key_version: KeyVersion,
        rows: Vec<Row>,
    ) -> Result<KeyRotationApplyOutcome, SupabaseRpcError> {
        let source_event_at = event.source_event_at().map_err(|error| {
            SupabaseRpcError::InvalidResponse(format!(
                "key rotation audit event source_event_at is invalid: {error}"
            ))
        })?;
        let params = ApplyKeyRotationBatchParams {
            p_request_id: event.request_id().as_canonical_string(),
            p_old_key_version: old_key_version.get(),
            p_new_key_version: new_key_version.get(),
            p_rows: rows,
            p_audit_event_id: event.audit_event_id().as_canonical_string(),
            p_source_event_at: source_event_at.as_str().to_owned(),
            p_ledger_entry: LedgerEntryRpcParams::from_write_entry(ledger_entry),
        };
        let response = self.post_rpc(rpc, &params).await?;
        let rows: Vec<KeyRotationApplyResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        let mut rows = rows.into_iter();
        let mut row = rows.next().ok_or(SupabaseRpcError::EmptyResult)?;
        // SQL updates the entire submitted batch and binds its counts to the signed payload.
        if rows.next().is_some()
            || usize::try_from(row.processed_count).ok() != Some(params.p_rows.len())
            || row.remaining_count < 0
            || params.p_ledger_entry.p_payload["processed_count"].as_i64()
                != Some(row.processed_count)
            || params.p_ledger_entry.p_payload["remaining_count"].as_i64()
                != Some(row.remaining_count)
        {
            return Err(SupabaseRpcError::InvalidResponse(
                "key rotation apply RPC returned inconsistent receipt".to_owned(),
            ));
        }
        validate_optional_write_entry_receipt(ledger_entry, row.ledger_receipt.take())?;
        Ok(KeyRotationApplyOutcome::from(row))
    }

    pub async fn call_complete_key_rotation<'a>(
        &self,
        event: &AuditEvent,
        ledger_entry: impl Into<LedgerWriteEntry<'a>>,
        old_key_version: KeyVersion,
        new_key_version: KeyVersion,
    ) -> Result<KeyRotationCompleteOutcome, SupabaseRpcError> {
        let ledger_entry = ledger_entry.into();
        let source_event_at = event.source_event_at().map_err(|error| {
            SupabaseRpcError::InvalidResponse(format!(
                "key rotation audit event source_event_at is invalid: {error}"
            ))
        })?;
        let params = CompleteKeyRotationParams {
            p_request_id: event.request_id().as_canonical_string(),
            p_old_key_version: old_key_version.get(),
            p_new_key_version: new_key_version.get(),
            p_audit_event_id: event.audit_event_id().as_canonical_string(),
            p_source_event_at: source_event_at.as_str().to_owned(),
            p_ledger_entry: LedgerEntryRpcParams::from_write_entry(ledger_entry),
        };
        let response = self.post_rpc("rpc_complete_key_rotation", &params).await?;
        let rows: Vec<KeyRotationCompleteResponse> =
            ensure_success(response)
                .await?
                .json()
                .await
                .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        let mut rows = rows.into_iter();
        let mut row = rows.next().ok_or(SupabaseRpcError::EmptyResult)?;
        // SQL completes only when no versions remain under the old key.
        if rows.next().is_some() || row.remaining_count != 0 {
            return Err(SupabaseRpcError::InvalidResponse(
                "key rotation completion RPC returned inconsistent receipt".to_owned(),
            ));
        }
        validate_optional_write_entry_receipt(ledger_entry, row.ledger_receipt.take())?;
        Ok(KeyRotationCompleteOutcome::from(row))
    }

    pub async fn call_envelope_migration_status(
        &self,
        secret_id: Option<&SecretId>,
    ) -> Result<EnvelopeMigrationStatus, SupabaseRpcError> {
        let params = EnvelopeMigrationStatusParams {
            p_secret_id: secret_id.map(SecretId::as_canonical_string),
        };
        let response = self
            .post_rpc("rpc_envelope_migration_status", &params)
            .await?;
        let rows: Vec<EnvelopeMigrationStatusResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        let mut rows = rows.into_iter();
        let row = rows.next().ok_or(SupabaseRpcError::EmptyResult)?;
        // Keep the established missing/null fallback, but require the normalized
        // counts to represent one valid partition of the SQL aggregate.
        let status = EnvelopeMigrationStatus::from(row);
        if rows.next().is_some()
            || status.total_legacy_rows < 0
            || status.migratable_legacy_rows < 0
            || status.blocked_failure_rows < 0
            || status
                .migratable_legacy_rows
                .checked_add(status.blocked_failure_rows)
                != Some(status.total_legacy_rows)
        {
            return Err(SupabaseRpcError::InvalidResponse(
                "envelope migration status RPC returned inconsistent summary".to_owned(),
            ));
        }
        Ok(status)
    }

    pub async fn call_list_envelope_migration_batch(
        &self,
        batch_size: u32,
        secret_id: Option<&SecretId>,
        include_failed: bool,
    ) -> Result<Vec<EnvelopeMigrationBatchRow>, SupabaseRpcError> {
        let params = EnvelopeMigrationBatchParams {
            p_limit: batch_size,
            p_secret_id: secret_id.map(SecretId::as_canonical_string),
            p_include_failed: include_failed,
        };
        let response = self
            .post_rpc("rpc_list_envelope_migration_batch", &params)
            .await?;

        let rows: Vec<EnvelopeMigrationBatchRow> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        // The apply RPC has no separate scope argument. Verify the entire
        // selected batch against the scoped list request before preparing rows.
        if let Some(expected) = secret_id
            && rows
                .iter()
                .any(|row| SecretId::parse(&row.secret_id).as_ref().ok() != Some(expected))
        {
            return Err(SupabaseRpcError::InvalidResponse(
                "envelope migration list RPC returned row outside requested scope".to_owned(),
            ));
        }
        // SQL 1330 limits the list and reads unique secret_versions identities.
        // Reject inconsistent sets before preparing or signing any batch rows.
        let inconsistent_batch = || {
            SupabaseRpcError::InvalidResponse(
                "envelope migration list RPC returned inconsistent batch".to_owned(),
            )
        };
        if rows.len() > batch_size as usize {
            return Err(inconsistent_batch());
        }
        let mut version_ids = HashSet::with_capacity(rows.len());
        let mut secret_versions = HashSet::with_capacity(rows.len());
        for row in &rows {
            let version_id = SecretVersionId::parse(&row.id).map_err(|_| inconsistent_batch())?;
            let secret = SecretId::parse(&row.secret_id).map_err(|_| inconsistent_batch())?;
            if row.version <= 0
                || !version_ids.insert(version_id)
                || !secret_versions.insert((secret, row.version))
            {
                return Err(inconsistent_batch());
            }
        }
        Ok(rows)
    }

    pub async fn call_apply_envelope_migration_batch<'a>(
        &self,
        event: &AuditEvent,
        ledger_entry: impl Into<LedgerWriteEntry<'a>>,
        migrated_rows: Vec<EnvelopeMigrationApplyRow>,
        failure_rows: Vec<EnvelopeMigrationFailureRow>,
    ) -> Result<EnvelopeMigrationApplyOutcome, SupabaseRpcError> {
        let ledger_entry = ledger_entry.into();
        let source_event_at = event.source_event_at().map_err(|error| {
            SupabaseRpcError::InvalidResponse(format!(
                "envelope migration audit event source_event_at is invalid: {error}"
            ))
        })?;
        let params = ApplyEnvelopeMigrationBatchParams {
            p_request_id: event.request_id().as_canonical_string(),
            p_rows: migrated_rows,
            p_failure_rows: failure_rows,
            p_audit_event_id: event.audit_event_id().as_canonical_string(),
            p_source_event_at: source_event_at.as_str().to_owned(),
            p_ledger_entry: LedgerEntryRpcParams::from_write_entry(ledger_entry),
        };
        let response = self
            .post_rpc("rpc_apply_envelope_migration_batch", &params)
            .await?;
        let rows: Vec<EnvelopeMigrationApplyResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        let mut rows = rows.into_iter();
        let mut row = rows.next().ok_or(SupabaseRpcError::EmptyResult)?;
        // SQL 1340 binds both outcome counts to every submitted row and the signed payload.
        // Remaining legacy rows is a global count, not part of the signed batch summary.
        if rows.next().is_some()
            || usize::try_from(row.success_count).ok() != Some(params.p_rows.len())
            || usize::try_from(row.failure_count).ok() != Some(params.p_failure_rows.len())
            || row.remaining_legacy_rows < 0
            || params.p_ledger_entry.p_payload["success_count"].as_i64() != Some(row.success_count)
            || params.p_ledger_entry.p_payload["failure_count"].as_i64() != Some(row.failure_count)
        {
            return Err(SupabaseRpcError::InvalidResponse(
                "envelope migration apply RPC returned inconsistent receipt".to_owned(),
            ));
        }
        validate_optional_write_entry_receipt(ledger_entry, row.ledger_receipt.take())?;
        Ok(EnvelopeMigrationApplyOutcome::from(row))
    }

    /// envelope migration の適用 RPC エラーが 40001 retryable conflict かを判定する。
    /// run を終端させつつ汎用 Supabase 失敗と区別するための分類に用いる。
    pub fn is_envelope_migration_conflict(&self, error: &SupabaseRpcError) -> bool {
        let SupabaseRpcError::NonSuccessStatus { body, .. } = error else {
            return false;
        };

        ENVELOPE_MIGRATION_CONFLICT_MARKERS
            .iter()
            .any(|marker| response_contains_marker(body, marker))
    }
}

fn valid_v02_wrapped_dek(value: &str) -> bool {
    value
        .strip_prefix("\\x")
        .is_some_and(|hex| hex.len() == 144 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

#[derive(Serialize)]
struct KeyRotationStatusParams {
    p_key_version: u32,
}

#[derive(Serialize)]
struct KeyRotationBatchParams {
    p_old_key_version: u32,
    p_limit: u32,
}

#[derive(Serialize)]
struct ApplyKeyRotationBatchParams<Row> {
    p_request_id: String,
    p_old_key_version: u32,
    p_new_key_version: u32,
    p_rows: Vec<Row>,
    p_audit_event_id: String,
    p_source_event_at: String,
    p_ledger_entry: LedgerEntryRpcParams,
}

#[derive(Serialize)]
struct CompleteKeyRotationParams {
    p_request_id: String,
    p_old_key_version: u32,
    p_new_key_version: u32,
    p_audit_event_id: String,
    p_source_event_at: String,
    p_ledger_entry: LedgerEntryRpcParams,
}

#[derive(Serialize)]
struct EnvelopeMigrationStatusParams {
    p_secret_id: Option<String>,
}

#[derive(Serialize)]
struct EnvelopeMigrationBatchParams {
    p_limit: u32,
    p_secret_id: Option<String>,
    p_include_failed: bool,
}

#[derive(Serialize)]
struct ApplyEnvelopeMigrationBatchParams {
    p_request_id: String,
    p_rows: Vec<EnvelopeMigrationApplyRow>,
    p_failure_rows: Vec<EnvelopeMigrationFailureRow>,
    p_audit_event_id: String,
    p_source_event_at: String,
    p_ledger_entry: LedgerEntryRpcParams,
}

#[derive(Debug, Deserialize)]
struct KeyRotationStatusResponse {
    key_version: i32,
    remaining_count: i64,
}

impl From<KeyRotationStatusResponse> for KeyRotationStatus {
    fn from(response: KeyRotationStatusResponse) -> Self {
        Self::new(response.key_version, response.remaining_count)
    }
}

#[derive(Debug, Deserialize)]
struct KeyRotationApplyResponse {
    processed_count: i64,
    remaining_count: i64,
    #[serde(default)]
    ledger_receipt: Option<AppendLedgerEntryResponse>,
}

impl From<KeyRotationApplyResponse> for KeyRotationApplyOutcome {
    fn from(response: KeyRotationApplyResponse) -> Self {
        Self::new(response.processed_count, response.remaining_count)
    }
}

#[derive(Debug, Deserialize)]
struct KeyRotationCompleteResponse {
    remaining_count: i64,
    #[serde(default)]
    ledger_receipt: Option<AppendLedgerEntryResponse>,
}

impl From<KeyRotationCompleteResponse> for KeyRotationCompleteOutcome {
    fn from(response: KeyRotationCompleteResponse) -> Self {
        Self::new(response.remaining_count)
    }
}

#[derive(Debug, Deserialize)]
struct EnvelopeMigrationStatusResponse {
    total_legacy_rows: i64,
    #[serde(default)]
    migratable_legacy_rows: Option<i64>,
    #[serde(default)]
    blocked_failure_rows: Option<i64>,
    last_run_at: Option<String>,
    last_batch_size: Option<i64>,
    last_success_count: Option<i64>,
    last_failure_count: Option<i64>,
}

impl From<EnvelopeMigrationStatusResponse> for EnvelopeMigrationStatus {
    fn from(response: EnvelopeMigrationStatusResponse) -> Self {
        let migratable_legacy_rows = response
            .migratable_legacy_rows
            .unwrap_or(response.total_legacy_rows);
        let blocked_failure_rows = response.blocked_failure_rows.unwrap_or(0);
        Self::new(
            response.total_legacy_rows,
            migratable_legacy_rows,
            blocked_failure_rows,
            response.last_run_at,
            response.last_batch_size,
            response.last_success_count,
            response.last_failure_count,
        )
    }
}

// 1340 適用 RPC は `retry_secret_version_ids uuid[]` 列を返すが常に空配列であり、
// abort 方式（40001）へ移行後は意味を持たない。Rust では読み取らず serde に無視させる。
#[derive(Debug, Deserialize)]
struct EnvelopeMigrationApplyResponse {
    success_count: i64,
    failure_count: i64,
    remaining_legacy_rows: i64,
    #[serde(default)]
    ledger_receipt: Option<AppendLedgerEntryResponse>,
}

impl From<EnvelopeMigrationApplyResponse> for EnvelopeMigrationApplyOutcome {
    fn from(response: EnvelopeMigrationApplyResponse) -> Self {
        Self::new(
            response.success_count,
            response.failure_count,
            response.remaining_legacy_rows,
        )
    }
}

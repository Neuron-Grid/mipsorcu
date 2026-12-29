use serde::Deserialize;

use crate::types::supabase::{IntegrityCheckSummary, IntegrityCheckViolationSummary};

use super::response::ensure_success;
use super::{SupabaseClient, SupabaseRpcError};

impl SupabaseClient {
    pub async fn call_integrity_check(&self) -> Result<IntegrityCheckSummary, SupabaseRpcError> {
        let params = serde_json::json!({});
        let response = self.post_rpc("rpc_integrity_check", &params).await?;
        let rows: Vec<IntegrityCheckResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        // The RPC returns one aggregate summary, not a list. Do not let the
        // first row conceal an additional (possibly conflicting) summary.
        if rows.len() > 1 {
            return Err(SupabaseRpcError::InvalidResponse(
                "integrity check RPC returned multiple summaries".to_owned(),
            ));
        }
        let row = rows
            .into_iter()
            .next()
            .ok_or(SupabaseRpcError::EmptyResult)?;
        row.validate_violation_count()?;
        Ok(IntegrityCheckSummary::from(row))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntegrityCheckResponse {
    checked_secret_count: u64,
    checked_secret_version_count: u64,
    checked_audit_event_count: u64,
    violation_count: u64,
    violation_summary: IntegrityCheckViolationSummary,
}

impl IntegrityCheckResponse {
    fn validate_violation_count(&self) -> Result<(), SupabaseRpcError> {
        // rpc_integrity_check defines violation_count as the sum of all 16
        // categories. A contradictory summary cannot establish that the check
        // completed; in particular, a zero total must not hide violations.
        let summary = &self.violation_summary;
        let total = [
            summary.current_version_invalid,
            summary.version_invalid,
            summary.retention_exceeded,
            summary.ciphertext_empty,
            summary.encrypted_data_key_empty,
            summary.nonce_length_invalid,
            summary.algorithm_invalid,
            summary.nonce_duplicate,
            summary.aad_keys_invalid,
            summary.aad_row_mismatch,
            summary.created_at_mismatch,
            summary.audit_action_invalid,
            summary.audit_result_invalid,
            summary.audit_metadata_not_object,
            summary.audit_metadata_forbidden_key,
            summary.audit_source_event_at_invalid,
        ]
        .into_iter()
        .try_fold(0u64, u64::checked_add);
        if total != Some(self.violation_count) {
            return Err(SupabaseRpcError::InvalidResponse(
                "integrity check RPC returned inconsistent violation counts".to_owned(),
            ));
        }
        Ok(())
    }
}

impl From<IntegrityCheckResponse> for IntegrityCheckSummary {
    fn from(response: IntegrityCheckResponse) -> Self {
        Self {
            checked_secret_count: response.checked_secret_count,
            checked_secret_version_count: response.checked_secret_version_count,
            checked_audit_event_count: response.checked_audit_event_count,
            violation_count: response.violation_count,
            violation_summary: response.violation_summary,
        }
    }
}

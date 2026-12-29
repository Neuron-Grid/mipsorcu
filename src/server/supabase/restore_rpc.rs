use std::collections::HashSet;

use serde::Serialize;

use crate::types::supabase::RestoreTestSampleRow;
use crate::{SecretId, SecretVersionId};

use super::response::ensure_success;
use super::{SupabaseClient, SupabaseRpcError};

impl SupabaseClient {
    pub async fn call_sample_restore_test(
        &self,
        limit: u32,
    ) -> Result<Vec<RestoreTestSampleRow>, SupabaseRpcError> {
        let params = SampleRestoreTestParams { p_limit: limit };
        let response = self.post_rpc("rpc_sample_restore_test", &params).await?;
        let rows: Vec<RestoreTestSampleRow> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        // The SQL query samples distinct current secret versions, at most `p_limit`.
        // Repeated identities would otherwise inflate the signed restore-success count.
        if rows.len() > limit as usize {
            return Err(SupabaseRpcError::InvalidResponse(
                "restore sample RPC returned more rows than requested".to_owned(),
            ));
        }
        let mut secret_ids = HashSet::with_capacity(rows.len());
        let mut version_ids = HashSet::with_capacity(rows.len());
        for row in &rows {
            // Isolated malformed row IDs are still handled by the existing row validator.
            if let Ok(id) = SecretId::parse(&row.secret_id)
                && !secret_ids.insert(id)
            {
                return Err(SupabaseRpcError::InvalidResponse(
                    "restore sample RPC returned a duplicate secret_id".to_owned(),
                ));
            }
            if let Ok(id) = SecretVersionId::parse(&row.id)
                && !version_ids.insert(id)
            {
                return Err(SupabaseRpcError::InvalidResponse(
                    "restore sample RPC returned a duplicate secret_version_id".to_owned(),
                ));
            }
        }
        Ok(rows)
    }
}

#[derive(Serialize)]
struct SampleRestoreTestParams {
    p_limit: u32,
}

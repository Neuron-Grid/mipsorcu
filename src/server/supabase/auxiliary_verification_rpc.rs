use super::{SupabaseClient, SupabaseRpcError, response::ensure_success};
use serde::de::DeserializeOwned;
use serde_json::json;

pub(super) async fn bounded_verification_json<T: DeserializeOwned>(
    response: reqwest::Response,
    max_bytes: usize,
) -> Result<T, SupabaseRpcError> {
    let mut response = ensure_success(response).await?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(SupabaseRpcError::Network)? {
        if chunk.len() > max_bytes - bytes.len() {
            return Err(SupabaseRpcError::InvalidResponse(
                "verification page exceeds byte limit".to_owned(),
            ));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| SupabaseRpcError::InvalidResponse("invalid verification page".to_owned()))
}

impl SupabaseClient {
    pub(crate) async fn key_rotation_retirement_snapshot<T: DeserializeOwned>(
        &self,
        old_version: u32,
        new_version: u32,
        id: &str,
    ) -> Result<T, SupabaseRpcError> {
        bounded_verification_json(
            self.post_rpc("rpc_key_rotation_retirement_snapshot", &json!({
                "p_old_key_version": old_version, "p_new_key_version": new_version, "p_completion_id": id
            })).await?, 8192
        ).await
    }

    pub(crate) async fn auxiliary_verification_summary<T: DeserializeOwned>(
        &self,
    ) -> Result<T, SupabaseRpcError> {
        bounded_verification_json(
            self.post_rpc("rpc_auxiliary_verification_summary", &json!({}))
                .await?,
            8192,
        )
        .await
    }
    pub(crate) async fn auxiliary_verification_sets<T: DeserializeOwned>(
        &self,
        start: u64,
        end: u64,
    ) -> Result<T, SupabaseRpcError> {
        bounded_verification_json(
            self.post_rpc(
                "rpc_auxiliary_verification_sets",
                &json!({"p_start_sequence_no":start,"p_end_sequence_no":end}),
            )
            .await?,
            512 * 1024,
        )
        .await
    }
    pub(crate) async fn auxiliary_verification_heads<T: DeserializeOwned>(
        &self,
        after: Option<&str>,
        limit: u32,
    ) -> Result<T, SupabaseRpcError> {
        bounded_verification_json(
            self.post_rpc(
                "rpc_auxiliary_verification_heads",
                &json!({"p_after_chain_id":after,"p_limit":limit}),
            )
            .await?,
            64 * 1024,
        )
        .await
    }
}

use std::collections::HashSet;

use serde::Deserialize;

use super::ledger_rpc::{AppendLedgerEntryResponse, validate_write_entry_receipt};
use crate::server::ledger_appender::{LedgerWriteEntry, PreparedLedgerAppend};
use crate::types::supabase::{
    LedgerEntryRpcParams, WriteSecretVersionOutcome, WriteSecretVersionParams,
};
use crate::{LedgerEntryType, SecretId, SecretVersion, SecretVersionId};

use super::response::ensure_success;
use super::{SupabaseClient, SupabaseRpcError};

impl SupabaseClient {
    pub async fn call_write_secret_version(
        &self,
        params: &WriteSecretVersionParams,
    ) -> Result<WriteSecretVersionOutcome, SupabaseRpcError> {
        if params
            .p_ledger_entries
            .iter()
            .any(|entry| entry.p_auxiliary_bundle.is_some())
        {
            return Err(SupabaseRpcError::InvalidResponse(
                "write requires prepared auxiliary entries".into(),
            ));
        }
        self.call_write_with_prepared(params, None).await
    }

    pub async fn call_prepared_write_secret_version(
        &self,
        params: &WriteSecretVersionParams,
        prepared: &[PreparedLedgerAppend],
    ) -> Result<WriteSecretVersionOutcome, SupabaseRpcError> {
        if prepared.is_empty()
            || prepared.len() != params.p_ledger_entries.len()
            || prepared
                .iter()
                .zip(&params.p_ledger_entries)
                .any(|(entry, params)| {
                    LedgerEntryRpcParams::from_write_entry(entry.into()) != *params
                })
            || prepared.iter().any(|entry| {
                entry.auxiliary_envelope().is_some() != prepared[0].auxiliary_envelope().is_some()
            })
        {
            return Err(SupabaseRpcError::InvalidResponse(
                "write prepared entries do not match request".into(),
            ));
        }
        self.call_write_with_prepared(params, Some(prepared)).await
    }

    async fn call_write_with_prepared(
        &self,
        params: &WriteSecretVersionParams,
        prepared: Option<&[PreparedLedgerAppend]>,
    ) -> Result<WriteSecretVersionOutcome, SupabaseRpcError> {
        let response = self.post_rpc("rpc_write_secret_version", params).await?;
        let rows: Vec<WriteSecretVersionResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        let mut rows = rows.into_iter();
        let mut row = rows.next().ok_or(SupabaseRpcError::EmptyResult)?;
        if rows.next().is_some() {
            return Err(SupabaseRpcError::InvalidResponse(
                "write RPC returned multiple rows".to_owned(),
            ));
        }
        let receipts = row.ledger_receipts.take();
        validate_write_ledger_receipts(prepared, receipts)?;
        let outcome = WriteSecretVersionOutcome::try_from(row)?;
        validate_write_response(params, &outcome)?;
        Ok(outcome)
    }
}

fn validate_write_ledger_receipts(
    prepared: Option<&[PreparedLedgerAppend]>,
    receipts: Option<Vec<AppendLedgerEntryResponse>>,
) -> Result<(), SupabaseRpcError> {
    let active = prepared.is_some_and(|entries| {
        entries
            .iter()
            .any(|entry| entry.auxiliary_envelope().is_some())
    });
    match (active, receipts, prepared) {
        (false, None, _) => Ok(()),
        (true, Some(receipts), Some(entries)) if receipts.len() == entries.len() => {
            for (entry, receipt) in entries.iter().zip(receipts) {
                validate_write_entry_receipt(LedgerWriteEntry::from(entry), receipt)?;
            }
            Ok(())
        }
        _ => Err(SupabaseRpcError::InvalidResponse(
            "write ledger receipts are incomplete or unexpected".into(),
        )),
    }
}

// The successful RPC returns the exact submitted version and the actual purges,
// which must correspond to the purge ledger entries signed for this request.
fn validate_write_response(
    params: &WriteSecretVersionParams,
    outcome: &WriteSecretVersionOutcome,
) -> Result<(), SupabaseRpcError> {
    let expected_id = SecretId::parse(&params.p_secret_id).map_err(|_| {
        SupabaseRpcError::InvalidResponse("write RPC request has invalid secret_id".to_owned())
    })?;
    let expected_version_id =
        SecretVersionId::parse(&params.p_secret_version_id).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "write RPC request has invalid secret_version_id".to_owned(),
            )
        })?;
    if outcome.secret_id() != &expected_id
        || outcome.secret_version_id() != &expected_version_id
        || outcome.version().get() != params.p_version
    {
        return Err(SupabaseRpcError::InvalidResponse(
            "write RPC returned a different secret version than requested".to_owned(),
        ));
    }

    let mut expected_purges = HashSet::new();
    let mismatch = || {
        SupabaseRpcError::InvalidResponse(
            "write RPC purge response does not match signed purge targets".to_owned(),
        )
    };
    for entry in &params.p_ledger_entries {
        if entry.p_entry_type == LedgerEntryType::SecretVersionPurged.as_str() {
            let id = entry
                .p_target_secret_version_id
                .as_deref()
                .ok_or_else(mismatch)
                .and_then(|id| SecretVersionId::parse(id).map_err(|_| mismatch()))?;
            if !expected_purges.insert(id) {
                return Err(mismatch());
            }
        }
    }
    // DELETE RETURNING does not guarantee row order. Removal permits any order
    // while rejecting invalid, unknown, duplicate and missing version IDs.
    for id in outcome.purged_version_ids() {
        let id = SecretVersionId::parse(id).map_err(|_| mismatch())?;
        if !expected_purges.remove(&id) {
            return Err(mismatch());
        }
    }
    if !expected_purges.is_empty() {
        return Err(mismatch());
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct WriteSecretVersionResponse {
    secret_id: String,
    secret_version_id: String,
    version: i32,
    purged_version_ids: Vec<String>,
    #[serde(default)]
    ledger_receipts: Option<Vec<AppendLedgerEntryResponse>>,
}

impl TryFrom<WriteSecretVersionResponse> for WriteSecretVersionOutcome {
    type Error = SupabaseRpcError;

    fn try_from(response: WriteSecretVersionResponse) -> Result<Self, Self::Error> {
        let version = u32::try_from(response.version)
            .ok()
            .and_then(|value| SecretVersion::new(value).ok())
            .ok_or_else(|| {
                SupabaseRpcError::InvalidResponse("write RPC returned invalid version".to_owned())
            })?;

        let secret_id = SecretId::parse(&response.secret_id).map_err(|_| {
            SupabaseRpcError::InvalidResponse("write RPC returned invalid secret_id".to_owned())
        })?;
        let secret_version_id =
            SecretVersionId::parse(&response.secret_version_id).map_err(|_| {
                SupabaseRpcError::InvalidResponse(
                    "write RPC returned invalid secret_version_id".to_owned(),
                )
            })?;

        Ok(Self::new(
            secret_id,
            secret_version_id,
            version,
            response.purged_version_ids,
        ))
    }
}

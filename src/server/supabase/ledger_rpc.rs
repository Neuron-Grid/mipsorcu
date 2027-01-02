use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::AuditEvent;
use crate::ledger::{
    AuxiliaryHeadRequest, LedgerChainHead, LedgerHash, LedgerSequenceNo, ObservedAuxiliarySnapshot,
    SignedLedgerEntry,
};
use crate::server::ledger_appender::{AuxiliaryAppendReceipt, LedgerWriteEntry};
use crate::types::supabase::{
    AppendLedgerEntryOutcome, LedgerAppendRpcFailure, LedgerEntryRpcParams,
};

use super::response::{ensure_success, response_contains_marker};
use super::{SupabaseClient, SupabaseRpcError};

const LEDGER_CHAIN_STATE_READ_COLUMNS: &str = "last_sequence_no,last_entry_hash";
const LEDGER_ENTRY_ID_CONFLICT_MARKER: &str = "ledger_entry_id_conflict";
const LEDGER_ENTRY_HASH_CONFLICT_MARKER: &str = "ledger_entry_hash_conflict";
const LEDGER_MONTHLY_DIGEST_DUPLICATE_MARKER: &str = "monthly_digest_already_exists";
const LEDGER_SEQUENCE_MISMATCH_MARKER: &str = "ledger_sequence_mismatch";
const LEDGER_PREVIOUS_HASH_MISMATCH_MARKER: &str = "ledger_previous_hash_mismatch";
const LEDGER_CHAIN_STATE_MISSING_MARKER: &str = "ledger_chain_state_missing";
const LEDGER_INVALID_RPC_INPUT_MARKER: &str = "invalid_rpc_input";
const LEDGER_PAYLOAD_SCHEMA_MARKERS: &[&str] = &[
    "ledger_payload_schema_violation",
    "ledger_entries_payload_valid",
    "ledger_payload_is_valid",
];

impl SupabaseClient {
    pub async fn call_append_ledger_entry<'a>(
        &self,
        entry: impl Into<LedgerWriteEntry<'a>>,
    ) -> Result<AppendLedgerEntryOutcome, SupabaseRpcError> {
        let entry = entry.into();
        let params = LedgerEntryRpcParams::from_write_entry(entry);
        let response = self.post_rpc("rpc_append_ledger_entry", &params).await?;
        let rows: Vec<AppendLedgerEntryResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        validate_single_append_receipt(entry, rows)
    }

    pub async fn call_append_audit_event_with_ledger<'a>(
        &self,
        event: &AuditEvent,
        entry: impl Into<LedgerWriteEntry<'a>>,
    ) -> Result<AppendLedgerEntryOutcome, SupabaseRpcError> {
        let entry = entry.into();
        let params = AppendAuditEventWithLedgerParams::from_event_and_entry(event, entry);
        let response = self
            .post_rpc("rpc_append_audit_event_with_ledger", &params)
            .await?;
        let rows: Vec<AppendLedgerEntryResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        validate_single_append_receipt(entry, rows)
    }

    // A reconciliation uses only the already observed chain head. No
    // retry/re-signing is permitted after an ambiguous mutation response.
    pub(crate) async fn call_scheduler_reconcile<'a>(
        &self,
        event: &AuditEvent,
        entry: impl Into<LedgerWriteEntry<'a>>,
    ) -> Result<AppendLedgerEntryOutcome, SupabaseRpcError> {
        let entry = entry.into();
        let params = AppendAuditEventWithLedgerParams::from_event_and_entry(event, entry);
        let response = self
            .post_rpc("rpc_scheduler_reconcile_verified", &params)
            .await?;
        let rows: Vec<AppendLedgerEntryResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;
        let outcome = validate_single_append_receipt(entry, rows)?;
        if outcome.replayed() {
            return Err(SupabaseRpcError::InvalidResponse(
                "scheduler settlement receipt replay refused".into(),
            ));
        }
        Ok(outcome)
    }

    pub async fn fetch_auxiliary_ledger_head_snapshot(
        &self,
        request: &AuxiliaryHeadRequest,
        expected_activation_digest: LedgerHash,
    ) -> Result<ObservedAuxiliarySnapshot, SupabaseRpcError> {
        let response = self
            .post_rpc("rpc_auxiliary_ledger_head_snapshot", &request.rpc_params())
            .await?;
        let mut response = ensure_success(response).await?;
        let mut bytes = Vec::new();
        const MAX_BYTES: usize = 8192;
        while let Some(chunk) = response.chunk().await.map_err(SupabaseRpcError::Network)? {
            if chunk.len() > MAX_BYTES - bytes.len() {
                return Err(SupabaseRpcError::InvalidResponse(
                    "auxiliary head snapshot too large".into(),
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        request
            .decode_response(&bytes, Some(expected_activation_digest))
            .map_err(|_| {
                SupabaseRpcError::InvalidResponse("invalid auxiliary head snapshot".into())
            })
    }

    pub async fn fetch_ledger_chain_head(&self) -> Result<LedgerChainHead, SupabaseRpcError> {
        let url = format!(
            "{}/rest/v1/ledger_chain_state?select={LEDGER_CHAIN_STATE_READ_COLUMNS}&chain_id=eq.global&limit=1",
            self.base_url
        );
        let response = self
            .http_client
            .get(&url)
            .header("apikey", &self.service_role_key)
            .bearer_auth(&self.service_role_key)
            .send()
            .await
            .map_err(SupabaseRpcError::Network)?;

        let rows: Vec<LedgerChainStateResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        rows.into_iter()
            .next()
            .ok_or(SupabaseRpcError::EmptyResult)
            .and_then(LedgerChainHead::try_from)
    }
}

// Both append RPCs return one row from rpc_append_ledger_entry, including
// replay. A matching first row cannot establish an unambiguous receipt.
fn validate_single_append_receipt(
    entry: LedgerWriteEntry<'_>,
    rows: Vec<AppendLedgerEntryResponse>,
) -> Result<AppendLedgerEntryOutcome, SupabaseRpcError> {
    let mut rows = rows.into_iter();
    let row = rows.next().ok_or(SupabaseRpcError::EmptyResult)?;
    if rows.next().is_some() {
        return Err(SupabaseRpcError::InvalidResponse(
            "ledger RPC receipt returned multiple rows".to_owned(),
        ));
    }
    validate_write_entry_receipt(entry, row)
}

pub(super) fn validate_write_entry_receipt(
    entry: LedgerWriteEntry<'_>,
    row: AppendLedgerEntryResponse,
) -> Result<AppendLedgerEntryOutcome, SupabaseRpcError> {
    let auxiliary = row.auxiliary_receipt.clone();
    let outcome = validate_append_receipt(entry.entry(), AppendLedgerEntryOutcome::try_from(row)?)?;
    entry
        .validate_auxiliary_receipt(auxiliary.as_ref())
        .map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "ledger RPC returned inconsistent auxiliary receipt".to_owned(),
            )
        })?;
    Ok(outcome)
}

/// The legacy outcome-only RPCs have no global receipt in inactive mode.
/// Active mode must supply the complete global and auxiliary receipt.
pub(super) fn validate_optional_write_entry_receipt(
    entry: LedgerWriteEntry<'_>,
    row: Option<AppendLedgerEntryResponse>,
) -> Result<(), SupabaseRpcError> {
    match (entry.auxiliary_envelope().is_some(), row) {
        (true, Some(row)) => validate_write_entry_receipt(entry, row).map(|_| ()),
        (false, None) => Ok(()),
        _ => Err(SupabaseRpcError::InvalidResponse(
            "ledger RPC returned inconsistent optional receipt".to_owned(),
        )),
    }
}

// The SQL RPC binds a successful insert/replay to the submitted entry.
// A fresh append returns that entry as the head. Only an exact replay may
// return a later head; a head at the entry sequence must have its hash.
pub(crate) fn validate_append_receipt(
    entry: &SignedLedgerEntry,
    outcome: AppendLedgerEntryOutcome,
) -> Result<AppendLedgerEntryOutcome, SupabaseRpcError> {
    if outcome.ledger_entry_id() != entry.ledger_entry_id()
        || outcome.sequence_no() != entry.sequence_no()
        || outcome.entry_hash() != entry.entry_hash()
    {
        return Err(SupabaseRpcError::InvalidResponse(
            "ledger RPC receipt does not match submitted entry".to_owned(),
        ));
    }

    let head = outcome.chain_head();
    let sequence = entry.sequence_no().get();
    let head_sequence = head.last_sequence_no();
    if head_sequence < sequence
        || (head_sequence != sequence && !outcome.replayed())
        || (head_sequence == sequence && head.last_entry_hash() != entry.entry_hash())
    {
        return Err(SupabaseRpcError::InvalidResponse(
            "ledger RPC receipt has inconsistent chain head".to_owned(),
        ));
    }
    Ok(outcome)
}

#[derive(Serialize)]
struct AppendAuditEventWithLedgerParams {
    p_audit_event_id: String,
    p_request_id: String,
    p_actor_user_id: Option<String>,
    p_actor_device_id: Option<String>,
    p_action: String,
    p_target_secret_id: Option<String>,
    p_result: String,
    p_key_version: Option<u32>,
    p_metadata_json: Value,
    p_ledger_entry_id: String,
    p_sequence_no: u64,
    p_entry_type: String,
    p_source_event_at: String,
    p_source_event_id: Option<String>,
    p_target_secret_version_id: Option<String>,
    p_error_code: Option<String>,
    p_payload: Value,
    p_canonicalization_version: u8,
    p_previous_entry_hash: String,
    p_entry_hash: String,
    p_hash_algorithm: String,
    p_signature: String,
    p_signature_algorithm: String,
    p_signature_key_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    p_auxiliary_bundle: Option<Value>,
}

impl AppendAuditEventWithLedgerParams {
    fn from_event_and_entry(event: &AuditEvent, entry: LedgerWriteEntry<'_>) -> Self {
        let ledger_entry = LedgerEntryRpcParams::from_write_entry(entry);

        Self {
            p_audit_event_id: event.audit_event_id().as_canonical_string(),
            p_request_id: event.request_id().as_canonical_string(),
            p_actor_user_id: event.actor_user_id().map(|u| u.as_canonical_string()),
            p_actor_device_id: event.actor_device_id().map(|d| d.as_str().to_owned()),
            p_action: event.action().as_str().to_owned(),
            p_target_secret_id: event.target_secret_id().map(|s| s.as_canonical_string()),
            p_result: event.result().as_str().to_owned(),
            p_key_version: event.key_version().map(|kv| kv.get()),
            p_metadata_json: event.metadata_json().as_value().clone(),
            p_ledger_entry_id: ledger_entry.p_ledger_entry_id,
            p_sequence_no: ledger_entry.p_sequence_no,
            p_entry_type: ledger_entry.p_entry_type,
            p_source_event_at: ledger_entry.p_source_event_at,
            p_source_event_id: ledger_entry.p_source_event_id,
            p_target_secret_version_id: ledger_entry.p_target_secret_version_id,
            p_error_code: ledger_entry.p_error_code,
            p_payload: ledger_entry.p_payload,
            p_canonicalization_version: ledger_entry.p_canonicalization_version,
            p_previous_entry_hash: ledger_entry.p_previous_entry_hash,
            p_entry_hash: ledger_entry.p_entry_hash,
            p_hash_algorithm: ledger_entry.p_hash_algorithm,
            p_signature: ledger_entry.p_signature,
            p_signature_algorithm: ledger_entry.p_signature_algorithm,
            p_signature_key_version: ledger_entry.p_signature_key_version,
            p_auxiliary_bundle: ledger_entry.p_auxiliary_bundle,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AppendLedgerEntryResponse {
    ledger_entry_id: String,
    sequence_no: i64,
    entry_hash: String,
    chain_last_sequence_no: i64,
    chain_last_entry_hash: String,
    replayed: bool,
    #[serde(default)]
    auxiliary_receipt: Option<AuxiliaryAppendReceipt>,
}

impl TryFrom<AppendLedgerEntryResponse> for AppendLedgerEntryOutcome {
    type Error = SupabaseRpcError;

    fn try_from(response: AppendLedgerEntryResponse) -> Result<Self, Self::Error> {
        let ledger_entry_id =
            crate::LedgerEntryId::parse(&response.ledger_entry_id).map_err(|_| {
                SupabaseRpcError::InvalidResponse(
                    "ledger RPC returned invalid ledger_entry_id".to_owned(),
                )
            })?;
        let sequence_no = LedgerSequenceNo::from_i64(response.sequence_no).map_err(|_| {
            SupabaseRpcError::InvalidResponse("ledger RPC returned invalid sequence_no".to_owned())
        })?;
        let entry_hash = LedgerHash::from_bytea_hex(&response.entry_hash).map_err(|_| {
            SupabaseRpcError::InvalidResponse("ledger RPC returned invalid entry_hash".to_owned())
        })?;
        let chain_last_entry_hash = LedgerHash::from_bytea_hex(&response.chain_last_entry_hash)
            .map_err(|_| {
                SupabaseRpcError::InvalidResponse(
                    "ledger RPC returned invalid chain_last_entry_hash".to_owned(),
                )
            })?;
        let chain_head =
            LedgerChainHead::from_i64(response.chain_last_sequence_no, chain_last_entry_hash)
                .map_err(|_| {
                    SupabaseRpcError::InvalidResponse(
                        "ledger RPC returned invalid chain_last_sequence_no".to_owned(),
                    )
                })?;

        Ok(Self::new(
            ledger_entry_id,
            sequence_no,
            entry_hash,
            chain_head,
            response.replayed,
        ))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerChainStateResponse {
    last_sequence_no: i64,
    last_entry_hash: String,
}

impl TryFrom<LedgerChainStateResponse> for LedgerChainHead {
    type Error = SupabaseRpcError;

    fn try_from(response: LedgerChainStateResponse) -> Result<Self, Self::Error> {
        let last_entry_hash =
            LedgerHash::from_bytea_hex(&response.last_entry_hash).map_err(|_| {
                SupabaseRpcError::InvalidResponse(
                    "ledger chain state returned invalid last_entry_hash".to_owned(),
                )
            })?;

        LedgerChainHead::from_i64(response.last_sequence_no, last_entry_hash).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "ledger chain state returned invalid last_sequence_no".to_owned(),
            )
        })
    }
}

pub fn classify_append_ledger_error(error: &SupabaseRpcError) -> LedgerAppendRpcFailure {
    let SupabaseRpcError::NonSuccessStatus { body, .. } = error else {
        return LedgerAppendRpcFailure::AppendFailed;
    };

    if response_contains_marker(body, LEDGER_ENTRY_ID_CONFLICT_MARKER) {
        LedgerAppendRpcFailure::EntryIdConflict
    } else if response_contains_marker(body, LEDGER_ENTRY_HASH_CONFLICT_MARKER) {
        LedgerAppendRpcFailure::EntryHashConflict
    } else if response_contains_marker(body, LEDGER_MONTHLY_DIGEST_DUPLICATE_MARKER) {
        LedgerAppendRpcFailure::MonthlyDigestDuplicate
    } else if response_contains_marker(body, LEDGER_SEQUENCE_MISMATCH_MARKER) {
        LedgerAppendRpcFailure::SequenceMismatch
    } else if response_contains_marker(body, LEDGER_PREVIOUS_HASH_MISMATCH_MARKER) {
        LedgerAppendRpcFailure::PreviousHashMismatch
    } else if LEDGER_PAYLOAD_SCHEMA_MARKERS
        .iter()
        .any(|marker| response_contains_marker(body, marker))
    {
        LedgerAppendRpcFailure::PayloadSchemaViolation
    } else if response_contains_marker(body, LEDGER_CHAIN_STATE_MISSING_MARKER) {
        LedgerAppendRpcFailure::ChainStateMissing
    } else if response_contains_marker(body, LEDGER_INVALID_RPC_INPUT_MARKER) {
        LedgerAppendRpcFailure::InvalidRpcInput
    } else {
        LedgerAppendRpcFailure::AppendFailed
    }
}

#[cfg(test)]
mod auxiliary_scheduler_tests {
    use super::*;
    use crate::audit::{AuditAction, AuditMetadata, AuditResult, RequestId};
    use crate::ledger::{
        AuxiliaryActivation, LedgerEntryId, LedgerEntryType, LedgerPayload, LedgerResult,
        LedgerSignatureKeyVersion, LedgerSigningKey,
    };
    use crate::server::ledger_appender::{
        AuxiliaryRuntimePin, LedgerAppendDraft, LedgerAppendDraftParts, LedgerAppender,
        auxiliary_head_request,
    };
    use serde_json::json;
    use std::sync::Arc;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};
    use zeroize::Zeroize;

    #[tokio::test]
    async fn active_scheduler_reconciliation_preserves_independently_observed_head_and_receipt() {
        let key = || {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).unwrap();
            let key = LedgerSigningKey::from_secret_key_bytes(
                LedgerSignatureKeyVersion::new(1).unwrap(),
                &seed,
            )
            .unwrap();
            seed.zeroize();
            key
        };
        let activation_key = key();
        let prior = LedgerChainHead::genesis();
        let activation = AuxiliaryActivation::sign(prior, &activation_key).unwrap();
        let digest = activation.digest().unwrap();
        let head_hash = LedgerHash::from_hex(&"11".repeat(32)).unwrap();
        let head = LedgerChainHead::new(1, head_hash).unwrap();
        let pin = AuxiliaryRuntimePin {
            activation_digest: digest,
            activation_prior_head: prior,
            activation_key: activation_key.verification_key(),
        };
        let payload = json!({"job_name":"monthly_hash_chain_verify","scheduled_at":"2027-01-01T02:00:00Z","scheduler_owner_id":"11111111-1111-4111-8111-111111111111","scheduler_generation":1,"target_sequence_no":1,"start_audit_event_id":"22222222-2222-4222-8222-222222222222","completion_ack_binding":"a".repeat(64),"reconciled_entry_hash":head_hash.to_hex()});
        let event = AuditEvent::build_with_current_source_event_at(
            RequestId::generate().unwrap(),
            None,
            None,
            AuditAction::SchedulerJobReconciled,
            None,
            AuditResult::Success,
            None,
            AuditMetadata::new(payload.clone()).unwrap(),
        )
        .unwrap();
        let draft = LedgerAppendDraft::new(LedgerAppendDraftParts {
            ledger_entry_id: LedgerEntryId::generate().unwrap(),
            entry_type: LedgerEntryType::SchedulerJobReconciled,
            source_event_at: event.source_event_at().unwrap(),
            request_id: event.request_id().clone(),
            source_event_id: Some(event.audit_event_id().clone()),
            target_secret_id: None,
            target_secret_version_id: None,
            actor_user_id: None,
            actor_device_id: None,
            result: LedgerResult::Success,
            error_code: None,
            payload: LedgerPayload::new(LedgerEntryType::SchedulerJobReconciled, payload).unwrap(),
        })
        .unwrap();
        let scope = auxiliary_head_request(std::slice::from_ref(&draft))
            .unwrap()
            .rpc_params();
        for case in 0..5 {
            let mock = MockServer::start().await;
            let observed = if case == 4 { 2 } else { 1 };
            Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_auxiliary_ledger_head_snapshot"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"global_head":{"last_sequence_no":observed,"last_entry_hash":if case==4 {"22".repeat(32)}else{head_hash.to_hex()}},"requested_chains":scope["p_chain_ids"],"activation":{"schema":"mipsorcu.ledger.auxiliary.activation.v1","prior_global_sequence_no":0,"prior_global_entry_hash":"0".repeat(64),"signature_key_version":1,"activation_digest":digest.to_hex(),"signature":activation.signature().to_lower_hex()},"heads":[{"chain_type":"audit","chain_id":"audit","last_sequence_no":1,"last_global_entry_hash":head_hash.to_hex()}]}))).mount(&mock).await;
            Mock::given(method("POST")).and(path("/rest/v1/rpc/rpc_scheduler_reconcile_verified")).respond_with(move |request:&Request|{
                let body:Value=request.body_json().unwrap();assert_eq!(body["p_sequence_no"],2);assert_eq!(body["p_previous_entry_hash"],head_hash.to_bytea_hex());
                let envelope=&body["p_auxiliary_bundle"];let bundle=&envelope["bundle"];
                assert_eq!(bundle["chain_links"][0]["chain_sequence_no"],2);assert_eq!(bundle["chain_links"][0]["chain_previous_entry_hash"],head_hash.to_hex());
                let mut aux=json!({"activation_digest":bundle["activation_digest"],"global_ledger_entry_id":bundle["global_ledger_entry_id"],"global_sequence_no":bundle["global_sequence_no"],"global_entry_hash":bundle["global_entry_hash"],"bundle_digest":envelope["bundle_digest"],"signature":bundle["signature"],"link_count":1,"chain_links":bundle["chain_links"]});
                if case==1{aux=Value::Null;}else if case==2{aux["global_sequence_no"]=json!(3);}
                ResponseTemplate::new(200).set_body_json(json!([{"ledger_entry_id":body["p_ledger_entry_id"],"sequence_no":body["p_sequence_no"],"entry_hash":body["p_entry_hash"],"chain_last_sequence_no":body["p_sequence_no"],"chain_last_entry_hash":body["p_entry_hash"],"replayed":case==3,"auxiliary_receipt":aux}]))
            }).mount(&mock).await;
            let client = Arc::new(SupabaseClient::new(
                reqwest::Client::new(),
                mock.uri(),
                "service-role-secret",
                "publishable-key-secret",
            ));
            let appender =
                LedgerAppender::new(client.clone(), key()).with_auxiliary_pin(pin.clone());
            let prepared = appender
                .prepare_entries_for_write_from_head(std::slice::from_ref(&draft), head)
                .await;
            if case == 4 {
                assert!(prepared.is_err());
                assert_eq!(mock.received_requests().await.unwrap().len(), 1);
                continue;
            }
            let prepared = prepared.unwrap();
            let result = client.call_scheduler_reconcile(&event, &prepared[0]).await;
            assert_eq!(result.is_ok(), case == 0, "scheduler case {case}");
            assert_eq!(mock.received_requests().await.unwrap().len(), 2);
        }
    }
}

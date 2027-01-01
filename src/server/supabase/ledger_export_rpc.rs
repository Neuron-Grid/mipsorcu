use std::collections::{BTreeMap, btree_map::Entry};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::{AuditEventId, RequestId};
use crate::ledger::{
    LedgerEntryId, LedgerError, LedgerHash, LedgerPayload, LedgerResult, LedgerSequenceNo,
    LedgerSignature, LedgerSignatureKeyVersion, LedgerTargetSecretVersionId, LedgerVerifyingKey,
    SignedLedgerEntry, SignedLedgerEntryParts,
};
use crate::types::{DeviceId, OwnerUserId, SecretId, SourceEventAt};

use super::response::ensure_success;
use super::{SupabaseClient, SupabaseRpcError};

const LEDGER_EXPORT_INVALID_RPC_INPUT_MARKER: &str = "invalid_rpc_input";

impl SupabaseClient {
    pub async fn export_ledger_verification_materials(
        &self,
        start_sequence_no: LedgerSequenceNo,
        end_sequence_no: LedgerSequenceNo,
    ) -> Result<Vec<LedgerVerificationMaterialRow>, SupabaseRpcError> {
        let params = ExportLedgerVerificationMaterialsParams::from_range(
            start_sequence_no,
            end_sequence_no,
        )?;
        let response = self
            .post_rpc("rpc_export_ledger_verification_materials", &params)
            .await?;
        let rows: Vec<LedgerVerificationMaterialResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        restore_export_rows(rows)
    }

    pub(crate) async fn export_bounded_ledger_verification_materials(
        &self,
        start: LedgerSequenceNo,
        end: LedgerSequenceNo,
    ) -> Result<Vec<LedgerVerificationMaterialRow>, SupabaseRpcError> {
        let params = ExportLedgerVerificationMaterialsParams::from_range(start, end)?;
        let response = self
            .post_rpc("rpc_export_ledger_verification_materials", &params)
            .await?;
        let rows: Vec<LedgerVerificationMaterialResponse> =
            super::auxiliary_verification_rpc::bounded_verification_json(response, 4 * 1024 * 1024)
                .await?;
        restore_export_rows(rows)
    }
}

fn restore_export_rows(
    rows: Vec<LedgerVerificationMaterialResponse>,
) -> Result<Vec<LedgerVerificationMaterialRow>, SupabaseRpcError> {
    let rows: Vec<_> = rows
        .into_iter()
        .map(LedgerVerificationMaterialRow::try_from)
        .collect::<Result<_, _>>()?;
    validate_repeated_key_material(&rows)?;
    Ok(rows)
}

/// The export RPC joins one immutable key registry row by signature key version.
/// Every occurrence of a version in one response must therefore agree on its
/// key material, including absence. Do not let downstream deduplication hide
/// contradictions in another row.
fn validate_repeated_key_material(
    rows: &[LedgerVerificationMaterialRow],
) -> Result<(), SupabaseRpcError> {
    let mut by_version = BTreeMap::new();
    for row in rows {
        match by_version.entry(row.signature_key_version) {
            Entry::Vacant(entry) => {
                entry.insert(row);
            }
            Entry::Occupied(entry) => {
                let previous = entry.get();
                if previous.pk_key_version != row.pk_key_version
                    || previous.pk_algorithm != row.pk_algorithm
                    || previous.pk_status != row.pk_status
                    || !same_public_key_material(
                        previous.pk_public_key.as_deref(),
                        row.pk_public_key.as_deref(),
                    )
                {
                    return Err(SupabaseRpcError::InvalidResponse(
                        "export ledger verification materials RPC returned conflicting key material for signature_key_version"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn same_public_key_material(left: Option<&str>, right: Option<&str>) -> bool {
    if left == right {
        return true;
    }
    // Equivalent bytea hex spellings denote the same key bytes. Keep existing
    // per-row restoration/error handling for identical projections.
    match (left, right) {
        (Some(left), Some(right)) => match (decode_bytea_hex(left), decode_bytea_hex(right)) {
            (Ok(left), Ok(right)) => left == right,
            _ => false,
        },
        _ => false,
    }
}

#[derive(Serialize)]
struct ExportLedgerVerificationMaterialsParams {
    p_start_sequence_no: i64,
    p_end_sequence_no: i64,
}

impl ExportLedgerVerificationMaterialsParams {
    fn from_range(
        start_sequence_no: LedgerSequenceNo,
        end_sequence_no: LedgerSequenceNo,
    ) -> Result<Self, SupabaseRpcError> {
        Ok(Self {
            p_start_sequence_no: sequence_to_i64(start_sequence_no, "start_sequence_no")?,
            p_end_sequence_no: sequence_to_i64(end_sequence_no, "end_sequence_no")?,
        })
    }
}

fn sequence_to_i64(value: LedgerSequenceNo, field: &'static str) -> Result<i64, SupabaseRpcError> {
    value.as_i64().map_err(|_| {
        SupabaseRpcError::InvalidResponse(format!(
            "export ledger verification materials request {field} is outside i64 range"
        ))
    })
}

// DTO
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerVerificationMaterialRow {
    pub ledger_entry_id: LedgerEntryId,
    pub sequence_no: LedgerSequenceNo,
    pub entry_hash: LedgerHash,
    pub previous_entry_hash: LedgerHash,
    pub signature: LedgerSignature,
    pub signature_key_version: LedgerSignatureKeyVersion,
    pub entry_type: String,
    pub source_event_at: String,
    pub request_id: String,
    pub source_event_id: Option<String>,
    pub target_secret_id: Option<String>,
    pub target_secret_version_id: Option<String>,
    pub actor_user_id: Option<String>,
    pub actor_device_id: Option<String>,
    pub result: String,
    pub error_code: Option<String>,
    pub payload: Value,
    pub canonicalization_version: i32,
    pub hash_algorithm: String,
    pub signature_algorithm: String,
    pub pk_key_version: Option<i32>,
    pub pk_public_key: Option<String>,
    pub pk_algorithm: Option<String>,
    pub pk_status: Option<String>,
}

impl LedgerVerificationMaterialRow {
    pub fn try_restore_verifying_key(&self) -> Result<Option<LedgerVerifyingKey>, LedgerError> {
        let pk_key_version = match self.pk_key_version {
            Some(v) => v,
            None => return Ok(None),
        };

        let pk_public_key = match &self.pk_public_key {
            Some(k) => k,
            None => return Ok(None),
        };

        let pk_algorithm = match &self.pk_algorithm {
            Some(a) => a.as_str(),
            None => {
                return Err(LedgerError::InvalidVerificationKey);
            }
        };

        let pk_status = match &self.pk_status {
            Some(s) => s.as_str(),
            None => {
                return Err(LedgerError::InvalidVerificationKey);
            }
        };

        // Reject non-ed25519 algorithm.
        if pk_algorithm != "ed25519" {
            return Err(LedgerError::InvalidVerificationKey);
        }

        // Accept lifecycle registry states. `retired` still verifies old signatures.
        if pk_status != "created" && pk_status != "active" && pk_status != "retired" {
            return Err(LedgerError::InvalidVerificationKey);
        }

        // key_version must match.
        let key_version_raw =
            u32::try_from(pk_key_version).map_err(|_| LedgerError::InvalidPositiveInteger {
                field: "signature_key_version",
            })?;
        let key_version = LedgerSignatureKeyVersion::new(key_version_raw)?;
        if key_version != self.signature_key_version {
            return Err(LedgerError::SignatureKeyVersionMismatch {
                expected: self.signature_key_version.get(),
                actual: key_version.get(),
            });
        }

        let public_key_bytes =
            decode_bytea_hex(pk_public_key).map_err(|_| LedgerError::InvalidVerificationKey)?;

        LedgerVerifyingKey::from_public_key_bytes(key_version, &public_key_bytes).map(Some)
    }

    pub fn try_restore_signed_ledger_entry(&self) -> Result<SignedLedgerEntry, LedgerError> {
        let entry_type = crate::ledger::LedgerEntryType::parse(&self.entry_type).map_err(|_| {
            LedgerError::UnknownEntryType {
                value: self.entry_type.clone(),
            }
        })?;
        let source_event_at = SourceEventAt::parse(&self.source_event_at)
            .map_err(|_| LedgerError::SerializationFailed("invalid source_event_at".to_owned()))?;
        let request_id =
            RequestId::parse(&self.request_id).map_err(|_| LedgerError::InvalidUuid {
                field: "request_id",
            })?;
        let source_event_id = parse_optional_audit_event_id(self.source_event_id.as_deref())?;
        let target_secret_id = parse_optional_secret_id(self.target_secret_id.as_deref())?;
        let target_secret_version_id =
            parse_optional_target_secret_version_id(self.target_secret_version_id.as_deref())?;
        let actor_user_id = parse_optional_owner_user_id(self.actor_user_id.as_deref())?;
        let actor_device_id = parse_optional_device_id(self.actor_device_id.as_deref())?;
        let result = LedgerResult::parse(&self.result)?;
        let payload = LedgerPayload::new(entry_type, self.payload.clone())?;

        let parts = SignedLedgerEntryParts {
            ledger_entry_id: self.ledger_entry_id.clone(),
            sequence_no: self.sequence_no,
            entry_type,
            source_event_at,
            request_id,
            source_event_id,
            target_secret_id,
            target_secret_version_id,
            actor_user_id,
            actor_device_id,
            result,
            error_code: self.error_code.clone(),
            payload,
            previous_entry_hash: self.previous_entry_hash,
            entry_hash: self.entry_hash,
            signature: self.signature,
            signature_key_version: self.signature_key_version,
        };

        SignedLedgerEntry::from_stored_parts(parts)
    }
}

fn parse_optional_audit_event_id(value: Option<&str>) -> Result<Option<AuditEventId>, LedgerError> {
    value
        .map(|raw| {
            AuditEventId::parse(raw).map_err(|_| LedgerError::InvalidUuid {
                field: "source_event_id",
            })
        })
        .transpose()
}

fn parse_optional_secret_id(value: Option<&str>) -> Result<Option<SecretId>, LedgerError> {
    value
        .map(|raw| {
            SecretId::parse(raw).map_err(|_| LedgerError::InvalidUuid {
                field: "target_secret_id",
            })
        })
        .transpose()
}

fn parse_optional_target_secret_version_id(
    value: Option<&str>,
) -> Result<Option<LedgerTargetSecretVersionId>, LedgerError> {
    value
        .map(|raw| {
            LedgerTargetSecretVersionId::parse(raw).map_err(|_| LedgerError::InvalidUuid {
                field: "target_secret_version_id",
            })
        })
        .transpose()
}

fn parse_optional_owner_user_id(value: Option<&str>) -> Result<Option<OwnerUserId>, LedgerError> {
    value
        .map(|raw| {
            OwnerUserId::parse(raw).map_err(|_| LedgerError::InvalidUuid {
                field: "actor_user_id",
            })
        })
        .transpose()
}

fn parse_optional_device_id(value: Option<&str>) -> Result<Option<DeviceId>, LedgerError> {
    value
        .map(|raw| DeviceId::new(raw).map_err(|_| LedgerError::InvalidActorDeviceId))
        .transpose()
}

// ---- Internal response deserialization ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerVerificationMaterialResponse {
    ledger_entry_id: String,
    sequence_no: i64,
    entry_hash: Option<String>,
    previous_entry_hash: Option<String>,
    signature: Option<String>,
    signature_key_version: Option<i32>,
    entry_type: Option<String>,
    source_event_at: Option<String>,
    request_id: Option<String>,
    source_event_id: Option<String>,
    target_secret_id: Option<String>,
    target_secret_version_id: Option<String>,
    actor_user_id: Option<String>,
    actor_device_id: Option<String>,
    result: Option<String>,
    error_code: Option<String>,
    payload: Option<Value>,
    canonicalization_version: Option<i32>,
    hash_algorithm: Option<String>,
    signature_algorithm: Option<String>,
    pk_key_version: Option<i32>,
    pk_public_key: Option<String>,
    pk_algorithm: Option<String>,
    pk_status: Option<String>,
    #[expect(
        dead_code,
        reason = "fields exist for serde(deny_unknown_fields) validation"
    )]
    pk_created_at: Option<String>,
    #[expect(
        dead_code,
        reason = "fields exist for serde(deny_unknown_fields) validation"
    )]
    pk_activated_at: Option<String>,
    #[expect(
        dead_code,
        reason = "fields exist for serde(deny_unknown_fields) validation"
    )]
    pk_retired_at: Option<String>,
}

/// `export ledger verification materials` RPC レスポンスの必須フィールド欠落エラー。
fn null_field_error(field: &str) -> SupabaseRpcError {
    SupabaseRpcError::InvalidResponse(format!(
        "export ledger verification materials RPC returned null {field}"
    ))
}

/// `export ledger verification materials` RPC レスポンスの値不正エラー。
fn invalid_field_error(field: &str) -> SupabaseRpcError {
    SupabaseRpcError::InvalidResponse(format!(
        "export ledger verification materials RPC returned invalid {field}"
    ))
}

/// null 不可フィールドの presence を検証する。
fn require<T>(value: Option<T>, field: &str) -> Result<T, SupabaseRpcError> {
    value.ok_or_else(|| null_field_error(field))
}

/// null 不可な bytea hex フィールドを `LedgerHash` にデコードする。
fn parse_required_hash(raw: Option<String>, field: &str) -> Result<LedgerHash, SupabaseRpcError> {
    let raw = require(raw, field)?;
    LedgerHash::from_bytea_hex(&raw).map_err(|_| invalid_field_error(field))
}

/// 公開鍵フィールドの整合性（pk_public_key があれば pk_key_version も必須）を検証する。
fn validate_public_key_consistency(
    response: &LedgerVerificationMaterialResponse,
) -> Result<(), SupabaseRpcError> {
    if response.pk_public_key.is_some() && response.pk_key_version.is_none() {
        return Err(SupabaseRpcError::InvalidResponse(
            "export ledger verification materials RPC returned pk_public_key without pk_key_version"
                .to_owned(),
        ));
    }
    Ok(())
}

impl TryFrom<LedgerVerificationMaterialResponse> for LedgerVerificationMaterialRow {
    type Error = SupabaseRpcError;

    fn try_from(response: LedgerVerificationMaterialResponse) -> Result<Self, Self::Error> {
        validate_public_key_consistency(&response)?;

        let ledger_entry_id = LedgerEntryId::parse(&response.ledger_entry_id)
            .map_err(|_| invalid_field_error("ledger_entry_id"))?;
        let sequence_no = LedgerSequenceNo::from_i64(response.sequence_no)
            .map_err(|_| invalid_field_error("sequence_no"))?;

        let entry_hash = parse_required_hash(response.entry_hash, "entry_hash")?;
        let previous_entry_hash =
            parse_required_hash(response.previous_entry_hash, "previous_entry_hash")?;

        let signature_raw = require(response.signature, "signature")?;
        let signature = LedgerSignature::from_bytea_hex(&signature_raw)
            .map_err(|_| invalid_field_error("signature"))?;

        let signature_key_version_raw =
            require(response.signature_key_version, "signature_key_version")?;
        let signature_key_version_raw = u32::try_from(signature_key_version_raw)
            .map_err(|_| invalid_field_error("signature_key_version"))?;
        let signature_key_version = LedgerSignatureKeyVersion::new(signature_key_version_raw)
            .map_err(|_| invalid_field_error("signature_key_version"))?;

        let entry_type = require(response.entry_type, "entry_type")?;
        let source_event_at = require(response.source_event_at, "source_event_at")?;
        let request_id = require(response.request_id, "request_id")?;
        let result = require(response.result, "result")?;
        let payload = require(response.payload, "payload")?;
        let canonicalization_version = require(
            response.canonicalization_version,
            "canonicalization_version",
        )?;
        let hash_algorithm = require(response.hash_algorithm, "hash_algorithm")?;
        let signature_algorithm = require(response.signature_algorithm, "signature_algorithm")?;

        Ok(Self {
            ledger_entry_id,
            sequence_no,
            entry_hash,
            previous_entry_hash,
            signature,
            signature_key_version,
            entry_type,
            source_event_at,
            request_id,
            source_event_id: response.source_event_id,
            target_secret_id: response.target_secret_id,
            target_secret_version_id: response.target_secret_version_id,
            actor_user_id: response.actor_user_id,
            actor_device_id: response.actor_device_id,
            result,
            error_code: response.error_code,
            payload,
            canonicalization_version,
            hash_algorithm,
            signature_algorithm,
            pk_key_version: response.pk_key_version,
            pk_public_key: response.pk_public_key,
            pk_algorithm: response.pk_algorithm,
            pk_status: response.pk_status,
        })
    }
}

// Helpers
fn decode_bytea_hex(value: &str) -> Result<Vec<u8>, ()> {
    let hex_value = value.strip_prefix("\\x").ok_or(())?;
    hex::decode(hex_value).map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn valid_response(signature_key_version: i32) -> LedgerVerificationMaterialResponse {
        let hash = format!("\\x{}", "00".repeat(32));
        let signature = format!("\\x{}", "00".repeat(64));

        LedgerVerificationMaterialResponse {
            ledger_entry_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            sequence_no: 1,
            entry_hash: Some(hash.clone()),
            previous_entry_hash: Some(hash),
            signature: Some(signature),
            signature_key_version: Some(signature_key_version),
            entry_type: Some("secret_created".to_owned()),
            source_event_at: Some("2026-04-08T12:00:00Z".to_owned()),
            request_id: Some("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned()),
            source_event_id: None,
            target_secret_id: None,
            target_secret_version_id: None,
            actor_user_id: None,
            actor_device_id: None,
            result: Some("success".to_owned()),
            error_code: None,
            payload: Some(json!({
                "algorithm": "xchacha20-poly1305",
                "classification": "confidential",
                "key_version": 1,
                "version": 1
            })),
            canonicalization_version: Some(1),
            hash_algorithm: Some("sha3-256".to_owned()),
            signature_algorithm: Some("ed25519".to_owned()),
            pk_key_version: None,
            pk_public_key: None,
            pk_algorithm: None,
            pk_status: None,
            pk_created_at: None,
            pk_activated_at: None,
            pk_retired_at: None,
        }
    }

    #[test]
    fn response_rejects_negative_signature_key_version() {
        let result = LedgerVerificationMaterialRow::try_from(valid_response(-1));

        assert!(
            matches!(
                result,
                Err(SupabaseRpcError::InvalidResponse(ref message))
                    if message.contains("invalid signature_key_version")
            ),
            "expected invalid signature_key_version response, got {result:?}"
        );
    }
}

// Error classification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportLedgerError {
    InvalidRpcInput,
    ExportFailed,
}

impl ExportLedgerError {
    pub fn as_error_code(self) -> &'static str {
        match self {
            Self::InvalidRpcInput => "ledger_export_invalid_rpc_input",
            Self::ExportFailed => "ledger_export_failed",
        }
    }
}

pub fn classify_export_ledger_error(error: &SupabaseRpcError) -> ExportLedgerError {
    let SupabaseRpcError::NonSuccessStatus { body, .. } = error else {
        return ExportLedgerError::ExportFailed;
    };

    if super::response::response_contains_marker(body, LEDGER_EXPORT_INVALID_RPC_INPUT_MARKER) {
        ExportLedgerError::InvalidRpcInput
    } else {
        ExportLedgerError::ExportFailed
    }
}

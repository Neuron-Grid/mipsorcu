//! Supabase クライアント拡張: 月次 digest 検証 RPC 呼び出し。
//!
//! 信頼境界ノート: 本モジュールは非秘密メタデータ（digest fields, hashes, public key）
//! のみを Supabase から取得する。秘密情報（平文・鍵・JWT）を送受しない。

use serde::{Deserialize, Serialize};

use crate::ledger::MonthlyDigestPeriod;
use crate::ledger::{
    LedgerHash, LedgerSequenceNo, LedgerSignature, LedgerSignatureKeyVersion, LedgerVerifyingKey,
};
use crate::types::SourceEventAt;

use super::response::{ensure_success, response_contains_marker};
use super::{SupabaseClient, SupabaseRpcError};

const VERIFY_DIGEST_INVALID_RPC_INPUT_MARKER: &str = "invalid_rpc_input";

/// digest 検証に必要な全情報。Supabase RPC から一度に取得する。
#[derive(Debug)]
pub struct MonthlyDigestVerificationMaterials {
    pub start_sequence_no: LedgerSequenceNo,
    pub end_sequence_no: LedgerSequenceNo,
    pub stored_entry_count: u64,
    /// payload->>'digest_hash'（64文字 lowercase hex、`\x` プレフィックスなし）。
    pub stored_digest_hash: String,
    pub target_year_month: MonthlyDigestPeriod,
    pub digest_generated_at: SourceEventAt,
    /// ledger_entries.signature（ledger entry 自体の Ed25519 署名）。
    /// digest 検証には使用しない（sbc_signature を使用する）。
    pub signature: LedgerSignature,
    /// `monthly_digest` payload->>'sbc_signature'（128 文字 lowercase hex）。
    /// digest canonical bytes に対する Ed25519 署名。digest 検証に使用する。
    pub sbc_signature: LedgerSignature,
    pub signature_key_version: LedgerSignatureKeyVersion,
    /// None = ledger_signing_public_keys にキーが未登録。
    pub public_key: Option<LedgerVerifyingKey>,
    /// 範囲先頭エントリ（sequence_no = start_sequence_no）の entry_hash。
    pub start_entry_hash: LedgerHash,
    /// 範囲末尾エントリ（sequence_no = end_sequence_no）の entry_hash。
    pub end_entry_hash: LedgerHash,
}

impl SupabaseClient {
    /// 指定年月の `monthly_digest` ledger entry から検証に必要な情報を取得する。
    ///
    /// digest が存在しない場合は `Ok(None)` を返す。
    pub async fn fetch_monthly_digest_for_verification(
        &self,
        year_month: &str,
    ) -> Result<Option<MonthlyDigestVerificationMaterials>, SupabaseRpcError> {
        let params = FetchDigestForVerificationParams {
            p_year_month: year_month.to_owned(),
        };
        let response = self
            .post_rpc("rpc_fetch_monthly_digest_for_verification", &params)
            .await?;
        let rows: Vec<DigestForVerificationResponse> = ensure_success(response)
            .await?
            .json()
            .await
            .map_err(|error| SupabaseRpcError::InvalidResponse(error.to_string()))?;

        let mut rows = rows.into_iter();
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        // SQL 0900 selects the requested month; the unique month index
        // (1420) and unique join keys permit at most one result.
        if rows.next().is_some() {
            return Err(SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned multiple rows".to_owned(),
            ));
        }
        let materials = MonthlyDigestVerificationMaterials::try_from(row)?;
        if materials.target_year_month.as_str() != year_month {
            return Err(SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned a different target_year_month".to_owned(),
            ));
        }
        Ok(Some(materials))
    }
}

// ---- Request params ----

#[derive(Serialize)]
struct FetchDigestForVerificationParams {
    p_year_month: String,
}

// ---- Response deserialization ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DigestForVerificationResponse {
    start_sequence_no: i64,
    end_sequence_no: i64,
    stored_entry_count: i64,
    stored_digest_hash: String,
    target_year_month: String,
    digest_generated_at: String,
    signature: String,
    sbc_signature: String,
    signature_key_version: i32,
    public_key: Option<String>,
    start_entry_hash: String,
    end_entry_hash: String,
}

impl TryFrom<DigestForVerificationResponse> for MonthlyDigestVerificationMaterials {
    type Error = SupabaseRpcError;

    fn try_from(r: DigestForVerificationResponse) -> Result<Self, Self::Error> {
        let start_sequence_no = LedgerSequenceNo::from_i64(r.start_sequence_no).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid start_sequence_no".to_owned(),
            )
        })?;
        let end_sequence_no = LedgerSequenceNo::from_i64(r.end_sequence_no).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid end_sequence_no".to_owned(),
            )
        })?;
        let stored_entry_count = u64::try_from(r.stored_entry_count).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned negative stored_entry_count".to_owned(),
            )
        })?;
        if stored_entry_count == 0 {
            return Err(SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned stored_entry_count=0".to_owned(),
            ));
        }

        let target_year_month = MonthlyDigestPeriod::parse(&r.target_year_month).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid target_year_month".to_owned(),
            )
        })?;

        let digest_generated_at = SourceEventAt::parse(&r.digest_generated_at).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid digest_generated_at".to_owned(),
            )
        })?;

        let signature = LedgerSignature::from_bytea_hex(&r.signature).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid signature".to_owned(),
            )
        })?;

        let sbc_signature = LedgerSignature::from_lower_hex(&r.sbc_signature).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid sbc_signature".to_owned(),
            )
        })?;

        let signature_key_version_raw = u32::try_from(r.signature_key_version).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid signature_key_version".to_owned(),
            )
        })?;
        let signature_key_version = LedgerSignatureKeyVersion::new(signature_key_version_raw)
            .map_err(|_| {
                SupabaseRpcError::InvalidResponse(
                    "digest verification RPC returned invalid signature_key_version".to_owned(),
                )
            })?;

        let public_key = r
            .public_key
            .map(|hex| decode_public_key_bytes(&hex, signature_key_version))
            .transpose()?;

        let start_entry_hash = LedgerHash::from_bytea_hex(&r.start_entry_hash).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid start_entry_hash".to_owned(),
            )
        })?;
        let end_entry_hash = LedgerHash::from_bytea_hex(&r.end_entry_hash).map_err(|_| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned invalid end_entry_hash".to_owned(),
            )
        })?;

        // A stored signature authenticates the summary, not its semantic
        // validity. Apply the same monthly aggregate contract before use.
        super::digest_rpc::validate_monthly_range(
            start_sequence_no,
            end_sequence_no,
            start_entry_hash,
            end_entry_hash,
            stored_entry_count,
        )?;

        Ok(MonthlyDigestVerificationMaterials {
            start_sequence_no,
            end_sequence_no,
            stored_entry_count,
            stored_digest_hash: r.stored_digest_hash,
            target_year_month,
            digest_generated_at,
            signature,
            sbc_signature,
            signature_key_version,
            public_key,
            start_entry_hash,
            end_entry_hash,
        })
    }
}

fn decode_public_key_bytes(
    hex: &str,
    key_version: LedgerSignatureKeyVersion,
) -> Result<LedgerVerifyingKey, SupabaseRpcError> {
    let raw = hex
        .strip_prefix("\\x")
        .ok_or_else(|| {
            SupabaseRpcError::InvalidResponse(
                "digest verification RPC returned public_key without \\x prefix".to_owned(),
            )
        })
        .and_then(|h| {
            ::hex::decode(h).map_err(|_| {
                SupabaseRpcError::InvalidResponse(
                    "digest verification RPC returned invalid public_key hex".to_owned(),
                )
            })
        })?;

    LedgerVerifyingKey::from_public_key_bytes(key_version, &raw).map_err(|_| {
        SupabaseRpcError::InvalidResponse(
            "digest verification RPC returned invalid Ed25519 public_key".to_owned(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_response(signature_key_version: i32) -> DigestForVerificationResponse {
        let hash = format!("\\x{}", "00".repeat(32));
        let signature = format!("\\x{}", "00".repeat(64));

        DigestForVerificationResponse {
            start_sequence_no: 1,
            end_sequence_no: 1,
            stored_entry_count: 1,
            stored_digest_hash: "00".repeat(32),
            target_year_month: "2026-04".to_owned(),
            digest_generated_at: "2026-04-08T12:00:00Z".to_owned(),
            signature,
            sbc_signature: "00".repeat(64),
            signature_key_version,
            public_key: None,
            start_entry_hash: hash.clone(),
            end_entry_hash: hash,
        }
    }

    #[test]
    fn response_rejects_negative_signature_key_version() {
        let result = MonthlyDigestVerificationMaterials::try_from(valid_response(-1));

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

// ---- Error classification ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyDigestRpcError {
    InvalidRpcInput,
    FetchFailed,
}

impl VerifyDigestRpcError {
    pub fn as_error_code(self) -> &'static str {
        match self {
            Self::InvalidRpcInput => "monthly_digest_verify_invalid_rpc_input",
            Self::FetchFailed => "monthly_digest_verify_fetch_failed",
        }
    }
}

pub fn classify_verify_digest_rpc_error(error: &SupabaseRpcError) -> VerifyDigestRpcError {
    let SupabaseRpcError::NonSuccessStatus { body, .. } = error else {
        return VerifyDigestRpcError::FetchFailed;
    };

    if response_contains_marker(body, VERIFY_DIGEST_INVALID_RPC_INPUT_MARKER) {
        VerifyDigestRpcError::InvalidRpcInput
    } else {
        VerifyDigestRpcError::FetchFailed
    }
}

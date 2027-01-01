//! Typed preparation transport for the inactive auxiliary ledger schema.
//!
//! No network calls are issued here. Observed snapshots are not trusted
//! activation or execution authority. Independent pins and signatures must
//! still be verified by the caller before a future write.
use serde::{Deserialize, Deserializer, Serialize};

use crate::types::SecretId;

use super::{
    AuxiliaryActivation, AuxiliaryChainId, LedgerChainHead, LedgerHash, LedgerSignature,
    LedgerSignatureKeyVersion, SignedLedgerEntry, entry_auxiliary_membership,
};

const SNAPSHOT_RESPONSE_MAX_BYTES: usize = 8192;
const ACTIVATION_SCHEMA: &str = "mipsorcu.ledger.auxiliary.activation.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuxiliaryTransportError {
    InvalidScope,
    InvalidResponse,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuxiliaryHeadRequest {
    expected_chains: Vec<AuxiliaryChainId>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainWire {
    chain_type: String,
    chain_id: String,
}

impl ChainWire {
    fn from_chain(chain: &AuxiliaryChainId) -> Self {
        Self {
            chain_type: chain.chain_type().to_owned(),
            chain_id: chain.canonical_id(),
        }
    }

    fn into_chain(self) -> Result<AuxiliaryChainId, AuxiliaryTransportError> {
        let chain = match self.chain_type.as_str() {
            "secret" => {
                let canonical = self
                    .chain_id
                    .strip_prefix("secret:")
                    .ok_or(AuxiliaryTransportError::InvalidScope)?;
                let id = SecretId::parse(canonical)
                    .map_err(|_| AuxiliaryTransportError::InvalidScope)?;
                // Match the existing secrets.id UUIDv4 RFC-variant SQL check.
                if id.as_canonical_string() != canonical
                    || !matches!(
                        canonical.as_bytes().get(19),
                        Some(b'8' | b'9' | b'a' | b'b')
                    )
                {
                    return Err(AuxiliaryTransportError::InvalidScope);
                }
                AuxiliaryChainId::Secret(id)
            }
            "audit" => AuxiliaryChainId::Audit,
            "restore_integrity" => AuxiliaryChainId::RestoreIntegrity,
            "key_rotation" => AuxiliaryChainId::KeyRotation,
            _ => return Err(AuxiliaryTransportError::InvalidScope),
        };
        if chain.canonical_id() != self.chain_id {
            return Err(AuxiliaryTransportError::InvalidScope);
        }
        Ok(chain)
    }
}

fn rank(chain: &AuxiliaryChainId) -> u8 {
    match chain {
        AuxiliaryChainId::Secret(_) => 0,
        AuxiliaryChainId::Audit => 1,
        AuxiliaryChainId::RestoreIntegrity | AuxiliaryChainId::KeyRotation => 2,
    }
}

impl AuxiliaryHeadRequest {
    pub fn new(expected_chains: Vec<AuxiliaryChainId>) -> Result<Self, AuxiliaryTransportError> {
        if expected_chains.len() > 3
            || expected_chains
                .windows(2)
                .any(|pair| rank(&pair[0]) >= rank(&pair[1]))
        {
            return Err(AuxiliaryTransportError::InvalidScope);
        }
        for chain in &expected_chains {
            if ChainWire::from_chain(chain).into_chain()? != *chain {
                return Err(AuxiliaryTransportError::InvalidScope);
            }
        }
        Ok(Self { expected_chains })
    }

    /// Current multi-entry writer batches use one secret and audit scope.
    /// Reject a union outside the fixed read contract rather than silently
    /// truncate it. A broader batch protocol requires an explicit extension.
    pub fn for_entries(entries: &[SignedLedgerEntry]) -> Result<Self, AuxiliaryTransportError> {
        if entries.is_empty() {
            return Err(AuxiliaryTransportError::InvalidScope);
        }
        Self::from_memberships(entries.iter().flat_map(entry_auxiliary_membership))
    }

    pub(crate) fn from_memberships(
        memberships: impl IntoIterator<Item = AuxiliaryChainId>,
    ) -> Result<Self, AuxiliaryTransportError> {
        let mut union = Vec::new();
        for chain in memberships {
            if !union.contains(&chain) {
                union.push(chain);
            }
        }
        union.sort_by_key(rank);
        Self::new(union)
    }

    pub fn chains(&self) -> &[AuxiliaryChainId] {
        &self.expected_chains
    }

    pub fn rpc_params(&self) -> serde_json::Value {
        let ids = self
            .expected_chains
            .iter()
            .map(ChainWire::from_chain)
            .collect::<Vec<_>>();
        serde_json::json!({"p_chain_ids": ids})
    }

    pub fn decode_response(
        &self,
        bytes: &[u8],
        expected_activation_digest: Option<LedgerHash>,
    ) -> Result<ObservedAuxiliarySnapshot, AuxiliaryTransportError> {
        if bytes.len() > SNAPSHOT_RESPONSE_MAX_BYTES {
            return Err(AuxiliaryTransportError::InvalidResponse);
        }
        let response: SnapshotWire =
            serde_json::from_slice(bytes).map_err(|_| AuxiliaryTransportError::InvalidResponse)?;
        let echoed = response
            .requested_chains
            .into_iter()
            .map(ChainWire::into_chain)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| AuxiliaryTransportError::InvalidResponse)?;
        if echoed != self.expected_chains {
            return Err(AuxiliaryTransportError::InvalidResponse);
        }
        let global_head = checked_head(
            response.global_head.last_sequence_no,
            &response.global_head.last_entry_hash,
        )?;
        let Some(activation) = response.activation else {
            if expected_activation_digest.is_some() || !response.heads.is_empty() {
                return Err(AuxiliaryTransportError::InvalidResponse);
            }
            return Ok(ObservedAuxiliarySnapshot::Inactive { global_head });
        };
        if activation.schema != ACTIVATION_SCHEMA
            || activation.signature_key_version > i32::MAX as u32
            || response.heads.len() != self.expected_chains.len()
        {
            return Err(AuxiliaryTransportError::InvalidResponse);
        }
        let prior = checked_head(
            activation.prior_global_sequence_no,
            &activation.prior_global_entry_hash,
        )?;
        if prior.last_sequence_no() > global_head.last_sequence_no()
            || (prior.last_sequence_no() == global_head.last_sequence_no() && prior != global_head)
        {
            return Err(AuxiliaryTransportError::InvalidResponse);
        }
        let key_version = LedgerSignatureKeyVersion::new(activation.signature_key_version)
            .map_err(|_| AuxiliaryTransportError::InvalidResponse)?;
        let signature = LedgerSignature::from_lower_hex(&activation.signature)
            .map_err(|_| AuxiliaryTransportError::InvalidResponse)?;
        let observed_digest = lower_hash(&activation.activation_digest)?;
        if Some(observed_digest) != expected_activation_digest {
            return Err(AuxiliaryTransportError::InvalidResponse);
        }
        let activation = AuxiliaryActivation::from_stored_parts(prior, key_version, signature);
        if activation
            .digest()
            .map_err(|_| AuxiliaryTransportError::InvalidResponse)?
            != observed_digest
        {
            return Err(AuxiliaryTransportError::InvalidResponse);
        }
        let mut heads = Vec::with_capacity(response.heads.len());
        for (row, expected) in response.heads.into_iter().zip(&self.expected_chains) {
            let chain = ChainWire {
                chain_type: row.chain_type,
                chain_id: row.chain_id,
            }
            .into_chain()
            .map_err(|_| AuxiliaryTransportError::InvalidResponse)?;
            if &chain != expected {
                return Err(AuxiliaryTransportError::InvalidResponse);
            }
            let head = checked_head(row.last_sequence_no, &row.last_global_entry_hash)?;
            if head.last_sequence_no() > global_head.last_sequence_no() - prior.last_sequence_no() {
                return Err(AuxiliaryTransportError::InvalidResponse);
            }
            heads.push((chain, head));
        }
        Ok(ObservedAuxiliarySnapshot::Active {
            global_head,
            activation,
            observed_activation_digest: observed_digest,
            heads,
        })
    }
}

/// This is only decoded observation. Neither variant establishes an
/// independently trusted activation or permission to execute a write.
pub enum ObservedAuxiliarySnapshot {
    Inactive {
        global_head: LedgerChainHead,
    },
    Active {
        global_head: LedgerChainHead,
        activation: AuxiliaryActivation,
        observed_activation_digest: LedgerHash,
        heads: Vec<(AuxiliaryChainId, LedgerChainHead)>,
    },
}

fn lower_hash(value: &str) -> Result<LedgerHash, AuxiliaryTransportError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(AuxiliaryTransportError::InvalidResponse);
    }
    LedgerHash::from_hex(value).map_err(|_| AuxiliaryTransportError::InvalidResponse)
}

fn checked_head(sequence: u64, hash: &str) -> Result<LedgerChainHead, AuxiliaryTransportError> {
    let hash = lower_hash(hash)?;
    if sequence == 0 && hash != LedgerHash::genesis() {
        return Err(AuxiliaryTransportError::InvalidResponse);
    }
    LedgerChainHead::new(sequence, hash).map_err(|_| AuxiliaryTransportError::InvalidResponse)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotWire {
    global_head: GlobalHeadWire,
    requested_chains: Vec<ChainWire>,
    #[serde(deserialize_with = "required_option")]
    activation: Option<ActivationWire>,
    heads: Vec<HeadWire>,
}

fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GlobalHeadWire {
    last_sequence_no: u64,
    last_entry_hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationWire {
    schema: String,
    prior_global_sequence_no: u64,
    prior_global_entry_hash: String,
    signature_key_version: u32,
    activation_digest: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadWire {
    chain_type: String,
    chain_id: String,
    last_sequence_no: u64,
    last_global_entry_hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::LedgerSigningKey;
    use zeroize::Zeroize;

    fn request() -> AuxiliaryHeadRequest {
        AuxiliaryHeadRequest::new(vec![AuxiliaryChainId::Audit, AuxiliaryChainId::KeyRotation])
            .unwrap()
    }

    fn inactive(request: &AuxiliaryHeadRequest) -> serde_json::Value {
        serde_json::json!({
            "global_head": {"last_sequence_no":0,"last_entry_hash":"0".repeat(64)},
            "requested_chains": request.rpc_params()["p_chain_ids"],
            "activation": null,
            "heads":[]
        })
    }

    fn decode(
        request: &AuxiliaryHeadRequest,
        value: &serde_json::Value,
        pin: Option<LedgerHash>,
    ) -> Result<ObservedAuxiliarySnapshot, AuxiliaryTransportError> {
        request.decode_response(&serde_json::to_vec(value).unwrap(), pin)
    }

    #[test]
    fn scope_and_inactive_snapshot_are_exact() {
        let request = request();
        let good = inactive(&request);
        assert!(
            matches!(decode(&request, &good, None), Ok(ObservedAuxiliarySnapshot::Inactive { global_head }) if global_head == LedgerChainHead::genesis())
        );
        assert!(decode(&request, &good, Some(LedgerHash::genesis())).is_err());
        for chains in [
            vec![AuxiliaryChainId::Audit, AuxiliaryChainId::Audit],
            vec![
                AuxiliaryChainId::KeyRotation,
                AuxiliaryChainId::RestoreIntegrity,
            ],
            vec![AuxiliaryChainId::KeyRotation, AuxiliaryChainId::Audit],
        ] {
            assert!(AuxiliaryHeadRequest::new(chains).is_err());
        }
        for i in 0..5 {
            let mut bad = good.clone();
            match i {
                0 => {
                    bad["requested_chains"].as_array_mut().unwrap().reverse();
                }
                1 => {
                    bad["heads"] = serde_json::json!([{}]);
                }
                2 => {
                    bad.as_object_mut().unwrap().remove("activation");
                }
                3 => {
                    bad["unknown"] = serde_json::Value::Null;
                }
                4 => {
                    bad["global_head"]["last_entry_hash"] = serde_json::json!("1".repeat(64));
                }
                _ => unreachable!(),
            }
            assert!(decode(&request, &bad, None).is_err());
        }
        let duplicate = serde_json::to_string(&good).unwrap().replace(
            "\"activation\":null",
            "\"activation\":null,\"activation\":null",
        );
        assert!(request.decode_response(duplicate.as_bytes(), None).is_err());
    }

    #[test]
    fn active_snapshot_requires_expected_pin_and_complete_heads() {
        let request = request();
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).unwrap();
        let version = LedgerSignatureKeyVersion::new(1).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(version, &bytes).unwrap();
        bytes.zeroize();
        let prior = LedgerChainHead::genesis();
        let signed = AuxiliaryActivation::sign(prior, &key).unwrap();
        let digest = signed.digest().unwrap();
        let value = serde_json::json!({
            "global_head": {"last_sequence_no":1,"last_entry_hash":"1".repeat(64)},
            "requested_chains":request.rpc_params()["p_chain_ids"],
            "activation":{
                "schema":ACTIVATION_SCHEMA,"prior_global_sequence_no":0,
                "prior_global_entry_hash":"0".repeat(64),"signature_key_version":1,
                "activation_digest":digest.to_hex(),"signature":signed.signature().to_lower_hex()
            },
            "heads":[
                {"chain_type":"audit","chain_id":"audit","last_sequence_no":1,"last_global_entry_hash":"1".repeat(64)},
                {"chain_type":"key_rotation","chain_id":"key_rotation","last_sequence_no":0,"last_global_entry_hash":"0".repeat(64)}
            ]
        });
        let observed = decode(&request, &value, Some(digest)).unwrap();
        let ObservedAuxiliarySnapshot::Active {
            activation, heads, ..
        } = observed
        else {
            panic!("active fixture")
        };
        assert_eq!(heads.len(), 2);
        assert!(
            activation
                .verify(digest, prior, &key.verification_key())
                .is_ok()
        );
        assert!(decode(&request, &value, None).is_err());
        assert!(decode(&request, &value, Some(LedgerHash::genesis())).is_err());

        for i in 0..5 {
            let mut bad = value.clone();
            match i {
                0 => {
                    bad["heads"].as_array_mut().unwrap().pop();
                }
                1 => {
                    bad["heads"][1] = bad["heads"][0].clone();
                }
                2 => {
                    bad["heads"][0]["last_sequence_no"] = serde_json::json!(2);
                }
                3 => {
                    bad["activation"]["prior_global_sequence_no"] = serde_json::json!(2);
                }
                4 => {
                    bad["heads"][0]["extra"] = serde_json::Value::Null;
                }
                _ => unreachable!(),
            }
            assert!(decode(&request, &bad, Some(digest)).is_err());
        }
    }
}

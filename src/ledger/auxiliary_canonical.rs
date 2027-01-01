//! Independent canonical signatures. No database writes or authorization.
use std::collections::HashMap;

use serde::Serialize;
use sha3::{Digest, Sha3_256};

use super::{
    AuxiliaryChainId, LedgerChainHead, LedgerError, LedgerHash, LedgerSequenceNo, LedgerSignature,
    LedgerSignatureKeyVersion, LedgerSigningKey, LedgerVerifyingKey, SignedLedgerEntry,
    entry_auxiliary_membership, verify_ledger_chain,
};

const ACTIVATION_SCHEMA: &str = "mipsorcu.ledger.auxiliary.activation.v1";
const LINKS_SCHEMA: &str = "mipsorcu.ledger.auxiliary.links.v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuxiliaryError {
    Ledger(LedgerError),
    InvalidActivation,
    OutsideActivation,
    MembershipMismatch,
    InvalidChainHead,
    InvalidSignature,
    IncompleteHistory,
}

impl From<LedgerError> for AuxiliaryError {
    fn from(value: LedgerError) -> Self {
        Self::Ledger(value)
    }
}

#[derive(Clone)]
pub struct AuxiliaryActivation {
    prior_global_head: LedgerChainHead,
    key_version: LedgerSignatureKeyVersion,
    signature: LedgerSignature,
}

/// A verified activation requires a separately trusted canonical digest and
/// independently verified prior global chain head. It is not execution or DB
/// authorization.
pub struct VerifiedAuxiliaryActivation {
    prior_global_head: LedgerChainHead,
    digest: LedgerHash,
}

#[derive(Serialize)]
struct ActivationDocument {
    schema: &'static str,
    prior_global_sequence_no: u64,
    prior_global_entry_hash: String,
    signature_key_version: u32,
}

impl AuxiliaryActivation {
    fn canonical(
        head: LedgerChainHead,
        key_version: LedgerSignatureKeyVersion,
    ) -> Result<Vec<u8>, AuxiliaryError> {
        if head.last_sequence_no() == 0 && head.last_entry_hash() != LedgerHash::genesis() {
            return Err(AuxiliaryError::InvalidActivation);
        }
        encode(&ActivationDocument {
            schema: ACTIVATION_SCHEMA,
            prior_global_sequence_no: head.last_sequence_no(),
            prior_global_entry_hash: head.last_entry_hash().to_hex(),
            signature_key_version: key_version.get(),
        })
    }

    pub fn sign(head: LedgerChainHead, key: &LedgerSigningKey) -> Result<Self, AuxiliaryError> {
        let key_version = key.key_version();
        let bytes = Self::canonical(head, key_version)?;
        Ok(Self {
            prior_global_head: head,
            key_version,
            signature: key.sign_raw_bytes(key_version, &bytes)?,
        })
    }

    pub fn from_stored_parts(
        prior_global_head: LedgerChainHead,
        key_version: LedgerSignatureKeyVersion,
        signature: LedgerSignature,
    ) -> Self {
        Self {
            prior_global_head,
            key_version,
            signature,
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, AuxiliaryError> {
        Self::canonical(self.prior_global_head, self.key_version)
    }

    pub fn digest(&self) -> Result<LedgerHash, AuxiliaryError> {
        let digest = Sha3_256::digest(self.canonical_bytes()?);
        Ok(LedgerHash::from_bytes(&digest)?)
    }

    pub fn signature(&self) -> LedgerSignature {
        self.signature
    }

    pub fn verify(
        &self,
        pinned_digest: LedgerHash,
        independently_verified_head: LedgerChainHead,
        key: &LedgerVerifyingKey,
    ) -> Result<VerifiedAuxiliaryActivation, AuxiliaryError> {
        let digest = self.digest()?;
        if digest != pinned_digest
            || independently_verified_head != self.prior_global_head
            || key.key_version() != self.key_version
        {
            return Err(AuxiliaryError::InvalidActivation);
        }
        key.verify_digest_bytes(&self.canonical_bytes()?, &self.signature)
            .map_err(|_| AuxiliaryError::InvalidSignature)?;
        Ok(VerifiedAuxiliaryActivation {
            prior_global_head: self.prior_global_head,
            digest,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxiliaryLink {
    pub chain: AuxiliaryChainId,
    pub sequence_no: LedgerSequenceNo,
    pub previous_global_entry_hash: LedgerHash,
}

#[derive(Serialize)]
struct LinkDocument {
    chain_type: &'static str,
    chain_id: String,
    chain_sequence_no: u64,
    chain_previous_entry_hash: String,
}

#[derive(Serialize)]
struct LinksDocument {
    schema: &'static str,
    activation_digest: String,
    global_ledger_entry_id: String,
    global_sequence_no: u64,
    global_entry_hash: String,
    signature_key_version: u32,
    chain_links: Vec<LinkDocument>,
}

/// Builds signed bytes only from the exact membership of the global entry and
/// the independently supplied previous heads. The order of heads must equal
/// the normative membership order; callers must not derive them from links.
fn canonical_links(
    activation: &VerifiedAuxiliaryActivation,
    entry: &SignedLedgerEntry,
    links: &[AuxiliaryLink],
    independently_observed_heads: &[(AuxiliaryChainId, LedgerChainHead)],
) -> Result<Vec<u8>, AuxiliaryError> {
    if entry.sequence_no().get() <= activation.prior_global_head.last_sequence_no() {
        return Err(AuxiliaryError::OutsideActivation);
    }
    let members = entry_auxiliary_membership(entry);
    if members.len() != links.len() || members.len() != independently_observed_heads.len() {
        return Err(AuxiliaryError::MembershipMismatch);
    }
    let mut documents = Vec::with_capacity(members.len());
    for ((member, link), (head_chain, head)) in
        members.iter().zip(links).zip(independently_observed_heads)
    {
        if member != &link.chain || member != head_chain {
            return Err(AuxiliaryError::MembershipMismatch);
        }
        if (head.last_sequence_no() == 0 && head.last_entry_hash() != LedgerHash::genesis())
            || head.next_sequence_no()? != link.sequence_no
            || head.last_entry_hash() != link.previous_global_entry_hash
            || link.sequence_no.get()
                > entry.sequence_no().get() - activation.prior_global_head.last_sequence_no()
        {
            return Err(AuxiliaryError::InvalidChainHead);
        }
        documents.push(LinkDocument {
            chain_type: member.chain_type(),
            chain_id: member.canonical_id(),
            chain_sequence_no: link.sequence_no.get(),
            chain_previous_entry_hash: link.previous_global_entry_hash.to_hex(),
        });
    }
    encode(&LinksDocument {
        schema: LINKS_SCHEMA,
        activation_digest: activation.digest.to_hex(),
        global_ledger_entry_id: entry.ledger_entry_id().as_canonical_string(),
        global_sequence_no: entry.sequence_no().get(),
        global_entry_hash: entry.entry_hash().to_hex(),
        signature_key_version: entry.signature_key_version().get(),
        chain_links: documents,
    })
}

#[derive(Clone)]
pub struct SignedAuxiliaryLinks {
    links: Vec<AuxiliaryLink>,
    signature: LedgerSignature,
}

impl SignedAuxiliaryLinks {
    pub fn sign(
        activation: &VerifiedAuxiliaryActivation,
        entry: &SignedLedgerEntry,
        independently_observed_heads: &[(AuxiliaryChainId, LedgerChainHead)],
        key: &LedgerSigningKey,
    ) -> Result<Self, AuxiliaryError> {
        if entry.recompute_entry_hash() != entry.entry_hash()
            || entry.verify_signature(&key.verification_key()).is_err()
        {
            return Err(AuxiliaryError::InvalidSignature);
        }
        let links = independently_observed_heads
            .iter()
            .map(|(chain, head)| {
                Ok(AuxiliaryLink {
                    chain: chain.clone(),
                    sequence_no: head.next_sequence_no()?,
                    previous_global_entry_hash: head.last_entry_hash(),
                })
            })
            .collect::<Result<Vec<_>, LedgerError>>()?;
        let bytes = canonical_links(activation, entry, &links, independently_observed_heads)?;
        Ok(Self {
            links,
            signature: key.sign_raw_bytes(entry.signature_key_version(), &bytes)?,
        })
    }

    pub fn from_stored_parts(links: Vec<AuxiliaryLink>, signature: LedgerSignature) -> Self {
        Self { links, signature }
    }

    pub fn links(&self) -> &[AuxiliaryLink] {
        &self.links
    }

    pub fn signature(&self) -> LedgerSignature {
        self.signature
    }

    /// Verifies one record against known heads and its global entry. The caller
    /// must independently verify the entire global chain and enumerate every
    /// post-activation entry; this method alone cannot prove completeness.
    pub fn verify_against_entry(
        &self,
        activation: &VerifiedAuxiliaryActivation,
        entry: &SignedLedgerEntry,
        independently_observed_heads: &[(AuxiliaryChainId, LedgerChainHead)],
        key: &LedgerVerifyingKey,
    ) -> Result<(), AuxiliaryError> {
        if key.key_version() != entry.signature_key_version()
            || entry.recompute_entry_hash() != entry.entry_hash()
            || entry.verify_signature(key).is_err()
        {
            return Err(AuxiliaryError::InvalidSignature);
        }
        let bytes = canonical_links(activation, entry, &self.links, independently_observed_heads)?;
        key.verify_digest_bytes(&bytes, &self.signature)
            .map_err(|_| AuxiliaryError::InvalidSignature)
    }
}

/// Verify every global entry after the independently pinned activation, not
/// just the auxiliary rows returned by storage. An independently acquired final
/// global head is required to detect omission of a suffix.
pub fn verify_auxiliary_history(
    activation: &VerifiedAuxiliaryActivation,
    global_entries: &[SignedLedgerEntry],
    records: &[SignedAuxiliaryLinks],
    independently_verified_final_head: LedgerChainHead,
    verification_keys: &[LedgerVerifyingKey],
) -> Result<(), AuxiliaryError> {
    let actual_head = verify_ledger_chain(
        global_entries,
        activation.prior_global_head,
        verification_keys,
    )?;
    if actual_head != independently_verified_final_head || global_entries.len() != records.len() {
        return Err(AuxiliaryError::IncompleteHistory);
    }

    let mut observed_heads = HashMap::<AuxiliaryChainId, LedgerChainHead>::new();
    for (entry, record) in global_entries.iter().zip(records) {
        let key = verification_keys
            .iter()
            .find(|key| key.key_version() == entry.signature_key_version())
            .ok_or(AuxiliaryError::InvalidSignature)?;
        let heads = entry_auxiliary_membership(entry)
            .into_iter()
            .map(|chain| {
                let head = observed_heads
                    .get(&chain)
                    .copied()
                    .unwrap_or_else(LedgerChainHead::genesis);
                (chain, head)
            })
            .collect::<Vec<_>>();
        record.verify_against_entry(activation, entry, &heads, key)?;
        for link in record.links() {
            observed_heads.insert(
                link.chain.clone(),
                LedgerChainHead::new(link.sequence_no.get(), entry.entry_hash())?,
            );
        }
    }
    Ok(())
}

fn encode(document: &impl Serialize) -> Result<Vec<u8>, AuxiliaryError> {
    serde_json::to_vec(document)
        .map_err(|error| LedgerError::SerializationFailed(error.to_string()).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditEventId, RequestId};
    use crate::ledger::{
        LedgerEntryDraft, LedgerEntryDraftParts, LedgerEntryId, LedgerEntryType, LedgerPayload,
        LedgerResult,
    };
    use crate::types::{SecretId, SourceEventAt};
    use zeroize::Zeroize;

    fn key() -> LedgerSigningKey {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(
            LedgerSignatureKeyVersion::new(1).unwrap(),
            &bytes,
        )
        .unwrap();
        bytes.zeroize();
        key
    }

    fn entry(
        head: LedgerChainHead,
        secret: &SecretId,
        key: &LedgerSigningKey,
    ) -> SignedLedgerEntry {
        let entry_type = LedgerEntryType::SecretCreated;
        LedgerEntryDraft::new(LedgerEntryDraftParts {
            ledger_entry_id: LedgerEntryId::generate().unwrap(),
            sequence_no: head.next_sequence_no().unwrap(),
            entry_type,
            source_event_at: SourceEventAt::now_utc().unwrap(),
            request_id: RequestId::generate().unwrap(),
            source_event_id: Some(AuditEventId::generate().unwrap()),
            target_secret_id: Some(secret.clone()),
            target_secret_version_id: None,
            actor_user_id: None,
            actor_device_id: None,
            result: LedgerResult::Success,
            error_code: None,
            payload: LedgerPayload::new(
                entry_type,
                serde_json::json!({
                    "algorithm": "xchacha20-poly1305",
                    "classification": "standard",
                    "key_version": 1,
                    "version": 1
                }),
            )
            .unwrap(),
            previous_entry_hash: head.last_entry_hash(),
            signature_key_version: key.key_version(),
        })
        .unwrap()
        .sign(key)
        .unwrap()
    }

    fn heads(
        entry: &SignedLedgerEntry,
        head: LedgerChainHead,
    ) -> Vec<(AuxiliaryChainId, LedgerChainHead)> {
        entry_auxiliary_membership(entry)
            .into_iter()
            .map(|id| (id, head))
            .collect()
    }

    #[test]
    fn signed_history_preserves_global_bytes_and_checks_omission() {
        let key = key();
        let public = key.verification_key();
        let genesis = LedgerChainHead::genesis();
        let activation = AuxiliaryActivation::sign(genesis, &key).unwrap();
        let verified = activation
            .verify(activation.digest().unwrap(), genesis, &public)
            .unwrap();
        let secret = SecretId::generate().unwrap();
        let first = entry(genesis, &secret, &key);
        let original_bytes = first.canonical_payload().as_bytes().to_vec();
        let original_signature = first.signature();
        let first_head = LedgerChainHead::new(1, first.entry_hash()).unwrap();
        let second = entry(first_head, &secret, &key);
        let final_head = LedgerChainHead::new(2, second.entry_hash()).unwrap();
        let first_links =
            SignedAuxiliaryLinks::sign(&verified, &first, &heads(&first, genesis), &key).unwrap();
        let second_links =
            SignedAuxiliaryLinks::sign(&verified, &second, &heads(&second, first_head), &key)
                .unwrap();

        assert_eq!(first.canonical_payload().as_bytes(), original_bytes);
        assert_eq!(first.signature(), original_signature);
        let entries = [first, second];
        let records = [first_links, second_links];
        assert_eq!(
            verify_auxiliary_history(
                &verified,
                &entries,
                &records,
                final_head,
                std::slice::from_ref(&public)
            ),
            Ok(())
        );
        assert_eq!(
            verify_auxiliary_history(
                &verified,
                &entries[..1],
                &records[..1],
                final_head,
                std::slice::from_ref(&public)
            ),
            Err(AuxiliaryError::IncompleteHistory)
        );
        assert_eq!(
            verify_auxiliary_history(
                &verified,
                &entries,
                &records[..1],
                final_head,
                std::slice::from_ref(&public)
            ),
            Err(AuxiliaryError::IncompleteHistory)
        );

        let omitted = SignedAuxiliaryLinks::from_stored_parts(
            records[0].links()[..1].to_vec(),
            records[0].signature(),
        );
        assert_eq!(
            omitted.verify_against_entry(
                &verified,
                &entries[0],
                &heads(&entries[0], genesis),
                &public
            ),
            Err(AuxiliaryError::MembershipMismatch)
        );
        assert!(
            records[0]
                .verify_against_entry(
                    &verified,
                    &entries[1],
                    &heads(&entries[1], first_head),
                    &public
                )
                .is_err()
        );
    }

    #[test]
    fn activation_needs_independent_pin_and_head() {
        let key = key();
        let public = key.verification_key();
        let genesis = LedgerChainHead::genesis();
        let signed = AuxiliaryActivation::sign(genesis, &key).unwrap();
        assert!(matches!(
            signed.verify(LedgerHash::genesis(), genesis, &public),
            Err(AuxiliaryError::InvalidActivation)
        ));
        let unrelated = LedgerChainHead::new(1, LedgerHash::genesis()).unwrap();
        assert!(matches!(
            signed.verify(signed.digest().unwrap(), unrelated, &public),
            Err(AuxiliaryError::InvalidActivation)
        ));
        let wrong_key = key.verification_key();
        let corrupted = AuxiliaryActivation::from_stored_parts(
            genesis,
            key.key_version(),
            LedgerSignature::from_bytes(&[0; 64]).unwrap(),
        );
        assert!(matches!(
            corrupted.verify(signed.digest().unwrap(), genesis, &wrong_key),
            Err(AuxiliaryError::InvalidSignature)
        ));
    }
}

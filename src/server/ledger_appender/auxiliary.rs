//! Pure preparation for a future common atomic writer. No RPC is sent here.
use super::{LedgerAppendDraft, LedgerAppender};
use crate::ledger::{
    AuxiliaryChainId, AuxiliaryError, AuxiliaryHeadRequest, LedgerChainHead, LedgerError,
    LedgerHash, LedgerSigningKey, LedgerVerifyingKey, ObservedAuxiliarySnapshot,
    SignedAuxiliaryLinks, SignedLedgerEntry, VerifiedAuxiliaryActivation, auxiliary_membership,
    entry_auxiliary_membership,
};
use crate::types::supabase::AppendLedgerEntryOutcome;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuxiliaryPreparationError {
    InvalidMode,
    HeadMismatch,
    ScopeMismatch,
    DuplicateEntryId,
    Ledger(LedgerError),
    Auxiliary(AuxiliaryError),
    InvalidReceipt,
}
impl From<LedgerError> for AuxiliaryPreparationError {
    fn from(error: LedgerError) -> Self {
        Self::Ledger(error)
    }
}
impl From<AuxiliaryError> for AuxiliaryPreparationError {
    fn from(error: AuxiliaryError) -> Self {
        Self::Auxiliary(error)
    }
}

/// Independently configured expected state, never inferred from the snapshot.
pub enum AuxiliaryWriteExpectation<'a> {
    Inactive,
    Active {
        activation_digest: LedgerHash,
        activation_prior_head: LedgerChainHead,
        activation_key: &'a LedgerVerifyingKey,
    },
}
/// Derive the exact read scope before signing or obtaining a head.
pub fn auxiliary_head_request(
    drafts: &[LedgerAppendDraft],
) -> Result<AuxiliaryHeadRequest, AuxiliaryPreparationError> {
    if drafts.is_empty() {
        return Err(AuxiliaryPreparationError::ScopeMismatch);
    }
    AuxiliaryHeadRequest::from_memberships(drafts.iter().flat_map(|draft| {
        auxiliary_membership(
            draft.entry_type,
            draft.target_secret_id.as_ref(),
            draft.source_event_id.as_ref(),
        )
    }))
    .map_err(|_| AuxiliaryPreparationError::ScopeMismatch)
}

/// Trusted configuration selected independently of the database. This does
/// not activate the database; a missing or mismatching activation fails closed.
#[derive(Clone)]
pub struct AuxiliaryRuntimePin {
    pub activation_digest: LedgerHash,
    pub activation_prior_head: LedgerChainHead,
    pub activation_key: LedgerVerifyingKey,
}

/// The transport accepts either an existing legacy entry or a prepared write.
/// Legacy requests cannot silently accept an active auxiliary receipt.
#[derive(Clone, Copy)]
pub enum LedgerWriteEntry<'a> {
    Legacy(&'a SignedLedgerEntry),
    Prepared(&'a PreparedLedgerAppend),
}

impl<'a> From<&'a SignedLedgerEntry> for LedgerWriteEntry<'a> {
    fn from(entry: &'a SignedLedgerEntry) -> Self {
        Self::Legacy(entry)
    }
}
impl<'a> From<&'a PreparedLedgerAppend> for LedgerWriteEntry<'a> {
    fn from(entry: &'a PreparedLedgerAppend) -> Self {
        Self::Prepared(entry)
    }
}
impl<'a> LedgerWriteEntry<'a> {
    pub fn entry(self) -> &'a SignedLedgerEntry {
        match self {
            Self::Legacy(entry) => entry,
            Self::Prepared(prepared) => prepared.entry(),
        }
    }
    pub fn auxiliary_envelope(self) -> Option<&'a Value> {
        match self {
            Self::Legacy(_) => None,
            Self::Prepared(prepared) => prepared.auxiliary_envelope(),
        }
    }
    pub(crate) fn validate_auxiliary_receipt(
        self,
        receipt: Option<&AuxiliaryAppendReceipt>,
    ) -> Result<(), AuxiliaryPreparationError> {
        match self {
            Self::Legacy(_) if receipt.is_none() => Ok(()),
            Self::Legacy(_) => Err(AuxiliaryPreparationError::InvalidReceipt),
            Self::Prepared(prepared) => prepared.validate_auxiliary_receipt(receipt),
        }
    }
}

struct PreparedAuxiliaryBundle {
    envelope: Value,
    expected_receipt: AuxiliaryAppendReceipt,
}

/// A future writer must submit the whole record in its existing transaction.
pub struct PreparedLedgerAppend {
    entry: SignedLedgerEntry,
    auxiliary: Option<PreparedAuxiliaryBundle>,
}
impl PreparedLedgerAppend {
    pub fn entry(&self) -> &SignedLedgerEntry {
        &self.entry
    }
    /// None is allowed only in independently configured inactive mode.
    pub fn auxiliary_envelope(&self) -> Option<&Value> {
        self.auxiliary.as_ref().map(|value| &value.envelope)
    }
    pub fn validate_auxiliary_receipt(
        &self,
        receipt: Option<&AuxiliaryAppendReceipt>,
    ) -> Result<(), AuxiliaryPreparationError> {
        match (&self.auxiliary, receipt) {
            (None, None) => Ok(()),
            (Some(expected), Some(receipt)) if &expected.expected_receipt == receipt => Ok(()),
            _ => Err(AuxiliaryPreparationError::InvalidReceipt),
        }
    }
    /// Reuse the existing global receipt contract; a valid auxiliary receipt
    /// never compensates for an inconsistent global receipt.
    pub fn validate_append_receipt(
        &self,
        global: AppendLedgerEntryOutcome,
        auxiliary: Option<&AuxiliaryAppendReceipt>,
    ) -> Result<AppendLedgerEntryOutcome, AuxiliaryPreparationError> {
        let global = crate::server::supabase::validate_append_receipt(&self.entry, global)
            .map_err(|_| AuxiliaryPreparationError::InvalidReceipt)?;
        self.validate_auxiliary_receipt(auxiliary)?;
        Ok(global)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuxiliaryAppendReceipt {
    activation_digest: String,
    global_ledger_entry_id: String,
    global_sequence_no: u64,
    global_entry_hash: String,
    bundle_digest: String,
    signature: String,
    link_count: usize,
    chain_links: Vec<ReceiptLink>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptLink {
    chain_type: String,
    chain_id: String,
    chain_sequence_no: u64,
    chain_previous_entry_hash: String,
}
/// Absence/null is compatible only for inactive writes. Active batch receipts
/// must contain every entry in submitted order, including empty membership.
pub fn validate_auxiliary_batch_receipts(
    prepared: &[PreparedLedgerAppend],
    receipts: Option<&[Option<AuxiliaryAppendReceipt>]>,
) -> Result<(), AuxiliaryPreparationError> {
    let first = prepared
        .first()
        .ok_or(AuxiliaryPreparationError::InvalidReceipt)?;
    let active = first.auxiliary.is_some();
    if prepared
        .iter()
        .any(|entry| entry.auxiliary.is_some() != active)
    {
        return Err(AuxiliaryPreparationError::InvalidReceipt);
    }
    match receipts {
        None if !active => Ok(()),
        Some(receipts) if receipts.len() == prepared.len() => {
            for (entry, receipt) in prepared.iter().zip(receipts) {
                entry.validate_auxiliary_receipt(receipt.as_ref())?;
            }
            Ok(())
        }
        _ => Err(AuxiliaryPreparationError::InvalidReceipt),
    }
}

impl LedgerAppender {
    /// Pure preparation, not a new writer or change to current sign_entries.
    /// Reconciliation supplies its previously observed head in the last
    /// argument; a later head is never substituted for it.
    pub fn prepare_entries_with_auxiliary(
        &self,
        drafts: &[LedgerAppendDraft],
        snapshot: ObservedAuxiliarySnapshot,
        expectation: AuxiliaryWriteExpectation<'_>,
        previously_observed_global_head: Option<LedgerChainHead>,
    ) -> Result<Vec<PreparedLedgerAppend>, AuxiliaryPreparationError> {
        prepare_entries(
            drafts,
            &self.signing_key,
            snapshot,
            expectation,
            previously_observed_global_head,
        )
    }
}

fn prepare_entries(
    drafts: &[LedgerAppendDraft],
    signing_key: &LedgerSigningKey,
    snapshot: ObservedAuxiliarySnapshot,
    expectation: AuxiliaryWriteExpectation<'_>,
    previously_observed_global_head: Option<LedgerChainHead>,
) -> Result<Vec<PreparedLedgerAppend>, AuxiliaryPreparationError> {
    let request = auxiliary_head_request(drafts)?;
    let mut seen_ids = HashSet::new();
    if drafts
        .iter()
        .any(|draft| !seen_ids.insert(&draft.ledger_entry_id))
    {
        return Err(AuxiliaryPreparationError::DuplicateEntryId);
    }
    let (mut global_head, mut active) = match (snapshot, expectation) {
        (
            ObservedAuxiliarySnapshot::Inactive { global_head },
            AuxiliaryWriteExpectation::Inactive,
        ) => (global_head, None),
        (
            ObservedAuxiliarySnapshot::Active {
                global_head,
                activation,
                observed_activation_digest,
                heads,
            },
            AuxiliaryWriteExpectation::Active {
                activation_digest,
                activation_prior_head,
                activation_key,
            },
        ) => {
            if observed_activation_digest != activation_digest
                || heads
                    .iter()
                    .map(|(chain, _)| chain)
                    .ne(request.chains().iter())
            {
                return Err(AuxiliaryPreparationError::ScopeMismatch);
            }
            if activation_prior_head.last_sequence_no() > global_head.last_sequence_no()
                || (activation_prior_head.last_sequence_no() == global_head.last_sequence_no()
                    && activation_prior_head != global_head)
            {
                return Err(AuxiliaryPreparationError::HeadMismatch);
            }
            let verified =
                activation.verify(activation_digest, activation_prior_head, activation_key)?;
            let delta = global_head.last_sequence_no() - activation_prior_head.last_sequence_no();
            if heads.iter().any(|(_, head)| {
                head.last_sequence_no() > delta
                    || (head.last_sequence_no() == 0
                        && head.last_entry_hash() != LedgerHash::genesis())
            }) {
                return Err(AuxiliaryPreparationError::HeadMismatch);
            }
            (global_head, Some((verified, activation_digest, heads)))
        }
        _ => return Err(AuxiliaryPreparationError::InvalidMode),
    };
    if previously_observed_global_head.is_some_and(|head| head != global_head)
        || (global_head.last_sequence_no() == 0
            && global_head.last_entry_hash() != LedgerHash::genesis())
    {
        return Err(AuxiliaryPreparationError::HeadMismatch);
    }
    let mut prepared = Vec::with_capacity(drafts.len());
    for draft in drafts {
        let entry = draft.sign_with_chain_head(global_head, signing_key)?;
        let auxiliary = if let Some((verified, activation_digest, heads)) = &mut active {
            Some(prepare_active_bundle(
                verified,
                *activation_digest,
                heads,
                &entry,
                signing_key,
            )?)
        } else {
            None
        };
        global_head = LedgerChainHead::new(entry.sequence_no().get(), entry.entry_hash())?;
        prepared.push(PreparedLedgerAppend { entry, auxiliary });
    }
    Ok(prepared)
}

fn prepare_active_bundle(
    activation: &VerifiedAuxiliaryActivation,
    activation_digest: LedgerHash,
    union_heads: &mut [(AuxiliaryChainId, LedgerChainHead)],
    entry: &SignedLedgerEntry,
    signing_key: &LedgerSigningKey,
) -> Result<PreparedAuxiliaryBundle, AuxiliaryPreparationError> {
    let heads = entry_auxiliary_membership(entry)
        .into_iter()
        .map(|chain| {
            let (_, head) = union_heads
                .iter()
                .find(|(candidate, _)| candidate == &chain)
                .ok_or(AuxiliaryPreparationError::ScopeMismatch)?;
            Ok((chain, *head))
        })
        .collect::<Result<Vec<_>, AuxiliaryPreparationError>>()?;
    let signed = SignedAuxiliaryLinks::sign(activation, entry, &heads, signing_key)?;
    let (bundle, digest) = signed.rpc_bundle_with_digest(
        activation,
        entry,
        &heads,
        &signing_key.verification_key(),
    )?;
    let expected_receipt = AuxiliaryAppendReceipt {
        activation_digest: activation_digest.to_hex(),
        global_ledger_entry_id: entry.ledger_entry_id().as_canonical_string(),
        global_sequence_no: entry.sequence_no().get(),
        global_entry_hash: entry.entry_hash().to_hex(),
        bundle_digest: digest.to_hex(),
        signature: signed.signature().to_lower_hex(),
        link_count: signed.links().len(),
        chain_links: signed
            .links()
            .iter()
            .map(|link| ReceiptLink {
                chain_type: link.chain.chain_type().to_owned(),
                chain_id: link.chain.canonical_id(),
                chain_sequence_no: link.sequence_no.get(),
                chain_previous_entry_hash: link.previous_global_entry_hash.to_hex(),
            })
            .collect(),
    };
    for link in signed.links() {
        let (_, head) = union_heads
            .iter_mut()
            .find(|(chain, _)| chain == &link.chain)
            .ok_or(AuxiliaryPreparationError::ScopeMismatch)?;
        *head = LedgerChainHead::new(link.sequence_no.get(), entry.entry_hash())?;
    }
    Ok(PreparedAuxiliaryBundle {
        envelope: serde_json::json!({"bundle":bundle,"bundle_digest":digest.to_hex()}),
        expected_receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditEventId, RequestId};
    use crate::ledger::{
        AuxiliaryActivation, LedgerEntryId, LedgerEntryType, LedgerPayload, LedgerResult,
        LedgerSignatureKeyVersion,
    };
    use crate::server::ledger_appender::LedgerAppendDraftParts;
    use crate::types::{SecretId, SourceEventAt};
    use zeroize::Zeroize;

    fn key(version: u32) -> LedgerSigningKey {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).unwrap();
        let key = LedgerSigningKey::from_secret_key_bytes(
            LedgerSignatureKeyVersion::new(version).unwrap(),
            &bytes,
        )
        .unwrap();
        bytes.zeroize();
        key
    }

    fn draft(secret: &SecretId, purge: bool) -> LedgerAppendDraft {
        let entry_type = if purge {
            LedgerEntryType::SecretVersionPurged
        } else {
            LedgerEntryType::SecretVersionCreated
        };
        let payload = if purge {
            serde_json::json!({"key_version":1,"retention_limit":4,"version":1})
        } else {
            serde_json::json!({"algorithm":"xchacha20-poly1305","classification":"confidential","key_version":1,"version":5})
        };
        LedgerAppendDraft::new(LedgerAppendDraftParts {
            ledger_entry_id: LedgerEntryId::generate().unwrap(),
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
            payload: LedgerPayload::new(entry_type, payload).unwrap(),
        })
        .unwrap()
    }

    fn snapshot(
        drafts: &[LedgerAppendDraft],
        activation: AuxiliaryActivation,
        global_head: LedgerChainHead,
        digest: LedgerHash,
    ) -> ObservedAuxiliarySnapshot {
        ObservedAuxiliarySnapshot::Active {
            global_head,
            activation,
            observed_activation_digest: digest,
            heads: auxiliary_head_request(drafts)
                .unwrap()
                .chains()
                .iter()
                .cloned()
                .map(|chain| (chain, LedgerChainHead::genesis()))
                .collect(),
        }
    }

    fn active_fixture() -> Vec<PreparedLedgerAppend> {
        let activation_key = key(1);
        let current_key = key(2);
        let activation_public = activation_key.verification_key();
        let genesis = LedgerChainHead::genesis();
        let activation = AuxiliaryActivation::sign(genesis, &activation_key).unwrap();
        let digest = activation.digest().unwrap();
        let secret = SecretId::generate().unwrap();
        let drafts = [draft(&secret, false), draft(&secret, true)];
        prepare_entries(
            &drafts,
            &current_key,
            snapshot(&drafts, activation, genesis, digest),
            AuxiliaryWriteExpectation::Active {
                activation_digest: digest,
                activation_prior_head: genesis,
                activation_key: &activation_public,
            },
            Some(genesis),
        )
        .unwrap()
    }

    #[test]
    fn current_create_purge_batch_advances_global_and_all_auxiliary_heads() {
        let records = active_fixture();
        assert_eq!(records.len(), 2);
        let first = &records[0];
        let second = &records[1];
        assert_eq!(first.entry().sequence_no().get(), 1);
        assert_eq!(second.entry().sequence_no().get(), 2);
        assert_eq!(
            second.entry().previous_entry_hash(),
            first.entry().entry_hash()
        );
        let first_bundle = &first.auxiliary_envelope().unwrap()["bundle"];
        let second_bundle = &second.auxiliary_envelope().unwrap()["bundle"];
        assert_eq!(first_bundle["signature_key_version"], 2);
        assert_eq!(first_bundle["chain_links"].as_array().unwrap().len(), 2);
        for i in 0..2 {
            assert_eq!(first_bundle["chain_links"][i]["chain_sequence_no"], 1);
            assert_eq!(second_bundle["chain_links"][i]["chain_sequence_no"], 2);
            assert_eq!(
                second_bundle["chain_links"][i]["chain_previous_entry_hash"],
                first.entry().entry_hash().to_hex()
            );
        }
        assert_eq!(
            first.auxiliary_envelope().unwrap()["bundle_digest"],
            first
                .auxiliary
                .as_ref()
                .unwrap()
                .expected_receipt
                .bundle_digest
        );
        let canonical: Value =
            serde_json::from_slice(first.entry().canonical_payload().as_bytes()).unwrap();
        assert!(canonical.get("chain_links").is_none());
        assert!(canonical.get("bundle_digest").is_none());
    }

    #[test]
    fn active_receipt_requires_global_and_auxiliary_exact_correspondence() {
        let records = active_fixture();
        let record = &records[0];
        let entry = record.entry();
        let valid = AppendLedgerEntryOutcome::new(
            entry.ledger_entry_id().clone(),
            entry.sequence_no(),
            entry.entry_hash(),
            LedgerChainHead::new(entry.sequence_no().get(), entry.entry_hash()).unwrap(),
            false,
        );
        let expected = record.auxiliary.as_ref().unwrap().expected_receipt.clone();
        let value = serde_json::to_value(&expected).unwrap();
        let decoded: AuxiliaryAppendReceipt = serde_json::from_value(value.clone()).unwrap();
        assert!(
            record
                .validate_append_receipt(valid.clone(), Some(&decoded))
                .is_ok()
        );
        assert!(record.validate_append_receipt(valid.clone(), None).is_err());
        assert!(
            record
                .validate_append_receipt(
                    AppendLedgerEntryOutcome::new(
                        records[1].entry().ledger_entry_id().clone(),
                        entry.sequence_no(),
                        entry.entry_hash(),
                        valid.chain_head(),
                        false
                    ),
                    Some(&decoded)
                )
                .is_err()
        );
        for (field, changed) in [
            ("activation_digest", serde_json::json!("f".repeat(64))),
            (
                "global_ledger_entry_id",
                serde_json::json!(records[1].entry().ledger_entry_id().as_canonical_string()),
            ),
            ("global_sequence_no", serde_json::json!(2)),
            ("global_entry_hash", serde_json::json!("f".repeat(64))),
            ("bundle_digest", serde_json::json!("f".repeat(64))),
            ("signature", serde_json::json!("f".repeat(128))),
            ("link_count", serde_json::json!(1)),
            ("chain_links", serde_json::json!([])),
        ] {
            let mut bad = value.clone();
            bad[field] = changed;
            let bad: AuxiliaryAppendReceipt = serde_json::from_value(bad).unwrap();
            assert!(
                record
                    .validate_append_receipt(valid.clone(), Some(&bad))
                    .is_err(),
                "{field}"
            );
        }
        let mut bad = value.clone();
        bad["chain_links"].as_array_mut().unwrap().reverse();
        assert!(
            record
                .validate_auxiliary_receipt(Some(&serde_json::from_value(bad).unwrap()))
                .is_err()
        );
        let mut unknown = value.clone();
        unknown["unexpected"] = Value::Null;
        assert!(serde_json::from_value::<AuxiliaryAppendReceipt>(unknown).is_err());
        let mut omitted = value.clone();
        omitted.as_object_mut().unwrap().remove("bundle_digest");
        assert!(serde_json::from_value::<AuxiliaryAppendReceipt>(omitted).is_err());
        let duplicate =
            serde_json::to_string(&value)
                .unwrap()
                .replacen('{', "{\"link_count\":2,", 1);
        assert!(serde_json::from_str::<AuxiliaryAppendReceipt>(&duplicate).is_err());
    }

    #[test]
    fn batch_receipts_are_ordered_complete_and_not_duplicated() {
        let records = active_fixture();
        let receipts = records
            .iter()
            .map(|r| Some(r.auxiliary.as_ref().unwrap().expected_receipt.clone()))
            .collect::<Vec<_>>();
        assert!(validate_auxiliary_batch_receipts(&records, Some(&receipts)).is_ok());
        assert!(validate_auxiliary_batch_receipts(&records, None).is_err());
        assert!(validate_auxiliary_batch_receipts(&records, Some(&receipts[..1])).is_err());
        assert!(
            validate_auxiliary_batch_receipts(&records, Some(&[receipts[0].clone(), None]))
                .is_err()
        );
        assert!(
            validate_auxiliary_batch_receipts(
                &records,
                Some(&[receipts[1].clone(), receipts[0].clone()])
            )
            .is_err()
        );
        assert!(
            validate_auxiliary_batch_receipts(
                &records,
                Some(&[receipts[0].clone(), receipts[0].clone()])
            )
            .is_err()
        );
        assert!(
            validate_auxiliary_batch_receipts(
                &records,
                Some(&[
                    receipts[0].clone(),
                    receipts[1].clone(),
                    receipts[1].clone()
                ])
            )
            .is_err()
        );
    }

    #[test]
    fn inactive_mode_preserves_legacy_receipt_and_scheduler_head_is_not_replaced() {
        let key = key(1);
        let genesis = LedgerChainHead::genesis();
        let drafts = [draft(&SecretId::generate().unwrap(), false)];
        let records = prepare_entries(
            &drafts,
            &key,
            ObservedAuxiliarySnapshot::Inactive {
                global_head: genesis,
            },
            AuxiliaryWriteExpectation::Inactive,
            Some(genesis),
        )
        .unwrap();
        assert!(records[0].auxiliary_envelope().is_none());
        assert_eq!(
            records[0].entry().canonical_payload().as_bytes(),
            drafts[0]
                .sign_with_chain_head(genesis, &key)
                .unwrap()
                .canonical_payload()
                .as_bytes()
        );
        assert!(validate_auxiliary_batch_receipts(&records, None).is_ok());
        assert!(validate_auxiliary_batch_receipts(&records, Some(&[None])).is_ok());
        let changed = LedgerChainHead::new(1, LedgerHash::from_bytes(&[1; 32]).unwrap()).unwrap();
        assert!(matches!(
            prepare_entries(
                &drafts,
                &key,
                ObservedAuxiliarySnapshot::Inactive {
                    global_head: changed
                },
                AuxiliaryWriteExpectation::Inactive,
                Some(genesis)
            ),
            Err(AuxiliaryPreparationError::HeadMismatch)
        ));
        let duplicate = [drafts[0].clone(), drafts[0].clone()];
        assert!(matches!(
            prepare_entries(
                &duplicate,
                &key,
                ObservedAuxiliarySnapshot::Inactive {
                    global_head: genesis
                },
                AuxiliaryWriteExpectation::Inactive,
                None
            ),
            Err(AuxiliaryPreparationError::DuplicateEntryId)
        ));
    }

    #[test]
    fn active_preparation_rejects_missing_or_foreign_observation() {
        let key = key(1);
        let public = key.verification_key();
        let genesis = LedgerChainHead::genesis();
        let activation = AuxiliaryActivation::sign(genesis, &key).unwrap();
        let digest = activation.digest().unwrap();
        let drafts = [draft(&SecretId::generate().unwrap(), false)];
        let expected = || AuxiliaryWriteExpectation::Active {
            activation_digest: digest,
            activation_prior_head: genesis,
            activation_key: &public,
        };
        assert!(matches!(
            prepare_entries(
                &drafts,
                &key,
                ObservedAuxiliarySnapshot::Inactive {
                    global_head: genesis
                },
                expected(),
                None
            ),
            Err(AuxiliaryPreparationError::InvalidMode)
        ));
        let mut bad = snapshot(&drafts, activation.clone(), genesis, digest);
        if let ObservedAuxiliarySnapshot::Active { heads, .. } = &mut bad {
            heads.clear();
        }
        assert!(matches!(
            prepare_entries(&drafts, &key, bad, expected(), None),
            Err(AuxiliaryPreparationError::ScopeMismatch)
        ));
        let foreign = snapshot(&drafts, activation, genesis, LedgerHash::genesis());
        assert!(matches!(
            prepare_entries(&drafts, &key, foreign, expected(), None),
            Err(AuxiliaryPreparationError::ScopeMismatch)
        ));
    }
}

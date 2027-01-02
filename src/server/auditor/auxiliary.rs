//! Read-only full-history auxiliary verification, including non-selected chains.
use super::AuditorCliError;
use crate::ledger::{
    AuxiliaryActivation, AuxiliaryChainId, AuxiliaryLink, LedgerChainHead, LedgerHash,
    LedgerSequenceNo, LedgerSignature, LedgerSignatureKeyVersion, SignedAuxiliaryLinks,
    entry_auxiliary_membership,
};
use crate::server::{config::AppConfig, supabase::SupabaseClient};
use crate::types::SecretId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const PAGE: u64 = 64;
const MAX_GLOBAL_ENTRIES: u64 = 1_000_000;
const MAX_CHAIN_HEADS: u64 = 100_000;
fn invalid() -> AuditorCliError {
    AuditorCliError::Ledger("auxiliary history is invalid or incomplete".to_owned())
}
fn changed() -> AuditorCliError {
    AuditorCliError::Ledger(
        "auxiliary observation changed; verification is inconclusive".to_owned(),
    )
}
fn rpc_failed() -> AuditorCliError {
    AuditorCliError::SupabaseRpc("auxiliary verification read failed".to_owned())
}
fn hash(s: &str) -> Result<LedgerHash, AuditorCliError> {
    let h = LedgerHash::from_hex(s).map_err(|_| invalid())?;
    if h.to_hex() != s {
        return Err(invalid());
    }
    Ok(h)
}
fn head(n: u64, h: &str) -> Result<LedgerChainHead, AuditorCliError> {
    let h = hash(h)?;
    if n > i64::MAX as u64 || (n == 0 && h != LedgerHash::genesis()) {
        return Err(invalid());
    }
    LedgerChainHead::new(n, h).map_err(|_| invalid())
}
fn chain(t: &str, id: &str) -> Result<AuxiliaryChainId, AuditorCliError> {
    let chain = match (t, id) {
        ("audit", "audit") => AuxiliaryChainId::Audit,
        ("restore_integrity", "restore_integrity") => AuxiliaryChainId::RestoreIntegrity,
        ("key_rotation", "key_rotation") => AuxiliaryChainId::KeyRotation,
        ("secret", id) => {
            let raw = id.strip_prefix("secret:").ok_or_else(invalid)?;
            if !matches!(raw.as_bytes().get(19), Some(b'8' | b'9' | b'a' | b'b')) {
                return Err(invalid());
            }
            AuxiliaryChainId::Secret(SecretId::parse(raw).map_err(|_| invalid())?)
        }
        _ => return Err(invalid()),
    };
    if chain.canonical_id() != id {
        return Err(invalid());
    }
    Ok(chain)
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct HeadWire {
    last_sequence_no: u64,
    last_entry_hash: String,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ActivationWire {
    schema: String,
    prior_global_sequence_no: u64,
    prior_global_entry_hash: String,
    signature_key_version: u32,
    activation_digest: String,
    signature: String,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Summary {
    global_head: HeadWire,
    activation: ActivationWire,
    set_count: u64,
    link_count: u64,
    head_count: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetWire {
    global_ledger_entry_id: String,
    global_sequence_no: u64,
    global_entry_hash: String,
    activation_digest: String,
    schema_version: u32,
    signature_key_version: u32,
    signature: String,
    link_count: usize,
    bundle_digest: String,
    chain_links: Vec<LinkWire>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkWire {
    chain_type: String,
    chain_id: String,
    chain_sequence_no: u64,
    chain_previous_entry_hash: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainHeadWire {
    activation_digest: String,
    chain_type: String,
    chain_id: String,
    last_sequence_no: u64,
    last_global_entry_hash: String,
}
#[derive(Serialize)]
struct VerifiedOutput {
    valid: bool,
    global_checked_count: u64,
    auxiliary_checked_count: u64,
    checked_chain_count: u64,
    chain_type: String,
    chain_id: String,
    chain_present: bool,
    chain_entry_count: u64,
    chain_last_entry_hash: String,
    activation_digest: String,
    global_last_sequence_no: u64,
    global_last_entry_hash: String,
}

pub(super) async fn run(config: &AppConfig, args: &[String]) -> Result<(), AuditorCliError> {
    let mut options = HashMap::new();
    let [command, rest @ ..] = args else {
        return Err(AuditorCliError::Usage(super::usage()));
    };
    if command != "verify-auxiliary" || rest.len() != 6 {
        return Err(AuditorCliError::Usage(super::usage()));
    }
    for pair in rest.chunks_exact(2) {
        if !matches!(pair[0].as_str(), "--chain-type" | "--chain-id" | "--format")
            || options.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(AuditorCliError::Usage(super::usage()));
        }
    }
    if options.get("--format") != Some(&"json") {
        return Err(AuditorCliError::Usage(super::usage()));
    }
    let selected = chain(
        options.get("--chain-type").copied().unwrap_or(""),
        options.get("--chain-id").copied().unwrap_or(""),
    )
    .map_err(|_| AuditorCliError::Usage(super::usage()))?;
    let output = verify_full_history(config, selected, None).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|_| invalid())?
    );
    Ok(())
}

pub(super) async fn verify_at_head(
    config: &AppConfig,
    expected: LedgerChainHead,
) -> Result<(), AuditorCliError> {
    verify_full_history(config, AuxiliaryChainId::KeyRotation, Some(expected)).await?;
    Ok(())
}

async fn verify_full_history(
    config: &AppConfig,
    selected: AuxiliaryChainId,
    expected: Option<LedgerChainHead>,
) -> Result<VerifiedOutput, AuditorCliError> {
    let pin = config
        .auxiliary_runtime_pin
        .as_ref()
        .ok_or_else(|| AuditorCliError::Config("independent activation pin required".to_owned()))?;
    let keys = config.auxiliary_verification_keys.as_ref().ok_or_else(|| {
        AuditorCliError::Config("independent public key registry required".to_owned())
    })?;
    let client = SupabaseClient::new(
        crate::server::config::build_outbound_http_client(config).map_err(|_| rpc_failed())?,
        config.supabase_url.clone(),
        config.supabase_service_role_key.clone(),
        config.supabase_publishable_key.clone(),
    );
    let summary: Summary = client
        .auxiliary_verification_summary()
        .await
        .map_err(|_| rpc_failed())?;
    let global = head(
        summary.global_head.last_sequence_no,
        &summary.global_head.last_entry_hash,
    )?;
    if expected.is_some_and(|head| head != global) {
        return Err(changed());
    }
    let prior = head(
        summary.activation.prior_global_sequence_no,
        &summary.activation.prior_global_entry_hash,
    )?;
    if summary.activation.schema != "mipsorcu.ledger.auxiliary.activation.v1"
        || prior != pin.activation_prior_head
        || hash(&summary.activation.activation_digest)? != pin.activation_digest
        || summary.activation.signature_key_version != pin.activation_key.key_version().get()
        || prior.last_sequence_no() > global.last_sequence_no()
    {
        return Err(invalid());
    }
    let expected_sets = global.last_sequence_no() - prior.last_sequence_no();
    if global.last_sequence_no() > MAX_GLOBAL_ENTRIES || summary.head_count > MAX_CHAIN_HEADS {
        return Err(AuditorCliError::Ledger(
            "auxiliary verifier resource limit exceeded".to_owned(),
        ));
    }
    if summary.set_count != expected_sets
        || summary.link_count > expected_sets * 3
        || summary.head_count > summary.link_count
    {
        return Err(invalid());
    }
    let activation = AuxiliaryActivation::from_stored_parts(
        prior,
        LedgerSignatureKeyVersion::new(summary.activation.signature_key_version)
            .map_err(|_| invalid())?,
        LedgerSignature::from_lower_hex(&summary.activation.signature).map_err(|_| invalid())?,
    );
    // The pinned prior is additionally checked against the global chain below.
    let activation = activation
        .verify(pin.activation_digest, prior, &pin.activation_key)
        .map_err(|_| invalid())?;
    let mut observed = LedgerChainHead::genesis();
    let mut computed = HashMap::<AuxiliaryChainId, LedgerChainHead>::new();
    let mut seen_ids = HashSet::new();
    let mut verified_links = 0u64;
    let mut start = 1u64;
    while start <= global.last_sequence_no() {
        let end = (start + PAGE - 1).min(global.last_sequence_no());
        let rows = client
            .export_bounded_ledger_verification_materials(
                LedgerSequenceNo::new(start).map_err(|_| invalid())?,
                LedgerSequenceNo::new(end).map_err(|_| invalid())?,
            )
            .await
            .map_err(|_| rpc_failed())?;
        if rows.len() as u64 != end - start + 1 {
            return Err(invalid());
        }
        let first_active = start.max(prior.last_sequence_no() + 1);
        let mut sets = if first_active <= end {
            let page: Vec<SetWire> = client
                .auxiliary_verification_sets(first_active, end)
                .await
                .map_err(|_| rpc_failed())?;
            if page.len() as u64 != end - first_active + 1 {
                return Err(invalid());
            }
            page.into_iter()
        } else {
            Vec::new().into_iter()
        };
        for row in rows {
            let entry = super::verify_trusted_global_row(&row, &mut observed, &mut seen_ids, keys)?;
            let key = keys
                .iter()
                .find(|key| key.key_version() == entry.signature_key_version())
                .ok_or_else(invalid)?;
            if entry.sequence_no().get() == prior.last_sequence_no() && observed != prior {
                return Err(invalid());
            }
            if entry.sequence_no().get() <= prior.last_sequence_no() {
                continue;
            }
            let record = sets.next().ok_or_else(invalid)?;
            if record.schema_version != 1
                || record.signature_key_version != entry.signature_key_version().get()
                || record.global_ledger_entry_id != entry.ledger_entry_id().as_canonical_string()
                || record.global_sequence_no != entry.sequence_no().get()
                || hash(&record.global_entry_hash)? != entry.entry_hash()
                || hash(&record.activation_digest)? != pin.activation_digest
                || record.link_count != record.chain_links.len()
                || record.link_count > 3
            {
                return Err(invalid());
            }
            let links = record
                .chain_links
                .into_iter()
                .map(|link| {
                    Ok(AuxiliaryLink {
                        chain: chain(&link.chain_type, &link.chain_id)?,
                        sequence_no: LedgerSequenceNo::new(link.chain_sequence_no)
                            .map_err(|_| invalid())?,
                        previous_global_entry_hash: hash(&link.chain_previous_entry_hash)?,
                    })
                })
                .collect::<Result<Vec<_>, AuditorCliError>>()?;
            let signed = SignedAuxiliaryLinks::from_stored_parts(
                links,
                LedgerSignature::from_lower_hex(&record.signature).map_err(|_| invalid())?,
            );
            let expected = entry_auxiliary_membership(&entry)
                .into_iter()
                .map(|id| {
                    let h = computed
                        .get(&id)
                        .copied()
                        .unwrap_or_else(LedgerChainHead::genesis);
                    (id, h)
                })
                .collect::<Vec<_>>();
            let (_, digest) = signed
                .rpc_bundle_with_digest(&activation, &entry, &expected, key)
                .map_err(|_| invalid())?;
            if digest != hash(&record.bundle_digest)? {
                return Err(invalid());
            }
            for link in signed.links() {
                computed.insert(
                    link.chain.clone(),
                    LedgerChainHead::new(link.sequence_no.get(), entry.entry_hash())
                        .map_err(|_| invalid())?,
                );
            }
            if computed.len() as u64 > MAX_CHAIN_HEADS {
                return Err(invalid());
            }
            verified_links += record.link_count as u64;
        }
        if sets.next().is_some() {
            return Err(invalid());
        }
        start = end + 1;
    }
    if observed != global
        || computed.len() as u64 != summary.head_count
        || verified_links != summary.link_count
    {
        return Err(invalid());
    }
    let chain_present = computed.contains_key(&selected);
    let selected_head = computed
        .get(&selected)
        .copied()
        .unwrap_or_else(LedgerChainHead::genesis);
    // Compare every persisted head using keyset pages, including chains not
    // requested by the operator. Missing and extra heads fail closed.
    let mut after: Option<String> = None;
    loop {
        let rows: Vec<ChainHeadWire> = client
            .auxiliary_verification_heads(after.as_deref(), PAGE as u32)
            .await
            .map_err(|_| rpc_failed())?;
        if rows.len() as u64 > PAGE {
            return Err(invalid());
        }
        if rows.is_empty() {
            break;
        }
        for row in rows {
            if after.as_ref().is_some_and(|value| value >= &row.chain_id)
                || hash(&row.activation_digest)? != pin.activation_digest
            {
                return Err(invalid());
            }
            let id = chain(&row.chain_type, &row.chain_id)?;
            if computed.remove(&id)
                != Some(head(row.last_sequence_no, &row.last_global_entry_hash)?)
            {
                return Err(invalid());
            }
            after = Some(row.chain_id);
        }
    }
    if !computed.is_empty() {
        return Err(invalid());
    }
    let final_summary: Summary = client
        .auxiliary_verification_summary()
        .await
        .map_err(|_| rpc_failed())?;
    if final_summary != summary {
        return Err(changed());
    }
    let output = VerifiedOutput {
        valid: true,
        global_checked_count: global.last_sequence_no(),
        auxiliary_checked_count: expected_sets,
        checked_chain_count: summary.head_count,
        chain_type: selected.chain_type().to_owned(),
        chain_id: selected.canonical_id(),
        chain_present,
        chain_entry_count: selected_head.last_sequence_no(),
        chain_last_entry_hash: selected_head.last_entry_hash().to_hex(),
        activation_digest: pin.activation_digest.to_hex(),
        global_last_sequence_no: global.last_sequence_no(),
        global_last_entry_hash: global.last_entry_hash().to_hex(),
    };
    Ok(output)
}

//! Owner-executed activation plan. The CLI does not execute its SQL.
use super::{auditor::verify_trusted_global_row, config::AppConfig, supabase::SupabaseClient};
use crate::ledger::{AuxiliaryActivation, LedgerChainHead, LedgerHash, LedgerSequenceNo};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
const PAGE: u64 = 64;
const MAX_GLOBAL_ENTRIES: u64 = 1_000_000;

pub(super) fn usage() -> String {
    "usage:\n  mipsorcu auxiliary activation-plan --expected-global-sequence <n> --expected-global-hash <64-lower-hex> --format json".to_owned()
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct HeadWire {
    last_sequence_no: u64,
    last_entry_hash: String,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Summary {
    global_head: HeadWire,
    activation: Value,
    set_count: u64,
    link_count: u64,
    head_count: u64,
}
fn invalid() -> String {
    "auxiliary activation plan rejected; no database mutation".to_owned()
}

pub(super) async fn run_cli(config: AppConfig, args: &[String]) -> Result<(), String> {
    if matches!(args,[flag] if flag=="--help"||flag=="-h")
        || matches!(args,[command,flag] if command=="activation-plan"&&(flag=="--help"||flag=="-h"))
    {
        println!("{}", usage());
        return Ok(());
    }
    let [command, rest @ ..] = args else {
        return Err(usage());
    };
    if command != "activation-plan" || rest.len() != 6 {
        return Err(usage());
    }
    let mut options = HashMap::new();
    for pair in rest.chunks_exact(2) {
        if !matches!(
            pair[0].as_str(),
            "--expected-global-sequence" | "--expected-global-hash" | "--format"
        ) || options.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(usage());
        }
    }
    if options.get("--format") != Some(&"json") {
        return Err(usage());
    }
    let seq = options
        .get("--expected-global-sequence")
        .ok_or_else(usage)?;
    let n: u64 = seq.parse().map_err(|_| usage())?;
    let h = options.get("--expected-global-hash").ok_or_else(usage)?;
    let hash = LedgerHash::from_hex(h).map_err(|_| usage())?;
    if n.to_string() != *seq
        || hash.to_hex() != *h
        || n > MAX_GLOBAL_ENTRIES
        || (n == 0 && hash != LedgerHash::genesis())
    {
        return Err(usage());
    }
    let expected = LedgerChainHead::new(n, hash).map_err(|_| usage())?;
    // Planning is deliberately distinct from a declared running writer pin.
    if config.auxiliary_runtime_pin.is_some() {
        return Err(invalid());
    }
    let keys = config
        .auxiliary_verification_keys
        .as_ref()
        .ok_or_else(invalid)?;
    let key = config.ledger_signing_key.verification_key();
    if key.key_version().get() > i32::MAX as u32
        || !keys
            .iter()
            .any(|p| p.key_version() == key.key_version() && p.as_bytes() == key.as_bytes())
    {
        return Err(invalid());
    }
    let client = SupabaseClient::new(
        super::config::build_outbound_http_client(&config).map_err(|_| invalid())?,
        config.supabase_url.clone(),
        config.supabase_service_role_key.clone(),
        config.supabase_publishable_key.clone(),
    );
    let initial: Summary = client
        .auxiliary_verification_summary()
        .await
        .map_err(|_| invalid())?;
    if !initial.activation.is_null()
        || initial.set_count != 0
        || initial.link_count != 0
        || initial.head_count != 0
        || initial.global_head.last_sequence_no != n
        || initial.global_head.last_entry_hash != hash.to_hex()
    {
        return Err(invalid());
    }
    client
        .ensure_active_ledger_signing_public_key(&key)
        .await
        .map_err(|_| invalid())?;
    let mut observed = LedgerChainHead::genesis();
    let mut seen_ids = HashSet::new();
    let mut start = 1;
    while start <= n {
        let end = (start + PAGE - 1).min(n);
        let rows = client
            .export_bounded_ledger_verification_materials(
                LedgerSequenceNo::new(start).map_err(|_| invalid())?,
                LedgerSequenceNo::new(end).map_err(|_| invalid())?,
            )
            .await
            .map_err(|_| invalid())?;
        if rows.len() as u64 != end - start + 1 {
            return Err(invalid());
        }
        for row in rows {
            verify_trusted_global_row(&row, &mut observed, &mut seen_ids, keys)
                .map_err(|_| invalid())?;
        }
        start = end + 1;
    }
    let final_summary: Summary = client
        .auxiliary_verification_summary()
        .await
        .map_err(|_| invalid())?;
    if observed != expected || initial != final_summary {
        return Err("auxiliary activation observation changed; no plan emitted".to_owned());
    }
    // Sign only after the entire independently expected prefix is verified.
    let activation =
        AuxiliaryActivation::sign(expected, &config.ledger_signing_key).map_err(|_| invalid())?;
    let digest = activation.digest().map_err(|_| invalid())?;
    activation
        .verify(digest, expected, &key)
        .map_err(|_| invalid())?;
    let public_key = hex::encode(key.as_bytes());
    let sig = activation.signature().to_lower_hex();
    let v = key.key_version().get();
    // All SQL interpolations are canonical numeric/hex encodings; neither
    // deployment URL nor caller-provided text is inserted into SQL.
    let sql = format!(
        "select public.ledger_activate_auxiliary(1,{n},decode('{}','hex'),decode('{}','hex'),{v},decode('{public_key}','hex'),decode('{sig}','hex'));",
        hash.to_hex(),
        digest.to_hex()
    );
    let output = json!({"database_mutated":false,"requires_owner_execution":true,"global_checked_count":n,
        "activation":{"schema":"mipsorcu.ledger.auxiliary.activation.v1","prior_global_sequence_no":n,"prior_global_entry_hash":hash.to_hex(),"signature_key_version":v,"activation_digest":digest.to_hex(),"signature":sig},
        "operator_pin":{"schema":"mipsorcu.ledger.auxiliary.operator-pin.v1","deployment_url":config.supabase_url,"prior_global_sequence_no":n,"prior_global_entry_hash":hash.to_hex(),"signature_key_version":v,"activation_digest":digest.to_hex(),"public_key":public_key},"owner_sql":sql});
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|_| invalid())?
    );
    Ok(())
}

//! Read-only SBC plan for the separately executed owner-only legacy RPC cutover.
use super::KeyRotationCliError;
use crate::ledger::{
    LedgerChainHead, LedgerEntryId, LedgerEntryType, LedgerHash, LedgerResult, LedgerSequenceNo,
    SignedLedgerEntry,
};
use crate::server::{auditor, config::AppConfig, supabase::SupabaseClient};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, HashSet};

const MAX_ENTRIES: u64 = 1_000_000;
const PAGE: u64 = 64;
const PLAN_DOMAIN: &[u8] = b"mipsorcu.key-rotation.legacy-rewrap-retirement.v1\0";

fn rejected() -> KeyRotationCliError {
    // Plan failures do not enter the incident-writing CLI path.
    KeyRotationCliError::Usage("legacy retirement plan rejected; no database mutation".into())
}
fn usage_error() -> KeyRotationCliError {
    KeyRotationCliError::Usage(super::usage())
}
fn canonical_hash(s: &str) -> Result<LedgerHash, KeyRotationCliError> {
    let hash = LedgerHash::from_hex(s).map_err(|_| rejected())?;
    if hash.to_hex() != s {
        return Err(rejected());
    }
    Ok(hash)
}
struct Options {
    old_version: u32,
    new_version: u32,
    head: LedgerChainHead,
    completion_id: LedgerEntryId,
}
fn parse(args: &[String]) -> Result<Options, KeyRotationCliError> {
    if args.len() != 12 {
        return Err(usage_error());
    }
    let mut options = HashMap::new();
    for pair in args.chunks_exact(2) {
        if !matches!(
            pair[0].as_str(),
            "--old-key-version"
                | "--new-key-version"
                | "--expected-global-sequence"
                | "--expected-global-hash"
                | "--completion-entry-id"
                | "--format"
        ) || options.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(usage_error());
        }
    }
    if options.get("--format") != Some(&"json") {
        return Err(usage_error());
    }
    let integer = |flag| -> Result<u32, KeyRotationCliError> {
        let raw = options.get(flag).ok_or_else(usage_error)?;
        let value: u32 = raw.parse().map_err(|_| usage_error())?;
        if value == 0 || value > i32::MAX as u32 || value.to_string() != *raw {
            return Err(usage_error());
        }
        Ok(value)
    };
    let old_version = integer("--old-key-version")?;
    let new_version = integer("--new-key-version")?;
    if old_version == new_version {
        return Err(usage_error());
    }
    let raw = options
        .get("--expected-global-sequence")
        .ok_or_else(usage_error)?;
    let sequence: u64 = raw.parse().map_err(|_| usage_error())?;
    if sequence == 0 || sequence > MAX_ENTRIES || sequence.to_string() != *raw {
        return Err(usage_error());
    }
    let hash = canonical_hash(
        options
            .get("--expected-global-hash")
            .ok_or_else(usage_error)?,
    )
    .map_err(|_| usage_error())?;
    let completion = options
        .get("--completion-entry-id")
        .ok_or_else(usage_error)?;
    let completion_id = LedgerEntryId::parse(completion).map_err(|_| usage_error())?;
    if completion_id.as_canonical_string() != *completion {
        return Err(usage_error());
    }
    Ok(Options {
        old_version,
        new_version,
        head: LedgerChainHead::new(sequence, hash).map_err(|_| usage_error())?,
        completion_id,
    })
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct HeadWire {
    last_sequence_no: u64,
    last_entry_hash: String,
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Completion {
    id: String,
    sequence_no: u64,
    entry_hash: String,
    request_id: String,
    source_event_id: String,
}
fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}
#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    schema: String,
    global_head: HeadWire,
    #[serde(deserialize_with = "required_nullable")]
    activation_digest: Option<String>,
    old_key_dependencies: u64,
    legacy_rows: u64,
    migration_failures: u64,
    inconsistent_rows: u64,
    #[serde(deserialize_with = "required_nullable")]
    completion: Option<Completion>,
    old_list_execute: bool,
    old_apply_execute: bool,
    other_old_execute_count: u64,
    remaining_service_grants: u64,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AuxiliarySummary {
    global_head: HeadWire,
    activation: Value,
    set_count: u64,
    link_count: u64,
    head_count: u64,
}
fn validate_snapshot<'a>(
    snapshot: &'a Snapshot,
    options: &Options,
) -> Result<&'a Completion, KeyRotationCliError> {
    if snapshot.schema != "mipsorcu.key-rotation.retirement-snapshot.v1"
        || snapshot.global_head.last_sequence_no != options.head.last_sequence_no()
        || canonical_hash(&snapshot.global_head.last_entry_hash)? != options.head.last_entry_hash()
        || snapshot.old_key_dependencies != 0
        || snapshot.legacy_rows != 0
        || snapshot.migration_failures != 0
        || snapshot.inconsistent_rows != 0
        || !snapshot.old_list_execute
        || !snapshot.old_apply_execute
        || snapshot.other_old_execute_count != 0
        || snapshot.remaining_service_grants != 8
    {
        return Err(rejected());
    }
    let completion = snapshot.completion.as_ref().ok_or_else(rejected)?;
    if completion.id != options.completion_id.as_canonical_string()
        || completion.sequence_no == 0
        || completion.sequence_no > options.head.last_sequence_no()
    {
        return Err(rejected());
    }
    canonical_hash(&completion.entry_hash)?;
    Ok(completion)
}
fn matches_completion(
    entry: &SignedLedgerEntry,
    completion: &Completion,
    options: &Options,
) -> bool {
    entry.ledger_entry_id() == &options.completion_id
        && entry.sequence_no().get() == completion.sequence_no
        && entry.entry_hash().to_hex() == completion.entry_hash
        && entry.request_id().as_canonical_string() == completion.request_id
        && entry
            .source_event_id()
            .is_some_and(|id| id.as_canonical_string() == completion.source_event_id)
        && entry.entry_type() == LedgerEntryType::KeyRotationCompleted
        && entry.result() == LedgerResult::Success
        && entry.payload().as_value()
            == json!({"old_key_version":options.old_version,"new_key_version":options.new_version,"remaining_count":0})
}
#[derive(Serialize)]
struct Plan<'a> {
    schema: &'static str,
    deployment_digest: String,
    old_key_version: u32,
    new_key_version: u32,
    signature_key_version: u32,
    public_key: String,
    snapshot: &'a Snapshot,
}

pub(super) async fn run(config: &AppConfig, args: &[String]) -> Result<(), KeyRotationCliError> {
    let options = parse(args)?;
    let keys = config
        .auxiliary_verification_keys
        .as_ref()
        .ok_or_else(rejected)?;
    let key = config.ledger_signing_key.verification_key();
    if key.key_version().get() > i32::MAX as u32
        || !keys
            .iter()
            .any(|p| p.key_version() == key.key_version() && p.as_bytes() == key.as_bytes())
    {
        return Err(rejected());
    }
    let client = SupabaseClient::new(
        crate::server::config::build_outbound_http_client(config).map_err(|_| rejected())?,
        config.supabase_url.clone(),
        config.supabase_service_role_key.clone(),
        config.supabase_publishable_key.clone(),
    );
    let id = options.completion_id.as_canonical_string();
    let initial: Snapshot = client
        .key_rotation_retirement_snapshot(options.old_version, options.new_version, &id)
        .await
        .map_err(|_| rejected())?;
    let completion = validate_snapshot(&initial, &options)?;
    let summary: AuxiliarySummary = client
        .auxiliary_verification_summary()
        .await
        .map_err(|_| rejected())?;
    if summary.global_head != initial.global_head {
        return Err(rejected());
    }
    match (&initial.activation_digest, &config.auxiliary_runtime_pin) {
        (None, None)
            if summary.activation.is_null()
                && summary.set_count == 0
                && summary.link_count == 0
                && summary.head_count == 0 => {}
        (Some(digest), Some(pin))
            if canonical_hash(digest)? == pin.activation_digest
                && summary.activation["activation_digest"].as_str() == Some(digest.as_str()) =>
        {
            auditor::verify_auxiliary_at_head(config, options.head)
                .await
                .map_err(|_| rejected())?;
        }
        _ => return Err(rejected()),
    }
    client
        .ensure_active_ledger_signing_public_key(&key)
        .await
        .map_err(|_| rejected())?;
    let mut observed = LedgerChainHead::genesis();
    let mut seen = HashSet::new();
    let mut found = false;
    let mut start = 1;
    while start <= options.head.last_sequence_no() {
        let end = (start + PAGE - 1).min(options.head.last_sequence_no());
        let material = client
            .export_bounded_ledger_verification_materials(
                LedgerSequenceNo::new(start).map_err(|_| rejected())?,
                LedgerSequenceNo::new(end).map_err(|_| rejected())?,
            )
            .await
            .map_err(|_| rejected())?;
        if material.len() as u64 != end - start + 1 {
            return Err(rejected());
        }
        for row in material {
            let entry = auditor::verify_trusted_global_row(&row, &mut observed, &mut seen, keys)
                .map_err(|_| rejected())?;
            if entry.ledger_entry_id() == &options.completion_id {
                if found || !matches_completion(&entry, completion, &options) {
                    return Err(rejected());
                }
                found = true;
            }
        }
        start = end + 1;
    }
    let final_snapshot: Snapshot = client
        .key_rotation_retirement_snapshot(options.old_version, options.new_version, &id)
        .await
        .map_err(|_| rejected())?;
    let final_summary: AuxiliarySummary = client
        .auxiliary_verification_summary()
        .await
        .map_err(|_| rejected())?;
    if !found || observed != options.head || final_snapshot != initial || final_summary != summary {
        return Err(rejected());
    }
    let version = key.key_version().get();
    let plan = Plan {
        schema: "mipsorcu.key-rotation.legacy-rewrap-retirement.v1",
        deployment_digest: hex::encode(Sha3_256::digest(config.supabase_url.as_bytes())),
        old_key_version: options.old_version,
        new_key_version: options.new_version,
        signature_key_version: version,
        public_key: hex::encode(key.as_bytes()),
        snapshot: &initial,
    };
    let mut bytes = PLAN_DOMAIN.to_vec();
    bytes.extend(serde_json::to_vec(&plan).map_err(|_| rejected())?);
    let digest = hex::encode(Sha3_256::digest(&bytes));
    let signature = config
        .ledger_signing_key
        .sign_raw_bytes(key.key_version(), &bytes)
        .map_err(|_| rejected())?;
    key.verify_digest_bytes(&bytes, &signature)
        .map_err(|_| rejected())?;
    let signature = signature.to_lower_hex();
    let activation = initial.activation_digest.as_ref().map_or_else(
        || "null".to_owned(),
        |hash| format!("decode('{hash}','hex')"),
    );
    let sql = format!(
        "select public.ledger_retire_legacy_rewrap({},{},'{}'::uuid,{},decode('{}','hex'),{},decode('{}','hex'),{},decode('{}','hex'),decode('{}','hex'),{},decode('{}','hex'),decode('{}','hex'));",
        options.old_version,
        options.new_version,
        id,
        completion.sequence_no,
        completion.entry_hash,
        options.head.last_sequence_no(),
        options.head.last_entry_hash().to_hex(),
        activation,
        plan.deployment_digest,
        digest,
        version,
        plan.public_key,
        signature
    );
    let output = json!({"database_mutated":false,"requires_owner_execution":true,"requires_independent_operator_qualification":true,"plan":plan,"canonical_plan_hex":hex::encode(&bytes),"plan_digest":digest,"signature":signature,"owner_sql":sql});
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|_| rejected())?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000-0000-4000-8000-000000000001";
    fn arguments() -> Vec<String> {
        [
            "--old-key-version",
            "1",
            "--new-key-version",
            "2",
            "--expected-global-sequence",
            "1",
            "--expected-global-hash",
            &"ab".repeat(32),
            "--completion-entry-id",
            ID,
            "--format",
            "json",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
    fn snapshot() -> Value {
        json!({
            "schema":"mipsorcu.key-rotation.retirement-snapshot.v1",
            "global_head":{"last_sequence_no":1,"last_entry_hash":"ab".repeat(32)},
            "activation_digest":null,
            "old_key_dependencies":0,"legacy_rows":0,"migration_failures":0,
            "inconsistent_rows":0,"completion":{"id":ID,"sequence_no":1,
            "entry_hash":"ab".repeat(32),"request_id":ID,"source_event_id":ID},
            "old_list_execute":true,"old_apply_execute":true,
            "other_old_execute_count":0,"remaining_service_grants":8,
        })
    }
    #[test]
    fn retirement_requires_exact_cli_arguments() {
        let valid = arguments();
        assert!(parse(&valid).is_ok());
        for (index, invalid) in [
            (1, "0"),
            (3, "1"),
            (5, "0"),
            (5, "1000001"),
            (7, "AB"),
            (9, "invalid"),
            (11, "sql"),
            (0, "--unknown"),
            (2, "--old-key-version"),
        ] {
            let mut args = valid.clone();
            args[index] = invalid.into();
            assert!(parse(&args).is_err());
        }
    }
    #[test]
    fn retirement_rejects_each_unqualified_snapshot() {
        let options = parse(&arguments()).unwrap();
        let valid = snapshot();
        let decoded: Snapshot = serde_json::from_value(valid.clone()).unwrap();
        assert!(validate_snapshot(&decoded, &options).is_ok());
        for (field, invalid) in [
            ("old_key_dependencies", json!(1)),
            ("legacy_rows", json!(1)),
            ("migration_failures", json!(1)),
            ("inconsistent_rows", json!(1)),
            ("old_list_execute", json!(false)),
            ("old_apply_execute", json!(false)),
            ("other_old_execute_count", json!(1)),
            ("remaining_service_grants", json!(7)),
            ("completion", Value::Null),
            (
                "global_head",
                json!({"last_sequence_no":2,"last_entry_hash":"ab".repeat(32)}),
            ),
        ] {
            let mut value = valid.clone();
            value[field] = invalid;
            let decoded: Snapshot = serde_json::from_value(value).unwrap();
            assert!(validate_snapshot(&decoded, &options).is_err());
        }
        for field in ["activation_digest", "completion"] {
            let mut value = valid.clone();
            value.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<Snapshot>(value).is_err());
        }
    }
}

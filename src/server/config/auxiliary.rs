//! Operator-selected auxiliary ledger expectation, independent of DB state.
//! This declaration cannot activate the database or grant RPC privileges.
use crate::ledger::{
    LedgerChainHead, LedgerHash, LedgerSignatureKeyVersion, LedgerSigningKey, LedgerVerifyingKey,
};
use crate::server::ledger_appender::AuxiliaryRuntimePin;
use serde::Deserialize;

use super::env::DotenvVars;
use super::error::ConfigError;

const PIN_ENV: &str = "MIPSORCU_AUXILIARY_ACTIVATION_PIN";
const PIN_SCHEMA: &str = "mipsorcu.ledger.auxiliary.operator-pin.v1";
const PIN_MAX_BYTES: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorPin {
    schema: String,
    deployment_url: String,
    activation_digest: String,
    prior_global_sequence_no: u64,
    prior_global_entry_hash: String,
    signature_key_version: u32,
    public_key: String,
}

pub(super) fn load_auxiliary_runtime_pin<F>(
    dotenv: &DotenvVars,
    get_process_var: &F,
    deployment_url: &str,
    signing_key: &LedgerSigningKey,
) -> Result<Option<AuxiliaryRuntimePin>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    // Deliberately do not use optional_var: a present empty or malformed pin
    // is an operator configuration failure, never a request for legacy mode.
    let Some(value) = get_process_var(PIN_ENV).or_else(|| dotenv.get(PIN_ENV).cloned()) else {
        return Ok(None);
    };
    let invalid = || ConfigError::InvalidValue {
        name: PIN_ENV,
        reason: "invalid auxiliary operator pin".to_owned(),
    };
    if value.len() > PIN_MAX_BYTES {
        return Err(invalid());
    }
    let pin: OperatorPin = serde_json::from_str(&value).map_err(|_| invalid())?;
    if pin.schema != PIN_SCHEMA
        || pin.deployment_url != deployment_url
        || pin.prior_global_sequence_no > i64::MAX as u64
        || pin.signature_key_version > i32::MAX as u32
    {
        return Err(invalid());
    }
    fn canonical_hash(value: &str) -> Option<LedgerHash> {
        let hash = LedgerHash::from_hex(value).ok()?;
        (hash.to_hex() == value).then_some(hash)
    }
    let activation_digest = canonical_hash(&pin.activation_digest).ok_or_else(invalid)?;
    let prior_hash = canonical_hash(&pin.prior_global_entry_hash).ok_or_else(invalid)?;
    if pin.prior_global_sequence_no == 0 && prior_hash != LedgerHash::genesis() {
        return Err(invalid());
    }
    let prior =
        LedgerChainHead::new(pin.prior_global_sequence_no, prior_hash).map_err(|_| invalid())?;
    let version =
        LedgerSignatureKeyVersion::new(pin.signature_key_version).map_err(|_| invalid())?;
    let key_bytes = hex::decode(&pin.public_key).map_err(|_| invalid())?;
    if hex::encode(&key_bytes) != pin.public_key {
        return Err(invalid());
    }
    let key =
        LedgerVerifyingKey::from_public_key_bytes(version, &key_bytes).map_err(|_| invalid())?;
    if key.key_version() == signing_key.key_version()
        && key.as_bytes() != signing_key.verification_key().as_bytes()
    {
        return Err(invalid());
    }
    Ok(Some(AuxiliaryRuntimePin {
        activation_digest,
        activation_prior_head: prior,
        activation_key: key,
    }))
}

const REGISTRY_ENV: &str = "MIPSORCU_AUXILIARY_VERIFICATION_KEYS";
const REGISTRY_SCHEMA: &str = "mipsorcu.ledger.auxiliary.operator-keys.v1";
const REGISTRY_MAX_KEYS: usize = 4096;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorRegistry {
    schema: String,
    deployment_url: String,
    keys: Vec<OperatorPublicKey>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorPublicKey {
    signature_key_version: u32,
    public_key: String,
}

pub(super) fn load_auxiliary_verification_keys<F>(
    dotenv: &DotenvVars,
    get_process_var: &F,
    deployment_url: &str,
    pin: Option<&AuxiliaryRuntimePin>,
) -> Result<Option<Vec<LedgerVerifyingKey>>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(value) = get_process_var(REGISTRY_ENV).or_else(|| dotenv.get(REGISTRY_ENV).cloned())
    else {
        return Ok(None);
    };
    let invalid = || ConfigError::InvalidValue {
        name: REGISTRY_ENV,
        reason: "invalid independent auxiliary verification registry".to_owned(),
    };
    if value.len() > 1024 * 1024 {
        return Err(invalid());
    }
    let registry: OperatorRegistry = serde_json::from_str(&value).map_err(|_| invalid())?;
    if registry.schema != REGISTRY_SCHEMA
        || registry.deployment_url != deployment_url
        || registry.keys.is_empty()
        || registry.keys.len() > REGISTRY_MAX_KEYS
    {
        return Err(invalid());
    }
    let mut keys = Vec::with_capacity(registry.keys.len());
    let mut last = 0;
    for key in registry.keys {
        if key.signature_key_version <= last || key.signature_key_version > i32::MAX as u32 {
            return Err(invalid());
        }
        last = key.signature_key_version;
        let bytes = hex::decode(&key.public_key).map_err(|_| invalid())?;
        if hex::encode(&bytes) != key.public_key {
            return Err(invalid());
        }
        let version = LedgerSignatureKeyVersion::new(last).map_err(|_| invalid())?;
        keys.push(
            LedgerVerifyingKey::from_public_key_bytes(version, &bytes).map_err(|_| invalid())?,
        );
    }
    if pin.is_some_and(|pin| {
        !keys.iter().any(|key| {
            key.key_version() == pin.activation_key.key_version()
                && key.as_bytes() == pin.activation_key.as_bytes()
        })
    }) {
        return Err(invalid());
    }
    Ok(Some(keys))
}

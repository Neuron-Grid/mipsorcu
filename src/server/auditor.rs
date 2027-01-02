mod auxiliary;

use std::str::FromStr;
use std::sync::Arc;

use serde::Serialize;

use crate::ledger::{
    LedgerChainHead, LedgerError, LedgerSequenceNo, LedgerVerifyingKey, verify_ledger_chain,
};
use crate::server::config::AppConfig;
use crate::server::supabase::{
    LedgerVerificationMaterialRow, SupabaseClient, classify_export_ledger_error,
};

#[derive(Debug)]
pub enum AuditorCliError {
    Usage(String),
    Config(String),
    SupabaseRpc(String),
    Ledger(String),
    Io(std::io::Error),
    Serialization(String),
    ExportFailure(String),
}

impl std::fmt::Display for AuditorCliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(message) => write!(formatter, "{message}"),
            Self::Config(message) => write!(formatter, "auditor config error: {message}"),
            Self::SupabaseRpc(message) => {
                write!(formatter, "auditor Supabase RPC error: {message}")
            }
            Self::Ledger(message) => write!(formatter, "auditor ledger error: {message}"),
            Self::Io(error) => write!(formatter, "auditor I/O error: {error}"),
            Self::Serialization(message) => {
                write!(formatter, "auditor serialization error: {message}")
            }
            Self::ExportFailure(message) => write!(formatter, "auditor export failure: {message}"),
        }
    }
}

impl std::error::Error for AuditorCliError {}

pub fn usage() -> String {
    [
        "usage:",
        "  mipsorcu auditor verify --from-sequence <n> --to-sequence <n> --format json",
        "  mipsorcu auditor verify-auxiliary --chain-type <secret|audit|restore_integrity|key_rotation> --chain-id <id> --format json",
    ]
    .join("\n")
}

pub async fn run_cli(config: AppConfig, args: &[String]) -> Result<(), AuditorCliError> {
    if is_help_args(args) {
        println!("{}", usage());
        return Ok(());
    }

    if args
        .first()
        .is_some_and(|command| command == "verify-auxiliary")
    {
        return auxiliary::run(&config, args).await;
    }

    let AuditorVerifyArgs {
        from_sequence,
        to_sequence,
    } = parse_auditor_verify_args(args)?;

    let output = run_verify_command(&config, from_sequence, to_sequence).await?;
    let json_output = serde_json::to_string_pretty(&output)
        .map_err(|error| AuditorCliError::Serialization(error.to_string()))?;
    println!("{json_output}");

    if output.valid {
        Ok(())
    } else {
        Err(AuditorCliError::Ledger(
            "chain verification failed".to_owned(),
        ))
    }
}

struct AuditorVerifyArgs {
    from_sequence: u64,
    to_sequence: u64,
}

fn parse_auditor_verify_args(args: &[String]) -> Result<AuditorVerifyArgs, AuditorCliError> {
    let mut subcommand: Option<&String> = None;
    let mut from_sequence: Option<u64> = None;
    let mut to_sequence: Option<u64> = None;
    let mut format: Option<&String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "verify" if subcommand.is_none() => {
                subcommand = Some(arg);
            }
            "--from-sequence" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| AuditorCliError::Usage(usage()))?;
                if value.starts_with("--") {
                    return Err(AuditorCliError::Usage(usage()));
                }
                let parsed = u64::from_str(value).map_err(|_| AuditorCliError::Usage(usage()))?;
                if parsed == 0 {
                    return Err(AuditorCliError::Usage(usage()));
                }
                from_sequence = Some(parsed);
                i += 1;
            }
            "--to-sequence" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| AuditorCliError::Usage(usage()))?;
                if value.starts_with("--") {
                    return Err(AuditorCliError::Usage(usage()));
                }
                let parsed = u64::from_str(value).map_err(|_| AuditorCliError::Usage(usage()))?;
                if parsed == 0 {
                    return Err(AuditorCliError::Usage(usage()));
                }
                to_sequence = Some(parsed);
                i += 1;
            }
            "--format" => {
                let value = args
                    .get(i + 1)
                    .ok_or_else(|| AuditorCliError::Usage(usage()))?;
                if value.starts_with("--") {
                    return Err(AuditorCliError::Usage(usage()));
                }
                format = Some(value);
                i += 1;
            }
            _ => return Err(AuditorCliError::Usage(usage())),
        }
        i += 1;
    }

    match subcommand {
        Some(command) if command == "verify" => {}
        _ => return Err(AuditorCliError::Usage(usage())),
    }

    let from_sequence = from_sequence.ok_or_else(|| AuditorCliError::Usage(usage()))?;
    let to_sequence = to_sequence.ok_or_else(|| AuditorCliError::Usage(usage()))?;

    if from_sequence > to_sequence {
        return Err(AuditorCliError::Usage(
            "from-sequence must be <= to-sequence".to_owned(),
        ));
    }

    match format {
        Some(f) if f == "json" => {}
        _ => return Err(AuditorCliError::Usage(usage())),
    }

    Ok(AuditorVerifyArgs {
        from_sequence,
        to_sequence,
    })
}

fn is_help_args(args: &[String]) -> bool {
    matches!(
        args,
        [flag] if flag == "--help" || flag == "-h"
    ) || matches!(
        args,
        [command, flag] if matches!(command.as_str(), "verify" | "verify-auxiliary") && (flag == "--help" || flag == "-h")
    )
}

#[derive(Debug, Serialize)]
struct AuditorVerifyOutput {
    valid: bool,
    checked_count: u64,
    first_sequence_no: u64,
    last_sequence_no: u64,
    first_error: Option<AuditorVerifyFirstError>,
}

#[derive(Debug, Serialize)]
struct AuditorVerifyFirstError {
    code: String,
    #[serde(rename = "sequence_no")]
    sequence_no: u64,
}

async fn run_verify_command(
    config: &AppConfig,
    from_sequence: u64,
    to_sequence: u64,
) -> Result<AuditorVerifyOutput, AuditorCliError> {
    let http_client = crate::server::config::build_outbound_http_client(config)
        .map_err(|error| AuditorCliError::Config(error.to_string()))?;
    let supabase_client = Arc::new(SupabaseClient::new(
        http_client,
        config.supabase_url.clone(),
        config.supabase_service_role_key.clone(),
        config.supabase_publishable_key.clone(),
    ));

    let start = LedgerSequenceNo::new(from_sequence)
        .map_err(|error| AuditorCliError::Usage(format!("invalid from-sequence: {error}")))?;
    let end = LedgerSequenceNo::new(to_sequence)
        .map_err(|error| AuditorCliError::Usage(format!("invalid to-sequence: {error}")))?;

    let rows = supabase_client
        .export_ledger_verification_materials(start, end)
        .await
        .map_err(|error| {
            let classification = classify_export_ledger_error(&error);
            AuditorCliError::SupabaseRpc(format!("{}: {}", classification.as_error_code(), error))
        })?;

    let entries = restore_signed_entries(&rows)?;
    let verification_keys = restore_dedup_verifying_keys(&rows)?;

    Ok(build_verify_output(
        entries,
        verification_keys,
        from_sequence,
        to_sequence,
    ))
}

/// export 行から署名済み台帳エントリを復元する。
fn restore_signed_entries(
    rows: &[LedgerVerificationMaterialRow],
) -> Result<Vec<crate::ledger::SignedLedgerEntry>, AuditorCliError> {
    rows.iter()
        .map(|row| {
            row.try_restore_signed_ledger_entry()
                .map_err(|error| AuditorCliError::ExportFailure(error.to_string()))
        })
        .collect()
}

/// export 行から検証鍵を復元する（key_version で重複排除）。
fn restore_dedup_verifying_keys(
    rows: &[LedgerVerificationMaterialRow],
) -> Result<Vec<LedgerVerifyingKey>, AuditorCliError> {
    rows.iter().try_fold(Vec::new(), |mut keys, row| {
        let maybe_key = row
            .try_restore_verifying_key()
            .map_err(|error| AuditorCliError::ExportFailure(error.to_string()))?;
        if let Some(key) = maybe_key
            && keys
                .iter()
                .all(|existing: &LedgerVerifyingKey| existing.key_version() != key.key_version())
        {
            keys.push(key);
        }
        Ok(keys)
    })
}

/// 復元済みエントリと検証鍵から検証を実行し、出力を組み立てる。
fn build_verify_output(
    entries: Vec<crate::ledger::SignedLedgerEntry>,
    verification_keys: Vec<LedgerVerifyingKey>,
    from_sequence: u64,
    to_sequence: u64,
) -> AuditorVerifyOutput {
    if entries.is_empty() {
        return AuditorVerifyOutput {
            valid: true,
            checked_count: 0,
            first_sequence_no: from_sequence,
            last_sequence_no: to_sequence,
            first_error: None,
        };
    }

    let first_seq = entries
        .first()
        .map(|e| e.sequence_no().get())
        .unwrap_or(from_sequence);
    let last_seq = entries
        .last()
        .map(|e| e.sequence_no().get())
        .unwrap_or(to_sequence);

    let initial_head = LedgerChainHead::genesis();

    match verify_ledger_chain(&entries, initial_head, &verification_keys) {
        Ok(_) => AuditorVerifyOutput {
            valid: true,
            checked_count: entries.len() as u64,
            first_sequence_no: first_seq,
            last_sequence_no: last_seq,
            first_error: None,
        },
        Err(error) => {
            let (code, seq_no) = map_error_to_code_and_sequence(&error, &entries);
            AuditorVerifyOutput {
                valid: false,
                checked_count: entries.len() as u64,
                first_sequence_no: first_seq,
                last_sequence_no: last_seq,
                first_error: Some(AuditorVerifyFirstError {
                    code,
                    sequence_no: seq_no,
                }),
            }
        }
    }
}

fn map_error_to_code_and_sequence(
    error: &LedgerError,
    _entries: &[crate::ledger::SignedLedgerEntry],
) -> (String, u64) {
    match error {
        LedgerError::SequenceGap {
            expected: _,
            actual,
        } => ("sequence_gap".to_owned(), *actual),
        LedgerError::PreviousHashMismatch { sequence_no } => {
            ("previous_hash_mismatch".to_owned(), *sequence_no)
        }
        LedgerError::HashMismatch { sequence_no } => {
            ("entry_hash_mismatch".to_owned(), *sequence_no)
        }
        LedgerError::SignatureInvalid { sequence_no } => {
            ("signature_invalid".to_owned(), *sequence_no)
        }
        LedgerError::UnknownSignatureKey {
            key_version: _,
            sequence_no,
        } => ("unknown_signature_key".to_owned(), *sequence_no),
        LedgerError::InvalidVerificationKey | LedgerError::InvalidVerificationKeyLength { .. } => {
            ("invalid_exported_material".to_owned(), 0)
        }
        LedgerError::InvalidSignatureEncoding
        | LedgerError::InvalidSignatureLength { .. }
        | LedgerError::InvalidHashEncoding
        | LedgerError::InvalidHashLength { .. } => ("invalid_exported_material".to_owned(), 0),
        LedgerError::SignatureKeyVersionMismatch { .. } => {
            ("invalid_exported_material".to_owned(), 0)
        }
        _ => ("invalid_exported_material".to_owned(), 0),
    }
}

/// Common full-history entry boundary for auxiliary verification and operator plans.
pub(crate) fn verify_trusted_global_row(
    row: &LedgerVerificationMaterialRow,
    observed: &mut LedgerChainHead,
    seen_ids: &mut std::collections::HashSet<crate::ledger::LedgerEntryId>,
    keys: &[LedgerVerifyingKey],
) -> Result<crate::ledger::SignedLedgerEntry, AuditorCliError> {
    let invalid = || {
        AuditorCliError::Ledger("global verification material is invalid or incomplete".to_owned())
    };
    if crate::incident::ledger_payload_contains_forbidden_key(&row.payload) {
        return Err(invalid());
    }
    let entry = row
        .try_restore_signed_ledger_entry()
        .map_err(|_| invalid())?;
    if !seen_ids.insert(entry.ledger_entry_id().clone()) {
        return Err(invalid());
    }
    let key = keys
        .iter()
        .find(|key| key.key_version() == entry.signature_key_version())
        .ok_or_else(invalid)?;
    let registered = row
        .try_restore_verifying_key()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    if registered.as_bytes() != key.as_bytes() {
        return Err(invalid());
    }
    *observed = verify_ledger_chain(std::slice::from_ref(&entry), *observed, keys)
        .map_err(|_| invalid())?;
    Ok(entry)
}

pub(crate) async fn verify_auxiliary_at_head(
    config: &AppConfig,
    expected: LedgerChainHead,
) -> Result<(), AuditorCliError> {
    auxiliary::verify_at_head(config, expected).await
}

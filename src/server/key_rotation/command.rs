use std::sync::Arc;

use serde_json::json;

use crate::audit::RequestId;
use crate::crypto::{KeyWrapContext, unwrap_data_key, wrap_data_key};
use crate::server::config::AppConfig;
use crate::server::ledger_appender::LedgerAppender;
use crate::server::supabase::SupabaseClient;
use crate::types::KeyVersion;
use crate::types::supabase::{
    EnvelopeMigrationStatus, KeyRotationApplyRow, KeyRotationBatchRow, KeyRotationStatus,
    V02KeyRotationApplyRow,
};
use crate::{LedgerEntryType, MasterKey, SecretVersionId, WrappedDek};

use super::KeyRotationCliError;
use super::audit_event::{
    build_key_rotation_complete_event, build_key_rotation_reencrypt_event,
    build_key_rotation_start_event,
};
use super::bytea::{decode_bytea, encode_bytea};
use super::flags::{parse_key_version_flag, parse_positive_u32_flag};
use super::ledger::{build_key_rotation_ledger_draft, sign_single_ledger_entry};
use super::rotation_row::parse_rotation_batch_row;

pub(super) async fn status(
    supabase_client: Arc<SupabaseClient>,
    args: &[String],
) -> Result<(), KeyRotationCliError> {
    let options = parse_status_options(args)?;
    let key_rotation_status = match options.key_version {
        Some(key_version) => Some(
            supabase_client
                .call_key_rotation_status(key_version)
                .await?,
        ),
        None => None,
    };
    let envelope_status = supabase_client.call_envelope_migration_status(None).await?;

    print_status(
        key_rotation_status.as_ref(),
        &envelope_status,
        options.format,
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusOutputFormat {
    Text,
    Json,
}

struct StatusOptions {
    key_version: Option<KeyVersion>,
    format: StatusOutputFormat,
}

fn parse_status_options(args: &[String]) -> Result<StatusOptions, KeyRotationCliError> {
    let mut key_version = None;
    let mut format = StatusOutputFormat::Text;
    let mut index = 0;

    while index < args.len() {
        match args[index].as_str() {
            "--key-version" => {
                if key_version.is_some() {
                    return Err(KeyRotationCliError::Usage(
                        "--key-version must be provided once".to_owned(),
                    ));
                }
                let value = args.get(index + 1).ok_or_else(|| {
                    KeyRotationCliError::Usage("--key-version requires a value".to_owned())
                })?;
                if value.starts_with("--") {
                    return Err(KeyRotationCliError::Usage(
                        "--key-version requires a value".to_owned(),
                    ));
                }
                let parsed = value.parse::<u32>().map_err(|_| {
                    KeyRotationCliError::Usage(
                        "--key-version must be a positive integer".to_owned(),
                    )
                })?;
                key_version = Some(KeyVersion::new(parsed).map_err(|_| {
                    KeyRotationCliError::Usage(
                        "--key-version must be a positive integer".to_owned(),
                    )
                })?);
                index += 2;
            }
            "--format" => {
                let value = args.get(index + 1).ok_or_else(|| {
                    KeyRotationCliError::Usage("--format requires a value".to_owned())
                })?;
                if value.starts_with("--") {
                    return Err(KeyRotationCliError::Usage(
                        "--format requires a value".to_owned(),
                    ));
                }
                format = match value.as_str() {
                    "text" => StatusOutputFormat::Text,
                    "json" => StatusOutputFormat::Json,
                    _ => {
                        return Err(KeyRotationCliError::Usage(
                            "--format must be text or json".to_owned(),
                        ));
                    }
                };
                index += 2;
            }
            _ => return Err(KeyRotationCliError::Usage(super::usage())),
        }
    }

    Ok(StatusOptions {
        key_version,
        format,
    })
}

fn print_status(
    key_rotation_status: Option<&KeyRotationStatus>,
    envelope_status: &EnvelopeMigrationStatus,
    format: StatusOutputFormat,
) -> Result<(), KeyRotationCliError> {
    match format {
        StatusOutputFormat::Text => {
            if let Some(status) = key_rotation_status {
                println!(
                    "key_version={} remaining_count={}",
                    status.key_version, status.remaining_count
                );
            }
            println!(
                "envelope_migration total_legacy_rows={} migratable_legacy_rows={} blocked_failure_rows={} last_run_at={} last_batch_size={} last_success_count={} last_failure_count={}",
                envelope_status.total_legacy_rows,
                envelope_status.migratable_legacy_rows,
                envelope_status.blocked_failure_rows,
                envelope_status.last_run_at.as_deref().unwrap_or("-"),
                format_optional_i64(envelope_status.last_batch_size),
                format_optional_i64(envelope_status.last_success_count),
                format_optional_i64(envelope_status.last_failure_count),
            );
        }
        StatusOutputFormat::Json => {
            let value = json!({
                "key_rotation": key_rotation_status.map(|status| json!({
                    "key_version": status.key_version,
                    "remaining_count": status.remaining_count,
                })),
                "envelope_migration": {
                    "total_legacy_rows": envelope_status.total_legacy_rows,
                    "migratable_legacy_rows": envelope_status.migratable_legacy_rows,
                    "blocked_failure_rows": envelope_status.blocked_failure_rows,
                    "last_run_at": envelope_status.last_run_at.clone(),
                    "last_batch_size": envelope_status.last_batch_size,
                    "last_success_count": envelope_status.last_success_count,
                    "last_failure_count": envelope_status.last_failure_count,
                }
            });
            let rendered = serde_json::to_string_pretty(&value)
                .map_err(|error| KeyRotationCliError::Config(error.to_string()))?;
            println!("{rendered}");
        }
    }

    Ok(())
}

fn format_optional_i64(value: Option<i64>) -> String {
    value.map_or_else(|| "-".to_owned(), |count| count.to_string())
}

pub(super) async fn start_with_ledger(
    supabase_client: Arc<SupabaseClient>,
    ledger_appender: Arc<LedgerAppender>,
    config: &AppConfig,
    args: &[String],
) -> Result<(), KeyRotationCliError> {
    let old_key_version = parse_key_version_flag(args, "--old-key-version")?;
    let new_key_version = parse_key_version_flag(args, "--new-key-version")?;
    ensure_keyring_contains(config, old_key_version)?;
    ensure_keyring_contains(config, new_key_version)?;

    let request_id =
        RequestId::generate().map_err(|error| KeyRotationCliError::Audit(error.to_string()))?;
    let event = build_key_rotation_start_event(&request_id, old_key_version, new_key_version)?;
    let ledger_draft = build_key_rotation_ledger_draft(
        &event,
        LedgerEntryType::KeyRotationStarted,
        json!({
            "old_key_version": old_key_version.get(),
            "new_key_version": new_key_version.get(),
        }),
    )?;
    let signed_entry = sign_single_ledger_entry(&ledger_appender, &ledger_draft).await?;

    supabase_client
        .call_append_audit_event_with_ledger(&event, &signed_entry)
        .await
        .map_err(KeyRotationCliError::Supabase)?;

    println!(
        "key_rotation_start request_id={} old_key_version={} new_key_version={}",
        request_id.as_canonical_string(),
        old_key_version.get(),
        new_key_version.get()
    );
    Ok(())
}

pub(super) async fn rewrap(
    supabase_client: Arc<SupabaseClient>,
    ledger_appender: Arc<LedgerAppender>,
    config: &AppConfig,
    args: &[String],
) -> Result<(), KeyRotationCliError> {
    let old_key_version = parse_key_version_flag(args, "--old-key-version")?;
    let new_key_version = parse_key_version_flag(args, "--new-key-version")?;
    let batch_limit = parse_positive_u32_flag(args, "--batch-limit")?;
    let old_master_key = config
        .master_key_ring
        .get(old_key_version)
        .map_err(|error| KeyRotationCliError::Config(error.to_string()))?;
    let new_master_key = config
        .master_key_ring
        .get(new_key_version)
        .map_err(|error| KeyRotationCliError::Config(error.to_string()))?;
    let batch_rows = supabase_client
        .call_list_key_rotation_batch(old_key_version, batch_limit)
        .await?;

    if batch_rows.is_empty() {
        // A format-specific empty batch does not prove all old-key rows were rotated.
        let status = supabase_client
            .call_key_rotation_status(old_key_version)
            .await?;
        println!(
            "key_rotation_rewrap processed_count=0 remaining_count={} old_key_version={} new_key_version={}",
            status.remaining_count,
            old_key_version.get(),
            new_key_version.get()
        );
        return Ok(());
    }

    let apply_rows = rewrap_batch_rows(
        old_master_key,
        new_master_key,
        old_key_version,
        new_key_version,
        batch_rows,
    )?;

    let status_before_apply = supabase_client
        .call_key_rotation_status(old_key_version)
        .await?;
    let batch_size = u64::try_from(apply_rows.len())
        .map_err(|_| KeyRotationCliError::Config("rotation batch size is invalid".to_owned()))?;
    let remaining_count = compute_remaining_count(&status_before_apply, batch_size)?;
    let request_id =
        RequestId::generate().map_err(|error| KeyRotationCliError::Audit(error.to_string()))?;
    let event = build_key_rotation_reencrypt_event(
        &request_id,
        old_key_version,
        new_key_version,
        batch_size,
        batch_size,
        remaining_count,
    )?;
    let ledger_draft = build_key_rotation_ledger_draft(
        &event,
        LedgerEntryType::KeyRotationReencrypted,
        json!({
            "old_key_version": old_key_version.get(),
            "new_key_version": new_key_version.get(),
            "batch_size": batch_size,
            "processed_count": batch_size,
            "remaining_count": remaining_count,
        }),
    )?;
    let signed_entry = sign_single_ledger_entry(&ledger_appender, &ledger_draft).await?;
    let outcome = supabase_client
        .call_apply_key_rotation_batch(
            &event,
            &signed_entry,
            old_key_version,
            new_key_version,
            apply_rows,
        )
        .await?;

    println!(
        "key_rotation_rewrap request_id={} processed_count={} remaining_count={} old_key_version={} new_key_version={}",
        request_id.as_canonical_string(),
        outcome.processed_count,
        outcome.remaining_count,
        old_key_version.get(),
        new_key_version.get()
    );
    Ok(())
}

/// Rotate only the DEK envelope of v0.2 rows; all payload bytes remain unchanged.
pub(super) async fn rewrap_v02(
    supabase_client: Arc<SupabaseClient>,
    ledger_appender: Arc<LedgerAppender>,
    config: &AppConfig,
    args: &[String],
) -> Result<(), KeyRotationCliError> {
    let old_version = parse_key_version_flag(args, "--old-key-version")?;
    let new_version = parse_key_version_flag(args, "--new-key-version")?;
    let batch_limit = parse_positive_u32_flag(args, "--batch-limit")?;
    if old_version == new_version
        || new_version != config.master_key_ring.active_key_version()
        || i32::try_from(old_version.get()).is_err()
        || i32::try_from(new_version.get()).is_err()
        || batch_limit > 1000
    {
        return Err(KeyRotationCliError::Config(
            "v0.2 rotation requires a distinct configured active target and a valid batch limit"
                .to_owned(),
        ));
    }
    ensure_keyring_contains(config, old_version)?;
    let rows = supabase_client
        .call_list_v02_key_rotation_batch(old_version, batch_limit)
        .await?;
    if rows.is_empty() {
        let status = supabase_client
            .call_key_rotation_status(old_version)
            .await?;
        println!(
            "key_rotation_rewrap_v02 processed_count=0 remaining_count={} old_key_version={} new_key_version={}",
            status.remaining_count,
            old_version.get(),
            new_version.get()
        );
        return Ok(());
    }

    let provider = config.master_key_ring.as_envvar_kek();
    let mut apply_rows = Vec::with_capacity(rows.len());
    for row in rows {
        // The RPC adapter has already checked row identity, algorithm, the two
        // version fields, shape, and batch uniqueness. Preserve the original
        // wrapped bytes as the expected value for the atomic DB update.
        let id = SecretVersionId::parse(&row.id).map_err(|_| {
            KeyRotationCliError::Config("v0.2 rotation row id is invalid".to_owned())
        })?;
        let old_wrapped = WrappedDek::new(old_version.into(), decode_bytea(&row.wrapped_dek)?)
            .map_err(|error| KeyRotationCliError::Crypto(error.to_string()))?;
        let rewrapped = provider
            .rewrap_dek(&old_wrapped, old_version.into(), new_version.into())
            .map_err(|error| KeyRotationCliError::Crypto(error.to_string()))?;
        apply_rows.push(V02KeyRotationApplyRow {
            id: id.as_canonical_string(),
            old_wrapped_dek: encode_bytea(old_wrapped.as_bytes()),
            new_wrapped_dek: encode_bytea(rewrapped.as_bytes()),
        });
    }
    let status = supabase_client
        .call_key_rotation_status(old_version)
        .await?;
    let batch_size = u64::try_from(apply_rows.len())
        .map_err(|_| KeyRotationCliError::Config("rotation batch size is invalid".to_owned()))?;
    let remaining_count = compute_remaining_count(&status, batch_size)?;
    let request_id =
        RequestId::generate().map_err(|error| KeyRotationCliError::Audit(error.to_string()))?;
    let event = build_key_rotation_reencrypt_event(
        &request_id,
        old_version,
        new_version,
        batch_size,
        batch_size,
        remaining_count,
    )?;
    let ledger_draft = build_key_rotation_ledger_draft(
        &event,
        LedgerEntryType::KeyRotationReencrypted,
        json!({
            "old_key_version": old_version.get(),
            "new_key_version": new_version.get(),
            "batch_size": batch_size,
            "processed_count": batch_size,
            "remaining_count": remaining_count,
        }),
    )?;
    let signed_entry = sign_single_ledger_entry(&ledger_appender, &ledger_draft).await?;
    let outcome = supabase_client
        .call_apply_v02_key_rotation_batch(
            &event,
            &signed_entry,
            old_version,
            new_version,
            apply_rows,
        )
        .await?;
    println!(
        "key_rotation_rewrap_v02 request_id={} processed_count={} remaining_count={} old_key_version={} new_key_version={}",
        request_id.as_canonical_string(),
        outcome.processed_count,
        outcome.remaining_count,
        old_version.get(),
        new_version.get()
    );
    Ok(())
}

/// バッチ各行のデータ鍵を旧マスター鍵で復号し新マスター鍵で再ラップする。
fn rewrap_batch_rows(
    old_master_key: &MasterKey,
    new_master_key: &MasterKey,
    old_key_version: KeyVersion,
    new_key_version: KeyVersion,
    batch_rows: Vec<KeyRotationBatchRow>,
) -> Result<Vec<KeyRotationApplyRow>, KeyRotationCliError> {
    let mut apply_rows = Vec::with_capacity(batch_rows.len());
    for row in batch_rows {
        let parsed = parse_rotation_batch_row(row, old_key_version)?;
        let old_context = KeyWrapContext::new(parsed.secret_id.clone(), old_key_version);
        let data_key = unwrap_data_key(old_master_key, &old_context, &parsed.encrypted_data_key)
            .map_err(|error| KeyRotationCliError::Crypto(error.to_string()))?;
        let new_context = KeyWrapContext::new(parsed.secret_id, new_key_version);
        let rewrapped = wrap_data_key(new_master_key, &new_context, &data_key)
            .map_err(|error| KeyRotationCliError::Crypto(error.to_string()))?;

        apply_rows.push(KeyRotationApplyRow {
            id: parsed.id,
            encrypted_data_key: encode_bytea(rewrapped.as_bytes()),
        });
    }
    Ok(apply_rows)
}

/// 適用前の残数からバッチ件数を差し引いた残数を算出する。
fn compute_remaining_count(
    status_before_apply: &KeyRotationStatus,
    batch_size: u64,
) -> Result<u64, KeyRotationCliError> {
    let old_remaining = u64::try_from(status_before_apply.remaining_count).map_err(|_| {
        KeyRotationCliError::Config("rotation remaining_count is invalid".to_owned())
    })?;
    old_remaining.checked_sub(batch_size).ok_or_else(|| {
        KeyRotationCliError::Config("rotation remaining_count is inconsistent".to_owned())
    })
}

pub(super) async fn complete(
    supabase_client: Arc<SupabaseClient>,
    ledger_appender: Arc<LedgerAppender>,
    args: &[String],
) -> Result<(), KeyRotationCliError> {
    let old_key_version = parse_key_version_flag(args, "--old-key-version")?;
    let new_key_version = parse_key_version_flag(args, "--new-key-version")?;
    let request_id =
        RequestId::generate().map_err(|error| KeyRotationCliError::Audit(error.to_string()))?;
    let event =
        build_key_rotation_complete_event(&request_id, old_key_version, new_key_version, 0)?;
    let ledger_draft = build_key_rotation_ledger_draft(
        &event,
        LedgerEntryType::KeyRotationCompleted,
        json!({
            "old_key_version": old_key_version.get(),
            "new_key_version": new_key_version.get(),
            "remaining_count": 0,
        }),
    )?;
    let signed_entry = sign_single_ledger_entry(&ledger_appender, &ledger_draft).await?;
    let outcome = supabase_client
        .call_complete_key_rotation(&event, &signed_entry, old_key_version, new_key_version)
        .await?;

    println!(
        "key_rotation_complete request_id={} remaining_count={} old_key_version={} new_key_version={}",
        request_id.as_canonical_string(),
        outcome.remaining_count,
        old_key_version.get(),
        new_key_version.get()
    );
    Ok(())
}

fn ensure_keyring_contains(
    config: &AppConfig,
    key_version: KeyVersion,
) -> Result<(), KeyRotationCliError> {
    config
        .master_key_ring
        .get(key_version)
        .map(|_| ())
        .map_err(|error| KeyRotationCliError::Config(error.to_string()))
}

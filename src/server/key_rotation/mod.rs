use std::sync::Arc;

use crate::server::config::AppConfig;
use crate::server::supabase::SupabaseClient;

mod audit_event;
mod bytea;
mod command;
pub(crate) mod envelope_migration;
mod error;
mod flags;
mod ledger;
mod retirement;

pub use error::KeyRotationCliError;

pub async fn run_cli(config: &AppConfig, args: &[String]) -> Result<(), KeyRotationCliError> {
    let Some((command, command_args)) = args.split_first() else {
        return Err(KeyRotationCliError::Usage(usage()));
    };
    if command == "retirement-plan" {
        return retirement::run(config, command_args).await;
    }
    if command == "rewrap" {
        return Err(KeyRotationCliError::Usage(
            "legacy rewrap has been retired; use --migrate-envelope then rewrap-v02".into(),
        ));
    }
    let migration_requested = args.iter().any(|arg| arg == "--migrate-envelope");
    if migration_requested && command.as_str() != "--migrate-envelope" {
        return Err(KeyRotationCliError::Usage(usage()));
    }

    // Mutating commands accept only their documented options. Reject unsupported
    // flags (including a mistaken dry-run request) before any RPC or preparation.
    let allowed: Option<&[&str]> = match command.as_str() {
        "start" | "complete" => Some(&["--old-key-version", "--new-key-version"]),
        "rewrap-v02" => Some(&["--old-key-version", "--new-key-version", "--batch-limit"]),
        _ => None,
    };
    if let Some(allowed) = allowed
        && command_args
            .chunks(2)
            .any(|pair| !allowed.contains(&pair[0].as_str()))
    {
        return Err(KeyRotationCliError::Usage(format!(
            "unsupported option for key rotation command\n{}",
            usage()
        )));
    }

    let http_client = crate::server::config::build_outbound_http_client(config)
        .map_err(|error| KeyRotationCliError::Config(error.to_string()))?;
    let supabase_client = Arc::new(SupabaseClient::new(
        http_client,
        config.supabase_url.clone(),
        config.supabase_service_role_key.clone(),
        config.supabase_publishable_key.clone(),
    ));
    supabase_client
        .ensure_active_ledger_signing_public_key(&config.ledger_signing_key.verification_key())
        .await
        .map_err(KeyRotationCliError::Supabase)?;
    let ledger_appender = config.ledger_appender(supabase_client.clone());

    match command.as_str() {
        "--migrate-envelope" => {
            envelope_migration::run(supabase_client, ledger_appender, config, args).await
        }
        "status" => command::status(supabase_client, command_args).await,
        "start" => {
            command::start_with_ledger(supabase_client, ledger_appender, config, command_args).await
        }
        "rewrap-v02" => {
            command::rewrap_v02(supabase_client, ledger_appender, config, command_args).await
        }
        "complete" => command::complete(supabase_client, ledger_appender, command_args).await,
        _ => Err(KeyRotationCliError::Usage(usage())),
    }
}

pub fn usage() -> String {
    [
        "usage:",
        "  mipsorcu",
        "  mipsorcu key-rotation status [--key-version <n>] [--format text|json]",
        "  mipsorcu key-rotation --migrate-envelope [--batch-size <n>] [--max-batches <n>] [--dry-run] [--retry-failed] [--secret-id <uuid>] [--format text|json]",
        "  mipsorcu key-rotation start --old-key-version <old> --new-key-version <new>",
        "  mipsorcu key-rotation rewrap-v02 --old-key-version <old> --new-key-version <new> --batch-limit <n>",
        "  mipsorcu key-rotation retirement-plan --old-key-version <old> --new-key-version <new> --expected-global-sequence <seq> --expected-global-hash <hash> --completion-entry-id <uuid> --format json",
        "  mipsorcu key-rotation complete --old-key-version <old> --new-key-version <new>",
    ]
    .join("\n")
}

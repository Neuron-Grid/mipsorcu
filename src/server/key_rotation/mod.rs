use std::sync::Arc;

use crate::server::config::AppConfig;
use crate::server::ledger_appender::LedgerAppender;
use crate::server::supabase::SupabaseClient;

mod audit_event;
mod bytea;
mod command;
pub(crate) mod envelope_migration;
mod error;
mod flags;
mod ledger;
mod rotation_row;

pub use error::KeyRotationCliError;

pub async fn run_cli(config: &AppConfig, args: &[String]) -> Result<(), KeyRotationCliError> {
    let Some((command, command_args)) = args.split_first() else {
        return Err(KeyRotationCliError::Usage(usage()));
    };
    let migration_requested = args.iter().any(|arg| arg == "--migrate-envelope");
    if migration_requested && command.as_str() != "--migrate-envelope" {
        return Err(KeyRotationCliError::Usage(usage()));
    }

    // Mutating commands accept only their documented options. Reject unsupported
    // flags (including a mistaken dry-run request) before any RPC or preparation.
    let allowed: Option<&[&str]> = match command.as_str() {
        "start" | "complete" => Some(&["--old-key-version", "--new-key-version"]),
        "rewrap" | "rewrap-v02" => {
            Some(&["--old-key-version", "--new-key-version", "--batch-limit"])
        }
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
    let ledger_appender = Arc::new(LedgerAppender::new(
        supabase_client.clone(),
        config.ledger_signing_key.clone(),
    ));

    match command.as_str() {
        "--migrate-envelope" => {
            envelope_migration::run(supabase_client, ledger_appender, config, args).await
        }
        "status" => command::status(supabase_client, command_args).await,
        "start" => {
            command::start_with_ledger(supabase_client, ledger_appender, config, command_args).await
        }
        "rewrap" => command::rewrap(supabase_client, ledger_appender, config, command_args).await,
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
        "  mipsorcu key-rotation rewrap --old-key-version <old> --new-key-version <new> --batch-limit <n>",
        "  mipsorcu key-rotation rewrap-v02 --old-key-version <old> --new-key-version <new> --batch-limit <n>",
        "  mipsorcu key-rotation complete --old-key-version <old> --new-key-version <new>",
    ]
    .join("\n")
}

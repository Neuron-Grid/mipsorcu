#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod client;

use std::io::{self, Write};
use std::process::ExitCode;
use uuid::Uuid;
use zeroize::Zeroizing;

const USAGE: &str = "Usage: mipsorcu-cli get <secret-uuid> | get --alias <alias>\n\
Set MIPSORCU_SERVER_URL (HTTPS, or explicit numeric loopback HTTP for development) and MIPSORCU_USER_JWT.\n\
get writes the authorized current secret's raw bytes to stdout; do not log stdout.\n";

enum Command {
    Help,
    Version,
    Get(Uuid),
    GetAlias(String),
}

fn parse(args: &[String]) -> Result<Command, client::Error> {
    match args {
        [one] if one == "--help" || one == "-h" => Ok(Command::Help),
        [one] if one == "--version" => Ok(Command::Version),
        [get, id] if get == "get" => Ok(Command::Get(client::secret_id(id)?)),
        [get, flag, alias] if get == "get" && flag == "--alias" => {
            client::validate_alias(alias)?;
            Ok(Command::GetAlias(alias.clone()))
        }
        _ => Err(client::Error::Usage),
    }
}

async fn execute(command: Command) -> Result<(), client::Error> {
    match command {
        Command::Help => io::stdout()
            .write_all(USAGE.as_bytes())
            .map_err(|_| client::Error::Output),
        Command::Version => writeln!(io::stdout(), "mipsorcu-cli {}", env!("CARGO_PKG_VERSION"))
            .map_err(|_| client::Error::Output),
        Command::Get(_) | Command::GetAlias(_) => {
            let endpoint =
                std::env::var("MIPSORCU_SERVER_URL").map_err(|_| client::Error::Configuration)?;
            let token = Zeroizing::new(
                std::env::var("MIPSORCU_USER_JWT").map_err(|_| client::Error::Configuration)?,
            );
            let api = client::Client::new(&endpoint, &token)?;
            drop(token);
            let id = match command {
                Command::Get(id) => id,
                Command::GetAlias(alias) => api.resolve(&alias).await?,
                _ => return Err(client::Error::Usage),
            };
            let secret = api.get(id).await?;
            let mut output = io::stdout().lock();
            output
                .write_all(&secret)
                .and_then(|()| output.flush())
                .map_err(|_| client::Error::Output)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Option<Vec<String>> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().ok())
        .collect();
    let result = match args.as_deref().map(parse) {
        Some(Ok(command)) => execute(command).await,
        Some(Err(error)) => Err(error),
        None => Err(client::Error::Usage),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mipsorcu-cli: {error}");
            if matches!(error, client::Error::Usage) {
                eprint!("{USAGE}");
            }
            ExitCode::from(2)
        }
    }
}

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod client;
#[cfg(unix)]
mod run;
mod status;

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;
use uuid::Uuid;
use zeroize::Zeroizing;

const USAGE: &str = "Usage: mipsorcu-cli get <secret-uuid> | get --alias <alias>\n\
       mipsorcu-cli create --classification <classification> --device-id <device-id>\n\
       mipsorcu-cli rotate <secret-uuid> --device-id <device-id>\n\
       mipsorcu-cli run --env NAME=<secret-uuid|alias:alias> [...] -- /absolute/app [args] (Unix)\n\
       mipsorcu-cli alias list [--limit <1..1000> --offset <0..2147483647>]\n\
       mipsorcu-cli alias create <secret-uuid> <alias>\n\
       mipsorcu-cli alias rename <alias-uuid> <alias>\n\
       mipsorcu-cli alias delete <alias-uuid> --confirm\n\
       mipsorcu-cli status\n\
       mipsorcu-cli auth check\n\
Set MIPSORCU_SERVER_URL (HTTPS, or explicit numeric loopback HTTP for development) and MIPSORCU_USER_JWT (not needed for status).\n\
get writes the authorized current secret's raw bytes to stdout; do not log stdout.\n\
create/rotate read raw secret bytes from non-terminal stdin and write only receipt metadata.\n";

enum Command {
    Help,
    Version,
    Status,
    AuthCheck,
    Get(Uuid),
    GetAlias(String),
    CreateAlias {
        id: Uuid,
        alias: String,
    },
    RenameAlias {
        id: Uuid,
        alias: String,
    },
    DeleteAlias(Uuid),
    ListAliases {
        limit: u32,
        offset: u32,
    },
    #[cfg(unix)]
    Run(run::Run),
    Create {
        classification: String,
        device_id: String,
    },
    Rotate {
        id: Uuid,
        device_id: String,
    },
}

fn parse_page_number(value: &str) -> Result<u32, client::Error> {
    let number: u32 = value.parse().map_err(|_| client::Error::Usage)?;
    if number.to_string() != value {
        return Err(client::Error::Usage);
    }
    Ok(number)
}

fn parse(args: &[String]) -> Result<Command, client::Error> {
    match args {
        [one] if one == "--help" || one == "-h" => Ok(Command::Help),
        [one] if one == "--version" => Ok(Command::Version),
        [one] if one == "status" => Ok(Command::Status),
        [auth, check] if auth == "auth" && check == "check" => Ok(Command::AuthCheck),
        [get, id] if get == "get" => Ok(Command::Get(client::secret_id(id)?)),
        [get, flag, alias] if get == "get" && flag == "--alias" => {
            client::validate_alias(alias)?;
            Ok(Command::GetAlias(alias.clone()))
        }
        [alias, list] if alias == "alias" && list == "list" => Ok(Command::ListAliases {
            limit: 100,
            offset: 0,
        }),
        [alias, list, lf, limit, of, offset]
            if alias == "alias" && list == "list" && lf == "--limit" && of == "--offset" =>
        {
            let limit = parse_page_number(limit)?;
            let offset = parse_page_number(offset)?;
            client::validate_page(limit, offset)?;
            Ok(Command::ListAliases { limit, offset })
        }
        [alias, create, id, name] if alias == "alias" && create == "create" => {
            client::validate_alias(name)?;
            Ok(Command::CreateAlias {
                id: client::secret_id(id)?,
                alias: name.clone(),
            })
        }
        [alias, rename, id, name] if alias == "alias" && rename == "rename" => {
            client::validate_alias(name)?;
            Ok(Command::RenameAlias {
                id: client::secret_id(id)?,
                alias: name.clone(),
            })
        }
        [alias, delete, id, flag]
            if alias == "alias" && delete == "delete" && flag == "--confirm" =>
        {
            Ok(Command::DeleteAlias(client::secret_id(id)?))
        }
        [create, cf, classification, df, device_id]
            if create == "create" && cf == "--classification" && df == "--device-id" =>
        {
            client::validate_metadata(classification)?;
            client::validate_metadata(device_id)?;
            Ok(Command::Create {
                classification: classification.clone(),
                device_id: device_id.clone(),
            })
        }
        [rotate, id, df, device_id] if rotate == "rotate" && df == "--device-id" => {
            client::validate_metadata(device_id)?;
            Ok(Command::Rotate {
                id: client::secret_id(id)?,
                device_id: device_id.clone(),
            })
        }
        #[cfg(unix)]
        [command, rest @ ..] if command == "run" => Ok(Command::Run(run::parse(rest)?)),
        _ => Err(client::Error::Usage),
    }
}

fn read_secret() -> Result<Zeroizing<Vec<u8>>, client::Error> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err(client::Error::Input);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(client::MAX_INPUT + 1));
    input
        .lock()
        .take((client::MAX_INPUT + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| client::Error::Input)?;
    if bytes.len() > client::MAX_INPUT {
        return Err(client::Error::Input);
    }
    Ok(bytes)
}

fn output_receipt(receipt: impl serde::Serialize) -> Result<(), client::Error> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, &receipt).map_err(|_| client::Error::ReceiptOutput)?;
    output
        .write_all(b"\n")
        .and_then(|()| output.flush())
        .map_err(|_| client::Error::ReceiptOutput)
}

fn configured_client() -> Result<client::Client, client::Error> {
    let endpoint =
        std::env::var("MIPSORCU_SERVER_URL").map_err(|_| client::Error::Configuration)?;
    let token = Zeroizing::new(
        std::env::var("MIPSORCU_USER_JWT").map_err(|_| client::Error::Configuration)?,
    );
    client::Client::new(&endpoint, &token)
}

async fn execute(command: Command) -> Result<u8, client::Error> {
    match command {
        Command::Help => io::stdout()
            .write_all(USAGE.as_bytes())
            .map(|()| 0)
            .map_err(|_| client::Error::Output),
        Command::Version => writeln!(io::stdout(), "mipsorcu-cli {}", env!("CARGO_PKG_VERSION"))
            .map(|()| 0)
            .map_err(|_| client::Error::Output),
        Command::Status => {
            let endpoint =
                std::env::var("MIPSORCU_SERVER_URL").map_err(|_| client::Error::Configuration)?;
            let (report, ready) = status::query(&endpoint).await?;
            let mut output = io::stdout().lock();
            serde_json::to_writer(&mut output, &report).map_err(|_| client::Error::Output)?;
            output
                .write_all(b"\n")
                .and_then(|()| output.flush())
                .map_err(|_| client::Error::Output)?;
            Ok(if ready { 0 } else { 1 })
        }
        Command::AuthCheck => {
            // Use the existing owner-authorized read endpoint. A successful
            // fully validated page proves this request was accepted, not that
            // the token is indefinitely valid or that any particular secret
            // can be accessed. Do not emit the returned alias metadata.
            configured_client()?.list_aliases(1, 0).await?;
            let mut output = io::stdout().lock();
            output
                .write_all(b"authenticated\n")
                .and_then(|()| output.flush())
                .map(|()| 0)
                .map_err(|_| client::Error::Output)
        }
        #[cfg(unix)]
        Command::Run(plan) => run::execute(plan, configured_client()?).await,
        Command::CreateAlias { id, alias } => {
            output_receipt(configured_client()?.create_alias(id, &alias).await?).map(|()| 0)
        }
        Command::RenameAlias { id, alias } => {
            output_receipt(configured_client()?.rename_alias(id, &alias).await?).map(|()| 0)
        }
        Command::DeleteAlias(id) => {
            configured_client()?.delete_alias(id).await?;
            Ok(0)
        }
        Command::ListAliases { limit, offset } => {
            let page = configured_client()?.list_aliases(limit, offset).await?;
            let mut output = io::stdout().lock();
            serde_json::to_writer(&mut output, &page).map_err(|_| client::Error::Output)?;
            output
                .write_all(b"\n")
                .and_then(|()| output.flush())
                .map(|()| 0)
                .map_err(|_| client::Error::Output)
        }
        Command::Get(_)
        | Command::GetAlias(_)
        | Command::Create { .. }
        | Command::Rotate { .. } => {
            let api = configured_client()?;
            let id = match command {
                Command::Create {
                    classification,
                    device_id,
                } => {
                    let secret = read_secret()?;
                    return output_receipt(api.create(&classification, &device_id, &secret).await?)
                        .map(|()| 0);
                }
                Command::Rotate { id, device_id } => {
                    let secret = read_secret()?;
                    return output_receipt(api.rotate(id, &device_id, &secret).await?).map(|()| 0);
                }
                Command::Get(id) => id,
                Command::GetAlias(alias) => api.resolve(&alias).await?,
                _ => return Err(client::Error::Usage),
            };
            let secret = api.get(id).await?;
            let mut output = io::stdout().lock();
            output
                .write_all(&secret)
                .and_then(|()| output.flush())
                .map(|()| 0)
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
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("mipsorcu-cli: {error}");
            if matches!(error, client::Error::Usage) {
                eprint!("{USAGE}");
            }
            ExitCode::from(2)
        }
    }
}

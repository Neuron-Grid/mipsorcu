use crate::client::{self, Client, Error};
use std::collections::BTreeSet;
use std::path::PathBuf;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_MAPPINGS: usize = 16;
const MAX_VALUE: usize = 32 * 1024;
const MAX_TOTAL: usize = 128 * 1024;

enum Source {
    Id(Uuid),
    Alias(String),
}

struct Mapping {
    name: String,
    source: Source,
}

pub struct Run {
    mappings: Vec<Mapping>,
    program: PathBuf,
    args: Vec<String>,
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.bytes();
    name.len() <= 128
        && !name.starts_with("MIPSORCU_")
        && chars
            .next()
            .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && chars.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

pub fn parse(args: &[String]) -> Result<Run, Error> {
    let separator = args.iter().position(|a| a == "--").ok_or(Error::Usage)?;
    let (bindings, command) = args.split_at(separator);
    let program = command.get(1).ok_or(Error::Usage)?;
    let program = PathBuf::from(program);
    if !program.is_absolute()
        || bindings.is_empty()
        || !bindings.len().is_multiple_of(2)
        || bindings.len() / 2 > MAX_MAPPINGS
    {
        return Err(Error::Usage);
    }
    let mut names = BTreeSet::new();
    let mut mappings = Vec::new();
    for item in bindings.chunks_exact(2) {
        if item[0] != "--env" {
            return Err(Error::Usage);
        }
        let (name, reference) = item[1].split_once('=').ok_or(Error::Usage)?;
        if !valid_name(name) || !names.insert(name) {
            return Err(Error::Usage);
        }
        let source = if let Some(alias) = reference.strip_prefix("alias:") {
            client::validate_alias(alias)?;
            Source::Alias(alias.to_owned())
        } else {
            Source::Id(client::secret_id(reference)?)
        };
        mappings.push(Mapping {
            name: name.to_owned(),
            source,
        });
    }
    Ok(Run {
        mappings,
        program,
        args: command[2..].to_vec(),
    })
}

fn environment_value(bytes: &[u8]) -> Result<Zeroizing<String>, Error> {
    if bytes.len() > MAX_VALUE || bytes.contains(&0) {
        return Err(Error::InvalidEnvironmentValue);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidEnvironmentValue)?;
    Ok(Zeroizing::new(value.to_owned()))
}

pub async fn execute(plan: Run, api: Client) -> Result<u8, Error> {
    // A run is an explicit use of a trusted local executable, not a sandbox.
    // Do not launch anything until every requested secret has been validated.
    // No data from a response may select the executable, arguments or variable names.
    let mut values = Vec::with_capacity(plan.mappings.len());
    let mut total = 0;
    for mapping in plan.mappings {
        let id = match mapping.source {
            Source::Id(id) => id,
            Source::Alias(alias) => api.resolve(&alias).await?,
        };
        let secret = api.get(id).await?;
        let value = environment_value(&secret)?;
        total += mapping.name.len() + value.len() + 2;
        if total > MAX_TOTAL {
            return Err(Error::InvalidEnvironmentValue);
        }
        values.push((mapping.name, value));
    }
    drop(api);
    let mut command = std::process::Command::new(plan.program);
    // Exclude all inherited variables, including the CLI's authentication and
    // server configuration. The caller explicitly names the only new variables.
    command.env_clear().args(plan.args);
    for (name, value) in &values {
        command.env(name, value.as_str());
    }
    let mut child = command.spawn().map_err(|_| Error::ChildStart)?;
    drop(command);
    drop(values);
    let status = child.wait().map_err(|_| Error::ChildWait)?;
    // Unix signal termination does not have a normal exit code. Do not
    // accidentally convert it to success.
    Ok(status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_boundary_accepts_exact_bytes_and_rejects_larger_or_nul() {
        assert_eq!(environment_value(b"line\n").unwrap().as_str(), "line\n");
        assert_eq!(
            environment_value(&vec![b'x'; MAX_VALUE]).unwrap().len(),
            MAX_VALUE
        );
        assert!(environment_value(&vec![b'x'; MAX_VALUE + 1]).is_err());
        assert!(environment_value(b"a\0b").is_err());
        assert!(environment_value(&[0xff]).is_err());
        assert_eq!(environment_value(b"").unwrap().as_str(), "");
    }

    #[test]
    fn mapping_count_and_name_limits() {
        const ID: &str = "11111111-1111-4111-8111-111111111111";
        for n in [MAX_MAPPINGS, MAX_MAPPINGS + 1] {
            let mut args = Vec::new();
            for i in 0..n {
                args.extend(["--env".to_owned(), format!("VAR_{i}={ID}")]);
            }
            args.extend(["--".to_owned(), "/usr/bin/env".to_owned()]);
            assert_eq!(parse(&args).is_ok(), n == MAX_MAPPINGS);
        }
        assert!(valid_name(&"A".repeat(128)));
        assert!(!valid_name(&"A".repeat(129)));
        assert!(!valid_name("MIPSORCU_SERVER_URL"));
        assert!(!valid_name("1A"));
    }
}

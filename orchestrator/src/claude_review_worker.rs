//! Credential-free Linux launcher for one restricted Claude Review invocation.
//!
//! This process only transports the bounded JSON result. It does not interpret
//! review findings, select credentials, or expose partial provider output.

use std::{
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

use uuid::Uuid;

use crate::{
    claude_adapter::{MAX_OUTPUT_BYTES, command_arguments},
    offline_worker::{capture_stdout, verify_offline_environment},
};

const CLAUDE_BINARY: &str = "/usr/local/bin/claude";
const WORKING_DIRECTORY: &str = "/source";
pub(crate) const REVIEW_RUN_DIRECTORY: &str = "/run/mipsorcu/claude";
const FIXED_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Run one restricted Claude Review command and emit its bounded JSON result.
///
/// The session identifier must be a canonical, nonnil UUID. The request itself
/// arrives through inherited stdin and is not copied to arguments or the child
/// environment.
pub fn run(session_id: &str) -> Result<(), &'static str> {
    parse_session_id(session_id)?;

    let runtime = Path::new(REVIEW_RUN_DIRECTORY);
    verify_offline_environment(runtime)?;

    let arguments = command_arguments(session_id);
    let child = Command::new(CLAUDE_BINARY)
        .args(arguments)
        .current_dir(WORKING_DIRECTORY)
        .env_clear()
        .env("HOME", REVIEW_RUN_DIRECTORY)
        .env("CLAUDE_CONFIG_DIR", REVIEW_RUN_DIRECTORY)
        .env("TMPDIR", REVIEW_RUN_DIRECTORY)
        .env("PATH", FIXED_PATH)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "provider launch failed")?;

    let output = capture_stdout(child, MAX_OUTPUT_BYTES)?;
    if serde_json::from_slice::<serde::de::IgnoredAny>(&output).is_err() {
        return Err("provider output invalid");
    }

    io::stdout()
        .lock()
        .write_all(&output)
        .map_err(|_| "result write failed")
}

fn parse_session_id(session_id: &str) -> Result<Uuid, &'static str> {
    let session = Uuid::parse_str(session_id).map_err(|_| "invalid session")?;
    if session.is_nil() || session.to_string() != session_id {
        return Err("invalid session");
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::parse_session_id;
    use uuid::Uuid;

    #[test]
    fn accepts_only_canonical_nonnil_uuid() {
        let id = Uuid::from_u128(1);
        assert_eq!(parse_session_id(&id.to_string()), Ok(id));
        assert_eq!(
            parse_session_id("00000000-0000-0000-0000-000000000000"),
            Err("invalid session")
        );
        assert_eq!(
            parse_session_id("00000000000000000000000000000001"),
            Err("invalid session")
        );
        assert_eq!(parse_session_id("not-a-uuid"), Err("invalid session"));
    }
}

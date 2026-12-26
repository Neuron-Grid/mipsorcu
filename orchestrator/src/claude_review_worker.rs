//! Credential-free Linux launcher for one restricted Claude Review invocation.
//!
//! This process only transports the bounded JSON result. It does not interpret
//! review findings, select credentials, or expose partial provider output.

use std::{
    io::{self, Write},
    path::Path,
    process::Command,
};

use uuid::Uuid;

use crate::{
    claude_adapter::{MAX_OUTPUT_BYTES, command_arguments},
    offline_worker::{
        capture_stdout, verify_live_environment, verify_offline_environment,
        verify_tool_free_inference_environment,
    },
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
    launch(session_id)
}

/// Run the same restricted Review command on a live route.
/// Authentication is never present in the candidate worker.
pub fn run_live(session_id: &str) -> Result<(), &'static str> {
    parse_session_id(session_id)?;
    verify_live_environment(Path::new(REVIEW_RUN_DIRECTORY))?;
    launch(session_id)
}

/// Fixed, separately credentialed Review with no tool access at all.
pub fn run_tool_free_review(session_id: &str) -> Result<(), &'static str> {
    parse_session_id(session_id)?;
    let profile = crate::codex_plan_worker::INFERENCE_PROFILE_DIRECTORY;
    verify_tool_free_inference_environment(Path::new(REVIEW_RUN_DIRECTORY), Path::new(profile))?;
    let version = Command::new(CLAUDE_BINARY)
        .arg("--version")
        .env_clear()
        .env("PATH", FIXED_PATH)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| "Claude version unavailable")?;
    if capture_stdout(version, 128)? != b"2.1.358 (Claude Code)\n" {
        return Err("unqualified Claude version");
    }
    let mut command = Command::new(CLAUDE_BINARY);
    command
        .args(tool_free_arguments(session_id)?)
        .current_dir(REVIEW_RUN_DIRECTORY)
        .env_clear()
        .env("HOME", REVIEW_RUN_DIRECTORY)
        .env("CLAUDE_CONFIG_DIR", profile)
        .env("TMPDIR", REVIEW_RUN_DIRECTORY)
        .env("PATH", FIXED_PATH);
    let output = crate::provider_process::run_isolated_worker(command, MAX_OUTPUT_BYTES)?;
    if serde_json::from_slice::<serde::de::IgnoredAny>(&output).is_err() {
        return Err("provider output invalid");
    }
    io::stdout()
        .lock()
        .write_all(&output)
        .map_err(|_| "result write failed")
}

fn tool_free_arguments(session_id: &str) -> Result<Vec<&str>, &'static str> {
    let mut arguments = command_arguments(session_id);
    let index = arguments
        .iter()
        .position(|arg| *arg == "--tools")
        .ok_or("tool gate missing")?;
    *arguments.get_mut(index + 1).ok_or("tool gate missing")? = "";
    arguments.extend([
        "--setting-sources",
        "",
        "--mcp-config",
        r#"{"mcpServers":{}}"#,
        "--max-turns",
        "8",
    ]);
    Ok(arguments)
}

fn launch(session_id: &str) -> Result<(), &'static str> {
    let arguments = command_arguments(session_id);
    let mut command = Command::new(CLAUDE_BINARY);
    command
        .args(arguments)
        .current_dir(WORKING_DIRECTORY)
        .env_clear()
        .env("HOME", REVIEW_RUN_DIRECTORY)
        .env("CLAUDE_CONFIG_DIR", REVIEW_RUN_DIRECTORY)
        .env("TMPDIR", REVIEW_RUN_DIRECTORY)
        .env("PATH", FIXED_PATH);

    let output = crate::provider_process::run_isolated_worker(command, MAX_OUTPUT_BYTES)?;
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
    fn tool_free_review_has_no_tools_or_external_settings() {
        let id = Uuid::from_u128(1).to_string();
        let args = super::tool_free_arguments(&id).unwrap();
        assert!(args.windows(2).any(|pair| pair == ["--tools", ""]));
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--setting-sources", ""])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--mcp-config", r#"{"mcpServers":{}}"#])
        );
        assert!(args.contains(&"--restricted"));
        assert!(args.contains(&"--strict-mcp-config"));
        assert!(!args.contains(&"Read,Grep,Glob"));
    }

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

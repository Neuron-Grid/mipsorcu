//! Credential-free launcher for a DeepSeek Harness Plan transport probe.

use std::{
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};

use crate::{
    deepseek_adapter::{HEADLESS_ARGUMENTS, MAX_OUTPUT_BYTES},
    offline_worker::{capture_stdout, verify_offline_environment},
};

pub(crate) const DEEPSEEK_RUN_DIRECTORY: &str = "/run/mipsorcu/deepseek";
const DSH_BINARY: &str = "/usr/local/bin/dsh";
// Keep this in sync with the headless JSONL contract in deepseek_adapter.
const DSH_VERSION: &[u8] = b"0.2.2-rc.5";

/// Exercise the image-pinned launcher with no inherited provider settings.
/// Only the headless process receives the prepared probe on standard input.
pub fn run() -> Result<(), &'static str> {
    verify_offline_environment(Path::new(DEEPSEEK_RUN_DIRECTORY))?;
    let version = isolated_command()
        .arg("--version")
        .stdin(Stdio::null())
        .spawn()
        .map_err(|_| "provider version unavailable")?;
    let version = capture_stdout(version, 128).map_err(|_| "provider version unavailable")?;
    if version.trim_ascii() != DSH_VERSION {
        return Err("unsupported provider version");
    }
    verify_offline_environment(Path::new(DEEPSEEK_RUN_DIRECTORY))?;

    let child = isolated_command()
        .args(HEADLESS_ARGUMENTS)
        .stdin(Stdio::inherit())
        .spawn()
        .map_err(|_| "provider launch failed")?;
    let output = capture_stdout(child, MAX_OUTPUT_BYTES)?;
    io::stdout()
        .lock()
        .write_all(&output)
        .map_err(|_| "result write failed")
}

fn isolated_command() -> Command {
    let mut command = Command::new(DSH_BINARY);
    command
        .current_dir("/source")
        .env_clear()
        .env("HOME", DEEPSEEK_RUN_DIRECTORY)
        .env("DSH_HOME", DEEPSEEK_RUN_DIRECTORY)
        .env("TMPDIR", DEEPSEEK_RUN_DIRECTORY)
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

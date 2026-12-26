//! Credential-free Linux launcher for isolated Codex Plan and Implement probes.
//!
//! This process is expected to run inside the orchestrator's isolated container.
//! It accepts only an invocation UUID and returns a bounded binary frame; it
//! never interprets provider output or logs task data.

use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
};

use uuid::Uuid;

use crate::{
    agent::{AgentStage, Failure},
    codex_adapter::{
        CODEX_RUN_DIRECTORY, MAX_LINE_BYTES, MAX_STREAM_BYTES, PATCH_OUTPUT_SCHEMA, SCHEMA_PATH,
        command_arguments, final_message_path, output_schema, patch_cli_arguments,
    },
    offline_worker::{
        O_NOFOLLOW, O_NONBLOCK, capture_stdout, verify_live_environment,
        verify_offline_environment, verify_tool_free_inference_environment,
    },
    provider_protocol::ProviderOutput,
};

const FRAME_MAGIC: &[u8; 8] = b"MIPCOD01";
const CODEX_BINARY: &str = "/usr/local/bin/codex";
const PLAN_DIRECTORY: &str = "/source";
pub(crate) const IMPLEMENT_DIRECTORY: &str = "/workspace";
const FIXED_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Run one Plan command and write its bounded result frame to stdout.
///
/// `invocation` must be a canonical UUID. Prompt bytes arrive through inherited
/// stdin, which is deliberately not copied into arguments or environment.
pub fn run(invocation: &str) -> Result<(), &'static str> {
    run_stage(
        invocation,
        AgentStage::Plan,
        PLAN_DIRECTORY,
        false,
        Route::Offline,
    )
}

/// Run one Plan command on a live route. No credential, profile or token is
/// placed in this container; provider access must come from a trusted
/// boundary outside it, reached only over the operator's network.
pub fn run_live(invocation: &str) -> Result<(), &'static str> {
    run_stage(
        invocation,
        AgentStage::Plan,
        PLAN_DIRECTORY,
        false,
        Route::Live,
    )
}

/// Run one Implement or repair command on a live route, in the exclusive
/// workspace seeded from the bound source revision. As with [`run_live`],
/// the container holds no credential.
pub fn run_live_implement(invocation: &str) -> Result<(), &'static str> {
    run_stage(
        invocation,
        AgentStage::Implement,
        IMPLEMENT_DIRECTORY,
        false,
        Route::Live,
    )
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Route {
    Offline,
    Live,
}

/// Run the offline Implement probe in its dedicated, initially empty workspace.
pub fn run_implement(invocation: &str) -> Result<(), &'static str> {
    run_stage(
        invocation,
        AgentStage::Implement,
        IMPLEMENT_DIRECTORY,
        true,
        Route::Offline,
    )
}

/// Run an offline Implement artifact probe in a workspace seeded from source.
/// Unlike [`run_implement`], the workspace may already contain source files.
pub fn run_implement_artifact(invocation: &str) -> Result<(), &'static str> {
    run_stage(
        invocation,
        AgentStage::Implement,
        IMPLEMENT_DIRECTORY,
        false,
        Route::Offline,
    )
}

fn run_stage(
    invocation: &str,
    stage: AgentStage,
    directory: &str,
    require_empty_implementation_workspace: bool,
    route: Route,
) -> Result<(), &'static str> {
    let invocation_id = Uuid::parse_str(invocation).map_err(|_| "invalid invocation")?;
    if invocation_id.is_nil() || invocation_id.to_string() != invocation {
        return Err("invalid invocation");
    }

    let run_directory = match route {
        Route::Offline => verify_offline_environment(Path::new(CODEX_RUN_DIRECTORY))?,
        Route::Live => verify_live_environment(Path::new(CODEX_RUN_DIRECTORY))?,
    };
    if stage == AgentStage::Implement {
        let metadata =
            fs::symlink_metadata(directory).map_err(|_| "probe workspace unavailable")?;
        if !metadata.is_dir() {
            return Err("probe workspace unavailable");
        }
        if require_empty_implementation_workspace {
            let mut entries = fs::read_dir(directory).map_err(|_| "probe workspace unavailable")?;
            if entries.next().is_some() {
                return Err("probe workspace not empty");
            }
        }
    }

    let final_path = final_message_path(invocation_id);
    write_schema(&run_directory, output_schema(stage))?;

    let arguments = command_arguments(stage, &final_path, true);
    let mut command = Command::new(CODEX_BINARY);
    command
        .args(arguments)
        .current_dir(directory)
        .env_clear()
        .env("HOME", CODEX_RUN_DIRECTORY)
        .env("CODEX_HOME", CODEX_RUN_DIRECTORY)
        .env("PATH", FIXED_PATH)
        .env("TMPDIR", CODEX_RUN_DIRECTORY);

    let stdout = crate::provider_process::run_isolated_worker(command, MAX_STREAM_BYTES)?;
    let final_message = read_final_message(Path::new(&final_path), CODEX_RUN_DIRECTORY)?;
    let frame = encode_frame(&stdout, &final_message).map_err(|_| "provider output invalid")?;
    io::stdout()
        .lock()
        .write_all(&frame)
        .map_err(|_| "result write failed")
}

pub(crate) const INFERENCE_PROFILE_DIRECTORY: &str = "/run/mipsorcu/inference-profile";

/// Fixed tool-free transport in a dedicated credentialed inference container.
/// The candidate workspace and source are not mounted here, and no shell or
/// filesystem tools are enabled. Only the trusted parent may qualify and
/// launch this route; no auth profile is passed to the patch worker.
pub fn run_tool_free_inference(invocation: &str) -> Result<(), &'static str> {
    run_tool_free_stage(invocation, AgentStage::Implement)
}

/// Same fixed credentialed process boundary and zero tools, but a Plan
/// payload, never a patch or candidate artifact.
pub fn run_tool_free_plan(invocation: &str) -> Result<(), &'static str> {
    run_tool_free_stage(invocation, AgentStage::Plan)
}

fn run_tool_free_stage(invocation: &str, stage: AgentStage) -> Result<(), &'static str> {
    let id = Uuid::parse_str(invocation).map_err(|_| "invalid invocation")?;
    if id.is_nil() || id.to_string() != invocation {
        return Err("invalid invocation");
    }
    let runtime = verify_tool_free_inference_environment(
        Path::new(CODEX_RUN_DIRECTORY),
        Path::new(INFERENCE_PROFILE_DIRECTORY),
    )?;
    let version = Command::new(CODEX_BINARY)
        .arg("--version")
        .env_clear()
        .env("PATH", FIXED_PATH)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|_| "Codex version unavailable")?;
    let version = capture_stdout(version, 128)?;
    if version != b"codex-cli 0.177.3\n" {
        return Err("unqualified Codex version");
    }
    let final_path = final_message_path(id);
    let schema = match stage {
        AgentStage::Plan => output_schema(AgentStage::Plan),
        AgentStage::Implement => PATCH_OUTPUT_SCHEMA,
        _ => return Err("invalid inference stage"),
    };
    // Both schema types share the fixed runtime schema path and tool-free args.
    write_schema(&runtime, schema)?;
    let mut command = Command::new(CODEX_BINARY);
    command
        .args(patch_cli_arguments(&final_path))
        .current_dir(CODEX_RUN_DIRECTORY)
        .env_clear()
        .env("HOME", CODEX_RUN_DIRECTORY)
        .env("CODEX_HOME", INFERENCE_PROFILE_DIRECTORY)
        .env("PATH", FIXED_PATH)
        .env("TMPDIR", CODEX_RUN_DIRECTORY);
    let stdout =
        crate::provider_process::run_isolated_worker_with_proxy(command, MAX_STREAM_BYTES)?;
    let final_message = read_final_message(Path::new(&final_path), CODEX_RUN_DIRECTORY)?;
    let frame = encode_frame(&stdout, &final_message).map_err(|_| "provider output invalid")?;
    io::stdout()
        .lock()
        .write_all(&frame)
        .map_err(|_| "result write failed")
}

/// Decode the exact binary result frame emitted by [`run`].
pub(crate) fn decode_output(bytes: &[u8]) -> Result<ProviderOutput<'_>, Failure> {
    let header: [u8; 16] = bytes
        .get(..16)
        .and_then(|header| header.try_into().ok())
        .ok_or(Failure::InvalidInput)?;
    if &header[..8] != FRAME_MAGIC {
        return Err(Failure::InvalidInput);
    }
    let stdout_len = u32::from_be_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let final_len = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if stdout_len == 0
        || final_len == 0
        || stdout_len > MAX_STREAM_BYTES
        || final_len > MAX_LINE_BYTES
    {
        return Err(Failure::InvalidInput);
    }
    let stdout_end = 16usize
        .checked_add(stdout_len)
        .ok_or(Failure::InvalidInput)?;
    let frame_end = stdout_end
        .checked_add(final_len)
        .ok_or(Failure::InvalidInput)?;
    if frame_end != bytes.len() {
        return Err(Failure::InvalidInput);
    }
    Ok(ProviderOutput {
        stdout: bytes.get(16..stdout_end).ok_or(Failure::InvalidInput)?,
        final_message: Some(
            bytes
                .get(stdout_end..frame_end)
                .ok_or(Failure::InvalidInput)?,
        ),
        exit_success: true,
    })
}

fn encode_frame(stdout: &[u8], final_message: &[u8]) -> Result<Vec<u8>, ()> {
    if stdout.is_empty()
        || final_message.is_empty()
        || stdout.len() > MAX_STREAM_BYTES
        || final_message.len() > MAX_LINE_BYTES
    {
        return Err(());
    }
    let stdout_len = u32::try_from(stdout.len()).map_err(|_| ())?;
    let final_len = u32::try_from(final_message.len()).map_err(|_| ())?;
    let total = 16usize
        .checked_add(stdout.len())
        .and_then(|length| length.checked_add(final_message.len()))
        .ok_or(())?;
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(FRAME_MAGIC);
    frame.extend_from_slice(&stdout_len.to_be_bytes());
    frame.extend_from_slice(&final_len.to_be_bytes());
    frame.extend_from_slice(stdout);
    frame.extend_from_slice(final_message);
    Ok(frame)
}

fn write_schema(directory: &fs::Metadata, schema: &str) -> Result<(), &'static str> {
    let mut options = OpenOptions::new();
    options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW);
    let mut file = options
        .open(SCHEMA_PATH)
        .map_err(|_| "schema staging failed")?;
    let schema_metadata = file.metadata().map_err(|_| "schema staging failed")?;
    if schema_metadata.uid() != directory.uid()
        || schema_metadata.nlink() != 1
        || schema_metadata.permissions().mode() & 0o777 != 0o600
    {
        return Err("schema staging failed");
    }
    file.write_all(schema.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| "schema staging failed")
}

fn read_final_message(path: &Path, run_directory: &str) -> Result<Vec<u8>, &'static str> {
    let directory_before =
        fs::symlink_metadata(run_directory).map_err(|_| "private runtime unavailable")?;
    if !directory_before.is_dir()
        || directory_before.file_type().is_symlink()
        || directory_before.permissions().mode() & 0o777 != 0o700
    {
        return Err("private runtime invalid");
    }
    let before = fs::symlink_metadata(path).map_err(|_| "provider output unavailable")?;
    if !before.is_file()
        || before.file_type().is_symlink()
        || before.nlink() != 1
        || before.uid() != run_directory_uid(run_directory)?
        || before.len() == 0
        || before.len() > u64::try_from(MAX_LINE_BYTES).unwrap_or(u64::MAX)
    {
        return Err("provider output invalid");
    }
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(O_NOFOLLOW | O_NONBLOCK);
    let mut file = options
        .open(path)
        .map_err(|_| "provider output unavailable")?;
    let opened = file.metadata().map_err(|_| "provider output unavailable")?;
    if !same_file(&before, &opened)
        || !opened.is_file()
        || opened.nlink() != 1
        || opened.len() != before.len()
    {
        return Err("provider output changed");
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    (&mut file)
        .take(u64::try_from(MAX_LINE_BYTES).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "provider output unavailable")?;
    let after_open = file.metadata().map_err(|_| "provider output unavailable")?;
    let after_path = fs::symlink_metadata(path).map_err(|_| "provider output changed")?;
    let directory = fs::symlink_metadata(run_directory).map_err(|_| "private runtime changed")?;
    if !same_file(&opened, &after_open)
        || !same_file(&opened, &after_path)
        || !same_file(&directory_before, &directory)
        || !after_path.is_file()
        || after_path.nlink() != 1
        || bytes.len() != usize::try_from(opened.len()).unwrap_or(usize::MAX)
        || bytes.len() > MAX_LINE_BYTES
        || !directory.is_dir()
        || directory.file_type().is_symlink()
        || directory.permissions().mode() & 0o777 != 0o700
        || directory.uid() != opened.uid()
    {
        return Err("provider output changed");
    }
    Ok(bytes)
}

fn run_directory_uid(path: &str) -> Result<u32, &'static str> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "private runtime unavailable")?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o777 != 0o700
    {
        return Err("private runtime invalid");
    }
    Ok(metadata.uid())
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::{self, OpenOptions},
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temporary_directory() -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!("mip-codex-worker-{nonce}"));
        fs::create_dir(&path).expect("create isolated test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("restrict test directory");
        path
    }

    #[test]
    fn frame_round_trips_exact_slices() {
        let frame =
            encode_frame(b"event\n", b"{\"outcome\":\"completed\"}").expect("encode valid frame");
        let output = decode_output(&frame).expect("decode valid frame");
        assert_eq!(output.stdout, b"event\n");
        assert_eq!(
            output.final_message,
            Some(&b"{\"outcome\":\"completed\"}"[..])
        );
        assert!(output.exit_success);
    }

    #[test]
    fn decoder_rejects_invalid_or_unbounded_frames() {
        let valid = encode_frame(b"x", b"y").expect("encode valid frame");
        for bytes in [
            &b""[..],
            &b"NOPECOD01\0\0\0\x01\0\0\0\x01xy"[..],
            &valid[..valid.len() - 1],
        ] {
            assert!(decode_output(bytes).is_err());
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(decode_output(&trailing).is_err());

        let mut oversized = Vec::from(FRAME_MAGIC.as_slice());
        oversized.extend_from_slice(&u32::try_from(MAX_STREAM_BYTES + 1).unwrap().to_be_bytes());
        oversized.extend_from_slice(&1u32.to_be_bytes());
        assert!(decode_output(&oversized).is_err());

        let mut empty = Vec::from(FRAME_MAGIC.as_slice());
        empty.extend_from_slice(&0u32.to_be_bytes());
        empty.extend_from_slice(&1u32.to_be_bytes());
        empty.push(b'x');
        assert!(decode_output(&empty).is_err());
    }

    #[test]
    fn final_message_reader_rejects_symlink_and_hardlink() {
        let directory = temporary_directory();
        let target = directory.join("target");
        fs::write(&target, b"{}").expect("write fixture");
        let symlink = directory.join("symlink");
        std::os::unix::fs::symlink(&target, &symlink).expect("create symlink");
        assert!(read_final_message(&symlink, directory.to_str().unwrap()).is_err());

        let hardlink = directory.join("hardlink");
        fs::hard_link(&target, &hardlink).expect("create hardlink");
        assert!(read_final_message(&hardlink, directory.to_str().unwrap()).is_err());

        fs::remove_dir_all(directory).expect("remove isolated test directory");
    }

    #[test]
    fn final_message_reader_accepts_private_regular_file() {
        let directory = temporary_directory();
        let file_path = directory.join("final.json");
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        options
            .open(&file_path)
            .expect("create private final message")
            .write_all(b"{}")
            .expect("write final message");
        let value = read_final_message(&file_path, directory.to_str().unwrap())
            .expect("read private final message");
        assert_eq!(value, b"{}");
        fs::remove_dir_all(directory).expect("remove isolated test directory");
    }
}

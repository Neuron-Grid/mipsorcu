//! Fixed native guest-side transport for one tool-free Claude Review or Codex Plan.
//! The outer supervisor still owns launch authority, disclosure, egress,
//! cancellation, task-stop evidence and final provider-frame validation.

use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::Path,
    process::Stdio,
    time::Duration,
};

use tokio::{net::UnixStream, time::Instant};
use uuid::Uuid;

use crate::{
    agent::Cancellation,
    claude_adapter::MAX_OUTPUT_BYTES as CLAUDE_OUTPUT_BYTES,
    claude_review_worker::REVIEW_RUN_DIRECTORY,
    codex_adapter::{CODEX_RUN_DIRECTORY, MAX_LINE_BYTES, MAX_STREAM_BYTES},
    codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
    containerd_channel::{
        NativeWorkerResponse, read_native_worker_request, write_native_worker_response,
    },
    containerd_stream::{NativeCliOutput, observe_native_cli_pipes},
    inference_egress::WORKER_GATEWAY_SOCKET,
    offline_worker::{
        verify_network_interfaces, verify_released_gate, verify_tool_free_inference_environment,
    },
};

pub(crate) const WORKER_CHANNEL_SOCKET: &str = "/run/mipsorcu/worker-channel.sock";
const WORKER_BINARY: &str = "/usr/local/bin/mipsorcu-orchestrator";
/// Explicit immutable role: no role is inferred from request bytes or CLI
/// flags. Each role pins its own command, runtime directory and frame limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NativeReadRole {
    ClaudeReview,
    CodexPlan,
    CodexPatchInference,
}

impl NativeReadRole {
    pub(crate) fn provider(self) -> crate::agent::Provider {
        match self {
            Self::ClaudeReview => crate::agent::Provider::Claude,
            Self::CodexPlan | Self::CodexPatchInference => crate::agent::Provider::Codex,
        }
    }
    pub(crate) fn agent_stage(self) -> crate::agent::AgentStage {
        match self {
            Self::ClaudeReview => crate::agent::AgentStage::Review,
            Self::CodexPlan => crate::agent::AgentStage::Plan,
            Self::CodexPatchInference => crate::agent::AgentStage::Implement,
        }
    }
    pub(crate) fn agent_role(self) -> crate::agent::AgentRole {
        match self {
            Self::ClaudeReview => crate::agent::AgentRole::Reviewer,
            Self::CodexPlan | Self::CodexPatchInference => crate::agent::AgentRole::Implementer,
        }
    }
    pub(crate) fn db_stage(self) -> crate::engine::Stage {
        match self {
            Self::ClaudeReview => crate::engine::Stage::Review,
            Self::CodexPlan => crate::engine::Stage::Plan,
            Self::CodexPatchInference => crate::engine::Stage::Implement,
        }
    }
    pub(crate) fn accepts_task_state(self, state: crate::domain::State) -> bool {
        use crate::domain::State;
        match self {
            Self::ClaudeReview => state == State::Reviewing,
            Self::CodexPlan => state == State::Planning,
            Self::CodexPatchInference => matches!(state, State::Implementing | State::Repairing),
        }
    }
    pub(crate) fn request_domain(self) -> &'static [u8] {
        match self {
            Self::ClaudeReview => b"mipsorcu:native-claude-review-input:v1:",
            Self::CodexPlan => b"mipsorcu:native-codex-plan-input:v1:",
            Self::CodexPatchInference => b"mipsorcu:native-codex-patch-inference-input:v1:",
        }
    }
    pub(crate) fn wrapper_mode(self) -> &'static str {
        match self {
            Self::ClaudeReview => "native-tool-free-claude-review-channel",
            Self::CodexPlan => "native-tool-free-codex-plan-channel",
            Self::CodexPatchInference => "native-tool-free-codex-inference-channel",
        }
    }
    pub(crate) fn hostname(self) -> &'static str {
        match self {
            Self::ClaudeReview => "mipsorcu-review",
            Self::CodexPlan => "mipsorcu-plan",
            Self::CodexPatchInference => "mipsorcu-patch-inference",
        }
    }
    pub(crate) fn hostname_flag(self) -> &'static str {
        match self {
            Self::ClaudeReview => "--hostname=mipsorcu-review",
            Self::CodexPlan => "--hostname=mipsorcu-plan",
            Self::CodexPatchInference => "--hostname=mipsorcu-patch-inference",
        }
    }
    pub(crate) fn recipe_domain(self) -> &'static [u8] {
        match self {
            Self::ClaudeReview => b"mipsorcu:native-claude-review-recipe:v1:",
            Self::CodexPlan => b"mipsorcu:native-codex-plan-recipe:v1:",
            Self::CodexPatchInference => b"mipsorcu:native-codex-patch-inference-recipe:v1:",
        }
    }

    pub(crate) fn child_mode(self) -> &'static str {
        match self {
            Self::ClaudeReview => "live-tool-free-claude-review-worker",
            Self::CodexPlan => "live-tool-free-codex-plan-worker",
            Self::CodexPatchInference => "live-tool-free-codex-inference-worker",
        }
    }
    pub(crate) fn run_directory(self) -> &'static str {
        match self {
            Self::ClaudeReview => REVIEW_RUN_DIRECTORY,
            Self::CodexPlan | Self::CodexPatchInference => CODEX_RUN_DIRECTORY,
        }
    }
    pub(crate) fn output_limit(self) -> usize {
        match self {
            Self::ClaudeReview => CLAUDE_OUTPUT_BYTES,
            Self::CodexPlan | Self::CodexPatchInference => 16 + MAX_STREAM_BYTES + MAX_LINE_BYTES,
        }
    }
}

const MAX_INPUT: usize = 128 * 1024;
const MAX_RUNTIME: Duration = Duration::from_secs(20 * 60);
const IO_DEADLINE: Duration = Duration::from_secs(10);
const GATE_DEADLINE: Duration = Duration::from_secs(120);

/// CLI entry point for the dedicated digest-pinned native worker image.
/// No arbitrary executable or arguments and no input read before the gate.
pub async fn run(session_id: &str) -> Result<(), &'static str> {
    run_role(NativeReadRole::ClaudeReview, session_id).await
}

/// Dedicated native Codex Plan entrypoint. The host must separately qualify
/// its complete OCI, exact Plan reservation, image and credential route.
pub async fn run_plan(invocation_id: &str) -> Result<(), &'static str> {
    run_role(NativeReadRole::CodexPlan, invocation_id).await
}

/// Data-only Codex patch inference. This entrypoint never applies a patch
/// and never mounts the candidate worktree.
pub async fn run_patch_inference(invocation_id: &str) -> Result<(), &'static str> {
    run_role(NativeReadRole::CodexPatchInference, invocation_id).await
}

async fn run_role(role: NativeReadRole, session_id: &str) -> Result<(), &'static str> {
    let mut child = fixed_command(role, session_id)?;
    let output_limit = role.output_limit();
    verify_network_interfaces()?;
    tokio::time::timeout(GATE_DEADLINE, async {
        loop {
            match verify_released_gate() {
                Ok(()) => return Ok(()),
                Err("start gate not released") => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Err(_) => return Err("invalid native start gate"),
            }
        }
    })
    .await
    .map_err(|_| "native gate deadline")??;

    let deadline = Instant::now() + MAX_RUNTIME;
    verify_tool_free_inference_environment(
        Path::new(role.run_directory()),
        Path::new(INFERENCE_PROFILE_DIRECTORY),
    )?;
    let (uid, gid) = verify_channel_mounts(role)?;
    let mut stream = tokio::time::timeout(
        remaining(deadline)?.min(IO_DEADLINE),
        UnixStream::connect(WORKER_CHANNEL_SOCKET),
    )
    .await
    .map_err(|_| "native channel connect deadline")?
    .map_err(|_| "native channel unavailable")?;
    let peer = stream
        .peer_cred()
        .map_err(|_| "native channel peer unavailable")?;
    // The serving process is in the host, outside this guest PID namespace.
    // The host independently authenticates this guest PID before disclosure.
    if !matches_host_peer(peer.uid(), peer.gid(), peer.pid(), uid, gid) {
        return Err("invalid native channel peer");
    }
    let request = read_native_worker_request(
        &mut stream,
        MAX_INPUT,
        remaining(deadline)?.min(IO_DEADLINE),
    )
    .await
    .map_err(|_| "invalid native request")?;
    if request.input.is_empty() {
        return Err("empty native request");
    }
    // No provider subprocess exists until after full request and peer checks.
    // Do not permit a same-UID worker child to inspect this wrapper or its FD.
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| "native wrapper protection unavailable")?;
    let (send, receive) = tokio::sync::oneshot::channel();
    send.send(request.input)
        .map_err(|_| "native request unavailable")?;
    let budget = remaining(deadline)?
        .checked_sub(IO_DEADLINE)
        .ok_or("native runtime deadline")?;
    let child = child
        .spawn()
        .map_err(|_| "native read worker unavailable")?;
    let output = observe_native_cli_pipes(
        child,
        receive,
        MAX_INPUT,
        output_limit,
        budget,
        Cancellation::default(),
    )
    .await
    .map_err(|_| "native read worker transport failed")?;
    let response = sanitize_response(output)?;
    write_native_worker_response(
        &mut stream,
        request.binding,
        &response,
        output_limit,
        remaining(deadline)?.min(IO_DEADLINE),
    )
    .await
    .map_err(|_| "native response failed")
}

fn remaining(deadline: Instant) -> Result<Duration, &'static str> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err("native runtime deadline")
    } else {
        Ok(remaining)
    }
}

fn fixed_command(
    role: NativeReadRole,
    session_id: &str,
) -> Result<tokio::process::Command, &'static str> {
    let id = Uuid::parse_str(session_id).map_err(|_| "invalid session")?;
    if id.is_nil() || id.to_string() != session_id {
        return Err("invalid session");
    }
    let mut command = tokio::process::Command::new(WORKER_BINARY);
    command
        .args([role.child_mode(), session_id])
        .current_dir("/")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    Ok(command)
}

fn matches_host_peer(
    peer_uid: u32,
    peer_gid: u32,
    peer_pid: Option<i32>,
    uid: u32,
    gid: u32,
) -> bool {
    peer_uid == uid && peer_gid == gid && peer_pid == Some(0)
}

fn sanitize_response(output: NativeCliOutput) -> Result<NativeWorkerResponse, &'static str> {
    let exit_code =
        u8::try_from(output.exit_code).map_err(|_| "invalid native worker exit status")?;
    // Never put stderr or failed-partial stdout on the channel.
    Ok(NativeWorkerResponse {
        exit_code,
        stdout: if exit_code == 0 {
            output.stdout
        } else {
            Vec::new()
        },
        stderr: Vec::new(),
    })
}

fn verify_channel_mounts(role: NativeReadRole) -> Result<(u32, u32), &'static str> {
    let uid = rustix::process::getuid().as_raw();
    let gid = rustix::process::getgid().as_raw();
    let verify = |path: &Path| -> Result<(u64, u64), &'static str> {
        let metadata = fs::symlink_metadata(path).map_err(|_| "native socket unavailable")?;
        if !metadata.file_type().is_socket()
            || metadata.mode() & 0o7777 != 0o600
            || metadata.uid() != uid
            || metadata.gid() != gid
        {
            return Err("native socket identity invalid");
        }
        Ok((metadata.dev(), metadata.ino()))
    };
    if verify(Path::new(WORKER_CHANNEL_SOCKET))? == verify(Path::new(WORKER_GATEWAY_SOCKET))? {
        return Err("native channel and egress must be separate");
    }
    let mut raw = String::new();
    File::open("/proc/self/mountinfo")
        .map_err(|_| "native mounts unavailable")?
        .take(128 * 1024 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| "native mounts unavailable")?;
    verify_mount_layout(role, &raw)?;
    Ok((uid, gid))
}

fn verify_mount_layout(role: NativeReadRole, raw: &str) -> Result<(), &'static str> {
    let invalid = "native mount layout invalid";
    if raw.is_empty() || raw.len() > 128 * 1024 {
        return Err(invalid);
    }
    let readonly = [
        "/",
        "/run/mipsorcu/start-gate",
        WORKER_CHANNEL_SOCKET,
        WORKER_GATEWAY_SOCKET,
    ];
    let mut seen = std::collections::BTreeSet::new();
    for line in raw.lines() {
        let (left, right) = line.split_once(" - ").ok_or(invalid)?;
        let mut fields = left.split_ascii_whitespace();
        let target = fields.nth(4).ok_or(invalid)?;
        let options = fields.next().ok_or(invalid)?.split(',').collect::<Vec<_>>();
        if (matches!(target, REVIEW_RUN_DIRECTORY | CODEX_RUN_DIRECTORY)
            && target != role.run_directory())
            || target == "/source"
            || target.starts_with("/source/")
            || target == "/workspace"
            || target.starts_with("/workspace/")
        {
            return Err(invalid);
        }
        if readonly.contains(&target) {
            if !seen.insert(target) || !options.contains(&"ro") || options.contains(&"rw") {
                return Err(invalid);
            }
        } else if target == role.run_directory() || target == INFERENCE_PROFILE_DIRECTORY {
            if !seen.insert(target) || !options.contains(&"rw") || options.contains(&"ro") {
                return Err(invalid);
            }
            if target == role.run_directory()
                && (right.split_ascii_whitespace().next() != Some("tmpfs")
                    || !["nodev", "nosuid", "noexec"]
                        .iter()
                        .all(|v| options.contains(v)))
            {
                return Err(invalid);
            }
        }
    }
    if seen.len() != readonly.len() + 2 {
        return Err(invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_review_child_executable_and_session_are_fixed() {
        let id = Uuid::from_u128(1).to_string();
        let command = fixed_command(NativeReadRole::ClaudeReview, &id).unwrap();
        assert_eq!(command.as_std().get_program(), WORKER_BINARY);
        assert_eq!(
            command.as_std().get_args().collect::<Vec<_>>(),
            [NativeReadRole::ClaudeReview.child_mode(), &id]
        );
        assert_eq!(command.as_std().get_current_dir(), Some(Path::new("/")));
        assert_eq!(command.as_std().get_envs().count(), 0);
        for invalid in [
            "--help",
            "",
            "00000000-0000-0000-0000-000000000000",
            "00000000-0000-0000-0000-00000000000A",
        ] {
            assert!(fixed_command(NativeReadRole::ClaudeReview, invalid).is_err());
        }
    }

    #[test]
    fn native_review_requires_host_peer_not_guest() {
        assert!(matches_host_peer(0, 0, Some(0), 0, 0));
        assert!(!matches_host_peer(0, 0, Some(2), 0, 0));
        assert!(!matches_host_peer(0, 0, None, 0, 0));
        assert!(!matches_host_peer(1, 0, Some(0), 0, 0));
        assert!(!matches_host_peer(0, 1, Some(0), 0, 0));
    }

    #[test]
    fn native_review_response_discards_failed_output_and_every_stderr() {
        for code in [0, 1, 101] {
            let result = sanitize_response(NativeCliOutput {
                exit_code: code,
                stdout: b"result".to_vec(),
                stderr: b"secret".to_vec(),
            })
            .unwrap();
            assert_eq!(result.exit_code, code as u8);
            assert!(result.stderr.is_empty());
            assert_eq!(
                result.stdout,
                if code == 0 {
                    b"result".to_vec()
                } else {
                    Vec::new()
                }
            );
        }
        assert!(
            sanitize_response(NativeCliOutput {
                exit_code: -1,
                stdout: Vec::new(),
                stderr: Vec::new()
            })
            .is_err()
        );
    }

    #[test]
    fn native_review_mounts_require_separate_readonly_sockets_and_no_source() {
        let mut valid = String::new();
        for path in [
            "/",
            "/run/mipsorcu/start-gate",
            WORKER_CHANNEL_SOCKET,
            WORKER_GATEWAY_SOCKET,
        ] {
            valid.push_str(&format!("1 0 0:1 / {path} ro - overlay overlay rw\n"));
        }
        valid.push_str(&format!(
            "2 1 0:2 / {REVIEW_RUN_DIRECTORY} rw,nodev,nosuid,noexec - tmpfs tmpfs rw\n"
        ));
        valid.push_str(&format!(
            "3 1 0:3 / {INFERENCE_PROFILE_DIRECTORY} rw - ext4 /dev/none rw\n"
        ));
        assert!(verify_mount_layout(NativeReadRole::ClaudeReview, &valid).is_ok());
        for path in [WORKER_CHANNEL_SOCKET, WORKER_GATEWAY_SOCKET] {
            assert!(
                verify_mount_layout(
                    NativeReadRole::ClaudeReview,
                    &valid.replace(&format!("{path} ro"), &format!("{path} rw"))
                )
                .is_err()
            );
        }
        assert!(
            verify_mount_layout(
                NativeReadRole::ClaudeReview,
                &valid.replace(WORKER_CHANNEL_SOCKET, WORKER_GATEWAY_SOCKET)
            )
            .is_err()
        );
        assert!(
            verify_mount_layout(
                NativeReadRole::ClaudeReview,
                &valid.replace("rw,nodev,nosuid,noexec", "rw,nodev,nosuid")
            )
            .is_err()
        );
        assert!(
            verify_mount_layout(
                NativeReadRole::ClaudeReview,
                &(valid + "4 1 0:4 / /source ro - ext4 /dev/none rw\n")
            )
            .is_err()
        );
    }
    #[test]
    fn native_plan_has_distinct_fixed_command_and_frame_limit() {
        let id = Uuid::from_u128(7).to_string();
        let plan = NativeReadRole::CodexPlan;
        let command = fixed_command(plan, &id).unwrap();
        assert_eq!(command.as_std().get_program(), WORKER_BINARY);
        assert_eq!(
            command.as_std().get_args().collect::<Vec<_>>(),
            ["live-tool-free-codex-plan-worker", &id]
        );
        assert_eq!(command.as_std().get_envs().count(), 0);
        assert_eq!(plan.run_directory(), CODEX_RUN_DIRECTORY);
        assert_eq!(plan.output_limit(), 16 + MAX_STREAM_BYTES + MAX_LINE_BYTES);
        assert!(plan.output_limit() <= 2 * 1024 * 1024);
        assert_ne!(plan.child_mode(), NativeReadRole::ClaudeReview.child_mode());
        assert!(fixed_command(plan, "--help").is_err());
    }

    #[test]
    fn native_patch_inference_cannot_use_plan_or_candidate_command() {
        let id = Uuid::from_u128(8).to_string();
        let role = NativeReadRole::CodexPatchInference;
        let command = fixed_command(role, &id).unwrap();
        assert_eq!(command.as_std().get_program(), WORKER_BINARY);
        assert_eq!(
            command.as_std().get_args().collect::<Vec<_>>(),
            ["live-tool-free-codex-inference-worker", &id]
        );
        assert_ne!(
            role.wrapper_mode(),
            NativeReadRole::CodexPlan.wrapper_mode()
        );
        assert_ne!(
            role.request_domain(),
            NativeReadRole::CodexPlan.request_domain()
        );
        assert_eq!(role.run_directory(), CODEX_RUN_DIRECTORY);
        assert!(role.accepts_task_state(crate::domain::State::Implementing));
        assert!(role.accepts_task_state(crate::domain::State::Repairing));
        assert!(!role.accepts_task_state(crate::domain::State::Planning));
        assert_eq!(command.as_std().get_envs().count(), 0);
    }

    #[test]
    fn native_plan_and_review_mount_profiles_are_mutually_exclusive() {
        let mut valid = String::new();
        for path in [
            "/",
            "/run/mipsorcu/start-gate",
            WORKER_CHANNEL_SOCKET,
            WORKER_GATEWAY_SOCKET,
        ] {
            valid.push_str(&format!("1 0 0:1 / {path} ro - overlay overlay rw\n"));
        }
        valid.push_str(&format!(
            "2 1 0:2 / {CODEX_RUN_DIRECTORY} rw,nodev,nosuid,noexec - tmpfs tmpfs rw\n"
        ));
        valid.push_str(&format!(
            "3 1 0:3 / {INFERENCE_PROFILE_DIRECTORY} rw - ext4 /dev/none rw\n"
        ));
        assert!(verify_mount_layout(NativeReadRole::CodexPlan, &valid).is_ok());
        assert!(verify_mount_layout(NativeReadRole::ClaudeReview, &valid).is_err());
        assert!(
            verify_mount_layout(
                NativeReadRole::CodexPlan,
                &(valid
                    + &format!(
                        "4 1 0:4 / {REVIEW_RUN_DIRECTORY} rw,nodev,nosuid,noexec - tmpfs tmpfs rw\n"
                    ))
            )
            .is_err()
        );
    }
}

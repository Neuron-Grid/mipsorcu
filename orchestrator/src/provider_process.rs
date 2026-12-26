//! One-invocation subprocess transport shared by isolated provider workers.
//! It owns the child, closes stdin, drains output concurrently and enforces
//! an absolute deadline. A reaped child is NOT an independent container or
//! process-tree stop receipt. The outer supervisor must prove that separately.
//! Do not call this on an ordinary host with candidate-controlled commands.

use crate::agent::Cancellation;
use std::{
    io::{self, Read},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    time::{Instant, timeout_at},
};

const MAX_INPUT: usize = 128 * 1024;
const MAX_RUNTIME: Duration = Duration::from_secs(45 * 60);
const STOP_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessError {
    Input,
    Start,
    Transport,
    OutputLimit,
    Cancelled,
    Deadline,
    StopUnconfirmed,
}

/// The output may contain secrets or source text and is never logged.
pub(crate) struct ProcessResult {
    pub stdout: Vec<u8>,
    pub exit_success: bool,
}

/// Read the single bounded stdin message supplied by the outer worker.
/// Outer invocation deadline remains necessary if the producer never closes.
pub(crate) fn read_worker_input() -> Result<Vec<u8>, ProcessError> {
    let mut input = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| ProcessError::Input)?;
    if input.len() > MAX_INPUT || input.is_empty() {
        return Err(ProcessError::Input);
    }
    Ok(input)
}

/// A child process result is consumed only after stdin has closed, the byte
/// bound has been verified, and the direct child has been reaped. Cancellation
/// and a deadline own cleanup even if the caller drops its future. This
/// preserves the outer supervisor's durable lifecycle on normal runtime
/// shutdown; an abrupt process exit still requires external recovery.
pub(crate) async fn run_bounded(
    mut command: Command,
    input: Vec<u8>,
    output_limit: usize,
    runtime: Duration,
    cancellation: Cancellation,
) -> Result<ProcessResult, ProcessError> {
    if input.is_empty()
        || input.len() > MAX_INPUT
        || output_limit == 0
        || output_limit > 1024 * 1024
        || runtime.is_zero()
        || runtime > MAX_RUNTIME
    {
        return Err(ProcessError::Input);
    }
    if cancellation.cancelled() {
        return Err(ProcessError::Cancelled);
    }
    let deadline = Instant::now()
        .checked_add(runtime)
        .ok_or(ProcessError::Input)?;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let owner_cancellation = cancellation.clone();
    let owner = tokio::spawn(async move {
        if owner_cancellation.cancelled() {
            return Err(ProcessError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(ProcessError::Deadline);
        }
        let mut child = command.spawn().map_err(|_| ProcessError::Start)?;
        let result = communicate(
            &mut child,
            input,
            output_limit,
            deadline,
            &owner_cancellation,
        )
        .await;
        if result.is_err() {
            stop_child(&mut child).await?;
        }
        result
    });
    let mut guard = CancelOnDrop(Some(cancellation));
    let result = owner.await.map_err(|_| ProcessError::StopUnconfirmed)?;
    guard.0 = None;
    result
}

struct CancelOnDrop(Option<Cancellation>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(cancel) = &self.0 {
            cancel.cancel();
        }
    }
}

async fn communicate(
    child: &mut Child,
    input: Vec<u8>,
    limit: usize,
    deadline: Instant,
    cancellation: &Cancellation,
) -> Result<ProcessResult, ProcessError> {
    let mut stdin = child.stdin.take().ok_or(ProcessError::Transport)?;
    let stdout = child.stdout.take().ok_or(ProcessError::Transport)?;
    let mut capture = Vec::with_capacity(limit.min(16 * 1024));
    let exchange = async {
        let write = async {
            stdin
                .write_all(&input)
                .await
                .map_err(|_| ProcessError::Transport)?;
            stdin
                .shutdown()
                .await
                .map_err(|_| ProcessError::Transport)?;
            drop(stdin);
            Ok(())
        };
        let read = async {
            stdout
                .take((limit + 1) as u64)
                .read_to_end(&mut capture)
                .await
                .map_err(|_| ProcessError::Transport)?;
            if capture.len() > limit {
                return Err(ProcessError::OutputLimit);
            }
            Ok(())
        };
        let wait = async { child.wait().await.map_err(|_| ProcessError::Transport) };
        let (_, _, status) = tokio::try_join!(write, read, wait)?;
        Ok(ProcessResult {
            stdout: capture,
            exit_success: status.success(),
        })
    };
    let wait_cancel = async {
        while !cancellation.cancelled() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let result = tokio::select! {
        biased;
        _ = wait_cancel => Err(ProcessError::Cancelled),
        result = timeout_at(deadline, exchange) => result.map_err(|_| ProcessError::Deadline)?,
    };
    if cancellation.cancelled() {
        Err(ProcessError::Cancelled)
    } else {
        result
    }
}

async fn stop_child(child: &mut Child) -> Result<(), ProcessError> {
    // If the process has already exited, don't signal a potentially reused PID.
    if child
        .try_wait()
        .map_err(|_| ProcessError::StopUnconfirmed)?
        .is_some()
    {
        return Ok(());
    }
    child
        .start_kill()
        .map_err(|_| ProcessError::StopUnconfirmed)?;
    timeout_at(Instant::now() + STOP_DEADLINE, child.wait())
        .await
        .map_err(|_| ProcessError::StopUnconfirmed)?
        .map_err(|_| ProcessError::StopUnconfirmed)?;
    Ok(())
}

/// Run from the existing blocking worker entrypoint, which itself runs inside
/// the independently bounded rootless container. No extra invocation/retry.
pub(crate) fn run_isolated_worker(
    command: std::process::Command,
    output_limit: usize,
) -> Result<Vec<u8>, &'static str> {
    let input = read_worker_input().map_err(|_| "provider input invalid")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "provider runtime unavailable")?;
    let result = runtime
        .block_on(run_bounded(
            Command::from(command),
            input,
            output_limit,
            MAX_RUNTIME,
            Cancellation::default(),
        ))
        .map_err(worker_process_error)?;
    worker_stdout(result)
}

// Preserve the fixed, non-sensitive launcher error contract while keeping
// bounded output and child-reaping requirements independent of exit status.
fn worker_process_error(error: ProcessError) -> &'static str {
    match error {
        ProcessError::Input => "provider input invalid",
        ProcessError::Start => "provider start failed",
        ProcessError::Transport => "provider transport failed",
        ProcessError::OutputLimit => "provider output failed",
        ProcessError::Cancelled => "provider cancelled",
        ProcessError::Deadline => "provider deadline exceeded",
        ProcessError::StopUnconfirmed => "provider stop unconfirmed",
    }
}

fn worker_stdout(result: ProcessResult) -> Result<Vec<u8>, &'static str> {
    if !result.exit_success {
        return Err("provider exited unsuccessfully");
    }
    if result.stdout.is_empty() {
        return Err("provider output empty");
    }
    Ok(result.stdout)
}

/// Fixed tool-free worker transport with no direct network; only the
/// loopback relay can reach the verified host Unix socket. Both the direct
/// provider child and relay are joined before the result is returned. The
/// outer worker independently proves container and host gateway stop.
pub(crate) fn run_isolated_worker_with_proxy(
    mut command: std::process::Command,
    output_limit: usize,
) -> Result<Vec<u8>, &'static str> {
    use crate::inference_egress::{
        EgressError, bind_worker_loopback, loopback_proxy_url, serve_worker_loopback,
    };
    let input = read_worker_input().map_err(|_| "provider input invalid")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "provider runtime unavailable")?;
    runtime.block_on(async {
        let listener = bind_worker_loopback()
            .await
            .map_err(|_| "provider gateway unavailable")?;
        let proxy = loopback_proxy_url(&listener).map_err(|_| "provider gateway unavailable")?;
        // No inherited proxy or detour settings. The official CLI either
        // uses this fixed relay or fails closed in the isolated namespace.
        command
            .env("HTTPS_PROXY", &proxy)
            .env("HTTP_PROXY", &proxy)
            .env("https_proxy", &proxy)
            .env("http_proxy", &proxy)
            .env("NO_PROXY", "")
            .env("no_proxy", "");
        let child_cancel = Cancellation::default();
        let relay_cancel = Cancellation::default();
        let max_runtime = MAX_RUNTIME.min(Duration::from_secs(20 * 60));
        let child = run_bounded(
            Command::from(command),
            input,
            output_limit,
            max_runtime,
            child_cancel.clone(),
        );
        let relay = serve_worker_loopback(listener, max_runtime, relay_cancel.clone());
        tokio::pin!(child);
        tokio::pin!(relay);
        let completed = tokio::select! {
            result = &mut child => {
                relay_cancel.cancel();
                if relay.await != Err(EgressError::Cancelled) {
                    return Err("provider gateway failed");
                }
                result.map_err(worker_process_error)?
            }
            _ = &mut relay => {
                child_cancel.cancel();
                let _ = child.await;
                return Err("provider gateway failed");
            }
        };
        worker_stdout(completed)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn command(program: &str) -> Command {
        let mut c = Command::new(program);
        c.env_clear();
        c
    }

    #[test]
    fn launcher_errors_keep_exit_output_and_transport_distinct() {
        assert_eq!(
            worker_stdout(ProcessResult {
                stdout: b"synthetic partial output".to_vec(),
                exit_success: false,
            }),
            Err("provider exited unsuccessfully")
        );
        assert_eq!(
            worker_stdout(ProcessResult {
                stdout: Vec::new(),
                exit_success: true,
            }),
            Err("provider output empty")
        );
        assert_eq!(
            worker_process_error(ProcessError::OutputLimit),
            "provider output failed"
        );
        assert_eq!(
            worker_process_error(ProcessError::StopUnconfirmed),
            "provider stop unconfirmed"
        );
    }

    #[tokio::test]
    async fn closes_stdin_and_captures_exact_output() {
        let result = run_bounded(
            command("/bin/cat"),
            b"synthetic only".to_vec(),
            64,
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await
        .unwrap();
        assert!(result.exit_success);
        assert_eq!(result.stdout, b"synthetic only");
    }

    #[tokio::test]
    async fn drains_large_input_and_output_concurrently() {
        let input = vec![b'x'; MAX_INPUT];
        let result = run_bounded(
            command("/bin/cat"),
            input.clone(),
            MAX_INPUT,
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await
        .unwrap();
        assert_eq!(result.stdout, input);
    }

    #[tokio::test]
    async fn rejects_oversize_output_without_partial_success() {
        let result = run_bounded(
            command("/bin/cat"),
            vec![b'x'; 4096],
            32,
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await;
        assert!(matches!(result, Err(ProcessError::OutputLimit)));
    }

    #[tokio::test]
    async fn deadline_and_cancel_do_not_accept_output() {
        let mut child = command("/bin/sleep");
        child.arg("30");
        let result = run_bounded(
            child,
            vec![b'x'],
            1024,
            Duration::from_millis(100),
            Cancellation::default(),
        )
        .await;
        assert!(matches!(result, Err(ProcessError::Deadline)));
        let cancel = Cancellation::default();
        cancel.cancel();
        let result = run_bounded(
            command("/does-not-exist"),
            vec![b'x'],
            1024,
            Duration::from_secs(1),
            cancel,
        )
        .await;
        assert!(matches!(result, Err(ProcessError::Cancelled)));
    }

    #[tokio::test]
    async fn cancellation_during_real_child_reaps_it() {
        let path = std::env::temp_dir().join(format!("mipsorcu-process-{}", uuid::Uuid::new_v4()));
        let mut child = command("/bin/sh");
        child
            .args([
                "-c",
                r#"printf '%s' "$$" > "$1"; exec /bin/sleep 30"#,
                "fixture",
            ])
            .arg(&path);
        let cancel = Cancellation::default();
        let run = tokio::spawn(run_bounded(
            child,
            vec![b'x'],
            1024,
            Duration::from_secs(10),
            cancel.clone(),
        ));
        let pid = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(raw) = std::fs::read_to_string(&path)
                    && let Ok(pid) = raw.parse::<u32>()
                {
                    break pid;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        cancel.cancel();
        assert!(matches!(run.await.unwrap(), Err(ProcessError::Cancelled)));
        assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn nonzero_exit_retains_only_bounded_output_not_success() {
        let mut c = command("/bin/sh");
        c.args(["-c", "cat >/dev/null; printf bounded; exit 17"]);
        let result = run_bounded(
            c,
            b"synthetic".to_vec(),
            32,
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await
        .unwrap();
        assert!(!result.exit_success);
        assert_eq!(result.stdout, b"bounded");
    }

    fn prepared(
        role: crate::agent::AgentRole,
        stage: crate::agent::AgentStage,
        protocol: crate::provider_protocol::ProviderProtocol,
    ) -> crate::provider_protocol::PreparedProviderCommand {
        protocol
            .prepare(
                crate::agent::AgentRequest {
                    task_id: uuid::Uuid::from_u128(1),
                    operation_id: uuid::Uuid::from_u128(2),
                    stage,
                    role,
                    attempt: 0,
                },
                "synthetic fixture only",
            )
            .unwrap()
    }

    fn invocation(command: &crate::provider_protocol::PreparedProviderCommand) -> String {
        std::str::from_utf8(command.stdin())
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("Invocation ID: "))
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn subprocess_claude_result_is_parsed_and_accounted_by_existing_protocol() {
        use crate::{
            agent::{AgentRole, AgentStage, Provider},
            provider_protocol::{ProviderOutput, ProviderProtocol},
        };
        use serde_json::json;
        let protocol = ProviderProtocol::Claude;
        let p = prepared(AgentRole::Reviewer, AgentStage::Review, protocol);
        let args = p.development_cli_args().unwrap();
        assert!(args.windows(2).any(|w| w == ["--max-turns", "8"]));
        assert!(
            args.windows(2)
                .any(|w| w == ["--mcp-config", "{\"mcpServers\":{}}"])
        );
        let session = p.claude_session_id().unwrap();
        let body = json!({"type":"result","subtype":"success","is_error":false,"session_id":session,
            "structured_output":{"task_id":p.request().task_id,"operation_id":p.request().operation_id,
                "invocation_id":invocation(&p),"outcome":"approved","findings":[]},
            "modelUsage":{"model":{"inputTokens":1,"outputTokens":2,"cacheReadInputTokens":3,"cacheCreationInputTokens":4}}
        }).to_string();
        let mut fixture = command("/bin/sh");
        fixture.args([
            "-c",
            r#"cat >/dev/null; printf '%s' "$1""#,
            "fixture",
            &body,
        ]);
        let result = run_bounded(
            fixture,
            p.stdin().to_vec(),
            32768,
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await
        .unwrap();
        let parsed = protocol
            .parse(
                &p,
                ProviderOutput {
                    stdout: &result.stdout,
                    final_message: None,
                    exit_success: result.exit_success,
                },
            )
            .unwrap();
        assert_eq!(parsed.usage.accounted_tokens(Provider::Claude), Ok(10));
        assert_eq!(parsed.outcome, crate::agent::Outcome::Approved);
    }

    #[tokio::test]
    async fn subprocess_codex_stdout_and_final_message_require_matching_usage() {
        use crate::{
            agent::{AgentRole, AgentStage, Provider},
            provider_protocol::{ProviderOutput, ProviderProtocol},
        };
        use serde_json::json;
        let protocol = ProviderProtocol::Codex;
        let p = prepared(AgentRole::Implementer, AgentStage::Plan, protocol);
        let args = p.development_cli_args().unwrap();
        assert_eq!(&args[..3], &["--ask-for-approval", "never", "exec"]);
        let final_message =
            json!({"task_id":p.request().task_id,"operation_id":p.request().operation_id,
            "invocation_id":invocation(&p),"outcome":"completed",
            "plan":{"requirements":["fixture"],"steps":["fixture"]}})
            .to_string();
        let output = [
            json!({"type":"thread.started","thread_id":uuid::Uuid::from_u128(3)}),
            json!({"type":"turn.started"}),
            json!({"type":"item.completed","item":{"type":"agent_message","text":final_message}}),
            json!({"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":3}}),
        ]
        .iter()
        .map(|e| e.to_string() + "\n")
        .collect::<String>();
        let mut fixture = command("/bin/sh");
        fixture.args([
            "-c",
            r#"cat >/dev/null; printf '%s' "$1""#,
            "fixture",
            &output,
        ]);
        let result = run_bounded(
            fixture,
            p.stdin().to_vec(),
            32768,
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await
        .unwrap();
        let parsed = protocol
            .parse(
                &p,
                ProviderOutput {
                    stdout: &result.stdout,
                    final_message: Some(final_message.as_bytes()),
                    exit_success: result.exit_success,
                },
            )
            .unwrap();
        assert_eq!(parsed.usage.accounted_tokens(Provider::Codex), Ok(13));
        assert!(
            protocol
                .parse(
                    &p,
                    ProviderOutput {
                        stdout: &result.stdout,
                        final_message: Some(b"wrong"),
                        exit_success: result.exit_success
                    }
                )
                .is_err()
        );
    }
}

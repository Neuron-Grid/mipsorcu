//! Bounded, separate pipes for an already-started trusted-wrapper child.
//!
//! This is an I/O primitive, not a launcher or a container stop receipt.
//! nerdctl v2.3.5 start -ai does not reliably carry stdin/EOF or stdout drain.
//! Use this only for the wrapper's direct local subprocess, not nerdctl.
//! The caller must independently authorize the fixed recipe, pin the daemon,
//! persist the start marker, and verify the guest gate before supplying input.
//! Failure or even a clean CLI exit never proves the container/task stopped.

use std::time::Duration;

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    process::Child,
    sync::oneshot,
};

use crate::agent::Cancellation;

const MAX_PIPE_BYTES: usize = 2 * 1024 * 1024;
const MAX_RUNTIME: Duration = Duration::from_secs(20 * 60);
const REAP_DEADLINE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePipe {
    Stdout,
    Stderr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeStreamError {
    InvalidLimits,
    MissingPipe,
    GateClosed,
    InputLimit,
    OutputLimit(NativePipe),
    Io,
    Cancelled,
    Deadline,
    SignalExit,
    CleanupUnconfirmed,
}

/// Raw, untrusted I/O only. No Debug implementation: stdout and stderr can
/// contain sensitive data. The caller must independently verify the task
/// stop, then apply the existing exact worker-frame and exit-status checks.
pub struct NativeCliOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Own all three pipes and directly reap the local child. The one-shot input
/// receiver is deliberately separate from process startup: sending its
/// bytes is the responsibility of the independently authorized guest gate.
/// No executable or arbitrary argument can be selected by this helper.
///
/// This does not claim to kill descendants or to stop the container.
/// For an ambiguous result the owning supervisor must reconcile the exact
/// native task; do not attach/start again.
pub async fn observe_native_cli_pipes(
    mut child: Child,
    input: oneshot::Receiver<Vec<u8>>,
    input_limit: usize,
    output_limit: usize,
    deadline: Duration,
    cancellation: Cancellation,
) -> Result<NativeCliOutput, NativeStreamError> {
    if input_limit == 0
        || input_limit > MAX_PIPE_BYTES
        || output_limit == 0
        || output_limit > MAX_PIPE_BYTES
        || deadline.is_zero()
        || deadline > MAX_RUNTIME
    {
        return fail_after_reap(&mut child, NativeStreamError::InvalidLimits).await;
    }

    let (Some(stdin), Some(mut stdout), Some(mut stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return fail_after_reap(&mut child, NativeStreamError::MissingPipe).await;
    };

    // All pipes are drained concurrently to avoid a child blocking on a full
    // output pipe while the supervisor waits for stdin or vice versa.
    let result = {
        let operation = async {
            let send = async move {
                let mut stdin = stdin;
                let bytes = input.await.map_err(|_| NativeStreamError::GateClosed)?;
                if bytes.len() > input_limit {
                    return Err(NativeStreamError::InputLimit);
                }
                stdin
                    .write_all(&bytes)
                    .await
                    .map_err(|_| NativeStreamError::Io)?;
                stdin.shutdown().await.map_err(|_| NativeStreamError::Io)?;
                // Explicitly close the pipe before waiting for guest EOF.
                drop(stdin);
                Ok(())
            };
            let exit = async {
                child
                    .wait()
                    .await
                    .map_err(|_| NativeStreamError::Io)?
                    .code()
                    .ok_or(NativeStreamError::SignalExit)
            };
            let ((), stdout, stderr, exit_code) = tokio::try_join!(
                send,
                read_bounded(&mut stdout, output_limit, NativePipe::Stdout),
                read_bounded(&mut stderr, output_limit, NativePipe::Stderr),
                exit
            )?;
            Ok(NativeCliOutput {
                exit_code,
                stdout,
                stderr,
            })
        };
        let cancelled = async {
            loop {
                if cancellation.cancelled() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };
        tokio::select! {
            biased;
            _ = cancelled => Err(NativeStreamError::Cancelled),
            result = tokio::time::timeout(deadline, operation) => {
                result.unwrap_or(Err(NativeStreamError::Deadline))
            }
        }
    };

    // Close local pipe ends before failure cleanup. A successful send includes
    // a pipe shutdown; success also requires both EOFs and direct-child wait.
    drop(stdout);
    drop(stderr);
    match result {
        Ok(output) => Ok(output),
        Err(error) => fail_after_reap(&mut child, error).await,
    }
}

async fn read_bounded(
    reader: &mut (impl AsyncRead + Unpin),
    limit: usize,
    pipe: NativePipe,
) -> Result<Vec<u8>, NativeStreamError> {
    let mut bytes = Vec::new();
    reader
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| NativeStreamError::Io)?;
    if bytes.len() > limit {
        return Err(NativeStreamError::OutputLimit(pipe));
    }
    Ok(bytes)
}

async fn fail_after_reap(
    child: &mut Child,
    error: NativeStreamError,
) -> Result<NativeCliOutput, NativeStreamError> {
    // Only the direct child is reaped here. In particular a nerdctl child
    // being reaped cannot certify task, gateway, or process-tree emptiness.
    if child
        .try_wait()
        .map_err(|_| NativeStreamError::CleanupUnconfirmed)?
        .is_none()
    {
        if child.start_kill().is_err()
            && child
                .try_wait()
                .map_err(|_| NativeStreamError::CleanupUnconfirmed)?
                .is_none()
        {
            return Err(NativeStreamError::CleanupUnconfirmed);
        }
        tokio::time::timeout(REAP_DEADLINE, child.wait())
            .await
            .map_err(|_| NativeStreamError::CleanupUnconfirmed)?
            .map_err(|_| NativeStreamError::CleanupUnconfirmed)?;
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;

    fn fixture(script: &str) -> Child {
        // Trusted, local fixed test fixture; no daemon, candidate, secrets or
        // network. Never used by the production launch path.
        tokio::process::Command::new("/bin/sh")
            .args(["-ec", script])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap()
    }

    async fn observe(
        script: &str,
        bytes: Vec<u8>,
        in_limit: usize,
        out_limit: usize,
    ) -> Result<NativeCliOutput, NativeStreamError> {
        let (send, receive) = oneshot::channel();
        send.send(bytes).unwrap();
        observe_native_cli_pipes(
            fixture(script),
            receive,
            in_limit,
            out_limit,
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await
    }

    #[tokio::test]
    async fn native_pipes_keep_input_closed_until_release_and_preserve_eof_and_binary() {
        let (send, receive) = oneshot::channel();
        let handle = tokio::spawn(observe_native_cli_pipes(
            fixture("/bin/cat; printf 'diagnostic' >&2"),
            receive,
            4096,
            4096,
            Duration::from_secs(2),
            Cancellation::default(),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!handle.is_finished());
        send.send(b"synthetic\0bytes\n".to_vec()).unwrap();
        let output = handle.await.unwrap().ok().unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(output.stdout, b"synthetic\0bytes\n");
        assert_eq!(output.stderr, b"diagnostic");
    }

    #[tokio::test]
    async fn native_pipes_drain_both_outputs_while_input_is_backpressured() {
        let bytes = vec![b'x'; 131072];
        let output = observe(
            "/usr/bin/head -c 131072 /dev/zero >&2; exec /bin/cat",
            bytes.clone(),
            bytes.len(),
            bytes.len(),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(output.stdout, bytes);
        assert_eq!(output.stderr, vec![0; 131072]);
    }

    #[tokio::test]
    async fn native_pipes_reject_an_interrupted_input_write() {
        assert!(matches!(
            observe("exec /bin/false", vec![b'x'; 131072], 131072, 64).await,
            Err(NativeStreamError::Io)
        ));
    }

    #[tokio::test]
    async fn native_pipes_capture_nonzero_as_untrusted_output_not_success() {
        let output = observe("printf 'out'; printf 'err' >&2; exit 7", vec![], 10, 10)
            .await
            .ok()
            .unwrap();
        assert_eq!(output.exit_code, 7);
        assert_eq!(output.stdout, b"out");
        assert_eq!(output.stderr, b"err");
    }

    #[tokio::test]
    async fn native_pipes_deny_overlong_input_or_either_output() {
        assert!(matches!(
            observe("exec /bin/cat", vec![0; 11], 10, 10).await,
            Err(NativeStreamError::InputLimit)
        ));
        assert!(matches!(
            observe("printf '12345678901'", vec![], 10, 10).await,
            Err(NativeStreamError::OutputLimit(NativePipe::Stdout))
        ));
        assert!(matches!(
            observe("printf '12345678901' >&2", vec![], 10, 10).await,
            Err(NativeStreamError::OutputLimit(NativePipe::Stderr))
        ));
    }

    #[tokio::test]
    async fn native_pipes_gate_dropped_cancelled_or_timeout_never_return_output() {
        let (send, receive) = oneshot::channel();
        drop(send);
        assert!(matches!(
            observe_native_cli_pipes(
                fixture("exec /bin/cat"),
                receive,
                10,
                10,
                Duration::from_secs(2),
                Cancellation::default()
            )
            .await,
            Err(NativeStreamError::GateClosed)
        ));

        let (send, receive) = oneshot::channel();
        let cancel = Cancellation::default();
        cancel.cancel();
        assert!(matches!(
            observe_native_cli_pipes(
                fixture("exec /bin/cat"),
                receive,
                10,
                10,
                Duration::from_secs(2),
                cancel
            )
            .await,
            Err(NativeStreamError::Cancelled)
        ));
        drop(send);

        let (send, receive) = oneshot::channel();
        assert!(matches!(
            observe_native_cli_pipes(
                fixture("exec /bin/cat"),
                receive,
                10,
                10,
                Duration::from_millis(50),
                Cancellation::default()
            )
            .await,
            Err(NativeStreamError::Deadline)
        ));
        drop(send);
    }
}

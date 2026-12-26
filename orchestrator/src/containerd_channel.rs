//! Single-request, bounded worker I/O framing over an already verified stream.
//!
//! Do not use nerdctl start --attach --interactive as stdin transport:
//! v2.3.5 attaches only stdout/stderr and can return before output drains.
//! A future operator-pinned wrapper may use a dedicated mounted Unix socket
//! distinct from the provider egress gateway. This module neither opens a
//! socket nor authorizes peers, launches a worker, or verifies its stop.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::agent::Cancellation;

const REQUEST_MAGIC: &[u8; 8] = b"MIPREQ01";
const RESPONSE_MAGIC: &[u8; 8] = b"MIPRES01";
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_RUNTIME: Duration = Duration::from_secs(20 * 60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeChannelError {
    InvalidLimits,
    InvalidBinding,
    WrongBinding,
    InvalidFrame,
    InputLimit,
    OutputLimit,
    Truncated,
    Trailing,
    Io,
    Deadline,
    Cancelled,
}

/// The operation binding correlates a response with an exact request. It is
/// NOT peer authentication, even if the binding is unpredictable. The
/// supervisor must verify the mounted socket and peer PID/namespace/cgroup
/// independently, and must not disclose input until the start gate passes.
pub struct NativeWorkerRequest {
    pub binding: [u8; 32],
    pub input: Vec<u8>,
}

/// Untrusted, bounded bytes. The status is only the direct worker child exit
/// status reported by the trusted wrapper; it is not independent task-stop
/// or successful candidate evidence. Deliberately no Debug implementation.
pub struct NativeWorkerResponse {
    pub exit_code: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

fn validate(
    binding: &[u8; 32],
    input_limit: usize,
    output_limit: usize,
) -> Result<(), NativeChannelError> {
    if *binding == [0; 32] {
        return Err(NativeChannelError::InvalidBinding);
    }
    if input_limit == 0 || input_limit > MAX_BYTES || output_limit == 0 || output_limit > MAX_BYTES
    {
        return Err(NativeChannelError::InvalidLimits);
    }
    Ok(())
}

fn valid_deadline(deadline: Duration) -> Result<(), NativeChannelError> {
    if deadline.is_zero() || deadline > MAX_RUNTIME {
        Err(NativeChannelError::InvalidLimits)
    } else {
        Ok(())
    }
}

/// Supervisor half. Only call after verifying the actual native peer and
/// releasing the independent guest start gate. Uses one request and one
/// response on a fresh connection, never a retry or additional attach.
pub async fn exchange_native_worker<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    binding: [u8; 32],
    input: &[u8],
    input_limit: usize,
    output_limit: usize,
    deadline: Duration,
    cancellation: Cancellation,
) -> Result<NativeWorkerResponse, NativeChannelError> {
    exchange_native_worker_with_send_window(
        stream,
        binding,
        input,
        input_limit,
        output_limit,
        deadline,
        deadline,
        cancellation,
    )
    .await
}

/// The caller has independently rechecked the live authorization after
/// accepting the peer. Bound the complete request write/half-close by that
/// lease window, while allowing the caller to monitor refreshed leases
/// throughout the response wait. Partial sends are never replayed.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_native_worker_with_send_window<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    binding: [u8; 32],
    input: &[u8],
    input_limit: usize,
    output_limit: usize,
    send_window: Duration,
    deadline: Duration,
    cancellation: Cancellation,
) -> Result<NativeWorkerResponse, NativeChannelError> {
    validate(&binding, input_limit, output_limit)?;
    valid_deadline(deadline)?;
    valid_deadline(send_window)?;
    if send_window > deadline {
        return Err(NativeChannelError::InvalidLimits);
    }
    if input.len() > input_limit {
        return Err(NativeChannelError::InputLimit);
    }
    let exchange = async {
        tokio::time::timeout(send_window, write_request(&mut stream, binding, input))
            .await
            .map_err(|_| NativeChannelError::Deadline)??;
        read_response(&mut stream, binding, output_limit).await
    };
    let cancelled = async {
        loop {
            if cancellation.cancelled() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    // A cancelled/failed exchange is not a verified stop and must not be
    // retransmitted. Drop this connection; the supervisor owns reconciliation.
    tokio::select! {
        biased;
        _ = cancelled => Err(NativeChannelError::Cancelled),
        result = tokio::time::timeout(deadline, exchange) => result.unwrap_or(Err(NativeChannelError::Deadline)),
    }
}

async fn write_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    binding: [u8; 32],
    input: &[u8],
) -> Result<(), NativeChannelError> {
    write_all(stream, REQUEST_MAGIC).await?;
    write_all(stream, &binding).await?;
    write_all(stream, &(input.len() as u32).to_be_bytes()).await?;
    write_all(stream, input).await?;
    stream.shutdown().await.map_err(|_| NativeChannelError::Io)
}

/// Guest half, only for the fixed trusted wrapper after its own gate check.
/// Read exactly one bounded request and require the request half-close.
pub async fn read_native_worker_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    input_limit: usize,
    deadline: Duration,
) -> Result<NativeWorkerRequest, NativeChannelError> {
    if input_limit == 0 || input_limit > MAX_BYTES {
        return Err(NativeChannelError::InvalidLimits);
    }
    valid_deadline(deadline)?;
    tokio::time::timeout(deadline, async {
        let mut header = [0_u8; 44];
        read_exact(stream, &mut header).await?;
        if &header[..8] != REQUEST_MAGIC {
            return Err(NativeChannelError::InvalidFrame);
        }
        let binding: [u8; 32] = header[8..40]
            .try_into()
            .map_err(|_| NativeChannelError::InvalidFrame)?;
        if binding == [0; 32] {
            return Err(NativeChannelError::InvalidBinding);
        }
        let len = length(&header[40..44])?;
        if len > input_limit {
            return Err(NativeChannelError::InputLimit);
        }
        let mut input = vec![0; len];
        read_exact(stream, &mut input).await?;
        require_eof(stream).await?;
        Ok(NativeWorkerRequest { binding, input })
    })
    .await
    .unwrap_or(Err(NativeChannelError::Deadline))
}

/// Guest half, one response only. Write separate output fields with exact
/// lengths, then half-close; the supervisor refuses truncation or extra data.
/// Do not expose payload in process logs.
pub async fn write_native_worker_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    binding: [u8; 32],
    response: &NativeWorkerResponse,
    output_limit: usize,
    deadline: Duration,
) -> Result<(), NativeChannelError> {
    validate(&binding, 1, output_limit)?;
    valid_deadline(deadline)?;
    if response.stdout.len() > output_limit || response.stderr.len() > output_limit {
        return Err(NativeChannelError::OutputLimit);
    }
    tokio::time::timeout(deadline, async {
        write_all(stream, RESPONSE_MAGIC).await?;
        write_all(stream, &binding).await?;
        write_all(stream, &[response.exit_code]).await?;
        write_all(stream, &(response.stdout.len() as u32).to_be_bytes()).await?;
        write_all(stream, &(response.stderr.len() as u32).to_be_bytes()).await?;
        write_all(stream, &response.stdout).await?;
        write_all(stream, &response.stderr).await?;
        stream.shutdown().await.map_err(|_| NativeChannelError::Io)
    })
    .await
    .unwrap_or(Err(NativeChannelError::Deadline))
}

async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    binding: [u8; 32],
    output_limit: usize,
) -> Result<NativeWorkerResponse, NativeChannelError> {
    let mut header = [0_u8; 49];
    read_exact(stream, &mut header).await?;
    if &header[..8] != RESPONSE_MAGIC {
        return Err(NativeChannelError::InvalidFrame);
    }
    if header[8..40] != binding {
        return Err(NativeChannelError::WrongBinding);
    }
    let stdout_len = length(&header[41..45])?;
    let stderr_len = length(&header[45..49])?;
    if stdout_len > output_limit || stderr_len > output_limit {
        return Err(NativeChannelError::OutputLimit);
    }
    let mut stdout = vec![0; stdout_len];
    let mut stderr = vec![0; stderr_len];
    read_exact(stream, &mut stdout).await?;
    read_exact(stream, &mut stderr).await?;
    require_eof(stream).await?;
    Ok(NativeWorkerResponse {
        exit_code: header[40],
        stdout,
        stderr,
    })
}

fn length(bytes: &[u8]) -> Result<usize, NativeChannelError> {
    let bytes: [u8; 4] = bytes
        .try_into()
        .map_err(|_| NativeChannelError::InvalidFrame)?;
    usize::try_from(u32::from_be_bytes(bytes)).map_err(|_| NativeChannelError::InvalidFrame)
}

async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    bytes: &mut [u8],
) -> Result<(), NativeChannelError> {
    stream.read_exact(bytes).await.map(|_| ()).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            NativeChannelError::Truncated
        } else {
            NativeChannelError::Io
        }
    })
}

async fn write_all<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> Result<(), NativeChannelError> {
    stream
        .write_all(bytes)
        .await
        .map_err(|_| NativeChannelError::Io)
}

async fn require_eof<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(), NativeChannelError> {
    let mut extra = [0_u8; 1];
    match stream
        .read(&mut extra)
        .await
        .map_err(|_| NativeChannelError::Io)?
    {
        0 => Ok(()),
        _ => Err(NativeChannelError::Trailing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn native_send_window_expires_before_overall_response_deadline() {
        let (host, _held_unread_guest) = tokio::io::duplex(16);
        let input = vec![b'x'; 4096];
        let result = exchange_native_worker_with_send_window(
            host,
            [1; 32],
            &input,
            4096,
            4096,
            Duration::from_millis(10),
            Duration::from_secs(2),
            Cancellation::default(),
        )
        .await;
        assert!(matches!(result, Err(NativeChannelError::Deadline)));
    }

    use tokio::io::duplex;

    const BINDING: [u8; 32] = [7; 32];
    const DEADLINE: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn native_channel_round_trip_preserves_binary_and_separate_fields() {
        let (client, mut guest) = duplex(16);
        let guest_task = tokio::spawn(async move {
            let request = read_native_worker_request(&mut guest, 4096, DEADLINE)
                .await
                .unwrap();
            assert_eq!(request.input, b"input\0\n");
            write_native_worker_response(
                &mut guest,
                request.binding,
                &NativeWorkerResponse {
                    exit_code: 7,
                    stdout: vec![0, 1, 2],
                    stderr: b"diagnostic\n".to_vec(),
                },
                4096,
                DEADLINE,
            )
            .await
            .unwrap();
        });
        let result = exchange_native_worker(
            client,
            BINDING,
            b"input\0\n",
            4096,
            4096,
            DEADLINE,
            Cancellation::default(),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(result.exit_code, 7);
        assert_eq!(result.stdout, [0, 1, 2]);
        assert_eq!(result.stderr, b"diagnostic\n");
        guest_task.await.unwrap();
    }

    async fn synthetic_response(
        bytes: Vec<u8>,
    ) -> Result<NativeWorkerResponse, NativeChannelError> {
        let (client, mut guest) = duplex(128);
        let task = tokio::spawn(async move {
            read_native_worker_request(&mut guest, 10, DEADLINE)
                .await
                .ok()
                .unwrap();
            guest.write_all(&bytes).await.unwrap();
            guest.shutdown().await.unwrap();
        });
        let result = exchange_native_worker(
            client,
            BINDING,
            b"req",
            10,
            10,
            DEADLINE,
            Cancellation::default(),
        )
        .await;
        task.await.unwrap();
        result
    }

    fn response_header(binding: [u8; 32], out: u32, err: u32) -> Vec<u8> {
        let mut bytes = RESPONSE_MAGIC.to_vec();
        bytes.extend(binding);
        bytes.push(0);
        bytes.extend(out.to_be_bytes());
        bytes.extend(err.to_be_bytes());
        bytes
    }

    #[tokio::test]
    async fn native_channel_rejects_wrong_binding_excess_truncation_and_trailing() {
        assert!(matches!(
            synthetic_response(response_header([8; 32], 0, 0)).await,
            Err(NativeChannelError::WrongBinding)
        ));
        assert!(matches!(
            synthetic_response(response_header(BINDING, u32::MAX, 0)).await,
            Err(NativeChannelError::OutputLimit)
        ));
        assert!(matches!(
            synthetic_response(response_header(BINDING, 0, 11)).await,
            Err(NativeChannelError::OutputLimit)
        ));
        assert!(matches!(
            synthetic_response(response_header(BINDING, 1, 0)).await,
            Err(NativeChannelError::Truncated)
        ));
        let mut trailing = response_header(BINDING, 0, 0);
        trailing.push(1);
        assert!(matches!(
            synthetic_response(trailing).await,
            Err(NativeChannelError::Trailing)
        ));
    }

    #[tokio::test]
    async fn native_channel_rejects_bad_request_before_allocating_or_accepting() {
        let (mut host, mut guest) = duplex(128);
        let mut header = REQUEST_MAGIC.to_vec();
        header.extend(BINDING);
        header.extend(u32::MAX.to_be_bytes());
        host.write_all(&header).await.unwrap();
        host.shutdown().await.unwrap();
        assert!(matches!(
            read_native_worker_request(&mut guest, 10, DEADLINE).await,
            Err(NativeChannelError::InputLimit)
        ));
    }

    #[tokio::test]
    async fn native_channel_deadline_cancellation_and_input_limit_fail_closed() {
        let (host, _guest) = duplex(16);
        assert!(matches!(
            exchange_native_worker(
                host,
                BINDING,
                b"req",
                10,
                10,
                Duration::from_millis(50),
                Cancellation::default()
            )
            .await,
            Err(NativeChannelError::Deadline)
        ));
        let (host, _guest) = duplex(16);
        let cancel = Cancellation::default();
        cancel.cancel();
        assert!(matches!(
            exchange_native_worker(host, BINDING, b"req", 10, 10, DEADLINE, cancel).await,
            Err(NativeChannelError::Cancelled)
        ));
        let (host, _guest) = duplex(16);
        assert!(matches!(
            exchange_native_worker(
                host,
                BINDING,
                b"req",
                2,
                10,
                DEADLINE,
                Cancellation::default()
            )
            .await,
            Err(NativeChannelError::InputLimit)
        ));
    }
}

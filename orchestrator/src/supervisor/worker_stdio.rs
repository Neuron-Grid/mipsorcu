//! In-memory stdio for an already bound, non-TTY worker container.

use reqwest::{
    Client, StatusCode, Upgraded,
    header::{CONNECTION, CONTENT_TYPE, UPGRADE},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};

use super::{DOCKER_TIMEOUT, SupervisorError, validate_container_id};

pub(super) async fn attach(
    client: &Client,
    container_id: &str,
) -> Result<Upgraded, SupervisorError> {
    validate_container_id(container_id)?;
    let url = format!(
        "http://localhost/containers/{container_id}/attach?stream=true&stdin=true&stdout=true&stderr=true&logs=false"
    );
    tokio::time::timeout(DOCKER_TIMEOUT, async {
        let response = client
            .post(url)
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "tcp")
            .send()
            .await
            .map_err(|_| SupervisorError::DockerUnavailable)?;
        if response.status() != StatusCode::SWITCHING_PROTOCOLS
            || response.headers().get(CONTENT_TYPE).is_none_or(|value| {
                value.as_bytes() != b"application/vnd.docker.multiplexed-stream"
            })
            || response
                .headers()
                .get(UPGRADE)
                .is_none_or(|value| !value.as_bytes().eq_ignore_ascii_case(b"tcp"))
        {
            return Err(SupervisorError::DockerResponse);
        }
        response
            .upgrade()
            .await
            .map_err(|_| SupervisorError::DockerUnavailable)
    })
    .await
    .map_err(|_| SupervisorError::DockerTimeout)?
}

/// The caller must enforce its deadline and independently prove worker stop
/// before consuming the output. Dropping this future closes both stream halves.
pub(super) async fn exchange(
    io: impl AsyncRead + AsyncWrite + Unpin,
    input: &[u8],
    byte_limit: usize,
) -> Result<Vec<u8>, SupervisorError> {
    if input.len() > byte_limit {
        return Err(SupervisorError::InvalidConfiguration);
    }

    let (reader, mut writer) = split(io);
    let send = async {
        writer.write_all(input).await?;
        writer.shutdown().await
    };
    // A worker may emit output before reading stdin. Drain both streams
    // while writing, then half-close so a CLI reading to EOF can proceed.
    let (_, stdout) = tokio::try_join!(
        async { send.await.map_err(|_| SupervisorError::DockerUnavailable) },
        read_output(reader, byte_limit),
    )?;
    Ok(stdout)
}

async fn read_output(
    mut reader: impl AsyncRead + Unpin,
    mut remaining: usize,
) -> Result<Vec<u8>, SupervisorError> {
    let mut stdout = Vec::new();
    let mut discarded = [0; 1024];
    let mut header = [0; 8];
    loop {
        if reader.read(&mut header[..1]).await.map_err(read_error)? == 0 {
            return Ok(stdout);
        }
        reader
            .read_exact(&mut header[1..])
            .await
            .map_err(read_error)?;
        let [stream, 0, 0, 0, a, b, c, d] = header else {
            return Err(SupervisorError::OutputInvalid);
        };
        let length = usize::try_from(u32::from_be_bytes([a, b, c, d]))
            .map_err(|_| SupervisorError::OutputInvalid)?;
        remaining = remaining
            .checked_sub(header.len())
            .and_then(|remaining| remaining.checked_sub(length))
            .ok_or(SupervisorError::OutputInvalid)?;

        match stream {
            1 => {
                let start = stdout.len();
                stdout.resize(start + length, 0);
                reader
                    .read_exact(&mut stdout[start..])
                    .await
                    .map_err(read_error)?;
            }
            2 => {
                let mut unread = length;
                while unread > 0 {
                    let chunk = unread.min(discarded.len());
                    reader
                        .read_exact(&mut discarded[..chunk])
                        .await
                        .map_err(read_error)?;
                    unread -= chunk;
                }
            }
            // This endpoint never echoes stdin. A daemon error frame must also
            // fail the operation without exposing its body.
            _ => return Err(SupervisorError::OutputInvalid),
        }
    }
}

fn read_error(error: std::io::Error) -> SupervisorError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        SupervisorError::OutputInvalid
    } else {
        SupervisorError::DockerUnavailable
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        time::timeout,
    };

    use super::{SupervisorError, exchange};

    #[tokio::test]
    async fn drains_both_streams_and_delivers_eof_without_blocking_stdout() {
        let (client, mut worker) = duplex(4);
        let worker = async {
            worker.write_all(b"\x02\0\0\0\0\0\0\x03err").await.unwrap();
            let mut input = Vec::new();
            worker.read_to_end(&mut input).await.unwrap();
            assert_eq!(input, b"private input");
            worker.write_all(b"\x01\0\0\0\0\0\0\x02ok").await.unwrap();
            worker.shutdown().await.unwrap();
        };
        let (output, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(exchange(client, b"private input", 32), worker)
        })
        .await
        .expect("stdin and stdout must make progress independently");
        assert_eq!(output.unwrap(), b"ok");
    }

    #[tokio::test]
    async fn rejects_truncated_oversize_and_daemon_error_frames() {
        let invalid_streams: &[&[u8]] = &[
            b"\x01\0",
            b"\x01\0\0\0\0\0\0\x02x",
            b"\x02\0\0\0\xff\xff\xff\xff",
            b"\x02\0\0\0\0\0\0\x04junk\x01\0\0\0\0\0\0\x01x",
            b"\x01\x01\0\0\0\0\0\0",
            b"\x03\0\0\0\0\0\0\x05error",
        ];
        for stream in invalid_streams {
            let (client, mut worker) = duplex(32);
            worker.write_all(stream).await.unwrap();
            worker.shutdown().await.unwrap();
            assert_eq!(
                exchange(client, b"", 20).await,
                Err(SupervisorError::OutputInvalid)
            );
        }
    }
}

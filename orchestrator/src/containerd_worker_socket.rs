//! One fresh host-side Unix listener for a worker's private I/O channel.
//!
//! The filesystem socket identity and the kernel's reported peer credentials
//! are diagnostic evidence, not authorization. A caller must still correlate
//! the peer's live process identity/PID namespace/cgroup with the independently
//! held native task and lease before calling the framed exchange.

use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::net::{UnixListener, UnixStream};
use uuid::Uuid;

use crate::{
    agent::Cancellation,
    containerd_channel::{
        NativeChannelError, NativeWorkerResponse, exchange_native_worker_with_send_window,
    },
    containerd_worker_peer::{NativePeerError, NativePreconnectPeerPin},
};

const MAX_PATH_BYTES: usize = 107;
const MAX_ACCEPT_DEADLINE: Duration = Duration::from_secs(20 * 60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeSocketError {
    InvalidConfiguration,
    IdentityMismatch,
    AlreadyDispatched,
    Io,
    Deadline,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativePeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// No authority to disclose data or issue a stop receipt. The stream is the
/// actual accepted connection, not a second connection to a pathname.
struct NativeWorkerConnection {
    stream: UnixStream,
    credentials: NativePeerCredentials,
}

#[cfg(test)]
impl NativeWorkerConnection {
    /// Raw transport only. The caller must establish independent live peer
    /// proof before it can send any data; this does not do that validation.
    pub fn into_raw_stream(self) -> UnixStream {
        self.stream
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePinnedExchangeError {
    Socket(NativeSocketError),
    Peer(NativePeerError),
    Channel(NativeChannelError),
    Authorization,
}

/// Data for one authorized exchange. The caller remains responsible for
/// the independently verified guest gate, live lease and target binding.
pub struct NativeExchangeRequest<'a> {
    pub binding: [u8; 32],
    pub input: &'a [u8],
    pub input_limit: usize,
    pub output_limit: usize,
    pub deadline: Duration,
    pub cancellation: Cancellation,
}

/// Owned single-operation socket whose private parent and inode are pinned.
/// Drop closes the listener but does not unlink the path. Explicit cleanup
/// verifies the exact identity, never removes a replacement.
pub struct NativeWorkerListener {
    bound: Option<rustix::fd::OwnedFd>,
    listener: Option<UnixListener>,
    listening_pin: Option<Uuid>,
    path: PathBuf,
    uid: u32,
    parent_identity: (u64, u64),
    socket_identity: (u64, u64),
    accept_attempted: bool,
}

impl NativeWorkerListener {
    /// Create only a new socket in an existing operator-controlled parent.
    /// The caller must authorize the operation and control the private parent.
    /// No arbitrary filename is accepted.
    pub fn bind(parent: &Path, operation_id: Uuid) -> Result<Self, NativeSocketError> {
        let uid = crate::supervisor_lock::current_uid().map_err(|_| NativeSocketError::Io)?;
        if uid == 0 || operation_id.is_nil() {
            return Err(NativeSocketError::InvalidConfiguration);
        }
        let parent_meta = private_parent(parent, uid)?;
        let path = parent.join(format!("worker-{operation_id}.sock"));
        if path.as_os_str().as_encoded_bytes().len() > MAX_PATH_BYTES {
            return Err(NativeSocketError::InvalidConfiguration);
        }
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(NativeSocketError::IdentityMismatch),
        }
        // Bind never unlinks an existing path. The operator-owned 0700
        // directory is the trust boundary for this path-based Unix operation.
        let addr = rustix::net::SocketAddrUnix::new(&path)
            .map_err(|_| NativeSocketError::InvalidConfiguration)?;
        let fd = rustix::net::socket_with(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC | rustix::net::SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| NativeSocketError::Io)?;
        // Deliberately bind without listen. No connection can queue until
        // the exact wrapper process has been captured and its pidfd held.
        rustix::net::bind(&fd, &addr).map_err(|_| NativeSocketError::Io)?;
        let created = fs::symlink_metadata(&path).map_err(|_| NativeSocketError::Io)?;
        if !created.file_type().is_socket() || created.uid() != uid || created.nlink() != 1 {
            return Err(NativeSocketError::IdentityMismatch);
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|_| NativeSocketError::Io)?;
        let bound = Self {
            bound: Some(fd),
            listener: None,
            listening_pin: None,
            path,
            uid,
            parent_identity: (parent_meta.dev(), parent_meta.ino()),
            socket_identity: (created.dev(), created.ino()),
            accept_attempted: false,
        };
        bound.verify()?;
        Ok(bound)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bind the filesystem identity into an operator's durable recipe.
    /// This is not a peer identity or connection authorization.
    pub fn identity_digest(&self) -> Result<[u8; 32], NativeSocketError> {
        use sha3::{Digest, Sha3_256};
        self.verify()?;
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:native-worker-socket:v1:");
        let path = self.path.as_os_str().as_encoded_bytes();
        hash.update((path.len() as u64).to_be_bytes());
        hash.update(path);
        for field in [
            self.parent_identity.0,
            self.parent_identity.1,
            self.socket_identity.0,
            self.socket_identity.1,
            u64::from(self.uid),
        ] {
            hash.update(field.to_be_bytes());
        }
        Ok(hash.finalize().into())
    }

    pub fn verify_bound_only(&self) -> Result<(), NativeSocketError> {
        self.verify()?;
        if self.bound.is_none()
            || self.listener.is_some()
            || self.listening_pin.is_some()
            || self.accept_attempted
        {
            return Err(NativeSocketError::AlreadyDispatched);
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), NativeSocketError> {
        let parent = private_parent(
            self.path
                .parent()
                .ok_or(NativeSocketError::InvalidConfiguration)?,
            self.uid,
        )?;
        let socket =
            fs::symlink_metadata(&self.path).map_err(|_| NativeSocketError::IdentityMismatch)?;
        if (parent.dev(), parent.ino()) != self.parent_identity
            || (socket.dev(), socket.ino()) != self.socket_identity
            || !socket.file_type().is_socket()
            || socket.uid() != self.uid
            || socket.nlink() != 1
            || socket.mode() & 0o7777 != 0o600
        {
            return Err(NativeSocketError::IdentityMismatch);
        }
        Ok(())
    }

    /// Enable listening only after the expected wrapper was captured before
    /// gate release. A queued connection predating PID pinning is forbidden.
    /// The supervisor must release the independently verified gate only after
    /// this method succeeds.
    pub fn listen_pinned(
        &mut self,
        pin: &NativePreconnectPeerPin,
    ) -> Result<(), NativePinnedExchangeError> {
        pin.verify_live_before_listen()
            .map_err(NativePinnedExchangeError::Peer)?;
        self.listen_once(pin.pin_id())
            .map_err(NativePinnedExchangeError::Socket)
    }

    fn listen_once(&mut self, pin_id: Uuid) -> Result<(), NativeSocketError> {
        if self.listening_pin.is_some() || self.accept_attempted {
            return Err(NativeSocketError::AlreadyDispatched);
        }
        self.verify()?;
        let fd = self
            .bound
            .take()
            .ok_or(NativeSocketError::AlreadyDispatched)?;
        // Mark before the potentially ambiguous call; never attempt again.
        self.listening_pin = Some(pin_id);
        rustix::net::listen(&fd, 1).map_err(|_| NativeSocketError::Io)?;
        let listener = std::os::unix::net::UnixListener::from(fd);
        self.listener = Some(UnixListener::from_std(listener).map_err(|_| NativeSocketError::Io)?);
        self.verify()
    }

    /// Accept only once, even if the attempt times out or is cancelled. The
    /// returned peer is NOT verified. The caller must independently check
    /// exact live task membership and operation before sending any bytes.
    async fn accept_one(
        &mut self,
        deadline: Duration,
        cancellation: Cancellation,
    ) -> Result<NativeWorkerConnection, NativeSocketError> {
        if self.accept_attempted {
            return Err(NativeSocketError::AlreadyDispatched);
        }
        if deadline.is_zero() || deadline > MAX_ACCEPT_DEADLINE {
            return Err(NativeSocketError::InvalidConfiguration);
        }
        self.verify()?;
        self.accept_attempted = true;
        let listener = self
            .listener
            .take()
            .ok_or(NativeSocketError::AlreadyDispatched)?;
        let cancelled = async {
            loop {
                if cancellation.cancelled() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        };
        let result = tokio::select! {
            biased;
            _ = cancelled => Err(NativeSocketError::Cancelled),
            result = tokio::time::timeout(deadline, listener.accept()) => match result {
                Ok(Ok((stream, _))) => Ok(stream),
                Ok(Err(_)) => Err(NativeSocketError::Io),
                Err(_) => Err(NativeSocketError::Deadline),
            }
        };
        // Close listening even on ambiguous outcomes; never re-accept.
        drop(listener);
        let stream = result?;
        self.verify()?;
        let peer = stream.peer_cred().map_err(|_| NativeSocketError::Io)?;
        let pid = u32::try_from(peer.pid().ok_or(NativeSocketError::IdentityMismatch)?)
            .map_err(|_| NativeSocketError::IdentityMismatch)?;
        if pid == 0 {
            return Err(NativeSocketError::IdentityMismatch);
        }
        Ok(NativeWorkerConnection {
            stream,
            credentials: NativePeerCredentials {
                pid,
                uid: peer.uid(),
                gid: peer.gid(),
            },
        })
    }

    /// Accept once, verify the kernel credentials against the wrapper PID
    /// whose pidfd was held BEFORE the gate was released, and only then
    /// disclose the bounded request on the same accepted stream.
    ///
    /// The calling supervisor must separately prove the guest gate/lease,
    /// independently stop the native task and qualify its OCI configuration.
    /// This primitive never grants launch, retry or stop authority.
    pub async fn exchange_pinned(
        &mut self,
        pin: &NativePreconnectPeerPin,
        request: NativeExchangeRequest<'_>,
    ) -> Result<NativeWorkerResponse, NativePinnedExchangeError> {
        let deadline = request.deadline;
        self.exchange_pinned_with_authorization(pin, request, move || async move {
            Ok(tokio::time::Instant::now() + deadline)
        })
        .await
    }

    /// Exactly one verified peer, then a fresh trusted authorization
    /// callback before the first byte. Recheck the same captured peer once
    /// more after the callback and bound the full send by its lease window.
    pub async fn exchange_pinned_with_authorization<F, Fut>(
        &mut self,
        pin: &NativePreconnectPeerPin,
        request: NativeExchangeRequest<'_>,
        authorize: F,
    ) -> Result<NativeWorkerResponse, NativePinnedExchangeError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<tokio::time::Instant, NativePinnedExchangeError>>,
    {
        if request.deadline.is_zero() || request.deadline > MAX_ACCEPT_DEADLINE {
            return Err(NativePinnedExchangeError::Socket(
                NativeSocketError::InvalidConfiguration,
            ));
        }
        if self.listening_pin != Some(pin.pin_id()) {
            return Err(NativePinnedExchangeError::Peer(
                NativePeerError::IdentityMismatch,
            ));
        }
        pin.verify_live_before_listen()
            .map_err(NativePinnedExchangeError::Peer)?;
        let started = tokio::time::Instant::now();
        let absolute = started + request.deadline;
        let connection = self
            .accept_one(request.deadline, request.cancellation.clone())
            .await
            .map_err(NativePinnedExchangeError::Socket)?;
        self.verify().map_err(NativePinnedExchangeError::Socket)?;
        pin.verify_peer(connection.credentials)
            .map_err(NativePinnedExchangeError::Peer)?;
        if request.cancellation.cancelled() {
            return Err(NativePinnedExchangeError::Authorization);
        }
        let authorized_until = tokio::time::timeout_at(absolute, authorize())
            .await
            .map_err(|_| NativePinnedExchangeError::Authorization)??;
        self.verify().map_err(NativePinnedExchangeError::Socket)?;
        pin.verify_peer(connection.credentials)
            .map_err(NativePinnedExchangeError::Peer)?;
        if request.cancellation.cancelled() {
            return Err(NativePinnedExchangeError::Authorization);
        }
        let send_window = absolute
            .min(authorized_until)
            .saturating_duration_since(tokio::time::Instant::now());
        if send_window.is_zero() {
            return Err(NativePinnedExchangeError::Authorization);
        }
        let remaining = request
            .deadline
            .checked_sub(started.elapsed())
            .filter(|duration| !duration.is_zero())
            .ok_or(NativePinnedExchangeError::Socket(
                NativeSocketError::Deadline,
            ))?;
        exchange_native_worker_with_send_window(
            connection.stream,
            request.binding,
            request.input,
            request.input_limit,
            request.output_limit,
            send_window.min(remaining),
            remaining,
            request.cancellation,
        )
        .await
        .map_err(NativePinnedExchangeError::Channel)
    }

    /// Only remove the socket created by this operation. The caller must
    /// separately stop/verify the task and relay; removing a socket neither
    /// kills the guest nor proves that all references are closed.
    pub fn remove(mut self) -> Result<(), NativeSocketError> {
        drop(self.bound.take());
        drop(self.listener.take());
        self.verify()?;
        fs::remove_file(&self.path).map_err(|_| NativeSocketError::Io)?;
        let parent = private_parent(
            self.path
                .parent()
                .ok_or(NativeSocketError::InvalidConfiguration)?,
            self.uid,
        )?;
        if (parent.dev(), parent.ino()) != self.parent_identity {
            return Err(NativeSocketError::IdentityMismatch);
        }
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(NativeSocketError::IdentityMismatch),
        }
    }
}

fn private_parent(path: &Path, uid: u32) -> Result<fs::Metadata, NativeSocketError> {
    if !path.is_absolute() || fs::canonicalize(path).map_err(|_| NativeSocketError::Io)? != path {
        return Err(NativeSocketError::IdentityMismatch);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| NativeSocketError::Io)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(NativeSocketError::IdentityMismatch);
    }
    Ok(metadata)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new() -> Self {
            // Keep the Unix address shorter than sockaddr_un.sun_path.
            let p = PathBuf::from(format!("/tmp/mipsio-{}", Uuid::new_v4().simple()));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn native_worker_socket_rejects_wrong_parent_mode_or_symlink() {
        let root = TempRoot::new();
        let uid = crate::supervisor_lock::current_uid().unwrap();
        assert!(private_parent(&root.0, uid).is_ok());
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            private_parent(&root.0, uid),
            Err(NativeSocketError::IdentityMismatch)
        ));
        fs::set_permissions(&root.0, fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.0.join("loop");
        std::os::unix::fs::symlink(&root.0, &link).unwrap();
        assert!(matches!(
            private_parent(&link, uid),
            Err(NativeSocketError::IdentityMismatch)
        ));
    }

    #[tokio::test]
    #[ignore = "requires Unix socket capability in a disposable Linux test environment"]
    async fn native_worker_socket_roundtrip_one_accept_only_and_exact_cleanup() {
        let root = TempRoot::new();
        let id = Uuid::new_v4();
        let mut socket = NativeWorkerListener::bind(&root.0, id).unwrap();
        let path = socket.path().to_owned();
        assert!(socket.verify().is_ok());
        assert!(matches!(
            NativeWorkerListener::bind(&root.0, id),
            Err(NativeSocketError::IdentityMismatch)
        ));
        assert!(UnixStream::connect(&path).await.is_err());
        socket.listen_once(Uuid::new_v4()).unwrap();
        let client = UnixStream::connect(&path).await.unwrap();
        let accepted = socket
            .accept_one(Duration::from_secs(2), Cancellation::default())
            .await
            .unwrap();
        assert_eq!(accepted.credentials.pid, std::process::id());
        assert_eq!(
            accepted.credentials.uid,
            crate::supervisor_lock::current_uid().unwrap()
        );
        assert!(matches!(
            socket
                .accept_one(Duration::from_secs(2), Cancellation::default())
                .await,
            Err(NativeSocketError::AlreadyDispatched)
        ));
        assert!(UnixStream::connect(&path).await.is_err());
        drop(client);
        drop(accepted);
        socket.remove().unwrap();
        assert!(!path.exists());
    }

    #[tokio::test]
    #[ignore = "requires Unix socket capability in a disposable Linux test environment"]
    async fn native_worker_socket_fixed_frame_and_local_child_roundtrip() {
        use crate::containerd_channel::{
            NativeWorkerResponse, exchange_native_worker, read_native_worker_request,
            write_native_worker_response,
        };
        use crate::containerd_stream::observe_native_cli_pipes;
        use std::process::Stdio;

        let root = TempRoot::new();
        let mut listener = NativeWorkerListener::bind(&root.0, Uuid::new_v4()).unwrap();
        let path = listener.path().to_owned();
        assert!(UnixStream::connect(&path).await.is_err());
        listener.listen_once(Uuid::new_v4()).unwrap();
        let deadline = Duration::from_secs(2);
        let binding = [9; 32];
        // Same-process synthetic peer and a fixed trusted local child.
        // This demonstrates socket/framing/pipe semantics, NOT native peer
        // authentication, container isolation, or real provider execution.
        let guest = tokio::spawn(async move {
            let mut stream = UnixStream::connect(path).await.unwrap();
            let request = read_native_worker_request(&mut stream, 4096, deadline)
                .await
                .ok()
                .unwrap();
            let (send, receive) = tokio::sync::oneshot::channel();
            send.send(request.input).unwrap();
            let child = tokio::process::Command::new("/bin/sh")
                .args(["-ec", "/bin/cat; printf 'fixed stderr' >&2"])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let output = observe_native_cli_pipes(
                child,
                receive,
                4096,
                4096,
                deadline,
                Cancellation::default(),
            )
            .await
            .ok()
            .unwrap();
            let response = NativeWorkerResponse {
                exit_code: u8::try_from(output.exit_code).unwrap(),
                stdout: output.stdout,
                stderr: output.stderr,
            };
            write_native_worker_response(&mut stream, request.binding, &response, 4096, deadline)
                .await
                .unwrap();
        });
        let connection = listener
            .accept_one(deadline, Cancellation::default())
            .await
            .unwrap();
        assert_eq!(connection.credentials.pid, std::process::id());
        let frame = b"fixed input\0\n";
        let output = exchange_native_worker(
            connection.into_raw_stream(),
            binding,
            frame,
            4096,
            4096,
            deadline,
            Cancellation::default(),
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(output.exit_code, 0);
        assert_eq!(output.stdout, frame);
        assert_eq!(output.stderr, b"fixed stderr");
        guest.await.unwrap();
        listener.remove().unwrap();
    }

    #[tokio::test]
    #[ignore = "requires Unix socket capability in a disposable Linux test environment"]
    async fn native_worker_socket_replacement_is_not_removed() {
        let root = TempRoot::new();
        let socket = NativeWorkerListener::bind(&root.0, Uuid::new_v4()).unwrap();
        let path = socket.path().to_owned();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        assert!(matches!(
            socket.remove(),
            Err(NativeSocketError::IdentityMismatch)
        ));
        assert_eq!(fs::read(path).unwrap(), b"replacement");
    }
}

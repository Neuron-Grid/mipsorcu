//! Narrow provider CONNECT gateway for a future network-none inference
//! container. The trusted host holds no model credentials in this module.
//! It never terminates TLS, accepts arbitrary URLs, or uses a task's input as
//! an allowlist. The fixed CLI must validate TLS and run without tools.
//! This module alone is not an isolation attestation or a live route issuer.
use crate::{
    agent::{Cancellation, Provider},
    supervisor_lock::GatewayRegistration,
};
use sha3::{Digest, Sha3_256};
use std::{
    collections::BTreeSet,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    task::JoinSet,
    time::{Instant, timeout_at},
};

pub(crate) const WORKER_GATEWAY_SOCKET: &str = "/run/mipsorcu/provider-egress.sock";
const MAX_HEADER: usize = 8192;
const MAX_HEADERS: usize = 16;
const MAX_PENDING: usize = 4;
const MAX_CONNECTIONS: usize = 64;
const MAX_DIRECTION_BYTES: usize = 16 * 1024 * 1024;
const MAX_GATEWAY_RUNTIME: Duration = Duration::from_secs(20 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(3);

/// Exact possible provider endpoints; the operator must explicitly select a
/// nonempty subset for the installed CLI and its authentication route. This
/// is not claimed to be a complete list of native client dependencies.
const CODEX_HOSTS: &[&str] = &["chatgpt.com", "auth.openai.com", "api.openai.com"];
const CLAUDE_HOSTS: &[&str] = &["api.anthropic.com", "claude.ai"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EgressError {
    InvalidPolicy,
    Denied,
    Io,
    Limit,
    Deadline,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProviderEgressPolicy {
    provider: Provider,
    hosts: BTreeSet<String>,
}

impl ProviderEgressPolicy {
    pub fn new(provider: Provider, hosts: &[String]) -> Result<Self, EgressError> {
        let allowed = match provider {
            Provider::Codex => CODEX_HOSTS,
            Provider::Claude => CLAUDE_HOSTS,
            Provider::DeepSeekHarness => return Err(EgressError::InvalidPolicy),
        };
        if hosts.is_empty()
            || hosts.len() > allowed.len()
            || hosts.iter().any(|host| !allowed.contains(&host.as_str()))
        {
            return Err(EgressError::InvalidPolicy);
        }
        let selected: BTreeSet<_> = hosts.iter().cloned().collect();
        if selected.len() != hosts.len() {
            return Err(EgressError::InvalidPolicy);
        }
        Ok(Self {
            provider,
            hosts: selected,
        })
    }

    pub fn provider(&self) -> Provider {
        self.provider
    }

    /// Deterministic digest of the operator-selected exact endpoint set.
    /// This is a policy identity, not evidence of an actual connection.
    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:provider-egress-policy:v1:");
        hash.update(match self.provider {
            Provider::Codex => b"codex".as_slice(),
            Provider::Claude => b"claude".as_slice(),
            Provider::DeepSeekHarness => b"unsupported".as_slice(),
        });
        hash.update((self.hosts.len() as u64).to_be_bytes());
        for host in &self.hosts {
            hash.update((host.len() as u64).to_be_bytes());
            hash.update(host.as_bytes());
        }
        hash.finalize().into()
    }

    /// Only exact CONNECT host:443 authority. No raw HTTP, userinfo, IP
    /// literal, wildcard, encoded hostname, or alternate port is accepted.
    pub fn connect_host<'a>(&self, header: &'a [u8]) -> Result<&'a str, EgressError> {
        if header.len() > MAX_HEADER || !header.ends_with(b"\r\n\r\n") {
            return Err(EgressError::Denied);
        }
        let text = std::str::from_utf8(header).map_err(|_| EgressError::Denied)?;
        let mut lines = text
            .strip_suffix("\r\n\r\n")
            .ok_or(EgressError::Denied)?
            .split("\r\n");
        let first = lines.next().ok_or(EgressError::Denied)?;
        let mut parts = first.split(' ');
        if parts.next() != Some("CONNECT") {
            return Err(EgressError::Denied);
        }
        let authority = parts.next().ok_or(EgressError::Denied)?;
        let version = parts.next().ok_or(EgressError::Denied)?;
        if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
            return Err(EgressError::Denied);
        }
        let host = authority.strip_suffix(":443").ok_or(EgressError::Denied)?;
        if !self.hosts.contains(host) {
            return Err(EgressError::Denied);
        }
        let mut names = BTreeSet::new();
        for line in lines {
            if names.len() >= MAX_HEADERS || !line.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            {
                return Err(EgressError::Denied);
            }
            let (name, value) = line.split_once(':').ok_or(EgressError::Denied)?;
            let name = name.to_ascii_lowercase();
            if !matches!(
                name.as_str(),
                "host" | "user-agent" | "connection" | "proxy-connection"
            ) || !names.insert(name.clone())
            {
                return Err(EgressError::Denied);
            }
            if name == "host" && value.trim_ascii() != authority {
                return Err(EgressError::Denied);
            }
        }
        if version == "HTTP/1.1" && !names.contains("host") {
            return Err(EgressError::Denied);
        }
        Ok(host)
    }
}

/// IPv4-only initial qualification. Reject special-purpose, local and
/// non-unicast ranges, including carrier NAT and reserved ranges. AAAA-only
/// providers are unavailable rather than implicitly extending policy.
fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let denied = matches!(a, 0 | 10 | 127 | 224..=255)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && ((b == 0 && (c == 0 || c == 2)) || b == 168 || (b == 88 && c == 99)))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113);
    !denied
}

/// Pin the actual checked address for connect; never resolve again later via
/// an unchecked hostname. Reject mixed public/private IPv4 answers.
fn select_address(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Result<SocketAddr, EgressError> {
    let mut first = None;
    for (index, address) in addresses.into_iter().enumerate() {
        if index >= 32 || address.port() != 443 {
            return Err(EgressError::Denied);
        }
        if let IpAddr::V4(ip) = address.ip() {
            if !public_ipv4(ip) {
                return Err(EgressError::Denied);
            }
            first.get_or_insert(address);
        }
    }
    first.ok_or(EgressError::Denied)
}

async fn read_header(reader: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, EgressError> {
    let mut header = Vec::new();
    while header.len() < MAX_HEADER {
        let byte = reader.read_u8().await.map_err(|_| EgressError::Io)?;
        header.push(byte);
        if header.ends_with(b"\r\n\r\n") {
            return Ok(header);
        }
    }
    Err(EgressError::Limit)
}

/// Exact per-direction cap; bytes after the cap are never forwarded.
async fn relay_direction(
    reader: &mut (impl AsyncRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    limit: usize,
) -> Result<(), EgressError> {
    let mut remaining = limit;
    let mut buffer = [0u8; 8192];
    while remaining > 0 {
        let maximum = remaining.min(buffer.len());
        let n = reader
            .read(&mut buffer[..maximum])
            .await
            .map_err(|_| EgressError::Io)?;
        if n == 0 {
            writer.shutdown().await.map_err(|_| EgressError::Io)?;
            return Ok(());
        }
        writer
            .write_all(&buffer[..n])
            .await
            .map_err(|_| EgressError::Io)?;
        remaining -= n;
    }
    Err(EgressError::Limit)
}

async fn connect_one(
    mut stream: UnixStream,
    policy: &ProviderEgressPolicy,
    deadline: Instant,
) -> Result<(), EgressError> {
    let header = timeout_at(
        deadline.min(Instant::now() + HEADER_TIMEOUT),
        read_header(&mut stream),
    )
    .await
    .map_err(|_| EgressError::Deadline)??;
    let host = policy.connect_host(&header)?;
    let connect_deadline = deadline.min(Instant::now() + CONNECT_TIMEOUT);
    let addresses = timeout_at(connect_deadline, tokio::net::lookup_host((host, 443)))
        .await
        .map_err(|_| EgressError::Deadline)?
        .map_err(|_| EgressError::Io)?;
    let address = select_address(addresses)?;
    let upstream = timeout_at(connect_deadline, TcpStream::connect(address))
        .await
        .map_err(|_| EgressError::Deadline)?
        .map_err(|_| EgressError::Io)?;
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|_| EgressError::Io)?;
    let (mut incoming, mut outgoing) = stream.into_split();
    let (mut upstream_in, mut upstream_out) = upstream.into_split();
    timeout_at(deadline, async {
        tokio::try_join!(
            relay_direction(&mut incoming, &mut upstream_out, MAX_DIRECTION_BYTES),
            relay_direction(&mut upstream_in, &mut outgoing, MAX_DIRECTION_BYTES),
        )?;
        Ok(())
    })
    .await
    .map_err(|_| EgressError::Deadline)?
}

/// A bound, immutable socket identity in one trusted operator directory.
/// It is evidence of the gateway's own listener, not evidence that a worker
/// is isolated or that native provider authentication succeeds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewaySocketIdentity {
    path: PathBuf,
    parent_device: u64,
    parent_inode: u64,
    socket_device: u64,
    socket_inode: u64,
}

pub(crate) fn private_parent(path: &Path) -> Result<fs::Metadata, EgressError> {
    if !path.is_absolute() || fs::canonicalize(path).map_err(|_| EgressError::Io)? != path {
        return Err(EgressError::InvalidPolicy);
    }
    let uid = crate::supervisor_lock::current_uid().map_err(|_| EgressError::Io)?;
    let ancestors = crate::provider_task_input::operator_ancestor_identities(path, uid)
        .map_err(|_| EgressError::InvalidPolicy)?;
    crate::provider_task_input::verify_operator_filesystem(path)
        .map_err(|_| EgressError::InvalidPolicy)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| EgressError::Io)?;
    let after = fs::symlink_metadata(path).map_err(|_| EgressError::Io)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.mode() & 0o7777 != 0o700
        || metadata.uid() != uid
        || !after.is_dir()
        || (
            metadata.dev(),
            metadata.ino(),
            metadata.uid(),
            metadata.mode(),
        ) != (after.dev(), after.ino(), after.uid(), after.mode())
        || crate::provider_task_input::operator_ancestor_identities(path, uid)
            .map_err(|_| EgressError::InvalidPolicy)?
            != ancestors
        || fs::canonicalize(path).map_err(|_| EgressError::Io)? != path
    {
        return Err(EgressError::InvalidPolicy);
    }
    crate::provider_task_input::verify_operator_filesystem(path)
        .map_err(|_| EgressError::InvalidPolicy)?;
    Ok(metadata)
}

impl GatewaySocketIdentity {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:gateway-socket:v1:");
        hash.update(self.path.as_os_str().as_encoded_bytes());
        for value in [
            self.parent_device,
            self.parent_inode,
            self.socket_device,
            self.socket_inode,
        ] {
            hash.update(value.to_be_bytes());
        }
        hash.finalize().into()
    }

    fn verify_removed(&self) -> Result<(), EgressError> {
        let parent = private_parent(self.path.parent().ok_or(EgressError::InvalidPolicy)?)?;
        if (parent.dev(), parent.ino()) != (self.parent_device, self.parent_inode) {
            return Err(EgressError::InvalidPolicy);
        }
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(EgressError::InvalidPolicy),
        }
    }

    pub fn verify(&self) -> Result<(), EgressError> {
        let parent = private_parent(self.path.parent().ok_or(EgressError::InvalidPolicy)?)?;
        let socket = fs::symlink_metadata(&self.path).map_err(|_| EgressError::Io)?;
        let uid = crate::supervisor_lock::current_uid().map_err(|_| EgressError::Io)?;
        if (parent.dev(), parent.ino()) != (self.parent_device, self.parent_inode)
            || (socket.dev(), socket.ino()) != (self.socket_device, self.socket_inode)
            || !socket.file_type().is_socket()
            || socket.mode() & 0o7777 != 0o600
            || socket.uid() != uid
        {
            return Err(EgressError::InvalidPolicy);
        }
        Ok(())
    }
}

/// A live host gateway created for one operation. Drop only cancels it; the
/// caller must explicitly await stop before treating cleanup as established.
/// A leaked or replaced socket is never silently removed/reused.
pub struct GatewayHandle {
    identity: GatewaySocketIdentity,
    provider: Provider,
    cancellation: Cancellation,
    task: Option<tokio::task::JoinHandle<GatewayRunObservation>>,
}

/// Joined gateway outcome and a deliberately coarse local observation.
/// An accepted Unix connection may fail before any upstream transmission;
/// this does not measure provider requests, tokens, billing or success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GatewayRunObservation {
    outcome: Result<(), EgressError>,
    accepted_connection: bool,
}

impl GatewayHandle {
    pub fn start(
        parent: &Path,
        operation_id: uuid::Uuid,
        policy: ProviderEgressPolicy,
        runtime: Duration,
    ) -> Result<Self, EgressError> {
        if operation_id.is_nil() || runtime.is_zero() || runtime > MAX_GATEWAY_RUNTIME {
            return Err(EgressError::InvalidPolicy);
        }
        let executor = tokio::runtime::Handle::try_current().map_err(|_| EgressError::Io)?;
        let parent_metadata = private_parent(parent)?;
        let path = parent.join(format!("egress-{operation_id}.sock"));
        // Linux sockaddr_un has a short bounded pathname. Never truncate,
        // use abstract sockets, or refer to an untrusted parent directory.
        if path.as_os_str().as_encoded_bytes().len() >= 108 {
            return Err(EgressError::InvalidPolicy);
        }
        match fs::symlink_metadata(&path) {
            Ok(_) => return Err(EgressError::InvalidPolicy),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(EgressError::Io),
        }
        // The private parent blocks outside access even during chmod.
        let listener = UnixListener::bind(&path).map_err(|_| EgressError::Io)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|_| EgressError::Io)?;
        let socket_metadata = fs::symlink_metadata(&path).map_err(|_| EgressError::Io)?;
        let identity = GatewaySocketIdentity {
            path,
            parent_device: parent_metadata.dev(),
            parent_inode: parent_metadata.ino(),
            socket_device: socket_metadata.dev(),
            socket_inode: socket_metadata.ino(),
        };
        identity.verify()?;
        let cancellation = Cancellation::default();
        let provider = policy.provider();
        let task = executor.spawn(serve_provider_gateway_observed(
            listener,
            policy,
            runtime,
            cancellation.clone(),
        ));
        Ok(Self {
            identity,
            provider,
            cancellation,
            task: Some(task),
        })
    }

    pub fn provider(&self) -> Provider {
        self.provider
    }
    pub fn identity(&self) -> &GatewaySocketIdentity {
        &self.identity
    }
    pub fn verify_live(&self) -> Result<(), EgressError> {
        self.identity.verify()?;
        if self.cancellation.cancelled() || self.task.as_ref().is_none_or(|task| task.is_finished())
        {
            return Err(EgressError::Io);
        }
        Ok(())
    }

    /// Returns the observed gateway outcome only after every bounded
    /// connection and its owner have joined. An error may prove that the
    /// gateway exited, but is never a successful inference result.
    pub async fn stop(self) -> Result<Result<(), EgressError>, EgressError> {
        self.stop_observed()
            .await
            .map(|observation| observation.outcome)
    }

    async fn stop_observed(mut self) -> Result<GatewayRunObservation, EgressError> {
        self.cancellation.cancel();
        let task = self.task.take().ok_or(EgressError::Io)?;
        let result = task.await.map_err(|_| EgressError::Io)?;
        self.identity.verify()?;
        fs::remove_file(self.identity.path()).map_err(|_| EgressError::Io)?;
        self.identity.verify_removed()?;
        Ok(result)
    }
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

/// These values can be issued only by the trusted registration + actual
/// gateway lifecycle. A process report or a socket filename is not proof.
pub(crate) struct GatewayStartedProof {
    registration: GatewayRegistration,
    socket: GatewaySocketIdentity,
}
impl GatewayStartedProof {
    pub(crate) fn registration(&self) -> GatewayRegistration {
        self.registration
    }
    pub(crate) fn socket_digest(&self) -> [u8; 32] {
        self.socket.digest()
    }
    pub(crate) fn verify_identity(&self) -> Result<(), EgressError> {
        self.socket.verify()
    }
}

pub(crate) struct GatewayStoppedProof {
    registration: GatewayRegistration,
    socket: GatewaySocketIdentity,
    observation: GatewayRunObservation,
}
impl GatewayStoppedProof {
    pub(crate) fn registration(&self) -> GatewayRegistration {
        self.registration
    }
    pub(crate) fn socket_digest(&self) -> [u8; 32] {
        self.socket.digest()
    }
    pub(crate) fn verify_removed(&self) -> Result<(), EgressError> {
        self.socket.verify_removed()
    }
    pub(crate) fn normal_shutdown(&self) -> bool {
        self.observation.outcome == Err(EgressError::Cancelled)
    }
    /// Local accept only; even false must not be treated as a provider usage receipt.
    pub(crate) fn accepted_connection(&self) -> bool {
        self.observation.accepted_connection
    }
}

pub(crate) struct RegisteredGatewayHandle {
    registration: GatewayRegistration,
    handle: GatewayHandle,
}

impl RegisteredGatewayHandle {
    pub(crate) fn start(
        parent: &Path,
        registration: GatewayRegistration,
        policy: ProviderEgressPolicy,
        runtime: Duration,
    ) -> Result<Self, EgressError> {
        if registration.provider() != policy.provider()
            || registration.policy_digest() != policy.digest()
        {
            return Err(EgressError::InvalidPolicy);
        }
        let handle =
            GatewayHandle::start(parent, registration.intent().operation_id, policy, runtime)?;
        Ok(Self {
            registration,
            handle,
        })
    }

    pub(crate) fn verify_live(&self) -> Result<(), EgressError> {
        self.handle.verify_live()
    }

    pub(crate) fn identity(&self) -> &GatewaySocketIdentity {
        self.handle.identity()
    }

    pub(crate) fn started_proof(&self) -> Result<GatewayStartedProof, EgressError> {
        self.verify_live()?;
        Ok(GatewayStartedProof {
            registration: self.registration,
            socket: self.identity().clone(),
        })
    }

    pub(crate) async fn stop(self) -> Result<GatewayStoppedProof, EgressError> {
        let socket = self.handle.identity().clone();
        let observation = self.handle.stop_observed().await?;
        Ok(GatewayStoppedProof {
            registration: self.registration,
            socket,
            observation,
        })
    }
}

/// Credentialed worker side. Only the fixed, independently inspected
/// read-only Unix socket can be reached. This task has no direct TCP egress;
/// the listener is loopback only inside network=none.
pub(crate) async fn bind_worker_loopback() -> Result<TcpListener, EgressError> {
    let socket = fs::symlink_metadata(WORKER_GATEWAY_SOCKET).map_err(|_| EgressError::Io)?;
    if !socket.file_type().is_socket() || socket.mode() & 0o7777 != 0o600 {
        return Err(EgressError::InvalidPolicy);
    }
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| EgressError::Io)
}

pub(crate) fn loopback_proxy_url(listener: &TcpListener) -> Result<String, EgressError> {
    proxy_url_for_address(listener.local_addr().map_err(|_| EgressError::Io)?)
}

fn proxy_url_for_address(address: SocketAddr) -> Result<String, EgressError> {
    if address.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || address.port() == 0 {
        return Err(EgressError::InvalidPolicy);
    }
    Ok(format!("http://{address}"))
}

async fn relay_worker_connection(
    stream: TcpStream,
    deadline: Instant,
    socket: PathBuf,
) -> Result<(), EgressError> {
    let upstream = timeout_at(
        deadline.min(Instant::now() + CONNECT_TIMEOUT),
        UnixStream::connect(socket),
    )
    .await
    .map_err(|_| EgressError::Deadline)?
    .map_err(|_| EgressError::Io)?;
    let (mut incoming, mut outgoing) = stream.into_split();
    let (mut upstream_in, mut upstream_out) = upstream.into_split();
    timeout_at(deadline, async {
        tokio::try_join!(
            relay_direction(&mut incoming, &mut upstream_out, MAX_DIRECTION_BYTES),
            relay_direction(&mut upstream_in, &mut outgoing, MAX_DIRECTION_BYTES),
        )?;
        Ok(())
    })
    .await
    .map_err(|_| EgressError::Deadline)?
}

pub(crate) async fn serve_worker_loopback(
    listener: TcpListener,
    runtime: Duration,
    cancellation: Cancellation,
) -> Result<(), EgressError> {
    // The production caller cannot choose a different upstream or a TCP
    // destination. Only the private implementation accepts a fixture path.
    serve_worker_loopback_to(
        listener,
        runtime,
        cancellation,
        PathBuf::from(WORKER_GATEWAY_SOCKET),
    )
    .await
}

async fn serve_worker_loopback_to(
    listener: TcpListener,
    runtime: Duration,
    cancellation: Cancellation,
    socket: PathBuf,
) -> Result<(), EgressError> {
    loopback_proxy_url(&listener)?;
    if runtime.is_zero() || runtime > MAX_GATEWAY_RUNTIME {
        return Err(EgressError::InvalidPolicy);
    }
    let deadline = Instant::now() + runtime;
    let mut active = JoinSet::new();
    let mut accepted = 0usize;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    let result = loop {
        if cancellation.cancelled() {
            break Err(EgressError::Cancelled);
        }
        if Instant::now() >= deadline {
            break Err(EgressError::Deadline);
        }
        tokio::select! {
            _ = tick.tick() => {}
            Some(result) = active.join_next(), if !active.is_empty() => {
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => break Err(error),
                    Err(_) => break Err(EgressError::Io),
                }
            }
            connection = listener.accept(), if active.len() < MAX_PENDING && accepted < MAX_CONNECTIONS => {
                let (stream, address) = match connection { Ok(value) => value, Err(_) => break Err(EgressError::Io) };
                if address.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) { break Err(EgressError::Denied); }
                accepted += 1;
                active.spawn(relay_worker_connection(stream, deadline, socket.clone()));
            }
            _ = tokio::time::sleep_until(deadline) => break Err(EgressError::Deadline),
        }
        if accepted >= MAX_CONNECTIONS && active.is_empty() {
            break Err(EgressError::Limit);
        }
    };
    active.abort_all();
    while active.join_next().await.is_some() {}
    result
}

/// Own one dedicated, operator-created private Unix listener until stop.
/// No TCP listener is exposed on the host; network-none worker integration
/// and socket identity proof are separate prerequisites. Every connection
/// is bounded and unknown endpoints are refused before DNS lookup.
pub async fn serve_provider_gateway(
    listener: UnixListener,
    policy: ProviderEgressPolicy,
    runtime: Duration,
    cancellation: Cancellation,
) -> Result<(), EgressError> {
    serve_provider_gateway_observed(listener, policy, runtime, cancellation)
        .await
        .outcome
}

async fn serve_provider_gateway_observed(
    listener: UnixListener,
    policy: ProviderEgressPolicy,
    runtime: Duration,
    cancellation: Cancellation,
) -> GatewayRunObservation {
    if runtime.is_zero() || runtime > MAX_GATEWAY_RUNTIME {
        return GatewayRunObservation {
            outcome: Err(EgressError::InvalidPolicy),
            accepted_connection: false,
        };
    }
    let deadline = Instant::now() + runtime;
    let mut active = JoinSet::new();
    let mut accepted = 0usize;
    let mut tick = tokio::time::interval(Duration::from_millis(20));
    let result = loop {
        if cancellation.cancelled() {
            break Err(EgressError::Cancelled);
        }
        if Instant::now() >= deadline {
            break Err(EgressError::Deadline);
        }
        tokio::select! {
            _ = tick.tick() => {}
            Some(result) = active.join_next(), if !active.is_empty() => {
                // Any denied or failed tunnel terminates this invocation's
                // gateway. Other live connections are then cancelled and reaped.
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => break Err(error),
                    Err(_) => break Err(EgressError::Io),
                }
            }
            connection = listener.accept(), if active.len() < MAX_PENDING && accepted < MAX_CONNECTIONS => {
                let (stream, _) = match connection { Ok(connection) => connection, Err(_) => break Err(EgressError::Io) };
                accepted += 1;
                let policy = policy.clone();
                active.spawn(async move { connect_one(stream, &policy, deadline).await });
            }
            _ = tokio::time::sleep_until(deadline) => break Err(EgressError::Deadline),
        }
        if accepted >= MAX_CONNECTIONS && active.is_empty() {
            break Err(EgressError::Limit);
        }
    };
    active.abort_all();
    while active.join_next().await.is_some() {}
    GatewayRunObservation {
        outcome: result,
        accepted_connection: accepted > 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> ProviderEgressPolicy {
        ProviderEgressPolicy::new(Provider::Codex, &["chatgpt.com".to_owned()]).unwrap()
    }
    #[test]
    fn egress_policy_digest_binds_exact_hosts_and_provider() {
        let a = ProviderEgressPolicy::new(
            Provider::Codex,
            &["chatgpt.com".into(), "api.openai.com".into()],
        )
        .unwrap();
        let reordered = ProviderEgressPolicy::new(
            Provider::Codex,
            &["api.openai.com".into(), "chatgpt.com".into()],
        )
        .unwrap();
        let narrower = ProviderEgressPolicy::new(Provider::Codex, &["chatgpt.com".into()]).unwrap();
        let claude = ProviderEgressPolicy::new(Provider::Claude, &["claude.ai".into()]).unwrap();
        assert_eq!(a.digest(), reordered.digest());
        assert_ne!(a.digest(), narrower.digest());
        assert_ne!(a.digest(), claude.digest());
    }

    #[test]
    fn connect_policy_rejects_unapproved_domains_ports_and_protocols() {
        let valid = b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\nProxy-Connection: Keep-Alive\r\n\r\n";
        assert_eq!(policy().connect_host(valid), Ok("chatgpt.com"));
        for authority in [
            "chatgpt.com:80",
            "chatgpt.com.evil.test:443",
            "api.openai.com:443",
            "127.0.0.1:443",
            "[::1]:443",
            "chatgpt.com@evil.test:443",
            "chatgpt.com.:443",
            "CHATGPT.COM:443",
            "chatgpt.com%2f:443",
        ] {
            let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            assert!(
                policy().connect_host(request.as_bytes()).is_err(),
                "{authority}"
            );
        }
        for request in [
            b"GET https://chatgpt.com/ HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n".as_slice(),
            b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: other.example:443\r\n\r\n",
            b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\nHost: chatgpt.com:443\r\n\r\n",
            b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\nextra",
        ] { assert!(policy().connect_host(request).is_err()); }
        assert!(ProviderEgressPolicy::new(Provider::Claude, &["chatgpt.com".to_owned()]).is_err());
        assert!(ProviderEgressPolicy::new(Provider::Codex, &["*.openai.com".to_owned()]).is_err());
    }
    #[test]
    fn address_selection_never_dials_internal_mixed_or_unqualified_addresses() {
        let public: SocketAddr = "8.8.8.8:443".parse().unwrap();
        assert_eq!(select_address([public]), Ok(public));
        for bad in [
            "0.0.0.0:443",
            "10.1.1.1:443",
            "127.0.0.1:443",
            "169.254.169.254:443",
            "100.64.0.1:443",
            "192.0.2.1:443",
            "192.168.1.1:443",
            "198.18.0.1:443",
            "224.0.0.1:443",
            "8.8.8.8:80",
        ] {
            assert!(
                select_address([public, bad.parse().unwrap()]).is_err(),
                "{bad}"
            );
        }
        assert!(select_address(["[::1]:443".parse().unwrap()]).is_err());
        assert!(select_address([public; 33]).is_err());
    }
    #[tokio::test]
    async fn relay_proxy_url_accepts_only_ipv4_loopback_listener() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let url = loopback_proxy_url(&listener).unwrap();
        assert!(url.starts_with("http://127.0.0.1:"));
        assert_eq!(
            proxy_url_for_address(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 8080))),
            Err(EgressError::InvalidPolicy)
        );
    }

    #[test]
    fn socket_parent_requires_exact_private_directory() {
        let root = std::env::temp_dir().join(format!("egress-parent-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(root).unwrap();
        assert!(private_parent(&root).is_ok());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_parent(&root).is_err());
        fs::remove_dir(&root).unwrap();
    }

    #[tokio::test]
    async fn actual_worker_relay_transfers_bytes_and_cancels_active_connection() {
        // The fake upstream is a local Unix socket, not a real provider.
        let root = std::env::temp_dir().join(format!("eg-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let socket = root.join("fixture.sock");
        let upstream = UnixListener::bind(&socket).unwrap();
        let loopback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = loopback.local_addr().unwrap();
        let cancel = Cancellation::default();
        let task = tokio::spawn(serve_worker_loopback_to(
            loopback,
            Duration::from_secs(5),
            cancel.clone(),
            socket.clone(),
        ));
        let mut client = TcpStream::connect(address).await.unwrap();
        let (mut peer, _) = tokio::time::timeout(Duration::from_secs(2), upstream.accept())
            .await
            .unwrap()
            .unwrap();
        let request = b"synthetic connector request";
        let response = b"synthetic connector response";
        tokio::time::timeout(Duration::from_secs(2), async {
            client.write_all(request).await.unwrap();
            let mut received = vec![0; request.len()];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request);
            peer.write_all(response).await.unwrap();
            let mut received = vec![0; response.len()];
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received, response);
        })
        .await
        .unwrap();
        cancel.cancel();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap(),
            Err(EgressError::Cancelled)
        );
        // Both active ends were joined and closed, not left detached.
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            peer.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        drop(upstream);
        fs::remove_file(socket).unwrap();
        fs::remove_dir(&root).unwrap();
    }

    #[tokio::test]
    async fn actual_gateway_socket_denies_unapproved_connect_and_joins() {
        // Real Linux Unix socket; the request must be denied before DNS or
        // outbound traffic. No external service or credential is involved.
        let root = std::env::temp_dir().join(format!("eg-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let gateway = GatewayHandle::start(
            &root,
            uuid::Uuid::new_v4(),
            policy(),
            Duration::from_secs(5),
        )
        .unwrap();
        let identity = gateway.identity().clone();
        gateway.verify_live().unwrap();
        let mut client = UnixStream::connect(identity.path()).await.unwrap();
        client
            .write_all(
                b"CONNECT forbidden.invalid:443 HTTP/1.1\r\nHost: forbidden.invalid:443\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.is_empty());
        // Wait for the gateway owner to terminate before asking it to stop;
        // otherwise cancellation could mask the observed denied outcome.
        tokio::time::timeout(Duration::from_secs(2), async {
            while gateway.verify_live().is_ok() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            gateway.stop_observed().await,
            Ok(GatewayRunObservation {
                outcome: Err(EgressError::Denied),
                accepted_connection: true,
            })
        );
        identity.verify_removed().unwrap();
        fs::remove_dir(&root).unwrap();
    }

    #[tokio::test]
    async fn actual_gateway_cancel_closes_listener_and_joins() {
        let root = std::env::temp_dir().join(format!("eg-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let gateway = GatewayHandle::start(
            &root,
            uuid::Uuid::new_v4(),
            policy(),
            Duration::from_secs(5),
        )
        .unwrap();
        let identity = gateway.identity().clone();
        gateway.verify_live().unwrap();
        assert_eq!(
            gateway.stop_observed().await,
            Ok(GatewayRunObservation {
                outcome: Err(EgressError::Cancelled),
                accepted_connection: false,
            })
        );
        identity.verify_removed().unwrap();
        assert!(UnixStream::connect(identity.path()).await.is_err());
        fs::remove_dir(&root).unwrap();
    }

    #[tokio::test]
    async fn header_reader_stops_at_exact_boundary_and_refuses_oversize() {
        let mut input =
            &b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\nTLS"[..];
        let header = read_header(&mut input).await.unwrap();
        assert_eq!(policy().connect_host(&header), Ok("chatgpt.com"));
        assert_eq!(input, b"TLS");
        let oversized = vec![b'x'; MAX_HEADER + 1];
        let mut input = oversized.as_slice();
        assert_eq!(read_header(&mut input).await, Err(EgressError::Limit));
        assert_eq!(input.len(), 1);
    }

    #[tokio::test]
    async fn bounded_relay_never_forwards_past_its_cap() {
        let mut input = &b"123456789"[..];
        let mut output = Vec::new();
        assert_eq!(
            relay_direction(&mut input, &mut output, 4).await,
            Err(EgressError::Limit)
        );
        assert_eq!(output, b"1234");
        let mut input = &b"abc"[..];
        let mut output = Vec::new();
        assert_eq!(relay_direction(&mut input, &mut output, 4).await, Ok(()));
        assert_eq!(output, b"abc");
    }
}

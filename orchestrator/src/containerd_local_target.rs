//! A read-only local target check combining kernel observations and the Unix
//! socket peer credentials. No containerd RPC is sent. A separate CLI call
//! does not reuse this connected socket, so it still needs an independently
//! verified transport and durable lifecycle before running a worker.

use std::time::Duration;

use crate::{
    containerd_host_identity::{
        RootlessProcessObservation, observe_rootless_process, observe_rootlesskit_parent,
    },
    containerd_preflight::{ContainerdDaemonIdentity, ContainerdObservationError, ContainerdScope},
    containerd_rootless_state::{RootlessStateObservation, observe_default_rootless_state},
};

const CONNECT_DEADLINE: Duration = Duration::from_secs(4);
const MAX_ROOTLESSKIT_REPLY: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalTargetError {
    KernelIdentity,
    SocketUnavailable,
    SocketPeerMismatch,
    Changed,
    InvalidNativeReport(ContainerdObservationError),
    RootlessKitReportMismatch,
    OperatorPathViewMismatch,
    RuntimeExecutableMismatch,
}

/// Immutable opaque fingerprint of the observed target. It can be recorded
/// as part of a lease pin, but is not a verified stop or launch token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContainerdTargetFingerprint([u8; 32]);

impl ContainerdTargetFingerprint {
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn fixture(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Long-lived workers must not treat this observation as a launch token.
pub struct ObservedLocalContainerdTarget {
    scope: ContainerdScope,
    daemon: ContainerdDaemonIdentity,
    host_uid: u32,
    state: RootlessStateObservation,
    daemon_process: RootlessProcessObservation,
    rootlesskit_parent: RootlessProcessObservation,
}

impl ObservedLocalContainerdTarget {
    /// Verify the rootless process and the peer of one read-only connection
    /// to the default daemon socket. The operator must supply the pinned
    /// daemon identity rather than selecting it from a report.
    pub async fn observe(scope: ContainerdScope, host_uid: u32) -> Result<Self, LocalTargetError> {
        let daemon = scope.daemon_identity();
        let (state, daemon_process, rootlesskit_parent) = observe_kernel(daemon, host_uid).await?;
        let target = Self {
            scope,
            daemon,
            host_uid,
            state,
            daemon_process,
            rootlesskit_parent,
        };
        target.recheck().await?;
        Ok(target)
    }

    /// Derive a backend-domain-separated fingerprint from the exact pinned
    /// scope, process lifetimes, namespace identities and socket metadata.
    /// Recheck the observed target before using this value in a durable pin.
    pub fn fingerprint(&self) -> ContainerdTargetFingerprint {
        use sha3::{Digest, Sha3_256};
        let mut digest = Sha3_256::new();
        digest.update(b"mipsorcu:worker-containerd-target:v1:");
        digest.update(self.daemon.uuid.as_bytes());
        digest.update(self.daemon.pid.to_be_bytes());
        digest.update(self.daemon.pid_namespace_inode.to_be_bytes());
        digest.update(self.host_uid.to_be_bytes());
        digest.update(self.state.fingerprint());
        digest.update(self.daemon_process.fingerprint());
        digest.update(self.rootlesskit_parent.fingerprint());
        // The namespace has a fixed prefix and UUID length; snapshotter is
        // exactly one of three allow-listed strings, so the encoding is unique.
        digest.update(self.scope.namespace().as_bytes());
        digest.update(self.scope.snapshotter().as_bytes());
        ContainerdTargetFingerprint(digest.finalize().into())
    }

    /// Scope-independent *observation* of the same rootless runtime
    /// identities used by the target fingerprint. Preserve the existing
    /// closed-gate evidence digest domain and bytes so independently
    /// captured trial records can be compared. This deliberately is not
    /// the full platform qualification (kernel/build/image/security
    /// contract and independently reviewed evidence are still required).
    pub(crate) fn rootless_platform_observation_digest(&self) -> [u8; 32] {
        fixture_platform_digest_from_observations(
            self.daemon,
            self.host_uid,
            &self.state.fingerprint(),
            &self.daemon_process.fingerprint(),
            &self.rootlesskit_parent.fingerprint(),
            self.scope.snapshotter(),
        )
    }

    /// Scope-independent runtime executable observation. Exact selected
    /// containerd and RootlessKit parent/child executables are compared to
    /// held, independently hash-verified host files. A matching observation
    /// does not prove a full platform qualification or authorize dispatch.
    pub(crate) async fn verify_pinned_rootless_executables(
        &self,
        containerd: &crate::containerd_cli_transport::VerifiedPinnedBinary,
        rootlesskit: &crate::containerd_cli_transport::VerifiedPinnedBinary,
    ) -> Result<(), LocalTargetError> {
        let sample = || {
            containerd
                .verify_proc_executable(self.daemon_process.pid())
                .and_then(|_| rootlesskit.verify_proc_executable(self.state.child().pid()))
                .and_then(|_| rootlesskit.verify_proc_executable(self.rootlesskit_parent.pid()))
                .map_err(|_| LocalTargetError::RuntimeExecutableMismatch)
        };
        self.recheck().await?;
        sample()?;
        self.recheck().await?;
        sample()?;
        self.recheck().await
    }

    pub(crate) fn validation_reference_pids(&self) -> [u32; 2] {
        [self.state.child().pid(), self.daemon.pid]
    }

    pub(crate) fn socket_path(&self) -> &std::path::Path {
        self.state.socket_path()
    }

    pub(crate) fn matches_recipe(&self, scope: &ContainerdScope, host_uid: u32) -> bool {
        self.scope == *scope && self.host_uid == host_uid
    }

    /// Require the currently observed process and state to match the initial
    /// observations, and authenticate the peer of this specific socket
    /// connection. No candidate data is read or sent.
    pub async fn recheck(&self) -> Result<(), LocalTargetError> {
        let (state, daemon_process, parent) = observe_kernel(self.daemon, self.host_uid).await?;
        if state != self.state
            || daemon_process != self.daemon_process
            || parent != self.rootlesskit_parent
        {
            return Err(LocalTargetError::Changed);
        }
        self.check_rootlesskit_api().await?;
        let socket = tokio::time::timeout(
            CONNECT_DEADLINE,
            tokio::net::UnixStream::connect(self.state.socket_path()),
        )
        .await
        .map_err(|_| LocalTargetError::SocketUnavailable)?
        .map_err(|_| LocalTargetError::SocketUnavailable)?;
        let peer = socket
            .peer_cred()
            .map_err(|_| LocalTargetError::SocketUnavailable)?;
        if !matches_peer(peer.uid(), peer.pid(), self.host_uid, self.daemon.pid) {
            return Err(LocalTargetError::SocketPeerMismatch);
        }
        let (after_state, after_daemon, after_parent) =
            observe_kernel(self.daemon, self.host_uid).await?;
        if after_state != self.state
            || after_daemon != self.daemon_process
            || after_parent != self.rootlesskit_parent
        {
            return Err(LocalTargetError::Changed);
        }
        // The connection is used only to observe credentials, never as an
        // authorization for a second connection or a mutable CLI command.
        drop(socket);
        Ok(())
    }

    // The GET and peer check share the exact socket connection. No API
    // method that changes port mappings, services or workloads is exposed.
    async fn check_rootlesskit_api(&self) -> Result<(), LocalTargetError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let reply = tokio::time::timeout(CONNECT_DEADLINE, async {
            let mut socket = tokio::net::UnixStream::connect(self.state.api_socket_path())
                .await
                .map_err(|_| LocalTargetError::SocketUnavailable)?;
            let peer = socket
                .peer_cred()
                .map_err(|_| LocalTargetError::SocketUnavailable)?;
            if !matches_peer(
                peer.uid(),
                peer.pid(),
                self.host_uid,
                self.rootlesskit_parent.pid(),
            ) {
                return Err(LocalTargetError::SocketPeerMismatch);
            }
            socket
                .write_all(b"GET /v1/info HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .map_err(|_| LocalTargetError::SocketUnavailable)?;
            let mut bytes = Vec::new();
            socket
                .take((MAX_ROOTLESSKIT_REPLY + 1) as u64)
                .read_to_end(&mut bytes)
                .await
                .map_err(|_| LocalTargetError::SocketUnavailable)?;
            Ok(bytes)
        })
        .await
        .map_err(|_| LocalTargetError::SocketUnavailable)??;
        check_rootlesskit_response(&reply, self.host_uid, self.state.child().pid())
    }

    /// Observe operator path metadata through the pinned child and daemon
    /// roots using openat2(RESOLVE_IN_ROOT). No setns, file contents,
    /// credentials, daemon RPC other than the normal target rechecks, or
    /// mutable operation is involved. This is not a proof of future use:
    /// dispatch must independently recheck its own actual mounted sources.
    pub(crate) async fn verify_operator_path_view(
        &self,
        paths: &[std::path::PathBuf],
    ) -> Result<(), LocalTargetError> {
        self.recheck().await?;
        let child = self.state.child().pid();
        let daemon = self.daemon.pid;
        let paths = paths.to_vec();
        tokio::task::spawn_blocking(move || {
            crate::containerd_path_view::verify_path_views(child, daemon, &paths)
        })
        .await
        .map_err(|_| LocalTargetError::OperatorPathViewMismatch)?
        .map_err(|_| LocalTargetError::OperatorPathViewMismatch)?;
        self.recheck().await
    }

    /// Cross-check a native CLI info report with the already pinned daemon.
    /// No claim is made about which connection produced the supplied report.
    pub async fn check_native_report(&self, json: &[u8]) -> Result<(), LocalTargetError> {
        self.recheck().await?;
        self.scope
            .check_native_info(json)
            .map_err(LocalTargetError::InvalidNativeReport)?;
        self.recheck().await
    }
}

async fn observe_kernel(
    daemon: ContainerdDaemonIdentity,
    host_uid: u32,
) -> Result<
    (
        RootlessStateObservation,
        RootlessProcessObservation,
        RootlessProcessObservation,
    ),
    LocalTargetError,
> {
    tokio::task::spawn_blocking(move || {
        let state = observe_default_rootless_state(host_uid)
            .map_err(|_| LocalTargetError::KernelIdentity)?;
        let process = observe_rootless_process(daemon.pid, host_uid)
            .map_err(|_| LocalTargetError::KernelIdentity)?;
        let parent = observe_rootlesskit_parent(state.child().parent_pid(), host_uid)
            .map_err(|_| LocalTargetError::KernelIdentity)?;
        if process.pid_namespace_inode() != daemon.pid_namespace_inode
            || process.parent_pid() != state.child().pid()
            || !state.child().shares_rootless_scope(&process)
        {
            return Err(LocalTargetError::KernelIdentity);
        }
        Ok((state, process, parent))
    })
    .await
    .map_err(|_| LocalTargetError::KernelIdentity)?
}

/// Qualified RootlessKit versions expose GET /v1/info with JSON body.
/// HTTP/1.0+Connection:close avoids chunked framing; reject unexpected framing
/// rather than accepting incomplete or ambiguous data.
fn check_rootlesskit_response(
    bytes: &[u8],
    host_uid: u32,
    child_pid: u32,
) -> Result<(), LocalTargetError> {
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Info {
        api_version: String,
        version: String,
        state_dir: String,
        #[serde(rename = "childPID")]
        child_pid: u32,
    }
    let invalid = LocalTargetError::RootlessKitReportMismatch;
    if bytes.len() > MAX_ROOTLESSKIT_REPLY {
        return Err(invalid);
    }
    let end = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or(invalid)?;
    let headers = std::str::from_utf8(&bytes[..end]).map_err(|_| invalid)?;
    let body = &bytes[end + 4..];
    let mut lines = headers.split("\r\n");
    let status = lines.next().ok_or(invalid)?;
    if !status.starts_with("HTTP/1.0 200 ") && !status.starts_with("HTTP/1.1 200 ") {
        return Err(invalid);
    }
    let mut content_length = None;
    for line in lines {
        if line.starts_with([' ', '\t']) {
            return Err(invalid);
        }
        let (key, value) = line.split_once(':').ok_or(invalid)?;
        if key.eq_ignore_ascii_case("transfer-encoding")
            || key.eq_ignore_ascii_case("content-encoding")
        {
            return Err(invalid);
        }
        if key.eq_ignore_ascii_case("content-length") {
            let length = value.trim_ascii().parse::<usize>().map_err(|_| invalid)?;
            if content_length.replace(length).is_some() {
                return Err(invalid);
            }
        }
    }
    if content_length.is_some_and(|length| length != body.len()) {
        return Err(invalid);
    }
    let info: Info = serde_json::from_slice(body).map_err(|_| invalid)?;
    if !matches!(
        info.api_version.as_str(),
        "1.1.0" | "1.1.1" | "1.1.2" | "1.1.3"
    ) || info.version.is_empty()
        || info.state_dir != format!("/run/user/{host_uid}/containerd-rootless")
        || info.child_pid != child_pid
    {
        return Err(invalid);
    }
    Ok(())
}

fn matches_peer(uid: u32, pid: Option<i32>, expected_uid: u32, expected_pid: u32) -> bool {
    expected_uid != 0
        && expected_pid != 0
        && uid == expected_uid
        && pid.and_then(|value| u32::try_from(value).ok()) == Some(expected_pid)
}

fn fixture_platform_digest_from_observations(
    daemon: ContainerdDaemonIdentity,
    host_uid: u32,
    state: &[u8; 32],
    daemon_process: &[u8; 32],
    rootlesskit_parent: &[u8; 32],
    snapshotter: &str,
) -> [u8; 32] {
    use sha3::{Digest, Sha3_256};
    let mut digest = Sha3_256::new();
    digest.update(b"mipsorcu:rootless-fixture-platform-observation:v1:");
    digest.update(daemon.uuid.as_bytes());
    digest.update(daemon.pid.to_be_bytes());
    digest.update(daemon.pid_namespace_inode.to_be_bytes());
    digest.update(host_uid.to_be_bytes());
    digest.update(state);
    digest.update(daemon_process);
    digest.update(rootlesskit_parent);
    digest.update(snapshotter.as_bytes());
    digest.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_platform_observation_binds_rootless_identity_not_scope() {
        let daemon = ContainerdDaemonIdentity {
            uuid: uuid::Uuid::from_u128(1),
            pid: 10,
            pid_namespace_inode: 20,
        };
        let first = fixture_platform_digest_from_observations(
            daemon,
            1000,
            &[1; 32],
            &[2; 32],
            &[3; 32],
            "overlayfs",
        );
        let same = fixture_platform_digest_from_observations(
            daemon,
            1000,
            &[1; 32],
            &[2; 32],
            &[3; 32],
            "overlayfs",
        );
        assert_eq!(first, same);
        assert_ne!(first, [0; 32]);
        for changed in [
            fixture_platform_digest_from_observations(
                ContainerdDaemonIdentity { pid: 11, ..daemon },
                1000,
                &[1; 32],
                &[2; 32],
                &[3; 32],
                "overlayfs",
            ),
            fixture_platform_digest_from_observations(
                daemon,
                1001,
                &[1; 32],
                &[2; 32],
                &[3; 32],
                "overlayfs",
            ),
            fixture_platform_digest_from_observations(
                daemon,
                1000,
                &[9; 32],
                &[2; 32],
                &[3; 32],
                "overlayfs",
            ),
            fixture_platform_digest_from_observations(
                daemon,
                1000,
                &[1; 32],
                &[9; 32],
                &[3; 32],
                "overlayfs",
            ),
            fixture_platform_digest_from_observations(
                daemon,
                1000,
                &[1; 32],
                &[2; 32],
                &[9; 32],
                "overlayfs",
            ),
            fixture_platform_digest_from_observations(
                daemon, 1000, &[1; 32], &[2; 32], &[3; 32], "native",
            ),
        ] {
            assert_ne!(first, changed);
        }
    }

    #[test]
    fn rootlesskit_report_requires_exact_child_and_state_with_complete_framing() {
        let body = r#"{"apiVersion":"1.1.3","version":"3.0.0","stateDir":"/run/user/1000/containerd-rootless","childPID":42}"#;
        let good = format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(
            check_rootlesskit_response(good.as_bytes(), 1000, 42),
            Ok(())
        );
        assert!(check_rootlesskit_response(good.as_bytes(), 1000, 43).is_err());
        assert!(check_rootlesskit_response(good.as_bytes(), 1001, 42).is_err());
        assert!(check_rootlesskit_response(&good.as_bytes()[..good.len() - 1], 1000, 42).is_err());
        let chunked = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}");
        assert!(check_rootlesskit_response(chunked.as_bytes(), 1000, 42).is_err());
        let dup = format!(
            "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
            body.len()
        );
        assert!(check_rootlesskit_response(dup.as_bytes(), 1000, 42).is_err());
    }

    #[test]
    fn peer_uid_and_full_pid_both_must_match() {
        assert!(matches_peer(1000, Some(42), 1000, 42));
        assert!(!matches_peer(0, Some(42), 0, 42));
        assert!(!matches_peer(1001, Some(42), 1000, 42));
        assert!(!matches_peer(1000, Some(43), 1000, 42));
        assert!(!matches_peer(1000, None, 1000, 42));
        assert!(!matches_peer(1000, Some(-1), 1000, 42));
    }
}

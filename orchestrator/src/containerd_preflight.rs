//! Native containerd observations for a future separately qualified worker.
//!
//! The JSON shape follows nerdctl's native info/inspect types, not its
//! Docker-compatible rendering. Neither an administrative namespace nor
//! daemon-reported state constitutes an isolation or process-stop proof.
//! This module deliberately grants no task launch or recovery authority.

use std::collections::BTreeMap;

use serde::Deserialize;
use uuid::Uuid;

use crate::{docker_preflight::docker_intent_labels, supervisor_lock::SupervisorIntent};

const MAX_INFO_BYTES: usize = 128 * 1024;
const MAX_INSPECT_BYTES: usize = 128 * 1024;
const INTENT_LABEL_PREFIX: &str = "io.mipsorcu.supervisor.";
const REQUIRED_RUNTIME: &str = "io.containerd.runc.v2";

/// Explicit deployment-specific administrative namespace; never the existing
/// default, k8s.io, or arbitrary operator-supplied namespace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerdScope {
    namespace: String,
    daemon: ContainerdDaemonIdentity,
    snapshotter: String,
}

/// Expected daemon process identity. The UUID may survive restarts, so a
/// matching UUID alone is insufficient. Kernel start time, socket inode and
/// peer identity must still be checked independently by the transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContainerdDaemonIdentity {
    pub uuid: Uuid,
    pub pid: u32,
    pub pid_namespace_inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerdObservationError {
    InvalidConfiguration,
    InvalidResponse,
    OutputLimit,
    TargetMismatch,
    IdentityMismatch,
    StateUnknown,
    IsolationMismatch,
}

impl ContainerdScope {
    /// The deployment ID and daemon UUID must be pinned by the operator using
    /// independent local observations. No discovery result may self-authorize.
    pub fn new(
        deployment_id: Uuid,
        daemon: ContainerdDaemonIdentity,
        snapshotter: &str,
    ) -> Result<Self, ContainerdObservationError> {
        if deployment_id.is_nil()
            || daemon.uuid.is_nil()
            || daemon.pid == 0
            || daemon.pid_namespace_inode == 0
            || !matches!(snapshotter, "overlayfs" | "fuse-overlayfs" | "native")
        {
            return Err(ContainerdObservationError::InvalidConfiguration);
        }
        Ok(Self {
            namespace: format!("mipsorcu-{deployment_id}"),
            daemon,
            snapshotter: snapshotter.to_owned(),
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn snapshotter(&self) -> &str {
        &self.snapshotter
    }

    pub(crate) fn daemon_identity(&self) -> ContainerdDaemonIdentity {
        self.daemon
    }

    /// Check native info, including exact pre-pinned daemon identity.
    /// The rootless flag is a CLI observation, not a verified kernel boundary.
    /// Effective v2 cgroup delegation and daemon/socket/peer identity need
    /// independent checks before executing any task.
    pub fn check_native_info(&self, json: &[u8]) -> Result<(), ContainerdObservationError> {
        let info: NativeInfo = parse_bounded(json, MAX_INFO_BYTES)?;
        if !info.rootless
            || info.namespace != self.namespace
            || info.snapshotter != self.snapshotter
            || info.cgroup_manager != "systemd"
            || info.daemon.server.uuid != self.daemon.uuid
            || info.daemon.server.pid != self.daemon.pid
            || info.daemon.server.pidns != self.daemon.pid_namespace_inode
        {
            return Err(ContainerdObservationError::TargetMismatch);
        }
        Ok(())
    }

    /// Interpret one native inspect response obtained from the separately
    /// pinned daemon, under this exact namespace. The caller must verify the
    /// transport scope; native inspect does not include a namespace.
    /// An absent task or missing status is never proof of a stopped process.
    pub fn observe_native_container(
        &self,
        expected_container_id: &str,
        intent: &SupervisorIntent,
        expected_image: &str,
        json: &[u8],
    ) -> Result<ContainerdTaskObservation, ContainerdObservationError> {
        let container =
            self.checked_container(expected_container_id, intent, expected_image, json)?;
        let process = container
            .process
            .ok_or(ContainerdObservationError::StateUnknown)?;
        let status = process
            .status
            .ok_or(ContainerdObservationError::StateUnknown)?;
        match (status.status, process.pid.unwrap_or(0)) {
            (NativeStatus::Created, 1..) => Ok(ContainerdTaskObservation::Created),
            (NativeStatus::Running, pid @ 1..) => Ok(ContainerdTaskObservation::Running { pid }),
            (NativeStatus::Paused | NativeStatus::Pausing, 1..) => {
                Ok(ContainerdTaskObservation::PausedOrPausing)
            }
            (NativeStatus::Stopped, 0) => Ok(ContainerdTaskObservation::StoppedReported {
                exit_status: status
                    .exit_status
                    .ok_or(ContainerdObservationError::StateUnknown)?,
            }),
            _ => Err(ContainerdObservationError::StateUnknown),
        }
    }

    /// Exact metadata identity only. A missing Process field remains
    /// ambiguous and is not interpreted as a never-started container.
    pub(crate) fn check_native_container_identity(
        &self,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        self.checked_container(id, intent, image, json).map(|_| ())
    }

    /// Inspect independent native metadata before any synthetic start or
    /// removal. In nerdctl 2.3.5 the state-dir and IPC labels affect cleanup
    /// paths, and snapshot key affects containerd's snapshot cleanup.
    /// Compare those fields to the fixed trusted recipe, not observed paths.
    pub(crate) fn check_native_synthetic_cleanup_identity(
        &self,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        expected_state_dir: &str,
        expected_name: &str,
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        self.check_native_synthetic_cleanup_identity_with_mounts(
            id,
            intent,
            image,
            expected_state_dir,
            expected_name,
            None,
            json,
        )
    }

    /// Channel qualification permits only the three exact precomputed
    /// mount annotations. Unlike the plain gate-only path, no extra index
    /// or substituted socket/fixture mount value is accepted.
    #[allow(clippy::too_many_arguments)]
    pub fn check_native_channel_cleanup_identity(
        &self,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        expected_state_dir: &str,
        expected_name: &str,
        expected_mounts: &[String; 3],
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        self.check_native_synthetic_cleanup_identity_with_mounts(
            id,
            intent,
            image,
            expected_state_dir,
            expected_name,
            Some(expected_mounts),
            json,
        )
    }

    /// Exactly the independently rendered tmpfs record followed by the two
    /// read-only Validate binds. No extra cleanup metadata is admitted.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_native_validation_cleanup_identity(
        &self,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        expected_state_dir: &str,
        expected_name: &str,
        expected_mounts: &[String; 3],
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        self.check_native_synthetic_cleanup_identity_with_mounts(
            id,
            intent,
            image,
            expected_state_dir,
            expected_name,
            Some(expected_mounts),
            json,
        )
    }

    /// Credentialed native Review has exactly one tmpfs and four binds.
    /// No unknown label, extra mount index, or writable candidate path is
    /// permitted by cleanup metadata.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_native_review_cleanup_identity(
        &self,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        expected_state_dir: &str,
        expected_name: &str,
        expected_mounts: &[String],
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        if expected_mounts.len() != 5 {
            return Err(ContainerdObservationError::IdentityMismatch);
        }
        self.check_native_synthetic_cleanup_identity_with_mounts(
            id,
            intent,
            image,
            expected_state_dir,
            expected_name,
            Some(expected_mounts),
            json,
        )
    }

    /// Credential-free patch apply has exactly one tmpfs and three binds.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_native_patch_cleanup_identity(
        &self,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        expected_state_dir: &str,
        expected_name: &str,
        expected_mounts: &[String],
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        if expected_mounts.len() != 4 {
            return Err(ContainerdObservationError::IdentityMismatch);
        }
        self.check_native_synthetic_cleanup_identity_with_mounts(
            id,
            intent,
            image,
            expected_state_dir,
            expected_name,
            Some(expected_mounts),
            json,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_native_synthetic_cleanup_identity_with_mounts(
        &self,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        expected_state_dir: &str,
        expected_name: &str,
        expected_mounts: Option<&[String]>,
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        let container = self.checked_container(id, intent, image, json)?;
        let labels = &container.labels;
        let annotations = &container
            .spec
            .as_ref()
            .ok_or(ContainerdObservationError::IdentityMismatch)?
            .annotations;
        // v2.3.5 copies image-derived reserved labels into annotations.
        // The fixed synthetic recipe admits only these known fields; its
        // empty domainname annotation is not a container label.
        const ALLOWED_SYNTHETIC_LABELS: &[&str] = &[
            "nerdctl/auto-remove",
            "nerdctl/dns",
            "nerdctl/extraHosts",
            "nerdctl/healthcheck",
            "nerdctl/host-config",
            "nerdctl/hostname",
            "nerdctl/ipc",
            "nerdctl/log-config",
            "nerdctl/log-uri",
            "nerdctl/name",
            "nerdctl/namespace",
            "nerdctl/networks",
            "nerdctl/platform",
            "nerdctl/state-dir",
            "nerdctl/user",
        ];
        let allowed = |key: &str| {
            ALLOWED_SYNTHETIC_LABELS.contains(&key)
                || expected_mounts.map_or(key == "nerdctl/mounts.0", |mounts| {
                    (0..mounts.len()).any(|index| key == format!("nerdctl/mounts.{index}"))
                })
        };
        if let Some(expected) = expected_mounts {
            for (i, mount) in expected.iter().enumerate() {
                let key = format!("nerdctl/mounts.{i}");
                if labels.get(&key) != Some(mount) || annotations.get(&key) != Some(mount) {
                    return Err(ContainerdObservationError::IdentityMismatch);
                }
            }
        }
        for (key, value) in labels.iter().filter(|(k, _)| k.starts_with("nerdctl/")) {
            if !allowed(key) || annotations.get(key) != Some(value) {
                return Err(ContainerdObservationError::IdentityMismatch);
            }
        }
        for (key, value) in annotations
            .iter()
            .filter(|(k, _)| k.starts_with("nerdctl/"))
        {
            if key == "nerdctl/domainname" && value.is_empty() {
                continue;
            }
            if !allowed(key) || labels.get(key) != Some(value) {
                return Err(ContainerdObservationError::IdentityMismatch);
            }
        }
        let absent_or_empty = |key: &str| labels.get(key).is_none_or(String::is_empty);
        // nerdctl v2.3.5 serializes --no-healthcheck to {"Test":["NONE"]}.
        // Unknown fields, duplicate Test, command healthchecks or timing
        // overrides are not accepted as equivalent to disabled.
        let healthcheck_disabled = labels.get("nerdctl/healthcheck").is_none_or(|v| {
            v.is_empty()
                || serde_json::from_str::<DisabledHealthcheck>(v)
                    .is_ok_and(|config| config.test == ["NONE"])
        });
        let no_list = |key: &str| {
            labels.get(key).is_none_or(|v| {
                v.is_empty()
                    || serde_json::from_str::<Vec<String>>(v).is_ok_and(|items| items.is_empty())
            })
        };
        let networks_ok = labels.get("nerdctl/networks").is_none_or(|v| {
            v.is_empty()
                || serde_json::from_str::<Vec<String>>(v)
                    .is_ok_and(|items| items.is_empty() || items == ["none"])
        });
        let ipc_ok = labels.get("nerdctl/ipc").is_none_or(|v| {
            v.is_empty()
                || serde_json::from_str::<PrivateIpc>(v).is_ok_and(|ipc| ipc.mode == "private")
        });
        if container.snapshot_key.as_deref() != Some(id)
            || labels.get("nerdctl/state-dir").map(String::as_str) != Some(expected_state_dir)
            || labels.get("nerdctl/namespace").map(String::as_str) != Some(self.namespace())
            || labels.get("nerdctl/name").map(String::as_str) != Some(expected_name)
            || !healthcheck_disabled
            || !absent_or_empty("nerdctl/pid-file")
            || !no_list("nerdctl/anonymous-volumes")
            || !networks_ok
            || !ipc_ok
            || labels
                .get("nerdctl/auto-remove")
                .is_some_and(|v| v != "false" && !v.is_empty())
        {
            return Err(ContainerdObservationError::IdentityMismatch);
        }
        Ok(())
    }

    /// Inspect the OCI configuration actually stored for the exact container.
    /// This checks a strict subset of the planned isolation contract, not
    /// kernel enforcement, bind-mount safety, hook safety, or network egress.
    /// Never use this result by itself to authorize starting a container.
    pub fn check_native_oci_isolation(
        &self,
        expected_container_id: &str,
        intent: &SupervisorIntent,
        expected_image: &str,
        policy: &NativeOciIsolationPolicy,
        json: &[u8],
    ) -> Result<(), ContainerdObservationError> {
        let container =
            self.checked_container(expected_container_id, intent, expected_image, json)?;
        let spec = container
            .spec
            .ok_or(ContainerdObservationError::IsolationMismatch)?;
        if !policy.matches(&spec) {
            return Err(ContainerdObservationError::IsolationMismatch);
        }
        Ok(())
    }

    fn checked_container(
        &self,
        expected_container_id: &str,
        intent: &SupervisorIntent,
        expected_image: &str,
        json: &[u8],
    ) -> Result<NativeContainer, ContainerdObservationError> {
        if !is_full_id(expected_container_id) || !is_digest_image(expected_image) {
            return Err(ContainerdObservationError::InvalidConfiguration);
        }
        let expected_labels = docker_intent_labels(intent)
            .map_err(|_| ContainerdObservationError::InvalidConfiguration)?;
        let [container]: [NativeContainer; 1] = parse_bounded(json, MAX_INSPECT_BYTES)?;
        if container.id != expected_container_id
            || container.image != expected_image
            || container.snapshotter != self.snapshotter
            || !container.runtime.matches_fixed_implicit_runc()
            || container
                .sandbox_id
                .as_deref()
                .is_some_and(|id| !id.is_empty())
            || container
                .labels
                .iter()
                .filter(|(key, _)| key.starts_with(INTENT_LABEL_PREFIX))
                .ne(expected_labels.iter())
        {
            return Err(ContainerdObservationError::IdentityMismatch);
        }
        Ok(container)
    }
}

/// Not a verified stop token. Even StoppedReported requires independent
/// durable operation binding and positive cgroup-empty proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerdTaskObservation {
    Created,
    Running { pid: u32 },
    PausedOrPausing,
    StoppedReported { exit_status: u32 },
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeInfo {
    namespace: String,
    snapshotter: String,
    cgroup_manager: String,
    rootless: bool,
    daemon: NativeDaemon,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeDaemon {
    server: NativeServer,
}

#[derive(Deserialize)]
struct NativeServer {
    uuid: Uuid,
    pid: u32,
    pidns: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeContainer {
    #[serde(rename = "ID")]
    id: String,
    #[serde(deserialize_with = "crate::docker_preflight::deserialize_unique_labels")]
    labels: BTreeMap<String, String>,
    image: String,
    runtime: NativeRuntime,
    snapshotter: String,
    snapshot_key: Option<String>,
    #[serde(rename = "SandboxID")]
    sandbox_id: Option<String>,
    process: Option<NativeProcess>,
    spec: Option<NativeOciSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisabledHealthcheck {
    #[serde(rename = "Test")]
    test: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateIpc {
    mode: String,
    // A fixed private shm size is harmless for path cleanup.
    #[serde(rename = "shmSize")]
    _shm_size: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct NativeRuntime {
    name: String,
    options: Option<NativeRuntimeOptions>,
}

impl NativeRuntime {
    /// The fixed implicit-runc recipe serializes protobuf field 9
    /// (systemd_cgroup=true), exactly [0x48, 0x01] or base64 "SAE=".
    /// Require the same options on every observation, including running and
    /// stopped tasks. A matching name alone is insufficient: e.g. field 6
    /// BinaryName selects a different executable with this same runtime name.
    /// This is only configured metadata, not actual executable-selection proof.
    fn matches_fixed_implicit_runc(&self) -> bool {
        self.name == REQUIRED_RUNTIME
            && self.options.as_ref().is_some_and(|options| {
                options.type_url == "containerd.runc.v1.Options" && options.value == "SAE="
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeRuntimeOptions {
    type_url: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeProcess {
    pid: Option<u32>,
    status: Option<NativeProcessStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct NativeProcessStatus {
    status: NativeStatus,
    exit_status: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum NativeStatus {
    Created,
    Running,
    Paused,
    Pausing,
    Stopped,
    Unknown,
}

/// Expected OCI process and resource controls, derived from the operator's
/// fixed worker recipe, never from a candidate's requested arguments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeOciIsolationPolicy {
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub uid: u32,
    pub gid: u32,
    pub additional_gids: Vec<u32>,
    pub memory_bytes: u64,
    pub cpu_quota_micros: u64,
    pub cpu_period_micros: u64,
    pub pids_limit: u64,
}

impl NativeOciIsolationPolicy {
    /// Check a separately rendered expected OCI value against its typed
    /// isolation policy. No runtime observation or launch authority is made.
    pub(crate) fn matches_expected_value(&self, expected: &serde_json::Value) -> bool {
        serde_json::from_value::<NativeOciSpec>(expected.clone())
            .is_ok_and(|spec| self.matches(&spec))
    }

    fn matches(&self, spec: &NativeOciSpec) -> bool {
        let process = &spec.process;
        let resources = &spec.linux.resources;
        let namespaces = &spec.linux.namespaces;
        let mut observed_types = std::collections::BTreeSet::new();
        let fresh_namespaces = namespaces.iter().all(|ns| {
            ns.path.as_deref().is_none_or(str::is_empty)
                && matches!(
                    ns.kind.as_str(),
                    "mount" | "pid" | "network" | "ipc" | "uts" | "cgroup" | "user"
                )
                && observed_types.insert(ns.kind.as_str())
        });
        let required_namespaces = ["mount", "pid", "network", "ipc", "uts", "cgroup"];
        !self.args.is_empty()
            && self.cwd.starts_with('/')
            && (1..=i64::MAX as u64).contains(&self.memory_bytes)
            && (1..=i64::MAX as u64).contains(&self.cpu_quota_micros)
            && self.cpu_period_micros > 0
            && (1..=i64::MAX as u64).contains(&self.pids_limit)
            && process.args == self.args
            && process.env == self.env
            && process.cwd == self.cwd
            && process.user.uid == self.uid
            && process.user.gid == self.gid
            && (self.additional_gids.is_empty() || self.additional_gids == [self.gid])
            && process.user.additional_gids == self.additional_gids
            && !process.terminal
            && process.no_new_privileges
            && process.capabilities.empty()
            && spec.root.readonly
            && fresh_namespaces
            && required_namespaces
                .iter()
                .all(|ns| observed_types.contains(ns))
            && resources.memory.limit == i64::try_from(self.memory_bytes).ok()
            && resources.memory.swap == i64::try_from(self.memory_bytes).ok()
            && resources.cpu.quota == i64::try_from(self.cpu_quota_micros).ok()
            && resources.cpu.period == Some(self.cpu_period_micros)
            && resources.pids.limit == i64::try_from(self.pids_limit).ok()
    }
}

#[derive(Deserialize)]
struct NativeOciSpec {
    process: NativeOciProcess,
    root: NativeOciRoot,
    linux: NativeOciLinux,
    #[serde(
        default,
        deserialize_with = "crate::docker_preflight::deserialize_unique_labels"
    )]
    annotations: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeOciProcess {
    args: Vec<String>,
    #[serde(default)]
    env: Vec<String>,
    cwd: String,
    user: NativeOciUser,
    #[serde(default)]
    terminal: bool,
    no_new_privileges: bool,
    capabilities: NativeOciCapabilities,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NativeOciUser {
    uid: u32,
    gid: u32,
    #[serde(default)]
    additional_gids: Vec<u32>,
}

#[derive(Deserialize)]
struct NativeOciRoot {
    readonly: bool,
}

#[derive(Deserialize)]
struct NativeOciCapabilities {
    #[serde(default)]
    bounding: Vec<String>,
    #[serde(default)]
    effective: Vec<String>,
    #[serde(default)]
    inheritable: Vec<String>,
    #[serde(default)]
    permitted: Vec<String>,
    #[serde(default)]
    ambient: Vec<String>,
}

impl NativeOciCapabilities {
    fn empty(&self) -> bool {
        [
            &self.bounding,
            &self.effective,
            &self.inheritable,
            &self.permitted,
            &self.ambient,
        ]
        .iter()
        .all(|set| set.is_empty())
    }
}

#[derive(Deserialize)]
struct NativeOciLinux {
    namespaces: Vec<NativeOciNamespace>,
    resources: NativeOciResources,
}

#[derive(Deserialize)]
struct NativeOciNamespace {
    #[serde(rename = "type")]
    kind: String,
    path: Option<String>,
}

#[derive(Deserialize)]
struct NativeOciResources {
    memory: NativeOciMemory,
    cpu: NativeOciCpu,
    pids: NativeOciPids,
}

#[derive(Deserialize)]
struct NativeOciMemory {
    limit: Option<i64>,
    swap: Option<i64>,
}

#[derive(Deserialize)]
struct NativeOciCpu {
    quota: Option<i64>,
    period: Option<u64>,
}

#[derive(Deserialize)]
struct NativeOciPids {
    limit: Option<i64>,
}

fn parse_bounded<T: serde::de::DeserializeOwned>(
    json: &[u8],
    max_bytes: usize,
) -> Result<T, ContainerdObservationError> {
    if json.len() > max_bytes {
        return Err(ContainerdObservationError::OutputLimit);
    }
    serde_json::from_slice(json).map_err(|_| ContainerdObservationError::InvalidResponse)
}

fn is_full_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_digest_image(image: &str) -> bool {
    image
        .rsplit_once("@sha256:")
        .is_some_and(|(repository, digest)| {
            !repository.is_empty()
                && !repository.contains('@')
                && repository
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._:-".contains(&b))
                && is_full_id(digest)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn daemon_identity() -> ContainerdDaemonIdentity {
        ContainerdDaemonIdentity {
            uuid: Uuid::new_v4(),
            pid: 42,
            pid_namespace_inode: 4026531836,
        }
    }

    fn fixture() -> (ContainerdScope, SupervisorIntent, String, String, Value) {
        let scope = ContainerdScope::new(Uuid::new_v4(), daemon_identity(), "overlayfs").unwrap();
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 1,
            fencing_token: 2,
        };
        let id = "a".repeat(64);
        let image = format!("example.invalid/worker@sha256:{}", "b".repeat(64));
        let mut labels = docker_intent_labels(&intent).unwrap();
        labels.insert("nerdctl/name".to_owned(), "synthetic".to_owned());
        let data = json!([{
            "ID": id, "Image": image, "Labels": labels, "Snapshotter": "overlayfs",
            "Runtime": {"Name": REQUIRED_RUNTIME, "Options": {
                "type_url":"containerd.runc.v1.Options", "value":"SAE="
            }}, "SandboxID": "",
            "Process": {"Pid": 42, "Status": {"Status": "running", "ExitStatus": 0}}
        }]);
        (scope, intent, id, image, data)
    }

    #[test]
    fn native_info_requires_explicit_pinned_target() {
        let (scope, _, _, _, _) = fixture();
        let mut info = json!({
            "Namespace": scope.namespace(), "Snapshotter": "overlayfs",
            "CgroupManager": "systemd", "Rootless": true,
            "Daemon": {"Server": {"uuid": scope.daemon.uuid, "pid": scope.daemon.pid, "pidns": scope.daemon.pid_namespace_inode}}
        });
        assert_eq!(
            scope.check_native_info(&serde_json::to_vec(&info).unwrap()),
            Ok(())
        );
        for (key, wrong) in [
            ("Namespace", json!("default")),
            ("Rootless", json!(false)),
            ("CgroupManager", json!("none")),
            ("Snapshotter", json!("native")),
            (
                "Daemon",
                json!({"Server": {"uuid": Uuid::new_v4(), "pid": scope.daemon.pid, "pidns": scope.daemon.pid_namespace_inode}}),
            ),
        ] {
            let original = std::mem::replace(&mut info[key], wrong);
            assert_eq!(
                scope.check_native_info(&serde_json::to_vec(&info).unwrap()),
                Err(ContainerdObservationError::TargetMismatch)
            );
            info[key] = original;
        }
        assert_eq!(
            scope.check_native_info(&vec![b' '; MAX_INFO_BYTES + 1]),
            Err(ContainerdObservationError::OutputLimit)
        );
    }

    #[test]
    fn native_inspect_checks_exact_identity_and_intent() {
        let (scope, intent, id, image, mut data) = fixture();
        let observe = |data: &Value| {
            scope.observe_native_container(&id, &intent, &image, &serde_json::to_vec(data).unwrap())
        };
        assert_eq!(
            observe(&data),
            Ok(ContainerdTaskObservation::Running { pid: 42 })
        );
        for (key, wrong) in [
            ("ID", json!("a")),
            ("Image", json!("example.invalid/latest")),
            ("Snapshotter", json!("native")),
            ("Runtime", json!({"Name":"another-runtime"})),
            ("SandboxID", json!("other-sandbox")),
            ("Labels", json!({})),
        ] {
            let original = std::mem::replace(&mut data[0][key], wrong);
            assert_eq!(
                observe(&data),
                Err(ContainerdObservationError::IdentityMismatch)
            );
            data[0][key] = original;
        }
        data[0]["Labels"]["io.mipsorcu.supervisor.unexpected"] = json!("extra");
        assert_eq!(
            observe(&data),
            Err(ContainerdObservationError::IdentityMismatch)
        );
    }

    #[test]
    fn all_task_observations_require_exact_fixed_runtime_options() {
        let (scope, intent, id, image, data) = fixture();
        let invalid = [
            (
                json!({"Name": REQUIRED_RUNTIME}),
                ContainerdObservationError::IdentityMismatch,
            ),
            (
                json!({"Name": REQUIRED_RUNTIME, "Options": null}),
                ContainerdObservationError::IdentityMismatch,
            ),
            (
                json!({"Name": REQUIRED_RUNTIME, "Options": {"type_url":"containerd.runc.v1.Options","value":""}}),
                ContainerdObservationError::IdentityMismatch,
            ),
            (
                json!({"Name": REQUIRED_RUNTIME, "Options": {"type_url":"another.Options","value":"SAE="}}),
                ContainerdObservationError::IdentityMismatch,
            ),
            // BinaryName bytes for /usr/bin/runc plus systemd_cgroup=true.
            (
                json!({"Name": REQUIRED_RUNTIME, "Options": {"type_url":"containerd.runc.v1.Options","value":"Mg0vdXNyL2Jpbi9ydW5jSAE="}}),
                ContainerdObservationError::IdentityMismatch,
            ),
            // Same systemd value but duplicate field 9.
            (
                json!({"Name": REQUIRED_RUNTIME, "Options": {"type_url":"containerd.runc.v1.Options","value":"SAFIAQ=="}}),
                ContainerdObservationError::IdentityMismatch,
            ),
            (
                json!({"Name": REQUIRED_RUNTIME, "Options": {"type_url":"containerd.runc.v1.Options","value":"SAE=","Other":true}}),
                ContainerdObservationError::InvalidResponse,
            ),
            (
                json!({"Name": REQUIRED_RUNTIME, "Options": data[0]["Runtime"]["Options"], "Other":true}),
                ContainerdObservationError::InvalidResponse,
            ),
        ];
        for (process, expected) in [
            (
                json!({"Pid":42,"Status":{"Status":"created"}}),
                Ok(ContainerdTaskObservation::Created),
            ),
            (
                json!({"Pid":42,"Status":{"Status":"running"}}),
                Ok(ContainerdTaskObservation::Running { pid: 42 }),
            ),
            (
                json!({"Pid":0,"Status":{"Status":"stopped","ExitStatus":0}}),
                Ok(ContainerdTaskObservation::StoppedReported { exit_status: 0 }),
            ),
            (json!(null), Err(ContainerdObservationError::StateUnknown)),
        ] {
            let mut changed = data.clone();
            changed[0]["Process"] = process;
            let bytes = serde_json::to_vec(&changed).unwrap();
            assert_eq!(
                scope.observe_native_container(&id, &intent, &image, &bytes),
                expected
            );
            assert_eq!(
                scope.check_native_container_identity(&id, &intent, &image, &bytes),
                Ok(())
            );
            for (runtime, error) in &invalid {
                changed[0]["Runtime"] = runtime.clone();
                let bytes = serde_json::to_vec(&changed).unwrap();
                assert_eq!(
                    scope.observe_native_container(&id, &intent, &image, &bytes),
                    Err(*error)
                );
                assert_eq!(
                    scope.check_native_container_identity(&id, &intent, &image, &bytes),
                    Err(*error)
                );
            }
        }
    }

    #[test]
    fn missing_or_ambiguous_task_is_not_stopped() {
        let (scope, intent, id, image, mut data) = fixture();
        let observe = |data: &Value| {
            scope.observe_native_container(&id, &intent, &image, &serde_json::to_vec(data).unwrap())
        };
        for process in [
            json!(null),
            json!({"Pid":42}),
            json!({"Status":{"Status":"unknown"}}),
            json!({"Status":{"Status":"running"}}),
            json!({"Pid":42,"Status":{"Status":"stopped","ExitStatus":0}}),
            json!({"Status":{"Status":"stopped"}}),
        ] {
            data[0]["Process"] = process;
            assert_eq!(
                observe(&data),
                Err(ContainerdObservationError::StateUnknown)
            );
        }
        // Actual nerdctl 2.3.5 native inspect before task creation entirely
        // omits Process. Do not turn this into a Created or stopped proof.
        data[0].as_object_mut().unwrap().remove("Process");
        assert_eq!(
            observe(&data),
            Err(ContainerdObservationError::StateUnknown)
        );
        data[0]["Process"] = json!({"Status":{"Status":"stopped","ExitStatus":0}});
        assert_eq!(
            observe(&data),
            Ok(ContainerdTaskObservation::StoppedReported { exit_status: 0 })
        );
        assert_eq!(
            observe(&json!([])),
            Err(ContainerdObservationError::InvalidResponse)
        );
        assert_eq!(
            observe(&json!([data[0], data[0]])),
            Err(ContainerdObservationError::InvalidResponse)
        );
    }

    #[test]
    fn duplicate_labels_and_identity_fields_are_rejected() {
        let (scope, intent, id, image, data) = fixture();
        let text = serde_json::to_string(&data).unwrap();
        let duplicate_label =
            text.replace("\"Labels\":{", "\"Labels\":{\"nerdctl/name\":\"other\",");
        let duplicate_id = text.replace("\"ID\":", &format!("\"ID\":\"{}\",\"ID\":", id));
        let duplicate_runtime_name =
            text.replace("\"Name\":", "\"Name\":\"io.containerd.runc.v2\",\"Name\":");
        let duplicate_option_value = text.replace("\"value\":", "\"value\":\"SAE=\",\"value\":");
        for input in [
            duplicate_label,
            duplicate_id,
            duplicate_runtime_name,
            duplicate_option_value,
        ] {
            assert_eq!(
                scope.observe_native_container(&id, &intent, &image, input.as_bytes()),
                Err(ContainerdObservationError::InvalidResponse)
            );
        }
    }

    #[test]
    fn native_oci_subset_rejects_weakened_isolation() {
        let (scope, intent, id, image, mut data) = fixture();
        let policy = NativeOciIsolationPolicy {
            args: vec!["/worker".into()],
            env: vec!["PATH=/usr/bin".into()],
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            additional_gids: vec![0],
            memory_bytes: 134217728,
            cpu_quota_micros: 50000,
            cpu_period_micros: 100000,
            pids_limit: 32,
        };
        let check = |data: &Value| {
            scope.check_native_oci_isolation(
                &id,
                &intent,
                &image,
                &policy,
                &serde_json::to_vec(data).unwrap(),
            )
        };
        assert_eq!(
            check(&data),
            Err(ContainerdObservationError::IsolationMismatch)
        );
        data[0]["Spec"] = json!({
            "process": {
                "args": ["/worker"], "env": ["PATH=/usr/bin"], "cwd": "/",
                "user": {"uid":0,"gid":0,"additionalGids":[0]}, "noNewPrivileges": true, "capabilities": {}
            },
            "root": {"readonly":true},
            "linux": {
                "namespaces": (["mount","pid","network","ipc","uts","cgroup"]
                    .map(|kind| json!({"type": kind}))),
                "resources": {
                    "memory":{"limit":134217728,"swap":134217728},
                    "cpu":{"quota":50000,"period":100000},
                    "pids":{"limit":32}
                }
            }
        });
        assert_eq!(check(&data), Ok(()));
        let mut altered_runtime = data.clone();
        altered_runtime[0]["Runtime"]["Options"]["value"] = json!("Mg0vdXNyL2Jpbi9ydW5jSAE=");
        assert_eq!(
            check(&altered_runtime),
            Err(ContainerdObservationError::IdentityMismatch)
        );
        for (pointer, wrong) in [
            ("/0/Spec/process/noNewPrivileges", json!(false)),
            (
                "/0/Spec/process/capabilities",
                json!({"effective":["CAP_SYS_ADMIN"]}),
            ),
            (
                "/0/Spec/process/user",
                json!({"uid":0,"gid":0,"additionalGids":[5]}),
            ),
            (
                "/0/Spec/process/env",
                json!(["PATH=/usr/bin", "SECRET=synthetic"]),
            ),
            ("/0/Spec/root/readonly", json!(false)),
            (
                "/0/Spec/linux/namespaces/2",
                json!({"type":"network","path":"/proc/1/ns/net"}),
            ),
            ("/0/Spec/linux/namespaces/2", json!({"type":"pid"})),
            ("/0/Spec/linux/resources/memory/limit", json!(-1)),
            ("/0/Spec/linux/resources/memory/swap", json!(268435456)),
            ("/0/Spec/process/user/additionalGids", json!([0, 0])),
            ("/0/Spec/process/user/additionalGids", json!([])),
            ("/0/Spec/linux/resources/cpu/quota", json!(100000)),
            ("/0/Spec/linux/resources/pids/limit", json!(-1)),
        ] {
            let original = std::mem::replace(data.pointer_mut(pointer).unwrap(), wrong);
            assert_eq!(
                check(&data),
                Err(ContainerdObservationError::IsolationMismatch),
                "{pointer}"
            );
            *data.pointer_mut(pointer).unwrap() = original;
        }
    }

    #[test]
    fn synthetic_cleanup_denies_other_state_paths_snapshots_and_ipc() {
        let (scope, intent, id, image, mut data) = fixture();
        let expected_dir = "/home/test/private/nerdctl-data/1935db59/containers/synthetic/id";
        let expected_name = "mipsorcu-synthetic";
        data[0]["SnapshotKey"] = json!(id);
        data[0]["Runtime"]["Options"] = json!({
            "type_url":"containerd.runc.v1.Options", "value":"SAE="
        });
        data[0]["Labels"]["nerdctl/state-dir"] = json!(expected_dir);
        data[0]["Labels"]["nerdctl/namespace"] = json!(scope.namespace());
        data[0]["Labels"]["nerdctl/name"] = json!(expected_name);
        data[0]["Labels"]["nerdctl/ipc"] = json!(r#"{"mode":"private"}"#);
        data[0]["Labels"]["nerdctl/networks"] = json!(r#"["none"]"#);
        data[0]["Labels"]["nerdctl/healthcheck"] = json!(r#"{"Test":["NONE"]}"#);
        let annotations = data[0]["Labels"].clone();
        data[0]["Spec"] = json!({
            "annotations": annotations,
            "process": {
                "args": ["/worker"], "env": ["PATH=/usr/bin"], "cwd": "/",
                "user": {"uid":0,"gid":0,"additionalGids":[0]}, "noNewPrivileges": true, "capabilities": {}
            },
            "root": {"readonly":true},
            "linux": {
                "namespaces": (["mount","pid","network","ipc","uts","cgroup"]
                    .map(|kind| json!({"type": kind}))),
                "resources": {
                    "memory":{"limit":134217728,"swap":134217728},
                    "cpu":{"quota":50000,"period":100000},
                    "pids":{"limit":32}
                }
            }
        });
        data[0]["Spec"]["annotations"]["nerdctl/domainname"] = json!("");
        let check = |data: &Value| {
            scope.check_native_synthetic_cleanup_identity(
                &id,
                &intent,
                &image,
                expected_dir,
                expected_name,
                &serde_json::to_vec(data).unwrap(),
            )
        };
        assert_eq!(check(&data), Ok(()));
        let mount_labels = [
            r#"{"Type":"bind","Source":"/private/gate","Destination":"/run/mipsorcu/start-gate","Mode":"ro,rprivate,bind","RW":false,"Propagation":"rprivate"}"#.to_owned(),
            r#"{"Type":"bind","Source":"/private/worker.sock","Destination":"/run/mipsorcu/worker-channel.sock","Mode":"ro,rprivate,bind","RW":false,"Propagation":"rprivate"}"#.to_owned(),
            r#"{"Type":"bind","Source":"/private/test-elf","Destination":"/run/mipsorcu/channel-fixture","Mode":"ro,rprivate,bind","RW":false,"Propagation":"rprivate"}"#.to_owned(),
        ];
        let mut channel = data.clone();
        for (i, mount) in mount_labels.iter().enumerate() {
            let key = format!("nerdctl/mounts.{i}");
            channel[0]["Labels"][&key] = json!(mount);
            channel[0]["Spec"]["annotations"][&key] = json!(mount);
        }
        let check_channel = |value: &Value| {
            scope.check_native_channel_cleanup_identity(
                &id,
                &intent,
                &image,
                expected_dir,
                expected_name,
                &mount_labels,
                &serde_json::to_vec(value).unwrap(),
            )
        };
        assert_eq!(check_channel(&channel), Ok(()));
        assert!(check(&channel).is_err());
        let mut changed_channel = channel.clone();
        changed_channel[0]["Labels"]["nerdctl/mounts.1"] = json!("replacement");
        changed_channel[0]["Spec"]["annotations"]["nerdctl/mounts.1"] = json!("replacement");
        assert!(check_channel(&changed_channel).is_err());
        channel[0]["Labels"]["nerdctl/mounts.3"] = json!("extra");
        channel[0]["Spec"]["annotations"]["nerdctl/mounts.3"] = json!("extra");
        assert!(check_channel(&channel).is_err());
        let validation_mounts = [
            r#"{"Type":"tmpfs","Source":"tmpfs","Destination":"/tmp","Mode":"rw,exec,nosuid,nodev,size=3g,mode=0700","RW":true,"Propagation":""}"#.to_owned(),
            r#"{"Type":"bind","Source":"/private/source","Destination":"/source","Mode":"ro,rprivate,bind","RW":false,"Propagation":"rprivate"}"#.to_owned(),
            mount_labels[0].clone(),
        ];
        let mut validation = data.clone();
        for (i, mount) in validation_mounts.iter().enumerate() {
            let key = format!("nerdctl/mounts.{i}");
            validation[0]["Labels"][&key] = json!(mount);
            validation[0]["Spec"]["annotations"][&key] = json!(mount);
        }
        let check_validation = |value: &Value| {
            scope.check_native_validation_cleanup_identity(
                &id,
                &intent,
                &image,
                expected_dir,
                expected_name,
                &validation_mounts,
                &serde_json::to_vec(value).unwrap(),
            )
        };
        assert_eq!(check_validation(&validation), Ok(()));
        // A real attach error can leave a nonempty runtime label. Never
        // interpret it as an allowed cleanup metadata mutation.
        for (label, annotation) in [(true, false), (false, true), (true, true)] {
            let mut changed = validation.clone();
            if label {
                changed[0]["Labels"]["nerdctl/error"] = json!("synthetic transport error");
            }
            if annotation {
                changed[0]["Spec"]["annotations"]["nerdctl/error"] =
                    json!("synthetic transport error");
            }
            assert_eq!(
                check_validation(&changed),
                Err(ContainerdObservationError::IdentityMismatch)
            );
        }
        for wrong in ["nerdctl/mounts.3", "nerdctl/mounts.01", "nerdctl/mounts.99"] {
            let mut changed = validation.clone();
            changed[0]["Labels"][wrong] = json!("extra");
            changed[0]["Spec"]["annotations"][wrong] = json!("extra");
            assert!(check_validation(&changed).is_err());
        }
        let mut changed = validation.clone();
        changed[0]["Labels"]["nerdctl/mounts.0"] = json!("replacement");
        changed[0]["Spec"]["annotations"]["nerdctl/mounts.0"] = json!("replacement");
        assert!(check_validation(&changed).is_err());
        // Exact disabled label from the installed version is valid, but
        // an independently equal active/extended healthcheck is not.
        for wrong in [
            r#"{"Test":["CMD-SHELL","echo unsafe"]}"#,
            r#"{"Test":["NONE"],"Interval":1}"#,
            r#"{"Test":["NONE"],"Test":["NONE"]}"#,
        ] {
            let mut changed = data.clone();
            changed[0]["Labels"]["nerdctl/healthcheck"] = json!(wrong);
            changed[0]["Spec"]["annotations"]["nerdctl/healthcheck"] = json!(wrong);
            assert_eq!(
                check(&changed),
                Err(ContainerdObservationError::IdentityMismatch)
            );
        }
        let mut changed = data.clone();
        changed[0]["Labels"]["nerdctl/pid-file"] = json!("/outside");
        changed[0]["Spec"]["annotations"]["nerdctl/pid-file"] = json!("/outside");
        assert_eq!(
            check(&changed),
            Err(ContainerdObservationError::IdentityMismatch)
        );
        let mut annotation_only = data.clone();
        annotation_only[0]["Spec"]["annotations"]["nerdctl/state-dir"] = json!("/outside");
        assert_eq!(
            check(&annotation_only),
            Err(ContainerdObservationError::IdentityMismatch)
        );
        for (pointer, wrong) in [
            ("/0/SnapshotKey", json!("other")),
            ("/0/Runtime/Options/value", json!("")),
            ("/0/Runtime/Options/type_url", json!("other")),
            ("/0/Labels/nerdctl~1state-dir", json!("/home/test")),
            ("/0/Labels/nerdctl~1namespace", json!("default")),
            ("/0/Labels/nerdctl~1name", json!("other-service")),
            (
                "/0/Labels/nerdctl~1ipc",
                json!(r#"{"mode":"private","hostShmPath":"/"}"#),
            ),
            ("/0/Labels/nerdctl~1networks", json!(r#"["bridge"]"#)),
        ] {
            let old = std::mem::replace(data.pointer_mut(pointer).unwrap(), wrong);
            assert_eq!(
                check(&data),
                Err(ContainerdObservationError::IdentityMismatch),
                "{pointer}"
            );
            *data.pointer_mut(pointer).unwrap() = old;
        }
    }

    #[test]
    fn invalid_scope_and_short_ids_fail_closed() {
        assert!(ContainerdScope::new(Uuid::nil(), daemon_identity(), "overlayfs").is_err());
        assert!(
            ContainerdScope::new(
                Uuid::new_v4(),
                ContainerdDaemonIdentity {
                    uuid: Uuid::nil(),
                    ..daemon_identity()
                },
                "overlayfs"
            )
            .is_err()
        );
        assert!(ContainerdScope::new(Uuid::new_v4(), daemon_identity(), " arbitrary").is_err());
        let (scope, intent, id, image, data) = fixture();
        let bytes = serde_json::to_vec(&data).unwrap();
        assert!(
            scope
                .observe_native_container(&id[..12], &intent, &image, &bytes)
                .is_err()
        );
        assert!(
            scope
                .observe_native_container(&id, &intent, "worker:latest", &bytes)
                .is_err()
        );
    }
}

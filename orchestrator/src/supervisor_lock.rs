//! Cross-process single-owner lock for a supervisor instance.
//!
//! The operator must create and protect the directory before calling
//! [`acquire`]. This module does not treat process death or a
//! released OS lock as proof that a prior supervisor stopped cleanly.

use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(any(not(target_os = "linux"), test))]
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
use uuid::Uuid;

#[cfg(target_os = "linux")]
use crate::postgres::{Lease, RecoveryVerifier};

const LOCK_FILE: &str = ".mipsorcu-supervisor.lock";
#[cfg(target_os = "linux")]
const WORKER_LEASE_FILE: &str = ".mipsorcu-supervisor.worker-lease";
#[cfg(target_os = "linux")]
const SEALED_LEASE_FILE: &str = ".mipsorcu-supervisor.sealed-lease";
#[cfg(target_os = "linux")]
const WORKER_DOCKER_SOCKET_FILE: &str = ".mipsorcu-supervisor.docker-socket";
#[cfg(target_os = "linux")]
const WORKER_CONTAINERD_TARGET_FILE: &str = ".mipsorcu-supervisor.containerd-target";
#[cfg(target_os = "linux")]
const CONTAINERD_START_PREFIX: &str = ".mipsorcu-supervisor.containerd-start-";
#[cfg(target_os = "linux")]
const CONTAINERD_DISCARD_PREFIX: &str = ".mipsorcu-supervisor.containerd-discard-";
#[cfg(target_os = "linux")]
const CONTAINERD_VALIDATION_SPEC_PREFIX: &str = ".mipsorcu-supervisor.containerd-validation-spec-";
#[cfg(target_os = "linux")]
const CONTAINERD_REVIEW_SPEC_PREFIX: &str = ".mipsorcu-supervisor.containerd-review-spec-";
#[cfg(target_os = "linux")]
const MAX_NATIVE_REVIEW_SPEC_BYTES: u64 = 2048;
#[cfg(target_os = "linux")]
const CONTAINERD_HELD_STOP_PREFIX: &str = ".mipsorcu-supervisor.containerd-held-stop-";
#[cfg(target_os = "linux")]
const MAX_NATIVE_HELD_STOP_BYTES: u64 = 2048;
#[cfg(target_os = "linux")]
const MAX_WORKER_LEASE_BYTES: u64 = 2048;
#[cfg(target_os = "linux")]
const MAX_WORKER_DOCKER_SOCKET_BYTES: u64 = 1024;
#[cfg(target_os = "linux")]
const INTENT_FILE: &str = ".mipsorcu-supervisor.intent";
#[cfg(target_os = "linux")]
const LEGACY_INTENT_MAGIC: &[u8; 8] = b"MIPINT01";
#[cfg(target_os = "linux")]
const INTENT_MAGIC: &[u8; 8] = b"MIPINT02";
#[cfg(target_os = "linux")]
const INTENT_BYTES: usize = 53;
#[cfg(target_os = "linux")]
const BINDING_PREFIX: &str = ".mipsorcu-supervisor.binding-";
#[cfg(target_os = "linux")]
const STOPPED_PREFIX: &str = ".mipsorcu-supervisor.stopped-";
#[cfg(target_os = "linux")]
const CONTAINER_BINDING_PREFIX: &str = ".mipsorcu-supervisor.container-";
#[cfg(target_os = "linux")]
const WORKSPACE_TASK_PREFIX: &str = ".mipsorcu-supervisor.workspace-task-";
#[cfg(target_os = "linux")]
const RESOLVED_PREFIX: &str = ".mipsorcu-supervisor.resolved-";
#[cfg(target_os = "linux")]
const INFERENCE_PAIR_PREFIX: &str = ".mipsorcu-supervisor.inference-pair-";
#[cfg(target_os = "linux")]
const MAX_INFERENCE_PAIR_BYTES: u64 = 1024;
#[cfg(target_os = "linux")]
const GATEWAY_INTENT_PREFIX: &str = ".mipsorcu-supervisor.gateway-intent-";
#[cfg(target_os = "linux")]
const GATEWAY_STARTED_PREFIX: &str = ".mipsorcu-supervisor.gateway-started-";
#[cfg(target_os = "linux")]
const GATEWAY_STOPPED_PREFIX: &str = ".mipsorcu-supervisor.gateway-stopped-";
#[cfg(target_os = "linux")]
const MAX_GATEWAY_RECORD_BYTES: u64 = 1024;

#[cfg(target_os = "linux")]
const COMPILE_PREFIX: &str = ".mipsorcu-supervisor.compile-";
#[cfg(target_os = "linux")]
const COMPILE_MAGIC: &[u8; 8] = b"MIPCMP01";
#[cfg(target_os = "linux")]
const COMPILE_BYTES: usize = 41;
#[cfg(target_os = "linux")]
const GATE_PREFIX: &str = ".mipsorcu-gate-";
#[cfg(target_os = "linux")]
const MAX_BINDING_BYTES: u64 = 2048;
#[cfg(target_os = "linux")]
const MAX_CONTAINER_BINDING_BYTES: u64 = 512;
#[cfg(target_os = "linux")]
const MAX_WORKSPACE_BINDING_BYTES: u64 = 256;
#[cfg(target_os = "linux")]
const MAX_WORKSPACE_BINDINGS: usize = 4096;
#[cfg(target_os = "linux")]
const MAX_WORKSPACE_SCAN_ENTRIES: usize = 16_384;

/// Durable identity and requested limits for one started container.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorBinding {
    pub intent: SupervisorIntent,
    pub container_id: String,
    pub cgroup_path: String,
    pub cgroup_device: u64,
    pub cgroup_inode: u64,
    pub memory_bytes: u64,
    pub cpu_quota_micros: u64,
    pub cpu_period_micros: u64,
    pub pids_limit: u64,
}

/// Opaque, process-local evidence for one durable task/workspace binding.
/// The immutable manifest lives beside the supervisor lock. The path and
/// directory identities are intentionally not exposed as fields to callers.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub(crate) struct WorkspaceBinding {
    task_id: Uuid,
    path: PathBuf,
    workspace_device: u64,
    workspace_inode: u64,
    parent_device: u64,
    parent_inode: u64,
}

#[cfg(target_os = "linux")]
impl WorkspaceBinding {
    pub(crate) fn task_id(&self) -> Uuid {
        self.task_id
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DurableWorkspaceBinding {
    version: u32,
    task_id: Uuid,
    device: u64,
    inode: u64,
    parent_device: u64,
    parent_inode: u64,
}

/// Durable identity for a container created for an unresolved operation.
/// This record identifies a container only; it does not authorize starting,
/// stopping, deleting, or replaying it.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SupervisorContainerBinding {
    pub(crate) intent: SupervisorIntent,
    pub(crate) container_id: String,
}

/// The immutable relation is registered before either worker is dispatched.
/// Both intents are in the same lease and differ by their operation identity.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InferenceIntentPair {
    pub(crate) parent: SupervisorIntent,
    pub(crate) child: SupervisorIntent,
}

#[cfg(target_os = "linux")]
impl InferenceIntentPair {
    fn valid_for(&self, identity: &WorkerLeaseIdentity, parent_id: Uuid) -> bool {
        self.parent.operation_id == parent_id
            && !parent_id.is_nil()
            && !self.child.operation_id.is_nil()
            && self.parent.operation_id != self.child.operation_id
            && self.parent.task_id == self.child.task_id
            && self.parent.attempt == self.child.attempt
            && self.parent.fencing_token == self.child.fencing_token
            && identity.includes(self.parent)
            && identity.includes(self.child)
    }
}

/// A one-time, lease-bound gateway reservation. Only the locked
/// supervisor may create one; a task or result cannot choose it.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GatewayRegistration {
    intent: SupervisorIntent,
    provider: crate::agent::Provider,
    nonce: Uuid,
    policy_digest: [u8; 32],
}

#[cfg(target_os = "linux")]
impl GatewayRegistration {
    pub(crate) fn intent(&self) -> SupervisorIntent {
        self.intent
    }
    pub(crate) fn provider(&self) -> crate::agent::Provider {
        self.provider
    }
    pub(crate) fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }
    fn valid_for(&self, identity: &WorkerLeaseIdentity, operation_id: Uuid) -> bool {
        self.intent.operation_id == operation_id
            && !operation_id.is_nil()
            && !self.nonce.is_nil()
            && identity.includes(self.intent)
            && matches!(
                self.provider,
                crate::agent::Provider::Codex | crate::agent::Provider::Claude
            )
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct GatewaySocketRecord {
    registration: GatewayRegistration,
    socket_digest: [u8; 32],
}

/// Gateway termination proves the network path is closed even if its
/// outcome was abnormal. A verdict requires the stronger normal flag.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct GatewayStoppedRecord {
    socket: GatewaySocketRecord,
    normal_shutdown: bool,
    // Legacy records omit this field: absence is unknown, never false.
    // This reports a local Unix accept, not upstream delivery or usage.
    // In particular no value authorizes completing an ambiguous operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted_connection: Option<bool>,
}

/// Opaque evidence of a durable observation of the stopped container and its empty cgroup.
#[cfg(target_os = "linux")]
pub struct VerifiedContainerStop {
    intent: SupervisorIntent,
    container_id: String,
}

/// Opaque evidence that an operation is still in its durable pre-dispatch
/// phase and has no recorded container identity.
#[cfg(target_os = "linux")]
pub(crate) struct VerifiedNeverDispatched {
    intent: SupervisorIntent,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IntentPhase {
    Prepared,
    CreateMayHaveBeenSent,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct IntentRecord {
    intent: SupervisorIntent,
    phase: IntentPhase,
}

/// A held cross-process lock for one supervisor.
///
/// `directory` must be an existing operator-managed directory owned by the
/// current user with mode `0700`. The lock file is persistent and must not be
/// removed or replaced while supervisors may be running. The lock prevents
/// concurrent cooperating processes; it does not defend against a malicious
/// process running as the same user, which can bypass ordinary file access
/// controls.
pub struct SupervisorLock {
    file: File,
    #[cfg(target_os = "linux")]
    directory: File,
    #[cfg(target_os = "linux")]
    directory_path: PathBuf,
    #[cfg(target_os = "linux")]
    operation_state: Mutex<()>,
}

impl Drop for SupervisorLock {
    fn drop(&mut self) {
        // A concurrently spawned child can hold the same open file description
        // until exec. Closing our descriptor alone would leave its lock active.
        // On error, close still runs and a subsequent try_lock fails closed.
        let _ = self.file.unlock();
    }
}

/// Non-secret identifiers for one operation whose execution may be ambiguous
/// after a supervisor crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorIntent {
    pub task_id: Uuid,
    pub operation_id: Uuid,
    pub attempt: u32,
    pub fencing_token: u64,
}

/// Outcome observed for the fixed offline Cargo check after verified stop.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateCompileStatus {
    Passed,
    CargoFailed,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerLeaseIdentity {
    task_id: Uuid,
    owner: String,
    fencing_token: i64,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerDockerSocketPin {
    version: u32,
    identity: WorkerLeaseIdentity,
    socket_fingerprint: [u8; 32],
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct WorkerContainerdTargetPin {
    version: u32,
    identity: WorkerLeaseIdentity,
    target_fingerprint: [u8; 32],
}

/// Unlike create, a native containerd start may create a task and execute
/// code. A persisted marker is never permission to retransmit start.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerdStartPhase {
    NotRecorded,
    MayHaveBeenSent,
    DiscardMayHaveBeenSent,
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ContainerdStartRecord {
    version: u32,
    intent: SupervisorIntent,
    container_id: String,
    target_fingerprint: [u8; 32],
}

/// A normalized template pin can key a deterministic receipt before create;
/// the rendered OCI and recipe include per-operation paths and the actual CID
/// and are recorded separately as immutable evidence, not a lookup key.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NativeDataPurpose {
    Validate,
    PatchApply,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeValidationSpecBinding {
    pub(crate) purpose: NativeDataPurpose,
    pub(crate) template_digest: [u8; 32],
    pub(crate) rendered_spec_digest: [u8; 32],
    pub(crate) recipe_fingerprint: [u8; 32],
    pub(crate) receipt_digest: [u8; 32],
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ContainerdValidationSpecRecord {
    start_identity: ContainerdStartRecord,
    spec: NativeValidationSpecBinding,
}

/// Native Review identity is not a Cargo receipt. It separately binds the
/// disclosed request, exact gateway registration and the worker channel.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeReviewSpecBinding {
    // Explicitly role-bound; older unqualified records without a role
    // cannot be reinterpreted as authorization for another provider.
    pub(crate) role: crate::native_claude_channel_worker::NativeReadRole,
    pub(crate) template_digest: [u8; 32],
    pub(crate) rendered_spec_digest: [u8; 32],
    pub(crate) recipe_fingerprint: [u8; 32],
    pub(crate) request_binding_digest: [u8; 32],
    pub(crate) gateway_policy_digest: [u8; 32],
    pub(crate) gateway_socket_digest: [u8; 32],
    pub(crate) channel_socket_digest: [u8; 32],
}

#[cfg(target_os = "linux")]
#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ContainerdReviewSpecRecord {
    start_identity: ContainerdStartRecord,
    spec: NativeReviewSpecBinding,
}

/// Native validation proof includes the exact pinned OCI, immutable receipt
/// key, independent exit and memory counters. Absence is never success.
#[cfg(target_os = "linux")]
fn native_validation_diagnostic_matches(
    diagnostic: &serde_json::Value,
    spec: &ContainerdValidationSpecRecord,
    status: CandidateCompileStatus,
) -> bool {
    let expected_exit = match status {
        CandidateCompileStatus::Passed => 0,
        CandidateCompileStatus::CargoFailed => 101,
    };
    let baseline = diagnostic.pointer("/held/validation_memory/baseline");
    let final_counters = diagnostic.pointer("/held/validation_memory/final_counters");
    let clean_counters = baseline.is_some_and(|baseline| {
        Some(baseline) == final_counters
            && ["oom", "kills", "groups"].iter().all(|key| {
                baseline
                    .get(key)
                    .and_then(serde_json::Value::as_u64)
                    .is_some()
            })
    });
    spec.spec.purpose == NativeDataPurpose::Validate
        && clean_counters
        && diagnostic
            .get("version")
            .and_then(serde_json::Value::as_u64)
            == Some(2)
        && diagnostic.get("intent") == Some(&serde_json::json!(spec.start_identity.intent))
        && diagnostic
            .get("container_id")
            .and_then(serde_json::Value::as_str)
            == Some(&spec.start_identity.container_id)
        && diagnostic.get("target_fingerprint")
            == Some(&serde_json::json!(spec.start_identity.target_fingerprint))
        && diagnostic
            .get("pidfd_reaped")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && diagnostic
            .get("exit_status")
            .and_then(serde_json::Value::as_u64)
            == Some(expected_exit)
        && diagnostic.get("validation_spec") == Some(&serde_json::json!(spec.spec))
        && diagnostic
            .pointer("/held/validation_memory/outcome")
            .and_then(serde_json::Value::as_str)
            == Some("clean")
}

#[cfg(target_os = "linux")]
impl WorkerLeaseIdentity {
    fn matches(&self, task_id: Uuid, owner: &str, fencing_token: i64) -> bool {
        self.task_id == task_id && self.owner == owner && self.fencing_token == fencing_token
    }

    fn includes(&self, intent: SupervisorIntent) -> bool {
        self.task_id == intent.task_id
            && u64::try_from(self.fencing_token).ok() == Some(intent.fencing_token)
    }

    fn validate(&self) -> Result<(), SupervisorLockError> {
        if self.task_id.is_nil()
            || self.owner.trim().is_empty()
            || self.owner.len() > 255
            || self.owner.chars().any(char::is_control)
            || self.fencing_token <= 0
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }
}

/// Recovery proof for one dedicated, durably sealed supervisor lease.
/// An owned lock keeps the scope exclusive through the database operation.
#[cfg(target_os = "linux")]
pub struct SealedWorkerLease {
    identity: WorkerLeaseIdentity,
    scope_fingerprint: [u8; 32],
    _lock: Arc<SupervisorLock>,
}

#[cfg(target_os = "linux")]
impl SealedWorkerLease {
    pub(crate) fn scope_fingerprint(&self) -> &[u8; 32] {
        &self.scope_fingerprint
    }
}

#[cfg(target_os = "linux")]
impl RecoveryVerifier for SealedWorkerLease {
    fn sealed_worker_lease(&self) -> Option<&SealedWorkerLease> {
        Some(self)
    }

    fn verify_stopped(
        &self,
        task_id: Uuid,
        old_owner: &str,
        expired_fencing_token: i64,
    ) -> Option<serde_json::Value> {
        self.identity
            .matches(task_id, old_owner, expired_fencing_token)
            .then(|| serde_json::json!({"supervisor_verified_worker_tree_stopped": true}))
    }
}

/// Safe, path-free failure categories for supervisor lock acquisition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorLockError {
    /// The operator-managed directory failed its ownership or mode checks.
    UnsafeDirectory,
    /// The persistent lock file failed its type, ownership, mode, or identity checks.
    UnsafeLockFile,
    /// Another process currently owns the lock.
    AlreadyHeld,
    /// A previous operation still occupies the single durable intent slot.
    IntentAlreadyExists,
    /// The intent file failed its type, ownership, mode, or identity checks.
    UnsafeIntentFile,
    /// Durable intent recording is supported only on Linux.
    UnsupportedPlatform,
    /// Required intent identifiers or fencing token were invalid.
    InvalidIntent,
    /// The durable intent record is malformed or changed while it was read.
    InvalidIntentRecord,
    /// An operating-system operation failed.
    Io,
}

impl Display for SupervisorLockError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::UnsafeDirectory => {
                "supervisor lock directory is not private and owned by this user"
            }
            Self::UnsafeLockFile => "supervisor lock file is not a safe regular file",
            Self::AlreadyHeld => "another supervisor already holds the lock",
            Self::IntentAlreadyExists => "an unresolved supervisor intent already exists",
            Self::UnsafeIntentFile => "supervisor intent file is not a safe regular file",
            Self::UnsupportedPlatform => "durable supervisor intent is supported only on Linux",
            Self::InvalidIntent => "supervisor intent identifiers are invalid",
            Self::InvalidIntentRecord => "supervisor intent record is invalid",
            Self::Io => "supervisor lock operation failed",
        })
    }
}

impl Error for SupervisorLockError {}

/// Acquires the persistent lock file in an operator-managed private directory.
///
/// The directory must already exist, be owned by the effective user, and have
/// mode `0700`. The lock file is created exclusively when absent; existing
/// files are opened without truncation and validated before and after opening.
/// A nonblocking OS lock is held until this value is dropped. This API neither
/// removes the file nor interprets a released lock as evidence of clean
/// shutdown. Access controls do not protect against hostile same-user processes.
pub fn acquire(directory: &Path) -> Result<SupervisorLock, SupervisorLockError> {
    let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
    if uid == 0 {
        return Err(SupervisorLockError::UnsafeDirectory);
    }
    let directory_metadata =
        fs::symlink_metadata(directory).map_err(|_| SupervisorLockError::Io)?;
    validate_directory(&directory_metadata, uid)?;

    let lock_path = directory.join(LOCK_FILE);
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)
    {
        Ok(file) => {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|_| SupervisorLockError::Io)?;
            file
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let before = fs::symlink_metadata(&lock_path).map_err(|_| SupervisorLockError::Io)?;
            validate_lock_metadata(&before, uid)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|_| SupervisorLockError::Io)?;
            let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
            validate_lock_metadata(&opened, uid)?;
            let after = fs::symlink_metadata(&lock_path).map_err(|_| SupervisorLockError::Io)?;
            validate_lock_metadata(&after, uid)?;
            if !same_file(&before, &opened) || !same_file(&opened, &after) {
                return Err(SupervisorLockError::UnsafeLockFile);
            }
            file
        }
        Err(_) => return Err(SupervisorLockError::Io),
    };

    let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
    validate_lock_metadata(&opened, uid)?;
    let current = fs::symlink_metadata(&lock_path).map_err(|_| SupervisorLockError::Io)?;
    validate_lock_metadata(&current, uid)?;
    if !same_file(&opened, &current) {
        return Err(SupervisorLockError::UnsafeLockFile);
    }

    match file.try_lock() {
        Ok(()) => {
            #[cfg(target_os = "linux")]
            let (directory, directory_path) = {
                let directory_file = File::open(directory).map_err(|_| SupervisorLockError::Io)?;
                let opened_directory = directory_file
                    .metadata()
                    .map_err(|_| SupervisorLockError::Io)?;
                let current_directory =
                    fs::symlink_metadata(directory).map_err(|_| SupervisorLockError::Io)?;
                if !same_file(&directory_metadata, &opened_directory)
                    || !same_file(&opened_directory, &current_directory)
                {
                    return Err(SupervisorLockError::UnsafeDirectory);
                }
                (directory_file, directory.to_path_buf())
            };
            Ok(SupervisorLock {
                file,
                #[cfg(target_os = "linux")]
                directory,
                #[cfg(target_os = "linux")]
                directory_path,
                #[cfg(target_os = "linux")]
                operation_state: Mutex::new(()),
            })
        }
        Err(TryLockError::WouldBlock) => Err(SupervisorLockError::AlreadyHeld),
        Err(TryLockError::Error(_)) => Err(SupervisorLockError::Io),
    }
}

/// The workspace's private parent is shared by all supervisor leases for the task.
#[cfg(target_os = "linux")]
pub(crate) fn acquire_workspace_registry(
    workspace: &Path,
) -> Result<(SupervisorLock, PathBuf), SupervisorLockError> {
    let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
    let (workspace, _, expected_parent) = inspect_task_workspace(workspace, uid)?;
    let parent = workspace
        .parent()
        .ok_or(SupervisorLockError::UnsafeDirectory)?;
    let registry = acquire(parent)?;
    let opened_parent = registry
        .directory
        .metadata()
        .map_err(|_| SupervisorLockError::Io)?;
    if !same_file(&expected_parent, &opened_parent) {
        return Err(SupervisorLockError::UnsafeDirectory);
    }
    Ok((registry, workspace))
}

impl SupervisorLock {
    /// Checks that a caller's state directory is the directory protected by
    /// this lock. The check is read-only and compares the open directory
    /// identity with both paths before and after opening the requested path.
    /// As with lock acquisition, replacement of trusted parent path components
    /// by a hostile same-user process is outside this mechanism's protection
    /// boundary.
    #[cfg(target_os = "linux")]
    pub(crate) fn validate_state_directory(
        &self,
        state_directory: &Path,
    ) -> Result<(), SupervisorLockError> {
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        // Strip trailing separators and `.` components before lstat-style
        // checks so a final symlink cannot be hidden by a path ending in `/`.
        let state_directory = state_directory.components().collect::<PathBuf>();
        let locked_opened = self
            .directory
            .metadata()
            .map_err(|_| SupervisorLockError::Io)?;
        validate_directory(&locked_opened, uid)?;
        let locked_before =
            fs::symlink_metadata(&self.directory_path).map_err(|_| SupervisorLockError::Io)?;
        validate_directory(&locked_before, uid)?;
        if !same_file(&locked_opened, &locked_before) {
            return Err(SupervisorLockError::UnsafeDirectory);
        }

        let requested_before =
            fs::symlink_metadata(&state_directory).map_err(|_| SupervisorLockError::Io)?;
        validate_directory(&requested_before, uid)?;
        if !same_file(&locked_opened, &requested_before) {
            return Err(SupervisorLockError::UnsafeDirectory);
        }

        let requested_opened = File::open(&state_directory).map_err(|_| SupervisorLockError::Io)?;
        let requested_metadata = requested_opened
            .metadata()
            .map_err(|_| SupervisorLockError::Io)?;
        validate_directory(&requested_metadata, uid)?;
        let requested_after =
            fs::symlink_metadata(&state_directory).map_err(|_| SupervisorLockError::Io)?;
        validate_directory(&requested_after, uid)?;
        if !same_file(&requested_before, &requested_metadata)
            || !same_file(&requested_metadata, &requested_after)
            || !same_file(&locked_opened, &requested_metadata)
        {
            return Err(SupervisorLockError::UnsafeDirectory);
        }

        let locked_after =
            fs::symlink_metadata(&self.directory_path).map_err(|_| SupervisorLockError::Io)?;
        validate_directory(&locked_after, uid)?;
        if !same_file(&locked_opened, &locked_after) {
            return Err(SupervisorLockError::UnsafeDirectory);
        }
        Ok(())
    }

    /// Bind a task UUID and an existing private workspace directory in both
    /// directions. A new binding is accepted only while the workspace is
    /// empty. Once the manifest is durable, later stages may reuse the same
    /// workspace with user data present.
    #[cfg(target_os = "linux")]
    pub(crate) fn bind_task_workspace(
        &self,
        task_id: Uuid,
        workspace: &Path,
    ) -> Result<WorkspaceBinding, SupervisorLockError> {
        self.bind_task_workspace_with_sync(task_id, workspace, File::sync_all, File::sync_all)
    }

    #[cfg(target_os = "linux")]
    fn bind_task_workspace_with_sync<F, D>(
        &self,
        task_id: Uuid,
        workspace: &Path,
        mut sync_file: F,
        mut sync_directory: D,
    ) -> Result<WorkspaceBinding, SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if task_id.is_nil() {
            return Err(SupervisorLockError::InvalidIntent);
        }

        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        let (path, workspace_metadata, parent_metadata) = inspect_task_workspace(workspace, uid)?;
        let record = DurableWorkspaceBinding {
            version: 1,
            task_id,
            device: workspace_metadata.dev(),
            inode: workspace_metadata.ino(),
            parent_device: parent_metadata.dev(),
            parent_inode: parent_metadata.ino(),
        };
        let task_path = self.workspace_task_path(task_id);
        let records = self.read_all_workspace_records()?;
        let is_new_binding =
            if let Some(existing) = records.iter().find(|existing| existing.task_id == task_id) {
                if *existing != record {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                false
            } else {
                if records.len() >= MAX_WORKSPACE_BINDINGS
                    || records.iter().any(|existing| {
                        existing.parent_device != record.parent_device
                            || existing.parent_inode != record.parent_inode
                    })
                    || records.iter().any(|existing| {
                        existing.device == record.device && existing.inode == record.inode
                    })
                    || !workspace_is_empty(&path)?
                {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                self.ensure_workspace_record(
                    &task_path,
                    &record,
                    false,
                    &mut sync_file,
                    &mut sync_directory,
                )?;
                true
            };

        // Re-sync an existing or just-created record. This makes a retry after
        // a failed directory sync durable before a caller can start a worker.
        self.ensure_workspace_record(
            &task_path,
            &record,
            true,
            &mut sync_file,
            &mut sync_directory,
        )?;
        if is_new_binding && !workspace_is_empty(&path)? {
            return Err(SupervisorLockError::UnsafeDirectory);
        }

        let binding = WorkspaceBinding {
            task_id,
            path,
            workspace_device: workspace_metadata.dev(),
            workspace_inode: workspace_metadata.ino(),
            parent_device: parent_metadata.dev(),
            parent_inode: parent_metadata.ino(),
        };
        self.verify_workspace_binding(&binding, uid)?;
        Ok(binding)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn verify_task_workspace(
        &self,
        binding: &WorkspaceBinding,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        self.verify_workspace_binding(binding, uid)
    }

    #[cfg(target_os = "linux")]
    fn verify_workspace_binding(
        &self,
        binding: &WorkspaceBinding,
        uid: u32,
    ) -> Result<(), SupervisorLockError> {
        let (path, workspace_metadata, parent_metadata) =
            inspect_task_workspace(&binding.path, uid)?;
        if path != binding.path
            || workspace_metadata.dev() != binding.workspace_device
            || workspace_metadata.ino() != binding.workspace_inode
            || parent_metadata.dev() != binding.parent_device
            || parent_metadata.ino() != binding.parent_inode
        {
            return Err(SupervisorLockError::UnsafeDirectory);
        }
        let record = DurableWorkspaceBinding {
            version: 1,
            task_id: binding.task_id,
            device: binding.workspace_device,
            inode: binding.workspace_inode,
            parent_device: binding.parent_device,
            parent_inode: binding.parent_inode,
        };
        let records = self.read_all_workspace_records()?;
        if records
            .iter()
            .filter(|candidate| candidate.task_id == binding.task_id)
            .count()
            != 1
            || !records.contains(&record)
            || records.iter().any(|candidate| {
                candidate.task_id != binding.task_id
                    && candidate.device == binding.workspace_device
                    && candidate.inode == binding.workspace_inode
            })
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn ensure_workspace_record<F, D>(
        &self,
        path: &Path,
        record: &DurableWorkspaceBinding,
        must_exist: bool,
        sync_file: &mut F,
        sync_directory: &mut D,
    ) -> Result<(), SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        match fs::symlink_metadata(path) {
            Ok(before) => {
                self.validate_owned_file(path, &before)?;
                if self.read_workspace_record(path)? != Some(*record) {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .map_err(|_| SupervisorLockError::Io)?;
                let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
                self.validate_owned_file(path, &opened)?;
                if !same_file(&before, &opened) {
                    return Err(SupervisorLockError::UnsafeIntentFile);
                }
                self.sync_owned_record(path, &file, &opened, sync_file, sync_directory)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && !must_exist => {
                let bytes = serde_json::to_vec(record)
                    .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(|_| SupervisorLockError::Io)?;
                let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
                self.validate_owned_file(path, &opened)?;
                file.write_all(&bytes)
                    .map_err(|_| SupervisorLockError::Io)?;
                self.sync_owned_record(path, &file, &opened, sync_file, sync_directory)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(SupervisorLockError::InvalidIntentRecord)
            }
            Err(_) => Err(SupervisorLockError::Io),
        }
    }

    #[cfg(target_os = "linux")]
    fn read_workspace_record(
        &self,
        path: &Path,
    ) -> Result<Option<DurableWorkspaceBinding>, SupervisorLockError> {
        let before = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SupervisorLockError::Io),
        };
        self.validate_owned_file(path, &before)?;
        if before.len() == 0 || before.len() > MAX_WORKSPACE_BINDING_BYTES {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)?;
        if !same_file(&before, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        let mut bytes = Vec::with_capacity(before.len() as usize);
        file.take(MAX_WORKSPACE_BINDING_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        let after = fs::symlink_metadata(path).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &after)?;
        if bytes.len() as u64 != before.len()
            || bytes.len() as u64 > MAX_WORKSPACE_BINDING_BYTES
            || !same_file(&opened, &after)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let record: DurableWorkspaceBinding =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        if record.version != 1
            || record.task_id.is_nil()
            || record.device == 0
            || record.inode == 0
            || record.parent_device == 0
            || record.parent_inode == 0
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(Some(record))
    }

    #[cfg(target_os = "linux")]
    fn read_all_workspace_records(
        &self,
    ) -> Result<Vec<DurableWorkspaceBinding>, SupervisorLockError> {
        // The path-backed directory scan is bracketed by the retained lock
        // directory identity check. Replacing a trusted parent path between
        // these checks by a hostile same-UID process remains out of scope.
        self.validate_state_directory(&self.directory_path)?;
        let mut records = Vec::new();
        let mut scanned = 0usize;
        for entry in fs::read_dir(&self.directory_path).map_err(|_| SupervisorLockError::Io)? {
            let entry = entry.map_err(|_| SupervisorLockError::Io)?;
            scanned = scanned
                .checked_add(1)
                .filter(|count| *count <= MAX_WORKSPACE_SCAN_ENTRIES)
                .ok_or(SupervisorLockError::InvalidIntentRecord)?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(task_text) = name.strip_prefix(WORKSPACE_TASK_PREFIX) else {
                continue;
            };
            let task_id =
                Uuid::parse_str(task_text).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
            if task_id.is_nil() || task_id.to_string() != task_text {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            let path = entry.path();
            let record = self
                .read_workspace_record(&path)?
                .ok_or(SupervisorLockError::InvalidIntentRecord)?;
            if record.task_id != task_id
                || records.iter().any(|prior: &DurableWorkspaceBinding| {
                    prior.task_id == record.task_id
                        || (prior.device == record.device && prior.inode == record.inode)
                        || prior.parent_device != record.parent_device
                        || prior.parent_inode != record.parent_inode
                })
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            if records.len() >= MAX_WORKSPACE_BINDINGS {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            records.push(record);
        }
        self.validate_state_directory(&self.directory_path)?;
        Ok(records)
    }

    /// Reads the existing operation intent without removing or resolving it.
    ///
    /// `None` means no marker was found; it does not prove that no process is
    /// running and does not authorize an operation. A malformed marker blocks
    /// recovery. Same-user processes and replacement of trusted parent paths
    /// are outside this mechanism's protection boundary.
    #[cfg(target_os = "linux")]
    pub fn read_intent(&self) -> Result<Option<SupervisorIntent>, SupervisorLockError> {
        self.read_intent_record()
            .map(|record| record.map(|record| record.intent))
    }

    #[cfg(target_os = "linux")]
    fn read_intent_record(&self) -> Result<Option<IntentRecord>, SupervisorLockError> {
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        let directory_opened = self
            .directory
            .metadata()
            .map_err(|_| SupervisorLockError::Io)?;
        let directory_current =
            fs::symlink_metadata(&self.directory_path).map_err(|_| SupervisorLockError::Io)?;
        if !same_file(&directory_opened, &directory_current) {
            return Err(SupervisorLockError::UnsafeDirectory);
        }
        validate_directory(&directory_opened, uid)?;

        let path = self.directory_path.join(INTENT_FILE);
        let before = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SupervisorLockError::Io),
        };
        validate_intent_metadata(&before, uid)?;
        if before.len() != INTENT_BYTES as u64 && before.len() != 52 {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }

        let mut file = OpenOptions::new()
            .read(true)
            .open(&path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        validate_intent_metadata(&opened, uid)?;
        if !same_file(&before, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }

        let mut bytes = vec![0_u8; before.len() as usize];
        file.read_exact(&mut bytes)
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        let mut trailing = [0_u8; 1];
        if file
            .read(&mut trailing)
            .map_err(|_| SupervisorLockError::Io)?
            != 0
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }

        let after = fs::symlink_metadata(&path).map_err(|_| SupervisorLockError::Io)?;
        validate_intent_metadata(&after, uid)?;
        if !same_file(&opened, &after) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        let directory_after =
            fs::symlink_metadata(&self.directory_path).map_err(|_| SupervisorLockError::Io)?;
        if !same_file(&directory_opened, &directory_after) {
            return Err(SupervisorLockError::UnsafeDirectory);
        }

        decode_intent(&bytes).map(Some)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read_intent(&self) -> Result<Option<SupervisorIntent>, SupervisorLockError> {
        Err(SupervisorLockError::UnsupportedPlatform)
    }

    /// Associates a dedicated state directory with a live database lease before dispatch.
    #[cfg(target_os = "linux")]
    pub(crate) fn bind_worker_lease(&self, lease: &Lease) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.check_worker_lease_binding(lease)?;
        self.persist_worker_lease(&self.directory_path.join(WORKER_LEASE_FILE), &identity)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_worker_lease_scope(
        &self,
        lease: &Lease,
    ) -> Result<[u8; 32], SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        self.check_worker_lease_binding(lease)?;
        self.worker_lease_scope_fingerprint()
    }

    /// Returns the fingerprint of the existing local scope only when its
    /// immutable worker record exactly matches this lease. A sealed record is
    /// accepted so recovery can re-check the same scope after sealing.
    #[cfg(target_os = "linux")]
    pub(crate) fn bound_worker_scope_fingerprint(
        &self,
        lease: &Lease,
    ) -> Result<[u8; 32], SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        self.require_worker_scope_identity(lease)?;
        self.worker_lease_scope_fingerprint()
    }

    /// Reads the existing, unsealed worker lease binding for diagnostic adoption.
    /// This does not verify that PostgreSQL still holds a live lease; callers must
    /// independently check the database registration and deadline before use.
    #[cfg(target_os = "linux")]
    pub(crate) fn bound_worker_lease(&self) -> Result<(Lease, [u8; 32]), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if self
            .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        let identity = self
            .read_worker_lease(&self.directory_path.join(WORKER_LEASE_FILE))?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let fingerprint = self.worker_lease_scope_fingerprint()?;
        Ok((
            Lease {
                task_id: identity.task_id,
                owner: identity.owner,
                fencing_token: identity.fencing_token,
            },
            fingerprint,
        ))
    }

    /// Pins this active lease scope to one safe rootless Docker socket. The
    /// pin is immutable and becomes durable before this method succeeds.
    #[cfg(target_os = "linux")]
    pub(crate) fn pin_worker_docker_socket(
        &self,
        lease: &Lease,
        daemon_socket: &Path,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.require_worker_scope_identity(lease)?;
        self.reject_containerd_target_pin()?;
        if self
            .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        let pin = WorkerDockerSocketPin {
            version: 1,
            identity,
            socket_fingerprint: self.docker_socket_fingerprint(daemon_socket)?,
        };
        let path = self.directory_path.join(WORKER_DOCKER_SOCKET_FILE);
        if let Some(existing) = self.read_worker_docker_socket_pin(&path)? {
            if existing != pin {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            self.sync_worker_docker_socket_pin(&path, &existing)?;
            return Ok(());
        }
        if self.read_intent_record()?.is_some() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }

        let bytes =
            serde_json::to_vec(&pin).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(
            &path,
            &file.metadata().map_err(|_| SupervisorLockError::Io)?,
        )?;
        file.write_all(&bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        file.sync_all().map_err(|_| SupervisorLockError::Io)?;
        self.directory
            .sync_all()
            .map_err(|_| SupervisorLockError::Io)?;
        if self.read_worker_docker_socket_pin(&path)?.as_ref() != Some(&pin) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Verifies the current daemon socket against the durable pin for this
    /// exact lease. A sealed lease may verify its existing pin during recovery.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_worker_docker_socket(
        &self,
        lease: &Lease,
        daemon_socket: &Path,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.require_worker_scope_identity(lease)?;
        self.reject_containerd_target_pin()?;
        let path = self.directory_path.join(WORKER_DOCKER_SOCKET_FILE);
        let pin = self
            .read_worker_docker_socket_pin(&path)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if pin.version != 1
            || pin.identity != identity
            || pin.socket_fingerprint != self.docker_socket_fingerprint(daemon_socket)?
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Durably bind one active lease to a native containerd target
    /// observation. A pin is not execution or recovery authority. A caller
    /// must independently recheck the target and fully qualify the runtime.
    #[cfg(target_os = "linux")]
    pub fn pin_worker_containerd_target(
        &self,
        lease: &Lease,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.require_worker_scope_identity(lease)?;
        if self
            .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        self.reject_docker_socket_pin()?;
        let path = self.directory_path.join(WORKER_CONTAINERD_TARGET_FILE);
        let pin = WorkerContainerdTargetPin {
            version: 1,
            identity,
            target_fingerprint: *target.bytes(),
        };
        if let Some((existing, bytes)) = self.read_containerd_target_pin()? {
            if existing != pin {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            return self.sync_existing_record(&path, &bytes, MAX_WORKER_DOCKER_SOCKET_BYTES);
        }
        if self.read_intent_record()?.is_some() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }

        let bytes =
            serde_json::to_vec(&pin).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        if bytes.len() as u64 > MAX_WORKER_DOCKER_SOCKET_BYTES {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(&path, &opened)?;
        file.write_all(&bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        self.sync_owned_record(
            &path,
            &file,
            &opened,
            &mut File::sync_all,
            &mut File::sync_all,
        )?;
        if self
            .read_containerd_target_pin()?
            .map(|(record, _)| record)
            .as_ref()
            != Some(&pin)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Reconcile a new native observation against the immutable lease pin.
    /// This can reject changed/restarted daemons, but is not stop evidence.
    #[cfg(target_os = "linux")]
    pub fn verify_worker_containerd_target(
        &self,
        lease: &Lease,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.require_worker_scope_identity(lease)?;
        self.reject_docker_socket_pin()?;
        let (pin, bytes) = self
            .read_containerd_target_pin()?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if pin.identity != identity || pin.target_fingerprint != *target.bytes() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.sync_existing_record(
            &self.directory_path.join(WORKER_CONTAINERD_TARGET_FILE),
            &bytes,
            MAX_WORKER_DOCKER_SOCKET_BYTES,
        )
    }

    /// Persist the irreversible start-attempt transition before the first
    /// native start call. An existing record (including a matching one) is
    /// deliberately rejected: start can delete an older task and must never
    /// be used for reconciliation. This does not authorize dispatch by itself.
    #[cfg(target_os = "linux")]
    pub fn mark_containerd_start_may_have_been_sent(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
    ) -> Result<(), SupervisorLockError> {
        self.mark_containerd_start_with_spec(lease, intent, container_id, target, None, None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn mark_containerd_validation_start_may_have_been_sent(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: NativeValidationSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        self.mark_containerd_start_with_spec(lease, intent, container_id, target, Some(spec), None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn mark_containerd_review_start_may_have_been_sent(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: NativeReviewSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        self.mark_containerd_start_with_spec(lease, intent, container_id, target, None, Some(spec))
    }

    #[cfg(target_os = "linux")]
    fn mark_containerd_start_with_spec(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: Option<NativeValidationSpecBinding>,
        review: Option<NativeReviewSpecBinding>,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if self
            .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        let record = self.containerd_start_identity(lease, intent, container_id, target)?;
        match (spec, review) {
            (None, Some(review)) => {
                self.check_containerd_review_spec_locked(&record, review)?;
                if self
                    .read_gateway_record::<GatewayStoppedRecord>(
                        GATEWAY_STOPPED_PREFIX,
                        intent.operation_id,
                    )?
                    .is_some()
                {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
            }
            (validation, None) => {
                self.check_containerd_validation_spec_locked(&record, validation)?
            }
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        }
        let discard = self.directory_path.join(format!(
            "{CONTAINERD_DISCARD_PREFIX}{}",
            intent.operation_id
        ));
        if self
            .read_owned_record(&discard, MAX_GATEWAY_RECORD_BYTES)?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }

        let path = self
            .directory_path
            .join(format!("{CONTAINERD_START_PREFIX}{}", intent.operation_id));
        if self
            .read_owned_record(&path, MAX_GATEWAY_RECORD_BYTES)?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        self.write_gateway_record(&path, &record)?;
        let (observed, _) = self
            .read_containerd_start_record(&path)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if observed != record {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Record the independently checked OCI identity after exact create
    /// reconciliation and before any start or discard may have been sent.
    #[cfg(target_os = "linux")]
    pub(crate) fn pin_containerd_validation_spec(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: NativeValidationSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let start_identity = self.containerd_start_identity(lease, intent, container_id, target)?;
        for prefix in [
            CONTAINERD_START_PREFIX,
            CONTAINERD_DISCARD_PREFIX,
            CONTAINERD_VALIDATION_SPEC_PREFIX,
            CONTAINERD_REVIEW_SPEC_PREFIX,
        ] {
            if self
                .read_owned_record(
                    &self.gateway_record_path(prefix, intent.operation_id),
                    MAX_GATEWAY_RECORD_BYTES,
                )?
                .is_some()
            {
                return Err(SupervisorLockError::IntentAlreadyExists);
            }
        }
        let record = ContainerdValidationSpecRecord {
            start_identity,
            spec,
        };
        self.write_gateway_record(
            &self.gateway_record_path(CONTAINERD_VALIDATION_SPEC_PREFIX, intent.operation_id),
            &record,
        )?;
        self.check_containerd_validation_spec_locked(&record.start_identity, Some(spec))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn verify_containerd_validation_spec(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: Option<NativeValidationSpecBinding>,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.containerd_start_identity(lease, intent, container_id, target)?;
        self.check_containerd_validation_spec_locked(&identity, spec)
    }

    #[cfg(target_os = "linux")]
    fn check_containerd_validation_spec_locked(
        &self,
        identity: &ContainerdStartRecord,
        spec: Option<NativeValidationSpecBinding>,
    ) -> Result<(), SupervisorLockError> {
        if self
            .read_owned_record(
                &self.gateway_record_path(
                    CONTAINERD_REVIEW_SPEC_PREFIX,
                    identity.intent.operation_id,
                ),
                MAX_GATEWAY_RECORD_BYTES,
            )?
            .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let observed: Option<ContainerdValidationSpecRecord> = self.read_gateway_record(
            CONTAINERD_VALIDATION_SPEC_PREFIX,
            identity.intent.operation_id,
        )?;
        match (spec, observed) {
            (None, None) => Ok(()),
            (Some(spec), Some(record))
                if record.start_identity == *identity && record.spec == spec =>
            {
                Ok(())
            }
            _ => Err(SupervisorLockError::InvalidIntentRecord),
        }
    }

    /// Immutable native Review metadata pin. Requires an exact already
    /// registered, started Claude gateway and no prior native spec/start.
    /// This is not a start permit, provider result or stop receipt.
    #[cfg(target_os = "linux")]
    pub(crate) fn pin_containerd_review_spec(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: NativeReviewSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let start_identity = self.containerd_start_identity(lease, intent, container_id, target)?;
        let lease_identity = self.read_matching_worker_lease(lease)?;
        let id = intent.operation_id;
        let registration = self
            .read_gateway_record::<GatewayRegistration>(GATEWAY_INTENT_PREFIX, id)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let gateway = self
            .read_gateway_record::<GatewaySocketRecord>(GATEWAY_STARTED_PREFIX, id)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if !registration.valid_for(&lease_identity, id)
            || registration.intent != intent
            || registration.provider != spec.role.provider()
            || registration.policy_digest != spec.gateway_policy_digest
            || gateway.registration != registration
            || gateway.socket_digest != spec.gateway_socket_digest
            || [
                spec.template_digest,
                spec.rendered_spec_digest,
                spec.recipe_fingerprint,
                spec.request_binding_digest,
                spec.gateway_policy_digest,
                spec.gateway_socket_digest,
                spec.channel_socket_digest,
            ]
            .contains(&[0; 32])
            || self
                .read_gateway_record::<GatewayStoppedRecord>(GATEWAY_STOPPED_PREFIX, id)?
                .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        for prefix in [
            CONTAINERD_START_PREFIX,
            CONTAINERD_DISCARD_PREFIX,
            CONTAINERD_VALIDATION_SPEC_PREFIX,
            CONTAINERD_REVIEW_SPEC_PREFIX,
        ] {
            if self
                .read_owned_record(
                    &self.gateway_record_path(prefix, id),
                    MAX_GATEWAY_RECORD_BYTES,
                )?
                .is_some()
            {
                return Err(SupervisorLockError::IntentAlreadyExists);
            }
        }
        let record = ContainerdReviewSpecRecord {
            start_identity,
            spec,
        };
        self.write_bounded_record(
            &self.gateway_record_path(CONTAINERD_REVIEW_SPEC_PREFIX, id),
            &record,
            MAX_NATIVE_REVIEW_SPEC_BYTES,
        )?;
        if self.read_containerd_review_spec_record(id)? != Some(record) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn verify_containerd_review_spec(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: NativeReviewSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.containerd_start_identity(lease, intent, container_id, target)?;
        self.check_containerd_review_spec_locked(&identity, spec)
    }

    #[cfg(target_os = "linux")]
    fn check_containerd_review_spec_locked(
        &self,
        identity: &ContainerdStartRecord,
        spec: NativeReviewSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        let id = identity.intent.operation_id;
        if self
            .read_owned_record(
                &self.gateway_record_path(CONTAINERD_VALIDATION_SPEC_PREFIX, id),
                MAX_GATEWAY_RECORD_BYTES,
            )?
            .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let record = self
            .read_containerd_review_spec_record(id)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let registered = self
            .read_gateway_record::<GatewayRegistration>(GATEWAY_INTENT_PREFIX, id)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let started = self
            .read_gateway_record::<GatewaySocketRecord>(GATEWAY_STARTED_PREFIX, id)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if record.start_identity != *identity
            || record.spec != spec
            || registered.intent != identity.intent
            || registered.provider != spec.role.provider()
            || registered.policy_digest != spec.gateway_policy_digest
            || started.registration != registered
            || started.socket_digest != spec.gateway_socket_digest
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn read_containerd_review_spec_record(
        &self,
        id: Uuid,
    ) -> Result<Option<ContainerdReviewSpecRecord>, SupervisorLockError> {
        let path = self.gateway_record_path(CONTAINERD_REVIEW_SPEC_PREFIX, id);
        let Some(bytes) = self.read_owned_record(&path, MAX_NATIVE_REVIEW_SPEC_BYTES)? else {
            return Ok(None);
        };
        let record =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        self.sync_existing_record(&path, &bytes, MAX_NATIVE_REVIEW_SPEC_BYTES)?;
        Ok(Some(record))
    }

    /// Read start-attempt history for this exact unresolved lease, target,
    /// intent and container. A missing record is only a journal observation;
    /// it does not prove that no task exists or authorize deletion.
    #[cfg(target_os = "linux")]
    pub fn observe_containerd_start_phase(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
    ) -> Result<ContainerdStartPhase, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let expected = self.containerd_start_identity(lease, intent, container_id, target)?;
        let discard = self.directory_path.join(format!(
            "{CONTAINERD_DISCARD_PREFIX}{}",
            intent.operation_id
        ));
        if let Some((record, bytes)) = self.read_containerd_start_record(&discard)? {
            if record != expected
                || self
                    .read_owned_record(
                        &self
                            .directory_path
                            .join(format!("{CONTAINERD_START_PREFIX}{}", intent.operation_id)),
                        MAX_GATEWAY_RECORD_BYTES,
                    )?
                    .is_some()
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            self.sync_existing_record(&discard, &bytes, MAX_GATEWAY_RECORD_BYTES)?;
            return Ok(ContainerdStartPhase::DiscardMayHaveBeenSent);
        }

        let path = self
            .directory_path
            .join(format!("{CONTAINERD_START_PREFIX}{}", intent.operation_id));
        let Some((observed, bytes)) = self.read_containerd_start_record(&path)? else {
            return Ok(ContainerdStartPhase::NotRecorded);
        };
        if observed != expected {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.sync_existing_record(&path, &bytes, MAX_GATEWAY_RECORD_BYTES)?;
        Ok(ContainerdStartPhase::MayHaveBeenSent)
    }

    /// Reserve one non-replayable metadata-only discard. Mutually exclusive
    /// with the start send marker under the same durable operation mutex.
    /// This is not a worker stop or proof of container deletion.
    #[cfg(target_os = "linux")]
    pub fn mark_containerd_discard_unstarted(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if self
            .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        let record = self.containerd_start_identity(lease, intent, container_id, target)?;
        if self
            .read_owned_record(
                &self.gateway_record_path(CONTAINERD_REVIEW_SPEC_PREFIX, intent.operation_id),
                MAX_GATEWAY_RECORD_BYTES,
            )?
            .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let start = self
            .directory_path
            .join(format!("{CONTAINERD_START_PREFIX}{}", intent.operation_id));
        let discard = self.directory_path.join(format!(
            "{CONTAINERD_DISCARD_PREFIX}{}",
            intent.operation_id
        ));
        if self
            .read_owned_record(&start, MAX_GATEWAY_RECORD_BYTES)?
            .is_some()
            || self
                .read_owned_record(&discard, MAX_GATEWAY_RECORD_BYTES)?
                .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        self.write_gateway_record(&discard, &record)?;
        if self
            .read_containerd_start_record(&discard)?
            .map(|(record, _)| record)
            .as_ref()
            != Some(&record)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn containerd_start_identity(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        container_id: &str,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
    ) -> Result<ContainerdStartRecord, SupervisorLockError> {
        let identity = self.require_worker_scope_identity(lease)?;
        self.reject_docker_socket_pin()?;
        let (pin, _) = self
            .read_containerd_target_pin()?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if pin.identity != identity
            || pin.target_fingerprint != *target.bytes()
            || !identity.includes(intent)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_resolved_intent(intent.operation_id)?;
        if self.read_intent_record()?
            != Some(IntentRecord {
                intent,
                phase: IntentPhase::CreateMayHaveBeenSent,
            })
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let binding = SupervisorContainerBinding {
            intent,
            container_id: container_id.to_owned(),
        };
        validate_container_binding(&binding)?;
        if self.read_container_binding(intent.operation_id)?.as_ref() != Some(&binding) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(ContainerdStartRecord {
            version: 1,
            intent,
            container_id: container_id.to_owned(),
            target_fingerprint: *target.bytes(),
        })
    }

    #[cfg(target_os = "linux")]
    fn read_containerd_start_record(
        &self,
        path: &Path,
    ) -> Result<Option<(ContainerdStartRecord, Vec<u8>)>, SupervisorLockError> {
        let Some(bytes) = self.read_owned_record(path, MAX_GATEWAY_RECORD_BYTES)? else {
            return Ok(None);
        };
        let record: ContainerdStartRecord =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        if record.version != 1 {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        validate_container_binding(&SupervisorContainerBinding {
            intent: record.intent,
            container_id: record.container_id.clone(),
        })?;
        Ok(Some((record, bytes)))
    }

    #[cfg(target_os = "linux")]
    fn read_containerd_target_pin(
        &self,
    ) -> Result<Option<(WorkerContainerdTargetPin, Vec<u8>)>, SupervisorLockError> {
        let path = self.directory_path.join(WORKER_CONTAINERD_TARGET_FILE);
        let Some(bytes) = self.read_owned_record(&path, MAX_WORKER_DOCKER_SOCKET_BYTES)? else {
            return Ok(None);
        };
        let pin: WorkerContainerdTargetPin =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        pin.identity.validate()?;
        if pin.version != 1 {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(Some((pin, bytes)))
    }

    #[cfg(target_os = "linux")]
    fn reject_docker_socket_pin(&self) -> Result<(), SupervisorLockError> {
        if self
            .read_worker_docker_socket_pin(&self.directory_path.join(WORKER_DOCKER_SOCKET_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn reject_containerd_target_pin(&self) -> Result<(), SupervisorLockError> {
        if self.read_containerd_target_pin()?.is_some() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn check_worker_lease_binding(
        &self,
        lease: &Lease,
    ) -> Result<WorkerLeaseIdentity, SupervisorLockError> {
        self.validate_state_directory(&self.directory_path)?;
        let identity = WorkerLeaseIdentity {
            task_id: lease.task_id,
            owner: lease.owner.clone(),
            fencing_token: lease.fencing_token,
        };
        identity.validate()?;
        let bound_path = self.directory_path.join(WORKER_LEASE_FILE);
        if self
            .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        if let Some(existing) = self.read_worker_lease(&bound_path)? {
            if existing != identity {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
        } else {
            for entry in fs::read_dir(&self.directory_path).map_err(|_| SupervisorLockError::Io)? {
                if entry.map_err(|_| SupervisorLockError::Io)?.file_name() != LOCK_FILE {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
            }
        }
        Ok(identity)
    }

    #[cfg(target_os = "linux")]
    fn require_worker_scope_identity(
        &self,
        lease: &Lease,
    ) -> Result<WorkerLeaseIdentity, SupervisorLockError> {
        self.validate_state_directory(&self.directory_path)?;
        let worker = self.read_worker_lease(&self.directory_path.join(WORKER_LEASE_FILE))?;
        let sealed = self.read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?;
        if worker.is_none() && sealed.is_none() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        if worker.is_some() && sealed.is_some() && worker != sealed {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let identity = worker
            .or(sealed)
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if !identity.matches(lease.task_id, &lease.owner, lease.fencing_token) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(identity)
    }

    #[cfg(target_os = "linux")]
    fn docker_socket_fingerprint(
        &self,
        daemon_socket: &Path,
    ) -> Result<[u8; 32], SupervisorLockError> {
        use sha3::{Digest, Sha3_256};

        if !daemon_socket.is_absolute() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let before = fs::symlink_metadata(daemon_socket).map_err(|_| SupervisorLockError::Io)?;
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        validate_worker_docker_socket_metadata(&before, uid)?;
        let canonical = fs::canonicalize(daemon_socket).map_err(|_| SupervisorLockError::Io)?;
        let canonical_metadata =
            fs::symlink_metadata(&canonical).map_err(|_| SupervisorLockError::Io)?;
        validate_worker_docker_socket_metadata(&canonical_metadata, uid)?;
        let after = fs::symlink_metadata(daemon_socket).map_err(|_| SupervisorLockError::Io)?;
        validate_worker_docker_socket_metadata(&after, uid)?;
        if !same_file(&before, &canonical_metadata) || !same_file(&canonical_metadata, &after) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let parent = canonical
            .parent()
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let parent_metadata = fs::symlink_metadata(parent).map_err(|_| SupervisorLockError::Io)?;
        if !parent_metadata.is_dir()
            || parent_metadata.uid() != uid
            || parent_metadata.mode() & 0o022 != 0
            || (canonical_metadata.mode() & 0o020 != 0 && parent_metadata.mode() & 0o7777 != 0o700)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }

        let path_bytes = canonical.as_os_str().as_bytes();
        let path_length = u64::try_from(path_bytes.len())
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        let mut digest = Sha3_256::new();
        digest.update(b"mipsorcu:worker-docker-socket:v1:");
        digest.update(path_length.to_be_bytes());
        digest.update(path_bytes);
        digest.update(canonical_metadata.dev().to_be_bytes());
        digest.update(canonical_metadata.ino().to_be_bytes());
        digest.update(canonical_metadata.ctime().to_be_bytes());
        digest.update(canonical_metadata.ctime_nsec().to_be_bytes());
        Ok(digest.finalize().into())
    }

    #[cfg(target_os = "linux")]
    fn read_worker_docker_socket_pin(
        &self,
        path: &Path,
    ) -> Result<Option<WorkerDockerSocketPin>, SupervisorLockError> {
        let Some(bytes) = self.read_owned_record(path, MAX_WORKER_DOCKER_SOCKET_BYTES)? else {
            return Ok(None);
        };
        let pin: WorkerDockerSocketPin =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        pin.identity.validate()?;
        if pin.version != 1 {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(Some(pin))
    }

    #[cfg(target_os = "linux")]
    fn sync_worker_docker_socket_pin(
        &self,
        path: &Path,
        pin: &WorkerDockerSocketPin,
    ) -> Result<(), SupervisorLockError> {
        let before = fs::symlink_metadata(path).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &before)?;
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)?;
        if !same_file(&before, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        file.sync_all().map_err(|_| SupervisorLockError::Io)?;
        self.directory
            .sync_all()
            .map_err(|_| SupervisorLockError::Io)?;
        if self.read_worker_docker_socket_pin(path)?.as_ref() != Some(pin) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn worker_lease_scope_fingerprint(&self) -> Result<[u8; 32], SupervisorLockError> {
        use sha3::{Digest, Sha3_256};

        let canonical =
            fs::canonicalize(&self.directory_path).map_err(|_| SupervisorLockError::Io)?;
        self.validate_state_directory(&canonical)?;
        let metadata = self
            .directory
            .metadata()
            .map_err(|_| SupervisorLockError::Io)?;
        let mut digest = Sha3_256::new();
        digest.update(b"mipsorcu:supervisor-lease-directory:v1:");
        digest.update(metadata.dev().to_be_bytes());
        digest.update(metadata.ino().to_be_bytes());
        digest.update(canonical.as_os_str().as_bytes());
        Ok(digest.finalize().into())
    }

    /// Seals the pre-bound scope once its single operation slot is idle and a
    /// matching resolved operation attests to supervised execution or no dispatch.
    /// The old scope stays sealed across restart and ambiguous database commits.
    #[cfg(target_os = "linux")]
    pub(crate) fn seal_worker_lease_for_recovery(
        self: &Arc<Self>,
        lease: &Lease,
        completed_operation_id: Uuid,
    ) -> Result<SealedWorkerLease, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self
            .read_worker_lease(&self.directory_path.join(WORKER_LEASE_FILE))?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if !identity.matches(lease.task_id, &lease.owner, lease.fencing_token) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.verify_resolved_worker_operation_locked(&identity, completed_operation_id)?;
        let scope_fingerprint = self.worker_lease_scope_fingerprint()?;
        self.persist_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE), &identity)?;
        Ok(SealedWorkerLease {
            identity,
            scope_fingerprint,
            _lock: Arc::clone(self),
        })
    }

    /// Register once, before dispatch. Duplicate registration is not retry
    /// authority, even if the bytes are identical. A malformed or partial
    /// record is never replaced.
    #[cfg(target_os = "linux")]
    pub(crate) fn register_inference_pair(
        &self,
        lease: &Lease,
        pair: InferenceIntentPair,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        if !pair.valid_for(&identity, pair.parent.operation_id)
            || self.read_intent_record()?.is_some()
            || self
                .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
                .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        for id in [pair.parent.operation_id, pair.child.operation_id] {
            self.reject_resolved_intent(id)?;
            self.reject_existing_gate(id)?;
            if self.read_binding(id)?.is_some()
                || self.read_container_binding(id)?.is_some()
                || self
                    .read_binding_record(&self.stopped_path(id), id)?
                    .is_some()
                || self
                    .read_owned_record(&self.inference_pair_path(id), MAX_INFERENCE_PAIR_BYTES)?
                    .is_some()
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
        }
        let path = self.inference_pair_path(pair.parent.operation_id);
        let bytes =
            serde_json::to_vec(&pair).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        if bytes.len() as u64 > MAX_INFERENCE_PAIR_BYTES {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(&path, &opened)?;
        file.write_all(&bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        self.sync_owned_record(
            &path,
            &file,
            &opened,
            &mut File::sync_all,
            &mut File::sync_all,
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read_inference_pair(
        &self,
        lease: &Lease,
        parent_id: Uuid,
    ) -> Result<Option<InferenceIntentPair>, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        self.read_inference_pair_locked(&identity, parent_id)
    }

    /// Only the exact registered pair can retire a member that has never
    /// started. A competing launcher must win the single durable intent
    /// first, in which case this operation fails rather than claiming stop.
    #[cfg(target_os = "linux")]
    pub(crate) fn retire_missing_inference_member(
        &self,
        lease: &Lease,
        pair: InferenceIntentPair,
        member: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        {
            let _operation = self
                .operation_state
                .lock()
                .map_err(|_| SupervisorLockError::Io)?;
            let identity = self.read_matching_worker_lease(lease)?;
            if self.read_inference_pair_locked(&identity, pair.parent.operation_id)? != Some(pair)
                || (member != pair.parent && member != pair.child)
                || self.read_intent_record()?.is_some()
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            if let Ok(record) =
                self.verify_resolved_worker_operation_locked(&identity, member.operation_id)
            {
                return if record.intent == member {
                    Ok(())
                } else {
                    Err(SupervisorLockError::InvalidIntentRecord)
                };
            }
            self.reject_resolved_intent(member.operation_id)?;
            self.reject_existing_gate(member.operation_id)?;
            if self.read_binding(member.operation_id)?.is_some()
                || self.read_container_binding(member.operation_id)?.is_some()
                || self
                    .read_binding_record(
                        &self.stopped_path(member.operation_id),
                        member.operation_id,
                    )?
                    .is_some()
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            if member == pair.parent {
                let child =
                    self.verify_resolved_single_intent_locked(&identity, pair.child.operation_id)?;
                if child.intent != pair.child {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
            }
        }
        self.persist_intent(member)?;
        let proof = self.verify_never_dispatched(member)?;
        self.resolve_never_dispatched(proof)?;
        self.verify_resolved_worker_intent(lease, member)
    }

    #[cfg(target_os = "linux")]
    fn read_inference_pair_locked(
        &self,
        identity: &WorkerLeaseIdentity,
        parent_id: Uuid,
    ) -> Result<Option<InferenceIntentPair>, SupervisorLockError> {
        if parent_id.is_nil() {
            return Err(SupervisorLockError::InvalidIntent);
        }
        let path = self.inference_pair_path(parent_id);
        let Some(bytes) = self.read_owned_record(&path, MAX_INFERENCE_PAIR_BYTES)? else {
            return Ok(None);
        };
        let pair: InferenceIntentPair =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        if !pair.valid_for(identity, parent_id) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        // A child may not itself be a parent. Never recurse on arbitrary
        // records or accept a different relationship.
        if self
            .read_owned_record(
                &self.inference_pair_path(pair.child.operation_id),
                MAX_INFERENCE_PAIR_BYTES,
            )?
            .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.sync_existing_record(&path, &bytes, MAX_INFERENCE_PAIR_BYTES)?;
        Ok(Some(pair))
    }

    /// Read/write immutable gateway records under the same operation mutex.
    /// A failed or torn write blocks recovery, never authorizes a retry.
    #[cfg(target_os = "linux")]
    fn write_gateway_record<T: Serialize>(
        &self,
        path: &Path,
        record: &T,
    ) -> Result<(), SupervisorLockError> {
        self.write_bounded_record(path, record, MAX_GATEWAY_RECORD_BYTES)
    }

    #[cfg(target_os = "linux")]
    fn write_bounded_record<T: Serialize>(
        &self,
        path: &Path,
        record: &T,
        max_bytes: u64,
    ) -> Result<(), SupervisorLockError> {
        let bytes =
            serde_json::to_vec(record).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        if bytes.len() as u64 > max_bytes {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)?;
        file.write_all(&bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        self.sync_owned_record(
            path,
            &file,
            &opened,
            &mut File::sync_all,
            &mut File::sync_all,
        )
    }

    #[cfg(target_os = "linux")]
    fn read_gateway_record<T: serde::de::DeserializeOwned>(
        &self,
        prefix: &str,
        id: Uuid,
    ) -> Result<Option<T>, SupervisorLockError> {
        let path = self.gateway_record_path(prefix, id);
        let Some(bytes) = self.read_owned_record(&path, MAX_GATEWAY_RECORD_BYTES)? else {
            return Ok(None);
        };
        let parsed =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        self.sync_existing_record(&path, &bytes, MAX_GATEWAY_RECORD_BYTES)?;
        Ok(Some(parsed))
    }

    #[cfg(target_os = "linux")]
    fn gateway_record_path(&self, prefix: &str, id: Uuid) -> PathBuf {
        self.directory_path.join(format!("{prefix}{id}"))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn register_gateway(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        policy: &crate::inference_egress::ProviderEgressPolicy,
    ) -> Result<GatewayRegistration, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        let registration = GatewayRegistration {
            intent,
            provider: policy.provider(),
            nonce: Uuid::new_v4(),
            policy_digest: policy.digest(),
        };
        let id = intent.operation_id;
        if !registration.valid_for(&identity, id)
            || self.read_intent_record()?.is_some()
            || self
                .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
                .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_resolved_intent(id)?;
        self.reject_existing_gate(id)?;
        if self.read_binding(id)?.is_some()
            || self.read_container_binding(id)?.is_some()
            || self
                .read_binding_record(&self.stopped_path(id), id)?
                .is_some()
            || self
                .read_gateway_record::<GatewaySocketRecord>(GATEWAY_STARTED_PREFIX, id)?
                .is_some()
            || self
                .read_gateway_record::<GatewayStoppedRecord>(GATEWAY_STOPPED_PREFIX, id)?
                .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.write_gateway_record(
            &self.gateway_record_path(GATEWAY_INTENT_PREFIX, id),
            &registration,
        )?;
        Ok(registration)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn record_gateway_started(
        &self,
        lease: &Lease,
        proof: &crate::inference_egress::GatewayStartedProof,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        let registration = proof.registration();
        let id = registration.intent.operation_id;
        if !registration.valid_for(&identity, id)
            || self.read_gateway_record::<GatewayRegistration>(GATEWAY_INTENT_PREFIX, id)?
                != Some(registration)
            || self.read_intent_record()?.is_some()
            || self
                .read_gateway_record::<GatewayStoppedRecord>(GATEWAY_STOPPED_PREFIX, id)?
                .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_resolved_intent(id)?;
        proof
            .verify_identity()
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        self.write_gateway_record(
            &self.gateway_record_path(GATEWAY_STARTED_PREFIX, id),
            &GatewaySocketRecord {
                registration,
                socket_digest: proof.socket_digest(),
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn record_gateway_stopped(
        &self,
        lease: &Lease,
        proof: &crate::inference_egress::GatewayStoppedProof,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        let registration = proof.registration();
        let id = registration.intent.operation_id;
        let record = GatewaySocketRecord {
            registration,
            socket_digest: proof.socket_digest(),
        };
        if !registration.valid_for(&identity, id)
            || self.read_gateway_record::<GatewayRegistration>(GATEWAY_INTENT_PREFIX, id)?
                != Some(registration)
            || self.read_gateway_record::<GatewaySocketRecord>(GATEWAY_STARTED_PREFIX, id)?
                != Some(record)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        proof
            .verify_removed()
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        self.write_gateway_record(
            &self.gateway_record_path(GATEWAY_STOPPED_PREFIX, id),
            &GatewayStoppedRecord {
                socket: record,
                normal_shutdown: proof.normal_shutdown(),
                accepted_connection: Some(proof.accepted_connection()),
            },
        )
    }

    /// With no gateway records this preserves the old worker contract.
    /// With a reservation, exact start and joined-stop receipts are mandatory.
    #[cfg(target_os = "linux")]
    fn gateway_stopped_locked(
        &self,
        identity: &WorkerLeaseIdentity,
        intent: SupervisorIntent,
    ) -> Result<bool, SupervisorLockError> {
        let id = intent.operation_id;
        let registration =
            self.read_gateway_record::<GatewayRegistration>(GATEWAY_INTENT_PREFIX, id)?;
        let started =
            self.read_gateway_record::<GatewaySocketRecord>(GATEWAY_STARTED_PREFIX, id)?;
        let stopped =
            self.read_gateway_record::<GatewayStoppedRecord>(GATEWAY_STOPPED_PREFIX, id)?;
        match (registration, started, stopped) {
            (None, None, None) => Ok(false),
            (Some(reg), Some(start), Some(stop))
                if reg.valid_for(identity, id)
                    && reg.intent == intent
                    && start.registration == reg
                    && start == stop.socket =>
            {
                Ok(true)
            }
            _ => Err(SupervisorLockError::InvalidIntentRecord),
        }
    }

    /// A result is usable only when the same registered endpoint policy and
    /// socket were stopped normally. Abnormal shutdown still proves stop.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_gateway_normal_shutdown(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        if !self.gateway_stopped_locked(&identity, intent)?
            || !self
                .read_gateway_record::<GatewayStoppedRecord>(
                    GATEWAY_STOPPED_PREFIX,
                    intent.operation_id,
                )?
                .is_some_and(|record| record.normal_shutdown)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn verify_gateway_stopped(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        if !self.gateway_stopped_locked(&identity, intent)? {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Verify the stopped inference child while the exact registered apply
    /// parent is active. The general resolved check intentionally rejects
    /// any active intent, so it cannot be used at the apply start boundary.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_native_inference_for_apply(
        &self,
        lease: &Lease,
        pair: InferenceIntentPair,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let invalid = SupervisorLockError::InvalidIntentRecord;
        let identity = self.read_matching_worker_lease(lease)?;
        if self.read_inference_pair_locked(&identity, pair.parent.operation_id)? != Some(pair)
            || self
                .read_intent_record()?
                .is_some_and(|record| record.intent != pair.parent)
        {
            return Err(invalid);
        }
        let child =
            self.verify_resolved_single_intent_locked(&identity, pair.child.operation_id)?;
        if child.intent != pair.child
            || child.phase != IntentPhase::CreateMayHaveBeenSent
            || !self.gateway_stopped_locked(&identity, pair.child)?
            || !self
                .read_gateway_record::<GatewayStoppedRecord>(
                    GATEWAY_STOPPED_PREFIX,
                    pair.child.operation_id,
                )?
                .is_some_and(|record| record.normal_shutdown)
        {
            return Err(invalid);
        }
        let binding = self
            .read_containerd_review_spec_record(pair.child.operation_id)?
            .ok_or(invalid)?;
        if binding.start_identity.intent != pair.child
            || binding.spec.role
                != crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference
        {
            return Err(invalid);
        }
        let (pin, _) = self.read_containerd_target_pin()?.ok_or(invalid)?;
        let stopped = self.read_binding(pair.child.operation_id)?.ok_or(invalid)?;
        let start_path = self.directory_path.join(format!(
            "{CONTAINERD_START_PREFIX}{}",
            pair.child.operation_id
        ));
        let (started, bytes) = self
            .read_containerd_start_record(&start_path)?
            .ok_or(invalid)?;
        if pin.identity != identity
            || pin.target_fingerprint != binding.start_identity.target_fingerprint
            || stopped.container_id != binding.start_identity.container_id
            || started != binding.start_identity
        {
            return Err(invalid);
        }
        self.reject_docker_socket_pin()?;
        self.sync_existing_record(&start_path, &bytes, MAX_GATEWAY_RECORD_BYTES)?;
        self.check_containerd_review_spec_locked(&binding.start_identity, binding.spec)?;
        Ok(())
    }

    /// Verifies durable stop or no-dispatch evidence for one operation in this
    /// exact worker lease scope. The operation must already be resolved.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_resolved_worker_operation(
        &self,
        lease: &Lease,
        operation_id: Uuid,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if operation_id.is_nil() {
            return Err(SupervisorLockError::InvalidIntent);
        }
        let identity = self.read_matching_worker_lease(lease)?;
        self.verify_resolved_worker_operation_locked(&identity, operation_id)?;
        Ok(())
    }

    /// Verify a resolved stop or never-dispatched intent with its exact attempt,
    /// task, operation and fence. A record for a different attempt cannot be
    /// used as cancellation evidence even if the caller supplies its UUID.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_resolved_worker_intent(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if intent.operation_id.is_nil() {
            return Err(SupervisorLockError::InvalidIntent);
        }
        let identity = self.read_matching_worker_lease(lease)?;
        let record =
            self.verify_resolved_worker_operation_locked(&identity, intent.operation_id)?;
        if record.intent != intent {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Requires exact evidence that this intent never dispatched a container.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_never_dispatched_worker_operation(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        let record =
            self.verify_resolved_worker_operation_locked(&identity, intent.operation_id)?;
        if record.intent != intent || record.phase != IntentPhase::Prepared {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Requires evidence of a dispatched container that stopped and was resolved.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_stopped_worker_operation(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        self.verify_stopped_worker_operation_locked(&identity, intent)
    }

    #[cfg(target_os = "linux")]
    fn read_matching_worker_lease(
        &self,
        lease: &Lease,
    ) -> Result<WorkerLeaseIdentity, SupervisorLockError> {
        let identity = self
            .read_worker_lease(&self.directory_path.join(WORKER_LEASE_FILE))?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if !identity.matches(lease.task_id, &lease.owner, lease.fencing_token) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(identity)
    }

    #[cfg(target_os = "linux")]
    fn candidate_compile_path(&self, operation_id: Uuid) -> PathBuf {
        self.directory_path
            .join(format!("{COMPILE_PREFIX}{operation_id}"))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn load_candidate_compile(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        binding_digest: [u8; 32],
    ) -> Result<Option<CandidateCompileStatus>, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        if intent.operation_id.is_nil() || !identity.includes(intent) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let path = self.candidate_compile_path(intent.operation_id);
        let Some(bytes) = self.read_owned_record(&path, COMPILE_BYTES as u64)? else {
            if self.read_intent_record()?.is_some()
                || self
                    .read_owned_record(
                        &self.resolved_path(intent.operation_id),
                        INTENT_BYTES as u64,
                    )?
                    .is_some()
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            return Ok(None);
        };

        self.verify_stopped_worker_operation_locked(&identity, intent)?;
        let status = match bytes
            .strip_prefix(COMPILE_MAGIC)
            .and_then(|body| body.strip_prefix(binding_digest.as_slice()))
        {
            Some([0]) => CandidateCompileStatus::Passed,
            Some([101]) => CandidateCompileStatus::CargoFailed,
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        };
        self.verify_native_compile_receipt_locked(intent, binding_digest, status)?;
        self.sync_existing_record(&path, &bytes, COMPILE_BYTES as u64)?;
        Ok(Some(status))
    }

    #[cfg(target_os = "linux")]
    fn verify_native_compile_receipt_locked(
        &self,
        intent: SupervisorIntent,
        binding_digest: [u8; 32],
        status: CandidateCompileStatus,
    ) -> Result<(), SupervisorLockError> {
        if self
            .read_owned_record(
                &self.gateway_record_path(CONTAINERD_REVIEW_SPEC_PREFIX, intent.operation_id),
                MAX_GATEWAY_RECORD_BYTES,
            )?
            .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let pin = self.read_containerd_target_pin()?;
        let spec: Option<ContainerdValidationSpecRecord> =
            self.read_gateway_record(CONTAINERD_VALIDATION_SPEC_PREFIX, intent.operation_id)?;
        let (pin, spec) = match (pin, spec) {
            (None, None) => return Ok(()), // existing Docker contract
            (Some((pin, _)), Some(spec)) => (pin, spec),
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        };
        if spec.start_identity.intent != intent
            || spec.start_identity.target_fingerprint != pin.target_fingerprint
            || spec.spec.purpose != NativeDataPurpose::Validate
            || spec.spec.receipt_digest != binding_digest
            || self.read_container_binding(intent.operation_id)?.as_ref()
                != Some(&SupervisorContainerBinding {
                    intent,
                    container_id: spec.start_identity.container_id.clone(),
                })
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let path = self.gateway_record_path(CONTAINERD_HELD_STOP_PREFIX, intent.operation_id);
        let bytes = self
            .read_owned_record(&path, MAX_NATIVE_HELD_STOP_BYTES)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let diagnostic: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        if !native_validation_diagnostic_matches(&diagnostic, &spec, status) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.sync_existing_record(&path, &bytes, MAX_NATIVE_HELD_STOP_BYTES)
    }

    /// Records the runtime's observed exit status after stop and deletion.
    #[cfg(target_os = "linux")]
    pub(crate) fn record_candidate_compile(
        &self,
        lease: &Lease,
        intent: SupervisorIntent,
        binding_digest: [u8; 32],
        status: CandidateCompileStatus,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let identity = self.read_matching_worker_lease(lease)?;
        self.verify_stopped_worker_operation_locked(&identity, intent)?;
        self.verify_native_compile_receipt_locked(intent, binding_digest, status)?;
        let mut bytes = Vec::with_capacity(COMPILE_BYTES);
        bytes.extend_from_slice(COMPILE_MAGIC);
        bytes.extend_from_slice(&binding_digest);
        bytes.push(match status {
            CandidateCompileStatus::Passed => 0,
            CandidateCompileStatus::CargoFailed => 101,
        });
        let path = self.candidate_compile_path(intent.operation_id);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(&path, &opened)?;
        file.write_all(&bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        self.sync_owned_record(
            &path,
            &file,
            &opened,
            &mut File::sync_all,
            &mut File::sync_all,
        )
    }

    #[cfg(target_os = "linux")]
    fn verify_stopped_worker_operation_locked(
        &self,
        identity: &WorkerLeaseIdentity,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        let record = self.verify_resolved_worker_operation_locked(identity, intent.operation_id)?;
        if record.intent != intent || record.phase != IntentPhase::CreateMayHaveBeenSent {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn verify_resolved_worker_operation_locked(
        &self,
        identity: &WorkerLeaseIdentity,
        operation_id: Uuid,
    ) -> Result<IntentRecord, SupervisorLockError> {
        if self.read_intent_record()?.is_some() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let record = self.verify_resolved_single_intent_locked(identity, operation_id)?;
        if let Some(pair) = self.read_inference_pair_locked(identity, operation_id)? {
            let child =
                self.verify_resolved_single_intent_locked(identity, pair.child.operation_id)?;
            if pair.parent != record.intent
                || child.intent != pair.child
                || (record.phase == IntentPhase::CreateMayHaveBeenSent
                    && child.phase != IntentPhase::CreateMayHaveBeenSent)
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
        }
        Ok(record)
    }

    /// Used under the operation mutex. Unlike the public resolved check, it
    /// does not reject an active parent: its child must already be resolved.
    #[cfg(target_os = "linux")]
    fn verify_resolved_single_intent_locked(
        &self,
        identity: &WorkerLeaseIdentity,
        operation_id: Uuid,
    ) -> Result<IntentRecord, SupervisorLockError> {
        let path = self.resolved_path(operation_id);
        let bytes = self
            .read_owned_record(&path, INTENT_BYTES as u64)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let record = decode_intent(&bytes)?;
        if record.intent.operation_id != operation_id || !identity.includes(record.intent) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }

        match record.phase {
            IntentPhase::Prepared => {
                if self.read_binding(operation_id)?.is_some()
                    || self.read_container_binding(operation_id)?.is_some()
                    || self
                        .read_binding_record(&self.stopped_path(operation_id), operation_id)?
                        .is_some()
                {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                self.reject_existing_gate(operation_id)?;
            }
            IntentPhase::CreateMayHaveBeenSent => {
                let binding = self
                    .read_binding(operation_id)?
                    .ok_or(SupervisorLockError::InvalidIntentRecord)?;
                if binding.intent != record.intent
                    || self.read_container_binding(operation_id)?.as_ref()
                        != Some(&SupervisorContainerBinding {
                            intent: record.intent,
                            container_id: binding.container_id.clone(),
                        })
                    || self
                        .read_binding_record(&self.stopped_path(operation_id), operation_id)?
                        .as_ref()
                        != Some(&binding)
                {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
            }
        }

        self.gateway_stopped_locked(identity, record.intent)?;
        self.sync_resolved_record(operation_id, &bytes)?;
        Ok(record)
    }

    #[cfg(target_os = "linux")]
    fn sync_resolved_record(
        &self,
        operation_id: Uuid,
        expected: &[u8],
    ) -> Result<(), SupervisorLockError> {
        self.sync_existing_record(
            &self.resolved_path(operation_id),
            expected,
            INTENT_BYTES as u64,
        )
    }

    #[cfg(target_os = "linux")]
    fn sync_existing_record(
        &self,
        path: &Path,
        expected: &[u8],
        maximum_bytes: u64,
    ) -> Result<(), SupervisorLockError> {
        let before = fs::symlink_metadata(path).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &before)?;
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)?;
        if !same_file(&before, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        file.sync_all().map_err(|_| SupervisorLockError::Io)?;
        self.directory
            .sync_all()
            .map_err(|_| SupervisorLockError::Io)?;
        if self.read_owned_record(path, maximum_bytes)?.as_deref() != Some(expected) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn read_worker_lease(
        &self,
        path: &Path,
    ) -> Result<Option<WorkerLeaseIdentity>, SupervisorLockError> {
        let Some(bytes) = self.read_owned_record(path, MAX_WORKER_LEASE_BYTES)? else {
            return Ok(None);
        };
        let identity: WorkerLeaseIdentity =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        identity.validate()?;
        Ok(Some(identity))
    }

    #[cfg(target_os = "linux")]
    fn persist_worker_lease(
        &self,
        path: &Path,
        identity: &WorkerLeaseIdentity,
    ) -> Result<(), SupervisorLockError> {
        identity.validate()?;
        let file = if let Some(existing) = self.read_worker_lease(path)? {
            if &existing != identity {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .map_err(|_| SupervisorLockError::Io)?
        } else {
            let bytes = serde_json::to_vec(identity)
                .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|_| SupervisorLockError::Io)?;
            self.validate_owned_file(path, &file.metadata().map_err(|_| SupervisorLockError::Io)?)?;
            file.write_all(&bytes)
                .map_err(|_| SupervisorLockError::Io)?;
            file
        };
        let metadata = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.sync_owned_record(
            path,
            &file,
            &metadata,
            &mut File::sync_all,
            &mut File::sync_all,
        )?;
        if self.read_worker_lease(path)?.as_ref() != Some(identity) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Persists a single operation intent before Docker create dispatch.
    ///
    /// Success means only that a `Prepared` intent record and containing
    /// directory were synced. It does not authorize execution or prove process
    /// isolation or shutdown. Existing records, including partial/corrupt records, remain
    /// blocking across restarts and must not be manually removed as evidence of
    /// clean shutdown. Use a trusted local Linux filesystem; durability across
    /// power loss or storage failure is not established for other filesystems.
    /// Same-user processes and replacement of trusted parent paths are outside
    /// this mechanism's protection boundary.
    #[cfg(target_os = "linux")]
    pub fn persist_intent(&self, intent: SupervisorIntent) -> Result<(), SupervisorLockError> {
        self.persist_intent_inner(intent, true)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn persist_unscoped_mock_intent(
        &self,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        self.persist_intent_inner(intent, false)
    }

    #[cfg(target_os = "linux")]
    fn persist_intent_inner(
        &self,
        intent: SupervisorIntent,
        require_bound_lease: bool,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if intent.task_id.is_nil() || intent.operation_id.is_nil() || intent.fencing_token == 0 {
            return Err(SupervisorLockError::InvalidIntent);
        }
        if self
            .read_worker_lease(&self.directory_path.join(SEALED_LEASE_FILE))?
            .is_some()
        {
            return Err(SupervisorLockError::IntentAlreadyExists);
        }
        match self.read_worker_lease(&self.directory_path.join(WORKER_LEASE_FILE))? {
            Some(identity) if identity.includes(intent) => {}
            None if !require_bound_lease => {}
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        }
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        let directory_opened = self
            .directory
            .metadata()
            .map_err(|_| SupervisorLockError::Io)?;
        let directory_current =
            fs::symlink_metadata(&self.directory_path).map_err(|_| SupervisorLockError::Io)?;
        if !same_file(&directory_opened, &directory_current) {
            return Err(SupervisorLockError::UnsafeDirectory);
        }
        validate_directory(&directory_opened, uid)?;

        let resolved_path = self.resolved_path(intent.operation_id);
        match fs::symlink_metadata(&resolved_path) {
            Ok(metadata) => {
                validate_intent_metadata(&metadata, uid)?;
                return Err(SupervisorLockError::IntentAlreadyExists);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(SupervisorLockError::Io),
        }

        let path = self.directory_path.join(INTENT_FILE);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let existing = fs::symlink_metadata(&path).map_err(|_| SupervisorLockError::Io)?;
                validate_intent_metadata(&existing, uid)?;
                return Err(SupervisorLockError::IntentAlreadyExists);
            }
            Err(_) => return Err(SupervisorLockError::Io),
        };

        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        validate_intent_metadata(&opened, uid)?;
        let current = fs::symlink_metadata(&path).map_err(|_| SupervisorLockError::Io)?;
        validate_intent_metadata(&current, uid)?;
        if !same_file(&opened, &current) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }

        file.write_all(INTENT_MAGIC)
            .and_then(|()| file.write_all(intent.task_id.as_bytes()))
            .and_then(|()| file.write_all(intent.operation_id.as_bytes()))
            .and_then(|()| file.write_all(&intent.attempt.to_be_bytes()))
            .and_then(|()| file.write_all(&intent.fencing_token.to_be_bytes()))
            .and_then(|()| file.write_all(&[0]))
            .and_then(|()| file.sync_all())
            .map_err(|_| SupervisorLockError::Io)?;
        self.directory
            .sync_all()
            .map_err(|_| SupervisorLockError::Io)?;
        Ok(())
    }

    /// Durably records the point after which a Docker create request may have
    /// reached the daemon. A failed or ambiguous transition must remain
    /// unresolved; callers must not dispatch unless this returns `Ok(())`.
    #[cfg(target_os = "linux")]
    pub(crate) fn mark_create_may_have_been_sent(
        &self,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let current = self
            .read_intent_record()?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if current.intent != intent || current.phase != IntentPhase::Prepared {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        if self.read_binding(intent.operation_id)?.is_some()
            || self.read_container_binding(intent.operation_id)?.is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        if let Some(identity) =
            self.read_worker_lease(&self.directory_path.join(WORKER_LEASE_FILE))?
            && let Some(pair) = self.read_inference_pair_locked(&identity, intent.operation_id)?
        {
            let child =
                self.verify_resolved_single_intent_locked(&identity, pair.child.operation_id)?;
            if pair.parent != intent
                || child.intent != pair.child
                || child.phase != IntentPhase::CreateMayHaveBeenSent
            {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
        }
        let id = intent.operation_id;
        let gateway = self.read_gateway_record::<GatewayRegistration>(GATEWAY_INTENT_PREFIX, id)?;
        let started =
            self.read_gateway_record::<GatewaySocketRecord>(GATEWAY_STARTED_PREFIX, id)?;
        let stopped =
            self.read_gateway_record::<GatewayStoppedRecord>(GATEWAY_STOPPED_PREFIX, id)?;
        match (gateway, started, stopped) {
            (None, None, None) => {}
            (Some(reg), Some(start), None)
                if reg.intent == intent
                    && !reg.nonce.is_nil()
                    && matches!(
                        reg.provider,
                        crate::agent::Provider::Codex | crate::agent::Provider::Claude
                    )
                    && start.registration == reg => {}
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        }
        let path = self.directory_path.join(INTENT_FILE);
        let metadata = fs::symlink_metadata(&path).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(&path, &metadata)?;
        if metadata.len() != INTENT_BYTES as u64 {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let mut file = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(&path, &opened)?;
        if !same_file(&metadata, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start((INTENT_BYTES - 1) as u64))
            .and_then(|_| file.write_all(&[1]))
            .and_then(|_| file.sync_all())
            .map_err(|_| SupervisorLockError::Io)?;
        self.directory
            .sync_all()
            .map_err(|_| SupervisorLockError::Io)?;
        if self.read_intent_record()?
            != Some(IntentRecord {
                intent,
                phase: IntentPhase::CreateMayHaveBeenSent,
            })
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(())
    }

    /// Resolves an operation only when durable state proves create dispatch
    /// was never entered and no container binding was recorded.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_never_dispatched(
        &self,
        intent: SupervisorIntent,
    ) -> Result<VerifiedNeverDispatched, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if self.read_intent_record()?
            != Some(IntentRecord {
                intent,
                phase: IntentPhase::Prepared,
            })
            || self.read_binding(intent.operation_id)?.is_some()
            || self.read_container_binding(intent.operation_id)?.is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_existing_gate(intent.operation_id)?;
        self.reject_resolved_intent(intent.operation_id)?;
        Ok(VerifiedNeverDispatched { intent })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn resolve_never_dispatched(
        &self,
        proof: VerifiedNeverDispatched,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let intent = proof.intent;
        if self.read_intent_record()?
            != Some(IntentRecord {
                intent,
                phase: IntentPhase::Prepared,
            })
            || self.read_binding(intent.operation_id)?.is_some()
            || self.read_container_binding(intent.operation_id)?.is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_existing_gate(intent.operation_id)?;
        let active = self.directory_path.join(INTENT_FILE);
        let resolved = self.resolved_path(intent.operation_id);
        self.reject_resolved_intent(intent.operation_id)?;
        fs::rename(&active, &resolved).map_err(|_| SupervisorLockError::Io)?;
        self.directory
            .sync_all()
            .map_err(|_| SupervisorLockError::Io)
    }

    /// Persists the immutable container/cgroup binding before a bootstrap gate
    /// is opened. Re-recording the identical value is idempotent; replacement
    /// is rejected so a recovered operation cannot point at another container.
    #[cfg(target_os = "linux")]
    pub fn persist_binding(&self, binding: &SupervisorBinding) -> Result<(), SupervisorLockError> {
        self.persist_binding_with_sync(binding, File::sync_all, File::sync_all)
    }

    #[cfg(target_os = "linux")]
    fn persist_binding_with_sync<F, D>(
        &self,
        binding: &SupervisorBinding,
        mut sync_file: F,
        mut sync_directory: D,
    ) -> Result<(), SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        self.persist_binding_with_sync_locked(binding, &mut sync_file, &mut sync_directory)
    }

    #[cfg(target_os = "linux")]
    fn persist_binding_with_sync_locked<F, D>(
        &self,
        binding: &SupervisorBinding,
        sync_file: &mut F,
        sync_directory: &mut D,
    ) -> Result<(), SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        validate_binding(binding)?;
        if self.read_intent()? != Some(binding.intent) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let path = self.binding_path(binding.intent.operation_id);
        self.persist_binding_record(&path, binding, sync_file, sync_directory)
    }

    #[cfg(target_os = "linux")]
    fn persist_binding_record<F, D>(
        &self,
        path: &Path,
        binding: &SupervisorBinding,
        sync_file: &mut F,
        sync_directory: &mut D,
    ) -> Result<(), SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                self.validate_owned_file(path, &metadata)?;
                let existing = self.read_binding_record(path, binding.intent.operation_id)?;
                if existing.as_ref() == Some(binding) {
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(path)
                        .map_err(|_| SupervisorLockError::Io)?;
                    let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
                    self.validate_owned_file(path, &opened)?;
                    if !same_file(&metadata, &opened) {
                        return Err(SupervisorLockError::UnsafeIntentFile);
                    }
                    self.sync_owned_record(path, &file, &opened, sync_file, sync_directory)?;
                    return Ok(());
                }
                Err(SupervisorLockError::InvalidIntentRecord)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let bytes = serde_json::to_vec(binding)
                    .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
                if bytes.len() > MAX_BINDING_BYTES as usize {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)
                    .map_err(|_| SupervisorLockError::Io)?;
                let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
                self.validate_owned_file(path, &opened)?;
                file.write_all(&bytes)
                    .map_err(|_| SupervisorLockError::Io)?;
                self.sync_owned_record(path, &file, &opened, sync_file, sync_directory)
            }
            Err(_) => Err(SupervisorLockError::Io),
        }
    }

    #[cfg(target_os = "linux")]
    fn sync_owned_record<F, D>(
        &self,
        path: &Path,
        file: &File,
        expected: &fs::Metadata,
        sync_file: &mut F,
        sync_directory: &mut D,
    ) -> Result<(), SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)?;
        if !same_file(expected, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        sync_file(file).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)?;
        sync_directory(&self.directory).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn persist_binding(&self, _binding: &SupervisorBinding) -> Result<(), SupervisorLockError> {
        Err(SupervisorLockError::UnsupportedPlatform)
    }

    /// Reads the operation's binding without authorizing execution or retry.
    #[cfg(target_os = "linux")]
    pub fn read_binding(
        &self,
        operation_id: Uuid,
    ) -> Result<Option<SupervisorBinding>, SupervisorLockError> {
        self.read_binding_record(&self.binding_path(operation_id), operation_id)
    }

    #[cfg(target_os = "linux")]
    fn read_binding_record(
        &self,
        path: &Path,
        operation_id: Uuid,
    ) -> Result<Option<SupervisorBinding>, SupervisorLockError> {
        if operation_id.is_nil() {
            return Err(SupervisorLockError::InvalidIntent);
        }
        let Some(bytes) = self.read_owned_record(path, MAX_BINDING_BYTES)? else {
            return Ok(None);
        };
        let binding: SupervisorBinding =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        validate_binding(&binding)?;
        if binding.intent.operation_id != operation_id {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(Some(binding))
    }

    #[cfg(target_os = "linux")]
    fn read_owned_record(
        &self,
        path: &Path,
        maximum_bytes: u64,
    ) -> Result<Option<Vec<u8>>, SupervisorLockError> {
        let before = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SupervisorLockError::Io),
        };
        self.validate_owned_file(path, &before)?;
        if before.len() == 0 || before.len() > maximum_bytes {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &opened)?;
        if !same_file(&before, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        let mut bytes = Vec::with_capacity(before.len() as usize);
        file.take(maximum_bytes + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        if bytes.len() as u64 != before.len() || bytes.len() as u64 > maximum_bytes {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let after = fs::symlink_metadata(path).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(path, &after)?;
        if !same_file(&opened, &after) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        Ok(Some(bytes))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read_binding(
        &self,
        _operation_id: Uuid,
    ) -> Result<Option<SupervisorBinding>, SupervisorLockError> {
        Err(SupervisorLockError::UnsupportedPlatform)
    }

    /// Records the full container identity before it can be started. The record
    /// is immutable for the operation and does not prove that the container is
    /// stopped or authorize a retry.
    #[cfg(target_os = "linux")]
    pub(crate) fn persist_container_binding(
        &self,
        binding: &SupervisorContainerBinding,
    ) -> Result<(), SupervisorLockError> {
        self.persist_container_binding_with_sync(binding, File::sync_all, File::sync_all)
    }

    #[cfg(target_os = "linux")]
    fn persist_container_binding_with_sync<F, D>(
        &self,
        binding: &SupervisorContainerBinding,
        mut sync_file: F,
        mut sync_directory: D,
    ) -> Result<(), SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        self.persist_container_binding_with_sync_locked(
            binding,
            &mut sync_file,
            &mut sync_directory,
        )
    }

    #[cfg(target_os = "linux")]
    fn persist_container_binding_with_sync_locked<F, D>(
        &self,
        binding: &SupervisorContainerBinding,
        sync_file: &mut F,
        sync_directory: &mut D,
    ) -> Result<(), SupervisorLockError>
    where
        F: FnMut(&File) -> io::Result<()>,
        D: FnMut(&File) -> io::Result<()>,
    {
        validate_container_binding(binding)?;
        if self.read_intent()? != Some(binding.intent) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_resolved_intent(binding.intent.operation_id)?;

        let path = self.container_binding_path(binding.intent.operation_id);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                self.validate_owned_file(&path, &metadata)?;
                let existing = self.read_container_binding(binding.intent.operation_id)?;
                if existing.as_ref() != Some(binding) {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .map_err(|_| SupervisorLockError::Io)?;
                let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
                self.validate_owned_file(&path, &opened)?;
                if !same_file(&metadata, &opened) {
                    return Err(SupervisorLockError::UnsafeIntentFile);
                }
                self.sync_owned_record(&path, &file, &opened, sync_file, sync_directory)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if self.read_binding(binding.intent.operation_id)?.is_some() {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                let bytes = serde_json::to_vec(binding)
                    .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
                if bytes.is_empty() || bytes.len() as u64 > MAX_CONTAINER_BINDING_BYTES {
                    return Err(SupervisorLockError::InvalidIntentRecord);
                }
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .map_err(|_| SupervisorLockError::Io)?;
                let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
                self.validate_owned_file(&path, &opened)?;
                file.write_all(&bytes)
                    .map_err(|_| SupervisorLockError::Io)?;
                self.sync_owned_record(&path, &file, &opened, sync_file, sync_directory)
            }
            Err(_) => Err(SupervisorLockError::Io),
        }
    }

    /// Reads the immutable container identity without authorizing an operation.
    #[cfg(target_os = "linux")]
    pub(crate) fn read_container_binding(
        &self,
        operation_id: Uuid,
    ) -> Result<Option<SupervisorContainerBinding>, SupervisorLockError> {
        if operation_id.is_nil() {
            return Err(SupervisorLockError::InvalidIntent);
        }
        let path = self.container_binding_path(operation_id);
        let before = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(SupervisorLockError::Io),
        };
        self.validate_owned_file(&path, &before)?;
        if before.len() == 0 || before.len() > MAX_CONTAINER_BINDING_BYTES {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let file = OpenOptions::new()
            .read(true)
            .open(&path)
            .map_err(|_| SupervisorLockError::Io)?;
        let opened = file.metadata().map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(&path, &opened)?;
        if !same_file(&before, &opened) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        let mut bytes = Vec::with_capacity(before.len() as usize);
        file.take(MAX_CONTAINER_BINDING_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| SupervisorLockError::Io)?;
        if bytes.len() as u64 != before.len() || bytes.len() as u64 > MAX_CONTAINER_BINDING_BYTES {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let after = fs::symlink_metadata(&path).map_err(|_| SupervisorLockError::Io)?;
        self.validate_owned_file(&path, &after)?;
        if !same_file(&opened, &after) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        let binding: SupervisorContainerBinding =
            serde_json::from_slice(&bytes).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        validate_container_binding(&binding)?;
        if binding.intent.operation_id != operation_id {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        Ok(Some(binding))
    }

    /// Persists the cgroup binding only when it belongs to the previously
    /// recorded pre-start container ID. The legacy public persistence method
    /// remains available for existing callers; stop proof still requires the
    /// pre-start record.
    #[cfg(target_os = "linux")]
    pub(crate) fn persist_cgroup_binding(
        &self,
        binding: &SupervisorBinding,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        validate_binding(binding)?;
        if self
            .read_container_binding(binding.intent.operation_id)?
            .as_ref()
            != Some(&SupervisorContainerBinding {
                intent: binding.intent,
                container_id: binding.container_id.clone(),
            })
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_resolved_intent(binding.intent.operation_id)?;
        self.persist_binding_with_sync_locked(binding, &mut File::sync_all, &mut File::sync_all)
    }

    /// Records stop evidence while the exact cgroup can still be checked.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_container_stopped(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
        docker_state: &crate::docker_preflight::DockerContainerState,
    ) -> Result<VerifiedContainerStop, SupervisorLockError> {
        self.reject_containerd_target_pin()?;
        if docker_state.id() != binding.container_id
            || docker_state.running()
            || !matches!(
                docker_state.status(),
                crate::docker_preflight::DockerContainerStatus::Exited
                    | crate::docker_preflight::DockerContainerStatus::Dead
            )
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.record_container_stop(intent, binding, Path::new("/sys/fs/cgroup"))
    }

    /// A native stopped-task report is accepted only for the exact
    /// containerd lease target and one recorded start attempt. The same
    /// independent Linux cgroup-empty check as Docker is required. Never
    /// interpret the exit status as evidence that the candidate succeeded.
    #[cfg(target_os = "linux")]
    pub fn verify_containerd_container_stopped(
        &self,
        lease: &Lease,
        binding: &SupervisorBinding,
        observation: &crate::containerd_cli_transport::NativeStoppedTaskObservation,
    ) -> Result<VerifiedContainerStop, SupervisorLockError> {
        self.verify_containerd_stopped_at(lease, binding, observation, Path::new("/sys/fs/cgroup"))
    }

    #[cfg(target_os = "linux")]
    fn verify_containerd_stopped_at(
        &self,
        lease: &Lease,
        binding: &SupervisorBinding,
        observation: &crate::containerd_cli_transport::NativeStoppedTaskObservation,
        cgroup_root: &Path,
    ) -> Result<VerifiedContainerStop, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        self.check_containerd_stopped_identity_locked(lease, binding, observation)?;
        let identity = self.containerd_start_identity(
            lease,
            binding.intent,
            &binding.container_id,
            observation.target(),
        )?;
        self.check_containerd_validation_spec_locked(&identity, None)?;
        self.record_container_stop_locked(binding.intent, binding, cgroup_root)
    }

    /// Live-handle-only alternative for a systemd scope which can be
    /// deactivated before the stopped task is removed. A missing pathname
    /// cannot satisfy it; the held events fd and reaped pidfd are required.
    #[cfg(target_os = "linux")]
    pub(crate) fn verify_containerd_held_stopped(
        &self,
        lease: &Lease,
        binding: &SupervisorBinding,
        observation: &crate::containerd_cli_transport::NativeStoppedTaskObservation,
        held: &crate::containerd_cgroup::NativeHeldCgroup,
        spec: Option<NativeValidationSpecBinding>,
    ) -> Result<
        (
            VerifiedContainerStop,
            crate::containerd_cgroup::NativeHeldStopEvidence,
        ),
        SupervisorLockError,
    > {
        self.verify_containerd_held_stopped_with_spec(lease, binding, observation, held, spec, None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn verify_containerd_review_held_stopped(
        &self,
        lease: &Lease,
        binding: &SupervisorBinding,
        observation: &crate::containerd_cli_transport::NativeStoppedTaskObservation,
        held: &crate::containerd_cgroup::NativeHeldCgroup,
        spec: NativeReviewSpecBinding,
    ) -> Result<
        (
            VerifiedContainerStop,
            crate::containerd_cgroup::NativeHeldStopEvidence,
        ),
        SupervisorLockError,
    > {
        self.verify_containerd_held_stopped_with_spec(
            lease,
            binding,
            observation,
            held,
            None,
            Some(spec),
        )
    }

    #[cfg(target_os = "linux")]
    fn verify_containerd_held_stopped_with_spec(
        &self,
        lease: &Lease,
        binding: &SupervisorBinding,
        observation: &crate::containerd_cli_transport::NativeStoppedTaskObservation,
        held: &crate::containerd_cgroup::NativeHeldCgroup,
        spec: Option<NativeValidationSpecBinding>,
        review: Option<NativeReviewSpecBinding>,
    ) -> Result<
        (
            VerifiedContainerStop,
            crate::containerd_cgroup::NativeHeldStopEvidence,
        ),
        SupervisorLockError,
    > {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        if held.binding() != binding {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.check_containerd_stopped_identity_locked(lease, binding, observation)?;
        self.verify_active_container_binding(binding.intent, binding)?;
        let identity = self.containerd_start_identity(
            lease,
            binding.intent,
            &binding.container_id,
            observation.target(),
        )?;
        match (spec, review) {
            (None, Some(review)) => self.check_containerd_review_spec_locked(&identity, review)?,
            (validation, None) => {
                self.check_containerd_validation_spec_locked(&identity, validation)?
            }
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        }
        let evidence = held
            .verified_stop_evidence()
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        // The diagnostic record is durable and write-once. It does not
        // authorize recovery or substitute for the handles if the process
        // dies before the stopped binding can be committed.
        let mut diagnostic = serde_json::json!({
            "version": if review.is_some() { 3 } else if spec.is_some() { 2 } else { 1 },
            "intent": binding.intent,
            "container_id": binding.container_id,
            "target_fingerprint": observation.target().bytes(),
            "exit_status": observation.exit_status(),
            "pidfd_reaped": true,
            "held": evidence,
        });
        if let Some(spec) = spec {
            diagnostic["validation_spec"] =
                serde_json::to_value(spec).map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        }
        if let Some(review) = review {
            diagnostic["review_spec"] = serde_json::to_value(review)
                .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        }
        self.write_bounded_record(
            &self.directory_path.join(format!(
                "{CONTAINERD_HELD_STOP_PREFIX}{}",
                binding.intent.operation_id
            )),
            &diagnostic,
            if review.is_some() {
                4096
            } else {
                MAX_NATIVE_HELD_STOP_BYTES
            },
        )?;
        let proof = self.persist_verified_stop_locked(binding.intent, binding)?;
        Ok((proof, evidence))
    }

    #[cfg(target_os = "linux")]
    fn check_containerd_stopped_identity_locked(
        &self,
        lease: &Lease,
        binding: &SupervisorBinding,
        observation: &crate::containerd_cli_transport::NativeStoppedTaskObservation,
    ) -> Result<(), SupervisorLockError> {
        if observation.intent() != binding.intent
            || observation.container_id() != binding.container_id
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.check_containerd_started_identity_locked(lease, binding, observation.target())
    }

    /// Reuse the durable send and exact target binding checks for either
    /// a stop observation or an explicitly interrupted live validation.
    #[cfg(target_os = "linux")]
    fn check_containerd_started_identity_locked(
        &self,
        lease: &Lease,
        binding: &SupervisorBinding,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
    ) -> Result<(), SupervisorLockError> {
        let id = crate::containerd_reconcile::NativeContainerId::from_cidfile_bytes(
            binding.container_id.as_bytes(),
        )
        .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        crate::containerd_cgroup::parse_native_cgroup_path(
            &format!("0::{}\n", binding.cgroup_path),
            uid,
            &id,
        )
        .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        let expected =
            self.containerd_start_identity(lease, binding.intent, &binding.container_id, target)?;
        if self
            .read_owned_record(
                &self.directory_path.join(format!(
                    "{CONTAINERD_DISCARD_PREFIX}{}",
                    binding.intent.operation_id
                )),
                MAX_GATEWAY_RECORD_BYTES,
            )?
            .is_some()
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let path = self.directory_path.join(format!(
            "{CONTAINERD_START_PREFIX}{}",
            binding.intent.operation_id
        ));
        let (observed, bytes) = self
            .read_containerd_start_record(&path)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        if observed != expected {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.sync_existing_record(&path, &bytes, MAX_GATEWAY_RECORD_BYTES)?;
        Ok(())
    }

    /// Signal only the original held init, under the active operation
    /// mutex and exact validation spec/start binding. Signal success does
    /// not produce a stop receipt or permit output acceptance.
    #[cfg(target_os = "linux")]
    pub(crate) fn request_containerd_validation_stop(
        &self,
        lease: &Lease,
        held: &crate::containerd_cgroup::NativeHeldCgroup,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: NativeValidationSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        self.request_containerd_spec_stop(lease, held, target, Some(spec), None)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn request_containerd_review_stop(
        &self,
        lease: &Lease,
        held: &crate::containerd_cgroup::NativeHeldCgroup,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: NativeReviewSpecBinding,
    ) -> Result<(), SupervisorLockError> {
        self.request_containerd_spec_stop(lease, held, target, None, Some(spec))
    }

    #[cfg(target_os = "linux")]
    fn request_containerd_spec_stop(
        &self,
        lease: &Lease,
        held: &crate::containerd_cgroup::NativeHeldCgroup,
        target: crate::containerd_local_target::ContainerdTargetFingerprint,
        spec: Option<NativeValidationSpecBinding>,
        review: Option<NativeReviewSpecBinding>,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let binding = held.binding();
        self.check_containerd_started_identity_locked(lease, binding, target)?;
        self.verify_active_container_binding(binding.intent, binding)?;
        let identity =
            self.containerd_start_identity(lease, binding.intent, &binding.container_id, target)?;
        match (spec, review) {
            (None, Some(review)) => self.check_containerd_review_spec_locked(&identity, review)?,
            (Some(validation), None) => {
                self.check_containerd_validation_spec_locked(&identity, Some(validation))?
            }
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        }
        let id = crate::containerd_reconcile::NativeContainerId::from_cidfile_bytes(
            binding.container_id.as_bytes(),
        )
        .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        held.request_validation_stop(uid, &id, binding.intent)
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)
    }

    #[cfg(target_os = "linux")]
    fn record_container_stop(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
        cgroup_root: &Path,
    ) -> Result<VerifiedContainerStop, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        self.record_container_stop_locked(intent, binding, cgroup_root)
    }

    #[cfg(target_os = "linux")]
    fn record_container_stop_locked(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
        cgroup_root: &Path,
    ) -> Result<VerifiedContainerStop, SupervisorLockError> {
        self.verify_active_container_binding(intent, binding)?;
        verify_cgroup_empty(cgroup_root, binding)?;
        self.persist_verified_stop_locked(intent, binding)
    }

    #[cfg(target_os = "linux")]
    fn persist_verified_stop_locked(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<VerifiedContainerStop, SupervisorLockError> {
        self.persist_binding_record(
            &self.stopped_path(intent.operation_id),
            binding,
            &mut File::sync_all,
            &mut File::sync_all,
        )?;
        Ok(VerifiedContainerStop {
            intent,
            container_id: binding.container_id.clone(),
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn record_container_stop_fixture(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
        cgroup_root: &Path,
    ) -> Result<VerifiedContainerStop, SupervisorLockError> {
        self.record_container_stop(intent, binding, cgroup_root)
    }

    /// Recovers the observation after cleanup, while the same intent remains active.
    #[cfg(target_os = "linux")]
    pub(crate) fn read_recorded_container_stop(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<Option<VerifiedContainerStop>, SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        self.verify_active_container_binding(intent, binding)?;
        let path = self.stopped_path(intent.operation_id);
        let Some(stopped) = self.read_binding_record(&path, intent.operation_id)? else {
            return Ok(None);
        };
        if &stopped != binding {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        // An interrupted writer can leave a complete file before its directory sync.
        self.persist_binding_record(&path, binding, &mut File::sync_all, &mut File::sync_all)?;
        Ok(Some(VerifiedContainerStop {
            intent,
            container_id: binding.container_id.clone(),
        }))
    }

    #[cfg(target_os = "linux")]
    fn verify_active_container_binding(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<(), SupervisorLockError> {
        if binding.intent != intent
            || self.read_intent_record()?
                != Some(IntentRecord {
                    intent,
                    phase: IntentPhase::CreateMayHaveBeenSent,
                })
            || self.read_binding(intent.operation_id)?.as_ref() != Some(binding)
            || self.read_container_binding(intent.operation_id)?.as_ref()
                != Some(&SupervisorContainerBinding {
                    intent,
                    container_id: binding.container_id.clone(),
                })
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        self.reject_resolved_intent(intent.operation_id)
    }

    /// Atomically moves the unresolved marker to a permanent resolved record.
    /// The durable resolved file prevents the same operation from being replayed.
    #[cfg(target_os = "linux")]
    pub(crate) fn resolve_intent(
        &self,
        proof: VerifiedContainerStop,
    ) -> Result<(), SupervisorLockError> {
        let _operation = self
            .operation_state
            .lock()
            .map_err(|_| SupervisorLockError::Io)?;
        let intent = proof.intent;
        let binding = self
            .read_binding(intent.operation_id)?
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        self.verify_active_container_binding(intent, &binding)?;
        if binding.container_id != proof.container_id
            || self
                .read_binding_record(&self.stopped_path(intent.operation_id), intent.operation_id)?
                .as_ref()
                != Some(&binding)
        {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let active = self.directory_path.join(INTENT_FILE);
        let resolved = self.resolved_path(intent.operation_id);
        fs::rename(&active, &resolved).map_err(|_| SupervisorLockError::Io)?;
        self.directory
            .sync_all()
            .map_err(|_| SupervisorLockError::Io)
    }

    #[cfg(target_os = "linux")]
    fn binding_path(&self, operation_id: Uuid) -> PathBuf {
        self.directory_path
            .join(format!("{BINDING_PREFIX}{operation_id}"))
    }

    #[cfg(target_os = "linux")]
    fn stopped_path(&self, operation_id: Uuid) -> PathBuf {
        self.directory_path
            .join(format!("{STOPPED_PREFIX}{operation_id}"))
    }

    #[cfg(target_os = "linux")]
    fn container_binding_path(&self, operation_id: Uuid) -> PathBuf {
        self.directory_path
            .join(format!("{CONTAINER_BINDING_PREFIX}{operation_id}"))
    }

    #[cfg(target_os = "linux")]
    fn workspace_task_path(&self, task_id: Uuid) -> PathBuf {
        self.directory_path
            .join(format!("{WORKSPACE_TASK_PREFIX}{task_id}"))
    }

    #[cfg(target_os = "linux")]
    fn inference_pair_path(&self, parent_id: Uuid) -> PathBuf {
        self.directory_path
            .join(format!("{INFERENCE_PAIR_PREFIX}{parent_id}"))
    }

    #[cfg(target_os = "linux")]
    fn resolved_path(&self, operation_id: Uuid) -> PathBuf {
        self.directory_path
            .join(format!("{RESOLVED_PREFIX}{operation_id}"))
    }

    #[cfg(target_os = "linux")]
    fn reject_resolved_intent(&self, operation_id: Uuid) -> Result<(), SupervisorLockError> {
        let path = self.resolved_path(operation_id);
        match fs::symlink_metadata(path) {
            Ok(_) => Err(SupervisorLockError::IntentAlreadyExists),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(SupervisorLockError::Io),
        }
    }

    #[cfg(target_os = "linux")]
    fn reject_existing_gate(&self, operation_id: Uuid) -> Result<(), SupervisorLockError> {
        let path = self
            .directory_path
            .join(format!("{GATE_PREFIX}{operation_id}"));
        match fs::symlink_metadata(path) {
            Ok(_) => Err(SupervisorLockError::InvalidIntentRecord),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(SupervisorLockError::Io),
        }
    }

    #[cfg(target_os = "linux")]
    fn validate_owned_file(
        &self,
        path: &Path,
        metadata: &fs::Metadata,
    ) -> Result<(), SupervisorLockError> {
        let uid = current_uid().map_err(|_| SupervisorLockError::Io)?;
        validate_intent_metadata(metadata, uid)?;
        let directory = self
            .directory
            .metadata()
            .map_err(|_| SupervisorLockError::Io)?;
        let current_directory =
            fs::symlink_metadata(&self.directory_path).map_err(|_| SupervisorLockError::Io)?;
        if !same_file(&directory, &current_directory) {
            return Err(SupervisorLockError::UnsafeDirectory);
        }
        let current = fs::symlink_metadata(path).map_err(|_| SupervisorLockError::Io)?;
        validate_intent_metadata(&current, uid)?;
        if !same_file(metadata, &current) {
            return Err(SupervisorLockError::UnsafeIntentFile);
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn persist_intent(&self, _intent: SupervisorIntent) -> Result<(), SupervisorLockError> {
        Err(SupervisorLockError::UnsupportedPlatform)
    }
}

#[cfg(target_os = "linux")]
fn validate_container_binding(
    binding: &SupervisorContainerBinding,
) -> Result<(), SupervisorLockError> {
    if binding.intent.task_id.is_nil()
        || binding.intent.operation_id.is_nil()
        || binding.intent.fencing_token == 0
        || binding.intent.attempt > 3
        || binding.container_id.len() != 64
        || !binding
            .container_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(SupervisorLockError::InvalidIntentRecord);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_binding(binding: &SupervisorBinding) -> Result<(), SupervisorLockError> {
    use std::path::Component;

    let cgroup = Path::new(&binding.cgroup_path);
    if binding.intent.task_id.is_nil()
        || binding.intent.operation_id.is_nil()
        || binding.intent.fencing_token == 0
        || binding.container_id.len() != 64
        || !binding
            .container_id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || !cgroup.is_absolute()
        || cgroup.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
        || !binding.cgroup_path.contains(&binding.container_id)
        || binding.cgroup_device == 0
        || binding.cgroup_inode == 0
        || binding.memory_bytes == 0
        || binding.cpu_quota_micros == 0
        || binding.cpu_period_micros == 0
        || binding.pids_limit == 0
    {
        return Err(SupervisorLockError::InvalidIntentRecord);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn verify_cgroup_empty(
    cgroup_root: &Path,
    binding: &SupervisorBinding,
) -> Result<(), SupervisorLockError> {
    use std::os::unix::fs::MetadataExt;
    const MAX_NESTED_CGROUPS: usize = 4096;

    validate_binding(binding)?;
    let relative = Path::new(&binding.cgroup_path)
        .strip_prefix("/")
        .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
    let root = cgroup_root.join(relative);
    let metadata = fs::symlink_metadata(&root).map_err(|_| SupervisorLockError::Io)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.dev() != binding.cgroup_device
        || metadata.ino() != binding.cgroup_inode
    {
        return Err(SupervisorLockError::InvalidIntentRecord);
    }

    let mut pending = vec![root];
    let mut visited = 0usize;
    while let Some(directory) = pending.pop() {
        visited = visited
            .checked_add(1)
            .filter(|count| *count <= MAX_NESTED_CGROUPS)
            .ok_or(SupervisorLockError::InvalidIntentRecord)?;
        let current = fs::symlink_metadata(&directory).map_err(|_| SupervisorLockError::Io)?;
        if !current.is_dir() || current.file_type().is_symlink() {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let processes = fs::read_to_string(directory.join("cgroup.procs"))
            .map_err(|_| SupervisorLockError::Io)?;
        if processes.lines().any(|line| !line.trim().is_empty()) {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        let events = fs::read_to_string(directory.join("cgroup.events"))
            .map_err(|_| SupervisorLockError::Io)?;
        let populated = events.lines().find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            (fields.next() == Some("populated")).then(|| fields.next())
        });
        if populated.flatten() != Some("0") {
            return Err(SupervisorLockError::InvalidIntentRecord);
        }
        for entry in fs::read_dir(&directory).map_err(|_| SupervisorLockError::Io)? {
            let entry = entry.map_err(|_| SupervisorLockError::Io)?;
            let child_meta =
                fs::symlink_metadata(entry.path()).map_err(|_| SupervisorLockError::Io)?;
            if child_meta.is_dir() && !child_meta.file_type().is_symlink() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn decode_intent(bytes: &[u8]) -> Result<IntentRecord, SupervisorLockError> {
    let phase = if bytes.len() == 52
        && bytes.get(..LEGACY_INTENT_MAGIC.len()) == Some(LEGACY_INTENT_MAGIC)
    {
        // Old records did not prove whether dispatch had started. Treat them
        // as possibly sent so recovery never resolves or replays them.
        IntentPhase::CreateMayHaveBeenSent
    } else if bytes.len() == INTENT_BYTES && bytes.get(..INTENT_MAGIC.len()) == Some(INTENT_MAGIC) {
        match bytes.get(52) {
            Some(0) => IntentPhase::Prepared,
            Some(1) => IntentPhase::CreateMayHaveBeenSent,
            _ => return Err(SupervisorLockError::InvalidIntentRecord),
        }
    } else {
        return Err(SupervisorLockError::InvalidIntentRecord);
    };
    let task_id = Uuid::from_slice(
        bytes
            .get(8..24)
            .ok_or(SupervisorLockError::InvalidIntentRecord)?,
    )
    .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
    let operation_id = Uuid::from_slice(
        bytes
            .get(24..40)
            .ok_or(SupervisorLockError::InvalidIntentRecord)?,
    )
    .map_err(|_| SupervisorLockError::InvalidIntentRecord)?;
    let attempt = u32::from_be_bytes(
        bytes
            .get(40..44)
            .ok_or(SupervisorLockError::InvalidIntentRecord)?
            .try_into()
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)?,
    );
    let fencing_token = u64::from_be_bytes(
        bytes
            .get(44..52)
            .ok_or(SupervisorLockError::InvalidIntentRecord)?
            .try_into()
            .map_err(|_| SupervisorLockError::InvalidIntentRecord)?,
    );
    if task_id.is_nil() || operation_id.is_nil() || fencing_token == 0 {
        return Err(SupervisorLockError::InvalidIntentRecord);
    }
    Ok(IntentRecord {
        intent: SupervisorIntent {
            task_id,
            operation_id,
            attempt,
            fencing_token,
        },
        phase,
    })
}

#[cfg(target_os = "linux")]
fn inspect_task_workspace(
    workspace: &Path,
    uid: u32,
) -> Result<(PathBuf, fs::Metadata, fs::Metadata), SupervisorLockError> {
    if !workspace.is_absolute() {
        return Err(SupervisorLockError::UnsafeDirectory);
    }
    let before =
        fs::symlink_metadata(workspace).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    if !before.is_dir() || before.file_type().is_symlink() {
        return Err(SupervisorLockError::UnsafeDirectory);
    }
    validate_directory(&before, uid).map_err(|_| SupervisorLockError::UnsafeDirectory)?;

    let path = fs::canonicalize(workspace).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    let opened_directory = File::open(&path).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    let opened = opened_directory
        .metadata()
        .map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    let current = fs::symlink_metadata(&path).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    validate_directory(&opened, uid).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    validate_directory(&current, uid).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    if !same_file(&before, &opened) || !same_file(&opened, &current) {
        return Err(SupervisorLockError::UnsafeDirectory);
    }

    let parent = path.parent().ok_or(SupervisorLockError::UnsafeDirectory)?;
    let parent_before =
        fs::symlink_metadata(parent).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    if !parent_before.is_dir() || parent_before.file_type().is_symlink() {
        return Err(SupervisorLockError::UnsafeDirectory);
    }
    validate_directory(&parent_before, uid).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    let parent_directory = File::open(parent).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    let parent_opened = parent_directory
        .metadata()
        .map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    let parent_after =
        fs::symlink_metadata(parent).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    validate_directory(&parent_opened, uid).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    validate_directory(&parent_after, uid).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    if !same_file(&parent_before, &parent_opened) || !same_file(&parent_opened, &parent_after) {
        return Err(SupervisorLockError::UnsafeDirectory);
    }

    let final_workspace =
        fs::symlink_metadata(&path).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    let final_parent =
        fs::symlink_metadata(parent).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    if !same_file(&opened, &final_workspace) || !same_file(&parent_opened, &final_parent) {
        return Err(SupervisorLockError::UnsafeDirectory);
    }
    Ok((path, opened, parent_opened))
}

#[cfg(target_os = "linux")]
pub(crate) fn workspace_is_empty(path: &Path) -> Result<bool, SupervisorLockError> {
    let mut entries = fs::read_dir(path).map_err(|_| SupervisorLockError::UnsafeDirectory)?;
    match entries.next() {
        None => Ok(true),
        Some(Ok(_)) => Ok(false),
        Some(Err(_)) => Err(SupervisorLockError::Io),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn current_uid() -> io::Result<u32> {
    Ok(rustix::process::geteuid().as_raw())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn current_uid() -> io::Result<u32> {
    let output = Command::new("/usr/bin/id")
        .arg("-u")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("uid lookup failed"));
    }
    let value = std::str::from_utf8(&output.stdout)
        .map_err(|_| io::Error::other("uid lookup failed"))?
        .trim_end_matches('\n');
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(io::Error::other("uid lookup failed"));
    }
    value
        .parse::<u32>()
        .map_err(|_| io::Error::other("uid lookup failed"))
}

fn validate_directory(metadata: &fs::Metadata, uid: u32) -> Result<(), SupervisorLockError> {
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
        return Err(SupervisorLockError::UnsafeDirectory);
    }
    Ok(())
}

fn validate_lock_metadata(metadata: &fs::Metadata, uid: u32) -> Result<(), SupervisorLockError> {
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(SupervisorLockError::UnsafeLockFile);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_intent_metadata(metadata: &fs::Metadata, uid: u32) -> Result<(), SupervisorLockError> {
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(SupervisorLockError::UnsafeIntentFile);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_worker_docker_socket_metadata(
    metadata: &fs::Metadata,
    uid: u32,
) -> Result<(), SupervisorLockError> {
    use std::os::unix::fs::FileTypeExt;

    let mode = metadata.mode() & 0o7777;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_socket()
        || metadata.uid() != uid
        || mode & 0o600 != 0o600
        || mode & 0o7007 != 0
        || metadata.nlink() != 1
    {
        return Err(SupervisorLockError::InvalidIntentRecord);
    }
    Ok(())
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
    const TEST_DIR_ENV: &str = "MIPSORCU_SUPERVISOR_LOCK_TEST_DIR";
    const TEST_MODE_ENV: &str = "MIPSORCU_SUPERVISOR_LOCK_TEST_MODE";

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let root = std::env::temp_dir();
            for _ in 0..64 {
                let ticks = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |duration| duration.as_nanos());
                let path = root.join(format!(
                    "mipsorcu-lock-test-{}-{ticks}-{}",
                    std::process::id(),
                    NEXT_DIR.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("temporary directory creation failed: {error}"),
                }
            }
            panic!("could not allocate a unique temporary directory")
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ChildGuard(std::process::Child);

    impl ChildGuard {
        fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
            self.0.try_wait()
        }

        fn kill(&mut self) -> io::Result<()> {
            self.0.kill()
        }

        fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
            self.0.wait()
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
            }
            let _ = self.0.wait();
        }
    }

    fn create_lock_file(path: &Path, mode: u32) {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .expect("test lock file creation failed");
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .expect("test lock file chmod failed");
    }

    #[cfg(target_os = "linux")]
    fn create_workspace(parent: &Path, name: &str) -> PathBuf {
        let path = parent.join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("workspace creation failed");
        path
    }

    fn run_child(directory: &Path, mode: &str) -> std::process::Child {
        Command::new(std::env::current_exe().expect("test executable path missing"))
            .args(["lock_child_process", "--nocapture"])
            .env(TEST_DIR_ENV, directory)
            .env(TEST_MODE_ENV, mode)
            .stderr(Stdio::null())
            .spawn()
            .expect("child test process failed to start")
    }

    #[test]
    fn lock_child_process() {
        let Ok(directory) = std::env::var(TEST_DIR_ENV) else {
            return;
        };
        let path = Path::new(&directory);
        match std::env::var(TEST_MODE_ENV).as_deref() {
            Ok("hold") => {
                let _lock = acquire(path).expect("child could not acquire lock");
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path.join("holder-ready"))
                    .expect("child could not signal readiness");
                loop {
                    std::thread::park();
                }
            }
            #[cfg(target_os = "linux")]
            Ok("intent-hold") => {
                let lock = acquire(path).expect("child could not acquire lock");
                lock.persist_unscoped_mock_intent(SupervisorIntent {
                    task_id: Uuid::from_u128(1),
                    operation_id: Uuid::from_u128(2),
                    attempt: 1,
                    fencing_token: 3,
                })
                .expect("child could not persist intent");
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path.join("holder-ready"))
                    .expect("child could not signal readiness");
                loop {
                    std::thread::park();
                }
            }
            Ok("contend") => {
                assert_eq!(acquire(path).err(), Some(SupervisorLockError::AlreadyHeld))
            }
            _ => panic!("invalid child test mode"),
        }
    }

    #[test]
    fn releasing_supervisor_does_not_wait_for_an_inherited_file_description() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("first acquire failed");
        // Simulate an unrelated child between fork and exec without a timing race.
        let inherited = lock.file.try_clone().expect("duplicate descriptor");
        assert_eq!(
            acquire(directory.path()).err(),
            Some(SupervisorLockError::AlreadyHeld)
        );
        drop(lock);
        let replacement = acquire(directory.path()).expect("release before the child execs");
        drop(inherited);
        assert_eq!(
            acquire(directory.path()).err(),
            Some(SupervisorLockError::AlreadyHeld)
        );
        drop(replacement);
        let _last = acquire(directory.path()).expect("release second owner");
    }

    #[test]
    fn acquires_once_and_releases_when_dropped() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("first acquire failed");
        assert_eq!(
            acquire(directory.path()).err(),
            Some(SupervisorLockError::AlreadyHeld)
        );
        drop(lock);
        let _lock = acquire(directory.path()).expect("reacquire after drop failed");
        assert!(directory.path().join(LOCK_FILE).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identical_binding_retry_repeats_file_and_directory_syncs() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            fencing_token: 3,
        };
        lock.persist_unscoped_mock_intent(intent)
            .expect("intent persistence failed");
        let container_id = "a".repeat(64);
        let binding = SupervisorBinding {
            intent,
            cgroup_path: format!("/mipsorcu-{container_id}"),
            container_id,
            cgroup_device: 1,
            cgroup_inode: 1,
            memory_bytes: 1,
            cpu_quota_micros: 1,
            cpu_period_micros: 1,
            pids_limit: 1,
        };
        let path = lock.binding_path(intent.operation_id);
        let mut file_sync_calls = 0;
        let mut directory_sync_calls = 0;

        assert_eq!(
            lock.persist_binding_with_sync(
                &binding,
                |_| {
                    file_sync_calls += 1;
                    Err(io::Error::other("injected file sync failure"))
                },
                |_| {
                    directory_sync_calls += 1;
                    Ok(())
                },
            ),
            Err(SupervisorLockError::Io)
        );
        assert_eq!(file_sync_calls, 1);
        assert_eq!(directory_sync_calls, 0);
        let bytes_after_file_failure = fs::read(&path).expect("binding record missing");
        assert_eq!(
            serde_json::from_slice::<SupervisorBinding>(&bytes_after_file_failure)
                .expect("record became corrupt"),
            binding
        );
        let original_metadata = fs::symlink_metadata(&path).expect("binding metadata missing");

        file_sync_calls = 0;
        directory_sync_calls = 0;
        assert_eq!(
            lock.persist_binding_with_sync(
                &binding,
                |file| {
                    file_sync_calls += 1;
                    file.sync_all()
                },
                |_| {
                    directory_sync_calls += 1;
                    Err(io::Error::other("injected directory sync failure"))
                },
            ),
            Err(SupervisorLockError::Io)
        );
        assert_eq!(file_sync_calls, 1);
        assert_eq!(directory_sync_calls, 1);
        assert_eq!(
            fs::read(&path).expect("binding record missing after directory failure"),
            bytes_after_file_failure
        );
        assert!(same_file(
            &original_metadata,
            &fs::symlink_metadata(&path).expect("binding metadata missing after directory failure")
        ));

        file_sync_calls = 0;
        directory_sync_calls = 0;
        lock.persist_binding_with_sync(
            &binding,
            |file| {
                file_sync_calls += 1;
                file.sync_all()
            },
            |directory| {
                directory_sync_calls += 1;
                directory.sync_all()
            },
        )
        .expect("identical retry did not complete both syncs");
        assert_eq!(file_sync_calls, 1);
        assert_eq!(directory_sync_calls, 1);
        assert_eq!(
            lock.read_binding(intent.operation_id)
                .expect("final binding read failed"),
            Some(binding)
        );
        assert!(same_file(
            &original_metadata,
            &fs::symlink_metadata(&path).expect("final binding metadata missing")
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn container_binding_is_immutable_and_cgroup_identity_must_match() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(11),
            operation_id: Uuid::from_u128(12),
            attempt: 1,
            fencing_token: 13,
        };
        lock.persist_unscoped_mock_intent(intent)
            .expect("intent persistence failed");
        let binding = SupervisorContainerBinding {
            intent,
            container_id: "a".repeat(64),
        };

        lock.persist_container_binding(&binding)
            .expect("container binding persistence failed");
        assert_eq!(
            lock.read_container_binding(intent.operation_id)
                .expect("container binding read failed"),
            Some(binding.clone())
        );
        lock.persist_container_binding(&binding)
            .expect("identical container binding retry failed");

        let replacement = SupervisorContainerBinding {
            container_id: "b".repeat(64),
            ..binding.clone()
        };
        assert_eq!(
            lock.persist_container_binding(&replacement),
            Err(SupervisorLockError::InvalidIntentRecord)
        );

        let mismatched_cgroup = SupervisorBinding {
            intent,
            cgroup_path: format!("/mipsorcu-{}", "b".repeat(64)),
            container_id: "b".repeat(64),
            cgroup_device: 1,
            cgroup_inode: 2,
            memory_bytes: 3,
            cpu_quota_micros: 4,
            cpu_period_micros: 5,
            pids_limit: 6,
        };
        assert_eq!(
            lock.persist_cgroup_binding(&mismatched_cgroup),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(lock.read_binding(intent.operation_id), Ok(None));

        let cgroup = SupervisorBinding {
            container_id: binding.container_id.clone(),
            cgroup_path: format!("/mipsorcu-{}", binding.container_id),
            ..mismatched_cgroup
        };
        lock.persist_cgroup_binding(&cgroup)
            .expect("matching cgroup binding persistence failed");
        assert_eq!(
            lock.read_binding(intent.operation_id)
                .expect("cgroup binding read failed"),
            Some(cgroup)
        );
        lock.persist_container_binding(&binding)
            .expect("same pre-start identity should remain idempotent");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn corrupt_or_resolved_container_binding_is_never_replaced() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(21),
            operation_id: Uuid::from_u128(22),
            attempt: 0,
            fencing_token: 23,
        };
        lock.persist_unscoped_mock_intent(intent)
            .expect("intent persistence failed");
        let binding = SupervisorContainerBinding {
            intent,
            container_id: "c".repeat(64),
        };
        let path = lock.container_binding_path(intent.operation_id);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("corrupt test record creation failed")
            .write_all(b"partial")
            .expect("corrupt test record write failed");

        assert_eq!(
            lock.persist_container_binding(&binding),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(fs::read(&path).expect("record disappeared"), b"partial");

        let resolved_directory = TempDir::new();
        let resolved_lock = acquire(resolved_directory.path()).expect("lock acquisition failed");
        resolved_lock
            .persist_unscoped_mock_intent(intent)
            .expect("intent persistence failed");
        let resolved_path = resolved_lock.resolved_path(intent.operation_id);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&resolved_path)
            .expect("resolved marker creation failed");
        assert_eq!(
            resolved_lock.persist_container_binding(&binding),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        assert_eq!(
            resolved_lock.read_container_binding(intent.operation_id),
            Ok(None)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn container_binding_sync_failures_preserve_record_and_retry_syncs_both() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(31),
            operation_id: Uuid::from_u128(32),
            attempt: 0,
            fencing_token: 33,
        };
        lock.persist_unscoped_mock_intent(intent)
            .expect("intent persistence failed");
        let binding = SupervisorContainerBinding {
            intent,
            container_id: "d".repeat(64),
        };
        let path = lock.container_binding_path(intent.operation_id);
        let mut file_sync_calls = 0;
        let mut directory_sync_calls = 0;

        assert_eq!(
            lock.persist_container_binding_with_sync(
                &binding,
                |_| {
                    file_sync_calls += 1;
                    Err(io::Error::other("injected file sync failure"))
                },
                |_| {
                    directory_sync_calls += 1;
                    Ok(())
                },
            ),
            Err(SupervisorLockError::Io)
        );
        assert_eq!(file_sync_calls, 1);
        assert_eq!(directory_sync_calls, 0);
        let original_bytes = fs::read(&path).expect("record missing after file sync failure");
        assert_eq!(
            serde_json::from_slice::<SupervisorContainerBinding>(&original_bytes)
                .expect("complete record failed to parse"),
            binding
        );
        let original_metadata = fs::symlink_metadata(&path).expect("record metadata missing");

        file_sync_calls = 0;
        directory_sync_calls = 0;
        assert_eq!(
            lock.persist_container_binding_with_sync(
                &binding,
                |file| {
                    file_sync_calls += 1;
                    file.sync_all()
                },
                |_| {
                    directory_sync_calls += 1;
                    Err(io::Error::other("injected directory sync failure"))
                },
            ),
            Err(SupervisorLockError::Io)
        );
        assert_eq!(file_sync_calls, 1);
        assert_eq!(directory_sync_calls, 1);
        assert_eq!(fs::read(&path).expect("record disappeared"), original_bytes);
        assert!(same_file(
            &original_metadata,
            &fs::symlink_metadata(&path).expect("record metadata missing")
        ));

        file_sync_calls = 0;
        directory_sync_calls = 0;
        lock.persist_container_binding_with_sync(
            &binding,
            |file| {
                file_sync_calls += 1;
                file.sync_all()
            },
            |directory| {
                directory_sync_calls += 1;
                directory.sync_all()
            },
        )
        .expect("identical retry did not sync file and directory");
        assert_eq!(file_sync_calls, 1);
        assert_eq!(directory_sync_calls, 1);
        assert_eq!(
            lock.read_container_binding(intent.operation_id)
                .expect("final binding read failed"),
            Some(binding)
        );
        assert!(same_file(
            &original_metadata,
            &fs::symlink_metadata(&path).expect("record metadata missing")
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_bound_cgroup_does_not_prove_container_stopped() {
        let container_id = "a".repeat(64);
        let binding = SupervisorBinding {
            intent: SupervisorIntent {
                task_id: Uuid::from_u128(1),
                operation_id: Uuid::from_u128(2),
                attempt: 0,
                fencing_token: 3,
            },
            cgroup_path: format!("/mipsorcu-{container_id}-{}", Uuid::new_v4()),
            container_id,
            cgroup_device: 1,
            cgroup_inode: 1,
            memory_bytes: 1,
            cpu_quota_micros: 1,
            cpu_period_micros: 1,
            pids_limit: 1,
        };

        assert_eq!(
            verify_cgroup_empty(Path::new("/sys/fs/cgroup"), &binding),
            Err(SupervisorLockError::Io)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recorded_stop_resolves_after_restart_and_cgroup_removal() {
        let directory = TempDir::new();
        let cgroup_root = TempDir::new();
        let lock = Arc::new(acquire(directory.path()).unwrap());
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            fencing_token: 3,
        };
        let lease = Lease {
            task_id: intent.task_id,
            owner: "worker".into(),
            fencing_token: 3,
        };
        lock.bind_worker_lease(&lease).unwrap();
        let container_id = "a".repeat(64);
        let cgroup = cgroup_root.path().join(&container_id);
        fs::create_dir(&cgroup).unwrap();
        let metadata = fs::metadata(&cgroup).unwrap();
        let binding = SupervisorBinding {
            intent,
            cgroup_path: format!("/{container_id}"),
            container_id,
            cgroup_device: metadata.dev(),
            cgroup_inode: metadata.ino(),
            memory_bytes: 1,
            cpu_quota_micros: 1,
            cpu_period_micros: 1,
            pids_limit: 1,
        };
        lock.persist_intent(intent).unwrap();
        lock.mark_create_may_have_been_sent(intent).unwrap();
        lock.persist_container_binding(&SupervisorContainerBinding {
            intent,
            container_id: binding.container_id.clone(),
        })
        .unwrap();
        lock.persist_cgroup_binding(&binding).unwrap();

        fs::write(cgroup.join("cgroup.procs"), b"123\n").unwrap();
        fs::write(cgroup.join("cgroup.events"), b"populated 1\n").unwrap();
        assert!(matches!(
            lock.record_container_stop(intent, &binding, cgroup_root.path()),
            Err(SupervisorLockError::InvalidIntentRecord)
        ));
        assert!(
            lock.read_recorded_container_stop(intent, &binding)
                .unwrap()
                .is_none()
        );

        fs::write(cgroup.join("cgroup.procs"), b"").unwrap();
        fs::write(cgroup.join("cgroup.events"), b"populated 0\n").unwrap();
        lock.record_container_stop(intent, &binding, cgroup_root.path())
            .unwrap();
        assert_eq!(lock.read_intent(), Ok(Some(intent)));
        assert_eq!(
            lock.persist_intent(intent),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        drop(lock);
        fs::remove_dir_all(&cgroup).unwrap();

        let lock = Arc::new(acquire(directory.path()).unwrap());
        let wrong_fence = SupervisorIntent {
            fencing_token: 4,
            ..intent
        };
        assert!(matches!(
            lock.read_recorded_container_stop(wrong_fence, &binding),
            Err(SupervisorLockError::InvalidIntentRecord)
        ));
        let proof = lock
            .read_recorded_container_stop(intent, &binding)
            .unwrap()
            .unwrap();
        lock.resolve_intent(proof).unwrap();
        assert_eq!(lock.read_intent(), Ok(None));
        lock.verify_resolved_worker_operation(&lease, intent.operation_id)
            .unwrap();
        lock.verify_stopped_worker_operation(&lease, intent)
            .unwrap();
        assert_eq!(
            lock.verify_never_dispatched_worker_operation(&lease, intent),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.verify_resolved_worker_operation(
                &Lease {
                    owner: "other-worker".into(),
                    ..lease.clone()
                },
                intent.operation_id,
            ),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.persist_intent(intent),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        assert!(
            lock.seal_worker_lease_for_recovery(&lease, intent.operation_id)
                .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn resolve_started_compile_intent(
        lock: &SupervisorLock,
        intent: SupervisorIntent,
        cgroup_root: &Path,
    ) {
        let container_id = format!("{:064x}", intent.operation_id.as_u128());
        let cgroup = cgroup_root.join(&container_id);
        fs::create_dir(&cgroup).expect("test cgroup creation failed");
        let metadata = fs::metadata(&cgroup).expect("test cgroup metadata unavailable");
        let binding = SupervisorBinding {
            intent,
            container_id: container_id.clone(),
            cgroup_path: format!("/{container_id}"),
            cgroup_device: metadata.dev(),
            cgroup_inode: metadata.ino(),
            memory_bytes: 1,
            cpu_quota_micros: 1,
            cpu_period_micros: 1,
            pids_limit: 1,
        };

        lock.persist_intent(intent)
            .expect("compile intent persistence failed");
        lock.mark_create_may_have_been_sent(intent)
            .expect("compile dispatch marker failed");
        lock.persist_container_binding(&SupervisorContainerBinding {
            intent,
            container_id,
        })
        .expect("compile container binding failed");
        lock.persist_cgroup_binding(&binding)
            .expect("compile cgroup binding failed");
        fs::write(cgroup.join("cgroup.procs"), b"")
            .expect("test cgroup process file creation failed");
        fs::write(cgroup.join("cgroup.events"), b"populated 0\n")
            .expect("test cgroup events file creation failed");
        let proof = lock
            .record_container_stop_fixture(intent, &binding, cgroup_root)
            .expect("clean compile stop proof failed");
        lock.resolve_intent(proof)
            .expect("compile intent resolution failed");
        fs::remove_dir_all(cgroup).expect("test cgroup removal failed");
    }

    #[cfg(target_os = "linux")]
    fn compile_test_identity() -> (SupervisorIntent, Lease) {
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(0x101),
            operation_id: Uuid::from_u128(0x102),
            attempt: 2,
            fencing_token: 3,
        };
        let lease = Lease {
            task_id: intent.task_id,
            owner: "compile-test-worker".into(),
            fencing_token: i64::try_from(intent.fencing_token)
                .expect("test fencing token fits in i64"),
        };
        (intent, lease)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn provider_output_requires_exact_durable_dispatched_stop_not_only_resolution() {
        use crate::agent::{AgentRequest, AgentRole, AgentStage, Failure};
        use crate::provider_task_input::verify_completed_worker;
        let directory = TempDir::new();
        let cgroup_root = TempDir::new();
        let (intent, lease) = compile_test_identity();
        let lock = acquire(directory.path()).unwrap();
        lock.bind_worker_lease(&lease).unwrap();

        let request = AgentRequest {
            task_id: lease.task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            stage: AgentStage::Implement,
            role: AgentRole::Implementer,
        };
        assert_eq!(
            verify_completed_worker(&lock, &lease, request),
            Err(Failure::Unavailable)
        );
        resolve_started_compile_intent(&lock, intent, cgroup_root.path());
        assert_eq!(verify_completed_worker(&lock, &lease, request), Ok(()));
        assert_eq!(lock.verify_resolved_worker_intent(&lease, intent), Ok(()));
        assert_eq!(
            lock.verify_resolved_worker_intent(
                &lease,
                SupervisorIntent {
                    attempt: intent.attempt + 1,
                    ..intent
                }
            ),
            Err(SupervisorLockError::InvalidIntentRecord)
        );

        for changed in [
            AgentRequest {
                operation_id: Uuid::new_v4(),
                ..request
            },
            AgentRequest {
                attempt: request.attempt + 1,
                ..request
            },
        ] {
            assert_eq!(
                verify_completed_worker(&lock, &lease, changed),
                Err(Failure::Unavailable)
            );
        }
        assert_eq!(
            verify_completed_worker(
                &lock,
                &Lease {
                    fencing_token: lease.fencing_token + 1,
                    ..lease.clone()
                },
                request
            ),
            Err(Failure::Unavailable)
        );
        assert_eq!(
            verify_completed_worker(
                &lock,
                &lease,
                AgentRequest {
                    role: AgentRole::Reviewer,
                    ..request
                }
            ),
            Err(Failure::InvalidInput)
        );

        let never_dispatched = SupervisorIntent {
            operation_id: Uuid::new_v4(),
            ..intent
        };
        lock.persist_intent(never_dispatched).unwrap();
        let proof = lock.verify_never_dispatched(never_dispatched).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        assert_eq!(
            lock.verify_resolved_worker_intent(&lease, never_dispatched),
            Ok(())
        );
        assert_eq!(
            verify_completed_worker(
                &lock,
                &lease,
                AgentRequest {
                    operation_id: never_dispatched.operation_id,
                    ..request
                }
            ),
            Err(Failure::Unavailable)
        );
        drop(lock);
        let reopened = acquire(directory.path()).unwrap();
        assert_eq!(verify_completed_worker(&reopened, &lease, request), Ok(()));
        assert_eq!(
            reopened.verify_resolved_worker_intent(&lease, never_dispatched),
            Ok(())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn candidate_compile_starts_empty_and_passed_result_survives_reopen() {
        let directory = TempDir::new();
        let cgroup_root = TempDir::new();
        let (intent, lease) = compile_test_identity();
        let binding_digest = [0x5a; 32];
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");

        assert_eq!(
            lock.load_candidate_compile(&lease, intent, binding_digest),
            Ok(None),
            "an operation without a compile intent has no observation"
        );
        resolve_started_compile_intent(&lock, intent, cgroup_root.path());
        lock.record_candidate_compile(
            &lease,
            intent,
            binding_digest,
            CandidateCompileStatus::Passed,
        )
        .expect("verified compile result persistence failed");
        drop(lock);

        let reopened = acquire(directory.path()).expect("reopened lock acquisition failed");
        assert_eq!(
            reopened.load_candidate_compile(&lease, intent, binding_digest),
            Ok(Some(CandidateCompileStatus::Passed))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn candidate_compile_rejects_different_binding_digest_and_fencing_token() {
        let directory = TempDir::new();
        let cgroup_root = TempDir::new();
        let (intent, lease) = compile_test_identity();
        let binding_digest = [0x6b; 32];
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        resolve_started_compile_intent(&lock, intent, cgroup_root.path());
        lock.record_candidate_compile(
            &lease,
            intent,
            binding_digest,
            CandidateCompileStatus::Passed,
        )
        .expect("verified compile result persistence failed");

        assert_eq!(
            lock.load_candidate_compile(&lease, intent, [0x7c; 32]),
            Err(SupervisorLockError::InvalidIntentRecord),
            "a compile result must remain bound to its original candidate identity"
        );
        let wrong_fence_lease = Lease {
            fencing_token: lease.fencing_token + 1,
            ..lease.clone()
        };
        let wrong_fence_intent = SupervisorIntent {
            fencing_token: intent.fencing_token + 1,
            ..intent
        };
        assert_eq!(
            lock.load_candidate_compile(&wrong_fence_lease, wrong_fence_intent, binding_digest),
            Err(SupervisorLockError::InvalidIntentRecord),
            "a new fencing generation cannot reuse the old observation"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn candidate_compile_requires_verified_dispatch_stop_and_durable_result() {
        let directory = TempDir::new();
        let cgroup_root = TempDir::new();
        let (intent, lease) = compile_test_identity();
        let binding_digest = [0x8d; 32];
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        assert_eq!(
            lock.verify_stopped_worker_operation(&lease, intent),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        resolve_started_compile_intent(&lock, intent, cgroup_root.path());
        assert_eq!(lock.verify_stopped_worker_operation(&lease, intent), Ok(()));

        assert_eq!(
            lock.load_candidate_compile(&lease, intent, binding_digest),
            Err(SupervisorLockError::InvalidIntentRecord),
            "a clean stop without a compile observation must not become a result"
        );

        let never_dispatched = SupervisorIntent {
            operation_id: Uuid::from_u128(0x103),
            ..intent
        };
        lock.persist_intent(never_dispatched)
            .expect("never-dispatched intent persistence failed");
        let proof = lock
            .verify_never_dispatched(never_dispatched)
            .expect("never-dispatched proof failed");
        lock.resolve_never_dispatched(proof)
            .expect("never-dispatched intent resolution failed");
        assert_eq!(
            lock.verify_stopped_worker_operation(&lease, never_dispatched),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.record_candidate_compile(
                &lease,
                never_dispatched,
                binding_digest,
                CandidateCompileStatus::Passed,
            ),
            Err(SupervisorLockError::InvalidIntentRecord),
            "intent resolution without Docker dispatch cannot attest a compile"
        );
        assert_eq!(
            lock.load_candidate_compile(&lease, never_dispatched, binding_digest),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn candidate_compile_cargo_failure_status_round_trips_after_reopen() {
        let directory = TempDir::new();
        let cgroup_root = TempDir::new();
        let (intent, lease) = compile_test_identity();
        let binding_digest = [0x9e; 32];
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        resolve_started_compile_intent(&lock, intent, cgroup_root.path());
        lock.record_candidate_compile(
            &lease,
            intent,
            binding_digest,
            CandidateCompileStatus::CargoFailed,
        )
        .expect("verified compile failure persistence failed");
        drop(lock);

        let reopened = acquire(directory.path()).expect("reopened lock acquisition failed");
        assert_eq!(
            reopened.load_candidate_compile(&lease, intent, binding_digest),
            Ok(Some(CandidateCompileStatus::CargoFailed))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gateway_reservation_requires_both_exact_start_and_stop_records() {
        let directory = TempDir::new();
        let lease = Lease {
            task_id: Uuid::from_u128(10),
            owner: "worker".into(),
            fencing_token: 4,
        };
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(11),
            attempt: 0,
            fencing_token: 4,
        };
        let lock = acquire(directory.path()).unwrap();
        lock.bind_worker_lease(&lease).unwrap();
        let registration = lock
            .register_gateway(
                &lease,
                intent,
                &crate::inference_egress::ProviderEgressPolicy::new(
                    crate::agent::Provider::Codex,
                    &["chatgpt.com".into()],
                )
                .unwrap(),
            )
            .unwrap();
        assert!(
            lock.register_gateway(
                &lease,
                intent,
                &crate::inference_egress::ProviderEgressPolicy::new(
                    crate::agent::Provider::Codex,
                    &["chatgpt.com".into()]
                )
                .unwrap()
            )
            .is_err()
        );
        lock.persist_intent(intent).unwrap();
        assert!(lock.mark_create_may_have_been_sent(intent).is_err());
        let proof = lock.verify_never_dispatched(intent).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        assert!(lock.verify_resolved_worker_intent(&lease, intent).is_err());
        let started = GatewaySocketRecord {
            registration,
            socket_digest: [9; 32],
        };
        // Pure durable-record fixture, not an actual socket or gateway proof.
        lock.write_gateway_record(
            &lock.gateway_record_path(GATEWAY_STARTED_PREFIX, intent.operation_id),
            &started,
        )
        .unwrap();
        assert!(lock.verify_resolved_worker_intent(&lease, intent).is_err());
        let wrong = GatewaySocketRecord {
            socket_digest: [8; 32],
            ..started
        };
        lock.write_gateway_record(
            &lock.gateway_record_path(GATEWAY_STOPPED_PREFIX, intent.operation_id),
            &GatewayStoppedRecord {
                socket: wrong,
                normal_shutdown: true,
                accepted_connection: None,
            },
        )
        .unwrap();
        assert!(lock.verify_gateway_stopped(&lease, intent).is_err());
        assert!(lock.verify_resolved_worker_intent(&lease, intent).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gateway_accept_observation_preserves_unknown_and_does_not_imply_usage() {
        let directory = TempDir::new();
        let lease = Lease {
            task_id: Uuid::from_u128(10),
            owner: "worker".into(),
            fencing_token: 4,
        };
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(31),
            attempt: 0,
            fencing_token: 4,
        };
        let lock = acquire(directory.path()).unwrap();
        lock.bind_worker_lease(&lease).unwrap();
        let registration = lock
            .register_gateway(
                &lease,
                intent,
                &crate::inference_egress::ProviderEgressPolicy::new(
                    crate::agent::Provider::Codex,
                    &["chatgpt.com".into()],
                )
                .unwrap(),
            )
            .unwrap();
        let socket = GatewaySocketRecord {
            registration,
            socket_digest: [7; 32],
        };
        lock.write_gateway_record(
            &lock.gateway_record_path(GATEWAY_STARTED_PREFIX, intent.operation_id),
            &socket,
        )
        .unwrap();
        // Legacy absence, a negative local observation, and a positive local
        // observation are distinct; none is itself a usage receipt, and an
        // abnormal stop must not become a normal result for any of them.
        for accepted_connection in [None, Some(false), Some(true)] {
            let record = GatewayStoppedRecord {
                socket,
                normal_shutdown: false,
                accepted_connection,
            };
            let bytes = serde_json::to_vec(&record).unwrap();
            let decoded: GatewayStoppedRecord = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(decoded, record);
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                value
                    .get("accepted_connection")
                    .and_then(serde_json::Value::as_bool),
                accepted_connection
            );
        }
        let record = GatewayStoppedRecord {
            socket,
            normal_shutdown: false,
            accepted_connection: Some(true),
        };
        let mut malformed = serde_json::to_value(record).unwrap();
        malformed["accepted_connection"] = serde_json::json!(1);
        assert!(serde_json::from_value::<GatewayStoppedRecord>(malformed).is_err());
        lock.write_gateway_record(
            &lock.gateway_record_path(GATEWAY_STOPPED_PREFIX, intent.operation_id),
            &record,
        )
        .unwrap();
        drop(lock);
        let lock = acquire(directory.path()).unwrap();
        assert_eq!(
            lock.read_gateway_record::<GatewayStoppedRecord>(
                GATEWAY_STOPPED_PREFIX,
                intent.operation_id
            )
            .unwrap(),
            Some(record)
        );
        lock.verify_gateway_stopped(&lease, intent).unwrap();
        assert!(lock.verify_gateway_normal_shutdown(&lease, intent).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exact_gateway_and_container_records_are_jointly_required_after_reopen() {
        let directory = TempDir::new();
        let lease = Lease {
            task_id: Uuid::from_u128(10),
            owner: "worker".into(),
            fencing_token: 4,
        };
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(31),
            attempt: 0,
            fencing_token: 4,
        };
        let lock = acquire(directory.path()).unwrap();
        lock.bind_worker_lease(&lease).unwrap();
        let registration = lock
            .register_gateway(
                &lease,
                intent,
                &crate::inference_egress::ProviderEgressPolicy::new(
                    crate::agent::Provider::Codex,
                    &["chatgpt.com".into()],
                )
                .unwrap(),
            )
            .unwrap();
        let socket = GatewaySocketRecord {
            registration,
            socket_digest: [7; 32],
        };
        lock.write_gateway_record(
            &lock.gateway_record_path(GATEWAY_STARTED_PREFIX, intent.operation_id),
            &socket,
        )
        .unwrap();
        lock.persist_intent(intent).unwrap();
        let proof = lock.verify_never_dispatched(intent).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        assert!(lock.verify_resolved_worker_intent(&lease, intent).is_err());
        // Pure fixture: identical durable start/stop records exercise
        // recovery's correlation, not actual gateway join or network isolation.
        lock.write_gateway_record(
            &lock.gateway_record_path(GATEWAY_STOPPED_PREFIX, intent.operation_id),
            &GatewayStoppedRecord {
                socket,
                normal_shutdown: false,
                accepted_connection: None,
            },
        )
        .unwrap();
        drop(lock);
        let lock = acquire(directory.path()).unwrap();
        lock.verify_gateway_stopped(&lease, intent).unwrap();
        // Abnormal stop is valid cancellation evidence but never a verdict.
        assert!(lock.verify_gateway_normal_shutdown(&lease, intent).is_err());
        lock.verify_resolved_worker_intent(&lease, intent).unwrap();
        assert!(
            lock.verify_stopped_worker_operation(&lease, intent)
                .is_err()
        );
        let wrong = SupervisorIntent {
            attempt: 1,
            ..intent
        };
        assert!(lock.verify_gateway_stopped(&lease, wrong).is_err());
        assert!(
            lock.register_gateway(
                &lease,
                intent,
                &crate::inference_egress::ProviderEgressPolicy::new(
                    crate::agent::Provider::Codex,
                    &["chatgpt.com".into()]
                )
                .unwrap()
            )
            .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inference_pair_survives_reopen_and_parent_never_dispatched_requires_child_resolution() {
        let directory = TempDir::new();
        let lease = Lease {
            task_id: Uuid::from_u128(10),
            owner: "worker".into(),
            fencing_token: 4,
        };
        let parent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(11),
            attempt: 0,
            fencing_token: 4,
        };
        let child = SupervisorIntent {
            operation_id: Uuid::from_u128(12),
            ..parent
        };
        let pair = InferenceIntentPair { parent, child };
        let lock = acquire(directory.path()).unwrap();
        lock.bind_worker_lease(&lease).unwrap();
        assert!(
            lock.register_inference_pair(
                &lease,
                InferenceIntentPair {
                    parent,
                    child: parent
                }
            )
            .is_err()
        );
        lock.register_inference_pair(&lease, pair).unwrap();
        assert!(lock.register_inference_pair(&lease, pair).is_err());
        drop(lock);
        let lock = acquire(directory.path()).unwrap();
        assert_eq!(
            lock.read_inference_pair(&lease, parent.operation_id),
            Ok(Some(pair))
        );
        let wrong = Lease {
            fencing_token: 5,
            ..lease.clone()
        };
        assert!(
            lock.read_inference_pair(&wrong, parent.operation_id)
                .is_err()
        );
        lock.persist_intent(parent).unwrap();
        assert!(lock.mark_create_may_have_been_sent(parent).is_err());
        let proof = lock.verify_never_dispatched(parent).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        assert!(lock.verify_resolved_worker_intent(&lease, parent).is_err());
        lock.persist_intent(child).unwrap();
        let proof = lock.verify_never_dispatched(child).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        lock.verify_resolved_worker_intent(&lease, parent).unwrap();
        assert!(
            lock.verify_stopped_worker_operation(&lease, parent)
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_apply_preserves_exact_clean_child_proof_while_parent_active() {
        use crate::{
            agent::Provider, containerd_local_target::ContainerdTargetFingerprint,
            inference_egress::ProviderEgressPolicy, native_claude_channel_worker::NativeReadRole,
        };
        for (role, normal) in [
            (NativeReadRole::CodexPatchInference, true),
            (NativeReadRole::CodexPatchInference, false),
            (NativeReadRole::CodexPlan, true),
        ] {
            let directory = TempDir::new();
            let cgroup_root = TempDir::new();
            let lease = Lease {
                task_id: Uuid::new_v4(),
                owner: "worker".into(),
                fencing_token: 4,
            };
            let parent = SupervisorIntent {
                task_id: lease.task_id,
                operation_id: Uuid::new_v4(),
                attempt: 0,
                fencing_token: 4,
            };
            let child = SupervisorIntent {
                operation_id: Uuid::new_v4(),
                ..parent
            };
            let pair = InferenceIntentPair { parent, child };
            let lock = acquire(directory.path()).unwrap();
            let target = ContainerdTargetFingerprint::fixture([8; 32]);
            lock.bind_worker_lease(&lease).unwrap();
            lock.pin_worker_containerd_target(&lease, target).unwrap();
            lock.register_inference_pair(&lease, pair).unwrap();
            assert!(
                lock.verify_native_inference_for_apply(&lease, pair)
                    .is_err()
            );
            let policy =
                ProviderEgressPolicy::new(Provider::Codex, &["chatgpt.com".into()]).unwrap();
            let reg = lock.register_gateway(&lease, child, &policy).unwrap();
            let socket = GatewaySocketRecord {
                registration: reg,
                socket_digest: [5; 32],
            };
            lock.write_gateway_record(
                &lock.gateway_record_path(GATEWAY_STARTED_PREFIX, child.operation_id),
                &socket,
            )
            .unwrap();
            lock.persist_intent(child).unwrap();
            lock.mark_create_may_have_been_sent(child).unwrap();
            let id = "a".repeat(64);
            lock.persist_container_binding(&SupervisorContainerBinding {
                intent: child,
                container_id: id.clone(),
            })
            .unwrap();
            let spec = NativeReviewSpecBinding {
                role,
                template_digest: [1; 32],
                rendered_spec_digest: [2; 32],
                recipe_fingerprint: [3; 32],
                request_binding_digest: [4; 32],
                gateway_policy_digest: policy.digest(),
                gateway_socket_digest: [5; 32],
                channel_socket_digest: [6; 32],
            };
            lock.pin_containerd_review_spec(&lease, child, &id, target, spec)
                .unwrap();
            lock.mark_containerd_review_start_may_have_been_sent(&lease, child, &id, target, spec)
                .unwrap();
            let cgroup = cgroup_root.path().join(&id);
            fs::create_dir(&cgroup).unwrap();
            let meta = fs::metadata(&cgroup).unwrap();
            let binding = SupervisorBinding {
                intent: child,
                container_id: id.clone(),
                cgroup_path: format!("/{id}"),
                cgroup_device: meta.dev(),
                cgroup_inode: meta.ino(),
                memory_bytes: 1,
                cpu_quota_micros: 1,
                cpu_period_micros: 1,
                pids_limit: 1,
            };
            lock.persist_cgroup_binding(&binding).unwrap();
            fs::write(cgroup.join("cgroup.procs"), b"").unwrap();
            fs::write(
                cgroup.join("cgroup.events"),
                b"populated 0
",
            )
            .unwrap();
            let proof = lock
                .record_container_stop_fixture(child, &binding, cgroup_root.path())
                .unwrap();
            lock.write_gateway_record(
                &lock.gateway_record_path(GATEWAY_STOPPED_PREFIX, child.operation_id),
                &GatewayStoppedRecord {
                    socket,
                    normal_shutdown: normal,
                    accepted_connection: None,
                },
            )
            .unwrap();
            lock.resolve_intent(proof).unwrap();
            let valid = role == NativeReadRole::CodexPatchInference && normal;
            assert_eq!(
                lock.verify_native_inference_for_apply(&lease, pair).is_ok(),
                valid
            );
            lock.persist_intent(parent).unwrap();
            assert!(lock.verify_stopped_worker_operation(&lease, child).is_err());
            assert_eq!(
                lock.verify_native_inference_for_apply(&lease, pair).is_ok(),
                valid
            );
            let wrong = InferenceIntentPair {
                parent: SupervisorIntent {
                    operation_id: Uuid::new_v4(),
                    ..parent
                },
                child,
            };
            assert!(
                lock.verify_native_inference_for_apply(&lease, wrong)
                    .is_err()
            );
            assert!(
                lock.verify_native_inference_for_apply(
                    &Lease {
                        fencing_token: 5,
                        ..lease
                    },
                    pair
                )
                .is_err()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancel_registered_inference_pair_before_launch_retires_each_exact_member_once() {
        let directory = TempDir::new();
        let lease = Lease {
            task_id: Uuid::from_u128(10),
            owner: "worker".into(),
            fencing_token: 4,
        };
        let parent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(21),
            attempt: 0,
            fencing_token: 4,
        };
        let child = SupervisorIntent {
            operation_id: Uuid::from_u128(22),
            ..parent
        };
        let pair = InferenceIntentPair { parent, child };
        let lock = acquire(directory.path()).unwrap();
        lock.bind_worker_lease(&lease).unwrap();
        lock.register_inference_pair(&lease, pair).unwrap();
        assert!(
            lock.retire_missing_inference_member(&lease, pair, parent)
                .is_err()
        );
        let other = SupervisorIntent {
            operation_id: Uuid::from_u128(23),
            ..child
        };
        assert!(
            lock.retire_missing_inference_member(&lease, pair, other)
                .is_err()
        );
        // A prior launcher wins the intent; cancellation cannot manufacture
        // a no-dispatch receipt while its lifecycle is still active.
        lock.persist_intent(child).unwrap();
        assert!(
            lock.retire_missing_inference_member(&lease, pair, child)
                .is_err()
        );
        let proof = lock.verify_never_dispatched(child).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        lock.retire_missing_inference_member(&lease, pair, child)
            .unwrap();
        lock.retire_missing_inference_member(&lease, pair, parent)
            .unwrap();
        lock.retire_missing_inference_member(&lease, pair, parent)
            .unwrap();
        assert!(lock.persist_intent(child).is_err());
        assert!(lock.persist_intent(parent).is_err());
        lock.verify_resolved_worker_intent(&lease, parent).unwrap();
        assert!(lock.verify_stopped_worker_operation(&lease, child).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sealed_worker_lease_requires_all_operations_resolved_and_rejects_new_dispatch() {
        let directory = TempDir::new();
        let lock = Arc::new(acquire(directory.path()).unwrap());
        let lease = Lease {
            task_id: Uuid::from_u128(10),
            owner: "previous-worker".into(),
            fencing_token: 4,
        };
        let first = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(11),
            attempt: 0,
            fencing_token: 4,
        };
        let other_fence = SupervisorIntent {
            fencing_token: 5,
            ..first
        };
        let wrong_owner = Lease {
            owner: "other-worker".into(),
            ..lease.clone()
        };
        lock.bind_worker_lease(&lease).unwrap();
        assert_eq!(
            lock.bind_worker_lease(&wrong_owner),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.persist_intent(other_fence),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert!(
            lock.seal_worker_lease_for_recovery(&lease, first.operation_id)
                .is_err()
        );

        lock.persist_intent(first).unwrap();
        let proof = lock.verify_never_dispatched(first).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        let second = SupervisorIntent {
            operation_id: Uuid::from_u128(12),
            ..first
        };
        lock.persist_intent(second).unwrap();
        assert_eq!(
            lock.verify_resolved_worker_operation(&lease, first.operation_id),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert!(
            lock.seal_worker_lease_for_recovery(&lease, first.operation_id)
                .is_err()
        );
        let proof = lock.verify_never_dispatched(second).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        lock.verify_resolved_worker_operation(&lease, first.operation_id)
            .unwrap();
        lock.verify_resolved_worker_operation(&lease, second.operation_id)
            .unwrap();
        lock.verify_never_dispatched_worker_operation(&lease, second)
            .unwrap();
        assert_eq!(
            lock.verify_stopped_worker_operation(&lease, second),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.verify_never_dispatched_worker_operation(
                &lease,
                SupervisorIntent {
                    attempt: 1,
                    ..second
                }
            ),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.verify_never_dispatched_worker_operation(&wrong_owner, second),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.verify_resolved_worker_operation(&lease, Uuid::from_u128(99)),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.verify_resolved_worker_operation(&wrong_owner, second.operation_id),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert!(
            lock.seal_worker_lease_for_recovery(&wrong_owner, second.operation_id)
                .is_err()
        );
        {
            let verifier = lock
                .seal_worker_lease_for_recovery(&lease, second.operation_id)
                .unwrap();
            assert!(
                verifier
                    .verify_stopped(lease.task_id, &lease.owner, 4)
                    .is_some()
            );
            assert!(
                verifier
                    .verify_stopped(lease.task_id, &wrong_owner.owner, 4)
                    .is_none()
            );
            assert!(
                verifier
                    .verify_stopped(lease.task_id, &lease.owner, 5)
                    .is_none()
            );
        }
        drop(lock);

        let lock = Arc::new(acquire(directory.path()).unwrap());
        let next = SupervisorIntent {
            operation_id: Uuid::from_u128(13),
            ..first
        };
        assert_eq!(
            lock.persist_intent(next),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        assert!(
            lock.seal_worker_lease_for_recovery(&lease, second.operation_id)
                .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_legacy_operation_cannot_be_adopted_as_a_worker_lease() {
        let directory = TempDir::new();
        let lock = Arc::new(acquire(directory.path()).unwrap());
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            fencing_token: 3,
        };
        let lease = Lease {
            task_id: intent.task_id,
            owner: "worker".into(),
            fencing_token: 3,
        };
        assert_eq!(
            lock.persist_intent(intent),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        lock.persist_unscoped_mock_intent(intent).unwrap();
        let proof = lock.verify_never_dispatched(intent).unwrap();
        lock.resolve_never_dispatched(proof).unwrap();
        assert_eq!(
            lock.bind_worker_lease(&lease),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert!(
            lock.seal_worker_lease_for_recovery(&lease, intent.operation_id)
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn persisted_intent_remains_single_slot_after_process_kill() {
        let directory = TempDir::new();
        let mut holder = ChildGuard(run_child(directory.path(), "intent-hold"));
        let ready = directory.path().join("holder-ready");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() && std::time::Instant::now() < deadline {
            if holder
                .try_wait()
                .expect("checking child process failed")
                .is_some()
            {
                panic!("child process exited before persisting intent");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready.exists(), "child did not persist intent in time");

        holder
            .kill()
            .expect("could not stop intent holder test process");
        assert!(!holder.wait().expect("waiting for holder failed").success());

        let lock = acquire(directory.path()).expect("lock was not released after child death");
        assert_eq!(
            lock.read_intent().expect("intent read failed"),
            Some(SupervisorIntent {
                task_id: Uuid::from_u128(1),
                operation_id: Uuid::from_u128(2),
                attempt: 1,
                fencing_token: 3,
            })
        );
        assert_eq!(
            lock.persist_unscoped_mock_intent(SupervisorIntent {
                task_id: Uuid::from_u128(1),
                operation_id: Uuid::from_u128(2),
                attempt: 1,
                fencing_token: 3,
            }),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        assert_eq!(
            lock.persist_unscoped_mock_intent(SupervisorIntent {
                task_id: Uuid::from_u128(4),
                operation_id: Uuid::from_u128(5),
                attempt: 0,
                fencing_token: 6,
            }),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        assert_eq!(
            fs::metadata(directory.path().join(INTENT_FILE))
                .unwrap()
                .len(),
            INTENT_BYTES as u64
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_symlinked_or_preexisting_intent_without_overwriting() {
        let directory = TempDir::new();
        let target = directory.path().join("target");
        fs::write(&target, b"keep").expect("test target write failed");
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        symlink(&target, directory.path().join(INTENT_FILE))
            .expect("intent symlink creation failed");
        assert_eq!(
            lock.persist_unscoped_mock_intent(SupervisorIntent {
                task_id: Uuid::from_u128(1),
                operation_id: Uuid::from_u128(2),
                attempt: 0,
                fencing_token: 1,
            }),
            Err(SupervisorLockError::UnsafeIntentFile)
        );
        assert_eq!(fs::read(target).unwrap(), b"keep");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejects_invalid_intent_before_creating_the_marker() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        assert_eq!(
            lock.persist_unscoped_mock_intent(SupervisorIntent {
                task_id: Uuid::nil(),
                operation_id: Uuid::from_u128(2),
                attempt: 0,
                fencing_token: 0,
            }),
            Err(SupervisorLockError::InvalidIntent)
        );
        assert!(!directory.path().join(INTENT_FILE).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_intent_rejects_malformed_and_oversized_records() {
        let mut valid = Vec::from(*INTENT_MAGIC);
        valid.extend_from_slice(Uuid::from_u128(1).as_bytes());
        valid.extend_from_slice(Uuid::from_u128(2).as_bytes());
        valid.extend_from_slice(&1_u32.to_be_bytes());
        valid.extend_from_slice(&3_u64.to_be_bytes());
        valid.push(0);
        assert_eq!(valid.len(), INTENT_BYTES);

        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        let mut nil_task = valid.clone();
        nil_task[8..24].fill(0);
        let mut zero_fence = valid.clone();
        zero_fence[44..52].fill(0);
        let mut oversized = valid.clone();
        oversized.push(0);

        for bytes in [bad_magic, nil_task, zero_fence, vec![0; 4], oversized] {
            let directory = TempDir::new();
            let path = directory.path().join(INTENT_FILE);
            fs::write(&path, bytes).expect("test intent write failed");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("test intent chmod failed");
            let lock = acquire(directory.path()).expect("lock acquisition failed");
            assert_eq!(
                lock.read_intent(),
                Err(SupervisorLockError::InvalidIntentRecord)
            );
            assert!(path.exists(), "read must not remove an unresolved marker");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_intent_returns_none_without_authorizing_or_mutating_directory() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        assert_eq!(lock.read_intent(), Ok(None));
        assert!(!directory.path().join(INTENT_FILE).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepared_intent_can_only_resolve_with_never_dispatched_evidence() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            fencing_token: 1,
        };
        lock.persist_unscoped_mock_intent(intent)
            .expect("intent persistence failed");
        drop(lock);
        let lock = acquire(directory.path()).expect("lock reacquisition failed");

        let gate = directory
            .path()
            .join(format!("{GATE_PREFIX}{}", intent.operation_id));
        fs::write(&gate, b"").expect("create synthetic closed gate");
        assert_eq!(
            lock.verify_never_dispatched(intent)
                .err()
                .expect("existing gate must block pre-dispatch proof"),
            SupervisorLockError::InvalidIntentRecord
        );
        fs::remove_file(gate).expect("remove synthetic closed gate");

        let proof = lock
            .verify_never_dispatched(intent)
            .expect("prepared intent should prove no dispatch");
        lock.resolve_never_dispatched(proof)
            .expect("prepared intent resolution failed");
        assert_eq!(lock.read_intent(), Ok(None));
        assert!(lock.resolved_path(intent.operation_id).exists());
        assert_eq!(
            lock.persist_unscoped_mock_intent(intent),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn possibly_sent_and_legacy_intents_cannot_use_pre_dispatch_resolution() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            fencing_token: 1,
        };
        lock.persist_unscoped_mock_intent(intent)
            .expect("intent persistence failed");
        lock.mark_create_may_have_been_sent(intent)
            .expect("dispatch phase persistence failed");
        drop(lock);
        let lock = acquire(directory.path()).expect("lock reacquisition failed");
        assert_eq!(
            lock.verify_never_dispatched(intent)
                .err()
                .expect("possibly sent intent must fail closed"),
            SupervisorLockError::InvalidIntentRecord
        );
        assert_eq!(lock.read_intent(), Ok(Some(intent)));

        let legacy_directory = TempDir::new();
        let legacy_lock = acquire(legacy_directory.path()).expect("legacy lock acquisition failed");
        let mut legacy = Vec::from(*LEGACY_INTENT_MAGIC);
        legacy.extend_from_slice(intent.task_id.as_bytes());
        legacy.extend_from_slice(intent.operation_id.as_bytes());
        legacy.extend_from_slice(&intent.attempt.to_be_bytes());
        legacy.extend_from_slice(&intent.fencing_token.to_be_bytes());
        let legacy_path = legacy_directory.path().join(INTENT_FILE);
        fs::write(&legacy_path, legacy).expect("legacy intent write failed");
        fs::set_permissions(&legacy_path, fs::Permissions::from_mode(0o600))
            .expect("legacy intent permissions failed");
        assert_eq!(legacy_lock.read_intent(), Ok(Some(intent)));
        assert_eq!(
            legacy_lock
                .verify_never_dispatched(intent)
                .err()
                .expect("legacy intent must fail closed"),
            SupervisorLockError::InvalidIntentRecord
        );

        let bound_directory = TempDir::new();
        let bound_lock = acquire(bound_directory.path()).expect("bound lock acquisition failed");
        bound_lock
            .persist_unscoped_mock_intent(intent)
            .expect("bound intent persistence failed");
        bound_lock
            .persist_container_binding(&SupervisorContainerBinding {
                intent,
                container_id: "a".repeat(64),
            })
            .expect("synthetic container binding persistence failed");
        assert_eq!(
            bound_lock
                .verify_never_dispatched(intent)
                .err()
                .expect("container binding must block never-dispatched proof"),
            SupervisorLockError::InvalidIntentRecord
        );

        let cgroup_directory = TempDir::new();
        let cgroup_lock = acquire(cgroup_directory.path()).expect("cgroup lock acquisition failed");
        cgroup_lock
            .persist_unscoped_mock_intent(intent)
            .expect("cgroup intent persistence failed");
        let container_id = "b".repeat(64);
        cgroup_lock
            .persist_binding(&SupervisorBinding {
                intent,
                container_id: container_id.clone(),
                cgroup_path: format!("/mipsorcu-{container_id}"),
                cgroup_device: 1,
                cgroup_inode: 1,
                memory_bytes: 1,
                cpu_quota_micros: 1,
                cpu_period_micros: 1,
                pids_limit: 1,
            })
            .expect("synthetic cgroup binding persistence failed");
        assert_eq!(
            cgroup_lock
                .verify_never_dispatched(intent)
                .err()
                .expect("cgroup binding must block never-dispatched proof"),
            SupervisorLockError::InvalidIntentRecord
        );
    }

    #[test]
    fn serializes_processes_and_releases_after_process_death() {
        let directory = TempDir::new();
        let mut holder = ChildGuard(run_child(directory.path(), "hold"));
        let ready = directory.path().join("holder-ready");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() && std::time::Instant::now() < deadline {
            if holder
                .try_wait()
                .expect("checking child process failed")
                .is_some()
            {
                panic!("child process exited before acquiring the lock");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            ready.exists(),
            "child process did not acquire the lock in time"
        );

        let mut contender = ChildGuard(run_child(directory.path(), "contend"));
        assert!(
            contender
                .wait()
                .expect("waiting for contender failed")
                .success()
        );
        holder
            .kill()
            .expect("could not stop lock holder test process");
        assert!(!holder.wait().expect("waiting for holder failed").success());
        let _lock = acquire(directory.path()).expect("lock was not released after process death");
    }

    #[test]
    fn rejects_symlinks_and_permissive_files() {
        let directory = TempDir::new();
        let target = directory.path().join("target");
        create_lock_file(&target, 0o600);
        let link_dir = TempDir::new();
        symlink(&target, link_dir.path().join(LOCK_FILE)).expect("symlink creation failed");
        assert_eq!(
            acquire(link_dir.path()).err(),
            Some(SupervisorLockError::UnsafeLockFile)
        );

        let permissive_dir = TempDir::new();
        create_lock_file(&permissive_dir.path().join(LOCK_FILE), 0o644);
        assert_eq!(
            acquire(permissive_dir.path()).err(),
            Some(SupervisorLockError::UnsafeLockFile)
        );

        let permissive_directory = TempDir::new();
        fs::set_permissions(
            permissive_directory.path(),
            fs::Permissions::from_mode(0o755),
        )
        .expect("test directory chmod failed");
        assert_eq!(
            acquire(permissive_directory.path()).err(),
            Some(SupervisorLockError::UnsafeDirectory)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn validates_state_directory_against_locked_directory_identity() {
        let locked_directory = TempDir::new();
        let other_directory = TempDir::new();
        let alias_directory = TempDir::new();
        let lock = acquire(locked_directory.path()).expect("lock acquisition failed");

        assert_eq!(
            lock.validate_state_directory(locked_directory.path()),
            Ok(())
        );
        assert_eq!(
            lock.validate_state_directory(other_directory.path()),
            Err(SupervisorLockError::UnsafeDirectory)
        );

        let symlink_path = alias_directory.path().join("state");
        symlink(locked_directory.path(), &symlink_path)
            .expect("state directory symlink creation failed");
        assert_eq!(
            lock.validate_state_directory(&symlink_path),
            Err(SupervisorLockError::UnsafeDirectory)
        );
        let symlink_path_with_trailing_separator =
            PathBuf::from(format!("{}/", symlink_path.display()));
        assert_eq!(
            lock.validate_state_directory(&symlink_path_with_trailing_separator),
            Err(SupervisorLockError::UnsafeDirectory)
        );

        let permissive_directory = TempDir::new();
        fs::set_permissions(
            permissive_directory.path(),
            fs::Permissions::from_mode(0o755),
        )
        .expect("test directory chmod failed");
        assert_eq!(
            lock.validate_state_directory(permissive_directory.path()),
            Err(SupervisorLockError::UnsafeDirectory)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn task_workspace_binding_is_bidirectional_and_survives_stage_data_and_restart() {
        let state = TempDir::new();
        let workspace_parent = TempDir::new();
        let workspace = create_workspace(workspace_parent.path(), "task-a");
        let task_id = Uuid::from_u128(0x1234);
        let lock = acquire(state.path()).expect("lock acquisition failed");

        let binding = lock
            .bind_task_workspace(task_id, &workspace)
            .expect("initial workspace binding failed");
        fs::write(workspace.join("stage-output.txt"), b"retained user work")
            .expect("stage data write failed");
        lock.verify_task_workspace(&binding)
            .expect("workspace verification failed after stage write");
        assert_eq!(
            lock.bind_task_workspace(task_id, &workspace)
                .expect("same task workspace reuse failed")
                .path(),
            workspace.as_path()
        );
        let sibling = create_workspace(workspace_parent.path(), "task-b");
        lock.bind_task_workspace(Uuid::from_u128(0x1235), &sibling)
            .expect("sibling workspace under the shared parent was rejected");

        drop(lock);
        let restarted_lock = acquire(state.path()).expect("lock reacquisition failed");
        let resumed = restarted_lock
            .bind_task_workspace(task_id, &workspace)
            .expect("same task workspace was not recoverable after restart");
        restarted_lock
            .verify_task_workspace(&resumed)
            .expect("restarted workspace verification failed");
        assert_eq!(
            fs::read(workspace.join("stage-output.txt")).expect("stage data disappeared"),
            b"retained user work"
        );

        assert_eq!(
            restarted_lock
                .bind_task_workspace(Uuid::from_u128(0x5678), &workspace)
                .err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
        let other_workspace = create_workspace(workspace_parent.path(), "task-a-replacement");
        assert_eq!(
            restarted_lock
                .bind_task_workspace(task_id, &other_workspace)
                .err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn task_workspace_binding_rejects_symlinks_and_nonempty_first_use() {
        let state = TempDir::new();
        let workspace_parent = TempDir::new();
        let workspace = create_workspace(workspace_parent.path(), "nonempty");
        fs::write(workspace.join("existing.txt"), b"keep").expect("fixture write failed");
        let lock = acquire(state.path()).expect("lock acquisition failed");
        assert_eq!(
            lock.bind_task_workspace(Uuid::from_u128(0x100), &workspace)
                .err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(fs::read(workspace.join("existing.txt")).unwrap(), b"keep");

        let target = create_workspace(workspace_parent.path(), "symlink-target");
        let alias = workspace_parent.path().join("symlink");
        symlink(&target, &alias).expect("workspace symlink creation failed");
        assert_eq!(
            lock.bind_task_workspace(Uuid::from_u128(0x101), &alias)
                .err(),
            Some(SupervisorLockError::UnsafeDirectory)
        );

        let permissive_workspace = create_workspace(workspace_parent.path(), "permissive");
        fs::set_permissions(&permissive_workspace, fs::Permissions::from_mode(0o755))
            .expect("workspace chmod failed");
        assert_eq!(
            lock.bind_task_workspace(Uuid::from_u128(0x102), &permissive_workspace)
                .err(),
            Some(SupervisorLockError::UnsafeDirectory)
        );

        let anchor = create_workspace(workspace_parent.path(), "anchor");
        lock.bind_task_workspace(Uuid::from_u128(0x105), &anchor)
            .expect("anchor workspace binding failed");
        let nested = create_workspace(&anchor, "nested-task");
        assert_eq!(
            lock.bind_task_workspace(Uuid::from_u128(0x103), &nested)
                .err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );

        let separate_parent = TempDir::new();
        let separate_workspace = create_workspace(separate_parent.path(), "separate");
        assert_eq!(
            lock.bind_task_workspace(Uuid::from_u128(0x104), &separate_workspace)
                .err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn task_workspace_binding_recovers_sync_failures_and_rejects_partial_records() {
        let state = TempDir::new();
        let workspace_parent = TempDir::new();
        let workspace = create_workspace(workspace_parent.path(), "sync-retry");
        let task_id = Uuid::from_u128(0x200);
        let lock = acquire(state.path()).expect("lock acquisition failed");

        assert_eq!(
            lock.bind_task_workspace_with_sync(
                task_id,
                &workspace,
                |_| Err(io::Error::other("injected file sync failure")),
                |_| Ok(()),
            )
            .err(),
            Some(SupervisorLockError::Io)
        );
        assert!(lock.bind_task_workspace(task_id, &workspace).is_ok());

        let directory_sync_workspace = create_workspace(workspace_parent.path(), "directory-sync");
        let directory_sync_task = Uuid::from_u128(0x202);
        assert_eq!(
            lock.bind_task_workspace_with_sync(
                directory_sync_task,
                &directory_sync_workspace,
                |file| file.sync_all(),
                |_| Err(io::Error::other("injected directory sync failure")),
            )
            .err(),
            Some(SupervisorLockError::Io)
        );
        assert!(
            lock.bind_task_workspace(directory_sync_task, &directory_sync_workspace)
                .is_ok()
        );

        let partial_workspace = create_workspace(workspace_parent.path(), "partial");
        let partial_task = Uuid::from_u128(0x201);
        let partial_path = lock.workspace_task_path(partial_task);
        let mut partial_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial_path)
            .expect("partial-record fixture creation failed");
        partial_file
            .write_all(b"{\"version\":1")
            .expect("partial-record fixture write failed");
        partial_file.sync_all().expect("partial-record sync failed");
        lock.directory
            .sync_all()
            .expect("state directory sync failed");
        assert_eq!(
            lock.bind_task_workspace(partial_task, &partial_workspace)
                .err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_scope_fingerprint_requires_exact_durable_lease_identity() {
        let directory = TempDir::new();
        let lock = Arc::new(acquire(directory.path()).expect("lock acquisition failed"));
        let lease = Lease {
            task_id: Uuid::from_u128(0x301),
            owner: "worker".into(),
            fencing_token: 7,
        };
        assert_eq!(
            lock.bound_worker_scope_fingerprint(&lease).err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        assert!(lock.bound_worker_scope_fingerprint(&lease).is_ok());

        let wrong_owner = Lease {
            owner: "other-worker".into(),
            ..lease.clone()
        };
        assert_eq!(
            lock.bound_worker_scope_fingerprint(&wrong_owner).err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );

        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(0x302),
            attempt: 0,
            fencing_token: 7,
        };
        lock.persist_intent(intent)
            .expect("intent persistence failed");
        let proof = lock
            .verify_never_dispatched(intent)
            .expect("no-dispatch evidence failed");
        lock.resolve_never_dispatched(proof)
            .expect("intent resolution failed");
        lock.seal_worker_lease_for_recovery(&lease, intent.operation_id)
            .expect("worker lease sealing failed");
        assert!(lock.bound_worker_scope_fingerprint(&lease).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_worker_lease_requires_existing_unsealed_binding_and_survives_reopen() {
        let directory = TempDir::new();
        let lock = acquire(directory.path()).expect("lock acquisition failed");
        assert_eq!(
            lock.bound_worker_lease().err(),
            Some(SupervisorLockError::InvalidIntentRecord),
            "a fresh supervisor directory has no lease to adopt"
        );

        let lease = Lease {
            task_id: Uuid::from_u128(0x311),
            owner: "diagnostic-worker".into(),
            fencing_token: 13,
        };
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        let first = lock
            .bound_worker_lease()
            .expect("bound lease should be readable");
        assert_eq!(first.0, lease);
        drop(lock);

        let reopened = acquire(directory.path()).expect("lock reopen failed");
        assert_eq!(
            reopened
                .bound_worker_lease()
                .expect("reopened binding should be readable"),
            first,
            "reopen must preserve the exact lease identity and scope fingerprint"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_worker_lease_rejects_a_sealed_scope() {
        let directory = TempDir::new();
        let lock = Arc::new(acquire(directory.path()).expect("lock acquisition failed"));
        let lease = Lease {
            task_id: Uuid::from_u128(0x321),
            owner: "sealed-worker".into(),
            fencing_token: 17,
        };
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(0x322),
            attempt: 0,
            fencing_token: 17,
        };
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        lock.persist_intent(intent)
            .expect("intent persistence failed");
        let proof = lock
            .verify_never_dispatched(intent)
            .expect("no-dispatch evidence failed");
        lock.resolve_never_dispatched(proof)
            .expect("intent resolution failed");
        lock.seal_worker_lease_for_recovery(&lease, intent.operation_id)
            .expect("worker lease sealing failed");

        assert_eq!(
            lock.bound_worker_lease().err(),
            Some(SupervisorLockError::IntentAlreadyExists),
            "a sealed lease is reserved for recovery and cannot be adopted as active"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn containerd_stop_requires_durable_start_and_independent_empty_native_cgroup() {
        use crate::{
            containerd_cli_transport::NativeStoppedTaskObservation,
            containerd_local_target::ContainerdTargetFingerprint,
            containerd_reconcile::NativeContainerId,
        };
        let state = TempDir::new();
        let lock = acquire(state.path()).unwrap();
        let lease = Lease {
            task_id: Uuid::from_u128(0xb01),
            owner: "worker".into(),
            fencing_token: 32,
        };
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(0xb02),
            attempt: 0,
            fencing_token: 32,
        };
        let pin = ContainerdTargetFingerprint::fixture([10; 32]);
        let id = NativeContainerId::from_cidfile_bytes("c".repeat(64).as_bytes()).unwrap();
        let uid = current_uid().unwrap();
        let cgroup_root = TempDir::new();
        let scope = format!(
            "/user.slice/user-{uid}.slice/user@{uid}.service/user.slice/nerdctl-{}.scope",
            id.as_str()
        );
        let cgroup = cgroup_root.path().join(scope.trim_start_matches('/'));
        fs::create_dir_all(&cgroup).unwrap();
        let meta = fs::metadata(&cgroup).unwrap();
        let binding = SupervisorBinding {
            intent,
            container_id: id.as_str().to_owned(),
            cgroup_path: scope,
            cgroup_device: meta.dev(),
            cgroup_inode: meta.ino(),
            memory_bytes: 134217728,
            cpu_quota_micros: 50000,
            cpu_period_micros: 100000,
            pids_limit: 32,
        };
        lock.bind_worker_lease(&lease).unwrap();
        lock.pin_worker_containerd_target(&lease, pin).unwrap();
        lock.persist_intent(intent).unwrap();
        lock.mark_create_may_have_been_sent(intent).unwrap();
        lock.persist_container_binding(&SupervisorContainerBinding {
            intent,
            container_id: id.as_str().to_owned(),
        })
        .unwrap();
        let stopped = NativeStoppedTaskObservation::fixture(intent, id.clone(), pin);
        assert!(
            lock.verify_containerd_stopped_at(&lease, &binding, &stopped, cgroup_root.path())
                .is_err()
        );
        lock.mark_containerd_start_may_have_been_sent(&lease, intent, id.as_str(), pin)
            .unwrap();
        lock.persist_cgroup_binding(&binding).unwrap();
        fs::write(cgroup.join("cgroup.procs"), b"123\n").unwrap();
        fs::write(cgroup.join("cgroup.events"), b"populated 1\n").unwrap();
        assert!(
            lock.verify_containerd_stopped_at(&lease, &binding, &stopped, cgroup_root.path())
                .is_err()
        );
        let wrong = NativeStoppedTaskObservation::fixture(
            intent,
            id,
            ContainerdTargetFingerprint::fixture([11; 32]),
        );
        fs::write(cgroup.join("cgroup.procs"), b"").unwrap();
        fs::write(cgroup.join("cgroup.events"), b"populated 0\n").unwrap();
        assert!(
            lock.verify_containerd_stopped_at(&lease, &binding, &wrong, cgroup_root.path())
                .is_err()
        );
        assert!(
            lock.verify_containerd_stopped_at(&lease, &binding, &stopped, cgroup_root.path())
                .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn containerd_discard_and_start_are_durable_mutually_exclusive() {
        use crate::containerd_local_target::ContainerdTargetFingerprint;
        for discard_first in [true, false] {
            let state = TempDir::new();
            let lock = acquire(state.path()).unwrap();
            let lease = Lease {
                task_id: Uuid::new_v4(),
                owner: "worker".into(),
                fencing_token: 33,
            };
            let intent = SupervisorIntent {
                task_id: lease.task_id,
                operation_id: Uuid::new_v4(),
                attempt: 0,
                fencing_token: 33,
            };
            let target = ContainerdTargetFingerprint::fixture([12; 32]);
            let id = "a".repeat(64);
            lock.bind_worker_lease(&lease).unwrap();
            lock.pin_worker_containerd_target(&lease, target).unwrap();
            lock.persist_intent(intent).unwrap();
            lock.mark_create_may_have_been_sent(intent).unwrap();
            lock.persist_container_binding(&SupervisorContainerBinding {
                intent,
                container_id: id.clone(),
            })
            .unwrap();
            if discard_first {
                lock.mark_containerd_discard_unstarted(&lease, intent, &id, target)
                    .unwrap();
                assert_eq!(
                    lock.observe_containerd_start_phase(&lease, intent, &id, target),
                    Ok(ContainerdStartPhase::DiscardMayHaveBeenSent)
                );
                assert_eq!(
                    lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target),
                    Err(SupervisorLockError::IntentAlreadyExists)
                );
                assert_eq!(
                    lock.mark_containerd_discard_unstarted(&lease, intent, &id, target),
                    Err(SupervisorLockError::IntentAlreadyExists)
                );
            } else {
                lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target)
                    .unwrap();
                assert_eq!(
                    lock.mark_containerd_discard_unstarted(&lease, intent, &id, target),
                    Err(SupervisorLockError::IntentAlreadyExists)
                );
            }
            drop(lock);
            let lock = acquire(state.path()).unwrap();
            assert_eq!(
                lock.observe_containerd_start_phase(&lease, intent, &id, target),
                Ok(if discard_first {
                    ContainerdStartPhase::DiscardMayHaveBeenSent
                } else {
                    ContainerdStartPhase::MayHaveBeenSent
                })
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn containerd_start_marker_cannot_be_replayed_or_applied_to_other_identity() {
        use crate::containerd_local_target::ContainerdTargetFingerprint;
        let state = TempDir::new();
        let lock = acquire(state.path()).unwrap();
        let lease = Lease {
            task_id: Uuid::from_u128(0xa01),
            owner: "worker".into(),
            fencing_token: 31,
        };
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(0xa02),
            attempt: 0,
            fencing_token: 31,
        };
        let target = ContainerdTargetFingerprint::fixture([8; 32]);
        let id = "a".repeat(64);
        lock.bind_worker_lease(&lease).unwrap();
        lock.pin_worker_containerd_target(&lease, target).unwrap();
        lock.persist_intent(intent).unwrap();
        assert_eq!(
            lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        lock.mark_create_may_have_been_sent(intent).unwrap();
        assert_eq!(
            lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        lock.persist_container_binding(&SupervisorContainerBinding {
            intent,
            container_id: id.clone(),
        })
        .unwrap();
        assert_eq!(
            lock.observe_containerd_start_phase(&lease, intent, &id, target),
            Ok(ContainerdStartPhase::NotRecorded)
        );
        assert_eq!(
            lock.mark_containerd_start_may_have_been_sent(&lease, intent, &"b".repeat(64), target),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target)
            .unwrap();
        assert_eq!(
            lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        assert_eq!(
            lock.observe_containerd_start_phase(&lease, intent, &id, target),
            Ok(ContainerdStartPhase::MayHaveBeenSent)
        );
        drop(lock);
        let lock = acquire(state.path()).unwrap();
        assert_eq!(
            lock.observe_containerd_start_phase(&lease, intent, &id, target),
            Ok(ContainerdStartPhase::MayHaveBeenSent)
        );
        assert_eq!(
            lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target),
            Err(SupervisorLockError::IntentAlreadyExists)
        );
        assert_eq!(
            lock.observe_containerd_start_phase(
                &lease,
                intent,
                &id,
                ContainerdTargetFingerprint::fixture([9; 32])
            ),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn containerd_native_compile_diagnostic_rejects_unknown_oom_and_wrong_receipt() {
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let spec = ContainerdValidationSpecRecord {
            start_identity: ContainerdStartRecord {
                version: 1,
                intent,
                container_id: "a".repeat(64),
                target_fingerprint: [1; 32],
            },
            spec: NativeValidationSpecBinding {
                purpose: NativeDataPurpose::Validate,
                template_digest: [1; 32],
                rendered_spec_digest: [2; 32],
                recipe_fingerprint: [3; 32],
                receipt_digest: [4; 32],
            },
        };
        let mut evidence = serde_json::json!({
            "version":2,"intent":intent,"container_id":spec.start_identity.container_id,
            "target_fingerprint":spec.start_identity.target_fingerprint,"pidfd_reaped":true,
            "exit_status":0,"validation_spec":spec.spec,"held":{"validation_memory":{"outcome":"clean",
                "baseline":{"oom":0,"kills":0,"groups":0},
                "final_counters":{"oom":0,"kills":0,"groups":0}}}
        });
        assert!(native_validation_diagnostic_matches(
            &evidence,
            &spec,
            CandidateCompileStatus::Passed
        ));
        assert!(!native_validation_diagnostic_matches(
            &evidence,
            &spec,
            CandidateCompileStatus::CargoFailed
        ));
        let apply = ContainerdValidationSpecRecord {
            spec: NativeValidationSpecBinding {
                purpose: NativeDataPurpose::PatchApply,
                ..spec.spec
            },
            start_identity: ContainerdStartRecord {
                version: 1,
                intent,
                container_id: spec.start_identity.container_id.clone(),
                target_fingerprint: spec.start_identity.target_fingerprint,
            },
        };
        let mut apply_evidence = evidence.clone();
        apply_evidence["validation_spec"] = serde_json::json!(apply.spec);
        assert!(!native_validation_diagnostic_matches(
            &apply_evidence,
            &apply,
            CandidateCompileStatus::Passed
        ));
        evidence["held"]["validation_memory"]["outcome"] = serde_json::json!("unknown");
        assert!(!native_validation_diagnostic_matches(
            &evidence,
            &spec,
            CandidateCompileStatus::Passed
        ));
        evidence["held"]["validation_memory"]["outcome"] = serde_json::json!("clean");
        evidence["validation_spec"]["receipt_digest"] = serde_json::json!([0u8; 32].to_vec());
        assert!(!native_validation_diagnostic_matches(
            &evidence,
            &spec,
            CandidateCompileStatus::Passed
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn containerd_validation_spec_pin_is_immutable_and_required_at_start() {
        use crate::containerd_local_target::ContainerdTargetFingerprint;
        let state = TempDir::new();
        let lock = acquire(state.path()).unwrap();
        let lease = Lease {
            task_id: Uuid::new_v4(),
            owner: "worker".into(),
            fencing_token: 31,
        };
        let intent = SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 31,
        };
        let target = ContainerdTargetFingerprint::fixture([8; 32]);
        let id = "a".repeat(64);
        let spec = NativeValidationSpecBinding {
            purpose: NativeDataPurpose::Validate,
            template_digest: [1; 32],
            rendered_spec_digest: [2; 32],
            recipe_fingerprint: [3; 32],
            receipt_digest: [5; 32],
        };
        let changed = NativeValidationSpecBinding {
            purpose: NativeDataPurpose::Validate,
            rendered_spec_digest: [4; 32],
            ..spec
        };
        lock.bind_worker_lease(&lease).unwrap();
        lock.pin_worker_containerd_target(&lease, target).unwrap();
        lock.persist_intent(intent).unwrap();
        lock.mark_create_may_have_been_sent(intent).unwrap();
        lock.persist_container_binding(&SupervisorContainerBinding {
            intent,
            container_id: id.clone(),
        })
        .unwrap();
        assert!(
            lock.mark_containerd_validation_start_may_have_been_sent(
                &lease, intent, &id, target, spec
            )
            .is_err()
        );
        lock.pin_containerd_validation_spec(&lease, intent, &id, target, spec)
            .unwrap();
        assert!(
            lock.pin_containerd_validation_spec(&lease, intent, &id, target, changed)
                .is_err()
        );
        assert!(
            lock.verify_containerd_validation_spec(&lease, intent, &id, target, Some(changed))
                .is_err()
        );
        assert!(
            lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target)
                .is_err()
        );
        assert!(
            lock.mark_containerd_validation_start_may_have_been_sent(
                &lease, intent, &id, target, changed
            )
            .is_err()
        );
        lock.mark_containerd_validation_start_may_have_been_sent(&lease, intent, &id, target, spec)
            .unwrap();
        drop(lock);
        let lock = acquire(state.path()).unwrap();
        lock.verify_containerd_validation_spec(&lease, intent, &id, target, Some(spec))
            .unwrap();
        assert!(
            lock.mark_containerd_validation_start_may_have_been_sent(
                &lease, intent, &id, target, spec
            )
            .is_err()
        );
        assert!(
            lock.verify_containerd_validation_spec(&lease, intent, &id, target, None)
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn containerd_review_pin_requires_exact_started_gateway_and_excludes_other_start_routes() {
        use crate::native_claude_channel_worker::NativeReadRole;
        use crate::{
            agent::Provider, containerd_local_target::ContainerdTargetFingerprint,
            inference_egress::ProviderEgressPolicy,
        };
        for (role, provider, host) in [
            (
                NativeReadRole::ClaudeReview,
                Provider::Claude,
                "api.anthropic.com",
            ),
            (NativeReadRole::CodexPlan, Provider::Codex, "chatgpt.com"),
            (
                NativeReadRole::CodexPatchInference,
                Provider::Codex,
                "chatgpt.com",
            ),
        ] {
            let wrong_role = match role {
                NativeReadRole::ClaudeReview => NativeReadRole::CodexPlan,
                NativeReadRole::CodexPlan | NativeReadRole::CodexPatchInference => {
                    NativeReadRole::ClaudeReview
                }
            };
            let state = TempDir::new();
            let lock = acquire(state.path()).unwrap();
            let lease = Lease {
                task_id: Uuid::new_v4(),
                owner: "worker".into(),
                fencing_token: 31,
            };
            let intent = SupervisorIntent {
                task_id: lease.task_id,
                operation_id: Uuid::new_v4(),
                attempt: 0,
                fencing_token: 31,
            };
            let target = ContainerdTargetFingerprint::fixture([8; 32]);
            let id = "a".repeat(64);
            let policy = ProviderEgressPolicy::new(provider, &[host.into()]).unwrap();
            let spec = NativeReviewSpecBinding {
                role,
                template_digest: [1; 32],
                rendered_spec_digest: [2; 32],
                recipe_fingerprint: [3; 32],
                request_binding_digest: [4; 32],
                gateway_policy_digest: policy.digest(),
                gateway_socket_digest: [5; 32],
                channel_socket_digest: [6; 32],
            };
            lock.bind_worker_lease(&lease).unwrap();
            lock.pin_worker_containerd_target(&lease, target).unwrap();
            let registration = lock.register_gateway(&lease, intent, &policy).unwrap();
            lock.persist_intent(intent).unwrap();
            assert!(
                lock.pin_containerd_review_spec(&lease, intent, &id, target, spec)
                    .is_err()
            );
            // Synthetic durable fixture, not a real gateway or model invocation.
            lock.write_gateway_record(
                &lock.gateway_record_path(GATEWAY_STARTED_PREFIX, intent.operation_id),
                &GatewaySocketRecord {
                    registration,
                    socket_digest: spec.gateway_socket_digest,
                },
            )
            .unwrap();
            lock.mark_create_may_have_been_sent(intent).unwrap();
            lock.persist_container_binding(&SupervisorContainerBinding {
                intent,
                container_id: id.clone(),
            })
            .unwrap();
            assert!(
                lock.pin_containerd_review_spec(
                    &lease,
                    intent,
                    &id,
                    target,
                    NativeReviewSpecBinding {
                        gateway_socket_digest: [9; 32],
                        ..spec
                    }
                )
                .is_err()
            );
            assert!(
                lock.pin_containerd_review_spec(
                    &lease,
                    intent,
                    &id,
                    target,
                    NativeReviewSpecBinding {
                        gateway_policy_digest: [9; 32],
                        ..spec
                    }
                )
                .is_err()
            );
            assert!(
                lock.pin_containerd_review_spec(
                    &lease,
                    intent,
                    &id,
                    target,
                    NativeReviewSpecBinding {
                        role: wrong_role,
                        ..spec
                    }
                )
                .is_err()
            );
            lock.pin_containerd_review_spec(&lease, intent, &id, target, spec)
                .unwrap();
            assert!(
                lock.verify_containerd_review_spec(
                    &lease,
                    intent,
                    &id,
                    target,
                    NativeReviewSpecBinding {
                        role: wrong_role,
                        ..spec
                    }
                )
                .is_err()
            );

            assert!(
                lock.pin_containerd_review_spec(&lease, intent, &id, target, spec)
                    .is_err()
            );
            let compile = NativeValidationSpecBinding {
                purpose: NativeDataPurpose::Validate,
                template_digest: [1; 32],
                rendered_spec_digest: [2; 32],
                recipe_fingerprint: [3; 32],
                receipt_digest: [4; 32],
            };
            assert!(
                lock.pin_containerd_validation_spec(&lease, intent, &id, target, compile)
                    .is_err()
            );
            assert!(
                lock.mark_containerd_validation_start_may_have_been_sent(
                    &lease, intent, &id, target, compile
                )
                .is_err()
            );
            assert!(
                lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target)
                    .is_err()
            );
            assert!(
                lock.mark_containerd_discard_unstarted(&lease, intent, &id, target)
                    .is_err()
            );
            lock.verify_containerd_review_spec(&lease, intent, &id, target, spec)
                .unwrap();
            if role == NativeReadRole::CodexPlan {
                let changed_role = NativeReviewSpecBinding {
                    role: NativeReadRole::CodexPatchInference,
                    ..spec
                };
                assert!(
                    lock.verify_containerd_review_spec(&lease, intent, &id, target, changed_role)
                        .is_err()
                );
            }
            let changed = NativeReviewSpecBinding {
                request_binding_digest: [9; 32],
                ..spec
            };
            assert!(
                lock.verify_containerd_review_spec(&lease, intent, &id, target, changed)
                    .is_err()
            );
            assert!(
                lock.mark_containerd_review_start_may_have_been_sent(
                    &lease, intent, &id, target, changed
                )
                .is_err()
            );
            lock.mark_containerd_review_start_may_have_been_sent(&lease, intent, &id, target, spec)
                .unwrap();
            assert!(
                lock.mark_containerd_review_start_may_have_been_sent(
                    &lease, intent, &id, target, spec
                )
                .is_err()
            );
            drop(lock);
            let lock = acquire(state.path()).unwrap();
            lock.verify_containerd_review_spec(&lease, intent, &id, target, spec)
                .unwrap();
            assert!(
                lock.mark_containerd_review_start_may_have_been_sent(
                    &lease, intent, &id, target, spec
                )
                .is_err()
            );
            assert!(
                lock.mark_containerd_start_may_have_been_sent(&lease, intent, &id, target)
                    .is_err()
            );
            assert!(
                lock.verify_native_compile_receipt_locked(
                    intent,
                    [4; 32],
                    CandidateCompileStatus::Passed
                )
                .is_err()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_containerd_target_pin_is_durable_and_backend_exclusive() {
        use crate::containerd_local_target::ContainerdTargetFingerprint;
        let state = TempDir::new();
        let lock = acquire(state.path()).unwrap();
        let lease = Lease {
            task_id: Uuid::from_u128(0x801),
            owner: "worker".into(),
            fencing_token: 21,
        };
        let pin = ContainerdTargetFingerprint::fixture([1; 32]);
        let changed = ContainerdTargetFingerprint::fixture([2; 32]);
        assert_eq!(
            lock.pin_worker_containerd_target(&lease, pin),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        lock.bind_worker_lease(&lease).unwrap();
        lock.pin_worker_containerd_target(&lease, pin).unwrap();
        lock.pin_worker_containerd_target(&lease, pin).unwrap();
        lock.verify_worker_containerd_target(&lease, pin).unwrap();
        assert_eq!(
            lock.verify_worker_containerd_target(&lease, changed),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.pin_worker_containerd_target(&lease, changed),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.pin_worker_docker_socket(&lease, Path::new("/nonexistent")),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        assert_eq!(
            lock.verify_worker_docker_socket(&lease, Path::new("/nonexistent")),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        drop(lock);
        let lock = acquire(state.path()).unwrap();
        lock.verify_worker_containerd_target(&lease, pin).unwrap();
        let wrong = Lease {
            fencing_token: 22,
            ..lease
        };
        assert_eq!(
            lock.verify_worker_containerd_target(&wrong, pin),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_containerd_target_pin_cannot_replace_docker_or_follow_intent_creation() {
        use crate::containerd_local_target::ContainerdTargetFingerprint;
        let lease = Lease {
            task_id: Uuid::from_u128(0x901),
            owner: "worker".into(),
            fencing_token: 23,
        };
        let pin = ContainerdTargetFingerprint::fixture([3; 32]);
        let state = TempDir::new();
        let lock = acquire(state.path()).unwrap();
        lock.bind_worker_lease(&lease).unwrap();
        let docker = WorkerDockerSocketPin {
            version: 1,
            identity: lock.require_worker_scope_identity(&lease).unwrap(),
            socket_fingerprint: [4; 32],
        };
        lock.write_gateway_record(&state.path().join(WORKER_DOCKER_SOCKET_FILE), &docker)
            .unwrap();
        assert_eq!(
            lock.pin_worker_containerd_target(&lease, pin),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
        let late_state = TempDir::new();
        let late = acquire(late_state.path()).unwrap();
        late.bind_worker_lease(&lease).unwrap();
        late.persist_intent(SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(0x902),
            attempt: 0,
            fencing_token: 23,
        })
        .unwrap();
        assert_eq!(
            late.pin_worker_containerd_target(&lease, pin),
            Err(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_docker_socket_pin_rejects_unregistered_lease_and_socket_replacement() {
        use std::os::unix::net::UnixListener;

        let state = TempDir::new();
        let socket_dir = TempDir::new();
        let socket_path = socket_dir.path().join("docker.sock");
        let previous_path = socket_dir.path().join("docker.sock.previous");
        let listener = UnixListener::bind(&socket_path).expect("test socket bind failed");
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
            .expect("test socket permissions failed");
        let lock = acquire(state.path()).expect("lock acquisition failed");
        let lease = Lease {
            task_id: Uuid::from_u128(0x401),
            owner: "worker".into(),
            fencing_token: 11,
        };
        assert_eq!(
            lock.pin_worker_docker_socket(&lease, &socket_path).err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        lock.pin_worker_docker_socket(&lease, &socket_path)
            .expect("socket pin failed");
        lock.verify_worker_docker_socket(&lease, &socket_path)
            .expect("socket verification failed");
        drop(lock);
        let lock = acquire(state.path()).expect("lock reacquisition failed");
        lock.verify_worker_docker_socket(&lease, &socket_path)
            .expect("durable socket pin verification failed");

        let wrong_fence = Lease {
            fencing_token: 12,
            ..lease.clone()
        };
        assert_eq!(
            lock.verify_worker_docker_socket(&wrong_fence, &socket_path)
                .err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );

        fs::rename(&socket_path, &previous_path).expect("old socket rename failed");
        let replacement = UnixListener::bind(&socket_path).expect("replacement socket bind failed");
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
            .expect("replacement socket permissions failed");
        assert_eq!(
            lock.verify_worker_docker_socket(&lease, &socket_path).err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
        drop(replacement);
        drop(listener);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_docker_socket_cannot_be_first_pinned_after_intent_creation() {
        use std::os::unix::net::UnixListener;

        let state = TempDir::new();
        let socket_dir = TempDir::new();
        let socket_path = socket_dir.path().join("docker.sock");
        let _listener = UnixListener::bind(&socket_path).expect("test socket bind failed");
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
            .expect("test socket permissions failed");
        let lock = acquire(state.path()).expect("lock acquisition failed");
        let lease = Lease {
            task_id: Uuid::from_u128(0x501),
            owner: "worker".into(),
            fencing_token: 13,
        };
        lock.bind_worker_lease(&lease)
            .expect("worker lease binding failed");
        lock.persist_intent(SupervisorIntent {
            task_id: lease.task_id,
            operation_id: Uuid::from_u128(0x502),
            attempt: 0,
            fencing_token: 13,
        })
        .expect("intent persistence failed");
        assert_eq!(
            lock.pin_worker_docker_socket(&lease, &socket_path).err(),
            Some(SupervisorLockError::InvalidIntentRecord)
        );
    }

    #[test]
    fn rejects_wrong_owner_and_hard_links() {
        let directory = TempDir::new();
        let metadata = fs::metadata(directory.path()).expect("test metadata missing");
        assert_eq!(
            validate_directory(&metadata, metadata.uid().wrapping_add(1)),
            Err(SupervisorLockError::UnsafeDirectory)
        );

        let file = directory.path().join(LOCK_FILE);
        create_lock_file(&file, 0o600);
        fs::hard_link(&file, directory.path().join("second-link"))
            .expect("test hard link creation failed");
        assert_eq!(
            acquire(directory.path()).err(),
            Some(SupervisorLockError::UnsafeLockFile)
        );
    }
}

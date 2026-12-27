//! Private operator pins for constructing the five native runtime roles.
//! Checking a pin set is not a qualification, lease, or execution permit.
//! The expected manifest hash must come from a separate trusted input.

use std::{
    net::Ipv4Addr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    containerd_cgroup::NativeResourceLimits,
    containerd_cli::NerdctlReadRecipe,
    containerd_cli_transport::{
        NativePatchApplyRuntime, NativeReviewRuntime, NativeSyntheticCreateTransport,
        NativeValidationRuntime, NerdctlReadTransport, VerifiedPinnedBinary, verify_binary_hold,
    },
    containerd_local_target::ObservedLocalContainerdTarget,
    containerd_oci_contract::{
        PATCH_APPLY_MOUNT_ORDER, PinnedPatchApplyOciTemplate, PinnedReviewOciTemplate,
        PinnedValidationOciTemplate, VALIDATION_MOUNT_ORDER, canonical_seccomp_digest,
        exact_native_mount_order, native_read_mount_order, verify_fixed_native_static,
        verify_validation_seccomp,
    },
    containerd_patch_apply_recipe::NativePatchApplyImage,
    containerd_preflight::{
        ContainerdDaemonIdentity, ContainerdScope, NativeOciIsolationPolicy, is_digest_image,
    },
    containerd_review_recipe::NativeReviewImage,
    native_claude_channel_worker::NativeReadRole,
    native_qualification_record::{QualificationRole, StaticQualificationRecord},
    policy::PolicyBundle,
    provider_task_input::{decode_disclosure_hash, read_private_operator_file},
    run_preflight::NativeToolFreeRuntimeSet,
    supervisor::CandidateCheckProfile,
};

const MAX_PIN_BYTES: usize = 64 * 1024;

/// Canonical path and independently observed device/inode pair.
pub(crate) type DirectoryIdentity = (PathBuf, (u64, u64));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeRuntimePinError {
    InvalidPin,
    InvalidFile,
    UnavailableTarget,
}

impl std::fmt::Display for NativeRuntimePinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPin => "native runtime pin set is invalid",
            Self::InvalidFile => "native runtime pinned file does not match",
            Self::UnavailableTarget => "pinned native runtime target is unavailable",
        })
    }
}

impl std::error::Error for NativeRuntimePinError {}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FilePin {
    pub(crate) path: PathBuf,
    sha3_256: String,
}

impl FilePin {
    pub(crate) fn digest(&self) -> Result<[u8; 32], NativeRuntimePinError> {
        if !absolute_clean(&self.path) {
            return Err(NativeRuntimePinError::InvalidPin);
        }
        let digest = decode_disclosure_hash(&self.sha3_256)
            .map_err(|_| NativeRuntimePinError::InvalidPin)?;
        if digest == [0; 32] {
            return Err(NativeRuntimePinError::InvalidPin);
        }
        Ok(digest)
    }

    fn read(&self) -> Result<Vec<u8>, NativeRuntimePinError> {
        let bytes = read_private_operator_file(&self.path)
            .map_err(|_| NativeRuntimePinError::InvalidFile)?;
        if <[u8; 32]>::from(Sha3_256::digest(&bytes)) != self.digest()? {
            return Err(NativeRuntimePinError::InvalidFile);
        }
        Ok(bytes)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BinaryPins {
    nerdctl: FilePin,
    ctr: FilePin,
    tini: FilePin,
    containerd: FilePin,
    rootlesskit: FilePin,
    runc: FilePin,
    #[serde(rename = "containerd-shim-runc-v2")]
    shim: FilePin,
    nsenter: FilePin,
}
impl BinaryPins {
    fn all(&self) -> [(&FilePin, &'static str); 8] {
        [
            (&self.nerdctl, "nerdctl"),
            (&self.ctr, "ctr"),
            (&self.tini, "tini"),
            (&self.containerd, "containerd"),
            (&self.rootlesskit, "rootlesskit"),
            (&self.runc, "runc"),
            (&self.shim, "containerd-shim-runc-v2"),
            (&self.nsenter, "nsenter"),
        ]
    }
    fn hold_platform(&self, uid: u32) -> Result<PinnedPlatformBinaryFiles, NativeRuntimePinError> {
        let hold = |pin: &FilePin| {
            verify_binary_hold(&pin.path, uid, pin.digest()?)
                .map_err(|_| NativeRuntimePinError::UnavailableTarget)
        };
        Ok(PinnedPlatformBinaryFiles {
            containerd: hold(&self.containerd)?,
            rootlesskit: hold(&self.rootlesskit)?,
            runc: hold(&self.runc)?,
            shim: hold(&self.shim)?,
            nsenter: hold(&self.nsenter)?,
        })
    }
}

/// Hash-checked host binary files, not proof of actual runc/shim selection.
/// The live process association is checked separately for containerd and
/// RootlessKit. An actual platform qualification remains independent.
struct PinnedPlatformBinaryFiles {
    containerd: VerifiedPinnedBinary,
    rootlesskit: VerifiedPinnedBinary,
    runc: VerifiedPinnedBinary,
    shim: VerifiedPinnedBinary,
    nsenter: VerifiedPinnedBinary,
}
impl PinnedPlatformBinaryFiles {
    fn recheck(&self) -> Result<(), NativeRuntimePinError> {
        for pin in [
            &self.containerd,
            &self.rootlesskit,
            &self.runc,
            &self.shim,
            &self.nsenter,
        ] {
            pin.recheck()
                .map_err(|_| NativeRuntimePinError::UnavailableTarget)?;
        }
        // The independently rendered nerdctl rootless OCI hook calls this
        // exact fixed path. Verify its identity, not merely the name.
        let hook = std::fs::metadata("/usr/bin/nsenter")
            .map_err(|_| NativeRuntimePinError::UnavailableTarget)?;
        self.nsenter
            .verify_observed_metadata(&hook)
            .map_err(|_| NativeRuntimePinError::UnavailableTarget)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsPin {
    memory_bytes: u64,
    cpu_quota_micros: u64,
    cpu_period_micros: u64,
    pids_limit: u64,
}

impl LimitsPin {
    fn checked(self) -> Result<NativeResourceLimits, NativeRuntimePinError> {
        if !(32 * 1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&self.memory_bytes)
            || !(1000..=1_000_000).contains(&self.cpu_period_micros)
            || self.cpu_quota_micros == 0
            || self.cpu_quota_micros > 4 * self.cpu_period_micros
            || !(1..=128).contains(&self.pids_limit)
        {
            return Err(NativeRuntimePinError::InvalidPin);
        }
        Ok(NativeResourceLimits {
            memory_bytes: self.memory_bytes,
            cpu_quota_micros: self.cpu_quota_micros,
            cpu_period_micros: self.cpu_period_micros,
            pids_limit: self.pids_limit,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolePin {
    image: String,
    work_root: PathBuf,
    template: FilePin,
    seccomp: FilePin,
    limits: Option<LimitsPin>,
    channel_parent: Option<PathBuf>,
    worker_executable_sha3: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roles {
    plan: RolePin,
    review: RolePin,
    inference: RolePin,
    apply: RolePin,
    validation: RolePin,
}

impl Roles {
    fn all(&self) -> [&RolePin; 5] {
        [
            &self.plan,
            &self.review,
            &self.inference,
            &self.apply,
            &self.validation,
        ]
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostPin {
    uid: u32,
    gid: u32,
    gateway: Ipv4Addr,
    deployment_id: Uuid,
    daemon_uuid: Uuid,
    daemon_pid: u32,
    daemon_pid_namespace_inode: u64,
    target_fingerprint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinFile {
    version: u32,
    task_id: Uuid,
    configuration_fingerprint: String,
    architecture: String,
    host: HostPin,
    binaries: BinaryPins,
    roles: Roles,
}

/// A separate operator-selected request to acquire initial target observation
/// bytes before composing a task-specific runtime pin. No task, provider,
/// credential, qualification or execution authorization enters this schema.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetObservationFile {
    version: u32,
    purpose: String,
    request_id: Uuid,
    architecture: String,
    host_uid: u32,
    host_gid: u32,
    deployment_id: Uuid,
    daemon_uuid: Uuid,
    daemon_pid: u32,
    daemon_pid_namespace_inode: u64,
    work_root: PathBuf,
    binaries: BinaryPins,
}

pub struct NativeTargetObservationRequest {
    pins: TargetObservationFile,
    scope: ContainerdScope,
    digest: [u8; 32],
    path: PathBuf,
}

#[derive(serde::Serialize)]
pub struct NativeTargetObservationResult {
    pub observed_target_fingerprint: String,
    pub observed_rootless_platform_observation_sha3: String,
    pub observation_request_sha3: String,
    pub target_metadata_observed: bool,
    pub local_host_runtime_binary_files_matched: bool,
    pub local_containerd_rootlesskit_executable_identities_matched: bool,
    pub live_runc_shim_selection_verified: bool,
    pub namespace_existence_verified: bool,
    pub runtime_qualified: bool,
    pub execution_authorized: bool,
}

impl NativeTargetObservationRequest {
    /// Checks the externally pinned request bytes only, without any live
    /// observation, CLI, or runtime operation. A digest calculated by this
    /// code is never substituted for the independently provided expected pin.
    pub fn load_operator_file(
        path: &Path,
        expected: [u8; 32],
    ) -> Result<Self, NativeRuntimePinError> {
        let raw =
            read_private_operator_file(path).map_err(|_| NativeRuntimePinError::InvalidFile)?;
        Self::parse(&raw, path, expected)
    }
    fn parse(raw: &[u8], path: &Path, expected: [u8; 32]) -> Result<Self, NativeRuntimePinError> {
        use NativeRuntimePinError::InvalidPin;
        if raw.is_empty()
            || raw.len() > MAX_PIN_BYTES
            || expected == [0; 32]
            || <[u8; 32]>::from(Sha3_256::digest(raw)) != expected
            || !absolute_clean(path)
        {
            return Err(InvalidPin);
        }
        let pins: TargetObservationFile = serde_json::from_slice(raw).map_err(|_| InvalidPin)?;
        let user_runtime = PathBuf::from(format!("/run/user/{}", pins.host_uid));
        if pins.version != 1
            || pins.purpose != "native_target_observation_only"
            || pins.request_id.is_nil()
            || pins.host_uid == 0
            || pins.host_uid != pins.host_gid
            || !matches!(pins.architecture.as_str(), "amd64" | "arm64")
            || !absolute_clean(&pins.work_root)
            || overlap(path, &pins.work_root)
            || pins.work_root.file_name().and_then(|v| v.to_str())
                != Some(&format!("mipsorcu-target-observation-{}", pins.request_id))
            || overlap(&pins.work_root, &user_runtime.join("containerd"))
            || overlap(&pins.work_root, &user_runtime.join("containerd-rootless"))
        {
            return Err(InvalidPin);
        }
        let all = pins.binaries.all();
        for (i, (pin, name)) in all.iter().enumerate() {
            pin.digest()?;
            if pin.path.file_name().and_then(|v| v.to_str()) != Some(*name)
                || overlap(&pin.path, path)
                || overlap(&pin.path, &pins.work_root)
                || all[..i]
                    .iter()
                    .any(|(other, _)| overlap(&other.path, &pin.path))
            {
                return Err(InvalidPin);
            }
        }
        let scope = ContainerdScope::new(
            pins.deployment_id,
            ContainerdDaemonIdentity {
                uuid: pins.daemon_uuid,
                pid: pins.daemon_pid,
                pid_namespace_inode: pins.daemon_pid_namespace_inode,
            },
            "overlayfs",
        )
        .map_err(|_| InvalidPin)?;
        Ok(Self {
            pins,
            scope,
            digest: expected,
            path: path.to_owned(),
        })
    }
    fn protected_paths(&self) -> Vec<&Path> {
        let mut paths: Vec<_> = self
            .pins
            .binaries
            .all()
            .into_iter()
            .map(|(pin, _)| pin.path.as_path())
            .collect();
        paths.push(&self.path);
        paths.push(Path::new("/usr/bin/nsenter"));
        paths
    }
    fn validate_work_boundary(
        &self,
        initially_empty: bool,
    ) -> Result<Vec<DirectoryIdentity>, NativeRuntimePinError> {
        use NativeRuntimePinError::UnavailableTarget;
        use std::os::unix::fs::MetadataExt;
        let root = &self.pins.work_root;
        let uid = self.pins.host_uid;
        crate::containerd_cli_transport::validate_private_layout(root, uid)
            .map_err(|_| UnavailableTarget)?;
        let mut entries = Vec::new();
        for path in [
            root.clone(),
            root.join("home"),
            root.join("config"),
            root.join("data"),
            root.join("nerdctl-data"),
        ] {
            let m = std::fs::symlink_metadata(&path).map_err(|_| UnavailableTarget)?;
            entries.push((path, (m.dev(), m.ino())));
        }
        if !distinct_directory_identities(&entries)
            || unexpected_runtime_aliases(&entries)?
            || !protected_files_outside_directory_roots(&self.protected_paths(), &entries)?
        {
            return Err(UnavailableTarget);
        }
        let mut scope_roots = entries.clone();
        // Existing rootless state may legitimately contain its detached
        // netns mount. Compare its root/ancestor identity against the
        // strict no-nested-mount work roots, without requiring the existing
        // daemon's own state tree to have no nested mounts.
        let runtime = PathBuf::from(format!("/run/user/{uid}"));
        let state_paths = [
            runtime.join("containerd"),
            runtime.join("containerd-rootless"),
        ];
        let work_observations = entries
            .iter()
            .map(observe_directory_ancestry)
            .collect::<Result<Vec<_>, _>>()?;
        let observe_state = |path: &Path| {
            let m = std::fs::symlink_metadata(path).map_err(|_| UnavailableTarget)?;
            if !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 {
                return Err(UnavailableTarget);
            }
            let root = (m.dev(), m.ino());
            let mount = boundary_mount(path, &m)?;
            let ancestors = crate::provider_task_input::operator_ancestor_identities(path, uid)
                .map_err(|_| UnavailableTarget)?;
            Ok(DirectoryAncestry {
                root,
                mount,
                ancestors: ancestors
                    .into_iter()
                    .map(|(dev, ino, _, _)| (dev, ino))
                    .collect(),
            })
        };
        for path in state_paths {
            let state = observe_state(&path)?;
            if entries
                .iter()
                .zip(&work_observations)
                .any(|(entry, obs)| overlap(&path, &entry.0) || ancestry_overlap(&state, obs))
            {
                return Err(UnavailableTarget);
            }
            for file in self.protected_paths() {
                let m = std::fs::symlink_metadata(file).map_err(|_| UnavailableTarget)?;
                if !m.is_file() {
                    return Err(UnavailableTarget);
                }
                let mount = boundary_mount(file, &m)?;
                let ancestors = crate::provider_task_input::operator_ancestor_identities(file, uid)
                    .map_err(|_| UnavailableTarget)?;
                if overlap(file, &path)
                    || mount_alias_possible(mount, state.mount)
                    || ancestors
                        .iter()
                        .any(|(dev, ino, _, _)| state.root == (*dev, *ino))
                {
                    return Err(UnavailableTarget);
                }
            }
            if observe_state(&path)? != state {
                return Err(UnavailableTarget);
            }
            scope_roots.push((path, state.root));
        }
        if entries
            .iter()
            .map(observe_directory_ancestry)
            .collect::<Result<Vec<_>, _>>()?
            != work_observations
        {
            return Err(UnavailableTarget);
        }
        if initially_empty {
            let expected = std::collections::BTreeSet::from([
                "home".to_owned(),
                "config".to_owned(),
                "data".to_owned(),
                "nerdctl-data".to_owned(),
                "nerdctl.toml".to_owned(),
            ]);
            let mut observed = std::collections::BTreeSet::new();
            for entry in std::fs::read_dir(root).map_err(|_| UnavailableTarget)? {
                let entry = entry.map_err(|_| UnavailableTarget)?;
                observed.insert(
                    entry
                        .file_name()
                        .into_string()
                        .map_err(|_| UnavailableTarget)?,
                );
            }
            if observed != expected {
                return Err(UnavailableTarget);
            }
            for (directory, _) in &entries[1..] {
                if std::fs::read_dir(directory)
                    .map_err(|_| UnavailableTarget)?
                    .next()
                    .is_some()
                {
                    return Err(UnavailableTarget);
                }
            }
        }
        let now = read_private_operator_file(&self.path).map_err(|_| UnavailableTarget)?;
        if <[u8; 32]>::from(Sha3_256::digest(now)) != self.digest {
            return Err(UnavailableTarget);
        }
        Ok(scope_roots)
    }
    /// Explicit daemon-read-only observation using exactly the operator's
    /// selected namespace and the fixed nerdctl info recipe. The isolated
    /// new work root may receive CLI-local state. Nothing claims that this
    /// namespace already exists, or that the observation authorizes it.
    pub async fn observe_read_only(
        &self,
    ) -> Result<NativeTargetObservationResult, NativeRuntimePinError> {
        use NativeRuntimePinError::{InvalidPin, UnavailableTarget};
        if crate::supervisor_lock::current_uid().map_err(|_| InvalidPin)? != self.pins.host_uid
            || rustix::process::getegid().as_raw() != self.pins.host_gid
            || self.pins.architecture
                != match std::env::consts::ARCH {
                    "aarch64" => "arm64",
                    "x86_64" => "amd64",
                    _ => return Err(InvalidPin),
                }
        {
            return Err(InvalidPin);
        }
        let before = self.validate_work_boundary(true)?;
        let binaries = &self.pins.binaries;
        let uid = self.pins.host_uid;
        let platform = binaries.hold_platform(uid)?;
        platform.recheck()?;
        for pin in [&binaries.nerdctl, &binaries.ctr, &binaries.tini] {
            crate::containerd_cli_transport::verify_binary(&pin.path, uid, pin.digest()?)
                .map_err(|_| UnavailableTarget)?;
        }
        let target = ObservedLocalContainerdTarget::observe(self.scope.clone(), uid)
            .await
            .map_err(|_| UnavailableTarget)?;
        target
            .verify_pinned_rootless_executables(&platform.containerd, &platform.rootlesskit)
            .await
            .map_err(|_| UnavailableTarget)?;
        let mut views: Vec<PathBuf> = self
            .protected_paths()
            .into_iter()
            .map(Path::to_path_buf)
            .collect();
        views.extend(
            before
                .iter()
                .filter(|(path, _)| path.starts_with(&self.pins.work_root))
                .map(|(path, _)| path.clone()),
        );
        views.push(self.pins.work_root.join("nerdctl.toml"));
        target
            .verify_operator_path_view(&views)
            .await
            .map_err(|_| UnavailableTarget)?;
        let recipe = NerdctlReadRecipe::new(
            binaries.nerdctl.path.clone(),
            self.pins.work_root.clone(),
            uid,
            self.scope.clone(),
        )
        .map_err(|_| InvalidPin)?;
        let read = NerdctlReadTransport::new(recipe, binaries.nerdctl.digest()?);
        // Native info cross-checks the operator-selected daemon UUID/PID/ns,
        // scope, snapshotter, rootless and systemd manager; no pull/create.
        read.check_native_info(&target)
            .await
            .map_err(|_| UnavailableTarget)?;
        platform.recheck()?;
        for pin in [&binaries.nerdctl, &binaries.ctr, &binaries.tini] {
            crate::containerd_cli_transport::verify_binary(&pin.path, uid, pin.digest()?)
                .map_err(|_| UnavailableTarget)?;
        }
        target
            .verify_pinned_rootless_executables(&platform.containerd, &platform.rootlesskit)
            .await
            .map_err(|_| UnavailableTarget)?;
        target
            .verify_operator_path_view(&views)
            .await
            .map_err(|_| UnavailableTarget)?;
        if self.validate_work_boundary(false)? != before {
            return Err(UnavailableTarget);
        }
        let hex = |value: &[u8; 32]| value.iter().map(|b| format!("{b:02x}")).collect();
        Ok(NativeTargetObservationResult {
            observed_target_fingerprint: hex(target.fingerprint().bytes()),
            observed_rootless_platform_observation_sha3: hex(
                &target.rootless_platform_observation_digest()
            ),
            observation_request_sha3: hex(&self.digest),
            target_metadata_observed: true,
            local_host_runtime_binary_files_matched: true,
            local_containerd_rootlesskit_executable_identities_matched: true,
            live_runc_shim_selection_verified: false,
            namespace_existence_verified: false,
            runtime_qualified: false,
            execution_authorized: false,
        })
    }
}

/// Verified manifest identity and the five role-specific expected file pins.
/// Referenced bytes are checked separately; the manifest alone never grants
/// a model route or certifies runtime behavior.
pub struct NativeRuntimePins {
    pins: PinFile,
    scope: ContainerdScope,
    target_fingerprint: [u8; 32],
    digest: [u8; 32],
    manifest_path: Option<PathBuf>,
}

pub(crate) fn absolute_clean(path: &Path) -> bool {
    crate::provider_task_input::operator_absolute_path_spelling(path)
}

pub(crate) fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn digest_field(value: &str) -> Result<[u8; 32], NativeRuntimePinError> {
    let digest = decode_disclosure_hash(value).map_err(|_| NativeRuntimePinError::InvalidPin)?;
    if digest == [0; 32] {
        return Err(NativeRuntimePinError::InvalidPin);
    }
    Ok(digest)
}

impl NativeRuntimePins {
    /// Load a private manifest with an independently supplied expected hash.
    /// This verifies static pins only. It does not contact containerd, read
    /// profiles, look up credentials, or start a process.
    pub fn load_operator_file(
        path: &Path,
        expected_sha3: [u8; 32],
        bundle: &PolicyBundle,
        task_id: Uuid,
    ) -> Result<Self, NativeRuntimePinError> {
        let bytes =
            read_private_operator_file(path).map_err(|_| NativeRuntimePinError::InvalidFile)?;
        let mut pins = Self::parse(&bytes, expected_sha3, bundle, task_id)?;
        if !pins.disjoint_from_task_paths(&[path]) {
            return Err(NativeRuntimePinError::InvalidPin);
        }
        pins.manifest_path = Some(path.to_owned());
        Ok(pins)
    }

    pub fn parse(
        bytes: &[u8],
        expected_sha3: [u8; 32],
        bundle: &PolicyBundle,
        task_id: Uuid,
    ) -> Result<Self, NativeRuntimePinError> {
        use NativeRuntimePinError::InvalidPin;
        if bytes.is_empty()
            || bytes.len() > MAX_PIN_BYTES
            || <[u8; 32]>::from(Sha3_256::digest(bytes)) != expected_sha3
        {
            return Err(InvalidPin);
        }
        let pins: PinFile = serde_json::from_slice(bytes).map_err(|_| InvalidPin)?;
        let host = &pins.host;
        let autonomy = bundle.autonomy_config();
        if bundle.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || autonomy.planner != crate::agent::Provider::Codex
            || autonomy.implementer != crate::agent::Provider::Codex
            || autonomy.reviewer != crate::agent::Provider::Claude
            || bundle.allowed_assignee_id().is_none()
            || pins.version != 2
            || task_id.is_nil()
            || pins.task_id != task_id
            || digest_field(&pins.configuration_fingerprint)?
                != bundle.operator_configuration_fingerprint()
            || !matches!(pins.architecture.as_str(), "arm64" | "amd64")
            || host.uid == 0
            || host.uid != host.gid
            || host.gateway.is_unspecified()
            || host.gateway.is_loopback()
            || host.gateway.is_multicast()
        {
            return Err(InvalidPin);
        }
        let scope = ContainerdScope::new(
            host.deployment_id,
            ContainerdDaemonIdentity {
                uuid: host.daemon_uuid,
                pid: host.daemon_pid,
                pid_namespace_inode: host.daemon_pid_namespace_inode,
            },
            "overlayfs",
        )
        .map_err(|_| InvalidPin)?;
        let target_fingerprint = digest_field(&host.target_fingerprint)?;
        let binary_pins = pins.binaries.all();
        for (index, (file, name)) in binary_pins.iter().enumerate() {
            file.digest()?;
            if file.path.file_name().and_then(|v| v.to_str()) != Some(*name)
                || binary_pins[..index]
                    .iter()
                    .any(|(other, _)| overlap(&other.path, &file.path))
            {
                return Err(InvalidPin);
            }
        }
        let roles = pins.roles.all();
        for (index, role) in roles.iter().enumerate() {
            role.template.digest()?;
            role.seccomp.digest()?;
            if !is_digest_image(&role.image)
                || role.image.starts_with('-')
                || !absolute_clean(&role.work_root)
                || role.template.path == role.seccomp.path
                || roles[..index].iter().any(|prior| {
                    overlap(&prior.work_root, &role.work_root)
                        || prior.template.path == role.template.path
                })
                || roles.iter().any(|other| {
                    overlap(&other.work_root, &role.template.path)
                        || overlap(&other.work_root, &role.seccomp.path)
                        || binary_pins
                            .iter()
                            .any(|(binary, _)| overlap(&other.work_root, &binary.path))
                })
            {
                return Err(InvalidPin);
            }
            if index < 3 {
                let channel = role.channel_parent.as_deref().ok_or(InvalidPin)?;
                if !absolute_clean(channel)
                    || roles.iter().any(|other| {
                        overlap(channel, &other.work_root)
                            || overlap(channel, &other.template.path)
                            || overlap(channel, &other.seccomp.path)
                    })
                    || binary_pins
                        .iter()
                        .any(|(binary, _)| overlap(channel, &binary.path))
                {
                    return Err(InvalidPin);
                }
                digest_field(role.worker_executable_sha3.as_deref().ok_or(InvalidPin)?)?;
                role.limits.ok_or(InvalidPin)?.checked()?;
            } else {
                if role.channel_parent.is_some() || role.worker_executable_sha3.is_some() {
                    return Err(InvalidPin);
                }
                if index == 3 {
                    role.limits.ok_or(InvalidPin)?.checked()?;
                } else if role.limits.is_some() {
                    // Validation RustChecks resource limits are fixed by its recipe.
                    return Err(InvalidPin);
                }
            }
        }
        Ok(Self {
            pins,
            scope,
            target_fingerprint,
            digest: expected_sha3,
            manifest_path: None,
        })
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// Scope-independent identity of the static runtime compatibility
    /// profile. This is NOT the production target fingerprint or actual
    /// qualification evidence. The qualification record must independently
    /// bind this profile, the observed platform and every distinct synthetic
    /// fixture target, while the runtime checks its own task/scope separately.
    pub fn static_compatibility_profile_digest(&self) -> Result<[u8; 32], NativeRuntimePinError> {
        use crate::supervisor::{
            VALIDATION_CPU_NANOS, VALIDATION_CPU_PERIOD_MICROS, VALIDATION_PIDS_LIMIT,
        };
        let invalid = NativeRuntimePinError::InvalidPin;
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:native-runtime-static-compatibility-profile:v2:");
        let mut field = |tag: &[u8], bytes: &[u8]| -> Result<(), NativeRuntimePinError> {
            let tag_len = u32::try_from(tag.len()).map_err(|_| invalid)?;
            let len = u64::try_from(bytes.len()).map_err(|_| invalid)?;
            hash.update(tag_len.to_be_bytes());
            hash.update(tag);
            hash.update(len.to_be_bytes());
            hash.update(bytes);
            Ok(())
        };
        field(b"architecture", self.pins.architecture.as_bytes())?;
        field(b"host-uid", &self.pins.host.uid.to_be_bytes())?;
        field(b"host-gid", &self.pins.host.gid.to_be_bytes())?;
        field(b"gateway-ipv4", &self.pins.host.gateway.octets())?;
        field(b"snapshotter", self.scope.snapshotter().as_bytes())?;
        for (pin, name) in self.pins.binaries.all() {
            field(name.as_bytes(), &pin.digest()?)?;
        }
        // The known role order and explicit name tags prevent substitution
        // between roles even if two images or profiles have identical bytes.
        let names = ["plan", "review", "inference", "apply", "validation"];
        for (name, role) in names.into_iter().zip(self.pins.roles.all()) {
            field(b"role", name.as_bytes())?;
            field(b"image", role.image.as_bytes())?;
            field(b"oci-template", &role.template.digest()?)?;
            field(b"seccomp", &role.seccomp.digest()?)?;
            match &role.worker_executable_sha3 {
                Some(value) => field(b"worker-sha3", &digest_field(value)?)?,
                None => field(b"worker-sha3-absent", &[])?,
            }
            let limits = match role.limits {
                Some(limits) if name != "validation" => limits.checked()?,
                None if name == "validation" => NativeResourceLimits {
                    memory_bytes: CandidateCheckProfile::RustChecks.memory_bytes(),
                    cpu_quota_micros: VALIDATION_CPU_NANOS * VALIDATION_CPU_PERIOD_MICROS
                        / 1_000_000_000,
                    cpu_period_micros: VALIDATION_CPU_PERIOD_MICROS,
                    pids_limit: VALIDATION_PIDS_LIMIT,
                },
                _ => return Err(invalid),
            };
            field(b"memory-bytes", &limits.memory_bytes.to_be_bytes())?;
            field(b"cpu-quota-micros", &limits.cpu_quota_micros.to_be_bytes())?;
            field(
                b"cpu-period-micros",
                &limits.cpu_period_micros.to_be_bytes(),
            )?;
            field(b"pids-limit", &limits.pids_limit.to_be_bytes())?;
        }
        Ok(hash.finalize().into())
    }
    /// Static role manifest identities in the qualification record's
    /// explicit order (apply, inference, plan, review, validation). This
    /// does not observe a daemon or claim the referenced image is present.
    pub(crate) fn qualification_image_manifest_digests(
        &self,
    ) -> Result<[[u8; 32]; 5], NativeRuntimePinError> {
        let mut output = [[0; 32]; 5];
        for (slot, role) in output.iter_mut().zip([
            &self.pins.roles.apply,
            &self.pins.roles.inference,
            &self.pins.roles.plan,
            &self.pins.roles.review,
            &self.pins.roles.validation,
        ]) {
            let (_, digest) = role
                .image
                .rsplit_once("@sha256:")
                .ok_or(NativeRuntimePinError::InvalidPin)?;
            *slot = digest_field(digest)?;
            if *slot == [0; 32] {
                return Err(NativeRuntimePinError::InvalidPin);
            }
        }
        Ok(output)
    }

    pub(crate) fn qualification_deployment_id(&self) -> Uuid {
        self.pins.host.deployment_id
    }

    pub(crate) fn pinned_target_fingerprint(&self) -> &[u8; 32] {
        &self.target_fingerprint
    }
    pub(crate) fn matches_task_policy(&self, bundle: &PolicyBundle, task_id: Uuid) -> bool {
        !task_id.is_nil()
            && self.pins.task_id == task_id
            && digest_field(&self.pins.configuration_fingerprint).ok()
                == Some(bundle.operator_configuration_fingerprint())
    }

    /// Config inputs for the existing native-only Engine adapter. Actual
    /// per-role limits and images remain enforced by each typed runtime.
    pub(crate) fn execution_config_pins(
        &self,
    ) -> Result<(&str, NativeResourceLimits), NativeRuntimePinError> {
        let limits = self
            .pins
            .roles
            .inference
            .limits
            .ok_or(NativeRuntimePinError::InvalidPin)?
            .checked()?;
        Ok((&self.pins.roles.validation.image, limits))
    }

    pub(crate) fn pinned_file_paths(&self) -> Vec<&Path> {
        let mut result: Vec<&Path> = self
            .pins
            .binaries
            .all()
            .into_iter()
            .map(|(pin, _)| pin.path.as_path())
            .collect();
        for role in self.pins.roles.all() {
            result.push(role.template.path.as_path());
            result.push(role.seccomp.path.as_path());
        }
        if let Some(manifest) = &self.manifest_path {
            result.push(manifest.as_path());
        }
        result
    }

    /// No task-controlled route directory or disclosure file may overlap the
    /// fixed runtime work roots, sockets, executable or template pins.
    /// This is a path preflight; dispatch still checks the live identities.
    pub(crate) fn disjoint_from_task_paths(&self, paths: &[&Path]) -> bool {
        let binaries = &self.pins.binaries;
        let binary_paths = binaries.all().map(|(pin, _)| &pin.path);
        let runtime_root = PathBuf::from(format!("/run/user/{}", self.pins.host.uid));
        let daemon_directory = runtime_root.join("containerd");
        let rootless_directory = runtime_root.join("containerd-rootless");
        paths.iter().all(|path| {
            absolute_clean(path)
                && !overlap(path, &daemon_directory)
                && !overlap(path, &rootless_directory)
                && self
                    .manifest_path
                    .as_ref()
                    .is_none_or(|manifest| !overlap(path, manifest))
                && binary_paths.iter().all(|binary| !overlap(path, binary))
                && self.pins.roles.all().iter().all(|role| {
                    !overlap(path, &role.work_root)
                        && !overlap(path, &role.template.path)
                        && !overlap(path, &role.seccomp.path)
                        && role
                            .channel_parent
                            .as_ref()
                            .is_none_or(|channel| !overlap(path, channel))
                })
        })
    }

    /// Independently verify referenced private OCI and seccomp files. The
    /// digest never comes from the file whose bytes are being checked.
    pub fn verify_static_files(&self) -> Result<(), NativeRuntimePinError> {
        use NativeRuntimePinError::{InvalidFile, InvalidPin};
        for (index, role) in self.pins.roles.all().into_iter().enumerate() {
            let bytes = role.template.read()?;
            let digest = role.template.digest()?;
            let parsed = match index {
                0 => PinnedReviewOciTemplate::parse_plan(&bytes, digest, &role.image).map(|_| ()),
                1 => PinnedReviewOciTemplate::parse(&bytes, digest, &role.image).map(|_| ()),
                2 => PinnedReviewOciTemplate::parse_patch_inference(&bytes, digest, &role.image)
                    .map(|_| ()),
                3 => PinnedPatchApplyOciTemplate::parse(&bytes, digest, &role.image).map(|_| ()),
                4 => PinnedValidationOciTemplate::parse(
                    &bytes,
                    digest,
                    &role.image,
                    CandidateCheckProfile::RustChecks,
                )
                .map(|_| ()),
                _ => return Err(InvalidPin),
            };
            parsed.map_err(|_| InvalidFile)?;
            self.check_template_role(index, role, &bytes)?;
            self.seccomp_digest(role, &bytes)?;
        }
        Ok(())
    }

    fn check_template_role(
        &self,
        index: usize,
        role: &RolePin,
        bytes: &[u8],
    ) -> Result<(), NativeRuntimePinError> {
        use NativeRuntimePinError::{InvalidFile, InvalidPin};
        const SLOT: &str = "@MIPSORCU_QUALIFIED_DYNAMIC@";
        let expected: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| InvalidFile)?;
        verify_fixed_native_static(&expected).map_err(|_| InvalidFile)?;
        let (host, args, env, limits) = if index < 3 {
            let kind = [
                NativeReadRole::CodexPlan,
                NativeReadRole::ClaudeReview,
                NativeReadRole::CodexPatchInference,
            ][index];
            exact_native_mount_order(&expected, &native_read_mount_order(kind.run_directory()))
                .map_err(|_| InvalidFile)?;
            let host = kind.hostname();
            (
                host,
                vec![
                    "/sbin/tini",
                    "--",
                    "/usr/local/bin/mipsorcu-orchestrator",
                    kind.wrapper_mode(),
                    SLOT,
                ],
                vec![
                    "PATH=/usr/local/bin:/usr/bin:/bin".into(),
                    format!("HOSTNAME={host}"),
                ],
                role.limits.ok_or(InvalidPin)?.checked()?,
            )
        } else if index == 3 {
            exact_native_mount_order(&expected, &PATCH_APPLY_MOUNT_ORDER)
                .map_err(|_| InvalidFile)?;
            (
                "mipsorcu-apply",
                vec![
                    "/sbin/tini",
                    "--",
                    "/usr/local/bin/mipsorcu-orchestrator",
                    "native-offline-apply-patch-file-worker",
                    SLOT,
                    SLOT,
                    SLOT,
                ],
                vec![
                    "PATH=/usr/local/bin:/usr/bin:/bin".into(),
                    "HOSTNAME=mipsorcu-apply".into(),
                ],
                role.limits.ok_or(InvalidPin)?.checked()?,
            )
        } else if index == 4 {
            exact_native_mount_order(&expected, &VALIDATION_MOUNT_ORDER)
                .map_err(|_| InvalidFile)?;
            let env: Vec<String> = serde_json::from_value(
                expected
                    .pointer("/process/env")
                    .cloned()
                    .ok_or(InvalidFile)?,
            )
            .map_err(|_| InvalidFile)?;
            let mut required = crate::supervisor::COMPILE_ENV.to_vec();
            required.push("HOSTNAME=mipsorcu-validate");
            if env.len() != required.len()
                || !required
                    .iter()
                    .all(|item| env.iter().filter(|value| value.as_str() == *item).count() == 1)
            {
                return Err(InvalidFile);
            }
            (
                "mipsorcu-validate",
                vec![
                    "/sbin/tini",
                    "--",
                    "/bin/sh",
                    "-ec",
                    crate::containerd_validation_recipe::NATIVE_VALIDATION_GUARD,
                    "mipsorcu-validate",
                    CandidateCheckProfile::RustChecks.bootstrap(),
                ],
                env,
                NativeResourceLimits {
                    memory_bytes: CandidateCheckProfile::RustChecks.memory_bytes(),
                    cpu_quota_micros: crate::supervisor::VALIDATION_CPU_NANOS
                        * crate::supervisor::VALIDATION_CPU_PERIOD_MICROS
                        / 1_000_000_000,
                    cpu_period_micros: crate::supervisor::VALIDATION_CPU_PERIOD_MICROS,
                    pids_limit: crate::supervisor::VALIDATION_PIDS_LIMIT,
                },
            )
        } else {
            return Err(InvalidPin);
        };
        let policy = NativeOciIsolationPolicy {
            args: args.into_iter().map(str::to_owned).collect(),
            env,
            cwd: "/".into(),
            uid: 0,
            gid: 0,
            additional_gids: vec![0],
            memory_bytes: limits.memory_bytes,
            cpu_quota_micros: limits.cpu_quota_micros,
            cpu_period_micros: limits.cpu_period_micros,
            pids_limit: limits.pids_limit,
        };
        if expected.get("hostname").and_then(serde_json::Value::as_str) != Some(host)
            || !policy.matches_expected_value(&expected)
        {
            return Err(InvalidFile);
        }
        Ok(())
    }

    fn seccomp_digest(
        &self,
        role: &RolePin,
        template: &[u8],
    ) -> Result<[u8; 32], NativeRuntimePinError> {
        use NativeRuntimePinError::InvalidFile;
        // The typed template parser has already rejected duplicate JSON keys.
        let spec: serde_json::Value = serde_json::from_slice(template).map_err(|_| InvalidFile)?;
        let profile = spec.pointer("/linux/seccomp").ok_or(InvalidFile)?;
        verify_validation_seccomp(profile, &self.pins.architecture).map_err(|_| InvalidFile)?;
        let profile_bytes = serde_json::to_vec(profile).map_err(|_| InvalidFile)?;
        let expected = canonical_seccomp_digest(&profile_bytes).map_err(|_| InvalidFile)?;
        if canonical_seccomp_digest(&role.seccomp.read()?).map_err(|_| InvalidFile)? != expected {
            return Err(InvalidFile);
        }
        Ok(expected)
    }

    /// Actual host metadata only; unlike the static file check the pinned
    /// role directories must already exist. No runtime or channel directory
    /// may alias another via a different path.
    pub(crate) fn directory_identities(
        &self,
    ) -> Result<Vec<DirectoryIdentity>, NativeRuntimePinError> {
        use NativeRuntimePinError::{InvalidPin, UnavailableTarget};
        use std::os::unix::fs::MetadataExt;
        let uid = crate::supervisor_lock::current_uid().map_err(|_| UnavailableTarget)?;
        if uid != self.pins.host.uid {
            return Err(InvalidPin);
        }
        let mut entries = Vec::new();
        for role in self.pins.roles.all() {
            crate::containerd_cli_transport::validate_private_layout(&role.work_root, uid)
                .map_err(|_| UnavailableTarget)?;
            for path in [
                role.work_root.clone(),
                role.work_root.join("home"),
                role.work_root.join("config"),
                role.work_root.join("data"),
                role.work_root.join("nerdctl-data"),
            ]
            .into_iter()
            .chain(role.channel_parent.clone())
            {
                let metadata = crate::inference_egress::private_parent(&path)
                    .map_err(|_| UnavailableTarget)?;
                entries.push((path, (metadata.dev(), metadata.ino())));
            }
        }
        if !distinct_directory_identities(&entries)
            || unexpected_runtime_aliases(&entries)?
            || !protected_files_outside_directory_roots(&self.pinned_file_paths(), &entries)?
        {
            return Err(InvalidPin);
        }
        Ok(entries)
    }

    /// Assemble the existing native runtime types without credentials or a DB.
    /// The explicitly selected host is observed read-only; no image pull,
    /// unpack, create, task start or model call is issued. The caller must
    /// separately hold actual runtime qualification and execution authority.
    pub async fn prepare_runtime_set(
        &self,
    ) -> Result<NativeToolFreeRuntimeSet, NativeRuntimePinError> {
        self.prepare_runtime_set_with_qualification_claims(None)
            .await
    }

    /// Only a diagnostic comparison of live metadata with independently
    /// pinned static role claims. Does not authenticate or issue qualification.
    pub(crate) async fn prepare_runtime_set_with_qualification_claims(
        &self,
        qualification: Option<&StaticQualificationRecord>,
    ) -> Result<NativeToolFreeRuntimeSet, NativeRuntimePinError> {
        use NativeRuntimePinError::{InvalidFile, InvalidPin, UnavailableTarget};
        self.verify_static_files()?;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            _ => return Err(InvalidPin),
        };
        if self.pins.architecture != architecture
            || crate::supervisor_lock::current_uid().map_err(|_| InvalidPin)? != self.pins.host.uid
            || rustix::process::getegid().as_raw() != self.pins.host.gid
        {
            return Err(InvalidPin);
        }
        let directories = self.directory_identities()?;
        let platform = self.pins.binaries.hold_platform(self.pins.host.uid)?;
        platform.recheck()?;
        let plan = self
            .prepare_read(&self.pins.roles.plan, 0, qualification, &platform)
            .await?;
        let review = self
            .prepare_read(&self.pins.roles.review, 1, qualification, &platform)
            .await?;
        let inference = self
            .prepare_read(&self.pins.roles.inference, 2, qualification, &platform)
            .await?;
        let role = &self.pins.roles.apply;
        let bytes = role.template.read()?;
        let template =
            PinnedPatchApplyOciTemplate::parse(&bytes, role.template.digest()?, &role.image)
                .map_err(|_| InvalidFile)?;
        let image = NativePatchApplyImage {
            image: role.image.clone(),
            architecture: self.pins.architecture.clone(),
            init_binary: self.pins.binaries.tini.path.clone(),
            seccomp_profile: role.seccomp.path.clone(),
            seccomp_digest: self.seccomp_digest(role, &bytes)?,
        };
        let (transport, target) = self
            .prepare_transport(role, QualificationRole::Apply, qualification, &platform)
            .await?;
        let apply = Arc::new(
            NativePatchApplyRuntime::new(
                transport,
                target,
                template,
                image,
                self.pins.host.gid,
                self.pins.host.gateway,
                role.limits.ok_or(InvalidPin)?.checked()?,
            )
            .map_err(|_| UnavailableTarget)?,
        );
        let role = &self.pins.roles.validation;
        let bytes = role.template.read()?;
        let template = PinnedValidationOciTemplate::parse(
            &bytes,
            role.template.digest()?,
            &role.image,
            CandidateCheckProfile::RustChecks,
        )
        .map_err(|_| InvalidFile)?;
        self.seccomp_digest(role, &bytes)?;
        let (transport, target) = self
            .prepare_transport(
                role,
                QualificationRole::Validation,
                qualification,
                &platform,
            )
            .await?;
        let validation = Arc::new(
            NativeValidationRuntime::new(
                transport,
                target,
                template,
                role.image.clone(),
                self.pins.binaries.tini.path.clone(),
                role.seccomp.path.clone(),
                self.pins.host.gid,
                self.pins.host.gateway,
            )
            .map_err(|_| UnavailableTarget)?,
        );
        platform.recheck()?;
        plan.target()
            .verify_pinned_rootless_executables(&platform.containerd, &platform.rootlesskit)
            .await
            .map_err(|_| UnavailableTarget)?;
        if self.directory_identities()? != directories {
            return Err(UnavailableTarget);
        }
        Ok(NativeToolFreeRuntimeSet {
            plan,
            review,
            inference,
            apply,
            validation,
        })
    }

    async fn prepare_transport(
        &self,
        role: &RolePin,
        qualification_role: QualificationRole,
        qualification: Option<&StaticQualificationRecord>,
        platform: &PinnedPlatformBinaryFiles,
    ) -> Result<
        (
            NativeSyntheticCreateTransport,
            ObservedLocalContainerdTarget,
        ),
        NativeRuntimePinError,
    > {
        use NativeRuntimePinError::{InvalidPin, UnavailableTarget};
        let uid = self.pins.host.uid;
        let binaries = &self.pins.binaries;
        crate::containerd_cli_transport::verify_binary(
            &binaries.tini.path,
            uid,
            binaries.tini.digest()?,
        )
        .map_err(|_| UnavailableTarget)?;
        let target = ObservedLocalContainerdTarget::observe(self.scope.clone(), uid)
            .await
            .map_err(|_| UnavailableTarget)?;
        if target.fingerprint().bytes() != &self.target_fingerprint {
            return Err(UnavailableTarget);
        }
        // Compare the scope-independent rootless trial observation before
        // inspecting image metadata for this role. This is not a full
        // platform identity check or execution authorization.
        if let Some(qualification) = qualification {
            qualification
                .check_rootless_observation(&target.rootless_platform_observation_digest())
                .map_err(|_| UnavailableTarget)?;
        }
        platform.recheck()?;
        target
            .verify_pinned_rootless_executables(&platform.containerd, &platform.rootlesskit)
            .await
            .map_err(|_| UnavailableTarget)?;
        target
            .verify_operator_path_view(&[PathBuf::from("/usr/bin/nsenter")])
            .await
            .map_err(|_| UnavailableTarget)?;
        let recipe = NerdctlReadRecipe::new(
            binaries.nerdctl.path.clone(),
            role.work_root.clone(),
            uid,
            self.scope.clone(),
        )
        .map_err(|_| InvalidPin)?;
        let read = NerdctlReadTransport::new(recipe, binaries.nerdctl.digest()?);
        read.check_native_info(&target)
            .await
            .map_err(|_| UnavailableTarget)?;
        let transport = NativeSyntheticCreateTransport::new(
            read,
            binaries.ctr.path.clone(),
            binaries.ctr.digest()?,
            binaries.tini.digest()?,
        );
        let chain = transport
            .check_preunpacked_image(&target, &role.image, &self.pins.architecture)
            .await
            .map_err(|_| UnavailableTarget)?;
        if let Some(qualification) = qualification {
            qualification
                .check_observed_image_chain(qualification_role, &chain)
                .map_err(|_| UnavailableTarget)?;
        }
        Ok((transport, target))
    }

    async fn prepare_read(
        &self,
        role: &RolePin,
        index: usize,
        qualification: Option<&StaticQualificationRecord>,
        platform: &PinnedPlatformBinaryFiles,
    ) -> Result<Arc<NativeReviewRuntime>, NativeRuntimePinError> {
        use NativeRuntimePinError::{InvalidFile, InvalidPin, UnavailableTarget};
        let bytes = role.template.read()?;
        let digest = role.template.digest()?;
        let template = match index {
            0 => PinnedReviewOciTemplate::parse_plan(&bytes, digest, &role.image),
            1 => PinnedReviewOciTemplate::parse(&bytes, digest, &role.image),
            2 => PinnedReviewOciTemplate::parse_patch_inference(&bytes, digest, &role.image),
            _ => return Err(InvalidPin),
        }
        .map_err(|_| InvalidFile)?;
        let image = NativeReviewImage {
            image: role.image.clone(),
            architecture: self.pins.architecture.clone(),
            init_binary: self.pins.binaries.tini.path.clone(),
            seccomp_profile: role.seccomp.path.clone(),
            seccomp_digest: self.seccomp_digest(role, &bytes)?,
            worker_executable_sha3: digest_field(
                role.worker_executable_sha3.as_deref().ok_or(InvalidPin)?,
            )?,
        };
        let qualification_role = match index {
            0 => QualificationRole::Plan,
            1 => QualificationRole::Review,
            2 => QualificationRole::Inference,
            _ => return Err(InvalidPin),
        };
        let (transport, target) = self
            .prepare_transport(role, qualification_role, qualification, platform)
            .await?;
        let channel = role.channel_parent.clone().ok_or(InvalidPin)?;
        let limits = role.limits.ok_or(InvalidPin)?.checked()?;
        let gid = self.pins.host.gid;
        let gateway = self.pins.host.gateway;
        let runtime = match index {
            0 => NativeReviewRuntime::new_plan(
                transport, target, template, image, channel, gid, gateway, limits,
            ),
            1 => NativeReviewRuntime::new(
                transport, target, template, image, channel, gid, gateway, limits,
            ),
            2 => NativeReviewRuntime::new_patch_inference(
                transport, target, template, image, channel, gid, gateway, limits,
            ),
            _ => return Err(InvalidPin),
        }
        .map_err(|_| UnavailableTarget)?;
        Ok(Arc::new(runtime))
    }
}

/// A bind mount preserves the underlying device but can hide all of a
/// directory's original lexical ancestors. Reject distinct mounts of the
/// same device rather than guessing their underlying tree relationship.
/// Btrfs subvolumes can have different device numbers within one filesystem;
/// conservatively reject cross-mount Btrfs pairs too.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BoundaryMount {
    pub(crate) device: u64,
    pub(crate) mount_id: u64,
    pub(crate) filesystem: u64,
}

fn boundary_mount(
    path: &Path,
    metadata: &std::fs::Metadata,
) -> Result<BoundaryMount, NativeRuntimePinError> {
    use NativeRuntimePinError::UnavailableTarget;
    use rustix::fs::{AtFlags, CWD, StatxFlags, makedev, statfs, statx};
    use std::os::unix::fs::MetadataExt;
    let observed = statx(
        CWD,
        path,
        AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT,
        StatxFlags::BASIC_STATS | StatxFlags::MNT_ID,
    )
    .map_err(|_| UnavailableTarget)?;
    let mask = StatxFlags::from_bits_retain(observed.stx_mask);
    let device = makedev(observed.stx_dev_major, observed.stx_dev_minor);
    if !mask.contains(StatxFlags::INO | StatxFlags::MNT_ID)
        || observed.stx_mnt_id == 0
        || device != metadata.dev()
        || observed.stx_ino != metadata.ino()
    {
        return Err(UnavailableTarget);
    }
    let filesystem = u64::try_from(statfs(path).map_err(|_| UnavailableTarget)?.f_type)
        .map_err(|_| UnavailableTarget)?;
    Ok(BoundaryMount {
        device,
        mount_id: observed.stx_mnt_id,
        filesystem,
    })
}

pub(crate) fn mount_alias_possible(left: BoundaryMount, right: BoundaryMount) -> bool {
    left.mount_id != right.mount_id
        && (left.device == right.device
            || (left.filesystem == 0x9123683E && right.filesystem == 0x9123683E))
}

// /proc/self/mountinfo escapes spaces, tabs, newlines and backslashes.
// Decode only the kernel's four escape forms, never shell-expand a value.
fn mountinfo_path(encoded: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut i = 0;
    while i < encoded.len() {
        if encoded[i] != b'\\' {
            decoded.push(encoded[i]);
            i += 1;
            continue;
        }
        let escape = encoded.get(i + 1..i + 4)?;
        decoded.push(match escape {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return None,
        });
        i += 4;
    }
    if decoded.contains(&0) {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(decoded));
    (path.is_absolute()
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_))))
    .then_some(path)
}

pub(crate) fn has_nested_mount(info: &[u8], root: &Path, mount_id: u64) -> Option<bool> {
    let mut found_root_mount = false;
    let mut nested = false;
    for line in info
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<&[u8]> = line.split(|&byte| byte == b' ').collect();
        if fields.len() < 10 || !fields.contains(&b"-".as_slice()) {
            return None;
        }
        let id = std::str::from_utf8(fields[0]).ok()?.parse::<u64>().ok()?;
        let mountpoint = mountinfo_path(fields[4])?;
        if id == mount_id {
            if found_root_mount || !root.starts_with(&mountpoint) {
                return None;
            }
            found_root_mount = true;
        }
        if mountpoint != root && mountpoint.starts_with(root) {
            nested = true;
        }
    }
    found_root_mount.then_some(nested)
}

fn check_no_nested_mounts(root: &Path, mount_id: u64) -> Result<(), NativeRuntimePinError> {
    use NativeRuntimePinError::UnavailableTarget;
    use std::io::Read;
    const MAX_MOUNTINFO_BYTES: u64 = 2 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open("/proc/self/mountinfo")
        .map_err(|_| UnavailableTarget)?
        .take(MAX_MOUNTINFO_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UnavailableTarget)?;
    if bytes.len() as u64 > MAX_MOUNTINFO_BYTES
        || !bytes.ends_with(b"\n")
        || has_nested_mount(&bytes, root, mount_id) != Some(false)
    {
        return Err(UnavailableTarget);
    }
    Ok(())
}

/// Snapshot the actual root and its ancestors independently from lexical
/// paths. A bind-mounted parent can otherwise expose a disjoint-looking
/// subtree with no duplicate root inode in either directory list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DirectoryAncestry {
    root: (u64, u64),
    mount: BoundaryMount,
    ancestors: Vec<(u64, u64)>,
}

pub(crate) fn observe_directory_ancestry(
    entry: &DirectoryIdentity,
) -> Result<DirectoryAncestry, NativeRuntimePinError> {
    use NativeRuntimePinError::UnavailableTarget;
    use std::os::unix::fs::MetadataExt;
    let uid = crate::supervisor_lock::current_uid().map_err(|_| UnavailableTarget)?;
    let observe = || {
        let metadata =
            crate::inference_egress::private_parent(&entry.0).map_err(|_| UnavailableTarget)?;
        if (metadata.dev(), metadata.ino()) != entry.1 {
            return Err(UnavailableTarget);
        }
        let mount = boundary_mount(&entry.0, &metadata)?;
        check_no_nested_mounts(&entry.0, mount.mount_id)?;
        let ancestors = crate::provider_task_input::operator_ancestor_identities(&entry.0, uid)
            .map_err(|_| UnavailableTarget)?;
        Ok((mount, ancestors))
    };
    let before = observe()?;
    if observe()? != before {
        return Err(UnavailableTarget);
    }
    Ok(DirectoryAncestry {
        root: entry.1,
        mount: before.0,
        ancestors: before
            .1
            .into_iter()
            .map(|(dev, ino, _, _)| (dev, ino))
            .collect(),
    })
}

pub(crate) fn ancestry_overlap(left: &DirectoryAncestry, right: &DirectoryAncestry) -> bool {
    left.root == right.root
        || mount_alias_possible(left.mount, right.mount)
        || left.ancestors.contains(&right.root)
        || right.ancestors.contains(&left.root)
}

/// Different boundary groups must be separate both lexically and through
/// actual root/ancestor inode identity. Ordinary shared ancestors are allowed.
pub(crate) fn directory_groups_disjoint(
    left: &[DirectoryIdentity],
    right: &[DirectoryIdentity],
) -> Result<bool, NativeRuntimePinError> {
    let observe = |entries: &[DirectoryIdentity]| {
        entries
            .iter()
            .map(observe_directory_ancestry)
            .collect::<Result<Vec<_>, _>>()
    };
    let a = observe(left)?;
    let b = observe(right)?;
    let disjoint = left.iter().zip(&a).all(|(left, left_ancestry)| {
        right.iter().zip(&b).all(|(right, right_ancestry)| {
            !overlap(&left.0, &right.0) && !ancestry_overlap(left_ancestry, right_ancestry)
        })
    });
    if observe(left)? != a || observe(right)? != b {
        return Err(NativeRuntimePinError::UnavailableTarget);
    }
    Ok(disjoint)
}

pub(crate) fn protected_files_outside_directory_roots(
    files: &[&Path],
    roots: &[DirectoryIdentity],
) -> Result<bool, NativeRuntimePinError> {
    let uid = crate::supervisor_lock::current_uid()
        .map_err(|_| NativeRuntimePinError::UnavailableTarget)?;
    let unavailable = NativeRuntimePinError::UnavailableTarget;
    let observed_roots = roots
        .iter()
        .map(observe_directory_ancestry)
        .collect::<Result<Vec<_>, _>>()?;
    for file in files {
        let observe = || {
            let metadata = std::fs::symlink_metadata(file).map_err(|_| unavailable)?;
            if !metadata.is_file() {
                return Err(unavailable);
            }
            let mount = boundary_mount(file, &metadata)?;
            let ancestors = crate::provider_task_input::operator_ancestor_identities(file, uid)
                .map_err(|_| unavailable)?;
            Ok((mount, ancestors))
        };
        let before = observe()?;
        if roots
            .iter()
            .zip(&observed_roots)
            .any(|(root, observation)| {
                overlap(file, &root.0)
                    || mount_alias_possible(before.0, observation.mount)
                    || before
                        .1
                        .iter()
                        .any(|(dev, ino, _, _)| root.1 == (*dev, *ino))
            })
        {
            return Ok(false);
        }
        if observe()? != before {
            return Err(unavailable);
        }
    }
    if roots
        .iter()
        .map(observe_directory_ancestry)
        .collect::<Result<Vec<_>, _>>()?
        != observed_roots
    {
        return Err(unavailable);
    }
    Ok(true)
}

fn unexpected_runtime_aliases(
    entries: &[DirectoryIdentity],
) -> Result<bool, NativeRuntimePinError> {
    let observations = entries
        .iter()
        .map(observe_directory_ancestry)
        .collect::<Result<Vec<_>, _>>()?;
    let aliases = entries.iter().enumerate().any(|(index, entry)| {
        entries[..index]
            .iter()
            .enumerate()
            .any(|(prior_index, prior)| {
                if mount_alias_possible(observations[index].mount, observations[prior_index].mount)
                {
                    return true;
                }
                if prior.0 == entry.0 {
                    return prior.1 != entry.1;
                }
                if entry.0.starts_with(&prior.0) {
                    return !observations[index].ancestors.contains(&prior.1)
                        || observations[prior_index].ancestors.contains(&entry.1);
                }
                if prior.0.starts_with(&entry.0) {
                    return !observations[prior_index].ancestors.contains(&entry.1)
                        || observations[index].ancestors.contains(&prior.1);
                }
                ancestry_overlap(&observations[index], &observations[prior_index])
            })
    });
    if entries
        .iter()
        .map(observe_directory_ancestry)
        .collect::<Result<Vec<_>, _>>()?
        != observations
    {
        return Err(NativeRuntimePinError::UnavailableTarget);
    }
    Ok(aliases)
}

fn distinct_directory_identities(entries: &[DirectoryIdentity]) -> bool {
    entries.iter().enumerate().all(|(index, entry)| {
        entries[..index].iter().all(|prior| {
            // Exact shared channel paths may repeat; distinct aliases may not.
            (prior.1 == entry.1) == (prior.0 == entry.0)
        })
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::{fs, os::unix::fs::PermissionsExt};

    pub(crate) fn policy() -> PolicyBundle {
        let bytes = br#"{
          "version":3,"planner":"codex","token_budget_mode":"development_post_usage",
          "repository":"org/repo","base_branch":"develop","base_sha":"0123456789012345678901234567890123456789",
          "head_repository":"org/repo","head_ref_prefix":"orchestrator","pull_author":"orchestrator-bot",
          "allowed_assignee":"codex-worker","allowed_assignee_id":42,
          "required_checks":[{"name":"ci","app_id":42}],"minimum_approvals":1,"validation_check":"ci",
          "limits":{"max_attempts":3,"max_runtime_seconds":600,"max_model_tokens":10000}
        }"#;
        PolicyBundle::parse(bytes).unwrap()
    }

    fn hex_digest(bytes: &[u8]) -> String {
        Sha3_256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub(crate) fn fixture(bundle: &PolicyBundle, task: Uuid) -> Value {
        let file = |path: String| json!({"path":path,"sha3_256":"01".repeat(32)});
        let make_role = |name: &str| {
            let mut role = json!({
                "image":format!("example/worker@sha256:{}", "a".repeat(64)),
                "work_root":format!("/private/runtime/{name}"),
                "template":file(format!("/private/pins/{name}.json")),
                "seccomp":file("/private/pins/seccomp.json".into()),
                "limits":null,"channel_parent":null,"worker_executable_sha3":null
            });
            if name != "validation" {
                role["limits"] = json!({"memory_bytes":134217728,"cpu_quota_micros":50000,"cpu_period_micros":100000,"pids_limit":32});
            }
            if matches!(name, "plan" | "review" | "inference") {
                role["channel_parent"] = json!("/private/channels");
                role["worker_executable_sha3"] = json!("02".repeat(32));
            }
            role
        };
        json!({
            "version":2,"task_id":task,"configuration_fingerprint":bundle.operator_configuration_fingerprint().iter().map(|b|format!("{b:02x}")).collect::<String>(),
            "architecture":"arm64",
            "host":{"uid":1000,"gid":1000,"gateway":"192.0.2.1","deployment_id":Uuid::from_u128(1),
              "daemon_uuid":Uuid::from_u128(2),"daemon_pid":42,"daemon_pid_namespace_inode":123,"target_fingerprint":"03".repeat(32)},
            "binaries":{"nerdctl":file("/private/bin/nerdctl".into()),"ctr":file("/private/bin/ctr".into()),"tini":file("/private/bin/tini".into()),"containerd":file("/private/bin/containerd".into()),"rootlesskit":file("/private/bin/rootlesskit".into()),"runc":file("/private/bin/runc".into()),"containerd-shim-runc-v2":file("/private/bin/containerd-shim-runc-v2".into()),"nsenter":file("/private/bin/nsenter".into())},
            "roles":{"plan":make_role("plan"),"review":make_role("review"),"inference":make_role("inference"),"apply":make_role("apply"),"validation":make_role("validation")}
        })
    }

    fn parse(
        value: &Value,
        bundle: &PolicyBundle,
        task: Uuid,
    ) -> Result<NativeRuntimePins, NativeRuntimePinError> {
        let bytes = serde_json::to_vec(value).unwrap();
        NativeRuntimePins::parse(&bytes, Sha3_256::digest(&bytes).into(), bundle, task)
    }

    #[test]
    fn target_observation_request_is_independent_static_only_and_exact_scope() {
        let bundle = policy();
        let req_id = Uuid::from_u128(52);
        let original = fixture(&bundle, Uuid::from_u128(51));
        let value = json!({"version":1,"purpose":"native_target_observation_only","request_id":req_id,"architecture":"arm64","host_uid":1000,"host_gid":1000,"deployment_id":Uuid::from_u128(2),"daemon_uuid":Uuid::from_u128(3),"daemon_pid":42,"daemon_pid_namespace_inode":123,"work_root":format!("/private/mipsorcu-target-observation-{req_id}"),"binaries":original["binaries"]});
        let path = Path::new("/private/operator/target.json");
        let parse = |v: &Value| {
            let bytes = serde_json::to_vec(v).unwrap();
            NativeTargetObservationRequest::parse(&bytes, path, Sha3_256::digest(&bytes).into())
        };
        assert!(parse(&value).is_ok());
        for (field, changed) in [
            ("purpose", json!("execution")),
            ("version", json!(2)),
            ("request_id", json!(Uuid::nil())),
            ("host_uid", json!(0)),
            ("host_gid", json!(1001)),
            ("architecture", json!("x86")),
            ("daemon_pid", json!(0)),
            ("deployment_id", json!(Uuid::nil())),
            ("work_root", json!("/private/other")),
            ("target_fingerprint", json!("aa".repeat(32))),
            ("execution_authorized", json!(true)),
        ] {
            let mut bad = value.clone();
            bad[field] = changed;
            assert!(parse(&bad).is_err(), "{field}");
        }
        let mut bad = value.clone();
        bad["binaries"]["rootlesskit"]["path"] = json!(format!(
            "/private/mipsorcu-target-observation-{req_id}/rootlesskit"
        ));
        assert!(parse(&bad).is_err());
        let raw = serde_json::to_vec(&value).unwrap();
        assert!(NativeTargetObservationRequest::parse(&raw, path, [8; 32]).is_err());
    }

    #[test]
    fn extended_binary_pins_require_v2_and_disjoint_operator_boundaries() {
        let bundle = policy();
        let task = Uuid::from_u128(51);
        let original = fixture(&bundle, task);
        let pins = parse(&original, &bundle, task).unwrap();
        for name in [
            "containerd",
            "rootlesskit",
            "runc",
            "containerd-shim-runc-v2",
            "nsenter",
        ] {
            assert!(!pins.disjoint_from_task_paths(&[Path::new(&format!("/private/bin/{name}"))]));
            assert!(
                pins.pinned_file_paths()
                    .contains(&Path::new(&format!("/private/bin/{name}")))
            );
            let mut missing = original.clone();
            missing["binaries"].as_object_mut().unwrap().remove(name);
            assert!(parse(&missing, &bundle, task).is_err());
            let mut zero = original.clone();
            zero["binaries"][name]["sha3_256"] = json!("00".repeat(32));
            assert!(parse(&zero, &bundle, task).is_err());
            let mut overlap_path = original.clone();
            overlap_path["binaries"][name]["path"] =
                json!(format!("/private/runtime/apply/{name}"));
            assert!(parse(&overlap_path, &bundle, task).is_err());
        }
        let mut old = original;
        old["version"] = json!(1);
        assert!(parse(&old, &bundle, task).is_err());
    }

    #[test]
    fn independently_pinned_binary_path_requires_exact_spelling() {
        let bundle = policy();
        let task = Uuid::from_u128(52);
        let baseline = fixture(&bundle, task);
        assert!(parse(&baseline, &bundle, task).is_ok());
        for alias in [
            "/private//bin/runc",
            "/private/./bin/runc",
            "/private/bin/runc/",
            "//private/bin/runc",
            "/private/bin/../bin/runc",
        ] {
            let mut changed = baseline.clone();
            changed["binaries"]["runc"]["path"] = json!(alias);
            assert!(parse(&changed, &bundle, task).is_err(), "{alias}");
        }
    }

    #[test]
    fn static_compatibility_profile_binds_role_contract_not_task_or_scope() {
        let bundle = policy();
        let task = Uuid::from_u128(50);
        let baseline = fixture(&bundle, task);
        let pins = parse(&baseline, &bundle, task).unwrap();
        let profile = pins.static_compatibility_profile_digest().unwrap();
        let another = Uuid::from_u128(51);
        let mut other_scope = fixture(&bundle, another);
        other_scope["host"]["deployment_id"] = json!(Uuid::from_u128(9));
        other_scope["host"]["target_fingerprint"] = json!("aa".repeat(32));
        for name in ["plan", "review", "inference", "apply", "validation"] {
            other_scope["roles"][name]["work_root"] = json!(format!("/another-runtime/{name}"));
        }
        let alternate = parse(&other_scope, &bundle, another).unwrap();
        assert_eq!(
            profile,
            alternate.static_compatibility_profile_digest().unwrap()
        );
        assert_ne!(pins.digest(), alternate.digest());
        assert_ne!(
            pins.pinned_target_fingerprint(),
            alternate.pinned_target_fingerprint()
        );
        for (pointer, value) in [
            ("/architecture", json!("amd64")),
            ("/host/gateway", json!("192.0.2.2")),
            ("/binaries/tini/sha3_256", json!("09".repeat(32))),
            ("/binaries/containerd/sha3_256", json!("09".repeat(32))),
            ("/binaries/rootlesskit/sha3_256", json!("09".repeat(32))),
            ("/binaries/runc/sha3_256", json!("09".repeat(32))),
            (
                "/binaries/containerd-shim-runc-v2/sha3_256",
                json!("09".repeat(32)),
            ),
            ("/binaries/nsenter/sha3_256", json!("09".repeat(32))),
            ("/roles/plan/template/sha3_256", json!("09".repeat(32))),
            (
                "/roles/validation/template/sha3_256",
                json!("09".repeat(32)),
            ),
            ("/roles/review/seccomp/sha3_256", json!("09".repeat(32))),
            (
                "/roles/inference/worker_executable_sha3",
                json!("09".repeat(32)),
            ),
            ("/roles/apply/limits/memory_bytes", json!(268435456)),
            (
                "/roles/validation/image",
                json!(format!("example/worker@sha256:{}", "b".repeat(64))),
            ),
        ] {
            let mut changed = baseline.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            let changed = parse(&changed, &bundle, task).unwrap();
            assert_ne!(
                profile,
                changed.static_compatibility_profile_digest().unwrap(),
                "{pointer}"
            );
        }
    }

    #[test]
    fn bind_mount_parent_aliases_overlap_in_both_directions() {
        // /alias/profile is a bind-mounted /private/runtime, while
        // /private/runtime/plan is a distinct root inode below it.
        let alias = DirectoryAncestry {
            root: (1, 20),
            mount: BoundaryMount {
                device: 1,
                mount_id: 2,
                filesystem: 0xEF53,
            },
            ancestors: vec![(1, 9), (1, 1)],
        };
        let work = DirectoryAncestry {
            root: (1, 31),
            mount: BoundaryMount {
                device: 1,
                mount_id: 1,
                filesystem: 0xEF53,
            },
            ancestors: vec![(1, 20), (1, 2), (1, 1)],
        };
        assert!(ancestry_overlap(&alias, &work));
        assert!(ancestry_overlap(&work, &alias));
        let sibling = DirectoryAncestry {
            root: (1, 32),
            mount: BoundaryMount {
                device: 1,
                mount_id: 1,
                filesystem: 0xEF53,
            },
            ancestors: vec![(1, 20), (1, 2), (1, 1)],
        };
        assert!(!ancestry_overlap(&work, &sibling));
        assert!(ancestry_overlap(&work, &work));
    }

    #[test]
    fn bind_mount_child_aliases_are_rejected_even_without_shared_ancestor() {
        let work = DirectoryAncestry {
            root: (1, 20),
            mount: BoundaryMount {
                device: 1,
                mount_id: 1,
                filesystem: 0xEF53,
            },
            ancestors: vec![(1, 2), (1, 1)],
        };
        let alias = DirectoryAncestry {
            root: (1, 31),
            mount: BoundaryMount {
                device: 1,
                mount_id: 2,
                filesystem: 0xEF53,
            },
            ancestors: vec![(1, 9), (1, 1)],
        };
        assert!(ancestry_overlap(&work, &alias));
        assert!(ancestry_overlap(&alias, &work));
        assert!(!mount_alias_possible(
            work.mount,
            BoundaryMount {
                device: 2,
                mount_id: 3,
                filesystem: 0x01021994
            }
        ));
        assert!(mount_alias_possible(
            BoundaryMount {
                device: 3,
                mount_id: 3,
                filesystem: 0x9123683E
            },
            BoundaryMount {
                device: 4,
                mount_id: 4,
                filesystem: 0x9123683E
            }
        ));
    }

    #[test]
    fn nested_mount_report_is_bounded_and_requires_exact_mount_identity() {
        let base=b"1 0 1:1 / / rw - ext4 /dev/example rw\n2 1 1:1 /parent /alias rw - ext4 /dev/example rw\n";
        assert_eq!(has_nested_mount(base, Path::new("/alias"), 2), Some(false));
        assert_eq!(
            has_nested_mount(base, Path::new("/alias/private"), 2),
            Some(false)
        );
        assert_eq!(has_nested_mount(base, Path::new("/private"), 2), None);
        let mut nested = base.to_vec();
        nested.extend_from_slice(b"3 2 2:1 / /alias/private\\040child rw - tmpfs tmpfs rw\n");
        assert_eq!(
            has_nested_mount(&nested, Path::new("/alias"), 2),
            Some(true)
        );
        assert_eq!(
            has_nested_mount(&nested, Path::new("/alias/private child"), 3),
            Some(false)
        );
        assert_eq!(mountinfo_path(b"/alias/\\077bad"), None);
    }

    #[test]
    fn distinct_paths_with_the_same_runtime_directory_identity_are_rejected() {
        let a = (PathBuf::from("/private/a"), (3, 4));
        assert!(distinct_directory_identities(&[a.clone(), a.clone()]));
        assert!(!distinct_directory_identities(&[
            a.clone(),
            (PathBuf::from("/private/b"), (3, 4))
        ]));
        assert!(distinct_directory_identities(&[
            a,
            (PathBuf::from("/private/b"), (3, 5))
        ]));
    }

    #[test]
    fn independent_manifest_digest_and_all_roles_are_required() {
        let bundle = policy();
        let task = Uuid::new_v4();
        let value = fixture(&bundle, task);
        assert!(parse(&value, &bundle, task).is_ok());
        assert!(parse(&value, &bundle, Uuid::new_v4()).is_err());
        let bytes = serde_json::to_vec(&value).unwrap();
        assert!(NativeRuntimePins::parse(&bytes, [1; 32], &bundle, task).is_err());
        for (pointer, replacement) in [
            ("/configuration_fingerprint", json!("ab".repeat(32))),
            ("/host/uid", json!(0)),
            ("/host/gid", json!(999)),
            ("/host/target_fingerprint", json!("00".repeat(32))),
            ("/host/gateway", json!("127.0.0.1")),
            ("/binaries/ctr/path", json!("/private/bin/nerdctl")),
            ("/roles/plan/image", json!("example/worker:latest")),
            ("/roles/plan/worker_executable_sha3", Value::Null),
            ("/roles/plan/template/sha3_256", json!("00".repeat(32))),
            (
                "/roles/review/work_root",
                json!("/private/runtime/plan/sub"),
            ),
            (
                "/roles/review/template/path",
                json!("/private/pins/plan.json"),
            ),
            ("/roles/review/channel_parent", json!("/private/pins")),
            ("/roles/apply/channel_parent", json!("/private/channels")),
            (
                "/roles/validation/limits",
                json!({"memory_bytes":134217728,"cpu_quota_micros":50000,"cpu_period_micros":100000,"pids_limit":32}),
            ),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(parse(&changed, &bundle, task).is_err(), "{pointer}");
        }
        let mut changed = value.clone();
        changed["roles"].as_object_mut().unwrap().remove("review");
        assert!(parse(&changed, &bundle, task).is_err());
        changed = value;
        changed["roles"]["plan"]["credential"] = json!("not permitted");
        assert!(parse(&changed, &bundle, task).is_err());
    }

    #[test]
    fn manifest_file_pin_rejects_wrong_hash_and_permissive_file() {
        let bundle = policy();
        let task = Uuid::new_v4();
        let bytes = serde_json::to_vec(&fixture(&bundle, task)).unwrap();
        let root = std::env::temp_dir().join(format!("mipsorcu-pin-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("manifest.json");
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let expected = Sha3_256::digest(&bytes).into();
        assert!(NativeRuntimePins::load_operator_file(&path, expected, &bundle, task).is_ok());
        assert!(NativeRuntimePins::load_operator_file(&path, [0; 32], &bundle, task).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(NativeRuntimePins::load_operator_file(&path, expected, &bundle, task).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_file_rejects_writable_nonsticky_ancestor() {
        let root = std::env::temp_dir().join(format!("mipsorcu-pin-ancestor-{}", Uuid::new_v4()));
        let parent = root.join("private");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&parent).unwrap();
        for dir in [&root, &parent] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = parent.join("policy.json");
        fs::write(&path, b"fixture").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let pin = FilePin {
            path,
            sha3_256: hex_digest(b"fixture"),
        };
        assert!(pin.read().is_ok());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(pin.read().is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pinned_file_content_must_match_independent_pin() {
        let root = std::env::temp_dir().join(format!("mipsorcu-pinned-file-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("template.json");
        fs::write(&path, b"fixture").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let pin = FilePin {
            path: path.clone(),
            sha3_256: hex_digest(b"fixture"),
        };
        assert_eq!(pin.read().unwrap(), b"fixture");
        fs::write(&path, b"different").unwrap();
        assert_eq!(pin.read(), Err(NativeRuntimePinError::InvalidFile));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn all_five_role_templates_and_profile_bytes_are_checked_before_runtime() {
        let bundle = policy();
        let task = Uuid::new_v4();
        let mut manifest = fixture(&bundle, task);
        let root = std::env::temp_dir().join(format!("mipsorcu-static-pins-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let write = |name: &str, value: &Value| {
            let path = root.join(name);
            let bytes = serde_json::to_vec(value).unwrap();
            fs::write(&path, &bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            json!({"path":path,"sha3_256":hex_digest(&bytes)})
        };
        let seccomp = json!({
            "defaultAction":"SCMP_ACT_ERRNO","architectures":["SCMP_ARCH_AARCH64"],
            "syscalls":[
                {"names":["clone"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":0x7e020000,"valueTwo":0,"op":"SCMP_CMP_MASKED_EQ"}]},
                {"names":["socket","socketpair"],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"value":1,"op":"SCMP_CMP_EQ"}]}
            ]
        });
        let seccomp_pin = write("seccomp.json", &seccomp);
        let slot = "@MIPSORCU_QUALIFIED_DYNAMIC@";
        let mut specs = std::collections::BTreeMap::new();
        for (name, host, mode, run) in [
            (
                "plan",
                "mipsorcu-plan",
                "native-tool-free-codex-plan-channel",
                "/run/mipsorcu/codex",
            ),
            (
                "review",
                "mipsorcu-review",
                "native-tool-free-claude-review-channel",
                "/run/mipsorcu/claude",
            ),
            (
                "inference",
                "mipsorcu-patch-inference",
                "native-tool-free-codex-inference-channel",
                "/run/mipsorcu/codex",
            ),
            (
                "apply",
                "mipsorcu-apply",
                "native-offline-apply-patch-file-worker",
                "/run/mipsorcu/codex",
            ),
            ("validation", "mipsorcu-validate", "", "/tmp"),
        ] {
            let (args, env, destinations, mem, quota, pids) = match name {
                "validation" => {
                    let mut env = crate::supervisor::COMPILE_ENV.to_vec();
                    env.push("HOSTNAME=mipsorcu-validate");
                    (
                        vec![
                            "/sbin/tini",
                            "--",
                            "/bin/sh",
                            "-ec",
                            crate::containerd_validation_recipe::NATIVE_VALIDATION_GUARD,
                            "mipsorcu-validate",
                            CandidateCheckProfile::RustChecks.bootstrap(),
                        ],
                        env.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                        vec![
                            "/proc",
                            "/dev",
                            "/sys",
                            "/tmp",
                            "/source",
                            "/sbin/tini",
                            "/dev/pts",
                            "/dev/shm",
                            "/dev/mqueue",
                            "/sys/fs/cgroup",
                            "/run/mipsorcu/start-gate",
                            "/etc/resolv.conf",
                            "/etc/hosts",
                            "/etc/hostname",
                        ],
                        4_294_967_296u64,
                        100000,
                        128,
                    )
                }
                "apply" => (
                    vec![
                        "/sbin/tini",
                        "--",
                        "/usr/local/bin/mipsorcu-orchestrator",
                        mode,
                        slot,
                        slot,
                        slot,
                    ],
                    vec![
                        "PATH=/usr/local/bin:/usr/bin:/bin".to_string(),
                        format!("HOSTNAME={host}"),
                    ],
                    vec![
                        "/proc",
                        "/dev",
                        "/sys",
                        "/workspace",
                        "/sbin/tini",
                        "/dev/pts",
                        "/dev/shm",
                        "/dev/mqueue",
                        "/sys/fs/cgroup",
                        run,
                        "/run/mipsorcu/start-gate",
                        "/run/mipsorcu/patch-input",
                        "/etc/resolv.conf",
                        "/etc/hosts",
                        "/etc/hostname",
                    ],
                    134217728,
                    50000,
                    32,
                ),
                _ => (
                    vec![
                        "/sbin/tini",
                        "--",
                        "/usr/local/bin/mipsorcu-orchestrator",
                        mode,
                        slot,
                    ],
                    vec![
                        "PATH=/usr/local/bin:/usr/bin:/bin".to_string(),
                        format!("HOSTNAME={host}"),
                    ],
                    vec![
                        "/sys",
                        "/proc",
                        "/dev",
                        "/dev/pts",
                        "/dev/shm",
                        "/dev/mqueue",
                        "/sbin/tini",
                        "/sys/fs/cgroup",
                        run,
                        "/run/mipsorcu/start-gate",
                        "/run/mipsorcu/inference-profile",
                        "/run/mipsorcu/provider-egress.sock",
                        "/run/mipsorcu/worker-channel.sock",
                        "/etc/resolv.conf",
                        "/etc/hosts",
                        "/etc/hostname",
                    ],
                    134217728,
                    50000,
                    32,
                ),
            };
            // Synthetic, independently literal fixture. This is not runtime evidence.
            let spec = json!({
                "hostname":host,
                "process":{"args":args,"env":env,"cwd":"/","user":{"uid":0,"gid":0,"additionalGids":[0]},"noNewPrivileges":true,"capabilities":{},
                    "rlimits":[{"type":"RLIMIT_CORE","hard":0,"soft":0},{"type":"RLIMIT_NOFILE","hard":4096,"soft":4096}]},
                "root":{"readonly":true},
                "linux":{"cgroupsPath":slot,"seccomp":seccomp,
                    "maskedPaths":["/proc/acpi","/proc/asound","/proc/kcore","/proc/keys","/proc/latency_stats","/proc/timer_list","/proc/timer_stats","/proc/sched_debug","/sys/firmware","/sys/devices/virtual/powercap","/proc/scsi"],
                    "readonlyPaths":["/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"],
                    "namespaces":(["mount","pid","network","ipc","uts","cgroup"].map(|kind|json!({"type":kind}))),
                    "resources":{"memory":{"limit":mem,"swap":mem},"cpu":{"quota":quota,"period":100000},"pids":{"limit":pids}}},
                "mounts":destinations.iter().map(|d|json!({"destination":d,"source":"fixture"})).collect::<Vec<_>>(),
                "hooks":{"createRuntime":[{"path":"/usr/bin/nsenter","args":slot,"env":slot}],"poststop":[{"path":"/usr/bin/nsenter","args":slot,"env":slot}]}
            });
            manifest["roles"][name]["template"] = write(&format!("{name}.json"), &spec);
            manifest["roles"][name]["seccomp"] = seccomp_pin.clone();
            specs.insert(name, spec);
        }
        let pins = parse(&manifest, &bundle, task).unwrap();
        assert!(pins.verify_static_files().is_ok());
        for name in ["plan", "review", "inference", "apply", "validation"] {
            let mut changed = manifest.clone();
            let mut wrong = specs[name].clone();
            wrong["mounts"].as_array_mut().unwrap().swap(0, 1);
            changed["roles"][name]["template"] = write(&format!("{name}-wrong-order.json"), &wrong);
            assert!(
                parse(&changed, &bundle, task)
                    .unwrap()
                    .verify_static_files()
                    .is_err()
            );
        }
        // Re-pin a template containing a different validation script. A
        // valid independent file digest must not authorize obsolete checks.
        let mut changed = manifest.clone();
        let mut stale = specs["validation"].clone();
        let current = CandidateCheckProfile::RustChecks.bootstrap();
        let obsolete = current.replace("fmt --verbose", "fmt");
        assert_ne!(current, obsolete);
        stale["process"]["args"][6] = json!(obsolete);
        changed["roles"]["validation"]["template"] = write("stale-validation.json", &stale);
        let stale_pins = parse(&changed, &bundle, task).unwrap();
        assert_ne!(
            pins.static_compatibility_profile_digest().unwrap(),
            stale_pins.static_compatibility_profile_digest().unwrap()
        );
        assert!(stale_pins.verify_static_files().is_err());

        let mut changed = manifest.clone();
        changed["roles"]["review"]["template"] = write("wrong-role.json", &specs["plan"]);
        assert!(
            parse(&changed, &bundle, task)
                .unwrap()
                .verify_static_files()
                .is_err()
        );
        let mut changed = manifest.clone();
        let mut wrong = specs["apply"].clone();
        wrong["linux"]["resources"]["memory"]["limit"] = json!(536870912);
        changed["roles"]["apply"]["template"] = write("wrong-limits.json", &wrong);
        assert!(
            parse(&changed, &bundle, task)
                .unwrap()
                .verify_static_files()
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }
}

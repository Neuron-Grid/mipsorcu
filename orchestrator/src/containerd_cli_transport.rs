//! Bounded transport for fixed, read-only nerdctl observations.
//!
//! The verified target check observes one Unix socket connection; nerdctl's
//! subsequent connection is separate. The operator must keep the trusted
//! daemon, rootless state, executable and layout stable. Nothing here grants
//! mutable execution/stop authorization.

use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use sha3::{Digest, Sha3_256};
use tokio::io::AsyncReadExt;

use crate::{
    containerd_cli::NerdctlReadRecipe,
    containerd_image::{
        NativeImageChain, NativeImageError, verify_created_snapshot,
        verify_direct_platform_manifest, verify_unpacked_snapshot,
    },
    containerd_local_target::{
        ContainerdTargetFingerprint, LocalTargetError, ObservedLocalContainerdTarget,
    },
    containerd_oci_contract::{OciContractError, PinnedNativeOciSpec, extract_synthetic_spec},
    containerd_preflight::{
        ContainerdObservationError, ContainerdTaskObservation, NativeOciIsolationPolicy,
    },
    containerd_reconcile::{
        NativeContainerId, NativeCreateObservation, NativeReconcileError, NativeReconcileLists,
        intent_metadata_filter, parse_ctr_quiet_ids,
    },
    native_claude_channel_worker::NativeReadRole,
    supervisor_lock::SupervisorIntent,
};

const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 128 * 1024;
const READ_DEADLINE: Duration = Duration::from_secs(10);

use crate::{
    containerd_synthetic_recipe::{
        NativeSyntheticChannelPlan, NativeSyntheticRecipe, SyntheticRecipeError,
    },
    containerd_worker_socket::NativeWorkerListener,
};

#[derive(Clone, Copy)]
enum QualificationPlan<'a> {
    Plain(&'a NativeSyntheticRecipe),
    Channel(&'a NativeSyntheticChannelPlan),
}

impl<'a> QualificationPlan<'a> {
    fn base(self) -> &'a NativeSyntheticRecipe {
        match self {
            Self::Plain(base) => base,
            Self::Channel(plan) => plan.base(),
        }
    }

    fn args(
        self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<Vec<std::ffi::OsString>, SyntheticRecipeError> {
        match self {
            Self::Plain(base) => base.create_args(runtime),
            Self::Channel(plan) => plan.create_args(runtime),
        }
    }

    fn fingerprint(
        self,
        runtime: &NerdctlReadRecipe,
        listener: Option<&NativeWorkerListener>,
    ) -> Result<[u8; 32], SyntheticRecipeError> {
        match (self, listener) {
            (Self::Plain(base), None) => base.fingerprint(runtime),
            (Self::Channel(plan), Some(listener))
                if listener.path() == plan.added_mounts()[0].0 =>
            {
                let digest = listener
                    .identity_digest()
                    .map_err(|_| SyntheticRecipeError::InvalidPath)?;
                plan.fingerprint(runtime, digest)
            }
            _ => Err(SyntheticRecipeError::InvalidPath),
        }
    }

    fn isolation(self) -> NativeOciIsolationPolicy {
        match self {
            Self::Plain(base) => base.isolation_policy(),
            Self::Channel(plan) => plan.isolation_policy(),
        }
    }

    /// Before creation/start the operator's exact socket must be bound only
    /// (not listening), and the fixed fixture executable digest must match.
    /// No observed OCI value or peer-provided path can establish these pins.
    async fn validate_bound_channel(
        self,
        listener: Option<&NativeWorkerListener>,
        uid: u32,
    ) -> Result<(), ReadTransportError> {
        match (self, listener) {
            (Self::Plain(_), None) => Ok(()),
            (Self::Channel(plan), Some(listener))
                if listener.path() == plan.added_mounts()[0].0 =>
            {
                listener
                    .verify_bound_only()
                    .map_err(|_| ReadTransportError::InvalidConfiguration)?;
                let fixture = plan.added_mounts()[1].0.to_owned();
                let digest = *plan.fixture_sha3();
                tokio::task::spawn_blocking(move || verify_binary(&fixture, uid, digest))
                    .await
                    .map_err(|_| ReadTransportError::InvalidConfiguration)??;
                listener
                    .verify_bound_only()
                    .map_err(|_| ReadTransportError::InvalidConfiguration)
            }
            _ => Err(ReadTransportError::InvalidConfiguration),
        }
    }
}

/// The validation variant is deliberately available only to metadata
/// creation. The qualification start functions cannot accept it.
#[derive(Clone, Copy)]
enum CreationPlan<'a> {
    Qualification(QualificationPlan<'a>),
    Validation(&'a crate::containerd_validation_recipe::NativeValidationRecipe<'a>),
    PatchApply(&'a crate::containerd_patch_apply_recipe::NativePatchApplyRecipe<'a>),
    Review {
        plan: &'a crate::containerd_review_recipe::NativeReviewRecipe,
        route: &'a crate::supervisor::ToolFreeInferenceRoute,
        gateway: &'a crate::inference_egress::GatewaySocketIdentity,
    },
}

impl<'a> CreationPlan<'a> {
    fn intent(self) -> SupervisorIntent {
        match self {
            Self::Qualification(plan) => plan.base().intent(),
            Self::Validation(plan) => plan.intent(),
            Self::PatchApply(plan) => plan.intent(),
            Self::Review { plan, .. } => plan.intent(),
        }
    }
    fn architecture(self) -> &'a str {
        match self {
            Self::Qualification(plan) => plan.base().architecture(),
            Self::Validation(plan) => plan.architecture(),
            Self::PatchApply(plan) => plan.architecture(),
            Self::Review { plan, .. } => plan.architecture(),
        }
    }
    fn image(self) -> &'a str {
        match self {
            Self::Qualification(plan) => plan.base().image(),
            Self::Validation(plan) => plan.image(),
            Self::PatchApply(plan) => plan.image(),
            Self::Review { plan, .. } => plan.image(),
        }
    }
    fn gate(self) -> &'a Path {
        match self {
            Self::Qualification(plan) => plan.base().gate(),
            Self::Validation(plan) => plan.gate(),
            Self::PatchApply(plan) => plan.gate(),
            Self::Review { plan, .. } => plan.gate(),
        }
    }
    fn cidfile(self) -> &'a Path {
        match self {
            Self::Qualification(plan) => plan.base().cidfile(),
            Self::Validation(plan) => plan.cidfile(),
            Self::PatchApply(plan) => plan.cidfile(),
            Self::Review { plan, .. } => plan.cidfile(),
        }
    }
    fn init_binary(self) -> &'a Path {
        match self {
            Self::Qualification(plan) => plan.base().init_binary(),
            Self::Validation(plan) => plan.init_binary(),
            Self::PatchApply(plan) => plan.init_binary(),
            Self::Review { plan, .. } => plan.init_binary(),
        }
    }
    fn args(
        self,
        runtime: &NerdctlReadRecipe,
    ) -> Result<Vec<std::ffi::OsString>, SyntheticCreateError> {
        match self {
            Self::Qualification(plan) => plan
                .args(runtime)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
            Self::Validation(plan) => plan
                .create_args(runtime)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
            Self::PatchApply(plan) => plan
                .create_args(runtime)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
            Self::Review { plan, .. } => plan
                .create_args(runtime)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
        }
    }
    fn fingerprint(
        self,
        runtime: &NerdctlReadRecipe,
        listener: Option<&NativeWorkerListener>,
    ) -> Result<[u8; 32], SyntheticCreateError> {
        match (self, listener) {
            (Self::Qualification(plan), listener) => plan
                .fingerprint(runtime, listener)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
            (Self::Validation(plan), None) => plan
                .fingerprint(runtime)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
            (Self::PatchApply(plan), None) => plan
                .fingerprint(runtime)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
            (Self::Review { plan, .. }, Some(_)) => plan
                .fingerprint(runtime)
                .map_err(|_| SyntheticCreateError::InvalidRecipe),
            _ => Err(SyntheticCreateError::InvalidRecipe),
        }
    }
    fn data_purpose(self) -> Option<crate::supervisor_lock::NativeDataPurpose> {
        use crate::supervisor_lock::NativeDataPurpose;
        match self {
            Self::Validation(_) => Some(NativeDataPurpose::Validate),
            Self::PatchApply(_) => Some(NativeDataPurpose::PatchApply),
            _ => None,
        }
    }
    async fn validate_bound_channel(
        self,
        listener: Option<&NativeWorkerListener>,
        uid: u32,
    ) -> Result<(), ReadTransportError> {
        match (self, listener) {
            (Self::Qualification(plan), listener) => {
                plan.validate_bound_channel(listener, uid).await
            }
            (Self::Validation(_) | Self::PatchApply(_), None) => Ok(()),
            (
                Self::Review {
                    plan,
                    route,
                    gateway,
                },
                Some(listener),
            ) => {
                listener
                    .verify_bound_only()
                    .map_err(|_| ReadTransportError::InvalidConfiguration)?;
                plan.verify_bound_endpoints(route, listener, gateway)
                    .map_err(|_| ReadTransportError::InvalidConfiguration)
            }
            _ => Err(ReadTransportError::InvalidConfiguration),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadTransportError {
    InvalidConfiguration,
    Target(LocalTargetError),
    Observation(ContainerdObservationError),
    Reconcile(NativeReconcileError),
    Image(NativeImageError),
    OciContract(OciContractError),
    Start,
    ReadFailed,
    OutputLimit,
    CommandFailed,
    Deadline,
    CleanupUnconfirmed,
}

/// Read-only stopped-task observation constructed only by the exact pinned
/// transport. This is not an empty-cgroup receipt or a candidate success.
pub struct NativeStoppedTaskObservation {
    intent: SupervisorIntent,
    container_id: NativeContainerId,
    target: ContainerdTargetFingerprint,
    exit_status: u32,
}

impl NativeStoppedTaskObservation {
    #[cfg(test)]
    pub(crate) fn fixture(
        intent: SupervisorIntent,
        container_id: NativeContainerId,
        target: ContainerdTargetFingerprint,
    ) -> Self {
        Self {
            intent,
            container_id,
            target,
            exit_status: 0,
        }
    }

    pub(crate) fn intent(&self) -> SupervisorIntent {
        self.intent
    }
    pub(crate) fn container_id(&self) -> &str {
        self.container_id.as_str()
    }
    pub(crate) fn target(&self) -> ContainerdTargetFingerprint {
        self.target
    }
    pub fn exit_status(&self) -> u32 {
        self.exit_status
    }
}

/// An operator-pinned recipe and binary digest. Never constructed from a
/// model-generated command or a repository configuration.
pub struct NerdctlReadTransport {
    recipe: NerdctlReadRecipe,
    expected_binary_sha3: [u8; 32],
}

impl NerdctlReadTransport {
    pub fn new(recipe: NerdctlReadRecipe, expected_binary_sha3: [u8; 32]) -> Self {
        Self {
            recipe,
            expected_binary_sha3,
        }
    }

    pub async fn check_native_info(
        &self,
        target: &ObservedLocalContainerdTarget,
    ) -> Result<(), ReadTransportError> {
        let json = self
            .invoke_fixed_nerdctl(target, self.recipe.info_args())
            .await?;
        target
            .check_native_report(&json)
            .await
            .map_err(ReadTransportError::Target)
    }

    /// Verify native image metadata before a separate launch operation. The
    /// expected digest is the explicit platform manifest, not a mutable tag.
    pub async fn check_native_image(
        &self,
        target: &ObservedLocalContainerdTarget,
        image: &str,
        architecture: &str,
    ) -> Result<NativeImageChain, ReadTransportError> {
        let args = self
            .recipe
            .image_inspect_args(image, architecture)
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        verify_direct_platform_manifest(image, architecture, &json)
            .map_err(ReadTransportError::Image)
    }

    pub async fn observe_container(
        &self,
        target: &ObservedLocalContainerdTarget,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
    ) -> Result<ContainerdTaskObservation, ReadTransportError> {
        let args = self
            .recipe
            .inspect_args(id)
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        self.recipe
            .scope()
            .observe_native_container(id, intent, image, &json)
            .map_err(ReadTransportError::Observation)
    }

    pub async fn check_oci_subset(
        &self,
        target: &ObservedLocalContainerdTarget,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        policy: &NativeOciIsolationPolicy,
    ) -> Result<(), ReadTransportError> {
        let args = self
            .recipe
            .inspect_args(id)
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        self.recipe
            .scope()
            .check_native_oci_isolation(id, intent, image, policy, &json)
            .map_err(ReadTransportError::Observation)
    }

    /// Check identity, independent OCI safety subset and the independently
    /// pinned expected full OCI spec from the same observation. No runtime
    /// authorization is granted and no observed spec is used as its oracle.
    pub async fn check_full_oci_contract(
        &self,
        target: &ObservedLocalContainerdTarget,
        id: &str,
        intent: &SupervisorIntent,
        image: &str,
        policy: &NativeOciIsolationPolicy,
        expected: &PinnedNativeOciSpec,
    ) -> Result<(), ReadTransportError> {
        let args = self
            .recipe
            .inspect_args(id)
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        self.recipe
            .scope()
            .check_native_oci_isolation(id, intent, image, policy, &json)
            .map_err(ReadTransportError::Observation)?;
        expected
            .check_native_inspect(&json)
            .map_err(ReadTransportError::OciContract)
    }

    /// Observe a stopped but not yet deleted task. Require independent
    /// metadata/task list reconciliation plus matching exact native status
    /// before and after those observations. The cgroup must still be checked
    /// by the supervisor before recording actual stop evidence.
    pub async fn observe_stopped_task(
        &self,
        target: &ObservedLocalContainerdTarget,
        ctr_binary: &Path,
        ctr_sha3: [u8; 32],
        intent: &SupervisorIntent,
        id: &NativeContainerId,
        image: &str,
    ) -> Result<NativeStoppedTaskObservation, ReadTransportError> {
        let first = self
            .observe_container(target, id.as_str(), intent, image)
            .await?;
        let lists = self
            .reconcile_uncertain_create(target, ctr_binary, ctr_sha3, intent, Some(id))
            .await?;
        let second = self
            .observe_container(target, id.as_str(), intent, image)
            .await?;
        let exit_status = matching_stopped_task(first, second, &lists, id)?;
        Ok(NativeStoppedTaskObservation {
            intent: *intent,
            container_id: id.clone(),
            target: target.fingerprint(),
            exit_status,
        })
    }

    /// Critical for the installed nerdctl 2.3.5: validate the container's
    /// synthetic state-directory and other deletion-relevant metadata.
    async fn check_synthetic_cleanup_identity(
        &self,
        target: &ObservedLocalContainerdTarget,
        plan: QualificationPlan<'_>,
        id: &NativeContainerId,
    ) -> Result<(), ReadTransportError> {
        let synthetic = plan.base();
        let args = self
            .recipe
            .inspect_args(id.as_str())
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        // nerdctl hashes the canonical address /run/containerd/containerd.sock
        // to 1935db59. This is the qualified default socket layout only.
        let dir = self
            .recipe
            .directory()
            .join("nerdctl-data/1935db59/containers")
            .join(self.recipe.scope().namespace())
            .join(id.as_str());
        let dir_text = dir
            .to_str()
            .ok_or(ReadTransportError::InvalidConfiguration)?;
        let scope = self.recipe.scope();
        match plan {
            QualificationPlan::Plain(_) => scope.check_native_synthetic_cleanup_identity(
                id.as_str(),
                &synthetic.intent(),
                synthetic.image(),
                dir_text,
                &synthetic.name(),
                &json,
            ),
            QualificationPlan::Channel(channel) => {
                let expected = channel
                    .mount_annotations()
                    .map_err(|_| ReadTransportError::InvalidConfiguration)?;
                scope.check_native_channel_cleanup_identity(
                    id.as_str(),
                    &synthetic.intent(),
                    synthetic.image(),
                    dir_text,
                    &synthetic.name(),
                    &expected,
                    &json,
                )
            }
        }
        .map_err(ReadTransportError::Observation)?;
        check_private_cleanup_directory(dir, self.recipe.host_uid()).await
    }

    async fn check_validation_cleanup_identity(
        &self,
        target: &ObservedLocalContainerdTarget,
        plan: &crate::containerd_validation_recipe::NativeValidationRecipe<'_>,
        id: &NativeContainerId,
    ) -> Result<(), ReadTransportError> {
        let args = self
            .recipe
            .inspect_args(id.as_str())
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        let dir = self
            .recipe
            .directory()
            .join("nerdctl-data/1935db59/containers")
            .join(self.recipe.scope().namespace())
            .join(id.as_str());
        let dir_text = dir
            .to_str()
            .ok_or(ReadTransportError::InvalidConfiguration)?;
        let mounts = plan
            .mount_annotations()
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        self.recipe
            .scope()
            .check_native_validation_cleanup_identity(
                id.as_str(),
                &plan.intent(),
                plan.image(),
                dir_text,
                &plan.name(),
                &mounts,
                &json,
            )
            .map_err(ReadTransportError::Observation)?;
        check_private_cleanup_directory(dir, self.recipe.host_uid()).await
    }

    async fn check_review_cleanup_identity(
        &self,
        target: &ObservedLocalContainerdTarget,
        plan: &crate::containerd_review_recipe::NativeReviewRecipe,
        id: &NativeContainerId,
    ) -> Result<(), ReadTransportError> {
        let args = self
            .recipe
            .inspect_args(id.as_str())
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        let dir = self
            .recipe
            .directory()
            .join("nerdctl-data/1935db59/containers")
            .join(self.recipe.scope().namespace())
            .join(id.as_str());
        let dir_text = dir
            .to_str()
            .ok_or(ReadTransportError::InvalidConfiguration)?;
        let mounts = plan
            .mount_annotations()
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        self.recipe
            .scope()
            .check_native_review_cleanup_identity(
                id.as_str(),
                &plan.intent(),
                plan.image(),
                dir_text,
                &plan.name(),
                &mounts,
                &json,
            )
            .map_err(ReadTransportError::Observation)?;
        check_private_cleanup_directory(dir, self.recipe.host_uid()).await
    }

    async fn check_patch_cleanup_identity(
        &self,
        target: &ObservedLocalContainerdTarget,
        plan: &crate::containerd_patch_apply_recipe::NativePatchApplyRecipe<'_>,
        id: &NativeContainerId,
    ) -> Result<(), ReadTransportError> {
        let args = self
            .recipe
            .inspect_args(id.as_str())
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        let json = self.invoke_fixed_nerdctl(target, args).await?;
        let dir = self
            .recipe
            .directory()
            .join("nerdctl-data/1935db59/containers")
            .join(self.recipe.scope().namespace())
            .join(id.as_str());
        let dir_text = dir
            .to_str()
            .ok_or(ReadTransportError::InvalidConfiguration)?;
        let mounts = plan
            .mount_annotations()
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        self.recipe
            .scope()
            .check_native_patch_cleanup_identity(
                id.as_str(),
                &plan.intent(),
                plan.image(),
                dir_text,
                &plan.name(),
                &mounts,
                &json,
            )
            .map_err(ReadTransportError::Observation)?;
        check_private_cleanup_directory(dir, self.recipe.host_uid()).await
    }

    /// Obtain two matching native metadata/task-list observations via
    /// pinned ctr's separate Tasks.List and Containers.List RPCs. This is
    /// intentionally not based on nerdctl inspect's optional Process field,
    /// which may also be absent after a failed Task/Spec lookup.
    pub async fn reconcile_uncertain_create(
        &self,
        target: &ObservedLocalContainerdTarget,
        ctr_binary: &Path,
        ctr_sha3: [u8; 32],
        intent: &SupervisorIntent,
        cidfile: Option<&NativeContainerId>,
    ) -> Result<NativeCreateObservation, ReadTransportError> {
        if !target.matches_recipe(self.recipe.scope(), self.recipe.host_uid()) {
            return Err(ReadTransportError::InvalidConfiguration);
        }
        let filter = intent_metadata_filter(intent).map_err(ReadTransportError::Reconcile)?;
        let first = self
            .list_pair(target, ctr_binary, ctr_sha3, &filter)
            .await?;
        let second = self
            .list_pair(target, ctr_binary, ctr_sha3, &filter)
            .await?;
        first
            .reconcile(&second, cidfile)
            .map_err(ReadTransportError::Reconcile)
    }

    async fn list_pair(
        &self,
        target: &ObservedLocalContainerdTarget,
        ctr_binary: &Path,
        ctr_sha3: [u8; 32],
        filter: &str,
    ) -> Result<NativeReconcileLists, ReadTransportError> {
        let metadata = self
            .read_ctr(
                target,
                ctr_binary,
                ctr_sha3,
                &["containers", "list", "--quiet", filter],
            )
            .await?;
        let tasks = self
            .read_ctr(target, ctr_binary, ctr_sha3, &["tasks", "list", "--quiet"])
            .await?;
        NativeReconcileLists::from_ctr_outputs(&metadata, &tasks)
            .map_err(ReadTransportError::Reconcile)
    }

    async fn read_ctr(
        &self,
        target: &ObservedLocalContainerdTarget,
        ctr_binary: &Path,
        ctr_sha3: [u8; 32],
        args: &[&str],
    ) -> Result<Vec<u8>, ReadTransportError> {
        self.validate_layout().await?;
        let binary = ctr_binary.to_owned();
        let uid = self.recipe.host_uid();
        let before = binary.clone();
        tokio::task::spawn_blocking(move || verify_binary(&before, uid, ctr_sha3))
            .await
            .map_err(|_| ReadTransportError::InvalidConfiguration)??;
        target.recheck().await.map_err(ReadTransportError::Target)?;
        // Unlike nerdctl, ctr sends its native API request directly over
        // the explicit host-side path; it does not nsenter by default.
        let mut command = tokio::process::Command::new(&binary);
        command
            .arg("--address")
            .arg(target.socket_path())
            .arg("--namespace")
            .arg(self.recipe.scope().namespace())
            .arg("--timeout")
            .arg("4s")
            .args(args)
            .env_clear()
            .env("HOME", self.recipe.directory().join("home"))
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .current_dir(self.recipe.directory());
        let bytes = bounded_read(command, READ_DEADLINE).await?;
        target.recheck().await.map_err(ReadTransportError::Target)?;
        self.validate_layout().await?;
        tokio::task::spawn_blocking(move || verify_binary(&binary, uid, ctr_sha3))
            .await
            .map_err(|_| ReadTransportError::InvalidConfiguration)??;
        Ok(bytes)
    }

    async fn invoke_fixed_nerdctl(
        &self,
        target: &ObservedLocalContainerdTarget,
        args: Vec<std::ffi::OsString>,
    ) -> Result<Vec<u8>, ReadTransportError> {
        if !target.matches_recipe(self.recipe.scope(), self.recipe.host_uid()) {
            return Err(ReadTransportError::InvalidConfiguration);
        }
        // The operator keeps these files stable; hashing itself is blocking.
        self.validate_layout().await?;
        target.recheck().await.map_err(ReadTransportError::Target)?;
        let mut command = tokio::process::Command::new(self.recipe.executable());
        command
            .args(args)
            .env_clear()
            .envs(self.recipe.environment())
            .current_dir(self.recipe.directory());
        let json = bounded_read(command, READ_DEADLINE).await?;
        target.recheck().await.map_err(ReadTransportError::Target)?;
        self.validate_layout().await?;
        Ok(json)
    }

    async fn validate_layout(&self) -> Result<(), ReadTransportError> {
        let root = self.recipe.directory().to_owned();
        let binary = self.recipe.executable().to_owned();
        let uid = self.recipe.host_uid();
        let expected = self.expected_binary_sha3;
        tokio::task::spawn_blocking(move || {
            validate_private_layout(&root, uid)?;
            verify_binary(&binary, uid, expected)
        })
        .await
        .map_err(|_| ReadTransportError::InvalidConfiguration)?
    }
}

async fn check_private_cleanup_directory(
    dir: std::path::PathBuf,
    uid: u32,
) -> Result<(), ReadTransportError> {
    tokio::task::spawn_blocking(move || {
        let meta =
            fs::symlink_metadata(&dir).map_err(|_| ReadTransportError::InvalidConfiguration)?;
        if !meta.is_dir()
            || meta.uid() != uid
            || meta.mode() & 0o7022 != 0
            || dir.canonicalize().ok().as_ref() != Some(&dir)
        {
            return Err(ReadTransportError::InvalidConfiguration);
        }
        Ok(())
    })
    .await
    .map_err(|_| ReadTransportError::InvalidConfiguration)?
}

fn matching_stopped_task(
    first: ContainerdTaskObservation,
    second: ContainerdTaskObservation,
    reconciled: &NativeCreateObservation,
    id: &NativeContainerId,
) -> Result<u32, ReadTransportError> {
    match (first, second, reconciled) {
        (
            ContainerdTaskObservation::StoppedReported { exit_status: a },
            ContainerdTaskObservation::StoppedReported { exit_status: b },
            NativeCreateObservation::BoundCandidateReported {
                id: observed,
                task_reported: true,
            },
        ) if a == b && observed == id => Ok(a),
        _ => Err(ReadTransportError::Observation(
            ContainerdObservationError::StateUnknown,
        )),
    }
}

// Only fixed native observation and synthetic qualification recipes use this function.
// Direct child reaping is not container stop evidence; a mutable operation requires
// its durable send marker before invocation.
async fn bounded_read(
    mut command: tokio::process::Command,
    deadline: Duration,
) -> Result<Vec<u8>, ReadTransportError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().map_err(|_| ReadTransportError::Start)?;
    let mut stdout = child.stdout.take().ok_or(ReadTransportError::ReadFailed)?;
    let observed = tokio::time::timeout(deadline, async {
        let mut bytes = Vec::new();
        (&mut stdout)
            .take((MAX_OUTPUT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| ReadTransportError::ReadFailed)?;
        if bytes.len() > MAX_OUTPUT_BYTES {
            return Err(ReadTransportError::OutputLimit);
        }
        if !child
            .wait()
            .await
            .map_err(|_| ReadTransportError::ReadFailed)?
            .success()
        {
            return Err(ReadTransportError::CommandFailed);
        }
        Ok(bytes)
    })
    .await;
    match observed {
        Ok(Ok(json)) => Ok(json),
        error => {
            // Only the direct read-only CLI child is reaped. Never
            // manufacture a process-tree stop proof or retry a command.
            drop(stdout);
            if child
                .try_wait()
                .map_err(|_| ReadTransportError::CleanupUnconfirmed)?
                .is_none()
            {
                child
                    .start_kill()
                    .map_err(|_| ReadTransportError::CleanupUnconfirmed)?;
                tokio::time::timeout(Duration::from_secs(2), child.wait())
                    .await
                    .map_err(|_| ReadTransportError::CleanupUnconfirmed)?
                    .map_err(|_| ReadTransportError::CleanupUnconfirmed)?;
            }
            Err(match error {
                Ok(Err(error)) => error,
                Err(_) => ReadTransportError::Deadline,
                Ok(Ok(_)) => ReadTransportError::ReadFailed,
            })
        }
    }
}

pub(crate) fn validate_private_layout(root: &Path, uid: u32) -> Result<(), ReadTransportError> {
    validate_ancestors(root, uid)?;
    for directory in [
        root.to_owned(),
        root.join("home"),
        root.join("config"),
        root.join("data"),
        root.join("nerdctl-data"),
    ] {
        let meta = fs::symlink_metadata(&directory)
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
            return Err(ReadTransportError::InvalidConfiguration);
        }
    }
    // Empty configuration prevents hidden plugins, hosts, or other overrides.
    let config = fs::symlink_metadata(root.join("nerdctl.toml"))
        .map_err(|_| ReadTransportError::InvalidConfiguration)?;
    if !config.is_file()
        || config.uid() != uid
        || config.mode() & 0o7777 != 0o600
        || config.nlink() != 1
        || config.len() != 0
    {
        return Err(ReadTransportError::InvalidConfiguration);
    }
    Ok(())
}

fn validate_ancestors(path: &Path, uid: u32) -> Result<(), ReadTransportError> {
    let invalid = ReadTransportError::InvalidConfiguration;
    if uid == 0
        || !crate::provider_task_input::operator_absolute_path_spelling(path)
        || path.canonicalize().map_err(|_| invalid)?.as_os_str() != path.as_os_str()
    {
        return Err(invalid);
    }
    for parent in path.ancestors().skip(1) {
        let meta = fs::symlink_metadata(parent).map_err(|_| invalid)?;
        if !meta.is_dir() || (meta.uid() != 0 && meta.uid() != uid) || meta.mode() & 0o022 != 0 {
            return Err(invalid);
        }
    }
    Ok(())
}

/// A hash-verified host binary kept open across the independent kernel
/// observation. The original pathname, held fd and observed guest inode
/// must still identify the same file, not merely identical copied bytes.
pub(crate) struct VerifiedPinnedBinary {
    path: PathBuf,
    uid: u32,
    file: File,
    original: Metadata,
}

impl VerifiedPinnedBinary {
    /// Require the still-held file and the independently selected pathname
    /// to remain identical without hashing a large immutable binary again.
    pub(crate) fn recheck(&self) -> Result<(), ReadTransportError> {
        let observed = self
            .file
            .metadata()
            .map_err(|_| ReadTransportError::InvalidConfiguration)?;
        self.verify_observed_metadata(&observed)
    }

    /// Intentional procfs magic-link follow for an independently bound live
    /// PID. O_PATH obtains the executable's exact metadata without executing
    /// it or reading an unselected executable. The caller must bracket this
    /// observation with process-lifetime and namespace checks.
    pub(crate) fn verify_proc_executable(&self, pid: u32) -> Result<(), ReadTransportError> {
        let invalid = ReadTransportError::InvalidConfiguration;
        if pid == 0 {
            return Err(invalid);
        }
        let path = std::path::PathBuf::from(format!("/proc/{pid}/exe"));
        let fd = rustix::fs::open(
            &path,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| invalid)?;
        let exe = File::from(fd);
        self.verify_observed_metadata(&exe.metadata().map_err(|_| invalid)?)
    }

    pub(crate) fn verify_observed_metadata(
        &self,
        observed: &Metadata,
    ) -> Result<(), ReadTransportError> {
        let invalid = ReadTransportError::InvalidConfiguration;
        validate_ancestors(&self.path, self.uid)?;
        let held = self.file.metadata().map_err(|_| invalid)?;
        let current = fs::symlink_metadata(&self.path).map_err(|_| invalid)?;
        if !safe_binary(&held, self.uid)
            || !safe_binary(&current, self.uid)
            || snapshot(&self.original) != snapshot(&held)
            || snapshot(&self.original) != snapshot(&current)
            || snapshot(&self.original) != snapshot(observed)
        {
            return Err(invalid);
        }
        Ok(())
    }
}

pub(crate) fn verify_binary(
    path: &Path,
    uid: u32,
    expected: [u8; 32],
) -> Result<(), ReadTransportError> {
    verify_binary_hold(path, uid, expected).map(|_| ())
}

pub(crate) fn verify_binary_hold(
    path: &Path,
    uid: u32,
    expected: [u8; 32],
) -> Result<VerifiedPinnedBinary, ReadTransportError> {
    let invalid = ReadTransportError::InvalidConfiguration;
    validate_ancestors(path, uid)?;
    let before = fs::symlink_metadata(path).map_err(|_| invalid)?;
    if !safe_binary(&before, uid) {
        return Err(invalid);
    }
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| invalid)?;
    let mut file = File::from(fd);
    let opened = file.metadata().map_err(|_| invalid)?;
    if !safe_binary(&opened, uid) || snapshot(&before) != snapshot(&opened) {
        return Err(invalid);
    }
    let mut hash = Sha3_256::new();
    let mut buffer = [0_u8; 32 * 1024];
    let mut remaining = before.len();
    while remaining > 0 {
        let limit = remaining.min(buffer.len() as u64) as usize;
        let read = file.read(&mut buffer[..limit]).map_err(|_| invalid)?;
        if read == 0 {
            return Err(invalid);
        }
        hash.update(&buffer[..read]);
        remaining -= read as u64;
    }
    let after = file.metadata().map_err(|_| invalid)?;
    let path_after = fs::symlink_metadata(path).map_err(|_| invalid)?;
    if snapshot(&before) != snapshot(&after)
        || snapshot(&before) != snapshot(&path_after)
        || <[u8; 32]>::from(hash.finalize()) != expected
    {
        return Err(invalid);
    }
    validate_ancestors(path, uid)?;
    Ok(VerifiedPinnedBinary {
        path: path.to_owned(),
        uid,
        file,
        original: before,
    })
}

fn verify_validation_seccomp_file(
    profile: &crate::containerd_validation_recipe::NativeValidationSeccomp,
    uid: u32,
) -> Result<(), ReadTransportError> {
    let invalid = ReadTransportError::InvalidConfiguration;
    let path = &profile.path;
    validate_ancestors(path, uid)?;
    let before = fs::symlink_metadata(path).map_err(|_| invalid)?;
    let valid = |meta: &Metadata| {
        meta.is_file()
            && (meta.uid() == 0 || meta.uid() == uid)
            && meta.mode() & 0o7133 == 0
            && meta.nlink() == 1
            && (1..=MAX_OUTPUT_BYTES as u64).contains(&meta.len())
    };
    if !valid(&before) {
        return Err(invalid);
    }
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| invalid)?;
    let mut file = File::from(fd);
    let opened = file.metadata().map_err(|_| invalid)?;
    if !valid(&opened) || snapshot(&before) != snapshot(&opened) {
        return Err(invalid);
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take((MAX_OUTPUT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid)?;
    if bytes.len() as u64 != before.len()
        || snapshot(&file.metadata().map_err(|_| invalid)?) != snapshot(&before)
        || snapshot(&fs::symlink_metadata(path).map_err(|_| invalid)?) != snapshot(&before)
        || crate::containerd_oci_contract::canonical_seccomp_digest(&bytes).ok()
            != Some(profile.digest)
    {
        return Err(invalid);
    }
    Ok(())
}

fn safe_binary(meta: &Metadata, uid: u32) -> bool {
    meta.is_file()
        && (meta.uid() == 0 || meta.uid() == uid)
        && meta.mode() & 0o7022 == 0
        && meta.mode() & 0o111 != 0
        && (1..=MAX_BINARY_BYTES).contains(&meta.len())
}

fn snapshot(meta: &Metadata) -> (u64, u64, u32, u32, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.uid(),
        meta.mode(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn pinned_binary_observation_refuses_identical_bytes_from_another_inode() {
        use sha3::{Digest, Sha3_256};
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let uid = crate::supervisor_lock::current_uid().unwrap();
        let candidates = [
            Some(std::env::temp_dir()),
            Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            std::env::var_os("HOME").map(std::path::PathBuf::from),
        ];
        let parent = candidates
            .into_iter()
            .flatten()
            .filter_map(|p| std::fs::canonicalize(p).ok())
            .find(|p| {
                p.ancestors().all(|a| {
                    std::fs::symlink_metadata(a).is_ok_and(|m| {
                        m.is_dir() && (m.uid() == 0 || m.uid() == uid) && m.mode() & 0o022 == 0
                    })
                })
            })
            .expect("private test ancestry");
        let root = parent.join(format!("mipsorcu-pinned-init-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let original = root.join("tini");
        let copy = root.join("copy");
        let bytes = b"synthetic executable bytes; never executed";
        for path in [&original, &copy] {
            std::fs::write(path, bytes).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let pin =
            super::verify_binary_hold(&original, uid, Sha3_256::digest(bytes).into()).unwrap();
        let exact = pin.verify_observed_metadata(&std::fs::metadata(&original).unwrap());
        let different_inode = pin.verify_observed_metadata(&std::fs::metadata(&copy).unwrap());
        std::fs::rename(&copy, &original).unwrap();
        let replaced = pin.verify_observed_metadata(&std::fs::metadata(&original).unwrap());
        drop(pin);
        std::fs::remove_dir_all(&root).unwrap();
        assert!(exact.is_ok());
        assert!(different_inode.is_err());
        assert!(replaced.is_err());
    }

    #[test]
    fn pinned_proc_executable_matches_only_live_selected_inode() {
        use sha3::{Digest, Sha3_256};
        use std::{
            os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
            path::Path,
            process::{Command, Stdio},
        };
        let uid = crate::supervisor_lock::current_uid().unwrap();
        // Some Cloud sandbox system files are mapped to uid 65534. Do not
        // relax production ancestry checks for that fixture environment.
        let parent = [
            Some(std::env::temp_dir()),
            Some(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))),
            std::env::var_os("HOME").map(std::path::PathBuf::from),
        ]
        .into_iter()
        .flatten()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .find(|p| {
            p.ancestors().all(|a| {
                std::fs::symlink_metadata(a).is_ok_and(|m| {
                    m.is_dir() && (m.uid() == 0 || m.uid() == uid) && m.mode() & 0o022 == 0
                })
            })
        })
        .expect("private test ancestry");
        let root = parent.join(format!("mipsorcu-pinned-proc-exe-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        let sleep = root.join("sleep");
        let false_exe = root.join("same-bytes-other-inode");
        for path in [&sleep, &false_exe] {
            std::fs::copy("/usr/bin/sleep", path).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let pinned = |path: &Path| {
            super::verify_binary_hold(
                path,
                uid,
                Sha3_256::digest(std::fs::read(path).unwrap()).into(),
            )
            .unwrap()
        };
        let correct = pinned(&sleep);
        let wrong = pinned(&false_exe);
        let mut child = Command::new(&sleep)
            .arg("30")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let before = crate::containerd_host_identity::observe_process_lifetime(pid).unwrap();
        let matches = correct.verify_proc_executable(pid);
        let rejects = wrong.verify_proc_executable(pid);
        let after = crate::containerd_host_identity::observe_process_lifetime(pid).unwrap();
        let killed = child.kill();
        let stopped = child.wait();
        assert!(killed.is_ok() && stopped.is_ok());
        assert_eq!(before, after);
        assert!(matches.is_ok());
        assert!(rejects.is_err());
        assert!(correct.verify_proc_executable(0).is_err());
        drop(correct);
        drop(wrong);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_review_request_binding_changes_with_every_authorized_subject() {
        use uuid::Uuid;
        let intent = SupervisorIntent {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 1,
            fencing_token: 3,
        };
        let digest = native_read_request_binding(
            NativeReadRole::ClaudeReview,
            intent,
            &[1; 32],
            &[2; 32],
            b"synthetic input",
        )
        .unwrap();
        assert_eq!(
            digest,
            native_read_request_binding(
                NativeReadRole::ClaudeReview,
                intent,
                &[1; 32],
                &[2; 32],
                b"synthetic input"
            )
            .unwrap()
        );
        for different in [
            SupervisorIntent {
                task_id: Uuid::from_u128(4),
                ..intent
            },
            SupervisorIntent {
                operation_id: Uuid::from_u128(4),
                ..intent
            },
            SupervisorIntent {
                attempt: 2,
                ..intent
            },
            SupervisorIntent {
                fencing_token: 4,
                ..intent
            },
        ] {
            assert_ne!(
                digest,
                native_read_request_binding(
                    NativeReadRole::ClaudeReview,
                    different,
                    &[1; 32],
                    &[2; 32],
                    b"synthetic input"
                )
                .unwrap()
            );
        }
        assert_ne!(
            digest,
            native_read_request_binding(
                NativeReadRole::ClaudeReview,
                intent,
                &[3; 32],
                &[2; 32],
                b"synthetic input"
            )
            .unwrap()
        );
        assert_ne!(
            digest,
            native_read_request_binding(
                NativeReadRole::ClaudeReview,
                intent,
                &[1; 32],
                &[3; 32],
                b"synthetic input"
            )
            .unwrap()
        );
        assert_ne!(
            digest,
            native_read_request_binding(
                NativeReadRole::ClaudeReview,
                intent,
                &[1; 32],
                &[2; 32],
                b"synthetic input!"
            )
            .unwrap()
        );
        assert!(
            native_read_request_binding(
                NativeReadRole::ClaudeReview,
                intent,
                &[0; 32],
                &[2; 32],
                b"test"
            )
            .is_err()
        );
        assert!(
            native_read_request_binding(
                NativeReadRole::ClaudeReview,
                intent,
                &[1; 32],
                &[2; 32],
                b""
            )
            .is_err()
        );
        assert!(
            native_read_request_binding(
                NativeReadRole::ClaudeReview,
                intent,
                &[1; 32],
                &[2; 32],
                &vec![0; 128 * 1024 + 1]
            )
            .is_err()
        );
        assert_ne!(
            digest,
            native_read_request_binding(
                NativeReadRole::CodexPlan,
                intent,
                &[1; 32],
                &[2; 32],
                b"synthetic input"
            )
            .unwrap()
        );
    }

    use super::*;

    #[test]
    fn stopped_task_requires_two_exact_states_and_independent_task_presence() {
        let id = NativeContainerId::from_cidfile_bytes("a".repeat(64).as_bytes()).unwrap();
        let stopped = ContainerdTaskObservation::StoppedReported { exit_status: 0 };
        let present = NativeCreateObservation::BoundCandidateReported {
            id: id.clone(),
            task_reported: true,
        };
        assert_eq!(
            matching_stopped_task(stopped, stopped, &present, &id),
            Ok(0)
        );
        let absent = NativeCreateObservation::BoundCandidateReported {
            id: id.clone(),
            task_reported: false,
        };
        assert!(matching_stopped_task(stopped, stopped, &absent, &id).is_err());
        assert!(
            matching_stopped_task(
                stopped,
                ContainerdTaskObservation::StoppedReported { exit_status: 1 },
                &present,
                &id
            )
            .is_err()
        );
        assert!(
            matching_stopped_task(
                stopped,
                ContainerdTaskObservation::PausedOrPausing,
                &present,
                &id
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn bounded_reader_accepts_only_complete_successful_output() {
        let mut command = tokio::process::Command::new("/usr/bin/printf");
        command.arg("synthetic");
        assert_eq!(
            bounded_read(command, Duration::from_secs(2)).await.unwrap(),
            b"synthetic"
        );
        let command = tokio::process::Command::new("/usr/bin/false");
        assert_eq!(
            bounded_read(command, Duration::from_secs(2)).await,
            Err(ReadTransportError::CommandFailed)
        );
        let mut command = tokio::process::Command::new("/usr/bin/head");
        command.args(["-c", "131073", "/dev/zero"]);
        assert_eq!(
            bounded_read(command, Duration::from_secs(2)).await,
            Err(ReadTransportError::OutputLimit)
        );
    }

    #[tokio::test]
    async fn bounded_reader_times_out_and_reaps_direct_child() {
        let mut command = tokio::process::Command::new("/usr/bin/sleep");
        command.arg("5");
        assert_eq!(
            bounded_read(command, Duration::from_millis(50)).await,
            Err(ReadTransportError::Deadline)
        );
    }
}

/// Explicit synthetic-only native create/start/finish backend. This has no
/// real workload, model or candidate route. Existing production
/// services and namespace operations need separate operator authorization
/// before this method is actually invoked.
pub struct NativeSyntheticCreateTransport {
    read: NerdctlReadTransport,
    ctr_binary: std::path::PathBuf,
    ctr_sha3: [u8; 32],
    init_sha3: [u8; 32],
}

/// Explicit operator-owned native RustChecks configuration. It is
/// never automatically selected, does not pull images or create a daemon,
/// and cannot select a model, network, workspace or arbitrary command.
pub struct NativeValidationRuntime {
    transport: NativeSyntheticCreateTransport,
    target: ObservedLocalContainerdTarget,
    template: crate::containerd_oci_contract::PinnedValidationOciTemplate,
    image: String,
    init: std::path::PathBuf,
    seccomp: crate::containerd_validation_recipe::NativeValidationSeccomp,
    host_gid: u32,
    host_gateway: std::net::Ipv4Addr,
}

impl NativeValidationRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transport: NativeSyntheticCreateTransport,
        target: ObservedLocalContainerdTarget,
        template: crate::containerd_oci_contract::PinnedValidationOciTemplate,
        image: String,
        init: std::path::PathBuf,
        seccomp_path: std::path::PathBuf,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
    ) -> Result<Self, crate::supervisor::SupervisorError> {
        if !crate::containerd_preflight::is_digest_image(&image)
            || !template
                .matches_profile(&image, crate::supervisor::CandidateCheckProfile::RustChecks)
            || !target.matches_recipe(
                transport.read.recipe.scope(),
                transport.read.recipe.host_uid(),
            )
            || !init.is_absolute()
            || init.file_name().and_then(|v| v.to_str()) != Some("tini")
            || host_gid != transport.read.recipe.host_uid()
            || host_gateway.is_unspecified()
            || host_gateway.is_loopback()
            || host_gateway.is_multicast()
        {
            return Err(crate::supervisor::SupervisorError::InvalidConfiguration);
        }
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            _ => return Err(crate::supervisor::SupervisorError::InvalidConfiguration),
        };
        let seccomp = crate::containerd_validation_recipe::NativeValidationSeccomp {
            digest: template
                .seccomp_digest(architecture)
                .map_err(|_| crate::supervisor::SupervisorError::InvalidConfiguration)?,
            path: seccomp_path,
        };
        verify_validation_seccomp_file(&seccomp, host_gid)
            .map_err(|_| crate::supervisor::SupervisorError::InvalidConfiguration)?;
        Ok(Self {
            transport,
            target,
            template,
            image,
            init,
            seccomp,
            host_gid,
            host_gateway,
        })
    }

    pub(crate) fn image(&self) -> &str {
        &self.image
    }

    pub(crate) fn template_digest(&self) -> &[u8; 32] {
        self.template.digest()
    }

    /// Stable policy identity available before any CID is allocated; actual
    /// rendered digest and recipe identity are separately journaled on create/stop.
    pub(crate) fn receipt_configuration_digest(&self) -> [u8; 32] {
        let mut hash = Sha3_256::new();
        hash.update(b"mipsorcu:native-validation-config:v2:");
        let mut add = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        };
        add(self.target.fingerprint().bytes());
        add(self.template.digest());
        add(self.image.as_bytes());
        add(self.init.as_os_str().as_encoded_bytes());
        add(self.seccomp.path.as_os_str().as_encoded_bytes());
        add(&self.seccomp.digest);
        add(&self.transport.init_sha3);
        add(&self.transport.ctr_sha3);
        add(self.transport.ctr_binary.as_os_str().as_encoded_bytes());
        add(&self.transport.read.expected_binary_sha3);
        add(self
            .transport
            .read
            .recipe
            .executable()
            .as_os_str()
            .as_encoded_bytes());
        add(self
            .transport
            .read
            .recipe
            .directory()
            .as_os_str()
            .as_encoded_bytes());
        add(&self.host_gid.to_be_bytes());
        add(&self.host_gateway.octets());
        add(std::env::consts::ARCH.as_bytes());
        add(crate::containerd_validation_recipe::NATIVE_VALIDATION_GUARD.as_bytes());
        for flag in crate::containerd_validation_recipe::VALIDATION_ULIMIT_FLAGS {
            add(flag.as_bytes());
        }
        hash.finalize().into()
    }

    pub(crate) fn target(&self) -> &ObservedLocalContainerdTarget {
        &self.target
    }

    pub(crate) async fn run(
        &self,
        source: &crate::source_snapshot::SourceSnapshot,
        state_directory: &Path,
        intent: SupervisorIntent,
        authorization: &NativeValidationDispatchContext<'_>,
    ) -> Result<crate::supervisor::CandidateCompileStatus, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        if authorization.target.fingerprint() != self.target.fingerprint() {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let plan = crate::containerd_validation_recipe::NativeValidationRecipe::new(
            &self.transport.read.recipe,
            intent,
            &self.image,
            std::env::consts::ARCH,
            self.init.clone(),
            self.seccomp.clone(),
            source,
            state_directory,
            crate::supervisor::CandidateCheckProfile::RustChecks,
        )
        .map_err(|_| SupervisorError::InvalidConfiguration)?;
        authorization.verify_live(intent).await?;
        authorization
            .lock
            .validate_state_directory(state_directory)
            .map_err(|_| SupervisorError::Lock)?;
        let directory = state_directory.to_owned();
        tokio::task::spawn_blocking(move || {
            crate::supervisor::create_retained_native_validation_gate(
                &directory,
                intent.operation_id,
            )
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        let created = self
            .transport
            .create_validation_metadata_once(
                &plan,
                NativeValidationCreateContext {
                    target: &self.target,
                    lock: authorization.lock,
                    lease: authorization.lease,
                    template: &self.template,
                    host_gid: self.host_gid,
                    host_gateway: self.host_gateway,
                    receipt_digest: authorization.receipt_digest,
                },
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        self.transport
            .start_and_finish_validation(&plan, created, authorization)
            .await
    }
}

/// Explicit credential-free native apply backend. Operator pins are
/// independent of the inference worker's credentials, gateway and channel.
pub struct NativePatchApplyRuntime {
    transport: NativeSyntheticCreateTransport,
    target: ObservedLocalContainerdTarget,
    template: crate::containerd_oci_contract::PinnedPatchApplyOciTemplate,
    image: crate::containerd_patch_apply_recipe::NativePatchApplyImage,
    host_gid: u32,
    host_gateway: std::net::Ipv4Addr,
    limits: crate::containerd_cgroup::NativeResourceLimits,
}
impl NativePatchApplyRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transport: NativeSyntheticCreateTransport,
        target: ObservedLocalContainerdTarget,
        template: crate::containerd_oci_contract::PinnedPatchApplyOciTemplate,
        image: crate::containerd_patch_apply_recipe::NativePatchApplyImage,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
        limits: crate::containerd_cgroup::NativeResourceLimits,
    ) -> Result<Self, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            _ => return Err(SupervisorError::InvalidConfiguration),
        };
        if !template.matches_image(&image.image)
            || !target.matches_recipe(
                transport.read.recipe.scope(),
                transport.read.recipe.host_uid(),
            )
            || image.architecture != architecture
            || !image.init_binary.is_absolute()
            || image.init_binary.file_name().and_then(|v| v.to_str()) != Some("tini")
            || host_gid != transport.read.recipe.host_uid()
            || host_gateway.is_unspecified()
            || host_gateway.is_loopback()
            || host_gateway.is_multicast()
            || image.seccomp_digest == [0; 32]
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        verify_validation_seccomp_file(
            &crate::containerd_validation_recipe::NativeValidationSeccomp {
                path: image.seccomp_profile.clone(),
                digest: image.seccomp_digest,
            },
            host_gid,
        )
        .map_err(|_| SupervisorError::InvalidConfiguration)?;
        Ok(Self {
            transport,
            target,
            template,
            image,
            host_gid,
            host_gateway,
            limits,
        })
    }
    pub(crate) fn target(&self) -> &ObservedLocalContainerdTarget {
        &self.target
    }
    pub(crate) async fn execute(
        &self,
        scope: &NativePatchApplyScope<'_>,
        source: &crate::source_snapshot::SourceSnapshot,
        workspace: &crate::supervisor_lock::WorkspaceBinding,
        state_directory: &Path,
        intent: SupervisorIntent,
    ) -> Result<Vec<u8>, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        let expected_source = match scope.pending.task_state {
            crate::domain::State::Implementing => Some(scope.pending.base_sha.as_str()),
            crate::domain::State::Repairing => scope.pending.head_sha.as_deref(),
            _ => None,
        };
        if expected_source.is_none_or(|sha| !source.commit_sha().eq_ignore_ascii_case(sha))
            || !std::ptr::eq(scope.target, &self.target)
            || scope
                .inference
                .native_apply_pair(
                    scope.lease,
                    scope.pending,
                    scope.job,
                    intent,
                    scope.deadline.into_std(),
                )?
                .parent
                != intent
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        scope.verify_live(intent).await?;
        scope.lock.validate_state_directory(state_directory)?;
        self.transport
            .read
            .validate_layout()
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        self.target
            .recheck()
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        scope.verify_live(intent).await?;
        // Only the bounded immutable patch bytes occupy the private input.
        // A partial or existing file is retained and cannot be overwritten.
        let directory = self.transport.read.recipe.directory().to_owned();
        let patch = directory.join(format!("patch-{}.input", intent.operation_id));
        let path = patch.clone();
        let bytes = scope.job.stdin().to_vec();
        let digest = scope.job.digest().to_owned();
        if crate::artifact_receiver::hash_hex(&bytes) != digest {
            return Err(SupervisorError::OutputInvalid);
        }
        tokio::task::spawn_blocking(move || {
            use std::{io::Write, os::unix::fs::OpenOptionsExt};
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| SupervisorError::Io)?;
            file.write_all(&bytes).map_err(|_| SupervisorError::Io)?;
            file.sync_all().map_err(|_| SupervisorError::Io)?;
            File::open(directory)
                .and_then(|v| v.sync_all())
                .map_err(|_| SupervisorError::Io)
        })
        .await
        .map_err(|_| SupervisorError::Io)??;
        let plan = crate::containerd_patch_apply_recipe::NativePatchApplyRecipe::new(
            &self.transport.read.recipe,
            intent,
            self.image.clone(),
            source,
            workspace,
            patch,
            digest,
            state_directory,
            self.limits,
        )
        .map_err(|_| SupervisorError::InvalidConfiguration)?;
        let recipe_fingerprint = plan
            .fingerprint(&self.transport.read.recipe)
            .map_err(|_| SupervisorError::InvalidConfiguration)?;
        let binding_digest =
            native_patch_apply_binding(scope, intent, &recipe_fingerprint, self.template.digest())?;
        let authorization = NativePatchApplyAuthorization {
            scope,
            binding_digest,
        };
        authorization.verify_live(intent).await?;
        let directory = state_directory.to_owned();
        tokio::task::spawn_blocking(move || {
            crate::supervisor::create_retained_native_validation_gate(
                &directory,
                intent.operation_id,
            )
        })
        .await
        .map_err(|_| SupervisorError::Io)??;
        let created = self
            .transport
            .create_patch_apply_metadata_once(
                &plan,
                NativePatchApplyCreateContext {
                    authorization: &authorization,
                    template: &self.template,
                    host_gid: self.host_gid,
                    host_gateway: self.host_gateway,
                },
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        let result = self
            .transport
            .start_and_finish_patch_apply(&plan, created, &authorization)
            .await?;
        plan.cleanup_input_after_stop()
            .map_err(|_| SupervisorError::Io)?;
        Ok(result)
    }
}

/// Explicit native Review backend. Every launch operand is an operator
/// pin; this runtime never pulls an image or constructs a Docker client.
pub struct NativeReviewRuntime {
    role: NativeReadRole,
    transport: NativeSyntheticCreateTransport,
    target: ObservedLocalContainerdTarget,
    template: crate::containerd_oci_contract::PinnedReviewOciTemplate,
    image: crate::containerd_review_recipe::NativeReviewImage,
    channel_parent: std::path::PathBuf,
    host_gid: u32,
    host_gateway: std::net::Ipv4Addr,
    limits: crate::containerd_cgroup::NativeResourceLimits,
}

pub(crate) struct NativeReviewDispatchInput<'a> {
    pub(crate) intent: SupervisorIntent,
    pub(crate) invocation: uuid::Uuid,
    pub(crate) route: &'a crate::supervisor::ToolFreeInferenceRoute,
    pub(crate) state_directory: &'a Path,
    pub(crate) forbidden_paths: &'a [&'a Path],
    pub(crate) input: &'a [u8],
}

impl NativeReviewRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        transport: NativeSyntheticCreateTransport,
        target: ObservedLocalContainerdTarget,
        template: crate::containerd_oci_contract::PinnedReviewOciTemplate,
        image: crate::containerd_review_recipe::NativeReviewImage,
        channel_parent: std::path::PathBuf,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
        limits: crate::containerd_cgroup::NativeResourceLimits,
    ) -> Result<Self, crate::supervisor::SupervisorError> {
        Self::new_for_role(
            NativeReadRole::ClaudeReview,
            transport,
            target,
            template,
            image,
            channel_parent,
            host_gid,
            host_gateway,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_plan(
        transport: NativeSyntheticCreateTransport,
        target: ObservedLocalContainerdTarget,
        template: crate::containerd_oci_contract::PinnedReviewOciTemplate,
        image: crate::containerd_review_recipe::NativeReviewImage,
        channel_parent: std::path::PathBuf,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
        limits: crate::containerd_cgroup::NativeResourceLimits,
    ) -> Result<Self, crate::supervisor::SupervisorError> {
        Self::new_for_role(
            NativeReadRole::CodexPlan,
            transport,
            target,
            template,
            image,
            channel_parent,
            host_gid,
            host_gateway,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_patch_inference(
        transport: NativeSyntheticCreateTransport,
        target: ObservedLocalContainerdTarget,
        template: crate::containerd_oci_contract::PinnedReviewOciTemplate,
        image: crate::containerd_review_recipe::NativeReviewImage,
        channel_parent: std::path::PathBuf,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
        limits: crate::containerd_cgroup::NativeResourceLimits,
    ) -> Result<Self, crate::supervisor::SupervisorError> {
        Self::new_for_role(
            NativeReadRole::CodexPatchInference,
            transport,
            target,
            template,
            image,
            channel_parent,
            host_gid,
            host_gateway,
            limits,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_for_role(
        role: NativeReadRole,
        transport: NativeSyntheticCreateTransport,
        target: ObservedLocalContainerdTarget,
        template: crate::containerd_oci_contract::PinnedReviewOciTemplate,
        image: crate::containerd_review_recipe::NativeReviewImage,
        channel_parent: std::path::PathBuf,
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
        limits: crate::containerd_cgroup::NativeResourceLimits,
    ) -> Result<Self, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            "x86_64" => "amd64",
            _ => return Err(SupervisorError::InvalidConfiguration),
        };
        if !crate::containerd_preflight::is_digest_image(&image.image)
            || !template.matches_role(role, &image.image)
            || image.architecture != architecture
            || !target.matches_recipe(
                transport.read.recipe.scope(),
                transport.read.recipe.host_uid(),
            )
            || !image.init_binary.is_absolute()
            || image.init_binary.file_name().and_then(|v| v.to_str()) != Some("tini")
            || image.worker_executable_sha3 == [0; 32]
            || !channel_parent.is_absolute()
            || host_gid != transport.read.recipe.host_uid()
            || host_gateway.is_unspecified()
            || host_gateway.is_loopback()
            || host_gateway.is_multicast()
            || !(32 * 1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&limits.memory_bytes)
            || !(1000..=1_000_000).contains(&limits.cpu_period_micros)
            || limits.cpu_quota_micros == 0
            || limits.cpu_quota_micros > 4 * limits.cpu_period_micros
            || !(1..=128).contains(&limits.pids_limit)
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        verify_validation_seccomp_file(
            &crate::containerd_validation_recipe::NativeValidationSeccomp {
                path: image.seccomp_profile.clone(),
                digest: image.seccomp_digest,
            },
            host_gid,
        )
        .map_err(|_| SupervisorError::InvalidConfiguration)?;
        Ok(Self {
            role,
            transport,
            target,
            template,
            image,
            channel_parent,
            host_gid,
            host_gateway,
            limits,
        })
    }

    pub(crate) fn role(&self) -> NativeReadRole {
        self.role
    }

    pub(crate) fn target(&self) -> &ObservedLocalContainerdTarget {
        &self.target
    }

    /// This method requires the exact registered pending operation and a
    /// disclosure-approved input. The outer Engine owns the task and cancels
    /// rather than dropping it; every mutable step retains durable markers.
    pub(crate) async fn execute(
        &self,
        scope: &NativeReviewLeaseScope<'_>,
        dispatch: NativeReviewDispatchInput<'_>,
    ) -> Result<Vec<u8>, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        let NativeReviewDispatchInput {
            intent,
            invocation,
            route,
            state_directory,
            forbidden_paths,
            input,
        } = dispatch;
        if !std::ptr::eq(scope.target, &self.target)
            || scope.role != self.role
            || route.provider() != self.role.provider()
            || invocation.is_nil()
            || (self.role == NativeReadRole::CodexPatchInference
                && scope
                    .inference
                    .is_none_or(|binding| !binding.matches_invocation(invocation)))
            || input.is_empty()
            || input.len() > 128 * 1024
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        scope
            .lock
            .validate_state_directory(state_directory)
            .map_err(|_| SupervisorError::Lock)?;
        let mut forbidden = forbidden_paths.to_vec();
        forbidden.extend([
            state_directory,
            self.transport.read.recipe.directory(),
            self.channel_parent.as_path(),
        ]);
        route.verify_profile(&forbidden)?;
        self.target
            .recheck()
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        // No gateway or gate is created while the required image is not fully
        // unpacked. Repeated checks before container create remain mandatory.
        self.transport
            .check_preunpacked_image(&self.target, &self.image.image, &self.image.architecture)
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        scope
            .verify_pending(intent)
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        let config = route
            .gateway()
            .ok_or(SupervisorError::CredentialBoundaryUnavailable)?;
        let runtime = scope
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if runtime.is_zero() || runtime > Duration::from_secs(20 * 60) {
            return Err(SupervisorError::TimedOut);
        }
        let registration = scope
            .lock
            .register_gateway(scope.lease, intent, &config.policy)
            .map_err(|_| SupervisorError::Lock)?;
        scope
            .verify_pending(intent)
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        let gateway = crate::inference_egress::RegisteredGatewayHandle::start(
            &config.parent,
            registration,
            config.policy.clone(),
            runtime,
        )
        .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
        let started = gateway
            .started_proof()
            .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
        scope
            .lock
            .record_gateway_started(scope.lease, &started)
            .map_err(|_| SupervisorError::Lock)?;
        let listener = NativeWorkerListener::bind(&self.channel_parent, intent.operation_id)
            .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
        let plan = crate::containerd_review_recipe::NativeReviewRecipe::new_for_role(
            self.role,
            &self.transport.read.recipe,
            intent,
            invocation,
            self.image.clone(),
            route,
            &listener,
            gateway.identity(),
            state_directory,
            forbidden_paths,
            self.limits,
        )
        .map_err(|_| SupervisorError::InvalidConfiguration)?;
        let recipe_fingerprint = plan
            .fingerprint(&self.transport.read.recipe)
            .map_err(|_| SupervisorError::InvalidConfiguration)?;
        let request_binding_digest = native_read_request_binding(
            self.role,
            intent,
            &scope.pending.request_hash,
            &recipe_fingerprint,
            input,
        )
        .map_err(|_| SupervisorError::InvalidConfiguration)?;
        let authorization = NativeReviewAuthorization {
            scope,
            request_binding_digest,
        };
        authorization
            .verify_live(intent)
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        gateway
            .verify_live()
            .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
        crate::supervisor::create_retained_native_validation_gate(
            state_directory,
            intent.operation_id,
        )?;
        let created = self
            .transport
            .create_review_metadata_once(
                &plan,
                NativeReviewCreateContext {
                    authorization: &authorization,
                    template: &self.template,
                    route,
                    gateway: gateway.identity(),
                    listener: &listener,
                    host_gid: self.host_gid,
                    host_gateway: self.host_gateway,
                },
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        self.transport
            .start_and_finish_review(
                &plan,
                created,
                NativeReviewRunContext {
                    authorization: &authorization,
                    route,
                    gateway,
                    listener,
                    input,
                },
            )
            .await
    }
}

/// Immutable identity of a confirmed synthetic metadata object. It is not
/// a candidate-start permit, verified stop receipt, or successful run.
pub struct SyntheticCreated {
    id: NativeContainerId,
    intent: SupervisorIntent,
    target: ContainerdTargetFingerprint,
    recipe_fingerprint: [u8; 32],
    gate_identity: SyntheticGateIdentity,
    rootfs_chain: NativeImageChain,
    validation_spec: Option<crate::supervisor_lock::NativeValidationSpecBinding>,
    review_spec: Option<crate::supervisor_lock::NativeReviewSpecBinding>,
}

impl SyntheticCreated {
    pub fn id(&self) -> &str {
        self.id.as_str()
    }
    pub fn intent(&self) -> SupervisorIntent {
        self.intent
    }
    pub fn target(&self) -> ContainerdTargetFingerprint {
        self.target
    }
}

/// Trusted registered Review reservation. No candidate or credential
/// content enters this metadata context; the dispatcher owns disclosure.
pub(crate) struct NativeReviewLeaseScope<'a> {
    pub(crate) role: NativeReadRole,
    pub(crate) inference: Option<&'a crate::supervisor::InferenceBinding>,
    pub(crate) target: &'a ObservedLocalContainerdTarget,
    pub(crate) lock: &'a crate::supervisor_lock::SupervisorLock,
    pub(crate) lease: &'a crate::postgres::Lease,
    pub(crate) store: &'a crate::engine::PostgresEngineStore,
    pub(crate) fingerprint: &'a [u8; 32],
    pub(crate) pending: &'a crate::postgres::PendingWorkerOperation,
    pub(crate) cancellation: &'a crate::agent::Cancellation,
    pub(crate) deadline: tokio::time::Instant,
}

/// The lease scope alone cannot authorize disclosure. It becomes a
/// Review authorization only after the recipe and exact input are bound.
pub struct NativeReviewAuthorization<'a> {
    pub(crate) scope: &'a NativeReviewLeaseScope<'a>,
    pub(crate) request_binding_digest: [u8; 32],
}

pub struct NativeReviewCreateContext<'a> {
    pub(crate) authorization: &'a NativeReviewAuthorization<'a>,
    pub(crate) template: &'a crate::containerd_oci_contract::PinnedReviewOciTemplate,
    pub(crate) route: &'a crate::supervisor::ToolFreeInferenceRoute,
    pub(crate) gateway: &'a crate::inference_egress::GatewaySocketIdentity,
    pub(crate) listener: &'a NativeWorkerListener,
    pub(crate) host_gid: u32,
    pub(crate) host_gateway: std::net::Ipv4Addr,
}

impl NativeReviewLeaseScope<'_> {
    async fn verify_pending(
        &self,
        intent: SupervisorIntent,
    ) -> Result<tokio::time::Instant, SyntheticCreateError> {
        let invalid = SyntheticCreateError::InvalidRecipe;
        let expected_operation = match self.role {
            NativeReadRole::CodexPatchInference => {
                let binding = self.inference.ok_or(invalid)?;
                let pair = binding
                    .native_pair(self.lease, self.pending, intent)
                    .map_err(|_| invalid)?;
                if self
                    .lock
                    .read_inference_pair(self.lease, pair.parent.operation_id)
                    .map_err(|_| invalid)?
                    != Some(pair)
                {
                    return Err(invalid);
                }
                pair.parent.operation_id
            }
            _ => {
                if self.inference.is_some() {
                    return Err(invalid);
                }
                intent.operation_id
            }
        };
        if self.lease.task_id != intent.task_id
            || u64::try_from(self.lease.fencing_token).ok() != Some(intent.fencing_token)
            || self.pending.operation_id != expected_operation
            || self.pending.stage != self.role.db_stage()
            || !self.role.accepts_task_state(self.pending.task_state)
            || self.pending.attempt != intent.attempt
            || (self.role == NativeReadRole::ClaudeReview && self.pending.head_sha.is_none())
            || (self.role == NativeReadRole::CodexPlan && self.pending.head_sha.is_some())
            || self.pending.request_hash == [0; 32]
            || self.cancellation.cancelled()
        {
            return Err(invalid);
        }
        let started = tokio::time::Instant::now();
        if started >= self.deadline {
            return Err(invalid);
        }
        let remaining = tokio::time::timeout_at(
            self.deadline.min(started + Duration::from_secs(5)),
            self.store.verify_worker_supervisor_lease(
                self.lease,
                self.fingerprint,
                Some(self.pending),
            ),
        )
        .await
        .map_err(|_| invalid)?
        .map_err(|_| invalid)?;
        let until = started
            .checked_add(remaining)
            .ok_or(invalid)?
            .min(self.deadline);
        if self.cancellation.cancelled() || tokio::time::Instant::now() >= until {
            return Err(invalid);
        }
        Ok(until)
    }
}

impl NativeReviewAuthorization<'_> {
    async fn verify_live(
        &self,
        intent: SupervisorIntent,
    ) -> Result<tokio::time::Instant, SyntheticCreateError> {
        if self.request_binding_digest == [0; 32] {
            return Err(SyntheticCreateError::InvalidRecipe);
        }
        self.scope.verify_pending(intent).await
    }
}

/// Domain-separated binding of the exact authorized bytes to the pending
/// Review reservation and immutable native recipe. This is not a peer proof.
pub(crate) fn native_read_request_binding(
    role: NativeReadRole,
    intent: SupervisorIntent,
    request_hash: &[u8; 32],
    recipe_fingerprint: &[u8; 32],
    input: &[u8],
) -> Result<[u8; 32], SyntheticCreateError> {
    if intent.task_id.is_nil()
        || intent.operation_id.is_nil()
        || intent.fencing_token == 0
        || *request_hash == [0; 32]
        || *recipe_fingerprint == [0; 32]
        || input.is_empty()
        || input.len() > 128 * 1024
    {
        return Err(SyntheticCreateError::InvalidRecipe);
    }
    let mut hash = Sha3_256::new();
    hash.update(role.request_domain());
    hash.update(intent.task_id.as_bytes());
    hash.update(intent.operation_id.as_bytes());
    hash.update(intent.attempt.to_be_bytes());
    hash.update(intent.fencing_token.to_be_bytes());
    hash.update(request_hash);
    hash.update(recipe_fingerprint);
    hash.update((input.len() as u64).to_be_bytes());
    hash.update(input);
    Ok(hash.finalize().into())
}

pub(crate) struct NativeReviewRunContext<'a> {
    pub(crate) authorization: &'a NativeReviewAuthorization<'a>,
    pub(crate) route: &'a crate::supervisor::ToolFreeInferenceRoute,
    pub(crate) gateway: crate::inference_egress::RegisteredGatewayHandle,
    pub(crate) listener: NativeWorkerListener,
    pub(crate) input: &'a [u8],
}

/// Reconciled metadata only; cannot be passed to synthetic or Validate start
/// methods. Exact review start/disclosure and independent stop still needed.
pub struct NativeReviewCreated {
    created: SyntheticCreated,
    isolation: NativeOciIsolationPolicy,
    expected_spec: PinnedNativeOciSpec,
    spec: crate::supervisor_lock::NativeReviewSpecBinding,
    host_gid: u32,
}

impl NativeReviewCreated {
    pub fn id(&self) -> &str {
        self.created.id()
    }
    pub fn intent(&self) -> SupervisorIntent {
        self.created.intent()
    }
    pub fn target(&self) -> ContainerdTargetFingerprint {
        self.created.target()
    }
    pub fn rendered_spec_digest(&self) -> &[u8; 32] {
        self.expected_spec.expected_digest()
    }
    pub fn template_digest(&self) -> &[u8; 32] {
        &self.spec.template_digest
    }
    pub fn isolation_policy(&self) -> &NativeOciIsolationPolicy {
        &self.isolation
    }
}

/// Trusted operator inputs for metadata-only validation creation.
pub struct NativeValidationCreateContext<'a> {
    pub target: &'a ObservedLocalContainerdTarget,
    pub lock: &'a crate::supervisor_lock::SupervisorLock,
    pub lease: &'a crate::postgres::Lease,
    pub template: &'a crate::containerd_oci_contract::PinnedValidationOciTemplate,
    pub host_gid: u32,
    pub host_gateway: std::net::Ipv4Addr,
    pub receipt_digest: [u8; 32],
}

/// A separate type prevents accidentally passing a real validation
/// container to either fixed synthetic start routine.
pub struct NativeValidationCreated {
    created: SyntheticCreated,
    expected_spec: PinnedNativeOciSpec,
    isolation: NativeOciIsolationPolicy,
    template_digest: [u8; 32],
}
impl NativeValidationCreated {
    pub fn id(&self) -> &str {
        self.created.id()
    }
    pub fn intent(&self) -> SupervisorIntent {
        self.created.intent()
    }
    pub fn target(&self) -> ContainerdTargetFingerprint {
        self.created.target()
    }
    pub fn expected_spec_digest(&self) -> &[u8; 32] {
        self.expected_spec.expected_digest()
    }
    pub fn template_digest(&self) -> &[u8; 32] {
        // The constructor creates this typed value only after the exact pin.
        &self.template_digest
    }
    pub fn resource_limits(&self) -> crate::containerd_cgroup::NativeResourceLimits {
        crate::containerd_cgroup::NativeResourceLimits {
            memory_bytes: self.isolation.memory_bytes,
            cpu_quota_micros: self.isolation.cpu_quota_micros,
            cpu_period_micros: self.isolation.cpu_period_micros,
            pids_limit: self.isolation.pids_limit,
        }
    }
}

/// Credential-free apply metadata is distinct from a Cargo validation.
pub(crate) struct NativePatchApplyCreated {
    created: SyntheticCreated,
    expected_spec: PinnedNativeOciSpec,
    isolation: NativeOciIsolationPolicy,
    host_gid: u32,
}

pub(crate) struct NativePatchApplyCreateContext<'a> {
    pub(crate) authorization: &'a NativePatchApplyAuthorization<'a>,
    pub(crate) template: &'a crate::containerd_oci_contract::PinnedPatchApplyOciTemplate,
    pub(crate) host_gid: u32,
    pub(crate) host_gateway: std::net::Ipv4Addr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticCreateError {
    InvalidRecipe,
    Preflight(ReadTransportError),
    DurableState,
    /// A create call may have reached containerd. Do not retry or remove
    /// unrelated objects using an inferred name or CID.
    UnresolvedCreate,
}

impl NativeSyntheticCreateTransport {
    pub fn new(
        read: NerdctlReadTransport,
        ctr_binary: std::path::PathBuf,
        ctr_sha3: [u8; 32],
        init_sha3: [u8; 32],
    ) -> Self {
        Self {
            read,
            ctr_binary,
            ctr_sha3,
            init_sha3,
        }
    }

    /// Create only the fixed synthetic metadata object, after an existing
    /// supervisor scope has been registered for the exact lease. No task is
    /// started, and create is never retried after the durable send marker.
    pub async fn create_once(
        &self,
        target: &ObservedLocalContainerdTarget,
        synthetic: &crate::containerd_synthetic_recipe::NativeSyntheticRecipe,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<SyntheticCreated, SyntheticCreateError> {
        self.create_metadata_once(
            target,
            CreationPlan::Qualification(QualificationPlan::Plain(synthetic)),
            None,
            lock,
            lease,
            NativeCreateAuthorization::Uncredentialed,
        )
        .await
    }

    /// Separate fixed channel qualification. Only the trusted, exact
    /// fixture plan is accepted; this is not a real provider route.
    pub async fn create_channel_once(
        &self,
        target: &ObservedLocalContainerdTarget,
        channel: &NativeSyntheticChannelPlan,
        listener: &NativeWorkerListener,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<SyntheticCreated, SyntheticCreateError> {
        self.create_metadata_once(
            target,
            CreationPlan::Qualification(QualificationPlan::Channel(channel)),
            Some(listener),
            lock,
            lease,
            NativeCreateAuthorization::Uncredentialed,
        )
        .await
    }

    /// One metadata-only creation for a fixed, independently authorized
    /// validation recipe. The caller must supply the trusted OCI template
    /// before creating anything; no candidate or inspection value can choose it.
    /// This returns no start or stop permit and never runs the candidate.
    /// Engine dispatch can reach this path only through its explicit native runtime.
    pub async fn create_validation_metadata_once(
        &self,
        plan: &crate::containerd_validation_recipe::NativeValidationRecipe<'_>,
        context: NativeValidationCreateContext<'_>,
    ) -> Result<NativeValidationCreated, SyntheticCreateError> {
        let NativeValidationCreateContext {
            target,
            lock,
            lease,
            template,
            host_gid,
            host_gateway,
            receipt_digest,
        } = context;
        // Exercise all static template invariants before any external create;
        // only the full reconciled ID will be substituted after create.
        let placeholder = NativeContainerId::from_cidfile_bytes(&[b'a'; 64])
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        template
            .render(
                &self.read.recipe,
                plan,
                &placeholder,
                host_gid,
                host_gateway,
            )
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        let mut created = self
            .create_metadata_once(
                target,
                CreationPlan::Validation(plan),
                None,
                lock,
                lease,
                NativeCreateAuthorization::Uncredentialed,
            )
            .await?;
        let (expected_spec, isolation) = template
            .render(&self.read.recipe, plan, &created.id, host_gid, host_gateway)
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.read
            .check_full_oci_contract(
                target,
                created.id.as_str(),
                &created.intent,
                plan.image(),
                &isolation,
                &expected_spec,
            )
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.read
            .check_validation_cleanup_identity(target, plan, &created.id)
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        if plan.fingerprint(&self.read.recipe).ok() != Some(created.recipe_fingerprint) {
            return Err(SyntheticCreateError::UnresolvedCreate);
        }
        let spec = crate::supervisor_lock::NativeValidationSpecBinding {
            purpose: crate::supervisor_lock::NativeDataPurpose::Validate,
            template_digest: *template.digest(),
            rendered_spec_digest: *expected_spec.expected_digest(),
            recipe_fingerprint: created.recipe_fingerprint,
            receipt_digest,
        };
        lock.pin_containerd_validation_spec(
            lease,
            created.intent,
            created.id.as_str(),
            created.target,
            spec,
        )
        .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        created.validation_spec = Some(spec);
        Ok(NativeValidationCreated {
            created,
            expected_spec,
            isolation,
            template_digest: spec.template_digest,
        })
    }

    pub(crate) async fn create_patch_apply_metadata_once(
        &self,
        plan: &crate::containerd_patch_apply_recipe::NativePatchApplyRecipe<'_>,
        context: NativePatchApplyCreateContext<'_>,
    ) -> Result<NativePatchApplyCreated, SyntheticCreateError> {
        let NativePatchApplyCreateContext {
            authorization,
            template,
            host_gid,
            host_gateway,
        } = context;
        authorization
            .verify_live(plan.intent())
            .await
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        if plan.patch_digest() != authorization.scope.job.digest() {
            return Err(SyntheticCreateError::InvalidRecipe);
        }
        let recipe = plan
            .fingerprint(&self.read.recipe)
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        if native_patch_apply_binding(
            authorization.scope,
            plan.intent(),
            &recipe,
            template.digest(),
        )
        .ok()
            != Some(authorization.binding_digest)
        {
            return Err(SyntheticCreateError::InvalidRecipe);
        }
        let target = authorization.scope.target;
        let lock = authorization.scope.lock;
        let lease = authorization.scope.lease;
        // Exercise all static template invariants before any external create;
        // only the full reconciled ID will be substituted after create.
        let placeholder = NativeContainerId::from_cidfile_bytes(&[b'a'; 64])
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        template
            .render(
                &self.read.recipe,
                plan,
                &placeholder,
                host_gid,
                host_gateway,
            )
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        let mut created = self
            .create_metadata_once(
                target,
                CreationPlan::PatchApply(plan),
                None,
                lock,
                lease,
                NativeCreateAuthorization::PatchApply(authorization),
            )
            .await?;
        let (expected_spec, isolation) = template
            .render(&self.read.recipe, plan, &created.id, host_gid, host_gateway)
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.read
            .check_full_oci_contract(
                target,
                created.id.as_str(),
                &created.intent,
                plan.image(),
                &isolation,
                &expected_spec,
            )
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.read
            .check_patch_cleanup_identity(target, plan, &created.id)
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        if plan.fingerprint(&self.read.recipe).ok() != Some(created.recipe_fingerprint) {
            return Err(SyntheticCreateError::UnresolvedCreate);
        }
        let spec = crate::supervisor_lock::NativeValidationSpecBinding {
            purpose: crate::supervisor_lock::NativeDataPurpose::PatchApply,
            template_digest: *template.digest(),
            rendered_spec_digest: *expected_spec.expected_digest(),
            recipe_fingerprint: created.recipe_fingerprint,
            receipt_digest: authorization.binding_digest,
        };
        lock.pin_containerd_validation_spec(
            lease,
            created.intent,
            created.id.as_str(),
            created.target,
            spec,
        )
        .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        created.validation_spec = Some(spec);
        Ok(NativePatchApplyCreated {
            created,
            expected_spec,
            isolation,
            host_gid,
        })
    }

    /// Native Claude Review metadata create, exact registered gateway and
    /// closed channel only. No input is disclosed and no task may start here.
    pub async fn create_review_metadata_once(
        &self,
        plan: &crate::containerd_review_recipe::NativeReviewRecipe,
        context: NativeReviewCreateContext<'_>,
    ) -> Result<NativeReviewCreated, SyntheticCreateError> {
        let invalid = SyntheticCreateError::InvalidRecipe;
        if plan.role() != context.authorization.scope.role {
            return Err(invalid);
        }
        context.authorization.verify_live(plan.intent()).await?;
        let placeholder =
            NativeContainerId::from_cidfile_bytes(&[b'a'; 64]).map_err(|_| invalid)?;
        context
            .template
            .render(
                &self.read.recipe,
                plan,
                &placeholder,
                context.host_gid,
                context.host_gateway,
            )
            .map_err(|_| invalid)?;
        plan.verify_bound_endpoints(context.route, context.listener, context.gateway)
            .map_err(|_| invalid)?;
        let creation_plan = CreationPlan::Review {
            plan,
            route: context.route,
            gateway: context.gateway,
        };
        context.authorization.verify_live(plan.intent()).await?;
        let mut created = self
            .create_metadata_once(
                context.authorization.scope.target,
                creation_plan,
                Some(context.listener),
                context.authorization.scope.lock,
                context.authorization.scope.lease,
                NativeCreateAuthorization::Review(context.authorization),
            )
            .await?;
        let (expected_spec, isolation) = context
            .template
            .render(
                &self.read.recipe,
                plan,
                &created.id,
                context.host_gid,
                context.host_gateway,
            )
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.read
            .check_full_oci_contract(
                context.authorization.scope.target,
                created.id.as_str(),
                &created.intent,
                plan.image(),
                &isolation,
                &expected_spec,
            )
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.read
            .check_review_cleanup_identity(context.authorization.scope.target, plan, &created.id)
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        plan.verify_bound_endpoints(context.route, context.listener, context.gateway)
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        if plan.fingerprint(&self.read.recipe).ok() != Some(created.recipe_fingerprint) {
            return Err(SyntheticCreateError::UnresolvedCreate);
        }
        context
            .authorization
            .verify_live(plan.intent())
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        let (gateway_policy_digest, gateway_socket_digest, channel_socket_digest) =
            plan.endpoint_digests();
        let spec = crate::supervisor_lock::NativeReviewSpecBinding {
            role: plan.role(),
            template_digest: *context.template.digest(),
            rendered_spec_digest: *expected_spec.expected_digest(),
            recipe_fingerprint: created.recipe_fingerprint,
            request_binding_digest: context.authorization.request_binding_digest,
            gateway_policy_digest,
            gateway_socket_digest,
            channel_socket_digest,
        };
        context
            .authorization
            .scope
            .lock
            .pin_containerd_review_spec(
                context.authorization.scope.lease,
                created.intent,
                created.id.as_str(),
                created.target,
                spec,
            )
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        created.review_spec = Some(spec);
        Ok(NativeReviewCreated {
            created,
            isolation,
            expected_spec,
            spec,
            host_gid: context.host_gid,
        })
    }

    pub(crate) async fn check_preunpacked_image(
        &self,
        target: &ObservedLocalContainerdTarget,
        image: &str,
        architecture: &str,
    ) -> Result<NativeImageChain, ReadTransportError> {
        let chain = self
            .read
            .check_native_image(target, image, architecture)
            .await?;
        let info = self
            .read
            .read_ctr(
                target,
                &self.ctr_binary,
                self.ctr_sha3,
                &[
                    "snapshots",
                    "--snapshotter",
                    self.read.recipe.scope().snapshotter(),
                    "info",
                    &chain.leaf,
                ],
            )
            .await?;
        verify_unpacked_snapshot(&chain, &info).map_err(ReadTransportError::Image)?;
        Ok(chain)
    }

    async fn check_created_snapshot(
        &self,
        target: &ObservedLocalContainerdTarget,
        id: &NativeContainerId,
        chain: &NativeImageChain,
    ) -> Result<(), ReadTransportError> {
        let info = self
            .read
            .read_ctr(
                target,
                &self.ctr_binary,
                self.ctr_sha3,
                &[
                    "snapshots",
                    "--snapshotter",
                    self.read.recipe.scope().snapshotter(),
                    "info",
                    id.as_str(),
                ],
            )
            .await?;
        verify_created_snapshot(chain, id.as_str(), &info).map_err(ReadTransportError::Image)
    }

    async fn create_metadata_once(
        &self,
        target: &ObservedLocalContainerdTarget,
        plan: CreationPlan<'_>,
        listener: Option<&NativeWorkerListener>,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
        authorization: NativeCreateAuthorization<'_>,
    ) -> Result<SyntheticCreated, SyntheticCreateError> {
        let intent = plan.intent();
        match (plan, &authorization) {
            (CreationPlan::Review { .. }, NativeCreateAuthorization::Review(auth))
                if std::ptr::eq(target, auth.scope.target)
                    && std::ptr::eq(lock, auth.scope.lock)
                    && std::ptr::eq(lease, auth.scope.lease) =>
            {
                auth.verify_live(intent).await?;
            }
            (CreationPlan::PatchApply(plan), NativeCreateAuthorization::PatchApply(auth))
                if std::ptr::eq(target, auth.scope.target)
                    && std::ptr::eq(lock, auth.scope.lock)
                    && std::ptr::eq(lease, auth.scope.lease)
                    && plan.patch_digest() == auth.scope.job.digest() =>
            {
                auth.verify_live(intent)
                    .await
                    .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
            }
            (
                CreationPlan::Qualification(_) | CreationPlan::Validation(_),
                NativeCreateAuthorization::Uncredentialed,
            ) => {}
            _ => return Err(SyntheticCreateError::InvalidRecipe),
        }
        let host_architecture = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            _ => return Err(SyntheticCreateError::InvalidRecipe),
        };
        if lease.task_id != intent.task_id
            || u64::try_from(lease.fencing_token).ok() != Some(intent.fencing_token)
            || plan.architecture() != host_architecture
        {
            return Err(SyntheticCreateError::InvalidRecipe);
        }
        let args = plan
            .args(&self.read.recipe)
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        let gate_identity = self.validate_creation_inputs(plan).await?;
        plan.validate_bound_channel(listener, self.read.recipe.host_uid())
            .await
            .map_err(SyntheticCreateError::Preflight)?;
        let recipe_fingerprint = plan
            .fingerprint(&self.read.recipe, listener)
            .map_err(|_| SyntheticCreateError::InvalidRecipe)?;
        self.read
            .check_native_info(target)
            .await
            .map_err(SyntheticCreateError::Preflight)?;
        let initial_chain = self
            .check_preunpacked_image(target, plan.image(), plan.architecture())
            .await
            .map_err(SyntheticCreateError::Preflight)?;
        for _ in 0..2 {
            let metadata = self
                .read
                .read_ctr(
                    target,
                    &self.ctr_binary,
                    self.ctr_sha3,
                    &["containers", "list", "--quiet"],
                )
                .await
                .map_err(SyntheticCreateError::Preflight)?;
            let tasks = self
                .read
                .read_ctr(
                    target,
                    &self.ctr_binary,
                    self.ctr_sha3,
                    &["tasks", "list", "--quiet"],
                )
                .await
                .map_err(SyntheticCreateError::Preflight)?;
            if !parse_ctr_quiet_ids(&metadata)
                .map_err(|_| SyntheticCreateError::InvalidRecipe)?
                .is_empty()
                || !parse_ctr_quiet_ids(&tasks)
                    .map_err(|_| SyntheticCreateError::InvalidRecipe)?
                    .is_empty()
            {
                return Err(SyntheticCreateError::InvalidRecipe);
            }
        }
        let before = self
            .read
            .reconcile_uncertain_create(target, &self.ctr_binary, self.ctr_sha3, &intent, None)
            .await
            .map_err(SyntheticCreateError::Preflight)?;
        if before != NativeCreateObservation::NoMatchingMetadataReported {
            return Err(SyntheticCreateError::InvalidRecipe);
        }
        // Fresh preflight does not authorize reuse of any earlier intent.
        // A second call is rejected by the durable existing intent record.
        lock.pin_worker_containerd_target(lease, target.fingerprint())
            .map_err(|_| SyntheticCreateError::DurableState)?;
        lock.persist_intent(intent)
            .map_err(|_| SyntheticCreateError::DurableState)?;
        if self.validate_creation_inputs(plan).await? != gate_identity {
            return Err(SyntheticCreateError::DurableState);
        }
        plan.validate_bound_channel(listener, self.read.recipe.host_uid())
            .await
            .map_err(SyntheticCreateError::Preflight)?;
        if plan.fingerprint(&self.read.recipe, listener).ok() != Some(recipe_fingerprint) {
            return Err(SyntheticCreateError::DurableState);
        }
        target
            .recheck()
            .await
            .map_err(|_| SyntheticCreateError::DurableState)?;
        let rootfs_chain = self
            .check_preunpacked_image(target, plan.image(), plan.architecture())
            .await
            .map_err(|_| SyntheticCreateError::DurableState)?;
        if rootfs_chain != initial_chain {
            return Err(SyntheticCreateError::DurableState);
        }
        match authorization {
            NativeCreateAuthorization::Review(auth) => {
                auth.verify_live(intent)
                    .await
                    .map_err(|_| SyntheticCreateError::DurableState)?;
            }
            NativeCreateAuthorization::PatchApply(auth) => {
                auth.verify_live(intent)
                    .await
                    .map_err(|_| SyntheticCreateError::DurableState)?;
            }
            NativeCreateAuthorization::Uncredentialed => {}
        }
        lock.mark_create_may_have_been_sent(intent)
            .map_err(|_| SyntheticCreateError::DurableState)?;
        // From this point on all errors stay unresolved. No retry, gate
        // release, cleanup, deletion or start occurs in this function.
        let stdout = self
            .read
            .invoke_fixed_nerdctl(target, args)
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        let id = stdout
            .strip_suffix(b"\n")
            .and_then(|bytes| NativeContainerId::from_cidfile_bytes(bytes).ok())
            .ok_or(SyntheticCreateError::UnresolvedCreate)?;
        let cid = plan.cidfile().to_owned();
        let uid = self.read.recipe.host_uid();
        let observed_id = tokio::task::spawn_blocking(move || read_native_cidfile(&cid, uid))
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)??;
        if observed_id != id {
            return Err(SyntheticCreateError::UnresolvedCreate);
        }
        let found = self
            .read
            .reconcile_uncertain_create(target, &self.ctr_binary, self.ctr_sha3, &intent, Some(&id))
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        if found
            != (NativeCreateObservation::BoundCandidateReported {
                id: id.clone(),
                task_reported: false,
            })
        {
            return Err(SyntheticCreateError::UnresolvedCreate);
        }
        let inspect = self
            .read
            .recipe
            .inspect_args(id.as_str())
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        let json = self
            .read
            .invoke_fixed_nerdctl(target, inspect)
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.read
            .recipe
            .scope()
            .check_native_container_identity(id.as_str(), &intent, plan.image(), &json)
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        self.check_created_snapshot(target, &id, &rootfs_chain)
            .await
            .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        lock.persist_container_binding(&crate::supervisor_lock::SupervisorContainerBinding {
            intent,
            container_id: id.as_str().to_owned(),
        })
        .map_err(|_| SyntheticCreateError::UnresolvedCreate)?;
        Ok(SyntheticCreated {
            id,
            intent,
            target: target.fingerprint(),
            recipe_fingerprint,
            gate_identity,
            rootfs_chain,
            validation_spec: None,
            review_spec: None,
        })
    }

    async fn validate_creation_inputs(
        &self,
        plan: CreationPlan<'_>,
    ) -> Result<SyntheticGateIdentity, SyntheticCreateError> {
        self.read
            .validate_layout()
            .await
            .map_err(SyntheticCreateError::Preflight)?;
        let gate = plan.gate().to_owned();
        let cid = plan.cidfile().to_owned();
        let init = plan.init_binary().to_owned();
        let uid = self.read.recipe.host_uid();
        let digest = self.init_sha3;
        let seccomp = match plan {
            CreationPlan::Validation(validation) => Some(validation.seccomp().clone()),
            CreationPlan::PatchApply(plan) => Some(plan.seccomp()),
            CreationPlan::Review { plan, .. } => Some(plan.seccomp_file()),
            CreationPlan::Qualification(_) => None,
        };
        tokio::task::spawn_blocking(move || {
            if let Some(profile) = seccomp {
                verify_validation_seccomp_file(&profile, uid)
                    .map_err(SyntheticCreateError::Preflight)?;
            }
            let gate_meta =
                fs::symlink_metadata(&gate).map_err(|_| SyntheticCreateError::InvalidRecipe)?;
            if gate.canonicalize().ok().as_ref() != Some(&gate)
                || !gate_meta.is_file()
                || gate_meta.uid() != uid
                || gate_meta.mode() & 0o7777 != 0o600
                || gate_meta.nlink() != 1
                || gate_meta.len() != 0
            {
                return Err(SyntheticCreateError::InvalidRecipe);
            }
            match fs::symlink_metadata(&cid) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => return Err(SyntheticCreateError::InvalidRecipe),
            }
            verify_binary(&init, uid, digest).map_err(SyntheticCreateError::Preflight)?;
            Ok(SyntheticGateIdentity::from_metadata(&gate_meta))
        })
        .await
        .map_err(|_| SyntheticCreateError::InvalidRecipe)?
    }
}

fn read_native_cidfile(path: &Path, uid: u32) -> Result<NativeContainerId, SyntheticCreateError> {
    let invalid = SyntheticCreateError::UnresolvedCreate;
    let before = fs::symlink_metadata(path).map_err(|_| invalid)?;
    // nerdctl creates the file with normal umask: allow read by others only
    // within the operator's private 0700 directory, never write by others.
    if !before.is_file()
        || before.uid() != uid
        || before.mode() & 0o7022 != 0
        || before.nlink() != 1
        || before.len() != 64
    {
        return Err(invalid);
    }
    let file = File::open(path).map_err(|_| invalid)?;
    let opened = file.metadata().map_err(|_| invalid)?;
    if snapshot(&before) != snapshot(&opened) {
        return Err(invalid);
    }
    let mut bytes = Vec::new();
    file.take(65).read_to_end(&mut bytes).map_err(|_| invalid)?;
    let after = fs::symlink_metadata(path).map_err(|_| invalid)?;
    if snapshot(&before) != snapshot(&after) {
        return Err(invalid);
    }
    NativeContainerId::from_cidfile_bytes(&bytes).map_err(|_| invalid)
}

enum NativeCreateAuthorization<'a> {
    Uncredentialed,
    Review(&'a NativeReviewAuthorization<'a>),
    PatchApply(&'a NativePatchApplyAuthorization<'a>),
}

/// Mutually exclusive stage authorization for the shared start transport.
enum NativeStartAuthorization<'a> {
    Qualification,
    Validation(&'a NativeValidationDispatchContext<'a>),
    PatchApply(&'a NativePatchApplyAuthorization<'a>),
    Review(&'a NativeReviewAuthorization<'a>),
}

/// Running worker evidence held locally until independent stop verification.
struct NativeHeldStart {
    output: tokio::task::JoinHandle<Result<Vec<u8>, ReadTransportError>>,
    running: u32,
    held: crate::containerd_cgroup::NativeHeldCgroup,
    limits: crate::containerd_cgroup::NativeResourceLimits,
}

/// Independently stopped native worker with exact metadata reconciled.
struct NativeStoppedWorker {
    proof: crate::supervisor_lock::VerifiedContainerStop,
    exit_status: u32,
    validation_memory: Option<crate::containerd_cgroup::NativeMemoryOutcome>,
}

/// Operator-owned inputs for the fixed synthetic start. Both expected
/// configurations must be independently established, never copied from the
/// candidate's inspection result as their own oracle.
pub struct NativeSyntheticRunContext<'a> {
    pub target: &'a ObservedLocalContainerdTarget,
    pub lock: &'a crate::supervisor_lock::SupervisorLock,
    pub lease: &'a crate::postgres::Lease,
    pub isolation: &'a NativeOciIsolationPolicy,
    pub expected_spec: &'a PinnedNativeOciSpec,
}

/// The two distinct Engine authorization boundaries. Published work has a
/// pending Validate operation. Unpublished candidate checks instead derive a
/// separate operation ID from an already-completed Implement operation and
/// the exact append-only candidate hint. Do not try to replay Implement or
/// invent a pending Validate DB operation for that candidate.
pub(crate) enum NativeValidationSubject<'a> {
    Published(&'a crate::postgres::PendingWorkerOperation),
    Candidate {
        state: crate::domain::State,
        hint: &'a crate::postgres::LocalCandidateHint,
    },
}

impl NativeValidationSubject<'_> {
    fn matches_intent(&self, lease: &crate::postgres::Lease, intent: SupervisorIntent) -> bool {
        use crate::{
            domain::State,
            engine::{Stage, operation_key, unpublished_candidate_validation_key},
        };
        if lease.task_id != intent.task_id
            || u64::try_from(lease.fencing_token).ok() != Some(intent.fencing_token)
        {
            return false;
        }
        match self {
            Self::Published(pending) => {
                pending.operation_id == intent.operation_id
                    && pending.stage == Stage::Validate
                    && pending.task_state == State::Validating
                    && pending.attempt == intent.attempt
            }
            Self::Candidate { state, hint } => {
                matches!(state, State::Implementing | State::Repairing)
                    && hint.task_id == intent.task_id
                    && hint.attempt == intent.attempt
                    && hint.original_fencing_token == lease.fencing_token
                    && hint.operation_key
                        == operation_key(intent.task_id, intent.attempt, *state, Stage::Implement)
                    && intent.operation_id
                        == unpublished_candidate_validation_key(
                            intent.task_id,
                            intent.attempt,
                            *state,
                        )
            }
        }
    }
}

/// Borrowed only inside the supervisor-owned lifecycle. It cannot be
/// constructed from a worker output or model request.
pub(crate) struct NativeValidationDispatchContext<'a> {
    pub(crate) target: &'a ObservedLocalContainerdTarget,
    pub(crate) lock: &'a crate::supervisor_lock::SupervisorLock,
    pub(crate) lease: &'a crate::postgres::Lease,
    pub(crate) store: &'a crate::engine::PostgresEngineStore,
    pub(crate) fingerprint: &'a [u8; 32],
    pub(crate) subject: NativeValidationSubject<'a>,
    pub(crate) cancellation: &'a crate::agent::Cancellation,
    pub(crate) deadline: tokio::time::Instant,
    pub(crate) receipt_digest: [u8; 32],
}

impl NativeValidationDispatchContext<'_> {
    pub(crate) async fn verify_live(
        &self,
        intent: SupervisorIntent,
    ) -> Result<tokio::time::Instant, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        if self.cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        if !self.subject.matches_intent(self.lease, intent) {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let started = tokio::time::Instant::now();
        if started >= self.deadline {
            return Err(SupervisorError::TimedOut);
        }
        let remaining =
            tokio::time::timeout_at(self.deadline.min(started + Duration::from_secs(5)), async {
                let pending = match &self.subject {
                    NativeValidationSubject::Published(pending) => Some(*pending),
                    NativeValidationSubject::Candidate { .. } => None,
                };
                let first = self
                    .store
                    .verify_worker_supervisor_lease(self.lease, self.fingerprint, pending)
                    .await?;
                if let NativeValidationSubject::Candidate { hint, .. } = &self.subject {
                    let expected = crate::postgres::LocalCandidateHintExpectation {
                        operation_key: hint.operation_key,
                        attempt: hint.attempt,
                        request_hash: hint.request_hash,
                        base_sha: hint.base_sha.clone(),
                        parent_sha: hint.parent_sha.clone(),
                    };
                    // Re-read the exact completed parent, current task state,
                    // append-only hint and result digest through the existing
                    // transactional validator. This never authorizes a retry.
                    if crate::engine::EngineStore::load_local_candidate_hint(
                        self.store, self.lease, &expected,
                    )
                    .await?
                    .as_ref()
                        != Some(*hint)
                    {
                        return Err(crate::postgres::StoreError::OperationConflict);
                    }
                    let second = self
                        .store
                        .verify_worker_supervisor_lease(self.lease, self.fingerprint, None)
                        .await?;
                    Ok::<_, crate::postgres::StoreError>(first.min(second))
                } else {
                    Ok(first)
                }
            })
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        // The earlier local clock and smaller remaining window remain a
        // conservative bound even if the Engine renewed during the query.
        let until = started
            .checked_add(remaining)
            .ok_or(SupervisorError::LeaseUnavailable)?
            .min(self.deadline);
        if self.cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        if tokio::time::Instant::now() >= until {
            return Err(SupervisorError::LeaseUnavailable);
        }
        Ok(until)
    }
}

/// Exact parent apply authority, valid only after the distinct inference
/// child and its gateway stopped and the known usage is within reservation.
pub(crate) struct NativePatchApplyScope<'a> {
    pub(crate) target: &'a ObservedLocalContainerdTarget,
    pub(crate) lock: &'a crate::supervisor_lock::SupervisorLock,
    pub(crate) lease: &'a crate::postgres::Lease,
    pub(crate) store: &'a crate::engine::PostgresEngineStore,
    pub(crate) fingerprint: &'a [u8; 32],
    pub(crate) pending: &'a crate::postgres::PendingWorkerOperation,
    pub(crate) job: &'a crate::patch_apply_worker::PatchApplyJob,
    pub(crate) inference: &'a crate::supervisor::VerifiedInferenceStop,
    pub(crate) cancellation: &'a crate::agent::Cancellation,
    pub(crate) deadline: tokio::time::Instant,
}
impl NativePatchApplyScope<'_> {
    pub(crate) async fn verify_live(
        &self,
        intent: SupervisorIntent,
    ) -> Result<tokio::time::Instant, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        if self.cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let pair = self.inference.native_apply_pair(
            self.lease,
            self.pending,
            self.job,
            intent,
            self.deadline.into_std(),
        )?;
        self.lock
            .verify_native_inference_for_apply(self.lease, pair)?;
        self.lock
            .verify_worker_containerd_target(self.lease, self.target.fingerprint())?;
        let started = tokio::time::Instant::now();
        if started >= self.deadline {
            return Err(SupervisorError::TimedOut);
        }
        let remaining = tokio::time::timeout_at(
            self.deadline.min(started + Duration::from_secs(5)),
            self.store.verify_worker_supervisor_lease(
                self.lease,
                self.fingerprint,
                Some(self.pending),
            ),
        )
        .await
        .map_err(|_| SupervisorError::LeaseUnavailable)?
        .map_err(|_| SupervisorError::LeaseUnavailable)?;
        let until = started
            .checked_add(remaining)
            .ok_or(SupervisorError::LeaseUnavailable)?
            .min(self.deadline);
        if self.cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        if tokio::time::Instant::now() >= until {
            return Err(SupervisorError::LeaseUnavailable);
        }
        Ok(until)
    }
}

pub(crate) struct NativePatchApplyAuthorization<'a> {
    scope: &'a NativePatchApplyScope<'a>,
    binding_digest: [u8; 32],
}
impl NativePatchApplyAuthorization<'_> {
    async fn verify_live(
        &self,
        intent: SupervisorIntent,
    ) -> Result<tokio::time::Instant, crate::supervisor::SupervisorError> {
        if self.binding_digest == [0; 32] {
            return Err(crate::supervisor::SupervisorError::InvalidConfiguration);
        }
        self.scope.verify_live(intent).await
    }
}
fn native_patch_apply_binding(
    scope: &NativePatchApplyScope<'_>,
    intent: SupervisorIntent,
    recipe: &[u8; 32],
    template: &[u8; 32],
) -> Result<[u8; 32], crate::supervisor::SupervisorError> {
    let pair = scope.inference.native_apply_pair(
        scope.lease,
        scope.pending,
        scope.job,
        intent,
        scope.deadline.into_std(),
    )?;
    let mut hash = Sha3_256::new();
    hash.update(b"mipsorcu:native-patch-apply-binding:v1:");
    hash.update(intent.task_id.as_bytes());
    hash.update(intent.operation_id.as_bytes());
    hash.update(intent.attempt.to_be_bytes());
    hash.update(intent.fencing_token.to_be_bytes());
    hash.update(pair.child.operation_id.as_bytes());
    hash.update(scope.pending.request_hash);
    hash.update(scope.job.invocation_id().as_bytes());
    hash.update(scope.job.source_context_digest());
    hash.update(scope.job.digest().as_bytes());
    hash.update(scope.target.fingerprint().bytes());
    hash.update(recipe);
    hash.update(template);
    Ok(hash.finalize().into())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticRunError {
    InvalidRecipe,
    Preflight(ReadTransportError),
    DurableState,
    /// Start may have been sent. Preserve the marker and gate; do not
    /// retransmit start, remove an ambiguous task, or claim completion.
    UnresolvedStart,
    /// Stop, deletion or gate cleanup could not be established.
    UnresolvedStop,
    SyntheticOutputMismatch,
}

impl NativeSyntheticCreateTransport {
    /// Export only the fixed synthetic object's native OCI spec as a
    /// qualification reference. No task may have been started. This is not
    /// an approval of the observed spec and must never auto-pin it.
    pub async fn inspect_created_synthetic_spec(
        &self,
        target: &ObservedLocalContainerdTarget,
        synthetic: &crate::containerd_synthetic_recipe::NativeSyntheticRecipe,
        created: &SyntheticCreated,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<Vec<u8>, SyntheticRunError> {
        self.check_unstarted_reference(
            target,
            QualificationPlan::Plain(synthetic),
            None,
            created,
            lock,
            lease,
        )
        .await?;
        let args = self
            .read
            .recipe
            .inspect_args(created.id.as_str())
            .map_err(|_| SyntheticRunError::InvalidRecipe)?;
        let json = self
            .read
            .invoke_fixed_nerdctl(target, args)
            .await
            .map_err(SyntheticRunError::Preflight)?;
        self.read
            .recipe
            .scope()
            .check_native_container_identity(
                created.id.as_str(),
                &created.intent,
                synthetic.image(),
                &json,
            )
            .map_err(|err| SyntheticRunError::Preflight(ReadTransportError::Observation(err)))?;
        extract_synthetic_spec(&json)
            .map_err(|err| SyntheticRunError::Preflight(ReadTransportError::OciContract(err)))
    }

    /// Clean only the exact fixed synthetic metadata object after two
    /// independent no-task observations and the durable no-start history.
    /// Do not record a worker stop proof or allow the same intent to replay;
    /// the synthetic lease and its local evidence remain quarantined.
    pub async fn discard_unstarted_reference(
        &self,
        target: &ObservedLocalContainerdTarget,
        synthetic: &crate::containerd_synthetic_recipe::NativeSyntheticRecipe,
        created: SyntheticCreated,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<(), SyntheticRunError> {
        self.discard_qualification_unstarted(
            target,
            QualificationPlan::Plain(synthetic),
            None,
            created,
            lock,
            lease,
        )
        .await
    }

    /// Remove only an exact unstarted channel fixture, then its original
    /// bound-only socket. No peer can have been accepted.
    pub async fn discard_channel_unstarted(
        &self,
        target: &ObservedLocalContainerdTarget,
        channel: &NativeSyntheticChannelPlan,
        listener: NativeWorkerListener,
        created: SyntheticCreated,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<(), SyntheticRunError> {
        listener
            .verify_bound_only()
            .map_err(|_| SyntheticRunError::InvalidRecipe)?;
        self.discard_qualification_unstarted(
            target,
            QualificationPlan::Channel(channel),
            Some(&listener),
            created,
            lock,
            lease,
        )
        .await?;
        listener
            .remove()
            .map_err(|_| SyntheticRunError::UnresolvedStop)
    }

    async fn discard_qualification_unstarted(
        &self,
        target: &ObservedLocalContainerdTarget,
        plan: QualificationPlan<'_>,
        listener: Option<&NativeWorkerListener>,
        created: SyntheticCreated,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<(), SyntheticRunError> {
        let synthetic = plan.base();
        self.check_unstarted_reference(target, plan, listener, &created, lock, lease)
            .await?;
        lock.mark_containerd_discard_unstarted(
            lease,
            created.intent,
            created.id.as_str(),
            created.target,
        )
        .map_err(|_| SyntheticRunError::DurableState)?;
        let mut args = self.read.recipe.common_args();
        args.extend(["rm".into(), "--".into(), created.id.as_str().into()]);
        self.read
            .invoke_fixed_nerdctl(target, args)
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        let after = self
            .read
            .reconcile_uncertain_create(
                target,
                &self.ctr_binary,
                self.ctr_sha3,
                &created.intent,
                Some(&created.id),
            )
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        if after != NativeCreateObservation::CidWithoutMatchingMetadata {
            return Err(SyntheticRunError::UnresolvedStop);
        }
        // The intent was sent: leave its durable history blocking replay.
        // This is metadata cleanup, not a verified started-worker stop.
        let gate = synthetic.gate().to_owned();
        let cid = synthetic.cidfile().to_owned();
        let uid = self.read.recipe.host_uid();
        tokio::task::spawn_blocking(move || {
            cleanup_owned_synthetic_files(&gate, &cid, created.gate_identity, &created.id, uid, b"")
        })
        .await
        .map_err(|_| SyntheticRunError::UnresolvedStop)?
    }

    async fn check_unstarted_reference(
        &self,
        target: &ObservedLocalContainerdTarget,
        plan: QualificationPlan<'_>,
        listener: Option<&NativeWorkerListener>,
        created: &SyntheticCreated,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<(), SyntheticRunError> {
        let synthetic = plan.base();
        if created.intent != synthetic.intent()
            || created.target != target.fingerprint()
            || plan.fingerprint(&self.read.recipe, listener).ok()
                != Some(created.recipe_fingerprint)
            || lock.observe_containerd_start_phase(
                lease,
                created.intent,
                created.id.as_str(),
                created.target,
            ) != Ok(crate::supervisor_lock::ContainerdStartPhase::NotRecorded)
        {
            return Err(SyntheticRunError::InvalidRecipe);
        }
        let gate = synthetic.gate().to_owned();
        let uid = self.read.recipe.host_uid();
        let gate_identity = created.gate_identity;
        tokio::task::spawn_blocking(move || open_synthetic_gate(&gate, uid, gate_identity))
            .await
            .map_err(|_| SyntheticRunError::InvalidRecipe)??;
        self.read
            .check_synthetic_cleanup_identity(target, plan, &created.id)
            .await
            .map_err(SyntheticRunError::Preflight)?;
        let found = self
            .read
            .reconcile_uncertain_create(
                target,
                &self.ctr_binary,
                self.ctr_sha3,
                &created.intent,
                Some(&created.id),
            )
            .await
            .map_err(SyntheticRunError::Preflight)?;
        if found
            != (NativeCreateObservation::BoundCandidateReported {
                id: created.id.clone(),
                task_reported: false,
            })
        {
            return Err(SyntheticRunError::UnresolvedStop);
        }
        Ok(())
    }

    /// Start exactly once and release the gate only after validated native
    /// process and effective cgroup observations. The fixed guest script has
    /// its own bounded wait, so a failed supervisor cannot leave that script
    /// waiting forever. This is not a real provider/candidate route.
    pub async fn start_and_finish_synthetic(
        &self,
        synthetic: &crate::containerd_synthetic_recipe::NativeSyntheticRecipe,
        created: SyntheticCreated,
        context: NativeSyntheticRunContext<'_>,
    ) -> Result<(), SyntheticRunError> {
        self.start_and_finish_qualification(
            QualificationPlan::Plain(synthetic),
            None,
            created,
            context,
        )
        .await
    }

    /// Execute only the fixed binary channel fixture, not a real worker.
    /// The source/fixture/template pins and socket must be independently
    /// operator-controlled and all original lifecycle gates remain required.
    pub async fn start_and_finish_channel_synthetic(
        &self,
        channel: &NativeSyntheticChannelPlan,
        listener: NativeWorkerListener,
        created: SyntheticCreated,
        context: NativeSyntheticRunContext<'_>,
    ) -> Result<(), SyntheticRunError> {
        self.start_and_finish_qualification(
            QualificationPlan::Channel(channel),
            Some(listener),
            created,
            context,
        )
        .await
    }

    /// Read-only pre-start checks shared by both fixed qualification and
    /// the typed validation recipe. No start marker or gate release here.
    fn verify_created_stage_spec(
        &self,
        plan: CreationPlan<'_>,
        created: &SyntheticCreated,
        context: &NativeSyntheticRunContext<'_>,
    ) -> Result<(), SyntheticRunError> {
        let intent = plan.intent();
        let lock = context.lock;
        let lease = context.lease;
        let rendered = *context.expected_spec.expected_digest();
        match (plan, created.validation_spec, created.review_spec) {
            (CreationPlan::Qualification(_), None, None) => lock.verify_containerd_validation_spec(
                lease,
                intent,
                created.id.as_str(),
                created.target,
                None,
            ),
            (CreationPlan::Validation(_) | CreationPlan::PatchApply(_), Some(spec), None)
                if plan.data_purpose() == Some(spec.purpose)
                    && spec.rendered_spec_digest == rendered
                    && spec.recipe_fingerprint == created.recipe_fingerprint =>
            {
                lock.verify_containerd_validation_spec(
                    lease,
                    intent,
                    created.id.as_str(),
                    created.target,
                    Some(spec),
                )
            }
            (CreationPlan::Review { plan, .. }, None, Some(spec))
                if spec.role == plan.role()
                    && spec.rendered_spec_digest == rendered
                    && spec.recipe_fingerprint == created.recipe_fingerprint =>
            {
                lock.verify_containerd_review_spec(
                    lease,
                    intent,
                    created.id.as_str(),
                    created.target,
                    spec,
                )
            }
            _ => return Err(SyntheticRunError::InvalidRecipe),
        }
        .map_err(|_| SyntheticRunError::DurableState)
    }

    async fn check_start_preconditions(
        &self,
        plan: CreationPlan<'_>,
        listener: Option<&NativeWorkerListener>,
        created: &SyntheticCreated,
        context: NativeSyntheticRunContext<'_>,
    ) -> Result<File, SyntheticRunError> {
        let NativeSyntheticRunContext {
            target,
            lock,
            lease,
            isolation,
            expected_spec,
        } = context;
        let intent = plan.intent();
        if created.intent != intent
            || created.target != target.fingerprint()
            || lease.task_id != intent.task_id
            || u64::try_from(lease.fencing_token).ok() != Some(intent.fencing_token)
            || plan.fingerprint(&self.read.recipe, listener).ok()
                != Some(created.recipe_fingerprint)
        {
            return Err(SyntheticRunError::InvalidRecipe);
        }
        self.verify_created_stage_spec(
            plan,
            created,
            &NativeSyntheticRunContext {
                target,
                lock,
                lease,
                isolation,
                expected_spec,
            },
        )?;
        // Durable start/discard phase is checked before any mutable call.
        if lock.observe_containerd_start_phase(lease, intent, created.id.as_str(), created.target)
            != Ok(crate::supervisor_lock::ContainerdStartPhase::NotRecorded)
        {
            return Err(SyntheticRunError::DurableState);
        }
        let uid = self.read.recipe.host_uid();
        let cid_path = plan.cidfile().to_owned();
        let cid = tokio::task::spawn_blocking(move || read_native_cidfile(&cid_path, uid))
            .await
            .map_err(|_| SyntheticRunError::InvalidRecipe)?
            .map_err(|_| SyntheticRunError::InvalidRecipe)?;
        if cid != created.id {
            return Err(SyntheticRunError::InvalidRecipe);
        }
        let gate = plan.gate().to_owned();
        let gate_identity = created.gate_identity;
        let gate_file =
            tokio::task::spawn_blocking(move || open_synthetic_gate(&gate, uid, gate_identity))
                .await
                .map_err(|_| SyntheticRunError::InvalidRecipe)??;
        self.read
            .check_full_oci_contract(
                target,
                created.id.as_str(),
                &intent,
                plan.image(),
                isolation,
                expected_spec,
            )
            .await
            .map_err(SyntheticRunError::Preflight)?;
        match plan {
            CreationPlan::Qualification(qualification) => {
                self.read
                    .check_synthetic_cleanup_identity(target, qualification, &created.id)
                    .await
            }
            CreationPlan::Validation(validation) => {
                self.read
                    .check_validation_cleanup_identity(target, validation, &created.id)
                    .await
            }
            CreationPlan::PatchApply(validation) => {
                self.read
                    .check_patch_cleanup_identity(target, validation, &created.id)
                    .await
            }
            CreationPlan::Review { plan, .. } => {
                self.read
                    .check_review_cleanup_identity(target, plan, &created.id)
                    .await
            }
        }
        .map_err(SyntheticRunError::Preflight)?;
        let before = self
            .read
            .reconcile_uncertain_create(
                target,
                &self.ctr_binary,
                self.ctr_sha3,
                &intent,
                Some(&created.id),
            )
            .await
            .map_err(SyntheticRunError::Preflight)?;
        if before
            != (NativeCreateObservation::BoundCandidateReported {
                id: created.id.clone(),
                task_reported: false,
            })
        {
            return Err(SyntheticRunError::InvalidRecipe);
        }
        self.read
            .validate_layout()
            .await
            .map_err(SyntheticRunError::Preflight)?;
        let init = plan.init_binary().to_owned();
        let init_digest = self.init_sha3;
        tokio::task::spawn_blocking(move || verify_binary(&init, uid, init_digest))
            .await
            .map_err(|_| SyntheticRunError::InvalidRecipe)?
            .map_err(SyntheticRunError::Preflight)?;
        let rootfs_chain = self
            .check_preunpacked_image(target, plan.image(), plan.architecture())
            .await
            .map_err(SyntheticRunError::Preflight)?;
        if rootfs_chain != created.rootfs_chain {
            return Err(SyntheticRunError::DurableState);
        }
        self.check_created_snapshot(target, &created.id, &rootfs_chain)
            .await
            .map_err(SyntheticRunError::Preflight)?;
        plan.validate_bound_channel(listener, uid)
            .await
            .map_err(SyntheticRunError::Preflight)?;
        if plan.fingerprint(&self.read.recipe, listener).ok() != Some(created.recipe_fingerprint) {
            return Err(SyntheticRunError::DurableState);
        }
        target
            .recheck()
            .await
            .map_err(|_| SyntheticRunError::DurableState)?;
        lock.verify_worker_containerd_target(lease, created.target)
            .map_err(|_| SyntheticRunError::DurableState)?;
        if lock.observe_containerd_start_phase(lease, intent, created.id.as_str(), created.target)
            != Ok(crate::supervisor_lock::ContainerdStartPhase::NotRecorded)
        {
            return Err(SyntheticRunError::DurableState);
        }
        // The held gate file is returned, never released here.
        Ok(gate_file)
    }

    /// Read-only validation preflight for the independently qualified metadata.
    /// This never starts a real candidate and does not grant a stop receipt.
    pub async fn check_validation_start_preconditions(
        &self,
        plan: &crate::containerd_validation_recipe::NativeValidationRecipe<'_>,
        created: &NativeValidationCreated,
        target: &ObservedLocalContainerdTarget,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<(), SyntheticRunError> {
        self.check_start_preconditions(
            CreationPlan::Validation(plan),
            None,
            &created.created,
            NativeSyntheticRunContext {
                target,
                lock,
                lease,
                isolation: &created.isolation,
                expected_spec: &created.expected_spec,
            },
        )
        .await
        .map(|_| ())
    }

    /// Start the exact created worker once, retaining the independently held
    /// init and cgroup handles. The caller must have completed pre-start checks;
    /// this never releases the gate or interprets the CLI output.
    async fn start_and_hold(
        &self,
        plan: CreationPlan<'_>,
        created: &SyntheticCreated,
        context: NativeSyntheticRunContext<'_>,
        cli_deadline: Duration,
        authorization: NativeStartAuthorization<'_>,
    ) -> Result<NativeHeldStart, SyntheticRunError> {
        let NativeSyntheticRunContext {
            target,
            lock,
            lease,
            isolation,
            expected_spec,
        } = context;
        let intent = plan.intent();
        let uid = self.read.recipe.host_uid();
        // A validation worker must never start without a pinned, hierarchical
        // memory counter baseline. Qualification has no Cargo verdict.
        let memory_guard = match plan {
            CreationPlan::Qualification(_) => None,
            CreationPlan::Validation(_)
            | CreationPlan::PatchApply(_)
            | CreationPlan::Review { .. } => Some(
                tokio::task::spawn_blocking(move || {
                    crate::containerd_cgroup::NativeValidationOomGuard::acquire(uid)
                })
                .await
                .map_err(|_| SyntheticRunError::InvalidRecipe)?
                .map_err(|_| SyntheticRunError::InvalidRecipe)?,
            ),
        };
        match (plan, authorization) {
            (CreationPlan::Qualification(_), NativeStartAuthorization::Qualification) => {}
            (CreationPlan::Validation(_), NativeStartAuthorization::Validation(authorization)) => {
                authorization
                    .verify_live(intent)
                    .await
                    .map_err(|_| SyntheticRunError::DurableState)?;
            }
            (CreationPlan::PatchApply(plan), NativeStartAuthorization::PatchApply(auth))
                if std::ptr::eq(target, auth.scope.target)
                    && std::ptr::eq(lock, auth.scope.lock)
                    && std::ptr::eq(lease, auth.scope.lease)
                    && plan.patch_digest() == auth.scope.job.digest()
                    && created
                        .validation_spec
                        .is_some_and(|spec| spec.receipt_digest == auth.binding_digest) =>
            {
                auth.verify_live(intent)
                    .await
                    .map_err(|_| SyntheticRunError::DurableState)?;
            }
            (
                CreationPlan::Review { plan, .. },
                NativeStartAuthorization::Review(authorization),
            ) if plan.role() == authorization.scope.role
                && std::ptr::eq(target, authorization.scope.target)
                && std::ptr::eq(lock, authorization.scope.lock)
                && std::ptr::eq(lease, authorization.scope.lease)
                && created.review_spec.is_some_and(|spec| {
                    spec.request_binding_digest == authorization.request_binding_digest
                }) =>
            {
                authorization
                    .verify_live(intent)
                    .await
                    .map_err(|_| SyntheticRunError::DurableState)?;
            }
            _ => return Err(SyntheticRunError::InvalidRecipe),
        }
        match (plan, created.validation_spec, created.review_spec) {
            (CreationPlan::Qualification(_), None, None) => lock
                .mark_containerd_start_may_have_been_sent(
                    lease,
                    intent,
                    created.id.as_str(),
                    created.target,
                ),
            (CreationPlan::Validation(_) | CreationPlan::PatchApply(_), Some(spec), None)
                if plan.data_purpose() == Some(spec.purpose) =>
            {
                lock.mark_containerd_validation_start_may_have_been_sent(
                    lease,
                    intent,
                    created.id.as_str(),
                    created.target,
                    spec,
                )
            }
            (CreationPlan::Review { .. }, None, Some(spec)) => lock
                .mark_containerd_review_start_may_have_been_sent(
                    lease,
                    intent,
                    created.id.as_str(),
                    created.target,
                    spec,
                ),
            _ => return Err(SyntheticRunError::InvalidRecipe),
        }
        .map_err(|_| SyntheticRunError::DurableState)?;

        // The direct CLI child is independently bounded; dropping the join
        // handle cannot convert it into a verified container-stop receipt.
        let mut args = self.read.recipe.common_args();
        args.extend([
            "start".into(),
            "--attach".into(),
            "--".into(),
            created.id.as_str().into(),
        ]);
        let mut command = tokio::process::Command::new(self.read.recipe.executable());
        command
            .args(args)
            .env_clear()
            .envs(self.read.recipe.environment())
            .current_dir(self.read.recipe.directory());
        let output = tokio::spawn(bounded_read(command, cli_deadline));
        let running = tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                if output.is_finished() {
                    return Err(SyntheticRunError::UnresolvedStart);
                }
                match self
                    .read
                    .observe_container(target, created.id.as_str(), &intent, plan.image())
                    .await
                {
                    Ok(ContainerdTaskObservation::Running { pid }) => return Ok(pid),
                    Ok(ContainerdTaskObservation::Created)
                    | Err(ReadTransportError::Observation(
                        ContainerdObservationError::StateUnknown,
                    )) => {}
                    _ => return Err(SyntheticRunError::UnresolvedStart),
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| SyntheticRunError::UnresolvedStart)??;
        let limits = crate::containerd_cgroup::NativeResourceLimits {
            memory_bytes: isolation.memory_bytes,
            cpu_quota_micros: isolation.cpu_quota_micros,
            cpu_period_micros: isolation.cpu_period_micros,
            pids_limit: isolation.pids_limit,
        };
        let first_id = created.id.clone();
        let held = tokio::task::spawn_blocking(move || {
            let mut held = crate::containerd_cgroup::NativeHeldCgroup::acquire(
                uid, &first_id, running, intent, limits,
            )?;
            if let Some(memory_guard) = memory_guard {
                held.bind_validation_memory(memory_guard)?;
            }
            Ok::<_, crate::containerd_cgroup::NativeCgroupError>(held)
        })
        .await
        .map_err(|_| SyntheticRunError::UnresolvedStart)?
        .map_err(|_| SyntheticRunError::UnresolvedStart)?;
        let binding = held.binding().clone();
        lock.persist_cgroup_binding(&binding)
            .map_err(|_| SyntheticRunError::DurableState)?;
        // Keep the exact OCI and target pinned through this release.
        self.read
            .check_full_oci_contract(
                target,
                created.id.as_str(),
                &intent,
                plan.image(),
                isolation,
                expected_spec,
            )
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStart)?;
        self.check_created_snapshot(target, &created.id, &created.rootfs_chain)
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStart)?;
        target
            .recheck()
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStart)?;
        lock.verify_worker_containerd_target(lease, created.target)
            .map_err(|_| SyntheticRunError::DurableState)?;
        self.verify_created_stage_spec(
            plan,
            created,
            &NativeSyntheticRunContext {
                target,
                lock,
                lease,
                isolation,
                expected_spec,
            },
        )?;
        if lock.observe_containerd_start_phase(lease, intent, created.id.as_str(), created.target)
            != Ok(crate::supervisor_lock::ContainerdStartPhase::MayHaveBeenSent)
        {
            return Err(SyntheticRunError::DurableState);
        }
        let check_id = created.id.clone();
        let held = tokio::task::spawn_blocking(move || {
            held.recheck_running(uid, &check_id, intent, limits)?;
            Ok::<_, crate::containerd_cgroup::NativeCgroupError>(held)
        })
        .await
        .map_err(|_| SyntheticRunError::UnresolvedStart)?
        .map_err(|_| SyntheticRunError::UnresolvedStart)?;
        Ok(NativeHeldStart {
            output,
            running,
            held,
            limits,
        })
    }

    /// An attached CLI finishing is not stop evidence. Verify the stopped task
    /// independently, retain the actual held handles, then remove only the
    /// exact metadata and re-observe absence. The caller gets an opaque
    /// receipt; only its stage-specific completion path can resolve the intent.
    async fn prove_stop_and_remove_metadata(
        &self,
        plan: CreationPlan<'_>,
        created: &SyntheticCreated,
        held: &crate::containerd_cgroup::NativeHeldCgroup,
        target: &ObservedLocalContainerdTarget,
        lock: &crate::supervisor_lock::SupervisorLock,
        lease: &crate::postgres::Lease,
    ) -> Result<NativeStoppedWorker, SyntheticRunError> {
        let intent = plan.intent();
        // Even a failed output requires independent stop evidence before
        // removing the task; do not confuse CLI exit with proof.
        let stopped = self
            .read
            .observe_stopped_task(
                target,
                &self.ctr_binary,
                self.ctr_sha3,
                &intent,
                &created.id,
                plan.image(),
            )
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        let (proof, stop_evidence) = match (plan, created.validation_spec, created.review_spec) {
            (CreationPlan::Qualification(_), None, None) => {
                lock.verify_containerd_held_stopped(lease, held.binding(), &stopped, held, None)
            }
            (CreationPlan::Validation(_) | CreationPlan::PatchApply(_), Some(spec), None)
                if plan.data_purpose() == Some(spec.purpose) =>
            {
                lock.verify_containerd_held_stopped(
                    lease,
                    held.binding(),
                    &stopped,
                    held,
                    Some(spec),
                )
            }
            (CreationPlan::Review { .. }, None, Some(spec)) => lock
                .verify_containerd_review_held_stopped(lease, held.binding(), &stopped, held, spec),
            _ => return Err(SyntheticRunError::InvalidRecipe),
        }
        .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        // The outcome is the same observation written into the stop record.
        // Unknown memory evidence does not invalidate independent stop.
        let observed_memory = stop_evidence
            .validation_memory
            .as_ref()
            .map(|event| event.outcome);
        let validation_memory = match plan {
            CreationPlan::Qualification(_) => observed_memory,
            CreationPlan::Validation(_)
            | CreationPlan::PatchApply(_)
            | CreationPlan::Review { .. } => Some(
                observed_memory.unwrap_or(crate::containerd_cgroup::NativeMemoryOutcome::Unknown),
            ),
        };
        #[cfg(test)]
        eprintln!(
            "independent held cgroup stop evidence: {:?}",
            stop_evidence.outcome
        );
        match plan {
            CreationPlan::Qualification(qualification) => {
                self.read
                    .check_synthetic_cleanup_identity(target, qualification, &created.id)
                    .await
            }
            CreationPlan::Validation(validation) => {
                self.read
                    .check_validation_cleanup_identity(target, validation, &created.id)
                    .await
            }
            CreationPlan::PatchApply(validation) => {
                self.read
                    .check_patch_cleanup_identity(target, validation, &created.id)
                    .await
            }
            CreationPlan::Review { plan, .. } => {
                self.read
                    .check_review_cleanup_identity(target, plan, &created.id)
                    .await
            }
        }
        .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        let mut remove = self.read.recipe.common_args();
        remove.extend(["rm".into(), "--".into(), created.id.as_str().into()]);
        self.read
            .invoke_fixed_nerdctl(target, remove)
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        let after = self
            .read
            .reconcile_uncertain_create(
                target,
                &self.ctr_binary,
                self.ctr_sha3,
                &intent,
                Some(&created.id),
            )
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        if after != NativeCreateObservation::CidWithoutMatchingMetadata {
            return Err(SyntheticRunError::UnresolvedStop);
        }
        Ok(NativeStoppedWorker {
            proof,
            exit_status: stopped.exit_status(),
            validation_memory,
        })
    }

    /// Credential-free, exact published validation. The outer supervisor
    /// owns this future through cancellation. This method never writes the
    /// Engine candidate/published verdict; it returns only after stop proof.
    pub(crate) async fn start_and_finish_validation(
        &self,
        plan: &crate::containerd_validation_recipe::NativeValidationRecipe<'_>,
        created: NativeValidationCreated,
        authorization: &NativeValidationDispatchContext<'_>,
    ) -> Result<crate::supervisor::CandidateCompileStatus, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        let intent = plan.intent();
        if created
            .created
            .validation_spec
            .map(|spec| spec.receipt_digest)
            != Some(authorization.receipt_digest)
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let target = authorization.target;
        let lock = authorization.lock;
        let lease = authorization.lease;
        let context = || NativeSyntheticRunContext {
            target,
            lock,
            lease,
            isolation: &created.isolation,
            expected_spec: &created.expected_spec,
        };
        let creation_plan = CreationPlan::Validation(plan);
        let uid = self.read.recipe.host_uid();
        authorization.verify_live(intent).await?;
        let gate_file = self
            .check_start_preconditions(creation_plan, None, &created.created, context())
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        authorization.verify_live(intent).await?;
        let cli_budget = authorization
            .deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .saturating_add(Duration::from_secs(60));
        let NativeHeldStart {
            mut output,
            running: _,
            held,
            limits,
        } = self
            .start_and_hold(
                creation_plan,
                &created.created,
                context(),
                cli_budget,
                NativeStartAuthorization::Validation(authorization),
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;

        // Gate release is a separate authorization boundary. Any failure
        // after start follows the exact-held stop path rather than returning
        // early and dropping the handles.
        let opening = async {
            target
                .recheck()
                .await
                .map_err(|_| SupervisorError::ContainerMismatch)?;
            lock.verify_containerd_validation_spec(
                lease,
                intent,
                created.id(),
                created.target(),
                created.created.validation_spec,
            )
            .map_err(|_| SupervisorError::Lock)?;
            if !held.validation_memory_before_release() || output.is_finished() {
                return Err(SupervisorError::OutputInvalid);
            }
            held.recheck_running(uid, &created.created.id, intent, limits)
                .map_err(|_| SupervisorError::CgroupMismatch)?;
            let live_until = authorization.verify_live(intent).await?;
            held.recheck_running(uid, &created.created.id, intent, limits)
                .map_err(|_| SupervisorError::CgroupMismatch)?;
            let init = plan.init_binary().to_owned();
            let init_sha3 = self.init_sha3;
            let pinned_init =
                tokio::task::spawn_blocking(move || verify_binary_hold(&init, uid, init_sha3))
                    .await
                    .map_err(|_| SupervisorError::ContainerMismatch)?
                    .map_err(|_| SupervisorError::ContainerMismatch)?;
            held.verify_validation_security(
                uid,
                uid,
                target.validation_reference_pids(),
                &pinned_init,
            )
            .map_err(|_| SupervisorError::ContainerMismatch)?;
            if !held.validation_memory_before_release() {
                return Err(SupervisorError::OutputInvalid);
            }
            if output.is_finished()
                || authorization.cancellation.cancelled()
                || tokio::time::Instant::now() >= live_until
            {
                return Err(SupervisorError::Cancelled);
            }
            // Write synchronously after the final authorization check; no
            // queued spawn-blocking work can open it after cancellation.
            release_synthetic_gate(plan.gate(), gate_file).map_err(|_| SupervisorError::Io)?;
            Ok::<_, SupervisorError>(live_until)
        }
        .await;
        let released = opening.is_ok();
        let mut joined = false;
        let mut cli_result = None;
        let mut execution_error = opening.err();
        if let Ok(mut live_until) = opening {
            loop {
                if authorization.cancellation.cancelled() {
                    execution_error = Some(SupervisorError::Cancelled);
                    break;
                }
                if tokio::time::Instant::now() >= live_until {
                    execution_error = Some(SupervisorError::TimedOut);
                    break;
                }
                tokio::select! {
                    result = &mut output => {
                        joined = true;
                        cli_result = result.ok();
                        break;
                    }
                    _ = tokio::time::sleep_until(live_until.min(tokio::time::Instant::now()+Duration::from_secs(1))) => {
                        match tokio::time::timeout_at(live_until, authorization.verify_live(intent)).await {
                            Ok(Ok(next)) => live_until = next,
                            Ok(Err(error)) => { execution_error = Some(error); break; },
                            Err(_) => { execution_error = Some(SupervisorError::LeaseUnavailable); break; },
                        }
                    }
                }
            }
        }
        // The attached CLI is never stop proof. Even a successful CLI exit
        // can race task termination. On interruption use only an exact held
        // namespace-init signal; a failed signal is not stop evidence.
        // A failed/unknown attached CLI does not establish task exit. Also
        // refuse a successful-looking CLI that has returned while init runs.
        let mut stop_required = execution_error.is_some()
            || !matches!(
                cli_result.as_ref(),
                Some(Ok(_)) | Some(Err(ReadTransportError::CommandFailed))
            );
        if !stop_required {
            match self
                .read
                .observe_container(target, created.id(), &intent, plan.image())
                .await
            {
                Ok(ContainerdTaskObservation::StoppedReported { .. }) => {}
                _ => {
                    stop_required = true;
                }
            }
        }
        if stop_required {
            execution_error.get_or_insert(SupervisorError::OutputInvalid);
            // Avoid a prefix-based task kill and the ctr CNI cleanup path.
            // The locked operation record plus original held namespace PID
            // fd independently identify the exact live process.
            if target.recheck().await.is_ok()
                && let Some(spec) = created.created.validation_spec
            {
                let _ =
                    lock.request_containerd_validation_stop(lease, &held, created.target(), spec);
            }
        }
        // Wait for positive stop and held cgroup evidence, never retry a
        // start or a signal. Proof writer independently repeats observation.
        tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                if self
                    .read
                    .observe_stopped_task(
                        target,
                        &self.ctr_binary,
                        self.ctr_sha3,
                        &intent,
                        &created.created.id,
                        plan.image(),
                    )
                    .await
                    .is_ok()
                    && held.verify_empty_after_reap().is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| SupervisorError::ContainerMismatch)?;
        if !joined {
            match tokio::time::timeout(Duration::from_secs(10), &mut output).await {
                Ok(result) => cli_result = result.ok(),
                Err(_) => {
                    // The bounded CLI task owns its child cleanup. Do not
                    // abort it and then claim the operation fully resolved.
                    // Preserve the durable intent/gate for reconciliation.
                    return Err(SupervisorError::TimedOut);
                }
            }
        }
        let NativeStoppedWorker {
            proof,
            exit_status,
            validation_memory,
        } = self
            .prove_stop_and_remove_metadata(
                creation_plan,
                &created.created,
                &held,
                target,
                lock,
                lease,
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        // Only after a positive stop and exact metadata reconciliation.
        lock.resolve_intent(proof)
            .map_err(|_| SupervisorError::Lock)?;
        let gate = plan.gate().to_owned();
        let cid = plan.cidfile().to_owned();
        let id = created.created.id;
        let gate_identity = created.created.gate_identity;
        tokio::task::spawn_blocking(move || {
            cleanup_owned_synthetic_files(
                &gate,
                &cid,
                gate_identity,
                &id,
                uid,
                if released { b"1" } else { b"" },
            )
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
        .map_err(|_| SupervisorError::Io)?;
        if let Some(error) = execution_error {
            return Err(error);
        }
        let verdict =
            native_validation_exit_verdict(exit_status, cli_result.as_ref(), validation_memory)?;
        authorization.verify_live(intent).await?;
        Ok(verdict)
    }

    /// Credential-free parent apply. A valid receipt and independent clean
    /// stop are both required; output cannot be treated as Cargo validation.
    pub(crate) async fn start_and_finish_patch_apply(
        &self,
        plan: &crate::containerd_patch_apply_recipe::NativePatchApplyRecipe<'_>,
        created: NativePatchApplyCreated,
        authorization: &NativePatchApplyAuthorization<'_>,
    ) -> Result<Vec<u8>, crate::supervisor::SupervisorError> {
        use crate::supervisor::SupervisorError;
        let intent = plan.intent();
        if created
            .created
            .validation_spec
            .map(|spec| (spec.purpose, spec.receipt_digest))
            != Some((
                crate::supervisor_lock::NativeDataPurpose::PatchApply,
                authorization.binding_digest,
            ))
            || plan.patch_digest() != authorization.scope.job.digest()
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let spec = created
            .created
            .validation_spec
            .ok_or(SupervisorError::InvalidConfiguration)?;
        if native_patch_apply_binding(
            authorization.scope,
            intent,
            &created.created.recipe_fingerprint,
            &spec.template_digest,
        )? != authorization.binding_digest
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let target = authorization.scope.target;
        let lock = authorization.scope.lock;
        let lease = authorization.scope.lease;
        let context = || NativeSyntheticRunContext {
            target,
            lock,
            lease,
            isolation: &created.isolation,
            expected_spec: &created.expected_spec,
        };
        let creation_plan = CreationPlan::PatchApply(plan);
        let uid = self.read.recipe.host_uid();
        authorization.verify_live(intent).await?;
        let gate_file = self
            .check_start_preconditions(creation_plan, None, &created.created, context())
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        authorization.verify_live(intent).await?;
        let cli_budget = authorization
            .scope
            .deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .saturating_add(Duration::from_secs(60));
        let NativeHeldStart {
            mut output,
            running: _,
            held,
            limits,
        } = self
            .start_and_hold(
                creation_plan,
                &created.created,
                context(),
                cli_budget,
                NativeStartAuthorization::PatchApply(authorization),
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;

        // Gate release is a separate authorization boundary. Any failure
        // after start follows the exact-held stop path rather than returning
        // early and dropping the handles.
        let opening = async {
            target
                .recheck()
                .await
                .map_err(|_| SupervisorError::ContainerMismatch)?;
            lock.verify_containerd_validation_spec(
                lease,
                intent,
                created.created.id(),
                created.created.target(),
                created.created.validation_spec,
            )
            .map_err(|_| SupervisorError::Lock)?;
            if !held.validation_memory_before_release() || output.is_finished() {
                return Err(SupervisorError::OutputInvalid);
            }
            held.recheck_running(uid, &created.created.id, intent, limits)
                .map_err(|_| SupervisorError::CgroupMismatch)?;
            let live_until = authorization.verify_live(intent).await?;
            held.recheck_running(uid, &created.created.id, intent, limits)
                .map_err(|_| SupervisorError::CgroupMismatch)?;
            plan.verify_inputs()
                .map_err(|_| SupervisorError::ContainerMismatch)?;
            let init = plan.init_binary().to_owned();
            let init_sha3 = self.init_sha3;
            let pinned_init =
                tokio::task::spawn_blocking(move || verify_binary_hold(&init, uid, init_sha3))
                    .await
                    .map_err(|_| SupervisorError::ContainerMismatch)?
                    .map_err(|_| SupervisorError::ContainerMismatch)?;
            held.verify_patch_apply_security(
                uid,
                created.host_gid,
                target.validation_reference_pids(),
                &pinned_init,
            )
            .map_err(|_| SupervisorError::ContainerMismatch)?;
            if !held.validation_memory_before_release() {
                return Err(SupervisorError::OutputInvalid);
            }
            if output.is_finished()
                || authorization.scope.cancellation.cancelled()
                || tokio::time::Instant::now() >= live_until
            {
                return Err(SupervisorError::Cancelled);
            }
            // Write synchronously after the final authorization check; no
            // queued spawn-blocking work can open it after cancellation.
            release_synthetic_gate(plan.gate(), gate_file).map_err(|_| SupervisorError::Io)?;
            Ok::<_, SupervisorError>(live_until)
        }
        .await;
        let released = opening.is_ok();
        let mut joined = false;
        let mut cli_result = None;
        let mut execution_error = opening.err();
        if let Ok(mut live_until) = opening {
            loop {
                if authorization.scope.cancellation.cancelled() {
                    execution_error = Some(SupervisorError::Cancelled);
                    break;
                }
                if tokio::time::Instant::now() >= live_until {
                    execution_error = Some(SupervisorError::TimedOut);
                    break;
                }
                tokio::select! {
                    result = &mut output => {
                        joined = true;
                        cli_result = result.ok();
                        break;
                    }
                    _ = tokio::time::sleep_until(live_until.min(tokio::time::Instant::now()+Duration::from_secs(1))) => {
                        match tokio::time::timeout_at(live_until, authorization.verify_live(intent)).await {
                            Ok(Ok(next)) => live_until = next,
                            Ok(Err(error)) => { execution_error = Some(error); break; },
                            Err(_) => { execution_error = Some(SupervisorError::LeaseUnavailable); break; },
                        }
                    }
                }
            }
        }
        // The attached CLI is never stop proof. Even a successful CLI exit
        // can race task termination. On interruption use only an exact held
        // namespace-init signal; a failed signal is not stop evidence.
        // A failed/unknown attached CLI does not establish task exit. Also
        // refuse a successful-looking CLI that has returned while init runs.
        let mut stop_required = execution_error.is_some()
            || !matches!(
                cli_result.as_ref(),
                Some(Ok(_)) | Some(Err(ReadTransportError::CommandFailed))
            );
        if !stop_required {
            match self
                .read
                .observe_container(target, created.created.id(), &intent, plan.image())
                .await
            {
                Ok(ContainerdTaskObservation::StoppedReported { .. }) => {}
                _ => {
                    stop_required = true;
                }
            }
        }
        if stop_required {
            execution_error.get_or_insert(SupervisorError::OutputInvalid);
            // Avoid a prefix-based task kill and the ctr CNI cleanup path.
            // The locked operation record plus original held namespace PID
            // fd independently identify the exact live process.
            if target.recheck().await.is_ok()
                && let Some(spec) = created.created.validation_spec
            {
                let _ = lock.request_containerd_validation_stop(
                    lease,
                    &held,
                    created.created.target(),
                    spec,
                );
            }
        }
        // Wait for positive stop and held cgroup evidence, never retry a
        // start or a signal. Proof writer independently repeats observation.
        tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                if self
                    .read
                    .observe_stopped_task(
                        target,
                        &self.ctr_binary,
                        self.ctr_sha3,
                        &intent,
                        &created.created.id,
                        plan.image(),
                    )
                    .await
                    .is_ok()
                    && held.verify_empty_after_reap().is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| SupervisorError::ContainerMismatch)?;
        if !joined {
            match tokio::time::timeout(Duration::from_secs(10), &mut output).await {
                Ok(result) => cli_result = result.ok(),
                Err(_) => {
                    // The bounded CLI task owns its child cleanup. Do not
                    // abort it and then claim the operation fully resolved.
                    // Preserve the durable intent/gate for reconciliation.
                    return Err(SupervisorError::TimedOut);
                }
            }
        }
        let NativeStoppedWorker {
            proof,
            exit_status,
            validation_memory,
        } = self
            .prove_stop_and_remove_metadata(
                creation_plan,
                &created.created,
                &held,
                target,
                lock,
                lease,
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        // Only after a positive stop and exact metadata reconciliation.
        lock.resolve_intent(proof)
            .map_err(|_| SupervisorError::Lock)?;
        let gate = plan.gate().to_owned();
        let cid = plan.cidfile().to_owned();
        let id = created.created.id;
        let gate_identity = created.created.gate_identity;
        tokio::task::spawn_blocking(move || {
            cleanup_owned_synthetic_files(
                &gate,
                &cid,
                gate_identity,
                &id,
                uid,
                if released { b"1" } else { b"" },
            )
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
        .map_err(|_| SupervisorError::Io)?;
        if let Some(error) = execution_error {
            return Err(error);
        }
        let bytes = native_patch_apply_output(exit_status, cli_result, validation_memory)?;
        authorization
            .scope
            .job
            .verify_receipt(&bytes)
            .map_err(|_| SupervisorError::OutputInvalid)?;
        plan.verify_inputs()
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        authorization.verify_live(intent).await?;
        Ok(bytes)
    }

    /// Own the one native Review lifecycle and return only bounded provider
    /// bytes after independent container stop, joined gateway stop and cleanup.
    /// Output still requires the existing provider-frame validator.
    pub(crate) async fn start_and_finish_review(
        &self,
        plan: &crate::containerd_review_recipe::NativeReviewRecipe,
        created: NativeReviewCreated,
        run: NativeReviewRunContext<'_>,
    ) -> Result<Vec<u8>, crate::supervisor::SupervisorError> {
        use crate::{
            containerd_worker_peer::{NativePeerContext, NativePreconnectPeerPin},
            containerd_worker_socket::{NativeExchangeRequest, NativePinnedExchangeError},
            supervisor::SupervisorError,
        };
        let NativeReviewRunContext {
            authorization,
            route,
            gateway,
            mut listener,
            input,
        } = run;
        let intent = plan.intent();
        let target = authorization.scope.target;
        let lock = authorization.scope.lock;
        let lease = authorization.scope.lease;
        let uid = self.read.recipe.host_uid();
        let binding = native_read_request_binding(
            plan.role(),
            intent,
            &authorization.scope.pending.request_hash,
            &created.created.recipe_fingerprint,
            input,
        )
        .map_err(|_| SupervisorError::InvalidConfiguration)?;
        if plan.role() != authorization.scope.role
            || created.spec.role != plan.role()
            || created.created.review_spec != Some(created.spec)
            || binding != created.spec.request_binding_digest
            || binding != authorization.request_binding_digest
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let context = || NativeSyntheticRunContext {
            target,
            lock,
            lease,
            isolation: &created.isolation,
            expected_spec: &created.expected_spec,
        };
        let creation_plan = CreationPlan::Review {
            plan,
            route,
            gateway: gateway.identity(),
        };
        let verify_live = || async {
            gateway
                .verify_live()
                .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
            authorization
                .verify_live(intent)
                .await
                .map_err(|_| SupervisorError::LeaseUnavailable)
        };
        verify_live().await?;
        let gate_file = self
            .check_start_preconditions(creation_plan, Some(&listener), &created.created, context())
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        verify_live().await?;
        let budget = authorization
            .scope
            .deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .saturating_add(Duration::from_secs(60));
        let NativeHeldStart {
            mut output,
            running,
            held,
            limits,
        } = self
            .start_and_hold(
                creation_plan,
                &created.created,
                context(),
                budget,
                NativeStartAuthorization::Review(authorization),
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        // After acquiring the original held init, all errors go through the
        // independent stop path. An error is never a successful Review.
        let opening = async {
            let peer = NativePeerContext {
                init_pid: running,
                pid_namespace: held.pid_namespace_identity(),
                host_uid: uid,
                host_gid: created.host_gid,
                binding: held.binding().clone(),
                limits,
                wrapper_executable_sha3: plan.worker_executable_sha3(),
            };
            let pin = tokio::task::spawn_blocking(move || {
                NativePreconnectPeerPin::capture_before_gate(peer)
            })
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?
            .map_err(|_| SupervisorError::ContainerMismatch)?;
            listener
                .listen_pinned(&pin)
                .map_err(|_| SupervisorError::ContainerMismatch)?;
            target
                .recheck()
                .await
                .map_err(|_| SupervisorError::ContainerMismatch)?;
            lock.verify_worker_containerd_target(lease, created.target())
                .map_err(|_| SupervisorError::Lock)?;
            self.verify_created_stage_spec(creation_plan, &created.created, &context())
                .map_err(|_| SupervisorError::Lock)?;
            if lock.observe_containerd_start_phase(lease, intent, created.id(), created.target())
                != Ok(crate::supervisor_lock::ContainerdStartPhase::MayHaveBeenSent)
            {
                return Err(SupervisorError::Lock);
            }
            plan.verify_bound_endpoints(route, &listener, gateway.identity())
                .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
            held.recheck_running(uid, &created.created.id, intent, limits)
                .map_err(|_| SupervisorError::CgroupMismatch)?;
            let until = verify_live().await?;
            held.recheck_running(uid, &created.created.id, intent, limits)
                .map_err(|_| SupervisorError::CgroupMismatch)?;
            let init = plan.init_binary().to_owned();
            let init_sha3 = self.init_sha3;
            let pinned_init =
                tokio::task::spawn_blocking(move || verify_binary_hold(&init, uid, init_sha3))
                    .await
                    .map_err(|_| SupervisorError::ContainerMismatch)?
                    .map_err(|_| SupervisorError::ContainerMismatch)?;
            held.verify_review_security(
                uid,
                created.host_gid,
                target.validation_reference_pids(),
                plan.role(),
                &pinned_init,
            )
            .map_err(|_| SupervisorError::ContainerMismatch)?;
            if !held.validation_memory_before_release()
                || output.is_finished()
                || authorization.scope.cancellation.cancelled()
                || tokio::time::Instant::now() >= until
            {
                return Err(SupervisorError::OutputInvalid);
            }
            release_synthetic_gate(plan.gate(), gate_file).map_err(|_| SupervisorError::Io)?;
            Ok::<_, SupervisorError>((pin, until))
        }
        .await;
        let released = opening.is_ok();
        let mut error = None;
        let mut response = None;
        let mut joined = false;
        let mut cli = None;
        if let Ok((pin, mut until)) = opening {
            let timeout = authorization
                .scope
                .deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .min(Duration::from_secs(20 * 60));
            {
                let exchange = listener.exchange_pinned_with_authorization(
                    &pin,
                    NativeExchangeRequest {
                        binding,
                        input,
                        input_limit: 128 * 1024,
                        output_limit: plan.role().output_limit(),
                        deadline: timeout,
                        cancellation: authorization.scope.cancellation.clone(),
                    },
                    || async {
                        target
                            .recheck()
                            .await
                            .map_err(|_| NativePinnedExchangeError::Authorization)?;
                        let until = verify_live()
                            .await
                            .map_err(|_| NativePinnedExchangeError::Authorization)?;
                        held.recheck_running(uid, &created.created.id, intent, limits)
                            .map_err(|_| NativePinnedExchangeError::Authorization)?;
                        Ok(until)
                    },
                );
                tokio::pin!(exchange);
                loop {
                    if authorization.scope.cancellation.cancelled()
                        || tokio::time::Instant::now() >= until
                    {
                        error = Some(SupervisorError::Cancelled);
                        break;
                    }
                    tokio::select! {
                        result = &mut exchange => {
                            match result {
                                Ok(value) => response = Some(value),
                                Err(_) => error = Some(SupervisorError::OutputInvalid),
                            }
                            break;
                        }
                        _ = tokio::time::sleep_until(until.min(tokio::time::Instant::now()+Duration::from_secs(1))) => {
                            match tokio::time::timeout_at(until, verify_live()).await {
                                Ok(Ok(next)) => until = next,
                                _ => { error = Some(SupervisorError::LeaseUnavailable); break; }
                            }
                        }
                    }
                }
            }
            if response
                .as_ref()
                .is_some_and(|value| !native_read_response_valid(value))
            {
                error = Some(SupervisorError::OutputInvalid);
            }
            if error.is_none() {
                loop {
                    if authorization.scope.cancellation.cancelled()
                        || tokio::time::Instant::now() >= until
                    {
                        error = Some(SupervisorError::Cancelled);
                        break;
                    }
                    tokio::select! {
                        result = &mut output => {
                            joined = true; cli = result.ok(); break;
                        }
                        _ = tokio::time::sleep_until(until.min(tokio::time::Instant::now()+Duration::from_secs(1))) => {
                            match tokio::time::timeout_at(until, verify_live()).await {
                                Ok(Ok(next)) => until = next,
                                _ => { error = Some(SupervisorError::LeaseUnavailable); break; }
                            }
                        }
                    }
                }
            }
        } else {
            error = opening.err();
        }
        let mut stop_required =
            error.is_some() || !matches!(cli.as_ref(), Some(Ok(bytes)) if bytes.is_empty());
        if !stop_required {
            stop_required = !matches!(
                self.read
                    .observe_container(target, created.id(), &intent, plan.image())
                    .await,
                Ok(ContainerdTaskObservation::StoppedReported { .. })
            );
        }
        if stop_required {
            error.get_or_insert(SupervisorError::OutputInvalid);
            if target.recheck().await.is_ok() {
                let _ = lock.request_containerd_review_stop(
                    lease,
                    &held,
                    created.target(),
                    created.spec,
                );
            }
        }
        tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                if self
                    .read
                    .observe_stopped_task(
                        target,
                        &self.ctr_binary,
                        self.ctr_sha3,
                        &intent,
                        &created.created.id,
                        plan.image(),
                    )
                    .await
                    .is_ok()
                    && held.verify_empty_after_reap().is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| SupervisorError::ContainerMismatch)?;
        if !joined {
            cli = tokio::time::timeout(Duration::from_secs(10), &mut output)
                .await
                .map_err(|_| SupervisorError::TimedOut)?
                .ok();
        }
        let NativeStoppedWorker {
            proof,
            exit_status,
            validation_memory,
        } = self
            .prove_stop_and_remove_metadata(
                creation_plan,
                &created.created,
                &held,
                target,
                lock,
                lease,
            )
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        // Container stop alone is not enough. The gateway proof must also be
        // joined, tied to this operation, and durably recorded.
        let gateway_proof = gateway
            .stop()
            .await
            .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
        let normal = gateway_proof.normal_shutdown();
        lock.record_gateway_stopped(lease, &gateway_proof)
            .map_err(|_| SupervisorError::Lock)?;
        if normal {
            lock.verify_gateway_normal_shutdown(lease, intent)
                .map_err(|_| SupervisorError::Lock)?;
        }
        lock.resolve_intent(proof)
            .map_err(|_| SupervisorError::Lock)?;
        listener.remove().map_err(|_| SupervisorError::Io)?;
        cleanup_owned_synthetic_files(
            plan.gate(),
            plan.cidfile(),
            created.created.gate_identity,
            &created.created.id,
            uid,
            if released { b"1" } else { b"" },
        )
        .map_err(|_| SupervisorError::Io)?;
        if let Some(error) = error {
            return Err(error);
        }
        native_read_exit_verdict(exit_status, cli.as_ref(), validation_memory, normal)?;
        authorization
            .verify_live(intent)
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        response
            .filter(native_read_response_valid)
            .map(|value| value.stdout)
            .ok_or(SupervisorError::OutputInvalid)
    }

    async fn start_and_finish_qualification(
        &self,
        plan: QualificationPlan<'_>,
        mut listener: Option<NativeWorkerListener>,
        created: SyntheticCreated,
        context: NativeSyntheticRunContext<'_>,
    ) -> Result<(), SyntheticRunError> {
        use crate::containerd_worker_peer::{NativePeerContext, NativePreconnectPeerPin};
        use crate::containerd_worker_socket::NativeExchangeRequest;
        let synthetic = plan.base();
        let NativeSyntheticRunContext {
            target,
            lock,
            lease,
            isolation,
            expected_spec,
        } = context;
        let intent = synthetic.intent();
        if isolation != &plan.isolation() {
            return Err(SyntheticRunError::InvalidRecipe);
        }
        let uid = self.read.recipe.host_uid();
        let gate_file = self
            .check_start_preconditions(
                CreationPlan::Qualification(plan),
                listener.as_ref(),
                &created,
                NativeSyntheticRunContext {
                    target,
                    lock,
                    lease,
                    isolation,
                    expected_spec,
                },
            )
            .await?;
        let NativeHeldStart {
            output,
            running,
            held,
            limits,
        } = self
            .start_and_hold(
                CreationPlan::Qualification(plan),
                &created,
                NativeSyntheticRunContext {
                    target,
                    lock,
                    lease,
                    isolation,
                    expected_spec,
                },
                Duration::from_secs(150),
                NativeStartAuthorization::Qualification,
            )
            .await?;
        let binding = held.binding().clone();
        // Channel fixture only: independently identify the direct fixed
        // wrapper before releasing the guest gate, then enable listening.
        // No connection could have queued before the wrapper pidfd pin.
        let peer_pin = match (plan, listener.as_mut()) {
            (QualificationPlan::Plain(_), None) => None,
            (QualificationPlan::Channel(channel), Some(socket)) => {
                let peer_context = NativePeerContext {
                    init_pid: running,
                    pid_namespace: held.pid_namespace_identity(),
                    host_uid: uid,
                    host_gid: uid, // the qualified synthetic profile binds these equal
                    binding: binding.clone(),
                    limits,
                    wrapper_executable_sha3: *channel.fixture_sha3(),
                };
                let pin = tokio::task::spawn_blocking(move || {
                    NativePreconnectPeerPin::capture_before_gate(peer_context)
                })
                .await
                .map_err(|_| SyntheticRunError::UnresolvedStart)?
                .map_err(|_| SyntheticRunError::UnresolvedStart)?;
                socket
                    .listen_pinned(&pin)
                    .map_err(|_| SyntheticRunError::UnresolvedStart)?;
                // Recheck original init, exact cgroup and target once more
                // directly before releasing the authorised gate.
                held.recheck_running(uid, &created.id, intent, limits)
                    .map_err(|_| SyntheticRunError::UnresolvedStart)?;
                target
                    .recheck()
                    .await
                    .map_err(|_| SyntheticRunError::UnresolvedStart)?;
                lock.verify_worker_containerd_target(lease, created.target)
                    .map_err(|_| SyntheticRunError::DurableState)?;
                if lock.observe_containerd_start_phase(
                    lease,
                    intent,
                    created.id.as_str(),
                    created.target,
                ) != Ok(crate::supervisor_lock::ContainerdStartPhase::MayHaveBeenSent)
                {
                    return Err(SyntheticRunError::DurableState);
                }
                if plan
                    .fingerprint(&self.read.recipe, Some(socket))
                    .map_err(|_| SyntheticRunError::InvalidRecipe)?
                    != created.recipe_fingerprint
                {
                    return Err(SyntheticRunError::UnresolvedStart);
                }
                Some(pin)
            }
            _ => return Err(SyntheticRunError::InvalidRecipe),
        };
        if output.is_finished() {
            return Err(SyntheticRunError::UnresolvedStart);
        }
        let gate_path = synthetic.gate().to_owned();
        let gate_identity =
            tokio::task::spawn_blocking(move || release_synthetic_gate(&gate_path, gate_file))
                .await
                .map_err(|_| SyntheticRunError::UnresolvedStart)??;
        let channel_matches = match (listener.as_mut(), peer_pin.as_ref()) {
            (None, None) => None,
            (Some(socket), Some(pin)) => {
                let mut hash = Sha3_256::new();
                hash.update(b"mipsorcu:synthetic-channel-exchange:v1:");
                hash.update(intent.operation_id.as_bytes());
                hash.update(created.recipe_fingerprint);
                let result = socket
                    .exchange_pinned(
                        pin,
                        NativeExchangeRequest {
                            binding: hash.finalize().into(),
                            input: crate::containerd_synthetic_recipe::CHANNEL_FIXED_INPUT,
                            input_limit: 4096,
                            output_limit: 4096,
                            deadline: Duration::from_secs(20),
                            cancellation: crate::agent::Cancellation::default(),
                        },
                    )
                    .await;
                Some(result.is_ok_and(|output| {
                    output.exit_code == 0
                        && output.stdout == crate::containerd_synthetic_recipe::CHANNEL_FIXED_INPUT
                        && output.stderr == crate::containerd_synthetic_recipe::CHANNEL_FIXED_STDERR
                }))
            }
            _ => return Err(SyntheticRunError::UnresolvedStart),
        };
        let result = output
            .await
            .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        let NativeStoppedWorker {
            proof,
            exit_status,
            validation_memory,
        } = self
            .prove_stop_and_remove_metadata(
                CreationPlan::Qualification(plan),
                &created,
                &held,
                target,
                lock,
                lease,
            )
            .await?;
        lock.resolve_intent(proof)
            .map_err(|_| SyntheticRunError::DurableState)?;
        let gate_path = synthetic.gate().to_owned();
        let cid_path = synthetic.cidfile().to_owned();
        let final_id = created.id;
        tokio::task::spawn_blocking(move || {
            cleanup_synthetic_files(&gate_path, &cid_path, gate_identity, &final_id, uid)
        })
        .await
        .map_err(|_| SyntheticRunError::UnresolvedStop)??;
        if let Some(socket) = listener {
            socket
                .remove()
                .map_err(|_| SyntheticRunError::UnresolvedStop)?;
        }
        let output_ok = match channel_matches {
            Some(matches) => matches && result.is_ok(),
            None => result.as_deref() == Ok(b"mipsorcu-containerd-synthetic-ok\n".as_slice()),
        };
        if validation_memory.is_some() || exit_status != 0 || !output_ok {
            return Err(SyntheticRunError::SyntheticOutputMismatch);
        }
        Ok(())
    }
}

/// Pure exit predicates, called only after independent stop proof,
/// reconciliation and error checks. They do not prove stop, verify receipts,
/// validate provider frames or authorize execution.
fn native_patch_apply_output(
    exit_status: u32,
    cli_result: Option<Result<Vec<u8>, ReadTransportError>>,
    memory: Option<crate::containerd_cgroup::NativeMemoryOutcome>,
) -> Result<Vec<u8>, crate::supervisor::SupervisorError> {
    use crate::supervisor::SupervisorError;
    if exit_status != 0 || memory != Some(crate::containerd_cgroup::NativeMemoryOutcome::Clean) {
        return Err(SupervisorError::OutputInvalid);
    }
    cli_result
        .and_then(Result::ok)
        .ok_or(SupervisorError::OutputInvalid)
}

fn native_read_exit_verdict(
    exit_status: u32,
    cli_result: Option<&Result<Vec<u8>, ReadTransportError>>,
    memory: Option<crate::containerd_cgroup::NativeMemoryOutcome>,
    gateway_normal: bool,
) -> Result<(), crate::supervisor::SupervisorError> {
    if !gateway_normal
        || exit_status != 0
        || memory != Some(crate::containerd_cgroup::NativeMemoryOutcome::Clean)
        || !matches!(cli_result, Some(Ok(bytes)) if bytes.is_empty())
    {
        return Err(crate::supervisor::SupervisorError::OutputInvalid);
    }
    Ok(())
}

/// Response shape alone is never a task-stop or provider-frame proof.
fn native_read_response_valid(value: &crate::containerd_channel::NativeWorkerResponse) -> bool {
    value.exit_code == 0 && value.stderr.is_empty() && !value.stdout.is_empty()
}

/// The exact status is from the independently stopped task, not the CLI.
/// nerdctl start --attach collapses nonzero exits into CommandFailed; this
/// only corroborates failure, not a particular exit code. Clean memory
/// evidence must cover the full lifetime. No output from a cancelled or
/// unresolved execution reaches this classifier.
fn native_validation_exit_verdict(
    exit_status: u32,
    cli_result: Option<&Result<Vec<u8>, ReadTransportError>>,
    memory: Option<crate::containerd_cgroup::NativeMemoryOutcome>,
) -> Result<crate::supervisor::CandidateCompileStatus, crate::supervisor::SupervisorError> {
    use crate::supervisor::SupervisorError;
    if memory != Some(crate::containerd_cgroup::NativeMemoryOutcome::Clean) {
        return Err(SupervisorError::OutputInvalid);
    }
    match (exit_status, cli_result) {
        (0, Some(Ok(bytes))) if bytes.is_empty() => {}
        (101, Some(Err(ReadTransportError::CommandFailed))) => {}
        _ => return Err(SupervisorError::OutputInvalid),
    }
    crate::supervisor::compile_exit_status(
        i32::try_from(exit_status).map_err(|_| SupervisorError::OutputInvalid)?,
    )
}

fn open_synthetic_gate(
    path: &Path,
    uid: u32,
    expected: SyntheticGateIdentity,
) -> Result<File, SyntheticRunError> {
    let invalid = SyntheticRunError::InvalidRecipe;
    let before = fs::symlink_metadata(path).map_err(|_| invalid)?;
    if !before.is_file()
        || before.uid() != uid
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || before.len() != 0
        || SyntheticGateIdentity::from_metadata(&before) != expected
    {
        return Err(invalid);
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|_| invalid)?;
    let opened = file.metadata().map_err(|_| invalid)?;
    if snapshot(&before) != snapshot(&opened) {
        return Err(invalid);
    }
    Ok(file)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SyntheticGateIdentity {
    device: u64,
    inode: u64,
    uid: u32,
}

impl SyntheticGateIdentity {
    fn from_metadata(meta: &Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            uid: meta.uid(),
        }
    }
}

fn release_synthetic_gate(
    path: &Path,
    mut file: File,
) -> Result<SyntheticGateIdentity, SyntheticRunError> {
    use std::io::Write;
    let invalid = SyntheticRunError::UnresolvedStart;
    let before = file.metadata().map_err(|_| invalid)?;
    let path_meta = fs::symlink_metadata(path).map_err(|_| invalid)?;
    if !before.is_file()
        || before.len() != 0
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || snapshot(&before) != snapshot(&path_meta)
    {
        return Err(invalid);
    }
    file.write_all(b"1")
        .and_then(|()| file.sync_all())
        .map_err(|_| invalid)?;
    Ok(SyntheticGateIdentity {
        device: before.dev(),
        inode: before.ino(),
        uid: before.uid(),
    })
}

fn cleanup_synthetic_files(
    gate: &Path,
    cid: &Path,
    identity: SyntheticGateIdentity,
    id: &NativeContainerId,
    uid: u32,
) -> Result<(), SyntheticRunError> {
    cleanup_owned_synthetic_files(gate, cid, identity, id, uid, b"1")
}

fn cleanup_owned_synthetic_files(
    gate: &Path,
    cid: &Path,
    identity: SyntheticGateIdentity,
    id: &NativeContainerId,
    uid: u32,
    expected_gate: &[u8],
) -> Result<(), SyntheticRunError> {
    let invalid = SyntheticRunError::UnresolvedStop;
    let meta = fs::symlink_metadata(gate).map_err(|_| invalid)?;
    if !meta.is_file()
        || meta.dev() != identity.device
        || meta.ino() != identity.inode
        || meta.uid() != identity.uid
        || meta.nlink() != 1
        || meta.len() != expected_gate.len() as u64
        || fs::read(gate).map_err(|_| invalid)? != expected_gate
    {
        return Err(invalid);
    }
    // nerdctl may already have removed its CID file. Delete only the exact
    // synthetic ID file if still present, never recursively delete a state root.
    match fs::symlink_metadata(cid) {
        Ok(_) => {
            if read_native_cidfile(cid, uid).map_err(|_| invalid)? != *id {
                return Err(invalid);
            }
            fs::remove_file(cid).map_err(|_| invalid)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(invalid),
    }
    fs::remove_file(gate).map_err(|_| invalid)?;
    File::open(gate.parent().ok_or(invalid)?)
        .and_then(|file| file.sync_all())
        .map_err(|_| invalid)
}

#[cfg(test)]
mod synthetic_file_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn containerd_validation_subject_separates_completed_candidate_from_pending_published() {
        use crate::{
            domain::State,
            engine::{Stage, operation_key, unpublished_candidate_validation_key},
            postgres::{Lease, LocalCandidateHint, PendingWorkerOperation},
        };
        let task = uuid::Uuid::new_v4();
        let lease = Lease {
            task_id: task,
            owner: "fixture".into(),
            fencing_token: 9,
        };
        for state in [State::Implementing, State::Repairing] {
            let attempt = if state == State::Implementing { 0 } else { 2 };
            let implement = operation_key(task, attempt, state, Stage::Implement);
            let validate = unpublished_candidate_validation_key(task, attempt, state);
            let hint = LocalCandidateHint {
                operation_key: implement,
                task_id: task,
                attempt,
                original_fencing_token: 9,
                request_hash: [1; 32],
                base_sha: "a".repeat(40),
                parent_sha: "b".repeat(40),
                candidate_sha: "c".repeat(40),
                result_digest: [2; 32],
                model_tokens: 1,
            };
            let intent = SupervisorIntent {
                task_id: task,
                operation_id: validate,
                attempt,
                fencing_token: 9,
            };
            let subject = NativeValidationSubject::Candidate { state, hint: &hint };
            assert!(subject.matches_intent(&lease, intent));
            assert!(!subject.matches_intent(
                &lease,
                SupervisorIntent {
                    operation_id: implement,
                    ..intent
                }
            ));
            assert!(!subject.matches_intent(
                &lease,
                SupervisorIntent {
                    fencing_token: 10,
                    ..intent
                }
            ));
            let old_hint = LocalCandidateHint {
                original_fencing_token: 8,
                ..hint.clone()
            };
            assert!(
                !NativeValidationSubject::Candidate {
                    state,
                    hint: &old_hint
                }
                .matches_intent(&lease, intent)
            );
            let published = PendingWorkerOperation {
                operation_id: validate,
                stage: Stage::Validate,
                request_hash: [1; 32],
                task_state: state,
                attempt,
                issue_number: 1,
                base_sha: hint.base_sha.clone(),
                head_sha: Some(hint.parent_sha.clone()),
            };
            assert!(!NativeValidationSubject::Published(&published).matches_intent(&lease, intent));
        }
    }

    #[test]
    fn containerd_validation_verdict_rejects_oom_timeout_and_cli_disagreement() {
        use crate::containerd_cgroup::NativeMemoryOutcome;
        use crate::supervisor::CandidateCompileStatus;
        let clean = Some(NativeMemoryOutcome::Clean);
        let success = Ok(Vec::new());
        let failed = Err(ReadTransportError::CommandFailed);
        assert_eq!(
            native_validation_exit_verdict(0, Some(&success), clean),
            Ok(CandidateCompileStatus::Passed)
        );
        assert_eq!(
            native_validation_exit_verdict(101, Some(&failed), clean),
            Ok(CandidateCompileStatus::CargoFailed)
        );
        for memory in [
            None,
            Some(NativeMemoryOutcome::Unknown),
            Some(NativeMemoryOutcome::EventObserved),
        ] {
            assert!(native_validation_exit_verdict(0, Some(&success), memory).is_err());
            assert!(native_validation_exit_verdict(101, Some(&failed), memory).is_err());
        }
        assert!(native_validation_exit_verdict(0, None, clean).is_err());
        assert!(native_validation_exit_verdict(0, Some(&failed), clean).is_err());
        assert!(native_validation_exit_verdict(101, Some(&success), clean).is_err());
        for status in [1, 125, 137, 255, u32::MAX] {
            assert!(native_validation_exit_verdict(status, Some(&failed), clean).is_err());
            assert!(native_validation_exit_verdict(status, Some(&success), clean).is_err());
        }
        assert!(native_validation_exit_verdict(0, Some(&Ok(vec![1])), clean).is_err());
        assert!(
            native_validation_exit_verdict(101, Some(&Err(ReadTransportError::Deadline)), clean)
                .is_err()
        );
    }

    #[test]
    fn native_apply_and_read_exit_verdicts_require_exact_success() {
        use crate::containerd_cgroup::NativeMemoryOutcome;
        use crate::supervisor::SupervisorError;
        let success = Ok(vec![]);
        let output = Ok(vec![1]);
        let failure = Err(ReadTransportError::CommandFailed);
        let timeout = Err(ReadTransportError::Deadline);
        let disconnected = Err(ReadTransportError::ReadFailed);
        for status in [0, 1, 101, 125, 137, 255, u32::MAX] {
            for memory in [
                None,
                Some(NativeMemoryOutcome::Clean),
                Some(NativeMemoryOutcome::Unknown),
                Some(NativeMemoryOutcome::EventObserved),
            ] {
                for cli in [
                    None,
                    Some(&success),
                    Some(&output),
                    Some(&failure),
                    Some(&timeout),
                    Some(&disconnected),
                ] {
                    let stopped_clean = status == 0 && memory == Some(NativeMemoryOutcome::Clean);
                    let expected_apply = match cli {
                        Some(Ok(bytes)) if stopped_clean => Ok(bytes.clone()),
                        _ => Err(SupervisorError::OutputInvalid),
                    };
                    assert_eq!(
                        native_patch_apply_output(status, cli.cloned(), memory),
                        expected_apply
                    );
                    for gateway_normal in [false, true] {
                        assert_eq!(
                            native_read_exit_verdict(status, cli, memory, gateway_normal),
                            if stopped_clean
                                && gateway_normal
                                && matches!(cli, Some(Ok(bytes)) if bytes.is_empty())
                            {
                                Ok(())
                            } else {
                                Err(SupervisorError::OutputInvalid)
                            }
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn native_read_response_rejects_unknown_exit_and_incomplete_or_error_output() {
        for exit_code in [0, 1, 101, 125, 137, 255] {
            for stdout in [vec![], vec![1]] {
                for stderr in [vec![], vec![1]] {
                    let expected = exit_code == 0 && !stdout.is_empty() && stderr.is_empty();
                    assert_eq!(
                        native_read_response_valid(
                            &crate::containerd_channel::NativeWorkerResponse {
                                exit_code,
                                stdout: stdout.clone(),
                                stderr,
                            }
                        ),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn containerd_synthetic_gate_and_cid_cleanup_are_exact() {
        let root = std::env::temp_dir().join(format!("mipsorcu-gate-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = crate::supervisor_lock::current_uid().unwrap();
        let gate = root.join("gate");
        let cid = root.join("cid");
        fs::write(&gate, b"").unwrap();
        fs::set_permissions(&gate, fs::Permissions::from_mode(0o600)).unwrap();
        let identity = SyntheticGateIdentity::from_metadata(&fs::metadata(&gate).unwrap());
        let file = open_synthetic_gate(&gate, uid, identity).unwrap();
        let wrong = NativeContainerId::from_cidfile_bytes("b".repeat(64).as_bytes()).unwrap();
        let id = NativeContainerId::from_cidfile_bytes("a".repeat(64).as_bytes()).unwrap();
        fs::write(&cid, id.as_str()).unwrap();
        fs::set_permissions(&cid, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_native_cidfile(&cid, uid).unwrap(), id);
        let link = root.join("link");
        symlink(&cid, &link).unwrap();
        assert!(read_native_cidfile(&link, uid).is_err());
        assert!(cleanup_synthetic_files(&gate, &cid, identity, &id, uid).is_err());
        let released = release_synthetic_gate(&gate, file).unwrap();
        assert!(cleanup_synthetic_files(&gate, &cid, released, &wrong, uid).is_err());
        assert!(gate.exists() && cid.exists());
        cleanup_synthetic_files(&gate, &cid, released, &id, uid).unwrap();
        assert!(!gate.exists() && !cid.exists());
        fs::remove_dir_all(root).unwrap();
    }
}

// Explicitly invoked qualification in an operator-provided isolated
// environment. This is not part of normal CI and never runs a model or a
// candidate. The manifest must point to a new private work directory and
// an image already imported into the dedicated test namespace.
#[cfg(test)]
mod actual_native_qualification {
    use super::*;
    use crate::{
        containerd_preflight::{ContainerdDaemonIdentity, ContainerdScope},
        containerd_synthetic_recipe::NativeSyntheticRecipe,
        postgres::Lease,
        supervisor_lock::{SupervisorIntent, acquire},
    };
    use serde::Deserialize;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    use std::path::PathBuf;
    use uuid::Uuid;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Manifest {
        root: PathBuf,
        host_uid: u32,
        deployment: Uuid,
        daemon_uuid: Uuid,
        daemon_pid: u32,
        daemon_pid_namespace_inode: u64,
        snapshotter: String,
        nerdctl: PathBuf,
        nerdctl_sha3: [u8; 32],
        ctr: PathBuf,
        ctr_sha3: [u8; 32],
        init_binary: PathBuf,
        init_sha3: [u8; 32],
        image: String,
        startup: Option<StartupManifest>,
        channel: Option<ChannelManifest>,
        validation_seccomp: Option<PathBuf>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StartupManifest {
        template: PathBuf,
        template_sha3: [u8; 32],
        host_gid: u32,
        host_gateway: std::net::Ipv4Addr,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ChannelManifest {
        fixture_sha3: [u8; 32],
        socket_parent: PathBuf,
    }

    #[tokio::test]
    #[ignore = "requires explicit operator authorization and an isolated rootless containerd namespace"]
    async fn containerd_native_reference_metadata_only() {
        qualification(false, false).await;
    }

    #[tokio::test]
    #[ignore = "requires explicit operator authorization, independently pinned template and qualified rootless containerd"]
    async fn containerd_native_fixed_synthetic_start_stop() {
        qualification(true, false).await;
    }

    #[tokio::test]
    #[ignore = "requires separate explicit operator authorization for fixed guest binary plus private channel; no real model or candidate"]
    async fn containerd_native_channel_fixed_synthetic_start_stop() {
        qualification(true, true).await;
    }

    /// The operator has approved one dedicated metadata-only qualification
    /// of the actual fixed ARM64 validation image. It can neither send a
    /// start marker nor write a validation receipt. No candidate data enters.
    #[tokio::test]
    #[ignore = "explicit isolated metadata-only validation qualification; never starts"]
    async fn containerd_native_validation_metadata_only() {
        use crate::{
            containerd_oci_contract::PinnedValidationOciTemplate,
            containerd_validation_recipe::{NativeValidationRecipe, NativeValidationSeccomp},
            source_snapshot::synthetic_snapshot,
            supervisor::CandidateCheckProfile,
        };
        use std::io::Write;
        const IMAGE: &str = "docker.io/library/mipsorcu-validation@sha256:a123b9f3a4f58600ae1c6bd9abc39453e488ffd46c925be4532ba34b05b15c2d";
        const TEMPLATE_SHA3: &str =
            "ea87edd069aea0706cf189f497e89b00950a8643e061587925c558504fb77861";
        const SECCOMP_SHA3: &str =
            "75e1c9fe6036a92a6307f0549da6e0fb41a85595b1389fbd6707a483293dd257";
        assert_eq!(std::env::consts::ARCH, "aarch64");
        let manifest_path = std::env::var_os("MIPSORCU_NATIVE_QUALIFICATION_MANIFEST")
            .expect("explicit validation metadata-only manifest required");
        let mut bytes = Vec::new();
        File::open(manifest_path)
            .expect("manifest")
            .take(16385)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 16384);
        let manifest: Manifest = serde_json::from_slice(&bytes).expect("metadata manifest schema");
        assert_eq!(manifest.image, IMAGE);
        assert!(manifest.channel.is_none());
        let startup = manifest
            .startup
            .as_ref()
            .expect("independent template required");
        assert_eq!(
            startup
                .template_sha3
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            TEMPLATE_SHA3
        );
        let seccomp_path = manifest
            .validation_seccomp
            .clone()
            .expect("pinned seccomp path");
        validate_ancestors(&startup.template, manifest.host_uid).expect("private template");
        let meta = fs::symlink_metadata(&startup.template).expect("template metadata");
        assert!(
            meta.is_file()
                && meta.uid() == manifest.host_uid
                && meta.mode() & 0o7777 == 0o600
                && meta.nlink() == 1
        );
        let file = File::open(&startup.template).unwrap();
        assert_eq!(snapshot(&meta), snapshot(&file.metadata().unwrap()));
        let mut template_bytes = Vec::new();
        file.take(131073).read_to_end(&mut template_bytes).unwrap();
        assert!(template_bytes.len() <= 131072);
        assert_eq!(
            snapshot(&meta),
            snapshot(&fs::symlink_metadata(&startup.template).unwrap())
        );
        let template = PinnedValidationOciTemplate::parse(
            &template_bytes,
            startup.template_sha3,
            IMAGE,
            CandidateCheckProfile::RustChecks,
        )
        .expect("independent template static pin");
        let seccomp_digest = template.seccomp_digest("arm64").expect("reviewed seccomp");
        assert_eq!(
            seccomp_digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            SECCOMP_SHA3
        );
        let seccomp = NativeValidationSeccomp {
            path: seccomp_path,
            digest: seccomp_digest,
        };
        verify_validation_seccomp_file(&seccomp, manifest.host_uid)
            .expect("independently pinned seccomp file");

        assert!(!manifest.root.exists(), "qualification root must be new");
        let parent = manifest.root.parent().unwrap();
        let parent_meta = fs::symlink_metadata(parent).unwrap();
        assert!(parent.is_absolute() && parent_meta.is_dir());
        assert_eq!(parent_meta.uid(), manifest.host_uid);
        assert_eq!(parent_meta.mode() & 0o022, 0);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&manifest.root)
            .expect("new private root");
        validate_ancestors(&manifest.root, manifest.host_uid).unwrap();
        let work = manifest.root.join("work");
        let journal = manifest.root.join("journal");
        let source_path = manifest.root.join("fixed-source");
        for dir in [
            &work,
            &journal,
            &source_path,
            &source_path.join("src"),
            &work.join("home"),
            &work.join("config"),
            &work.join("data"),
            &work.join("nerdctl-data"),
        ] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        fn write_new(path: &Path, bytes: &[u8]) {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .expect("new private evidence file");
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
        }
        write_new(&work.join("nerdctl.toml"), b"");
        write_new(&source_path.join("Cargo.toml"), b"[package]\nname = \"mipsorcu-fixed-metadata-fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n");
        write_new(
            &source_path.join("src/lib.rs"),
            b"pub fn fixed_fixture() -> u32 { 42 }\n",
        );
        let scope = ContainerdScope::new(
            manifest.deployment,
            ContainerdDaemonIdentity {
                uuid: manifest.daemon_uuid,
                pid: manifest.daemon_pid,
                pid_namespace_inode: manifest.daemon_pid_namespace_inode,
            },
            &manifest.snapshotter,
        )
        .unwrap();
        let target = ObservedLocalContainerdTarget::observe(scope.clone(), manifest.host_uid)
            .await
            .expect("independent rootless target");
        let recipe =
            NerdctlReadRecipe::new(manifest.nerdctl, work, manifest.host_uid, scope).unwrap();
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let source = synthetic_snapshot(source_path, intent.task_id, &"a".repeat(40))
            .expect("fixed synthetic snapshot only");
        let plan = NativeValidationRecipe::new(
            &recipe,
            intent,
            IMAGE,
            "aarch64",
            manifest.init_binary,
            seccomp,
            &source,
            &journal,
            CandidateCheckProfile::RustChecks,
        )
        .expect("fixed validation recipe");
        let placeholder = NativeContainerId::from_cidfile_bytes(&[b'a'; 64]).unwrap();
        template
            .render(
                &recipe,
                &plan,
                &placeholder,
                startup.host_gid,
                startup.host_gateway,
            )
            .expect("independent template render before create");
        let lock = acquire(&journal).unwrap();
        let lease = Lease {
            task_id: intent.task_id,
            owner: "native-validation-metadata-qualification".into(),
            fencing_token: 1,
        };
        lock.bind_worker_lease(&lease).unwrap();
        write_new(plan.gate(), b"");
        let transport = NativeSyntheticCreateTransport::new(
            NerdctlReadTransport::new(recipe, manifest.nerdctl_sha3),
            manifest.ctr,
            manifest.ctr_sha3,
            manifest.init_sha3,
        );
        // This test deliberately does not use create_validation_metadata_once,
        // persist a validation spec/receipt, or obtain a start-user token.
        let created = transport
            .create_metadata_once(
                &target,
                CreationPlan::Validation(&plan),
                None,
                &lock,
                &lease,
                NativeCreateAuthorization::Uncredentialed,
            )
            .await
            .expect("one metadata create only, no start");
        let inspection = async {
            let (expected, policy) = template
                .render(
                    &transport.read.recipe,
                    &plan,
                    &created.id,
                    startup.host_gid,
                    startup.host_gateway,
                )
                .expect("independent exact-ID render");
            write_new(
                &manifest.root.join("expected-oci.json"),
                &expected.qualification_evidence_bytes(),
            );
            let args = transport
                .read
                .recipe
                .inspect_args(created.id.as_str())
                .map_err(|_| ReadTransportError::InvalidConfiguration)?;
            let json = transport.read.invoke_fixed_nerdctl(&target, args).await?;
            transport
                .read
                .recipe
                .scope()
                .check_native_container_identity(created.id.as_str(), &intent, IMAGE, &json)
                .map_err(ReadTransportError::Observation)?;
            let spec = extract_synthetic_spec(&json).map_err(ReadTransportError::OciContract)?;
            // Private evidence only; never choose a template from this observation.
            write_new(&manifest.root.join("observed-oci.json"), &spec);
            transport
                .read
                .recipe
                .scope()
                .check_native_oci_isolation(created.id.as_str(), &intent, IMAGE, &policy, &json)
                .map_err(ReadTransportError::Observation)?;
            expected
                .check_native_inspect(&json)
                .map_err(ReadTransportError::OciContract)
        }
        .await;

        // Always try exact unstarted cleanup, even when the independent
        // comparison fails. No start API is called and no stop receipt issued.
        assert_eq!(created.intent, plan.intent());
        assert_eq!(created.target, target.fingerprint());
        assert_eq!(
            Some(created.recipe_fingerprint),
            plan.fingerprint(&transport.read.recipe).ok()
        );
        assert!(created.validation_spec.is_none());
        assert_eq!(
            lock.observe_containerd_start_phase(
                &lease,
                intent,
                created.id.as_str(),
                created.target
            ),
            Ok(crate::supervisor_lock::ContainerdStartPhase::NotRecorded)
        );
        open_synthetic_gate(plan.gate(), manifest.host_uid, created.gate_identity)
            .expect("gate still closed");
        assert_eq!(
            read_native_cidfile(plan.cidfile(), manifest.host_uid).unwrap(),
            created.id
        );
        transport
            .read
            .check_validation_cleanup_identity(&target, &plan, &created.id)
            .await
            .expect("exact metadata deletion identity");
        assert_eq!(
            transport
                .read
                .reconcile_uncertain_create(
                    &target,
                    &transport.ctr_binary,
                    transport.ctr_sha3,
                    &intent,
                    Some(&created.id)
                )
                .await
                .unwrap(),
            NativeCreateObservation::BoundCandidateReported {
                id: created.id.clone(),
                task_reported: false
            }
        );
        lock.mark_containerd_discard_unstarted(&lease, intent, created.id.as_str(), created.target)
            .expect("durable discard excludes start");
        let mut args = transport.read.recipe.common_args();
        args.extend(["rm".into(), "--".into(), created.id.as_str().into()]);
        transport
            .read
            .invoke_fixed_nerdctl(&target, args)
            .await
            .expect("exact non-force metadata deletion");
        assert_eq!(
            transport
                .read
                .reconcile_uncertain_create(
                    &target,
                    &transport.ctr_binary,
                    transport.ctr_sha3,
                    &intent,
                    Some(&created.id)
                )
                .await
                .unwrap(),
            NativeCreateObservation::CidWithoutMatchingMetadata
        );
        cleanup_owned_synthetic_files(
            plan.gate(),
            plan.cidfile(),
            created.gate_identity,
            &created.id,
            manifest.host_uid,
            b"",
        )
        .expect("exact closed gate and cid cleanup");
        println!(
            "validation metadata-only cleanup verified; no task started, no stop or validation receipt"
        );
        inspection.expect("independent native OCI exact contract");
        println!("validation native OCI metadata matches independently pinned complete spec");
    }

    async fn qualification(allow_start: bool, allow_channel: bool) {
        let manifest_path = std::env::var_os("MIPSORCU_NATIVE_QUALIFICATION_MANIFEST")
            .expect("explicit synthetic manifest required");
        let mut bytes = Vec::new();
        File::open(manifest_path)
            .expect("manifest")
            .take(16385)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 16384);
        let manifest: Manifest = serde_json::from_slice(&bytes).expect("synthetic manifest schema");
        assert_eq!(
            allow_start,
            manifest.startup.is_some(),
            "explicit phase selection"
        );
        assert_eq!(
            allow_channel,
            manifest.channel.is_some(),
            "explicit channel trial selection"
        );
        assert!(!allow_channel || allow_start);
        assert!(
            manifest.validation_seccomp.is_none(),
            "separate validation metadata-only test"
        );

        // Load and pin the independently approved template before any
        // container exists. Neither native inspection nor candidate input
        // can supply these bytes or their expected digest.
        let startup = manifest.startup.as_ref().map(|start| {
            validate_ancestors(&start.template, manifest.host_uid).expect("private template path");
            let meta = fs::symlink_metadata(&start.template).expect("template metadata");
            assert!(
                meta.is_file()
                    && meta.uid() == manifest.host_uid
                    && meta.mode() & 0o7777 == 0o600
                    && meta.nlink() == 1
            );
            let mut bytes = Vec::new();
            let file = File::open(&start.template).expect("approved template");
            assert_eq!(snapshot(&meta), snapshot(&file.metadata().unwrap()));
            file.take(131073).read_to_end(&mut bytes).unwrap();
            assert!(bytes.len() <= 131072);
            assert_eq!(
                snapshot(&meta),
                snapshot(&fs::symlink_metadata(&start.template).unwrap())
            );
            let template = crate::containerd_oci_contract::PinnedSyntheticOciTemplate::parse(
                &bytes,
                start.template_sha3,
            )
            .expect("independently pinned template");
            assert_eq!(template.digest(), &start.template_sha3);
            (template, start.host_gid, start.host_gateway)
        });
        let architecture = std::env::consts::ARCH;
        assert!(matches!(architecture, "x86_64" | "aarch64"));
        assert!(!manifest.root.exists(), "qualification root must be new");
        let parent = manifest.root.parent().unwrap();
        assert!(parent.is_absolute());
        // Check the existing parent without changing it.
        let parent_meta = fs::symlink_metadata(parent).unwrap();
        assert!(parent_meta.is_dir());
        assert_eq!(parent_meta.uid(), manifest.host_uid);
        assert_eq!(parent_meta.mode() & 0o022, 0);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&manifest.root)
            .expect("fresh root");
        validate_ancestors(&manifest.root, manifest.host_uid).unwrap();
        let work = manifest.root.join("work");
        let journal = manifest.root.join("journal");
        for dir in [
            &work,
            &journal,
            &work.join("home"),
            &work.join("config"),
            &work.join("data"),
            &work.join("nerdctl-data"),
        ] {
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(work.join("nerdctl.toml"))
            .unwrap()
            .sync_all()
            .unwrap();
        let scope = ContainerdScope::new(
            manifest.deployment,
            ContainerdDaemonIdentity {
                uuid: manifest.daemon_uuid,
                pid: manifest.daemon_pid,
                pid_namespace_inode: manifest.daemon_pid_namespace_inode,
            },
            &manifest.snapshotter,
        )
        .unwrap();
        let target = ObservedLocalContainerdTarget::observe(scope.clone(), manifest.host_uid)
            .await
            .expect("rootless target");
        let recipe =
            NerdctlReadRecipe::new(manifest.nerdctl, work, manifest.host_uid, scope).unwrap();
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let synthetic = NativeSyntheticRecipe::new(
            &recipe,
            intent,
            &manifest.image,
            manifest.init_binary,
            architecture,
        )
        .expect("fixed synthetic recipe");
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(synthetic.gate())
            .unwrap()
            .sync_all()
            .unwrap();
        let lock = acquire(&journal).unwrap();
        let lease = Lease {
            task_id: intent.task_id,
            owner: "native-qualification".into(),
            fencing_token: 1,
        };
        // This isolated local lease is test-only; no production Engine lease
        // or GitHub/project authority is created.
        lock.bind_worker_lease(&lease).unwrap();
        let transport = NativeSyntheticCreateTransport::new(
            NerdctlReadTransport::new(recipe, manifest.nerdctl_sha3),
            manifest.ctr,
            manifest.ctr_sha3,
            manifest.init_sha3,
        );
        if let Some(channel) = manifest.channel {
            // The wrapper binary is this exact trusted test executable, not a
            // candidate binary or operator-supplied arbitrary command.
            let fixture = std::env::current_exe().expect("current fixture executable");
            assert_eq!(fixture.canonicalize().expect("fixture path"), fixture);
            verify_binary(&fixture, manifest.host_uid, channel.fixture_sha3)
                .expect("fixed fixture digest");
            let listener = NativeWorkerListener::bind(&channel.socket_parent, intent.operation_id)
                .expect("new operator-owned socket, bound but not listening");
            listener
                .verify_bound_only()
                .expect("no pre-pin connections");
            let plan = NativeSyntheticChannelPlan::new(
                synthetic,
                fixture,
                channel.fixture_sha3,
                listener.path().to_owned(),
            )
            .expect("fixed channel qualification plan");
            let (template, host_gid, host_gateway) = startup.expect("independent pinned template");
            let created = transport
                .create_channel_once(&target, &plan, &listener, &lock, &lease)
                .await
                .expect("channel fixture metadata create; no task started");
            let expected = match template.render_channel_plan(
                &transport.read.recipe,
                &plan,
                &created.id,
                host_gid,
                host_gateway,
            ) {
                Ok(spec) => spec,
                Err(error) => {
                    transport
                        .discard_channel_unstarted(&target, &plan, listener, created, &lock, &lease)
                        .await
                        .expect("exact unstarted channel cleanup");
                    panic!("independent channel spec render failed: {error:?}");
                }
            };
            let isolation = plan.isolation_policy();
            let result = transport
                .read
                .check_full_oci_contract(
                    &target,
                    created.id.as_str(),
                    &intent,
                    plan.base().image(),
                    &isolation,
                    &expected,
                )
                .await;
            if let Err(error) = result {
                transport
                    .discard_channel_unstarted(&target, &plan, listener, created, &lock, &lease)
                    .await
                    .expect("exact unstarted channel cleanup");
                panic!("independent channel OCI contract mismatch: {error:?}");
            }
            transport
                .start_and_finish_channel_synthetic(
                    &plan,
                    listener,
                    created,
                    NativeSyntheticRunContext {
                        target: &target,
                        lock: &lock,
                        lease: &lease,
                        isolation: &isolation,
                        expected_spec: &expected,
                    },
                )
                .await
                .expect("fixed native channel fixture and independent stop");
            println!(
                "native fixed channel qualification complete; exact frame and independent stop verified"
            );
            return;
        }
        let created = transport
            .create_once(&target, &synthetic, &lock, &lease)
            .await
            .expect("synthetic metadata create; no task started");
        if let Some((template, host_gid, host_gateway)) = startup {
            // Render after create using *only* the independently reconciled
            // immutable ID and recipe fields. Render failure cannot start
            // the test and must not leave a known unstarted object behind.
            let expected = template.render(
                &transport.read.recipe,
                &synthetic,
                &created.id,
                host_gid,
                host_gateway,
            );
            let expected = match expected {
                Ok(spec) => spec,
                Err(error) => {
                    transport
                        .discard_unstarted_reference(&target, &synthetic, created, &lock, &lease)
                        .await
                        .expect("cleanup after template render failure");
                    panic!("independently pinned template rendering failed: {error:?}");
                }
            };
            let isolation = synthetic.isolation_policy();
            // Validate the complete spec independently before sending start.
            // A failing comparison still has an exact unstarted object.
            let gate = transport
                .read
                .check_full_oci_contract(
                    &target,
                    created.id.as_str(),
                    &intent,
                    synthetic.image(),
                    &isolation,
                    &expected,
                )
                .await;
            if let Err(error) = gate {
                transport
                    .discard_unstarted_reference(&target, &synthetic, created, &lock, &lease)
                    .await
                    .expect("cleanup after OCI comparison failure");
                panic!("independent OCI contract mismatch: {error:?}");
            }
            // The start routine rechecks all conditions before setting the
            // durable one-use marker. After this call errors are ambiguous
            // unless independently resolved; never retry or force-remove.
            transport
                .start_and_finish_synthetic(
                    &synthetic,
                    created,
                    NativeSyntheticRunContext {
                        target: &target,
                        lock: &lock,
                        lease: &lease,
                        isolation: &isolation,
                        expected_spec: &expected,
                    },
                )
                .await
                .expect("fixed synthetic start and independent stop");
            println!(
                "native fixed synthetic qualification complete; independent start/stop and cleanup verified"
            );
            return;
        }
        let inspection = transport
            .inspect_created_synthetic_spec(&target, &synthetic, &created, &lock, &lease)
            .await;
        // Always try the exact metadata-only discard. Never start a task in
        // this qualification or delete unresolved unknown objects.
        let cleanup = transport
            .discard_unstarted_reference(&target, &synthetic, created, &lock, &lease)
            .await;
        let spec = inspection.expect("fixed synthetic reference inspection");
        cleanup.expect("exact metadata-only cleanup");
        let path = manifest.root.join("reference-oci.json");
        let mut output = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        use std::io::Write;
        output.write_all(&spec).unwrap();
        output.sync_all().unwrap();
        println!(
            "synthetic metadata-only qualification complete; no task started; local evidence retained"
        );
    }
}

#[cfg(test)]
#[path = "containerd_cli_transport/closed_gate_probe.rs"]
mod closed_gate_probe;

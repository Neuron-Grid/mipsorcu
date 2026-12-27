//! Operator-pinned local Engine layout. This checks paths and identity only;
//! it cannot authorize a lease, credentials, a daemon, a gateway or a model.

use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    inference_egress::private_parent,
    native_runtime_pins::{
        DirectoryIdentity, NativeRuntimePins, absolute_clean, ancestry_overlap,
        directory_groups_disjoint, observe_directory_ancestry, overlap,
        protected_files_outside_directory_roots,
    },
    native_task_pins::NativeTaskPins,
    policy::PolicyBundle,
    provider_task_input::{decode_disclosure_hash, read_private_operator_file},
};

const MAX_LAYOUT_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeExecutionLayoutError {
    InvalidPin,
    InvalidDirectory,
}

impl std::fmt::Display for NativeExecutionLayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPin => "native execution layout pin is invalid",
            Self::InvalidDirectory => "native execution layout directory boundary is invalid",
        })
    }
}

impl std::error::Error for NativeExecutionLayoutError {}

/// Every root must be operator-owned, private, canonical and distinct.
/// Implement's durable staging and its later independent candidate check
/// intentionally use the same state root; there is no separately configurable
/// staging directory that could point at an unrelated receipt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeExecutionRoots {
    pub repository: PathBuf,
    pub operation_root: PathBuf,
    pub workspace_root: PathBuf,
    pub state_directory: PathBuf,
    pub evidence_workspace_root: PathBuf,
    pub commit_base_snapshot_parent: PathBuf,
    pub commit_candidate_snapshot_parent: PathBuf,
    pub candidate_parent_snapshot_directory: PathBuf,
    pub candidate_snapshot_directory: PathBuf,
    pub candidate_validation_workspace: PathBuf,
    pub published_snapshot_directory: PathBuf,
    pub published_validation_workspace: PathBuf,
}

impl NativeExecutionRoots {
    fn all(&self) -> [&Path; 12] {
        [
            &self.repository,
            &self.operation_root,
            &self.workspace_root,
            &self.state_directory,
            &self.evidence_workspace_root,
            &self.commit_base_snapshot_parent,
            &self.commit_candidate_snapshot_parent,
            &self.candidate_parent_snapshot_directory,
            &self.candidate_snapshot_directory,
            &self.candidate_validation_workspace,
            &self.published_snapshot_directory,
            &self.published_validation_workspace,
        ]
    }

    pub fn candidate_staging_directory(&self) -> &Path {
        &self.state_directory
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    task_id: Uuid,
    configuration_fingerprint: String,
    runtime_pin_sha3: String,
    task_pin_sha3: String,
    owner: String,
    lease_ttl_seconds: u64,
    roots: NativeExecutionRoots,
}

pub struct NativeExecutionLayout {
    digest: [u8; 32],
    path: PathBuf,
    manifest: Manifest,
    identities: Vec<DirectoryIdentity>,
}

impl NativeExecutionLayout {
    pub fn load_operator_file(
        path: &Path,
        expected: [u8; 32],
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_pins: &NativeTaskPins,
        task_id: Uuid,
    ) -> Result<Self, NativeExecutionLayoutError> {
        use NativeExecutionLayoutError::{InvalidDirectory, InvalidPin};
        let bytes = read_private_operator_file(path).map_err(|_| InvalidPin)?;
        if bytes.is_empty()
            || bytes.len() > MAX_LAYOUT_BYTES
            || <[u8; 32]>::from(Sha3_256::digest(&bytes)) != expected
        {
            return Err(InvalidPin);
        }
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| InvalidPin)?;
        if manifest.version != 1
            || task_id.is_nil()
            || manifest.task_id != task_id
            || decode_disclosure_hash(&manifest.configuration_fingerprint)
                .map_err(|_| InvalidPin)?
                != bundle.operator_configuration_fingerprint()
            || decode_disclosure_hash(&manifest.runtime_pin_sha3).map_err(|_| InvalidPin)?
                != *runtime.digest()
            || decode_disclosure_hash(&manifest.task_pin_sha3).map_err(|_| InvalidPin)?
                != *task_pins.digest()
            || manifest.owner.is_empty()
            || manifest.owner.len() > 64
            || !manifest
                .owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            || !(10..=300).contains(&manifest.lease_ttl_seconds)
        {
            return Err(InvalidPin);
        }
        let identities = root_identities(&manifest.roots, path)?;
        task_pins
            .verify_execution_layout(runtime, bundle, task_id, &identities, path)
            .map_err(|_| InvalidDirectory)?;
        if root_identities(&manifest.roots, path)? != identities {
            return Err(InvalidDirectory);
        }
        Ok(Self {
            digest: expected,
            path: path.to_path_buf(),
            manifest,
            identities,
        })
    }

    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    pub fn roots(&self) -> &NativeExecutionRoots {
        &self.manifest.roots
    }

    pub fn owner(&self) -> &str {
        &self.manifest.owner
    }

    pub fn lease_ttl(&self) -> Duration {
        Duration::from_secs(self.manifest.lease_ttl_seconds)
    }

    /// Additional operator documents are not part of the candidate or
    /// inference disclosure. Confirm their file identities and mount
    /// boundaries before and after separately pinned record loading.
    pub(crate) fn verify_additional_operator_files(
        &self,
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_pins: &NativeTaskPins,
        task_id: Uuid,
        files: &[&Path],
    ) -> Result<(), NativeExecutionLayoutError> {
        use NativeExecutionLayoutError::InvalidDirectory;
        self.verify_live_local_boundaries(bundle, runtime, task_pins, task_id)?;
        if files.iter().any(|file| overlap(file, &self.path)) {
            return Err(InvalidDirectory);
        }
        task_pins
            .verify_additional_operator_files(runtime, bundle, task_id, &self.identities, files)
            .map_err(|_| InvalidDirectory)?;
        if root_identities(&self.manifest.roots, &self.path)? != self.identities {
            return Err(InvalidDirectory);
        }
        Ok(())
    }

    /// Derive the local Engine adapter inputs from independently pinned
    /// runtime/task/layout configurations, without opening a lock, DB
    /// connection, gateway, repository or provider. It grants no permission
    /// to execute. The caller still needs actual runtime qualification.
    pub fn prepare_connected_inputs(
        &self,
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_pins: &NativeTaskPins,
        task_id: Uuid,
    ) -> Result<NativeLayoutInputs, NativeExecutionLayoutError> {
        self.verify_live_local_boundaries(bundle, runtime, task_pins, task_id)?;
        let (validation_image, limits) = runtime
            .execution_config_pins()
            .map_err(|_| NativeExecutionLayoutError::InvalidPin)?;
        let config = build_config_inputs(
            self.roots(),
            self.owner(),
            self.lease_ttl(),
            bundle.task_policy().max_runtime,
            validation_image,
            limits,
        )?;
        self.verify_live_local_boundaries(bundle, runtime, task_pins, task_id)?;
        Ok(config)
    }

    /// Assemble the three independently pinned halves of local execution
    /// configuration. This performs only bounded local target/image
    /// observations; it does not create a lease, lock, gateway, DB connection,
    /// GitHub adapter, credential route, or any worker. In particular a
    /// successfully prepared value is not runtime-qualification evidence.
    pub async fn prepare_full_native(
        &self,
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_pins: NativeTaskPins,
        task_id: Uuid,
    ) -> Result<PreparedNativeExecutionInputs, NativeExecutionLayoutError> {
        self.prepare_full_native_with_operator_files(bundle, runtime, task_pins, task_id, &[], None)
            .await
    }

    /// Additional independently pinned operator files remain outside all
    /// runtime/route roots and are checked from the actual child/daemon path
    /// views as well. This is read-only observation, not authority.
    pub(crate) async fn prepare_full_native_with_operator_files(
        &self,
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_pins: NativeTaskPins,
        task_id: Uuid,
        additional_files: &[&Path],
        qualification: Option<&crate::native_qualification_record::StaticQualificationRecord>,
    ) -> Result<PreparedNativeExecutionInputs, NativeExecutionLayoutError> {
        use NativeExecutionLayoutError::InvalidDirectory;
        if !additional_files.is_empty() {
            self.verify_additional_operator_files(
                bundle,
                runtime,
                &task_pins,
                task_id,
                additional_files,
            )?;
        }
        let runtime_directories = runtime
            .directory_identities()
            .map_err(|_| InvalidDirectory)?;
        let task_pin_digest = *task_pins.digest();
        let layout = self.prepare_connected_inputs(bundle, runtime, &task_pins, task_id)?;
        task_pins
            .verify_host_runtime_boundary(runtime, bundle, task_id)
            .map_err(|_| InvalidDirectory)?;
        let runtimes = runtime
            .prepare_runtime_set_with_qualification_claims(qualification)
            .await
            .map_err(|_| InvalidDirectory)?;
        let target = runtimes.plan.target().fingerprint();
        if target.bytes() != runtime.pinned_target_fingerprint()
            || runtimes.review.target().fingerprint() != target
            || runtimes.inference.target().fingerprint() != target
            || runtimes.apply.target().fingerprint() != target
            || runtimes.validation.target().fingerprint() != target
        {
            return Err(InvalidDirectory);
        }
        if runtime
            .directory_identities()
            .map_err(|_| InvalidDirectory)?
            != runtime_directories
        {
            return Err(InvalidDirectory);
        }
        self.verify_live_local_boundaries(bundle, runtime, &task_pins, task_id)?;
        task_pins
            .verify_host_runtime_boundary(runtime, bundle, task_id)
            .map_err(|_| InvalidDirectory)?;
        let mut path_view = task_pins
            .operator_path_view_inputs()
            .map_err(|_| InvalidDirectory)?;
        path_view.extend(runtime_directories.iter().map(|(path, _)| path.clone()));
        path_view.extend(self.identities.iter().map(|(path, _)| path.clone()));
        path_view.extend(
            runtime
                .pinned_file_paths()
                .into_iter()
                .map(Path::to_path_buf),
        );
        path_view.push(self.path.clone());
        path_view.extend(additional_files.iter().map(|path| path.to_path_buf()));
        // The prepared runtimes already bind the independently pinned
        // target; read only the operator path metadata through that target's
        // actual child and daemon roots. Do not trust host-only path views.
        runtimes
            .plan
            .target()
            .verify_operator_path_view(&path_view)
            .await
            .map_err(|_| InvalidDirectory)?;
        self.verify_live_local_boundaries(bundle, runtime, &task_pins, task_id)?;
        task_pins
            .verify_host_runtime_boundary(runtime, bundle, task_id)
            .map_err(|_| InvalidDirectory)?;
        if !additional_files.is_empty() {
            self.verify_additional_operator_files(
                bundle,
                runtime,
                &task_pins,
                task_id,
                additional_files,
            )?;
        }
        let routes = task_pins
            .into_connected_inputs(runtime, bundle, task_id)
            .map_err(|_| InvalidDirectory)?;
        let policy = bundle.task_policy();
        Ok(PreparedNativeExecutionInputs {
            binding: PreparedNativeBinding {
                task_id,
                configuration_fingerprint: bundle.operator_configuration_fingerprint(),
                runtime_pin_digest: *runtime.digest(),
                task_pin_digest,
                layout_pin_digest: *self.digest(),
                target_fingerprint: *target.bytes(),
                owner: self.owner().to_owned(),
                lease_ttl: self.lease_ttl(),
                max_attempts: policy.max_attempts,
                max_runtime: policy.max_runtime,
                max_model_tokens: policy.max_model_tokens,
            },
            layout,
            runtimes,
            routes,
        })
    }

    /// Recheck before and after any separately approved live host preflight.
    /// No daemon call is made here. Runtime work and socket directories must
    /// exist now; lexical comparison alone cannot exclude bind-mount aliases.
    pub fn verify_live_local_boundaries(
        &self,
        bundle: &PolicyBundle,
        runtime: &NativeRuntimePins,
        task_pins: &NativeTaskPins,
        task_id: Uuid,
    ) -> Result<(), NativeExecutionLayoutError> {
        use NativeExecutionLayoutError::{InvalidDirectory, InvalidPin};
        if self.manifest.task_id != task_id
            || decode_disclosure_hash(&self.manifest.runtime_pin_sha3).map_err(|_| InvalidPin)?
                != *runtime.digest()
            || decode_disclosure_hash(&self.manifest.task_pin_sha3).map_err(|_| InvalidPin)?
                != *task_pins.digest()
            || decode_disclosure_hash(&self.manifest.configuration_fingerprint)
                .map_err(|_| InvalidPin)?
                != bundle.operator_configuration_fingerprint()
        {
            return Err(InvalidPin);
        }
        let runtime_roots = runtime
            .directory_identities()
            .map_err(|_| InvalidDirectory)?;
        if root_identities(&self.manifest.roots, &self.path)? != self.identities
            || !directory_groups_disjoint(&self.identities, &runtime_roots)
                .map_err(|_| InvalidDirectory)?
            || !protected_files_outside_directory_roots(
                &runtime.pinned_file_paths(),
                &self.identities,
            )
            .map_err(|_| InvalidDirectory)?
            || !protected_files_outside_directory_roots(&[self.path.as_path()], &runtime_roots)
                .map_err(|_| InvalidDirectory)?
        {
            return Err(InvalidDirectory);
        }
        task_pins
            .verify_execution_layout(runtime, bundle, task_id, &self.identities, &self.path)
            .map_err(|_| InvalidDirectory)?;
        if root_identities(&self.manifest.roots, &self.path)? != self.identities
            || runtime
                .directory_identities()
                .map_err(|_| InvalidDirectory)?
                != runtime_roots
        {
            return Err(InvalidDirectory);
        }
        Ok(())
    }
}

/// Operator-selected native composition inputs without a connected store,
/// shared lock, credentials or runtime-qualification authorization.
/// Retain the exact observed binding with its components; a caller cannot
/// replace a runtime, route or layout through this prepared value.
pub struct PreparedNativeExecutionInputs {
    binding: PreparedNativeBinding,
    layout: NativeLayoutInputs,
    runtimes: crate::run_preflight::NativeToolFreeRuntimeSet,
    routes: crate::native_task_pins::NativeTaskRouteInputs,
}

/// Comparable binding, not a qualification record or execution permit.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct PreparedNativeBinding {
    pub task_id: Uuid,
    pub configuration_fingerprint: [u8; 32],
    pub runtime_pin_digest: [u8; 32],
    pub task_pin_digest: [u8; 32],
    pub layout_pin_digest: [u8; 32],
    pub target_fingerprint: [u8; 32],
    pub owner: String,
    pub lease_ttl: Duration,
    pub max_attempts: u32,
    pub max_runtime: Duration,
    pub max_model_tokens: u64,
}

impl PreparedNativeExecutionInputs {
    pub fn task_id(&self) -> Uuid {
        self.binding.task_id
    }
    pub fn configuration_fingerprint(&self) -> &[u8; 32] {
        &self.binding.configuration_fingerprint
    }
    pub fn runtime_pin_digest(&self) -> &[u8; 32] {
        &self.binding.runtime_pin_digest
    }
    pub fn task_pin_digest(&self) -> &[u8; 32] {
        &self.binding.task_pin_digest
    }
    pub fn layout_pin_digest(&self) -> &[u8; 32] {
        &self.binding.layout_pin_digest
    }
    pub fn target_fingerprint(&self) -> &[u8; 32] {
        &self.binding.target_fingerprint
    }
    pub fn layout(&self) -> &NativeLayoutInputs {
        &self.layout
    }
    pub fn runtimes(&self) -> &crate::run_preflight::NativeToolFreeRuntimeSet {
        &self.runtimes
    }
    pub fn routes(&self) -> &crate::native_task_pins::NativeTaskRouteInputs {
        &self.routes
    }
    pub(crate) fn binding(&self) -> &PreparedNativeBinding {
        &self.binding
    }
}

/// Only local configuration values. The full-native composition must not
/// substitute a Docker backend; its legacy Docker socket fields are empty
/// so an accidental Docker dispatch fails its own configuration checks.
pub struct NativeLayoutInputs {
    pub owner: String,
    pub lease_ttl: Duration,
    pub repository_root: PathBuf,
    pub evidence_workspace_root: PathBuf,
    pub worker: crate::provider_task_input::ProviderWorkerConfig,
    pub candidate_validator: crate::supervisor::RegisteredCandidateCompileConfig,
    pub published_validator: crate::supervisor::PublishedRevisionConfig,
    pub candidates: crate::engine::provider_runner::LiveCandidateRepository,
}

fn build_config_inputs(
    roots: &NativeExecutionRoots,
    owner: &str,
    lease_ttl: Duration,
    policy_timeout: Duration,
    validation_image: &str,
    limits: crate::containerd_cgroup::NativeResourceLimits,
) -> Result<NativeLayoutInputs, NativeExecutionLayoutError> {
    use NativeExecutionLayoutError::InvalidPin;
    let operation_timeout = policy_timeout.min(Duration::from_secs(3600));
    // The old common config accepts nanocpus. Convert the pinned ratio
    // without rounding down below the minimum supported quota. The actual
    // native recipe still uses the original independently pinned fields.
    if limits.cpu_quota_micros < 1000
        || limits.cpu_period_micros == 0
        || operation_timeout.is_zero()
    {
        return Err(InvalidPin);
    }
    let nano_cpus = u64::try_from(
        (u128::from(limits.cpu_quota_micros) * 1_000_000_000)
            .div_ceil(u128::from(limits.cpu_period_micros)),
    )
    .map_err(|_| InvalidPin)?;
    Ok(NativeLayoutInputs {
        owner: owner.to_owned(),
        lease_ttl,
        repository_root: roots.repository.clone(),
        evidence_workspace_root: roots.evidence_workspace_root.clone(),
        worker: crate::provider_task_input::ProviderWorkerConfig {
            repository: roots.repository.clone(),
            operation_root: roots.operation_root.clone(),
            workspace_root: roots.workspace_root.clone(),
            state_directory: roots.state_directory.clone(),
            daemon_socket: PathBuf::new(),
            image: String::new(),
            memory_bytes: limits.memory_bytes,
            nano_cpus,
            pids_limit: limits.pids_limit,
            cpu_period_micros: limits.cpu_period_micros,
            operation_timeout,
        },
        candidate_validator: crate::supervisor::RegisteredCandidateCompileConfig {
            daemon_socket: PathBuf::new(),
            image: validation_image.to_owned(),
            repository: roots.repository.clone(),
            staging_directory: roots.candidate_staging_directory().to_owned(),
            parent_snapshot_directory: roots.candidate_parent_snapshot_directory.clone(),
            candidate_snapshot_directory: roots.candidate_snapshot_directory.clone(),
            workspace: roots.candidate_validation_workspace.clone(),
            state_directory: roots.state_directory.clone(),
        },
        published_validator: crate::supervisor::PublishedRevisionConfig {
            repository: roots.repository.clone(),
            snapshot_directory: roots.published_snapshot_directory.clone(),
            workspace: roots.published_validation_workspace.clone(),
            state_directory: roots.state_directory.clone(),
            daemon_socket: PathBuf::new(),
            image: validation_image.to_owned(),
        },
        candidates: crate::engine::provider_runner::LiveCandidateRepository {
            repository: roots.repository.clone(),
            base_snapshot_parent: roots.commit_base_snapshot_parent.clone(),
            candidate_snapshot_parent: roots.commit_candidate_snapshot_parent.clone(),
        },
    })
}

#[cfg(test)]
#[test]
fn config_derivation_preserves_stage_paths_and_disables_docker_fallback() {
    use serde_json::json;
    let names = [
        "repository",
        "operation_root",
        "workspace_root",
        "state_directory",
        "evidence_workspace_root",
        "commit_base_snapshot_parent",
        "commit_candidate_snapshot_parent",
        "candidate_parent_snapshot_directory",
        "candidate_snapshot_directory",
        "candidate_validation_workspace",
        "published_snapshot_directory",
        "published_validation_workspace",
    ];
    let roots: NativeExecutionRoots = serde_json::from_value(serde_json::Value::Object(
        names
            .into_iter()
            .map(|name| (name.to_owned(), json!(format!("/private/{name}"))))
            .collect(),
    ))
    .unwrap();
    let limits = crate::containerd_cgroup::NativeResourceLimits {
        memory_bytes: 1024 * 1024 * 1024,
        cpu_quota_micros: 100_000,
        cpu_period_micros: 100_000,
        pids_limit: 128,
    };
    let image = format!("example/validation@sha256:{}", "ab".repeat(32));
    let config = build_config_inputs(
        &roots,
        "test-worker",
        Duration::from_secs(60),
        Duration::from_secs(600),
        &image,
        limits,
    )
    .unwrap();
    assert!(config.worker.daemon_socket.as_os_str().is_empty() && config.worker.image.is_empty());
    assert!(
        config
            .candidate_validator
            .daemon_socket
            .as_os_str()
            .is_empty()
    );
    assert!(
        config
            .published_validator
            .daemon_socket
            .as_os_str()
            .is_empty()
    );
    assert_eq!(config.candidate_validator.image, image);
    assert_eq!(config.published_validator.image, image);
    assert_eq!(
        config.worker.state_directory,
        config.candidate_validator.staging_directory
    );
    assert_eq!(
        config.worker.state_directory,
        config.published_validator.state_directory
    );
    assert_eq!(config.candidates.repository, config.repository_root);
    assert_eq!(config.worker.nano_cpus, 1_000_000_000);
    assert_eq!(config.worker.operation_timeout, Duration::from_secs(600));
    assert!(
        build_config_inputs(
            &roots,
            "test-worker",
            Duration::from_secs(60),
            Duration::ZERO,
            &image,
            limits
        )
        .is_err()
    );
}

fn root_identities(
    roots: &NativeExecutionRoots,
    manifest: &Path,
) -> Result<Vec<DirectoryIdentity>, NativeExecutionLayoutError> {
    use NativeExecutionLayoutError::InvalidDirectory;
    let paths = roots.all();
    let mut entries: Vec<DirectoryIdentity> = Vec::with_capacity(paths.len());
    for (index, path) in paths.iter().enumerate() {
        if !absolute_clean(path)
            || overlap(path, manifest)
            || paths[..index]
                .iter()
                .any(|previous| overlap(path, previous))
        {
            return Err(InvalidDirectory);
        }
        let metadata = private_parent(path).map_err(|_| InvalidDirectory)?;
        let identity = (metadata.dev(), metadata.ino());
        if entries.iter().any(|entry| entry.1 == identity) {
            return Err(InvalidDirectory);
        }
        entries.push((path.to_path_buf(), identity));
    }
    let observation = entries
        .iter()
        .map(observe_directory_ancestry)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| InvalidDirectory)?;
    if observation.iter().enumerate().any(|(i, entry)| {
        observation[..i]
            .iter()
            .any(|prior| ancestry_overlap(entry, prior))
    }) {
        return Err(InvalidDirectory);
    }
    if entries
        .iter()
        .map(observe_directory_ancestry)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| InvalidDirectory)?
        != observation
    {
        return Err(InvalidDirectory);
    }
    Ok(entries)
}

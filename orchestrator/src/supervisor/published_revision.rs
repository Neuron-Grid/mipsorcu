use super::{
    COMPILE_ENV, CandidateCheckProfile, CandidateCompileStatus, DOCKER_TIMEOUT,
    MAX_CANDIDATE_CHECK_RUNTIME, MockContainerConfig, RootlessMockWorker, SupervisorError,
    VALIDATION_CPU_NANOS, VALIDATION_CPU_PERIOD_MICROS, VALIDATION_PIDS_LIMIT, WorkerOutput,
    cleanup_compile_snapshot, run_owned_lifecycle,
};
use crate::{
    agent::{AgentStage, Cancellation},
    domain::{State, TaskRecord, TrustedPolicy},
    engine::{EngineStore, PostgresEngineStore, Stage, operation_key},
    postgres::Lease,
    source_snapshot::{SourceSnapshot, create_snapshot},
    supervisor_lock::{SupervisorIntent, SupervisorLock, SupervisorLockError},
};
use serde::Serialize;
use sha3::{Digest, Sha3_256};
use std::{path::PathBuf, sync::Arc};
use uuid::Uuid;

/// Operator-owned paths for validating the exact published commit offline.
/// The repository and snapshot parent must be outside the worker's control.
pub struct PublishedRevisionConfig {
    pub repository: PathBuf,
    pub snapshot_directory: PathBuf,
    pub workspace: PathBuf,
    pub state_directory: PathBuf,
    pub daemon_socket: PathBuf,
    pub image: String,
}

/// Runs fixed Rust checks and recovers their supervisor receipt on the same lease.
/// Use the same lock as any host controller that consumes the stopped worker scope.
#[derive(Clone)]
pub struct PublishedRevisionValidator {
    config: Arc<PublishedRevisionConfig>,
    store: PostgresEngineStore,
    lock: Arc<SupervisorLock>,
    native: Option<Arc<crate::containerd_cli_transport::NativeValidationRuntime>>,
}

#[derive(PartialEq, Eq, Serialize)]
struct PublishedRevision<'a> {
    intent: SupervisorIntent,
    base_sha: &'a str,
    head_sha: &'a str,
    issue_number: u64,
    pull_request: u64,
}

impl PublishedRevision<'_> {
    fn operation(lease: &Lease, task: &TaskRecord) -> Option<Uuid> {
        (lease.fencing_token > 0
            && task.task_id == lease.task_id.to_string()
            && matches!(
                task.state,
                State::Validating | State::Reviewing | State::Merging | State::Completed
            ))
        .then(|| {
            operation_key(
                lease.task_id,
                task.attempts,
                State::Validating,
                Stage::Validate,
            )
        })
    }

    fn from_task<'a>(
        lease: &Lease,
        key: Uuid,
        task: &'a TaskRecord,
        policy: &TrustedPolicy,
    ) -> Result<PublishedRevision<'a>, SupervisorError> {
        if task.validate().is_err()
            || Self::operation(lease, task) != Some(key)
            || policy.base_ref != "develop"
            || task.base_sha != policy.base_sha
            || task.max_attempts != policy.max_attempts
            || task.attempts > 3
            || task.assignee.as_deref() != Some(policy.allowed_assignee.as_str())
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Ok(PublishedRevision {
            intent: SupervisorIntent {
                task_id: lease.task_id,
                operation_id: key,
                attempt: task.attempts,
                fencing_token: u64::try_from(lease.fencing_token)
                    .map_err(|_| SupervisorError::LeaseUnavailable)?,
            },
            base_sha: &task.base_sha,
            head_sha: task
                .head_sha
                .as_deref()
                .ok_or(SupervisorError::InvalidConfiguration)?,
            issue_number: task.issue_number,
            pull_request: task
                .pull_request
                .ok_or(SupervisorError::InvalidConfiguration)?,
        })
    }
}

fn published_receipt_digest(
    revision: &PublishedRevision<'_>,
    profile: CandidateCheckProfile,
    image: &str,
    native: Option<([u8; 32], [u8; 32])>,
) -> Result<[u8; 32], SupervisorError> {
    let mut identity = serde_json::json!({
        "binding": "published-rust-checks-v1",
        "revision": revision,
        "profile": profile.identifier(),
        "image": image,
        "script": profile.bootstrap(),
        "env": COMPILE_ENV,
        "tmpfs": profile.tmpfs(),
        "memory_bytes": profile.memory_bytes(),
        "cpu_nanos": VALIDATION_CPU_NANOS,
        "cpu_period_micros": VALIDATION_CPU_PERIOD_MICROS,
        "pids_limit": VALIDATION_PIDS_LIMIT,
        "timeout": MAX_CANDIDATE_CHECK_RUNTIME,
    });
    if let Some((template_digest, runtime_config_digest)) = native {
        identity["binding"] = serde_json::json!("published-rust-checks-v2");
        identity["runtime"] = serde_json::json!("containerd-native-v1");
        identity["oci_template_digest"] = serde_json::json!(template_digest);
        identity["runtime_config_digest"] = serde_json::json!(runtime_config_digest);
    }
    let bytes = serde_json::to_vec(&identity).map_err(|_| SupervisorError::InvalidConfiguration)?;
    Ok(Sha3_256::digest(bytes).into())
}

#[cfg(test)]
#[test]
fn published_receipt_runtime_and_template_are_separate_from_docker() {
    let revision = PublishedRevision {
        intent: SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        },
        base_sha: "a",
        head_sha: "b",
        issue_number: 1,
        pull_request: 2,
    };
    let digest = |native| {
        published_receipt_digest(
            &revision,
            CandidateCheckProfile::RustChecks,
            "image",
            native,
        )
        .unwrap()
    };
    let native = Some(([1; 32], [2; 32]));
    assert_eq!(digest(native), digest(native));
    assert_ne!(digest(None), digest(native));
    assert_ne!(digest(native), digest(Some(([3; 32], [2; 32]))));
    assert_ne!(digest(native), digest(Some(([1; 32], [3; 32]))));
}

impl PublishedRevisionValidator {
    pub fn new(
        config: PublishedRevisionConfig,
        store: PostgresEngineStore,
        lock: Arc<SupervisorLock>,
    ) -> Self {
        Self {
            config: Arc::new(config),
            store,
            lock,
            native: None,
        }
    }

    /// Explicit opt-in only. The caller must independently qualify the
    /// native image/template/daemon and isolated operator UID. Docker remains
    /// the existing default; no switching an already pinned worker scope.
    pub fn with_native_runtime(
        mut self,
        runtime: Arc<crate::containerd_cli_transport::NativeValidationRuntime>,
    ) -> Result<Self, SupervisorError> {
        if self.native.is_some() || runtime.image() != self.config.image {
            return Err(SupervisorError::InvalidConfiguration);
        }
        self.native = Some(runtime);
        Ok(self)
    }

    pub(crate) fn has_native_runtime(&self) -> bool {
        self.native.is_some()
    }
    pub(crate) fn native_composition(
        &self,
        store: &PostgresEngineStore,
        lock: &Arc<SupervisorLock>,
    ) -> Option<(
        crate::containerd_local_target::ContainerdTargetFingerprint,
        [u8; 32],
    )> {
        if !self.store.same_instance(store) || !Arc::ptr_eq(&self.lock, lock) {
            return None;
        }
        let runtime = self.native.as_ref()?;
        Some((
            runtime.target().fingerprint(),
            runtime.receipt_configuration_digest(),
        ))
    }

    pub(crate) async fn validate(
        &self,
        lease: &Lease,
        key: Uuid,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        cancellation: Cancellation,
    ) -> Result<bool, SupervisorError> {
        let validator = self.clone();
        let lease = lease.clone();
        let task = task.clone();
        let policy = policy.clone();
        let worker_cancellation = cancellation.clone();
        run_owned_lifecycle(cancellation, async move {
            let revision = PublishedRevision::from_task(&lease, key, &task, &policy)?;
            validator
                .check_current_revision(&lease, task.state, &revision, &policy)
                .await?;
            let (status, fingerprint) = validator
                .check_revision(&lease, &task, &policy, &revision, worker_cancellation)
                .await?;
            validator
                .check_current_revision(&lease, task.state, &revision, &policy)
                .await?;
            validator.verify_receipt_scope(&lease, &fingerprint).await?;
            Ok(status == CandidateCompileStatus::Passed)
        })
        .await
    }

    async fn check_current_revision(
        &self,
        lease: &Lease,
        state: State,
        revision: &PublishedRevision<'_>,
        policy: &TrustedPolicy,
    ) -> Result<(), SupervisorError> {
        let persisted = self.load_current_task(lease).await?;
        if persisted.state != state
            || PublishedRevision::from_task(
                lease,
                revision.intent.operation_id,
                &persisted,
                policy,
            )? != *revision
        {
            return Err(SupervisorError::OutputInvalid);
        }
        Ok(())
    }

    async fn load_current_task(&self, lease: &Lease) -> Result<TaskRecord, SupervisorError> {
        tokio::time::timeout(DOCKER_TIMEOUT, self.store.load(lease))
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?
            .map_err(|_| SupervisorError::LeaseUnavailable)
    }

    async fn check_revision(
        &self,
        lease: &Lease,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        revision: &PublishedRevision<'_>,
        cancellation: Cancellation,
    ) -> Result<(CandidateCompileStatus, [u8; 32]), SupervisorError> {
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let profile = CandidateCheckProfile::RustChecks;
        if let Some(native) = &self.native {
            native
                .target()
                .recheck()
                .await
                .map_err(|_| SupervisorError::ContainerMismatch)?;
        }
        let digest = self.receipt_digest(revision, profile)?;
        let lock = Arc::clone(&self.lock);
        let directory = self.config.state_directory.clone();
        let scope_lease = lease.clone();
        let intent = revision.intent;
        let recorded = tokio::task::spawn_blocking(move || {
            lock.validate_state_directory(&directory)?;
            match lock.bound_worker_lease() {
                Ok((bound, fingerprint)) if bound == scope_lease => {
                    let status = lock.load_candidate_compile(&scope_lease, intent, digest)?;
                    Ok(status.map(|status| (status, fingerprint)))
                }
                Ok(_) => Err(SupervisorLockError::InvalidIntentRecord),
                // Registration below requires an empty or exactly matching, unsealed scope.
                Err(SupervisorLockError::InvalidIntentRecord) => Ok(None),
                Err(error) => Err(error),
            }
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        if let Some(receipt) = recorded {
            return Ok(receipt);
        }

        let expired = tokio::time::timeout(
            DOCKER_TIMEOUT,
            self.store.work_deadline_expired(lease, task, policy),
        )
        .await
        .map_err(|_| SupervisorError::LeaseUnavailable)?
        .map_err(|_| SupervisorError::LeaseUnavailable)?;
        if expired || cancellation.cancelled() {
            return Err(if expired {
                SupervisorError::TimedOut
            } else {
                SupervisorError::Cancelled
            });
        }

        let config = Arc::clone(&self.config);
        let head = revision.head_sha.to_owned();
        let snapshot = Arc::new(
            tokio::task::spawn_blocking(move || {
                create_snapshot(
                    &config.repository,
                    &config.snapshot_directory,
                    intent.task_id,
                    &head,
                )
            })
            .await
            .map_err(|_| SupervisorError::Io)?
            .map_err(|_| SupervisorError::UnsafeWorkspace)?,
        );
        let (output, authorization) = if let Some(native) = &self.native {
            // The existing owned validator lifecycle owns this backend too.
            let registered = self
                .store
                .register_worker_supervisor_scope(lease, &self.lock)
                .await;
            let fingerprint = match registered {
                Ok(value) => value,
                Err(_) => {
                    Self::cleanup(snapshot).await?;
                    return Err(SupervisorError::LeaseUnavailable);
                }
            };
            let authorization = super::WorkerAuthorization::Registered {
                store: self.store.clone(),
                lease: lease.clone(),
                fingerprint,
            };
            let pending = crate::postgres::PendingWorkerOperation {
                operation_id: intent.operation_id,
                stage: Stage::Validate,
                request_hash: crate::engine::request_hash(task, Stage::Validate),
                task_state: task.state,
                attempt: task.attempts,
                issue_number: task.issue_number,
                base_sha: task.base_sha.clone(),
                head_sha: task.head_sha.clone(),
            };
            let context = crate::containerd_cli_transport::NativeValidationDispatchContext {
                target: native.target(),
                lock: &self.lock,
                lease,
                store: &self.store,
                fingerprint: &fingerprint,
                subject: crate::containerd_cli_transport::NativeValidationSubject::Published(
                    &pending,
                ),
                cancellation: &cancellation,
                deadline: tokio::time::Instant::now() + MAX_CANDIDATE_CHECK_RUNTIME,
                receipt_digest: digest,
            };
            let output = native
                .run(&snapshot, &self.config.state_directory, intent, &context)
                .await
                .map(WorkerOutput::Compile);
            (output, authorization)
        } else {
            let spec = MockContainerConfig {
                daemon_socket: self.config.daemon_socket.clone(),
                image: self.config.image.clone(),
                source: Arc::clone(&snapshot),
                workspace: self.config.workspace.clone(),
                state_directory: self.config.state_directory.clone(),
                memory_bytes: profile.memory_bytes(),
                nano_cpus: VALIDATION_CPU_NANOS,
                pids_limit: VALIDATION_PIDS_LIMIT,
                cpu_period_micros: VALIDATION_CPU_PERIOD_MICROS,
                operation_timeout: MAX_CANDIDATE_CHECK_RUNTIME,
            };
            let prepared = RootlessMockWorker::new(
                spec,
                Arc::clone(&self.lock),
                self.store.clone(),
                lease.clone(),
            )
            .await;
            let mut worker = match prepared {
                Ok(worker) => worker,
                Err(error) => {
                    Self::cleanup(snapshot).await?;
                    return Err(error);
                }
            };
            worker.candidate_profile = profile;
            if cancellation.cancelled() {
                drop(worker);
                Self::cleanup(snapshot).await?;
                return Err(SupervisorError::Cancelled);
            }
            let output = worker
                .run_fixed_worker(intent, AgentStage::Validate, cancellation)
                .await;
            let authorization = worker.authorization.clone();
            drop(worker);
            (output, authorization)
        };
        let status = self
            .finish_worker_output(lease, intent.operation_id, snapshot, output)
            .await?;
        if self.native.is_some() {
            let pending = crate::postgres::PendingWorkerOperation {
                operation_id: intent.operation_id,
                stage: Stage::Validate,
                request_hash: crate::engine::request_hash(task, Stage::Validate),
                task_state: task.state,
                attempt: task.attempts,
                issue_number: task.issue_number,
                base_sha: task.base_sha.clone(),
                head_sha: task.head_sha.clone(),
            };
            authorization
                .verify_live_with_operation(Some(&pending))
                .await?
                .require_current()?;
        } else {
            authorization.verify_live().await?.require_current()?;
        }

        let lock = Arc::clone(&self.lock);
        let scope_lease = lease.clone();
        let fingerprint = tokio::task::spawn_blocking(move || {
            lock.record_candidate_compile(&scope_lease, intent, digest, status)?;
            lock.bound_worker_scope_fingerprint(&scope_lease)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        Ok((status, fingerprint))
    }

    async fn finish_worker_output(
        &self,
        lease: &Lease,
        validation_id: Uuid,
        snapshot: Arc<SourceSnapshot>,
        output: Result<WorkerOutput, SupervisorError>,
    ) -> Result<CandidateCompileStatus, SupervisorError> {
        // An unresolved worker may still be reading the snapshot.
        if output.is_ok()
            || self
                .stopped_scope_fingerprint(lease, validation_id)
                .await
                .is_ok()
        {
            Self::cleanup(snapshot).await?;
        }
        match output? {
            WorkerOutput::Compile(status) => Ok(status),
            _ => Err(SupervisorError::OutputInvalid),
        }
    }

    async fn cleanup(snapshot: Arc<SourceSnapshot>) -> Result<(), SupervisorError> {
        tokio::task::spawn_blocking(move || cleanup_compile_snapshot(snapshot))
            .await
            .map_err(|_| SupervisorError::Io)?
    }

    fn receipt_digest(
        &self,
        revision: &PublishedRevision<'_>,
        profile: CandidateCheckProfile,
    ) -> Result<[u8; 32], SupervisorError> {
        published_receipt_digest(
            revision,
            profile,
            &self.config.image,
            self.native.as_ref().map(|runtime| {
                (
                    *runtime.template_digest(),
                    runtime.receipt_configuration_digest(),
                )
            }),
        )
    }

    pub(crate) fn is_validation_operation(lease: &Lease, key: Uuid) -> bool {
        (0..=3).any(|attempt| {
            key == operation_key(lease.task_id, attempt, State::Validating, Stage::Validate)
        })
    }

    pub(crate) async fn verify_stopped(
        &self,
        lease: &Lease,
        key: Uuid,
    ) -> Result<(), SupervisorError> {
        let task = self.load_current_task(lease).await?;
        if PublishedRevision::operation(lease, &task) != Some(key) {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let fingerprint = self.stopped_scope_fingerprint(lease, key).await?;
        self.verify_receipt_scope(lease, &fingerprint).await
    }

    async fn stopped_scope_fingerprint(
        &self,
        lease: &Lease,
        key: Uuid,
    ) -> Result<[u8; 32], SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let scope_lease = lease.clone();
        let fingerprint = tokio::task::spawn_blocking(move || {
            lock.verify_resolved_worker_operation(&scope_lease, key)?;
            lock.bound_worker_scope_fingerprint(&scope_lease)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        Ok(fingerprint)
    }

    async fn verify_receipt_scope(
        &self,
        lease: &Lease,
        fingerprint: &[u8; 32],
    ) -> Result<(), SupervisorError> {
        tokio::time::timeout(
            DOCKER_TIMEOUT,
            self.store
                .verify_worker_supervisor_receipt_scope(lease, fingerprint),
        )
        .await
        .map_err(|_| SupervisorError::LeaseUnavailable)?
        .map_err(|_| SupervisorError::LeaseUnavailable)
    }
}

#[cfg(test)]
#[path = "published_revision_tests.rs"]
mod tests;

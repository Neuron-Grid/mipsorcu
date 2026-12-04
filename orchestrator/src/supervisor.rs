//! Rootless Docker execution for the credential-free synthetic mock agent.
//!
//! This module intentionally has no provider command and no credential mount.
//! Production provider execution remains unavailable until authentication and
//! billing routes can be established independently of this sandbox.

use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{self, Display, Formatter},
    fs::{self, File, OpenOptions},
    future::Future,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use reqwest::{Client, Method, StatusCode, header::CONTENT_TYPE, redirect::Policy, retry};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    agent::{AgentStage, Cancellation},
    docker_preflight::{
        DockerContainerState, DockerPreflightError, INTENT_OPERATION_LABEL,
        check_rootless_docker_socket, docker_intent_labels, inspect_docker_container,
        observe_docker_intent,
    },
    engine::PostgresEngineStore,
    postgres::Lease,
    source_snapshot::SourceSnapshot,
    supervisor_lock::{
        SupervisorBinding, SupervisorContainerBinding, SupervisorIntent, SupervisorLock,
        SupervisorLockError, WorkspaceBinding,
    },
};

#[cfg(target_os = "linux")]
use crate::docker_preflight::DockerContainerStatus;

const DOCKER_TIMEOUT: Duration = Duration::from_secs(5);
const LEASE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const MAX_API_BYTES: usize = 1024 * 1024;
const MAX_RESULT_BYTES: usize = 4096;
const MAX_CGROUPS: usize = 4096;
const GATE_FILE_PREFIX: &str = ".mipsorcu-gate-";
const RESULT_PATH: &str = "/workspace/.mipsorcu-result.json";
const GATE_PATH: &str = "/run/mipsorcu/start-gate";
const MOCK_BOOTSTRAP: &str = "while [ ! -s /run/mipsorcu/start-gate ]; do sleep 0.02; done; printf '{\"task_id\":\"%s\",\"operation_id\":\"%s\",\"attempt\":%s,\"stage\":\"%s\",\"outcome\":\"%s\"}\\n' \"$MIPSORCU_TASK_ID\" \"$MIPSORCU_OPERATION_ID\" \"$MIPSORCU_ATTEMPT\" \"$MIPSORCU_STAGE\" \"$MIPSORCU_OUTCOME\" > /workspace/.mipsorcu-result.json";

/// Fixed limits and mounts for one isolated mock-agent container.
#[derive(Clone)]
pub struct MockContainerConfig {
    pub daemon_socket: PathBuf,
    /// Operator-pinned `repository@sha256:<digest>`; image pulls are never attempted.
    pub image: String,
    pub source: Arc<SourceSnapshot>,
    pub workspace: PathBuf,
    /// Same private operator-managed directory used by [`SupervisorLock`].
    pub state_directory: PathBuf,
    pub memory_bytes: u64,
    pub nano_cpus: u64,
    pub pids_limit: u64,
    pub cpu_period_micros: u64,
    pub operation_timeout: Duration,
}

/// Non-sensitive categories; values, command output, and daemon error bodies are never rendered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SupervisorError {
    InvalidConfiguration,
    UnsupportedPlatform,
    UnsafeWorkspace,
    RootlessUnavailable,
    MissingCgroupController,
    LeaseUnavailable,
    AmbiguousContainer,
    ContainerMismatch,
    DockerUnavailable,
    DockerTimeout,
    DockerResponse,
    CgroupUnavailable,
    CgroupMismatch,
    ResourceLimitMismatch,
    Cancelled,
    TimedOut,
    OutputInvalid,
    Lock,
    Io,
    CreateUnresolved(UnresolvedCreate),
}

/// Safe summary of a Docker create failure and its read-only reconciliation.
/// It deliberately contains no container ID or raw daemon response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnresolvedCreate {
    pub request: CreateRequestFailure,
    pub reconciliation: CreateReconciliation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateRequestFailure {
    Timeout,
    Transport,
    Response,
    InvalidIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateReconciliation {
    NoCandidate,
    ObservationRejected(DockerPreflightError),
    InspectRejected,
    BindingRejected(SupervisorLockError),
    CandidateRecorded,
}

impl Display for SupervisorError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidConfiguration => "container supervisor configuration is invalid",
            Self::UnsupportedPlatform => "rootless container supervision requires Linux",
            Self::UnsafeWorkspace => "container workspace is not private and task-scoped",
            Self::RootlessUnavailable => "the selected Docker daemon is not verified rootless",
            Self::MissingCgroupController => "required cgroup v2 controllers are unavailable",
            Self::LeaseUnavailable => "the registered worker lease is unavailable or expired",
            Self::AmbiguousContainer => {
                "container identity is ambiguous; operation remains blocked"
            }
            Self::ContainerMismatch => "container identity does not match the durable operation",
            Self::DockerUnavailable => "Docker operation failed; durable intent remains unresolved",
            Self::DockerTimeout => "Docker operation timed out; durable intent remains unresolved",
            Self::DockerResponse => "Docker response is invalid; durable intent remains unresolved",
            Self::CgroupUnavailable => "container cgroup could not be independently verified",
            Self::CgroupMismatch => "container cgroup identity changed",
            Self::ResourceLimitMismatch => "effective container limits do not satisfy policy",
            Self::Cancelled => "container operation was cancelled",
            Self::TimedOut => "container operation timed out",
            Self::OutputInvalid => "container output failed validation",
            Self::Lock => "supervisor durable state could not be verified",
            Self::Io => "supervisor local I/O failed",
            Self::CreateUnresolved(_) => {
                "Docker create outcome is unresolved; operation remains blocked"
            }
        })
    }
}

impl Error for SupervisorError {}

impl From<SupervisorLockError> for SupervisorError {
    fn from(_: SupervisorLockError) -> Self {
        Self::Lock
    }
}

impl From<DockerPreflightError> for SupervisorError {
    fn from(error: DockerPreflightError) -> Self {
        match error {
            DockerPreflightError::UnsupportedPlatform => Self::UnsupportedPlatform,
            DockerPreflightError::Timeout => Self::DockerTimeout,
            DockerPreflightError::ContainerMismatch | DockerPreflightError::InvalidContainerId => {
                Self::ContainerMismatch
            }
            _ => Self::DockerUnavailable,
        }
    }
}

/// Credential-free mock worker. It emits only a task-bound stage outcome.
pub struct RootlessMockWorker {
    config: MockContainerConfig,
    lock: Arc<SupervisorLock>,
    client: Client,
    authorization: WorkerAuthorization,
    #[cfg(test)]
    pre_dispatch_cancel_after_gate: Option<Cancellation>,
    #[cfg(test)]
    cancel_after_create_intent: Option<Cancellation>,
}

#[derive(Clone)]
enum WorkerAuthorization {
    Registered {
        store: PostgresEngineStore,
        lease: Lease,
        fingerprint: [u8; 32],
    },
    #[cfg(test)]
    Synthetic,
}

enum WorkerLeaseWindow {
    Until(Instant),
    #[cfg(test)]
    Synthetic,
}

impl WorkerLeaseWindow {
    fn require_current(&self) -> Result<(), SupervisorError> {
        match self {
            Self::Until(deadline) if Instant::now() >= *deadline => {
                Err(SupervisorError::LeaseUnavailable)
            }
            Self::Until(_) => Ok(()),
            #[cfg(test)]
            Self::Synthetic => Ok(()),
        }
    }
}

impl WorkerAuthorization {
    fn includes(&self, intent: SupervisorIntent) -> bool {
        match self {
            Self::Registered { lease, .. } => {
                lease.task_id == intent.task_id
                    && u64::try_from(lease.fencing_token).ok() == Some(intent.fencing_token)
            }
            #[cfg(test)]
            Self::Synthetic => true,
        }
    }

    async fn verify_live(&self) -> Result<WorkerLeaseWindow, SupervisorError> {
        match self {
            Self::Registered {
                store,
                lease,
                fingerprint,
            } => {
                // Start the local clock before the query, so waiting for the
                // connection or the reply cannot extend the observed lease.
                let started = Instant::now();
                let Ok(Ok(remaining)) = tokio::time::timeout(
                    DOCKER_TIMEOUT,
                    store.verify_worker_supervisor_lease(lease, fingerprint),
                )
                .await
                else {
                    return Err(SupervisorError::LeaseUnavailable);
                };
                let deadline = started
                    .checked_add(remaining)
                    .ok_or(SupervisorError::LeaseUnavailable)?;
                let window = WorkerLeaseWindow::Until(deadline);
                window.require_current()?;
                Ok(window)
            }
            #[cfg(test)]
            Self::Synthetic => Ok(WorkerLeaseWindow::Synthetic),
        }
    }
}

struct RunState {
    workspace: WorkspaceBinding,
    container_id_is_durable: bool,
    container_was_removed: bool,
}

struct CancelOwnerOnDrop(Option<Cancellation>);

impl Drop for CancelOwnerOnDrop {
    fn drop(&mut self) {
        if let Some(cancellation) = &self.0 {
            cancellation.cancel();
        }
    }
}

async fn run_owned_lifecycle<T: Send + 'static>(
    cancellation: Cancellation,
    lifecycle: impl Future<Output = Result<T, SupervisorError>> + Send + 'static,
) -> Result<T, SupervisorError> {
    let mut cancel_on_drop = CancelOwnerOnDrop(Some(cancellation.clone()));
    let result = tokio::spawn(lifecycle)
        .await
        .map_err(|_| SupervisorError::Lock)?;
    cancel_on_drop.0 = None;
    if cancellation.cancelled() {
        return Err(SupervisorError::Cancelled);
    }
    result
}

impl RootlessMockWorker {
    /// Verifies operator configuration and rootless/cgroup-v2 prerequisites.
    /// This constructor fails closed on macOS, rootful Docker, or undelegated controls.
    pub async fn new(
        config: MockContainerConfig,
        lock: Arc<SupervisorLock>,
        store: PostgresEngineStore,
        lease: Lease,
    ) -> Result<Self, SupervisorError> {
        if config.source.task_id() != lease.task_id || lease.fencing_token <= 0 {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let local_config = config.clone();
        let local_lock = Arc::clone(&lock);
        tokio::task::spawn_blocking(move || {
            validate_config(&local_config)?;
            local_lock.validate_state_directory(&local_config.state_directory)?;
            verify_delegated_cgroup_controllers(Path::new("/sys/fs/cgroup"))
        })
        .await
        .map_err(|_| SupervisorError::Io)??;
        check_rootless_docker_socket(&config.daemon_socket)
            .await
            .map_err(|_| SupervisorError::RootlessUnavailable)?;
        let client = Client::builder()
            .http1_only()
            .redirect(Policy::none())
            .retry(retry::never())
            .connect_timeout(DOCKER_TIMEOUT)
            .timeout(DOCKER_TIMEOUT)
            .unix_socket(config.daemon_socket.as_path())
            .no_proxy()
            .build()
            .map_err(|_| SupervisorError::DockerUnavailable)?;
        let fingerprint = store
            .register_worker_supervisor_scope(&lease, &lock)
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        Ok(Self {
            config,
            lock,
            client,
            authorization: WorkerAuthorization::Registered {
                store,
                lease,
                fingerprint,
            },
            #[cfg(test)]
            pre_dispatch_cancel_after_gate: None,
            #[cfg(test)]
            cancel_after_create_intent: None,
        })
    }

    async fn bind_workspace(&self, task_id: Uuid) -> Result<WorkspaceBinding, SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let state_directory = self.config.state_directory.clone();
        let workspace = self.config.workspace.clone();
        tokio::task::spawn_blocking(move || {
            lock.validate_state_directory(&state_directory)?;
            lock.bind_task_workspace(task_id, &workspace)
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
        .map_err(SupervisorError::from)
    }

    async fn verify_workspace(&self, binding: &WorkspaceBinding) -> Result<(), SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let binding = binding.clone();
        tokio::task::spawn_blocking(move || lock.verify_task_workspace(&binding))
            .await
            .map_err(|_| SupervisorError::Lock)?
            .map_err(SupervisorError::from)
    }

    /// Runs only the fixed synthetic worker. The returned value is parsed from
    /// the container's bounded result file and checked against every identity field.
    pub async fn run_mock_agent(
        &self,
        task_id: Uuid,
        operation_id: Uuid,
        attempt: u32,
        fencing_token: u64,
        stage: AgentStage,
        cancellation: Cancellation,
    ) -> Result<MockAgentResult, SupervisorError> {
        let worker = Self {
            config: self.config.clone(),
            lock: Arc::clone(&self.lock),
            client: self.client.clone(),
            authorization: self.authorization.clone(),
            #[cfg(test)]
            pre_dispatch_cancel_after_gate: self.pre_dispatch_cancel_after_gate.clone(),
            #[cfg(test)]
            cancel_after_create_intent: self.cancel_after_create_intent.clone(),
        };
        let owner_cancellation = cancellation.clone();
        run_owned_lifecycle(cancellation, async move {
            worker
                .run_mock_agent_owned(
                    task_id,
                    operation_id,
                    attempt,
                    fencing_token,
                    stage,
                    owner_cancellation,
                )
                .await
        })
        .await
    }

    /// The lifecycle owner is a Tokio task, not a process supervisor. Dropping
    /// the caller signals cancellation and leaves this task running to finish
    /// cleanup while the runtime remains alive. Runtime shutdown or process
    /// termination can still abort it; the durable intent then remains
    /// unresolved and must fail closed.
    async fn run_mock_agent_owned(
        &self,
        task_id: Uuid,
        operation_id: Uuid,
        attempt: u32,
        fencing_token: u64,
        stage: AgentStage,
        cancellation: Cancellation,
    ) -> Result<MockAgentResult, SupervisorError> {
        let intent = SupervisorIntent {
            task_id,
            operation_id,
            attempt,
            fencing_token,
        };
        if task_id.is_nil()
            || operation_id.is_nil()
            || self.config.source.task_id() != task_id
            || fencing_token == 0
            || !self.authorization.includes(intent)
            || attempt > 3
            || !matches!(
                stage,
                AgentStage::Plan | AgentStage::Implement | AgentStage::Review
            )
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        self.authorization.verify_live().await?;
        let source = Arc::clone(&self.config.source);
        tokio::task::spawn_blocking(move || source.verify_identity())
            .await
            .map_err(|_| SupervisorError::Io)?
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        let workspace = self.bind_workspace(task_id).await?;
        self.authorization.verify_live().await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let mut run_state = RunState {
            workspace,
            container_id_is_durable: false,
            container_was_removed: false,
        };
        let lock = Arc::clone(&self.lock);
        let authorization = self.authorization.clone();
        tokio::task::spawn_blocking(move || match authorization {
            WorkerAuthorization::Registered { .. } => lock.persist_intent(intent),
            #[cfg(test)]
            WorkerAuthorization::Synthetic => lock.persist_unscoped_mock_intent(intent),
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        let mut gate = match self.create_gate_owned(operation_id).await {
            Ok(gate) => gate,
            Err(failure) => {
                if failure.safe_to_resolve {
                    self.resolve_never_dispatched(intent).await?;
                }
                return Err(failure.error);
            }
        };
        let labels = match docker_intent_labels(&intent) {
            Ok(labels) => labels,
            Err(_) => {
                gate.allow_removal();
                Self::drop_gate_blocking(gate, Arc::clone(&self.lock)).await?;
                self.resolve_never_dispatched(intent).await?;
                return Err(SupervisorError::InvalidConfiguration);
            }
        };
        if let Err(error) = self.verify_workspace(&run_state.workspace).await {
            gate.allow_removal();
            Self::drop_gate_blocking(gate, Arc::clone(&self.lock)).await?;
            self.resolve_never_dispatched(intent).await?;
            return Err(error);
        }
        if cancellation.cancelled() {
            gate.allow_removal();
            Self::drop_gate_blocking(gate, Arc::clone(&self.lock)).await?;
            self.resolve_never_dispatched(intent).await?;
            return Err(SupervisorError::Cancelled);
        }
        // Retain the closed gate before durably crossing the dispatch boundary.
        // If the transition is ambiguous, no request is sent and recovery stays
        // blocked with the gate intact.
        gate.keep();
        let lock = Arc::clone(&self.lock);
        tokio::task::spawn_blocking(move || lock.mark_create_may_have_been_sent(intent))
            .await
            .map_err(|_| SupervisorError::Lock)??;
        #[cfg(test)]
        if let Some(cancellation) = &self.cancel_after_create_intent {
            cancellation.cancel();
        }
        let lease = self.authorization.verify_live().await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        lease.require_current()?;
        let container_id = match self
            .create_container(
                intent,
                stage,
                &labels,
                gate.path(),
                run_state.workspace.path(),
            )
            .await
        {
            Ok(container_id) => container_id,
            Err(error) => {
                return Err(self
                    .reconcile_uncertain_create(
                        intent,
                        stage,
                        &labels,
                        &mut gate,
                        create_failure(&error),
                        run_state.workspace.path(),
                    )
                    .await);
            }
        };
        let result = self
            .run_created(
                intent,
                stage,
                cancellation,
                &container_id,
                &mut gate,
                &mut run_state,
            )
            .await;
        if result.is_err() && run_state.container_id_is_durable && !run_state.container_was_removed
        {
            // Keep an unopened gate when cleanup cannot confirm removal.
            if self
                .cleanup_unresolved(
                    intent,
                    stage,
                    &container_id,
                    &labels,
                    run_state.workspace.path(),
                )
                .await
                .is_ok()
            {
                gate.allow_removal();
            }
        } else if result.is_ok() {
            gate.allow_removal();
        }
        Self::drop_gate_blocking(gate, Arc::clone(&self.lock)).await?;
        if result.is_ok() {
            self.authorization.verify_live().await?;
        }
        result
    }

    async fn create_gate_owned(&self, operation_id: Uuid) -> Result<Gate, GateCreateFailure> {
        let state_directory = self.config.state_directory.clone();
        let lock_guard = Arc::clone(&self.lock);
        #[cfg(test)]
        let cancel_after_gate = self.pre_dispatch_cancel_after_gate.clone();
        tokio::task::spawn_blocking(move || {
            let result = create_gate(&state_directory, operation_id);
            match result {
                Ok(mut gate) => {
                    gate._lock_guard = Some(lock_guard);
                    // Implicit async-future cancellation must retain the closed
                    // gate without doing filesystem cleanup on the executor.
                    gate.keep();
                    #[cfg(test)]
                    if let Some(cancellation) = cancel_after_gate {
                        cancellation.cancel();
                    }
                    Ok(gate)
                }
                Err(failure) => Err(failure),
            }
        })
        .await
        .unwrap_or_else(|_| {
            Err(GateCreateFailure {
                error: SupervisorError::Lock,
                safe_to_resolve: false,
            })
        })
    }

    async fn drop_gate_blocking(
        mut gate: Gate,
        lock_guard: Arc<SupervisorLock>,
    ) -> Result<(), SupervisorError> {
        let cleanup_allowed = gate.removal_allowed || gate.released;
        // If Tokio drops this queued blocking task during shutdown, Gate::drop
        // only closes the descriptor and leaves the closed gate in place.
        gate.keep();
        tokio::task::spawn_blocking(move || {
            let _lock_guard = lock_guard;
            if cleanup_allowed {
                gate.remove_checked();
            }
            drop(gate);
        })
        .await
        .map_err(|_| SupervisorError::Lock)
    }

    async fn resolve_never_dispatched(
        &self,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorError> {
        let lock = Arc::clone(&self.lock);
        tokio::task::spawn_blocking(move || {
            let proof = lock.verify_never_dispatched(intent)?;
            lock.resolve_never_dispatched(proof)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        Ok(())
    }

    async fn run_created(
        &self,
        intent: SupervisorIntent,
        stage: AgentStage,
        cancellation: Cancellation,
        container_id: &str,
        gate: &mut Gate,
        run_state: &mut RunState,
    ) -> Result<MockAgentResult, SupervisorError> {
        let labels =
            docker_intent_labels(&intent).map_err(|_| SupervisorError::InvalidConfiguration)?;
        let inspect = self
            .inspect_bound(
                container_id,
                &labels,
                intent,
                stage,
                run_state.workspace.path(),
            )
            .await?;
        if inspect.state.running
            || inspect.state.paused
            || inspect.state.restarting
            || inspect.state.oom_killed
            || inspect.state.dead
            || inspect.state.pid != 0
            || inspect.state.exit_code != 0
            || !inspect.state.error.is_empty()
        {
            return Err(SupervisorError::ContainerMismatch);
        }
        #[cfg(target_os = "linux")]
        if inspect.state.status != DockerContainerStatus::Created {
            return Err(SupervisorError::ContainerMismatch);
        }
        self.persist_container_binding(intent, container_id).await?;
        run_state.container_id_is_durable = true;
        let lease = self.authorization.verify_live().await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        lease.require_current()?;
        self.request(
            Method::POST,
            &format!("/containers/{container_id}/start"),
            None,
            &[StatusCode::NO_CONTENT],
        )
        .await?;
        let inspect = self
            .inspect_bound(
                container_id,
                &labels,
                intent,
                stage,
                run_state.workspace.path(),
            )
            .await?;
        if !inspect.state.running
            || inspect.state.paused
            || inspect.state.restarting
            || inspect.state.oom_killed
            || inspect.state.dead
            || inspect.state.pid <= 0
            || inspect.state.exit_code != 0
            || !inspect.state.error.is_empty()
        {
            return Err(SupervisorError::ContainerMismatch);
        }
        #[cfg(target_os = "linux")]
        if inspect.state.status != DockerContainerStatus::Running {
            return Err(SupervisorError::ContainerMismatch);
        }
        let pid = u32::try_from(inspect.state.pid).map_err(|_| SupervisorError::CgroupMismatch)?;
        let id = container_id.to_owned();
        let config = self.config.clone();
        let lock = Arc::clone(&self.lock);
        let binding = tokio::task::spawn_blocking(move || {
            let (cgroup_path, device, inode) = capture_cgroup(pid, &id)?;
            let binding = SupervisorBinding {
                intent,
                container_id: id,
                cgroup_path,
                cgroup_device: device,
                cgroup_inode: inode,
                memory_bytes: config.memory_bytes,
                cpu_quota_micros: cpu_quota_micros(config.nano_cpus, config.cpu_period_micros)?,
                cpu_period_micros: config.cpu_period_micros,
                pids_limit: config.pids_limit,
            };
            verify_effective_limits(Path::new("/sys/fs/cgroup"), &binding)?;
            lock.persist_cgroup_binding(&binding)?;
            Ok::<_, SupervisorError>(binding)
        })
        .await
        .map_err(|_| SupervisorError::Io)??;

        // The worker cannot run before the full container identity, cgroup inode,
        // and effective hard limits have reached stable storage.
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        self.verify_workspace(&run_state.workspace).await?;
        let lease = self.authorization.verify_live().await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        gate.release(&cancellation, lease).await?;
        let started = Instant::now();
        let mut last_lease_check = started;
        loop {
            let state = match observe_or_interrupt(
                &cancellation,
                started,
                self.config.operation_timeout,
                async {
                    if last_lease_check.elapsed() >= LEASE_CHECK_INTERVAL {
                        self.authorization.verify_live().await?;
                        last_lease_check = Instant::now();
                    }
                    self.inspect_state(container_id).await
                },
            )
            .await
            {
                Err(
                    reason @ (SupervisorError::Cancelled
                    | SupervisorError::TimedOut
                    | SupervisorError::LeaseUnavailable),
                ) => {
                    let proof = self.stop_and_prove(intent, &binding).await?;
                    let lock = Arc::clone(&self.lock);
                    return finish_after_stopped(
                        gate,
                        &mut run_state.container_was_removed,
                        move || lock.resolve_intent(proof),
                        Err(reason),
                    )
                    .await;
                }
                result => result?,
            };
            if !state.running() {
                let proof = self.stop_and_prove(intent, &binding).await?;
                run_state.container_was_removed = true;
                let read_lock = Arc::clone(&self.lock);
                let resolve_lock = Arc::clone(&self.lock);
                let workspace = run_state.workspace.clone();
                let cancellation = cancellation.clone();
                let timeout = self.config.operation_timeout;
                // Own the stop proof until resolution, even if the caller drops
                // this future while the bounded result is being read.
                let result = finish_stopped_in_background(
                    move || {
                        let result = if cancellation.cancelled() {
                            Err(SupervisorError::Cancelled)
                        } else if started.elapsed() >= timeout {
                            Err(SupervisorError::TimedOut)
                        } else {
                            (|| {
                                read_lock.verify_task_workspace(&workspace)?;
                                let bytes = read_bounded_result(workspace.path())?;
                                read_lock.verify_task_workspace(&workspace)?;
                                parse_result(&bytes, intent, stage)
                            })()
                        };
                        if cancellation.cancelled() {
                            Err(SupervisorError::Cancelled)
                        } else if started.elapsed() >= timeout {
                            Err(SupervisorError::TimedOut)
                        } else {
                            result
                        }
                    },
                    move || resolve_lock.resolve_intent(proof),
                )
                .await?;
                gate.allow_removal();
                return result;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Stop verification is idempotent only for the same durable operation.
    /// Missing or ambiguous bindings remain unresolved and never authorize replay.
    pub async fn stop_and_verify(&self, intent: SupervisorIntent) -> Result<(), SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let binding = tokio::task::spawn_blocking(move || {
            if lock.read_intent()? != Some(intent) {
                return Err(SupervisorError::Lock);
            }
            lock.read_binding(intent.operation_id)?
                .ok_or(SupervisorError::AmbiguousContainer)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        if binding.intent != intent {
            return Err(SupervisorError::ContainerMismatch);
        }
        self.stop_and_resolve(intent, &binding).await
    }

    async fn cleanup_unresolved(
        &self,
        intent: SupervisorIntent,
        stage: AgentStage,
        container_id: &str,
        labels: &BTreeMap<String, String>,
        workspace_path: &Path,
    ) -> Result<(), SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let id = container_id.to_owned();
        let binding = tokio::task::spawn_blocking(move || {
            let recorded = lock
                .read_container_binding(intent.operation_id)?
                .ok_or(SupervisorError::AmbiguousContainer)?;
            if recorded.intent != intent || recorded.container_id != id {
                return Err(SupervisorError::ContainerMismatch);
            }
            Ok::<_, SupervisorError>(lock.read_binding(intent.operation_id)?)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        if let Some(binding) = binding {
            if binding.intent != intent || binding.container_id != container_id {
                return Err(SupervisorError::ContainerMismatch);
            }
            return self.stop_and_resolve(intent, &binding).await;
        }

        let inspect = self
            .inspect_bound(container_id, labels, intent, stage, workspace_path)
            .await?;
        if inspect.state.running {
            self.request(
                Method::POST,
                &format!("/containers/{container_id}/kill?signal=KILL"),
                None,
                &[StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED],
            )
            .await?;
            self.wait_stopped(container_id).await?;
        }
        self.request(
            Method::DELETE,
            &format!("/containers/{container_id}?force=false&v=false"),
            None,
            &[StatusCode::NO_CONTENT, StatusCode::NOT_FOUND],
        )
        .await?;
        match inspect_docker_container(&self.config.daemon_socket, container_id).await {
            Err(DockerPreflightError::ContainerUnknown) => Ok(()),
            _ => Err(SupervisorError::DockerResponse),
        }
    }

    async fn stop_and_resolve(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<(), SupervisorError> {
        let proof = self.stop_and_prove(intent, binding).await?;
        let lock = Arc::clone(&self.lock);
        tokio::task::spawn_blocking(move || lock.resolve_intent(proof))
            .await
            .map_err(|_| SupervisorError::Lock)??;
        Ok(())
    }

    async fn persist_container_binding(
        &self,
        intent: SupervisorIntent,
        container_id: &str,
    ) -> Result<(), SupervisorLockError> {
        let lock = Arc::clone(&self.lock);
        let binding = SupervisorContainerBinding {
            intent,
            container_id: container_id.to_owned(),
        };
        tokio::task::spawn_blocking(move || lock.persist_container_binding(&binding))
            .await
            .map_err(|_| SupervisorLockError::Io)?
    }

    async fn stop_and_prove(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<crate::supervisor_lock::VerifiedContainerStop, SupervisorError> {
        let current =
            match inspect_docker_container(&self.config.daemon_socket, &binding.container_id).await
            {
                Ok(current) => current,
                Err(DockerPreflightError::ContainerUnknown) => {
                    return self
                        .read_recorded_container_stop(intent, binding)
                        .await?
                        .ok_or(SupervisorError::AmbiguousContainer);
                }
                Err(error) => return Err(error.into()),
            };

        let recorded_stop = self.read_recorded_container_stop(intent, binding).await?;
        if recorded_stop.is_some() && current.running() {
            // A container that became runnable after a durable stop receipt is
            // an identity/state conflict; do not create a new receipt for it.
            return Err(SupervisorError::ContainerMismatch);
        }
        if current.running() {
            self.request(
                Method::POST,
                &format!("/containers/{}/kill?signal=KILL", binding.container_id),
                None,
                &[StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED],
            )
            .await?;
            self.wait_stopped(&binding.container_id).await?;
        }
        let stopped =
            inspect_docker_container(&self.config.daemon_socket, &binding.container_id).await?;
        let proof = self
            .verify_container_stopped(intent, binding, &stopped)
            .await?;
        self.request(
            Method::DELETE,
            &format!("/containers/{}?force=false&v=false", binding.container_id),
            None,
            &[StatusCode::NO_CONTENT, StatusCode::NOT_FOUND],
        )
        .await?;
        match inspect_docker_container(&self.config.daemon_socket, &binding.container_id).await {
            Err(DockerPreflightError::ContainerUnknown) => {}
            _ => return Err(SupervisorError::DockerResponse),
        }
        Ok(proof)
    }

    async fn read_recorded_container_stop(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<Option<crate::supervisor_lock::VerifiedContainerStop>, SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let binding = binding.clone();
        tokio::task::spawn_blocking(move || lock.read_recorded_container_stop(intent, &binding))
            .await
            .map_err(|_| SupervisorError::Lock)?
            .map_err(Into::into)
    }

    async fn verify_container_stopped(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
        docker_state: &DockerContainerState,
    ) -> Result<crate::supervisor_lock::VerifiedContainerStop, SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let binding = binding.clone();
        let docker_state = docker_state.clone();
        tokio::task::spawn_blocking(move || {
            lock.verify_container_stopped(intent, &binding, &docker_state)
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
        .map_err(Into::into)
    }

    async fn wait_stopped(&self, id: &str) -> Result<(), SupervisorError> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if !self.inspect_state(id).await?.running() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(SupervisorError::DockerTimeout)
    }

    async fn create_container(
        &self,
        intent: SupervisorIntent,
        stage: AgentStage,
        labels: &BTreeMap<String, String>,
        gate_path: &Path,
        workspace_path: &Path,
    ) -> Result<String, SupervisorError> {
        let source = self
            .config
            .source
            .path()
            .to_str()
            .ok_or(SupervisorError::InvalidConfiguration)?;
        let workspace = workspace_path
            .to_str()
            .ok_or(SupervisorError::InvalidConfiguration)?;
        let gate = gate_path
            .to_str()
            .ok_or(SupervisorError::InvalidConfiguration)?;
        let outcome = if stage == AgentStage::Review {
            "approved"
        } else {
            "completed"
        };
        let body = json!({
            "Image": self.config.image,
            "Entrypoint": ["/bin/sh", "-c", MOCK_BOOTSTRAP],
            "Cmd": [],
            "User": "0:0",
            "Env": [
                format!("MIPSORCU_TASK_ID={}", intent.task_id),
                format!("MIPSORCU_OPERATION_ID={}", intent.operation_id),
                format!("MIPSORCU_ATTEMPT={}", intent.attempt),
                format!("MIPSORCU_STAGE={}", stage_name(stage)),
                format!("MIPSORCU_OUTCOME={outcome}"),
            ],
            "Labels": labels,
            "WorkingDir": "/workspace",
            "Healthcheck": { "Test": ["NONE"] },
            "HostConfig": {
                "NetworkMode": "none",
                "ReadonlyRootfs": true,
                "Privileged": false,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "Memory": self.config.memory_bytes,
                "CpuPeriod": self.config.cpu_period_micros,
                "CpuQuota": docker_cpu_quota(self.config.nano_cpus, self.config.cpu_period_micros)?,
                "PidsLimit": self.config.pids_limit,
                "Init": true,
                "RestartPolicy": { "Name": "no" },
                "Binds": [
                    format!("{source}:/source:ro"),
                    format!("{workspace}:/workspace:rw"),
                    format!("{gate}:{GATE_PATH}:ro"),
                ],
            }
        });
        let response = self
            .request(
                Method::POST,
                "/containers/create",
                Some(body),
                &[StatusCode::CREATED],
            )
            .await?;
        let created: CreateResponse =
            serde_json::from_slice(&response).map_err(|_| SupervisorError::DockerResponse)?;
        validate_container_id(&created.id)?;
        Ok(created.id)
    }

    async fn reconcile_uncertain_create(
        &self,
        intent: SupervisorIntent,
        stage: AgentStage,
        labels: &BTreeMap<String, String>,
        gate: &mut Gate,
        request: CreateRequestFailure,
        workspace_path: &Path,
    ) -> SupervisorError {
        // The container may exist even when read-only reconciliation cannot
        // identify it; preserve its closed start gate for later investigation.
        gate.keep();
        let unresolved = |reconciliation| {
            SupervisorError::CreateUnresolved(UnresolvedCreate {
                request,
                reconciliation,
            })
        };
        let observed = match observe_docker_intent(&self.config.daemon_socket, &intent).await {
            Ok(Some(observed)) => observed,
            Ok(None) => return unresolved(CreateReconciliation::NoCandidate),
            Err(error) => return unresolved(CreateReconciliation::ObservationRejected(error)),
        };
        let container_id = observed.id();
        if self
            .inspect_bound(container_id, labels, intent, stage, workspace_path)
            .await
            .is_err()
        {
            return unresolved(CreateReconciliation::InspectRejected);
        }
        if let Err(error) = self.persist_container_binding(intent, container_id).await {
            return unresolved(CreateReconciliation::BindingRejected(error));
        }
        gate.keep();
        unresolved(CreateReconciliation::CandidateRecorded)
    }

    async fn inspect_bound(
        &self,
        container_id: &str,
        labels: &BTreeMap<String, String>,
        intent: SupervisorIntent,
        stage: AgentStage,
        workspace_path: &Path,
    ) -> Result<InspectResponse, SupervisorError> {
        let inspect = self.inspect_full(container_id).await?;
        let container_id = container_id.to_owned();
        let labels = labels.clone();
        let config = self.config.clone();
        let workspace_path = workspace_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            validate_inspect(
                &inspect,
                &container_id,
                &labels,
                &config,
                intent,
                stage,
                &workspace_path,
            )?;
            Ok(inspect)
        })
        .await
        .map_err(|_| SupervisorError::Io)?
    }

    async fn inspect_full(&self, id: &str) -> Result<InspectResponse, SupervisorError> {
        validate_container_id(id)?;
        let response = self
            .request(
                Method::GET,
                &format!("/containers/{id}/json"),
                None,
                &[StatusCode::OK],
            )
            .await?;
        serde_json::from_slice(&response).map_err(|_| SupervisorError::DockerResponse)
    }

    async fn inspect_state(&self, id: &str) -> Result<DockerContainerState, SupervisorError> {
        inspect_docker_container(&self.config.daemon_socket, id)
            .await
            .map_err(Into::into)
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        expected: &[StatusCode],
    ) -> Result<Vec<u8>, SupervisorError> {
        let url = format!("http://localhost{path}");
        let mut request = self.client.request(method, url);
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").json(&body);
        }
        let response = tokio::time::timeout(DOCKER_TIMEOUT, request.send())
            .await
            .map_err(|_| SupervisorError::DockerTimeout)?
            .map_err(|_| SupervisorError::DockerUnavailable)?;
        if !expected.contains(&response.status()) {
            return Err(SupervisorError::DockerResponse);
        }
        if response
            .content_length()
            .is_some_and(|size| size > MAX_API_BYTES as u64)
        {
            return Err(SupervisorError::DockerResponse);
        }
        let mut body = Vec::new();
        let mut stream = response;
        while let Some(chunk) = stream
            .chunk()
            .await
            .map_err(|_| SupervisorError::DockerUnavailable)?
        {
            if chunk.len() > MAX_API_BYTES.saturating_sub(body.len()) {
                return Err(SupervisorError::DockerResponse);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// Container-derived, task-bound outcome. It carries no generated content or secrets.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MockAgentResult {
    pub task_id: Uuid,
    pub operation_id: Uuid,
    pub attempt: u32,
    pub stage: AgentStage,
    pub outcome: MockOutcome,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum MockOutcome {
    Completed,
    Approved,
}

#[derive(Deserialize)]
struct CreateResponse {
    #[serde(rename = "Id")]
    id: String,
}

#[derive(Deserialize)]
struct InspectResponse {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Config")]
    config: InspectConfig,
    #[serde(rename = "HostConfig")]
    host_config: InspectHostConfig,
    #[serde(rename = "State")]
    state: InspectState,
    #[serde(rename = "Mounts")]
    mounts: Vec<InspectMount>,
}

#[derive(Deserialize)]
struct InspectConfig {
    #[serde(rename = "Image")]
    image: String,
    #[serde(rename = "Labels")]
    labels: BTreeMap<String, String>,
    #[serde(rename = "Entrypoint")]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "Cmd")]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Env")]
    env: Vec<String>,
    #[serde(rename = "User")]
    user: String,
    #[serde(rename = "WorkingDir")]
    working_dir: String,
    #[serde(rename = "Healthcheck")]
    healthcheck: Option<Value>,
    #[serde(rename = "Volumes")]
    volumes: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
struct InspectHostConfig {
    #[serde(rename = "NetworkMode")]
    network_mode: String,
    #[serde(rename = "ReadonlyRootfs")]
    readonly_rootfs: bool,
    #[serde(rename = "Privileged")]
    privileged: bool,
    #[serde(rename = "Memory")]
    memory: u64,
    #[serde(rename = "NanoCpus")]
    nano_cpus: u64,
    #[serde(rename = "PidsLimit")]
    pids_limit: Option<i64>,
    #[serde(rename = "CpuPeriod")]
    cpu_period: u64,
    #[serde(rename = "CpuQuota")]
    cpu_quota: i64,
    #[serde(rename = "CapDrop")]
    cap_drop: Vec<String>,
    #[serde(rename = "SecurityOpt")]
    security_opt: Vec<String>,
    #[serde(rename = "Init")]
    init: Option<bool>,
    #[serde(rename = "RestartPolicy")]
    restart_policy: InspectRestartPolicy,
}

#[derive(Deserialize)]
struct InspectRestartPolicy {
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Deserialize)]
struct InspectMount {
    #[serde(rename = "Type")]
    mount_type: String,
    #[serde(rename = "Source")]
    source: String,
    #[serde(rename = "Destination")]
    destination: String,
    #[serde(rename = "Mode")]
    mode: String,
    #[serde(rename = "RW")]
    writable: bool,
}

#[derive(Deserialize)]
struct InspectState {
    #[cfg(target_os = "linux")]
    #[serde(rename = "Status")]
    status: DockerContainerStatus,
    #[serde(rename = "Running")]
    running: bool,
    #[serde(rename = "Paused")]
    paused: bool,
    #[serde(rename = "Restarting")]
    restarting: bool,
    #[serde(rename = "OOMKilled")]
    oom_killed: bool,
    #[serde(rename = "Dead")]
    dead: bool,
    #[serde(rename = "Pid")]
    pid: i64,
    #[serde(rename = "ExitCode")]
    exit_code: i32,
    #[serde(rename = "Error")]
    error: String,
    #[serde(rename = "StartedAt")]
    _started_at: String,
    #[serde(rename = "FinishedAt")]
    _finished_at: String,
}

fn cpu_quota_micros(nano_cpus: u64, period_micros: u64) -> Result<u64, SupervisorError> {
    let quota = u128::from(nano_cpus)
        .checked_mul(u128::from(period_micros))
        .ok_or(SupervisorError::InvalidConfiguration)?
        / 1_000_000_000;
    u64::try_from(quota).map_err(|_| SupervisorError::InvalidConfiguration)
}

fn docker_cpu_quota(nano_cpus: u64, period_micros: u64) -> Result<i64, SupervisorError> {
    let quota = cpu_quota_micros(nano_cpus, period_micros)?;
    if quota < 1_000 {
        return Err(SupervisorError::InvalidConfiguration);
    }
    i64::try_from(quota).map_err(|_| SupervisorError::InvalidConfiguration)
}

fn validate_cpu_limits(nano_cpus: u64, period_micros: u64) -> Result<(), SupervisorError> {
    if nano_cpus == 0 || !(1_000..=1_000_000).contains(&period_micros) {
        return Err(SupervisorError::InvalidConfiguration);
    }
    docker_cpu_quota(nano_cpus, period_micros).map(|_| ())
}

fn expected_gate_path(
    state_directory: &Path,
    labels: &BTreeMap<String, String>,
) -> Result<PathBuf, SupervisorError> {
    let operation_id = labels
        .get(INTENT_OPERATION_LABEL)
        .ok_or(SupervisorError::ContainerMismatch)?;
    Ok(state_directory.join(format!("{GATE_FILE_PREFIX}{operation_id}")))
}

fn expected_mock_env(intent: SupervisorIntent, stage: AgentStage) -> [String; 5] {
    let outcome = if stage == AgentStage::Review {
        "approved"
    } else {
        "completed"
    };
    [
        format!("MIPSORCU_TASK_ID={}", intent.task_id),
        format!("MIPSORCU_OPERATION_ID={}", intent.operation_id),
        format!("MIPSORCU_ATTEMPT={}", intent.attempt),
        format!("MIPSORCU_STAGE={}", stage_name(stage)),
        format!("MIPSORCU_OUTCOME={outcome}"),
    ]
}

fn environment_matches(actual: &[String], expected: &[String; 5]) -> bool {
    actual.len() == expected.len() && expected.iter().all(|value| actual.contains(value))
}

fn validate_config(config: &MockContainerConfig) -> Result<(), SupervisorError> {
    let digest = config.image.split_once("@sha256:");
    if config.daemon_socket.as_os_str().is_empty()
        || digest.is_none_or(|(repo, hash)| {
            repo.is_empty()
                || hash.len() != 64
                || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        || config.memory_bytes < 32 * 1024 * 1024
        || config.pids_limit == 0
        || validate_cpu_limits(config.nano_cpus, config.cpu_period_micros).is_err()
        || config.operation_timeout.is_zero()
        || config.operation_timeout > Duration::from_secs(60 * 60)
        || !config.state_directory.is_absolute()
        || !config.workspace.is_absolute()
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    let source = config
        .source
        .path()
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let workspace = config
        .workspace
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let state = config
        .state_directory
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    if source == workspace
        || source.starts_with(&workspace)
        || workspace.starts_with(&source)
        || source == state
        || source.starts_with(&state)
        || state.starts_with(&source)
        || workspace == state
        || workspace.starts_with(&state)
        || state.starts_with(&workspace)
    {
        return Err(SupervisorError::UnsafeWorkspace);
    }
    let metadata =
        fs::symlink_metadata(&workspace).map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let source_metadata = fs::metadata(&source).map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let state_metadata = fs::metadata(&state).map_err(|_| SupervisorError::UnsafeWorkspace)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.mode() & 0o7777 != 0o700
        || (metadata.dev(), metadata.ino()) == (source_metadata.dev(), source_metadata.ino())
        || (metadata.dev(), metadata.ino()) == (state_metadata.dev(), state_metadata.ino())
        || (source_metadata.dev(), source_metadata.ino())
            == (state_metadata.dev(), state_metadata.ino())
    {
        return Err(SupervisorError::UnsafeWorkspace);
    }
    Ok(())
}

fn verify_delegated_cgroup_controllers(root: &Path) -> Result<(), SupervisorError> {
    let metadata = fs::symlink_metadata(root).map_err(|_| SupervisorError::CgroupUnavailable)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(SupervisorError::CgroupUnavailable);
    }
    let controllers = fs::read_to_string(root.join("cgroup.controllers"))
        .map_err(|_| SupervisorError::CgroupUnavailable)?;
    for required in ["cpu", "memory", "pids"] {
        if !controllers
            .split_ascii_whitespace()
            .any(|controller| controller == required)
        {
            return Err(SupervisorError::MissingCgroupController);
        }
    }
    Ok(())
}

fn capture_cgroup(pid: u32, container_id: &str) -> Result<(String, u64, u64), SupervisorError> {
    validate_container_id(container_id)?;
    let cgroups = fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map_err(|_| SupervisorError::CgroupUnavailable)?;
    let path = cgroups
        .lines()
        .find_map(|line| {
            let mut fields = line.splitn(3, ':');
            (fields.next() == Some("0") && fields.next() == Some(""))
                .then(|| fields.next())
                .flatten()
        })
        .ok_or(SupervisorError::CgroupUnavailable)?;
    if !path.contains(container_id) || !path.starts_with('/') || path.contains("..") {
        return Err(SupervisorError::CgroupMismatch);
    }
    let relative = Path::new(path)
        .strip_prefix("/")
        .map_err(|_| SupervisorError::CgroupMismatch)?;
    let full = Path::new("/sys/fs/cgroup").join(relative);
    let metadata = fs::symlink_metadata(&full).map_err(|_| SupervisorError::CgroupUnavailable)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(SupervisorError::CgroupMismatch);
    }
    Ok((path.to_owned(), metadata.dev(), metadata.ino()))
}

fn verify_effective_limits(
    root: &Path,
    binding: &SupervisorBinding,
) -> Result<(), SupervisorError> {
    verify_delegated_cgroup_controllers(root)?;
    let relative = Path::new(&binding.cgroup_path)
        .strip_prefix("/")
        .map_err(|_| SupervisorError::CgroupMismatch)?;
    let cgroup = root.join(relative);
    let metadata = fs::symlink_metadata(&cgroup).map_err(|_| SupervisorError::CgroupUnavailable)?;
    if metadata.dev() != binding.cgroup_device
        || metadata.ino() != binding.cgroup_inode
        || metadata.file_type().is_symlink()
    {
        return Err(SupervisorError::CgroupMismatch);
    }
    let memory = fs::read_to_string(cgroup.join("memory.max"))
        .map_err(|_| SupervisorError::CgroupUnavailable)?
        .trim()
        .parse::<u64>()
        .map_err(|_| SupervisorError::ResourceLimitMismatch)?;
    let cpu = fs::read_to_string(cgroup.join("cpu.max"))
        .map_err(|_| SupervisorError::CgroupUnavailable)?;
    let mut cpu_fields = cpu.split_ascii_whitespace();
    let quota = cpu_fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(SupervisorError::ResourceLimitMismatch)?;
    let period = cpu_fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or(SupervisorError::ResourceLimitMismatch)?;
    let pids = fs::read_to_string(cgroup.join("pids.max"))
        .map_err(|_| SupervisorError::CgroupUnavailable)?
        .trim()
        .parse::<u64>()
        .map_err(|_| SupervisorError::ResourceLimitMismatch)?;
    if memory > binding.memory_bytes
        || u128::from(quota) * u128::from(binding.cpu_period_micros)
            > u128::from(binding.cpu_quota_micros) * u128::from(period)
        || pids > binding.pids_limit
    {
        return Err(SupervisorError::ResourceLimitMismatch);
    }
    Ok(())
}

fn validate_inspect(
    inspect: &InspectResponse,
    requested_id: &str,
    labels: &BTreeMap<String, String>,
    config: &MockContainerConfig,
    intent: SupervisorIntent,
    stage: AgentStage,
    workspace_path: &Path,
) -> Result<(), SupervisorError> {
    let expected_entrypoint = [
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        MOCK_BOOTSTRAP.to_owned(),
    ];
    let expected_source = config
        .source
        .path()
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let expected_workspace = workspace_path
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let expected_gate = expected_gate_path(&config.state_directory, labels)?;
    let expected_gate = expected_gate
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let expected_env = expected_mock_env(intent, stage);
    let env_identity_matches = environment_matches(&inspect.config.env, &expected_env);
    let expected_mounts = [
        (expected_source, "/source", false),
        (expected_workspace, "/workspace", true),
        (expected_gate, GATE_PATH, false),
    ];
    let mounts_match = inspect.mounts.len() == expected_mounts.len()
        && expected_mounts
            .iter()
            .all(|(source, destination, writable)| {
                inspect
                    .mounts
                    .iter()
                    .filter(|mount| {
                        mount.mount_type == "bind"
                            && Path::new(&mount.source).canonicalize().ok().as_ref() == Some(source)
                            && mount.destination == *destination
                            && mount.writable == *writable
                            && mount.mode == if *writable { "rw" } else { "ro" }
                    })
                    .count()
                    == 1
            });
    let healthcheck_disabled = inspect
        .config
        .healthcheck
        .as_ref()
        .and_then(|healthcheck| healthcheck.get("Test"))
        .and_then(Value::as_array)
        .is_some_and(|test| test.len() == 1 && test[0] == "NONE");
    if inspect.id != requested_id
        || inspect.config.image != config.image
        || &inspect.config.labels != labels
        || inspect.config.entrypoint.as_deref() != Some(expected_entrypoint.as_slice())
        || inspect
            .config
            .cmd
            .as_deref()
            .is_some_and(|cmd| !cmd.is_empty())
        || inspect.config.user != "0:0"
        || inspect.config.working_dir != "/workspace"
        || !env_identity_matches
        || inspect
            .config
            .volumes
            .as_ref()
            .is_some_and(|volumes| !volumes.is_empty())
        || !healthcheck_disabled
        || !mounts_match
        || inspect.host_config.network_mode != "none"
        || !inspect.host_config.readonly_rootfs
        || inspect.host_config.privileged
        || inspect.host_config.cap_drop != ["ALL"]
        || inspect.host_config.security_opt != ["no-new-privileges:true"]
        || inspect.host_config.init != Some(true)
        || inspect.host_config.restart_policy.name != "no"
        || inspect.host_config.memory != config.memory_bytes
        || inspect.host_config.nano_cpus != 0
        || inspect.host_config.cpu_period != config.cpu_period_micros
        || inspect.host_config.cpu_quota
            != docker_cpu_quota(config.nano_cpus, config.cpu_period_micros)?
        || inspect.host_config.pids_limit != i64::try_from(config.pids_limit).ok()
    {
        return Err(SupervisorError::ContainerMismatch);
    }
    Ok(())
}

fn validate_container_id(id: &str) -> Result<(), SupervisorError> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(SupervisorError::ContainerMismatch);
    }
    Ok(())
}

fn create_failure(error: &SupervisorError) -> CreateRequestFailure {
    match error {
        SupervisorError::DockerTimeout => CreateRequestFailure::Timeout,
        SupervisorError::DockerUnavailable => CreateRequestFailure::Transport,
        SupervisorError::ContainerMismatch => CreateRequestFailure::InvalidIdentity,
        _ => CreateRequestFailure::Response,
    }
}

async fn observe_or_interrupt<T>(
    cancellation: &Cancellation,
    started: Instant,
    timeout: Duration,
    observation: impl Future<Output = Result<T, SupervisorError>>,
) -> Result<T, SupervisorError> {
    tokio::pin!(observation);
    loop {
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        tokio::select! {
            result = &mut observation => {
                // Do not accept a result that raced cancellation or the deadline.
                if cancellation.cancelled() {
                    return Err(SupervisorError::Cancelled);
                }
                if started.elapsed() >= timeout {
                    return Err(SupervisorError::TimedOut);
                }
                return result;
            }
            _ = tokio::time::sleep(remaining.min(Duration::from_millis(50))) => {}
        }
    }
}

async fn finish_stopped_in_background<T: Send + 'static>(
    prepare: impl FnOnce() -> Result<T, SupervisorError> + Send + 'static,
    resolve: impl FnOnce() -> Result<(), SupervisorLockError> + Send + 'static,
) -> Result<Result<T, SupervisorError>, SupervisorError> {
    tokio::task::spawn_blocking(move || {
        let result = prepare();
        resolve()?;
        Ok::<_, SupervisorError>(result)
    })
    .await
    .map_err(|_| SupervisorError::Lock)?
}

async fn finish_after_stopped<T>(
    gate: &mut Gate,
    container_was_removed: &mut bool,
    resolve_intent: impl FnOnce() -> Result<(), SupervisorLockError> + Send + 'static,
    result: Result<T, SupervisorError>,
) -> Result<T, SupervisorError> {
    *container_was_removed = true;
    tokio::task::spawn_blocking(resolve_intent)
        .await
        .map_err(|_| SupervisorError::Lock)??;
    gate.allow_removal();
    result
}

fn stage_name(stage: AgentStage) -> &'static str {
    match stage {
        AgentStage::Plan => "plan",
        AgentStage::Implement => "implement",
        AgentStage::Validate => "validate",
        AgentStage::Review => "review",
    }
}

fn parse_result(
    bytes: &[u8],
    intent: SupervisorIntent,
    stage: AgentStage,
) -> Result<MockAgentResult, SupervisorError> {
    let result: MockAgentResult =
        serde_json::from_slice(bytes).map_err(|_| SupervisorError::OutputInvalid)?;
    let expected_outcome = if stage == AgentStage::Review {
        MockOutcome::Approved
    } else {
        MockOutcome::Completed
    };
    if result.task_id != intent.task_id
        || result.operation_id != intent.operation_id
        || result.attempt != intent.attempt
        || result.stage != stage
        || result.outcome != expected_outcome
    {
        return Err(SupervisorError::OutputInvalid);
    }
    Ok(result)
}

fn read_bounded_result(workspace: &Path) -> Result<Vec<u8>, SupervisorError> {
    let path = workspace.join(".mipsorcu-result.json");
    let before = fs::symlink_metadata(&path).map_err(|_| SupervisorError::OutputInvalid)?;
    if !before.is_file()
        || before.file_type().is_symlink()
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > MAX_RESULT_BYTES as u64
    {
        return Err(SupervisorError::OutputInvalid);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc_no_follow())
        .open(&path)
        .map_err(|_| SupervisorError::OutputInvalid)?;
    let opened = file
        .metadata()
        .map_err(|_| SupervisorError::OutputInvalid)?;
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err(SupervisorError::OutputInvalid);
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    file.take((MAX_RESULT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| SupervisorError::OutputInvalid)?;
    if bytes.len() != before.len() as usize || bytes.len() > MAX_RESULT_BYTES {
        return Err(SupervisorError::OutputInvalid);
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn libc_no_follow() -> i32 {
    0x20000
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GateCreateFailure {
    error: SupervisorError,
    safe_to_resolve: bool,
}

fn create_gate(state_directory: &Path, operation_id: Uuid) -> Result<Gate, GateCreateFailure> {
    create_gate_with_sync(
        state_directory,
        operation_id,
        File::sync_all,
        File::sync_all,
    )
}

fn create_gate_with_sync<F, D>(
    state_directory: &Path,
    operation_id: Uuid,
    mut sync_file: F,
    mut sync_directory: D,
) -> Result<Gate, GateCreateFailure>
where
    F: FnMut(&File) -> std::io::Result<()>,
    D: FnMut(&File) -> std::io::Result<()>,
{
    let directory = File::open(state_directory).map_err(|_| GateCreateFailure {
        error: SupervisorError::Io,
        safe_to_resolve: false,
    })?;
    let directory_metadata = directory.metadata().map_err(|_| GateCreateFailure {
        error: SupervisorError::Io,
        safe_to_resolve: false,
    })?;
    let current_directory =
        fs::symlink_metadata(state_directory).map_err(|_| GateCreateFailure {
            error: SupervisorError::Io,
            safe_to_resolve: false,
        })?;
    if !same_file(&directory_metadata, &current_directory) {
        return Err(GateCreateFailure {
            error: SupervisorError::Io,
            safe_to_resolve: false,
        });
    }
    let path = state_directory.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|_| GateCreateFailure {
            error: SupervisorError::Io,
            safe_to_resolve: false,
        })?;
    let sync_result = sync_file(&file).and_then(|()| {
        let current_directory = fs::symlink_metadata(state_directory)?;
        if !same_file(&directory_metadata, &current_directory) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                "state directory identity changed",
            ));
        }
        sync_directory(&directory)
    });
    if sync_result.is_err() {
        let safe_to_resolve = remove_created_gate_if_same(
            &path,
            &file,
            state_directory,
            &directory,
            &directory_metadata,
        );
        return Err(GateCreateFailure {
            error: SupervisorError::Io,
            safe_to_resolve,
        });
    }
    Ok(Gate {
        path,
        file: Some(file),
        _lock_guard: None,
        removal_allowed: true,
        released: false,
    })
}

fn remove_created_gate_if_same(
    path: &Path,
    file: &File,
    state_directory: &Path,
    directory: &File,
    expected_directory: &fs::Metadata,
) -> bool {
    let Ok(opened_directory) = directory.metadata() else {
        return false;
    };
    let Ok(current_directory) = fs::symlink_metadata(state_directory) else {
        return false;
    };
    if !same_file(expected_directory, &opened_directory)
        || !same_file(&opened_directory, &current_directory)
    {
        return false;
    }
    let Ok(before) = fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(opened) = file.metadata() else {
        return false;
    };
    if !before.is_file()
        || before.file_type().is_symlink()
        || before.nlink() != 1
        || before.mode() & 0o7777 != 0o600
        || !same_file(&before, &opened)
    {
        return false;
    }
    if fs::remove_file(path).is_err() {
        return false;
    }
    let Ok(directory_after) = directory.metadata() else {
        return false;
    };
    let Ok(path_directory_after) = fs::symlink_metadata(state_directory) else {
        return false;
    };
    if !same_file(expected_directory, &directory_after)
        || !same_file(&directory_after, &path_directory_after)
        || !matches!(
            fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    {
        return false;
    }
    directory.sync_all().is_ok()
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    (left.dev(), left.ino()) == (right.dev(), right.ino())
}

struct Gate {
    path: PathBuf,
    file: Option<File>,
    // Keeps the cross-process supervisor lock alive through asynchronous
    // gate ownership and any detached blocking cleanup.
    _lock_guard: Option<Arc<SupervisorLock>>,
    removal_allowed: bool,
    released: bool,
}

impl Gate {
    fn path(&self) -> &Path {
        &self.path
    }
    async fn release(
        &mut self,
        cancellation: &Cancellation,
        lease: WorkerLeaseWindow,
    ) -> Result<(), SupervisorError> {
        let mut file = self.file.take().ok_or(SupervisorError::Io)?;
        let lock = self._lock_guard.clone();
        let cancellation = cancellation.clone();
        let (file, attempted, result) = tokio::task::spawn_blocking(move || {
            let _guard = lock;
            if cancellation.cancelled() {
                return (file, false, Err(SupervisorError::Cancelled));
            }
            if let Err(error) = lease.require_current() {
                return (file, false, Err(error));
            }
            let result = file
                .write_all(b"1")
                .and_then(|()| file.sync_all())
                .map_err(|_| SupervisorError::Io);
            (file, true, result)
        })
        .await
        .map_err(|_| SupervisorError::Io)?;
        self.file = Some(file);
        self.released |= attempted;
        result
    }
    fn keep(&mut self) {
        self.removal_allowed = false;
    }
    fn allow_removal(&mut self) {
        self.removal_allowed = true;
    }

    #[cfg(test)]
    fn cleanup_if_allowed(&self) {
        if self.removal_allowed || self.released {
            self.remove_checked();
        }
    }

    fn remove_checked(&self) {
        if let (Some(file), Some(parent)) = (self.file.as_ref(), self.path.parent()) {
            if let Ok(directory) = File::open(parent) {
                if let Ok(metadata) = directory.metadata() {
                    let _ = remove_created_gate_if_same(
                        &self.path, file, parent, &directory, &metadata,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        fs,
        io::{BufRead, BufReader, Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
        path::{Path, PathBuf},
        sync::Arc,
        thread,
        time::{Duration, Instant},
    };

    use reqwest::{Client, redirect::Policy, retry};
    use serde_json::json;
    use uuid::Uuid;

    use crate::{
        agent::{AgentStage, Cancellation},
        docker_preflight::{
            INTENT_ATTEMPT_LABEL, INTENT_FENCING_LABEL, INTENT_OPERATION_LABEL, INTENT_TASK_LABEL,
        },
        source_snapshot::synthetic_snapshot,
        supervisor_lock::{SupervisorIntent, SupervisorLockError, acquire},
    };

    use super::{
        CreateReconciliation, GATE_FILE_PREFIX, MockContainerConfig, RootlessMockWorker,
        SupervisorError, WorkerAuthorization, cpu_quota_micros, docker_cpu_quota,
        environment_matches, expected_gate_path, expected_mock_env, validate_cpu_limits,
    };

    #[test]
    fn cpu_quota_uses_nanocpus_and_period() {
        assert_eq!(cpu_quota_micros(1_000_000_000, 100_000), Ok(100_000));
        assert_eq!(cpu_quota_micros(500_000_000, 100_000), Ok(50_000));
        assert_eq!(
            cpu_quota_micros(u64::MAX, u64::MAX),
            Err(SupervisorError::InvalidConfiguration)
        );
    }

    #[test]
    fn cpu_limits_enforce_docker_period_and_quota_bounds() {
        assert_eq!(validate_cpu_limits(1_000_000_000, 1_000), Ok(()));
        assert_eq!(validate_cpu_limits(1_000_000_000, 1_000_000), Ok(()));
        assert_eq!(
            validate_cpu_limits(999_999_999, 1_000),
            Err(SupervisorError::InvalidConfiguration)
        );
        assert_eq!(
            validate_cpu_limits(1_000_000_000, 999),
            Err(SupervisorError::InvalidConfiguration)
        );
        assert_eq!(
            validate_cpu_limits(1_000_000_000, 1_000_001),
            Err(SupervisorError::InvalidConfiguration)
        );
        assert_eq!(
            docker_cpu_quota(i64::MAX as u64 + 1, 1_000_000_000),
            Err(SupervisorError::InvalidConfiguration)
        );
    }

    #[test]
    fn gate_path_uses_the_docker_operation_label() {
        let operation_id = "12345678-1234-1234-1234-123456789abc";
        let labels = BTreeMap::from([(INTENT_OPERATION_LABEL.to_owned(), operation_id.to_owned())]);

        assert_eq!(
            expected_gate_path(Path::new("/state"), &labels),
            Ok(PathBuf::from(format!(
                "/state/{GATE_FILE_PREFIX}{operation_id}"
            )))
        );
    }

    #[test]
    fn inspect_environment_must_match_the_requested_stage() {
        let intent = SupervisorIntent {
            task_id: Uuid::parse_str("12345678-1234-1234-1234-123456789abc").expect("uuid"),
            operation_id: Uuid::parse_str("aaaaaaaa-1234-1234-1234-123456789abc").expect("uuid"),
            attempt: 1,
            fencing_token: 1,
        };
        let requested = expected_mock_env(intent, AgentStage::Plan);
        let inspect_plan = expected_mock_env(intent, AgentStage::Plan);
        let inspect_implement = expected_mock_env(intent, AgentStage::Implement);

        assert!(environment_matches(&inspect_plan, &requested));
        assert!(!environment_matches(&inspect_implement, &requested));
    }

    #[tokio::test]
    async fn released_gate_remains_until_owner_is_dropped() {
        let directory = std::env::temp_dir().join(format!("mipsorcu-gate-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        let _directory = TempDirectory(directory.clone());
        let operation_id = Uuid::new_v4();

        let mut gate = super::create_gate(&directory, operation_id).expect("create gate");
        let path = gate.path().to_path_buf();
        gate.release(
            &Cancellation::default(),
            super::WorkerLeaseWindow::Synthetic,
        )
        .await
        .expect("release gate");
        assert!(path.is_file());

        gate.cleanup_if_allowed();
        drop(gate);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn gate_stays_closed_when_lease_expires_before_blocking_write() {
        let directory = std::env::temp_dir().join(format!("mipsorcu-gate-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        let _directory = TempDirectory(directory.clone());
        let mut gate = super::create_gate(&directory, Uuid::new_v4()).expect("create gate");
        gate.keep();
        let expired = super::WorkerLeaseWindow::Until(std::time::Instant::now());

        assert_eq!(
            gate.release(&Cancellation::default(), expired).await,
            Err(SupervisorError::LeaseUnavailable)
        );
        assert_eq!(fs::metadata(gate.path()).expect("stat gate").len(), 0);
        assert!(!gate.released);
    }

    #[test]
    fn implicit_drop_of_a_retained_gate_performs_no_cleanup() {
        let directory = std::env::temp_dir().join(format!("mipsorcu-gate-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        let _directory = TempDirectory(directory.clone());
        let operation_id = Uuid::new_v4();
        let path = directory.join(format!("{GATE_FILE_PREFIX}{operation_id}"));

        let mut gate = super::create_gate(&directory, operation_id).expect("create gate");
        gate.keep();
        drop(gate);

        assert!(
            path.is_file(),
            "implicit drop must preserve a retained gate"
        );
    }

    #[test]
    fn gate_sync_failures_cleanup_only_the_created_file_before_safe_resolution() {
        for fail_file_sync in [true, false] {
            let directory =
                std::env::temp_dir().join(format!("mipsorcu-gate-sync-test-{}", Uuid::new_v4()));
            fs::create_dir(&directory).expect("create unique temp directory");
            let _directory = TempDirectory(directory.clone());
            let operation_id = Uuid::new_v4();
            let path = directory.join(format!("{}{}", GATE_FILE_PREFIX, operation_id));
            let result = super::create_gate_with_sync(
                &directory,
                operation_id,
                |file| {
                    if fail_file_sync {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            "injected file sync failure",
                        ))
                    } else {
                        file.sync_all()
                    }
                },
                |directory| {
                    if fail_file_sync {
                        directory.sync_all()
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            "injected directory sync failure",
                        ))
                    }
                },
            );
            let failure = result
                .err()
                .expect("injected gate sync failure should be returned");
            assert!(failure.safe_to_resolve);
            assert!(
                !path.exists(),
                "created gate must be removed after verified cleanup"
            );
        }

        let directory =
            std::env::temp_dir().join(format!("mipsorcu-gate-existing-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        let _directory = TempDirectory(directory.clone());
        let operation_id = Uuid::new_v4();
        let path = directory.join(format!("{}{}", GATE_FILE_PREFIX, operation_id));
        fs::write(&path, b"preserve").expect("create preexisting gate");
        let failure = super::create_gate(&directory, operation_id)
            .err()
            .expect("existing gate must block creation");
        assert!(!failure.safe_to_resolve);
        assert_eq!(fs::read(path).expect("read preserved gate"), b"preserve");
    }

    #[test]
    fn gate_keeps_supervisor_lock_alive_through_detached_cleanup() {
        let directory =
            std::env::temp_dir().join(format!("mipsorcu-gate-lock-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("protect test directory");
        let _directory = TempDirectory(directory.clone());
        let lock = Arc::new(acquire(&directory).expect("acquire test supervisor lock"));
        let mut gate = super::create_gate(&directory, Uuid::new_v4()).expect("create gate");
        gate._lock_guard = Some(Arc::clone(&lock));
        drop(lock);

        let (cleanup_started, wait_for_cleanup) = std::sync::mpsc::channel();
        let (finish_cleanup, cleanup_finished) = std::sync::mpsc::channel();
        let cleanup = thread::spawn(move || {
            cleanup_started.send(()).expect("signal blocking cleanup");
            cleanup_finished.recv().expect("await cleanup release");
            gate.cleanup_if_allowed();
            drop(gate);
        });
        wait_for_cleanup.recv().expect("wait for blocking cleanup");
        assert_eq!(
            acquire(&directory).err(),
            Some(crate::supervisor_lock::SupervisorLockError::AlreadyHeld)
        );
        finish_cleanup.send(()).expect("release blocking cleanup");
        cleanup.join().expect("join blocking cleanup");
        let _reacquired = acquire(&directory).expect("cleanup should release supervisor lock");
    }

    fn workspace_test_worker(
        source_task: Uuid,
    ) -> (TempDirectory, RootlessMockWorker, UnixListener) {
        let root =
            std::env::temp_dir().join(format!("mipsorcu-snapshot-task-test-{}", Uuid::new_v4()));
        fs::create_dir(&root).expect("create private test root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("protect test root");
        let test_root = TempDirectory(root.clone());
        let source_path = root.join("source");
        let workspace = root.join("workspace");
        let state = root.join("state");
        for path in [&source_path, &workspace, &state] {
            fs::create_dir(path).expect("create test directory");
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .expect("protect test directory");
        }

        let snapshot = Arc::new(
            synthetic_snapshot(
                source_path,
                source_task,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            .expect("create synthetic snapshot"),
        );
        let daemon_socket = root.join("docker.sock");
        let listener = UnixListener::bind(&daemon_socket).expect("bind fake Docker socket");
        listener
            .set_nonblocking(true)
            .expect("make fake listener nonblocking");
        let lock = Arc::new(acquire(&state).expect("acquire private test lock"));
        let client = Client::builder()
            .unix_socket(daemon_socket.as_path())
            .no_proxy()
            .build()
            .expect("build fake Docker client");
        let worker = RootlessMockWorker {
            authorization: WorkerAuthorization::Synthetic,
            config: MockContainerConfig {
                daemon_socket,
                image: format!("example.invalid/mock@sha256:{}", "0".repeat(64)),
                source: snapshot,
                workspace,
                state_directory: state,
                memory_bytes: 64 * 1024 * 1024,
                nano_cpus: 1_000_000_000,
                pids_limit: 32,
                cpu_period_micros: 100_000,
                operation_timeout: Duration::from_secs(1),
            },
            lock,
            client,
            pre_dispatch_cancel_after_gate: None,
            cancel_after_create_intent: None,
        };

        (test_root, worker, listener)
    }

    #[tokio::test]
    #[ignore = "requires the dedicated disposable PostgreSQL sandbox"]
    async fn expired_registered_worker_cannot_contact_docker() {
        use crate::{
            domain::{ObservedFacts, TrustedPolicy},
            engine::PostgresEngineStore,
            postgres::{NewTask, TaskStore},
        };

        let url = std::env::var("MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL")
            .expect("provide the isolated test database");
        let pg: tokio_postgres::Config = url.parse().expect("parse test connection settings");
        assert!(matches!(
            pg.get_hosts(),
            [tokio_postgres::config::Host::Tcp(host)] if host == "127.0.0.1"
        ));
        assert!(pg.get_hostaddrs().is_empty());
        assert_eq!(
            pg.get_dbname(),
            Some("orchestrator_test_supervisor_dispatch")
        );
        assert_eq!(pg.get_user(), Some("orchestrator_test"));
        let (control, connection) = pg.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        assert!(
            control
                .query_one(
                    "SELECT NOT rolsuper AND to_regnamespace('orchestrator') IS NULL \
             FROM pg_roles WHERE rolname=current_user AND rolname='orchestrator_test'",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
        );
        for migration in [
            include_str!("../migrations/0001_orchestrator.sql"),
            include_str!("../migrations/0002_execution_metadata.sql"),
            include_str!("../migrations/0003_mock_runtime_fingerprint.sql"),
            include_str!("../migrations/0004_local_candidate_hints.sql"),
        ] {
            control.batch_execute(migration).await.unwrap();
        }

        let task_id = Uuid::new_v4();
        let base = "0123456789abcdef0123456789abcdef01234567";
        let mut store = TaskStore::connect(&url).await.unwrap();
        store
            .create(&NewTask {
                task_id,
                repository: "example/repository".into(),
                issue_number: 1,
                base_sha: base.into(),
                max_attempts: 3,
                execution_timeout: Duration::from_secs(120),
                model_budget: 100,
                idempotency_key: Uuid::new_v4(),
            })
            .await
            .unwrap();
        let policy = TrustedPolicy {
            base_ref: "develop".into(),
            base_sha: base.into(),
            allowed_assignee: "worker".into(),
            required_checks: vec!["ci".into()],
            max_attempts: 3,
            max_runtime: Duration::from_secs(120),
            max_model_tokens: 100,
        };
        let facts = ObservedFacts {
            policy_base_ref: "develop".into(),
            policy_base_sha: base.into(),
            issue_open: true,
            base_sha: base.into(),
            ..ObservedFacts::default()
        };
        let lease = store
            .claim(task_id, "fixture", Duration::from_secs(30), &policy, &facts)
            .await
            .unwrap();
        let (_root, mut worker, socket) = workspace_test_worker(task_id);
        let store = PostgresEngineStore::new(store);
        let fingerprint = store
            .register_worker_supervisor_scope(&lease, &worker.lock)
            .await
            .unwrap();
        let fence = u64::try_from(lease.fencing_token).unwrap();
        worker.authorization = WorkerAuthorization::Registered {
            store,
            lease,
            fingerprint,
        };
        worker.authorization.verify_live().await.unwrap();
        assert_eq!(control.execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' \
             WHERE singleton AND task_id=$1",
            &[&task_id],
        ).await.unwrap(), 1);

        assert!(matches!(
            worker
                .run_mock_agent(
                    task_id,
                    Uuid::new_v4(),
                    0,
                    fence,
                    AgentStage::Plan,
                    Cancellation::default()
                )
                .await,
            Err(SupervisorError::LeaseUnavailable)
        ));
        assert_eq!(worker.lock.read_intent(), Ok(None));
        assert_eq!(
            socket.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn rejects_another_tasks_snapshot_before_recording_intent_or_contacting_docker() {
        let (_root, worker, listener) = workspace_test_worker(Uuid::new_v4());
        let other_task = Uuid::new_v4();

        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                worker.run_mock_agent(
                    other_task,
                    Uuid::new_v4(),
                    0,
                    1,
                    AgentStage::Plan,
                    Cancellation::default(),
                ),
            )
            .await,
            Ok(Err(SupervisorError::InvalidConfiguration))
        );
        assert_eq!(worker.lock.read_intent(), Ok(None));
        assert_eq!(
            listener.accept().expect_err("no Docker request").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn rejects_workspace_bound_to_another_task_before_intent_or_docker() {
        let task = Uuid::new_v4();
        let other_task = Uuid::new_v4();
        let (_root, worker, listener) = workspace_test_worker(task);
        worker
            .lock
            .bind_task_workspace(other_task, &worker.config.workspace)
            .expect("bind the initially empty workspace to another task");

        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                worker.run_mock_agent(
                    task,
                    Uuid::new_v4(),
                    0,
                    1,
                    AgentStage::Plan,
                    Cancellation::default(),
                ),
            )
            .await,
            Ok(Err(SupervisorError::Lock))
        );
        assert_eq!(worker.lock.read_intent(), Ok(None));
        assert_eq!(
            listener.accept().expect_err("no Docker request").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn pre_cancelled_request_does_not_bind_workspace_or_contact_docker() {
        let task = Uuid::new_v4();
        let (_root, worker, listener) = workspace_test_worker(task);
        let cancellation = Cancellation::default();
        cancellation.cancel();

        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                worker.run_mock_agent(task, Uuid::new_v4(), 0, 1, AgentStage::Plan, cancellation,),
            )
            .await,
            Ok(Err(SupervisorError::Cancelled))
        );
        assert_eq!(worker.lock.read_intent(), Ok(None));
        assert!(
            fs::read_dir(&worker.config.state_directory)
                .expect("read state directory")
                .all(|entry| !entry
                    .expect("read state entry")
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".mipsorcu-supervisor.workspace-task-")),
            "a pre-cancelled request must not reserve a workspace"
        );
        assert_eq!(
            listener.accept().expect_err("no Docker request").kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn cancellation_after_gate_creation_resolves_without_docker_dispatch() {
        let task = Uuid::new_v4();
        let (_root, mut worker, listener) = workspace_test_worker(task);
        let operation_id = Uuid::new_v4();
        let cancellation = Cancellation::default();
        worker.pre_dispatch_cancel_after_gate = Some(cancellation.clone());

        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                worker.run_mock_agent(task, operation_id, 0, 1, AgentStage::Plan, cancellation,),
            )
            .await,
            Ok(Err(SupervisorError::Cancelled))
        );
        assert_eq!(worker.lock.read_intent(), Ok(None));
        assert!(
            worker
                .config
                .state_directory
                .join(format!(".mipsorcu-supervisor.resolved-{operation_id}"))
                .is_file()
        );
        assert!(
            !worker
                .config
                .state_directory
                .join(format!("{GATE_FILE_PREFIX}{operation_id}"))
                .exists()
        );
        assert_eq!(
            listener
                .accept()
                .expect_err("no Docker create request")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );

        assert_eq!(
            worker
                .run_mock_agent(
                    task,
                    operation_id,
                    0,
                    1,
                    AgentStage::Plan,
                    Cancellation::default(),
                )
                .await,
            Err(SupervisorError::Lock),
            "resolved operation ID must not be replayed"
        );
        assert_eq!(
            listener
                .accept()
                .expect_err("replay must not contact Docker")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn cancellation_after_durable_create_marker_prevents_docker_dispatch() {
        let task = Uuid::new_v4();
        let (_root, mut worker, listener) = workspace_test_worker(task);
        let operation_id = Uuid::new_v4();
        let cancellation = Cancellation::default();
        worker.cancel_after_create_intent = Some(cancellation.clone());

        assert_eq!(
            tokio::time::timeout(
                Duration::from_secs(2),
                worker.run_mock_agent(task, operation_id, 0, 1, AgentStage::Plan, cancellation,),
            )
            .await,
            Ok(Err(SupervisorError::Cancelled))
        );
        let intent = SupervisorIntent {
            task_id: task,
            operation_id,
            attempt: 0,
            fencing_token: 1,
        };
        assert_eq!(worker.lock.read_intent(), Ok(Some(intent)));
        let intent_bytes = fs::read(
            worker
                .config
                .state_directory
                .join(".mipsorcu-supervisor.intent"),
        )
        .expect("read durable intent phase");
        assert_eq!(
            intent_bytes.last(),
            Some(&1),
            "the create-may-have-been-sent phase must remain unresolved"
        );
        let gate_path = worker
            .config
            .state_directory
            .join(format!("{GATE_FILE_PREFIX}{operation_id}"));
        assert_eq!(
            fs::metadata(gate_path)
                .expect("cancelled create retains its closed gate")
                .len(),
            0
        );
        assert_eq!(
            listener
                .accept()
                .expect_err("cancelled create must not contact Docker")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );

        assert_eq!(
            worker
                .run_mock_agent(
                    task,
                    operation_id,
                    0,
                    1,
                    AgentStage::Plan,
                    Cancellation::default(),
                )
                .await,
            Err(SupervisorError::Lock),
            "ambiguous operation ID must not be replayed"
        );
        assert_eq!(
            listener
                .accept()
                .expect_err("replay must not contact Docker")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn observation_rejects_cancellation_or_deadline_during_await() {
        let cancellation = Cancellation::default();
        let during_observation = cancellation.clone();
        let cancelled = tokio::time::timeout(
            Duration::from_secs(2),
            super::observe_or_interrupt(
                &cancellation,
                Instant::now(),
                Duration::from_secs(1),
                async move {
                    tokio::task::yield_now().await;
                    during_observation.cancel();
                    std::future::pending::<Result<(), SupervisorError>>().await
                },
            ),
        )
        .await;
        assert_eq!(cancelled, Ok(Err(SupervisorError::Cancelled)));

        let timed_out = tokio::time::timeout(
            Duration::from_secs(2),
            super::observe_or_interrupt(
                &Cancellation::default(),
                Instant::now(),
                Duration::from_millis(20),
                std::future::pending::<Result<(), SupervisorError>>(),
            ),
        )
        .await;
        assert_eq!(timed_out, Ok(Err(SupervisorError::TimedOut)));
    }

    #[tokio::test]
    async fn caller_drop_cancels_but_does_not_abort_owner_cleanup() {
        let cancellation = Cancellation::default();
        let owner_cancellation = cancellation.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (cleanup_tx, cleanup_rx) = tokio::sync::oneshot::channel();
        let caller = tokio::spawn(super::run_owned_lifecycle(
            cancellation.clone(),
            async move {
                started_tx.send(()).map_err(|_| SupervisorError::Io)?;
                while !owner_cancellation.cancelled() {
                    tokio::task::yield_now().await;
                }
                cleanup_tx.send(()).map_err(|_| SupervisorError::Io)?;
                Ok(())
            },
        ));

        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .expect("owner did not start")
            .expect("owner start signal was lost");
        caller.abort();
        assert!(
            caller
                .await
                .expect_err("caller must be dropped")
                .is_cancelled()
        );
        assert!(cancellation.cancelled());
        tokio::time::timeout(Duration::from_secs(2), cleanup_rx)
            .await
            .expect("owner cleanup did not continue after caller drop")
            .expect("owner cleanup signal was lost");

        let cancellation = Cancellation::default();
        let owner_cancellation = cancellation.clone();
        assert_eq!(
            super::run_owned_lifecycle(cancellation, async move {
                owner_cancellation.cancel();
                Ok(())
            })
            .await,
            Err(SupervisorError::Cancelled),
            "a lifecycle completed concurrently with cancellation must not report success"
        );
    }

    #[tokio::test]
    async fn stopped_background_resolution_survives_caller_abort() {
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (resolved_tx, resolved_rx) = tokio::sync::oneshot::channel();
        let caller = tokio::spawn(async move {
            super::finish_stopped_in_background(
                move || {
                    started_tx.send(()).map_err(|_| SupervisorError::Io)?;
                    release_rx
                        .recv_timeout(Duration::from_secs(2))
                        .map_err(|_| SupervisorError::Io)?;
                    Ok(())
                },
                move || {
                    resolved_tx.send(()).map_err(|_| SupervisorLockError::Io)?;
                    Ok(())
                },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .expect("background read did not start")
            .expect("background start signal was lost");
        caller.abort();
        release_tx.send(()).expect("background read stopped early");
        tokio::time::timeout(Duration::from_secs(2), resolved_rx)
            .await
            .expect("resolution did not complete after caller abort")
            .expect("resolution signal was lost");
    }

    #[tokio::test]
    async fn stopped_background_resolves_even_when_result_read_fails() {
        let (resolved_tx, resolved_rx) = tokio::sync::oneshot::channel();
        let result = super::finish_stopped_in_background(
            || Err::<(), _>(SupervisorError::OutputInvalid),
            move || {
                resolved_tx.send(()).map_err(|_| SupervisorLockError::Io)?;
                Ok(())
            },
        )
        .await;
        assert_eq!(result, Ok(Err(SupervisorError::OutputInvalid)));
        assert!(resolved_rx.await.is_ok());
    }

    #[test]
    fn rejects_state_directory_overlapping_source_snapshot() {
        let (_root, worker, _listener) = workspace_test_worker(Uuid::new_v4());
        assert_eq!(super::validate_config(&worker.config), Ok(()));

        let mut config = worker.config.clone();
        config.state_directory = config.source.path().to_path_buf();
        assert_eq!(
            super::validate_config(&config),
            Err(SupervisorError::UnsafeWorkspace)
        );
    }

    #[tokio::test]
    async fn finish_after_stopped_preserves_result_and_output_failure_after_resolution() {
        let directory =
            std::env::temp_dir().join(format!("mipsorcu-stopped-gate-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        let _directory = TempDirectory(directory.clone());

        let operation_id = Uuid::new_v4();
        let path = directory.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
        let mut gate = super::create_gate(&directory, operation_id).expect("create gate");
        gate.keep();
        let mut container_was_removed = false;
        assert_eq!(
            super::finish_after_stopped(&mut gate, &mut container_was_removed, || Ok(()), Ok(42))
                .await,
            Ok(42)
        );
        assert!(container_was_removed);
        gate.cleanup_if_allowed();
        drop(gate);
        assert!(!path.exists(), "resolved success removes its gate");

        let operation_id = Uuid::new_v4();
        let path = directory.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
        let mut gate = super::create_gate(&directory, operation_id).expect("create gate");
        gate.keep();
        let mut container_was_removed = false;
        assert_eq!(
            super::finish_after_stopped(
                &mut gate,
                &mut container_was_removed,
                || Ok(()),
                Err::<(), _>(SupervisorError::OutputInvalid),
            )
            .await,
            Err(SupervisorError::OutputInvalid)
        );
        assert!(container_was_removed);
        gate.cleanup_if_allowed();
        drop(gate);
        assert!(!path.exists(), "resolved output failure removes its gate");
    }

    #[tokio::test]
    async fn finish_after_stopped_preserves_cancel_and_timeout_after_resolution() {
        let directory =
            std::env::temp_dir().join(format!("mipsorcu-stopped-gate-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        let _directory = TempDirectory(directory.clone());

        for failure in [SupervisorError::Cancelled, SupervisorError::TimedOut] {
            let operation_id = Uuid::new_v4();
            let path = directory.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
            let mut gate = super::create_gate(&directory, operation_id).expect("create gate");
            gate.keep();
            let mut container_was_removed = false;
            assert_eq!(
                super::finish_after_stopped(
                    &mut gate,
                    &mut container_was_removed,
                    || Ok(()),
                    Err::<(), _>(failure),
                )
                .await,
                Err(failure)
            );
            assert!(container_was_removed);
            gate.cleanup_if_allowed();
            drop(gate);
            assert!(!path.exists(), "resolved operation removes its gate");
        }
    }

    #[tokio::test]
    async fn finish_after_stopped_reports_resolution_failure_for_cancel_and_timeout() {
        let directory =
            std::env::temp_dir().join(format!("mipsorcu-stopped-gate-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).expect("create unique temp directory");
        let _directory = TempDirectory(directory.clone());

        for failure in [SupervisorError::Cancelled, SupervisorError::TimedOut] {
            for gate_was_released in [false, true] {
                let operation_id = Uuid::new_v4();
                let path = directory.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
                let mut gate = super::create_gate(&directory, operation_id).expect("create gate");
                gate.keep();
                if gate_was_released {
                    gate.release(
                        &Cancellation::default(),
                        super::WorkerLeaseWindow::Synthetic,
                    )
                    .await
                    .expect("release worker gate");
                }
                let mut container_was_removed = false;
                let resolution_attempted = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let attempted = Arc::clone(&resolution_attempted);
                assert_eq!(
                    super::finish_after_stopped(
                        &mut gate,
                        &mut container_was_removed,
                        move || {
                            attempted.store(true, std::sync::atomic::Ordering::Relaxed);
                            Err(SupervisorLockError::Io)
                        },
                        Err::<(), _>(failure),
                    )
                    .await,
                    Err(SupervisorError::Lock)
                );
                assert!(resolution_attempted.load(std::sync::atomic::Ordering::Relaxed));
                assert!(container_was_removed);
                gate.cleanup_if_allowed();
                drop(gate);
                assert_eq!(
                    path.exists(),
                    !gate_was_released,
                    "gate lifecycle depends on whether it had been released"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uncertain_create_is_observed_once_and_never_started_or_removed() {
        for scenario in [
            FakeCreateObservation::Unique,
            FakeCreateObservation::None,
            FakeCreateObservation::Multiple,
            FakeCreateObservation::InspectMismatch,
        ] {
            let root =
                std::env::temp_dir().join(format!("mipsorcu-supervisor-test-{}", Uuid::new_v4()));
            fs::create_dir(&root).expect("create test root");
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .expect("protect test root");
            let _root = TempDirectory(root.clone());
            let source_path = root.join("source");
            let workspace = root.join("workspace");
            let state = root.join("state");
            for path in [&source_path, &workspace, &state] {
                fs::create_dir(path).expect("create test directory");
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .expect("protect test directory");
            }

            let task_id = Uuid::new_v4();
            let operation_id = Uuid::new_v4();
            let intent = SupervisorIntent {
                task_id,
                operation_id,
                attempt: 1,
                fencing_token: 17,
            };
            let snapshot = Arc::new(
                synthetic_snapshot(
                    source_path.clone(),
                    task_id,
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )
                .expect("synthetic snapshot"),
            );
            let daemon_socket = root.join("docker.sock");
            let listener = UnixListener::bind(&daemon_socket).expect("bind fake Docker socket");
            listener
                .set_nonblocking(true)
                .expect("make fake Docker listener nonblocking");
            let id = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
            let labels = BTreeMap::from([
                (INTENT_TASK_LABEL.to_owned(), task_id.to_string()),
                (INTENT_OPERATION_LABEL.to_owned(), operation_id.to_string()),
                (INTENT_ATTEMPT_LABEL.to_owned(), "1".to_owned()),
                (INTENT_FENCING_LABEL.to_owned(), "17".to_owned()),
            ]);
            let observed_requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let server_requests = Arc::clone(&observed_requests);
            let server_labels = labels.clone();
            let server_source = source_path.clone();
            let server_workspace = workspace.clone();
            let server_state = state.clone();
            let server_id = id.to_owned();
            let server = thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(3);
                let mut quiet_since = None;
                let mut saw_request = false;
                let mut inspect_requests = 0usize;
                while std::time::Instant::now() < deadline {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            saw_request = true;
                            quiet_since = None;
                            let (method, path) =
                                read_http_request(stream.try_clone().expect("clone"));
                            server_requests
                                .lock()
                                .expect("requests mutex")
                                .push((method.clone(), path.clone()));
                            let body = if method == "POST" && path == "/containers/create" {
                                b"{malformed".to_vec()
                            } else if method == "GET" && path.starts_with("/containers/json?") {
                                let containers = match scenario {
                                    FakeCreateObservation::None => json!([]),
                                    FakeCreateObservation::Multiple => json!([
                                        {"Id": server_id, "Labels": server_labels, "State": "created"},
                                        {"Id": "bbccddeeff00112233445566778899aabbccddeeff00112233445566778899aa", "Labels": server_labels, "State": "created"}
                                    ]),
                                    _ => json!([{
                                        "Id": server_id,
                                        "Labels": server_labels,
                                        "State": "created"
                                    }]),
                                };
                                serde_json::to_vec(&containers).expect("list response")
                            } else if method == "GET"
                                && path == format!("/containers/{server_id}/json")
                            {
                                inspect_requests += 1;
                                serde_json::to_vec(&json!({
                                    "Id": server_id,
                                    "Config": {
                                        "Labels": server_labels,
                                        "State": "created",
                                        "Running": false
                                    },
                                    "State": {"Status": "created", "Running": false, "Pid": 0}
                                }))
                                .expect("observe inspect response")
                            } else {
                                Vec::new()
                            };
                            let (status, response) = if method == "POST"
                                && path == "/containers/create"
                            {
                                ("201 Created", body)
                            } else if method == "GET" && path.starts_with("/containers/json?") {
                                ("200 OK", body)
                            } else if method == "GET"
                                && path == format!("/containers/{server_id}/json")
                            {
                                if inspect_requests == 1 {
                                    ("200 OK", body)
                                } else {
                                    let full = full_inspect(
                                        &server_id,
                                        &server_labels,
                                        &server_source,
                                        &server_workspace,
                                        &server_state
                                            .join(format!("{GATE_FILE_PREFIX}{}", operation_id)),
                                    );
                                    let full = if scenario == FakeCreateObservation::InspectMismatch
                                    {
                                        let mut full = full;
                                        full["Config"]["Image"] = json!("different-image");
                                        full
                                    } else {
                                        full
                                    };
                                    ("200 OK", serde_json::to_vec(&full).expect("full inspect"))
                                }
                            } else {
                                ("500 Internal Server Error", Vec::new())
                            };
                            let mut stream = stream;
                            write!(
                            stream,
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            response.len()
                        )
                        .expect("write response header");
                            stream.write_all(&response).expect("write response body");
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if saw_request {
                                quiet_since.get_or_insert_with(std::time::Instant::now);
                                if quiet_since.is_some_and(|start| {
                                    start.elapsed() > Duration::from_millis(250)
                                }) {
                                    break;
                                }
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("fake Docker listener failed: {error}"),
                    }
                }
            });

            let lock = Arc::new(acquire(&state).expect("acquire private test lock"));
            let client = Client::builder()
                .http1_only()
                .redirect(Policy::none())
                .retry(retry::never())
                .timeout(Duration::from_secs(2))
                .unix_socket(daemon_socket.as_path())
                .no_proxy()
                .build()
                .expect("build fake Docker client");
            let worker = RootlessMockWorker {
                authorization: WorkerAuthorization::Synthetic,
                config: MockContainerConfig {
                    daemon_socket,
                    image: format!("example.invalid/mock@sha256:{}", "0".repeat(64)),
                    source: snapshot,
                    workspace,
                    state_directory: state.clone(),
                    memory_bytes: 64 * 1024 * 1024,
                    nano_cpus: 1_000_000_000,
                    pids_limit: 32,
                    cpu_period_micros: 100_000,
                    operation_timeout: Duration::from_secs(1),
                },
                lock: Arc::clone(&lock),
                client,
                pre_dispatch_cancel_after_gate: None,
                cancel_after_create_intent: None,
            };

            let result = worker
                .run_mock_agent(
                    task_id,
                    operation_id,
                    intent.attempt,
                    intent.fencing_token,
                    AgentStage::Plan,
                    Cancellation::default(),
                )
                .await;
            server.join().expect("fake Docker server");

            let reconciliation = match scenario {
                FakeCreateObservation::Unique => CreateReconciliation::CandidateRecorded,
                FakeCreateObservation::None => CreateReconciliation::NoCandidate,
                FakeCreateObservation::Multiple => CreateReconciliation::ObservationRejected(
                    crate::docker_preflight::DockerPreflightError::AmbiguousIntentContainers,
                ),
                FakeCreateObservation::InspectMismatch => CreateReconciliation::InspectRejected,
            };
            assert_eq!(
                result,
                Err(SupervisorError::CreateUnresolved(super::UnresolvedCreate {
                    request: super::CreateRequestFailure::Response,
                    reconciliation,
                }))
            );
            let binding = lock
                .read_container_binding(operation_id)
                .expect("read candidate durable identity")
                .map(|binding| binding.container_id);
            if scenario == FakeCreateObservation::Unique {
                assert_eq!(binding, Some(id.to_owned()));
            } else {
                assert_eq!(binding, None);
            }
            let retained_gate = state.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
            assert_eq!(
                fs::metadata(retained_gate)
                    .expect("uncertain create keeps its closed gate")
                    .len(),
                0
            );
            let requests = observed_requests.lock().expect("requests mutex");
            assert_eq!(
                requests
                    .iter()
                    .filter(|(method, path)| method == "POST" && path == "/containers/create")
                    .count(),
                1
            );
            assert!(requests.iter().all(|(method, path)| {
                !(*method == "POST" && path.ends_with("/start"))
                    && !(*method == "POST" && path.contains("/kill"))
                    && !(*method == "DELETE")
            }));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn paused_or_restarting_after_start_keeps_gate_closed() {
        for (status, paused, restarting, pid) in
            [("paused", true, false, 321), ("restarting", false, true, 0)]
        {
            let root = std::env::temp_dir().join(format!(
                "mipsorcu-supervisor-state-{}-{}",
                status,
                Uuid::new_v4()
            ));
            fs::create_dir(&root).expect("create test root");
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .expect("protect test root");
            let _root = TempDirectory(root.clone());
            let source_path = root.join("source");
            let workspace = root.join("workspace");
            let state = root.join("state");
            for path in [&source_path, &workspace, &state] {
                fs::create_dir(path).expect("create test directory");
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .expect("protect test directory");
            }

            let task_id = Uuid::new_v4();
            let operation_id = Uuid::new_v4();
            let intent = SupervisorIntent {
                task_id,
                operation_id,
                attempt: 1,
                fencing_token: 23,
            };
            let snapshot = Arc::new(
                synthetic_snapshot(
                    source_path.clone(),
                    task_id,
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                )
                .expect("synthetic snapshot"),
            );
            let daemon_socket = root.join("docker.sock");
            let listener = UnixListener::bind(&daemon_socket).expect("bind fake Docker socket");
            listener
                .set_nonblocking(true)
                .expect("make fake Docker listener nonblocking");
            let id = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
            let labels = BTreeMap::from([
                (INTENT_TASK_LABEL.to_owned(), task_id.to_string()),
                (INTENT_OPERATION_LABEL.to_owned(), operation_id.to_string()),
                (INTENT_ATTEMPT_LABEL.to_owned(), "1".to_owned()),
                (INTENT_FENCING_LABEL.to_owned(), "23".to_owned()),
            ]);
            let observed_requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let server_requests = Arc::clone(&observed_requests);
            let server_labels = labels.clone();
            let server_source = source_path.clone();
            let server_workspace = workspace.clone();
            let server_state = state.clone();
            let server_id = id.to_owned();
            let server_status = status.to_owned();
            let server = thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(4);
                let mut inspect_requests = 0usize;
                let mut handled = 0usize;
                while handled < 5 && std::time::Instant::now() < deadline {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let (method, path) =
                                read_http_request(stream.try_clone().expect("clone"));
                            server_requests
                                .lock()
                                .expect("requests mutex")
                                .push((method.clone(), path.clone()));
                            handled += 1;
                            let (status_code, response) =
                                if method == "POST" && path == "/containers/create" {
                                    ("201 Created", json!({ "Id": server_id }).to_string())
                                } else if method == "GET"
                                    && path == format!("/containers/{server_id}/json")
                                {
                                    inspect_requests += 1;
                                    if inspect_requests == 1 {
                                        let inspect = full_inspect(
                                            &server_id,
                                            &server_labels,
                                            &server_source,
                                            &server_workspace,
                                            &server_state
                                                .join(format!("{GATE_FILE_PREFIX}{operation_id}")),
                                        );
                                        ("200 OK", inspect.to_string())
                                    } else if inspect_requests == 2 {
                                        let mut inspect = full_inspect(
                                            &server_id,
                                            &server_labels,
                                            &server_source,
                                            &server_workspace,
                                            &server_state
                                                .join(format!("{GATE_FILE_PREFIX}{operation_id}")),
                                        );
                                        inspect["State"] = json!({
                                            "Status": server_status,
                                            "Running": true,
                                            "Paused": paused,
                                            "Restarting": restarting,
                                            "OOMKilled": false,
                                            "Dead": false,
                                            "Pid": pid,
                                            "ExitCode": 0,
                                            "Error": "",
                                            "StartedAt": "2026-01-02T03:04:05Z",
                                            "FinishedAt": "0001-01-01T00:00:00Z"
                                        });
                                        ("200 OK", inspect.to_string())
                                    } else {
                                        // Cleanup cannot prove the daemon state; the operation must stay unresolved.
                                        ("500 Internal Server Error", String::new())
                                    }
                                } else if method == "POST"
                                    && path == format!("/containers/{server_id}/start")
                                {
                                    ("204 No Content", String::new())
                                } else {
                                    ("500 Internal Server Error", String::new())
                                };
                            write!(
                                stream,
                                "HTTP/1.1 {status_code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                response.len()
                            )
                            .expect("write response header");
                            stream
                                .write_all(response.as_bytes())
                                .expect("write response body");
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("fake Docker listener failed: {error}"),
                    }
                }
                assert_eq!(handled, 5, "fake daemon should observe cleanup inspection");
            });

            let lock = Arc::new(acquire(&state).expect("acquire private test lock"));
            let client = Client::builder()
                .http1_only()
                .redirect(Policy::none())
                .retry(retry::never())
                .timeout(Duration::from_secs(2))
                .unix_socket(daemon_socket.as_path())
                .no_proxy()
                .build()
                .expect("build fake Docker client");
            let worker = RootlessMockWorker {
                authorization: WorkerAuthorization::Synthetic,
                config: MockContainerConfig {
                    daemon_socket,
                    image: format!("example.invalid/mock@sha256:{}", "0".repeat(64)),
                    source: snapshot,
                    workspace,
                    state_directory: state.clone(),
                    memory_bytes: 64 * 1024 * 1024,
                    nano_cpus: 1_000_000_000,
                    pids_limit: 32,
                    cpu_period_micros: 100_000,
                    operation_timeout: Duration::from_secs(1),
                },
                lock: Arc::clone(&lock),
                client,
                pre_dispatch_cancel_after_gate: None,
                cancel_after_create_intent: None,
            };

            assert_eq!(
                worker
                    .run_mock_agent(
                        task_id,
                        operation_id,
                        intent.attempt,
                        intent.fencing_token,
                        AgentStage::Plan,
                        Cancellation::default(),
                    )
                    .await,
                Err(SupervisorError::ContainerMismatch)
            );
            server.join().expect("fake Docker server");

            let gate = state.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
            assert_eq!(
                fs::metadata(gate)
                    .expect("failed inspection keeps closed gate")
                    .len(),
                0
            );
            assert_eq!(
                lock.read_container_binding(operation_id)
                    .expect("read durable container identity")
                    .map(|binding| binding.container_id),
                Some(id.to_owned())
            );
            let requests = observed_requests.lock().expect("requests mutex");
            assert!(requests.iter().any(|(method, path)| {
                method == "POST" && path == &format!("/containers/{id}/start")
            }));
            assert_eq!(
                requests
                    .iter()
                    .filter(|(method, path)| method == "GET" && path.ends_with("/json"))
                    .count(),
                3
            );
            assert!(requests.iter().all(|(method, path)| {
                !(*method == "POST" && path.contains("/kill")) && !(*method == "DELETE")
            }));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn uncertain_in_flight_create_reconciles_without_starting_or_removing() {
        use std::sync::mpsc;

        let root =
            std::env::temp_dir().join(format!("mipsorcu-supervisor-abort-{}", Uuid::new_v4()));
        fs::create_dir(&root).expect("create test root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("protect test root");
        let _root = TempDirectory(root.clone());
        let source_path = root.join("source");
        let workspace = root.join("workspace");
        let state = root.join("state");
        for path in [&source_path, &workspace, &state] {
            fs::create_dir(path).expect("create test directory");
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                .expect("protect test directory");
        }

        let task_id = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let intent = SupervisorIntent {
            task_id,
            operation_id,
            attempt: 1,
            fencing_token: 19,
        };
        let snapshot = Arc::new(
            synthetic_snapshot(
                source_path,
                task_id,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            .expect("synthetic snapshot"),
        );
        let daemon_socket = root.join("docker.sock");
        let listener = UnixListener::bind(&daemon_socket).expect("bind fake Docker socket");
        listener
            .set_nonblocking(true)
            .expect("make fake Docker listener nonblocking");
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let server_requests = Arc::clone(&requests);
        let cancellation = Cancellation::default();
        let server_cancellation = cancellation.clone();
        let (received_create_tx, received_create_rx) = mpsc::channel();
        let (reconciliation_tx, reconciliation_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            let (mut stream, method, path) = loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let (method, path) = read_http_request(stream.try_clone().expect("clone"));
                        break (stream, method, path);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "create request timed out"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("fake Docker listener failed: {error}"),
                }
            };
            server_requests
                .lock()
                .expect("requests mutex")
                .push((method.clone(), path.clone()));
            received_create_tx
                .send(())
                .expect("test is waiting for create request");
            assert_eq!(
                (method.as_str(), path.as_str()),
                ("POST", "/containers/create")
            );
            while !server_cancellation.cancelled() && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
            assert!(
                server_cancellation.cancelled(),
                "caller drop did not reach the in-flight owner"
            );
            stream
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .expect("return the failed create response");
            drop(stream);

            let (mut extra, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "read-only create reconciliation did not arrive"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("fake Docker listener failed: {error}"),
                }
            };
            let (method, path) = read_http_request(extra.try_clone().expect("clone"));
            server_requests
                .lock()
                .expect("requests mutex")
                .push((method.clone(), path.clone()));
            assert_eq!(method, "GET");
            assert!(path.starts_with("/containers/json?"));
            extra
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]")
                .expect("return empty create reconciliation");
            drop(extra);
            reconciliation_tx
                .send(())
                .expect("test is waiting for reconciliation response");
        });

        let lock = Arc::new(acquire(&state).expect("acquire private test lock"));
        let client = Client::builder()
            .http1_only()
            .redirect(Policy::none())
            .retry(retry::never())
            .timeout(Duration::from_secs(3))
            .unix_socket(daemon_socket.as_path())
            .no_proxy()
            .build()
            .expect("build fake Docker client");
        let worker = RootlessMockWorker {
            authorization: WorkerAuthorization::Synthetic,
            config: MockContainerConfig {
                daemon_socket,
                image: format!("example.invalid/mock@sha256:{}", "0".repeat(64)),
                source: snapshot,
                workspace,
                state_directory: state.clone(),
                memory_bytes: 64 * 1024 * 1024,
                nano_cpus: 1_000_000_000,
                pids_limit: 32,
                cpu_period_micros: 100_000,
                operation_timeout: Duration::from_secs(1),
            },
            lock: Arc::clone(&lock),
            client,
            pre_dispatch_cancel_after_gate: None,
            cancel_after_create_intent: None,
        };
        let run = tokio::spawn(async move {
            worker
                .run_mock_agent(
                    task_id,
                    operation_id,
                    intent.attempt,
                    intent.fencing_token,
                    AgentStage::Plan,
                    cancellation.clone(),
                )
                .await
        });
        tokio::task::spawn_blocking(move || {
            received_create_rx.recv_timeout(Duration::from_secs(2))
        })
        .await
        .expect("wait task failed")
        .expect("fake daemon did not receive create");
        run.abort();
        assert!(
            run.await
                .expect_err("caller must be dropped")
                .is_cancelled()
        );
        tokio::task::spawn_blocking(move || reconciliation_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .expect("reconciliation wait task failed")
            .expect("owner did not finish the read-only reconciliation response");
        server.join().expect("fake Docker server");
        tokio::time::timeout(Duration::from_secs(2), async {
            while Arc::strong_count(&lock) != 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("owner did not finish after the reconciliation response");

        assert_eq!(
            lock.read_intent().expect("read durable intent"),
            Some(intent)
        );
        let gate_path = state.join(format!("{GATE_FILE_PREFIX}{operation_id}"));
        assert_eq!(
            fs::metadata(gate_path)
                .expect("cancelled create retains its closed gate")
                .len(),
            0
        );
        let requests = requests.lock().expect("requests mutex");
        assert_eq!(
            requests[0],
            ("POST".to_owned(), "/containers/create".to_owned())
        );
        assert!(
            requests
                .iter()
                .any(|(method, path)| method == "GET" && path.starts_with("/containers/json?"))
        );
        assert!(requests.iter().all(|(method, path)| {
            !(*method == "POST" && path.ends_with("/start"))
                && !(*method == "POST" && path.contains("/kill"))
                && !(*method == "DELETE")
        }));
    }

    #[cfg(target_os = "linux")]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum FakeCreateObservation {
        Unique,
        None,
        Multiple,
        InspectMismatch,
    }

    #[cfg(target_os = "linux")]
    fn read_http_request(mut stream: std::os::unix::net::UnixStream) -> (String, String) {
        let mut reader = BufReader::new(&mut stream);
        let mut first_line = String::new();
        reader
            .read_line(&mut first_line)
            .expect("read request line");
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).expect("read request headers");
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse().expect("content length");
            }
        }
        let mut request_body = vec![0u8; content_length];
        reader
            .read_exact(&mut request_body)
            .expect("read request body");
        let mut parts = first_line.split_whitespace();
        let method = parts.next().expect("request method").to_owned();
        let path = parts.next().expect("request path").to_owned();
        (method, path)
    }

    #[cfg(target_os = "linux")]
    fn full_inspect(
        id: &str,
        labels: &BTreeMap<String, String>,
        source: &Path,
        workspace: &Path,
        gate: &Path,
    ) -> serde_json::Value {
        let intent = SupervisorIntent {
            task_id: labels[INTENT_TASK_LABEL].parse().expect("task id"),
            operation_id: labels[INTENT_OPERATION_LABEL]
                .parse()
                .expect("operation id"),
            attempt: labels[INTENT_ATTEMPT_LABEL].parse().expect("attempt"),
            fencing_token: labels[INTENT_FENCING_LABEL].parse().expect("fencing token"),
        };
        json!({
            "Id": id,
            "Config": {
                "Image": format!("example.invalid/mock@sha256:{}", "0".repeat(64)),
                "Labels": labels,
                "Entrypoint": ["/bin/sh", "-c", super::MOCK_BOOTSTRAP],
                "Cmd": [],
                "Env": expected_mock_env(intent, AgentStage::Plan),
                "User": "0:0",
                "WorkingDir": "/workspace",
                "Healthcheck": {"Test": ["NONE"]}
            },
            "HostConfig": {
                "NetworkMode": "none",
                "ReadonlyRootfs": true,
                "Privileged": false,
                "Memory": 64 * 1024 * 1024u64,
                "NanoCpus": 0,
                "PidsLimit": 32,
                "CpuPeriod": 100_000,
                "CpuQuota": 100_000,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "Init": true,
                "RestartPolicy": {"Name": "no"}
            },
            "State": {
                "Status": "created",
                "Running": false,
                "Paused": false,
                "Restarting": false,
                "OOMKilled": false,
                "Dead": false,
                "Pid": 0,
                "ExitCode": 0,
                "Error": "",
                "StartedAt": "0001-01-01T00:00:00Z",
                "FinishedAt": "0001-01-01T00:00:00Z"
            },
            "Mounts": [
                {"Type": "bind", "Source": source, "Destination": "/source", "Mode": "ro", "RW": false},
                {"Type": "bind", "Source": workspace, "Destination": "/workspace", "Mode": "rw", "RW": true},
                {"Type": "bind", "Source": gate, "Destination": super::GATE_PATH, "Mode": "ro", "RW": false}
            ]
        })
    }

    struct TempDirectory(PathBuf);

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

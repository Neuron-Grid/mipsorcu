//! Rootless Docker execution for synthetic agents, local checks and offline probes.
//!
//! The offline Codex probe runs without credentials or network access.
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
use sha3::{Digest, Sha3_256};
use uuid::Uuid;

use crate::{
    agent::{AgentRequest, AgentRole, AgentStage, Cancellation, Outcome, Provider},
    artifact_receiver::{
        ArtifactChange, ArtifactError, StagedArtifacts, hash_hex, reopen_artifacts,
        seed_worktree_from_snapshot, stage_stopped_worktree, verify_single_workspace_file,
        verify_staged_commit_match,
    },
    claude_review_worker::REVIEW_RUN_DIRECTORY,
    codex_adapter::CODEX_RUN_DIRECTORY,
    codex_plan_worker,
    deepseek_plan_worker::DEEPSEEK_RUN_DIRECTORY,
    docker_preflight::{
        DockerContainerState, DockerPreflightError, INTENT_OPERATION_LABEL,
        check_rootless_docker_socket, docker_intent_labels, inspect_bound_docker_container,
        inspect_docker_container, observe_docker_intent,
    },
    domain::{State, TaskRecord, TrustedPolicy},
    engine::provider_runner::ProviderDispatch,
    engine::{
        EngineStore, ExecutionBudget, PostgresEngineStore, Stage, operation_key, request_hash,
        unpublished_candidate_validation_key,
    },
    postgres::{
        Lease, LocalCandidateHint, LocalCandidateHintExpectation, PendingWorkerOperation, TaskStore,
    },
    provider_protocol::{PreparedProviderCommand, ProviderOutput, ProviderProtocol},
    source_snapshot::{SourceSnapshot, create_snapshot, observe_direct_commit_parent},
    supervisor_lock::{
        InferenceIntentPair, SealedWorkerLease, SupervisorBinding, SupervisorContainerBinding,
        SupervisorIntent, SupervisorLock, SupervisorLockError, WorkspaceBinding, acquire,
        acquire_workspace_registry, workspace_is_empty,
    },
};

#[cfg(target_os = "linux")]
use crate::docker_preflight::DockerContainerStatus;
mod live_route;
#[cfg(test)]
mod provider_dispatch_tests;
mod published_revision;
mod worker_stdio;
pub use crate::supervisor_lock::CandidateCompileStatus;
pub use live_route::{
    CredentialBoundary, LiveProviderOutput, LiveProviderRoute, ToolFreeInferenceRoute,
    VerifiedInferenceEgress,
};
use live_route::{LIVE_PROVIDER_ENTRYPOINT, LIVE_PROVIDER_TMPFS, collect_live_output, live_mode};
pub use published_revision::{PublishedRevisionConfig, PublishedRevisionValidator};

const DOCKER_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const VALIDATION_CPU_NANOS: u64 = 1_000_000_000;
pub(crate) const VALIDATION_CPU_PERIOD_MICROS: u64 = 100_000;
pub(crate) const VALIDATION_PIDS_LIMIT: u64 = 128;
const MAX_CANDIDATE_CHECK_RUNTIME: Duration = Duration::from_secs(45 * 60);
const LEASE_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const MAX_API_BYTES: usize = 1024 * 1024;
const MAX_RESULT_BYTES: usize = 4096;
const GATE_FILE_PREFIX: &str = ".mipsorcu-gate-";
const GATE_PATH: &str = "/run/mipsorcu/start-gate";
const PRIVATE_BIND_PROPAGATION: &str = "rprivate";
const MOCK_BOOTSTRAP: &str = r#"
while [ ! -s /run/mipsorcu/start-gate ]; do sleep 0.02; done
IFS= read -r input && [ "$input" = "mipsorcu-mock-v1" ] || exit 1
if IFS= read -r extra || [ -n "$extra" ]; then exit 1; fi
printf '{"task_id":"%s","operation_id":"%s","attempt":%s,"stage":"%s","outcome":"%s"}\n' \
    "$MIPSORCU_TASK_ID" "$MIPSORCU_OPERATION_ID" "$MIPSORCU_ATTEMPT" "$MIPSORCU_STAGE" "$MIPSORCU_OUTCOME"
"#;
const COMPILE_BOOTSTRAP: &str = include_str!("supervisor/compile_candidate.sh");
const RUST_CHECKS_BOOTSTRAP: &str = include_str!("supervisor/validate_candidate_rust.sh");
const COMPILE_TMPFS: &str = "rw,exec,nosuid,nodev,size=2g,mode=0700";
const RUST_CHECKS_TMPFS: &str = "rw,exec,nosuid,nodev,size=3g,mode=0700";
const OFFLINE_PROBE_TMPFS: &str = "rw,noexec,nosuid,nodev,size=8m,mode=0700";
const OFFLINE_PROBE_STREAM_LIMIT: usize = 2 * 1024 * 1024;
const OFFLINE_PROBE_ENTRYPOINT: [&str; 4] = [
    "/bin/sh",
    "-ec",
    r#"while [ ! -s /run/mipsorcu/start-gate ]; do sleep 0.02; done
exec /usr/local/bin/mipsorcu-orchestrator "$@""#,
    "offline-provider-probe",
];
const CODEX_PLAN_PROBE: OfflineProbeSpec = OfflineProbeSpec {
    protocol: ProviderProtocol::Codex,
    stage: AgentStage::Plan,
    role: AgentRole::Implementer,
    domain: b"mipsorcu:offline-codex-plan:v1:",
    mode: "offline-codex-plan-worker",
    runtime_directory: CODEX_RUN_DIRECTORY,
    prompt: "Offline transport fixture. Return a synthetic plan.",
    capture_implementation: false,
};
const CODEX_IMPLEMENT_PROBE: OfflineProbeSpec = OfflineProbeSpec {
    protocol: ProviderProtocol::Codex,
    stage: AgentStage::Implement,
    role: AgentRole::Implementer,
    domain: b"mipsorcu:offline-codex-implement:v1:",
    mode: "offline-codex-implement-worker",
    runtime_directory: CODEX_RUN_DIRECTORY,
    prompt: "Offline transport fixture. Write mipsorcu-implement-probe.txt with the line mipsorcu offline implement fixture.",
    capture_implementation: false,
};
const CODEX_IMPLEMENT_ARTIFACT_PROBE: OfflineProbeSpec = OfflineProbeSpec {
    domain: b"mipsorcu:offline-codex-implement-artifact:v1:",
    mode: "offline-codex-implement-artifact-worker",
    capture_implementation: true,
    ..CODEX_IMPLEMENT_PROBE
};
const CODEX_IMPLEMENT_PROBE_FILE: &str = "mipsorcu-implement-probe.txt";
const CODEX_IMPLEMENT_PROBE_CONTENT: &[u8] = b"mipsorcu offline implement fixture\n";
const CLAUDE_REVIEW_PROBE: OfflineProbeSpec = OfflineProbeSpec {
    protocol: ProviderProtocol::Claude,
    stage: AgentStage::Review,
    role: AgentRole::Reviewer,
    domain: b"mipsorcu:offline-claude-review:v1:",
    mode: "offline-claude-review-worker",
    runtime_directory: REVIEW_RUN_DIRECTORY,
    prompt: "Offline transport fixture. Return a synthetic review.",
    capture_implementation: false,
};
const DEEPSEEK_PLAN_PROBE: OfflineProbeSpec = OfflineProbeSpec {
    protocol: ProviderProtocol::DeepSeekHarness,
    stage: AgentStage::Plan,
    role: AgentRole::Implementer,
    domain: b"mipsorcu:offline-deepseek-plan:v1:",
    mode: "offline-deepseek-plan-worker",
    runtime_directory: DEEPSEEK_RUN_DIRECTORY,
    prompt: "Offline transport fixture. Return a synthetic plan.",
    capture_implementation: false,
};
pub(crate) const COMPILE_ENV: [&str; 7] = [
    "PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME=/tmp",
    "RUSTUP_HOME=/usr/local/rustup",
    "RUST_VERSION=1.95.0",
    "CARGO_HOME=/tmp/cargo",
    "CARGO_TARGET_DIR=/tmp/target",
    "CARGO_NET_OFFLINE=true",
];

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

impl MockContainerConfig {
    pub(crate) async fn validate_local(
        &self,
        lock: &Arc<SupervisorLock>,
    ) -> Result<(), SupervisorError> {
        let config = self.clone();
        let lock = Arc::clone(lock);
        tokio::task::spawn_blocking(move || {
            validate_config(&config)?;
            lock.validate_state_directory(&config.state_directory)?;
            config
                .source
                .verify_identity()
                .map_err(|_| SupervisorError::UnsafeWorkspace)?;
            Ok(())
        })
        .await
        .map_err(|_| SupervisorError::Io)?
    }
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
    /// No trusted credential boundary exists for a live route; nothing ran.
    CredentialBoundaryUnavailable,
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
            Self::CredentialBoundaryUnavailable => {
                "no independent credential boundary is configured; the live route stays closed"
            }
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

/// Credential-free worker with fixed mock and candidate-check entry points.
#[derive(Clone)]
pub struct RootlessMockWorker {
    config: MockContainerConfig,
    lock: Arc<SupervisorLock>,
    client: Client,
    authorization: WorkerAuthorization,
    candidate_profile: CandidateCheckProfile,
    offline_probe: Option<Arc<OfflineProbe>>,
    gateway_socket: Option<crate::inference_egress::GatewaySocketIdentity>,
    #[cfg(test)]
    pre_dispatch_cancel_after_gate: Option<Cancellation>,
    #[cfg(test)]
    cancel_after_create_intent: Option<Cancellation>,
}

/// Prepared backend is selected by operator configuration before task
/// disclosure. Native Review cannot fall back to Docker or another stage.
#[derive(Clone)]
pub(crate) enum PreparedProviderBackend {
    Docker(RootlessMockWorker),
    NativeRead(NativePreparedRead),
    NativeImplement(NativePreparedImplement),
}

/// Immutable, registered source and lease for one native read-only Review.
/// No Docker socket is acquired; the runtime contains only operator pins.
#[derive(Clone)]
pub(crate) struct NativePreparedRead {
    config: MockContainerConfig,
    lock: Arc<SupervisorLock>,
    store: PostgresEngineStore,
    lease: Lease,
    fingerprint: [u8; 32],
    runtime: Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
}

impl NativePreparedRead {
    pub(crate) async fn new(
        config: MockContainerConfig,
        lock: Arc<SupervisorLock>,
        store: PostgresEngineStore,
        lease: Lease,
        runtime: Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
        expected_role: crate::native_claude_channel_worker::NativeReadRole,
    ) -> Result<Self, SupervisorError> {
        if runtime.role() != expected_role
            || config.source.task_id() != lease.task_id
            || lease.fencing_token <= 0
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let checked = config.clone();
        let check_lock = Arc::clone(&lock);
        tokio::task::spawn_blocking(move || {
            validate_common_config(&checked)?;
            check_lock.validate_state_directory(&checked.state_directory)?;
            checked
                .source
                .verify_identity()
                .map_err(|_| SupervisorError::UnsafeWorkspace)
        })
        .await
        .map_err(|_| SupervisorError::Io)??;
        let fingerprint = store
            .register_worker_supervisor_scope(&lease, &lock)
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        runtime
            .target()
            .recheck()
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        lock.pin_worker_containerd_target(&lease, runtime.target().fingerprint())?;
        Ok(Self {
            config,
            lock,
            store,
            lease,
            fingerprint,
            runtime,
        })
    }

    pub(crate) fn role(&self) -> crate::native_claude_channel_worker::NativeReadRole {
        self.runtime.role()
    }

    async fn verify_dispatch(
        &self,
        dispatch: &ProviderDispatch<'_>,
    ) -> Result<(), SupervisorError> {
        if &self.lease != dispatch.lease()
            || dispatch.command().request().task_id != self.lease.task_id
            || !dispatch.matches_source_snapshot(&self.config.source)
            || dispatch.command().provider() != self.role().provider()
            || dispatch.command().request().stage != self.role().agent_stage()
            || dispatch.command().request().role != self.role().agent_role()
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let checked = self.config.clone();
        let lock = Arc::clone(&self.lock);
        tokio::task::spawn_blocking(move || {
            validate_common_config(&checked)?;
            lock.validate_state_directory(&checked.state_directory)?;
            checked
                .source
                .verify_identity()
                .map_err(|_| SupervisorError::UnsafeWorkspace)
        })
        .await
        .map_err(|_| SupervisorError::Io)??;
        self.runtime
            .target()
            .recheck()
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        self.lock
            .verify_worker_containerd_target(&self.lease, self.runtime.target().fingerprint())?;
        let start = tokio::time::Instant::now();
        let remaining = tokio::time::timeout(
            Duration::from_secs(5),
            self.store.verify_worker_supervisor_lease(
                &self.lease,
                &self.fingerprint,
                Some(&dispatch.pending_operation()),
            ),
        )
        .await
        .map_err(|_| SupervisorError::LeaseUnavailable)?
        .map_err(|_| SupervisorError::LeaseUnavailable)?;
        if start
            .checked_add(remaining)
            .is_none_or(|until| tokio::time::Instant::now() >= until)
        {
            return Err(SupervisorError::LeaseUnavailable);
        }
        Ok(())
    }

    pub(crate) async fn run_native_tool_free_read(
        &self,
        dispatch: &ProviderDispatch<'_>,
        scope: &crate::source_context::PinnedSourceContext,
        bundle: &crate::policy::PolicyBundle,
        route: &ToolFreeInferenceRoute,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<LiveProviderOutput, SupervisorError> {
        let request = dispatch.command().request();
        let pending = dispatch.pending_operation();
        let role = self.role();
        if role == crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let (_, source) =
            offline_dispatch_spec(&pending, request, self.lease.task_id, role.provider())?;
        if !source.eq_ignore_ascii_case(dispatch.source_sha())
            || dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || dispatch.operator_configuration_fingerprint()
                != Some(bundle.operator_configuration_fingerprint())
            || route.provider() != role.provider()
            || route.gateway().is_none()
            || budget.remaining_model_tokens == 0
            || cancellation.cancelled()
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let timeout = self
            .config
            .operation_timeout
            .min(budget.remaining_runtime)
            .min(Duration::from_secs(20 * 60));
        let deadline = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or(SupervisorError::TimedOut)?;
        if timeout.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        route.verify_profile(&[
            self.config.source.path(),
            &self.config.workspace,
            &self.config.state_directory,
        ])?;
        self.verify_dispatch(dispatch).await?;
        let source = Arc::clone(&self.config.source);
        let lease = self.lease.clone();
        let approved_scope = scope.clone();
        let bundle = bundle.clone();
        let approved = tokio::task::spawn_blocking(move || {
            approved_scope.read(&source, &lease, request, role.provider(), &bundle)
        })
        .await
        .map_err(|_| SupervisorError::Io)?
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        self.verify_dispatch(dispatch).await?;
        let input = dispatch
            .command()
            .tool_free_read_input(approved.text())
            .map_err(|_| SupervisorError::InvalidConfiguration)?;
        let invocation = match role {
            crate::native_claude_channel_worker::NativeReadRole::ClaudeReview => dispatch
                .command()
                .claude_session_id()
                .and_then(|id| Uuid::parse_str(id).ok()),
            crate::native_claude_channel_worker::NativeReadRole::CodexPlan => {
                dispatch.command().codex_invocation_id()
            }
            crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference => {
                return Err(SupervisorError::InvalidConfiguration);
            }
        }
        .filter(|id| !id.is_nil())
        .ok_or(SupervisorError::InvalidConfiguration)?;
        let intent = SupervisorIntent {
            task_id: request.task_id,
            operation_id: request.operation_id,
            attempt: request.attempt,
            fencing_token: u64::try_from(self.lease.fencing_token)
                .map_err(|_| SupervisorError::LeaseUnavailable)?,
        };
        let prepared = self.clone();
        let route = route.clone();
        let owner_cancellation = cancellation.clone();
        let stdout = run_owned_lifecycle(cancellation.clone(), async move {
            let authorization = crate::containerd_cli_transport::NativeReviewLeaseScope {
                role,
                inference: None,
                target: prepared.runtime.target(),
                lock: &prepared.lock,
                lease: &prepared.lease,
                store: &prepared.store,
                fingerprint: &prepared.fingerprint,
                pending: &pending,
                cancellation: &owner_cancellation,
                deadline,
            };
            let forbidden = [
                prepared.config.source.path(),
                prepared.config.workspace.as_path(),
            ];
            prepared
                .runtime
                .execute(
                    &authorization,
                    crate::containerd_cli_transport::NativeReviewDispatchInput {
                        intent,
                        invocation,
                        route: &route,
                        state_directory: &prepared.config.state_directory,
                        forbidden_paths: &forbidden,
                        input: &input,
                    },
                )
                .await
        })
        .await?;
        self.lock
            .verify_stopped_worker_operation(&self.lease, intent)?;
        self.lock.verify_gateway_stopped(&self.lease, intent)?;
        self.verify_dispatch(dispatch).await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let output = match role {
            crate::native_claude_channel_worker::NativeReadRole::ClaudeReview => {
                crate::provider_protocol::ProviderOutput {
                    stdout: &stdout,
                    final_message: None,
                    exit_success: true,
                }
            }
            crate::native_claude_channel_worker::NativeReadRole::CodexPlan => {
                codex_plan_worker::decode_output(&stdout)
                    .map_err(|_| SupervisorError::OutputInvalid)?
            }
            crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference => {
                return Err(SupervisorError::InvalidConfiguration);
            }
        };
        let bytes = output.stdout.to_vec();
        let final_message = output.final_message.map(<[u8]>::to_vec);
        dispatch
            .command()
            .validate_tool_free_read_output(output)
            .map_err(|_| SupervisorError::OutputInvalid)?;
        // Usage accounting remains exclusively in the existing Engine parser.
        Ok(LiveProviderOutput {
            stdout: bytes,
            final_message,
            staged: None,
        })
    }

    pub(crate) async fn run_native_patch_inference(
        &self,
        dispatch: &ProviderDispatch<'_>,
        scope: &crate::source_context::PinnedSourceContext,
        bundle: &crate::policy::PolicyBundle,
        route: &ToolFreeInferenceRoute,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<
        (
            Arc<crate::patch_apply_worker::PatchApplyJob>,
            VerifiedInferenceStop,
        ),
        SupervisorError,
    > {
        use crate::native_claude_channel_worker::NativeReadRole;
        let role = self.role();
        let request = dispatch.command().request();
        let pending = dispatch.pending_operation();
        let (_, source) =
            offline_dispatch_spec(&pending, request, self.lease.task_id, Provider::Codex)?;
        if role != NativeReadRole::CodexPatchInference
            || request.stage != AgentStage::Implement
            || dispatch.command().provider() != Provider::Codex
            || !source.eq_ignore_ascii_case(dispatch.source_sha())
            || dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || dispatch.operator_configuration_fingerprint()
                != Some(bundle.operator_configuration_fingerprint())
            || route.provider() != Provider::Codex
            || route.gateway().is_none()
            || budget.remaining_model_tokens == 0
            || cancellation.cancelled()
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let timeout = self
            .config
            .operation_timeout
            .min(budget.remaining_runtime)
            .min(Duration::from_secs(20 * 60));
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(SupervisorError::TimedOut)?;
        if timeout.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        self.verify_dispatch(dispatch).await?;
        let path = self.config.workspace.clone();
        let task_id = request.task_id;
        tokio::task::spawn_blocking(move || {
            let (registry, path) = acquire_workspace_registry(&path)?;
            let binding = registry.bind_task_workspace(task_id, &path)?;
            registry.verify_task_workspace(&binding)?;
            if !workspace_is_empty(binding.path())? {
                return Err(SupervisorError::UnsafeWorkspace);
            }
            Ok::<_, SupervisorError>(())
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        self.verify_dispatch(dispatch).await?;
        route.verify_profile(&[
            self.config.source.path(),
            &self.config.workspace,
            &self.config.state_directory,
        ])?;
        let source = Arc::clone(&self.config.source);
        let lease = self.lease.clone();
        let scope = scope.clone();
        let bundle = bundle.clone();
        let approved = tokio::task::spawn_blocking(move || {
            scope.read(&source, &lease, request, Provider::Codex, &bundle)
        })
        .await
        .map_err(|_| SupervisorError::Io)?
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        self.verify_dispatch(dispatch).await?;
        let command = dispatch
            .command()
            .prepare_bound_tool_free_patch(approved.text())
            .map_err(|_| SupervisorError::InvalidConfiguration)?;
        if command.source_context_digest() != approved.digest() {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let binding = InferenceBinding::new(
            request,
            u64::try_from(self.lease.fencing_token)
                .map_err(|_| SupervisorError::LeaseUnavailable)?,
            command.invocation_id(),
            command.source_context_digest(),
            dispatch.source_sha(),
            *dispatch.request_hash(),
        )?;
        let pair = binding.pair();
        // The child identity is irrevocably registered before gateway
        // registration, metadata creation, or any request bytes.
        self.lock.register_inference_pair(&self.lease, pair)?;
        self.verify_dispatch(dispatch).await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let child = pair.child;
        let prepared = self.clone();
        let route = route.clone();
        let owner_binding = binding.clone();
        let invocation = command.invocation_id();
        let input = command.stdin().to_vec();
        let owner_cancellation = cancellation.clone();
        let frame = run_owned_lifecycle(cancellation.clone(), async move {
            let authorization = crate::containerd_cli_transport::NativeReviewLeaseScope {
                role,
                inference: Some(&owner_binding),
                target: prepared.runtime.target(),
                lock: &prepared.lock,
                lease: &prepared.lease,
                store: &prepared.store,
                fingerprint: &prepared.fingerprint,
                pending: &pending,
                cancellation: &owner_cancellation,
                deadline: deadline.into(),
            };
            let forbidden = [
                prepared.config.source.path(),
                prepared.config.workspace.as_path(),
            ];
            prepared
                .runtime
                .execute(
                    &authorization,
                    crate::containerd_cli_transport::NativeReviewDispatchInput {
                        intent: child,
                        invocation,
                        route: &route,
                        state_directory: &prepared.config.state_directory,
                        forbidden_paths: &forbidden,
                        input: &input,
                    },
                )
                .await
        })
        .await?;
        self.lock
            .verify_stopped_worker_operation(&self.lease, child)?;
        self.lock
            .verify_gateway_normal_shutdown(&self.lease, child)?;
        self.verify_dispatch(dispatch).await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let output =
            codex_plan_worker::decode_output(&frame).map_err(|_| SupervisorError::OutputInvalid)?;
        let result = crate::codex_adapter::parse_patch_jsonl(
            output.stdout,
            output.final_message.ok_or(SupervisorError::OutputInvalid)?,
            &command,
            output.exit_success,
        )
        .map_err(|_| SupervisorError::OutputInvalid)?;
        let patch = Arc::new(
            crate::patch_apply_worker::PatchApplyJob::new(result, request, binding.context_digest)
                .map_err(|_| SupervisorError::OutputInvalid)?,
        );
        let proof = VerifiedInferenceStop {
            binding,
            patch_digest: patch.digest().to_owned(),
            deadline,
            token_limit: budget.remaining_model_tokens,
            gateway_required: true,
        };
        Ok((patch, proof))
    }

    pub(crate) async fn require_native_inference_stop(
        &self,
        dispatch: &ProviderDispatch<'_>,
        job: &crate::patch_apply_worker::PatchApplyJob,
        proof: &VerifiedInferenceStop,
    ) -> Result<(), SupervisorError> {
        let expected = InferenceBinding::from_dispatch(dispatch, job)?;
        if proof.binding != expected
            || proof.patch_digest != job.digest()
            || !proof.gateway_required
        {
            return Err(SupervisorError::OutputInvalid);
        }
        self.verify_dispatch(dispatch).await?;
        let pair = expected.pair();
        self.lock
            .verify_native_inference_for_apply(&self.lease, pair)?;
        Ok(())
    }

    pub(crate) async fn retire_native_over_budget_patch(
        &self,
        dispatch: &ProviderDispatch<'_>,
        job: &crate::patch_apply_worker::PatchApplyJob,
        proof: &VerifiedInferenceStop,
        budget: ExecutionBudget,
    ) -> Result<(), SupervisorError> {
        let tokens = job
            .reported_model_tokens()
            .ok_or(SupervisorError::OutputInvalid)?;
        if dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || budget.remaining_model_tokens != proof.token_limit
            || tokens <= budget.remaining_model_tokens
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        self.require_native_inference_stop(dispatch, job, proof)
            .await?;
        let pair = proof.binding.pair();
        // Exact child stop is known; retirement proves the apply parent was
        // never dispatched and makes a retry impossible under this fence.
        self.lock
            .retire_missing_inference_member(&self.lease, pair, pair.parent)?;
        self.lock
            .verify_never_dispatched_worker_operation(&self.lease, pair.parent)?;
        self.verify_dispatch(dispatch).await?;
        Ok(())
    }

    pub(crate) fn has_durable_stop(&self, lease: &Lease, operation_id: Uuid) -> bool {
        lease == &self.lease
            && self
                .lock
                .verify_resolved_worker_operation(lease, operation_id)
                .is_ok()
    }

    /// Cancellation never issues a second create or guesses a PID. The owned
    /// lifecycle continues the exact held-stop path; only durable proof counts.
    pub(crate) async fn wait_for_stopped(
        &self,
        lease: &Lease,
        operation_id: Uuid,
    ) -> Result<(), SupervisorError> {
        if lease != &self.lease {
            return Err(SupervisorError::LeaseUnavailable);
        }
        tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                if self
                    .lock
                    .verify_resolved_worker_operation(lease, operation_id)
                    .is_ok()
                {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| SupervisorError::TimedOut)?
    }
}

/// The registered Implement parent has an explicitly selected native child
/// inference runtime and separately pinned credential-free apply runtime.
#[derive(Clone)]
pub(crate) struct NativePreparedImplement {
    inference: NativePreparedRead,
    apply: Arc<crate::containerd_cli_transport::NativePatchApplyRuntime>,
}
impl NativePreparedImplement {
    pub(crate) fn new(
        inference: NativePreparedRead,
        apply: Arc<crate::containerd_cli_transport::NativePatchApplyRuntime>,
    ) -> Result<Self, SupervisorError> {
        if inference.role()
            != crate::native_claude_channel_worker::NativeReadRole::CodexPatchInference
            || inference.runtime.target().fingerprint() != apply.target().fingerprint()
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Ok(Self { inference, apply })
    }
    pub(crate) fn inference(&self) -> &NativePreparedRead {
        &self.inference
    }
    pub(crate) async fn run_patch_apply_dispatch(
        &self,
        dispatch: &ProviderDispatch<'_>,
        job: Arc<crate::patch_apply_worker::PatchApplyJob>,
        proof: &VerifiedInferenceStop,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<StagedArtifacts, SupervisorError> {
        self.inference
            .require_native_inference_stop(dispatch, &job, proof)
            .await?;
        let remaining = proof.apply_budget(budget, job.reported_model_tokens())?;
        // Refuse unsupported/ambiguous patch semantics before seeding or
        // launching the credential-free worker. This uses only the snapshot.
        let source = Arc::clone(&self.inference.config.source);
        let patch = job.stdin().to_vec();
        tokio::task::spawn_blocking(move || {
            crate::artifact_receiver::predict_patch_effect(&source, &patch).map(|_| ())
        })
        .await
        .map_err(|_| SupervisorError::Io)?
        .map_err(|_| SupervisorError::OutputInvalid)?;

        let timeout = self
            .inference
            .config
            .operation_timeout
            .min(remaining)
            .min(MAX_CANDIDATE_CHECK_RUNTIME);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(SupervisorError::TimedOut)?
            .min(proof.deadline);
        if timeout.is_zero() || cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let intent = proof.binding.pair().parent;
        let pending = dispatch.pending_operation();
        let prepared = self.clone();
        let owner_proof = proof.clone();
        let owner_cancel = cancellation.clone();
        let staged = run_owned_lifecycle(cancellation.clone(), async move {
            use crate::containerd_cli_transport::NativePatchApplyScope;
            let inference = &prepared.inference;
            let scope = NativePatchApplyScope {
                target: prepared.apply.target(),
                lock: &inference.lock,
                lease: &inference.lease,
                store: &inference.store,
                fingerprint: &inference.fingerprint,
                pending: &pending,
                job: &job,
                inference: &owner_proof,
                cancellation: &owner_cancel,
                deadline: deadline.into(),
            };
            scope.verify_live(intent).await?;
            inference
                .lock
                .validate_state_directory(&inference.config.state_directory)?;
            let source = Arc::clone(&inference.config.source);
            let workspace = inference.config.workspace.clone();
            let binding = tokio::task::spawn_blocking(move || {
                let (registry, path) = acquire_workspace_registry(&workspace)?;
                let binding = registry.bind_task_workspace(intent.task_id, &path)?;
                registry.verify_task_workspace(&binding)?;
                seed_worktree_from_snapshot(&source, binding.path())
                    .map_err(|_| SupervisorError::UnsafeWorkspace)?;
                registry.verify_task_workspace(&binding)?;
                Ok::<_, SupervisorError>(binding)
            })
            .await
            .map_err(|_| SupervisorError::Lock)??;
            scope.verify_live(intent).await?;
            let bytes = prepared
                .apply
                .execute(
                    &scope,
                    &inference.config.source,
                    &binding,
                    &inference.config.state_directory,
                    intent,
                )
                .await?;
            inference
                .lock
                .verify_stopped_worker_operation(&inference.lease, intent)?;
            scope.verify_live(intent).await?;
            let source = Arc::clone(&inference.config.source);
            let state = inference.config.state_directory.clone();
            let worker_job = Arc::clone(&job);
            let staged_binding = binding.clone();
            let staged = tokio::task::spawn_blocking(move || {
                let (registry, _) = acquire_workspace_registry(staged_binding.path())?;
                registry.verify_task_workspace(&staged_binding)?;
                collect_applied_patch(
                    &worker_job,
                    &bytes,
                    &source,
                    intent.operation_id,
                    &state,
                    staged_binding.path(),
                )
            })
            .await
            .map_err(|_| SupervisorError::Io)??;
            if let Err(error) = scope.verify_live(intent).await {
                staged.cleanup().map_err(|_| SupervisorError::Io)?;
                return Err(error);
            }
            let lock = Arc::clone(&inference.lock);
            let lease = inference.lease.clone();
            let staged = tokio::task::spawn_blocking(move || {
                cleanup_stopped_patch_workspace(&lock, &lease, intent, &binding, &staged)?;
                Ok::<_, SupervisorError>(staged)
            })
            .await
            .map_err(|_| SupervisorError::Io)??;
            if let Err(error) = scope.verify_live(intent).await {
                staged.cleanup().map_err(|_| SupervisorError::Io)?;
                return Err(error);
            }
            Ok(staged)
        })
        .await?;
        if let Err(error) = self.inference.verify_dispatch(dispatch).await {
            staged.cleanup().map_err(|_| SupervisorError::Io)?;
            return Err(error);
        }
        if cancellation.cancelled() {
            staged.cleanup().map_err(|_| SupervisorError::Io)?;
            return Err(SupervisorError::Cancelled);
        }
        Ok(staged)
    }
    /// Cancellation may retire only the absent apply parent after the child
    /// is fully resolved. An active/ambiguous parent remains blocked.
    pub(crate) async fn wait_for_stopped(
        &self,
        lease: &Lease,
        operation_id: Uuid,
    ) -> Result<(), SupervisorError> {
        if lease != &self.inference.lease {
            return Err(SupervisorError::LeaseUnavailable);
        }
        let lock = &self.inference.lock;
        tokio::time::timeout(Duration::from_secs(45), async {
            loop {
                if lock
                    .verify_resolved_worker_operation(lease, operation_id)
                    .is_ok()
                {
                    return Ok(());
                }
                if let Ok(Some(pair)) = lock.read_inference_pair(lease, operation_id)
                    && lock
                        .verify_resolved_worker_intent(lease, pair.child)
                        .is_ok()
                    && lock
                        .retire_missing_inference_member(lease, pair, pair.parent)
                        .is_ok()
                    && lock
                        .verify_resolved_worker_operation(lease, operation_id)
                        .is_ok()
                {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await
        .map_err(|_| SupervisorError::TimedOut)?
    }
}

/// A separate, domain-separated inference operation. Its stop record must
/// never be satisfied by the candidate apply worker's primary operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InferenceBinding {
    parent: AgentRequest,
    fencing_token: u64,
    invocation_id: Uuid,
    context_digest: [u8; 32],
    source_sha: String,
    request_hash: [u8; 32],
    child_intent: SupervisorIntent,
}

impl InferenceBinding {
    fn new(
        parent: AgentRequest,
        fencing_token: u64,
        invocation_id: Uuid,
        context_digest: [u8; 32],
        source_sha: &str,
        request_hash: [u8; 32],
    ) -> Result<Self, SupervisorError> {
        if parent.task_id.is_nil()
            || parent.operation_id.is_nil()
            || invocation_id.is_nil()
            || fencing_token == 0
            || parent.stage != AgentStage::Implement
            || parent.role != AgentRole::Implementer
            || parent.attempt > 3
            || !matches!(source_sha.len(), 40 | 64)
            || !source_sha
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let mut hasher = Sha3_256::new();
        hasher.update(b"mipsorcu:tool-free-inference-operation:v1:");
        hasher.update(parent.task_id.as_bytes());
        hasher.update(parent.operation_id.as_bytes());
        hasher.update(parent.attempt.to_be_bytes());
        hasher.update(fencing_token.to_be_bytes());
        hasher.update(invocation_id.as_bytes());
        hasher.update(context_digest);
        hasher.update(request_hash);
        hasher.update(source_sha.as_bytes());
        let digest = hasher.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        let child_id = Uuid::from_bytes(id);
        if child_id.is_nil() || child_id == parent.operation_id {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Ok(Self {
            parent,
            fencing_token,
            invocation_id,
            context_digest,
            source_sha: source_sha.to_owned(),
            request_hash,
            child_intent: SupervisorIntent {
                task_id: parent.task_id,
                operation_id: child_id,
                attempt: parent.attempt,
                fencing_token,
            },
        })
    }

    fn pair(&self) -> InferenceIntentPair {
        InferenceIntentPair {
            parent: SupervisorIntent {
                task_id: self.parent.task_id,
                operation_id: self.parent.operation_id,
                attempt: self.parent.attempt,
                fencing_token: self.fencing_token,
            },
            child: self.child_intent,
        }
    }

    fn from_dispatch(
        dispatch: &ProviderDispatch<'_>,
        job: &crate::patch_apply_worker::PatchApplyJob,
    ) -> Result<Self, SupervisorError> {
        if dispatch.command().request() != job.request()
            || dispatch.command().codex_invocation_id() != Some(job.invocation_id())
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Self::new(
            job.request(),
            u64::try_from(dispatch.lease().fencing_token)
                .map_err(|_| SupervisorError::LeaseUnavailable)?,
            job.invocation_id(),
            job.source_context_digest(),
            dispatch.source_sha(),
            *dispatch.request_hash(),
        )
    }
    pub(crate) fn matches_invocation(&self, invocation: Uuid) -> bool {
        self.invocation_id == invocation
    }

    /// Derive the exact already-correlated child pair from trusted parent
    /// binding; a primary Plan or Review lease cannot be used for inference.
    pub(crate) fn native_pair(
        &self,
        lease: &Lease,
        pending: &PendingWorkerOperation,
        child: SupervisorIntent,
    ) -> Result<InferenceIntentPair, SupervisorError> {
        let pair = self.pair();
        let source = match (pending.stage, pending.task_state) {
            (Stage::Implement, State::Implementing) => Some(pending.base_sha.as_str()),
            (Stage::Implement, State::Repairing) => pending.head_sha.as_deref(),
            _ => None,
        }
        .ok_or(SupervisorError::InvalidConfiguration)?;
        if pair.child != child
            || pair.parent.task_id != lease.task_id
            || u64::try_from(lease.fencing_token) != Ok(pair.parent.fencing_token)
            || pending.operation_id != pair.parent.operation_id
            || pending.attempt != pair.parent.attempt
            || pending.request_hash != self.request_hash
            || !source.eq_ignore_ascii_case(&self.source_sha)
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Ok(pair)
    }
}

/// Opaque joint evidence: only the trusted inference lifecycle in this module
/// may construct it, after independently resolving its distinct child intent.
/// No public constructor exists. The completed candidate's stop receipt cannot
/// produce this proof. The explicitly configured inference lifecycle is the
/// issuer; actual production use still requires independent qualification.
#[derive(Clone)]
pub struct VerifiedInferenceStop {
    binding: InferenceBinding,
    patch_digest: String,
    deadline: Instant,
    token_limit: u64,
    gateway_required: bool,
}

impl VerifiedInferenceStop {
    #[cfg(target_os = "linux")]
    pub(crate) fn native_apply_pair(
        &self,
        lease: &Lease,
        pending: &PendingWorkerOperation,
        job: &crate::patch_apply_worker::PatchApplyJob,
        intent: SupervisorIntent,
        deadline: Instant,
    ) -> Result<InferenceIntentPair, SupervisorError> {
        if self.binding.parent != job.request()
            || self.binding.invocation_id != job.invocation_id()
            || self.binding.context_digest != job.source_context_digest()
            || self.patch_digest != job.digest()
            || !self.gateway_required
            || job
                .reported_model_tokens()
                .is_none_or(|tokens| tokens > self.token_limit)
            || deadline > self.deadline
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let pair = self
            .binding
            .native_pair(lease, pending, self.binding.child_intent)?;
        if pair.parent != intent {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Ok(pair)
    }

    fn apply_budget(
        &self,
        budget: ExecutionBudget,
        tokens: Option<u64>,
    ) -> Result<Duration, SupervisorError> {
        if tokens.is_none_or(|tokens| tokens > self.token_limit.min(budget.remaining_model_tokens))
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        // The caller cannot extend the original reservation by supplying
        // another full runtime budget after inference already consumed it.
        let remaining = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(budget.remaining_runtime);
        if remaining.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        Ok(remaining)
    }
}

/// Independent verification from the registered scope, not a worker's
/// assertion. Neither an unrelated stopped child nor an applied parent is an
/// accounting-only stop.
pub(crate) fn verify_inference_budget_stop(
    lock: &SupervisorLock,
    lease: &Lease,
    request: AgentRequest,
    result: &crate::codex_adapter::CodexPatchResult,
    source_sha: &str,
    request_hash: [u8; 32],
) -> Result<(), SupervisorError> {
    if result.request() != request || request.task_id != lease.task_id {
        return Err(SupervisorError::OutputInvalid);
    }
    let fence =
        u64::try_from(lease.fencing_token).map_err(|_| SupervisorError::LeaseUnavailable)?;
    let binding = InferenceBinding::new(
        request,
        fence,
        result.invocation_id(),
        result.source_context_digest(),
        source_sha,
        request_hash,
    )?;
    let parent = SupervisorIntent {
        task_id: request.task_id,
        operation_id: request.operation_id,
        attempt: request.attempt,
        fencing_token: fence,
    };
    if lock.read_inference_pair(lease, parent.operation_id)? != Some(binding.pair()) {
        return Err(SupervisorError::OutputInvalid);
    }
    lock.verify_stopped_worker_operation(lease, binding.child_intent)?;
    lock.verify_gateway_stopped(lease, binding.child_intent)?;
    lock.verify_never_dispatched_worker_operation(lease, parent)?;
    Ok(())
}

#[derive(Clone, Copy)]
struct OfflineProbeSpec {
    protocol: ProviderProtocol,
    stage: AgentStage,
    role: AgentRole,
    domain: &'static [u8],
    mode: &'static str,
    runtime_directory: &'static str,
    prompt: &'static str,
    capture_implementation: bool,
}

struct ToolFreeInferenceJob {
    command: crate::codex_adapter::CodexPatchCommand,
    binding: InferenceBinding,
    route: ToolFreeInferenceRoute,
}

/// Only a source-disclosure-approved, bounded stdin. It cannot authorize
/// additional file reads or a candidate artifact.
struct ToolFreeReadJob {
    input: Vec<u8>,
    request: AgentRequest,
    route: ToolFreeInferenceRoute,
}

struct OfflineProbe {
    spec: OfflineProbeSpec,
    command: Arc<PreparedProviderCommand>,
    dispatch: Option<OfflineProviderDispatch>,
    /// Operator-authorized route. `None` keeps the offline network, mounts
    /// and discard-only output contract.
    live: Option<LiveProviderRoute>,
    patch_job: Option<Arc<crate::patch_apply_worker::PatchApplyJob>>,
    inference_job: Option<Arc<ToolFreeInferenceJob>>,
    read_job: Option<Arc<ToolFreeReadJob>>,
}

impl OfflineProbe {
    fn isolated_inference_route(&self) -> Option<&ToolFreeInferenceRoute> {
        self.inference_job
            .as_ref()
            .map(|job| &job.route)
            .or_else(|| self.read_job.as_ref().map(|job| &job.route))
    }

    fn new(spec: OfflineProbeSpec, command: PreparedProviderCommand) -> Self {
        Self {
            spec,
            command: Arc::new(command),
            dispatch: None,
            live: None,
            patch_job: None,
            inference_job: None,
            read_job: None,
        }
    }
}

struct OfflineProviderDispatch {
    operation: PendingWorkerOperation,
    model_token_limit: u64,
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
    fn registered_lease(&self) -> Option<&Lease> {
        match self {
            Self::Registered { lease, .. } => Some(lease),
            #[cfg(test)]
            Self::Synthetic => None,
        }
    }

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
        self.verify_live_with_operation(None).await
    }

    async fn verify_live_with_operation(
        &self,
        operation: Option<&PendingWorkerOperation>,
    ) -> Result<WorkerLeaseWindow, SupervisorError> {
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
                    store.verify_worker_supervisor_lease(lease, fingerprint, operation),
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
            Self::Synthetic if operation.is_none() => Ok(WorkerLeaseWindow::Synthetic),
            #[cfg(test)]
            Self::Synthetic => Err(SupervisorError::LeaseUnavailable),
        }
    }
}

struct RunState {
    workspace: WorkspaceBinding,
    container_id_is_durable: bool,
    container_was_removed: bool,
}

enum WorkerOutput {
    Mock(MockAgentResult),
    Compile(CandidateCompileStatus),
    OfflineProviderProbe(OfflineProbeMetadata),
    OfflineImplementationArtifacts(Box<StagedArtifacts>),
    LiveProvider(Box<LiveProviderOutput>),
    AppliedPatch(Box<StagedArtifacts>),
    InferenceFrame(Vec<u8>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct OfflineProbeMetadata {
    provider: Provider,
    outcome: Outcome,
    tokens: u64,
    fixture_artifact_verified: bool,
}

/// Metadata observed from a credential-free fixture under the real registered
/// worker lifecycle. Never an authenticated model response, candidate commit,
/// billing receipt or Engine stage result. Raw output and fixture changes are
/// discarded before this value is returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OfflineDispatchObservation {
    pub request: AgentRequest,
    pub fencing_token: i64,
    pub provider: Provider,
    pub outcome: Outcome,
    pub fixture_reported_tokens: u64,
    pub fixture_artifact_verified: bool,
}

/// Operator-controlled inputs for reacquiring one staged implementation.
/// The repository and both snapshot parents must remain private and exclusive
/// through the compile check.
pub struct CandidateStaging {
    pub repository: PathBuf,
    pub directory: PathBuf,
    pub parent_snapshot: Arc<SourceSnapshot>,
}

/// Local paths and pinned image supplied by the operator controlling a worker scope.
/// The Git repository, staging, and snapshot parents must remain exclusive to
/// that operator throughout validation.
#[derive(Clone)]
pub struct RegisteredCandidateCompileConfig {
    pub daemon_socket: PathBuf,
    pub image: String,
    pub repository: PathBuf,
    pub staging_directory: PathBuf,
    pub parent_snapshot_directory: PathBuf,
    pub candidate_snapshot_directory: PathBuf,
    pub workspace: PathBuf,
    pub state_directory: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateCheckProfile {
    Compile,
    RustChecks,
}

impl CandidateCheckProfile {
    fn identifier(self) -> &'static str {
        match self {
            Self::Compile => "offline-cargo-check-v1",
            Self::RustChecks => "offline-rust-checks-v5",
        }
    }

    pub(crate) fn bootstrap(self) -> &'static str {
        match self {
            Self::Compile => COMPILE_BOOTSTRAP,
            Self::RustChecks => RUST_CHECKS_BOOTSTRAP,
        }
    }

    pub(crate) fn memory_bytes(self) -> u64 {
        // The test linker and tmpfs-backed Cargo target both count against memory.
        match self {
            Self::Compile => 2 * 1024 * 1024 * 1024,
            Self::RustChecks => 4 * 1024 * 1024 * 1024,
        }
    }

    pub(crate) fn tmpfs(self) -> &'static str {
        match self {
            Self::Compile => COMPILE_TMPFS,
            Self::RustChecks => RUST_CHECKS_TMPFS,
        }
    }

    fn operation_id(self, task_id: Uuid, attempt: u32, state: State) -> Uuid {
        match self {
            Self::Compile => operation_key(task_id, attempt, state, Stage::Validate),
            Self::RustChecks => unpublished_candidate_validation_key(task_id, attempt, state),
        }
    }
}

/// Evidence for one fixed check profile, scoped to its worker lease and candidate.
pub struct CandidateCheckObservation {
    intent: SupervisorIntent,
    candidate_sha: String,
    image: String,
    profile: CandidateCheckProfile,
    status: CandidateCompileStatus,
}

pub type CandidateCompileObservation = CandidateCheckObservation;

impl CandidateCheckObservation {
    pub fn intent(&self) -> SupervisorIntent {
        self.intent
    }

    pub fn candidate_sha(&self) -> &str {
        &self.candidate_sha
    }

    pub fn image(&self) -> &str {
        &self.image
    }

    pub fn profile(&self) -> CandidateCheckProfile {
        self.profile
    }

    pub fn status(&self) -> CandidateCompileStatus {
        self.status
    }
}

/// Adopts one operator-configured worker scope for the Engine's offline Rust checks.
pub struct RegisteredCandidateValidator {
    config: RegisteredCandidateCompileConfig,
    store: PostgresEngineStore,
    lock: Option<Arc<SupervisorLock>>,
    native: Option<Arc<crate::containerd_cli_transport::NativeValidationRuntime>>,
}

struct ExpectedCandidateCheck {
    lease: Lease,
    validation_id: Uuid,
    hint: LocalCandidateHint,
    native: Option<(
        Arc<crate::containerd_cli_transport::NativeValidationRuntime>,
        tokio::time::Instant,
    )>,
}

impl RegisteredCandidateValidator {
    pub fn new(config: RegisteredCandidateCompileConfig, store: PostgresEngineStore) -> Self {
        Self {
            config,
            store,
            lock: None,
            native: None,
        }
    }

    /// Reuse the exact operator-held lease lock when composed into Engine.
    /// Opening the same flock again would deadlock the validation stage.
    pub fn with_shared_lock(mut self, lock: Arc<SupervisorLock>) -> Self {
        self.lock = Some(lock);
        self
    }

    /// Explicit alternative backend, sharing the same qualified RustChecks
    /// runtime as the published validator. Existing Docker remains default.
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
        if !self.store.same_instance(store)
            || !self.lock.as_ref().is_some_and(|v| Arc::ptr_eq(v, lock))
        {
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
        validation_id: Uuid,
        policy: &TrustedPolicy,
        hint: &LocalCandidateHint,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<bool, SupervisorError> {
        if budget.remaining_model_tokens != 0 || validation_id.is_nil() {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let timeout = budget.remaining_runtime.min(MAX_CANDIDATE_CHECK_RUNTIME);
        if timeout.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        let config = self.config.clone();
        let store = self.store.clone();
        let policy = policy.clone();
        let lock = self.lock.clone();
        let expected = ExpectedCandidateCheck {
            lease: lease.clone(),
            validation_id,
            hint: hint.clone(),
            native: self
                .native
                .as_ref()
                .map(|runtime| (Arc::clone(runtime), tokio::time::Instant::now() + timeout)),
        };
        let child_cancellation = cancellation.clone();
        let observation = tokio::time::timeout(
            timeout,
            run_owned_lifecycle(cancellation, async move {
                run_registered_candidate_check_inner(
                    config,
                    store,
                    &policy,
                    CandidateCheckProfile::RustChecks,
                    Some(&expected),
                    lock,
                    child_cancellation,
                )
                .await
            }),
        )
        .await
        .map_err(|_| SupervisorError::TimedOut)??;
        Ok(observation.status() == CandidateCompileStatus::Passed)
    }

    pub(crate) async fn verify_stopped(
        &self,
        lease: &Lease,
        validation_id: Uuid,
    ) -> Result<(), SupervisorError> {
        tokio::time::timeout(DOCKER_TIMEOUT, async {
            loop {
                let directory = self.config.state_directory.clone();
                let expected_lease = lease.clone();
                let shared = self.lock.clone();
                let scope = tokio::task::spawn_blocking(move || {
                    let lock = candidate_scope_lock(&directory, shared)?;
                    let fingerprint = lock.bound_worker_scope_fingerprint(&expected_lease)?;
                    lock.verify_resolved_worker_operation(&expected_lease, validation_id)?;
                    Ok::<_, SupervisorLockError>((lock, fingerprint))
                })
                .await
                .map_err(|_| SupervisorError::Lock)?;
                match scope {
                    Ok((_lock, fingerprint)) => {
                        WorkerAuthorization::Registered {
                            store: self.store.clone(),
                            lease: lease.clone(),
                            fingerprint,
                        }
                        .verify_live()
                        .await?;
                        let task = self
                            .store
                            .load(lease)
                            .await
                            .map_err(|_| SupervisorError::LeaseUnavailable)?;
                        if !matches!(task.state, State::Implementing | State::Repairing)
                            || validation_id
                                != unpublished_candidate_validation_key(
                                    lease.task_id,
                                    task.attempts,
                                    task.state,
                                )
                        {
                            return Err(SupervisorError::InvalidConfiguration);
                        }
                        return Ok(());
                    }
                    Err(SupervisorLockError::AlreadyHeld) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(SupervisorLockError::InvalidIntentRecord) if self.lock.is_some() => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        })
        .await
        .map_err(|_| SupervisorError::TimedOut)?
    }
}

/// Run the fixed offline compile check using an existing supervisor scope and
/// its current lease. The caller must keep polling through worker cleanup and
/// may signal the supplied cancellation token. The result covers only this check.
pub async fn compile_registered_candidate(
    config: RegisteredCandidateCompileConfig,
    store: PostgresEngineStore,
    policy: &TrustedPolicy,
    cancellation: Cancellation,
) -> Result<CandidateCompileObservation, SupervisorError> {
    run_registered_candidate_check(
        config,
        store,
        policy,
        CandidateCheckProfile::Compile,
        cancellation,
    )
    .await
}

/// Run the chosen fixed checks using an existing supervisor scope and live lease.
/// The caller must keep polling through worker cleanup or let the supervisor
/// record an unresolved operation if the process terminates.
pub async fn run_registered_candidate_check(
    config: RegisteredCandidateCompileConfig,
    store: PostgresEngineStore,
    policy: &TrustedPolicy,
    profile: CandidateCheckProfile,
    cancellation: Cancellation,
) -> Result<CandidateCheckObservation, SupervisorError> {
    run_registered_candidate_check_inner(config, store, policy, profile, None, None, cancellation)
        .await
}

fn candidate_scope_lock(
    directory: &Path,
    shared: Option<Arc<SupervisorLock>>,
) -> Result<Arc<SupervisorLock>, SupervisorLockError> {
    let lock = match shared {
        Some(lock) => lock,
        None => Arc::new(acquire(directory)?),
    };
    lock.validate_state_directory(directory)?;
    Ok(lock)
}

async fn run_registered_candidate_check_inner(
    config: RegisteredCandidateCompileConfig,
    store: PostgresEngineStore,
    policy: &TrustedPolicy,
    profile: CandidateCheckProfile,
    expected_check: Option<&ExpectedCandidateCheck>,
    shared_lock: Option<Arc<SupervisorLock>>,
    cancellation: Cancellation,
) -> Result<CandidateCheckObservation, SupervisorError> {
    if cancellation.cancelled() {
        return Err(SupervisorError::Cancelled);
    }
    let directory = config.state_directory.clone();
    let (lock, lease, fingerprint) = tokio::task::spawn_blocking(move || {
        let lock = candidate_scope_lock(&directory, shared_lock)?;
        let (lease, fingerprint) = lock.bound_worker_lease()?;
        Ok::<_, SupervisorLockError>((lock, lease, fingerprint))
    })
    .await
    .map_err(|_| SupervisorError::Lock)??;
    if expected_check.is_some_and(|expected| expected.lease != lease) {
        return Err(SupervisorError::LeaseUnavailable);
    }
    let authorization = WorkerAuthorization::Registered {
        store: store.clone(),
        lease: lease.clone(),
        fingerprint,
    };
    authorization.verify_live().await?;
    let task = tokio::time::timeout(DOCKER_TIMEOUT, store.load(&lease))
        .await
        .map_err(|_| SupervisorError::LeaseUnavailable)?
        .map_err(|_| SupervisorError::LeaseUnavailable)?;
    if task.validate().is_err()
        || task.task_id != lease.task_id.to_string()
        || !matches!(task.state, State::Implementing | State::Repairing)
        || policy.base_ref != "develop"
        || task.base_sha != policy.base_sha
        || task.max_attempts != policy.max_attempts
        || task.model_tokens > task.model_budget.min(policy.max_model_tokens)
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    let implementation_id =
        operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);
    let expected = LocalCandidateHintExpectation {
        operation_key: implementation_id,
        attempt: task.attempts,
        request_hash: request_hash(&task, Stage::Implement),
        base_sha: task.base_sha.clone(),
        parent_sha: task.head_sha.as_ref().unwrap_or(&task.base_sha).clone(),
    };
    let hint = tokio::time::timeout(
        DOCKER_TIMEOUT,
        store.load_local_candidate_hint(&lease, &expected),
    )
    .await
    .map_err(|_| SupervisorError::LeaseUnavailable)?
    .map_err(|_| SupervisorError::LeaseUnavailable)?
    .filter(|hint| hint.original_fencing_token == lease.fencing_token)
    .ok_or(SupervisorError::LeaseUnavailable)?;
    let validation_id = profile.operation_id(lease.task_id, task.attempts, task.state);
    if expected_check
        .is_some_and(|expected| expected.validation_id != validation_id || expected.hint != hint)
    {
        return Err(SupervisorError::OutputInvalid);
    }
    let implementation = SupervisorIntent {
        task_id: lease.task_id,
        operation_id: implementation_id,
        attempt: task.attempts,
        fencing_token: u64::try_from(lease.fencing_token)
            .map_err(|_| SupervisorError::LeaseUnavailable)?,
    };
    let stop_lock = Arc::clone(&lock);
    let stop_lease = lease.clone();
    tokio::task::spawn_blocking(move || {
        stop_lock.verify_stopped_worker_operation(&stop_lease, implementation)
    })
    .await
    .map_err(|_| SupervisorError::Lock)??;
    if cancellation.cancelled() {
        return Err(SupervisorError::Cancelled);
    }
    let native = expected_check.and_then(|check| check.native.as_ref());
    let client = if let Some((runtime, _)) = native {
        if profile != CandidateCheckProfile::RustChecks || runtime.image() != config.image {
            return Err(SupervisorError::InvalidConfiguration);
        }
        runtime
            .target()
            .recheck()
            .await
            .map_err(|_| SupervisorError::ContainerMismatch)?;
        // The completed implementation and candidate check must use the
        // same native target within the already registered worker scope.
        lock.verify_worker_containerd_target(&lease, runtime.target().fingerprint())?;
        None
    } else {
        Some(verified_worker_client(&lock, &lease, &config.daemon_socket).await?)
    };
    if cancellation.cancelled() {
        return Err(SupervisorError::Cancelled);
    }
    let source_repo = config.repository.clone();
    let parent_sha = hint.parent_sha.clone();
    let candidate_sha = hint.candidate_sha.clone();
    let parent_snapshot_directory = config.parent_snapshot_directory;
    let candidate_snapshot_directory = config.candidate_snapshot_directory;
    let task_id = lease.task_id;
    let (parent, candidate) = tokio::task::spawn_blocking(move || {
        materialize_candidate_snapshots(
            &parent_snapshot_directory,
            &candidate_snapshot_directory,
            task_id,
            &parent_sha,
            &candidate_sha,
            |directory, task_id, commit_sha| {
                create_snapshot(&source_repo, directory, task_id, commit_sha)
                    .map_err(|_| SupervisorError::UnsafeWorkspace)
            },
        )
    })
    .await
    .map_err(|_| SupervisorError::Io)??;
    let worker_config = MockContainerConfig {
        daemon_socket: config.daemon_socket,
        image: config.image,
        source: Arc::clone(&candidate),
        workspace: config.workspace,
        state_directory: config.state_directory,
        memory_bytes: profile.memory_bytes(),
        nano_cpus: VALIDATION_CPU_NANOS,
        pids_limit: VALIDATION_PIDS_LIMIT,
        cpu_period_micros: VALIDATION_CPU_PERIOD_MICROS,
        operation_timeout: MAX_CANDIDATE_CHECK_RUNTIME,
    };
    let staging = CandidateStaging {
        repository: config.repository,
        directory: config.staging_directory,
        parent_snapshot: Arc::clone(&parent),
    };
    let (result, remove_candidate) = if let Some((runtime, deadline)) = native {
        let result = run_native_candidate_compile(
            CandidateCompilePreparation {
                config: &worker_config,
                profile,
                authorization: &authorization,
                lock: &lock,
                validation_id,
                task: &task,
                hint: &hint,
                staging,
                cancellation: &cancellation,
                native_receipt: None,
            },
            runtime,
            *deadline,
        )
        .await;
        let validation_intent = SupervisorIntent {
            operation_id: validation_id,
            ..implementation
        };
        let stopped = result.is_ok()
            || lock
                .verify_stopped_worker_operation(&lease, validation_intent)
                .is_ok();
        drop(worker_config);
        (result, stopped)
    } else {
        let worker = RootlessMockWorker {
            config: worker_config,
            lock: Arc::clone(&lock),
            client: client.ok_or(SupervisorError::InvalidConfiguration)?,
            authorization: authorization.clone(),
            candidate_profile: profile,
            offline_probe: None,
            gateway_socket: None,
            #[cfg(test)]
            pre_dispatch_cancel_after_gate: None,
            #[cfg(test)]
            cancel_after_create_intent: None,
        };
        let outcome = match worker.config.validate_local(&lock).await {
            Ok(()) if !cancellation.cancelled() => {
                let result = worker
                    .run_candidate_compile(
                        validation_id,
                        &task,
                        &hint,
                        staging,
                        cancellation.clone(),
                    )
                    .await;
                let stopped = result.is_ok();
                (result, stopped)
            }
            Ok(()) => {
                drop(staging);
                (Err(SupervisorError::Cancelled), true)
            }
            Err(error) => {
                drop(staging);
                (Err(error), true)
            }
        };
        drop(worker);
        outcome
    };
    tokio::task::spawn_blocking(move || {
        // The parent was never mounted. Keep the candidate on any ambiguous launch or stop.
        let parent_cleanup = cleanup_compile_snapshot(parent);
        let candidate_cleanup = if remove_candidate {
            cleanup_compile_snapshot(candidate)
        } else {
            Ok(())
        };
        parent_cleanup.and(candidate_cleanup)
    })
    .await
    .map_err(|_| SupervisorError::Io)??;
    let observation = result?;
    authorization.verify_live().await?.require_current()?;
    if cancellation.cancelled() {
        return Err(SupervisorError::Cancelled);
    }
    Ok(observation)
}

struct CandidateCompilePreparation<'a> {
    config: &'a MockContainerConfig,
    profile: CandidateCheckProfile,
    authorization: &'a WorkerAuthorization,
    lock: &'a Arc<SupervisorLock>,
    validation_id: Uuid,
    task: &'a TaskRecord,
    hint: &'a LocalCandidateHint,
    staging: CandidateStaging,
    cancellation: &'a Cancellation,
    native_receipt: Option<([u8; 32], [u8; 32])>,
}

struct PreparedCandidateCompile {
    intent: SupervisorIntent,
    binding_digest: [u8; 32],
    recorded: Option<CandidateCompileStatus>,
}

/// Runtime-independent proof of the exact completed implementation and
/// staged direct child. Neither backend can skip or replace these checks.
async fn prepare_candidate_compile(
    preparation: CandidateCompilePreparation<'_>,
) -> Result<PreparedCandidateCompile, SupervisorError> {
    let CandidateCompilePreparation {
        config,
        profile,
        authorization,
        lock,
        validation_id,
        task,
        hint,
        staging,
        cancellation,
        native_receipt,
    } = preparation;
    let (store, lease) = match authorization {
        WorkerAuthorization::Registered { store, lease, .. } => (store, lease),
        #[cfg(test)]
        WorkerAuthorization::Synthetic => return Err(SupervisorError::LeaseUnavailable),
    };
    let intent =
        bind_compile_request_for_config(config, profile, lease, validation_id, task, hint)?;
    if staging.parent_snapshot.task_id() != lease.task_id
        || staging.parent_snapshot.commit_sha() != hint.parent_sha
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    if cancellation.cancelled() {
        return Err(SupervisorError::Cancelled);
    }
    let expected = LocalCandidateHintExpectation {
        operation_key: hint.operation_key,
        attempt: hint.attempt,
        request_hash: hint.request_hash,
        base_sha: hint.base_sha.clone(),
        parent_sha: hint.parent_sha.clone(),
    };
    if !matches!(tokio::time::timeout(
            DOCKER_TIMEOUT,
            store.load_local_candidate_hint(lease, &expected),
        ).await, Ok(Ok(Some(stored))) if &stored == hint)
    {
        return Err(SupervisorError::LeaseUnavailable);
    }
    authorization.verify_live().await?;
    let binding_digest =
        compile_binding_digest_for_config(config, profile, intent, hint, native_receipt)?;
    let lock = Arc::clone(lock);
    let scope_lease = lease.clone();
    let source = Arc::clone(&config.source);
    let implementation = SupervisorIntent {
        operation_id: hint.operation_key,
        ..intent
    };
    let recorded = tokio::task::spawn_blocking(move || {
        lock.verify_stopped_worker_operation(&scope_lease, implementation)?;
        let parent = &staging.parent_snapshot;
        parent
            .verify_identity()
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        source
            .verify_identity()
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        let staged = reopen_artifacts(
            parent,
            intent.task_id,
            implementation.operation_id,
            &staging.directory,
        )
        .map_err(|_| SupervisorError::OutputInvalid)?;
        let matched = verify_staged_commit_match(
            parent,
            &source,
            &staged,
            intent.task_id,
            implementation.operation_id,
        )
        .map_err(|_| SupervisorError::OutputInvalid)?;
        observe_direct_commit_parent(
            &staging.repository,
            matched.base_commit(),
            matched.candidate_commit(),
        )
        .map_err(|_| SupervisorError::OutputInvalid)?;
        lock.load_candidate_compile(&scope_lease, intent, binding_digest)
            .map_err(SupervisorError::from)
    })
    .await
    .map_err(|_| SupervisorError::Lock)??;
    Ok(PreparedCandidateCompile {
        intent,
        binding_digest,
        recorded,
    })
}

async fn run_native_candidate_compile(
    mut preparation: CandidateCompilePreparation<'_>,
    runtime: &crate::containerd_cli_transport::NativeValidationRuntime,
    deadline: tokio::time::Instant,
) -> Result<CandidateCompileObservation, SupervisorError> {
    use crate::containerd_cli_transport::{
        NativeValidationDispatchContext, NativeValidationSubject,
    };
    let config = preparation.config;
    let profile = preparation.profile;
    let authorization = preparation.authorization;
    let lock = preparation.lock;
    let task = preparation.task;
    let hint = preparation.hint;
    let cancellation = preparation.cancellation;
    if profile != CandidateCheckProfile::RustChecks || runtime.image() != config.image {
        return Err(SupervisorError::InvalidConfiguration);
    }
    let (store, lease, fingerprint) = match authorization {
        WorkerAuthorization::Registered {
            store,
            lease,
            fingerprint,
        } => (store, lease, fingerprint),
        #[cfg(test)]
        WorkerAuthorization::Synthetic => return Err(SupervisorError::LeaseUnavailable),
    };
    lock.validate_state_directory(&config.state_directory)?;
    runtime
        .target()
        .recheck()
        .await
        .map_err(|_| SupervisorError::ContainerMismatch)?;
    lock.verify_worker_containerd_target(lease, runtime.target().fingerprint())?;
    preparation.native_receipt = Some((
        *runtime.template_digest(),
        runtime.receipt_configuration_digest(),
    ));
    let PreparedCandidateCompile {
        intent,
        binding_digest,
        recorded,
    } = prepare_candidate_compile(preparation).await?;
    let context = NativeValidationDispatchContext {
        target: runtime.target(),
        lock,
        lease,
        store,
        fingerprint,
        subject: NativeValidationSubject::Candidate {
            state: task.state,
            hint,
        },
        cancellation,
        deadline,
        receipt_digest: binding_digest,
    };
    context.verify_live(intent).await?;
    let status = if let Some(status) = recorded {
        status
    } else {
        let status = runtime
            .run(&config.source, &config.state_directory, intent, &context)
            .await?;
        context.verify_live(intent).await?;
        let lock = Arc::clone(lock);
        let lease = lease.clone();
        tokio::task::spawn_blocking(move || {
            lock.record_candidate_compile(&lease, intent, binding_digest, status)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        status
    };
    context.verify_live(intent).await?;
    Ok(CandidateCompileObservation {
        intent,
        candidate_sha: config.source.commit_sha().to_owned(),
        image: config.image.clone(),
        profile,
        status,
    })
}

fn compile_binding_digest_for_config(
    config: &MockContainerConfig,
    profile: CandidateCheckProfile,
    intent: SupervisorIntent,
    hint: &LocalCandidateHint,
    native: Option<([u8; 32], [u8; 32])>,
) -> Result<[u8; 32], SupervisorError> {
    // Bump the profile version if the container's fixed compile settings change.
    let mut identity = json!({
        "profile": profile.identifier(),
        "intent": intent,
        "implementation_id": hint.operation_key,
        "implementation_fence": hint.original_fencing_token,
        "request_hash": hint.request_hash,
        "result_digest": hint.result_digest,
        "model_tokens": hint.model_tokens,
        "base_sha": hint.base_sha,
        "parent_sha": hint.parent_sha,
        "candidate_sha": hint.candidate_sha,
        "image": config.image,
        "script": profile.bootstrap(),
        "env": COMPILE_ENV,
        "tmpfs": profile.tmpfs(),
        "memory_bytes": config.memory_bytes,
        "nano_cpus": config.nano_cpus,
        "cpu_period_micros": config.cpu_period_micros,
        "pids_limit": config.pids_limit,
        "timeout": config.operation_timeout,
    });
    if let Some((template, runtime)) = native {
        identity["binding"] = json!("candidate-rust-checks-v2");
        identity["runtime"] = json!("containerd-native-v1");
        identity["oci_template_digest"] = json!(template);
        identity["runtime_config_digest"] = json!(runtime);
    }
    let bytes = serde_json::to_vec(&identity).map_err(|_| SupervisorError::InvalidConfiguration)?;
    Ok(Sha3_256::digest(bytes).into())
}

fn bind_compile_request_for_config(
    config: &MockContainerConfig,
    profile: CandidateCheckProfile,
    lease: &Lease,
    validation_id: Uuid,
    task: &TaskRecord,
    hint: &LocalCandidateHint,
) -> Result<SupervisorIntent, SupervisorError> {
    let task_id = lease.task_id;
    let implementation_id = operation_key(task_id, task.attempts, task.state, Stage::Implement);
    let parent = task.head_sha.as_deref().unwrap_or(&task.base_sha);
    if task.task_id != task_id.to_string()
        || !matches!(task.state, State::Implementing | State::Repairing)
        || validation_id != profile.operation_id(task_id, task.attempts, task.state)
        || hint.task_id != task_id
        || hint.operation_key != implementation_id
        || hint.attempt != task.attempts
        || hint.base_sha != task.base_sha
        || hint.parent_sha != parent
        || hint.request_hash != request_hash(task, Stage::Implement)
        || hint.original_fencing_token <= 0
        || hint.original_fencing_token != lease.fencing_token
        || hint.candidate_sha == parent
        || config.source.commit_sha() != hint.candidate_sha
        || config.source.task_id() != task_id
        || config
            .source
            .path()
            .as_os_str()
            .as_encoded_bytes()
            .contains(&b':')
        || config
            .state_directory
            .as_os_str()
            .as_encoded_bytes()
            .contains(&b':')
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    Ok(SupervisorIntent {
        task_id,
        operation_id: validation_id,
        attempt: task.attempts,
        fencing_token: u64::try_from(lease.fencing_token)
            .map_err(|_| SupervisorError::LeaseUnavailable)?,
    })
}

fn cleanup_compile_snapshot(snapshot: Arc<SourceSnapshot>) -> Result<(), SupervisorError> {
    Arc::try_unwrap(snapshot)
        .map_err(|_| SupervisorError::UnsafeWorkspace)?
        .cleanup()
        .map_err(|_| SupervisorError::Io)
}

fn materialize_candidate_snapshots(
    parent_directory: &Path,
    candidate_directory: &Path,
    task_id: Uuid,
    parent_sha: &str,
    candidate_sha: &str,
    mut create: impl FnMut(&Path, Uuid, &str) -> Result<SourceSnapshot, SupervisorError>,
) -> Result<(Arc<SourceSnapshot>, Arc<SourceSnapshot>), SupervisorError> {
    let parent_directory =
        fs::canonicalize(parent_directory).map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let candidate_directory =
        fs::canonicalize(candidate_directory).map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let parent_metadata =
        fs::metadata(&parent_directory).map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let candidate_metadata =
        fs::metadata(&candidate_directory).map_err(|_| SupervisorError::UnsafeWorkspace)?;
    if !parent_metadata.is_dir()
        || !candidate_metadata.is_dir()
        || parent_directory == candidate_directory
        || parent_directory.starts_with(&candidate_directory)
        || candidate_directory.starts_with(&parent_directory)
        || (parent_metadata.dev(), parent_metadata.ino())
            == (candidate_metadata.dev(), candidate_metadata.ino())
    {
        return Err(SupervisorError::UnsafeWorkspace);
    }

    let parent = create(&parent_directory, task_id, parent_sha)?;
    match create(&candidate_directory, task_id, candidate_sha) {
        Ok(candidate) => Ok((Arc::new(parent), Arc::new(candidate))),
        Err(error) => {
            parent.cleanup().map_err(|_| SupervisorError::Io)?;
            Err(error)
        }
    }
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

/// Reopens the old supervisor scope after its owner has exited and obtains
/// stop evidence for an expired lease. The returned seal authorizes only the
/// existing database recovery checks; it does not replay the operation.
pub async fn recover_expired_mock_operation(
    store: &TaskStore,
    lease: &Lease,
    state_directory: &Path,
    daemon_socket: &Path,
    operation_id: Uuid,
) -> Result<SealedWorkerLease, SupervisorError> {
    if operation_id.is_nil() {
        return Err(SupervisorError::InvalidConfiguration);
    }
    let directory = state_directory.to_path_buf();
    let lock = Arc::new(
        tokio::task::spawn_blocking(move || acquire(&directory))
            .await
            .map_err(|_| SupervisorError::Lock)??,
    );
    store
        .verify_expired_worker_supervisor_scope(lease, &lock)
        .await
        .map_err(|_| SupervisorError::LeaseUnavailable)?;

    let pair_lock = Arc::clone(&lock);
    let pair_lease = lease.clone();
    let pair = tokio::task::spawn_blocking(move || {
        pair_lock.read_inference_pair(&pair_lease, operation_id)
    })
    .await
    .map_err(|_| SupervisorError::Lock)??;
    let recovery_lock = Arc::clone(&lock);
    let task_id = lease.task_id;
    let fence =
        u64::try_from(lease.fencing_token).map_err(|_| SupervisorError::LeaseUnavailable)?;
    let binding = tokio::task::spawn_blocking(move || {
        let Some(intent) = recovery_lock.read_intent()? else {
            return Ok(None);
        };
        let matches_operation = match pair {
            Some(pair) => intent == pair.child || intent == pair.parent,
            None => intent.operation_id == operation_id,
        };
        if !matches_operation || intent.task_id != task_id || intent.fencing_token != fence {
            return Err(SupervisorError::ContainerMismatch);
        }
        if let Ok(proof) = recovery_lock.verify_never_dispatched(intent) {
            recovery_lock.resolve_never_dispatched(proof)?;
            return Ok(None);
        }
        let binding = recovery_lock
            .read_binding(intent.operation_id)?
            .ok_or(SupervisorError::AmbiguousContainer)?;
        recovery_lock.read_recorded_container_stop(intent, &binding)?;
        Ok(Some(binding))
    })
    .await
    .map_err(|_| SupervisorError::Lock)??;

    if let Some(binding) = binding {
        verify_bound_socket(&lock, lease, daemon_socket).await?;
        check_rootless_docker_socket(daemon_socket)
            .await
            .map_err(|_| SupervisorError::RootlessUnavailable)?;
        let client = docker_client(daemon_socket)?;
        ContainerStopper {
            daemon_socket,
            client: &client,
            lock: &lock,
            lease: Some(lease),
        }
        .stop_and_resolve(binding.intent, &binding)
        .await?;
    }

    if let Some(pair) = pair {
        // Only after resolving the actual active worker may the recovery
        // process close a never-launched member. No retry is authorized.
        let recovery_lock = Arc::clone(&lock);
        let recovery_lease = lease.clone();
        tokio::task::spawn_blocking(move || {
            recovery_lock.retire_missing_inference_member(&recovery_lease, pair, pair.child)?;
            recovery_lock.retire_missing_inference_member(&recovery_lease, pair, pair.parent)?;
            recovery_lock.verify_resolved_worker_intent(&recovery_lease, pair.parent)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
    }

    store
        .seal_worker_supervisor(lease, &lock, operation_id)
        .await
        .map_err(|_| SupervisorError::LeaseUnavailable)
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
        config.validate_local(&lock).await?;
        let fingerprint = store
            .register_worker_supervisor_scope(&lease, &lock)
            .await
            .map_err(|_| SupervisorError::LeaseUnavailable)?;
        let pin_lock = Arc::clone(&lock);
        let pin_lease = lease.clone();
        let pin_socket = config.daemon_socket.clone();
        tokio::task::spawn_blocking(move || {
            pin_lock.pin_worker_docker_socket(&pin_lease, &pin_socket)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        let client = verified_worker_client(&lock, &lease, &config.daemon_socket).await?;
        Ok(Self {
            config,
            lock,
            client,
            authorization: WorkerAuthorization::Registered {
                store,
                lease,
                fingerprint,
            },
            candidate_profile: CandidateCheckProfile::Compile,
            offline_probe: None,
            gateway_socket: None,
            #[cfg(test)]
            pre_dispatch_cancel_after_gate: None,
            #[cfg(test)]
            cancel_after_create_intent: None,
        })
    }

    /// Read-only preflight for a prepared Engine provider call. Checks the
    /// registered worker lease, its pending Engine operation and the pinned
    /// source before any launch. Route and billing authorization and the final
    /// launch-time checks are separate.
    pub async fn verify_provider_dispatch(
        &self,
        dispatch: &ProviderDispatch<'_>,
    ) -> Result<(), SupervisorError> {
        if self.authorization.registered_lease() != Some(dispatch.lease()) {
            return Err(SupervisorError::LeaseUnavailable);
        }
        if dispatch.command().request().task_id != dispatch.lease().task_id {
            return Err(SupervisorError::InvalidConfiguration);
        }
        if !dispatch.matches_source_snapshot(&self.config.source) {
            return Err(SupervisorError::UnsafeWorkspace);
        }
        self.config.validate_local(&self.lock).await?;
        self.authorization
            .verify_live_with_operation(Some(&dispatch.pending_operation()))
            .await?
            .require_current()
    }

    /// Collect only explicitly pinned source context from the registered
    /// worker's immutable snapshot. Recheck the exact pending operation both
    /// before and after the blocking read. This is not route authorization.
    pub async fn read_approved_tool_free_context(
        &self,
        dispatch: &ProviderDispatch<'_>,
        scope: &crate::source_context::PinnedSourceContext,
        bundle: &crate::policy::PolicyBundle,
        cancellation: &Cancellation,
    ) -> Result<crate::source_context::ApprovedSourceText, SupervisorError> {
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        if dispatch.operator_configuration_fingerprint()
            != Some(bundle.operator_configuration_fingerprint())
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        self.verify_provider_dispatch(dispatch).await?;
        let scope = scope.clone();
        let bundle = bundle.clone();
        let source = Arc::clone(&self.config.source);
        let lease = dispatch.lease().clone();
        let request = dispatch.command().request();
        let provider = dispatch.command().provider();
        let context = tokio::task::spawn_blocking(move || {
            scope.read(&source, &lease, request, provider, &bundle)
        })
        .await
        .map_err(|_| SupervisorError::Io)?
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        self.verify_provider_dispatch(dispatch).await?;
        Ok(context)
    }

    /// Transport an Engine-prepared Plan, Implement/repair, or Review offline.
    /// The worker image must contain the credential-free fixture CLI. The
    /// verified response and synthetic artifact are discarded and cannot
    /// complete an Engine stage.
    pub async fn run_offline_provider_dispatch(
        &self,
        dispatch: &ProviderDispatch<'_>,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<OfflineDispatchObservation, SupervisorError> {
        let operation = dispatch.pending_operation();
        let request = dispatch.command().request();
        let (spec, expected_source) = offline_dispatch_spec(
            &operation,
            request,
            dispatch.lease().task_id,
            dispatch.command().provider(),
        )?;
        if budget.remaining_model_tokens == 0 {
            return Err(SupervisorError::InvalidConfiguration);
        }
        if !expected_source.eq_ignore_ascii_case(dispatch.source_sha()) {
            return Err(SupervisorError::UnsafeWorkspace);
        }
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let timeout = self
            .config
            .operation_timeout
            .min(budget.remaining_runtime)
            .min(MAX_CANDIDATE_CHECK_RUNTIME);
        if timeout.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        let run = async {
            self.verify_provider_dispatch(dispatch).await?;
            let intent = SupervisorIntent {
                task_id: request.task_id,
                operation_id: request.operation_id,
                attempt: request.attempt,
                fencing_token: u64::try_from(dispatch.lease().fencing_token)
                    .map_err(|_| SupervisorError::LeaseUnavailable)?,
            };
            let mut worker = self.clone();
            worker.offline_probe = Some(Arc::new(OfflineProbe {
                spec,
                command: dispatch.retained_command(),
                dispatch: Some(OfflineProviderDispatch {
                    operation,
                    model_token_limit: budget.remaining_model_tokens,
                }),
                live: None,
                patch_job: None,
                inference_job: None,
                read_job: None,
            }));
            let result = worker
                .run_fixed_worker(intent, request.stage, cancellation.clone())
                .await?;
            let WorkerOutput::OfflineProviderProbe(observed) = result else {
                return Err(SupervisorError::OutputInvalid);
            };
            if observed.provider != dispatch.command().provider()
                || observed.fixture_artifact_verified != (request.stage == AgentStage::Implement)
            {
                return Err(SupervisorError::OutputInvalid);
            }
            // An independently checked dispatched stop is necessary even for a
            // fixture observation. A never-started receipt must not attest output.
            let lock = Arc::clone(&worker.lock);
            let lease = dispatch.lease().clone();
            tokio::task::spawn_blocking(move || {
                lock.verify_stopped_worker_operation(&lease, intent)
            })
            .await
            .map_err(|_| SupervisorError::Lock)??;
            // Stop and artifact collection can outlive the original reservation.
            worker.verify_execution_lease().await?.require_current()?;
            if cancellation.cancelled() {
                return Err(SupervisorError::Cancelled);
            }
            Ok(OfflineDispatchObservation {
                request,
                fencing_token: dispatch.lease().fencing_token,
                provider: observed.provider,
                outcome: observed.outcome,
                fixture_reported_tokens: observed.tokens,
                fixture_artifact_verified: observed.fixture_artifact_verified,
            })
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(result) => result,
            Err(_) => {
                cancellation.cancel();
                Err(SupervisorError::TimedOut)
            }
        }
    }

    /// Launch an Engine-prepared Plan, Implement/repair or Review on one
    /// operator-authorized live route and return its output only after the
    /// container is independently stopped and removed. All offline checks
    /// still apply: registered lease and pending operation, same-SHA source,
    /// closed start gate, private isolation and a fenced lease recheck after
    /// stop. Usage is not judged here; the Engine records it after the stop
    /// and pauses the task when it reaches or exceeds the policy ceiling.
    pub async fn run_live_provider_dispatch(
        &self,
        route: &LiveProviderRoute,
        dispatch: &ProviderDispatch<'_>,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<LiveProviderOutput, SupervisorError> {
        let operation = dispatch.pending_operation();
        let request = dispatch.command().request();
        let provider = dispatch.command().provider();
        let (spec, expected_source) =
            offline_dispatch_spec(&operation, request, dispatch.lease().task_id, provider)?;
        live_mode(&spec)?;
        // The worker holds no credential. Refuse before any launch unless an
        // independent boundary supplies provider access from outside it.
        route.require_boundary()?;
        if dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || route.provider() != provider
            || budget.remaining_model_tokens == 0
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        if !expected_source.eq_ignore_ascii_case(dispatch.source_sha()) {
            return Err(SupervisorError::UnsafeWorkspace);
        }
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        let timeout = self
            .config
            .operation_timeout
            .min(budget.remaining_runtime)
            .min(MAX_CANDIDATE_CHECK_RUNTIME);
        if timeout.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        let run = async {
            self.verify_provider_dispatch(dispatch).await?;
            let intent = SupervisorIntent {
                task_id: request.task_id,
                operation_id: request.operation_id,
                attempt: request.attempt,
                fencing_token: u64::try_from(dispatch.lease().fencing_token)
                    .map_err(|_| SupervisorError::LeaseUnavailable)?,
            };
            let mut worker = self.clone();
            worker.offline_probe = Some(Arc::new(OfflineProbe {
                spec,
                command: dispatch.retained_command(),
                dispatch: Some(OfflineProviderDispatch {
                    operation,
                    model_token_limit: budget.remaining_model_tokens,
                }),
                live: Some(route.clone()),
                patch_job: None,
                inference_job: None,
                read_job: None,
            }));
            let output = match worker
                .run_fixed_worker(intent, request.stage, cancellation.clone())
                .await?
            {
                WorkerOutput::LiveProvider(output) => *output,
                _ => return Err(SupervisorError::OutputInvalid),
            };
            // Stop and staging can outlive the original reservation.
            let current = worker
                .verify_execution_lease()
                .await
                .and_then(|window| window.require_current());
            if current.is_err() || cancellation.cancelled() {
                if let Some(staged) = output.staged {
                    staged.cleanup().map_err(|_| SupervisorError::Io)?;
                }
                current?;
                return Err(SupervisorError::Cancelled);
            }
            Ok(output)
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(result) => result,
            Err(_) => {
                cancellation.cancel();
                Err(SupervisorError::TimedOut)
            }
        }
    }

    /// Run only a disclosure-authorized, data-only inference invocation.
    /// The opaque route certificate has no production issuer in this revision.
    /// It is not permitted to mount candidate code or start the apply worker here.
    pub async fn run_tool_free_inference_dispatch(
        &self,
        dispatch: &ProviderDispatch<'_>,
        scope: &crate::source_context::PinnedSourceContext,
        bundle: &crate::policy::PolicyBundle,
        route: &ToolFreeInferenceRoute,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<
        (
            Arc<crate::patch_apply_worker::PatchApplyJob>,
            VerifiedInferenceStop,
        ),
        SupervisorError,
    > {
        let request = dispatch.command().request();
        let operation = dispatch.pending_operation();
        let (spec, expected_source) = offline_dispatch_spec(
            &operation,
            request,
            dispatch.lease().task_id,
            dispatch.command().provider(),
        )?;
        if request.stage != AgentStage::Implement
            || dispatch.command().provider() != Provider::Codex
            || route.provider() != Provider::Codex
            || route.gateway().is_none()
            || spec.mode != CODEX_IMPLEMENT_ARTIFACT_PROBE.mode
            || dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || !expected_source.eq_ignore_ascii_case(dispatch.source_sha())
            || budget.remaining_model_tokens == 0
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let timeout = self
            .config
            .operation_timeout
            .min(budget.remaining_runtime)
            .min(MAX_CANDIDATE_CHECK_RUNTIME);
        if timeout.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(SupervisorError::InvalidConfiguration)?;
        let run = async {
            route.verify_profile(&[
                self.config.source.path(),
                &self.config.workspace,
                &self.config.state_directory,
            ])?;
            let context = self
                .read_approved_tool_free_context(dispatch, scope, bundle, &cancellation)
                .await?;
            let command = dispatch
                .command()
                .prepare_bound_tool_free_patch(context.text())
                .map_err(|_| SupervisorError::InvalidConfiguration)?;
            if command.source_context_digest() != context.digest() {
                return Err(SupervisorError::InvalidConfiguration);
            }
            let binding = InferenceBinding::new(
                request,
                u64::try_from(dispatch.lease().fencing_token)
                    .map_err(|_| SupervisorError::LeaseUnavailable)?,
                command.invocation_id(),
                command.source_context_digest(),
                dispatch.source_sha(),
                *dispatch.request_hash(),
            )?;
            // A durable parent/child relation is required before the
            // credentialed child can possibly launch. Cancellation/recovery
            // can now find the same child's intent from the parent key.
            let pair = binding.pair();
            let lock = Arc::clone(&self.lock);
            let lease = dispatch.lease().clone();
            tokio::task::spawn_blocking(move || lock.register_inference_pair(&lease, pair))
                .await
                .map_err(|_| SupervisorError::Lock)??;
            self.verify_provider_dispatch(dispatch).await?;
            if cancellation.cancelled() {
                return Err(SupervisorError::Cancelled);
            }
            let child = binding.child_intent;
            let job = Arc::new(ToolFreeInferenceJob {
                command,
                binding: binding.clone(),
                route: route.clone(),
            });
            let mut worker = self.clone();
            worker.offline_probe = Some(Arc::new(OfflineProbe {
                spec: CODEX_IMPLEMENT_PROBE,
                command: dispatch.retained_command(),
                dispatch: Some(OfflineProviderDispatch {
                    operation,
                    model_token_limit: budget.remaining_model_tokens,
                }),
                live: None,
                patch_job: None,
                inference_job: Some(Arc::clone(&job)),
                read_job: None,
            }));
            let WorkerOutput::InferenceFrame(frame) = worker
                .run_fixed_worker(child, request.stage, cancellation.clone())
                .await?
            else {
                return Err(SupervisorError::OutputInvalid);
            };
            let lease = dispatch.lease().clone();
            let lock = Arc::clone(&worker.lock);
            tokio::task::spawn_blocking(move || {
                lock.verify_stopped_worker_operation(&lease, child)?;
                lock.verify_gateway_stopped(&lease, child)
            })
            .await
            .map_err(|_| SupervisorError::Lock)??;
            self.verify_provider_dispatch(dispatch).await?;
            if cancellation.cancelled() {
                return Err(SupervisorError::Cancelled);
            }
            let output = codex_plan_worker::decode_output(&frame)
                .map_err(|_| SupervisorError::OutputInvalid)?;
            let result = crate::codex_adapter::parse_patch_jsonl(
                output.stdout,
                output.final_message.ok_or(SupervisorError::OutputInvalid)?,
                &job.command,
                output.exit_success,
            )
            .map_err(|_| SupervisorError::OutputInvalid)?;
            let patch = Arc::new(
                crate::patch_apply_worker::PatchApplyJob::new(
                    result,
                    request,
                    binding.context_digest,
                )
                .map_err(|_| SupervisorError::OutputInvalid)?,
            );
            let proof = VerifiedInferenceStop {
                binding,
                patch_digest: patch.digest().to_owned(),
                deadline,
                token_limit: budget.remaining_model_tokens,
                gateway_required: true,
            };
            Ok((patch, proof))
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(result) => result,
            Err(_) => {
                cancellation.cancel();
                Err(SupervisorError::TimedOut)
            }
        }
    }

    /// Run one isolated data-only Plan or Review. Its primary operation is
    /// the inference worker, and no candidate or worktree is mounted.
    pub async fn run_tool_free_read_dispatch(
        &self,
        dispatch: &ProviderDispatch<'_>,
        scope: &crate::source_context::PinnedSourceContext,
        bundle: &crate::policy::PolicyBundle,
        route: &ToolFreeInferenceRoute,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<LiveProviderOutput, SupervisorError> {
        let request = dispatch.command().request();
        let provider = dispatch.command().provider();
        let operation = dispatch.pending_operation();
        let (spec, expected_source) =
            offline_dispatch_spec(&operation, request, dispatch.lease().task_id, provider)?;
        if !matches!(
            (provider, request.stage),
            (Provider::Codex, AgentStage::Plan) | (Provider::Claude, AgentStage::Review)
        ) || route.provider() != provider
            || dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || !expected_source.eq_ignore_ascii_case(dispatch.source_sha())
            || budget.remaining_model_tokens == 0
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let timeout = self
            .config
            .operation_timeout
            .min(budget.remaining_runtime)
            .min(MAX_CANDIDATE_CHECK_RUNTIME);
        if timeout.is_zero() {
            return Err(SupervisorError::TimedOut);
        }
        let run = async {
            route.verify_profile(&[
                self.config.source.path(),
                &self.config.workspace,
                &self.config.state_directory,
            ])?;
            let context = self
                .read_approved_tool_free_context(dispatch, scope, bundle, &cancellation)
                .await?;
            let input = dispatch
                .command()
                .tool_free_read_input(context.text())
                .map_err(|_| SupervisorError::InvalidConfiguration)?;
            let job = Arc::new(ToolFreeReadJob {
                input,
                request,
                route: route.clone(),
            });
            let intent = SupervisorIntent {
                task_id: request.task_id,
                operation_id: request.operation_id,
                attempt: request.attempt,
                fencing_token: u64::try_from(dispatch.lease().fencing_token)
                    .map_err(|_| SupervisorError::LeaseUnavailable)?,
            };
            let mut worker = self.clone();
            worker.offline_probe = Some(Arc::new(OfflineProbe {
                spec,
                command: dispatch.retained_command(),
                dispatch: Some(OfflineProviderDispatch {
                    operation,
                    model_token_limit: budget.remaining_model_tokens,
                }),
                live: None,
                patch_job: None,
                inference_job: None,
                read_job: Some(job),
            }));
            let WorkerOutput::LiveProvider(output) = worker
                .run_fixed_worker(intent, request.stage, cancellation.clone())
                .await?
            else {
                return Err(SupervisorError::OutputInvalid);
            };
            if output.staged.is_some() {
                return Err(SupervisorError::OutputInvalid);
            }
            let lease = dispatch.lease().clone();
            let lock = Arc::clone(&worker.lock);
            tokio::task::spawn_blocking(move || {
                lock.verify_stopped_worker_operation(&lease, intent)?;
                lock.verify_gateway_stopped(&lease, intent)
            })
            .await
            .map_err(|_| SupervisorError::Lock)??;
            self.verify_provider_dispatch(dispatch).await?;
            if cancellation.cancelled() {
                return Err(SupervisorError::Cancelled);
            }
            Ok(*output)
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(result) => result,
            Err(_) => {
                cancellation.cancel();
                Err(SupervisorError::TimedOut)
            }
        }
    }

    /// Apply a correlated tool-free Codex patch using the registered
    /// network-none worker, not the authenticated inference process.
    /// The independent inference stop proof is required in addition to the
    /// container stop proof produced by this lifecycle. The route still has
    /// no production egress certificate issuer.
    pub async fn run_patch_apply_dispatch(
        &self,
        dispatch: &ProviderDispatch<'_>,
        job: Arc<crate::patch_apply_worker::PatchApplyJob>,
        inference_stop: &VerifiedInferenceStop,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<StagedArtifacts, SupervisorError> {
        // Independent evidence is bound to a distinct previously stopped
        // inference operation on this exact registered supervisor scope.
        self.require_inference_stop(dispatch, &job, inference_stop)
            .await?;
        let request = dispatch.command().request();
        let operation = dispatch.pending_operation();
        let (spec, expected_source) = offline_dispatch_spec(
            &operation,
            request,
            dispatch.lease().task_id,
            dispatch.command().provider(),
        )?;
        if spec.mode != CODEX_IMPLEMENT_ARTIFACT_PROBE.mode
            || job.request() != request
            || dispatch.command().codex_invocation_id() != Some(job.invocation_id())
            || dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || !expected_source.eq_ignore_ascii_case(dispatch.source_sha())
            || cancellation.cancelled()
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        // Unknown or over-budget usage must not start another worker. The
        // Engine still needs an accounting-only path for this case.
        let remaining = inference_stop.apply_budget(budget, job.reported_model_tokens())?;
        let source = Arc::clone(&self.config.source);
        let patch = job.stdin().to_vec();
        tokio::task::spawn_blocking(move || {
            crate::artifact_receiver::predict_patch_effect(&source, &patch).map(|_| ())
        })
        .await
        .map_err(|_| SupervisorError::Io)?
        .map_err(|_| SupervisorError::OutputInvalid)?;

        let timeout = self
            .config
            .operation_timeout
            .min(remaining)
            .min(MAX_CANDIDATE_CHECK_RUNTIME);
        let run = async {
            self.verify_provider_dispatch(dispatch).await?;
            let intent = SupervisorIntent {
                task_id: request.task_id,
                operation_id: request.operation_id,
                attempt: request.attempt,
                fencing_token: u64::try_from(dispatch.lease().fencing_token)
                    .map_err(|_| SupervisorError::LeaseUnavailable)?,
            };
            let mut worker = self.clone();
            worker.offline_probe = Some(Arc::new(OfflineProbe {
                spec,
                command: dispatch.retained_command(),
                dispatch: Some(OfflineProviderDispatch {
                    operation,
                    model_token_limit: budget.remaining_model_tokens,
                }),
                live: None,
                patch_job: Some(job),
                inference_job: None,
                read_job: None,
            }));
            let output = worker
                .run_fixed_worker(intent, request.stage, cancellation.clone())
                .await?;
            let WorkerOutput::AppliedPatch(staged) = output else {
                return Err(SupervisorError::OutputInvalid);
            };
            let lease = dispatch.lease().clone();
            let lock = Arc::clone(&worker.lock);
            let stopped = tokio::task::spawn_blocking(move || {
                lock.verify_stopped_worker_operation(&lease, intent)
            })
            .await
            .map_err(|_| SupervisorError::Lock)?;
            if let Err(error) = stopped {
                staged.cleanup().map_err(|_| SupervisorError::Io)?;
                return Err(error.into());
            }
            let current = worker
                .verify_execution_lease()
                .await
                .and_then(|window| window.require_current());
            if current.is_err() || cancellation.cancelled() {
                staged.cleanup().map_err(|_| SupervisorError::Io)?;
                current?;
                return Err(SupervisorError::Cancelled);
            }
            let lease = dispatch.lease().clone();
            let lock = Arc::clone(&worker.lock);
            let binding = worker.bind_workspace(request.task_id).await?;
            let staged = tokio::task::spawn_blocking(move || {
                cleanup_stopped_patch_workspace(&lock, &lease, intent, &binding, &staged)?;
                Ok::<_, SupervisorError>(*staged)
            })
            .await
            .map_err(|_| SupervisorError::Io)??;
            let current = worker
                .verify_execution_lease()
                .await
                .and_then(|window| window.require_current());
            if current.is_err() || cancellation.cancelled() {
                staged.cleanup().map_err(|_| SupervisorError::Io)?;
                current?;
                return Err(SupervisorError::Cancelled);
            }
            Ok(staged)
        };
        match tokio::time::timeout(timeout, run).await {
            Ok(result) => result,
            Err(_) => {
                cancellation.cancel();
                Err(SupervisorError::TimedOut)
            }
        }
    }

    /// Retire the parent apply operation without launching it. Only a measured
    /// overrun with independently stopped inference is an accounting-only result.
    pub async fn retire_over_budget_patch(
        &self,
        dispatch: &ProviderDispatch<'_>,
        job: &crate::patch_apply_worker::PatchApplyJob,
        proof: &VerifiedInferenceStop,
        budget: ExecutionBudget,
    ) -> Result<(), SupervisorError> {
        let tokens = job
            .reported_model_tokens()
            .ok_or(SupervisorError::OutputInvalid)?;
        if dispatch.token_budget_mode() != crate::policy::TokenBudgetMode::DevelopmentPostUsage
            || budget.remaining_model_tokens != proof.token_limit
            || tokens <= budget.remaining_model_tokens
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        self.require_inference_stop(dispatch, job, proof).await?;
        let request = dispatch.command().request();
        let parent = SupervisorIntent {
            task_id: request.task_id,
            operation_id: request.operation_id,
            attempt: request.attempt,
            fencing_token: u64::try_from(dispatch.lease().fencing_token)
                .map_err(|_| SupervisorError::LeaseUnavailable)?,
        };
        let lock = Arc::clone(&self.lock);
        tokio::task::spawn_blocking(move || lock.persist_intent(parent))
            .await
            .map_err(|_| SupervisorError::Lock)??;
        self.resolve_never_dispatched(parent).await?;
        self.verify_provider_dispatch(dispatch).await?;
        let lease = dispatch.lease().clone();
        let lock = Arc::clone(&self.lock);
        let child = proof.binding.child_intent;
        tokio::task::spawn_blocking(move || {
            lock.verify_stopped_worker_operation(&lease, child)?;
            lock.verify_never_dispatched_worker_operation(&lease, parent)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        Ok(())
    }

    async fn require_inference_stop(
        &self,
        dispatch: &ProviderDispatch<'_>,
        job: &crate::patch_apply_worker::PatchApplyJob,
        proof: &VerifiedInferenceStop,
    ) -> Result<(), SupervisorError> {
        let expected = InferenceBinding::from_dispatch(dispatch, job)?;
        if proof.binding != expected || proof.patch_digest != job.digest() {
            return Err(SupervisorError::OutputInvalid);
        }
        self.verify_provider_dispatch(dispatch).await?;
        let gateway_required = proof.gateway_required;
        let lease = dispatch.lease().clone();
        let scope = Arc::clone(&self.lock);
        tokio::task::spawn_blocking(move || {
            let pair = expected.pair();
            if scope.read_inference_pair(&lease, pair.parent.operation_id)? != Some(pair) {
                return Err(SupervisorLockError::InvalidIntentRecord);
            }
            scope.verify_stopped_worker_operation(&lease, expected.child_intent)?;
            if gateway_required {
                scope.verify_gateway_stopped(&lease, expected.child_intent)?;
            }
            Ok::<(), SupervisorLockError>(())
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        Ok(())
    }

    /// Engine-facing stop for one operation of this worker's task. A durable
    /// intent for the operation is stopped through its recorded binding and
    /// independently proved. With no durable intent and no recorded binding,
    /// nothing was launched or the launch was already proved stopped. Any
    /// other recorded state stays unresolved.
    pub async fn stop_operation(
        &self,
        lease: &Lease,
        operation_id: Uuid,
    ) -> Result<(), SupervisorError> {
        if self.authorization.registered_lease() != Some(lease)
            || lease.task_id != self.config.source.task_id()
            || operation_id.is_nil()
            || lease.fencing_token <= 0
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let lock = Arc::clone(&self.lock);
        let pair_lease = lease.clone();
        let pair = tokio::task::spawn_blocking(move || {
            lock.read_inference_pair(&pair_lease, operation_id)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        if let Some(pair) = pair {
            return self.stop_inference_pair(lease, pair).await;
        }
        let lock = Arc::clone(&self.lock);
        let intent = tokio::task::spawn_blocking(move || match lock.read_intent()? {
            Some(intent) => Ok(Some(intent)),
            None if lock.read_binding(operation_id)?.is_none()
                && lock.read_container_binding(operation_id)?.is_none() =>
            {
                Ok(None)
            }
            None => Err(SupervisorError::AmbiguousContainer),
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        match intent {
            None => Ok(()),
            Some(intent)
                if intent.task_id == lease.task_id
                    && intent.operation_id == operation_id
                    && u64::try_from(lease.fencing_token) == Ok(intent.fencing_token) =>
            {
                self.stop_and_verify(intent).await
            }
            Some(_) => Err(SupervisorError::Lock),
        }
    }

    /// Stop the exact registered child or parent that is actually active,
    /// then retire any member that never started. Only durable evidence for
    /// both permits cancellation success. No orphaned child is ignored.
    async fn stop_inference_pair(
        &self,
        lease: &Lease,
        pair: InferenceIntentPair,
    ) -> Result<(), SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let active = tokio::task::spawn_blocking(move || lock.read_intent())
            .await
            .map_err(|_| SupervisorError::Lock)??;
        if let Some(intent) = active {
            if intent != pair.child && intent != pair.parent {
                return Err(SupervisorError::Lock);
            }
            self.stop_and_verify(intent).await?;
        }
        let lock = Arc::clone(&self.lock);
        let lease = lease.clone();
        tokio::task::spawn_blocking(move || {
            lock.retire_missing_inference_member(&lease, pair, pair.child)?;
            lock.retire_missing_inference_member(&lease, pair, pair.parent)?;
            lock.verify_resolved_worker_intent(&lease, pair.parent)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        Ok(())
    }

    fn offline_dispatch(&self) -> Option<&OfflineProviderDispatch> {
        self.offline_probe
            .as_ref()
            .and_then(|probe| probe.dispatch.as_ref())
    }

    async fn verify_execution_lease(&self) -> Result<WorkerLeaseWindow, SupervisorError> {
        self.authorization
            .verify_live_with_operation(self.offline_dispatch().map(|dispatch| &dispatch.operation))
            .await
    }

    async fn bind_workspace(&self, task_id: Uuid) -> Result<WorkspaceBinding, SupervisorError> {
        let lock = Arc::clone(&self.lock);
        let state_directory = self.config.state_directory.clone();
        let workspace = self.config.workspace.clone();
        tokio::task::spawn_blocking(move || {
            lock.validate_state_directory(&state_directory)?;
            let (registry, workspace) = acquire_workspace_registry(&workspace)?;
            registry.bind_task_workspace(task_id, &workspace)
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
        .map_err(SupervisorError::from)
    }

    async fn verify_workspace(
        &self,
        binding: &WorkspaceBinding,
        before_create: bool,
    ) -> Result<(), SupervisorError> {
        let binding = binding.clone();
        let implement_probe = self
            .offline_probe
            .as_ref()
            .map(|probe| probe.spec)
            .filter(|spec| spec.stage == AgentStage::Implement);
        let source = Arc::clone(&self.config.source);
        tokio::task::spawn_blocking(move || {
            let (registry, _) = acquire_workspace_registry(binding.path())?;
            registry.verify_task_workspace(&binding)?;
            match implement_probe {
                Some(spec) if spec.capture_implementation && before_create => {
                    seed_worktree_from_snapshot(&source, binding.path())
                        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
                    registry.verify_task_workspace(&binding)?;
                }
                Some(spec)
                    if !spec.capture_implementation && !workspace_is_empty(binding.path())? =>
                {
                    return Err(SupervisorLockError::UnsafeDirectory.into());
                }
                _ => {}
            }
            Ok(())
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
    }

    /// Runs only the fixed synthetic worker. Its bounded stdout is checked
    /// against every request identity field after verified stop.
    pub async fn run_mock_agent(
        &self,
        task_id: Uuid,
        operation_id: Uuid,
        attempt: u32,
        fencing_token: u64,
        stage: AgentStage,
        cancellation: Cancellation,
    ) -> Result<MockAgentResult, SupervisorError> {
        if !matches!(
            stage,
            AgentStage::Plan | AgentStage::Implement | AgentStage::Review
        ) {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let intent = SupervisorIntent {
            task_id,
            operation_id,
            attempt,
            fencing_token,
        };
        match self.run_fixed_worker(intent, stage, cancellation).await? {
            WorkerOutput::Mock(result) => Ok(result),
            _ => Err(SupervisorError::OutputInvalid),
        }
    }

    /// Exercise the Codex Plan command and result contract with a synthetic
    /// prompt and an operator-pinned offline image. No task prompt, auth
    /// profile, network route, provider result, or stage completion is exposed.
    pub async fn probe_offline_codex_plan(
        &self,
        cancellation: Cancellation,
    ) -> Result<(), SupervisorError> {
        self.probe_offline_provider(CODEX_PLAN_PROBE, cancellation)
            .await
    }

    /// Exercise the Codex Implement launcher on a separate disposable workspace.
    /// The operator must keep its private parent exclusive until verified stop.
    /// Successful verification removes only the expected fixture file. Preserve
    /// the workspace after a failed probe until cleanup can be confirmed safe.
    pub async fn probe_offline_codex_implement(
        &self,
        probe_workspace: &Path,
        cancellation: Cancellation,
    ) -> Result<(), SupervisorError> {
        self.offline_implement_worker(probe_workspace)
            .await?
            .probe_offline_provider(CODEX_IMPLEMENT_PROBE, cancellation)
            .await
    }

    /// Exercise the same offline launcher on a fresh, exclusive workspace
    /// seeded from the worker's trusted source snapshot. After confirmed stop,
    /// retain the verified fixture changes in the private supervisor directory.
    /// The caller owns cleanup of the disposable workspace and staged files.
    /// Staging is tree evidence only and conveys no stage or publish authority.
    pub async fn probe_offline_codex_implementation_artifacts(
        &self,
        probe_workspace: &Path,
        cancellation: Cancellation,
    ) -> Result<StagedArtifacts, SupervisorError> {
        match self
            .offline_implement_worker(probe_workspace)
            .await?
            .run_offline_provider_probe(CODEX_IMPLEMENT_ARTIFACT_PROBE, cancellation)
            .await?
        {
            WorkerOutput::OfflineImplementationArtifacts(staged) => Ok(*staged),
            _ => Err(SupervisorError::OutputInvalid),
        }
    }

    async fn offline_implement_worker(
        &self,
        probe_workspace: &Path,
    ) -> Result<Self, SupervisorError> {
        let regular_workspace = self.config.workspace.clone();
        let mut worker = self.clone();
        worker.config.workspace = probe_workspace.to_path_buf();
        tokio::task::spawn_blocking(move || {
            validate_config(&worker.config)?;
            worker
                .lock
                .validate_state_directory(&worker.config.state_directory)?;
            validate_separate_probe_workspace(&regular_workspace, &worker.config.workspace)?;
            Ok(worker)
        })
        .await
        .map_err(|_| SupervisorError::Io)?
    }

    /// Exercise the isolated Claude Review command and result contract with a
    /// synthetic prompt and an operator-pinned offline image.
    pub async fn probe_offline_claude_review(
        &self,
        cancellation: Cancellation,
    ) -> Result<(), SupervisorError> {
        self.probe_offline_provider(CLAUDE_REVIEW_PROBE, cancellation)
            .await
    }

    /// Exercise a pinned DeepSeek Harness headless protocol without an
    /// account, network route, task text, or resulting task transition.
    pub async fn probe_offline_deepseek_plan(
        &self,
        cancellation: Cancellation,
    ) -> Result<(), SupervisorError> {
        self.probe_offline_provider(DEEPSEEK_PLAN_PROBE, cancellation)
            .await
    }

    async fn probe_offline_provider(
        &self,
        spec: OfflineProbeSpec,
        cancellation: Cancellation,
    ) -> Result<(), SupervisorError> {
        match self.run_offline_provider_probe(spec, cancellation).await? {
            WorkerOutput::OfflineProviderProbe(_) => Ok(()),
            _ => Err(SupervisorError::OutputInvalid),
        }
    }

    async fn run_offline_provider_probe(
        &self,
        spec: OfflineProbeSpec,
        cancellation: Cancellation,
    ) -> Result<WorkerOutput, SupervisorError> {
        let lease = self
            .authorization
            .registered_lease()
            .ok_or(SupervisorError::LeaseUnavailable)?;
        if self.config.operation_timeout > MAX_CANDIDATE_CHECK_RUNTIME {
            return Err(SupervisorError::InvalidConfiguration);
        }
        let mut digest = Sha3_256::new();
        digest.update(spec.domain);
        digest.update(lease.task_id.as_bytes());
        let mut id = [0; 16];
        id.copy_from_slice(&digest.finalize()[..16]);
        let request = AgentRequest {
            task_id: lease.task_id,
            operation_id: Uuid::from_bytes(id),
            attempt: 0,
            role: spec.role,
            stage: spec.stage,
        };
        let intent = SupervisorIntent {
            task_id: request.task_id,
            operation_id: request.operation_id,
            attempt: request.attempt,
            fencing_token: u64::try_from(lease.fencing_token)
                .map_err(|_| SupervisorError::LeaseUnavailable)?,
        };
        let command = spec
            .protocol
            .prepare(request, spec.prompt)
            .map_err(|_| SupervisorError::InvalidConfiguration)?;
        let mut worker = self.clone();
        worker.offline_probe = Some(Arc::new(OfflineProbe::new(spec, command)));
        worker
            .run_fixed_worker(intent, spec.stage, cancellation)
            .await
    }

    /// Compiles the configured snapshot after matching it to stopped worker staging
    /// and an exact direct parent from a trusted Git object store. The implementation
    /// and validation operations must share the same active lease scope.
    pub async fn run_candidate_compile(
        &self,
        validation_id: Uuid,
        task: &TaskRecord,
        hint: &LocalCandidateHint,
        staging: CandidateStaging,
        cancellation: Cancellation,
    ) -> Result<CandidateCompileObservation, SupervisorError> {
        let lease = self
            .authorization
            .registered_lease()
            .ok_or(SupervisorError::LeaseUnavailable)?;
        let PreparedCandidateCompile {
            intent,
            binding_digest,
            recorded,
        } = prepare_candidate_compile(CandidateCompilePreparation {
            config: &self.config,
            profile: self.candidate_profile,
            authorization: &self.authorization,
            lock: &self.lock,
            validation_id,
            task,
            hint,
            staging,
            cancellation: &cancellation,
            native_receipt: None,
        })
        .await?;
        let status = if let Some(status) = recorded {
            status
        } else {
            let output = self
                .run_fixed_worker(intent, AgentStage::Validate, cancellation.clone())
                .await?;
            let WorkerOutput::Compile(status) = output else {
                return Err(SupervisorError::OutputInvalid);
            };
            let lock = Arc::clone(&self.lock);
            let scope_lease = lease.clone();
            tokio::task::spawn_blocking(move || {
                lock.record_candidate_compile(&scope_lease, intent, binding_digest, status)
            })
            .await
            .map_err(|_| SupervisorError::Lock)??;
            status
        };
        self.authorization.verify_live().await?.require_current()?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        Ok(CandidateCompileObservation {
            intent,
            candidate_sha: self.config.source.commit_sha().to_owned(),
            image: self.config.image.clone(),
            profile: self.candidate_profile,
            status,
        })
    }

    #[cfg(test)]
    fn compile_binding_digest(
        &self,
        intent: SupervisorIntent,
        hint: &LocalCandidateHint,
    ) -> Result<[u8; 32], SupervisorError> {
        compile_binding_digest_for_config(&self.config, self.candidate_profile, intent, hint, None)
    }

    #[cfg(test)]
    fn bind_compile_request(
        &self,
        lease: &Lease,
        validation_id: Uuid,
        task: &TaskRecord,
        hint: &LocalCandidateHint,
    ) -> Result<SupervisorIntent, SupervisorError> {
        bind_compile_request_for_config(
            &self.config,
            self.candidate_profile,
            lease,
            validation_id,
            task,
            hint,
        )
    }

    async fn run_fixed_worker(
        &self,
        intent: SupervisorIntent,
        stage: AgentStage,
        cancellation: Cancellation,
    ) -> Result<WorkerOutput, SupervisorError> {
        let worker = self.clone();
        let owner_cancellation = cancellation.clone();
        run_owned_lifecycle(cancellation, async move {
            worker
                .run_fixed_worker_with_gateway(intent, stage, owner_cancellation)
                .await
        })
        .await
    }

    /// The same independently owned lifecycle owns the private gateway as
    /// well as the container. Even a cancelled caller cannot detach just the
    /// gateway and claim a clean worker stop. Durable gateway receipts remain
    /// mandatory; a process crash without them stays unresolved.
    async fn run_fixed_worker_with_gateway(
        mut self,
        intent: SupervisorIntent,
        stage: AgentStage,
        cancellation: Cancellation,
    ) -> Result<WorkerOutput, SupervisorError> {
        let config = self
            .offline_probe
            .as_ref()
            .and_then(|probe| probe.isolated_inference_route())
            .and_then(|route| route.gateway())
            .cloned();
        let Some(config) = config else {
            return self
                .run_fixed_worker_owned(intent, stage, cancellation)
                .await;
        };
        if self.gateway_socket.is_some()
            || cancellation.cancelled()
            || !self.authorization.includes(intent)
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        self.verify_execution_lease().await?.require_current()?;
        let lease = self
            .authorization
            .registered_lease()
            .cloned()
            .ok_or(SupervisorError::LeaseUnavailable)?;
        let lock = Arc::clone(&self.lock);
        let registration_lease = lease.clone();
        let registration_policy = config.policy.clone();
        let registration = tokio::task::spawn_blocking(move || {
            lock.register_gateway(&registration_lease, intent, &registration_policy)
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        let runtime = self
            .config
            .operation_timeout
            .min(Duration::from_secs(20 * 60));
        let gateway = crate::inference_egress::RegisteredGatewayHandle::start(
            &config.parent,
            registration,
            config.policy,
            runtime,
        )
        .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
        let started = match gateway.started_proof() {
            Ok(proof) => proof,
            Err(_) => {
                let _ = gateway.stop().await;
                return Err(SupervisorError::CredentialBoundaryUnavailable);
            }
        };
        let lock = Arc::clone(&self.lock);
        let start_lease = lease.clone();
        let stored_start = tokio::task::spawn_blocking(move || {
            lock.record_gateway_started(&start_lease, &started)
        })
        .await;
        match stored_start {
            Ok(Ok(())) => {}
            _ => {
                let _ = gateway.stop().await;
                return Err(SupervisorError::Lock);
            }
        }
        self.gateway_socket = Some(gateway.identity().clone());
        let output = {
            let execution = self.run_fixed_worker_owned(intent, stage, cancellation.clone());
            tokio::pin!(execution);
            let mut tick = tokio::time::interval(Duration::from_millis(50));
            loop {
                tokio::select! {
                    result = &mut execution => break result,
                    _ = tick.tick() => {
                        if gateway.verify_live().is_err() {
                            cancellation.cancel();
                            break execution.await;
                        }
                    }
                }
            }
        };
        let stopped = gateway
            .stop()
            .await
            .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
        let normal = stopped.normal_shutdown();
        let lock = Arc::clone(&self.lock);
        tokio::task::spawn_blocking(move || {
            lock.record_gateway_stopped(&lease, &stopped)?;
            if normal {
                lock.verify_gateway_normal_shutdown(&lease, intent)?;
            }
            Ok::<_, crate::supervisor_lock::SupervisorLockError>(())
        })
        .await
        .map_err(|_| SupervisorError::Lock)??;
        if !normal {
            return Err(SupervisorError::CredentialBoundaryUnavailable);
        }
        output
    }

    /// The lifecycle owner is a Tokio task, not a process supervisor. Dropping
    /// the caller signals cancellation and leaves this task running to finish
    /// cleanup while the runtime remains alive. Runtime shutdown or process
    /// termination can still abort it; the durable intent then remains
    /// unresolved and must fail closed.
    async fn run_fixed_worker_owned(
        &self,
        intent: SupervisorIntent,
        stage: AgentStage,
        cancellation: Cancellation,
    ) -> Result<WorkerOutput, SupervisorError> {
        let SupervisorIntent {
            task_id,
            operation_id,
            attempt,
            fencing_token,
        } = intent;
        let mismatched_probe = self.offline_probe.as_ref().is_some_and(|probe| {
            if let Some(job) = &probe.inference_job {
                return probe.patch_job.is_some()
                    || probe.live.is_some()
                    || job.binding.child_intent != intent
                    || job.binding.parent != probe.command.request()
                    || stage != probe.spec.stage;
            }
            probe.command.request()
                != (AgentRequest {
                    task_id,
                    operation_id,
                    attempt,
                    role: probe.spec.role,
                    stage: probe.spec.stage,
                })
                || stage != probe.spec.stage
        });
        if task_id.is_nil()
            || operation_id.is_nil()
            || self.config.source.task_id() != task_id
            || fencing_token == 0
            || !self.authorization.includes(intent)
            || attempt > 3
            || mismatched_probe
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        self.verify_execution_lease().await?;
        let source = Arc::clone(&self.config.source);
        tokio::task::spawn_blocking(move || source.verify_identity())
            .await
            .map_err(|_| SupervisorError::Io)?
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        let workspace = self.bind_workspace(task_id).await?;
        self.verify_execution_lease().await?;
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
        let verify_before_dispatch = async {
            self.verify_workspace(&run_state.workspace, true).await?;
            if self.offline_dispatch().is_some() {
                self.verify_execution_lease().await?.require_current()?;
            }
            Ok(())
        };
        if let Err(error) = verify_before_dispatch.await {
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
        let lease = self.verify_execution_lease().await?;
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
            self.verify_execution_lease().await?;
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
    ) -> Result<WorkerOutput, SupervisorError> {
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
        let lease = self.verify_execution_lease().await?;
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
        let compile = stage == AgentStage::Validate;
        let stream = if compile {
            None
        } else {
            Some(
                observe_or_interrupt(&cancellation, Instant::now(), DOCKER_TIMEOUT, async {
                    self.verify_selected_socket().await?;
                    worker_stdio::attach(&self.client, container_id).await
                })
                .await?,
            )
        };
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        self.verify_workspace(&run_state.workspace, false).await?;
        if let Some(job) = self
            .offline_probe
            .as_ref()
            .and_then(|probe| probe.isolated_inference_route())
        {
            job.verify_profile(&[
                self.config.source.path(),
                run_state.workspace.path(),
                &self.config.state_directory,
            ])?;
            if job.gateway().is_some() {
                self.gateway_socket
                    .as_ref()
                    .ok_or(SupervisorError::CredentialBoundaryUnavailable)?
                    .verify()
                    .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
            }
        }
        let lease = self.verify_execution_lease().await?;
        if cancellation.cancelled() {
            return Err(SupervisorError::Cancelled);
        }
        gate.release(&cancellation, lease).await?;
        let started = Instant::now();
        let timeout = self.config.operation_timeout;
        let offline_probe = self.offline_probe.clone();
        let (input, limit) = offline_probe.as_ref().map_or(
            (b"mipsorcu-mock-v1\n".as_slice(), MAX_RESULT_BYTES),
            |probe| {
                if let Some(job) = &probe.patch_job {
                    (job.stdin(), 1024)
                } else if let Some(job) = &probe.inference_job {
                    (job.command.stdin(), OFFLINE_PROBE_STREAM_LIMIT)
                } else if let Some(job) = &probe.read_job {
                    (job.input.as_slice(), OFFLINE_PROBE_STREAM_LIMIT)
                } else {
                    (probe.command.stdin(), OFFLINE_PROBE_STREAM_LIMIT)
                }
            },
        );
        let observed = observe_or_interrupt(&cancellation, started, timeout, async {
            let receive = async {
                match stream {
                    Some(stream) => worker_stdio::exchange(stream, input, limit).await.map(Some),
                    None => Ok(None),
                }
            };
            let (_, stdout) = tokio::try_join!(self.observe_worker_exit(container_id), receive)?;
            let inspect = self
                .inspect_bound(
                    container_id,
                    &labels,
                    intent,
                    stage,
                    run_state.workspace.path(),
                )
                .await?;
            Ok((inspect.state, stdout))
        })
        .await;
        let proof = self.stopper().stop_and_prove(intent, &binding).await?;
        let lock = Arc::clone(&self.lock);
        let (state, stdout) = match observed {
            Ok(observation) => observation,
            Err(reason) => {
                return finish_after_stopped(
                    gate,
                    &mut run_state.container_was_removed,
                    move || lock.resolve_intent(proof),
                    Err(reason),
                )
                .await;
            }
        };
        run_state.container_was_removed = true;
        let workspace = run_state.workspace.clone();
        let source = Arc::clone(&self.config.source);
        let state_directory = self.config.state_directory.clone();
        let stop_scope = Arc::clone(&lock);
        let result = finish_stopped_in_background(
            move || {
                let result = match stdout {
                    None => compile_status(&state).map(WorkerOutput::Compile),
                    Some(stdout) => observed_exit_code(&state).and_then(|exit_code| {
                        StoppedWorkerDecoder {
                            probe: offline_probe.as_deref(),
                            source: &source,
                            workspace: &workspace,
                            state_directory: &state_directory,
                            stop_scope: &stop_scope,
                            intent,
                            stage,
                        }
                        .decode_stdout(exit_code, stdout)
                    }),
                };
                let interruption = if cancellation.cancelled() {
                    Some(SupervisorError::Cancelled)
                } else if started.elapsed() >= timeout {
                    Some(SupervisorError::TimedOut)
                } else {
                    None
                };
                if let Some(reason) = interruption {
                    match result {
                        Ok(
                            WorkerOutput::AppliedPatch(staged)
                            | WorkerOutput::OfflineImplementationArtifacts(staged),
                        ) => {
                            (*staged).cleanup().map_err(|_| SupervisorError::Io)?;
                        }
                        Ok(WorkerOutput::LiveProvider(output)) => {
                            if let Some(staged) = output.staged {
                                staged.cleanup().map_err(|_| SupervisorError::Io)?;
                            }
                        }
                        _ => {}
                    }
                    return Err(reason);
                }
                result
            },
            move || lock.resolve_intent(proof),
        )
        .await?;
        gate.allow_removal();
        result
    }

    async fn observe_worker_exit(&self, container_id: &str) -> Result<(), SupervisorError> {
        let mut last_lease_check = Instant::now();
        while self.inspect_state(container_id).await?.running() {
            if last_lease_check.elapsed() >= LEASE_CHECK_INTERVAL {
                self.verify_execution_lease().await?;
                last_lease_check = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    /// Stop verification is idempotent only for the exact durable operation.
    /// Missing or ambiguous bindings remain unresolved and never authorize replay.
    pub async fn stop_and_verify(&self, intent: SupervisorIntent) -> Result<(), SupervisorError> {
        if !self.authorization.includes(intent) {
            return Err(SupervisorError::LeaseUnavailable);
        }
        if self.verify_resolved_intent(intent).await.is_ok() {
            return Ok(());
        }
        let result = async {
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
            self.stopper().stop_and_resolve(intent, &binding).await
        }
        .await;
        // The independently owned lifecycle can resolve the same intent while
        // cancellation is in flight. Accept only its exact durable receipt.
        if self.authorization.registered_lease().is_some() {
            match self.verify_resolved_intent(intent).await {
                Ok(()) => Ok(()),
                Err(proof_error) => result.and(Err(proof_error)),
            }
        } else {
            result
        }
    }

    async fn verify_resolved_intent(
        &self,
        intent: SupervisorIntent,
    ) -> Result<(), SupervisorError> {
        let lease = self
            .authorization
            .registered_lease()
            .cloned()
            .ok_or(SupervisorError::LeaseUnavailable)?;
        let lock = Arc::clone(&self.lock);
        let state_dir = self.config.state_directory.clone();
        tokio::task::spawn_blocking(move || {
            lock.validate_state_directory(&state_dir)?;
            lock.verify_resolved_worker_intent(&lease, intent)
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
        .map_err(SupervisorError::from)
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
            return self.stopper().stop_and_resolve(intent, &binding).await;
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
            wait_until_stopped(|| async { Ok(self.inspect_state(container_id).await?.running()) })
                .await?;
        }
        self.request(
            Method::DELETE,
            &format!("/containers/{container_id}?force=false&v=false"),
            None,
            &[StatusCode::NO_CONTENT, StatusCode::NOT_FOUND],
        )
        .await?;
        self.verify_selected_socket().await?;
        match inspect_docker_container(&self.config.daemon_socket, container_id).await {
            Err(DockerPreflightError::ContainerUnknown) => Ok(()),
            _ => Err(SupervisorError::DockerResponse),
        }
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

    fn worker_binds<'a>(
        &'a self,
        gate: &'a Path,
        workspace: &'a Path,
        stage: AgentStage,
    ) -> Result<Vec<(&'a Path, &'static str, bool)>, SupervisorError> {
        if let Some(job) = self
            .offline_probe
            .as_ref()
            .and_then(|probe| probe.isolated_inference_route())
        {
            job.verify_profile(&[
                self.config.source.path(),
                workspace,
                &self.config.state_directory,
            ])?;
            let mut mounts = vec![
                (gate, GATE_PATH, false),
                (
                    job.profile(),
                    codex_plan_worker::INFERENCE_PROFILE_DIRECTORY,
                    true,
                ),
            ];
            if job.gateway().is_some() {
                let socket = self
                    .gateway_socket
                    .as_ref()
                    .ok_or(SupervisorError::CredentialBoundaryUnavailable)?;
                socket
                    .verify()
                    .map_err(|_| SupervisorError::CredentialBoundaryUnavailable)?;
                mounts.push((
                    socket.path(),
                    crate::inference_egress::WORKER_GATEWAY_SOCKET,
                    false,
                ));
            } else if self.gateway_socket.is_some() {
                return Err(SupervisorError::InvalidConfiguration);
            }
            return Ok(mounts);
        }
        if self.gateway_socket.is_some() {
            return Err(SupervisorError::InvalidConfiguration);
        }
        Ok(worker_binds(self.config.source.path(), gate, workspace, stage).collect())
    }

    /// Resolve only existing operator-controlled worker configuration.
    /// Both runtime adapters must use the same fixed program, environment,
    /// mounts and limit values. This is a recipe, not execution authority.
    fn pinned_run_spec<'a>(
        &'a self,
        intent: SupervisorIntent,
        stage: AgentStage,
        gate_path: &'a Path,
        workspace_path: &'a Path,
    ) -> Result<PinnedWorkerRunSpec<'a>, SupervisorError> {
        let mounts = self.worker_binds(gate_path, workspace_path, stage)?;
        let (entrypoint, args) = self.worker_command(stage)?;
        let compile = stage == AgentStage::Validate;
        let tmpfs = if let Some(probe) = &self.offline_probe {
            Some((probe.spec.runtime_directory, probe_tmpfs(probe)))
        } else if compile {
            Some(("/tmp", self.candidate_profile.tmpfs()))
        } else {
            None
        };
        Ok(PinnedWorkerRunSpec {
            image: &self.config.image,
            entrypoint,
            args,
            environment: self.worker_environment(intent, stage),
            network: self.network_mode(),
            directory: self.worker_directory(stage),
            mounts,
            tmpfs,
            compile,
            memory_bytes: self.config.memory_bytes,
            cpu_period_micros: self.config.cpu_period_micros,
            cpu_quota_micros: docker_cpu_quota(
                self.config.nano_cpus,
                self.config.cpu_period_micros,
            )?,
            pids_limit: self.config.pids_limit,
        })
    }

    async fn create_container(
        &self,
        intent: SupervisorIntent,
        stage: AgentStage,
        labels: &BTreeMap<String, String>,
        gate_path: &Path,
        workspace_path: &Path,
    ) -> Result<String, SupervisorError> {
        let body = self
            .pinned_run_spec(intent, stage, gate_path, workspace_path)?
            .docker_create_body(labels)?;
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

    fn worker_command(
        &self,
        stage: AgentStage,
    ) -> Result<(Vec<&'static str>, Vec<String>), SupervisorError> {
        if let Some(probe) = &self.offline_probe {
            if stage != probe.spec.stage
                || probe.command.request().stage != stage
                || probe.command.provider() != probe.spec.protocol.provider()
            {
                return Err(SupervisorError::InvalidConfiguration);
            }
            if let Some(job) = &probe.read_job {
                if probe.patch_job.is_some()
                    || probe.inference_job.is_some()
                    || probe.live.is_some()
                    || job.request != probe.command.request()
                    || job.route.provider() != probe.command.provider()
                {
                    return Err(SupervisorError::InvalidConfiguration);
                }
                let (mode, id) = match (probe.command.provider(), stage) {
                    (Provider::Codex, AgentStage::Plan) => (
                        "live-tool-free-codex-plan-worker",
                        probe
                            .command
                            .codex_invocation_id()
                            .ok_or(SupervisorError::InvalidConfiguration)?
                            .to_string(),
                    ),
                    (Provider::Claude, AgentStage::Review) => (
                        "live-tool-free-claude-review-worker",
                        probe
                            .command
                            .claude_session_id()
                            .ok_or(SupervisorError::InvalidConfiguration)?
                            .to_owned(),
                    ),
                    _ => return Err(SupervisorError::InvalidConfiguration),
                };
                return Ok((LIVE_PROVIDER_ENTRYPOINT.to_vec(), vec![mode.to_owned(), id]));
            }
            if let Some(job) = &probe.inference_job {
                if probe.patch_job.is_some()
                    || probe.live.is_some()
                    || stage != AgentStage::Implement
                    || job.binding.parent != probe.command.request()
                    || job.command.request() != probe.command.request()
                    || probe.command.codex_invocation_id() != Some(job.command.invocation_id())
                {
                    return Err(SupervisorError::InvalidConfiguration);
                }
                return Ok((
                    LIVE_PROVIDER_ENTRYPOINT.to_vec(),
                    vec![
                        "live-tool-free-codex-inference-worker".to_owned(),
                        job.command.invocation_id().to_string(),
                    ],
                ));
            }
            if let Some(job) = &probe.patch_job {
                if probe.live.is_some()
                    || stage != AgentStage::Implement
                    || probe.spec.mode != CODEX_IMPLEMENT_ARTIFACT_PROBE.mode
                    || job.request() != probe.command.request()
                    || probe.command.codex_invocation_id() != Some(job.invocation_id())
                {
                    return Err(SupervisorError::InvalidConfiguration);
                }
                return Ok((OFFLINE_PROBE_ENTRYPOINT.to_vec(), job.args()));
            }
            let (entrypoint, mode) = match &probe.live {
                Some(_) => (LIVE_PROVIDER_ENTRYPOINT, live_mode(&probe.spec)?),
                None => (OFFLINE_PROBE_ENTRYPOINT, probe.spec.mode),
            };
            let mut args = vec![mode.to_owned()];
            let identifier = match probe.spec.protocol {
                ProviderProtocol::Codex => Some(
                    probe
                        .command
                        .codex_invocation_id()
                        .ok_or(SupervisorError::InvalidConfiguration)?
                        .to_string(),
                ),
                ProviderProtocol::Claude => Some(
                    probe
                        .command
                        .claude_session_id()
                        .ok_or(SupervisorError::InvalidConfiguration)?
                        .to_owned(),
                ),
                // The invocation is bound inside the stdin/JSONL contract.
                ProviderProtocol::DeepSeekHarness => None,
            };
            args.extend(identifier);
            Ok((entrypoint.to_vec(), args))
        } else {
            Ok((
                fixed_entrypoint(stage, self.candidate_profile).to_vec(),
                Vec::new(),
            ))
        }
    }

    /// `none` for every worker except a live route, whose network must reach
    /// only its credential boundary.
    fn network_mode(&self) -> &str {
        self.offline_probe
            .as_ref()
            .filter(|probe| probe.patch_job.is_none())
            .map_or("none", |probe| {
                if let Some(route) = probe.isolated_inference_route() {
                    route.network()
                } else {
                    probe
                        .live
                        .as_ref()
                        .map_or("none", LiveProviderRoute::network)
                }
            })
    }

    fn worker_environment(&self, intent: SupervisorIntent, stage: AgentStage) -> Vec<String> {
        if self.offline_probe.is_some() {
            vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_owned()]
        } else {
            fixed_environment(intent, stage)
        }
    }

    fn worker_directory(&self, stage: AgentStage) -> &'static str {
        if let Some(probe) = self
            .offline_probe
            .as_ref()
            .filter(|probe| probe.isolated_inference_route().is_some())
        {
            probe.spec.runtime_directory
        } else if self.offline_probe.is_some() && stage != AgentStage::Implement {
            "/source"
        } else if stage == AgentStage::Validate {
            "/"
        } else {
            "/workspace"
        }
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
        if self.verify_selected_socket().await.is_err() {
            return unresolved(CreateReconciliation::ObservationRejected(
                DockerPreflightError::InvalidSocket,
            ));
        }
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
        let worker = self.clone();
        let workspace_path = workspace_path.to_path_buf();
        tokio::task::spawn_blocking(move || {
            validate_inspect(
                &inspect,
                &container_id,
                &labels,
                &worker,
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
        self.verify_selected_socket().await?;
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
        self.verify_selected_socket().await?;
        docker_request(&self.client, method, path, body, expected).await
    }

    async fn verify_selected_socket(&self) -> Result<(), SupervisorError> {
        if let Some(lease) = self.authorization.registered_lease() {
            verify_bound_socket(&self.lock, lease, &self.config.daemon_socket).await?;
        }
        Ok(())
    }

    fn stopper(&self) -> ContainerStopper<'_> {
        ContainerStopper {
            daemon_socket: &self.config.daemon_socket,
            client: &self.client,
            lock: &self.lock,
            lease: self.authorization.registered_lease(),
        }
    }
}

fn offline_dispatch_spec(
    operation: &PendingWorkerOperation,
    request: AgentRequest,
    expected_task_id: Uuid,
    provider: Provider,
) -> Result<(OfflineProbeSpec, &str), SupervisorError> {
    if request.task_id != expected_task_id
        || request.operation_id != operation.operation_id
        || request.attempt != operation.attempt
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    let (spec, expected_source) = match (operation.stage, operation.task_state) {
        (Stage::Plan, State::Planning) => (CODEX_PLAN_PROBE, operation.base_sha.as_str()),
        (Stage::Implement, State::Implementing) => {
            (CODEX_IMPLEMENT_ARTIFACT_PROBE, operation.base_sha.as_str())
        }
        (Stage::Implement, State::Repairing) => (
            CODEX_IMPLEMENT_ARTIFACT_PROBE,
            operation
                .head_sha
                .as_deref()
                .ok_or(SupervisorError::InvalidConfiguration)?,
        ),
        (Stage::Review, State::Reviewing) => (
            CLAUDE_REVIEW_PROBE,
            operation
                .head_sha
                .as_deref()
                .ok_or(SupervisorError::InvalidConfiguration)?,
        ),
        _ => return Err(SupervisorError::InvalidConfiguration),
    };
    if provider != spec.protocol.provider()
        || request.stage != spec.stage
        || request.role != spec.role
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    Ok((spec, expected_source))
}

fn remove_offline_implementation_fixture(workspace: &Path) -> Result<(), SupervisorError> {
    let path = workspace.join(CODEX_IMPLEMENT_PROBE_FILE);
    let metadata = fs::symlink_metadata(&path).map_err(|_| SupervisorError::Io)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.nlink() != 1 {
        return Err(SupervisorError::UnsafeWorkspace);
    }
    let mut file = File::open(&path).map_err(|_| SupervisorError::Io)?;
    let opened = file.metadata().map_err(|_| SupervisorError::Io)?;
    if !opened.is_file() || opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
        return Err(SupervisorError::UnsafeWorkspace);
    }
    let mut contents = [0; CODEX_IMPLEMENT_PROBE_CONTENT.len()];
    file.read_exact(&mut contents)
        .map_err(|_| SupervisorError::OutputInvalid)?;
    let mut extra = [0];
    if contents.as_slice() != CODEX_IMPLEMENT_PROBE_CONTENT
        || file.read(&mut extra).map_err(|_| SupervisorError::Io)? != 0
    {
        return Err(SupervisorError::OutputInvalid);
    }
    let current = fs::symlink_metadata(&path).map_err(|_| SupervisorError::Io)?;
    if !current.is_file()
        || current.file_type().is_symlink()
        || current.dev() != metadata.dev()
        || current.ino() != metadata.ino()
    {
        return Err(SupervisorError::UnsafeWorkspace);
    }
    fs::remove_file(path).map_err(|_| SupervisorError::Io)?;
    File::open(workspace)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| SupervisorError::Io)
}

struct ContainerStopper<'a> {
    daemon_socket: &'a Path,
    client: &'a Client,
    lock: &'a Arc<SupervisorLock>,
    lease: Option<&'a Lease>,
}

impl ContainerStopper<'_> {
    async fn stop_and_resolve(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<(), SupervisorError> {
        let proof = self.stop_and_prove(intent, binding).await?;
        let lock = Arc::clone(self.lock);
        tokio::task::spawn_blocking(move || lock.resolve_intent(proof))
            .await
            .map_err(|_| SupervisorError::Lock)??;
        Ok(())
    }

    async fn stop_and_prove(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<crate::supervisor_lock::VerifiedContainerStop, SupervisorError> {
        let recorded_stop = self.read_recorded_container_stop(intent, binding).await?;
        let (current, pid) = match self.inspect(intent, binding).await {
            Ok(current) => current,
            Err(SupervisorError::AmbiguousContainer) => {
                return recorded_stop.ok_or(SupervisorError::AmbiguousContainer);
            }
            Err(error) => return Err(error),
        };
        if recorded_stop.is_some() && current.running() {
            // A container that became runnable after a durable stop receipt is
            // an identity/state conflict; do not create a new receipt for it.
            return Err(SupervisorError::ContainerMismatch);
        }
        if current.running() {
            if self.lease.is_some() {
                verify_running_cgroup(pid, binding).await?;
            }
            self.request(
                Method::POST,
                &format!("/containers/{}/kill?signal=KILL", binding.container_id),
                &[StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED],
            )
            .await?;
            wait_until_stopped(|| async { Ok(self.inspect(intent, binding).await?.0.running()) })
                .await?;
        }
        let (stopped, _) = self.inspect(intent, binding).await?;
        let proof = self
            .verify_container_stopped(intent, binding, &stopped)
            .await?;
        self.request(
            Method::DELETE,
            &format!("/containers/{}?force=false&v=false", binding.container_id),
            &[StatusCode::NO_CONTENT, StatusCode::NOT_FOUND],
        )
        .await?;
        match self.inspect(intent, binding).await {
            Err(SupervisorError::AmbiguousContainer) => {}
            _ => return Err(SupervisorError::DockerResponse),
        }
        Ok(proof)
    }

    async fn read_recorded_container_stop(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<Option<crate::supervisor_lock::VerifiedContainerStop>, SupervisorError> {
        let lock = Arc::clone(self.lock);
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
        let lock = Arc::clone(self.lock);
        let binding = binding.clone();
        let docker_state = docker_state.clone();
        tokio::task::spawn_blocking(move || {
            lock.verify_container_stopped(intent, &binding, &docker_state)
        })
        .await
        .map_err(|_| SupervisorError::Lock)?
        .map_err(Into::into)
    }

    async fn inspect(
        &self,
        intent: SupervisorIntent,
        binding: &SupervisorBinding,
    ) -> Result<(DockerContainerState, Option<u32>), SupervisorError> {
        let Some(lease) = self.lease else {
            return inspect_docker_container(self.daemon_socket, &binding.container_id)
                .await
                .map(|state| (state, None))
                .map_err(stop_inspect_error);
        };
        verify_bound_socket(self.lock, lease, self.daemon_socket).await?;
        inspect_bound_docker_container(self.daemon_socket, &binding.container_id, &intent)
            .await
            .map_err(stop_inspect_error)
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        expected: &[StatusCode],
    ) -> Result<Vec<u8>, SupervisorError> {
        if let Some(lease) = self.lease {
            verify_bound_socket(self.lock, lease, self.daemon_socket).await?;
        }
        docker_request(self.client, method, path, None, expected).await
    }
}

fn stop_inspect_error(error: DockerPreflightError) -> SupervisorError {
    match error {
        DockerPreflightError::ContainerUnknown => SupervisorError::AmbiguousContainer,
        error => error.into(),
    }
}

async fn verify_running_cgroup(
    pid: Option<u32>,
    binding: &SupervisorBinding,
) -> Result<(), SupervisorError> {
    let pid = pid
        .filter(|pid| *pid > 0)
        .ok_or(SupervisorError::CgroupMismatch)?;
    let binding = binding.clone();
    tokio::task::spawn_blocking(move || {
        let (path, device, inode) = capture_cgroup(pid, &binding.container_id)?;
        if path != binding.cgroup_path
            || (device, inode) != (binding.cgroup_device, binding.cgroup_inode)
        {
            return Err(SupervisorError::CgroupMismatch);
        }
        Ok(())
    })
    .await
    .map_err(|_| SupervisorError::Io)?
}

async fn wait_until_stopped<F>(
    mut inspect_running: impl FnMut() -> F,
) -> Result<(), SupervisorError>
where
    F: Future<Output = Result<bool, SupervisorError>>,
{
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        if !inspect_running().await? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(SupervisorError::DockerTimeout)
}

async fn verify_bound_socket(
    lock: &Arc<SupervisorLock>,
    lease: &Lease,
    socket: &Path,
) -> Result<(), SupervisorError> {
    let lock = Arc::clone(lock);
    let lease = lease.clone();
    let socket = socket.to_path_buf();
    tokio::task::spawn_blocking(move || lock.verify_worker_docker_socket(&lease, &socket))
        .await
        .map_err(|_| SupervisorError::Lock)??;
    Ok(())
}

async fn verified_worker_client(
    lock: &Arc<SupervisorLock>,
    lease: &Lease,
    socket: &Path,
) -> Result<Client, SupervisorError> {
    verify_bound_socket(lock, lease, socket).await?;
    check_rootless_docker_socket(socket)
        .await
        .map_err(|_| SupervisorError::RootlessUnavailable)?;
    verify_bound_socket(lock, lease, socket).await?;
    tokio::task::spawn_blocking(|| {
        verify_delegated_cgroup_controllers(Path::new("/sys/fs/cgroup"))
    })
    .await
    .map_err(|_| SupervisorError::Io)??;
    docker_client(socket)
}

fn docker_client(socket: &Path) -> Result<Client, SupervisorError> {
    Client::builder()
        .http1_only()
        .redirect(Policy::none())
        .retry(retry::never())
        .connect_timeout(DOCKER_TIMEOUT)
        .timeout(DOCKER_TIMEOUT)
        .unix_socket(socket)
        .no_proxy()
        .build()
        .map_err(|_| SupervisorError::DockerUnavailable)
}

async fn docker_request(
    client: &Client,
    method: Method,
    path: &str,
    body: Option<Value>,
    expected: &[StatusCode],
) -> Result<Vec<u8>, SupervisorError> {
    let url = format!("http://localhost{path}");
    let mut request = client.request(method, url);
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
    #[serde(rename = "Tty")]
    tty: bool,
    #[serde(rename = "OpenStdin")]
    open_stdin: bool,
    #[serde(rename = "StdinOnce")]
    stdin_once: bool,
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
    #[serde(rename = "Tmpfs")]
    tmpfs: Option<BTreeMap<String, String>>,
    #[serde(rename = "LogConfig")]
    log_config: Option<InspectLogConfig>,
    #[serde(rename = "PidMode")]
    pid_mode: Option<String>,
    #[serde(rename = "IpcMode")]
    ipc_mode: Option<String>,
    #[serde(rename = "UTSMode")]
    uts_mode: Option<String>,
    #[serde(rename = "AutoRemove")]
    auto_remove: Option<bool>,
    #[serde(rename = "CapAdd")]
    cap_add: Option<Vec<String>>,
    #[serde(rename = "Devices")]
    devices: Option<Vec<Value>>,
    #[serde(rename = "DeviceRequests")]
    device_requests: Option<Vec<Value>>,
    #[serde(rename = "VolumesFrom")]
    volumes_from: Option<Vec<String>>,
    #[serde(rename = "PortBindings")]
    port_bindings: Option<BTreeMap<String, Value>>,
    #[serde(rename = "Binds")]
    legacy_binds: Option<Vec<String>>,
    #[serde(rename = "Mounts")]
    configured_binds: Option<Vec<InspectBindConfig>>,
}

impl InspectHostConfig {
    fn matches_private_isolation(&self) -> bool {
        self.log_config
            .as_ref()
            .is_some_and(|config| config.driver == "none")
            && self.pid_mode.as_deref() == Some("")
            && self.ipc_mode.as_deref() == Some("private")
            && self.uts_mode.as_deref() == Some("")
            && self.auto_remove == Some(false)
            && self.cap_add.as_ref().is_none_or(Vec::is_empty)
            && self.devices.as_ref().is_none_or(Vec::is_empty)
            && self.device_requests.as_ref().is_none_or(Vec::is_empty)
            && self.volumes_from.as_ref().is_none_or(Vec::is_empty)
            && self.port_bindings.as_ref().is_none_or(BTreeMap::is_empty)
            && self.legacy_binds.as_ref().is_none_or(Vec::is_empty)
    }

    fn matches_candidate_isolation(&self, profile: CandidateCheckProfile) -> bool {
        self.matches_private_isolation() && self.has_only_tmpfs("/tmp", profile.tmpfs())
    }

    fn has_only_tmpfs(&self, path: &str, options: &str) -> bool {
        self.tmpfs.as_ref().is_some_and(|mounts| {
            mounts.len() == 1 && mounts.get(path).is_some_and(|mounted| mounted == options)
        })
    }
}

#[derive(Deserialize)]
struct InspectLogConfig {
    #[serde(rename = "Type")]
    driver: String,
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
    #[serde(rename = "Propagation")]
    propagation: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct InspectBindConfig {
    #[serde(rename = "Type")]
    mount_type: String,
    source: String,
    target: String,
    #[serde(default)]
    read_only: bool,
    bind_options: InspectBindOptions,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct InspectBindOptions {
    propagation: String,
    non_recursive: bool,
    #[serde(default)]
    create_mountpoint: bool,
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

fn environment_matches(actual: &[String], expected: &[String]) -> bool {
    actual.len() == expected.len() && expected.iter().all(|value| actual.contains(value))
}

fn fixed_entrypoint(stage: AgentStage, profile: CandidateCheckProfile) -> [&'static str; 3] {
    if stage == AgentStage::Validate {
        ["/bin/sh", "-ec", profile.bootstrap()]
    } else {
        ["/bin/sh", "-c", MOCK_BOOTSTRAP]
    }
}

fn fixed_environment(intent: SupervisorIntent, stage: AgentStage) -> Vec<String> {
    if stage == AgentStage::Validate {
        COMPILE_ENV
            .iter()
            .map(|value| (*value).to_owned())
            .collect()
    } else {
        expected_mock_env(intent, stage).into()
    }
}

/// Private, typed description of an existing worker. It is derived from
/// the same registered inputs as the Docker lifecycle, not from observed
/// metadata or model-provided arguments.
struct PinnedWorkerRunSpec<'a> {
    image: &'a str,
    entrypoint: Vec<&'static str>,
    args: Vec<String>,
    environment: Vec<String>,
    network: &'a str,
    directory: &'static str,
    mounts: Vec<(&'a Path, &'static str, bool)>,
    tmpfs: Option<(&'static str, &'static str)>,
    compile: bool,
    memory_bytes: u64,
    cpu_period_micros: u64,
    cpu_quota_micros: i64,
    pids_limit: u64,
}

impl PinnedWorkerRunSpec<'_> {
    fn docker_create_body(
        &self,
        labels: &BTreeMap<String, String>,
    ) -> Result<Value, SupervisorError> {
        let mounts = self
            .mounts
            .iter()
            .map(|(source, target, writable)| {
                let source = source
                    .to_str()
                    .ok_or(SupervisorError::InvalidConfiguration)?;
                Ok(json!({
                    "Type": "bind",
                    "Source": source,
                    "Target": target,
                    "ReadOnly": !writable,
                    "BindOptions": {
                        "Propagation": PRIVATE_BIND_PROPAGATION,
                        "NonRecursive": true,
                        "CreateMountpoint": false,
                    },
                }))
            })
            .collect::<Result<Vec<_>, SupervisorError>>()?;
        let mut body = json!({
            "Image": self.image,
            "Entrypoint": self.entrypoint,
            "Cmd": self.args,
            "User": "0:0",
            "Tty": false,
            "OpenStdin": !self.compile,
            "StdinOnce": !self.compile,
            "AttachStdin": !self.compile,
            "AttachStdout": !self.compile,
            "AttachStderr": !self.compile,
            "Env": self.environment,
            "Labels": labels,
            "WorkingDir": self.directory,
            "Healthcheck": { "Test": ["NONE"] },
            "HostConfig": {
                "NetworkMode": self.network,
                "ReadonlyRootfs": true,
                "Privileged": false,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges:true"],
                "Memory": self.memory_bytes,
                "CpuPeriod": self.cpu_period_micros,
                "CpuQuota": self.cpu_quota_micros,
                "PidsLimit": self.pids_limit,
                "Init": true,
                "RestartPolicy": { "Name": "no" },
                "LogConfig": { "Type": "none" },
                "IpcMode": "private",
                "Mounts": mounts,
            }
        });
        if let Some((target, options)) = self.tmpfs {
            body["HostConfig"]["Tmpfs"] = json!({(target): options});
        }
        Ok(body)
    }
}

/// Interpret only output observed by a transport after independent stop proof.
/// The transport must supply the actual exit code, never a worker claim.
/// This function does not create stop evidence or grant stage authority.
struct StoppedWorkerDecoder<'a> {
    probe: Option<&'a OfflineProbe>,
    source: &'a SourceSnapshot,
    workspace: &'a WorkspaceBinding,
    state_directory: &'a Path,
    stop_scope: &'a SupervisorLock,
    intent: SupervisorIntent,
    stage: AgentStage,
}

impl StoppedWorkerDecoder<'_> {
    fn decode_stdout(
        &self,
        exit_code: i32,
        stdout: Vec<u8>,
    ) -> Result<WorkerOutput, SupervisorError> {
        let Self {
            probe: offline_probe,
            source,
            workspace,
            state_directory,
            stop_scope,
            intent,
            stage,
        } = *self;
        if exit_code != 0 {
            return Err(SupervisorError::OutputInvalid);
        }
        let (registry, _) = acquire_workspace_registry(workspace.path())?;
        registry.verify_task_workspace(workspace)?;
        match offline_probe {
            Some(probe) if probe.inference_job.is_some() => {
                // This is only bounded data; no candidate artifact is collected.
                codex_plan_worker::decode_output(&stdout)
                    .map_err(|_| SupervisorError::OutputInvalid)?;
                Ok(WorkerOutput::InferenceFrame(stdout))
            }
            Some(probe) if probe.read_job.is_some() => {
                let output = match probe.spec.protocol {
                    ProviderProtocol::Codex => codex_plan_worker::decode_output(&stdout)
                        .map_err(|_| SupervisorError::OutputInvalid)?,
                    ProviderProtocol::Claude => crate::provider_protocol::ProviderOutput {
                        stdout: &stdout,
                        final_message: None,
                        exit_success: true,
                    },
                    ProviderProtocol::DeepSeekHarness => {
                        return Err(SupervisorError::InvalidConfiguration);
                    }
                };
                let bytes = output.stdout.to_vec();
                let final_message = output.final_message.map(<[u8]>::to_vec);
                probe
                    .command
                    .validate_tool_free_read_output(output)
                    .map_err(|_| SupervisorError::OutputInvalid)?;
                Ok(WorkerOutput::LiveProvider(Box::new(LiveProviderOutput {
                    stdout: bytes,
                    final_message,
                    staged: None,
                })))
            }
            Some(probe) if probe.patch_job.is_some() => {
                stop_scope.validate_state_directory(state_directory)?;
                let job = probe
                    .patch_job
                    .as_ref()
                    .ok_or(SupervisorError::InvalidConfiguration)?;
                collect_applied_patch(
                    job,
                    &stdout,
                    source,
                    intent.operation_id,
                    state_directory,
                    workspace.path(),
                )
                .map(|staged| WorkerOutput::AppliedPatch(Box::new(staged)))
            }
            Some(probe) if probe.live.is_some() => {
                stop_scope.validate_state_directory(state_directory)?;
                collect_live_output(
                    probe,
                    stdout,
                    source,
                    intent.operation_id,
                    state_directory,
                    workspace.path(),
                )
                .map(|output| WorkerOutput::LiveProvider(Box::new(output)))
            }
            Some(probe) if probe.spec.capture_implementation => {
                stop_scope.validate_state_directory(state_directory)?;
                let (staged, observed) = collect_offline_implementation(
                    probe,
                    &stdout,
                    source,
                    intent.operation_id,
                    state_directory,
                    workspace.path(),
                )?;
                if probe.dispatch.is_some() {
                    // Discard probe artifacts under the workspace binding,
                    // before releasing the durable stop intent.
                    let removed = remove_offline_implementation_fixture(workspace.path());
                    staged.cleanup().map_err(|_| SupervisorError::Io)?;
                    removed?;
                    Ok(WorkerOutput::OfflineProviderProbe(observed))
                } else {
                    Ok(WorkerOutput::OfflineImplementationArtifacts(Box::new(
                        staged,
                    )))
                }
            }
            Some(probe) => validate_offline_probe(probe, &stdout, workspace.path()),
            None => parse_result(&stdout, intent, stage).map(WorkerOutput::Mock),
        }
    }
}

fn compile_status(state: &InspectState) -> Result<CandidateCompileStatus, SupervisorError> {
    compile_exit_status(observed_exit_code(state)?)
}

/// A transport must prove that the task exited cleanly before using this
/// exact, shared interpretation of Cargo's status code.
pub(crate) fn compile_exit_status(
    exit_code: i32,
) -> Result<CandidateCompileStatus, SupervisorError> {
    match exit_code {
        0 => Ok(CandidateCompileStatus::Passed),
        101 => Ok(CandidateCompileStatus::CargoFailed),
        _ => Err(SupervisorError::OutputInvalid),
    }
}

fn observed_exit_code(state: &InspectState) -> Result<i32, SupervisorError> {
    if state.status != DockerContainerStatus::Exited
        || state.running
        || state.paused
        || state.restarting
        || state.oom_killed
        || state.dead
        || state.pid != 0
        || !state.error.is_empty()
    {
        return Err(SupervisorError::ContainerMismatch);
    }
    Ok(state.exit_code)
}

fn validate_config(config: &MockContainerConfig) -> Result<(), SupervisorError> {
    let digest = config.image.split_once("@sha256:");
    if config.daemon_socket.as_os_str().is_empty()
        || digest.is_none_or(|(repo, hash)| {
            repo.is_empty()
                || hash.len() != 64
                || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    validate_common_config(config)
}

fn validate_common_config(config: &MockContainerConfig) -> Result<(), SupervisorError> {
    if config.memory_bytes < 32 * 1024 * 1024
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

fn validate_separate_probe_workspace(regular: &Path, probe: &Path) -> Result<(), SupervisorError> {
    let regular = regular
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let probe = probe
        .canonicalize()
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    let regular_parent = regular.parent().ok_or(SupervisorError::UnsafeWorkspace)?;
    let probe_parent = probe.parent().ok_or(SupervisorError::UnsafeWorkspace)?;
    let identity = |path: &Path| -> Result<_, SupervisorError> {
        let metadata = fs::metadata(path).map_err(|_| SupervisorError::UnsafeWorkspace)?;
        Ok((metadata.dev(), metadata.ino()))
    };
    let regular_identity = identity(&regular)?;
    let probe_identity = identity(&probe)?;
    let regular_parent_identity = identity(regular_parent)?;
    let probe_parent_identity = identity(probe_parent)?;
    if regular.starts_with(probe_parent)
        || probe_parent.starts_with(&regular)
        || probe_identity == regular_identity
        || probe_identity == regular_parent_identity
        || probe_parent_identity == regular_identity
        || probe_parent_identity == regular_parent_identity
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

fn worker_binds<'a>(
    source: &'a Path,
    gate: &'a Path,
    workspace: &'a Path,
    stage: AgentStage,
) -> impl Iterator<Item = (&'a Path, &'static str, bool)> + Clone {
    [(source, "/source", false), (gate, GATE_PATH, false)]
        .into_iter()
        .chain((stage != AgentStage::Validate).then_some((
            workspace,
            "/workspace",
            stage == AgentStage::Implement,
        )))
}

fn probe_tmpfs(probe: &OfflineProbe) -> &'static str {
    if probe.live.is_some() || probe.isolated_inference_route().is_some() {
        LIVE_PROVIDER_TMPFS
    } else {
        OFFLINE_PROBE_TMPFS
    }
}

fn validate_inspect(
    inspect: &InspectResponse,
    requested_id: &str,
    labels: &BTreeMap<String, String>,
    worker: &RootlessMockWorker,
    intent: SupervisorIntent,
    stage: AgentStage,
    workspace_path: &Path,
) -> Result<(), SupervisorError> {
    let config = &worker.config;
    let expected_gate = expected_gate_path(&config.state_directory, labels)?;
    let spec = worker.pinned_run_spec(intent, stage, &expected_gate, workspace_path)?;
    let compile = spec.compile;
    let entrypoint_matches = inspect
        .config
        .entrypoint
        .as_ref()
        .is_some_and(|entrypoint| {
            entrypoint
                .iter()
                .map(String::as_str)
                .eq(spec.entrypoint.iter().copied())
        });
    let env_identity_matches = environment_matches(&inspect.config.env, &spec.environment);
    let configured_binds = inspect
        .host_config
        .configured_binds
        .as_deref()
        .ok_or(SupervisorError::ContainerMismatch)?;
    let expected_count = spec.mounts.len();
    if configured_binds.len() != expected_count || inspect.mounts.len() != expected_count {
        return Err(SupervisorError::ContainerMismatch);
    }
    for (source, destination, writable) in spec.mounts.iter().copied() {
        let source = source
            .canonicalize()
            .map_err(|_| SupervisorError::UnsafeWorkspace)?;
        let configured = configured_binds.iter().filter(|mount| {
            mount.mount_type == "bind"
                && mount.target == destination
                && mount.read_only != writable
                && mount.bind_options.propagation == PRIVATE_BIND_PROPAGATION
                && mount.bind_options.non_recursive
                && !mount.bind_options.create_mountpoint
                && Path::new(&mount.source).canonicalize().ok().as_ref() == Some(&source)
        });
        let observed = inspect.mounts.iter().filter(|mount| {
            mount.mount_type == "bind"
                && mount.destination == destination
                && mount.writable == writable
                && mount.propagation == PRIVATE_BIND_PROPAGATION
                && mount.mode.is_empty()
                && Path::new(&mount.source).canonicalize().ok().as_ref() == Some(&source)
        });
        if configured.count() != 1 || observed.count() != 1 {
            return Err(SupervisorError::ContainerMismatch);
        }
    }
    let healthcheck_disabled = inspect
        .config
        .healthcheck
        .as_ref()
        .and_then(|healthcheck| healthcheck.get("Test"))
        .and_then(Value::as_array)
        .is_some_and(|test| test.len() == 1 && test[0] == "NONE");
    let mounts_are_private = if compile {
        inspect
            .host_config
            .matches_candidate_isolation(worker.candidate_profile)
    } else if let Some((target, options)) = spec.tmpfs {
        inspect.host_config.matches_private_isolation()
            && inspect.host_config.has_only_tmpfs(target, options)
    } else {
        inspect.host_config.matches_private_isolation()
            && inspect
                .host_config
                .tmpfs
                .as_ref()
                .is_none_or(BTreeMap::is_empty)
    };
    if inspect.id != requested_id
        || inspect.config.image != spec.image
        || &inspect.config.labels != labels
        || !entrypoint_matches
        || inspect.config.cmd.as_deref().unwrap_or_default() != spec.args
        || inspect.config.user != "0:0"
        || inspect.config.tty
        || inspect.config.open_stdin == compile
        || inspect.config.stdin_once == compile
        || inspect.config.working_dir != spec.directory
        || !env_identity_matches
        || inspect
            .config
            .volumes
            .as_ref()
            .is_some_and(|volumes| !volumes.is_empty())
        || !healthcheck_disabled
        || !mounts_are_private
        || inspect.host_config.network_mode != spec.network
        || !inspect.host_config.readonly_rootfs
        || inspect.host_config.privileged
        || inspect.host_config.cap_drop != ["ALL"]
        || inspect.host_config.security_opt != ["no-new-privileges:true"]
        || inspect.host_config.init != Some(true)
        || inspect.host_config.restart_policy.name != "no"
        || inspect.host_config.memory != spec.memory_bytes
        || inspect.host_config.nano_cpus != 0
        || inspect.host_config.cpu_period != spec.cpu_period_micros
        || inspect.host_config.cpu_quota != spec.cpu_quota_micros
        || inspect.host_config.pids_limit != i64::try_from(spec.pids_limit).ok()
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

fn validate_offline_probe(
    probe: &OfflineProbe,
    bytes: &[u8],
    workspace: &Path,
) -> Result<WorkerOutput, SupervisorError> {
    let mut observed = verify_offline_probe_protocol(probe, bytes)?;
    if probe.spec.stage == AgentStage::Implement {
        verify_single_workspace_file(
            workspace,
            CODEX_IMPLEMENT_PROBE_FILE,
            CODEX_IMPLEMENT_PROBE_CONTENT,
        )
        .map_err(|_| SupervisorError::OutputInvalid)?;
        fs::remove_file(workspace.join(CODEX_IMPLEMENT_PROBE_FILE))
            .map_err(|_| SupervisorError::Io)?;
        observed.fixture_artifact_verified = true;
    }
    Ok(WorkerOutput::OfflineProviderProbe(observed))
}

fn verify_offline_probe_protocol(
    probe: &OfflineProbe,
    bytes: &[u8],
) -> Result<OfflineProbeMetadata, SupervisorError> {
    let output = match probe.spec.protocol {
        ProviderProtocol::Codex => {
            codex_plan_worker::decode_output(bytes).map_err(|_| SupervisorError::OutputInvalid)?
        }
        ProviderProtocol::Claude | ProviderProtocol::DeepSeekHarness => ProviderOutput {
            stdout: bytes,
            final_message: None,
            exit_success: true,
        },
    };
    let result = probe
        .spec
        .protocol
        .parse(&probe.command, output)
        .map_err(|_| SupervisorError::OutputInvalid)?;
    let used = result
        .usage
        .accounted_tokens(result.provider)
        .map_err(|_| SupervisorError::OutputInvalid)?;
    if probe
        .dispatch
        .as_ref()
        .is_some_and(|dispatch| used > dispatch.model_token_limit)
    {
        return Err(SupervisorError::OutputInvalid);
    }
    Ok(OfflineProbeMetadata {
        provider: result.provider,
        outcome: result.outcome,
        tokens: used,
        fixture_artifact_verified: false,
    })
}

/// Only the exact stopped operation may empty its bound worktree, using the
/// already independently verified staging as the deletion allowlist.
fn cleanup_stopped_patch_workspace(
    lock: &SupervisorLock,
    lease: &Lease,
    intent: SupervisorIntent,
    binding: &WorkspaceBinding,
    staged: &StagedArtifacts,
) -> Result<(), SupervisorError> {
    if binding.task_id() != intent.task_id
        || staged.manifest().task_id != intent.task_id.to_string()
        || staged.manifest().operation_id != intent.operation_id.to_string()
    {
        return Err(SupervisorError::InvalidConfiguration);
    }
    lock.verify_stopped_worker_operation(lease, intent)?;
    let (registry, _) = acquire_workspace_registry(binding.path())?;
    registry.verify_task_workspace(binding)?;
    crate::artifact_receiver::clear_exact_staged_workspace(binding.path(), staged)
        .map_err(|_| SupervisorError::UnsafeWorkspace)?;
    registry.verify_task_workspace(binding)?;
    if !workspace_is_empty(binding.path())? {
        return Err(SupervisorError::UnsafeWorkspace);
    }
    lock.verify_stopped_worker_operation(lease, intent)?;
    Ok(())
}

fn collect_applied_patch(
    job: &crate::patch_apply_worker::PatchApplyJob,
    bytes: &[u8],
    source: &SourceSnapshot,
    operation_id: Uuid,
    staging: &Path,
    workspace: &Path,
) -> Result<StagedArtifacts, SupervisorError> {
    if job.request().task_id != source.task_id() || job.request().operation_id != operation_id {
        return Err(SupervisorError::InvalidConfiguration);
    }
    let changed = job
        .verify_receipt(bytes)
        .map_err(|_| SupervisorError::OutputInvalid)?;
    let predicted = crate::artifact_receiver::predict_patch_effect(source, job.stdin())
        .map_err(|_| SupervisorError::OutputInvalid)?;
    stage_stopped_worktree(source, operation_id, staging, workspace, |manifest| {
        predicted.verify_manifest(manifest, changed)
    })
    .map_err(|_| SupervisorError::OutputInvalid)
}

fn collect_offline_implementation(
    probe: &OfflineProbe,
    bytes: &[u8],
    source: &SourceSnapshot,
    operation_id: Uuid,
    staging: &Path,
    workspace: &Path,
) -> Result<(StagedArtifacts, OfflineProbeMetadata), SupervisorError> {
    let mut observed = verify_offline_probe_protocol(probe, bytes)?;
    let expected_digest = hash_hex(CODEX_IMPLEMENT_PROBE_CONTENT);
    let staged = stage_stopped_worktree(source, operation_id, staging, workspace, |manifest| {
        let mut changes = manifest
            .entries
            .iter()
            .filter(|entry| entry.change != ArtifactChange::Unchanged);
        let expected = changes.next().is_some_and(|entry| {
            entry.change == ArtifactChange::Added
                && entry.path == CODEX_IMPLEMENT_PROBE_FILE
                && !entry.executable
                && !entry.directory
                && entry.sha3_256.as_deref() == Some(expected_digest.as_str())
        });
        if expected && changes.next().is_none() {
            Ok(())
        } else {
            Err(ArtifactError::InvalidTree)
        }
    })
    .map_err(|_| SupervisorError::OutputInvalid)?;
    observed.fixture_artifact_verified = true;
    Ok((staged, observed))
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GateCreateFailure {
    error: SupervisorError,
    safe_to_resolve: bool,
}

/// Native metadata creation takes ownership of the same private closed gate.
/// Failures retain it rather than allowing a later operation to replay.
pub(crate) fn create_retained_native_validation_gate(
    state_directory: &Path,
    operation_id: Uuid,
) -> Result<(), SupervisorError> {
    let mut gate = create_gate(state_directory, operation_id).map_err(|error| error.error)?;
    gate.keep();
    Ok(())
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
            return Err(std::io::Error::other("state directory identity changed"));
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
        if let (Some(file), Some(parent)) = (self.file.as_ref(), self.path.parent())
            && let Ok(directory) = File::open(parent)
            && let Ok(metadata) = directory.metadata()
        {
            let _ = remove_created_gate_if_same(&self.path, file, parent, &directory, &metadata);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CandidateCheckProfile;
    use std::{
        collections::BTreeMap,
        fs,
        io::{BufRead, BufReader, Read, Write},
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixListener,
        },
        path::{Path, PathBuf},
        sync::Arc,
        thread,
        time::{Duration, Instant},
    };

    use reqwest::{Client, redirect::Policy, retry};
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn pinned_worker_spec_keeps_runtime_independent_recipe_and_exact_docker_flags() {
        use std::os::unix::ffi::OsStrExt;
        let labels = BTreeMap::from([("intent".into(), "fixed".into())]);
        let mut spec = super::PinnedWorkerRunSpec {
            image: "example.invalid/worker@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            entrypoint: vec!["/usr/bin/fixed-worker"],
            args: vec!["offline-apply-patch-worker".into(), "fixture".into()],
            environment: vec!["PATH=/usr/bin:/bin".into()],
            network: "none",
            directory: "/workspace",
            mounts: vec![
                (Path::new("/tmp/gate"), "/run/mipsorcu/start-gate", false),
                (Path::new("/tmp/workspace"), "/workspace", true),
            ],
            tmpfs: Some(("/run/mipsorcu/codex", "rw,noexec,nosuid")),
            compile: false,
            memory_bytes: 134217728,
            cpu_period_micros: 100000,
            cpu_quota_micros: 50000,
            pids_limit: 32,
        };
        let body = spec.docker_create_body(&labels).unwrap();
        assert_eq!(body["Entrypoint"], json!(["/usr/bin/fixed-worker"]));
        assert_eq!(
            body["Cmd"],
            json!(["offline-apply-patch-worker", "fixture"])
        );
        assert_eq!(body["User"], "0:0");
        assert_eq!(body["OpenStdin"], true);
        assert_eq!(body["AttachStderr"], true);
        let host = &body["HostConfig"];
        assert_eq!(host["NetworkMode"], "none");
        assert_eq!(host["ReadonlyRootfs"], true);
        assert_eq!(host["Privileged"], false);
        assert_eq!(host["CapDrop"], json!(["ALL"]));
        assert_eq!(host["SecurityOpt"], json!(["no-new-privileges:true"]));
        assert_eq!(host["Memory"], 134217728);
        assert_eq!(host["CpuQuota"], 50000);
        assert_eq!(host["PidsLimit"], 32);
        assert_eq!(host["Mounts"][0]["ReadOnly"], true);
        assert_eq!(host["Mounts"][1]["ReadOnly"], false);
        assert_eq!(
            host["Mounts"][1]["BindOptions"],
            json!({
                "Propagation":"rprivate","NonRecursive":true,"CreateMountpoint":false
            })
        );
        assert_eq!(host["Tmpfs"]["/run/mipsorcu/codex"], "rw,noexec,nosuid");
        spec.compile = true;
        spec.tmpfs = Some(("/tmp", "rw,noexec,nosuid"));
        let compile = spec.docker_create_body(&labels).unwrap();
        for name in [
            "OpenStdin",
            "StdinOnce",
            "AttachStdin",
            "AttachStdout",
            "AttachStderr",
        ] {
            assert_eq!(compile[name], false);
        }
        assert_eq!(compile["HostConfig"]["Tmpfs"]["/tmp"], "rw,noexec,nosuid");
        spec.mounts.push((
            Path::new(std::ffi::OsStr::from_bytes(b"/bad-\xff")),
            "/bad",
            false,
        ));
        assert!(matches!(
            spec.docker_create_body(&labels),
            Err(super::SupervisorError::InvalidConfiguration)
        ));
    }

    #[test]
    fn rust_checks_profile_version_tracks_root_and_orchestrator_validation() {
        assert_eq!(
            CandidateCheckProfile::RustChecks.identifier(),
            "offline-rust-checks-v5"
        );
        assert_ne!(
            CandidateCheckProfile::Compile.identifier(),
            CandidateCheckProfile::RustChecks.identifier()
        );
        let commands = CandidateCheckProfile::RustChecks
            .bootstrap()
            .lines()
            .filter_map(|line| line.split_once("cargo +1.95.0 ").map(|(_, rest)| rest))
            .map(|rest| rest.split_whitespace().next().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(commands, ["fmt", "clippy", "clippy", "test", "test"]);
        let bootstrap = CandidateCheckProfile::RustChecks.bootstrap();
        let root = bootstrap.find("checked_fmt root --all").unwrap();
        let orchestrator = bootstrap.find("checked_fmt orchestrator").unwrap();
        let clippy = bootstrap.find("cargo +1.95.0 clippy").unwrap();
        assert!(root < orchestrator && orchestrator < clippy);
        assert!(
            CandidateCheckProfile::RustChecks
                .bootstrap()
                .contains("/source/orchestrator/Cargo.toml")
        );
    }

    #[test]
    fn rust_checks_runs_both_formatters_before_candidate_execution_and_stops_on_failure() {
        // Transform only fixed paths in a COPY of the pinned script. Every
        // command that could reach Cargo or Git is a synthetic local shell
        // fixture, never an actual source repository or provider.
        let script = CandidateCheckProfile::RustChecks
            .bootstrap()
            .replace("/run/mipsorcu/start-gate", "./gate")
            .replace("/usr/local/cargo/bin/cargo", "/bin/sh ./fake-cargo")
            .replace("git --no-lazy-fetch", "/bin/sh ./fake-git --no-lazy-fetch")
            .replace("rustup component", "/bin/sh ./fake-rustup component")
            .replace("rustup which", "/bin/sh ./fake-rustup which")
            .replace(
                "/usr/local/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustfmt",
                "./fake-rustfmt",
            )
            .replace("/tmp/mipsorcu-fmt", "./tmp/mipsorcu-fmt")
            .replace("/source/", "./source/")
            .replace("/tmp/cargo", "./tmp/cargo")
            .replace("/opt/mipsorcu/registry", "./absent-registry");
        let expected = [
            "fmt ./source/Cargo.toml",
            "fmt ./source/orchestrator/Cargo.toml",
            "clippy ./source/Cargo.toml",
            "clippy ./source/orchestrator/Cargo.toml",
            "test ./source/Cargo.toml",
            "test ./source/orchestrator/Cargo.toml",
        ];
        // A successful run, then each stage's nonzero and direct signal
        // failure. Separate controls below model swallowed child failures.
        let mut cases = Vec::new();
        for failed in 0..=expected.len() {
            for signal in [false, true] {
                let code = if failed == 0 {
                    0
                } else if failed <= 2 && signal {
                    125
                } else {
                    101
                };
                cases.push((
                    failed,
                    signal,
                    "normal",
                    code,
                    if failed == 0 { expected.len() } else { failed },
                ));
            }
        }
        for (scenario, code, calls) in [
            ("missing-first", 125, 1),
            ("missing-second", 125, 1),
            ("extra-plan", 125, 1),
            ("extra-completion", 125, 1),
            ("child-signal", 125, 1),
            ("child-unknown", 125, 1),
            ("failure-then-signal", 125, 1),
            ("false-success", 125, 1),
            ("false-failure", 125, 1),
            ("no-plan", 125, 1),
            ("output-injection", 0, 6),
            ("missing-config-second", 125, 1),
            ("nonempty-config-second", 125, 1),
            ("symlink-config-second", 125, 1),
        ] {
            cases.push((0, false, scenario, code, calls));
        }
        for (failed, signal, scenario, code, count) in cases {
            let root =
                std::env::temp_dir().join(format!("mipsorcu-validation-order-{}", Uuid::new_v4()));
            fs::create_dir(&root).unwrap();
            let _root = TempDirectory(root.clone());
            fs::create_dir_all(root.join("source/orchestrator")).unwrap();
            fs::create_dir(root.join("tmp")).unwrap();
            for name in [
                "source/Cargo.toml",
                "source/Cargo.lock",
                "source/orchestrator/Cargo.toml",
                "source/orchestrator/Cargo.lock",
                "calls",
            ] {
                fs::write(root.join(name), b"").unwrap();
            }
            fs::write(root.join("gate"), b"1").unwrap();
            fs::write(root.join("fake-git"), b"exit 0\n").unwrap();
            fs::write(
                    root.join("fake-rustup"),
                    b"case \"$1\" in\ncomponent) printf 'rustfmt-fixture\\nclippy-fixture\\n' ;;\nwhich) printf './fake-rustfmt\\n' ;;\n*) exit 125 ;;\nesac\n",
                )
                .unwrap();
            fs::write(
                root.join("fake-rustfmt"),
                br#"#!/bin/sh
if [ "$(wc -l < calls)" = 1 ]; then
    case "$FMT_CASE:$2" in
        child-signal:2024|failure-then-signal:2024) kill -TERM "$$" ;;
        child-unknown:2024) exit 2 ;;
        failure-then-signal:2021|false-success:2021) exit 1 ;;
        output-injection:*) printf 'rustfmt --edition 2015 forged output\n' ;;
    esac
fi
[ "$(wc -l < calls)" != "$FAIL_STEP" ] || exit 1
exit 0
"#,
            )
            .unwrap();
            fs::set_permissions(root.join("fake-rustfmt"), fs::Permissions::from_mode(0o700))
                .unwrap();
            fs::write(
                root.join("fake-cargo"),
                br#"stage=$2
shift 2
manifest=
config=
verbose=0
check=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --manifest-path) manifest=$2; shift ;;
        --config-path) config=$2; shift ;;
        --verbose) verbose=1 ;;
        --check) check=1 ;;
    esac
    shift
done
printf '%s %s
' "$stage" "$manifest" >> calls
step=$(wc -l < calls)
if [ "$stage" = fmt ]; then
    [ "$config" = ./tmp/mipsorcu-fmt/rustfmt.toml ] && [ -f "$config" ] && \
        [ ! -L "$config" ] && [ ! -s "$config" ] && \
        [ "$verbose" = 1 ] && [ "$check" = 1 ] || exit 125
    if [ "$step" = "$FAIL_STEP" ] && [ "$FAIL_SIGNAL" = 1 ]; then
        kill -TERM "$$"
    fi
    scenario=normal
    [ "$step" != 1 ] || scenario=$FMT_CASE
    status=0
    for edition in 2021 2024; do
        if [ "$scenario" != no-plan ]; then
            printf 'rustfmt --edition %s --check %s\n' "$edition" "$manifest"
        fi
        case "$scenario:$edition" in
            missing-first:2021|missing-second:2024) continue ;;
            extra-plan:2021) printf 'rustfmt --edition 2015 forged plan\n' ;;
        esac
        child=0
        "$RUSTFMT" --edition "$edition" --check "$manifest" --config-path "$config" || child=$?
        # Simulate pinned cargo-fmt's first ordinary nonzero status, ignoring
        # signalled children as well as a missing completion in controls.
        if [ "$status" = 0 ] && [ "$child" -lt 128 ]; then status=$child; fi
        if [ "$scenario:$edition" = extra-completion:2021 ]; then
            "$RUSTFMT" --edition "$edition" --check "$manifest" --config-path "$config" || exit 125
        fi
    done
    case "$scenario" in
        false-success) exit 0 ;;
        false-failure) exit 1 ;;
        missing-config-second) rm -- "$config" || exit 125 ;;
        nonempty-config-second) printf 'disable_all_formatting = true\n' > "$config" || exit 125 ;;
        symlink-config-second) mv -- "$config" "$config.saved" && ln -s rustfmt.toml.saved "$config" || exit 125 ;;
    esac
    exit "$status"
fi
if [ "$step" = "$FAIL_STEP" ]; then
    if [ "$FAIL_SIGNAL" = 1 ]; then
        kill -TERM "$$"
    fi
    exit 7
fi
exit 0
"#,
            )
            .unwrap();
            let status = std::process::Command::new("/bin/sh")
                .args(["-ec", &script])
                .current_dir(&root)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("FAIL_STEP", failed.to_string())
                .env("FAIL_SIGNAL", if signal { "1" } else { "0" })
                .env("FMT_CASE", scenario)
                .status()
                .unwrap();
            assert_eq!(
                status.code(),
                Some(code),
                "{scenario} step {failed} signal {signal}"
            );
            let calls = fs::read_to_string(root.join("calls")).unwrap();
            assert_eq!(
                calls.lines().collect::<Vec<_>>(),
                expected[..count],
                "{scenario}"
            );
        }
    }

    use crate::{
        agent::{
            AgentRequest, AgentRole, AgentSettings, AgentStage, Cancellation, Outcome, Provider,
        },
        docker_preflight::{
            DockerContainerStatus, INTENT_ATTEMPT_LABEL, INTENT_FENCING_LABEL,
            INTENT_OPERATION_LABEL, INTENT_TASK_LABEL,
        },
        domain::{ObservedFacts, State, TaskRecord, TrustedPolicy},
        engine::{EngineError, ExecutionBudget, Stage, StageFailure, StepResult, operation_key},
        mock::{MockScenario, PostgresMockConfig, PostgresMockRuntime},
        postgres::{
            LocalCandidateHint, NewTask, OperationStatus, PendingWorkerOperation, RecoveryVerifier,
            StoreError, TaskStore,
        },
        source_snapshot::synthetic_snapshot,
        supervisor_lock::{
            SupervisorBinding, SupervisorContainerBinding, SupervisorIntent, SupervisorLockError,
            acquire,
        },
    };

    use super::{
        CODEX_IMPLEMENT_ARTIFACT_PROBE, CODEX_IMPLEMENT_PROBE_CONTENT, CODEX_IMPLEMENT_PROBE_FILE,
        CandidateCompileStatus, CreateReconciliation, GATE_FILE_PREFIX, InspectHostConfig,
        InspectState, MockContainerConfig, RootlessMockWorker, SupervisorError,
        WorkerAuthorization, compile_status, cpu_quota_micros, create_gate, docker_cpu_quota,
        environment_matches, expected_gate_path, expected_mock_env, offline_dispatch_spec,
        recover_expired_mock_operation, remove_offline_implementation_fixture, validate_cpu_limits,
    };

    #[test]
    fn candidate_validation_reuses_exact_held_scope_not_a_second_lock() {
        let root = std::env::temp_dir().join(format!("mipsorcu-shared-scope-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let _root = TempDirectory(root.clone());
        let state = root.join("state");
        let other = root.join("other");
        for directory in [&state, &other] {
            fs::create_dir(directory).unwrap();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let lock = Arc::new(acquire(&state).unwrap());
        assert!(matches!(
            acquire(&state),
            Err(SupervisorLockError::AlreadyHeld)
        ));
        let shared = super::candidate_scope_lock(&state, Some(Arc::clone(&lock))).unwrap();
        assert!(Arc::ptr_eq(&shared, &lock));
        assert!(super::candidate_scope_lock(&other, Some(lock)).is_err());
    }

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
    fn offline_implementation_cleanup_removes_only_the_verified_fixture_file() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("mipsorcu-cleanup-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let _root = TempDirectory(root.clone());
        fs::write(root.join("tracked-source.rs"), b"baseline\n").unwrap();
        fs::write(
            root.join(CODEX_IMPLEMENT_PROBE_FILE),
            CODEX_IMPLEMENT_PROBE_CONTENT,
        )
        .unwrap();
        fs::write(root.join("unexpected.txt"), b"preserve\n").unwrap();

        remove_offline_implementation_fixture(&root).unwrap();

        assert!(!root.join(CODEX_IMPLEMENT_PROBE_FILE).exists());
        assert_eq!(
            fs::read(root.join("tracked-source.rs")).unwrap(),
            b"baseline\n"
        );
        assert_eq!(
            fs::read(root.join("unexpected.txt")).unwrap(),
            b"preserve\n"
        );
    }

    #[test]
    fn offline_codex_implement_dispatch_binds_state_attempt_and_base_revision() {
        let operation_id = Uuid::new_v4();
        let operation = PendingWorkerOperation {
            operation_id,
            stage: Stage::Implement,
            request_hash: [7; 32],
            task_state: State::Implementing,
            attempt: 1,
            issue_number: 7,
            base_sha: "a".repeat(40),
            head_sha: None,
        };
        let request = AgentRequest {
            task_id: Uuid::new_v4(),
            operation_id,
            attempt: 1,
            stage: AgentStage::Implement,
            role: AgentRole::Implementer,
        };

        let (spec, source) =
            offline_dispatch_spec(&operation, request, request.task_id, Provider::Codex).unwrap();
        assert_eq!(spec.mode, CODEX_IMPLEMENT_ARTIFACT_PROBE.mode);
        assert!(spec.capture_implementation);
        assert_eq!(source, operation.base_sha);

        let mut wrong_request = request;
        wrong_request.attempt += 1;
        assert_eq!(
            offline_dispatch_spec(&operation, wrong_request, request.task_id, Provider::Codex,)
                .err(),
            Some(SupervisorError::InvalidConfiguration)
        );
        assert_eq!(
            offline_dispatch_spec(&operation, request, request.task_id, Provider::Claude).err(),
            Some(SupervisorError::InvalidConfiguration)
        );
    }

    #[test]
    fn offline_codex_repair_dispatch_requires_pinned_head_and_exact_implement_request() {
        let operation_id = Uuid::new_v4();
        let operation = PendingWorkerOperation {
            operation_id,
            stage: Stage::Implement,
            request_hash: [8; 32],
            task_state: State::Repairing,
            attempt: 2,
            issue_number: 9,
            base_sha: "a".repeat(40),
            head_sha: Some("b".repeat(40)),
        };
        let request = AgentRequest {
            task_id: Uuid::new_v4(),
            operation_id,
            attempt: 2,
            stage: AgentStage::Implement,
            role: AgentRole::Implementer,
        };

        let (spec, source) =
            offline_dispatch_spec(&operation, request, request.task_id, Provider::Codex).unwrap();
        assert_eq!(spec.mode, CODEX_IMPLEMENT_ARTIFACT_PROBE.mode);
        assert!(spec.capture_implementation);
        assert_eq!(source, operation.head_sha.as_deref().unwrap());

        let mut wrong_request = request;
        wrong_request.role = AgentRole::Reviewer;
        assert_eq!(
            offline_dispatch_spec(&operation, wrong_request, request.task_id, Provider::Codex)
                .err(),
            Some(SupervisorError::InvalidConfiguration)
        );
        let mut missing_head = operation;
        missing_head.head_sha = None;
        assert_eq!(
            offline_dispatch_spec(&missing_head, request, request.task_id, Provider::Codex).err(),
            Some(SupervisorError::InvalidConfiguration)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn materializes_parent_and_candidate_snapshots_in_distinct_private_parents() {
        use std::os::unix::fs::PermissionsExt;

        let root =
            std::env::temp_dir().join(format!("mipsorcu-candidate-snapshots-{}", Uuid::new_v4()));
        fs::create_dir(&root).expect("create temporary snapshot root");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .expect("make temporary snapshot root private");
        let _root = TempDirectory(root.clone());
        let parent_directory = root.join("parent");
        let candidate_directory = root.join("candidate");
        for directory in [&parent_directory, &candidate_directory] {
            fs::create_dir(directory).expect("create trusted snapshot parent");
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .expect("make trusted snapshot parent private");
        }

        let task_id = Uuid::new_v4();
        let parent_sha = "a".repeat(40);
        let candidate_sha = "b".repeat(40);
        let create_synthetic = |directory: &Path, task_id: Uuid, commit_sha: &str| {
            let snapshot_path = directory.join(task_id.to_string());
            fs::create_dir(&snapshot_path).expect("create synthetic snapshot root");
            fs::set_permissions(&snapshot_path, fs::Permissions::from_mode(0o700))
                .expect("make synthetic snapshot root private");
            crate::source_snapshot::synthetic_snapshot(snapshot_path, task_id, commit_sha)
                .map_err(|_| SupervisorError::UnsafeWorkspace)
        };

        let (parent, candidate) = super::materialize_candidate_snapshots(
            &parent_directory,
            &candidate_directory,
            task_id,
            &parent_sha,
            &candidate_sha,
            create_synthetic,
        )
        .expect("both snapshots materialize for the same task id");
        assert_eq!(parent.task_id(), task_id);
        assert_eq!(candidate.task_id(), task_id);
        assert_eq!(parent.commit_sha(), parent_sha);
        assert_eq!(candidate.commit_sha(), candidate_sha);
        assert_ne!(parent.path(), candidate.path());

        assert_eq!(
            super::materialize_candidate_snapshots(
                &parent_directory,
                &parent_directory,
                task_id,
                &parent_sha,
                &candidate_sha,
                create_synthetic,
            )
            .err(),
            Some(SupervisorError::UnsafeWorkspace),
            "a shared snapshot parent must be rejected before materialization"
        );

        super::cleanup_compile_snapshot(parent).expect("clean parent snapshot");
        super::cleanup_compile_snapshot(candidate).expect("clean candidate snapshot");

        assert_eq!(
            super::materialize_candidate_snapshots(
                &parent_directory,
                &candidate_directory,
                task_id,
                &parent_sha,
                &candidate_sha,
                |directory, task_id, sha| {
                    if sha == candidate_sha {
                        return Err(SupervisorError::UnsafeWorkspace);
                    }
                    create_synthetic(directory, task_id, sha)
                },
            )
            .err(),
            Some(SupervisorError::UnsafeWorkspace)
        );
        assert!(!parent_directory.join(task_id.to_string()).exists());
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
                        Err(std::io::Error::other("injected file sync failure"))
                    } else {
                        file.sync_all()
                    }
                },
                |directory| {
                    if fail_file_sync {
                        directory.sync_all()
                    } else {
                        Err(std::io::Error::other("injected directory sync failure"))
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
        workspace_test_worker_at_commit(
            source_task,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
    }

    pub(super) fn workspace_test_worker_at_commit(
        source_task: Uuid,
        commit_sha: &str,
    ) -> (TempDirectory, RootlessMockWorker, UnixListener) {
        let (root, worker, listener) = workspace_test_fixture(source_task, commit_sha, true);
        (root, worker, listener.expect("fake Docker listener"))
    }

    // Pure staging/inspect unit tests never dispatch; they do not need a
    // listening socket. Keep all prior transport tests on the real fake socket.
    fn workspace_test_without_daemon(source_task: Uuid) -> (TempDirectory, RootlessMockWorker) {
        let (root, worker, listener) = workspace_test_fixture(
            source_task,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            false,
        );
        assert!(listener.is_none());
        (root, worker)
    }

    fn workspace_test_fixture(
        source_task: Uuid,
        commit_sha: &str,
        bind_socket: bool,
    ) -> (TempDirectory, RootlessMockWorker, Option<UnixListener>) {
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
            synthetic_snapshot(source_path, source_task, commit_sha)
                .expect("create synthetic snapshot"),
        );
        let daemon_socket = root.join("docker.sock");
        let listener = if bind_socket {
            let listener = UnixListener::bind(&daemon_socket).expect("bind fake Docker socket");
            fs::set_permissions(&daemon_socket, fs::Permissions::from_mode(0o600))
                .expect("restrict fake Docker socket permissions");
            listener
                .set_nonblocking(true)
                .expect("make fake listener nonblocking");
            Some(listener)
        } else {
            None
        };
        let lock = Arc::new(acquire(&state).expect("acquire private test lock"));
        let client = Client::builder()
            .unix_socket(daemon_socket.as_path())
            .no_proxy()
            .build()
            .expect("build fake Docker client");
        let worker = RootlessMockWorker {
            authorization: WorkerAuthorization::Synthetic,
            candidate_profile: super::CandidateCheckProfile::Compile,
            offline_probe: None,
            gateway_socket: None,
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

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn docker_create_limits_bind_sources_and_workspace_writes_to_implement() {
        let task_id = Uuid::new_v4();
        let (_root, worker, listener) = workspace_test_worker(task_id);
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let gate = super::create_gate(&worker.config.state_directory, intent.operation_id).unwrap();
        let labels = crate::docker_preflight::docker_intent_labels(&intent).unwrap();
        let id = "a".repeat(64);
        let response = json!({"Id": id}).to_string();
        let server = thread::spawn(move || {
            (0..4)
                .map(|_| {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(error)
                                if error.kind() == std::io::ErrorKind::WouldBlock
                                    && Instant::now() < deadline =>
                            {
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(error) => panic!("failed to accept Docker create request: {error}"),
                        }
                    };
                    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let (method, path, body) = read_http_request_body(stream.try_clone().unwrap());
                    assert_eq!((method.as_str(), path.as_str()), ("POST", "/containers/create"));
                    write!(
                        stream,
                        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",
                        response.len()
                    )
                    .unwrap();
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap()
                })
                .collect::<Vec<_>>()
        });

        for stage in [
            AgentStage::Plan,
            AgentStage::Implement,
            AgentStage::Review,
            AgentStage::Validate,
        ] {
            let created = worker
                .create_container(
                    intent,
                    stage,
                    &labels,
                    gate.path(),
                    &worker.config.workspace,
                )
                .await
                .unwrap();
            assert_eq!(created, id);
        }

        let requests = server.join().unwrap();
        for (request, workspace_read_only) in
            requests
                .iter()
                .zip([Some(true), Some(false), Some(true), None])
        {
            let bind = |source: &Path, target, read_only| {
                json!({
                    "Type": "bind",
                    "Source": source,
                    "Target": target,
                    "ReadOnly": read_only,
                    "BindOptions": {
                        "Propagation": "rprivate",
                        "NonRecursive": true,
                        "CreateMountpoint": false
                    }
                })
            };
            let mut expected = vec![
                bind(worker.config.source.path(), "/source", true),
                bind(gate.path(), "/run/mipsorcu/start-gate", true),
            ];
            if let Some(read_only) = workspace_read_only {
                expected.push(bind(&worker.config.workspace, "/workspace", read_only));
            }
            assert!(request["HostConfig"].get("Binds").is_none());
            assert_eq!(request["HostConfig"]["Mounts"], json!(expected));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn docker_inspect_rejects_recursive_or_writable_plan_binds_before_start() {
        let task_id = Uuid::new_v4();
        let (_root, worker, _listener) = workspace_test_worker(task_id);
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let gate = super::create_gate(&worker.config.state_directory, intent.operation_id).unwrap();
        let labels = crate::docker_preflight::docker_intent_labels(&intent).unwrap();
        let id = "b".repeat(64);
        let inspect = full_inspect(
            &id,
            &labels,
            worker.config.source.path(),
            &worker.config.workspace,
            gate.path(),
        );
        let validate = |inspect| {
            super::validate_inspect(
                &serde_json::from_value(inspect).unwrap(),
                &id,
                &labels,
                &worker,
                intent,
                AgentStage::Plan,
                &worker.config.workspace,
            )
        };
        assert_eq!(validate(inspect.clone()), Ok(()));
        for (pointer, value) in [
            (
                "/HostConfig/Mounts/0/BindOptions/NonRecursive",
                json!(false),
            ),
            ("/HostConfig/Mounts/1/ReadOnly", json!(false)),
            ("/Mounts/1/RW", json!(true)),
            ("/Mounts/2/Propagation", json!("rshared")),
            ("/HostConfig/Binds", json!(["/ignored:/also-ignored:ro"])),
        ] {
            let mut changed = inspect.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_eq!(
                validate(changed),
                Err(SupervisorError::ContainerMismatch),
                "{pointer}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn offline_codex_plan_binds_the_invocation_to_both_outputs_and_private_config() {
        let task_id = Uuid::new_v4();
        let (_root, mut worker, _listener) = workspace_test_worker(task_id);
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            role: crate::agent::AgentRole::Implementer,
            stage: AgentStage::Plan,
        };
        let spec = super::CODEX_PLAN_PROBE;
        let command = spec.protocol.prepare(request, "fixture").unwrap();
        let invocation = command.codex_invocation_id().unwrap();
        let probe = Arc::new(super::OfflineProbe::new(spec, command));
        worker.offline_probe = Some(Arc::clone(&probe));
        let gate = super::create_gate(&worker.config.state_directory, intent.operation_id).unwrap();
        let labels = crate::docker_preflight::docker_intent_labels(&intent).unwrap();
        let id = "c".repeat(64);
        let mut inspect = full_inspect(
            &id,
            &labels,
            worker.config.source.path(),
            &worker.config.workspace,
            gate.path(),
        );
        inspect["Config"]["Entrypoint"] = json!(super::OFFLINE_PROBE_ENTRYPOINT);
        inspect["Config"]["Env"] = json!(["PATH=/usr/local/bin:/usr/bin:/bin"]);
        inspect["Config"]["WorkingDir"] = json!("/source");
        inspect["Config"]["Cmd"] = json!(["offline-codex-plan-worker", invocation]);
        inspect["HostConfig"]["Tmpfs"] =
            json!({"/run/mipsorcu/codex": "rw,noexec,nosuid,nodev,size=8m,mode=0700"});
        let validate = |inspect| {
            super::validate_inspect(
                &serde_json::from_value(inspect).unwrap(),
                &id,
                &labels,
                &worker,
                intent,
                AgentStage::Plan,
                &worker.config.workspace,
            )
        };
        assert_eq!(validate(inspect.clone()), Ok(()));
        let mut networked = inspect.clone();
        networked["HostConfig"]["NetworkMode"] = json!("bridge");
        assert_eq!(validate(networked), Err(SupervisorError::ContainerMismatch));
        inspect["Config"]["Cmd"] = json!(["offline-codex-plan-worker", Uuid::new_v4()]);
        assert_eq!(validate(inspect), Err(SupervisorError::ContainerMismatch));

        let body = |invocation| {
            json!({
            "task_id": task_id, "operation_id": intent.operation_id, "invocation_id": invocation,
            "outcome": "completed", "plan": {"requirements": ["fixture requirement"], "steps": ["fixture step"]}
        }).to_string()
        };
        let stream = [
            json!({"type":"thread.started", "thread_id": Uuid::new_v4()}),
            json!({"type":"turn.started"}),
            json!({"type":"item.completed", "item":{"type":"agent_message", "text":body(invocation)}}),
            json!({"type":"turn.completed", "usage":{"input_tokens":2, "output_tokens":1}}),
        ].map(|event| event.to_string()).join("\n");
        let frame = |final_message: &str| {
            let mut bytes = b"MIPCOD01".to_vec();
            bytes.extend(u32::try_from(stream.len()).unwrap().to_be_bytes());
            bytes.extend(u32::try_from(final_message.len()).unwrap().to_be_bytes());
            bytes.extend(stream.as_bytes());
            bytes.extend(final_message.as_bytes());
            bytes
        };
        assert!(matches!(
            super::validate_offline_probe(
                &probe,
                &frame(&body(invocation)),
                &worker.config.workspace
            ),
            Ok(super::WorkerOutput::OfflineProviderProbe(_))
        ));
        assert!(matches!(
            super::validate_offline_probe(
                &probe,
                &frame(&body(Uuid::new_v4())),
                &worker.config.workspace
            ),
            Err(SupervisorError::OutputInvalid)
        ));
        let mut bound = super::OfflineProbe {
            spec,
            command: Arc::clone(&probe.command),
            dispatch: Some(super::OfflineProviderDispatch {
                operation: super::PendingWorkerOperation {
                    operation_id: intent.operation_id,
                    stage: Stage::Plan,
                    request_hash: [0x5a; 32],
                    task_state: State::Planning,
                    attempt: intent.attempt,
                    issue_number: 1,
                    base_sha: worker.config.source.commit_sha().to_owned(),
                    head_sha: None,
                },
                model_token_limit: 2,
            }),
            live: None,
            patch_job: None,
            inference_job: None,
            read_job: None,
        };
        let output = frame(&body(invocation));
        assert_eq!(
            super::verify_offline_probe_protocol(&bound, &output),
            Err(SupervisorError::OutputInvalid)
        );
        bound.dispatch.as_mut().unwrap().model_token_limit = 3;
        assert_eq!(
            super::verify_offline_probe_protocol(&bound, &output),
            Ok(super::OfflineProbeMetadata {
                provider: Provider::Codex,
                outcome: Outcome::Completed,
                tokens: 3,
                fixture_artifact_verified: false,
            })
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_codex_implement_requires_a_clean_bound_workspace_and_exact_output() {
        let task_id = Uuid::new_v4();
        let (root, worker, _listener) = workspace_test_worker(task_id);
        let shared_parent = root.0.join("shared-probe");
        let dedicated_parent = root.0.join("probe-parent");
        let dedicated_workspace = dedicated_parent.join("workspace");
        for path in [&shared_parent, &dedicated_parent, &dedicated_workspace] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(matches!(
            worker
                .offline_implement_worker(&worker.config.workspace)
                .await,
            Err(SupervisorError::UnsafeWorkspace)
        ));
        assert!(matches!(
            worker.offline_implement_worker(&shared_parent).await,
            Err(SupervisorError::UnsafeWorkspace)
        ));
        let mut worker = worker
            .offline_implement_worker(&dedicated_workspace)
            .await
            .unwrap();
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            role: crate::agent::AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let spec = super::CODEX_IMPLEMENT_PROBE;
        let command = spec.protocol.prepare(request, "fixture").unwrap();
        let invocation = command.codex_invocation_id().unwrap();
        let probe = Arc::new(super::OfflineProbe::new(spec, command));
        worker.offline_probe = Some(Arc::clone(&probe));
        let workspace = worker.bind_workspace(task_id).await.unwrap();
        assert_eq!(worker.verify_workspace(&workspace, false).await, Ok(()));
        let gate = super::create_gate(&worker.config.state_directory, intent.operation_id).unwrap();
        let labels = crate::docker_preflight::docker_intent_labels(&intent).unwrap();
        let id = "a".repeat(64);
        let mut inspect = full_inspect(
            &id,
            &labels,
            worker.config.source.path(),
            workspace.path(),
            gate.path(),
        );
        inspect["Config"]["Entrypoint"] = json!(super::OFFLINE_PROBE_ENTRYPOINT);
        inspect["Config"]["Env"] = json!(["PATH=/usr/local/bin:/usr/bin:/bin"]);
        inspect["Config"]["WorkingDir"] = json!("/workspace");
        inspect["Config"]["Cmd"] = json!(["offline-codex-implement-worker", invocation]);
        inspect["HostConfig"]["Tmpfs"] =
            json!({"/run/mipsorcu/codex": "rw,noexec,nosuid,nodev,size=8m,mode=0700"});
        let validate = |inspect| {
            super::validate_inspect(
                &serde_json::from_value(inspect).unwrap(),
                &id,
                &labels,
                &worker,
                intent,
                AgentStage::Implement,
                workspace.path(),
            )
        };
        assert_eq!(
            validate(inspect.clone()),
            Err(SupervisorError::ContainerMismatch)
        );
        inspect["Mounts"][1]["RW"] = json!(true);
        inspect["HostConfig"]["Mounts"][1]["ReadOnly"] = json!(false);
        assert_eq!(validate(inspect.clone()), Ok(()));
        inspect["Mounts"][0]["RW"] = json!(true);
        assert_eq!(validate(inspect), Err(SupervisorError::ContainerMismatch));

        let frame = offline_codex_implementation_frame(intent, invocation);
        let accepted = || {
            matches!(
                super::validate_offline_probe(&probe, &frame, workspace.path()),
                Ok(super::WorkerOutput::OfflineProviderProbe(_))
            )
        };
        let path = workspace.path().join("mipsorcu-implement-probe.txt");
        assert!(!accepted());
        fs::write(&path, b"mipsorcu offline implement fixture\n").unwrap();
        assert!(worker.verify_workspace(&workspace, false).await.is_err());
        assert!(accepted());
        assert_eq!(worker.verify_workspace(&workspace, false).await, Ok(()));
        fs::write(&path, b"mipsorcu offline implement fixture\n").unwrap();
        fs::write(workspace.path().join("unexpected.txt"), b"extra").unwrap();
        assert!(!accepted());
        assert!(path.is_file());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_codex_implementation_stages_only_the_expected_change() {
        let task_id = Uuid::new_v4();
        let (root, worker, _listener) = workspace_test_worker(task_id);
        let workspace_parent = root.0.join("artifact-probe");
        let probe_workspace = workspace_parent.join("workspace");
        for path in [&workspace_parent, &probe_workspace] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut worker = worker
            .offline_implement_worker(&probe_workspace)
            .await
            .unwrap();
        let baseline = worker.config.source.path().join("baseline");
        fs::write(&baseline, b"pinned source").unwrap();
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            role: crate::agent::AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let spec = super::CODEX_IMPLEMENT_ARTIFACT_PROBE;
        let command = spec.protocol.prepare(request, spec.prompt).unwrap();
        let frame =
            offline_codex_implementation_frame(intent, command.codex_invocation_id().unwrap());
        let probe = Arc::new(super::OfflineProbe::new(spec, command));
        worker.offline_probe = Some(Arc::clone(&probe));
        let workspace = worker.bind_workspace(task_id).await.unwrap();
        worker.verify_workspace(&workspace, true).await.unwrap();
        worker.verify_workspace(&workspace, false).await.unwrap();
        let workspace_file = workspace.path().join("baseline");
        assert_eq!(fs::read(&workspace_file).unwrap(), b"pinned source");
        assert!(worker.verify_workspace(&workspace, true).await.is_err());

        let staging = &worker.config.state_directory;
        let source = &worker.config.source;
        let collect = |bytes: &[u8]| {
            super::collect_offline_implementation(
                &probe,
                bytes,
                source,
                intent.operation_id,
                staging,
                workspace.path(),
            )
        };
        let verify_absent = || {
            assert!(matches!(
                super::reopen_artifacts(source, task_id, intent.operation_id, staging),
                Err(crate::artifact_receiver::ArtifactError::Incomplete),
            ))
        };
        let marker = workspace.path().join(super::CODEX_IMPLEMENT_PROBE_FILE);
        fs::write(&marker, super::CODEX_IMPLEMENT_PROBE_CONTENT).unwrap();
        assert!(matches!(
            collect(b"bad worker output"),
            Err(SupervisorError::OutputInvalid)
        ));
        verify_absent();
        fs::write(&workspace_file, b"unexpected edit").unwrap();
        assert!(matches!(
            collect(&frame),
            Err(SupervisorError::OutputInvalid)
        ));
        verify_absent();
        assert_eq!(fs::read(&baseline).unwrap(), b"pinned source");
        fs::write(&workspace_file, b"pinned source").unwrap();

        let (staged, observed) = collect(&frame).unwrap();
        assert_eq!(observed.tokens, 3);
        assert!(observed.fixture_artifact_verified);
        assert_eq!(
            staged.manifest().operation_id,
            intent.operation_id.to_string()
        );
        assert_eq!(staged.manifest().base_commit, source.commit_sha());
        drop(staged);
        let reopened =
            super::reopen_artifacts(source, task_id, intent.operation_id, staging).unwrap();
        assert_eq!(reopened.read_file("baseline").unwrap(), b"pinned source");
        assert_eq!(
            reopened
                .read_file(super::CODEX_IMPLEMENT_PROBE_FILE)
                .unwrap(),
            super::CODEX_IMPLEMENT_PROBE_CONTENT
        );
        reopened.cleanup().unwrap();
        verify_absent();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn offline_probe_metadata_is_bounded_synthetic_and_not_artifact_proof() {
        let intent = SupervisorIntent {
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
            attempt: 1,
            fencing_token: 7,
        };
        let request = AgentRequest {
            task_id: intent.task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            stage: AgentStage::Implement,
            role: AgentRole::Implementer,
        };
        let spec = super::CODEX_IMPLEMENT_ARTIFACT_PROBE;
        let command = spec
            .protocol
            .prepare(request, "synthetic fixture only")
            .unwrap();
        let invocation = command.codex_invocation_id().unwrap();
        let frame = offline_codex_implementation_frame(intent, invocation);
        let mut probe = super::OfflineProbe::new(spec, command);
        probe.dispatch = Some(super::OfflineProviderDispatch {
            operation: crate::postgres::PendingWorkerOperation {
                operation_id: intent.operation_id,
                stage: Stage::Implement,
                request_hash: [1; 32],
                task_state: State::Implementing,
                attempt: intent.attempt,
                issue_number: 1,
                base_sha: "a".repeat(40),
                head_sha: None,
            },
            model_token_limit: 3,
        });
        assert_eq!(
            super::verify_offline_probe_protocol(&probe, &frame),
            Ok(super::OfflineProbeMetadata {
                provider: Provider::Codex,
                outcome: Outcome::Completed,
                tokens: 3,
                fixture_artifact_verified: false,
            })
        );
        let wrong_frame = offline_codex_implementation_frame(intent, Uuid::new_v4());
        assert_eq!(
            super::verify_offline_probe_protocol(&probe, &wrong_frame),
            Err(SupervisorError::OutputInvalid)
        );
        probe.dispatch.as_mut().unwrap().model_token_limit = 2;
        assert_eq!(
            super::verify_offline_probe_protocol(&probe, &frame),
            Err(SupervisorError::OutputInvalid)
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_output_is_kept_after_stop_and_implement_stages_the_real_change() {
        let task_id = Uuid::new_v4();
        let (root, worker) = workspace_test_without_daemon(task_id);
        let workspace_parent = root.0.join("live-implement");
        let live_workspace = workspace_parent.join("workspace");
        for path in [&workspace_parent, &live_workspace] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut worker = worker
            .offline_implement_worker(&live_workspace)
            .await
            .unwrap();
        fs::write(
            worker.config.source.path().join("baseline"),
            b"pinned source",
        )
        .unwrap();
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            role: crate::agent::AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let spec = super::CODEX_IMPLEMENT_ARTIFACT_PROBE;
        let command = spec.protocol.prepare(request, "fixture task").unwrap();
        let frame =
            offline_codex_implementation_frame(intent, command.codex_invocation_id().unwrap());
        let mut probe = super::OfflineProbe::new(spec, command);
        probe.live =
            Some(super::LiveProviderRoute::new(Provider::Codex, "mipsorcu-codex-egress").unwrap());
        let probe = Arc::new(probe);
        worker.offline_probe = Some(Arc::clone(&probe));
        let workspace = worker.bind_workspace(task_id).await.unwrap();
        worker.verify_workspace(&workspace, true).await.unwrap();
        let staging = &worker.config.state_directory;
        let source = &worker.config.source;
        let collect = |bytes: &[u8]| {
            super::collect_live_output(
                &probe,
                bytes.to_vec(),
                source,
                intent.operation_id,
                staging,
                workspace.path(),
            )
        };
        assert!(matches!(
            collect(b"bad worker output"),
            Err(SupervisorError::OutputInvalid)
        ));
        // A completed run with no tree change cannot become a candidate.
        assert!(matches!(
            collect(&frame),
            Err(SupervisorError::OutputInvalid)
        ));

        fs::write(workspace.path().join("baseline"), b"live edit\n").unwrap();
        fs::write(workspace.path().join("added.txt"), b"new file\n").unwrap();
        let output = collect(&frame).unwrap();
        let decoded = crate::codex_plan_worker::decode_output(&frame).unwrap();
        assert_eq!(output.stdout, decoded.stdout);
        assert_eq!(output.final_message.as_deref(), decoded.final_message);
        let staged = output.staged.unwrap();
        let changed: BTreeMap<_, _> = staged
            .manifest()
            .entries
            .iter()
            .filter(|entry| entry.change != crate::artifact_receiver::ArtifactChange::Unchanged)
            .map(|entry| (entry.path.as_str(), entry.change))
            .collect();
        assert_eq!(
            changed,
            BTreeMap::from([
                ("added.txt", crate::artifact_receiver::ArtifactChange::Added),
                (
                    "baseline",
                    crate::artifact_receiver::ArtifactChange::Modified
                ),
            ])
        );
        assert_eq!(staged.read_file("baseline").unwrap(), b"live edit\n");
        staged.cleanup().unwrap();

        let offline = Arc::new(super::OfflineProbe::new(
            spec,
            spec.protocol.prepare(request, "fixture task").unwrap(),
        ));
        assert!(matches!(
            super::collect_live_output(
                &offline,
                frame,
                source,
                intent.operation_id,
                staging,
                workspace.path(),
            ),
            Err(SupervisorError::InvalidConfiguration)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_review_inspection_requires_the_named_network_and_no_extra_mount() {
        let task_id = Uuid::new_v4();
        let (_root, mut worker) = workspace_test_without_daemon(task_id);
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            role: crate::agent::AgentRole::Reviewer,
            stage: AgentStage::Review,
        };
        let spec = super::CLAUDE_REVIEW_PROBE;
        let command = spec.protocol.prepare(request, "fixture").unwrap();
        let session_id = command.claude_session_id().unwrap().to_owned();
        let mut probe = super::OfflineProbe::new(spec, command);
        probe.live = Some(
            super::LiveProviderRoute::new(Provider::Claude, "mipsorcu-review-egress").unwrap(),
        );
        worker.offline_probe = Some(Arc::new(probe));
        let gate = super::create_gate(&worker.config.state_directory, intent.operation_id).unwrap();
        let labels = crate::docker_preflight::docker_intent_labels(&intent).unwrap();
        let id = "e".repeat(64);
        let mut inspect = full_inspect(
            &id,
            &labels,
            worker.config.source.path(),
            &worker.config.workspace,
            gate.path(),
        );
        inspect["Config"]["Entrypoint"] = json!(super::LIVE_PROVIDER_ENTRYPOINT);
        inspect["Config"]["Env"] = json!(["PATH=/usr/local/bin:/usr/bin:/bin"]);
        inspect["Config"]["WorkingDir"] = json!("/source");
        inspect["Config"]["Cmd"] = json!(["live-claude-review-worker", session_id]);
        inspect["HostConfig"]["NetworkMode"] = json!("mipsorcu-review-egress");
        inspect["HostConfig"]["Tmpfs"] =
            json!({"/run/mipsorcu/claude": super::LIVE_PROVIDER_TMPFS});
        let validate = |inspect| {
            super::validate_inspect(
                &serde_json::from_value(inspect).unwrap(),
                &id,
                &labels,
                &worker,
                intent,
                AgentStage::Review,
                &worker.config.workspace,
            )
        };
        assert_eq!(validate(inspect.clone()), Ok(()));
        let credential = root_credential_mount(worker.config.source.path());
        for (pointer, value) in [
            ("/HostConfig/NetworkMode", json!("none")),
            ("/HostConfig/NetworkMode", json!("bridge")),
            ("/HostConfig/NetworkMode", json!("host")),
            ("/HostConfig/NetworkMode", json!("other-egress")),
            ("/Config/Cmd/0", json!("offline-claude-review-worker")),
            ("/Config/Entrypoint/3", json!("offline-provider-probe")),
            (
                "/HostConfig/Tmpfs",
                json!({"/run/mipsorcu/claude": super::OFFLINE_PROBE_TMPFS}),
            ),
        ] {
            let mut changed = inspect.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert_eq!(
                validate(changed),
                Err(SupervisorError::ContainerMismatch),
                "{pointer}"
            );
        }
        // A credential mount is never part of a live worker.
        let mut mounted = inspect;
        mounted["HostConfig"]["Mounts"]
            .as_array_mut()
            .unwrap()
            .push(credential.0);
        mounted["Mounts"].as_array_mut().unwrap().push(credential.1);
        assert_eq!(validate(mounted), Err(SupervisorError::ContainerMismatch));
    }

    #[test]
    fn configured_gateway_route_without_live_socket_cannot_create_container_mounts() {
        let task_id = Uuid::new_v4();
        let (root, mut worker) = workspace_test_without_daemon(task_id);
        let profile = root.0.join("dedicated-profile");
        let gateway_parent = root.0.join("dedicated-gateway");
        for path in [&profile, &gateway_parent] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let policy = crate::inference_egress::ProviderEgressPolicy::new(
            Provider::Codex,
            &["chatgpt.com".to_owned()],
        )
        .unwrap();
        assert!(
            super::ToolFreeInferenceRoute::new_gateway(&profile, &profile, policy.clone()).is_err()
        );
        let route =
            super::ToolFreeInferenceRoute::new_gateway(&profile, &gateway_parent, policy).unwrap();
        assert_eq!(route.network(), "none");
        let request = AgentRequest {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            role: AgentRole::Implementer,
            stage: AgentStage::Plan,
        };
        let command = super::CODEX_PLAN_PROBE
            .protocol
            .prepare(request, "synthetic task")
            .unwrap();
        let input = command.tool_free_read_input("approved source").unwrap();
        let mut probe = super::OfflineProbe::new(super::CODEX_PLAN_PROBE, command);
        probe.read_job = Some(Arc::new(super::ToolFreeReadJob {
            input,
            request,
            route,
        }));
        worker.offline_probe = Some(Arc::new(probe));
        assert_eq!(worker.network_mode(), "none");
        assert_eq!(
            worker.worker_binds(
                &root.0.join("gate"),
                &worker.config.workspace,
                AgentStage::Plan
            ),
            Err(SupervisorError::CredentialBoundaryUnavailable)
        );
    }

    #[test]
    fn tool_free_plan_and_review_bind_only_gate_and_matching_profile() {
        let task_id = Uuid::new_v4();
        let (root, mut worker) = workspace_test_without_daemon(task_id);
        let profile = root.0.join("read-only-inference-profile");
        fs::create_dir(&profile).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        let gate = root.0.join("gate");
        for (spec, mode) in [
            (super::CODEX_PLAN_PROBE, "live-tool-free-codex-plan-worker"),
            (
                super::CLAUDE_REVIEW_PROBE,
                "live-tool-free-claude-review-worker",
            ),
        ] {
            let request = AgentRequest {
                task_id,
                operation_id: Uuid::new_v4(),
                attempt: 0,
                role: spec.role,
                stage: spec.stage,
            };
            let command = spec.protocol.prepare(request, "synthetic task").unwrap();
            let route = super::ToolFreeInferenceRoute::synthetic_fixture(
                spec.protocol.provider(),
                "qualified-read-fixture",
                &profile,
            )
            .unwrap();
            let input = command
                .tool_free_read_input("approved source only")
                .unwrap();
            assert!(
                input
                    .windows(b"approved source only".len())
                    .any(|value| value == b"approved source only")
            );
            assert!(
                command
                    .tool_free_read_input(&"a".repeat(64 * 1024))
                    .is_err()
            );
            let mut probe = super::OfflineProbe::new(spec, command);
            probe.read_job = Some(Arc::new(super::ToolFreeReadJob {
                request,
                input,
                route,
            }));
            worker.offline_probe = Some(Arc::new(probe));
            let mounts = worker
                .worker_binds(&gate, &worker.config.workspace, spec.stage)
                .unwrap();
            assert_eq!(
                mounts,
                vec![
                    (gate.as_path(), super::GATE_PATH, false),
                    (profile.as_path(), "/run/mipsorcu/inference-profile", true)
                ]
            );
            assert_eq!(worker.worker_directory(spec.stage), spec.runtime_directory);
            assert_eq!(worker.network_mode(), "qualified-read-fixture");
            let (_, args) = worker.worker_command(spec.stage).unwrap();
            assert_eq!(args[0], mode);
            assert!(worker.worker_command(AgentStage::Implement).is_err());
        }
    }

    #[test]
    fn tool_free_inference_binds_only_gate_and_isolated_profile() {
        let task_id = Uuid::new_v4();
        let (root, mut worker) = workspace_test_without_daemon(task_id);
        let profile = root.0.join("dedicated-profile");
        fs::create_dir(&profile).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        let route = super::ToolFreeInferenceRoute::synthetic_fixture(
            Provider::Codex,
            "qualified-fixture-egress",
            &profile,
        )
        .unwrap();
        let request = AgentRequest {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            role: AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let command = super::CODEX_IMPLEMENT_PROBE
            .protocol
            .prepare(request, "synthetic task")
            .unwrap();
        let patch = command
            .prepare_bound_tool_free_patch("approved synthetic context")
            .unwrap();
        let binding = super::InferenceBinding::new(
            request,
            1,
            patch.invocation_id(),
            patch.source_context_digest(),
            worker.config.source.commit_sha(),
            [7; 32],
        )
        .unwrap();
        let mut probe = super::OfflineProbe::new(super::CODEX_IMPLEMENT_PROBE, command);
        probe.inference_job = Some(Arc::new(super::ToolFreeInferenceJob {
            command: patch,
            binding,
            route,
        }));
        worker.offline_probe = Some(Arc::new(probe));
        let gate = root.0.join("gate");
        let mounts = worker
            .worker_binds(&gate, &worker.config.workspace, AgentStage::Implement)
            .unwrap();
        assert_eq!(
            mounts,
            vec![
                (gate.as_path(), super::GATE_PATH, false),
                (profile.as_path(), "/run/mipsorcu/inference-profile", true)
            ]
        );
        assert_eq!(worker.network_mode(), "qualified-fixture-egress");
        assert_eq!(
            worker.worker_directory(AgentStage::Implement),
            super::CODEX_RUN_DIRECTORY
        );
        let (_, args) = worker.worker_command(AgentStage::Implement).unwrap();
        assert_eq!(args[0], "live-tool-free-codex-inference-worker");
        assert_eq!(
            worker.worker_environment(
                worker
                    .offline_probe
                    .as_ref()
                    .unwrap()
                    .inference_job
                    .as_ref()
                    .unwrap()
                    .binding
                    .child_intent,
                AgentStage::Implement
            ),
            vec!["PATH=/usr/local/bin:/usr/bin:/bin"]
        );
        assert!(
            worker
                .worker_binds(&gate, &profile, AgentStage::Implement)
                .is_err()
        );
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            worker
                .worker_binds(&gate, &worker.config.workspace, AgentStage::Implement)
                .is_err()
        );
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        fs::rename(&profile, root.0.join("old-profile")).unwrap();
        fs::create_dir(&profile).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            worker
                .worker_binds(&gate, &worker.config.workspace, AgentStage::Implement)
                .is_err()
        );
    }

    #[test]
    fn inference_apply_budget_cannot_be_extended_and_rejects_unknown_usage() {
        let parent = AgentRequest {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            role: AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let binding = super::InferenceBinding::new(
            parent,
            1,
            Uuid::from_u128(3),
            [4; 32],
            &"a".repeat(40),
            [5; 32],
        )
        .unwrap();
        let budget = ExecutionBudget {
            remaining_runtime: Duration::from_secs(1000),
            remaining_model_tokens: 1000,
        };
        let mut proof = super::VerifiedInferenceStop {
            binding,
            patch_digest: "a".repeat(64),
            deadline: Instant::now() + Duration::from_secs(60),
            token_limit: 100,
            gateway_required: false,
        };
        assert!(proof.apply_budget(budget, Some(100)).unwrap() <= Duration::from_secs(60));
        assert_eq!(
            proof.apply_budget(budget, Some(101)),
            Err(SupervisorError::InvalidConfiguration)
        );
        assert_eq!(
            proof.apply_budget(budget, None),
            Err(SupervisorError::InvalidConfiguration)
        );
        let smaller = ExecutionBudget {
            remaining_runtime: Duration::from_secs(1),
            remaining_model_tokens: 10,
        };
        assert_eq!(
            proof.apply_budget(smaller, Some(11)),
            Err(SupervisorError::InvalidConfiguration)
        );
        assert!(proof.apply_budget(smaller, Some(10)).unwrap() <= Duration::from_secs(1));
        proof.deadline = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            proof.apply_budget(budget, Some(100)),
            Err(SupervisorError::TimedOut)
        );
    }

    #[test]
    fn inference_stop_identity_is_distinct_and_bound_to_lease_context_and_invocation() {
        let parent = AgentRequest {
            task_id: Uuid::from_u128(1),
            operation_id: Uuid::from_u128(2),
            attempt: 0,
            role: AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let invocation = Uuid::from_u128(3);
        let source = "a".repeat(40);
        let original =
            super::InferenceBinding::new(parent, 1, invocation, [4; 32], &source, [5; 32]).unwrap();
        assert_ne!(original.child_intent.operation_id, parent.operation_id);
        assert_eq!(original.child_intent.task_id, parent.task_id);
        let same =
            super::InferenceBinding::new(parent, 1, invocation, [4; 32], &source, [5; 32]).unwrap();
        assert_eq!(same, original);
        for changed in [
            super::InferenceBinding::new(parent, 2, invocation, [4; 32], &source, [5; 32]).unwrap(),
            super::InferenceBinding::new(parent, 1, Uuid::from_u128(9), [4; 32], &source, [5; 32])
                .unwrap(),
            super::InferenceBinding::new(parent, 1, invocation, [8; 32], &source, [5; 32]).unwrap(),
            super::InferenceBinding::new(parent, 1, invocation, [4; 32], &"b".repeat(40), [5; 32])
                .unwrap(),
            super::InferenceBinding::new(parent, 1, invocation, [4; 32], &source, [9; 32]).unwrap(),
        ] {
            assert_ne!(
                changed.child_intent.operation_id,
                original.child_intent.operation_id
            );
        }
        assert!(
            super::InferenceBinding::new(parent, 0, invocation, [4; 32], &source, [5; 32]).is_err()
        );
        assert!(
            super::InferenceBinding::new(parent, 1, invocation, [4; 32], "../source", [5; 32])
                .is_err()
        );
    }

    #[test]
    fn native_patch_child_requires_exact_pending_parent_and_fence() {
        use super::InferenceBinding;
        use crate::postgres::Lease;
        let parent = AgentRequest {
            task_id: Uuid::from_u128(11),
            operation_id: Uuid::from_u128(12),
            attempt: 0,
            role: AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let invocation = Uuid::from_u128(13);
        let source = "a".repeat(40);
        let binding =
            InferenceBinding::new(parent, 7, invocation, [4; 32], &source, [5; 32]).unwrap();
        let lease = Lease {
            task_id: parent.task_id,
            owner: "worker".into(),
            fencing_token: 7,
        };
        let mut pending = PendingWorkerOperation {
            operation_id: parent.operation_id,
            stage: Stage::Implement,
            request_hash: [5; 32],
            task_state: State::Implementing,
            attempt: 0,
            issue_number: 1,
            base_sha: source.clone(),
            head_sha: None,
        };
        assert_eq!(
            binding
                .native_pair(&lease, &pending, binding.child_intent)
                .unwrap(),
            binding.pair()
        );
        assert!(binding.matches_invocation(invocation));
        assert!(!binding.matches_invocation(Uuid::from_u128(20)));
        assert!(
            binding
                .native_pair(&lease, &pending, binding.pair().parent)
                .is_err()
        );
        let mut changed = lease.clone();
        changed.fencing_token += 1;
        assert!(
            binding
                .native_pair(&changed, &pending, binding.child_intent)
                .is_err()
        );
        pending.request_hash = [9; 32];
        assert!(
            binding
                .native_pair(&lease, &pending, binding.child_intent)
                .is_err()
        );
        pending.request_hash = [5; 32];
        pending.operation_id = Uuid::from_u128(99);
        assert!(
            binding
                .native_pair(&lease, &pending, binding.child_intent)
                .is_err()
        );
        pending.operation_id = parent.operation_id;
        pending.stage = Stage::Plan;
        assert!(
            binding
                .native_pair(&lease, &pending, binding.child_intent)
                .is_err()
        );
        pending.stage = Stage::Implement;
        pending.task_state = State::Repairing;
        assert!(
            binding
                .native_pair(&lease, &pending, binding.child_intent)
                .is_err()
        );
        pending.head_sha = Some("b".repeat(40));
        assert!(
            binding
                .native_pair(&lease, &pending, binding.child_intent)
                .is_err()
        );
        pending.head_sha = Some(source);
        assert!(
            binding
                .native_pair(&lease, &pending, binding.child_intent)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn stopped_patch_workspace_cleanup_requires_exact_dispatched_stop() {
        use super::{
            Lease, cleanup_stopped_patch_workspace, seed_worktree_from_snapshot,
            stage_stopped_worktree, workspace_is_empty,
        };
        let task_id = Uuid::new_v4();
        let (root, worker) = workspace_test_without_daemon(task_id);
        let lease = Lease {
            task_id,
            owner: "cleanup-test".into(),
            fencing_token: 4,
        };
        worker.lock.bind_worker_lease(&lease).unwrap();
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 4,
        };
        fs::write(worker.config.source.path().join("baseline"), b"before\n").unwrap();
        let binding = worker.bind_workspace(task_id).await.unwrap();
        seed_worktree_from_snapshot(&worker.config.source, binding.path()).unwrap();
        fs::write(binding.path().join("baseline"), b"after\n").unwrap();
        let staged = stage_stopped_worktree(
            &worker.config.source,
            intent.operation_id,
            &worker.config.state_directory,
            binding.path(),
            |_| Ok(()),
        )
        .unwrap();
        assert!(
            cleanup_stopped_patch_workspace(&worker.lock, &lease, intent, &binding, &staged)
                .is_err()
        );
        assert_eq!(
            fs::read(binding.path().join("baseline")).unwrap(),
            b"after\n"
        );
        let cgroup_root = root.0.join("cgroups");
        fs::create_dir(&cgroup_root).unwrap();
        crate::supervisor_lock::tests::resolve_started_compile_intent(
            &worker.lock,
            intent,
            &cgroup_root,
        );
        let wrong = SupervisorIntent {
            operation_id: Uuid::new_v4(),
            ..intent
        };
        assert!(
            cleanup_stopped_patch_workspace(&worker.lock, &lease, wrong, &binding, &staged)
                .is_err()
        );
        assert_eq!(
            fs::read(binding.path().join("baseline")).unwrap(),
            b"after\n"
        );
        cleanup_stopped_patch_workspace(&worker.lock, &lease, intent, &binding, &staged).unwrap();
        assert!(workspace_is_empty(binding.path()).unwrap());
        assert_eq!(staged.read_file("baseline").unwrap(), b"after\n");
        staged.cleanup().unwrap();
    }

    #[tokio::test]
    async fn patch_apply_worker_command_is_network_none_and_stages_only_correlated_output() {
        use crate::{codex_adapter::parse_patch_jsonl, patch_apply_worker::PatchApplyJob};
        let task_id = Uuid::new_v4();
        let (root, worker) = workspace_test_without_daemon(task_id);
        let workspace_parent = root.0.join("patch-implement");
        let workspace_path = workspace_parent.join("workspace");
        for path in [&workspace_parent, &workspace_path] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut worker = worker
            .offline_implement_worker(&workspace_path)
            .await
            .unwrap();
        fs::write(worker.config.source.path().join("baseline"), b"before\n").unwrap();
        let request = AgentRequest {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            role: AgentRole::Implementer,
            stage: AgentStage::Implement,
        };
        let command = crate::provider_protocol::ProviderProtocol::Codex
            .prepare(request, "fixture")
            .unwrap();
        let patch_command = command
            .prepare_bound_tool_free_patch("baseline: before")
            .unwrap();
        let patch = "diff --git a/baseline b/baseline\n--- a/baseline\n+++ b/baseline\n@@ -1 +1 @@\n-before\n+after\n";
        let final_message = json!({
            "task_id": task_id,
            "operation_id": request.operation_id,
            "invocation_id": patch_command.invocation_id(),
            "outcome": "completed",
            "patch": patch,
        })
        .to_string();
        let events = [
            json!({"type":"thread.started","thread_id":Uuid::new_v4()}),
            json!({"type":"turn.started"}),
            json!({"type":"item.completed","item":{"type":"agent_message","text":final_message}}),
            json!({"type":"turn.completed","usage":{"input_tokens":8,"output_tokens":2}}),
        ]
        .iter()
        .map(|event| event.to_string() + "\n")
        .collect::<String>();
        let result = parse_patch_jsonl(
            events.as_bytes(),
            final_message.as_bytes(),
            &patch_command,
            true,
        )
        .unwrap();
        let job = Arc::new(
            PatchApplyJob::new(result, request, patch_command.source_context_digest()).unwrap(),
        );
        let mut probe = super::OfflineProbe::new(CODEX_IMPLEMENT_ARTIFACT_PROBE, command);
        probe.patch_job = Some(Arc::clone(&job));
        worker.offline_probe = Some(Arc::new(probe));
        assert_eq!(worker.network_mode(), "none");
        let (entrypoint, args) = worker.worker_command(AgentStage::Implement).unwrap();
        assert_eq!(entrypoint, super::OFFLINE_PROBE_ENTRYPOINT);
        assert_eq!(args, job.args());
        assert_eq!(worker.worker_directory(AgentStage::Implement), "/workspace");
        // The worker can only emit a receipt after applying data. This pure
        // staging test does not claim to launch a container or prove its stop.
        let binding = worker.bind_workspace(task_id).await.unwrap();
        worker.verify_workspace(&binding, true).await.unwrap();
        fs::write(binding.path().join("baseline"), b"after\n").unwrap();
        let receipt = json!({
            "task_id": task_id, "operation_id": request.operation_id,
            "patch_sha3_256": job.digest(), "changed_files": 1,
        })
        .to_string();
        let result = super::collect_applied_patch(
            &job,
            receipt.as_bytes(),
            &worker.config.source,
            request.operation_id,
            &worker.config.state_directory,
            binding.path(),
        )
        .unwrap();
        assert_eq!(result.read_file("baseline").unwrap(), b"after\n");
        result.cleanup().unwrap();
        // S4: an equally sized changed set is not enough. Reject wrong
        // content at the intended path and a different changed path.
        fs::write(
            binding.path().join("baseline"),
            b"wrong
",
        )
        .unwrap();
        assert!(matches!(
            super::collect_applied_patch(
                &job,
                receipt.as_bytes(),
                &worker.config.source,
                request.operation_id,
                &worker.config.state_directory,
                binding.path()
            ),
            Err(SupervisorError::OutputInvalid)
        ));
        fs::write(
            binding.path().join("baseline"),
            b"before
",
        )
        .unwrap();
        fs::write(
            binding.path().join("other.txt"),
            b"after
",
        )
        .unwrap();
        assert!(matches!(
            super::collect_applied_patch(
                &job,
                receipt.as_bytes(),
                &worker.config.source,
                request.operation_id,
                &worker.config.state_directory,
                binding.path()
            ),
            Err(SupervisorError::OutputInvalid)
        ));
        fs::remove_file(binding.path().join("other.txt")).unwrap();
        fs::write(
            binding.path().join("baseline"),
            b"after
",
        )
        .unwrap();
        let wrong = json!({
            "task_id":task_id, "operation_id":request.operation_id,
            "patch_sha3_256":job.digest(),"changed_files":2,
        })
        .to_string();
        assert!(matches!(
            super::collect_applied_patch(
                &job,
                wrong.as_bytes(),
                &worker.config.source,
                request.operation_id,
                &worker.config.state_directory,
                binding.path(),
            ),
            Err(SupervisorError::OutputInvalid)
        ));
        let mut wrong_probe = super::OfflineProbe::new(
            CODEX_IMPLEMENT_ARTIFACT_PROBE,
            crate::provider_protocol::ProviderProtocol::Codex
                .prepare(request, "fixture")
                .unwrap(),
        );
        wrong_probe.patch_job = Some(job);
        worker.offline_probe = Some(Arc::new(wrong_probe));
        assert!(matches!(
            worker.worker_command(AgentStage::Implement),
            Err(SupervisorError::InvalidConfiguration)
        ));
    }

    #[cfg(target_os = "linux")]
    fn root_credential_mount(source: &Path) -> (serde_json::Value, serde_json::Value) {
        (
            json!({"Type": "bind", "Source": source, "Target": "/run/mipsorcu/credentials", "ReadOnly": true, "BindOptions": {"Propagation": "rprivate", "NonRecursive": true}}),
            json!({"Type": "bind", "Source": source, "Destination": "/run/mipsorcu/credentials", "Mode": "", "RW": false, "Propagation": "rprivate"}),
        )
    }

    #[cfg(target_os = "linux")]
    fn offline_codex_implementation_frame(intent: SupervisorIntent, invocation: Uuid) -> Vec<u8> {
        let final_message = json!({
            "task_id": intent.task_id, "operation_id": intent.operation_id, "invocation_id": invocation,
            "outcome": "completed"
        })
        .to_string();
        let stream = [
            json!({"type":"thread.started", "thread_id": Uuid::new_v4()}),
            json!({"type":"turn.started"}),
            json!({"type":"item.completed", "item":{"type":"agent_message", "text":final_message}}),
            json!({"type":"turn.completed", "usage":{"input_tokens":2, "output_tokens":1}}),
        ]
        .map(|event| event.to_string())
        .join("\n");
        let mut frame = b"MIPCOD01".to_vec();
        frame.extend(u32::try_from(stream.len()).unwrap().to_be_bytes());
        frame.extend(u32::try_from(final_message.len()).unwrap().to_be_bytes());
        frame.extend(stream.as_bytes());
        frame.extend(final_message.as_bytes());
        frame
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn offline_claude_review_binds_session_usage_and_private_config() {
        let task_id = Uuid::new_v4();
        let (_root, mut worker, _listener) = workspace_test_worker(task_id);
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            role: crate::agent::AgentRole::Reviewer,
            stage: AgentStage::Review,
        };
        let spec = super::CLAUDE_REVIEW_PROBE;
        let command = spec.protocol.prepare(request, "fixture").unwrap();
        let probe = Arc::new(super::OfflineProbe::new(spec, command));
        let session_id = probe.command.claude_session_id().unwrap();
        let invocation = std::str::from_utf8(probe.command.stdin())
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("Invocation ID: "))
            .unwrap();
        worker.offline_probe = Some(Arc::clone(&probe));
        let gate = super::create_gate(&worker.config.state_directory, intent.operation_id).unwrap();
        let labels = crate::docker_preflight::docker_intent_labels(&intent).unwrap();
        let id = "d".repeat(64);
        let mut inspect = full_inspect(
            &id,
            &labels,
            worker.config.source.path(),
            &worker.config.workspace,
            gate.path(),
        );
        inspect["Config"]["Entrypoint"] = json!(super::OFFLINE_PROBE_ENTRYPOINT);
        inspect["Config"]["Env"] = json!(["PATH=/usr/local/bin:/usr/bin:/bin"]);
        inspect["Config"]["WorkingDir"] = json!("/source");
        inspect["Config"]["Cmd"] = json!(["offline-claude-review-worker", session_id]);
        inspect["HostConfig"]["Tmpfs"] =
            json!({"/run/mipsorcu/claude": "rw,noexec,nosuid,nodev,size=8m,mode=0700"});
        let validate = |inspect, stage| {
            super::validate_inspect(
                &serde_json::from_value(inspect).unwrap(),
                &id,
                &labels,
                &worker,
                intent,
                stage,
                &worker.config.workspace,
            )
        };
        assert_eq!(validate(inspect.clone(), AgentStage::Review), Ok(()));
        assert_eq!(
            validate(inspect.clone(), AgentStage::Implement),
            Err(SupervisorError::InvalidConfiguration)
        );
        inspect["Config"]["Cmd"] = json!(["offline-codex-plan-worker", session_id]);
        assert_eq!(
            validate(inspect, AgentStage::Review),
            Err(SupervisorError::ContainerMismatch)
        );

        let result = json!({
            "type": "result", "subtype": "success", "is_error": false, "session_id": session_id,
            "structured_output": {
                "task_id": task_id, "operation_id": intent.operation_id, "invocation_id": invocation,
                "outcome": "changes_requested", "findings": ["synthetic finding"]
            },
            "modelUsage": {"fixture-model": {
                "inputTokens": 2, "outputTokens": 1, "cacheReadInputTokens": 0,
                "cacheCreationInputTokens": 0
            }}
        });
        let accepted = |value: &serde_json::Value| {
            matches!(
                super::validate_offline_probe(
                    &probe,
                    value.to_string().as_bytes(),
                    &worker.config.workspace
                ),
                Ok(super::WorkerOutput::OfflineProviderProbe(_))
            )
        };
        assert!(accepted(&result));
        let mut approval = result.clone();
        approval["structured_output"]["outcome"] = json!("approved");
        approval["structured_output"]["findings"] = json!([]);
        assert!(accepted(&approval));
        let mut mismatched_session = result.clone();
        mismatched_session["session_id"] = json!(Uuid::new_v4());
        assert!(!accepted(&mismatched_session));
        let mut no_usage = result;
        no_usage.as_object_mut().unwrap().remove("modelUsage");
        assert!(!accepted(&no_usage));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn offline_deepseek_plan_requires_the_prepared_invocation_and_terminal_usage() {
        let task_id = Uuid::new_v4();
        let (_root, mut worker, _listener) = workspace_test_worker(task_id);
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: 1,
        };
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: intent.operation_id,
            attempt: intent.attempt,
            role: crate::agent::AgentRole::Implementer,
            stage: AgentStage::Plan,
        };
        let spec = super::DEEPSEEK_PLAN_PROBE;
        let command = spec.protocol.prepare(request, "fixture").unwrap();
        let input: serde_json::Value = serde_json::from_slice(command.stdin()).unwrap();
        let probe = Arc::new(super::OfflineProbe::new(spec, command));
        worker.offline_probe = Some(Arc::clone(&probe));
        let gate = super::create_gate(&worker.config.state_directory, intent.operation_id).unwrap();
        let labels = crate::docker_preflight::docker_intent_labels(&intent).unwrap();
        let id = "e".repeat(64);
        let mut inspect = full_inspect(
            &id,
            &labels,
            worker.config.source.path(),
            &worker.config.workspace,
            gate.path(),
        );
        inspect["Config"]["Entrypoint"] = json!(super::OFFLINE_PROBE_ENTRYPOINT);
        inspect["Config"]["Env"] = json!(["PATH=/usr/local/bin:/usr/bin:/bin"]);
        inspect["Config"]["WorkingDir"] = json!("/source");
        inspect["Config"]["Cmd"] = json!(["offline-deepseek-plan-worker"]);
        inspect["HostConfig"]["Tmpfs"] =
            json!({"/run/mipsorcu/deepseek": "rw,noexec,nosuid,nodev,size=8m,mode=0700"});
        let validate = |inspect| {
            super::validate_inspect(
                &serde_json::from_value(inspect).unwrap(),
                &id,
                &labels,
                &worker,
                intent,
                AgentStage::Plan,
                &worker.config.workspace,
            )
        };
        assert_eq!(validate(inspect.clone()), Ok(()));
        inspect["Config"]["Cmd"] = json!(["offline-deepseek-plan-worker", "unapproved-profile"]);
        assert_eq!(validate(inspect), Err(SupervisorError::ContainerMismatch));

        let structured = |invocation_id| {
            json!({
                "stage": "plan", "task_id": task_id, "operation_id": intent.operation_id,
                "invocation_id": invocation_id, "attempt": 0, "outcome": "planned",
                "requirements": ["fixture requirement"], "steps": ["fixture step"],
            })
            .to_string()
        };
        let session_id = "session-00000000-0000-0000-0000-000000000003";
        let mut events = [
            json!({"type": "session", "sessionId": session_id, "cwd": "/source"}),
            json!({"type": "status", "phase": "turn_start", "turn": 1}),
            json!({"type": "status", "phase": "step_start", "turn": 1, "step": 1}),
            json!({"type": "status", "phase": "step_end", "turn": 1, "step": 1,
                "usage": {"inputTokens": 1, "outputTokens": 2, "totalTokens": 3}}),
            json!({"type": "status", "phase": "turn_end", "turn": 1,
                "reason": {"kind": "completed"}}),
            json!({"type": "final", "sessionId": session_id, "reason": {"kind": "completed"},
                "text": structured(input["invocation"]["invocation_id"].clone())}),
        ];
        let accepted = |events: &[serde_json::Value]| {
            let mut stream = Vec::new();
            for event in events {
                serde_json::to_writer(&mut stream, event).unwrap();
                stream.push(b'\n');
            }
            matches!(
                super::validate_offline_probe(&probe, &stream, &worker.config.workspace),
                Ok(super::WorkerOutput::OfflineProviderProbe(_))
            )
        };
        assert!(accepted(&events));
        assert!(!accepted(&events[..5]));
        let mut unknown_usage = events.clone();
        unknown_usage[3]["usage"] = json!({"inputTokens": 0, "outputTokens": 0, "totalTokens": 0});
        assert!(!accepted(&unknown_usage));
        events[5]["text"] = json!(structured(json!(Uuid::new_v4())));
        assert!(!accepted(&events));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn candidate_runtime_receipt_is_bound_to_exact_hint_and_native_template() {
        let task_id = Uuid::new_v4();
        let candidate = "c".repeat(40);
        let (_root, worker, listener) = workspace_test_fixture(task_id, &candidate, false);
        assert!(listener.is_none());
        let intent = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 1,
            fencing_token: 3,
        };
        let hint = LocalCandidateHint {
            operation_key: Uuid::new_v4(),
            task_id,
            attempt: 1,
            original_fencing_token: 3,
            request_hash: [1; 32],
            base_sha: "a".repeat(40),
            parent_sha: "b".repeat(40),
            candidate_sha: candidate,
            result_digest: [2; 32],
            model_tokens: 5,
        };
        let digest = |hint: &LocalCandidateHint, native| {
            super::compile_binding_digest_for_config(
                &worker.config,
                super::CandidateCheckProfile::RustChecks,
                intent,
                hint,
                native,
            )
            .unwrap()
        };
        let native = Some(([3; 32], [4; 32]));
        assert_ne!(digest(&hint, None), digest(&hint, native));
        assert_ne!(
            digest(&hint, native),
            digest(&hint, Some(([5; 32], [4; 32])))
        );
        assert_ne!(
            digest(&hint, native),
            digest(&hint, Some(([3; 32], [5; 32])))
        );
        let changed = LocalCandidateHint {
            result_digest: [6; 32],
            ..hint.clone()
        };
        assert_ne!(digest(&hint, native), digest(&changed, native));
        let changed = LocalCandidateHint {
            request_hash: [7; 32],
            ..hint.clone()
        };
        assert_ne!(digest(&hint, native), digest(&changed, native));
    }

    #[test]
    fn compile_request_binds_repair_operation_and_artifact_snapshot() {
        let task_id = Uuid::new_v4();
        let develop_sha = "0000000000000000000000000000000000000000";
        let repair_parent_sha = "1111111111111111111111111111111111111111";
        let candidate_sha = "2222222222222222222222222222222222222222";
        let task = TaskRecord {
            task_id: task_id.to_string(),
            issue_number: 7,
            base_sha: develop_sha.to_owned(),
            max_attempts: 3,
            head_sha: Some(repair_parent_sha.to_owned()),
            state: State::Repairing,
            attempts: 2,
            assignee: None,
            implementer: None,
            reviewer: None,
            session_id: None,
            mock_github_journal: None,
            mock_runtime_fingerprint: None,
            validation_passed: false,
            pull_request: None,
            checkpoint: None,
            elapsed: Duration::ZERO,
            model_tokens: 0,
            model_budget: 100,
        };
        let implementation_id =
            operation_key(task_id, task.attempts, State::Repairing, Stage::Implement);
        let validation_id =
            operation_key(task_id, task.attempts, State::Repairing, Stage::Validate);
        assert_ne!(implementation_id, validation_id);

        let hint = LocalCandidateHint {
            operation_key: implementation_id,
            task_id,
            attempt: task.attempts,
            original_fencing_token: 5,
            request_hash: crate::engine::request_hash(&task, Stage::Implement),
            base_sha: develop_sha.to_owned(),
            parent_sha: repair_parent_sha.to_owned(),
            candidate_sha: candidate_sha.to_owned(),
            result_digest: [0x5a; 32],
            model_tokens: 10,
        };
        let lease = crate::postgres::Lease {
            task_id,
            owner: "compile-test".to_owned(),
            fencing_token: 5,
        };
        let (_root, worker, _listener) = workspace_test_worker_at_commit(task_id, candidate_sha);

        let intent = worker
            .bind_compile_request(&lease, validation_id, &task, &hint)
            .expect("repair compile request must bind to its own operation and snapshot");
        assert_eq!(intent.operation_id, validation_id);
        assert_ne!(intent.operation_id, implementation_id);
        assert_eq!(worker.config.source.commit_sha(), hint.candidate_sha);

        let digest = worker.compile_binding_digest(intent, &hint).unwrap();
        let mut rust_worker = worker.clone();
        rust_worker.candidate_profile = super::CandidateCheckProfile::RustChecks;
        let rust_id =
            rust_worker
                .candidate_profile
                .operation_id(task_id, task.attempts, task.state);
        assert_ne!(rust_id, validation_id);
        assert_ne!(rust_id, implementation_id);
        assert_eq!(
            rust_worker.bind_compile_request(&lease, validation_id, &task, &hint),
            Err(SupervisorError::InvalidConfiguration)
        );
        assert_eq!(
            worker.bind_compile_request(&lease, rust_id, &task, &hint),
            Err(SupervisorError::InvalidConfiguration)
        );
        assert_eq!(
            rust_worker
                .bind_compile_request(&lease, rust_id, &task, &hint)
                .expect("Rust checks must bind to their separate operation")
                .operation_id,
            rust_id
        );
        assert_ne!(
            rust_worker.compile_binding_digest(intent, &hint).unwrap(),
            digest,
            "even the same operation identity cannot rebind a receipt to changed checks"
        );
        assert_ne!(
            super::fixed_entrypoint(AgentStage::Validate, rust_worker.candidate_profile),
            super::fixed_entrypoint(AgentStage::Validate, worker.candidate_profile)
        );

        let other_result = LocalCandidateHint {
            result_digest: [0x36; 32],
            ..hint.clone()
        };
        assert_ne!(
            worker
                .compile_binding_digest(intent, &other_result)
                .unwrap(),
            digest
        );
        let mut different_limits = worker.clone();
        different_limits.config.pids_limit += 1;
        assert_ne!(
            different_limits
                .compile_binding_digest(intent, &hint)
                .unwrap(),
            digest
        );

        let wrong_validation_id = implementation_id;
        assert_eq!(
            worker.bind_compile_request(&lease, wrong_validation_id, &task, &hint),
            Err(SupervisorError::InvalidConfiguration),
            "validation must use a distinct validation operation identity"
        );

        let old_hint = LocalCandidateHint {
            original_fencing_token: lease.fencing_token - 1,
            ..hint.clone()
        };
        assert_eq!(
            worker.bind_compile_request(&lease, validation_id, &task, &old_hint),
            Err(SupervisorError::InvalidConfiguration),
            "a previous implementation fence cannot authorize staging reuse"
        );

        let (_wrong_root, wrong_snapshot_worker, _wrong_listener) =
            workspace_test_worker_at_commit(task_id, repair_parent_sha);
        assert_eq!(
            wrong_snapshot_worker.bind_compile_request(&lease, validation_id, &task, &hint),
            Err(SupervisorError::InvalidConfiguration),
            "the mounted immutable snapshot must match the artifact candidate SHA"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compile_status_accepts_only_expected_cargo_exit_codes_after_clean_exit() {
        let exited = |exit_code| InspectState {
            status: DockerContainerStatus::Exited,
            running: false,
            paused: false,
            restarting: false,
            oom_killed: false,
            dead: false,
            pid: 0,
            exit_code,
            error: String::new(),
            _started_at: "2026-12-05T00:00:00Z".to_owned(),
            _finished_at: "2026-12-05T00:00:01Z".to_owned(),
        };
        assert_eq!(
            compile_status(&exited(0)),
            Ok(CandidateCompileStatus::Passed)
        );
        assert_eq!(
            compile_status(&exited(101)),
            Ok(CandidateCompileStatus::CargoFailed)
        );
        assert_eq!(
            compile_status(&exited(125)),
            Err(SupervisorError::OutputInvalid)
        );
        let oom = InspectState {
            oom_killed: true,
            ..exited(0)
        };
        let dead = InspectState {
            status: DockerContainerStatus::Dead,
            dead: true,
            ..exited(0)
        };
        let running = InspectState {
            status: DockerContainerStatus::Running,
            running: true,
            pid: 42,
            ..exited(0)
        };
        for interrupted in [oom, dead, running] {
            assert_eq!(
                compile_status(&interrupted),
                Err(SupervisorError::ContainerMismatch)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn compile_host_config_requires_private_ipc_no_devices_and_exact_tmpfs() {
        let valid = json!({
            "NetworkMode": "none",
            "ReadonlyRootfs": true,
            "Privileged": false,
            "Memory": 536870912,
            "NanoCpus": 1000000000,
            "PidsLimit": 64,
            "CpuPeriod": 100000,
            "CpuQuota": 100000,
            "CapDrop": ["ALL"],
            "SecurityOpt": ["no-new-privileges:true"],
            "Init": true,
            "RestartPolicy": {"Name": "no"},
            "Tmpfs": {"/tmp": super::COMPILE_TMPFS},
            "LogConfig": {"Type": "none"},
            "PidMode": "",
            "IpcMode": "private",
            "UTSMode": "",
            "AutoRemove": false,
            "CapAdd": [],
            "Devices": [],
            "DeviceRequests": [],
            "VolumesFrom": [],
            "PortBindings": {}
        });
        let parse = |value: serde_json::Value| {
            serde_json::from_value::<InspectHostConfig>(value).expect("deserialize host config")
        };
        let compile = super::CandidateCheckProfile::Compile;
        let rust_checks = super::CandidateCheckProfile::RustChecks;
        assert!(parse(valid.clone()).matches_candidate_isolation(compile));
        assert!(!parse(valid.clone()).matches_candidate_isolation(rust_checks));

        let mut rust_checks_tmpfs = valid.clone();
        rust_checks_tmpfs["Tmpfs"]["/tmp"] = json!(super::RUST_CHECKS_TMPFS);
        assert!(parse(rust_checks_tmpfs.clone()).matches_candidate_isolation(rust_checks));
        assert!(!parse(rust_checks_tmpfs).matches_candidate_isolation(compile));

        let mut host_pid = valid.clone();
        host_pid["PidMode"] = serde_json::Value::String("host".to_owned());
        assert!(!parse(host_pid).matches_candidate_isolation(compile));

        let mut host_device = valid.clone();
        host_device["Devices"] = json!([{"PathOnHost": "/dev/sda", "PathInContainer": "/dev/sda"}]);
        assert!(!parse(host_device).matches_candidate_isolation(compile));

        let mut unexpected_tmpfs = valid;
        unexpected_tmpfs["Tmpfs"]["/workspace"] =
            serde_json::Value::String("rw,exec,nosuid,nodev,size=64m,mode=0700".to_owned());
        assert!(!parse(unexpected_tmpfs).matches_candidate_isolation(compile));
    }

    struct TestRecovery;

    impl RecoveryVerifier for TestRecovery {
        fn verify_stopped(&self, _: Uuid, _: &str, _: i64) -> Option<serde_json::Value> {
            None
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the dedicated disposable PostgreSQL sandbox"]
    async fn isolated_mock_runtime_blocks_before_cgroup_on_rootless_preflight_rejection() {
        let database_url = std::env::var("MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL")
            .expect("provide the isolated test database");
        let pg: tokio_postgres::Config = database_url.parse().expect("parse test URL");
        assert!(matches!(
            pg.get_hosts(),
            [tokio_postgres::config::Host::Tcp(host)] if host == "127.0.0.1"
        ));
        assert!(pg.get_hostaddrs().is_empty());
        assert_eq!(
            pg.get_dbname(),
            Some("orchestrator_test_supervisor_preflight")
        );
        assert_eq!(pg.get_user(), Some("orchestrator_test"));

        let (bootstrap, connection) = pg.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        assert!(
            bootstrap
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
            bootstrap.batch_execute(migration).await.unwrap();
        }

        let task_id = Uuid::new_v4();
        let base_sha = "0123456789abcdef0123456789abcdef01234567";
        let store = TaskStore::connect(&database_url).await.unwrap();
        store
            .create(&NewTask {
                task_id,
                repository: "example/repository".into(),
                issue_number: 1,
                base_sha: base_sha.into(),
                max_attempts: 3,
                execution_timeout: Duration::from_secs(120),
                model_budget: 100,
                idempotency_key: Uuid::new_v4(),
            })
            .await
            .unwrap();

        let (root, worker, listener) = workspace_test_worker_at_commit(task_id, base_sha);
        let worker_config = worker.config.clone();
        let lock = Arc::clone(&worker.lock);
        let settings = AgentSettings::approved_mock_defaults();
        let config = PostgresMockConfig {
            policy: TrustedPolicy {
                base_ref: "develop".into(),
                base_sha: base_sha.into(),
                allowed_assignee: "mock-worker".into(),
                required_checks: vec!["mock-check".into()],
                max_attempts: 3,
                max_runtime: Duration::from_secs(120),
                max_model_tokens: 100,
            },
            facts: ObservedFacts {
                policy_base_ref: "develop".into(),
                policy_base_sha: base_sha.into(),
                issue_open: true,
                base_sha: base_sha.into(),
                approved_assignee: "mock-worker".into(),
                ..ObservedFacts::default()
            },
            settings,
            scenario: MockScenario::default(),
            lease_ttl: Duration::from_secs(30),
        };

        let runtime = PostgresMockRuntime::connect_isolated(
            TaskStore::connect(&database_url).await.unwrap(),
            task_id,
            config.clone(),
            TestRecovery,
            worker_config,
            lock,
        )
        .await
        .expect("bind isolated mock runtime before execution");

        let (finish, finished) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut requests = Vec::new();
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let request = read_http_request(stream.try_clone().expect("clone stream"));
                        requests.push(request);
                        let response = br#"{"OSType":"linux","SecurityOptions":["name=seccomp"],"CgroupDriver":"systemd","CgroupVersion":"2","MemoryLimit":true,"PidsLimit":true,"CpuCfsPeriod":true,"CpuCfsQuota":true}"#;
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            response.len()
                        )
                        .expect("write fake Docker response header");
                        stream
                            .write_all(response)
                            .expect("write rootful Docker info");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if !matches!(
                            finished.try_recv(),
                            Err(std::sync::mpsc::TryRecvError::Empty)
                        ) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("fake Docker listener failed: {error}"),
                }
            }
            requests
        });

        let result = runtime.run_one(task_id, "rootless-preflight-test").await;
        let _ = finish.send(());
        assert!(matches!(
            result,
            Ok(StepResult::BlockedStageFailure(
                StageFailure::InvalidConfiguration
            ))
        ));
        assert_eq!(
            server.join().expect("fake Docker server"),
            vec![("GET".to_owned(), "/info".to_owned())]
        );

        let (control, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let task = control
            .query_one(
                "SELECT status::text, checkpoint->>'state' FROM orchestrator.tasks WHERE id=$1",
                &[&task_id],
            )
            .await
            .unwrap();
        assert_eq!(task.get::<_, String>(0), "blocked");
        assert_eq!(
            task.get::<_, Option<String>>(1).as_deref(),
            Some("planning")
        );

        let operations = control
            .query(
                "SELECT operation, result FROM orchestrator.task_operations \
                 WHERE task_id=$1 AND operation <> 'supervisor_lease_scope'",
                &[&task_id],
            )
            .await
            .unwrap();
        assert_eq!(operations.len(), 1, "Plan must be prepared exactly once");
        assert_eq!(operations[0].get::<_, String>(0), "plan");
        assert_eq!(operations[0].get::<_, Option<serde_json::Value>>(1), None);
        assert!(
            control
                .query_one(
                    "SELECT task_id IS NULL FROM orchestrator.execution_lease WHERE singleton",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
        );

        assert!(matches!(
            PostgresMockRuntime::connect(
                TaskStore::connect(&database_url).await.unwrap(),
                task_id,
                config,
                TestRecovery,
            )
            .await,
            Err(EngineError::Store(StoreError::OperationConflict))
        ));
        drop(root);
    }

    #[tokio::test]
    #[ignore = "requires the dedicated disposable PostgreSQL sandbox"]
    async fn expired_worker_cannot_dispatch_and_recovered_lease_reuses_workspace() {
        use crate::{
            domain::{ObservedFacts, TrustedPolicy},
            engine::PostgresEngineStore,
            postgres::{NewTask, TaskStore},
            supervisor_lock::acquire,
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
        let (root, mut worker, socket) = workspace_test_worker_at_commit(task_id, base);
        let worker_store = PostgresEngineStore::new(TaskStore::connect(&url).await.unwrap());
        let fingerprint = worker_store
            .register_worker_supervisor_scope(&lease, &worker.lock)
            .await
            .unwrap();
        let fence = u64::try_from(lease.fencing_token).unwrap();
        worker.authorization = WorkerAuthorization::Registered {
            store: worker_store.clone(),
            lease: lease.clone(),
            fingerprint,
        };
        let task = store.get(task_id).await.unwrap();
        let request = crate::agent::AgentRequest {
            task_id,
            operation_id: crate::engine::operation_key(
                task_id,
                task.attempts,
                task.state,
                super::Stage::Plan,
            ),
            attempt: task.attempts,
            role: crate::agent::AgentRole::Implementer,
            stage: AgentStage::Plan,
        };
        let prepare = |request| {
            Arc::new(
                crate::provider_protocol::ProviderProtocol::Codex
                    .prepare(request, "synthetic provider preflight")
                    .unwrap(),
            )
        };
        let command = prepare(request);
        let dispatch = super::ProviderDispatch::for_test(
            &lease,
            &command,
            base,
            base,
            &task,
            super::Stage::Plan,
        );
        assert_eq!(
            worker
                .run_offline_provider_dispatch(
                    &dispatch,
                    super::ExecutionBudget {
                        remaining_runtime: Duration::from_secs(5),
                        remaining_model_tokens: 20,
                    },
                    Cancellation::default(),
                )
                .await,
            Err(SupervisorError::LeaseUnavailable)
        );
        assert_eq!(worker.lock.read_intent(), Ok(None));
        let check_input = || {
            crate::provider_task_input::verify_prompt_reservation(
                &worker_store,
                &fingerprint,
                &lease,
                request,
                &task,
                super::Stage::Plan,
            )
        };
        let unavailable = Err(crate::agent::Failure::Unavailable);
        assert_eq!(check_input().await, unavailable);
        let hash = crate::engine::request_hash(&task, super::Stage::Plan);
        assert!(matches!(
            store
                .prepare_operation(&lease, request.operation_id, "plan", &hash)
                .await
                .unwrap(),
            crate::postgres::OperationStatus::NewlyPrepared
        ));
        assert_eq!(worker.verify_provider_dispatch(&dispatch).await, Ok(()));
        assert_eq!(check_input().await, Ok(()));
        let wrong_metadata = crate::domain::TaskRecord {
            issue_number: 2,
            ..task.clone()
        };
        let wrong_hash = super::ProviderDispatch::for_test(
            &lease,
            &command,
            base,
            base,
            &wrong_metadata,
            super::Stage::Plan,
        );
        assert_eq!(
            worker.verify_provider_dispatch(&wrong_hash).await,
            Err(SupervisorError::LeaseUnavailable)
        );

        let next_attempt = request.attempt + 1;
        let wrong_attempt = prepare(crate::agent::AgentRequest {
            operation_id: crate::engine::operation_key(
                task_id,
                next_attempt,
                task.state,
                super::Stage::Plan,
            ),
            attempt: next_attempt,
            ..request
        });
        let wrong_attempt = super::ProviderDispatch::for_test(
            &lease,
            &wrong_attempt,
            base,
            base,
            &task,
            super::Stage::Plan,
        );
        store
            .prepare_operation(
                &lease,
                wrong_attempt.command().request().operation_id,
                "plan",
                &hash,
            )
            .await
            .unwrap();
        assert_eq!(
            worker.verify_provider_dispatch(&wrong_attempt).await,
            Err(SupervisorError::LeaseUnavailable)
        );

        let wrong_phase = crate::domain::TaskRecord {
            state: State::Implementing,
            ..task.clone()
        };
        let wrong_phase_command = prepare(crate::agent::AgentRequest {
            operation_id: crate::engine::operation_key(
                task_id,
                task.attempts,
                wrong_phase.state,
                super::Stage::Plan,
            ),
            ..request
        });
        let wrong_phase = super::ProviderDispatch::for_test(
            &lease,
            &wrong_phase_command,
            base,
            base,
            &wrong_phase,
            super::Stage::Plan,
        );
        store
            .prepare_operation(
                &lease,
                wrong_phase_command.request().operation_id,
                "plan",
                wrong_phase.request_hash(),
            )
            .await
            .unwrap();
        assert_eq!(
            worker.verify_provider_dispatch(&wrong_phase).await,
            Err(SupervisorError::LeaseUnavailable)
        );

        for (stage, expected) in [
            ("review", Err(SupervisorError::LeaseUnavailable)),
            ("plan", Ok(())),
        ] {
            assert_eq!(control.execute(
                "UPDATE orchestrator.task_operations SET operation=$2 WHERE operation_key=$1",
                &[&request.operation_id, &stage],
            ).await.unwrap(), 1);
            assert_eq!(worker.verify_provider_dispatch(&dispatch).await, expected);
        }

        store
            .complete_operation(
                &lease,
                request.operation_id,
                &serde_json::json!({"fixture": true}),
                0,
            )
            .await
            .unwrap();
        assert_eq!(
            worker.verify_provider_dispatch(&dispatch).await,
            Err(SupervisorError::LeaseUnavailable)
        );
        assert_eq!(check_input().await, unavailable);
        // Restore just this disposable row to exercise the pending recovery path below.
        assert_eq!(
            control
                .execute(
                    "UPDATE orchestrator.task_operations SET result=NULL WHERE operation_key=$1",
                    &[&request.operation_id],
                )
                .await
                .unwrap(),
            1
        );

        let wrong_task = crate::agent::AgentRequest {
            task_id: Uuid::new_v4(),
            ..request
        };
        let wrong_command = prepare(wrong_task);
        let wrong_task = super::ProviderDispatch::for_test(
            &lease,
            &wrong_command,
            base,
            base,
            &task,
            super::Stage::Plan,
        );
        assert_eq!(
            worker.verify_provider_dispatch(&wrong_task).await,
            Err(SupervisorError::InvalidConfiguration)
        );
        let wrong_source = super::ProviderDispatch::for_test(
            &lease,
            &command,
            base,
            "1111111111111111111111111111111111111111",
            &task,
            super::Stage::Plan,
        );
        assert_eq!(
            worker.verify_provider_dispatch(&wrong_source).await,
            Err(SupervisorError::UnsafeWorkspace)
        );
        let wrong_owner = crate::postgres::Lease {
            owner: "unregistered-worker".to_owned(),
            ..lease.clone()
        };
        let wrong_owner = super::ProviderDispatch::for_test(
            &wrong_owner,
            &command,
            base,
            base,
            &task,
            super::Stage::Plan,
        );
        assert_eq!(
            worker.verify_provider_dispatch(&wrong_owner).await,
            Err(SupervisorError::LeaseUnavailable)
        );
        assert_eq!(worker.lock.read_intent(), Ok(None));
        let workspace = worker.bind_workspace(task_id).await.unwrap();
        let artifact = workspace.path().join("persisted-work");
        fs::write(&artifact, b"synthetic workspace contents").unwrap();
        let prior_operation = SupervisorIntent {
            task_id,
            operation_id: Uuid::new_v4(),
            attempt: 0,
            fencing_token: fence,
        };
        worker.lock.persist_intent(prior_operation).unwrap();
        worker
            .resolve_never_dispatched(prior_operation)
            .await
            .unwrap();
        assert_eq!(control.execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' \
             WHERE singleton AND task_id=$1",
            &[&task_id],
        ).await.unwrap(), 1);

        assert_eq!(
            worker.verify_provider_dispatch(&dispatch).await,
            Err(SupervisorError::LeaseUnavailable)
        );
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

        let proof = store
            .seal_worker_supervisor(&lease, &worker.lock, prior_operation.operation_id)
            .await
            .unwrap();
        let recovered = store
            .recover(
                task_id,
                "recovered",
                Duration::from_secs(30),
                &proof,
                &policy,
                &facts,
            )
            .await
            .unwrap();
        assert!(recovered.fencing_token > lease.fencing_token);
        let new_scope = root.0.join("recovered-state");
        fs::create_dir(&new_scope).unwrap();
        fs::set_permissions(&new_scope, fs::Permissions::from_mode(0o700)).unwrap();
        let new_lock = Arc::new(acquire(&new_scope).unwrap());
        let fingerprint = worker_store
            .register_worker_supervisor_scope(&recovered, &new_lock)
            .await
            .unwrap();
        let new_fence = u64::try_from(recovered.fencing_token).unwrap();
        worker.config.state_directory = new_scope;
        worker.lock = new_lock;
        worker.authorization = WorkerAuthorization::Registered {
            store: worker_store,
            lease: recovered.clone(),
            fingerprint,
        };
        assert_eq!(
            worker.verify_provider_dispatch(&dispatch).await,
            Err(SupervisorError::LeaseUnavailable)
        );
        let old_operation = super::ProviderDispatch::for_test(
            &recovered,
            &command,
            base,
            base,
            &task,
            super::Stage::Plan,
        );
        assert_eq!(
            worker.verify_provider_dispatch(&old_operation).await,
            Err(SupervisorError::LeaseUnavailable)
        );
        let cancellation = Cancellation::default();
        worker.pre_dispatch_cancel_after_gate = Some(cancellation.clone());
        assert_eq!(
            worker
                .run_mock_agent(
                    task_id,
                    Uuid::new_v4(),
                    0,
                    new_fence,
                    AgentStage::Plan,
                    cancellation
                )
                .await,
            Err(SupervisorError::Cancelled),
        );
        assert_eq!(worker.lock.read_intent(), Ok(None));
        assert_eq!(fs::read(artifact).unwrap(), b"synthetic workspace contents");
        assert_eq!(
            socket.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        super::provider_dispatch_tests::completed_dispatch_does_not_start(
            &url, &mut store, &control, &recovered, &policy, &facts,
        )
        .await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires the dedicated disposable PostgreSQL sandbox"]
    async fn expired_active_mock_operation_recovers_only_with_pinned_socket_and_stop_receipt() {
        let database_url = std::env::var("MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL")
            .expect("provide the isolated test database");
        let pg: tokio_postgres::Config = database_url.parse().expect("parse test URL");
        assert!(matches!(
            pg.get_hosts(),
            [tokio_postgres::config::Host::Tcp(host)] if host == "127.0.0.1"
        ));
        assert!(pg.get_hostaddrs().is_empty());
        assert_eq!(
            pg.get_dbname(),
            Some("orchestrator_test_supervisor_recovery")
        );
        assert_eq!(pg.get_user(), Some("orchestrator_test"));

        let (bootstrap, connection) = pg.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        assert!(
            bootstrap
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
            bootstrap.batch_execute(migration).await.unwrap();
        }

        let task_id = Uuid::new_v4();
        let base_sha = "0123456789abcdef0123456789abcdef01234567";
        let mut store = TaskStore::connect(&database_url).await.unwrap();
        store
            .create(&NewTask {
                task_id,
                repository: "example/repository".into(),
                issue_number: 1,
                base_sha: base_sha.into(),
                max_attempts: 3,
                execution_timeout: Duration::from_secs(120),
                model_budget: 100,
                idempotency_key: Uuid::new_v4(),
            })
            .await
            .unwrap();
        let policy = TrustedPolicy {
            base_ref: "develop".into(),
            base_sha: base_sha.into(),
            allowed_assignee: "mock-worker".into(),
            required_checks: vec!["mock-check".into()],
            max_attempts: 3,
            max_runtime: Duration::from_secs(120),
            max_model_tokens: 100,
        };
        let facts = ObservedFacts {
            policy_base_ref: "develop".into(),
            policy_base_sha: base_sha.into(),
            issue_open: true,
            base_sha: base_sha.into(),
            approved_assignee: "mock-worker".into(),
            ..ObservedFacts::default()
        };
        let lease = store
            .claim(
                task_id,
                "old-worker",
                Duration::from_secs(30),
                &policy,
                &facts,
            )
            .await
            .unwrap();
        let operation_id = operation_key(task_id, 0, State::Planning, Stage::Plan);
        let request_hash = [0x4b; 32];
        assert!(matches!(
            store
                .prepare_operation(&lease, operation_id, "plan", &request_hash)
                .await,
            Ok(OperationStatus::NewlyPrepared)
        ));

        let (root, worker, listener) = workspace_test_worker_at_commit(task_id, base_sha);
        let state_directory = worker.config.state_directory.clone();
        let daemon_socket = worker.config.daemon_socket.clone();
        let lock = Arc::clone(&worker.lock);
        let intent = SupervisorIntent {
            task_id,
            operation_id,
            attempt: 0,
            fencing_token: u64::try_from(lease.fencing_token).unwrap(),
        };
        worker.bind_workspace(task_id).await.unwrap();
        let engine_store = crate::engine::PostgresEngineStore::new(
            TaskStore::connect(&database_url).await.unwrap(),
        );
        engine_store
            .register_worker_supervisor_scope(&lease, &lock)
            .await
            .unwrap();
        lock.pin_worker_docker_socket(&lease, &daemon_socket)
            .unwrap();

        let container_id = "a".repeat(64);
        let cgroup_root = root.0.join("fake-cgroup");
        fs::create_dir(&cgroup_root).unwrap();
        fs::set_permissions(&cgroup_root, fs::Permissions::from_mode(0o700)).unwrap();
        let cgroup = cgroup_root.join(format!("mipsorcu-{container_id}"));
        fs::create_dir(&cgroup).unwrap();
        fs::set_permissions(&cgroup, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(cgroup.join("cgroup.procs"), b"12345\n").unwrap();
        fs::write(cgroup.join("cgroup.events"), b"populated 1\n").unwrap();
        let metadata = fs::metadata(&cgroup).unwrap();
        let binding = SupervisorBinding {
            intent,
            container_id: container_id.clone(),
            cgroup_path: format!("/mipsorcu-{container_id}"),
            cgroup_device: metadata.dev(),
            cgroup_inode: metadata.ino(),
            memory_bytes: 64 * 1024 * 1024,
            cpu_quota_micros: 100_000,
            cpu_period_micros: 100_000,
            pids_limit: 32,
        };
        lock.persist_intent(intent).unwrap();
        let mut gate = create_gate(&state_directory, operation_id).unwrap();
        gate.keep();
        drop(gate);
        lock.mark_create_may_have_been_sent(intent).unwrap();
        lock.persist_container_binding(&SupervisorContainerBinding {
            intent,
            container_id: container_id.clone(),
        })
        .unwrap();
        lock.persist_cgroup_binding(&binding).unwrap();
        drop(worker);
        drop(lock);

        assert!(matches!(
            recover_expired_mock_operation(
                &store,
                &lease,
                &state_directory,
                &daemon_socket,
                operation_id,
            )
            .await,
            Err(SupervisorError::LeaseUnavailable)
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "a live lease must not contact Docker"
        );

        let wrong_scope = root.0.join("wrong-state");
        fs::create_dir(&wrong_scope).unwrap();
        fs::set_permissions(&wrong_scope, fs::Permissions::from_mode(0o700)).unwrap();
        let wrong_scope_lock = Arc::new(acquire(&wrong_scope).unwrap());
        wrong_scope_lock.bind_worker_lease(&lease).unwrap();
        drop(wrong_scope_lock);
        let check_config = |directory| super::RegisteredCandidateCompileConfig {
            daemon_socket: daemon_socket.clone(),
            image: format!("fixture@sha256:{}", "a".repeat(64)),
            repository: root.0.join("not-materialized-repository"),
            staging_directory: root.0.join("not-materialized-staging"),
            parent_snapshot_directory: root.0.join("not-materialized-parent-snapshots"),
            candidate_snapshot_directory: root.0.join("not-materialized-candidate-snapshots"),
            workspace: root.0.join("not-materialized-workspace"),
            state_directory: directory,
        };
        for profile in [
            super::CandidateCheckProfile::Compile,
            super::CandidateCheckProfile::RustChecks,
        ] {
            for (directory, expected) in [
                (wrong_scope.clone(), SupervisorError::LeaseUnavailable),
                (
                    state_directory.clone(),
                    SupervisorError::InvalidConfiguration,
                ),
            ] {
                let observation = super::run_registered_candidate_check(
                    check_config(directory),
                    engine_store.clone(),
                    &policy,
                    profile,
                    Cancellation::default(),
                )
                .await;
                assert_eq!(observation.err(), Some(expected));
            }
        }

        use crate::{
            agent::AutonomyConfig,
            engine::{
                ExecutionBudget, StageFailure, StageRunner,
                provider_runner::{ProviderStageRunner, UnavailableSupervisor},
                unpublished_candidate_validation_key,
            },
            postgres::Lease,
        };
        let task = store.get(task_id).await.unwrap();
        assert_eq!(task.state, State::Planning);
        let wrong_lease = Lease {
            fencing_token: lease.fencing_token + 1,
            ..lease.clone()
        };
        let validator = super::RegisteredCandidateValidator::new(
            check_config(state_directory.clone()),
            engine_store.clone(),
        );
        let runner = ProviderStageRunner::new(
            AutonomyConfig::approved_mock_defaults(),
            UnavailableSupervisor,
        )
        .with_registered_candidate_validator(validator);
        let hint = LocalCandidateHint {
            operation_key: Uuid::new_v4(),
            task_id,
            attempt: 0,
            original_fencing_token: wrong_lease.fencing_token,
            request_hash: [0x11; 32],
            base_sha: base_sha.into(),
            parent_sha: base_sha.into(),
            candidate_sha: "b".repeat(40),
            result_digest: [0x23; 32],
            model_tokens: 0,
        };
        assert_eq!(
            runner
                .validate_unpublished_candidate(
                    &wrong_lease,
                    unpublished_candidate_validation_key(task_id, 0, State::Implementing),
                    &task,
                    &policy,
                    &hint,
                    ExecutionBudget {
                        remaining_runtime: Duration::from_secs(5),
                        remaining_model_tokens: 0,
                    },
                    Cancellation::default(),
                )
                .await,
            Err(StageFailure::LeaseUnavailable)
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "an unregistered scope or a task outside its implementation stage must not contact Docker"
        );
        let (control, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        assert_eq!(
            control
                .execute(
                    "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' \
                 WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3",
                    &[&task_id, &lease.owner, &lease.fencing_token],
                )
                .await
                .unwrap(),
            1
        );
        assert!(matches!(
            recover_expired_mock_operation(
                &store,
                &lease,
                &wrong_scope,
                &daemon_socket,
                operation_id,
            )
            .await,
            Err(SupervisorError::LeaseUnavailable)
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "a different state scope must not contact Docker"
        );

        let wrong_socket_path = root.0.join("wrong-docker.sock");
        let wrong_listener = UnixListener::bind(&wrong_socket_path).unwrap();
        fs::set_permissions(&wrong_socket_path, fs::Permissions::from_mode(0o600)).unwrap();
        wrong_listener.set_nonblocking(true).unwrap();
        assert!(matches!(
            recover_expired_mock_operation(
                &store,
                &lease,
                &state_directory,
                &wrong_socket_path,
                operation_id,
            )
            .await,
            Err(SupervisorError::Lock)
        ));
        assert_eq!(
            wrong_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "a socket mismatch must be rejected before connecting"
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        let wrong_label_server = fake_rootless_recovery_server(
            &listener,
            &container_id,
            FakeRecoveryInspect::WrongOperationLabel(intent),
        );
        assert!(matches!(
            recover_expired_mock_operation(
                &store,
                &lease,
                &state_directory,
                &daemon_socket,
                operation_id,
            )
            .await,
            Err(SupervisorError::ContainerMismatch)
        ));
        assert_eq!(
            wrong_label_server.join().expect("fake Docker listener"),
            vec![
                ("GET".to_owned(), "/info".to_owned()),
                ("GET".to_owned(), format!("/containers/{container_id}/json")),
            ]
        );

        let no_receipt_server =
            fake_rootless_recovery_server(&listener, &container_id, FakeRecoveryInspect::NotFound);
        assert!(matches!(
            recover_expired_mock_operation(
                &store,
                &lease,
                &state_directory,
                &daemon_socket,
                operation_id,
            )
            .await,
            Err(SupervisorError::AmbiguousContainer)
        ));
        assert_eq!(
            no_receipt_server.join().expect("fake Docker listener"),
            vec![
                ("GET".to_owned(), "/info".to_owned()),
                ("GET".to_owned(), format!("/containers/{container_id}/json")),
            ]
        );

        let receipt_lock = Arc::new(acquire(&state_directory).unwrap());
        fs::write(cgroup.join("cgroup.procs"), b"").unwrap();
        fs::write(cgroup.join("cgroup.events"), b"populated 0\n").unwrap();
        receipt_lock
            .record_container_stop_fixture(intent, &binding, &cgroup_root)
            .unwrap();
        drop(receipt_lock);
        fs::remove_dir_all(&cgroup).unwrap();

        let recovery_server =
            fake_rootless_recovery_server(&listener, &container_id, FakeRecoveryInspect::NotFound);
        let proof = recover_expired_mock_operation(
            &store,
            &lease,
            &state_directory,
            &daemon_socket,
            operation_id,
        )
        .await
        .expect("valid receipt plus matching pinned Docker absence should seal the old scope");
        assert_eq!(
            recovery_server.join().expect("fake Docker listener"),
            vec![
                ("GET".to_owned(), "/info".to_owned()),
                ("GET".to_owned(), format!("/containers/{container_id}/json")),
            ]
        );

        let recovered = store
            .recover(
                task_id,
                "new-worker",
                Duration::from_secs(30),
                &proof,
                &policy,
                &facts,
            )
            .await
            .expect("sealed old worker proof should permit a newer fence");
        assert!(recovered.fencing_token > lease.fencing_token);
        assert!(matches!(
            store
                .prepare_operation(&recovered, operation_id, "plan", &request_hash)
                .await,
            Ok(OperationStatus::Ambiguous)
        ));
        let pending = control
            .query_one(
                "SELECT fencing_token, result FROM orchestrator.task_operations WHERE task_id=$1 AND operation='plan'",
                &[&task_id],
            )
            .await
            .unwrap();
        assert_eq!(pending.get::<_, i64>(0), lease.fencing_token);
        assert_eq!(pending.get::<_, Option<serde_json::Value>>(1), None);
        drop(proof);
        drop(root);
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
            .bind_workspace(other_task)
            .await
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
        let (root, worker, listener) = workspace_test_worker(task);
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
            fs::read_dir(&root.0)
                .expect("read workspace registry directory")
                .all(|entry| !entry
                    .expect("read workspace registry entry")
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
                candidate_profile: super::CandidateCheckProfile::Compile,
                offline_probe: None,
                gateway_socket: None,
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
            assert!(!requests.iter().any(|(method, path)| {
                method == "DELETE"
                    || (method == "POST" && (path.ends_with("/start") || path.contains("/kill")))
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
                candidate_profile: super::CandidateCheckProfile::Compile,
                offline_probe: None,
                gateway_socket: None,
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
            assert!(!requests.iter().any(|(method, path)| {
                method == "DELETE" || (method == "POST" && path.contains("/kill"))
            }));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uncertain_in_flight_create_reconciles_without_starting_or_removing() {
        // The production preflight gate is process-global. Isolate this
        // negative-control fixture from other concurrent Docker observations,
        // rather than weakening the gate or retrying on a busy result.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "supervisor::tests::isolated_uncertain_in_flight_create",
                "--ignored",
                "--nocapture",
            ])
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("start isolated cancellation fixture");
        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        loop {
            if let Some(status) = child.try_wait().expect("observe fixture process") {
                assert!(status.success(), "isolated cancellation fixture failed");
                break;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("isolated cancellation fixture exceeded its watchdog");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run by the isolated cancellation fixture wrapper"]
    async fn isolated_uncertain_in_flight_create() {
        use tokio::sync::oneshot;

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
        let (received_create_tx, received_create_rx) = oneshot::channel();
        let (received_reconciliation_tx, received_reconciliation_rx) = oneshot::channel();
        let (reconciliation_tx, reconciliation_rx) = oneshot::channel();
        let server = thread::spawn(move || {
            // This is a watchdog for a test fixture, not the synchronization
            // mechanism. Phase channels below identify where progress stops.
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

            // A no-candidate observation requires two matching list reads.
            // Respond to both, so the fixture cannot pass on a failed second
            // request or a closed socket.
            let mut received_reconciliation_tx = Some(received_reconciliation_tx);
            for observation in 0..2 {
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
                if observation == 0 {
                    received_reconciliation_tx
                        .take()
                        .expect("first observation signal")
                        .send(())
                        .expect("test is waiting for read-only reconciliation request");
                }
                extra
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
                    )
                    .expect("return empty create reconciliation");
                drop(extra);
            }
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
            candidate_profile: super::CandidateCheckProfile::Compile,
            offline_probe: None,
            gateway_socket: None,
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
        tokio::time::timeout(Duration::from_secs(2), received_create_rx)
            .await
            .expect("fake daemon did not receive create")
            .expect("create fixture stopped");
        run.abort();
        assert!(
            run.await
                .expect_err("caller must be dropped")
                .is_cancelled()
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            received_reconciliation_rx
                .await
                .expect("fixture stopped before reconciliation request");
            reconciliation_rx
                .await
                .expect("fixture stopped before reconciliation response");
        })
        .await
        .expect("owner did not finish read-only reconciliation");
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
        assert_eq!(
            requests
                .iter()
                .filter(|(method, path)| method == "GET" && path.starts_with("/containers/json?"))
                .count(),
            2
        );
        assert!(!requests.iter().any(|(method, path)| {
            method == "DELETE"
                || (method == "POST" && (path.ends_with("/start") || path.contains("/kill")))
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
    #[derive(Clone, Copy)]
    enum FakeRecoveryInspect {
        NotFound,
        WrongOperationLabel(SupervisorIntent),
    }

    #[cfg(target_os = "linux")]
    fn fake_rootless_recovery_server(
        listener: &UnixListener,
        container_id: &str,
        inspect_response: FakeRecoveryInspect,
    ) -> thread::JoinHandle<Vec<(String, String)>> {
        let listener = listener.try_clone().expect("clone fake Docker listener");
        let container_id = container_id.to_owned();
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut requests = Vec::new();
            let mut quiet_since = None;
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        quiet_since = None;
                        let request = read_http_request(stream.try_clone().expect("clone stream"));
                        let (status, body) = if request == ("GET".into(), "/info".into()) {
                            (
                                "200 OK",
                                br#"{"OSType":"linux","SecurityOptions":["name=seccomp","name=rootless"],"CgroupDriver":"systemd","CgroupVersion":"2","MemoryLimit":true,"PidsLimit":true,"CpuCfsPeriod":true,"CpuCfsQuota":true}"#.to_vec(),
                            )
                        } else if request
                            == ("GET".into(), format!("/containers/{container_id}/json"))
                        {
                            match inspect_response {
                                FakeRecoveryInspect::NotFound => ("404 Not Found", Vec::new()),
                                FakeRecoveryInspect::WrongOperationLabel(intent) => {
                                    let labels = BTreeMap::from([
                                        (INTENT_TASK_LABEL.to_owned(), intent.task_id.to_string()),
                                        (
                                            INTENT_OPERATION_LABEL.to_owned(),
                                            Uuid::from_u128(0xdead).to_string(),
                                        ),
                                        (
                                            INTENT_ATTEMPT_LABEL.to_owned(),
                                            intent.attempt.to_string(),
                                        ),
                                        (
                                            INTENT_FENCING_LABEL.to_owned(),
                                            intent.fencing_token.to_string(),
                                        ),
                                    ]);
                                    (
                                        "200 OK",
                                        serde_json::to_vec(&json!({
                                            "Id": container_id,
                                            "Config": {"Labels": labels},
                                            "State": {
                                                "Status": "running",
                                                "Running": true,
                                                "Pid": 0
                                            }
                                        }))
                                        .expect("encode mismatched inspect"),
                                    )
                                }
                            }
                        } else {
                            ("500 Internal Server Error", Vec::new())
                        };
                        requests.push(request);
                        write!(
                            stream,
                            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .expect("write fake Docker response header");
                        stream.write_all(&body).expect("write fake Docker response");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        if requests.len() >= 2 {
                            quiet_since.get_or_insert_with(Instant::now);
                            if quiet_since
                                .is_some_and(|start| start.elapsed() >= Duration::from_millis(250))
                            {
                                break;
                            }
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("fake Docker listener failed: {error}"),
                }
            }
            requests
        })
    }

    #[cfg(target_os = "linux")]
    fn read_http_request(stream: std::os::unix::net::UnixStream) -> (String, String) {
        let (method, path, _) = read_http_request_body(stream);
        (method, path)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn read_http_request_body(
        mut stream: std::os::unix::net::UnixStream,
    ) -> (String, String, Vec<u8>) {
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("bound fake daemon read");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("bound fake daemon write");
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
        (method, path, request_body)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn full_inspect(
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
                "Tty": false,
                "OpenStdin": true,
                "StdinOnce": true,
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
                "LogConfig": {"Type": "none"},
                "PidMode": "",
                "IpcMode": "private",
                "UTSMode": "",
                "AutoRemove": false,
                "Binds": null,
                "Mounts": [
                    {"Type": "bind", "Source": source, "Target": "/source", "ReadOnly": true, "BindOptions": {"Propagation": "rprivate", "NonRecursive": true}},
                    {"Type": "bind", "Source": workspace, "Target": "/workspace", "ReadOnly": true, "BindOptions": {"Propagation": "rprivate", "NonRecursive": true}},
                    {"Type": "bind", "Source": gate, "Target": super::GATE_PATH, "ReadOnly": true, "BindOptions": {"Propagation": "rprivate", "NonRecursive": true}}
                ],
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
                {"Type": "bind", "Source": source, "Destination": "/source", "Mode": "", "RW": false, "Propagation": "rprivate"},
                {"Type": "bind", "Source": workspace, "Destination": "/workspace", "Mode": "", "RW": false, "Propagation": "rprivate"},
                {"Type": "bind", "Source": gate, "Destination": super::GATE_PATH, "Mode": "", "RW": false, "Propagation": "rprivate"}
            ]
        })
    }

    pub(super) struct TempDirectory(PathBuf);

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

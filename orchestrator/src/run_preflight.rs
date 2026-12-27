//! Fail-closed preflight for the `run` and `resume` commands.
//!
//! The preflight binds the operator policy to the fixed autonomy settings and
//! to the production provider runner, then checks every role's route before any
//! credential, database, GitHub, or provider access. It never authorizes a
//! route and never starts a process. This build wires only the explicit
//! `UnavailableSupervisor`, so the production preflight always stops before
//! execution.

use std::fmt;

use crate::{
    agent::{AutonomyConfig, ConfigError},
    engine::{
        StageRunner,
        provider_runner::{ProviderStageRunner, UnavailableSupervisor},
    },
    policy::PolicyBundle,
};

/// Static, secret-free reasons the preflight refused to continue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunPreflightError {
    /// The autonomy settings derived from the policy are not the approved values.
    InvalidAutonomy,
    /// At least one Plan, Implement, or Review role has no authorized route.
    RoutesUnavailable,
    /// Every route check passed, but this build does not connect run/resume to
    /// the task store, GitHub evidence, and a production supervisor.
    ExecutionNotConnected,
}

impl fmt::Display for RunPreflightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidAutonomy => "the autonomy settings are not the approved values",
            Self::RoutesUnavailable => {
                "no authorized provider route is available; the production provider supervisor is not connected"
            }
            Self::ExecutionNotConnected => {
                "run/resume execution is not connected to a production worker in this build"
            }
        })
    }
}

impl std::error::Error for RunPreflightError {}

/// Runs the preflight with the production runner of this build.
///
/// `PolicyBundle::load` already enforces the `develop` base branch and the
/// fixed attempt limit, so the bundle is not checked again here; the Engine
/// still applies its own execution-policy check after this preflight.
///
/// The result is always an error while only `UnavailableSupervisor` exists.
/// Callers must treat any error as a refusal to read credentials, connect to
/// the database or GitHub, claim a lease, or start a provider.
pub fn production_run_preflight(bundle: &PolicyBundle) -> Result<(), RunPreflightError> {
    let runner = ProviderStageRunner::from_policy(bundle, UnavailableSupervisor);
    check_runner(&runner)?;
    Err(RunPreflightError::ExecutionNotConnected)
}

/// The only supported entry modes. Neither mode can recover an expired
/// worker without separate supervisor-issued stop evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunMode {
    Run,
    Resume,
}

/// Connect an operator-supplied provider supervisor to the real task store,
/// immutable policy, GitHub evidence and registered input/worker preparation.
/// This function does not load credentials, create tokens, or grant route
/// authorization. The caller owns the trusted database connection, source
/// repository, private lock and disclosure registry. No automatic merge or
/// post-merge Issue close is enabled.
#[cfg(target_os = "linux")]
pub struct ConnectedExecutionConfig {
    pub store: crate::engine::PostgresEngineStore,
    pub bundle: PolicyBundle,
    pub github_token: String,
    pub repository_root: std::path::PathBuf,
    pub evidence_workspace_root: std::path::PathBuf,
    pub worker: crate::provider_task_input::ProviderWorkerConfig,
    pub lock: std::sync::Arc<crate::supervisor_lock::SupervisorLock>,
    pub registry: crate::provider_task_input::PinnedIssueDisclosures,
    pub candidate_validator: crate::supervisor::RegisteredCandidateCompileConfig,
    pub published_validator: crate::supervisor::PublishedRevisionConfig,
    pub lease_ttl: std::time::Duration,
}

/// No recovery is authorized by a run/resume command alone.
#[cfg(target_os = "linux")]
struct NoRecoveryAuthority;

#[cfg(target_os = "linux")]
impl crate::postgres::RecoveryVerifier for NoRecoveryAuthority {
    fn verify_stopped(&self, _: uuid::Uuid, _: &str, _: i64) -> Option<serde_json::Value> {
        None
    }
}

#[cfg(target_os = "linux")]
struct RegisteredOnlyPrompt;

#[cfg(target_os = "linux")]
impl crate::engine::provider_runner::TaskPromptSource for RegisteredOnlyPrompt {
    async fn task_prompt(
        &self,
        _: &crate::postgres::Lease,
        _: crate::agent::AgentRequest,
        _: &crate::domain::TaskRecord,
    ) -> Result<String, crate::agent::Failure> {
        // The registered input path must do the disclosure and lease checks.
        Err(crate::agent::Failure::Unavailable)
    }
}

/// Compose the rootless supervisor with the Engine's per-dispatch prepared
/// worker rather than creating a second worker with an unacquired lease. Live
/// routes still refuse before dispatch until an independently verified
/// credential boundary exists. This does not enable the public CLI by itself.
#[cfg(target_os = "linux")]
pub async fn run_connected_rootless(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    routes: Vec<crate::supervisor::LiveProviderRoute>,
    candidates: Option<crate::engine::provider_runner::LiveCandidateRepository>,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    if candidates
        .as_ref()
        .is_some_and(|candidate| candidate.repository != config.repository_root)
    {
        return Err(crate::engine::EngineError::InvalidConfiguration);
    }
    let supervisor = crate::engine::provider_runner::RootlessProviderSupervisor::new_registered(
        routes,
        candidates,
        RegisteredOnlyPrompt,
    )
    .map_err(|_| crate::engine::EngineError::InvalidConfiguration)?;
    run_connected(mode, task_id, owner, config, supervisor).await
}

/// Operator-selected source scope and separately qualified egress for one
/// read-only role. The profile cannot be supplied by a task.
#[cfg(target_os = "linux")]
pub struct ToolFreeReadRole {
    pub stage: crate::agent::AgentStage,
    pub source_scope: crate::source_context::PinnedSourceContext,
    pub route: crate::supervisor::ToolFreeInferenceRoute,
}

/// Complete, operator-selected native composition. Construction grants no
/// model or host authorization: each runtime's image, OCI and local daemon
/// qualification remains an independent deployment prerequisite.
#[cfg(target_os = "linux")]
pub struct NativeToolFreeRuntimeSet {
    pub plan: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
    pub review: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
    pub inference: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
    pub apply: std::sync::Arc<crate::containerd_cli_transport::NativePatchApplyRuntime>,
    pub validation: std::sync::Arc<crate::containerd_cli_transport::NativeValidationRuntime>,
}

#[cfg(target_os = "linux")]
struct NativeApplyAndValidation {
    inference: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
    apply: std::sync::Arc<crate::containerd_cli_transport::NativePatchApplyRuntime>,
    validation: std::sync::Arc<crate::containerd_cli_transport::NativeValidationRuntime>,
}

/// Compose the explicitly isolated patch-only Implement transport with the
/// same registered Engine and operator policy. Plan and Review must still
/// independently pass their own stage route checks before any task starts.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub async fn run_connected_rootless_with_patch_route(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    routes: Vec<crate::supervisor::LiveProviderRoute>,
    candidates: crate::engine::provider_runner::LiveCandidateRepository,
    source_scope: crate::source_context::PinnedSourceContext,
    inference_route: crate::supervisor::ToolFreeInferenceRoute,
    read_roles: Vec<ToolFreeReadRole>,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    run_connected_rootless_patch_backend(
        mode,
        task_id,
        owner,
        config,
        routes,
        candidates,
        source_scope,
        inference_route,
        read_roles,
        None,
        None,
        None,
    )
    .await
}

/// Explicit native Review selection for the registered tool-free composition.
/// No other role is implicitly migrated and no Docker fallback is permitted
/// for Review. The CLI still requires independently qualified operator wiring.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub async fn run_connected_rootless_with_native_review(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    routes: Vec<crate::supervisor::LiveProviderRoute>,
    candidates: crate::engine::provider_runner::LiveCandidateRepository,
    source_scope: crate::source_context::PinnedSourceContext,
    inference_route: crate::supervisor::ToolFreeInferenceRoute,
    read_roles: Vec<ToolFreeReadRole>,
    review_runtime: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    if !read_roles
        .iter()
        .any(|role| role.stage == crate::agent::AgentStage::Review)
    {
        return Err(crate::engine::EngineError::InvalidConfiguration);
    }
    run_connected_rootless_patch_backend(
        mode,
        task_id,
        owner,
        config,
        routes,
        candidates,
        source_scope,
        inference_route,
        read_roles,
        Some(review_runtime),
        None,
        None,
    )
    .await
}

/// Explicit native Plan and Review routes. Implement remains separately
/// configured; absence or mismatch of either read route blocks this composition.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub async fn run_connected_rootless_with_native_reads(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    routes: Vec<crate::supervisor::LiveProviderRoute>,
    candidates: crate::engine::provider_runner::LiveCandidateRepository,
    source_scope: crate::source_context::PinnedSourceContext,
    inference_route: crate::supervisor::ToolFreeInferenceRoute,
    read_roles: Vec<ToolFreeReadRole>,
    review_runtime: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
    plan_runtime: std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    if ![
        crate::agent::AgentStage::Review,
        crate::agent::AgentStage::Plan,
    ]
    .iter()
    .all(|stage| read_roles.iter().any(|role| role.stage == *stage))
    {
        return Err(crate::engine::EngineError::InvalidConfiguration);
    }
    run_connected_rootless_patch_backend(
        mode,
        task_id,
        owner,
        config,
        routes,
        candidates,
        source_scope,
        inference_route,
        read_roles,
        Some(review_runtime),
        Some(plan_runtime),
        None,
    )
    .await
}

/// Connect all native stages to the Engine through one target and one
/// durable worker lease. No fallback to a Docker worker is admitted. This
/// does not enable the public CLI's still-closed production route loader.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub async fn run_connected_rootless_with_full_native(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    candidates: crate::engine::provider_runner::LiveCandidateRepository,
    source_scope: crate::source_context::PinnedSourceContext,
    inference_route: crate::supervisor::ToolFreeInferenceRoute,
    read_roles: Vec<ToolFreeReadRole>,
    native: NativeToolFreeRuntimeSet,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    use crate::{
        agent::AgentStage, engine::EngineError, native_claude_channel_worker::NativeReadRole,
    };
    let target = native.plan.target().fingerprint();
    if native.plan.role() != NativeReadRole::CodexPlan
        || native.review.role() != NativeReadRole::ClaudeReview
        || native.inference.role() != NativeReadRole::CodexPatchInference
        || native.review.target().fingerprint() != target
        || native.inference.target().fingerprint() != target
        || native.apply.target().fingerprint() != target
        || native.validation.target().fingerprint() != target
        // Implement stages into the registered state directory. An
        // independently reopened candidate must use that exact root.
        || config.candidate_validator.staging_directory != config.worker.state_directory
        || read_roles.len() != 2
        || ![AgentStage::Plan, AgentStage::Review]
            .iter()
            .all(|stage| read_roles.iter().any(|role| role.stage == *stage))
    {
        return Err(EngineError::InvalidConfiguration);
    }
    run_connected_rootless_patch_backend(
        mode,
        task_id,
        owner,
        config,
        Vec::new(),
        candidates,
        source_scope,
        inference_route,
        read_roles,
        Some(native.review),
        Some(native.plan),
        Some(NativeApplyAndValidation {
            inference: native.inference,
            apply: native.apply,
            validation: native.validation,
        }),
    )
    .await
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_connected_rootless_patch_backend(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    routes: Vec<crate::supervisor::LiveProviderRoute>,
    candidates: crate::engine::provider_runner::LiveCandidateRepository,
    source_scope: crate::source_context::PinnedSourceContext,
    inference_route: crate::supervisor::ToolFreeInferenceRoute,
    read_roles: Vec<ToolFreeReadRole>,
    native_review: Option<std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>>,
    native_plan: Option<std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>>,
    native_apply_validation: Option<NativeApplyAndValidation>,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    // A deployment scope for a different task is not a route to this one.
    // Reject it before constructing the runner or claiming a database lease.
    // The provider scope continues to recheck the operation and source SHA.
    if candidates.repository != config.repository_root
        || !source_scopes_match_task(
            task_id,
            &source_scope,
            read_roles.iter().map(|role| &role.source_scope),
        )
    {
        return Err(crate::engine::EngineError::InvalidConfiguration);
    }
    let mut supervisor =
        crate::engine::provider_runner::RootlessProviderSupervisor::new_registered(
            routes,
            Some(candidates),
            RegisteredOnlyPrompt,
        )
        .and_then(|supervisor| {
            supervisor.with_tool_free_patch(source_scope, config.bundle.clone(), inference_route)
        })
        .map_err(|_| crate::engine::EngineError::InvalidConfiguration)?;
    for role in read_roles {
        supervisor = supervisor
            .with_tool_free_read(
                role.stage,
                role.source_scope,
                config.bundle.clone(),
                role.route,
            )
            .map_err(|_| crate::engine::EngineError::InvalidConfiguration)?;
    }
    run_connected_backend(
        mode,
        task_id,
        owner,
        config,
        supervisor,
        native_review,
        native_plan,
        native_apply_validation,
    )
    .await
}

#[cfg(target_os = "linux")]
fn source_scopes_match_task<'a>(
    task_id: uuid::Uuid,
    implement: &crate::source_context::PinnedSourceContext,
    mut reads: impl Iterator<Item = &'a crate::source_context::PinnedSourceContext>,
) -> bool {
    implement.matches_task(task_id) && reads.all(|scope| scope.matches_task(task_id))
}

/// Actual Engine composition for a connected, independently authorized
/// supervisor. In this build no such production supervisor exists; the CLI
/// still refuses before credential access. In particular, an offline worker
/// must not be substituted for an authorized provider supervisor.
#[cfg(target_os = "linux")]
pub async fn run_connected<S: crate::engine::provider_runner::ProviderSupervisor>(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    supervisor: S,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    run_connected_backend(mode, task_id, owner, config, supervisor, None, None, None).await
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_connected_backend<S: crate::engine::provider_runner::ProviderSupervisor>(
    mode: RunMode,
    task_id: uuid::Uuid,
    owner: &str,
    config: ConnectedExecutionConfig,
    supervisor: S,
    native_review: Option<std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>>,
    native_plan: Option<std::sync::Arc<crate::containerd_cli_transport::NativeReviewRuntime>>,
    native_apply_validation: Option<NativeApplyAndValidation>,
) -> Result<crate::engine::StepResult, crate::engine::EngineError> {
    use crate::{
        engine::{Engine, EngineError},
        github::GitHubAdapter,
        github_evidence::GitHubEvidenceSource,
        provider_task_input::RegisteredProviderInput,
    };
    if task_id.is_nil()
        || owner.trim().is_empty()
        || config.lease_ttl.is_zero()
        || config.repository_root != config.worker.repository
        || config.repository_root != config.candidate_validator.repository
        || config.repository_root != config.published_validator.repository
        || config.worker.state_directory != config.candidate_validator.state_directory
        || config.worker.state_directory != config.published_validator.state_directory
        || (native_apply_validation.is_none()
            && (config.worker.daemon_socket != config.candidate_validator.daemon_socket
                || config.worker.daemon_socket != config.published_validator.daemon_socket))
    {
        return Err(EngineError::InvalidConfiguration);
    }
    let adapter = GitHubAdapter::new(config.bundle.github_policy().clone(), &config.github_token)
        .map_err(|_| EngineError::InvalidConfiguration)?;
    let evidence = GitHubEvidenceSource::new(
        &config.bundle,
        &config.github_token,
        &config.repository_root,
        &config.evidence_workspace_root,
    )
    .map_err(|_| EngineError::InvalidConfiguration)?;
    let mut candidate_validator = crate::supervisor::RegisteredCandidateValidator::new(
        config.candidate_validator,
        config.store.clone(),
    )
    .with_shared_lock(std::sync::Arc::clone(&config.lock));
    let mut published_validator = crate::supervisor::PublishedRevisionValidator::new(
        config.published_validator,
        config.store.clone(),
        std::sync::Arc::clone(&config.lock),
    );
    let mut input = RegisteredProviderInput::new(
        config.store.clone(),
        config.lock,
        adapter,
        config.bundle.clone(),
        config.registry,
        config.worker,
    )
    .map_err(|_| EngineError::InvalidConfiguration)?;
    if let Some(runtime) = native_review {
        input = input
            .with_native_review_runtime(runtime)
            .map_err(|_| EngineError::InvalidConfiguration)?;
    }
    if let Some(runtime) = native_plan {
        input = input
            .with_native_plan_runtime(runtime)
            .map_err(|_| EngineError::InvalidConfiguration)?;
    }
    if let Some(native) = native_apply_validation {
        input = input
            .with_native_implement_runtime(native.inference, native.apply)
            .map_err(|_| EngineError::InvalidConfiguration)?;
        candidate_validator = candidate_validator
            .with_native_runtime(std::sync::Arc::clone(&native.validation))
            .map_err(|_| EngineError::InvalidConfiguration)?;
        published_validator = published_validator
            .with_native_runtime(native.validation)
            .map_err(|_| EngineError::InvalidConfiguration)?;
    }
    let runner = ProviderStageRunner::from_policy(&config.bundle, supervisor)
        .with_registered_input(input)
        .with_registered_candidate_validator(candidate_validator)
        .with_published_revision_validator(published_validator);
    check_runner(&runner).map_err(|_| EngineError::InvalidConfiguration)?;
    let engine = Engine {
        store: config.store,
        policies: config.bundle,
        evidence,
        runner,
        recovery: NoRecoveryAuthority,
        mock_github: None,
        lease_ttl: config.lease_ttl,
    };
    match mode {
        RunMode::Run => engine.run_one(task_id, owner).await,
        RunMode::Resume => engine.resume(task_id, owner).await,
    }
}

/// Mirrors the Engine's runner validation, in the same order, without a store.
fn check_runner(runner: &impl StageRunner) -> Result<(), RunPreflightError> {
    match runner.validate_configuration() {
        Ok(()) => {}
        Err(ConfigError::ProviderUnavailable) => return Err(RunPreflightError::RoutesUnavailable),
        Err(_) => return Err(RunPreflightError::InvalidAutonomy),
    }
    if !runner.supports_cancellation() {
        return Err(RunPreflightError::InvalidAutonomy);
    }
    let approved = AutonomyConfig::approved_mock_defaults();
    if runner.agent_roles() != (approved.implementer, approved.reviewer) {
        return Err(RunPreflightError::InvalidAutonomy);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        agent::{AgentRequest, Failure, Provider},
        domain::TaskRecord,
        engine::provider_runner::{ProviderSupervisor, sealed},
        postgres::Lease,
    };
    use uuid::Uuid;

    const VALID_POLICY: &str = r#"{
        "version": 1,
        "repository": "org/repo",
        "base_branch": "develop",
        "base_sha": "0123456789012345678901234567890123456789",
        "head_repository": "org/repo",
        "head_ref_prefix": "orchestrator",
        "pull_author": "orchestrator-bot",
        "allowed_assignee": "codex-worker",
        "required_checks": [{"name":"ci", "app_id": 42}],
        "minimum_approvals": 1,
        "validation_check": "ci",
        "limits": {"max_attempts": 3, "max_runtime_seconds": 600, "max_model_tokens": 10000}
    }"#;

    /// Test-only supervisor that authorizes only the listed roles and never
    /// reads task text, dispatches, or stops anything.
    struct RouteOnlySupervisor(Vec<Provider>);

    impl sealed::Sealed for RouteOnlySupervisor {}

    impl ProviderSupervisor for RouteOnlySupervisor {
        fn check_authorized_route(&self, provider: Provider) -> Result<(), Failure> {
            if self.0.contains(&provider) {
                Ok(())
            } else {
                Err(Failure::Unavailable)
            }
        }

        async fn task_prompt(
            &self,
            _: &Lease,
            _: AgentRequest,
            _: &TaskRecord,
        ) -> Result<String, Failure> {
            Err(Failure::Unavailable)
        }

        async fn stop_and_verify(&self, _: &Lease, _: Uuid) -> Result<(), ()> {
            Err(())
        }
    }

    fn bundle(policy: &str) -> PolicyBundle {
        PolicyBundle::parse(policy.as_bytes()).expect("fixture policy parses")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn connected_preflight_rejects_another_tasks_scope_in_each_role() {
        use crate::{agent::AgentStage, source_context::PinnedSourceContext};
        use sha3::{Digest, Sha3_256};
        let task = Uuid::new_v4();
        let other = Uuid::new_v4();
        let make_scope = |task_id, provider, stage| {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "version": 1, "configuration_fingerprint": "04".repeat(32),
                "task_id": task_id, "provider": provider, "stage": stage,
                "source_sha": "a".repeat(40), "expires_unix_seconds": u64::MAX,
                "files": [{"path": "lib.rs", "sha3_256": "01".repeat(32)}]
            }))
            .unwrap();
            PinnedSourceContext::parse(&bytes, Sha3_256::digest(&bytes).into()).unwrap()
        };
        let implement = make_scope(task, Provider::Codex, AgentStage::Implement);
        let plan = make_scope(task, Provider::Codex, AgentStage::Plan);
        let review = make_scope(task, Provider::Claude, AgentStage::Review);
        assert!(source_scopes_match_task(
            task,
            &implement,
            [&plan, &review].into_iter()
        ));
        assert!(!source_scopes_match_task(
            Uuid::nil(),
            &implement,
            [&plan, &review].into_iter()
        ));
        for (stage, provider) in [
            (AgentStage::Implement, Provider::Codex),
            (AgentStage::Plan, Provider::Codex),
            (AgentStage::Review, Provider::Claude),
        ] {
            let wrong = make_scope(other, provider, stage);
            let (i, p, r) = match stage {
                AgentStage::Implement => (&wrong, &plan, &review),
                AgentStage::Plan => (&implement, &wrong, &review),
                AgentStage::Review => (&implement, &plan, &wrong),
                AgentStage::Validate => unreachable!(),
            };
            assert!(!source_scopes_match_task(task, i, [p, r].into_iter()));
        }
    }

    #[test]
    fn production_preflight_refuses_because_no_route_is_authorized() {
        assert_eq!(
            production_run_preflight(&bundle(VALID_POLICY)),
            Err(RunPreflightError::RoutesUnavailable)
        );
    }

    #[test]
    fn every_role_needs_its_own_route() {
        let settings = bundle(VALID_POLICY).autonomy_config();
        for authorized in [
            vec![],
            vec![Provider::Codex],
            vec![Provider::Claude],
            vec![Provider::DeepSeekHarness, Provider::Claude],
        ] {
            let runner =
                ProviderStageRunner::new(settings.clone(), RouteOnlySupervisor(authorized));
            assert_eq!(
                check_runner(&runner),
                Err(RunPreflightError::RoutesUnavailable)
            );
        }
        let runner = ProviderStageRunner::new(
            settings,
            RouteOnlySupervisor(vec![Provider::Codex, Provider::Claude]),
        );
        assert_eq!(check_runner(&runner), Ok(()));
    }

    #[test]
    fn deepseek_planner_needs_its_route_in_addition_to_codex_and_claude() {
        let policy = VALID_POLICY
            .replace("\"version\": 1", "\"version\": 2")
            .replace(
                "\"limits\"",
                "\"planner\": \"deepseek_harness\", \"limits\"",
            );
        let settings = bundle(&policy).autonomy_config();
        assert_eq!(settings.planner, Provider::DeepSeekHarness);
        let runner = ProviderStageRunner::new(
            settings.clone(),
            RouteOnlySupervisor(vec![Provider::Codex, Provider::Claude]),
        );
        assert_eq!(
            check_runner(&runner),
            Err(RunPreflightError::RoutesUnavailable)
        );
        let runner = ProviderStageRunner::new(
            settings,
            RouteOnlySupervisor(vec![
                Provider::DeepSeekHarness,
                Provider::Codex,
                Provider::Claude,
            ]),
        );
        assert_eq!(check_runner(&runner), Ok(()));
    }

    #[test]
    fn unapproved_autonomy_is_refused_before_any_route_check() {
        let mut settings = AutonomyConfig::approved_mock_defaults();
        settings.allow_extra_api_billing = true;
        let runner = ProviderStageRunner::new(
            settings,
            RouteOnlySupervisor(vec![Provider::Codex, Provider::Claude]),
        );
        assert_eq!(
            check_runner(&runner),
            Err(RunPreflightError::InvalidAutonomy)
        );
    }

    #[test]
    fn messages_are_static_and_name_no_secret_or_input() {
        for error in [
            RunPreflightError::InvalidAutonomy,
            RunPreflightError::RoutesUnavailable,
            RunPreflightError::ExecutionNotConnected,
        ] {
            let message = error.to_string();
            assert!(!message.is_empty());
            assert!(!message.contains("org/repo"));
        }
    }
}

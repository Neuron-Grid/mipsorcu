//! Connects fenced Engine stages to the supported provider protocols.
//!
//! Provider commands may only be dispatched by a sealed supervisor. The
//! default implementation never authorizes a provider route. On Linux,
//! [`RootlessProviderSupervisor`] authorizes only operator-configured routes
//! and runs them in the rootless worker with an independent stop proof.

use std::{future::Future, sync::Arc, time::Duration};

use super::{
    CiRepairContext, ExecutionBudget, ProviderStageContext, RepairProof, Stage, StageExecution,
    StageFailure, StageOutput, StageRunner, operation_key, provider_name, request_hash,
    valid_git_sha,
};
use crate::{
    agent::{
        AgentRequest, AgentRole, AgentStage, AutonomyConfig, Cancellation, ConfigError, Failure,
        Outcome, Provider,
    },
    artifact_receiver::StagedCandidateCommit,
    domain::{ObservedFacts, State, TaskRecord, TrustedPolicy},
    policy::TokenBudgetMode,
    postgres::{Lease, LocalCandidateHint},
    provider_protocol::{PreparedProviderCommand, ProviderOutput, ProviderProtocol},
};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

#[cfg(target_os = "linux")]
use crate::supervisor::{
    PublishedRevisionValidator, RegisteredCandidateValidator, SupervisorError,
};

#[cfg(target_os = "linux")]
#[path = "rootless_supervisor.rs"]
mod rootless_supervisor;
#[cfg(target_os = "linux")]
pub use rootless_supervisor::{
    LiveCandidateRepository, RootlessProviderSupervisor, TaskPromptSource,
};

pub(crate) mod sealed {
    pub trait Sealed {}
}

/// Private subprocess output from the independently stopped invocation.
/// The implementation must capture bounded bytes and avoid logging or persisting them.
pub struct StoppedProviderOutput {
    pub request: AgentRequest,
    pub fencing_token: i64,
    pub stdout: Vec<u8>,
    pub final_message: Option<Vec<u8>>,
    pub exit_success: bool,
    /// Data-only Codex response after independently stopped inference and
    /// patch application. Mutually exclusive with raw stdout/final_message.
    #[cfg(target_os = "linux")]
    pub(crate) patch_result: Option<crate::codex_adapter::CodexPatchResult>,
    /// Candidate observed independently from private staging and a trusted
    /// local Git object store after Implement.
    pub observed_candidate: Option<StagedCandidateCommit>,
}

/// The exact prepared invocation and source revision expected by the Engine.
/// The supervisor must independently verify its live lease, route, and mounted
/// source. This expectation alone grants no authority to execute.
pub struct ProviderDispatch<'a> {
    lease: &'a Lease,
    command: Arc<PreparedProviderCommand>,
    base_sha: &'a str,
    source_sha: &'a str,
    request_hash: [u8; 32],
    token_budget_mode: TokenBudgetMode,
    #[cfg(target_os = "linux")]
    stage: Stage,
    #[cfg(target_os = "linux")]
    task: &'a TaskRecord,
    #[cfg(target_os = "linux")]
    prepared_worker: Option<crate::supervisor::PreparedProviderBackend>,
    #[cfg(target_os = "linux")]
    operator_configuration_fingerprint: Option<[u8; 32]>,
}

impl<'a> ProviderDispatch<'a> {
    fn new(
        lease: &'a Lease,
        command: Arc<PreparedProviderCommand>,
        base_sha: &'a str,
        source_sha: &'a str,
        task: &'a TaskRecord,
        stage: Stage,
    ) -> Self {
        Self {
            lease,
            command,
            base_sha,
            source_sha,
            request_hash: request_hash(task, stage),
            token_budget_mode: TokenBudgetMode::Strict,
            #[cfg(target_os = "linux")]
            stage,
            #[cfg(target_os = "linux")]
            task,
            #[cfg(target_os = "linux")]
            prepared_worker: None,
            #[cfg(target_os = "linux")]
            operator_configuration_fingerprint: None,
        }
    }

    /// The independently registered, source-bound worker selected before task
    /// text was read. Its presence does not authorize any model route.
    #[cfg(target_os = "linux")]
    pub fn prepared_worker(&self) -> Option<&crate::supervisor::RootlessMockWorker> {
        match self.prepared_worker.as_ref()? {
            crate::supervisor::PreparedProviderBackend::Docker(worker) => Some(worker),
            crate::supervisor::PreparedProviderBackend::NativeRead(_)
            | crate::supervisor::PreparedProviderBackend::NativeImplement(_) => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepared_native_read(&self) -> Option<&crate::supervisor::NativePreparedRead> {
        match self.prepared_worker.as_ref()? {
            crate::supervisor::PreparedProviderBackend::NativeRead(worker) => Some(worker),
            crate::supervisor::PreparedProviderBackend::Docker(_)
            | crate::supervisor::PreparedProviderBackend::NativeImplement(_) => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepared_native_implement(
        &self,
    ) -> Option<&crate::supervisor::NativePreparedImplement> {
        match self.prepared_worker.as_ref()? {
            crate::supervisor::PreparedProviderBackend::NativeImplement(worker) => Some(worker),
            _ => None,
        }
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn operator_configuration_fingerprint(&self) -> Option<[u8; 32]> {
        self.operator_configuration_fingerprint
    }

    pub fn token_budget_mode(&self) -> TokenBudgetMode {
        self.token_budget_mode
    }

    pub fn lease(&self) -> &Lease {
        self.lease
    }

    pub fn command(&self) -> &PreparedProviderCommand {
        &self.command
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn retained_command(&self) -> Arc<PreparedProviderCommand> {
        Arc::clone(&self.command)
    }

    pub fn base_sha(&self) -> &str {
        self.base_sha
    }

    pub fn source_sha(&self) -> &str {
        self.source_sha
    }

    /// Matches the Engine operation reservation. This hash covers task metadata
    /// only and does not attest to the prompt or the execution route.
    pub fn request_hash(&self) -> &[u8; 32] {
        &self.request_hash
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn pending_operation(&self) -> crate::postgres::PendingWorkerOperation {
        let request = self.command.request();
        crate::postgres::PendingWorkerOperation {
            operation_id: request.operation_id,
            stage: self.stage,
            request_hash: self.request_hash,
            task_state: self.task.state,
            attempt: request.attempt,
            issue_number: self.task.issue_number,
            base_sha: self.task.base_sha.clone(),
            head_sha: self.task.head_sha.clone(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn matches_source_snapshot(
        &self,
        source: &crate::source_snapshot::SourceSnapshot,
    ) -> bool {
        source.task_id() == self.lease.task_id
            && source.commit_sha().eq_ignore_ascii_case(self.source_sha)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn for_test(
        lease: &'a Lease,
        command: &Arc<PreparedProviderCommand>,
        base_sha: &'a str,
        source_sha: &'a str,
        task: &'a TaskRecord,
        stage: Stage,
    ) -> Self {
        Self::new(
            lease,
            Arc::clone(command),
            base_sha,
            source_sha,
            task,
            stage,
        )
    }
}

pub trait ProviderSupervisor: sealed::Sealed + Sync {
    /// Check trusted, current route authorization before accessing task text.
    /// This is a local check of independently established authentication and
    /// operator-selected route and execution authority, with no request to the provider.
    /// Subscription classification and usage allowance administration are not
    /// orchestrator responsibilities.
    fn check_authorized_route(&self, provider: Provider) -> Result<(), Failure>;

    /// Existing supervisors must explicitly implement the dev-only
    /// post-usage execution semantics. Never silently fall back to a strict
    /// supervisor that cannot preserve and account for observed usage.
    fn check_authorized_route_for_mode(
        &self,
        provider: Provider,
        mode: TokenBudgetMode,
    ) -> Result<(), Failure> {
        match mode {
            TokenBudgetMode::Strict => self.check_authorized_route(provider),
            TokenBudgetMode::DevelopmentPostUsage => Err(Failure::Unavailable),
        }
    }

    /// A provider can have different credentials and isolation boundaries for
    /// Plan, Implement and Review. Role authorization must be checked even
    /// when two roles use the same provider. The compatibility default keeps
    /// existing strictly authorized transports unchanged.
    fn check_authorized_stage(
        &self,
        provider: Provider,
        _stage: AgentStage,
        mode: TokenBudgetMode,
    ) -> Result<(), Failure> {
        self.check_authorized_route_for_mode(provider, mode)
    }

    /// Read task text for this exact lease and request. Bind Review and Repair
    /// inputs to the current task head. The prompt remains untrusted and private.
    fn task_prompt(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
    ) -> impl Future<Output = Result<String, Failure>> + Send;

    /// Verify a live, fenced repair operation and its clean, isolated
    /// workspace at the task's exact head, without a provider invocation.
    fn verify_repair_workspace(
        &self,
        _lease: &Lease,
        _operation_id: Uuid,
        _task: &TaskRecord,
        _policy: &TrustedPolicy,
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        async { Err(Failure::Unavailable) }
    }

    /// Before forwarding these exact untrusted findings to Codex, verify that
    /// an independent, operator-controlled disclosure policy permits it. Task
    /// metadata and the findings themselves cannot grant that permission. Keep
    /// the text private and reject if the trusted policy is unavailable.
    fn authorize_review_findings(
        &self,
        _lease: &Lease,
        _operation_id: Uuid,
        _task: &TaskRecord,
        _findings: &[String],
    ) -> impl Future<Output = Result<(), Failure>> + Send {
        async { Err(Failure::Unavailable) }
    }

    /// Legacy entry point without a bound source revision. Engine dispatch
    /// requires `execute_bound`.
    fn execute(
        &self,
        _lease: &Lease,
        _command: &PreparedProviderCommand,
        _budget: ExecutionBudget,
        _cancellation: Cancellation,
    ) -> impl Future<Output = Result<StoppedProviderOutput, Failure>> + Send {
        async { Err(Failure::Unavailable) }
    }

    /// Recheck the operator-authorized route, source, and live lease at dispatch.
    /// Strict mode rejects a launch without a hard remaining token ceiling.
    /// DevelopmentPostUsage instead requires fixed time/call limits and
    /// fail-closed measured usage. The supervisor must independently verify
    /// those controls, not infer authority from the provider's payment plan.
    /// Own the isolated process tree independently of this future, enforce
    /// the time limit and cancellation, and return output only after stop.
    /// Preserve reported usage if an authorized route violates its ceiling,
    /// so the Engine can record the overrun and pause the task.
    fn execute_bound(
        &self,
        _dispatch: ProviderDispatch<'_>,
        _budget: ExecutionBudget,
        _cancellation: Cancellation,
    ) -> impl Future<Output = Result<StoppedProviderOutput, Failure>> + Send {
        async { Err(Failure::Unavailable) }
    }

    /// Independently validate the implementation candidate described by an
    /// untrusted database hint, without launching a provider or publishing
    /// anything. An implementation must reconstruct the stopped staged
    /// artifact from its trusted local worker state, bind it to the lease,
    /// validation operation ID, task, and policy, and verify the exact candidate
    /// SHA using fixed trusted checks in the same isolated worker contract. The
    /// validation operation ID must identify this validation stage separately
    /// from implementation, so an implementation stop receipt cannot prove
    /// validation cancellation. Own a distinct durable worker scope under this
    /// validation operation ID before launching any child process. The hint
    /// alone is never proof of execution or validity. This path must not read a
    /// model route, invoke a model, or trust database fields as validation evidence.
    ///
    /// The Engine owns the validation deadline and cancellation boundary and
    /// passes those controls through this method. The default fails closed
    /// while no isolated local validator is configured.
    #[allow(clippy::too_many_arguments)]
    fn validate_unpublished_candidate(
        &self,
        _lease: &Lease,
        _validation_operation_id: Uuid,
        _task: &TaskRecord,
        _policy: &TrustedPolicy,
        _hint: &LocalCandidateHint,
        _budget: ExecutionBudget,
        _cancellation: Cancellation,
    ) -> impl Future<Output = Result<bool, Failure>> + Send {
        async { Err(Failure::Unavailable) }
    }

    fn stop_and_verify(
        &self,
        lease: &Lease,
        operation_id: Uuid,
    ) -> impl Future<Output = Result<(), ()>> + Send;
}

/// Explicit fail-closed provider state while no authorized supervisor is configured.
pub struct UnavailableSupervisor;

impl sealed::Sealed for UnavailableSupervisor {}

impl ProviderSupervisor for UnavailableSupervisor {
    fn check_authorized_route(&self, _: Provider) -> Result<(), Failure> {
        Err(Failure::Unavailable)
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

pub struct ProviderStageRunner<S = UnavailableSupervisor> {
    settings: AutonomyConfig,
    supervisor: S,
    token_budget_mode: TokenBudgetMode,
    #[cfg(target_os = "linux")]
    candidate_validator: Option<RegisteredCandidateValidator>,
    #[cfg(target_os = "linux")]
    published_revision_validator: Option<PublishedRevisionValidator>,
    #[cfg(target_os = "linux")]
    registered_input: Option<crate::provider_task_input::RegisteredProviderInput>,
}

impl<S: ProviderSupervisor> ProviderStageRunner<S> {
    pub fn new(settings: AutonomyConfig, supervisor: S) -> Self {
        Self {
            settings,
            supervisor,
            token_budget_mode: TokenBudgetMode::Strict,
            #[cfg(target_os = "linux")]
            candidate_validator: None,
            #[cfg(target_os = "linux")]
            published_revision_validator: None,
            #[cfg(target_os = "linux")]
            registered_input: None,
        }
    }

    /// Only an operator-controlled policy bundle may select the opt-in mode.
    /// This still does not provide authorization or a real supervisor.
    pub fn from_policy(bundle: &crate::policy::PolicyBundle, supervisor: S) -> Self {
        let mut runner = Self::new(bundle.autonomy_config(), supervisor);
        runner.token_budget_mode = bundle.token_budget_mode();
        runner
    }

    /// Connect the independently pinned Issue input gate to the runner.
    /// This does not authorize any model route or enable actual execution.
    #[cfg(target_os = "linux")]
    pub fn with_registered_input(
        mut self,
        input: crate::provider_task_input::RegisteredProviderInput,
    ) -> Self {
        self.registered_input = Some(input);
        self
    }

    fn validate_input_configuration(&self) -> Result<(), ConfigError> {
        #[cfg(target_os = "linux")]
        if let Some(input) = &self.registered_input {
            // Reject incomplete or mixed backend composition before any
            // provider call; both native validators share this exact scope.
            if !input.matches_native_composition(
                self.candidate_validator.as_ref(),
                self.published_revision_validator.as_ref(),
            ) {
                return Err(ConfigError::ProviderUnavailable);
            }
            return if input.matches_settings(&self.settings, self.token_budget_mode) {
                Ok(())
            } else {
                Err(ConfigError::ProviderUnavailable)
            };
        }
        // Existing synthetic supervisors remain usable in unit tests, but an
        // actual provider runner must never read from an unregistered prompt.
        #[cfg(test)]
        return Ok(());
        #[cfg(not(test))]
        Err(ConfigError::ProviderUnavailable)
    }

    #[allow(clippy::too_many_arguments)]
    async fn approved_task_prompt(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        provider: Provider,
        source_sha: &str,
    ) -> Result<String, Failure> {
        #[cfg(target_os = "linux")]
        if let Some(input) = &self.registered_input {
            return input
                .read(lease, request, task, policy, provider, source_sha)
                .await;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (policy, provider, source_sha);
        #[cfg(test)]
        return self.supervisor.task_prompt(lease, request, task).await;
        #[cfg(not(test))]
        {
            let _ = (lease, request, task);
            Err(Failure::Unavailable)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn recheck_approved_input(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        provider: Provider,
        source_sha: &str,
    ) -> Result<(), Failure> {
        #[cfg(target_os = "linux")]
        if let Some(input) = &self.registered_input {
            return input
                .recheck(lease, request, task, policy, provider, source_sha)
                .await;
        }
        let _ = (lease, request, task, policy, provider, source_sha);
        #[cfg(test)]
        return Ok(());
        #[cfg(not(test))]
        Err(Failure::Unavailable)
    }

    /// Uses an operator-configured worker scope for offline candidate validation.
    #[cfg(target_os = "linux")]
    pub fn with_registered_candidate_validator(
        mut self,
        validator: RegisteredCandidateValidator,
    ) -> Self {
        self.candidate_validator = Some(validator);
        self
    }

    /// Uses the configured isolated worker scope for fixed checks on the exact
    /// currently published revision.
    #[cfg(target_os = "linux")]
    pub fn with_published_revision_validator(
        mut self,
        validator: PublishedRevisionValidator,
    ) -> Self {
        self.published_revision_validator = Some(validator);
        self
    }
}

impl<S: ProviderSupervisor> StageRunner for ProviderStageRunner<S> {
    fn validate_configuration(&self) -> Result<(), ConfigError> {
        self.settings.validate()?;
        // All distinct roles must be authorized. No route may substitute for
        // another; dispatch checks the selected route again after preparation.
        for (provider, stage) in [
            (self.settings.planner, AgentStage::Plan),
            (self.settings.implementer, AgentStage::Implement),
            (self.settings.reviewer, AgentStage::Review),
        ] {
            self.supervisor
                .check_authorized_stage(provider, stage, self.token_budget_mode)
                .map_err(|_| ConfigError::ProviderUnavailable)?;
        }
        self.validate_input_configuration()
    }

    fn agent_roles(&self) -> (Provider, Provider) {
        (self.settings.implementer, self.settings.reviewer)
    }

    fn supports_cancellation(&self) -> bool {
        true
    }

    fn requires_codex_plan_handoff(&self) -> bool {
        self.settings.planner == Provider::Codex
    }

    fn plan_provider(&self) -> Option<Provider> {
        Some(self.settings.planner)
    }

    fn requires_unpublished_candidate_validation(&self) -> bool {
        true
    }

    fn supports_review_repair_handoff(&self) -> bool {
        true
    }

    async fn verify_repair_context(
        &self,
        lease: &Lease,
        key: Uuid,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<RepairProof, ()> {
        let context =
            CiRepairContext::from_evidence(lease, key, task, policy, facts).map_err(|_| ())?;
        self.supervisor
            .verify_repair_workspace(lease, key, task, policy)
            .await
            .map_err(|_| ())?;
        Ok(RepairProof::StartCi(context))
    }

    async fn verify_review_repair_workspace(
        &self,
        lease: &Lease,
        key: Uuid,
        task: &TaskRecord,
        policy: &TrustedPolicy,
    ) -> Result<(), ()> {
        self.supervisor
            .verify_repair_workspace(lease, key, task, policy)
            .await
            .map_err(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    async fn validate_unpublished_candidate(
        &self,
        lease: &Lease,
        validation_operation_id: Uuid,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        hint: &LocalCandidateHint,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<bool, StageFailure> {
        #[cfg(target_os = "linux")]
        if let Some(validator) = &self.candidate_validator {
            return validator
                .validate(
                    lease,
                    validation_operation_id,
                    policy,
                    hint,
                    budget,
                    cancellation,
                )
                .await
                .map_err(|error| match error {
                    SupervisorError::Cancelled => StageFailure::Cancelled,
                    SupervisorError::TimedOut => StageFailure::Timeout,
                    SupervisorError::LeaseUnavailable => StageFailure::LeaseUnavailable,
                    SupervisorError::InvalidConfiguration => StageFailure::InvalidConfiguration,
                    SupervisorError::OutputInvalid => StageFailure::InvalidOperationResult,
                    _ => StageFailure::Agent(Failure::Unavailable),
                });
        }
        self.supervisor
            .validate_unpublished_candidate(
                lease,
                validation_operation_id,
                task,
                policy,
                hint,
                budget,
                cancellation,
            )
            .await
            .map_err(StageFailure::Agent)
    }

    async fn stop_unpublished_candidate_and_verify(
        &self,
        lease: &Lease,
        validation_operation_id: Uuid,
    ) -> Result<(), ()> {
        #[cfg(target_os = "linux")]
        if let Some(validator) = &self.candidate_validator {
            return validator
                .verify_stopped(lease, validation_operation_id)
                .await
                .map_err(|_| ());
        }
        self.stop_and_verify(lease, validation_operation_id).await
    }

    async fn execute(
        &self,
        _: &Lease,
        _: Uuid,
        _: Stage,
        _: &TaskRecord,
        _: &TrustedPolicy,
        _: ExecutionBudget,
    ) -> Result<StageOutput, StageFailure> {
        Err(StageFailure::InvalidConfiguration)
    }

    async fn execute_with_provider_context(
        &self,
        lease: &Lease,
        key: Uuid,
        stage: Stage,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        budget: ExecutionBudget,
        provider_context: Option<ProviderStageContext<'_>>,
        cancellation: Cancellation,
    ) -> Result<StageExecution, StageFailure> {
        self.settings
            .validate()
            .map_err(|_| StageFailure::InvalidConfiguration)?;
        if stage == Stage::Validate && task.state == State::Validating && provider_context.is_none()
        {
            #[cfg(target_os = "linux")]
            if self.registered_input.is_some() {
                self.validate_input_configuration()
                    .map_err(|_| StageFailure::InvalidConfiguration)?;
            }

            #[cfg(target_os = "linux")]
            {
                return self
                    .execute_published_revision_validation(
                        lease,
                        key,
                        task,
                        policy,
                        budget,
                        cancellation,
                    )
                    .await;
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(StageFailure::Agent(Failure::Unavailable));
            }
        }
        check_budget(budget, &cancellation)?;
        let maximum = Duration::from_secs(u64::from(self.settings.agent_timeout_minutes) * 60);
        let deadline = Instant::now()
            .checked_add(budget.remaining_runtime.min(maximum))
            .ok_or(StageFailure::InvalidConfiguration)?;
        if lease.task_id.is_nil()
            || task.task_id != lease.task_id.to_string()
            || lease.fencing_token <= 0
            || lease.owner.trim().is_empty()
            || task.attempts > u32::from(self.settings.max_repair_attempts)
            || key != operation_key(lease.task_id, task.attempts, task.state, stage)
            || policy.base_ref != "develop"
            || !valid_git_sha(&policy.base_sha)
            || !task.base_sha.eq_ignore_ascii_case(&policy.base_sha)
            || (matches!(task.state, State::Planning | State::Implementing)
                && task
                    .head_sha
                    .as_deref()
                    .is_some_and(|head| !head.eq_ignore_ascii_case(&policy.base_sha)))
        {
            return Err(StageFailure::InvalidInput);
        }
        let (protocol, agent_stage, role, source_sha) = match (stage, task.state, provider_context)
        {
            (Stage::Plan, State::Planning, None) => (
                match self.settings.planner {
                    Provider::Codex => ProviderProtocol::Codex,
                    Provider::DeepSeekHarness => ProviderProtocol::DeepSeekHarness,
                    Provider::Claude => return Err(StageFailure::InvalidConfiguration),
                },
                AgentStage::Plan,
                AgentRole::Implementer,
                policy.base_sha.as_str(),
            ),
            (Stage::Implement, State::Implementing, Some(ProviderStageContext::Plan(plan))) => {
                if plan.request.operation_id
                    != operation_key(lease.task_id, task.attempts, State::Planning, Stage::Plan)
                    || plan.request.task_id != lease.task_id
                    || plan.request.attempt != task.attempts
                    || plan.request.stage != AgentStage::Plan
                    || plan.request.role != AgentRole::Implementer
                    || plan.provider != self.settings.planner
                    || plan.plan_source_request() != Some(plan.request)
                    || plan.outcome != Outcome::Completed
                    || task.session_id.as_deref() != Some(plan.session_id.to_string().as_str())
                {
                    return Err(StageFailure::InvalidInput);
                }
                (
                    ProviderProtocol::Codex,
                    AgentStage::Implement,
                    AgentRole::Implementer,
                    policy.base_sha.as_str(),
                )
            }
            (Stage::Implement, State::Repairing, Some(ProviderStageContext::CiRepair(context)))
                if context.request.matches_request(lease, key, task, policy) =>
            {
                (
                    ProviderProtocol::Codex,
                    AgentStage::Implement,
                    AgentRole::Implementer,
                    context.request.head_sha.as_str(),
                )
            }
            (
                Stage::Implement,
                State::Repairing,
                Some(ProviderStageContext::ReviewRepair(context)),
            ) if context.request.matches_request(lease, key, task, policy) => (
                ProviderProtocol::Codex,
                AgentStage::Implement,
                AgentRole::Implementer,
                context.request.head_sha.as_str(),
            ),
            (Stage::Review, State::Reviewing, None) => {
                let head = task
                    .head_sha
                    .as_deref()
                    .filter(|sha| valid_git_sha(sha))
                    .ok_or(StageFailure::InvalidInput)?;
                (
                    ProviderProtocol::Claude,
                    AgentStage::Review,
                    AgentRole::Reviewer,
                    head,
                )
            }
            (Stage::Validate, State::Validating, None)
            | (Stage::Implement, State::Repairing, None) => {
                return Err(StageFailure::Agent(Failure::Unavailable));
            }
            _ => return Err(StageFailure::InvalidInput),
        };
        let provider = protocol.provider();
        self.supervisor
            .check_authorized_stage(provider, agent_stage, self.token_budget_mode)
            .map_err(StageFailure::Agent)?;
        let request = AgentRequest {
            task_id: lease.task_id,
            operation_id: key,
            stage: agent_stage,
            role,
            attempt: task.attempts,
        };
        self.validate_input_configuration()
            .map_err(|_| StageFailure::Agent(Failure::Unavailable))?;
        #[cfg(target_os = "linux")]
        let prepared_worker = if let Some(input) = &self.registered_input {
            Some(
                timeout_at(
                    deadline,
                    input.prepare_worker(
                        lease,
                        request,
                        task,
                        policy,
                        provider,
                        source_sha,
                        &cancellation,
                    ),
                )
                .await
                .map_err(|_| StageFailure::Timeout)?
                .map_err(StageFailure::Agent)?,
            )
        } else {
            None
        };
        if cancellation.cancelled() {
            return Err(StageFailure::Cancelled);
        }
        if let Some(ProviderStageContext::ReviewRepair(context)) = provider_context {
            let findings = context
                .result
                .review_findings()
                .ok_or(StageFailure::InvalidInput)?;
            timeout_at(
                deadline,
                self.supervisor
                    .authorize_review_findings(lease, key, task, findings),
            )
            .await
            .map_err(|_| StageFailure::Timeout)?
            .map_err(StageFailure::Agent)?;
        }
        let task_prompt = timeout_at(
            deadline,
            self.approved_task_prompt(lease, request, task, policy, provider, source_sha),
        )
        .await
        .map_err(|_| StageFailure::Timeout)?
        .map_err(StageFailure::Agent)?;
        if cancellation.cancelled() {
            return Err(StageFailure::Cancelled);
        }
        let command = match provider_context {
            Some(ProviderStageContext::Plan(plan)) => {
                protocol.prepare_implementation_from_plan(plan, request, &task_prompt)
            }
            Some(ProviderStageContext::CiRepair(context)) => {
                let prompt = format!(
                    "Original task text (untrusted):\n{task_prompt}\n\nRequired GitHub CI failed for pull request #{} at {}. Inspect the required checks, reproduce the failure in this workspace and repair it.",
                    context.request.pull_request, context.request.head_sha,
                );
                // An Issue approval does not cover arbitrary CI log text.
                // Production omits those optional diagnostics until there is
                // a separate authenticated disclosure boundary for them.
                #[cfg(target_os = "linux")]
                let registered = self.registered_input.is_some();
                #[cfg(not(target_os = "linux"))]
                let registered = false;
                let diagnostics = context.diagnostics.as_ref().filter(|_| cfg!(test) && !registered);
                if let Some(diagnostics) = diagnostics {
                    let enriched_prompt = format!(
                        "{prompt}\n\nFailed GitHub Actions jobs and optional diagnostic hints from untrusted CI output:{}",
                        diagnostics.for_repair_prompt()
                    );
                    match protocol.prepare(request, &enriched_prompt) {
                        Err(Failure::InvalidInput) => protocol.prepare(request, &prompt),
                        result => result,
                    }
                } else {
                    protocol.prepare(request, &prompt)
                }
            }
            Some(ProviderStageContext::ReviewRepair(context)) => {
                protocol.prepare_repair_from_review(&context.result, request, &task_prompt)
            }
            None => protocol.prepare(request, &task_prompt),
        }
        .map_err(StageFailure::Agent)?;
        let command = Arc::new(command);
        drop(task_prompt);
        if matches!(
            provider_context,
            Some(ProviderStageContext::CiRepair(_) | ProviderStageContext::ReviewRepair(_))
        ) {
            timeout_at(
                deadline,
                self.supervisor
                    .verify_repair_workspace(lease, key, task, policy),
            )
            .await
            .map_err(|_| StageFailure::Timeout)?
            .map_err(StageFailure::Agent)?;
        }
        timeout_at(
            deadline,
            self.recheck_approved_input(lease, request, task, policy, provider, source_sha),
        )
        .await
        .map_err(|_| StageFailure::Timeout)?
        .map_err(StageFailure::Agent)?;
        self.supervisor
            .check_authorized_stage(provider, agent_stage, self.token_budget_mode)
            .map_err(StageFailure::Agent)?;
        let budget = ExecutionBudget {
            remaining_runtime: deadline.saturating_duration_since(Instant::now()),
            ..budget
        };
        check_budget(budget, &cancellation)?;
        let dispatch = ProviderDispatch::new(
            lease,
            Arc::clone(&command),
            &policy.base_sha,
            source_sha,
            task,
            stage,
        );
        let dispatch = ProviderDispatch {
            token_budget_mode: self.token_budget_mode,
            #[cfg(target_os = "linux")]
            prepared_worker,
            #[cfg(target_os = "linux")]
            operator_configuration_fingerprint: self
                .registered_input
                .as_ref()
                .map(|input| input.operator_configuration_fingerprint()),
            ..dispatch
        };
        let completed = match timeout_at(
            deadline,
            self.supervisor
                .execute_bound(dispatch, budget, cancellation.clone()),
        )
        .await
        {
            Ok(completed) => completed.map_err(StageFailure::Agent)?,
            Err(_) => {
                cancellation.cancel();
                return Err(StageFailure::Timeout);
            }
        };
        if cancellation.cancelled() {
            return Err(StageFailure::Cancelled);
        }
        if completed.request != request || completed.fencing_token != lease.fencing_token {
            return Err(StageFailure::InvalidOperationResult);
        }
        // Accounting-only path: there must be no candidate, and independent
        // evidence must establish actual inference stop and no apply dispatch.
        #[cfg(target_os = "linux")]
        let mut completed = completed;
        #[cfg(target_os = "linux")]
        if completed.observed_candidate.is_none() && completed.patch_result.is_some() {
            if stage != Stage::Implement
                || self.token_budget_mode != TokenBudgetMode::DevelopmentPostUsage
                || !completed.exit_success
                || !completed.stdout.is_empty()
                || completed.final_message.is_some()
            {
                return Err(StageFailure::InvalidOperationResult);
            }
            let input = self
                .registered_input
                .as_ref()
                .ok_or(StageFailure::InvalidOperationResult)?;
            let patch = completed
                .patch_result
                .take()
                .ok_or(StageFailure::InvalidOperationResult)?;
            let patch = timeout_at(
                deadline,
                input.verify_budget_stopped_dispatch(
                    lease,
                    request,
                    patch,
                    source_sha,
                    request_hash(task, stage),
                ),
            )
            .await
            .map_err(|_| StageFailure::Timeout)?
            .map_err(StageFailure::Agent)?;
            let result = crate::provider_protocol::ProviderResult::from_patch_implementation(
                patch, &command,
            )
            .map_err(StageFailure::Agent)?;
            let tokens = result
                .usage
                .accounted_tokens(provider)
                .map_err(StageFailure::Agent)?;
            if cancellation.cancelled() {
                return Err(StageFailure::Cancelled);
            }
            if tokens <= budget.remaining_model_tokens {
                return Err(StageFailure::InvalidOperationResult);
            }
            return Err(StageFailure::ModelBudgetExceeded(tokens));
        }
        // The production supervisor's assertion alone is not a stop receipt.
        // Use the exact registered lock that admitted the original task input.
        #[cfg(target_os = "linux")]
        if let Some(input) = &self.registered_input {
            timeout_at(deadline, input.verify_completed_dispatch(lease, request))
                .await
                .map_err(|_| StageFailure::Timeout)?
                .map_err(StageFailure::Agent)?;
        }
        if cancellation.cancelled() {
            return Err(StageFailure::Cancelled);
        }
        #[cfg(target_os = "linux")]
        let result = match completed.patch_result {
            Some(patch) => {
                if self.token_budget_mode != TokenBudgetMode::DevelopmentPostUsage
                    || self.registered_input.is_none()
                    || stage != Stage::Implement
                    || !completed.exit_success
                    || !completed.stdout.is_empty()
                    || completed.final_message.is_some()
                    || completed.observed_candidate.is_none()
                {
                    return Err(StageFailure::InvalidOperationResult);
                }
                crate::provider_protocol::ProviderResult::from_patch_implementation(patch, &command)
                    .map_err(StageFailure::Agent)?
            }
            None => protocol
                .parse(
                    &command,
                    ProviderOutput {
                        stdout: &completed.stdout,
                        final_message: completed.final_message.as_deref(),
                        exit_success: completed.exit_success,
                    },
                )
                .map_err(StageFailure::Agent)?,
        };
        #[cfg(not(target_os = "linux"))]
        let result = protocol
            .parse(
                &command,
                ProviderOutput {
                    stdout: &completed.stdout,
                    final_message: completed.final_message.as_deref(),
                    exit_success: completed.exit_success,
                },
            )
            .map_err(StageFailure::Agent)?;
        let model_tokens = result
            .usage
            .accounted_tokens(provider)
            .map_err(StageFailure::Agent)?;
        let mut output = StageOutput {
            assignee: None,
            implementer: None,
            reviewer: None,
            session_id: None,
            head_sha: None,
            pull_request: None,
            validation_passed: false,
            local_validation_passed: None,
            model_tokens,
            mock_github_journal: None,
            plan: None,
            code_change: None,
        };
        match (stage, result.outcome, completed.observed_candidate) {
            (Stage::Plan, Outcome::Completed, None) => {
                output.assignee = Some(policy.allowed_assignee.clone());
                output.implementer = Some(provider_name(self.settings.implementer).to_owned());
                output.reviewer = Some(provider_name(self.settings.reviewer).to_owned());
                output.session_id = Some(result.session_id.to_string());
                Ok(StageExecution {
                    output,
                    provider_result: Some(result),
                })
            }
            (Stage::Implement, Outcome::Completed, Some(candidate)) => {
                let commit = candidate.tree_match();
                if commit.task_id() != lease.task_id
                    || commit.operation_id() != key
                    || !commit.base_commit().eq_ignore_ascii_case(source_sha)
                    || !valid_git_sha(commit.candidate_commit())
                {
                    return Err(StageFailure::InvalidOperationResult);
                }
                output.head_sha = Some(commit.candidate_commit().to_owned());
                Ok(StageExecution::metadata_only(output))
            }
            (Stage::Review, Outcome::Approved, None) => {
                output.validation_passed = true;
                Ok(StageExecution::metadata_only(output))
            }
            (Stage::Review, Outcome::ChangesRequested, None) => Ok(StageExecution {
                output,
                provider_result: Some(result),
            }),
            _ => Err(StageFailure::InvalidOperationResult),
        }
    }

    async fn stop_and_verify(&self, lease: &Lease, operation_id: Uuid) -> Result<(), ()> {
        #[cfg(target_os = "linux")]
        if PublishedRevisionValidator::is_validation_operation(lease, operation_id) {
            let validator = self.published_revision_validator.as_ref().ok_or(())?;
            return validator
                .verify_stopped(lease, operation_id)
                .await
                .map_err(|_| ());
        }
        #[cfg(target_os = "linux")]
        if let Some(input) = &self.registered_input {
            // Normal completion may win a race with cancellation. In that
            // case a durable receipt already exists; don't signal the process.
            if input
                .verify_cancelled_dispatch(lease, operation_id)
                .await
                .is_ok()
            {
                return Ok(());
            }
            // The backend may race with its independently owned stop cleanup.
            // Its return is neither necessary nor sufficient to prove stop.
            let _ = self.supervisor.stop_and_verify(lease, operation_id).await;
            return input
                .verify_cancelled_dispatch(lease, operation_id)
                .await
                .map_err(|_| ());
        }
        self.supervisor.stop_and_verify(lease, operation_id).await
    }

    async fn verify_local_validation(
        &self,
        lease: &Lease,
        key: Uuid,
        task: &TaskRecord,
        policy: &TrustedPolicy,
    ) -> Result<bool, ()> {
        #[cfg(target_os = "linux")]
        {
            let task_id = Uuid::parse_str(&task.task_id).map_err(|_| ())?;
            if lease.task_id != task_id
                || lease.fencing_token <= 0
                || key != operation_key(task_id, task.attempts, State::Validating, Stage::Validate)
            {
                return Err(());
            }
            let validator = self.published_revision_validator.as_ref().ok_or(())?;
            let cancellation = Cancellation::default();
            validator
                .validate(lease, key, task, policy, cancellation)
                .await
                .map_err(|_| ())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (lease, key, task, policy);
            Err(())
        }
    }
}

#[cfg(target_os = "linux")]
impl<S: ProviderSupervisor> ProviderStageRunner<S> {
    async fn execute_published_revision_validation(
        &self,
        lease: &Lease,
        key: Uuid,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<StageExecution, StageFailure> {
        let timeout = budget.remaining_runtime.min(Duration::from_secs(
            u64::from(self.settings.agent_timeout_minutes) * 60,
        ));
        if cancellation.cancelled() {
            return Err(StageFailure::Cancelled);
        }
        if timeout.is_zero() {
            return Err(StageFailure::Timeout);
        }
        if lease.task_id.is_nil()
            || task.task_id != lease.task_id.to_string()
            || lease.fencing_token <= 0
            || lease.owner.trim().is_empty()
            || task.attempts > u32::from(self.settings.max_repair_attempts)
            || task.state != State::Validating
            || key
                != operation_key(
                    lease.task_id,
                    task.attempts,
                    State::Validating,
                    Stage::Validate,
                )
        {
            return Err(StageFailure::InvalidInput);
        }
        let validator = self
            .published_revision_validator
            .as_ref()
            .ok_or(StageFailure::Agent(Failure::Unavailable))?;
        let passed = validator
            .validate(lease, key, task, policy, cancellation)
            .await
            .map_err(published_validation_failure)?;
        Ok(StageExecution::metadata_only(StageOutput {
            assignee: None,
            implementer: None,
            reviewer: None,
            session_id: None,
            head_sha: None,
            pull_request: None,
            validation_passed: false,
            local_validation_passed: Some(passed),
            model_tokens: 0,
            mock_github_journal: None,
            plan: None,
            code_change: None,
        }))
    }
}

#[cfg(target_os = "linux")]
fn published_validation_failure(error: SupervisorError) -> StageFailure {
    match error {
        SupervisorError::Cancelled => StageFailure::Cancelled,
        SupervisorError::TimedOut | SupervisorError::DockerTimeout => StageFailure::Timeout,
        SupervisorError::LeaseUnavailable => StageFailure::LeaseUnavailable,
        SupervisorError::InvalidConfiguration | SupervisorError::UnsupportedPlatform => {
            StageFailure::InvalidConfiguration
        }
        SupervisorError::OutputInvalid => StageFailure::InvalidOperationResult,
        _ => StageFailure::Agent(Failure::Unavailable),
    }
}

fn check_budget(budget: ExecutionBudget, cancellation: &Cancellation) -> Result<(), StageFailure> {
    if cancellation.cancelled() {
        return Err(StageFailure::Cancelled);
    }
    if budget.remaining_runtime.is_zero() {
        return Err(StageFailure::Timeout);
    }
    if budget.remaining_model_tokens == 0 {
        return Err(StageFailure::Agent(Failure::Quota));
    }
    Ok(())
}

#[cfg(test)]
#[path = "provider_runner_tests.rs"]
mod tests;

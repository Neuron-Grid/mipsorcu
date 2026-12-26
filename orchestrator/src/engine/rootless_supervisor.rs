//! Engine-facing provider supervisor backed by the rootless worker (Linux).
//!
//! It authorizes only routes the operator configured explicitly and that
//! carry an independent credential boundary outside the worker. No boundary
//! exists in this revision, so every route is refused before task text is
//! read or a container is created. Once one exists, the supervisor launches
//! each stage through [`RootlessMockWorker::run_live_provider_dispatch`], and
//! returns the provider output after the independent stop. For Implement it
//! writes the stopped staging as one unreferenced commit in the operator's
//! trusted local repository and returns it only after the existing staged
//! candidate observation succeeds. It never checks billing, subscriptions or
//! credits and never estimates tokens in advance: the Engine accounts the
//! reported usage after the stop and pauses the task at the policy ceiling,
//! and an unknown usage fails the stage instead of completing it.

use std::{future::Future, path::PathBuf, sync::Mutex};

use uuid::Uuid;

use super::{ProviderDispatch, ProviderSupervisor, StoppedProviderOutput, sealed};
use crate::{
    agent::{AgentRequest, AgentStage, Cancellation, Failure, Provider},
    artifact_receiver::CommitSnapshotParents,
    candidate_commit::commit_staged_candidate,
    domain::TaskRecord,
    engine::ExecutionBudget,
    policy::TokenBudgetMode,
    postgres::Lease,
    supervisor::{LiveProviderRoute, RootlessMockWorker, SupervisorError},
};

/// Operator integration that reads the untrusted task text for one exact
/// lease and request. It must bind Review and repair inputs to the task head.
pub trait TaskPromptSource: Send + Sync {
    fn task_prompt(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
    ) -> impl Future<Output = Result<String, Failure>> + Send;
}

/// Private operator paths for turning a stopped Implement staging into a
/// candidate commit. The repository is the trusted local object store the
/// source snapshot was created from; both snapshot parents must be private,
/// distinct and empty between calls. No ref is created and nothing is pushed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LiveCandidateRepository {
    pub repository: PathBuf,
    pub base_snapshot_parent: PathBuf,
    pub candidate_snapshot_parent: PathBuf,
}

/// Production supervisor for one registered worker lease. Every route
/// without a credential boundary, every unconfigured provider, every DeepSeek
/// route, Implement without a candidate repository, repair-workspace checks
/// and Review-finding forwarding stay unavailable.
pub struct RootlessProviderSupervisor<P> {
    worker: Option<RootlessMockWorker>,
    active: Mutex<Option<ActiveDispatch>>,
    routes: Vec<LiveProviderRoute>,
    tool_free_patch: Option<ConfiguredToolFreePatch>,
    tool_free_read: Vec<ConfiguredToolFreeRead>,
    candidates: Option<LiveCandidateRepository>,
    prompts: P,
}

struct ConfiguredToolFreePatch {
    scope: crate::source_context::PinnedSourceContext,
    bundle: crate::policy::PolicyBundle,
    route: crate::supervisor::ToolFreeInferenceRoute,
}

struct ConfiguredToolFreeRead {
    stage: AgentStage,
    scope: crate::source_context::PinnedSourceContext,
    bundle: crate::policy::PolicyBundle,
    route: crate::supervisor::ToolFreeInferenceRoute,
}

#[derive(Clone)]
struct ActiveDispatch {
    lease: Lease,
    operation_id: Uuid,
    worker: crate::supervisor::PreparedProviderBackend,
    native_cancellation: Option<Cancellation>,
}

impl<P> RootlessProviderSupervisor<P> {
    /// Each provider may appear at most once. Routes are not contacted here.
    pub fn new(
        worker: RootlessMockWorker,
        routes: Vec<LiveProviderRoute>,
        candidates: Option<LiveCandidateRepository>,
        prompts: P,
    ) -> Result<Self, SupervisorError> {
        validate_routes(&routes)?;
        Ok(Self {
            worker: Some(worker),
            active: Mutex::new(None),
            routes,
            tool_free_patch: None,
            tool_free_read: Vec::new(),
            candidates,
            prompts,
        })
    }

    /// Build before the Engine acquires a lease. Only a worker prepared by
    /// RegisteredProviderInput for the exact dispatch may run.
    pub fn new_registered(
        routes: Vec<LiveProviderRoute>,
        candidates: Option<LiveCandidateRepository>,
        prompts: P,
    ) -> Result<Self, SupervisorError> {
        validate_routes(&routes)?;
        Ok(Self {
            worker: None,
            active: Mutex::new(None),
            routes,
            tool_free_patch: None,
            tool_free_read: Vec::new(),
            candidates,
            prompts,
        })
    }

    /// The separate operator-pinned source scope and credential boundary are
    /// both mandatory for the data-only Implement route. This does not
    /// authorize Plan or Review, including when they also use Codex.
    pub fn with_tool_free_patch(
        mut self,
        scope: crate::source_context::PinnedSourceContext,
        bundle: crate::policy::PolicyBundle,
        route: crate::supervisor::ToolFreeInferenceRoute,
    ) -> Result<Self, SupervisorError> {
        if self.tool_free_patch.is_some()
            || self.candidates.is_none()
            || route.provider() != Provider::Codex
            || route.gateway().is_none()
            || bundle.token_budget_mode() != TokenBudgetMode::DevelopmentPostUsage
            || bundle.autonomy_config().implementer != Provider::Codex
            || !scope.matches_role(Provider::Codex, AgentStage::Implement, &bundle)
            || self.tool_free_read.iter().any(|existing| {
                !matching_role_configuration(&existing.bundle, &existing.route, &bundle, &route)
            })
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        self.tool_free_patch = Some(ConfiguredToolFreePatch {
            scope,
            bundle,
            route,
        });
        Ok(self)
    }

    /// Bind a Plan or Review to its own specific operator scope and
    /// credentialed tool-free process. An Implement profile cannot implicitly
    /// authorize it. Distinct providers cannot share a profile or network.
    pub fn with_tool_free_read(
        mut self,
        stage: AgentStage,
        scope: crate::source_context::PinnedSourceContext,
        bundle: crate::policy::PolicyBundle,
        route: crate::supervisor::ToolFreeInferenceRoute,
    ) -> Result<Self, SupervisorError> {
        let provider = match stage {
            AgentStage::Plan if bundle.autonomy_config().planner == Provider::Codex => {
                Provider::Codex
            }
            AgentStage::Review if bundle.autonomy_config().reviewer == Provider::Claude => {
                Provider::Claude
            }
            _ => return Err(SupervisorError::InvalidConfiguration),
        };
        if route.provider() != provider
            || route.gateway().is_none()
            || bundle.token_budget_mode() != TokenBudgetMode::DevelopmentPostUsage
            || !scope.matches_role(provider, stage, &bundle)
            || self.tool_free_read.iter().any(|existing| {
                existing.stage == stage
                    || !matching_role_configuration(
                        &existing.bundle,
                        &existing.route,
                        &bundle,
                        &route,
                    )
            })
            || self.tool_free_patch.as_ref().is_some_and(|existing| {
                !matching_role_configuration(&existing.bundle, &existing.route, &bundle, &route)
            })
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
        self.tool_free_read.push(ConfiguredToolFreeRead {
            stage,
            scope,
            bundle,
            route,
        });
        Ok(self)
    }

    fn remember_worker(
        &self,
        lease: &Lease,
        operation_id: Uuid,
        worker: &RootlessMockWorker,
    ) -> Result<(), Failure> {
        let mut active = self.active.lock().map_err(|_| Failure::Unavailable)?;
        if active.is_some() {
            return Err(Failure::Unavailable);
        }
        *active = Some(ActiveDispatch {
            lease: lease.clone(),
            operation_id,
            worker: crate::supervisor::PreparedProviderBackend::Docker(worker.clone()),
            native_cancellation: None,
        });
        Ok(())
    }

    fn remember_native_read(
        &self,
        lease: &Lease,
        operation_id: Uuid,
        worker: &crate::supervisor::NativePreparedRead,
        cancellation: Cancellation,
    ) -> Result<(), Failure> {
        let mut active = self.active.lock().map_err(|_| Failure::Unavailable)?;
        if active.is_some() {
            return Err(Failure::Unavailable);
        }
        *active = Some(ActiveDispatch {
            lease: lease.clone(),
            operation_id,
            worker: crate::supervisor::PreparedProviderBackend::NativeRead(worker.clone()),
            native_cancellation: Some(cancellation),
        });
        Ok(())
    }

    fn remember_native_implement(
        &self,
        lease: &Lease,
        operation_id: Uuid,
        worker: &crate::supervisor::NativePreparedImplement,
        cancellation: Cancellation,
    ) -> Result<(), Failure> {
        let mut active = self.active.lock().map_err(|_| Failure::Unavailable)?;
        if active.is_some() {
            return Err(Failure::Unavailable);
        }
        *active = Some(ActiveDispatch {
            lease: lease.clone(),
            operation_id,
            worker: crate::supervisor::PreparedProviderBackend::NativeImplement(worker.clone()),
            native_cancellation: Some(cancellation),
        });
        Ok(())
    }

    fn release_worker(&self, lease: &Lease, operation_id: Uuid) -> Result<(), ()> {
        let mut active = self.active.lock().map_err(|_| ())?;
        if active
            .as_ref()
            .is_some_and(|value| &value.lease == lease && value.operation_id == operation_id)
        {
            *active = None;
            return Ok(());
        }
        Err(())
    }

    /// Own one exact active parent across both inference and apply. The
    /// registered worker records the immutable child relation before launch;
    /// cancellation uses the parent's key to recover the child's identity.
    /// This explicit path is not selected by the general live-route runner
    /// until independently authorized egress and stage routes are configured.
    async fn execute_tool_free_patch(
        &self,
        dispatch: ProviderDispatch<'_>,
        scope: &crate::source_context::PinnedSourceContext,
        bundle: &crate::policy::PolicyBundle,
        route: &crate::supervisor::ToolFreeInferenceRoute,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<StoppedProviderOutput, Failure> {
        self.check_route_for_completed_patch(&dispatch)?;
        let request = dispatch.command().request();
        let (job, proof) = if let Some(worker) = dispatch.prepared_native_implement() {
            self.remember_native_implement(
                dispatch.lease(),
                request.operation_id,
                worker,
                cancellation.clone(),
            )?;
            worker
                .inference()
                .run_native_patch_inference(
                    &dispatch,
                    scope,
                    bundle,
                    route,
                    budget,
                    cancellation.clone(),
                )
                .await
                .map_err(failure)?
        } else {
            let worker = dispatch.prepared_worker().ok_or(Failure::Unavailable)?;
            self.remember_worker(dispatch.lease(), request.operation_id, worker)?;
            worker
                .run_tool_free_inference_dispatch(
                    &dispatch,
                    scope,
                    bundle,
                    route,
                    budget,
                    cancellation.clone(),
                )
                .await
                .map_err(failure)?
        };
        self.complete_patch_remembered(dispatch, job, &proof, budget, cancellation)
            .await
    }

    /// Complete one independently stopped data-only Implement invocation
    /// through the registered credential-free worker and same-tree candidate
    /// observation. This compatibility entrypoint accepts only the existing
    /// Docker dispatch; native Implement owns both phases in execute_bound.
    pub async fn execute_completed_patch(
        &self,
        dispatch: ProviderDispatch<'_>,
        job: std::sync::Arc<crate::patch_apply_worker::PatchApplyJob>,
        inference_stop: &crate::supervisor::VerifiedInferenceStop,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<StoppedProviderOutput, Failure> {
        // The independent inference stop is required in run_patch_apply_dispatch.
        let request = dispatch.command().request();
        self.check_route_for_completed_patch(&dispatch)?;
        let worker = dispatch.prepared_worker().ok_or(Failure::Unavailable)?;
        self.remember_worker(dispatch.lease(), request.operation_id, worker)?;
        self.complete_patch_remembered(dispatch, job, inference_stop, budget, cancellation)
            .await
    }

    async fn complete_patch_remembered(
        &self,
        dispatch: ProviderDispatch<'_>,
        job: std::sync::Arc<crate::patch_apply_worker::PatchApplyJob>,
        inference_stop: &crate::supervisor::VerifiedInferenceStop,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<StoppedProviderOutput, Failure> {
        let request = dispatch.command().request();
        let candidates = self.candidates.clone().ok_or(Failure::Unavailable)?;

        if job
            .reported_model_tokens()
            .is_some_and(|tokens| tokens > budget.remaining_model_tokens)
        {
            if let Some(worker) = dispatch.prepared_native_implement() {
                worker
                    .inference()
                    .retire_native_over_budget_patch(&dispatch, &job, inference_stop, budget)
                    .await
                    .map_err(failure)?;
            } else {
                dispatch
                    .prepared_worker()
                    .ok_or(Failure::Unavailable)?
                    .retire_over_budget_patch(&dispatch, &job, inference_stop, budget)
                    .await
                    .map_err(failure)?;
            }
            let result = std::sync::Arc::try_unwrap(job)
                .map_err(|_| Failure::Unavailable)?
                .into_provider_result();
            self.release_worker(dispatch.lease(), request.operation_id)
                .map_err(|_| Failure::Unavailable)?;
            return Ok(StoppedProviderOutput {
                request,
                fencing_token: dispatch.lease().fencing_token,
                stdout: Vec::new(),
                final_message: None,
                exit_success: true,
                patch_result: Some(result),
                observed_candidate: None,
            });
        }
        let staged = if let Some(worker) = dispatch.prepared_native_implement() {
            worker
                .run_patch_apply_dispatch(
                    &dispatch,
                    std::sync::Arc::clone(&job),
                    inference_stop,
                    budget,
                    cancellation.clone(),
                )
                .await
                .map_err(failure)?
        } else {
            dispatch
                .prepared_worker()
                .ok_or(Failure::Unavailable)?
                .run_patch_apply_dispatch(
                    &dispatch,
                    std::sync::Arc::clone(&job),
                    inference_stop,
                    budget,
                    cancellation.clone(),
                )
                .await
                .map_err(failure)?
        };
        let candidate = tokio::task::spawn_blocking(move || {
            let result = commit_staged_candidate(
                &candidates.repository,
                CommitSnapshotParents {
                    base: &candidates.base_snapshot_parent,
                    candidate: &candidates.candidate_snapshot_parent,
                },
                &staged,
                request.task_id,
                request.operation_id,
            );
            if result.is_err() {
                let _ = staged.cleanup();
            }
            result
        })
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|_| Failure::Unavailable)?;
        if cancellation.cancelled() {
            return Err(Failure::Cancelled);
        }
        let result = std::sync::Arc::try_unwrap(job)
            .map_err(|_| Failure::Unavailable)?
            .into_provider_result();
        self.release_worker(dispatch.lease(), request.operation_id)
            .map_err(|_| Failure::Unavailable)?;
        Ok(StoppedProviderOutput {
            request,
            fencing_token: dispatch.lease().fencing_token,
            stdout: Vec::new(),
            final_message: None,
            exit_success: true,
            patch_result: Some(result),
            observed_candidate: Some(candidate),
        })
    }

    fn check_route_for_completed_patch(
        &self,
        dispatch: &ProviderDispatch<'_>,
    ) -> Result<(), Failure> {
        if dispatch.token_budget_mode() != TokenBudgetMode::DevelopmentPostUsage
            || dispatch.command().provider() != Provider::Codex
            || dispatch.command().request().stage != AgentStage::Implement
            || (self.route(Provider::Codex).is_none() && self.tool_free_patch.is_none())
        {
            return Err(Failure::Unavailable);
        }
        Ok(())
    }

    fn route(&self, provider: Provider) -> Option<&LiveProviderRoute> {
        find_route(&self.routes, provider)
    }
}

fn matching_role_configuration(
    a_bundle: &crate::policy::PolicyBundle,
    a: &crate::supervisor::ToolFreeInferenceRoute,
    b_bundle: &crate::policy::PolicyBundle,
    b: &crate::supervisor::ToolFreeInferenceRoute,
) -> bool {
    a_bundle.operator_configuration_fingerprint() == b_bundle.operator_configuration_fingerprint()
        && (a.provider() == b.provider()
            || ((a.network() != b.network() || (a.gateway().is_some() && b.gateway().is_some()))
                && !a.profile().starts_with(b.profile())
                && !b.profile().starts_with(a.profile())))
}

fn validate_routes(routes: &[LiveProviderRoute]) -> Result<(), SupervisorError> {
    for (index, route) in routes.iter().enumerate() {
        if routes[..index]
            .iter()
            .any(|earlier| earlier.provider() == route.provider())
        {
            return Err(SupervisorError::InvalidConfiguration);
        }
    }
    Ok(())
}

fn find_route(routes: &[LiveProviderRoute], provider: Provider) -> Option<&LiveProviderRoute> {
    routes.iter().find(|route| route.provider() == provider)
}

/// Local, non-network route check: configured by the operator and backed by
/// an independent credential boundary.
fn authorized(routes: &[LiveProviderRoute], provider: Provider) -> Result<(), Failure> {
    find_route(routes, provider)
        .ok_or(Failure::Unavailable)?
        .require_boundary()
        .map_err(|_| Failure::Unavailable)
}

fn failure(error: SupervisorError) -> Failure {
    match error {
        SupervisorError::Cancelled => Failure::Cancelled,
        SupervisorError::TimedOut | SupervisorError::DockerTimeout => Failure::Timeout,
        _ => Failure::Unavailable,
    }
}

impl<P: TaskPromptSource> sealed::Sealed for RootlessProviderSupervisor<P> {}

impl<P: TaskPromptSource> ProviderSupervisor for RootlessProviderSupervisor<P> {
    fn check_authorized_route(&self, _: Provider) -> Result<(), Failure> {
        // A hard remaining token ceiling has not been established for live CLI routes.
        Err(Failure::Unavailable)
    }

    fn check_authorized_route_for_mode(
        &self,
        provider: Provider,
        mode: TokenBudgetMode,
    ) -> Result<(), Failure> {
        match mode {
            TokenBudgetMode::Strict => self.check_authorized_route(provider),
            TokenBudgetMode::DevelopmentPostUsage => authorized(&self.routes, provider),
        }
    }

    fn check_authorized_stage(
        &self,
        provider: Provider,
        stage: AgentStage,
        mode: TokenBudgetMode,
    ) -> Result<(), Failure> {
        let configured = if stage == AgentStage::Implement {
            self.tool_free_patch
                .as_ref()
                .map(|config| (&config.scope, &config.bundle, &config.route))
        } else {
            self.tool_free_read
                .iter()
                .find(|config| config.stage == stage)
                .map(|config| (&config.scope, &config.bundle, &config.route))
        };
        if let Some((scope, bundle, route)) = configured {
            return if mode == TokenBudgetMode::DevelopmentPostUsage
                && route.provider() == provider
                && route.verify_profile(&[]).is_ok()
                && scope.matches_role(provider, stage, bundle)
            {
                Ok(())
            } else {
                Err(Failure::Unavailable)
            };
        }
        self.check_authorized_route_for_mode(provider, mode)
    }

    async fn task_prompt(
        &self,
        lease: &Lease,
        request: AgentRequest,
        task: &TaskRecord,
    ) -> Result<String, Failure> {
        self.prompts.task_prompt(lease, request, task).await
    }

    async fn execute_bound(
        &self,
        dispatch: ProviderDispatch<'_>,
        budget: ExecutionBudget,
        cancellation: Cancellation,
    ) -> Result<StoppedProviderOutput, Failure> {
        let request = dispatch.command().request();
        self.check_authorized_stage(
            dispatch.command().provider(),
            request.stage,
            dispatch.token_budget_mode(),
        )?;
        // An explicitly selected native Review never enters the Docker
        // route, even on missing configuration or a failed native preflight.
        if let Some(worker) = dispatch.prepared_native_read() {
            if request.stage != worker.role().agent_stage()
                || dispatch.command().provider() != worker.role().provider()
            {
                return Err(Failure::InvalidInput);
            }
            let config = self
                .tool_free_read
                .iter()
                .find(|config| config.stage == request.stage)
                .ok_or(Failure::Unavailable)?;
            self.remember_native_read(
                dispatch.lease(),
                request.operation_id,
                worker,
                cancellation.clone(),
            )?;
            let result = worker
                .run_native_tool_free_read(
                    &dispatch,
                    &config.scope,
                    &config.bundle,
                    &config.route,
                    budget,
                    cancellation.clone(),
                )
                .await;
            let output = match result {
                Ok(output) => output,
                Err(error) => {
                    // A proven stopped lifecycle need not hold the active
                    // entry after output validation fails. Unresolved work
                    // stays remembered and cannot be replaced.
                    if worker.has_durable_stop(dispatch.lease(), request.operation_id) {
                        self.release_worker(dispatch.lease(), request.operation_id)
                            .map_err(|_| Failure::Unavailable)?;
                    }
                    return Err(failure(error));
                }
            };
            if cancellation.cancelled() || output.staged.is_some() {
                if worker.has_durable_stop(dispatch.lease(), request.operation_id) {
                    self.release_worker(dispatch.lease(), request.operation_id)
                        .map_err(|_| Failure::Unavailable)?;
                }
                return Err(Failure::Unavailable);
            }
            self.release_worker(dispatch.lease(), request.operation_id)
                .map_err(|_| Failure::Unavailable)?;
            return Ok(StoppedProviderOutput {
                request,
                fencing_token: dispatch.lease().fencing_token,
                stdout: output.stdout,
                final_message: output.final_message,
                exit_success: true,
                patch_result: None,
                observed_candidate: None,
            });
        }
        if request.stage == AgentStage::Implement
            && dispatch.command().provider() == Provider::Codex
            && let Some(config) = &self.tool_free_patch
        {
            return self
                .execute_tool_free_patch(
                    dispatch,
                    &config.scope,
                    &config.bundle,
                    &config.route,
                    budget,
                    cancellation,
                )
                .await;
        }
        if let Some(config) = self
            .tool_free_read
            .iter()
            .find(|config| config.stage == request.stage)
        {
            let worker = dispatch.prepared_worker().ok_or(Failure::Unavailable)?;
            self.remember_worker(dispatch.lease(), request.operation_id, worker)?;
            let output = worker
                .run_tool_free_read_dispatch(
                    &dispatch,
                    &config.scope,
                    &config.bundle,
                    &config.route,
                    budget,
                    cancellation.clone(),
                )
                .await
                .map_err(failure)?;
            if cancellation.cancelled() || output.staged.is_some() {
                return Err(Failure::Unavailable);
            }
            self.release_worker(dispatch.lease(), request.operation_id)
                .map_err(|_| Failure::Unavailable)?;
            return Ok(StoppedProviderOutput {
                request,
                fencing_token: dispatch.lease().fencing_token,
                stdout: output.stdout,
                final_message: output.final_message,
                exit_success: true,
                patch_result: None,
                observed_candidate: None,
            });
        }
        let route = self
            .route(dispatch.command().provider())
            .ok_or(Failure::Unavailable)?;
        let candidates = match request.stage {
            AgentStage::Implement => Some(self.candidates.clone().ok_or(Failure::Unavailable)?),
            _ => None,
        };
        // The registered source-bound worker was prepared before task disclosure.
        // Never substitute a stale operation's worker for this dispatch.
        let worker = dispatch
            .prepared_worker()
            .or(self.worker.as_ref())
            .ok_or(Failure::Unavailable)?;
        self.remember_worker(dispatch.lease(), request.operation_id, worker)?;
        // Retain the exact worker if execution returns an error or its future
        // is dropped. The independent stop path can still resolve it.
        let output = worker
            .run_live_provider_dispatch(route, &dispatch, budget, cancellation.clone())
            .await
            .map_err(failure)?;
        let observed_candidate = match (output.staged, candidates) {
            (None, None) => None,
            (Some(staged), Some(candidates)) => {
                let task_id = request.task_id;
                let operation_id = request.operation_id;
                let committed = tokio::task::spawn_blocking(move || {
                    let result = commit_staged_candidate(
                        &candidates.repository,
                        CommitSnapshotParents {
                            base: &candidates.base_snapshot_parent,
                            candidate: &candidates.candidate_snapshot_parent,
                        },
                        &staged,
                        task_id,
                        operation_id,
                    );
                    if result.is_err() {
                        // A rejected staging conveys nothing; remove it.
                        let _ = staged.cleanup();
                    }
                    result
                })
                .await
                .map_err(|_| Failure::Unavailable)?
                .map_err(|_| Failure::Unavailable)?;
                Some(committed)
            }
            (Some(staged), None) => {
                let _ = tokio::task::spawn_blocking(move || staged.cleanup()).await;
                return Err(Failure::Unavailable);
            }
            (None, Some(_)) => return Err(Failure::Unavailable),
        };
        if cancellation.cancelled() {
            return Err(Failure::Cancelled);
        }
        self.release_worker(dispatch.lease(), request.operation_id)
            .map_err(|_| Failure::Unavailable)?;
        Ok(StoppedProviderOutput {
            request,
            fencing_token: dispatch.lease().fencing_token,
            stdout: output.stdout,
            final_message: output.final_message,
            exit_success: true,
            #[cfg(target_os = "linux")]
            patch_result: None,
            observed_candidate,
        })
    }

    async fn stop_and_verify(&self, lease: &Lease, operation_id: Uuid) -> Result<(), ()> {
        // Clone under the mutex, await without holding it. Another operation
        // cannot substitute its worker or release this entry.
        let remembered = {
            let active = self.active.lock().map_err(|_| ())?;
            match active.as_ref() {
                Some(value) if &value.lease == lease && value.operation_id == operation_id => {
                    Some((value.worker.clone(), value.native_cancellation.clone()))
                }
                Some(_) => return Err(()),
                None => None,
            }
        };
        if let Some((worker, cancellation)) = remembered {
            match worker {
                crate::supervisor::PreparedProviderBackend::Docker(worker) => {
                    worker
                        .stop_operation(lease, operation_id)
                        .await
                        .map_err(|_| ())?;
                }
                crate::supervisor::PreparedProviderBackend::NativeImplement(worker) => {
                    cancellation.ok_or(())?.cancel();
                    worker
                        .wait_for_stopped(lease, operation_id)
                        .await
                        .map_err(|_| ())?;
                }
                crate::supervisor::PreparedProviderBackend::NativeRead(worker) => {
                    cancellation.ok_or(())?.cancel();
                    worker
                        .wait_for_stopped(lease, operation_id)
                        .await
                        .map_err(|_| ())?;
                }
            }
            self.release_worker(lease, operation_id)
        } else if let Some(worker) = &self.worker {
            worker
                .stop_operation(lease, operation_id)
                .await
                .map_err(|_| ())
        } else {
            // RegisteredProviderInput independently verifies a durable stop.
            // Absence of a remembered worker is not itself proof.
            Err(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{authorized, failure, validate_routes};
    use crate::{
        agent::{Failure, Provider},
        supervisor::{LiveProviderRoute, SupervisorError},
    };

    #[test]
    fn configured_routes_stay_closed_without_a_credential_boundary() {
        let claude = LiveProviderRoute::new(Provider::Claude, "mipsorcu-review-egress").unwrap();
        let codex = LiveProviderRoute::new(Provider::Codex, "mipsorcu-codex-egress").unwrap();
        let routes = vec![claude.clone(), codex];
        assert_eq!(validate_routes(&routes), Ok(()));
        for provider in [Provider::Claude, Provider::Codex, Provider::DeepSeekHarness] {
            assert_eq!(authorized(&routes, provider), Err(Failure::Unavailable));
        }
        assert_eq!(authorized(&[], Provider::Claude), Err(Failure::Unavailable));
        assert_eq!(
            validate_routes(&[claude.clone(), claude]),
            Err(SupervisorError::InvalidConfiguration)
        );
    }

    #[test]
    fn tool_free_implement_route_does_not_authorize_plan_or_review() {
        use super::{AgentStage, ProviderSupervisor, TokenBudgetMode};
        use sha3::{Digest, Sha3_256};
        use std::{fs, os::unix::fs::PermissionsExt};
        struct NoPrompt;
        impl super::TaskPromptSource for NoPrompt {
            async fn task_prompt(
                &self,
                _: &super::Lease,
                _: super::AgentRequest,
                _: &super::TaskRecord,
            ) -> Result<String, Failure> {
                panic!("role preflight must not read a prompt");
            }
        }
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let root =
            std::env::temp_dir().join(format!("mipsorcu-role-route-{}", super::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = Cleanup(fs::canonicalize(root).unwrap());
        let profile = root.0.join("profile");
        fs::create_dir(&profile).unwrap();
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o700)).unwrap();
        let gateway_parent = root.0.join("gateways");
        fs::create_dir(&gateway_parent).unwrap();
        fs::set_permissions(&gateway_parent, fs::Permissions::from_mode(0o700)).unwrap();
        let policy = |provider| {
            crate::inference_egress::ProviderEgressPolicy::new(
                provider,
                &[if provider == Provider::Codex {
                    "chatgpt.com".to_owned()
                } else {
                    "api.anthropic.com".to_owned()
                }],
            )
            .unwrap()
        };

        let bundle = crate::policy::PolicyBundle::parse(br#"{
            "version":3,"planner":"codex","token_budget_mode":"development_post_usage",
            "repository":"org/repo","base_branch":"develop","base_sha":"0123456789012345678901234567890123456789",
            "head_repository":"org/repo","head_ref_prefix":"orchestrator","pull_author":"orchestrator-bot",
            "allowed_assignee":"codex-worker","required_checks":[{"name":"ci","app_id":42}],
            "minimum_approvals":1,"validation_check":"ci",
            "limits":{"max_attempts":3,"max_runtime_seconds":600,"max_model_tokens":10000}
        }"#).unwrap();
        let fingerprint: String = bundle
            .operator_configuration_fingerprint()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let scope_value = serde_json::json!({
            "version":1,"configuration_fingerprint":fingerprint,
            "task_id":super::Uuid::new_v4(),"provider":Provider::Codex,"stage":AgentStage::Implement,
            "source_sha":"a".repeat(40),"expires_unix_seconds":u64::MAX,
            "files":[{"path":"lib.rs","sha3_256":"b".repeat(64)}]
        });
        let bytes = scope_value.to_string().into_bytes();
        let scope = crate::source_context::PinnedSourceContext::parse(
            &bytes,
            Sha3_256::digest(&bytes).into(),
        )
        .unwrap();
        let candidate = super::LiveCandidateRepository {
            repository: root.0.join("repo"),
            base_snapshot_parent: root.0.join("base"),
            candidate_snapshot_parent: root.0.join("candidate"),
        };
        let new_supervisor = || {
            super::RootlessProviderSupervisor::new_registered(
                Vec::new(),
                Some(candidate.clone()),
                NoPrompt,
            )
            .unwrap()
        };
        let wrong = crate::supervisor::ToolFreeInferenceRoute::new_gateway(
            &profile,
            &gateway_parent,
            policy(Provider::Claude),
        )
        .unwrap();
        assert!(
            new_supervisor()
                .with_tool_free_patch(scope.clone(), bundle.clone(), wrong)
                .is_err()
        );
        let route = crate::supervisor::ToolFreeInferenceRoute::new_gateway(
            &profile,
            &gateway_parent,
            policy(Provider::Codex),
        )
        .unwrap();
        let supervisor = new_supervisor()
            .with_tool_free_patch(scope, bundle.clone(), route.clone())
            .unwrap();
        let mode = TokenBudgetMode::DevelopmentPostUsage;
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Codex, AgentStage::Implement, mode),
            Ok(())
        );
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Codex, AgentStage::Plan, mode),
            Err(Failure::Unavailable)
        );
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Claude, AgentStage::Review, mode),
            Err(Failure::Unavailable)
        );
        assert_eq!(
            supervisor.check_authorized_stage(
                Provider::Codex,
                AgentStage::Implement,
                TokenBudgetMode::Strict
            ),
            Err(Failure::Unavailable)
        );
        let scope_for = |provider, stage| {
            let mut value = scope_value.clone();
            value["provider"] = serde_json::to_value(provider).unwrap();
            value["stage"] = serde_json::to_value(stage).unwrap();
            let bytes = value.to_string().into_bytes();
            crate::source_context::PinnedSourceContext::parse(
                &bytes,
                Sha3_256::digest(&bytes).into(),
            )
            .unwrap()
        };
        let supervisor = supervisor
            .with_tool_free_read(
                AgentStage::Plan,
                scope_for(Provider::Codex, AgentStage::Plan),
                bundle.clone(),
                route,
            )
            .unwrap();
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Codex, AgentStage::Plan, mode),
            Ok(())
        );
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Claude, AgentStage::Review, mode),
            Err(Failure::Unavailable)
        );
        let review_profile = root.0.join("review-profile");
        fs::create_dir(&review_profile).unwrap();
        fs::set_permissions(&review_profile, fs::Permissions::from_mode(0o700)).unwrap();
        let bad = crate::supervisor::ToolFreeInferenceRoute::new_gateway(
            &profile,
            &gateway_parent,
            policy(Provider::Claude),
        )
        .unwrap();
        assert!(!super::matching_role_configuration(
            &bundle,
            &supervisor.tool_free_patch.as_ref().unwrap().route,
            &bundle,
            &bad
        ));
        let review = crate::supervisor::ToolFreeInferenceRoute::new_gateway(
            &review_profile,
            &gateway_parent,
            policy(Provider::Claude),
        )
        .unwrap();
        let supervisor = supervisor
            .with_tool_free_read(
                AgentStage::Review,
                scope_for(Provider::Claude, AgentStage::Review),
                bundle,
                review,
            )
            .unwrap();
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Claude, AgentStage::Review, mode),
            Ok(())
        );
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Codex, AgentStage::Review, mode),
            Err(Failure::Unavailable)
        );
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            supervisor.check_authorized_stage(Provider::Codex, AgentStage::Implement, mode),
            Err(Failure::Unavailable)
        );
    }

    #[tokio::test]
    async fn registered_supervisor_needs_no_preacquired_worker_and_refuses_unproved_stop() {
        struct NoPrompt;
        impl super::TaskPromptSource for NoPrompt {
            async fn task_prompt(
                &self,
                _: &super::Lease,
                _: super::AgentRequest,
                _: &super::TaskRecord,
            ) -> Result<String, Failure> {
                panic!("unregistered prompt path must not be used")
            }
        }
        use super::ProviderSupervisor;
        let route = LiveProviderRoute::new(Provider::Codex, "mipsorcu-codex-egress").unwrap();
        let supervisor =
            super::RootlessProviderSupervisor::new_registered(vec![route], None, NoPrompt).unwrap();
        for mode in [
            super::TokenBudgetMode::Strict,
            super::TokenBudgetMode::DevelopmentPostUsage,
        ] {
            assert_eq!(
                supervisor.check_authorized_route_for_mode(Provider::Codex, mode),
                Err(Failure::Unavailable)
            );
        }
        let lease = super::Lease {
            task_id: super::Uuid::new_v4(),
            owner: "fixture".to_owned(),
            fencing_token: 1,
        };
        assert_eq!(
            supervisor
                .stop_and_verify(&lease, super::Uuid::new_v4())
                .await,
            Err(())
        );
    }

    #[test]
    fn worker_errors_map_to_engine_failures_without_detail() {
        assert_eq!(failure(SupervisorError::Cancelled), Failure::Cancelled);
        assert_eq!(failure(SupervisorError::TimedOut), Failure::Timeout);
        assert_eq!(failure(SupervisorError::DockerTimeout), Failure::Timeout);
        for error in [
            SupervisorError::LeaseUnavailable,
            SupervisorError::OutputInvalid,
            SupervisorError::UnsafeWorkspace,
            SupervisorError::InvalidConfiguration,
            SupervisorError::CredentialBoundaryUnavailable,
        ] {
            assert_eq!(failure(error), Failure::Unavailable);
        }
    }
}

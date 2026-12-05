use super::*;
use std::sync::Mutex;

use crate::{
    agent::Failure,
    domain::{CiObservation, CiStatus, ObservedFacts},
    provider_protocol::TotalTokenUsage,
};

const TASK_ID: Uuid = Uuid::from_u128(0x101);
const LEASE_FENCE: i64 = 41;
const TASK_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const IMPLEMENTED_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const REPAIRED_SHA: &str = "cccccccccccccccccccccccccccccccccccccccc";
const PULL_REQUEST: u64 = 123;
const CODEX_SESSION: Uuid = Uuid::from_u128(0x303);

#[derive(Default)]
struct Calls {
    routes: Vec<Provider>,
    prompts: Vec<AgentRequest>,
    dispatches: Vec<(AgentRequest, i64)>,
    command_inputs: Vec<Vec<u8>>,
    workspace_checks: Vec<(Uuid, i64)>,
}

struct FakeSupervisor {
    route_available: bool,
    fail_on_route_check: Option<usize>,
    candidate_operation: Option<Uuid>,
    candidate_parent: Option<String>,
    candidate_sha: Option<String>,
    repair_workspace_available: bool,
    calls: Mutex<Calls>,
}

impl FakeSupervisor {
    fn new(route_available: bool) -> Self {
        Self {
            route_available,
            fail_on_route_check: None,
            candidate_operation: None,
            candidate_parent: None,
            candidate_sha: None,
            repair_workspace_available: false,
            calls: Mutex::new(Calls::default()),
        }
    }

    fn route_fails_after_prompt() -> Self {
        Self {
            fail_on_route_check: Some(2),
            ..Self::new(true)
        }
    }

    fn calls(&self) -> CallsSnapshot {
        let calls = self.calls.lock().expect("fake supervisor lock");
        CallsSnapshot {
            routes: calls.routes.clone(),
            prompts: calls.prompts.clone(),
            dispatches: calls.dispatches.clone(),
            command_inputs: calls.command_inputs.clone(),
            workspace_checks: calls.workspace_checks.clone(),
        }
    }
}

struct CallsSnapshot {
    routes: Vec<Provider>,
    prompts: Vec<AgentRequest>,
    dispatches: Vec<(AgentRequest, i64)>,
    command_inputs: Vec<Vec<u8>>,
    workspace_checks: Vec<(Uuid, i64)>,
}

impl sealed::Sealed for FakeSupervisor {}

impl ProviderSupervisor for FakeSupervisor {
    fn check_authorized_route(&self, provider: Provider) -> Result<(), Failure> {
        let check_number = {
            let mut calls = self.calls.lock().map_err(|_| Failure::Unavailable)?;
            calls.routes.push(provider);
            calls.routes.len()
        };
        if self.route_available && self.fail_on_route_check != Some(check_number) {
            Ok(())
        } else {
            Err(Failure::Unavailable)
        }
    }

    async fn task_prompt(
        &self,
        _: &Lease,
        request: AgentRequest,
        _: &TaskRecord,
    ) -> Result<String, Failure> {
        self.calls
            .lock()
            .map_err(|_| Failure::Unavailable)?
            .prompts
            .push(request);
        Ok("synthetic task prompt".to_owned())
    }

    async fn verify_repair_workspace(
        &self,
        lease: &Lease,
        operation_id: Uuid,
        _: &TaskRecord,
        _: &TrustedPolicy,
    ) -> Result<(), Failure> {
        self.calls
            .lock()
            .map_err(|_| Failure::Unavailable)?
            .workspace_checks
            .push((operation_id, lease.fencing_token));
        if self.repair_workspace_available {
            Ok(())
        } else {
            Err(Failure::Unavailable)
        }
    }

    async fn execute(
        &self,
        lease: &Lease,
        command: &PreparedProviderCommand,
        _: ExecutionBudget,
        _: Cancellation,
    ) -> Result<StoppedProviderOutput, Failure> {
        let request = command.request();
        {
            let mut calls = self.calls.lock().map_err(|_| Failure::Unavailable)?;
            calls.dispatches.push((request, lease.fencing_token));
            calls.command_inputs.push(command.stdin().to_vec());
        }

        let identity = command_identity(command)?;
        let (stdout, final_message) = match command.provider() {
            Provider::Codex => codex_output(request, &identity),
            Provider::Claude => (claude_output(command, &identity)?, None),
            Provider::DeepSeekHarness => return Err(Failure::Unavailable),
        };

        Ok(StoppedProviderOutput {
            request,
            fencing_token: lease.fencing_token,
            stdout,
            final_message,
            exit_success: true,
            observed_candidate: (request.stage == AgentStage::Implement).then(|| {
                StagedCandidateCommit::synthetic(
                    request.task_id,
                    self.candidate_operation.unwrap_or(request.operation_id),
                    self.candidate_parent.as_deref().unwrap_or(TASK_SHA),
                    self.candidate_sha.as_deref().unwrap_or(IMPLEMENTED_SHA),
                )
            }),
        })
    }

    async fn stop_and_verify(&self, _: &Lease, _: Uuid) -> Result<(), ()> {
        Ok(())
    }
}

struct CommandIdentity {
    task_id: String,
    operation_id: String,
    invocation_id: String,
}

fn command_identity(command: &PreparedProviderCommand) -> Result<CommandIdentity, Failure> {
    let stdin = std::str::from_utf8(command.stdin()).map_err(|_| Failure::InvalidInput)?;
    let field = |name: &str| {
        stdin
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .map(str::to_owned)
            .ok_or(Failure::InvalidInput)
    };
    Ok(CommandIdentity {
        task_id: field("Task ID")?,
        operation_id: field("Operation ID")?,
        invocation_id: field("Invocation ID")?,
    })
}

fn codex_output(request: AgentRequest, identity: &CommandIdentity) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut final_message = serde_json::json!({
        "task_id": identity.task_id,
        "operation_id": identity.operation_id,
        "invocation_id": identity.invocation_id,
        "outcome": "completed",
    });
    if request.stage == AgentStage::Plan {
        final_message["plan"] = serde_json::json!({
            "requirements": ["fixture requirement"],
            "steps": ["fixture step"],
        });
    }
    let final_message = final_message.to_string().into_bytes();
    let events = [
        serde_json::json!({"type":"thread.started", "thread_id":CODEX_SESSION.to_string()}),
        serde_json::json!({"type":"turn.started"}),
        serde_json::json!({"type":"item.completed", "item":{"type":"agent_message", "text":std::str::from_utf8(&final_message).expect("fixture JSON is UTF-8")}}),
        serde_json::json!({"type":"turn.completed", "usage":{"input_tokens":10,"output_tokens":3}}),
    ];
    let stdout = events
        .iter()
        .map(|event| event.to_string() + "\n")
        .collect::<String>()
        .into_bytes();
    (stdout, Some(final_message))
}

fn claude_output(
    command: &PreparedProviderCommand,
    identity: &CommandIdentity,
) -> Result<Vec<u8>, Failure> {
    let args = command.args();
    let session_id = args
        .windows(2)
        .find(|pair| pair[0] == "--session-id")
        .map(|pair| pair[1].clone())
        .ok_or(Failure::InvalidInput)?;
    Ok(serde_json::json!({
        "type": "result",
        "subtype": "success",
        "is_error": false,
        "session_id": session_id,
        "structured_output": {
            "task_id": identity.task_id,
            "operation_id": identity.operation_id,
            "invocation_id": identity.invocation_id,
            "outcome": "approved",
            "findings": [],
        },
    })
    .to_string()
    .into_bytes())
}

fn lease() -> Lease {
    Lease {
        task_id: TASK_ID,
        owner: "worker-fixture".to_owned(),
        fencing_token: LEASE_FENCE,
    }
}

fn task(state: State) -> TaskRecord {
    TaskRecord {
        task_id: TASK_ID.to_string(),
        issue_number: 17,
        base_sha: TASK_SHA.to_owned(),
        max_attempts: 3,
        head_sha: match state {
            State::Reviewing => Some(TASK_SHA.to_owned()),
            State::Repairing => Some(IMPLEMENTED_SHA.to_owned()),
            _ => None,
        },
        state,
        attempts: 1,
        assignee: None,
        implementer: None,
        reviewer: None,
        session_id: None,
        mock_github_journal: None,
        mock_runtime_fingerprint: None,
        validation_passed: false,
        pull_request: (state == State::Repairing).then_some(PULL_REQUEST),
        checkpoint: None,
        elapsed: Duration::ZERO,
        model_tokens: 0,
        model_budget: 1_000,
    }
}

fn policy() -> TrustedPolicy {
    TrustedPolicy {
        base_ref: "develop".to_owned(),
        base_sha: TASK_SHA.to_owned(),
        allowed_assignee: "bot".to_owned(),
        required_checks: vec!["ci".to_owned()],
        max_attempts: 3,
        max_runtime: Duration::from_secs(600),
        max_model_tokens: 1_000,
    }
}

fn budget() -> ExecutionBudget {
    ExecutionBudget {
        remaining_runtime: Duration::from_secs(120),
        remaining_model_tokens: 500,
    }
}

fn failed_ci_facts(task: &TaskRecord, policy: &TrustedPolicy) -> ObservedFacts {
    let head_sha = task
        .head_sha
        .clone()
        .expect("repair task has a public head");
    ObservedFacts {
        policy_base_ref: policy.base_ref.clone(),
        policy_base_sha: policy.base_sha.clone(),
        issue_open: true,
        base_sha: policy.base_sha.clone(),
        head_sha: head_sha.clone(),
        pr_number: task.pull_request,
        pr_head_sha: Some(head_sha.clone()),
        pr_base_ref: Some(policy.base_ref.clone()),
        pr_base_sha: Some(policy.base_sha.clone()),
        ci: Some(CiObservation {
            head_sha,
            pull_request: task.pull_request.expect("repair task has a pull request"),
            status: CiStatus::Failed,
        }),
        ..ObservedFacts::default()
    }
}

fn runner(supervisor: FakeSupervisor) -> ProviderStageRunner<FakeSupervisor> {
    ProviderStageRunner::new(AutonomyConfig::approved_mock_defaults(), supervisor)
}

#[tokio::test]
async fn unavailable_route_fails_before_prompt_or_dispatch() {
    let supervisor = FakeSupervisor::new(false);
    let runner = runner(supervisor);
    let lease = lease();
    let task = task(State::Planning);
    let result = runner
        .execute_with_provider_context(
            &lease,
            operation_key(lease.task_id, task.attempts, task.state, Stage::Plan),
            Stage::Plan,
            &task,
            &policy(),
            budget(),
            None,
            Cancellation::default(),
        )
        .await;

    assert!(matches!(
        result,
        Err(StageFailure::Agent(Failure::Unavailable))
    ));
    let calls = runner.supervisor.calls();
    assert_eq!(calls.prompts, Vec::<AgentRequest>::new());
    assert!(calls.dispatches.is_empty());
}

#[tokio::test]
async fn pre_cancelled_stage_does_not_check_route_read_prompt_or_dispatch() {
    let supervisor = FakeSupervisor::new(true);
    let runner = runner(supervisor);
    let lease = lease();
    let task = task(State::Planning);
    let cancellation = Cancellation::default();
    cancellation.cancel();
    let result = runner
        .execute_with_provider_context(
            &lease,
            operation_key(lease.task_id, task.attempts, task.state, Stage::Plan),
            Stage::Plan,
            &task,
            &policy(),
            budget(),
            None,
            cancellation,
        )
        .await;

    assert_eq!(result.err(), Some(StageFailure::Cancelled));
    let calls = runner.supervisor.calls();
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());
}

#[tokio::test]
async fn route_rejected_after_prompt_does_not_dispatch() {
    let supervisor = FakeSupervisor::route_fails_after_prompt();
    let runner = runner(supervisor);
    let lease = lease();
    let task = task(State::Planning);
    let result = runner
        .execute_with_provider_context(
            &lease,
            operation_key(lease.task_id, task.attempts, task.state, Stage::Plan),
            Stage::Plan,
            &task,
            &policy(),
            budget(),
            None,
            Cancellation::default(),
        )
        .await;

    assert!(matches!(
        result,
        Err(StageFailure::Agent(Failure::Unavailable))
    ));
    let calls = runner.supervisor.calls();
    assert_eq!(calls.routes, vec![Provider::Codex, Provider::Codex]);
    assert_eq!(calls.prompts.len(), 1);
    assert!(calls.dispatches.is_empty());
}

#[tokio::test]
async fn codex_plan_handoff_uses_correlated_results_and_same_lease_fence() {
    let supervisor = FakeSupervisor::new(true);
    let mut runner = runner(supervisor);
    let lease = lease();
    let plan_task = task(State::Planning);
    let plan_key = operation_key(
        lease.task_id,
        plan_task.attempts,
        plan_task.state,
        Stage::Plan,
    );
    let planned = runner
        .execute_with_provider_context(
            &lease,
            plan_key,
            Stage::Plan,
            &plan_task,
            &policy(),
            budget(),
            None,
            Cancellation::default(),
        )
        .await
        .expect("synthetic Codex Plan output follows the production parser");
    let plan_result = planned
        .provider_result
        .as_ref()
        .expect("Plan remains in-memory");

    assert_eq!(
        planned.output.session_id.as_deref(),
        Some(CODEX_SESSION.to_string().as_str())
    );
    assert_eq!(planned.output.model_tokens, 13);
    assert_eq!(plan_result.request.task_id, TASK_ID);
    assert_eq!(plan_result.request.operation_id, plan_key);
    assert_eq!(plan_result.usage.total_tokens, TotalTokenUsage::Unknown);
    assert_eq!(
        plan_result.codex_plan().map(|plan| plan.requirements()),
        Some(&["fixture requirement".to_owned()][..])
    );

    let mut implement_task = task(State::Implementing);
    implement_task.session_id = planned.output.session_id.clone();
    implement_task.base_sha.make_ascii_uppercase();
    let mut implement_policy = policy();
    implement_policy.base_sha.make_ascii_uppercase();
    let implement_key = operation_key(
        lease.task_id,
        implement_task.attempts,
        implement_task.state,
        Stage::Implement,
    );
    let implemented = runner
        .execute_with_provider_context(
            &lease,
            implement_key,
            Stage::Implement,
            &implement_task,
            &implement_policy,
            budget(),
            Some(ProviderStageContext::Plan(plan_result)),
            Cancellation::default(),
        )
        .await
        .expect("same-run Plan result is accepted for implementation");

    assert_eq!(
        implemented.output.head_sha.as_deref(),
        Some(IMPLEMENTED_SHA)
    );
    assert_eq!(implemented.output.model_tokens, 13);
    assert!(implemented.provider_result.is_none());
    let calls = runner.supervisor.calls();
    assert_eq!(calls.dispatches.len(), 2);
    assert_eq!(calls.dispatches[0], (plan_result.request, LEASE_FENCE));
    assert_eq!(calls.dispatches[1].0.task_id, TASK_ID);
    assert_eq!(calls.dispatches[1].0.operation_id, implement_key);
    assert_eq!(calls.dispatches[1].0.stage, AgentStage::Implement);
    assert_eq!(calls.dispatches[1].1, LEASE_FENCE);

    runner.supervisor.candidate_operation = Some(plan_key);
    let mismatched_candidate = runner
        .execute_with_provider_context(
            &lease,
            implement_key,
            Stage::Implement,
            &implement_task,
            &implement_policy,
            budget(),
            Some(ProviderStageContext::Plan(plan_result)),
            Cancellation::default(),
        )
        .await;
    assert_eq!(
        mismatched_candidate.err(),
        Some(StageFailure::InvalidOperationResult)
    );
}

#[tokio::test]
async fn verified_failed_ci_repair_uses_codex_without_plan_and_keeps_old_head_as_parent() {
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.repair_workspace_available = true;
    supervisor.candidate_parent = Some(IMPLEMENTED_SHA.to_owned());
    supervisor.candidate_sha = Some(REPAIRED_SHA.to_owned());
    let runner = runner(supervisor);
    let lease = lease();
    let task = task(State::Repairing);
    let policy = policy();
    let facts = failed_ci_facts(&task, &policy);
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);

    let repair = runner
        .verify_repair_context(&lease, key, &task, &policy, &facts)
        .await
        .expect("current failed CI and workspace proof authorize a repair start");
    let context = match repair {
        RepairProof::StartCi(context) => context,
        _ => panic!("a new failed-CI repair must carry its correlated context"),
    };
    let result = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Implement,
            &task,
            &policy,
            budget(),
            Some(ProviderStageContext::CiRepair(&context)),
            Cancellation::default(),
        )
        .await
        .expect("a verified CI repair uses the configured Codex implementer");

    assert_eq!(result.output.head_sha.as_deref(), Some(REPAIRED_SHA));
    assert_eq!(task.head_sha.as_deref(), Some(IMPLEMENTED_SHA));
    assert_eq!(result.output.model_tokens, 13);
    assert!(result.provider_result.is_none());
    let calls = runner.supervisor.calls();
    assert_eq!(calls.routes, vec![Provider::Codex, Provider::Codex]);
    assert_eq!(calls.prompts.len(), 1);
    assert_eq!(calls.prompts[0].operation_id, key);
    assert_eq!(calls.prompts[0].attempt, task.attempts);
    assert_eq!(calls.prompts[0].stage, AgentStage::Implement);
    assert_eq!(calls.prompts[0].role, AgentRole::Implementer);
    assert_eq!(calls.dispatches.len(), 1);
    assert_eq!(calls.dispatches[0], (calls.prompts[0], LEASE_FENCE));
    assert_eq!(
        calls.workspace_checks,
        vec![(key, LEASE_FENCE), (key, LEASE_FENCE)]
    );
    let command_input =
        String::from_utf8(calls.command_inputs[0].clone()).expect("fixture Codex request is UTF-8");
    assert!(command_input.contains(
        "Required GitHub CI failed for pull request #123 at bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb."
    ));
}

#[tokio::test]
async fn failed_ci_repair_rejects_unreliable_evidence_or_missing_workspace_proof_before_provider() {
    let mut supervisor = FakeSupervisor::new(true);
    // The supervisor's default repair-workspace behavior fails closed.
    supervisor.repair_workspace_available = false;
    let runner = runner(supervisor);
    let lease = lease();
    let task = task(State::Repairing);
    let policy = policy();
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);
    let mut facts = failed_ci_facts(&task, &policy);

    let missing_context = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Implement,
            &task,
            &policy,
            budget(),
            None,
            Cancellation::default(),
        )
        .await;
    assert_eq!(
        missing_context.err(),
        Some(StageFailure::Agent(Failure::Unavailable))
    );

    assert!(
        runner
            .verify_repair_context(&lease, key, &task, &policy, &facts)
            .await
            .is_err()
    );
    facts.ci.as_mut().expect("CI fixture exists").status = CiStatus::Passed;
    assert!(
        runner
            .verify_repair_context(&lease, key, &task, &policy, &facts)
            .await
            .is_err()
    );
    facts.ci.as_mut().expect("CI fixture exists").status = CiStatus::Failed;
    facts.ci = None;
    assert!(
        runner
            .verify_repair_context(&lease, key, &task, &policy, &facts)
            .await
            .is_err()
    );

    let unavailable_runner = ProviderStageRunner::new(
        AutonomyConfig::approved_mock_defaults(),
        UnavailableSupervisor,
    );
    let failed_facts = failed_ci_facts(&task, &policy);
    assert!(
        unavailable_runner
            .verify_repair_context(&lease, key, &task, &policy, &failed_facts)
            .await
            .is_err()
    );

    let calls = runner.supervisor.calls();
    assert_eq!(calls.workspace_checks, vec![(key, LEASE_FENCE)]);
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());
}

#[tokio::test]
async fn failed_ci_repair_context_rejects_wrong_pull_request_head_and_fencing_generation() {
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.repair_workspace_available = true;
    let runner = runner(supervisor);
    let lease = lease();
    let task = task(State::Repairing);
    let policy = policy();
    let facts = failed_ci_facts(&task, &policy);
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);
    let context = CiRepairContext::from_evidence(&lease, key, &task, &policy, &facts)
        .expect("fixture evidence binds to the task");

    let mut wrong_pull = task.clone();
    wrong_pull.pull_request = Some(PULL_REQUEST + 1);
    let rejected_pull = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Implement,
            &wrong_pull,
            &policy,
            budget(),
            Some(ProviderStageContext::CiRepair(&context)),
            Cancellation::default(),
        )
        .await;
    assert_eq!(rejected_pull.err(), Some(StageFailure::InvalidInput));

    let mut wrong_head = task.clone();
    wrong_head.head_sha = Some(TASK_SHA.to_owned());
    let rejected_head = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Implement,
            &wrong_head,
            &policy,
            budget(),
            Some(ProviderStageContext::CiRepair(&context)),
            Cancellation::default(),
        )
        .await;
    assert_eq!(rejected_head.err(), Some(StageFailure::InvalidInput));

    let mut stale_lease = lease.clone();
    stale_lease.fencing_token += 1;
    let rejected_fence = runner
        .execute_with_provider_context(
            &stale_lease,
            key,
            Stage::Implement,
            &task,
            &policy,
            budget(),
            Some(ProviderStageContext::CiRepair(&context)),
            Cancellation::default(),
        )
        .await;
    assert_eq!(rejected_fence.err(), Some(StageFailure::InvalidInput));

    let calls = runner.supervisor.calls();
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());
}

#[tokio::test]
async fn claude_review_without_usage_is_rejected_instead_of_counted_as_zero() {
    let supervisor = FakeSupervisor::new(true);
    let runner = runner(supervisor);
    let lease = lease();
    let task = task(State::Reviewing);
    let result = runner
        .execute_with_provider_context(
            &lease,
            operation_key(lease.task_id, task.attempts, task.state, Stage::Review),
            Stage::Review,
            &task,
            &policy(),
            budget(),
            None,
            Cancellation::default(),
        )
        .await;

    assert!(matches!(
        result,
        Err(StageFailure::Agent(Failure::Unavailable))
    ));
    let calls = runner.supervisor.calls();
    assert_eq!(calls.dispatches.len(), 1);
    assert_eq!(calls.dispatches[0].0.stage, AgentStage::Review);
    assert_eq!(calls.dispatches[0].1, LEASE_FENCE);
}

#[tokio::test]
async fn unavailable_candidate_validator_does_not_access_provider_route() {
    let runner = runner(FakeSupervisor::new(false));
    assert!(runner.requires_unpublished_candidate_validation());
    let lease = lease();
    let task = task(State::Implementing);
    let hint = LocalCandidateHint {
        operation_key: operation_key(TASK_ID, task.attempts, task.state, Stage::Implement),
        task_id: TASK_ID,
        attempt: task.attempts,
        original_fencing_token: lease.fencing_token,
        request_hash: crate::engine::request_hash(&task, Stage::Implement),
        base_sha: TASK_SHA.to_owned(),
        parent_sha: TASK_SHA.to_owned(),
        candidate_sha: IMPLEMENTED_SHA.to_owned(),
        result_digest: [0xab; 32],
        model_tokens: 13,
    };
    let checked = runner
        .validate_unpublished_candidate(
            &lease,
            operation_key(TASK_ID, task.attempts, task.state, Stage::Validate),
            &task,
            &policy(),
            &hint,
            ExecutionBudget {
                remaining_model_tokens: 0,
                ..budget()
            },
            Cancellation::default(),
        )
        .await;

    assert_eq!(checked, Err(StageFailure::Agent(Failure::Unavailable)));
    let calls = runner.supervisor.calls();
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());
}

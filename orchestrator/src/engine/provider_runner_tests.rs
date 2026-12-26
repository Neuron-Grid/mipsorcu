use super::*;
use std::sync::Mutex;

use super::super::{RepairRequest, ReviewRepairContext};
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
    dispatch_revisions: Vec<(String, String)>,
    dispatch_request_hashes: Vec<[u8; 32]>,
    command_inputs: Vec<Vec<u8>>,
    workspace_checks: Vec<(Uuid, i64)>,
    authorized_review_findings: Vec<Vec<String>>,
}

struct FakeSupervisor {
    route_available: bool,
    fail_on_route_check: Option<usize>,
    revoke_route_after_workspace: bool,
    candidate_operation: Option<Uuid>,
    candidate_parent: Option<String>,
    candidate_sha: Option<String>,
    repair_workspace_available: bool,
    review_findings: Option<Vec<String>>,
    review_usage_available: bool,
    review_findings_allowed: bool,
    task_text: String,
    calls: Mutex<Calls>,
}

impl FakeSupervisor {
    fn new(route_available: bool) -> Self {
        Self {
            route_available,
            fail_on_route_check: None,
            revoke_route_after_workspace: false,
            candidate_operation: None,
            candidate_parent: None,
            candidate_sha: None,
            repair_workspace_available: false,
            review_findings: None,
            review_usage_available: false,
            review_findings_allowed: false,
            task_text: "synthetic task prompt".to_owned(),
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
            dispatch_revisions: calls.dispatch_revisions.clone(),
            dispatch_request_hashes: calls.dispatch_request_hashes.clone(),
            command_inputs: calls.command_inputs.clone(),
            workspace_checks: calls.workspace_checks.clone(),
            authorized_review_findings: calls.authorized_review_findings.clone(),
        }
    }

    fn clear_calls(&self) {
        *self.calls.lock().expect("fake supervisor lock") = Calls::default();
    }
}

struct CallsSnapshot {
    routes: Vec<Provider>,
    prompts: Vec<AgentRequest>,
    dispatches: Vec<(AgentRequest, i64)>,
    dispatch_revisions: Vec<(String, String)>,
    dispatch_request_hashes: Vec<[u8; 32]>,
    command_inputs: Vec<Vec<u8>>,
    workspace_checks: Vec<(Uuid, i64)>,
    authorized_review_findings: Vec<Vec<String>>,
}

impl sealed::Sealed for FakeSupervisor {}

impl ProviderSupervisor for FakeSupervisor {
    fn check_authorized_route(&self, provider: Provider) -> Result<(), Failure> {
        let mut calls = self.calls.lock().map_err(|_| Failure::Unavailable)?;
        calls.routes.push(provider);
        if self.route_available
            && self.fail_on_route_check != Some(calls.routes.len())
            && (!self.revoke_route_after_workspace || calls.workspace_checks.is_empty())
        {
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
        Ok(self.task_text.clone())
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

    async fn authorize_review_findings(
        &self,
        _: &Lease,
        _: Uuid,
        _: &TaskRecord,
        findings: &[String],
    ) -> Result<(), Failure> {
        self.calls
            .lock()
            .map_err(|_| Failure::Unavailable)?
            .authorized_review_findings
            .push(findings.to_vec());
        if self.review_findings_allowed {
            Ok(())
        } else {
            Err(Failure::Unavailable)
        }
    }

    async fn execute_bound(
        &self,
        dispatch: ProviderDispatch<'_>,
        _: ExecutionBudget,
        _: Cancellation,
    ) -> Result<StoppedProviderOutput, Failure> {
        let lease = dispatch.lease();
        let command = dispatch.command();
        let request = command.request();
        {
            let mut calls = self.calls.lock().map_err(|_| Failure::Unavailable)?;
            calls.dispatches.push((request, lease.fencing_token));
            calls.dispatch_revisions.push((
                dispatch.base_sha().to_owned(),
                dispatch.source_sha().to_owned(),
            ));
            calls.dispatch_request_hashes.push(*dispatch.request_hash());
            calls.command_inputs.push(command.stdin().to_vec());
        }

        let (stdout, final_message) = match command.provider() {
            Provider::Codex => codex_output(request, &command_identity(command)?),
            Provider::Claude => (
                claude_output(
                    command,
                    &command_identity(command)?,
                    self.review_findings.as_deref(),
                    self.review_usage_available,
                )?,
                None,
            ),
            Provider::DeepSeekHarness => (deepseek_plan_output(command), None),
        };

        Ok(StoppedProviderOutput {
            request,
            fencing_token: lease.fencing_token,
            stdout,
            final_message,
            exit_success: true,
            #[cfg(target_os = "linux")]
            patch_result: None,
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

fn deepseek_plan_output(command: &PreparedProviderCommand) -> Vec<u8> {
    use serde_json::json;
    let input: serde_json::Value = serde_json::from_slice(command.stdin()).unwrap();
    let invocation = &input["invocation"];
    let final_text = json!({
        "stage":"plan",
        "task_id":invocation["task_id"],
        "operation_id":invocation["operation_id"],
        "invocation_id":invocation["invocation_id"],
        "attempt":invocation["attempt"],
        "outcome":"planned",
        "requirements":["private requirement"],
        "steps":["private step"]
    })
    .to_string();
    let events = [
        json!({"type":"session", "sessionId":"session-00000000-0000-0000-0000-000000000003", "cwd":"/work"}),
        json!({"type":"status", "phase":"turn_start", "turn":1}),
        json!({"type":"status", "phase":"step_start", "turn":1, "step":1}),
        json!({"type":"status", "phase":"step_end", "turn":1, "step":1, "usage":{"inputTokens":2,"outputTokens":3,"totalTokens":8}}),
        json!({"type":"status", "phase":"turn_end", "turn":1, "reason":{"kind":"completed"}}),
        json!({"type":"final", "sessionId":"session-00000000-0000-0000-0000-000000000003", "reason":{"kind":"completed"}, "text":final_text}),
    ];
    let stdout = events
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    stdout.into_bytes()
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
    findings: Option<&[String]>,
    include_usage: bool,
) -> Result<Vec<u8>, Failure> {
    let args = command.args();
    let session_id = args
        .windows(2)
        .find(|pair| pair[0] == "--session-id")
        .map(|pair| pair[1].clone())
        .ok_or(Failure::InvalidInput)?;
    let findings = findings.unwrap_or(&[]);
    let mut result = serde_json::json!({
        "type": "result",
        "subtype": "success",
        "is_error": false,
        "session_id": session_id,
        "structured_output": {
            "task_id": identity.task_id,
            "operation_id": identity.operation_id,
            "invocation_id": identity.invocation_id,
            "outcome": if findings.is_empty() { "approved" } else { "changes_requested" },
            "findings": findings,
        },
    });
    if include_usage {
        result["modelUsage"] = serde_json::json!({
            "model": {
                "inputTokens": 1,
                "outputTokens": 2,
                "cacheReadInputTokens": 3,
                "cacheCreationInputTokens": 4,
            }
        });
    }
    Ok(result.to_string().into_bytes())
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

fn reviewed_task() -> TaskRecord {
    let mut task = task(State::Reviewing);
    task.head_sha = Some(IMPLEMENTED_SHA.to_owned());
    task.pull_request = Some(PULL_REQUEST);
    task
}

fn review_repair_task() -> TaskRecord {
    let mut task = task(State::Repairing);
    task.attempts = 2;
    task
}

async fn requested_review_result(
    runner: &ProviderStageRunner<FakeSupervisor>,
    lease: &Lease,
    task: &TaskRecord,
    policy: &TrustedPolicy,
) -> crate::provider_protocol::ProviderResult {
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Review);
    let execution = runner
        .execute_with_provider_context(
            lease,
            key,
            Stage::Review,
            task,
            policy,
            budget(),
            None,
            Cancellation::default(),
        )
        .await
        .expect("synthetic Claude review parses as a changes-requested result");
    assert!(!execution.output.validation_passed);
    execution
        .provider_result
        .expect("changes-requested review remains in memory for one repair")
}

fn review_repair_context(
    lease: &Lease,
    task: &TaskRecord,
    result: crate::provider_protocol::ProviderResult,
) -> ReviewRepairContext {
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);
    ReviewRepairContext {
        request: RepairRequest::new(lease, key, task)
            .expect("fixture repair request binds to the current lease and task"),
        result,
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
async fn validation_without_published_validator_fails_closed_before_model_quota_or_route() {
    let supervisor = FakeSupervisor::new(true);
    let runner = runner(supervisor);
    let lease = lease();
    let mut task = task(State::Validating);
    task.head_sha = Some(IMPLEMENTED_SHA.to_owned());
    let result = runner
        .execute_with_provider_context(
            &lease,
            operation_key(
                lease.task_id,
                task.attempts,
                State::Validating,
                Stage::Validate,
            ),
            Stage::Validate,
            &task,
            &policy(),
            ExecutionBudget {
                remaining_runtime: Duration::from_secs(120),
                remaining_model_tokens: 0,
            },
            None,
            Cancellation::default(),
        )
        .await;

    assert!(matches!(
        result,
        Err(StageFailure::Agent(Failure::Unavailable))
    ));
    let calls = runner.supervisor.calls();
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn validation_stop_does_not_fall_back_to_provider_supervisor() {
    let runner = runner(FakeSupervisor::new(true));
    let lease = lease();
    let validation_key = operation_key(lease.task_id, 1, State::Validating, Stage::Validate);
    let ordinary_key = operation_key(lease.task_id, 1, State::Planning, Stage::Plan);

    assert_eq!(
        runner.stop_and_verify(&lease, validation_key).await,
        Err(())
    );
    assert_eq!(runner.stop_and_verify(&lease, ordinary_key).await, Ok(()));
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
async fn route_revoked_during_repair_workspace_check_does_not_dispatch() {
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.repair_workspace_available = true;
    supervisor.revoke_route_after_workspace = true;
    let runner = runner(supervisor);
    let lease = lease();
    let mut task = task(State::Repairing);
    task.pull_request = Some(7);
    let policy = policy();
    let facts = failed_ci_facts(&task, &policy);
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);
    let context = CiRepairContext::from_evidence(&lease, key, &task, &policy, &facts)
        .expect("fixture CI facts authorize a repair context");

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
        .await;

    assert_eq!(
        result.err(),
        Some(StageFailure::Agent(Failure::Unavailable))
    );
    let calls = runner.supervisor.calls();
    assert_eq!(calls.routes, vec![Provider::Codex, Provider::Codex]);
    assert_eq!(calls.prompts.len(), 1);
    assert_eq!(calls.workspace_checks, vec![(key, LEASE_FENCE)]);
    assert!(calls.dispatches.is_empty());
}

#[test]
fn deepseek_plan_cannot_replace_implement_or_review_authorization() {
    for missing in 1..=3 {
        let runner = ProviderStageRunner::new(
            AutonomyConfig {
                planner: Provider::DeepSeekHarness,
                ..AutonomyConfig::approved_mock_defaults()
            },
            FakeSupervisor {
                fail_on_route_check: Some(missing),
                ..FakeSupervisor::new(true)
            },
        );
        assert_eq!(
            runner.validate_configuration(),
            Err(ConfigError::ProviderUnavailable)
        );
        let calls = runner.supervisor.calls();
        assert_eq!(
            calls.routes,
            [Provider::DeepSeekHarness, Provider::Codex, Provider::Claude][..missing]
        );
        assert!(calls.prompts.is_empty());
        assert!(calls.dispatches.is_empty());
    }
}

#[tokio::test]
async fn deepseek_plan_handoff_uses_codex_only_for_the_bound_implementation() {
    let runner = ProviderStageRunner::new(
        AutonomyConfig {
            planner: Provider::DeepSeekHarness,
            ..AutonomyConfig::approved_mock_defaults()
        },
        FakeSupervisor::new(true),
    );
    let lease = lease();
    let planning = task(State::Planning);
    let key = operation_key(
        lease.task_id,
        planning.attempts,
        planning.state,
        Stage::Plan,
    );
    let planned = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Plan,
            &planning,
            &policy(),
            budget(),
            None,
            Cancellation::default(),
        )
        .await
        .expect("parsed DeepSeek Plan");
    let plan = planned.provider_result.as_ref().expect("in-memory Plan");
    assert_eq!(plan.provider, Provider::DeepSeekHarness);
    assert_eq!(planned.output.model_tokens, 8);
    let mut implementing = task(State::Implementing);
    implementing.session_id = planned.output.session_id;
    let key = operation_key(
        lease.task_id,
        implementing.attempts,
        implementing.state,
        Stage::Implement,
    );
    let implemented = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Implement,
            &implementing,
            &policy(),
            budget(),
            Some(ProviderStageContext::Plan(plan)),
            Cancellation::default(),
        )
        .await
        .expect("implementation bound to the plan");
    assert_eq!(
        implemented.output.head_sha.as_deref(),
        Some(IMPLEMENTED_SHA)
    );
    let calls = runner.supervisor.calls();
    assert_eq!(
        calls.routes,
        [
            Provider::DeepSeekHarness,
            Provider::DeepSeekHarness,
            Provider::Codex,
            Provider::Codex
        ]
    );
    assert_eq!(calls.dispatches.len(), 2);
    assert!(String::from_utf8_lossy(&calls.command_inputs[1]).contains("private requirement"));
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
    assert_eq!(
        calls.dispatch_revisions,
        vec![
            (TASK_SHA.to_owned(), TASK_SHA.to_owned()),
            (
                implement_policy.base_sha.clone(),
                implement_task.base_sha.clone()
            ),
        ]
    );
    assert_eq!(
        calls.dispatch_request_hashes,
        vec![
            super::request_hash(&plan_task, Stage::Plan),
            super::request_hash(&implement_task, Stage::Implement),
        ]
    );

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
async fn mismatched_execution_revision_is_rejected_before_prompt_or_dispatch() {
    let runner = runner(FakeSupervisor::new(true));
    let lease = lease();
    let key = operation_key(lease.task_id, 1, State::Planning, Stage::Plan);

    let mut stale_policy = policy();
    stale_policy.base_sha = REPAIRED_SHA.to_owned();
    assert_eq!(
        runner
            .execute_with_provider_context(
                &lease,
                key,
                Stage::Plan,
                &task(State::Planning),
                &stale_policy,
                budget(),
                None,
                Cancellation::default(),
            )
            .await
            .err(),
        Some(StageFailure::InvalidInput)
    );
    let calls = runner.supervisor.calls();
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());

    let mut unexpected_plan_head = task(State::Planning);
    unexpected_plan_head.head_sha = Some(IMPLEMENTED_SHA.to_owned());
    assert_eq!(
        runner
            .execute_with_provider_context(
                &lease,
                key,
                Stage::Plan,
                &unexpected_plan_head,
                &policy(),
                budget(),
                None,
                Cancellation::default(),
            )
            .await
            .err(),
        Some(StageFailure::InvalidInput)
    );
    let calls = runner.supervisor.calls();
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());

    let plan = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Plan,
            &task(State::Planning),
            &policy(),
            budget(),
            None,
            Cancellation::default(),
        )
        .await
        .expect("matching base revision produces a plan for the mismatch check");
    let plan_result = plan.provider_result.as_ref().unwrap();
    runner.supervisor.clear_calls();

    let mut unexpected_implement_head = task(State::Implementing);
    unexpected_implement_head.session_id = plan.output.session_id.clone();
    unexpected_implement_head.head_sha = Some(IMPLEMENTED_SHA.to_owned());
    let implement_key = operation_key(
        lease.task_id,
        unexpected_implement_head.attempts,
        unexpected_implement_head.state,
        Stage::Implement,
    );
    assert_eq!(
        runner
            .execute_with_provider_context(
                &lease,
                implement_key,
                Stage::Implement,
                &unexpected_implement_head,
                &policy(),
                budget(),
                Some(ProviderStageContext::Plan(plan_result)),
                Cancellation::default(),
            )
            .await
            .err(),
        Some(StageFailure::InvalidInput)
    );
    let calls = runner.supervisor.calls();
    assert!(calls.routes.is_empty());
    assert!(calls.prompts.is_empty());
    assert!(calls.dispatches.is_empty());
}

#[tokio::test]
async fn verified_failed_ci_repair_uses_codex_without_plan_and_keeps_old_head_as_parent() {
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.repair_workspace_available = true;
    supervisor.candidate_parent = Some(IMPLEMENTED_SHA.to_owned());
    supervisor.candidate_sha = Some(REPAIRED_SHA.to_owned());
    let runner = runner(supervisor);
    let lease = lease();
    let mut task = task(State::Repairing);
    task.pull_request = Some(7);
    let policy = policy();
    let facts = failed_ci_facts(&task, &policy);
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);

    let repair = runner
        .verify_repair_context(&lease, key, &task, &policy, &facts)
        .await
        .expect("current failed CI and workspace proof authorize a repair start");
    let mut context = match repair {
        RepairProof::StartCi(context) => context,
        _ => panic!("a new failed-CI repair must carry its correlated context"),
    };
    context.diagnostics = Some(crate::github::tests::failed_actions_diagnostics_fixture().await);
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
        calls.dispatch_revisions,
        vec![(policy.base_sha.clone(), IMPLEMENTED_SHA.to_owned())]
    );
    assert_eq!(
        calls.dispatch_request_hashes,
        vec![super::request_hash(&task, Stage::Implement)]
    );
    assert_eq!(
        calls.workspace_checks,
        vec![(key, LEASE_FENCE), (key, LEASE_FENCE)]
    );
    let command_input =
        String::from_utf8(calls.command_inputs[0].clone()).expect("fixture Codex request is UTF-8");
    assert!(command_input.contains(
        "Required GitHub CI failed for pull request #7 at bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb."
    ));
    assert!(
        command_input
            .contains("Check run 10, workflow run 77, attempt 2, job 999, first failed step 2")
    );
    assert!(!command_input.contains("build job"));
}

#[tokio::test]
async fn ci_repair_keeps_a_valid_large_task_when_diagnostics_exceed_the_prompt_limit() {
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.repair_workspace_available = true;
    supervisor.candidate_parent = Some(IMPLEMENTED_SHA.to_owned());
    supervisor.candidate_sha = Some(REPAIRED_SHA.to_owned());
    supervisor.task_text = "x".repeat(65_000);
    let runner = runner(supervisor);
    let lease = lease();
    let mut task = task(State::Repairing);
    task.pull_request = Some(7);
    let policy = policy();
    let key = operation_key(lease.task_id, task.attempts, task.state, Stage::Implement);
    let mut context = CiRepairContext::from_evidence(
        &lease,
        key,
        &task,
        &policy,
        &failed_ci_facts(&task, &policy),
    )
    .unwrap();
    context.diagnostics = Some(crate::github::tests::failed_actions_diagnostics_fixture().await);

    runner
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
        .unwrap();

    let calls = runner.supervisor.calls();
    assert_eq!(calls.dispatches.len(), 1);
    let prompt = std::str::from_utf8(&calls.command_inputs[0]).unwrap();
    assert!(prompt.contains(&runner.supervisor.task_text));
    assert!(!prompt.contains("Check run 10"));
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
async fn authorized_review_repair_forwards_exact_findings_to_codex_for_bound_head_and_pr() {
    let finding = "fix the reported validation defect".to_owned();
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.review_findings = Some(vec![finding.clone()]);
    supervisor.review_usage_available = true;
    supervisor.review_findings_allowed = true;
    supervisor.repair_workspace_available = true;
    supervisor.candidate_parent = Some(IMPLEMENTED_SHA.to_owned());
    supervisor.candidate_sha = Some(REPAIRED_SHA.to_owned());
    let runner = runner(supervisor);
    let lease = lease();
    let policy = policy();
    let review_task = reviewed_task();
    let review_result = requested_review_result(&runner, &lease, &review_task, &policy).await;
    let review_key = operation_key(
        lease.task_id,
        review_task.attempts,
        review_task.state,
        Stage::Review,
    );
    assert_eq!(review_result.request.task_id, lease.task_id);
    assert_eq!(review_result.request.operation_id, review_key);
    assert_eq!(review_result.request.stage, AgentStage::Review);
    assert_eq!(review_result.request.role, AgentRole::Reviewer);
    assert_eq!(review_result.request.attempt, 1);
    assert_eq!(review_result.provider, Provider::Claude);
    assert_eq!(review_result.outcome, Outcome::ChangesRequested);
    assert_eq!(
        review_result.review_findings(),
        Some([finding.clone()].as_slice())
    );

    let repair_task = review_repair_task();
    assert_eq!(
        repair_task.head_sha.as_deref(),
        review_task.head_sha.as_deref()
    );
    assert_eq!(repair_task.pull_request, review_task.pull_request);
    assert_eq!(repair_task.attempts, review_task.attempts + 1);
    let key = operation_key(
        lease.task_id,
        repair_task.attempts,
        repair_task.state,
        Stage::Implement,
    );
    let context = review_repair_context(&lease, &repair_task, review_result);
    let result = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Implement,
            &repair_task,
            &policy,
            budget(),
            Some(ProviderStageContext::ReviewRepair(&context)),
            Cancellation::default(),
        )
        .await
        .expect("review repair uses only findings that passed supervisor authorization");

    assert_eq!(result.output.head_sha.as_deref(), Some(REPAIRED_SHA));
    assert_eq!(repair_task.head_sha.as_deref(), Some(IMPLEMENTED_SHA));
    assert!(result.provider_result.is_none());
    let calls = runner.supervisor.calls();
    assert_eq!(
        calls.authorized_review_findings,
        vec![vec![finding.clone()]]
    );
    assert_eq!(calls.prompts.len(), 2);
    assert_eq!(calls.prompts[1].operation_id, key);
    assert_eq!(calls.prompts[1].attempt, repair_task.attempts);
    assert_eq!(calls.prompts[1].stage, AgentStage::Implement);
    assert_eq!(calls.prompts[1].role, AgentRole::Implementer);
    assert_eq!(calls.dispatches.len(), 2);
    assert_eq!(calls.dispatches[1], (calls.prompts[1], LEASE_FENCE));
    assert_eq!(calls.workspace_checks, vec![(key, LEASE_FENCE)]);
    let command_input = String::from_utf8(calls.command_inputs[1].clone())
        .expect("fixture Codex repair request is UTF-8");
    assert!(command_input.contains(&format!("Findings JSON: [\"{finding}\"]")));
}

#[tokio::test]
async fn unauthorized_review_findings_fail_before_repair_prompt_or_dispatch() {
    let finding = "private finding requiring confidentiality approval".to_owned();
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.review_findings = Some(vec![finding.clone()]);
    supervisor.review_usage_available = true;
    supervisor.review_findings_allowed = false;
    let runner = runner(supervisor);
    let lease = lease();
    let policy = policy();
    let review_task = reviewed_task();
    let review_result = requested_review_result(&runner, &lease, &review_task, &policy).await;
    let repair_task = review_repair_task();
    let key = operation_key(
        lease.task_id,
        repair_task.attempts,
        repair_task.state,
        Stage::Implement,
    );
    let context = review_repair_context(&lease, &repair_task, review_result);
    let before = runner.supervisor.calls();

    let result = runner
        .execute_with_provider_context(
            &lease,
            key,
            Stage::Implement,
            &repair_task,
            &policy,
            budget(),
            Some(ProviderStageContext::ReviewRepair(&context)),
            Cancellation::default(),
        )
        .await;

    assert_eq!(
        result.err(),
        Some(StageFailure::Agent(Failure::Unavailable))
    );
    let after = runner.supervisor.calls();
    assert_eq!(after.authorized_review_findings, vec![vec![finding]]);
    assert_eq!(after.prompts.len(), before.prompts.len());
    assert_eq!(after.dispatches.len(), before.dispatches.len());
    assert_eq!(after.workspace_checks.len(), before.workspace_checks.len());
}

#[tokio::test]
async fn review_repair_rejects_changed_task_head_pr_attempt_or_fence_before_provider() {
    let mut supervisor = FakeSupervisor::new(true);
    supervisor.review_findings = Some(vec!["repair finding".to_owned()]);
    supervisor.review_usage_available = true;
    supervisor.review_findings_allowed = true;
    let runner = runner(supervisor);
    let lease = lease();
    let policy = policy();
    let review_task = reviewed_task();
    let review_result = requested_review_result(&runner, &lease, &review_task, &policy).await;
    let repair_task = review_repair_task();
    let context = review_repair_context(&lease, &repair_task, review_result);
    let before = runner.supervisor.calls();

    let mut mismatched_task_id = repair_task.clone();
    mismatched_task_id.task_id = Uuid::from_u128(0x404).to_string();
    let mut mismatched_head = repair_task.clone();
    mismatched_head.head_sha = Some(TASK_SHA.to_owned());
    let mut mismatched_pull_request = repair_task.clone();
    mismatched_pull_request.pull_request = Some(PULL_REQUEST + 1);
    let mut mismatched_attempt = repair_task.clone();
    mismatched_attempt.attempts += 1;
    let mut mismatched_lease = lease.clone();
    mismatched_lease.fencing_token += 1;

    for (call_lease, call_task) in [
        (&lease, &mismatched_task_id),
        (&lease, &mismatched_head),
        (&lease, &mismatched_pull_request),
        (&lease, &mismatched_attempt),
        (&mismatched_lease, &repair_task),
    ] {
        let key = operation_key(
            call_lease.task_id,
            call_task.attempts,
            call_task.state,
            Stage::Implement,
        );
        let result = runner
            .execute_with_provider_context(
                call_lease,
                key,
                Stage::Implement,
                call_task,
                &policy,
                budget(),
                Some(ProviderStageContext::ReviewRepair(&context)),
                Cancellation::default(),
            )
            .await;
        assert_eq!(result.err(), Some(StageFailure::InvalidInput));
    }

    let after = runner.supervisor.calls();
    assert_eq!(after.routes.len(), before.routes.len());
    assert_eq!(
        after.authorized_review_findings.len(),
        before.authorized_review_findings.len()
    );
    assert_eq!(after.prompts.len(), before.prompts.len());
    assert_eq!(after.dispatches.len(), before.dispatches.len());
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

#[test]
fn dev_post_usage_does_not_inherit_strict_route_authorization() {
    let supervisor = FakeSupervisor::new(true);
    assert!(supervisor.check_authorized_route(Provider::Codex).is_ok());
    assert_eq!(
        supervisor.check_authorized_route_for_mode(
            Provider::Codex,
            TokenBudgetMode::DevelopmentPostUsage
        ),
        Err(Failure::Unavailable)
    );
    let mut runner = ProviderStageRunner::new(AutonomyConfig::approved_mock_defaults(), supervisor);
    runner.token_budget_mode = TokenBudgetMode::DevelopmentPostUsage;
    assert_eq!(
        runner.validate_configuration(),
        Err(ConfigError::ProviderUnavailable)
    );
    assert!(
        runner
            .supervisor
            .calls
            .lock()
            .unwrap()
            .dispatches
            .is_empty()
    );
}

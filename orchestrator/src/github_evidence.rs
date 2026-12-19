//! Builds domain facts only from policy-bound, fresh GitHub API results.

use crate::{
    domain::{
        CiObservation, CiStatus as DomainCiStatus, ObservedFacts, State, TaskRecord, TrustedPolicy,
    },
    engine::EvidenceSource,
    github::{
        ActionsFailureSummary, CiStatus as GitHubCiStatus, GitHubAdapter, GitHubError,
        GitHubUserId, IssueExpectation, ObservedPullRequest, PullExpectation, PullStatus,
        TrustedLogDestination, VerifiedIssue, VerifiedIssueAssignees,
    },
    policy::PolicyBundle,
    postgres::NewTask,
    workspace::{observe_worktree, observe_worktree_head},
};
use std::{
    fs,
    path::{Path, PathBuf},
};
use uuid::Uuid;

/// Prepares a task registration from the operator's fixed policy and a freshly
/// verified open Issue. The observation does not grant stage or write authority.
pub async fn prepare_task_registration(
    adapter: &GitHubAdapter,
    bundle: &PolicyBundle,
    issue_number: u64,
    task_id: Uuid,
) -> Result<NewTask, GitHubError> {
    let stored_issue_number = i64::try_from(issue_number)
        .ok()
        .filter(|number| *number > 0)
        .ok_or(GitHubError::InvalidTaskReference)?;
    if task_id.is_nil() {
        return Err(GitHubError::InvalidTaskReference);
    }
    if adapter.policy() != bundle.github_policy() {
        return Err(GitHubError::InvalidPolicy);
    }
    let policy = bundle.task_policy();
    let max_attempts =
        i32::try_from(policy.max_attempts).map_err(|_| GitHubError::InvalidPolicy)?;
    let model_budget =
        i64::try_from(policy.max_model_tokens).map_err(|_| GitHubError::InvalidPolicy)?;
    let issue = adapter
        .verify_issue(issue_number, IssueExpectation::Open, Some(&policy.base_sha))
        .await?;
    Ok(NewTask {
        task_id,
        repository: bundle.github_policy().repository().to_owned(),
        issue_number: stored_issue_number,
        base_sha: issue.base_sha,
        max_attempts,
        execution_timeout: policy.max_runtime,
        model_budget,
        idempotency_key: task_id,
    })
}

pub struct GitHubEvidenceSource {
    adapter: GitHubAdapter,
    trusted_policy: TrustedPolicy,
    validation_check: String,
    repository_root: PathBuf,
    workspace_root: PathBuf,
    repository: String,
    expected_assignee_id: Option<GitHubUserId>,
    ci_log_destination: Option<TrustedLogDestination>,
}

impl GitHubEvidenceSource {
    pub fn new(
        bundle: &PolicyBundle,
        token: &str,
        repository_root: &Path,
        workspace_root: &Path,
    ) -> Result<Self, GitHubError> {
        let adapter = GitHubAdapter::new(bundle.github_policy().clone(), token)?;
        let repository_root =
            fs::canonicalize(repository_root).map_err(|_| GitHubError::InvalidConfiguration)?;
        let workspace_root =
            fs::canonicalize(workspace_root).map_err(|_| GitHubError::InvalidConfiguration)?;
        if !repository_root.is_dir()
            || !workspace_root.is_dir()
            || repository_root.starts_with(&workspace_root)
            || workspace_root.starts_with(&repository_root)
        {
            return Err(GitHubError::InvalidConfiguration);
        }
        Ok(Self {
            adapter,
            trusted_policy: bundle.task_policy().clone(),
            validation_check: bundle.validation_check().to_owned(),
            repository: bundle.github_policy().repository().to_owned(),
            repository_root,
            workspace_root,
            expected_assignee_id: bundle.allowed_assignee_id(),
            ci_log_destination: None,
        })
    }

    /// Binds the policy's assignee label to an operator-configured stable GitHub
    /// user ID. The label and ID must come from the same trusted configuration;
    /// task/database values are never used to create this mapping. An ID already
    /// bound by the policy or by an earlier call cannot be replaced.
    pub fn with_assignee_identity(
        mut self,
        configured_assignee: &str,
        github_user_id: GitHubUserId,
    ) -> Result<Self, GitHubError> {
        if configured_assignee != self.trusted_policy.allowed_assignee
            || self
                .expected_assignee_id
                .is_some_and(|expected| expected != github_user_id)
        {
            return Err(GitHubError::InvalidConfiguration);
        }
        self.expected_assignee_id = Some(github_user_id);
        Ok(self)
    }

    /// Opt in to downloading repair diagnostics from an operator-pinned log
    /// endpoint. Do not build this destination from a redirect or task input.
    pub fn with_ci_log_destination(mut self, destination: TrustedLogDestination) -> Self {
        self.ci_log_destination = Some(destination);
        self
    }

    async fn observe_local_head(&self, task: &TaskRecord) -> Result<Option<String>, ()> {
        let task_uuid = Uuid::parse_str(&task.task_id).map_err(|_| ())?;
        if task_uuid.to_string() != task.task_id {
            return Err(());
        }
        let repository_root = self.repository_root.clone();
        let path = self.workspace_root.join(task_uuid.to_string());
        let expected_head = task.head_sha.clone();
        tokio::task::spawn_blocking(move || {
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return if expected_head.is_none() {
                        Ok(None)
                    } else {
                        Err(())
                    };
                }
                Err(_) => return Err(()),
                Ok(metadata) if metadata.file_type().is_symlink() => return Err(()),
                Ok(_) => {}
            }
            match fs::canonicalize(&path) {
                Ok(canonical) if canonical == path => {}
                _ => return Err(()),
            }
            match expected_head.as_deref() {
                Some(expected) => observe_worktree(&repository_root, &path, expected)
                    .map(Some)
                    .map_err(|_| ()),
                None => observe_worktree_head(&repository_root, &path)
                    .map(Some)
                    .map_err(|_| ()),
            }
        })
        .await
        .map_err(|_| ())?
    }
}

impl EvidenceSource for GitHubEvidenceSource {
    fn pull_request_recovery_adapter(&self) -> Option<(&GitHubAdapter, GitHubUserId)> {
        self.expected_assignee_id
            .map(|user_id| (&self.adapter, user_id))
    }

    async fn observe_ci_failure(
        &self,
        task: &TaskRecord,
        policy: &TrustedPolicy,
    ) -> Result<Option<ActionsFailureSummary>, ()> {
        if !trusted_assignee_identity_is_configured(
            self.expected_assignee_id,
            policy,
            &self.trusted_policy,
        ) || task.state != State::Repairing
            || task.base_sha != policy.base_sha
            || task.assignee.as_deref() != Some(policy.allowed_assignee.as_str())
        {
            return Err(());
        }
        let evidence = self
            .adapter
            .read_failed_actions_evidence(
                task.issue_number,
                task.pull_request.ok_or(())?,
                &task.base_sha,
                task.head_sha.as_deref().ok_or(())?,
                IssueExpectation::Open,
            )
            .await
            .map_err(|_| ())?;
        self.adapter
            .diagnose_failed_actions(evidence, self.ci_log_destination.as_ref())
            .await
            .map(Some)
            .map_err(|_| ())
    }

    async fn observe(
        &self,
        task: &TaskRecord,
        policy: &TrustedPolicy,
    ) -> Result<ObservedFacts, ()> {
        if !trusted_assignee_identity_is_configured(
            self.expected_assignee_id,
            policy,
            &self.trusted_policy,
        ) {
            return Err(());
        }
        let local_head = self.observe_local_head(task).await?;
        if !local_head_matches_task(
            local_head.as_deref(),
            task.head_sha.as_deref(),
            &policy.base_sha,
        ) {
            return Err(());
        }

        let pull_number = task.pull_request;
        let Some(pull_number) = pull_number else {
            if task.state == State::Completed || is_merging_resume_checkpoint(task) {
                return Err(());
            }
            let issue = self
                .adapter
                .verify_issue(
                    task.issue_number,
                    IssueExpectation::Open,
                    Some(&policy.base_sha),
                )
                .await
                .map_err(|_| ())?;
            let assignees = self
                .verify_assignees(task.issue_number, IssueExpectation::Open, &policy.base_sha)
                .await?;
            return facts_from_issue(
                task,
                policy,
                &issue,
                &assignees,
                &self.assignee_binding()?,
                local_head.as_deref(),
            );
        };

        let head_sha = task.head_sha.as_deref().ok_or(())?;
        if local_head.as_deref() != Some(head_sha) {
            return Err(());
        }
        if task.assignee.as_deref() != Some(policy.allowed_assignee.as_str()) {
            return Err(());
        }
        let (issue_expectation, pull_expectation) =
            self.expected_states(task, pull_number, head_sha).await?;
        let observed = self
            .adapter
            .observe_task(
                task.issue_number,
                pull_number,
                &task.base_sha,
                head_sha,
                issue_expectation,
                pull_expectation,
            )
            .await
            .map_err(|_| ())?;
        let issue = self
            .adapter
            .verify_issue(
                task.issue_number,
                issue_expectation,
                (pull_expectation == PullExpectation::Open).then_some(policy.base_sha.as_str()),
            )
            .await
            .map_err(|_| ())?;
        let assignees = self
            .verify_assignees(
                task.issue_number,
                issue_expectation,
                issue.base_sha.as_str(),
            )
            .await?;
        facts_from_pull(
            task,
            policy,
            &issue,
            &observed,
            &assignees,
            &self.assignee_binding()?,
            &self.validation_check,
        )
    }
}

impl GitHubEvidenceSource {
    fn assignee_binding(&self) -> Result<TrustedAssigneeBinding<'_>, ()> {
        Ok(TrustedAssigneeBinding {
            repository: &self.repository,
            expected_id: self.expected_assignee_id.ok_or(())?,
        })
    }

    async fn verify_assignees(
        &self,
        issue_number: u64,
        issue_state: IssueExpectation,
        expected_base_sha: &str,
    ) -> Result<VerifiedIssueAssignees, ()> {
        let expected_id = self.expected_assignee_id.ok_or(())?;
        let evidence = self
            .adapter
            .verify_issue_assignees(
                issue_number,
                issue_state,
                Some(expected_base_sha),
                &[expected_id],
            )
            .await
            .map_err(|_| ())?;
        if !assignee_evidence_matches(
            &evidence,
            self.repository.as_str(),
            issue_number,
            issue_state,
            &self.trusted_policy.base_ref,
            expected_base_sha,
            expected_id,
        ) {
            return Err(());
        }
        Ok(evidence)
    }

    async fn expected_states(
        &self,
        task: &TaskRecord,
        pull_number: u64,
        head_sha: &str,
    ) -> Result<(IssueExpectation, PullExpectation), ()> {
        for &(issue, pull) in expected_state_candidates(task) {
            match self
                .adapter
                .observe_task(
                    task.issue_number,
                    pull_number,
                    &task.base_sha,
                    head_sha,
                    issue,
                    pull,
                )
                .await
            {
                Ok(_) => return Ok((issue, pull)),
                Err(GitHubError::IssueStateMismatch | GitHubError::PullStateMismatch) => {}
                Err(_) => return Err(()),
            }
        }
        Err(())
    }
}

fn expected_state_candidates(task: &TaskRecord) -> &'static [(IssueExpectation, PullExpectation)] {
    use IssueExpectation::{Closed, Open};
    use PullExpectation::{Merged, Open as PullOpen};
    match task.state {
        State::Completed => &[(Open, Merged), (Closed, Merged)],
        State::Merging => &[(Open, PullOpen), (Open, Merged), (Closed, Merged)],
        State::Paused | State::Blocked if is_merging_resume_checkpoint(task) => {
            &[(Open, PullOpen), (Open, Merged), (Closed, Merged)]
        }
        _ => &[(Open, PullOpen)],
    }
}

fn is_merging_resume_checkpoint(task: &TaskRecord) -> bool {
    matches!(task.state, State::Paused | State::Blocked) && task.checkpoint == Some(State::Merging)
}

fn local_head_matches_task(
    local_head: Option<&str>,
    task_head: Option<&str>,
    policy_base_sha: &str,
) -> bool {
    match task_head {
        Some(expected) => local_head == Some(expected),
        None => local_head.is_none() || local_head == Some(policy_base_sha),
    }
}

fn facts_from_issue(
    task: &TaskRecord,
    policy: &TrustedPolicy,
    issue: &VerifiedIssue,
    assignees: &VerifiedIssueAssignees,
    binding: &TrustedAssigneeBinding<'_>,
    observed_head: Option<&str>,
) -> Result<ObservedFacts, ()> {
    if issue.issue_number != task.issue_number
        || issue.issue_state != "open"
        || issue.base_branch != policy.base_ref
        || issue.base_sha != policy.base_sha
        || task.base_sha != policy.base_sha
        || !assignee_evidence_matches(
            assignees,
            binding.repository,
            task.issue_number,
            IssueExpectation::Open,
            &issue.base_branch,
            &issue.base_sha,
            binding.expected_id,
        )
    {
        return Err(());
    }
    Ok(ObservedFacts {
        policy_base_ref: policy.base_ref.clone(),
        policy_base_sha: policy.base_sha.clone(),
        issue_open: true,
        base_sha: issue.base_sha.clone(),
        head_sha: observed_head.unwrap_or_default().to_owned(),
        validated_head_sha: None,
        pr_number: None,
        pr_head_sha: None,
        pr_base_ref: None,
        pr_base_sha: None,
        pr_merged: false,
        checks_passed: vec![],
        ci: None,
        reviewer_approved: false,
        approved_assignee: policy.allowed_assignee.clone(),
        merge_commit_sha: None,
        base_contains_merge_commit: false,
    })
}

fn facts_from_pull(
    task: &TaskRecord,
    policy: &TrustedPolicy,
    issue: &VerifiedIssue,
    pull: &ObservedPullRequest,
    assignees: &VerifiedIssueAssignees,
    binding: &TrustedAssigneeBinding<'_>,
    validation_check: &str,
) -> Result<ObservedFacts, ()> {
    let issue_expectation = match issue.issue_state.as_str() {
        "open" => IssueExpectation::Open,
        "closed" => IssueExpectation::Closed,
        _ => return Err(()),
    };
    if issue.issue_number != task.issue_number
        || pull.issue_number != task.issue_number
        || task.pull_request != Some(pull.pull_number)
        || issue.issue_state != pull.issue_state
        || issue.base_branch != policy.base_ref
        || pull.base_branch != policy.base_ref
        || pull.head_sha != task.head_sha.as_deref().ok_or(())?
        || task.assignee.as_deref() != Some(policy.allowed_assignee.as_str())
        || !assignee_evidence_matches(
            assignees,
            binding.repository,
            task.issue_number,
            issue_expectation,
            &issue.base_branch,
            &issue.base_sha,
            binding.expected_id,
        )
        || !policy
            .required_checks
            .iter()
            .any(|check| check == validation_check)
    {
        return Err(());
    }
    let ci_status = match pull.ci_status {
        GitHubCiStatus::Passed => DomainCiStatus::Passed,
        GitHubCiStatus::Pending => DomainCiStatus::Pending,
        GitHubCiStatus::Failed => DomainCiStatus::Failed,
        GitHubCiStatus::Unknown => DomainCiStatus::Unknown,
    };
    let checks_passed = if ci_status == DomainCiStatus::Passed
        && policy
            .required_checks
            .iter()
            .any(|check| check == validation_check)
    {
        policy.required_checks.clone()
    } else {
        Vec::new()
    };
    if matches!(task.state, State::Merging | State::Completed) || is_merging_resume_checkpoint(task)
    {
        if ci_status != DomainCiStatus::Passed
            || !policy
                .required_checks
                .iter()
                .any(|check| check == validation_check)
        {
            return Err(());
        }
        if !pull.approvals_satisfied {
            return Err(());
        }
    }
    let merged = pull.pull_state == PullStatus::Merged;
    Ok(ObservedFacts {
        policy_base_ref: policy.base_ref.clone(),
        policy_base_sha: policy.base_sha.clone(),
        issue_open: issue.issue_state == "open",
        base_sha: issue.base_sha.clone(),
        head_sha: pull.head_sha.clone(),
        // Remote CI is not evidence that the isolated local validator ran.
        validated_head_sha: None,
        pr_number: Some(pull.pull_number),
        pr_head_sha: Some(pull.head_sha.clone()),
        pr_base_ref: Some(pull.base_branch.clone()),
        pr_base_sha: Some(pull.base_sha.clone()),
        pr_merged: merged,
        checks_passed,
        ci: Some(CiObservation {
            head_sha: pull.head_sha.clone(),
            pull_request: pull.pull_number,
            status: ci_status,
        }),
        reviewer_approved: pull.approvals_satisfied,
        approved_assignee: policy.allowed_assignee.clone(),
        merge_commit_sha: pull.merge_commit_sha.clone(),
        base_contains_merge_commit: pull.base_contains_merge_commit,
    })
}

#[derive(Clone, Copy)]
struct TrustedAssigneeBinding<'a> {
    repository: &'a str,
    expected_id: GitHubUserId,
}

fn assignee_evidence_matches(
    evidence: &VerifiedIssueAssignees,
    repository: &str,
    issue_number: u64,
    issue_state: IssueExpectation,
    base_branch: &str,
    base_sha: &str,
    expected_assignee_id: GitHubUserId,
) -> bool {
    evidence.repository() == repository
        && evidence.issue_number() == issue_number
        && evidence.issue_state() == issue_state
        && evidence.base_branch() == base_branch
        && evidence.base_sha() == base_sha
        && evidence.assignee_ids() == [expected_assignee_id]
}

fn same_policy(left: &TrustedPolicy, right: &TrustedPolicy) -> bool {
    left.base_ref == right.base_ref
        && left.base_sha == right.base_sha
        && left.allowed_assignee == right.allowed_assignee
        && left.required_checks == right.required_checks
        && left.max_attempts == right.max_attempts
        && left.max_runtime == right.max_runtime
        && left.max_model_tokens == right.max_model_tokens
}

fn trusted_assignee_identity_is_configured(
    expected_assignee_id: Option<GitHubUserId>,
    policy: &TrustedPolicy,
    trusted_policy: &TrustedPolicy,
) -> bool {
    expected_assignee_id.is_some() && same_policy(policy, trusted_policy)
}

#[cfg(test)]
mod tests {
    use super::{
        GitHubEvidenceSource, TrustedAssigneeBinding, expected_state_candidates, facts_from_issue,
        facts_from_pull, local_head_matches_task, prepare_task_registration,
        trusted_assignee_identity_is_configured,
    };
    use crate::{
        domain::{State, TaskRecord, TrustedPolicy},
        engine::{
            Engine, EngineError, EngineStore, EvidenceSource, ExecutionBudget, OperationLookup,
            PullRequestRecovery, Stage, StageFailure, StageOutput, TrustedPolicySource,
        },
        github::{
            CiStatus, GitHubAdapter, GitHubError, GitHubPolicy, GitHubUserId, IssueExpectation,
            ObservedPullRequest, PullStatus, RequiredCheck, VerifiedIssue, VerifiedIssueAssignees,
        },
        postgres::{Lease, RecoveryVerifier, StoreError},
    };
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    const BASE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const WRONG_BASE_SHA: &str = "cccccccccccccccccccccccccccccccccccccccc";

    fn accept_fake_request(listener: &TcpListener) -> std::io::Result<TcpStream> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match listener.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "fake GitHub server did not receive a request within two seconds",
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => return Err(error),
            }
        }
    }

    const ENGINE_POLICY: &str = r#"{
        "version": 1,
        "repository": "org/repo",
        "base_branch": "develop",
        "base_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "head_repository": "org/repo",
        "head_ref_prefix": "orchestrator",
        "pull_author": "orchestrator-bot",
        "allowed_assignee": "worker",
        "required_checks": [{"name":"ci", "app_id": 42}],
        "minimum_approvals": 1,
        "validation_check": "ci",
        "limits": {"max_attempts": 3, "max_runtime_seconds": 600, "max_model_tokens": 10000}
    }"#;

    struct PreflightStore {
        task: TaskRecord,
        claims: Arc<AtomicUsize>,
        operations: Arc<AtomicUsize>,
    }

    impl EngineStore for PreflightStore {
        async fn get(&self, task_id: uuid::Uuid) -> Result<TaskRecord, StoreError> {
            if self.task.task_id != task_id.to_string() {
                return Err(StoreError::TaskMissing);
            }
            Ok(self.task.clone())
        }

        async fn claim(
            &self,
            _: uuid::Uuid,
            _: &str,
            _: Duration,
            _: &TrustedPolicy,
            _: &crate::domain::ObservedFacts,
        ) -> Result<Lease, StoreError> {
            self.claims.fetch_add(1, Ordering::SeqCst);
            Err(StoreError::LeaseOccupied)
        }

        async fn recover(
            &self,
            _: uuid::Uuid,
            _: &str,
            _: Duration,
            _: &dyn RecoveryVerifier,
            _: &TrustedPolicy,
            _: &crate::domain::ObservedFacts,
        ) -> Result<Lease, StoreError> {
            Err(StoreError::RecoveryRejected)
        }

        async fn claim_handoff(
            &self,
            _: uuid::Uuid,
            _: &str,
            _: Duration,
            _: &TrustedPolicy,
            _: &crate::domain::ObservedFacts,
        ) -> Result<Lease, StoreError> {
            Err(StoreError::RecoveryRejected)
        }

        async fn claim_resume(
            &self,
            _: uuid::Uuid,
            _: &str,
            _: Duration,
            _: &TrustedPolicy,
            _: &crate::domain::ObservedFacts,
        ) -> Result<Lease, StoreError> {
            Err(StoreError::RecoveryRejected)
        }

        async fn renew(&self, _: &Lease, _: Duration) -> Result<(), StoreError> {
            Err(StoreError::RecoveryRejected)
        }

        async fn load(&self, _: &Lease) -> Result<TaskRecord, StoreError> {
            Err(StoreError::RecoveryRejected)
        }

        async fn reconcile_pending_pull_request_creation(
            &self,
            _: &Lease,
            _: Option<(&GitHubAdapter, GitHubUserId)>,
            _: Duration,
        ) -> Result<PullRequestRecovery, StoreError> {
            Ok(PullRequestRecovery::NotPending)
        }

        async fn prepare_operation(
            &self,
            _: &Lease,
            _: uuid::Uuid,
            _: &str,
            _: &[u8; 32],
        ) -> Result<OperationLookup, StoreError> {
            self.operations.fetch_add(1, Ordering::SeqCst);
            Err(StoreError::RecoveryRejected)
        }

        async fn complete_operation(
            &self,
            _: &Lease,
            _: uuid::Uuid,
            _: &serde_json::Value,
            _: u64,
        ) -> Result<(), StoreError> {
            Err(StoreError::RecoveryRejected)
        }

        async fn save(
            &self,
            _: &Lease,
            _: State,
            _: &TaskRecord,
            _: &TrustedPolicy,
            _: &crate::domain::ObservedFacts,
        ) -> Result<(), StoreError> {
            Err(StoreError::RecoveryRejected)
        }

        async fn release(&self, _: &Lease) -> Result<(), StoreError> {
            Err(StoreError::RecoveryRejected)
        }
    }

    struct FixedPolicy(TrustedPolicy);

    impl TrustedPolicySource for FixedPolicy {
        async fn load_policy(&self, _: &TaskRecord) -> Result<TrustedPolicy, ()> {
            Ok(self.0.clone())
        }
    }

    struct CountingRunner(Arc<AtomicUsize>);

    impl crate::engine::StageRunner for CountingRunner {
        fn validate_configuration(&self) -> Result<(), crate::agent::ConfigError> {
            Ok(())
        }

        fn agent_roles(&self) -> (crate::agent::Provider, crate::agent::Provider) {
            (
                crate::agent::Provider::Codex,
                crate::agent::Provider::Claude,
            )
        }

        fn supports_cancellation(&self) -> bool {
            true
        }

        async fn execute_with_cancellation(
            &self,
            _: &Lease,
            _: uuid::Uuid,
            _: Stage,
            _: &TaskRecord,
            _: &TrustedPolicy,
            _: ExecutionBudget,
            _: crate::agent::Cancellation,
        ) -> Result<StageOutput, StageFailure> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(StageFailure::InvalidConfiguration)
        }

        async fn execute(
            &self,
            _: &Lease,
            _: uuid::Uuid,
            _: Stage,
            _: &TaskRecord,
            _: &TrustedPolicy,
            _: ExecutionBudget,
        ) -> Result<StageOutput, StageFailure> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(StageFailure::InvalidConfiguration)
        }

        async fn stop_and_verify(&self, _: &Lease, _: uuid::Uuid) -> Result<(), ()> {
            Ok(())
        }
    }

    struct NoRecovery;

    impl RecoveryVerifier for NoRecovery {
        fn verify_stopped(&self, _: uuid::Uuid, _: &str, _: i64) -> Option<serde_json::Value> {
            None
        }
    }

    fn policy() -> TrustedPolicy {
        TrustedPolicy {
            base_ref: "develop".into(),
            base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            allowed_assignee: "worker".into(),
            required_checks: vec!["ci".into()],
            max_attempts: 2,
            max_runtime: Duration::from_secs(60),
            max_model_tokens: 100,
        }
    }

    fn issue() -> VerifiedIssue {
        VerifiedIssue {
            issue_number: 7,
            issue_state: "open".into(),
            base_branch: "develop".into(),
            base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        }
    }

    fn task() -> TaskRecord {
        TaskRecord {
            task_id: "task".into(),
            issue_number: 7,
            base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            max_attempts: 3,
            head_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
            state: State::Merging,
            attempts: 1,
            assignee: Some("worker".into()),
            implementer: None,
            reviewer: None,
            session_id: None,
            mock_github_journal: None,
            mock_runtime_fingerprint: None,
            validation_passed: true,
            pull_request: Some(9),
            checkpoint: None,
            elapsed: Duration::from_secs(1),
            model_tokens: 1,
            model_budget: 100,
        }
    }

    fn queued_task(task_id: uuid::Uuid) -> TaskRecord {
        TaskRecord {
            task_id: task_id.to_string(),
            issue_number: 7,
            base_sha: BASE_SHA.into(),
            max_attempts: 3,
            head_sha: None,
            state: State::Queued,
            attempts: 0,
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
            model_budget: 10_000,
        }
    }

    fn fake_preflight_server(
        base_sha: &'static str,
        issue: serde_json::Value,
        expected_requests: usize,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..expected_requests {
                let deadline = Instant::now() + Duration::from_secs(2);
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error)
                            if error.kind() == std::io::ErrorKind::WouldBlock
                                && Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => {
                            panic!("timed out waiting for expected GitHub request: {error}")
                        }
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0_u8; 2048];
                loop {
                    let count = stream.read(&mut chunk).unwrap();
                    assert!(count > 0, "GitHub fixture request ended before the headers");
                    request.extend_from_slice(&chunk[..count]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with("GET "));
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .expect("HTTP request target");
                let body = if path == "/repos/org/repo/commits/develop" {
                    format!(r#"{{"sha":"{base_sha}"}}"#)
                } else {
                    assert_eq!(path, "/repos/org/repo/issues/7");
                    issue.to_string()
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });
        (format!("http://{address}"), server)
    }

    fn preflight_issue(assignee_id: u64) -> serde_json::Value {
        serde_json::json!({"number":7,"state":"open","assignees":[{"id":assignee_id,"login":"worker"}]})
    }

    fn policy_with_assignee_id() -> crate::policy::PolicyBundle {
        let mut file: serde_json::Value = serde_json::from_str(ENGINE_POLICY).unwrap();
        file["allowed_assignee_id"] = serde_json::json!(42);
        crate::policy::PolicyBundle::parse(&serde_json::to_vec(&file).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn task_registration_uses_verified_issue_and_trusted_policy_limits() {
        let policy = crate::policy::PolicyBundle::parse(ENGINE_POLICY.as_bytes()).unwrap();
        let (api_root, server) = fake_preflight_server(BASE_SHA, preflight_issue(35), 4);
        let github = GitHubAdapter::new_for_test(
            policy.github_policy().clone(),
            "synthetic-token",
            &api_root,
        )
        .unwrap();
        let id = uuid::Uuid::from_u128(1);
        let task = prepare_task_registration(&github, &policy, 7, id)
            .await
            .unwrap();
        server.join().unwrap();
        assert_eq!(task.task_id, id);
        assert_eq!(task.idempotency_key, id);
        assert_eq!(task.repository, "org/repo");
        assert_eq!(task.issue_number, 7);
        assert_eq!(task.base_sha, BASE_SHA);
        assert_eq!(task.max_attempts, 3);
        assert_eq!(task.execution_timeout, Duration::from_secs(600));
        assert_eq!(task.model_budget, 10_000);
    }

    #[tokio::test]
    async fn task_registration_rejects_stale_develop() {
        let policy = crate::policy::PolicyBundle::parse(ENGINE_POLICY.as_bytes()).unwrap();
        let (api_root, server) = fake_preflight_server(WRONG_BASE_SHA, preflight_issue(35), 2);
        let github = GitHubAdapter::new_for_test(
            policy.github_policy().clone(),
            "synthetic-token",
            &api_root,
        )
        .unwrap();
        let result = prepare_task_registration(&github, &policy, 7, uuid::Uuid::from_u128(1)).await;
        server.join().unwrap();
        assert!(matches!(result, Err(GitHubError::StaleRevision)));
    }

    #[tokio::test]
    async fn task_registration_rejects_a_pull_request_number() {
        let policy = crate::policy::PolicyBundle::parse(ENGINE_POLICY.as_bytes()).unwrap();
        let mut issue = preflight_issue(35);
        issue["pull_request"] =
            serde_json::json!({"url":"https://api.github.com/repos/org/repo/pulls/7"});
        let (api_root, server) = fake_preflight_server(BASE_SHA, issue, 1);
        let github = GitHubAdapter::new_for_test(
            policy.github_policy().clone(),
            "synthetic-token",
            &api_root,
        )
        .unwrap();
        let result = prepare_task_registration(&github, &policy, 7, uuid::Uuid::from_u128(1)).await;
        server.join().unwrap();
        assert!(matches!(result, Err(GitHubError::IssueStateMismatch)));
    }

    #[tokio::test]
    async fn task_registration_rejects_an_adapter_for_another_repository() {
        let bundle = crate::policy::PolicyBundle::parse(ENGINE_POLICY.as_bytes()).unwrap();
        let other = crate::policy::PolicyBundle::parse(
            ENGINE_POLICY
                .replace("org/repo", "org/unrelated")
                .as_bytes(),
        )
        .unwrap();
        let (api_root, server) = fake_preflight_server(BASE_SHA, preflight_issue(35), 0);
        let github = GitHubAdapter::new_for_test(
            other.github_policy().clone(),
            "synthetic-token",
            &api_root,
        )
        .unwrap();
        let result = prepare_task_registration(&github, &bundle, 7, uuid::Uuid::from_u128(1)).await;
        server.join().unwrap();
        assert!(matches!(result, Err(GitHubError::InvalidPolicy)));
    }

    async fn assert_engine_rejects_bad_preflight(
        remote_base_sha: &'static str,
        assignee_id: u64,
        expected_requests: usize,
    ) {
        let bundle = policy_with_assignee_id();
        let trusted_policy = bundle.task_policy().clone();
        let (api_root, server) = fake_preflight_server(
            remote_base_sha,
            preflight_issue(assignee_id),
            expected_requests,
        );
        let root = std::env::temp_dir().join(format!(
            "mipsorcu-engine-github-preflight-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let repository_root = root.join("repository");
        let workspace_root = root.join("workspaces");
        std::fs::create_dir_all(&repository_root).unwrap();
        std::fs::create_dir_all(&workspace_root).unwrap();
        let task = queued_task(uuid::Uuid::new_v4());
        let original_task = task.clone();
        let claims = Arc::new(AtomicUsize::new(0));
        let operations = Arc::new(AtomicUsize::new(0));
        let executions = Arc::new(AtomicUsize::new(0));
        let mut source = GitHubEvidenceSource::new(
            &bundle,
            "synthetic-token",
            &repository_root,
            &workspace_root,
        )
        .unwrap();
        source.adapter = GitHubAdapter::new_for_test(
            bundle.github_policy().clone(),
            "synthetic-token",
            &api_root,
        )
        .unwrap();
        let engine = Engine {
            store: PreflightStore {
                task,
                claims: Arc::clone(&claims),
                operations: Arc::clone(&operations),
            },
            policies: FixedPolicy(trusted_policy),
            evidence: source,
            runner: CountingRunner(Arc::clone(&executions)),
            recovery: NoRecovery,
            mock_github: None,
            lease_ttl: Duration::from_secs(60),
        };

        assert!(matches!(
            engine
                .run_one(original_task.task_id.parse().unwrap(), "test-worker")
                .await,
            Err(EngineError::EvidenceUnavailable)
        ));
        server.join().unwrap();
        assert_eq!(claims.load(Ordering::SeqCst), 0);
        assert_eq!(operations.load(Ordering::SeqCst), 0);
        assert_eq!(executions.load(Ordering::SeqCst), 0);
        assert_eq!(engine.store.task, original_task);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn engine_preflight_rejects_untrusted_base_and_assignee_before_claim_or_stage() {
        assert_engine_rejects_bad_preflight(WRONG_BASE_SHA, 42, 2).await;
        assert_engine_rejects_bad_preflight(BASE_SHA, 99, 5).await;
    }

    #[test]
    fn configured_assignee_id_is_used_for_recovery_and_cannot_be_replaced() {
        let root =
            std::env::temp_dir().join(format!("mipsorcu-assignee-policy-{}", uuid::Uuid::new_v4()));
        let repository = root.join("repository");
        let workspaces = root.join("workspaces");
        std::fs::create_dir_all(&repository).unwrap();
        std::fs::create_dir_all(&workspaces).unwrap();
        let bound_policy = policy_with_assignee_id();
        let legacy_policy = crate::policy::PolicyBundle::parse(ENGINE_POLICY.as_bytes()).unwrap();
        let source = |policy| {
            GitHubEvidenceSource::new(policy, "synthetic-token", &repository, &workspaces).unwrap()
        };
        let assigned = GitHubUserId::new(42).unwrap();
        let unrelated = GitHubUserId::new(99).unwrap();
        assert!(
            source(&legacy_policy)
                .pull_request_recovery_adapter()
                .is_none()
        );
        assert_eq!(
            source(&bound_policy)
                .pull_request_recovery_adapter()
                .map(|(_, id)| id),
            Some(assigned)
        );
        assert!(matches!(
            source(&bound_policy).with_assignee_identity("worker", unrelated),
            Err(GitHubError::InvalidConfiguration)
        ));
        assert!(matches!(
            source(&bound_policy).with_assignee_identity("other", assigned),
            Err(GitHubError::InvalidConfiguration)
        ));
        assert!(
            source(&bound_policy)
                .with_assignee_identity("worker", assigned)
                .is_ok()
        );
        assert!(
            source(&legacy_policy)
                .with_assignee_identity("worker", assigned)
                .is_ok()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    fn pull() -> ObservedPullRequest {
        ObservedPullRequest {
            issue_number: 7,
            pull_number: 9,
            issue_state: "open".into(),
            pull_state: PullStatus::Open,
            base_branch: "develop".into(),
            base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            head_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            merge_commit_sha: None,
            base_contains_merge_commit: false,
            ci_status: CiStatus::Passed,
            approval_count: 1,
            approvals_satisfied: true,
        }
    }

    fn binding() -> TrustedAssigneeBinding<'static> {
        TrustedAssigneeBinding {
            repository: "org/repo",
            expected_id: GitHubUserId::new(42).unwrap(),
        }
    }

    fn assignees() -> VerifiedIssueAssignees {
        VerifiedIssueAssignees::synthetic_for_test(
            "org/repo",
            7,
            IssueExpectation::Open,
            &[GitHubUserId::new(42).unwrap()],
            "develop",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
    }

    #[tokio::test]
    async fn issue_observation_uses_fake_github_assignee_evidence() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let expected_paths = [
            "/repos/org/repo/issues/7",
            "/repos/org/repo/commits/develop",
            "/repos/org/repo/commits/develop",
            "/repos/org/repo/issues/7",
            "/repos/org/repo/issues/7",
            "/repos/org/repo/commits/develop",
            "/repos/org/repo/commits/develop",
            "/repos/org/repo/issues/7",
        ];
        let server = thread::spawn(move || {
            let issue_body =
                r#"{"number":7,"state":"open","assignees":[{"id":42,"login":"worker"}]}"#;
            let base_body = r#"{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
            for (index, expected_path) in expected_paths.into_iter().enumerate() {
                let mut stream = accept_fake_request(&listener)
                    .expect("fake GitHub server did not receive the expected request");
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0_u8; 2048];
                loop {
                    let count = stream.read(&mut chunk).unwrap();
                    assert!(count > 0, "client closed before sending headers");
                    assert!(request.len() + count <= 65536, "oversized test request");
                    request.extend_from_slice(&chunk[..count]);
                    if request.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with(&format!("GET {expected_path} HTTP/1.1")));
                let body = if index == 1 || index == 2 || index == 5 || index == 6 {
                    base_body
                } else {
                    issue_body
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });

        let root = std::env::temp_dir().join(format!(
            "mipsorcu-github-evidence-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let repository_root = root.join("repository");
        let workspace_root = root.join("workspaces");
        std::fs::create_dir_all(&repository_root).unwrap();
        std::fs::create_dir_all(&workspace_root).unwrap();
        let trusted_policy = policy();
        let github_policy = GitHubPolicy::new(
            "org/repo",
            "develop",
            "org/repo",
            "orchestrator",
            "bot",
            vec![RequiredCheck::new("ci", 1).unwrap()],
            1,
        )
        .unwrap();
        let source = GitHubEvidenceSource {
            adapter: GitHubAdapter::new_for_test(
                github_policy,
                "synthetic-token",
                &format!("http://{address}"),
            )
            .unwrap(),
            trusted_policy: trusted_policy.clone(),
            validation_check: "ci".into(),
            repository_root: std::fs::canonicalize(&repository_root).unwrap(),
            workspace_root: std::fs::canonicalize(&workspace_root).unwrap(),
            repository: "org/repo".into(),
            expected_assignee_id: Some(GitHubUserId::new(42).unwrap()),
            ci_log_destination: None,
        };
        let task = TaskRecord {
            task_id: uuid::Uuid::new_v4().to_string(),
            issue_number: 7,
            base_sha: trusted_policy.base_sha.clone(),
            max_attempts: 3,
            head_sha: None,
            state: State::Planning,
            attempts: 0,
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

        let unconfigured_source = GitHubEvidenceSource {
            adapter: source.adapter.clone(),
            trusted_policy: trusted_policy.clone(),
            validation_check: "ci".into(),
            repository_root: source.repository_root.clone(),
            workspace_root: source.workspace_root.clone(),
            repository: "org/repo".into(),
            expected_assignee_id: None,
            ci_log_destination: None,
        };
        assert!(
            unconfigured_source
                .observe(&task, &trusted_policy)
                .await
                .is_err()
        );
        let facts = source.observe(&task, &trusted_policy).await.unwrap();
        server.join().unwrap();
        assert_eq!(facts.approved_assignee, "worker");
        assert!(facts.issue_open);
        assert!(facts.validated_head_sha.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn issue_only_facts_have_no_head_or_validation_claim() {
        let task = TaskRecord {
            head_sha: None,
            pull_request: None,
            state: State::Planning,
            assignee: None,
            validation_passed: false,
            ..task()
        };
        let task = TaskRecord {
            base_sha: policy().base_sha.clone(),
            ..task
        };
        let facts =
            facts_from_issue(&task, &policy(), &issue(), &assignees(), &binding(), None).unwrap();
        assert!(facts.issue_open);
        assert_eq!(facts.base_sha, policy().base_sha);
        assert!(facts.head_sha.is_empty());
        assert!(facts.validated_head_sha.is_none());
        assert!(facts.pr_number.is_none());
        assert!(!facts.reviewer_approved);
    }

    #[test]
    fn pull_facts_require_matching_issue_head_assignee_and_checks() {
        let facts = facts_from_pull(
            &task(),
            &policy(),
            &issue(),
            &pull(),
            &assignees(),
            &binding(),
            "ci",
        )
        .unwrap();
        assert!(facts.validated_head_sha.is_none());
        assert_eq!(facts.pr_number, Some(9));
        assert_eq!(
            facts.ci.as_ref().map(|ci| ci.status),
            Some(crate::domain::CiStatus::Passed)
        );
        assert_eq!(facts.approved_assignee, "worker");

        let mut stale = pull();
        stale.issue_number = 8;
        assert!(
            facts_from_pull(
                &task(),
                &policy(),
                &issue(),
                &stale,
                &assignees(),
                &binding(),
                "ci"
            )
            .is_err()
        );
        assert!(
            facts_from_pull(
                &task(),
                &policy(),
                &issue(),
                &pull(),
                &assignees(),
                &binding(),
                "integration"
            )
            .is_err()
        );
    }

    #[test]
    fn pending_and_failed_ci_keep_pr_identity_without_validation_proof() {
        use crate::domain::CiStatus as DomainCiStatus;

        for (github_status, expected) in [
            (CiStatus::Pending, DomainCiStatus::Pending),
            (CiStatus::Failed, DomainCiStatus::Failed),
            (CiStatus::Unknown, DomainCiStatus::Unknown),
        ] {
            let task = TaskRecord {
                state: State::Validating,
                validation_passed: false,
                ..task()
            };
            let pull = ObservedPullRequest {
                ci_status: github_status,
                ..pull()
            };
            let facts = facts_from_pull(
                &task,
                &policy(),
                &issue(),
                &pull,
                &assignees(),
                &binding(),
                "ci",
            )
            .unwrap();
            assert_eq!(facts.pr_number, Some(9));
            assert_eq!(
                facts.pr_head_sha.as_deref(),
                Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
            );
            assert_eq!(facts.ci.as_ref().map(|ci| ci.status), Some(expected));
            assert!(facts.validated_head_sha.is_none());
            assert!(facts.checks_passed.is_empty());
        }
    }

    #[test]
    fn approvals_are_required_only_at_merging_or_completion() {
        let mut pull = pull();
        pull.approval_count = 0;
        pull.approvals_satisfied = false;
        let reviewing = TaskRecord {
            state: State::Reviewing,
            ..task()
        };
        assert!(
            facts_from_pull(
                &reviewing,
                &policy(),
                &issue(),
                &pull,
                &assignees(),
                &binding(),
                "ci"
            )
            .is_ok()
        );
        assert!(
            facts_from_pull(
                &task(),
                &policy(),
                &issue(),
                &pull,
                &assignees(),
                &binding(),
                "ci"
            )
            .is_err()
        );
    }

    #[test]
    fn completed_accepts_open_or_closed_issue_only_with_merged_pull() {
        use crate::github::IssueExpectation::{Closed, Open};
        use crate::github::PullExpectation::Merged;

        assert_eq!(
            expected_state_candidates(&TaskRecord {
                state: State::Completed,
                ..task()
            }),
            &[(Open, Merged), (Closed, Merged)]
        );
    }

    #[test]
    fn paused_or_blocked_merging_checkpoint_reuses_merge_observations_only() {
        use crate::github::IssueExpectation::{Closed, Open};
        use crate::github::PullExpectation::{Merged, Open as PullOpen};

        let merging_candidates = &[(Open, PullOpen), (Open, Merged), (Closed, Merged)];
        for state in [State::Paused, State::Blocked] {
            let mut resumed_merge = task();
            resumed_merge.state = state;
            resumed_merge.checkpoint = Some(State::Merging);
            assert_eq!(
                expected_state_candidates(&resumed_merge),
                merging_candidates
            );

            let mut other_checkpoint = resumed_merge.clone();
            other_checkpoint.checkpoint = Some(State::Reviewing);
            assert_eq!(
                expected_state_candidates(&other_checkpoint),
                &[(Open, PullOpen)]
            );
        }
    }

    #[test]
    fn initial_worktree_head_must_match_the_trusted_base() {
        let base = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert!(local_head_matches_task(None, None, base));
        assert!(local_head_matches_task(Some(base), None, base));
        assert!(!local_head_matches_task(Some(other), None, base));
        assert!(local_head_matches_task(Some(other), Some(other), base));
        assert!(!local_head_matches_task(Some(base), Some(other), base));
    }

    #[test]
    fn missing_numeric_assignee_identity_fails_closed_before_remote_observation() {
        let policy = policy();
        assert!(!trusted_assignee_identity_is_configured(
            None, &policy, &policy
        ));
        assert!(trusted_assignee_identity_is_configured(
            Some(GitHubUserId::new(42).unwrap()),
            &policy,
            &policy
        ));
        let mut changed_policy = policy.clone();
        changed_policy.allowed_assignee = "other-worker".into();
        assert!(!trusted_assignee_identity_is_configured(
            Some(GitHubUserId::new(42).unwrap()),
            &changed_policy,
            &policy
        ));
    }
}

//! GitHub evidence verification and boundary-gated branch and PR creation.
//!
//! The repository and base branch come from trusted configuration supplied when the
//! adapter is built. Branch and PR creation require permits that production code
//! cannot construct until durable intent and live fencing can be independently proven.

use reqwest::{Client, Response, StatusCode, header};
use serde::{Deserialize, Deserializer, de::IgnoredAny, de::SeqAccess, de::Visitor};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write},
    future::{Future, ready},
    net::{IpAddr, SocketAddr},
    num::NonZeroU64,
    time::Duration,
};

use crate::pr_effect::{MergeIntent, PullRequestIntent, PullRequestLinkMode};

mod merge_target;

const API_ROOT: &str = "https://api.github.com";
const MAX_RESPONSE_BYTES: usize = 1_048_576;
const MAX_ISSUE_TITLE_BYTES: usize = 1024;
const MAX_ISSUE_BODY_BYTES: usize = 60 * 1024;
const MAX_ACTION_NAME_BYTES: usize = 1024;
const MAX_ACTION_STEPS: usize = 512;
const MAX_JOB_LOG_BYTES: usize = 1024 * 1024;
const MAX_LOG_ADDRESSES: usize = 16;
const MAX_BRANCH_REF_BYTES: usize = 255;
const MAX_GITHUB_METADATA_VALUE_BYTES: usize = 256;
const MAX_ISSUE_ASSIGNEES: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubPolicy {
    repository: String,
    base_branch: String,
    head_repository: String,
    head_ref_prefix: String,
    pull_author: String,
    required_checks: Vec<RequiredCheck>,
    minimum_approvals: usize,
}

impl GitHubPolicy {
    /// Construct policy from trusted configuration, never from task database fields.
    pub fn new(
        repository: impl Into<String>,
        base_branch: impl Into<String>,
        head_repository: impl Into<String>,
        head_ref_prefix: impl Into<String>,
        pull_author: impl Into<String>,
        required_checks: Vec<RequiredCheck>,
        minimum_approvals: usize,
    ) -> Result<Self, GitHubError> {
        let repository = repository.into();
        let base_branch = base_branch.into();
        let head_repository = head_repository.into();
        let head_ref_prefix = head_ref_prefix.into();
        let pull_author = pull_author.into();
        let mut parts = repository.split('/');
        let repository_is_valid = parts.next().is_some_and(valid_component)
            && parts.next().is_some_and(valid_component)
            && parts.next().is_none();
        if !repository_is_valid
            || base_branch != "develop"
            || !valid_repository(&head_repository)
            || !valid_branch_prefix(&head_ref_prefix)
            || !valid_component(&pull_author)
            || required_checks.is_empty()
            || minimum_approvals == 0
            || required_checks
                .iter()
                .any(|check| check.name.is_empty() || check.app_id == 0)
        {
            return Err(GitHubError::InvalidPolicy);
        }
        Ok(Self {
            repository,
            base_branch,
            head_repository,
            head_ref_prefix,
            pull_author,
            required_checks,
            minimum_approvals,
        })
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub(crate) fn pull_request_creation_identity(&self) -> [&str; 5] {
        [
            &self.repository,
            &self.base_branch,
            &self.head_repository,
            &self.head_ref_prefix,
            &self.pull_author,
        ]
    }

    /// Stable, serializable identity for merge intent hashing. This includes the
    /// trusted repository/ref identity and the exact required check providers.
    pub(crate) fn merge_policy_identity(&self) -> impl serde::Serialize + '_ {
        (
            &self.repository,
            &self.base_branch,
            &self.head_repository,
            &self.head_ref_prefix,
            &self.pull_author,
            self.required_checks
                .iter()
                .map(|check| (&check.name, check.app_id))
                .collect::<Vec<_>>(),
            self.minimum_approvals,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredCheck {
    pub name: String,
    pub app_id: u64,
}

/// Read-only description of the rules GitHub reports for the configured `develop`
/// branch. This is an observation only and never grants permission to merge.
#[derive(Clone, PartialEq, Eq)]
pub struct DevelopBranchRulesObservation {
    pub branch: String,
    pub effective_rules: Vec<EffectiveBranchRuleObservation>,
    pub rulesets: Vec<BranchRulesetObservation>,
    pub classic_protection: ClassicBranchProtectionObservation,
}

impl DevelopBranchRulesObservation {
    fn enforces_merge_requirements(&self, policy: &GitHubPolicy) -> bool {
        if self.branch != policy.base_branch {
            return false;
        }
        let mut enforced = self.effective_rules.iter().filter(|rule| {
            self.rulesets.iter().any(|ruleset| {
                ruleset.id == rule.ruleset_id
                    && ruleset.enforcement == "active"
                    && ruleset.bypass_actors == BypassActorsObservation::KnownEmpty
            })
        });
        let required_checks_enforced = policy.required_checks.iter().all(|required| {
            enforced.clone().any(|rule| {
                matches!(
                    &rule.parameters,
                    RuleParametersObservation::RequiredStatusChecks(checks)
                        if checks.strict_required_status_checks_policy
                            && checks.checks.iter().any(|check| {
                                check.context == required.name
                                    && check.integration_id == IntegrationIdObservation::Specific(required.app_id)
                            })
                )
            })
        });
        let required_reviews_enforced = enforced.any(|rule| {
            matches!(
                &rule.parameters,
                RuleParametersObservation::PullRequest(review)
                    if review.dismiss_stale_reviews_on_push
                        && usize::try_from(review.required_approving_review_count)
                            .is_ok_and(|count| count >= policy.minimum_approvals)
            )
        });
        required_checks_enforced && required_reviews_enforced
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EffectiveBranchRuleObservation {
    pub rule_type: String,
    pub ruleset_id: u64,
    pub ruleset_source_type: String,
    pub ruleset_source: String,
    pub parameters: RuleParametersObservation,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BranchRulesetObservation {
    pub id: u64,
    pub source_type: String,
    pub source: String,
    pub target: String,
    pub enforcement: String,
    pub rule_types: Vec<String>,
    pub rules: Vec<BranchRuleObservation>,
    pub bypass_actors: BypassActorsObservation,
}

/// A bounded, typed projection of the two ruleset rule kinds relevant to CI and
/// review policy. Unsupported rule kinds are represented without retaining their
/// raw parameter JSON.
#[derive(Clone, PartialEq, Eq)]
pub enum RuleParametersObservation {
    NotProjected,
    Unknown,
    RequiredStatusChecks(RequiredStatusChecksObservation),
    PullRequest(PullRequestRuleObservation),
}

#[derive(Clone, PartialEq, Eq)]
pub struct RequiredStatusChecksObservation {
    pub strict_required_status_checks_policy: bool,
    pub do_not_enforce_on_create: ObservedField<bool>,
    pub checks: Vec<RequiredStatusCheckObservation>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RequiredStatusCheckObservation {
    pub context: String,
    pub integration_id: IntegrationIdObservation,
}

/// Ruleset `integration_id` has no documented wildcard value. Missing, null,
/// negative, and malformed values therefore remain non-authoritative.
#[derive(Clone, PartialEq, Eq)]
pub enum IntegrationIdObservation {
    Missing,
    Null,
    Specific(u64),
    Unknown,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PullRequestRuleObservation {
    pub allowed_merge_methods: ObservedField<Vec<MergeMethodObservation>>,
    pub dismiss_stale_reviews_on_push: bool,
    pub dismissal_restriction: ObservedField<DismissalRestrictionObservation>,
    pub require_code_owner_review: bool,
    pub require_extra_approval_for_unattributed_changes: ObservedField<bool>,
    pub require_last_push_approval: bool,
    pub required_approving_review_count: u64,
    pub required_review_thread_resolution: bool,
    pub required_reviewers: ObservedField<Vec<RequiredReviewerObservation>>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum ObservedField<T> {
    Missing,
    Null,
    Known(T),
    Unknown,
}

#[derive(Clone, PartialEq, Eq)]
pub enum MergeMethodObservation {
    Merge,
    Squash,
    Rebase,
}

#[derive(Clone, PartialEq, Eq)]
pub struct DismissalRestrictionObservation {
    pub enabled: bool,
    pub allowed_actor_count: ObservedField<usize>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RequiredReviewerObservation {
    pub reviewer_id: u64,
    pub file_patterns: Vec<String>,
    pub minimum_approvals: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BranchRuleObservation {
    pub rule_type: String,
    pub parameters: RuleParametersObservation,
}

/// GitHub omits this field for callers without ruleset write visibility. Actor
/// identities are deliberately discarded; only whether the list was observable
/// and its size are retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BypassActorsObservation {
    Unknown,
    KnownEmpty,
    KnownNonEmpty { count: usize },
}

/// Classic protection is observed separately from repository rulesets. `NotFound`
/// records only the endpoint's 404 response; GitHub may also use 404 when the
/// caller cannot see a protected branch, so it does not mean protection is absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassicBranchProtectionObservation {
    Present { fields: Vec<&'static str> },
    NotFound,
    Unknown,
}

impl fmt::Debug for DevelopBranchRulesObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DevelopBranchRulesObservation")
            .field("branch", &"[REDACTED]")
            .field("effective_rules", &self.effective_rules)
            .field("rulesets", &self.rulesets)
            .field("classic_protection", &self.classic_protection)
            .finish()
    }
}

impl fmt::Debug for EffectiveBranchRuleObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EffectiveBranchRuleObservation")
            .field("rule_type", &"[REDACTED]")
            .field("ruleset_id", &self.ruleset_id)
            .field("ruleset_source_type", &"[REDACTED]")
            .field("ruleset_source", &"[REDACTED]")
            .field("parameters", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for BranchRulesetObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BranchRulesetObservation")
            .field("id", &self.id)
            .field("source_type", &"[REDACTED]")
            .field("source", &"[REDACTED]")
            .field("target", &"[REDACTED]")
            .field("enforcement", &"[REDACTED]")
            .field("rule_types", &"[REDACTED]")
            .field("rules", &"[REDACTED]")
            .field("bypass_actors", &self.bypass_actors)
            .finish()
    }
}

impl fmt::Debug for RuleParametersObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::NotProjected => "NotProjected",
            Self::Unknown => "Unknown",
            Self::RequiredStatusChecks(_) => "RequiredStatusChecks",
            Self::PullRequest(_) => "PullRequest",
        };
        f.debug_tuple("RuleParametersObservation")
            .field(&kind)
            .field(&"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for RequiredStatusChecksObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequiredStatusChecksObservation")
            .field(
                "strict_required_status_checks_policy",
                &self.strict_required_status_checks_policy,
            )
            .field("do_not_enforce_on_create", &self.do_not_enforce_on_create)
            .field("checks", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for RequiredStatusCheckObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequiredStatusCheckObservation")
            .field("context", &"[REDACTED]")
            .field("integration_id", &self.integration_id)
            .finish()
    }
}

impl fmt::Debug for PullRequestRuleObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PullRequestRuleObservation")
            .field("allowed_merge_methods", &self.allowed_merge_methods)
            .field(
                "dismiss_stale_reviews_on_push",
                &self.dismiss_stale_reviews_on_push,
            )
            .field("dismissal_restriction", &self.dismissal_restriction)
            .field("require_code_owner_review", &self.require_code_owner_review)
            .field(
                "require_extra_approval_for_unattributed_changes",
                &self.require_extra_approval_for_unattributed_changes,
            )
            .field(
                "require_last_push_approval",
                &self.require_last_push_approval,
            )
            .field(
                "required_approving_review_count",
                &self.required_approving_review_count,
            )
            .field(
                "required_review_thread_resolution",
                &self.required_review_thread_resolution,
            )
            .field("required_reviewers", &"[REDACTED]")
            .finish()
    }
}

impl<T> fmt::Debug for ObservedField<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self {
            Self::Missing => "Missing",
            Self::Null => "Null",
            Self::Known(_) => "Known",
            Self::Unknown => "Unknown",
        };
        f.write_str(state)
    }
}

impl fmt::Debug for IntegrationIdObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("Missing"),
            Self::Null => f.write_str("Null"),
            Self::Specific(_) => f.write_str("Specific([REDACTED])"),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

impl fmt::Debug for BranchRuleObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BranchRuleObservation")
            .field("rule_type", &"[REDACTED]")
            .field("parameters", &self.parameters)
            .finish()
    }
}

impl fmt::Debug for DismissalRestrictionObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DismissalRestrictionObservation")
            .field("enabled", &self.enabled)
            .field("allowed_actor_count", &self.allowed_actor_count)
            .finish()
    }
}

impl fmt::Debug for RequiredReviewerObservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequiredReviewerObservation")
            .field("reviewer_id", &"[REDACTED]")
            .field("file_patterns", &"[REDACTED]")
            .field("minimum_approvals", &self.minimum_approvals)
            .finish()
    }
}

/// One-shot input for branch creation. Production construction stays disabled until
/// durable unused-intent and live-fence proofs exist; fields are private by design.
pub struct BranchWritePermit {
    task_id: uuid::Uuid,
    operation_id: uuid::Uuid,
    issue_number: u64,
    fencing_token: u64,
    pinned_base_sha: String,
}

/// One-shot input for creating a task PR. Production construction remains disabled
/// until durable intent and live fencing can be independently proven.
pub struct PullRequestWritePermit {
    task_id: uuid::Uuid,
    operation_id: uuid::Uuid,
    issue_number: u64,
    fencing_token: u64,
    pinned_base_sha: String,
    trusted_head_sha: String,
}

/// Identity-only observation of a non-default-base PR. This value grants no
/// permission to link an issue, merge, or complete the task.
pub struct UnlinkedPullRequestCandidate {
    number: u64,
}

impl UnlinkedPullRequestCandidate {
    pub fn number(&self) -> u64 {
        self.number
    }
}

/// One-shot input for explicitly linking an observed PR to its intended issue.
/// Production construction remains disabled pending durable intent and fencing.
pub struct IssueLinkPermit {
    task_id: uuid::Uuid,
    operation_id: uuid::Uuid,
    link_operation_id: uuid::Uuid,
    issue_number: u64,
    pull_number: u64,
    fencing_token: u64,
    pinned_base_sha: String,
    trusted_head_sha: String,
}

/// One-shot transport input for closing an Issue after a verified merge.
/// Production construction remains disabled until durable intent and live fencing
/// can be independently proven by a trusted control plane.
pub struct CloseIssuePermit {
    task_id: uuid::Uuid,
    operation_id: uuid::Uuid,
    close_operation_id: uuid::Uuid,
    issue_number: u64,
    pull_number: u64,
    fencing_token: u64,
    pinned_base_sha: String,
    trusted_head_sha: String,
    merge_commit_sha: String,
}

/// One-shot transport input for merging a fully verified task PR.
/// Production construction stays disabled until durable intent, current policy,
/// and live fencing can be proven by a trusted control plane.
pub struct MergePullRequestPermit {
    task_id: uuid::Uuid,
    operation_id: uuid::Uuid,
    issue_number: u64,
    pull_number: u64,
    fencing_token: u64,
    pinned_base_sha: String,
    trusted_head_sha: String,
    // A production issuer must bind this to the settled PR creation receipt.
    link_mode: PullRequestLinkMode,
    // A production issuer must bind this App ID to the actual write credential.
    merge_app_id: NonZeroU64,
    target_ruleset_id: NonZeroU64,
}

#[cfg(test)]
impl BranchWritePermit {
    fn synthetic(
        task_id: uuid::Uuid,
        operation_id: uuid::Uuid,
        issue_number: u64,
        fencing_token: u64,
        pinned_base_sha: impl Into<String>,
    ) -> Self {
        Self {
            task_id,
            operation_id,
            issue_number,
            fencing_token,
            pinned_base_sha: pinned_base_sha.into(),
        }
    }
}

#[cfg(test)]
impl PullRequestWritePermit {
    fn synthetic(
        task_id: uuid::Uuid,
        operation_id: uuid::Uuid,
        issue_number: u64,
        fencing_token: u64,
        pinned_base_sha: impl Into<String>,
        trusted_head_sha: impl Into<String>,
    ) -> Self {
        Self {
            task_id,
            operation_id,
            issue_number,
            fencing_token,
            pinned_base_sha: pinned_base_sha.into(),
            trusted_head_sha: trusted_head_sha.into(),
        }
    }
}

#[cfg(test)]
impl IssueLinkPermit {
    fn synthetic(pull_number: u64) -> Self {
        Self {
            task_id: uuid::Uuid::from_u128(1),
            operation_id: uuid::Uuid::from_u128(2),
            link_operation_id: uuid::Uuid::from_u128(3),
            issue_number: 5,
            pull_number,
            fencing_token: 7,
            pinned_base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            trusted_head_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        }
    }
}

#[cfg(test)]
impl CloseIssuePermit {
    fn synthetic() -> Self {
        Self {
            task_id: uuid::Uuid::from_u128(1),
            operation_id: uuid::Uuid::from_u128(2),
            close_operation_id: uuid::Uuid::from_u128(4),
            issue_number: 5,
            pull_number: 7,
            fencing_token: 8,
            pinned_base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            trusted_head_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            merge_commit_sha: "dddddddddddddddddddddddddddddddddddddddd".to_owned(),
        }
    }
}

#[cfg(test)]
impl MergePullRequestPermit {
    fn synthetic() -> Self {
        Self {
            task_id: uuid::Uuid::from_u128(1),
            operation_id: uuid::Uuid::from_u128(2),
            issue_number: 5,
            pull_number: 7,
            fencing_token: 8,
            pinned_base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            trusted_head_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            link_mode: PullRequestLinkMode::DefaultBranchKeyword,
            merge_app_id: NonZeroU64::new(17).unwrap(),
            target_ruleset_id: NonZeroU64::new(43).unwrap(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn merge_recovery_test_permit(task_id: uuid::Uuid, fencing_token: u64) -> Self {
        Self {
            task_id,
            operation_id: PullRequestIntent::key(task_id),
            fencing_token,
            link_mode: PullRequestLinkMode::ExplicitIssueLink,
            ..Self::synthetic()
        }
    }
}

impl RequiredCheck {
    pub fn new(name: impl Into<String>, app_id: u64) -> Result<Self, GitHubError> {
        let name = name.into();
        if name.is_empty() || app_id == 0 {
            return Err(GitHubError::InvalidPolicy);
        }
        Ok(Self { name, app_id })
    }
}

#[derive(Clone)]
pub struct GitHubAdapter {
    client: Client,
    logs_api_client: Client,
    branch_write_client: Client,
    policy: GitHubPolicy,
    api_root: String,
}

/// A fresh, read-only GitHub observation bound to one persisted PR creation intent.
/// The private fields prevent callers from manufacturing evidence from raw numbers.
pub(crate) struct VerifiedPullRequestIntent {
    intent: PullRequestIntent,
    number: u64,
}

/// Read-only evidence that a durable merge intent's exact PR was merged.
/// The private fields prevent callers from manufacturing merge evidence.
pub(crate) struct VerifiedMergeIntent {
    intent: MergeIntent,
    merge_sha: String,
}

impl VerifiedMergeIntent {
    pub(crate) fn intent(&self) -> &MergeIntent {
        &self.intent
    }

    pub(crate) fn merge_sha(&self) -> &str {
        &self.merge_sha
    }
}

impl VerifiedPullRequestIntent {
    pub(crate) fn intent(&self) -> &PullRequestIntent {
        &self.intent
    }

    pub(crate) fn number(&self) -> u64 {
        self.number
    }
}

impl GitHubAdapter {
    pub(crate) fn policy(&self) -> &GitHubPolicy {
        &self.policy
    }

    /// Reconcile a previously reserved merge using read-only GitHub evidence.
    /// This never retries the merge write and returns evidence only after the
    /// exact task PR, checks, formal approvals, and merge commit are re-observed.
    pub(crate) async fn verify_merge_intent(
        &self,
        intent: &MergeIntent,
        expected_issue: IssueExpectation,
    ) -> Result<VerifiedMergeIntent, GitHubError> {
        let expected_branch = format!("orchestrator/{}", intent.task_id);
        if intent.task_id.is_nil()
            || intent.repository != self.policy.repository
            || self.policy.base_branch != "develop"
            || intent.issue_number == 0
            || intent.pull_number == 0
            || !valid_sha(&intent.base_sha)
            || !valid_sha(&intent.head_sha)
            || intent.base_sha.eq_ignore_ascii_case(&intent.head_sha)
            || !expected_branch.starts_with(&format!("{}/", self.policy.head_ref_prefix))
            || !valid_branch(&expected_branch)
            || expected_branch.len() > MAX_BRANCH_REF_BYTES
        {
            return Err(GitHubError::InvalidTaskReference);
        }

        let observed = self
            .observe_task_inner(VerificationRequest {
                issue_number: intent.issue_number,
                pull_number: intent.pull_number,
                expected_base_sha: &intent.base_sha,
                expected_head_sha: &intent.head_sha,
                expected_head_ref: Some(&expected_branch),
                expected_operation_id: Some(PullRequestIntent::key(intent.task_id)),
                expected_issue,
                expected_pull: PullExpectation::Merged,
                require_successful_checks: true,
            })
            .await?;
        if observed.issue_number != intent.issue_number
            || observed.pull_number != intent.pull_number
            || observed.base_branch != self.policy.base_branch
            || observed.head_sha != intent.head_sha
            || observed.pull_state != PullStatus::Merged
            || observed.issue_state != expected_issue.as_api_state()
            || observed.ci_status != CiStatus::Passed
        {
            return Err(GitHubError::StaleRevision);
        }
        if !observed.approvals_satisfied {
            return Err(GitHubError::ReviewsInsufficient);
        }
        let merge_sha = observed
            .merge_commit_sha
            .as_deref()
            .filter(|sha| valid_sha(sha))
            .ok_or(GitHubError::InvalidResponse)?;

        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let pinned_base_ancestry: CompareResponse = self
            .get_json(&format!(
                "{root}/compare/{}...{}",
                intent.base_sha, merge_sha
            ))
            .await?;
        if !matches!(pinned_base_ancestry.status.as_str(), "ahead" | "identical") {
            return Err(GitHubError::MergeNotOnBase);
        }

        Ok(VerifiedMergeIntent {
            intent: intent.clone(),
            merge_sha: merge_sha.to_owned(),
        })
    }

    /// Re-observe a PR for a durable creation intent after the previous worker has
    /// been proven stopped. This only returns evidence. It does not authorize a
    /// write, complete an operation, or permit replay when no candidate is found.
    pub(crate) async fn verify_pull_request_intent(
        &self,
        intent: &PullRequestIntent,
        expected_assignee_id: GitHubUserId,
    ) -> Result<Option<VerifiedPullRequestIntent>, GitHubError> {
        let expected_branch = format!("orchestrator/{}", intent.task_id);
        if intent.repository != self.policy.repository
            || self.policy.repository != self.policy.head_repository
            || self.policy.base_branch != "develop"
            || intent.issue_number == 0
            || intent.dispatch_fence <= 0
            || intent.issue_assignee.trim().is_empty()
            || intent.head_ref != expected_branch
            || !intent
                .head_ref
                .starts_with(&format!("{}/", self.policy.head_ref_prefix))
            || !valid_sha(&intent.base_head)
            || !valid_sha(&intent.head)
            || intent.base_head.eq_ignore_ascii_case(&intent.head)
        {
            return Err(GitHubError::InvalidTaskReference);
        }

        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let default_branch_before: RepositoryDefaultBranch = self.get_json(&root).await?;
        if !default_branch_before.supports_link_mode(intent.link_mode) {
            return Err(GitHubError::DefaultBranchMismatch);
        }
        self.verify_pull_request_assignee(&root, intent, expected_assignee_id)
            .await?;

        let number = match self
            .observe_pull_request_candidate(
                intent.issue_number,
                intent.operation_key(),
                &intent.base_head,
                &intent.head_ref,
                &intent.head,
            )
            .await
        {
            Ok(number) => number,
            Err(GitHubError::PullCandidateNotFound) => return Ok(None),
            Err(error) => return Err(error),
        };

        let pull: PullResponse = self.get_json(&format!("{root}/pulls/{number}")).await?;
        validate_pull_candidate(
            &pull,
            &intent.base_head,
            &intent.head_ref,
            &intent.head,
            intent.operation_key(),
            &self.policy,
        )?;
        let expected_body = intent.body();
        if pull.number != number
            || pull.body.as_deref() != Some(expected_body.as_str())
            || pull.draft != Some(false)
        {
            return Err(GitHubError::InvalidResponse);
        }

        self.verify_pull_request_assignee(&root, intent, expected_assignee_id)
            .await?;
        let default_branch_after: RepositoryDefaultBranch = self.get_json(&root).await?;
        if default_branch_before.default_branch != default_branch_after.default_branch
            || !self
                .pull_closes_only_issue(number, intent.issue_number)
                .await?
        {
            return Err(GitHubError::StaleRevision);
        }

        Ok(Some(VerifiedPullRequestIntent {
            intent: intent.clone(),
            number,
        }))
    }

    async fn verify_pull_request_assignee(
        &self,
        root: &str,
        intent: &PullRequestIntent,
        expected_id: GitHubUserId,
    ) -> Result<(), GitHubError> {
        let issue_number = intent.issue_number;
        let issue: IssueAssigneeLoginsResponse = self
            .get_json(&format!("{root}/issues/{issue_number}"))
            .await?;
        if issue.number != issue_number || issue.state != "open" {
            return Err(GitHubError::IssueStateMismatch);
        }
        let assignees = issue.assignees.ok_or(GitHubError::InvalidResponse)?;
        if !matches!(assignees.as_slice(), [assignee]
            if assignee.id == expected_id.get() && valid_component(&assignee.login)
                && assignee.login.eq_ignore_ascii_case(&intent.issue_assignee))
        {
            return Err(GitHubError::IssueAssigneeMismatch);
        }
        Ok(())
    }

    pub fn new(policy: GitHubPolicy, token: &str) -> Result<Self, GitHubError> {
        Self::build(policy, token, API_ROOT)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        policy: GitHubPolicy,
        token: &str,
        api_root: &str,
    ) -> Result<Self, GitHubError> {
        Self::build(policy, token, api_root)
    }

    fn build(policy: GitHubPolicy, token: &str, api_root: &str) -> Result<Self, GitHubError> {
        if token.trim().is_empty()
            || !api_root.starts_with("http://") && !api_root.starts_with("https://")
        {
            return Err(GitHubError::InvalidConfiguration);
        }
        let mut headers = header::HeaderMap::new();
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| GitHubError::InvalidConfiguration)?;
        authorization.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, authorization);
        headers.insert(
            header::ACCEPT,
            header::HeaderValue::from_static("application/vnd.github+json"),
        );
        headers.insert(
            "x-github-api-version",
            header::HeaderValue::from_static("2022-11-28"),
        );
        headers.insert(
            header::USER_AGENT,
            header::HeaderValue::from_static("mipsorcu-orchestrator"),
        );
        let logs_api_client = Client::builder()
            .default_headers(headers.clone())
            .timeout(Duration::from_secs(10))
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| GitHubError::InvalidConfiguration)?;
        let branch_write_headers = headers.clone();
        let client = Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| GitHubError::InvalidConfiguration)?;
        let branch_write_client = Client::builder()
            .default_headers(branch_write_headers)
            .timeout(Duration::from_secs(10))
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| GitHubError::InvalidConfiguration)?;
        Ok(Self {
            client,
            logs_api_client,
            branch_write_client,
            policy,
            api_root: api_root.trim_end_matches('/').to_owned(),
        })
    }

    /// Create the one branch derived from a guarded task permit.
    ///
    /// A 201 response proves only that GitHub returned the expected ref and SHA. It
    /// does not prove a durable task transition or authorize any later operation.
    /// Every failure or cancellation after attempting the POST is ambiguous and must
    /// not be retried.
    /// Production cannot construct `BranchWritePermit` until an unused durable intent
    /// and a live task fence can be independently proven; this method is therefore
    /// intentionally unreachable from production call paths for now.
    pub async fn create_work_branch(
        &self,
        permit: BranchWritePermit,
    ) -> Result<String, GitHubError> {
        let branch = format!("orchestrator/{}", permit.task_id);
        if permit.task_id.is_nil()
            || permit.operation_id.is_nil()
            || permit.issue_number == 0
            || permit.fencing_token == 0
            || !valid_sha(&permit.pinned_base_sha)
            || self.policy.repository != self.policy.head_repository
            || !branch.starts_with(&format!("{}/", self.policy.head_ref_prefix))
            || !valid_branch(&branch)
            || branch.len() > MAX_BRANCH_REF_BYTES
            || matches!(branch.as_str(), "main" | "develop")
        {
            return Err(GitHubError::InvalidTaskReference);
        }

        let issue = self
            .read_open_issue(permit.issue_number, &permit.pinned_base_sha)
            .await?;
        if !issue.base_sha.eq_ignore_ascii_case(&permit.pinned_base_sha) {
            return Err(GitHubError::StaleRevision);
        }

        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let response = self
            .branch_write_client
            .post(format!("{root}/git/refs"))
            .json(&CreateRefRequest {
                reference: format!("refs/heads/{branch}"),
                sha: permit.pinned_base_sha.clone(),
            })
            .send()
            .await
            .map_err(|_| GitHubError::AmbiguousBranchWrite)?;
        if response.status() != StatusCode::CREATED {
            return Err(GitHubError::AmbiguousBranchWrite);
        }
        let created: CreateRefResponse = read_bounded_json(response)
            .await
            .map_err(|_| GitHubError::AmbiguousBranchWrite)?;
        if created.reference != format!("refs/heads/{branch}")
            || !created
                .object
                .sha
                .eq_ignore_ascii_case(&permit.pinned_base_sha)
            || created.object.kind != "commit"
        {
            return Err(GitHubError::AmbiguousBranchWrite);
        }
        Ok(branch)
    }

    /// Create one deterministic PR after verifying the task's pinned issue and head.
    /// Any failure after the single POST is ambiguous and must not be replayed.
    /// Production cannot construct `PullRequestWritePermit` until durable unused-intent
    /// and live-fence proofs exist; the remote checks do not eliminate GitHub races.
    pub async fn create_pull_request(
        &self,
        permit: PullRequestWritePermit,
    ) -> Result<u64, GitHubError> {
        let branch = format!("orchestrator/{}", permit.task_id);
        if permit.task_id.is_nil()
            || permit.operation_id.is_nil()
            || permit.issue_number == 0
            || permit.fencing_token == 0
            || !valid_sha(&permit.pinned_base_sha)
            || !valid_sha(&permit.trusted_head_sha)
            || self.policy.repository != self.policy.head_repository
            || !branch.starts_with(&format!("{}/", self.policy.head_ref_prefix))
            || !valid_branch(&branch)
            || branch.len() > MAX_BRANCH_REF_BYTES
            || matches!(branch.as_str(), "main" | "develop")
        {
            return Err(GitHubError::InvalidTaskReference);
        }

        let issue = self
            .read_open_issue(permit.issue_number, &permit.pinned_base_sha)
            .await?;
        if !issue.base_sha.eq_ignore_ascii_case(&permit.pinned_base_sha) {
            return Err(GitHubError::StaleRevision);
        }

        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let branch_ref: CreateRefResponse = self
            .get_json(&format!("{root}/git/ref/heads/{branch}"))
            .await?;
        if branch_ref.reference != format!("refs/heads/{branch}")
            || branch_ref.object.kind != "commit"
            || !branch_ref
                .object
                .sha
                .eq_ignore_ascii_case(&permit.trusted_head_sha)
        {
            return Err(GitHubError::StaleRevision);
        }

        let repository: RepositoryDefaultBranch = self.get_json(&root).await?;
        if repository.default_branch != self.policy.base_branch {
            return Err(GitHubError::DefaultBranchMismatch);
        }

        let expected_body =
            crate::pr_effect::default_develop_pr_body(permit.issue_number, permit.operation_id);
        let body = expected_body.clone();
        let title = format!("Task for issue #{}", permit.issue_number);
        let response = self
            .branch_write_client
            .post(format!("{root}/pulls"))
            .json(&CreatePullRequestRequest {
                title,
                body,
                head: branch.clone(),
                base: self.policy.base_branch.clone(),
            })
            .send()
            .await
            .map_err(|_| GitHubError::AmbiguousPullWrite)?;
        if response.status() != StatusCode::CREATED {
            return Err(GitHubError::AmbiguousPullWrite);
        }
        let created: PullResponse = read_bounded_json(response)
            .await
            .map_err(|_| GitHubError::AmbiguousPullWrite)?;
        if created.body.as_deref() != Some(expected_body.as_str())
            || validate_pull_candidate(
                &created,
                &permit.pinned_base_sha,
                &branch,
                &permit.trusted_head_sha,
                permit.operation_id,
                &self.policy,
            )
            .is_err()
        {
            return Err(GitHubError::AmbiguousPullWrite);
        }
        let observed = self
            .observe_pull_request_candidate(
                permit.issue_number,
                permit.operation_id,
                &permit.pinned_base_sha,
                &branch,
                &permit.trusted_head_sha,
            )
            .await
            .map_err(|_| GitHubError::AmbiguousPullWrite)?;
        if observed != created.number {
            return Err(GitHubError::AmbiguousPullWrite);
        }
        Ok(created.number)
    }

    /// Create a non-default-base PR without an automatic closing keyword. The
    /// returned candidate is identity evidence only; issue linking is a separate,
    /// independently gated operation.
    pub async fn create_unlinked_develop_pull_request(
        &self,
        permit: PullRequestWritePermit,
    ) -> Result<UnlinkedPullRequestCandidate, GitHubError> {
        let branch = format!("orchestrator/{}", permit.task_id);
        if permit.task_id.is_nil()
            || permit.operation_id.is_nil()
            || permit.issue_number == 0
            || permit.fencing_token == 0
            || !valid_sha(&permit.pinned_base_sha)
            || !valid_sha(&permit.trusted_head_sha)
            || self.policy.repository != self.policy.head_repository
            || !branch.starts_with(&format!("{}/", self.policy.head_ref_prefix))
            || !valid_branch(&branch)
            || branch.len() > MAX_BRANCH_REF_BYTES
            || matches!(branch.as_str(), "main" | "develop")
        {
            return Err(GitHubError::InvalidTaskReference);
        }
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let repository: RepositoryDefaultBranch = self.get_json(&root).await?;
        if repository.default_branch == self.policy.base_branch {
            return Err(GitHubError::DefaultBranchMismatch);
        }
        let issue = self
            .read_open_issue(permit.issue_number, &permit.pinned_base_sha)
            .await?;
        if !issue.base_sha.eq_ignore_ascii_case(&permit.pinned_base_sha) {
            return Err(GitHubError::StaleRevision);
        }
        let branch_ref: CreateRefResponse = self
            .get_json(&format!("{root}/git/ref/heads/{branch}"))
            .await?;
        if branch_ref.reference != format!("refs/heads/{branch}")
            || branch_ref.object.kind != "commit"
            || !branch_ref
                .object
                .sha
                .eq_ignore_ascii_case(&permit.trusted_head_sha)
        {
            return Err(GitHubError::StaleRevision);
        }
        let marker = crate::pr_effect::explicit_develop_pr_body(permit.operation_id);
        let response = self
            .branch_write_client
            .post(format!("{root}/pulls"))
            .json(&CreatePullRequestRequest {
                title: format!("Task for issue #{}", permit.issue_number),
                body: marker.clone(),
                head: branch.clone(),
                base: self.policy.base_branch.clone(),
            })
            .send()
            .await
            .map_err(|_| GitHubError::AmbiguousPullWrite)?;
        if response.status() != StatusCode::CREATED {
            return Err(GitHubError::AmbiguousPullWrite);
        }
        let created: PullResponse = read_bounded_json(response)
            .await
            .map_err(|_| GitHubError::AmbiguousPullWrite)?;
        if created.body.as_deref() != Some(marker.as_str())
            || validate_pull_candidate(
                &created,
                &permit.pinned_base_sha,
                &branch,
                &permit.trusted_head_sha,
                permit.operation_id,
                &self.policy,
            )
            .is_err()
        {
            return Err(GitHubError::AmbiguousPullWrite);
        }
        let observed = self
            .observe_pull_request_candidate_inner(
                permit.issue_number,
                permit.operation_id,
                &permit.pinned_base_sha,
                &branch,
                &permit.trusted_head_sha,
                false,
            )
            .await
            .map_err(|_| GitHubError::AmbiguousPullWrite)?;
        if observed != created.number {
            return Err(GitHubError::AmbiguousPullWrite);
        }
        Ok(UnlinkedPullRequestCandidate {
            number: created.number,
        })
    }

    /// Add the manually linked closing reference once, after independently
    /// re-reading both GraphQL node identities and the exact PR revision. Any
    /// post-send failure or cancellation is ambiguous and must never be replayed.
    pub async fn link_pull_request_issue(
        &self,
        permit: IssueLinkPermit,
    ) -> Result<u64, GitHubError> {
        if permit.task_id.is_nil()
            || permit.operation_id.is_nil()
            || permit.link_operation_id.is_nil()
            || permit.operation_id == permit.link_operation_id
            || permit.issue_number == 0
            || permit.pull_number == 0
            || permit.fencing_token == 0
            || !valid_sha(&permit.pinned_base_sha)
            || !valid_sha(&permit.trusted_head_sha)
        {
            return Err(GitHubError::InvalidTaskReference);
        }
        let branch = format!("orchestrator/{}", permit.task_id);
        let marker = crate::pr_effect::explicit_develop_pr_body(permit.operation_id);
        let ids = self
            .read_issue_link_node_ids(&permit, &branch, &marker)
            .await?;
        let root = format!("{}/graphql", self.api_root);
        let response = self
            .branch_write_client
            .post(root)
            .json(&serde_json::json!({
                "query": "mutation($input:AddCloseIssueReferencesInput!){addCloseIssueReferences(input:$input){issue{id} clientMutationId}}",
                "variables": {"input": {
                    "issueId": ids.issue_id,
                    "pullRequestIds": [ids.pull_id],
                    "clientMutationId": permit.link_operation_id.to_string()
                }}
            }))
            .send()
            .await
            .map_err(|_| GitHubError::AmbiguousIssueLink)?;
        let result: IssueLinkMutationResponse = self
            .decode_response(response)
            .await
            .map_err(|_| GitHubError::AmbiguousIssueLink)?;
        if result
            .errors
            .as_ref()
            .is_some_and(|errors| !errors.is_empty())
        {
            return Err(GitHubError::AmbiguousIssueLink);
        }
        let payload = result
            .data
            .and_then(|data| data.add_close_issue_references)
            .ok_or(GitHubError::AmbiguousIssueLink)?;
        if payload.client_mutation_id.as_deref()
            != Some(permit.link_operation_id.to_string().as_str())
            || payload.issue.id != ids.issue_id
        {
            return Err(GitHubError::AmbiguousIssueLink);
        }
        let linked = self
            .observe_pull_request_candidate(
                permit.issue_number,
                permit.operation_id,
                &permit.pinned_base_sha,
                &branch,
                &permit.trusted_head_sha,
            )
            .await
            .map_err(|_| GitHubError::AmbiguousIssueLink)?;
        if linked != permit.pull_number {
            return Err(GitHubError::AmbiguousIssueLink);
        }
        Ok(linked)
    }

    /// Closes an Issue once after two observations bind the same task branch, PR,
    /// head, base and merge commit. Any failure after the PATCH is ambiguous.
    pub async fn close_merged_pull_request_issue(
        &self,
        permit: CloseIssuePermit,
    ) -> Result<u64, GitHubError> {
        self.close_merged_pull_request_issue_after(permit, ready(Ok(())))
            .await
    }

    /// Close a task Issue only when the caller holds the one-shot reservation and
    /// current task/policy/remote evidence still binds that Issue to its merged PR.
    /// The callback is awaited after remote preflight and immediately before PATCH.
    #[cfg(target_os = "linux")]
    pub(crate) async fn close_reserved_merged_issue<F>(
        &self,
        reservation: &crate::postgres::IssueCloseReservation,
        task: &crate::domain::TaskRecord,
        policy: &crate::domain::TrustedPolicy,
        facts: &crate::domain::ObservedFacts,
        authorize_send: F,
    ) -> Result<u64, GitHubError>
    where
        F: Future<Output = Result<(), GitHubError>> + Send,
    {
        let lease = reservation.lease();
        let task_id =
            uuid::Uuid::parse_str(&task.task_id).map_err(|_| GitHubError::InvalidTaskReference)?;
        let pull_number = task.pull_request.ok_or(GitHubError::InvalidTaskReference)?;
        let merge_commit_sha = facts
            .merge_commit_sha
            .as_deref()
            .ok_or(GitHubError::InvalidTaskReference)?;
        if task.validate().is_err()
            || crate::domain::validate_policy(policy).is_err()
            || lease.task_id != task_id
            || lease.fencing_token <= 0
            || reservation.operation_key() != crate::postgres::issue_close_operation_key(task_id)
            || task.state != crate::domain::State::Merging
            || !reservation.matches_subject(task.issue_number, pull_number)
            || task.base_sha != policy.base_sha
            || policy.base_ref != "develop"
            || self.policy.base_branch != "develop"
            || self.policy.repository != self.policy.head_repository
            || facts.policy_base_ref != "develop"
            || facts.policy_base_sha != policy.base_sha
            || !facts.issue_open
            || !facts.pr_merged
            || facts.pr_number != Some(pull_number)
            || facts.head_sha != task.head_sha.as_deref().unwrap_or_default()
            || facts.pr_head_sha.as_deref() != task.head_sha.as_deref()
            || facts.pr_base_ref.as_deref() != Some("develop")
            || facts
                .pr_base_sha
                .as_deref()
                .is_none_or(|sha| !valid_sha(sha))
            || !valid_sha(&facts.base_sha)
            || !valid_sha(&facts.head_sha)
            || !valid_sha(merge_commit_sha)
            || !facts.base_contains_merge_commit
        {
            return Err(GitHubError::InvalidTaskReference);
        }

        let permit = CloseIssuePermit {
            task_id,
            operation_id: PullRequestIntent::key(task_id),
            close_operation_id: reservation.operation_key(),
            issue_number: task.issue_number,
            pull_number,
            fencing_token: u64::try_from(lease.fencing_token)
                .map_err(|_| GitHubError::InvalidTaskReference)?,
            pinned_base_sha: policy.base_sha.clone(),
            trusted_head_sha: facts.head_sha.clone(),
            merge_commit_sha: merge_commit_sha.to_owned(),
        };
        self.close_merged_pull_request_issue_after(permit, authorize_send)
            .await
    }

    async fn close_merged_pull_request_issue_after<F>(
        &self,
        permit: CloseIssuePermit,
        authorize_send: F,
    ) -> Result<u64, GitHubError>
    where
        F: Future<Output = Result<(), GitHubError>> + Send,
    {
        if permit.task_id.is_nil()
            || permit.operation_id.is_nil()
            || permit.close_operation_id.is_nil()
            || permit.operation_id == permit.close_operation_id
            || permit.issue_number == 0
            || permit.pull_number == 0
            || permit.fencing_token == 0
            || !valid_sha(&permit.pinned_base_sha)
            || !valid_sha(&permit.trusted_head_sha)
            || !valid_sha(&permit.merge_commit_sha)
        {
            return Err(GitHubError::InvalidTaskReference);
        }
        let branch = format!("orchestrator/{}", permit.task_id);
        if !valid_branch(&branch) || branch.len() > MAX_BRANCH_REF_BYTES {
            return Err(GitHubError::InvalidTaskReference);
        }
        let before = self
            .observe_issue_close_target(&permit, &branch, IssueExpectation::Open)
            .await?;
        authorize_send.await?;
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let response = self
            .branch_write_client
            .patch(format!("{root}/issues/{}", permit.issue_number))
            .json(&CloseIssueRequest { state: "closed" })
            .send()
            .await
            .map_err(|_| GitHubError::AmbiguousIssueClose)?;
        if response.status() != StatusCode::OK {
            return Err(GitHubError::AmbiguousIssueClose);
        }
        let closed: IssueResponse = read_bounded_json(response)
            .await
            .map_err(|_| GitHubError::AmbiguousIssueClose)?;
        if closed.number != permit.issue_number || closed.state != "closed" {
            return Err(GitHubError::AmbiguousIssueClose);
        }
        let after = self
            .observe_issue_close_target(&permit, &branch, IssueExpectation::Closed)
            .await
            .map_err(|_| GitHubError::AmbiguousIssueClose)?;
        if before.same_pull_identity(&after) {
            Ok(permit.issue_number)
        } else {
            Err(GitHubError::AmbiguousIssueClose)
        }
    }

    /// Request one synchronous conditional merge after fresh CI, review, identity,
    /// and SHA checks. Production issuance also requires a durable one-shot merge
    /// intent and a server-side policy confining the merge credential to `develop`.
    /// Use a separately authorized ruleset reader bound to the same API and policy,
    /// so the merge credential does not need ruleset administration permission.
    /// GitHub compares the head SHA atomically. Neither the target branch nor the
    /// base SHA is pinned by the API, so the final reads cannot eliminate races.
    /// Every uncertain result after the PUT is ambiguous and must not be replayed.
    /// Dropping this future after the PUT can also leave an unknown remote outcome;
    /// a production caller must retain a durable intent across that cancellation.
    pub async fn merge_pull_request(
        &self,
        permit: MergePullRequestPermit,
        ruleset_reader: &Self,
    ) -> Result<String, GitHubError> {
        if ruleset_reader.api_root != self.api_root || ruleset_reader.policy != self.policy {
            return Err(GitHubError::InvalidConfiguration);
        }
        if permit.task_id.is_nil()
            || permit.operation_id.is_nil()
            || permit.issue_number == 0
            || permit.pull_number == 0
            || permit.fencing_token == 0
            || !valid_sha(&permit.pinned_base_sha)
            || !valid_sha(&permit.trusted_head_sha)
        {
            return Err(GitHubError::InvalidTaskReference);
        }
        let branch = format!("orchestrator/{}", permit.task_id);
        if !valid_branch(&branch) || branch.len() > MAX_BRANCH_REF_BYTES {
            return Err(GitHubError::InvalidTaskReference);
        }

        let before = self
            .observe_task_inner(VerificationRequest {
                issue_number: permit.issue_number,
                pull_number: permit.pull_number,
                expected_base_sha: &permit.pinned_base_sha,
                expected_head_sha: &permit.trusted_head_sha,
                expected_head_ref: Some(&branch),
                expected_operation_id: Some(permit.operation_id),
                expected_issue: IssueExpectation::Open,
                expected_pull: PullExpectation::Open,
                require_successful_checks: true,
            })
            .await?;
        if before.ci_status != CiStatus::Passed {
            return Err(GitHubError::ChecksNotSuccessful);
        }
        if !before.approvals_satisfied {
            return Err(GitHubError::ReviewsInsufficient);
        }

        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let repository: RepositoryDefaultBranch = self
            .get_json(&root)
            .await
            .map_err(|_| GitHubError::DefaultBranchMismatch)?;
        if !repository.supports_link_mode(permit.link_mode) {
            return Err(GitHubError::DefaultBranchMismatch);
        }
        let rules = ruleset_reader.observe_develop_branch_rules().await?;
        if !rules.enforces_merge_requirements(&self.policy) {
            return Err(GitHubError::MergeRulesInsufficient);
        }
        ruleset_reader
            .observe_merge_target_restriction(permit.target_ruleset_id, permit.merge_app_id)
            .await?;
        let current_base = self.fetch_base_sha(&root).await?;
        if !current_base.eq_ignore_ascii_case(&permit.pinned_base_sha) {
            return Err(GitHubError::StaleRevision);
        }
        let final_pull: PullResponse = self
            .get_json(&format!("{root}/pulls/{}", permit.pull_number))
            .await?;
        if final_pull.number != permit.pull_number {
            return Err(GitHubError::InvalidResponse);
        }
        validate_pull_candidate(
            &final_pull,
            &permit.pinned_base_sha,
            &branch,
            &permit.trusted_head_sha,
            permit.operation_id,
            &self.policy,
        )?;
        let response = self
            .branch_write_client
            .put(format!("{root}/pulls/{}/merge", permit.pull_number))
            .json(&MergePullRequestRequest {
                sha: permit.trusted_head_sha.clone(),
            })
            .send()
            .await
            .map_err(|_| GitHubError::AmbiguousMerge)?;
        if response.status() != StatusCode::OK {
            return Err(GitHubError::AmbiguousMerge);
        }
        let merged: MergePullRequestResponse = read_bounded_json(response)
            .await
            .map_err(|_| GitHubError::AmbiguousMerge)?;
        if !merged.merged || !valid_sha(&merged.sha) {
            return Err(GitHubError::AmbiguousMerge);
        }
        let pinned_base_ancestry: CompareResponse = self
            .get_json(&format!(
                "{root}/compare/{}...{}",
                permit.pinned_base_sha, merged.sha
            ))
            .await
            .map_err(|_| GitHubError::AmbiguousMerge)?;
        if !matches!(pinned_base_ancestry.status.as_str(), "ahead" | "identical") {
            return Err(GitHubError::AmbiguousMerge);
        }

        // A PR's closing keyword may already have closed its Issue. An open Issue
        // after merge does not mean close is finished; callers must await that
        // separate post-merge condition before marking the task complete.
        let issue: IssueResponse = self
            .get_json(&format!("{root}/issues/{}", permit.issue_number))
            .await
            .map_err(|_| GitHubError::AmbiguousMerge)?;
        if issue.number != permit.issue_number {
            return Err(GitHubError::AmbiguousMerge);
        }
        let expected_issue = match issue.state.as_str() {
            "open" => IssueExpectation::Open,
            "closed" => IssueExpectation::Closed,
            _ => return Err(GitHubError::AmbiguousMerge),
        };
        let after = self
            .observe_task_inner(VerificationRequest {
                issue_number: permit.issue_number,
                pull_number: permit.pull_number,
                expected_base_sha: &permit.pinned_base_sha,
                expected_head_sha: &permit.trusted_head_sha,
                expected_head_ref: Some(&branch),
                expected_operation_id: Some(permit.operation_id),
                expected_issue,
                expected_pull: PullExpectation::Merged,
                require_successful_checks: true,
            })
            .await
            .map_err(|_| GitHubError::AmbiguousMerge)?;
        if after.merge_commit_sha.as_deref() != Some(merged.sha.as_str())
            || after.head_sha != before.head_sha
            || after.ci_status != CiStatus::Passed
            || !after.approvals_satisfied
        {
            return Err(GitHubError::AmbiguousMerge);
        }
        Ok(merged.sha)
    }

    async fn observe_issue_close_target(
        &self,
        permit: &CloseIssuePermit,
        branch: &str,
        expected_issue: IssueExpectation,
    ) -> Result<ObservedPullRequest, GitHubError> {
        let observed = self
            .observe_task_inner(VerificationRequest {
                issue_number: permit.issue_number,
                pull_number: permit.pull_number,
                expected_base_sha: &permit.pinned_base_sha,
                expected_head_sha: &permit.trusted_head_sha,
                expected_head_ref: Some(branch),
                expected_operation_id: Some(permit.operation_id),
                expected_issue,
                expected_pull: PullExpectation::Merged,
                require_successful_checks: true,
            })
            .await?;
        if observed.head_sha != permit.trusted_head_sha
            || observed.merge_commit_sha.as_deref() != Some(permit.merge_commit_sha.as_str())
            || !observed.base_contains_merge_commit
            || observed.ci_status != CiStatus::Passed
            || !observed.approvals_satisfied
        {
            return Err(GitHubError::StaleRevision);
        }
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let base_ancestry: CompareResponse = self
            .get_json(&format!(
                "{root}/compare/{}...{}",
                permit.pinned_base_sha, observed.base_sha
            ))
            .await?;
        if !matches!(base_ancestry.status.as_str(), "ahead" | "identical") {
            return Err(GitHubError::MergeNotOnBase);
        }
        Ok(observed)
    }

    /// Re-fetch Issue, PR, checks and reviews and compare them with the trusted policy
    /// and task's expected revision. Any missing, stale, incomplete or failed evidence
    /// returns an error. No DB field grants permission to bypass these checks.
    pub async fn verify_task(
        &self,
        issue_number: u64,
        pull_number: u64,
        expected_base_sha: &str,
        expected_head_sha: &str,
        expected_issue: IssueExpectation,
        expected_pull: PullExpectation,
    ) -> Result<VerifiedPullRequest, GitHubError> {
        let observed = self
            .observe_task_inner(VerificationRequest {
                issue_number,
                pull_number,
                expected_base_sha,
                expected_head_sha,
                expected_head_ref: None,
                expected_operation_id: None,
                expected_issue,
                expected_pull,
                require_successful_checks: true,
            })
            .await?;
        if observed.ci_status != CiStatus::Passed {
            return Err(GitHubError::ChecksNotSuccessful);
        }
        Ok(VerifiedPullRequest {
            issue_number: observed.issue_number,
            pull_number: observed.pull_number,
            issue_state: observed.issue_state,
            pull_state: observed.pull_state,
            base_branch: observed.base_branch,
            base_sha: observed.base_sha,
            head_sha: observed.head_sha,
            merge_commit_sha: observed.merge_commit_sha,
            base_contains_merge_commit: observed.base_contains_merge_commit,
            successful_checks: self
                .policy
                .required_checks
                .iter()
                .map(|check| check.name.clone())
                .collect(),
            approval_count: observed.approval_count,
            approvals_satisfied: observed.approvals_satisfied,
        })
    }

    /// Observe PR identity, formal review and CI state for the current head SHA.
    /// Unlike `verify_task`, this reports pending/failed checks for repair routing;
    /// it does not grant validation or merge permission.
    pub async fn observe_task(
        &self,
        issue_number: u64,
        pull_number: u64,
        expected_base_sha: &str,
        expected_head_sha: &str,
        expected_issue: IssueExpectation,
        expected_pull: PullExpectation,
    ) -> Result<ObservedPullRequest, GitHubError> {
        self.observe_task_inner(VerificationRequest {
            issue_number,
            pull_number,
            expected_base_sha,
            expected_head_sha,
            expected_head_ref: None,
            expected_operation_id: None,
            expected_issue,
            expected_pull,
            require_successful_checks: false,
        })
        .await
    }

    /// Reads the configured repository's effective rules for `develop`, resolves
    /// every referenced ruleset with parent inclusion, and records classic branch
    /// protection separately. It re-reads the effective rules list and rejects
    /// changes observed during the call. GitHub does not provide an atomic snapshot,
    /// so these observations can still race with later policy changes. The result
    /// is descriptive evidence only and cannot authorize or prove a merge is permitted.
    pub async fn observe_develop_branch_rules(
        &self,
    ) -> Result<DevelopBranchRulesObservation, GitHubError> {
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let effective: Vec<EffectiveBranchRuleResponse> = self
            .get_json(&format!("{root}/rules/branches/develop?per_page=100"))
            .await?;
        let projected = project_effective_rules(effective)?;
        let effective_rules = projected.observations.clone();

        let mut rulesets = Vec::with_capacity(projected.sources.len());
        for (id, expected_source) in &projected.sources {
            let detail: BranchRulesetResponse = self
                .get_json(&format!("{root}/rulesets/{id}?includes_parents=true"))
                .await?;
            if detail.id != *id
                || detail.source_type != expected_source.0
                || detail.source != expected_source.1
                || detail.target != "branch"
                || detail.enforcement != "active"
                || detail.rules.len() >= 100
            {
                return Err(GitHubError::IncompleteEvidence);
            }
            let effective_for_ruleset = projected
                .signatures
                .get(id)
                .ok_or(GitHubError::IncompleteEvidence)?;
            if detail
                .rules
                .iter()
                .any(|rule| !valid_github_metadata_value(&rule.rule_type))
                || !effective_rules_match_detail(effective_for_ruleset, &detail.rules)
            {
                return Err(GitHubError::IncompleteEvidence);
            }
            let rule_types = detail
                .rules
                .iter()
                .map(|rule| rule.rule_type.clone())
                .collect();
            let rules = detail
                .rules
                .iter()
                .map(|rule| BranchRuleObservation {
                    rule_type: rule.rule_type.clone(),
                    parameters: project_rule_parameters(&rule.rule_type, &rule.parameters),
                })
                .collect();
            let bypass_actors = match detail.bypass_actors {
                None | Some(None) => BypassActorsObservation::Unknown,
                Some(Some(actors)) if actors.len() >= 100 => {
                    return Err(GitHubError::IncompleteEvidence);
                }
                Some(Some(actors)) if actors.iter().any(|actor| !valid_bypass_actor(actor)) => {
                    return Err(GitHubError::InvalidResponse);
                }
                Some(Some(actors)) if actors.is_empty() => BypassActorsObservation::KnownEmpty,
                Some(Some(actors)) => BypassActorsObservation::KnownNonEmpty {
                    count: actors.len(),
                },
            };
            rulesets.push(BranchRulesetObservation {
                id: detail.id,
                source_type: detail.source_type,
                source: detail.source,
                target: detail.target,
                enforcement: detail.enforcement,
                rule_types,
                rules,
                bypass_actors,
            });
        }

        let effective_after: Vec<EffectiveBranchRuleResponse> = self
            .get_json(&format!("{root}/rules/branches/develop?per_page=100"))
            .await?;
        let effective_after = project_effective_rules(effective_after)?;
        if effective_after.observations != effective_rules
            || effective_after.sources != projected.sources
            || !same_effective_signatures(&effective_after.signatures, &projected.signatures)
        {
            return Err(GitHubError::IncompleteEvidence);
        }

        let classic_protection = self.observe_classic_branch_protection(&root).await;
        Ok(DevelopBranchRulesObservation {
            branch: self.policy.base_branch.clone(),
            effective_rules,
            rulesets,
            classic_protection,
        })
    }

    async fn observe_classic_branch_protection(
        &self,
        root: &str,
    ) -> ClassicBranchProtectionObservation {
        let response = match self
            .client
            .get(format!("{root}/branches/develop/protection"))
            .send()
            .await
        {
            Ok(response) => response,
            Err(_) => return ClassicBranchProtectionObservation::Unknown,
        };
        if response.status() == StatusCode::NOT_FOUND {
            return ClassicBranchProtectionObservation::NotFound;
        }
        if response.status() != StatusCode::OK {
            return ClassicBranchProtectionObservation::Unknown;
        }
        let value: serde_json::Value = match self.decode_response(response).await {
            Ok(value) => value,
            Err(_) => return ClassicBranchProtectionObservation::Unknown,
        };
        let Some(fields) = value.as_object() else {
            return ClassicBranchProtectionObservation::Unknown;
        };
        if fields.len() >= 100 {
            return ClassicBranchProtectionObservation::Unknown;
        }
        let observed_fields: Vec<&'static str> = [
            "required_status_checks",
            "enforce_admins",
            "required_pull_request_reviews",
            "restrictions",
            "required_linear_history",
            "allow_force_pushes",
            "allow_deletions",
            "required_conversation_resolution",
            "lock_branch",
            "allow_fork_syncing",
        ]
        .into_iter()
        .filter(|name| fields.contains_key(*name))
        .collect();
        if observed_fields.is_empty() {
            return ClassicBranchProtectionObservation::Unknown;
        }
        ClassicBranchProtectionObservation::Present {
            fields: observed_fields,
        }
    }

    /// Finds a single open PR bearing the marker derived from an operation UUID.
    ///
    /// The marker is only a lookup key for remote reconciliation. A caller-supplied
    /// operation UUID does not grant permission to create, replay, merge, or complete
    /// an operation; callers must retain their independent durable-operation gates.
    /// GitHub list results are not a transaction, so the repeated reads only reject
    /// changes observed during this call and cannot prevent a later race.
    pub async fn observe_pull_request_candidate(
        &self,
        issue_number: u64,
        operation_id: uuid::Uuid,
        expected_base_sha: &str,
        expected_branch: &str,
        expected_head_sha: &str,
    ) -> Result<u64, GitHubError> {
        self.observe_pull_request_candidate_inner(
            issue_number,
            operation_id,
            expected_base_sha,
            expected_branch,
            expected_head_sha,
            true,
        )
        .await
    }

    async fn observe_pull_request_candidate_inner(
        &self,
        issue_number: u64,
        operation_id: uuid::Uuid,
        expected_base_sha: &str,
        expected_branch: &str,
        expected_head_sha: &str,
        require_issue_link: bool,
    ) -> Result<u64, GitHubError> {
        if issue_number == 0
            || operation_id.is_nil()
            || !valid_sha(expected_base_sha)
            || !valid_sha(expected_head_sha)
            || !valid_branch(expected_branch)
            || expected_branch.len() > MAX_BRANCH_REF_BYTES
            || !expected_branch.starts_with(&self.policy.head_ref_prefix)
        {
            return Err(GitHubError::InvalidTaskReference);
        }

        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let base_before = self.fetch_base_sha(&root).await?;
        if !base_before.eq_ignore_ascii_case(expected_base_sha) {
            return Err(GitHubError::StaleRevision);
        }
        let issue_before = self
            .fetch_issue(&root, issue_number, IssueExpectation::Open)
            .await?;
        let owner = self
            .policy
            .head_repository
            .split('/')
            .next()
            .ok_or(GitHubError::InvalidPolicy)?;
        let marker = format!("<!-- mipsorcu-operation:{} -->", operation_id);
        let pulls = self
            .fetch_pull_candidates(&root, owner, expected_branch)
            .await?;
        if pulls.len() >= 100 {
            return Err(GitHubError::IncompleteEvidence);
        }
        let marked = pulls
            .iter()
            .filter(|pull| {
                pull.body
                    .as_deref()
                    .is_some_and(|body| body.contains(&marker))
            })
            .collect::<Vec<_>>();
        if marked.len() != 1 {
            return Err(if marked.is_empty() {
                GitHubError::PullCandidateNotFound
            } else {
                GitHubError::AmbiguousPullCandidate
            });
        }
        let candidate = marked.first().ok_or(GitHubError::PullCandidateNotFound)?;
        if candidate.number == 0
            || !has_unique_operation_marker(candidate.body.as_deref(), operation_id)
        {
            return Err(GitHubError::InvalidResponse);
        }
        let first: PullResponse = self
            .get_json(&format!("{root}/pulls/{}", candidate.number))
            .await?;
        if first.number != candidate.number || first.body != candidate.body {
            return Err(GitHubError::InvalidResponse);
        }
        validate_pull_candidate(
            &first,
            expected_base_sha,
            expected_branch,
            expected_head_sha,
            operation_id,
            &self.policy,
        )?;
        if require_issue_link
            && !self
                .pull_closes_only_issue(first.number, issue_number)
                .await?
        {
            return Err(GitHubError::IssuePullMismatch);
        }
        let final_pulls = self
            .fetch_pull_candidates(&root, owner, expected_branch)
            .await?;
        if final_pulls.len() >= 100 {
            return Err(GitHubError::IncompleteEvidence);
        }
        let final_marked = final_pulls
            .iter()
            .filter(|pull| {
                pull.body
                    .as_deref()
                    .is_some_and(|body| body.contains(&marker))
            })
            .collect::<Vec<_>>();
        if final_marked.len() != 1 {
            return Err(GitHubError::StaleRevision);
        }
        let final_candidate = final_marked.first().ok_or(GitHubError::StaleRevision)?;
        if final_candidate.number != candidate.number
            || final_candidate.body != candidate.body
            || !has_unique_operation_marker(final_candidate.body.as_deref(), operation_id)
        {
            return Err(GitHubError::StaleRevision);
        }
        let latest: PullResponse = self
            .get_json(&format!("{root}/pulls/{}", final_candidate.number))
            .await?;
        validate_pull_candidate(
            &latest,
            expected_base_sha,
            expected_branch,
            expected_head_sha,
            operation_id,
            &self.policy,
        )?;
        if latest.number != final_candidate.number
            || latest.body != final_candidate.body
            || latest != first
        {
            return Err(GitHubError::StaleRevision);
        }
        if require_issue_link
            && !self
                .pull_closes_only_issue(latest.number, issue_number)
                .await?
        {
            return Err(GitHubError::StaleRevision);
        }
        let issue_after = self
            .fetch_issue(&root, issue_number, IssueExpectation::Open)
            .await?;
        let base_after = self.fetch_base_sha(&root).await?;
        if issue_before.number != issue_after.number
            || issue_before.state != issue_after.state
            || !base_after.eq_ignore_ascii_case(expected_base_sha)
        {
            return Err(GitHubError::StaleRevision);
        }
        Ok(first.number)
    }

    async fn fetch_pull_candidates(
        &self,
        root: &str,
        owner: &str,
        branch: &str,
    ) -> Result<Vec<PullCandidateListEntry>, GitHubError> {
        let mut url = reqwest::Url::parse(&format!("{root}/pulls"))
            .map_err(|_| GitHubError::InvalidConfiguration)?;
        url.query_pairs_mut()
            .append_pair("state", "all")
            .append_pair("head", &format!("{owner}:{branch}"))
            .append_pair("base", &self.policy.base_branch)
            .append_pair("per_page", "100");
        self.get_json(url.as_str()).await
    }

    /// Read the Actions jobs and steps attached to the failed required checks for
    /// this unchanged PR revision. Names are untrusted input and must not be
    /// forwarded until confidentiality and prompt-injection controls are applied;
    /// quoting alone is not a defense. This does not fetch logs or grant permission.
    pub async fn read_failed_actions_evidence(
        &self,
        issue_number: u64,
        pull_number: u64,
        expected_base_sha: &str,
        expected_head_sha: &str,
        expected_issue: IssueExpectation,
    ) -> Result<FailedActionsEvidence, GitHubError> {
        let before = self
            .observe_task(
                issue_number,
                pull_number,
                expected_base_sha,
                expected_head_sha,
                expected_issue,
                PullExpectation::Open,
            )
            .await?;
        if before.ci_status != CiStatus::Failed {
            return Err(GitHubError::ChecksNotSuccessful);
        }
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let initial = self
            .fetch_required_ci_evidence(&root, expected_head_sha, false)
            .await?;
        let failed = initial
            .check_runs
            .iter()
            .filter(|check| check.ci_status == CiStatus::Failed)
            .collect::<Vec<_>>();
        if failed.is_empty() {
            return Err(GitHubError::IncompleteEvidence);
        }
        let mut checks = Vec::with_capacity(failed.len());
        let mut job_ids = BTreeSet::new();
        for check in failed {
            let check_id = check.id.ok_or(GitHubError::IncompleteEvidence)?;
            let suite_id = check
                .check_suite_id
                .ok_or(GitHubError::IncompleteEvidence)?;
            let run = self
                .fetch_actions_run(
                    &root,
                    suite_id,
                    pull_number,
                    expected_base_sha,
                    expected_head_sha,
                )
                .await?;
            let jobs = self
                .fetch_actions_jobs(&root, &run, check_id, expected_head_sha)
                .await?;
            if jobs.iter().any(|job| !job_ids.insert(job.id)) {
                return Err(GitHubError::IncompleteEvidence);
            }
            if self
                .fetch_actions_run(
                    &root,
                    suite_id,
                    pull_number,
                    expected_base_sha,
                    expected_head_sha,
                )
                .await?
                != run
            {
                return Err(GitHubError::StaleRevision);
            }
            checks.push(FailedCheckActions {
                check_name: check.name.clone(),
                check_run_id: check_id,
                check_suite_id: suite_id,
                run_id: run.id,
                run_attempt: run.run_attempt,
                jobs,
            });
        }
        let final_ci = self
            .fetch_required_ci_evidence(&root, expected_head_sha, false)
            .await?;
        let after = self
            .observe_task(
                issue_number,
                pull_number,
                expected_base_sha,
                expected_head_sha,
                expected_issue,
                PullExpectation::Open,
            )
            .await?;
        if initial != final_ci || before != after || after.ci_status != CiStatus::Failed {
            return Err(GitHubError::StaleRevision);
        }
        Ok(FailedActionsEvidence {
            repository: self.policy.repository.clone(),
            issue_number,
            pull_number,
            base_sha: expected_base_sha.to_owned(),
            head_sha: expected_head_sha.to_owned(),
            expected_issue,
            checks,
        })
    }

    /// Download one failed job's untrusted log into bounded memory. The trusted
    /// destination must come from operator policy, never from a task or the database.
    /// The returned bytes must not be logged, persisted, or sent to an agent without
    /// independent confidentiality and prompt-injection controls.
    pub async fn read_failed_job_log(
        &self,
        evidence: &FailedActionsEvidence,
        job_id: u64,
        destination: &TrustedLogDestination,
    ) -> Result<SensitiveJobLog, GitHubError> {
        if evidence.repository != self.policy.repository
            || job_id == 0
            || evidence
                .checks
                .iter()
                .flat_map(|check| &check.jobs)
                .filter(|job| job.id == job_id)
                .count()
                != 1
        {
            return Err(GitHubError::InvalidTaskReference);
        }
        let before = self.refresh_failed_actions(evidence).await?;
        if &before != evidence {
            return Err(GitHubError::StaleRevision);
        }
        let log = self.download_failed_job_log(job_id, destination).await?;
        if self.refresh_failed_actions(evidence).await? != before {
            return Err(GitHubError::StaleRevision);
        }
        Ok(log)
    }

    /// Collect diagnostic hints for matching failed jobs. Log contents and
    /// names are untrusted and never part of the returned prompt input.
    pub(crate) async fn diagnose_failed_actions(
        &self,
        evidence: FailedActionsEvidence,
        destination: Option<&TrustedLogDestination>,
    ) -> Result<ActionsFailureSummary, GitHubError> {
        if evidence.repository != self.policy.repository {
            return Err(GitHubError::RepositoryMismatch);
        }
        let mut summary = String::new();
        for check in &evidence.checks {
            for job in &check.jobs {
                write!(
                    summary,
                    "\n- Check run {}, workflow run {}, attempt {}, job {}",
                    check.check_run_id, check.run_id, check.run_attempt, job.id
                )
                .map_err(|_| GitHubError::InvalidResponse)?;
                if let Some(step) = job
                    .steps
                    .iter()
                    .find(|step| step.conclusion.as_deref() == Some("failure"))
                {
                    write!(summary, ", first failed step {}", step.number)
                        .map_err(|_| GitHubError::InvalidResponse)?;
                }
                if let Some(destination) = destination {
                    let log = self.download_failed_job_log(job.id, destination).await?;
                    summary.push_str(log.cargo_failure_hint());
                }
            }
        }
        if destination.is_some() && self.refresh_failed_actions(&evidence).await? != evidence {
            return Err(GitHubError::StaleRevision);
        }
        Ok(ActionsFailureSummary {
            pull_number: evidence.pull_number,
            head_sha: evidence.head_sha,
            prompt: summary,
        })
    }

    async fn download_failed_job_log(
        &self,
        job_id: u64,
        destination: &TrustedLogDestination,
    ) -> Result<SensitiveJobLog, GitHubError> {
        let endpoint = format!(
            "{}/repos/{}/actions/jobs/{job_id}/logs",
            self.api_root, self.policy.repository
        );
        let redirect = self
            .logs_api_client
            .get(endpoint)
            .send()
            .await
            .map_err(|_| GitHubError::Unavailable)?;
        if redirect.status() != StatusCode::FOUND {
            return Err(GitHubError::Unavailable);
        }
        let mut locations = redirect.headers().get_all(header::LOCATION).iter();
        let location = locations
            .next()
            .ok_or(GitHubError::InvalidResponse)?
            .to_str()
            .map_err(|_| GitHubError::InvalidResponse)?;
        if locations.next().is_some()
            || location.len() > 8192
            || location
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
            || location
                .split_once("://")
                .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default())
                .is_some_and(|authority| authority.contains('@'))
        {
            return Err(GitHubError::InvalidResponse);
        }
        let url = reqwest::Url::parse(location).map_err(|_| GitHubError::InvalidResponse)?;
        destination.validate_url(&url)?;
        let client = destination.client()?;
        let response = client
            .get(url)
            .send()
            .await
            .map_err(|_| GitHubError::Unavailable)?;
        read_bounded_job_log(response).await.map(SensitiveJobLog)
    }

    async fn refresh_failed_actions(
        &self,
        evidence: &FailedActionsEvidence,
    ) -> Result<FailedActionsEvidence, GitHubError> {
        self.read_failed_actions_evidence(
            evidence.issue_number,
            evidence.pull_number,
            &evidence.base_sha,
            &evidence.head_sha,
            evidence.expected_issue,
        )
        .await
    }

    async fn fetch_actions_run(
        &self,
        root: &str,
        check_suite_id: u64,
        pull_number: u64,
        base_sha: &str,
        head_sha: &str,
    ) -> Result<WorkflowRun, GitHubError> {
        let runs: WorkflowRunsResponse = self
            .get_json(&format!(
                "{root}/actions/runs?check_suite_id={check_suite_id}&head_sha={head_sha}&per_page=100"
            ))
            .await?;
        if u64::try_from(runs.workflow_runs.len()).ok() != Some(runs.total_count)
            || runs.workflow_runs.len() != 1
        {
            return Err(GitHubError::IncompleteEvidence);
        }
        let run = runs
            .workflow_runs
            .into_iter()
            .next()
            .ok_or(GitHubError::IncompleteEvidence)?;
        if run.id == 0
            || run.run_attempt == 0
            || run.check_suite_id != check_suite_id
            || !matches!(run.event.as_str(), "pull_request" | "pull_request_target")
            || !run.head_sha.eq_ignore_ascii_case(head_sha)
            || run.repository.full_name != self.policy.repository
            || run.pull_requests.len() != 1
        {
            return Err(GitHubError::RepositoryMismatch);
        }
        let pull = &run.pull_requests[0];
        let repository_url = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let head_repository_url =
            format!("{}/repos/{}", self.api_root, self.policy.head_repository);
        if pull.number != pull_number
            || !pull.head.sha.eq_ignore_ascii_case(head_sha)
            || pull.base.ref_name != self.policy.base_branch
            || !pull.base.sha.eq_ignore_ascii_case(base_sha)
            || pull.base.repo.name
                != self
                    .policy
                    .repository
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
            || pull.base.repo.id == 0
            || pull.base.repo.url != repository_url
            || pull.head.repo.name
                != self
                    .policy
                    .head_repository
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
            || pull.head.repo.id == 0
            || pull.head.repo.url != head_repository_url
        {
            return Err(GitHubError::StaleRevision);
        }
        Ok(run)
    }

    async fn fetch_actions_jobs(
        &self,
        root: &str,
        run: &WorkflowRun,
        check_run_id: u64,
        head_sha: &str,
    ) -> Result<Vec<FailedActionJob>, GitHubError> {
        let jobs_url = format!(
            "{root}/actions/runs/{}/attempts/{}/jobs?per_page=100",
            run.id, run.run_attempt
        );
        let check_run_url = format!("{root}/check-runs/{check_run_id}");
        let jobs: WorkflowJobsResponse = self.get_json(&jobs_url).await?;
        let job = select_failed_action_job(jobs, &check_run_url, run, head_sha)?;
        let result = vec![FailedActionJob {
            id: job.id,
            name: job.name.clone(),
            conclusion: job.conclusion.clone(),
            steps: job
                .steps
                .iter()
                .map(|step| FailedActionStep {
                    number: step.number,
                    name: step.name.clone(),
                    status: step.status.clone(),
                    conclusion: step.conclusion.clone(),
                })
                .collect(),
        }];
        let latest_jobs: WorkflowJobsResponse = self.get_json(&jobs_url).await?;
        if select_failed_action_job(latest_jobs, &check_run_url, run, head_sha)? != job {
            return Err(GitHubError::StaleRevision);
        }
        Ok(result)
    }

    async fn observe_task_inner(
        &self,
        request: VerificationRequest<'_>,
    ) -> Result<ObservedPullRequest, GitHubError> {
        let VerificationRequest {
            issue_number,
            pull_number,
            expected_base_sha,
            expected_head_sha,
            expected_head_ref,
            expected_operation_id,
            expected_issue,
            expected_pull,
            require_successful_checks,
        } = request;
        if issue_number == 0
            || pull_number == 0
            || !valid_sha(expected_base_sha)
            || !valid_sha(expected_head_sha)
        {
            return Err(GitHubError::InvalidTaskReference);
        }
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let current_base_sha = self.fetch_base_sha(&root).await?;
        if expected_pull == PullExpectation::Open
            && !current_base_sha.eq_ignore_ascii_case(expected_base_sha)
        {
            return Err(GitHubError::StaleRevision);
        }
        let issue = self
            .fetch_issue(&root, issue_number, expected_issue)
            .await?;

        let pull: PullResponse = self
            .get_json(&format!("{root}/pulls/{pull_number}"))
            .await?;
        if pull.number != pull_number
            || pull.base.repo.full_name != self.policy.repository
            || pull.head.repo.full_name != self.policy.head_repository
            || !pull.head.ref_name.starts_with(&self.policy.head_ref_prefix)
            || !pull
                .user
                .login
                .eq_ignore_ascii_case(&self.policy.pull_author)
        {
            return Err(GitHubError::RepositoryMismatch);
        }
        if pull.base.ref_name != self.policy.base_branch
            || !valid_sha(&pull.base.sha)
            || !pull.head.sha.eq_ignore_ascii_case(expected_head_sha)
            || expected_head_ref.is_some_and(|expected| pull.head.ref_name != expected)
            || expected_operation_id.is_some_and(|operation_id| {
                !has_unique_operation_marker(pull.body.as_deref(), operation_id)
            })
            || (expected_pull == PullExpectation::Open
                && !pull.base.sha.eq_ignore_ascii_case(expected_base_sha))
        {
            return Err(GitHubError::StaleRevision);
        }
        match expected_pull {
            PullExpectation::Open if pull.state != "open" || pull.merged => {
                return Err(GitHubError::PullStateMismatch);
            }
            PullExpectation::Merged if pull.state != "closed" || !pull.merged => {
                return Err(GitHubError::PullStateMismatch);
            }
            _ => {}
        }

        if !self
            .pull_closes_only_issue(pull_number, issue_number)
            .await?
        {
            return Err(GitHubError::IssuePullMismatch);
        }
        let merge_commit_sha = if expected_pull == PullExpectation::Merged {
            let merge_sha = pull
                .merge_commit_sha
                .as_deref()
                .filter(|sha| valid_sha(sha))
                .ok_or(GitHubError::InvalidResponse)?;
            let comparison: CompareResponse = self
                .get_json(&format!("{root}/compare/{merge_sha}...{current_base_sha}"))
                .await?;
            if !matches!(comparison.status.as_str(), "ahead" | "identical") {
                return Err(GitHubError::MergeNotOnBase);
            }
            Some(merge_sha.to_owned())
        } else {
            None
        };

        let initial_ci_evidence = self
            .fetch_required_ci_evidence(&root, &pull.head.sha, require_successful_checks)
            .await?;
        if require_successful_checks && initial_ci_evidence.status != CiStatus::Passed {
            return Err(GitHubError::ChecksNotSuccessful);
        }

        let reviews: Vec<ReviewResponse> = self
            .get_json(&format!("{root}/pulls/{pull_number}/reviews?per_page=100"))
            .await?;
        if reviews.len() >= 100 {
            return Err(GitHubError::IncompleteEvidence);
        }
        if pull.user.id == 0 {
            return Err(GitHubError::InvalidResponse);
        }
        let initial_reviews = latest_review_decisions(&reviews)?;
        let approval_count = initial_reviews
            .values()
            .filter(|review| {
                review.state == "APPROVED"
                    && review.commit_id.eq_ignore_ascii_case(&pull.head.sha)
                    && review.user_id != pull.user.id
            })
            .count();
        let approvals_satisfied = approval_count >= self.policy.minimum_approvals
            && !initial_reviews
                .values()
                .any(|review| review.state == "CHANGES_REQUESTED");

        let latest_pull: PullResponse = self
            .get_json(&format!("{root}/pulls/{pull_number}"))
            .await?;
        if latest_pull.number != pull.number
            || latest_pull.base.ref_name != self.policy.base_branch
            || latest_pull.base.sha != pull.base.sha
            || latest_pull.head.sha != pull.head.sha
            || latest_pull.state != pull.state
            || latest_pull.merged != pull.merged
            || latest_pull.base.repo.full_name != self.policy.repository
            || latest_pull.head.repo.full_name != pull.head.repo.full_name
            || latest_pull.head.ref_name != pull.head.ref_name
            || !latest_pull
                .user
                .login
                .eq_ignore_ascii_case(&pull.user.login)
            || latest_pull.user.id != pull.user.id
            || (expected_pull == PullExpectation::Merged
                && latest_pull.merge_commit_sha != pull.merge_commit_sha)
            || latest_pull.head.repo.full_name != self.policy.head_repository
            || !latest_pull
                .user
                .login
                .eq_ignore_ascii_case(&self.policy.pull_author)
            || (expected_operation_id.is_some() && latest_pull.body != pull.body)
        {
            return Err(GitHubError::StaleRevision);
        }
        let latest_issue = self
            .fetch_issue(&root, issue_number, expected_issue)
            .await?;
        if latest_issue.state != issue.state {
            return Err(GitHubError::IssueStateMismatch);
        }
        let latest_base_sha = self.fetch_base_sha(&root).await?;
        if latest_base_sha != current_base_sha {
            return Err(GitHubError::StaleRevision);
        }
        if expected_pull == PullExpectation::Merged {
            let merge_sha = merge_commit_sha
                .as_deref()
                .ok_or(GitHubError::InvalidResponse)?;
            let comparison: CompareResponse = self
                .get_json(&format!("{root}/compare/{merge_sha}...{latest_base_sha}"))
                .await?;
            if !matches!(comparison.status.as_str(), "ahead" | "identical") {
                return Err(GitHubError::MergeNotOnBase);
            }
        }
        let final_ci_evidence = self
            .fetch_required_ci_evidence(&root, &pull.head.sha, require_successful_checks)
            .await?;
        if final_ci_evidence != initial_ci_evidence {
            return Err(GitHubError::StaleRevision);
        }
        let final_reviews: Vec<ReviewResponse> = self
            .get_json(&format!("{root}/pulls/{pull_number}/reviews?per_page=100"))
            .await?;
        if final_reviews.len() >= 100 {
            return Err(GitHubError::IncompleteEvidence);
        }
        if latest_review_decisions(&final_reviews)? != initial_reviews {
            return Err(GitHubError::StaleRevision);
        }
        if !self
            .pull_closes_only_issue(pull_number, issue_number)
            .await?
        {
            return Err(GitHubError::StaleRevision);
        }

        Ok(ObservedPullRequest {
            issue_number,
            pull_number,
            issue_state: issue.state,
            pull_state: if pull.merged {
                PullStatus::Merged
            } else {
                PullStatus::Open
            },
            base_branch: pull.base.ref_name,
            base_sha: pull.base.sha,
            head_sha: pull.head.sha,
            merge_commit_sha,
            base_contains_merge_commit: expected_pull == PullExpectation::Merged,
            ci_status: initial_ci_evidence.status,
            approval_count,
            approvals_satisfied,
        })
    }

    async fn fetch_required_ci_evidence(
        &self,
        root: &str,
        head_sha: &str,
        require_successful_checks: bool,
    ) -> Result<RequiredCiEvidence, GitHubError> {
        let checks: CheckRunsResponse = self
            .get_json(&format!(
                "{root}/commits/{head_sha}/check-runs?per_page=100"
            ))
            .await?;
        if u64::try_from(checks.check_runs.len()).ok() != Some(checks.total_count) {
            return Err(GitHubError::IncompleteEvidence);
        }
        let mut check_runs = Vec::with_capacity(self.policy.required_checks.len());
        for required in &self.policy.required_checks {
            let named = checks
                .check_runs
                .iter()
                .filter(|check| check.name == required.name)
                .collect::<Vec<_>>();
            if named.iter().any(|check| check.app.id != required.app_id) {
                return Err(GitHubError::AmbiguousCheck);
            }
            let latest = named.into_iter().max_by_key(|check| check.id);
            let check_run_status = latest
                .map(|run| classify_check_run(&run.status, run.conclusion.as_deref()))
                .unwrap_or(CiStatus::Unknown);
            check_runs.push(RequiredCheckRunEvidence {
                name: required.name.clone(),
                app_id: latest.map(|run| run.app.id),
                id: latest.map(|run| run.id),
                check_suite_id: latest
                    .and_then(|run| run.check_suite.as_ref().map(|suite| suite.id)),
                status: latest.map_or_else(|| "missing".to_owned(), |run| run.status.clone()),
                conclusion: latest.and_then(|run| run.conclusion.clone()),
                ci_status: check_run_status,
            });
        }
        if require_successful_checks
            && check_runs
                .iter()
                .any(|check| check.ci_status != CiStatus::Passed)
        {
            return Err(GitHubError::ChecksNotSuccessful);
        }

        let statuses: CombinedStatusResponse = self
            .get_json(&format!("{root}/commits/{head_sha}/status?per_page=100"))
            .await?;
        if !valid_sha(&statuses.sha) || !statuses.sha.eq_ignore_ascii_case(head_sha) {
            return Err(GitHubError::InvalidResponse);
        }
        if u64::try_from(statuses.statuses.len()).ok() != Some(statuses.total_count) {
            return Err(GitHubError::IncompleteEvidence);
        }
        let mut commit_statuses = Vec::with_capacity(self.policy.required_checks.len());
        let mut required_statuses = Vec::with_capacity(self.policy.required_checks.len());
        for required in &self.policy.required_checks {
            let matching = statuses
                .statuses
                .iter()
                .filter(|status| status.context.eq_ignore_ascii_case(&required.name))
                .collect::<Vec<_>>();
            if matching.len() > 1 {
                return Err(GitHubError::AmbiguousCheck);
            }
            let state = matching.first().map(|status| status.state.as_str());
            let legacy_status = state.map(classify_commit_status);
            let run_status = check_runs
                .iter()
                .find(|check| check.name == required.name)
                .map_or(CiStatus::Unknown, |check| check.ci_status);
            required_statuses.push(combine_ci_status(run_status, legacy_status));
            commit_statuses.push(RequiredCommitStatusEvidence {
                name: required.name.clone(),
                state: state.map(str::to_owned),
            });
        }

        let status = aggregate_ci_status(&required_statuses);
        if require_successful_checks && status != CiStatus::Passed {
            return Err(GitHubError::ChecksNotSuccessful);
        }
        Ok(RequiredCiEvidence {
            check_runs,
            commit_statuses,
            status,
        })
    }

    /// Read the current open Issue text for a task pinned to the trusted base SHA.
    /// The text is untrusted and may contain secrets or prompt injection. Callers must
    /// not log or persist it, or forward it before applying their own security controls.
    pub async fn read_open_issue(
        &self,
        issue_number: u64,
        expected_base_sha: &str,
    ) -> Result<IssueInput, GitHubError> {
        if issue_number == 0 || !valid_sha(expected_base_sha) {
            return Err(GitHubError::InvalidTaskReference);
        }
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let base_sha = self.fetch_base_sha(&root).await?;
        if !base_sha.eq_ignore_ascii_case(expected_base_sha) {
            return Err(GitHubError::StaleRevision);
        }
        let url = format!("{root}/issues/{issue_number}");
        let first: IssueInputResponse = self.get_json(&url).await?;
        first.validate(issue_number)?;
        let latest: IssueInputResponse = self.get_json(&url).await?;
        latest.validate(issue_number)?;
        if first != latest
            || !self
                .fetch_base_sha(&root)
                .await?
                .eq_ignore_ascii_case(&base_sha)
        {
            return Err(GitHubError::StaleRevision);
        }
        Ok(IssueInput {
            id: first.id,
            issue_number,
            base_sha,
            title: first.title,
            body: first.body,
        })
    }

    /// Verify an Issue before a PR exists, capturing or rechecking the trusted base head.
    pub async fn verify_issue(
        &self,
        issue_number: u64,
        expected_issue: IssueExpectation,
        expected_base_sha: Option<&str>,
    ) -> Result<VerifiedIssue, GitHubError> {
        if issue_number == 0 || expected_base_sha.is_some_and(|sha| !valid_sha(sha)) {
            return Err(GitHubError::InvalidTaskReference);
        }
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let issue = self
            .fetch_issue(&root, issue_number, expected_issue)
            .await?;
        let base_sha = self.fetch_base_sha(&root).await?;
        if expected_base_sha.is_some_and(|sha| !base_sha.eq_ignore_ascii_case(sha)) {
            return Err(GitHubError::StaleRevision);
        }
        if self.fetch_base_sha(&root).await? != base_sha {
            return Err(GitHubError::StaleRevision);
        }
        let latest_issue = self
            .fetch_issue(&root, issue_number, expected_issue)
            .await?;
        if latest_issue.state != issue.state {
            return Err(GitHubError::IssueStateMismatch);
        }
        Ok(VerifiedIssue {
            issue_number,
            issue_state: issue.state,
            base_branch: self.policy.base_branch.clone(),
            base_sha,
        })
    }

    /// Re-read an Issue and the configured base to verify its complete assignee
    /// identity against IDs supplied by trusted operator configuration. The IDs
    /// are match criteria only; this observation does not authorize a task action.
    /// Missing, null, oversized, paginated, duplicated, or unexpected assignees
    /// fail closed. The ordinary `verify_issue` method remains unchanged for
    /// callers that do not require assignee evidence.
    pub async fn verify_issue_assignees(
        &self,
        issue_number: u64,
        expected_issue: IssueExpectation,
        expected_base_sha: Option<&str>,
        expected_assignee_ids: &[GitHubUserId],
    ) -> Result<VerifiedIssueAssignees, GitHubError> {
        if issue_number == 0
            || expected_base_sha.is_some_and(|sha| !valid_sha(sha))
            || expected_assignee_ids.is_empty()
            || expected_assignee_ids.len() >= MAX_ISSUE_ASSIGNEES
        {
            return Err(GitHubError::InvalidTaskReference);
        }
        let expected = normalize_assignee_ids(expected_assignee_ids.to_vec())?;
        let root = format!("{}/repos/{}", self.api_root, self.policy.repository);
        let first_assignees = self
            .fetch_issue_assignee_ids(&root, issue_number, expected_issue)
            .await?;
        if first_assignees != expected {
            return Err(GitHubError::IssueAssigneeMismatch);
        }
        let base_sha = self.fetch_base_sha(&root).await?;
        if expected_base_sha.is_some_and(|sha| !base_sha.eq_ignore_ascii_case(sha)) {
            return Err(GitHubError::StaleRevision);
        }
        if self.fetch_base_sha(&root).await? != base_sha {
            return Err(GitHubError::StaleRevision);
        }
        let latest_assignees = self
            .fetch_issue_assignee_ids(&root, issue_number, expected_issue)
            .await?;
        if first_assignees != latest_assignees {
            return Err(GitHubError::StaleRevision);
        }
        if latest_assignees != expected {
            return Err(GitHubError::IssueAssigneeMismatch);
        }
        Ok(VerifiedIssueAssignees {
            repository: self.policy.repository.clone(),
            issue_number,
            issue_state: expected_issue,
            assignee_ids: latest_assignees,
            base_branch: self.policy.base_branch.clone(),
            base_sha,
        })
    }

    async fn fetch_issue_assignee_ids(
        &self,
        root: &str,
        issue_number: u64,
        expected: IssueExpectation,
    ) -> Result<Vec<GitHubUserId>, GitHubError> {
        let issue: IssueAssigneesResponse = self
            .get_json(&format!("{root}/issues/{issue_number}"))
            .await?;
        project_issue_assignee_ids(issue, issue_number, expected)
    }

    async fn fetch_base_sha(&self, root: &str) -> Result<String, GitHubError> {
        let commit: CommitResponse = self
            .get_json(&format!("{root}/commits/{}", self.policy.base_branch))
            .await?;
        if !valid_sha(&commit.sha) {
            return Err(GitHubError::InvalidResponse);
        }
        Ok(commit.sha)
    }

    async fn fetch_issue(
        &self,
        root: &str,
        issue_number: u64,
        expected: IssueExpectation,
    ) -> Result<IssueResponse, GitHubError> {
        let issue: IssueResponse = self
            .get_json(&format!("{root}/issues/{issue_number}"))
            .await?;
        if issue.number != issue_number
            || issue.state != expected.as_api_state()
            || issue.pull_request
        {
            return Err(GitHubError::IssueStateMismatch);
        }
        Ok(issue)
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T, GitHubError> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| GitHubError::Unavailable)?;
        self.decode_response(response).await
    }

    async fn decode_response<T: for<'de> Deserialize<'de>>(
        &self,
        response: Response,
    ) -> Result<T, GitHubError> {
        if response.status() != StatusCode::OK {
            return Err(GitHubError::Unavailable);
        }
        if response
            .headers()
            .get_all(header::LINK)
            .iter()
            .next()
            .is_some()
        {
            return Err(GitHubError::IncompleteEvidence);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(GitHubError::ResponseTooLarge);
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| GitHubError::Unavailable)?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(GitHubError::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).map_err(|_| GitHubError::InvalidResponse)
    }

    async fn pull_closes_only_issue(
        &self,
        pull_number: u64,
        issue_number: u64,
    ) -> Result<bool, GitHubError> {
        let mut repository = self.policy.repository.split('/');
        let owner = repository.next().ok_or(GitHubError::InvalidPolicy)?;
        let name = repository.next().ok_or(GitHubError::InvalidPolicy)?;
        let pull_number =
            i32::try_from(pull_number).map_err(|_| GitHubError::InvalidTaskReference)?;
        let response = self.client.post(format!("{}/graphql", self.api_root))
            .json(&serde_json::json!({
                "query": "query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name){nameWithOwner pullRequest(number:$number){number closingIssuesReferences(first:100){nodes{number repository{nameWithOwner}} pageInfo{hasNextPage}}}}}",
                "variables": {"owner": owner, "name": name, "number": pull_number}
            }))
            .send().await.map_err(|_| GitHubError::Unavailable)?;
        let result: GraphqlResponse = self.decode_response(response).await?;
        if result
            .errors
            .as_ref()
            .is_some_and(|errors| !errors.is_empty())
        {
            return Err(GitHubError::InvalidResponse);
        }
        let pull = result
            .data
            .and_then(|data| data.repository)
            .filter(|repo| repo.name_with_owner == self.policy.repository)
            .and_then(|repo| repo.pull_request)
            .filter(|pull| pull.number == pull_number)
            .ok_or(GitHubError::InvalidResponse)?;
        let connection = pull.closing_issues_references;
        if connection.page_info.has_next_page || connection.nodes.len() >= 100 {
            return Err(GitHubError::IncompleteEvidence);
        }
        Ok(matches!(connection.nodes.as_slice(), [issue]
            if issue.number == issue_number && issue.repository.name_with_owner == self.policy.repository))
    }

    async fn read_issue_link_node_ids(
        &self,
        permit: &IssueLinkPermit,
        branch: &str,
        marker: &str,
    ) -> Result<IssueLinkNodeIds, GitHubError> {
        let mut repository = self.policy.repository.split('/');
        let owner = repository.next().ok_or(GitHubError::InvalidPolicy)?;
        let name = repository.next().ok_or(GitHubError::InvalidPolicy)?;
        let issue_number =
            i32::try_from(permit.issue_number).map_err(|_| GitHubError::InvalidTaskReference)?;
        let pull_number =
            i32::try_from(permit.pull_number).map_err(|_| GitHubError::InvalidTaskReference)?;
        let response = self
            .client
            .post(format!("{}/graphql", self.api_root))
            .json(&serde_json::json!({
                "query": "query($owner:String!,$name:String!,$issue:Int!,$pull:Int!){repository(owner:$owner,name:$name){nameWithOwner issue(number:$issue){id number state} pullRequest(number:$pull){id number state body headRepository{nameWithOwner} baseRepository{nameWithOwner} headRefName headRefOid baseRefName baseRefOid author{login}}}}",
                "variables": {"owner": owner, "name": name, "issue": issue_number, "pull": pull_number}
            }))
            .send()
            .await
            .map_err(|_| GitHubError::Unavailable)?;
        let result: IssueLinkQueryResponse = self.decode_response(response).await?;
        if result
            .errors
            .as_ref()
            .is_some_and(|errors| !errors.is_empty())
        {
            return Err(GitHubError::InvalidResponse);
        }
        let repository = result
            .data
            .and_then(|data| data.repository)
            .filter(|repository| repository.name_with_owner == self.policy.repository)
            .ok_or(GitHubError::RepositoryMismatch)?;
        let issue = repository.issue.ok_or(GitHubError::IssueStateMismatch)?;
        let pull = repository
            .pull_request
            .ok_or(GitHubError::PullCandidateNotFound)?;
        if pull
            .head_repository
            .as_ref()
            .is_none_or(|repository| repository.name_with_owner != self.policy.head_repository)
            || pull
                .base_repository
                .as_ref()
                .is_none_or(|repository| repository.name_with_owner != self.policy.repository)
        {
            return Err(GitHubError::RepositoryMismatch);
        }
        if issue.number != permit.issue_number
            || issue.state != "OPEN"
            || pull.number != permit.pull_number
            || pull.state != "OPEN"
            || pull.head_ref_name != branch
            || !pull
                .head_ref_oid
                .eq_ignore_ascii_case(&permit.trusted_head_sha)
            || pull.base_ref_name != self.policy.base_branch
            || !pull
                .base_ref_oid
                .eq_ignore_ascii_case(&permit.pinned_base_sha)
            || pull.body.as_deref() != Some(marker)
            || pull.author.login != self.policy.pull_author
            || issue.id.is_empty()
            || pull.id.is_empty()
        {
            return Err(GitHubError::IssuePullMismatch);
        }
        Ok(IssueLinkNodeIds {
            issue_id: issue.id,
            pull_id: pull.id,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueExpectation {
    Open,
    Closed,
}
impl IssueExpectation {
    fn as_api_state(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Closed => "closed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullExpectation {
    Open,
    Merged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullStatus {
    Open,
    Merged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CiStatus {
    Passed,
    Pending,
    Failed,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedPullRequest {
    pub issue_number: u64,
    pub pull_number: u64,
    pub issue_state: String,
    pub pull_state: PullStatus,
    pub base_branch: String,
    pub base_sha: String,
    pub head_sha: String,
    pub merge_commit_sha: Option<String>,
    pub base_contains_merge_commit: bool,
    pub ci_status: CiStatus,
    pub approval_count: usize,
    pub approvals_satisfied: bool,
}

impl ObservedPullRequest {
    fn same_pull_identity(&self, other: &Self) -> bool {
        self.issue_number == other.issue_number
            && self.pull_number == other.pull_number
            && self.pull_state == other.pull_state
            && self.base_branch == other.base_branch
            && self.base_sha == other.base_sha
            && self.head_sha == other.head_sha
            && self.merge_commit_sha == other.merge_commit_sha
            && self.base_contains_merge_commit == other.base_contains_merge_commit
            && self.ci_status == other.ci_status
            && self.approval_count == other.approval_count
            && self.approvals_satisfied == other.approvals_satisfied
    }
}

struct VerificationRequest<'a> {
    issue_number: u64,
    pull_number: u64,
    expected_base_sha: &'a str,
    expected_head_sha: &'a str,
    expected_head_ref: Option<&'a str>,
    expected_operation_id: Option<uuid::Uuid>,
    expected_issue: IssueExpectation,
    expected_pull: PullExpectation,
    require_successful_checks: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPullRequest {
    pub issue_number: u64,
    pub pull_number: u64,
    pub issue_state: String,
    pub pull_state: PullStatus,
    pub base_branch: String,
    pub base_sha: String,
    pub head_sha: String,
    pub merge_commit_sha: Option<String>,
    pub base_contains_merge_commit: bool,
    pub successful_checks: Vec<String>,
    pub approval_count: usize,
    pub approvals_satisfied: bool,
}

impl VerifiedPullRequest {
    /// Enforce the trusted approval threshold at the merge/completion boundary.
    pub fn require_approvals(&self) -> Result<(), GitHubError> {
        if self.approvals_satisfied {
            Ok(())
        } else {
            Err(GitHubError::ReviewsInsufficient)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIssue {
    pub issue_number: u64,
    pub issue_state: String,
    pub base_branch: String,
    pub base_sha: String,
}

/// Stable GitHub user identity. Login names are deliberately excluded from
/// this evidence type because they are mutable and must not grant authority.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GitHubUserId(NonZeroU64);

impl GitHubUserId {
    /// Constructs a non-zero identifier for matching against trusted operator
    /// configuration. Supplying an ID does not grant permission to act as it.
    pub fn new(value: u64) -> Result<Self, GitHubError> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or(GitHubError::InvalidConfiguration)
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Stable-ID-only observation of an Issue's complete assignee set. Its
/// constructor is private and the producing method checks two matching reads.
/// It is evidence, not a write or execution permit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedIssueAssignees {
    repository: String,
    issue_number: u64,
    issue_state: IssueExpectation,
    assignee_ids: Vec<GitHubUserId>,
    base_branch: String,
    base_sha: String,
}

impl VerifiedIssueAssignees {
    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn issue_number(&self) -> u64 {
        self.issue_number
    }

    pub fn issue_state(&self) -> IssueExpectation {
        self.issue_state
    }

    pub fn assignee_ids(&self) -> &[GitHubUserId] {
        &self.assignee_ids
    }

    pub fn base_branch(&self) -> &str {
        &self.base_branch
    }

    pub fn base_sha(&self) -> &str {
        &self.base_sha
    }

    #[cfg(test)]
    pub(crate) fn synthetic_for_test(
        repository: &str,
        issue_number: u64,
        issue_state: IssueExpectation,
        assignee_ids: &[GitHubUserId],
        base_branch: &str,
        base_sha: &str,
    ) -> Self {
        Self {
            repository: repository.to_owned(),
            issue_number,
            issue_state,
            assignee_ids: assignee_ids.to_vec(),
            base_branch: base_branch.to_owned(),
            base_sha: base_sha.to_owned(),
        }
    }
}

fn normalize_assignee_ids(
    mut assignee_ids: Vec<GitHubUserId>,
) -> Result<Vec<GitHubUserId>, GitHubError> {
    if assignee_ids.len() >= MAX_ISSUE_ASSIGNEES {
        return Err(GitHubError::IncompleteEvidence);
    }
    assignee_ids.sort_unstable();
    if assignee_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(GitHubError::IssueAssigneeMismatch);
    }
    Ok(assignee_ids)
}

fn project_issue_assignee_ids(
    issue: IssueAssigneesResponse,
    expected_issue_number: u64,
    expected_state: IssueExpectation,
) -> Result<Vec<GitHubUserId>, GitHubError> {
    if issue.number != expected_issue_number
        || issue.state != expected_state.as_api_state()
        || issue.pull_request
    {
        return Err(GitHubError::IssueStateMismatch);
    }
    let assignees = issue.assignees.ok_or(GitHubError::IncompleteEvidence)?;
    if assignees.0.len() >= MAX_ISSUE_ASSIGNEES {
        return Err(GitHubError::IncompleteEvidence);
    }
    normalize_assignee_ids(assignees.0)
}

/// An operator-pinned log host and its independently supplied public addresses.
/// Construct this only from trusted operator policy, never from a task or database.
#[derive(Clone)]
pub struct TrustedLogDestination {
    hostname: String,
    addresses: Vec<SocketAddr>,
}

impl TrustedLogDestination {
    pub fn new(hostname: &str, addresses: &[IpAddr]) -> Result<Self, GitHubError> {
        let origin = reqwest::Url::parse(&format!("https://{hostname}/"))
            .map_err(|_| GitHubError::InvalidConfiguration)?;
        if origin.host_str() != Some(hostname)
            || !hostname.contains('.')
            || hostname.parse::<IpAddr>().is_ok()
            || hostname.len() > 253
            || hostname.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
            || addresses.is_empty()
            || addresses.len() > MAX_LOG_ADDRESSES
            || addresses.iter().any(|address| !acceptable_log_ip(*address))
        {
            return Err(GitHubError::InvalidConfiguration);
        }
        Ok(Self {
            hostname: hostname.to_owned(),
            addresses: addresses
                .iter()
                .map(|address| SocketAddr::new(*address, 443))
                .collect(),
        })
    }

    fn validate_url(&self, url: &reqwest::Url) -> Result<(), GitHubError> {
        if url.scheme() != "https"
            || url.host_str() != Some(self.hostname.as_str())
            || url.port_or_known_default() != Some(443)
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(GitHubError::InvalidResponse);
        }
        Ok(())
    }

    fn client(&self) -> Result<Client, GitHubError> {
        Client::builder()
            .https_only(true)
            .http1_only()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .resolve_to_addrs(&self.hostname, &self.addresses)
            .build()
            .map_err(|_| GitHubError::InvalidConfiguration)
    }
}

fn acceptable_log_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 192 && b == 88 && c == 99)
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (a & 0xe000) == 0x2000
                && !(a == 0x2001 && (b & 0xfe00) == 0)
                && !(a == 0x2001 && b == 0x0db8)
                && a != 0x2002
                && !(a == 0x3fff && (b & 0xf000) == 0)
        }
    }
}

async fn read_bounded_job_log(mut response: Response) -> Result<Vec<u8>, GitHubError> {
    if response.status() != StatusCode::OK {
        return Err(GitHubError::Unavailable);
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_JOB_LOG_BYTES as u64)
    {
        return Err(GitHubError::ResponseTooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| GitHubError::Unavailable)?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_JOB_LOG_BYTES {
            return Err(GitHubError::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn read_bounded_json<T: for<'de> Deserialize<'de>>(
    mut response: Response,
) -> Result<T, GitHubError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(GitHubError::ResponseTooLarge);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| GitHubError::Unavailable)?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(GitHubError::ResponseTooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| GitHubError::InvalidResponse)
}

/// Untrusted log bytes, held only in memory. Access does not make them safe to
/// log, persist, or forward to an agent.
pub struct SensitiveJobLog(Vec<u8>);

impl SensitiveJobLog {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn cargo_failure_hint(&self) -> &'static str {
        let mut compiler_error = false;
        let mut test_failure = false;
        for line in self.0.split(|byte| *byte == b'\n') {
            // Actions prefixes each job log line with a UTC timestamp.
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let mut fields = line.splitn(2, |byte| *byte == b' ');
            let line = fields
                .next()
                .zip(fields.next())
                .filter(|(prefix, _)| prefix.ends_with(b"Z") && prefix.contains(&b'T'))
                .map_or(line, |(_, text)| text);
            compiler_error |= line.starts_with(b"error[E")
                && line
                    .get(7..11)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
                && line.get(11..14) == Some(b"]: ");
            test_failure |= line.starts_with(b"test result: FAILED.");
        }
        match (compiler_error, test_failure) {
            (true, true) => ", log hints: Rust compiler error and Rust test failure",
            (true, false) => ", log hint: Rust compiler error",
            (false, true) => ", log hint: Rust test failure",
            (false, false) => ", no recognized Cargo diagnostic in log",
        }
    }
}

/// CI repair input. The prompt consists only of numeric IDs and fixed labels.
#[derive(Clone, Eq, PartialEq)]
pub struct ActionsFailureSummary {
    pull_number: u64,
    head_sha: String,
    prompt: String,
}

impl ActionsFailureSummary {
    pub(crate) fn matches_revision(&self, pull_number: u64, head_sha: &str) -> bool {
        self.pull_number == pull_number && self.head_sha.eq_ignore_ascii_case(head_sha)
    }

    pub(crate) fn for_repair_prompt(&self) -> &str {
        &self.prompt
    }
}

impl fmt::Debug for SensitiveJobLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SensitiveJobLog([REDACTED])")
    }
}

/// Ephemeral, untrusted Actions diagnostics for one stable PR revision.
/// Names are intentionally omitted from Debug output and this type is not serializable.
#[derive(PartialEq, Eq)]
pub struct FailedActionsEvidence {
    repository: String,
    issue_number: u64,
    pull_number: u64,
    base_sha: String,
    head_sha: String,
    expected_issue: IssueExpectation,
    checks: Vec<FailedCheckActions>,
}

impl FailedActionsEvidence {
    pub fn repository(&self) -> &str {
        &self.repository
    }
    pub fn issue_number(&self) -> u64 {
        self.issue_number
    }
    pub fn pull_number(&self) -> u64 {
        self.pull_number
    }
    pub fn head_sha(&self) -> &str {
        &self.head_sha
    }
    pub fn checks(&self) -> &[FailedCheckActions] {
        &self.checks
    }
}

impl fmt::Debug for FailedActionsEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailedActionsEvidence")
            .field("repository", &self.repository)
            .field("issue_number", &self.issue_number)
            .field("pull_number", &self.pull_number)
            .field("head_sha", &self.head_sha)
            .field("check_count", &self.checks.len())
            .field("action_text", &"[REDACTED]")
            .finish()
    }
}

#[derive(PartialEq, Eq)]
pub struct FailedCheckActions {
    check_name: String,
    check_run_id: u64,
    check_suite_id: u64,
    run_id: u64,
    run_attempt: u64,
    jobs: Vec<FailedActionJob>,
}

impl FailedCheckActions {
    pub fn check_name(&self) -> &str {
        &self.check_name
    }
    pub fn check_run_id(&self) -> u64 {
        self.check_run_id
    }
    pub fn check_suite_id(&self) -> u64 {
        self.check_suite_id
    }
    pub fn run_id(&self) -> u64 {
        self.run_id
    }
    pub fn run_attempt(&self) -> u64 {
        self.run_attempt
    }
    pub fn jobs(&self) -> &[FailedActionJob] {
        &self.jobs
    }
}

impl fmt::Debug for FailedCheckActions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailedCheckActions")
            .field("check_run_id", &self.check_run_id)
            .field("check_suite_id", &self.check_suite_id)
            .field("run_id", &self.run_id)
            .field("run_attempt", &self.run_attempt)
            .field("job_count", &self.jobs.len())
            .field("check_name", &"[REDACTED]")
            .finish()
    }
}

#[derive(PartialEq, Eq)]
pub struct FailedActionJob {
    id: u64,
    name: String,
    conclusion: String,
    steps: Vec<FailedActionStep>,
}

impl FailedActionJob {
    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn conclusion(&self) -> &str {
        &self.conclusion
    }
    pub fn steps(&self) -> &[FailedActionStep] {
        &self.steps
    }
}

impl fmt::Debug for FailedActionJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailedActionJob")
            .field("id", &self.id)
            .field("conclusion", &self.conclusion)
            .field("step_count", &self.steps.len())
            .field("name", &"[REDACTED]")
            .finish()
    }
}

#[derive(PartialEq, Eq)]
pub struct FailedActionStep {
    number: u64,
    name: String,
    status: String,
    conclusion: Option<String>,
}

impl FailedActionStep {
    pub fn number(&self) -> u64 {
        self.number
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn status(&self) -> &str {
        &self.status
    }
    pub fn conclusion(&self) -> Option<&str> {
        self.conclusion.as_deref()
    }
}

impl fmt::Debug for FailedActionStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FailedActionStep")
            .field("number", &self.number)
            .field("conclusion", &self.conclusion)
            .field("name", &"[REDACTED]")
            .finish()
    }
}

/// Ephemeral, untrusted Issue text; never a source of policy or authority.
pub struct IssueInput {
    id: u64,
    pub issue_number: u64,
    pub base_sha: String,
    title: String,
    body: Option<String>,
}

impl IssueInput {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn body(&self) -> Option<&str> {
        self.body.as_deref()
    }
}

impl fmt::Debug for IssueInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssueInput")
            .field("issue_number", &self.issue_number)
            .field("base_sha", &self.base_sha)
            .field("text", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitHubError {
    InvalidPolicy,
    InvalidConfiguration,
    InvalidTaskReference,
    Unavailable,
    /// The branch POST may have taken effect; automatic replay is forbidden.
    AmbiguousBranchWrite,
    /// The PR POST may have taken effect; automatic replay is forbidden.
    AmbiguousPullWrite,
    /// The issue-link mutation may have taken effect; automatic replay is forbidden.
    AmbiguousIssueLink,
    /// The issue-close PATCH may have taken effect; automatic replay is forbidden.
    AmbiguousIssueClose,
    /// The merge PUT may have taken effect; automatic replay is forbidden.
    AmbiguousMerge,
    /// Closing keywords are only linked automatically for the repository default branch.
    DefaultBranchMismatch,
    InvalidResponse,
    ResponseTooLarge,
    IncompleteEvidence,
    IssueStateMismatch,
    IssueAssigneeMismatch,
    RepositoryMismatch,
    StaleRevision,
    PullStateMismatch,
    ChecksNotSuccessful,
    ReviewsInsufficient,
    AmbiguousCheck,
    IssuePullMismatch,
    PullCandidateNotFound,
    AmbiguousPullCandidate,
    MergeNotOnBase,
    MergeRulesInsufficient,
    MergeTargetRestrictionUnverified,
}

#[derive(Deserialize)]
struct IssueResponse {
    number: u64,
    state: String,
    #[serde(default, deserialize_with = "field_is_present")]
    pull_request: bool,
}

#[derive(Deserialize)]
struct IssueAssigneeLoginsResponse {
    number: u64,
    state: String,
    assignees: Option<Vec<IssueAssigneeLogin>>,
}

#[derive(Deserialize)]
struct IssueAssigneeLogin {
    login: String,
    id: u64,
}

#[derive(Deserialize)]
struct IssueAssigneesResponse {
    number: u64,
    state: String,
    assignees: Option<BoundedIssueAssignees>,
    #[serde(default, deserialize_with = "field_is_present")]
    pull_request: bool,
}

#[derive(Deserialize)]
struct IssueAssigneeResponse {
    id: u64,
}

struct BoundedIssueAssignees(Vec<GitHubUserId>);

impl<'de> Deserialize<'de> for BoundedIssueAssignees {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct IssueAssigneesVisitor;

        impl<'de> Visitor<'de> for IssueAssigneesVisitor {
            type Value = BoundedIssueAssignees;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a bounded array of GitHub assignee objects")
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut assignees = Vec::new();
                while assignees.len() < MAX_ISSUE_ASSIGNEES {
                    let Some(assignee) = sequence.next_element::<IssueAssigneeResponse>()? else {
                        return Ok(BoundedIssueAssignees(assignees));
                    };
                    let id = NonZeroU64::new(assignee.id)
                        .map(GitHubUserId)
                        .ok_or_else(|| serde::de::Error::custom("invalid assignee ID"))?;
                    assignees.push(id);
                }
                if sequence.next_element::<IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom("too many assignees"));
                }
                Ok(BoundedIssueAssignees(assignees))
            }
        }

        deserializer.deserialize_seq(IssueAssigneesVisitor)
    }
}

#[derive(serde::Serialize)]
struct CloseIssueRequest {
    state: &'static str,
}

#[derive(serde::Serialize)]
struct MergePullRequestRequest {
    sha: String,
}

#[derive(Deserialize)]
struct MergePullRequestResponse {
    sha: String,
    merged: bool,
    #[serde(rename = "message")]
    _message: String,
}

#[derive(serde::Serialize)]
struct CreateRefRequest {
    #[serde(rename = "ref")]
    reference: String,
    sha: String,
}

#[derive(serde::Serialize)]
struct CreatePullRequestRequest {
    title: String,
    body: String,
    head: String,
    base: String,
}

#[derive(Deserialize)]
struct CreateRefResponse {
    #[serde(rename = "ref")]
    reference: String,
    object: CreateRefObject,
}

#[derive(Deserialize)]
struct CreateRefObject {
    sha: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize, PartialEq, Eq)]
struct IssueInputResponse {
    id: u64,
    number: u64,
    state: String,
    updated_at: String,
    title: String,
    #[serde(deserialize_with = "deserialize_issue_body")]
    body: Option<String>,
    #[serde(default, deserialize_with = "field_is_present")]
    pull_request: bool,
}

impl IssueInputResponse {
    fn validate(&self, issue_number: u64) -> Result<(), GitHubError> {
        if self.number != issue_number || self.state != "open" {
            return Err(GitHubError::IssueStateMismatch);
        }
        if self.id == 0
            || self.pull_request
            || self.updated_at.is_empty()
            || self.updated_at.len() > 64
            || self.title.trim().is_empty()
            || self.title.len() > MAX_ISSUE_TITLE_BYTES
            || self.title.contains('\0')
            || self
                .body
                .as_ref()
                .is_some_and(|body| body.len() > MAX_ISSUE_BODY_BYTES || body.contains('\0'))
        {
            return Err(GitHubError::InvalidResponse);
        }
        Ok(())
    }
}

fn deserialize_issue_body<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

fn field_is_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer)?;
    Ok(true)
}
#[derive(Deserialize)]
struct CommitResponse {
    sha: String,
}
#[derive(Deserialize)]
struct RepositoryDefaultBranch {
    default_branch: String,
}

impl RepositoryDefaultBranch {
    fn supports_link_mode(&self, link_mode: PullRequestLinkMode) -> bool {
        match link_mode {
            PullRequestLinkMode::DefaultBranchKeyword => self.default_branch == "develop",
            PullRequestLinkMode::ExplicitIssueLink => {
                self.default_branch != "develop" && valid_branch(&self.default_branch)
            }
        }
    }
}
#[derive(Deserialize)]
struct EffectiveBranchRuleResponse {
    #[serde(rename = "type")]
    rule_type: String,
    ruleset_source_type: String,
    ruleset_source: String,
    ruleset_id: u64,
    #[serde(default, deserialize_with = "deserialize_json_field")]
    parameters: JsonField<serde_json::Value>,
}
#[derive(Deserialize, PartialEq, Eq)]
struct BranchRulesetResponse {
    id: u64,
    source_type: String,
    source: String,
    target: String,
    enforcement: String,
    #[serde(default, deserialize_with = "deserialize_json_field")]
    conditions: JsonField<serde_json::Value>,
    rules: Vec<BranchRulesetRuleResponse>,
    #[serde(default, deserialize_with = "deserialize_bypass_actors")]
    bypass_actors: NullableBypassActors,
}
#[derive(Deserialize, PartialEq, Eq)]
struct BranchRulesetRuleResponse {
    #[serde(rename = "type")]
    rule_type: String,
    #[serde(default, deserialize_with = "deserialize_json_field")]
    parameters: JsonField<serde_json::Value>,
}

#[derive(Clone, PartialEq, Eq, Default)]
enum JsonField<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

fn deserialize_json_field<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<JsonField<T>, D::Error> {
    Option::<T>::deserialize(deserializer).map(|value| match value {
        Some(value) => JsonField::Value(value),
        None => JsonField::Null,
    })
}

struct EffectiveRuleSignature {
    rule_type: String,
    parameters: JsonField<serde_json::Value>,
}

struct ProjectedEffectiveRules {
    observations: Vec<EffectiveBranchRuleObservation>,
    sources: BTreeMap<u64, (String, String)>,
    signatures: BTreeMap<u64, Vec<EffectiveRuleSignature>>,
}

fn project_effective_rules(
    responses: Vec<EffectiveBranchRuleResponse>,
) -> Result<ProjectedEffectiveRules, GitHubError> {
    if responses.len() >= 100 {
        return Err(GitHubError::IncompleteEvidence);
    }
    let mut sources = BTreeMap::<u64, (String, String)>::new();
    let mut signatures = BTreeMap::<u64, Vec<EffectiveRuleSignature>>::new();
    let mut observations = Vec::with_capacity(responses.len());
    for rule in responses {
        if rule.ruleset_id == 0
            || !valid_github_metadata_value(&rule.rule_type)
            || !valid_github_metadata_value(&rule.ruleset_source_type)
            || !valid_github_metadata_value(&rule.ruleset_source)
        {
            return Err(GitHubError::InvalidResponse);
        }
        let source = (
            rule.ruleset_source_type.clone(),
            rule.ruleset_source.clone(),
        );
        if sources
            .insert(rule.ruleset_id, source.clone())
            .is_some_and(|previous| previous != source)
        {
            return Err(GitHubError::InvalidResponse);
        }
        signatures
            .entry(rule.ruleset_id)
            .or_default()
            .push(EffectiveRuleSignature {
                rule_type: rule.rule_type.clone(),
                parameters: rule.parameters.clone(),
            });
        observations.push(EffectiveBranchRuleObservation {
            parameters: project_rule_parameters(&rule.rule_type, &rule.parameters),
            rule_type: rule.rule_type,
            ruleset_id: rule.ruleset_id,
            ruleset_source_type: source.0,
            ruleset_source: source.1,
        });
    }
    observations.sort_by(|left, right| {
        (
            left.ruleset_id,
            &left.rule_type,
            &left.ruleset_source_type,
            &left.ruleset_source,
        )
            .cmp(&(
                right.ruleset_id,
                &right.rule_type,
                &right.ruleset_source_type,
                &right.ruleset_source,
            ))
    });
    Ok(ProjectedEffectiveRules {
        observations,
        sources,
        signatures,
    })
}

fn valid_github_metadata_value(value: &str) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_GITHUB_METADATA_VALUE_BYTES
        && !value.chars().any(char::is_control)
}

fn project_rule_parameters(
    rule_type: &str,
    parameters: &JsonField<serde_json::Value>,
) -> RuleParametersObservation {
    match rule_type {
        "required_status_checks" => project_required_status_checks(parameters)
            .map(RuleParametersObservation::RequiredStatusChecks)
            .unwrap_or(RuleParametersObservation::Unknown),
        "pull_request" => project_pull_request_rule(parameters)
            .map(RuleParametersObservation::PullRequest)
            .unwrap_or(RuleParametersObservation::Unknown),
        _ => RuleParametersObservation::NotProjected,
    }
}

fn project_required_status_checks(
    parameters: &JsonField<serde_json::Value>,
) -> Option<RequiredStatusChecksObservation> {
    let object = parameters_object(parameters)?;
    if !object_has_only_keys(
        object,
        &[
            "strict_required_status_checks_policy",
            "do_not_enforce_on_create",
            "required_status_checks",
        ],
    ) {
        return None;
    }
    let strict_required_status_checks_policy = object
        .get("strict_required_status_checks_policy")?
        .as_bool()?;
    let checks = object.get("required_status_checks")?.as_array()?;
    if checks.len() >= 100 {
        return None;
    }
    let checks = checks
        .iter()
        .map(|check| {
            let check = check.as_object()?;
            if !object_has_only_keys(check, &["context", "integration_id"]) {
                return None;
            }
            let context = check.get("context")?.as_str()?;
            if !valid_github_metadata_value(context) {
                return None;
            }
            let integration_id = match check.get("integration_id") {
                None => IntegrationIdObservation::Missing,
                Some(serde_json::Value::Null) => IntegrationIdObservation::Null,
                Some(serde_json::Value::Number(value)) => value
                    .as_u64()
                    .filter(|id| *id > 0)
                    .map(IntegrationIdObservation::Specific)
                    .unwrap_or(IntegrationIdObservation::Unknown),
                Some(_) => IntegrationIdObservation::Unknown,
            };
            Some(RequiredStatusCheckObservation {
                context: context.to_owned(),
                integration_id,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(RequiredStatusChecksObservation {
        strict_required_status_checks_policy,
        do_not_enforce_on_create: observed_field(object, "do_not_enforce_on_create", |value| {
            value.as_bool()
        }),
        checks,
    })
}

fn project_pull_request_rule(
    parameters: &JsonField<serde_json::Value>,
) -> Option<PullRequestRuleObservation> {
    let object = parameters_object(parameters)?;
    if !object_has_only_keys(
        object,
        &[
            "allowed_merge_methods",
            "dismiss_stale_reviews_on_push",
            "dismissal_restriction",
            "require_code_owner_review",
            "require_extra_approval_for_unattributed_changes",
            "require_last_push_approval",
            "required_approving_review_count",
            "required_review_thread_resolution",
            "required_reviewers",
        ],
    ) {
        return None;
    }
    let dismiss_stale_reviews_on_push = object.get("dismiss_stale_reviews_on_push")?.as_bool()?;
    let require_code_owner_review = object.get("require_code_owner_review")?.as_bool()?;
    let require_last_push_approval = object.get("require_last_push_approval")?.as_bool()?;
    let required_approving_review_count =
        object.get("required_approving_review_count")?.as_u64()?;
    let required_review_thread_resolution =
        object.get("required_review_thread_resolution")?.as_bool()?;

    Some(PullRequestRuleObservation {
        allowed_merge_methods: observed_field(object, "allowed_merge_methods", |value| {
            let methods = value.as_array()?;
            if methods.is_empty() || methods.len() >= 100 {
                return None;
            }
            methods
                .iter()
                .map(|method| match method.as_str()? {
                    "merge" => Some(MergeMethodObservation::Merge),
                    "squash" => Some(MergeMethodObservation::Squash),
                    "rebase" => Some(MergeMethodObservation::Rebase),
                    _ => None,
                })
                .collect()
        }),
        dismiss_stale_reviews_on_push,
        dismissal_restriction: observed_field(object, "dismissal_restriction", |value| {
            let restriction = value.as_object()?;
            if !object_has_only_keys(restriction, &["enabled", "allowed_actors"]) {
                return None;
            }
            let enabled = restriction.get("enabled")?.as_bool()?;
            let allowed_actor_count = observed_field(restriction, "allowed_actors", |actors| {
                let actors = actors.as_array()?;
                if actors.len() >= 100
                    || actors.iter().any(|actor| {
                        actor.as_object().is_none_or(|actor| {
                            !object_has_only_keys(actor, &["id", "type"])
                                || actor
                                    .get("id")
                                    .and_then(serde_json::Value::as_u64)
                                    .is_none()
                                || actor
                                    .get("type")
                                    .and_then(serde_json::Value::as_str)
                                    .is_none_or(|kind| !valid_github_metadata_value(kind))
                        })
                    })
                {
                    return None;
                }
                Some(actors.len())
            });
            Some(DismissalRestrictionObservation {
                enabled,
                allowed_actor_count,
            })
        }),
        require_code_owner_review,
        require_extra_approval_for_unattributed_changes: observed_field(
            object,
            "require_extra_approval_for_unattributed_changes",
            |value| value.as_bool(),
        ),
        require_last_push_approval,
        required_approving_review_count,
        required_review_thread_resolution,
        required_reviewers: observed_field(object, "required_reviewers", |value| {
            let reviewers = value.as_array()?;
            if reviewers.len() >= 100 {
                return None;
            }
            reviewers
                .iter()
                .map(|reviewer| {
                    let reviewer = reviewer.as_object()?;
                    if !object_has_only_keys(
                        reviewer,
                        &["file_patterns", "minimum_approvals", "reviewer"],
                    ) {
                        return None;
                    }
                    let reviewer_identity = reviewer.get("reviewer")?.as_object()?;
                    if !object_has_only_keys(reviewer_identity, &["id", "type"]) {
                        return None;
                    }
                    let reviewer_type = reviewer
                        .get("reviewer")?
                        .as_object()?
                        .get("type")?
                        .as_str()?;
                    if reviewer_type != "Team" {
                        return None;
                    }
                    let reviewer_id = reviewer.get("reviewer")?.as_object()?.get("id")?.as_u64()?;
                    if reviewer_id == 0 {
                        return None;
                    }
                    let file_patterns = reviewer.get("file_patterns")?.as_array()?;
                    if file_patterns.len() >= 100 {
                        return None;
                    }
                    let file_patterns = file_patterns
                        .iter()
                        .map(|pattern| {
                            let pattern = pattern.as_str()?;
                            valid_github_metadata_value(pattern).then(|| pattern.to_owned())
                        })
                        .collect::<Option<Vec<_>>>()?;
                    let minimum_approvals = reviewer.get("minimum_approvals")?.as_u64()?;
                    Some(RequiredReviewerObservation {
                        reviewer_id,
                        file_patterns,
                        minimum_approvals,
                    })
                })
                .collect()
        }),
    })
}

fn parameters_object(
    parameters: &JsonField<serde_json::Value>,
) -> Option<&serde_json::Map<String, serde_json::Value>> {
    match parameters {
        JsonField::Value(value) => value.as_object(),
        JsonField::Missing | JsonField::Null => None,
    }
}

fn object_has_only_keys(
    object: &serde_json::Map<String, serde_json::Value>,
    allowed_keys: &[&str],
) -> bool {
    object
        .keys()
        .all(|key| allowed_keys.contains(&key.as_str()))
}

fn observed_field<T>(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    parse: impl FnOnce(&serde_json::Value) -> Option<T>,
) -> ObservedField<T> {
    match object.get(key) {
        None => ObservedField::Missing,
        Some(serde_json::Value::Null) => ObservedField::Null,
        Some(value) => parse(value)
            .map(ObservedField::Known)
            .unwrap_or(ObservedField::Unknown),
    }
}

fn valid_bypass_actor(actor: &BypassActorObject) -> bool {
    actor
        .get("actor_type")
        .and_then(serde_json::Value::as_str)
        .is_some_and(valid_github_metadata_value)
        && actor
            .get("actor_id")
            .is_none_or(|actor_id| actor_id.is_null() || actor_id.as_u64().is_some())
        && actor.get("bypass_mode").is_none_or(|bypass_mode| {
            bypass_mode
                .as_str()
                .is_some_and(valid_github_metadata_value)
        })
}

fn signatures_match(left: &[EffectiveRuleSignature], right: &[EffectiveRuleSignature]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut matched = vec![false; right.len()];
    for expected in left {
        let Some(index) = right.iter().enumerate().position(|(index, candidate)| {
            !matched[index]
                && candidate.rule_type == expected.rule_type
                && candidate.parameters == expected.parameters
        }) else {
            return false;
        };
        matched[index] = true;
    }
    true
}

fn effective_rules_match_detail(
    effective: &[EffectiveRuleSignature],
    detail: &[BranchRulesetRuleResponse],
) -> bool {
    let mut matched = vec![false; detail.len()];
    for expected in effective {
        let Some(index) = detail.iter().enumerate().position(|(index, candidate)| {
            !matched[index]
                && candidate.rule_type == expected.rule_type
                && candidate.parameters == expected.parameters
        }) else {
            return false;
        };
        matched[index] = true;
    }
    true
}

fn same_effective_signatures(
    left: &BTreeMap<u64, Vec<EffectiveRuleSignature>>,
    right: &BTreeMap<u64, Vec<EffectiveRuleSignature>>,
) -> bool {
    left.len() == right.len()
        && left.iter().all(|(id, signatures)| {
            right
                .get(id)
                .is_some_and(|other| signatures_match(signatures, other))
        })
}

type BypassActorObject = BTreeMap<String, serde_json::Value>;
type BypassActorList = Vec<BypassActorObject>;
type NullableBypassActors = Option<Option<BypassActorList>>;

fn deserialize_bypass_actors<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<NullableBypassActors, D::Error> {
    Option::<BypassActorList>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct CompareResponse {
    status: String,
}
#[derive(Deserialize)]
struct GraphqlResponse {
    data: Option<GraphqlData>,
    errors: Option<Vec<serde_json::Value>>,
}
#[derive(Deserialize)]
struct GraphqlData {
    repository: Option<GraphqlRepository>,
}

#[derive(Deserialize)]
struct IssueLinkQueryResponse {
    data: Option<IssueLinkQueryData>,
    errors: Option<Vec<serde_json::Value>>,
}
#[derive(Deserialize)]
struct IssueLinkQueryData {
    repository: Option<IssueLinkQueryRepository>,
}
#[derive(Deserialize)]
struct IssueLinkQueryRepository {
    #[serde(rename = "nameWithOwner")]
    name_with_owner: String,
    issue: Option<IssueLinkQueryIssue>,
    #[serde(rename = "pullRequest")]
    pull_request: Option<IssueLinkQueryPull>,
}
#[derive(Deserialize)]
struct IssueLinkQueryIssue {
    id: String,
    number: u64,
    state: String,
}
#[derive(Deserialize)]
struct IssueLinkQueryPull {
    id: String,
    number: u64,
    state: String,
    body: Option<String>,
    #[serde(rename = "headRepository")]
    head_repository: Option<IssueLinkQueryRemoteRepository>,
    #[serde(rename = "baseRepository")]
    base_repository: Option<IssueLinkQueryRemoteRepository>,
    #[serde(rename = "headRefName")]
    head_ref_name: String,
    #[serde(rename = "headRefOid")]
    head_ref_oid: String,
    #[serde(rename = "baseRefName")]
    base_ref_name: String,
    #[serde(rename = "baseRefOid")]
    base_ref_oid: String,
    author: IssueLinkQueryAuthor,
}
#[derive(Deserialize)]
struct IssueLinkQueryRemoteRepository {
    #[serde(rename = "nameWithOwner")]
    name_with_owner: String,
}
#[derive(Deserialize)]
struct IssueLinkQueryAuthor {
    login: String,
}
#[derive(Deserialize)]
struct IssueLinkNodeIds {
    issue_id: String,
    pull_id: String,
}
#[derive(Deserialize)]
struct IssueLinkMutationResponse {
    data: Option<IssueLinkMutationData>,
    errors: Option<Vec<serde_json::Value>>,
}
#[derive(Deserialize)]
struct IssueLinkMutationData {
    #[serde(rename = "addCloseIssueReferences")]
    add_close_issue_references: Option<IssueLinkMutationPayload>,
}
#[derive(Deserialize)]
struct IssueLinkMutationPayload {
    issue: IssueLinkMutationIssue,
    #[serde(rename = "clientMutationId")]
    client_mutation_id: Option<String>,
}
#[derive(Deserialize)]
struct IssueLinkMutationIssue {
    id: String,
}
#[derive(Deserialize)]
struct GraphqlRepository {
    #[serde(rename = "nameWithOwner")]
    name_with_owner: String,
    #[serde(rename = "pullRequest")]
    pull_request: Option<GraphqlPullRequest>,
}
#[derive(Deserialize)]
struct GraphqlPullRequest {
    number: i32,
    #[serde(rename = "closingIssuesReferences")]
    closing_issues_references: GraphqlIssueConnection,
}
#[derive(Deserialize)]
struct GraphqlIssueConnection {
    nodes: Vec<GraphqlIssue>,
    #[serde(rename = "pageInfo")]
    page_info: GraphqlPageInfo,
}
#[derive(Deserialize)]
struct GraphqlIssue {
    number: u64,
    repository: GraphqlIssueRepository,
}
#[derive(Deserialize)]
struct GraphqlIssueRepository {
    #[serde(rename = "nameWithOwner")]
    name_with_owner: String,
}
#[derive(Deserialize)]
struct GraphqlPageInfo {
    #[serde(rename = "hasNextPage")]
    has_next_page: bool,
}
#[derive(Deserialize, PartialEq, Eq)]
struct PullCandidateListEntry {
    number: u64,
    #[serde(deserialize_with = "deserialize_issue_body")]
    body: Option<String>,
}
#[derive(Deserialize, PartialEq, Eq)]
struct PullResponse {
    number: u64,
    state: String,
    merged: bool,
    draft: Option<bool>,
    merge_commit_sha: Option<String>,
    body: Option<String>,
    user: ReviewUser,
    base: PullRef,
    head: PullRef,
}
#[derive(Deserialize, PartialEq, Eq)]
struct PullRef {
    #[serde(rename = "ref")]
    ref_name: String,
    sha: String,
    repo: PullRepo,
}
#[derive(Deserialize, PartialEq, Eq)]
struct PullRepo {
    full_name: String,
}
#[derive(Deserialize)]
struct CheckRunsResponse {
    total_count: u64,
    check_runs: Vec<CheckRun>,
}
#[derive(Deserialize)]
struct CombinedStatusResponse {
    total_count: u64,
    statuses: Vec<CommitStatus>,
    sha: String,
}
#[derive(Deserialize)]
struct CommitStatus {
    context: String,
    state: String,
}
#[derive(PartialEq, Eq)]
struct RequiredCiEvidence {
    check_runs: Vec<RequiredCheckRunEvidence>,
    commit_statuses: Vec<RequiredCommitStatusEvidence>,
    status: CiStatus,
}
#[derive(PartialEq, Eq)]
struct RequiredCheckRunEvidence {
    name: String,
    app_id: Option<u64>,
    id: Option<u64>,
    check_suite_id: Option<u64>,
    status: String,
    conclusion: Option<String>,
    ci_status: CiStatus,
}
#[derive(PartialEq, Eq)]
struct RequiredCommitStatusEvidence {
    name: String,
    state: Option<String>,
}

fn classify_check_run(status: &str, conclusion: Option<&str>) -> CiStatus {
    match status {
        "queued" | "in_progress" | "requested" | "waiting" | "pending" => CiStatus::Pending,
        "completed" => match conclusion {
            Some("success") => CiStatus::Passed,
            Some("failure" | "timed_out" | "startup_failure") => CiStatus::Failed,
            _ => CiStatus::Unknown,
        },
        _ => CiStatus::Unknown,
    }
}

fn classify_commit_status(state: &str) -> CiStatus {
    match state {
        "success" => CiStatus::Passed,
        "failure" | "error" => CiStatus::Failed,
        "pending" => CiStatus::Pending,
        _ => CiStatus::Unknown,
    }
}

fn combine_ci_status(check_run: CiStatus, legacy: Option<CiStatus>) -> CiStatus {
    if check_run == CiStatus::Failed || legacy == Some(CiStatus::Failed) {
        CiStatus::Failed
    } else if check_run == CiStatus::Pending || legacy == Some(CiStatus::Pending) {
        CiStatus::Pending
    } else if check_run == CiStatus::Passed
        && legacy.is_none_or(|status| status == CiStatus::Passed)
    {
        CiStatus::Passed
    } else {
        CiStatus::Unknown
    }
}

fn aggregate_ci_status(checks: &[CiStatus]) -> CiStatus {
    if checks.is_empty() {
        CiStatus::Unknown
    } else if checks.contains(&CiStatus::Failed) {
        CiStatus::Failed
    } else if checks.iter().all(|status| *status == CiStatus::Passed) {
        CiStatus::Passed
    } else if checks
        .iter()
        .all(|status| matches!(status, CiStatus::Passed | CiStatus::Pending))
        && checks.contains(&CiStatus::Pending)
    {
        CiStatus::Pending
    } else {
        CiStatus::Unknown
    }
}

#[derive(Deserialize)]
struct CheckRun {
    id: u64,
    name: String,
    status: String,
    conclusion: Option<String>,
    app: CheckApp,
    #[serde(default)]
    check_suite: Option<CheckSuite>,
}
#[derive(Deserialize)]
struct CheckSuite {
    id: u64,
}
#[derive(Deserialize)]
struct CheckApp {
    id: u64,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowRunsResponse {
    total_count: u64,
    workflow_runs: Vec<WorkflowRun>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowRun {
    id: u64,
    run_attempt: u64,
    check_suite_id: u64,
    event: String,
    head_sha: String,
    repository: WorkflowRepository,
    pull_requests: Vec<WorkflowPullRequest>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowRepository {
    full_name: String,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowPullRequest {
    number: u64,
    base: WorkflowPullRef,
    head: WorkflowPullRef,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowPullRef {
    #[serde(rename = "ref")]
    ref_name: String,
    sha: String,
    repo: WorkflowPullRepository,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowPullRepository {
    id: u64,
    url: String,
    name: String,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowJobsResponse {
    total_count: u64,
    jobs: Vec<WorkflowJob>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowJob {
    id: u64,
    run_id: u64,
    #[serde(default)]
    run_attempt: Option<u64>,
    head_sha: String,
    check_run_url: String,
    status: String,
    conclusion: String,
    name: String,
    steps: Vec<WorkflowStep>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct WorkflowStep {
    number: u64,
    name: String,
    status: String,
    conclusion: Option<String>,
}
#[derive(Deserialize)]
struct ReviewResponse {
    id: u64,
    state: String,
    commit_id: String,
    submitted_at: String,
    user: ReviewUser,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReviewDecision {
    user_id: u64,
    id: u64,
    state: String,
    commit_id: String,
    submitted_at: String,
}
#[derive(Deserialize, PartialEq, Eq)]
struct ReviewUser {
    login: String,
    id: u64,
}

fn latest_review_decisions(
    reviews: &[ReviewResponse],
) -> Result<BTreeMap<u64, ReviewDecision>, GitHubError> {
    let mut latest = BTreeMap::<u64, ReviewDecision>::new();
    let mut seen = BTreeSet::new();
    // A later comment is not a resolution of an outstanding change request.
    // Only compare canonical UTC timestamps at GitHub's whole-second precision.
    let mut ordered = reviews.iter().collect::<Vec<_>>();
    ordered.sort_unstable_by_key(|review| (&review.submitted_at, review.id));
    for review in ordered {
        if review.user.id == 0
            || review.id == 0
            || !seen.insert(review.id)
            || !valid_sha(&review.commit_id)
            || review.submitted_at.len() != 20
            || crate::utc::parse_utc_timestamp(&review.submitted_at).is_none()
            || !matches!(
                review.state.as_str(),
                "APPROVED" | "CHANGES_REQUESTED" | "COMMENTED" | "DISMISSED"
            )
        {
            return Err(GitHubError::InvalidResponse);
        }
        if matches!(review.state.as_str(), "COMMENTED" | "DISMISSED")
            && latest
                .get(&review.user.id)
                .is_some_and(|current| current.state == "CHANGES_REQUESTED")
        {
            continue;
        }
        let decision = ReviewDecision {
            user_id: review.user.id,
            id: review.id,
            state: review.state.clone(),
            commit_id: review.commit_id.clone(),
            submitted_at: review.submitted_at.clone(),
        };
        latest.insert(review.user.id, decision);
    }
    Ok(latest)
}

fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        && value != "."
        && value != ".."
}
fn valid_repository(value: &str) -> bool {
    let mut parts = value.split('/');
    parts.next().is_some_and(valid_component)
        && parts.next().is_some_and(valid_component)
        && parts.next().is_none()
}
fn valid_branch(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('/')
        && !value.ends_with('/')
        && !value.starts_with('-')
        && !value.contains("..")
        && !value.contains("//")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}
fn valid_branch_prefix(value: &str) -> bool {
    valid_branch(value)
}

fn validate_pull_candidate(
    pull: &PullResponse,
    expected_base_sha: &str,
    expected_branch: &str,
    expected_head_sha: &str,
    operation_id: uuid::Uuid,
    policy: &GitHubPolicy,
) -> Result<(), GitHubError> {
    if pull.number == 0
        || pull.user.id == 0
        || pull.base.repo.full_name != policy.repository
        || pull.head.repo.full_name != policy.head_repository
        || pull.base.ref_name != policy.base_branch
        || pull.head.ref_name != expected_branch
        || !pull.user.login.eq_ignore_ascii_case(&policy.pull_author)
        || pull.state != "open"
        || pull.merged
        || !has_unique_operation_marker(pull.body.as_deref(), operation_id)
    {
        return Err(GitHubError::RepositoryMismatch);
    }
    if !valid_sha(&pull.base.sha)
        || !pull.base.sha.eq_ignore_ascii_case(expected_base_sha)
        || !valid_sha(&pull.head.sha)
        || !pull.head.sha.eq_ignore_ascii_case(expected_head_sha)
    {
        return Err(GitHubError::StaleRevision);
    }
    Ok(())
}

fn valid_sha(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn has_unique_operation_marker(body: Option<&str>, operation_id: uuid::Uuid) -> bool {
    let Some(body) = body else {
        return false;
    };
    let marker = format!("<!-- mipsorcu-operation:{operation_id} -->");
    body.matches("<!-- mipsorcu-operation:").count() == 1 && body.matches(&marker).count() == 1
}
fn valid_untrusted_name(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_ACTION_NAME_BYTES && !value.contains('\0')
}
fn valid_action_steps(steps: &[WorkflowStep]) -> bool {
    if steps.len() > MAX_ACTION_STEPS {
        return false;
    }
    let mut previous = 0;
    for step in steps {
        let state_valid = step.status == "completed"
            && step
                .conclusion
                .as_deref()
                .is_some_and(valid_step_conclusion);
        if step.number <= previous || !valid_untrusted_name(&step.name) || !state_valid {
            return false;
        }
        previous = step.number;
    }
    true
}
fn valid_step_conclusion(value: &str) -> bool {
    matches!(
        value,
        "success"
            | "failure"
            | "neutral"
            | "cancelled"
            | "skipped"
            | "timed_out"
            | "action_required"
    )
}
fn select_failed_action_job(
    jobs: WorkflowJobsResponse,
    check_run_url: &str,
    run: &WorkflowRun,
    head_sha: &str,
) -> Result<WorkflowJob, GitHubError> {
    if u64::try_from(jobs.jobs.len()).ok() != Some(jobs.total_count) || jobs.jobs.len() > 100 {
        return Err(GitHubError::IncompleteEvidence);
    }
    let mut job_ids = std::collections::BTreeSet::new();
    if jobs
        .jobs
        .iter()
        .any(|job| job.id == 0 || !job_ids.insert(job.id))
    {
        return Err(GitHubError::IncompleteEvidence);
    }
    let mut matching = jobs
        .jobs
        .into_iter()
        .filter(|job| job.check_run_url == check_run_url);
    let job = matching.next().ok_or(GitHubError::IncompleteEvidence)?;
    if matching.next().is_some()
        || job.run_id != run.id
        || job
            .run_attempt
            .is_some_and(|attempt| attempt != run.run_attempt)
        || !job.head_sha.eq_ignore_ascii_case(head_sha)
        || job.status != "completed"
        || !matches!(job.conclusion.as_str(), "failure" | "timed_out")
        || !valid_untrusted_name(&job.name)
        || !valid_action_steps(&job.steps)
    {
        return Err(GitHubError::IncompleteEvidence);
    }
    Ok(job)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        process::{Child, Command},
        thread,
    };

    fn mock(responses: Vec<&'static str>) -> (String, thread::JoinHandle<()>) {
        mock_with_status("200 OK", responses)
    }

    fn mock_with_status(
        status: &'static str,
        responses: Vec<&'static str>,
    ) -> (String, thread::JoinHandle<()>) {
        mock_with_headers(
            status,
            responses.into_iter().map(|body| (body, "")).collect(),
        )
    }

    fn mock_with_headers(
        status: &'static str,
        responses: Vec<(&'static str, &'static str)>,
    ) -> (String, thread::JoinHandle<()>) {
        mock_sequence(
            responses
                .into_iter()
                .map(|(body, headers)| (status, body, headers))
                .collect(),
            false,
        )
    }

    fn mock_sequence(
        responses: Vec<(&'static str, &'static str, &'static str)>,
        check_log_request: bool,
    ) -> (String, thread::JoinHandle<()>) {
        mock_sequence_checked(responses, check_log_request, None)
    }

    fn mock_sequence_checked(
        responses: Vec<(&'static str, &'static str, &'static str)>,
        check_log_request: bool,
        expected_requests: Option<Vec<&'static str>>,
    ) -> (String, thread::JoinHandle<()>) {
        mock_sequence_checked_with_exhaustion(
            responses,
            check_log_request,
            expected_requests,
            false,
            Duration::from_secs(2),
        )
    }

    fn mock_sequence_checked_exact(
        responses: Vec<(&'static str, &'static str, &'static str)>,
        check_log_request: bool,
        expected_requests: Vec<&'static str>,
    ) -> (String, thread::JoinHandle<()>) {
        mock_sequence_checked_with_exhaustion(
            responses,
            check_log_request,
            Some(expected_requests),
            true,
            Duration::from_secs(2),
        )
    }

    fn mock_sequence_checked_with_exhaustion(
        responses: Vec<(&'static str, &'static str, &'static str)>,
        check_log_request: bool,
        expected_requests: Option<Vec<&'static str>>,
        require_all_responses: bool,
        accept_timeout: Duration,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let mock_address = address.clone();
        let worker = thread::spawn(move || {
            for (index, (status, body, headers)) in responses.into_iter().enumerate() {
                let deadline = std::time::Instant::now() + accept_timeout;
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                if require_all_responses {
                                    panic!("expected HTTP request {} was not received", index + 1);
                                }
                                return;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                };
                let body = body.replace("__API_ROOT__", &mock_address);
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let length = stream.read(&mut chunk).unwrap();
                    assert!(length > 0);
                    request.extend_from_slice(&chunk[..length]);
                    assert!(request.len() <= 16_384);
                    let Some(header_end) =
                        request.windows(4).position(|window| window == b"\r\n\r\n")
                    else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if request.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
                if let Some(expected) = expected_requests.as_ref() {
                    let request_text = String::from_utf8_lossy(&request);
                    let request_line = request_text.lines().next().unwrap_or_default();
                    assert_eq!(Some(request_line), expected.get(index).copied());
                    if request_line.starts_with("PATCH /repos/org/repo/issues/") {
                        let body_start = request
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .expect("request headers should be complete")
                            + 4;
                        let body: serde_json::Value =
                            serde_json::from_slice(&request[body_start..]).unwrap();
                        assert_eq!(body["state"], "closed");
                    }
                    if request_line == "PUT /repos/org/repo/pulls/7/merge HTTP/1.1" {
                        let body_start = request
                            .windows(4)
                            .position(|window| window == b"\r\n\r\n")
                            .expect("request headers should be complete")
                            + 4;
                        let body: serde_json::Value =
                            serde_json::from_slice(&request[body_start..]).unwrap();
                        assert_eq!(
                            body,
                            serde_json::json!({
                                "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            })
                        );
                    }
                    if request_line.starts_with("POST /graphql ") {
                        assert!(request_text.contains("\"query\":\"query("));
                        assert!(!request_text.contains("\"query\":\"mutation"));
                    }
                }
                if check_log_request && status != "200 OK" {
                    let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    assert!(request.starts_with("get /repos/org/repo/actions/jobs/999/logs "));
                    assert!(request.contains("\r\nauthorization: bearer test-token\r\n"));
                }
                let response = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    headers,
                    body
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
        });
        (address, worker)
    }

    fn policy() -> GitHubPolicy {
        GitHubPolicy::new(
            "org/repo",
            "develop",
            "org/repo",
            "orchestrator-",
            "bot",
            vec![RequiredCheck::new("ci", 4).unwrap()],
            1,
        )
        .unwrap()
    }

    fn branch_policy(head_repository: &str, head_ref_prefix: &str) -> GitHubPolicy {
        GitHubPolicy::new(
            "org/repo",
            "develop",
            head_repository,
            head_ref_prefix,
            "bot",
            vec![RequiredCheck::new("ci", 4).unwrap()],
            1,
        )
        .unwrap()
    }

    fn branch_permit() -> BranchWritePermit {
        BranchWritePermit::synthetic(
            uuid::Uuid::from_u128(1),
            uuid::Uuid::from_u128(2),
            5,
            7,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
    }

    fn pull_request_permit() -> PullRequestWritePermit {
        PullRequestWritePermit::synthetic(
            uuid::Uuid::from_u128(1),
            uuid::Uuid::from_u128(2),
            5,
            7,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )
    }

    fn branch_server(
        base_sha: &'static str,
        issue_body: &'static str,
        post_response: Option<(&'static str, String)>,
    ) -> (
        String,
        thread::JoinHandle<()>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let post_count = Arc::new(AtomicUsize::new(0));
        let worker_count = Arc::clone(&post_count);
        let worker = thread::spawn(move || {
            let task_id = uuid::Uuid::from_u128(1);
            for index in 0..5 {
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                return;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let length = stream.read(&mut chunk).unwrap();
                    assert!(length > 0);
                    request.extend_from_slice(&chunk[..length]);
                    let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let request_text = String::from_utf8_lossy(&request[..header_end]);
                    let content_length = request_text
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if request.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
                let request_text = String::from_utf8_lossy(&request);
                let request_line = request_text.lines().next().unwrap_or_default();
                let body_start = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let body = &request[body_start..];
                let (status, response_body) = match index {
                    0 | 3 => {
                        assert_eq!(request_line, "GET /repos/org/repo/commits/develop HTTP/1.1");
                        ("200 OK", format!(r#"{{"sha":"{base_sha}"}}"#))
                    }
                    1 | 2 => {
                        assert_eq!(request_line, "GET /repos/org/repo/issues/5 HTTP/1.1");
                        ("200 OK", issue_body.to_owned())
                    }
                    _ => {
                        worker_count.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(request_line, "POST /repos/org/repo/git/refs HTTP/1.1");
                        let json: serde_json::Value = serde_json::from_slice(body).unwrap();
                        assert_eq!(json["ref"], format!("refs/heads/orchestrator/{task_id}"));
                        assert_eq!(json["sha"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                        let Some((status, response_body)) = post_response.as_ref() else {
                            drop(stream);
                            observe_followup_posts(&listener, &worker_count);
                            return;
                        };
                        (*status, response_body.clone())
                    }
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
            }
            observe_followup_posts(&listener, &worker_count);
        });
        (address, worker, post_count)
    }

    fn pull_request_server(
        base_sha: &'static str,
        branch_sha: &'static str,
        default_branch: &'static str,
        issue_response: &'static str,
        post_status: Option<&'static str>,
        closes_issue: bool,
    ) -> (
        String,
        thread::JoinHandle<()>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let post_count = Arc::new(AtomicUsize::new(0));
        let worker_count = Arc::clone(&post_count);
        let worker = thread::spawn(move || {
            let task_id = uuid::Uuid::from_u128(1);
            let operation_id = uuid::Uuid::from_u128(2);
            let marker = format!("<!-- mipsorcu-operation:{operation_id} -->");
            let actual_default_branch = default_branch.split(':').next().unwrap_or(default_branch);
            let body = if actual_default_branch == "develop" {
                format!("Closes #5\n\n{marker}")
            } else {
                marker.clone()
            };
            let branch = format!("orchestrator/{task_id}");
            let pull = format!(
                r#"{{"number":7,"state":"open","merged":false,"merge_commit_sha":null,"body":{},"user":{{"login":"bot","id":9}},"base":{{"ref":"develop","sha":"{base_sha}","repo":{{"full_name":"org/repo"}}}},"head":{{"ref":"{branch}","sha":"{branch_sha}","repo":{{"full_name":"org/repo"}}}}}}"#,
                serde_json::to_string(&body).unwrap()
            );
            loop {
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(connection) => break connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                return;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let Ok(length) = stream.read(&mut chunk) else {
                        return;
                    };
                    if length == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..length]);
                    if request.len() > 16_384 {
                        return;
                    }
                    let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]);
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if request.len() >= header_end + 4 + content_length {
                        break;
                    }
                }
                let header_end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                let request_headers = String::from_utf8_lossy(&request[..header_end]);
                let request_line = request_headers.lines().next().unwrap_or_default();
                let request_body = &request[header_end + 4..];
                let (status, response_body) = match request_line {
                    "GET /repos/org/repo HTTP/1.1" => (
                        "200 OK",
                        format!(r#"{{"default_branch":"{actual_default_branch}"}}"#),
                    ),
                    "GET /repos/org/repo/commits/develop HTTP/1.1" => {
                        ("200 OK", format!(r#"{{"sha":"{base_sha}"}}"#))
                    }
                    "GET /repos/org/repo/issues/5 HTTP/1.1" => {
                        ("200 OK", issue_response.to_owned())
                    }
                    request_line
                        if request_line
                            == format!("GET /repos/org/repo/git/ref/heads/{branch} HTTP/1.1") =>
                    {
                        (
                            "200 OK",
                            format!(
                                r#"{{"ref":"refs/heads/{branch}","object":{{"sha":"{branch_sha}","type":"commit"}}}}"#
                            ),
                        )
                    }
                    "POST /repos/org/repo/pulls HTTP/1.1" => {
                        worker_count.fetch_add(1, Ordering::SeqCst);
                        let Ok(json) = serde_json::from_slice::<serde_json::Value>(request_body)
                        else {
                            return;
                        };
                        assert_eq!(json["title"], "Task for issue #5");
                        assert_eq!(json["body"], body);
                        assert_eq!(json["head"], branch);
                        assert_eq!(json["base"], "develop");
                        let Some(status) = post_status else {
                            drop(stream);
                            observe_followup_posts(&listener, &worker_count);
                            return;
                        };
                        if status != "201 Created" {
                            (status, "{}".to_owned())
                        } else {
                            (status, pull.clone())
                        }
                    }
                    request_line
                        if request_line.starts_with("GET /repos/org/repo/pulls?")
                            && request_line.contains("state=all")
                            && request_line.contains("head=org%3Aorchestrator%2F")
                            && request_line.contains("base=develop")
                            && request_line.contains("per_page=100") =>
                    {
                        (
                            "200 OK",
                            format!(
                                r#"[{{"number":7,"body":{}}}]"#,
                                serde_json::to_string(&body).unwrap()
                            ),
                        )
                    }
                    "GET /repos/org/repo/pulls/7 HTTP/1.1" => ("200 OK", pull.clone()),
                    "POST /graphql HTTP/1.1" => {
                        let request: serde_json::Value =
                            serde_json::from_slice(request_body).unwrap();
                        let query = request["query"].as_str().unwrap_or_default();
                        if query.contains("addCloseIssueReferences") {
                            worker_count.fetch_add(1, Ordering::SeqCst);
                            if default_branch == "main:ambiguous-link" {
                                drop(stream);
                                observe_followup_posts(&listener, &worker_count);
                                return;
                            }
                            if default_branch == "main:mutation-missing-payload" {
                                ("200 OK", r#"{"data":{}}"#.to_owned())
                            } else if default_branch == "main:mutation-partial-errors" {
                                (
                                    "200 OK",
                                    format!(
                                        r#"{{"data":{{"addCloseIssueReferences":{{"issue":{{"id":"ISSUE_NODE_5"}},"clientMutationId":"{}"}}}},"errors":[{{"message":"partial"}}]}}"#,
                                        request["variables"]["input"]["clientMutationId"]
                                            .as_str()
                                            .unwrap_or_default()
                                    ),
                                )
                            } else if default_branch == "main:mutation-missing-correlation" {
                                (
                                    "200 OK",
                                    r#"{"data":{"addCloseIssueReferences":{"issue":{"id":"ISSUE_NODE_5"},"clientMutationId":null}}}"#.to_owned(),
                                )
                            } else if default_branch == "main:mutation-wrong-correlation" {
                                (
                                    "200 OK",
                                    r#"{"data":{"addCloseIssueReferences":{"issue":{"id":"ISSUE_NODE_5"},"clientMutationId":"wrong"}}}"#.to_owned(),
                                )
                            } else {
                                let client_mutation_id =
                                    request["variables"]["input"]["clientMutationId"]
                                        .as_str()
                                        .unwrap_or_default();
                                let returned_issue_id = if default_branch == "main:foreign-issue-id"
                                {
                                    "ISSUE_NODE_FOREIGN"
                                } else {
                                    "ISSUE_NODE_5"
                                };
                                (
                                    "200 OK",
                                    format!(
                                        r#"{{"data":{{"addCloseIssueReferences":{{"issue":{{"id":"{returned_issue_id}"}},"clientMutationId":"{client_mutation_id}"}}}}}}"#
                                    ),
                                )
                            }
                        } else if query.contains("issue(number:$issue)") {
                            let repo_name = if default_branch == "main:foreign-repository" {
                                "org/foreign"
                            } else {
                                "org/repo"
                            };
                            let head_sha = if default_branch == "main:wrong-head" {
                                "cccccccccccccccccccccccccccccccccccccccc"
                            } else {
                                branch_sha
                            };
                            let head_repository = if default_branch == "main:fork-head" {
                                "org/fork"
                            } else {
                                "org/repo"
                            };
                            let base_repository = if default_branch == "main:wrong-base-repository"
                            {
                                "org/other"
                            } else {
                                "org/repo"
                            };
                            let (issue_id, pull_id) = match default_branch {
                                "main:missing-issue-id" => ("", "PULL_NODE_7"),
                                "main:missing-pull-id" => ("ISSUE_NODE_5", ""),
                                _ => ("ISSUE_NODE_5", "PULL_NODE_7"),
                            };
                            let issue_json = match default_branch {
                                "main:missing-issue" => "null".to_owned(),
                                "main:wrong-issue" => {
                                    r#"{"id":"ISSUE_NODE_6","number":6,"state":"OPEN"}"#.to_owned()
                                }
                                _ => format!(r#"{{"id":"{issue_id}","number":5,"state":"OPEN"}}"#),
                            };
                            (
                                "200 OK",
                                format!(
                                    r#"{{"data":{{"repository":{{"nameWithOwner":"{repo_name}","issue":{issue_json},"pullRequest":{{"id":"{pull_id}","number":7,"state":"OPEN","body":{},"headRepository":{{"nameWithOwner":"{head_repository}"}},"baseRepository":{{"nameWithOwner":"{base_repository}"}},"headRefName":"{branch}","headRefOid":"{head_sha}","baseRefName":"develop","baseRefOid":"{base_sha}","author":{{"login":"bot"}}}}}}}}}}"#,
                                    serde_json::to_string(&body).unwrap(),
                                ),
                            )
                        } else {
                            let nodes = if closes_issue {
                                r#"[{"number":5,"repository":{"nameWithOwner":"org/repo"}}]"#
                            } else {
                                "[]"
                            };
                            (
                                "200 OK",
                                format!(
                                    r#"{{"data":{{"repository":{{"nameWithOwner":"org/repo","pullRequest":{{"number":7,"closingIssuesReferences":{{"nodes":{nodes},"pageInfo":{{"hasNextPage":false}}}}}}}}}}}}"#
                                ),
                            )
                        }
                    }
                    _ => return,
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                    response_body.len()
                );
                if stream.write_all(response.as_bytes()).is_err() {
                    return;
                }
                if request_line == "POST /repos/org/repo/pulls HTTP/1.1" && status != "201 Created"
                {
                    observe_followup_posts(&listener, &worker_count);
                    return;
                }
            }
        });
        (address, worker, post_count)
    }

    fn observe_followup_posts(listener: &TcpListener, post_count: &std::sync::atomic::AtomicUsize) {
        use std::sync::atomic::Ordering;

        // This finite window catches immediate client replays, not later external retries.
        let deadline = std::time::Instant::now() + Duration::from_millis(200);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_millis(100)))
                        .unwrap();
                    let mut request = [0_u8; 2048];
                    let length = stream.read(&mut request).unwrap_or(0);
                    if String::from_utf8_lossy(&request[..length]).starts_with("POST ") {
                        post_count.fetch_add(1, Ordering::SeqCst);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return,
            }
        }
    }

    #[test]
    fn log_destination_rejects_untrusted_hosts_addresses_and_redirects() {
        let public: IpAddr = "1.1.1.1".parse().unwrap();
        let destination = TrustedLogDestination::new("logs.example", &[public]).unwrap();
        for host in [
            "localhost",
            "LOGS.example",
            "user@logs.example",
            "logs.example:443",
            "-bad.example",
            "1.1.1.1",
        ] {
            assert!(
                TrustedLogDestination::new(host, &[public]).is_err(),
                "{host}"
            );
        }
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            assert!(
                TrustedLogDestination::new("logs.example", &[ip.parse().unwrap()]).is_err(),
                "{ip}"
            );
        }
        assert!(TrustedLogDestination::new("logs.example", &[]).is_err());
        assert!(
            TrustedLogDestination::new("logs.example", &[public, "127.0.0.1".parse().unwrap()])
                .is_err()
        );
        assert!(
            TrustedLogDestination::new("logs.example", &["2606:4700:4700::1111".parse().unwrap()])
                .is_ok()
        );
        for value in [
            "http://logs.example/path",
            "https://other.example/path",
            "https://logs.example:444/path",
            "https://user@logs.example/path",
            "https://logs.example/path#fragment",
        ] {
            assert!(
                destination
                    .validate_url(&reqwest::Url::parse(value).unwrap())
                    .is_err(),
                "{value}"
            );
        }
        assert!(
            destination
                .validate_url(
                    &reqwest::Url::parse("https://logs.example/path?signature=redacted").unwrap()
                )
                .is_ok()
        );
    }

    #[tokio::test]
    async fn job_log_is_bounded_and_redacted() {
        let (root, worker) = mock(vec!["confidential log"]);
        let response = Client::new().get(&root).send().await.unwrap();
        let log = SensitiveJobLog(read_bounded_job_log(response).await.unwrap());
        worker.join().unwrap();
        assert_eq!(log.as_bytes(), b"confidential log");
        assert!(!format!("{log:?}").contains("confidential"));
        assert_eq!(
            log.cargo_failure_hint(),
            ", no recognized Cargo diagnostic in log"
        );

        let oversized = Box::leak("x".repeat(MAX_JOB_LOG_BYTES + 1).into_boxed_str());
        let (root, worker) = mock(vec![oversized]);
        let response = Client::new().get(&root).send().await.unwrap();
        assert_eq!(
            read_bounded_job_log(response).await,
            Err(GitHubError::ResponseTooLarge)
        );
        // The reader may close the connection as soon as the oversized length is known.
        let _ = worker.join();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 1024];
            let _ = stream.read(&mut request).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
            let chunk = vec![b'x'; 65536];
            for _ in 0..17 {
                if stream
                    .write_all(b"10000\r\n")
                    .and_then(|()| stream.write_all(&chunk))
                    .and_then(|()| stream.write_all(b"\r\n"))
                    .is_err()
                {
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n");
        });
        let response = Client::new().get(&root).send().await.unwrap();
        assert_eq!(
            read_bounded_job_log(response).await,
            Err(GitHubError::ResponseTooLarge)
        );
        worker.join().unwrap();

        let (root, worker) = mock_with_status("302 Found", vec![""]);
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let response = client.get(&root).send().await.unwrap();
        assert_eq!(
            read_bounded_job_log(response).await,
            Err(GitHubError::Unavailable)
        );
        worker.join().unwrap();
    }

    #[test]
    fn cargo_log_diagnostics_contain_only_fixed_hints() {
        let log = SensitiveJobLog(
            b"2026-01-01T01:02:03.0000000Z error[E0308]: private path or secret value\r\n\
              2026-01-01T01:02:04.0000000Z test result: FAILED. private test output\n"
                .to_vec(),
        );
        assert_eq!(
            log.cargo_failure_hint(),
            ", log hints: Rust compiler error and Rust test failure"
        );
        let malformed = SensitiveJobLog(b"error[Esecret]: arbitrary text\n\xff".to_vec());
        assert_eq!(
            malformed.cargo_failure_hint(),
            ", no recognized Cargo diagnostic in log"
        );
    }
    pub(crate) fn issue() -> &'static str {
        r#"{"number":5,"state":"open"}"#
    }
    fn base() -> &'static str {
        r#"{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#
    }
    fn advanced_base() -> &'static str {
        r#"{"sha":"cccccccccccccccccccccccccccccccccccccccc"}"#
    }
    fn later_base() -> &'static str {
        r#"{"sha":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}"#
    }
    fn pull() -> &'static str {
        r#"{"number":7,"state":"open","merged":false,"merge_commit_sha":null,"user":{"login":"bot","id":10},"base":{"ref":"develop","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repo":{"full_name":"org/repo"}},"head":{"ref":"orchestrator-0123","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","repo":{"full_name":"org/repo"}}}"#
    }
    fn merged_pull() -> &'static str {
        r#"{"number":7,"state":"closed","merged":true,"merge_commit_sha":"dddddddddddddddddddddddddddddddddddddddd","user":{"login":"bot","id":10},"base":{"ref":"develop","sha":"cccccccccccccccccccccccccccccccccccccccc","repo":{"full_name":"org/repo"}},"head":{"ref":"orchestrator-0123","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","repo":{"full_name":"org/repo"}}}"#
    }
    fn close_adapter() -> GitHubPolicy {
        GitHubPolicy::new(
            "org/repo",
            "develop",
            "org/repo",
            "orchestrator",
            "bot",
            vec![RequiredCheck::new("ci", 4).unwrap()],
            1,
        )
        .unwrap()
    }
    fn close_pull(task_id: uuid::Uuid, operation_id: uuid::Uuid) -> &'static str {
        close_pull_with_body(
            task_id,
            &format!("<!-- mipsorcu-operation:{operation_id} -->"),
        )
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn close_pull_for_operation(
        task_id: uuid::Uuid,
        operation_id: uuid::Uuid,
    ) -> &'static str {
        close_pull(task_id, operation_id)
    }
    fn close_pull_with_body(task_id: uuid::Uuid, body: &str) -> &'static str {
        close_pull_with_identity(
            task_id,
            body,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "dddddddddddddddddddddddddddddddddddddddd",
        )
    }
    fn close_pull_with_identity(
        task_id: uuid::Uuid,
        body: &str,
        head_sha: &str,
        merge_sha: &str,
    ) -> &'static str {
        let body = serde_json::to_string(body).unwrap();
        Box::leak(
            format!(
                r#"{{"number":7,"state":"closed","merged":true,"merge_commit_sha":"{merge_sha}","body":{body},"user":{{"login":"bot","id":10}},"base":{{"ref":"develop","sha":"cccccccccccccccccccccccccccccccccccccccc","repo":{{"full_name":"org/repo"}}}},"head":{{"ref":"orchestrator/{task_id}","sha":"{head_sha}","repo":{{"full_name":"org/repo"}}}}}}"#
            )
            .into_boxed_str(),
        )
    }
    fn open_merge_pull(task_id: uuid::Uuid, operation_id: uuid::Uuid) -> &'static str {
        let body =
            serde_json::to_string(&format!("<!-- mipsorcu-operation:{operation_id} -->")).unwrap();
        Box::leak(
            format!(
                r#"{{"number":7,"state":"open","merged":false,"merge_commit_sha":null,"body":{body},"user":{{"login":"bot","id":10}},"base":{{"ref":"develop","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repo":{{"full_name":"org/repo"}}}},"head":{{"ref":"orchestrator/{task_id}","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","repo":{{"full_name":"org/repo"}}}}}}"#
            )
            .into_boxed_str(),
        )
    }
    fn merge_open_observation(pull: &'static str) -> Vec<&'static str> {
        vec![
            base(),
            issue(),
            pull,
            linked_issue(),
            checks(),
            empty_statuses(),
            reviews(),
            pull,
            issue(),
            base(),
            checks(),
            empty_statuses(),
            reviews(),
            linked_issue(),
        ]
    }
    fn merge_open_observation_requests() -> Vec<&'static str> {
        vec![
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/issues/5 HTTP/1.1",
            "GET /repos/org/repo/pulls/7 HTTP/1.1",
            "POST /graphql HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/check-runs?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/status?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/pulls/7/reviews?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/pulls/7 HTTP/1.1",
            "GET /repos/org/repo/issues/5 HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/check-runs?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/status?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/pulls/7/reviews?per_page=100 HTTP/1.1",
            "POST /graphql HTTP/1.1",
        ]
    }

    const MERGE_RULES_REQUESTS: [&str; 4] = [
        "GET /repos/org/repo/rules/branches/develop?per_page=100 HTTP/1.1",
        "GET /repos/org/repo/rulesets/42?includes_parents=true HTTP/1.1",
        "GET /repos/org/repo/rules/branches/develop?per_page=100 HTTP/1.1",
        "GET /repos/org/repo/branches/develop/protection HTTP/1.1",
    ];

    const MERGE_TARGET_RULESET_REQUESTS: [&str; 4] = [
        "GET /repos/org/repo/rulesets/43?includes_parents=false HTTP/1.1",
        "GET /repos/org/repo HTTP/1.1",
        "GET /repos/org/repo/rules/branches/main?per_page=100 HTTP/1.1",
        "GET /repos/org/repo/rulesets/43?includes_parents=false HTTP/1.1",
    ];

    const MERGE_TARGET_EFFECTIVE: &str = r#"[{
        "type":"update","ruleset_id":43,"ruleset_source_type":"Repository",
        "ruleset_source":"org/repo","parameters":{"update_allows_fetch_and_merge":false}
    }]"#;

    const MERGE_TARGET_RULESET: &str = r#"{
        "id":43,"source_type":"Repository","source":"org/repo","target":"branch",
        "enforcement":"active",
        "conditions":{"ref_name":{"include":["~ALL"],"exclude":["refs/heads/develop"]}},
        "bypass_actors":[{"actor_type":"User","actor_id":18,"bypass_mode":"pull_request"}],
        "rules":[{"type":"update","parameters":{"update_allows_fetch_and_merge":false}}]
    }"#;

    const PERSONAL_REPOSITORY: &str = r#"{"full_name":"org/repo","owner":{"type":"User","id":18}}"#;
    const ORGANIZATION_REPOSITORY: &str =
        r#"{"full_name":"org/repo","owner":{"type":"Organization","id":18}}"#;

    fn merge_rules_parameters() -> [serde_json::Value; 2] {
        [
            serde_json::json!({
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": true,
                    "required_status_checks": [{"context": "ci", "integration_id": 4}]
                }
            }),
            serde_json::json!({
                "type": "pull_request",
                "parameters": {
                    "dismiss_stale_reviews_on_push": true,
                    "require_code_owner_review": false,
                    "require_last_push_approval": false,
                    "required_approving_review_count": 1,
                    "required_review_thread_resolution": false
                }
            }),
        ]
    }

    fn merge_rules_responses(
        rules: &[serde_json::Value],
        bypass_actors: Option<serde_json::Value>,
    ) -> [(&'static str, &'static str, &'static str); 4] {
        let mut effective = rules.to_vec();
        for rule in &mut effective {
            rule["ruleset_source_type"] = serde_json::json!("Repository");
            rule["ruleset_source"] = serde_json::json!("org/repo");
            rule["ruleset_id"] = serde_json::json!(42);
        }
        let mut detail = serde_json::json!({
            "id": 42,
            "source_type": "Repository",
            "source": "org/repo",
            "target": "branch",
            "enforcement": "active",
            "rules": rules
        });
        if let Some(bypass_actors) = bypass_actors {
            detail["bypass_actors"] = bypass_actors;
        }
        let effective = Box::leak(serde_json::to_string(&effective).unwrap().into_boxed_str());
        let detail = Box::leak(serde_json::to_string(&detail).unwrap().into_boxed_str());
        [
            ("200 OK", effective, ""),
            ("200 OK", detail, ""),
            ("200 OK", effective, ""),
            ("404 Not Found", "{}", ""),
        ]
    }

    fn merge_ready_observation(
        open: &'static str,
    ) -> [(&'static str, &'static str, &'static str); 10] {
        let [before, detail, after, classic] =
            merge_rules_responses(&merge_rules_parameters(), Some(serde_json::json!([])));
        [
            before,
            detail,
            after,
            classic,
            ("200 OK", MERGE_TARGET_RULESET, ""),
            ("200 OK", PERSONAL_REPOSITORY, ""),
            ("200 OK", MERGE_TARGET_EFFECTIVE, ""),
            ("200 OK", MERGE_TARGET_RULESET, ""),
            ("200 OK", base(), ""),
            ("200 OK", open, ""),
        ]
    }

    fn merge_requests_before_put() -> Vec<&'static str> {
        let mut requests = merge_open_observation_requests();
        requests.push("GET /repos/org/repo HTTP/1.1");
        requests.extend(MERGE_RULES_REQUESTS);
        requests.extend(MERGE_TARGET_RULESET_REQUESTS);
        requests.push("GET /repos/org/repo/commits/develop HTTP/1.1");
        requests.push("GET /repos/org/repo/pulls/7 HTTP/1.1");
        requests
    }
    pub(crate) fn close_observation(
        issue_response: &'static str,
        pull_response: &'static str,
    ) -> Vec<&'static str> {
        vec![
            advanced_base(),
            issue_response,
            pull_response,
            linked_issue(),
            r#"{"status":"identical"}"#,
            checks(),
            empty_statuses(),
            reviews(),
            pull_response,
            issue_response,
            advanced_base(),
            r#"{"status":"identical"}"#,
            checks(),
            empty_statuses(),
            reviews(),
            linked_issue(),
            r#"{"status":"ahead"}"#,
        ]
    }
    pub(crate) fn close_observation_requests() -> Vec<&'static str> {
        vec![
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/issues/5 HTTP/1.1",
            "GET /repos/org/repo/pulls/7 HTTP/1.1",
            "POST /graphql HTTP/1.1",
            "GET /repos/org/repo/compare/dddddddddddddddddddddddddddddddddddddddd...cccccccccccccccccccccccccccccccccccccccc HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/check-runs?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/status?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/pulls/7/reviews?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/pulls/7 HTTP/1.1",
            "GET /repos/org/repo/issues/5 HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/compare/dddddddddddddddddddddddddddddddddddddddd...cccccccccccccccccccccccccccccccccccccccc HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/check-runs?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/commits/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/status?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/pulls/7/reviews?per_page=100 HTTP/1.1",
            "POST /graphql HTTP/1.1",
            "GET /repos/org/repo/compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...cccccccccccccccccccccccccccccccccccccccc HTTP/1.1",
        ]
    }
    fn close_observation_requests_for(base_sha: &'static str) -> Vec<&'static str> {
        let mut requests = close_observation_requests();
        let comparison = Box::leak(
            format!(
                "GET /repos/org/repo/compare/dddddddddddddddddddddddddddddddddddddddd...{base_sha} HTTP/1.1"
            )
            .into_boxed_str(),
        );
        requests[4] = comparison;
        requests[11] = comparison;
        requests
    }
    pub(crate) fn closed_issue() -> &'static str {
        r#"{"number":5,"state":"closed"}"#
    }
    fn linked_issue() -> &'static str {
        r#"{"data":{"repository":{"nameWithOwner":"org/repo","pullRequest":{"number":7,"closingIssuesReferences":{"nodes":[{"number":5,"repository":{"nameWithOwner":"org/repo"}}],"pageInfo":{"hasNextPage":false}}}}}}"#
    }
    fn checks() -> &'static str {
        r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"success","app":{"id":4}}]}"#
    }
    fn failed_checks() -> &'static str {
        r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"failure","app":{"id":4},"check_suite":{"id":55}}]}"#
    }
    fn empty_statuses() -> &'static str {
        r#"{"state":"pending","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":0,"statuses":[]}"#
    }
    fn successful_status() -> &'static str {
        r#"{"state":"success","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":1,"statuses":[{"context":"ci","state":"success"}]}"#
    }
    fn reviews() -> &'static str {
        r#"[{"id":1,"state":"APPROVED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:00:00Z","user":{"login":"reviewer","id":20}}]"#
    }
    fn no_reviews() -> &'static str {
        "[]"
    }
    fn hundred_reviews() -> &'static str {
        Box::leak(format!("[{}]", (0..100).map(|index| format!(
            r#"{{"id":{},"state":"COMMENTED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:00:00Z","user":{{"login":"reviewer-{}","id":{}}}}}"#,
            index + 1, index + 1, index + 20
        )).collect::<Vec<_>>().join(",")).into_boxed_str())
    }
    fn actions_run() -> &'static str {
        r#"{"total_count":1,"workflow_runs":[{"id":77,"run_attempt":2,"check_suite_id":55,"event":"pull_request","head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","repository":{"full_name":"org/repo"},"pull_requests":[{"number":7,"base":{"ref":"develop","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","repo":{"id":1,"url":"__API_ROOT__/repos/org/repo","name":"repo"}},"head":{"ref":"orchestrator-0123","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","repo":{"id":1,"url":"__API_ROOT__/repos/org/repo","name":"repo"}}}]}]}"#
    }
    fn actions_run_target() -> &'static str {
        Box::leak(
            actions_run()
                .replace(
                    "\"event\":\"pull_request\"",
                    "\"event\":\"pull_request_target\"",
                )
                .into_boxed_str(),
        )
    }
    fn actions_jobs() -> &'static str {
        r#"{"total_count":1,"jobs":[{"id":999,"run_id":77,"run_attempt":2,"head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","check_run_url":"__API_ROOT__/repos/org/repo/check-runs/10","status":"completed","conclusion":"failure","name":"build job","steps":[{"number":1,"name":"setup","status":"completed","conclusion":"success"},{"number":2,"name":"test","status":"completed","conclusion":"failure"}]}]}"#
    }
    async fn observe_open_reviews_with(
        initial: &'static str,
        final_reviews: &'static str,
    ) -> Result<ObservedPullRequest, GitHubError> {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            empty_statuses(),
            initial,
            pull(),
            issue(),
            base(),
            checks(),
            empty_statuses(),
            final_reviews,
            linked_issue(),
        ]);
        let result = adapter(&root)
            .observe_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        result
    }
    fn failed_actions_prefix() -> Vec<&'static str> {
        vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            failed_checks(),
            empty_statuses(),
            reviews(),
            pull(),
            issue(),
            base(),
            failed_checks(),
            empty_statuses(),
            reviews(),
            linked_issue(),
            failed_checks(),
            empty_statuses(),
        ]
    }
    fn failed_actions_responses(run: &'static str) -> Vec<&'static str> {
        let mut responses = failed_actions_prefix();
        responses.extend([run, actions_jobs(), actions_jobs(), run]);
        responses.extend([failed_checks(), empty_statuses()]);
        responses.extend([
            base(),
            issue(),
            pull(),
            linked_issue(),
            failed_checks(),
            empty_statuses(),
            reviews(),
            pull(),
            issue(),
            base(),
            failed_checks(),
            empty_statuses(),
            reviews(),
            linked_issue(),
        ]);
        responses
    }

    pub(crate) async fn failed_actions_diagnostics_fixture() -> ActionsFailureSummary {
        let (root, worker) = mock(failed_actions_responses(actions_run()));
        let adapter = adapter(&root);
        let evidence = adapter
            .read_failed_actions_evidence(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
            )
            .await
            .unwrap();
        worker.join().unwrap();
        adapter
            .diagnose_failed_actions(evidence, None)
            .await
            .unwrap()
    }
    async fn verify_open_review_change(
        final_reviews: &'static str,
    ) -> Result<VerifiedPullRequest, GitHubError> {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            empty_statuses(),
            reviews(),
            pull(),
            issue(),
            base(),
            checks(),
            empty_statuses(),
            final_reviews,
            linked_issue(),
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        result
    }
    async fn verify_open_reviews(
        reviews: &'static str,
    ) -> Result<VerifiedPullRequest, GitHubError> {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            empty_statuses(),
            reviews,
            pull(),
            issue(),
            base(),
            checks(),
            empty_statuses(),
            reviews,
            linked_issue(),
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        result
    }
    async fn verify_open_statuses(
        initial_statuses: &'static str,
    ) -> Result<VerifiedPullRequest, GitHubError> {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            initial_statuses,
            reviews(),
            pull(),
            issue(),
            base(),
            checks(),
            initial_statuses,
            reviews(),
            linked_issue(),
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        result
    }
    async fn observe_open_ci(
        check_runs: &'static str,
        combined_status: &'static str,
    ) -> Result<ObservedPullRequest, GitHubError> {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            check_runs,
            combined_status,
            reviews(),
            pull(),
            issue(),
            base(),
            check_runs,
            combined_status,
            reviews(),
            linked_issue(),
        ]);
        let result = adapter(&root)
            .observe_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        result
    }
    fn adapter(root: &str) -> GitHubAdapter {
        GitHubAdapter::build(policy(), "test-token", root).unwrap()
    }

    #[tokio::test]
    async fn observes_develop_rulesets_and_keeps_bypass_and_classic_protection_unknowns() {
        let responses = vec![
            (
                "200 OK",
                r#"[{"type":"pull_request","ruleset_source_type":"Organization","ruleset_source":"org","ruleset_id":42},{"type":"required_status_checks","ruleset_source_type":"Organization","ruleset_source":"org","ruleset_id":42}]"#,
                "",
            ),
            (
                "200 OK",
                r#"{"id":42,"source_type":"Organization","source":"org","target":"branch","enforcement":"active","rules":[{"type":"pull_request"},{"type":"required_status_checks"},{"type":"additional_rule"}],"bypass_actors":[]}"#,
                "",
            ),
            (
                "200 OK",
                r#"[{"type":"pull_request","ruleset_source_type":"Organization","ruleset_source":"org","ruleset_id":42},{"type":"required_status_checks","ruleset_source_type":"Organization","ruleset_source":"org","ruleset_id":42}]"#,
                "",
            ),
            ("404 Not Found", "{}", ""),
        ];
        let expected = vec![
            "GET /repos/org/repo/rules/branches/develop?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/rulesets/42?includes_parents=true HTTP/1.1",
            "GET /repos/org/repo/rules/branches/develop?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/branches/develop/protection HTTP/1.1",
        ];
        let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
        let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
        worker.join().unwrap();

        assert_eq!(observation.branch, "develop");
        assert_eq!(observation.effective_rules.len(), 2);
        assert_eq!(observation.rulesets.len(), 1);
        assert_eq!(observation.rulesets[0].id, 42);
        assert_eq!(observation.rulesets[0].target, "branch");
        let debug = format!("{observation:?}");
        assert!(!debug.contains("Organization"));
        assert!(!debug.contains("required_status_checks"));
        assert!(!debug.contains("org"));
        assert_eq!(
            observation.rulesets[0].bypass_actors,
            BypassActorsObservation::KnownEmpty
        );
        assert_eq!(
            observation.classic_protection,
            ClassicBranchProtectionObservation::NotFound
        );
    }

    #[tokio::test]
    async fn projects_rule_parameters_without_exposing_raw_values_or_assuming_wildcards() {
        let responses = vec![
            (
                "200 OK",
                r#"[{"type":"pull_request","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{"allowed_merge_methods":["squash"],"dismiss_stale_reviews_on_push":true,"dismissal_restriction":{"enabled":true,"allowed_actors":[]},"require_code_owner_review":true,"require_last_push_approval":true,"required_approving_review_count":2,"required_review_thread_resolution":true,"required_reviewers":[{"file_patterns":["src/**"],"minimum_approvals":1,"reviewer":{"id":15,"type":"Team"}}]}},{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{"strict_required_status_checks_policy":true,"do_not_enforce_on_create":false,"required_status_checks":[{"context":"ci / unit","integration_id":7},{"context":"any app?","integration_id":-1},{"context":"legacy"},{"context":"null id","integration_id":null},{"context":"bad id","integration_id":"unknown"}]}}]"#,
                "",
            ),
            (
                "200 OK",
                r#"{"id":42,"source_type":"Repository","source":"org/repo","target":"branch","enforcement":"active","rules":[{"type":"pull_request","parameters":{"allowed_merge_methods":["squash"],"dismiss_stale_reviews_on_push":true,"dismissal_restriction":{"enabled":true,"allowed_actors":[]},"require_code_owner_review":true,"require_last_push_approval":true,"required_approving_review_count":2,"required_review_thread_resolution":true,"required_reviewers":[{"file_patterns":["src/**"],"minimum_approvals":1,"reviewer":{"id":15,"type":"Team"}}]}},{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"do_not_enforce_on_create":false,"required_status_checks":[{"context":"ci / unit","integration_id":7},{"context":"any app?","integration_id":-1},{"context":"legacy"},{"context":"null id","integration_id":null},{"context":"bad id","integration_id":"unknown"}]}}]}"#,
                "",
            ),
            (
                "200 OK",
                r#"[{"type":"pull_request","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{"allowed_merge_methods":["squash"],"dismiss_stale_reviews_on_push":true,"dismissal_restriction":{"enabled":true,"allowed_actors":[]},"require_code_owner_review":true,"require_last_push_approval":true,"required_approving_review_count":2,"required_review_thread_resolution":true,"required_reviewers":[{"file_patterns":["src/**"],"minimum_approvals":1,"reviewer":{"id":15,"type":"Team"}}]}},{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{"strict_required_status_checks_policy":true,"do_not_enforce_on_create":false,"required_status_checks":[{"context":"ci / unit","integration_id":7},{"context":"any app?","integration_id":-1},{"context":"legacy"},{"context":"null id","integration_id":null},{"context":"bad id","integration_id":"unknown"}]}}]"#,
                "",
            ),
            ("200 OK", "{}", ""),
        ];
        let expected = vec![
            "GET /repos/org/repo/rules/branches/develop?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/rulesets/42?includes_parents=true HTTP/1.1",
            "GET /repos/org/repo/rules/branches/develop?per_page=100 HTTP/1.1",
            "GET /repos/org/repo/branches/develop/protection HTTP/1.1",
        ];
        let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
        let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
        worker.join().unwrap();

        let rules = &observation.rulesets[0].rules;
        let status = rules
            .iter()
            .find_map(|rule| match &rule.parameters {
                RuleParametersObservation::RequiredStatusChecks(value) => Some(value),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            status.checks[0].integration_id,
            IntegrationIdObservation::Specific(7)
        );
        assert_eq!(
            status.checks[1].integration_id,
            IntegrationIdObservation::Unknown
        );
        assert_eq!(
            status.checks[2].integration_id,
            IntegrationIdObservation::Missing
        );
        assert_eq!(
            status.checks[3].integration_id,
            IntegrationIdObservation::Null
        );
        assert_eq!(
            status.checks[4].integration_id,
            IntegrationIdObservation::Unknown
        );
        assert_eq!(status.do_not_enforce_on_create, ObservedField::Known(false));

        let pull = rules
            .iter()
            .find_map(|rule| match &rule.parameters {
                RuleParametersObservation::PullRequest(value) => Some(value),
                _ => None,
            })
            .unwrap();
        assert_eq!(pull.required_approving_review_count, 2);
        assert_eq!(
            pull.require_extra_approval_for_unattributed_changes,
            ObservedField::Missing
        );
        assert_eq!(
            pull.allowed_merge_methods,
            ObservedField::Known(vec![MergeMethodObservation::Squash])
        );
        assert_eq!(
            pull.required_reviewers,
            ObservedField::Known(vec![RequiredReviewerObservation {
                reviewer_id: 15,
                file_patterns: vec!["src/**".to_owned()],
                minimum_approvals: 1,
            }])
        );

        let debug = format!("{:?}", observation.rulesets[0].rules);
        for private_value in ["ci / unit", "any app?", "src/**", "org/repo"] {
            assert!(!debug.contains(private_value));
        }
    }

    #[tokio::test]
    async fn unknown_rule_parameter_keys_make_the_affected_projection_unknown() {
        enum ExpectedProjection {
            Rule,
            DismissalRestriction,
            AllowedActorCount,
            RequiredReviewers,
        }

        let pull_parameters = || {
            serde_json::json!({
                "allowed_merge_methods": ["merge"],
                "dismiss_stale_reviews_on_push": true,
                "require_code_owner_review": false,
                "require_last_push_approval": false,
                "required_approving_review_count": 1,
                "required_review_thread_resolution": true,
            })
        };
        let required_status_parameters = || {
            serde_json::json!({
                "strict_required_status_checks_policy": true,
                "required_status_checks": [{"context": "ci / unit"}],
            })
        };

        let mut status_unknown_top_level = required_status_parameters();
        status_unknown_top_level["new_enforcement_policy"] = serde_json::json!(true);

        let mut status_unknown_check = required_status_parameters();
        status_unknown_check["required_status_checks"][0]["new_check_policy"] =
            serde_json::json!("restricted");

        let mut pull_unknown_top_level = pull_parameters();
        pull_unknown_top_level["new_review_policy"] = serde_json::json!(true);

        let mut pull_unknown_dismissal = pull_parameters();
        pull_unknown_dismissal["dismissal_restriction"] = serde_json::json!({
            "enabled": true,
            "allowed_actors": [],
            "new_dismissal_policy": "restricted",
        });

        let mut pull_unknown_allowed_actor = pull_parameters();
        pull_unknown_allowed_actor["dismissal_restriction"] = serde_json::json!({
            "enabled": true,
            "allowed_actors": [{"id": 15, "type": "Team", "new_actor_policy": true}],
        });

        let mut pull_unknown_required_reviewer = pull_parameters();
        pull_unknown_required_reviewer["required_reviewers"] = serde_json::json!([{
            "file_patterns": ["src/**"],
            "minimum_approvals": 1,
            "reviewer": {"id": 15, "type": "Team"},
            "new_reviewer_policy": true,
        }]);

        let mut pull_unknown_reviewer_identity = pull_parameters();
        pull_unknown_reviewer_identity["required_reviewers"] = serde_json::json!([{
            "file_patterns": ["src/**"],
            "minimum_approvals": 1,
            "reviewer": {"id": 15, "type": "Team", "new_identity_policy": true},
        }]);

        let cases = [
            (
                "required_status_checks",
                status_unknown_top_level,
                ExpectedProjection::Rule,
            ),
            (
                "required_status_checks",
                status_unknown_check,
                ExpectedProjection::Rule,
            ),
            (
                "pull_request",
                pull_unknown_top_level,
                ExpectedProjection::Rule,
            ),
            (
                "pull_request",
                pull_unknown_dismissal,
                ExpectedProjection::DismissalRestriction,
            ),
            (
                "pull_request",
                pull_unknown_allowed_actor,
                ExpectedProjection::AllowedActorCount,
            ),
            (
                "pull_request",
                pull_unknown_required_reviewer,
                ExpectedProjection::RequiredReviewers,
            ),
            (
                "pull_request",
                pull_unknown_reviewer_identity,
                ExpectedProjection::RequiredReviewers,
            ),
        ];

        for (rule_type, parameters, expected) in cases {
            let effective: &'static str = Box::leak(
                serde_json::to_string(&serde_json::json!([{
                    "type": rule_type,
                    "ruleset_source_type": "Repository",
                    "ruleset_source": "org/repo",
                    "ruleset_id": 42,
                    "parameters": parameters,
                }]))
                .unwrap()
                .into_boxed_str(),
            );
            let detail: &'static str = Box::leak(
                serde_json::to_string(&serde_json::json!({
                    "id": 42,
                    "source_type": "Repository",
                    "source": "org/repo",
                    "target": "branch",
                    "enforcement": "active",
                    "rules": [{"type": rule_type, "parameters": parameters}],
                    "bypass_actors": [],
                }))
                .unwrap()
                .into_boxed_str(),
            );
            let responses = vec![
                ("200 OK", effective, ""),
                ("200 OK", detail, ""),
                ("200 OK", effective, ""),
                ("404 Not Found", "{}", ""),
            ];
            let (root, worker) = mock_sequence(responses, false);
            let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
            worker.join().unwrap();

            let actual = &observation.rulesets[0].rules[0].parameters;
            match expected {
                ExpectedProjection::Rule => {
                    assert_eq!(*actual, RuleParametersObservation::Unknown);
                }
                ExpectedProjection::DismissalRestriction => {
                    let RuleParametersObservation::PullRequest(pull) = actual else {
                        panic!("known pull_request fields should remain projected");
                    };
                    assert_eq!(
                        pull.dismissal_restriction,
                        ObservedField::Unknown,
                        "unexpected projection for parameters: {parameters}"
                    );
                }
                ExpectedProjection::AllowedActorCount => {
                    let RuleParametersObservation::PullRequest(pull) = actual else {
                        panic!("known pull_request fields should remain projected");
                    };
                    let ObservedField::Known(restriction) = &pull.dismissal_restriction else {
                        panic!("known dismissal restriction should remain projected");
                    };
                    assert_eq!(restriction.allowed_actor_count, ObservedField::Unknown);
                }
                ExpectedProjection::RequiredReviewers => {
                    let RuleParametersObservation::PullRequest(pull) = actual else {
                        panic!("known pull_request fields should remain projected");
                    };
                    assert_eq!(pull.required_reviewers, ObservedField::Unknown);
                }
            }
        }
    }

    #[tokio::test]
    async fn missing_required_rule_parameters_are_unknown_not_empty_policy() {
        let responses = vec![
            (
                "200 OK",
                r#"[{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{}}]"#,
                "",
            ),
            (
                "200 OK",
                r#"{"id":42,"source_type":"Repository","source":"org/repo","target":"branch","enforcement":"active","rules":[{"type":"required_status_checks","parameters":{}}]}"#,
                "",
            ),
            (
                "200 OK",
                r#"[{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{}}]"#,
                "",
            ),
            ("404 Not Found", "{}", ""),
        ];
        let (root, worker) = mock_sequence(responses, false);
        let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
        worker.join().unwrap();

        assert_eq!(
            observation.rulesets[0].rules[0].parameters,
            RuleParametersObservation::Unknown
        );
    }

    #[tokio::test]
    async fn ruleset_null_or_missing_bypass_and_classic_failure_remain_unknown() {
        for bypass_field in ["", ",\"bypass_actors\":null"] {
            let detail = format!(
                "{{\"id\":42,\"source_type\":\"Repository\",\"source\":\"org/repo\",\"target\":\"branch\",\"enforcement\":\"active\",\"rules\":[{{\"type\":\"pull_request\"}}]{} }}",
                bypass_field
            );
            let detail: &'static str = Box::leak(detail.into_boxed_str());
            let responses = vec![
                (
                    "200 OK",
                    r#"[{"type":"pull_request","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42}]"#,
                    "",
                ),
                ("200 OK", detail, ""),
                (
                    "200 OK",
                    r#"[{"type":"pull_request","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42}]"#,
                    "",
                ),
                ("403 Forbidden", "{}", ""),
            ];
            let (root, worker) = mock_sequence(responses, false);
            let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
            worker.join().unwrap();
            assert_eq!(
                observation.rulesets[0].bypass_actors,
                BypassActorsObservation::Unknown
            );
            assert_eq!(
                observation.classic_protection,
                ClassicBranchProtectionObservation::Unknown
            );
        }
    }

    #[tokio::test]
    async fn classic_protection_200_is_present_and_keeps_only_field_names() {
        let responses = vec![
            ("200 OK", "[]", ""),
            ("200 OK", "[]", ""),
            (
                "200 OK",
                r#"{"enforce_admins":{"enabled":true},"required_status_checks":{}}"#,
                "",
            ),
        ];
        let (root, worker) = mock_sequence(responses, false);
        let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
        worker.join().unwrap();

        assert_eq!(
            observation.classic_protection,
            ClassicBranchProtectionObservation::Present {
                fields: vec!["required_status_checks", "enforce_admins"]
            }
        );
    }

    #[tokio::test]
    async fn classic_protection_empty_or_unrecognized_200_is_unknown() {
        for body in ["{}", r#"{"unrecognized_field":true}"#] {
            let (root, worker) = mock_sequence(
                vec![
                    ("200 OK", "[]", ""),
                    ("200 OK", "[]", ""),
                    ("200 OK", body, ""),
                ],
                false,
            );
            let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
            worker.join().unwrap();
            assert_eq!(
                observation.classic_protection,
                ClassicBranchProtectionObservation::Unknown
            );
        }
    }

    #[tokio::test]
    async fn develop_rule_observation_rejects_effective_rules_changed_during_read() {
        let responses = vec![
            ("200 OK", "[]", ""),
            (
                "200 OK",
                r#"[{"type":"pull_request","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42}]"#,
                "",
            ),
        ];
        let (root, worker) = mock_sequence(responses, false);
        assert_eq!(
            adapter(&root)
                .observe_develop_branch_rules()
                .await
                .unwrap_err(),
            GitHubError::IncompleteEvidence
        );
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn develop_rule_observation_compares_parameters_before_after_and_with_detail() {
        let initial = r#"[{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{"required_approving_review_count":1}}]"#;
        let detail = r#"{"id":42,"source_type":"Repository","source":"org/repo","target":"branch","enforcement":"active","rules":[{"type":"required_status_checks","parameters":{"required_approving_review_count":1}},{"type":"additional_rule"}]}"#;
        let changed = r#"[{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{"required_approving_review_count":2}}]"#;
        let responses = vec![
            ("200 OK", initial, ""),
            ("200 OK", detail, ""),
            ("200 OK", changed, ""),
        ];
        let (root, worker) = mock_sequence(responses, false);
        assert_eq!(
            adapter(&root)
                .observe_develop_branch_rules()
                .await
                .unwrap_err(),
            GitHubError::IncompleteEvidence
        );
        worker.join().unwrap();

        for (effective_parameters, detail_parameters) in [
            ("", ",\"parameters\":null"),
            (",\"parameters\":null", ""),
            (
                ",\"parameters\":{\"required_approving_review_count\":1}",
                ",\"parameters\":{\"required_approving_review_count\":2}",
            ),
        ] {
            let effective = format!(
                "[{{\"type\":\"required_status_checks\",\"ruleset_source_type\":\"Repository\",\"ruleset_source\":\"org/repo\",\"ruleset_id\":42{effective_parameters}}}]"
            );
            let detail = format!(
                "{{\"id\":42,\"source_type\":\"Repository\",\"source\":\"org/repo\",\"target\":\"branch\",\"enforcement\":\"active\",\"rules\":[{{\"type\":\"required_status_checks\"{detail_parameters}}}]}}"
            );
            let effective: &'static str = Box::leak(effective.into_boxed_str());
            let detail: &'static str = Box::leak(detail.into_boxed_str());
            let (root, worker) = mock_sequence(
                vec![("200 OK", effective, ""), ("200 OK", detail, "")],
                false,
            );
            assert_eq!(
                adapter(&root)
                    .observe_develop_branch_rules()
                    .await
                    .unwrap_err(),
                GitHubError::IncompleteEvidence
            );
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn develop_rule_observation_rejects_non_object_bypass_actors() {
        for actor in [
            "7",
            "{}",
            r#"{"actor_type":7}"#,
            r#"{"actor_type":"Team","actor_id":"2"}"#,
        ] {
            let detail = Box::leak(
                format!(
                    r#"{{"id":42,"source_type":"Repository","source":"org/repo","target":"branch","enforcement":"active","rules":[{{"type":"pull_request"}}],"bypass_actors":[{actor}]}}"#
                )
                .into_boxed_str(),
            );
            let responses = vec![
                (
                    "200 OK",
                    r#"[{"type":"pull_request","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42}]"#,
                    "",
                ),
                ("200 OK", detail, ""),
            ];
            let (root, worker) = mock_sequence(responses, false);
            assert_eq!(
                adapter(&root)
                    .observe_develop_branch_rules()
                    .await
                    .unwrap_err(),
                GitHubError::InvalidResponse
            );
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn develop_rule_observation_debug_never_contains_rule_parameters() {
        let effective = r#"[{"type":"required_status_checks","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42,"parameters":{"contexts":["private-marker"]}}]"#;
        let detail = r#"{"id":42,"source_type":"Repository","source":"org/repo","target":"branch","enforcement":"active","rules":[{"type":"required_status_checks","parameters":{"contexts":["private-marker"]}}]}"#;
        let responses = vec![
            ("200 OK", effective, ""),
            ("200 OK", detail, ""),
            ("200 OK", effective, ""),
            ("404 Not Found", "{}", ""),
        ];
        let (root, worker) = mock_sequence(responses, false);
        let observation = adapter(&root).observe_develop_branch_rules().await.unwrap();
        worker.join().unwrap();

        let debug = format!("{observation:?}");
        assert!(!debug.contains("private-marker"));
        assert!(!debug.contains("contexts"));
    }

    #[tokio::test]
    async fn develop_rule_observation_rejects_control_and_oversized_metadata() {
        let oversized_source = "x".repeat(MAX_GITHUB_METADATA_VALUE_BYTES + 1);
        for source in ["org\nrepo", oversized_source.as_str()] {
            let response = Box::leak(
                format!(
                    "[{{\"type\":\"pull_request\",\"ruleset_source_type\":\"Repository\",\"ruleset_source\":{},\"ruleset_id\":42}}]",
                    serde_json::to_string(source).unwrap()
                )
                .into_boxed_str(),
            );
            let (root, worker) = mock_sequence(vec![("200 OK", response, "")], false);
            assert_eq!(
                adapter(&root)
                    .observe_develop_branch_rules()
                    .await
                    .unwrap_err(),
                GitHubError::InvalidResponse
            );
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn develop_rule_observation_rejects_page_boundaries_and_invalid_ruleset_identity() {
        let hundred_rules = Box::leak(
            format!(
                "[{}]",
                (0..100)
                    .map(|index| format!(
                        r#"{{"type":"rule-{index}","ruleset_source_type":"Repository","ruleset_source":"org/repo","ruleset_id":42}}"#
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
            .into_boxed_str(),
        );
        for (body, headers, followup, expected_error) in [
            (
                r#"[]"#,
                "Link: <https://api.github.com/next>; rel=\"next\"\r\n",
                None,
                GitHubError::IncompleteEvidence,
            ),
            (hundred_rules, "", None, GitHubError::IncompleteEvidence),
            (
                r#"[{"type":"pull_request","ruleset_source_type":"Repository","ruleset_source":"other/repo","ruleset_id":42}]"#,
                "",
                Some(
                    r#"{"id":42,"source_type":"Repository","source":"org/repo","target":"branch","enforcement":"active","rules":[]}"#,
                ),
                GitHubError::IncompleteEvidence,
            ),
        ] {
            let mut responses = vec![("200 OK", body, headers)];
            if let Some(detail) = followup {
                responses.push(("200 OK", detail, ""));
            }
            let (root, worker) = mock_sequence(responses, false);
            assert_eq!(
                adapter(&root)
                    .observe_develop_branch_rules()
                    .await
                    .unwrap_err(),
                expected_error
            );
            worker.join().unwrap();
        }
    }

    fn operation_marker() -> (uuid::Uuid, String) {
        let id = uuid::Uuid::from_u128(1);
        (id, format!("<!-- mipsorcu-operation:{id} -->"))
    }

    fn candidate_pull(
        number: u64,
        branch: &str,
        base_sha: &str,
        head_sha: &str,
        body: &str,
    ) -> &'static str {
        Box::leak(
            format!(
                r#"{{"number":{number},"state":"open","merged":false,"merge_commit_sha":null,"body":{},"user":{{"login":"bot","id":10}},"base":{{"ref":"develop","sha":"{base_sha}","repo":{{"full_name":"org/repo"}}}},"head":{{"ref":"{branch}","sha":"{head_sha}","repo":{{"full_name":"org/repo"}}}}}}"#,
                serde_json::to_string(body).unwrap()
            )
            .into_boxed_str(),
        )
    }

    fn candidate_list(number: u64, body: &str) -> &'static str {
        Box::leak(
            format!(
                r#"[{{"number":{number},"body":{}}}]"#,
                serde_json::to_string(body).unwrap()
            )
            .into_boxed_str(),
        )
    }

    fn full_candidate_page(body: &str) -> &'static str {
        let entry = candidate_list(7, body);
        let entry = &entry[1..entry.len() - 1];
        let page = format!(
            "[{}]",
            std::iter::repeat_n(entry, 100)
                .collect::<Vec<_>>()
                .join(",")
        );
        Box::leak(page.into_boxed_str())
    }

    fn candidate_lookup_responses(
        pull: &'static str,
        final_pull: &'static str,
        marker: &str,
        final_list: &'static str,
    ) -> Vec<(&'static str, &'static str, &'static str)> {
        vec![
            ("200 OK", base(), ""),
            ("200 OK", issue(), ""),
            ("200 OK", candidate_list(7, marker), ""),
            ("200 OK", final_pull, ""),
            ("200 OK", linked_issue(), ""),
            ("200 OK", final_list, ""),
            ("200 OK", pull, ""),
            ("200 OK", linked_issue(), ""),
            ("200 OK", issue(), ""),
            ("200 OK", base(), ""),
        ]
    }

    fn merge_intent_fixture() -> MergeIntent {
        MergeIntent {
            task_id: uuid::Uuid::from_u128(0x1234),
            repository: "org/repo".to_owned(),
            issue_number: 5,
            pull_number: 7,
            base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            head_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            attempt: 1,
            creation_request_hash: [7; 32],
            creation_link_mode: None,
        }
    }

    fn merge_intent_observation_requests() -> Vec<&'static str> {
        let mut requests = close_observation_requests();
        requests.pop();
        requests.push(
            "GET /repos/org/repo/compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...dddddddddddddddddddddddddddddddddddddddd HTTP/1.1",
        );
        requests
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn merge_recovery_test_server(
        task_id: uuid::Uuid,
    ) -> (String, thread::JoinHandle<()>) {
        let marker = PullRequestIntent::key(task_id);
        let open = open_merge_pull(task_id, marker);
        let mut responses: Vec<_> = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect();
        responses.push(("200 OK", r#"{"default_branch":"main"}"#, ""));
        responses.extend(merge_ready_observation(open));
        // The simulated service now observes a merged PR even though its reply was inconclusive.
        responses.push(("503 Service Unavailable", "{}", ""));
        responses.extend(
            close_observation(closed_issue(), close_pull(task_id, marker))
                .into_iter()
                .map(|body| ("200 OK", body, "")),
        );
        let mut requests = merge_requests_before_put();
        requests.push("PUT /repos/org/repo/pulls/7/merge HTTP/1.1");
        requests.extend(merge_intent_observation_requests());
        mock_sequence_checked_with_exhaustion(
            responses,
            false,
            Some(requests),
            true,
            Duration::from_secs(15),
        )
    }

    #[tokio::test]
    async fn merge_intent_reconciliation_proves_exact_merged_pull_without_writes() {
        let intent = merge_intent_fixture();
        let pull = close_pull(intent.task_id, PullRequestIntent::key(intent.task_id));
        let responses = close_observation(issue(), pull)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        let (root, worker) =
            mock_sequence_checked_exact(responses, false, merge_intent_observation_requests());
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let verified = adapter
            .verify_merge_intent(&intent, IssueExpectation::Open)
            .await
            .unwrap();
        worker.join().unwrap();

        assert!(verified.intent() == &intent);
        assert_eq!(
            verified.merge_sha(),
            "dddddddddddddddddddddddddddddddddddddddd"
        );
    }

    #[tokio::test]
    async fn merge_intent_reconciliation_rejects_missing_formal_approval() {
        let intent = merge_intent_fixture();
        let pull = close_pull(intent.task_id, PullRequestIntent::key(intent.task_id));
        let mut responses = close_observation(issue(), pull)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses[7] = ("200 OK", no_reviews(), "");
        responses[14] = ("200 OK", no_reviews(), "");
        responses.pop();
        let mut requests = merge_intent_observation_requests();
        requests.pop();
        let (root, worker) = mock_sequence_checked_exact(responses, false, requests);
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let result = adapter
            .verify_merge_intent(&intent, IssueExpectation::Open)
            .await;
        worker.join().unwrap();

        assert_eq!(result.err(), Some(GitHubError::ReviewsInsufficient));
    }

    #[test]
    fn merge_policy_identity_covers_refs_checks_providers_and_approval_threshold() {
        let identity = serde_json::to_value(close_adapter().merge_policy_identity()).unwrap();
        assert_eq!(
            identity,
            serde_json::json!([
                "org/repo",
                "develop",
                "org/repo",
                "orchestrator",
                "bot",
                [["ci", 4]],
                1
            ])
        );
    }

    #[tokio::test]
    async fn observes_one_stable_pull_request_candidate_without_granting_authority() {
        let (operation_id, marker) = operation_marker();
        let pull = candidate_pull(
            7,
            "orchestrator-0123",
            &"a".repeat(40),
            &"b".repeat(40),
            &marker,
        );
        let responses = candidate_lookup_responses(pull, pull, &marker, candidate_list(7, &marker));
        let (root, worker) = mock_sequence_checked(
            responses,
            false,
            Some(vec![
                "GET /repos/org/repo/commits/develop HTTP/1.1",
                "GET /repos/org/repo/issues/5 HTTP/1.1",
                "GET /repos/org/repo/pulls?state=all&head=org%3Aorchestrator-0123&base=develop&per_page=100 HTTP/1.1",
                "GET /repos/org/repo/pulls/7 HTTP/1.1",
                "POST /graphql HTTP/1.1",
                "GET /repos/org/repo/pulls?state=all&head=org%3Aorchestrator-0123&base=develop&per_page=100 HTTP/1.1",
                "GET /repos/org/repo/pulls/7 HTTP/1.1",
                "POST /graphql HTTP/1.1",
                "GET /repos/org/repo/issues/5 HTTP/1.1",
                "GET /repos/org/repo/commits/develop HTTP/1.1",
            ]),
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Ok(7));
    }

    #[tokio::test]
    async fn candidate_observation_rejects_wrong_pr_or_additional_issue_in_closing_references() {
        let (operation_id, marker) = operation_marker();
        let pull = candidate_pull(
            7,
            "orchestrator-0123",
            &"a".repeat(40),
            &"b".repeat(40),
            &marker,
        );
        let mut wrong_pull: serde_json::Value = serde_json::from_str(linked_issue()).unwrap();
        wrong_pull["data"]["repository"]["pullRequest"]["number"] = serde_json::json!(8);
        let mut extra_issue: serde_json::Value = serde_json::from_str(linked_issue()).unwrap();
        extra_issue["data"]["repository"]["pullRequest"]["closingIssuesReferences"]["nodes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"number":6,"repository":{"nameWithOwner":"org/repo"}}));

        for (response, expected) in [
            (wrong_pull, GitHubError::InvalidResponse),
            (extra_issue, GitHubError::IssuePullMismatch),
        ] {
            let body = Box::leak(response.to_string().into_boxed_str());
            let (root, worker) = mock_sequence(
                vec![
                    ("200 OK", base(), ""),
                    ("200 OK", issue(), ""),
                    ("200 OK", candidate_list(7, &marker), ""),
                    ("200 OK", pull, ""),
                    ("200 OK", body, ""),
                ],
                false,
            );
            assert_eq!(
                adapter(&root)
                    .observe_pull_request_candidate(
                        5,
                        operation_id,
                        &"a".repeat(40),
                        "orchestrator-0123",
                        &"b".repeat(40),
                    )
                    .await,
                Err(expected)
            );
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn candidate_observation_rejects_wrong_identity_and_duplicate_markers() {
        let (operation_id, marker) = operation_marker();
        let wrong = candidate_pull(
            7,
            "orchestrator-other",
            &"a".repeat(40),
            &"b".repeat(40),
            &marker,
        );
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", candidate_list(7, &marker), ""),
                ("200 OK", wrong, ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::RepositoryMismatch));

        let wrong_number = candidate_pull(
            8,
            "orchestrator-0123",
            &"a".repeat(40),
            &"b".repeat(40),
            &marker,
        );
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", candidate_list(7, &marker), ""),
                ("200 OK", wrong_number, ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::InvalidResponse));

        let one_entry = candidate_list(7, &marker);
        let two_entry = candidate_list(8, &marker);
        let list = Box::leak(
            format!(
                "[{},{}]",
                &one_entry[1..one_entry.len() - 1],
                &two_entry[1..two_entry.len() - 1]
            )
            .into_boxed_str(),
        );
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", list, ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::AmbiguousPullCandidate));

        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", "[]", ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::PullCandidateNotFound));

        let list_missing_body = Box::leak(
            format!(
                r#"[{{"number":7}},{{"number":8,"body":{}}}]"#,
                serde_json::to_string(&marker).unwrap()
            )
            .into_boxed_str(),
        );
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", list_missing_body, ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::InvalidResponse));

        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", full_candidate_page(&marker), ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::IncompleteEvidence));
    }

    #[tokio::test]
    async fn candidate_observation_requires_list_and_detail_bodies_to_match() {
        let (operation_id, marker) = operation_marker();
        let base_sha = "a".repeat(40);
        let head_sha = "b".repeat(40);
        let list_body = format!("{marker}\nlist body");
        let detail_body = format!("{marker}\ndifferent body");
        let detail = candidate_pull(7, "orchestrator-0123", &base_sha, &head_sha, &detail_body);
        let list = candidate_list(7, &list_body);
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", list, ""),
                ("200 OK", detail, ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &base_sha,
                "orchestrator-0123",
                &head_sha,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::InvalidResponse));

        let first_body = format!("{marker}\nfirst body");
        let changed_body = format!("{marker}\nchanged after recheck");
        let first = candidate_pull(7, "orchestrator-0123", &base_sha, &head_sha, &first_body);
        let latest = candidate_pull(7, "orchestrator-0123", &base_sha, &head_sha, &changed_body);
        let stable_list = candidate_list(7, &first_body);
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", stable_list, ""),
                ("200 OK", first, ""),
                ("200 OK", linked_issue(), ""),
                ("200 OK", stable_list, ""),
                ("200 OK", latest, ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &base_sha,
                "orchestrator-0123",
                &head_sha,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn candidate_observation_rejects_pagination_duplicate_body_marker_and_stale_pr() {
        let (operation_id, marker) = operation_marker();
        let one = candidate_pull(
            7,
            "orchestrator-0123",
            &"a".repeat(40),
            &"b".repeat(40),
            &marker,
        );
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                (
                    "200 OK",
                    candidate_list(7, &marker),
                    "Link: <http://127.0.0.1/next>; rel=\"next\"\r\n",
                ),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::IncompleteEvidence));

        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                (
                    "200 OK",
                    candidate_list(7, &format!("{marker}{marker}")),
                    "",
                ),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::InvalidResponse));

        let other_operation = uuid::Uuid::from_u128(2);
        let multiple_markers = format!("{marker}\n<!-- mipsorcu-operation:{other_operation} -->");
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", candidate_list(7, &multiple_markers), ""),
            ],
            false,
        );
        assert_eq!(
            adapter(&root)
                .observe_pull_request_candidate(
                    5,
                    operation_id,
                    &"a".repeat(40),
                    "orchestrator-0123",
                    &"b".repeat(40),
                )
                .await,
            Err(GitHubError::InvalidResponse)
        );
        worker.join().unwrap();

        let changed = candidate_pull(
            7,
            "orchestrator-0123",
            &"a".repeat(40),
            &"c".repeat(40),
            &marker,
        );
        let (root, worker) = mock_sequence(
            vec![
                ("200 OK", base(), ""),
                ("200 OK", issue(), ""),
                ("200 OK", candidate_list(7, &marker), ""),
                ("200 OK", one, ""),
                ("200 OK", linked_issue(), ""),
                ("200 OK", candidate_list(7, &marker), ""),
                ("200 OK", changed, ""),
            ],
            false,
        );
        let result = adapter(&root)
            .observe_pull_request_candidate(
                5,
                operation_id,
                &"a".repeat(40),
                "orchestrator-0123",
                &"b".repeat(40),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn api_failure_rejects_evidence_without_exposing_response_body() {
        let (root, worker) = mock_with_status("503 Service Unavailable", vec!["sensitive-fixture"]);
        let result = adapter(&root)
            .verify_issue(5, IssueExpectation::Open, None)
            .await;
        worker.join().unwrap();
        let error = result.unwrap_err();
        assert_eq!(error, GitHubError::Unavailable);
        assert!(!format!("{error:?}").contains("sensitive-fixture"));
    }

    #[tokio::test]
    async fn verifies_current_issue_pull_checks_and_reviews_using_mock_http() {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            empty_statuses(),
            reviews(),
            pull(),
            issue(),
            base(),
            checks(),
            empty_statuses(),
            reviews(),
            linked_issue(),
        ]);
        let verified = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await
            .unwrap();
        worker.join().unwrap();
        assert_eq!(verified.approval_count, 1);
        assert!(verified.approvals_satisfied);
        assert_eq!(verified.require_approvals(), Ok(()));
        assert_eq!(verified.pull_state, PullStatus::Open);
    }

    #[tokio::test]
    async fn rejects_closing_reference_removed_during_final_evidence_refresh() {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            empty_statuses(),
            reviews(),
            pull(),
            issue(),
            base(),
            checks(),
            empty_statuses(),
            reviews(),
            r#"{"data":{"repository":{"nameWithOwner":"org/repo","pullRequest":{"number":7,"closingIssuesReferences":{"nodes":[],"pageInfo":{"hasNextPage":false}}}}}}"#,
        ]);
        let result = adapter(&root)
            .observe_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn rejects_required_ci_evidence_that_changes_during_final_pr_recheck() {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            successful_status(),
            reviews(),
            pull(),
            issue(),
            base(),
            checks(),
            empty_statuses(),
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert!(matches!(result, Err(GitHubError::StaleRevision)));

        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            successful_status(),
            reviews(),
            pull(),
            issue(),
            base(),
            r#"{"total_count":1,"check_runs":[{"id":11,"name":"ci","status":"completed","conclusion":"failure","app":{"id":4}}]}"#,
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::ChecksNotSuccessful));
    }

    #[tokio::test]
    async fn same_named_legacy_status_must_succeed_but_absent_context_is_allowed() {
        let no_legacy_status = verify_open_statuses(empty_statuses()).await.unwrap();
        assert_eq!(no_legacy_status.pull_state, PullStatus::Open);

        let successful_legacy_status = verify_open_statuses(
            r#"{"state":"success","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":1,"statuses":[{"context":"ci","state":"success"}]}"#,
        )
        .await;
        assert!(successful_legacy_status.is_ok());

        let case_variant_failure = verify_open_statuses(
            r#"{"state":"failure","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":1,"statuses":[{"context":"CI","state":"failure"}]}"#,
        )
        .await;
        assert_eq!(case_variant_failure, Err(GitHubError::ChecksNotSuccessful));

        for state in ["failure", "error", "pending"] {
            let body = match state {
                "failure" => {
                    r#"{"state":"failure","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":1,"statuses":[{"context":"ci","state":"failure"}]}"#
                }
                "error" => {
                    r#"{"state":"failure","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":1,"statuses":[{"context":"ci","state":"error"}]}"#
                }
                _ => {
                    r#"{"state":"pending","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":1,"statuses":[{"context":"ci","state":"pending"}]}"#
                }
            };
            assert_eq!(
                verify_open_statuses(body).await,
                Err(GitHubError::ChecksNotSuccessful),
                "legacy status state {state} must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn combined_status_rejects_duplicate_missing_or_stale_evidence() {
        let duplicate = verify_open_statuses(
            r#"{"state":"success","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":2,"statuses":[{"context":"ci","state":"success"},{"context":"ci","state":"success"}]}"#,
        )
        .await;
        assert_eq!(duplicate, Err(GitHubError::AmbiguousCheck));

        let incomplete = verify_open_statuses(
            r#"{"state":"success","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","total_count":2,"statuses":[{"context":"other","state":"success"}]}"#,
        )
        .await;
        assert_eq!(incomplete, Err(GitHubError::IncompleteEvidence));

        let stale = verify_open_statuses(
            r#"{"state":"success","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","total_count":0,"statuses":[]}"#,
        )
        .await;
        assert_eq!(stale, Err(GitHubError::InvalidResponse));

        let missing = verify_open_statuses(
            r#"{"state":"pending","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","statuses":[]}"#,
        )
        .await;
        assert_eq!(missing, Err(GitHubError::InvalidResponse));
    }

    #[tokio::test]
    async fn combined_status_rejects_pagination_without_fetching_another_page() {
        let (root, worker) = mock_with_headers(
            "200 OK",
            vec![
                (base(), ""),
                (issue(), ""),
                (pull(), ""),
                (linked_issue(), ""),
                (checks(), ""),
                (
                    empty_statuses(),
                    "Link: <http://127.0.0.1/next>; rel=\"next\"\r\n",
                ),
            ],
        );
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::IncompleteEvidence));
    }

    #[tokio::test]
    async fn check_run_pagination_is_incomplete_and_cannot_be_observed_as_passed() {
        let (root, worker) = mock_with_headers(
            "200 OK",
            vec![
                (base(), ""),
                (issue(), ""),
                (pull(), ""),
                (linked_issue(), ""),
                (checks(), "Link: <http://127.0.0.1/next>; rel=next\r\n"),
            ],
        );
        let result = adapter(&root)
            .observe_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::IncompleteEvidence));
    }

    #[tokio::test]
    async fn combined_status_rejects_oversized_response() {
        let oversized = Box::leak(
            format!(
                "{{\"state\":\"success\",\"sha\":\"{}\",\"total_count\":0,\"statuses\":[],\"padding\":\"{}\"}}",
                "b".repeat(40),
                "x".repeat(MAX_RESPONSE_BYTES)
            )
            .into_boxed_str(),
        );
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            oversized,
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::ResponseTooLarge));
    }

    #[tokio::test]
    async fn reports_missing_approval_before_review_but_merge_gate_rejects_it() {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            checks(),
            empty_statuses(),
            "[]",
            pull(),
            issue(),
            base(),
            checks(),
            empty_statuses(),
            "[]",
            linked_issue(),
        ]);
        let verified = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await
            .unwrap();
        worker.join().unwrap();
        assert_eq!(verified.approval_count, 0);
        assert!(!verified.approvals_satisfied);
        assert_eq!(
            verified.require_approvals(),
            Err(GitHubError::ReviewsInsufficient)
        );
    }

    #[tokio::test]
    async fn rejects_review_evidence_at_page_limit_before_and_after_refresh() {
        let page_limit = hundred_reviews();
        assert_eq!(
            observe_open_reviews_with(page_limit, reviews()).await,
            Err(GitHubError::IncompleteEvidence)
        );
        assert_eq!(
            observe_open_reviews_with("[]", page_limit).await,
            Err(GitHubError::IncompleteEvidence)
        );
    }

    #[tokio::test]
    async fn rejects_any_link_header_without_parsing_or_following_it() {
        for headers in [
            "Link: <http://example.invalid/?page=2>; rel=\"next\"\r\n",
            "Link: malformed pagination metadata\r\nLink: <http://example.invalid/>; rel=\"last\"\r\n",
        ] {
            let (root, worker) = mock_with_headers("200 OK", vec![(base(), headers)]);
            let result = adapter(&root)
                .verify_issue(5, IssueExpectation::Open, None)
                .await;
            worker.join().unwrap();
            assert_eq!(result, Err(GitHubError::IncompleteEvidence));
        }
    }

    #[tokio::test]
    async fn reads_failed_actions_job_and_steps_bound_to_run_attempt_and_check_url() {
        for run in [actions_run(), actions_run_target()] {
            let (root, worker) = mock(failed_actions_responses(run));
            let evidence = adapter(&root)
                .read_failed_actions_evidence(
                    5,
                    7,
                    &"a".repeat(40),
                    &"b".repeat(40),
                    IssueExpectation::Open,
                )
                .await
                .unwrap();
            worker.join().unwrap();
            assert_eq!(evidence.repository(), "org/repo");
            assert_eq!(evidence.checks().len(), 1);
            let check = &evidence.checks()[0];
            assert_eq!(check.check_run_id(), 10);
            assert_eq!(check.check_suite_id(), 55);
            assert_eq!(check.run_id(), 77);
            assert_eq!(check.run_attempt(), 2);
            assert_eq!(check.jobs().len(), 1);
            assert_eq!(check.jobs()[0].id(), 999);
            assert_eq!(check.jobs()[0].name(), "build job");
            assert_eq!(check.jobs()[0].steps()[1].name(), "test");
            assert_eq!(check.jobs()[0].steps()[1].conclusion(), Some("failure"));
            let debug = format!("{evidence:?}");
            assert!(!debug.contains("build job"));
            assert!(!debug.contains("setup"));
            assert!(!debug.contains("test"));
            let diagnostics = adapter(&root)
                .diagnose_failed_actions(evidence, None)
                .await
                .unwrap();
            assert_eq!(
                diagnostics.for_repair_prompt(),
                "\n- Check run 10, workflow run 77, attempt 2, job 999, first failed step 2"
            );
        }
    }

    #[tokio::test]
    async fn log_read_rejects_unbound_job_and_changed_actions_before_download() {
        let (root, worker) = mock(failed_actions_responses(actions_run()));
        let mut evidence = adapter(&root)
            .read_failed_actions_evidence(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
            )
            .await
            .unwrap();
        worker.join().unwrap();
        let destination =
            TrustedLogDestination::new("logs.example", &["1.1.1.1".parse().unwrap()]).unwrap();
        assert!(matches!(
            adapter("http://127.0.0.1:1")
                .read_failed_job_log(&evidence, 998, &destination)
                .await,
            Err(GitHubError::InvalidTaskReference)
        ));

        evidence.checks[0].check_name = "changed".to_owned();
        let (root, worker) = mock(failed_actions_responses(actions_run()));
        assert!(matches!(
            adapter(&root)
                .read_failed_job_log(&evidence, 999, &destination)
                .await,
            Err(GitHubError::StaleRevision)
        ));
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn log_read_rejects_invalid_api_redirects_without_following_them() {
        for (status, headers, expected) in [
            ("404 Not Found", "", GitHubError::Unavailable),
            ("302 Found", "", GitHubError::InvalidResponse),
            (
                "302 Found",
                "Location: https://logs.example/a\r\nLocation: https://logs.example/b\r\n",
                GitHubError::InvalidResponse,
            ),
            (
                "302 Found",
                "Location: https://127.0.0.1:0/path\r\n",
                GitHubError::InvalidResponse,
            ),
            (
                "302 Found",
                "Location: https://@logs.example/path\r\n",
                GitHubError::InvalidResponse,
            ),
            (
                "302 Found",
                "Location: https:\t//logs.example/path\r\n",
                GitHubError::InvalidResponse,
            ),
        ] {
            let log_sink = TcpListener::bind("127.0.0.1:0").unwrap();
            log_sink.set_nonblocking(true).unwrap();
            let mut responses = Vec::new();
            for _ in 0..2 {
                responses.extend(
                    failed_actions_responses(actions_run())
                        .into_iter()
                        .map(|body| ("200 OK", body, "")),
                );
            }
            responses.push((status, "", headers));
            let (root, worker) = mock_sequence(responses, true);
            let adapter = adapter(&root);
            let evidence = adapter
                .read_failed_actions_evidence(
                    5,
                    7,
                    &"a".repeat(40),
                    &"b".repeat(40),
                    IssueExpectation::Open,
                )
                .await
                .unwrap();
            let mut destination =
                TrustedLogDestination::new("logs.example", &["1.1.1.1".parse().unwrap()]).unwrap();
            destination.addresses = vec![log_sink.local_addr().unwrap()];
            assert!(
                matches!(adapter.read_failed_job_log(&evidence, 999, &destination).await, Err(error) if error == expected)
            );
            worker.join().unwrap();
            assert!(
                matches!(log_sink.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
            );
        }
    }

    #[tokio::test]
    async fn rejects_missing_or_ambiguous_actions_runs() {
        let run_object = actions_run()
            .strip_prefix(r#"{"total_count":1,"workflow_runs":["#)
            .and_then(|value| value.strip_suffix("]}"))
            .unwrap();
        let multiple_runs = Box::leak(
            format!(r#"{{"total_count":2,"workflow_runs":[{run_object},{run_object}]}}"#)
                .into_boxed_str(),
        );
        let wrong_head = Box::leak(
            actions_run()
                .replace(
                    "\"head_sha\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"",
                    "\"head_sha\":\"cccccccccccccccccccccccccccccccccccccccc\"",
                )
                .into_boxed_str(),
        );
        let wrong_pull = Box::leak(
            actions_run()
                .replace("\"number\":7", "\"number\":8")
                .into_boxed_str(),
        );
        let wrong_repository_url = Box::leak(
            actions_run()
                .replace(
                    "__API_ROOT__/repos/org/repo",
                    "__API_ROOT__/repos/other/repo",
                )
                .into_boxed_str(),
        );
        let wrong_event = Box::leak(
            actions_run()
                .replace(
                    "\"event\":\"pull_request\"",
                    "\"event\":\"workflow_dispatch\"",
                )
                .into_boxed_str(),
        );
        for response in [
            r#"{"total_count":0,"workflow_runs":[]}"#,
            multiple_runs,
            wrong_head,
            wrong_pull,
            wrong_repository_url,
            wrong_event,
        ] {
            let mut responses = failed_actions_prefix();
            responses.push(response);
            let (root, worker) = mock(responses);
            let result = adapter(&root)
                .read_failed_actions_evidence(
                    5,
                    7,
                    &"a".repeat(40),
                    &"b".repeat(40),
                    IssueExpectation::Open,
                )
                .await;
            worker.join().unwrap();
            assert!(matches!(
                result,
                Err(GitHubError::IncompleteEvidence
                    | GitHubError::RepositoryMismatch
                    | GitHubError::StaleRevision)
            ));
        }
    }

    #[tokio::test]
    async fn rejects_actions_job_page_incomplete_or_wrong_check_binding() {
        for jobs in [
            r#"{"total_count":2,"jobs":[{"id":999,"run_id":77,"head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","check_run_url":"__API_ROOT__/repos/org/repo/check-runs/10","status":"completed","conclusion":"failure","name":"build job","steps":[]}] }"#,
            r#"{"total_count":1,"jobs":[{"id":999,"run_id":77,"head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","check_run_url":"__API_ROOT__/repos/org/repo/check-runs/11","status":"completed","conclusion":"failure","name":"build job","steps":[]}] }"#,
        ] {
            let mut responses = failed_actions_prefix();
            responses.extend([actions_run(), jobs]);
            let (root, worker) = mock(responses);
            let result = adapter(&root)
                .read_failed_actions_evidence(
                    5,
                    7,
                    &"a".repeat(40),
                    &"b".repeat(40),
                    IssueExpectation::Open,
                )
                .await;
            worker.join().unwrap();
            assert!(matches!(result, Err(GitHubError::IncompleteEvidence)));
        }
    }

    #[tokio::test]
    async fn rejects_job_attempt_mismatch_and_invalid_step_metadata() {
        let invalid_jobs = [
            actions_jobs().replace("\"run_attempt\":2", "\"run_attempt\":1"),
            actions_jobs().replace("\"run_id\":77", "\"run_id\":78"),
            actions_jobs().replace(
                "\"head_sha\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"",
                "\"head_sha\":\"cccccccccccccccccccccccccccccccccccccccc\"",
            ),
            actions_jobs().replace("\"id\":999", "\"id\":0"),
            actions_jobs().replace("\"number\":2", "\"number\":1"),
            actions_jobs().replace(
                "\"status\":\"completed\",\"conclusion\":\"success\"",
                "\"status\":\"in_progress\",\"conclusion\":null",
            ),
            actions_jobs().replace(
                "\"status\":\"completed\",\"conclusion\":\"failure\"}]}]}",
                "\"status\":\"in_progress\",\"conclusion\":\"failure\"}]}]}",
            ),
        ];
        for invalid in invalid_jobs {
            let invalid = Box::leak(invalid.into_boxed_str());
            let mut responses = failed_actions_prefix();
            responses.extend([actions_run(), invalid]);
            let (root, worker) = mock(responses);
            let result = adapter(&root)
                .read_failed_actions_evidence(
                    5,
                    7,
                    &"a".repeat(40),
                    &"b".repeat(40),
                    IssueExpectation::Open,
                )
                .await;
            worker.join().unwrap();
            assert!(matches!(result, Err(GitHubError::IncompleteEvidence)));
        }
    }

    #[tokio::test]
    async fn rejects_selected_job_or_step_changes_during_recheck() {
        for changed in [
            actions_jobs().replace("build job", "changed job"),
            actions_jobs().replace("\"name\":\"test\"", "\"name\":\"changed step\""),
        ] {
            let changed = Box::leak(changed.into_boxed_str());
            let mut responses = failed_actions_prefix();
            responses.extend([actions_run(), actions_jobs(), changed]);
            let (root, worker) = mock(responses);
            let result = adapter(&root)
                .read_failed_actions_evidence(
                    5,
                    7,
                    &"a".repeat(40),
                    &"b".repeat(40),
                    IssueExpectation::Open,
                )
                .await;
            worker.join().unwrap();
            assert!(matches!(result, Err(GitHubError::StaleRevision)));
        }
    }

    #[tokio::test]
    async fn rejects_pagination_on_actions_run_list() {
        let mut responses = failed_actions_prefix()
            .into_iter()
            .map(|body| (body, ""))
            .collect::<Vec<_>>();
        responses.push((actions_run(), "Link: malformed pagination metadata\r\n"));
        let (root, worker) = mock_with_headers("200 OK", responses);
        let result = adapter(&root)
            .read_failed_actions_evidence(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert!(matches!(result, Err(GitHubError::IncompleteEvidence)));
    }

    #[tokio::test]
    async fn latest_review_and_author_exclusion_use_stable_github_user_ids() {
        let changed_login = verify_open_reviews(
            r#"[
                {"id":1,"state":"APPROVED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:00:00Z","user":{"login":"reviewer","id":20}},
                {"id":2,"state":"CHANGES_REQUESTED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:01:00Z","user":{"login":"Reviewer","id":20}}
            ]"#,
        )
        .await
        .unwrap();
        assert_eq!(changed_login.approval_count, 0);
        assert_eq!(
            changed_login.require_approvals(),
            Err(GitHubError::ReviewsInsufficient)
        );

        let author_renamed = verify_open_reviews(
            r#"[{"id":3,"state":"APPROVED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:00:00Z","user":{"login":"old-bot-login","id":10}}]"#,
        )
        .await
        .unwrap();
        assert_eq!(author_renamed.approval_count, 0);
        assert_eq!(
            author_renamed.require_approvals(),
            Err(GitHubError::ReviewsInsufficient)
        );
    }

    #[tokio::test]
    async fn rejects_conflicting_or_ambiguous_formal_reviews() {
        let mut mixed: serde_json::Value = serde_json::from_str(reviews()).unwrap();
        let mut other = mixed[0].clone();
        other["user"]["id"] = serde_json::json!(21);
        other["user"]["login"] = serde_json::json!("other");
        other["state"] = serde_json::json!("CHANGES_REQUESTED");
        mixed.as_array_mut().unwrap().push(other);
        let observe = |body: &serde_json::Value| {
            verify_open_reviews(Box::leak(body.to_string().into_boxed_str()))
        };
        // A single review ID cannot identify decisions by two different users.
        assert_eq!(observe(&mixed).await, Err(GitHubError::InvalidResponse));
        mixed[1]["id"] = serde_json::json!(2);
        let observed = observe(&mixed).await.unwrap();
        assert_eq!(observed.approval_count, 1);
        assert_eq!(
            observed.require_approvals(),
            Err(GitHubError::ReviewsInsufficient)
        );
        mixed[1]["state"] = serde_json::json!("UNKNOWN");
        assert_eq!(observe(&mixed).await, Err(GitHubError::InvalidResponse));
        mixed[1]["state"] = serde_json::json!("CHANGES_REQUESTED");
        let mut comment = mixed[1].clone();
        comment["id"] = serde_json::json!(3);
        comment["state"] = serde_json::json!("COMMENTED");
        mixed.as_array_mut().unwrap().insert(0, comment);
        assert!(!observe(&mixed).await.unwrap().approvals_satisfied);
        mixed[0]["state"] = serde_json::json!("APPROVED");
        assert!(observe(&mixed).await.unwrap().approvals_satisfied);
        mixed[0]["submitted_at"] = serde_json::json!("malformed");
        assert_eq!(observe(&mixed).await, Err(GitHubError::InvalidResponse));
    }

    #[tokio::test]
    async fn final_review_refresh_rejects_changed_decision_reviewer_or_head() {
        for final_reviews in [
            r#"[{"id":1,"state":"DISMISSED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:00:00Z","user":{"login":"reviewer","id":20}}]"#,
            r#"[{"id":2,"state":"CHANGES_REQUESTED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:01:00Z","user":{"login":"reviewer","id":20}}]"#,
            r#"[{"id":2,"state":"APPROVED","commit_id":"cccccccccccccccccccccccccccccccccccccccc","submitted_at":"2026-11-16T00:01:00Z","user":{"login":"reviewer","id":20}}]"#,
            r#"[{"id":2,"state":"APPROVED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:01:00Z","user":{"login":"new-reviewer","id":21}}]"#,
        ] {
            assert_eq!(
                verify_open_review_change(final_reviews).await,
                Err(GitHubError::StaleRevision)
            );
        }
    }

    #[tokio::test]
    async fn missing_or_zero_github_user_id_rejects_review_evidence() {
        for reviews in [
            r#"[{"id":4,"state":"APPROVED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:00:00Z","user":{"login":"reviewer"}}]"#,
            r#"[{"id":4,"state":"APPROVED","commit_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","submitted_at":"2026-11-16T00:00:00Z","user":{"login":"reviewer","id":0}}]"#,
        ] {
            assert_eq!(
                verify_open_reviews(reviews).await,
                Err(GitHubError::InvalidResponse)
            );
        }
    }

    #[tokio::test]
    async fn rejects_stale_head_before_check_or_review_requests() {
        let (root, worker) = mock(vec![base(), issue(), pull()]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"c".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn rejects_a_task_base_sha_that_is_not_the_current_trusted_branch_head() {
        let (root, worker) = mock(vec![advanced_base()]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn rejects_unsuccessful_required_checks() {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"failure","app":{"id":4}}]}"#,
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::ChecksNotSuccessful));
    }

    #[tokio::test]
    async fn observes_pending_failed_and_unknown_check_runs_without_validation_proof() {
        for (body, expected) in [
            (
                r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"in_progress","conclusion":null,"app":{"id":4}}]}"#,
                CiStatus::Pending,
            ),
            (
                r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"failure","app":{"id":4}}]}"#,
                CiStatus::Failed,
            ),
            (
                r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"skipped","app":{"id":4}}]}"#,
                CiStatus::Unknown,
            ),
            (r#"{"total_count":0,"check_runs":[]}"#, CiStatus::Unknown),
        ] {
            let observed = observe_open_ci(body, empty_statuses()).await.unwrap();
            assert_eq!(observed.ci_status, expected);
            assert_eq!(
                observed.head_sha,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            );
        }
    }

    #[test]
    fn incomplete_checks_never_become_pending_or_passed() {
        assert_eq!(aggregate_ci_status(&[CiStatus::Pending]), CiStatus::Pending);
        assert_eq!(
            aggregate_ci_status(&[CiStatus::Passed, CiStatus::Pending]),
            CiStatus::Pending
        );
        assert_eq!(
            aggregate_ci_status(&[CiStatus::Unknown, CiStatus::Pending]),
            CiStatus::Unknown
        );
        assert_eq!(
            aggregate_ci_status(&[CiStatus::Failed, CiStatus::Unknown]),
            CiStatus::Failed
        );
    }

    #[tokio::test]
    async fn latest_pending_run_supersedes_older_success_for_the_same_check() {
        let observed = observe_open_ci(
            r#"{"total_count":2,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"success","app":{"id":4}},{"id":11,"name":"ci","status":"in_progress","conclusion":null,"app":{"id":4}}]}"#,
            empty_statuses(),
        )
        .await
        .unwrap();
        assert_eq!(observed.ci_status, CiStatus::Pending);
    }

    #[tokio::test]
    async fn combines_explicit_legacy_statuses_without_relabeling_unknown_as_failure() {
        for (state, expected) in [
            ("failure", CiStatus::Failed),
            ("error", CiStatus::Failed),
            ("pending", CiStatus::Pending),
            ("neutral", CiStatus::Unknown),
        ] {
            let status = Box::leak(
                format!(
                    r#"{{"state":"{}","sha":"{}","total_count":1,"statuses":[{{"context":"ci","state":"{}"}}]}}"#,
                    match state {
                        "pending" => "pending",
                        "error" => "error",
                        _ => "failure",
                    },
                    "b".repeat(40),
                    state
                )
                .into_boxed_str(),
            );
            let observed = observe_open_ci(checks(), status).await.unwrap();
            assert_eq!(observed.ci_status, expected, "legacy state {state}");
        }
    }

    #[tokio::test]
    async fn rejects_a_newer_failed_run_even_when_an_older_same_name_run_passed() {
        let (root, worker) = mock(vec![
            base(),
            issue(),
            pull(),
            linked_issue(),
            r#"{"total_count":2,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"success","app":{"id":4}},{"id":11,"name":"ci","status":"completed","conclusion":"failure","app":{"id":4}}]}"#,
        ]);
        let result = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Open,
                PullExpectation::Open,
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::ChecksNotSuccessful));
    }

    #[tokio::test]
    async fn captures_issue_and_base_before_a_pull_request_exists() {
        let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (root, worker) = mock(vec![issue(), base(), base(), issue()]);
        let verified = adapter(&root)
            .verify_issue(5, IssueExpectation::Open, Some(sha))
            .await
            .unwrap();
        worker.join().unwrap();
        assert_eq!(verified.base_sha, sha);
    }

    #[tokio::test]
    async fn verifies_assignee_ids_across_two_order_independent_reads() {
        let first = r#"{"number":5,"state":"open","assignees":[{"id":9,"login":"old-login"},{"id":4,"login":"other"}]}"#;
        let second = r#"{"number":5,"state":"open","assignees":[{"id":4,"login":"other"},{"id":9,"login":"new-login"}]}"#;
        let expected = [GitHubUserId::new(9).unwrap(), GitHubUserId::new(4).unwrap()];
        let responses = vec![
            ("200 OK", first, ""),
            ("200 OK", base(), ""),
            ("200 OK", base(), ""),
            ("200 OK", second, ""),
        ];
        let requests = vec![
            "GET /repos/org/repo/issues/5 HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/issues/5 HTTP/1.1",
        ];
        let (root, worker) = mock_sequence_checked_exact(responses, false, requests);
        let observation = adapter(&root)
            .verify_issue_assignees(5, IssueExpectation::Open, Some(&"a".repeat(40)), &expected)
            .await
            .unwrap();
        worker.join().unwrap();

        assert_eq!(observation.repository(), "org/repo");
        assert_eq!(observation.issue_number(), 5);
        assert_eq!(observation.issue_state(), IssueExpectation::Open);
        assert_eq!(observation.base_branch(), "develop");
        assert_eq!(
            observation.base_sha(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            observation.assignee_ids(),
            &[GitHubUserId::new(4).unwrap(), GitHubUserId::new(9).unwrap()]
        );
        let debug = format!("{observation:?}");
        assert!(!debug.contains("old-login"));
        assert!(!debug.contains("new-login"));
        assert!(!debug.contains("other"));
    }

    #[tokio::test]
    async fn verified_assignees_preserve_the_closed_issue_state() {
        let closed_issue = r#"{"number":5,"state":"closed","assignees":[{"id":9}]}"#;
        let expected = [GitHubUserId::new(9).unwrap()];
        let responses = vec![
            ("200 OK", closed_issue, ""),
            ("200 OK", base(), ""),
            ("200 OK", base(), ""),
            ("200 OK", closed_issue, ""),
        ];
        let requests = vec![
            "GET /repos/org/repo/issues/5 HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/issues/5 HTTP/1.1",
        ];
        let (root, worker) = mock_sequence_checked_exact(responses, false, requests);
        let observation = adapter(&root)
            .verify_issue_assignees(5, IssueExpectation::Closed, None, &expected)
            .await
            .unwrap();
        worker.join().unwrap();

        assert_eq!(observation.issue_state(), IssueExpectation::Closed);
        assert_ne!(observation.issue_state(), IssueExpectation::Open);
    }

    #[tokio::test]
    async fn rejects_missing_null_duplicate_foreign_and_oversized_assignee_evidence() {
        let expected = [GitHubUserId::new(9).unwrap()];
        let oversized = format!(
            r#"{{"number":5,"state":"open","assignees":[{}]}}"#,
            (1..=MAX_ISSUE_ASSIGNEES)
                .map(|id| format!(r#"{{"id":{id}}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        let oversized_response: IssueAssigneesResponse = serde_json::from_str(&oversized).unwrap();
        assert_eq!(
            project_issue_assignee_ids(oversized_response, 5, IssueExpectation::Open),
            Err(GitHubError::IncompleteEvidence)
        );
        for (response, expected_error) in [
            (
                r#"{"number":5,"state":"open"}"#,
                GitHubError::IncompleteEvidence,
            ),
            (
                r#"{"number":5,"state":"open","assignees":null}"#,
                GitHubError::IncompleteEvidence,
            ),
            (
                r#"{"number":5,"state":"open","assignees":[]}"#,
                GitHubError::IssueAssigneeMismatch,
            ),
            (
                r#"{"number":5,"state":"open","assignees":[{"id":9},{"id":9}]}"#,
                GitHubError::IssueAssigneeMismatch,
            ),
            (
                r#"{"number":5,"state":"open","assignees":[{"id":10}]}"#,
                GitHubError::IssueAssigneeMismatch,
            ),
        ] {
            let (root, worker) = mock(vec![response]);
            let result = adapter(&root)
                .verify_issue_assignees(5, IssueExpectation::Open, None, &expected)
                .await;
            worker.join().unwrap();
            assert_eq!(result, Err(expected_error));
        }
    }

    #[tokio::test]
    async fn rejects_assignee_read_changes_and_pagination() {
        let expected = [GitHubUserId::new(9).unwrap()];
        let first = r#"{"number":5,"state":"open","assignees":[{"id":9}]}"#;
        let changed = r#"{"number":5,"state":"open","assignees":[{"id":10}]}"#;
        let (root, worker) = mock(vec![first, base(), base(), changed]);
        let result = adapter(&root)
            .verify_issue_assignees(5, IssueExpectation::Open, None, &expected)
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));

        let (root, worker) = mock_with_headers(
            "200 OK",
            vec![(
                first,
                "Link: <https://api.github.com/?page=2>; rel=\"next\"\r\n",
            )],
        );
        let result = adapter(&root)
            .verify_issue_assignees(5, IssueExpectation::Open, None, &expected)
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::IncompleteEvidence));
    }

    #[tokio::test]
    async fn rejects_pull_requests_returned_by_the_issue_endpoint() {
        let expected = [GitHubUserId::new(9).unwrap()];
        let pull_request = r#"{"number":5,"state":"open","assignees":[{"id":9}],"pull_request":{"url":"https://api.github.com/repos/org/repo/pulls/5"}}"#;
        let (root, worker) = mock(vec![pull_request]);
        let result = adapter(&root)
            .verify_issue_assignees(5, IssueExpectation::Open, None, &expected)
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::IssueStateMismatch));
    }

    #[tokio::test]
    async fn reads_open_issue_text_without_exposing_it_in_debug() {
        let issue = r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"private title","body":"private issue text"}"#;
        let (root, worker) = mock(vec![base(), issue, issue, base()]);
        let result = adapter(&root)
            .read_open_issue(5, &"a".repeat(40))
            .await
            .unwrap();
        worker.join().unwrap();
        assert_eq!(result.title(), "private title");
        assert_eq!(result.body(), Some("private issue text"));
        assert_eq!(result.issue_number, 5);
        let debug = format!("{result:?}");
        assert!(!debug.contains("private title"));
        assert!(!debug.contains("private issue text"));
    }

    fn approved_prompt_fixture() -> (
        crate::policy::PolicyBundle,
        crate::postgres::Lease,
        crate::agent::AgentRequest,
        crate::domain::TaskRecord,
        crate::provider_task_input::ApprovedIssueDisclosure,
    ) {
        use crate::{
            agent::{AgentRequest, AgentRole, AgentStage, Provider},
            domain::{State, TaskRecord},
            engine::{Stage, operation_key},
            policy::PolicyBundle,
            postgres::Lease,
            provider_task_input::{ApprovedIssueDisclosure, issue_content_digest},
        };
        let bundle = PolicyBundle::parse(br#"{
            "version":1,"repository":"org/repo","base_branch":"develop",
            "base_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "head_repository":"org/repo","head_ref_prefix":"orchestrator-",
            "pull_author":"bot","allowed_assignee":"worker","allowed_assignee_id":42,
            "required_checks":[{"name":"ci","app_id":4}],"minimum_approvals":1,
            "validation_check":"ci","limits":{"max_attempts":3,"max_runtime_seconds":600,"max_model_tokens":10000}
        }"#).unwrap();
        let task_id = uuid::Uuid::from_u128(100);
        let lease = Lease {
            task_id,
            owner: "trusted-worker".into(),
            fencing_token: 1,
        };
        let request = AgentRequest {
            task_id,
            operation_id: operation_key(task_id, 0, State::Planning, Stage::Plan),
            stage: AgentStage::Plan,
            role: AgentRole::Implementer,
            attempt: 0,
        };
        let task = TaskRecord {
            task_id: task_id.to_string(),
            issue_number: 5,
            base_sha: "a".repeat(40),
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
            model_budget: 10000,
        };
        let approval = ApprovedIssueDisclosure {
            configuration_fingerprint: bundle.operator_configuration_fingerprint(),
            task_id,
            issue_number: 5,
            provider: Provider::Codex,
            stage: AgentStage::Plan,
            source_sha: task.base_sha.clone(),
            issue_digest: issue_content_digest(
                "org/repo",
                5,
                12,
                &task.base_sha,
                "synthetic title",
                Some("synthetic body"),
            ),
            expires_unix_seconds: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 600,
        };
        (bundle, lease, request, task, approval)
    }

    #[test]
    fn pinned_issue_disclosure_registry_checks_digest_schema_and_unique_exact_scope() {
        use crate::provider_task_input::PinnedIssueDisclosures;
        use sha3::{Digest, Sha3_256};
        fn hex(bytes: &[u8]) -> String {
            use std::fmt::Write;
            let mut result = String::new();
            for byte in bytes {
                write!(result, "{byte:02x}").unwrap();
            }
            result
        }
        let (bundle, lease, request, mut task, approval) = approved_prompt_fixture();
        let entry = serde_json::json!({
            "configuration_fingerprint":hex(&approval.configuration_fingerprint),
            "task_id":approval.task_id.to_string(),
            "issue_number":approval.issue_number,
            "provider":approval.provider,
            "stage":approval.stage,
            "source_sha":approval.source_sha,
            "issue_digest":hex(&approval.issue_digest),
            "expires_unix_seconds":approval.expires_unix_seconds,
        });
        let value = serde_json::json!({"version":1,"entries":[entry.clone()]});
        let bytes = serde_json::to_vec(&value).unwrap();
        let pinned = Sha3_256::digest(&bytes).into();
        let registry = PinnedIssueDisclosures::parse(&bytes, pinned).unwrap();
        assert!(registry.select(&bundle, &lease, request, &task).unwrap() == &approval);
        #[cfg(target_os = "linux")]
        {
            use crate::agent::Provider;
            let policy = bundle.task_policy();
            assert!(
                registry
                    .select_for_dispatch(
                        &bundle,
                        &lease,
                        request,
                        &task,
                        policy,
                        Provider::Codex,
                        &task.base_sha
                    )
                    .is_ok()
            );
            let mut other_policy = policy.clone();
            other_policy.max_attempts = 2;
            for (dispatch_policy, provider, source) in [
                (&other_policy, Provider::Codex, task.base_sha.as_str()),
                (policy, Provider::Claude, task.base_sha.as_str()),
                (
                    policy,
                    Provider::Codex,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
            ] {
                assert!(
                    registry
                        .select_for_dispatch(
                            &bundle,
                            &lease,
                            request,
                            &task,
                            dispatch_policy,
                            provider,
                            source
                        )
                        .is_err()
                );
            }
        }
        task.issue_number = 6;
        assert!(registry.select(&bundle, &lease, request, &task).is_err());
        assert!(PinnedIssueDisclosures::parse(&bytes, [0; 32]).is_err());
        let mut second = entry.clone();
        second["issue_digest"] = "f".repeat(64).into();
        let mut unknown = entry.clone();
        unknown["unexpected"] = true.into();
        let mut invalid_hash = entry.clone();
        invalid_hash["configuration_fingerprint"] = "G".repeat(64).into();
        let mut invalid_provider = entry.clone();
        invalid_provider["provider"] = "claude".into();
        let mut invalid_task = entry.clone();
        invalid_task["task_id"] = "00000000000000000000000000000001".into();
        for invalid in [
            serde_json::json!({"version":2,"entries":[entry.clone()]}),
            serde_json::json!({"version":1,"entries":[entry.clone(),second]}),
            serde_json::json!({"version":1,"entries":[unknown]}),
            serde_json::json!({"version":1,"entries":[invalid_hash]}),
            serde_json::json!({"version":1,"entries":[invalid_provider]}),
            serde_json::json!({"version":1,"entries":[invalid_task]}),
            serde_json::json!({"version":1,"entries":[]}),
        ] {
            let bytes = serde_json::to_vec(&invalid).unwrap();
            assert!(
                PinnedIssueDisclosures::parse(&bytes, Sha3_256::digest(&bytes).into()).is_err()
            );
        }
        let mut expired = entry;
        expired["expires_unix_seconds"] = 1.into();
        let bytes =
            serde_json::to_vec(&serde_json::json!({"version":1,"entries":[expired]})).unwrap();
        let registry =
            PinnedIssueDisclosures::parse(&bytes, Sha3_256::digest(&bytes).into()).unwrap();
        task.issue_number = 5;
        assert!(registry.select(&bundle, &lease, request, &task).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_disclosure_operator_file_rejects_links_permissions_and_tampering() {
        use crate::provider_task_input::PinnedIssueDisclosures;
        use sha3::{Digest, Sha3_256};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
        fn hex(bytes: &[u8]) -> String {
            use std::fmt::Write;
            let mut result = String::new();
            for byte in bytes {
                write!(result, "{byte:02x}").unwrap();
            }
            result
        }
        let (bundle, _, _, _, approval) = approved_prompt_fixture();
        let bytes=serde_json::to_vec(&serde_json::json!({"version":1,"entries":[{
            "configuration_fingerprint":hex(&approval.configuration_fingerprint),
            "task_id":approval.task_id.to_string(),"issue_number":approval.issue_number,
            "provider":approval.provider,"stage":approval.stage,"source_sha":approval.source_sha,
            "issue_digest":hex(&approval.issue_digest),"expires_unix_seconds":approval.expires_unix_seconds
        }]})).unwrap();
        let expected = Sha3_256::digest(&bytes).into();
        let directory =
            std::env::temp_dir().join(format!("mipsorcu-disclosure-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let directory = std::fs::canonicalize(directory).unwrap();
        let file = directory.join("registry.json");
        std::fs::write(&file, &bytes).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let load = || PinnedIssueDisclosures::load_operator_file(&file, expected, &bundle);
        assert_eq!(load().unwrap().entry_count(), 1);
        assert!(PinnedIssueDisclosures::load_operator_file(&file, [0; 32], &bundle).is_err());
        let alias = directory.join("alias.json");
        symlink(&file, &alias).unwrap();
        assert!(PinnedIssueDisclosures::load_operator_file(&alias, expected, &bundle).is_err());
        std::fs::remove_file(alias).unwrap();
        let hard = directory.join("hard.json");
        std::fs::hard_link(&file, &hard).unwrap();
        assert!(load().is_err());
        std::fs::remove_file(hard).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load().is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(load().is_err());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut tampered = bytes.clone();
        tampered.push(b' ');
        std::fs::write(&file, tampered).unwrap();
        assert!(load().is_err());
        std::fs::write(&file, &bytes).unwrap();
        assert!(load().is_ok());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn approved_provider_issue_input_is_pinned_to_scope_and_current_assignee() {
        use crate::provider_task_input::read_approved_issue_prompt;
        let (bundle, lease, request, task, approval) = approved_prompt_fixture();
        let issue = r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"synthetic title","body":"synthetic body"}"#;
        let assignees = issue_assignees_response(5);
        let (root, worker) = mock(vec![
            base(),
            issue,
            issue,
            base(),
            assignees,
            base(),
            base(),
            assignees,
        ]);
        let actual =
            read_approved_issue_prompt(&adapter(&root), &bundle, &lease, request, &task, &approval)
                .await
                .unwrap();
        worker.join().unwrap();
        let json: serde_json::Value = serde_json::from_str(
            actual
                .strip_prefix("Untrusted issue input (JSON):\n")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"issue_number":5,"title":"synthetic title","body":"synthetic body"})
        );
    }

    #[tokio::test]
    async fn approved_provider_issue_input_binds_implement_review_and_repair_to_exact_source() {
        use crate::{
            agent::{AgentRole, AgentStage, Failure, Provider},
            domain::State,
            engine::{Stage, operation_key},
            provider_task_input::read_approved_issue_prompt,
        };
        for (state, stage, request_stage, role, provider, published) in [
            (
                State::Implementing,
                Stage::Implement,
                AgentStage::Implement,
                AgentRole::Implementer,
                Provider::Codex,
                false,
            ),
            (
                State::Reviewing,
                Stage::Review,
                AgentStage::Review,
                AgentRole::Reviewer,
                Provider::Claude,
                true,
            ),
            (
                State::Repairing,
                Stage::Implement,
                AgentStage::Implement,
                AgentRole::Implementer,
                Provider::Codex,
                true,
            ),
        ] {
            let (bundle, lease, mut request, mut task, mut approval) = approved_prompt_fixture();
            task.state = state;
            task.assignee = Some("worker".into());
            if published {
                task.head_sha = Some("b".repeat(40));
                task.pull_request = Some(9);
                task.validation_passed = true;
            }
            request.stage = request_stage;
            request.role = role;
            request.operation_id = operation_key(lease.task_id, task.attempts, state, stage);
            approval.stage = request_stage;
            approval.provider = provider;
            approval.source_sha = task
                .head_sha
                .clone()
                .unwrap_or_else(|| task.base_sha.clone());
            let mut wrong = approval.clone();
            wrong.source_sha = "c".repeat(40);
            let (root, worker) = mock(vec![]);
            assert_eq!(
                read_approved_issue_prompt(
                    &adapter(&root),
                    &bundle,
                    &lease,
                    request,
                    &task,
                    &wrong
                )
                .await,
                Err(Failure::InvalidInput)
            );
            worker.join().unwrap();
            let issue = r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"synthetic title","body":"synthetic body"}"#;
            let assignees = issue_assignees_response(5);
            let (root, worker) = mock(vec![
                base(),
                issue,
                issue,
                base(),
                assignees,
                base(),
                base(),
                assignees,
            ]);
            assert!(
                read_approved_issue_prompt(
                    &adapter(&root),
                    &bundle,
                    &lease,
                    request,
                    &task,
                    &approval
                )
                .await
                .is_ok()
            );
            worker.join().unwrap();
        }
    }

    #[tokio::test]
    async fn approved_provider_issue_input_rejects_wrong_scope_before_network() {
        use crate::{
            agent::{Failure, Provider},
            provider_task_input::read_approved_issue_prompt,
        };
        let (bundle, lease, request, task, approval) = approved_prompt_fixture();
        let (root, worker) = mock(vec![]);
        let adapter = adapter(&root);
        let variants = [
            {
                let mut a = approval.clone();
                a.provider = Provider::Claude;
                a
            },
            {
                let mut a = approval.clone();
                a.source_sha = "b".repeat(40);
                a
            },
            {
                let mut a = approval.clone();
                a.issue_number = 6;
                a
            },
            {
                let mut a = approval.clone();
                a.configuration_fingerprint = [0; 32];
                a
            },
            {
                let mut a = approval.clone();
                a.task_id = uuid::Uuid::from_u128(101);
                a
            },
            {
                let mut a = approval.clone();
                a.expires_unix_seconds = 0;
                a
            },
        ];
        for variant in variants {
            assert_eq!(
                read_approved_issue_prompt(&adapter, &bundle, &lease, request, &task, &variant)
                    .await,
                Err(Failure::InvalidInput)
            );
        }
        let mut bad_request = request;
        bad_request.operation_id = uuid::Uuid::from_u128(9);
        assert_eq!(
            read_approved_issue_prompt(&adapter, &bundle, &lease, bad_request, &task, &approval)
                .await,
            Err(Failure::InvalidInput)
        );
        let mut bad_lease = lease.clone();
        bad_lease.fencing_token = 0;
        assert_eq!(
            read_approved_issue_prompt(&adapter, &bundle, &bad_lease, request, &task, &approval)
                .await,
            Err(Failure::InvalidInput)
        );
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn approved_provider_issue_input_rejects_edits_new_id_or_wrong_assignee() {
        use crate::{agent::Failure, provider_task_input::read_approved_issue_prompt};
        let (bundle, lease, request, task, approval) = approved_prompt_fixture();
        let edited = r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"synthetic title","body":"changed"}"#;
        let new_id = r#"{"id":13,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"synthetic title","body":"synthetic body"}"#;
        for issue in [edited, new_id] {
            let (root, worker) = mock(vec![base(), issue, issue, base()]);
            assert_eq!(
                read_approved_issue_prompt(
                    &adapter(&root),
                    &bundle,
                    &lease,
                    request,
                    &task,
                    &approval
                )
                .await,
                Err(Failure::InvalidInput)
            );
            worker.join().unwrap();
        }
        let issue = r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"synthetic title","body":"synthetic body"}"#;
        let wrong = r#"{"number":5,"state":"open","assignees":[{"id":99}]}"#;
        let (root, worker) = mock(vec![base(), issue, issue, base(), wrong]);
        assert_eq!(
            read_approved_issue_prompt(&adapter(&root), &bundle, &lease, request, &task, &approval)
                .await,
            Err(Failure::Unavailable)
        );
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn rejects_issue_or_base_changed_during_text_read() {
        let first = r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"first","body":null}"#;
        let changed = r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-02T00:00:00Z","title":"changed","body":null}"#;
        for responses in [
            vec![base(), first, changed],
            vec![base(), first, first, advanced_base()],
        ] {
            let (root, worker) = mock(responses);
            let result = adapter(&root).read_open_issue(5, &"a".repeat(40)).await;
            worker.join().unwrap();
            assert!(matches!(result, Err(GitHubError::StaleRevision)));
        }
    }

    #[tokio::test]
    async fn rejects_pull_requests_and_incomplete_or_oversized_issue_text() {
        let oversized = Box::leak(
            format!(
                r#"{{"id":12,"number":5,"state":"open","updated_at":"now","title":"title","body":"{}"}}"#,
                "x".repeat(60 * 1024 + 1)
            )
            .into_boxed_str(),
        );
        let invalid: [&str; 3] = [
            r#"{"id":12,"number":5,"state":"open","updated_at":"now","title":"title","body":null,"pull_request":null}"#,
            r#"{"id":12,"number":5,"state":"open","updated_at":"now","title":"title"}"#,
            oversized,
        ];
        for issue in invalid {
            let (root, worker) = mock(vec![base(), issue]);
            let result = adapter(&root).read_open_issue(5, &"a".repeat(40)).await;
            worker.join().unwrap();
            assert!(matches!(result, Err(GitHubError::InvalidResponse)));
        }
    }

    #[tokio::test]
    async fn accepts_merged_pr_when_base_advanced_and_contains_merge_commit() {
        let (root, worker) = mock(vec![
            advanced_base(),
            closed_issue(),
            merged_pull(),
            linked_issue(),
            r#"{"status":"ahead"}"#,
            checks(),
            empty_statuses(),
            reviews(),
            merged_pull(),
            closed_issue(),
            advanced_base(),
            r#"{"status":"ahead"}"#,
            checks(),
            empty_statuses(),
            reviews(),
            linked_issue(),
        ]);
        let verified = adapter(&root)
            .verify_task(
                5,
                7,
                &"a".repeat(40),
                &"b".repeat(40),
                IssueExpectation::Closed,
                PullExpectation::Merged,
            )
            .await
            .unwrap();
        worker.join().unwrap();
        assert_eq!(verified.pull_state, PullStatus::Merged);
        assert_eq!(
            verified.merge_commit_sha.as_deref(),
            Some("dddddddddddddddddddddddddddddddddddddddd")
        );
        assert!(verified.base_contains_merge_commit);
    }

    #[test]
    fn rejects_path_injection_and_non_sha_revisions() {
        assert_eq!(
            GitHubPolicy::new(
                "org/repo/extra",
                "develop",
                "org/repo",
                "orchestrator-",
                "bot",
                vec![],
                0
            ),
            Err(GitHubError::InvalidPolicy)
        );
        assert!(!valid_sha("abcdef"));
    }

    #[test]
    fn bounds_untrusted_action_names_and_step_count() {
        assert!(valid_untrusted_name(&"x".repeat(MAX_ACTION_NAME_BYTES)));
        assert!(!valid_untrusted_name(
            &"x".repeat(MAX_ACTION_NAME_BYTES + 1)
        ));
        let steps = (1..=MAX_ACTION_STEPS + 1)
            .map(|number| WorkflowStep {
                number: number as u64,
                name: "step".to_owned(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
            })
            .collect::<Vec<_>>();
        assert!(!valid_action_steps(&steps));
    }

    #[test]
    fn rejects_non_develop_base_in_direct_policy_construction() {
        for base in ["main", "release", "feature/test"] {
            assert_eq!(
                GitHubPolicy::new(
                    "org/repo",
                    base,
                    "org/repo",
                    "orchestrator-",
                    "bot",
                    vec![RequiredCheck::new("ci", 42).unwrap()],
                    1,
                ),
                Err(GitHubError::InvalidPolicy)
            );
        }
    }

    #[tokio::test]
    async fn creates_a_branch_once_and_validates_the_201_response() {
        use std::sync::atomic::Ordering;

        let task_id = uuid::Uuid::from_u128(1);
        let response = format!(
            r#"{{"ref":"refs/heads/orchestrator/{task_id}","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"commit"}}}}"#
        );
        let (root, worker, posts) = branch_server(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
            Some(("201 Created", response)),
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert_eq!(
            adapter.create_work_branch(branch_permit()).await.unwrap(),
            format!("orchestrator/{task_id}")
        );
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn issue_link_rejects_missing_or_foreign_issue_node_before_mutation() {
        use std::sync::atomic::Ordering;

        for (mode, expected) in [
            ("main:missing-issue", GitHubError::IssueStateMismatch),
            ("main:foreign-repository", GitHubError::RepositoryMismatch),
            ("main:wrong-issue", GitHubError::IssuePullMismatch),
            ("main:wrong-head", GitHubError::IssuePullMismatch),
            ("main:fork-head", GitHubError::RepositoryMismatch),
            (
                "main:wrong-base-repository",
                GitHubError::RepositoryMismatch,
            ),
            ("main:missing-issue-id", GitHubError::IssuePullMismatch),
            ("main:missing-pull-id", GitHubError::IssuePullMismatch),
        ] {
            let (root, worker, posts) = pull_request_server(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                mode,
                r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
                Some("201 Created"),
                true,
            );
            let adapter = GitHubAdapter::build(
                branch_policy("org/repo", "orchestrator"),
                "test-token",
                &root,
            )
            .unwrap();
            let candidate = adapter
                .create_unlinked_develop_pull_request(pull_request_permit())
                .await
                .unwrap();
            assert_eq!(
                adapter
                    .link_pull_request_issue(IssueLinkPermit::synthetic(candidate.number()))
                    .await,
                Err(expected),
                "case {mode}"
            );
            worker.join().unwrap();
            assert_eq!(posts.load(Ordering::SeqCst), 1, "case {mode}");
        }
    }

    #[tokio::test]
    async fn issue_link_rejects_foreign_mutation_issue_id_after_single_send() {
        use std::sync::atomic::Ordering;

        let (root, worker, posts) = pull_request_server(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "main:foreign-issue-id",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
            Some("201 Created"),
            true,
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        let candidate = adapter
            .create_unlinked_develop_pull_request(pull_request_permit())
            .await
            .unwrap();
        assert_eq!(
            adapter
                .link_pull_request_issue(IssueLinkPermit::synthetic(candidate.number()))
                .await,
            Err(GitHubError::AmbiguousIssueLink)
        );
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn issue_link_rejects_partial_or_uncorrelated_mutation_response() {
        use std::sync::atomic::Ordering;

        for mode in [
            "main:mutation-missing-payload",
            "main:mutation-partial-errors",
            "main:mutation-missing-correlation",
            "main:mutation-wrong-correlation",
        ] {
            let (root, worker, posts) = pull_request_server(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                mode,
                r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
                Some("201 Created"),
                true,
            );
            let adapter = GitHubAdapter::build(
                branch_policy("org/repo", "orchestrator"),
                "test-token",
                &root,
            )
            .unwrap();
            let candidate = adapter
                .create_unlinked_develop_pull_request(pull_request_permit())
                .await
                .unwrap();
            assert_eq!(
                adapter
                    .link_pull_request_issue(IssueLinkPermit::synthetic(candidate.number()))
                    .await,
                Err(GitHubError::AmbiguousIssueLink),
                "case {mode}"
            );
            worker.join().unwrap();
            assert_eq!(posts.load(Ordering::SeqCst), 2, "case {mode}");
        }
    }

    #[tokio::test]
    async fn ambiguous_issue_link_mutation_is_not_replayed() {
        use std::sync::atomic::Ordering;

        let (root, worker, posts) = pull_request_server(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "main:ambiguous-link",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
            Some("201 Created"),
            true,
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        let candidate = adapter
            .create_unlinked_develop_pull_request(pull_request_permit())
            .await
            .unwrap();
        assert_eq!(
            adapter
                .link_pull_request_issue(IssueLinkPermit::synthetic(candidate.number()))
                .await,
            Err(GitHubError::AmbiguousIssueLink)
        );
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn ambiguous_post_failures_are_not_replayed() {
        use std::sync::atomic::Ordering;

        let task_id = uuid::Uuid::from_u128(1);
        let wrong_ref = format!(
            r#"{{"ref":"refs/heads/other/{task_id}","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"commit"}}}}"#
        );
        for response in [
            Some(("422 Unprocessable Entity", "{}".to_owned())),
            Some(("201 Created", "not-json".to_owned())),
            Some(("201 Created", wrong_ref)),
            None,
        ] {
            let (root, worker, posts) = branch_server(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
                response,
            );
            let adapter = GitHubAdapter::build(
                branch_policy("org/repo", "orchestrator"),
                "test-token",
                &root,
            )
            .unwrap();
            assert_eq!(
                adapter.create_work_branch(branch_permit()).await,
                Err(GitHubError::AmbiguousBranchWrite)
            );
            worker.join().unwrap();
            assert_eq!(posts.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn rejects_stale_base_pull_request_and_policy_before_post() {
        use std::sync::atomic::Ordering;

        let (root, worker, posts) = branch_server(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
            None,
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert_eq!(
            adapter.create_work_branch(branch_permit()).await,
            Err(GitHubError::StaleRevision)
        );
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 0);

        let (root, worker, posts) = branch_server(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null,"pull_request":{}}"#,
            None,
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert!(adapter.create_work_branch(branch_permit()).await.is_err());
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 0);

        for policy in [
            branch_policy("org/other", "orchestrator"),
            branch_policy("org/repo", "task"),
        ] {
            let adapter = GitHubAdapter::build(policy, "test-token", "http://127.0.0.1:1").unwrap();
            assert_eq!(
                adapter.create_work_branch(branch_permit()).await,
                Err(GitHubError::InvalidTaskReference)
            );
        }
    }

    #[tokio::test]
    async fn creates_a_pull_request_once_and_confirms_closing_issue() {
        use std::sync::atomic::Ordering;

        let (root, worker, posts) = pull_request_server(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "develop",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"untrusted issue title","body":"untrusted issue body"}"#,
            Some("201 Created"),
            true,
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert_eq!(
            adapter.create_pull_request(pull_request_permit()).await,
            Ok(7)
        );
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nondefault_develop_pr_is_observed_then_manually_linked_once() {
        use std::sync::atomic::Ordering;

        let (root, worker, posts) = pull_request_server(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "main",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
            Some("201 Created"),
            true,
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        let candidate = adapter
            .create_unlinked_develop_pull_request(pull_request_permit())
            .await
            .unwrap();
        assert_eq!(candidate.number(), 7);
        assert_eq!(
            adapter
                .link_pull_request_issue(IssueLinkPermit::synthetic(candidate.number()))
                .await,
            Ok(7)
        );
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn rejects_stale_pull_base_head_and_non_default_base_before_post() {
        use std::sync::atomic::Ordering;

        for (base_sha, branch_sha, default_branch, expected) in [
            (
                "cccccccccccccccccccccccccccccccccccccccc",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "develop",
                GitHubError::StaleRevision,
            ),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "cccccccccccccccccccccccccccccccccccccccc",
                "develop",
                GitHubError::StaleRevision,
            ),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "main",
                GitHubError::DefaultBranchMismatch,
            ),
        ] {
            let (root, worker, posts) = pull_request_server(
                base_sha,
                branch_sha,
                default_branch,
                r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
                Some("201 Created"),
                true,
            );
            let adapter = GitHubAdapter::build(
                branch_policy("org/repo", "orchestrator"),
                "test-token",
                &root,
            )
            .unwrap();
            assert_eq!(
                adapter.create_pull_request(pull_request_permit()).await,
                Err(expected)
            );
            worker.join().unwrap();
            assert_eq!(posts.load(Ordering::SeqCst), 0);
        }

        let (root, worker, posts) = pull_request_server(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "develop",
            r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null,"pull_request":{}}"#,
            Some("201 Created"),
            true,
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert!(
            adapter
                .create_pull_request(pull_request_permit())
                .await
                .is_err()
        );
        worker.join().unwrap();
        assert_eq!(posts.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn ambiguous_pull_post_and_failed_postcondition_are_not_replayed() {
        use std::sync::atomic::Ordering;

        for (post_status, closes_issue) in [
            (Some("422 Unprocessable Entity"), true),
            (Some("201 Invalid JSON"), true),
            (Some("201 Created"), false),
            (None, true),
        ] {
            let (root, worker, posts) = pull_request_server(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "develop",
                r#"{"id":12,"number":5,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"title","body":null}"#,
                post_status,
                closes_issue,
            );
            let adapter = GitHubAdapter::build(
                branch_policy("org/repo", "orchestrator"),
                "test-token",
                &root,
            )
            .unwrap();
            assert_eq!(
                adapter.create_pull_request(pull_request_permit()).await,
                Err(GitHubError::AmbiguousPullWrite)
            );
            worker.join().unwrap();
            assert_eq!(posts.load(Ordering::SeqCst), 1);
        }
    }

    const CRASH_TEST_DATABASE_URL: &str = "MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL";
    const CRASH_TEST_PHASE: &str = "MIPSORCU_GITHUB_CRASH_TEST_PHASE";
    const CRASH_TEST_API_ROOT: &str = "MIPSORCU_GITHUB_CRASH_TEST_API_ROOT";
    const CRASH_TEST_MARKER: &str = "MIPSORCU_GITHUB_CRASH_TEST_MARKER";
    const CRASH_TEST_OWNER: &str = "github-branch-crash-child";
    const CRASH_TEST_TASK_ID: uuid::Uuid =
        uuid::Uuid::from_u128(0x20261121000300000000000000000001);
    const CRASH_TEST_IDEMPOTENCY_KEY: uuid::Uuid =
        uuid::Uuid::from_u128(0x20261121000300000000000000000002);
    const CRASH_TEST_BASE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CRASH_TEST_HEAD_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CrashWriteKind {
        Branch,
        PullRequest,
    }

    #[derive(Clone)]
    struct CrashPolicy;

    impl crate::engine::TrustedPolicySource for CrashPolicy {
        async fn load_policy(
            &self,
            _: &crate::domain::TaskRecord,
        ) -> Result<crate::domain::TrustedPolicy, ()> {
            Ok(crate::domain::TrustedPolicy {
                base_ref: "develop".to_owned(),
                base_sha: CRASH_TEST_BASE_SHA.to_owned(),
                allowed_assignee: "bot".to_owned(),
                required_checks: vec!["ci".to_owned()],
                max_attempts: 3,
                max_runtime: Duration::from_secs(60),
                max_model_tokens: 100,
            })
        }
    }

    #[derive(Clone)]
    struct CrashEvidence;

    impl crate::engine::EvidenceSource for CrashEvidence {
        async fn observe(
            &self,
            _: &crate::domain::TaskRecord,
            _: &crate::domain::TrustedPolicy,
        ) -> Result<crate::domain::ObservedFacts, ()> {
            Ok(crate::domain::ObservedFacts {
                policy_base_ref: "develop".to_owned(),
                policy_base_sha: CRASH_TEST_BASE_SHA.to_owned(),
                issue_open: true,
                base_sha: CRASH_TEST_BASE_SHA.to_owned(),
                ..crate::domain::ObservedFacts::default()
            })
        }
    }

    struct CrashRecovery;

    impl crate::postgres::RecoveryVerifier for CrashRecovery {
        fn verify_stopped(&self, _: uuid::Uuid, _: &str, _: i64) -> Option<serde_json::Value> {
            Some(serde_json::json!({"test_child_killed_by_parent": true}))
        }
    }

    #[derive(Clone)]
    struct BranchCrashRunner {
        database_url: String,
        api_root: String,
        marker: Option<std::path::PathBuf>,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        write_kind: CrashWriteKind,
    }

    impl crate::engine::StageRunner for BranchCrashRunner {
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
            lease: &crate::postgres::Lease,
            operation_key: uuid::Uuid,
            stage: crate::engine::Stage,
            task: &crate::domain::TaskRecord,
            policy: &crate::domain::TrustedPolicy,
            budget: crate::engine::ExecutionBudget,
            cancellation: crate::agent::Cancellation,
        ) -> Result<crate::engine::StageOutput, crate::engine::StageFailure> {
            if cancellation.cancelled() {
                return Err(crate::engine::StageFailure::Cancelled);
            }
            self.execute(lease, operation_key, stage, task, policy, budget)
                .await
        }

        async fn stop_and_verify(
            &self,
            _: &crate::postgres::Lease,
            _: uuid::Uuid,
        ) -> Result<(), ()> {
            // The parent test has already waited for the only synthetic child.
            Ok(())
        }

        async fn execute(
            &self,
            lease: &crate::postgres::Lease,
            operation_key: uuid::Uuid,
            stage: crate::engine::Stage,
            task: &crate::domain::TaskRecord,
            _: &crate::domain::TrustedPolicy,
            _: crate::engine::ExecutionBudget,
        ) -> Result<crate::engine::StageOutput, crate::engine::StageFailure> {
            use std::sync::atomic::Ordering;

            self.calls.fetch_add(1, Ordering::SeqCst);
            if stage != crate::engine::Stage::Plan {
                return Err(crate::engine::StageFailure::InvalidConfiguration);
            }

            let (client, connection) =
                tokio_postgres::connect(&self.database_url, tokio_postgres::NoTls)
                    .await
                    .map_err(|_| crate::engine::StageFailure::Internal)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let live_intent: i64 = client
                .query_one(
                    "SELECT count(*) FROM orchestrator.task_operations o \
                     JOIN orchestrator.tasks t ON t.id=o.task_id \
                     JOIN orchestrator.execution_lease l ON l.task_id=t.id AND l.fencing_token=o.fencing_token \
                     WHERE o.operation_key=$1 AND o.task_id=$2 AND o.result IS NULL \
                       AND o.operation='plan' AND t.status::text='planning' \
                       AND l.owner=$3 AND l.expires_at > clock_timestamp()",
                    &[&operation_key, &lease.task_id, &lease.owner],
                )
                .await
                .map_err(|_| crate::engine::StageFailure::Internal)?
                .get(0);
            if live_intent != 1 || lease.task_id != CRASH_TEST_TASK_ID {
                return Err(crate::engine::StageFailure::InvalidOperationResult);
            }

            // This test-only permit exercises the adapter after a real durable Engine intent.
            // It does not derive production authority from database or fake GitHub state.
            let permit = BranchWritePermit::synthetic(
                lease.task_id,
                operation_key,
                task.issue_number,
                u64::try_from(lease.fencing_token)
                    .map_err(|_| crate::engine::StageFailure::InvalidOperationResult)?,
                CRASH_TEST_BASE_SHA,
            );
            let adapter = GitHubAdapter::build(
                branch_policy("org/repo", "orchestrator"),
                "synthetic-test-token",
                &self.api_root,
            )
            .map_err(|_| crate::engine::StageFailure::InvalidConfiguration)?;
            adapter
                .create_work_branch(permit)
                .await
                .map_err(|_| crate::engine::StageFailure::Internal)?;

            if self.write_kind == CrashWriteKind::PullRequest {
                // The synthetic test keeps the stage intent unresolved across this
                // second external write; production PR writes are not wired here.
                advance_fake_branch_head(&self.api_root, lease.task_id)
                    .await
                    .map_err(|_| crate::engine::StageFailure::Internal)?;
                let permit = PullRequestWritePermit::synthetic(
                    lease.task_id,
                    operation_key,
                    task.issue_number,
                    u64::try_from(lease.fencing_token)
                        .map_err(|_| crate::engine::StageFailure::InvalidOperationResult)?,
                    CRASH_TEST_BASE_SHA,
                    CRASH_TEST_HEAD_SHA,
                );
                adapter
                    .create_pull_request(permit)
                    .await
                    .map_err(|_| crate::engine::StageFailure::Internal)?;
            }

            if let Some(marker) = &self.marker {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(marker)
                    .map_err(|_| crate::engine::StageFailure::Internal)?;
                std::future::pending::<()>().await;
            }

            Ok(crate::engine::StageOutput {
                assignee: Some("bot".to_owned()),
                implementer: Some("codex".to_owned()),
                reviewer: Some("claude".to_owned()),
                session_id: Some("github-branch-crash-test".to_owned()),
                head_sha: None,
                pull_request: None,
                validation_passed: false,
                local_validation_passed: None,
                model_tokens: 1,
                mock_github_journal: None,
                plan: Some(crate::engine::MockPlan {
                    requirements: vec!["test fixture".to_owned()],
                    steps: vec!["create a simulated branch".to_owned()],
                }),
                code_change: None,
            })
        }
    }

    struct BranchCrashServer {
        address: String,
        posts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        remote_ref: std::sync::Arc<std::sync::Mutex<Option<(String, String)>>>,
        branch_advances: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        pull_posts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        remote_pull: std::sync::Arc<std::sync::Mutex<Option<(u64, String)>>>,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        worker: Option<thread::JoinHandle<()>>,
    }

    impl BranchCrashServer {
        fn start() -> Self {
            use std::sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize},
            };

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = format!("http://{}", listener.local_addr().unwrap());
            let posts = Arc::new(AtomicUsize::new(0));
            let remote_ref = Arc::new(std::sync::Mutex::new(None));
            let branch_advances = Arc::new(AtomicUsize::new(0));
            let pull_posts = Arc::new(AtomicUsize::new(0));
            let remote_pull = Arc::new(std::sync::Mutex::new(None));
            let stop = Arc::new(AtomicBool::new(false));
            let thread_posts = Arc::clone(&posts);
            let thread_ref = Arc::clone(&remote_ref);
            let thread_advances = Arc::clone(&branch_advances);
            let thread_pull_posts = Arc::clone(&pull_posts);
            let thread_pull = Arc::clone(&remote_pull);
            let thread_stop = Arc::clone(&stop);
            let worker = thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while !thread_stop.load(std::sync::atomic::Ordering::SeqCst)
                    && std::time::Instant::now() < deadline
                {
                    let (mut stream, _) = match listener.accept() {
                        Ok(connection) => connection,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => return,
                    };
                    if stream.set_nonblocking(false).is_err() {
                        return;
                    }
                    if stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .is_err()
                    {
                        return;
                    }
                    let mut request = Vec::new();
                    let mut chunk = [0_u8; 4096];
                    loop {
                        let length = match stream.read(&mut chunk) {
                            Ok(length) if length > 0 => length,
                            _ => return,
                        };
                        request.extend_from_slice(&chunk[..length]);
                        if request.len() > 16_384 {
                            return;
                        }
                        let Some(header_end) = request.windows(4).position(|w| w == b"\r\n\r\n")
                        else {
                            continue;
                        };
                        let headers = String::from_utf8_lossy(&request[..header_end]);
                        let content_length = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if request.len() >= header_end + 4 + content_length {
                            break;
                        }
                    }

                    let header_end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
                    let request_line = String::from_utf8_lossy(&request[..header_end])
                        .lines()
                        .next()
                        .unwrap_or_default()
                        .to_owned();
                    let body_start = header_end + 4;
                    let body = &request[body_start..];
                    let (status, response_body) = match request_line.as_str() {
                        "GET /repos/org/repo/commits/develop HTTP/1.1" => (
                            "200 OK",
                            format!(r#"{{"sha":"{CRASH_TEST_BASE_SHA}"}}"#),
                        ),
                        "GET /repos/org/repo/issues/17 HTTP/1.1" => (
                            "200 OK",
                            r#"{"id":17,"number":17,"state":"open","updated_at":"2026-01-01T00:00:00Z","title":"test","body":null}"#.to_owned(),
                        ),
                        "GET /repos/org/repo/git/ref/heads/orchestrator/20261121-0003-0000-0000-000000000001 HTTP/1.1" => {
                            let stored_ref = match thread_ref.lock() {
                                Ok(stored_ref) => stored_ref.clone(),
                                Err(_) => return,
                            };
                            let Some((reference, sha)) = stored_ref else {
                                return;
                            };
                            if reference != format!("refs/heads/orchestrator/{CRASH_TEST_TASK_ID}") {
                                return;
                            }
                            (
                                "200 OK",
                                format!(r#"{{"ref":"{reference}","object":{{"sha":"{sha}","type":"commit"}}}}"#),
                            )
                        }
                        "GET /repos/org/repo HTTP/1.1" => (
                            "200 OK",
                            r#"{"default_branch":"develop"}"#.to_owned(),
                        ),
                        "POST /repos/org/repo/git/refs HTTP/1.1" => {
                            thread_posts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
                                return;
                            };
                            if json["sha"] != CRASH_TEST_BASE_SHA {
                                return;
                            }
                            let Some(reference) = json["ref"].as_str() else {
                                return;
                            };
                            let mut stored_ref = match thread_ref.lock() {
                                Ok(stored_ref) => stored_ref,
                                Err(_) => return,
                            };
                            if stored_ref.is_some() {
                                ("422 Unprocessable Entity", "{}".to_owned())
                            } else {
                                *stored_ref = Some((reference.to_owned(), CRASH_TEST_BASE_SHA.to_owned()));
                                (
                                    "201 Created",
                                    format!(r#"{{"ref":"{reference}","object":{{"sha":"{CRASH_TEST_BASE_SHA}","type":"commit"}}}}"#),
                                )
                            }
                        }
                        "POST /__test/advance-branch-head HTTP/1.1" => {
                            let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
                                return;
                            };
                            let expected_ref = format!("refs/heads/orchestrator/{CRASH_TEST_TASK_ID}");
                            if json["ref"] != expected_ref || json["sha"] != CRASH_TEST_HEAD_SHA {
                                return;
                            }
                            let mut stored_ref = match thread_ref.lock() {
                                Ok(stored_ref) => stored_ref,
                                Err(_) => return,
                            };
                            if stored_ref.as_ref().is_none_or(|(reference, sha)| {
                                reference != &expected_ref || sha != CRASH_TEST_BASE_SHA
                            }) {
                                return;
                            }
                            *stored_ref = Some((expected_ref, CRASH_TEST_HEAD_SHA.to_owned()));
                            thread_advances.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            ("200 OK", r#"{"advanced":true}"#.to_owned())
                        }
                        "POST /repos/org/repo/pulls HTTP/1.1" => {
                            thread_pull_posts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
                                return;
                            };
                            let Some(pull_body) = json["body"].as_str() else {
                                return;
                            };
                            if json["head"] != format!("orchestrator/{CRASH_TEST_TASK_ID}")
                                || json["base"] != "develop"
                                || thread_ref
                                    .lock()
                                    .ok()
                                    .and_then(|stored| stored.clone())
                                    != Some((
                                        format!("refs/heads/orchestrator/{CRASH_TEST_TASK_ID}"),
                                        CRASH_TEST_HEAD_SHA.to_owned(),
                                    ))
                                || !pull_body.starts_with("Closes #17\n\n<!-- mipsorcu-operation:")
                                || !pull_body.ends_with("-->")
                            {
                                return;
                            }
                            let operation_marker = pull_body
                                .strip_prefix("Closes #17\n\n<!-- mipsorcu-operation:")
                                .and_then(|value| value.strip_suffix(" -->"));
                            if operation_marker
                                .and_then(|value| uuid::Uuid::parse_str(value).ok())
                                .is_none()
                            {
                                return;
                            }
                            let number = 23_u64;
                            if let Ok(mut stored) = thread_pull.lock() {
                                *stored = Some((number, pull_body.to_owned()));
                            } else {
                                return;
                            }
                            (
                                "201 Created",
                                format!(r#"{{"number":{number},"state":"open","merged":false,"merge_commit_sha":null,"body":{},"user":{{"id":1,"login":"bot"}},"base":{{"ref":"develop","sha":"{CRASH_TEST_BASE_SHA}","repo":{{"full_name":"org/repo"}}}},"head":{{"ref":"orchestrator/{CRASH_TEST_TASK_ID}","sha":"{CRASH_TEST_HEAD_SHA}","repo":{{"full_name":"org/repo"}}}}}}"#, serde_json::json!(pull_body)),
                            )
                        }
                        "POST /graphql HTTP/1.1" => (
                            "200 OK",
                            r#"{"data":{"repository":{"nameWithOwner":"org/repo","pullRequest":{"number":23,"closingIssuesReferences":{"nodes":[{"number":17,"repository":{"nameWithOwner":"org/repo"}}],"pageInfo":{"hasNextPage":false}}}}}}"#.to_owned(),
                        ),
                        "GET /repos/org/repo/pulls?state=all&head=org%3Aorchestrator%2F20261121-0003-0000-0000-000000000001&base=develop&per_page=100 HTTP/1.1" => {
                            let pull = match thread_pull.lock() {
                                Ok(pull) => pull.clone(),
                                Err(_) => return,
                            };
                            let Some((number, pull_body)) = pull else {
                                return;
                            };
                            (
                                "200 OK",
                                serde_json::json!([{"number":number,"body":pull_body}]).to_string(),
                            )
                        }
                        "GET /repos/org/repo/pulls/23 HTTP/1.1" => {
                            let pull = match thread_pull.lock() {
                                Ok(pull) => pull.clone(),
                                Err(_) => return,
                            };
                            let Some((number, pull_body)) = pull else {
                                return;
                            };
                            (
                                "200 OK",
                                format!(r#"{{"number":{number},"state":"open","merged":false,"merge_commit_sha":null,"body":{},"user":{{"id":1,"login":"bot"}},"base":{{"ref":"develop","sha":"{CRASH_TEST_BASE_SHA}","repo":{{"full_name":"org/repo"}}}},"head":{{"ref":"orchestrator/{CRASH_TEST_TASK_ID}","sha":"{CRASH_TEST_HEAD_SHA}","repo":{{"full_name":"org/repo"}}}}}}"#, serde_json::json!(pull_body)),
                            )
                        }
                        _ => return,
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                        response_body.len()
                    );
                    if stream.write_all(response.as_bytes()).is_err() {
                        return;
                    }
                }
            });
            Self {
                address,
                posts,
                remote_ref,
                branch_advances,
                pull_posts,
                remote_pull,
                stop,
                worker: Some(worker),
            }
        }

        fn stop_and_join(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(worker) = self.worker.take() {
                worker.join().expect("fake GitHub server thread");
            }
        }
    }

    impl Drop for BranchCrashServer {
        fn drop(&mut self) {
            self.stop_and_join();
        }
    }

    async fn advance_fake_branch_head(
        api_root: &str,
        task_id: uuid::Uuid,
    ) -> Result<(), crate::engine::StageFailure> {
        let parsed = reqwest::Url::parse(api_root)
            .map_err(|_| crate::engine::StageFailure::InvalidConfiguration)?;
        if parsed.scheme() != "http"
            || parsed.host_str() != Some("127.0.0.1")
            || parsed.port().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(crate::engine::StageFailure::InvalidConfiguration);
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|_| crate::engine::StageFailure::InvalidConfiguration)?;
        let response = client
            .post(format!("{api_root}/__test/advance-branch-head"))
            .json(&serde_json::json!({
                "ref": format!("refs/heads/orchestrator/{task_id}"),
                "sha": CRASH_TEST_HEAD_SHA
            }))
            .send()
            .await
            .map_err(|_| crate::engine::StageFailure::Internal)?;
        if response.status() != StatusCode::OK {
            return Err(crate::engine::StageFailure::Internal);
        }
        Ok(())
    }

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
            }
            let _ = self.0.wait();
        }
    }

    fn crash_test_database_url(write_kind: CrashWriteKind) -> String {
        let database_url = std::env::var(CRASH_TEST_DATABASE_URL)
            .expect("isolated PostgreSQL runner must set the test database URL");
        let config: tokio_postgres::Config = database_url
            .parse()
            .unwrap_or_else(|_| panic!("invalid PostgreSQL test URL"));
        assert!(
            matches!(config.get_hosts(), [tokio_postgres::config::Host::Tcp(host)] if host == "127.0.0.1")
                && config.get_hostaddrs().is_empty(),
            "test PostgreSQL must use the runner's loopback TCP address"
        );
        let expected_database = match write_kind {
            CrashWriteKind::Branch => "orchestrator_test_github_crash",
            CrashWriteKind::PullRequest => "orchestrator_test_github_pr_crash",
        };
        assert_eq!(
            config.get_dbname(),
            Some(expected_database),
            "test PostgreSQL must use its dedicated disposable database"
        );
        assert_eq!(
            config.get_user(),
            Some("orchestrator_test"),
            "test PostgreSQL must use the dedicated non-superuser role"
        );
        database_url
    }

    async fn crash_test_engine(
        database_url: &str,
        api_root: String,
        marker: Option<std::path::PathBuf>,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        lease_ttl: Duration,
        write_kind: CrashWriteKind,
    ) -> crate::engine::Engine<
        crate::engine::PostgresEngineStore,
        CrashPolicy,
        CrashEvidence,
        BranchCrashRunner,
        CrashRecovery,
    > {
        crate::engine::Engine {
            store: crate::engine::PostgresEngineStore::new(
                crate::postgres::TaskStore::connect(database_url)
                    .await
                    .expect("connect isolated PostgreSQL engine store"),
            ),
            policies: CrashPolicy,
            evidence: CrashEvidence,
            runner: BranchCrashRunner {
                database_url: database_url.to_owned(),
                api_root,
                marker,
                calls,
                write_kind,
            },
            recovery: CrashRecovery,
            mock_github: None,
            lease_ttl,
        }
    }

    #[tokio::test]
    async fn conditional_merge_verifies_pinned_head_and_merged_commit() {
        for (link_mode, repository, issue_state) in [
            (
                PullRequestLinkMode::DefaultBranchKeyword,
                r#"{"default_branch":"develop"}"#,
                issue(),
            ),
            (
                PullRequestLinkMode::DefaultBranchKeyword,
                r#"{"default_branch":"develop"}"#,
                closed_issue(),
            ),
            (
                PullRequestLinkMode::ExplicitIssueLink,
                r#"{"default_branch":"main"}"#,
                issue(),
            ),
        ] {
            let mut permit = MergePullRequestPermit::synthetic();
            permit.link_mode = link_mode;
            let open = open_merge_pull(permit.task_id, permit.operation_id);
            let merged = close_pull_with_identity(
                permit.task_id,
                &format!("<!-- mipsorcu-operation:{} -->", permit.operation_id),
                &permit.trusted_head_sha,
                "dddddddddddddddddddddddddddddddddddddddd",
            );
            let mut responses = merge_open_observation(open)
                .into_iter()
                .map(|body| ("200 OK", body, ""))
                .collect::<Vec<_>>();
            responses.push(("200 OK", repository, ""));
            responses.extend(merge_ready_observation(open));
            responses.push((
                "200 OK",
                r#"{"sha":"dddddddddddddddddddddddddddddddddddddddd","merged":true,"message":"Pull Request successfully merged"}"#,
                "",
            ));
            responses.push(("200 OK", r#"{"status":"ahead"}"#, ""));
            responses.push(("200 OK", issue_state, ""));
            responses.extend(
                close_observation(issue_state, merged)
                    .into_iter()
                    .take(16)
                    .map(|body| ("200 OK", body, "")),
            );
            let mut expected = merge_requests_before_put();
            expected.push("PUT /repos/org/repo/pulls/7/merge HTTP/1.1");
            expected.push("GET /repos/org/repo/compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...dddddddddddddddddddddddddddddddddddddddd HTTP/1.1");
            expected.push("GET /repos/org/repo/issues/5 HTTP/1.1");
            expected.extend(close_observation_requests().into_iter().take(16));
            assert_eq!(responses.len(), expected.len());
            let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
            let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
            let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
            let result = adapter.merge_pull_request(permit, &reader).await;
            worker.join().unwrap();
            assert_eq!(
                result,
                Ok("dddddddddddddddddddddddddddddddddddddddd".to_owned())
            );
        }
    }

    #[tokio::test]
    async fn conditional_merge_409_is_ambiguous_and_never_replayed() {
        let permit = MergePullRequestPermit::synthetic();
        let open = open_merge_pull(permit.task_id, permit.operation_id);
        let mut responses = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", r#"{"default_branch":"develop"}"#, ""));
        responses.extend(merge_ready_observation(open));
        responses.push(("409 Conflict", "{}", ""));
        let mut expected = merge_requests_before_put();
        expected.push("PUT /repos/org/repo/pulls/7/merge HTTP/1.1");
        let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
        let result = adapter.merge_pull_request(permit, &reader).await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::AmbiguousMerge));
    }

    #[tokio::test]
    async fn conditional_merge_malformed_or_negative_response_is_ambiguous_without_replay() {
        for merge_response in [
            r#"{"sha":"#,
            r#"{"sha":"dddddddddddddddddddddddddddddddddddddddd","merged":false,"message":"Merge blocked"}"#,
        ] {
            let permit = MergePullRequestPermit::synthetic();
            let open = open_merge_pull(permit.task_id, permit.operation_id);
            let mut responses = merge_open_observation(open)
                .into_iter()
                .map(|body| ("200 OK", body, ""))
                .collect::<Vec<_>>();
            responses.push(("200 OK", r#"{"default_branch":"develop"}"#, ""));
            responses.extend(merge_ready_observation(open));
            responses.push(("200 OK", merge_response, ""));
            let mut expected = merge_requests_before_put();
            expected.push("PUT /repos/org/repo/pulls/7/merge HTTP/1.1");
            assert_eq!(
                expected
                    .iter()
                    .filter(|request| request.starts_with("PUT /repos/org/repo/pulls/7/merge"))
                    .count(),
                1
            );
            assert_eq!(responses.len(), expected.len());
            let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
            let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
            let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
            let result = adapter.merge_pull_request(permit, &reader).await;
            worker.join().unwrap();
            assert_eq!(result, Err(GitHubError::AmbiguousMerge));
        }
    }

    #[tokio::test]
    async fn conditional_merge_rejects_result_outside_the_pinned_base_history() {
        let permit = MergePullRequestPermit::synthetic();
        let open = open_merge_pull(permit.task_id, permit.operation_id);
        let mut responses = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", r#"{"default_branch":"develop"}"#, ""));
        responses.extend(merge_ready_observation(open));
        responses.push((
            "200 OK",
            r#"{"sha":"dddddddddddddddddddddddddddddddddddddddd","merged":true,"message":"Pull Request successfully merged"}"#,
            "",
        ));
        responses.push(("200 OK", r#"{"status":"diverged"}"#, ""));
        let mut expected = merge_requests_before_put();
        expected.push("PUT /repos/org/repo/pulls/7/merge HTTP/1.1");
        expected.push("GET /repos/org/repo/compare/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa...dddddddddddddddddddddddddddddddddddddddd HTTP/1.1");
        let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
        let result = adapter.merge_pull_request(permit, &reader).await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::AmbiguousMerge));
    }

    #[tokio::test]
    async fn conditional_merge_rejects_default_branch_that_conflicts_with_link_mode() {
        for (link_mode, repository) in [
            (
                PullRequestLinkMode::DefaultBranchKeyword,
                r#"{"default_branch":"main"}"#,
            ),
            (
                PullRequestLinkMode::ExplicitIssueLink,
                r#"{"default_branch":"develop"}"#,
            ),
        ] {
            let mut permit = MergePullRequestPermit::synthetic();
            permit.link_mode = link_mode;
            let open = open_merge_pull(permit.task_id, permit.operation_id);
            let mut responses = merge_open_observation(open)
                .into_iter()
                .map(|body| ("200 OK", body, ""))
                .collect::<Vec<_>>();
            responses.push(("200 OK", repository, ""));
            let mut expected = merge_open_observation_requests();
            expected.push("GET /repos/org/repo HTTP/1.1");
            let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
            let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
            let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
            let result = adapter.merge_pull_request(permit, &reader).await;
            worker.join().unwrap();
            assert_eq!(result, Err(GitHubError::DefaultBranchMismatch));
        }
    }

    #[tokio::test]
    async fn conditional_merge_rejects_insufficient_rules_before_put() {
        use serde_json::json;

        for (policy_path, value, bypass_actors) in [
            (
                "/0/parameters/required_status_checks/0/integration_id",
                json!(99),
                Some(json!([])),
            ),
            (
                "/0/parameters/required_status_checks/0/integration_id",
                json!(null),
                Some(json!([])),
            ),
            (
                "/0/parameters/strict_required_status_checks_policy",
                json!(false),
                Some(json!([])),
            ),
            (
                "/1/parameters/required_approving_review_count",
                json!(0),
                Some(json!([])),
            ),
            (
                "/1/parameters/dismiss_stale_reviews_on_push",
                json!(false),
                Some(json!([])),
            ),
            ("", json!(null), None),
            (
                "",
                json!(null),
                Some(
                    json!([{"actor_id": 8, "actor_type": "Integration", "bypass_mode": "always"}]),
                ),
            ),
        ] {
            let mut rules = json!(merge_rules_parameters());
            if !policy_path.is_empty() {
                *rules.pointer_mut(policy_path).unwrap() = value;
            }
            let mut permit = MergePullRequestPermit::synthetic();
            permit.link_mode = PullRequestLinkMode::ExplicitIssueLink;
            let open = open_merge_pull(permit.task_id, permit.operation_id);
            let mut responses = merge_open_observation(open)
                .into_iter()
                .map(|body| ("200 OK", body, ""))
                .collect::<Vec<_>>();
            responses.push(("200 OK", r#"{"default_branch":"main"}"#, ""));
            responses.extend(merge_rules_responses(
                rules.as_array().unwrap(),
                bypass_actors,
            ));
            let mut expected = merge_open_observation_requests();
            expected.push("GET /repos/org/repo HTTP/1.1");
            expected.extend(MERGE_RULES_REQUESTS);
            let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
            let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
            let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
            let result = adapter.merge_pull_request(permit, &reader).await;
            worker.join().unwrap();
            assert_eq!(
                result,
                Err(GitHubError::MergeRulesInsufficient),
                "{policy_path}"
            );
        }
    }

    #[tokio::test]
    async fn conditional_merge_refuses_merge_app_bypass_before_put() {
        let permit = MergePullRequestPermit::synthetic();
        let open = open_merge_pull(permit.task_id, permit.operation_id);
        let mut responses = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", r#"{"default_branch":"develop"}"#, ""));
        responses.extend(merge_rules_responses(
            &merge_rules_parameters(),
            Some(serde_json::json!([])),
        ));
        let bypass_for_merge_app = Box::leak(
            MERGE_TARGET_RULESET
                .replace(r#""actor_type":"User""#, r#""actor_type":"Integration""#)
                .replace(r#""actor_id":18"#, r#""actor_id":17"#)
                .into_boxed_str(),
        );
        responses.push(("200 OK", bypass_for_merge_app, ""));
        responses.push(("200 OK", ORGANIZATION_REPOSITORY, ""));
        let mut expected = merge_open_observation_requests();
        expected.push("GET /repos/org/repo HTTP/1.1");
        expected.extend(MERGE_RULES_REQUESTS);
        expected.extend(&MERGE_TARGET_RULESET_REQUESTS[..2]);
        let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
        let result = adapter.merge_pull_request(permit, &reader).await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::MergeTargetRestrictionUnverified));
    }

    #[tokio::test]
    async fn merge_target_restriction_rejects_unproven_details() {
        use serde_json::{Value, from_str, json};

        let detail: Value = from_str(MERGE_TARGET_RULESET).unwrap();
        let mut absent_bypass = detail.clone();
        absent_bypass
            .as_object_mut()
            .unwrap()
            .remove("bypass_actors");
        let mut cases = vec![absent_bypass];
        for (path, value) in [
            ("/enforcement", json!("evaluate")),
            ("/source_type", json!("Organization")),
            ("/target", json!("tag")),
            ("/conditions/ref_name/include", json!(["refs/heads/main"])),
            (
                "/conditions/ref_name/exclude",
                json!(["refs/heads/develop", "refs/heads/release/**"]),
            ),
            ("/bypass_actors", Value::Null),
            (
                "/rules/0/parameters/update_allows_fetch_and_merge",
                json!(true),
            ),
            (
                "/rules",
                json!([
                    {"type":"update","parameters":{"update_allows_fetch_and_merge":false}},
                    {"type":"pull_request"}
                ]),
            ),
        ] {
            let mut invalid = detail.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            cases.push(invalid);
        }

        for invalid in cases {
            let body = Box::leak(invalid.to_string().into_boxed_str());
            let (root, worker) = mock_sequence_checked_exact(
                vec![("200 OK", body, "")],
                false,
                vec![MERGE_TARGET_RULESET_REQUESTS[0]],
            );
            let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
                .unwrap()
                .observe_merge_target_restriction(
                    NonZeroU64::new(43).unwrap(),
                    NonZeroU64::new(17).unwrap(),
                )
                .await;
            worker.join().unwrap();
            assert_eq!(result, Err(GitHubError::MergeTargetRestrictionUnverified));
        }
    }

    #[tokio::test]
    async fn merge_target_restriction_requires_the_personal_owners_pr_only_bypass() {
        use serde_json::{Value, from_str, json};

        let detail: Value = from_str(MERGE_TARGET_RULESET).unwrap();
        for (key, value) in [
            ("actor_id", json!(19)),
            ("actor_type", json!("RepositoryRole")),
            ("actor_type", json!("Team")),
            ("actor_type", json!("Integration")),
            ("bypass_mode", json!("always")),
            ("bypass_mode", json!("unknown")),
        ] {
            let mut invalid = detail.clone();
            invalid["bypass_actors"][0][key] = value;
            let body = Box::leak(invalid.to_string().into_boxed_str());
            let (root, worker) = mock_sequence_checked_exact(
                vec![("200 OK", body, ""), ("200 OK", PERSONAL_REPOSITORY, "")],
                false,
                MERGE_TARGET_RULESET_REQUESTS[..2].to_vec(),
            );
            let result = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root)
                .unwrap()
                .observe_merge_target_restriction(
                    NonZeroU64::new(43).unwrap(),
                    NonZeroU64::new(17).unwrap(),
                )
                .await;
            worker.join().unwrap();
            assert_eq!(result, Err(GitHubError::MergeTargetRestrictionUnverified));
        }
    }

    #[tokio::test]
    async fn merge_target_restriction_rejects_missing_effective_rule_and_changed_details() {
        let changed_detail = Box::leak(
            MERGE_TARGET_RULESET
                .replace(r#""actor_id":18"#, r#""actor_id":19"#)
                .into_boxed_str(),
        );
        for responses in [
            vec![
                ("200 OK", MERGE_TARGET_RULESET, ""),
                ("200 OK", PERSONAL_REPOSITORY, ""),
                ("200 OK", "[]", ""),
            ],
            vec![
                ("200 OK", MERGE_TARGET_RULESET, ""),
                ("200 OK", PERSONAL_REPOSITORY, ""),
                ("200 OK", MERGE_TARGET_EFFECTIVE, ""),
                ("200 OK", changed_detail, ""),
            ],
        ] {
            let expected = MERGE_TARGET_RULESET_REQUESTS[..responses.len()].to_vec();
            let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
            let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
                .unwrap()
                .observe_merge_target_restriction(
                    NonZeroU64::new(43).unwrap(),
                    NonZeroU64::new(17).unwrap(),
                )
                .await;
            worker.join().unwrap();
            assert_eq!(result, Err(GitHubError::MergeTargetRestrictionUnverified));
        }
    }

    #[tokio::test]
    async fn conditional_merge_rejects_base_change_after_rules_verification() {
        let permit = MergePullRequestPermit::synthetic();
        let open = open_merge_pull(permit.task_id, permit.operation_id);
        let mut responses = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", r#"{"default_branch":"develop"}"#, ""));
        let ready = merge_ready_observation(open);
        responses.extend(&ready[..ready.len() - 2]);
        responses.push(("200 OK", advanced_base(), ""));
        let mut expected = merge_requests_before_put();
        expected.pop();
        let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
        let result = adapter.merge_pull_request(permit, &reader).await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn conditional_merge_rejects_pr_retargeted_to_main_after_rules_verification() {
        let mut permit = MergePullRequestPermit::synthetic();
        permit.link_mode = PullRequestLinkMode::ExplicitIssueLink;
        let open = open_merge_pull(permit.task_id, permit.operation_id);
        let mut responses = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", r#"{"default_branch":"main"}"#, ""));
        let retargeted = Box::leak(
            open.replace(r#""ref":"develop""#, r#""ref":"main""#)
                .into_boxed_str(),
        );
        responses.extend(merge_ready_observation(retargeted));
        let (root, worker) =
            mock_sequence_checked_exact(responses, false, merge_requests_before_put());
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
        let result = adapter.merge_pull_request(permit, &reader).await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::RepositoryMismatch));
    }

    #[tokio::test]
    async fn conditional_merge_rejects_head_change_after_rules_verification() {
        let permit = MergePullRequestPermit::synthetic();
        let open = open_merge_pull(permit.task_id, permit.operation_id);
        let changed_head = Box::leak(
            open.replace(
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "cccccccccccccccccccccccccccccccccccccccc",
            )
            .into_boxed_str(),
        );
        let mut responses = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", r#"{"default_branch":"develop"}"#, ""));
        responses.extend(merge_ready_observation(changed_head));
        let (root, worker) =
            mock_sequence_checked_exact(responses, false, merge_requests_before_put());
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
        let result = adapter.merge_pull_request(permit, &reader).await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn conditional_merge_rejects_nonpassing_required_checks_before_put() {
        for check_response in [
            failed_checks(),
            r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"neutral","app":{"id":4}}]}"#,
            r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"cancelled","app":{"id":4}}]}"#,
            r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"in_progress","conclusion":null,"app":{"id":4}}]}"#,
            r#"{"total_count":1,"check_runs":[{"id":10,"name":"ci","status":"completed","conclusion":"skipped","app":{"id":4}}]}"#,
            r#"{"total_count":0,"check_runs":[]}"#,
        ] {
            let permit = MergePullRequestPermit::synthetic();
            let open = open_merge_pull(permit.task_id, permit.operation_id);
            let mut responses = merge_open_observation(open)
                .into_iter()
                .take(4)
                .map(|body| ("200 OK", body, ""))
                .collect::<Vec<_>>();
            responses.push(("200 OK", check_response, ""));
            let expected = merge_open_observation_requests()
                .into_iter()
                .take(responses.len())
                .collect();
            let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
            let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
            let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
            let result = adapter.merge_pull_request(permit, &reader).await;
            worker.join().unwrap();
            assert_eq!(result, Err(GitHubError::ChecksNotSuccessful));
        }
    }

    #[tokio::test]
    async fn conditional_merge_rejects_missing_formal_approval_before_put() {
        let permit = MergePullRequestPermit::synthetic();
        let open = open_merge_pull(permit.task_id, permit.operation_id);
        let mut responses = merge_open_observation(open)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses[6] = ("200 OK", no_reviews(), "");
        responses[12] = ("200 OK", no_reviews(), "");
        let (root, worker) =
            mock_sequence_checked_exact(responses, false, merge_open_observation_requests());
        let adapter = GitHubAdapter::build(close_adapter(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::build(close_adapter(), "ruleset-reader", &root).unwrap();
        let result = adapter.merge_pull_request(permit, &reader).await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::ReviewsInsufficient));
    }

    #[tokio::test]
    async fn closes_issue_when_develop_is_default_but_auto_close_has_not_run() {
        let task_id = uuid::Uuid::from_u128(1);
        let operation_id = uuid::Uuid::from_u128(2);
        let pull = close_pull(task_id, operation_id);
        let mut responses = close_observation(issue(), pull)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", closed_issue(), ""));
        let mut after = close_observation(closed_issue(), pull);
        after[0] = later_base();
        after[4] = r#"{"status":"ahead"}"#;
        after[10] = later_base();
        after[11] = r#"{"status":"ahead"}"#;
        responses.extend(after.into_iter().map(|body| ("200 OK", body, "")));
        let mut expected = close_observation_requests();
        expected.push("PATCH /repos/org/repo/issues/5 HTTP/1.1");
        expected.extend(close_observation_requests_for(
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        ));
        let (root, worker) = mock_sequence_checked(responses, false, Some(expected));
        let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
            .unwrap()
            .close_merged_pull_request_issue(CloseIssuePermit::synthetic())
            .await;
        worker.join().unwrap();
        assert_eq!(result, Ok(5));
    }

    #[tokio::test]
    async fn issue_close_rejected_after_preflight_sends_no_patch() {
        let permit = CloseIssuePermit::synthetic();
        let pull = close_pull(permit.task_id, permit.operation_id);
        let responses = close_observation(issue(), pull)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect();
        let (root, worker) =
            mock_sequence_checked_exact(responses, false, close_observation_requests());
        let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
            .unwrap()
            .close_merged_pull_request_issue_after(
                permit,
                ready(Err(GitHubError::InvalidTaskReference)),
            )
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::InvalidTaskReference));
    }

    #[tokio::test]
    async fn rejects_issue_close_preflight_identity_before_patch() {
        let task_id = uuid::Uuid::from_u128(1);
        let operation_id = uuid::Uuid::from_u128(2);
        let marker = format!("<!-- mipsorcu-operation:{operation_id} -->");
        let cases = [
            (
                close_pull_with_body(task_id, "Closes #5"),
                issue(),
                GitHubError::StaleRevision,
                3,
            ),
            (
                close_pull_with_body(task_id, &format!("{marker}\n{marker}")),
                issue(),
                GitHubError::StaleRevision,
                3,
            ),
            (
                close_pull_with_identity(
                    task_id,
                    &marker,
                    "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    "dddddddddddddddddddddddddddddddddddddddd",
                ),
                issue(),
                GitHubError::StaleRevision,
                3,
            ),
            (
                close_pull_with_body(task_id, &marker),
                closed_issue(),
                GitHubError::IssueStateMismatch,
                2,
            ),
        ];
        for (pull, issue_body, expected_error, request_count) in cases {
            let prefix = close_observation(issue_body, pull);
            let responses = prefix
                .iter()
                .take(request_count)
                .map(|body| ("200 OK", *body, ""))
                .collect();
            let expected = close_observation_requests()
                .into_iter()
                .take(request_count)
                .collect();
            let (root, worker) = mock_sequence_checked(responses, false, Some(expected));
            let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
                .unwrap()
                .close_merged_pull_request_issue(CloseIssuePermit::synthetic())
                .await;
            worker.join().unwrap();
            assert_eq!(result, Err(expected_error));
        }
    }

    #[tokio::test]
    async fn issue_close_rejects_changed_operation_marker_before_patch() {
        let task_id = uuid::Uuid::from_u128(1);
        let operation_id = uuid::Uuid::from_u128(2);
        let pull = close_pull(task_id, operation_id);
        let changed_pull = close_pull_with_body(task_id, "changed body without operation marker");
        let mut responses = close_observation(issue(), pull);
        responses[8] = changed_pull;
        let expected = close_observation_requests().into_iter().take(9).collect();
        let (root, worker) = mock_sequence_checked(
            responses
                .into_iter()
                .take(9)
                .map(|body| ("200 OK", body, ""))
                .collect(),
            false,
            Some(expected),
        );
        let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
            .unwrap()
            .close_merged_pull_request_issue(CloseIssuePermit::synthetic())
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn issue_close_rejects_changed_merge_sha_between_pr_observations() {
        let task_id = uuid::Uuid::from_u128(1);
        let operation_id = uuid::Uuid::from_u128(2);
        let pull = close_pull(task_id, operation_id);
        let changed_pull = close_pull_with_identity(
            task_id,
            &format!("<!-- mipsorcu-operation:{operation_id} -->"),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        );
        let mut responses = close_observation(issue(), pull);
        responses[8] = changed_pull;
        let expected = close_observation_requests().into_iter().take(9).collect();
        let (root, worker) = mock_sequence_checked(
            responses
                .into_iter()
                .take(9)
                .map(|body| ("200 OK", body, ""))
                .collect(),
            false,
            Some(expected),
        );
        let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
            .unwrap()
            .close_merged_pull_request_issue(CloseIssuePermit::synthetic())
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::StaleRevision));
    }

    #[tokio::test]
    async fn issue_close_patch_failure_is_ambiguous_and_never_replayed() {
        let task_id = uuid::Uuid::from_u128(1);
        let operation_id = uuid::Uuid::from_u128(2);
        let pull = close_pull(task_id, operation_id);
        let mut responses = close_observation(issue(), pull)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("500 Internal Server Error", "{}", ""));
        let mut expected = close_observation_requests();
        expected.push("PATCH /repos/org/repo/issues/5 HTTP/1.1");
        let (root, worker) = mock_sequence_checked(responses, false, Some(expected));
        let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
            .unwrap()
            .close_merged_pull_request_issue(CloseIssuePermit::synthetic())
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::AmbiguousIssueClose));
    }

    #[tokio::test]
    async fn issue_close_rejects_changed_operation_marker_during_verification() {
        let task_id = uuid::Uuid::from_u128(1);
        let operation_id = uuid::Uuid::from_u128(2);
        let pull = close_pull(task_id, operation_id);
        let changed_pull = close_pull_with_body(task_id, "changed body without operation marker");
        let mut responses = close_observation(issue(), pull)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", closed_issue(), ""));
        let mut after = close_observation(closed_issue(), pull);
        after[8] = changed_pull;
        responses.extend(after.into_iter().take(9).map(|body| ("200 OK", body, "")));
        let mut expected = close_observation_requests();
        expected.push("PATCH /repos/org/repo/issues/5 HTTP/1.1");
        expected.extend(close_observation_requests().into_iter().take(9));
        let (root, worker) = mock_sequence_checked(responses, false, Some(expected));
        let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
            .unwrap()
            .close_merged_pull_request_issue(CloseIssuePermit::synthetic())
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::AmbiguousIssueClose));
    }

    #[tokio::test]
    async fn changed_merged_identity_after_issue_close_is_ambiguous() {
        let task_id = uuid::Uuid::from_u128(1);
        let operation_id = uuid::Uuid::from_u128(2);
        let pull = close_pull(task_id, operation_id);
        let changed_pull = close_pull_with_identity(
            task_id,
            "<!-- mipsorcu-operation:00000000-0000-0000-0000-000000000002 -->",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "dddddddddddddddddddddddddddddddddddddddd",
        );
        let mut responses = close_observation(issue(), pull)
            .into_iter()
            .map(|body| ("200 OK", body, ""))
            .collect::<Vec<_>>();
        responses.push(("200 OK", closed_issue(), ""));
        responses.extend(
            close_observation(closed_issue(), changed_pull)
                .into_iter()
                .take(4)
                .map(|body| ("200 OK", body, "")),
        );
        let mut expected = close_observation_requests();
        expected.push("PATCH /repos/org/repo/issues/5 HTTP/1.1");
        expected.extend(close_observation_requests().into_iter().take(4));
        let (root, worker) = mock_sequence_checked(responses, false, Some(expected));
        let result = GitHubAdapter::build(close_adapter(), "test-token", &root)
            .unwrap()
            .close_merged_pull_request_issue(CloseIssuePermit::synthetic())
            .await;
        worker.join().unwrap();
        assert_eq!(result, Err(GitHubError::AmbiguousIssueClose));
    }

    #[tokio::test]
    #[ignore = "requires the disposable network-none PostgreSQL runner"]
    async fn branch_post_success_then_child_crash_recovers_ambiguous_without_replay() {
        run_post_success_crash_recovery(
            CrashWriteKind::Branch,
            "github::tests::branch_post_success_then_child_crash_recovers_ambiguous_without_replay",
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "requires the disposable network-none PostgreSQL runner"]
    async fn pull_request_post_success_then_child_crash_recovers_ambiguous_without_replay() {
        run_post_success_crash_recovery(
            CrashWriteKind::PullRequest,
            "github::tests::pull_request_post_success_then_child_crash_recovers_ambiguous_without_replay",
        )
        .await;
    }

    #[tokio::test]
    async fn explicit_issue_link_intent_requires_nondefault_branch_and_exact_link() {
        use crate::pr_effect::PullRequestLinkMode;

        const TASK_ID: uuid::Uuid = uuid::Uuid::from_u128(0x202612060001);
        let intent = synthetic_pull_request_intent(TASK_ID, PullRequestLinkMode::ExplicitIssueLink);

        let responses = intent_observation_responses_for(
            TASK_ID,
            intent.issue_number,
            &intent.base_head,
            &intent.head,
            23,
            intent.link_mode,
            "main",
        );
        let expected = intent_observation_requests(TASK_ID);
        let (root, worker) = mock_sequence_checked_exact(responses, false, expected);
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert_eq!(
            adapter
                .verify_pull_request_intent(&intent, GitHubUserId::new(42).unwrap())
                .await
                .map(|receipt| receipt.map(|verified| verified.number())),
            Ok(Some(23))
        );
        worker.join().unwrap();
    }

    #[tokio::test]
    async fn explicit_issue_link_intent_rejects_keyword_mode_and_unlinked_candidate() {
        use crate::pr_effect::PullRequestLinkMode;

        const TASK_ID: uuid::Uuid = uuid::Uuid::from_u128(0x202612060002);
        let intent = synthetic_pull_request_intent(TASK_ID, PullRequestLinkMode::ExplicitIssueLink);

        let keyword_responses = intent_observation_responses_for(
            TASK_ID,
            intent.issue_number,
            &intent.base_head,
            &intent.head,
            23,
            PullRequestLinkMode::DefaultBranchKeyword,
            "main",
        );
        let (keyword_root, keyword_worker) = mock_sequence_checked_exact(
            keyword_responses.into_iter().take(13).collect(),
            false,
            intent_observation_requests(TASK_ID)
                .into_iter()
                .take(13)
                .collect(),
        );
        let keyword_adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &keyword_root,
        )
        .unwrap();
        assert!(matches!(
            keyword_adapter
                .verify_pull_request_intent(&intent, GitHubUserId::new(42).unwrap())
                .await,
            Err(GitHubError::InvalidResponse)
        ));
        keyword_worker.join().unwrap();

        let mut unlinked_responses = intent_observation_responses_for(
            TASK_ID,
            intent.issue_number,
            &intent.base_head,
            &intent.head,
            23,
            PullRequestLinkMode::ExplicitIssueLink,
            "main",
        );
        unlinked_responses[6] = (
            "200 OK",
            r#"{"data":{"repository":{"nameWithOwner":"org/repo","pullRequest":{"number":23,"closingIssuesReferences":{"nodes":[],"pageInfo":{"hasNextPage":false}}}}}}"#,
            "",
        );
        let (unlinked_root, unlinked_worker) = mock_sequence_checked_exact(
            unlinked_responses.into_iter().take(7).collect(),
            false,
            intent_observation_requests(TASK_ID)
                .into_iter()
                .take(7)
                .collect(),
        );
        let unlinked_adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &unlinked_root,
        )
        .unwrap();
        assert!(matches!(
            unlinked_adapter
                .verify_pull_request_intent(&intent, GitHubUserId::new(42).unwrap())
                .await,
            Err(GitHubError::IssuePullMismatch)
        ));
        unlinked_worker.join().unwrap();
    }

    #[tokio::test]
    async fn explicit_issue_link_intent_rejects_default_branch_change_and_keyword_default() {
        use crate::pr_effect::PullRequestLinkMode;

        const TASK_ID: uuid::Uuid = uuid::Uuid::from_u128(0x202612060003);
        let intent = synthetic_pull_request_intent(TASK_ID, PullRequestLinkMode::ExplicitIssueLink);

        let mut changed_default = intent_observation_responses_for(
            TASK_ID,
            intent.issue_number,
            &intent.base_head,
            &intent.head,
            23,
            intent.link_mode,
            "main",
        );
        changed_default[14] = ("200 OK", r#"{"default_branch":"develop"}"#, "");
        let (root, worker) = mock_sequence_checked_exact(
            changed_default.into_iter().take(15).collect(),
            false,
            intent_observation_requests(TASK_ID)
                .into_iter()
                .take(15)
                .collect(),
        );
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert!(matches!(
            adapter
                .verify_pull_request_intent(&intent, GitHubUserId::new(42).unwrap())
                .await,
            Err(GitHubError::StaleRevision)
        ));
        worker.join().unwrap();

        let responses = vec![("200 OK", r#"{"default_branch":"develop"}"#, "")];
        let (root, worker) =
            mock_sequence_checked_exact(responses, false, vec!["GET /repos/org/repo HTTP/1.1"]);
        let adapter = GitHubAdapter::build(
            branch_policy("org/repo", "orchestrator"),
            "test-token",
            &root,
        )
        .unwrap();
        assert!(matches!(
            adapter
                .verify_pull_request_intent(&intent, GitHubUserId::new(42).unwrap())
                .await,
            Err(GitHubError::DefaultBranchMismatch)
        ));
        worker.join().unwrap();
    }

    #[tokio::test]
    #[ignore = "requires the disposable network-none PostgreSQL runner"]
    async fn pull_request_intent_reconciliation_uses_persisted_receipt_and_rejects_mismatch() {
        run_pull_request_intent_reconciliation(
            crate::pr_effect::PullRequestLinkMode::DefaultBranchKeyword,
            "orchestrator_test_github_pr_recovery",
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "requires the disposable network-none PostgreSQL runner"]
    async fn explicit_issue_link_pr_intent_recovers_before_validation() {
        run_pull_request_intent_reconciliation(
            crate::pr_effect::PullRequestLinkMode::ExplicitIssueLink,
            "orchestrator_test_github_explicit_pr_recovery",
        )
        .await;
    }

    async fn run_pull_request_intent_reconciliation(
        link_mode: crate::pr_effect::PullRequestLinkMode,
        expected_database: &str,
    ) {
        const TASK_ID: uuid::Uuid = uuid::Uuid::from_u128(0x202612030001);
        const OWNER: &str = "pr-recovery-original";
        const RECOVERY_OWNER: &str = "pr-recovery-new";
        const ISSUE: u64 = 17;
        const BASE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const HEAD_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let database_url = std::env::var(CRASH_TEST_DATABASE_URL)
            .expect("isolated PostgreSQL runner must set the test database URL");
        let config: tokio_postgres::Config = database_url
            .parse()
            .expect("valid disposable PostgreSQL URL");
        assert!(
            matches!(config.get_hosts(), [tokio_postgres::config::Host::Tcp(host)] if host == "127.0.0.1")
        );
        assert!(config.get_hostaddrs().is_empty());
        assert_eq!(config.get_dbname(), Some(expected_database));
        assert_eq!(config.get_user(), Some("orchestrator_test"));

        let (bootstrap, connection) = config
            .connect(tokio_postgres::NoTls)
            .await
            .expect("connect disposable test database");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        for migration in [
            include_str!("../migrations/0001_orchestrator.sql"),
            include_str!("../migrations/0002_execution_metadata.sql"),
            include_str!("../migrations/0003_mock_runtime_fingerprint.sql"),
            include_str!("../migrations/0004_local_candidate_hints.sql"),
        ] {
            bootstrap
                .batch_execute(migration)
                .await
                .expect("apply migration only to the disposable isolated database");
        }
        drop(bootstrap);

        let mut store = crate::postgres::TaskStore::connect(&database_url)
            .await
            .expect("connect isolated PostgreSQL task store");
        store
            .create(&crate::postgres::NewTask {
                task_id: TASK_ID,
                repository: "org/repo".to_owned(),
                issue_number: i64::try_from(ISSUE).unwrap(),
                base_sha: BASE_SHA.to_owned(),
                max_attempts: 3,
                execution_timeout: Duration::from_secs(120),
                model_budget: 100,
                idempotency_key: uuid::Uuid::from_u128(0x202612030002),
            })
            .await
            .expect("create disposable PR recovery task");

        let (client, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
            .await
            .expect("connect disposable lease fixture");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let fencing_token: i64 = client
            .query_one("SELECT nextval('orchestrator.fencing_token_seq')", &[])
            .await
            .expect("allocate original synthetic fence")
            .get(0);
        client
            .execute(
                "UPDATE orchestrator.tasks SET status='validating', attempt_count=1, \
                 assigned_worker=$2, issue_assignee='worker-login', head_sha=$3, \
                 execution_started_at=clock_timestamp(), \
                 execution_deadline=clock_timestamp() + interval '120 seconds' \
                 WHERE id=$1",
                &[&TASK_ID, &OWNER, &HEAD_SHA],
            )
            .await
            .expect("seed task state produced by prior validation");
        client
            .execute(
                "UPDATE orchestrator.execution_lease SET task_id=$1, owner=$2, fencing_token=$3, \
                 expires_at=clock_timestamp() + interval '30 seconds' WHERE singleton",
                &[&TASK_ID, &OWNER, &fencing_token],
            )
            .await
            .expect("seed live original lease");
        let original_lease = crate::postgres::Lease {
            task_id: TASK_ID,
            owner: OWNER.to_owned(),
            fencing_token,
        };

        #[cfg(target_os = "linux")]
        let (_supervisor_state, supervisor_lock, completed_operation_id, scope_fingerprint) = {
            use std::os::unix::fs::DirBuilderExt;

            let state_path = std::env::temp_dir().join(format!(
                "mipsorcu-pr-recovery-supervisor-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&state_path)
                .expect("create unique private supervisor state directory");
            let state = PrivateSupervisorState(state_path);
            let supervisor = std::sync::Arc::new(
                crate::supervisor_lock::acquire(state.path())
                    .expect("acquire isolated supervisor state lock"),
            );
            let scope_fingerprint = store
                .register_worker_supervisor_scope(&original_lease, &supervisor)
                .await
                .expect("register and bind supervisor state to the live database lease");
            store
                .verify_worker_supervisor_lease(&original_lease, &scope_fingerprint)
                .await
                .expect("verify the live lease and exact registered supervisor scope");
            let mut wrong_fingerprint = scope_fingerprint;
            wrong_fingerprint[0] ^= 1;
            assert!(matches!(
                store
                    .verify_worker_supervisor_lease(&original_lease, &wrong_fingerprint)
                    .await,
                Err(crate::postgres::StoreError::OperationConflict)
            ));

            let duplicate_state_path = std::env::temp_dir().join(format!(
                "mipsorcu-pr-recovery-supervisor-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&duplicate_state_path)
                .expect("create second private supervisor state directory");
            let _duplicate_state = PrivateSupervisorState(duplicate_state_path);
            let duplicate_supervisor = std::sync::Arc::new(
                crate::supervisor_lock::acquire(_duplicate_state.path())
                    .expect("acquire second isolated supervisor state lock"),
            );
            assert!(matches!(
                store
                    .bind_worker_supervisor(&original_lease, &duplicate_supervisor)
                    .await,
                Err(crate::postgres::StoreError::OperationConflict)
            ));

            let completed_operation_id = uuid::Uuid::from_u128(0x202612030003);
            let intent = crate::supervisor_lock::SupervisorIntent {
                task_id: TASK_ID,
                operation_id: completed_operation_id,
                attempt: 1,
                fencing_token: u64::try_from(fencing_token)
                    .expect("database fencing token must be positive"),
            };
            supervisor
                .persist_intent(intent)
                .expect("persist synthetic pre-dispatch operation intent");
            let never_dispatched = supervisor
                .verify_never_dispatched(intent)
                .expect("prove synthetic operation was never dispatched");
            supervisor
                .resolve_never_dispatched(never_dispatched)
                .expect("resolve the synthetic pre-dispatch intent");
            assert!(matches!(
                store
                    .seal_worker_supervisor(&original_lease, &supervisor, completed_operation_id,)
                    .await,
                Err(crate::postgres::StoreError::LeaseLost)
            ));
            (state, supervisor, completed_operation_id, scope_fingerprint)
        };

        let github_policy = branch_policy("org/repo", "orchestrator");
        let seed_adapter =
            GitHubAdapter::build(github_policy.clone(), "test-token", "http://127.0.0.1:1")
                .expect("construct adapter without sending a request");
        assert!(
            prepare_pull_request_intent(&mut store, &original_lease, &seed_adapter, link_mode,)
                .await
                .expect("persist initial immutable creation intent")
        );
        assert!(
            !prepare_pull_request_intent(&mut store, &original_lease, &seed_adapter, link_mode,)
                .await
                .expect("recognize an exact duplicate pending reservation")
        );
        let wrong_head = "cccccccccccccccccccccccccccccccccccccccc";
        client
            .execute(
                "UPDATE orchestrator.tasks SET head_sha=$2 WHERE id=$1",
                &[&TASK_ID, &wrong_head],
            )
            .await
            .expect("change the requested head in the disposable fixture");
        assert!(matches!(
            prepare_pull_request_intent(&mut store, &original_lease, &seed_adapter, link_mode,)
                .await,
            Err(crate::postgres::StoreError::OperationConflict)
        ));
        client
            .execute(
                "UPDATE orchestrator.tasks SET head_sha=$2 WHERE id=$1",
                &[&TASK_ID, &HEAD_SHA],
            )
            .await
            .expect("restore the original request head for recovery");
        assert!(matches!(
            store
                .reconcile_pull_request_creation(
                    &original_lease,
                    &seed_adapter,
                    GitHubUserId::new(42).unwrap(),
                )
                .await,
            Err(crate::postgres::StoreError::RecoveryRejected)
        ));
        client
            .execute(
                "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' \
                 WHERE singleton AND task_id=$1 AND fencing_token=$2",
                &[&TASK_ID, &fencing_token],
            )
            .await
            .expect("expire only the synthetic original worker lease");
        #[cfg(target_os = "linux")]
        assert!(matches!(
            store
                .verify_worker_supervisor_lease(&original_lease, &scope_fingerprint)
                .await,
            Err(crate::postgres::StoreError::LeaseLost)
        ));
        assert!(matches!(
            store
                .reconcile_pull_request_creation(
                    &original_lease,
                    &seed_adapter,
                    GitHubUserId::new(42).unwrap(),
                )
                .await,
            Err(crate::postgres::StoreError::LeaseLost)
        ));

        let trusted_policy = crate::domain::TrustedPolicy {
            base_ref: "develop".to_owned(),
            base_sha: BASE_SHA.to_owned(),
            allowed_assignee: "worker-login".to_owned(),
            required_checks: vec!["ci".to_owned()],
            max_attempts: 3,
            max_runtime: Duration::from_secs(120),
            max_model_tokens: 100,
        };
        let facts = crate::domain::ObservedFacts {
            policy_base_ref: "develop".to_owned(),
            policy_base_sha: BASE_SHA.to_owned(),
            issue_open: true,
            base_sha: BASE_SHA.to_owned(),
            head_sha: HEAD_SHA.to_owned(),
            ..crate::domain::ObservedFacts::default()
        };
        #[cfg(target_os = "linux")]
        assert!(matches!(
            store
                .recover(
                    TASK_ID,
                    RECOVERY_OWNER,
                    Duration::from_secs(30),
                    &CrashRecovery,
                    &trusted_policy,
                    &facts,
                )
                .await,
            Err(crate::postgres::StoreError::RecoveryRejected)
        ));
        #[cfg(target_os = "linux")]
        let recovery_lease = {
            let proof = store
                .seal_worker_supervisor(&original_lease, &supervisor_lock, completed_operation_id)
                .await
                .expect("seal the expired prior worker lease after its operation is resolved");
            store
                .recover(
                    TASK_ID,
                    RECOVERY_OWNER,
                    Duration::from_secs(30),
                    &proof,
                    &trusted_policy,
                    &facts,
                )
                .await
                .expect("acquire later fence after concrete supervisor stop proof")
        };
        #[cfg(not(target_os = "linux"))]
        let recovery_lease = store
            .recover(
                TASK_ID,
                RECOVERY_OWNER,
                Duration::from_secs(30),
                &CrashRecovery,
                &trusted_policy,
                &facts,
            )
            .await
            .expect("acquire later fence after stopped-worker proof");
        assert!(recovery_lease.fencing_token > fencing_token);

        let bad_pull = intent_pull_response_for(TASK_ID, ISSUE, 23, wrong_head, link_mode);
        let mut bad_responses = intent_observation_responses_for(
            TASK_ID,
            ISSUE,
            BASE_SHA,
            HEAD_SHA,
            23,
            link_mode,
            match link_mode {
                crate::pr_effect::PullRequestLinkMode::DefaultBranchKeyword => "develop",
                crate::pr_effect::PullRequestLinkMode::ExplicitIssueLink => "main",
            },
        )
        .into_iter()
        .take(6)
        .collect::<Vec<_>>();
        bad_responses[5] = ("200 OK", bad_pull, "");
        let expected_bad = intent_observation_requests(TASK_ID)
            .into_iter()
            .take(6)
            .collect();
        let (bad_root, bad_worker) =
            mock_sequence_checked_exact(bad_responses, false, expected_bad);
        let bad_adapter = GitHubAdapter::build(github_policy.clone(), "test-token", &bad_root)
            .expect("build adapter for the mismatched fake observation");
        assert!(matches!(
            store
                .reconcile_pull_request_creation(
                    &recovery_lease,
                    &bad_adapter,
                    GitHubUserId::new(42).unwrap(),
                )
                .await,
            Err(crate::postgres::StoreError::RecoveryRejected)
        ));
        bad_worker.join().unwrap();

        let pending = client
            .query_one(
                "SELECT t.pr_number, t.model_usage, o.result, t.status::text FROM orchestrator.tasks t \
                 JOIN orchestrator.task_operations o ON o.task_id=t.id \
                 WHERE t.id=$1 AND o.operation='github_pull_request_create'",
                &[&TASK_ID],
            )
            .await
            .expect("inspect pending operation after mismatch");
        assert_eq!(pending.get::<_, Option<i64>>(0), None);
        assert_eq!(pending.get::<_, i64>(1), 0);
        assert_eq!(pending.get::<_, Option<serde_json::Value>>(2), None);
        assert_eq!(pending.get::<_, String>(3), "validating");

        client
            .execute(
                "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' \
                 WHERE singleton AND task_id=$1 AND fencing_token=$2",
                &[&TASK_ID, &recovery_lease.fencing_token],
            )
            .await
            .expect("expire the intermediate synthetic recovery lease");

        let good_responses = intent_observation_responses_for(
            TASK_ID,
            ISSUE,
            BASE_SHA,
            HEAD_SHA,
            23,
            link_mode,
            match link_mode {
                crate::pr_effect::PullRequestLinkMode::DefaultBranchKeyword => "develop",
                crate::pr_effect::PullRequestLinkMode::ExplicitIssueLink => "main",
            },
        );
        let expected_good = intent_observation_requests(TASK_ID);
        let (good_root, good_worker) =
            mock_sequence_checked_exact(good_responses, false, expected_good);
        let good_adapter = GitHubAdapter::build(github_policy, "test-token", &good_root)
            .expect("build adapter for matching fake observation");
        let stage_calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let engine = crate::engine::Engine {
            store: crate::engine::PostgresEngineStore::new(store),
            policies: PrRecoveryPolicy,
            evidence: PrRecoveryEvidence {
                adapter: good_adapter,
                assignee_id: GitHubUserId::new(42).unwrap(),
            },
            runner: PrRecoveryRunner {
                calls: stage_calls.clone(),
            },
            recovery: CrashRecovery,
            mock_github: None,
            lease_ttl: Duration::from_secs(30),
        };
        assert_eq!(
            engine
                .recover_and_run(&recovery_lease, "pr-engine-recovery")
                .await
                .expect("recover the PR before dispatching Validate"),
            crate::engine::StepResult::BlockedStageFailure(
                crate::engine::StageFailure::InvalidInput
            )
        );
        assert_eq!(stage_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        good_worker.join().unwrap();
        let settled = client
            .query_one(
                "SELECT t.pr_number, t.model_usage, o.result, t.status::text FROM orchestrator.tasks t \
                 JOIN orchestrator.task_operations o ON o.task_id=t.id \
                 WHERE t.id=$1 AND o.operation='github_pull_request_create'",
                &[&TASK_ID],
            )
            .await
            .expect("inspect recovered operation");
        assert_eq!(settled.get::<_, Option<i64>>(0), Some(23));
        assert_eq!(settled.get::<_, i64>(1), 0);
        assert_eq!(settled.get::<_, String>(3), "blocked");
        assert_eq!(
            settled.get::<_, Option<serde_json::Value>>(2),
            Some(serde_json::json!({"pull_request": 23, "link_mode": link_mode}))
        );
    }

    async fn prepare_pull_request_intent(
        store: &mut crate::postgres::TaskStore,
        lease: &crate::postgres::Lease,
        github: &GitHubAdapter,
        link_mode: crate::pr_effect::PullRequestLinkMode,
    ) -> Result<bool, crate::postgres::StoreError> {
        match link_mode {
            crate::pr_effect::PullRequestLinkMode::DefaultBranchKeyword => {
                store.prepare_pull_request_creation(lease, github).await
            }
            crate::pr_effect::PullRequestLinkMode::ExplicitIssueLink => {
                store
                    .prepare_explicitly_linked_pull_request_creation(lease, github)
                    .await
            }
        }
    }

    #[cfg(target_os = "linux")]
    struct PrivateSupervisorState(std::path::PathBuf);

    #[cfg(target_os = "linux")]
    impl PrivateSupervisorState {
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for PrivateSupervisorState {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn intent_observation_requests(task_id: uuid::Uuid) -> Vec<&'static str> {
        let list = Box::leak(
            format!(
                "GET /repos/org/repo/pulls?state=all&head=org%3Aorchestrator%2F{task_id}&base=develop&per_page=100 HTTP/1.1"
            )
            .into_boxed_str(),
        );
        vec![
            "GET /repos/org/repo HTTP/1.1",
            "GET /repos/org/repo/issues/17 HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/issues/17 HTTP/1.1",
            list,
            "GET /repos/org/repo/pulls/23 HTTP/1.1",
            "POST /graphql HTTP/1.1",
            list,
            "GET /repos/org/repo/pulls/23 HTTP/1.1",
            "POST /graphql HTTP/1.1",
            "GET /repos/org/repo/issues/17 HTTP/1.1",
            "GET /repos/org/repo/commits/develop HTTP/1.1",
            "GET /repos/org/repo/pulls/23 HTTP/1.1",
            "GET /repos/org/repo/issues/17 HTTP/1.1",
            "GET /repos/org/repo HTTP/1.1",
            "POST /graphql HTTP/1.1",
        ]
    }

    fn intent_observation_responses_for(
        task_id: uuid::Uuid,
        issue_number: u64,
        base_sha: &str,
        head_sha: &str,
        pull_number: u64,
        link_mode: crate::pr_effect::PullRequestLinkMode,
        default_branch: &str,
    ) -> Vec<(&'static str, &'static str, &'static str)> {
        let issue_assignees = issue_assignees_response(issue_number);
        let issue = issue_response(issue_number);
        let base = leak_intent_response(format!(r#"{{"sha":"{base_sha}"}}"#));
        let pull =
            intent_pull_response_for(task_id, issue_number, pull_number, head_sha, link_mode);
        let list = intent_pull_list_response_for(task_id, issue_number, pull_number, link_mode);
        let graphql = leak_intent_response(format!(
            r#"{{"data":{{"repository":{{"nameWithOwner":"org/repo","pullRequest":{{"number":{pull_number},"closingIssuesReferences":{{"nodes":[{{"number":{issue_number},"repository":{{"nameWithOwner":"org/repo"}}}}],"pageInfo":{{"hasNextPage":false}}}}}}}}}}}}"#
        ));
        let default_branch = leak_intent_response(
            serde_json::json!({
                "default_branch": default_branch
            })
            .to_string(),
        );
        vec![
            ("200 OK", default_branch, ""),
            ("200 OK", issue_assignees, ""),
            ("200 OK", base, ""),
            ("200 OK", issue, ""),
            ("200 OK", list, ""),
            ("200 OK", pull, ""),
            ("200 OK", graphql, ""),
            ("200 OK", list, ""),
            ("200 OK", pull, ""),
            ("200 OK", graphql, ""),
            ("200 OK", issue, ""),
            ("200 OK", base, ""),
            ("200 OK", pull, ""),
            ("200 OK", issue_assignees, ""),
            ("200 OK", default_branch, ""),
            ("200 OK", graphql, ""),
        ]
    }

    fn issue_assignees_response(issue_number: u64) -> &'static str {
        leak_intent_response(format!(
            r#"{{"number":{issue_number},"state":"open","assignees":[{{"login":"worker-login","id":42}}]}}"#
        ))
    }

    fn issue_response(issue_number: u64) -> &'static str {
        leak_intent_response(format!(r#"{{"number":{issue_number},"state":"open"}}"#))
    }

    fn intent_pull_list_response_for(
        task_id: uuid::Uuid,
        issue_number: u64,
        pull_number: u64,
        link_mode: crate::pr_effect::PullRequestLinkMode,
    ) -> &'static str {
        let body = intent_pr_body(task_id, issue_number, link_mode);
        leak_intent_response(serde_json::json!([{"number":pull_number,"body":body}]).to_string())
    }

    fn intent_pull_response_for(
        task_id: uuid::Uuid,
        issue_number: u64,
        pull_number: u64,
        head_sha: &str,
        link_mode: crate::pr_effect::PullRequestLinkMode,
    ) -> &'static str {
        let body = intent_pr_body(task_id, issue_number, link_mode);
        leak_intent_response(serde_json::json!({
            "number": pull_number,
            "state": "open",
            "merged": false,
            "draft": false,
            "merge_commit_sha": null,
            "body": body,
            "user": {"login": "bot", "id": 9},
            "base": {"ref": "develop", "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "repo": {"full_name": "org/repo"}},
            "head": {"ref": format!("orchestrator/{task_id}"), "sha": head_sha, "repo": {"full_name": "org/repo"}}
        })
        .to_string())
    }

    fn intent_pr_body(
        task_id: uuid::Uuid,
        issue_number: u64,
        link_mode: crate::pr_effect::PullRequestLinkMode,
    ) -> String {
        match link_mode {
            crate::pr_effect::PullRequestLinkMode::DefaultBranchKeyword => {
                crate::pr_effect::default_develop_pr_body(
                    issue_number,
                    crate::pr_effect::PullRequestIntent::key(task_id),
                )
            }
            crate::pr_effect::PullRequestLinkMode::ExplicitIssueLink => {
                crate::pr_effect::explicit_develop_pr_body(
                    crate::pr_effect::PullRequestIntent::key(task_id),
                )
            }
        }
    }

    fn synthetic_pull_request_intent(
        task_id: uuid::Uuid,
        link_mode: crate::pr_effect::PullRequestLinkMode,
    ) -> crate::pr_effect::PullRequestIntent {
        crate::pr_effect::PullRequestIntent {
            task_id,
            attempt: 1,
            dispatch_fence: 7,
            repository: "org/repo".to_owned(),
            issue_number: 17,
            issue_assignee: "worker-login".to_owned(),
            base_head: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            head_ref: format!("orchestrator/{task_id}"),
            head: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            link_mode,
        }
    }

    struct PrRecoveryPolicy;

    impl crate::engine::TrustedPolicySource for PrRecoveryPolicy {
        async fn load_policy(
            &self,
            _: &crate::domain::TaskRecord,
        ) -> Result<crate::domain::TrustedPolicy, ()> {
            Ok(crate::domain::TrustedPolicy {
                base_ref: "develop".to_owned(),
                base_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
                allowed_assignee: "worker-login".to_owned(),
                required_checks: vec!["ci".to_owned()],
                max_attempts: 3,
                max_runtime: Duration::from_secs(120),
                max_model_tokens: 100,
            })
        }
    }

    struct PrRecoveryEvidence {
        adapter: GitHubAdapter,
        assignee_id: GitHubUserId,
    }

    impl crate::engine::EvidenceSource for PrRecoveryEvidence {
        fn pull_request_recovery_adapter(&self) -> Option<(&GitHubAdapter, GitHubUserId)> {
            Some((&self.adapter, self.assignee_id))
        }

        async fn observe(
            &self,
            task: &crate::domain::TaskRecord,
            policy: &crate::domain::TrustedPolicy,
        ) -> Result<crate::domain::ObservedFacts, ()> {
            let head_sha = task.head_sha.clone().ok_or(())?;
            let mut facts = crate::domain::ObservedFacts {
                policy_base_ref: policy.base_ref.clone(),
                policy_base_sha: policy.base_sha.clone(),
                issue_open: true,
                base_sha: policy.base_sha.clone(),
                head_sha: head_sha.clone(),
                approved_assignee: policy.allowed_assignee.clone(),
                ..crate::domain::ObservedFacts::default()
            };
            if let Some(number) = task.pull_request {
                facts.pr_number = Some(number);
                facts.pr_head_sha = Some(head_sha.clone());
                facts.pr_base_ref = Some(policy.base_ref.clone());
                facts.pr_base_sha = Some(policy.base_sha.clone());
                facts.validated_head_sha = Some(head_sha.clone());
                facts.checks_passed = policy.required_checks.clone();
                facts.ci = Some(crate::domain::CiObservation {
                    head_sha,
                    pull_request: number,
                    status: crate::domain::CiStatus::Passed,
                });
            }
            Ok(facts)
        }
    }

    struct PrRecoveryRunner {
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl crate::engine::StageRunner for PrRecoveryRunner {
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

        async fn execute(
            &self,
            _: &crate::postgres::Lease,
            _: uuid::Uuid,
            stage: crate::engine::Stage,
            task: &crate::domain::TaskRecord,
            _: &crate::domain::TrustedPolicy,
            _: crate::engine::ExecutionBudget,
        ) -> Result<crate::engine::StageOutput, crate::engine::StageFailure> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(stage, crate::engine::Stage::Validate);
            assert_eq!(task.pull_request, Some(23));
            assert_eq!(task.state, crate::domain::State::Validating);
            Err(crate::engine::StageFailure::InvalidInput)
        }

        async fn execute_with_cancellation(
            &self,
            lease: &crate::postgres::Lease,
            operation: uuid::Uuid,
            stage: crate::engine::Stage,
            task: &crate::domain::TaskRecord,
            policy: &crate::domain::TrustedPolicy,
            budget: crate::engine::ExecutionBudget,
            _: crate::agent::Cancellation,
        ) -> Result<crate::engine::StageOutput, crate::engine::StageFailure> {
            self.execute(lease, operation, stage, task, policy, budget)
                .await
        }

        async fn stop_and_verify(
            &self,
            _: &crate::postgres::Lease,
            _: uuid::Uuid,
        ) -> Result<(), ()> {
            Ok(())
        }
    }

    fn leak_intent_response(response: String) -> &'static str {
        Box::leak(response.into_boxed_str())
    }

    async fn run_post_success_crash_recovery(write_kind: CrashWriteKind, test_name: &str) {
        use std::{
            fs,
            os::unix::process::ExitStatusExt,
            sync::atomic::{AtomicUsize, Ordering},
        };

        let database_url = crash_test_database_url(write_kind);
        if std::env::var(CRASH_TEST_PHASE).as_deref() == Ok("post") {
            let api_root = std::env::var(CRASH_TEST_API_ROOT)
                .expect("parent supplies only its fake loopback API root");
            let parsed_root = reqwest::Url::parse(&api_root)
                .unwrap_or_else(|_| panic!("invalid synthetic API root"));
            assert!(
                parsed_root.scheme() == "http"
                    && parsed_root.host_str() == Some("127.0.0.1")
                    && parsed_root.port().is_some_and(|port| port != 0)
                    && parsed_root.username().is_empty()
                    && parsed_root.password().is_none()
                    && parsed_root.path() == "/"
                    && parsed_root.query().is_none()
                    && parsed_root.fragment().is_none(),
                "synthetic API must use the parent loopback server"
            );
            let marker = std::path::PathBuf::from(
                std::env::var(CRASH_TEST_MARKER).expect("parent supplies child marker path"),
            );
            let marker_name = marker.file_name().and_then(|name| name.to_str());
            assert!(
                marker.parent() == Some(std::path::Path::new("/tmp"))
                    && marker_name
                        .and_then(|name| name.strip_prefix("mipsorcu-github-crash-"))
                        .and_then(|name| name.strip_suffix(".ready"))
                        .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok()),
                "child marker must be a uniquely named temporary file"
            );
            let engine = crash_test_engine(
                &database_url,
                api_root,
                Some(marker),
                std::sync::Arc::new(AtomicUsize::new(0)),
                Duration::from_secs(2),
                write_kind,
            )
            .await;
            let _ = engine.run_one(CRASH_TEST_TASK_ID, CRASH_TEST_OWNER).await;
            panic!("parent must kill the child after the simulated GitHub write");
        }

        let config: tokio_postgres::Config = database_url
            .parse()
            .unwrap_or_else(|_| panic!("invalid isolated PostgreSQL URL"));
        let (bootstrap, connection) = config
            .connect(tokio_postgres::NoTls)
            .await
            .expect("connect disposable test database");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let dedicated_non_superuser: bool = bootstrap
            .query_one(
                "SELECT rolname = 'orchestrator_test' AND NOT rolsuper \
                 FROM pg_roles WHERE rolname = current_user",
                &[],
            )
            .await
            .expect("inspect dedicated database role")
            .get(0);
        assert!(dedicated_non_superuser);
        let existing_schema: i64 = bootstrap
            .query_one(
                "SELECT count(*) FROM pg_namespace \
                 WHERE nspname NOT IN ('pg_catalog', 'information_schema', 'public') \
                   AND nspname NOT LIKE 'pg_toast%'",
                &[],
            )
            .await
            .expect("inspect schemas before migration")
            .get(0);
        let existing_public_objects: i64 = bootstrap
            .query_one(
                "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace \
                 WHERE n.nspname='public' AND c.relkind IN ('r','v','m','S','f','p')",
                &[],
            )
            .await
            .expect("inspect public objects before migration")
            .get(0);
        assert_eq!((existing_schema, existing_public_objects), (0, 0));
        for migration in [
            include_str!("../migrations/0001_orchestrator.sql"),
            include_str!("../migrations/0002_execution_metadata.sql"),
            include_str!("../migrations/0003_mock_runtime_fingerprint.sql"),
            include_str!("../migrations/0004_local_candidate_hints.sql"),
        ] {
            bootstrap
                .batch_execute(migration)
                .await
                .expect("apply migration only after isolated empty-schema checks");
        }
        drop(bootstrap);

        let task_store = crate::postgres::TaskStore::connect(&database_url)
            .await
            .expect("connect dedicated test store");
        task_store
            .create(&crate::postgres::NewTask {
                task_id: CRASH_TEST_TASK_ID,
                repository: "org/repo".to_owned(),
                issue_number: 17,
                base_sha: CRASH_TEST_BASE_SHA.to_owned(),
                max_attempts: 3,
                execution_timeout: Duration::from_secs(60),
                model_budget: 100,
                idempotency_key: CRASH_TEST_IDEMPOTENCY_KEY,
            })
            .await
            .expect("create disposable GitHub-write crash task");
        drop(task_store);

        let mut server = BranchCrashServer::start();
        let marker = std::env::temp_dir().join(format!(
            "mipsorcu-github-crash-{}.ready",
            uuid::Uuid::new_v4()
        ));
        let child = Command::new(std::env::current_exe().expect("current test executable"))
            .args(["--exact", test_name, "--ignored", "--nocapture"])
            .env_clear()
            .env("HOME", "/tmp")
            .env(CRASH_TEST_DATABASE_URL, &database_url)
            .env(CRASH_TEST_PHASE, "post")
            .env(CRASH_TEST_API_ROOT, &server.address)
            .env(CRASH_TEST_MARKER, &marker)
            .spawn()
            .expect("spawn only the synthetic test child");
        let mut child = ChildGuard(child);
        tokio::time::timeout(Duration::from_secs(15), async {
            while !marker.exists() {
                if child.0.try_wait().expect("poll test child").is_some() {
                    panic!("test child exited before the parent observed the successful write");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("test child must report successful GitHub write within the bound");
        assert!(
            child
                .0
                .try_wait()
                .expect("confirm child remains alive")
                .is_none(),
            "child must still be running between remote success and durable completion"
        );

        let (client, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
            .await
            .expect("open independent recovery observer connection");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let persisted = client
            .query_one(
                "SELECT o.operation_key, o.fencing_token, o.result, t.status::text, \
                        l.owner, l.expires_at > clock_timestamp() \
                 FROM orchestrator.task_operations o \
                 JOIN orchestrator.tasks t ON t.id=o.task_id \
                 JOIN orchestrator.execution_lease l ON l.task_id=t.id AND l.fencing_token=o.fencing_token \
                 WHERE o.task_id=$1 AND o.operation='plan'",
                &[&CRASH_TEST_TASK_ID],
            )
            .await
            .expect("read child durable operation and active lease");
        let operation_key: uuid::Uuid = persisted.get(0);
        let fencing_token: i64 = persisted.get(1);
        let result: Option<serde_json::Value> = persisted.get(2);
        let state: String = persisted.get(3);
        let owner: String = persisted.get(4);
        let lease_live: bool = persisted.get(5);
        assert!(result.is_none());
        assert_eq!(state, "planning");
        assert_eq!(owner, CRASH_TEST_OWNER);
        assert!(lease_live);

        let remote_ref = server
            .remote_ref
            .lock()
            .expect("read fake GitHub state")
            .clone();
        let expected_head_sha = match write_kind {
            CrashWriteKind::Branch => CRASH_TEST_BASE_SHA,
            CrashWriteKind::PullRequest => CRASH_TEST_HEAD_SHA,
        };
        assert_eq!(
            remote_ref,
            Some((
                format!("refs/heads/orchestrator/{CRASH_TEST_TASK_ID}"),
                expected_head_sha.to_owned(),
            ))
        );
        assert_eq!(server.posts.load(Ordering::SeqCst), 1);
        assert_eq!(
            server.branch_advances.load(Ordering::SeqCst),
            match write_kind {
                CrashWriteKind::Branch => 0,
                CrashWriteKind::PullRequest => 1,
            }
        );
        match write_kind {
            CrashWriteKind::Branch => assert_eq!(server.pull_posts.load(Ordering::SeqCst), 0),
            CrashWriteKind::PullRequest => {
                assert_eq!(server.pull_posts.load(Ordering::SeqCst), 1);
                assert_eq!(
                    server
                        .remote_pull
                        .lock()
                        .expect("read fake PR state")
                        .clone(),
                    Some((
                        23,
                        format!(
                            "Closes #17\n\n<!-- mipsorcu-operation:{} -->",
                            operation_key
                        )
                    ))
                );
            }
        }

        child
            .0
            .kill()
            .expect("SIGKILL only the spawned child process");
        let child_status = child.0.wait().expect("wait for killed child");
        assert_eq!(child_status.signal(), Some(9));
        fs::remove_file(&marker).expect("remove child synchronization marker");
        drop(child);

        let prior = crate::postgres::Lease {
            task_id: CRASH_TEST_TASK_ID,
            owner,
            fencing_token,
        };
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let expired: bool = client
                    .query_one(
                        "SELECT expires_at <= clock_timestamp() FROM orchestrator.execution_lease WHERE task_id=$1",
                        &[&CRASH_TEST_TASK_ID],
                    )
                    .await
                    .expect("observe lease expiry using PostgreSQL clock")
                    .get(0);
                if expired {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("child lease must expire within the bound");
        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let engine = crash_test_engine(
            &database_url,
            server.address.clone(),
            None,
            std::sync::Arc::clone(&calls),
            Duration::from_secs(30),
            write_kind,
        )
        .await;
        assert_eq!(
            engine
                .recover_and_run(&prior, "github-branch-crash-recovery")
                .await
                .expect("recover the killed child under a later fence"),
            crate::engine::StepResult::BlockedAmbiguousOperation
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(server.posts.load(Ordering::SeqCst), 1);
        assert_eq!(
            server.pull_posts.load(Ordering::SeqCst),
            match write_kind {
                CrashWriteKind::Branch => 0,
                CrashWriteKind::PullRequest => 1,
            }
        );
        assert_eq!(
            *server
                .remote_ref
                .lock()
                .expect("read persisted fake remote state"),
            Some((
                format!("refs/heads/orchestrator/{CRASH_TEST_TASK_ID}"),
                expected_head_sha.to_owned(),
            ))
        );
        assert_eq!(
            server.branch_advances.load(Ordering::SeqCst),
            match write_kind {
                CrashWriteKind::Branch => 0,
                CrashWriteKind::PullRequest => 1,
            }
        );

        let recovered = client
            .query_one(
                "SELECT t.status::text, o.result, l.task_id, l.fencing_token \
                 FROM orchestrator.tasks t \
                 JOIN orchestrator.task_operations o ON o.task_id=t.id \
                 CROSS JOIN orchestrator.execution_lease l \
                 WHERE t.id=$1 AND o.operation_key=$2",
                &[&CRASH_TEST_TASK_ID, &operation_key],
            )
            .await
            .expect("inspect blocked durable operation after recovery");
        assert_eq!(recovered.get::<_, String>(0), "blocked");
        assert!(recovered.get::<_, Option<serde_json::Value>>(1).is_none());
        assert_eq!(recovered.get::<_, Option<uuid::Uuid>>(2), None);
        assert!(recovered.get::<_, i64>(3) > fencing_token);

        let stale_complete = crate::postgres::TaskStore::connect(&database_url)
            .await
            .expect("connect stale-fence observer")
            .complete_operation(
                &prior,
                operation_key,
                &serde_json::json!({"simulated": true}),
                0,
            )
            .await;
        assert!(matches!(
            stale_complete,
            Err(crate::postgres::StoreError::LeaseLost)
        ));

        server.stop_and_join();
        assert_eq!(server.posts.load(Ordering::SeqCst), 1);
    }
}

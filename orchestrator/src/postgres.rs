use std::{fmt, net::IpAddr, str::FromStr, sync::Arc, time::Duration};

use crate::domain::{
    self, CiObservation, CiStatus, ObservedFacts, State, TaskRecord, TrustedPolicy,
};
use crate::engine::Stage;
use crate::github::{
    GitHubAdapter, GitHubPolicy, GitHubUserId, VerifiedMergeIntent, VerifiedPullRequestIntent,
};
use crate::mock_github::MockGitHubJournalEntry;
use crate::pr_effect::{MergeIntent, PullRequestIntent, PullRequestLinkMode};
use sha3::{Digest, Sha3_256};
use tokio_postgres::{Client, Config, NoTls, Row, Transaction, config::Host};
use uuid::Uuid;

const MAX_OPERATION_RESULT_BYTES: i32 = 8 * 1024 * 1024;
const MAX_PULL_REQUEST_CREATION_RESULT_BYTES: i32 = 128;
const ISSUE_CLOSE_OPERATION: &str = "github_issue_close";
const PULL_REQUEST_CREATE_OPERATION: &str = "github_pull_request_create";
const PULL_REQUEST_MERGE_OPERATION: &str = "github_pull_request_merge";
const SUPERVISOR_SCOPE_OPERATION: &str = "supervisor_lease_scope";
const IMPLEMENT_OPERATION: &str = "implement";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ImplementationResultV1 {
    result_type: String,
    format_version: u8,
    stage: Stage,
    metadata: ImplementationMetadataV1,
    model_tokens: u64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ImplementationMetadataV1 {
    assignee: Option<String>,
    implementer: Option<String>,
    reviewer: Option<String>,
    session_id: Option<String>,
    head_sha: Option<String>,
    pull_request: Option<u64>,
    validation_passed: bool,
    local_validation_passed: Option<bool>,
}

#[derive(Debug)]
pub enum StoreError {
    Database(tokio_postgres::Error),
    InvalidRecord,
    LeaseOccupied,
    LeaseLost,
    TaskMissing,
    OperationConflict,
    InvalidInput,
    RecoveryRejected,
    HumanActionPending,
}

impl From<tokio_postgres::Error> for StoreError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Database(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Lease {
    pub task_id: Uuid,
    pub owner: String,
    pub fencing_token: i64,
}

/// Caller-supplied identity expected for a local implementation candidate.
/// These values must come from trusted current task and policy context.
/// Matching database values do not prove that an implementation ran or is valid.
#[derive(Clone)]
pub struct LocalCandidateHintExpectation {
    pub operation_key: Uuid,
    pub attempt: u32,
    pub request_hash: [u8; 32],
    pub base_sha: String,
    pub parent_sha: String,
}

/// Cross-checked database metadata for a local candidate. This is only an
/// untrusted hint: it is not evidence of execution, authorization, commit
/// existence, ancestry, or validator approval, and it must not authorize a
/// state transition or operation replay.
#[derive(Clone, Eq, PartialEq)]
pub struct LocalCandidateHint {
    pub operation_key: Uuid,
    pub task_id: Uuid,
    pub attempt: u32,
    pub original_fencing_token: i64,
    pub request_hash: [u8; 32],
    pub base_sha: String,
    pub parent_sha: String,
    pub candidate_sha: String,
    pub result_digest: [u8; 32],
    pub model_tokens: u64,
}

impl fmt::Debug for LocalCandidateHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCandidateHint")
            .field("operation_key", &self.operation_key)
            .field("task_id", &self.task_id)
            .field("attempt", &self.attempt)
            .field("original_fencing_token", &self.original_fencing_token)
            .field("candidate_sha", &"[UNTRUSTED]")
            .field("result_digest", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Eq, PartialEq)]
pub enum OperationStatus {
    NewlyPrepared,
    Ambiguous,
    Completed {
        result: serde_json::Value,
        fencing_token: i64,
    },
}

/// Expected identity of a prepared stage operation at provider dispatch.
/// This is a read-only check of the pending DB row, not proof that the command
/// or provider route is safe by itself.
#[cfg(target_os = "linux")]
pub(crate) struct PendingWorkerOperation {
    pub(crate) operation_id: Uuid,
    pub(crate) stage: Stage,
    pub(crate) request_hash: [u8; 32],
    pub(crate) task_state: State,
    pub(crate) attempt: u32,
    pub(crate) issue_number: u64,
    pub(crate) base_sha: String,
    pub(crate) head_sha: Option<String>,
}

/// An in-process reservation returned only to the caller that inserted the
/// pending close record. The originating store is the only one that can
/// recheck it. Recovery cannot recreate it or authorize another send.
pub struct IssueCloseReservation {
    origin: Arc<()>,
    lease: Lease,
    request_hash: [u8; 32],
    issue_number: u64,
    pull_request: u64,
}

impl IssueCloseReservation {
    pub fn lease(&self) -> &Lease {
        &self.lease
    }

    pub fn operation_key(&self) -> Uuid {
        issue_close_operation_key(self.lease.task_id)
    }

    pub(crate) fn matches_subject(&self, issue_number: u64, pull_request: u64) -> bool {
        self.issue_number == issue_number && self.pull_request == pull_request
    }

    #[cfg(test)]
    pub(crate) fn synthetic(lease: &Lease, issue_number: u64, pull_request: u64) -> Self {
        Self {
            origin: Arc::new(()),
            lease: lease.clone(),
            request_hash: [0; 32],
            issue_number,
            pull_request,
        }
    }
}

pub enum IssueClosePreparation {
    Reserved(IssueCloseReservation),
    Existing(OperationStatus),
}

impl fmt::Debug for OperationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewlyPrepared => f.write_str("NewlyPrepared"),
            Self::Ambiguous => f.write_str("Ambiguous"),
            Self::Completed { fencing_token, .. } => f
                .debug_struct("Completed")
                .field("result", &"[REDACTED]")
                .field("fencing_token", fencing_token)
                .finish(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NewTask {
    pub task_id: Uuid,
    pub repository: String,
    pub issue_number: i64,
    pub base_sha: String,
    pub max_attempts: i32,
    pub execution_timeout: Duration,
    pub model_budget: i64,
    pub idempotency_key: Uuid,
}

/// Implemented by the trusted supervisor, never by the task database.
/// The supervisor must independently prove that the prior worker and every
/// process it started have stopped. Returned object contents are not persisted.
pub trait RecoveryVerifier: Send + Sync {
    #[cfg(target_os = "linux")]
    fn sealed_worker_lease(&self) -> Option<&crate::supervisor_lock::SealedWorkerLease> {
        None
    }

    fn verify_stopped(
        &self,
        task_id: Uuid,
        old_owner: &str,
        expired_fencing_token: i64,
    ) -> Option<serde_json::Value>;
}

pub struct TaskStore {
    client: Client,
    issue_close_origin: Arc<()>,
}

/// Deterministic task-scoped key for the one post-merge Issue-close attempt.
/// Possession of this key or its database row does not authorize a GitHub write.
pub fn issue_close_operation_key(task_id: Uuid) -> Uuid {
    let mut digest = Sha3_256::new();
    digest.update(b"mipsorcu:github-issue-close:v1:");
    digest.update(task_id.as_bytes());
    let hash = digest.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn supervisor_scope_operation_key(task_id: Uuid, fencing_token: i64) -> Uuid {
    let mut digest = Sha3_256::new();
    digest.update(b"mipsorcu:supervisor-lease-scope:v1:");
    digest.update(task_id.as_bytes());
    digest.update(fencing_token.to_be_bytes());
    let hash = digest.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn validate_issue_close_evidence(
    task: &TaskRecord,
    policy: &TrustedPolicy,
    facts: &ObservedFacts,
) -> Result<(), StoreError> {
    if policy.base_ref != "develop" || !facts.pr_merged {
        return Err(StoreError::InvalidRecord);
    }
    let mut completed = task.clone();
    domain::transition_from(task, &mut completed, State::Completed, policy, facts)
        .map_err(|_| StoreError::InvalidRecord)
}

fn issue_close_request_hash(
    task: &TaskRecord,
    repository: &str,
    policy: &TrustedPolicy,
    facts: &ObservedFacts,
) -> Result<[u8; 32], StoreError> {
    let issue_number = i64::try_from(task.issue_number).map_err(|_| StoreError::InvalidRecord)?;
    let pull_number = i64::try_from(facts.pr_number.ok_or(StoreError::InvalidRecord)?)
        .map_err(|_| StoreError::InvalidRecord)?;
    let issue_number_bytes = issue_number.to_be_bytes();
    let pull_number_bytes = pull_number.to_be_bytes();
    let merge_sha = facts
        .merge_commit_sha
        .as_deref()
        .ok_or(StoreError::InvalidRecord)?;
    let head_sha = task.head_sha.as_deref().ok_or(StoreError::InvalidRecord)?;
    let mut digest = Sha3_256::new();
    for field in [
        b"mipsorcu:github-issue-close-request:v1".as_slice(),
        task.task_id.as_bytes(),
        repository.as_bytes(),
        &issue_number_bytes,
        &pull_number_bytes,
        policy.base_ref.as_bytes(),
        policy.base_sha.as_bytes(),
        head_sha.as_bytes(),
        facts.head_sha.as_bytes(),
        facts.policy_base_ref.as_bytes(),
        facts.policy_base_sha.as_bytes(),
        facts
            .pr_head_sha
            .as_deref()
            .ok_or(StoreError::InvalidRecord)?
            .as_bytes(),
        facts
            .pr_base_ref
            .as_deref()
            .ok_or(StoreError::InvalidRecord)?
            .as_bytes(),
        merge_sha.as_bytes(),
        &[u8::from(facts.base_contains_merge_commit)],
    ] {
        let length = u64::try_from(field.len()).map_err(|_| StoreError::InvalidRecord)?;
        digest.update(length.to_be_bytes());
        digest.update(field);
    }
    Ok(digest.finalize().into())
}

impl TaskStore {
    /// Uses NoTls only for Unix sockets or literal loopback addresses; hostnames are never resolved.
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let config = Config::from_str(database_url).map_err(|_| StoreError::InvalidInput)?;
        validate_no_tls_target(&config)?;
        let (client, connection) = config.connect(NoTls).await.map_err(StoreError::Database)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(Self {
            client,
            issue_close_origin: Arc::new(()),
        })
    }

    pub async fn create(&self, task: &NewTask) -> Result<Uuid, StoreError> {
        if task.repository.is_empty()
            || task.issue_number <= 0
            || task.max_attempts <= 0
            || task.execution_timeout.is_zero()
            || task.execution_timeout.subsec_nanos() != 0
            || task.model_budget <= 0
            || !is_sha(&task.base_sha)
        {
            return Err(StoreError::InvalidInput);
        }
        let seconds = i64::try_from(task.execution_timeout.as_secs())
            .map_err(|_| StoreError::InvalidInput)?;
        if seconds == 0 {
            return Err(StoreError::InvalidInput);
        }
        let row = self.client.query_opt(
            "INSERT INTO orchestrator.tasks (id, repository, issue_number, base_sha, max_attempts, execution_timeout_seconds, execution_deadline, model_budget, idempotency_key) VALUES ($1,$2,$3,$4,$5,$6,NULL,$7,$8) ON CONFLICT (idempotency_key) DO NOTHING RETURNING id",
            &[&task.task_id, &task.repository, &task.issue_number, &task.base_sha.to_ascii_lowercase(), &task.max_attempts, &seconds, &task.model_budget, &task.idempotency_key],
        ).await?;
        if let Some(row) = row {
            return Ok(row.get(0));
        }
        let existing = self.client.query_opt("SELECT id, repository, issue_number, base_sha, max_attempts, execution_timeout_seconds, model_budget FROM orchestrator.tasks WHERE idempotency_key = $1", &[&task.idempotency_key]).await?.ok_or(StoreError::OperationConflict)?;
        if existing.get::<_, Uuid>(0) != task.task_id
            || existing.get::<_, String>(1) != task.repository
            || existing.get::<_, i64>(2) != task.issue_number
            || existing.get::<_, String>(3) != task.base_sha.to_ascii_lowercase()
            || existing.get::<_, i32>(4) != task.max_attempts
            || existing.get::<_, i64>(5) != seconds
            || existing.get::<_, i64>(6) != task.model_budget
        {
            return Err(StoreError::OperationConflict);
        }
        Ok(task.task_id)
    }

    /// Binds an immutable mock-runtime configuration before execution starts.
    pub async fn bind_mock_runtime_config(
        &mut self,
        task_id: Uuid,
        fingerprint: &str,
    ) -> Result<(), StoreError> {
        if !is_fingerprint(fingerprint) {
            return Err(StoreError::InvalidInput);
        }
        let tx = self.client.transaction().await?;
        let row = tx
            .query_opt(
                "SELECT status::text, mock_runtime_fingerprint FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
                &[&task_id],
            )
            .await?
            .ok_or(StoreError::TaskMissing)?;
        let state: String = row.get(0);
        let current: Option<String> = row.get(1);
        match current.as_deref() {
            Some(existing) if existing == fingerprint => {}
            Some(_) => return Err(StoreError::OperationConflict),
            None if state == "queued" => {
                let changed = tx
                    .execute(
                        "UPDATE orchestrator.tasks SET mock_runtime_fingerprint=$2, updated_at=clock_timestamp() WHERE id=$1 AND status='queued' AND mock_runtime_fingerprint IS NULL",
                        &[&task_id, &fingerprint],
                    )
                    .await?;
                if changed != 1 {
                    return Err(StoreError::OperationConflict);
                }
            }
            None => return Err(StoreError::OperationConflict),
        }
        tx.commit().await?;
        Ok(())
    }

    /// Refuses mock execution unless the active connection is bound to a disposable test database.
    pub async fn assert_mock_isolated_database(&self) -> Result<(), StoreError> {
        let row = self
            .client
            .query_opt(
                "SELECT d.datname, r.rolname, r.rolsuper FROM pg_database AS d JOIN pg_roles AS r ON r.rolname = current_user WHERE d.datname = current_database()",
                &[],
            )
            .await?
            .ok_or(StoreError::InvalidInput)?;
        let database: String = row.try_get(0).map_err(|_| StoreError::InvalidInput)?;
        let role: String = row.try_get(1).map_err(|_| StoreError::InvalidInput)?;
        let is_superuser: bool = row.try_get(2).map_err(|_| StoreError::InvalidInput)?;
        if !database.starts_with("orchestrator_test_")
            || role != "orchestrator_test"
            || is_superuser
        {
            return Err(StoreError::InvalidInput);
        }
        Ok(())
    }

    /// Reads a snapshot only. Callers must revalidate policy and GitHub facts before acting.
    pub async fn get(&self, task_id: Uuid) -> Result<TaskRecord, StoreError> {
        let row = self.client.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id = $1", &[&task_id]).await?.ok_or(StoreError::TaskMissing)?;
        decode_task(&row)
    }

    /// Returns the persisted CI snapshot for inspection only; callers must obtain fresh evidence before acting.
    pub async fn get_ci_observation(
        &self,
        task_id: Uuid,
    ) -> Result<Option<CiObservation>, StoreError> {
        let row = self
            .client
            .query_opt(
                "SELECT COALESCE(octet_length(validation_result::text),0) > 16384, CASE WHEN COALESCE(octet_length(validation_result::text),0) <= 16384 THEN validation_result END FROM orchestrator.tasks WHERE id=$1",
                &[&task_id],
            )
            .await?
            .ok_or(StoreError::TaskMissing)?;
        let oversized: bool = row.get(0);
        if oversized {
            return Err(StoreError::InvalidRecord);
        }
        let validation: Option<serde_json::Value> = row.get(1);
        match validation.as_ref() {
            Some(validation) => parse_ci_observation(validation),
            None => Ok(None),
        }
    }

    /// Claims only an unleased queued task. Expired leases remain occupied pending verified recovery.
    pub async fn claim(
        &mut self,
        task_id: Uuid,
        owner: &str,
        ttl: Duration,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<Lease, StoreError> {
        if owner.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        let seconds = ttl_seconds(ttl)?;
        let tx = self.client.transaction().await?;
        let current = tx
            .query_one(
                "SELECT task_id FROM orchestrator.execution_lease WHERE singleton FOR UPDATE",
                &[],
            )
            .await?;
        let active: Option<Uuid> = current.get(0);
        if active.is_some() {
            return Err(StoreError::LeaseOccupied);
        }
        let task_row = tx.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, max_attempts, execution_deadline IS NULL OR execution_deadline > clock_timestamp(), resume_state::text, execution_timeout_seconds, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id = $1 FOR UPDATE", &[&task_id]).await?.ok_or(StoreError::TaskMissing)?;
        let mut task = decode_task(&task_row)?;
        let attempts = task_row.get::<_, i32>(5);
        let max_attempts: i32 = task_row.get(12);
        let in_time: bool = task_row.get(13);
        let timeout_seconds: i64 = task_row.get(15);
        if task.state != State::Queued || !in_time || attempts > max_attempts {
            return Err(StoreError::InvalidRecord);
        }
        task.attempts = u32::try_from(attempts).map_err(|_| StoreError::InvalidRecord)?;
        domain::transition(&mut task, State::Planning, policy, facts)
            .map_err(|_| StoreError::InvalidRecord)?;
        let token: i64 = tx
            .query_one("SELECT nextval('orchestrator.fencing_token_seq')", &[])
            .await?
            .get(0);
        tx.execute("UPDATE orchestrator.execution_lease SET task_id=$1, owner=$2, fencing_token=$3, expires_at=clock_timestamp() + make_interval(secs => $4::bigint::double precision) WHERE singleton", &[&task_id, &owner, &token, &seconds]).await?;
        let changed = tx.execute("WITH start_time AS (SELECT COALESCE(execution_started_at,clock_timestamp()) AS started_at FROM orchestrator.tasks WHERE id=$1) UPDATE orchestrator.tasks SET status='planning', attempt_count=GREATEST(attempt_count,1), assigned_worker=$2, execution_started_at=start_time.started_at, execution_deadline=COALESCE(execution_deadline,start_time.started_at + make_interval(secs => $3::bigint::double precision)), updated_at=clock_timestamp() FROM start_time WHERE id=$1 AND status='queued'", &[&task_id, &owner, &timeout_seconds]).await?;
        if changed != 1 {
            return Err(StoreError::InvalidRecord);
        }
        tx.commit().await?;
        Ok(Lease {
            task_id,
            owner: owner.to_owned(),
            fencing_token: token,
        })
    }

    /// Claims a handoff for verification; acquiring this lease does not complete the task.
    pub async fn claim_handoff(
        &mut self,
        task_id: Uuid,
        owner: &str,
        ttl: Duration,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<Lease, StoreError> {
        if owner.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        let seconds = ttl_seconds(ttl)?;
        let tx = self.client.transaction().await?;
        let current = tx
            .query_one(
                "SELECT task_id FROM orchestrator.execution_lease WHERE singleton FOR UPDATE",
                &[],
            )
            .await?;
        let active: Option<Uuid> = current.get(0);
        if active.is_some() {
            return Err(StoreError::LeaseOccupied);
        }
        let task = tx.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE", &[&task_id]).await?.ok_or(StoreError::TaskMissing).and_then(|row| decode_task(&row))?;
        if !crate::engine::handoff_remote_evidence_is_valid(&task, policy, facts) {
            return Err(StoreError::InvalidRecord);
        }
        let token: i64 = tx
            .query_one("SELECT nextval('orchestrator.fencing_token_seq')", &[])
            .await?
            .get(0);
        tx.execute("UPDATE orchestrator.execution_lease SET task_id=$1, owner=$2, fencing_token=$3, expires_at=clock_timestamp() + make_interval(secs => $4::bigint::double precision) WHERE singleton", &[&task_id,&owner,&token,&seconds]).await?;
        tx.commit().await?;
        Ok(Lease {
            task_id,
            owner: owner.to_owned(),
            fencing_token: token,
        })
    }

    /// Explicitly resumes the same paused/blocked task after current policy and GitHub checks.
    pub async fn claim_resume(
        &mut self,
        task_id: Uuid,
        owner: &str,
        ttl: Duration,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<Lease, StoreError> {
        if owner.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        let seconds = ttl_seconds(ttl)?;
        let tx = self.client.transaction().await?;
        let current = tx
            .query_one(
                "SELECT task_id FROM orchestrator.execution_lease WHERE singleton FOR UPDATE",
                &[],
            )
            .await?;
        let active: Option<Uuid> = current.get(0);
        if active.is_some() {
            return Err(StoreError::LeaseOccupied);
        }
        let mut task = tx.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE", &[&task_id]).await?.ok_or(StoreError::TaskMissing).and_then(|row| decode_task(&row))?;
        if !matches!(task.state, State::Paused | State::Blocked) {
            return Err(StoreError::InvalidRecord);
        }
        let resume = task.checkpoint.ok_or(StoreError::InvalidRecord)?;
        if resume == State::Merging && facts.pr_merged {
            task = crate::engine::merged_resume_task(&task, policy, facts)
                .map_err(|_| StoreError::InvalidRecord)?;
        } else {
            domain::transition(&mut task, resume, policy, facts)
                .map_err(|_| StoreError::InvalidRecord)?;
        }
        let token: i64 = tx
            .query_one("SELECT nextval('orchestrator.fencing_token_seq')", &[])
            .await?
            .get(0);
        tx.execute("UPDATE orchestrator.execution_lease SET task_id=$1, owner=$2, fencing_token=$3, expires_at=clock_timestamp() + make_interval(secs => $4::bigint::double precision) WHERE singleton", &[&task_id,&owner,&token,&seconds]).await?;
        persist_recovered(&tx, &task, owner, facts).await?;
        tx.commit().await?;
        Ok(Lease {
            task_id,
            owner: owner.to_owned(),
            fencing_token: token,
        })
    }

    pub async fn renew(&self, lease: &Lease, ttl: Duration) -> Result<(), StoreError> {
        let seconds = ttl_seconds(ttl)?;
        let changed = self.client.execute("UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() + make_interval(secs => $4::bigint::double precision) WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3 AND expires_at > clock_timestamp() AND EXISTS (SELECT 1 FROM orchestrator.tasks WHERE id=$1 AND execution_deadline > clock_timestamp())", &[&lease.task_id, &lease.owner, &lease.fencing_token, &seconds]).await?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::LeaseLost)
        }
    }

    /// Keeps the fenced lease alive only while checking validated merged evidence
    /// for a terminal handoff. Work leases remain deadline-bound.
    pub async fn renew_handoff_verification(
        &mut self,
        lease: &Lease,
        ttl: Duration,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<(), StoreError> {
        let seconds = ttl_seconds(ttl)?;
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let row = tx.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE", &[&lease.task_id]).await?.ok_or(StoreError::TaskMissing)?;
        let task = decode_task(&row)?;
        if !crate::engine::handoff_remote_evidence_is_valid(&task, policy, facts) {
            return Err(StoreError::InvalidRecord);
        }
        let changed = tx.execute("UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() + make_interval(secs => $4::bigint::double precision) WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3 AND expires_at > clock_timestamp()", &[&lease.task_id, &lease.owner, &lease.fencing_token, &seconds]).await?;
        if changed == 1 {
            tx.commit().await?;
            Ok(())
        } else {
            Err(StoreError::LeaseLost)
        }
    }

    pub async fn work_deadline_expired(&self, lease: &Lease) -> Result<bool, StoreError> {
        let row = self.client.query_opt("SELECT t.execution_deadline <= clock_timestamp() FROM orchestrator.tasks AS t JOIN orchestrator.execution_lease AS l ON l.task_id=t.id WHERE t.id=$1 AND l.owner=$2 AND l.fencing_token=$3 AND l.expires_at > clock_timestamp()", &[&lease.task_id, &lease.owner, &lease.fencing_token]).await?.ok_or(StoreError::LeaseLost)?;
        row.try_get::<_, Option<bool>>(0)?
            .ok_or(StoreError::InvalidRecord)
    }

    /// Binds a dedicated supervisor directory before the first worker dispatch.
    /// The caller keeps this lock and routes all work for this lease through it.
    #[cfg(target_os = "linux")]
    pub async fn bind_worker_supervisor(
        &mut self,
        lease: &Lease,
        supervisor: &std::sync::Arc<crate::supervisor_lock::SupervisorLock>,
    ) -> Result<(), StoreError> {
        self.register_worker_supervisor_scope(lease, supervisor)
            .await
            .map(|_| ())
    }

    /// Registers and binds the dedicated supervisor scope for a live worker lease.
    /// The fingerprint is returned only after both records are durable and the
    /// database lease remains live.
    #[cfg(target_os = "linux")]
    pub(crate) async fn register_worker_supervisor_scope(
        &mut self,
        lease: &Lease,
        supervisor: &std::sync::Arc<crate::supervisor_lock::SupervisorLock>,
    ) -> Result<[u8; 32], StoreError> {
        if self.work_deadline_expired(lease).await? {
            return Err(StoreError::LeaseLost);
        }
        let snapshot_supervisor = std::sync::Arc::clone(supervisor);
        let scoped_lease = lease.clone();
        let fingerprint = tokio::task::spawn_blocking(move || {
            snapshot_supervisor.prepare_worker_lease_scope(&scoped_lease)
        })
        .await
        .map_err(|_| StoreError::RecoveryRejected)?
        .map_err(|_| StoreError::RecoveryRejected)?;

        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let key = supervisor_scope_operation_key(lease.task_id, lease.fencing_token);
        tx.execute(
            "INSERT INTO orchestrator.task_operations
             (operation_key, task_id, fencing_token, operation, request_hash, result)
             VALUES ($1, $2, $3, $4, $5, '{\"reserved\":true}'::jsonb)
             ON CONFLICT (operation_key) DO NOTHING",
            &[
                &key,
                &lease.task_id,
                &lease.fencing_token,
                &SUPERVISOR_SCOPE_OPERATION,
                &&fingerprint[..],
            ],
        )
        .await?;
        if supervisor_scope_fingerprint(&tx, lease.task_id, lease.fencing_token).await?
            != Some(fingerprint)
        {
            return Err(StoreError::OperationConflict);
        }
        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;

        let supervisor = std::sync::Arc::clone(supervisor);
        let scoped_lease = lease.clone();
        tokio::task::spawn_blocking(move || supervisor.bind_worker_lease(&scoped_lease))
            .await
            .map_err(|_| StoreError::RecoveryRejected)?
            .map_err(|_| StoreError::RecoveryRejected)?;
        if self.work_deadline_expired(lease).await? {
            return Err(StoreError::LeaseLost);
        }
        Ok(fingerprint)
    }

    /// Returns the remaining time until the earlier lease or work deadline,
    /// after checking the exact lease and its immutable scope registration.
    #[cfg(target_os = "linux")]
    pub(crate) async fn verify_worker_supervisor_lease(
        &self,
        lease: &Lease,
        fingerprint: &[u8; 32],
    ) -> Result<Duration, StoreError> {
        self.verify_worker_supervisor_lease_with_operation(lease, fingerprint, None)
            .await
    }

    /// Checks the registered worker scope and, when supplied, the exact still
    /// pending Engine operation immediately before dispatch. This check is
    /// read-only and does not read the operation result payload.
    #[cfg(target_os = "linux")]
    pub(crate) async fn verify_worker_supervisor_lease_with_operation(
        &self,
        lease: &Lease,
        fingerprint: &[u8; 32],
        pending_operation: Option<&PendingWorkerOperation>,
    ) -> Result<Duration, StoreError> {
        let key = supervisor_scope_operation_key(lease.task_id, lease.fencing_token);
        let (
            operation_id,
            operation_stage,
            operation_hash,
            operation_state,
            operation_attempt,
            issue_number,
            base_sha,
            head_sha,
        ) = if let Some(pending) = pending_operation {
            let attempt = i32::try_from(pending.attempt).map_err(|_| StoreError::InvalidInput)?;
            let issue_number =
                i64::try_from(pending.issue_number).map_err(|_| StoreError::InvalidInput)?;
            if pending.operation_id
                != crate::engine::operation_key(
                    lease.task_id,
                    pending.attempt,
                    pending.task_state,
                    pending.stage,
                )
            {
                return Err(StoreError::OperationConflict);
            }
            (
                Some(pending.operation_id),
                Some(crate::engine::stage_name(pending.stage)),
                Some(pending.request_hash.as_slice()),
                Some(state_name(pending.task_state)),
                Some(attempt),
                Some(issue_number),
                Some(pending.base_sha.as_str()),
                pending.head_sha.as_deref(),
            )
        } else {
            (None, None, None, None, None, None, None, None)
        };
        let row = self
            .client
            .query_opt(
                r#"WITH checked_at AS MATERIALIZED (SELECT clock_timestamp() AS now)
                 SELECT CASE WHEN t.execution_deadline IS NOT NULL THEN
                          floor(extract(epoch FROM
                            (least(l.expires_at,t.execution_deadline)-checked_at.now))
                            * 1000000)::bigint
                        END,
                        o.task_id, o.fencing_token, o.operation, o.request_hash,
                        COALESCE(o.result='{"reserved":true}'::jsonb, false),
                        ($5::uuid IS NULL OR (t.status::text=$8 AND t.repair_count=$9
                          AND t.issue_number=$10 AND t.base_sha=$11
                          AND t.head_sha IS NOT DISTINCT FROM $12 AND EXISTS (
                            SELECT 1 FROM orchestrator.task_operations AS p
                            WHERE p.operation_key=$5 AND p.task_id=l.task_id
                              AND p.fencing_token=l.fencing_token AND p.operation=$6
                              AND p.request_hash=$7 AND p.result IS NULL
                        )))
                 FROM orchestrator.execution_lease AS l
                 JOIN orchestrator.tasks AS t ON t.id=l.task_id
                 LEFT JOIN orchestrator.task_operations AS o ON o.operation_key=$4
                 CROSS JOIN checked_at
                 WHERE l.singleton AND l.task_id=$1 AND l.owner=$2 AND l.fencing_token=$3
                   AND l.expires_at > checked_at.now"#,
                &[
                    &lease.task_id,
                    &lease.owner,
                    &lease.fencing_token,
                    &key,
                    &operation_id,
                    &operation_stage,
                    &operation_hash,
                    &operation_state,
                    &operation_attempt,
                    &issue_number,
                    &base_sha,
                    &head_sha,
                ],
            )
            .await?
            .ok_or(StoreError::LeaseLost)?;
        let remaining = row
            .try_get::<_, Option<i64>>(0)?
            .filter(|remaining| *remaining > 0)
            .and_then(|remaining| u64::try_from(remaining).ok())
            .ok_or(StoreError::InvalidRecord)?;
        let operation_task: Option<Uuid> = row.try_get(1)?;
        let operation_fence: Option<i64> = row.try_get(2)?;
        let operation: Option<String> = row.try_get(3)?;
        let registered_fingerprint: Option<Vec<u8>> = row.try_get(4)?;
        let reserved_result: bool = row.try_get(5)?;
        let pending_matches: bool = row.try_get(6)?;
        if operation_task != Some(lease.task_id)
            || operation_fence != Some(lease.fencing_token)
            || operation.as_deref() != Some(SUPERVISOR_SCOPE_OPERATION)
            || registered_fingerprint.as_deref() != Some(fingerprint.as_slice())
            || !reserved_result
            || !pending_matches
        {
            return Err(StoreError::OperationConflict);
        }
        Ok(Duration::from_micros(remaining))
    }

    /// Checks scope ownership for a previously stopped worker's receipt. This
    /// does not renew the lease or authorize new work past the work deadline.
    #[cfg(target_os = "linux")]
    pub(crate) async fn verify_worker_supervisor_receipt_scope(
        &mut self,
        lease: &Lease,
        fingerprint: &[u8; 32],
    ) -> Result<(), StoreError> {
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        if supervisor_scope_fingerprint(&tx, lease.task_id, lease.fencing_token).await?
            != Some(*fingerprint)
        {
            return Err(StoreError::OperationConflict);
        }
        require_live_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Obtains a permanent supervisor seal for the exact expired database lease.
    #[cfg(target_os = "linux")]
    pub async fn seal_worker_supervisor(
        &self,
        lease: &Lease,
        supervisor: &std::sync::Arc<crate::supervisor_lock::SupervisorLock>,
        completed_operation_id: Uuid,
    ) -> Result<crate::supervisor_lock::SealedWorkerLease, StoreError> {
        self.verify_expired_worker_supervisor_scope(lease, supervisor)
            .await?;
        let supervisor_for_seal = std::sync::Arc::clone(supervisor);
        let scoped_lease = lease.clone();
        let proof = tokio::task::spawn_blocking(move || {
            supervisor_for_seal
                .seal_worker_lease_for_recovery(&scoped_lease, completed_operation_id)
        })
        .await
        .map_err(|_| StoreError::RecoveryRejected)?
        .map_err(|_| StoreError::RecoveryRejected)?;
        self.verify_expired_worker_supervisor_scope(lease, supervisor)
            .await?;
        Ok(proof)
    }

    /// Confirms that a locally bound supervisor directory is the registered
    /// scope for this exact expired database lease. Lease identity and scope
    /// registration are read from one statement snapshot before recovery.
    #[cfg(target_os = "linux")]
    pub(crate) async fn verify_expired_worker_supervisor_scope(
        &self,
        lease: &Lease,
        supervisor: &std::sync::Arc<crate::supervisor_lock::SupervisorLock>,
    ) -> Result<(), StoreError> {
        let supervisor = std::sync::Arc::clone(supervisor);
        let scoped_lease = lease.clone();
        let local_fingerprint = tokio::task::spawn_blocking(move || {
            supervisor.bound_worker_scope_fingerprint(&scoped_lease)
        })
        .await
        .map_err(|_| StoreError::RecoveryRejected)?
        .map_err(|_| StoreError::RecoveryRejected)?;

        let key = supervisor_scope_operation_key(lease.task_id, lease.fencing_token);
        let row = self
            .client
            .query_one(
                "SELECT l.task_id, l.owner, l.fencing_token,
                    COALESCE(l.expires_at <= clock_timestamp(), false),
                    o.task_id, o.fencing_token, o.operation, o.request_hash,
                    COALESCE(o.result=jsonb_build_object('reserved', true), false)
             FROM orchestrator.execution_lease AS l
             LEFT JOIN orchestrator.task_operations AS o ON o.operation_key=$1
             WHERE l.singleton",
                &[&key],
            )
            .await?;
        let observed_task: Option<Uuid> = row.try_get(0)?;
        let observed_owner: Option<String> = row.try_get(1)?;
        let observed_fence: i64 = row.try_get(2)?;
        let expired: bool = row.try_get(3)?;
        if observed_task != Some(lease.task_id)
            || observed_owner.as_deref() != Some(lease.owner.as_str())
            || observed_fence != lease.fencing_token
            || !expired
        {
            return Err(StoreError::LeaseLost);
        }

        let registered_task: Option<Uuid> = row.try_get(4)?;
        let registered_fence: Option<i64> = row.try_get(5)?;
        let operation: Option<String> = row.try_get(6)?;
        let registered_fingerprint: Option<Vec<u8>> = row.try_get(7)?;
        let reserved_result: bool = row.try_get(8)?;
        if registered_task != Some(lease.task_id)
            || registered_fence != Some(lease.fencing_token)
            || operation.as_deref() != Some(SUPERVISOR_SCOPE_OPERATION)
            || registered_fingerprint.as_deref() != Some(local_fingerprint.as_slice())
            || !reserved_result
        {
            return Err(StoreError::RecoveryRejected);
        }
        Ok(())
    }

    /// Releases an expired BLOCKED task's global lease after independently verifying that its
    /// prior worker tree stopped. The task checkpoint and operation rows remain untouched.
    pub async fn release_expired_blocked_lease(
        &mut self,
        prior_lease: &Lease,
        verifier: &dyn RecoveryVerifier,
    ) -> Result<(), StoreError> {
        let observed = self.client.query_one(
            "SELECT task_id,owner,fencing_token,COALESCE(expires_at <= clock_timestamp(), false) FROM orchestrator.execution_lease WHERE singleton",
            &[],
        ).await?;
        let observed_task: Option<Uuid> = observed.get(0);
        let old_owner: Option<String> = observed.get(1);
        let observed_generation: i64 = observed.get(2);
        let expired: bool = observed.get(3);
        if observed_task != Some(prior_lease.task_id)
            || old_owner.as_deref() != Some(prior_lease.owner.as_str())
            || observed_generation != prior_lease.fencing_token
            || !expired
        {
            return Err(StoreError::LeaseLost);
        }
        let old_owner = old_owner.ok_or(StoreError::InvalidRecord)?;
        verifier
            .verify_stopped(prior_lease.task_id, &old_owner, observed_generation)
            .filter(serde_json::Value::is_object)
            .ok_or(StoreError::RecoveryRejected)?;

        let evidence = serde_json::json!({"supervisor_verified_worker_tree_stopped": true});
        let tx = self.client.transaction().await?;
        let lease_row = tx.query_one(
            "SELECT task_id,owner,fencing_token,COALESCE(expires_at <= clock_timestamp(), false) FROM orchestrator.execution_lease WHERE singleton FOR UPDATE",
            &[],
        ).await?;
        let locked_task: Option<Uuid> = lease_row.get(0);
        let locked_owner: Option<String> = lease_row.get(1);
        let locked_generation: i64 = lease_row.get(2);
        let locked_expired: bool = lease_row.get(3);
        if locked_task != Some(prior_lease.task_id)
            || locked_owner.as_deref() != Some(old_owner.as_str())
            || locked_generation != observed_generation
            || !locked_expired
        {
            return Err(StoreError::LeaseLost);
        }
        require_sealed_supervisor_for_recovery(
            &tx,
            prior_lease.task_id,
            &old_owner,
            observed_generation,
            verifier,
        )
        .await?;

        let task_row = tx.query_opt(
            "SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
            &[&prior_lease.task_id],
        ).await?.ok_or(StoreError::TaskMissing)?;
        let task = decode_task(&task_row)?;
        if task.state != State::Blocked || task.checkpoint.is_none() {
            return Err(StoreError::InvalidRecord);
        }

        let confirmation_id = Uuid::new_v4();
        tx.execute(
            "INSERT INTO orchestrator.recovery_confirmations(confirmation_id,task_id,expired_fencing_token,confirmed_by,evidence) VALUES($1,$2,$3,$4,$5)",
            &[&confirmation_id, &prior_lease.task_id, &observed_generation, &old_owner, &evidence],
        ).await?;
        let changed = tx.execute(
            "UPDATE orchestrator.execution_lease SET task_id=NULL, owner=NULL, expires_at=NULL WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3 AND expires_at <= clock_timestamp()",
            &[&prior_lease.task_id, &old_owner, &observed_generation],
        ).await?;
        if changed != 1 {
            return Err(StoreError::LeaseLost);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Reacquires the same expired task only after an independently verified supervisor proof.
    /// Unresolved operation rows remain ambiguous and cannot authorize replay.
    pub async fn recover(
        &mut self,
        task_id: Uuid,
        owner: &str,
        ttl: Duration,
        verifier: &dyn RecoveryVerifier,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<Lease, StoreError> {
        self.recover_inner(task_id, owner, ttl, verifier, policy, facts, false)
            .await
    }

    /// Acquires a recovery lease for Reviewing/Merging without changing task
    /// state or operation rows. The caller must perform local validation while
    /// holding the new fenced lease before making durable task transitions.
    pub async fn recover_for_local_validation(
        &mut self,
        task_id: Uuid,
        owner: &str,
        ttl: Duration,
        verifier: &dyn RecoveryVerifier,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<Lease, StoreError> {
        self.recover_inner(task_id, owner, ttl, verifier, policy, facts, true)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_inner(
        &mut self,
        task_id: Uuid,
        owner: &str,
        ttl: Duration,
        verifier: &dyn RecoveryVerifier,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
        local_validation_only: bool,
    ) -> Result<Lease, StoreError> {
        if owner.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        let seconds = ttl_seconds(ttl)?;
        let observed = self.client.query_one("SELECT task_id,owner,fencing_token,COALESCE(expires_at <= clock_timestamp(), false) FROM orchestrator.execution_lease WHERE singleton", &[]).await?;
        let observed_task: Option<Uuid> = observed.get(0);
        let old_owner: Option<String> = observed.get(1);
        let expired_generation: i64 = observed.get(2);
        let expired: bool = observed.get(3);
        if observed_task != Some(task_id) || !expired {
            return Err(StoreError::LeaseLost);
        }
        let old_owner = old_owner.ok_or(StoreError::InvalidRecord)?;
        verifier
            .verify_stopped(task_id, &old_owner, expired_generation)
            .filter(serde_json::Value::is_object)
            .ok_or(StoreError::RecoveryRejected)?;
        let evidence = serde_json::json!({"supervisor_verified_worker_tree_stopped": true});
        let tx = self.client.transaction().await?;
        let lease_row = tx.query_one("SELECT task_id,owner,fencing_token,COALESCE(expires_at <= clock_timestamp(), false) FROM orchestrator.execution_lease WHERE singleton FOR UPDATE", &[]).await?;
        let active: Option<Uuid> = lease_row.get(0);
        let locked_owner: Option<String> = lease_row.get(1);
        let locked_generation: i64 = lease_row.get(2);
        let locked_expired: bool = lease_row.get(3);
        if active != Some(task_id)
            || locked_owner.as_deref() != Some(old_owner.as_str())
            || locked_generation != expired_generation
            || !locked_expired
        {
            return Err(StoreError::LeaseLost);
        }
        require_sealed_supervisor_for_recovery(
            &tx,
            task_id,
            &old_owner,
            expired_generation,
            verifier,
        )
        .await?;
        let task_row = tx.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE", &[&task_id]).await?.ok_or(StoreError::TaskMissing)?;
        let mut task = decode_task(&task_row)?;
        if matches!(
            task.state,
            State::Queued | State::Completed | State::Paused | State::Blocked | State::Failed
        ) {
            return Err(StoreError::InvalidRecord);
        }
        let local_validation_state = matches!(task.state, State::Reviewing | State::Merging);
        let merged_handoff =
            !local_validation_only && task.state == State::Merging && facts.pr_merged;
        let lease_only = local_validation_only || merged_handoff;
        if local_validation_only {
            if !local_validation_state
                || !crate::engine::recovery_remote_evidence_is_valid(&task, policy, facts)
            {
                return Err(StoreError::InvalidRecord);
            }
        } else if merged_handoff {
            // Preserve the prior merged handoff: a human may merge after the
            // worker stopped, but completion still needs authoritative evidence.
            if !crate::engine::handoff_remote_evidence_is_valid(&task, policy, facts) {
                return Err(StoreError::InvalidRecord);
            }
        } else {
            let checkpoint_state = task.state;
            domain::transition(&mut task, State::Blocked, policy, facts)
                .map_err(|_| StoreError::InvalidRecord)?;
            let resume = task.checkpoint.ok_or(StoreError::InvalidRecord)?;
            if resume != checkpoint_state {
                return Err(StoreError::InvalidRecord);
            }
            domain::transition(&mut task, resume, policy, facts)
                .map_err(|_| StoreError::InvalidRecord)?;
        }
        let confirmation_id = Uuid::new_v4();
        tx.execute("INSERT INTO orchestrator.recovery_confirmations(confirmation_id,task_id,expired_fencing_token,confirmed_by,evidence) VALUES($1,$2,$3,$4,$5)", &[&confirmation_id,&task_id,&expired_generation,&old_owner,&evidence]).await?;
        let token: i64 = tx
            .query_one("SELECT nextval('orchestrator.fencing_token_seq')", &[])
            .await?
            .get(0);
        let changed = tx.execute("UPDATE orchestrator.execution_lease SET owner=$2, fencing_token=$3, expires_at=clock_timestamp() + make_interval(secs => $4::bigint::double precision) WHERE singleton AND task_id=$1 AND fencing_token=$5 AND expires_at <= clock_timestamp()", &[&task_id,&owner,&token,&seconds,&expired_generation]).await?;
        if changed != 1 {
            return Err(StoreError::LeaseLost);
        }
        if !lease_only {
            persist_recovered(&tx, &task, owner, facts).await?;
        }
        tx.commit().await?;
        Ok(Lease {
            task_id,
            owner: owner.to_owned(),
            fencing_token: token,
        })
    }

    /// Stores a caller-validated transition with compare-and-swap on state and active lease.
    pub async fn save(
        &mut self,
        lease: &Lease,
        expected: State,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<(), StoreError> {
        task.validate().map_err(|_| StoreError::InvalidRecord)?;
        let task_id = Uuid::parse_str(&task.task_id).map_err(|_| StoreError::InvalidRecord)?;
        if task_id != lease.task_id {
            return Err(StoreError::InvalidRecord);
        }
        let status = state_name(task.state);
        let head = task.head_sha.as_ref();
        let validation = validation_patch(task, facts)?;
        let checkpoint = task
            .checkpoint
            .map(|state| serde_json::json!({"state": state_name(state)}));
        let expected_name = state_name(expected);
        let tx = self.client.transaction().await?;
        if matches!(task.state, State::Paused | State::Blocked | State::Failed) {
            require_live_lease(&tx, lease).await?;
        } else {
            require_live_work_lease(&tx, lease).await?;
        }
        let old_row = tx.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE", &[&task_id]).await?.ok_or(StoreError::TaskMissing)?;
        let old = decode_task(&old_row)?;
        if old.state != expected {
            return Err(StoreError::InvalidRecord);
        }
        validate_existing_validation(&tx, task_id).await?;
        let mut proposed = task.clone();
        proposed.elapsed = old.elapsed;
        domain::transition_from(&old, &mut proposed, task.state, policy, facts)
            .map_err(|_| StoreError::InvalidRecord)?;
        let mut persisted = task.clone();
        persisted.elapsed = old.elapsed;
        if proposed != persisted {
            return Err(StoreError::InvalidRecord);
        }
        let journal = task
            .mock_github_journal
            .as_ref()
            .map(serde_json::Value::to_owned);
        if journal
            .as_ref()
            .is_some_and(|value| !valid_mock_journal(value))
        {
            return Err(StoreError::InvalidRecord);
        }
        let changed = tx.execute("UPDATE orchestrator.tasks SET status=$2::text::orchestrator.task_state, head_sha=$3, repair_count=$4, issue_assignee=$5, validation_result=COALESCE(validation_result, '{}'::jsonb) || $6::jsonb, pr_number=$7, checkpoint=$8, resume_state=CASE WHEN $2::text IN ('paused','blocked','failed') THEN ($9::text)::orchestrator.task_state ELSE NULL END, model_usage=$10, implementer=$11, reviewer=$12, session_id=$13, mock_github_journal=$14, mock_runtime_fingerprint=$15, updated_at=clock_timestamp() WHERE id=$1 AND status=$16::text::orchestrator.task_state", &[&task_id, &status, &head, &(i32::try_from(task.attempts).map_err(|_| StoreError::InvalidRecord)?), &task.assignee, &validation, &task.pull_request.map(i64::try_from).transpose().map_err(|_| StoreError::InvalidRecord)?, &checkpoint, &task.checkpoint.map(state_name), &i64::try_from(task.model_tokens).map_err(|_| StoreError::InvalidRecord)?, &task.implementer, &task.reviewer, &task.session_id, &journal, &task.mock_runtime_fingerprint, &expected_name]).await?;
        if changed != 1 {
            return Err(StoreError::InvalidRecord);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Persists only a verified human-merge handoff. This deliberately bypasses
    /// the execution deadline for this terminal transition alone.
    pub async fn save_handoff_completed(
        &mut self,
        lease: &Lease,
        task: &TaskRecord,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<(), StoreError> {
        if task.state != State::Completed || !facts.pr_merged || facts.issue_open {
            return Err(StoreError::InvalidRecord);
        }
        task.validate().map_err(|_| StoreError::InvalidRecord)?;
        let task_id = Uuid::parse_str(&task.task_id).map_err(|_| StoreError::InvalidRecord)?;
        if task_id != lease.task_id {
            return Err(StoreError::InvalidRecord);
        }
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let old_row = tx.query_opt("SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE", &[&task_id]).await?.ok_or(StoreError::TaskMissing)?;
        let old = decode_task(&old_row)?;
        if old.state != State::Merging {
            return Err(StoreError::InvalidRecord);
        }
        validate_existing_validation(&tx, task_id).await?;
        let mut proposed = task.clone();
        proposed.elapsed = old.elapsed;
        domain::transition_from(&old, &mut proposed, State::Completed, policy, facts)
            .map_err(|_| StoreError::InvalidRecord)?;
        let mut persisted = task.clone();
        persisted.elapsed = old.elapsed;
        if proposed != persisted {
            return Err(StoreError::InvalidRecord);
        }
        let validation = validation_patch(task, facts)?;
        let changed = tx.execute("UPDATE orchestrator.tasks SET status='completed', validation_result=COALESCE(validation_result, '{}'::jsonb) || $2::jsonb, updated_at=clock_timestamp() WHERE id=$1 AND status='merging'", &[&task_id, &validation]).await?;
        if changed != 1 {
            return Err(StoreError::InvalidRecord);
        }
        tx.commit().await?;
        Ok(())
    }

    /// Records an operation before its external effect. A replayed prepared row is ambiguous,
    /// so callers must inspect the external system and must not issue the effect again.
    pub async fn prepare_operation(
        &mut self,
        lease: &Lease,
        key: Uuid,
        operation: &str,
        request_hash: &[u8; 32],
    ) -> Result<OperationStatus, StoreError> {
        if operation.is_empty()
            || matches!(
                operation,
                ISSUE_CLOSE_OPERATION
                    | PULL_REQUEST_CREATE_OPERATION
                    | PULL_REQUEST_MERGE_OPERATION
                    | SUPERVISOR_SCOPE_OPERATION
            )
        {
            return Err(StoreError::InvalidInput);
        }
        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let inserted = tx.execute("INSERT INTO orchestrator.task_operations(operation_key,task_id,fencing_token,operation,request_hash,result) VALUES($1,$2,$3,$4,$5,NULL) ON CONFLICT(operation_key) DO NOTHING", &[&key,&lease.task_id,&lease.fencing_token,&operation,&&request_hash[..]]).await? == 1;
        if inserted {
            require_live_work_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(OperationStatus::NewlyPrepared);
        }
        let row = tx.query_opt("SELECT task_id,fencing_token,operation,request_hash,result IS NOT NULL,COALESCE(octet_length(result::text),0) > $2,CASE WHEN result IS NULL OR octet_length(result::text) <= $2 THEN result END FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE", &[&key,&MAX_OPERATION_RESULT_BYTES]).await?.ok_or(StoreError::OperationConflict)?;
        let stored_hash: Vec<u8> = row.get(3);
        if row.get::<_, Uuid>(0) != lease.task_id
            || row.get::<_, String>(2) != operation
            || stored_hash.as_slice() != request_hash
        {
            return Err(StoreError::OperationConflict);
        }
        let fencing_token: i64 = row.get(1);
        if fencing_token <= 0 {
            return Err(StoreError::InvalidRecord);
        }
        if row.get::<_, bool>(5) {
            return Err(StoreError::InvalidRecord);
        }
        let has_result: bool = row.get(4);
        let result: Option<serde_json::Value> = row.get(6);
        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;
        match (has_result, result) {
            (false, None) => Ok(OperationStatus::Ambiguous),
            (true, Some(result)) => Ok(OperationStatus::Completed {
                result,
                fencing_token,
            }),
            _ => Err(StoreError::InvalidRecord),
        }
    }

    pub async fn complete_operation(
        &mut self,
        lease: &Lease,
        key: Uuid,
        result: &serde_json::Value,
        model_tokens: u64,
    ) -> Result<(), StoreError> {
        if !result.is_object() {
            return Err(StoreError::InvalidInput);
        }
        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let within_result_limit: bool = tx
            .query_one(
                "SELECT octet_length($1::jsonb::text) <= $2",
                &[result, &MAX_OPERATION_RESULT_BYTES],
            )
            .await?
            .get(0);
        if !within_result_limit {
            return Err(StoreError::InvalidInput);
        }
        let row = tx.query_opt("SELECT task_id,fencing_token,operation,result IS NOT NULL FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE", &[&key]).await?.ok_or(StoreError::OperationConflict)?;
        if row.get::<_, Uuid>(0) != lease.task_id
            || row.get::<_, i64>(1) != lease.fencing_token
            || matches!(
                row.get::<_, String>(2).as_str(),
                ISSUE_CLOSE_OPERATION
                    | PULL_REQUEST_CREATE_OPERATION
                    | PULL_REQUEST_MERGE_OPERATION
                    | SUPERVISOR_SCOPE_OPERATION
            )
            || row.get::<_, bool>(3)
        {
            return Err(StoreError::OperationConflict);
        }
        let tokens = i64::try_from(model_tokens).map_err(|_| StoreError::InvalidInput)?;
        let usage_changed = tx.execute("UPDATE orchestrator.tasks SET model_usage=model_usage+$2, updated_at=clock_timestamp() WHERE id=$1", &[&lease.task_id,&tokens]).await?;
        if usage_changed != 1 {
            return Err(StoreError::TaskMissing);
        }
        let changed = tx.execute("UPDATE orchestrator.task_operations SET result=$3 WHERE operation_key=$1 AND task_id=$2 AND fencing_token=$4 AND result IS NULL", &[&key,&lease.task_id,result,&lease.fencing_token]).await?;
        if changed != 1 {
            return Err(StoreError::OperationConflict);
        }
        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Reads an implementation candidate hint only when its durable task,
    /// operation, result, and caller-supplied identity still agree. This method
    /// does not update task or operation state and never makes an ambiguous
    /// operation safe to replay. The returned hint is not execution or
    /// validation evidence; callers must independently inspect and validate the
    /// candidate before relying on it.
    pub async fn load_local_candidate_hint(
        &mut self,
        lease: &Lease,
        expected: &LocalCandidateHintExpectation,
    ) -> Result<Option<LocalCandidateHint>, StoreError> {
        let expected_attempt =
            i32::try_from(expected.attempt).map_err(|_| StoreError::InvalidInput)?;
        if !is_sha(&expected.base_sha)
            || expected
                .base_sha
                .bytes()
                .any(|byte| byte.is_ascii_uppercase())
            || !is_sha(&expected.parent_sha)
            || expected
                .parent_sha
                .bytes()
                .any(|byte| byte.is_ascii_uppercase())
        {
            return Err(StoreError::InvalidInput);
        }

        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let task_row = tx
            .query_opt(
                "SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
                &[&lease.task_id],
            )
            .await?
            .ok_or(StoreError::TaskMissing)?;
        let task = decode_task(&task_row)?;
        task.validate().map_err(|_| StoreError::InvalidRecord)?;
        if !matches!(task.state, State::Implementing | State::Repairing) {
            return Err(StoreError::OperationConflict);
        }
        let parent_sha = task.head_sha.as_deref().unwrap_or(&task.base_sha);
        let expected_key = crate::engine::operation_key(
            lease.task_id,
            task.attempts,
            task.state,
            Stage::Implement,
        );
        let current_request_hash = crate::engine::request_hash(&task, Stage::Implement);
        if task.attempts != expected.attempt
            || expected.operation_key != expected_key
            || expected.request_hash != current_request_hash
            || expected.base_sha != task.base_sha
            || expected.parent_sha != parent_sha
        {
            return Err(StoreError::OperationConflict);
        }

        // The task and operation rows are locked for a stable binding. The hint
        // row is deliberately read without a row lock: the runtime role has no
        // UPDATE privilege on this append-only table.
        let operation = tx
            .query_opt(
                "SELECT task_id, fencing_token, operation, request_hash, result IS NOT NULL, COALESCE(octet_length(result::text),0) > $2, CASE WHEN result IS NULL OR octet_length(result::text) <= $2 THEN result END FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
                &[&expected.operation_key, &MAX_OPERATION_RESULT_BYTES],
            )
            .await?
            .ok_or(StoreError::OperationConflict)?;
        let operation_task_id: Uuid = operation.get(0);
        let operation_fencing_token: i64 = operation.get(1);
        let operation_kind: String = operation.get(2);
        let operation_request_hash: Vec<u8> = operation.get(3);
        let has_result: bool = operation.get(4);
        let result_too_large: bool = operation.get(5);
        let result: Option<serde_json::Value> = operation.get(6);
        if operation_task_id != lease.task_id
            || operation_kind != IMPLEMENT_OPERATION
            || operation_fencing_token <= 0
            || operation_fencing_token > lease.fencing_token
            || operation_request_hash.as_slice() != expected.request_hash
        {
            return Err(StoreError::OperationConflict);
        }
        if result_too_large {
            return Err(StoreError::InvalidRecord);
        }
        if !has_result {
            return Err(StoreError::OperationConflict);
        }

        let Some(hint) = tx
            .query_opt(
                "SELECT task_id, attempt, fencing_token, request_hash, base_sha, parent_sha, candidate_sha FROM orchestrator.local_candidate_hints WHERE operation_key=$1",
                &[&expected.operation_key],
            )
            .await?
        else {
            require_live_work_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(None);
        };

        let hint_task_id: Uuid = hint.get(0);
        let hint_attempt: i32 = hint.get(1);
        let hint_fencing_token: i64 = hint.get(2);
        let hint_request_hash: Vec<u8> = hint.get(3);
        let hint_base_sha: String = hint.get(4);
        let hint_parent_sha: String = hint.get(5);
        let candidate_sha: String = hint.get(6);
        let result = result.ok_or(StoreError::InvalidRecord)?;
        let result_digest =
            crate::engine::repair_result_digest(&result).ok_or(StoreError::InvalidRecord)?;
        let parsed: ImplementationResultV1 =
            serde_json::from_value(result.clone()).map_err(|_| StoreError::InvalidRecord)?;
        let metadata = parsed.metadata;
        let model_tokens =
            i64::try_from(parsed.model_tokens).map_err(|_| StoreError::InvalidRecord)?;
        let stored_model_usage: i64 = task
            .model_tokens
            .try_into()
            .map_err(|_| StoreError::InvalidRecord)?;
        let metadata_matches_task = metadata
            .assignee
            .as_ref()
            .is_none_or(|value| task.assignee.as_ref() == Some(value))
            && metadata
                .implementer
                .as_ref()
                .is_none_or(|value| task.implementer.as_ref() == Some(value))
            && metadata
                .reviewer
                .as_ref()
                .is_none_or(|value| task.reviewer.as_ref() == Some(value))
            && metadata
                .session_id
                .as_ref()
                .is_none_or(|value| task.session_id.as_ref() == Some(value))
            && metadata
                .pull_request
                .is_none_or(|number| task.pull_request == Some(number));
        if hint_task_id != lease.task_id
            || hint_attempt != expected_attempt
            || hint_fencing_token != operation_fencing_token
            || hint_request_hash.as_slice() != expected.request_hash
            || hint_base_sha != expected.base_sha
            || hint_parent_sha != expected.parent_sha
            || !is_sha(&candidate_sha)
            || candidate_sha.bytes().any(|byte| byte.is_ascii_uppercase())
            || parsed.result_type != "stage_result"
            || parsed.format_version != 1
            || parsed.stage != Stage::Implement
            || parsed.model_tokens
                != u64::try_from(model_tokens).map_err(|_| StoreError::InvalidRecord)?
            || metadata.head_sha.as_deref() != Some(candidate_sha.as_str())
            || metadata.validation_passed
            || metadata.local_validation_passed.is_some()
            || !metadata_matches_task
            || model_tokens > stored_model_usage
        {
            return Err(StoreError::InvalidRecord);
        }

        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(Some(LocalCandidateHint {
            operation_key: expected.operation_key,
            task_id: lease.task_id,
            attempt: expected.attempt,
            original_fencing_token: operation_fencing_token,
            request_hash: expected.request_hash,
            base_sha: hint_base_sha,
            parent_sha: hint_parent_sha,
            candidate_sha,
            result_digest,
            model_tokens: u64::try_from(model_tokens).map_err(|_| StoreError::InvalidRecord)?,
        }))
    }

    /// Atomically completes an implementation operation and records its local
    /// candidate as an untrusted hint. The hint is not proof of execution,
    /// authorization, or validator approval; callers must independently run
    /// local validation before using it to advance the task.
    pub async fn complete_implementation_with_candidate(
        &mut self,
        lease: &Lease,
        key: Uuid,
        candidate_sha: &str,
        result: &serde_json::Value,
        model_tokens: u64,
    ) -> Result<(), StoreError> {
        if !is_sha(candidate_sha)
            || candidate_sha.bytes().any(|byte| byte.is_ascii_uppercase())
            || !result.is_object()
            || crate::engine::repair_result_digest(result).is_none()
        {
            return Err(StoreError::InvalidInput);
        }
        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let within_result_limit: bool = tx
            .query_one(
                "SELECT octet_length($1::jsonb::text) <= $2",
                &[result, &MAX_OPERATION_RESULT_BYTES],
            )
            .await?
            .get(0);
        if !within_result_limit {
            return Err(StoreError::InvalidInput);
        }
        let parsed: ImplementationResultV1 =
            serde_json::from_value(result.clone()).map_err(|_| StoreError::InvalidInput)?;
        let metadata = parsed.metadata;
        let tokens = i64::try_from(model_tokens).map_err(|_| StoreError::InvalidInput)?;
        if parsed.result_type != "stage_result"
            || parsed.format_version != 1
            || parsed.stage != Stage::Implement
            || parsed.model_tokens != model_tokens
            || metadata.head_sha.as_deref() != Some(candidate_sha)
            || metadata.validation_passed
            || metadata.local_validation_passed.is_some()
        {
            return Err(StoreError::InvalidInput);
        }

        let task_row = tx
            .query_opt(
                "SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee, COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint, COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0), model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
                &[&lease.task_id],
            )
            .await?
            .ok_or(StoreError::TaskMissing)?;
        let task = decode_task(&task_row)?;
        if !matches!(task.state, State::Implementing | State::Repairing) {
            return Err(StoreError::InvalidRecord);
        }
        let metadata_matches_task = metadata
            .assignee
            .as_ref()
            .is_none_or(|value| task.assignee.as_ref() == Some(value))
            && metadata
                .implementer
                .as_ref()
                .is_none_or(|value| task.implementer.as_ref() == Some(value))
            && metadata
                .reviewer
                .as_ref()
                .is_none_or(|value| task.reviewer.as_ref() == Some(value))
            && metadata
                .session_id
                .as_ref()
                .is_none_or(|value| task.session_id.as_ref() == Some(value))
            && metadata
                .pull_request
                .is_none_or(|number| task.pull_request == Some(number));
        if !metadata_matches_task {
            return Err(StoreError::InvalidInput);
        }
        let expected_key = crate::engine::operation_key(
            lease.task_id,
            task.attempts,
            task.state,
            Stage::Implement,
        );
        let request_hash = crate::engine::request_hash(&task, Stage::Implement);
        if key != expected_key {
            return Err(StoreError::OperationConflict);
        }

        let operation = tx
            .query_opt(
                "SELECT task_id,fencing_token,operation,request_hash,result IS NOT NULL FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
                &[&key],
            )
            .await?
            .ok_or(StoreError::OperationConflict)?;
        let stored_hash: Vec<u8> = operation.get(3);
        if operation.get::<_, Uuid>(0) != lease.task_id
            || operation.get::<_, i64>(1) != lease.fencing_token
            || operation.get::<_, String>(2) != IMPLEMENT_OPERATION
            || stored_hash.as_slice() != request_hash
            || operation.get::<_, bool>(4)
        {
            return Err(StoreError::OperationConflict);
        }

        let changed = tx
            .execute(
                "UPDATE orchestrator.task_operations SET result=$2 WHERE operation_key=$1 AND task_id=$3 AND fencing_token=$4 AND operation=$5 AND result IS NULL",
                &[&key, result, &lease.task_id, &lease.fencing_token, &IMPLEMENT_OPERATION],
            )
            .await?;
        if changed != 1 {
            return Err(StoreError::OperationConflict);
        }
        let usage_changed = tx
            .execute(
                "UPDATE orchestrator.tasks SET model_usage=model_usage+$2, updated_at=clock_timestamp() WHERE id=$1",
                &[&lease.task_id, &tokens],
            )
            .await?;
        if usage_changed != 1 {
            return Err(StoreError::TaskMissing);
        }
        let attempt = i32::try_from(task.attempts).map_err(|_| StoreError::InvalidRecord)?;
        let parent_sha = task.head_sha.as_deref().unwrap_or(&task.base_sha);
        tx.execute(
            "INSERT INTO orchestrator.local_candidate_hints(operation_key,task_id,attempt,fencing_token,request_hash,base_sha,parent_sha,candidate_sha) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            &[&key, &lease.task_id, &attempt, &lease.fencing_token, &&request_hash[..], &task.base_sha, &parent_sha, &candidate_sha],
        )
        .await?;
        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Reserves the task's one default-develop PR creation before dispatch.
    /// Returns `true` only on insertion, and `false` for the same pending intent.
    /// The reservation records identity only. Dispatch requires separate write authorization.
    pub async fn prepare_pull_request_creation(
        &mut self,
        lease: &Lease,
        github: &GitHubAdapter,
    ) -> Result<bool, StoreError> {
        self.prepare_pull_request_creation_with_link_mode(
            lease,
            github,
            PullRequestLinkMode::DefaultBranchKeyword,
        )
        .await
    }

    /// Reserves a non-default-develop PR request that needs an explicit Issue link.
    /// The reservation records identity only. Dispatch still requires separate
    /// write authorization.
    pub async fn prepare_explicitly_linked_pull_request_creation(
        &mut self,
        lease: &Lease,
        github: &GitHubAdapter,
    ) -> Result<bool, StoreError> {
        self.prepare_pull_request_creation_with_link_mode(
            lease,
            github,
            PullRequestLinkMode::ExplicitIssueLink,
        )
        .await
    }

    async fn prepare_pull_request_creation_with_link_mode(
        &mut self,
        lease: &Lease,
        github: &GitHubAdapter,
        link_mode: PullRequestLinkMode,
    ) -> Result<bool, StoreError> {
        let policy = github.policy();
        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let (intent, pr_number) =
            pull_request_intent(&tx, lease, lease.fencing_token, policy, link_mode).await?;
        if pr_number.is_some() {
            return Err(StoreError::OperationConflict);
        }
        let request_hash = intent
            .request_hash(policy.pull_request_creation_identity())
            .map_err(|_| StoreError::InvalidInput)?;
        let inserted = tx
            .execute(
                "INSERT INTO orchestrator.task_operations
                 (operation_key, task_id, fencing_token, operation, request_hash)
                 VALUES ($1,$2,$3,$4,$5) ON CONFLICT (operation_key) DO NOTHING",
                &[
                    &intent.operation_key(),
                    &lease.task_id,
                    &lease.fencing_token,
                    &PULL_REQUEST_CREATE_OPERATION,
                    &&request_hash[..],
                ],
            )
            .await?
            == 1;
        if !inserted {
            let existing = tx
                .query_one(
                    "SELECT task_id, fencing_token, operation, request_hash, result IS NULL
                     FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
                    &[&intent.operation_key()],
                )
                .await?;
            if existing.try_get::<_, Uuid>(0)? != lease.task_id
                || existing.try_get::<_, i64>(1)? != lease.fencing_token
                || existing.try_get::<_, String>(2)? != PULL_REQUEST_CREATE_OPERATION
                || existing.try_get::<_, Vec<u8>>(3)?.as_slice() != request_hash
                || !existing.try_get::<_, bool>(4)?
            {
                return Err(StoreError::OperationConflict);
            }
        }
        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(inserted)
    }

    pub(crate) async fn has_pending_pull_request_creation(
        &mut self,
        lease: &Lease,
    ) -> Result<bool, StoreError> {
        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let key = PullRequestIntent::key(lease.task_id);
        let result = tx
            .query_opt(
                "SELECT o.task_id, o.operation, o.result IS NULL, t.pr_number,
                        CASE WHEN octet_length(o.result::text) <= $3 THEN o.result END
                 FROM orchestrator.task_operations o
                 JOIN orchestrator.tasks t ON t.id=$2 WHERE o.operation_key=$1 FOR UPDATE OF o",
                &[
                    &key,
                    &lease.task_id,
                    &MAX_PULL_REQUEST_CREATION_RESULT_BYTES,
                ],
            )
            .await?;
        let pending = if let Some(row) = result {
            let pending: bool = row.try_get(2)?;
            let pr_number: Option<i64> = row.try_get(3)?;
            if row.try_get::<_, Uuid>(0)? != lease.task_id
                || row.try_get::<_, String>(1)? != PULL_REQUEST_CREATE_OPERATION
                || pending != pr_number.is_none()
            {
                return Err(StoreError::OperationConflict);
            }
            if let Some(pr_number) = pr_number {
                let result: Option<serde_json::Value> = row.try_get(4)?;
                settled_pull_request_link_mode(result.as_ref(), pr_number)?;
            }
            pending
        } else {
            false
        };
        tx.commit().await?;
        Ok(pending)
    }

    /// Reconciles only the PR creation effect under a live recovery lease.
    /// An unresolved observation leaves the intent pending and cannot authorize a new POST.
    pub async fn reconcile_pull_request_creation(
        &mut self,
        lease: &Lease,
        github: &GitHubAdapter,
        expected_assignee_id: GitHubUserId,
    ) -> Result<Option<u64>, StoreError> {
        let Some(intent) = self
            .read_pull_request_creation(lease, github.policy())
            .await?
        else {
            return Ok(None);
        };

        // Avoid holding the singleton lease row lock across GitHub requests.
        let Some(receipt) = github
            .verify_pull_request_intent(&intent, expected_assignee_id)
            .await
            .map_err(|_| StoreError::RecoveryRejected)?
        else {
            return Ok(None);
        };
        self.commit_pull_request_creation(lease, github.policy(), &receipt)
            .await
            .map(Some)
    }

    pub(crate) async fn read_pull_request_creation(
        &mut self,
        lease: &Lease,
        policy: &GitHubPolicy,
    ) -> Result<Option<PullRequestIntent>, StoreError> {
        let tx = self.client.transaction().await?;
        let stored = load_pull_request_creation(&tx, lease, policy).await?;
        tx.commit().await?;
        Ok(stored.map(|(intent, _)| intent))
    }

    pub(crate) async fn commit_pull_request_creation(
        &mut self,
        lease: &Lease,
        policy: &GitHubPolicy,
        receipt: &VerifiedPullRequestIntent,
    ) -> Result<u64, StoreError> {
        let number = i64::try_from(receipt.number()).map_err(|_| StoreError::InvalidRecord)?;
        if number <= 0 {
            return Err(StoreError::InvalidRecord);
        }

        let tx = self.client.transaction().await?;
        let (current, settled_number) = load_pull_request_creation(&tx, lease, policy)
            .await?
            .ok_or(StoreError::OperationConflict)?;
        if &current != receipt.intent() {
            return Err(StoreError::OperationConflict);
        }
        if let Some(settled) = settled_number {
            if settled != number {
                return Err(StoreError::OperationConflict);
            }
        } else {
            let result = serde_json::json!({
                "pull_request": number,
                "link_mode": current.link_mode,
            });
            let updated_result = tx
                .execute(
                    "UPDATE orchestrator.task_operations
                     SET result=$2
                     WHERE operation_key=$1 AND result IS NULL",
                    &[&current.operation_key(), &result],
                )
                .await?;
            let updated_task = tx
                .execute(
                    "UPDATE orchestrator.tasks SET pr_number=$2, updated_at=clock_timestamp()
                     WHERE id=$1 AND pr_number IS NULL",
                    &[&lease.task_id, &number],
                )
                .await?;
            if updated_result != 1 || updated_task != 1 {
                return Err(StoreError::OperationConflict);
            }
        }
        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(receipt.number())
    }

    /// Persists a one-shot marker before a trusted controller may attempt the
    /// task PR merge. The marker is not write authorization. Any existing row,
    /// pending or settled, cannot be used to dispatch a second merge request.
    /// A fresh marker needs a PR creation receipt with the original link mode.
    pub async fn prepare_pull_request_merge(
        &mut self,
        lease: &Lease,
        github: &GitHubPolicy,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<OperationStatus, StoreError> {
        let tx = self.client.transaction().await?;
        require_live_work_lease(&tx, lease).await?;
        let intent = load_pull_request_merge_intent(&tx, lease, github, policy).await?;
        let request_hash = pull_request_merge_request_hash(&intent, github, policy)?;
        let key = MergeIntent::key(lease.task_id);
        let inserted = if intent.creation_link_mode.is_some() {
            tx.execute(
                "INSERT INTO orchestrator.task_operations
                 (operation_key, task_id, fencing_token, operation, request_hash, result)
                 VALUES ($1,$2,$3,$4,$5,NULL) ON CONFLICT (operation_key) DO NOTHING",
                &[
                    &key,
                    &lease.task_id,
                    &lease.fencing_token,
                    &PULL_REQUEST_MERGE_OPERATION,
                    &&request_hash[..],
                ],
            )
            .await?
                == 1
        } else {
            false
        };
        if inserted {
            let task = load_task_for_merge(&tx, lease).await?;
            if !facts.issue_open
                || facts.pr_merged
                || facts.validated_head_sha.as_deref() != Some(intent.head_sha.as_str())
                || facts.policy_base_ref != policy.base_ref
                || facts.policy_base_sha != policy.base_sha
                || facts.base_sha != intent.base_sha
                || crate::engine::validate_merge_preconditions_without_local_proof(
                    &task, policy, facts,
                )
                .is_err()
            {
                return Err(StoreError::InvalidRecord);
            }
            require_live_work_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(OperationStatus::NewlyPrepared);
        }

        let operation = load_pull_request_merge_operation(&tx, lease)
            .await?
            .ok_or(StoreError::OperationConflict)?;
        if operation.request_hash != request_hash {
            return Err(StoreError::OperationConflict);
        }
        require_live_work_lease(&tx, lease).await?;
        tx.commit().await?;
        match operation.result {
            None => Ok(OperationStatus::Ambiguous),
            Some(result) => Ok(OperationStatus::Completed {
                result,
                fencing_token: operation.fencing_token,
            }),
        }
    }

    /// Reads an existing merge intent under the current task lease. The method
    /// is also available to a merged handoff lease so recovery can bind remote
    /// evidence to the original request without creating a new operation.
    pub(crate) async fn read_pull_request_merge(
        &mut self,
        lease: &Lease,
        github: &GitHubPolicy,
        policy: &TrustedPolicy,
    ) -> Result<Option<MergeIntent>, StoreError> {
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let Some(operation) = load_pull_request_merge_operation(&tx, lease).await? else {
            tx.commit().await?;
            return Ok(None);
        };
        let intent = load_pull_request_merge_intent(&tx, lease, github, policy).await?;
        let expected_hash = pull_request_merge_request_hash(&intent, github, policy)?;
        if operation.request_hash != expected_hash {
            return Err(StoreError::OperationConflict);
        }
        require_live_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(Some(intent))
    }

    /// Cheaply checks whether a merge intent exists. The operation key is
    /// task-scoped, so a row with an unexpected owner or purpose is an error.
    pub(crate) async fn has_pull_request_merge(
        &mut self,
        lease: &Lease,
    ) -> Result<bool, StoreError> {
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let key = MergeIntent::key(lease.task_id);
        let Some(row) = tx
            .query_opt(
                "SELECT task_id, operation FROM orchestrator.task_operations
                 WHERE operation_key=$1 FOR UPDATE",
                &[&key],
            )
            .await?
        else {
            tx.commit().await?;
            return Ok(false);
        };
        if row.try_get::<_, Uuid>(0)? != lease.task_id
            || row.try_get::<_, String>(1)? != PULL_REQUEST_MERGE_OPERATION
        {
            return Err(StoreError::OperationConflict);
        }
        require_live_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Settles a previously prepared merge intent from independently verified
    /// remote evidence. Repeating the same receipt is idempotent; a different
    /// merge SHA conflicts and an unresolved intent is never re-authorized.
    pub(crate) async fn commit_pull_request_merge(
        &mut self,
        lease: &Lease,
        github: &GitHubPolicy,
        policy: &TrustedPolicy,
        receipt: &VerifiedMergeIntent,
    ) -> Result<(), StoreError> {
        if !is_sha(receipt.merge_sha()) {
            return Err(StoreError::InvalidRecord);
        }
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let current = load_pull_request_merge_intent(&tx, lease, github, policy).await?;
        if &current != receipt.intent() {
            return Err(StoreError::OperationConflict);
        }
        let key = MergeIntent::key(lease.task_id);
        let operation = load_pull_request_merge_operation(&tx, lease)
            .await?
            .ok_or(StoreError::OperationConflict)?;
        if operation.request_hash != pull_request_merge_request_hash(&current, github, policy)? {
            return Err(StoreError::OperationConflict);
        }
        let result = serde_json::json!({"merge_commit_sha": receipt.merge_sha()});
        if let Some(existing) = operation.result {
            if existing != result {
                return Err(StoreError::OperationConflict);
            }
            require_live_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(());
        }
        let changed = tx
            .execute(
                "UPDATE orchestrator.task_operations SET result=$2
                 WHERE operation_key=$1 AND task_id=$3 AND operation=$4
                   AND request_hash=$5 AND result IS NULL",
                &[
                    &key,
                    &result,
                    &lease.task_id,
                    &PULL_REQUEST_MERGE_OPERATION,
                    &&operation.request_hash[..],
                ],
            )
            .await?;
        if changed != 1 {
            return Err(StoreError::OperationConflict);
        }
        require_live_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Creates a durable one-shot marker for a post-merge Issue close. This
    /// row prevents replay; it is not authority to perform the GitHub write.
    pub async fn prepare_issue_close(
        &mut self,
        lease: &Lease,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<Option<OperationStatus>, StoreError> {
        Ok(self
            .reserve_issue_close(lease, policy, facts)
            .await?
            .map(|prepared| match prepared {
                IssueClosePreparation::Reserved(_) => OperationStatus::NewlyPrepared,
                IssueClosePreparation::Existing(status) => status,
            }))
    }

    pub async fn reserve_issue_close(
        &mut self,
        lease: &Lease,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<Option<IssueClosePreparation>, StoreError> {
        if !facts.pr_merged || lease.fencing_token <= 0 {
            return Err(StoreError::InvalidRecord);
        }
        let key = issue_close_operation_key(lease.task_id);
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let (_, request_hash, issue_number, pull_request) =
            load_issue_close_request(&tx, lease, policy, facts).await?;
        let inserted = if facts.issue_open {
            tx.execute("INSERT INTO orchestrator.task_operations(operation_key,task_id,fencing_token,operation,request_hash,result) VALUES($1,$2,$3,$4,$5,NULL) ON CONFLICT(operation_key) DO NOTHING", &[&key,&lease.task_id,&lease.fencing_token,&ISSUE_CLOSE_OPERATION,&&request_hash[..]]).await? == 1
        } else {
            false
        };
        if inserted {
            require_live_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(Some(IssueClosePreparation::Reserved(
                IssueCloseReservation {
                    origin: Arc::clone(&self.issue_close_origin),
                    lease: lease.clone(),
                    request_hash,
                    issue_number,
                    pull_request,
                },
            )));
        }
        let Some(operation) = tx.query_opt("SELECT task_id, fencing_token, operation, request_hash, result IS NOT NULL, CASE WHEN result IS NULL OR octet_length(result::text) <= $2 THEN result END FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE", &[&key,&MAX_OPERATION_RESULT_BYTES]).await? else {
            if facts.issue_open {
                return Err(StoreError::OperationConflict);
            }
            require_live_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(None);
        };
        if operation.get::<_, Uuid>(0) != lease.task_id
            || operation.get::<_, String>(2) != ISSUE_CLOSE_OPERATION
            || operation.get::<_, Vec<u8>>(3).as_slice() != request_hash
        {
            return Err(StoreError::OperationConflict);
        }
        let original_fence: i64 = operation.get(1);
        if original_fence <= 0 {
            return Err(StoreError::InvalidRecord);
        }
        let settled: bool = operation.get(4);
        let result: Option<serde_json::Value> = operation.get(5);
        if settled && result.is_none() {
            return Err(StoreError::InvalidRecord);
        }
        if settled {
            if result.as_ref() != Some(&serde_json::json!({"issue_closed_observed": true})) {
                return Err(StoreError::InvalidRecord);
            }
            if facts.issue_open {
                require_live_lease(&tx, lease).await?;
                tx.commit().await?;
                return Ok(Some(IssueClosePreparation::Existing(
                    OperationStatus::Ambiguous,
                )));
            }
            let result = result.ok_or(StoreError::InvalidRecord)?;
            require_live_lease(&tx, lease).await?;
            tx.commit().await?;
            Ok(Some(IssueClosePreparation::Existing(
                OperationStatus::Completed {
                    result,
                    fencing_token: original_fence,
                },
            )))
        } else {
            require_live_lease(&tx, lease).await?;
            tx.commit().await?;
            Ok(Some(IssueClosePreparation::Existing(
                OperationStatus::Ambiguous,
            )))
        }
    }

    /// Rechecks the original live lease and pending request before the trusted
    /// controller sends. The expected repository comes from its operator policy.
    /// A matching record is never sufficient authorization.
    pub async fn verify_issue_close_reservation(
        &mut self,
        reservation: &IssueCloseReservation,
        expected_repository: &str,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<(), StoreError> {
        if !Arc::ptr_eq(&self.issue_close_origin, &reservation.origin) {
            return Err(StoreError::RecoveryRejected);
        }
        if !facts.issue_open {
            return Err(StoreError::InvalidRecord);
        }
        let lease = reservation.lease();
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let (repository, request_hash, issue_number, pull_request) =
            load_issue_close_request(&tx, lease, policy, facts).await?;
        if repository != expected_repository
            || request_hash != reservation.request_hash
            || !reservation.matches_subject(issue_number, pull_request)
        {
            return Err(StoreError::OperationConflict);
        }
        let pending = tx.query_opt(
            "SELECT 1 FROM orchestrator.task_operations WHERE operation_key=$1 AND task_id=$2
              AND fencing_token=$3 AND operation=$4 AND request_hash=$5 AND result IS NULL FOR UPDATE",
            &[&reservation.operation_key(), &lease.task_id, &lease.fencing_token,
                &ISSUE_CLOSE_OPERATION, &&request_hash[..]],
        ).await?;
        if pending.is_none() {
            return Err(StoreError::OperationConflict);
        }
        require_live_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Verifies the reserved close dispatch against its exact live supervisor
    /// scope and the settled task PR receipt. This check does not perform or
    /// authorize any network request by itself.
    #[cfg(target_os = "linux")]
    pub(crate) async fn verify_reserved_issue_close_send(
        &mut self,
        reservation: &IssueCloseReservation,
        expected_repository: &str,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
        seal: &crate::supervisor_lock::SealedWorkerLease,
    ) -> Result<(), StoreError> {
        if !Arc::ptr_eq(&self.issue_close_origin, &reservation.origin) {
            return Err(StoreError::RecoveryRejected);
        }
        if !facts.issue_open {
            return Err(StoreError::InvalidRecord);
        }

        let lease = reservation.lease();
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        if seal
            .verify_stopped(lease.task_id, &lease.owner, lease.fencing_token)
            .is_none()
            || supervisor_scope_fingerprint(&tx, lease.task_id, lease.fencing_token).await?
                != Some(*seal.scope_fingerprint())
        {
            return Err(StoreError::RecoveryRejected);
        }

        let (repository, request_hash, issue_number, pull_request) =
            load_issue_close_request(&tx, lease, policy, facts).await?;
        if repository != expected_repository
            || request_hash != reservation.request_hash
            || !reservation.matches_subject(issue_number, pull_request)
        {
            return Err(StoreError::OperationConflict);
        }

        let pending = tx
            .query_opt(
                "SELECT 1 FROM orchestrator.task_operations WHERE operation_key=$1 AND task_id=$2
                  AND fencing_token=$3 AND operation=$4 AND request_hash=$5 AND result IS NULL FOR UPDATE",
                &[
                    &reservation.operation_key(),
                    &lease.task_id,
                    &lease.fencing_token,
                    &ISSUE_CLOSE_OPERATION,
                    &&request_hash[..],
                ],
            )
            .await?;
        if pending.is_none() {
            return Err(StoreError::OperationConflict);
        }

        let task_pr_number = i64::try_from(pull_request).map_err(|_| StoreError::InvalidRecord)?;
        let pr_key = PullRequestIntent::key(lease.task_id);
        let pr_receipt = tx
            .query_opt(
                "SELECT task_id, fencing_token, operation, request_hash, result IS NOT NULL,
                        CASE WHEN result IS NULL OR octet_length(result::text) <= $2 THEN result END
                 FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
                &[&pr_key, &MAX_PULL_REQUEST_CREATION_RESULT_BYTES],
            )
            .await?
            .ok_or(StoreError::OperationConflict)?;
        let pr_task_id: Uuid = pr_receipt.try_get(0)?;
        let pr_fencing_token: i64 = pr_receipt.try_get(1)?;
        let pr_operation: String = pr_receipt.try_get(2)?;
        let pr_request_hash: Vec<u8> = pr_receipt.try_get(3)?;
        let pr_has_result: bool = pr_receipt.try_get(4)?;
        let pr_result: Option<serde_json::Value> = pr_receipt.try_get(5)?;
        if pr_task_id != lease.task_id
            || pr_fencing_token <= 0
            || pr_fencing_token > lease.fencing_token
            || pr_operation != PULL_REQUEST_CREATE_OPERATION
            || pr_request_hash.len() != 32
            || !pr_has_result
        {
            return Err(StoreError::OperationConflict);
        }
        settled_pull_request_link_mode(pr_result.as_ref(), task_pr_number)?;

        require_live_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records fresh evidence that the Issue is closed against a prepared close
    /// marker. The observation does not prove who closed it or authorize a write.
    pub async fn reconcile_issue_close(
        &mut self,
        lease: &Lease,
        policy: &TrustedPolicy,
        facts: &ObservedFacts,
    ) -> Result<OperationStatus, StoreError> {
        let key = issue_close_operation_key(lease.task_id);
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let (_, request_hash, _, _) = load_issue_close_request(&tx, lease, policy, facts).await?;
        let operation = tx.query_opt("SELECT task_id, fencing_token, operation, request_hash, result IS NOT NULL, CASE WHEN result IS NULL OR octet_length(result::text) <= $2 THEN result END FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE", &[&key,&MAX_OPERATION_RESULT_BYTES]).await?.ok_or(StoreError::OperationConflict)?;
        if operation.get::<_, Uuid>(0) != lease.task_id
            || operation.get::<_, String>(2) != ISSUE_CLOSE_OPERATION
            || operation.get::<_, Vec<u8>>(3).as_slice() != request_hash
        {
            return Err(StoreError::OperationConflict);
        }
        let original_fence: i64 = operation.get(1);
        if original_fence <= 0 {
            return Err(StoreError::InvalidRecord);
        }
        let settled = operation.get::<_, bool>(4);
        let stored_result: Option<serde_json::Value> = operation.get(5);
        if settled {
            if stored_result.as_ref() != Some(&serde_json::json!({"issue_closed_observed": true})) {
                return Err(StoreError::InvalidRecord);
            }
            if facts.issue_open {
                require_live_lease(&tx, lease).await?;
                tx.commit().await?;
                return Ok(OperationStatus::Ambiguous);
            }
            require_live_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(OperationStatus::Completed {
                result: stored_result.ok_or(StoreError::InvalidRecord)?,
                fencing_token: original_fence,
            });
        }
        if stored_result.is_some() {
            return Err(StoreError::InvalidRecord);
        }
        if facts.issue_open {
            require_live_lease(&tx, lease).await?;
            tx.commit().await?;
            return Ok(OperationStatus::Ambiguous);
        }
        let result = serde_json::json!({"issue_closed_observed": true});
        let changed = tx.execute("UPDATE orchestrator.task_operations SET result=$2 WHERE operation_key=$1 AND task_id=$3 AND operation=$4 AND result IS NULL", &[&key,&result,&lease.task_id,&ISSUE_CLOSE_OPERATION]).await?;
        if changed != 1 {
            return Err(StoreError::OperationConflict);
        }
        require_live_lease(&tx, lease).await?;
        tx.commit().await?;
        Ok(OperationStatus::Completed {
            result,
            fencing_token: original_fence,
        })
    }

    /// Releases only after a task reaches a state where execution has stopped.
    pub async fn release(&mut self, lease: &Lease) -> Result<(), StoreError> {
        let tx = self.client.transaction().await?;
        require_live_lease(&tx, lease).await?;
        let row = tx
            .query_opt(
                "SELECT status::text FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
                &[&lease.task_id],
            )
            .await?
            .ok_or(StoreError::TaskMissing)?;
        let status: String = row.get(0);
        if !matches!(
            status.as_str(),
            "completed" | "paused" | "blocked" | "failed" | "merging"
        ) {
            return Err(StoreError::InvalidRecord);
        }
        tx.execute("UPDATE orchestrator.execution_lease SET task_id=NULL, owner=NULL, expires_at=NULL WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3 AND expires_at > clock_timestamp()", &[&lease.task_id,&lease.owner,&lease.fencing_token]).await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn load_issue_close_request(
    tx: &Transaction<'_>,
    lease: &Lease,
    policy: &TrustedPolicy,
    facts: &ObservedFacts,
) -> Result<(String, [u8; 32], u64, u64), StoreError> {
    let row = tx.query_opt(
        "SELECT id, issue_number, base_sha, head_sha, status::text, repair_count, issue_assignee,
                COALESCE((validation_result->>'passed')::boolean, false), pr_number, checkpoint,
                COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0),
                model_usage, resume_state::text, implementer, reviewer, session_id, mock_github_journal,
                repair_count, mock_runtime_fingerprint, max_attempts, model_budget
           FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
        &[&lease.task_id],
    ).await?.ok_or(StoreError::TaskMissing)?;
    let task = decode_task(&row)?;
    if task.state != State::Merging {
        return Err(StoreError::InvalidRecord);
    }
    validate_issue_close_evidence(&task, policy, facts)?;
    let repository: String = tx
        .query_one(
            "SELECT repository FROM orchestrator.tasks WHERE id=$1",
            &[&lease.task_id],
        )
        .await?
        .try_get(0)?;
    let hash = issue_close_request_hash(&task, &repository, policy, facts)?;
    let pull_request = task.pull_request.ok_or(StoreError::InvalidRecord)?;
    if task.issue_number == 0 || pull_request == 0 {
        return Err(StoreError::InvalidRecord);
    }
    Ok((repository, hash, task.issue_number, pull_request))
}

struct StoredMergeOperation {
    fencing_token: i64,
    request_hash: [u8; 32],
    result: Option<serde_json::Value>,
}

async fn load_task_for_merge(
    tx: &Transaction<'_>,
    lease: &Lease,
) -> Result<TaskRecord, StoreError> {
    let row = tx
        .query_opt(
            "SELECT id, issue_number, base_sha, head_sha, status::text, repair_count,
                    issue_assignee, COALESCE((validation_result->>'passed')::boolean, false),
                    pr_number, checkpoint,
                    COALESCE(extract(epoch from clock_timestamp() - execution_started_at)::bigint, 0),
                    model_usage, resume_state::text, implementer, reviewer, session_id,
                    mock_github_journal, repair_count, mock_runtime_fingerprint, max_attempts, model_budget
             FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
            &[&lease.task_id],
        )
        .await?
        .ok_or(StoreError::TaskMissing)?;
    decode_task(&row)
}

async fn load_pull_request_merge_intent(
    tx: &Transaction<'_>,
    lease: &Lease,
    github: &GitHubPolicy,
    policy: &TrustedPolicy,
) -> Result<MergeIntent, StoreError> {
    let task = load_task_for_merge(tx, lease).await?;
    let repository: String = tx
        .query_one(
            "SELECT repository FROM orchestrator.tasks WHERE id=$1",
            &[&lease.task_id],
        )
        .await?
        .try_get(0)?;
    let pull_number = task.pull_request.ok_or(StoreError::InvalidRecord)?;
    let stored_pull_number = i64::try_from(pull_number).map_err(|_| StoreError::InvalidRecord)?;
    let head_sha = task.head_sha.clone().ok_or(StoreError::InvalidRecord)?;
    let pull_create_key = PullRequestIntent::key(lease.task_id);
    let create = tx
        .query_opt(
            "SELECT task_id, fencing_token, operation, request_hash,
                    CASE WHEN octet_length(result::text) <= $2 THEN result END
             FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
            &[&pull_create_key, &MAX_PULL_REQUEST_CREATION_RESULT_BYTES],
        )
        .await?
        .ok_or(StoreError::OperationConflict)?;
    let create_task: Uuid = create.try_get(0)?;
    let create_fence: i64 = create.try_get(1)?;
    let create_operation: String = create.try_get(2)?;
    let create_hash: Vec<u8> = create.try_get(3)?;
    let result: Option<serde_json::Value> = create.try_get(4)?;
    if create_task != lease.task_id
        || create_fence <= 0
        || create_fence > lease.fencing_token
        || create_operation != PULL_REQUEST_CREATE_OPERATION
        || create_hash.len() != 32
    {
        return Err(StoreError::OperationConflict);
    }
    let creation_link_mode = settled_pull_request_link_mode(result.as_ref(), stored_pull_number)?;
    let creation_request_hash: [u8; 32] = create_hash
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::InvalidRecord)?;
    let [base_repository, base_branch, head_repository, _, _] =
        github.pull_request_creation_identity();
    if task.state != State::Merging
        || task.task_id != lease.task_id.to_string()
        || task.issue_number == 0
        || pull_number == 0
        || task.attempts > policy.max_attempts
        || !task.validation_passed
        || task.mock_github_journal.is_some()
        || task.mock_runtime_fingerprint.is_some()
        || policy.base_ref != "develop"
        || task.base_sha != policy.base_sha
        || !is_sha(&task.base_sha)
        || !is_sha(&head_sha)
        || repository != base_repository
        || repository != head_repository
        || base_branch != "develop"
    {
        return Err(StoreError::InvalidRecord);
    }
    Ok(MergeIntent {
        task_id: lease.task_id,
        repository,
        issue_number: task.issue_number,
        pull_number,
        base_sha: task.base_sha,
        head_sha,
        attempt: task.attempts,
        creation_request_hash,
        creation_link_mode,
    })
}

fn pull_request_merge_request_hash(
    intent: &MergeIntent,
    github: &GitHubPolicy,
    policy: &TrustedPolicy,
) -> Result<[u8; 32], StoreError> {
    let identity = github.merge_policy_identity();
    let version = if intent.creation_link_mode.is_some() {
        "github_pull_request_merge_v2"
    } else {
        "github_pull_request_merge_v1"
    };
    let bytes = serde_json::to_vec(&(
        version,
        intent,
        identity,
        &policy.base_ref,
        &policy.base_sha,
        &policy.allowed_assignee,
        &policy.required_checks,
        policy.max_attempts,
    ))
    .map_err(|_| StoreError::InvalidRecord)?;
    Ok(Sha3_256::digest(bytes).into())
}

async fn load_pull_request_merge_operation(
    tx: &Transaction<'_>,
    lease: &Lease,
) -> Result<Option<StoredMergeOperation>, StoreError> {
    let key = MergeIntent::key(lease.task_id);
    let Some(row) = tx
        .query_opt(
            "SELECT task_id, fencing_token, operation, request_hash, result IS NOT NULL,
                    CASE WHEN octet_length(result::text) <= $2 THEN result END
             FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
            &[&key, &MAX_OPERATION_RESULT_BYTES],
        )
        .await?
    else {
        return Ok(None);
    };
    let task_id: Uuid = row.try_get(0)?;
    let fencing_token: i64 = row.try_get(1)?;
    let operation: String = row.try_get(2)?;
    let stored_hash: Vec<u8> = row.try_get(3)?;
    let has_result: bool = row.try_get(4)?;
    let result: Option<serde_json::Value> = row.try_get(5)?;
    if task_id != lease.task_id
        || fencing_token <= 0
        || fencing_token > lease.fencing_token
        || operation != PULL_REQUEST_MERGE_OPERATION
        || stored_hash.len() != 32
    {
        return Err(StoreError::OperationConflict);
    }
    if has_result != result.is_some() {
        return Err(StoreError::InvalidRecord);
    }
    validate_pull_request_merge_result(result.as_ref())?;
    let request_hash: [u8; 32] = stored_hash
        .as_slice()
        .try_into()
        .map_err(|_| StoreError::InvalidRecord)?;
    Ok(Some(StoredMergeOperation {
        fencing_token,
        request_hash,
        result,
    }))
}

fn validate_pull_request_merge_result(
    result: Option<&serde_json::Value>,
) -> Result<(), StoreError> {
    if let Some(result) = result {
        let Some(sha) = result
            .get("merge_commit_sha")
            .and_then(serde_json::Value::as_str)
        else {
            return Err(StoreError::InvalidRecord);
        };
        if result.as_object().is_none_or(|object| object.len() != 1) || !is_sha(sha) {
            return Err(StoreError::InvalidRecord);
        }
    }
    Ok(())
}

fn validate_no_tls_target(config: &Config) -> Result<(), StoreError> {
    let hosts = config.get_hosts();
    let addresses = config.get_hostaddrs();
    if hosts.is_empty() && addresses.is_empty() {
        return Err(StoreError::InvalidInput);
    }
    if hosts.iter().any(|host| match host {
        Host::Tcp(host) => !host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback()),
        #[cfg(unix)]
        Host::Unix(_) => !addresses.is_empty(),
    }) || addresses.iter().any(|address| !address.is_loopback())
    {
        return Err(StoreError::InvalidInput);
    }
    Ok(())
}

async fn require_live_lease(tx: &Transaction<'_>, lease: &Lease) -> Result<(), StoreError> {
    let row = tx.query_opt("SELECT 1 FROM orchestrator.execution_lease WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3 AND expires_at > clock_timestamp() FOR UPDATE", &[&lease.task_id,&lease.owner,&lease.fencing_token]).await?;
    if row.is_some() {
        Ok(())
    } else {
        Err(StoreError::LeaseLost)
    }
}

async fn require_live_work_lease(tx: &Transaction<'_>, lease: &Lease) -> Result<(), StoreError> {
    require_live_lease(tx, lease).await?;
    let active = tx.query_opt("SELECT 1 FROM orchestrator.tasks WHERE id=$1 AND execution_deadline > clock_timestamp() FOR UPDATE", &[&lease.task_id]).await?;
    if active.is_some() {
        Ok(())
    } else {
        Err(StoreError::InvalidRecord)
    }
}

async fn supervisor_scope_fingerprint(
    tx: &Transaction<'_>,
    task_id: Uuid,
    fencing_token: i64,
) -> Result<Option<[u8; 32]>, StoreError> {
    let key = supervisor_scope_operation_key(task_id, fencing_token);
    let Some(row) = tx
        .query_opt(
            "SELECT task_id, fencing_token, operation, request_hash,
                    COALESCE(result='{\"reserved\":true}'::jsonb, false)
             FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
            &[&key],
        )
        .await?
    else {
        return Ok(None);
    };
    if row.try_get::<_, Uuid>(0)? != task_id
        || row.try_get::<_, i64>(1)? != fencing_token
        || row.try_get::<_, String>(2)? != SUPERVISOR_SCOPE_OPERATION
        || !row.try_get::<_, bool>(4)?
    {
        return Err(StoreError::OperationConflict);
    }
    let fingerprint: Vec<u8> = row.try_get(3)?;
    Ok(Some(
        fingerprint
            .try_into()
            .map_err(|_| StoreError::InvalidRecord)?,
    ))
}

async fn require_sealed_supervisor_for_recovery(
    tx: &Transaction<'_>,
    task_id: Uuid,
    owner: &str,
    fencing_token: i64,
    verifier: &dyn RecoveryVerifier,
) -> Result<(), StoreError> {
    let registered = supervisor_scope_fingerprint(tx, task_id, fencing_token).await?;
    #[cfg(target_os = "linux")]
    let verified = verifier
        .sealed_worker_lease()
        .filter(|seal| seal.verify_stopped(task_id, owner, fencing_token).is_some())
        .map(|seal| *seal.scope_fingerprint());
    #[cfg(not(target_os = "linux"))]
    let verified = {
        let _ = (owner, verifier);
        None
    };
    if registered != verified {
        return Err(StoreError::RecoveryRejected);
    }
    Ok(())
}

async fn pull_request_intent(
    tx: &Transaction<'_>,
    lease: &Lease,
    dispatch_fence: i64,
    policy: &GitHubPolicy,
    link_mode: PullRequestLinkMode,
) -> Result<(PullRequestIntent, Option<i64>), StoreError> {
    let row = tx
        .query_opt(
            "SELECT repository, issue_number, issue_assignee, base_sha, head_sha,
                    repair_count, pr_number
             FROM orchestrator.tasks
             WHERE id=$1 AND status='validating' AND checkpoint IS NULL
               AND mock_github_journal IS NULL AND mock_runtime_fingerprint IS NULL",
            &[&lease.task_id],
        )
        .await?
        .ok_or(StoreError::InvalidRecord)?;
    let repository: String = row.try_get(0)?;
    let issue_number =
        u64::try_from(row.try_get::<_, i64>(1)?).map_err(|_| StoreError::InvalidRecord)?;
    let issue_assignee: String = row
        .try_get::<_, Option<String>>(2)?
        .ok_or(StoreError::InvalidRecord)?;
    let base_head: String = row.try_get(3)?;
    let head: String = row
        .try_get::<_, Option<String>>(4)?
        .ok_or(StoreError::InvalidRecord)?;
    let attempt =
        u32::try_from(row.try_get::<_, i32>(5)?).map_err(|_| StoreError::InvalidRecord)?;
    let head_ref = format!("orchestrator/{}", lease.task_id);
    let [
        base_repository,
        base_branch,
        head_repository,
        head_ref_prefix,
        _,
    ] = policy.pull_request_creation_identity();
    if lease.task_id.is_nil()
        || dispatch_fence <= 0
        || repository != base_repository
        || repository != head_repository
        || base_branch != "develop"
        || head_ref_prefix != "orchestrator"
        || issue_number == 0
        || issue_assignee.trim().is_empty()
        || !is_sha(&base_head)
        || !is_sha(&head)
        || base_head == head
    {
        return Err(StoreError::InvalidRecord);
    }
    Ok((
        PullRequestIntent {
            task_id: lease.task_id,
            attempt,
            dispatch_fence,
            repository,
            issue_number,
            issue_assignee,
            base_head,
            head_ref,
            head,
            link_mode,
        },
        row.try_get(6)?,
    ))
}

async fn load_pull_request_creation(
    tx: &Transaction<'_>,
    lease: &Lease,
    policy: &GitHubPolicy,
) -> Result<Option<(PullRequestIntent, Option<i64>)>, StoreError> {
    require_live_work_lease(tx, lease).await?;
    let key = PullRequestIntent::key(lease.task_id);
    let Some(operation) = tx
        .query_opt(
            "SELECT o.task_id, o.operation, o.fencing_token, o.request_hash,
                    o.result IS NULL,
                    CASE WHEN octet_length(o.result::text) <= $2 THEN o.result END,
                    EXISTS (SELECT 1 FROM orchestrator.recovery_confirmations c
                            WHERE c.task_id=o.task_id AND c.expired_fencing_token=o.fencing_token
                              AND c.confirmed_at >= o.created_at
                              AND c.evidence='{\"supervisor_verified_worker_tree_stopped\":true}'::jsonb)
             FROM orchestrator.task_operations o WHERE o.operation_key=$1 FOR UPDATE",
            &[&key, &MAX_PULL_REQUEST_CREATION_RESULT_BYTES],
        )
        .await?
    else {
        return Ok(None);
    };
    if operation.try_get::<_, Uuid>(0)? != lease.task_id
        || operation.try_get::<_, String>(1)? != PULL_REQUEST_CREATE_OPERATION
    {
        return Err(StoreError::OperationConflict);
    }
    let dispatch_fence: i64 = operation.try_get(2)?;
    if lease.fencing_token <= dispatch_fence || !operation.try_get::<_, bool>(6)? {
        return Err(StoreError::RecoveryRejected);
    }
    let stored_request_hash: Vec<u8> = operation.try_get(3)?;
    let (mut intent, pr_number) = pull_request_intent(
        tx,
        lease,
        dispatch_fence,
        policy,
        PullRequestLinkMode::DefaultBranchKeyword,
    )
    .await?;
    let policy_identity = policy.pull_request_creation_identity();
    if stored_request_hash.as_slice()
        != intent
            .request_hash(policy_identity)
            .map_err(|_| StoreError::InvalidRecord)?
    {
        intent.link_mode = PullRequestLinkMode::ExplicitIssueLink;
        if stored_request_hash.as_slice()
            != intent
                .request_hash(policy_identity)
                .map_err(|_| StoreError::InvalidRecord)?
        {
            return Err(StoreError::OperationConflict);
        }
    }
    if operation.try_get::<_, bool>(4)? != pr_number.is_none() {
        return Err(StoreError::OperationConflict);
    }
    if let Some(pr_number) = pr_number {
        let result: Option<serde_json::Value> = operation.try_get(5)?;
        let recorded_mode = settled_pull_request_link_mode(result.as_ref(), pr_number)?;
        if recorded_mode.is_some_and(|mode| mode != intent.link_mode) {
            return Err(StoreError::OperationConflict);
        }
    }
    Ok(Some((intent, pr_number)))
}

fn settled_pull_request_link_mode(
    result: Option<&serde_json::Value>,
    expected_number: i64,
) -> Result<Option<PullRequestLinkMode>, StoreError> {
    let object = result
        .and_then(serde_json::Value::as_object)
        .ok_or(StoreError::OperationConflict)?;
    if expected_number <= 0
        || object
            .get("pull_request")
            .and_then(serde_json::Value::as_i64)
            != Some(expected_number)
    {
        return Err(StoreError::OperationConflict);
    }
    match (object.len(), object.get("link_mode")) {
        (1, None) => Ok(None),
        (2, Some(mode)) => serde_json::from_value(mode.clone())
            .map(Some)
            .map_err(|_| StoreError::OperationConflict),
        _ => Err(StoreError::OperationConflict),
    }
}

async fn persist_recovered(
    tx: &Transaction<'_>,
    task: &TaskRecord,
    owner: &str,
    facts: &ObservedFacts,
) -> Result<(), StoreError> {
    task.validate().map_err(|_| StoreError::InvalidRecord)?;
    let id = Uuid::parse_str(&task.task_id).map_err(|_| StoreError::InvalidRecord)?;
    validate_existing_validation(tx, id).await?;
    let validation = validation_patch(task, facts)?;
    let checkpoint = task
        .checkpoint
        .map(|state| serde_json::json!({"state": state_name(state)}));
    let pr = task
        .pull_request
        .map(i64::try_from)
        .transpose()
        .map_err(|_| StoreError::InvalidRecord)?;
    let attempts = i32::try_from(task.attempts).map_err(|_| StoreError::InvalidRecord)?;
    let model_tokens = i64::try_from(task.model_tokens).map_err(|_| StoreError::InvalidRecord)?;
    if task
        .mock_github_journal
        .as_ref()
        .is_some_and(|value| !valid_mock_journal(value))
    {
        return Err(StoreError::InvalidRecord);
    }
    let changed = tx.execute("UPDATE orchestrator.tasks SET status=$2::text::orchestrator.task_state, head_sha=$3, repair_count=$4, assigned_worker=$5, issue_assignee=$6, validation_result=COALESCE(validation_result, '{}'::jsonb) || $7::jsonb, pr_number=$8, checkpoint=$9, resume_state=NULL, model_usage=$10, implementer=$11, reviewer=$12, session_id=$13, mock_github_journal=$14, mock_runtime_fingerprint=$15, updated_at=clock_timestamp() WHERE id=$1", &[&id,&state_name(task.state),&task.head_sha,&attempts,&owner,&task.assignee,&validation,&pr,&checkpoint,&model_tokens,&task.implementer,&task.reviewer,&task.session_id,&task.mock_github_journal,&task.mock_runtime_fingerprint]).await?;
    if changed == 1 {
        Ok(())
    } else {
        Err(StoreError::TaskMissing)
    }
}

async fn validate_existing_validation(
    tx: &Transaction<'_>,
    task_id: Uuid,
) -> Result<(), StoreError> {
    let row = tx
        .query_opt(
            "SELECT COALESCE(octet_length(validation_result::text),0) > 16384, CASE WHEN COALESCE(octet_length(validation_result::text),0) <= 16384 THEN validation_result END FROM orchestrator.tasks WHERE id=$1 FOR UPDATE",
            &[&task_id],
        )
        .await?
        .ok_or(StoreError::TaskMissing)?;
    if row.get::<_, bool>(0) {
        return Err(StoreError::InvalidRecord);
    }
    if let Some(validation) = row.get::<_, Option<serde_json::Value>>(1) {
        parse_ci_observation(&validation)?;
    }
    Ok(())
}

fn decode_task(row: &Row) -> Result<TaskRecord, StoreError> {
    let id: Uuid = row.get(0);
    let issue: i64 = row.get(1);
    let attempts: i32 = row.get(5);
    let max_attempts: i32 = row
        .try_get(row.len() - 2)
        .map_err(|_| StoreError::InvalidRecord)?;
    let model_budget: i64 = row
        .try_get(row.len() - 1)
        .map_err(|_| StoreError::InvalidRecord)?;
    if max_attempts <= 0 || model_budget <= 0 {
        return Err(StoreError::InvalidRecord);
    }
    let pr: Option<i64> = row.get(8);
    let checkpoint: Option<serde_json::Value> = row.get(9);
    let checkpoint = checkpoint
        .map(|value| {
            value
                .get("state")
                .and_then(serde_json::Value::as_str)
                .and_then(parse_state)
                .ok_or(StoreError::InvalidRecord)
        })
        .transpose()?;
    let mut task = TaskRecord {
        task_id: id.to_string(),
        issue_number: u64::try_from(issue).map_err(|_| StoreError::InvalidRecord)?,
        base_sha: row.get(2),
        max_attempts: u32::try_from(max_attempts).map_err(|_| StoreError::InvalidRecord)?,
        head_sha: row.get(3),
        state: parse_state(&row.get::<_, String>(4)).ok_or(StoreError::InvalidRecord)?,
        attempts: u32::try_from(attempts).map_err(|_| StoreError::InvalidRecord)?,
        assignee: row.get(6),
        validation_passed: row.get(7),
        pull_request: pr
            .map(u64::try_from)
            .transpose()
            .map_err(|_| StoreError::InvalidRecord)?,
        checkpoint,
        elapsed: Duration::from_secs(
            u64::try_from(row.get::<_, i64>(10)).map_err(|_| StoreError::InvalidRecord)?,
        ),
        model_tokens: u64::try_from(row.get::<_, i64>(11))
            .map_err(|_| StoreError::InvalidRecord)?,
        model_budget: u64::try_from(model_budget).map_err(|_| StoreError::InvalidRecord)?,
        implementer: None,
        reviewer: None,
        session_id: None,
        mock_github_journal: None,
        mock_runtime_fingerprint: None,
    };
    let metadata_offset = match row.len() {
        21 => (12, 13),
        24 => (14, 16),
        _ => return Err(StoreError::InvalidRecord),
    };
    let (resume_index, metadata_offset) = metadata_offset;
    let resume_state: Option<String> = row.get(resume_index);
    if resume_state.as_deref() != checkpoint.map(state_name) {
        return Err(StoreError::InvalidRecord);
    }
    let implementer: Option<String> = row.get(metadata_offset);
    let reviewer: Option<String> = row.get(metadata_offset + 1);
    let session_id: Option<String> = row.get(metadata_offset + 2);
    let journal: Option<serde_json::Value> = row.get(metadata_offset + 3);
    let repair_count: i32 = row.get(metadata_offset + 4);
    let fingerprint: Option<String> = row
        .try_get(row.len() - 3)
        .map_err(|_| StoreError::InvalidRecord)?;
    if repair_count != attempts
        || fingerprint
            .as_deref()
            .is_some_and(|value| !is_fingerprint(value))
        || journal
            .as_ref()
            .is_some_and(|value| !valid_mock_journal(value))
        || [
            implementer.as_deref(),
            reviewer.as_deref(),
            session_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|value| value.trim().is_empty() || value.len() > 255)
    {
        return Err(StoreError::InvalidRecord);
    }
    task.implementer = implementer;
    task.reviewer = reviewer;
    task.session_id = session_id;
    task.mock_github_journal = journal;
    task.mock_runtime_fingerprint = fingerprint;
    task.validate().map_err(|_| StoreError::InvalidRecord)?;
    Ok(task)
}

fn validation_patch(
    task: &TaskRecord,
    facts: &ObservedFacts,
) -> Result<serde_json::Value, StoreError> {
    let mut patch = serde_json::json!({"passed": task.validation_passed});
    if let Some(ci) = facts.ci.as_ref() {
        if task.head_sha.as_deref() != Some(ci.head_sha.as_str())
            || task.pull_request != Some(ci.pull_request)
            || !is_sha(&ci.head_sha)
            || ci.pull_request == 0
        {
            return Err(StoreError::InvalidRecord);
        }
        let status = match ci.status {
            CiStatus::Passed => "passed",
            CiStatus::Pending => "pending",
            CiStatus::Failed => "failed",
            CiStatus::Unknown => "unknown",
        };
        patch["ci_observation"] = serde_json::json!({
            "head_sha": ci.head_sha,
            "pull_request": ci.pull_request,
            "status": status,
        });
    }
    Ok(patch)
}

fn parse_ci_observation(
    validation: &serde_json::Value,
) -> Result<Option<CiObservation>, StoreError> {
    let object = validation.as_object().ok_or(StoreError::InvalidRecord)?;
    if serde_json::to_vec(validation).map_or(true, |encoded| encoded.len() > 16 * 1024)
        || object
            .keys()
            .any(|key| !matches!(key.as_str(), "passed" | "ci_observation"))
    {
        return Err(StoreError::InvalidRecord);
    }
    if object
        .get("passed")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(StoreError::InvalidRecord);
    }
    let Some(observation) = object.get("ci_observation") else {
        return Ok(None);
    };
    let observation = observation.as_object().ok_or(StoreError::InvalidRecord)?;
    if observation.len() != 3
        || !observation.contains_key("head_sha")
        || !observation.contains_key("pull_request")
        || !observation.contains_key("status")
    {
        return Err(StoreError::InvalidRecord);
    }
    let head_sha = observation
        .get("head_sha")
        .and_then(serde_json::Value::as_str)
        .filter(|value| is_sha(value) && value.bytes().all(|byte| !byte.is_ascii_uppercase()))
        .ok_or(StoreError::InvalidRecord)?;
    let pull_request = observation
        .get("pull_request")
        .and_then(serde_json::Value::as_u64)
        .filter(|value| *value > 0 && i64::try_from(*value).is_ok())
        .ok_or(StoreError::InvalidRecord)?;
    let status = match observation
        .get("status")
        .and_then(serde_json::Value::as_str)
    {
        Some("passed") => CiStatus::Passed,
        Some("pending") => CiStatus::Pending,
        Some("failed") => CiStatus::Failed,
        Some("unknown") => CiStatus::Unknown,
        _ => return Err(StoreError::InvalidRecord),
    };
    Ok(Some(CiObservation {
        head_sha: head_sha.to_owned(),
        pull_request,
        status,
    }))
}

pub(crate) fn valid_mock_journal(value: &serde_json::Value) -> bool {
    value.is_array()
        && serde_json::to_vec(value).is_ok_and(|encoded| encoded.len() <= 65_536)
        && serde_json::from_value::<Vec<MockGitHubJournalEntry>>(value.clone()).is_ok()
}

fn ttl_seconds(ttl: Duration) -> Result<i64, StoreError> {
    let seconds = i64::try_from(ttl.as_secs()).map_err(|_| StoreError::InvalidInput)?;
    if seconds == 0 {
        Err(StoreError::InvalidInput)
    } else {
        Ok(seconds)
    }
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Queued => "queued",
        State::Planning => "planning",
        State::Implementing => "implementing",
        State::Validating => "validating",
        State::Reviewing => "reviewing",
        State::Merging => "merging",
        State::Completed => "completed",
        State::Repairing => "repairing",
        State::Paused => "paused",
        State::Blocked => "blocked",
        State::Failed => "failed",
    }
}

fn parse_state(value: &str) -> Option<State> {
    match value {
        "queued" => Some(State::Queued),
        "planning" => Some(State::Planning),
        "implementing" => Some(State::Implementing),
        "validating" => Some(State::Validating),
        "reviewing" => Some(State::Reviewing),
        "merging" => Some(State::Merging),
        "completed" => Some(State::Completed),
        "repairing" => Some(State::Repairing),
        "paused" => Some(State::Paused),
        "blocked" => Some(State::Blocked),
        "failed" => Some(State::Failed),
        _ => None,
    }
}

fn is_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod issue_close_reservation_tests {
    use super::{IssueCloseReservation, Lease};

    #[test]
    fn reservation_subject_matches_only_exact_issue_and_pull_request() {
        let lease = Lease {
            task_id: uuid::Uuid::new_v4(),
            owner: "worker".to_owned(),
            fencing_token: 1,
        };
        let reservation = IssueCloseReservation::synthetic(&lease, 42, 7);

        assert!(reservation.matches_subject(42, 7));
        assert!(!reservation.matches_subject(43, 7));
        assert!(!reservation.matches_subject(42, 8));
    }
}

#[cfg(test)]
mod pull_request_receipt_tests {
    use super::*;
    use crate::github::RequiredCheck;
    use serde_json::json;

    #[test]
    fn only_exact_legacy_or_linked_pr_receipts_are_accepted() {
        assert_eq!(
            settled_pull_request_link_mode(Some(&json!({"pull_request": 7})), 7).unwrap(),
            None
        );
        for mode in [
            PullRequestLinkMode::DefaultBranchKeyword,
            PullRequestLinkMode::ExplicitIssueLink,
        ] {
            let result = json!({"pull_request": 7, "link_mode": mode});
            assert_eq!(
                settled_pull_request_link_mode(Some(&result), 7).unwrap(),
                Some(mode)
            );
        }
        for result in [
            json!({"pull_request": 8}),
            json!({"pull_request": "7"}),
            json!({"pull_request": 7, "link_mode": null}),
            json!({"pull_request": 7, "link_mode": "other"}),
            json!({"pull_request": 7, "link_mode": "explicit_issue_link", "extra": true}),
        ] {
            assert!(matches!(
                settled_pull_request_link_mode(Some(&result), 7),
                Err(StoreError::OperationConflict)
            ));
        }
    }

    #[test]
    fn merge_request_hash_keeps_existing_reservations_and_binds_new_link_modes() {
        let github = GitHubPolicy::new(
            "org/repo",
            "develop",
            "org/repo",
            "orchestrator",
            "bot",
            vec![RequiredCheck::new("ci", 4).unwrap()],
            1,
        )
        .unwrap();
        let policy = TrustedPolicy {
            base_ref: "develop".into(),
            base_sha: "a".repeat(40),
            allowed_assignee: "worker".into(),
            required_checks: vec!["ci".into()],
            max_attempts: 3,
            max_runtime: Duration::from_secs(300),
            max_model_tokens: 100,
        };
        let mut intent = MergeIntent {
            task_id: Uuid::from_u128(0x1234),
            repository: "org/repo".into(),
            issue_number: 5,
            pull_number: 7,
            base_sha: policy.base_sha.clone(),
            head_sha: "b".repeat(40),
            attempt: 1,
            creation_request_hash: [7; 32],
            creation_link_mode: None,
        };
        let legacy_hash = pull_request_merge_request_hash(&intent, &github, &policy).unwrap();
        assert_eq!(
            legacy_hash,
            [
                0x7f, 0xb2, 0xdb, 0xdf, 0x66, 0x6b, 0xd2, 0x94, 0xe3, 0xac, 0x34, 0x63, 0x62, 0x5e,
                0x86, 0xab, 0xba, 0xcb, 0x8b, 0xa7, 0x9c, 0x2c, 0x21, 0xc0, 0x94, 0xe4, 0x0b, 0x4d,
                0xcf, 0xf6, 0x33, 0x6c,
            ]
        );
        intent.creation_link_mode = Some(PullRequestLinkMode::ExplicitIssueLink);
        let explicit_hash = pull_request_merge_request_hash(&intent, &github, &policy).unwrap();
        intent.creation_link_mode = Some(PullRequestLinkMode::DefaultBranchKeyword);
        let keyword_hash = pull_request_merge_request_hash(&intent, &github, &policy).unwrap();
        assert_ne!(explicit_hash, legacy_hash);
        assert_ne!(keyword_hash, legacy_hash);
        assert_ne!(explicit_hash, keyword_hash);
    }
}

#[cfg(test)]
mod connection_target_tests {
    use super::{StoreError, validate_no_tls_target};
    use std::str::FromStr;
    use tokio_postgres::Config;

    fn accepted(connection: &str) -> bool {
        Config::from_str(connection)
            .ok()
            .is_some_and(|config| validate_no_tls_target(&config).is_ok())
    }

    #[test]
    fn allows_only_explicit_loopback_ip_targets() {
        assert!(accepted("postgresql://user@127.0.0.1/orchestrator"));
        assert!(accepted("host=::1 user=orchestrator dbname=orchestrator"));
        assert!(accepted(
            "host=127.0.0.1,127.0.0.2 user=orchestrator dbname=orchestrator"
        ));
    }

    #[test]
    fn rejects_hostname_dns_and_non_loopback_targets() {
        for connection in [
            "postgresql://user@localhost/orchestrator",
            "host=database.internal user=orchestrator dbname=orchestrator",
            "host=203.0.113.8 sslmode=require user=orchestrator dbname=orchestrator",
            "host=example.com hostaddr=127.0.0.1 user=orchestrator dbname=orchestrator",
            "host=127.0.0.1 hostaddr=192.0.2.1 user=orchestrator dbname=orchestrator",
            "host=127.0.0.1,203.0.113.8 user=orchestrator dbname=orchestrator",
            "host= user=orchestrator dbname=orchestrator",
        ] {
            assert!(
                !accepted(connection),
                "accepted unsafe target: {connection}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn allows_unix_sockets_but_rejects_mixed_socket_and_hostaddr() {
        assert!(accepted(
            "host=/var/run/postgresql user=orchestrator dbname=orchestrator"
        ));
        let config = Config::from_str(
            "host=/var/run/postgresql hostaddr=127.0.0.1 user=orchestrator dbname=orchestrator",
        )
        .expect("connection settings parse");
        assert!(matches!(
            validate_no_tls_target(&config),
            Err(StoreError::InvalidInput)
        ));
    }

    #[test]
    fn rejects_missing_target_without_echoing_connection_data() {
        let result = Config::from_str("user=secret_user password=secret_password")
            .map_err(|_| StoreError::InvalidInput)
            .and_then(|config| validate_no_tls_target(&config));
        assert!(matches!(result, Err(StoreError::InvalidInput)));
        assert!(!format!("{result:?}").contains("secret_password"));
    }
}

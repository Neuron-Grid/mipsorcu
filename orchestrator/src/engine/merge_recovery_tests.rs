use super::{tests, *};
use crate::{
    domain::{CiObservation, CiStatus},
    github::{
        GitHubError, GitHubPolicy, MergePullRequestPermit, RequiredCheck,
        tests::merge_recovery_test_server,
    },
    postgres::NewTask,
    pr_effect::{MergeIntent, PullRequestLinkMode},
};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::process::ExitStatusExt,
    process::{Command, Stdio},
};

const TASK_ID: Uuid = Uuid::from_u128(0x20261212000100000000000000000001);
const OWNER: &str = "merge-crash-child";
const FENCE_ENV: &str = "MIPSORCU_MERGE_CRASH_FENCE";
const API_ENV: &str = "MIPSORCU_MERGE_CRASH_API";
const BASE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const MERGE: &str = "dddddddddddddddddddddddddddddddddddddddd";
const SIGNAL: &str = "fake merge PUT returned an ambiguous response";
const NAME: &str = "engine::merge_recovery_tests::child_crash_reconciles_without_replay";
const LEASE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct Handoff {
    policy: TrustedPolicy,
    adapter: Option<GitHubAdapter>,
    facts: ObservedFacts,
}

impl EvidenceSource for Handoff {
    async fn observe(&self, _: &TaskRecord, _: &TrustedPolicy) -> Result<ObservedFacts, ()> {
        Ok(self.facts.clone())
    }

    fn pull_request_recovery_adapter(&self) -> Option<(&GitHubAdapter, GitHubUserId)> {
        Some((self.adapter.as_ref()?, GitHubUserId::new(42).ok()?))
    }
}

impl TrustedPolicySource for Handoff {
    async fn load_policy(&self, _: &TaskRecord) -> Result<TrustedPolicy, ()> {
        Ok(self.policy.clone())
    }
}

struct StoppedChild(Lease);
impl RecoveryVerifier for StoppedChild {
    fn verify_stopped(
        &self,
        task_id: Uuid,
        owner: &str,
        fencing_token: i64,
    ) -> Option<serde_json::Value> {
        (self.0.task_id == task_id
            && self.0.owner == owner
            && self.0.fencing_token == fencing_token)
            .then(|| serde_json::json!({}))
    }
}

fn ready_for_merge() -> ObservedFacts {
    ObservedFacts {
        policy_base_ref: "develop".into(),
        policy_base_sha: BASE.into(),
        issue_open: true,
        base_sha: BASE.into(),
        head_sha: HEAD.into(),
        validated_head_sha: Some(HEAD.into()),
        pr_number: Some(7),
        pr_head_sha: Some(HEAD.into()),
        pr_base_ref: Some("develop".into()),
        pr_base_sha: Some(BASE.into()),
        checks_passed: vec!["ci".into()],
        reviewer_approved: true,
        approved_assignee: "worker".into(),
        ci: Some(CiObservation {
            head_sha: HEAD.into(),
            pull_request: 7,
            status: CiStatus::Passed,
        }),
        ..ObservedFacts::default()
    }
}

#[tokio::test]
#[ignore = "requires the disposable network-none PostgreSQL runner"]
async fn child_crash_reconciles_without_replay() {
    let database_url = tests::crash_database_url("orchestrator_test_engine_merge_crash").unwrap();
    let github_policy = GitHubPolicy::new(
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
        base_sha: BASE.into(),
        allowed_assignee: "worker".into(),
        required_checks: vec!["ci".into()],
        max_attempts: 3,
        max_runtime: Duration::from_secs(300),
        max_model_tokens: 100,
    };
    let ready = ready_for_merge();
    if let Ok(fence) = std::env::var(FENCE_ENV) {
        let fencing_token: i64 = fence.parse().unwrap();
        let root = std::env::var(API_ENV).unwrap();
        let port = reqwest::Url::parse(&root).unwrap().port().unwrap();
        assert_eq!(root, format!("http://127.0.0.1:{port}"));
        let mut store = TaskStore::connect(&database_url).await.unwrap();
        let lease = Lease {
            task_id: TASK_ID,
            owner: OWNER.into(),
            fencing_token,
        };
        assert_eq!(
            store
                .prepare_pull_request_merge(&lease, &github_policy, &policy, &ready)
                .await
                .unwrap(),
            OperationStatus::NewlyPrepared,
        );
        let adapter =
            GitHubAdapter::new_for_test(github_policy.clone(), "test-token", &root).unwrap();
        let reader = GitHubAdapter::new_for_test(github_policy, "ruleset-reader", &root).unwrap();
        let permit = MergePullRequestPermit::merge_recovery_test_permit(
            TASK_ID,
            u64::try_from(fencing_token).unwrap(),
        );
        assert_eq!(
            adapter.merge_pull_request(permit, &reader).await,
            Err(GitHubError::AmbiguousMerge)
        );
        println!("\n{SIGNAL}");
        std::io::stdout().flush().unwrap();
        std::future::pending::<()>().await;
        return;
    }

    let (bootstrap, connection) = tokio_postgres::connect(&database_url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    assert!(
        bootstrap
            .query_one(
                "SELECT NOT rolsuper AND rolname = 'orchestrator_test'
         AND NOT EXISTS (SELECT 1 FROM pg_namespace
                         WHERE nspname NOT IN ('pg_catalog','information_schema','public')
                           AND nspname NOT LIKE 'pg_toast%')
         FROM pg_roles WHERE rolname = current_user",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    for migration in [
        include_str!("../../migrations/0001_orchestrator.sql"),
        include_str!("../../migrations/0002_execution_metadata.sql"),
        include_str!("../../migrations/0003_mock_runtime_fingerprint.sql"),
        include_str!("../../migrations/0004_local_candidate_hints.sql"),
    ] {
        bootstrap.batch_execute(migration).await.unwrap();
    }
    let mut store = TaskStore::connect(&database_url).await.unwrap();
    store
        .create(&NewTask {
            task_id: TASK_ID,
            repository: "org/repo".into(),
            issue_number: 5,
            base_sha: BASE.into(),
            max_attempts: 3,
            execution_timeout: policy.max_runtime,
            model_budget: 100,
            idempotency_key: Uuid::new_v4(),
        })
        .await
        .unwrap();
    let queued = ObservedFacts {
        policy_base_ref: "develop".into(),
        policy_base_sha: BASE.into(),
        issue_open: true,
        base_sha: BASE.into(),
        head_sha: BASE.into(),
        approved_assignee: "worker".into(),
        ..ObservedFacts::default()
    };
    let original = store
        .claim(TASK_ID, OWNER, LEASE_TTL, &policy, &queued)
        .await
        .unwrap();
    assert_eq!(
        bootstrap
            .execute(
                "UPDATE orchestrator.tasks SET status='merging', head_sha=$2, pr_number=7,
         validation_result=$3, issue_assignee='worker', implementer='codex',
         reviewer='claude', session_id='merge-crash-fixture' WHERE id=$1",
                &[
                    &TASK_ID,
                    &HEAD,
                    &serde_json::json!({
                        "passed": true,
                        "ci_observation": {"head_sha": HEAD, "pull_request": 7, "status": "passed"},
                    })
                ],
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        bootstrap
            .execute(
                "INSERT INTO orchestrator.task_operations
         (operation_key,task_id,fencing_token,operation,request_hash,result)
         VALUES ($1,$2,$3,'github_pull_request_create',$4,$5)",
                &[
                    &PullRequestIntent::key(TASK_ID),
                    &TASK_ID,
                    &original.fencing_token,
                    &&[7_u8; 32][..],
                    &serde_json::json!({"pull_request": 7})
                ],
            )
            .await
            .unwrap(),
        1
    );
    assert!(matches!(
        store
            .prepare_pull_request_merge(&original, &github_policy, &policy, &ready)
            .await,
        Err(StoreError::OperationConflict)
    ));
    assert!(
        !store.has_pull_request_merge(&original).await.unwrap(),
        "the legacy receipt must not reserve a fresh merge"
    );
    let creation_receipt = serde_json::json!({
        "pull_request": 7,
        "link_mode": PullRequestLinkMode::ExplicitIssueLink,
    });
    assert_eq!(
        bootstrap
            .execute(
                "UPDATE orchestrator.task_operations SET result=$2 WHERE operation_key=$1",
                &[&PullRequestIntent::key(TASK_ID), &creation_receipt],
            )
            .await
            .unwrap(),
        1
    );
    let (root, server) = merge_recovery_test_server(TASK_ID);
    let mut child = tests::IssueCloseCrashChild(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--ignored", "--nocapture"])
            .env_clear()
            .env("HOME", "/tmp")
            .env("MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL", &database_url)
            .env(FENCE_ENV, original.fencing_token.to_string())
            .env(API_ENV, &root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let child_ready = tokio::task::spawn_blocking(move || {
        BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .any(|line| line == SIGNAL)
    });
    assert!(
        tokio::time::timeout(Duration::from_secs(15), child_ready)
            .await
            .unwrap()
            .unwrap()
    );
    assert_eq!(
        store
            .prepare_pull_request_merge(&original, &github_policy, &policy, &ready)
            .await
            .unwrap(),
        OperationStatus::Ambiguous,
    );
    let intent = store
        .read_pull_request_merge(&original, &github_policy, &policy)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        intent.creation_link_mode,
        Some(PullRequestLinkMode::ExplicitIssueLink)
    );
    child.0.kill().unwrap();
    assert_eq!(child.0.wait().unwrap().signal(), Some(9));
    assert_eq!(bootstrap.execute(
        "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp()-interval '1 second'
         WHERE singleton AND task_id=$1 AND fencing_token=$2", &[&TASK_ID, &original.fencing_token],
    ).await.unwrap(), 1);
    drop(store);

    let still_open = Handoff {
        policy: policy.clone(),
        adapter: None,
        facts: ready.clone(),
    };
    let interrupted = Engine {
        store: PostgresEngineStore::new(TaskStore::connect(&database_url).await.unwrap()),
        policies: still_open.clone(),
        evidence: still_open,
        runner: tests::synthetic_handoff_runner(),
        recovery: StoppedChild(original.clone()),
        mock_github: None,
        lease_ttl: LEASE_TTL,
    };
    assert_eq!(
        interrupted
            .recover_and_run(&original, "merge-crash-recovery")
            .await
            .unwrap(),
        StepResult::BlockedAmbiguousOperation,
    );
    let blocked = interrupted.store.get(TASK_ID).await.unwrap();
    assert_eq!(blocked.state, State::Blocked);
    assert_eq!(blocked.checkpoint, Some(State::Merging));

    let adapter = GitHubAdapter::new_for_test(github_policy, "synthetic-token", &root).unwrap();
    let handoff = Handoff {
        policy,
        adapter: Some(adapter),
        facts: ObservedFacts {
            issue_open: false,
            pr_merged: true,
            merge_commit_sha: Some(MERGE.into()),
            base_contains_merge_commit: true,
            validated_head_sha: None,
            ..ready
        },
    };
    let engine = Engine {
        store: PostgresEngineStore::new(TaskStore::connect(&database_url).await.unwrap()),
        policies: handoff.clone(),
        evidence: handoff,
        runner: tests::synthetic_handoff_runner(),
        recovery: StoppedChild(original.clone()),
        mock_github: None,
        lease_ttl: LEASE_TTL,
    };
    assert_eq!(
        engine.resume(TASK_ID, "merge-crash-merged").await.unwrap(),
        StepResult::Finished
    );
    server.join().unwrap();
    assert_eq!(
        engine.store.get(TASK_ID).await.unwrap().state,
        State::Completed
    );
    let operation = bootstrap
        .query_one(
            "SELECT fencing_token,result FROM orchestrator.task_operations WHERE operation_key=$1",
            &[&MergeIntent::key(TASK_ID)],
        )
        .await
        .unwrap();
    assert_eq!(operation.get::<_, i64>(0), original.fencing_token);
    assert_eq!(
        operation.get::<_, serde_json::Value>(1),
        serde_json::json!({"merge_commit_sha": MERGE})
    );
}

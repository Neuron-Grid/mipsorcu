#![cfg(target_os = "linux")]

use super::{
    CandidateCheckProfile, CandidateCompileStatus, PublishedRevision, PublishedRevisionConfig,
    PublishedRevisionValidator, SupervisorError,
};
use crate::{
    agent::{AutonomyConfig, Cancellation},
    domain::{ObservedFacts, State, TrustedPolicy},
    engine::{
        ExecutionBudget, Stage, StageRunner, operation_key,
        provider_runner::{ProviderStageRunner, UnavailableSupervisor},
    },
    postgres::{Lease, NewTask, TaskStore},
    source_snapshot::synthetic_snapshot,
    supervisor_lock::{SupervisorIntent, SupervisorLock, acquire},
};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf, sync::Arc, time::Duration};
use uuid::Uuid;

const TEST_DATABASE: &str = "orchestrator_test_published_revision";
const TEST_OWNER: &str = "published-revision-worker";
const BASE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER_SHA: &str = "cccccccccccccccccccccccccccccccccccccccc";

struct PrivateTempDir(PathBuf);

impl PrivateTempDir {
    fn new() -> Self {
        let path =
            std::env::temp_dir().join(format!("mipsorcu-published-revision-{}", Uuid::new_v4()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private published-revision test directory");
        Self(path)
    }

    fn child(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create private published-revision test child");
        path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn require_network_none() -> Result<(), ()> {
    let interfaces = fs::read_dir("/sys/class/net").map_err(|_| ())?;
    let mut names = interfaces
        .map(|entry| {
            entry
                .map_err(|_| ())
                .and_then(|entry| entry.file_name().into_string().map_err(|_| ()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    names.sort();
    if names != ["lo"] {
        return Err(());
    }
    let routes = fs::read_to_string("/proc/net/route").map_err(|_| ())?;
    if routes.lines().count() != 1 {
        return Err(());
    }
    let ipv6_routes = fs::read_to_string("/proc/net/ipv6_route").map_err(|_| ())?;
    if ipv6_routes
        .lines()
        .any(|route| route.split_whitespace().last() != Some("lo"))
    {
        return Err(());
    }
    Ok(())
}

fn policy() -> TrustedPolicy {
    TrustedPolicy {
        base_ref: "develop".to_owned(),
        base_sha: BASE_SHA.to_owned(),
        allowed_assignee: "worker".to_owned(),
        required_checks: vec!["ci".to_owned()],
        max_attempts: 3,
        max_runtime: Duration::from_secs(120),
        max_model_tokens: 100,
    }
}

fn task_facts() -> ObservedFacts {
    ObservedFacts {
        policy_base_ref: "develop".to_owned(),
        policy_base_sha: BASE_SHA.to_owned(),
        issue_open: true,
        base_sha: BASE_SHA.to_owned(),
        approved_assignee: "worker".to_owned(),
        ..ObservedFacts::default()
    }
}

#[tokio::test]
#[ignore = "requires the verified network-none disposable PostgreSQL runner"]
async fn published_revision_receipt_is_reused_for_exact_validated_head_without_launching_docker() {
    use crate::engine::PostgresEngineStore;

    require_network_none().expect("run only in the verified network-none test runner");
    let database_url = std::env::var("MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL")
        .expect("provide the disposable published-revision test database");
    let pg: tokio_postgres::Config = database_url
        .parse()
        .expect("parse disposable PostgreSQL settings");
    assert!(matches!(
        pg.get_hosts(),
        [tokio_postgres::config::Host::Tcp(host)] if host == "127.0.0.1"
    ));
    assert!(pg.get_hostaddrs().is_empty());
    assert_eq!(pg.get_ports(), [5432]);
    assert_eq!(pg.get_dbname(), Some(TEST_DATABASE));
    assert_eq!(pg.get_user(), Some("orchestrator_test"));

    let (bootstrap, connection) = pg
        .connect(tokio_postgres::NoTls)
        .await
        .expect("connect to the dedicated disposable database");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    assert!(
        bootstrap
            .query_one(
                "SELECT rolname = 'orchestrator_test' AND NOT rolsuper \
             FROM pg_roles WHERE rolname=current_user",
                &[],
            )
            .await
            .expect("verify the restricted test role")
            .get::<_, bool>(0)
    );
    let existing_objects: i64 = bootstrap
        .query_one(
            "SELECT count(*) FROM pg_namespace \
             WHERE nspname NOT IN ('pg_catalog', 'information_schema', 'public') \
               AND nspname NOT LIKE 'pg_toast%'",
            &[],
        )
        .await
        .expect("verify empty disposable database")
        .get(0);
    assert_eq!(existing_objects, 0);
    for migration in [
        include_str!("../../migrations/0001_orchestrator.sql"),
        include_str!("../../migrations/0002_execution_metadata.sql"),
        include_str!("../../migrations/0003_mock_runtime_fingerprint.sql"),
        include_str!("../../migrations/0004_local_candidate_hints.sql"),
    ] {
        bootstrap
            .batch_execute(migration)
            .await
            .expect("migrate only the empty dedicated test database");
    }

    let task_id = Uuid::new_v4();
    let trusted_policy = policy();
    let mut task_store = TaskStore::connect(&database_url)
        .await
        .expect("connect published-revision task store");
    task_store
        .create(&NewTask {
            task_id,
            repository: "org/repo".to_owned(),
            issue_number: 5,
            base_sha: BASE_SHA.to_owned(),
            max_attempts: 3,
            execution_timeout: Duration::from_secs(120),
            model_budget: 100,
            idempotency_key: Uuid::new_v4(),
        })
        .await
        .expect("create eligible published-revision task");
    let lease = task_store
        .claim(
            task_id,
            TEST_OWNER,
            Duration::from_secs(120),
            &trusted_policy,
            &task_facts(),
        )
        .await
        .expect("claim task for published-revision fixture");
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET status='validating', head_sha=$2, pr_number=7, \
             issue_assignee='worker', validation_result=$3::jsonb, \
             checkpoint=NULL WHERE id=$1",
            &[&task_id, &HEAD_SHA, &serde_json::json!({"passed": false})],
        )
        .await
        .expect("stage exact validating task identity");

    let private_root = PrivateTempDir::new();
    let state_directory = private_root.child("supervisor");
    let cgroup_root = private_root.child("cgroups");
    let lock = Arc::new(acquire(&state_directory).expect("acquire private test scope"));
    task_store
        .bind_worker_supervisor(&lease, &lock)
        .await
        .expect("register the exact live worker scope");
    let task = task_store
        .get(task_id)
        .await
        .expect("read the staged task identity");
    task.validate().expect("validate staged task");
    let validation_key = operation_key(task_id, task.attempts, State::Validating, Stage::Validate);
    let intent = SupervisorIntent {
        task_id,
        operation_id: validation_key,
        attempt: task.attempts,
        fencing_token: u64::try_from(lease.fencing_token).expect("test fence is positive"),
    };
    let engine_store = PostgresEngineStore::new(task_store);
    let config = PublishedRevisionConfig {
        repository: private_root.0.join("missing-trusted-repository"),
        snapshot_directory: private_root.0.join("missing-snapshot-directory"),
        workspace: private_root.0.join("missing-workspace"),
        state_directory,
        daemon_socket: private_root.0.join("missing-docker.sock"),
        image: format!("missing-image@sha256:{}", "d".repeat(64)),
    };
    let validator = PublishedRevisionValidator::new(config, engine_store, Arc::clone(&lock));
    let revision = PublishedRevision::from_task(&lease, validation_key, &task, &trusted_policy)
        .expect("bind receipt to published revision identity");
    let digest = validator
        .receipt_digest(&revision, CandidateCheckProfile::RustChecks)
        .expect("compute fixed Rust-check receipt digest");
    crate::supervisor_lock::tests::resolve_started_compile_intent(&lock, intent, &cgroup_root);
    lock.record_candidate_compile(&lease, intent, digest, CandidateCompileStatus::Passed)
        .expect("seed durable stopped Rust-check receipt");

    // A passed receipt remains readable after the work deadline, while its DB
    // lease and registered supervisor scope are still live.
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET execution_deadline=clock_timestamp() - interval '1 second' \
             WHERE id=$1",
            &[&task_id],
        )
        .await
        .expect("expire only the disposable task work deadline");
    let direct_validation = validator
        .validate(
            &lease,
            validation_key,
            &task,
            &trusted_policy,
            Cancellation::default(),
        )
        .await
        .expect("reuse exact durable receipt without checking Docker or repository paths");
    assert!(direct_validation);

    let runner = ProviderStageRunner::new(
        AutonomyConfig::approved_mock_defaults(),
        UnavailableSupervisor,
    )
    .with_published_revision_validator(validator.clone());
    let execution = runner
        .execute_with_provider_context(
            &lease,
            validation_key,
            Stage::Validate,
            &task,
            &trusted_policy,
            ExecutionBudget {
                remaining_runtime: Duration::from_secs(30),
                remaining_model_tokens: 0,
            },
            None,
            Cancellation::default(),
        )
        .await
        .expect("ProviderStageRunner Stage::Validate reuses the same receipt");
    assert_eq!(execution.output.local_validation_passed, Some(true));
    assert_eq!(execution.output.model_tokens, 0);
    assert!(execution.provider_result.is_none());
    assert!(
        runner
            .verify_local_validation(&lease, validation_key, &task, &trusted_policy)
            .await
            .expect("reverify the exact same validation identity")
    );
    runner
        .stop_and_verify(&lease, validation_key)
        .await
        .expect("verify the same scoped validation operation remains stopped");

    let mut wrong_head = task.clone();
    wrong_head.head_sha = Some(OTHER_SHA.to_owned());
    assert!(matches!(
        validator
            .validate(
                &lease,
                validation_key,
                &wrong_head,
                &trusted_policy,
                Cancellation::default(),
            )
            .await,
        Err(SupervisorError::OutputInvalid)
    ));

    let wrong_fence = Lease {
        fencing_token: lease.fencing_token + 1,
        ..lease.clone()
    };
    assert!(
        validator
            .validate(
                &wrong_fence,
                validation_key,
                &task,
                &trusted_policy,
                Cancellation::default(),
            )
            .await
            .is_err()
    );

    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET head_sha=$2 WHERE id=$1",
            &[&task_id, &OTHER_SHA],
        )
        .await
        .expect("change the published revision in the disposable database");
    assert_eq!(
        validator
            .validate(
                &lease,
                validation_key,
                &wrong_head,
                &trusted_policy,
                Cancellation::default()
            )
            .await,
        Err(SupervisorError::Lock),
        "the old receipt cannot prove the new revision even if the DB matches the supplied task"
    );

    let stopped_snapshot_path = private_root.child("stopped-snapshot");
    let stopped_snapshot = Arc::new(
        synthetic_snapshot(stopped_snapshot_path.clone(), task_id, HEAD_SHA)
            .expect("prepare the stopped worker's snapshot fixture"),
    );
    assert_eq!(
        validator
            .finish_worker_output(
                &lease,
                validation_key,
                stopped_snapshot,
                Err(SupervisorError::Cancelled)
            )
            .await,
        Err(SupervisorError::Cancelled),
    );
    assert!(!stopped_snapshot_path.exists());

    let unresolved = SupervisorIntent {
        operation_id: operation_key(task_id, 1, State::Validating, Stage::Validate),
        attempt: 1,
        ..intent
    };
    lock.persist_intent(unresolved)
        .expect("prepare a separate worker operation");
    lock.mark_create_may_have_been_sent(unresolved)
        .expect("mark its dispatch as unresolved");
    let unresolved_snapshot_path = private_root.child("unresolved-snapshot");
    let unresolved_snapshot = Arc::new(
        synthetic_snapshot(unresolved_snapshot_path.clone(), task_id, OTHER_SHA)
            .expect("prepare the unresolved worker's snapshot fixture"),
    );
    assert_eq!(
        validator
            .finish_worker_output(
                &lease,
                unresolved.operation_id,
                unresolved_snapshot,
                Err(SupervisorError::Cancelled)
            )
            .await,
        Err(SupervisorError::Cancelled),
    );
    assert!(unresolved_snapshot_path.is_dir());
}

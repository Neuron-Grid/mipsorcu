use std::{env, time::Duration};

use mipsorcu_orchestrator::{
    domain::{self, ObservedFacts, State, TaskRecord, TrustedPolicy},
    engine::{Stage, request_hash},
    mock_github::{MockGitHubAdapter, MockGitHubPolicy, MockGitHubRequest},
    postgres::{
        IssueClosePreparation, Lease, LocalCandidateHintExpectation, NewTask, OperationStatus,
        RecoveryVerifier, StoreError, TaskStore, issue_close_operation_key,
    },
};
use sha3::{Digest, Sha3_256};
use tokio_postgres::NoTls;
use uuid::Uuid;

const TEST_DATABASE_URL: &str = "MIPSORCU_ORCHESTRATOR_TEST_DATABASE_URL";
const BASE_SHA: &str = "0123456789012345678901234567890123456789";
const MAX_OPERATION_RESULT_BYTES: usize = 8 * 1024 * 1024;
const CRASH_FIXTURE_TASK_ID: Uuid = Uuid::from_u128(0x20261121000100000000000000000001);
const CRASH_FIXTURE_IDEMPOTENCY_KEY: Uuid = Uuid::from_u128(0x20261121000100000000000000000002);
const CRASH_FIXTURE_OPERATION_KEY: Uuid = Uuid::from_u128(0x20261121000100000000000000000003);
const LOCAL_CANDIDATE_FIXTURE_TASK_ID: Uuid = Uuid::from_u128(0x20261121000100000000000000000004);
const LOCAL_CANDIDATE_FIXTURE_IDEMPOTENCY_KEY: Uuid =
    Uuid::from_u128(0x20261121000100000000000000000005);
const CRASH_FIXTURE_WORKER: &str = "postgres-crash-seed-worker";
const CRASH_FIXTURE_OPERATION: &str = "create_pull_request";
const CRASH_FIXTURE_REQUEST_HASH: [u8; 32] = [0x42; 32];

#[tokio::test]
#[ignore = "requires a fresh disposable PostgreSQL database; run before postgres_server_crash_recover"]
async fn postgres_server_crash_seed() {
    let database_url = env::var(TEST_DATABASE_URL).unwrap_or_else(|_| {
        panic!("set {TEST_DATABASE_URL} to a fresh local orchestrator_test_* database")
    });
    assert_isolated_loopback_database(&database_url);

    let (bootstrap, connection) = tokio_postgres::connect(&database_url, NoTls)
        .await
        .expect("connect to isolated disposable database");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let dedicated_role: bool = bootstrap
        .query_one(
            "SELECT rolname = 'orchestrator_test' AND NOT rolsuper FROM pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .expect("inspect dedicated test role")
        .get(0);
    assert!(
        dedicated_role,
        "test role must be dedicated and non-superuser"
    );
    let orchestrator_schema: i64 = bootstrap
        .query_one(
            "SELECT count(*) FROM pg_namespace WHERE nspname = 'orchestrator'",
            &[],
        )
        .await
        .expect("inspect test database schemas")
        .get(0);
    let public_objects: i64 = bootstrap
        .query_one("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','v','m','S','f','p')", &[])
        .await
        .expect("inspect public schema")
        .get(0);
    assert_eq!(
        (orchestrator_schema, public_objects),
        (0, 0),
        "refusing to mutate a database with an existing orchestrator schema or public objects"
    );
    bootstrap
        .batch_execute(include_str!("../migrations/0001_orchestrator.sql"))
        .await
        .expect("apply orchestrator migration to throwaway database");
    bootstrap
        .batch_execute(include_str!("../migrations/0002_execution_metadata.sql"))
        .await
        .expect("apply execution metadata migration to throwaway database");
    bootstrap
        .batch_execute(include_str!(
            "../migrations/0003_mock_runtime_fingerprint.sql"
        ))
        .await
        .expect("apply mock runtime fingerprint migration to throwaway database");
    bootstrap
        .batch_execute(include_str!("../migrations/0004_local_candidate_hints.sql"))
        .await
        .expect("apply local candidate hints migration to throwaway database");

    exercise_operation_expiry_after_lock_wait(&bootstrap, &database_url).await;
    exercise_local_candidate_completion(&bootstrap, &database_url).await;

    let (policy, facts) = crash_fixture_policy_and_facts();
    let mut task = new_task(9091, CRASH_FIXTURE_IDEMPOTENCY_KEY);
    task.task_id = CRASH_FIXTURE_TASK_ID;
    let mut store = TaskStore::connect(&database_url)
        .await
        .expect("connect disposable test store");
    assert_eq!(
        store
            .create(&task)
            .await
            .expect("create fixed crash fixture"),
        CRASH_FIXTURE_TASK_ID
    );
    let lease = store
        .claim(
            CRASH_FIXTURE_TASK_ID,
            CRASH_FIXTURE_WORKER,
            Duration::from_secs(3),
            &policy,
            &facts,
        )
        .await
        .expect("claim task before simulated PostgreSQL crash");
    assert_eq!(
        store
            .prepare_operation(
                &lease,
                CRASH_FIXTURE_OPERATION_KEY,
                CRASH_FIXTURE_OPERATION,
                &CRASH_FIXTURE_REQUEST_HASH,
            )
            .await
            .expect("commit operation intent before simulated crash"),
        OperationStatus::NewlyPrepared
    );
    let persisted = bootstrap
        .query_one(
            "SELECT t.status::text, o.result, l.fencing_token FROM orchestrator.tasks t JOIN orchestrator.task_operations o ON o.task_id=t.id JOIN orchestrator.execution_lease l ON l.task_id=t.id WHERE t.id=$1 AND o.operation_key=$2",
            &[&CRASH_FIXTURE_TASK_ID, &CRASH_FIXTURE_OPERATION_KEY],
        )
        .await
        .expect("inspect durable seed rows");
    assert_eq!(persisted.get::<_, String>(0), "planning");
    assert_eq!(
        persisted.get::<_, Option<serde_json::Value>>(1),
        None,
        "external operation remains unresolved"
    );
    assert_eq!(persisted.get::<_, i64>(2), lease.fencing_token);
    drop(store);
}

async fn exercise_operation_expiry_after_lock_wait(
    bootstrap: &tokio_postgres::Client,
    database_url: &str,
) {
    let (policy, facts) = crash_fixture_policy_and_facts();
    for (test_number, complete) in [(9094, false), (9095, true)] {
        let task = new_task(test_number, Uuid::new_v4());
        let task_id = task.task_id;
        let operation_key = Uuid::new_v4();
        let request_hash = [test_number as u8; 32];
        let result = serde_json::json!({"stage": "lease_expiry_lock_wait"});
        let mut store = TaskStore::connect(database_url)
            .await
            .expect("connect worker for lease expiry lock wait test");
        store.create(&task).await.expect("create lock wait task");
        let lease = store
            .claim(
                task_id,
                "operation-expiry-lock-worker",
                Duration::from_secs(10),
                &policy,
                &facts,
            )
            .await
            .expect("claim lock wait task");
        assert_eq!(
            store
                .prepare_operation(&lease, operation_key, "lock_wait", &request_hash)
                .await
                .expect("prepare operation before blocking lock"),
            OperationStatus::NewlyPrepared
        );
        store
            .renew(&lease, Duration::from_secs(5))
            .await
            .expect("shorten lease before blocked operation");

        bootstrap
            .batch_execute("BEGIN")
            .await
            .expect("start disposable operation row lock transaction");
        bootstrap
            .query_one(
                "SELECT operation_key FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
                &[&operation_key],
            )
            .await
            .expect("lock operation row before worker request");

        let worker_database_url = database_url.to_owned();
        let worker_lease = lease.clone();
        let worker = tokio::spawn(async move {
            let mut worker_store = TaskStore::connect(&worker_database_url)
                .await
                .expect("connect blocked operation worker");
            if complete {
                worker_store
                    .complete_operation(&worker_lease, operation_key, &result, 7)
                    .await
                    .map(|()| OperationStatus::Completed {
                        result,
                        fencing_token: worker_lease.fencing_token,
                    })
            } else {
                worker_store
                    .prepare_operation(&worker_lease, operation_key, "lock_wait", &request_hash)
                    .await
            }
        });
        wait_for_operation_row_lock_wait(bootstrap).await;

        // Keep the blocker transaction open while PostgreSQL's own clock moves
        // beyond the lease expiry observed by the operation worker.
        bootstrap
            .query_one("SELECT pg_sleep(6)", &[])
            .await
            .expect("wait past operation worker lease expiry");
        bootstrap
            .batch_execute("COMMIT")
            .await
            .expect("release operation row after lease expiry");

        let outcome = worker
            .await
            .expect("join blocked operation worker")
            .expect_err("operation must fail after its lease expires while waiting");
        assert!(matches!(outcome, StoreError::LeaseLost));
        let persisted = bootstrap
            .query_one(
                "SELECT o.result,t.model_usage FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
                &[&operation_key],
            )
            .await
            .expect("inspect operation after expired lock wait");
        assert_eq!(
            persisted.get::<_, Option<serde_json::Value>>(0),
            None,
            "expired operation must not persist a result"
        );
        assert_eq!(
            persisted.get::<_, i64>(1),
            0,
            "expired completion must roll back token usage"
        );

        let recovered_lease = store
            .recover(
                task_id,
                "operation-expiry-cleanup",
                Duration::from_secs(30),
                &MockRecoveryVerifier {
                    task_id,
                    owner: lease.owner.clone(),
                    fencing_token: lease.fencing_token,
                },
                &policy,
                &facts,
            )
            .await
            .expect("recover expired test lease after observing rollback");
        let paused = transition_task(
            &mut store,
            &recovered_lease,
            &policy,
            &facts,
            State::Paused,
            |record| record.checkpoint = Some(State::Planning),
        )
        .await;
        assert_eq!(paused.state, State::Paused);
        store
            .release(&recovered_lease)
            .await
            .expect("release recovered lock wait fixture");
    }
}

async fn wait_for_operation_row_lock_wait(bootstrap: &tokio_postgres::Client) {
    let blocker_pid: i32 = bootstrap
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("read blocker backend PID")
        .get(0);
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            bootstrap
                .query_one("SELECT pg_stat_clear_snapshot() IS NULL", &[])
                .await
                .expect("refresh PostgreSQL activity statistics");
            let waiting = bootstrap
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename=current_user AND pid <> pg_backend_pid() AND wait_event_type='Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
                    &[&blocker_pid],
                )
                .await
                .expect("observe blocked operation worker")
                .get::<_, bool>(0);
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("operation worker is blocked by the observed transaction");
}

#[tokio::test]
#[ignore = "requires the same disposable PostgreSQL volume after postgres_server_crash_seed and server restart"]
async fn postgres_server_crash_recover() {
    let database_url = env::var(TEST_DATABASE_URL).unwrap_or_else(|_| {
        panic!("set {TEST_DATABASE_URL} to the restarted local orchestrator_test_* database")
    });
    assert_isolated_loopback_database(&database_url);

    let (bootstrap, connection) = tokio_postgres::connect(&database_url, NoTls)
        .await
        .expect("connect to the same disposable database after restart");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let (policy, facts) = crash_fixture_policy_and_facts();
    let mut store = TaskStore::connect(&database_url)
        .await
        .expect("connect fresh worker after PostgreSQL restart");
    assert_local_candidate_hints_survived_restart(&bootstrap).await;
    let snapshot = store
        .get(CRASH_FIXTURE_TASK_ID)
        .await
        .expect("read task committed before PostgreSQL crash");
    assert_eq!(snapshot.state, State::Planning);
    let persisted = bootstrap
        .query_one(
            "SELECT o.operation, o.result, octet_length(o.request_hash) FROM orchestrator.task_operations o WHERE o.task_id=$1 AND o.operation_key=$2",
            &[&CRASH_FIXTURE_TASK_ID, &CRASH_FIXTURE_OPERATION_KEY],
        )
        .await
        .expect("read unresolved operation committed before PostgreSQL crash");
    assert_eq!(persisted.get::<_, String>(0), CRASH_FIXTURE_OPERATION);
    assert_eq!(
        persisted.get::<_, Option<serde_json::Value>>(1),
        None,
        "restarted server preserves ambiguity"
    );
    assert_eq!(persisted.get::<_, i32>(2), 32);

    let old_lease = bootstrap
        .query_one(
            "SELECT owner, fencing_token, expires_at <= clock_timestamp() FROM orchestrator.execution_lease WHERE singleton AND task_id=$1",
            &[&CRASH_FIXTURE_TASK_ID],
        )
        .await
        .expect("read expired lease committed before PostgreSQL crash");
    let old_owner: String = old_lease.get(0);
    let old_fencing_token: i64 = old_lease.get(1);
    assert_eq!(old_owner, CRASH_FIXTURE_WORKER);
    let mut expired = old_lease.get::<_, bool>(2);
    for _ in 0..40 {
        if expired {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        expired = bootstrap
            .query_one(
                "SELECT expires_at <= clock_timestamp() FROM orchestrator.execution_lease WHERE singleton AND task_id=$1",
                &[&CRASH_FIXTURE_TASK_ID],
            )
            .await
            .expect("wait for seeded lease expiry")
            .get(0);
    }
    assert!(expired, "seeded lease must expire before recovery");
    let verifier = MockRecoveryVerifier {
        task_id: CRASH_FIXTURE_TASK_ID,
        owner: old_owner,
        fencing_token: old_fencing_token,
    };
    let recovered = store
        .recover(
            CRASH_FIXTURE_TASK_ID,
            "postgres-crash-recovery-worker",
            Duration::from_secs(30),
            &verifier,
            &policy,
            &facts,
        )
        .await
        .expect("recover expired lease after independent test stop confirmation");
    assert!(recovered.fencing_token > old_fencing_token);
    assert!(
        matches!(
            store
                .renew(
                    &Lease {
                        task_id: CRASH_FIXTURE_TASK_ID,
                        owner: CRASH_FIXTURE_WORKER.to_owned(),
                        fencing_token: old_fencing_token,
                    },
                    Duration::from_secs(5),
                )
                .await,
            Err(StoreError::LeaseLost)
        ),
        "the pre-crash fencing generation must stay rejected"
    );
    assert_eq!(
        store
            .prepare_operation(
                &recovered,
                CRASH_FIXTURE_OPERATION_KEY,
                CRASH_FIXTURE_OPERATION,
                &CRASH_FIXTURE_REQUEST_HASH,
            )
            .await
            .expect("inspect the operation after PostgreSQL crash recovery"),
        OperationStatus::Ambiguous,
        "a prepared external operation must never be repeated after restart"
    );
}

async fn assert_local_candidate_hints_survived_restart(bootstrap: &tokio_postgres::Client) {
    // These rows only show durable metadata survived restart; they are not execution,
    // validation, authorization, or permission to replay an operation.
    let rows = bootstrap
        .query(
            "SELECT h.operation_key,h.task_id,h.attempt,h.fencing_token,h.request_hash,h.base_sha,h.parent_sha,h.candidate_sha,o.operation,o.fencing_token,o.request_hash,o.result,t.model_usage FROM orchestrator.local_candidate_hints h JOIN orchestrator.task_operations o USING (operation_key) JOIN orchestrator.tasks t ON t.id=h.task_id WHERE h.task_id=$1 ORDER BY h.attempt",
            &[&LOCAL_CANDIDATE_FIXTURE_TASK_ID],
        )
        .await
        .expect("read candidate hints committed before PostgreSQL restart");
    assert_eq!(rows.len(), 2, "both initial and repair hints must persist");

    let candidates = [
        (
            0_i32,
            "implementing",
            None,
            BASE_SHA,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            19_u64,
        ),
        (
            1_i32,
            "repairing",
            Some("cccccccccccccccccccccccccccccccccccccccc"),
            BASE_SHA,
            "dddddddddddddddddddddddddddddddddddddddd",
            7_u64,
        ),
    ];
    let mut expected_fence = None;
    for (row, (attempt, state, parent_sha, policy_base_sha, candidate_sha, model_tokens)) in
        rows.iter().zip(candidates)
    {
        let operation_key = test_implementation_operation_key(
            LOCAL_CANDIDATE_FIXTURE_TASK_ID,
            u32::try_from(attempt).expect("fixture attempt is nonnegative"),
            state,
        );
        assert_eq!(row.get::<_, Uuid>(0), operation_key);
        assert_eq!(row.get::<_, Uuid>(1), LOCAL_CANDIDATE_FIXTURE_TASK_ID);
        assert_eq!(row.get::<_, i32>(2), attempt);
        let fencing_token: i64 = row.get(3);
        assert!(fencing_token > 0);
        assert_eq!(row.get::<_, String>(8), "implement");
        assert_eq!(row.get::<_, i64>(9), fencing_token);
        if let Some(previous_fence) = expected_fence {
            assert_eq!(fencing_token, previous_fence);
        } else {
            expected_fence = Some(fencing_token);
        }

        let request_hash: Vec<u8> = row.get(4);
        assert_eq!(request_hash.len(), 32);
        assert_eq!(request_hash, row.get::<_, Vec<u8>>(10));
        assert_eq!(row.get::<_, String>(5), policy_base_sha);
        assert_eq!(
            row.get::<_, Option<String>>(6).as_deref(),
            Some(parent_sha.unwrap_or(policy_base_sha))
        );
        assert_eq!(row.get::<_, String>(7), candidate_sha);
        let result: serde_json::Value = row.get(11);
        assert_eq!(result["result_type"], "stage_result");
        assert_eq!(result["metadata"]["head_sha"], candidate_sha);
        assert_eq!(result["model_tokens"], model_tokens);
        assert_eq!(row.get::<_, i64>(12), 26, "usage includes both candidates");
    }
}

#[tokio::test]
#[ignore = "requires a fresh local orchestrator_test_* PostgreSQL database"]
async fn postgres_claim_idempotency_expiry_fencing_and_recovery() {
    let database_url = env::var(TEST_DATABASE_URL).unwrap_or_else(|_| {
        panic!("set {TEST_DATABASE_URL} to a fresh local orchestrator_test_* database")
    });
    assert_isolated_loopback_database(&database_url);

    let (bootstrap, connection) = tokio_postgres::connect(&database_url, NoTls)
        .await
        .expect("connect to isolated test database");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let dedicated_role: bool = bootstrap
        .query_one(
            "SELECT rolname = 'orchestrator_test' AND NOT rolsuper FROM pg_roles WHERE rolname = current_user",
            &[],
        )
        .await
        .expect("inspect dedicated test role")
        .get(0);
    assert!(
        dedicated_role,
        "test role must be dedicated and non-superuser"
    );
    let orchestrator_schema: i64 = bootstrap
        .query_one(
            "SELECT count(*) FROM pg_namespace WHERE nspname = 'orchestrator'",
            &[],
        )
        .await
        .expect("inspect test database schemas")
        .get(0);
    let public_objects: i64 = bootstrap
        .query_one("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','v','m','S','f','p')", &[])
        .await.expect("inspect public schema").get(0);
    assert_eq!(
        (orchestrator_schema, public_objects),
        (0, 0),
        "refusing to mutate a database with an existing orchestrator schema or public objects"
    );
    bootstrap
        .batch_execute(include_str!("../migrations/0001_orchestrator.sql"))
        .await
        .expect("apply orchestrator migration to throwaway database");
    bootstrap
        .batch_execute(include_str!("../migrations/0002_execution_metadata.sql"))
        .await
        .expect("apply execution metadata migration to throwaway database");
    bootstrap
        .batch_execute(include_str!(
            "../migrations/0003_mock_runtime_fingerprint.sql"
        ))
        .await
        .expect("apply mock runtime fingerprint migration to throwaway database");
    bootstrap
        .batch_execute(include_str!("../migrations/0004_local_candidate_hints.sql"))
        .await
        .expect("apply local candidate hints migration to throwaway database");

    let policy = TrustedPolicy {
        base_ref: "develop".to_owned(),
        base_sha: BASE_SHA.to_owned(),
        allowed_assignee: "worker-a".to_owned(),
        required_checks: vec!["ci".to_owned()],
        max_attempts: 4,
        max_runtime: Duration::from_secs(600),
        max_model_tokens: 100_000,
    };
    let facts = ObservedFacts {
        policy_base_ref: "develop".to_owned(),
        policy_base_sha: BASE_SHA.to_owned(),
        issue_open: true,
        base_sha: BASE_SHA.to_owned(),
        ..ObservedFacts::default()
    };
    let idem = Uuid::new_v4();
    let task_a = new_task(101, idem);
    let worker_label = format!("mipsorcu-test-{}", Uuid::new_v4().simple());
    let worker_url = format!("{database_url}?application_name={worker_label}");
    let mut left = TaskStore::connect(&worker_url)
        .await
        .expect("connect first worker");
    let mut right = TaskStore::connect(&worker_url)
        .await
        .expect("connect competing worker");

    let mut fractional_timeout = new_task(107, Uuid::new_v4());
    fractional_timeout.execution_timeout = Duration::from_millis(1_500);
    assert!(matches!(
        left.create(&fractional_timeout).await,
        Err(StoreError::InvalidInput)
    ));
    assert_eq!(
        left.create(&task_a).await.expect("create task"),
        task_a.task_id
    );
    assert_eq!(
        right
            .create(&task_a)
            .await
            .expect("idempotent create replay"),
        task_a.task_id
    );
    let task_a_fingerprint = "a".repeat(64);
    left.bind_mock_runtime_config(task_a.task_id, &task_a_fingerprint)
        .await
        .expect("bind mock runtime fingerprint while queued");
    right
        .bind_mock_runtime_config(task_a.task_id, &task_a_fingerprint)
        .await
        .expect("accept matching fingerprint replay");
    assert_eq!(
        left.get(task_a.task_id)
            .await
            .expect("read persisted mock runtime fingerprint")
            .mock_runtime_fingerprint
            .as_deref(),
        Some(task_a_fingerprint.as_str())
    );
    assert!(matches!(
        left.bind_mock_runtime_config(task_a.task_id, "invalid")
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert!(matches!(
        right
            .bind_mock_runtime_config(task_a.task_id, &"b".repeat(64))
            .await,
        Err(StoreError::OperationConflict)
    ));
    let mut changed_timeout_replay = task_a.clone();
    changed_timeout_replay.execution_timeout = Duration::from_secs(601);
    assert!(matches!(
        right.create(&changed_timeout_replay).await,
        Err(StoreError::OperationConflict)
    ));
    let mut conflicting_replay = task_a.clone();
    conflicting_replay.task_id = Uuid::new_v4();
    conflicting_replay.issue_number = 103;
    assert!(matches!(
        right.create(&conflicting_replay).await,
        Err(StoreError::OperationConflict)
    ));
    let task_b = new_task(102, Uuid::new_v4());
    left.create(&task_b).await.expect("create competing task");
    let task_b_fingerprint = "c".repeat(64);
    left.bind_mock_runtime_config(task_b.task_id, &task_b_fingerprint)
        .await
        .expect("bind second task mock runtime before claim");
    let mut queued_timeout_task = new_task(106, Uuid::new_v4());
    queued_timeout_task.execution_timeout = Duration::from_secs(1);
    left.create(&queued_timeout_task)
        .await
        .expect("create task with short execution timeout");
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let queued_deadline_is_unset: bool = bootstrap
        .query_one(
            "SELECT execution_deadline IS NULL AND execution_started_at IS NULL FROM orchestrator.tasks WHERE id = $1",
            &[&queued_timeout_task.task_id],
        )
        .await
        .expect("inspect queued task execution clock")
        .get(0);
    assert!(queued_deadline_is_unset);
    assert_eq!(
        left.get(queued_timeout_task.task_id)
            .await
            .expect("read task before first claim")
            .elapsed,
        Duration::ZERO,
        "queued time must not count toward execution runtime"
    );
    let queued_timeout_lease = left
        .claim(
            queued_timeout_task.task_id,
            "worker-a",
            Duration::from_secs(5),
            &policy,
            &facts,
        )
        .await
        .expect("queue wait must not consume execution timeout");
    let queued_timeout_paused = transition_task(
        &mut left,
        &queued_timeout_lease,
        &policy,
        &facts,
        State::Paused,
        |task| task.checkpoint = Some(State::Planning),
    )
    .await;
    assert_eq!(queued_timeout_paused.state, State::Paused);
    left.release(&queued_timeout_lease)
        .await
        .expect("release queued timeout test task");

    let (left_result, right_result) = tokio::join!(
        left.claim(
            task_a.task_id,
            "worker-process-a",
            Duration::from_secs(1),
            &policy,
            &facts
        ),
        right.claim(
            task_a.task_id,
            "worker-process-b",
            Duration::from_secs(1),
            &policy,
            &facts
        ),
    );
    let lease = match (left_result, right_result) {
        (Ok(lease), Err(StoreError::LeaseOccupied))
        | (Err(StoreError::LeaseOccupied), Ok(lease)) => lease,
        outcomes => panic!("expected exactly one successful competing claim: {outcomes:?}"),
    };
    assert!(matches!(
        right
            .claim(
                task_b.task_id,
                "worker-process-b",
                Duration::from_secs(1),
                &policy,
                &facts
            )
            .await,
        Err(StoreError::LeaseOccupied)
    ));
    left.bind_mock_runtime_config(task_a.task_id, &task_a_fingerprint)
        .await
        .expect("accept matching fingerprint after task claim");
    assert_eq!(
        left.get(task_a.task_id)
            .await
            .expect("read initial repair count")
            .attempts,
        0,
        "claiming a task does not consume a repair"
    );
    let identity_row = bootstrap
        .query_one(
            "SELECT assigned_worker, issue_assignee FROM orchestrator.tasks WHERE id=$1",
            &[&task_a.task_id],
        )
        .await
        .expect("read separate execution and issue identities");
    let identities: (String, Option<String>) = (identity_row.get(0), identity_row.get(1));
    assert_eq!(identities, (lease.owner.clone(), None));
    assert_eq!(
        left.get(task_a.task_id)
            .await
            .expect("read preserved issue assignee")
            .assignee
            .as_deref(),
        None
    );
    let operation_key = Uuid::new_v4();
    let request_hash = [7u8; 32];
    assert_eq!(
        left.prepare_operation(&lease, operation_key, "create_pull_request", &request_hash)
            .await
            .expect("prepare external operation"),
        OperationStatus::NewlyPrepared,
    );
    assert_eq!(
        left.prepare_operation(&lease, operation_key, "create_pull_request", &request_hash)
            .await
            .expect("idempotent operation replay"),
        OperationStatus::Ambiguous,
    );
    assert!(matches!(
        left.prepare_operation(&lease, operation_key, "create_pull_request", &[8u8; 32])
            .await,
        Err(StoreError::OperationConflict)
    ));
    let usage_operation_key = Uuid::new_v4();
    let usage_result = serde_json::json!({"model_tokens": 17, "stage": "plan"});
    left.prepare_operation(&lease, usage_operation_key, "plan", &request_hash)
        .await
        .expect("prepare usage-accounted operation");
    left.complete_operation(&lease, usage_operation_key, &usage_result, 17)
        .await
        .expect("persist result and invocation usage atomically");
    assert_eq!(
        left.get(task_a.task_id)
            .await
            .expect("read usage")
            .model_tokens,
        17
    );

    // Results near the storage limit remain replayable. The SQL-side JSONB
    // text length check is authoritative because its formatting differs from serde_json.
    left.renew(&lease, Duration::from_secs(30))
        .await
        .expect("keep the lease live while testing large results");
    let boundary_key = Uuid::new_v4();
    let boundary_hash = [9u8; 32];
    left.prepare_operation(&lease, boundary_key, "boundary", &boundary_hash)
        .await
        .expect("prepare result below storage limit");
    let boundary_result = serde_json::json!({
        "padding": "x".repeat(MAX_OPERATION_RESULT_BYTES - 32)
    });
    left.complete_operation(&lease, boundary_key, &boundary_result, 1)
        .await
        .expect("persist result below storage limit");
    assert_eq!(
        left.prepare_operation(&lease, boundary_key, "boundary", &boundary_hash)
            .await
            .expect("replay result below storage limit"),
        OperationStatus::Completed {
            result: boundary_result,
            fencing_token: lease.fencing_token,
        },
    );

    let oversized_input_key = Uuid::new_v4();
    let oversized_input_hash = [10u8; 32];
    left.prepare_operation(
        &lease,
        oversized_input_key,
        "oversized_input",
        &oversized_input_hash,
    )
    .await
    .expect("prepare operation for oversized input check");
    let oversized_input = serde_json::json!({
        "padding": "x".repeat(MAX_OPERATION_RESULT_BYTES + 128)
    });
    assert!(matches!(
        left.complete_operation(&lease, oversized_input_key, &oversized_input, 23)
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert_eq!(
        left.get(task_a.task_id)
            .await
            .expect("read usage after rejecting oversized result")
            .model_tokens,
        18,
        "rejected results must not add model usage"
    );
    assert_eq!(
        left.prepare_operation(
            &lease,
            oversized_input_key,
            "oversized_input",
            &oversized_input_hash,
        )
        .await
        .expect("inspect operation after rejecting oversized result"),
        OperationStatus::Ambiguous,
        "rejected result leaves the operation uncompleted"
    );

    let oversized_stored_key = Uuid::new_v4();
    let oversized_stored_hash = [11u8; 32];
    let oversized_stored_fingerprint: String = bootstrap
        .query_one(
            "INSERT INTO orchestrator.task_operations(operation_key,task_id,fencing_token,operation,request_hash,result) VALUES($1,$2,$3,$4,$5,jsonb_build_object('padding', repeat('x',$6))) RETURNING md5(result::text)",
            &[&oversized_stored_key, &task_a.task_id, &lease.fencing_token, &"legacy_oversized", &&oversized_stored_hash[..], &i32::try_from(MAX_OPERATION_RESULT_BYTES + 128).expect("test result size fits PostgreSQL integer")],
        )
        .await
        .expect("seed oversized legacy result in isolated test database")
        .get(0);
    assert!(matches!(
        left.prepare_operation(
            &lease,
            oversized_stored_key,
            "legacy_oversized",
            &oversized_stored_hash,
        )
        .await,
        Err(StoreError::InvalidRecord)
    ));
    let stored_size_row = bootstrap
        .query_one(
            "SELECT octet_length(o.result::text), t.model_usage, md5(o.result::text) FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
            &[&oversized_stored_key],
        )
        .await
        .expect("inspect oversized legacy result without returning its JSON");
    assert!(stored_size_row.get::<_, i32>(0) as usize > MAX_OPERATION_RESULT_BYTES);
    assert_eq!(stored_size_row.get::<_, i64>(1), 18);
    assert_eq!(
        stored_size_row.get::<_, String>(2),
        oversized_stored_fingerprint,
        "rejecting a large legacy result must preserve its stored row"
    );
    assert_eq!(
        left.prepare_operation(&lease, usage_operation_key, "plan", &request_hash)
            .await
            .expect("read completed operation replay"),
        OperationStatus::Completed {
            result: usage_result.clone(),
            fencing_token: lease.fencing_token,
        },
    );
    assert!(matches!(
        left.prepare_operation(&lease, usage_operation_key, "plan", &[8u8; 32])
            .await,
        Err(StoreError::OperationConflict)
    ));
    assert!(matches!(
        left.complete_operation(&lease, usage_operation_key, &usage_result, 17)
            .await,
        Err(StoreError::OperationConflict)
    ));
    assert_eq!(
        left.get(task_a.task_id)
            .await
            .expect("usage remains exact once")
            .model_tokens,
        18
    );

    let concurrent_key = Uuid::new_v4();
    let concurrent_hash = [12u8; 32];
    let concurrent_result = serde_json::json!({"stage": "concurrent_plan"});
    left.prepare_operation(&lease, concurrent_key, "concurrent_plan", &concurrent_hash)
        .await
        .expect("prepare operation before concurrent completion");
    let completion_barrier = tokio::sync::Barrier::new(3);
    let left_complete = async {
        completion_barrier.wait().await;
        left.complete_operation(&lease, concurrent_key, &concurrent_result, 13)
            .await
    };
    let right_complete = async {
        completion_barrier.wait().await;
        right
            .complete_operation(&lease, concurrent_key, &concurrent_result, 13)
            .await
    };
    let (left_result, right_result, _) =
        tokio::join!(left_complete, right_complete, completion_barrier.wait());
    assert!(matches!(
        (left_result, right_result),
        (Ok(()), Err(StoreError::OperationConflict)) | (Err(StoreError::OperationConflict), Ok(()))
    ));
    assert_eq!(
        left.get(task_a.task_id)
            .await
            .expect("read usage after competing completions")
            .model_tokens,
        31,
        "concurrent completion commits invocation usage exactly once"
    );
    assert_eq!(
        left.prepare_operation(&lease, concurrent_key, "concurrent_plan", &concurrent_hash)
            .await
            .expect("read result after competing completions"),
        OperationStatus::Completed {
            result: concurrent_result,
            fencing_token: lease.fencing_token,
        }
    );

    left.renew(&lease, Duration::from_secs(1))
        .await
        .expect("restore the short lease for the expiry test");
    let bystander = TaskStore::connect(&database_url)
        .await
        .expect("connect an unrelated observer");
    let terminated = bootstrap
        .query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND usename = current_user AND application_name = $1 AND pid <> pg_backend_pid()",
            &[&worker_label],
        )
        .await
        .expect("disconnect workers from the isolated test database");
    assert_eq!(
        terminated.len(),
        2,
        "both worker connections must be tested"
    );
    assert!(terminated.iter().all(|row| row.get::<_, bool>(0)));
    assert!(matches!(
        left.get(task_a.task_id).await,
        Err(StoreError::Database(_))
    ));
    assert!(matches!(
        right.get(task_a.task_id).await,
        Err(StoreError::Database(_))
    ));
    assert_eq!(
        bystander
            .get(task_a.task_id)
            .await
            .expect("unrelated connection remains active")
            .state,
        State::Planning
    );
    drop(bystander);

    drop(left);
    drop(right);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let mut restarted = TaskStore::connect(&database_url)
        .await
        .expect("connect restarted worker");
    assert!(matches!(
        restarted
            .claim(
                task_b.task_id,
                "worker-b",
                Duration::from_secs(5),
                &policy,
                &facts
            )
            .await,
        Err(StoreError::LeaseOccupied)
    ));
    assert!(matches!(
        restarted.renew(&lease, Duration::from_secs(5)).await,
        Err(StoreError::LeaseLost)
    ));
    let snapshot = restarted
        .get(task_a.task_id)
        .await
        .expect("read persisted task after restart");
    assert_eq!(snapshot.state, State::Planning);
    assert!(
        matches!(
            restarted
                .save(&lease, State::Planning, &snapshot, &policy, &facts)
                .await,
            Err(StoreError::LeaseLost)
        ),
        "an expired fencing token must not update persisted task state"
    );

    let verifier = MockRecoveryVerifier {
        task_id: task_a.task_id,
        owner: lease.owner.clone(),
        fencing_token: lease.fencing_token,
    };
    assert!(
        matches!(
            restarted
                .release_expired_blocked_lease(&lease, &verifier)
                .await,
            Err(StoreError::InvalidRecord)
        ),
        "an expired non-BLOCKED task must remain on the normal recovery path"
    );
    let recovered = restarted
        .recover(
            task_a.task_id,
            "worker-b",
            Duration::from_secs(5),
            &verifier,
            &policy,
            &facts,
        )
        .await
        .expect("recover expired execution after supervisor confirmation");
    assert!(recovered.fencing_token > lease.fencing_token);
    assert_eq!(
        restarted
            .prepare_operation(&recovered, usage_operation_key, "plan", &request_hash)
            .await
            .expect("replay completed operation under a new lease"),
        OperationStatus::Completed {
            result: usage_result.clone(),
            fencing_token: lease.fencing_token,
        },
        "completed operation replay must retain the original fence"
    );
    let recovery_evidence: serde_json::Value = bootstrap
        .query_one(
            "SELECT evidence FROM orchestrator.recovery_confirmations WHERE task_id = $1 AND expired_fencing_token = $2 AND confirmed_by = $3",
            &[&task_a.task_id, &lease.fencing_token, &lease.owner],
        )
        .await
        .expect("read sanitized recovery evidence")
        .get(0);
    assert_eq!(
        recovery_evidence,
        serde_json::json!({"supervisor_verified_worker_tree_stopped": true}),
        "verifier details are discarded before writing the recovery row"
    );
    assert!(matches!(
        restarted.renew(&lease, Duration::from_secs(5)).await,
        Err(StoreError::LeaseLost)
    ));
    let recovered_snapshot = restarted
        .get(task_a.task_id)
        .await
        .expect("read task with new fencing generation");
    assert!(
        matches!(
            restarted
                .save(
                    &lease,
                    State::Planning,
                    &recovered_snapshot,
                    &policy,
                    &facts
                )
                .await,
            Err(StoreError::LeaseLost)
        ),
        "the previous fencing generation must stay unable to update after recovery"
    );
    assert_eq!(
        restarted
            .prepare_operation(
                &recovered,
                operation_key,
                "create_pull_request",
                &request_hash
            )
            .await
            .expect("inspect operation after crash recovery"),
        OperationStatus::Ambiguous,
        "a prepared external effect must be reconciled, never repeated after a crash",
    );

    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET execution_deadline = clock_timestamp() - interval '1 second' WHERE id = $1",
            &[&task_a.task_id],
        )
        .await
        .expect("expire the active task deadline");
    assert!(matches!(
        restarted.renew(&recovered, Duration::from_secs(5)).await,
        Err(StoreError::LeaseLost)
    ));
    assert!(matches!(
        restarted
            .prepare_operation(
                &recovered,
                Uuid::new_v4(),
                "must_not_run_after_deadline",
                &request_hash,
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));

    let failed = transition_task(
        &mut restarted,
        &recovered,
        &policy,
        &facts,
        State::Failed,
        |_| {},
    )
    .await;
    assert_eq!(failed.state, State::Failed);
    restarted
        .release(&recovered)
        .await
        .expect("release stopped failed task");

    let task_c = new_task(103, Uuid::new_v4());
    restarted
        .create(&task_c)
        .await
        .expect("create blocked lease test task");
    let blocked_lease = restarted
        .claim(
            task_c.task_id,
            "blocked-worker",
            Duration::from_secs(1),
            &policy,
            &facts,
        )
        .await
        .expect("claim task for blocked lease test");
    let unresolved_key = Uuid::new_v4();
    let unresolved_hash = [7_u8; 32];
    assert_eq!(
        restarted
            .prepare_operation(
                &blocked_lease,
                unresolved_key,
                "external_write",
                &unresolved_hash
            )
            .await
            .expect("prepare ambiguous operation before stop"),
        OperationStatus::NewlyPrepared
    );
    let blocked = transition_task(
        &mut restarted,
        &blocked_lease,
        &policy,
        &facts,
        State::Blocked,
        |_| {},
    )
    .await;
    assert_eq!(blocked.checkpoint, Some(State::Planning));
    let live_verifier = MockRecoveryVerifier {
        task_id: task_c.task_id,
        owner: blocked_lease.owner.clone(),
        fencing_token: blocked_lease.fencing_token,
    };
    assert!(
        matches!(
            restarted
                .release_expired_blocked_lease(&blocked_lease, &live_verifier)
                .await,
            Err(StoreError::LeaseLost)
        ),
        "a live lease cannot be released even with a stop proof"
    );
    tokio::time::sleep(Duration::from_millis(1_200)).await;

    let mut wrong_owner_lease = blocked_lease.clone();
    wrong_owner_lease.owner.push_str("-stale");
    assert!(
        matches!(
            restarted
                .release_expired_blocked_lease(&wrong_owner_lease, &live_verifier)
                .await,
            Err(StoreError::LeaseLost)
        ),
        "the caller must present the exact prior owner"
    );
    let mut wrong_fence_lease = blocked_lease.clone();
    wrong_fence_lease.fencing_token += 1;
    assert!(
        matches!(
            restarted
                .release_expired_blocked_lease(&wrong_fence_lease, &live_verifier)
                .await,
            Err(StoreError::LeaseLost)
        ),
        "the caller must present the exact prior fencing generation"
    );

    let rejecting_verifier = MockRecoveryVerifier {
        task_id: task_c.task_id,
        owner: blocked_lease.owner.clone(),
        fencing_token: blocked_lease.fencing_token + 1,
    };
    assert!(matches!(
        restarted
            .release_expired_blocked_lease(&blocked_lease, &rejecting_verifier)
            .await,
        Err(StoreError::RecoveryRejected)
    ));
    let rejected_confirmation_count: i64 = bootstrap
        .query_one(
            "SELECT count(*) FROM orchestrator.recovery_confirmations WHERE task_id=$1 AND expired_fencing_token=$2",
            &[&task_c.task_id, &blocked_lease.fencing_token],
        )
        .await
        .expect("inspect rejected recovery attempt")
        .get(0);
    assert_eq!(
        rejected_confirmation_count, 0,
        "failed verification must not write confirmation evidence"
    );
    assert!(matches!(
        restarted
            .claim(
                task_b.task_id,
                "must-remain-blocked",
                Duration::from_secs(5),
                &policy,
                &facts
            )
            .await,
        Err(StoreError::LeaseOccupied)
    ));

    let stopped_verifier = MockRecoveryVerifier {
        task_id: task_c.task_id,
        owner: blocked_lease.owner.clone(),
        fencing_token: blocked_lease.fencing_token,
    };
    restarted
        .release_expired_blocked_lease(&blocked_lease, &stopped_verifier)
        .await
        .expect("release only the expired lease after independent stop proof");
    let blocked_after_release = restarted
        .get(task_c.task_id)
        .await
        .expect("read unchanged blocked task");
    assert_eq!(blocked_after_release.state, State::Blocked);
    assert_eq!(blocked_after_release.checkpoint, Some(State::Planning));
    let sanitized_confirmation: serde_json::Value = bootstrap
        .query_one(
            "SELECT evidence FROM orchestrator.recovery_confirmations WHERE task_id=$1 AND expired_fencing_token=$2 AND confirmed_by=$3",
            &[&task_c.task_id, &blocked_lease.fencing_token, &blocked_lease.owner],
        )
        .await
        .expect("inspect successful stop confirmation")
        .get(0);
    assert_eq!(
        sanitized_confirmation,
        serde_json::json!({"supervisor_verified_worker_tree_stopped": true}),
        "only the fixed stop-proof marker is persisted"
    );
    let operation_after_release = bootstrap
        .query_one(
            "SELECT result FROM orchestrator.task_operations WHERE operation_key=$1 AND task_id=$2",
            &[&unresolved_key, &task_c.task_id],
        )
        .await
        .expect("inspect unresolved operation after lease release");
    let operation_result: Option<serde_json::Value> = operation_after_release.get(0);
    assert_eq!(
        operation_result, None,
        "release must not resolve or replay an ambiguous operation"
    );
    let resumed_blocked_lease = restarted
        .claim_resume(
            task_c.task_id,
            "recovery-worker",
            Duration::from_secs(1),
            &policy,
            &facts,
        )
        .await
        .expect("resume the blocked task only through the normal evidence-checked path");
    assert_eq!(
        restarted
            .prepare_operation(
                &resumed_blocked_lease,
                unresolved_key,
                "external_write",
                &unresolved_hash,
            )
            .await
            .expect("inspect unresolved operation after resume"),
        OperationStatus::Ambiguous,
        "resuming the checkpoint must not replay an operation with an unknown outcome"
    );
    let reblocked = transition_task(
        &mut restarted,
        &resumed_blocked_lease,
        &policy,
        &facts,
        State::Blocked,
        |_| {},
    )
    .await;
    assert_eq!(reblocked.checkpoint, Some(State::Planning));
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let resumed_stopped_verifier = MockRecoveryVerifier {
        task_id: task_c.task_id,
        owner: resumed_blocked_lease.owner.clone(),
        fencing_token: resumed_blocked_lease.fencing_token,
    };
    restarted
        .release_expired_blocked_lease(&resumed_blocked_lease, &resumed_stopped_verifier)
        .await
        .expect("release the second expired BLOCKED lease after stop proof");
    let still_blocked = restarted
        .get(task_c.task_id)
        .await
        .expect("read BLOCKED task after the second lease release");
    assert_eq!(still_blocked.state, State::Blocked);
    assert_eq!(still_blocked.checkpoint, Some(State::Planning));
    // Simulate suspension beyond the runtime budget, without a wall-clock sleep.
    assert_eq!(
        bootstrap
            .execute(
                "UPDATE orchestrator.tasks SET execution_started_at = statement_timestamp() - interval '601 seconds', execution_deadline = statement_timestamp() - interval '1 second' WHERE id = $1",
                &[&task_c.task_id],
            )
            .await
            .expect("advance the blocked test task beyond its runtime budget"),
        1
    );
    assert!(matches!(
        restarted
            .claim_resume(
                task_c.task_id,
                "recovery-worker",
                Duration::from_secs(1),
                &policy,
                &facts,
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    assert_eq!(
        restarted
            .get(task_c.task_id)
            .await
            .expect("read blocked task after over-budget resume")
            .state,
        State::Blocked
    );
    let task_b_lease = restarted
        .claim(
            task_b.task_id,
            "worker-process-b",
            Duration::from_secs(10),
            &policy,
            &facts,
        )
        .await
        .expect("claim task after blocked lease release");
    assert!(
        task_b_lease.fencing_token > blocked_lease.fencing_token,
        "the next claim must advance beyond the released fencing generation"
    );
    assert!(matches!(
        restarted
            .bind_mock_runtime_config(task_b.task_id, &"d".repeat(64))
            .await,
        Err(StoreError::OperationConflict)
    ));
    let resume_operation = Uuid::new_v4();
    let mut mock_github = MockGitHubAdapter::new(
        MockGitHubPolicy::new(vec!["develop".into()], vec!["ci".into()])
            .expect("valid mock GitHub policy"),
    );
    mock_github
        .execute(
            "session-51-branch",
            MockGitHubRequest::CreateBranch {
                branch: "task-51".into(),
                base_sha: BASE_SHA.into(),
            },
        )
        .expect("create deterministic mock branch");
    let persisted_journal =
        serde_json::to_value(mock_github.journal()).expect("serialize deterministic mock journal");
    let resume_facts = ObservedFacts {
        approved_assignee: "worker-a".into(),
        ..facts.clone()
    };
    let implementing = transition_task(
        &mut restarted,
        &task_b_lease,
        &policy,
        &resume_facts,
        State::Implementing,
        |task| {
            task.assignee = Some("worker-a".into());
            task.implementer = Some("codex".into());
            task.reviewer = Some("claude".into());
            task.session_id = Some("session-51".into());
            task.mock_github_journal = Some(persisted_journal.clone());
        },
    )
    .await;
    assert_eq!(implementing.state, State::Implementing);
    restarted
        .prepare_operation(
            &task_b_lease,
            resume_operation,
            "open_pull_request",
            &request_hash,
        )
        .await
        .expect("persist operation before pause");
    let paused = transition_task(
        &mut restarted,
        &task_b_lease,
        &policy,
        &resume_facts,
        State::Paused,
        |task| task.checkpoint = Some(State::Implementing),
    )
    .await;
    assert_eq!(paused.checkpoint, Some(State::Implementing));
    restarted
        .release(&task_b_lease)
        .await
        .expect("release paused task");
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET validation_result=$2 WHERE id=$1",
            &[
                &task_b.task_id,
                &serde_json::json!({
                    "passed": false,
                    "ci_observation": {
                        "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "pull_request": 99,
                        "status": "passed"
                    }
                }),
            ],
        )
        .await
        .expect("seed a historical CI snapshot in the isolated database");
    let resumed_lease = restarted
        .claim_resume(
            task_b.task_id,
            "worker-b",
            Duration::from_secs(10),
            &policy,
            &resume_facts,
        )
        .await
        .expect("resume same persisted task after fresh checks");
    let resumed = restarted
        .get(task_b.task_id)
        .await
        .expect("load resumed task");
    assert_eq!(resumed.state, State::Implementing);
    assert_eq!(
        resumed.attempts, paused.attempts,
        "resume does not consume another attempt"
    );
    assert_eq!(resumed.checkpoint, None);
    assert_eq!(resumed.implementer.as_deref(), Some("codex"));
    assert_eq!(resumed.reviewer.as_deref(), Some("claude"));
    assert_eq!(resumed.session_id.as_deref(), Some("session-51"));
    assert_eq!(resumed.mock_github_journal, Some(persisted_journal));
    assert_eq!(
        restarted
            .get_ci_observation(task_b.task_id)
            .await
            .expect("read CI snapshot after resume with no CI evidence"),
        Some(domain::CiObservation {
            head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            pull_request: 99,
            status: domain::CiStatus::Passed,
        }),
        "resume preserves historical CI metadata when fresh facts contain no CI observation"
    );
    assert_eq!(
        resumed.mock_runtime_fingerprint.as_deref(),
        Some(task_b_fingerprint.as_str())
    );
    assert!(matches!(
        restarted.renew(&task_b_lease, Duration::from_secs(2)).await,
        Err(StoreError::LeaseLost)
    ));
    assert_eq!(
        restarted
            .prepare_operation(
                &resumed_lease,
                resume_operation,
                "open_pull_request",
                &request_hash
            )
            .await
            .expect("inspect interrupted operation after resume"),
        OperationStatus::Ambiguous,
    );

    let handoff_facts =
        advance_to_merging(&mut restarted, &resumed_lease, &policy, facts.clone(), 51).await;
    assert_eq!(
        restarted
            .get_ci_observation(task_b.task_id)
            .await
            .expect("read CI snapshot persisted by TaskStore::save"),
        Some(domain::CiObservation {
            head_sha: "abcdefabcdefabcdefabcdefabcdefabcdefabcd".into(),
            pull_request: 51,
            status: domain::CiStatus::Passed,
        })
    );
    let task_identities = bootstrap
        .query_one(
            "SELECT assigned_worker, issue_assignee FROM orchestrator.tasks WHERE id=$1",
            &[&task_b.task_id],
        )
        .await
        .expect("read current worker and issue assignee after resume");
    let task_identities: (String, Option<String>) =
        (task_identities.get(0), task_identities.get(1));
    assert_eq!(
        task_identities,
        ("worker-b".into(), Some("worker-a".into()))
    );
    let merging = restarted
        .get(task_b.task_id)
        .await
        .expect("load human handoff");
    assert_eq!(merging.state, State::Merging);
    restarted
        .release(&resumed_lease)
        .await
        .expect("release merge handoff");
    let before_handoff_claim = handoff_persistence_snapshot(&bootstrap, task_b.task_id).await;
    assert_eq!(
        before_handoff_claim.task["validation_result"]["passed"],
        serde_json::Value::Bool(true),
        "handoff fixture must include persisted validation to prove it remains unchanged"
    );
    assert!(
        before_handoff_claim
            .operation_intents
            .as_array()
            .is_some_and(|intents| !intents.is_empty()),
        "the handoff fixture must already contain operation intent to prove it is preserved"
    );
    let mut remote_handoff_facts = handoff_facts.clone();
    remote_handoff_facts.validated_head_sha = None;
    let lease_before_main_rejection = execution_lease_snapshot(&bootstrap).await;
    let mut main_policy = policy.clone();
    main_policy.base_ref = "main".to_owned();
    let mut main_facts = remote_handoff_facts.clone();
    main_facts.policy_base_ref = "main".to_owned();
    main_facts.pr_base_ref = Some("main".to_owned());
    assert!(matches!(
        restarted
            .claim_handoff(
                task_b.task_id,
                "worker-c",
                Duration::from_secs(5),
                &main_policy,
                &main_facts,
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    assert_eq!(
        execution_lease_snapshot(&bootstrap).await,
        lease_before_main_rejection,
        "a main-branch handoff must not alter the lease"
    );
    assert_eq!(
        handoff_persistence_snapshot(&bootstrap, task_b.task_id).await,
        before_handoff_claim,
        "a main-branch handoff must not alter task or operation records"
    );
    let pending_lease = restarted
        .claim_handoff(
            task_b.task_id,
            "worker-c",
            Duration::from_secs(5),
            &policy,
            &remote_handoff_facts,
        )
        .await
        .expect("claim the unmerged handoff only for verification");
    assert_handoff_claim_only_changed_lease(
        &bootstrap,
        task_b.task_id,
        &pending_lease,
        &before_handoff_claim,
    )
    .await;
    let occupied_lease = execution_lease_snapshot(&bootstrap).await;
    assert!(
        matches!(
            restarted
                .claim_handoff(
                    task_b.task_id,
                    "worker-d",
                    Duration::from_secs(5),
                    &policy,
                    &remote_handoff_facts
                )
                .await,
            Err(StoreError::LeaseOccupied)
        ),
        "a concurrent handoff verifier must be blocked by the active lease"
    );
    assert_eq!(execution_lease_snapshot(&bootstrap).await, occupied_lease);
    assert_eq!(
        handoff_persistence_snapshot(&bootstrap, task_b.task_id).await,
        before_handoff_claim,
        "a blocked handoff claim must not mutate task state or operation intent"
    );
    assert_eq!(
        restarted
            .get(task_b.task_id)
            .await
            .expect("handoff remains durable")
            .state,
        State::Merging
    );
    let mut premature = merging.clone();
    assert!(domain::transition(&mut premature, State::Completed, &policy, &handoff_facts).is_err());
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' WHERE singleton AND task_id=$1 AND fencing_token=$2",
            &[&task_b.task_id, &pending_lease.fencing_token],
        )
        .await
        .expect("expire the disposable unmerged handoff lease");
    let before_unmerged_recovery = handoff_persistence_snapshot(&bootstrap, task_b.task_id).await;
    let verifier = MockRecoveryVerifier {
        task_id: task_b.task_id,
        owner: pending_lease.owner.clone(),
        fencing_token: pending_lease.fencing_token,
    };
    let recovered_unmerged = restarted
        .recover_for_local_validation(
            task_b.task_id,
            "worker-unmerged-recovery",
            Duration::from_secs(5),
            &verifier,
            &policy,
            &remote_handoff_facts,
        )
        .await
        .expect("reacquire unmerged handoff for local verification");
    assert!(recovered_unmerged.fencing_token > pending_lease.fencing_token);
    assert_handoff_claim_only_changed_lease(
        &bootstrap,
        task_b.task_id,
        &recovered_unmerged,
        &before_unmerged_recovery,
    )
    .await;
    restarted
        .release(&recovered_unmerged)
        .await
        .expect("release the unmerged handoff");
    let merged_facts = merged_closed_issue_facts(handoff_facts);
    let mut merged_remote_facts = merged_facts.clone();
    merged_remote_facts.validated_head_sha = None;
    assert!(
        merged_remote_facts.validated_head_sha.is_none(),
        "the remote-only handoff claim must not contain local validation proof"
    );
    let before_invalid_handoff_claims =
        handoff_persistence_snapshot(&bootstrap, task_b.task_id).await;
    let lease_before_invalid_claims = execution_lease_snapshot(&bootstrap).await;
    let mut no_fresh_ci = merged_remote_facts.clone();
    no_fresh_ci.ci = None;
    assert!(
        matches!(
            restarted
                .claim_handoff(
                    task_b.task_id,
                    "worker-c",
                    Duration::from_secs(5),
                    &policy,
                    &no_fresh_ci
                )
                .await,
            Err(StoreError::InvalidRecord)
        ),
        "a persisted passed snapshot cannot substitute for fresh CI evidence"
    );
    let mut stale_head = merged_remote_facts.clone();
    stale_head.pr_head_sha = Some("1111111111111111111111111111111111111111".into());
    assert!(
        matches!(
            restarted
                .claim_handoff(
                    task_b.task_id,
                    "worker-c",
                    Duration::from_secs(5),
                    &policy,
                    &stale_head
                )
                .await,
            Err(StoreError::InvalidRecord)
        ),
        "a different PR head must not acquire a handoff lease"
    );
    let mut missing_ancestry = merged_remote_facts.clone();
    missing_ancestry.base_contains_merge_commit = false;
    assert!(
        matches!(
            restarted
                .claim_handoff(
                    task_b.task_id,
                    "worker-c",
                    Duration::from_secs(5),
                    &policy,
                    &missing_ancestry
                )
                .await,
            Err(StoreError::InvalidRecord)
        ),
        "a merged flag without proof that the current base contains its merge commit is insufficient"
    );
    assert_eq!(
        handoff_persistence_snapshot(&bootstrap, task_b.task_id).await,
        before_invalid_handoff_claims,
        "rejected remote evidence must not mutate the task or operation intent"
    );
    assert_eq!(
        execution_lease_snapshot(&bootstrap).await,
        lease_before_invalid_claims,
        "rejected evidence must not alter the lease or its fencing token"
    );
    let before_proof_claim = handoff_persistence_snapshot(&bootstrap, task_b.task_id).await;
    let completion_lease = restarted
        .claim_handoff(
            task_b.task_id,
            "worker-c",
            Duration::from_secs(5),
            &policy,
            &merged_remote_facts,
        )
        .await
        .expect("claim for local verification after fresh merge and ancestry evidence");
    assert_handoff_claim_only_changed_lease(
        &bootstrap,
        task_b.task_id,
        &completion_lease,
        &before_proof_claim,
    )
    .await;
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' WHERE singleton AND task_id=$1 AND fencing_token=$2",
            &[&task_b.task_id, &completion_lease.fencing_token],
        )
        .await
        .expect("expire the disposable merged handoff lease");
    let before_handoff_recovery = handoff_persistence_snapshot(&bootstrap, task_b.task_id).await;
    let recovery_verifier = MockRecoveryVerifier {
        task_id: task_b.task_id,
        owner: completion_lease.owner.clone(),
        fencing_token: completion_lease.fencing_token,
    };
    let recovered_handoff = restarted
        .recover_for_local_validation(
            task_b.task_id,
            "worker-recovered-handoff",
            Duration::from_secs(5),
            &recovery_verifier,
            &policy,
            &merged_remote_facts,
        )
        .await
        .expect("reacquire merged handoff after mock stop confirmation");
    assert!(recovered_handoff.fencing_token > completion_lease.fencing_token);
    assert_handoff_claim_only_changed_lease(
        &bootstrap,
        task_b.task_id,
        &recovered_handoff,
        &before_handoff_recovery,
    )
    .await;
    let completion_lease = recovered_handoff;
    let handoff = restarted
        .get(task_b.task_id)
        .await
        .expect("read claimed handoff");
    assert_eq!(handoff.state, State::Merging);
    let mut completed_handoff = handoff.clone();
    domain::transition(
        &mut completed_handoff,
        State::Completed,
        &policy,
        &merged_facts,
    )
    .expect("verify merge evidence before completion");
    restarted
        .save(
            &completion_lease,
            State::Merging,
            &completed_handoff,
            &policy,
            &merged_facts,
        )
        .await
        .expect("persist verified completion under the lease");
    let completed_handoff = restarted
        .get(task_b.task_id)
        .await
        .expect("read persisted completion");
    assert_eq!(completed_handoff.state, State::Completed);
    assert_eq!(
        completed_handoff.base_sha, BASE_SHA,
        "persist the original trusted base snapshot"
    );
    restarted
        .release(&completion_lease)
        .await
        .expect("release completed handoff");

    let review_task = new_task(108, Uuid::new_v4());
    restarted
        .create(&review_task)
        .await
        .expect("create review task");
    let review_lease = restarted
        .claim(
            review_task.task_id,
            "worker-review",
            Duration::from_secs(5),
            &policy,
            &facts,
        )
        .await
        .expect("claim review task");
    let review_facts =
        advance_to_reviewing(&mut restarted, &review_lease, &policy, facts.clone(), 53).await;
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' WHERE singleton AND task_id=$1 AND fencing_token=$2",
            &[&review_task.task_id, &review_lease.fencing_token],
        )
        .await
        .expect("expire disposable review lease");
    let legacy_verifier = MockRecoveryVerifier {
        task_id: review_task.task_id,
        owner: review_lease.owner.clone(),
        fencing_token: review_lease.fencing_token,
    };
    let legacy_review_lease = restarted
        .recover(
            review_task.task_id,
            "worker-mock-recovery",
            Duration::from_secs(5),
            &legacy_verifier,
            &policy,
            &review_facts,
        )
        .await
        .expect("existing mock review recovery still resumes");
    let persisted_worker: String = bootstrap
        .query_one(
            "SELECT assigned_worker FROM orchestrator.tasks WHERE id=$1",
            &[&review_task.task_id],
        )
        .await
        .expect("read mock recovery worker")
        .get(0);
    assert_eq!(persisted_worker, "worker-mock-recovery");
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' WHERE singleton AND task_id=$1 AND fencing_token=$2",
            &[&review_task.task_id, &legacy_review_lease.fencing_token],
        )
        .await
        .expect("expire disposable review lease again");
    let before_review_recovery =
        handoff_persistence_snapshot(&bootstrap, review_task.task_id).await;
    let expired_review_lease = execution_lease_snapshot(&bootstrap).await;
    let review_verifier = MockRecoveryVerifier {
        task_id: review_task.task_id,
        owner: legacy_review_lease.owner.clone(),
        fencing_token: legacy_review_lease.fencing_token,
    };
    let mut pending_review_facts = review_facts.clone();
    pending_review_facts.validated_head_sha = None;
    pending_review_facts.ci.as_mut().expect("review CI").status = domain::CiStatus::Pending;
    let mut stale_review_facts = pending_review_facts.clone();
    stale_review_facts.pr_head_sha = Some("1111111111111111111111111111111111111111".into());
    assert!(matches!(
        restarted
            .recover_for_local_validation(
                review_task.task_id,
                "worker-stale-review",
                Duration::from_secs(5),
                &review_verifier,
                &policy,
                &stale_review_facts,
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    assert_eq!(
        execution_lease_snapshot(&bootstrap).await,
        expired_review_lease
    );
    assert_eq!(
        handoff_persistence_snapshot(&bootstrap, review_task.task_id).await,
        before_review_recovery
    );
    let recovered_review = restarted
        .recover_for_local_validation(
            review_task.task_id,
            "worker-review-recovery",
            Duration::from_secs(5),
            &review_verifier,
            &policy,
            &pending_review_facts,
        )
        .await
        .expect("reacquire review lease with pending CI for local verification");
    assert!(recovered_review.fencing_token > legacy_review_lease.fencing_token);
    assert_handoff_claim_only_changed_lease(
        &bootstrap,
        review_task.task_id,
        &recovered_review,
        &before_review_recovery,
    )
    .await;
    // Fixture-only cleanup: local validation recovery starts no worker and leaves Reviewing intact.
    assert_eq!(
        bootstrap
            .execute(
                "UPDATE orchestrator.execution_lease SET task_id=NULL, owner=NULL, expires_at=NULL WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3",
                &[&review_task.task_id, &recovered_review.owner, &recovered_review.fencing_token],
            )
            .await
            .expect("clear review lease after local validation-only recovery"),
        1,
        "clear only the review lease acquired for local validation"
    );

    let task_c = new_task(104, Uuid::new_v4());
    restarted
        .create(&task_c)
        .await
        .expect("create expired merge task");
    let mut close_policy = policy.clone();
    close_policy.base_ref = "develop".to_owned();
    let mut close_facts = facts.clone();
    close_facts.policy_base_ref = close_policy.base_ref.clone();
    close_facts.policy_base_sha = close_policy.base_sha.clone();
    let merge_lease = restarted
        .claim(
            task_c.task_id,
            "worker-a",
            Duration::from_secs(10),
            &close_policy,
            &close_facts,
        )
        .await
        .expect("claim task for expired merge recovery");
    assert!(matches!(
        restarted
            .bind_mock_runtime_config(task_c.task_id, &"e".repeat(64))
            .await,
        Err(StoreError::OperationConflict)
    ));
    let merge_facts =
        advance_to_merging(&mut restarted, &merge_lease, &close_policy, close_facts, 52).await;
    let closed_merged_facts = merged_closed_issue_facts(merge_facts.clone());
    assert_eq!(
        restarted
            .prepare_issue_close(&merge_lease, &close_policy, &closed_merged_facts)
            .await
            .expect("closed Issue without an intent needs no close write"),
        None
    );
    let mut merged_open_facts = closed_merged_facts.clone();
    merged_open_facts.issue_open = true;
    let Some(IssueClosePreparation::Reserved(reservation)) = restarted
        .reserve_issue_close(&merge_lease, &close_policy, &merged_open_facts)
        .await
        .expect("reserve the one close attempt under the original active fence")
    else {
        panic!("the first reservation must be passed to the controller");
    };
    let close_key = issue_close_operation_key(task_c.task_id);
    assert_eq!(reservation.operation_key(), close_key);
    restarted
        .verify_issue_close_reservation(
            &reservation,
            "owner/repo",
            &close_policy,
            &merged_open_facts,
        )
        .await
        .expect("live, unchanged pending reservation can be checked before dispatch");
    let mut other_store = TaskStore::connect(&database_url)
        .await
        .expect("open a second connection to the same disposable database");
    assert!(matches!(
        other_store
            .verify_issue_close_reservation(
                &reservation,
                "owner/repo",
                &close_policy,
                &merged_open_facts
            )
            .await,
        Err(StoreError::RecoveryRejected)
    ));
    drop(other_store);
    assert!(matches!(
        restarted
            .verify_issue_close_reservation(
                &reservation,
                "other/repo",
                &close_policy,
                &merged_open_facts
            )
            .await,
        Err(StoreError::OperationConflict)
    ));
    let mut changed_merge = merged_open_facts.clone();
    changed_merge.merge_commit_sha = Some("f".repeat(40));
    assert!(matches!(
        restarted
            .verify_issue_close_reservation(
                &reservation,
                "owner/repo",
                &close_policy,
                &changed_merge
            )
            .await,
        Err(StoreError::OperationConflict)
    ));
    assert!(matches!(
        restarted
            .reserve_issue_close(&merge_lease, &close_policy, &merged_open_facts)
            .await,
        Ok(Some(IssueClosePreparation::Existing(
            OperationStatus::Ambiguous
        )))
    ));
    assert!(matches!(
        restarted
            .prepare_operation(&merge_lease, close_key, "github_issue_close", &[9; 32])
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert!(matches!(
        restarted
            .complete_operation(
                &merge_lease,
                close_key,
                &serde_json::json!({"issue_closed_observed": true}),
                0,
            )
            .await,
        Err(StoreError::OperationConflict)
    ));
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3",
            &[&task_c.task_id, &merge_lease.owner, &merge_lease.fencing_token],
        )
        .await
        .expect("expire the original fenced lease after preparing the close intent");
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET execution_deadline=clock_timestamp() - interval '1 second' WHERE id=$1",
            &[&task_c.task_id],
        )
        .await
        .expect("expire task work after preparing the close intent");
    let merge_verifier = MockRecoveryVerifier {
        task_id: task_c.task_id,
        owner: "worker-a".to_owned(),
        fencing_token: merge_lease.fencing_token,
    };
    let mut missing_merge_ancestry = closed_merged_facts.clone();
    missing_merge_ancestry.base_contains_merge_commit = false;
    assert!(
        matches!(
            restarted
                .recover(
                    task_c.task_id,
                    "worker-b",
                    Duration::from_secs(5),
                    &merge_verifier,
                    &close_policy,
                    &missing_merge_ancestry,
                )
                .await,
            Err(StoreError::InvalidRecord)
        ),
        "expired merged work is not complete until the current base contains the merge commit"
    );
    let finalized = restarted
        .recover(
            task_c.task_id,
            "worker-b",
            Duration::from_secs(5),
            &merge_verifier,
            &close_policy,
            &closed_merged_facts,
        )
        .await
        .expect("reacquire expired merged handoff despite the closed issue");
    assert!(finalized.fencing_token > merge_lease.fencing_token);
    assert_eq!(
        restarted
            .get(task_c.task_id)
            .await
            .expect("read recovered merge")
            .state,
        State::Merging
    );
    let current = restarted
        .get(task_c.task_id)
        .await
        .expect("read recovered handoff");
    let mut completed = current.clone();
    domain::transition(
        &mut completed,
        State::Completed,
        &close_policy,
        &closed_merged_facts,
    )
    .expect("verify recovered merge evidence");
    bootstrap.execute(
        "UPDATE orchestrator.tasks SET execution_started_at=NULL, execution_deadline=NULL WHERE id=$1",
        &[&task_c.task_id],
    ).await.expect("simulate a missing work deadline");
    assert!(matches!(
        restarted.work_deadline_expired(&finalized).await,
        Err(StoreError::InvalidRecord)
    ));
    bootstrap.execute(
        "UPDATE orchestrator.tasks SET execution_started_at=clock_timestamp() - interval '2 seconds', execution_deadline=clock_timestamp() - interval '1 second' WHERE id=$1",
        &[&task_c.task_id],
    ).await.expect("expire work deadline before handoff verification");
    assert!(matches!(
        restarted
            .prepare_issue_close(&merge_lease, &close_policy, &merged_open_facts)
            .await,
        Err(StoreError::LeaseLost)
    ));
    assert!(matches!(
        restarted
            .verify_issue_close_reservation(
                &reservation,
                "owner/repo",
                &close_policy,
                &merged_open_facts
            )
            .await,
        Err(StoreError::LeaseLost)
    ));
    assert_eq!(
        restarted
            .prepare_issue_close(&finalized, &close_policy, &merged_open_facts)
            .await
            .expect("prepared close remains ambiguous after restart"),
        Some(OperationStatus::Ambiguous)
    );
    let mut advanced_base_facts = merged_open_facts.clone();
    advanced_base_facts.base_sha = "e".repeat(40);
    advanced_base_facts.pr_base_sha = Some("e".repeat(40));
    assert_eq!(
        restarted
            .prepare_issue_close(&finalized, &close_policy, &advanced_base_facts)
            .await
            .expect("a later base tip does not change the original merge identity"),
        Some(OperationStatus::Ambiguous)
    );
    let mut changed_merge_identity = merged_open_facts.clone();
    changed_merge_identity.merge_commit_sha = Some("f".repeat(40));
    assert!(matches!(
        restarted
            .prepare_issue_close(&finalized, &close_policy, &changed_merge_identity)
            .await,
        Err(StoreError::OperationConflict)
    ));
    assert_eq!(
        restarted
            .reconcile_issue_close(&finalized, &close_policy, &merged_open_facts)
            .await
            .expect("open Issue evidence cannot settle the ambiguous close"),
        OperationStatus::Ambiguous
    );
    assert!(matches!(
        restarted
            .reconcile_issue_close(&merge_lease, &close_policy, &closed_merged_facts)
            .await,
        Err(StoreError::LeaseLost)
    ));
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() + interval '5 seconds' WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3",
            &[&task_c.task_id, &finalized.owner, &finalized.fencing_token],
        )
        .await
        .expect("shorten the disposable merged handoff lease");
    bootstrap
        .batch_execute("BEGIN")
        .await
        .expect("begin disposable issue-close lock transaction");
    bootstrap
        .query_one(
            "SELECT operation_key FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
            &[&close_key],
        )
        .await
        .expect("lock unresolved issue-close intent");
    let before_expired_reconciliation: (Option<serde_json::Value>, String, i64) = bootstrap
        .query_one(
            "SELECT o.result,t.status::text,o.fencing_token FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
            &[&close_key],
        )
        .await
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .expect("snapshot unresolved issue-close intent");
    assert_eq!(before_expired_reconciliation.0, None);
    assert_eq!(before_expired_reconciliation.1, "merging");
    assert_eq!(before_expired_reconciliation.2, merge_lease.fencing_token);
    let worker_database_url = database_url.to_owned();
    let worker_lease = finalized.clone();
    let worker_policy = close_policy.clone();
    let worker_facts = closed_merged_facts.clone();
    let reconcile_worker = tokio::spawn(async move {
        let mut worker = TaskStore::connect(&worker_database_url)
            .await
            .expect("connect isolated issue-close reconciliation worker");
        worker
            .reconcile_issue_close(&worker_lease, &worker_policy, &worker_facts)
            .await
    });
    wait_for_operation_row_lock_wait(&bootstrap).await;
    bootstrap
        .query_one("SELECT pg_sleep(6)", &[])
        .await
        .expect("wait past lease expiry while reconciliation waits on its intent");
    bootstrap
        .batch_execute("COMMIT")
        .await
        .expect("release unresolved issue-close intent after lease expiry");
    assert!(matches!(
        reconcile_worker
            .await
            .expect("join blocked reconciliation worker"),
        Err(StoreError::LeaseLost)
    ));
    let after_expired_reconciliation = bootstrap
        .query_one(
            "SELECT o.result,t.status::text,o.fencing_token FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
            &[&close_key],
        )
        .await
        .expect("inspect intent after failed reconciliation");
    assert_eq!(
        after_expired_reconciliation.get::<_, Option<serde_json::Value>>(0),
        before_expired_reconciliation.0,
        "expired reconciliation must roll back its result update"
    );
    assert_eq!(
        after_expired_reconciliation.get::<_, String>(1),
        before_expired_reconciliation.1
    );
    assert_eq!(
        after_expired_reconciliation.get::<_, i64>(2),
        before_expired_reconciliation.2
    );
    let finalized = restarted
        .recover(
            task_c.task_id,
            "worker-close-reconcile-recovery",
            Duration::from_secs(30),
            &MockRecoveryVerifier {
                task_id: task_c.task_id,
                owner: finalized.owner.clone(),
                fencing_token: finalized.fencing_token,
            },
            &close_policy,
            &closed_merged_facts,
        )
        .await
        .expect("recover expired lease after rolled back reconciliation");
    assert!(finalized.fencing_token > merge_lease.fencing_token);
    assert_eq!(
        restarted
            .reconcile_issue_close(&finalized, &close_policy, &closed_merged_facts)
            .await
            .expect("fresh closed Issue evidence settles the ambiguous close"),
        OperationStatus::Completed {
            result: serde_json::json!({"issue_closed_observed": true}),
            fencing_token: merge_lease.fencing_token,
        }
    );
    assert!(matches!(
        restarted
            .prepare_issue_close(&finalized, &close_policy, &changed_merge_identity)
            .await,
        Err(StoreError::OperationConflict)
    ));
    assert_eq!(
        restarted
            .prepare_issue_close(&finalized, &close_policy, &merged_open_facts)
            .await
            .expect("reopened Issue cannot be reported as closed"),
        Some(OperationStatus::Ambiguous)
    );
    assert_eq!(
        restarted
            .reconcile_issue_close(&finalized, &close_policy, &merged_open_facts)
            .await
            .expect("fresh open evidence does not replay a prior close observation as success"),
        OperationStatus::Ambiguous
    );
    assert_eq!(
        restarted
            .prepare_issue_close(&finalized, &close_policy, &closed_merged_facts)
            .await
            .expect("closed observation replays without authorizing a second write"),
        Some(OperationStatus::Completed {
            result: serde_json::json!({"issue_closed_observed": true}),
            fencing_token: merge_lease.fencing_token,
        })
    );
    assert_eq!(
        restarted
            .reconcile_issue_close(&finalized, &close_policy, &closed_merged_facts)
            .await
            .expect("reconciliation replays its stored closed observation after a crash"),
        OperationStatus::Completed {
            result: serde_json::json!({"issue_closed_observed": true}),
            fencing_token: merge_lease.fencing_token,
        }
    );
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() + interval '5 seconds' WHERE singleton AND task_id=$1 AND owner=$2 AND fencing_token=$3",
            &[&task_c.task_id, &finalized.owner, &finalized.fencing_token],
        )
        .await
        .expect("shorten lease before settled issue-close prepare read");
    bootstrap
        .batch_execute("BEGIN")
        .await
        .expect("begin settled issue-close prepare lock transaction");
    bootstrap
        .query_one(
            "SELECT operation_key FROM orchestrator.task_operations WHERE operation_key=$1 FOR UPDATE",
            &[&close_key],
        )
        .await
        .expect("lock settled issue-close intent");
    let before_expired_prepare = bootstrap
        .query_one(
            "SELECT o.result,t.status::text,o.fencing_token FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
            &[&close_key],
        )
        .await
        .expect("snapshot settled issue-close intent");
    let worker_database_url = database_url.to_owned();
    let worker_lease = finalized.clone();
    let worker_policy = close_policy.clone();
    let worker_facts = merged_open_facts.clone();
    let prepare_worker = tokio::spawn(async move {
        let mut worker = TaskStore::connect(&worker_database_url)
            .await
            .expect("connect isolated issue-close prepare worker");
        worker
            .prepare_issue_close(&worker_lease, &worker_policy, &worker_facts)
            .await
    });
    wait_for_operation_row_lock_wait(&bootstrap).await;
    bootstrap
        .query_one("SELECT pg_sleep(6)", &[])
        .await
        .expect("wait past lease expiry while prepare reads its settled intent");
    bootstrap
        .batch_execute("COMMIT")
        .await
        .expect("release settled issue-close intent after lease expiry");
    assert!(matches!(
        prepare_worker.await.expect("join blocked prepare worker"),
        Err(StoreError::LeaseLost)
    ));
    let after_expired_prepare = bootstrap
        .query_one(
            "SELECT o.result,t.status::text,o.fencing_token FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
            &[&close_key],
        )
        .await
        .expect("inspect settled intent after failed prepare read");
    assert_eq!(
        after_expired_prepare.get::<_, Option<serde_json::Value>>(0),
        before_expired_prepare.get::<_, Option<serde_json::Value>>(0)
    );
    assert_eq!(
        after_expired_prepare.get::<_, String>(1),
        before_expired_prepare.get::<_, String>(1)
    );
    assert_eq!(
        after_expired_prepare.get::<_, i64>(2),
        before_expired_prepare.get::<_, i64>(2)
    );
    let finalized = restarted
        .recover(
            task_c.task_id,
            "worker-close-prepare-recovery",
            Duration::from_secs(30),
            &MockRecoveryVerifier {
                task_id: task_c.task_id,
                owner: finalized.owner.clone(),
                fencing_token: finalized.fencing_token,
            },
            &close_policy,
            &closed_merged_facts,
        )
        .await
        .expect("recover expired lease after read-only prepare");
    bootstrap
        .execute(
            "UPDATE orchestrator.task_operations SET result=$2 WHERE operation_key=$1",
            &[&close_key, &serde_json::json!({"issue_closed": true})],
        )
        .await
        .expect("corrupt only the disposable close result fixture");
    assert!(matches!(
        restarted
            .reconcile_issue_close(&finalized, &close_policy, &closed_merged_facts)
            .await,
        Err(StoreError::InvalidRecord)
    ));
    let mut stale_head = closed_merged_facts.clone();
    stale_head.head_sha = "f".repeat(40);
    assert!(matches!(
        restarted
            .reconcile_issue_close(&finalized, &close_policy, &stale_head)
            .await,
        Err(StoreError::InvalidRecord)
    ));
    assert!(matches!(
        restarted
            .renew_handoff_verification(
                &merge_lease,
                Duration::from_secs(5),
                &close_policy,
                &closed_merged_facts,
            )
            .await,
        Err(StoreError::LeaseLost)
    ));
    assert!(matches!(
        restarted
            .save_handoff_completed(
                &merge_lease,
                &completed,
                &close_policy,
                &closed_merged_facts
            )
            .await,
        Err(StoreError::LeaseLost)
    ));
    let mut open_merged_facts = closed_merged_facts.clone();
    open_merged_facts.issue_open = true;
    assert!(matches!(
        restarted
            .save_handoff_completed(&finalized, &completed, &close_policy, &open_merged_facts)
            .await,
        Err(StoreError::InvalidRecord)
    ));
    assert!(matches!(
        restarted.renew(&finalized, Duration::from_secs(5)).await,
        Err(StoreError::LeaseLost)
    ));
    assert!(matches!(
        restarted
            .renew_handoff_verification(
                &finalized,
                Duration::from_secs(5),
                &close_policy,
                &missing_merge_ancestry,
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    restarted
        .renew_handoff_verification(
            &finalized,
            Duration::from_secs(5),
            &close_policy,
            &closed_merged_facts,
        )
        .await
        .expect("renew only for independently validated merged handoff evidence");
    assert!(matches!(
        restarted
            .prepare_operation(&finalized, Uuid::new_v4(), "plan", &[7; 32],)
            .await,
        Err(StoreError::InvalidRecord)
    ));
    assert!(matches!(
        restarted
            .save(
                &finalized,
                State::Merging,
                &completed,
                &close_policy,
                &closed_merged_facts,
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    restarted
        .save_handoff_completed(&finalized, &completed, &close_policy, &closed_merged_facts)
        .await
        .expect("persist only the verified terminal handoff after the work deadline");
    assert_eq!(
        restarted
            .get(task_c.task_id)
            .await
            .expect("read completion")
            .state,
        State::Completed
    );
    assert!(matches!(
        restarted.renew(&merge_lease, Duration::from_secs(5)).await,
        Err(StoreError::LeaseLost)
    ));
    restarted
        .release(&finalized)
        .await
        .expect("release recovered completed task");

    let task_d = new_task(105, Uuid::new_v4());
    restarted
        .create(&task_d)
        .await
        .expect("create model budget boundary task");
    let budget_lease = restarted
        .claim(
            task_d.task_id,
            "worker-a",
            Duration::from_secs(10),
            &policy,
            &facts,
        )
        .await
        .expect("claim model budget boundary task");
    let repair_facts = ObservedFacts {
        approved_assignee: "worker-a".into(),
        ..facts.clone()
    };
    transition_task(
        &mut restarted,
        &budget_lease,
        &policy,
        &repair_facts,
        State::Implementing,
        |task| task.assignee = Some("worker-a".into()),
    )
    .await;
    let repaired = transition_task(
        &mut restarted,
        &budget_lease,
        &policy,
        &repair_facts,
        State::Repairing,
        |task| task.attempts += 1,
    )
    .await;
    assert_eq!(
        repaired.attempts, 1,
        "repairing increments the repair counter"
    );
    assert_eq!(
        restarted
            .get(task_d.task_id)
            .await
            .expect("read persisted repair count")
            .attempts,
        1,
        "the repair count survives a database reload"
    );
    let overage_key = Uuid::new_v4();
    let overage_result = serde_json::json!({"model_tokens": 100_001, "stage": "plan"});
    restarted
        .prepare_operation(&budget_lease, overage_key, "plan", &request_hash)
        .await
        .expect("prepare over-budget model invocation");
    restarted
        .complete_operation(&budget_lease, overage_key, &overage_result, 100_001)
        .await
        .expect("record full over-budget invocation before the engine stops");
    assert_eq!(
        restarted
            .get(task_d.task_id)
            .await
            .expect("read persisted overage")
            .model_tokens,
        100_001,
        "the single call that crosses the budget is retained in usage"
    );
    assert_eq!(
        restarted
            .prepare_operation(&budget_lease, overage_key, "plan", &request_hash)
            .await
            .expect("read over-budget completed operation"),
        OperationStatus::Completed {
            result: overage_result,
            fencing_token: budget_lease.fencing_token,
        },
    );
    assert_eq!(
        restarted
            .get(task_d.task_id)
            .await
            .expect("verify overage was not counted twice")
            .model_tokens,
        100_001
    );
    let current = restarted
        .get(task_d.task_id)
        .await
        .expect("read repair task");
    let mut pause_candidate = current.clone();
    domain::transition_from(
        &current,
        &mut pause_candidate,
        State::Paused,
        &policy,
        &repair_facts,
    )
    .expect("construct a valid pause before corrupting the record");
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET validation_result=$2 WHERE id=$1",
            &[
                &task_d.task_id,
                &serde_json::json!({
                    "passed": false,
                    "ci_observation": {
                        "head_sha": "abcdefabcdefabcdefabcdefabcdefabcdefabcd",
                        "pull_request": 105,
                        "status": "passed",
                        "raw_log": "must not be exposed"
                    }
                }),
            ],
        )
        .await
        .expect("seed malformed CI metadata in the isolated database");
    assert!(
        matches!(
            restarted.get_ci_observation(task_d.task_id).await,
            Err(StoreError::InvalidRecord)
        ),
        "unknown fields are rejected without returning raw JSON"
    );
    assert!(matches!(
        restarted
            .save(
                &budget_lease,
                State::Repairing,
                &pause_candidate,
                &policy,
                &repair_facts
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    let oversized_validation = serde_json::json!({"passed": false, "opaque": "x".repeat(17_000)});
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET validation_result=$2 WHERE id=$1",
            &[&task_d.task_id, &oversized_validation],
        )
        .await
        .expect("seed oversized metadata in the isolated database");
    assert!(
        matches!(
            restarted.get_ci_observation(task_d.task_id).await,
            Err(StoreError::InvalidRecord)
        ),
        "oversized metadata is rejected before decoding JSONB into the application"
    );
    assert!(matches!(
        restarted
            .save(
                &budget_lease,
                State::Repairing,
                &pause_candidate,
                &policy,
                &repair_facts
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET validation_result=$2 WHERE id=$1",
            &[&task_d.task_id, &serde_json::json!({"passed": false})],
        )
        .await
        .expect("restore the isolated fixture after corruption checks");
    let mut mismatched_ci = repair_facts.clone();
    mismatched_ci.ci = Some(domain::CiObservation {
        head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        pull_request: 105,
        status: domain::CiStatus::Passed,
    });
    let mut mismatched_candidate = restarted
        .get(task_d.task_id)
        .await
        .expect("load task before rejecting mismatched CI");
    mismatched_candidate.state = State::Paused;
    mismatched_candidate.checkpoint = Some(State::Repairing);
    assert!(
        matches!(
            restarted
                .save(
                    &budget_lease,
                    State::Repairing,
                    &mismatched_candidate,
                    &policy,
                    &mismatched_ci,
                )
                .await,
            Err(StoreError::InvalidRecord)
        ),
        "CI evidence for another head or PR fails closed before persistence"
    );
    let paused_overage = transition_task(
        &mut restarted,
        &budget_lease,
        &policy,
        &repair_facts,
        State::Paused,
        |task| task.checkpoint = Some(State::Repairing),
    )
    .await;
    assert_eq!(paused_overage.model_tokens, 100_001);
    restarted
        .release(&budget_lease)
        .await
        .expect("release over-budget paused task");

    let mut mock_github = MockGitHubAdapter::new(
        MockGitHubPolicy::new(vec!["develop".into()], vec!["ci".into()])
            .expect("valid mock GitHub policy"),
    );
    mock_github
        .execute(
            "strict-journal-branch",
            MockGitHubRequest::CreateBranch {
                branch: "strict-journal-work".into(),
                base_sha: BASE_SHA.into(),
            },
        )
        .expect("create mock journal entry");
    let mut unknown_journal = serde_json::to_value(mock_github.journal())
        .expect("serialize mock journal for isolated recovery check");
    unknown_journal[0]["unexpected"] = serde_json::json!("opaque");
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET mock_github_journal=$2 WHERE id=$1",
            &[&task_d.task_id, &unknown_journal],
        )
        .await
        .expect("seed an unknown journal field in the isolated database");
    assert!(matches!(
        restarted.get(task_d.task_id).await,
        Err(StoreError::InvalidRecord)
    ));
    let persisted_unknown_journal: serde_json::Value = bootstrap
        .query_one(
            "SELECT mock_github_journal FROM orchestrator.tasks WHERE id=$1",
            &[&task_d.task_id],
        )
        .await
        .expect("read seeded journal after recovery rejection")
        .get(0);
    assert_eq!(
        persisted_unknown_journal, unknown_journal,
        "recovery rejects malformed journal without deleting or rewriting it"
    );
}

#[derive(Debug, Eq, PartialEq)]
struct HandoffPersistenceSnapshot {
    task: serde_json::Value,
    operation_intents: serde_json::Value,
}

async fn execution_lease_snapshot(client: &tokio_postgres::Client) -> serde_json::Value {
    client
        .query_one(
            "SELECT to_jsonb(lease_row) FROM orchestrator.execution_lease AS lease_row WHERE singleton",
            &[],
        )
        .await
        .expect("read execution lease before/after rejected handoff")
        .get(0)
}

async fn handoff_persistence_snapshot(
    client: &tokio_postgres::Client,
    task_id: Uuid,
) -> HandoffPersistenceSnapshot {
    let task = client
        .query_one(
            "SELECT to_jsonb(task_row) FROM orchestrator.tasks AS task_row WHERE id=$1",
            &[&task_id],
        )
        .await
        .expect("read task row before/after handoff claim")
        .get(0);
    let operation_intents = client
        .query_one(
            "SELECT COALESCE(jsonb_agg(to_jsonb(intent) ORDER BY operation_key), '[]'::jsonb) FROM orchestrator.task_operations AS intent WHERE task_id=$1",
            &[&task_id],
        )
        .await
        .expect("read operation intents before/after handoff claim")
        .get(0);
    HandoffPersistenceSnapshot {
        task,
        operation_intents,
    }
}

async fn assert_handoff_claim_only_changed_lease(
    client: &tokio_postgres::Client,
    task_id: Uuid,
    lease: &Lease,
    before: &HandoffPersistenceSnapshot,
) {
    assert_eq!(lease.task_id, task_id);
    assert_eq!(
        handoff_persistence_snapshot(client, task_id).await,
        *before,
        "claim_handoff may not write task state, validation evidence, or operation intent before local proof"
    );
    let lease_row = client
        .query_one(
            "SELECT task_id, owner, fencing_token, expires_at IS NOT NULL FROM orchestrator.execution_lease WHERE singleton",
            &[],
        )
        .await
        .expect("read handoff execution lease");
    let persisted: (Option<Uuid>, Option<String>, i64, bool) = (
        lease_row.get(0),
        lease_row.get(1),
        lease_row.get(2),
        lease_row.get(3),
    );
    assert_eq!(
        persisted,
        (
            Some(task_id),
            Some(lease.owner.clone()),
            lease.fencing_token,
            true,
        ),
        "claim_handoff must persist the returned lease and fencing token"
    );
}

async fn exercise_local_candidate_completion(
    bootstrap: &tokio_postgres::Client,
    database_url: &str,
) {
    let policy = TrustedPolicy {
        base_ref: "develop".to_owned(),
        base_sha: BASE_SHA.to_owned(),
        allowed_assignee: "worker-a".to_owned(),
        required_checks: vec!["ci".to_owned()],
        max_attempts: 4,
        max_runtime: Duration::from_secs(600),
        max_model_tokens: 100_000,
    };
    let facts = ObservedFacts {
        policy_base_ref: "develop".to_owned(),
        policy_base_sha: BASE_SHA.to_owned(),
        approved_assignee: "worker-a".to_owned(),
        issue_open: true,
        base_sha: BASE_SHA.to_owned(),
        ..ObservedFacts::default()
    };
    let mut task = new_task(9092, LOCAL_CANDIDATE_FIXTURE_IDEMPOTENCY_KEY);
    task.task_id = LOCAL_CANDIDATE_FIXTURE_TASK_ID;
    let task_id = task.task_id;
    let mut store = TaskStore::connect(database_url)
        .await
        .expect("connect local candidate test store");
    store.create(&task).await.expect("create candidate task");
    let lease = store
        .claim(
            task_id,
            "worker-a",
            Duration::from_secs(30),
            &policy,
            &facts,
        )
        .await
        .expect("claim candidate task");
    transition_task(
        &mut store,
        &lease,
        &policy,
        &facts,
        State::Implementing,
        |record| record.assignee = Some("worker-a".to_owned()),
    )
    .await;
    let task_record = store.get(task_id).await.expect("read implementing task");
    let key = test_implementation_operation_key(task_id, task_record.attempts, "implementing");
    let request_hash = request_hash(&task_record, Stage::Implement);
    assert_eq!(
        store
            .prepare_operation(&lease, key, "implement", &request_hash)
            .await
            .expect("prepare candidate operation"),
        OperationStatus::NewlyPrepared
    );

    let candidate_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let result = serde_json::json!({
        "result_type": "stage_result",
        "format_version": 1,
        "stage": "implement",
        "metadata": {
            "assignee": null,
            "implementer": null,
            "reviewer": null,
            "session_id": null,
            "head_sha": candidate_sha,
            "pull_request": null,
            "validation_passed": false,
            "local_validation_passed": null
        },
        "model_tokens": 19
    });
    let mismatched_result = serde_json::json!({
        "result_type": "stage_result",
        "format_version": 1,
        "stage": "implement",
        "metadata": {
            "assignee": null,
            "implementer": null,
            "reviewer": null,
            "session_id": null,
            "head_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "pull_request": null,
            "validation_passed": false,
            "local_validation_passed": null
        },
        "model_tokens": 19
    });
    let mut validation_claim_result = result.clone();
    validation_claim_result["metadata"]["validation_passed"] = serde_json::Value::Bool(true);
    let mut mismatched_usage_result = result.clone();
    mismatched_usage_result["model_tokens"] = serde_json::Value::from(20);
    let mut mismatched_metadata_result = result.clone();
    mismatched_metadata_result["metadata"]["implementer"] =
        serde_json::Value::String("unbound-implementer".to_owned());
    let oversized_result = serde_json::json!({"value": "x".repeat(1_048_576)});
    assert!(matches!(
        store
            .complete_implementation_with_candidate(
                &lease,
                key,
                candidate_sha,
                &mismatched_result,
                19
            )
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert!(matches!(
        store
            .complete_implementation_with_candidate(
                &lease,
                key,
                candidate_sha,
                &validation_claim_result,
                19
            )
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert!(matches!(
        store
            .complete_implementation_with_candidate(
                &lease,
                key,
                candidate_sha,
                &mismatched_usage_result,
                19
            )
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert!(matches!(
        store
            .complete_implementation_with_candidate(
                &lease,
                key,
                candidate_sha,
                &mismatched_metadata_result,
                19
            )
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert!(matches!(
        store
            .complete_implementation_with_candidate(
                &lease,
                key,
                candidate_sha,
                &oversized_result,
                19
            )
            .await,
        Err(StoreError::InvalidInput)
    ));
    assert!(matches!(
        store
            .complete_implementation_with_candidate(
                &lease,
                key,
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &result,
                19
            )
            .await,
        Err(StoreError::InvalidInput)
    ));
    let stale_lease = Lease {
        fencing_token: lease.fencing_token + 1,
        ..lease.clone()
    };
    assert!(matches!(
        store
            .complete_implementation_with_candidate(&stale_lease, key, candidate_sha, &result, 19)
            .await,
        Err(StoreError::LeaseLost)
    ));

    let privileges_before = bootstrap
        .query_one(
            "SELECT has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'SELECT'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'INSERT'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'UPDATE'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'DELETE'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'TRIGGER')",
            &[],
        )
        .await
        .expect("inspect migration table privileges");
    let privileges_before = [
        privileges_before.get::<_, bool>(0),
        privileges_before.get::<_, bool>(1),
        privileges_before.get::<_, bool>(2),
        privileges_before.get::<_, bool>(3),
        privileges_before.get::<_, bool>(4),
    ];
    assert_eq!(privileges_before, [true, true, false, false, false]);
    bootstrap
        .batch_execute("GRANT TRIGGER ON TABLE orchestrator.local_candidate_hints TO CURRENT_USER")
        .await
        .expect("temporarily grant trigger privilege for disposable failure injection");

    bootstrap
        .batch_execute(
            "CREATE FUNCTION orchestrator.reject_local_candidate_hint() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected candidate hint rejection'; END $$; CREATE TRIGGER reject_local_candidate_hint BEFORE INSERT ON orchestrator.local_candidate_hints FOR EACH ROW EXECUTE FUNCTION orchestrator.reject_local_candidate_hint()",
        )
        .await
        .expect("install local rollback failure injection in disposable database");
    assert!(matches!(
        store
            .complete_implementation_with_candidate(&lease, key, candidate_sha, &result, 19)
            .await,
        Err(StoreError::Database(_))
    ));
    bootstrap
        .batch_execute(
            "DROP TRIGGER reject_local_candidate_hint ON orchestrator.local_candidate_hints; DROP FUNCTION orchestrator.reject_local_candidate_hint()",
        )
        .await
        .expect("remove local candidate failure injection");
    let rolled_back = bootstrap
        .query_one(
            "SELECT o.result IS NULL, t.model_usage, (SELECT count(*) FROM orchestrator.local_candidate_hints h WHERE h.operation_key=o.operation_key) FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
            &[&key],
        )
        .await
        .expect("inspect rollback after candidate insertion failure");
    assert!(rolled_back.get::<_, bool>(0));
    assert_eq!(rolled_back.get::<_, i64>(1), 0);
    assert_eq!(rolled_back.get::<_, i64>(2), 0);

    bootstrap
        .batch_execute(
            "CREATE FUNCTION orchestrator.expire_candidate_lease() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' WHERE singleton AND task_id=NEW.task_id; RETURN NEW; END $$; CREATE TRIGGER expire_candidate_lease AFTER INSERT ON orchestrator.local_candidate_hints FOR EACH ROW EXECUTE FUNCTION orchestrator.expire_candidate_lease()",
        )
        .await
        .expect("install lease expiry injection in disposable database");
    assert!(matches!(
        store
            .complete_implementation_with_candidate(&lease, key, candidate_sha, &result, 19)
            .await,
        Err(StoreError::LeaseLost)
    ));
    bootstrap
        .batch_execute(
            "DROP TRIGGER expire_candidate_lease ON orchestrator.local_candidate_hints; DROP FUNCTION orchestrator.expire_candidate_lease()",
        )
        .await
        .expect("remove lease expiry injection");
    bootstrap
        .batch_execute(
            "REVOKE TRIGGER ON TABLE orchestrator.local_candidate_hints FROM CURRENT_USER",
        )
        .await
        .expect("restore migration trigger privilege after disposable failure injection");
    let privileges_after = bootstrap
        .query_one(
            "SELECT has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'SELECT'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'INSERT'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'UPDATE'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'DELETE'), has_table_privilege(current_user, 'orchestrator.local_candidate_hints', 'TRIGGER')",
            &[],
        )
        .await
        .expect("verify migration table privileges are restored");
    let privileges_after = [
        privileges_after.get::<_, bool>(0),
        privileges_after.get::<_, bool>(1),
        privileges_after.get::<_, bool>(2),
        privileges_after.get::<_, bool>(3),
        privileges_after.get::<_, bool>(4),
    ];
    assert_eq!(privileges_after, privileges_before);
    let expired_rollback = bootstrap
        .query_one(
            "SELECT o.result IS NULL, t.model_usage, (SELECT count(*) FROM orchestrator.local_candidate_hints h WHERE h.operation_key=o.operation_key) FROM orchestrator.task_operations o JOIN orchestrator.tasks t ON t.id=o.task_id WHERE o.operation_key=$1",
            &[&key],
        )
        .await
        .expect("inspect rollback after post-insert lease expiry");
    assert!(expired_rollback.get::<_, bool>(0));
    assert_eq!(expired_rollback.get::<_, i64>(1), 0);
    assert_eq!(expired_rollback.get::<_, i64>(2), 0);

    store
        .complete_implementation_with_candidate(&lease, key, candidate_sha, &result, 19)
        .await
        .expect("atomically complete implementation and persist candidate hint");
    let persisted = bootstrap
        .query_one(
            "SELECT h.attempt, h.fencing_token, h.request_hash, h.base_sha, h.parent_sha, h.candidate_sha, o.result, t.model_usage FROM orchestrator.local_candidate_hints h JOIN orchestrator.task_operations o USING (operation_key) JOIN orchestrator.tasks t ON t.id=h.task_id WHERE h.operation_key=$1",
            &[&key],
        )
        .await
        .expect("inspect candidate result and hint");
    assert_eq!(persisted.get::<_, i32>(0), 0);
    assert_eq!(persisted.get::<_, i64>(1), lease.fencing_token);
    assert_eq!(persisted.get::<_, Vec<u8>>(2).as_slice(), request_hash);
    assert_eq!(persisted.get::<_, String>(3), BASE_SHA);
    assert_eq!(persisted.get::<_, String>(4), BASE_SHA);
    assert_eq!(persisted.get::<_, String>(5), candidate_sha);
    assert_eq!(persisted.get::<_, serde_json::Value>(6), result);
    assert_eq!(persisted.get::<_, i64>(7), 19);
    let expectation = LocalCandidateHintExpectation {
        operation_key: key,
        attempt: task_record.attempts,
        request_hash,
        base_sha: BASE_SHA.to_owned(),
        parent_sha: BASE_SHA.to_owned(),
    };
    let before_candidate_read: serde_json::Value = bootstrap
        .query_one(
            "SELECT jsonb_build_object('status',t.status::text,'head_sha',t.head_sha,'repair_count',t.repair_count,'model_usage',t.model_usage,'result',o.result,'hint_count',(SELECT count(*) FROM orchestrator.local_candidate_hints h WHERE h.operation_key=o.operation_key)) FROM orchestrator.tasks t JOIN orchestrator.task_operations o ON o.task_id=t.id WHERE t.id=$1 AND o.operation_key=$2",
            &[&task_id, &key],
        )
        .await
        .expect("snapshot task and operation before candidate read")
        .get(0);
    let loaded = store
        .load_local_candidate_hint(&lease, &expectation)
        .await
        .expect("load candidate hint bound to the expected operation")
        .expect("completed candidate operation has a hint");
    assert_eq!(loaded.operation_key, key);
    assert_eq!(loaded.task_id, task_id);
    assert_eq!(loaded.attempt, 0);
    assert_eq!(loaded.original_fencing_token, lease.fencing_token);
    assert_eq!(loaded.request_hash, request_hash);
    assert_eq!(loaded.base_sha, BASE_SHA);
    assert_eq!(loaded.parent_sha, BASE_SHA);
    assert_eq!(loaded.candidate_sha, candidate_sha);
    assert_eq!(loaded.model_tokens, 19);
    for mismatch in [
        {
            let mut value = expectation.clone();
            value.attempt = 1;
            value
        },
        {
            let mut value = expectation.clone();
            value.request_hash[0] ^= 1;
            value
        },
        {
            let mut value = expectation.clone();
            value.base_sha = "1111111111111111111111111111111111111111".to_owned();
            value
        },
        {
            let mut value = expectation.clone();
            value.parent_sha = "2222222222222222222222222222222222222222".to_owned();
            value
        },
    ] {
        assert!(matches!(
            store.load_local_candidate_hint(&lease, &mismatch).await,
            Err(StoreError::OperationConflict)
        ));
    }
    let after_candidate_read: serde_json::Value = bootstrap
        .query_one(
            "SELECT jsonb_build_object('status',t.status::text,'head_sha',t.head_sha,'repair_count',t.repair_count,'model_usage',t.model_usage,'result',o.result,'hint_count',(SELECT count(*) FROM orchestrator.local_candidate_hints h WHERE h.operation_key=o.operation_key)) FROM orchestrator.tasks t JOIN orchestrator.task_operations o ON o.task_id=t.id WHERE t.id=$1 AND o.operation_key=$2",
            &[&task_id, &key],
        )
        .await
        .expect("snapshot task and operation after candidate read")
        .get(0);
    assert_eq!(after_candidate_read, before_candidate_read);
    assert!(matches!(
        store
            .complete_implementation_with_candidate(&lease, key, candidate_sha, &result, 19)
            .await,
        Err(StoreError::OperationConflict)
    ));
    assert_eq!(
        store
            .get(task_id)
            .await
            .expect("read usage after replay")
            .model_tokens,
        19,
        "a completed operation must not add model usage twice"
    );

    let repair_parent_sha = "cccccccccccccccccccccccccccccccccccccccc";
    bootstrap
        .execute(
            "UPDATE orchestrator.tasks SET status='repairing', head_sha=$2, repair_count=1 WHERE id=$1",
            &[&task_id, &repair_parent_sha],
        )
        .await
        .expect("seed repairing task with the previous candidate as direct parent");
    let repair_task = store.get(task_id).await.expect("read repair task");
    let repair_key = test_implementation_operation_key(task_id, repair_task.attempts, "repairing");
    let repair_request_hash =
        mipsorcu_orchestrator::engine::request_hash(&repair_task, Stage::Implement);
    assert_eq!(
        store
            .prepare_operation(&lease, repair_key, "implement", &repair_request_hash)
            .await
            .expect("prepare repair implementation operation"),
        OperationStatus::NewlyPrepared
    );
    let repair_candidate_sha = "dddddddddddddddddddddddddddddddddddddddd";
    let mut repair_result = result.clone();
    repair_result["metadata"]["head_sha"] =
        serde_json::Value::String(repair_candidate_sha.to_owned());
    repair_result["model_tokens"] = serde_json::Value::from(7);
    store
        .complete_implementation_with_candidate(
            &lease,
            repair_key,
            repair_candidate_sha,
            &repair_result,
            7,
        )
        .await
        .expect("persist repair candidate with its direct parent hint");
    let repair_hint = bootstrap
        .query_one(
            "SELECT base_sha, parent_sha, candidate_sha, attempt FROM orchestrator.local_candidate_hints WHERE operation_key=$1",
            &[&repair_key],
        )
        .await
        .expect("inspect direct parent for repair candidate");
    assert_eq!(repair_hint.get::<_, String>(0), BASE_SHA);
    assert_eq!(repair_hint.get::<_, String>(1), repair_parent_sha);
    assert_eq!(repair_hint.get::<_, String>(2), repair_candidate_sha);
    assert_eq!(repair_hint.get::<_, i32>(3), 1);
    let repair_expectation = LocalCandidateHintExpectation {
        operation_key: repair_key,
        attempt: repair_task.attempts,
        request_hash: repair_request_hash,
        base_sha: BASE_SHA.to_owned(),
        parent_sha: repair_parent_sha.to_owned(),
    };
    let repair_hint_before_recovery = store
        .load_local_candidate_hint(&lease, &repair_expectation)
        .await
        .expect("read repair candidate before recovery")
        .expect("repair operation has a candidate hint");
    assert_eq!(
        repair_hint_before_recovery.candidate_sha,
        repair_candidate_sha
    );
    assert_eq!(
        repair_hint_before_recovery.original_fencing_token,
        lease.fencing_token
    );
    bootstrap
        .execute(
            "UPDATE orchestrator.execution_lease SET expires_at=clock_timestamp() - interval '1 second' WHERE singleton AND task_id=$1 AND fencing_token=$2",
            &[&task_id, &lease.fencing_token],
        )
        .await
        .expect("expire current candidate lease for recovery-bound read test");
    assert!(matches!(
        store
            .load_local_candidate_hint(&lease, &repair_expectation)
            .await,
        Err(StoreError::LeaseLost)
    ));
    let recovered_lease = store
        .recover(
            task_id,
            "candidate-recovery-worker",
            Duration::from_secs(30),
            &MockRecoveryVerifier {
                task_id,
                owner: lease.owner.clone(),
                fencing_token: lease.fencing_token,
            },
            &policy,
            &facts,
        )
        .await
        .expect("recover candidate task with a later fencing token");
    assert!(recovered_lease.fencing_token > lease.fencing_token);
    let state_before_recovered_read: serde_json::Value = bootstrap
        .query_one(
            "SELECT jsonb_build_object('status',t.status::text,'head_sha',t.head_sha,'repair_count',t.repair_count,'model_usage',t.model_usage,'result',o.result,'hint_count',(SELECT count(*) FROM orchestrator.local_candidate_hints h WHERE h.operation_key=o.operation_key)) FROM orchestrator.tasks t JOIN orchestrator.task_operations o ON o.task_id=t.id WHERE t.id=$1 AND o.operation_key=$2",
            &[&task_id, &repair_key],
        )
        .await
        .expect("snapshot recovered task before candidate read")
        .get(0);
    let repair_hint_after_recovery = store
        .load_local_candidate_hint(&recovered_lease, &repair_expectation)
        .await
        .expect("read old candidate under recovered lease")
        .expect("candidate hint remains available after recovery");
    assert_eq!(repair_hint_after_recovery, repair_hint_before_recovery);
    assert!(matches!(
        store
            .load_local_candidate_hint(&lease, &repair_expectation)
            .await,
        Err(StoreError::LeaseLost)
    ));
    let read_only_state: serde_json::Value = bootstrap
        .query_one(
            "SELECT jsonb_build_object('status',t.status::text,'head_sha',t.head_sha,'repair_count',t.repair_count,'model_usage',t.model_usage,'result',o.result,'hint_count',(SELECT count(*) FROM orchestrator.local_candidate_hints h WHERE h.operation_key=o.operation_key)) FROM orchestrator.tasks t JOIN orchestrator.task_operations o ON o.task_id=t.id WHERE t.id=$1 AND o.operation_key=$2",
            &[&task_id, &repair_key],
        )
        .await
        .expect("inspect state after reading recovered candidate hint")
        .get(0);
    assert_eq!(read_only_state, state_before_recovered_read);
    assert_eq!(read_only_state["status"], "repairing");
    assert_eq!(read_only_state["head_sha"], repair_parent_sha);
    assert_eq!(read_only_state["repair_count"], 1);
    assert_eq!(read_only_state["model_usage"], 26);
    assert_eq!(read_only_state["result"], repair_result);
    assert_eq!(read_only_state["hint_count"], 1);

    let row_security = bootstrap
        .query_one(
            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid='orchestrator.local_candidate_hints'::regclass",
            &[],
        )
        .await
        .expect("inspect local candidate RLS flags");
    assert!(row_security.get::<_, bool>(0));
    assert_dml_denied(
        bootstrap
            .execute(
                "UPDATE orchestrator.local_candidate_hints SET candidate_sha=$2 WHERE operation_key=$1",
                &[&key, &"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"],
            )
            .await,
        "UPDATE",
    );
    assert_dml_denied(
        bootstrap
            .execute(
                "DELETE FROM orchestrator.local_candidate_hints WHERE operation_key=$1",
                &[&key],
            )
            .await,
        "DELETE",
    );
    let immutable_hint = bootstrap
        .query_one(
            "SELECT count(*), min(candidate_sha) FROM orchestrator.local_candidate_hints WHERE operation_key=$1",
            &[&key],
        )
        .await
        .expect("verify rejected UPDATE/DELETE left candidate hint unchanged");
    assert_eq!(immutable_hint.get::<_, i64>(0), 1);
    assert_eq!(
        immutable_hint.get::<_, Option<String>>(1).as_deref(),
        Some(candidate_sha)
    );
    let paused = transition_task(
        &mut store,
        &recovered_lease,
        &policy,
        &facts,
        State::Paused,
        |record| record.checkpoint = Some(State::Repairing),
    )
    .await;
    assert_eq!(paused.state, State::Paused);
    store
        .release(&recovered_lease)
        .await
        .expect("release candidate test lease");
    exercise_oversized_candidate_read(bootstrap, database_url, &policy, &facts).await;
}

async fn exercise_oversized_candidate_read(
    bootstrap: &tokio_postgres::Client,
    database_url: &str,
    policy: &TrustedPolicy,
    facts: &ObservedFacts,
) {
    let task = new_task(9093, Uuid::new_v4());
    let task_id = task.task_id;
    let mut store = TaskStore::connect(database_url)
        .await
        .expect("connect oversized candidate test store");
    store
        .create(&task)
        .await
        .expect("create oversized candidate task");
    let lease = store
        .claim(
            task_id,
            "oversized-candidate-worker",
            Duration::from_secs(30),
            policy,
            facts,
        )
        .await
        .expect("claim oversized candidate task");
    transition_task(
        &mut store,
        &lease,
        policy,
        facts,
        State::Implementing,
        |record| record.assignee = Some("worker-a".to_owned()),
    )
    .await;
    let task_record = store.get(task_id).await.expect("read oversized test task");
    let key = test_implementation_operation_key(task_id, task_record.attempts, "implementing");
    let request_hash = request_hash(&task_record, Stage::Implement);
    let candidate_sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    bootstrap
        .execute(
            "INSERT INTO orchestrator.task_operations(operation_key,task_id,fencing_token,operation,request_hash,result) VALUES($1,$2,$3,'implement',$4,jsonb_build_object('padding',repeat('x',$5)))",
            &[
                &key,
                &task_id,
                &lease.fencing_token,
                &&request_hash[..],
                &i32::try_from(MAX_OPERATION_RESULT_BYTES + 128)
                    .expect("oversized fixture length fits PostgreSQL integer"),
            ],
        )
        .await
        .expect("seed oversized completed implementation result");
    bootstrap
        .execute(
            "INSERT INTO orchestrator.local_candidate_hints(operation_key,task_id,attempt,fencing_token,request_hash,base_sha,parent_sha,candidate_sha) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
            &[
                &key,
                &task_id,
                &i32::try_from(task_record.attempts)
                    .expect("candidate attempt fits PostgreSQL integer"),
                &lease.fencing_token,
                &&request_hash[..],
                &task_record.base_sha,
                &task_record.base_sha,
                &candidate_sha,
            ],
        )
        .await
        .expect("seed oversized candidate hint");

    let bounded_row = bootstrap
        .query_one(
            "SELECT COALESCE(octet_length(result::text),0) > $2, CASE WHEN result IS NULL OR octet_length(result::text) <= $2 THEN result END FROM orchestrator.task_operations WHERE operation_key=$1",
            &[&key, &i32::try_from(MAX_OPERATION_RESULT_BYTES).expect("limit fits PostgreSQL integer")],
        )
        .await
        .expect("inspect bounded transfer for oversized result");
    assert!(bounded_row.get::<_, bool>(0));
    assert_eq!(bounded_row.get::<_, Option<serde_json::Value>>(1), None);
    assert!(matches!(
        store
            .load_local_candidate_hint(
                &lease,
                &LocalCandidateHintExpectation {
                    operation_key: key,
                    attempt: task_record.attempts,
                    request_hash,
                    base_sha: task_record.base_sha.clone(),
                    parent_sha: task_record.base_sha,
                },
            )
            .await,
        Err(StoreError::InvalidRecord)
    ));
    let paused = transition_task(&mut store, &lease, policy, facts, State::Paused, |record| {
        record.checkpoint = Some(State::Implementing)
    })
    .await;
    assert_eq!(paused.state, State::Paused);
    store
        .release(&lease)
        .await
        .expect("release oversized candidate lease");
}

fn test_implementation_operation_key(task_id: Uuid, attempt: u32, state: &str) -> Uuid {
    let mut digest = Sha3_256::new();
    digest.update(task_id.as_bytes());
    digest.update(attempt.to_be_bytes());
    digest.update(state.as_bytes());
    digest.update(b"implement");
    Uuid::from_bytes(
        digest.finalize()[..16]
            .try_into()
            .expect("operation digest has at least 16 bytes"),
    )
}

fn assert_dml_denied(result: Result<u64, tokio_postgres::Error>, operation: &str) {
    match result {
        Ok(0) => {}
        Err(error)
            if error.code() == Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE) => {}
        Ok(changed) => panic!("candidate hint {operation} changed {changed} rows"),
        Err(error) => panic!("candidate hint {operation} failed unexpectedly: {error}"),
    }
}

async fn transition_task(
    store: &mut TaskStore,
    lease: &Lease,
    policy: &TrustedPolicy,
    facts: &ObservedFacts,
    to: State,
    mutate: impl FnOnce(&mut TaskRecord),
) -> TaskRecord {
    let current = store
        .get(lease.task_id)
        .await
        .expect("load task before transition");
    let mut proposed = current.clone();
    proposed.state = to;
    mutate(&mut proposed);
    domain::transition_from(&current, &mut proposed, to, policy, facts).unwrap_or_else(|error| {
        panic!(
            "construct state transition from fresh evidence: {:?} -> {:?}, repairs={}, assignee={:?}, head={:?}, PR={:?}, validation={}, checkpoint={:?}: {error:?}",
            current.state,
            to,
            current.attempts,
            current.assignee,
            current.head_sha,
            current.pull_request,
            current.validation_passed,
            current.checkpoint,
        )
    });
    store
        .save(lease, current.state, &proposed, policy, facts)
        .await
        .expect("persist state transition with current lease");
    proposed
}

async fn advance_to_merging(
    store: &mut TaskStore,
    lease: &Lease,
    policy: &TrustedPolicy,
    facts: ObservedFacts,
    pull_request: u64,
) -> ObservedFacts {
    let mut facts = advance_to_reviewing(store, lease, policy, facts, pull_request).await;
    facts.checks_passed = vec!["ci".to_owned()];
    facts.reviewer_approved = true;
    transition_task(store, lease, policy, &facts, State::Merging, |_| {}).await;
    facts
}

async fn advance_to_reviewing(
    store: &mut TaskStore,
    lease: &Lease,
    policy: &TrustedPolicy,
    mut facts: ObservedFacts,
    pull_request: u64,
) -> ObservedFacts {
    facts.approved_assignee = "worker-a".to_owned();
    let current = store
        .get(lease.task_id)
        .await
        .expect("read task before preparing merge stages");
    if current.state == State::Planning {
        transition_task(store, lease, policy, &facts, State::Implementing, |task| {
            task.assignee = Some("worker-a".to_owned());
        })
        .await;
    } else {
        assert_eq!(current.state, State::Implementing);
        assert_eq!(current.assignee.as_deref(), Some("worker-a"));
    }

    let head_sha = "abcdefabcdefabcdefabcdefabcdefabcdefabcd";
    facts.head_sha = head_sha.to_owned();
    transition_task(store, lease, policy, &facts, State::Validating, |task| {
        task.head_sha = Some(head_sha.to_owned());
    })
    .await;

    facts.validated_head_sha = Some(head_sha.to_owned());
    facts.pr_number = Some(pull_request);
    facts.pr_head_sha = Some(head_sha.to_owned());
    facts.pr_base_ref = Some(policy.base_ref.clone());
    facts.pr_base_sha = Some(BASE_SHA.to_owned());
    facts.ci = Some(domain::CiObservation {
        head_sha: head_sha.to_owned(),
        pull_request,
        status: domain::CiStatus::Passed,
    });
    transition_task(store, lease, policy, &facts, State::Reviewing, |task| {
        task.pull_request = Some(pull_request);
        task.validation_passed = true;
    })
    .await;

    facts
}

fn merged_closed_issue_facts(mut facts: ObservedFacts) -> ObservedFacts {
    facts.issue_open = false;
    facts.pr_merged = true;
    facts.base_sha = "dddddddddddddddddddddddddddddddddddddddd".to_owned();
    facts.merge_commit_sha = Some("cccccccccccccccccccccccccccccccccccccccc".to_owned());
    facts.base_contains_merge_commit = true;
    facts
}

struct MockRecoveryVerifier {
    task_id: Uuid,
    owner: String,
    fencing_token: i64,
}

impl RecoveryVerifier for MockRecoveryVerifier {
    fn verify_stopped(
        &self,
        task_id: Uuid,
        old_owner: &str,
        expired_fencing_token: i64,
    ) -> Option<serde_json::Value> {
        (task_id == self.task_id
            && old_owner == self.owner
            && expired_fencing_token == self.fencing_token)
            .then(|| serde_json::json!({"test_verifier_detail": "discard this value"}))
    }
}

fn new_task(issue_number: i64, idempotency_key: Uuid) -> NewTask {
    NewTask {
        task_id: Uuid::new_v4(),
        repository: "owner/repo".to_owned(),
        issue_number,
        base_sha: BASE_SHA.to_owned(),
        max_attempts: 4,
        execution_timeout: Duration::from_secs(600),
        model_budget: 100_000,
        idempotency_key,
    }
}

fn crash_fixture_policy_and_facts() -> (TrustedPolicy, ObservedFacts) {
    let policy = TrustedPolicy {
        base_ref: "main".to_owned(),
        base_sha: BASE_SHA.to_owned(),
        allowed_assignee: "worker-a".to_owned(),
        required_checks: vec!["ci".to_owned()],
        max_attempts: 4,
        max_runtime: Duration::from_secs(600),
        max_model_tokens: 100_000,
    };
    let facts = ObservedFacts {
        policy_base_ref: "main".to_owned(),
        policy_base_sha: BASE_SHA.to_owned(),
        issue_open: true,
        base_sha: BASE_SHA.to_owned(),
        ..ObservedFacts::default()
    };
    (policy, facts)
}

fn assert_isolated_loopback_database(url: &str) {
    let Some(rest) = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
    else {
        panic!("{TEST_DATABASE_URL} must use a postgres:// or postgresql:// URL");
    };
    assert!(
        !rest.contains(['?', '#']),
        "query and fragment are not allowed in test URL"
    );
    let (authority, database) = rest
        .split_once('/')
        .expect("test URL must include a database name");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    assert!(
        is_loopback_host(host_port),
        "integration tests require a loopback PostgreSQL host"
    );
    assert!(
        database.starts_with("orchestrator_test_") && !database.contains('%'),
        "integration tests require a dedicated orchestrator_test_* database"
    );
}

fn is_loopback_host(host_port: &str) -> bool {
    ["localhost", "127.0.0.1", "[::1]"].iter().any(|host| {
        host_port == *host
            || host_port
                .strip_prefix(&format!("{host}:"))
                .and_then(|port| port.parse::<u16>().ok())
                .is_some_and(|port| port != 0)
    })
}

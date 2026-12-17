use std::{
    io::Write,
    os::unix::net::{UnixListener, UnixStream},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

use serde_json::json;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::{
    agent::{AgentRequest, Cancellation},
    domain::{ObservedFacts, State, TrustedPolicy},
    engine::{ExecutionBudget, PostgresEngineStore, Stage, operation_key, request_hash},
    postgres::{Lease, NewTask, TaskStore},
    provider_protocol::ProviderProtocol,
    supervisor::{SupervisorError, tests},
};

/// Completes a prepared reservation while Docker create is awaiting its
/// response. The worker must reject the now-completed operation before start,
/// preserve the closed gate, and remove the never-started container.
pub(super) async fn completed_dispatch_does_not_start(
    url: &str,
    store: &mut TaskStore,
    control: &tokio_postgres::Client,
    recovered: &Lease,
    policy: &TrustedPolicy,
    facts: &ObservedFacts,
) {
    let mut recovered_task = store.get(recovered.task_id).await.unwrap();
    let recovered_state = recovered_task.state;
    crate::domain::transition(&mut recovered_task, State::Paused, policy, facts).unwrap();
    store
        .save(recovered, recovered_state, &recovered_task, policy, facts)
        .await
        .unwrap();
    store.release(recovered).await.unwrap();

    for (stage, state) in [
        (Stage::Plan, State::Planning),
        (Stage::Implement, State::Implementing),
        (Stage::Implement, State::Repairing),
        (Stage::Review, State::Reviewing),
    ] {
        assert_closed_gate_after_completion(url, store, control, policy, facts, stage, state).await;
    }
}

async fn assert_closed_gate_after_completion(
    url: &str,
    store: &mut TaskStore,
    control: &tokio_postgres::Client,
    policy: &TrustedPolicy,
    facts: &ObservedFacts,
    stage: Stage,
    state: State,
) {
    let task_id = Uuid::new_v4();
    let base_sha = policy.base_sha.to_ascii_lowercase();
    store
        .create(&NewTask {
            task_id,
            repository: format!("example/late-reservation-{task_id}"),
            issue_number: 1,
            base_sha: base_sha.clone(),
            max_attempts: i32::try_from(policy.max_attempts).unwrap(),
            execution_timeout: policy.max_runtime,
            model_budget: i64::try_from(policy.max_model_tokens).unwrap(),
            idempotency_key: Uuid::new_v4(),
        })
        .await
        .unwrap();
    let lease = store
        .claim(
            task_id,
            "late-revocation-fixture",
            Duration::from_secs(30),
            policy,
            facts,
        )
        .await
        .unwrap();

    // The disposable fixture supplies a distinct published head for Review and repair.
    const REVIEWED_HEAD: &str = "1111111111111111111111111111111111111111";
    let (source_sha, spec) = match (stage, state) {
        (Stage::Plan, State::Planning) => (base_sha.as_str(), super::CODEX_PLAN_PROBE),
        (Stage::Implement, State::Implementing) => {
            assert_eq!(control.execute(
                "UPDATE orchestrator.tasks SET status='implementing' WHERE id=$1 AND status='planning'",
                &[&task_id],
            ).await.unwrap(), 1);
            (base_sha.as_str(), super::CODEX_IMPLEMENT_ARTIFACT_PROBE)
        }
        (Stage::Implement, State::Repairing) => {
            assert_ne!(base_sha, REVIEWED_HEAD);
            assert_eq!(control.execute(
                r#"UPDATE orchestrator.tasks SET status='repairing', repair_count=1, head_sha=$2, pr_number=1,
                   validation_result='{"passed":true}'::jsonb WHERE id=$1 AND status='planning'"#,
                &[&task_id, &REVIEWED_HEAD],
            ).await.unwrap(), 1);
            (REVIEWED_HEAD, super::CODEX_IMPLEMENT_ARTIFACT_PROBE)
        }
        (Stage::Review, State::Reviewing) => {
            assert_ne!(base_sha, REVIEWED_HEAD);
            assert_eq!(control.execute(
                r#"UPDATE orchestrator.tasks SET status='reviewing', head_sha=$2, pr_number=1,
                   validation_result='{"passed":true}'::jsonb WHERE id=$1 AND status='planning'"#,
                &[&task_id, &REVIEWED_HEAD],
            ).await.unwrap(), 1);
            (REVIEWED_HEAD, super::CLAUDE_REVIEW_PROBE)
        }
        _ => unreachable!("fixture only exercises Plan, Implement, repair and Review"),
    };
    let (_root, mut worker, listener) = tests::workspace_test_worker_at_commit(task_id, source_sha);
    let worker_store = PostgresEngineStore::new(TaskStore::connect(url).await.unwrap());
    let fingerprint = worker_store
        .register_worker_supervisor_scope(&lease, &worker.lock)
        .await
        .unwrap();
    worker.authorization = super::WorkerAuthorization::Registered {
        store: worker_store,
        lease: lease.clone(),
        fingerprint,
    };
    worker
        .lock
        .pin_worker_docker_socket(&lease, &worker.config.daemon_socket)
        .unwrap();
    worker.config.operation_timeout = Duration::from_secs(15);

    let task = store.get(task_id).await.unwrap();
    assert_eq!(task.state, state);
    let request = AgentRequest {
        task_id,
        operation_id: operation_key(task_id, task.attempts, task.state, stage),
        attempt: task.attempts,
        role: spec.role,
        stage: spec.stage,
    };
    let command = std::sync::Arc::new(
        spec.protocol
            .prepare(request, "synthetic reserved dispatch")
            .unwrap(),
    );
    let request_hash = request_hash(&task, stage);
    assert!(matches!(
        store
            .prepare_operation(
                &lease,
                request.operation_id,
                crate::engine::stage_name(stage),
                &request_hash
            )
            .await
            .unwrap(),
        crate::postgres::OperationStatus::NewlyPrepared
    ));
    let dispatch =
        super::ProviderDispatch::for_test(&lease, &command, &base_sha, source_sha, &task, stage);
    assert_eq!(worker.verify_provider_dispatch(&dispatch).await, Ok(()));
    let wrong_operation_request = AgentRequest {
        operation_id: Uuid::new_v4(),
        ..request
    };
    let wrong_operation_command = std::sync::Arc::new(
        spec.protocol
            .prepare(wrong_operation_request, "synthetic reserved dispatch")
            .unwrap(),
    );
    let wrong_operation_dispatch = super::ProviderDispatch::for_test(
        &lease,
        &wrong_operation_command,
        &base_sha,
        source_sha,
        &task,
        stage,
    );
    assert_eq!(
        worker
            .verify_provider_dispatch(&wrong_operation_dispatch)
            .await,
        Err(SupervisorError::LeaseUnavailable),
        "an unreserved operation must not pass dispatch preflight"
    );
    let wrong_task_request = AgentRequest {
        task_id: Uuid::new_v4(),
        ..request
    };
    let wrong_task_command = std::sync::Arc::new(
        spec.protocol
            .prepare(wrong_task_request, "synthetic reserved dispatch")
            .unwrap(),
    );
    let wrong_task_dispatch = super::ProviderDispatch::for_test(
        &lease,
        &wrong_task_command,
        &base_sha,
        source_sha,
        &task,
        stage,
    );
    assert_eq!(
        worker.verify_provider_dispatch(&wrong_task_dispatch).await,
        Err(SupervisorError::InvalidConfiguration),
        "a different task identity must be rejected before Docker"
    );
    if matches!(state, State::Repairing | State::Reviewing) {
        let expected_status = if state == State::Repairing {
            "repairing"
        } else {
            "reviewing"
        };
        // Leave the reservation, fence, state, and attempt unchanged while
        // introducing a stale head in the current task row.
        for (head_sha, verdict) in [
            (base_sha.as_str(), Err(SupervisorError::LeaseUnavailable)),
            (REVIEWED_HEAD, Ok(())),
        ] {
            assert_eq!(
                control
                    .execute(
                        "UPDATE orchestrator.tasks SET head_sha=$2 WHERE id=$1 AND status::text=$3",
                        &[&task_id, &head_sha, &expected_status],
                    )
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(worker.verify_provider_dispatch(&dispatch).await, verdict);
        }
    } else if state == State::Implementing {
        assert_eq!(control.execute(
            "UPDATE orchestrator.tasks SET base_sha=$2 WHERE id=$1 AND status='implementing'",
            &[&task_id, &REVIEWED_HEAD],
        ).await.unwrap(), 1);
        assert_eq!(
            worker.verify_provider_dispatch(&dispatch).await,
            Err(SupervisorError::LeaseUnavailable),
            "a base revision change must revoke the pending dispatch"
        );
        assert_eq!(control.execute(
            "UPDATE orchestrator.tasks SET base_sha=$2 WHERE id=$1 AND status='implementing'",
            &[&task_id, &base_sha],
        ).await.unwrap(), 1);
    }
    let cli_id = match spec.protocol {
        ProviderProtocol::Codex => command.codex_invocation_id().unwrap().to_string(),
        ProviderProtocol::Claude => command.claude_session_id().unwrap().to_owned(),
        ProviderProtocol::DeepSeekHarness => unreachable!("fixture does not dispatch DeepSeek"),
    };
    let expected_command = [spec.mode.to_owned(), cli_id];

    let id = "c".repeat(64);
    let gate_path = worker
        .config
        .state_directory
        .join(format!(".mipsorcu-gate-{}", request.operation_id));
    let gate_path_for_assert = gate_path.clone();
    let source = worker.config.source.path().to_path_buf();
    let workspace = worker.config.workspace.clone();
    let (create_seen_tx, create_seen_rx) = oneshot::channel();
    let (allow_create_tx, allow_create_rx) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        serve_revoked_dispatch(
            listener,
            id,
            source,
            workspace,
            expected_command,
            spec.capture_implementation,
            spec.runtime_directory,
            gate_path,
            create_seen_tx,
            allow_create_rx,
        )
    });

    let run = worker.run_offline_provider_dispatch(
        &dispatch,
        ExecutionBudget {
            remaining_runtime: Duration::from_secs(20),
            remaining_model_tokens: 10,
        },
        Cancellation::default(),
    );
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(7), create_seen_rx)
            .await
            .expect("Docker create must arrive within the test bound")
            .expect("fake Docker server must signal create");
        store
            .complete_operation(
                &lease,
                request.operation_id,
                &json!({"fixture": "completed before start"}),
                0,
            )
            .await
            .unwrap();
        allow_create_tx
            .send(())
            .expect("fake Docker server is waiting to answer create");
    };
    let (result, ()) = tokio::join!(run, revoke);
    assert_eq!(result, Err(SupervisorError::LeaseUnavailable));

    let (requests, gate_was_closed) = server.join().expect("fake Docker server must finish");
    assert!(
        gate_was_closed,
        "completed reservation must leave gate unopened"
    );
    assert!(
        requests
            .iter()
            .any(|request| request == &("POST".into(), "/containers/create".into())),
        "fixture must cross the create boundary before revocation"
    );
    assert!(
        !requests
            .iter()
            .any(|(method, path)| method == "POST" && path.ends_with("/start")),
        "a completed reservation must prevent container start"
    );
    assert!(
        requests.iter().any(|(method, path)| method == "DELETE"
            && path.starts_with(&format!("/containers/{}?", "c".repeat(64)))),
        "the never-started container must be deleted"
    );
    assert!(
        !gate_path_for_assert.exists(),
        "confirmed cleanup must remove the closed gate"
    );
    let mut task = store.get(task_id).await.unwrap();
    let mut pause_facts = facts.clone();
    if matches!(state, State::Repairing | State::Reviewing) {
        pause_facts.head_sha = REVIEWED_HEAD.to_owned();
        pause_facts.pr_head_sha = Some(REVIEWED_HEAD.to_owned());
        pause_facts.pr_number = Some(1);
    }
    crate::domain::transition(&mut task, State::Paused, policy, &pause_facts).unwrap();
    store
        .save(&lease, state, &task, policy, &pause_facts)
        .await
        .unwrap();
    store.release(&lease).await.unwrap();
}

#[allow(clippy::too_many_arguments)]
fn serve_revoked_dispatch(
    listener: UnixListener,
    id: String,
    source: std::path::PathBuf,
    workspace: std::path::PathBuf,
    expected_command: [String; 2],
    workspace_writable: bool,
    runtime_directory: &'static str,
    gate_path: std::path::PathBuf,
    create_seen: oneshot::Sender<()>,
    allow_create: Receiver<()>,
) -> (Vec<(String, String)>, bool) {
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut requests = Vec::new();
    let mut create_seen = Some(create_seen);
    let mut gate_was_closed = false;
    let expected_directory = if workspace_writable {
        "/workspace"
    } else {
        "/source"
    };
    let mut labels = None;
    let mut deleted = false;
    loop {
        let (stream, _) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(error) => panic!("fake Docker accept failed: {error}"),
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("bounded fake Docker request read");
        let (method, path, body) = tests::read_http_request_body(stream.try_clone().unwrap());
        requests.push((method.clone(), path.clone()));
        let observing_removal =
            deleted && method == "GET" && path == format!("/containers/{id}/json");
        let (status, response_body) = match (method.as_str(), path.as_str()) {
            ("POST", "/containers/create") => {
                let create: serde_json::Value =
                    serde_json::from_slice(&body).expect("parse Docker create body");
                assert_eq!(create["Cmd"], json!(expected_command));
                assert_eq!(create["WorkingDir"], expected_directory);
                assert_eq!(create["HostConfig"]["NetworkMode"], "none");
                assert_eq!(
                    create["HostConfig"]["Tmpfs"],
                    json!({(runtime_directory): "rw,noexec,nosuid,nodev,size=8m,mode=0700"})
                );
                let mounts = create["HostConfig"]["Mounts"].as_array().unwrap();
                for (target, path, writable) in [
                    ("/source", &source, false),
                    ("/workspace", &workspace, workspace_writable),
                ] {
                    let mount = mounts
                        .iter()
                        .find(|mount| mount["Target"] == target)
                        .unwrap();
                    assert_eq!(mount["Source"], path.to_str().unwrap());
                    assert_eq!(mount["ReadOnly"], !writable);
                }
                let parsed_labels: std::collections::BTreeMap<String, String> =
                    serde_json::from_value(create["Labels"].clone())
                        .expect("read Docker intent labels");
                labels = Some(parsed_labels);
                create_seen
                    .take()
                    .expect("only one create request")
                    .send(())
                    .expect("test must await create");
                allow_create
                    .recv_timeout(Duration::from_secs(10))
                    .expect("test must complete reservation before create response");
                gate_was_closed = std::fs::read(&gate_path)
                    .expect("gate retained through create")
                    .is_empty();
                ("201 Created", json!({"Id": id}).to_string().into_bytes())
            }
            ("GET", path) if path == format!("/containers/{id}/json") => {
                if deleted {
                    ("404 Not Found", Vec::new())
                } else {
                    let mut inspect = tests::full_inspect(
                        &id,
                        labels.as_ref().expect("create request supplied labels"),
                        &source,
                        &workspace,
                        &gate_path,
                    );
                    inspect["Config"]["Entrypoint"] = json!(super::OFFLINE_PROBE_ENTRYPOINT);
                    inspect["Config"]["Env"] = json!(["PATH=/usr/local/bin:/usr/bin:/bin"]);
                    inspect["Config"]["WorkingDir"] = json!(expected_directory);
                    inspect["Config"]["Cmd"] = json!(expected_command);
                    inspect["HostConfig"]["Mounts"][1]["ReadOnly"] = json!(!workspace_writable);
                    inspect["Mounts"][1]["RW"] = json!(workspace_writable);
                    inspect["HostConfig"]["Tmpfs"] = json!({
                        (runtime_directory): "rw,noexec,nosuid,nodev,size=8m,mode=0700"
                    });
                    (
                        "200 OK",
                        serde_json::to_vec(&inspect).expect("serialize container inspect"),
                    )
                }
            }
            ("DELETE", path) if path.starts_with(&format!("/containers/{id}?")) => {
                deleted = true;
                ("204 No Content", Vec::new())
            }
            _ => panic!("unexpected fake Docker request: {method} {path}"),
        };
        write_response(stream, status, &response_body);
        if observing_removal {
            return (requests, gate_was_closed);
        }
    }
}

fn write_response(mut stream: UnixStream, status: &str, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .expect("write fake Docker response headers");
    stream
        .write_all(body)
        .expect("write fake Docker response body");
}

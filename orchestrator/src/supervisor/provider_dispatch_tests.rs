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
    agent::{AgentRequest, AgentRole, AgentStage, Cancellation},
    domain::{ObservedFacts, State, TrustedPolicy},
    engine::{ExecutionBudget, PostgresEngineStore, Stage, operation_key, request_hash},
    postgres::{Lease, NewTask, TaskStore},
    provider_protocol::ProviderProtocol,
    supervisor::{SupervisorError, tests},
};

/// Completes a prepared Plan reservation while Docker create is awaiting its
/// response. The worker must reject the now-completed operation before start,
/// preserve the closed gate, and remove the never-started container.
pub(super) async fn completed_plan_does_not_start(
    url: &str,
    store: &mut TaskStore,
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

    let (_root, mut worker, listener) = tests::workspace_test_worker_at_commit(task_id, &base_sha);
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
    assert_eq!(task.state, State::Planning);
    let request = AgentRequest {
        task_id,
        operation_id: operation_key(task_id, task.attempts, task.state, Stage::Plan),
        attempt: task.attempts,
        role: AgentRole::Implementer,
        stage: AgentStage::Plan,
    };
    let command = std::sync::Arc::new(
        ProviderProtocol::Codex
            .prepare(request, "synthetic reserved plan")
            .unwrap(),
    );
    let request_hash = request_hash(&task, Stage::Plan);
    assert!(matches!(
        store
            .prepare_operation(&lease, request.operation_id, "plan", &request_hash)
            .await
            .unwrap(),
        crate::postgres::OperationStatus::NewlyPrepared
    ));
    let dispatch = super::ProviderDispatch::for_test(&lease, &command, &base_sha, &base_sha, &task);
    let invocation_id = command.codex_invocation_id().unwrap().to_string();

    let id = "c".repeat(64);
    let gate_path = worker
        .config
        .state_directory
        .join(format!(".mipsorcu-gate-{}", request.operation_id));
    let gate_path_for_assert = gate_path.clone();
    let source = worker.config.source.path().to_path_buf();
    let workspace = worker.config.workspace.clone();
    let state = worker.config.state_directory.clone();
    let (create_seen_tx, create_seen_rx) = oneshot::channel();
    let (allow_create_tx, allow_create_rx) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        serve_revoked_dispatch(
            listener,
            id,
            source,
            workspace,
            state,
            request.operation_id,
            invocation_id,
            gate_path,
            create_seen_tx,
            allow_create_rx,
        )
    });

    let run = worker.run_offline_codex_plan_dispatch(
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
}

#[allow(clippy::too_many_arguments)]
fn serve_revoked_dispatch(
    listener: UnixListener,
    id: String,
    source: std::path::PathBuf,
    workspace: std::path::PathBuf,
    state: std::path::PathBuf,
    operation_id: Uuid,
    invocation_id: String,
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
                        &state.join(format!(".mipsorcu-gate-{operation_id}")),
                    );
                    inspect["Config"]["Entrypoint"] = json!(super::OFFLINE_PROBE_ENTRYPOINT);
                    inspect["Config"]["Env"] = json!(["PATH=/usr/local/bin:/usr/bin:/bin"]);
                    inspect["Config"]["WorkingDir"] = json!("/source");
                    inspect["Config"]["Cmd"] = json!(["offline-codex-plan-worker", invocation_id]);
                    inspect["HostConfig"]["Tmpfs"] = json!({
                        "/run/mipsorcu/codex": "rw,noexec,nosuid,nodev,size=8m,mode=0700"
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

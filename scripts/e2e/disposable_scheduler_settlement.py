"""Real scheduler-to-operator CLI settlement in the disposable loopback stack."""
import json
import subprocess
import threading
import time
import uuid
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path

POSITIVE = "monthly_hash_chain_verify"
NEGATIVE = "monthly_signature_verify"
TARGETS = {POSITIVE, NEGATIVE}
PREFIX = "/rest/v1/rpc/"
SCOPE_ENV = "MIPSORCU_SCHEDULER_RECOVERY_SCOPE"


def require(condition, label):
    if not condition:
        raise RuntimeError(f"disposable scheduler settlement: {label}")


class SchedulerSettlementFault:
    """Intercept only selected requests before PostgREST; never fabricate evidence."""

    def __init__(self):
        self.lock = threading.Lock()
        self.claimed = {}
        self.released = {}
        self.faults = {}
        self.fault_hits = dict.fromkeys(TARGETS, 0)
        self.settlements = []

    def disposition(self, method, route, body):
        if method != "POST" or not route.startswith(PREFIX):
            return None
        name = route.removeprefix(PREFIX)
        if name not in (
            "rpc_acquire_scheduler_lock",
            "rpc_complete_scheduler_run",
            "rpc_append_audit_event_with_ledger",
        ):
            return None
        params = json.loads(body)
        if name == "rpc_acquire_scheduler_lock":
            # Keep all other scheduler jobs outside this experiment. A denied
            # acquisition must not be forwarded or create a real run.
            if params.get("p_job_name") not in TARGETS:
                return 200, {"acquired": False, "fencing_token": None}
        elif (
            name == "rpc_complete_scheduler_run"
            and params.get("p_job_name") == POSITIVE
            and params.get("p_outcome") == "completed"
        ):
            with self.lock:
                self.fault_hits[POSITIVE] += 1
                self.faults[POSITIVE] = (
                    params["p_owner_id"], params["p_fencing_token"]
                )
            return 503, {"code": "disposable_completion_unavailable"}
        elif name == "rpc_append_audit_event_with_ledger":
            payload = params.get("p_payload", {})
            if (
                params.get("p_action") == "scheduler_job_completed"
                and params.get("p_entry_type") == "scheduler_job_completed"
                and payload.get("job_name") == NEGATIVE
            ):
                with self.lock:
                    self.fault_hits[NEGATIVE] += 1
                    self.faults[NEGATIVE] = (
                        payload["scheduler_owner_id"], payload["scheduler_generation"]
                    )
                return 503, {"code": "disposable_completion_evidence_unavailable"}
        return None

    def observed(self, method, route, request_body, status, response_body):
        if method != "POST" or not route.startswith(PREFIX):
            return
        name = route.removeprefix(PREFIX)
        if name not in (
            "rpc_acquire_scheduler_lock",
            "rpc_release_scheduler_lock",
            "rpc_scheduler_reconcile_verified",
        ):
            return
        params = json.loads(request_body)
        with self.lock:
            if name == "rpc_scheduler_reconcile_verified":
                # Synthetic request only; retain it in process memory for the
                # independent unprivileged-role denial check, never print it.
                self.settlements.append((params, status))
            elif params.get("p_job_name") in TARGETS and status == 200:
                job = params["p_job_name"]
                response = json.loads(response_body)
                if name == "rpc_acquire_scheduler_lock" and response.get("acquired") is True:
                    require(job not in self.claimed, "duplicate server acquisition")
                    self.claimed[job] = (
                        params["p_owner_id"], response["fencing_token"]
                    )
                elif name == "rpc_release_scheduler_lock" and response is True:
                    self.released[job] = (
                        params["p_owner_id"], params["p_fencing_token"]
                    )

    def ready(self):
        with self.lock:
            return (
                set(self.claimed) == TARGETS
                and self.claimed == self.released == self.faults
                and all(count == 1 for count in self.fault_hits.values())
            )

    def matches_run(self, job, run):
        with self.lock:
            return self.claimed.get(job) == (
                run.get("owner_id"), run.get("fencing_token")
            )


def call(env, job, command, *, expect=0, confirm=True, error=None):
    args = [
        "mipsorcu", "scheduler", command, "--job", job, "--format", "json"
    ]
    if command == "recovery-settle" and confirm:
        args.append("--confirm")
    result = subprocess.run(
        args, env=env, capture_output=True, timeout=30, check=False
    )
    require(result.returncode == expect, f"{command} returned unexpected status ({job})")
    if expect != 0:
        require(not result.stdout, f"{command} emitted output on failure")
        if error is not None:
            require(error.encode() in result.stderr, f"{command} refused for the wrong reason")
        return
    return json.loads(result.stdout)


def request(port, bearer, method, route, body=None):
    headers = {"Authorization": f"Bearer {bearer}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body).encode()
    with closing(HTTPConnection("127.0.0.1", port, timeout=10)) as connection:
        connection.request(method, route, body=body, headers=headers)
        response = connection.getresponse()
        payload = response.read(1024 * 1024 + 1)
        require(len(payload) <= 1024 * 1024, "oversized PostgREST response")
        return response.status, json.loads(payload)


def run_suite(config, app_env, scratch, fault, rest_port):
    # This same private directory survives the actual server shutdown until
    # the operator CLI returns. Production configuration is never inherited.
    scope_dir = Path(scratch).resolve() / "recovery"
    scope_dir.mkdir(mode=0o700)
    scope = scope_dir / "scope"
    operator_env = app_env | {SCOPE_ENV: str(scope)}
    server_env = operator_env | {
        "MIPSORCU_SCHEDULER_ENABLED": "true",
        "MIPSORCU_SCHEDULER_STARTUP_DELAY_SECONDS": "0",
        "MIPSORCU_SCHEDULER_POLL_INTERVAL_SECONDS": "1",
        "MIPSORCU_ARCHIVE_BACKEND": "local_dummy",
        "MIPSORCU_ARCHIVE_LOCAL_DIR": str(scope_dir / "archive"),
        "MIPSORCU_TIMESTAMPING_PROVIDER": "local_dummy",
    }
    server = subprocess.Popen(
        ["mipsorcu", "server"], env=server_env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            require(server.poll() is None, "scheduler server exited prematurely")
            if fault.ready():
                break
            time.sleep(0.2)
        require(fault.ready(), "both independently observed holds did not occur")
        require(scope.is_file(), "server did not create the recovery scope")
        # The scheduler tasks have ended but the *process* still owns the scope.
        call(operator_env, POSITIVE, "recovery-settle", expect=2,
             error="scheduler_recovery_scope_busy")
        require(not fault.settlements, "settlement attempted while server alive")
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
                raise RuntimeError("disposable scheduler server did not stop gracefully")
    require(server.poll() is not None, "scheduler process not reaped")

    service = app_env["MIPSORCU_SUPABASE_SERVICE_ROLE_KEY"]
    def head():
        code, rows = request(
            rest_port, service, "GET",
            "/ledger_chain_state?select=last_sequence_no,last_entry_hash&chain_id=eq.global"
        )
        require(code == 200 and isinstance(rows, list) and len(rows) == 1,
                "independent chain head unavailable")
        return rows[0]

    initial = head()
    held = {}
    for job in sorted(TARGETS):
        status = call(operator_env, job, "recovery-status")
        require(status["outcome"] == "reconciliation_required", "expected held run")
        require(status["release_authorized"] is False and status["retry_authorized"] is False,
                "status unexpectedly authorized execution")
        run = status["snapshot"]["run"]
        lease = status["snapshot"]["lease"]
        require(run["status"] == "started" and lease["owner_id"] is None,
                "run was not held after genuine lease release")
        require(fault.matches_run(job, run), "held identity did not match actual server")
        held[job] = run

    positive = call(operator_env, POSITIVE, "recovery-evidence")
    negative = call(operator_env, NEGATIVE, "recovery-evidence")
    require(
        positive["completion_evidence"] == "signed_completion_and_observed_chain_verified"
        and positive["verified_record"] is not None
        and negative["completion_evidence"] == "exact_completion_record_absent"
        and negative["verified_record"] is None,
        "completion evidence did not distinguish the two real faults",
    )
    for report in (positive, negative):
        require(report["release_authorized"] is False and report["retry_authorized"] is False,
                "read-only evidence authorized a release")
    require(head() == initial, "read-only observation changed ledger head")

    no_scope = {key: value for key, value in operator_env.items() if key != SCOPE_ENV}
    call(no_scope, POSITIVE, "recovery-settle", expect=2,
         error="scheduler_recovery_scope_not_configured")
    call(operator_env, POSITIVE, "recovery-settle", expect=2, confirm=False, error="--confirm")
    call(operator_env, NEGATIVE, "recovery-settle", expect=2,
         error="scheduler recovery signed completion not verified")
    require(head() == initial and not fault.settlements, "rejected evidence reached a mutation")
    require(call(operator_env, NEGATIVE, "recovery-status")["snapshot"]["run"] == held[NEGATIVE],
            "missing-proof hold changed")

    # The isolated server is stopped and this test owns its private scope.
    # A signed completion is not evidence of receiving its append receipt.
    marker = scope_dir / (f".mipsorcu-ack-{held[POSITIVE]['owner_id']}-"
                          f"{held[POSITIVE]['fencing_token']}.commit")
    require(marker.is_file() and marker.stat().st_size == 32,
            "validated completion did not persist its commit marker")
    held_marker = marker.with_suffix(".test-held")
    marker.rename(held_marker)
    try:
        call(operator_env, POSITIVE, "recovery-settle", expect=2,
             error="scheduler_ack_missing")
        require(head() == initial and not fault.settlements,
                "missing ACK reached a mutation")
    finally:
        held_marker.rename(marker)
    settled = call(operator_env, POSITIVE, "recovery-settle")
    require(settled["outcome"] == "reconciled_completed"
            and settled["job_name"] == POSITIVE
            and settled["previous_process_stopped"] is True
            and settled["external_side_effects_applicable"] is False
            and settled["old_slot_retry_authorized"] is False,
            "settlement receipt is not exact")
    after = head()
    require(after["last_sequence_no"] == initial["last_sequence_no"] + 1
            and settled["sequence_no"] == after["last_sequence_no"]
            and after["last_entry_hash"] == "\\x" + settled["entry_hash"],
            "settlement did not append exactly one signed ledger entry")
    current = call(operator_env, POSITIVE, "recovery-status")
    require(current["outcome"] == "terminal_run_observed"
            and current["snapshot"]["run"]["status"] == "completed"
            and current["snapshot"]["run"]["owner_id"] == held[POSITIVE]["owner_id"]
            and current["snapshot"]["run"]["fencing_token"] == held[POSITIVE]["fencing_token"],
            "settlement did not close the exact held run")
    call(operator_env, POSITIVE, "recovery-settle", expect=2,
         error="scheduler recovery scope does not prove the held run stopped")
    require(len(fault.settlements) == 1 and fault.settlements[0][1] == 200,
            "settlement mutation was replayed or failed upstream")
    require(head() == after, "repeat settlement appended a record")

    # Reuse the exact synthetic request against actual PostgREST with the
    # ordinary authenticated token. A product-side argument error is not enough.
    code, _ = request(
        rest_port, config["owner"], "POST", "/rpc/rpc_scheduler_reconcile_verified",
        fault.settlements[0][0],
    )
    require(code in (401, 403), "authenticated role could enter settlement RPC")

    # The real scheduler acquisition procedure must reject the old slot.
    code, rejected = request(
        rest_port, service, "POST", "/rpc/rpc_acquire_scheduler_lock",
        {"p_job_name": POSITIVE, "p_owner_id": str(uuid.uuid4()),
         "p_scheduled_at": held[POSITIVE]["scheduled_at"], "p_ttl_seconds": 3600},
    )
    require(code == 200 and rejected == {"acquired": False, "fencing_token": None},
            "settled slot was eligible to replay")
    require(head() == after, "old slot attempt changed ledger head")

    verification = subprocess.run(
        ["mipsorcu", "auditor", "verify", "--from-sequence", "1",
         "--to-sequence", str(after["last_sequence_no"]), "--format", "json"],
        env=operator_env, capture_output=True, check=False, timeout=30,
    )
    report = json.loads(verification.stdout)
    require(verification.returncode == 0 and report["valid"] is True
            and report["checked_count"] == after["last_sequence_no"],
            "actual auditor did not verify the reconciliation entry")
    return {
        "positive": held[POSITIVE], "negative": held[NEGATIVE],
        "completion": positive["verified_record"], "settled": settled,
    }

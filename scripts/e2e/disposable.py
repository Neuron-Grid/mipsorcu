"""Run product checks inside a disposable, loopback-only Docker network namespace."""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, suppress
from functools import partial
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

POSTGRES = "public.ecr.aws/supabase/postgres@sha256:c141fd17ac6a76c4323e90b3aee8ff1a23d2e89e547c2b963cfadc309c079cc2"
POSTGREST = "public.ecr.aws/supabase/postgrest@sha256:1347d7552b88f17832912c06afbf7c43209af6eeeb60834b04aae12c9bd9d5cc"
AUTH = "public.ecr.aws/supabase/gotrue@sha256:1736a63078f5922b198c4cbe50f80ab9a2d3b54fe8b7b6cfb2e9dc5dbbc12c6b"
BASE = "debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
LOOPBACK = "127.0.0.1"
APP_PORT = 3000
REST_PORT = 3001
API_PORT = 54321
JWKS_ROUTE = "/auth/v1/.well-known/jwks.json"
INPUTS = Path("/inputs")
LABEL = "mipsorcu.disposable-e2e"
CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
AUTH_FAILURE_SCENARIOS = (
    "01-no-auth.sh",
    "02-invalid-jwt.sh",
    "03-cross-user.sh",
    "04-non-auditor-audit-api.sh",
)
AUDITOR_BOUNDARY_ROUTES = (
    "/audit/v1/secrets",
    "/audit/v1/audit-events",
    "/audit/v1/ledger-entries",
    "/audit/v1/integrity-status",
    "/audit/v1/verification/hash-chain",
    "/audit/v1/verification/signatures",
    "/audit/v1/verification/monthly-digest?year_month=2026-05",
    "/audit/v1/verification/failures?period_start=2000-01-01T00:00:00Z&period_end=2100-01-01T00:00:00Z",
    "/audit/v1/verification/summary?period_start=2000-01-01T00:00:00Z&period_end=2100-01-01T00:00:00Z",
)
AUDITOR_BOUNDARY_READ_RPCS = {
    "rpc_audit_ui_secret_inventory",
    "rpc_audit_ui_audit_events",
    "rpc_audit_ui_ledger_entries",
    "rpc_audit_ui_integrity_status",
    "rpc_audit_ui_verification_failures",
    "rpc_verify_ledger_hash_chain",
    "rpc_export_ledger_verification_materials",
    "rpc_audit_report_summary",
    "rpc_fetch_monthly_digest_for_verification",
}


def checked(stage, command, *, env=None, data=None, timeout=30, visible=False):
    try:
        return subprocess.run(
            command,
            env=env,
            input=data,
            check=True,
            timeout=timeout,
            stdout=None if visible else subprocess.PIPE,
            stderr=None if visible else subprocess.PIPE,
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f"{stage} failed") from error


def eventually(stage, probe):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            if probe():
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{stage} did not become ready")


def local_docker():
    overrides = (
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
    )
    if any(name in os.environ for name in overrides):
        raise RuntimeError("ambient Docker connection overrides are forbidden")
    docker = shutil.which("docker")
    if docker is None:
        raise RuntimeError("Docker CLI is unavailable")
    endpoint = (
        checked(
            "read Docker context",
            [docker, "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
        )
        .decode()
        .strip()
    )
    if not endpoint.startswith("unix:///") or not stat.S_ISSOCK(
        os.stat(endpoint[7:]).st_mode
    ):
        raise RuntimeError("Docker must use a local Unix socket")
    return [docker, "--host", endpoint]


def create_container(
    docker, cleanup, run_id, role, image, network, options, env, command
):
    name = f"mipsorcu-e2e-{run_id}-{role}"
    inspect_fields = (
        "{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.HostConfig.NetworkMode}}|"
        "{{len .HostConfig.PortBindings}}|{{.HostConfig.Privileged}}|"
        "{{.HostConfig.ReadonlyRootfs}}|{{.Config.User}}|"
        "{{.HostConfig.Memory}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.PidsLimit}}|"
        '{{.HostConfig.LogConfig.Type}}|{{with index .HostConfig "Tmpfs"}}{{json .}}{{else}}{}{{end}}|'
        "{{range .Mounts}}{{.Type}}:{{.Destination}}:{{.RW}},{{end}}|"
        '{{index .Config.Labels "mipsorcu.disposable-e2e"}}'
    )

    def identity():
        record = checked(
            f"inspect owned {role} container",
            [*docker, "inspect", "--format", inspect_fields, name],
        )
        return record.decode().strip().split("|")

    def remove():
        current = (
            subprocess.run(
                [
                    *docker,
                    "container",
                    "ls",
                    "--all",
                    "--quiet",
                    "--no-trunc",
                    "--filter",
                    f"name=^/{name}$",
                    "--filter",
                    f"label={LABEL}={run_id}",
                ],
                capture_output=True,
                check=True,
                timeout=20,
            )
            .stdout.decode()
            .strip()
        )
        if current:
            if not CONTAINER_ID.fullmatch(current):
                raise RuntimeError(
                    "invalid disposable container identity during cleanup"
                )
            checked(
                "remove disposable container",
                [*docker, "rm", "-fv", current],
                timeout=30,
            )

    cleanup.callback(remove)
    args = [
        *docker,
        "create",
        "--pull=never",
        "--name",
        name,
        "--label",
        f"{LABEL}={run_id}",
        "--network",
        network,
        "--security-opt",
        "no-new-privileges",
        "--cap-drop",
        "ALL",
        "--memory",
        "768m",
        "--cpus",
        "1",
        "--pids-limit",
        "128",
        "--log-driver",
        "none",
        *options,
    ]
    for key in env:
        args.extend(["-e", key])
    base_env = {"PATH": os.environ.get("PATH", os.defpath)}
    container = (
        checked(f"create {role}", [*args, image, *command], env=base_env | env)
        .decode()
        .strip()
    )
    users = {
        "postgres": "",
        "postgrest": "65534:65534",
        "auth": "65534:65534",
        "runner": f"{os.getuid()}:{os.getgid()}",
    }
    tmpfs = {
        "postgres": {"/db": "rw,nosuid,nodev,size=512m"},
        "runner": {"/tmp": "rw,nosuid,nodev,mode=1777,size=64m"},
    }
    expected = [
        container,
        f"/{name}",
        image,
        network,
        "0",
        "false",
        "false" if role == "postgres" else "true",
        users[role],
        str(768 * 1024 * 1024),
        "1000000000",
        "128",
        "none",
        json.dumps(tmpfs.get(role, {}), separators=(",", ":")),
        "bind:/inputs:false," if role == "runner" else "",
        run_id,
    ]
    if not CONTAINER_ID.fullmatch(container) or identity() != expected:
        raise RuntimeError(
            f"{role} container has unexpected identity or network configuration"
        )
    checked(f"start {role}", [*docker, "start", container])
    return container


def derive_public_key(docker, runner, config):
    result = checked(
        "derive test ledger public key",
        runner_command(docker, runner, "_public_key"),
        data=json.dumps(config).encode(),
    )
    key = json.loads(result)["public_key_hex"]
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise RuntimeError("invalid test ledger public key")
    return key


def runner_command(docker, runner, *args):
    return [
        *docker,
        "exec",
        "-i",
        runner,
        "python3",
        "-B",
        "/inputs/disposable.py",
        *args,
    ]


def bootstrap_disposable_signing_key(docker, runner, psql, config, public_key):
    """Exercise the actual initial-key command only against the owned empty DB."""
    def state():
        return checked(
            "read disposable ledger bootstrap state", psql,
            data=b"""SELECT count(*) FROM public.ledger_entries;
SELECT count(*) FROM public.ledger_chain_state;
SELECT count(*) FROM public.ledger_chain_state WHERE chain_id='global'
 AND last_sequence_no=0 AND last_entry_hash=decode(repeat('00',32),'hex');
SELECT count(*) FROM public.ledger_signing_public_keys;
SELECT key_version, encode(public_key,'hex'), algorithm, status,
 created_at IS NOT NULL, activated_at IS NOT NULL, retired_at IS NULL
 FROM public.ledger_signing_public_keys ORDER BY key_version;
SELECT count(*) FROM public.audit_events WHERE action IN ('signature_key_created','signature_key_activated');
SELECT count(*) FROM public.ledger_entries l JOIN public.audit_events a
 ON l.source_event_id=a.id AND l.request_id=a.request_id AND l.entry_type=a.action
 WHERE l.signature_key_version=1 AND l.result='success' AND a.result='success'
 AND ((l.sequence_no=1 AND l.entry_type='signature_key_created'
       AND l.previous_entry_hash=decode(repeat('00',32),'hex'))
      OR (l.sequence_no=2 AND l.entry_type='signature_key_activated'
          AND l.previous_entry_hash=(SELECT entry_hash FROM public.ledger_entries WHERE sequence_no=1)));
SELECT count(*) FROM public.ledger_chain_state g JOIN public.ledger_entries l
 ON l.sequence_no=2 AND g.last_sequence_no=l.sequence_no AND g.last_entry_hash=l.entry_hash
 WHERE g.chain_id='global';
""",
        ).strip()

    def command(stage):
        return checked("disposable signature-key bootstrap " + stage,
            runner_command(docker, runner, stage), data=json.dumps(config).encode())

    if state() != b"0\n1\n1\n0\n0\n0\n0":
        raise RuntimeError("disposable signing-key bootstrap did not start at genesis")
    fingerprint = hashlib.sha256(bytes.fromhex(public_key)).hexdigest()
    if command("_bootstrap") != ("signature_key_bootstrapped key_version=1 public_key_fingerprint="
                                  + fingerprint + "\n").encode():
        raise RuntimeError("unexpected bootstrap receipt")
    active = b"2\n1\n0\n1\n1|" + public_key.encode() + b"|ed25519|active|t|t|t\n2\n2\n1"
    if state() != active:
        raise RuntimeError("disposable bootstrap did not persist the exact audit and ledger pair")
    report = json.loads(command("_bootstrap_verify"))
    if (report.get("valid") is not True or report.get("checked_count") != 2
        or report.get("first_sequence_no") != 1 or report.get("last_sequence_no") != 2):
        raise RuntimeError("bootstrap self-signed ledger verification failed")
    def snapshot():
        # All values are public registry, audit metadata and signed ledger
        # records from the owned fixture. Compare in memory, never log them.
        return json.loads(checked("read exact disposable bootstrap history", psql,
            data=b"""SELECT jsonb_build_object(
 'registry',(SELECT jsonb_agg(to_jsonb(k) ORDER BY key_version) FROM public.ledger_signing_public_keys k),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM public.audit_events a),
 'ledger',(SELECT jsonb_agg(to_jsonb(l) ORDER BY sequence_no) FROM public.ledger_entries l),
 'head',(SELECT jsonb_agg(to_jsonb(g) ORDER BY chain_id) FROM public.ledger_chain_state g));"""))
    initial = snapshot()
    if (set(initial) != {"registry", "audit", "ledger", "head"}
        or not all(isinstance(initial[k], list) for k in initial)
        or len(initial["registry"]) != 1 or len(initial["audit"]) != 2
        or len(initial["ledger"]) != 2 or len(initial["head"]) != 1):
        raise RuntimeError("disposable signing-key history snapshot was invalid")
    if (command("_bootstrap_reject") != b"rejected\n" or state() != active
        or snapshot() != initial):
        raise RuntimeError("repeated bootstrap changed the ledger")
    print("Passed disposable signing-key bootstrap, signed ledger and repeat rejection", flush=True)


def rotation_snapshot(psql):
    # Only query the freshly created, owned disposable database. The ciphertext
    # and wrapped envelopes remain in memory for comparison, never in logs.
    raw = checked(
        "snapshot disposable encrypted rows",
        [*psql, "-c", "SELECT coalesce(jsonb_agg(to_jsonb(sv) ORDER BY id), '[]') "
         "FROM public.secret_versions sv"],
    )
    rows = json.loads(raw)
    if not isinstance(rows, list) or not 2 <= len(rows) <= 100:
        raise RuntimeError("unexpected disposable rotation fixture size")
    return rows


def check_rotation_rows(before, after):
    if not 2 <= len(before) <= 100 or len(before) != len(after):
        raise RuntimeError("disposable rotation row count changed")
    mutable = {"wrapped_dek", "key_version", "kek_version"}
    for old, new in zip(before, after):
        if (
            old.get("dek_wrap_algorithm") != "envvar-xchacha-v2"
            or old.get("encrypted_data_key") is not None
            or old.get("key_version") != 1 or old.get("kek_version") != 1
            or new.get("key_version") != 2 or new.get("kek_version") != 2
            or not isinstance(old.get("wrapped_dek"), str)
            or not isinstance(new.get("wrapped_dek"), str)
            or not re.fullmatch(r"\\x[0-9a-f]{144}", old["wrapped_dek"])
            or not re.fullmatch(r"\\x[0-9a-f]{144}", new["wrapped_dek"])
            or old["wrapped_dek"] == new["wrapped_dek"]
            or {k: v for k, v in old.items() if k not in mutable}
                != {k: v for k, v in new.items() if k not in mutable}
        ):
            raise RuntimeError("disposable KEK rotation changed an unexpected field")


def run_disposable_kek_rotation(docker, runner, psql, config):
    before = rotation_snapshot(psql)
    candidates = [row for row in before
                  if row.get("created_by_device_id") == "e2e-cli"
                  and row.get("version") == 2]
    if len(candidates) != 1 or any(
        row.get("dek_wrap_algorithm") != "envvar-xchacha-v2"
        or row.get("key_version") != 1 or row.get("kek_version") != 1
        for row in before
    ):
        raise RuntimeError("unexpected disposable old-key fixture")
    ident = str(uuid.UUID(candidates[0]["secret_id"]))
    last = int(checked("read disposable ledger boundary", [*psql, "-c",
        "SELECT coalesce(max(sequence_no), 0) FROM public.ledger_entries"]).strip())
    if last <= 0:
        raise RuntimeError("missing disposable ledger history")
    size = len(before)
    batch_count = (size + 1) // 2
    rotation = {"original_count": size, "secret_id": ident,
                "ledger_end": last + batch_count + 2}
    checked(
        "execute disposable administrative KEK lifecycle",
        runner_command(docker, runner, "_kek_rotation"),
        data=json.dumps(config | {"rotation": rotation}).encode(),
        timeout=120,
        visible=True,
    )
    after = rotation_snapshot(psql)
    check_rotation_rows(before, after)
    # Each rotation audit event must bind to its own successful signed ledger
    # event, with the same request ID and the expected version/count payload.
    evidence = json.loads(checked(
        "verify disposable rotation audit and ledger bindings",
        [*psql, "-c", """
SELECT coalesce(jsonb_agg(jsonb_build_object(
  'action', a.action, 'type', l.entry_type,
  'metadata', a.metadata_json - 'source_event_at', 'payload', l.payload
) ORDER BY l.sequence_no), '[]')
FROM public.audit_events a
JOIN public.ledger_entries l ON l.source_event_id = a.id
  AND l.request_id = a.request_id
WHERE a.action IN ('key_rotation_start', 'key_rotation_reencrypt', 'key_rotation_complete')
  AND a.result = 'success' AND l.result = 'success'
  AND a.key_version = 2 AND l.signature_algorithm = 'ed25519'
  AND octet_length(l.signature) = 64 AND l.signature_key_version = 1
"""],
    ))
    expected = []
    versions = {"old_key_version": 1, "new_key_version": 2}
    expected.append(("key_rotation_start", "key_rotation_started", versions))
    remaining = size
    while remaining:
        processed = min(2, remaining)
        remaining -= processed
        expected.append(("key_rotation_reencrypt", "key_rotation_reencrypted",
                         versions | {"batch_size": processed,
                                     "processed_count": processed,
                                     "remaining_count": remaining}))
    expected.append(("key_rotation_complete", "key_rotation_completed",
                     versions | {"remaining_count": 0}))
    if evidence != [{"action": action, "type": kind, "metadata": data, "payload": data}
                    for action, kind, data in expected]:
        raise RuntimeError("disposable KEK audit/ledger evidence mismatch")
    counts = checked("verify global old-key retirement and event counts", [*psql, "-c", """
SELECT (SELECT count(*) FROM public.secret_versions WHERE key_version = 1 OR kek_version = 1)
 || ':' || (SELECT count(*) FROM public.audit_events
    WHERE action IN ('key_rotation_start', 'key_rotation_reencrypt', 'key_rotation_complete'))
 || ':' || (SELECT count(*) FROM public.ledger_entries
    WHERE entry_type IN ('key_rotation_started', 'key_rotation_reencrypted', 'key_rotation_completed'))
"""])
    if counts.strip() != f"0:{len(expected)}:{len(expected)}".encode():
        raise RuntimeError("disposable key retirement or event count mismatch")
    print("Passed disposable KEK rotation, immutable rows and bound audit/ledger evidence", flush=True)


def run_disposable_scheduler_recovery(docker, runner, psql, config):
    # The product runner has stopped. Only these disposable fixtures claim/release
    # a slot; the recovery CLI must never write to any of these tables.
    job = "monthly_archive_upload"
    owner = "00000000-0000-4000-8000-000000000001"
    lease_sql = f"'{job}', '{owner}'"

    def snapshot():
        raw = checked("read disposable recovery fixture", [*psql, "-c", f"""
SELECT jsonb_build_object(
  'run', (SELECT to_jsonb(r) FROM public.scheduler_job_runs r WHERE job_name = '{job}'),
  'lease', (SELECT to_jsonb(l) FROM public.scheduler_locks l WHERE job_name = '{job}'),
  'audit_count', (SELECT count(*) FROM public.audit_events),
  'ledger_count', (SELECT count(*) FROM public.ledger_entries)
)
"""])
        return json.loads(raw)

    def observe(expected):
        before = snapshot()
        result = json.loads(checked(
            "observe disposable scheduler recovery status",
            runner_command(docker, runner, "_scheduler_recovery_status"),
            data=json.dumps(config | {"recovery_job": job}).encode(),
            timeout=60,
        ))
        if result.get("outcome") != expected or result.get("release_authorized") is not False or result.get("retry_authorized") is not False:
            raise RuntimeError("unexpected recovery authorization or outcome")
        observed = result.get("snapshot", {})
        if observed.get("job_name") != job:
            raise RuntimeError("recovery snapshot job mismatch")
        for kind in ("run", "lease"):
            row = before[kind]
            actual = observed.get(kind)
            if row is None:
                if actual is not None or kind not in observed:
                    raise RuntimeError("unexpected recovery row")
                continue
            if not isinstance(actual, dict) or any(
                actual.get(key) != row[key] for key in ("owner_id", "fencing_token")
            ):
                raise RuntimeError("recovery snapshot generation mismatch")
            # JSON timestamp spelling may differ; compare the actual UTC instant.
            from datetime import datetime
            source_slot = row["last_scheduled_at" if kind == "run" else "scheduled_at"]
            if datetime.fromisoformat(actual["scheduled_at"]) != datetime.fromisoformat(source_slot):
                raise RuntimeError("recovery snapshot slot mismatch")
            if kind == "run" and actual.get("status") != row["status"]:
                raise RuntimeError("recovery snapshot status mismatch")
        if snapshot() != before:
            raise RuntimeError("read-only recovery CLI changed persistent state")

    observe("no_persisted_run_observed")
    claim = json.loads(checked("claim disposable scheduler slot", [*psql, "-c",
        f"select public.rpc_acquire_scheduler_lock({lease_sql}, statement_timestamp() - interval '1 second', 3600)"]))
    if claim != {"acquired": True, "fencing_token": 1}:
        raise RuntimeError("unexpected disposable scheduler claim")
    observe("lease_observed_active")
    if checked("release disposable scheduler lease", [*psql, "-c",
        f"select public.rpc_release_scheduler_lock({lease_sql}, 1)"]).strip() != b"t":
        raise RuntimeError("disposable scheduler fixture release failed")
    observe("reconciliation_required")
    print("Passed disposable operator scheduler recovery status, role boundary and no state mutation", flush=True)



def run_disposable_scheduler_settlement(docker, runner, psql, config):
    """Verify runner receipt against independent SQL in the owned database."""
    from datetime import datetime

    initial = checked("check fresh scheduler settlement fixtures", [*psql, "-c", """
SELECT count(*) FROM public.scheduler_job_runs
WHERE job_name IN ('monthly_hash_chain_verify','monthly_signature_verify')
"""]).strip()
    if initial != b"0":
        raise RuntimeError("scheduler settlement fixture was not fresh")
    result = json.loads(checked(
        "execute real scheduler and operator settlement CLI",
        runner_command(docker, runner, "_scheduler_settlement"),
        data=json.dumps(config).encode(), timeout=240,
    ))
    observed = json.loads(checked(
        "independent disposable scheduler settlement state", [*psql, "-c", """
SELECT jsonb_build_object(
  'runs', (SELECT jsonb_object_agg(r.job_name,to_jsonb(r))
    FROM public.scheduler_job_runs r
    WHERE r.job_name IN ('monthly_hash_chain_verify','monthly_signature_verify')),
  'entries', (SELECT jsonb_agg(jsonb_build_object(
    'id',l.id,'sequence_no',l.sequence_no,'entry_hash',l.entry_hash,
    'entry_type',l.entry_type,'payload',l.payload,'request_id',l.request_id,
    'source_event_id',l.source_event_id,'audit_id',a.id,'audit_request_id',a.request_id,
    'audit_action',a.action,'audit_result',a.result,'audit_metadata',a.metadata_json
  ) ORDER BY l.sequence_no)
    FROM public.ledger_entries l LEFT JOIN public.audit_events a ON a.id=l.source_event_id
    WHERE l.entry_type IN ('scheduler_job_completed','scheduler_job_reconciled')
      AND l.payload ->> 'job_name' IN ('monthly_hash_chain_verify','monthly_signature_verify')),
  'starts', (SELECT jsonb_agg(jsonb_build_object('id',a.id,'request_id',a.request_id,'metadata',a.metadata_json))
    FROM public.audit_events a WHERE a.action='scheduler_job_started' AND a.result='success'
      AND a.metadata_json->>'job_name'='monthly_hash_chain_verify'),
  'reconciliation_audits', (SELECT count(*) FROM public.audit_events
    WHERE action='scheduler_job_reconciled')
)
"""],
    ))
    positive = "monthly_hash_chain_verify"
    negative = "monthly_signature_verify"
    runs = observed["runs"]
    if set(runs) != {positive, negative}:
        raise RuntimeError("unexpected disposable scheduler run set")
    for job, key, status in (
        (positive, "positive", "completed"), (negative, "negative", "started"),
    ):
        held = result[key]
        row = runs[job]
        if (
            row["status"] != status
            or row["owner_id"] != held["owner_id"]
            or row["fencing_token"] != held["fencing_token"]
            or datetime.fromisoformat(row["last_scheduled_at"])
                != datetime.fromisoformat(held["scheduled_at"])
        ):
            raise RuntimeError("independent scheduler run identity/status mismatch")
    entries = observed["entries"]
    if not isinstance(entries, list) or len(entries) != 2 or observed["reconciliation_audits"] != 1:
        raise RuntimeError("expected one original completion and one reconciliation audit/ledger")
    original, reconciled = entries
    starts = observed["starts"]
    if not isinstance(starts, list) or len(starts) != 1:
        raise RuntimeError("missing or ambiguous independent start audit")
    start = starts[0]
    completion = result["completion"]
    settled = result["settled"]
    if (
        original["entry_type"] != "scheduler_job_completed"
        or original["id"] != completion["ledger_entry_id"]
        or original["entry_hash"] != completion["entry_hash"]
        or original["sequence_no"] != completion["sequence_no"]
        or original["audit_id"] != completion["audit_event_id"]
        or original["request_id"] != completion["request_id"]
        or reconciled["entry_type"] != "scheduler_job_reconciled"
        or reconciled["id"] != settled["ledger_entry_id"]
        or reconciled["sequence_no"] != settled["sequence_no"]
        or reconciled["entry_hash"] != "\\x" + settled["entry_hash"]
        or reconciled["payload"]["start_audit_event_id"] != start["id"]
        or completion["start_audit_event_id"] != start["id"]
        or not isinstance(completion.get("completion_ack_binding"), str)
        or len(completion["completion_ack_binding"]) != 64
        or any(c not in "0123456789abcdef" for c in completion["completion_ack_binding"])
        or any(record["completion_ack_binding"] != completion["completion_ack_binding"] for record in (
            original["payload"], original["audit_metadata"], reconciled["payload"], reconciled["audit_metadata"]
        ))
        or start["request_id"] == original["request_id"]
        or start["metadata"]["source_event_at"] != start["metadata"]["started_at"]
        or start["metadata"]["started_at"] != original["audit_metadata"]["started_at"]
        or any(start["metadata"][key] != original["payload"][key] for key in (
            "job_name", "scheduled_at", "scheduler_owner_id", "scheduler_generation"
        ))
        or reconciled["payload"]["target_sequence_no"] != original["sequence_no"]
        or reconciled["payload"]["reconciled_entry_hash"] != original["entry_hash"][2:]
    ):
        raise RuntimeError("independent completion/reconciliation receipt mismatch")
    for entry in entries:
        payload = entry["payload"]
        audit = entry["audit_metadata"]
        if (
            payload["job_name"] != positive
            or entry["source_event_id"] != entry["audit_id"]
            or entry["request_id"] != entry["audit_request_id"]
            or entry["audit_result"] != "success"
            or entry["audit_action"] != entry["entry_type"]
            or payload["scheduler_owner_id"] != runs[positive]["owner_id"]
            or payload["scheduler_generation"] != runs[positive]["fencing_token"]
            or datetime.fromisoformat(payload["scheduled_at"])
                != datetime.fromisoformat(runs[positive]["last_scheduled_at"])
            or any(audit[name] != payload[name] for name in (
                "job_name", "scheduled_at", "scheduler_owner_id", "scheduler_generation"
            ))
        ):
            raise RuntimeError("independent signed scheduler/audit tuple mismatch")
    print(
        "Passed disposable scheduler settlement: real scope-bound completion, "
        "missing proof and live-process refusal, atomic reconciliation, role boundary, "
        "no replay and independent signed ledger verification",
        flush=True,
    )


def run_outage_scenario(docker, runner, postgres, postgrest, run_id, config):
    expected_identity = [
        postgrest,
        f"/mipsorcu-e2e-{run_id}-postgrest",
        POSTGREST,
        f"container:{postgres}",
        run_id,
    ]
    inspect_fields = (
        "{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.HostConfig.NetworkMode}}|"
        f'{{{{index .Config.Labels "{LABEL}"}}}}|{{{{.State.Running}}}}'
    )

    def postgrest_running():
        fields = (
            checked(
                "inspect disposable PostgREST before lifecycle action",
                [*docker, "inspect", "--format", inspect_fields, postgrest],
            )
            .decode()
            .strip()
            .split("|")
        )
        if fields[:-1] != expected_identity or fields[-1] not in {"true", "false"}:
            raise RuntimeError("disposable PostgREST identity changed")
        if (
            checked(
                "confirm disposable PostgreSQL is still running",
                [*docker, "inspect", "--format", "{{.State.Running}}", postgres],
            ).strip()
            != b"true"
        ):
            raise RuntimeError("disposable PostgreSQL is no longer running")
        return fields[-1] == "true"

    def probe(phase, **data):
        return checked(
            f"Supabase outage probe {phase}",
            runner_command(docker, runner, "_outage_probe", phase),
            data=json.dumps({"owner": config["owner"], **data}).encode(),
            timeout=90,
        )

    with subprocess.Popen(
        runner_command(docker, runner, "_outage_server"),
        stdin=subprocess.PIPE,
    ) as service:
        try:
            service.stdin.write(json.dumps(config).encode() + b"\n")
            service.stdin.flush()
            secret_id = str(uuid.UUID(probe("before").decode().strip()))
            print("Supabase available: readiness 200, create 201", flush=True)
            if not postgrest_running():
                raise RuntimeError("disposable PostgREST is already stopped")
            try:
                checked(
                    "stop disposable PostgREST",
                    [*docker, "stop", "--time", "5", postgrest],
                    timeout=15,
                )
                if postgrest_running():
                    raise RuntimeError("disposable PostgREST did not stop")
                probe("down", secret_id=secret_id)
                print(
                    "Supabase unavailable: readiness 503, create/decrypt 502",
                    flush=True,
                )
            finally:
                if not postgrest_running():
                    checked(
                        "restart disposable PostgREST", [*docker, "start", postgrest]
                    )
                if not postgrest_running():
                    raise RuntimeError("disposable PostgREST did not restart")
                probe("after")
                print("Supabase recovered: readiness 200, create 201", flush=True)
        finally:
            with suppress(BrokenPipeError):
                service.stdin.close()
            try:
                service.wait(timeout=15)
            except subprocess.TimeoutExpired:
                service.kill()
                service.wait(timeout=5)
                raise RuntimeError("outage test server did not exit")
        if service.returncode:
            raise RuntimeError("outage test server failed")
    print("Passed Supabase outage scenario 05", flush=True)


def remove_test_image(docker, image, run_id):
    exists = checked(
        "find disposable test image",
        [
            *docker,
            "image",
            "ls",
            "--quiet",
            "--filter",
            f"reference={image}",
            "--filter",
            f"label={LABEL}={run_id}",
        ],
    )
    if exists.strip():
        checked("remove disposable test image", [*docker, "image", "rm", image])


def prepare_test_images(docker, pull):
    """Fetch only the four fixed digests when explicitly requested."""
    for image in (POSTGRES, AUTH, POSTGREST, BASE):
        if pull:
            checked(
                f"pull pinned test image {image}",
                [*docker, "pull", image],
                timeout=300,
                visible=True,
            )
        identity = checked(
            f"inspect pinned test image {image}",
            [*docker, "image", "inspect", "--format", "{{.Id}}", image],
        )
        if not re.fullmatch(rb"sha256:[0-9a-f]{64}", identity.strip()):
            raise RuntimeError(f"pinned test image {image} identity is invalid")


def linux_elf(binary, label):
    binary = binary.resolve(strict=True)
    if not binary.is_file():
        raise RuntimeError(f"a Linux {label} ELF binary is required")
    with binary.open("rb") as executable:
        if executable.read(4) != b"\x7fELF":
            raise RuntimeError(f"a Linux {label} ELF binary is required")
    return binary


def run(binary, pull, stage_command, cli_binary=None, mixed_fixture_binary=None, scheduler_fixture_binary=None):
    source = Path(__file__).resolve().parent
    binary = linux_elf(binary, "mipsorcu")
    if cli_binary is not None:
        if stage_command != "_suite":
            raise RuntimeError("the client test belongs only to the product E2E suite")
        cli_binary = linux_elf(cli_binary, "mipsorcu-cli")
        if cli_binary.samefile(binary):
            raise RuntimeError("the client and server test binaries must be distinct")
    if stage_command in ("_mixed_rotation", "_scheduler_business_recovery"):
        if mixed_fixture_binary is None:
            raise RuntimeError("mixed rotation requires its separately built Linux fixture example")
        mixed_fixture_binary = linux_elf(mixed_fixture_binary, "disposable legacy fixture")
        if mixed_fixture_binary.samefile(binary):
            raise RuntimeError("the disposable fixture and product binaries must be distinct")
    elif mixed_fixture_binary is not None:
        raise RuntimeError("legacy fixture binary is valid only in mixed rotation or business recovery mode")
    if stage_command == "_scheduler_business_recovery":
        if scheduler_fixture_binary is None:
            raise RuntimeError("business recovery requires its separate Linux libtest executable")
        scheduler_fixture_binary = linux_elf(scheduler_fixture_binary, "disposable scheduler libtest")
        if scheduler_fixture_binary.samefile(binary) or scheduler_fixture_binary.samefile(mixed_fixture_binary):
            raise RuntimeError("business fixture executables must be distinct")
    elif scheduler_fixture_binary is not None:
        raise RuntimeError("scheduler fixture binary is valid only in business recovery mode")
    docker = local_docker()
    prepare_test_images(docker, pull)
    if stage_command == "_prepare_images_only":
        print("Pinned disposable test images are locally available")
        return

    from disposable_auth import ISSUER, create_auth

    run_id = secrets.token_hex(12)
    image = f"mipsorcu-disposable-e2e:{run_id}"
    password = secrets.token_hex(24)
    jwks, tokens, users = create_auth(
        include_other_user=stage_command in ("_failure_injection_auth", "_mixed_rotation"),
    )
    config = {
        "jwks": jwks,
        "environment": {
            "MIPSORCU_LISTEN_ADDR": f"{LOOPBACK}:{APP_PORT}",
            "MIPSORCU_SUPABASE_URL": f"http://{LOOPBACK}:{API_PORT}",
            "MIPSORCU_SUPABASE_SERVICE_ROLE_KEY": tokens["service_role"],
            "MIPSORCU_SUPABASE_PUBLISHABLE_KEY": tokens["anon"],
            "MIPSORCU_JWT_ISSUER": ISSUER,
            "MIPSORCU_JWT_AUDIENCE": "authenticated",
            "MIPSORCU_JWKS_URL": f"http://{LOOPBACK}:{API_PORT}{JWKS_ROUTE}",
            "MIPSORCU_MASTER_KEY": secrets.token_hex(32),
            "MIPSORCU_KEY_VERSION": "1",
            "MIPSORCU_ALIAS_ENCRYPTION_KEY": secrets.token_hex(32),
            "MIPSORCU_ALIAS_ENCRYPTION_KEY_VERSION": "1",
            "MIPSORCU_ALIAS_FINGERPRINT_KEY": secrets.token_hex(32),
            "MIPSORCU_ALIAS_FINGERPRINT_KEY_VERSION": "1",
            "MIPSORCU_LEDGER_SIGNING_KEY": secrets.token_hex(32),
            "MIPSORCU_LEDGER_SIGNATURE_KEY_VERSION": "1",
        },
        "owner": tokens["owner"],
        "auditor": tokens["auditor"],
        "test_cli": cli_binary is not None,
    }
    if stage_command in ("_failure_injection_auth", "_mixed_rotation"):
        config["other_user"] = tokens["other_user"]
    if stage_command in ("_mixed_rotation", "_scheduler_business_recovery"):
        config["mixed_owner_id"] = users["owner"]
        config["mixed_new_key"] = secrets.token_hex(32)
        config["environment"].update({
            "MIPSORCU_SCHEDULER_ENABLED": "false",
            "MIPSORCU_RESTORE_TEST_STARTUP_DELAY_SECONDS": "3600",
            "MIPSORCU_INTEGRITY_CHECK_STARTUP_DELAY_SECONDS": "3600",
        })
    if stage_command == "_outage_server":
        config["environment"]["MIPSORCU_HEALTH_READINESS_POLL_INTERVAL_SECONDS"] = "1"
    if stage_command == "_failure_injection_audit":
        config["environment"]["MIPSORCU_AUDIT_RESEND_INTERVAL_SECONDS"] = "2"

    # Only test assets are copied into the runner's read-only mount.
    with (
        tempfile.TemporaryDirectory(prefix="mipsorcu-e2e-") as stage,
        ExitStack() as cleanup,
    ):
        shutil.copy2(binary, Path(stage) / "mipsorcu")
        shutil.copy2(source / "disposable.py", stage)
        if mixed_fixture_binary is not None:
            shutil.copy2(mixed_fixture_binary, Path(stage) / "disposable_legacy_fixture")
        if scheduler_fixture_binary is not None:
            shutil.copy2(scheduler_fixture_binary, Path(stage) / "disposable_scheduler_fixture")
        if cli_binary is not None:
            shutil.copy2(cli_binary, Path(stage) / "mipsorcu-cli")
        if stage_command == "_failure_injection_auth":
            test_source = source.parent / "failure-injection"
            test_stage = Path(stage) / "failure-injection"
            paths = (*AUTH_FAILURE_SCENARIOS, "lib/common.sh")
        else:
            test_source = source
            test_stage = Path(stage)
            paths = {
                "_outage_server": (),
                "_scheduler_settlement": ("disposable_scheduler_settlement.py",),
                "_auxiliary_activation": ("disposable_auxiliary_activation.py",),
                "_scheduler_business_recovery": ("disposable_auxiliary_activation.py",
                    "disposable_scheduler_business_recovery.py", "disposable_scheduler_settlement.py"),
                "_mixed_rotation": ("disposable_mixed_rotation.py",),
                "_failure_injection_auditor_boundary": (),
                "_failure_injection_audit": ("disposable_audit.py",),
                "_failure_injection_readonly_fallback": (
                    "disposable_audit.py",
                    "disposable_readonly_fallback.py",
                ),
                "_failure_injection_inactive_key": (),
                "_failure_injection_ledger": ("disposable_ledger.py",),
                "_suite": (
                    *(file.name for file in source.glob("0[0-7]-*.sh")),
                    "lib.sh",
                    "run-all.sh",
                    *(("disposable_cli.py", "disposable_scheduler_settlement.py") if cli_binary is not None else ()),
                ),
            }[stage_command]
        for path in paths:
            file = test_source / path
            if not file.is_file() or file.resolve() != file:
                raise RuntimeError(f"unexpected disposable test input: {path}")
            destination = test_stage / path
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(file, destination)

        cleanup.callback(remove_test_image, docker, image, run_id)
        with tempfile.TemporaryDirectory(prefix="mipsorcu-e2e-buildx-") as build_config:
            checked(
                "build disposable test utilities",
                [
                    *docker,
                    "build",
                    "--pull=false",
                    "--label",
                    f"{LABEL}={run_id}",
                    "--tag",
                    image,
                    "-",
                ],
                env={
                    "HOME": str(Path.home()),
                    "PATH": os.environ.get("PATH", os.defpath),
                    "BUILDX_CONFIG": build_config,
                    "DOCKER_BUILDKIT": "1",
                },
                data=(source / "disposable.Dockerfile").read_bytes(),
                timeout=600,
                visible=True,
            )
        postgres = create_container(
            docker,
            cleanup,
            run_id,
            "postgres",
            POSTGRES,
            "none",
            [
                "--tmpfs",
                "/db:rw,nosuid,nodev,size=512m",
                "--cap-add",
                "CHOWN",
                "--cap-add",
                "SETUID",
                "--cap-add",
                "SETGID",
                "--cap-add",
                "DAC_OVERRIDE",
            ],
            {"POSTGRES_PASSWORD": password, "PGDATA": "/db/data"},
            ["postgres", "-c", f"listen_addresses={LOOPBACK}"],
        )
        psql_command = [
            *docker,
            "exec",
            "-i",
            postgres,
            "psql",
            "-X",
            "-d",
            "postgres",
            "-v",
            "ON_ERROR_STOP=1",
            "-qAt",
        ]
        psql = [*psql_command, "-U", "postgres"]
        eventually(
            "isolated PostgreSQL listener",
            lambda: (
                checked(
                    "probe PostgreSQL listener",
                    [*docker, "exec", postgres, "pg_isready", "-h", LOOPBACK],
                    timeout=5,
                )
                is not None
            ),
        )
        eventually(
            "isolated PostgreSQL schema",
            lambda: (
                checked(
                    "probe PostgreSQL",
                    [*psql, "-c", "select to_regclass('auth.users')"],
                    timeout=5,
                ).strip()
                == b"auth.users"
            ),
        )
        namespace = f"container:{postgres}"
        checked(
            "configure disposable Auth migration role",
            [*psql_command, "-U", "supabase_admin"],
            data=b"\\getenv password POSTGRES_PASSWORD\nALTER ROLE supabase_auth_admin PASSWORD :'password';\n",
        )
        # The Postgres image has the initial Auth schema. The Auth migrations
        # make auth.uid() read the JWT claims format used by this PostgREST.
        auth = create_container(
            docker,
            cleanup,
            run_id,
            "auth",
            AUTH,
            namespace,
            ["--read-only", "--user", "65534:65534"],
            {
                "GOTRUE_DB_DRIVER": "postgres",
                "GOTRUE_DB_DATABASE_URL": (
                    f"postgres://supabase_auth_admin:{password}@{LOOPBACK}:5432/postgres?sslmode=disable"
                ),
                "GOTRUE_JWT_SECRET": secrets.token_hex(32),
                "API_EXTERNAL_URL": f"http://{LOOPBACK}:{API_PORT}",
                "GOTRUE_SITE_URL": f"http://{LOOPBACK}:{API_PORT}",
            },
            ["auth", "migrate"],
        )
        if (
            checked(
                "wait for Supabase Auth migrations", [*docker, "wait", auth], timeout=90
            ).strip()
            != b"0"
        ):
            raise RuntimeError("Supabase Auth migrations failed")
        migrations = sorted((source.parents[1] / "supabase/migrations").glob("*.sql"))
        if not migrations:
            raise RuntimeError("product database migrations are missing")
        for migration in migrations:
            checked(
                f"apply {migration.name}", psql, data=migration.read_bytes(), timeout=90
            )

        runner = create_container(
            docker,
            cleanup,
            run_id,
            "runner",
            image,
            namespace,
            [
                "--read-only",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,mode=1777,size=64m",
                "--mount",
                f"type=bind,src={stage},dst=/inputs,readonly",
            ],
            {},
            ["sleep", "infinity"],
        )
        key = derive_public_key(docker, runner, config)
        fixture = r"""
\getenv password POSTGRES_PASSWORD
BEGIN;
ALTER ROLE authenticator PASSWORD :'password';
INSERT INTO auth.users (id)
SELECT value::uuid FROM json_array_elements_text(:'users'::json);
DO $fixture$
BEGIN
  IF EXISTS (SELECT FROM public.ledger_signing_public_keys)
      OR EXISTS (SELECT FROM public.ledger_entries) THEN
    RAISE EXCEPTION 'disposable ledger is not empty';
  END IF;
END
$fixture$;
"""
        fixture += "COMMIT;\n"
        result = checked(
            "seed disposable identities and initial public key",
            [
                *psql,
                "-v",
                f"users={json.dumps(list(users.values()))}",
                "-v",
                f"public_key={key}",
            ],
            data=fixture.encode(),
        )
        if result.strip():
            raise RuntimeError("unexpected disposable identity fixture output")
        postgrest = create_container(
            docker,
            cleanup,
            run_id,
            "postgrest",
            POSTGREST,
            namespace,
            ["--read-only", "--user", "65534:65534"],
            {
                "PGRST_DB_URI": f"postgres://authenticator:{password}@{LOOPBACK}:5432/postgres",
                "PGRST_DB_SCHEMAS": "public",
                "PGRST_DB_ANON_ROLE": "anon",
                "PGRST_SERVER_HOST": LOOPBACK,
                "PGRST_SERVER_PORT": str(REST_PORT),
                "PGRST_JWT_SECRET": json.dumps(jwks),
            },
            [],
        )
        bootstrap_disposable_signing_key(docker, runner, psql, config, key)
        if stage_command == "_mixed_rotation":
            from disposable_mixed_rotation import run_mixed_e2e

            run_mixed_e2e(docker, runner, postgres, run_id, psql, config, key, checked, runner_command)
        elif stage_command == "_scheduler_business_recovery":
            from disposable_scheduler_business_recovery import run_business_recovery_e2e
            run_business_recovery_e2e(docker, runner, postgres, run_id, psql, config, key, checked, runner_command)
        elif stage_command == "_auxiliary_activation":
            from disposable_auxiliary_activation import run_activation_e2e

            run_activation_e2e(docker, runner, postgres, run_id, psql, config, key, checked, runner_command)
        elif stage_command == "_scheduler_settlement":
            run_disposable_scheduler_settlement(docker, runner, psql, config)
        elif stage_command == "_outage_server":
            run_outage_scenario(docker, runner, postgres, postgrest, run_id, config)
        else:
            label = {
                "_suite": "product E2E",
                "_failure_injection_auth": "disposable auth failure injection",
                "_failure_injection_auditor_boundary": "disposable auditor API boundary",
                "_failure_injection_audit": "disposable audit failure injection",
                "_failure_injection_readonly_fallback": "disposable read-only audit fallback",
                "_failure_injection_inactive_key": "disposable inactive signing key check",
                "_failure_injection_ledger": "disposable ledger signature failure injection",
            }[stage_command]
            checked(
                label,
                runner_command(docker, runner, stage_command),
                data=json.dumps(config).encode(),
                timeout=420,
                visible=True,
            )
            if cli_binary is not None:
                # The original suite has returned only after stopping its writer.
                run_disposable_scheduler_settlement(docker, runner, psql, config)
                run_disposable_kek_rotation(docker, runner, psql, config)
                run_disposable_scheduler_recovery(docker, runner, psql, config)
    print("Disposable E2E resources removed.")


class Gateway(BaseHTTPRequestHandler):
    def __init__(
        self,
        *args,
        jwks,
        audit_append_unavailable,
        audit_append_rejected,
        ledger_fault,
        readonly_fallback_fault,
        audit_boundary_capture,
        audit_boundary_events,
        audit_boundary_lock,
        scheduler_settlement_fault=None,
        **kwargs,
    ):
        self.jwks = jwks
        self.audit_append_unavailable = audit_append_unavailable
        self.audit_append_rejected = audit_append_rejected
        self.ledger_fault = ledger_fault
        self.readonly_fallback_fault = readonly_fallback_fault
        self.audit_boundary_capture = audit_boundary_capture
        self.audit_boundary_events = audit_boundary_events
        self.audit_boundary_lock = audit_boundary_lock
        self.scheduler_settlement_fault = scheduler_settlement_fault
        super().__init__(*args, **kwargs)

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == JWKS_ROUTE:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(self.jwks)
        else:
            self.forward()

    def forward(self):
        if not self.path.startswith("/rest/v1/"):
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 1024 * 1024:
            self.send_error(413)
            return
        request_body = self.rfile.read(length)
        if self.scheduler_settlement_fault is not None:
            fault = self.scheduler_settlement_fault.disposition(
                self.command, self.path, request_body
            )
            if fault is not None:
                status, body = fault
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())
                return
        event = None
        if self.audit_boundary_capture.is_set():
            event = {"method": self.command, "path": self.path}
            if self.path == "/rest/v1/rpc/rpc_append_audit_event":
                try:
                    params = json.loads(request_body)
                    metadata = params.get("p_metadata_json", {})
                    event.update(
                        action=params.get("p_action"),
                        result=params.get("p_result"),
                        endpoint=metadata.get("endpoint"),
                        resource=metadata.get("resource"),
                    )
                except (ValueError, AttributeError):
                    event["invalid_audit_payload"] = True
            with self.audit_boundary_lock:
                self.audit_boundary_events.append(event)
        if (
            self.readonly_fallback_fault is not None
            and self.readonly_fallback_fault.rejects(
                self.command, self.path, request_body
            )
        ):
            self.send_error(503)
            return
        if (
            self.command == "POST"
            and self.path == "/rest/v1/rpc/rpc_append_audit_event"
            and self.audit_append_unavailable.is_set()
        ):
            self.audit_append_rejected.set()
            self.send_error(503)
            return
        headers = {
            name: self.headers[name]
            for name in (
                "Authorization",
                "Content-Type",
                "Accept",
                "Prefer",
                "Range",
                "Range-Unit",
            )
            if name in self.headers
        }
        with closing(HTTPConnection(LOOPBACK, REST_PORT, timeout=5)) as upstream:
            try:
                upstream.request(
                    self.command,
                    self.path.removeprefix("/rest/v1"),
                    body=request_body,
                    headers=headers,
                )
            except ConnectionRefusedError:
                self.send_error(502)
                return
            response = upstream.getresponse()
            if event is not None:
                with self.audit_boundary_lock:
                    event["status"] = response.status
            if self.ledger_fault is not None and self.ledger_fault.applies_to(
                self.command, self.path, response.status, request_body
            ):
                body = response.read(65537)
                if len(body) > 65536:
                    self.send_error(502)
                    return
                try:
                    body = self.ledger_fault.corrupt_signature(body)
                except RuntimeError:
                    self.send_error(502)
                    return
            else:
                body = response.read()
            if self.scheduler_settlement_fault is not None:
                self.scheduler_settlement_fault.observed(
                    self.command, self.path, request_body, response.status, body,
                )
            if response.status >= 300:
                try:
                    code = json.loads(body).get("code")
                except (ValueError, AttributeError):
                    code = None
                if isinstance(code, str) and re.fullmatch(
                    r"PGRST[0-9]{3}|[A-Z0-9]{5}", code
                ):
                    print(
                        f"PostgREST HTTP {response.status} ({code})",
                        file=sys.stderr,
                        flush=True,
                    )
            self.send_response(response.status)
            for name in ("Content-Type", "Content-Range", "Content-Profile"):
                if value := response.getheader(name):
                    self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

    do_HEAD = forward
    do_POST = forward


def require_isolated_runner():
    if os.getuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError(
            "product runner requires non-root execution and loopback-only networking"
        )


def loopback_request(port, method, route, *, body=None, bearer=None):
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"
    with closing(HTTPConnection(LOOPBACK, port, timeout=10)) as connection:
        connection.request(method, route, body=body, headers=headers)
        response = connection.getresponse()
        if port == REST_PORT:
            return response.status, None
        payload = response.read(65537)
        if len(payload) > 65536:
            raise RuntimeError("test request received an oversized response")
        try:
            return response.status, json.loads(payload)
        except ValueError as error:
            raise RuntimeError(
                "test request received an invalid JSON response"
            ) from error


def loopback_status_request(port, method, route, *, body=None, bearer=None):
    headers = {}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if bearer is not None:
        headers["Authorization"] = f"Bearer {bearer}"
    with closing(HTTPConnection(LOOPBACK, port, timeout=10)) as connection:
        connection.request(method, route, body=body, headers=headers)
        response = connection.getresponse()
        payload = response.read(65537)
        if len(payload) > 65536:
            raise RuntimeError("test request received an oversized response")
        return response.status, payload


def assert_inactive_key_startup(app_env):
    unregistered_version = 2147483647
    result = subprocess.run(
        ["mipsorcu", "server"],
        env=app_env
        | {
            "MIPSORCU_LEDGER_SIGNATURE_KEY_VERSION": str(unregistered_version),
            "RUST_LOG": "error",
        },
        capture_output=True,
        timeout=15,
        check=False,
    )
    if result.returncode != 1:
        raise RuntimeError(
            "server did not reject startup with an unregistered signing key"
        )
    try:
        diagnostic = json.loads(result.stdout + result.stderr)
    except ValueError as error:
        raise RuntimeError(
            "invalid signing key did not produce one startup diagnostic"
        ) from error
    if (
        not isinstance(diagnostic, dict)
        or diagnostic.keys() != {"timestamp", "level", "fields", "target"}
        or diagnostic["level"] != "ERROR"
        or diagnostic["target"] != "mipsorcu::server::runtime"
    ):
        raise RuntimeError("invalid signing key did not produce a startup error")
    fields = diagnostic.get("fields")
    if (
        not isinstance(fields, dict)
        or fields.keys() - {"message", "key_version", "error_code", "upstream_status"}
        or fields.get("message") != "configured ledger signing public key is not active"
        or fields.get("error_code") != "ledger_signing_public_key_not_active"
        or fields.get("key_version") != unregistered_version
        or fields.get("upstream_status") != 400
    ):
        raise RuntimeError("server startup failed outside the signing key precondition")


def secret_create_test_payload():
    return json.dumps(
        {
            "classification": "failure-injection",
            "device_id": "failure-injection-sbc",
            "plaintext_hex": secrets.token_hex(16),
        },
    )


def assert_auditor_boundary_backend(events):
    expected_endpoints = {
        "/audit/v1/secrets": "secrets",
        "/audit/v1/audit-events": "audit_events",
        "/audit/v1/ledger-entries": "ledger_entries",
        "/audit/v1/integrity-status": "integrity_status",
        "/audit/v1/verification/hash-chain": "hash_chain",
        "/audit/v1/verification/signatures": "signatures",
        "/audit/v1/verification/monthly-digest": "monthly_digest",
        "/audit/v1/verification/failures": "verification_failures",
        "/audit/v1/verification/summary": "summary",
    }
    required_reads = AUDITOR_BOUNDARY_READ_RPCS
    expected_read_counts = {
        rpc: 1 for rpc in required_reads
    }
    expected_read_counts["rpc_export_ledger_verification_materials"] = 2
    observed_read_counts = {}
    chain_head_reads = 0
    audit_records = []
    monthly_digest_records = []
    for event in events:
        path = event["path"]
        method = event["method"]
        if not 200 <= event.get("status", 0) < 300:
            raise RuntimeError("auditor backend read or audit append failed")
        if path == "/rest/v1/rpc/rpc_append_audit_event":
            if method != "POST":
                raise RuntimeError("audit append did not use its write RPC method")
            if event.get("invalid_audit_payload"):
                raise RuntimeError("audit endpoint sent an invalid audit append")
            if event.get("action") not in {
                "audit_ui_read",
                "monthly_digest_verify",
                "auth_failure",
            }:
                raise RuntimeError("auditor endpoint emitted a non-read audit action")
            if event.get("action") == "audit_ui_read":
                audit_records.append(event)
            elif event.get("action") == "monthly_digest_verify":
                monthly_digest_records.append(event)
            continue
        if method != "POST" or not path.startswith("/rest/v1/rpc/"):
            if method == "GET" and path.startswith(
                "/rest/v1/ledger_chain_state?"
            ):
                chain_head_reads += 1
                continue
            raise RuntimeError("auditor endpoint accessed a non-RPC business resource")
        rpc = path.removeprefix("/rest/v1/rpc/").split("?", 1)[0]
        if rpc not in required_reads:
            raise RuntimeError("auditor endpoint invoked an unapproved RPC")
        observed_read_counts[rpc] = observed_read_counts.get(rpc, 0) + 1

    if observed_read_counts != expected_read_counts or chain_head_reads != 1:
        raise RuntimeError("auditor read route backend calls differed from expectation")
    counts = {}
    for record in audit_records:
        endpoint = record.get("endpoint")
        resource = record.get("resource")
        result = record.get("result")
        if (
            endpoint not in expected_endpoints
            or expected_endpoints[endpoint] != resource
            or result not in {"success", "failure"}
        ):
            raise RuntimeError("auditor endpoint audit metadata was incomplete")
        counts[(endpoint, result)] = counts.get((endpoint, result), 0) + 1
    for endpoint in expected_endpoints:
        if counts.get((endpoint, "success")) != 1:
            raise RuntimeError("auditor read success audit was missing or duplicated")
        if counts.get((endpoint, "failure")) != 1:
            raise RuntimeError("non-auditor denial audit was missing or duplicated")
    if len(monthly_digest_records) != 1 or monthly_digest_records[0].get(
        "result"
    ) not in {"success", "failure"}:
        raise RuntimeError("monthly digest verification audit was missing")


def run_auditor_boundary_scenario(request, capture, events, lock, config):
    payload = json.loads(secret_create_test_payload())
    plaintext_hex = payload["plaintext_hex"]
    status, created = request(
        APP_PORT,
        "POST",
        "/v1/secrets",
        body=json.dumps(payload),
        bearer=config["owner"],
    )
    if status != 201 or not isinstance(created, dict):
        raise RuntimeError("could not seed isolated auditor boundary data")
    secret_id = created.get("secret_id")
    try:
        uuid.UUID(secret_id)
    except (ValueError, TypeError, AttributeError) as error:
        raise RuntimeError("seeded auditor boundary secret ID was invalid") from error

    def assert_safe_response(result):
        serialized = json.dumps(result, sort_keys=True).lower()
        forbidden_values = (
            plaintext_hex.lower(),
            "wrapped_dek",
            "encrypted_data_key",
            "master_key",
            "ledger_signing_private_key",
            "service_role_key",
            "access_token",
            "plaintext_hex",
        )
        if any(value in serialized for value in forbidden_values):
            raise RuntimeError("auditor endpoint response exposed a forbidden value")

    with lock:
        events.clear()
    capture.set()
    try:
        for route in AUDITOR_BOUNDARY_ROUTES:
            status, result = request(
                APP_PORT, "GET", route, bearer=config["auditor"]
            )
            if status != 200 or not isinstance(result, (dict, list)):
                raise RuntimeError("auditor GET route did not succeed")
            assert_safe_response(result)

        for route in AUDITOR_BOUNDARY_ROUTES:
            status, result = request(APP_PORT, "GET", route, bearer=config["owner"])
            if status != 403:
                raise RuntimeError("non-auditor accessed a private audit endpoint")
            assert_safe_response(result)

        for route in AUDITOR_BOUNDARY_ROUTES:
            status, result = request(APP_PORT, "GET", route)
            if status != 401:
                raise RuntimeError("unauthenticated request reached an audit endpoint")
            assert_safe_response(result)

        for method in ("POST", "PUT", "PATCH", "DELETE"):
            for route in AUDITOR_BOUNDARY_ROUTES:
                status, result = loopback_status_request(
                    APP_PORT,
                    method,
                    route,
                    body="{}",
                    bearer=config["auditor"],
                )
                if status != 405:
                    raise RuntimeError("audit endpoint accepted a forbidden method")
                if plaintext_hex.encode() in result:
                    raise RuntimeError("forbidden method response exposed plaintext")
    finally:
        capture.clear()
    assert_auditor_boundary_backend(events)
    print(
        "Passed nine auditor GET routes, auth and method denials, private API isolation, and audit-only backend writes",
        flush=True,
    )


def outage_probe(phase):
    require_isolated_runner()
    config = json.load(sys.stdin)
    request = partial(loopback_request, bearer=config["owner"])

    def ready(status, state, supabase):
        actual, report = request(APP_PORT, "GET", "/ready")
        return (
            actual == status
            and isinstance(report, dict)
            and report.get("status") == state
            and report.get("supabase") == supabase
        )

    payload = secret_create_test_payload()
    if phase == "down":
        try:
            with socket.create_connection((LOOPBACK, REST_PORT), timeout=3):
                raise RuntimeError("PostgREST listener remained reachable")
        except ConnectionRefusedError:
            pass
        eventually(
            "product readiness after Supabase outage",
            lambda: ready(503, "not_ready", "ng"),
        )
        secret_id = uuid.UUID(config["secret_id"])
        for route, body, expected_code in (
            ("/v1/secrets", payload, "ledger_append_failed"),
            (f"/v1/secrets/{secret_id}/decrypt", "{}", "upstream_dependency_failed"),
        ):
            status, result = request(APP_PORT, "POST", route, body=body)
            if (
                status != 502
                or not isinstance(result, dict)
                or result.keys() != {"code", "request_id"}
                or result["code"] != expected_code
                or not isinstance(result["request_id"], str)
                or str(uuid.UUID(result["request_id"])) != result["request_id"]
            ):
                raise RuntimeError(
                    "secret operation did not fail closed during Supabase outage"
                )
    else:
        eventually(
            "PostgREST listener", lambda: request(REST_PORT, "GET", "/")[0] == 200
        )
        eventually(
            "product readiness with Supabase available",
            lambda: ready(200, "ready", "ok"),
        )
        status, result = request(APP_PORT, "POST", "/v1/secrets", body=payload)
        if status != 201 or not isinstance(result, dict):
            raise RuntimeError("could not create a secret with Supabase available")
        print(uuid.UUID(result["secret_id"]))


def prepare_rotated_keyring(app_env, scratch, rotation):
    # No live key material: version 1 exists only in the test configuration,
    # and version 2 is generated in this disposable runner.
    keyring = Path(scratch) / "rotation-keys"
    keyring.mkdir(mode=0o700)
    old = app_env.pop("MIPSORCU_MASTER_KEY")
    app_env.pop("MIPSORCU_KEY_VERSION")
    new = secrets.token_hex(32)
    if new == old:
        raise RuntimeError("disposable KEK fixture collision")
    (keyring / "1.key").write_text(old)
    (keyring / "2.key").write_text(new)
    app_env["MIPSORCU_MASTER_KEY_DIR"] = str(keyring)
    app_env["MIPSORCU_ACTIVE_KEY_VERSION"] = "2"

    def command(label, *args):
        return checked(label, ["mipsorcu", "key-rotation", *args], env=app_env)

    def remaining():
        status = json.loads(command("disposable rotation status", "status",
                                    "--key-version", "1", "--format", "json"))
        value = status.get("key_rotation", {})
        if value.get("key_version") != 1 or type(value.get("remaining_count")) is not int:
            raise RuntimeError("invalid disposable rotation status")
        return value["remaining_count"]

    count = rotation["original_count"]
    if type(count) is not int or not 2 <= count <= 100 or remaining() != count:
        raise RuntimeError("invalid disposable rotation count")
    versions = ("--old-key-version", "1", "--new-key-version", "2")
    command("disposable rotation start", "start", *versions)
    while count:
        expected = min(count, 2)
        result = command("disposable bounded rewrap", "rewrap-v02", *versions,
                         "--batch-limit", "2")
        count -= expected
        if not re.fullmatch(
            rb"key_rotation_rewrap_v02 request_id=[0-9a-f-]{36} processed_count="
            + str(expected).encode() + rb" remaining_count=" + str(count).encode()
            + rb" old_key_version=1 new_key_version=2\n", result
        ) or remaining() != count:
            raise RuntimeError("disposable rotation result mismatch")
    command("disposable rotation complete", "complete", *versions)
    if remaining() != 0:
        raise RuntimeError("disposable rotation did not finish")
    # Exclude the old key before launching any writer again.
    (keyring / "1.key").unlink()
    end = rotation["ledger_end"]
    if type(end) is not int or end <= 0:
        raise RuntimeError("invalid disposable ledger boundary")
    evidence = json.loads(checked("verify rotation ledger signatures",
        ["mipsorcu", "auditor", "verify", "--from-sequence", "1", "--to-sequence",
         str(end), "--format", "json"], env=app_env))
    if (evidence.get("valid") is not True or evidence.get("checked_count") != end
        or evidence.get("first_sequence_no") != 1 or evidence.get("last_sequence_no") != end):
        raise RuntimeError("disposable rotation ledger verification failed")


def suite(stage):
    require_isolated_runner()
    config = (
        json.loads(sys.stdin.buffer.readline(65537))
        if stage == "_outage_server"
        else json.load(sys.stdin)
    )
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="mipsorcu-") as scratch:
        os.chdir(scratch)
        env = {"PATH": f"{INPUTS}:/usr/bin:/bin", "HOME": scratch, "TMPDIR": scratch}
        app_env = (
            env
            | config["environment"]
            | {
                "MIPSORCU_AUDIT_FALLBACK_PATH": f"{scratch}/audit.jsonl",
                "MIPSORCU_AUDIT_FALLBACK_ARCHIVE_DIR": f"{scratch}/audit-archive",
                "MIPSORCU_SIEM_BUFFER_PATH": f"{scratch}/siem.jsonl",
                "MIPSORCU_SCHEDULER_LOCAL_ARCHIVE_DIR": f"{scratch}/scheduler-archive",
            }
        )
        if stage == "_mixed_fixture_verify":
            sys.stdout.buffer.write(checked(
                "verify four converted synthetic versions",
                [str(INPUTS / "disposable_legacy_fixture"), "--verify"],
                data=json.dumps({
                    "owner": config["mixed_owner_id"],
                    "legacy_id": config["mixed_legacy_id"],
                    "v02_id": config["mixed_v02_id"],
                    "key": app_env["MIPSORCU_MASTER_KEY"],
                    "rows": config["mixed_verify_rows"],
                }).encode(), env=env, timeout=30,
            ))
            return

        if stage == "_mixed_fixture":
            # The example receives only ephemeral synthetic values over stdin.
            sys.stdout.buffer.write(checked(
                "generate disposable legacy rows", [str(INPUTS / "disposable_legacy_fixture")],
                data=json.dumps({"owner": config["mixed_owner_id"],
                                 "old_key": app_env["MIPSORCU_MASTER_KEY"]}).encode(),
                env=env, timeout=30,
            ))
            return

        if stage == "_public_key":
            sys.stdout.buffer.write(
                checked(
                    "product signature-key public-key",
                    ["mipsorcu", "signature-key", "public-key", "--format", "json"],
                    env=app_env,
                )
            )
            return

        probe = partial(checked, "check loopback health")
        eventually(
            "PostgREST",
            lambda: (
                probe(
                    [
                        "curl",
                        "--noproxy",
                        "*",
                        "-fsS",
                        f"http://{LOOPBACK}:{REST_PORT}/",
                    ],
                    env=env,
                    timeout=3,
                )
                is not None
            ),
        )
        audit_append_unavailable = threading.Event()
        audit_append_rejected = threading.Event()
        audit_boundary_capture = threading.Event()
        audit_boundary_events = []
        audit_boundary_lock = threading.Lock()
        readonly_fallback_fault = None
        if stage == "_failure_injection_readonly_fallback":
            from disposable_readonly_fallback import ReadonlyFallbackFault

            readonly_fallback_fault = ReadonlyFallbackFault()
            path = Path(scratch) / "readonly-fallback" / "audit.jsonl"
            path.parent.mkdir(mode=0o700)
            path.touch(mode=0o600, exist_ok=False)
            app_env["MIPSORCU_AUDIT_FALLBACK_PATH"] = str(path)
            app_env["RUST_LOG"] = "error"
        ledger_fault = None
        if stage == "_failure_injection_ledger":
            from disposable_ledger import LedgerSignatureFault

            ledger_fault = LedgerSignatureFault()
        scheduler_settlement_fault = None
        if stage == "_scheduler_settlement":
            from disposable_scheduler_settlement import SchedulerSettlementFault
            scheduler_settlement_fault = SchedulerSettlementFault()
        elif stage == "_scheduler_business_fixture":
            from disposable_scheduler_business_recovery import BusinessRecoveryObservation
            scheduler_settlement_fault = BusinessRecoveryObservation()
        with ThreadingHTTPServer(
            (LOOPBACK, API_PORT),
            partial(
                Gateway,
                jwks=json.dumps(config["jwks"]).encode(),
                audit_append_unavailable=audit_append_unavailable,
                audit_append_rejected=audit_append_rejected,
                ledger_fault=ledger_fault,
                readonly_fallback_fault=readonly_fallback_fault,
                audit_boundary_capture=audit_boundary_capture,
                audit_boundary_events=audit_boundary_events,
                audit_boundary_lock=audit_boundary_lock,
                scheduler_settlement_fault=scheduler_settlement_fault,
            ),
        ) as gateway:
            threading.Thread(target=gateway.serve_forever, daemon=True).start()
            if stage in ("_bootstrap", "_bootstrap_verify", "_bootstrap_reject"):
                try:
                    if stage == "_bootstrap_verify":
                        output = checked("verify initial pair",
                            ["mipsorcu", "auditor", "verify", "--from-sequence", "1",
                             "--to-sequence", "2", "--format", "json"], env=app_env)
                    elif stage == "_bootstrap_reject":
                        result = subprocess.run(
                            ["mipsorcu", "signature-key", "bootstrap", "--key-version", "1"],
                            env=app_env, capture_output=True, timeout=30, check=False)
                        if (result.returncode == 0 or result.stdout
                            or b"bootstrap outcome not established" not in result.stderr):
                            raise RuntimeError("unexpected repeat bootstrap result")
                        output = b"rejected\n"
                    else:
                        # Race two actual fresh-ID invocations. One and only
                        # one may commit; every losing response must be closed.
                        def attempt():
                            return subprocess.run(
                                ["mipsorcu", "signature-key", "bootstrap", "--key-version", "1"],
                                env=app_env, capture_output=True, timeout=30, check=False)
                        with ThreadPoolExecutor(max_workers=2) as workers:
                            futures = [workers.submit(attempt) for _ in range(2)]
                            attempts = [future.result() for future in futures]
                        winners = [result for result in attempts if result.returncode == 0]
                        losers = [result for result in attempts if result.returncode != 0]
                        if (len(winners) != 1 or len(losers) != 1 or losers[0].stdout
                            or b"bootstrap outcome not established" not in losers[0].stderr):
                            raise RuntimeError("initial bootstrap concurrency contract was not met")
                        output = winners[0].stdout
                    sys.stdout.buffer.write(output)
                finally:
                    gateway.shutdown()
                return
            if stage in ("_mixed_attempt", "_mixed_finish", "_mixed_verify", "_mixed_ledger",
                         "_mixed_retirement_plan", "_mixed_retired_cli", "_mixed_retirement_migrate"):
                from disposable_mixed_rotation import run_command_phase

                try:
                    if stage == "_mixed_retired_cli":
                        audit_boundary_capture.set()
                    result = run_command_phase(stage, config, app_env, scratch, checked)
                    if stage == "_mixed_retired_cli" and audit_boundary_events:
                        raise RuntimeError("retired CLI unexpectedly sent a request")
                    sys.stdout.write(json.dumps(result))
                finally:
                    gateway.shutdown()
                return
            if stage in ("_auxiliary_plan", "_auxiliary_verify"):
                from disposable_auxiliary_activation import run_read_phase

                try:
                    sys.stdout.write(json.dumps(run_read_phase(stage, config, app_env, checked)))
                finally:
                    gateway.shutdown()
                return
            if stage == "_scheduler_business_fixture":
                from disposable_scheduler_business_recovery import run_fixture_phase
                try:
                    result = run_fixture_phase(config, app_env, scratch, scheduler_settlement_fault,
                                               REST_PORT, INPUTS, checked)
                    sys.stdout.write(json.dumps(result))
                finally:
                    gateway.shutdown()
                return
            if stage == "_scheduler_settlement":
                from disposable_scheduler_settlement import run_suite

                try:
                    result = run_suite(
                        config, app_env, scratch, scheduler_settlement_fault, REST_PORT
                    )
                    sys.stdout.write(json.dumps(result))
                finally:
                    gateway.shutdown()
                return
            if stage == "_scheduler_recovery_status":
                job = config["recovery_job"]
                if job != "monthly_archive_upload":
                    raise RuntimeError("unexpected recovery fixture job")
                try:
                    # Confirm a real unprivileged request is rejected by PostgREST,
                    # not merely rejected by client-side argument validation.
                    with closing(HTTPConnection(LOOPBACK, REST_PORT, timeout=5)) as connection:
                        connection.request(
                            "POST", "/rpc/rpc_scheduler_recovery_snapshot",
                            json.dumps({"p_job_name": job}),
                            {"Authorization": f"Bearer {config['owner']}",
                             "Content-Type": "application/json"},
                        )
                        response = connection.getresponse()
                        response.read()
                        if response.status not in (401, 403):
                            raise RuntimeError("disposable owner could read operator scheduler state")
                    sys.stdout.buffer.write(checked(
                        "product scheduler recovery-status",
                        ["mipsorcu", "scheduler", "recovery-status", "--job", job, "--format", "json"],
                        env=app_env,
                    ))
                finally:
                    gateway.shutdown()
                return
            if stage == "_failure_injection_inactive_key":
                assert_inactive_key_startup(app_env)
            if stage == "_kek_rotation":
                if config.get("test_cli") is not True:
                    raise RuntimeError("KEK rotation requires the disposable CLI fixture")
                prepare_rotated_keyring(app_env, scratch, config["rotation"])
            server = subprocess.Popen(
                ["mipsorcu", "server"],
                env=app_env,
                stdout=subprocess.PIPE
                if readonly_fallback_fault
                else subprocess.DEVNULL,
                stderr=subprocess.STDOUT
                if readonly_fallback_fault
                else subprocess.DEVNULL,
            )
            audit_reader = None
            if readonly_fallback_fault is not None:
                audit_reader = threading.Thread(
                    target=readonly_fallback_fault.collect_failure_audits,
                    args=(server.stdout,),
                    daemon=True,
                )
                audit_reader.start()
            try:
                url = f"http://{LOOPBACK}:{APP_PORT}"
                eventually(
                    "product server",
                    lambda: (
                        server.poll() is None
                        and json.loads(
                            probe(
                                ["curl", "--noproxy", "*", "-fsS", f"{url}/ready"],
                                env=env,
                                timeout=3,
                            )
                        )["status"]
                        == "ready"
                    ),
                )
                if stage in ("_mixed_before", "_mixed_after"):
                    from disposable_mixed_rotation import run_server_phase

                    sys.stdout.write(json.dumps(run_server_phase(
                        stage, config, loopback_request, APP_PORT, eventually)))
                elif stage in ("_auxiliary_before", "_auxiliary_no_pin", "_auxiliary_after"):
                    from disposable_auxiliary_activation import run_server_phase

                    sys.stdout.write(json.dumps(run_server_phase(stage, config, loopback_request, APP_PORT)))
                elif stage == "_kek_rotation":
                    from disposable_cli import call

                    # New-only server must return the known synthetic latest value.
                    user = env | {"MIPSORCU_SERVER_URL": url,
                                  "MIPSORCU_USER_JWT": config["owner"]}
                    if call(user, "new-only KEK read", "get",
                            config["rotation"]["secret_id"]) != b"disposable-cli-rotated\n":
                        raise RuntimeError("disposable new-only KEK read failed")
                    print("Passed new-key-only client read and rotation ledger verification", flush=True)
                elif stage == "_outage_server":
                    if sys.stdin.buffer.read(1):
                        raise RuntimeError(
                            "unexpected data on outage test server input"
                        )
                elif stage == "_failure_injection_auth":
                    scenario_env = env | {
                        "MIPSORCU_BASE_URL": url,
                        "MIPSORCU_JWT": config["owner"],
                        "MIPSORCU_AUDITOR_JWT": config["auditor"],
                        "MIPSORCU_OTHER_USER_JWT": config["other_user"],
                    }
                    failed = False
                    for name in AUTH_FAILURE_SCENARIOS:
                        # On failure the existing scripts can include response bodies.
                        try:
                            checked(
                                f"auth failure scenario {name}",
                                ["bash", str(INPUTS / "failure-injection" / name)],
                                env=scenario_env,
                                timeout=60,
                            )
                        except RuntimeError as error:
                            print(error, file=sys.stderr, flush=True)
                            failed = True
                        else:
                            print(f"Passed auth failure scenario {name}", flush=True)
                    if failed:
                        raise RuntimeError("one or more auth failure scenarios failed")
                elif stage == "_failure_injection_auditor_boundary":
                    run_auditor_boundary_scenario(
                        loopback_request,
                        audit_boundary_capture,
                        audit_boundary_events,
                        audit_boundary_lock,
                        config,
                    )
                elif stage == "_failure_injection_audit":
                    from disposable_audit import run_audit_fallback_scenario

                    run_audit_fallback_scenario(
                        partial(loopback_request, APP_PORT),
                        eventually,
                        audit_append_unavailable,
                        audit_append_rejected,
                        config["auditor"],
                        Path(app_env["MIPSORCU_AUDIT_FALLBACK_PATH"]),
                    )
                elif readonly_fallback_fault is not None:
                    readonly_fallback_fault.verify(
                        partial(loopback_request, APP_PORT),
                        partial(loopback_request, API_PORT),
                        eventually,
                        config["owner"],
                        config["auditor"],
                        path,
                        secret_create_test_payload(),
                    )
                elif (
                    stage == "_failure_injection_inactive_key"
                    or ledger_fault is not None
                ):
                    status, _ = loopback_request(
                        APP_PORT,
                        "POST",
                        "/v1/secrets",
                        body=secret_create_test_payload(),
                        bearer=config["owner"],
                    )
                    if status != 201:
                        raise RuntimeError(
                            "secret creation did not produce a signed ledger entry"
                        )
                    if ledger_fault is not None:
                        ledger_fault.verify(app_env)
                    else:
                        print(
                            "Passed inactive signing key scenario 08: startup refused, active key recovered",
                            flush=True,
                        )
                else:
                    scenario_env = app_env | {
                        "MIPSORCU_BASE_URL": url,
                        "MIPSORCU_E2E_MODE": "host",
                        "MIPSORCU_E2E_STATE_DIR": f"{scratch}/state",
                        "MIPSORCU_JWT": config["owner"],
                        "MIPSORCU_AUDITOR_JWT": config["auditor"],
                    }
                    checked(
                        "run existing product E2E scenarios",
                        ["bash", "/inputs/run-all.sh"],
                        env=scenario_env,
                        timeout=300,
                        visible=True,
                    )
                    if config["test_cli"]:
                        from disposable_cli import run_cli_suite

                        cli_secret = run_cli_suite(env, config["owner"], config["auditor"])
                        # Reuse the existing independent checks against the secret
                        # created by the client, not the earlier API fixture.
                        (Path(scratch) / "state" / "secret_id").write_text(cli_secret + "\n")
                        for name in ("05-verify-audit.sh", "06-verify-ledger.sh", "07-auditor-verify.sh"):
                            checked(f"verify client lifecycle: {name}",
                                    ["bash", str(INPUTS / name)],
                                    env=scenario_env, timeout=30)
                        print("Passed independent audit and ledger verification for the user CLI", flush=True)
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
                gateway.shutdown()
                if audit_reader is not None:
                    audit_reader.join(timeout=5)
                    if audit_reader.is_alive():
                        raise RuntimeError(
                            "disposable audit diagnostic reader did not stop"
                        )


def main():
    if sys.argv[1:] in (
        ["_public_key"],
        ["_bootstrap"],
        ["_bootstrap_verify"],
        ["_bootstrap_reject"],
        ["_kek_rotation"],
        ["_scheduler_recovery_status"],
        ["_scheduler_settlement"],
        ["_scheduler_business_fixture"],
        ["_mixed_fixture"],
        ["_mixed_fixture_verify"],
        ["_mixed_before"],
        ["_mixed_attempt"],
        ["_mixed_finish"],
        ["_mixed_after"],
        ["_mixed_verify"],
        ["_mixed_ledger"],
        ["_mixed_retirement_plan"],
        ["_mixed_retired_cli"],
        ["_mixed_retirement_migrate"],
        ["_auxiliary_before"],
        ["_auxiliary_plan"],
        ["_auxiliary_no_pin"],
        ["_auxiliary_after"],
        ["_auxiliary_verify"],
        ["_suite"],
        ["_failure_injection_auth"],
        ["_failure_injection_auditor_boundary"],
        ["_failure_injection_audit"],
        ["_failure_injection_readonly_fallback"],
        ["_failure_injection_inactive_key"],
        ["_failure_injection_ledger"],
        ["_outage_server"],
    ):
        suite(sys.argv[1])
        return
    if (
        len(sys.argv) == 3
        and sys.argv[1] == "_outage_probe"
        and sys.argv[2]
        in {
            "before",
            "down",
            "after",
        }
    ):
        outage_probe(sys.argv[2])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument(
        "--cli-binary", type=Path,
        help="also test the separate Linux client against the disposable stack",
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--prepare-images-only",
        dest="stage_command",
        action="store_const",
        const="_prepare_images_only",
        help="verify fixed local test image digests (pull only with --pull-images); no containers or auth setup",
    )
    modes.add_argument(
        "--mixed-rotation",
        dest="stage_command",
        action="store_const",
        const="_mixed_rotation",
        help="verify mixed legacy/v0.2 migration and old-key retirement eligibility in the owned disposable stack",
    )
    parser.add_argument(
        "--mixed-fixture-binary", type=Path,
        help="Linux disposable_legacy_fixture example; required only by --mixed-rotation",
    )
    modes.add_argument(
        "--auxiliary-activation",
        dest="stage_command",
        action="store_const",
        const="_auxiliary_activation",
        help="verify explicit owner activation and independent auditor in the owned isolated disposable stack",
    )
    modes.add_argument(
        "--scheduler-business-recovery",
        dest="stage_command", action="store_const", const="_scheduler_business_recovery",
        help="explicit synthetic linked migration/restore bodies and active auxiliary operator settlement",
    )
    parser.add_argument("--scheduler-fixture-binary", type=Path,
        help="Linux libtest executable; required exclusively by --scheduler-business-recovery")
    modes.add_argument(
        "--scheduler-settlement",
        dest="stage_command",
        action="store_const",
        const="_scheduler_settlement",
        help="run only the real scheduler/operator CLI settlement in the isolated database",
    )
    modes.add_argument(
        "--failure-injection-auth",
        dest="stage_command",
        action="store_const",
        const="_failure_injection_auth",
        help="run only the four authentication and authorization failure scenarios",
    )
    modes.add_argument(
        "--failure-injection-auditor-boundary",
        dest="stage_command",
        action="store_const",
        const="_failure_injection_auditor_boundary",
        help="verify all auditor API routes, authorization, methods, and read-only backend access",
    )
    modes.add_argument(
        "--failure-injection-outage",
        dest="stage_command",
        action="store_const",
        const="_outage_server",
        help="run only the Supabase outage and recovery scenario",
    )
    modes.add_argument(
        "--failure-injection-audit",
        dest="stage_command",
        action="store_const",
        const="_failure_injection_audit",
        help="run only the audit RPC failure and fallback resend scenario",
    )
    modes.add_argument(
        "--failure-injection-readonly-fallback",
        dest="stage_command",
        action="store_const",
        const="_failure_injection_readonly_fallback",
        help="run only the read-only audit fallback and RPC failure scenario",
    )
    modes.add_argument(
        "--failure-injection-inactive-key",
        dest="stage_command",
        action="store_const",
        const="_failure_injection_inactive_key",
        help="run only the unregistered signing key startup scenario",
    )
    modes.add_argument(
        "--failure-injection-ledger",
        dest="stage_command",
        action="store_const",
        const="_failure_injection_ledger",
        help="run only the invalid ledger signature verification scenario",
    )
    parser.set_defaults(stage_command="_suite")
    parser.add_argument(
        "--pull-images",
        action="store_true",
        help="pull the pinned base images before setup",
    )
    args = parser.parse_args()
    if os.getuid() == 0:
        raise RuntimeError("refusing to run disposable E2E as host root")
    if args.scheduler_fixture_binary is not None:
        run(args.binary, args.pull_images, args.stage_command, args.cli_binary,
            args.mixed_fixture_binary, args.scheduler_fixture_binary)
    elif args.mixed_fixture_binary is None:
        run(args.binary, args.pull_images, args.stage_command, args.cli_binary)
    else:
        run(args.binary, args.pull_images, args.stage_command, args.cli_binary, args.mixed_fixture_binary)


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        main()
    except (
        KeyboardInterrupt,
        RuntimeError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        print(
            f"Disposable E2E failed ({type(error).__name__})"
            + (f": {error}" if isinstance(error, RuntimeError) else ""),
            file=sys.stderr,
        )
        sys.exit(1)

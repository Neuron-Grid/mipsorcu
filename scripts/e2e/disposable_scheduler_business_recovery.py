"""Explicit synthetic business-body settlement on the isolated active auxiliary DB."""
import hashlib
import json
import re
import uuid
from datetime import datetime
from pathlib import Path
from threading import Lock

from disposable_auxiliary_activation import run_activation_e2e
from disposable_scheduler_settlement import call, request, require

JOBS = ("daily_envelope_lazy_migration", "quarterly_restore_drill_reminder")
SLOTS = dict(zip(JOBS, ("2026-04-08T04:00:00Z", "2026-04-01T05:00:00Z")))
SCOPE_ENV = "MIPSORCU_SCHEDULER_RECOVERY_SCOPE"
FIXTURE_TEST = "scheduler::disposable_business_fixture::disposable_linked_business_runs"


def canonical_uuid(value):
    return isinstance(value, str) and str(uuid.UUID(value)) == value


class BusinessRecoveryObservation:
    """Capture real settlement requests in memory for the ordinary-role control."""
    def __init__(self):
        self.lock = Lock()
        self.settlements = []

    def disposition(self, method, route, body):
        return None

    def observed(self, method, route, request_body, status, response_body):
        if method == "POST" and route == "/rest/v1/rpc/rpc_scheduler_reconcile_verified":
            with self.lock:
                self.settlements.append((json.loads(request_body), status))

    def snapshot(self):
        with self.lock:
            return list(self.settlements)


def require_fixture_result(output):
    require(b"running 1 test" in output and b"test result: ok. 1 passed; 0 failed;" in output
            and (FIXTURE_TEST + " ... ok").encode() in output,
            "fixture executable did not run exactly the expected test")


def run_fixture_phase(config, app_env, scratch, observation, rest_port, inputs, checked):
    scope_dir = Path(scratch).resolve() / "business-scope"
    scope_dir.mkdir(mode=0o700)
    operator_env = app_env | {SCOPE_ENV: str(scope_dir / "scope")}
    fixture_env = operator_env | {
        "MIPSORCU_DISPOSABLE_SCHEDULER_FIXTURE": "business-recovery-v1",
        "MIPSORCU_DISPOSABLE_LEGACY_IDS": json.dumps(config["business_legacy_ids"]),
        "MIPSORCU_DISPOSABLE_OWNER": config["mixed_owner_id"],
    }
    # The test process exits (and releases the actual scope) before a separate
    # product operator CLI can obtain it. Zero matched libtests is not success.
    output = checked("run exactly one isolated linked scheduler fixture",
            [str(inputs / "disposable_scheduler_fixture"), FIXTURE_TEST,
             "--ignored", "--exact", "--test-threads=1"],
            env=fixture_env, timeout=180)
    require_fixture_result(output)
    service = app_env["MIPSORCU_SUPABASE_SERVICE_ROLE_KEY"]

    def head():
        code, rows = request(rest_port, service, "GET",
            "/ledger_chain_state?select=last_sequence_no,last_entry_hash&chain_id=eq.global")
        require(code == 200 and isinstance(rows, list) and len(rows) == 1,
                "independent active chain head unavailable")
        return rows[0]

    before = head()
    settled = {}
    for job in JOBS:
        status = call(operator_env, job, "recovery-status")
        require(status["outcome"] == "reconciliation_required", "expected held business run")
        run = status["snapshot"]["run"]
        owner, generation = run["owner_id"], run["fencing_token"]
        require(canonical_uuid(owner) and type(generation) is int and generation > 0
                and run["status"] == "started"
                and datetime.fromisoformat(run["scheduled_at"]) == datetime.fromisoformat(SLOTS[job]),
                "invalid exact held business run")
        marker = scope_dir / f".mipsorcu-ack-{owner}-{generation}.commit"
        receipt = scope_dir / f".mipsorcu-ack-{owner}-{generation}.receipt"
        require(marker.is_file() and marker.stat().st_size == 32
                and receipt.is_file() and receipt.stat().st_size > 0, "durable business ACK missing")
        saved = marker.with_suffix(".held")
        initial, mutation_count = head(), len(observation.snapshot())
        require(not saved.exists(), "unexpected saved marker")
        marker.rename(saved)
        try:
            call(operator_env, job, "recovery-settle", expect=2, error="scheduler_ack_missing")
            require(head() == initial and len(observation.snapshot()) == mutation_count,
                    "missing ACK entered real mutation")
        finally:
            saved.rename(marker)
        outcome = call(operator_env, job, "recovery-settle")
        after = head()
        require(outcome["outcome"] == "reconciled_completed" and outcome["job_name"] == job
                and outcome["previous_process_stopped"] is True
                and outcome["external_side_effects_applicable"] is False
                and outcome["old_slot_retry_authorized"] is False
                and after["last_sequence_no"] == initial["last_sequence_no"] + 1
                and outcome["sequence_no"] == after["last_sequence_no"]
                and after["last_entry_hash"] == "\\x" + outcome["entry_hash"],
                "business settlement did not append exactly one signed entry")
        terminal = call(operator_env, job, "recovery-status")
        require(terminal["outcome"] == "terminal_run_observed"
                and terminal["snapshot"]["run"]["status"] == "completed"
                and terminal["snapshot"]["run"]["owner_id"] == owner
                and terminal["snapshot"]["run"]["fencing_token"] == generation,
                "business settlement closed wrong tuple")
        call(operator_env, job, "recovery-settle", expect=2,
             error="scheduler recovery scope does not prove the held run stopped")
        observed = observation.snapshot()
        require(len(observed) == mutation_count + 1 and observed[-1][1] == 200 and head() == after,
                "repeated business settlement entered mutation")
        code, _ = request(rest_port, config["owner"], "POST",
            "/rpc/rpc_scheduler_reconcile_verified", observed[-1][0])
        require(code in (401, 403), "ordinary role entered business settlement RPC")
        code, rejected = request(rest_port, service, "POST", "/rpc/rpc_acquire_scheduler_lock",
            {"p_job_name": job, "p_owner_id": str(uuid.uuid4()),
             "p_scheduled_at": run["scheduled_at"], "p_ttl_seconds": 3600})
        require(code == 200 and rejected == {"acquired": False, "fencing_token": None}
                and head() == after, "settled old business slot was replayable")
        settled[job] = {"owner": owner, "generation": generation, "slot": SLOTS[job],
                        "sequence": outcome["sequence_no"], "hash": outcome["entry_hash"]}
    final = head()
    require(final["last_sequence_no"] == before["last_sequence_no"] + 2,
            "settlement changed unexpected number of entries")
    evidence = {}
    for chain in ("audit", "restore_integrity"):
        report = json.loads(checked("verify active auxiliary business history",
            ["mipsorcu", "auditor", "verify-auxiliary", "--chain-type", chain,
             "--chain-id", chain, "--format", "json"], env=operator_env, timeout=120))
        require(report.get("valid") is True and report.get("chain_present") is True
                and report.get("global_checked_count") == final["last_sequence_no"]
                and "\\x" + report.get("global_last_entry_hash", "") == final["last_entry_hash"],
                "independent active auxiliary auditor rejected business settlement")
        evidence[chain] = {"sets": report["auxiliary_checked_count"],
                           "links": report["chain_entry_count"], "heads": report["checked_chain_count"]}
    return {"settled": settled, "head": final, "auxiliary": evidence}


def verify_business_references(batches, restore, completions, reconciled, settled):
    require(len(batches) == 3 and len(restore) == 1 and len(completions) == 2 and len(reconciled) == 2,
            "actual business ledger receipt counts differ")
    require([b["payload"]["migration_batch_ordinal"] for b in batches] == [1,2,3]
        and all(b["payload"]["batch_size"] == b["payload"]["success_count"] == 1
                and b["payload"]["failure_count"] == 0 for b in batches)
        and restore[0]["payload"]["sample_count"] == 3, "business ledger workset differs")
    for job in JOBS:
        exp = settled[job]
        completion = next(e for e in completions if e["payload"]["job_name"] == job)
        settlement = next(e for e in reconciled if e["payload"]["job_name"] == job)
        identity = {"job_name":job, "scheduled_at":exp["slot"],
                    "scheduler_owner_id":exp["owner"], "scheduler_generation":exp["generation"]}
        require(all(completion["payload"].get(k) == v and settlement["payload"].get(k) == v
                    for k,v in identity.items())
                and settlement["seq"] == exp["sequence"] and settlement["hash"] == exp["hash"]
                and settlement["payload"]["completion_ack_binding"] == completion["payload"]["completion_ack_binding"],
                "independent DB/CLI exact tuple mismatch")
        if job == JOBS[0]:
            lines = ["mipsorcu-envelope-run-manifest-v1",
                     "|".join([job, exp["slot"], exp["owner"], str(exp["generation"]), "3","3","3","0"])]
            for ordinal, row in enumerate(batches, 1):
                require(all(row["payload"].get(k) == v for k,v in identity.items())
                        and row["seq"] < completion["seq"], "batch tuple or ordering differs")
                lines.append("|".join(map(str,[ordinal,row["seq"],row["id"],row["hash"],
                    row["source"],row["request"],1,1,0])))
            manifest = "\n".join(lines) + "\n"
            binding = hashlib.sha3_256(b"mipsorcu.envelope-migration.recovery-binding.v1\0"+manifest.encode("ascii")).hexdigest()
            proof = {"migration_batch_count":3, "migration_selected_count":3,
                     "migration_success_count":3, "migration_failure_count":0,
                     "migration_batch_manifest": manifest, "migration_manifest_sha3": binding}
        else:
            row = restore[0]
            require(row["seq"] < completion["seq"], "restore business sequence differs")
            proof = {"restore_audit_event_id":row["source"], "restore_ledger_entry_id":row["id"],
                "restore_ledger_entry_hash":row["hash"], "restore_ledger_sequence_no":row["seq"],
                "restore_request_id":row["request"], "restore_sample_count":3}
        require(all(completion["payload"].get(k) == v and settlement["payload"].get(k) == v
                    for k,v in proof.items()), "independent business proof differs from signed records")


def run_business_recovery_e2e(docker, runner, postgres, run_id, psql, config, public_key,
                              checked, runner_command):
    def sql(statement, *variables):
        identity = checked("verify owned business recovery database",
            [*docker, "inspect", "--format",
             '{{.Id}}|{{index .Config.Labels "mipsorcu.disposable-e2e"}}|{{.HostConfig.NetworkMode}}|{{len .HostConfig.PortBindings}}',
             postgres]).decode().strip().split("|")
        require(identity == [postgres, run_id, "none", "0"], "business database identity changed")
        args = [*psql]
        for key, value in variables:
            args.extend(["-v", f"{key}={value}"])
        return checked("owned business recovery SQL", args, data=statement.encode(), timeout=30)

    require(json.loads(sql("select jsonb_build_object('secrets',(select count(*) from public.secrets),"
        "'activation',(select count(*) from public.ledger_auxiliary_activation),"
        "'runs',(select count(*) from public.scheduler_job_runs));")) ==
        {"secrets": 0, "activation": 0, "runs": 0}, "fixture database is not fresh")
    output = checked("generate fresh disposable legacy versions",
        runner_command(docker, runner, "_mixed_fixture"), data=json.dumps(config).encode(), timeout=60)
    require(0 < len(output) <= 16384, "legacy fixture output exceeds limit")
    rows = json.loads(output)
    require(isinstance(rows, list) and len(rows) == 3 and [r.get("version") for r in rows] == [1,2,3],
            "legacy fixture shape invalid")
    legacy = rows[0]["secret_id"]
    ids = []
    for row in rows:
        require(set(row) == {"request_id", "secret_id", "secret_version_id", "owner",
            "version", "created_at", "ciphertext", "encrypted_data_key", "nonce", "aad"}
            and all(canonical_uuid(row[k]) for k in ("request_id", "secret_id", "secret_version_id", "owner"))
            and row["secret_id"] == legacy and row["owner"] == config["mixed_owner_id"]
            and re.fullmatch(r"[0-9a-f]{82}", row["ciphertext"])
            and re.fullmatch(r"[0-9a-f]{146}", row["encrypted_data_key"])
            and re.fullmatch(r"[0-9a-f]{48}", row["nonce"])
            and isinstance(row["aad"], dict), "legacy fixture fields invalid")
        ids.append(row["secret_version_id"])
    require(len(set(ids)) == 3, "duplicate synthetic legacy IDs")
    # Historical pre-activation rows only; no active writer bypass.
    seed = """begin;
create temp table business_rows as select value as r, ordinality as n
from jsonb_array_elements(:'rows'::jsonb) with ordinality;
"""
    for version in (1,2,3):
        action = "encrypt_create" if version == 1 else "encrypt_rotate"
        seed += f"""select secret_version_id from business_rows cross join lateral public.rpc_write_secret_version(
          (r->>'request_id')::uuid,'{action}',(r->>'secret_id')::uuid,(r->>'owner')::uuid,
          'mixed-rotation-e2e','mixed-rotation-e2e',(r->>'created_at')::timestamptz,
          (r->>'version')::integer,decode(r->>'ciphertext','hex'),decode(r->>'encrypted_data_key','hex'),
          1,'xchacha20-poly1305',decode(r->>'nonce','hex'),r->'aad',(r->>'secret_version_id')::uuid)
          where n={version};
"""
    require(sql(seed + "commit;", ("rows", json.dumps(rows))).decode().splitlines() == ids,
            "legacy seed receipt mismatch")
    active, written = run_activation_e2e(docker, runner, postgres, run_id, psql, config, public_key,
                                         checked, runner_command)
    expected_secrets = {legacy, written["secret_id"], written["new_secret_id"]}
    require(len(expected_secrets) == 3 and all(canonical_uuid(value) for value in expected_secrets),
            "unexpected active synthetic secret identities")

    def state():
        return json.loads(sql("""select jsonb_build_object(
          'secrets',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'owner',owner_user_id) order by id),'[]') from public.secrets),
          'versions',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'secret_id',secret_id,
              'version',version,'legacy',encrypted_data_key is not null,'wrapped',wrapped_dek is not null,
              'wrap_alg',dek_wrap_algorithm) order by id),'[]') from public.secret_versions),
          'runs',(select coalesce(jsonb_agg(to_jsonb(r) order by job_name),'[]') from public.scheduler_job_runs r),
          'ledger',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'seq',sequence_no,'hash',encode(entry_hash,'hex'),
             'kind',entry_type,'payload',payload,'source',source_event_id,'request',request_id) order by sequence_no),'[]') from public.ledger_entries),
          'audit',(select coalesce(jsonb_agg(jsonb_build_object('id',id,'request',request_id,'action',action,
             'result',result,'metadata',metadata_json) order by id),'[]') from public.audit_events
             where action in ('scheduler_job_started','scheduler_job_completed','scheduler_job_reconciled',
                'scheduler_job_failed','key_rotation_envelope_migrated','restore_test')),
          'activation',(select prior_global_sequence_no from public.ledger_auxiliary_activation),
          'sets',(select count(*) from public.ledger_auxiliary_link_sets),
          'heads',(select count(*) from public.ledger_auxiliary_chain_heads),
          'unbound',(select count(*) from public.ledger_entries e where e.sequence_no>(select prior_global_sequence_no from public.ledger_auxiliary_activation)
             and not exists(select 1 from public.ledger_auxiliary_link_sets a where a.global_ledger_entry_id=e.id
              and a.global_sequence_no=e.sequence_no and a.global_entry_hash=e.entry_hash)),
          'audit_links',(select count(*) from public.ledger_auxiliary_links where chain_id='audit'),
          'restore_links',(select count(*) from public.ledger_auxiliary_links where chain_id='restore_integrity'),
          'failures',(select count(*) from public.envelope_migration_failures),
          'head',(select last_sequence_no from public.ledger_chain_state where chain_id='global'));"""))

    before = state()
    require({v["id"] for v in before["secrets"]} == expected_secrets
        and all(v["owner"] == config["mixed_owner_id"] for v in before["secrets"])
        and {v["id"] for v in before["versions"] if v["legacy"]} == set(ids)
        and not before["runs"] and before["failures"] == 0 and before["unbound"] == 0,
        "synthetic active scope differs before direct body")
    payload = active | {"business_legacy_ids": ids}
    output = checked("run isolated business fixture and operator CLI",
        runner_command(docker, runner, "_scheduler_business_fixture"),
        data=json.dumps(payload).encode(), timeout=300)
    require(0 < len(output) <= 16384, "business result exceeds limit")
    result = json.loads(output)
    final = state()
    require(final["secrets"] == before["secrets"] and final["failures"] == 0
        and final["ledger"][:len(before["ledger"])] == before["ledger"]
        and final["activation"] == before["activation"] and final["unbound"] == 0
        and final["sets"] == final["head"] - final["activation"],
        "active business settlement changed earlier identity/history")
    old = {v["id"]: v for v in before["versions"]}
    new = {v["id"]: v for v in final["versions"]}
    require(old.keys() == new.keys(), "body added or removed secret versions")
    for identity, row in new.items():
        if identity in ids:
            require(row == old[identity] | {"legacy":False,"wrapped":True,"wrap_alg":"envvar-xchacha-v2"},
                    "linked body did not convert exact legacy version")
        else:
            require(row == old[identity], "linked body changed another version")
    appended = final["ledger"][len(before["ledger"]):]
    batches = [entry for entry in appended if entry["kind"] == "envelope_migration_batch_completed"]
    restore = [entry for entry in appended if entry["kind"] == "restore_test_completed"]
    completions = [entry for entry in appended if entry["kind"] == "scheduler_job_completed"]
    reconciled = [entry for entry in appended if entry["kind"] == "scheduler_job_reconciled"]
    verify_business_references(batches, restore, completions, reconciled, result["settled"])
    audit_by_id = {event["id"]: event for event in final["audit"]}
    require(len(audit_by_id) == len(final["audit"]), "duplicate business audit identity")
    for entry, action in [(entry, "key_rotation_envelope_migrated") for entry in batches] + [
            (restore[0], "restore_test")] + [(entry, "scheduler_job_completed") for entry in completions] + [
            (entry, "scheduler_job_reconciled") for entry in reconciled]:
        event = audit_by_id.get(entry["source"], {})
        require(event.get("action") == action and event.get("result") == "success"
            and event.get("request") == entry["request"], "signed source audit identity differs")
    for job in JOBS:
        exp = result["settled"][job]
        matches = [event for event in final["audit"] if event["metadata"].get("job_name") == job
                   and event["metadata"].get("scheduler_owner_id") == exp["owner"]
                   and event["metadata"].get("scheduler_generation") == exp["generation"]
                   and event["metadata"].get("scheduled_at") == exp["slot"]]
        require(sum(event["action"] == "scheduler_job_started" and event["result"] == "success"
                    for event in matches) == 1
            and not any(event["action"] == "scheduler_job_failed" for event in matches),
            "independent start/failure audit lifecycle differs")
    require({r["job_name"] for r in final["runs"]} == set(JOBS), "unexpected other scheduler run")
    for job in JOBS:
        expected = result["settled"][job]
        run = next(r for r in final["runs"] if r["job_name"] == job)
        require(run["status"] == "completed" and run["owner_id"] == expected["owner"]
            and run["fencing_token"] == expected["generation"]
            and datetime.fromisoformat(run["last_scheduled_at"]) == datetime.fromisoformat(expected["slot"]),
            "independent DB terminal run mismatch")
    require(result["head"]["last_sequence_no"] == final["head"]
        and result["auxiliary"]["audit"]["sets"] == result["auxiliary"]["restore_integrity"]["sets"] == final["sets"]
        and result["auxiliary"]["audit"]["heads"] == result["auxiliary"]["restore_integrity"]["heads"] == final["heads"]
        and result["auxiliary"]["audit"]["links"] == final["audit_links"]
        and result["auxiliary"]["restore_integrity"]["links"] == final["restore_links"],
        "independent auxiliary verifier differs from database")
    print("Passed explicit synthetic linked migration and restore bodies, held ACK rejection, active auxiliary settlement and no replay", flush=True)

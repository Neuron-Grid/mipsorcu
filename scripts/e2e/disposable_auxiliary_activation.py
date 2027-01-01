"""Opt-in activation testing inside the existing disposable E2E boundary."""

import json
import re
import secrets
import uuid

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")


def _check(condition, message):
    if not condition:
        raise RuntimeError(message)


def _request_secret(request, app_port, owner, route="/v1/secrets", version=1):
    plaintext = secrets.token_hex(16)
    body = {"device_id": "auxiliary-e2e", "plaintext_hex": plaintext}
    if route == "/v1/secrets":
        body["classification"] = "auxiliary-e2e"
    status, result = request(app_port, "POST", route, body=json.dumps(body), bearer=owner)
    _check(status == 201 and isinstance(result, dict) and result.get("version") == version,
           "active disposable secret write failed")
    identity = result.get("secret_id")
    _check(isinstance(identity, str) and str(uuid.UUID(identity)) == identity,
           "invalid disposable secret identity")
    return identity, plaintext


def run_server_phase(stage, config, request, app_port):
    owner = config["owner"]
    if stage == "_auxiliary_before":
        identity, _ = _request_secret(request, app_port, owner)
        return {"secret_id": identity}
    if stage == "_auxiliary_no_pin":
        status, result = request(app_port, "POST", "/v1/secrets", bearer=owner, body=json.dumps({
            "classification": "auxiliary-e2e", "device_id": "auxiliary-e2e",
            "plaintext_hex": secrets.token_hex(16),
        }))
        _check(status == 502 and result.get("code") in {"ledger_append_failed", "upstream_dependency_failed"},
               "same-version unpinned writer was not denied after activation")
        return {"denied": True}
    _check(stage == "_auxiliary_after", "unexpected activation server phase")
    identity = config["auxiliary_secret_id"]
    for version in range(2, 7):
        actual, plaintext = _request_secret(request, app_port, owner,
                                           f"/v1/secrets/{identity}/versions", version)
        _check(actual == identity, "active rotation changed the secret identity")
    status, result = request(app_port, "POST", f"/v1/secrets/{identity}/decrypt", bearer=owner)
    _check(status == 200 and result.get("secret_id") == identity and result.get("version") == 6
           and result.get("encoding") == "hex" and result.get("plaintext_hex") == plaintext,
           "active retained current value did not decrypt")
    other, _ = _request_secret(request, app_port, owner)
    _check(other != identity, "new active secret did not receive independent identity")
    return {"secret_id": identity, "new_secret_id": other, "version": 6}


def run_read_phase(stage, config, app_env, checked):
    if stage == "_auxiliary_plan":
        args = ["mipsorcu", "auxiliary", "activation-plan", "--expected-global-sequence",
                str(config["auxiliary_expected_sequence"]), "--expected-global-hash",
                config["auxiliary_expected_hash"], "--format", "json"]
    elif stage == "_auxiliary_verify":
        args = ["mipsorcu", "auditor", "verify-auxiliary", "--chain-type", "secret",
                "--chain-id", "secret:" + config["auxiliary_secret_id"], "--format", "json"]
    else:
        raise RuntimeError("unexpected activation read-only phase")
    raw = checked("run isolated activation command", args, env=app_env, timeout=120)
    _check(0 < len(raw) <= 16384, "activation command returned an invalid size")
    result = json.loads(raw)
    _check(isinstance(result, dict), "activation command did not return one object")
    return result


def run_activation_e2e(docker, runner, postgres, run_id, psql, config, public_key,
                       checked, runner_command):
    # Reconfirm the exact owned local database container before executing its
    # operator SQL. Its original construction also verifies no external ports,
    # network none, read-only image, label, memory and capability restrictions.
    def owned_db():
        identity = checked("verify owned activation database", [*docker, "inspect", "--format",
            '{{.Id}}|{{index .Config.Labels "mipsorcu.disposable-e2e"}}|{{.HostConfig.NetworkMode}}|{{len .HostConfig.PortBindings}}',
            postgres]).decode().strip().split("|")
        _check(identity == [postgres, run_id, "none", "0"], "activation database identity changed")

    def phase(name, current):
        raw = checked("isolated auxiliary phase " + name, runner_command(docker, runner, name),
                      data=json.dumps(current).encode(), timeout=180)
        _check(0 < len(raw) <= 16384, "activation phase did not return bounded JSON")
        value = json.loads(raw)
        _check(isinstance(value, dict), "activation phase returned an invalid result")
        return value

    def sql_json(statement):
        owned_db()
        return json.loads(checked("independent owned activation state", psql,
                                  data=statement.encode(), timeout=30))

    config = config | {"environment": config["environment"] | {"MIPSORCU_SCHEDULER_ENABLED": "false"}}
    before = phase("_auxiliary_before", config)
    old_id = before.get("secret_id")
    _check(isinstance(old_id, str) and str(uuid.UUID(old_id)) == old_id,
           "inactive phase did not return a canonical identity")
    initial = sql_json("""select jsonb_build_object('seq',g.last_sequence_no,'hash',encode(g.last_entry_hash,'hex'),
      'history',(select jsonb_agg(to_jsonb(e) order by e.sequence_no) from public.ledger_entries e),
      'activation_count',(select count(*) from public.ledger_auxiliary_activation),
      'secret_count',(select count(*) from public.secrets)) from public.ledger_chain_state g where chain_id='global';""")
    n, h = initial["seq"], initial["hash"]
    _check(type(n) is int and n > 0 and _HEX64.fullmatch(h) and len(initial["history"]) == n
           and initial["activation_count"] == 0, "inactive prefix is not independently established")
    _check(_HEX64.fullmatch(public_key), "disposable trusted public key is invalid")
    url = config["environment"]["MIPSORCU_SUPABASE_URL"]
    registry = {"schema": "mipsorcu.ledger.auxiliary.operator-keys.v1", "deployment_url": url,
                "keys": [{"signature_key_version": 1, "public_key": public_key}]}
    plan_config = config | {"environment": config["environment"] | {"MIPSORCU_AUXILIARY_VERIFICATION_KEYS": json.dumps(registry)},
                            "auxiliary_expected_sequence": n, "auxiliary_expected_hash": h}
    plan = phase("_auxiliary_plan", plan_config)
    activation, pin = plan.get("activation"), plan.get("operator_pin")
    _check(plan.keys() == {"database_mutated", "requires_owner_execution", "global_checked_count",
                           "activation", "operator_pin", "owner_sql"} and plan["database_mutated"] is False
           and plan["requires_owner_execution"] is True and plan["global_checked_count"] == n
           and isinstance(activation, dict) and isinstance(pin, dict), "invalid owner plan shape")
    digest, signature = activation.get("activation_digest"), activation.get("signature")
    _check(isinstance(digest, str) and _HEX64.fullmatch(digest) and isinstance(signature, str)
           and _HEX128.fullmatch(signature), "owner plan cryptographic shape invalid")
    _check(activation == {"schema": "mipsorcu.ledger.auxiliary.activation.v1", "prior_global_sequence_no": n,
                          "prior_global_entry_hash": h, "activation_digest": digest, "signature_key_version": 1,
                          "signature": signature}, "owner plan changed the independent boundary")
    _check(pin == {"schema": "mipsorcu.ledger.auxiliary.operator-pin.v1", "deployment_url": url,
                   "prior_global_sequence_no": n, "prior_global_entry_hash": h, "signature_key_version": 1,
                   "activation_digest": digest, "public_key": public_key}, "owner pin changed the expected activation")
    # Reconstruct the exact statement only from independently checked integer
    # and lowercase hex fields. Never execute arbitrary CLI-provided commands.
    statement = (f"select public.ledger_activate_auxiliary(1,{n},decode('{h}','hex'),"
                 f"decode('{digest}','hex'),1,decode('{public_key}','hex'),decode('{signature}','hex'));")
    _check(plan["owner_sql"] == statement, "owner SQL is not the reviewed exact statement")
    material = json.dumps(plan)
    for name in ("MIPSORCU_LEDGER_SIGNING_KEY", "MIPSORCU_MASTER_KEY", "MIPSORCU_ALIAS_ENCRYPTION_KEY",
                 "MIPSORCU_ALIAS_FINGERPRINT_KEY", "MIPSORCU_SUPABASE_SERVICE_ROLE_KEY", "MIPSORCU_SUPABASE_PUBLISHABLE_KEY"):
        _check(config["environment"][name] not in material, "activation plan exposed private fixture material")
    receipt = sql_json(statement)
    _check(receipt == activation, "owned PostgreSQL activation receipt did not match signed plan")
    # Same new binary, but missing its independent activation declaration;
    # this is not a mixed-binary rolling-deployment test.
    _check(phase("_auxiliary_no_pin", config) == {"denied": True}, "unpinned writer denial missing")
    denied = sql_json("""select jsonb_build_object('seq',g.last_sequence_no,'hash',encode(g.last_entry_hash,'hex'),
        'secret_count',(select count(*) from public.secrets),'set_count',(select count(*) from public.ledger_auxiliary_link_sets))
        from public.ledger_chain_state g where g.chain_id='global';""")
    _check(denied == {"seq": n, "hash": h, "secret_count": initial["secret_count"], "set_count": 0},
           "denied unpinned writer mutated ledger or secrets")
    active = plan_config | {"environment": plan_config["environment"] | {"MIPSORCU_AUXILIARY_ACTIVATION_PIN": json.dumps(pin)},
                            "auxiliary_secret_id": old_id}
    outcome = phase("_auxiliary_after", active)
    _check(outcome.get("secret_id") == old_id and outcome.get("version") == 6, "active write lifecycle incomplete")
    # The active server has stopped before this independent verifier executes.
    verified = phase("_auxiliary_verify", active)
    # n is a checked integer, old_id is a validated canonical UUID.
    final = sql_json(f"""select jsonb_build_object('seq',g.last_sequence_no,'hash',encode(g.last_entry_hash,'hex'),
       'prior_history',(select jsonb_agg(to_jsonb(e) order by e.sequence_no) from public.ledger_entries e where e.sequence_no<={n}),
       'set_count',(select count(*) from public.ledger_auxiliary_link_sets),
       'heads',(select count(*) from public.ledger_auxiliary_chain_heads),
       'unbound',(select count(*) from public.ledger_entries e where e.sequence_no>{n} and not exists(
           select 1 from public.ledger_auxiliary_link_sets a where a.global_ledger_entry_id=e.id and a.global_sequence_no=e.sequence_no and a.global_entry_hash=e.entry_hash)),
       'old_sets',(select count(*) from public.ledger_auxiliary_link_sets where global_sequence_no<={n}),
       'activation_count',(select count(*) from public.ledger_auxiliary_activation),
       'retained',(select count(*) from public.secret_versions where secret_id='{old_id}'::uuid),
       'purged',(select count(*) from public.ledger_entries where entry_type='secret_version_purged' and target_secret_id='{old_id}'::uuid),
       'secret_count',(select count(*) from public.ledger_auxiliary_links where chain_id='secret:{old_id}'))
       from public.ledger_chain_state g where g.chain_id='global';""")
    _check(final["prior_history"] == initial["history"] and final["activation_count"] == 1 and final["set_count"] == final["seq"] - n
           and final["unbound"] == 0 and final["old_sets"] == 0 and final["retained"] == 4 and final["purged"] == 2,
           "independent global/auxiliary/retention state mismatch")
    _check(verified.get("valid") is True and verified.get("chain_present") is True
           and verified.get("activation_digest") == digest and verified.get("global_checked_count") == final["seq"]
           and verified.get("global_last_entry_hash") == final["hash"] and verified.get("auxiliary_checked_count") == final["set_count"]
           and verified.get("checked_chain_count") == final["heads"] and verified.get("chain_entry_count") == final["secret_count"],
           "independent auditor and owned SQL evidence disagree")
    print("Passed genuine disposable owner plan, activation, unpinned denial, active user write/purge/decrypt and full auxiliary verification", flush=True)
    # In-memory continuation for the separate opt-in fixture only. Ordinary
    # activation mode ignores the returned value; no key material is printed.
    return active, outcome

"""Exercise the real user CLI only inside the existing disposable stack."""

import json
import secrets
import subprocess
import uuid


def require(condition, label):
    if not condition:
        raise RuntimeError(f"disposable CLI {label} failed")


def call(env, label, *args, data=b"", expected=0):
    # Only synthetic test credentials are passed in the child's environment.
    # Never print subprocess output, including error output or plaintext.
    try:
        result = subprocess.run(
            ["/inputs/mipsorcu-cli", *args],
            env=env,
            input=data,
            capture_output=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError(f"disposable CLI {label} failed") from None
    require(result.returncode == expected, label)
    if expected == 0:
        require(not result.stderr, label)
    else:
        require(not result.stdout, label)
    return result.stdout


def receipt(raw, label):
    try:
        result = json.loads(raw)
    except (ValueError, UnicodeError):
        raise RuntimeError(f"disposable CLI {label} failed") from None
    require(isinstance(result, dict), label)
    return result


def canonical_id(value, label):
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise RuntimeError(f"disposable CLI {label} failed") from None
    require(parsed.int != 0 and str(parsed) == value, label)
    return value


def run_cli_suite(env, owner, auditor):
    # Do not inherit the server's service-role token, key material, or ambient environment.
    base = {name: env[name] for name in ("PATH", "HOME", "TMPDIR")}
    base["MIPSORCU_SERVER_URL"] = "http://127.0.0.1:3000"
    user = base | {"MIPSORCU_USER_JWT": owner}
    other = base | {"MIPSORCU_USER_JWT": auditor}
    ready = receipt(call(base, "readiness", "status"), "readiness")
    require(ready.get("status") == "ready", "readiness")
    require(call(user, "authentication", "auth", "check") == b"authenticated\n", "authentication")
    call(base, "missing authentication", "auth", "check", expected=2)

    initial = secrets.token_bytes(24)
    rotated = b"disposable-cli-rotated\n"
    alias = "cli-" + secrets.token_hex(12)
    renamed = alias + "-renamed"
    created = receipt(
        call(user, "create", "create", "--classification", "e2e-confidential",
             "--device-id", "e2e-cli", data=initial),
        "create",
    )
    ident = canonical_id(created.get("secret_id"), "created secret")
    version = canonical_id(created.get("secret_version_id"), "created version")
    require(created.get("version") == 1, "initial receipt")
    require(call(user, "get", "get", ident) == initial, "initial plaintext")
    call(other, "role boundary", "get", ident, expected=2)

    bound = receipt(call(user, "create alias", "alias", "create", ident, alias), "create alias")
    alias_id = canonical_id(bound.get("secret_alias_id"), "alias ID")
    require(bound.get("secret_id") == ident, "alias receipt")
    require(call(user, "alias get", "get", "--alias", alias) == initial, "alias plaintext")

    updated = receipt(
        call(user, "rotate", "rotate", ident, "--device-id", "e2e-cli", data=rotated),
        "rotate",
    )
    require(updated.get("secret_id") == ident and updated.get("version") == 2, "rotation receipt")
    require(canonical_id(updated.get("secret_version_id"), "rotated version") != version,
            "distinct version")
    require(call(user, "rotated alias get", "get", "--alias", alias) == rotated,
            "rotated plaintext")

    changed = receipt(call(user, "rename alias", "alias", "rename", alias_id, renamed),
                      "rename alias")
    require(changed.get("secret_alias_id") == alias_id, "rename receipt")
    page = receipt(call(user, "list aliases", "alias", "list"), "list aliases")
    rows = page.get("aliases")
    require(isinstance(rows, list) and any(
        isinstance(row, dict) and row.get("secret_alias_id") == alias_id
        and row.get("secret_id") == ident and row.get("alias") == renamed
        for row in rows
    ), "renamed alias in list")
    call(user, "old alias absent", "get", "--alias", alias, expected=2)

    # The only launched child is a fixed, local Python fixture. It checks a
    # known synthetic value and token non-inheritance without printing either.
    child = (
        "import os, sys; "
        "sys.exit(0 if os.environ.get('SYNTHETIC_VALUE') == 'disposable-cli-rotated\\n' "
        "and 'MIPSORCU_USER_JWT' not in os.environ else 9)"
    )
    require(call(user, "environment handoff", "run", "--env", f"SYNTHETIC_VALUE=alias:{renamed}",
                 "--", "/usr/bin/python3", "-I", "-c", child) == b"", "environment handoff")

    # A failed lookup must not launch the fixed child, whose exit would be 9.
    call(user, "missing alias does not launch child", "run", "--env",
         f"SYNTHETIC_VALUE=alias:{alias}", "--", "/usr/bin/python3", "-I", "-c",
         "raise SystemExit(9)", expected=2)
    call(user, "delete without confirmation", "alias", "delete", alias_id, expected=2)
    require(call(user, "confirmed alias remains", "get", "--alias", renamed) == rotated,
            "unconfirmed delete must not change alias")
    require(call(user, "delete alias", "alias", "delete", alias_id, "--confirm") == b"",
            "delete receipt")
    call(user, "deleted alias absent", "get", "--alias", renamed, expected=2)
    require(call(user, "secret survives delete", "get", ident) == rotated, "secret survives delete")
    print("Passed disposable user CLI lifecycle against the product server", flush=True)
    return ident

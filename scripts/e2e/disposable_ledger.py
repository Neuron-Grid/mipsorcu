"""Exercise the auditor against one signed entry in the isolated ledger fixture."""

import json
import re
import subprocess
import threading

LEDGER_EXPORT = "/rest/v1/rpc/rpc_export_ledger_verification_materials"
VERIFY_COMMAND = (
    "mipsorcu",
    "auditor",
    "verify",
    "--from-sequence",
    "1",
    "--to-sequence",
    "1",
    "--format",
    "json",
)
INVALID_SIGNATURE = "\\x" + "00" * 64


class LedgerSignatureFault:
    def __init__(self):
        self.enabled = threading.Event()
        self.applied = threading.Event()

    def applies_to(self, method, path, status, request_body):
        if (
            not self.enabled.is_set()
            or method != "POST"
            or path != LEDGER_EXPORT
            or status != 200
        ):
            return False
        try:
            return json.loads(request_body) == {
                "p_start_sequence_no": 1,
                "p_end_sequence_no": 1,
            }
        except ValueError:
            return False

    def corrupt_signature(self, body):
        try:
            rows = json.loads(body)
        except ValueError as error:
            raise RuntimeError(
                "disposable ledger export has an invalid response"
            ) from error
        if (
            not isinstance(rows, list)
            or len(rows) != 1
            or not isinstance(rows[0], dict)
            or rows[0].get("sequence_no") != 1
        ):
            raise RuntimeError("disposable ledger export is missing its test entry")
        signature = rows[0].get("signature")
        if (
            not isinstance(signature, str)
            or not re.fullmatch(r"\\x[0-9a-f]{128}", signature)
            or signature == INVALID_SIGNATURE
        ):
            raise RuntimeError(
                "disposable ledger export is missing its original signature"
            )
        rows[0]["signature"] = INVALID_SIGNATURE
        response = json.dumps(rows).encode()
        self.applied.set()
        return response

    def verify(self, env):
        assert_verification(env, valid=True)
        print("Auditor accepted the original signed entry", flush=True)
        self.enabled.set()
        try:
            assert_verification(env, valid=False)
            if not self.applied.is_set():
                raise RuntimeError(
                    "auditor did not receive the intended signature fault"
                )
        finally:
            self.enabled.clear()
            assert_verification(env, valid=True)
            print("Auditor accepted the restored ledger export", flush=True)
        print(
            "Passed ledger signature scenario 09: invalid signature identified at sequence 1",
            flush=True,
        )


def assert_verification(env, *, valid):
    result = subprocess.run(
        VERIFY_COMMAND, env=env, capture_output=True, timeout=30, check=False
    )
    try:
        report = json.loads(result.stdout)
    except ValueError as error:
        raise RuntimeError(
            "auditor did not return a JSON verification result"
        ) from error
    expected = {
        "valid": valid,
        "checked_count": 1,
        "first_sequence_no": 1,
        "last_sequence_no": 1,
        "first_error": None
        if valid
        else {"code": "signature_invalid", "sequence_no": 1},
    }
    expected_stderr = (
        b"" if valid else b"auditor ledger error: chain verification failed\n"
    )
    if (
        result.returncode != (0 if valid else 2)
        or report != expected
        or report["valid"] is not valid
        or result.stderr != expected_stderr
    ):
        raise RuntimeError(
            "auditor verdict did not match the disposable signature fixture"
        )

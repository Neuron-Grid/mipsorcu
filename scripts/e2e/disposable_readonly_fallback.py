"""Verify write and decrypt refusal with disposable audit faults."""

import json
import os
from contextlib import contextmanager
from stat import S_IMODE

from disposable_audit import valid_id

WRITE_RPC = "/rest/v1/rpc/rpc_write_secret_version"
AUDIT_RPC = "/rest/v1/rpc/rpc_append_audit_event"
DECRYPT_AUDIT_RPC = "/rest/v1/rpc/rpc_append_audit_event_with_ledger"


class ReadonlyFallbackFault:
    def __init__(self):
        self.blocked_routes = ()
        self.rejected = {}
        self.failed_audit_request = None

    def rejects(self, method, path, body):
        if method != "POST" or path not in self.blocked_routes:
            return False
        try:
            payload = json.loads(body)
        except ValueError:
            return True
        if not isinstance(payload, dict) or not valid_id(payload.get("p_request_id")):
            return True
        target = ()
        if path == WRITE_RPC:
            target = (payload.get("p_secret_id"), payload.get("p_secret_version_id"))
            if payload.get("p_action") != "encrypt_create" or not all(
                valid_id(value) for value in target
            ):
                return True
        self.rejected[(path, payload["p_request_id"])] = target
        return True

    def collect_failure_audits(self, stream):
        for line in stream:
            if len(line) > 16384:
                continue
            try:
                diagnostic = json.loads(line)
            except ValueError:
                continue
            fields = diagnostic.get("fields") if isinstance(diagnostic, dict) else None
            if (
                isinstance(fields, dict)
                and diagnostic.get("level") == "ERROR"
                and diagnostic.get("target")
                == "mipsorcu::server::audit_reporter::failure"
                and fields.get("action") == "encrypt_create"
                and fields.get("result") == "failure"
                and fields.get("audit_record_outcome") == "both_failed"
                and valid_id(fields.get("request_id"))
                and (WRITE_RPC, fields["request_id"]) in self.rejected
            ):
                self.failed_audit_request = fields["request_id"]

    @contextmanager
    def inject(self, fallback_path, routes):
        fallback_dir = fallback_path.parent
        before = fallback_path.stat()
        if before.st_size != 0:
            raise RuntimeError(
                "disposable audit fallback is not empty before the fault"
            )
        dir_mode = S_IMODE(fallback_dir.stat().st_mode)
        try:
            fallback_path.chmod(0o400)
            fallback_dir.chmod(0o500)
            if os.access(fallback_path, os.W_OK) or os.access(fallback_dir, os.W_OK):
                raise RuntimeError("disposable audit fallback is still writable")
            self.blocked_routes = routes
            yield
            after = fallback_path.stat()
            if (
                after.st_ino != before.st_ino
                or after.st_size != 0
                or after.st_mtime_ns != before.st_mtime_ns
                or S_IMODE(after.st_mode) != 0o400
            ):
                raise RuntimeError("audit fallback changed during the read-only fault")
        finally:
            self.blocked_routes = ()
            fallback_dir.chmod(dir_mode)
            fallback_path.chmod(S_IMODE(before.st_mode))
            if not os.access(fallback_path, os.W_OK) or not os.access(
                fallback_dir, os.W_OK
            ):
                raise RuntimeError(
                    "disposable audit fallback permissions did not recover"
                )

    def verify(self, product, upstream, eventually, owner, auditor, path, payload):
        def create():
            status, response = product(
                "POST", "/v1/secrets", body=payload, bearer=owner
            )
            if (
                status != 201
                or not isinstance(response, dict)
                or not valid_id(response.get("secret_id"))
                or not valid_id(response.get("secret_version_id"))
            ):
                raise RuntimeError("could not create a disposable encrypted secret")
            return response

        def decrypt(secret_id):
            return product(
                "POST", f"/v1/secrets/{secret_id}/decrypt", body="{}", bearer=owner
            )

        def versions(version_id):
            status, response = upstream(
                "GET",
                f"/rest/v1/secret_versions?select=id&id=eq.{version_id}",
                bearer=owner,
            )
            if status != 200 or not isinstance(response, list):
                raise RuntimeError(
                    "could not verify disposable secret version persistence"
                )
            return response

        def records(route):
            status, response = product(
                "GET", f"{route}?limit=20&offset=0", bearer=auditor
            )
            if (
                status != 200
                or not isinstance(response, dict)
                or response.get("has_more") is not False
                or not isinstance(response.get("items"), list)
                or not all(isinstance(row, dict) for row in response["items"])
            ):
                raise RuntimeError("could not read complete disposable audit evidence")
            return response["items"]

        def assert_no_audit_or_ledger(request_id):
            for route in ("/audit/v1/audit-events", "/audit/v1/ledger-entries"):
                if any(row.get("request_id") == request_id for row in records(route)):
                    raise RuntimeError(
                        "disposable database contained a rejected request"
                    )

        baseline = create()
        version_id = baseline["secret_version_id"]
        if versions(version_id) != [{"id": version_id}]:
            raise RuntimeError("disposable baseline secret version was not persisted")
        with self.inject(path, (WRITE_RPC, AUDIT_RPC)):
            status, response = product(
                "POST", "/v1/secrets", body=payload, bearer=owner
            )
            request_id = failure_request_id(
                status, response, "upstream_dependency_failed"
            )
            target = self.rejected.get((WRITE_RPC, request_id))
            if not target or (AUDIT_RPC, request_id) not in self.rejected:
                raise RuntimeError(
                    "rejected write did not reach both injected RPC failures"
                )
            eventually(
                "request-correlated audit and local fallback failure",
                lambda: self.failed_audit_request == request_id,
            )
        if versions(target[1]) or any(
            row.get("secret_id") == target[0] for row in records("/audit/v1/secrets")
        ):
            raise RuntimeError(
                "disposable database contained the rejected secret write"
            )
        assert_no_audit_or_ledger(request_id)
        create()
        print(
            "Scenario 07 create: both audit paths failed, no write persisted, recovery succeeded",
            flush=True,
        )

        secret_id = baseline["secret_id"]
        expected_plaintext = json.loads(payload)["plaintext_hex"]
        status, response = decrypt(secret_id)
        if (
            status != 200
            or not isinstance(response, dict)
            or response.get("plaintext_hex") != expected_plaintext
        ):
            raise RuntimeError(
                f"scenario 07 owner decrypt precondition failed (HTTP {status})"
            )
        with self.inject(path, (DECRYPT_AUDIT_RPC,)):
            status, response = decrypt(secret_id)
            request_id = failure_request_id(status, response, "ledger_append_failed")
            if (DECRYPT_AUDIT_RPC, request_id) not in self.rejected:
                raise RuntimeError(
                    "rejected decrypt did not reach the audit and ledger RPC"
                )
        assert_no_audit_or_ledger(request_id)
        status, response = decrypt(secret_id)
        if (
            status != 200
            or not isinstance(response, dict)
            or response.get("plaintext_hex") != expected_plaintext
        ):
            raise RuntimeError("disposable owner decrypt did not recover")
        print(
            "Passed read-only fallback scenario 07: create and decrypt failed closed",
            flush=True,
        )


def failure_request_id(status, response, code):
    if (
        status != 502
        or not isinstance(response, dict)
        or response.keys() != {"code", "request_id"}
        or response["code"] != code
        or not valid_id(response["request_id"])
    ):
        raise RuntimeError(
            "disposable secret operation did not fail with the expected response"
        )
    return response["request_id"]

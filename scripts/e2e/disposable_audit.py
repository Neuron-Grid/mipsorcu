"""Verify audit fallback and resend in the disposable product test runner."""

import json
import uuid

NULL_AUTH_FIELDS = (
    "actor_user_id",
    "actor_device_id",
    "target_secret_id",
    "key_version",
)
AUDIT_EVENT_FIELDS = {
    "audit_event_id",
    "request_id",
    "action",
    "result",
    "metadata_json",
    "occurred_at",
    *NULL_AUTH_FIELDS,
}


def valid_id(value):
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return parsed.int != 0 and str(parsed) == value


def rejected_request(request):
    status, response = request(
        "POST", "/v1/secrets", body="{}", bearer="invalid.invalid.invalid"
    )
    if (
        status != 401
        or not isinstance(response, dict)
        or response.keys() != {"code", "request_id"}
        or response["code"] != "unauthorized"
        or not valid_id(response["request_id"])
    ):
        raise RuntimeError("invalid JWT did not produce a safe, identifiable rejection")
    return response["request_id"]


def fallback_records(path, request_id):
    with path.open("rb") as audit:
        raw = audit.read(65537)
    if len(raw) > 65536:
        raise RuntimeError("disposable fallback file exceeded the inspection limit")
    # A resend can be appending its status record while this probe is reading.
    try:
        records = [json.loads(line) for line in raw.split(b"\n")[:-1]]
    except ValueError as error:
        raise RuntimeError(
            "disposable fallback file contains malformed records"
        ) from error
    return [event for event in records if event.get("request_id") == request_id]


def run_audit_fallback_scenario(
    request, eventually, audit_unavailable, audit_rejected, auditor, fallback_path
):
    def persisted(request_id):
        status, response = request(
            "GET",
            "/audit/v1/audit-events?limit=20&offset=0&action=auth_failure&result=failure",
            bearer=auditor,
        )
        if (
            status != 200
            or not isinstance(response, dict)
            or response.get("has_more") is not False
            or not isinstance(response.get("items"), list)
            or not all(isinstance(item, dict) for item in response["items"])
        ):
            raise RuntimeError(
                "could not read the complete disposable auth failure audit page"
            )
        return [
            event
            for event in response["items"]
            if event.get("request_id") == request_id
        ]

    baseline_id = rejected_request(request)
    if len(persisted(baseline_id)) != 1:
        raise RuntimeError("baseline auth failure audit was not persisted")

    audit_unavailable.set()
    try:
        request_id = rejected_request(request)
        if not audit_rejected.is_set() or request_id == baseline_id:
            raise RuntimeError(
                "did not observe the audit RPC fault for the rejected request"
            )
        records = fallback_records(fallback_path, request_id)
        if len(records) != 1:
            raise RuntimeError(
                "the rejected request did not produce one fallback record"
            )
        pending = records[0]
        metadata = pending.get("metadata_json")
        if (
            pending.keys() != AUDIT_EVENT_FIELDS | {"delivery_status"}
            or pending["delivery_status"] != "pending"
            or pending["action"] != "auth_failure"
            or pending["result"] != "failure"
            or not valid_id(pending["audit_event_id"])
            or any(pending[field] is not None for field in NULL_AUTH_FIELDS)
            or not isinstance(metadata, dict)
            or metadata.keys() != {"error_code", "source_event_at"}
            or metadata["error_code"] != "jwt_verification_failed"
            or not isinstance(metadata["source_event_at"], str)
        ):
            raise RuntimeError(
                "fallback did not contain a minimal pending auth failure"
            )
        if persisted(request_id) or len(persisted(baseline_id)) != 1:
            raise RuntimeError(
                "disposable database did not reflect the targeted audit RPC fault"
            )
        print(
            "Audit RPC unavailable: rejection 401, matching audit pending locally",
            flush=True,
        )
    finally:
        audit_unavailable.clear()

    # The file and PostgreSQL assign their own storage times.
    identity = {key: pending[key] for key in AUDIT_EVENT_FIELDS - {"occurred_at"}}

    def sent():
        records = fallback_records(fallback_path, request_id)
        return (
            len(records) == 2
            and records[0] == pending
            and records[1].get("delivery_status") == "sent"
            and records[1].keys() == pending.keys()
            and all(records[1][key] == value for key, value in identity.items())
        )

    eventually("matching local audit resend", sent)
    rows = persisted(request_id)
    if (
        len(rows) != 1
        or rows[0].keys() != AUDIT_EVENT_FIELDS
        or any(rows[0][key] != value for key, value in identity.items())
    ):
        raise RuntimeError(
            "resend did not persist exactly one matching auth failure audit"
        )
    print(
        "Passed audit fallback scenario 06: matching audit sent and persisted",
        flush=True,
    )

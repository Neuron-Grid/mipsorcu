"""Check the disposable auditor-boundary evidence gate with synthetic captures."""

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
E2E_PATH = REPO_ROOT / "scripts" / "e2e" / "disposable.py"
SPEC = importlib.util.spec_from_file_location("disposable_e2e", E2E_PATH)
DISPOSABLE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = DISPOSABLE
SPEC.loader.exec_module(DISPOSABLE)


class AuditorBoundaryContractTest(unittest.TestCase):
    def valid_capture(self):
        events = []
        for endpoint, resource in {
            "/audit/v1/secrets": "secrets",
            "/audit/v1/audit-events": "audit_events",
            "/audit/v1/ledger-entries": "ledger_entries",
            "/audit/v1/integrity-status": "integrity_status",
            "/audit/v1/verification/hash-chain": "hash_chain",
            "/audit/v1/verification/signatures": "signatures",
            "/audit/v1/verification/monthly-digest": "monthly_digest",
            "/audit/v1/verification/failures": "verification_failures",
            "/audit/v1/verification/summary": "summary",
        }.items():
            for result in ("success", "failure"):
                events.append(
                    {
                        "method": "POST",
                        "path": "/rest/v1/rpc/rpc_append_audit_event",
                        "status": 200,
                        "action": "audit_ui_read",
                        "result": result,
                        "endpoint": endpoint,
                        "resource": resource,
                    }
                )
        events.append(
            {
                "method": "POST",
                "path": "/rest/v1/rpc/rpc_append_audit_event",
                "status": 200,
                "action": "monthly_digest_verify",
                "result": "failure",
            }
        )
        events.extend(
            {
                "method": "POST",
                "path": f"/rest/v1/rpc/{rpc}",
                "status": 200,
            }
            for rpc in DISPOSABLE.AUDITOR_BOUNDARY_READ_RPCS
        )
        events.append(
            {
                "method": "POST",
                "path": "/rest/v1/rpc/rpc_export_ledger_verification_materials",
                "status": 200,
            }
        )
        events.extend(
            {
                "method": "GET",
                "path": "/rest/v1/ledger_chain_state?select=sequence_no",
                "status": 200,
            }
            for _ in range(1)
        )
        return events

    def test_accepts_read_routes_and_expected_audit_writes(self):
        self.assertEqual(len(DISPOSABLE.AUDITOR_BOUNDARY_ROUTES), 9)
        DISPOSABLE.assert_auditor_boundary_backend(self.valid_capture())

    def test_rejects_direct_business_table_access(self):
        events = self.valid_capture()
        events.append(
            {
                "method": "GET",
                "path": "/rest/v1/secrets?select=secret_id",
                "status": 200,
            }
        )
        with self.assertRaisesRegex(RuntimeError, "non-RPC business resource"):
            DISPOSABLE.assert_auditor_boundary_backend(events)

    def test_rejects_failed_audit_append(self):
        events = self.valid_capture()
        events[0]["status"] = 503
        with self.assertRaisesRegex(RuntimeError, "audit append failed"):
            DISPOSABLE.assert_auditor_boundary_backend(events)

    def test_rejects_non_read_audit_action(self):
        events = self.valid_capture()
        events[0]["action"] = "secret_decrypt"
        with self.assertRaisesRegex(RuntimeError, "non-read audit action"):
            DISPOSABLE.assert_auditor_boundary_backend(events)


if __name__ == "__main__":
    unittest.main()

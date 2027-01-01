"""Source-level controls for the opt-in mixed rotation harness; no daemon."""
import importlib.util
import json
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mixed_rotation", ROOT / "e2e" / "disposable_mixed_rotation.py")
mixed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mixed)


class MixedRotationTest(unittest.TestCase):
    def test_status_must_include_blocked_old_row(self):
        def checked(*_args, **_kwargs):
            return json.dumps({"key_rotation": {"key_version": 1, "remaining_count": 1},
                               "envelope_migration": {"total_legacy_rows": 1,
                               "blocked_failure_rows": 1, "migratable_legacy_rows": 0}}).encode()
        mixed.status(checked, {}, 1, 1, 1)
        with self.assertRaises(RuntimeError):
            mixed.status(checked, {}, 0, 0, 0)

    def test_migration_requires_all_counts_and_non_dry_run(self):
        for field, bad in (("dry_run", True), ("selected_count", 1), ("success_count", 1),
                           ("failure_count", 0), ("remaining_legacy_rows", 0),
                           ("blocked_failure_rows", 0)):
            with self.subTest(field=field):
                good = {"dry_run": False, "selected_count": 3, "success_count": 2,
                        "failure_count": 1, "remaining_legacy_rows": 1, "blocked_failure_rows": 1}
                def checked(*_args, **_kwargs):
                    return json.dumps({"envelope_migration": good}).encode()
                mixed.migrate(checked, {}, 2, 1, 1)
                good[field] = bad
                with self.assertRaises(RuntimeError):
                    mixed.migrate(checked, {}, 2, 1, 1)

    def test_expected_completion_refusal_never_accepts_exit_success_or_network_error(self):
        good = subprocess.CompletedProcess([], 2, b"", b"supabase returned status 400 with response body length 82")
        with patch.object(mixed.subprocess, "run", return_value=good):
            mixed.incomplete({})
        for result in (subprocess.CompletedProcess([], 0, b"", b""),
                       subprocess.CompletedProcess([], 2, b"", b"network error"),
                       subprocess.CompletedProcess([], 2, b"key_rotation_complete request_id=", good.stderr)):
            with patch.object(mixed.subprocess, "run", return_value=result), self.assertRaises(RuntimeError):
                mixed.incomplete({})

    def test_bounded_json_rejects_wrong_shape(self):
        with self.assertRaises(RuntimeError):
            mixed.bounded_json(b"[]", dict)
        with self.assertRaises(RuntimeError):
            mixed.bounded_json(b" " * 65537, dict)

    def test_retirement_keeps_plan_read_only_and_rejects_old_cli(self):
        config = {"retirement_sequence": 3, "retirement_hash": "ab" * 32,
                  "retirement_completion": "00000000-0000-4000-8000-000000000001"}
        def checked(_stage, args, **_kwargs):
            self.assertEqual(args, ["mipsorcu", "key-rotation", "retirement-plan",
                *mixed.VERSIONS, "--expected-global-sequence", "3",
                "--expected-global-hash", "ab" * 32, "--completion-entry-id",
                config["retirement_completion"], "--format", "json"])
            return b'{"database_mutated":false}'
        self.assertEqual(mixed.run_command_phase("_mixed_retirement_plan", config, {}, "", checked),
                         {"database_mutated": False})
        good = subprocess.CompletedProcess([], 2, b"", b"legacy rewrap has been retired")
        with patch.object(mixed.subprocess, "run", return_value=good):
            self.assertEqual(mixed.run_command_phase("_mixed_retired_cli", {}, {}, "", checked),
                             {"legacy_cli_retired": True})
        for result in (subprocess.CompletedProcess([], 0, b"", b""),
                       subprocess.CompletedProcess([], 2, b"", b"network error"),
                       subprocess.CompletedProcess([], 2, b"unexpected", good.stderr)):
            with patch.object(mixed.subprocess, "run", return_value=result), self.assertRaises(RuntimeError):
                mixed.run_command_phase("_mixed_retired_cli", {}, {}, "", checked)

    def test_post_retirement_migration_requires_exact_no_op(self):
        status = {"key_rotation":{"key_version":1,"remaining_count":0},
                  "envelope_migration":{"total_legacy_rows":0,"blocked_failure_rows":0,
                                        "migratable_legacy_rows":0}}
        outcome = {"envelope_migration":{"dry_run":True,"selected_count":0,
                   "remaining_legacy_rows":0,"success_count":0,"failure_count":0}}
        def checked(_stage, args, **_kwargs):
            return json.dumps(status if "status" in args else outcome).encode()
        self.assertEqual(mixed.run_command_phase("_mixed_retirement_migrate", {}, {}, "", checked),
                         {"migration_read_only": True})
        for field, bad in (("dry_run",False),("selected_count",1),("remaining_legacy_rows",1),
                           ("success_count",1),("failure_count",1)):
            prior = outcome["envelope_migration"][field]
            outcome["envelope_migration"][field] = bad
            with self.assertRaises(RuntimeError):
                mixed.run_command_phase("_mixed_retirement_migrate", {}, {}, "", checked)
            outcome["envelope_migration"][field] = prior

    def test_new_only_server_refuses_any_historical_plaintext(self):
        legacy = "33a086a5-cc79-4db7-9835-cf4fb1131615"
        v02 = "d67e0cd2-e456-4685-9a6c-033623c462c1"
        historical = "5171b50e-e6c1-4c0a-a62a-08f99c1780dd"
        config = {"owner": "owner", "auditor": "auditor", "other_user": "other",
                  "mixed_legacy_id": legacy, "mixed_v02_id": v02,
                  "mixed_historical_version_id": historical}
        def request(_port, _method, route, bearer=None, **_kwargs):
            if route == f"/v1/secrets/{legacy}/decrypt" and bearer == "owner":
                return 200, {"secret_id": legacy, "version": 3, "encoding": "hex", "plaintext_hex": mixed.LEGACY_CURRENT}
            if route == f"/v1/secrets/{v02}/decrypt":
                return 200, {"secret_id": v02, "version": 1, "encoding": "hex", "plaintext_hex": mixed.V02_CURRENT}
            if route.startswith("/audit/v1/audit-events"):
                return 200, {"items": [{"action": "restore_test", "result": "success", "metadata_json": {"sample_count": 2}}]}
            return 404, {"code": "not_found"}
        def eventually(_stage, probe):
            self.assertTrue(probe())
        self.assertEqual(mixed.run_server_phase("_mixed_after", config, request, 3000, eventually),
                         {"current_reads": 2, "historical_and_cross_owner_denials": 3, "restore_samples": 2})
        def wrong(*args, **kwargs):
            if historical in args[2]:
                return 200, {"plaintext_hex": mixed.LEGACY_CURRENT}
            return request(*args, **kwargs)
        with self.assertRaises(RuntimeError):
            mixed.run_server_phase("_mixed_after", config, wrong, 3000, eventually)


if __name__ == "__main__":
    unittest.main()

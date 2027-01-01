"""Validate the one-time pinned image preparation without Docker or credentials."""
import importlib.util
import contextlib
import io
import json
import hashlib
import re
import subprocess
import pathlib
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("mipsorcu_disposable_preflight", ROOT / "e2e" / "disposable.py")
DISPOSABLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DISPOSABLE)
SETTLEMENT_SPEC = importlib.util.spec_from_file_location("mipsorcu_disposable_scheduler_settlement", ROOT / "e2e" / "disposable_scheduler_settlement.py")
SETTLEMENT = importlib.util.module_from_spec(SETTLEMENT_SPEC)
SETTLEMENT_SPEC.loader.exec_module(SETTLEMENT)
DOCKER = ["docker", "--host", "unix:///fixture"]
IMAGE_ID = b"sha256:" + b"a" * 64 + b"\n"
OFFLINE_SCRIPT = (ROOT / "test-orchestrator-offline-container.sh").read_text()


class ImagePreflightTest(unittest.TestCase):
    def test_only_explicit_preparation_pulls_each_fixed_digest_once(self):
        with patch.object(DISPOSABLE, "checked", return_value=IMAGE_ID) as checked:
            DISPOSABLE.prepare_test_images(DOCKER, True)
        calls = [x.args[1] for x in checked.call_args_list]
        images = (DISPOSABLE.POSTGRES, DISPOSABLE.AUTH, DISPOSABLE.POSTGREST, DISPOSABLE.BASE)
        self.assertEqual(calls[::2], [DOCKER + ["pull", image] for image in images])
        self.assertEqual(calls[1::2], [
            DOCKER + ["image", "inspect", "--format", "{{.Id}}", image] for image in images
        ])
        with patch.object(DISPOSABLE, "checked", return_value=IMAGE_ID) as checked:
            DISPOSABLE.prepare_test_images(DOCKER, False)
        self.assertEqual(len(checked.call_args_list), 4)
        self.assertTrue(all(x.args[1][3:5] == ["image", "inspect"] for x in checked.call_args_list))

    def test_invalid_id_or_pull_failure_does_not_continue(self):
        with patch.object(DISPOSABLE, "checked", return_value=b"not-an-image") as checked:
            with self.assertRaises(RuntimeError):
                DISPOSABLE.prepare_test_images(DOCKER, False)
            self.assertEqual(checked.call_count, 1)
        with patch.object(DISPOSABLE, "checked", side_effect=RuntimeError("bounded pull failed")) as checked:
            with self.assertRaises(RuntimeError):
                DISPOSABLE.prepare_test_images(DOCKER, True)
            self.assertEqual(checked.call_count, 1)

    def test_preparation_errors_identify_the_exact_pinned_image(self):
        images = (DISPOSABLE.POSTGRES, DISPOSABLE.AUTH, DISPOSABLE.POSTGREST, DISPOSABLE.BASE)
        success = subprocess.CompletedProcess([], 0, stdout=IMAGE_ID)
        for index, image in enumerate(images):
            for phase, suffix, successful_calls in (
                ("pull", "failed", 2 * index),
                ("inspect", "failed", 2 * index + 1),
                ("identity", "is invalid", 2 * index + 1),
            ):
                with self.subTest(image=image, phase=phase):
                    failure = (subprocess.CompletedProcess([], 0, stdout=b"invalid")
                               if phase == "identity" else subprocess.CalledProcessError(1, []))
                    with patch.object(DISPOSABLE.subprocess, "run", side_effect=[success] * successful_calls + [failure]) as run:
                        with self.assertRaisesRegex(RuntimeError, re.escape(image) + ".*" + suffix):
                            DISPOSABLE.prepare_test_images(DOCKER, True)
                        self.assertEqual(run.call_count, successful_calls + 1)

    def test_prepare_only_never_reaches_auth_or_container_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = pathlib.Path(directory) / "dummy-elf"
            binary.write_bytes(b"\x7fELF")
            with patch.object(DISPOSABLE, "local_docker", return_value=DOCKER), \
                 patch.object(DISPOSABLE, "prepare_test_images") as prepare, \
                 patch.object(DISPOSABLE.secrets, "token_hex", side_effect=AssertionError("unexpected auth or setup")):
                DISPOSABLE.run(binary, True, "_prepare_images_only")
            prepare.assert_called_once_with(DOCKER, True)


class DisposableKekRotationTest(unittest.TestCase):
    def fixture(self):
        return [
            {"id": str(i), "secret_id": "fixture", "version": i,
             "dek_wrap_algorithm": "envvar-xchacha-v2",
             "encrypted_data_key": None, "key_version": 1, "kek_version": 1,
             "wrapped_dek": "\\x" + "ab" * 72, "ciphertext": "synthetic",
             "aad_context": {"version": i}}
            for i in (1, 2)
        ]

    def test_rotation_only_changes_wrapped_dek_and_key_versions(self):
        before = self.fixture()
        after = [row | {"key_version": 2, "kek_version": 2,
                        "wrapped_dek": "\\x" + "cd" * 72} for row in before]
        DISPOSABLE.check_rotation_rows(before, after)
        for changes in (
            {"id": "different"}, {"ciphertext": "different"},
            {"aad_context": {}}, {"kek_version": 1},
            {"wrapped_dek": before[0]["wrapped_dek"]}, {"wrapped_dek": "invalid"},
            {"encrypted_data_key": "unexpected"},
        ):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                DISPOSABLE.check_rotation_rows(before, [after[0] | changes, after[1]])
        with self.assertRaises(RuntimeError):
            DISPOSABLE.check_rotation_rows(before, after[:1])

    def test_bounded_rotation_and_new_only_keyring(self):
        def status(count):
            return json.dumps({"key_rotation": {"key_version": 1,
                                                 "remaining_count": count}}).encode()
        def batch(processed, remaining):
            return (f"key_rotation_rewrap_v02 request_id={'a' * 36} "
                    f"processed_count={processed} remaining_count={remaining} "
                    "old_key_version=1 new_key_version=2\n").encode()
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(DISPOSABLE, "checked", side_effect=[
                    status(3), b"start", batch(2, 1), status(1),
                    batch(1, 0), status(0), b"complete", status(0),
                    b'{"valid":true,"checked_count":9,"first_sequence_no":1,"last_sequence_no":9}'
                ]) as checked:
            env = {"MIPSORCU_MASTER_KEY": "aa" * 32, "MIPSORCU_KEY_VERSION": "1"}
            DISPOSABLE.prepare_rotated_keyring(env, folder,
                                              {"original_count": 3, "ledger_end": 9})
            self.assertEqual(set(env), {"MIPSORCU_MASTER_KEY_DIR",
                                        "MIPSORCU_ACTIVE_KEY_VERSION"})
            self.assertEqual(env["MIPSORCU_ACTIVE_KEY_VERSION"], "2")
            self.assertEqual([path.name for path in pathlib.Path(env["MIPSORCU_MASTER_KEY_DIR"]).iterdir()],
                             ["2.key"])
            commands = [call.args[1] for call in checked.call_args_list]
            self.assertEqual(len([cmd for cmd in commands if "rewrap-v02" in cmd]), 2)
            self.assertEqual(commands[-1][-4:], ["--to-sequence", "9", "--format", "json"])

    def test_disposable_host_evidence_requires_all_rows_and_records(self):
        before = self.fixture()
        before[1]["created_by_device_id"] = "e2e-cli"
        before[1]["secret_id"] = "12345678-1234-4234-8234-123456789abc"
        after = [row | {"key_version": 2, "kek_version": 2,
                        "wrapped_dek": "\\x" + "cd" * 72} for row in before]
        versions = {"old_key_version": 1, "new_key_version": 2}
        evidence = [
            {"action": action, "type": kind, "metadata": payload, "payload": payload}
            for action, kind, payload in (
                ("key_rotation_start", "key_rotation_started", versions),
                ("key_rotation_reencrypt", "key_rotation_reencrypted",
                 versions | {"batch_size": 2, "processed_count": 2, "remaining_count": 0}),
                ("key_rotation_complete", "key_rotation_completed",
                 versions | {"remaining_count": 0}),
            )
        ]
        for records, counts, succeeds in (
            (evidence, b"0:3:3", True),
            (evidence[:-1], b"0:3:3", False),
            (evidence, b"1:3:3", False),
            (evidence, b"0:4:3", False),
        ):
            with self.subTest(succeeds=succeeds, counts=counts), \
                    patch.object(DISPOSABLE, "checked", side_effect=[
                        json.dumps(before).encode(), b"10", None,
                        json.dumps(after).encode(), json.dumps(records).encode(),
                        counts
                    ]) as checked, contextlib.redirect_stdout(io.StringIO()):
                if succeeds:
                    DISPOSABLE.run_disposable_kek_rotation(DOCKER, "runner", ["psql"], {})
                    config = json.loads(checked.call_args_list[2].kwargs["data"])
                    self.assertEqual(config["rotation"], {
                        "original_count": 2, "secret_id": before[1]["secret_id"], "ledger_end": 13,
                    })
                else:
                    with self.assertRaises(RuntimeError):
                        DISPOSABLE.run_disposable_kek_rotation(DOCKER, "runner", ["psql"], {})

    def test_unexpected_batch_result_never_completes(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(DISPOSABLE, "checked", side_effect=[
                    b'{"key_rotation":{"key_version":1,"remaining_count":2}}',
                    b"start", b"unexpected"
                ]) as checked:
            env = {"MIPSORCU_MASTER_KEY": "aa" * 32, "MIPSORCU_KEY_VERSION": "1"}
            with self.assertRaises(RuntimeError):
                DISPOSABLE.prepare_rotated_keyring(env, folder,
                                                  {"original_count": 2, "ledger_end": 3})
            self.assertEqual(checked.call_count, 3)
            self.assertTrue((pathlib.Path(folder) / "rotation-keys" / "1.key").is_file())


class DisposableClientTest(unittest.TestCase):
    """Check the test harness itself without credentials, Docker or networking."""

    spec = importlib.util.spec_from_file_location(
        "mipsorcu_disposable_cli", ROOT / "e2e" / "disposable_cli.py"
    )
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)

    def test_client_is_only_accepted_for_suite_and_must_be_distinct_elf(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = pathlib.Path(folder) / "server"
            client = pathlib.Path(folder) / "client"
            binary.write_bytes(b"\x7fELF")
            client.write_bytes(b"not-elf")
            with patch.object(DISPOSABLE, "local_docker") as docker:
                for candidate, stage in (
                    (client, "_suite"), (binary, "_suite"),
                    (binary, "_prepare_images_only"), (binary, "_failure_injection_auth")
                ):
                    with self.subTest(candidate=candidate.name, stage=stage):
                        with self.assertRaises(RuntimeError):
                            DISPOSABLE.run(binary, False, stage, candidate)
                docker.assert_not_called()

    def test_lifecycle_requires_all_results_and_only_client_environment(self):
        ident = "11111111-1111-4111-8111-111111111111"
        v1 = "22222222-2222-4222-8222-222222222222"
        v2 = "33333333-3333-4333-8333-333333333333"
        aid = "44444444-4444-4444-8444-444444444444"
        initial = b"fixture-binary"
        rotated = b"disposable-cli-rotated\n"
        alias = "cli-" + "ab" * 12
        def result(value=b"", code=0):
            return subprocess.CompletedProcess([], code, stdout=value, stderr=b"")
        def obj(value):
            return result(json.dumps(value).encode())
        outputs = [
            obj({"status": "ready"}), result(b"authenticated\n"), result(code=2),
            obj({"secret_id": ident, "version": 1, "secret_version_id": v1}),
            result(initial), result(code=2),
            obj({"secret_alias_id": aid, "secret_id": ident}), result(initial),
            obj({"secret_id": ident, "version": 2, "secret_version_id": v2}),
            result(rotated), obj({"secret_alias_id": aid}),
            obj({"aliases": [{"secret_alias_id": aid, "secret_id": ident, "alias": alias + "-renamed"}]}),
            result(code=2), result(), result(code=2), result(code=2), result(rotated),
            result(), result(code=2), result(rotated),
        ]
        parent = {"PATH": "/inputs:/usr/bin:/bin", "HOME": "/test", "TMPDIR": "/test",
                  "MIPSORCU_SUPABASE_SERVICE_ROLE_KEY": "synthetic-not-for-client"}
        with patch.object(self.cli.secrets, "token_bytes", return_value=initial), \
             patch.object(self.cli.secrets, "token_hex", return_value="ab" * 12), \
             patch.object(self.cli.subprocess, "run", side_effect=outputs) as run, \
             contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(self.cli.run_cli_suite(parent, "synthetic-owner", "synthetic-auditor"), ident)
        self.assertEqual(run.call_count, len(outputs))
        self.assertIn("Passed disposable user CLI lifecycle", stdout.getvalue())
        self.assertNotIn("fixture-binary", stdout.getvalue())
        calls = run.call_args_list
        self.assertEqual(calls[0].args[0], ["/inputs/mipsorcu-cli", "status"])
        self.assertEqual(calls[3].kwargs["input"], initial)
        self.assertEqual(calls[8].kwargs["input"], rotated)
        self.assertEqual(calls[5].kwargs["env"]["MIPSORCU_USER_JWT"], "synthetic-auditor")
        for call in calls:
            self.assertEqual(call.args[0][0], "/inputs/mipsorcu-cli")
            self.assertEqual(call.kwargs["env"]["MIPSORCU_SERVER_URL"], "http://127.0.0.1:3000")
            self.assertNotIn("MIPSORCU_SUPABASE_SERVICE_ROLE_KEY", call.kwargs["env"])
            self.assertEqual(call.kwargs["timeout"], 15)
        self.assertNotIn("MIPSORCU_USER_JWT", calls[0].kwargs["env"])

    def test_failure_does_not_disclose_output(self):
        bad = subprocess.CompletedProcess([], 2, stdout=b"synthetic-unexpected", stderr=b"synthetic-error")
        with patch.object(self.cli.subprocess, "run", return_value=bad), \
             contextlib.redirect_stdout(io.StringIO()) as stdout, \
             contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaisesRegex(RuntimeError, "^disposable CLI fixture failed$"):
                self.cli.call({}, "fixture", "status")
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        with patch.object(self.cli.subprocess, "run", return_value=bad):
            with self.assertRaises(RuntimeError):
                self.cli.call({}, "fixture", "auth", "check", expected=2)


class DisposableBootstrapTest(unittest.TestCase):
    """Exercise the bootstrap harness with synthetic output only."""
    key = "a" * 64
    plan = (
        b"-- INITIAL LEDGER KEY ONLY.\n"
        b"expected_version integer := 1;\n"
        + key.encode() + b"\n$mipsorcu_bootstrap$;\n"
    )
    empty = b"0\n1\n1\n0"
    active = b"0\n1\n1\n1\n1|" + key.encode() + b"|ed25519|active|t|t|t"
    psql = DOCKER + ["exec", "-i", "owned-fixture", "psql", "-X", "-d", "postgres",
                     "-v", "ON_ERROR_STOP=1", "-qAt", "-U", "postgres"]
    config = {"environment": {
        name: f"synthetic-private-{name}" for name in (
            "MIPSORCU_LEDGER_SIGNING_KEY", "MIPSORCU_MASTER_KEY",
            "MIPSORCU_ALIAS_ENCRYPTION_KEY", "MIPSORCU_ALIAS_FINGERPRINT_KEY",
            "MIPSORCU_SUPABASE_SERVICE_ROLE_KEY", "MIPSORCU_SUPABASE_PUBLISHABLE_KEY",
        )
    }}

    def rejected(self, diagnostic):
        return subprocess.CompletedProcess(
            [], 3, stdout=b"", stderr=b"ERROR:  " + diagnostic + b"\n"
        )

    def invoke(self):
        DISPOSABLE.bootstrap_disposable_signing_key(
            DOCKER, "owned-runner", self.psql, self.config, self.key,
        )

    def test_actual_plan_requires_genesis_operator_and_nonreplay(self):
        times = b"2027-01-01 00:00:00+00|2027-01-01 00:00:00+00"
        checked_results = [self.plan, self.empty, self.empty, b"", self.active, times,
                           self.active, times]
        failed_results = [
            self.rejected(b"ledger_bootstrap_operator_required"),
            self.rejected(b"ledger_bootstrap_not_empty"),
        ]
        with patch.object(DISPOSABLE, "checked", side_effect=checked_results) as checked, \
             patch.object(DISPOSABLE.subprocess, "run", side_effect=failed_results) as run, \
             contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.invoke()
        self.assertEqual(checked.call_count, 8)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(checked.call_args_list[0].args[1],
                         DISPOSABLE.runner_command(DOCKER, "owned-runner", "_bootstrap_plan"))
        self.assertEqual(checked.call_args_list[3].kwargs["data"], self.plan)
        self.assertEqual(run.call_args_list[0].kwargs["input"],
                         b"SET ROLE service_role;\n" + self.plan)
        self.assertEqual(run.call_args_list[1].kwargs["input"], self.plan)
        self.assertIn("Passed disposable signing-key bootstrap", stdout.getvalue())
        self.assertNotIn(self.key, stdout.getvalue())

    def test_malformed_or_private_plan_is_never_sent_to_psql(self):
        secret = self.config["environment"]["MIPSORCU_LEDGER_SIGNING_KEY"].encode()
        for plan in (
            b"", self.plan.replace(self.key.encode(), b"b" * 64),
            self.plan.replace(b"expected_version", secret + b"\nexpected_version"),
            self.plan.replace(b"expected_version", b"\\echo unsafe\nexpected_version"),
            self.plan + b"x" * 16384,
        ):
            with self.subTest(plan_length=len(plan)), \
                 patch.object(DISPOSABLE, "checked", return_value=plan) as checked, \
                 patch.object(DISPOSABLE.subprocess, "run") as run:
                with self.assertRaises(RuntimeError):
                    self.invoke()
                self.assertEqual(checked.call_count, 1)
                run.assert_not_called()

    def test_bad_genesis_rejection_or_active_state_is_not_accepted(self):
        denial = self.rejected(b"ledger_bootstrap_operator_required")
        duplicate = self.rejected(b"ledger_bootstrap_not_empty")
        for outputs, failures in (
            ([self.plan, b"wrong-state"], []),
            ([self.plan, self.empty], [self.rejected(b"different_error")]),
            ([self.plan, self.empty, self.active], [denial]),
            ([self.plan, self.empty, self.empty, b"", b"wrong-active"], [denial]),
            ([self.plan, self.empty, self.empty, b"", self.active, b""], [denial]),
            ([self.plan, self.empty, self.empty, b"", self.active, b"one|two", self.empty],
             [denial, duplicate]),
            ([self.plan, self.empty, self.empty, b"", self.active, b"one|two",
              self.active, b"one|changed"], [denial, duplicate]),
        ):
            with self.subTest(checked_calls=len(outputs)), \
                 patch.object(DISPOSABLE, "checked", side_effect=outputs), \
                 patch.object(DISPOSABLE.subprocess, "run", side_effect=failures):
                with self.assertRaises(RuntimeError):
                    self.invoke()


class OfflineSourceInputTest(unittest.TestCase):
    """Exercise just the real source-staging functions, without Docker."""

    PATCH = pathlib.Path("vendor/chrony/chrony-4.9-fixed-peer-spki.patch")
    FUNCTIONS = "\n".join(
        re.search(r"^" + name + r"\(\) \{.*?^\}", OFFLINE_SCRIPT, re.M | re.S).group()
        for name in ("source_manifest", "stage_source_inputs")
    )
    COMMAND = """set -euo pipefail
mode=$1
source=$2
staged=$3
source_manifest "$source" > "$staged.before"
stage_source_inputs "$source" "$staged"
source_manifest "$source" > "$staged.after"
source_manifest "$staged" > "$staged.staged"
cmp "$staged.before" "$staged.after"
cmp "$staged.before" "$staged.staged"
"""

    def fixture(self, root):
        source = root / "source"
        staged = root / "staged"
        source.mkdir()
        staged.mkdir()
        for relative in ("src/lib.rs", "Cargo.toml", "Cargo.lock", "tests/test.rs",
                         "migrations/fixture.sql", str(self.PATCH),
                         "vendor/chrony/operator-secret-fixture.txt"):
            p = source / relative
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(relative.encode())
        return source, staged

    def stage(self, mode, source, staged):
        return subprocess.run(
            ["bash", "-c", self.FUNCTIONS + "\n" + self.COMMAND, "stage", mode, str(source), str(staged)],
            capture_output=True, check=False,
        )

    def test_both_modes_copy_and_manifest_only_the_compile_time_vendor_input(self):
        for mode in ("demo", "postgres-tests"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                source, staged = self.fixture(pathlib.Path(folder))
                result = self.stage(mode, source, staged)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual((staged / self.PATCH).read_bytes(), (source / self.PATCH).read_bytes())
                manifest = pathlib.Path(str(staged) + ".before").read_text()
                expected = hashlib.sha256((source / self.PATCH).read_bytes()).hexdigest()
                self.assertIn(f"{self.PATCH}\t{expected}\n", manifest)
                self.assertNotIn("operator-secret-fixture", manifest)
                self.assertFalse((staged / "vendor/chrony/operator-secret-fixture.txt").exists())
                self.assertEqual((staged / "tests").is_dir(), mode == "postgres-tests")
                self.assertEqual((staged / "migrations").is_dir(), mode == "postgres-tests")
                (staged / self.PATCH).write_bytes(b"different")
                probe = subprocess.run(["bash", "-c", self.FUNCTIONS + '\nmode=$1; source_manifest "$2"',
                                        "manifest", mode, str(staged)], capture_output=True, check=True)
                self.assertNotEqual(probe.stdout.decode().strip(), manifest.strip())

    def test_missing_or_symlinked_compile_time_input_is_rejected_before_copy(self):
        for variant in ("missing", "file-link", "parent-link"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as folder:
                root = pathlib.Path(folder)
                source, staged = self.fixture(root)
                vendor_file = source / self.PATCH
                if variant == "parent-link":
                    old = root / "old-chrony"
                    vendor_file.parent.rename(old)
                    vendor_file.parent.symlink_to(old, target_is_directory=True)
                else:
                    vendor_file.unlink()
                    if variant == "file-link":
                        vendor_file.symlink_to(source / "Cargo.toml")
                result = self.stage("postgres-tests", source, staged)
                self.assertNotEqual(result.returncode, 0, result.stdout.decode())
                self.assertEqual(list(staged.iterdir()), [])

    def test_all_partial_docker_build_contexts_copy_the_exact_patch_before_cargo(self):
        for name in ("Dockerfile", "Dockerfile.inference", "Dockerfile.patch-apply"):
            with self.subTest(name=name):
                source = (ROOT.parent / "orchestrator" / name).read_text()
                line = f"COPY orchestrator/{self.PATCH} ./{self.PATCH}"
                self.assertEqual(source.count(line), 1)
                self.assertLess(source.index(line), source.index("RUN cargo build"))
                self.assertNotIn("COPY orchestrator/vendor/ ./vendor", source)


class SchedulerSettlementHarnessTest(unittest.TestCase):
    def test_faults_are_scoped_and_ready_requires_matching_real_http_receipts(self):
        fault = SETTLEMENT.SchedulerSettlementFault()
        prefix = SETTLEMENT.PREFIX
        jobs = (SETTLEMENT.POSITIVE, SETTLEMENT.NEGATIVE)
        def body(value):
            return json.dumps(value).encode()

        # No unrelated read, auth, audit, or settlement request is intercepted.
        for route in ("rpc_scheduler_recovery_snapshot", "rpc_scheduler_reconcile_verified",
                      "rpc_append_audit_event", "rpc_export_ledger_verification_materials"):
            self.assertIsNone(fault.disposition("POST", prefix + route, b"{}"))
        self.assertIsNone(fault.disposition("GET", prefix + "rpc_acquire_scheduler_lock", b""))
        self.assertEqual(
            fault.disposition("POST", prefix + "rpc_acquire_scheduler_lock",
                              body({"p_job_name":"monthly_archive_upload"})),
            (200, {"acquired":False,"fencing_token":None}),
        )
        for job in jobs:
            params = {"p_job_name":job,"p_owner_id":job,"p_fencing_token":1}
            self.assertIsNone(fault.disposition("POST", prefix + "rpc_acquire_scheduler_lock", body(params)))
            fault.observed("POST", prefix + "rpc_acquire_scheduler_lock", body(params),
                           200, body({"acquired":True,"fencing_token":1}))
        self.assertFalse(fault.ready())
        positive = {"p_job_name":jobs[0],"p_owner_id":jobs[0],"p_fencing_token":1,"p_outcome":"completed"}
        wrong_outcome = positive | {"p_outcome":"failed"}
        self.assertIsNone(fault.disposition("POST", prefix + "rpc_complete_scheduler_run", body(wrong_outcome)))
        self.assertEqual(fault.disposition("POST", prefix + "rpc_complete_scheduler_run", body(positive))[0],503)
        negative = {"p_action":"scheduler_job_completed","p_entry_type":"scheduler_job_completed",
                    "p_payload":{"job_name":jobs[1],"scheduler_owner_id":jobs[1],"scheduler_generation":1}}
        self.assertIsNone(fault.disposition("POST", prefix + "rpc_append_audit_event_with_ledger",
                                           body(negative | {"p_action":"scheduler_job_failed"})))
        self.assertEqual(fault.disposition("POST", prefix + "rpc_append_audit_event_with_ledger", body(negative))[0],503)
        self.assertFalse(fault.ready())
        for job in jobs:
            params = {"p_job_name":job,"p_owner_id":job,"p_fencing_token":1}
            fault.observed("POST", prefix + "rpc_release_scheduler_lock", body(params), 500, b"{}")
        self.assertFalse(fault.ready())
        for job in jobs:
            params = {"p_job_name":job,"p_owner_id":job,"p_fencing_token":1}
            fault.observed("POST", prefix + "rpc_release_scheduler_lock", body(params), 200, b"true")
        self.assertTrue(fault.ready())
        self.assertTrue(fault.matches_run(jobs[0], {"owner_id":jobs[0],"fencing_token":1}))
        self.assertFalse(fault.matches_run(jobs[0], {"owner_id":jobs[0],"fencing_token":2}))

    def test_unprivileged_denial_and_one_mutation_capture_do_not_alter_fault_readiness(self):
        fault = SETTLEMENT.SchedulerSettlementFault()
        route = SETTLEMENT.PREFIX + "rpc_scheduler_reconcile_verified"
        request = {"p_payload":{"job_name":SETTLEMENT.POSITIVE}}
        self.assertIsNone(fault.disposition("POST", route, json.dumps(request).encode()))
        fault.observed("POST",route,json.dumps(request).encode(),200,b"[]")
        self.assertEqual(fault.settlements, [(request,200)])
        self.assertFalse(fault.ready())

    def test_host_independent_sql_rejects_mismatched_tuple_and_extra_record(self):
        positive, negative = SETTLEMENT.POSITIVE, SETTLEMENT.NEGATIVE
        held = {"owner_id":"synthetic-owner","fencing_token":1,"scheduled_at":"2026-04-01T02:00:00Z"}
        tuple_data = {"job_name":positive,"scheduler_owner_id":"synthetic-owner","scheduler_generation":1,
                      "scheduled_at":held["scheduled_at"]}
        original_payload = tuple_data | {"trigger":"background","duration_ms":1,"completion_ack_binding":"96"*32}
        reconciled_payload = tuple_data | {"target_sequence_no":1,"reconciled_entry_hash":"ab"*32,"start_audit_event_id":"start","completion_ack_binding":"96"*32}
        original = {"id":"original","entry_hash":"\\x"+"ab"*32,"sequence_no":1,
                    "entry_type":"scheduler_job_completed","payload":original_payload,
                    "audit_id":"audit","source_event_id":"audit","request_id":"req","audit_request_id":"req",
                    "audit_action":"scheduler_job_completed","audit_result":"success","audit_metadata":original_payload | {"started_at":"2026-04-01T02:00:01Z"}}
        reconciled = {"id":"settled","entry_hash":"\\x"+"cd"*32,"sequence_no":2,
                      "entry_type":"scheduler_job_reconciled","payload":reconciled_payload,
                      "audit_id":"audit2","source_event_id":"audit2","request_id":"req2","audit_request_id":"req2",
                      "audit_action":"scheduler_job_reconciled","audit_result":"success","audit_metadata":reconciled_payload}
        result = {"positive":held,"negative":held,"completion":{"ledger_entry_id":"original",
                  "entry_hash":original["entry_hash"],"sequence_no":1,"audit_event_id":"audit","request_id":"req","start_audit_event_id":"start","completion_ack_binding":"96"*32},
                  "settled":{"ledger_entry_id":"settled","entry_hash":"cd"*32,"sequence_no":2}}
        runs = {positive: held | {"last_scheduled_at":held["scheduled_at"],"status":"completed"},
                negative: held | {"last_scheduled_at":held["scheduled_at"],"status":"started"}}
        observed = {"runs":runs,"entries":[original,reconciled],"reconciliation_audits":1,
                    "starts":[{"id":"start","request_id":"start-req","metadata":tuple_data | {
                        "started_at":"2026-04-01T02:00:01Z","source_event_at":"2026-04-01T02:00:01Z"}}]}
        def execute(data):
            with patch.object(DISPOSABLE,"checked",side_effect=[b"0",json.dumps(result).encode(),json.dumps(data).encode()]), contextlib.redirect_stdout(io.StringIO()):
                DISPOSABLE.run_disposable_scheduler_settlement(DOCKER, "runner", ["psql"], {})
        execute(observed)
        for malformed in (
            observed | {"entries":[original,reconciled,reconciled]},
            observed | {"reconciliation_audits":2},
            observed | {"starts":[]},
            observed | {"starts":[observed["starts"][0] | {"id":"wrong"}]},
            observed | {"runs":runs | {negative: runs[negative] | {"status":"completed"}}},
            observed | {"entries":[original,reconciled | {"payload":reconciled_payload | {"scheduler_generation":2}}]},
            observed | {"entries":[original,reconciled | {"audit_request_id":"wrong"}]},
        ):
            with self.subTest(malformed=malformed),self.assertRaises(RuntimeError):
                execute(malformed)


if __name__ == "__main__":
    unittest.main()

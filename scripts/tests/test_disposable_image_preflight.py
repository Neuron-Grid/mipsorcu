"""Validate the one-time pinned image preparation without Docker or credentials."""
import importlib.util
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


if __name__ == "__main__":
    unittest.main()

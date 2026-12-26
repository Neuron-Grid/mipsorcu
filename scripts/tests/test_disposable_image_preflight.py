"""Validate the one-time pinned image preparation without Docker or credentials."""
import importlib.util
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

    def test_prepare_only_never_reaches_auth_or_container_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = pathlib.Path(directory) / "dummy-elf"
            binary.write_bytes(b"\x7fELF")
            with patch.object(DISPOSABLE, "local_docker", return_value=DOCKER), \
                 patch.object(DISPOSABLE, "prepare_test_images") as prepare, \
                 patch.object(DISPOSABLE.secrets, "token_hex", side_effect=AssertionError("unexpected auth or setup")):
                DISPOSABLE.run(binary, True, "_prepare_images_only")
            prepare.assert_called_once_with(DOCKER, True)


if __name__ == "__main__":
    unittest.main()

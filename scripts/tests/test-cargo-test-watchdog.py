"""Synthetic tests for the cargo test watchdog."""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "run-cargo-test-watchdog.py"
sys.path.insert(0, str(SCRIPT.parent))

import importlib.util

SPEC = importlib.util.spec_from_file_location("cargo_test_watchdog", SCRIPT)
assert SPEC is not None
assert SPEC.loader is not None
WATCHDOG = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WATCHDOG)


class CargoTestWatchdogTest(unittest.TestCase):
    def test_orphaned_writer_is_terminated_after_parent_exits(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            marker = Path(folder) / "terminated"
            child = (
                "import pathlib,signal,time,sys\n"
                "def stop(*args):\n"
                "    pathlib.Path(sys.argv[1]).touch()\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, stop)\n"
                "print('Running tests/foo.rs (/tmp/foo-345)', flush=True)\n"
                "time.sleep(15)"
            )
            parent = "import subprocess,sys; subprocess.Popen([sys.executable, '-c', *sys.argv[1:]])"
            stderr = io.BytesIO()
            self.assertEqual(
                WATCHDOG.run(
                    [sys.executable, "-c", parent, child, str(marker)], 2, io.BytesIO(), stderr
                ),
                124,
            )
            self.assertTrue(marker.exists())
            self.assertIn(b"foo-345", stderr.getvalue())

    def test_timeout_reports_only_running_test_and_binary_names(self) -> None:
        command = [
            sys.executable,
            "-c",
            (
                "import time; "
                "print('Running unittests src/lib.rs (/tmp/libsample-test)', flush=True); "
                "print('test github_evidence::tests::fixture has been running for over "
                "60 seconds', flush=True); "
                "time.sleep(10)"
            ),
        ]
        output = io.BytesIO()
        error = io.BytesIO()

        result = WATCHDOG.run(command, 1, output, error)

        self.assertEqual(result, 124)
        self.assertIn(b"libsample-test", error.getvalue())
        self.assertIn(b"github_evidence::tests::fixture", error.getvalue())
        self.assertNotIn(b"/tmp/", error.getvalue())

    def test_successful_exit_code_and_output_are_preserved(self) -> None:
        command = [sys.executable, "-c", "print('completed'); raise SystemExit(7)"]
        output = io.BytesIO()
        error = io.BytesIO()

        result = WATCHDOG.run(command, 5, output, error)

        self.assertEqual(result, 7)
        self.assertEqual(output.getvalue(), b"completed\n")
        self.assertEqual(error.getvalue(), b"")


if __name__ == "__main__":
    unittest.main()

"""Run cargo test unchanged, preserving libtest output and bounding hangs."""

from __future__ import annotations

import os
import re
import selectors
import signal
import subprocess
import sys
import time
from collections import deque
from collections.abc import Sequence
from pathlib import Path
from typing import BinaryIO

WATCHDOG_SECONDS = 39 * 60
TERMINATE_GRACE_SECONDS = 5
LONG_RUNNING_TEST = re.compile(
    rb"test ([A-Za-z0-9_:]{1,256}) has been running for over [0-9]+ seconds"
)
RUNNING_BINARY = re.compile(
    rb"Running (?:unittests |tests/)[^(]*\((?:[^()\r\n]*/)?([a-zA-Z0-9_.-]{1,256})\)"
)


def terminate_process_group(process: subprocess.Popen[bytes]) -> None:
    # Cargo can exit while a child still holds the output pipes. The session
    # belongs to this run, and the leader is not reaped while pipes are open.
    try:
        os.killpg(process.pid, signal.SIGTERM)
        deadline = time.monotonic() + TERMINATE_GRACE_SECONDS
        while time.monotonic() < deadline:
            process.poll()
            os.killpg(process.pid, 0)
            time.sleep(0.05)
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=TERMINATE_GRACE_SECONDS)


def run(
    command: Sequence[str],
    timeout_seconds: int,
    stdout: BinaryIO,
    stderr: BinaryIO,
) -> int:
    if timeout_seconds <= 0:
        raise ValueError("watchdog timeout must be positive")
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    assert process.stdout is not None
    assert process.stderr is not None

    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, stdout)
    selector.register(process.stderr, selectors.EVENT_READ, stderr)
    pending = {process.stdout: bytearray(), process.stderr: bytearray()}
    recent_tests: deque[str] = deque(maxlen=8)
    binary_names: deque[str] = deque(maxlen=4)
    deadline = time.monotonic() + timeout_seconds

    def inspect_line(line: bytes) -> None:
        match = LONG_RUNNING_TEST.search(line)
        if match:
            test_name = match.group(1).decode("utf-8", "replace").strip()
            if test_name not in recent_tests:
                recent_tests.append(test_name)
        binary_match = RUNNING_BINARY.search(line)
        if binary_match:
            binary_name = Path(
                binary_match.group(1).decode("utf-8", "replace")
            ).name
            if binary_name and binary_name not in binary_names:
                binary_names.append(binary_name)

    timed_out = False
    try:
        while selector.get_map() or process.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            for key, _ in selector.select(timeout=min(remaining, 1.0)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                key.data.write(chunk)
                key.data.flush()
                buffer = pending[key.fileobj]
                buffer.extend(chunk)
                while True:
                    newline = buffer.find(b"\n")
                    if newline < 0:
                        break
                    line = bytes(buffer[:newline])
                    del buffer[: newline + 1]
                    inspect_line(line)
                if len(buffer) > 65536:
                    inspect_line(bytes(buffer[-65536:]))
                    del buffer[:-65536]
        if timed_out:
            terminate_process_group(process)
        else:
            process.wait()
    except (KeyboardInterrupt, OSError):
        terminate_process_group(process)
        raise
    finally:
        selector.close()
        process.stdout.close()
        process.stderr.close()

    if timed_out:
        stderr.write(
            b"ERROR: cargo test watchdog expired after "
            + str(timeout_seconds).encode("ascii")
            + b" seconds.\n"
        )
        if binary_names:
            names = ", ".join(binary_names).encode("utf-8", "replace")
            stderr.write(b"Last test binaries: " + names + b"\n")
        if recent_tests:
            names = ", ".join(recent_tests).encode("utf-8", "replace")
            stderr.write(b"Tests reported running: " + names + b"\n")
        else:
            stderr.write(
                b"libtest reported no long-running test name before the watchdog.\n"
            )
        stderr.flush()
        return 124
    return process.returncode if process.returncode is not None else 1


def main(arguments: Sequence[str]) -> int:
    if not arguments or arguments[0] in ("-h", "--help"):
        sys.stdout.write(
            "Usage: python3 -B scripts/run-cargo-test-watchdog.py "
            "<cargo test arguments>\n"
        )
        sys.stdout.write(
            f"Watchdog limit: {WATCHDOG_SECONDS} seconds. "
            "Cargo arguments and test filters are passed through unchanged.\n"
        )
        return 0 if arguments else 2
    try:
        return run(
            ["cargo", "test", *arguments],
            WATCHDOG_SECONDS,
            sys.stdout.buffer,
            sys.stderr.buffer,
        )
    except OSError as error:
        sys.stderr.write(f"ERROR: cannot run cargo test: {error.strerror}\n")
        return 127


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

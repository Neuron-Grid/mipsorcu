"""Interpret cargo-vet 0.10.2 reports: audit gaps advisory, errors fatal."""

import json
import subprocess
import sys


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def package(value):
    return (
        isinstance(value, dict)
        and set(value) == {"name", "version"}
        and all(isinstance(field, str) and field for field in value.values())
    )


def classify(status, stdout):
    """Only the pinned tool's complete missing-criteria report is advisory."""
    try:
        report = json.loads(stdout, object_pairs_hook=unique_object)
    except (ValueError, UnicodeError):
        return "error"
    if not isinstance(report, dict):
        return "error"
    conclusion = report.get("conclusion")
    if status == 0 and conclusion == "success":
        if set(report) != {
            "conclusion", "vetted_fully", "vetted_partially", "vetted_with_exemptions"
        }:
            return "error"
        fully = report["vetted_fully"]
        if (
            isinstance(fully, list)
            and all(map(package, fully))
            and report["vetted_partially"] == []
            and report["vetted_with_exemptions"] == []
        ):
            return "pass"
    if status == 255 and conclusion == "fail (vetting)":
        if set(report) != {"conclusion", "failures", "suggest"} or report["suggest"] is not None:
            return "error"
        failures = report["failures"]
        if not isinstance(failures, list) or not failures:
            return "error"
        seen = set()
        for entry in failures:
            if not isinstance(entry, dict) or set(entry) != {"name", "version", "missing_criteria"}:
                return "error"
            if (
                not package({k: entry[k] for k in ("name", "version")})
                or entry["missing_criteria"] != ["safe-to-run"]
            ):
                return "error"
            key = (entry["name"], entry["version"])
            if key in seen:
                return "error"
            seen.add(key)
        return "advisory"
    return "error"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"product", "orchestrator"}:
        print("usage: check-cargo-vet-report.py product|orchestrator", file=sys.stderr)
        return 1
    command = [
        "cargo", "vet", "--locked", "--no-minimize-exemptions", "--output-format", "json"
    ]
    if sys.argv[1] == "orchestrator":
        command += ["--manifest-path", "orchestrator/Cargo.toml", "--store-path", "supply-chain"]
    result = subprocess.run(command, stdout=subprocess.PIPE, check=False)
    sys.stdout.buffer.write(result.stdout)
    sys.stdout.buffer.write(b"\n")
    sys.stdout.flush()
    verdict = classify(result.returncode, result.stdout)
    if verdict == "advisory":
        print("::warning::cargo-vet audit evidence is incomplete (advisory; NOT a successful audit)")
        return 0
    if verdict == "pass":
        print("cargo-vet audit passed")
        return 0
    print("ERROR: cargo-vet failed for a reason other than the expected audit gaps", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

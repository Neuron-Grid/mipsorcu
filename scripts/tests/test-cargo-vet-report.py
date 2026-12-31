import importlib.util
import json
import tomllib
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location("vet_report", Path(__file__).parents[1] / "check-cargo-vet-report.py")
REPORT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPORT)


class ReportTests(unittest.TestCase):
    def test_workspace_root_policies(self):
        root = Path(__file__).resolve().parents[2]
        manifest = tomllib.loads((root / "Cargo.toml").read_text())
        config = tomllib.loads((root / "supply-chain/config.toml").read_text())
        manifests = [root / "Cargo.toml", root / "orchestrator/Cargo.toml"]
        for member in manifest["workspace"]["members"]:
            manifests.extend(root.glob(f"{member}/Cargo.toml"))
        for path in manifests:
            name = tomllib.loads(path.read_text())["package"]["name"]
            with self.subTest(package=name):
                policy = config["policy"].get(name, {})
                self.assertEqual(policy.get("criteria"), "safe-to-run")
                self.assertEqual(policy.get("dev-criteria"), "safe-to-run")

    def test_success(self):
        value = {"conclusion": "success", "vetted_fully": [{"name": "a", "version": "1.0.0"}], "vetted_partially": [], "vetted_with_exemptions": []}
        self.assertEqual(REPORT.classify(0, json.dumps(value)), "pass")
        self.assertEqual(REPORT.classify(255, json.dumps(value)), "error")
        value["vetted_with_exemptions"] = value["vetted_fully"]
        self.assertEqual(REPORT.classify(0, json.dumps(value)), "error")

    def test_missing_criteria_only(self):
        entry = {"name": "a", "version": "1.0.0", "missing_criteria": ["safe-to-run"]}
        value = {"conclusion": "fail (vetting)", "failures": [entry], "suggest": None}
        self.assertEqual(REPORT.classify(255, json.dumps(value)), "advisory")
        for status in (0, 1, -9):
            self.assertEqual(REPORT.classify(status, json.dumps(value)), "error")
        for bad in ([], [entry, entry], [{**entry, "missing_criteria": ["safe-to-deploy"]}], [{**entry, "missing_criteria": []}], [None]):
            self.assertEqual(REPORT.classify(255, json.dumps({**value, "failures": bad})), "error")
        self.assertEqual(REPORT.classify(255, json.dumps({**value, "suggest": {}})), "error")
        self.assertEqual(REPORT.classify(255, json.dumps({**value, "unexpected": True})), "error")

    def test_other_errors_fail(self):
        for value in ('', 'not json', '{"conclusion":"fail (violation)","violations":{}}', '{"conclusion":"fail (vetting)","conclusion":"success"}', '{"message":"tool error"}', '[]', '{"conclusion":"fail (vetting)"}'):
            self.assertEqual(REPORT.classify(255, value), "error")


if __name__ == "__main__":
    unittest.main()

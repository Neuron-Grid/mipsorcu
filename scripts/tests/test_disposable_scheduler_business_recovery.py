"""Pure checks for explicit business recovery fixture wiring; no Docker or DB."""
import copy
import hashlib
import importlib.util
import json
import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "e2e"))
try:
    import disposable_scheduler_business_recovery as BUSINESS
finally:
    sys.path.pop(0)
SPEC = importlib.util.spec_from_file_location("disposable_business_preflight", ROOT / "e2e" / "disposable.py")
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class DisposableBusinessRecoveryTest(unittest.TestCase):
    def test_fixture_argument_gate_precedes_docker(self):
        class Binary:
            def samefile(self, other):
                return self is other
        product, legacy, fixture = Binary(), Binary(), Binary()
        with patch.object(RUNNER, "linux_elf", side_effect=lambda path, _: path), \
                patch.object(RUNNER, "local_docker") as docker:
            for stage, legacy_arg, fixture_arg in [
                ("_scheduler_business_recovery", None, fixture),
                ("_scheduler_business_recovery", legacy, None),
                ("_scheduler_business_recovery", legacy, product),
                ("_scheduler_business_recovery", legacy, legacy),
                ("_suite", None, fixture),
                ("_mixed_rotation", legacy, fixture),
            ]:
                with self.subTest(stage=stage):
                    with self.assertRaises(RuntimeError):
                        RUNNER.run(product, False, stage, None, legacy_arg, fixture_arg)
            docker.assert_not_called()

    def test_exact_libtest_result_rejects_zero_or_wrong_test(self):
        BUSINESS.require_fixture_result(
            b"running 1 test\ntest " + BUSINESS.FIXTURE_TEST.encode() +
            b" ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;")
        for bad in (b"running 0 tests\ntest result: ok. 0 passed; 0 failed;",
                    b"running 1 test\ntest wrong ... ok\ntest result: ok. 1 passed; 0 failed;",
                    b"running 1 test\ntest " + BUSINESS.FIXTURE_TEST.encode() +
                    b" ... FAILED\ntest result: FAILED. 0 passed; 1 failed;"):
            with self.assertRaises(RuntimeError):
                BUSINESS.require_fixture_result(bad)

    def test_observer_records_only_reconcile_request(self):
        observer = BUSINESS.BusinessRecoveryObservation()
        for method, route in [("GET","/rest/v1/rpc/rpc_scheduler_reconcile_verified"),
                              ("POST","/rest/v1/rpc/rpc_acquire_scheduler_lock")]:
            self.assertIsNone(observer.disposition(method,route,b"{}"))
            observer.observed(method,route,b"{}",200,b"{}")
        self.assertEqual(observer.snapshot(),[])
        observer.observed("POST","/rest/v1/rpc/rpc_scheduler_reconcile_verified",
                          json.dumps({"synthetic": True}).encode(),200,b"{}")
        self.assertEqual(observer.snapshot(),[({"synthetic":True},200)])

    def fixture(self):
        jobs = BUSINESS.JOBS
        settled = {
            jobs[0]:{"owner":"11111111-1111-4111-8111-111111111111","generation":1,
                     "slot":"2026-04-08T04:00:00Z","sequence":7,"hash":"77"*32},
            jobs[1]:{"owner":"22222222-2222-4222-8222-222222222222","generation":2,
                     "slot":"2026-04-01T05:00:00Z","sequence":8,"hash":"88"*32},
        }
        identities = [{ "job_name":j,"scheduled_at":settled[j]["slot"],
                       "scheduler_owner_id":settled[j]["owner"],"scheduler_generation":settled[j]["generation"]}
                      for j in jobs]
        batches = []
        header = "mipsorcu-envelope-run-manifest-v1\n" + "|".join([jobs[0],
            settled[jobs[0]]["slot"],settled[jobs[0]]["owner"],"1","3","3","3","0"]) + "\n"
        for n in range(1,4):
            row = {"id":f"00000000-0000-4000-8000-{n:012}", "seq":n,"hash":"11"*32,
                "source":f"00000000-0000-4000-8001-{n:012}",
                "request":f"00000000-0000-4000-8002-{n:012}",
                "payload":identities[0]|{"migration_batch_ordinal":n,"batch_size":1,"success_count":1,"failure_count":0}}
            batches.append(row)
            header += "|".join(map(str,[n,n,row["id"],row["hash"],row["source"],row["request"],1,1,0]))+"\n"
        restore = [{"id":"00000000-0000-4000-8000-000000000005","seq":5,"hash":"55"*32,
                    "source":"00000000-0000-4000-8001-000000000005","request":"00000000-0000-4000-8002-000000000005",
                    "payload":{"sample_count":3}}]
        proofs = [{"migration_batch_count":3,"migration_selected_count":3,"migration_success_count":3,
                   "migration_failure_count":0,"migration_batch_manifest":header,
                   "migration_manifest_sha3":hashlib.sha3_256(b"mipsorcu.envelope-migration.recovery-binding.v1\0"+header.encode()).hexdigest()},
                  {"restore_audit_event_id":restore[0]["source"],"restore_ledger_entry_id":restore[0]["id"],
                   "restore_ledger_entry_hash":restore[0]["hash"],"restore_ledger_sequence_no":5,
                   "restore_request_id":restore[0]["request"],"restore_sample_count":3}]
        completed = [{"seq":4+2*i,"payload":identities[i]|proofs[i]|{"completion_ack_binding":"aa"*32}} for i in range(2)]
        reconciled = [{"seq":settled[j]["sequence"],"hash":settled[j]["hash"],"payload":copy.deepcopy(completed[i]["payload"])}
                      for i,j in enumerate(jobs)]
        return batches,restore,completed,reconciled,settled

    def test_independent_business_manifest_and_restore_receipt(self):
        fixture = self.fixture()
        BUSINESS.verify_business_references(*fixture)
        for alter in (
            lambda p:p[0][0]["payload"].update(migration_batch_ordinal=3),
            lambda p:p[0][1].update(hash="ff"*32),
            lambda p:p[1][0]["payload"].update(sample_count=0),
            lambda p:p[2][0]["payload"].update(migration_manifest_sha3="ff"*32),
            lambda p:p[3][1]["payload"].update(restore_request_id="wrong"),
            lambda p:p[3][1]["payload"].update(completion_ack_binding="wrong"),
        ):
            changed = copy.deepcopy(fixture)
            alter(changed)
            with self.assertRaises(RuntimeError):
                BUSINESS.verify_business_references(*changed)

from __future__ import annotations

import tempfile
import unittest

from app.store import RunStore, StoreError
from tests.helpers import make_settings


class StoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(self._tmp.name)
        self.store = RunStore(self.settings)

    def tearDown(self):
        self._tmp.cleanup()

    def test_run_lifecycle_logs_stage_and_report(self):
        run = self.store.create("shop_backend")
        self.assertEqual(run["status"], "created")
        self.assertEqual(len(run["stages"]), 5)
        self.assertEqual(self.store.find_active(), run["id"])
        self.store.begin_stage(run["id"], "recon")
        running = self.store.require(run["id"])
        self.assertEqual(running["status"], "running")
        self.assertEqual(running["stages"][0]["status"], "running")
        self.store.complete_stage(run["id"], "recon")
        self.store.finish_run(run["id"])
        self.assertIsNone(self.store.find_active())
        done = self.store.require(run["id"])
        self.assertEqual(done["status"], "completed")
        self.assertEqual(done["stages"][0]["status"], "completed")
        self.assertGreaterEqual(len(done["logs"]), 2)
        self.store.write_report(run["id"], "# report")
        self.assertTrue(self.store.report_exists(done))
        self.assertEqual(self.store.read_report(run["id"]), "# report")

    def test_recover_interrupted_marks_active_runs_failed(self):
        run = self.store.create("shop_backend")
        self.store.begin_stage(run["id"], "code_audit")
        restarted = RunStore(self.settings)
        recovered = restarted.recover_interrupted()
        self.assertEqual(recovered, 1)
        current = restarted.require(run["id"])
        self.assertEqual(current["status"], "failed")
        self.assertEqual(current["error"]["code"], "service_restarted")
        self.assertEqual(current["stages"][1]["status"], "failed")
        self.assertEqual(current["current_stage"], "code_audit")
        self.assertIsNone(restarted.find_active())

    def test_unknown_target_is_rejected(self):
        with self.assertRaises(StoreError):
            self.store.create("does_not_exist")


if __name__ == "__main__":
    unittest.main()

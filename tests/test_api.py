from __future__ import annotations

import os
import tempfile
import time
import unittest

from tests.helpers import ScriptedLLM, make_settings


POSIX = os.name == "posix"
if POSIX:
    from fastapi.testclient import TestClient

    from app.main import create_app


@unittest.skipUnless(POSIX, "API 集成测试通过真实 Linux 沙箱运行")
class ApiTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(self._tmp.name)
        self.app = create_app(
            self.settings, llm=ScriptedLLM([], available=False)
        )
        self._client_context = TestClient(self.app)
        self.client = self._client_context.__enter__()

    def tearDown(self):
        self._client_context.__exit__(None, None, None)
        self._tmp.cleanup()

    def test_health_targets_and_index(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.json()["status"], "ok")
        self.assertFalse(health.json()["llm_configured"])
        self.assertIsNone(health.json()["active_run_id"])

        targets = self.client.get("/api/targets")
        self.assertEqual(targets.status_code, 200)
        self.assertEqual(targets.json()["targets"][0]["id"], "shop_backend")

        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("text/html", page.headers["content-type"])
        self.assertIn("no-store", page.headers["cache-control"])
        self.assertIn("安全评估工作台", page.text)
        self.assertEqual(self.client.get("/favicon.ico").status_code, 204)

    def test_unknown_target_and_unknown_run_are_rejected(self):
        response = self.client.post(
            "/api/assessments", json={"target_id": "definitely_not_a_target"}
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["detail"], "未知的内置靶场")
        self.assertEqual(self.client.get("/api/assessments/" + "0" * 32).status_code, 404)
        self.assertEqual(
            self.client.get("/api/assessments/" + "0" * 32 + "/report.md").status_code,
            404,
        )

    def test_single_task_and_report_gate(self):
        store = self.app.state.store
        run = store.create("shop_backend")
        conflict = self.client.post("/api/assessments", json={"target_id": "shop_backend"})
        self.assertEqual(conflict.status_code, 409)
        self.assertIn("正在运行", conflict.json()["detail"])

        pending = self.client.get(f"/api/assessments/{run['id']}")
        self.assertEqual(pending.status_code, 200)
        self.assertFalse(pending.json()["report_available"])
        self.assertIsNone(pending.json()["report_url"])
        self.assertEqual(
            self.client.get(f"/api/assessments/{run['id']}/report.md").status_code, 409
        )

        store.finish_run(run["id"])
        store.write_report(run["id"], "# 测试报告\n\n- 用于验证下载门禁。\n")
        done = self.client.get(f"/api/assessments/{run['id']}")
        self.assertTrue(done.json()["report_available"])
        self.assertEqual(
            done.json()["report_url"], f"/api/assessments/{run['id']}/report.md"
        )
        report = self.client.get(done.json()["report_url"])
        self.assertEqual(report.status_code, 200)
        self.assertTrue(report.headers["content-type"].startswith("text/markdown"))
        self.assertIn("attachment", report.headers["content-disposition"])
        self.assertIn("# 测试报告", report.text)

    def test_full_assessment_api_flow(self):
        started = self.client.post("/api/assessments", json={"target_id": "shop_backend"})
        self.assertEqual(started.status_code, 201)
        run_id = started.json()["id"]
        self.assertIn(started.json()["status"], {"created", "running"})

        deadline = time.monotonic() + 60
        payload = None
        while time.monotonic() < deadline:
            response = self.client.get(f"/api/assessments/{run_id}")
            self.assertEqual(response.status_code, 200)
            payload = response.json()
            if payload["status"] in {"completed", "failed"}:
                break
            time.sleep(0.2)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["status"], "completed", payload.get("error"))
        self.assertTrue(payload["report_available"])
        self.assertTrue(payload["report_url"].endswith(f"/{run_id}/report.md"))
        self.assertEqual(len(payload["vulnerabilities"]), 2)
        self.assertTrue(
            all(item["status"] == "Verified" for item in payload["vulnerabilities"])
        )
        self.assertEqual(len(payload["chain"]["nodes"]), 5)
        self.assertTrue(all(stage["status"] == "completed" for stage in payload["stages"]))
        self.assertEqual(self.client.get("/api/health").json()["active_run_id"], None)

        report = self.client.get(payload["report_url"])
        self.assertEqual(report.status_code, 200)
        self.assertTrue(report.headers["content-type"].startswith("text/markdown"))
        self.assertIn("attachment", report.headers["content-disposition"])
        self.assertIn("自动化安全评估报告", report.text)
        self.assertIn("SQL 注入读取 SQLite 版本", report.text)


if __name__ == "__main__":
    unittest.main()


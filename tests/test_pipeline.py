from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
from unittest.mock import patch

from app.llm import LLMError
from app.store import RunStore
from tests.helpers import ScriptedLLM, make_settings


POSIX = os.name == "posix"
if POSIX:
    from app.services.pipeline import AssessmentPipeline


@unittest.skipUnless(POSIX, "完整流水线需要 Linux 沙箱")
class PipelineTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(self._tmp.name)
        self.store = RunStore(self.settings)

    def tearDown(self):
        self._tmp.cleanup()

    def test_complete_pipeline_degrades_llm_and_preserves_evidence(self):
        run = self.store.create("shop_backend")
        llm = ScriptedLLM(available=True, error=LLMError("模拟模型超时"))
        pipeline = AssessmentPipeline(self.settings, self.store, llm)
        self.assertTrue(pipeline.process(run["id"]))
        self.assertEqual(len(llm.calls), 2)

        final = self.store.require(run["id"])
        self.assertEqual(final["status"], "completed")
        self.assertTrue(all(stage["status"] == "completed" for stage in final["stages"]))
        self.assertEqual(final["audit"]["mode"], "rules")
        self.assertEqual(final["audit"]["qwen_enriched"], 0)
        self.assertEqual(len(final["vulnerabilities"]), 2)
        self.assertEqual(
            [item["status"] for item in final["vulnerabilities"]],
            ["Verified", "Verified"],
        )
        self.assertEqual(
            [item["analysis_mode"] for item in final["vulnerabilities"]],
            ["rule", "rule"],
        )
        self.assertTrue(all(item["evidence"] for item in final["vulnerabilities"]))
        self.assertTrue(all(item["patch"] for item in final["vulnerabilities"]))
        self.assertEqual(len(final["chain"]["nodes"]), 5)
        self.assertIsNotNone(final["report_generated_at"])
        self.assertTrue(self.store.report_exists(final))
        self.assertIsNone(self.store.find_active())
        self.assertIn("使用规则扫描兜底", " ".join(log["message"] for log in final["logs"]))
        self.assertFalse((self.settings.data_dir / "runs" / run["id"] / "sandbox").exists())

        report = self.store.read_report(run["id"])
        self.assertIn("自动化安全评估报告", report)
        self.assertIn("订单查询接口存在 SQL 注入", report)
        self.assertIn("管理端任意文件上传", report)
        self.assertIn("SQL 注入读取 SQLite 版本", report)
        self.assertIn("## 四、多步攻击路径推演", report)
        self.assertIn("评估状态：已完成", report)

        serialized = json.dumps(final, ensure_ascii=False)
        self.assertNotIn("Bearer ", serialized)
        self.assertIsNone(re.search(r"[0-9a-f]{48}", serialized))

    def test_stage_failure_keeps_partial_audit_and_marks_run_failed(self):
        run = self.store.create("shop_backend")
        pipeline = AssessmentPipeline(
            self.settings, self.store, ScriptedLLM([], available=False)
        )
        with patch(
            "app.services.agents.Sandbox",
            side_effect=RuntimeError("内部调试细节不应进入任务"),
        ), patch("app.services.pipeline.logger.exception"):
            self.assertFalse(pipeline.process(run["id"]))
        final = self.store.require(run["id"])
        self.assertEqual(final["status"], "failed")
        self.assertEqual(final["error"]["code"], "stage_failed")
        self.assertNotIn("内部调试细节", final["error"]["message"])
        self.assertEqual(final["current_stage"], "poc_verify")
        statuses = {stage["key"]: stage["status"] for stage in final["stages"]}
        self.assertEqual(statuses["recon"], "completed")
        self.assertEqual(statuses["code_audit"], "completed")
        self.assertEqual(statuses["poc_verify"], "failed")
        self.assertEqual(statuses["exploit_chain"], "pending")
        self.assertEqual(statuses["report_gen"], "pending")
        self.assertEqual(len(final["vulnerabilities"]), 2)
        self.assertTrue(
            all(item["status"] == "Unverified" for item in final["vulnerabilities"])
        )
        self.assertIsNone(final["chain"])
        self.assertIsNone(final["summary"])
        self.assertIsNone(final["report_generated_at"])
        self.assertFalse(self.store.report_exists(final))
        self.assertIsNone(self.store.find_active())
        self.assertEqual(final["logs"][-1]["level"], "error")


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import tempfile
import unittest

from app.llm import LLMError
from app.services.audit import audit_target
from app.services.recon import inspect_target
from app.services.taint import analyze_target, extract_routes
from tests.helpers import TARGET_ROOT, ScriptedLLM, audit_payload, make_settings


class ReconTests(unittest.TestCase):
    def test_recon_identifies_stack_files_routes_without_running_target(self):
        info = inspect_target(TARGET_ROOT)
        self.assertIn("FastAPI", info["stack"])
        self.assertIn("SQLite", info["stack"])
        self.assertEqual(info["file_count"], 1)
        self.assertEqual(info["line_count"], 126)
        self.assertEqual(len(info["routes"]), 5)
        routes = {
            (route["method"], route["path"], route["function"], route["line"])
            for route in info["routes"]
        }
        self.assertIn(("GET", "/api/orders/search", "search_orders", 90), routes)
        self.assertIn(("POST", "/api/admin/upload", "upload_plugin", 103), routes)
        self.assertIn(
            ("POST", "/api/admin/plugins/{name}/invoke", "invoke_plugin", 114),
            routes,
        )
        self.assertIn("共", info["summary"])


class TaintTests(unittest.TestCase):
    def test_findings_have_expected_source_propagation_sink(self):
        findings = analyze_target(TARGET_ROOT)
        self.assertEqual(
            [finding["category"] for finding in findings],
            ["sql_injection", "unrestricted_file_upload"],
        )
        sql = findings[0]
        self.assertEqual(sql["cwe"], "CWE-89")
        self.assertEqual(sql["line"], 93)
        self.assertEqual(sql["route"], "GET /api/orders/search")
        self.assertEqual(sql["cvss_score"], 9.1)
        self.assertEqual(sql["severity"], "critical")
        self.assertEqual(
            [step["kind"] for step in sql["taint_flow"]],
            ["source", "propagation", "sink"],
        )
        self.assertEqual(sql["taint_flow"][0]["line"], 90)
        self.assertEqual(sql["taint_flow"][-1]["line"], 93)
        self.assertIn("order_no", sql["taint_flow"][0]["code"])
        self.assertIn("connection.execute(query)", sql["taint_flow"][-1]["code"])
        self.assertEqual(sql["status"], "Unverified")
        self.assertEqual(sql["evidence"], [])
        self.assertIsNone(sql["patch"])

        upload = findings[1]
        self.assertEqual(upload["cwe"], "CWE-434")
        self.assertEqual(upload["line"], 109)
        self.assertEqual(upload["cvss_score"], 7.2)
        self.assertEqual(upload["severity"], "high")
        self.assertEqual(upload["function"], "upload_plugin")
        self.assertEqual(upload["taint_flow"][0]["kind"], "source")
        self.assertEqual(upload["taint_flow"][0]["line"], 104)
        self.assertEqual(upload["taint_flow"][-1]["kind"], "sink")
        self.assertEqual(upload["taint_flow"][-1]["line"], 109)
        self.assertTrue(
            any("file.filename" in step["description"] for step in upload["taint_flow"])
        )

    def test_extract_routes_matches_source(self):
        routes = extract_routes(TARGET_ROOT)
        self.assertEqual(len(routes), 5)
        self.assertEqual(
            routes[1],
            {
                "method": "GET",
                "path": "/api/orders/search",
                "function": "search_orders",
                "file": "target_app.py",
                "line": 90,
            },
        )


class AuditFallbackTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_disabled_model_uses_rules(self):
        llm = ScriptedLLM([], available=False)
        findings, info = audit_target(TARGET_ROOT, llm, self.settings)
        self.assertEqual(len(findings), 2)
        self.assertEqual([item["id"] for item in findings], ["v1", "v2"])
        self.assertEqual(info["mode"], "rules")
        self.assertEqual(info["qwen_enriched"], 0)
        self.assertEqual(llm.calls, [])

    def test_valid_model_enrichment_preserves_facts_and_lines(self):
        llm = ScriptedLLM([audit_payload()])
        findings, info = audit_target(TARGET_ROOT, llm, self.settings)
        self.assertEqual(info["mode"], "llm")
        self.assertEqual(info["qwen_enriched"], 2)
        self.assertEqual(len(llm.calls), 1)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["line"], 93)
        self.assertEqual(findings[1]["line"], 109)
        self.assertEqual(findings[0]["cvss_score"], 9.1)
        self.assertEqual(findings[1]["status"], "Unverified")
        self.assertEqual(findings[0]["description"], "模型复核说明：sql_injection")
        self.assertEqual(findings[1]["recommendation"], "模型修复建议：unrestricted_file_upload")

    def test_unknown_category_is_ignored_and_partial_keeps_rule_text(self):
        llm = ScriptedLLM(
            [
                {
                    "findings": [
                        {
                            "category": "xss",
                            "summary": "不应被接受的新类别",
                            "recommendation": "不应出现",
                        },
                        {
                            "category": "sql_injection",
                            "summary": "仅复核 SQL 注入",
                            "recommendation": "仅替换这一项建议",
                        },
                    ]
                }
            ]
        )
        findings, info = audit_target(TARGET_ROOT, llm, self.settings)
        self.assertEqual(info["mode"], "partial")
        self.assertEqual(info["qwen_enriched"], 1)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["analysis_mode"], "llm")
        self.assertEqual(findings[1]["analysis_mode"], "rule")
        self.assertNotIn("xss", [finding["category"] for finding in findings])
        self.assertIn("管理端上传接口直接使用客户端提供的文件名", findings[1]["description"])
        self.assertNotIn("仅复核 SQL 注入", findings[1]["description"])

    def test_invalid_response_retries_once_then_falls_back_to_rules(self):
        messages: list[str] = []
        llm = ScriptedLLM([{"findings": "not-a-list"}, {"findings": []}])
        findings, info = audit_target(
            TARGET_ROOT, llm, self.settings, log=messages.append
        )
        self.assertEqual(info["mode"], "rules")
        self.assertEqual(info["qwen_enriched"], 0)
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(len(findings), 2)
        self.assertIn("重试一次", " ".join(messages))
        self.assertIn("使用规则扫描兜底", " ".join(messages))

    def test_model_timeout_or_exception_falls_back_to_rules(self):
        llm = ScriptedLLM([], error=LLMError("模拟超时"))
        findings, info = audit_target(TARGET_ROOT, llm, self.settings)
        self.assertEqual(info["mode"], "rules")
        self.assertEqual(info["qwen_enriched"], 0)
        self.assertEqual(len(llm.calls), 2)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["description"], "订单查询接口把外部传入的订单号直接拼入 SQL 语句，未经参数化处理。攻击者可借此改变查询语义、读取数据库内容。")


if __name__ == "__main__":
    unittest.main()

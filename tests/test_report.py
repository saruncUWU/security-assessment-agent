from __future__ import annotations

import unittest

from app.services.chain import build_chain
from app.services.patch import build_patches
from app.services.recon import inspect_target
from app.services.report import build_report, build_summary
from tests.helpers import TARGET_ROOT, verified_findings


class ReportTests(unittest.TestCase):
    def test_report_contains_required_sections_and_evidence(self):
        findings = verified_findings()
        findings[0]["evidence"] = [
            {
                "label": "SQL 注入读取 SQLite 版本",
                "request": {
                    "method": "GET",
                    "path": "/api/orders/search",
                    "query": {"order_no": "x' UNION SELECT sqlite_version() --"},
                    "headers": {},
                },
                "response": {"status": 200, "body": {"items": [{"order_no": "3.45.1"}]}},
                "note": "探针只访问沙箱回环地址。",
            }
        ]
        findings[1]["evidence"] = [
            {
                "label": "上传无害 Python 探针文件",
                "request": {
                    "method": "POST",
                    "path": "/api/admin/upload",
                    "headers": {"Authorization": "[REDACTED]"},
                    "body": {"filename": "poc_probe_demo.py"},
                },
                "response": {"status": 200, "body": {"stored_as": "poc_probe_demo.py"}},
                "note": "该文件只返回随机 nonce。",
            }
        ]
        build_patches(TARGET_ROOT, findings)
        summary = build_summary(findings)
        self.assertEqual(summary["total_count"], 2)
        self.assertEqual(summary["verified_count"], 2)
        self.assertEqual(summary["unverified_count"], 0)
        self.assertEqual(summary["overall_risk"], "critical")
        self.assertEqual(summary["highest_verified_score"], 9.1)
        self.assertEqual(summary["verified_by_severity"]["critical"], 1)
        self.assertEqual(summary["verified_by_severity"]["high"], 1)

        run = {
            "id": "a" * 32,
            "target_id": "shop_backend",
            "target_name": "自造电商后台",
            "status": "completed",
            "created_at": "2026-01-01T00:00:00+00:00",
            "recon": inspect_target(TARGET_ROOT),
            "audit": {"note": "规则扫描", "mode": "rules"},
            "vulnerabilities": findings,
            "chain": build_chain(findings),
            "summary": summary,
        }
        report = build_report(run)
        self.assertIn("# 自动化安全评估报告", report)
        self.assertIn("## 一、项目概况与执行信息", report)
        self.assertIn("## 二、安全评级与风险概览", report)
        self.assertIn("## 三、漏洞详情", report)
        self.assertIn("订单查询接口存在 SQL 注入", report)
        self.assertIn("管理端任意文件上传", report)
        self.assertIn("Source → Sink 污点轨迹", report)
        self.assertIn("SQL 注入读取 SQLite 版本", report)
        self.assertIn("```diff", report)
        self.assertIn("## 四、多步攻击路径推演", report)
        self.assertIn("获取管理员会话令牌", report)
        self.assertIn("## 五、整改建议", report)
        self.assertIn("## 六、评估方法与限制", report)
        self.assertIn("不等同于", report)
        self.assertNotIn("Bearer ", report)


if __name__ == "__main__":
    unittest.main()

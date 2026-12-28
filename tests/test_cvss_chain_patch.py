from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from app.services.chain import build_chain
from app.services.cvss import CvssError, calculate_cvss, severity_for_score
from app.services.patch import build_patches
from app.services.taint import analyze_target
from tests.helpers import TARGET_ROOT, verified_findings


class CvssTests(unittest.TestCase):
    def test_known_base_scores(self):
        self.assertEqual(
            calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N").score,
            9.1,
        )
        self.assertEqual(
            calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H").score,
            7.2,
        )
        self.assertEqual(
            calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H").score,
            10.0,
        )
        self.assertEqual(severity_for_score(9.0), "critical")
        self.assertEqual(severity_for_score(7.0), "high")
        self.assertEqual(severity_for_score(4.0), "medium")
        self.assertEqual(severity_for_score(0.1), "low")
        self.assertEqual(severity_for_score(0.0), "none")

    def test_invalid_vector_is_rejected(self):
        with self.assertRaises(CvssError):
            calculate_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")
        with self.assertRaises(CvssError):
            calculate_cvss("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")


class ChainTests(unittest.TestCase):
    def test_chain_contains_only_verified_vulns_in_topological_order(self):
        chain = build_chain(verified_findings())
        self.assertEqual(
            [node["id"] for node in chain["nodes"]],
            [
                "v1",
                "cap:admin_token",
                "v2",
                "cap:code_execution",
                "impact:code_execution",
            ],
        )
        self.assertEqual(
            [(edge["source"], edge["target"]) for edge in chain["edges"]],
            [
                ("v1", "cap:admin_token"),
                ("cap:admin_token", "v2"),
                ("v2", "cap:code_execution"),
                ("cap:code_execution", "impact:code_execution"),
            ],
        )
        self.assertEqual([node["layer"] for node in chain["nodes"]], [0, 1, 2, 3, 4])
        self.assertEqual(chain["verified_vuln_ids"], ["v1", "v2"])
        self.assertIn("订单查询接口存在 SQL 注入", chain["summary"])

    def test_unverified_upload_is_never_in_chain(self):
        findings = analyze_target(TARGET_ROOT)
        for index, finding in enumerate(findings, start=1):
            finding["id"] = f"v{index}"
        findings[0]["status"] = "Verified"
        findings[1]["status"] = "Unverified"
        chain = build_chain(findings)
        self.assertEqual(
            [node["id"] for node in chain["nodes"]],
            ["v1", "cap:admin_token"],
        )
        self.assertEqual(chain["verified_vuln_ids"], ["v1"])
        self.assertNotIn("v2", [node["id"] for node in chain["nodes"]])

    def test_upload_without_sql_token_cannot_form_chain(self):
        findings = analyze_target(TARGET_ROOT)
        for index, finding in enumerate(findings, start=1):
            finding["id"] = f"v{index}"
        findings[0]["status"] = "Unverified"
        findings[1]["status"] = "Verified"
        chain = build_chain(findings)
        self.assertEqual(chain["nodes"], [])
        self.assertEqual(chain["edges"], [])
        self.assertEqual(chain["verified_vuln_ids"], [])


class PatchTests(unittest.TestCase):
    def test_patches_apply_to_original_source_without_modifying_target(self):
        original_path = TARGET_ROOT / "target_app.py"
        before_hash = hashlib.sha256(original_path.read_bytes()).hexdigest()
        findings = verified_findings()
        build_patches(TARGET_ROOT, findings)
        self.assertEqual(hashlib.sha256(original_path.read_bytes()).hexdigest(), before_hash)
        self.assertTrue(all(finding["patch"]["unified_diff"] for finding in findings))

        git = shutil.which("git")
        if git is None:
            self.skipTest("当前环境没有 git，无法验证补丁可应用性")
        for index, finding in enumerate(findings):
            with self.subTest(category=finding["category"]), tempfile.TemporaryDirectory() as tmp:
                workdir = Path(tmp)
                shutil.copy2(original_path, workdir / "target_app.py")
                diff_path = workdir / "fix.patch"
                diff_path.write_bytes(finding["patch"]["unified_diff"].encode("utf-8"))
                check = subprocess.run(
                    [git, "apply", "--check", "fix.patch"],
                    cwd=workdir,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(check.returncode, 0, check.stderr)
                applied = subprocess.run(
                    [git, "apply", "fix.patch"],
                    cwd=workdir,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(applied.returncode, 0, applied.stderr)
                patched = (workdir / "target_app.py").read_text(encoding="utf-8")
                if index == 0:
                    self.assertIn("WHERE order_no = ?", patched)
                    self.assertIn("connection.execute(query, (order_no,)).fetchall()", patched)
                else:
                    self.assertIn("import uuid", patched)
                    self.assertIn("ALLOWED_UPLOAD_EXTENSIONS", patched)
                    self.assertIn("uuid.uuid4().hex", patched)
                    self.assertIn('plugin_path = PLUGIN_DIR / f"{name}.py"', patched)
                    self.assertNotIn("    destination = UPLOAD_DIR / file.filename\n", patched)

    def test_unknown_category_does_not_get_a_patch(self):
        findings = [{"category": "other", "file": "target_app.py"}]
        build_patches(TARGET_ROOT, findings)
        self.assertIsNone(findings[0]["patch"])


if __name__ == "__main__":
    unittest.main()

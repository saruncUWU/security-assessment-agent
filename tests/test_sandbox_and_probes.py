from __future__ import annotations

import json
import os
import secrets
import socket
import tempfile
import unittest
from pathlib import Path

from app.services.probes import ProbeRunner
from app.services.taint import analyze_target
from tests.helpers import TARGET_ROOT, make_settings


class ProbeGuardTests(unittest.TestCase):
    def test_probe_runner_rejects_non_loopback_targets(self):
        for url in (
            "http://example.com",
            "http://192.168.6.129:8020",
            "https://127.0.0.1:8020",
            "file:///etc/passwd",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                ProbeRunner(url, object())

    def test_probe_runner_accepts_loopback(self):
        runner = ProbeRunner("http://127.0.0.1:54321", object())
        self.assertEqual(runner.base_url, "http://127.0.0.1:54321")


POSIX = os.name == "posix"
if POSIX:
    from app.services.sandbox import Sandbox


@unittest.skipUnless(POSIX, "沙箱子进程隔离只在 Linux 虚拟机测试")
class SandboxIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.settings = make_settings(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_sandbox_isolates_environment_runs_probes_and_cleans_up(self):
        findings = analyze_target(TARGET_ROOT)
        for index, finding in enumerate(findings, start=1):
            finding["id"] = f"v{index}"
        run_id = secrets.token_hex(16)
        with Sandbox(self.settings, TARGET_ROOT, run_id) as sandbox:
            self.assertEqual(sandbox.base_url, f"http://127.0.0.1:{sandbox.port}")
            self.assertTrue(sandbox.base_url.startswith("http://127.0.0.1:"))
            process = sandbox._process
            self.assertIsNotNone(process)
            pid = process.pid
            secret = sandbox._admin_token
            self.assertEqual(len(secret), 48)

            raw_environ = Path(f"/proc/{pid}/environ").read_bytes()
            environ = {}
            for part in raw_environ.split(b"\0"):
                if b"=" in part:
                    key, value = part.split(b"=", 1)
                    environ[key] = value
            self.assertNotIn(b"OPENAI_API_KEY", environ)
            self.assertNotIn(b"MINERU_API_KEY", environ)
            self.assertNotIn(b"SECURITY_DATA_DIR", environ)
            self.assertEqual(environ.get(b"SHOP_ADMIN_TOKEN"), secret.encode("utf-8"))
            self.assertTrue(
                set(environ).issubset(
                    {
                        b"PATH",
                        b"HOME",
                        b"LANG",
                        b"LC_ALL",
                        b"PYTHONDONTWRITEBYTECODE",
                        b"PYTHONUNBUFFERED",
                        b"SHOP_DB_PATH",
                        b"SHOP_UPLOAD_DIR",
                        b"SHOP_ADMIN_TOKEN",
                    }
                )
            )
            cmdline = (
                Path(f"/proc/{pid}/cmdline")
                .read_bytes()
                .decode("utf-8", "replace")
                .split("\0")
            )
            self.assertIn("target_app:app", cmdline)
            self.assertIn("127.0.0.1", cmdline)
            self.assertIn(str(sandbox.port), cmdline)

            runner = ProbeRunner(
                sandbox.base_url,
                sandbox.request_session(),
                probe_timeout=self.settings.sandbox_probe_timeout,
                http_timeout=self.settings.sandbox_http_timeout,
            )
            runner.verify_findings(findings)
            for finding in findings:
                self.assertEqual(finding["status"], "Verified")
                self.assertTrue(finding["evidence"])
                for evidence in finding["evidence"]:
                    request = evidence.get("request") or {}
                    self.assertTrue(str(request.get("path") or "").startswith("/"))
                    headers = request.get("headers") or {}
                    if "Authorization" in headers:
                        self.assertEqual(headers["Authorization"], "[REDACTED]")

            serialized = json.dumps(findings, ensure_ascii=False)
            self.assertNotIn(secret, serialized)
            self.assertNotIn("Bearer ", serialized)
            self.assertNotIn("https://", serialized)
            self.assertTrue(sandbox.root.exists())

        self.assertFalse(sandbox.root.exists())
        self.assertEqual(sandbox._admin_token, "")
        self.assertFalse(Path(f"/proc/{pid}").exists())
        with self.assertRaises(OSError):
            with socket.create_connection(("127.0.0.1", sandbox.port), timeout=1.0):
                pass


if __name__ == "__main__":
    unittest.main()

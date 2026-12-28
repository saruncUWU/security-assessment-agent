from __future__ import annotations

import ctypes
import logging
import os
import resource
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import requests

from ..config import Settings


logger = logging.getLogger(__name__)


class SandboxError(RuntimeError):
    pass


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _apply_process_limits(settings: Settings) -> None:
    """子进程启动前限制资源；Py3.12 + Linux，preexec 中只执行安全系统调用。"""

    memory_bytes = max(128, settings.sandbox_memory_mb) * 1024 * 1024
    file_bytes = max(1, settings.sandbox_file_size_mb) * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_CPU, (settings.sandbox_cpu_seconds, settings.sandbox_cpu_seconds))
    resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        # 父进程异常退出时尽量让靶场随父进程退出，避免遗留监听进程。
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG
    except Exception:
        pass


class Sandbox:
    """只在回环地址启动靶场副本的短生命周期子进程沙箱。"""

    def __init__(
        self,
        settings: Settings,
        target_root: Path,
        run_id: str,
    ) -> None:
        self.settings = settings
        self.target_root = target_root
        self.run_id = run_id
        self.run_dir = settings.data_dir / "runs" / run_id
        self.root = self.run_dir / "sandbox"
        self.target_copy = self.root / "target"
        self.upload_dir = self.root / "uploads"
        self.db_path = self.root / "shop.db"
        self._process: subprocess.Popen[bytes] | None = None
        self._session: requests.Session | None = None
        self._admin_token = ""
        self.port = 0
        self.base_url = ""
        self._cleaned = False

    def __enter__(self) -> "Sandbox":
        try:
            if not self.target_root.is_dir():
                raise SandboxError("内置靶场源码目录不存在")
            if self.root.exists():
                shutil.rmtree(self.root)
            self.root.mkdir(parents=True)
            shutil.copytree(
                self.target_root,
                self.target_copy,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            self.upload_dir.mkdir(parents=True, exist_ok=True)
            self.db_path.touch(exist_ok=True)

            token = secrets.token_hex(24)
            self._admin_token = token
            self.port = _free_port()
            self.base_url = f"http://127.0.0.1:{self.port}"
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(self.root),
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONUNBUFFERED": "1",
                "SHOP_DB_PATH": str(self.db_path),
                "SHOP_UPLOAD_DIR": str(self.upload_dir),
                "SHOP_ADMIN_TOKEN": token,
            }
            stdout_path = self.root / "target.stdout.log"
            stderr_path = self.root / "target.stderr.log"
            with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
                self._process = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "target_app:app",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(self.port),
                        "--workers",
                        "1",
                        "--log-level",
                        "warning",
                    ],
                    cwd=str(self.target_copy),
                    env=env,
                    stdout=stdout,
                    stderr=stderr,
                    start_new_session=True,
                    preexec_fn=lambda: _apply_process_limits(self.settings),
                    close_fds=True,
                )
            self._session = requests.Session()
            self._session.trust_env = False
            self._wait_until_healthy()
            return self
        except Exception:
            self._stop_process()
            self._remove_worktree()
            raise

    def _wait_until_healthy(self) -> None:
        assert self._session is not None
        deadline = time.monotonic() + max(1.0, self.settings.sandbox_health_timeout)
        last_error = ""
        while time.monotonic() < deadline:
            process = self._process
            if process is not None and process.poll() is not None:
                last_error = self._stderr_tail()
                break
            try:
                response = self._session.get(
                    f"{self.base_url}/health",
                    timeout=min(1.0, max(0.2, deadline - time.monotonic())),
                )
                if response.status_code == 200:
                    return
                last_error = f"health HTTP {response.status_code}"
            except requests.RequestException as exc:
                last_error = type(exc).__name__
            time.sleep(0.15)
        detail = f"：{last_error[-500:]}" if last_error else ""
        raise SandboxError(f"靶场启动超时或提前退出{detail}")

    def _stderr_tail(self, size: int = 2000) -> str:
        path = self.root / "target.stderr.log"
        try:
            return path.read_text(encoding="utf-8", errors="replace")[-size:].strip()
        except OSError:
            return ""

    def request_session(self) -> requests.Session:
        if self._session is None:
            raise SandboxError("沙箱尚未启动")
        return self._session

    def _stop_process(self) -> None:
        process = self._process
        if process is None:
            return
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    logger.warning("靶场进程组未能及时退出: %s", process.pid)
        self._process = None

    def _remove_worktree(self) -> None:
        if self.root.exists():
            shutil.rmtree(self.root, ignore_errors=True)
        self._cleaned = True

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        if self._session is not None:
            try:
                self._session.close()
            except Exception:
                pass
            self._session = None
        self._stop_process()
        self._remove_worktree()
        self._admin_token = ""


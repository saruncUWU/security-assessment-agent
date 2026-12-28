from __future__ import annotations

import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .config import Settings
from .constants import STAGES, TARGETS_BY_ID


logger = logging.getLogger(__name__)

_RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ACTIVE_STATUSES = {"created", "running"}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class StoreError(RuntimeError):
    pass


class RunStore:
    """评估任务、阶段进度、日志和报告的本地 JSON 存储。"""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.runs_dir = settings.data_dir / "runs"
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self._locks: dict[str, threading.RLock] = {}
        self._locks_guard = threading.Lock()

    def _lock_for(self, run_id: str) -> threading.RLock:
        with self._locks_guard:
            lock = self._locks.get(run_id)
            if lock is None:
                lock = threading.RLock()
                self._locks[run_id] = lock
            return lock

    def _validate_id(self, run_id: str) -> None:
        if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
            raise KeyError(run_id)

    def run_dir(self, run_id: str) -> Path:
        self._validate_id(run_id)
        return self.runs_dir / run_id

    def _run_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "run.json"

    def _read_unlocked(self, run_id: str) -> dict[str, Any] | None:
        try:
            path = self._run_path(run_id)
        except KeyError:
            return None
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception("读取评估任务失败: %s", run_id)
            return None

    def _save_unlocked(self, run: dict[str, Any]) -> None:
        run["updated_at"] = now_iso()
        path = self._run_path(run["id"])
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(run, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def create(self, target_id: str) -> dict[str, Any]:
        target = TARGETS_BY_ID.get(target_id)
        if target is None:
            raise StoreError("未知的内置靶场")
        run_id = os.urandom(16).hex()
        created = now_iso()
        run = {
            "schema_version": 1,
            "id": run_id,
            "target_id": target_id,
            "target_name": target["name"],
            "status": "created",
            "current_stage": None,
            "stages": [
                {
                    "key": stage["key"],
                    "label": stage["label"],
                    "status": "pending",
                    "started_at": None,
                    "finished_at": None,
                }
                for stage in STAGES
            ],
            "created_at": created,
            "updated_at": created,
            "recon": None,
            "audit": None,
            "vulnerabilities": [],
            "chain": None,
            "summary": None,
            "error": None,
            "report_generated_at": None,
            "logs": [],
        }
        directory = self.run_dir(run_id)
        directory.mkdir(parents=True)
        with self._lock_for(run_id):
            self._save_unlocked(run)
        return run

    def get(self, run_id: str) -> dict[str, Any] | None:
        try:
            lock = self._lock_for(run_id)
        except KeyError:
            return None
        with lock:
            return self._read_unlocked(run_id)

    def require(self, run_id: str) -> dict[str, Any]:
        run = self.get(run_id)
        if run is None:
            raise KeyError(run_id)
        return run

    def update(
        self, run_id: str, mutator: Callable[[dict[str, Any]], None]
    ) -> dict[str, Any]:
        with self._lock_for(run_id):
            run = self._read_unlocked(run_id)
            if run is None:
                raise KeyError(run_id)
            mutator(run)
            self._save_unlocked(run)
            return run

    def _append_log(
        self, run: dict[str, Any], stage: str | None, message: str, level: str
    ) -> None:
        logs = run.setdefault("logs", [])
        logs.append(
            {
                "seq": len(logs) + 1,
                "timestamp": now_iso(),
                "stage": stage,
                "level": level,
                "message": message,
            }
        )

    def log(self, run_id: str, stage: str | None, message: str, level: str = "info") -> None:
        def mutator(run: dict[str, Any]) -> None:
            self._append_log(run, stage, message, level)

        self.update(run_id, mutator)

    def begin_stage(self, run_id: str, stage_key: str) -> dict[str, Any]:
        def mutator(run: dict[str, Any]) -> None:
            run["status"] = "running"
            run["current_stage"] = stage_key
            for stage in run["stages"]:
                if stage["key"] == stage_key:
                    stage["status"] = "running"
                    stage["started_at"] = now_iso()
                    stage["finished_at"] = None
                    label = stage["label"]
                    break
            else:
                label = stage_key
            self._append_log(run, stage_key, f"开始阶段：{label}", "info")

        return self.update(run_id, mutator)

    def complete_stage(self, run_id: str, stage_key: str) -> dict[str, Any]:
        def mutator(run: dict[str, Any]) -> None:
            for stage in run["stages"]:
                if stage["key"] == stage_key:
                    stage["status"] = "completed"
                    stage["finished_at"] = now_iso()
                    label = stage["label"]
                    break
            else:
                label = stage_key
            self._append_log(run, stage_key, f"阶段完成：{label}", "success")

        return self.update(run_id, mutator)

    def fail_run(
        self, run_id: str, stage_key: str | None, code: str, message: str
    ) -> dict[str, Any]:
        def mutator(run: dict[str, Any]) -> None:
            run["status"] = "failed"
            if stage_key:
                run["current_stage"] = stage_key
                for stage in run["stages"]:
                    if stage["key"] == stage_key and stage["status"] == "running":
                        stage["status"] = "failed"
                        stage["finished_at"] = now_iso()
            run["error"] = {"code": code, "message": message}
            self._append_log(run, stage_key, f"评估失败：{message}", "error")

        return self.update(run_id, mutator)

    def finish_run(self, run_id: str) -> dict[str, Any]:
        def mutator(run: dict[str, Any]) -> None:
            run["status"] = "completed"
            run["current_stage"] = None

        return self.update(run_id, mutator)

    def find_active(self) -> str | None:
        for child in self.runs_dir.iterdir() if self.runs_dir.is_dir() else []:
            if not child.is_dir() or not _RUN_ID_RE.fullmatch(child.name):
                continue
            run = self.get(child.name)
            if run is not None and run.get("status") in ACTIVE_STATUSES:
                return child.name
        return None

    def recover_interrupted(self) -> int:
        recovered = 0
        for child in self.runs_dir.iterdir() if self.runs_dir.is_dir() else []:
            if not child.is_dir() or not _RUN_ID_RE.fullmatch(child.name):
                continue
            run = self.get(child.name)
            if run is None or run.get("status") not in ACTIVE_STATUSES:
                continue
            stage_key = run.get("current_stage")
            self.fail_run(
                child.name,
                stage_key,
                "service_restarted",
                "服务重启导致评估中断，请重新发起评估。",
            )
            recovered += 1
        return recovered

    def report_path(self, run_id: str) -> Path:
        return self.run_dir(run_id) / "report.md"

    def report_exists(self, run: dict[str, Any]) -> bool:
        try:
            return self.report_path(run["id"]).is_file()
        except KeyError:
            return False

    def write_report(self, run_id: str, content: str) -> Path:
        path = self.report_path(run_id)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, path)
        return path

    def read_report(self, run_id: str) -> str:
        return self.report_path(run_id).read_text(encoding="utf-8")


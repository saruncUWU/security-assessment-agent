from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from ..config import Settings
from ..store import RunStore, now_iso
from .audit import audit_target
from .chain import build_chain
from .patch import PatchError, build_patches
from .probes import ProbeRunner
from .recon import inspect_target
from .report import build_report, build_summary
from .sandbox import Sandbox


logger = logging.getLogger(__name__)


class AgentError(RuntimeError):
    pass


class BaseAgent:
    def __init__(self, settings: Settings, store: RunStore) -> None:
        self.settings = settings
        self.store = store

    def _target_root(self, run: dict[str, Any]) -> Path:
        target_root = self.settings.targets_dir / str(run.get("target_id") or "")
        if not target_root.is_dir():
            raise AgentError("内置靶场源码目录不存在")
        return target_root


class ReconAgent(BaseAgent):
    """只读取源码并用 AST 识别技术栈、文件规模和路由，不执行目标代码。"""

    def run(self, run_id: str) -> None:
        run = self.store.require(run_id)
        target_root = self._target_root(run)
        info = inspect_target(target_root)
        self.store.update(run_id, lambda current: current.__setitem__("recon", info))
        self.store.log(
            run_id,
            "recon",
            f"识别到 {len(info['routes'])} 个路由、{info['file_count']} 个源码文件，"
            f"共 {info['line_count']} 行代码。",
        )


class CodeAuditAgent(BaseAgent):
    """规则污点分析始终执行；可选使用 qwen-flash 复核并补写说明。"""

    def __init__(self, settings: Settings, store: RunStore, llm: Any) -> None:
        super().__init__(settings, store)
        self.llm = llm

    def run(self, run_id: str) -> None:
        run = self.store.require(run_id)
        target_root = self._target_root(run)

        def log(message: str) -> None:
            self.store.log(run_id, "code_audit", message, "warn")

        findings, audit_info = audit_target(
            target_root, self.llm, self.settings, log=log
        )
        for finding in findings:
            finding.setdefault("status", "Unverified")
            finding.setdefault("evidence", [])
            finding.setdefault("patch", None)

        def save(current: dict[str, Any]) -> None:
            current["vulnerabilities"] = findings
            current["audit"] = audit_info

        self.store.update(run_id, save)
        mode = str(audit_info.get("mode") or "rules")
        self.store.log(
            run_id,
            "code_audit",
            f"静态审计得到 {len(findings)} 个候选，分析模式：{mode}。",
        )


class PocVerifyAgent(BaseAgent):
    """在短生命周期沙箱中用固定、无害探针验证候选漏洞。"""

    def run(self, run_id: str) -> None:
        run = self.store.require(run_id)
        findings = list(run.get("vulnerabilities") or [])
        if not findings:
            self.store.log(run_id, "poc_verify", "没有待验证的候选漏洞，跳过沙箱。")
            return
        target_root = self._target_root(run)
        with Sandbox(self.settings, target_root, run_id) as sandbox:
            self.store.log(
                run_id,
                "poc_verify",
                "隔离靶场副本已启动，仅监听 127.0.0.1 随机端口。",
            )
            runner = ProbeRunner(
                sandbox.base_url,
                sandbox.request_session(),
                probe_timeout=self.settings.sandbox_probe_timeout,
                http_timeout=self.settings.sandbox_http_timeout,
            )
            runner.verify_findings(findings)
            self.store.update(
                run_id,
                lambda current: current.__setitem__("vulnerabilities", findings),
            )
            verified = sum(1 for item in findings if item.get("status") == "Verified")
            unverified = len(findings) - verified
            level = "success" if verified else "warn"
            self.store.log(
                run_id,
                "poc_verify",
                f"固定探针验证完成：{verified} 个已验证，{unverified} 个未验证。",
                level,
            )
        self.store.log(run_id, "poc_verify", "沙箱靶场进程已停止，临时副本已清理。")


class ExploitChainAgent(BaseAgent):
    """只用通过动态验证的漏洞构造能力 DAG，不把模型输出加入节点或边。"""

    def run(self, run_id: str) -> None:
        run = self.store.require(run_id)
        findings = list(run.get("vulnerabilities") or [])
        chain = build_chain(findings)
        self.store.update(run_id, lambda current: current.__setitem__("chain", chain))
        if chain.get("nodes"):
            self.store.log(run_id, "exploit_chain", str(chain.get("summary") or ""))
        else:
            self.store.log(run_id, "exploit_chain", "没有已验证漏洞，无法组成攻击链。")


class ReportAgent(BaseAgent):
    """生成修复 Patch、汇总结论并写出 Markdown 报告。"""

    def run(self, run_id: str) -> None:
        run = self.store.require(run_id)
        target_root = self._target_root(run)
        findings = list(run.get("vulnerabilities") or [])
        try:
            build_patches(target_root, findings)
        except PatchError as exc:
            logger.warning("修复补丁生成失败: %s", exc)
            self.store.log(
                run_id,
                "report_gen",
                "修复补丁模板未能匹配当前源码，报告将省略不可用的补丁。",
                "warn",
            )
        summary = build_summary(findings)

        def save(current: dict[str, Any]) -> None:
            current["vulnerabilities"] = findings
            current["summary"] = summary

        updated = self.store.update(run_id, save)
        # 报告只在流程完成后的终态提供下载；生成时报告阶段已经完成，
        # 用投影后的终态避免报告里写出中间状态 "running"。
        report_run = dict(updated)
        report_run["status"] = "completed"
        report = build_report(report_run)
        self.store.write_report(run_id, report)
        self.store.update(
            run_id,
            lambda current: current.__setitem__("report_generated_at", now_iso()),
        )
        self.store.log(
            run_id,
            "report_gen",
            f"Markdown 报告已生成：{summary['verified_count']} 个已验证漏洞，"
            f"最高基础分 {summary['highest_verified_score']:.1f}。",
            "success",
        )


__all__ = [
    "AgentError",
    "CodeAuditAgent",
    "ExploitChainAgent",
    "PocVerifyAgent",
    "ReconAgent",
    "ReportAgent",
]

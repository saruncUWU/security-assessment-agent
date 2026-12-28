from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from ..config import Settings
from ..constants import STAGES
from ..store import RunStore
from .agents import (
    CodeAuditAgent,
    ExploitChainAgent,
    PocVerifyAgent,
    ReconAgent,
    ReportAgent,
)


logger = logging.getLogger(__name__)


class PipelineState(TypedDict, total=False):
    run_id: str


class AssessmentPipeline:
    """LangGraph 顺序编排五个阶段；单个阶段失败时保留已有产物。"""

    def __init__(self, settings: Settings, store: RunStore, llm: Any) -> None:
        self.settings = settings
        self.store = store
        self.llm = llm
        self._agents = {
            "recon": ReconAgent(settings, store),
            "code_audit": CodeAuditAgent(settings, store, llm),
            "poc_verify": PocVerifyAgent(settings, store),
            "exploit_chain": ExploitChainAgent(settings, store),
            "report_gen": ReportAgent(settings, store),
        }
        self._labels = {stage["key"]: stage["label"] for stage in STAGES}
        builder = StateGraph(PipelineState)
        previous = START
        for stage in STAGES:
            key = stage["key"]
            builder.add_node(key, self._make_node(key))
            builder.add_edge(previous, key)
            previous = key
        builder.add_edge(previous, END)
        self._graph = builder.compile()

    def _make_node(self, stage_key: str) -> Any:
        agent = self._agents[stage_key]

        def node(state: PipelineState) -> dict[str, str]:
            run_id = state["run_id"]
            self.store.begin_stage(run_id, stage_key)
            agent.run(run_id)
            self.store.complete_stage(run_id, stage_key)
            return {"run_id": run_id}

        return node

    def process(self, run_id: str) -> bool:
        try:
            self._graph.invoke({"run_id": run_id}, config={"recursion_limit": 20})
        except Exception:
            current = self.store.get(run_id)
            stage_key = (current or {}).get("current_stage") or "recon"
            label = self._labels.get(stage_key, stage_key)
            if current is not None and current.get("status") != "failed":
                self.store.fail_run(
                    run_id,
                    stage_key,
                    "stage_failed",
                    f"{label}阶段执行失败，请查看服务日志后重新发起评估。",
                )
            logger.exception("评估任务 %s 在阶段 %s 失败", run_id, stage_key)
            return False

        current = self.store.require(run_id)
        if current.get("status") == "failed":
            return False
        if current.get("status") != "completed":
            self.store.finish_run(run_id)
            self.store.log(run_id, None, "评估流程结束，报告已生成。", "success")
        return True


class TaskRunner:
    """单进程、单工作线程的任务执行器，与单任务限制配合。"""

    def __init__(self, pipeline: AssessmentPipeline, store: RunStore) -> None:
        self.pipeline = pipeline
        self.store = store
        self._executor = ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="security-assessment"
        )
        self._closed = False

    def submit(self, run_id: str) -> None:
        if self._closed:
            raise RuntimeError("任务执行器已关闭")
        self._executor.submit(self._guarded_run, run_id)

    def _guarded_run(self, run_id: str) -> None:
        try:
            self.pipeline.process(run_id)
        except Exception:
            logger.exception("评估任务 %s 出现未处理的异常", run_id)
            try:
                current = self.store.get(run_id)
                if current is not None and current.get("status") not in {
                    "failed",
                    "completed",
                }:
                    self.store.fail_run(
                        run_id,
                        current.get("current_stage"),
                        "internal_error",
                        "评估执行器遇到未处理错误，请查看服务日志。",
                    )
            except Exception:
                logger.exception("无法记录任务 %s 的失败状态", run_id)

    def shutdown(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._executor.shutdown(wait=True, cancel_futures=True)

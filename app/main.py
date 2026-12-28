from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock
from typing import Any

from fastapi import FastAPI, HTTPException, Response, status
from fastapi.responses import FileResponse

from .config import Settings, load_settings
from .constants import TARGETS, TARGETS_BY_ID
from .llm import LLMClient
from .schemas import AssessmentCreate
from .services.pipeline import AssessmentPipeline, TaskRunner
from .store import RunStore, StoreError


logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None, llm: Any | None = None) -> FastAPI:
    selected = settings or load_settings()
    store = RunStore(selected)
    model = llm if llm is not None else LLMClient(selected)
    pipeline = AssessmentPipeline(selected, store, model)
    runner = TaskRunner(pipeline, store)
    start_lock = Lock()

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        recovered = store.recover_interrupted()
        if recovered:
            logger.warning("服务重启，已将 %s 个未完成任务标记为失败", recovered)
        yield
        runner.shutdown()

    application = FastAPI(
        title="自动化安全评估演示系统",
        version="1.0.0",
        description="针对自造靶场的本地安全评估演示，不对外部目标发起请求。",
        lifespan=lifespan,
    )
    application.state.settings = selected
    application.state.store = store
    application.state.llm = model
    application.state.runner = runner
    application.state.start_lock = start_lock

    def public_run(run_id: str) -> dict[str, Any]:
        run = store.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="评估任务不存在")
        public = dict(run)
        available = bool(
            run.get("status") == "completed" and store.report_exists(run)
        )
        public["report_available"] = available
        public["report_url"] = (
            f"/api/assessments/{run_id}/report.md" if available else None
        )
        return public

    @application.get("/", include_in_schema=False)
    def index() -> FileResponse:
        page = Path(selected.static_dir) / "index.html"
        if not page.is_file():
            raise HTTPException(status_code=503, detail="前端工作台页面文件缺失")
        return FileResponse(
            page,
            media_type="text/html; charset=utf-8",
            headers={"Cache-Control": "no-store"},
        )

    @application.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    @application.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "1.0.0",
            "llm_configured": selected.llm_configured,
            "llm_model": selected.llm_model if selected.llm_configured else None,
            "active_run_id": store.find_active(),
        }

    @application.get("/api/targets")
    def targets() -> dict[str, Any]:
        return {"targets": TARGETS}

    @application.post("/api/assessments", status_code=status.HTTP_201_CREATED)
    def create_assessment(payload: AssessmentCreate) -> dict[str, Any]:
        if payload.target_id not in TARGETS_BY_ID:
            raise HTTPException(status_code=400, detail="未知的内置靶场")
        with start_lock:
            active = store.find_active()
            if active:
                raise HTTPException(
                    status_code=409,
                    detail="已有评估任务正在运行，请等待完成后再发起。",
                )
            try:
                run = store.create(payload.target_id)
            except StoreError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            try:
                runner.submit(run["id"])
            except Exception as exc:
                store.fail_run(
                    run["id"],
                    None,
                    "executor_unavailable",
                    "任务执行器暂时不可用，请稍后重试。",
                )
                raise HTTPException(
                    status_code=503, detail="任务执行器暂时不可用"
                ) from exc
        return public_run(run["id"])

    @application.get("/api/assessments/{run_id}")
    def get_assessment(run_id: str) -> dict[str, Any]:
        return public_run(run_id)

    @application.get("/api/assessments/{run_id}/report.md")
    def get_report(run_id: str) -> Response:
        run = store.get(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="评估任务不存在")
        if run.get("status") != "completed":
            raise HTTPException(status_code=409, detail="评估尚未完成，报告不可下载")
        if not store.report_exists(run):
            raise HTTPException(status_code=409, detail="报告文件尚未生成")
        try:
            report = store.read_report(run_id)
        except OSError as exc:
            raise HTTPException(status_code=500, detail="读取报告失败") from exc
        return Response(
            content=report,
            media_type="text/markdown; charset=utf-8",
            headers={
                "Content-Disposition": (
                    f'attachment; filename="security-assessment-{run_id[:8]}.md"'
                ),
                "Cache-Control": "no-store",
            },
        )

    return application


app = create_app()


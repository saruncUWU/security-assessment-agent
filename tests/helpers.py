from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from app.config import PROJECT_ROOT, Settings, load_settings
from app.llm import LLMError


TARGET_ROOT = PROJECT_ROOT / "targets" / "shop_backend"


def make_settings(data_dir: Path | str, **overrides: Any) -> Settings:
    base = replace(
        load_settings(),
        data_dir=Path(data_dir).resolve(),
        llm_enabled=False,
        llm_api_key="",
        llm_base_url="",
        llm_model="test-model",
    )
    return replace(base, **overrides)


class ScriptedLLM:
    """测试用模型替身，不访问网络。"""

    def __init__(
        self,
        responses: list[dict[str, Any]] | None = None,
        *,
        available: bool = True,
        error: Exception | None = None,
    ) -> None:
        self.responses = list(responses or [])
        self.available = available
        self.error = error
        self.calls: list[dict[str, str]] = []

    def chat_json(self, system: str, user: str) -> dict[str, Any]:
        self.calls.append({"system": system, "user": user})
        if self.error is not None:
            raise self.error
        if not self.responses:
            raise LLMError("测试没有更多模型响应")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def audit_payload(categories: list[str] | None = None) -> dict[str, Any]:
    selected = categories or ["sql_injection", "unrestricted_file_upload"]
    return {
        "findings": [
            {
                "category": category,
                "summary": f"模型复核说明：{category}",
                "recommendation": f"模型修复建议：{category}",
            }
            for category in selected
        ]
    }


def verified_findings() -> list[dict[str, Any]]:
    from app.services.taint import analyze_target

    findings = analyze_target(TARGET_ROOT)
    for index, finding in enumerate(findings, start=1):
        finding["id"] = f"v{index}"
        finding["status"] = "Verified"
    return findings


from __future__ import annotations

import json
import re
from typing import Any

from .config import Settings


class LLMError(RuntimeError):
    """LLM 不可用、请求失败或返回结构无法解析。"""


def parse_json_object(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        raise LLMError("模型未返回内容")
    cleaned = text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].strip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    try:
        value = json.loads(cleaned)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    for match in re.finditer(r"\{", cleaned):
        try:
            value, _ = decoder.raw_decode(cleaned[match.start() :])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    raise LLMError("模型返回的内容不是合法 JSON 对象")


class LLMClient:
    """OpenAI 兼容 chat/completions 的最小封装。"""

    def __init__(self, settings: Settings) -> None:
        self.api_key = settings.llm_api_key
        self.base_url = settings.llm_base_url
        self.model = settings.llm_model
        self.temperature = settings.llm_temperature
        self.timeout = settings.llm_timeout
        self.enabled = settings.llm_enabled

    @property
    def available(self) -> bool:
        return bool(self.enabled and self.api_key and self.base_url and self.model)

    def chat_json(self, system: str, user: str) -> dict[str, Any]:
        if not self.available:
            raise LLMError("LLM 未配置")
        try:
            from openai import OpenAI
        except Exception as exc:  # pragma: no cover
            raise LLMError("openai SDK 不可用") from exc
        try:
            client = OpenAI(
                api_key=self.api_key,
                base_url=self.base_url,
                timeout=self.timeout,
                max_retries=0,
            )
            response = client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                temperature=self.temperature,
            )
            content = response.choices[0].message.content
            if isinstance(content, str):
                text = content
            elif isinstance(content, list):
                parts: list[str] = []
                for part in content:
                    if isinstance(part, dict):
                        parts.append(str(part.get("text", "")))
                    else:
                        parts.append(str(getattr(part, "text", "")))
                text = "".join(parts)
            else:
                text = ""
        except Exception as exc:
            raise LLMError(f"LLM 请求失败（{type(exc).__name__}）") from exc
        return parse_json_object(text)


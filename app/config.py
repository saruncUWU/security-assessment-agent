from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env", override=False)


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _float_env(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _bool_env(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() not in {"", "0", "false", "no", "off"}


@dataclass(frozen=True)
class Settings:
    project_root: Path
    data_dir: Path
    targets_dir: Path
    static_dir: Path

    llm_api_key: str
    llm_base_url: str
    llm_model: str
    llm_temperature: float
    llm_timeout: float
    llm_enabled: bool

    max_llm_source_chars: int
    sandbox_health_timeout: float
    sandbox_probe_timeout: float
    sandbox_http_timeout: float
    sandbox_memory_mb: int
    sandbox_cpu_seconds: int
    sandbox_file_size_mb: int

    @property
    def llm_configured(self) -> bool:
        return self.llm_enabled and bool(
            self.llm_api_key and self.llm_base_url and self.llm_model
        )


def load_settings(data_dir: Path | None = None) -> Settings:
    root = PROJECT_ROOT
    selected_data_dir = data_dir or Path(
        os.environ.get("SECURITY_DATA_DIR", str(root / "data"))
    ).expanduser()

    return Settings(
        project_root=root,
        data_dir=selected_data_dir.resolve(),
        targets_dir=root / "targets",
        static_dir=root / "static",
        llm_api_key=os.environ.get("OPENAI_API_KEY", "").strip(),
        llm_base_url=os.environ.get("OPENAI_BASE_URL", "").strip(),
        llm_model=(
            os.environ.get("SECURITY_LLM_MODEL")
            or os.environ.get("LLM_MODEL")
            or os.environ.get("LLM_DEFAULT_MODEL")
            or "qwen-flash"
        ).strip(),
        llm_temperature=_float_env(
            "SECURITY_LLM_TEMPERATURE",
            _float_env("LLM_DEFAULT_TEMPERATURE", 0.1),
        ),
        llm_timeout=_float_env("LLM_TIMEOUT_SECONDS", 45.0),
        llm_enabled=_bool_env("LLM_ENABLED", True),
        max_llm_source_chars=_int_env("SECURITY_MAX_LLM_SOURCE_CHARS", 24_000),
        sandbox_health_timeout=_float_env("SANDBOX_HEALTH_TIMEOUT_SECONDS", 10.0),
        sandbox_probe_timeout=_float_env("SANDBOX_PROBE_TIMEOUT_SECONDS", 30.0),
        sandbox_http_timeout=_float_env("SANDBOX_HTTP_TIMEOUT_SECONDS", 5.0),
        sandbox_memory_mb=_int_env("SANDBOX_MEMORY_MB", 512),
        sandbox_cpu_seconds=_int_env("SANDBOX_CPU_SECONDS", 20),
        sandbox_file_size_mb=_int_env("SANDBOX_FILE_SIZE_MB", 5),
    )

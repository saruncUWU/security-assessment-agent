from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Any

from .taint import extract_routes


def _python_files(root: Path) -> list[Path]:
    return [
        path
        for path in sorted(root.rglob("*.py"))
        if not any(part in {"__pycache__", ".venv", "venv"} for part in path.parts)
    ]


def inspect_target(target_root: Path | str) -> dict[str, Any]:
    """确定性地识别技术栈、文件规模和路由，不执行目标代码。"""

    root = Path(target_root)
    files = _python_files(root)
    import_names: set[str] = set()
    line_count = 0
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        line_count += len(text.splitlines())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    import_names.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                import_names.add(node.module.split(".")[0])

    stack: list[str] = ["Python 3.12" if sys.version_info[:2] == (3, 12) else "Python"]
    if "fastapi" in import_names:
        stack.append("FastAPI")
    if "uvicorn" in import_names:
        stack.append("Uvicorn")
    if "sqlite3" in import_names:
        stack.append("SQLite")
    if "flask" in import_names:
        stack.append("Flask")
    if "django" in import_names:
        stack.append("Django")

    routes = extract_routes(root)
    summary = (
        f"项目使用 {', '.join(stack)}，共有 {len(files)} 个 Python 源码文件、"
        f"{line_count} 行代码、{len(routes)} 个路由。"
    )
    return {
        "stack": stack,
        "imports": sorted(import_names),
        "files": [path.relative_to(root).as_posix() for path in files],
        "file_count": len(files),
        "line_count": line_count,
        "routes": routes,
        "summary": summary,
    }


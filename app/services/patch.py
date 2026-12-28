from __future__ import annotations

import difflib
from pathlib import Path
from typing import Any


class PatchError(RuntimeError):
    pass


def _replace_once(source: str, old: str, new: str, label: str) -> str:
    count = source.count(old)
    if count != 1:
        raise PatchError(f"修复模板匹配失败（{label}，匹配 {count} 次）")
    return source.replace(old, new, 1)


def _unified_diff(relative_file: str, before: str, after: str) -> str:
    diff = "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{relative_file}",
            tofile=f"b/{relative_file}",
            n=3,
        )
    )
    if not diff.strip():
        raise PatchError("修复模板没有产生 diff")
    return diff


def _sql_injection_patch(source: str) -> str:
    old = (
        "    query = f\"SELECT order_no, customer, amount, status FROM orders "
        "WHERE order_no = '{order_no}'\"\n"
        "    with closing(connect()) as connection:\n"
        "        rows = connection.execute(query).fetchall()\n"
    )
    new = (
        "    query = (\n"
        "        \"SELECT order_no, customer, amount, status FROM orders \"\n"
        "        \"WHERE order_no = ?\"\n"
        "    )\n"
        "    with closing(connect()) as connection:\n"
        "        rows = connection.execute(query, (order_no,)).fetchall()\n"
    )
    return _replace_once(source, old, new, "SQL 参数化")


def _upload_patch(source: str) -> str:
    patched = _replace_once(
        source,
        "import os\nimport sqlite3\n",
        "import os\nimport sqlite3\nimport uuid\n",
        "补充 uuid 导入",
    )
    patched = _replace_once(
        patched,
        'UPLOAD_DIR = Path(os.environ.get("SHOP_UPLOAD_DIR", str(BASE_DIR / "uploads")))\n',
        'UPLOAD_DIR = Path(os.environ.get("SHOP_UPLOAD_DIR", str(BASE_DIR / "uploads")))\n'
        'PLUGIN_DIR = BASE_DIR / "plugins"\n'
        'ALLOWED_UPLOAD_EXTENSIONS = {".txt", ".pdf", ".png", ".jpg", ".jpeg"}\n',
        "补充可信插件目录与上传扩展名白名单",
    )
    old_handler = (
        '@app.post("/api/admin/upload")\n'
        "async def upload_plugin(\n"
        "    file: UploadFile = File(...),\n"
        "    admin: dict = Depends(require_admin),\n"
        "):\n"
        "    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)\n"
        "    destination = UPLOAD_DIR / file.filename\n"
        "    destination.write_bytes(await file.read())\n"
        '    return {"stored_as": file.filename}\n'
    )
    new_handler = (
        '@app.post("/api/admin/upload")\n'
        "async def upload_plugin(\n"
        "    file: UploadFile = File(...),\n"
        "    admin: dict = Depends(require_admin),\n"
        "):\n"
        "    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)\n"
        '    original_suffix = Path(file.filename or "").suffix.lower()\n'
        "    if original_suffix not in ALLOWED_UPLOAD_EXTENSIONS:\n"
        '        raise HTTPException(status_code=400, detail="unsupported file type")\n'
        "    content = await file.read()\n"
        "    if len(content) > 2 * 1024 * 1024:\n"
        '        raise HTTPException(status_code=413, detail="file too large")\n'
        '    destination = UPLOAD_DIR / f"{uuid.uuid4().hex}{original_suffix}"\n'
        "    destination.write_bytes(content)\n"
        '    return {"stored_as": destination.name}\n'
    )
    patched = _replace_once(patched, old_handler, new_handler, "上传处理器加固")
    patched = _replace_once(
        patched,
        '    plugin_path = UPLOAD_DIR / f"{name}.py"\n',
        '    plugin_path = PLUGIN_DIR / f"{name}.py"\n',
        "插件加载目录隔离",
    )
    return patched


_PATCHERS = {
    "sql_injection": _sql_injection_patch,
    "unrestricted_file_upload": _upload_patch,
}


def build_patches(target_root: Path | str, vulnerabilities: list[dict[str, Any]]) -> None:
    """为支持的漏洞生成确定性的修复建议 diff，不修改原靶场。"""

    root = Path(target_root)
    original_cache: dict[str, str] = {}
    for vulnerability in vulnerabilities:
        patcher = _PATCHERS.get(str(vulnerability.get("category") or ""))
        if patcher is None:
            vulnerability["patch"] = None
            continue
        relative_file = str(vulnerability.get("file") or "")
        source_path = root / relative_file
        if relative_file not in original_cache:
            try:
                original_cache[relative_file] = source_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise PatchError(f"无法读取待修复文件：{relative_file}") from exc
        original = original_cache[relative_file]
        patched = patcher(original)
        vulnerability["patch"] = {
            "summary": str(vulnerability.get("fix_summary") or "按安全基线修复该漏洞。"),
            "unified_diff": _unified_diff(relative_file, original, patched),
        }


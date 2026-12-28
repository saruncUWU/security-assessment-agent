from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .cvss import calculate_cvss


TaintStep = tuple[str, int, str]

_ROUTE_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
_SQL_SINK_METHODS = {"execute", "executemany", "executescript"}
_FILE_WRITE_METHODS = {"write", "write_bytes", "write_text"}
_DEPENDENCY_CALLS = {"Depends", "Security"}

_CATEGORY_META: dict[str, dict[str, str]] = {
    "sql_injection": {
        "title": "订单查询接口存在 SQL 注入",
        "cwe": "CWE-89",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "description": "订单查询接口把外部传入的订单号直接拼入 SQL 语句，未经参数化处理。攻击者可借此改变查询语义、读取数据库内容。",
        "recommendation": "使用参数化查询（占位符 + 参数绑定），不要拼接外部输入；同时限制查询返回字段并补充输入校验。",
        "fix_summary": "将动态拼接的订单查询改为参数化查询。",
    },
    "unrestricted_file_upload": {
        "title": "管理端任意文件上传",
        "cwe": "CWE-434",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        "description": "管理端上传接口直接使用客户端提供的文件名和内容写入上传目录，没有限制扩展名或重命名；上传目录中的 Python 文件还能被插件入口导入执行。",
        "recommendation": "只允许安全的文件类型，由服务端生成随机文件名并限制大小；将上传目录移出可执行插件目录，禁止插件加载器导入用户上传内容。",
        "fix_summary": "限制可上传类型、使用服务端随机文件名，并切断上传目录到插件执行入口的路径。",
    },
}


@dataclass(frozen=True)
class RouteInfo:
    method: str
    path: str
    function: str
    file: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "path": self.path,
            "function": self.function,
            "file": self.file,
            "line": self.line,
        }


def _rel(path: Path, target_root: Path) -> str:
    return path.resolve().relative_to(target_root.resolve()).as_posix()


def _route_from_function(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, str] | None:
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        func = decorator.func
        if not isinstance(func, ast.Attribute) or func.attr.lower() not in _ROUTE_METHODS:
            continue
        if not isinstance(func.value, ast.Name) or func.value.id not in {"app", "router"}:
            continue
        path_node: ast.AST | None = decorator.args[0] if decorator.args else None
        if path_node is None:
            for keyword in decorator.keywords:
                if keyword.arg == "path":
                    path_node = keyword.value
                    break
        if isinstance(path_node, ast.Constant) and isinstance(path_node.value, str):
            return func.attr.upper(), path_node.value
    return None


def extract_routes(target_root: Path | str) -> list[dict[str, Any]]:
    root = Path(target_root)
    routes: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in {"__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        functions = [
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        for node in sorted(functions, key=lambda item: item.lineno):
            route = _route_from_function(node)
            if route is None:
                continue
            method, route_path = route
            routes.append(
                RouteInfo(
                    method=method,
                    path=route_path,
                    function=node.name,
                    file=_rel(path, root),
                    line=node.lineno,
                ).to_dict()
            )
    return routes


def _call_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            return func.attr
    return ""


def _annotation_name(node: ast.AST | None) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript):
        return _annotation_name(node.value)
    return ""


def _param_defaults(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> dict[str, ast.AST | None]:
    positional = list(function.args.posonlyargs) + list(function.args.args)
    defaults = list(function.args.defaults)
    mapping: dict[str, ast.AST | None] = {arg.arg: None for arg in positional}
    for arg, default in zip(positional[-len(defaults) :], defaults):
        mapping[arg.arg] = default
    for arg, default in zip(function.args.kwonlyargs, function.args.kw_defaults):
        mapping[arg.arg] = default
    return mapping


def _merge_steps(*groups: Iterable[TaintStep]) -> list[TaintStep]:
    seen: set[TaintStep] = set()
    merged: list[TaintStep] = []
    for group in groups:
        for step in group:
            if step not in seen:
                seen.add(step)
                merged.append(step)
    return merged


def _with_step(
    steps: list[TaintStep],
    kind: str,
    line: int,
    description: str,
    *,
    avoid_same_line: bool = False,
) -> list[TaintStep]:
    if avoid_same_line and any(
        existing_line == line and existing_kind == kind
        for existing_kind, existing_line, _ in steps
    ):
        return steps
    return _merge_steps(steps, [(kind, line, description)])


def _is_sql_text(node: ast.JoinedStr) -> bool:
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            if any(word in value.value.upper() for word in ("SELECT", "INSERT", "UPDATE", "DELETE")):
                return True
    return False


def _expr_taint(node: ast.AST | None, env: dict[str, list[TaintStep]]) -> list[TaintStep]:
    if node is None:
        return []
    if isinstance(node, ast.Name):
        return list(env.get(node.id, []))
    if isinstance(node, ast.Attribute):
        base = _expr_taint(node.value, env)
        if base:
            return _with_step(
                base,
                "propagation",
                getattr(node, "lineno", 0),
                f"读取 {ast.unparse(node)}",
            )
        return []
    if isinstance(node, ast.Subscript):
        return _merge_steps(_expr_taint(node.value, env), _expr_taint(node.slice, env))
    if isinstance(node, ast.JoinedStr):
        steps = _merge_steps(
            *(
                _expr_taint(value, env)
                for value in node.values
                if isinstance(value, ast.FormattedValue)
            )
        )
        if steps:
            description = "使用 f-string 拼接 SQL 语句" if _is_sql_text(node) else "使用 f-string 拼接字符串"
            return _with_step(steps, "propagation", node.lineno, description)
        return []
    if isinstance(node, ast.FormattedValue):
        return _expr_taint(node.value, env)
    if isinstance(node, ast.BinOp):
        steps = _merge_steps(_expr_taint(node.left, env), _expr_taint(node.right, env))
        if steps:
            description = "拼接文件路径或字符串"
            return _with_step(steps, "propagation", node.lineno, description)
        return []
    if isinstance(node, ast.Call):
        parts: list[list[TaintStep]] = []
        if isinstance(node.func, ast.Attribute):
            parts.append(_expr_taint(node.func.value, env))
        for arg in node.args:
            parts.append(_expr_taint(arg, env))
        for keyword in node.keywords:
            parts.append(_expr_taint(keyword.value, env))
        steps = _merge_steps(*parts)
        if steps:
            name = ast.unparse(node.func)
            return _with_step(
                steps, "propagation", node.lineno, f"调用 {name} 传播数据"
            )
        return []
    if isinstance(node, ast.Await):
        return _expr_taint(node.value, env)
    if isinstance(node, ast.IfExp):
        return _merge_steps(_expr_taint(node.body, env), _expr_taint(node.orelse, env))
    if isinstance(node, ast.NamedExpr):
        return _expr_taint(node.value, env)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return _merge_steps(*(_expr_taint(element, env) for element in node.elts))
    if isinstance(node, ast.Dict):
        return _merge_steps(
            *(
                _merge_steps(_expr_taint(key, env), _expr_taint(value, env))
                for key, value in zip(node.keys, node.values)
            )
        )
    if isinstance(node, ast.Starred):
        return _expr_taint(node.value, env)
    if isinstance(node, (ast.BoolOp, ast.Compare, ast.UnaryOp)):
        return _merge_steps(
            *(_expr_taint(child, env) for child in ast.iter_child_nodes(node))
        )
    if isinstance(node, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    return _merge_steps(
        *(_expr_taint(child, env) for child in ast.iter_child_nodes(node))
    )


def _assign_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for element in target.elts:
            names.extend(_assign_names(element))
        return names
    return []


def _walk_statements(
    statements: list[ast.stmt], env: dict[str, list[TaintStep]]
) -> None:
    for statement in statements:
        if isinstance(statement, ast.Assign):
            value_taint = _expr_taint(statement.value, env)
            if value_taint:
                for target in statement.targets:
                    for name in _assign_names(target):
                        steps = _with_step(
                            value_taint,
                            "propagation",
                            statement.lineno,
                            f"赋值给变量 {name}",
                            avoid_same_line=True,
                        )
                        env[name] = steps
        elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
            value_taint = _expr_taint(statement.value, env)
            if value_taint:
                for name in _assign_names(statement.target):
                    steps = _with_step(
                        value_taint,
                        "propagation",
                        statement.lineno,
                        f"赋值给变量 {name}",
                        avoid_same_line=True,
                    )
                    env[name] = steps
        elif isinstance(statement, ast.AugAssign):
            value_taint = _merge_steps(
                _expr_taint(statement.target, env), _expr_taint(statement.value, env)
            )
            if value_taint:
                for name in _assign_names(statement.target):
                    env[name] = _with_step(
                        value_taint,
                        "propagation",
                        statement.lineno,
                        f"更新变量 {name}",
                        avoid_same_line=True,
                    )
        elif isinstance(statement, (ast.With, ast.AsyncWith)):
            _walk_statements(statement.body, env)
        elif isinstance(statement, ast.If):
            body_env = dict(env)
            other_env = dict(env)
            _walk_statements(statement.body, body_env)
            _walk_statements(statement.orelse, other_env)
            for key in set(body_env) | set(other_env):
                env[key] = _merge_steps(body_env.get(key, []), other_env.get(key, []))
        elif isinstance(statement, (ast.For, ast.AsyncFor)):
            _walk_statements(statement.body, env)
            _walk_statements(statement.orelse, env)
        elif isinstance(statement, ast.While):
            _walk_statements(statement.body, env)
            _walk_statements(statement.orelse, env)
        elif isinstance(statement, ast.Try):
            _walk_statements(statement.body, env)
            for handler in statement.handlers:
                _walk_statements(handler.body, env)
            _walk_statements(statement.orelse, env)
            _walk_statements(statement.finalbody, env)


def _collect_calls(function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.Call]:
    calls: list[ast.Call] = []

    class Collector(ast.NodeVisitor):
        def visit_Call(self, node: ast.Call) -> None:
            calls.append(node)
            self.generic_visit(node)

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            return

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            return

        def visit_Lambda(self, node: ast.Lambda) -> None:
            return

    collector = Collector()
    for statement in function.body:
        collector.visit(statement)
    return sorted(calls, key=lambda node: (node.lineno, node.col_offset))


def _step_code(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()
    return ""


def _format_flow(steps: list[TaintStep], lines: list[str], file_name: str) -> list[dict[str, Any]]:
    order = {"source": 0, "propagation": 1, "sink": 2}
    unique = sorted(
        set(steps),
        key=lambda item: (item[1], order.get(item[0], 9), item[2]),
    )
    return [
        {
            "kind": kind,
            "line": line,
            "code": _step_code(lines, line),
            "description": description,
            "file": file_name,
        }
        for kind, line, description in unique
    ]


def _find_arg_taint(
    call: ast.Call, env: dict[str, list[TaintStep]]
) -> list[TaintStep]:
    groups: list[list[TaintStep]] = []
    for arg in call.args:
        groups.append(_expr_taint(arg, env))
    for keyword in call.keywords:
        groups.append(_expr_taint(keyword.value, env))
    return _merge_steps(*groups)


def _file_write_taint(
    call: ast.Call, env: dict[str, list[TaintStep]]
) -> list[TaintStep]:
    assert isinstance(call.func, ast.Attribute)
    receiver_taint = _expr_taint(call.func.value, env)
    body_taint = _find_arg_taint(call, env)
    return _merge_steps(receiver_taint, body_taint)


def _route_sources(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    lines: list[str],
    file_name: str,
) -> tuple[dict[str, list[TaintStep]], list[str]]:
    defaults = _param_defaults(function)
    env: dict[str, list[TaintStep]] = {}
    source_labels: list[str] = []
    for arg in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]:
        if arg.arg in {"self", "cls"}:
            continue
        default = defaults.get(arg.arg)
        if _call_name(default) in _DEPENDENCY_CALLS:
            continue
        annotation = _annotation_name(arg.annotation)
        is_file = annotation == "UploadFile" or _call_name(default) == "File"
        kind_label = "上传文件" if is_file else "外部输入参数"
        line = getattr(arg, "lineno", function.lineno)
        description = f"FastAPI {kind_label} {arg.arg}"
        code = _step_code(lines, line)
        source_labels.append(description)
        env[arg.arg] = [("source", line, description)]
    return env, source_labels


def _analyse_route_function(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    route: tuple[str, str],
    file_name: str,
    lines: list[str],
) -> list[dict[str, Any]]:
    env, source_labels = _route_sources(function, lines, file_name)
    _walk_statements(function.body, env)
    calls = _collect_calls(function)

    sql_finding: dict[str, Any] | None = None
    upload_finding: dict[str, Any] | None = None
    method, path = route

    for call in calls:
        if not isinstance(call.func, ast.Attribute):
            continue
        attr = call.func.attr
        if attr in _SQL_SINK_METHODS and sql_finding is None:
            arg_steps = _find_arg_taint(call, env)
            if not arg_steps:
                continue
            sink_step: TaintStep = (
                "sink",
                call.lineno,
                f"执行 {attr} 执行拼接 SQL",
            )
            steps = _merge_steps(arg_steps, [sink_step])
            sql_finding = _make_finding(
                "sql_injection",
                method,
                path,
                function.name,
                file_name,
                call.lineno,
                steps,
                lines,
                source_labels,
                sink=f"{ast.unparse(call.func)}",
            )
        elif attr in _FILE_WRITE_METHODS and upload_finding is None:
            sink_steps = _file_write_taint(call, env)
            if not sink_steps:
                continue
            sink_step = (
                "sink",
                call.lineno,
                f"按客户端输入调用 {attr} 写入文件",
            )
            steps = _merge_steps(sink_steps, [sink_step])
            upload_finding = _make_finding(
                "unrestricted_file_upload",
                method,
                path,
                function.name,
                file_name,
                call.lineno,
                steps,
                lines,
                source_labels,
                sink="上传文件写入",
            )
    return [finding for finding in (sql_finding, upload_finding) if finding is not None]


def _make_finding(
    category: str,
    method: str,
    path: str,
    function_name: str,
    file_name: str,
    sink_line: int,
    steps: list[TaintStep],
    lines: list[str],
    source_labels: list[str],
    *,
    sink: str,
) -> dict[str, Any]:
    meta = _CATEGORY_META[category]
    cvss = calculate_cvss(meta["vector"])
    flow = _format_flow(steps, lines, file_name)
    return {
        "category": category,
        "title": meta["title"],
        "cwe": meta["cwe"],
        "severity": cvss.severity,
        "cvss_vector": cvss.vector,
        "cvss_score": cvss.score,
        "status": "Unverified",
        "file": file_name,
        "line": sink_line,
        "line_start": min((step[1] for step in steps), default=sink_line),
        "line_end": max((step[1] for step in steps), default=sink_line),
        "route": f"{method} {path}",
        "function": function_name,
        "source": "；".join(dict.fromkeys(source_labels)),
        "sink": sink,
        "taint_flow": flow,
        "description": meta["description"],
        "recommendation": meta["recommendation"],
        "fix_summary": meta["fix_summary"],
        "evidence": [],
        "patch": None,
    }


def analyze_target(target_root: Path | str) -> list[dict[str, Any]]:
    """静态扫描内置 Python 靶场，只读 AST，不导入目标模块。"""

    root = Path(target_root)
    findings: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*.py")):
        if any(part in {"__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        lines = source.splitlines()
        file_name = _rel(path, root)
        functions = [
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        for node in sorted(functions, key=lambda item: item.lineno):
            route = _route_from_function(node)
            if route is None:
                continue
            findings.extend(
                _analyse_route_function(node, route, file_name, lines)
            )
    category_order = {"sql_injection": 0, "unrestricted_file_upload": 1}
    findings.sort(
        key=lambda item: (
            category_order.get(item["category"], 99),
            item["file"],
            item["line"],
        )
    )
    return findings

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from .cvss import severity_for_score, severity_label


_STATUS_LABEL = {"Verified": "已验证", "Unverified": "未验证"}
_RUN_STATUS_LABEL = {
    "created": "已创建",
    "running": "评估中",
    "completed": "已完成",
    "failed": "已失败",
}


def build_summary(vulnerabilities: list[dict[str, Any]]) -> dict[str, Any]:
    verified = [item for item in vulnerabilities if item.get("status") == "Verified"]
    unverified = [item for item in vulnerabilities if item.get("status") != "Verified"]
    highest = max((float(item.get("cvss_score") or 0.0) for item in verified), default=0.0)
    overall = severity_for_score(highest) if verified else "none"
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "none": 0}
    for item in verified:
        key = str(item.get("severity") or "none")
        counts[key] = counts.get(key, 0) + 1
    return {
        "total_count": len(vulnerabilities),
        "verified_count": len(verified),
        "unverified_count": len(unverified),
        "highest_verified_score": highest,
        "overall_risk": overall,
        "overall_risk_label": (
            severity_label(overall) if overall != "none" else "未验证到可利用漏洞"
        ),
        "verified_by_severity": counts,
    }


def _value(value: Any, fallback: str = "未提供") -> str:
    if value is None or (isinstance(value, str) and not value.strip()):
        return fallback
    return str(value).strip()


def _json_block(value: Any) -> str:
    text = json.dumps(value, ensure_ascii=False, indent=2)
    if len(text) > 4000:
        text = text[:4000] + "\n...（已截断）"
    return text


def _evidence_lines(evidence: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for index, item in enumerate(evidence, start=1):
        lines.append(f"#### 证据 {index}：{_value(item.get('label'), '验证步骤')}")
        request = item.get("request") or {}
        response = item.get("response")
        note = item.get("note")
        error = item.get("error")
        if request:
            lines.extend(
                [
                    "",
                    "```http",
                    f"{_value(request.get('method'), 'GET')} {_value(request.get('path'), '/')}",
                ]
            )
            query = request.get("query") or {}
            if query:
                lines.append("query: " + json.dumps(query, ensure_ascii=False))
            headers = request.get("headers") or {}
            if headers:
                lines.append("headers: " + json.dumps(headers, ensure_ascii=False))
            body = request.get("body")
            if body:
                lines.append("body: " + _json_block(body).replace("\n", " "))
            lines.extend(["```", ""])
        if response is not None:
            lines.extend(
                [
                    f"- 响应状态：HTTP {response.get('status')}",
                    "",
                    "```json",
                    _json_block(response.get("body")),
                    "```",
                    "",
                ]
            )
        if note:
            lines.extend([f"- 说明：{note}", ""])
        if error:
            lines.extend([f"- 错误：{error}", ""])
    return lines


def build_report(run: dict[str, Any]) -> str:
    recon = run.get("recon") or {}
    audit = run.get("audit") or {}
    vulnerabilities = run.get("vulnerabilities") or []
    chain = run.get("chain") or {}
    summary = run.get("summary") or build_summary(vulnerabilities)
    target = run.get("target_name") or run.get("target_id") or "内置靶场"
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines: list[str] = [
        "# 自动化安全评估报告",
        "",
        f"**评估对象：** {target}（`{_value(run.get('target_id'))}`）  ",
        f"**评估编号：** `{_value(run.get('id'))}`  ",
        f"**报告生成时间（UTC）：** {generated_at}",
        "",
        "> 本报告只针对本次内置靶场的本地无害验证结果，不扫描外部系统。验证结论仅适用于当前沙箱和本次合成数据。",
        "",
        "## 一、项目概况与执行信息",
        "",
        f"- 技术栈：{', '.join(recon.get('stack') or []) or '未识别'}",
        f"- 源码文件数：{_value(recon.get('file_count'), '未知')}",
        f"- 源码行数：{_value(recon.get('line_count'), '未知')}",
        f"- 发现路由数：{len(recon.get('routes') or [])}",
        f"- 静态审计方式：{_value(audit.get('note'), '规则扫描')}",
        f"- 评估开始时间（UTC）：{_value(run.get('created_at'))}",
        f"- 评估状态：{_RUN_STATUS_LABEL.get(str(run.get('status')), _value(run.get('status')))}",
        "",
    ]
    if recon.get("summary"):
        lines.extend(["### 侦察摘要", "", str(recon["summary"]).strip(), ""])
    routes = recon.get("routes") or []
    if routes:
        lines.extend(["### 识别到的路由", ""])
        for route in routes:
            lines.append(
                f"- `{_value(route.get('method'))} {_value(route.get('path'))}`"
                f" → `{_value(route.get('function'))}`（{_value(route.get('file'))}:{route.get('line')}）"
            )
        lines.append("")

    lines.extend(
        [
            "## 二、安全评级与风险概览",
            "",
            f"**综合安全评级：{summary.get('overall_risk_label')}**",
            "",
            f"- 漏洞总数：{summary.get('total_count', len(vulnerabilities))}",
            f"- 动态验证通过（Verified）：{summary.get('verified_count', 0)}",
            f"- 未通过动态验证（Unverified）：{summary.get('unverified_count', 0)}",
            f"- 已验证漏洞最高 CVSS 基础分：{summary.get('highest_verified_score', 0.0):.1f}",
            "",
            "| 编号 | 漏洞 | 等级 | CVSS | 验证状态 | 位置 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for finding in vulnerabilities:
        lines.append(
            f"| {_value(finding.get('id'))} | {_value(finding.get('title'))} | "
            f"{severity_label(str(finding.get('severity') or 'none'))} | "
            f"{float(finding.get('cvss_score') or 0):.1f} | "
            f"{_STATUS_LABEL.get(finding.get('status'), _value(finding.get('status')))} | "
            f"{_value(finding.get('file'))}:{finding.get('line')} |"
        )
    lines.append("")

    lines.extend(["## 三、漏洞详情", ""])
    if not vulnerabilities:
        lines.extend(["本次评估没有生成漏洞条目。", ""])
    for finding in vulnerabilities:
        lines.extend(
            [
                f"### {_value(finding.get('id'))} [{severity_label(str(finding.get('severity') or 'none'))}] "
                f"{_value(finding.get('title'))}",
                "",
                f"- 验证状态：{_STATUS_LABEL.get(finding.get('status'), _value(finding.get('status')))}",
                f"- CWE：{_value(finding.get('cwe'))}",
                f"- CVSS：{float(finding.get('cvss_score') or 0):.1f}（`{_value(finding.get('cvss_vector'))}`）",
                f"- 路由：`{_value(finding.get('route'))}`，函数 `{_value(finding.get('function'))}`",
                f"- 位置：`{_value(finding.get('file'))}:{finding.get('line')}`",
                f"- 审计判断：{'qwen-flash 复核' if finding.get('analysis_mode') == 'llm' else '规则静态分析'}",
                "",
                f"**风险说明：** {_value(finding.get('description'))}",
                "",
                f"**修复建议：** {_value(finding.get('recommendation'))}",
                "",
                "**Source → Sink 污点轨迹：**",
                "",
            ]
        )
        for step in finding.get("taint_flow") or []:
            kind = {"source": "Source", "propagation": "Propagation", "sink": "Sink"}.get(
                step.get("kind"), _value(step.get("kind"))
            )
            lines.extend(
                [
                    f"- **{kind}** `{_value(step.get('file'))}:{step.get('line')}` — {_value(step.get('description'))}",
                    "",
                    "```python",
                    _value(step.get("code"), "# 源码行不可用"),
                    "```",
                    "",
                ]
            )
        evidence = finding.get("evidence") or []
        if evidence:
            lines.extend(["**动态验证证据：**", ""])
            lines.extend(_evidence_lines(evidence))
        else:
            lines.extend(["**动态验证证据：** 尚未通过动态探针验证。", ""])
        patch = finding.get("patch")
        if patch and patch.get("unified_diff"):
            lines.extend(
                [
                    f"**修复 Patch：** {_value(patch.get('summary'), '修复建议')}",
                    "",
                    "```diff",
                    str(patch["unified_diff"]).rstrip(),
                    "```",
                    "",
                ]
            )
        else:
            lines.extend(["**修复 Patch：** 当前没有可生成的补丁。", ""])

    lines.extend(["## 四、多步攻击路径推演", ""])
    if chain.get("nodes"):
        if chain.get("narrative"):
            lines.extend([str(chain["narrative"]).strip(), ""])
        else:
            lines.extend([_value(chain.get("summary"), "已组装验证到的攻击链。"), ""])
        lines.extend(
            [
                "| 来源 | 关系 | 目标 |",
                "| --- | --- | --- |",
            ]
        )
        node_labels = {node["id"]: node["label"] for node in chain["nodes"]}
        for edge in chain.get("edges") or []:
            lines.append(
                f"| {node_labels.get(edge.get('source'), _value(edge.get('source')))} | "
                f"{_value(edge.get('label'))} | {node_labels.get(edge.get('target'), _value(edge.get('target')))} |"
            )
        lines.append("")
    else:
        lines.extend(["尚无通过动态验证的漏洞，无法组成攻击链。", ""])

    lines.extend(["## 五、整改建议", ""])
    verified = [item for item in vulnerabilities if item.get("status") == "Verified"]
    unverified = [item for item in vulnerabilities if item.get("status") != "Verified"]
    if verified:
        for index, finding in enumerate(
            sorted(verified, key=lambda item: float(item.get("cvss_score") or 0), reverse=True),
            start=1,
        ):
            lines.append(
                f"{index}. **[{severity_label(str(finding.get('severity') or 'none'))}] "
                f"{_value(finding.get('title'))}**：{_value(finding.get('fix_summary') or finding.get('recommendation'))}"
            )
        lines.append("")
    else:
        lines.extend(["目前没有已验证漏洞；请先复核未验证项。", ""])
    if unverified:
        lines.append("未通过动态验证的候选问题：")
        for finding in unverified:
            lines.append(f"- {_value(finding.get('id'))} {_value(finding.get('title'))}")
        lines.append("")

    lines.extend(
        [
            "## 六、评估方法与限制",
            "",
            "- 评估流程由本地 LangGraph 编排：环境侦察、源码审计、动态验证、攻击链推演、报告生成。",
            "- 静态审计使用 Python AST 污点分析识别内置靶场中的 Source→Sink 链路；qwen-flash 只用于复核说明，失败时保留规则结果。",
            "- 动态验证只使用固定、无害、带随机标记的探针，目标是本轮启动在回环地址的沙箱靶场；没有对任何外部地址发请求，也没有生成具备真实命令接口的 WebShell。",
            "- 修复 Patch 由审查过的模板针对原始靶场源码生成，不会自动修改内置靶场；应用补丁前仍需研发和测试人员复核。",
            "- CVSS 分数是基础分，不包含时间与环境指标；未验证项不参与攻击链。",
            "- 沙箱采用子进程隔离、资源和时间限制，不等同于面向任意不可信代码的容器级或网络命名空间级沙箱；本项目只接受内置靶场和固定探针。",
            "",
        ]
    )
    return "\n".join(lines)

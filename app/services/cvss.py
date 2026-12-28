from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_CEILING


class CvssError(ValueError):
    pass


@dataclass(frozen=True)
class CvssResult:
    vector: str
    score: float
    severity: str
    unchanged_scope: bool


_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(value: float) -> float:
    try:
        return float(
            Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_CEILING)
        )
    except InvalidOperation as exc:  # pragma: no cover
        raise CvssError("CVSS 分数无法舍入") from exc


def severity_for_score(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def severity_label(severity: str) -> str:
    return {
        "critical": "严重",
        "high": "高危",
        "medium": "中危",
        "low": "低危",
        "none": "无",
    }.get(severity, severity)


def parse_vector(vector: str) -> dict[str, str]:
    parts = [part for part in vector.strip().split("/") if part]
    if parts and parts[0] == "CVSS:3.1":
        parts = parts[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise CvssError(f"非法 CVSS 向量片段：{part}")
        key, value = part.split(":", 1)
        metrics[key] = value
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if set(metrics) != required:
        raise CvssError("CVSS 向量缺少基础指标或包含未知指标")
    return metrics


def calculate_cvss(vector: str) -> CvssResult:
    metrics = parse_vector(vector)
    if metrics["AV"] not in _AV:
        raise CvssError("非法 AV 指标")
    if metrics["AC"] not in _AC:
        raise CvssError("非法 AC 指标")
    if metrics["UI"] not in _UI:
        raise CvssError("非法 UI 指标")
    if metrics["S"] not in {"U", "C"}:
        raise CvssError("非法 S 指标")
    if any(metrics[key] not in _CIA for key in ("C", "I", "A")):
        raise CvssError("非法 C/I/A 指标")

    unchanged = metrics["S"] == "U"
    pr_table = _PR_UNCHANGED if unchanged else _PR_CHANGED
    if metrics["PR"] not in pr_table:
        raise CvssError("非法 PR 指标")

    confidentiality = _CIA[metrics["C"]]
    integrity = _CIA[metrics["I"]]
    availability = _CIA[metrics["A"]]
    iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability)

    if unchanged:
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    exploitability = (
        8.22
        * _AV[metrics["AV"]]
        * _AC[metrics["AC"]]
        * pr_table[metrics["PR"]]
        * _UI[metrics["UI"]]
    )

    if impact <= 0:
        score = 0.0
    elif unchanged:
        score = _roundup(min(impact + exploitability, 10.0))
    else:
        score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    normalized = vector if vector.startswith("CVSS:3.1/") else f"CVSS:3.1/{vector}"
    return CvssResult(
        vector=normalized,
        score=score,
        severity=severity_for_score(score),
        unchanged_scope=unchanged,
    )


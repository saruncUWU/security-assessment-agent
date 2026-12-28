from __future__ import annotations

from collections import deque
from typing import Any


_CAPABILITIES = {
    "admin_token": {
        "label": "获取管理员会话令牌",
        "kind": "capability",
    },
    "code_execution": {
        "label": "上传探针执行（代码执行）",
        "kind": "capability",
    },
}

_VULN_CAPABILITIES = {
    "sql_injection": {
        "requires": [],
        "gains": ["admin_token"],
    },
    "unrestricted_file_upload": {
        "requires": ["admin_token"],
        "gains": ["code_execution"],
    },
}


def _cap_node_id(capability: str) -> str:
    return f"cap:{capability}"


def _topological_layers(
    node_ids: list[str], edges: list[dict[str, str]]
) -> tuple[list[str], dict[str, int]]:
    adjacency: dict[str, list[str]] = {node_id: [] for node_id in node_ids}
    indegree = {node_id: 0 for node_id in node_ids}
    for edge in edges:
        source = edge["source"]
        target = edge["target"]
        if source not in adjacency or target not in adjacency:
            continue
        adjacency[source].append(target)
        indegree[target] += 1

    queue = deque(sorted(node_id for node_id, degree in indegree.items() if degree == 0))
    order: list[str] = []
    while queue:
        node_id = queue.popleft()
        order.append(node_id)
        for target in sorted(adjacency[node_id]):
            indegree[target] -= 1
            if indegree[target] == 0:
                queue.append(target)
    if len(order) != len(node_ids):
        raise ValueError("攻击链能力图存在环，无法拓扑排序")

    layers = {node_id: 0 for node_id in node_ids}
    incoming: dict[str, list[str]] = {node_id: [] for node_id in node_ids}
    for edge in edges:
        if edge["target"] in incoming:
            incoming[edge["target"]].append(edge["source"])
    for node_id in order:
        ancestors = [layers[source] for source in incoming[node_id] if source in layers]
        layers[node_id] = max(ancestors) + 1 if ancestors else 0
    return order, layers


def build_chain(vulnerabilities: list[dict[str, Any]]) -> dict[str, Any]:
    """只使用 Verified 漏洞，把前提能力、漏洞和结果组装成能力 DAG。"""

    verified = sorted(
        (item for item in vulnerabilities if item.get("status") == "Verified"),
        key=lambda item: (
            len(_VULN_CAPABILITIES.get(str(item.get("category")), {}).get("requires", [])),
            item.get("file", ""),
            item.get("line", 0),
        ),
    )
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []
    available: set[str] = set()
    included_ids: list[str] = []

    for vulnerability in verified:
        category = str(vulnerability.get("category") or "")
        capability_meta = _VULN_CAPABILITIES.get(category)
        if capability_meta is None:
            continue
        required = list(capability_meta["requires"])
        if any(requirement not in available for requirement in required):
            continue
        vuln_node_id = str(vulnerability.get("id") or category)
        nodes[vuln_node_id] = {
            "id": vuln_node_id,
            "label": str(vulnerability.get("title") or category),
            "kind": "vuln",
            "vuln_id": str(vulnerability.get("id") or ""),
        }
        included_ids.append(vuln_node_id)
        for requirement in required:
            requirement_node = _cap_node_id(requirement)
            if requirement_node in nodes:
                edges.append(
                    {
                        "source": requirement_node,
                        "target": vuln_node_id,
                        "label": "作为前提",
                    }
                )
        for gained in capability_meta["gains"]:
            cap_id = _cap_node_id(gained)
            if cap_id not in nodes:
                meta = _CAPABILITIES.get(gained, {"label": gained, "kind": "capability"})
                nodes[cap_id] = {
                    "id": cap_id,
                    "label": meta["label"],
                    "kind": meta["kind"],
                    "vuln_id": None,
                }
            edges.append(
                {
                    "source": vuln_node_id,
                    "target": cap_id,
                    "label": "获得能力",
                }
            )
            available.add(gained)

    if "code_execution" in available:
        impact_id = "impact:code_execution"
        nodes[impact_id] = {
            "id": impact_id,
            "label": "服务器代码执行 / 失陷",
            "kind": "impact",
            "vuln_id": None,
        }
        edges.append(
            {
                "source": _cap_node_id("code_execution"),
                "target": impact_id,
                "label": "导致",
            }
        )

    if not nodes:
        return {
            "nodes": [],
            "edges": [],
            "order": [],
            "verified_vuln_ids": [],
            "summary": "尚无通过动态验证的漏洞，无法组成攻击链。",
            "narrative": "",
        }

    node_ids = list(nodes)
    order, layers = _topological_layers(node_ids, edges)
    ordered_nodes = []
    for node_id in order:
        node = dict(nodes[node_id])
        node["layer"] = layers[node_id]
        ordered_nodes.append(node)
    summary = " → ".join(node["label"] for node in ordered_nodes)
    return {
        "nodes": ordered_nodes,
        "edges": edges,
        "order": order,
        "verified_vuln_ids": included_ids,
        "summary": f"验证到的攻击链：{summary}。",
        "narrative": "",
    }


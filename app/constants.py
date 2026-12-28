from __future__ import annotations


STAGES = [
    {"key": "recon", "label": "环境侦察"},
    {"key": "code_audit", "label": "源码审计"},
    {"key": "poc_verify", "label": "动态验证"},
    {"key": "exploit_chain", "label": "攻击链推演"},
    {"key": "report_gen", "label": "报告生成"},
]

TARGETS = [
    {
        "id": "shop_backend",
        "name": "自造电商后台",
        "description": "FastAPI + SQLite 自造靶场，包含订单查询和后台插件上传能力。",
        "stack": ["Python 3.12", "FastAPI", "SQLite"],
        "safety_note": "故意包含漏洞，只在本机沙箱中运行，严禁部署到公网。",
    }
]

TARGETS_BY_ID = {target["id"]: target for target in TARGETS}


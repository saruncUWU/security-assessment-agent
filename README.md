# 自动化安全评估系统（Security Assessment Agent）

一个面向安全评估演示的本地 Web 应用：选择内置靶场后，LangGraph 按五个阶段执行任务——环境侦察、源码审计、动态验证、攻击链推演和报告生成。静态分析用 Python AST 追踪 Source→Sink 数据流，动态验证只在本次评估的隔离靶场副本中用固定、无害探针复现，结果带有 HTTP 证据、CVSS 基础分、污点轨迹、修复 Patch 和攻击链。

后端是 FastAPI，前端是一个不依赖 Node 或 CDN 的原生 HTML/CSS/JS 单页，Python 版本为 3.12，服务默认监听 `8020`。模型使用 OpenAI 兼容的 `qwen-flash`，只负责复核静态审计候选并补充说明和建议。

> **仅用于本地学习和演示。** 仓库中的内置靶场故意包含漏洞，严禁部署到公网、接入真实业务数据或用于未授权测试。本系统不对任何外部目标发起请求，也没有真实命令执行接口的 WebShell。

仓库：<https://github.com/saruncUWU/security-assessment-agent>

## 界面预览

评估完成后的工作台：五阶段全部完成，展示最高验证分、已验证漏洞数、攻击链节点数和报告入口。

![工作台总览](docs/screenshots/workbench-overview.jpg)

漏洞详情：Source→Sink 污点轨迹、脱敏后的 HTTP 证据，以及可展开的修复 Patch。

![漏洞详情与验证证据](docs/screenshots/findings-evidence.jpg)

攻击链与报告入口：能力图只采用动态验证通过的漏洞。

![攻击链与报告下载](docs/screenshots/attack-chain.jpg)

## 功能特性

- **五阶段流水线**：`recon → code_audit → poc_verify → exploit_chain → report_gen`，阶段、任务状态、日志和产物都写入任务 JSON，页面每秒轮询并实时展示。
- **AST 污点审计**：识别 FastAPI 路由外部输入到 SQL 执行、文件写入的 Source→Sink 数据流，保留文件名、函数、路由和行号；不会导入或执行靶场模块。
- **模型辅助研判**：`qwen-flash` 复核规则候选，只允许补充说明和修复建议，不能新增类别、改动行号、CVSS 或验证状态。
- **固定无害探针**：SQL 注入探针读取 SQLite 版本、通过 UNION 取出本次沙箱的管理员令牌并访问 `/api/admin/me`；上传探针只上传一个返回随机 nonce 的 `.py` 文件再调用插件入口。只有整条链成功才标记为 `Verified`。
- **隔离靶场副本**：每次评估复制内置靶场到 `data/runs/<run_id>/sandbox/`，只在 `127.0.0.1` 随机端口启动，使用清理后的环境变量、独立进程组和资源限制；结束后删除临时副本并终止进程组。
- **证据脱敏**：Authorization 请求头和管理员令牌在证据中替换为 `[REDACTED]`，令牌不会出现在页面、日志或报告中。
- **可复核的修复补丁**：用固定模板生成参数化查询、上传白名单/随机文件名/大小检查和插件目录隔离的 unified diff；不改动原靶场源码。
- **攻击链 DAG**：只用 `Verified` 漏洞和能力组成有向无环图，拓扑排序并按层展示；未验证的上传漏洞不会单独进入攻击链。
- **报告导出**：任务完成后可下载 Markdown 报告，包含概况、风险概览、漏洞详情、HTTP 证据、污点轨迹、Patch、攻击链、整改建议和方法限制。
- **明确的降级路径**：模型未配置、超时或返回无效结构时继续按规则结果完成；沙箱启动失败才使动态验证阶段失败；任务失败会保留之前已经产生的审计数据。
- **刷新恢复**：浏览器在 `localStorage` 记住当前任务 ID；刷新页面后恢复当前任务，`/api/health` 同时提供服务端的活动任务 ID。

这里的 Agent 是 LangGraph 图中的阶段节点，不是拥有任意工具调用权限的自治代理。动态目标和 PoC 代码不交给模型生成，因此评估行为更容易审计。

## 处理流程

```text
选择内置靶场 shop_backend
        ↓
recon        环境侦察：静态识别技术栈、源码规模、FastAPI 路由
        ↓
code_audit   源码审计：AST 污点分析 → 规则候选 → qwen-flash 可选复核
        ↓
poc_verify   动态验证：复制靶场 → 回环沙箱启动 → 固定探针 → 证据
        ↓
exploit_chain 攻击链推演：只取 Verified → 能力 DAG → 拓扑排序
        ↓
report_gen   报告生成：确定性 Patch 模板 → 汇总 → Markdown → 可下载
```

单个阶段抛出异常时，整个任务进入 `failed` 并记录失败的阶段和通用错误信息，已经写入的侦察/审计数据保留。模型失败、模型返回非法内容或探针未命中不会进入失败状态：模型失败回退规则结果，探针未命中保留为 `Unverified`。

## 五个阶段

| 阶段 | Agent | 主要实现 | 是否调用模型 |
| --- | --- | --- | --- |
| 环境侦察 | `ReconAgent` | `inspect_target` 用 AST 统计导入、文件、行数和路由 | 否 |
| 源码审计 | `CodeAuditAgent` | `analyze_target` 规则污点分析；`audit_target` 调用模型复核说明 | 可选，失败兜底 |
| 动态验证 | `PocVerifyAgent` | 复制并启动靶场；`ProbeRunner` 执行固定探针 | 否 |
| 攻击链推演 | `ExploitChainAgent` | `build_chain` 构造能力 DAG 并拓扑排序 | 否 |
| 报告生成 | `ReportAgent` | `build_patches`、`build_summary`、`build_report` 写 Markdown | 否 |

模型复核过程最多调用两次。模型只能返回 `findings` 中已有的两个类别，每项只取 `summary` 和 `recommendation`；未知类别被忽略，缺失的候选项继续保留规则文本。`audit.mode` 记录 `rules`、`llm` 或 `partial`。

## 内置靶场

`targets/shop_backend/` 是一个刻意保留漏洞的 FastAPI + SQLite 示例，仅供本地安全学习。它包含以下业务代码：

| 方法 | 路径 | 作用 | 相关实现 |
| --- | --- | --- | --- |
| `GET` | `/api/orders/search` | 按订单号查询订单 | 把 `order_no` 直接拼入 SQL |
| `GET` | `/api/admin/me` | 返回管理会话 | 需要 `Authorization: Bearer <token>` |
| `POST` | `/api/admin/upload` | 保存后台插件文件 | 直接用客户端文件名写入 `uploads/` |
| `POST` | `/api/admin/plugins/{name}/invoke` | 调用插件探针 | 从 `uploads/{name}.py` 导入并调用 `probe()` |

每个沙箱启动时都会重新生成一个随机管理员令牌，经 `SHOP_ADMIN_TOKEN` 传给靶场并写入 SQLite 的 `admin_sessions`；令牌只在本次沙箱内有效，随沙箱销毁。靶场通过 `SHOP_DB_PATH`、`SHOP_UPLOAD_DIR`、`SHOP_ADMIN_TOKEN` 接收运行时路径和令牌。

**不要单独把这个靶场部署到服务器，也不要把它接入真实数据。**

## 沙箱与验证边界

### 沙箱措施

- 每次任务把靶场复制到独立的 `data/runs/<run_id>/sandbox/`，使用独立 SQLite 文件和上传目录；
- 通过随机空闲端口只监听 `127.0.0.1`，请求会话关闭环境代理并禁止跟随重定向；
- 子进程环境由白名单构建，只包含 `PATH`、`HOME`、语言/字节码设置和 `SHOP_*`，不会带入 `OPENAI_API_KEY`、`MINERU_*` 等其他密钥；
- 子进程使用独立进程组和 `PR_SET_PDEATHSIG`，设置 CPU 20 秒、地址空间 512 MB、单文件 5 MB、文件描述符 128、core 0 的限制；
- 健康检查默认 10 秒、HTTP 单次默认 5 秒、探针总时限默认 30 秒，超时后清理；
- 成功和失败都在 `finally` 路径中关闭会话、终止进程组并删除临时副本。

这些限制不等同于容器级、命名空间级或面向任意不可信代码的沙箱。系统的安全前提是：只接受内置靶场，只执行固定探针，模型不能注入目标地址或 PoC 代码。本仓库也不提供上传任意源码或克隆外部仓库的入口。

### 固定探针

SQL 注入探针依次尝试：

1. 用 `UNION SELECT sqlite_version(), ...` 读取 SQLite 版本；
2. 用 `UNION SELECT token, ... FROM admin_sessions` 读取本次沙箱的管理员令牌；
3. 用该令牌访问 `/api/admin/me` 并确认返回 `role=admin`。

三个条件都成立才把 SQL 注入标记为 `Verified`，并只在进程内把令牌传给上传探针。

上传探针随机生成 nonce，上传一个只有 `def probe(): return {"marker": "<nonce>"}` 的 Python 文件，然后调用插件入口并比对返回的 nonce。nonce 匹配才把任意文件上传标记为 `Verified`。上传文件不包含命令执行或其他业务操作。

未通过验证的候选保留在漏洞列表中，状态为 `Unverified`，不参与攻击链；没有 candidate 时动态验证阶段会跳过沙箱。

## 静态审计与评分

### 污点分析

- **Source**：FastAPI 路由函数中的外部参数，例如 `Query`、`File`、`Form` 等；`Depends`/`Security` 依赖注入不作为污点源；
- **传播**：赋值、f-string、`BinOp`、属性访问和 `file.read` 等调用；
- **Sink**：带污点参数的 `execute`/`executemany`/`executescript`，以及带污点接收者或参数的 `write`/`write_bytes`/`write_text`；
- **范围**：只分析识别出的路由函数，保留每条轨迹的原始行号和代码行；静态分析不执行靶场模块。

当前支持两个类别：

| 类别 | CWE | CVSS 3.1 基础向量 | 基础分 | 等级 |
| --- | --- | --- | --- | --- |
| `sql_injection` | CWE-89 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 | 严重 |
| `unrestricted_file_upload` | CWE-434 | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` | 7.2 | 高危 |

上传参数标为 `PR:H`，因为该入口在当前靶场中需要管理员令牌；令牌由 SQL 注入获取，所以上传漏洞单独存在时不会组成完整链路。

CVSS 使用 CVSS 3.1 基础分公式和标准向上舍入，不计算时间/环境指标。等级是严重（≥9.0）、高危（≥7.0）、中危（≥4.0）、低危（>0），否则为无。

### 攻击链

`build_chain` 只接收 `Verified` 漏洞：

```text
SQL 注入 → 管理员令牌 → 任意文件上传 → 代码执行探针 → 服务器代码执行 / 失陷
```

节点包含漏洞、能力（`admin_token`、`code_execution`）和最终影响；每条边有“作为前提”“获得能力”“导致”等关系。能力依赖不满足的漏洞不会进入图，出现环会直接报错。页面用原生 SVG 绘制分层图，点击漏洞节点会定位到上方漏洞详情。

### 修复 Patch

- SQL 注入：参数化查询，绑定 `order_no`；
- 任意文件上传：扩展名白名单、服务端随机文件名、2 MB 大小检查，并把插件加载目录从 `UPLOAD_DIR` 改为独立的 `PLUGIN_DIR`；
- 使用 `difflib.unified_diff` 生成 diff，只写入任务数据和报告，不改原靶场文件；
- 测试会在临时目录中用 `git apply --check` 和 `git apply` 验证两个补丁可应用。

## 快速开始

环境要求：Ubuntu/Linux、Python 3.12、Git（仅用于验证 Patch 的测试）、已安装依赖。本项目不依赖 Node。

```bash
cd security-assessment
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# 编辑 .env，填入 OpenAI 兼容接口配置；没有模型也可留空运行
python -m uvicorn app.main:app --host 0.0.0.0 --port 8020 --workers 1
```

浏览器访问 <http://127.0.0.1:8020/>。如果只在虚拟机或本机使用，建议把 `--host 0.0.0.0` 改为 `--host 127.0.0.1`，或者通过 SSH 隧道访问，避免把未加认证的演示工作台暴露到局域网。需要从局域网浏览器访问时，请自行限制网络范围。

服务必须**单进程**运行：不要加 `--reload`，也不要设置多个 worker。项目只有一个进程内任务执行器和一个启动锁，用多 worker 会破坏“同时只运行一个评估”的保证。

### 模型配置

`.env` 不提交到 Git。模型参数可沿用：

```dotenv
OPENAI_API_KEY=
OPENAI_BASE_URL=
LLM_DEFAULT_MODEL=qwen-flash
LLM_DEFAULT_TEMPERATURE=0.1
```

也支持 `SECURITY_LLM_MODEL`、`SECURITY_LLM_TEMPERATURE` 和 `LLM_ENABLED`。没有模型配置或设置 `LLM_ENABLED=false` 时，页面顶部的模型状态会显示“规则引擎模式”，任务仍会完整执行。模型只看到内置靶场的源码和规则候选；不要把真实敏感源码放到靶场或发给不信任的模型服务。

## 配置

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `OPENAI_API_KEY` | OpenAI 兼容接口密钥；不要提交 | 空 |
| `OPENAI_BASE_URL` | OpenAI 兼容接口地址 | 空 |
| `LLM_DEFAULT_MODEL` / `SECURITY_LLM_MODEL` | 模型名 | `qwen-flash` |
| `LLM_DEFAULT_TEMPERATURE` / `SECURITY_LLM_TEMPERATURE` | 采样温度 | `0.1` |
| `LLM_ENABLED` | 设为 `false` 强制使用规则结果 | `true` |
| `LLM_TIMEOUT_SECONDS` | 模型请求超时 | `45` |
| `SECURITY_MAX_LLM_SOURCE_CHARS` | 发送给模型的源码字符上限 | `24000` |
| `SECURITY_DATA_DIR` | 任务、报告和沙箱目录 | `data` |
| `SANDBOX_HEALTH_TIMEOUT_SECONDS` | 靶场健康检查等待时间 | `10` |
| `SANDBOX_PROBE_TIMEOUT_SECONDS` | 固定探针总时限 | `30` |
| `SANDBOX_HTTP_TIMEOUT_SECONDS` | 单个 HTTP 请求超时 | `5` |
| `SANDBOX_MEMORY_MB` | 靶场地址空间上限 | `512` |
| `SANDBOX_CPU_SECONDS` | 靶场 CPU 时间上限 | `20` |
| `SANDBOX_FILE_SIZE_MB` | 单个文件大小上限 | `5` |

## API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/` | 单页工作台，`Cache-Control: no-store` |
| `GET` | `/api/health` | 服务状态、模型配置状态、当前活动任务 ID |
| `GET` | `/api/targets` | 可用内置靶场列表 |
| `POST` | `/api/assessments` | 发起评估，请求体 `{"target_id": "shop_backend"}` |
| `GET` | `/api/assessments/{id}` | 任务状态、阶段、日志、产物和报告可用性 |
| `GET` | `/api/assessments/{id}/report.md` | 仅任务完成后可下载 Markdown 报告 |

`POST /api/assessments` 成功返回 `201`。同一时间只允许一个活动任务，冲突返回 `409`；未知靶场返回 `400`；未知任务返回 `404`；未完成任务请求报告返回 `409`。任务对象中的 `vulnerabilities` 是最终漏洞列表，`report_available` 仅在 `status=completed` 且报告文件存在时为 `true`。

示例：

```bash
curl -s http://127.0.0.1:8020/api/targets
curl -s -X POST http://127.0.0.1:8020/api/assessments \
  -H 'Content-Type: application/json' \
  -d '{"target_id":"shop_backend"}'
curl -s http://127.0.0.1:8020/api/assessments/<run_id>
curl -OJ http://127.0.0.1:8020/api/assessments/<run_id>/report.md
```

API 没有登录鉴权，是本地演示接口；不要直接暴露到不可信网络。

## 目录结构

```text
security-assessment/
├── app/
│   ├── main.py                 # FastAPI 路由与生命周期
│   ├── config.py               # 环境和 Settings
│   ├── constants.py            # 阶段和靶场注册
│   ├── schemas.py              # 请求模型
│   ├── store.py                # 任务 JSON、日志、报告持久化
│   ├── llm.py                  # OpenAI 兼容 chat_json 封装
│   └── services/
│       ├── pipeline.py         # LangGraph 五阶段编排
│       ├── agents.py           # 五个阶段 Agent
│       ├── recon.py            # 静态侦察
│       ├── taint.py            # AST 污点分析
│       ├── audit.py            # 规则审计 + 模型复核
│       ├── sandbox.py          # 靶场副本、子进程和环境隔离
│       ├── probes.py           # 固定 SQL 注入/上传探针与脱敏
│       ├── cvss.py             # CVSS 3.1 基础分
│       ├── chain.py            # 攻击链能力 DAG
│       ├── patch.py            # 确定性修复补丁
│       └── report.py           # Markdown 报告
├── targets/shop_backend/       # 故意含漏洞的内置靶场
├── static/index.html           # 单页工作台
├── tests/                      # 单元、API 和真实沙箱集成测试
├── docs/screenshots/           # 浏览器验收截图
├── requirements.txt
├── .env.example
└── .gitignore
```

运行后还会生成不入库的 `data/`、`logs/`、`.env` 和 `__pycache__/`。

## 任务状态与数据

- 状态流：`created → running → completed/failed`；阶段状态为 `pending/running/completed/failed`。
- 每次任务有独立目录 `data/runs/<run_id>/`，其中 `run.json` 保存侦察、审计、漏洞、攻击链、摘要、阶段、日志和错误信息，完成后另有 `report.md`。
- 服务启动时会把遗留的 `created`/`running` 任务标记为 `failed`，错误码为 `service_restarted`。
- 任务失败不会删除已有审计数据，但不会生成可下载报告；页面的“重新评估”会创建新任务，不覆盖旧任务。
- 浏览器只用 `localStorage` 记住当前任务，不提供历史列表；同一服务端仍保留已有任务文件，可通过任务 ID API 读取。

## 测试

```bash
python -m unittest discover -s tests -v
```

当前共 **28 项**测试。模型调用均使用响应替身或禁用配置，不访问外网；动态验证和 API 测试会在 Linux 虚拟机中真实启动靶场子进程。

覆盖内容：

- AST 污点分析给出的 Source、Propagation、Sink 和行号；
- CVSS 3.1 已知向量、越界输入和等级阈值；
- 攻击链只采用 `Verified` 漏洞、顺序、层和依赖不满足时的空图；
- 两个 Patch 对原始源码可 `git apply --check` 和 `git apply`，且原始文件不变；
- 模型禁用、返回非法结构、超时和只复核部分候选时的规则兜底；
- 报告包含风险概览、污点轨迹、HTTP 证据、Patch、攻击链、整改建议和限制说明；
- 任务生命周期、单任务限制、服务重启中断恢复和报告下载门禁；
- 真实沙箱环境的密钥隔离、只监听回环、靶场进程和临时副本清理；
- SQL 注入和上传两条链的固定探针、nonce 验证、令牌脱敏和证据内容；
- API 的健康检查、未知靶场、报告门禁、完整评估和 Markdown 下载；
- 阶段失败时保留部分审计结果，不把内部异常原文写入任务错误。

在非 Linux 环境，7 项涉及 `resource`/子进程沙箱的测试会自动跳过；其余单元测试仍可运行。

## 限制与不做的事

- 只支持内置靶场 `shop_backend`；不做 Git 克隆、源码上传、通用代码扫描或外部目标授权管理。
- 只支持 SQL 注入和任意文件上传两个类别，不覆盖认证绕过、SSRF、反序列化等其他漏洞。
- 不做登录权限、多租户、审计记录、任务停止/恢复、定时任务或历史列表页面。
- 不生成 PDF/HTML 报告，只生成 Markdown。
- 沙箱是子进程级隔离和资源限制，不是容器级安全沙箱；不要通过修改靶场注册表把它扩展为外部不可信系统。
- 模型只复核说明，不能验证漏洞、生成目标地址或生成攻击代码；实际可利用性结论必须来自固定探针的 `Verified` 结果。
- 工具只在本评估沙箱中对内置靶场做固定无害探针，不扫描网段、不连接外部 URL，也没有真实命令接口的 WebShell。
- 单进程单 worker 运行，不使用多进程任务队列；不支持横向扩展。工作台使用同步轮询而不是 WebSocket。
- CVSS 是基础分；补丁是确定性模板生成，应用前需要人工复核。

## 安全与隐私

- `.env`、`data/`、`logs/`、临时沙箱和缓存都在 `.gitignore` 中；不要提交密钥或运行数据。
- 报告中只保留脱敏后的请求头和随机 nonce；管理员令牌不进入任务 JSON 的证据字段、页面或报告。
- 静态审计会把内置靶场源码和规则候选发送到配置的模型接口。当前只允许内置合成靶场，不应把真实业务密钥或真实敏感源码放入靶场。
- 靶场进程不继承模型密钥；测试会检查其 `/proc/<pid>/environ`、监听地址和清理结果。
- 工作台和 API 没有认证，适合在受控本机或实验网络中演示；需要网络暴露时请自行增加访问控制。

## License

[MIT](LICENSE) © 2026 saruncUWU


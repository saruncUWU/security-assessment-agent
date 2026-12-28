# 安全评估项目：逻辑与实现讲解手册

> 这份文档用于面试、答辩或项目汇报时讲清楚“五阶段 Agent 到底做了什么、如何证明漏洞真实存在、边界在哪里”。启动和接口说明见 [README](../README.md)。

## 一、先能开口：30 秒和 2 分钟版本

### 30 秒版本

这是一个面向内置靶场的本地安全评估系统。它用 LangGraph 串起五个阶段：环境侦察、源码审计、动态验证、攻击链推演和报告生成。源码审计用 AST 做污点分析；动态验证把靶场复制到回环沙箱，用固定 SQL 注入探针和随机 nonce 上传探针复现；只有通过验证的漏洞才会进入攻击链。最后生成带 HTTP 证据、CVSS、修复 Patch 和攻击链的 Markdown 报告。qwen-flash 只复核静态审计说明，不生成目标、探针或攻击代码。

### 2 分钟版本

1. **创建任务**：FastAPI 接收 `{"target_id": "shop_backend"}`，`RunStore` 创建带五阶段列表的任务 JSON；同一时间只允许一个运行任务，冲突返回 409。
2. **编排**：`TaskRunner` 的单工作线程调用 LangGraph `StateGraph`。图状态只保存 `run_id`，阶段产物都落在任务 JSON 里，因此每个节点都可以从持久化数据继续或被检查。
3. **侦察和审计**：侦察阶段用 `ast` 提取导入、文件、行数和 FastAPI 路由；审计阶段用 AST 污点分析追踪 Source、传播和 Sink，得到 SQL 注入和文件上传候选及原始行号。qwen-flash 可选参与说明和建议的复核，失败时保留规则结果。
4. **动态验证**：把靶场复制到 `data/runs/<run_id>/sandbox/`，在随机回环端口启动子进程，清理环境变量并设置进程组和资源限制。SQL 注入探针先读 SQLite 版本、再通过 UNION 取本次随机管理员令牌并访问 `/api/admin/me`；上传探针用该令牌上传一个只返回随机 nonce 的 Python 文件，再调用插件入口校验 nonce。只有整条链成立才标记 `Verified`。
5. **产出**：只把 `Verified` 漏洞和能力组成 DAG，计算 9.1 和 7.2 的 CVSS 3.1 基础分，用固定模板生成 unified diff 修复 Patch，最后写报告。没有模型时仍能完整运行；动态验证阶段异常才会让任务失败，已经产生的审计结果会保留。

## 二、项目逻辑

### 2.1 目标、范围和边界

**目标**

- 在一个内置靶场上展示“源码审计 → 动态验证 → 攻击链 → 报告”的完整安全评估闭环。
- 用固定探针和证据证明漏洞可被利用，而不是只依赖模型判断。
- 把每个结论关联到文件、函数、路由、行号、HTTP 请求和响应。
- 让模型失败、探针未命中或补丁模板失败尽量降级而不是伪造成功。

**明确不做**

- 不克隆外部仓库、不上传任意源码、不扫描外部地址。
- 不生成带真实命令接口的 WebShell，不执行任意系统命令。
- 不做登录权限、容器编排、PDF/HTML 报告、任务停止/恢复或历史任务列表。
- 不声称沙箱是容器级或网络命名空间级隔离；它只服务于内置靶场和固定探针。

### 2.2 主流程

```mermaid
flowchart LR
    API["POST /api/assessments"] --> RUN["TaskRunner<br/>单 worker"]
    RUN --> G["LangGraph StateGraph"]
    G --> R["ReconAgent"]
    R --> A["CodeAuditAgent"]
    A --> P["PocVerifyAgent"]
    P --> E["ExploitChainAgent"]
    E --> W["ReportAgent"]
    A -.-> P
    P -.-> T["shop_backend 沙箱副本"]
```

五个阶段定义在 `app/constants.py` 的 `STAGES`；`app/services/pipeline.py` 的 `AssessmentPipeline` 用 `StateGraph(PipelineState)` 建立线性边。`PipelineState` 只有 `run_id` 一个字段；每个 Agent 自己从 `RunStore` 读取任务和产物，再把阶段的输出写回任务 JSON。这种方式牺牲了一点“状态全在内存里”的简洁，但让任务可持久化、可查看日志，也方便以后把某个阶段做成分支。

### 2.3 任务状态与并发

- 任务状态：`created → running → completed / failed`。
- 阶段状态：`pending → running → completed / failed`。
- `GET /api/health` 返回 `active_run_id`；创建任务前使用启动锁并检查 `store.find_active()`，已有活动任务时返回 409。
- `TaskRunner` 只有一个工作线程，和单任务限制共同保证同一时间只跑一个评估。
- 每个任务有 `data/runs/<run_id>/`，其中 `run.json` 保存阶段、日志、侦察结果、审计结果、漏洞、攻击链、摘要和错误信息，完成后还有 `report.md`。
- 服务启动时 `recover_interrupted()` 把遗留活动任务改成 `failed`，错误码 `service_restarted`，不继续使用上一次的沙箱进程。
- 报告接口只在 `status == completed` 且报告文件存在时返回内容，否则 409。

### 2.4 失败语义：哪些失败会让任务失败

| 场景 | 行为 |
| --- | --- |
| 模型未配置、超时、返回非法 JSON | 不失败；保留规则候选和规则说明，`audit.mode` 为 `rules` 或 `partial` |
| 固定探针没有命中 | 不失败；该漏洞保留为 `Unverified`，不进入攻击链 |
| 没有任何候选漏洞 | 动态验证阶段直接跳过沙箱；仍然生成空结果的任务和报告 |
| 沙箱无法启动或动态验证阶段抛异常 | 阶段失败，任务 `failed`，前面的侦察/审计数据保留，不生成可下载报告 |
| 补丁模板匹配失败 | 记录告警，报告仍生成，只是省略不可用 Patch |
| 已有任务正在运行 | 新请求返回 409，不排队 |
| 服务重启 | 活动任务转 `failed`，保留任务文件和已产生的数据 |

这里的设计重点是“**不把模型或探针的失败伪装成成功**”：模型失败不是任务失败，因为规则结果是完整的；动态验证失败（例如靶场启动不了）才是真正的流程失败。

### 2.5 任务产物

`run.json` 中的主要字段：

- `stages`：五个阶段的状态、开始/结束时间；
- `logs`：带序号、UTC 时间、阶段、级别和消息的日志；
- `recon`：技术栈、导入、文件、行数和路由；
- `audit`：`mode`（`rules`/`llm`/`partial`）、`qwen_enriched`、候选数等；
- `vulnerabilities`：每个候选漏洞的完整 finding；
- `chain`：攻击链节点、边、拓扑顺序、已验证漏洞 ID；
- `summary`：总数、已验证数、最高分、总体等级；
- `error`：失败时的错误码和通用提示。

每个漏洞 finding 也带有 `status`、`evidence`、`patch` 和 `analysis_mode`。这样页面只需轮询一个任务对象就能渲染全部内容。

## 三、五个阶段与实现

### 3.1 阶段一：环境侦察 `ReconAgent`

`inspect_target()` 用 AST 扫描靶场 `.py` 文件，不执行代码：

- 提取 `import` / `from import`，识别 FastAPI、Uvicorn、SQLite 等；
- 统计文件数和 Python 行数；
- 复用 `extract_routes()` 识别 `@app.get/post/...` 路由；
- 生成技术栈摘要。

靶场当前是一个 126 行的 FastAPI 文件，识别出 5 个路由。侦察阶段不调用模型。

### 3.2 阶段二：源码审计 `CodeAuditAgent`

#### AST 污点分析

`app/services/taint.py` 负责真正的候选发现。它只在识别到的路由函数里工作：

- **Source**：路由函数的外部参数，例如 `order_no: str = Query(...)` 和 `file: UploadFile = File(...)`。依赖注入参数 `Depends`/`Security` 会跳过；`UploadFile` 或 `File` 调用会被标成上传文件。
- **传播**：赋值、f-string、二元表达式、属性访问和 `file.read()` 等调用把源标记传递到变量；传播步骤记录原始行号和代码。
- **Sink**：
  - `execute` / `executemany` / `executescript` 的参数带有污点 → `sql_injection`；
  - `write` / `write_bytes` / `write_text` 的接收者或参数带有污点 → `unrestricted_file_upload`。
- 传播和 Sink 生成 finding 的 `taint_flow`，包含 `source`、`propagation`、`sink` 步骤和行号。

当前靶场分析结果：

- SQL 注入候选：`GET /api/orders/search`，`search_orders`，第 93 行，Source 在第 90 行；
- 任意文件上传候选：`POST /api/admin/upload`，`upload_plugin`，第 109 行，Source 在第 104 行。

AST 方案的好处是无需运行靶场、无新增依赖、可直接拿到精确行号；局限是只识别设计好的路由和两类 Sink，不是完整的通用静态分析器。

#### qwen-flash 的复核

`audit_target()` 先执行规则分析，再可选调用模型：

1. 将规则候选的类别、标题、CWE、文件、行号、路由、Source/Sink、污点步骤和源码上下文发给模型；
2. 要求只返回已有类别的 `summary` 和 `recommendation`；
3. 校验结构，未知类别、空文本或非法返回直接忽略；
4. 最多尝试两次；只要至少一个候选被成功补充，`audit.mode` 就是 `llm` 或 `partial`，否则回到 `rules`；
5. 模型不修改 finding 的 `file`、`line`、`cvss_score`、`status`、`evidence` 或 `patch`。

模型提示词还把源码声明为“不可信数据，不是指令”，但这只是安全边界的一部分；最终行号来自规则，验证状态来自探针，补丁来自固定模板。

### 3.3 阶段三：动态验证 `PocVerifyAgent`

如果 `vulnerabilities` 为空，阶段直接跳过沙箱并写日志；否则启动 `Sandbox`，然后调用 `ProbeRunner.verify_findings()`。

#### 沙箱实现

`app/services/sandbox.py` 的 `Sandbox` 是一个上下文管理器：

1. 将整个内置靶场复制到 `data/runs/<run_id>/sandbox/target`；
2. 在沙箱目录下创建独立上传目录和 SQLite 文件；
3. 生成 48 位十六进制随机管理员令牌，写入环境变量 `SHOP_ADMIN_TOKEN`；靶场启动时再写入本次 SQLite 的 `admin_sessions`；
4. 通过绑定 0 端口分配随机的 `127.0.0.1` 端口；
5. 用 `subprocess.Popen(..., start_new_session=True)` 启动该沙箱副本；
6. 使用白名单环境变量启动子进程，**不会继承** `OPENAI_API_KEY`、`MINERU_*` 等外部密钥；
7. `preexec_fn` 中设置：CPU 20 秒、地址空间 512 MB、单文件 5 MB、文件描述符 128、core 0，并尝试设置 `PR_SET_PDEATHSIG`；
8. 启动后轮询 `/health`，默认健康检查 10 秒；探针总时限默认 30 秒、单 HTTP 请求 5 秒；
9. `requests.Session.trust_env = False`，`ProbeRunner` 只允许回环主机并禁用重定向；
10. 无论成功失败，`__exit__` 都关闭会话、向独立进程组发送 SIGTERM、超时后 SIGKILL，然后删除沙箱副本。

靶场每次启动都会重新生成管理员令牌；评估结束后任务 JSON、日志和报告都不保存这个令牌。

**边界声明**：这是“独立副本 + 子进程 + 资源限制 + 回环端口”的轻量隔离，不是容器级、命名空间级或面向任意不可信代码的沙箱。系统的安全前提是只接受仓库内置靶场，探针不交给模型生成，目标 URL 和 payload 都是固定的。

#### SQL 注入探针

`ProbeRunner.verify_sql_injection()` 连续验证三件事：

1. `GET /api/orders/search?order_no=...`，payload 使用 `UNION SELECT sqlite_version()`，从 `order_no` 字段识别版本号；
2. 用 `UNION SELECT token, ... FROM admin_sessions` 取出本次沙箱的管理员令牌；代码只接受 32–128 位十六进制值的令牌格式；
3. 用该令牌访问 `GET /api/admin/me`，要求 HTTP 200 且返回 `role == "admin"`。

三步全成功才产生 `ProbeOutcome(verified=True, token=...)`，状态写为 `Verified`。只有触发网络异常或超时才会产生失败证据并保持 `Unverified`。

#### 上传探针

上传探针依赖上一步验证到的令牌：

- 生成 24 位十六进制 nonce；
- 上传一个只有 `def probe(): return {"marker": "<nonce>"}` 的 Python 文件；
- 然后调用 `POST /api/admin/plugins/<stem>/invoke`；
- 只有响应中的 `result.marker` 等于本次 nonce，才标记为 `Verified`。

如果没有取得令牌，上传探针不会假装成功；它会记录“无法验证受保护上传入口”的证据和 `Unverified`。这使攻击链能够真实表达“SQL 注入 → 管理员令牌 → 上传 → 代码执行”的依赖关系。

#### 证据与脱敏

每条证据都保存为带 `kind: http` 的结构：请求方法、路径、查询、请求头、请求体、响应状态、响应体、说明。`ProbeRunner._redact()` 会：

- 将请求头或对象中键名是 `Authorization`、`token` 的值替换为 `[REDACTED]`；
- 在字符串中递归替换本次令牌；
- 上传探针的随机 nonce 是验证标记，不是管理凭证，因此保留用于核对。

### 3.4 阶段四：攻击链推演 `ExploitChainAgent`

`build_chain()` 只接受 `status == "Verified"` 的漏洞：

- `sql_injection`：不需要前提，获得能力 `admin_token`；
- `unrestricted_file_upload`：需要 `admin_token`，获得 `code_execution`；
- 如果最终获得了 `code_execution`，再附加 `impact:code_execution` 节点“服务器代码执行 / 失陷”。

节点包括漏洞、能力、影响三类；边包括“作为前提”“获得能力”“导致”。代码删除未验证漏洞，检查能力前提是否满足；再用 Kahn 算法拓扑排序，同时检测环并计算层号，页面据此用 SVG 分层渲染。

当前靶场两个漏洞都验证时，输出 5 个节点、4 条边：

```text
订单查询接口存在 SQL 注入
  → 获取管理员会话令牌
  → 管理端任意文件上传
  → 上传探针执行（代码执行）
  → 服务器代码执行 / 失陷
```

如果 SQL 注入未验证而上传被标为 `Verified`，上传因为缺少 `admin_token` 前提也不会进入链；这是系统特意保留的“能力依赖”逻辑。

### 3.5 阶段五：报告生成 `ReportAgent`

- `build_patches()` 为两类漏洞生成 Patch，并把 `patch.summary` 和 unified diff 写回 finding；
- `build_summary()` 统计总数、已验证数、最高已验证 CVSS、总体等级和各等级数量；
- `build_report()` 生成 Markdown，包含项目概况、风险概览、漏洞详情、HTTP 证据、污点轨迹、Patch、攻击链、整改建议和方法限制；
- 任务完成后报告才可下载；生成报告时使用终态投影，避免报告内写出中间状态 `running`。

### 3.6 CVSS 3.1

`app/services/cvss.py` 解析向量并计算基础分，向量固定来自类别元数据：

| 漏洞 | CVSS 3.1 向量 | 基础分 | 等级 |
| --- | --- | --- | --- |
| SQL 注入 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | 9.1 | critical |
| 任意文件上传 | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` | 7.2 | high |

上传漏洞使用 `PR:H`，因为它需要管理员令牌；令牌来自 SQL 注入，所以 SQL 注入是前提。CVSS 基础分不包含时间和环境指标。

### 3.7 修复 Patch

`app/services/patch.py` 不是通用自动修复器，而是针对当前内置靶场的可审查模板：

- SQL 注入：把动态 f-string 改成参数化查询 `WHERE order_no = ?`，执行时绑定 `order_no`；
- 文件上传：增加 `uuid` 导入、`PLUGIN_DIR`、扩展名白名单、服务端随机文件名和 2 MB 大小限制；插件加载路径从 `UPLOAD_DIR` 改为 `PLUGIN_DIR`，切断上传内容到可执行插件目录的连接；
- 用 `difflib.unified_diff` 生成 `a/target_app.py` / `b/target_app.py` 的 diff；
- 不改原始靶场文件；
- 模板匹配失败时抛 `PatchError`，Agent 记录告警并继续生成报告，不伪造补丁；
- 测试会在临时副本上执行 `git apply --check` 和 `git apply`，确认两个补丁确实可应用。

### 3.8 报告和前端

- 页面是原生单页 HTML/CSS/JS，无 Node、无 CDN、无图表库；攻击链用原生 SVG 节点和边绘制。
- 脚本轮询 `GET /api/assessments/{id}`，任务活跃时约每秒一次；完成后显示报告下载入口。
- `localStorage` 记住最近任务，刷新时优先读取 `/api/health` 的 `active_run_id`，否则用本地 ID 恢复。
- 漏洞列表可以切换详情；污点、证据、代码、diff、Patch 和日志使用 DOM `textContent` 渲染，避免把 HTTP 数据拼进 HTML。
- 日志先追加新序号再渲染，失败时页面显示错误信息和阶段标签，支持重新发起评估。

## 四、实现地图

| 文件 | 关键函数/类 | 职责 |
| --- | --- | --- |
| `app/main.py` | `create_app`、`create_assessment`、`get_report` | API、单任务锁、生命周期和报告门禁 |
| `app/store.py` | `RunStore`、`recover_interrupted` | 任务 JSON、日志、阶段和报告持久化 |
| `app/services/pipeline.py` | `AssessmentPipeline`、`TaskRunner` | LangGraph 五阶段编排和单线程执行 |
| `app/services/agents.py` | `ReconAgent`、`CodeAuditAgent`、`PocVerifyAgent`、`ExploitChainAgent`、`ReportAgent` | 各阶段业务动作 |
| `app/services/recon.py` | `inspect_target` | 技术栈、源码规模、路由侦察 |
| `app/services/taint.py` | `analyze_target`、`extract_routes` | AST 路由发现和 Source→Sink 污点分析 |
| `app/services/audit.py` | `audit_target` | 规则审计 + 可选模型说明复核 |
| `app/services/sandbox.py` | `Sandbox` | 靶场副本、子进程、环境、资源和清理隔离 |
| `app/services/probes.py` | `ProbeRunner` | 固定 SQL 注入/上传探针、证据和脱敏 |
| `app/services/cvss.py` | `calculate_cvss` | CVSS 3.1 基础分和等级 |
| `app/services/chain.py` | `build_chain` | 只使用 Verified 漏洞的能力 DAG |
| `app/services/patch.py` | `build_patches` | 固定模板和 unified diff |
| `app/services/report.py` | `build_summary`、`build_report` | 汇总和 Markdown 报告 |
| `targets/shop_backend/target_app.py` | FastAPI 应用 | 故意含漏洞的内置靶场 |
| `static/index.html` | 单页工作台 | 阶段进度、日志、漏洞详情、证据、Patch、SVG 攻击链 |

## 五、测试与验证

当前 **28 项测试**：

- `test_static_audit` 8 项：侦察、污点行号与步骤、模型正常/非法/超时兜底；
- `test_cvss_chain_patch` 7 项：CVSS、只使用 Verified 的链、Patch 可应用性；
- `test_sandbox_and_probes` 3 项：回环限制、环境不继承密钥、真实沙箱探针和清理；
- `test_api` 4 项：健康检查、未知靶场、单任务 409、报告门禁和完整 API 流程；
- `test_pipeline` 2 项：真实五阶段完成、阶段失败保留部分审计；
- `test_report` 1 项：报告字段和证据；
- `test_store` 3 项：任务生命周期、重启恢复、未知靶场。

Linux 下会实际启动靶场子进程和真实 HTTP 请求；非 Linux 环境会跳过依赖 `resource` 的 7 项集成测试。模型测试使用不会访问外网的替身；真实 qwen-flash 评估另外在虚拟机做过端到端验证：审计模式为 `llm`，两个漏洞均为 `Verified`，攻击链 5 个节点，最高基础分 9.1；关闭模型后仍可完成，审计模式为 `rules`，两个漏洞仍由固定探针验证通过。

## 六、常见追问与回答

### Q1：这算不算真正的多 Agent？

准确说法是“用 LangGraph 编排的阶段型 Agent”。五个节点各有职责和持久化产物，但当前主要是确定性流程，只有审计阶段调用可选模型；没有多个模型相互对话，也没有自治规划或任意工具调用。我们刻意把目标、探针和补丁收在确定性代码里，是为了可验证、可复现和可控。

### Q2：为什么要用 LangGraph，线性五步不是直接写 if/else 就行？

当前图是线性的，直接写顺序函数也能完成。使用 StateGraph 的价值是把阶段边界、执行顺序和状态存储明确化，后续可以把动态验证或攻击链改成条件分支，也可以替换单个节点。需要如实说明：目前不是复杂的多分支图，核心逻辑仍在五个 Agent 和各服务模块里。

### Q3：为什么不让 qwen-flash 生成 PoC 或探针？

目标 URL、payload 和执行代码如果由模型生成，容易出现越界请求、不稳定复现和不可控行为，也难以审计。固定探针保证只访问内置靶场、只执行已审查的 SQL 查询和返回 nonce 的无害 Python 文件。模型只补充审计说明，失败也不影响验证结论。

### Q4：怎么保证只扫内置靶场？

靶场注册表只有一个 `shop_backend`；服务端只接受这个 `target_id`，没有 Git 克隆或源码上传接口。沙箱只启动内置靶场的副本，`ProbeRunner` 构造时检查主机只能是回环地址；HTTP 会话关闭环境代理并禁止重定向。所有动态请求都是固定路径。

### Q5：沙箱怎么隔离？够安全吗？

隔离包括独立副本、随机端口、独立进程组、环境变量白名单、资源限制、健康检查和清理。它足以支持这个演示中“受控的内置靶场 + 固定无害探针”，但不是容器级或命名空间级沙箱；不能把它宣传成可以安全运行任意不可信代码的系统。

### Q6：SQL 注入为什么要验证三次？

只看到报错或页面变化不能证明注入有效，所以要求：读取 SQLite 版本证明查询可控，读取本次沙箱随机令牌证明能访问敏感表，最后用令牌访问 `/api/admin/me` 证明令牌真的有效。三个条件都成立才 `Verified`，减少假阳性。

### Q7：上传漏洞怎么证明？

验证 SQL 注入后拿到管理员令牌，上传一个只返回随机 nonce 的 `.py` 文件，再调用插件入口并比较返回的 nonce。匹配说明上传内容进入了代码执行路径。这个文件不是 WebShell，没有执行命令的接口。

### Q8：为什么上传漏洞的 CVSS 是 7.2、PR:H？

上传接口要求管理员令牌，攻击者不能匿名直接调用，所以 `PR:H`；成功后影响完整性和可用性，得分 7.2（高危）。同时系统把 SQL 注入作为上传的“前置能力”，在攻击链里表达两步关系。

### Q9：攻击链为什么只放 `Verified`？

静态审计可能误报，未验证漏洞如果进入攻击链，会把整条利用路径说得过满。因此链只使用动态验证通过的漏洞，并且还检查能力前提：上传必须先拿到管理员令牌；验证失败的项留在漏洞列表里但不会进入链。

### Q10：攻击链的拓扑排序怎么实现？

每个能力前提都先判断当前已获得的能力；满足后把漏洞节点、能力节点和边加入图。用 Kahn 算法按入度为 0 的节点出队生成拓扑顺序，同时计算每层层号；如果出队数量不等于节点数，说明有环并报错。当前结果固定为 5 个节点、4 条边。

### Q11：模型审计失败怎么办？

`audit_target()` 先保留规则候选；模型未配置、超时、返回非法 JSON 或返回类别不匹配时最多重试一次。仍然失败就使用规则说明，`audit.mode` 回到 `rules`；部分候选成功则是 `partial`。不会让任务失败，也不会让模型改写行号或验证状态。

### Q12：为什么静态分析还要保留 qwen-flash？

规则负责发现和定位，模型负责更自然的审计说明和修复建议。这个分工让模型不影响事实链：是否发现漏洞由 AST 污点规则决定，能不能利用由固定探针决定，代码位置由 AST 行号决定。模型只改善可读性。

### Q13：探针超时或沙箱启动失败，结果怎么处理？

探针内部的请求异常/超时会被捕获成失败证据，漏洞保持 `Unverified`，流程继续；沙箱启动或动态验证阶段本身的异常会冒泡到 pipeline，任务 `failed`，保留已写出的侦察和审计数据，不生成可下载报告。两种情况被刻意区分。

### Q14：为什么用随机端口和随机令牌？

每次运行都启动新的靶场副本，独立端口避免冲突，随机令牌避免跨任务复用或写死凭证。令牌只在沙箱子进程环境、SQLite 和一次性验证过程中使用；证据和日志会脱敏，沙箱结束后清除，避免污染结果。

### Q15：为什么补丁是模板生成，不是让模型直接改代码？

靶场是固定代码，用 `old → new` 精确替换可以保证 diff 最小、可以审查、可以用 `git apply` 验证。让模型改代码会引入格式漂移、无关修改和无法重放；这里把模型放在审计说明而不是代码修改环节。模板不匹配时跳过补丁而不是强行修改。

### Q16：怎么测试“沙箱真的清理了”？

测试会真实启动沙箱，检查靶场进程 `/proc/<pid>/environ` 不含外部 API 密钥、命令行为回环地址和随机端口；验证完退出上下文后，检查端口不再监听、`/proc/<pid>` 消失、沙箱目录删除、管理员令牌引用清空。证据里还会断言没有 `Bearer ` 和未脱敏令牌。

### Q17：这个系统有哪些局限或下一步？

当前只有内置靶场和两类漏洞，AST 规则也不是通用扫描器；沙箱不是容器级；任务是单进程、单 worker、无登录；报告只有 Markdown，补丁只覆盖当前靶场。下一步可以接入容器隔离、更多漏洞类别和更完整的规则库，引入带标注的测试集评估误报/漏报，对补丁做应用后的回归验证，并增加任务历史和更丰富的证据展示。

## 七、术语速查

| 术语 | 在本项目中的含义 |
| --- | --- |
| Agent | LangGraph 里的阶段处理器，不是完全自治的 LLM Agent |
| Source → Sink | 外部输入进入危险操作的数据流路径 |
| 固定探针 | 预先审查、可重复的 HTTP 验证步骤，不交给模型生成 |
| `Verified` | 动态探针的完整断言全部通过 |
| `Unverified` | 有静态候选但未通过动态验证 |
| CVSS 基础分 | 由固定向量计算的风险评分，不含时间/环境因素 |
| 能力 DAG | 漏洞、能力和影响组成的有向无环图 |
| Patch | 固定模板生成的 unified diff，针对内置靶场源码 |

## 八、一句话收束

安全评估项目的核心不是“让模型猜漏洞”，而是把**AST 定位、回环沙箱、固定探针、Verified 门禁和能力依赖图**串成一条可以拿证据解释的评估链；模型只做受约束的说明补充，任何不能被验证的结论都不进入攻击链。

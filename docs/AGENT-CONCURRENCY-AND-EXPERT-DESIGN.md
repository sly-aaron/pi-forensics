# 取证智能体并发与会话-专家架构设计

2026-12-21 · 参考 `StrikeAgent_AtkBrain-Flash` 的 Pi RPC/进程池设计 · 面向 π-forensics

## 0. 一句话结论

`StrikeAgent_AtkBrain-Flash` 的核心不是“后端并发发很多 LLM 请求”，而是：

> **后端在一个事件循环里管理多个常驻/可复用的 `pi` 子进程；每个 `pi` 自己持有 LLM 客户端、上下文和工具循环，后端只负责进程生命周期、prompt/abort、工具 HTTP 回调和资源闸。**

π-forensics 需要的不是照搬它的“lead + workers 同轮并发”，而是采用它的四个正确结构：

1. **会话是“Pi 进程 × 角色/session”**，不是一个 LLM 请求，也不是线程池里的一个临时步骤；
2. **专家绑定到 session worker**，并真正影响知识前缀、预算与验证策略，而不是每次 prompt 的提示文字；
3. **多维硬闸分开计数**：任务/题窗、角色会话、Pi 进程、模型请求、工具/磁盘、复核/一次性查询；
4. **证据与状态仍由程序独占**：Pi 进程里的对话是推理上下文，不是事实源；工具回调、回执、候选、盲验、冻结仍由 Python 主控落盘和复算。

当前 π-forensics 是“程序主控 + 每步新建无状态单轮 Pi 进程”，可靠性和审计好，但 token 开销、时延和专家/会话局部性差。目标形态应是：

> **程序主控的持久 Pi 会话池（按要求持久进程 + 工具回调）+ 专家绑定的 solve/verify 角色会话 + 多维资源闸 + 程序独占证据裁决。**

---

## 1. 参考设计拆解：StrikeAgent_AtkBrain-Flash 为什么快/稳

### 1.1 调用形态

参考项目调用 `pi` 的关键参数是：

```text
pi --mode rpc --no-session --offline \
   --provider deepseek --model deepseek-flash \
   --system-prompt ... --append-system-prompt <role> \
   --no-context-files --no-extensions \
   -e /opt/atkbrain/pi/extensions/atkbrain-tools.ts \
   --no-skills --no-builtin-tools
```

三个要点：

- `--mode rpc`：stdin/stdout JSON-lines，不是 HTTP；`{"id":..., "type":"prompt", "message":...}` 启动一次 prompt，等待 `agent_settled` 或 `abort`；
- `--no-builtin-tools` + 唯一扩展 `atkbrain-tools.ts`：Pi 自己的 bash/read/write/grep 全禁，工具调用只能通过扩展把 HTTP 请求发回 Python 后端；
- **进程在池里保活**：每个项目、每个角色（lead / web-exploit / recon 等）复用同一个 Pi 进程；`begin_fresh_session()` 只 abort 上轮 prompt，不杀进程；空闲 worker 才会被回收。

一次 `prompt` 对应 Pi 内部一整段自治执行：模型循环 → tool call → HTTP 回调到 Python → 工具结果回到 Pi → 模型继续，直到 `agent_settled`。因此并发单位是「**Pi 进程 × 一轮 prompt**」，不是「一次 LLM 请求」。

### 1.2 参考项目的四道闸

| 闸 | 管什么 | 参考默认 |
|---|---|---:|
| 项目槽（题间） | 同时有几道题在跑 | CTF 3（cap 20）；红队 5 |
| 本轮角色任务（题内） | 同题同轮并发几个角色 | lead + 默认 2 worker；`pi_per_project=4` |
| Pi 进程闸（OS 级） | 同时活着的 `pi` 进程数 | 全局 `32`（cap 96）；每项目 `4`（cap 8） |
| 复核/一次性查询 | 二次验证、评级、报告、导出 | 不占项目配额，只占全局 32 |

逐项目稳态：1 个 lead + 2 个 worker 共 3 个常驻 Pi；3 个 CTF 槽约 9 个常驻 Pi，加复核/一次性进程；全局硬顶 32。

### 1.3 参考项目并发图

```text
uvicorn / FastAPI（单 Python 进程，单 asyncio 事件循环）
├─ RunManager：ctf_sem=3（项目槽 FIFO，整个 run 持槽到 finally）
│   ├─ run_project_loop(题A) [槽1/3]
│   │    ├─ pi --mode rpc (lead)          ← 常驻进程、独立 LLM client/context
│   │    ├─ pi --mode rpc (web-exploit)   ← 常驻进程
│   │    └─ pi --mode rpc (recon)         ← 常驻进程
│   ├─ run_project_loop(题B) [槽2/3] ...
│   └─ run_project_loop(题C) [槽3/3] ...
├─ 复核 Pi（每 finding × mode，一个独立进程，用完 close）
└─ 一次性 Pi（supervisor / evolve / report / export，用完关闭，只占全局 32）

工具执行不在 Pi 进程内：
Pi 的 extension → HTTP POST /api/projects/{pid}/agent-tools/{name}
              → FastAPI（同一事件循环）→ Python 工具函数 → 结果返回 Pi
```

### 1.4 参考项目值得借鉴与不宜照搬

**值得借鉴：**

- 用 **持久 Pi 进程池**承载会话上下文与 LLM 客户端，避免每一步重新启动 Node/Pi、重新拼整份指令；
- **工具调用回调 Python**：Python 仍拥有工具执行、权限、日志、超时、取消；
- **多级独立硬闸**：项目槽、进程闸、模型配额、复核/一次性查询互不混淆；
- **abort / kill_tree / 心跳/空闲回收**让长任务可治理；
- **专家角色作为会话类型/前缀**存在，不是每次请求临时插一句话；
- 共享状态用唯一键/upsert/事件流承接跨角色协作，不靠对话互传。

**不宜直接照搬：**

- 参考项目同轮 `lead + web-exploit + recon` 拿**同一轮指令并行读写同一张攻击图**；取证题目要求 **solve / verify 严格独立**，verify 不能继承 solve 对话、候选或未验证中间结论；
- 参考项目的工具循环在 Pi 内自治到 `agent_settled`，取证场景仍要求**每个工具回执、来源版本、结果文件可重放、可冻结前审计**；
- 参考项目的 32 Pi 上限、每项目 4 等数值是攻击/CTF 负载标定，取证应基于本机内存、E 盘镜像 IO、DeepSeek 配额重新标定；
- 参考项目“每轮重新拼 instruction + brief + 图摘要”仍会重复输入；取证若走持久 Pi 会话，应把静态前缀（角色 + 专家包 + 工具目录摘要）放会话前缀，只追加新观察，并做上下文压缩，避免回到当前“每轮 14k 输入 tokens”的问题。

---

## 2. 当前 π-forensics 的真实实现

### 2.1 当前数据流（实际代码）

```text
Runtime（单 Python 进程，SQLite 单写者）
  │ prepare(): 加载全部题 row（例如 128 题），expert_routing 逐题计算
  │
  ├─ ThreadPoolExecutor(max_workers = workers)   ← 例如 3
  │    每个被调度步骤 = 一行题目的一个动作/一次模型步骤
  │
  │    model step:
  │      build_prompt(row)                       ← 每轮从结构化状态重建整份 prompt
  │        - 题面/角色、catalog、工具 schema
  │        - control.capabilities/adapters/local_tools(54条)
  │        - control.expert（按题面/artifact_kind 选 1–2 个包，advisory:true）
  │        - 本角色历史回执/观察（按 64KB/42K 字符分级裁剪）
  │      → 启动新 pi.exe（--no-session -p --mode json --no-tools ... --offline）
  │      → 读一个 JSON action；程序回收进程
  │
  │    tool step:
  │      校验 action → 申请工具锁/磁盘锁 → 执行 L2/L3 工具
  │      → 验证并保存回执（raw.json / result.json）→ 更新 row
  │
  │    下一步再次 build_prompt(row)，再起一个新的 pi.exe
  │
  └─ 资源限制：workers / model_slots / tool_slots / disk:physical:1=2
     题窗：所有 128 题同时进入调度池（按优先级轮转）
```

对应代码：

- `ctl/pf_session.py`：`_FLAGS` 固定 `--no-session --no-tools --no-builtin-tools --no-mcp --no-extensions --no-skills --offline`；`PiSession.run()` 每次启动一个 Pi，stdin 传单条 prompt，解析一个 JSON action；
- `ctl/pf_runtime.py`：
  - `Runtime.loop()` 使用 `ThreadPoolExecutor(max_workers=self.workers)`；
  - `Runtime.invoke()` 对模型步骤执行 `text = self.build_prompt(row)` → `self.session.run(text, ...)`；
  - `control()` 每次注入完整 `capabilities/adapters/local_tools` 等；
  - `build_prompt()` 每轮重建上下文并做 4 级 `CONTEXT_STAGES` 裁剪；
  - `workers/model_slots/tool_slots/disk_slots` 都是**步骤资源上限**，没有 session 槽；
- `ctl/pf_experts.py`：
  - 9 个专家知识包（旧 8 条链 + `open_ended`）；
  - `select(spec, kinds, limit=2, reroute)` 按题面关键词 / `artifact_kind` / `route` 选包；
  - `prompt_payload()` 把 guidance、capabilities、`budget_hint`、`verify_profile` 等作为 `control.expert` 注入，`advisory: true`；
  - 仅 `pf_experts.py` 自己读取 `budget_hint`/`verify_profile`，调度器、预算、裁决、验证流程并未消费它们；
  - `pf_runtime.py` 中 `expert_selected += 1` 是**每次 prompt 选择到专家就加一**，不是“启动了多少专家会话/worker”。

### 2.2 当前实际稳态图

```text
                 ┌──────────────────────────────────────────────┐
                 │ Runtime（单主控、SQLite 事件日志/回执/租约）  │
                 └──────────────────┬───────────────────────────┘
                                    │ ThreadPoolExecutor(workers=3)
           ┌────────────────────────┼────────────────────────┐
           ▼                        ▼                        ▼
   [step: Q17 solve]         [step: Q84 verify]        [step: Q120 tool]
           │                        │                        │
           ▼                        ▼                        ▼
  新 pi.exe (--no-session)   新 pi.exe (--no-session)   工具执行 (tool/disk lock)
  整份 build_prompt()        整份 build_prompt()        L2/L3/Python/LC
           │                        │                        │
           └──────────► JSON action / 工具回执写 SQLite ◄────┘
                                    │
                  下一 step 再起一个新 pi.exe，重新 build_prompt()

专家：pf_experts.select(题面/artifact_kind) → 每次 build_prompt 注入 control.expert
     （不是绑定到 worker/session；budget_hint/verify_profile 不参与调度）
```

### 2.3 当前实现的问题（真实全卷运行暴露）

最近百题级综合评测集 2,833 次模型调用、约 large-scale tokens，约 14k 输入 tokens/调用、cacheRead/Write=0，平均输出约 1k tokens/调用）：

| 现象 | 实测（大致） | 根因 |
|---|---:|---|
| 输入 token 大 | 第二轮 1,633 次调用、large-scale tokens；平均输入 ~14k tokens/次；`cacheRead/cacheWrite=0` | 每步新建 Pi、每轮重建并重发完整前缀：系统指令、工具 schema、capabilities/adapters、54 条 local_tools、专家、catalog、历史回执；上下文几乎顶到 42,000 字符上限（`context_trims` 3,025） |
| 单步速率低 | 第二轮 90 分钟 1,633 次调用 ≈ 18.1 次/分钟；模型 p50 5.07s / p95 18.12s | 3 个 model slots；工具/磁盘排队高（`tool_wait_s` 累计 159,583s）；默认 `disk:physical:1=2`；大量 `run_python` staging；`content-io` 7.5GB |
| 无效/重复开销 | `replans=208`、`duplicates=193`、`tool:error=93`、`retries=34`；第二步大量 `abstained_no_progress` | 128 题同时进入调度池轮转、无 session 局部性、题面/专家无预算差异；工具 I/O 阻塞模型步骤；模型反复探索 |
| 专家名不副实 | `expert_routing` 有每题选择，但每轮只是 `control.expert` 文本；`expert_selected` 随 prompt 累加；`budget_hint`/`verify_profile` 不生效 | 只实现了“知识提示注入”，未实现设计文档 §4.6 的“专家决定知识起点、预算、验证严格度”；没有专家绑定的 session/worker |
| 并发只分四类槽 | `workers/model_slots/tool_slots/disks`，无 session/Pi 进程槽 | 没有长驻会话概念，无法按会话计内存/上下文/回收；不能像参考项目一样对 Pi 进程做 OS 级硬闸和背压 |

### 2.4 这算不算“之前设计与现在实现的问题”？

要分两层看：

1. **L1/§12.5 的无状态单轮是设计文档明确选择的**：  
   `docs/PROJECT-FRAMEWORK-DESIGN.md` L1 写“每次模型调用是独立单轮进程，会话历史只来自结构化记录，不来自聊天回放”；§12.5 写“Agent 的记忆不依赖模型会话上下文而是落盘结构化状态”。它的收益是：可审计、可重放、checkpoint/恢复、solve/verify 隔离、防止旧会话污染和上下文无限膨胀。  
   所以当前现象不是偶然 bug，而是这个选择的直接代价：**把“上下文”换成了每轮程序拼装的完整 prompt；去掉了会话缓存和对话局部性。**

2. **专家与并发部分则确实是设计目标未实现/偏差**：  
   - §4.6 要求专家分配真正影响“知识、预算、验证”，但当前只注入 advisory 文本；  
   - §3 要求按维度分池，但缺少 session/Pi 进程槽，实际变成了 128 题在共享线程池里轮转；  
   - 旧版命名 Pi 会话 / 专家链被整体抛弃，换成无会话 JSON 单步后，没有补回“有界持久 session + 专家绑定”的层。

目标设计正是要把两者合并：**保留程序主控与结构化证据，补回有界持久会话池、专家绑定的 session worker、以及独立的多维硬闸。**

---

## 3. 取证智能体目标架构

### 3.1 六条核心原则

1. **程序独占事实**：SQLite 事务日志、回执、来源哈希、候选、盲验、冻结、评分仍是唯一权威；Pi 会话上下文只是推理缓存，不是证据。
2. **一个 session worker = 一个受控 Pi 角色会话**：`(task_id, qid, role, expert_id, attempt/epoch)` 绑定一个 Pi 语句/进程；会话内复用上下文和专家前缀。
3. **solve / verify 绝不共享会话**：verify 使用全新独立 session/进程，不接收 solve 的对话历史、候选和未验证结论；从原题、授权检材和自己的回执独立重算。
4. **专家绑定会话，且真正起作用**：专家包影响会话前缀知识、默认预算档案、验证策略、能力预检；仍不限制工具池（不是白名单），`open_ended` 永远可用。
5. **多维硬闸独立**：任务槽、活跃题窗、角色会话/Pi 进程槽、模型请求槽、工具/磁盘槽、复核/一次性槽分开计数，全有或全无申请，不跨阶段持锁。
6. **上下文有界且可恢复**：静态前缀（角色/专家/工具目录摘要）在 session 生命周期内保留；只追加新观察；达到 token/字符阈值触发压缩/摘要/rebuild；崩溃或 sleep 后从 SQLite checkpoint 重建，不靠会话“记得”。

### 3.2 目标架构总图

```text
┌─────────────────────────── Python Coordinator / Runtime（单写者）────────────────────────────┐
│  Task/Question DAG │ Budget/Cost │ Journal(SQLite WAL) │ Evidence/Receipt Store │ Replay/Audit │
│  Expert Router     │ Session Manager │ Gatekeeper      │ Tool Gateway          │ Adjudicator  │
└───────┬────────────────────┬───────────────────┬───────────────────────┬───────────────────┘
        │ route + preflight   │ spawn/reuse/abort │ acquire gates/leases  │ callback receipts
        ▼                     ▼                   ▼                       ▼
  Expert Packages        Gate Table            Session Pools          Python Tool Gateway
  (8 chains+open_ended)  task_slots            solve:  N 个 Pi RPC     L2 Evidence/LC mounts
        │                question_window       verify: M 个 Pi RPC    L3 Adapters (fixed argv)
        │                session/Pi gates      review/oneshot: 临时   run_python/run_command
        │                model_slots(AIMD)     idle eviction          receipts/raw.bin/result.json
        ▼                tool/disk/source      │                       │
  Expert bound to        (all-or-none)         ▼                       │
  session prefix                              Pi sessions ──── tool callback ─┘
                                              (--mode rpc + tools extension)
                                              solve/verify pools 物理隔离
        ▲                                         │
        └──────────── durable checkpoint/status ◄─┘（进程崩溃/停止/压缩后从 SQLite 重建）
```

### 3.3 一次题目的生命周期时序

```text
Question ready（依赖已满足、预算已授予、检材版本已确定）
   │
   ▼
ExpertRouter.route(spec, artifact_kinds, route, capability_inventory)
   ├─ 选出 1 个主专家（可带 1 个 fallback）；无命中 → open_ended
   ├─ fan-out 能力预检：capability_requires 缺失 → request_capability/Broker；不直接弃答
   └─ 写入 session 路由元数据 + expert prefix（advisory，不裁剪工具池）
   │
   ▼
Gatekeeper.acquire(task_slot/question_window/solve_session_slot + model_slot...)
   │  全有或全无；拿不到进 FIFO；启动/复用持久 Pi RPC 进程
   ▼
Solve Session（bind expert A, role=solve）
   │  静态前缀：system + role + expert guidance + compact tool catalog
   │  动态 append：工具回执摘要 / 新观察；达到阈值 → 压缩 / checkpoint / reset
   │  Pi 内模型↔工具循环；每次 tool call 经 HTTP/RPC 回调 Python ToolGateway
   │  Python 执行授权工具 → 校验 →  receipts/evidence → 有界 observation 返回 Pi
   │  budget_profile/cost/time/tool count 由 Python 监控；超限 abort → abstain/closing
   ├─ Pi 产出 candidate(answer, confidence, evidence, alternatives, artifact, reason)
   │      → 程序密封候选（candidate_hash），关 solve session / 释放 solve 槽
   └─ 或 abstain(gap, reason) → 终态 insufficient，释放所有资源
   │
   ▼
Verify Session（全新独立 session/进程，role=verify；绝不共享 solve 会话/候选/聊天历史）
   │  同样从原题 + 原件/检材 + 自己的工具回执独立执行；使用同一个 verify_profile 但独立预算
   │  生成独立 result.json/回执 → 与候选答案/证据分别封存
   ▼
Program Adjudication（pf_reason.decide）
   ├─ 检查双方独立回执、来源版本、引用范围、格式、confidence、alternatives
   ├─ replay/audit：按原文重放内容回执（冻结前），失败 → insufficient/conflict
   ├─ 可选 review/adversarial 一次性 session（不占项目 solve 配额，占全局复核槽）
   └─ verified → freeze.json + evidence-index；否则 conflict / insufficient / failed
        │
        └─ handoff / reroute：归档旧 session，释放 expert 绑定；新 expert 新 session（记录 lineage）
```

### 3.4 会话类型与隔离

| 会话类型 | key / 生命周期 | 可见上下文与工作区 | 并发归属 |
|---|---|---|---|
| `solve` 板块共享 session（默认 `--block-sessions`） | `blk:<subblock_id>`（由 `blocks.json` 自动按 ≤6 题切分子块，支持 `--no-block-sessions` 退回单题会话） | 同子块内同源题按序复用同一热 Pi RPC 进程、KV-Cache 前缀与共享 `sessions/block_<sb>/work/scratch/`；切换焦点题时通过紧凑 `block_switch` 帧注入新题面并禁止引用前题 `call_id`；单题 `rows[qid]` 与 `result.json` 回执仍严格按题落库 | 每个子块同时至多 1 题活跃（天然铺开不同子块并发）+ 占题目窗 + `session_slots` + 全局 Pi 闸 |
| `verify` 独立 session | `(task, qid, role='verify', expert, verify_profile, attempt)`；由程序在 solve 密封 candidate 后新建 | 独立 Pi 进程与独立 `scratch/`，从原题+原件+自己的回执重建；**严禁**继承 solve 对话、candidate、代码、摘要或推理。默认 `--verify-mode directed` 仅在 `control.verify_source_hints` 中提供 solve 访问过的只读检材源与镜像路径提示（`--verify-mode blind` 可关闭路径提示） | 独立 verify 池（`solve_sweep`/`verify_sweep` 阶段按单角色占满 `session_slots`）+ 全局 Pi 闸 |
| `review` / adversarial | 每个 finding/candidate × mode 一次性 session | 只读候选+指定证据；不自改答案，只产出审查报告供裁决参考 | 不占 per-task solve 配额，占全局复核/一次性槽 |
| `oneshot` | supervisor/蒸馏/报告/导出/query_text | 按需单次 prompt，无项目上下文 | 临时 Pi，用完关闭，只占全局上限 |
| `handoff` / `reopen` 独立 session | 同一 qid，`attempt >= 1`（自动脱离板块共享句柄） | 从 SQLite 持久摘要 + 新专家知识（通常 `open_ended`）重建，独立单题工作区与 `scratch/`，旧 session 归档 | 释放旧 session 槽，获取新槽；记录 lineage 与 `reopen_history` |

关键不变量：

- **`solve` / `verify` 会话永远不能复用同一 Pi 进程、同一对话前缀、同一 `scratch/` 或同一 `session_id`**；
- `verify` 绝不读取 `solve` 的候选答案、脚本代码或推理文本；`directed` 模式只允许传递只读检材路径提示，`read_ref` 亦严格限制只能读取当前 `(qid, role)` 自己的回执；
- 同子块共享仅限 `solve` 阶段 `attempt == 0`，一旦遇到 `handoff` 或 `reopen` 自动解绑为单题独立会话；子块内所有同胞题解完后立即回收热进程；
- 持久会话是可丢弃的加速层：进程崩溃、超时、停止后，从 SQLite checkpoint + 结构化回执重建新会话，不改变 `verified` / `verified_light` / `candidate` 语义。

### 3.5 并发硬闸设计（取证版）

参考项目四道闸的取证扩展版：**六类资源闸 + 两层逻辑调度**。

| 层 | 建议参数（起点，须实测） | 管什么 / 行为 |
|---|---|---|
| ① 任务/案件槽 `task_slots` | 重全卷默认 **1**（轻型题可 2–3，FIFO） | 同时活跃的 task 数；防止两份全卷同时抢同一模型/磁盘/LC（之前综合取证评测/多源评测同跑时，多源评测 2 slots 实际拿不到资源、白耗 90 分钟预算） |
| ② 活跃题窗 `question_window` | 每 task **6–12**（默认 8） | 同时处于求解/验证窗口的题数；依赖 DAG 满足才进窗；防止 128 题全入池导致 tool 队列和上下文抖动 |
| ③ 角色会话/Pi 闸 `session_slots` + `pi_max_live` | 全局 Pi 活进程 **16–24（硬顶 ≤32）**；每 task solve **4–6**，verify **2–4（单独保留）**，review/oneshot 共享全局 **4–8** | 同时活着的 Pi RPC 子进程；按 `(task,role,expert)` 复用/空闲回收；参考项目思路：项目配额只算 solve/verify 主角色，复核/一次性不占项目配额但仍占全局上限；超时/挂起通过 stdin abort + kill_tree |
| ④ 模型请求槽 `model_slots` | 每 `(provider, model, credential)` 起始 **3–6**，AIMD 自适应；全局共享 | 真正在途 LLM 请求并发（RPM/TPM 约束）。与 Pi 进程槽分离：有很多 Pi 会话不等于同时打很多 API；429 窗口减半并冷却，成功后恢复；要求 429<1%、p95<2×p50 |
| ⑤ 工具执行槽 `tool_slots` | 重型内存/镜像工具 **2–4**；轻 CLI **4–8**，按工具类型分桶 | 工具回调并发；run_python/run_command 的 staging/输出限额；长工具异步票据，不占空等模型槽 |
| ⑥ 磁盘/检材槽 `disk_group_slots` + source locks | 每物理盘（E:）**2–4**（需按 `st_dev` 标定）；每 image/version：1 个索引 builder；LC 常驻 session/只读 mount keeper，多读者共享；staging 内容哈希缓存 | 物理盘寻道/吞吐；同一镜像/派生版本只建一次；按 `(source, version)` 锁；重复 staging（如 IMG-WIN-01/SYSTEM）缓存/去重，避免 7.5GB 工作目录膨胀 |
| 复核/一次性槽 | 参考项目式独立桶：全局 **4–8**（与大 Pi 总闸共享上限） | verify/audit/review/query_text；防止 solve 占满后无验证容量；不占项目 solve 配额 |

**逻辑调度（不占物理槽，但决定顺序）：**

- **双模式自适应调度（`--schedule-policy auto|pipelined|solve_first`）**：离线/低并发（`local` 或 `model_slots <= 3`）默认 `solve_first`（`solve_sweep` 阶段全并发扫完一遍全卷并立即释放 `drafted` 题窗，进入 `verify_sweep` 或最后 35% 预算窗口后集中复算）；在线高并发默认 `pipelined` 交错流水线；单角色扫描阶段 `_role_limits()` 自动将全量 `session_slots` 释放给活跃角色。
- **板块均衡准入与热句柄优先接续**：题窗优先铺开不同子板块并发，每个子板块同时至多 1 题在解；当某子板块已有热 `blk:<sb>` 句柄且当前空闲时，优先准入该子板块的下一道同胞题以最大化 KV-Cache 与 `scratch/` 复用。
- **两梯队终态与空闲回炉池（`--reopen-limit`）**：主扫 `pending`/`drafted` 清空且槽位空闲时，自动按 `blocked(有候选) → insufficient → conflict → 瞬态 failed → verified_light(冲刺升级 L3)` 优先级回炉攻坚；瞬态故障（`pi_error/timeout/rate_limited`）统一执行指数退避（1.5s–30s 并尊重 `retry_after`）。
- 题级 DAG `deps` 与优先级：单题公平份额与硬帽（≤全局 15%）防止兔子洞；`soft_cost` 仅发 `control.budget_warning` 软收敛提醒，`hard_cost` 才硬截断并保留格式修正宽限；模型/工具/磁盘槽“全有或全无申请、不跨阶段持有”，槽位用满时 FIFO/背压。

### 3.6 专家绑定与会话路由

#### 3.6.1 专家包结构（扩展当前 `pf_experts.py`）

```json
{
  "expert_id": "server_db",
  "input_types": ["sqlite_db", "csv_table", "json_data", "text"],
  "route_keywords": ["服务器", "数据库", "订单", "字段"],
  "capability_requires": ["records", "run_python"],
  "guidance": {"入口判断": "...", "主路径": "...", "分支": "...", "陷阱": "...", "自检": "..."},
  "exit_conditions": "证据不足/假设不符时列出缺口并 handoff/open_ended",
  "budget_profile": {"soft_cost": 40, "hard_cost": 120, "max_tool_calls": 60, "max_session_minutes": 20},
  "verify_profile": "independent_recompute | deterministic | cross_source | time_normalized | adaptive",
  "tool_preferences": ["sqlite3", "pandas", "run_python"],
  "advisory": true
}
```

`tool_preferences` 只是排序/建议，不是白名单；完整可用工具/适配器仍通过能力清单与 `request_capability` 暴露。

#### 3.6.2 路由与绑定规则

1. **课前确定性路由**：`pf_understand` + `question-specs` + 检材 `artifact_kind` 生成 `intent.route`；`pf_experts.select(spec, kinds, reroute)` 选 1 个主专家（必要时最多 1 个辅助建议）。
2. **创建 session 时一次性绑定**：
   `session = {session_id, task_id, qid, role, expert_id, expert_version, verify_profile, budget_profile, process_epoch}`
   同时写 `session-routing.json` / SQLite 表，GUI 可见；
   `expert_routing` 不再只是题级记录，而是 **session 级绑定记录**。
3. **专家对会话的三件实事**（落实设计 §4.6）：
   - **知识**：把该专家 guidance（入口判断/主路径/分支/陷阱/退出条款）写入该 session 的静态前缀，只在 session 启动/重建时注入一次；
   - **预算**：`budget_profile` 用来初始化该题/该 session 的 `cost_budget`、`max_tool_calls`、墙钟/Token 上限；允许通过 `request_budget` 在全局公平额度内追加；`hard_cost` 触发 closing/abort；
   - **验证**：`verify_profile` 映射到 verify session 的验证策略与 `pf_reason.decide` 的附加检查（例如时间归一化、跨源来源族、独立复算、格式检查）；`capability_requires` 启动前先走 Capability Broker 检查/申请，缺失则记录可恢复缺口而非默默弃答。
4. **handoff / reroute**：
   - 当前 session seal/abandon，记录 `handoff` 事件和 lineage；
   - 释放旧 session 槽；创建新 session 绑定新专家（通常 `open_ended` 或目标专家）；
   - 不把旧专家的对话文本带入新专家会话；只传结构化摘要/回执引用（若需要），防止专家提示互相污染。
5. **指标替换**：
   不用每 prompt 累加的 `expert_selected`；改为按 session 统计：
   `sessions_by_expert`、`live_sessions_by_expert`、`session_settled_by_expert`、`candidates_by_expert`、`verified_by_expert`、`expert_tokens`、`handoffs`。

#### 3.6.3 专家与并发的关系图

```text
                       Task slot (1)
                            │
                 Question window (e.g. 8)
          ┌─────────────────┼───────────────────┐
          ▼                 ▼                   ▼
  solve session(s)   verify session(s)   review/oneshot bucket
  expert A / expert B  expert A' (+verify_profile)  per-candidate
          │                 │
          └──── 共享全局 Pi 进程闸 pi_max_live（16–24）──┘
                            │
               每个活跃 session ≤1 在途 LLM 请求
                            │
         全局 model_slots（per provider/model，AIMD 3–6）
                            │
   每个 tool callback → tool_slots + disk_group_slots + source/version lock
```

> 专家不直接“拥有工具白名单”；它拥有的是**会话前缀知识 + 默认预算档案 + 验证策略**，工具池仍全量可见。

### 3.7 上下文、状态与 token 治理

#### 3.7.1 两层状态分离

```text
DURABLE（SQLite + Evidence Store，唯一真值）            EPHEMERAL（每个 Pi session 进程）
┌────────────────────────────────────────────┐          ┌──────────────────────────────────┐
│ task/question/DAG/versions/leases          │          │ 静态前缀：system/role/expert/    │
│ receipts(raw/sha/locator/source_sha256)    │  ──────► │ compact tool catalog (只注入一次)│
│ candidate/verify/decision/frozen           │          │ 对话历史 / 当前假设 / 工具观察   │
│ events/ budgets/ session metadata/checkpoint│ ◄────── │ append-only observations         │
│ evidence-index / derived-ledger             │ restart  │ compaction / token accounting     │
└────────────────────────────────────────────┘ rebuild  └──────────────────────────────────┘
         ▲  abort/stop/crash → checkpoint summary（结构化摘要 + 回执引用）
         └──────────── 会话是可丢弃加速层，可从 DURABLE 重建
```

#### 3.7.2 上下文规则（文件指针化 + 持久 `scratch/` + 主动折叠）

- **静态索引落盘与前缀瘦身（在线/离线通用，详见 `PROJECT-FRAMEWORK-DESIGN.md` §12.5）**：`Runtime.prepare()` 写出只读 `meta/tools_index.json` 与 `meta/image_trees.json`（每镜像首次只读预扫 2–3 层目录树并缓存）。`rpc`/`rpc-tools` 首轮仅内联**精炼协议头（~1.8k 字符，严禁落盘以免引导悖论）+ 本题实际授权工具（`CONTENT_TOOLS`，隔离 12 个旧 `media.tools` 与跨源无关 `catalog`）+ 1 行适配器 ID 名单**，将重型 `capabilities`/`local_tools`/适配器参数表指针化到 `PF_META_DIR/tools_index.json`，首轮 Prompt 稳定压在 `11k–12k 字符`（≈5.5k tokens）；后续仅追加增量观察或 `block_switch` 切题帧；
- **持久跨步工作区 `scratch/` 与只读回溯 `read_ref`**：每次 `run_python`/`run_command` 挂载同会话持久 `scratch/`（`PF_SCRATCH_DIR` + `inputs/manifest.json` 同步暴露只读 `mounted_roots` 与 `meta_dir`），支持多阶段取证复用中间产物并记录前后快照哈希供重放；大回执只向模型传有界摘要 + `call_id`，模型可用只读 `read_ref(call_id, offset, limit, query)` 按需翻看或按关键词检索当前角色历史 `raw.json`；
- **单轮复合执行 `{"batch": [...]}`**：单轮支持提交 1~6 个工具调用并一次性取回全部回执卡片，显著减少单步单工具来回往返导致的 Prompt 重复与等待延迟；
- **主动上下文折叠压缩（`SessionManager.maybe_compact()`）**：基于每轮真实 `input + cacheRead + cacheWrite` 用量与轮数双触发（在线 1M 窗口 CLI 默认 `64k` 软阈保 KV-Cache、深度复杂题可调至 `128k` 提升跨步工作记忆连贯性；离线小窗口按 `contextWindow × 65%` 动态计算；板块共享句柄容量扩至 10 题、轮数阈值自动放宽至 ≥16）。触发时优先调用同进程 `new_session()` 无损清空对话（不重启进程、不计失败/handoff），下轮从 SQLite 持久化回执重建精简上下文（保留最近 6 条完整观察，更早回执折叠为含精简 `args` 的单行摘要，避免重复执行工具）；
- **验证分级与严格隔离**：`verify` 永远是全新隔离进程与独立 `scratch/`；裁决层 `pf_reason.decide()` 输出程序化 `confidence_pct`（0–99%）与四级终态（`verified` L3 90–99% / `verified_light` L2 75–89% / `insufficient` L1 40–74% / `conflict` L0 0–39%），`frozen.json` 将 L3 `answers` 与 L2 `light_answers` 严格分栏。

#### 3.7.3 从参考项目借鉴的"一轮 prompt / 多步工具"协议

长期目标：让 Pi 在一次 prompt 内跑“模型→工具回调→模型→…→最终答案/abstain”，直到 `agent_settled`；程序在回调层做授权、证据、预算、取消。这样：

- 一次 prompt 覆盖多个工具步，减少模型调用次数和重复输入；
- 静态前缀/工具扩展 schema 只在会话开始加载；
- 模型工具调用继续由 Python ToolGateway 执行（不是 Pi 内置 bash），每次回调仍写 receipt，可 replay/audit/freeze；
- 计时/预算由 `control` 之外的回调计数与 Pi stream usage 共同跟踪；超时 abort（stdin）或 job 对象 kill tree。

可分两阶段迁移：

- **阶段 1（低风险）**：保持现有一动作一响应的 JSON action 语义，但把 `PiSession` 改为 RPC 持久会话池 + 会话绑定专家/预算；只追加新观察，不每轮重建完整 prompt；先降低 token 和会话管理问题。
- **阶段 2（目标）**：引入取证工具 extension + HTTP/local callback gateway；Pi 内多步自治循环，程序只管理会话、闸、回调与证据；达到参考项目的进程/会话并发收益。

### 3.8 会话/证据相关表（建议 schema）

```sql
sessions(
  session_id TEXT PRIMARY KEY,        -- 随机/哈希，含 epoch
  task_id TEXT NOT NULL,
  qid TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('solve','verify','review','oneshot')),
  expert_id TEXT NOT NULL,
  expert_version TEXT,
  verify_profile TEXT,
  process_epoch TEXT,
  pid INTEGER,
  state TEXT CHECK(state IN
    ('queued','starting','active','settling','settled','suspended','dead','closed')),
  parent_session_id TEXT,             -- handoff/retry lineage
  created_at REAL, last_heartbeat REAL,
  prompt_tokens INTEGER, completion_tokens INTEGER,
  tool_calls INTEGER, cost_units REAL,
  checkpoint_ref TEXT, abort_reason TEXT
);

events(session_id TEXT, phase TEXT, kind TEXT, ...);   -- 现有 events 增加 session 维度
session_routing(session_id TEXT PRIMARY KEY, route TEXT, selected_experts JSON,
                reason TEXT, advisory INTEGER, created_at REAL);
```

Pi 进程本身不写数据库；只有主控与 ToolGateway 在单写者事务内写。每个 session worker 有独立的 `work`/`content-io/<role>/<session_id>` 目录，避免 staging 目录互相覆盖；大文件 inputs 可按 `(source_sha256,locator)` 共享只读缓存并基于引用计数清理。

### 3.9 取消、恢复与治理

- **单主控 owner.lock**：只允许一个 Runtime 写任务状态；
- **会话租约**：`(process_epoch, revision)`；迟到回调/旧 session 结果拒收；
- **abort 协议**：先向 Pi stdin 发 `abort`，等待 settled/宽限；超时由 Job Object kill 进程树；回收后释放模型/工具/会话槽；
- **崩溃恢复**：启动时标记 `state='starting/active'` 但心跳过期的 session 为 `dead`；不信任旧对话，从 SQLite checkpoint 重建（保持 verified/candidate/conflict 语义）；careful: verify 未完成也必须从原题重新启动全新 verify session；
- **空闲回收**：worker 级 `idle_timeout`（如 180s/2 轮无工具调用）；空闲时保存 checkpoint 摘要后关闭进程，后续按需重建；
- **停止/预算耗尽**：主控先停止派发新 session；对在途会话发 `abort`/kill；未终态题写 `checkpoint=true`，不把未完成当失败/证据不足；最终只在全部终态（或显式停止后）执行 freeze；
- **安全**：Pi 以 `--offline --no-builtin-tools --no-mcp --no-extensions` + 唯一受控工具 extension 启动；工具回调必须做 task/session 鉴权、来源范围校验、路径不回传；不允许模型改 SQLite/evidence/frozen；`run_python`/`run_command` 仍按现有非 OS 沙箱边界明确记录。

### 3.10 可观测性（GUI/CLI）

新增/替换 metrics：

| 指标 | 含义 |
|---|---|
| `live_sessions_by_role/ by_expert` | 当前活跃 Pi 会话数（不是 prompt 次数） |
| `pi_live_total`, `pi_spawn_total`, `pi_reap_total` | 进程闸压力、启动/回收 |
| `model_inflight`, `provider_window`, `rate_429` | 模型请求槽与 AIMD 窗口 |
| `session_input_tokens`, `session_output_tokens`, `prompt_cache_hit`, `avg_tokens_per_call` | token 账本与缓存效果 |
| `tool_wait_s`, `disk_wait_s`, `queue_wait_s` | 工具/磁盘/准入排队 |
| `candidates_by_expert`, `verified_by_expert`, `handoffs`, `abstain_by_gap` | 专家质量与路由效果 |
| `goodput_candidates_per_min`, `verified_per_hour`, `cost_per_verified` | 最终效率指标（替代“调用数/分钟”） |

GUI 题目面应展示：`qid / role / expert_id / session_id / state / 当前 phase / 最近工具回执 / token 与预算 / 是否 verify 隔离 / checkpoint`。

### 3.11 验收标准

1. **隔离硬门槛**：任意时刻 solve 与 verify 的 session_id、Pi 进程、对话前缀、工作目录互不共享；verify 独立 session 不得读到 solve 候选/对话（用测试注入检查）；跨角色无法复用旧 session 槽结果。
2. **专家真实绑定**：每个活跃 session 有唯一 `expert_id` 与 `expert-routing` 记录；`budget_profile` 生效到预算初始化/关闭，`verify_profile` 改变验证任务配置；`handoff` 产生新 session + lineage，事件可审计。
3. **资源不超卖**：并发/压测下 `live_sessions ≥ sessions 配额`、`model_inflight ≥ model_slots`、磁盘/工具/工具回调并发都不超过各硬闸；背压不静默超卖；超时进程被回收。
4. **故障恢复**：kill 任意 Pi session/coordinator 重启后，verified/candidate/insufficient 语义与冻结结果保持；未完成题续跑不重复产生旧内容/不丢 checkpoint；旧 session 回调被租约拒绝。
5. **上下文/token**：记录 `per-session prompt tokens`、`cacheRead/cacheWrite`、context high-water、compaction 次数；目标是把每次工具步重复输入从当前 ~14k 大幅降下来（以优化前后同卷同预算 A/B 实测判定），同时保持 `context_limits=0` 和 0 静默截断。
6. **端到端回归**：合成数据下验证 solve→candidate→独立 verify→decide→freeze/replay；离线统一验收通过；真实模型小切片（如 Q73 单题 / IMG-MEDIA-01 截图片段）确认 token/吞吐/正确性不退化。

### 3.12 落地顺序（建议）

| 阶段 | 内容 | 验收 |
|---|---|---|
| P0 ✅ | 已加 `session_id`/专家 session 绑定、`question_window`、`session_slots`/`verify_slots`、`budget_profile`/`verify_profile` 接入、session 指标；legacy JSON action 兼容 | 新增 `pf_concurrency` 测试通过；离线验收 239 项通过 |
| P1 ✅ | 已实现 `pf_session_manager.py` + `pf_rpc.py`：Pi RPC 持久进程、full/增量 prompt、abort/timeout/Job kill、空闲回收、solve/verify 独立会话池与重启全量重建 | `pf_concurrency` 测试；真实 DeepSeek RPC 合成单题 verified；cacheRead 明显复用 |
| P2 ✅（opt-in） | 已实现 `pf_tool_gateway.py` + `pi_forensics_extension.ts`，`--session-mode rpc-tools` 下 Pi 原生工具循环回调 Python ToolGateway；回调回执并入证据与重放；GUI 显示 session worker 表 | `pf_concurrency` 端到端回调合成测试；真实 DeepSeek `rpc-tools` 合成单题 verified（9 调用/5 回调） |

### 3.13 风险与边界

- **持久会话并非“无限记忆”**：必须有 token/context 上限、压缩和 checkpoint；否则会重新出现旧版 100K+ 上下文膨胀、跨轮串味和不可复现；
- **专家是建议不是能力白名单**：专家包 `capability_requires` 缺失走申请，不阻断已登记工具；`open_ended` 永远可用；
- **回调权限**：工具 extension 必须严格按 session/task 鉴权，不能把任意命令/宿主路径暴露给 Pi 模型；`run_python` 边界沿用现有设计；
- **数值需要实测**：`question_window=8`、`pi_max_live=16–24`、`model_slots=3–6`、磁盘 2–4、verify 预留 2–4 都是起始建议，应按 `goodput`、429 率、p95 延迟、内存/磁盘水位阶梯标定，不能当既定最优；
- **参考项目差异**：攻击/CTF 允许“lead+workers 同轮共享图并行试错”，取证必须保留严格盲验、来源版本、独立 `result.json`/回执重放；不能为了并发牺牲证据独立性。

---

## 4. 在 L0–L9 分层中的归属

**总体主归属：L1「Agent 运行时」**（Pi 会话/进程池、上下文预算、会话绑定、事件流与回收）。  
但它是一项跨层设计：**资源闸与租约在 L0，知识与预算在 L5/L6，工具回调在 L3，证据在 L4，盲验与裁决在 L7**。不能把会话管理、资源配额、专家策略和证据裁决全塞进 `pf_runtime.py` 一个类里。

### 4.1 分层归属表

| 本设计元素 | 主归属层 | 协同层 | 具体落点/说明 |
|---|---|---|---|
| Pi RPC 持久进程池、SessionManager、session 生命周期、心跳/abort/kill/空闲回收 | **L1 Agent 运行时** | L0 提供 permit/租约/恢复 | `pf_session.py` 升级/拆出 `pf_session_manager.py`；会话 `(task,qid,role,expert)` 的上下文、压缩、checkpoint 重建都在 L1 |
| solve/verify 会话池物理隔离、verify 新建全新会话 | **L1 Agent 运行时** | L6 角色定义、L7 盲验语义 | L1 只保证“进程/上下文不共享”；verify 不得读 solve 候选的语义由 L7 校验 |
| 会话静态前缀（system/role/expert/工具摘要）、append-only 观察、token 账本、compaction/context budget | **L1 Agent 运行时** | L6 提供专家 guidance；L3 提供工具目录 | 替代当前每轮 `build_prompt` 重建整份 prompt |
| 任务/案件槽、活跃题窗执行、角色会话/Pi 进程闸、模型请求槽 AIMD、工具/磁盘/检材槽、复核/一次性槽、全有或全无申请、租约、取消、检查点 | **L0 控制内核** | L5 决定题窗/DAG/优先级；L2/L3 申报检材/工具资源 | 扩展 `pf_store.Pool`/`pf_runtime` 调度层为独立 gatekeeper；硬闸不放在 Pi 会话里 |
| 题目 DAG、依赖就绪、优先级、公平份额、`question_window` 策略、`budget_profile` 到预算的换算 | **L5 规划层** | L0 执行配额、L1 执行会话预算、L6 专家声明 | `pf_understand.py` + `pf_experts.py` 路由与 `QuestionSpec`/预算策略衔接；`budget_hint` 必须在这里被消费 |
| 专家包定义（知识/退出条款/`capability_requires`/`budget_profile`/`verify_profile`）、按题选主专家、`handoff` 换道 | **L5 规划层 + L6 Agent 层** | L1 建立会话绑定时记录；L7 消费 `verify_profile` | `pf_experts.py` 保持知识包与路由；L6 的 Solver/Verifier/Explorer/open_ended 是会话角色；session 级绑定由 L1/L0 持久化 |
| 工具 extension / 回调网关（Pi 进程 → HTTP 回调 Python 执行已登记工具、权限校验、回执） | **L3 能力层** | L1 会话客户端负责转发；L2 检材访问；L4 回执落盘 | 新 `pf_tool_gateway` 暴露现有 `pf_media`/`pf_content_io`/`pf_adapters` 工具；`--no-builtin-tools`，Pi 不直接执行工具 |
| 检材来源版本、LC 只读会话/挂载 keeper、共享只读缓存、派生账本、staging 去重 | **L2 检材层** | L0 磁盘/来源锁；L4 来源版本 | 保持当前 `pf_content`/`lc_bridge`/`pf_bridge`；将 per-session work 与共享只读 cache 分开 |
| 证据卡、事实/回执存储、来源族、负知识账本、可撤销版本 | **L4 证据层** | L1 只写回执句柄；L7 读取裁决 | 会话对话不是事实源；工具回调生成的回执进入 L4，`frozen.json` 仍由程序产生 |
| 盲验流程、来源/时间/格式检查、`decide`、freeze、评分审计 | **L7 验证与裁决** | L1 创建独立 verify session；L6 提供 Verifier 角色；L5/L6 的 `verify_profile` 在此生效 | `pf_reason.py`/`pf_eval.py` 保留独立裁决；不要因持久会话破坏盲验隔离 |
| GUI 会话/闸/令牌视图、状态指标、运行手册 | **L9 交互层** | L8 评价指标 | GUI 展示 `session_id/role/expert/state/token/budget/gate occupancy`，不是会话所有者 |

### 4.2 分层图解

```text
┌──────────────────────────────────────────────────────────────────────────┐
│ L9 交互层   GUI/CLI：会话视图、专家/角色、闸占用、token/预算、排队状态      │
├──────────────────────────────────────────────────────────────────────────┤
│ L8 评价层   隔离评分 / 配对对照 / 成本-吞吐-goodput 指标                  │
├──────────────────────────────────────────────────────────────────────────┤
│ L7 验证与裁决  盲验流程、verify_profile 执行、来源/时间/复算、decide、冻结 │
├──────────────────────────────────────────────────────────────────────────┤
│ L6 Agent 层  Solver / Verifier / Explorer / open_ended 角色             │
│              专家 guidance 写入 session 静态前缀（advisory，不是白名单）   │
├──────────────────────────────────────────────────────────────────────────┤
│ L5 规划层    QuestionSpec / DAG / 活跃题窗策略 / 优先级 / 预算档案分配     │
│              pf_experts 路由：选 1 主专家 + fallback；capability 预检      │
├──────────────────────────────────────────────────────────────────────────┤
│ L4 证据层    Evidence Card / 回执与来源版本 / Fact Graph / 负知识账本      │
│              ← 工具回调的原始结果/摘要在这里落盘，不进入“事实=会话文本”    │
├──────────────────────────────────────────────────────────────────────────┤
│ L3 能力层    工具注册表 / 适配器 / 自由执行 / 能力发现 / Tool Gateway     │
│              Pi extension → HTTP/RPC 回调 Python 工具执行                  │
├──────────────────────────────────────────────────────────────────────────┤
│ L2 检材层    Media Service / LovelyCarve 只读会话与挂载 / 共享只读缓存    │
├──────────────────────────────────────────────────────────────────────────┤
│ L1 Agent 运行时  ★主要归属★                                              │
│   SessionManager：Pi RPC 进程池、solve/verify 会话池、会话上下文与前缀    │
│   append-only 观察、compaction、token 账本、checkpoint 重建、abort/kill    │
│   会话级专家绑定执行（expert_id/budget_profile/verify_profile）            │
├──────────────────────────────────────────────────────────────────────────┤
│ L0 控制内核  多维硬闸：任务槽/题窗/会话·Pi闸/模型槽AIMD/工具/磁盘/复核槽  │
│              资源池全有或全无申请、物理盘/来源锁、租约、取消、SQLite 单写者│
└──────────────────────────────────────────────────────────────────────────┘
```

### 4.3 代码组织建议（对应现有文件）

- **L0**：保留 `pf_store.py`（Journal/Pool/Permit），把 `pf_runtime.schedule/permits` 里的资源准入抽成 gatekeeper（任务/题窗/会话/模型/工具/磁盘六类配额），`Runtime` 仍是唯一协调者；
- **L1**：`pf_session.py` 保留单进程隔离/Job Object 回收原语，新增 `pf_session_manager.py` 管理 Pi RPC 持久进程池、会话上下文/上下文压缩/checkpoint 重建、solve/verify 池；`build_prompt` 的静态前缀一次性构造与动态 append 也归 L1；
- **L5/L6**：`pf_experts.py` 增加 `budget_profile`/`verify_profile` 消费接口；`pf_understand.py`/规划调度把 `question_window`、优先级、专家路由交给 L0/L1；session 表与路由记录由 L0 SQLite 持久化；
- **L3**：新增工具 extension + `pf_tool_gateway.py`，回调复用现有 `pf_content_io`/`pf_media`/`pf_adapters`，不改 L2/L3 工具本体；
- **L4/L7**：`pf_bridge` 回执/来源版本、`pf_reason`/`pf_eval` 盲验裁决与评分基本不动，但必须增加“verify session 独立生成、不能收到 solve session 上下文”的断言与审计字段（`session_id`、`role`、`parent_session_id`）。

### 4.4 不要放错层的几件事

- **不要把专家包放进 L1 做工具白名单**：专家是 L5/L6 的知识与声明；L3 工具池仍全量可见，L0 只按 L1 请求分配资源；
- **不要把盲验裁决逻辑放进 Lite L1 会话**：L1 只创建独立 verify session；候选与求解回执是否一致、是否冲突、是否冻结由 L7 程序裁决；
- **不要用持久会话替代 L4 证据**：会话上下文可以压缩/重建/丢弃，`frozen.json`、回执哈希、来源版本必须由程序持久化；
- **不要把“题窗/优先级”直接写死在 L0 硬编码**：L0 执行配额与锁，L5 决定哪些题进窗、谁先谁后、专家预算多少。

---

## 5. 图解放置说明

本文所有图均为文本/Markdown 可直接渲染的 ASCII 图：

1. §1.3 参考项目架构与四道闸；
2. §2.1/§2.2 当前 π-forensics 单轮重建流程与实际资源槽；
3. §3.2 目标协调器/会话池/工具回调总图；
4. §3.3 题目 solve→verify 生命周期时序图；
5. §3.4 会话类型与隔离表；
6. §3.5 取证版六类并发硬闸表；
7. §3.6 专家绑定规则与专家-并发关系图；
8. §3.7 DURABLE/EPHEMERAL 两层状态与上下文压缩图；
9. §4.2 L0–L9 分层归属图。

---

## 8. 架构落地与演进摘要

### 8.1 会话池、资源闸与工具网关（P0/P1/P2）
- **P0（SessionManager 与专家绑定）**：`ctl/pf_session_manager.py` 为 `(task_id, qid, role)` 绑定专家知识起点、预算档案（`soft_cost`/`hard_cost`/`max_tool_calls`/`max_session_minutes`）与验证档案；`handoff` 继承已消耗预算并记录会话谱系。
- **P1（持久 Pi RPC 会话）**：`ctl/pf_rpc.py` 维护常驻 `pi --mode rpc --no-session` 子进程，首帧发精简完整 Prompt，后续帧仅追加新增观察与控制增量，配合 `reap_idle` 回收空闲进程；`solve` 与 `verify` 物理隔离。
- **P2（受控本机工具回调 `--session-mode rpc-tools`）**：`ctl/pf_tool_gateway.py` 仅绑定 `127.0.0.1` + 每运行随机 token 鉴权，经 `ctl/pi_forensics_extension.ts` 转发工具调用并由 Python 主控落盘回执。

### 8.2 上下文治理、128K 默认定稿与动态专家加载
- **静态大表文件指针化**：运行时将完整能力矩阵、适配器参数与本地 CLI 路径导出至 `PF_META_DIR/tools_index.json`，将 9 份原子专家链导出至 `PF_META_DIR/experts/<id>.md` + `index.json`，首轮 Prompt 控制在 `11k–12k` 字符。
- **主动折叠策略**：在线 1M 模型与大窗口本地模型（≥256K）默认 `compact_soft_tokens = 128,000`、`compact_turn_interval = 0`（纯按 Token 阈值触发，避免按轮次过早打断 KV-Cache）；离线小窗口模型自动按 `contextWindow × 65%` 动态计算软阈；单题总消耗由 `--max-question-tokens`（默认 `2,500,000`）封顶。
- **未知工具会话内纠偏**：`pf_runtime.replan()` 区分低级参数笔误（`param_bad`）与外部 CLI 误作内置 `tool` 名（`unknown_tool_bad`），前 2 次在同热会话内给出内置工具清单与 `PF_META_DIR/tools_index.json` 指引，不误触发 `handoff`。
- **载体优先路由与 `load_expert`**：当授权检材为整盘镜像且目标涉及子载体（如镜像内嵌流量包/隐写/数据库）时，先由载体专家定位文件并落盘共享 `scratch/`，再在同会话内调用 `{"action":"load_expert","name":"<expert_id>"}` 一次性增量加载专项手册（最多叠加 3 个，0 冷启动、不毁 KV-Cache）。

### 8.3 双模式调度、分层验证、回炉池与并行冻结
- **双模式自适应调度（`--schedule-policy auto`）**：离线/低并发自动采用 `solve_first`（先全解拿保底候选，再集中盲验）；在线高并发自动采用 `pipelined` 交错流水线 + 根板块轮询准入。
- **比赛分层验证（`--verify-mode tiered`）**：Tier-A（高置信单值可重放 `result.json`）零模型重放直通 L2 `verified_light`；Tier-B 轻量定向复核（`light_review`）；Tier-C 完整定向复算。
- **空闲回炉池与防降级保护**：`reopen_full` 备份 `_solve_backup` 防丢答并生成 ≤1.2KB 压缩交接卡 `reopen_brief`（仅注入 `solve`，严禁泄漏给 `verify`）；`verified_light` 升级失败自动回滚不降级。
- **并行 `freeze()` 与热切换收尾**：同跑审计重放签名复用 + `ContentIO.sources_intact()` 原件完整性校验 + 多线程并行冻结；`runtime-harvest` 支持运行期热切换优先全卷保底出答案。
- **离线验收**：`python -I -B -X utf8 scripts/accept_runtime.py` 全量 19 套 263 项离线测试通过。

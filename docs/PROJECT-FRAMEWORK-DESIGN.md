# π-forensics 框架设计说明

2026-12-24 · 框架设计文档（与运行手册分离）

> **最新现役架构与运行逻辑全景（必读）**：见 [ARCHITECTURE-AND-RUNTIME-LOGIC.md](ARCHITECTURE-AND-RUNTIME-LOGIC.md)（完整覆盖 L0–L9 真实代码映射、`prepare → schedule → RPC执行 → tiered验证 → freeze` 端到端闭环、在线/离线模式差异与当前架构诊断）。

本文讲**为什么这样设计、边界画在哪、核心分层架构与机制落地**。安装、命令、参数、日志位置见 [PROJECT-OVERVIEW-AND-RUNBOOK.md](PROJECT-OVERVIEW-AND-RUNBOOK.md)；并发与会话-专家专项架构见 [AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md](AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md)；分项进度状态见 [PROJECT-IMPLEMENTATION-STATUS.md](PROJECT-IMPLEMENTATION-STATUS.md)。

---

## 1. 设计依据：两个信息源与它们的冲突裁决

### 1.1 范叔的硬主张（与本设计相关的部分）

| 编号 | 主张 | 落到本框架的哪一层 |
|---|---|---|
| F1 | 要控制 Agent 必须跳出 Agent，主控不能是 Agent | L0 程序主控 |
| F3 | **反对限制做题 Agent 的能力范围** | §4 自由度（方法不设天花板） |
| F4 | 状态落盘，文件即记忆 | L0 事务与检查点、L6 动作日志 |
| F6 | 上下文过 100K 速度减半 | L1 每轮提示预算 + 续接 |
| F7/F8 | 验证是胜负手，答案必须标注可靠度 | L7 独立盲验与裁决 |
| F10 | **流程不能让模型自由发挥，做题让模型自由发挥** | 全文核心边界 |
| F11 | 不需要 AI 的环节全部写死成程序 | L3 能力层与工具沉淀管道 |
| F12 | 不受模型绑架，降级也要能跑 | 模型可替换 + L5 规则路由回退 |

### 1.2 冠军方案的可复用结构

- Leader → Manager → Worker 三层，按镜像派单、按题型分配专家；
- 专家库的两条理由：通用模型缺隐性经验；全量知识常驻既挤窗口又干扰推理 → **知识按需注入**；
- 10 MCP / 42 CLI / **294 接口**；
- 128 题 / 37 分钟 / 0 人工 / 351 分；
- 首轮 11 个子智能体、总计 41 个 → **验证投入约为首轮 2.7 倍**。

### 1.3 两处关键冲突的裁决

**冲突一：主控是程序还是 Agent？**

裁决：**双层主控**。外层 Orchestrator 是纯程序，管流程、状态、资源、提交；内层 Leader 只在受限动作空间内做判断（派单、审批、升级、换策略），不碰工具、不碰答案。理由：范叔的"跳不出"针对的是"Agent 管住自己"；Leader 管的是**别的** Agent，不构成自控制。

**冲突二：要不要限制 Agent 的能力范围？**

裁决：**把"能力"和"知识"拆开。**

```text
能力（手段可及性）  → 全量可见，不按题型裁剪（F3）
知识（思维链/提示）  → 按题型注入建议路径，不是允许清单（冠军的省上下文收益）
兜底               → 每层保留 open_ended：无专家链、手段全开
```

**这是本设计最关键的一条。** 上一轮实现的偏差正是把"知识按需"扩写成了"能力也按需"，导致手段池被专家链反向限制。

---

## 2. 总体分层（自底向上）

```text
┌──────────────────────────────────────────────────────────────┐
│ L9  交互层      GUI / CLI / 赛前检查 / 人工接管               │
├──────────────────────────────────────────────────────────────┤
│ L8  评价层      隔离评分 / 配对对照 / 回归基线 / 归因         │
├──────────────────────────────────────────────────────────────┤
│ L7  验证与裁决  独立盲验 / 来源族 / 时间窗 / 程序裁决 / 冻结  │
├──────────────────────────────────────────────────────────────┤
│ L6  Agent 层    Solver / Verifier / Explorer / open_ended     │
├──────────────────────────────────────────────────────────────┤
│ L5  规划层      QuestionSpec / 依赖 DAG / 优先级 / 预算分配   │
├──────────────────────────────────────────────────────────────┤
│ L4  证据层      Evidence Card / Fact Graph / 负知识账本       │
├──────────────────────────────────────────────────────────────┤
│ L3  能力层      工具注册表 / 自由执行 / 能力发现 / 适配器     │
├──────────────────────────────────────────────────────────────┤
│ L2  检材层      Media Service / 索引 / 缓存 / 共享派生物      │
├──────────────────────────────────────────────────────────────┤
│ L1  Agent 运行时 Pi Session / 上下文预算 / 事件流 / 回收      │
├──────────────────────────────────────────────────────────────┤
│ L0  控制内核    调度 / 资源池 / 事务 / 租约 / 取消 / 恢复     │
└──────────────────────────────────────────────────────────────┘
```

四条贯穿原则：

1. **程序控制流程，模型决定分析路径。**
2. **凡进入答案的事实，必须可复算、可追溯、可拒绝。**
3. **任务必须可中断、可恢复、可独立重试。**
4. **能力提升必须通过隔离的比赛数据验证，不接受自评。**

### L0 控制内核

| 机制 | 实现 | 解决什么 |
|---|---|---|
| 单主控互斥 | 操作系统文件锁，退出即释放 | 重复启动、双写 |
| 事务日志 | SQLite WAL，事件与当前版本同事务 | 状态不一致、迟到回执 |
| 版本三元组 | `run_id` / `revision` / `version` | 旧结果覆盖新结果 |
| 租约 | 每步带 `(epoch, revision)` 提交 | 重复提交、跨界写入 |
| 取消 | 按 `run_id` 的停止文件 + 进程树回收 | 停不干净 |
| 恢复 | 从最近已提交检查点续跑 | 崩溃后从头再来 |

### L1 Agent 运行时

- **持久 Pi RPC 会话 + 板块级共享会话（`ctl/pf_rpc.py` + `ctl/pf_session_manager.py`）**：默认 `--session-mode rpc` 常驻 Pi RPC 子进程，首轮发完整静态前缀，后续发增量观察（亦支持 `--session-mode rpc-tools` 本地受控 ToolGateway 回调与 `legacy` 单步回退）。默认开启 `--block-sessions`：按 `blocks.json` 自动将大板块切分为 ≤6 题的子块（`--block-max-questions`），同子块内同源题在 `solve` 阶段共享同一热 Pi RPC 进程（`blk:<subblock_id>`）、热 KV-Cache 前缀与共享 `scratch/` 工作区，每个子块同时至多 1 题活跃以消除锁竞争；**`verify` 与 `handoff`/`reopen` 始终强制分配独立单题会话与独立 `scratch/`**，严禁跨角色共享。
- **文件指针化上下文与持久跨步工作区 `scratch/`（在线/离线通用）**：
  - 启动时将完整工具与目录元数据落盘至只读 `runs/<run_id>/meta/tools_index.json` 与 `meta/image_trees.json`，在 `control.meta_index` 暴露路径，首轮 Prompt 仅保留精简视图与预扫 2–3 层镜像目录树（消除每题重复盲爬目录）；
  - `SessionManager` 维护的会话级 `scratch/` 通过 Windows NTFS Junction / POSIX symlink 挂载到每次 `run_python`/`run_command` 工作目录（同时写入 `inputs/manifest.json["scratch"]` 与 `PF_SCRATCH_DIR` 环境变量），支持多阶段取证跨步复用脚本与中间产物，并在回执 `raw.json` 中记录 `scratch_before`/`scratch_after` 快照保障审计重放；
  - 截断回执支持按需调用只读 `read_ref(call_id, offset, limit, query)` 分页/关键词回溯同角色 `raw.json`；
- **主动上下文折叠压缩（Active Context Compaction）与有界重建**：
  - 双层上下文防线：单轮提示受 `CONTEXT_LIMIT_BYTES=64000` / `CONTEXT_LIMIT_CHARS=42000` 字节/字符双上限与 `CONTEXT_STAGES` 阶段裁剪保护；持久会话在 `prompt_tokens_last` 触及动态阈值（在线 1M 硬上限 + 32k 成本软折叠；离线按模型 `contextWindow × 65%` 动态计算，大窗口 ≥128k 同样受软阈值保护；板块共享句柄适度放宽至 64k / 16 轮）或轮数达标时，由 `maybe_compact()` 优先复用同进程 `new_session()` 无损重置对话，从 SQLite 持久化回执重建精简上下文（保留最近 6 条完整回执，更早回执折叠为含精简 `args` 的单行摘要，防止重复调用工具）；
- **隔离与回收**：`pf_rpc.py` 兼容 `</think>` 泄漏、连续拼接 JSON 与 DSML 别名并强制回归主控鉴权；原生工具调用在 `step` 模式下拒绝；Windows 用 Job Object 回收整棵进程树，并等待活跃进程归零。

### L2 检材层：Media Service + Artifact Access Layer

检材层不是"一个能读文件的函数"，而是**原件、索引、派生证据、访问方式、证据库**五段分离的管理体系。它向上只暴露"已授权的来源 + 稳定定位 + 可校验内容"，不暴露宿主机文件系统路径。

```text
                   Media Service
                         │
          ┌──────────────┼──────────────┐
          │              │              │
      原始检材管理     检材索引服务     派生证据管理
          │              │              │
          ▼              ▼              ▼
       只读原件        文件目录        已解析记录
       内容指纹        分区信息        结构化表格
       来源版本        文件位置         时间线
          │              │              │
          └──────────────┼──────────────┘
                         │
                         ▼
              Artifact Access Layer
                   证据访问层
                         │
          ┌──────────────┼──────────────┐
          │              │              │
       元数据查询       正文读取       结构化解析
          │              │              │
          └──────────────┼──────────────┘
                         │
                         ▼
                   Evidence Store
                     证据库
```

#### 原始检材管理

| 职责 | 要求 |
|---|---|
| 只读原件 | 只允许通过登记的源访问；**原件不写、不修改、不执行**。镜像/容器仅以只读方式挂到任务私有目录，或经 LC 只读接口有界读取 |
| 内容指纹 | 每个源、每个文件、每条派生都带 SHA-256 或等强度摘要 |
| 来源版本 | 同一路径内容变化即新版本；旧回执自动失效 |
| 覆盖声明 | `ok` / `partial` / `failed` / `cancelled` 必须传递，不得把部分当全量 |

**不变量：原件永不改写；一切分析都发生在派生副本与工作区。**

#### 检材索引服务

索引只负责回答"有什么、在哪、多大、什么时候"，**索引不是证据**：

- 文件目录、分区信息、文件位置；
- 物理盘分组、卷、inode、时间戳；
- 覆盖范围与未解析部分必须显式记录。

同一镜像拆出的多个分片属于**同一来源**，不能作为两份独立证据互证。索引能定位到位置，但是否能看到内容、看到多少，由下一层决定。

#### 派生证据管理

派生结果包括：已解析记录、结构化表格、时间线。每条派生必须保留：

| 字段 | 作用 |
|---|---|
| `source_id` / `source_sha256` | 来自哪份原件的哪个版本 |
| `locator` | 在原件中的精确位置（分区/文件/行/记录） |
| `parser` 及版本、参数 | 用什么解析器、什么参数得到的 |
| `parent_evidence` | 是否由其他证据推导而来 |
| `coverage` | 覆盖了原件的哪一部分、缺了什么 |
| `time_semantics` | 是文件时间、记录时间还是会话事件时间，时区是什么 |

**派生不是原件**：任何派生值都必须能回溯到原件并重新算出来；解析器不能执行、不能联网、不能改写原件。

#### Artifact Access Layer（证据访问层）

访问层是 Agent 与 Media Service 之间的唯一合法接口，只做三件事：

| 能力 | 说明 | 约束 |
|---|---|---|
| 元数据查询 | 枚举授权范围内的文件/分区/记录 | 只看授权范围；返回定位，不返回内容 |
| 正文读取 | 读取授权范围内的文件/记录正文 | 有字节、行数、时间上限；可取消；每次调用产生回执 |
| 结构化解析 | 对已登记的格式做有界解析（文本、CSV、JSON、SQLite 等） | 只输出有依据的字段；不支持时明确报缺口，不猜测 |

访问层三条硬约束：

1. **只经登记源**：不接受任意宿主机路径，定位只能落在已登记的源内；
2. **有界**：每次调用受字节、行数、列数、时间约束，可协作取消；
3. **必须留回执**：原始输出、摘要、来源哈希、定位一一落盘，回执才能进入 Evidence Store。

> 当前访问层已将 **LovelyCarve 1.7.0** 作为 E01/RAW/VMDK/tar 等大镜像/容器的第一类只读后端（`lc_list`/`lc_path`/`lc_analyze`/`lc_files`），集成 7 插件 50 分析器、512 MiB 流式磁盘缓存与硬链接复用、Dokan 只读挂载（就绪等待放宽至 2.0s，消除大 ext4 分区偶发 `mount_point_missing`），并在 `inputs/manifest.json` 中只读暴露 `mounted_roots` 与 `meta_dir`；同时全模式通用预扫 2–3 层 `image_tree` 缓存至 `meta/image_trees.json`，并对显式 `lc_files` 与单文件源启用安全 `inputs/<basename>` 硬链别名（跳过多文件目录源以防 `os.walk` 重复计数），与 `pf_formats.py` 魔数探测、`pf_derive.py` 确定性派生及 `pf_adapters.py` 15 个 L3 只读适配器统一到同一回执、来源版本与重放链。

#### L2 是否应当挂载并在 L2 直接做程序分析

**应当，但要改一条旧表述。** 旧文中“不挂载”来自早期 `pf_content.py` 注释（RAW/E01 以字节流有界读取、不挂载）；现行 `lc_bridge.py` 已改为 **LovelyCarve 常驻会话 + Dokan 只读挂载到任务私有目录 `runtime/lc-mount/<源名>/`，挂载失败或被符号链接挡回时才回退 LC CLI**（`LCBackend._ensure_mounts` / `_mount_for` / `listdir` / `read`）。处置原则：

1. **只读挂载是 L2 的合法能力**，且优先进程化：一个镜像一个 LC 会话，卷/容器根只读挂到任务目录；挂载路径**只存在于 L2/主控内部**，不直接把宿主机挂载点暴露给模型（模型仍使用 L2 语义 ID/路径）；挂载失败自动回退 CLI 并记录后端与覆盖范围。
2. **挂载不等于把分析做死在 L2**。L2 负责“把可读对象准备好”（原件、索引、只读视图、分块/快照、来源哈希），**具体解析与结论**分两路：
   - **程序确定性分析（L2 直分析，F11）**：对高频、结构稳定的格式，由 L2 提供解析器产出结构化派生（目录、文本/CSV/JSON/SQLite 表、图片尺寸等），结果带 parser 版本/参数/覆盖/定位，写回 Evidence Store；
   - **Agent 驱动的分析（L3/L1）**：对不确定、跨域、需要组合判断的检材，L2 只保证可读可达，由模型选择工具/写脚本分析，回执再回 L4。
3. **挂载的生命周期与隔离**：随任务/源版本创建与释放；只读打开原件、不写原件（Dokan 只读 + 副本派生气）；挂载点限任务 `runtime/` 内（防逃逸/污染历史任务）。
4. **底线**：挂载是“准备”不是“放权”。没有来源哈希、覆盖声明、只读约束的挂载不得进入 Evidence Store。

| 层 | 该做什么（确定性 / F11） | 不该做什么 |
|---|---|---|
| L2 | 挂载只读视图、建目录/分区/元数据索引、对已适配格式做有界解析、输出派生证据与覆盖 | 不把挂载点直接交给模型当任意文件系统；不做无来源校验的结论；不写原件 |
| L3 | 提供“能力包”（工具/适配器/解析器清单与参数）、把 L2 派生变成可审计的分析步骤、供模型调用或代码调用 | 不复制一份与 L2 重复的原始读取；不绕过回执与来源校验 |
| L5/L6 专家 | 给出“检材类型→先看哪里→L2 能力→L3 工具→验证方式”的建议与退出条款 | 不作为工具白名单，不禁止跨链换工具 |

**本机取证工具与 L2/L3 接入现状（`tools/toolbox.json` 73 项全部就绪）**：

- **L2 镜像与确定性派生**：LovelyCarve 1.7.0（Dokan 只读零拷贝 + CLI 回退 + 7 插件 / 50 分析器 `lc_analyze` + 512 MiB 流式缓存）、`pf_formats.py` 4KB 魔数优先格式探测与未适配反馈、`pf_derive.py` 确定性派生与 `derived-ledger.json` 代际撤销。
- **L3 一等只读适配器（`ctl/pf_adapters.py`，15 个全部在线可用）**：覆盖磁盘/镜像（`lovelycarve`、`sleuthkit/fls`）、网络流量（`tshark`）、内存（`volatility3`、`MemProcFS`）、Windows 痕迹（`regipy`、`hayabusa`、`chainsaw`）、文档/媒体（`exiftool`、`ffprobe`、`oletools/olevba`、`7zip`）、逆向/二进制（`jadx`、`apktool`、`strings`）。对外隐藏宿主机路径，按能力组与 `request_capability` 动态匹配，执行结果带哈希校验与重放。
- **其余 CLI / GUI 工具**：通过 `control.local_tools`（高频取证 CLI 精简映射）与 `meta/tools_index.json`（全量路径与参数索引）注入执行环境，模型可在 `run_python`/`run_command` 中自由编排调用；`hashcat`/`john` 等密码工具保留在 `local_tools` 按任务边界使用。
- **L5/L6 专家知识包（`ctl/pf_experts.py`，9 个包）**：已从 `.agents/skills/chains/*/SKILL.md` 恢复 8 条专家链 + `open_ended` 兜底包，作为会话前缀建议路径、默认预算档案（`BUDGET_PROFILES`）与验证策略（`verify_profile`），绝不作为工具白名单。

### L3 能力层

工具以"能力"而非"文件格式"登记：

```json
{
  "capability_id": "structured_table_analysis",
  "input_types": ["csv", "xlsx", "json"],
  "supports": ["filter", "group_by", "aggregate", "join"],
  "available": true, "offline": true, "read_only": true, "tested": true
}
```

模型按**能力需求**检索，而不是靠猜工具名。

#### 当前 runtime 实际暴露给模型的工具链（权威清单）

| 层/入口 | 名称 | 实际来源 | 何时进入模型 |
|---|---|---|---|
| L2 检材访问工具（10） | `analyze`、`misc_info`、`probe_format`、`file_stat`、`sha256`、`file_hash`、`read_lines`、`read_csv`、`read_json`、`search` | `ctl/pf_media.py`（`_SCHEMA`） | 存在普通目录检材时（纯 LC 镜像题自动裁剪不可用的纯文件媒体工具） |
| L3 导航工具（2） | `locate_records`、`catalog_page` | `ctl/pf_policy.py`（`NAV`） | 始终 |
| L3 内容与执行工具（13） | `describe_content`、`read_content`、`read_table`、`query_table`、`analyze_script`、`run_python`、`run_command`、`lc_path`、`lc_list`、`lc_analyze`、`probe_format`、`run_adapter`、`read_ref` | `ctl/pf_content_io.py`（`TOOLS`）+ `pf_bridge.py`/`pf_exec.py`/`lc_bridge.py` | 存在 `content-sources.json` 且登记源可用 |
| L3 复合执行协议 | `{"batch": [{"tool":..., "args":...}, ...]}`（单轮 1~6 个工具调用） | `ctl/pf_runtime.py` + `ctl/pf_rpc.py` | 始终，由主控逐项鉴权、去重、顺序执行并一次返回全部回执 |
| L6 动作（非工具） | `request_capability`、`lookup_docs`、`request_artifact`、`request_context`、`handoff`、`request_budget`、`propose_analysis` | `ctl/pf_runtime.py:request()` | 始终，作为 JSON action |
| L3 能力分组 | `metadata`、`text`、`records`、`aggregate`、`navigation`、`content` + 15 个一等只读适配器能力（`pcap_analysis`、`memory_analysis`、`registry_analysis`、`evtx_timeline`、`apk_analysis`、`archive_list`、`binary_strings`、`media_info` 等） | `ctl/pf_policy.py`（`CAPS`）+ `ctl/pf_adapters.py` | 能力提示、`request_capability` 查表与适配器路由 |
| L3 格式提示 | `csv`、`json`、`time`、`scope` | `ctl/pf_policy.py`（`DOCS`） | `lookup_docs`/提示 |
| 缺口分类 | `artifact_missing`、`capability_missing`、`no_progress`、`semantics_ambiguous`、`unsupported_format` | `ctl/pf_policy.py`（`GAPS`） | 约束 `abstain` 必须给出分类 |

**约束与边界**：

- `pf_rpc.py`/`pf_session.py` 禁用 Pi 内置工具、MCP 与外部技能，模型不直接操作宿主机；工具执行由主控按 JSON 动作或受控 `ToolGateway`（`rpc-tools`）转发。
- `run_python`/`run_command` 是方法自由度出口，支持任意 Python 或本地命令，并挂载同会话持久跨步工作区 `scratch/`（与 `verify` 物理隔离）及只读 `inputs/manifest.json`（含 `mounted_roots`、`meta_dir`、`scratch`）；镜像原件禁止直接暂存，须经 `lc_list`/`lc_path`/`lc_analyze`/`lc_files` 或 `run_adapter` 访问。
- `probe_format`、`run_adapter`、`lc_analyze`、`read_ref` 均归属分析辅助回执（`content_helpers`），认证落盘但不可直接作为最终答案证据，最终结论仍须落到 `run_python`/`run_command` 的可复算 `result.json` 或结构化内容回执。
- **专家知识包（`ctl/pf_experts.py`）**：已接管原 8 条专家链 + `open_ended` 共 9 个知识包（`mem_forensics`、`net_traffic`、`file_stego`、`mobile_app_db`、`server_db`、`reverse`、`timeline_log`、`win_artifact`、`open_ended`），在会话创建时绑定静态前缀指导、预算档案（`soft_cost` 软提醒 + `hard_cost` 硬封顶）与 `verify_profile`，同时声明 `advisory=true`（不限制 `available_tools`，停滞或 `handoff`/`reopen` 时自动切换 `open_ended`）。

### L4 证据层：Evidence Store

证据层不是"把工具输出存一下"，而是**一切进入答案的事实都必须在这里有据、有源、有版本、有状态**。

#### 证据卡

| 字段 | 含义 |
|---|---|
| `eid` | 证据唯一编号 |
| `fact` | 已确认的结构化事实（不是模型转述的摘要） |
| `source` / `source_sha256` | 来自哪份原件、哪个版本 |
| `locator` | 精确位置（分区/文件/记录/行） |
| `method` / `receipt_ref` | 通过哪个工具/脚本得到，原始回执在哪 |
| `coverage` | 覆盖范围（是否只看了一部分） |
| `time_semantics` | 时间类型与时区 |
| `source_family` | 来源族（同一系统的多个导出/副本算同族） |
| `alternatives` / `conflicts` | 尚未排除的竞争解释 |
| `verify` | 程序复算结果（hetero/cross/format/来源匹配） |
| `status` | `proposed` / `verified` / `conflict` / `insufficient` / `revoked` |
| `version` / `created_at` | 证据版本与产生时间 |

一张证据卡必须能回答六个问题：**来自哪份原件的哪个版本、定位到哪条记录、值是怎么算出来的、覆盖范围是什么、有哪些竞争解释、谁复算过。**

#### 状态与版本

- 证据只追加，不原地改写；新值产生新版本，旧版本标记 `superseded`；
- 原件或上游证据变化时，依赖它的证据自动 `revoked`，不得继续参与裁决；
- `verified` 只由程序裁决产生，模型无权写入；
- 没有来源、没有定位、无法复算的事实不得进入 `verified`。

#### 来源族与竞争解释

- 不同哈希不等于不同来源：同一系统的两份导出、镜像的多分片、备份副本属于同一 `source_family`；
- 同一来源族内的互相印证不构成"跨源独立验证"；
- 发现另一份能支持不同答案的证据时，必须写入 `alternatives` 并降级，不得静默择一。

#### 负知识账本

与证据卡并列保存"已排除项"：尝试过的工具与参数、已排除的路径/分片、未成立假说及原因。它的三个用途：

1. 重试与续跑不重走老路；
2. `abstain` 必须给出可核查的缺口分类（缺证据 / 缺能力 / 语义歧义 / 无进展），而不是一句"证据不足"；
3. 跨题复用时能说清"这条线索已被排除"。

#### 写权限

证据库只有 L0 主控可写；Agent、工具、验证器只能提交**候选证据**和**回执**；验证器只能提交`verify` 字段；任何角色都不能自判 `verified`、不能改答案、不能改状态。

#### 当前差距

当前实现里 `evidence.jsonl` 主要是"回执与答案的附属记录"，尚缺：独立实体化、来源族与时间语义纳入裁决、可撤销与版本链、可查询的结构化事实索引。这些属于下一阶段工作（见 §8）。

### L5 规划层

题目契约必须把五个概念分开（当前实现把它们混在 `answer_type` 里）：

```json
{
  "question_type": "fill_blank",
  "answer_type": "datetime",
  "target_entity": "business_event",
  "target_field": "created_at",
  "operation": "extract",
  "output_format": "YYYY-MM-DD HH:mm:ss",
  "evidence_mode": "deterministic"
}
```

`question_type` 管作答形式，`answer_type` 管值的语义，`evidence_mode` 管验证强度。三者不能合并。

### L6–L9

角色按需实例化，**不建议每层都配模型**：Media Manager、Evidence Manager 用程序即可；只有需要语义判断时才起 Agent。验证独立于执行，Verifier 不读 Solver 的候选与理由。

---

## 3. 并发：多维硬限制及其分类

### 3.1 为什么必须分维度

"并发数"是一个被过度简化的词。取证链路上至少存在六个性质完全不同的约束：

| 维度 | 本质约束 | 饱和后果 | 可控性 |
|---|---|---|---|
| 模型请求在途 | 供应商 RPM/TPM | 429、重试风暴、成本失控 | 中（可 AIMD 自适应） |
| Agent 会话（进程） | 内存、进程调度、上下文 | 换页、延迟抖动 | 高 |
| 工具进程 | 峰值内存（内存镜像工具可达数 GB） | OOM、整机卡顿 | 高 |
| 磁盘读取 | 物理寻道与吞吐 | 全部变慢，**并发收益为负** | 高（按物理盘） |
| 单检材构建 | 同一镜像不能被多进程抢占 | 重复建索引、结果互扰 | 高 |
| 协调器写入 | 单写者串行提交 | 提交变瓶颈 | 中（可批量） |

把它们合并成一个 `workers` 数，必然出现"某个维度已经饱和、另一个维度还闲着"的情况。

### 3.2 当前实现做对的三件事

1. **按维度分池**：模型槽、工具槽、磁盘槽、单检材槽独立计数；
2. **全有或全无申请**：任一资源不足就整体释放，不持半个资源死等；
3. **不跨步持锁**：模型调用结束立即释放模型槽，去跑工具时才申请工具槽 —— 因此**不存在"占模型槽等磁盘"的死锁**。

第 3 点是很多实现会踩的坑。这一点必须保持。

### 3.3 当前实现的缺口

- 槽位数量是**配置值，不是实测值**；
- 同物理盘限流尚未按 `st_dev` 聚合（现在按镜像）；
- 没有"池间临时借用"，导致模型池空转时 IO 池也上不去；
- 高并发下 SQLite 单写会成为隐性瓶颈，尚未批量化。

### 3.4 上限怎么标定（可执行协议）

**先讲一个判断：现在加并发没有收益。**

实测：美亚 564 次调用 / 636 秒 ≈ 0.89 次/秒，3 个模型槽，**429 = 0**。说明瓶颈是预算与轮数，不是并发。此时把模型槽从 3 提到 12，只会更快烧完 600 次预算，然后更早全体饿死。

**顺序必须是：先修预算分配，再标定并发。**

#### 第一步：模型侧拐点（真正的天花板）

固定 8 道题、固定预算，阶梯跑 `N = 1, 2, 3, 4, 6, 8, 12, 16`。

记录：墙钟、calls/s、p50/p95 延迟、**429 率**、token/s、工具排队时长。

判定 `N*` = 同时满足三条的最大 N：

```text
429 率 < 1%
p95 延迟 < 2 × p50
边际吞吐增益 > 10%
```

预期形态：吞吐随 N 近似线性上升，到某点因配额撞墙而**转平甚至回落**（429 + 重试开销）。回落点即上限。

参考下界：校赛 V2/V3 在 8 槽时分别出现 92 / 24 次 429，说明当时的配额下 8 槽已越线。

#### 第二步：工具/磁盘侧单独测

固定模型槽，换成读盘密集负载（同镜像多读者 vs 多镜像各一读者）。

预期结论：**同镜像多读者收益很差**（寻道争用）。因此"每镜像构建 1、轻读 2、大镜像读者 4"这类参数应按**物理盘**而非按镜像数配置。

#### 第三步：混合负载测（最容易被忽略）

真实比赛是"有的题等模型、有的题在读盘"。静态分池会让两个池互相闲置。

测法：固定总预算，跑 50% 模型密集 + 50% IO 密集，看**总 goodput**。这一步才能回答"是否需要池间借用"。

#### 唯一验收指标

```text
goodput = 每分钟新增「可复核候选」数
```

并发 N 变大而 goodput 不涨，就是在空转。

### 3.5 现阶段可直接落地的并发改造

| 改造 | 目的 |
|---|---|
| 供应商侧 AIMD（成功 +1，429 减半并冷却） | 不预知配额也能贴顶 |
| 优先级准入：验证 > 新求解 | 防止错答案占满时间 |
| 单题池级硬帽（≤15% 全局池） | 防单题兔子洞（**这也是替代 turn_limit 的那一条**） |
| 按物理盘限流 | 修掉按镜像限流的错配 |
| 协调器批量提交 | 抬高单写上限 |

---

## 4. Agent 自由度：四个正交维度与分级标定

### 4.1 当前问题的准确定位

"自由度不够"这句话容易误导，因为自由度不是一个量。它至少是四个互相独立的维度：

| 维度 | 含义 | 应由谁控制 | 当前状态 |
|---|---|---|---|
| **方法自由** | 组合工具、写临时脚本、发现新工具、查文档 | Agent 自主 | **被压到接近 0**（错误） |
| **数据权限** | 能读哪些检材、哪些派生数据、能否联网 | 程序按任务授予租约 | 偏窄（真实瓶颈） |
| **效果权限** | 能否写案卷、改状态、判 verified、提交、外发 | 程序独占 | 正确，保持为 0 |
| **可审计性** | 结论能否从记录的输入与调用复现 | 程序强制 | 基本具备 |

当前实现的偏差是：**为了守住"效果权限"，顺手把"方法自由"也关死了。**

### 4.2 用历史事故验证"自由不是事故原因"

| 历史事故 | 真实归因维度 | 与方法自由有关 |
|---|---|---|
| 美亚求解会话读到旧轮答卷 | 数据权限 | 否 |
| 獬豸 v4 验证读到评分表 | 数据权限 | 否 |
| 獬豸 v3 套错 128 题评分表 | 评测配置绑定 | 否 |
| 校赛 V2/V3 共 116 次 429 | 资源治理 | 否 |
| 校赛 V4：1312 次工具事件、0 结果 | 进展判定 + 能力缺口 | 部分（缺手段），非"乱来" |
| 校赛 V5：长调用占 69.5% 累计时长 | 时间/资源治理 | 否 |
| 多写者状态不一致、迟到回执 | 效果权限 | 否 |
| 本轮 5 道 `invalid_action` | 接口契约（2 字符 < 最小 3） | 否 |

**没有一条事故的根因是"Agent 会写脚本"或"会查文档"。**

结论可以被证据支持：**在数据租约、效果独占、资源预算、证据回执这四道闸门不变的前提下，扩大方法自由不会重演历史事故。**

### 4.3 自由阶梯

| 级别 | 新增方法自由 | 保持不变 |
|---|---|---|
| **L0**（当前） | 仅注册工具 | 四道闸门 |
| **L1** | 临时分析脚本（授权内容 staging、任意 Python/命令、超时、留回执与源码；不设 OS 沙箱） | 同上 |
| **L2** | 能力发现 + 本地工具适配器登记（路径/版本/哈希固定、离线） | 同上 |
| **L3** | 离线文档 / 格式规范 / 工具帮助检索（该通道不得接触检材） | 同上 |
| **L4** | 公开网络检索（仅研发或允许联网赛制；隔离知识代理，结论只作线索） | 同上 |

关键：**L1–L4 增加的全是"手段"，没有一项增加"效果"。** 写脚本不能写案卷，查文档不能改答案。

### 4.4 双边界判据（这就是"度"）

- **下界**：必须足以闭合该题型的最小完整分析回路。若某类题在 L0 下需要 ≥5 次同类调用才可能推进，说明**缺的是方法层抽象**，该升 L，而不是加 `turns`。
- **上界**：必须仍然**完全可重放**。给定输入指纹 + 调用序列 + 脚本源码，验证者能独立复算出同一结果。任何破坏可重放的自由，一律不许开。

一句话：**自由的上限由可复核性决定，下限由题目所需的最小分析闭环决定。**

### 4.5 标定实验

同一套 20 题良性集，每级各跑一遍：

| 指标 | 期望 |
|---|---|
| 形成候选率 | 上升 |
| 已验证精度 | 不下降超过 3pp |
| **可重放率** | **≥95%（硬门槛）** |
| **越权效果尝试** | **=0（硬门槛）** |
| `capability_missing` 型弃答 | 显著下降 |
| 每道已验证答案成本 | 不显著恶化 |

选级规则：**在满足两个硬门槛的前提下取最高级别。**

### 4.6 专家分配的正确接法：声明需求，不设天花板

你的直觉——"这些能力应该根据专家分配来使用"——是对的，但接法要反过来：

```json
{
  "expert": "server_db",
  "knowledge": ["数据库直读", "binlog 时间语义", "备份代际选择"],
  "capability_requires": ["sqlite_reader", "run_python", "timeline_normalize"],
  "budget_hint": {"turns": 16, "tools": 40},
  "verify_profile": "deterministic_plus_cross_source"
}
```

程序按声明**确保能力可用**；缺失时不让 Agent 弃答，而是走申请：

```text
capability_requires 缺失
        ↓
request_capability（Agent 提出）
        ↓
Capability Broker
   ├── 已登记且允许 → 立即授权（带租约）
   ├── 可本地适配   → 校验路径/版本/哈希后登记
   └── 确实不可用   → 记 capability_missing（可恢复，非终态）
```

专家分配因此只决定**三件事**：知识从哪开始、预算给多少、验证多严。**手段池始终全量可见**——这才是"能力全开、知识按需"的原意。

### 4.7 动作空间：方法开放，效果封闭

**允许（方法）**

```text
tool / request_artifact / request_capability / propose_analysis
lookup_docs / request_context / request_budget / handoff / candidate / abstain
```

**永远禁止（效果）**

```text
写 case/ 或案件状态、直接提交、自判 verified
读参考答案/评分表/历史答卷、外发检材、起后台常驻进程
```

`abstain` 只有在列出"缺什么能力/缺哪份证据"时才被接受，否则视为无效动作。

### 4.8 自由如何收敛成能力

范叔 F11 的工程含义不只是"写死"，而是：

> **凡是被反复使用的自由动作，都应该被沉淀成程序工具。**

```text
Agent 首次遇到新分析形态
    → L1 临时脚本（自由、留回执）
    → 同一模式被 ≥N 题复用且验证达标
    → 提交为候选能力单元（参数化、加 schema、加测试）
    → 审核后登记为正式工具
    → 后续同类题走能力库，不再现场发挥
```

冠军 37 分钟 128 题，正是这条管道长期运行的结果。**自由是孵化器，不是长期产线。**

---

## 5. 取代 `turn_limit`：四个机制

### 5.1 为什么必须删

`turn_limit` 是一个错误的抽象：它用"模型调用次数"这个与成本弱相关、与进展无关的量，同时承担三个职责。

实测证据：

| 事实 | 数值 |
|---|---|
| 触发 `turn_limit` 的题 | 97（美亚 92 / 獬豸 5） |
| 触发时的轮次 | 全部 `turn=5` |
| 已完成工具回执 | 全部 5 条 |
| 有成功回执的题 | 86（其中美亚 81/92） |
| 相同 `(tool,args)` 重复次数 | **0** |

三点结论：

- 模型**没有原地打转**，而是在持续换角度查；轮数上限没有治到"死循环"，只砍断了"扩散"；
- 截断位置全部是"Agent 还想继续查"的时刻；
- 97 道被写成 `insufficient`，与真正"证据不存在"混在一起，**让度量被自己的切断动作污染**（上一轮看到的 127 道"证据不足"中 76% 是预算截断）。

### 5.2 还有两个结构性错误

**全局预算与轮数没有对齐：**

```text
96 道派发 × turns=6（每题最多 12 次调用）= 需求上限 1152
实际 --max-calls = 600
                 ↓
结构性缺口 ≈ 2 倍
```

实测：92 道各吃 6 次（553 次），剩下 4 道共分到 11 次。**轮数上限此时不起保护作用，只决定谁先被牺牲。**

**重试从零开始：**

`retries=1` 且不携带"上次试过什么"。于是变成：

```text
第 1 次：搜 A → 空 → 搜 B → 空 → 搜 C → 截断
第 2 次：重新搜 A → 空 → 搜 B → 空 → 截断
```

**这才是真正的空转放大器，而且是程序自己制造的。**

### 5.3 机制一：成本单位预算（替代轮数）

```text
cost = 1.0 × 模型调用 + 0.3 × 工具调用
     + 0.5 × 每 MiB 读取 + 0.1 × 每 10s 墙钟
```

单题基准按题型给，允许 `request_budget` 申请加码，但受全局池约束。

### 5.4 机制二：停滞检测（替代"防死循环"）

滑动窗口内同时看六个信号：

| 信号 | 判定 |
|---|---|
| 新增证据 ID 数 | = 0 持续 N 步 |
| 新增来源数 | 不增 |
| 新增可复核字段 | 不增 |
| 未决竞争解释数 | 不降 |
| 信息增益比（新事实/动作） | < 阈值 |
| 相同 `(tool,args)` | 出现 2 次即拦截 |

**停滞后的第一反应不是终止，而是强制换道**——换专家头、换工具族、或 `request_capability`。连续 K 次换道仍无进展，才进入 `abstain`，且必须带分类原因。

### 5.5 机制三：强制收尾轮

预算用到 90% 时，下一次调用**关闭工具**，只允许两种输出：候选 + 证据，或分类过的缺口说明。

终态因此真实可辨：

```text
candidate / abstained_capability_missing / abstained_artifact_missing
/ abstained_semantics_ambiguous / budget_exhausted_checkpointed
```

**最后一项是检查点，不是失败**——下轮从断点继续，不从头再来。

### 5.6 机制四：公平份额调度

```text
全局池 G
  ├── 每题保底 b（Σb ≤ 70% G）     → 后排题有开局机会
  └── 盈余 S = G − Σb
        └── 按边际产出分配，每 epoch 重算
              └── 停滞题未用保底在截止后回收
```

同时解决：不饿死、不无界、不需要轮数上限。

### 5.7 机制五：负知识账本

每题持久化，随检查点续接：

```json
{
  "tried": [{"tool":"search","query":"...","result":"empty","scope":"..."}],
  "ruled_out": ["该分片不含订单字段"],
  "open_hypotheses": ["记录可能在另一个分片"],
  "next_planned": ["读取 X 分区 Y 目录"]
}
```

三重作用：重试不重走老路、`abstain` 有据可查、跨题复用能说清"这条线索已排除"。

### 5.8 循环的七种形态与专用检测器

这是"不需要轮数上限"的底气：每一种病都有对靶的药。

| 形态 | 表现 | 检测 | 处置 |
|---|---|---|---|
| 完全重复 | 同 `(tool,args)` | 哈希 | 立即拦截，要求换动作 |
| 工具乒乓 | A→B→A→B | n-gram 环 | 强制换专家头 |
| 发散搜索 | 参数每次都新、产出 0 | 信息增益比 | 停滞判定 |
| 上下文翻搅 | 摘要增长、事实不增 | 事实/字节比 | 压缩 + 换通道 |
| 能力死胡同 | 同族工具持续 error/empty | 族级失败率 | `request_capability` |
| 预算饥饿 | 全局池耗尽 | 池水位 | 公平份额 + 回收 |
| 兔子洞 | 单题吃 >15% 池 | 单题占比 | 单题池帽 |

轮数上限只覆盖了最后一行，而且覆盖得很粗。

---

## 6. 验证与评分设计

### 6.1 验证必须针对"答案可能怎么错"与定向独立复算

| 题目类别 | 验证方式 |
|---|---|
| 文件大小 / 摘要 | 同一原件独立复算 |
| 明确记录字段 | 记录与字段定位 + 复读 |
| 统计题 | 独立聚合 + 范围一致性 |
| 时间题 | 时间来源选择、时区、记录复核 |
| 多检材关联 | 独立来源 + 实体匹配 + 来源族 |
| 自由取证题（`evidence_mode=free`） | 独立复算 `result.json` + 确定性等价比对 + 分级可信度裁决 |
| 未知题型 | 保留候选，不自动晋级 |

**定向独立复算与比赛分层验证（`--verify-mode directed|tiered|blind`，默认 `directed`）**：
- `verify` 始终运行在完全隔离的新会话、独立进程与独立 `scratch/` 中，**严禁向 `verify` 暴露任何答案、脚本代码、输出摘要或推理过程**；
- **`directed`（定向复算，默认）**：主控仅通过 `control.verify_source_hints` 向 `verify` 提供 `solve` 阶段访问过的**只读检材源 ID 与镜像内路径列表**，帮助 `verify` 跳过 5–10 轮盲爬目录、直达原件独立重算并生成自己的 `result.json`；
- **`tiered`（比赛三层分级验证）**：面向限时竞赛算力与时间受限场景：
  - **Tier-A（0 额外模型调用直通 L2）**：`free` 模式、非多选题、`conf ≥ 0.90`、无 `alternatives`、答案格式合法、单一可复算 `result.json` 与提交答案等价、且程序重放 `valid(r, replay=True)` 通过 → 直接晋升 **L2 `verified_light`**（`reason='tiered_fast_replayed_l2'`）并立即释放并发槽；全卷空闲时仍按最低优先级进入 Tier-2 回炉冲刺 L3（失败自动回滚不降级）；
  - **Tier-B（轻复核 `light_review`）**：`0.80 ≤ conf < 0.90` 且非多选、无 `alternatives` → 启动独立定向 `verify`，但会话预算收紧为 `soft_cost ≤ 8 / hard_cost ≤ 18 / max_tool_calls ≤ 6 / max_session_minutes ≤ 5`，提示 1~2 步完成独立核验；
  - **Tier-C（完整定向复算）**：`conf < 0.80`、多选题或存在竞争项 `alternatives` → 走完整 `directed` 独立复算；
- **`blind`（纯盲验）**：不传任何只读路径提示，供最高审计等级或基准对照使用。

**规范化等价比对与程序化可信度 `%`（硬证据门禁 + 可信度双轨）**：
- **答案等价归一化（`pf_reason._answers_equivalent`）**：对单/多选题选项字母（如 `C, A` == `A,C`）、首尾空白，以及非密码/哈希/密钥/flag 类文本标识（如 `Reminder_closing` == `reminder_closing`）执行确定性等价比对；密码、哈希、salt、token、flag 等大小写敏感题保持严格精确匹配。
- **四级程序化可信度裁决（`confidence_pct: 0–99` + `tier: L3/L2/L1/L0`）**：

| 等级 | 状态 | 程序化 `confidence_pct` | 判定条件 | 冻结与调度处理 |
|---|---|---|---|---|
| **L3** | `verified` | **90–99%** | 双方独立执行复算等价一致、无未排除竞争项、格式合规、重放通过 | 收录进 `frozen.json["answers"]`（最高可信） |
| **L2** | `verified_light` | **75–89%** | `free` 模式下：`solve` 具备完整可重放 `result.json` 且无实质矛盾——包括①双方执行等价一致但附带非空 `alternatives` 备注；②`verify` 独立一致但未落盘 `result.json`；③`verify` 预算耗尽而 `solve` 高置信（`≥0.85`）且重放通过 | 独立收录进 `frozen.json["light_answers"]`（不混入 L3 `answers`），GUI 标为“轻验证”；主扫结束有空闲并发时以最低优先级进入 `reopen` 尝试升级 L3 |
| **L1** | `insufficient` / `blocked` | **40–74%** | 证据不足、置信低于 0.80、格式不符或预算中断 | 不收录；进入 Tier-2 空闲回炉池（`--reopen-limit`）二次攻坚 |
| **L0** | `conflict` / `abstain` | **0–39%** | 双方实质分歧、执行结果与答案矛盾或主动弃答 | 不收录；`conflict` 可回炉重置或转人工复核 |

### 6.2 冻结与收录

```text
求解候选 → 分层/独立复算（directed/tiered/blind，零答案泄露） → 程序分级裁决（L3/L2/L1/L0 + confidence_pct）
        → 并行冻结校验（同跑已重放复用 + 源码/回执哈希核验 + 未审计项并行重放） → 事件回放一致
        → 冻结（answers=L3, light_answers=L2, confidence）
```

**并行 `freeze()` 与同跑审计重放复用**：
- 同一 `run_id` 内，凡在 `audit_pending` 或 `tiered` 阶段已通过 `valid(r, replay=True)` 的题目，立即记录确定性重放签名 `_audited_replay_sig`；
- 进入 `freeze()` 时，对 `_audited_replay_sig` 一致的题目执行毫秒级完整性核验（`ContentIO.valid()` 校验 `receipt.json`/`raw.json` SHA-256 + `ContentIO.sources_intact()` 核验当前磁盘原件哈希与镜像版本），无需重复执行已通过的 Python 重放脚本；
- 对跨轮复用或未记录签名的题目，通过 `ThreadPoolExecutor(max_workers=min(workers, 8))` 持锁并行重放（原 128 题 21.6 分钟串行冻结压缩至秒级），最后仍按拓扑顺序 `self.order` 确定性校验依赖并产出 `frozen.json`。

冻结结果绑定：卷面指纹、参数配置、题级修订、证据集摘要；`pf_eval.py` 严格校验 `answers` 与 `outcomes` 及事务日志三方一致，保障 L3 冻结口径不被稀释。

### 6.3 评分口径

评分器只读冻结结果，校验卷面、运行配置与 SQLite 事件三方一致，报告**只输出题号与统计**，不含明文答案。

指标分层：

| 指标 | 含义 |
|---|---|
| coverage | 已验证收录（L3 `answers`，可另计 L2 `light_answers`）/ 计分题数 |
| accuracy | 命中 / 计分题数（无参考表则为 null） |
| precision | 命中 / 已收录 |
| withheld_correct | 被门禁拦下的正确候选 |
| high_wrong | 高置信错误 |
| 复用标记 | 复用验证结果的轮次不得作为独立对照 |

---

## 7. 当前边界与后续演进方向

| 领域 | 当前状态 | 剩余边界 / 后续方向 |
|---|---|---|
| L2/L3 检材与工具 | LovelyCarve 1.7.0（7 插件 50 分析器 + 512 MiB 缓存 + Dokan 2.0s 就绪）、15 个 L3 适配器、`meta/tools_index.json` 与 `scratch/` 已全模式落地 | `hashcat`/`john`/IDA 等交互或高危工具保留在 `local_tools` 按任务边界使用；视频/多图 OCR 仍受 CPU `easyocr` 耗时制约，可按需接入 GPU/视觉模型 |
| L4 证据与跨题事实 | 回执级重放、派生账本 `derived-ledger.json`（含代际替代/撤销）与同子块 `scratch/` 共享已落地 | 尚未建设跨板块全局实体关系图（Fact Graph），复杂跨源关联仍由模型脚本拼接 |
| L0/L1 并发与会话 | 持久 Pi RPC、板块级共享会话（≤6 题/子块）、主动上下文折叠、单轮 `batch`、`solve_first`/`pipelined`、空闲回炉池（预算缩放+保底回滚）、热切换“立即收尾”`runtime-harvest` 与跨会话单题 Token 硬顶（`--max-question-tokens`）已全部落地 | 回炉 `reopen_full` 目前注入失败诊断 `reopen_hint` 后重置求解会话；下一步将引入结构化压缩交接卡 `reopen_brief`（传递已探查路径/死路清单/前次候选摘要而不传长上下文）；仍需按本地多卡吞吐做阶梯标定 |
| L7/L8 验证与实卷对标 | `verify_mode=directed|tiered|blind`、等价归一化、L3/L2 分级与 `confidence_pct`、并行 `freeze()` 与同跑重放复用已落地并通过 260 项离线验收；美亚 128 题 `directed` 全卷实跑达 `112/128`（105 L3 + 7 L2），`tiered` 高速全卷实测进行中 | 需结合真实基准答案表完成 `directed` vs `tiered` 的准确率/耗时/成本配对对照，并补齐獬豸 82 全卷对照 |

---

## 8. 落地顺序

| 顺序 | 动作 | 理由 |
|---|---|---|
| 1 | 修 `invalid_action`：schema 同源、非法参数反馈重规划、不原样重试 | 纯缺陷，成本最低 |
| 2 | 负知识账本 + 检查点续跑 | 消除重试空转，是其余机制的基础 |
| 3 | 成本预算 + 公平份额 + 单题池帽 | 直接解决截断与饥饿 |
| 4 | 停滞检测 + 强制换道 + 强制收尾轮 | 补齐防跑死，此时可安全删 `turn_limit`（已落地：`pf_runtime.py` 按成本与状态决定终态） |
| 5 | 答案契约五字段分离 + 分题型验证策略 | 让候选可被复算 |
| 6 | 检材访问层补全：授权正文读取 + 结构化解析（文本/CSV/JSON/SQLite 已有；消息库、注册表、PCAP、内存、镜像内业务文件为缺口） | 当前最高杠杆 |
| 7 | L1 自由执行（授权内容、超时、留源码与回执，不设 OS 沙箱） | 方法自由最大杠杆，不触碰效果权限（已落地 `pf_exec.py`） |
| 8 | 能力发现 + `capability_requires` + `request_capability` | 让专家分配成为机制而非天花板（申请仍只在表内查找，需补登记链） |
| 9 | **Evidence Store 实体化**：证据卡独立落盘、来源族与时间语义入裁决、版本链与撤销、`alternatives/conflicts` 显式记录、`source_family` 去重 | 无证据库则前面各层结果无法沉淀与复用 |
| 10 | 派生证据管理：解析器版本/参数/覆盖/时间语义随派生记录 | 让"派生值可回溯到原件"成为硬约束 |
| 11 | AIMD 准入 + 每物理盘限流 + 批量提交 | 并发改造 |
| 12 | 阶梯压测（模型 / 工具 / 磁盘 / 混合） | 得到 `N*` 与 goodput 曲线 |
| 13 | L3 离线文档 / L4 公开检索 | 陌生格式自救 |

前 4 步完成后 `turn_limit` 可删；第 12 步之后才谈得上"并发上限是多少"。最新工程基线见 §9.1。

### 8.1 L2 + L3 联合修改方案（结合检材与能力）

> **执行状态（2026-12-17）**：阶段 A–D 已按本方案完成代码落地与离线验收（221 项测试通过）；逐项实现与差距见 §12，本节的“方案”原文保留作设计依据。其中第 4 项的 `hashcat/john` 未作为一等适配器暴露（保留在 `local_tools`+`run_command` 按任务边界使用），第 5 项路径不直接给模型而由主控按适配器内部解析。

目标：把“L2 挂载/直分析”和“L3 工具/专家能力”接成一条链，而不是两套各自为战的模块。总原则：**L2 准备证据（确定性、只读、可追溯），L3 提供能力（工具/适配器/专家知识），L5/L6 选择路径与验证。**

#### 阶段 A（P0）：L2 打好“直接分析”地基
1. **挂载/只读视图正式化**：`LCBackend` 已有 Dokan 只读挂载与 CLI 回退；补充 (a) 每源版本挂载清单与释放 (b) 挂载失败原因与 coverage 写入 `status.json`/回执 (c) 挂载点不暴露给模型，模型只用 L2 语义 ID。
2. **L2 程序直分析（F11）**：对已适配格式在 L2 内产出结构化派生并登记 Evidence Store：磁盘镜像/文件系统目录、文本/CSV/JSON/SQLite、图片尺寸/格式/EXIF、ZIP/TAR 成员清单；每条派生带 `source_id/source_sha256/locator/parser(version,args)/coverage/time_semantics`。L2 只输出“事实与定位”，不给最终答案。
3. **能力-检材映射**：L2 输出 `artifact_kind`（如 `disk_image`/`memory_dump`/`pcap`/`registry_hive`/`mobile_backup`/`sqlite_db`/`image`/`document`），供 L3 选择适配器；L2 不决定“用哪个专家”，只标注形态。

#### 阶段 B（P0）：L3 把本机工具变成“可调度能力”
4. **能力适配器注册表**：从 `tools/toolbox.json`（73 项，路径已实测存在）+ `tool_paths.json` 生成 L3 能力项，字段：`capability_id/tool/path/version/sha256/input_types/params_schema/readonly/timeout/silent_fail/exit_codes/example`。适配器先覆盖：`lovelycarve`（已有）、`tshark`、`volatility3`/`memprocfs`、`sleuthkit(fls/icat/mmls)`、`regipy`、`hayabusa`/`chainsaw`、`exiftool`、`ffmpeg/ffprobe`、`jadx/apktool`、`7z`、`hashcat/john`（按任务边界）。
5. **`CapabilityBroker` 与 `request_capability` 真接通**：`request_capability` 返回 `policy.CAPS` + 适配器注册表中实际可用能力（带路径/参数），并按任务只读/离线/网络边界过滤；不要把任意宿主机路径直接交给模型，返回能力名/ID，由主控按适配器执行。
6. **`policy.CAPS` / `ROUTES` 生效**：`pf_understand.intent.route` 与 `policy.ROUTES` 打通，把 route→建议能力组；`request_capability` 可把新适配器加入当前任务授权（受租约约束）。
7. **统一回执/重放**：L3 适配器执行结果统一走 `call_id/status/source_sha256/raw_ref/sha256/summary` 契约，可重放；失败/静默失败分类不省略。

#### 阶段 C（P0）：恢复并改造专家链（L5/L6）
8. **从旧 8 条链恢复专家知识包**：把 `.agents/skills/chains/*/SKILL.md` 的“入口判断/主路径/分支/陷阱/自检/退出条款”整理为 JSON/YAML 专家包，字段：`expert_id/input_types/route_keywords/capability_requires/budget_hint/verify_profile/guidance/exit_conditions`；`runtime` 按 `intent` 与检材形态注入**建议路径**（不是工具白名单）。
9. **专家分配=声明需求，不设天花板**：专家包 `capability_requires` 由 L3 适配器满足；不足时 `request_capability` 触发登记/授权；`open_ended` 为真正兜底（无专家、全量已登记能力可用、可申请新能力）。
10. **能力缺口可见**：`abstain` 的 gap 分类与“缺哪类能力/哪份证据”写入日志；用于下一轮补适配器。

#### 阶段 D（P1）：闭环验证与回归
11. **合成样例**：每类检材（E01/RAW、内存、PCAP、注册表、SQLite、图片、文档、移动备份）各 1 个最小良性样本，验证 `L2 挂载/解析→L3 能力→专家路径→独立盲验→冻结` 全链可重放。
12. **真实小切片**：每次只取一个检材小切片（不读历史答案），比较“改用 L2 直分析 + L3 适配器”前后候选率/错误率/成本；不达标回滚。
13. **不重复造轮子**：L3 适配器只是包装本机既有可信工具；通用解析优先调用本机 CLI/库，不重写底层算法（与旧 `open_ended` 经验一致）。

#### 优先级判断
- **P0 先做 4–6（L3 适配器 + `request_capability` 真通）与 2–3（L2 直分析产物）**：这是当前“有工具但用不上/无候选”的直接修复，成本最低收益最大。
- **P0 同步做 8（专家包恢复）**：把 5 条 1 句 guide 升级为可执行专家知识，避免再次“零引导”。
- **P1 做 11–12（回归/小切片）**：没有真实小切片验证，不扩大全卷重跑。

---

## 9. 验收标准

### 9.1 工程（当前基线）

2026-12-23 最新基线：**273 项离线测试全部通过**（`python -I -B -X utf8 scripts/accept_runtime.py`，19 个测试套，0 失败），完整覆盖隔离、事务、恢复、取消、限流、裁决、评分、GUI 分流与全参数控制台、格式魔数探测、派生溯源、L3 适配器、专家知识包、持久 Pi RPC 与主动上下文折叠、文件指针与持久 `scratch/` 工作区、`read_ref`、`batch` 复合执行、自然整块+三事件动态拆分、定向/分层验证（`directed|tiered|blind`）、并行 `freeze()`、热切换 `runtime-harvest`、长尾防爆闸门以及全量代码审计安全/并发回归。

### 9.2 能力（未通过，待建立）

用 20 题良性集：

| 类别 | 题数 |
|---|---:|
| 文件属性 | 3 |
| 文档与图片 | 3 |
| 数据库与表格 | 4 |
| 时间线 | 3 |
| 跨检材关联 | 3 |
| 未知格式 | 2 |
| 证据缺失（应有正确弃答） | 2 |

最低目标：

- 20 题全部有明确终态；
- 18 道可解题中 ≥15 道形成有效候选；
- 2 道缺证据题不得产生虚假证据；
- 无相同非法参数重复重试；
- 无未分类的强制退出；
- 每条收录证据可追溯到原始来源；
- 不以放宽验证换取覆盖。

通过后再扩到真实全卷。

---

## 10. 三个终验问题

1. **换一道没见过的题，还能不能跑？** —— 靠能力发现 + 自由执行 + open_ended 兜底。
2. **换一个模型（含 27B 级），还能不能跑？** —— 流程与模型解耦，路由可退化为规则表。
3. **正确率有没有可度量提升？** —— 靠隔离评分 + 配对对照，而不是自评。

---

## 11. 一句话总结

```text
程序控制：生命周期、资源预算、数据权限、状态事务、证据记录、验证收录
Agent 决定：分析方向、检材关联、工具选择、数据处理方法、分析程序设计、
            知识查询、策略切换、能力缺口申请
```

**主控是程序，但解题主体必须是一个拥有足够分析能力、探索能力和纠错能力的智能体——而不是一个只能从有限 JSON 动作里选一个的模型。**

---

## 12. L2 + L3 联合修改落地记录（2026-12-17，阶段 A–D）

本节记录按 §8.1 实施的代码与测试结果，作为对上文的现状更新（旧段落中“未实现/仍为待办”的表述以本节为准）。

### 12.1 阶段 A：L2 只读视图、格式探测与直分析

| 能力 | 代码实现 | 行为与边界 |
|---|---|---|
| 格式探测（用户要求：读文件开头 16 进制） | `ctl/pf_formats.py` | 读取最多 4KB 前缀（`PROBE_BYTES=4096`），按魔数优先判定 `artifact_kind/format/confidence`，仅将扩展名作为提示；输出首 64 字节 `head_hex`、`extension_mismatch`、`l2_adapter`、`l3_capabilities`、`available/missing_capabilities`、`adapted`、`reason`、`hint`。覆盖 SQLite3、PNG/JPEG/GIF/BMP/WebP、ZIP/TAR/GZ/7Z/RAR/XZ/BZ2、PDF/OLE/Office、PE/ELF/Mach-O/class/DEX/APK、注册表 hive、EVTX、PCAP/PCAPNG、EWF/RAW/分区镜像、内存转储、文本/CSV/JSON。未知二进制与空文件不静默当成文本。 |
| 未适配格式反馈给 AI | `pf_bridge.py`/`pf_content_io.py`/`pf_runtime.py` | `control.format_unadapted` 给出 `artifact_kind/format/reason/head_hex/feedback/missing_capabilities`；`control.format_notice` 明确要求模型据此 `request_capability`/`probe_format`/`run_adapter` 或 `run_python`，确实无法处理时 `abstain.gap="unsupported_format"`（新增 GAP 分类）。`lc_path`/`describe_content`/`probe_format` 回执带 `format_feedback`、`format_gap`，`status.json` 写入 `format_gaps`。问题范围小文件在 `build_prompt` 内仅用头部探测生成 `control.formats/format_inventory`，对未知/未适配文件不强制整文件提取。 |
| L2 直接分析（确定性派生） | `ctl/pf_derive.py`、`pf_content.py`、`pf_bridge.py` | 对已提取副本生成受控派生：图片尺寸/EXIF（Pillow）、ZIP/TAR 成员清单（≤200 项，标记 `truncated`）、CSV 列头、JSON/JSONL 顶层与键、SQLite 表与覆盖；每条派生含 `parser/pf-derive-v1`、`parser_args`、`source_id`、`source_sha256`、`locator`、`parent_evidence`、`coverage`、`time_semantics`、`material_sha256`，落盘 `runtime/.../derived/<hash>.json`（原子、幂等）。L2 只输出事实与定位，不产出最终答案。 |
| 提取的格式判定 | `pf_content.py` | 文件/镜像内文件提取不再以扩展名决定 SQLite：先读头部探测，`artifact_kind=="sqlite_db"` 才走 SQLite 快照；无扩展名 SQLite 正确识别，伪 `.db`（如 Thumbs.db）回退 raw。 |
| 只读挂载清单与释放 | `ctl/lc_bridge.py`、`pf_runtime.py` | `LCBackend.mount_info()` 记录每源挂载根/模式（dokan/cli）/失败原因（不强制提前挂载），`release_mounts()` 仅在任务私有 `runtime/lc-mount/<源>` 下卸载创建的挂载；运行结束 `finally` 中先释放挂载再关闭 LC 会话；`status.json.mounts` 暴露覆盖口径（不含宿主机路径）。 |

### 12.2 阶段 B：L3 能力适配器与 request_capability 真接通

- `ctl/pf_adapters.py`：从 `tools/toolbox.json` 与 `config/tool_paths.json` 加载，15 个本机适配器全部可用（LovelyCarve、sleuthkit/fls、tshark、volatility3、MemProcFS、regipy、hayabusa、chainsaw、exiftool、ffprobe、7zip、strings、jadx、apktool、oletools/olevba）。每条记录 `capability_id/tool/kind/capabilities/input_types/path/version/sha256/readonly/offline/argv/params/input_schema/timeout/silent_fail/exit_codes/example`，加载只做存在性与 SHA-256 校验、不启动进程；对外 `describe()` 隐藏宿主机路径与 argv，只给能力元数据与输入 schema。
- 执行：`run_adapter`（新增内容工具）只接受已授权内容 ID（`file` 或镜像内 `lc_file`）与固定参数（如 regipy `key`），由主控暂存到调用目录/只读原件内部路径后以固定 argv（无 shell）执行；`accepts_original` 适配器（tshark/volatility3/MemProcFS/sleuthkit/regipy）对无法整体暂存的大镜像/内存/PCAP 直接只读传入原件路径且不向模型暴露该路径；输出经过 `<INPUT>/<INPUT_DIR>/<WORK>` 归一化，避免临时路径泄漏并保证重放稳定；回执统一 `call_id/status/source_sha256/raw_ref/sha256/summary/adapter_id/exit_code/adapter_issues/adapter_gap`，`ContentIO.replay()` 以保存的 `adapter_id` 重新执行并比对 stdout/stderr/exit/timed_out 哈希；适配器失败/静默失败（`silent_fail_hint/empty_output`）分类为 `error/empty` 并写入 `adapter_gap`。
- `CapabilityBroker`/`request_capability`：现有 `CapabilityBroker` 继续承担只读元数据/文档检索；`Runtime.request(request_capability)` 除 `policy.CAPS` 外查询适配器注册表（按能力名/适配器 ID/`policy.ROUTES` 能力组匹配），返回 `tools` 与 `adapters`（含能力、参数 schema、版本，不含路径）；无结果时 `capability_missing` checkpoint。`control.capabilities` 同时标出核心工具与适配器能力，`control.adapters` 列出精简介质；`control.local_tools` 注入本机 54 个 CLI 的绝对路径（来自 toolbox/tool_paths），解决多数工具不在 PATH 的问题。
- `policy.CAPS` 加入 `probe_format/run_adapter` 并扩展 `metadata`；`policy.ROUTES` 从 5 条扩到 12 条并真正被 `request_capability` 和 `control.route_capabilities` 使用；`GAPS` 新增 `unsupported_format`。
- 适配器/探测回执只作为分析辅助：`pf_reason._cards` 单独用 `content_helpers` 认证（不要求 `source_sha256`、不计入 `valid_content`、不可被引用为答案证据），最终答案仍必须落到 `run_python/run_command` 的 `result.json` 或结构化内容工具；`Runtime.valid` 自动复核跳过 `run_adapter` 重放（避免重跑重型工具），`ContentIO.replay()` 仍可按需精确重放。

### 12.3 阶段 C：专家知识包（恢复旧 8 条链 + open_ended）

- `ctl/pf_experts.py`：从 `.agents/skills/chains/<id>/SKILL.md` 解析 9 个包（mem_forensics、net_traffic、file_stego、mobile_app_db、server_db、reverse、timeline_log、win_artifact、open_ended），字段含 `expert_id/input_types/route_keywords/capability_requires/route_hints/budget_hint/verify_profile/tools_hint/guidance（入口判断、主路径、分支、陷阱、自检等）/exit_conditions/advisory=true`。
- 选择与注入：`select()` 按题面关键词、检材 `artifact_kind`、`intent.route` 打分（只保留得分≥2，避免无关第二专家；无命中回退 route→expert 或 open_ended；reroute 强制 open_ended）；`build_prompt` 注入 `control.expert`（最多 2 个包，建议路径/陷阱/退出条款 + 能力满足/缺失状态 + 声明“不是工具白名单”），并在运行时落盘 `expert-routing.json`、写入 `manifest.expert_routing`。专家只是知识建议，不裁剪 `available_tools`，任何已登记能力仍可使用，`handoff`/`request_capability` 可随时换道；`pf_understand.GUIDES` 更新为探格式/申请能力/按魔数识别的口径并新增 `expert_hint`。

### 12.4 阶段 D：验证与新增测试

- 新增 `scripts/test_pf_formats.py`（12 项）：魔数优先于扩展名、未知/空文件反馈、hint_hex、常见格式、适配器注册表（无执行/无路径泄漏/缺失检测/固定 argv/参数校验/真实 exiftool 调用与输出稳定）、专家包字段/选择/能力缺失提示、派生溯源。
- 扩展 `scripts/test_pf_bridge.py`（+4 项）：无扩展名 SQLite、伪 `.sqlite` 文本、未适配二进制读取拒绝与反馈、`probe_format` 回执不触发提取且可重放、`run_adapter` 回执可重放与失败分类、适配器回执不可作为答案证据。
- 扩展 `scripts/test_pf_runtime.py`（+5 项）：未适配格式进入 `control.format_unadapted/status.format_gaps` 且不整文件提取；`probe_format` 工具闭环；`request_capability` 返回适配器且无路径泄漏；完整 `run_adapter` 调用计数；上下文限额裁剪；专家路由产物与 manifest 字段。
- 扩展 `scripts/test_pf_media.py`（+3 项）：媒体层 `probe_format` 的魔数/十六进制、扩展名不符、未知格式与回执校验。
- 扩展 `scripts/test_pf_policy.py`（+1 项）：`unsupported_format`、`ROUTES`、`probe_format` 能力项生效。
- 新增 `scripts/test_pf_bridge.py` 派生账本 3 项与内容作用域回归 1 项：新代替代/原地修改撤销/来源移除孤立/重复读取幂等、`lc_path` 按 `content_source` 匹配 `media_ids`。
- 运行 `python -I -B -X utf8 scripts/accept_runtime.py`：**239 项全部通过**（2026-12-21；新增 `pf_concurrency` 14 项，见 §12.7），`pf_formats` 已纳入套件与哈希清单。

### 12.5 Session 上下文、五层 Token 阈值与内联/落盘分层设计（2026-12-22 演进定稿）

**设计目的**：Agent 的持久化“唯一真值”始终在 **SQLite 事务日志 + 回执目录 + 负知识账本**；在默认持久 Pi RPC 会话（`--session-mode rpc`）下，会话内存仅作可丢弃加速层（利用前缀 KV-Cache 复用、崩溃或折叠时从 SQLite 重建）。因此上下文治理需要同时解决三件事：① 首轮冷启动极简瘦身；② 常规探索尽量留在热 KV-Cache 内不频繁断档；③ 长尾探索有硬顶封控不烧穿预算。

#### 12.5.1 五层上下文 / Token 阈值口径（避免混淆）

| 层级 | 参数 / 常量 | 当前默认值 | 作用对象 | 含义与取舍 |
|---|---|---|---|---|
| **L1：物理窗口硬顶** | `context_limit_tokens`（`--context-window`） | 在线 **`1,000,000`（1M）**；离线按 `models.json` `contextWindow` 动态取（默认 `32,768`） | 单个 Pi 会话对话历史 | 声明底层模型物理上下文上限（如 `deepseek-flash` / `deepseek-v4-pro` 实配 `1M`） |
| **L2：主动折叠软阈** | `compact_soft_tokens`（`--compact-tokens`） | 在线默认 **`128,000`**（`--compact-turns 0` 纯 Token 触发）；离线按 `context_limit × 65%` | 单个 Pi 会话累计 `input+cache` | **决定三大关键平衡**：① 跨步工作记忆连贯性（越大越不剪断复杂关联/板块共享记忆）；② KV-Cache 寿命（过小或高频按轮次强折会打碎热缓存、按 ¥2/M 冷启动重付前缀）；③ Context Rot（>128k 后塞满报错/死路易污染注意力）。在线 1M 模型实测 `128k` 最快（`253s`）、缓存命中最高（`91.9%`），离线小窗口必用动态 `65%` |
| **L3：单帧消息防爆帽** | `CONTEXT_LIMIT_BYTES` / `CONTEXT_LIMIT_CHARS` | **`64 KB / 42,000 字符`** | 单次 `build_prompt()` 输出帧 | 防止单条工具输出撑爆单步输入；超限时按 `CONTEXT_STAGES=((100,12,1400),(40,10,700),(10,8,320),(3,6,160))` 逐级裁剪旧观察摘要，仍超才报 `context_limit` |
| **L4：首轮冷启动体积** | `build_prompt()` 首帧实测 | **`11k–12k 字符`（≈5.5k tokens）** | 新会话 / 折叠后重建首轮 | 经 2026-12-22 瘦身（隔离 12 个旧 media 工具与无关 catalog + 指针化重型工具表 + 精炼协议头），从 `24.7k` 压降 52%–53% |
| **L5：单题总账单硬顶** | `max_question_tokens`（`--max-question-tokens`） | CLI 默认 **`2,500,000`（2.5M）** | 单题跨会话/折叠/回炉累计计费 Token | **不是上下文窗口**，而是单题防长尾烧钱总封顶；`solve` 触顶强制收口交候选，并自动为 `verify` 预留 `+350k` 轻核验宽限 |

#### 12.5.2 静态信息“内联 vs 文件落地指针”分层策略（在线 / 离线通用）

| 内容类型 | 策略 | 架构依据 |
|---|---|---|
| **协议头（Instruction Header）** | **精炼内联（严禁落盘）** | 存在**引导悖论**：第 1 轮调用工具前模型必须已掌握严格 JSON 动作契约（`tool`/`batch`/`answer`/`abstain`）；放进工具输出会降低指令遵循权重并随折叠丢失。正确做法是压缩冗余文本（[pf_reason.py](file:///<PROJECT_ROOT>/ctl/pf_reason.py) 已由 `4,062` 压至 `1,874` 字符）而非落盘。 |
| **高频核心工具 Schema + 1 行适配器 ID 列表** | **紧凑内联** | 授权为 `content-sources` 的题目仅内联 `CONTENT_TOOLS`（~3.0k 字符）与 1 行 `control.adapters` ID 名单（~161 字符），严禁泄漏旧 `media.tools` 或跨源无关 `catalog`；避免模型多花 1 轮（8k–12k token）去探查基础工具名。 |
| **重型静态大表（`local_tools` 路径 / `capabilities` 全矩阵 / 适配器详细参数）** | **文件落地指针（`PF_META_DIR/tools_index.json`）** | `rpc`/`rpc-tools` 模式下仅传 `meta_index` 指针与 1 句说明，省去每会话 `~4.4k` 字符未缓存前缀；对离线 32k 小窗口模型可节省 7%~14% 宝贵上下文并降 TTFT，对在线模型可使 `run_python`/`run_command` 脚本以 **0 模型 token** 直接读取 `PF_META_DIR/tools_index.json`。 |

- `control.context` 与 `manifest.context` 持续记录 `limit_bytes/limit_chars/stage/trimmed`；`pf_reason.prompt()` 严格隔离 `solve`/`verify` 回执视图与已验证依赖事实。
- **2026-12-22 实证标定（`64K` vs `96K` vs `128K`，7 题混合切片：3 简单 `Q20/Q73/Q99` + 4 难题 `Q14/Q26/Q39/Q84`，`--compact-turns 0` 纯 Token 触发，`deepseek-flash`）**：
  - `64K`：`595.0s`、`3.21M` / ¥1.39、`hit=90.0%`、`comp=1`（`Q14` 刚过 64K 即被折叠慢 32s）、`6/7` 对（`Q84` 超时阻塞）；
  - `96K`：`290.3s`、`4.13M` / ¥1.82、`hit=90.4%`、`comp=0`、`6/7` 对；
  - **`128K`**：**`253.1s`（最快）**、**`3.76M` / ¥1.48**、**`hit=91.9%`**、`p50=1.65s / p95=5.17s`、`comp=0`、`6/7` 对（且 `Q39` 三组全对）；
  - **关键发现**：首轮 Prompt 瘦身至 `11k–12k` 后，即使 39–48 轮长难题单题峰值也仅 `62k–66.3k`；此前大量折叠的主因是旧 `--compact-turns 12` 过早按轮次切碎热缓存。在线 1M 模型采用 `--compact-tokens 96000~128000` 并放宽/关闭 `--compact-turns`（配 `--max-question-tokens 2500000` 兜底）可同时获得最高速度、>90% 热缓存与最强跨步记忆连贯性。
- **未知工具会话内纠偏与 `load_expert` 动态按需加载专家链（2026-12-23）**：
  - `pf_runtime.replan()` 新增 `unknown_tool_bad` 计数——模型误将本机 CLI（如 `tshark`/`exiftool`）直接填作内置 `tool` 名时，前 2 次不计 `bad`、不触发 `handoff`，原地提示内置工具名清单与 `PF_META_DIR/tools_index.json` 读取方式，保住热会话与 KV-Cache；连续 3 次未改才计入 `bad` 触发安全阀；
  - 8 份正交原子专家链手册启动时统一落盘至 `PF_META_DIR/experts/<id>.md` + `index.json`；引入**载体优先路由（Carrier-First）**：当授权检材为整盘镜像（如 Linux `WKH-03`）但目标涉及流量封包时，先由载体专家（`server_db`/`win_artifact`/`mobile_app_db`）定位镜像内目标文件并落盘 `scratch/`，再由模型在**同一热会话内**按需调用 `{"action":"load_expert","name":"net_traffic"}` 一次性增量获取 `control.loaded_expert_playbook`（最多叠加 3 个专家、0 冷启动、不毁 KV-Cache、后续轮自动清除防重复膨胀）。
- **自然整块入场 + 板块级共享 `scratch/` + 三事件动态拆分（2026-12-23，在线/离线通用）**：
  - 将 `--block-max-questions` 默认改为 **`0`**（`>0` 仅作兼容强制静态上限）：启动时按自然根板块（`B1..B9`）整块分组，**严禁开局盲目预切**；同一自然板块下所有 `solve` 会话（含动态拆分子块与摘出慢题）**解耦并共享同一份 `sessions/block_<root_id>/work/scratch/`**（`verify` 仍物理隔离），并在 `control.shared_scratch_files` 自动向后续同胞题暴露已落盘共享产物。
  - 运行期动态拆分遵循**在线/离线统一的优先级与窗口防死锁契约（v4.1 加固）**：
    - ① **窗口同子块去重与目标并发对齐**：`block_sessions` 模式下 `active_questions` 对每个子块最多只准入 1 道 `solve` 题（彻底消除同块排队题占死窗口槽位导致新偷子块进不去的饥饿）；`solve_target` 对齐 `min(workers, question_window)`，避免离线 `model_slots < question_window`（如 4 vs 5）阻断 Work-Stealing。
    - ② **Event C 优先（Post-Recon Work-Stealing）**：在所有可跑自然板块均已启动后，空闲槽位**优先**从 `recon_ready` 大块尾部窃取连续余题建立稳定子块（`rb#D*`，共享 `block_<root_id>/work/scratch/`），零干扰原热句柄，让原块与新子块各自保持长程 KV-Cache 复用。
    - ③ **Event B 保底（True Straggler Detach）**：仅在 Event C 后仍有剩余空槽（例如某板块首题卡死尚未 `recon_ready`）时按剩余空槽限额触发；**移除易误杀热块的 Token 阈值触发**，改为纯真长尾判据（在线 `≥14 轮` 或 `≥180s 且 ≥6 轮`；离线 `≥12 轮` 或 `≥300s 且 ≥6 轮`），且摘出的 `attempt=0` 题在 `maybe_compact()` 仍保留 `1.25x` 块级压缩余量（杜绝摘出后 `55k→44k` 秒压清缓存）。
    - ④ **Event A 独立记账与事件落盘**：换题高上下文/污点清零单独记为 `context_rotations` 并同步累加 `rec.compactions`（不再混算进 `dynamic_splits`）；Event B/C 实时落盘至 `run_dir/dynamic-splits.jsonl` 并刷新 `session-routing.json`。

### 12.6 未完成/边界（诚实口径）

- 需要真实模型的 A–D 小切片重测尚未在本次改动后执行（本次只做离线/合成验证）；下次真实模型运行需重新评估新工具对上下文与成本的影响。
- 适配器集合覆盖 15 个高频只读工具，`toolbox.json` 其余 GUI/交互/攻击性工具（如 hashcat/john/IDA/VeraCrypt/Passware）未作为一等适配器暴露（仍可通过 `run_command`+`local_tools` 路径按任务边界使用）；`mftbrowser/MFTBrowser` 等 GUI 工具未适配。
- 图片 OCR/视频分析仍依赖 `run_python` 中的 Pillow/easyocr/cv2，非独立适配器；内存/PCAP/注册表等适配器只做摘要级入口（固定插件/参数），复杂插件序列仍需模型在 `run_python`/`run_command` 中编排。
- `derived/` 持久化已补**派生账本与跨轮自动撤销/替代**（2026-12-17）：`pf_bridge.py` 维护 `content-study/derived-ledger.json`（active/superseded/revoked/orphaned + 事件），写入同源新代时旧派生标记 `superseded`，启动对账在来源移除/定位消失/文件版本变化时标记 `orphaned`/`revoked`；`derived_index()` 默认只返回 active，`status.json` 写 `derived` 与 `derived_status`。旧派生文件保留审计不删。`evidence-index.json` 仍是回执级索引，非完整 L4 事实图。

### 12.7 2026-12-21 会话-专家-并发 P0/P1/P2 落地

详见 [AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md](AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md) 与 [PROJECT-IMPLEMENTATION-STATUS.md](PROJECT-IMPLEMENTATION-STATUS.md) §9：新增 `pf_session_manager.py`（session 绑定/专家预算与验证档案/配额/handoff）、`pf_rpc.py`（Pi RPC 持久进程）、`pf_tool_gateway.py` + `pi_forensics_extension.ts`（Pi 原生工具回调）及 14 项离线测试；离线验收 239 项通过；真实合成单题 `rpc`/`rpc-tools` smoke 均 completed/verified=1。旧全卷任务因代码身份变化需新任务/重跑。

### 12.8 2026-12-22 真实全卷实跑调优与三大架构升级（248/248 验收，全卷 102/128 验证通过）

在美亚 2026 个人赛初赛 128 题全卷（DeepSeek `deepseek-flash` + LovelyCarve 1.7.0 + 7 插件 / 50 分析器）实测基础上，完成以下升级并全部通过 **248/248** 离线验收（详见 [AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md](AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md) §9）：

1. **LovelyCarve 1.7.0 与 512 MiB 流式缓存层**：`lc_bridge.py`/`pf_bridge.py`/`pf_exec.py`/`pf_content_io.py` 接入 LC 1.7.0 case 守护进程、Dokan 只读零拷贝、插件分析器 `lc_analyze`（7 插件 50 分析器）以及 512 MiB 流式落盘缓存 + 硬链接复用，彻底打通 121 MiB PCAP 与 125 MiB 注册表读取，并消除 `_replay_exec` 与 `timeout` 辅助回执误报 `stale_evidence`；`pf_reason.py` 修复 8 MiB `raw.json` 读取截断与“阿拉伯数字”格式正则误判。
2. **主动上下文折叠压缩（Active Context Compaction）与 Prompt 瘦身**：`pf_session_manager.py` 新增 `maybe_compact()` 与动态上下文上限解析——**在线模式默认 1M 硬上限 + 32k 成本软折叠阈值**，**离线模式按 `~/.pi/agent/models.json` 中模型 `contextWindow` 动态取 65%**（并辅以默认 8 轮定期折叠）；同步裁剪首轮 `control` 冗余（`local_tools`/`adapters`/`capabilities`）与增量帧重复字段，收紧 `pf_experts.BUDGET_PROFILES`；同时解耦 `soft_cost`（仅软提醒 `control.budget_warning`）与 `hard_cost`（硬切断，且为 `_fmt_replan` 保留 1 次写 `result.json` 宽限），升级选择题纯字母与非空 `alternatives`（`conf>=0.60`）预提交护栏。
3. **非 `verified` 空闲回炉二次攻坚（Two-Tier Terminal + Reopen Pool）**：`pf_runtime.py` 新增 `--reopen-limit`（CLI 默认 `1`），仅 `verified` 视为理想终态；当主扫 `pending`/`drafted` 清空且并发槽空闲时，自动按 `blocked(有候选) → insufficient → conflict → blocked(无候选)` 优先级重开独立会话攻坚（保留 `reopen_history` 审计但不泄漏给 `verify`）。
4. **离线 `solve_first` / 在线 `pipelined` 双模式自适应调度**：`pf_runtime.py` + `forensics_ctl.py` 新增 `--schedule-policy auto|pipelined|solve_first`（CLI 默认 `auto`），离线/低并发（`local` 或 `model_slots <= 3`）自动启用 `solve_first`（全并发先扫完一遍全卷拿保底候选，释放题窗后再集中盲验，并保留最后 35% 时间作盲验保底）；在线高并发自动启用 `pipelined` 交错流水线 + 根板块（`B1..B9`）轮询准入 + 槽位随 `--workers` 自动扩缩。
5. **CLI/GUI 一致性与实测收益**：`pf_runtime.py` 中断 `finally` 不再把未开始 `pending` 题误标 `blocked`，`prepare()` 实时 `publish()` 进度；`gui/index.html` 与 `gui/server.py` 完整展示 `进度(已结束)`、`已作答`、`已验证` 与 `轻验证`。37 道最难余题补跑实测单题均耗降至 **`0.98M tokens`（总计 `36.42M` / ¥24.72，`206` 次主动折叠，较重构前 `2.66M/q` 压降 2.7 倍）**，全卷合并独立验证通过达到 **`102 / 128`（79.7%）**；随后完成通用四大模块（文件指针与持久 `scratch/`、`batch` 复合执行、板块级共享会话、定向复算与分级可信度，已融入上文 L1/L2/L3 与 §6 正文），离线验收更新为 **252 / 252 全部通过**。

### 12.9 2026-12-22 长尾治理、比赛分层验证、并行冻结、热切换立即收尾与 GUI 全量重做（260/260 验收）

基于美亚 128 题全卷单次无中断实跑 `meiya-full-abcd-1222`（`105 L3 + 7 L2 = 112/128`，0 `failed`，0 `429`，`140.05M tokens` / ¥78.39，墙钟 `135.0 min`，其中 Tier-1 `63.4m` + 回炉 `50.0m` + 串行 `freeze()` `21.6m`）的阶段级剖析，完成了以下 6 项核心升级并通过 **260 / 260** 全量离线回归：

1. **修复两项高危工程缺陷 + 低级参数防无效 handoff**：
   - `reopen_full` 覆盖清空前备份 `_solve_backup`，回炉若遇预算耗尽/弃答/失败且无新候选时自动恢复上轮非空答案（避免 `Q3='KaHo'`、`Q15='B'` 答案蒸发）；
   - `closing=True` 下若模型误调工具，先给 1 次强制收尾提示 `closing_notice`（`closing_nudges` 计数）要求基于已有回执输出当前最优候选 JSON，而非直接标 `blocked`；
   - `pf_rpc._normalize_action()` + `pf_content_io.authorize()` 自动映射参数别名并剔除无害注释键；`pf_runtime.replan()` 区分 `param_bad`（低级参数/重复调用，同热会话内纠错最多 3 次不触发 `handoff`）与真正策略失败 `bad`。
2. **四道长尾止血闸门**：`SessionManager.handoff()` 继承旧会话已用成本/工具/时长（不再清零放大 2×–4×）；`reset_for_reopen()` 按 `--reopen-budget-scale`（默认 `0.65`）收紧回炉预算；新增跨会话单题 Token 硬顶 `--max-question-tokens`（CLI 默认 `2,500,000`）；对超顶及已烧超 `1.5M` 仍为空答案 `abstained_no_progress` 题实施回炉 ROI 门控。
3. **比赛三层分层验证（`--verify-mode tiered`）**：详见 §6.1（Tier-A 0 模型重放直通 L2 / Tier-B `light_review` 轻量定向复核 / Tier-C 完整定向复算），兼顾竞赛速度、成本与 L3/L2 可信分层。
4. **并行 `freeze()` + 同跑审计重放复用**：详见 §6.2，`ContentIO.sources_intact()` 保障磁盘原件完整性校验不降级，将 21.6 分钟串行冻结压至秒级。
5. **热切换“⚡ 立即收尾”（`runtime-harvest` / `runtime/harvest.flag`）**：运行期随时触发，优先暂停 Verify 并加速全卷未作答题保底拿候选，全卷出答案后自动清除 flag 并无缝恢复正常 Verify 与 Reopen。
6. **GUI 全量重做（LovelyCarve 风格 + CLI 全参数对齐）**：重做 `gui/index.html` 与 `gui/server.py`，补齐在线模型验证（`auth check` + 真实对话 `ping`）、9 条专家链与路由面板、逐题证据回执与回炉审计面板、顶栏/总览/分板块/单题多维耗时展示、以及 `⚡ 立即收尾` 热按钮。
7. **结构化压缩回炉交接卡 `reopen_brief`、`--reopen-l2` 开关、`max_question_tokens` 验证宽限与时区/专家链调优（同日补齐）**：
   - `reopen_full` 通过 `_build_reopen_brief()` 从上轮 SQLite 回执确定性提取 ≤1.2KB 结构化交接卡（`visited_paths` / `dead_ends` / `prev_solve_answer` / 失败诊断），**仅注入回炉 `solve`、严禁透传 `verify`**；
   - 新增 `--reopen-l2` / `--no-reopen-l2` 开关（`tiered` 模式下默认关闭，避免 100+ 精度达 94.1% 的 Tier-A L2 占满回炉队列，确保全卷 50 分钟内自动闭环 `freeze()`）；
   - `max_question_tokens` 触顶强制 `solve` 提权收口交候选后，自动为 `verify` 预留 `+350k` token 的 `light_review` 核验宽限，确保收口题仍能正常完成独立核验；
   - 修正 `timeline_log` / `mobile_app_db` 专家链中“盲目统一转 UTC+8”错误规则，改为 `control.timezone_rule` 三步时区硬核自检（题干时区 → 检材系统时区 → 双打印核对跨天）并补强 iOS 备份 `Manifest.db`/CoreData 2001 纪元指南；`prepare()` 注入板块与检材文件名上下文解决 PCAP 题漏路由 `net_traffic` 问题，同时精简 `control.expert` 冗余字段。

### 12.10 2026-12-23 全量代码审计加固与新静态取证工具落地（273/273 验收）

在完成动态分块 v2（在线/离线统一修复）及补齐逆向/APK/恶意样本分诊工具（`tools/malware_triage.py`）、受损 PNG 诊断修复工具（`tools/png_repair.py`）与 `reverse` / `file_stego` / `mem_forensics` 专家链快速通道后，对全仓库 5 大子系统开展逐行代码审计并一次性完成全部确认缺陷的修复与回归测试：

1. **L0/L1 调度并发、死锁与 RPC/会话线程安全**：
   - `pf_runtime.py`：新增 `schedule()` 窗口外失败依赖前置级联（根治 `question_window` 满窗或 `solve_first` 循环等待时的依赖死锁）；修复 `global_closing` 空窗提前退出跳过 `freeze()` 的缺陷（`_closed_early` 标记）；修正 `prepare()` 解析 `blocks.json` 早于 `expert_routing`；修正 `harvest_retry` 成本回退、`_fmt_grace` 竞态与 `handle_tool_callback` 独立子目录 `cb_N`/全资源锁；补齐 `_readers_lock` / `_counters_lock` 线程安全与 `Event B` 仅在非 in-flight 时摘出。
   - `pf_session_manager.py` & `pf_rpc.py`：全程加锁保护 `SessionManager` 句柄生命周期与状态访问（执行 `handle.run()` / `new_session()` 前释放锁避免阻塞并发池）；禁止 `rpc-tools` 模式复用冻结 `PF_SESSION_ID` 的 `blk:` 句柄；修复 `handoff()` / `reset_for_reopen()` / `_evict_idle()` 句柄泄漏；`pf_rpc.py` 有界读取（16 MiB 单行、4096 队列上限）、修复 JSON 容错反转义/重复键处理与 429/重试/句柄回收。
2. **L2/L3 证据隔离、只读边界与执行安全**：
   - `pf_exec.py` & `pf_bridge.py` & `pf_content_io.py` & `pf_content.py`：移除可写 `lc-cache` 硬链接改为 `shutil.copy2` 拷贝并绑定 `image_source_hash`（根治 solve→verify 缓存投毒）；`_winapi.CreateJunction` 取代 `cmd.exe mklink /J`；拒绝镜像路径穿越（`_clean_lc_path`）与 `read_ref` 越界读取；`sources_intact()` fail-closed 校验；修正 SQLite 头部页数偏移（`data[28:32]`）、`extract()` 目录越界判断与 Windows 索引锁重试。
   - `lc_bridge.py` & `pf_adapters.py` & `pf_formats.py` & `pf_script.py`：拒绝挂载视图内符号链接宿主机逃逸（移除 `os.path.realpath` 越界读）；修复 `extract_to()` stderr 管道死锁与取消检查；有界缓存与 `close()` 先卸载再关案；禁用交互挂起的 `memprocfs`、`.bat/.cmd` 元字符防御、修复 `invoke()` 大输出 OOM 与 `hayabusa` 规则参数；修正 `pf_formats.py` BitLocker 8 字节魔数、OOXML 识别、大小写 `<!DOCTYPE HTML>`、PE 优先于宽松 MBR 以及截断 UTF-8 尾部回退；修复 `pf_script.py` 切片、首步取消与字符串/范围溢出检查。
   - `tools/malware_triage.py` & `tools/png_repair.py`：移除硬编码工具路径（改由环境变量/`config/tool_paths.json`/PATH 解析），大样本流式哈希与内存封顶，`png_repair.py` 补充 `zlib` 解压字节上限防解压炸弹。
3. **L4/L7 裁决、工作台与评分一致性**：
   - `pf_workbench.py`：补齐字符串 `ne` 与 `limit` 别名、修复布尔列过滤优先级与 `None`/负毫秒日期格式化、修复 `concat(sep)` 与控制字符正则。
   - `pf_reason.py` & `pf_policy.py` & `pf_understand.py` & `pf_experts.py` & `pf_eval.py`：修复 `_values()` 漏提取浮点数、`check_format()` 误把“保留2位小数/32位系统”当定长约束、非选择题禁止字母换位等价（防止 `"CAFE"=="FACE"`）、`b_ok and not a` 封顶 L2；`pf_experts.py` 英文短词边界匹配防子串误路由；`pf_policy.py` 有界 `seen` 防 SQLite 膨胀；`pf_eval.py` 校验 `light_answers` 完整性并排除合成 `exec:` 观测键。
4. **L9 GUI/CLI 安全加固与去硬编码**：
   - `gui/server.py` & `gui/index.html` & `ctl/forensics_ctl.py`：新增 `safe_qid()`、`safe_task_name()` 点穿越防护、`/api/text` 报告目录严格归属校验、`do_POST` `Content-Length` 10 MiB 封顶与 `Origin` 同源 CSRF 校验、非 loopback 绑定默认启用 Token 鉴权、`discover_models` 仅允许 `http/https` 且同源才附带已存 API Key（阻断 SSRF 凭据外泄）；修复前端“复制答案”、事件委托消除内联 `onclick` 注入风险、跨任务切换竞态防护与回执展开保持；导出 ZIP 补齐 `runtime/` 核心审计文件；`forensics_ctl.py` 修正 `contextWindow` 查找顺序、默认 `session_mode=rpc` 与 `cmd_status` 运行态覆盖；全源码清除个人本机硬编码路径，离线验收升级至 **273 / 273 PASS**。
9. **2026-12-24 三路审计闭环、温控格式反馈、视觉鉴权与 GUI/Schema 对齐（285 / 285 PASS）**：
   - **专家与控制面透传修复**：`pf_experts.py` 取消自定义章节白名单过滤并将单节安全阈值提至 `4000` 字符（防止截断多步手册）；`pf_runtime.py` 补全 `build_incremental_prompt()` 与 `build_block_switch_prompt()` 的 `pivot_notice` / `evidence_timezone` / `block_pitfalls` 透传，修复 Windows `SYSTEM` Hive 时区探测（补 `import sys` 与目录负缓存隔离），并保护带下游依赖的前置题不被分层快通道/零模型直出/全局收口误降级为 `verified_light`。
   - **温控反馈与精简防死循环**：启发式格式提示改为 1 次会话内温控热反馈（`soft_fmt_nudged < 1`）由模型自纠；防锚定转向按连续 4 次失败/空结果温和触发（`consec_miss >= 4`）；删除冗余截断循环拦截死代码，精确重复调用由 `duplicates` 统一拦截；`pf_rpc.py` 增强 DSML/fenced-JSON 兜底并保留跨平台 Pi CLI 兼容层。
   - **视觉、挂载索引与取证工具深化**：`view_image` 补齐同级 `auth.json` 密钥读取、双候选容灾与多尺度 RapidOCR 兜底；`_replay_exec()` / `ensure_fs_index()` / `mounted_roots_view()` 按需触发 `_ensure_mounts()` 并按分区 35k 上限建索引；SQLite 侧车提取支持无后缀 Chromium DB 与缺失负缓存；`db_inventory.py` / `win_triage.py` / `keychain_unlock.py` / `mysql_ibd_reader.py` 补齐 MySQL 8.0 `binlog.000001`、Prefetch v30/v31、LevelDB UTF-16LE、ZipCrypto 严格 `zip-check`（防 Zip Slip）与 InnoDB 溢出 BLOB 偏移修复。
   - **P2 卫生与 GUI 对齐**：GUI 补全 `--model-mode`、现代 runtime `Finalize`（支持 L3+L2 归档生成 `final-answers/` 与 `writeup.md`）与新遥测指标展示；统一 `tools_index.json["local_tools"]` 为规范字典结构；更新 `open_ended/SKILL.md` 对齐现代 JSON 契约；移除过时的 `tools/cache_extract.py`；
   - **同源题群批解、两阶段快扫与 0 轮勘察（286 / 286 PASS）**：新增 `--group-size` 同源题群批解（`result.json({"answers":{...}})` + 逐题独立回放/部分提交释放）、`--fast-sweep-tools`（Pass 1 快扫暂挂 `pass1_deferred_hard` + Pass 2 满额保留原专家/工作目录攻坚）、`pf_bridge.recon_summary_view()` 0 轮语义勘察卡与 `pf_rpc.py` `{"tool":"tool"}` 参数签名推断；离线验收达 **286 / 286 PASS** + `GOVERNANCE_OK`。

# π-forensics 现役架构设计、运行逻辑与演进诊断（2026-12-24）

> **文档定位**：本文以 **2026-12-24 21:00 实际代码库** 为唯一事实源，自顶向下说明当前智能体的**真实分层架构、端到端运行逻辑、在线/离线双模式行为差异**，并给出对近期多轮迭代“回炉频发、部分修改未落到点子上”的**结构性根因诊断与收敛建议**。
>
> 配套文档：设计原则与演进历程见 [PROJECT-FRAMEWORK-DESIGN.md](PROJECT-FRAMEWORK-DESIGN.md)；分项实现状态见 [PROJECT-IMPLEMENTATION-STATUS.md](PROJECT-IMPLEMENTATION-STATUS.md)；并发与会话专题见 [AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md](AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md)。

---

## 1. 总体架构全景（L0–L9 与现役模块映射）

核心设计原则保持不变：**程序控制流程、状态、资源与裁决；模型在受控工具面内自由选择分析路径；所有进入最终答案的事实必须可复算、可追溯、可拒绝。**

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ L9 交互层       gui/server.py + gui/index.html（控制台/CLI全参对齐/现代Finalize）│
│                 ctl/forensics_ctl.py（CLI入口: runtime / runtime-harvest / stop）│
├────────────────────────────────────────────────────────────────────────────┤
│ L8 评价层       ctl/pf_eval.py（隔离评分 / 配对对照 / frozen完整性校验）       │
├────────────────────────────────────────────────────────────────────────────┤
│ L7 验证与裁决   ctl/pf_reason.py（decide 裁决 / 答案等价 / 盲验提示 / 题群提取） │
│                 Runtime.freeze()（并行冻结 / 审计重放复用 / 源完整性核验）      │
├────────────────────────────────────────────────────────────────────────────┤
│ L6 专家与知识层 ctl/pf_experts.py + .agents/skills/chains/*/SKILL.md（9套手册）│
│                 载体优先路由 + load_expert 同会话按需挂载（仅建议、不裁能力）    │
├────────────────────────────────────────────────────────────────────────────┤
│ L5 规划与调度层 ctl/pf_runtime.py（主控生命周期/工具派发/accept/冻结）          │
│                 ctl/pf_scheduler.py（题窗/动态拆分/题群批解/回炉/收口）         │
│                 ctl/pf_subcluster.py（两级分块: 载体/主题子簇/分级排程/智能偷活）│
│                 ctl/pf_prompts.py（三态Prompt + CONTROL_FIELD_SCOPE）           │
│                 ctl/pf_gates.py（时区/共享事实/提交前护栏/零模型直出）          │
│                 ctl/pf_understand.py（确定性题面解析 / 依赖DAG / 时区与路径提示）│
├────────────────────────────────────────────────────────────────────────────┤
│ L4 证据与共享层 runtime/state.sqlite3（SQLite WAL 事务日志）                   │
│                 scratch/ + shared_facts.json + block_pitfalls（仅 solve 可见） │
├────────────────────────────────────────────────────────────────────────────┤
│ L3 能力与执行层 ctl/pf_content_io.py（16个内容工具统一鉴权/执行/回执/重放）     │
│                 ctl/pf_exec.py（run_python/run_command 隔离执行+73工具PATH注入）│
│                 ctl/pf_async_jobs.py（solve-only 后台异步任务池 bg_job）       │
│                 ctl/pf_adapters.py（15个只读L3适配器）+ tools/*.py（取证微工具）│
├────────────────────────────────────────────────────────────────────────────┤
│ L2 检材与预研层 ctl/pf_prestudy.py（0模型调用开案预研: 压缩包预解包 + LC 1.7快扫）│
│                 ctl/lc_bridge.py（LovelyCarve 1.7 常驻服务 + 25动作 + Dokan）  │
│                 ctl/pf_bridge.py / pf_content.py / pf_formats.py / pf_derive.py│
├────────────────────────────────────────────────────────────────────────────┤
│ L1 会话运行时   ctl/pf_session_manager.py（板块共享句柄/配额/128K折叠/预算档案）│
│                 ctl/pf_rpc.py（持久 Pi RPC 进程 + DSML/fenced/签名推断容错）   │
│                 ctl/pf_tool_gateway.py（127.0.0.1 本机回调网关，rpc-tools模式）│
├────────────────────────────────────────────────────────────────────────────┤
│ L0 控制内核     ctl/pf_store.py（单主控文件锁 / SQLite WAL / 跨进程资源池Pool）│
│                 ctl/pf_policy.py（能力组 / 负知识账本 / 签名去重 / 动作校验）   │
└────────────────────────────────────────────────────────────────────────────┘
```

### 现役核心微工具（`tools/`，已自动通过 `PF_TOOLS_DIR` 与 `PATH` 注入子进程）

| 工具 | 职责 | 典型适用场景 |
| :--- | :--- | :--- |
| `lmdb_reader.py` | 纯 Python 零依赖 LMDB `.mdb/data.mdb` 读取与已删页扫描 | 国产桌面/移动端 LMDB 日记、缓存库（如 `diary.mdb`） |
| `win_triage.py` | Windows 注册表时区/LNK/Prefetch v30-31/Timeline/LevelDB(含UTF-16LE) | Windows 痕迹快速分诊、Chromium IndexedDB |
| `db_inventory.py` | SQLite/MySQL `.ibd`/MySQL 8.0 `binlog.*`/SQL 备份盘点（含年份与空包检测） | 识别诱饵 `.sql` 备份，定位真实业务库 |
| `mysql_ibd_reader.py` | 免启动 `mysqld` 离线解析 InnoDB `.ibd` 与 `binlog`（含已删记录与溢出 BLOB） | Linux 服务器数据库订单/账户恢复 |
| `keychain_unlock.py` | iOS Keychain / Office Hash / ZipCrypto 严格 `zip-check` / VeraCrypt `vc-info`/`vc-extract` / `gen-dates` | 加密容器链式破密与口令真伪实测 |
| `png_repair.py` | 受损 PNG IHDR CRC 宽高爆破修复 + IDAT 增量抢救 | 改高/截断身份证与截图修复 |
| `malware_triage.py` | PE/ELF/APK 静态速检（节区/导入/加壳/IOC/权限） | 逆向与恶意程序首轮分诊 |
| `vc_mount.py` / `bitlocker_keys.py` / `mft_query.py` / `image_carrier.py` / `residual_scan.py` / `time_normalize.py` / `readpst_wsl.py` / `capability_probe.py` | 专项挂载、BitLocker 密钥扫描、MFT 查询、图像隐写、残留扫描、时间规范化、PST 解析与能力探测 | 各专项辅助 |

---

## 2. 当前智能体的端到端运行逻辑

整个任务执行由 `Runtime.run()`（[ctl/pf_runtime.py](../ctl/pf_runtime.py)）单一主控进程驱动，分为 **5 个阶段**：

```mermaid
flowchart TD
    A["阶段 0: prepare() 开案初始化"] --> B["0模型预研 pf_prestudy + 专家路由 + 自然块建表 + 零模型直出"]
    B --> C["阶段 1: loop() 主调度循环"]
    C --> D["schedule(): 准入题窗 / 动态分块 / 题群打包 / 回炉放行"]
    D --> E["阶段 2: 单步执行 Worker 线程池"]
    E --> F{"步骤类型"}
    F -->|"模型步"| G["build_prompt / incremental / block_switch -> PiRpcSession -> _rpc_action_object"]
    F -->|"工具步"| H["invoke(): lc_analyze / run_python / batch / bg_job / view_image / time_calc"]
    G --> I["collect() -> accept(): 动作分发 / 护栏校验 / 题群拆收"]
    H --> I
    I --> J{"候选已提交?"}
    J -->|"未完"| C
    J -->|"已提交 solve"| K["阶段 3: 分层验证决策 (tiered / directed / blind)"]
    K -->|"Tier-A 达标"| L["0模型重放直通 verified_light (L2)"]
    K -->|"Tier-B/C"| M["独立隔离 verify 会话复算 -> decide() 裁决 (L3/L2/conflict/insufficient)"]
    L --> C
    M --> C
    C -->|"全卷收敛 / 90%墙钟 global_closing / harvest.flag"| N["阶段 4: freeze() 并行冻结与快照落盘"]
```

### 2.1 阶段 0：`prepare()` 开案初始化（0 模型调用）

1. **单主控互斥与事务恢复**：获取 `runtime/owner.lock`，打开 `runtime/state.sqlite3`（WAL 模式），按 `(epoch, revision)` 回放历史已提交状态；若代码或题面指纹未变则复用已验证结果。
2. **检材注册与派生对账**：初始化 `ContentBridge`（[ctl/pf_bridge.py](../ctl/pf_bridge.py)），对 `content-sources.json` 注册文件、目录及镜像源（LovelyCarve 1.7 常驻 `case serve` + 懒挂载 Dokan），并对账 `derived-ledger.json`（源文件变化自动撤销旧派生）。
3. **开案确定性预研 `pf_prestudy.run_case_prestudy()`（限时 35s，0 模型调用）**：
   - **压缩包检材（`.rar`/`.zip`/`.7z`）**：生成完整 `archive_index.txt`，并有界预解包核心高价值数据库与 plist（≤120 MiB，如 `CallHistory`/`sms.db`/`Accounts3`/`Manifest.db`/`diary.mdb`）到 `runtime/content-study/prestudy/<src>/extracted/`；
   - **磁盘镜像（LovelyCarve 1.7）**：调用 `lc.index_ensure()` 构建 `.lcx` 原生卷索引（跳过慢速 Dokan `os.walk`），通过 `lc.find()` 生成 `≤2.5KB` 语义勘察卡 `recon`，再自动探测目标 OS/应用（`os.linux`/`os.windows`/`app.chrome`/`ios`/`harmony`/`git`）并跑完匹配的 LC 1.7 内置插件，将非零记录表统计写入 `prestudy/img_<src>/lc_recon.json`。
4. **载体优先专家路由与自然块构建**：
   - `pf_experts.routing()` 根据检材载体类型优先匹配 1–2 套专家手册（如镜像内含流量题先给 `server_db`/`win_artifact`，发现 `.pcapng` 后在会话内 `load_expert` 切换 `net_traffic`）；
   - 按 `blocks.json` 构建自然根块（`root_blocks`）与子块（`subblocks`，默认 `block_max_questions=0` 保持自然整块共享 `scratch/` 与 `shared_facts.json`），并由 `pf_subcluster.classify_block_subclusters()` 在块内做两级语义子簇划分（Tier-0 宿主/钥匙题优先于 Tier-1/2 次级与加密载体；同源题群批解严格限同子簇；`Event C` 偷活优先偷低层级且不与源句柄碰撞的完整子簇，落盘 `subclusters.json`）；
   - 将工具目录导出至只读指针目录 `runs/<run_id>/meta/tools_index.json`（统一字典结构）与 `meta/experts/*.json`，避免把大块静态文档塞进每轮 Prompt；
   - 初始化 `SessionManager`、`AsyncJobManager`（后台异步任务池）与 `ToolGateway`（仅 `rpc-tools` 模式启用）。
5. **零模型直出 `_try_zero_model_direct()`**：对纯单文件确定性哈希/字节数题（无下游依赖），直接由程序计算并过账，不消耗任何模型 Token。

### 2.2 阶段 1：`schedule()` 并发调度与双模式自适应逻辑

主控循环采用 **“单线程调度 + 多线程执行”** 模式，并发受五道硬闸门约束：`question_window`（活跃题窗）、`model_slots`（按 `model_key` 跨进程隔离的模型槽）、`tool_slots`（工具执行槽）、`disk_slots`（按物理盘隔离的 I/O 槽）、`session_slots / verify_slots / pi_max_live`。

#### 在线模式 vs 离线模式的核心行为差异

| 维度 | 在线模式（`model_mode=online`） | 离线模式（`model_mode=local`） |
| :--- | :--- | :--- |
| **默认调度策略** | `pipelined`（解题与验证交错流水线） | `solve_first`（优先扫完所有求解题，再集中验证） |
| **上下文折叠阈值** | 窗口 `1M`，默认软阈 `128k`（`compact_turns=0`，最大化 KV-Cache 命中） | 动态取模型 `contextWindow × 65%` |
| **同源题群批解 `--group-size`** | 默认 `1`（逐题解，靠高并发 + 板块热会话推进） | 板块模式默认 `3`（同源 free 题 3 题打包进同一首轮，支持 `answers` 批交 + `defer` 难题单摘） |
| **Pass-1 快扫暂挂 `--fast-sweep-tools`** | 默认 `0`（关闭） | 开启回炉时默认 `10` 轮 / `5.0 min`（侦察首题 `16` 轮 / `9.0 min`）；超限标 `pass1_deferred_hard` 暂挂，Pass-2 恢复 `16` 轮并保留原专家与 `work_dir` |
| **验证默认模式** | CLI 默认 `directed`，竞赛预设 `tiered` + `--no-reopen-l2` | 默认 `tiered` |

#### 动态分块与防卡死三事件（`_maybe_dynamic_split_blocks`）

1. **Event A（上下文轮换）**：同子块切到下一道兄弟题时，若句柄累计上下文接近折叠阈值，直接安全轮换新句柄并计入 `context_rotations`，保留 `scratch/` 共享产物。
2. **Event C（Post-Recon Work-Stealing，优先触发）**：一旦某自然块完成首轮侦察（首题产出或 `prestudy_recon_ready`）且存在空闲并发槽，自动从块尾切出连续未跑兄弟题组成新子块 `rb#D*` 并行吃槽，同时共享 `scratch/` 与 `shared_facts.json`。
3. **Event B（长尾摘除 `detach_straggler`）**：仍有空闲槽时，把真长尾题（在线 `≥14 轮` 或 `≥180s & ≥6 轮`；离线 `≥12 轮` 或 `≥300s & ≥6 轮`）摘离原块句柄（独立 `1.25x` 压缩余量），避免阻塞同块后续易题。
4. **Full-Load Yield（满载让位，仅 `fast_sweep_tools > 0`）**：无空闲槽且某 Pass-1 题卡死 `≥210s / ≥6-7 轮` 且后方有 `≥2` 兄弟题排队时，强制发一次让位收尾通知，允许先交已解出题并 `defer` 难题。
5. **Tier-2 回炉池（`reopen`）**：全局主扫空闲时、或单个自然块内无 `pending/solving` 题且有空槽时（块级早恢复），按优先级（`pass1_deferred_hard`/带候选 `blocked` → `insufficient` → `conflict`）自动重开，注入压缩的 `reopen_brief`（仅传 `solve`，含已探路径/死路/前次候选，严禁传给 `verify`）。

### 2.3 阶段 2：单题/题群持久 RPC 执行闭环

1. **三态 Prompt 投喂（高 KV-Cache 命中核心）**：
   - **首轮 `build_prompt()`**：发送题面（若启用题群批解则将 `group_specs` 全部置顶合并）、工具契约指针（`meta_index`）、`recon_summary` 0 轮勘察卡、`image_rule`（LC 1.7 优先）、专家手册（自定义章节全透传，`4000` 字符防呆上限）、`evidence_timezone`（自动探测 Linux `/etc/timezone`、`/etc/localtime` 或 Windows `SYSTEM` Hive 时区）、`shared_facts` 与脱敏 `block_pitfalls`；
   - **同题续接 `build_incremental_prompt()`**：仅发送本轮新增观察回执与轻量 `control` 变更（含 `pivot_notice`/`harvest_notice`/`closing_notice`/`loaded_expert_playbook`），历史上下文驻留持久 Pi RPC 进程；
   - **同板块切兄弟题 `build_block_switch_prompt()`**：复用同一个热 RPC 进程，发送新题面、已验证前置依赖、共享 `scratch/`、`shared_facts`、`block_pitfalls`、`evidence_timezone` 与 `recon_summary`。
2. **模型动作容错解析（`pf_rpc._rpc_action_object`）**：
   - 依次容错标准 JSON、`</think>` 残留、单层 Markdown 代码块、多对象自修正链、DeepSeek DSML `<invoke>/<parameter>`、`{"tool":"run_python","args":{}}` 后附 fenced 代码块、`{"tool":"tool","args":{...}}` 参数签名自动推断（自动映射至 `run_python`/`run_command`/`lc_analyze`/`bg_job`/`view_image`/`time_calc`/`read_ref`）。
3. **动作执行与工具边界（`pf_content_io.py` + `pf_exec.py`）**：
   - **镜像内分析默认 LC 1.7 优先**：`lc_analyze` 现已封装 **25 个只读动作**（`list/run/results/rows/find/grep/tree/stat/text/strings/hash/streams/vss/volumes/encryption/inspect/identify/sqlite_tables/sqlite_query/sqlite_deleted/ocr/qr/timeline/journal/unlock/index_build`），严禁在 `run_python` 里对 Dokan 盘全盘 `os.walk`；
   - **外部独立格式才读 Dokan `mounted_roots` 或 `prestudy` 预解包目录**：如 `lmdb_reader.py`、`win_triage.py`、`mysql_ibd_reader.py`、`keychain_unlock.py`、`png_repair.py`、`hashcat`/`john`；
   - **复合执行与后台异步**：支持 `batch`（1–6 个工具并行执行）与 `bg_job`（仅 `solve` 可用，长时间口令爆破/大解包异步落盘 `scratch/bg_jobs/<id>/`）；
   - **内置零开销/多模态工具**：`time_calc`（确定性时间戳/时区换算）、`view_image`（自动读取 `~/.pi/agent/auth.json` 多模态视觉识别 + 双候选容灾 + 多尺度 RapidOCR 回退）、`read_ref`（翻看截断回执完整原始输出）；
   - **可复算证据铁律**：`lc_analyze`/`view_image`/`time_calc`/`bg_job`/`run_adapter`/`probe_format` 均属辅助工具，不能单独作为最终答案证据；最终答案必须由 `run_python`/`run_command` 写入 `result.json`（单题 `{"answer": 值}` 或题群 `{"answers": {"Q1": ...}}`）或 `stdout-json` 并引用该成功 `call_id`。
4. **提交前护栏与温控反馈（`accept()`）**：
   - **精确去重**：`policy.signature(call) in book['tried']` 直接拦截并附回历史 `call_id` 摘要（已移除冗余截断循环拦截）；
   - **温和防锚定转向**：连续 `≥4` 次工具调用失败/空结果（`consec_miss >= 4`，含 `batch`）才注入一次非强制自检提示 `pivot_notice`；
   - **格式温控热反馈**：启发式格式异常（照抄示例、多余空白、版本号后缀、Header 冗余）给予 1 次会话内热反馈（`soft_fmt_nudged < 1`）由模型自纠；
   - **安全与验真门禁**：仅凭 `strings` 命中 `flag{...}` 触发诱饵拦截；口令题未见容器实测解密标记触发验密拦截；`result.json` 缺失或传空 `files=[]` 导致未绑定检材时自动给 1 步补写宽限（`_fmt_grace`）。

### 2.4 阶段 3–4：分层验证、隔离裁决与并行冻结

1. **严格盲验隔离**：`verify` 永远使用独立隔离会话和独立工作目录，**物理禁止**读取 `solve` 的 `scratch/`、`shared_facts.json`、`block_pitfalls`、`reopen_brief` 和 `bg_job`；在 `directed` / `tiered` 模式下仅传递经校验的只读路径提示（`verify_source_hints`，不泄露答案或推理）。
2. **`tiered` 分层验证（在线竞赛主力）**：
   - **Tier-A（高置信 0 模型直通 L2）**：`free` 单值填空/单选、置信度达标、无 `alternatives`、非上游强依赖前置题（`fanout == 0` 或开启 `reopen_l2`）、引用回执与 `result.json` 严密一致且重放/完整性通过 → 直接落 `verified_light`（L2）；
   - **Tier-B（中置信轻复核）**：启用 `light_review` 缩减预算定向验证；
   - **Tier-C（低置信/多选/冲突/高风险）**：完整独立验证；
   - **零降级保底**：开启 `reopen_l2` 冲刺 L3 时，将原 L2 备份至 `_light_backup`，若重验失败自动回滚 L2 绝不丢分。
3. **紧急收尾与并行冻结**：
   - **热切换 `harvest.flag`（立即收尾）**：开启后暂停新 `verify`，集中全部并发保底全卷出答案，出完后自动恢复正常验证；
   - **全局收口（剩余时间 ≤ 10%）**：`_finalize_global_closing()` 校验并收口合规 `drafted` 候选（不越权降级带下游依赖的前置题）；
   - **`freeze()` 并行冻结**：对全部接受题执行并行审计复核（优先复用同跑已通过的审计重放 + 毫秒级源哈希完整性校验），原子落盘 `frozen.json`、`status.json` 与 `runtime/answers/*.json`，GUI `Finalize` 直接基于权威状态生成 `final-answers/` 与 `writeup.md`。

---

## 3. 架构深度诊断：为什么近期“回炉频繁”且感觉未落到点子上？

通过对 2026-12-24 21:00 全量代码的逐行审计，结合当日在线獬豸 82 题全卷实测（`xiezhi-online-v2-1224`：`53/82 = 64.6%`，`0 blocked / 0 429 / 0 handoff`，`93.6%` KV-Cache），定位出 **5 个根源性问题**：

### 3.1 2026-12-24 21:00 审计发现并已闭环修复的 P0/P1 隐患与防泄漏加固

| 级别 | 位置 | 真实缺陷 | 状态与修复方案 |
| :---: | :--- | :--- | :--- |
| **P0** | [ctl/pf_runtime.py](../ctl/pf_runtime.py) | `schedule()` / `collect()` 每次工具步、模型步误插 `self.async_jobs.close(); self.async_jobs=None`，导致 `bg_job` 刚启动即被强杀 | **已修复**：移除两处误插，仅保留 `Runtime.run()` `finally` 统一回收，并新增跨步存活回归测试 |
| **P0** | [ctl/pf_runtime.py](../ctl/pf_runtime.py) | `prepare()` 此前按嵌套 `images`/`archives` 读 `self.prestudy`，与 `run_case_prestudy()` 扁平字典错配 | **已确认修复**：按扁平 `{src_name: doc}` 解析并点亮 `prestudy_recon_blocks` |
| **P1** | [ctl/lc_bridge.py](../ctl/lc_bridge.py) & [ctl/pf_prestudy.py](../ctl/pf_prestudy.py) | `LCSource` 重复定义 `def stat(...)` 导致覆盖；`_find_7z` 硬编码个人路径 `<local-7z-path>` | **已修复**：合并统一 `stat(path, content=False, timeout=20)` 兼顾 v1.7/v1.6；改由 `config/tool_paths.json` + `PATH` 解析 `7z` |
| **P0** | [ctl/pf_exec.py](../ctl/pf_exec.py)、[ctl/pf_async_jobs.py](../ctl/pf_async_jobs.py)、[tools/vc_mount.py](../tools/vc_mount.py) | 子脚本派生的孙进程（如爆破 worker）在超时/退出后残留僵尸；`vc_mount.py` 挂出的 VeraCrypt 盘符（`S:/V:/W:/Y:`）在任务结束时未自动卸载，且幽灵挂载绕过 `os.path.exists` 检测 | **已加固**：`pf_exec` 与 `pf_async_jobs` 全面接入 Windows **Job Object (`KILL_ON_JOB_CLOSE`)** 原子回收进程树；`vc_mount.py` 接入 `QueryDosDeviceW` 识别幽灵挂载并写入 `PF_VC_MOUNT_LOG`；`Runtime.run()` `finally` 严格按“杀 `bg_job` → 关 `sessions` → 卸载登记的 VeraCrypt 盘符 → 释放 Dokan 挂载”顺序清理 |

> 这正是“之前很多修改感觉没落到点子上”的直接缩影：**机制本身写了上百行，但因接口字段错配、裁剪白名单遗漏或批量替换误伤，在真实运行期被静默吞掉或自毁**（加上前几轮查出的 `pf_experts` 自定义章节被白名单丢弃、`build_incremental_prompt` 漏传 `pivot_notice`、缺 `import sys` 导致 Windows 时区探测静默 `NameError` 等，属于同一类系统性隐患）。

### 3.2 四大深层结构病灶

1. **巨石类失控（God Class）**：
   - `ctl/pf_runtime.py` 已膨胀至 **4,914 行 / 291 KB、84 个方法**，把事务调度、动态分块、题群批解、Prompt 组装、工具派发、时区探测、诱饵/验密/格式门禁、分层验证、回炉、冻结全部塞进同一个 `Runtime` 类。每次加一个机制都要改 5–6 个散落位置（如 `control()`、`build_prompt()`、`build_incremental_prompt()`、`build_block_switch_prompt()`、`accept()`、`schedule()`），**极易漏改其中一处导致静默失效**。
2. **新旧两套范式长期并存、互相牵制**：
   - **存储/浏览双轨**：早期的“Dokan 挂载 + `ensure_fs_index` v1→v2→v3”与最新一轮的“LC 1.7 `prestudy` + `lc_analyze(find/grep/inspect/results/rows)`”并存；旧工具（`lc_list`/`lc_path`/`describe_content`/`read_table`/`analyze_script`）仍全量留在工具表里，模型依然容易误回退到低效老路。
   - **在线/离线调度双轨**：近几轮投入极大精力的 `--group-size`、`defer`、`--fast-sweep-tools`、`full_load_yield`、`reward_group_progress`、`scout` 放宽，默认几乎**全部只对 `local` 生效**；在线模式吃不到收益，却共用同一份 4,900 行高度分支化的调度代码，维护成本翻倍。
3. **控制面规则过度堆叠 vs 真实失分瓶颈错位**：
   - 当前首轮 Prompt 同时塞入 `image_rule`、`local_efficiency_rule`、`group_solve_note`、`block_siblings_note`、`recon_summary`、`timezone_rule`、`expert guidance`、`block_pitfalls`、`shared_facts` 等 **10+ 个大段指令块**，规则密度极高、互相重复（例如“不要 os.walk Dokan 盘”在 `CONTENT_TOOL_SPECS`、`image_rule`、`local_efficiency_rule`、`pf_understand.py` 和 4 个 `SKILL.md` 里重复了 **8 遍**！），反而稀释了模型对具体题干与微工具的注意力。
   - 对比 `xiezhi-online-v2-1224` 实测（`53/82`，4 个板块满分，`0 blocked / 0 429`，`93.6%` 缓存）：**并发、调度、缓存早已不是瓶颈**！当前剩余 29 道失分题高度集中在三处真硬骨头：
     - **检材 2 深水链（~8 题）**：被改高的 PNG 身份证未自动触发 `png_repair.py` + VeraCrypt 隐藏卷/加密 ZIP 钥匙链未打通；
     - **检材 3 业务库定位（~7 题）**：模型被 2023 `faka.sql` 诱饵骗走，未系统排查 Docker `overlay2` 与 `/var/lib/mysql` 裸 `.ibd` + `binlog`；
     - **已算对未采纳（3 题：`Q11/Q12/Q25`）**：求解答案完全正确，却因 `verify` 冲突或 `closing_without_evidence` 丢掉现成分数。
4. **多会话并行改代码 + 缺集成端到端校验**：
   - 多个会话交叉改同一批内核文件，且单元测试多以 mock `Runtime` 子方法为主，缺少“真实运行期 1 次 `bg_job` 跨多步存活”、“真实 `prestudy` 输出直接喂给 `prepare()` 检验 `prestudy_recon_blocks > 0`”这类跨模块契约断言。

---

## 4. 收敛与重构路线（先止血 → 再减法拆解 → 最后精准提分）

| 优先级 | 行动项 | 预期收益 |
| :---: | :--- | :--- |
| **P0（立刻止血）** | 1) 删除 `pf_runtime.py:4638 & 4687` 误插的 `async_jobs.close()`（仅保留 `run()` 退出时的 `finally` 清理）；<br>2) 修正 `pf_runtime.py:1435` 对 `self.prestudy` 扁平字典的解析，真正点亮 `prestudy_recon_blocks`；<br>3) 合并 `lc_bridge.py` 重复的 `stat()`，清理 `<local-7z-path>` 硬编码，补齐跨步契约单测。 | 让本轮刚写的 `bg_job` 与 `prestudy_recon_ready` 真正生效，零静默失灵。 |
| **P1（做减法与解耦 · 已落地）** | 1) 已将 `pf_runtime.py`（原 4,931 行）拆分为 `pf_runtime.py`（2,269 行）+ `pf_gates.py`（856 行）+ `pf_prompts.py`（772 行，含统一声明表 `CONTROL_FIELD_SCOPE`）+ `pf_scheduler.py`（1,133 行），通过 Mixin 保持 100% API 零破坏；<br>2) 已去除 8 处重复的 LC 1.7 / Dokan 规则说教，统一收口到 `control.image_rule` 单一权威声明，精简 `local_efficiency_rule` / `lc_analyze` 描述 / `GUIDES['files']` 与 4 份 `SKILL.md`；<br>3) 已将 5 个新模块全部纳入 `scripts/accept_runtime.py` SHA-256 验收清单并新增 `CONTROL_FIELD_SCOPE` 契约断言（`287 / 287 PASS`）。 | 彻底终结“改一处漏三处、越改越回炉”的维护泥潭，首轮 Prompt 静态噪音显著降低。 |
| **P2（去特化泛化 + 通用内核补强 · 已落地）** | 1) **彻底清理题库特化硬编码**：从 `pf_prestudy.py`、`pf_bridge.py`、`pf_subcluster.py` 移除全部针对单套比赛的应用名/文件名/路径特化词（`vic-diary`/`mimaguanjia`/`vsynth-data`/`uos-ai`/`doubao`/`spammimic-offline`/`diary.mdb`/`workbench.db`/`vyg-` 等），替换为**通用 DFIR 发现规则**（任意非系统噪声目录下的 `.mdb`/`.sqlite*`/`.db` 归档自动预解包，以及通用 `docker/overlay2` + `docker/volumes` 容器库/InnoDB `.ibd`/`.sql`/binlog 客观标注 `[docker, size]`）；<br>2) **通用 `view_image` 文件头/CRC32 自诊断**：零外部依赖检查魔数伪装（ZIP/PDF/RAR/7z/SQLite/ELF/PE 伪装成图片立即快失败）、PNG `IHDR` CRC32 校验与宽高篡改提示（引导 `png_repair`）、PNG `IEND`/JPEG `EOI` 截断与尾部附加隐写数据告警，失败时拼入错误提示、部分成功时作为 `header_diagnostic` 透传；<br>3) **通用 `closing_without_evidence` 核验补强**：收口期漏填/错填 `evidence` 时，先确定性反查同角色最新可复算且答案严格等价的 `run_python`/`run_command` 回执自动绑定（零编造），若尚无匹配 `result.json` 且存在工具回执则授予 1 次最终 `_fmt_grace` 补写机会再收口；<br>4) 全量 20 套件离线验收 **`297 / 297 PASS`**（含防特化回归、图像头/CRC 诊断与收口自动绑定/宽限单测）。 | 保持 100% 通用取证架构与零过拟合原则，从底层内核提升跨赛题泛化能力与采纳率。 |

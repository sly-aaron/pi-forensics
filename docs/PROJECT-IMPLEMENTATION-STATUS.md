# π-forensics 当前实现内容与设计目标距离

2026-12-17 · 事实状态文档（与设计框架、运行手册分开）

> 2026-12-24 更新：完成全量三路代码审计加固（修复专家自定义章节透传、增量/切题控制字段透传、时区探测/回放预挂载/视觉 `auth.json` 鉴权与容灾、MySQL 8.0 binlog/Prefetch v30/LevelDB UTF-16LE/SQLite `-wal` 侧车、`keychain_unlock zip-check`）、格式温控热反馈、防锚定转向与 P2 卫生清理（GUI `--model-mode` / 现代 runtime `Finalize` / 新遥测指标、统一 `tools_index.json` 字典结构、现代化 `open_ended/SKILL.md`），最新离线验收 **285 项全部通过**；详见 §10 与 [AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md](AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md)。

本文回答三个问题：**当前代码里到底实现了什么、哪个文件负责什么、离设计目标还差多少**。
- 现役完整架构与端到端运行逻辑见 [ARCHITECTURE-AND-RUNTIME-LOGIC.md](ARCHITECTURE-AND-RUNTIME-LOGIC.md)（2026-12-24 最新）
- 设计原理与演进历程见 [PROJECT-FRAMEWORK-DESIGN.md](PROJECT-FRAMEWORK-DESIGN.md)
- 运行命令与参数见 [PROJECT-OVERVIEW-AND-RUNBOOK.md](PROJECT-OVERVIEW-AND-RUNBOOK.md)
- 最新离线验收基线：**286 项通过**（2026-12-24）（`python -I -B -X utf8 scripts/accept_runtime.py` + `scripts/test_governance.py` `GOVERNANCE_OK`）

> 口径：只把代码里真实存在、且能被测试或回执验证的行为算“已实现”；设计文档中的未来目标不当作现状。历史比赛轮次（旧内核 128/82 题）与本轮程序主控运行不混算。

---

## 1. 一句话现状

**程序主控 + 单轮 Pi JSON 动作**的运行闭环已实现并可离线验收：状态持久化、并发资源池、独立盲验、程序裁决、冻结评分、L2 内容读取/格式探测/派生、L3 只读适配器、专家包建议均已接通。
**差距主要在“真实题目覆盖面与外部能力深度”**：适配器是固定摘要级入口；OCR/反汇编/复杂取证链仍靠模型通过 `run_python/run_command`；尚无全局实体关系图/完整 L4 事实图；真实模型只在少量切片上验证过，尚未完成当前版本的全卷重跑。

---

## 2. 现役主链与代码文件地图

### 2.1 入口与编排

| 文件 | 当前职责（已实现） | 关键入口/常量 |
|---|---|---|
| `ctl/forensics_ctl.py` | CLI 总入口；`runtime` 新内核命令；`runtime-check/status/stop`；旧命令默认重定向新内核，`PF_LEGACY_RUNTIME=1` 才走旧链 | `cmd_runtime`, `find_pi_bin`, `build_parser` |
| `ctl/pf_runtime.py` | 程序主控：题目加载、预算/租约/并发调度、工具转发、盲验触发、冻结、状态发布；上下文构建与裁剪；能力/专家注入 | `Runtime`, `CONTEXT_LIMIT_BYTES=64000`, `CONTEXT_LIMIT_CHARS=42000`, `CONTEXT_STAGES`, `build_prompt`, `request`, `accept`, `schedule`, `freeze` |
| `ctl/pf_store.py` | 单主控 SQLite WAL 事务日志、事件回放、进程锁 `Permit`、跨进程资源池 `Pool` | `Journal`, `Pool`, `Permit`, `atomic`, `digest` |
| `ctl/pf_session.py` | 每次模型调用一个独立单轮 Pi 子进程（`--no-session --no-tools ... --offline`），JSON 动作校验、429/超时/取消/Job Object 进程树回收 | `PiSession`, `SessionError`, `_FLAGS`, `_Turn` |
| `ctl/pf_policy.py` | 能力分组 `CAPS`、导航 `NAV`、缺口 `GAPS`（含 `unsupported_format`）、路由 `ROUTES`（12 条）、设备分组、负知识账本、动作校验、提示控制面 | `CAPS`, `ROUTES`, `GAPS`, `observe`, `reroute`, `command_prompt`, `devices` |
| `ctl/pf_understand.py` | 题面确定性解析：题型/目标类型/操作/direct hint/跨题与跨检材线索/route/guide；不授予访问权 | `parse`, `contract`, `attach`, `rank`, `GUIDES` |

### 2.2 L0/L1 运行内核边界

- 单一主控互斥：`runtime/owner.lock`；所有持久状态只由 `Runtime` 写 `runtime/state.sqlite3`（runs/current/events），`status.json` 为原子快照。
- 每步租约 `(epoch, revision)`；旧租约/迟到回执拒收；退出/中断写 checkpoint；下次从已提交状态恢复。
- 预算：单题/全局成本、墙钟、模型槽/工具槽/worker 槽、磁盘槽、`max_calls`、`reserve_mb`；`turns` 仅用于默认成本估算，**不是轮数限制**。
- 上下文：每轮从结构化记录重建，提示硬上限 64,000 UTF-8 字节/42,000 字符；4 级 `CONTEXT_STAGES` 裁剪（catalog 100→3、observation 12→6、summary 1400→160），兜底保留最后 1 条观察；`control.context`、`counters.context_*`、`manifest.context` 可审计。
- 模型隔离：`pf_session.py` 启动 Pi 时禁用原生工具/MCP/skills/extensions/network；模型只能返回单个 JSON action。

### 2.3 L2 检材与内容层

| 文件 | 当前职责（已实现） | 说明 |
|---|---|---|
| `ctl/pf_media.py` | 对 `material_root` 目录内只读文件提供基础工具：`analyze`(CSV/JSON/SQLite 受限计划)、`misc_info`、`probe_format`（头部 4KB 魔数+hex）、`file_stat`、`sha256/file_hash`、`read_lines/read_csv/read_json/search` | 不接受任意宿主路径；校验原件未变化 |
| `ctl/pf_volume.py` | 对 RAW/E01 镜像做只读分区/目录元数据索引（pytsk3/pyewf） | 输出 manifest + JSONL shards；仅赛前/独立脚本使用 |
| `ctl/pf_content.py` | 合法内容源提取：file/directory/image(RAW/E01)；SQLite 独立快照；E01/RAW 内文件有界提取；头部魔数决定 SQLite；`peek_head` 仅读前缀 | 不回写原件；输出只写任务 runtime；`source_hash` 决定版本 |
| `ctl/lc_bridge.py` | LovelyCarve CLI 后端：`sessions` 常驻、`mounts` Dokan 只读挂载、`listdir/read/hash`、`mount_info()`、`release_mounts()`、CLI 回退 | 挂载点只在任务 `runtime/lc-mount/`；对模型不暴露宿主路径 |
| `ctl/pf_content_io.py` | 内容工具：`describe_content`、`read_content`、`read_table`、`query_table`、`analyze_script`、`run_python`、`run_command`、`lc_path`、`lc_list`、`probe_format`、`run_adapter`；回执文件夹、验证/重放 | `run_python/run_command` 任意代码/命令（无 OS 沙箱）；镜像不得整体传入，须 `lc_files` 或适配器只读原件 |
| `ctl/pf_formats.py` | 仅读前缀的格式探测：魔数优先于扩展名，输出 `artifact_kind/format/confidence/head_hex/adapted/l3_capabilities/missing_capabilities/hint`；覆盖 SQLite/图片/压缩/PDF/OLE/PE/ELF/APK/注册表/EVTX/PCAP/EWF/RAW/内存/文本/CSV/JSON | 未知/空文件显式标记；`annotate_registry` 用本机适配器判定是否真的可用 |
| `ctl/pf_derive.py` | 对提取副本生成受控 L2 派生：图片尺寸/EXIF、ZIP/TAR 成员清单、CSV 列、JSON/JSONL 结构、SQLite 表；带 `parser/parser_version/source_id/source_sha256/locator/parent_evidence/coverage/time_semantics` | 派生不是原件；只输出事实/定位，不给最终答案 |
| `ctl/pf_bridge.py` | 内容源注册与发现；问题范围格式探测（只读头部，不整文件提取）；派生记录落盘与**派生账本**（`derived-ledger.json`：active/superseded/revoked/orphaned）；`derived_index/derived_status`；内部原始路径解析（不返回模型） | 来源/定位/解析器/源版本变化自动使旧派生失效；旧文件保留审计但不作为 active |
| `ctl/pf_misc.py` | 单文件完整内存格式校验：PNG/JPEG/GIF/BMP 尺寸、ZIP/TAR 严格成员计数 | 与 `pf_formats` 分工：misc 是完整文件严格校验，formats 是头部探测 |

### 2.4 L3 能力适配器与执行

| 文件 | 当前职责（已实现） | 说明 |
|---|---|---|
| `ctl/pf_adapters.py` | 从 `tools/toolbox.json` + `config/tool_paths.json` 固定 15 个本机只读适配器：`lovelycarve`(经 L2)、`sleuthkit`、`tshark`、`volatility3`、`memprocfs`、`regipy`、`hayabusa`、`chainsaw`、`exiftool`、`ffprobe`、`sevenzip`、`strings`、`jadx`、`apktool`、`olevba`；记录路径/版本/SHA-256/能力/input_types/argv/param schema/超时/静默失败/退出码；固定 argv 无 shell、只读、超时/取消/输出上限、路径归一化；`describe()` 隐藏路径 | 加载不执行；`accepts_original` 对大镜像/内存/PCAP 内部只读传原件；`default_registry` 缓存；`local_tool_paths` 提供 54 个 CLI 路径元数据 |
| `ctl/pf_catalog.py` | 离线只读元数据目录 `CapabilityBroker`：读取注册表/ docs `.md/.txt/.rst`，文档字面搜索；不启动进程、不联网；`resolve` 校验手工 pin/哈希 | 与适配器注册表互补：broker 是静态能力/文档检索，适配器是实际可执行工具 |
| `ctl/pf_exec.py` | `run_python/run_command` 执行：授权内容 staging 到 `inputs/`、清单/哈希、stdout/stderr 限额、`result.json`/stdout JSON 提取、超时/取消、回执可重放 | 非 OS 沙箱；命令 PATH 环境保留系统变量，额外本地工具路径由 `control.local_tools` 提供 |
| `ctl/pf_script.py` | `analyze_script` 的受限 AST 表达式解释器（表格 rows/columns，白名单函数/推导式） | 只读、有界 |
| `ctl/pf_workbench.py` | 结构化分析计划工作台：CSV/JSON/JSONL/SQLite 的 filter/group/aggregate/top 等计划、快照、回执、审计/重放 | 确定性可复算分析 |
| `ctl/pf_analysis.py` | `analyze` 工具的 JSON 计划解释器（SQLite/CSV/JSON） | 与 workbench 分工：媒体层基础计划 |

### 2.5 L4–L8 证据、裁决、评价与交互

| 文件 | 当前职责（已实现） | 说明 |
|---|---|---|
| `ctl/pf_reason.py` | 题目契约校验、依赖 DAG、盲验提示构造、程序裁决 `decide`：确定性/记录/查询/脚本/free/跨源模式；引用回执校验（role/qid/未被他人引用/内容定位一致）；格式约束；置信门槛；`_values` 只从回执原始输出投影值 | 裁决只看双方独立回执；不采用模型摘要；内容回执可用 `content_source` 匹配 `media_ids` |
| `ctl/pf_experts.py` | 从 `.agents/skills/chains/*/SKILL.md` 解析 9 个专家包（8 条链 + open_ended），按题面/`artifact_kind`/route 选择 1–2 个；注入 `control.expert`（建议路径/陷阱/退出条款/能力缺口）；按需写 `expert-routing.json` | 只是建议，绝不裁剪 `available_tools`；reroute/`handoff` → `open_ended` |
| `ctl/pf_eval.py` | 独立只读评分：校验 manifest/frozen/events 完整性、评分表绑定卷面指纹、子集分母、配对对照、外部报告隔离拒绝 | `template/evaluate/compare/external` |
| `gui/server.py` / `gui/index.html` | 本地观察控制台：任务/题目/状态/日志/会话/工具等只读观察与操作入口（新内核路由与旧任务查看） | 默认 `/api/state` 读 runtime status；不作为评分器 |
| `ctl/pf_plus.py`、`pf_content_query.py`、`pf_lovely.py` | 旧辅助/旧侧车/赛前镜像索引脚本 | 新 runtime 不依赖；保留历史兼容 |

---

## 3. 当前实际工具面（模型可见）

### 3.1 JSON action（`tool`）
- 媒体层始终可用：`analyze`、`misc_info`、`probe_format`、`file_stat`、`sha256`、`file_hash`、`read_lines`、`read_csv`、`read_json`、`search`
- 导航：`locate_records`、`catalog_page`（不是证据）
- 有 `content-sources.json` 时：`describe_content`、`read_content`、`read_table`、`query_table`、`analyze_script`、`run_python`、`run_command`、`lc_path`、`lc_list`、`probe_format`、`run_adapter`
- 控制动作：`request_capability`、`lookup_docs`、`request_artifact`、`request_context`、`handoff`、`request_budget`、`propose_analysis`、`candidate`/`abstain`

### 3.2 环境注入
- `control.capabilities`：核心工具组 + 适配器能力（`pcap_analysis`、`memory_analysis`、`registry_analysis`、`evtx_timeline`、`apk_analysis`、`archive_list`、`binary_strings`、`media_info` 等）。
- `control.adapters`：适配器 ID/能力/输入类型/schema（无宿主路径）。
- `control.local_tools`：54 个本机 CLI 工具绝对路径（来自 toolbox/tool_paths），供 `run_command` 使用。
- 格式控制面：`control.formats`、`format_inventory`、`format_unadapted`、`format_notice`、`format_feedback`；未适配反馈含 `artifact_kind/format/reason/head_hex/feedback/missing_capabilities`。
- 专家控制面：`control.expert`（建议路径/退出条款/能力满足与缺失）。
- 上下文：`control.context`（阶段、保留条数、限额、裁剪标记）。
- 文件提示：`control.image_rule`、`control.image_sources`、`control.mount_info`。

### 3.3 回执与重放
- 所有工具回执：`call_id/status/tool/args/media_id/source_sha256/raw_ref/sha256/summary`；内容回执带 `source_snapshot_sha256`、`content_source`、`artifact_kind/format_probe/format_feedback/derivation`。
- 内容 `run_python/run_command` 回执带 `result_origin/result_sha256/inputs/outputs/code_sha256`，支持 `ContentIO.replay()` 与冻结前复核。
- `run_adapter/probe_format` 回执可重放；但它们按 `content_helpers` 处理，**不能直接作为最终答案引用证据**；最终答案必须引用独立可复算的 `result.json` 或结构化内容回执。
- `status.json` 当前包含：questions、counters（含 context/adapter/format 指标）、mounts、format_gaps、derived（active）、derived_status。

---

## 4. 已实现的设计目标对照

| 设计目标 | 状态 | 证据/位置 |
|---|---|---|
| 程序独占状态、权限、调度、收录 | ✅ | `pf_store.py`/`pf_runtime.py`；测试 `pf_store`/`pf_runtime` |
| 单轮 Pi 隔离、JSON action、禁原生工具/网络 | ✅ | `pf_session.py`、`_FLAGS`；`test_pf_session` 7 项 |
| 无 `turn_limit`，成本/停滞/收尾驱动 | ✅ | `pf_runtime.schedule`、`closing`；`test_pf_policy`/`test_pf_runtime` |
| 独立盲验 + 程序裁决 + 冻结 + 只读评分 | ✅ | `pf_reason.decide`、`pf_eval.py`；`test_pf_reason`/`test_pf_eval` |
| L2 内容读取/LovelyCarve 只读挂载/有界提取 | ✅ | `lc_bridge.py`、`pf_content.py`、`pf_bridge.py` |
| 格式魔数探测（含头部 hex）与未适配反馈 | ✅ | `pf_formats.py`、`pf_media.py:probe_format`、`pf_content_io.py:probe_format`、`control.format_unadapted` |
| L2 确定性派生与溯源 | ✅（基本格式） | `pf_derive.py`、`describe_content`、`derived-ledger.json` |
| 派生跨轮自动撤销/替代 | ✅（2026-12-17 补） | `pf_bridge.reconcile_derived/_store_derived`；`test_pf_bridge.DerivedLedgerTests` |
| L3 本机适配器固定登记/只读/超时/静默失败/重放 | ✅（15 个） | `pf_adapters.py`、`pf_content_io.run_adapter` |
| `request_capability` 返回真实适配器能力 | ✅ | `pf_runtime.request`、`control.capabilities/adapters` |
| 旧 8 条专家链 + open_ended 恢复为知识包 | ✅ | `pf_experts.py`、`control.expert`、`expert-routing.json` |
| 上下文预算与裁剪 | ✅（64KB/42K，4 级） | `pf_runtime.build_prompt`、`manifest.context` |
| 统一验收基线 | ✅ 239 项 | `scripts/accept_runtime.py` |

---

## 5. 与设计目标的距离（未完成/边界）

| 层 | 未达到的部分 | 影响/下一步 |
|---|---|---|
| L2 派生深度 | 仅覆盖图片尺寸/EXIF、归档成员、CSV/JSON 结构、SQLite 表；**内存/PCAP/注册表/消息库/时间线没有 L2 直分析派生**；派生无跨进程内容锁/全局缓存管理 | 这些类型仍需模型调用适配器或写代码；后续按检材类型补程序解析器并接入 Evidence Store |
| L3 适配器深度 | 15 个适配器多为“摘要级固定入口”（如 volatility3 `windows.info`、tshark 协议统计、regipy 默认 key）；无动态插件参数、无输出结构化 schema 映射、无 `hashcat/john/IDA/VeraCrypt` 等攻击性/GUI 工具；适配器输出未进入 L4 派生账本 | 复杂题仍需 `run_python/run_command`；下一步按能力增加固定参数/插件集合与失败分类 |
| L3 能力发现 | `CapabilityBroker` 仍是静态 metadata 搜索，`request_capability` 只查已登记适配器；没有“发现未登记工具→审核→登记→授权”的闭环 | 新工具仍需人工/config 登记；接入 `pf_catalog.register` 需明确安全审批流程 |
| L4 证据层 | 尚无独立 Evidence Store 实体文件/版本链/来源族/冲突撤销；`evidence-index.json` 是回执级索引；`alternatives` 仍主要靠模型上报；派生撤销只覆盖 `derived/` 账本 | 无法完全自动发现同源副本互证/竞争解释；下一步落盘独立证据卡与来源族 |
| L5 题面理解 | `understand` 仅规则解析，不推断隐含跨题实体、复杂时间语义；无全局实体关系图；`question-specs` 仍大量 `evidence_mode=free` | 真实题语义理解仍依赖模型；需扩展规则/常识抽取与任务卡 |
| L6 专家覆盖 | 9 个专家包是静态 SKILL 文本解析；13 个旧 `expert-*` 技能未迁移；专家未参与 L5 派单/预算分配 | 专家建议未与调度策略绑定；下一步将专家包与 route/capability/预算联合 |
| 真实模型验证 | 2026-12-17 仅跑 2 个真实小切片：Q73 成功 `verified`（`2026.1`）；VTM-1 Q1 在 `max_calls=18`/240s 下完成求解读出候选 `WHATSAPP`（conf 0.62）但因预算/上下文截断进入 checkpoint，未完成盲验；**美亚 128/獬豸 82 当前版本全卷未重跑** | 不能宣称全卷能力达标；需在更新后的代码上重跑并做错误归因 |
| 并发/成本标定 | 只有离线模拟阶梯与少量真实调用；未标定真实供应商配额/模型槽上限；`floor` 仍非硬保留 | 真实吞吐上限未知；需按设计 §3.4 阶梯实验 |
| 文档一致性 | 旧文档（README/STATUS/PROJECT-INDEX 等）含大量旧内核/旧流程记录，与本实现状态可能混淆 | 本文作为当前实现事实源；旧文档需标注历史或归档 |

---

## 6. 真实模型小切片结果（2026-12-17，原生 DeepSeek `deepseek/deepseek-flash`）

### 6.1 美亚 Q73（WKH-02 镜像，`verified`）
- 隔离任务：`_sealed_runs/l2l3-real-1217/tasks/meiya-wkh02-q73`
- 最终成功 run：`0c14c01f26884169943618571013ea05`
- 结果：`state=completed`，`verified=1`，答案 `2026.1`，裁决“盲验独立执行复算一致”。
- 过程：模型按提示使用 `lc_list("/") → lc_list("/part:1") → lc_path("/part:1/etc/os-release") → run_python(lc_files=...)` 写 `result.json`；盲验独立重复并得到同一结果；冻结重放成功。
- 本次运行同时暴露并修复：`pf_reason._cards` 对内容回执按 `media_ids` 过滤时，曾把 `content_source=WKH-02` 的 `lc_path` 回执误丢导致假 `insufficient`；已修复并加 `test_pf_bridge.ContentScopeTests` 回归。
- 第一次 run（`c4c550b8b95540bf8e4af790e1dca0a4`，`max_calls=8`）因预算耗尽盲验无法完成而 `insufficient`；加预算 `max_calls=28` 后完成，说明小预算会把“可完成题”误截断（非内核缺陷）。

### 6.2 美亚 Q1（VTM-1 截图/录屏 OCR，`checkpoint`）
- 隔离任务：`_sealed_runs/l2l3-real-1217/tasks/meiya-vtm1-q1`
- Run：`6b37ab53aa8d40b194c1a7a9a9ad5e07`
- 结果：`state=partial`，`verified=0`；模型在 18 次调用/240 秒内用 `run_python` 对多张截图做 OCR，最终候选 `WHATSAPP`（confidence 0.62，含未排除 alternatives），但上下文/调用预算耗尽在求阶段收尾，`next_call` 保留为 checkpoint，未进入盲验。
- 观察：OCR 仍主要消耗 `run_python` 多次调用；单张截图与视频帧处理慢；`context_max_bytes` 峰值约 65KB 附近的裁剪压力明显（本 run 实际 accepted 提示因裁剪未超限，但 `context_trims=27`）。需要更长预算或更早把 OCR 结果结构化落盘。
- 备注：这是预算/任务难度导致的 checkpoint，不是格式/适配器故障；L2 派生已为 VTM-1 生成 7 条 active 派生（4 张 PNG、2 个视频、1 个 Thumbs.db）。

### 6.3 真实运行总体判断
- 新适配器/格式反馈/派生链路在真实 Q73 上工作正常；
- 真实 VTM-1 Q1 说明 OCR 类题在 18 次调用/240s 下不够，需要单独预算策略或结构化图像解析能力；
- **尚未**完成美亚 128/獬豸 82 全卷新版本重跑，不能据 2 题推断整体正确率。

---

## 7. “跨轮自动撤销旧派生文件”的设计来由与解决方案

### 7.1 设计原因/目的（来自哪条问题）
- 设计文档 L2 原始规则：**“同一路径内容变化即新版本；旧回执自动失效”**、**“派生不是原件，必须能回溯到原件并重新算出来”**；L4 证据规则：**“原件或上游证据变化时，依赖它的证据自动 revoked”**。
- 该缺口具体是在本轮新增 `pf_derive.py`/`derived/` 落盘后暴露的：派生记录保存了 `source_sha256` 等字段，但此前 `_store_derived()` 仅按内容寻址 idempotent 写入，没有维护跨轮生命周期；因此当源文件/检材在运行之间被新版本替换、来源被移除或解析器版本变化时，旧 `derived/*.json` 会一直留在目录中且 `derived_index()` 会继续返回，`status.json` 也会把历史派生当作当前派生。
- 直接风险：模型/审计看到的 `control.format_inventory`/`derived` 可能混入旧代派生；派生线索与当前源版本不一致；跨轮重跑时无法区分 active 与过期派生，违背“派生可撤销/有代际”的设计约束。该问题与旧轮“同长度不同内容源变化使回执/候选失效”的问题同根（来自历史真实运行和 `test_pf_eval.test_same_length_different_source` 一类的来源版本校验需求）。

### 7.2 解决方案（2026-12-17 已实现）
- **独立派生账本** `runtime/content-study/derived-ledger.json`（schema `pf-derived-ledger-v1`）：
  - 记录 `derivation_id/status/reason/superseded_by/source/locator/source_sha256/material_sha256/parser_version/artifact_kind/source_version_hint/created_run/last_run_id/updated_at`；
  - `events` 追加保存 `created/updated/superseded/revoked/orphaned/discovered`，不原地改写派生内容文件。
- **写入时替代** `_store_derived()`：保存新派生后，若同一 source+locator 有旧 active/revoked 记录的 `source_sha256/material_sha256/parser_version/artifact_kind` 不同，则旧记录置 `superseded`、`superseded_by=新 id`，不再出现在 active 索引。
- **启动/跨轮对账** `reconcile_derived()`（每次 `ContentBridge` 初始化）：
  - 来源注册名被移除 → `orphaned` (`source_not_registered`)；
  - 目录来源路径不再列出该文件 → `orphaned` (`locator_not_observed`)；
  - 文件源大小+mtime 变化（`source_version_hint`）→ `revoked` (`source_version_changed`)；
  - LC 镜像源版本（path+size+mtime 摘要）变化 → `superseded` (`source_version_changed`)。
- **可消费视图**：`derived_index()` 默认只返回 `active`；`include_inactive=True` 返回完整历史；`derived_status()` 汇总 active/superseded/revoked/orphaned；`status.json` 写 `derived`（active）与 `derived_status`。
- **边界**：实际字节级来源哈希仍由回执的 `source_sha256` 与冻结前 `valid/replay` 校验；历史 `derived/*.json` 保留审计不删除；当前对源文件的 mtime/size 只用于发现变化，真正读取新代时仍用内容哈希确认。
- **测试**：`test_pf_bridge.DerivedLedgerTests` 覆盖新代替代、原地修改撤销、来源移除孤立、重复读取幂等（+3 项），全部通过。

---

## 8. 验收与建议下一步

- 离线：`python -I -B -X utf8 scripts/accept_runtime.py` → **239 项全通过**（2026-12-21 起；225 项旧基线见历史）。
- 真实小切片：Q73 已 `verified`；Q1 checkpoint（预算/OCR 耗时）；全卷未重跑。
- 下一步优先级建议：
  1. 给 OCR/大目录任务单独的成本/超时策略，或把图片 OCR 做成 L2/L3 受控适配器（输出结构化文本+定位），减少 `run_python` 轮次与上下文压力；
  2. 将派生账本与 `frozen.json`/证据卡完全联动，补 L4 来源族/冲突撤销；
  3. 在版本稳定后用同一隔离配置重跑美亚/獬豸切片或全卷，按错误分类（预算/能力/格式/证据/语义）统计；
  4. 将旧 README/STATUS/PROJECT-INDEX 标注历史版本，避免与本文混淆。

---

## 9. 2026-12-21 会话-专家-并发 P0/P1/P2 优化（已落地）

新增/变更代码：

| 文件 | 变更 |
|---|---|
| `ctl/pf_experts.py` | 新增 `BUDGET_PROFILES`、`session_profile()`；`routing()` 增加 primary/fallback/budget_profile/verify_profile/capability_requires |
| `ctl/pf_session_manager.py` | 新增 SessionRecord/SessionManager：`(qid,role)` 会话绑定、专家/预算/验证档案、会话配额与 verify 保留槽、handoff lineage、idle 回收、RPC handle 生命周期、full/incremental prompt 调度 |
| `ctl/pf_rpc.py` | 新增 `PiRpcSession`：Pi `--mode rpc --no-session` 持久进程，JSONL prompt/response/event/agent_settled、abort/timeout/Job 回收、usage/turns/tool_events、step/tools 两种模式 |
| `ctl/pf_tool_gateway.py` | 新增本机 127.0.0.1 HTTP ToolGateway（token/session 鉴权、body 限额、错误有界） |
| `ctl/pi_forensics_extension.ts` | 新增 Pi 工具 extension：仅注册 `forensics` 原生工具，回调 ToolGateway（Pi 内置工具仍禁用） |
| `ctl/pf_runtime.py` | 新参数 `session_mode/question_window/session_slots/verify_slots/pi_max_live/idle_seconds/idle_turns/rpc_factory`；prepare 建 session/写 session-routing/manifest；schedule 题窗+会话配额+专家预算 closing；collect 吸收 P2 回调回执；audit 传 verify_profile；只对候选引用回执完整重放；status 增加 sessions 与 session 指标；finally 关闭 RPC/gateway |
| `ctl/pf_reason.py` | `decide(..., verify_profile=...)` 支持 cross_source/time_normalized 策略；auxiliary helper 引用宽严修正（仅助手引用仍不足，额外佐证不制造竞争值） |
| `gui/index.html` | 运行时面板显示 session worker 表（题号/角色/专家/状态/轮与工具/Tokens/成本/验证配置）及峰值/成本摘要 |
| `scripts/accept_runtime.py` | 纳入 `pf_concurrency` 套件与新 ctl 文件哈希 |
| `scripts/test_pf_concurrency.py` | 新增 14 项 P0/P1/P2 离线测试（fake RPC CLI、ToolGateway、回调端到端、配额/预算/路由/handoff） |

**验证结果**：
- `python -I -B -X utf8 scripts/accept_runtime.py` → **239 项通过**（旧 225 + `pf_concurrency` 14）。
- 真实模型合成单题 smoke（`_sealed_runs/p0p1p2-smoke-1221`）：`rpc` run `5c861255f56b4aeeb56cf95f397f1c90` completed/verified=1；`rpc-tools` run `12e1d48d8bd04b58ae21ce7c20041e02` completed/verified=1（9 模型调用、5 次工具回调）。合成文件，不涉及比赛题/历史答案。

**未完成/边界**：未在真实比赛题目上重跑新会话架构；并发闸/模型槽/会话上限未做真实供应商与物理盘阶梯标定；真实持久会话的长对话压缩策略仍需比赛切片评估；旧暂停全卷任务因代码身份变化需新任务/重跑。

---

## 10. 2026-12-22 全卷实跑优化、分层验证、并行冻结与 GUI 全量重做（已落地）

| 文件 | 核心变更 |
|---|---|
| `ctl/pf_rpc.py`、`ctl/pf_content_io.py` | 归一化参数别名与无害注释键；新增 `ContentIO.sources_intact()`（毫秒级回执与磁盘原件哈希完整性核验）；`_replay_exec()` 保留 `mounted_roots` 与 `meta_dir` |
| `ctl/pf_session_manager.py` | `maybe_compact()` 主动上下文折叠（在线 1M / 32k 软阈，离线按 `contextWindow×65%`）；板块级共享句柄 `blk:`；`handoff()` 扣减旧会话已耗预算；`reset_for_reopen(..., budget_scale)`；`apply_verify_tier('light_review')` |
| `ctl/pf_runtime.py` | 新增 `--verify-mode tiered`（Tier-A 0 模型重放直通 L2 / Tier-B 轻复核 / Tier-C 完整定向）、`--max-question-tokens` 单题跨会话硬顶、`--reopen-budget-scale`、`_light_backup` 零降级回滚、`_solve_backup` 防洗白候选、`closing_notice` 强制兜底答案提示、`param_bad` 低级参数防无效 handoff、并行 `freeze()` + 同跑审计重放复用、热切换 `harvest.flag`（立即收尾保底全答后自动恢复 Verify） |
| `ctl/forensics_ctl.py` | 新增 `--verify-mode tiered`、`--max-question-tokens`、`--reopen-budget-scale` 与 `runtime-harvest [--cancel]` 子命令 |
| `gui/server.py`、`gui/index.html` | LovelyCarve 风格全量重做：CLI 全参数控制台与等价命令预览、在线模型 `auth check` + 真实对话 `ping` 验证、9 条专家链路由面板、逐题证据回执与回炉历史分析面板、顶栏/总览/板块/单题多维耗时展示、`⚡ 立即收尾` 热切换按钮 |
| `scripts/test_pf_concurrency.py`、`scripts/test_gui_runtime.py` | 累计扩展至 `pf_concurrency` 29 项 + `gui_runtime` 11 项，全覆盖模块 A–D、长尾止血、分层验证、并行冻结、立即收尾与 GUI 计时/热切换 |

**验证结果**：
- 离线统一验收：`python -I -B -X utf8 scripts/accept_runtime.py` → **`260 / 260` 全部通过**（19 个套件 0 失败）。
- 真实美亚 128 题全卷对照（对照双版公开题解基准表 `benchmarks/2026-meiya-individual-answers.md`）：
  - `meiya-full-abcd-1222`（`directed` 10 并发，优化前）：`105 L3 + 7 L2 = 112/128`（L3+L2 命中 **105/112 = 93.8%**，全卷非空答对 **113/128 = 88.3%**），`140.05M tokens`（**¥78.39**），`51` 次 handoff，墙钟 **`135.0 min`**（含 21.6m 串行 freeze）。
  - `meiya-tiered-1222`（`tiered` 12 并发 + 四道长尾闸门 + 61.7m 触发 `runtime-harvest`，70.0m 安全收口）：`14 L3 + 101 L2 = 115/128`（L3+L2 命中 **105/115 = 91.3%**，其中 Tier-A 零模型 L2 精度达 **95/101 = 94.1%**，全卷非空答对 **110/128 = 85.9%**），`66.43M tokens`（**¥33.82，-56.9%**），handoff 骤降至 **`1` 次（-98.0%）**，墙钟 **`70.0 min`（-48.1%）**，`_light_backup` 零降级保底触发 8 题、`_solve_backup` 保底触发 2 题、`closing_nudges` 生效 20 次。
- **同日精准升级与动态专家/128K 定稿（已落地，263/263 PASS）**：① `reopen_brief` 结构化压缩回炉交接卡（仅传 `solve`，含 `visited_paths` / `dead_ends` / `prev_solve_answer`，绝不泄密 `verify`）；② `--reopen-l2` / `--no-reopen-l2`（`tiered` 默认关闭以加速自动 `freeze()`）；③ `max_question_tokens` 触发 `solve` 收口后为 `verify` 预留 `+350k` token `light_review` 核验宽限；④ 修正 `timeline_log` / `mobile_app_db` 盲转 UTC+8 缺陷、新增 `control.timezone_rule` 与 iOS 备份指南；⑤ 根治 `build_prompt()` 首轮膨胀三大缺陷（隔离废弃旧 `media` 工具与跨源无关 `catalog`、落实 `PF_META_DIR/tools_index.json` 文件指针化、精炼协议头），首轮 Prompt 从 `24.7k` 压至 `11.1k–12.0k` 字符（**-52%~53%**）；⑥ 新增 `unknown_tool_bad` 未知工具会话内 2 次查 `tools_index.json` 纠偏（不误触发 `handoff`）、**载体优先路由（Carrier-First）** + **`load_expert` 同会话按需加载专家链**（9 份手册落盘 `PF_META_DIR/experts/`，一次性增量送达 `control.loaded_expert_playbook`，0 冷启动保缓存）；⑦ 实装在线默认 **`--compact-tokens 128000` + `--compact-turns 0`**（离线保持 `contextWindow × 65%` 动态自适应）。
- **2026-12-23 自然整块 + 三事件动态分块在线/离线统一修复（已落地，267/267 PASS）**：针对离线/在线共用动态分块调度中暴露的 4 项根因完成修复：① `schedule()` 窗口准入在 `block_sessions` 模式下严禁同子块第二道 `solve` 题进窗占槽，且自动驱逐已被同胞占用句柄的未起跑 `pending` 题，消除新偷子块进不去窗的饥饿；② `solve_target` 对齐 `min(workers, question_window)`（不再因离线 `model_slots < question_window` 少 1 槽卡死偷取）；③ **Event C（Post-Recon Work-Stealing）优先于 Event B 执行**并从尾部切分连续余题至 `rb#D*`；**Event B（`detach_straggler`）降级为剩余空槽限额保底**，移除 `0.70×trigger` Token 误杀判据、收紧真长尾阈值（在线 `≥14 轮 / ≥180s&≥6 轮`；离线 `≥12 轮 / ≥300s&≥6 轮`），且摘出题在 `maybe_compact()` 保留 `1.25x` 块级压缩余量杜绝 `55k→44k` 秒压；④ Event A 换题上下文轮换独立计入 `context_rotations` 与 `rec.compactions`（不再混入 `dynamic_splits`），Event B/C 实时落盘 `dynamic-splits.jsonl` 并刷新 `session-routing.json`。
- **2026-12-23 新静态取证工具 + 全量代码 5 路深度审计加固（已落地，273/273 PASS）**：
  - 新增 `tools/malware_triage.py`（PE/ELF/APK 只读静态分诊 + IOC/加壳/权限识别，已加固流式哈希与内存上限）与 `tools/png_repair.py`（受损 PNG IHDR CRC 爆破修复 + IDAT 增量解压抢救 + 解压字节上限防护），同步增强 `.agents/skills/chains/{reverse,file_stego,mem_forensics}` 专家手册与 `shared_facts.json` 跨题事实复用通道；
  - 全面修复 5 路代码审计确认的并发死锁（窗口外失败依赖级联、`solve_first` 依赖循环、`global_closing` 漏冻结）、线程安全（`SessionManager`/`pf_rpc`/`ToolGateway`/`Runtime` 锁与句柄清理）、证据隔离（取消可写 `lc-cache` 硬链接、封堵挂载符号链接越界与路径穿越、修复 `sources_intact` fail-closed）、核心算法（`pf_workbench` 布尔/`ne`/`None`/`limit`/`concat(sep)`、`pf_formats` BitLocker/OOXML/DOCTYPE/PE 优先级/截断 UTF-8、`pf_reason` 浮点提取/小数位误判/非选择题禁止换位等价、`pf_script` 切片与首步取消、`pf_experts` 英文词边界路由）以及 GUI/CLI 安全加固（`safe_qid`/`safe_task_name`、`/api/text` 目录边界、CSRF 同源校验、10 MiB body 上限、`discover_models` SSRF 凭据防外泄、前端 `data-*` 事件委托防 XSS、导出 ZIP 补齐 `runtime/`、源码零硬编码本机路径）；
  - 离线统一验收：`python -I -B -X utf8 scripts/accept_runtime.py` → **`273 / 273` 全部通过**（19 套 0 失败，含 6 组新增审计回归测试）+ `scripts/test_governance.py` → `GOVERNANCE_OK`。
- **2026-12-24 全量三路审计加固、工具链深化与 P2 对齐（已落地，285/285 PASS）**：
  - **静默断链闭环**：`pf_experts.py` 透传 `SKILL.md` 全部自定义章节并将安全上限提至 `4000` 字符（不再截断 `mobile_app_db` 等手册）、修复 `.raw/.mem/.dmp/.vmem` 带点后缀匹配并清理旧 `STATUS: EXIT` 提示；`pf_runtime.py` 补全 `build_incremental_prompt()` / `build_block_switch_prompt()` 的 `pivot_notice` / `evidence_timezone` / `block_pitfalls` 透传、补齐 `import sys` 修复 Windows `SYSTEM` Hive 时区探测、修复 `_harvest_partial_clues_to_shared_facts()` 防覆写与防递归自污染、阻止分层快通道/零模型直出/全局收口误降级带下游依赖的前置题；
  - **温控反馈与精准防卡死**：启发式格式偏差改为单次会话内温控热反馈（`soft_fmt_nudged < 1`）；防锚定转向按连续 4 次失败/空结果温和触发（`consec_miss >= 4`，覆盖 `tool:batch`）；移除冗余截断循环死代码（精确重复调用由 `duplicates` 统一拦截）；`pf_rpc.py` 增强 DSML/fenced-JSON 兜底并跳过空行；
  - **视觉、缓存与取证工具**：`pf_content_io.py` 修复 `view_image` 读取同级 `auth.json` 真实凭据、视觉/OCR 分锁、双候选容灾与多尺度 RapidOCR 兜底，并修复跨跑 `_replay_exec()` 预挂载；`pf_bridge.py` / `pf_exec.py` 按需触发 `_ensure_mounts()`、按分区 35k 上限建索引、支持无后缀 Chromium DB 与 SQLite `-wal/-shm` 侧车负缓存；`tools/{db_inventory,win_triage,keychain_unlock,mysql_ibd_reader}.py` 修复 MySQL 8.0 `binlog.000001`、Prefetch v30/v31、LevelDB UTF-16LE、ZipCrypto 严格 `zip-check`（含防 Zip Slip）与 InnoDB 溢出 BLOB 长度；
  - **P2 卫生与 GUI 对齐**：GUI 补全 `--model-mode`、现代 runtime `Finalize`（支持 L3+L2 归档生成 `final-answers/` 与 `writeup.md`）及概览遥测指标（快通/轻复核/直出/转向/验密拦截）；统一 `tools_index.json["local_tools"]` 为规范字典结构；重写 `open_ended/SKILL.md` 对齐现代 JSON 工具契约；清理废弃 `tools/cache_extract.py`；
  - **同源题群批解、两阶段快扫与 0 轮语义勘察**：新增 `--group-size`（默认离线板块自动 3 题/组，支持 `result.json({"answers":{...}})` 一次批解 + 逐题独立回放与部分提交释放）、`--fast-sweep-tools`（Pass 1 离线 10 轮/5 分钟初筛暂挂 `pass1_deferred_hard`，Pass 2 满额保留原专家与工作目录攻坚）、`recon_summary_view()`（基于 `fs_index.jsonl.gz` 与非镜像 ZIP 0 模型调用生成 `≤2KB` 语义勘察卡注入首轮控制面）及 `pf_rpc.py` `{"tool":"tool"}` 签名自动推断；
  - 离线统一验收：`python -I -B -X utf8 scripts/accept_runtime.py` → **`286 / 286` 全部通过**（19 套 0 失败）+ `scripts/test_governance.py` → `GOVERNANCE_OK`。

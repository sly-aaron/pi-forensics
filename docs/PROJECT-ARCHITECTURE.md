# π-forensics 整体架构

- 更新：2026-12-10
- 当前权威任务：`tasks/xiaosai-2026`（2026 电子取证校赛，122 题 / 25 板块 / 193GB，2026-12-13 启动）
- 最近完整实测：v5（聚合多源评测杯），79/82 已答、61 严格正确、74.4%、高置信错误 6、已验证 60
- 对照文档：`docs/JUZHI-V1-V4-COMPARISON.md`、`docs/JUZHI-WP-VS-AGENT.md`

---

## 1. 定位与目标

π-forensics 是构建在 Pi（pi-coding-agent）之上的自主取证智能体：

- **程序主控**：任务、状态、队列、验证、提交由确定性程序负责；
- **模型做题**：解题/验证 worker 在受限会话中自由使用工具；
- **证据可审计**：每个答案必须能回读到原始文件/数据库/日志；
- **模型可替换**：provider/model 通过配置切换，流程不依赖某个模型；
- **人类可接管**：所有会话、日志、答案、证据落盘，可随时介入。

目标不是“让模型一次答对”，而是：**在有限时间内，用可复现的证据链把尽可能多的题做对，并把不会的题显式标出来。**

---

## 2. 总体分层（L0–L6）

| 层 | 组件 | 职责 |
|---|---|---|
| L0 主控 | `ctl/forensics_ctl.py` | 状态机、dispatch、orchestrate、finalize、权限边界 |
| L1 Leader | `agent` / `watch` | 规划、派活、复核、改派、对话；只能通过主控动作 |
| L2 板块 worker | `worker-solve-block` | 一个会话解一组题，共享证据探索 |
| L3 单题 worker | `worker-solve` | 单题独立会话，用于拆分/重跑/补题 |
| L4 验证 worker | `worker-verify` / `worker-verify-block` | 独立复核，三维验证 |
| L5 咨询 | `consult-*` | 跨专项/跨题最小证据请求 |
| L6 记忆 | `case/*.jsonl`、`answers/`、`work/`、`sessions/` | 事实源、证据、审计、可恢复 |

设计原则：

1. **流程写死、做题自由**：调度/提交/验证是程序；解题路径由模型决定。
2. **状态落盘**：不依赖会话记忆，任何进程重启都能从文件恢复。
3. **一题/一块一会话**：控制上下文，失败可单独重跑。
4. **证据优先**：无证据的答案不能进 final。
5. **验证独立**：验证 worker 不看候选答案作为搜索条件。
6. **模型无关**：`--provider/--model` 透传，默认读 Pi 配置。

---

## 3. 状态与数据模型

```
tasks/<task>/
  state.md                 # 阶段、题数、材料根、暂停原因
  next.md                  # 下一步/待办
  blocks.json              # 板块：id/title/expert/chain/questions/atomic/depends_on
  questions/Q*.md          # 题面（完整原文，含答案格式提示）
  answers/Q*.md            # 答案 front matter + 解题笔记 + 验证说明
  commands/Q*.md           # 追加式命令记录
  findings/Q*.md           # 追加式发现
  work/Q*/                 # 单题产物
  work/<block>/            # 板块产物、status.json、results/Q*.json
  work/_shared/            # 跨块共享提取物（手机、VC、MySQL、镜像路径）
  sessions/*.jsonl         # Pi 原生会话（v3 格式）
  logs/*.jsonl             # worker 事件流
  jobs/*.json              # 作业队列（running/done/failed）
  case/
    evidence.jsonl         # 证据记录（eid/fact/raw_ref/sha256/conf）
    answers.jsonl          # 答案变更历史
    reqs.jsonl             # 咨询请求
    trace/Q*.jsonl         # 状态迁移/动作追踪
    reports/               # benchmark/verify/稳定性报告
  state/runtime.json       # 运行时快照
  state/budget.json        # 两阶段预算
```

**事实源优先级**：原始检材 > `work/` 提取物 > `answers/` > 报告。报告不反向写答案。

---

## 4. 证据链设计

### 4.1 现有专家链

| 链 | 适用 | 主要工具 |
|---|---|---|
| `mem_forensics` | 内存镜像、进程、注入、凭据 | vol/volatility3、strings |
| `net_traffic` | pcap、协议、回连、隐蔽信道 | tshark、scapy、dpkt |
| `file_stego` | 图片/音频/压缩包/文件尾/隐写 | binwalk、foremost、zsteg、steghide、PIL、librosa |
| `mobile_app_db` | 手机备份、App 数据库、聊天 | sqlite3、iLEAPP/ALEAPP、plistlib |
| `server_db` | Linux/Web/MySQL/订单/日志 | disk.py、mysql/mysqld/mysqlbinlog、sqlite3 |
| `reverse` | exe/apk/jar/逆向 | jadx、apktool、strings、pefile、olevba |
| `timeline_log` | EVTX/syslog/auth/时间线 | hayabusa、chainsaw、regipy |
| `win_artifact` | 注册表/MFT/USB/浏览器/Preftch | regipy、mft_query、tsk、disk.py |
| `open_ended` | 兜底、跨域、未知类型 | 全工具 + 能力探测 |

### 4.1.1 链的产出契约

所有链统一遵守同一套产出契约，避免“链不同、证据格式不同”：

- 原始输出落 `work/<Q>/` 或 `work/<block>/`，保留命令、路径、哈希；
- `case/evidence.jsonl` 追加 `eid/fact/raw_ref/sha256/conf/actor`；
- `answers/Q*.md` 只写 `answer/status/conf/level/evidence_refs`，不写推测过程；
- 无直接证据时 `status=证据不足`，不把“最像的候选”写成确定答案。

| 链 | 入口证据 | 必须产出 | 失败/退出 |
|---|---|---|---|
| `mem_forensics` | 内存镜像/进程列表 | 进程/注入/凭据的原始偏移或插件输出 | 镜像格式不支持 → open_ended |
| `net_traffic` | pcap/流量导出 | 会话/协议字段/回连目标的原始包号 | 加密不可解 → 标 insufficient |
| `file_stego` | 图片/音频/文档/容器 | 载体→算法→载荷→明文四段链 | 无密码线索 → 停止暴搜 |
| `mobile_app_db` | 备份/App 数据目录 | 表名+SQL+命中行+库文件哈希 | 库损坏 → 用 WAL/备份重建 |
| `server_db` | 镜像/数据库/日志 | 库文件或 dump + 查询 + 业务表 | 只有残页 → 不把残页数值当答案 |
| `reverse` | exe/apk/jar | 反编译产物/字符串/配置/密钥 | 加壳不可脱 → 标 insufficient |
| `timeline_log` | EVTX/syslog/auth | 时间线 + 事件 ID + 原始记录 | 时区不明 → 先归一化再回答 |
| `win_artifact` | 注册表/MFT/USB/浏览器 | hive 路径+键值或 MFT 记录号 | hive 损坏 → 用事务日志恢复 |
| `open_ended` | 任意/未知 | 能力探测 + 格式判定 + 最小探针 | 连续 2 路径无果 → 退出 |

这张表是**产出要求**，不是工具白名单；链内可以自由换工具，只要产出满足契约。

### 4.2 路由

```
题面关键词 → 打分
专家域 → 加权先验（+3）
最高分 > 0 → 该链
否则 → 专家域映射链 或 open_ended
```

路由只决定“默认注入哪个 SKILL.md”，不是工具白名单；worker 可以随时退出当前链。

### 4.3 misc / 未知类型：能力驱动，不新增链

**不把 misc 写成第 10 条链。** 新增 `tools/capability_probe.py`：

- 只报告“本机有什么工具/库/版本/路径”；
- 不规定先做什么、后做什么；
- `open_ended` 的入口第一步改为“跑能力探测”，然后按“格式 → 可用工具 → 最小探针”自由组合。

这样：

- 不会因为新增固定链而限制模型；
- 新工具装好后，能力探测自动发现，不需要改链；
- 模型仍然可以走任意路径，只是知道“有哪些牌可打”。

`open_ended` 的 misc 指引：

1. 能力探测；
2. `file`/魔数/`exiftool`/`binwalk` 定真实格式；
3. 图片先 LSB/位平面/二维码，再 OCR；
4. 音频先频谱/波形，再 Audacity；
5. 文档先 OLE/OOXML/加密检测，再暴力口令；
6. 容器先现成 CLI，再自研；
7. 自研底层算法前，确认没有现成工具，并写原因。

**新增能力的扩展顺序**（不新增链）：

1. 装工具/库；
2. 在 `capability_probe.py` 的 `GROUPS` 加一行；
3. 需要结构化参数时，在 `tool_registry.json` 加模板（可选）；
4. 不改 chain、不改 prompt 分支——下一次 worker 跑能力探测就会看到它。

这样能力是“可加的”，流程是“稳定的”，模型始终保有自由组合空间。

### 4.4 链的退出与降级

- 连续 2 条路径无结果 → 写 `status=insufficient`，不编造；
- 专家链假设不符 → 立即改 `open_ended`；
- 板块连续失败 → `fallback_open_ended`；
- 看门狗拆分 → 只拆独立题组，`atomic` 块不拆。

### 4.5 证据门禁

- `evidence_gate`：无证据/证据不足 → conf 上限；
- 数字 conf：0–0.99，无直接证据 ≤0.60；
- 三维验证：hetero/cross/format，**全过才 verified**；`cross` 指 ≥2 个独立证据单元，不要求不同文件（同一 pcap 的请求/响应、两条独立流、两个互证字段可算）；
- `ambiguous`：多 artifact 冲突时标未验证；
- `answer_semantic_flags`：头名/工具名/后 6 位等实体检查；
- **第四维 `artifact`**：type/path/generation_time/matches_question/covers_question_period/alternatives/rejected；选择口径题缺对象、match=false、覆盖=false 或存在未解决 alternatives → 不得 verified；
- 选择口径题缺 `work/<Q>/ARTIFACTS.md` → `missing-artifacts-manifest`，按 ambiguous 处理；
- 验证时限：单条命令 ≤300 秒，禁止无界扫描/爆破/自研 KDF；验证是复核，不是重新解题。

验证流程：

```
候选答案（未验证/猜测/证据不足/验证失败/存在冲突）
  → 块级独立 worker：不看候选当搜索条件，回原始检材重取
  → 输出 verdict / level / hetero,cross,format / ambiguous / alternatives
  → commit_verify：格式归一化 + 语义 flags + evidence_gate
  → pass 且 3/3 且 conf≥0.80 且非 ambiguous → 已验证
  → fail → 验证失败；conflict → 存在冲突；insufficient → 证据不足
  → 未验证的题继续留在 verify 队列，不阻塞其他题
```

---

## 5. 编排与调度

### 5.1 板块

- 默认按方向分块；支持 `atomic`（不可拆）和 `depends_on`（依赖块）；
- 超过阈值可预拆，但 `atomic` 不拆；
- 拆分继承 `chain`，避免丢专家链。

### 5.2 作业生命周期

```
dispatch → jobs/<id>.json (running)
  → worker 子进程
  → 每 5s 检查点提交 work/<block>/results/Q*.json
  → done/failed
  → 失败/超时重试时只补未作答题目（--only-missing）
  → 控制器 collect
```

### 5.3 看门狗

| 参数 | 默认 | 作用 |
|---|---:|---|
| `--no-progress-split` | 1800s | 无新结果触发拆分 |
| `--no-progress-hard` | 3600s | 即使日志活跃也强制处理 |
| `--single-block-stall` | 2400s | 单题块 |
| `--small-block-stall` | 1800s | 2–3 题块 |
| `--heavy-block-stall` | 2400s | heavy I/O |

非时间型检测：

- PID 存活；
- 进程树 CPU/IO 增量；
- 日志/心跳 mtime；
- 作业检查点/结果文件；
- **资源滥用**：子进程数 >24 且持续 600s → kill 整棵进程树（防并行爆破吃满机器）；
- 控制器重启时接管 running 作业，PID 死亡立即回收。

### 5.4 预算

- `budget-init` 两阶段：run / verify / buffer；
- 验证优先：`score × (1-conf) × log(1+deps)`；
- 时间不足时先保验证，不盲目开新题。

### 5.5 时间预算经验值

| 检材规模 | workers | 普通块超时 | heavy 块超时 | 目标墙钟 |
|---|---:|---:|---:|---:|
| 2–5 GB | 4 | 1200s | 1800s | 45–90 min |
| 5–10 GB | 6 | 1800s | 2400s | 1.5–2.5 h |
| 10–20 GB | 6–8 | 2400s | 3600s | 2–4 h |

原则：

- 先跑“高置信、短链路”的块，把长尾留到后面；
- 单块超时后用检查点结果 + 单题补跑，不整块重来；
- 验证只在有空槽时跑，且单条命令 ≤300s；
- 连续两轮无新证据的题标 `证据不足`，不无限追。

---

## 6. 工具层

- `tools/tool_registry.json`：工具 id、命令模板、输入、silent_fail、摘要模板；
- `tools/tool_run.py`：统一执行、落盘 raw、SHA-256、摘要、静默失败检测；
- `config/tool_paths.json`：本机路径变量（vol/tshark/veracrypt/mysql/sqlite3/...）；
- `tools/capability_probe.py`：运行时能力探测（新增）；
- `tools/vc_mount.py`：VeraCrypt argv 直启（避免 bash 传坏全角密码，新增）；
- `tools/image_carrier.py`：图片 LSB/位平面/二维码/EXIF/尾附加/strings（补载体）；
- `tools/bitlocker_keys.py`：恢复密钥枚举 + protector ID 匹配（补载体）；
- `tools/db_inventory.py`：dump/ibd/ibdata/binlog/gz 清单与表/年份（补恢复）；
- `tools/residual_scan.py`：目录/镜像残留关键字扫描，含删除项（补搜索路径）；
- prompt 注入的是**紧凑清单**（约 600–900 字），不是完整 registry。

工具优先纪律：

- 先查能力探测/registry；
- 不重写 VeraCrypt/BitLocker/KDF/数据库引擎/哈希破解；
- 共享提取物放 `work/_shared`；
- 长命令 `timeout` + 进度日志。

---

## 7. GUI / 运维

- 路由分页：工作台/题目/提交/会话/案件/Leader/治理/诊断/设置/工具；
- 会话浏览器：跨任务历史、Markdown、工具时间线、Prompt 分层、实时跟随；
- 模型设置：供应商列表、协议下拉、输入类型、思考级别、上下文/输出、获取模型、检测；
- 诊断：审计、benchmark、稳定性、工具路径检测、远程节点；
- LAN 模式 + token 登录；
- 导出：会话包、案件包。

---

## 8. 当前实测状态（v5）

| 指标 | 值 |
|---|---:|
| 已作答 | 79/82 |
| 严格正确 | 61 |
| 全量正确率 | 74.4% |
| 高置信错误 | 6 |
| 已验证 | 60 |
| 证据不足 | 12 |
| 存在冲突 | 3 |
| 未验证 | 4 |
| 验证失败 | 3 |
| solve+verify 总耗时 | 约 2 小时（7190s） |
| 审计 | 60/60 可审计，0 缺口 |

历轮对比：

| 版本 | 已答 | 正确 | 正确率 | 高置信错误 | 备注 |
|---|---:|---:|---:|---:|---|
| v1 | 66 | 57 | 69.5% | 8 | 首轮 |
| v2 | 81 | 56 | 68.3% | 8 | 覆盖最高、质量下降 |
| v3 | 15 | 0 | 提前停止 | — | 人工停止 |
| v4 | 72 | 59 | 72.0% | 6 | VC/DB 工具修复 |
| v4+验证轮 | 72 | 61 | 74.4% | 6 | cross 修正、Q5/Q65 纠正 |
| v5 | 79 | 61 | 74.4% | 6 | 覆盖 +7，Q15/Q26/Q28 新对，Q31/Q32/Q42 丢失 |

v5 相比 v4+验证轮：

- 新做对：Q15（重点客户 5）、Q26（加密 xlsx 银行卡）、Q28（身份证号）；
- 丢失：Q31/Q32（挖矿配置未复现，补跑中）、Q42（/fk/admin vs /fk/static/）；
- 已答从 72 提到 79，但正确数持平，说明**覆盖提升没有转化为准确率**；
- 剩余 6 个高置信错误仍是 artifact/口径选择：Q17/Q27/Q37/Q44/Q45/Q46；逐题审核与五类 artifact 错误见 [`ARTIFACT-SELECTION-ERRORS.md`](ARTIFACT-SELECTION-ERRORS.md)。

---

## 9. 缺口分析

### 9.1 时间

- B2B/B2C 单块 3600s 超时，占掉大量墙钟；
- 重 I/O 块并发受限，6 workers 下仍有长尾；
- 验证块也会 3600s 超时（B2B 验证一次）；
- 结论：**长尾来自少数“解不开的块”，不是全局慢**。

### 9.2 准确率

- B2（Q19–Q32）是最大缺口：VC 隐藏卷、LSB/QR、BitLocker 密钥、加密 Office；
- B3C/B3D 是 artifact/口径问题：旧备份、现网库、品牌名、FS 时间、残页；
- 剩余 6 个高置信错误集中在 **选择口径**：Q17（wxid 字符差）、Q27（豆包 vs steadydancer）、
  Q37（旧备份）、Q44（现网库 vs 备份库）、Q45（品牌名 vs 配置字段）、Q46（FS 时间 vs 站点创建时间）；
- 验证轮已把 Q15（未定义“重点客户”口径）降回证据不足，Q18 保持冲突；
- 结论：**不是模型不会推理，而是 artifact 选择/口径对齐错了**。

### 9.3 misc 能力

- 之前没有“未知类型”能力清单，worker 容易套错链或重写底层算法；
- 现在用 `capability_probe.py` + `open_ended` 指引，不新增固定链。

---

## 10. 后续优化方案

### 已完成（2026-12-10）

- `tools/capability_probe.py` + `open_ended` 能力探测入口；prompt 注入“能力探测”提示。
- `file_stego` 链改为“图片先 LSB/位平面/二维码，再 EXIF/OCR；容器先找载体密码，再爆破”。
- solve/verify prompt 增加多 artifact 纪律：先写 `work/<Q>/ARTIFACTS.md`，按题面来源选。
- 验证 prompt 增加“问实体只答实体、多 artifact 必须 ambiguous/alternatives”。
- 看门狗拆分保留检查点结果；控制器重启接管 running 作业。
- **增量重试**：`--only-missing` 让超时/失败后的板块重试只解未作答题目，已提交的题不重做；orchestrate 自动在 `tries>0` 时启用。
- **路径修正**：worker cwd 是任务目录，prompt 中所有 `tools/`、`config/` 引用改为项目根绝对路径，避免工具/能力探测找不到。
- **cross 单检材修正**：cross 改为“≥2 个独立证据单元”，同一 pcap 的请求/响应、两条流、两个互证字段可算。
- **验证语义门**：工具名 vs 文件名、未定义口径、选择口径（哪份备份/哪个库/哪个时间）三类规则；人工降级时同步压 conf。
- **artifact 第四维**：`artifact` 对象 + `ARTIFACTS.md` 清单 + commit 门禁，选择口径题缺清单/match=false/未解决 alternatives → 不得 verified。
- **四类证据补齐**：`image_carrier`（载体）、`bitlocker_keys`（密钥）、`db_inventory`（恢复）、`residual_scan`（残留搜索）已入 registry 与 prompt。

### P0（下一轮前）

1. **验证语义门禁落地**：当前 prompt 有约束，但 `commit_verify` 还没有逐条硬判；至少把“问名答值/问工具答文件名/FS 时间 vs 业务时间”做成可复现的 flag。
2. **时间上限**：orchestrate 默认块超时 3600s 偏长；下一轮按块型设 1800–2400s，超时用检查点结果转单题，不整块重跑。
3. **artifact 选择记录化**：`ARTIFACTS.md` 目前靠 prompt，未纳入 `commit` 门禁；无该文件且存在多候选时降 conf。

### P1

4. **数据库恢复链**：优先完整 dump/数据目录；残页数值不进答案；`mysqld` 临时实例 + `mysqlbinlog`。
5. **证据索引增强**：`case-map` 增加 artifact 类型/候选/来源，供路由和验证共用。
6. **模型分层**：加密/逆向/DB 用更强模型，其余用 flash；模型对比恢复。
7. **能力探测缓存**：启动时探测一次写入 `case/capabilities.json`，避免每题重复扫描。

### P2

8. **多机调度**：主控 + 浏览器客户端为主；远程 worker 只作算力。
9. **GUI 运维**：作业卡片显示最后工具/心跳/PID 存活，支持终止。
10. **回归集**：固定 10–20 题 smoke + 一套盲测，进 CI。

---

## 11. 与范叔思路的对照

| 范叔原则 | 当前实现 | 差距 |
|---|---|---|
| 主控形态可程序可 Agent，关键是原理 | 双主控：`agent` + `orchestrate` | ✅ |
| 上下文落盘，不靠会话记忆 | state/answers/work/sessions 全落盘 | ✅ |
| 不要限制做题 Agent 能力 | 全工具 + 能力探测，不设白名单 | ✅（misc 已补） |
| 模型无关 | provider/model 透传，GUI 可切 | ✅ |
| 交叉验证、等级化 | 独立 verifier + 三维 + L0–L3 | ⚠️ 语义门禁不足 |
| 决胜点决定打法（快/准） | 预算/优先级/并发 | ⚠️ 长尾仍占时间 |
| 子代理编队与任务队列 | dispatch/jobs/collect/rework | ✅ |
| 跨专项协同（REQ/OA） | consult-request/approve/wait | ✅ |
| 队友/人类实时可见、可接管 | GUI 会话/实时/对话/导出 | ✅ |
| 经验蒸馏、越用越强 | distill 候选 + 人工确认 | ⚠️ 未闭环 |

**结论**：流程骨架与范叔原则一致；差距在“验证语义”和“长尾时间控制”。

---

## 12. 与冠军/优秀 WP 思路的对照

基于本机可得的 2026 聚合多源评测杯 write-up（CSDN `Aniparty/162128301`）：

| 冠军/WP 做法 | 当前 agent | 差距 |
|---|---|---|
| 先定证据形态，再选工具 | 有 `file`/魔数/strings，但常跳过 | 需强化“先定形态” |
| VC：先挂外层，再用 LSB/QR 找隐藏卷密码 | 直接 hashcat/自研头解密 | **链优先级错** |
| BitLocker：照片二维码恢复密钥 | 用桌面 TXT 旧密钥 | **artifact 选错** |
| Office：先找密码提示/前缀，再 msoffcrypto | 枚举 5000+ 口令 | 证据覆盖不足 |
| DB：恢复完整备份/数据目录再查询 | 页雕刻/部分 dump | **恢复链不完整** |
| 验证：回到题目指定 artifact | 内部自洽即 pass | **语义门禁不足** |
| 时间：单题快速失败，不拖整块 | 长块 3600s | 长尾控制不足 |

**结论**：冠军思路的核心不是“更多工具”，而是**证据形态优先、artifact 选对、口径对齐**；这正是当前 agent 最需要补的。

---

## 13. 复现

```bash
# 全量
python -I -X utf8 ctl/forensics_ctl.py orchestrate \
  --task tasks/<task> --workers 6 --timeout 3600 \
  --max-solve-attempts 4 --max-verify-attempts 2 --no-consult --poll 3

# 评分
python -I -X utf8 ctl/forensics_ctl.py normalize-answer --task tasks/<task> --apply
python -I -X utf8 ctl/forensics_ctl.py benchmark --task tasks/<task> \
  --answer-key "/path/to/evidence"
python -I -X utf8 ctl/forensics_ctl.py verify-audit --task tasks/<task>

# 能力探测
python -I -X utf8 tools/capability_probe.py --json
```

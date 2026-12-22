# Agent 通用健壮性优化（2026-12-08）

> 不做题目定制；以下都是对所有任务生效的编排、工具、验证和归一化改动。

## 1. 已落到代码的改动

### 1.1 进程存活与回收

- `ctl/forensics_ctl.py` 新增 `pid_alive()`。
- orchestrate 收取作业时先检查 PID：job 文件仍是 `running` 但进程已退出，立即标 `worker-pid-gone` 并释放并发槽。
- 解决“关闭 stall-kill 后，死 worker 永久占槽”的问题；子进程仍需 `kill_tree`/`taskkill /T` 清理。
- 控制器启动时扫描 `jobs/*.json`：仍存活的 running 作业接管到内存队列，PID 已死的立即标 failed；避免重启后重复派单或僵尸作业。
- 注意：当前 Windows 下重启控制器仍可能连带结束 worker 进程树；生产运行应把 GUI/控制器与 worker 分开守护，或使用独立 supervisor。

### 1.1b 非时间型卡死检测

新增 `process_activity()`：对 worker 进程树递归采样 CPU time、读写字节、RSS、子进程数。

- 进程树 CPU/IO 有增量 → 视为在计算，不因为“暂无结果文件”而拆块/杀进程。
- 进程 PID 不存在 → 立即回收，不等超时。
- 时间阈值只作为兜底；不再单独依赖 600s 无结果判断卡死。
- 进一步可扩展：重复错误签名、工具调用循环、磁盘满/内存耗尽/句柄耗尽检测。

### 1.2 看门狗阈值改为适配重检材

默认值从 600s 调整为：

| 参数 | 旧默认 | 新默认 |
|---|---:|---:|
| `--no-progress-split` | 600 | **1800** |
| `--activity-grace` | 180 | **300** |
| `--no-progress-hard` | 1800 | **3600** |
| `--single-block-stall` | 1200 | **2400** |
| `--small-block-stall` | 900 | **1800** |
| `--heavy-block-stall` | 1200 | **2400** |

对 2–20GB E01、VC/BitLocker、内存镜像，600s 会把“正在跑长命令”误判成卡死。

### 1.3 原子块与依赖

板块 JSON 新增通用字段：

```json
{
  "id": "B2B",
  "atomic": true,
  "depends_on": ["B2A"],
  "chain": "win_artifact",
  "questions": ["Q19", "Q20"]
}
```

- `atomic: true`：看门狗和预拆都不会拆这个块；适合同一加密卷/同一数据库/同一证据链上的题。
- `depends_on`: 依赖板块仍有未作答题时，本块不派发；依赖完成后由 orchestrate 每轮重新扫描入队。
- 自动拆分/预拆生成的新块会继承 `chain`，避免拆完丢专家链。

### 1.4 worker 通用纪律（写进 solve/block prompt）

- 先查 `tools/tool_registry.json` 和 `config/tool_paths.json`，已装 CLI/Python 库优先。
- 禁止重写 VeraCrypt/BitLocker/KDF/数据库引擎/哈希破解等底层算法；工具不可用才自研并写原因。
- 共享派生文件放 `work/_shared/<topic>`，先查已有提取物，避免重复解压/重复扫描整盘镜像。
- 同一问题多个候选 artifact（恢复密钥/备份/时间源/数据库/配置）先列 `ARTIFACTS.md`，按题面指定来源选择。
- 单条命令超过 120 秒必须 `timeout` + 进度日志，不允许无输出长时间爆破。

### 1.4b 工具清单注入（控制上下文）

`build_tool_manifest(expert, chain)` 只注入相关工具组（镜像/DB/加密/时间 + 按专家加内存/流量/注册表/手机/逆向/媒体），约 600–900 字（约 300–500 token），不注入完整 `tool_registry.json`。

- 完整 command_template/schema 仍在 `tools/tool_registry.json`，worker 需要时自己查。
- `PF_TOOL_MANIFEST_CHARS` 可限制清单字符数，默认 1800。
- 离线 32k 上下文下约占 1–2%，不会“极大压缩”；真正的大头是题目/证据/工具输出，不是这份清单。

### 1.4c 数据库工具
本机已找到并加入配置：

- MySQL 5.7：`<MYSQL_DIR>,mysqld,mysqlbinlog}.exe`
- MySQL 8.0：`<PROGRAMS_DIR> Server 8.0\bin\{mysql,mysqld,mysqlbinlog}.exe`（8.0.43）
- SQLite CLI：`<PROGRAMS_DIR>`（3.50.4）
- DB Browser for SQLite：`<PROGRAMS_DIR> Browser for SQLite\DB Browser for SQLite.exe`（GUI，附带 sqlite3.dll；无独立 sqlite3.exe）
- `mysqlbinlog` 需要 `--no-defaults`，否则会读本机 my.ini 的 `default-character-set` 报错。

数据库题不强制用 SQL 工具：agent 有 `bash`，可用 Python `sqlite3` 直接读 SQLite，也可用 Python 解析 SQL dump/文本；`mysqld` 只用于需要真实 MySQL 服务的恢复场景。

### 1.4d VeraCrypt 命令行（已修）

错误写法（会弹“解析命令行时出错”）：

- `/readonly`：本机 VeraCrypt 不接受，必须 `/m ro`。
- `/hp`：不是本机支持的隐藏卷密码参数；隐藏卷直接用隐藏密码走 `/p`，必要时加 `/k <keyfile>`。
- 把 `/m` 插到 `/l` 前面会导致参数错位。

正确写法：

```bat
VeraCrypt.exe /v <容器> /l V /p "<密码>" /m ro /q /s
VeraCrypt.exe /v <容器> /l V /p "<密码>" /k "<keyfile>" /m ro /q /s
VeraCrypt.exe /d V /f /q /s
```

`tool_registry.json` 的 `veracrypt_mount` 模板已改成正确参数，并新增 `veracrypt_mount_keyfile`、`veracrypt_dismount`。

### 1.5 验证质量门

- `pass` 现在必须 **hetero + cross + format 三维全过** 且 `conf>=0.80` 才标 `已验证`；2 维只能进 `未验证`。
- verifier 新增 `ambiguous`/`alternatives`：
  - 同一问题有多个 artifact 能支撑不同答案（多个恢复密钥、多个时间源、多个账户）时，必须标 `ambiguous=true` 并列出候选。
  - `ambiguous` 的答案 conf 上限 0.79，不会进入已验证。
- `answer_semantic_flags()` 额外做通用实体检查：
  - 问“哪条 HTTP 头”却答成“头-值”/带 `{}`；
  - 问“工具名称”却答成 `.zip/.exe` 文件名；
  - 问“后 6 位/末尾六位”但答案长度不是 6。
  命中即标 ambiguous，不直接改答案。
- verifier prompt 明确：先独立复核，再与候选比较；不要为候选答案构造理由。

### 1.6 答案归一化（题目驱动）

- `extract_format_hint(qtext)` 从**完整题目原文**中提取 `【答案格式：...】` / `（答案格式：...）`；不把题目与格式拆开，格式示例本身可携带提示。
- `apply_format_rules(answer, qtext, hint)` 只在落库/评分前做格式变换：
  - `字母全部大写/全大写` → upper；
  - `英文小写/全小写` → lower；
  - `纯数字` → 去非数字；
  - `无空格` → 去空白；
  - `无 0x` → 去 0x；
  - `取后6位/末尾六位` → 取后 6 位；
  - `引号内原文` → 去引号；
  - `大小写需完全一致` → 不做大小写变换；
  - 版本号示例为 2–3 段数字时，按段数截断（如 `3.10.0-1160...` → `3.10.0`）。
- `insufficient/unknown/证据不足` 等哨兵值不参与格式变换，避免 `last-6` 把 `insufficient` 截成 `icient`。
- 归一化只改表示，不改语义；不用于把错误答案“修正”为正确答案。
- 评分侧仍保留通用归一化（中文空格、路径尾斜杠、DNS 尾点），避免表示差异误判。

## 2. 仍需在运行流程中执行

1. **预检**：先检查 E01/手机 tar/内存镜像/VC 容器是否可读；工具 smoke 通过再开跑。
2. **共享提取**：同一卷/同一库只提取一次到 `work/_shared/`，其他块复用。
3. **Pilot**：即使没有官方 smoke 题，也先跑 1 个独立块（流量/内存/逆向）验证工具、心跳、提交、验证全链路。
4. **并发**：重 I/O 任务 4–6 并发；不要 10 路同时扫同一 E01。
5. **先 benchmark 再 finalize**：有答案 key 时，`match=wrong` 且 `status=已验证` 的题自动进入复核，不直接提交。

## 3. 推荐的重跑命令

```bash
python -I -X utf8 ctl/forensics_ctl.py orchestrate \
  --task tasks/<task> \
  --workers 6 \
  --timeout 3600 \
  --max-solve-attempts 4 \
  --max-verify-attempts 2 \
  --no-consult \
  --poll 3 \
  --no-progress-split 2400 \
  --no-progress-hard 3600
```

如果板块标了 `atomic`，看门狗不会拆；如果依赖未完成，orchestrate 不会提前派发。

### 1.4e 模型设置（对照 DSH NEXT）

参考本机 `<PROGRAMS_DIR> NEXT\resources\app.asar` 里的
`@deepseek-ai/dsh-client-ui-settings-models` 与
`@agents-anywhere/dsh-bridge-next/.../runtime_protocol/model_connection.py`：

- DSH 的 provider 编辑字段：Provider、Base URL、API 协议、API Key、模型列表、
  上下文窗口、最大输出、输入类型（text/image）、thinking 级别、获取可用模型。
- 协议取值：`openai-completions`、`openai-responses`、`anthropic-messages`、
  `google-generative-ai`。
- 获取模型 = 请求 `{baseUrl}/models`，不发推理请求，不消耗 token。
- 检测连接 = `pi auth check`；DSH 的 `probe` 会发一次最小请求，这里默认不烧 token。

本项目的对应实现：

- Pi 实际读取 `~/.pi/agent/models.json`；`models-store.json` 只是目录缓存。
  之前 GUI 只写 store，导致自定义 provider 在 Pi 里不可见、`auth check` 报
  `provider_not_found`。
- 现在 `add_model_provider` 同时写 `models.json`（生效）和 `models-store.json`（缓存）。
- `GET /api/models` 合并两处配置；`POST /api/model_discover` 拉 `/models`；
  `POST /api/model_provider` 支持协议/输入类型/思考级别/上下文/输出。

## 1.5 增量重试与工作目录路径

### 1.5.1 板块重试只补缺题

worker 的工作目录是**任务目录**（`tasks/<task>`），不是项目根。此前板块超时/失败后
整块重试会把已经提交的题再解一遍，既烧 token 又拉长墙钟。

现在：

- `worker-solve-block --only-missing` 只保留 `status=未作答` 的题；
- 若没有未作答题目，直接输出 `skipped`，不启动模型；
- `dispatch --only-missing` 透传该开关；
- `orchestrate` 仅在 `tries > 0`（失败/超时后的重试）时自动加该开关；
- GUI 手动“重跑板块”不传该开关，仍会重做整块。

效果：超时/看门狗拆分后的重试成本与“真正缺的题数”成正比，而不是与板块大小成正比。

### 1.5.2 prompt 中的工具路径必须是绝对路径

此前 prompt 写 `tools/capability_probe.py`、`tools/tool_registry.json`、
`config/tool_paths.json`、`tools/cache_extract.py`、`tools/tool_run.py`，
worker 在任务目录下执行时会找不到。

现在 solve/block/verify prompt 都显式给出：

```
项目根（工具/配置/技能都在这里，命令必须用绝对路径）：<ROOT>
```

并把上述引用改成绝对路径（Python 用 `sys.executable`）。`open_ended` 技能也注明
“worker 工作目录是任务目录，不要写 `tools/...` 相对路径”。

### 1.5.3 验证阶段时限

验证 worker 之前只限制“单题 12 条命令”，没有限制单条命令时长，出现过用
3000 秒自研隐藏卷扫描去复核“证据不足”题的情况，直接吃掉整个验证窗口。

现在 verify / verify-block prompt 统一要求：

- 单条命令必须加 `timeout`，单条 ≤300 秒；
- 禁止无界扫描、无界爆破、自研 KDF/容器头解密；
- 验证是复核，不是重新解题；这些重活属于 solve 阶段。

### 1.5.4 资源滥用检测

看门狗之前只看“有没有新结果/进程是否活跃”，但一个 worker 可以起几十个进程
做并行爆破，CPU 一直很忙，既不会被判卡死，又会吃满整机。

现在 orchestrate 增加资源门：

- 采样 worker 进程树的子进程数（`process_activity.children`）；
- 超过 `--max-worker-descendants`（默认 24）进入观察期；
- 持续 `--resource-abuse-grace`（默认 600 秒）仍超限 → kill 整棵进程树，
  作业标记 `resource-abuse`，按失败路径重试/拆题。

实测触发案例：验证 worker 为复核隐藏卷，启动 33 个 Python 子进程跑自研
`v_hid_sweep.py`，单条命令 timeout=3000s；已终止，未产生有效证据。

### 1.5.5 cross 维度的单检材修正

此前 cross 要求“≥2 个不同 source 前缀”，对单一 pcap/单一数据库的题结构性不可达，
导致整个网络板块验证只能停在 2/3、永远进不了“已验证”。

现在 cross 定义为“≥2 个独立证据单元”：

- 不同文件/数据库/日志当然算；
- 同一 pcap 的请求与响应、两条独立流、两个互证字段也算；
- 同一字段的重复读取不算。

这样单检材题可以凭“请求+响应”或“两个互证字段”通过 cross，而多来源核对的
要求没有被取消。`hetero` 仍要求不同工具/路径复算，`format` 仍要求答案形态自洽。

### 1.5.6 验证语义门的三个新增规则

验证轮暴露了三类“证据自洽但答案错”的情况，现已写进 verify / verify-block prompt：

1. **工具名 vs 文件名**：题目问“工具名称”时，即使格式示例写成 `outguess.zip`，
   答案也必须是工具名（如 `steghide`），不是下载的 zip 文件名。
2. **未定义口径**：答案依赖题面未明示的筛选口径（“重点客户”的年龄/名单定义、
   “活跃用户”的统计窗口），即使只有一个数据源，也必须 `insufficient` 或 `ambiguous`。
3. **选择口径**：题目是“哪份备份/哪个数据库/哪个时间/哪个品牌/哪次登录”时，
   `cross` 不能只靠同一 artifact 内互证；必须有第二个独立 artifact 或题面明确指定来源。

另外，`adjudicate` 人工降级时现在会同步压 conf：
`证据不足` → ≤0.60，`存在冲突` → ≤0.79，避免“状态降了、置信还是 0.9”的假高置信。

### 1.5.7 VeraCrypt “解析命令行时出错”的真正根因

不是 VeraCrypt 语法错，也不是 `/m ro` / `/l V` 写错，而是 **Git Bash/msys 启动
Windows GUI 程序时的参数编码问题**：

- 同样的参数用 Python `subprocess.Popen([...])`（argv 列表）直接启动，全角密码
  `JHTJ！@#￥A313` 可以正常挂载；
- 通过 bash 直接执行 `VeraCrypt.exe /v ... /p "JHTJ！@#￥A313" ...`，VeraCrypt
  弹出“解析命令行时出错”，进程阻塞。

因此新增 `tools/vc_mount.py`：

- 接收 `--volume/--letter/--password`（或 `--password-file`）；
- 用 argv 列表直接启动 VeraCrypt.exe，不经过 shell；
- 轮询盘符出现判断成功，超时/错误返回 JSON，不打印密码；
- `--dismount V` 负责卸载。

工具注册表 `veracrypt_mount` / `veracrypt_mount_keyfile` / `veracrypt_dismount`
已全部改为调用该 wrapper；solve/verify prompt 明确要求“不要从 bash 直调
VeraCrypt.exe”。实测通过 bash 调 wrapper 可以成功挂载全角密码容器。

### 1.5.8 v5 暴露的三类格式/语义回归

v5 全量里出现三个非知识性错误，已做成通用规则：

1. **内核版本后缀**：答案 `3.10.0-1160.119.1.el7.x86_64`，题面示例 `4.25.0`。
   现在版本号规则会把开头数字点分前缀截到示例段数，并丢弃 `-1160...` 后缀。
2. **是否题带解释**：答案 `否，样本仅执行...`，题面问“是否具备...”。
   现在 `是否` 题只保留首字 `是/否`。
3. **中文题问地点却答英文翻译**：如 `Taipei 101 building 502 room`。
   现在中文题面问地点/地址/房间时，纯英文答案会标 ambiguous；prompt 也要求
   保留检材原文语言，不要翻译。

另外修正 `commit_verify` 的状态语义：`verdict=fail` 但如果验证器给出了不同的
新答案，新答案只标 `未验证`（待第二轮独立复核）；不把“候选错”直接等同于
“新答案已验证”，也不再把修正答案一律埋成“验证失败”。

### 1.5.9 评分报告隔离（防止 worker 读答案）

v5 定向回归时发现：`benchmark` 报告写在 `tasks/<task>/case/reports/benchmark*.md`，
里面含官方答案列；B3B worker 直接 `sed` 了这份报告，等于读答案。

现在：

- `benchmark` 完整报告默认写到 **项目根之外**：
  `<WORKSPACE_ROOT>\_pf_benchmarks\<task>\`（可用 `PF_BENCHMARK_DIR` 覆盖）；
- 任务目录不再生成 benchmark 报告；
- solve/verify prompt 明确禁止读取 `_pf_benchmarks`、`_评分答案`、`benchmark*`；
- 历史 benchmark 报告已从所有 `tasks/*/case/reports` 迁出。

定向回归流程也改成：**先跑题，后评分**，避免评分报告先落在任务目录里。

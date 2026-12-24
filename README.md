# π-forensics (`pi-forensics`)

**Program-Controlled, Evidence-Grounded Digital Forensics Agent Runtime**  
程序主控、证据可复算、多专家按需加载的数字取证智能体框架

π-forensics 将 LLM 严格定位在**推理与编排层**，由 Python 主控与 SQLite WAL 事务日志独占检材权限、工具执行、回执哈希、独立盲验、确定性裁决与冻结导出。任何结论都必须落盘为可独立重放验证的结构化证据，模型无权直接修改最终答案或自判 `verified`。

---

## 核心架构特性

- **L0–L6 严格分层主控（Program Owns Truth）**
  - SQLite WAL 事件日志 + 不可变工具回执（`raw.json` / `result.json` / `source_sha256`）为唯一真值；会话内存仅作可丢弃的推理加速层，崩溃、中断或上下文折叠均可从结构化状态无损恢复。
  - **严格读写分离与隔离**：`solve` 与 `verify` 拥有物理独立的 Pi RPC 会话池与工作区；验证阶段绝不接收求解对话历史与未验证草稿。
- **持久 Pi RPC 会话池与多维资源闸**
  - 通过常驻 `pi --mode rpc --no-session` 进程实现前缀 KV-Cache 复用，支持 `rpc`（持久增量步进）与 `rpc-tools`（本机 `127.0.0.1` 受控 HTTP 回调网关）双模式。
  - 题窗（`question_window`）、会话槽（`session_slots`）、验证保留槽（`verify_slots`）、模型请求槽（`model_slots`）、工具/磁盘锁（`tool_slots` / `disk_slots`）独立计数、全有或全无申请。
  - **自然整块入场 + 共享 `scratch/` + 三事件动态拆分（`--block-max-questions 0`）**：启动时保持自然根板块完整入场（零开局盲切），同一根板块内全部 `solve` 子块共享唯一 `scratch/` 目录并通过 `control.shared_scratch_files` 自动广播落盘产物；运行期仅在三类真实事件按需动态拆分（**Event A** 切题高上下文/污点清零轮换、**Event B** `detach_straggler` 无损原位摘出慢题、**Event C** 首题开荒就绪后空闲并发 Work-Stealing）。
- **128K 上下文治理与静态索引文件落地策略**
  - **文件指针化**：重型能力矩阵、适配器参数与本地工具路径统一落盘到 `PF_META_DIR/tools_index.json`，9 份原子专家手册落盘到 `PF_META_DIR/experts/`，将首轮 Prompt 体积控制在 `11k–12k` 字符。
  - **自适应折叠阈值**：在线大窗口模型（1M）默认 `--compact-tokens 128000` + `--compact-turns 0`（纯按 Token 阈值触发，最大化 KV-Cache 命中与跨步记忆连贯性）；离线小窗口模型自动按 `contextWindow × 65%` 动态计算软阈；单题总消耗由 `--max-question-tokens`（默认 `2,500,000`）硬封顶。
  - **会话内容错纠偏**：自动区分低级参数笔误（`param_bad`）与外部 CLI 误作工具名（`unknown_tool_bad`），在热会话内提示修正而不误触发冷启动 `handoff`。
- **正交原子专家链 + 载体优先路由 + `load_expert` 动态按需加载**
  - 内置 8 条正交原子取证专家链（`mem_forensics`、`net_traffic`、`file_stego`、`mobile_app_db`、`server_db`、`reverse`、`timeline_log`、`win_artifact`）与兜底 `open_ended`。
  - **载体优先（Carrier-First）与按需叠加**：整盘磁盘镜像按载体专家入场定位目标文件并落盘 `scratch/`，遇到镜像内嵌流量包、隐写文件、数据库或可执行体等套娃子载体时，可在**同一热会话内**调用 `{"action":"load_expert","name":"<expert_id>"}` 一次性增量加载专项手册（0 冷启动、不毁 KV-Cache）。
- **双模式自适应调度、比赛分层验证与并行冻结**
  - `--schedule-policy auto`：离线/低并发自动采用 `solve_first`（先全解拿保底候选，再集中验证）；在线高并发自动采用 `pipelined` 交错流水线 + 空闲回炉池（含压缩交接卡 `reopen_brief` 与防降级保护）。
  - `--verify-mode tiered`：Tier-A 零模型重放直通 L2 `verified_light` / Tier-B 轻复核 `light_review` / Tier-C 完整定向复算。
  - 并行 `freeze()`（同跑审计签名复用 + `ContentIO.sources_intact()` 原件完整性校验）与 `runtime-harvest` 热切换立即收尾模式。
- **全功能 Web 控制台 GUI**
  - 内置零外部前端依赖的本地控制台（`gui/server.py` + `gui/index.html`），覆盖任务创建、模型连通性验证、全部 CLI 调度参数、专家链视图、逐题证据回执/回炉审计、`⚡ 立即收尾` 热切换与结构化导出。

---

## 目录结构

```text
pi-forensics/
├── ctl/                         # 核心运行时、调度、会话池、证据裁决与 CLI 入口
│   ├── forensics_ctl.py         # 主 CLI 入口
│   ├── pf_runtime.py            # L0 主控循环、调度、分层验证、回炉、并行冻结
│   ├── pf_session_manager.py    # 持久 Pi RPC 会话池、主动上下文折叠与预算治理
│   ├── pf_experts.py            # 9 个专家知识包、载体优先路由与 playbook 导出
│   ├── pf_rpc.py                # Pi --mode rpc 进程驱动与动作归一化
│   ├── pf_tool_gateway.py       # 127.0.0.1 受控工具回调网关（rpc-tools）
│   ├── pf_reason.py             # 题目 DAG、Prompt 构造与确定性裁决
│   ├── pf_content_io.py         # 只读授权检材桥接、原件完整性校验与执行沙箱
│   ├── lc_bridge.py             # 磁盘镜像只读挂载、流式缓存与分析器桥接
│   └── ...
├── gui/                         # 本地 Web 控制台（server.py + index.html）
├── .agents/skills/              # 8 条原子专家链 SKILL.md + 专项取证技能文档
├── tools/                       # 通用取证辅助脚本（恶意样本/APK 分诊、受损 PNG 修复、磁盘/MFT/数据库/缓存/MCP）
├── config/                      # 配置模板（*.example.json，不含真实凭据与本机路径）
├── packaging/                   # PyInstaller 打包入口与 spec
├── scripts/                     # 19 套离线回归测试套件（accept_runtime.py）
└── docs/                        # 完整架构与并发设计文档
```

---

## 快速开始

### 1. 环境准备
- Python **3.11+**（仅依赖 Python 标准库即可运行核心内核与全部离线回归测试）
- 支持 **Linux（Kali / WSL2 / Ubuntu）**、**macOS（Apple Silicon / Intel）** 与 **Windows**
- 已安装 [Pi Coding Agent CLI](https://github.com/mariozechner/pi-coding-agent) 并完成模型 Provider 配置（如 `deepseek` 或本地 OpenAI-compatible 端点）
- （可选）按需安装本机取证 CLI 工具（`tshark`、`exiftool`、`regipy`、`hayabusa`、`chainsaw`、`7z`/`7zz`、`fls`、`icat`、`vol`、`readpst`、`veracrypt`、`lovelycarve-cli` 等）

> **第三方工具声明（LovelyCarve 等）**  
> 本仓库**不包含** LovelyCarve 或任何其他第三方取证工具的源码、二进制或插件包；仓库中仅保留轻量的外部调用适配层（`ctl/lc_bridge.py`、`ctl/pf_lovely.py`、`tools/lcbackend.py`）。  
> 如需使用磁盘镜像只读解析与插件分析能力，请自行安装外部依赖并配置路径：
> - **Python 库方式（Linux / macOS 15+ / Windows 通用）**：`pip install lovelycarve`（无需单独安装 CLI 即可提供 E01/VMDK/VHDX/raw/归档只读浏览与读取）
> - **独立 CLI 方式（含 v1.7 插件分析器）**：自行从 LovelyCarve 官方发布渠道获取对应平台版本（Linux AppImage 可用 `--appimage-extract` 解压出 `squashfs-root/usr/bin/lovelycarve-cli`；macOS 将 `.dmg` 拖入 `/Applications/LovelyCarve.app` 后会自动探测 `/Applications/LovelyCarve.app/Contents/MacOS/lovelycarve-cli`），或通过 `PF_LOVELYCARVE_CLI` 环境变量 / `config/tool_paths.json` 指定路径。

复制配置模板并按本机环境修改：

```bash
cp config/models.example.json config/models.json
cp config/tool_paths.example.json config/tool_paths.json
cp config/machines.example.json config/machines.json
```

### 2. 运行离线全量回归（无需 API Key 或真实检材）

```bash
python3 -I -B -X utf8 scripts/accept_runtime.py
```

预期输出 19 套测试套件 **274 / 274 项全部通过**（支持 Windows / Linux / macOS 跨平台运行）。

### 3. 启动 Web 控制台 GUI

```bash
# Linux / macOS
./start_gui.sh demo-case 8878
# 或直接运行
python3 -I -B -X utf8 gui/server.py --port 8878
```

Windows 下也可直接双击或运行 `start_gui.bat`。浏览器访问 `http://127.0.0.1:8878/`，可在界面中创建任务、检验模型连通性、自动探测本机取证 CLI、调整并发与验证策略并实时追踪每道题的证据回执。

### 4. CLI 运行示例

```bash
python -I -B -X utf8 ctl/forensics_ctl.py runtime   --task /path/to/tasks/demo-case   --mode all   --workers 10   --session-mode rpc   --schedule-policy auto   --verify-mode tiered   --block-sessions   --reopen-limit 1   --compact-tokens 128000   --compact-turns 0   --max-question-tokens 2500000   --provider deepseek --model deepseek-flash
```

---

## 核心设计文档

- [系统整体框架设计](docs/PROJECT-FRAMEWORK-DESIGN.md)
- [并发调度、持久会话与专家架构设计](docs/AGENT-CONCURRENCY-AND-EXPERT-DESIGN.md)
- [实现状态与验收基线](docs/PROJECT-IMPLEMENTATION-STATUS.md)
- [系统架构参考](docs/PROJECT-ARCHITECTURE.md)
- [多机分布式 Worker 架构](docs/MULTI-MACHINE-ARCHITECTURE.md)
- [鲁棒性与容错设计](docs/AGENT-ROBUSTNESS.md)
- [平台集成与打包说明](docs/PACKAGING.md)

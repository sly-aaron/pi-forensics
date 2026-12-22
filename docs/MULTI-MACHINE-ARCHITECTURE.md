# 多机架构：主控服务器 + 浏览器客户端

> 结论：范叔 F2 的思路就是“一台主控机集中持有检材和任务，其他机器通过 Web 面板访问主控机”。本项目的 GUI 现在按这个模型工作；原来的 SSH 远程 worker 不是主模型，只是可选算力节点。

## 1. 两种“多机”不要混为一谈

| 模式 | 谁持有检材/任务 | 谁执行解题 | 客户端做什么 | 现状 |
|---|---|---|---|---|
| **A. 主控服务器 + 浏览器客户端（主模型）** | 主控机 | 主控机上的 Pi worker | 浏览器打开主控机 GUI，查看会话/答案/日志，触发动作、对话调试 | 已实现：`gui/server.py --lan`，客户端零安装 |
| **B. 主控 + 远程 worker（可选算力）** | 主控机（共享目录） | 远程 Windows/Linux worker | 不直接面向人；由主控 `dispatch --remote` 派单 | 已跑通：WinRM/SSH + VMware 共享目录；作为 A 的加速节点 |

用户要的是 **A**；之前实现的是 **B**。A 已经补上，B 保留但不再作为“多机”的主叙事。

## 2. 主控服务器模型

```
┌──────────────────────────── 主控机（Windows） ────────────────────────────┐
│  GUI 服务 0.0.0.0:8765                                                   │
│    ├─ 任务/检材：tasks/<task>/、material_root（全部留在本机）              │
│    ├─ 执行：Pi worker / Leader / verifier / multi-solution                │
│    ├─ 状态：case/*.jsonl、state.md、answers/、logs/、sessions/            │
│    └─ 浏览器客户端：只读面板 + 动作按钮 + 会话对话                         │
└──────────────────────────────────────────────────────────────────────────┘
        ▲                    ▲                       ▲
        │ LAN HTTP           │ LAN HTTP              │ LAN HTTP
   ┌────┴────┐          ┌────┴────┐             ┌────┴────┐
   │ 客户端 A │          │ 客户端 B │             │ 客户端 C │
   │ 浏览器   │          │ 浏览器   │             │ 浏览器   │
   └─────────┘          └─────────┘             └─────────┘
```

- 客户端不需要装 Python、Pi、取证工具，也不需要挂载检材。
- 客户端可以查看全部任务和历史会话；动作按钮实际在主控机启动 worker。
- 所有证据、答案、日志、会话都只在主控机落盘，客户端不产生副本。

## 3. 启动方式

主控机（本机可看，也可被局域网访问）：

```bat
cd /d <PROJECT_ROOT>
python -I -X utf8 gui\server.py --task fulltest-20261126-1 --port 8765 --lan --token <你的token>
```

`--lan` 且未指定 `--token` 时，启动器会自动生成一次性 token 并打印；首次打开页面需输入 token，之后用 HttpOnly Cookie 保持登录。也可以直接访问 `http://<ip>:<port>/?token=<token>` 自动登录。

启动后终端会打印：

```
[gui] 本机 http://127.0.0.1:8765/
[gui] 局域网 http://192.168.x.x:8765/
[gui] 警告：LAN 模式无内置鉴权，仅在可信网络使用
```

只允许本机：

```bat
python -I -X utf8 gui\server.py --task <task> --port 8765
```

客户端：浏览器直接打开主控机打印的局域网地址。GUI 的“诊断 → 服务器”会显示当前绑定、全部可用地址和 LAN 警告。

已实测：Windows VM（`192.0.2.10`，用户 `worker_user`）可通过
`http://192.0.2.10:8765/` 打开主控 GUI 并读取 `/api/server_info`；VMware 虚拟网卡地址
`192.0.2.10` 是主控机在 VM 网段的入口。

### Windows 防火墙

如果客户端打不开，在主控机放行端口（管理员 PowerShell）：

```powershell
New-NetFirewallRule -DisplayName "pi-forensics GUI 8765" -Direction Inbound -Protocol TCP -LocalPort 8765 -Action Allow
```

## 4. 安全边界

- **已加 token 鉴权**：`--lan` 默认生成 token，首次访问需输入；Cookie 为 HttpOnly，前端脚本拿不到。
- 只有 `/api/login` 和登录页不需要 token；其余页面和 API 都需要登录，未登录返回 401。
- 公网/不可信网络仍不建议直接端口映射；需要跨网时用 VPN/SSH 隧道/反向代理再加一层认证。
- 平台 token、Pi auth 不进入前端；平台写操作仍需二次确认。
- 多客户端共用同一个 token；如果需要“谁点了动作”的审计，下一步可按客户端 IP + 动作写 `case/trace`。

## 5. 客户端能做什么

零 token（只读）：

- 工作台：阶段、进度、已验证、板块、最近作业、快捷入口。
- 题目页：板块/题目/思路/答案/命令/发现/产物/报告/日志；单题动作按钮会标注消耗 token。
- 提交页：全部答案总表、writeup、finalize 与导出。
- 全局会话浏览器：跨任务、历史会话、Markdown 对话、工具时间线、Prompt 分层、token 估算、实时增量跟随（1.2s）。
- 案件页：新建任务、导入检材、编辑/归档/导出。
- Leader 页：决策日志、作业队列、技能候选、Agent 对话。
- 治理/诊断/设置/工具：预算门禁、多解、审计、评分、稳定性、路径检测、MCP、共享目录。

消耗 token（每个按钮都有明确警告 + 二次确认）：

- 单题重跑（可选专家链/模型）。
- 重新验证。
- 生成第二解法。
- Leader 启停、板块派发、对话。
- finalize（本身不耗 token，但会生成提交区）。

## 6. 远程 worker 的定位（可选）

当主控机算力不够时，可把某些板块/题派到远程机：

```bat
python -I -X utf8 ctl\forensics_ctl.py dispatch --task <task> --kind solve --block B2 --remote node1
```

前提：

- `config/machines.json` 配好 SSH/WinRM、Python、项目根、共享目录。
- 远程机与主控机看到同一份任务目录（VMware 共享目录或网络盘）。
- 远程机有 Pi auth；工具路径按远程机配置。

它不改变“主控机是唯一事实源”的原则：任务、答案、日志仍回写主控机的共享任务目录。

## 7. 与范叔 F2 的对照

| 范叔 F2 要素 | 本项目对应 | 状态 |
|---|---|---|
| 一台主控机集中管理检材 | `tasks/<task>/material_root` + 主控 GUI | ✅ |
| Web 面板/客户端访问 | `gui/server.py --lan` + 浏览器 | ✅ |
| 客户端可看会话/调试 | 全局会话浏览器 + 对话 + 工具时间线 | ✅ |
| 主控统一执行/调度 | `dispatch` / Leader / verifier | ✅ |
| 多机算力扩展 | `dispatch --remote` + 共享目录 | ✅ 可选 |
| 鉴权/多用户权限 | 目前只有 LAN 信任边界 | ⚠️ 未做 |
| 客户端本地零依赖 | 纯浏览器 | ✅ |

## 8. 后续建议

1. 加一个可选的 `--token`：首次访问带 `?token=...`，之后用 Cookie；至少避免“同网段任何人可点动作”。
2. 客户端动作审计：记录“哪个 IP 触发了哪个动作”，写入 `case/trace`。
3. 只读客户端模式：`--readonly`，隐藏所有消耗 token 的按钮，适合投屏/评审。
4. 多客户端并发时，动作按钮加互斥锁，避免同一题重复派单（后端已有 running 检查，前端可再提示）。

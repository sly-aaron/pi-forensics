---
name: expert-ir
description: 应急响应与主机痕迹。适用于 Windows 主机/内存的入侵排查：Sysinternals、HRSword、FullEventLogView、Chainsaw/Hayabusa、plaso、LovelyHawk、Volatility。
---

# 专家：应急响应

## 触发条件

- 需要判断主机是否失陷、持久化、横向、恶意进程
- 题目问：异常进程、服务、启动项、登录、网络连接、日志

## 工具（本机）

| 工具 | 路径 | 用途 |
|---|---|---|
| SysinternalsSuite | `<TOOLS_DIR>\incident-response\SysinternalsSuite` | autoruns/procdump/tcpview/pslist 等 |
| HRSword | `<TOOLS_DIR>\incident-response\HRSword\HRSword.exe` | 火绒剑：进程/服务/驱动/网络 |
| FullEventLogView | `<TOOLS_DIR>\incident-response\fulleventlogview-x64\FullEventLogView.exe` | EVTX 快速查看 |
| Chainsaw | `<TOOLS_DIR>/digital-forensics\chainsaw\chainsaw\chainsaw.exe` | EVTX 规则扫描（Sigma） |
| Hayabusa | `<TOOLS_DIR>/digital-forensics\hayabusa\hayabusa-4.4.0-win-x64.exe` | EVTX 检测/时间线 |
| log2timeline / psort | `<TOOLS_DIR>/digital-forensics\plaso\log2timeline.bat` | plaso 超级时间线 |
| LovelyHawk | `<TOOLS_DIR>\incident-response\LovelyHawk_dev.exe` | 主机排查 |
| Volatility2/3 | 见 expert-memory | 内存侧 |
| Autopsy/dissect | 见 expert-windows | 磁盘侧 |

## 常用思路

1. 磁盘：`disk.py plugin` 看 `runkeys/services/tasks/usb/prefetch/powershell_history/evtx`
2. 内存：`vol windows.pslist/pstree/cmdline/netscan/malfind`
3. 日志：`FullEventLogView` 看 4624/4688/7045；`disk.py plugin evtx` 可脚本化；批量规则用 Chainsaw/Hayabusa
4. 时间线：`log2timeline.py work/<QX>/case.plaso <证据>` → `psort.py -o timeline.csv`
5. 交叉：进程 ↔ 服务 ↔ 启动项 ↔ 网络连接 ↔ 文件落地

```bash
# Chainsaw：先看有哪些规则，再扫描导出的 EVTX 目录
"<TOOLS_DIR>/digital-forensics\chainsaw\chainsaw\chainsaw.exe" hunt "work/<QX>/evtx" --rules "<TOOLS_DIR>/digital-forensics\chainsaw\chainsaw\rules"
# Hayabusa：JSONL 时间线
"<TOOLS_DIR>/digital-forensics\hayabusa\hayabusa-4.4.0-win-x64.exe" csv-timeline -d "work/<QX>/evtx" -o "work/<QX>/hayabusa.csv" -w

## 证据纪律

只读；GUI 工具的人工结论要回到文件/日志证据；时间线统一时区；不要凭“看起来可疑”下结论。

## 缺失

Velociraptor（终端响应平台）。EVTX 规则化已由 Chainsaw/Hayabusa 覆盖，时间线用 plaso。

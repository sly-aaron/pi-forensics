---
name: expert-windows
description: Windows 磁盘取证。适用于 Windows 镜像（NTFS）：系统版本、用户、注册表、事件日志、Prefetch、服务、计划任务、USB、Shellbags、UserAssist、最近文档、PowerShell 历史。
---

# 专家：Windows 磁盘

## 触发条件

- 镜像 `info` 显示 `os: windows`
- 题目问：系统版本、用户名、开机/登录、程序执行、USB、网络、浏览器、注册表键值

## 工具

- `disk.py`（ls/cat/find/grep/plugin）
- dissect.target Windows 插件（本机已装）：
  `users`、`registry`、`regf`、`evtx`、`prefetch`、`runkeys`、`services`、`tasks`、`usb`、`shellbags`、`userassist`、`recentdocs`、`powershell_history`、`network_history`、`cookies`、`winlogon`、`mplog`、`wflogs`
- Python：`dissect.target`
- **regipy 6.5.0**：`<TOOLS_DIR>/digital-forensics\regipy\regipy.bat`（hive 事务日志恢复/dump/find）

## 常用操作

```bash
PY="D:\Programs\Python\Python313\python.exe"
DISK="<PROJECT_ROOT>\tools\disk.py"
IMG=<image>

"$PY" -I "$DISK" info "$IMG"                 # os=windows, hostname
"$PY" -I "$DISK" plugin "$IMG" users         # 本地用户
"$PY" -I "$DISK" plugin "$IMG" registry      # 注册表总览
"$PY" -I "$DISK" plugin "$IMG" runkeys       # 自启动
"$PY" -I "$DISK" plugin "$IMG" services
"$PY" -I "$DISK" plugin "$IMG" tasks
"$PY" -I "$DISK" plugin "$IMG" prefetch      # 程序执行
"$PY" -I "$DISK" plugin "$IMG" evtx          # 事件日志
"$PY" -I "$DISK" plugin "$IMG" usb
"$PY" -I "$DISK" plugin "$IMG" shellbags
"$PY" -I "$DISK" plugin "$IMG" userassist
"$PY" -I "$DISK" plugin "$IMG" recentdocs
"$PY" -I "$DISK" plugin "$IMG" powershell_history
"$PY" -I "$DISK" plugin "$IMG" network_history
"$PY" -I "$DISK" plugin "$IMG" cookies

# 直接读文件/注册表 hive 文件
"$PY" -I "$DISK" ls "$IMG" "/Users" --limit 50
"$PY" -I "$DISK" cat "$IMG" "/Windows/System32/drivers/etc/hosts"
```

MCP 等价：`mcp__pf-tools__disk_plugin`。

## 注册表 hive 事务日志恢复

```bat
rem 用 .LOG1/.LOG2 恢复脏 hive，输出到新文件（不改原 hive）
<TOOLS_DIR>/digital-forensics\regipy\regipy.bat recover <hive> <hive.LOG1> <hive.LOG2> --out <hive.restored>
rem 查看键值/子键
<TOOLS_DIR>/digital-forensics\regipy\regipy.bat dump <hive> "\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
rem 全 hive 搜索关键字
<TOOLS_DIR>/digital-forensics\regipy\regipy.bat find <hive> "regedit"
```

适用：`RunMRU`、`UserAssist`、`RecentDocs` 等被清空/脏 hive；先恢复再解析。

## 其他路径（按需）

- **快速读文件**：`disk.py` 默认自动后端（E01→LovelyCarve ~0.3s；raw→pytsk3 ~0.13s）；`plugin` 仍走 dissect。
- **FullEventLogView 1.81**：`<TOOLS_DIR>\incident-response\fulleventlogview-x64\FullEventLogView.exe`（EVTX GUI）
- **WRR 3.1.3**：`<TOOLS_DIR>/digital-forensics\WRR\WRR.exe`（注册表恢复）
- **MFTBrowser 1.0.80**：`<TOOLS_DIR>/digital-forensics\MFTBrowser\MFTBrowser.exe`
- **Autopsy**：`<TOOLS_DIR>/digital-forensics\autopsy\bin\autopsy64.exe`（GUI 深挖）
- **HRSword 6**：`<TOOLS_DIR>\incident-response\HRSword\HRSword.exe`（IR）
- **Chainsaw 2.18**：`<TOOLS_DIR>/digital-forensics\chainsaw\chainsaw\chainsaw.exe`（EVTX 规则扫描；`rules/` 已解压）
- **Hayabusa 4.4**：`<TOOLS_DIR>/digital-forensics\hayabusa\hayabusa-4.4.0-win-x64.exe`（EVTX 检测/时间线）
- **火眼 GES（服务可达）**：`ges.exe case ls` → `ges.exe ls /case/` → `ges.exe read`；2026-11-23 实测有 1 个案件，未导入的检材仍需先建案/解析。
- **X-Ways / WinHex**：GUI/挂载，人工使用。

## 判断要点

- 系统版本：`windows.info`（内存）或注册表 `CurrentVersion`
- 用户目录：`/Users/<name>`；NTFS 路径用 `/` 分隔
- 时间线：EVTX 事件 ID（4624 登录、4688 进程创建、7045 服务安装）
- 执行痕迹：Prefetch、UserAssist、AmCache（插件名 `amcache` 若可用）
- 结论要带来源（插件名 + 记录字段），不要把插件输出整表贴进答案

## 缺失

python-registry/python-evtx（可 pip 安装）；Chainsaw/Hayabusa 已安装，EVTX 规则扫描不再缺。

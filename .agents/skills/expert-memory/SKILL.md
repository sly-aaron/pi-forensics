---
name: expert-memory
description: 内存取证。适用于 Windows 内存镜像（.raw/.mem/.vmem）：系统版本、进程、命令行、网络连接、文件扫描、注册表 hive、用户活动。基于 Volatility3。
---

# 专家：内存

## 触发条件

- 检材是 `.raw`、`.mem`、`.vmem`、`.dmp` 等内存镜像
- 题目问：主机名/系统版本、进程、恶意程序、网络连接、登录用户

## 工具

- `D:\Programs\Python\Python313\Scripts\vol.EXE`（**必须绝对路径**，cmd 的 `vol` 是显示卷标的内置命令）
- 符号表已缓存（`%APPDATA%\volatility3`），首次分析会自动转 ISF
- 静默：`-q` 关闭进度输出

## 常用命令

```bash
VOL="D:\Programs\Python\Python313\Scripts\vol.EXE"
IMG=<memory.raw>
OUT=work/<QX>

"$VOL" -q -f "$IMG" windows.info        > "$OUT/info.txt" 2>&1
"$VOL" -q -f "$IMG" windows.pslist      > "$OUT/pslist.txt" 2>&1
"$VOL" -q -f "$IMG" windows.pstree      > "$OUT/pstree.txt" 2>&1
"$VOL" -q -f "$IMG" windows.cmdline     > "$OUT/cmdline.txt" 2>&1
"$VOL" -q -f "$IMG" windows.netscan     > "$OUT/netscan.txt" 2>&1
"$VOL" -q -f "$IMG" windows.filescan    > "$OUT/filescan.txt" 2>&1
"$VOL" -q -f "$IMG" windows.registry.hivelist > "$OUT/hives.txt" 2>&1
"$VOL" -q -f "$IMG" windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion" > "$OUT/reg.txt" 2>&1
```

MCP 等价：`mcp__pf-tools__memory_plugin(image, plugin)`。

## 判断要点

- 系统版本：`windows.info` 的 `Major/Minor`（如 15.26100 = Windows 11 24H2）
- 主机名：`windows.info` / `windows.envars`
- 进程：PID、PPID、创建时间；可疑进程看命令行与父进程
- 网络：`netscan` 的 ForeignAddr/ForeignPort/Owner
- 大镜像扫描慢：先 info/pslist，再按需 filescan/netscan；输出必须落盘后 grep

## 证据纪律

- 每次插件输出写 `work/<QX>/`，答案引用文件路径 + 关键行
- 不要把整表贴进上下文；用 `grep -i`/`head` 提炼
- 符号表缺失时先确认 `%APPDATA%\volatility3` 缓存；需要时下载 PDB 放入缓存（见 tools 文档）

## 其他内存工具（本机）

- **MemProcFS 5.16.5**：`<TOOLS_DIR>/digital-forensics\Lovelymem_20251109\Tools\MemProcFs\MemProcFS.exe`（挂载内存为文件系统，适合大规模浏览）
- **LovelyMem 2.4.5**：`...\LovelymemLuxe.exe`（GUI，含 MemProcFS）
- **Volatility 2.6**：`...\autopsy\autopsy\Volatility\volatility_2.6_win64_standalone.exe`（旧插件）
- **HRSword 6**：IR/rootkit/内存（GUI）

## 缺失

无（Volatility3 + MemProcFS + LovelyMem 已覆盖主流 Windows 内存分析）。

---
name: expert-toolbox
description: 取证工具总则与工具选择。任何取证任务开始前使用：确认可用工具、输出纪律（只读/落盘/截断）、命令防重放，以及按题型选择专家。
---

# 专家：工具箱（总则）

## 触发条件

- 拿到任何检材/题目，先判断类型，再选专家
- 不确定用什么工具、工具报错、输出过大时

## 铁律

1. **检材只读**：绝不创建/修改/删除检材目录下的任何文件；所有输出写 `work/<QX>/`。
2. **先列目录再操作**：`ls` 检材根目录，逐层确认路径；**严禁猜测文件名/路径**。
3. **大输出先落盘**：`命令 > work/QX/out.txt 2>&1`，再 `grep/head` 看关键行；不要把整表贴进上下文。
4. **命令防重放**：同一命令同一参数最多执行一次；空结果记为负证据，换路径/工具/过滤条件。
5. **先信息后深入**：先 `info`/`ls`/`stat`，再提取。
6. **Windows cmd 陷阱**：`vol` 是内置命令，必须用绝对路径；`find/where` 也可能被内置命令抢占。
7. **优先 CLI**：worker 用 bash 调用 `disk.py`/`vol`/`tshark`；codemode/MCP 工具仅在明确需要时使用，不要用它猜路径。

## 本机工具（2026-11-23 复测，完整分工见 tools/tool_matrix.md）

| 工具 | 路径 | 用途 |
|---|---|---|
| Python | `D:\Programs\Python\Python313\python.exe` | 所有脚本（用 `-I`） |
| disk.py | `<PROJECT_ROOT>\tools\disk.py` | **默认自动后端**：E01/VMDK→LovelyCarve；raw→pytsk3；dissect 兜底 |
| LovelyCarve CLI | `<TOOLS_DIR>/lovelycarve-cli/lovelycarve-cli.exe` | 镜像浏览/读取/哈希/搜索/雕复/挂载（1.3.0） |
| AIM CLI | `<TOOLS_DIR>/digital-forensics\Arsenal-Image-Mounter-v3.12.331\aim_cli.exe` | 只读挂载 E01/VMDK（需管理员） |
| X-Ways 20.1 | `<TOOLS_DIR>/digital-forensics\X-Ways Forensics\xwforensics64.exe` | 官方 CLI `NewCase/AddImage/RVS`、.whs；社区 MCP |
| Autopsy | `<TOOLS_DIR>/digital-forensics\autopsy\bin\autopsy64.exe` | GUI 深挖 |
| Sleuthkit CLI | `<TOOLS_DIR>/digital-forensics\sleuthkit\sleuthkit-4.15.0-win32\bin\fls.exe` | fls/icat/mmls/fsstat（raw 分区） |
| bulk_extractor | `<TOOLS_DIR>/digital-forensics\bulk_extractor\bulk_extractor64.exe` | 特征提取/雕刻 |
| 火眼 GES CLI | `<TOOLS_DIR>/digital-forensics\GoldenEyesV4\skills\ges-case-analysis\bin\ges.exe` | `evidence create` 建案+解析；`ls/read/grep` |
| Volatility3 | `D:\Programs\Python\Python313\Scripts\vol.EXE` | 内存分析（`-q`） |
| Regipy | `<TOOLS_DIR>/digital-forensics\regipy\regipy.bat` | 注册表 hive 事务日志恢复/dump/find |
| MemProcFS | `...\Lovelymem_20251109\Tools\MemProcFs\MemProcFS.exe` | 内存挂载为文件系统 |
| LovelyMem | `...\LovelymemLuxe.exe` | 内存 GUI |
| IDA 9.4 | `<TOOLS_DIR>\ctf\IDA Professional 9.4\ida.exe`（`idat.exe` 无头） | 逆向 |
| jadx / apktool | `...\digital-forensics\jadx-cli.bat` / `...\apktool\apktool.bat` | APK |
| mvt | `<TOOLS_DIR>/digital-forensics\mvt\mvt-ios.bat` / `mvt-android.bat` | 手机 IOC |
| Chainsaw / Hayabusa | `...\chainsaw\chainsaw\chainsaw.exe` / `...\hayabusa-4.4.0-win-x64.exe` | EVTX 规则/检测 |
| log2timeline | `<TOOLS_DIR>/digital-forensics\plaso\log2timeline.bat` | plaso 时间线 |
| zsteg / steghide | `<TOOLS_DIR>/digital-forensics\zsteg\zsteg.bat` / `...\steghide\steghide\steghide.exe` | 隐写 |
| ExifTool | `<TOOLS_DIR>/digital-forensics\exiftool\ExifTool.exe` | 元数据 |
| iLEAPP / ALEAPP | `...\iLEAPP-2026.4.4...\ileapp.exe` / `...\ALEAPP-2026.4.5...\aleapp.exe` | iOS/Android 解析 |
| hashcat / john | `...\hashcat-7.1.2\hashcat.exe` / `...\john-1.9.0-jumbo...\run\john.exe` | 密码破解 |
| tshark | `D:\Programs\Wireshark\tshark.exe` | 流量分析 |
| ffprobe/ffmpeg | `D:\Programs\ffmpeg\...\bin\` | 媒体信息/抽帧 |
| 7z | `D:\Programs\7-Zip\7z.exe` | 压缩包 |
| nmap | `D:\Programs\Nmap\nmap.EXE` | 网络（需授权） |
| oletools/pefile/capstone/PIL/fitz/yara | Python 库 | 文档/逆向/图片/PDF |

完整分工（含 GUI/人工工具、版本、路径）见 `tools/tool_matrix.md`；**接口分类（CLI/MCP/GUI/库）见 `tools/tool_interface_matrix.md`，AI 默认只用 CLI/MCP/库，GUI 只做人工复核。**

## 多路径选择（实测）

| 读镜像文件 | 速度（秒/命令） | 何时用 |
|---|---|---|
| **LovelyCarve CLI（默认 E01/VMDK）** | E01 0.34–0.50 / raw 0.36–0.45 | 自动化首选；支持雕复/搜索/时间线 |
| **pytsk3 fast（默认 raw）** | E01 0.63 / raw 0.13 | raw 分区镜像最快 |
| dissect | E01 3.1 / raw 2.4 | 需要 info/OS/plugins 或 fast 打不开 |
| GES `ls/read`（火眼） | 取决于已解析案件 | 案件已在火眼中打开并解析 |
| AIM / X-Ways / WinHex / LovelyCarve GUI | 挂载后原生 IO / 人工 | 需要盘符、雕刻、脚本导出 |

- 先 `disk.py bench <image>` 实测；`auto` 会按格式选：E01/VMDK→LovelyCarve，raw→fast。
- GES 的 `case ls` 需要 `%APPDATA%\GoldenEyes\master.db`；2026-11-23 实测服务可达（cases=1），`evidence create` 仍先用小样本试。

## MCP 工具（Pi 内可直接调用）

`mcp__pf-tools__toolbox_list / disk_info / disk_ls / disk_read / disk_hash / disk_plugin / memory_plugin / tshark_query / media_info / sqlite_query / hash_file / strings_search`

## 题型 → 专家

| 题型 | 专家 |
|---|---|
| E01/raw/分区/文件系统/文件提取 | `expert-disk` |
| Kali/Debian/Linux 服务器 | `expert-linux` |
| Windows 磁盘/注册表/EVTX | `expert-windows` |
| 内存镜像（.raw/.mem） | `expert-memory` |
| iOS/Android/APK/应用数据 | `expert-mobile` |
| pcap/流量 | `expert-network` |
| 截图/录屏/图片/视频 | `expert-media` |
| PDF/Office/压缩包 | `expert-docs` |
| PE/ELF/脚本/APK 逆向 | `expert-reverse` |
| 密码/加密容器/哈希 | `expert-crypto` |
| 隐写/文件雕刻 | `expert-stego` |
| 入侵排查/主机痕迹 | `expert-ir` |

## 缺失工具（不要假设存在）

Ghidra、dnSpy（IDA/ILSpy 覆盖）、Velociraptor（无终端响应平台）；AIM 实际挂载需管理员/驱动。其余常用 CLI 已安装并按 `tools/tool_matrix.md` 登记，不要再说“未安装”。

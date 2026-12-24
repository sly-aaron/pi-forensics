---
name: expert-disk
description: 磁盘与镜像分析。适用于 E01/EWF、raw 分区、NTFS/ext4/FAT：镜像概况、目录浏览、文件读取、哈希、目录搜索、文件提取。基于 dissect.target + pytsk3。
---

# 专家：磁盘/镜像

## 触发条件

- 检材是 `.e01`、`.bin`、`.raw`、`.dd`、`.img`、`.vmdk` 等
- 需要浏览分区、读文件、算哈希、提取文件

## 工具

- `<PROJECT_ROOT>\tools\disk.py`（只读；**auto 后端**：E01/VMDK→LovelyCarve，raw→fast=pytsk3；`--backend dissect` 用于 info/plugin/兜底）
- **Sleuthkit CLI 4.15**：`<TOOLS_DIR>/digital-forensics\sleuthkit\sleuthkit-4.15.0-win32\bin\fls.exe`（`fls/icat/mmls/fsstat`，raw 分区）
- **bulk_extractor 2.2**：`<TOOLS_DIR>/digital-forensics\bulk_extractor\bulk_extractor64.exe`（特征提取/雕刻）
- Python：`dissect.target`、`pytsk3`
- 7z：`D:\Programs\7-Zip\7z.exe`（压缩包/部分容器）
- 其他路径（人工）：火眼 GES `ges ls/read`（服务可达，需已解析案件）、X-Ways `xwforensics64.exe`（挂载/脚本）、LovelyCarve（雕刻/挂载）、WinHex

## 常用命令

```bash
PY="D:\Programs\Python\Python313\python.exe"
DISK="<PROJECT_ROOT>\tools\disk.py"

# 建议先跑基准，确认本机最快后端
"$PY" -I "$DISK" bench <image>

# 概况：OS/主机名/分区/文件系统（dissect）
"$PY" -I "$DISK" info <image>

# 列目录 / 读文本 / 算哈希（默认 fast）
"$PY" -I "$DISK" ls   <image> / --limit 100
"$PY" -I "$DISK" cat  <image> /etc/os-release --max-bytes 20000
"$PY" -I "$DISK" hash <image> /path/to/file

# 强制后端
"$PY" -I "$DISK" cat <image> /etc/os-release --backend dissect
"$PY" -I "$DISK" ls  <image> / --backend fast

# 搜索文件名 / 在文本里 grep
"$PY" -I "$DISK" find <image> "*secret*" --path /home --limit 100
"$PY" -I "$DISK" grep <image> /var/log/syslog "password" --limit 50

# dissect 插件（按文件系统类型自动可用）
"$PY" -I "$DISK" plugin <image> users
"$PY" -I "$DISK" plugin <image> bashhistory
"$PY" -I "$DISK" plugin <image> cronjobs

# 提取文件（只允许写 tasks/ 下）
"$PY" -I "$DISK" extract <image> /path/file --out tasks/<任务>/work/<QX>/file
```

MCP 等价：`mcp__pf-tools__disk_info / disk_ls / disk_read / disk_hash / disk_plugin`。

## 注意

- 分区镜像（如 FC-01.bin）也能直接打开，`info` 会显示文件系统类型。
- NTFS 根目录的 `$MFT/$LogFile` 等是系统文件，答案题常忽略。
- `extract` 会拒绝写入检材目录；输出路径必须在 `pi-forensics/tasks` 下。
- 时间戳可能是 Unix 秒或 Windows FILETIME，注意换算。

## 缺失

无关键 CLI 缺口。Autopsy/X-Ways 为 GUI 深挖；Sleuthkit/bulk_extractor 已安装。

---
name: expert-linux
description: Linux/服务器取证。适用于 Kali/Debian/Ubuntu/树莓派 ext4 镜像：系统版本、主机名、用户、bash 历史、cron、SSH、日志、网络配置。
---

# 专家：Linux 服务器

## 触发条件

- 镜像 `info` 显示 `os: linux`，或涉及 ext4/树莓派/Kali
- 题目问：系统版本、主机名、用户、密码、定时任务、SSH、Web 服务、数据库

## 工具

- `disk.py`（cat/ls/grep/plugin）
- dissect.target 插件：`users`、`bashhistory`、`cronjobs`、`authorized_keys`、`known_hosts`、`authlog`、`syslog`、`lastlog`、`services`、`systemd`、`ips`、`hosts`、`iptables`

## 常用操作

```bash
PY="D:\Programs\Python\Python313\python.exe"
DISK="<PROJECT_ROOT>\tools\disk.py"
IMG=<image>

# 系统与主机
"$PY" -I "$DISK" cat "$IMG" /etc/os-release
"$PY" -I "$DISK" cat "$IMG" /etc/hostname
"$PY" -I "$DISK" cat "$IMG" /etc/passwd
"$PY" -I "$DISK" cat "$IMG" /etc/shadow      # 哈希，注意不要明文外传

# 插件（推荐，自动解析多用户/多来源）
"$PY" -I "$DISK" plugin "$IMG" users
"$PY" -I "$DISK" plugin "$IMG" bashhistory
"$PY" -I "$DISK" plugin "$IMG" cronjobs
"$PY" -I "$DISK" plugin "$IMG" authorized_keys
"$PY" -I "$DISK" plugin "$IMG" known_hosts
"$PY" -I "$DISK" plugin "$IMG" authlog
"$PY" -I "$DISK" plugin "$IMG" systemd

# 目录/日志
"$PY" -I "$DISK" ls "$IMG" /home --limit 50
"$PY" -I "$DISK" ls "$IMG" /var/www --limit 100
"$PY" -I "$DISK" grep "$IMG" /var/log/auth.log "Failed password" --limit 50
```

## 其他路径（按需）

- **快速读镜像**：`disk.py` 默认 fast 后端（EWF+pytsk3），单次读取毫秒级；`--backend dissect` 仅用于 info/plugin。
- **火眼 GES（服务可达）**：
  `ges.exe status` → `ges.exe case ls` → `ges.exe ls /case/` → `ges.exe read <path> --offset 0 --limit 100`。
  2026-11-23 实测 `case ls` 返回 1 个案件；对未导入的检材仍需先建案/导入，不要假装已解析。
- **Sleuthkit CLI**：`...\sleuthkit-4.15.0-win32\bin\fls.exe`（raw 分区文件系统层交叉验证）。
- **X-Ways / LovelyCarve / WinHex**：GUI/挂载路径，人工使用。

## 判断要点

- 真实用户：`/etc/passwd` 中 UID ≥ 1000（如 `kali`）
- 密码：先看 `/etc/shadow` 哈希类型（$6$/$y$），需要时用 hashcat/john（均已安装）校验/破解
- 服务：`/etc/systemd/system/*.service`、`/var/www`、`/etc/nginx`、数据库目录
- 定时任务：`/etc/crontab`、`/var/spool/cron`、用户 crontab
- SSH：`~/.ssh/authorized_keys`、`known_hosts`、`sshd_config`

## 证据纪律

只读；大日志用 grep 限行；哈希/密码结论要给出文件路径与行号；不要外传明文秘密（写入 secrets 思路）。

## 缺失

无关键 CLI 缺口。Windows EVTX 规则/时间线交给 Chainsaw/Hayabusa/plaso（已安装）；Linux 场景用 dissect + grep 足够。

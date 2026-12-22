---
name: chain-win_artifact
description: Windows 痕迹链。适用于 NTUSER.DAT/SOFTWARE/SYSTEM/UsrClass/浏览器配置；从 hive 事务日志、用户活动、浏览器、USB、程序执行到文件系统互证。
---

# 专家链：win_artifact

## 入口判断

- `NTUSER.DAT` / `SOFTWARE` / `SYSTEM` / `UsrClass.dat` / 浏览器配置目录；
- 题面问：用户操作、程序执行、USB、浏览器、最近文件、安装时间。

## 主路径

1. **合并事务日志**：解析 hive 前先合并 `.LOG1/.LOG2`，否则读到旧值。
   → 产出：一致的 hive。
2. **用户活动**：UserAssist（GUI 程序执行）、RecentDocs、TypedPaths、RunMRU。
   → 产出：用户操作痕迹。
3. **浏览器**：History / Downloads / Cookies / Login Data / Web Data。
   → 产出：访问与下载记录。
4. **USB**：USBSTOR / MountedDevices / `setupapi.dev.log`。
   → 产出：设备接入时间线。
5. **程序执行**：Prefetch / Amcache / ShimCache / SRUM。
   → 产出：执行证据（含首次/末次时间）。
6. **文件系统互证**：`$MFT` / `$UsnJrnl` / 回收站 / LNK。
   → 产出：互证结论。

## Windows 加密卷与残留配置

- **BitLocker**：先跑 `tools/bitlocker_keys.py --root <目录> [--protectors <文件>]`，
  枚举所有恢复密钥并匹配当前卷 protector ID；只使用 matched 的密钥，
  桌面上的旧密钥/诱饵即使 8 组数字校验合法也不能用。
- **MountedDevices**：先确认 `\DosDevices\E:` 对应的卷/分区，再取该卷的
  `RECOVERY_PASSWORD` protector；不要拿其他卷或重新加密前的密钥。
- **残余矿工/配置**：先跑 `tools/residual_scan.py`（目录或 E01），关键字
  xmrig/monero/stratum/wallet/config.json；删除项、AppData/Temp、文件尾都要扫。
- **VC 隐藏卷**：图片载体先跑 `tools/image_carrier.py`，再用 `tools/vc_mount.py`；
  不要只读图片文本行。

## 分支

- hive 损坏：用 regipy recovery 模式，或从 System Restore 取副本；
- 只有 hive 没有磁盘：明确声明“无法做文件系统互证”；
- 用户 hive 不存在：确认是否被删除/未加载，不要用全机结果冒充该用户。

## 陷阱

- 注册表时间戳与文件系统时间可能不同（hive 内是最后一次写入）；
- Amcache 的路径不等于实际执行（可能是安装时记录）；
- `UserAssist` 的 ROT13 编码需要解码；
- RunMRU 属于具体用户，不能用其他用户的 hive 回答“该用户”。

## 自检

- 行为类结论是否有注册表 + 另一来源（文件系统/内存/日志）互证；
- 时间是否标注 UTC/本地；
- 用户归属是否正确（NTUSER.DAT 对应 SID）。

## 退出条款（强制）

若检材不是 Windows 痕迹、或关键 hive 缺失且无法恢复，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 <其他链名>
```

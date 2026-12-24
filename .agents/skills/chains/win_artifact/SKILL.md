---
name: chain-win_artifact
description: Windows 痕迹链。适用于 NTUSER.DAT/SOFTWARE/SYSTEM/UsrClass/浏览器配置；从 hive 事务日志、用户活动、浏览器、USB、程序执行到文件系统互证。
---

# 专家链：win_artifact

## 入口判断

- `NTUSER.DAT` / `SOFTWARE` / `SYSTEM` / `UsrClass.dat` / 浏览器配置目录；
- 题面问：用户操作、程序执行、USB、浏览器、最近文件、安装时间。

## 主路径

1. **合并事务日志与时区确认**：解析 hive 前先核对 `.LOG1/.LOG2` 及 `SYSTEM\...\TimeZoneInformation`（可直接用 `tools_index.json["local_tools"]["win_triage"]` 跑 `win_triage.py tz --system-hive <SYSTEM>` 一步出 UTC 偏移与计算机名）；时间戳换算用内置 `time_calc`（FILETIME/WebKit/OLE 勿手算）。
2. **用户活动、剪贴板与一键分诊**：UserAssist（ROT13）、RecentDocs、TypedPaths、RunMRU；**Windows Timeline `ActivitiesCache.db`**（`ActivityType=6` 应用/URL 聚焦，`ActivityType=16` 剪贴板历史）直接跑 `win_triage.py timeline --db <db>`；`.lnk` 快捷方式用 `win_triage.py lnk --input <文件或目录>`；`.pf` Prefetch（含 Win10/11 MAM 压缩）用 `win_triage.py prefetch --input <文件或目录>`。
3. **浏览器与钱包扩展**：History/Downloads/Cookies/Login Data；**MetaMask 等扩展**在 `Local Extension Settings\<扩展ID>\*.ldb/*.log` 直接跑 `win_triage.py leveldb --dir <目录>` 提取钱包地址与加密 `vault`。
4. **USB、程序执行与本地凭据**：USBSTOR/MountedDevices/`setupapi.dev.log`；Prefetch/Amcache/ShimCache/SRUM；`SAM+SYSTEM` 可提 bootkey 解本地用户哈希。
5. **文件系统与 LNK 互证**：`$MFT`/`$UsnJrnl`/回收站/LNK（`.lnk` 二进制偏移 `0x34` 含目标大小，头部含 MAC 时间戳与卷序列号）。

## Windows 加密卷与残留配置

- **BitLocker**：先跑 `tools/bitlocker_keys.py --root <目录> [--protectors <文件>]`，枚举恢复密钥并匹配目标卷 protector ID（先看 MountedDevices 对应盘符），严禁直接拿桌面旧诱饵密钥。
- **VeraCrypt 容器/隐藏卷/两阶段破链**：
  1. 图片载体先 `image_carrier.py`（EXIF/LSB/尾附加/二维码）+ `view_image` 找外层/隐藏卷口令；
  2. 盘符挂载冲突或无管理员权限时，直接用 `keychain_unlock.py vc-extract --container <卷> --password-file <口令文件> --out scratch/vc_outer.raw` 导明文 RAW（改密后可用旧头 `--master-key-hex` 直解），立刻检查外层卷内文件与主机 Timeline/注册表/聊天线索找隐藏卷口令；
  3. 取得隐藏卷口令后再跑 `vc-extract --hidden --out scratch/vc_hidden.raw`，把解密后 RAW 路径与口令合并写入 `scratch/shared_facts.json` 供同板块下游题直接复用！
- **残余矿工/配置**：先跑 `tools/residual_scan.py`，关键字 xmrig/monero/stratum/wallet/config.json，兼查删除项与 AppData/Temp。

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

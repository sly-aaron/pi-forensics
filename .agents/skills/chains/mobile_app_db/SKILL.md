---
name: chain-mobile_app_db
description: 手机与应用数据库链。适用于 iOS/Android 备份、微信/WhatsApp/Telegram/QQ、短信/联系人/交易/定位；从应用清单、目标库、表结构到时间归一。
---

# 专家链：mobile_app_db

## 入口判断

- 检材含 `Android/`、`/data/data/`、`.ab` 备份、iOS 备份目录（`Manifest.db`/`Info.plist`）；
- 题面问：账号、聊天、联系人、交易、定位、设备信息、应用配置。

## 主路径

1. **应用清单**：`packages.list` / `/data/app/` / iOS `Manifest.db`，记录包名与版本。
   → 产出：已安装应用 + 包名。
2. **定位目标库**：
   - 微信 `EnMicroMsg.db`；短信 `mmssms.db`；QQ `msg.db`；Telegram `cache4.db`；
   - WhatsApp `ChatStorage.sqlite` / `msgstore.db`；
   → 产出：库文件路径 + 大小 + 哈希。
3. **库结构**：`sqlite_master` 列表，找 message/friend/account/contact 表。
   → 产出：表清单。
4. **关键表取样**：账号、对话对象、消息内容、时间字段；用只读连接。
   → 产出：账号、对话双方、消息时间。
5. **多媒体索引**：`image2/voice2` 目录 + 库内 msgId 映射。
   → 产出：文件→消息。
6. **时间与纪元核验（严禁盲转 UTC+8）**：
   - 先辨别时间戳纪元与单位：Unix 秒/毫秒（1970-01-01）、iOS CoreData / Cocoa 秒（**2001-01-01，+978307200 秒**）、WebKit/Chrome 微秒（1601-01-01）；
   - 先看题干指定时区，未指定时查手机备份 `Info.plist`/`LocalTimeZone` 或检材默认时区；严禁未经核对盲目加减 8 小时。
   → 产出：原始纪元值 + 目标时区时间。

## 分支

- 微信库加密：需 IMEI + uin 派生 key（SQLCipher），先确认是否真加密；
- 只有 `.ab` 备份：先 abe 解包，再按包名取库；
- 数据库残缺：用 WAL/SHM 恢复，或在备份里找同名库。

## 陷阱

- 时间单位/纪元混杂与盲转时区是最常见的错答来源（iOS WhatsApp `ChatStorage.sqlite` 的 `ZMESSAGEDATE` 为 CoreData 2001 纪元，不是 1970 Unix）；
- iOS iTunes 备份中文件按 `Manifest.db` 的 `fileID`（SHA-1 哈希）分桶存于 `00..ff/<fileID>`，必须先查 `Manifest.db` 的 `domain`/`relativePath` 映射到真实 `fileID`，勿猜路径；
- 同一事实至少两张表印证（account + message）；
- 不要用“最新一条消息”推断账号归属，可能是群聊/系统消息；
- 删除记录可能在 WAL 里，不要只查主库；复制 `*.sqlite` + `-wal` + `-shm` 到 `scratch/` 分析时，务必以只读 URI（`sqlite3.connect("file:...?mode=ro", uri=True)`）打开或先单独备份 `-wal`，切勿在同一脚本里先读 `-wal` 再用普通读写模式 `sqlite3.connect()` 打开主库（关闭连接时 SQLite 会自动 checkpoint 并删除 `-wal`，导致重放失败）。

## 自检

- 账号类结论是否有 account/contact 表直接字段；
- 时间是否标注原始单位与转换；
- 聊天结论是否排除了群聊/系统消息。

## 退出条款（强制）

若检材不是手机/应用数据、或目标 App 库不存在，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 <其他链名>
```

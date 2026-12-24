---
name: chain-mobile_app_db
description: 手机与应用数据库链。适用于 iOS/Android 备份、微信/WhatsApp/Telegram/QQ、短信/联系人/交易/定位；从应用清单、目标库、表结构到时间归一。
---

# 专家链：mobile_app_db

## 入口判断

- 检材含 `Android/`、`/data/data/`、`.ab` 备份、iOS 备份目录（`Manifest.db`/`Info.plist`）；
- 题面问：账号、聊天、联系人、交易、定位、设备信息、应用配置。

## 主路径

0. **同案社工口令沉淀 + 加密备份/ZIP 严密验密（线索优先 + 实测验真）**：
   - 手机取证中一旦查出**手机号、微信号、银行卡号、生日、昵称、聊天关键词**，立刻用 `keychain_unlock.py dict-add --file scratch/passwords.txt --items ...` 写入同板块共享字典！
   - **加密 ZIP（ZipCrypto / AES）**：严禁只校验 ZipCrypto 1 字节头（有 1/256 碰撞误判）！务必调 `keychain_unlock.py zip-check --zip <包> --wordlist scratch/passwords.txt --extract-dir scratch/unpacked`（先试同案社工字典再试通用字典，强制完整解压 + CRC32 + 内层文件魔数校验）；遇 `.z01/.zip` 分卷压缩用 `7z x` 合并解压。
   - **iOS 加密备份（`Manifest.plist` 含 `BackupKeyBag`）**：先查同案日历/生日/备忘录线索写入 `scratch/passwords.txt`，调 `keychain_unlock.py`：`ios-check --plist <Manifest.plist> --wordlist scratch/passwords.txt` 实测验真；若未命中用 `ios-hash` 提 `-m 14800/14700` 配 8 位日期+短数字字典交 GPU hashcat 速破，解出后 `ios-decrypt --out-dir scratch/ios_dec` 导 `Manifest.db` 并写入 `scratch/shared_facts.json`！
   - **华为/MIUI 备份**：华为备份密码常藏于电脑聊天/AI 助手 IndexedDB（**注意 UTF-16LE 检索**），先查 `info.xml`/`backupinfo.db`；MIUI `.bak` 跳文本头定位 `ustar` 按 tar 解包。
1. **应用清单与未知小众聊天反查**：常规查 `packages.list` / `/data/app/` / iOS `Manifest.db`；**当聊天提到转向某小众 App（如“用 X 聊谈钱”）但不知包名时**，直接扫 `inputs/manifest.json["image_indexes"]`（`fs_index.jsonl.gz`）或 `/data/data/`、`/user/0/` 下全部 `.db`/`.sqlite`，批量查 `sqlite_master` 含 `chat`/`msg`/`message`/`conversation`/`im` 的表并核对 `packages.xml`/APK 标签反查中文应用名，绝不盲猜！
2. **定位目标库**：微信 `EnMicroMsg.db`、短信 `mmssms.db`/`sms.db`、QQ `msg.db`、Telegram `cache4.db`、WhatsApp `ChatStorage.sqlite`/`msgstore.db` 及反查到的第三方 IM 库。
3. **只读取样与看图**：查 `sqlite_master` 取账号/消息/时间（`lc_files` 已自动附带 `-wal/-shm`）；聊天截图直接调内置 `view_image`；严禁仅凭 Luhn 校验否决检材真实卡号或误交题干格式示例值！
4. **时间核验（用内置 `time_calc`）**：严禁盲转 UTC+8！先查题干或 `Info.plist`/`LocalTimeZone`，再调 `time_calc(value, unit="apple_2001"|"apple_2001_ns"|"webkit"|"unix_ms", to_tz=...)`。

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

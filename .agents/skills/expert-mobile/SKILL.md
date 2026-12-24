---
name: expert-mobile
description: 手机与应用取证。适用于 iOS/Android 备份、APK、应用数据：iLEAPP/ALEAPP 报表、APPAnalysisV4、jadx/apktool 反编译、mvt IOC 扫描。覆盖聊天/交易/定位/账号等常见题型。
---

# 专家：手机 / 应用

## 触发条件

- 检材含 iOS 备份、Android 数据、APK、应用数据库、聊天记录
- 题目问：账号、聊天、交易、定位、设备信息、应用配置

## 工具（本机）

| 工具 | 路径 |
|---|---|
| iLEAPP | `<TOOLS_DIR>/digital-forensics\iLEAPP-2026.4.4-windows-x64-portable\ileapp.exe` |
| ALEAPP | `<TOOLS_DIR>/digital-forensics\ALEAPP-2026.4.5-windows-x64-portable\aleapp.exe` |
| APPAnalysisV4 | `<TOOLS_DIR>/digital-forensics\APPAnalysisV4\APPAnalysis.exe` |
| jadx | `<TOOLS_DIR>/digital-forensics\jadx-cli.bat`（1.4.8，包装器设 JAVA_HOME） |
| apktool | `<TOOLS_DIR>/digital-forensics\apktool\apktool.bat`（3.0.3） |
| mvt-ios / mvt-android | `<TOOLS_DIR>/digital-forensics\mvt\mvt-ios.bat` / `mvt-android.exe` |
| IDA 9.4 / ILSpy | 见 expert-reverse |

## 常用命令

```bash
# iLEAPP / ALEAPP 生成报表（输出到 work，不写检材）
"<TOOLS_DIR>/digital-forensics\iLEAPP-2026.4.4-windows-x64-portable\ileapp.exe" -t "<iOS备份或文件系统>" -o "work/<QX>/ileapp"
"<TOOLS_DIR>/digital-forensics\ALEAPP-2026.4.5-windows-x64-portable\aleapp.exe" -t "<Android提取目录>" -o "work/<QX>/aleapp"

# APK 反编译（jadx 包装器；输出到 work）
"<TOOLS_DIR>/digital-forensics\jadx-cli.bat" -d "work/<QX>/jadx" "<app.apk>"
# 资源/Manifest/smali
"<TOOLS_DIR>/digital-forensics\apktool\apktool.bat" d "<app.apk>" -o "work/<QX>/apktool" -f
# iOS 备份 IOC 扫描（先只读复制备份到 work，再分析）
"<TOOLS_DIR>/digital-forensics\mvt\mvt-ios.bat" check-backup "work/<QX>/ios-backup" --output "work/<QX>/mvt"
```

## 判断要点

- iOS 备份：`Manifest.db`、`Info.plist`、`iDevice_info.txt`（设备/激活信息）
- Android：`/data/data/<pkg>/databases/*.db`、`shared_prefs/*.xml`、`/sdcard`
- 聊天/交易：SQLite（用 `sqlite_query` 或 `python -I` 只读查询）
- 应用配置：包名/版本、签名、权限、服务器地址
- 时间：统一时区后再比较；备份中的时间可能是 UTC

## 证据纪律

报表/反编译输出写 `work/<QX>/`；SQLite 只读（`mode=ro`）；引用数据库文件+表+行。

## 缺失

dnSpy（.NET 调试；ILSpy 可反编译）。jadx/apktool/mvt 均已安装。

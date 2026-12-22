---
name: expert-crypto
description: 密码与加密取证。适用于哈希破解、加密容器、压缩包密码、BitLocker/FileVault：hashcat、john（含 2john）、Passware、bkcrack。
---

# 专家：密码 / 加密

## 触发条件

- 检材含哈希、加密容器、加密压缩包、BitLocker/FileVault/VeraCrypt
- 题目问：密码、口令、解密后的内容

## 工具（本机）

| 工具 | 路径 |
|---|---|
| hashcat | `<FORENSIC_TOOL_PATH>` |
| john jumbo | `<FORENSIC_TOOL_PATH>` |
| 2john 系列 | 同目录：`bitlocker2john/keepass2john/rar2john/zip2john/7z2john…` |
| Passware Kit | `<FORENSIC_TOOL_PATH> kit 2022\PasswareKitForensic.exe`（人工） |
| bkcrack | `<FORENSIC_TOOL_PATH>`（ZipCrypto 已知明文） |

## 常用命令

```bash
HASHCAT="<FORENSIC_TOOL_PATH>"
JOHN="<FORENSIC_TOOL_PATH>"

# 识别哈希类型后破解（示例：NTLM）
"$HASHCAT" -m 1000 hashes.txt wordlist.txt

# 先转 john 格式，再跑 john
"D:\...\run\zip2john.exe" secret.zip > zip.hash
"$JOHN" --wordlist=wordlist.txt zip.hash

# BitLocker / KeePass / RAR 同理用对应 2john
```

## 判断要点

- 先识别算法（`hashid`/hashcat 示例哈希/文件头），再选模式；不要盲跑
- 字典优先（SecLists 在 `<FORENSIC_TOOL_PATH>`），再规则/掩码；GPU 任务注意散热
- 密码只是手段：最终要回到“解密后文件内容”作为证据
- BitLocker：优先用火眼 `ges task bitlocker`（有恢复密钥时）；VeraCrypt 用 VeraCrypt GUI

## 证据纪律

哈希/字典/结果写 `work/<QX>/`；不在答案中泄露无关密码；引用解密后的文件路径与哈希。

## 缺失

无 GPU 加速的云破解服务；本地 hashcat 已足够。

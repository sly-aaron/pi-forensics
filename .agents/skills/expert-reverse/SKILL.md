---
name: expert-reverse
description: 逆向与可执行文件分析。适用于 PE/ELF/脚本/APK：字符串、导入表、节区、汇编片段、APK 解包。基于 pefile/capstone/7z。
---

# 专家：逆向

## 触发条件

- 检材是 exe/dll/elf/so/apk/脚本，或题目问编译信息、C2、密钥、算法

## 工具（本机）

- **IDA Pro 9.4**：`<FORENSIC_TOOL_PATH> Professional 9.4\ida.exe`（GUI，64 位）；`idat.exe`（无头：`-A -S<script.py>`）
- **x64dbg**：`<FORENSIC_TOOL_PATH>`
- **ILSpy 9.1**：`<FORENSIC_TOOL_PATH>`（.NET）
- **die 3.10 / exeinfope**：查壳/编译器识别
- **upx 5.0.2**：`<FORENSIC_TOOL_PATH>`
- **pyinstxtractor**：`<FORENSIC_TOOL_PATH>`
- **jadx**：`<FORENSIC_TOOL_PATH>`（1.4.8，包装器设 JAVA_HOME）
- **apktool 3.0.3**：`<FORENSIC_TOOL_PATH>`
- Python：`pefile`、`capstone`、`oletools`
- 7z：`<PROGRAMS_DIR>`
- MCP：`strings_search`、`hash_file`
- 缺失：Ghidra、dnSpy（IDA/ILSpy 可覆盖大部分场景）

## 常用命令

```python
import pefile
pe = pefile.PE(path)
print(hex(pe.OPTIONAL_HEADER.ImageBase), pe.FILE_HEADER.TimeDateStamp)
for e in pe.DIRECTORY_ENTRY_IMPORT:
    print(e.dll, [i.name for i in e.imports][:10])
for s in pe.sections:
    print(s.Name, hex(s.VirtualAddress), s.SizeOfRawData)
```

```python
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
# 读 .text 前 4KB 反汇编
```

```bash
# APK 反编译（jadx 包装器）
"<FORENSIC_TOOL_PATH>" -d "work/<QX>/jadx" app.apk
# 资源/Manifest/smali
"<FORENSIC_TOOL_PATH>" d app.apk -o "work/<QX>/apktool" -f
# 无 apktool 时至少 7z 解包
"<PROGRAMS_DIR>" x app.apk -owork/<QX>/apk
```

## 判断要点

- 编译时间：`TimeDateStamp`（UTC）
- 导入表：网络/加密/进程注入相关 API
- 字符串：URL、IP、注册表路径、密钥（用 strings_search 限行）
- APK：`classes.dex`、`lib/*.so`、assets；用 jadx/apktool，必要时 IDA/strings

## 证据纪律

反汇编/字符串输出落盘；引用文件名+偏移；不要凭字符串直接下恶意结论。

## 缺失

Ghidra、dnSpy。现有 IDA 9.4 / ILSpy / jadx / apktool 可覆盖 PE/ELF/APK/.NET 主流程。

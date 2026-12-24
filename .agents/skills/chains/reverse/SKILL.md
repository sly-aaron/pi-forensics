---
name: chain-reverse
description: 应急响应与取证向逆向链（木马/RAT/勒索病毒/涉诈APK/脚本木马）。从静态分诊、壳/编译器识别、源码/字节码还原、C2与加密配置提取到证据复算。
---

# 专家链：reverse

## 入口判断

- 样本为 `.exe/.dll/.elf/.so/.apk/.dex/.jar/.abc/.ps1/.vbs/.hta/.php` 等恶意木马、远控 RAT、勒索加密器、涉诈 APK 或加密脚本；
- 题面问：C2 IP/端口/域名、传输协议、互斥体（Mutex）、User-Agent、勒索加密算法与密钥来源、涉诈 APK 包名/权限/签名/外联接口、脱壳与协议还原。

## 主路径

0. **一键静态分诊（首轮必走，禁运行样本）**：先查 `scratch/shared_facts.json`；未缓存则调 `tools_index.json["local_tools"]["malware_triage"]` 跑 `python malware_triage.py --input <样本> --out-json scratch/triage.json`，一步出哈希/熵值、`diec` 壳/编译器、PE/ELF 节区与加密/网络 API、APK 清单/高危权限/证书/加固及 IOC。
1. **按格式/壳分支还原（禁对压缩壳裸 `strings` 瞎猜）**：
   - **PyInstaller**：`pyinstxtractor` 解包至 `scratch/pyi_out/`，用 `marshal.loads(data[16:])`（跨版本用 `xdis`）+ `dis.dis`/`co_consts`/`co_names` 还原入口脚本；
   - **UPX**：拷到 `scratch/` 后 `upx -d` 脱壳再分析；
   - **Android APK / 涉诈木马**：查包名/入口/高危权限（`READ_SMS`/`BIND_ACCESSIBILITY_SERVICE`/`BOOT_COMPLETED`）/证书与加固，再 `jadx -d scratch/jadx_out --deobf <apk>` 反编译，Python 批量扫 `assets/`、`res/raw/`、网络（`OkHttp`/`Retrofit`/`Socket`）与加密（`Cipher`/`SecretKeySpec`）；
   - **原生 PE/ELF/SO（C/C++/Go/Rust/勒索）**：`pefile`/`pyelftools`+`capstone` 追加密/网络 API 交叉引用，复杂逻辑调无头 `idat.exe -A -S<script.py>`；
   - **脚本木马（PS1/VBS/HTA/PHP）**：Python 静态解多层 Base64/XOR/Gzip。
2. **C2 与协议**：提 IP:Port、域名、传输层（区分裸 TCP/UDP 与应用层 HTTP/DNS/ICMP）、UA、心跳包、Header/Token。
3. **行为与加解密**：提 Mutex、持久化键/服务、勒索算法与密钥来源（硬编码/`CryptGenRandom`/内存残留），必要时联动解密。
4. **沉淀出证**：源码摘要与 IOC 写 `scratch/shared_facts.json`，单次 `run_python` 写 `result.json`。

## 分支

- **APK 加固/跨平台框架**：识别出 360/梆梆/爱加密/乐固/娜迦壳时先确认 `assets/` 加密载荷与 `Application` 壳入口；Flutter 查 `libapp.so`/快照串，UniApp/ReactNative/小程序优先搜 `assets/apps/__UNI__` 或 `index.android.bundle` 明文 JS；关键逻辑下沉 `lib/<abi>/*.so` 时转 `idat.exe`/`capstone`；详细清单见 `.agents/skills/chains/reverse/references/apk-forensics.md`。
- **Go / Rust / .NET / Nuitka / 鸿蒙 `.abc`**：Go 查 `Go buildinfo` 与 `.rodata`/`.gopclntab` 函数名；Rust 查 `aes-gcm`/`chacha20` 常量与去符号串；.NET 查 CIL 元数据/UserStrings 堆（`#US`）；鸿蒙 `.abc` 可用 `jadx_abc`（`app-reverse .abc`）；详细流程见 `.agents/skills/chains/reverse/references/malware-ir.md`。
- **勒索样本 + 内存镜像联合解密**：样本定算法/密钥生成 API（如 `CryptGenRandom` + RC4/AES），内存镜像用 64MB 分块流式定位密钥结构并直接解密 `.enc` 校验魔数（`PK\x03\x04` 等）。

## 陷阱

- **严禁直接执行未知恶意样本**（仅做只读静态解析、脱壳、字节码/反编译分析）；
- **严禁混淆传输层与应用层协议**：题面问“传输层协议”时看底层 Socket/连接类型（`TCP`/`UDP`），不要把样例格式里的 `HTTP` 或无关 PCAP 当答案；
- **严禁只靠裸 `strings` 猜 PyInstaller/UPX 样本**：压缩包内字面量不可见，必须先解包/脱壳；
- **区分真密钥/真 flag 与双层诱饵**：可执行文件里单层 XOR/明文解出的 `flag{...}` 常是诱饵；必须完整追踪校验函数的全部变换链（如二次 XOR + Base64 比对）及同目录 `*.enc` 加密载荷，实证确认传入加密/比对函数的真实密钥与最终明文；
- **涉诈 APK 勿被壳层类名误导**：`StubApp` 只是加固入口，需找 `AndroidManifest.xml` 中 `<meta-data>` 或真实业务包路径。

## 自检

- 结论是否直接来源于解包/反编译后的代码或常量（而非猜测）？
- 协议、端口、互斥体、密钥、包名是否与题面【答案格式】逐字对齐？
- 跨题共享的解包目录与关键 IOC 是否已写入 `scratch/shared_facts.json`？

## 退出条款（强制）

若样本不是可执行/字节码/脚本，或为强 VMP/商用加固在静态预算内无法还原真实逻辑，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 human
```

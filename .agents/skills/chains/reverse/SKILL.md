---
name: chain-reverse
description: 逆向与协议还原链。适用于 apk/jar/exe/dll/so/dex；从包结构、入口、常量、加密函数到协议复现。
---

# 专家链：reverse

## 入口判断

- `.apk/.jar/.exe/.dll/.so/.dex`；
- 题面提“逆向/协议/加密/通信/脱壳”。

## 主路径

0. **首轮静态 Fast-Path（必走）**：先查 `scratch/shared_facts.json` 与 `scratch/rev_*.json` 是否已有同样本静态分析缓存；若无，用一次 `run_python` 合并完成 PE/ELF/APK 结构识别（`pefile` 节区/熵值/导入导出/PDB + UTF-8/UTF-16LE 字符串正则提取 URL/IP/端口/互斥体/加解密常量 + UPX/PyInstaller/.NET 壳特征判定），全量摘要落盘 `scratch/rev_<样本名>.json` 并把关键路径/常量/脱壳目录写入 `scratch/shared_facts.json`，供同样本后续题直接复用。
1. **包结构**：apk 用 `unzip` 看 `AndroidManifest.xml`、`classes.dex`、`lib/`；exe/dll 看导入表/节区。
   → 产出：组件与 native 库清单。
2. **入口定位**：MainActivity / Application / `main` / `DllMain`。
   → 产出：入口类与初始化逻辑。
3. **字符串与常量**：URL、AES key、固定 header、证书。
   → 产出：可疑常量表。
4. **加密函数定位**：从常量交叉引用反查调用链，确认算法与参数（AES/RSA/MD5/自定义）。
   → 产出：算法 + key 来源。
5. **协议还原**：字段顺序、编码、签名规则。
   → 产出：请求模板。
6. **复现**：用 curl/python 复现一次请求，比对题面期望格式。
   → 产出：可复现请求 + 响应。

## 分支

- 加固/壳（360/梆梆/腾讯）：先脱壳或用动态方式取内存 dex；
- DEX 转 SO（关键逻辑下沉 native）：直接上 IDA/objdump 看 so；
- .NET：ILSpy/dnSpy；Java：jadx；原生：IDA/x64dbg。

## 陷阱

- 不要假设“看到加密函数就是答案”，要确认 key 的来源（硬编码/派生/服务端下发）；
- 复现请求的 header/字段顺序错一个字符就会判错；
- 加固程序可能有多层加载器，先确认真正执行的 dex/so。

## 自检

- 算法 + key + 可复现请求，三者是否齐备；
- key 是否有交叉引用/运行时证据；
- 复现结果是否与题面格式严格一致。

## 退出条款（强制）

若文件不是可执行/字节码、或加固无法在预算内脱壳，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 human
```

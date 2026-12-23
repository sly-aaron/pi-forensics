---
name: chain-file_stego
description: 隐写与容器链。适用于图片/音频/文档/压缩包/无扩展名文件；从真实类型、递归拆包、尾附加、LSB/EXIF、音频/OCR 到明文。
---

# 专家链：file_stego

## 入口判断

- 图片/音频/文档/压缩包/无扩展名文件；
- 文件大小与内容不符、扩展名可疑、题面提“隐写/密码/嵌套/容器”。

## 主路径

0. **加密链 & 容器共享 Fast-Path（必走）**：先查 `scratch/shared_facts.json` 与 `scratch/unpacked/` 是否已有同板块前题解出的口令、挂载点或解压产物；一旦找到密码线索（如 `密码.txt`/二维码/LSB/备注）或成功解开加密压缩包/Office/VeraCrypt 容器（`pyzipper`/`msoffcrypto`/`7z`/`tools/vc_mount.py`），务必立刻将解压产物存到 `scratch/unpacked/<名称>/` 并把口令与路径合并写入 `scratch/shared_facts.json`，供同板块后续依赖题直接读取免重复破链。
1. **真实类型**：`file` + 魔数比对，不信扩展名。
   → 产出：真实类型。
2. **递归拆包**：`binwalk -e`，记录嵌套层数与每层哈希。
   → 产出：嵌套结构树。
3. **尾附加检测**：对比声明长度 vs 实际长度，找附加数据偏移。
   → 产出：附加数据偏移/提取文件。
4. **按载体取证**（先做低成本高命中项，再上暴力）：
   - 图片：先跑 `tools/image_carrier.py`（LSB 位平面/二维码/EXIF/尾附加/strings），再 `zsteg`（LSB/位平面/调色板）+ `pyzbar`/`cv2.QRCodeDetector`，再 `exiftool`，最后 StegSolve 人工；
   - 音频：先频谱图/波形（librosa、soundfile），再 MP3Stego、静音段藏数据；
   - 文档：先解压 docx/xlsx 看 rels/media，`oletools` 看宏，再考虑口令；
   - 容器/加密卷：先在整个检材里找“载体文件（图片/二维码/备注/文档）”里的密码线索，再考虑 hashcat/自研头解密；VeraCrypt 挂载用 solve prompt 给出的 `tools/vc_mount.py`，不要从 bash 直调 `VeraCrypt.exe`；
   → 产出：隐写算法 + 载荷。
5. **载荷判定**：文本先判编码（UTF-8/GBK/Base64/Hex），再判语言；二进制回到第 2 步，总深度 ≤3。
6. **密码**：优先题面/其他检材线索；禁止无差别暴搜。

## 分支

- zip 伪加密：改 general purpose bit flag，不要暴力破；
- 解出另一层容器：回第 2 步，但总深度 ≤3；
- OCR 只在确认“图片里的文字”时用，不要对整盘 OCR。

## 陷阱

- 多层嵌套（zip→jpg→zip）是常规套路，不要第一层就宣布完成；
- 同一个文件可能同时有尾附加 + LSB，先分层再下结论；
- 密码题优先用线索，暴搜既慢又容易错。

## 自检

- 载体→算法→载荷→明文，四段链条是否完整；
- 每层是否有哈希/偏移；
- 解出的文本是否先判编码再判语言。

## 退出条款（强制）

若文件不是容器/媒体、或需要密码但题面与检材都没有线索，立即停止并输出：

```
STATUS: EXIT
REASON: <一句话>
SUGGEST: open_ended 或 human
```

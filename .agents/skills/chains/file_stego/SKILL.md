---
name: chain-file_stego
description: 隐写与容器链。适用于图片/音频/文档/压缩包/无扩展名文件；从真实类型、递归拆包、尾附加、LSB/EXIF、音频/OCR 到明文。
---

# 专家链：file_stego

## 入口判断

- 图片/音频/文档/压缩包/无扩展名文件；
- 文件大小与内容不符、扩展名可疑、题面提“隐写/密码/嵌套/容器”。

## 主路径

0. **加密链 / 看图 / 坏图 Fast-Path**：
   - 先复用 `scratch/shared_facts.json`、`scratch/passwords.txt` 与 `scratch/unpacked/`；新线索用 `keychain_unlock.py dict-add` 沉淀。
   - **看图与坏 PNG**：截图/身份证/修复图**首选内置 `view_image(file/lc_file/scratch_path, question)`**（直连多模态，自动回退 RapidOCR）；`PIL` 报错/CRC 错时先跑 `png_repair.py --input <坏图> --out-dir scratch/png_fix` 再 `view_image`。
   - **加密容器破链与“实测验真”**（路径见 `tools_index.json["local_tools"]`，调 hashcat 须 `cwd=hashcat目录`）：
     - **线索优先**：查日历/生日、备忘录、压缩包注释、IndexedDB（`*.log/*.ldb` 注意 **UTF-16LE** 检索）与异常邮件（警惕 SpamMimic/SMO2）；多候选口令**严禁见第一个就交，必实测解开目标容器**才算真口令；缺线索时用 `keychain_unlock.py gen-dates --out scratch/dates.txt` 配 hashcat 速测 8 位日期+短数字。
     - **VeraCrypt**：`keychain_unlock.py vc-info`/`vc-extract`（支持 `--hidden` 与改密旧头 `--master-key-hex`）；**Office**：`office-hash`+`msoffcrypto`；**AES ZIP**：必用 `pyzipper.AESZipFile`；解开立刻存 `scratch/unpacked/` 并写 `scratch/shared_facts.json`。
1. **真实类型与拆包**：`file`+魔数、尾附加、`binwalk -e`（深度≤3）。
2. **载体隐写**：图片 `image_carrier.py`+`zsteg`；垃圾邮件风格英文查 SpamMimic；音频查频谱；文档解压看 rels/media。
3. **载荷判定**：文本先判编码（UTF-8/GBK/Base64/Base32/Hex），再判语言。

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

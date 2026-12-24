---
name: chain-file_stego
description: 隐写与容器链。适用于图片/音频/文档/压缩包/无扩展名文件；从真实类型、递归拆包、尾附加、LSB/EXIF、音频/OCR 到明文。
---

# 专家链：file_stego

## 入口判断

- 图片/音频/文档/压缩包/无扩展名文件；
- 文件大小与内容不符、扩展名可疑、题面提“隐写/密码/嵌套/容器”。

## 主路径

0. **加密链 / 看图 / 坏图 Fast-Path（必走）**：
   - 先查 `scratch/shared_facts.json`、`scratch/passwords.txt` 与 `scratch/unpacked/` 复用同板块口令/解压产物；发现口令或生日线索用 `keychain_unlock.py dict-add --file scratch/passwords.txt --items ...` 沉淀。
   - **看图与坏 PNG**：清晰截图/身份证/修复图**首选内置 `view_image(file/lc_file/scratch_path, question)`**（直连多模态视觉，自动回退 RapidOCR）。`PIL` 报错/CRC 错/IDAT 截断时，从 `tools_index.json["local_tools"]["png_repair"]` 调 `png_repair.py --input <坏图> --out-dir scratch/png_fix` 修复后再 `view_image`。
   - **加密容器破链**（工具路径见 `tools_index.json["local_tools"]`，调 hashcat 须 `cwd=hashcat目录`）：
     - **VeraCrypt**：优先 `keychain_unlock.py vc-info --container <卷> --password-file <文件>`（免管理员、防引号转义、支持 `--hidden`），再 `vc-extract` 导明文 RAW（改密后可用旧头 `--master-key-hex` 直解）；
     - **Office**：`keychain_unlock.py office-hash --input <文档>` 剥文件名前缀并识 `-m 9400/9500/9600/9700`，解密用 `msoffcrypto`；
     - **AES ZIP（compression=99）**：必用 `pyzipper.AESZipFile`；解开立刻存 `scratch/unpacked/` 并写 `scratch/shared_facts.json`。
1. **真实类型与拆包**：`file`+魔数（不信扩展名）、尾附加、`binwalk -e`（深度≤3）。
2. **载体隐写**：图片先 `image_carrier.py`+`zsteg`；垃圾邮件风格长英文警惕 **SpamMimic**；音频查频谱；文档解压看 rels/media。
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

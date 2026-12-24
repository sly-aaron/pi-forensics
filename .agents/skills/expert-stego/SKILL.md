---
name: expert-stego
description: 隐写与文件雕刻。适用于图片/音频隐写、文件尾附加、压缩包伪装、零宽字符：LovelyCarve/binwalk/foremost、zsteg/steghide、PIL 像素检查、MP3Stego、StegSolve、strings、tesseract。
---

# 专家：隐写/雕刻

## 触发条件

- 题目暗示“隐写/藏文件/图片异常/音频异常”
- 图片大小与内容不符、压缩包伪装修复、文件尾有多余数据

## 工具（本机）

- **LovelyCarve CLI 1.3.0**：`<TOOLS_DIR>/lovelycarve-cli/lovelycarve-cli.exe`（`carve`/`files search`/`mounts`）
- **binwalk**：`<TOOLS_DIR>/digital-forensics\ForensicDesktop\bin\tools\binwalk\binwalk.exe`
- **foremost**：`<TOOLS_DIR>\ctf\CTF-NetA-V2.9.3\plugins\foremostlrb\foremost.exe`
- **strings 2.54**：`<TOOLS_DIR>\ctf\Strings\strings.exe`
- **zsteg 0.2.14**：`<TOOLS_DIR>/digital-forensics\zsteg\zsteg.bat`（PNG/BMP LSB）
- **steghide 0.5.1**：`<TOOLS_DIR>/digital-forensics\steghide\steghide\steghide.exe`（JPEG/音频）
- **ExifTool 13.64**：`<TOOLS_DIR>/digital-forensics\exiftool\ExifTool.exe`（元数据/尾附数据）
- **MP3Stego**：`<TOOLS_DIR>\ctf\MP3Stego\MP3StegoDecode.exe`
- **StegSolve 1.5**：`<TOOLS_DIR>\ctf\steg\StegSolve-1.5.jar`（图片隐写，人工）
- **tesseract**：`...\autopsy\autopsy\Tesseract-OCR\tesseract.exe`
- Python：`PIL`、`zipfile`、`struct`
- 7z：`D:\Programs\7-Zip\7z.exe`
- MCP：`strings_search`、`hash_file`

## 常用操作

```python
from PIL import Image
im = Image.open(path)
print(im.size, im.mode, im.info)
# 检查尾部附加数据：读文件尾 256 字节
with open(path, "rb") as f:
    f.seek(-256, 2)
    print(f.read().hex())
```

```bash
# zsteg 的 Ruby/zpng 对中文路径会报 EINVAL：先复制到纯 ASCII 路径
copy "<原图>" "<TOOLS_DIR>/digital-forensics\zsteg\work\img.png"
# LSB / PNG 通道扫描（Tools 包装器已默认加 --no-file）
"<TOOLS_DIR>/digital-forensics\zsteg\zsteg.bat" -a "<TOOLS_DIR>/digital-forensics\zsteg\work\img.png"
# JPEG/音频隐写（无口令先试空口令）
"<TOOLS_DIR>/digital-forensics\steghide\steghide\steghide.exe" info <file.jpg>
"<TOOLS_DIR>/digital-forensics\steghide\steghide\steghide.exe" extract -sf <file.jpg> -p "" -xf "work/<QX>/stego/out.bin"
# 元数据/尾附数据
"<TOOLS_DIR>/digital-forensics\exiftool\ExifTool.exe" -a -u <file>
# 结构检查（zip 伪装）
"D:\Programs\7-Zip\7z.exe" l <file>
# 提取附加在文件尾的 zip（若识别为 zip）
"D:\Programs\7-Zip\7z.exe" x <file> -owork/<QX>/stego
```

## 判断要点

- PNG：`tEXt/iTXt` 块、IHDR 异常、LSB（用 PIL 取像素）
- JPEG：EXIF 注释、文件尾 `FFD9` 后数据
- 音频：MP3 ID3 尾部、频谱（无工具时不要硬猜）
- 多文件拼接：按魔数切分（PK/7z/Rar/PNG）
- 结论要给出字节偏移/字段，不要凭“看起来像”下结论

## 证据纪律

雕刻输出写 `work/<QX>/`；不改原文件；引用偏移与哈希。

## 缺失

无关键 CLI 缺口。复杂音频频谱/盲水印仍需人工工具（Audacity、StegSolve）。

---
name: expert-media
description: 媒体取证。适用于截图/录屏/图片/视频：时长、分辨率、编码、元数据、抽帧、EXIF、OCR。基于 ffprobe/ffmpeg + PIL + ExifTool + tesseract。
---

# 专家：媒体

## 触发条件

- 检材是 `.png/.jpg/.mp4/.mov/.avi`，或题目问截图内容、录屏时长、视频帧

## 工具

- `D:\Programs\ffmpeg\ffmpeg-2025-12-10-git-4f947880bd-essentials_build\bin\ffprobe.exe`
- `...\ffmpeg.exe`
- **ExifTool 13.64**：`<TOOLS_DIR>/digital-forensics\exiftool\ExifTool.exe`
- **tesseract OCR**：`<TOOLS_DIR>/digital-forensics\autopsy\autopsy\Tesseract-OCR\tesseract.exe`
- Python：`PIL`（图片元数据/像素）、`fitz`（PDF 内图片）
- MCP：`mcp__pf-tools__media_info`

## 常用命令

```bash
FF="D:\Programs\ffmpeg\ffmpeg-2025-12-10-git-4f947880bd-essentials_build\bin"
# 媒体信息（JSON）
"$FF\ffprobe.exe" -v quiet -print_format json -show_format -show_streams <file>
# 时长/分辨率速查
"$FF\ffprobe.exe" -v error -show_entries format=duration,size -show_entries stream=width,height,codec_name -of default=nw=1 <file>
# 抽帧到 work（每 5 秒一帧）
"$FF\ffmpeg.exe" -i <video> -vf fps=1/5 work/<QX>/frame_%04d.png -hide_banner -loglevel error
# 元数据/EXIF
"<TOOLS_DIR>/digital-forensics\exiftool\ExifTool.exe" -a -u <file>
# OCR（先抽帧/裁图，再识别；中文用 chi_sim）
"<TOOLS_DIR>/digital-forensics\autopsy\autopsy\Tesseract-OCR\tesseract.exe" <image.png> "work/<QX>/ocr" -l chi_sim+eng
```

```python
from PIL import Image
im = Image.open(path)
print(im.size, im.mode, im.getexif())
```

## 判断要点

- 截图看文件名时间（如 `screencapture_260807114853.png` = 2026-08-07 11:48:53）
- 录屏看时长、分辨率、帧率；抽帧查内容
- 图片隐写：交给 `expert-stego`（zsteg/steghide 已安装）
- OCR 已安装：先抽帧/裁图，再 tesseract；结果落盘并注明识别误差

## 证据纪律

抽帧/转换输出写 `work/<QX>/`；不改原文件；视频结论引用文件名+时间戳。

## 缺失

无关键 CLI 缺口。视频深度分析（码流/容器异常）仍以 ffprobe 初筛为主。

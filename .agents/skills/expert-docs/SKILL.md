---
name: expert-docs
description: 文档取证。适用于 PDF、Office（docx/xlsx/pptx）、压缩包：文本提取、元数据、宏、嵌入对象、附件。
---

# 专家：文档

## 触发条件

- 检材是 PDF/Office/压缩包，或题目问文档内容、作者、宏、附件

## 工具（本机）

- Python：`fitz`（PyMuPDF）、`oletools`（0.60.2）、`zipfile`
- **oledump.py**：`<TOOLS_DIR>/digital-forensics\oledump\oledump.py`（OLE 结构/宏）
- **FileLocator Pro 8.2**：`<TOOLS_DIR>/digital-forensics\FileLocator Pro8.2.2766.x64\FileLocatorPro.exe`（全文索引/GUI）
- **tesseract OCR**：`...\autopsy\autopsy\Tesseract-OCR\tesseract.exe`
- 7z：`D:\Programs\7-Zip\7z.exe`
- disk.py：若文档在镜像内，先 `extract` 到任务目录再解析

## 常用命令

```python
import fitz
doc = fitz.open(path)
print(doc.metadata)
for i, page in enumerate(doc):
    print(i, page.get_text()[:1000])
```

```bash
# Office 宏
python -I -m oletools.olevba <file.docm>
# 压缩包列表/解压到 work
"D:\Programs\7-Zip\7z.exe" l <archive>
"D:\Programs\7-Zip\7z.exe" x <archive> -owork/<QX>/unpacked
```

## 判断要点

- PDF：metadata（author/title/creationDate）、附件（`doc.embfile_names()`）、图片
- Office：`docProps/core.xml` 作者/时间；`vbaProject.bin` 宏
- 压缩包：文件名、时间、密码（先试常见密码，不要暴力破解）
- 文档内嵌可执行文件：7z 解开后交给 `expert-reverse`

## 证据纪律

解包/转换写 `work/<QX>/`；原文不改；引用文档内页码/字段。

## 缺失

Apache Tika、libreoffice CLI。PyMuPDF + oletools 覆盖主流需求。

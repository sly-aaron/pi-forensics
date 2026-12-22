#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""图片载体探测：LSB/位平面/二维码/EXIF/尾附加/原始字符串。

用途：VC 隐藏卷口令、暗号、key、base64 等经常不在图片文本行里，而在：
  - LSB / 位平面（bit0-2）
  - 二维码
  - EXIF/PNG 文本块/注释
  - 图片 EOF 之后的附加数据
  - 原始字节里的 UTF-8/GBK/UTF-16 字符串

用法：
  python -I tools/image_carrier.py --file 1.png --out work/Q21/carrier
  python -I tools/image_carrier.py --file 1.png --json

输出：JSON（候选列表 + 保存的位平面图路径）。
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def ascii_strings(data: bytes, min_len: int = 6, limit: int = 200):
    out = []
    for m in re.finditer(rb"[ -~]{%d,}" % min_len, data):
        s = m.group().decode("latin-1", errors="replace")
        out.append((m.start(), s))
        if len(out) >= limit:
            break
    return out


def utf16_strings(data: bytes, min_len: int = 6, limit: int = 100):
    out = []
    for m in re.finditer(rb"(?:[ -~]\x00){%d,}" % min_len, data):
        s = m.group().decode("utf-16le", errors="replace")
        out.append((m.start(), s))
        if len(out) >= limit:
            break
    return out


def try_decode_text(raw: bytes):
    for enc in ("utf-8", "gbk", "utf-16le"):
        try:
            s = raw.decode(enc)
        except Exception:
            continue
        printable = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
        if s and printable / max(1, len(s)) > 0.9:
            return enc, s
    return None, None


def bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        b = 0
        for j in range(8):
            b = (b << 1) | (bits[i + j] & 1)
        out.append(b)
    return bytes(out)


def extract_lsb(img, outdir: Path, max_bytes: int = 200000):
    """提取 bit0-2 的通道平面，返回候选文本。"""
    try:
        from PIL import Image
    except Exception:
        return []
    rgb = img.convert("RGBA")
    w, h = rgb.size
    px = list(rgb.getdata())
    candidates = []
    chans = {"R": 0, "G": 1, "B": 2, "A": 3}
    for bit in (0, 1, 2):
        for name, idx in chans.items():
            bits = [(p[idx] >> bit) & 1 for p in px]
            data = bits_to_bytes(bits)[:max_bytes]
            # 保存位平面图
            try:
                plane = Image.new("L", (w, h))
                plane.putdata([255 if b else 0 for b in bits])
                pp = outdir / f"bit{bit}_{name}.png"
                plane.save(pp)
            except Exception:
                pp = None
            enc, text = try_decode_text(data)
            if text:
                candidates.append({"method": f"lsb-bit{bit}-{name}", "encoding": enc,
                                   "offset": 0, "text": text[:4000],
                                   "plane": str(pp) if pp else ""})
            # 原始字节里的字符串也扫一遍（LSB 打包后可能仍有 ASCII）
            for off, s in ascii_strings(data, 6, 50):
                if re.search(r"[A-Za-z0-9]{5,}", s):
                    candidates.append({"method": f"lsb-bit{bit}-{name}-ascii",
                                       "encoding": "latin-1", "offset": off, "text": s,
                                       "plane": str(pp) if pp else ""})
    # 通道交织 bit0：R,G,B,A 顺序打包
    bits = []
    for p in px:
        for idx in (0, 1, 2, 3):
            bits.append((p[idx] & 1))
    data = bits_to_bytes(bits)[:max_bytes]
    enc, text = try_decode_text(data)
    if text:
        candidates.append({"method": "lsb-bit0-interleaved", "encoding": enc,
                           "offset": 0, "text": text[:4000]})
    for off, s in ascii_strings(data, 6, 50):
        if re.search(r"[A-Za-z0-9]{5,}", s):
            candidates.append({"method": "lsb-bit0-interleaved-ascii",
                               "encoding": "latin-1", "offset": off, "text": s})
    return candidates


def qr_candidates(path: Path):
    out = []
    try:
        from PIL import Image
        img = Image.open(path)
    except Exception:
        return out
    try:
        from pyzbar.pyzbar import decode as zbar_decode
        for r in zbar_decode(img):
            out.append({"method": "pyzbar", "encoding": "qr",
                        "offset": 0, "text": r.data.decode("utf-8", errors="replace")})
    except Exception:
        pass
    try:
        import cv2
        import numpy as np
        arr = np.array(img.convert("RGB"))
        det = cv2.QRCodeDetector()
        data, _pts, _ = det.detectAndDecode(arr)
        if data:
            out.append({"method": "cv2.QRCodeDetector", "encoding": "qr",
                        "offset": 0, "text": data})
    except Exception:
        pass
    return out


def exif_and_info(path: Path):
    out = []
    try:
        from PIL import Image
        img = Image.open(path)
    except Exception:
        return out
    try:
        ex = img.getexif()
        for k, v in (ex or {}).items():
            sv = str(v)
            if sv and len(sv) < 4000:
                out.append({"method": f"exif-{k}", "encoding": "text", "offset": 0, "text": sv})
    except Exception:
        pass
    for k, v in (img.info or {}).items():
        try:
            sv = v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
        except Exception:
            continue
        if sv and len(sv) < 8000:
            out.append({"method": f"info-{k}", "encoding": "text", "offset": 0, "text": sv})
    return out


def appended_data(path: Path):
    try:
        raw = path.read_bytes()
    except Exception:
        return []
    end = None
    if raw.startswith(b"\x89PNG"):
        i = raw.rfind(b"IEND")
        if i >= 0:
            end = i + 8
    elif raw.startswith(b"\xff\xd8"):
        i = raw.rfind(b"\xff\xd9")
        if i >= 0:
            end = i + 2
    if end is None or end >= len(raw) - 8:
        return []
    tail = raw[end:]
    out = [{"method": "appended", "encoding": "raw",
            "offset": end, "text": tail[:4000].decode("latin-1", errors="replace")}]
    enc, text = try_decode_text(tail[:200000])
    if text:
        out.append({"method": "appended-decoded", "encoding": enc,
                    "offset": end, "text": text[:4000]})
    return out


def raw_strings(path: Path):
    try:
        raw = path.read_bytes()
    except Exception:
        return []
    out = []
    for off, s in ascii_strings(raw, 8, 100):
        out.append({"method": "raw-ascii", "encoding": "latin-1", "offset": off, "text": s})
    for off, s in utf16_strings(raw, 6, 50):
        out.append({"method": "raw-utf16le", "encoding": "utf-16le", "offset": off, "text": s})
    return out


def score(c: dict) -> int:
    text = (c.get("text") or "").casefold()
    s = 0
    for kw in ("password", "passwd", "pass", "pwd", "secret", "hidden", "veracrypt",
               "vc", "key", "口令", "密码", "隐藏", "暗号"):
        if kw in text:
            s += 5
    if 4 <= len(text) <= 200:
        s += 2
    if c.get("method", "").startswith("lsb"):
        s += 2
    if "qr" in c.get("encoding", ""):
        s += 5
    return s


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--out", default=None)
    ap.add_argument("--max", type=int, default=80, help="最多输出候选数")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    path = Path(args.file).resolve()
    if not path.exists():
        print(json.dumps({"ok": False, "error": "file_not_found", "file": str(path)},
                         ensure_ascii=False))
        return 2
    outdir = Path(args.out).resolve() if args.out else path.parent / "carrier"
    outdir.mkdir(parents=True, exist_ok=True)
    try:
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = None
        img = Image.open(path)
    except Exception as e:
        print(json.dumps({"ok": False, "error": f"image_open: {type(e).__name__}: {e}"},
                         ensure_ascii=False))
        return 2
    cands = []
    cands += qr_candidates(path)
    cands += exif_and_info(path)
    cands += appended_data(path)
    cands += extract_lsb(img, outdir, max_bytes=400000)
    cands += raw_strings(path)
    # 去重 + 排序
    seen = set()
    uniq = []
    for c in cands:
        key = (c.get("method"), c.get("text"))
        if key in seen:
            continue
        seen.add(key)
        c["score"] = score(c)
        uniq.append(c)
    uniq.sort(key=lambda x: (-x.get("score", 0), x.get("method", "")))
    uniq = uniq[: args.max]
    report = {"ok": True, "file": str(path), "out": str(outdir),
              "count": len(uniq), "candidates": uniq}
    (outdir / "candidates.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (outdir / "candidates.txt").write_text(
        "\n\n".join(f"## {c['method']} score={c['score']} enc={c.get('encoding')}\n{c['text']}"
                    for c in uniq), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

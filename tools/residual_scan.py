#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""残留配置/关键字扫描：已分配文件 + 删除项 + 目录树。

用途：矿工配置、钱包地址、旧后台配置经常不在“正常文件”里，而在：
  - 删除文件/目录项；
  - 深层 AppData/Temp/Downloads；
  - 文件尾/配置残留；
  - E01 内未分配目录项。

用法：
  python -I tools/residual_scan.py --root work/B2D --keywords xmrig,monero,stratum,wallet
  python -I tools/residual_scan.py --image 检材2.E01 --keywords xmrig,monero --max-file-mb 8
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

DEFAULT_KW = "xmrig,monero,stratum,pool,wallet,miner,config.json,donate"


def search_bytes(data: bytes, kws: list[str], source: str, limit: int):
    low = data.lower()
    out = []
    for kw in kws:
        b = kw.encode("utf-8", errors="ignore").lower()
        if not b:
            continue
        start = 0
        while len(out) < limit:
            i = low.find(b, start)
            if i < 0:
                break
            lo = max(0, i - 120)
            hi = min(len(data), i + len(b) + 160)
            ctx = data[lo:hi].decode("utf-8", errors="replace").replace("\x00", " ")
            out.append({"source": source, "keyword": kw, "offset": i,
                        "context": " ".join(ctx.split())[:320]})
            start = i + len(b)
        if len(out) >= limit:
            break
    return out


def scan_dir(root: Path, kws: list[str], max_file_mb: int, limit: int,
             exclude_suffix: set[str]):
    hits = []
    files = 0
    for p in root.rglob("*"):
        if len(hits) >= limit:
            break
        if not p.is_file():
            continue
        if p.suffix.lower() in exclude_suffix:
            continue
        try:
            size = p.stat().st_size
        except Exception:
            continue
        if size == 0:
            continue
        files += 1
        try:
            data = p.read_bytes()[: max_file_mb * 1024 * 1024]
        except Exception:
            continue
        hits += search_bytes(data, kws, str(p), limit - len(hits))
    return hits, files


def scan_image(image: Path, kws: list[str], max_file_mb: int, limit: int):
    try:
        import pytsk3
    except Exception as e:
        return [], 0, f"pytsk3 unavailable: {e}"
    try:
        img = pytsk3.Img_Info(str(image))
        fs = pytsk3.FS_Info(img)
    except Exception as e:
        return [], 0, f"open image failed: {type(e).__name__}: {e}"
    hits = []
    files = 0
    deleted = 0
    stack = ["/"]
    seen_dirs = set()
    while stack and len(hits) < limit:
        dpath = stack.pop()
        if dpath in seen_dirs:
            continue
        seen_dirs.add(dpath)
        try:
            d = fs.open_dir(path=dpath)
        except Exception:
            continue
        for e in d:
            if len(hits) >= limit:
                break
            try:
                name = e.info.name.name.decode("utf-8", errors="replace")
                meta = e.info.meta
                if not meta:
                    continue
                if meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                    if name not in (".", ".."):
                        stack.append((dpath.rstrip("/") + "/" + name) or "/")
                    continue
                if meta.type != pytsk3.TSK_FS_META_TYPE_REG:
                    continue
                files += 1
                if meta.flags & pytsk3.TSK_FS_META_FLAG_UNALLOC:
                    deleted += 1
                size = int(meta.size or 0)
                if size <= 0:
                    continue
                f = e.as_file()
                data = f.read_random(0, min(size, max_file_mb * 1024 * 1024))
                if not data:
                    continue
                sp = (dpath.rstrip("/") + "/" + name) or ("/" + name)
                hits += search_bytes(data, kws, sp, limit - len(hits))
            except Exception:
                continue
    return hits, files, f"files={files} deleted={deleted}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=None, help="目录树")
    ap.add_argument("--image", default=None, help="磁盘镜像（E01/raw，需 pytsk3）")
    ap.add_argument("--keywords", default=DEFAULT_KW)
    ap.add_argument("--max-file-mb", type=int, default=8)
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--exclude", default=".py,.pyc,.md",
                    help="目录扫描跳过的后缀（默认排除分析脚本自身）")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not args.root and not args.image:
        print(json.dumps({"ok": False, "error": "need --root or --image"}, ensure_ascii=False))
        return 2
    kws = [x.strip() for x in args.keywords.split(",") if x.strip()]
    if args.root:
        root = Path(args.root).resolve()
        if not root.exists():
            print(json.dumps({"ok": False, "error": "root_not_found"}, ensure_ascii=False))
            return 2
        hits, files = scan_dir(root, kws, args.max_file_mb, args.limit,
                               set(x.strip().lower() for x in args.exclude.split(",") if x.strip()))
        meta = f"files={files}"
    else:
        image = Path(args.image).resolve()
        hits, files, meta = scan_image(image, kws, args.max_file_mb, args.limit)
    report = {"ok": True, "keywords": kws, "count": len(hits),
              "meta": meta, "hits": hits,
              "hint": "命中后回读原始文件/偏移，不要只凭关键字猜答案。"}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

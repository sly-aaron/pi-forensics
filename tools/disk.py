#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""π-forensics 磁盘/镜像只读工具（E01 / raw / NTFS / ext / FAT）。

基于 dissect.target（纯 Python，支持 E01、分区、文件系统）。
所有操作只读；extract 只允许写到任务目录（拒绝写入检材目录）。

用法：
  python -I tools/disk.py info   <image>
  python -I tools/disk.py ls     <image> <path> [--limit 200]
  python -I tools/disk.py cat    <image> <path> [--max-bytes 20000] [--hex]
  python -I tools/disk.py hash   <image> <path>
  python -I tools/disk.py stat   <image> <path>
  python -I tools/disk.py find   <image> <pattern> [--path /] [--limit 200]
  python -I tools/disk.py grep   <image> <path> <pattern> [--limit 100]
  python -I tools/disk.py plugin <image> <plugin>
  python -I tools/disk.py extract <image> <path> --out <file>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from pybackend import FastImage  # noqa: E402
except Exception:
    FastImage = None
try:
    from lcbackend import LCImage  # noqa: E402
except Exception:
    LCImage = None

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_ROOT = Path(os.environ.get("PF_EVIDENCE_ROOT") or "/path/to/evidence")
TASK_ROOT = Path(os.environ.get("PF_TASK_ROOT") or (_PROJECT_ROOT / "tasks"))


def try_fast(args):
    """按格式与 --backend 选择读取后端。auto: E01/VMDK/VHDX→lovelycarve，raw→fast。"""
    b = getattr(args, "backend", "auto")
    if b == "dissect":
        return None
    if b in ("auto", "lovelycarve", "fast"):
        suffix = Path(args.image).suffix.lower()
        prefer_lc = suffix in (".e01", ".ewf", ".ex01", ".vmdk", ".vhd", ".vhdx")
        order = ["lovelycarve", "fast"] if prefer_lc else ["fast", "lovelycarve"]
        if b in ("lovelycarve", "fast"):
            order = [b]
        for name in order:
            try:
                if name == "lovelycarve":
                    if LCImage is None:
                        raise RuntimeError("lovelycarve backend unavailable")
                    return LCImage(args.image)
                if FastImage is None:
                    raise RuntimeError("pytsk3 fast backend unavailable")
                return FastImage(args.image)
            except Exception:
                if b == name:
                    raise
    return None


def normalize_image_path(p: str) -> str:
    """兼容 Git Bash 的路径转换：python -> /etc/x。"""
    s = str(p).replace("\\", "/")
    if len(s) > 2 and s[1] == ":":
        for marker in ("/etc/", "/var/", "/home/", "/root/", "/tmp/", "/opt/",
                       "/usr/", "/bin/", "/sbin/", "/boot/", "/dev/", "/proc/"):
            i = s.find(marker)
            if i > 1:
                return s[i:]
    return p


def out(obj):
    print(json.dumps(obj, ensure_ascii=False, indent=2))


def open_target(image: str):
    from dissect.target import Target
    return Target.open(str(image))


def is_under(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except Exception:
        return False


def cmd_info(args):
    t = open_target(args.image)
    vols = []
    for v in t.volumes:
        vols.append({"name": getattr(v, "name", ""), "size": getattr(v, "size", None)})
    fs = [{"type": f.__class__.__name__, "root": str(f)} for f in t.filesystems]
    out({"image": args.image, "os": str(t.os), "hostname": str(t.hostname),
         "volumes": vols, "filesystems": fs})


def cmd_ls(args):
    fi = try_fast(args)
    if fi:
        rows = fi.listdir(normalize_image_path(args.path), args.limit)
        out({"image": args.image, "path": args.path, "count": len(rows), "entries": rows,
             "backend": getattr(fi, "kind", "fast")})
        return
    t = open_target(args.image)
    p = t.fs.path(normalize_image_path(args.path))
    if not p.exists():
        out({"error": "路径不存在", "path": args.path})
        return
    rows = []
    for i, e in enumerate(p.iterdir()):
        if i >= args.limit:
            break
        try:
            st = e.stat()
            rows.append({"name": e.name, "dir": e.is_dir(), "size": st.st_size,
                         "mtime": getattr(st, "st_mtime", None)})
        except Exception:
            rows.append({"name": e.name, "error": "stat_failed"})
    out({"image": args.image, "path": args.path, "count": len(rows), "entries": rows})


def read_bytes(p, max_bytes: int) -> bytes:
    with p.open("rb") as f:
        return f.read(max_bytes)


def cmd_cat(args):
    fi = try_fast(args)
    if fi:
        p = normalize_image_path(args.path)
        try:
            st = fi.stat(p)
        except Exception:
            out({"error": "文件不存在或为目录", "path": args.path})
            return
        data = fi.read(p, args.max_bytes)
        if args.hex:
            out({"path": args.path, "size": st.get("size", 0), "hex": data.hex(), "backend": getattr(fi, "kind", "fast")})
            return
        try:
            text = data.decode("utf-8")
            out({"path": args.path, "size": st.get("size", 0), "text": text,
                 "truncated": st.get("size", 0) > len(data), "backend": getattr(fi, "kind", "fast")})
        except UnicodeDecodeError:
            out({"path": args.path, "size": st.get("size", 0), "hex": data[:512].hex(),
                 "note": "非 UTF-8 文本，返回前 512 字节 hex", "backend": getattr(fi, "kind", "fast")})
        return
    t = open_target(args.image)
    p = t.fs.path(normalize_image_path(args.path))
    if not p.exists() or p.is_dir():
        out({"error": "文件不存在或为目录", "path": args.path})
        return
    data = read_bytes(p, args.max_bytes)
    if args.hex:
        out({"path": args.path, "size": p.stat().st_size, "hex": data.hex()})
        return
    try:
        text = data.decode("utf-8")
        out({"path": args.path, "size": p.stat().st_size, "text": text, "truncated": p.stat().st_size > len(data)})
    except UnicodeDecodeError:
        out({"path": args.path, "size": p.stat().st_size, "hex": data[:512].hex(),
             "note": "非 UTF-8 文本，返回前 512 字节 hex"})


def cmd_hash(args):
    fi = try_fast(args)
    if fi:
        p = normalize_image_path(args.path)
        try:
            r = fi.hash(p)
        except Exception:
            out({"error": "文件不存在或为目录", "path": args.path})
            return
        r["backend"] = "fast"
        out(r)
        return
    t = open_target(args.image)
    p = t.fs.path(normalize_image_path(args.path))
    if not p.exists() or p.is_dir():
        out({"error": "文件不存在或为目录", "path": args.path})
        return
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    out({"path": args.path, "size": p.stat().st_size, "sha256": h.hexdigest()})


def cmd_stat(args):
    fi = try_fast(args)
    if fi:
        try:
            r = fi.stat(normalize_image_path(args.path))
            r["backend"] = "fast"
            out(r)
        except Exception:
            out({"error": "路径不存在", "path": args.path})
        return
    t = open_target(args.image)
    p = t.fs.path(normalize_image_path(args.path))
    if not p.exists():
        out({"error": "路径不存在", "path": args.path})
        return
    st = p.stat()
    out({"path": args.path, "is_dir": p.is_dir(), "is_file": p.is_file(),
         "size": st.st_size, "mtime": getattr(st, "st_mtime", None),
         "atime": getattr(st, "st_atime", None), "ctime": getattr(st, "st_ctime", None)})


def cmd_find(args):
    fi = try_fast(args)
    if fi:
        hits = fi.find(args.pattern, normalize_image_path(args.path), args.limit)
        out({"image": args.image, "pattern": args.pattern, "count": len(hits),
             "hits": hits, "backend": getattr(fi, "kind", "fast")})
        return
    t = open_target(args.image)
    base = t.fs.path(normalize_image_path(args.path))
    hits = []
    pat = args.pattern.lower()
    for root, dirs, files in walk(base, args.limit * 4):
        for name in files:
            if pat in name.lower():
                hits.append(str(Path(root.replace("\\", "/")) / name))
                if len(hits) >= args.limit:
                    break
        if len(hits) >= args.limit:
            break
    out({"image": args.image, "pattern": args.pattern, "count": len(hits), "hits": hits})


def walk(base, limit):
    stack = [(str(base), 0)]
    seen = 0
    while stack and seen < limit:
        cur, depth = stack.pop()
        try:
            entries = list(Path(cur).iterdir())
        except Exception:
            continue
        dirs, files = [], []
        for e in entries:
            seen += 1
            if seen > limit:
                break
            try:
                if e.is_dir():
                    dirs.append(e.name)
                else:
                    files.append(e.name)
            except Exception:
                pass
        yield cur.replace("\\", "/"), dirs, files
        for d in dirs:
            if depth < 8:
                stack.append((str(Path(cur) / d), depth + 1))


def cmd_grep(args):
    fi = try_fast(args)
    if fi:
        try:
            hits = fi.grep(normalize_image_path(args.path), args.pattern, args.limit)
        except Exception as e:
            out({"error": f"{type(e).__name__}: {e}"})
            return
        out({"path": args.path, "pattern": args.pattern, "count": len(hits),
             "hits": hits, "backend": getattr(fi, "kind", "fast")})
        return
    t = open_target(args.image)
    p = t.fs.path(normalize_image_path(args.path))
    if not p.exists() or p.is_dir():
        out({"error": "文件不存在或为目录", "path": args.path})
        return
    hits = []
    import re
    rgx = re.compile(args.pattern, re.I)
    try:
        with p.open("r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                if rgx.search(line):
                    hits.append({"line": i, "text": line.rstrip()[:300]})
                    if len(hits) >= args.limit:
                        break
    except Exception as e:
        out({"error": f"{type(e).__name__}: {e}"})
        return
    out({"path": args.path, "pattern": args.pattern, "count": len(hits), "hits": hits})


def ser_record(r):
    if isinstance(r, (str, int, float, bool)) or r is None:
        return r
    d = {}
    for k in dir(r):
        if k.startswith("_"):
            continue
        try:
            v = getattr(r, k)
            if callable(v) or k in ("index",):
                continue
            d[k] = str(v)
        except Exception:
            pass
        if len(d) >= 15:
            break
    return d or str(r)


def cmd_plugin(args):
    t = open_target(args.image)
    fn = getattr(t, args.plugin, None)
    if not callable(fn):
        out({"error": f"插件不可用：{args.plugin}"})
        return
    try:
        res = fn()
        if isinstance(res, dict):
            data = {str(k): str(v) for k, v in res.items()}
        else:
            try:
                items = list(res)
            except TypeError:
                items = [res]
            data = [ser_record(r) for r in items[:200]]
        out({"plugin": args.plugin, "count": len(data) if isinstance(data, list) else 1, "result": data})
    except Exception as e:
        out({"plugin": args.plugin, "error": f"{type(e).__name__}: {e}"})


def cmd_extract(args):
    dest = Path(args.out).resolve()
    if is_under(dest, EVIDENCE_ROOT):
        out({"error": "拒绝写入检材目录", "out": str(dest)})
        return
    if not is_under(dest, TASK_ROOT):
        out({"error": "extract 只允许写入任务目录（pi-forensics/tasks）", "out": str(dest)})
        return
    fi = try_fast(args)
    if fi:
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            r = fi.extract(normalize_image_path(args.path), str(dest))
        except Exception as e:
            out({"error": f"{type(e).__name__}: {e}"})
            return
        r["backend"] = "fast"
        out(r)
        return
    t = open_target(args.image)
    p = t.fs.path(normalize_image_path(args.path))
    if not p.exists() or p.is_dir():
        out({"error": "文件不存在或为目录", "path": args.path})
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    n = 0
    with p.open("rb") as src, open(dest, "wb") as dst:
        while True:
            chunk = src.read(1024 * 1024)
            if not chunk:
                break
            dst.write(chunk)
            h.update(chunk)
            n += len(chunk)
    out({"path": args.path, "out": str(dest), "bytes": n, "sha256": h.hexdigest()})


def cmd_bench(args):
    import subprocess
    import time
    rows = {}
    for backend in ("lovelycarve", "fast", "dissect"):
        rows[backend] = {}
        for cmd, extra in [("ls", ["/"]), ("cat", [args.path, "--max-bytes", "2000"]),
                           ("hash", [args.path])]:
            t0 = time.time()
            p = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), cmd,
                                args.image, *extra, "--backend", backend],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=600)
            rows[backend][cmd] = round(time.time() - t0, 3)
            rows[backend][cmd + "_ok"] = (p.returncode == 0 and '"error"' not in (p.stdout or ""))
    sums = {b: sum(v.get(k, 999) for k in ("ls", "cat", "hash")) for b, v in rows.items()}
    best = min(sums, key=sums.get)
    out({"image": args.image, "path": args.path, "bench": rows, "recommend": best})


def build_parser():
    ap = argparse.ArgumentParser(description="π-forensics 磁盘/镜像只读工具")
    sub = ap.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--backend", choices=["auto", "lovelycarve", "fast", "dissect"], default="auto",
                        help="auto=lovelycarve→fast→dissect")

    p = sub.add_parser("info", parents=[common]); p.add_argument("image"); p.set_defaults(func=cmd_info)
    p = sub.add_parser("ls", parents=[common]); p.add_argument("image"); p.add_argument("path"); p.add_argument("--limit", type=int, default=200); p.set_defaults(func=cmd_ls)
    p = sub.add_parser("cat", parents=[common]); p.add_argument("image"); p.add_argument("path"); p.add_argument("--max-bytes", type=int, default=20000); p.add_argument("--hex", action="store_true"); p.set_defaults(func=cmd_cat)
    p = sub.add_parser("hash", parents=[common]); p.add_argument("image"); p.add_argument("path"); p.set_defaults(func=cmd_hash)
    p = sub.add_parser("stat", parents=[common]); p.add_argument("image"); p.add_argument("path"); p.set_defaults(func=cmd_stat)
    p = sub.add_parser("find", parents=[common]); p.add_argument("image"); p.add_argument("pattern"); p.add_argument("--path", default="/"); p.add_argument("--limit", type=int, default=200); p.set_defaults(func=cmd_find)
    p = sub.add_parser("grep", parents=[common]); p.add_argument("image"); p.add_argument("path"); p.add_argument("pattern"); p.add_argument("--limit", type=int, default=100); p.set_defaults(func=cmd_grep)
    p = sub.add_parser("plugin", parents=[common]); p.add_argument("image"); p.add_argument("plugin"); p.set_defaults(func=cmd_plugin)
    p = sub.add_parser("extract", parents=[common]); p.add_argument("image"); p.add_argument("path"); p.add_argument("--out", required=True); p.set_defaults(func=cmd_extract)
    p = sub.add_parser("bench", parents=[common]); p.add_argument("image"); p.add_argument("--path", default="/etc/os-release"); p.set_defaults(func=cmd_bench)
    return ap


def main():
    ap = build_parser()
    args = ap.parse_args()
    try:
        args.func(args)
    except Exception as e:
        out({"error": f"{type(e).__name__}: {e}"})
        sys.exit(1)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
readpst WSL 包装器。

Windows 本机没有 readpst；WSL Kali 已内置 /usr/bin/readpst。
本脚本把 Windows 路径转换为 /mnt/<drive>/...，在 WSL 内执行 readpst，
输出仍写回 Windows 目录。

用法：
  python -I tools/readpst_wsl.py --pst "E:\\case\\mail.pst" --out work/Q1/mail
  python -I tools/readpst_wsl.py --version
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def to_wsl(path: str) -> str:
    p = Path(path).resolve()
    s = p.as_posix()
    m = re.match(r"^([A-Za-z]):/(.*)$", s)
    if m:
        return f"/mnt/{m.group(1).lower()}/{m.group(2)}"
    if s.startswith("//"):
        raise ValueError(f"UNC 路径暂不支持：{path}")
    return s


def run(cmd: list[str], timeout: int = 3600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def main() -> None:
    ap = argparse.ArgumentParser(description="readpst WSL wrapper")
    ap.add_argument("--pst", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args()

    if args.version:
        try:
            r = run(["wsl", "-e", "readpst", "-V"], timeout=30)
            print((r.stdout or r.stderr).strip()[:500])
            return
        except Exception as e:
            print(json.dumps({"error": f"{type(e).__name__}: {e}"}, ensure_ascii=False))
            raise SystemExit(2)

    if not args.pst or not args.out:
        ap.error("需要 --pst 和 --out")
    pst = Path(args.pst).resolve()
    out = Path(args.out).resolve()
    if not pst.exists():
        print(json.dumps({"error": f"PST 不存在：{pst}"}, ensure_ascii=False))
        raise SystemExit(2)
    out.mkdir(parents=True, exist_ok=True)
    try:
        wsl_pst = to_wsl(str(pst))
        wsl_out = to_wsl(str(out))
        r = run(["wsl", "-e", "readpst", "-o", wsl_out, "-r", wsl_pst],
                timeout=args.timeout)
        files = [str(p.relative_to(out)) for p in sorted(out.rglob("*")) if p.is_file()]
        result = {
            "pst": str(pst),
            "out": str(out),
            "returncode": r.returncode,
            "files": len(files),
            "sample": files[:20],
            "stdout": (r.stdout or "")[-2000:],
            "stderr": (r.stderr or "")[-2000:],
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if r.returncode != 0:
            raise SystemExit(2)
    except Exception as e:
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}, ensure_ascii=False))
        raise SystemExit(2)


if __name__ == "__main__":
    main()

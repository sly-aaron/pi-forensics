#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
readpst 跨平台包装器（Linux / macOS 原生直调；Windows 自动经 WSL 调用）。

用法：
  python3 -I tools/readpst_wsl.py --pst "/path/to/mail.pst" --out work/Q1/mail
  python3 -I tools/readpst_wsl.py --version
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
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


def _readpst_cmd(args: list[str]) -> list[str]:
    if os.name == "nt":
        return ["wsl", "-e", "readpst"] + args
    exe = shutil.which("readpst") or "readpst"
    return [exe] + args


def run(cmd: list[str], timeout: int = 3600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def main() -> None:
    ap = argparse.ArgumentParser(description="readpst cross-platform wrapper")
    ap.add_argument("--pst", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--timeout", type=int, default=3600)
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args()

    if args.version:
        try:
            r = run(_readpst_cmd(["-V"]), timeout=30)
            print((r.stdout or r.stderr).strip()[:500])
            if r.returncode != 0:
                raise SystemExit(r.returncode)
            return
        except SystemExit:
            raise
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
        if os.name == "nt":
            target_pst = to_wsl(str(pst))
            target_out = to_wsl(str(out))
        else:
            target_pst = str(pst)
            target_out = str(out)
        r = run(_readpst_cmd(["-o", target_out, "-r", target_pst]),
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
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}, ensure_ascii=False))
        raise SystemExit(2)


if __name__ == "__main__":
    main()

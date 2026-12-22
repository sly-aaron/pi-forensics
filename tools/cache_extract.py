"""Extract one file from an evidence image into a shared cache, once.

Usage:
  python -I tools/cache_extract.py --image <e01> --path "/Windows/System32/config/SOFTWARE" \
      --out-dir case-map/cache/IMG-WIN-01

The helper is intentionally small: workers use it for hives/evtx/logs that would
otherwise be opened repeatedly. It is read-only on the evidence.
"""

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

from dissect.target import Target

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def pick_fs(target):
    mounts = getattr(target.fs, "mounts", {}) or {}
    for key in ("c:", "sysvol"):
        if key in mounts:
            return mounts[key]
    if mounts:
        return next(iter(mounts.values()))
    return target.fs


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--image", required=True)
    p.add_argument("--path", required=True)
    p.add_argument("--out-dir", required=True)
    p.add_argument("--name", default=None)
    p.add_argument("--force", action="store_true")
    args = p.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    name = args.name or Path(args.path.replace("\\", "/")).name
    dest = out_dir / name
    lock = out_dir / f".{name}.lock"

    if dest.exists() and not args.force:
        data = dest.read_bytes()
        print(json.dumps({"cached": True, "path": str(dest), "size": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()}, ensure_ascii=False))
        return

    # 简单文件锁：避免两个 worker 同时解压同一个大文件。
    got = False
    for _ in range(120):
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            got = True
            break
        except FileExistsError:
            if dest.exists() and not args.force:
                break
            time.sleep(0.5)
    try:
        if dest.exists() and not args.force:
            data = dest.read_bytes()
            print(json.dumps({"cached": True, "path": str(dest), "size": len(data),
                              "sha256": hashlib.sha256(data).hexdigest()}, ensure_ascii=False))
            return
        target = Target.open(args.image)
        fs = pick_fs(target)
        with fs.open(args.path) as fh:
            data = fh.read()
        dest.write_bytes(data)
        print(json.dumps({"cached": False, "path": str(dest), "size": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()}, ensure_ascii=False))
    finally:
        if got:
            try:
                lock.unlink()
            except OSError:
                pass


if __name__ == "__main__":
    main()

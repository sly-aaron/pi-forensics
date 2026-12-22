#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VeraCrypt 安全启动器：用 argv 列表直接启动，避免 bash/msys 破坏全角密码。

背景：
  Git Bash 直接把 `/p "JHTJ！@#￥A313"` 传给 VeraCrypt.exe 时，msys 的
  Windows 参数转换可能把全角字符/特殊符号传坏，VeraCrypt 报
  “解析命令行时出错”。Python 的 subprocess 用 CreateProcessW + argv
  列表可以正确传递 Unicode。

用法：
  python -I tools/vc_mount.py --volume <vc文件> --letter V --password "密码"
  python -I tools/vc_mount.py --volume <vc文件> --letter V --password-file pw.txt
  python -I tools/vc_mount.py --dismount V

输出：单行 JSON（不包含密码）。
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATHS = ROOT / "config" / "tool_paths.json"


def vc_exe() -> str:
    candidates = []
    try:
        data = json.loads(PATHS.read_text(encoding="utf-8"))
        p = (data.get("paths") or {}).get("veracrypt")
        if p:
            candidates.append(str(p))
    except Exception:
        pass
    candidates += [
        r"C:\Program Files\VeraCrypt\VeraCrypt.exe",
        r"lovelycarve-cli",
    ]
    for c in candidates:
        if c and os.path.exists(c):
            return c
    raise SystemExit("VeraCrypt.exe not found; set config/tool_paths.json paths.veracrypt")


def drive_exists(letter: str) -> bool:
    return os.path.exists(f"{letter.rstrip(':').upper()}:\\")


def mount(args) -> int:
    exe = vc_exe()
    volume = str(Path(args.volume).resolve())
    letter = args.letter.rstrip(":").upper()
    if not os.path.exists(volume):
        print(json.dumps({"ok": False, "error": "volume_not_found", "volume": volume},
                         ensure_ascii=False))
        return 2
    if drive_exists(letter):
        print(json.dumps({"ok": False, "error": "letter_in_use", "letter": letter},
                         ensure_ascii=False))
        return 2
    password = args.password
    if args.password_file:
        password = Path(args.password_file).read_text(encoding="utf-8").rstrip("\r\n")
    if password is None:
        print(json.dumps({"ok": False, "error": "password_required"}, ensure_ascii=False))
        return 2
    cmd = [exe, "/v", volume, "/l", letter, "/p", password]
    if args.keyfile:
        cmd += ["/k", str(Path(args.keyfile).resolve())]
    if args.pim:
        cmd += ["/pim", str(args.pim)]
    if args.hash:
        cmd += ["/hash", str(args.hash)]
    if not args.writable:
        cmd += ["/m", "ro"]
    cmd += ["/q", "/s"]
    t0 = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    mounted = False
    while time.time() - t0 < args.timeout:
        if drive_exists(letter):
            mounted = True
            break
        if proc.poll() is not None:
            break
        time.sleep(0.5)
    out = b""
    if mounted:
        # 给驱动/文件系统一点时间就绪
        time.sleep(1.0)
        if proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
        print(json.dumps({"ok": True, "letter": letter, "volume": volume,
                          "readonly": not args.writable,
                          "elapsed_s": round(time.time() - t0, 1)}, ensure_ascii=False))
        return 0
    if proc.poll() is None:
        proc.kill()
    try:
        out = proc.communicate(timeout=5)[0] or b""
    except Exception:
        pass
    text = out.decode("utf-8", errors="replace").strip()[:500]
    print(json.dumps({"ok": False, "error": "mount_failed", "letter": letter,
                      "volume": volume, "rc": proc.returncode,
                      "elapsed_s": round(time.time() - t0, 1),
                      "hint": "wrong password, hidden-volume password mismatch, "
                              "or VeraCrypt dialog blocked; check with --writable/--pim",
                      "output": text}, ensure_ascii=False))
    return 3


def dismount(args) -> int:
    exe = vc_exe()
    letter = args.dismount.rstrip(":").upper()
    t0 = time.time()
    proc = subprocess.Popen([exe, "/d", letter, "/f", "/q", "/s"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    while time.time() - t0 < args.timeout:
        if not drive_exists(letter):
            print(json.dumps({"ok": True, "letter": letter,
                              "elapsed_s": round(time.time() - t0, 1)},
                             ensure_ascii=False))
            return 0
        if proc.poll() is not None and time.time() - t0 > 3:
            break
        time.sleep(0.5)
    if proc.poll() is None:
        proc.kill()
    print(json.dumps({"ok": False, "error": "dismount_failed", "letter": letter,
                      "still_mounted": drive_exists(letter)}, ensure_ascii=False))
    return 3


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--volume", default=None)
    ap.add_argument("--letter", default="V")
    ap.add_argument("--password", default=None)
    ap.add_argument("--password-file", default=None)
    ap.add_argument("--keyfile", default=None)
    ap.add_argument("--pim", default=None)
    ap.add_argument("--hash", default=None)
    ap.add_argument("--writable", action="store_true")
    ap.add_argument("--timeout", type=int, default=25)
    ap.add_argument("--dismount", default=None)
    args = ap.parse_args()
    if args.dismount:
        return dismount(args)
    if not args.volume:
        print(json.dumps({"ok": False, "error": "volume_required"}, ensure_ascii=False))
        return 2
    return mount(args)


if __name__ == "__main__":
    raise SystemExit(main())

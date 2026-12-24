#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VeraCrypt 跨平台安全启动器（Windows / Linux / macOS）：用 argv 列表直接启动，
避免 bash/msys 破坏全角密码或特殊字符。

用法：
  Windows:
    python -I tools/vc_mount.py --volume <vc文件> --letter V --password "密码"
    python -I tools/vc_mount.py --dismount V
  Linux / macOS:
    python3 -I tools/vc_mount.py --volume <vc文件> --mount-point /tmp/vc_V --password "密码"
    python3 -I tools/vc_mount.py --volume <vc文件> --letter V --password "密码"  (自动映射临时挂载目录)
    python3 -I tools/vc_mount.py --dismount /tmp/vc_V   (或 --dismount V)

输出：单行 JSON（不包含密码）。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATHS = ROOT / "config" / "tool_paths.json"


def vc_exe() -> str:
    candidates: list[str] = []
    try:
        data = json.loads(PATHS.read_text(encoding="utf-8-sig"))
        p = (data.get("paths") or {}).get("veracrypt")
        if p:
            candidates.append(str(p))
    except Exception:
        pass
    which_vc = shutil.which("veracrypt") or shutil.which("VeraCrypt")
    if which_vc and (os.name == "nt" or not which_vc.startswith("/mnt/")):
        candidates.append(which_vc)
    if os.name == "nt":
        candidates += [
            r"C:\Program Files\VeraCrypt\VeraCrypt.exe",
            r"C:\Program Files (x86)\VeraCrypt\VeraCrypt.exe",
        ]
    elif sys.platform == "darwin":
        candidates += [
            "/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt",
            "/usr/local/bin/veracrypt",
            "/opt/homebrew/bin/veracrypt",
        ]
    else:
        candidates += [
            "/usr/bin/veracrypt",
            "/usr/local/bin/veracrypt",
        ]
    for c in candidates:
        if not c:
            continue
        if os.path.exists(c):
            return c
        w = shutil.which(c)
        if w and (os.name == "nt" or not w.startswith("/mnt/")):
            return w
    raise SystemExit("veracrypt not found; install VeraCrypt or set config/tool_paths.json paths.veracrypt")


def drive_exists(letter: str) -> bool:
    return os.path.exists(f"{letter.rstrip(':').upper()}:\\")


def posix_mount_dir(args) -> Path:
    mp = getattr(args, "mount_point", None)
    if mp:
        return Path(mp).expanduser().resolve()
    letter = (getattr(args, "letter", None) or "V").rstrip(":").upper()
    return Path(tempfile.gettempdir()) / f"pf-vc-{letter}"


def posix_dismount_target(value: str) -> str:
    v = str(value).strip()
    if len(v.rstrip(":")) == 1 and v.rstrip(":").isalpha():
        return str(Path(tempfile.gettempdir()) / f"pf-vc-{v.rstrip(':').upper()}")
    return str(Path(v).expanduser().resolve())


def mount_posix(args) -> int:
    exe = vc_exe()
    volume = str(Path(args.volume).expanduser().resolve())
    if not os.path.exists(volume):
        print(json.dumps({"ok": False, "error": "volume_not_found", "volume": volume},
                         ensure_ascii=False))
        return 2
    mp = posix_mount_dir(args)
    if os.path.ismount(mp):
        print(json.dumps({"ok": False, "error": "mount_point_in_use", "mount_point": str(mp)},
                         ensure_ascii=False))
        return 2
    mp.mkdir(parents=True, exist_ok=True)
    password = args.password
    if args.password_file:
        password = Path(args.password_file).read_text(encoding="utf-8").rstrip("\r\n")
    if password is None:
        print(json.dumps({"ok": False, "error": "password_required"}, ensure_ascii=False))
        return 2
    cmd = [exe, "--text", "--non-interactive", "--mount", volume, str(mp),
           f"--password={password}"]
    if args.keyfile:
        cmd.append(f"--keyfiles={Path(args.keyfile).expanduser().resolve()}")
    else:
        cmd.append("--keyfiles=")
    if args.pim:
        cmd.append(f"--pim={args.pim}")
    else:
        cmd.append("--pim=0")
    if args.hash:
        cmd.append(f"--hash={args.hash}")
    cmd.append("--protect-hidden=no")
    if not args.writable:
        cmd.append("--mount-options=ro")
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print(json.dumps({"ok": False, "error": "mount_timeout", "mount_point": str(mp),
                          "volume": volume, "elapsed_s": round(time.time() - t0, 1)},
                         ensure_ascii=False))
        return 3
    text = (proc.stdout or b"").decode("utf-8", errors="replace").strip()[:500]
    if proc.returncode == 0 and (os.path.ismount(mp) or any(mp.iterdir())):
        print(json.dumps({"ok": True, "mount_point": str(mp), "letter": args.letter,
                          "volume": volume, "readonly": not args.writable,
                          "elapsed_s": round(time.time() - t0, 1)}, ensure_ascii=False))
        return 0
    print(json.dumps({"ok": False, "error": "mount_failed", "mount_point": str(mp),
                      "volume": volume, "rc": proc.returncode,
                      "elapsed_s": round(time.time() - t0, 1),
                      "hint": "wrong password, hidden-volume password mismatch, missing FUSE/sudo, "
                              "or VeraCrypt error; check with --writable/--pim",
                      "output": text}, ensure_ascii=False))
    return 3


def dismount_posix(args) -> int:
    exe = vc_exe()
    target = posix_dismount_target(args.dismount)
    t0 = time.time()
    cmd = [exe, "--text", "--non-interactive", "--dismount", target, "--force"]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=args.timeout)
    except subprocess.TimeoutExpired:
        print(json.dumps({"ok": False, "error": "dismount_timeout", "mount_point": target},
                         ensure_ascii=False))
        return 3
    if proc.returncode == 0 and not os.path.ismount(target):
        print(json.dumps({"ok": True, "mount_point": target,
                          "elapsed_s": round(time.time() - t0, 1)}, ensure_ascii=False))
        return 0
    text = (proc.stdout or b"").decode("utf-8", errors="replace").strip()[:500]
    print(json.dumps({"ok": False, "error": "dismount_failed", "mount_point": target,
                      "still_mounted": os.path.ismount(target), "output": text},
                     ensure_ascii=False))
    return 3


def mount(args) -> int:
    if os.name != "nt":
        return mount_posix(args)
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
    if os.name != "nt":
        return dismount_posix(args)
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
    ap.add_argument("--mount-point", default=None)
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

#!/usr/bin/env python3
"""Portable launcher for pi-forensics (GUI + controller in one onedir app)."""

import os
import sys
from pathlib import Path


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    frozen = bool(getattr(sys, "frozen", False))
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent)) if frozen \
        else Path(__file__).resolve().parent.parent
    app_root = Path(sys.executable).resolve().parent if frozen else base
    os.environ.setdefault("PI_FORENSICS_ROOT", str(app_root))
    sys.path.insert(0, str(base))
    sys.path.insert(0, str(base / "ctl"))

    args = sys.argv[1:]
    # Accept the source-mode GUI invocation too:
    #   exe -X utf8 -I <...>/forensics_ctl.py <command> ...
    # In frozen mode these interpreter flags have no meaning; strip them and
    # dispatch to the embedded controller.
    while args and args[0] in ("-X", "-E", "-s", "-B"):
        args = args[2:] if args[0] == "-X" and len(args) > 1 else args[1:]
    if args and args[0] == "-I":
        args = args[1:]
    is_ctl = bool(args and (args[0] == "--ctl" or args[0].endswith("forensics_ctl.py")))
    if is_ctl:
        if args[0] == "--ctl":
            args = args[1:]
        else:
            args = args[1:]  # drop the script path
        sys.argv = [sys.argv[0]] + args
        import forensics_ctl
        forensics_ctl.main()
        return

    # GUI mode: always use the task root beside the executable.
    os.chdir(app_root)
    (app_root / "tasks").mkdir(exist_ok=True)
    from gui.server import main as gui_main
    gui_main()


if __name__ == "__main__":
    main()

"""Build the portable onedir EXE + zip (demo tasks only, no real evidence)."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "pi-forensics"
EXPORTS = ROOT / "exports"
STAGE = EXPORTS / "pi-forensics-portable-stage"
DATE_TAG = datetime.now().strftime("%Y%m%d")
ZIP = EXPORTS / f"pi-forensics-portable-{DATE_TAG}.zip"
DEMO_TASKS = ["sandbox", "sandbox-agent"]
STRIP_DIRS = {"logs", "sessions", "work", "jobs", "consult", "__pycache__"}
STRIP_FILES = {"gui-test.log"}


def clean_tree(path: Path) -> None:
    for d in list(path.rglob("*")):
        if d.is_dir() and d.name in STRIP_DIRS:
            shutil.rmtree(d, ignore_errors=True)
    for f in list(path.rglob("*")):
        if f.is_file() and (f.name in STRIP_FILES or f.suffix in {".pyc", ".pyo", ".log"}):
            f.unlink(missing_ok=True)


def build_exe() -> None:
    if os.name == "nt":
        pyinstaller = Path(sys.executable).parent / "Scripts" / "pyinstaller.exe"
    else:
        pyinstaller = Path(sys.executable).parent / "pyinstaller"
    cmd = [str(pyinstaller) if pyinstaller.exists() else "pyinstaller",
           "--noconfirm", "--clean", str(ROOT / "packaging" / "pi_forensics.spec")]
    print("[build]", " ".join(cmd))
    subprocess.run(cmd, cwd=str(ROOT), check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args()
    if not args.skip_build:
        build_exe()
    if not DIST.exists():
        raise SystemExit(f"missing build output: {DIST}")

    if STAGE.exists():
        shutil.rmtree(STAGE)
    STAGE.mkdir(parents=True)
    shutil.copytree(DIST, STAGE / "pi-forensics")
    for name in ("README.md", "README.txt", "STATUS.md"):
        src = ROOT / name
        if src.exists():
            shutil.copy2(src, STAGE / "pi-forensics" / name)

    tasks_dst = STAGE / "pi-forensics" / "tasks"
    tasks_dst.mkdir(exist_ok=True)
    for name in DEMO_TASKS:
        src = ROOT / "tasks" / name
        if src.exists():
            shutil.copytree(src, tasks_dst / name, dirs_exist_ok=True)

    app = STAGE / "pi-forensics"
    clean_tree(app)
    if os.name == "nt":
        (app / "start-gui.bat").write_text(
            "@echo off\r\n"
            "cd /d \"%~dp0\"\r\n"
            "start \"\" pi-forensics.exe --port 8765\r\n"
            "timeout /t 2 >nul\r\n"
            "start http://127.0.0.1:8765/\r\n",
            encoding="utf-8",
        )
    else:
        sh = app / "start-gui.sh"
        sh.write_text(
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "cd \"$(dirname \"$0\")\"\n"
            "exec ./pi-forensics --port \"${1:-8765}\" --open\n",
            encoding="utf-8",
        )
        sh.chmod(0o755)
    (app / "BUILD-INFO.txt").write_text(
        "pi-forensics portable build\n"
        f"built_at: {datetime.now().isoformat(timespec='seconds')}\n"
        "source: pi-forensics\n"
        "python: " + sys.version.split()[0] + "\n"
        "contents: EXE + _internal + demo tasks (sandbox, sandbox-agent)\n"
        "excluded: real evidence, CT-1620 answers/logs, credentials, public tasks\n",
        encoding="utf-8",
    )

    if ZIP.exists():
        ZIP.unlink()
    with zipfile.ZipFile(ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for p in sorted(app.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(app).as_posix())
    print(f"[ok] {ZIP} ({ZIP.stat().st_size / 1e6:.2f} MB)")
    print(f"[ok] stage: {app}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

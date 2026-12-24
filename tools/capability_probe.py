#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""能力探测：告诉 agent 这台机器现在能做什么，而不是规定它必须走哪条链。

用法：
  python tools/capability_probe.py            # 人类可读分组
  python tools/capability_probe.py --json     # 机器可读
  python tools/capability_probe.py --group media

设计原则：
- 只报告“工具/库是否存在、版本、路径”，不判断题目该用哪条链；
- 不把 misc 写成固定流程，避免限制模型自由组合工具；
- 结果可被 solve/open_ended prompt 引用，也可由 worker 自己调用。
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL_PATHS = ROOT / "config" / "tool_paths.json"
REGISTRY = ROOT / "tools" / "tool_registry.json"

GROUPS = {
    "disk": ["disk.py", "lovelycarve", "lovelycarve_cli", "pytsk3", "dissect", "fls", "icat", "mft_query", "tshark"],
    "registry": ["regipy", "python-registry", "dissect"],
    "memory": ["vol", "volatility3", "dissect"],
    "network": ["tshark", "scapy", "dpkt"],
    "mobile": ["sqlite3", "ileapp", "aleapp", "plistlib"],
    "db": ["sqlite3", "mysql", "mysql8", "mysqld", "mysqld8", "mysqlbinlog", "mysqlbinlog8"],
    "crypto": ["veracrypt", "sevenzip", "hashcat", "john", "pybde", "libbde", "msoffcrypto", "Crypto"],
    "media_stego": ["exiftool", "binwalk", "foremost", "zsteg", "steghide", "PIL", "cv2", "pyzbar", "librosa", "soundfile"],
    "reverse": ["jadx", "apktool", "strings", "olevba", "pefile"],
    "docs": ["msoffcrypto", "olefile", "openpyxl", "pandas", "pdfplumber", "PyPDF2"],
    "misc": ["7z", "file", "strings", "python", "sqlite3", "readpst"],
}

PY_MODULES = {
    "lovelycarve": "lovelycarve",
    "pytsk3": "pytsk3", "dissect": "dissect", "scapy": "scapy", "dpkt": "dpkt",
    "pybde": "pybde", "msoffcrypto": "msoffcrypto", "Crypto": "Crypto",
    "PIL": "PIL", "cv2": "cv2", "pyzbar": "pyzbar", "librosa": "librosa",
    "soundfile": "soundfile", "olefile": "olefile", "openpyxl": "openpyxl",
    "pandas": "pandas", "pdfplumber": "pdfplumber", "PyPDF2": "PyPDF2",
    "pefile": "pefile", "volatility3": "volatility3", "python-registry": "Registry",
    "plistlib": "plistlib", "sqlite3": "sqlite3",
}

CLI_ALIASES = {
    "sevenzip": ("7z", "7zz", "7za"),
    "7z": ("7z", "7zz", "7za"),
    "vol": ("vol", "vol3", "volatility3"),
    "regipy": ("regipy", "regipy-dump"),
    "lovelycarve_cli": ("lovelycarve-cli",),
    "python": ("python3", "python"),
}


def load_paths() -> dict:
    try:
        return (json.loads(TOOL_PATHS.read_text(encoding="utf-8")) or {}).get("paths", {})
    except Exception:
        return {}


def load_registry() -> dict:
    try:
        return json.loads(REGISTRY.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}


def _which_native(name: str) -> str | None:
    hit = shutil.which(name)
    if hit and os.name != "nt" and hit.startswith("/mnt/"):
        for base in os.environ.get("PATH", "").split(os.pathsep):
            if not base or base.startswith("/mnt/"):
                continue
            cand = Path(base) / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        return None
    return hit


def which_or_path(name: str, paths: dict) -> str | None:
    p = paths.get(name)
    if p:
        if os.path.exists(str(p)):
            return str(p)
        hit = _which_native(str(p))
        if hit:
            return hit
    for alias in CLI_ALIASES.get(name, (name,)):
        hit = _which_native(alias)
        if hit:
            return hit
    return None


def module_version(mod: str) -> str | None:
    target = PY_MODULES.get(mod, mod)
    try:
        m = importlib.import_module(target)
    except Exception:
        return None
    v = getattr(m, "__version__", None)
    if v:
        return str(v)
    try:
        from importlib.metadata import version
        return version(target)
    except Exception:
        return "installed"


def probe() -> dict:
    paths = load_paths()
    reg = load_registry()
    tools = reg.get("tools") or {}
    out = {}
    for group, names in GROUPS.items():
        items = []
        for name in names:
            entry = {"name": name, "kind": "python" if name in PY_MODULES else "cli"}
            if entry["kind"] == "python":
                v = module_version(name)
                if v:
                    entry["status"] = "ok"
                    entry["version"] = v
                else:
                    continue
            else:
                p = which_or_path(name, paths)
                if p:
                    entry["status"] = "ok"
                    entry["path"] = p
                elif name in paths and paths[name]:
                    entry["status"] = "configured_missing"
                    entry["path"] = paths[name]
                else:
                    continue
            items.append(entry)
        if items:
            out[group] = items
    return {
        "root": str(ROOT),
        "groups": out,
        "registry_tools": sorted(tools.keys()),
        "note": "这是能力清单，不是流程约束；可按证据形态自由组合。",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--group", default=None)
    args = ap.parse_args()
    data = probe()
    if args.group:
        group = {"media": "media_stego", "stego": "media_stego"}.get(args.group, args.group)
        data = {"root": data["root"], "group": group,
                "items": data["groups"].get(group, []), "note": data["note"]}
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    print("能力探测（只读；不是流程约束）")
    print(f"项目根：{data.get('root')}")
    groups = data.get("groups") if "groups" in data else {data.get("group"): data.get("items", [])}
    for g, items in groups.items():
        print(f"\n[{g}]")
        for it in items:
            extra = it.get("version") or it.get("path") or ""
            print(f"  - {it['name']:<14} {it['kind']:<6} {extra}")
    print(f"\n注册工具 {len(data.get('registry_tools', []))} 个；{data.get('note','')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

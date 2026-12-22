#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""BitLocker 恢复密钥候选枚举与 protector 匹配。

用途：镜像里常有多份恢复密钥文本（旧密钥、诱饵、其他卷），
不能只看“8 组数字格式合法”就采信。本工具：

  - 递归扫描目录中的恢复密钥（8 组 6 位数字）；
  - 提取附近的密钥 ID（GUID）；
  - 可选读入 `manage-bde -protectors -get` / 注册表导出的 protector ID 列表；
  - 输出 matched（ID 命中当前卷）与 unmatched（旧/诱饵）两组。

用法：
  python -I tools/bitlocker_keys.py --root work/B2A
  python -I tools/bitlocker_keys.py --root work/B2A --protectors protectors.txt
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

KEY_RE = re.compile(r"\b(?:\d{6}-){7}\d{6}\b")
KEY_SPACE_RE = re.compile(r"\b(?:\d{6}[\s-]){7}\d{6}\b")
GUID_RE = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")


def norm_key(s: str) -> str:
    digits = re.sub(r"\D", "", s)
    return "-".join(digits[i:i + 6] for i in range(0, 48, 6))


def scan_file(path: Path, max_bytes: int = 2_000_000):
    try:
        raw = path.read_bytes()[:max_bytes]
    except Exception:
        return []
    text = raw.decode("utf-8", errors="replace")
    out = []
    for m in list(KEY_RE.finditer(text)) + list(KEY_SPACE_RE.finditer(text)):
        key = norm_key(m.group())
        if len(re.sub(r"\D", "", key)) != 48:
            continue
        # 在 key 前后 400 字符里找 GUID
        lo = max(0, m.start() - 400)
        hi = min(len(text), m.end() + 400)
        ctx = text[lo:hi]
        ids = GUID_RE.findall(ctx)
        out.append({"path": str(path), "key": key, "key_id": ids[0].upper() if ids else "",
                    "context": " ".join(ctx.split())[:300]})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--protectors", default=None, help="包含当前卷 protector ID 的文本文件")
    ap.add_argument("--max-bytes", type=int, default=2_000_000)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    root = Path(args.root).resolve()
    if not root.exists():
        print(json.dumps({"ok": False, "error": "root_not_found"}, ensure_ascii=False))
        return 2
    files = []
    if root.is_file():
        files = [root]
    else:
        for p in root.rglob("*"):
            if p.is_file() and p.stat().st_size <= max(10_000_000, args.max_bytes):
                files.append(p)
    candidates = []
    seen = set()
    for p in files:
        for c in scan_file(p, args.max_bytes):
            k = (c["key"], c["path"])
            if k in seen:
                continue
            seen.add(k)
            candidates.append(c)
    protectors = ""
    if args.protectors:
        try:
            protectors = Path(args.protectors).read_text(encoding="utf-8", errors="replace").upper()
        except Exception:
            protectors = ""
    protector_tokens = set(re.findall(r"[0-9A-Fa-f]{8,}", protectors)) if protectors else set()
    for c in candidates:
        kt = c["key_id"].replace("-", "").upper()
        c["matched_protector"] = bool(c["key_id"]) and any(
            tok.upper().replace("-", "") in kt for tok in protector_tokens)
    matched = [c for c in candidates if c["matched_protector"]]
    unmatched = [c for c in candidates if not c["matched_protector"]]
    report = {
        "ok": True,
        "root": str(root),
        "protectors_supplied": bool(args.protectors),
        "count": len(candidates),
        "matched": matched,
        "unmatched": unmatched,
        "hint": "优先使用 matched_protector=true 的密钥；unmatched 多为旧密钥/诱饵/其他卷。",
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

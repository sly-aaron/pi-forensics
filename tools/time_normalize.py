#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
取证时间戳归一化工具（无第三方依赖）。

支持：
  - Unix 秒 / 毫秒 / 微秒
  - Windows FILETIME（1601 起 100ns）
  - WebKit/Chrome（1601 起 微秒）
  - OLE Automation Date（1899-12-30 起天数）
  - HFS（1904-01-01 起秒）
  - ISO 8601 / 常见日期字符串

用法：
  python -I tools/time_normalize.py --value 134303168962949686 --kind auto --to-tz UTC+8
  python -I tools/time_normalize.py --value "2026-08-04 11:34:56" --from-tz UTC --to-tz UTC+8
  python -I tools/time_normalize.py --file timestamps.txt --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
except Exception:
    ZoneInfo = None


def parse_tz(value: str | None):
    if not value:
        return timezone.utc, "UTC"
    s = str(value).strip()
    if s.upper() == "UTC":
        return timezone.utc, "UTC"
    m = re.fullmatch(r"UTC\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?", s, re.I)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        hours = int(m.group(2))
        minutes = int(m.group(3) or 0)
        off = timedelta(hours=hours, minutes=minutes) * sign
        return timezone(off), s
    if ZoneInfo is not None:
        try:
            return ZoneInfo(s), s
        except Exception:
            pass
    raise ValueError(f"无法识别的时区：{value}（可用 UTC、UTC+8、Asia/Hong_Kong 等）")


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(s: str, from_tz) -> datetime | None:
    t = s.strip()
    if not t:
        return None
    try:
        dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=from_tz)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d",
                "%Y/%m/%d", "%d/%m/%Y %H:%M:%S", "%d-%m-%Y %H:%M:%S"):
        try:
            return datetime.strptime(t, fmt).replace(tzinfo=from_tz).astimezone(timezone.utc)
        except Exception:
            continue
    return None


def convert(value: str, kind: str = "auto", from_tz="UTC", to_tz="UTC+8") -> dict:
    src_tz, src_name = parse_tz(from_tz)
    dst_tz, dst_name = parse_tz(to_tz)
    raw = str(value).strip()
    dt = None
    used = kind

    if kind in ("auto", "iso"):
        dt = _parse_iso(raw, src_tz)
        if dt is not None:
            used = "iso"

    if dt is None:
        # 数字时间戳
        try:
            f = float(raw)
        except Exception:
            f = None
        if f is not None:
            digits = len(re.sub(r"[^0-9]", "", raw.split(".")[0]))
            if kind == "auto":
                if digits >= 18:
                    used = "filetime"
                elif digits == 17:
                    used = "webkit"
                elif digits == 16:
                    used = "unix_us"
                elif digits == 13:
                    used = "unix_ms"
                elif digits <= 10:
                    used = "unix_s"
                elif 20000 <= f <= 80000:
                    used = "ole"
                else:
                    used = "unix_s"
            else:
                used = kind
            if used == "filetime":
                dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=f / 10.0)
            elif used == "webkit":
                dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=f)
            elif used == "unix_s":
                dt = datetime.fromtimestamp(f, tz=timezone.utc)
            elif used == "unix_ms":
                dt = datetime.fromtimestamp(f / 1000.0, tz=timezone.utc)
            elif used == "unix_us":
                dt = datetime.fromtimestamp(f / 1_000_000.0, tz=timezone.utc)
            elif used == "ole":
                dt = datetime(1899, 12, 30, tzinfo=timezone.utc) + timedelta(days=f)
            elif used == "hfs":
                dt = datetime(1904, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=f)
            else:
                raise ValueError(f"不支持的 kind：{kind}")

    if dt is None:
        raise ValueError(f"无法解析时间值：{raw}")

    local = dt.astimezone(dst_tz)
    epoch = dt.timestamp()
    return {
        "input": raw,
        "kind": used,
        "from_tz": src_name,
        "to_tz": dst_name,
        "utc": dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "utc_iso": _iso(dt),
        "local": local.strftime("%Y-%m-%d %H:%M:%S"),
        "local_iso": local.isoformat(),
        "epoch_s": int(epoch),
        "epoch_ms": int(epoch * 1000),
        "offset": local.strftime("%z"),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="取证时间戳归一化")
    ap.add_argument("--value", default=None, help="单个时间值")
    ap.add_argument("--file", default=None, help="每行一个时间值")
    ap.add_argument("--kind", default="auto",
                    choices=["auto", "iso", "unix_s", "unix_ms", "unix_us",
                             "filetime", "webkit", "ole", "hfs"])
    ap.add_argument("--from-tz", default="UTC", help="无时区输入按此时区解释（默认 UTC）")
    ap.add_argument("--to-tz", default="UTC+8", help="输出时区（默认 UTC+8）")
    ap.add_argument("--json", action="store_true", help="输出 JSON（默认也是 JSON）")
    ap.add_argument("--version", action="store_true")
    args = ap.parse_args()

    if args.version:
        print("time_normalize 1.0.0")
        return
    if not args.value and not args.file:
        ap.error("需要 --value 或 --file")
    values = [args.value] if args.value else []
    if args.file:
        with open(args.file, "r", encoding="utf-8-sig") as f:
            values += [line.strip() for line in f if line.strip()]
    out = []
    for v in values:
        try:
            out.append(convert(v, args.kind, args.from_tz, args.to_tz))
        except Exception as e:
            out.append({"input": v, "error": f"{type(e).__name__}: {e}"})
    print(json.dumps(out if len(out) != 1 else out[0], ensure_ascii=False, indent=2))
    if any("error" in x for x in out):
        raise SystemExit(2)


if __name__ == "__main__":
    main()

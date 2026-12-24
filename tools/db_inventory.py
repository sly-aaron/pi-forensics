#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""数据库 artifact 清单：先把“有哪些库/备份/日志/页文件”列清楚，再选。

用途：订单/账号题最常见的错误不是 SQL 不会写，而是选错 artifact：
  - 把 2023 的 dump 当成 2025 订单库；
  - 把 20B 空 gzip 当成备份；
  - 只看当前库，忽略 binlog/ibd/ibdata 里的残留。

用法：
  python -I tools/db_inventory.py --root work/B3D
  python -I tools/db_inventory.py --root /mnt/case --grep orders
"""
from __future__ import annotations

import argparse
import gzip
import json
import re
from pathlib import Path

SQL_EXT = {".sql", ".dump", ".bak"}
BIN_EXT = {".ibd", ".frm", ".myd", ".myi", ".idb"}
SQLITE_EXT = {".sqlite", ".sqlite3", ".db"}


def read_head_tail(path: Path, n: int = 2_000_000) -> bytes:
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            head = f.read(n)
            if size > n * 2:
                f.seek(max(0, size - n))
                tail = f.read(n)
                return head + b"\n" + tail
            return head
    except Exception:
        return b""


def sql_info(path: Path, n: int) -> dict:
    raw = read_head_tail(path, n)
    text = raw.decode("utf-8", errors="replace")
    tables = sorted(set(re.findall(r"CREATE\s+TABLE\s+`?([A-Za-z0-9_]+)`?", text, re.I)))
    inserts = re.findall(r"INSERT\s+INTO\s+`?([A-Za-z0-9_]+)`?", text, re.I)
    years = sorted(set(re.findall(r"\b(20\d{2})[-/年]", text)))
    return {"tables": tables[:80], "insert_statements": len(inserts),
            "insert_tables": sorted(set(inserts))[:80], "years_seen": years[:20],
            "latest_year": years[-1] if years else None,
            "head": " ".join(text[:300].split())}


def gz_info(path: Path, n: int) -> dict:
    try:
        with gzip.open(path, "rb") as f:
            raw = f.read(n)
        text = raw.decode("utf-8", errors="replace")
        years = sorted(set(re.findall(r"\b(20\d{2})[-/年]", text)))
        return {"decompressed_bytes": len(raw),
                "is_empty_gz": len(raw) == 0,
                "tables": sorted(set(re.findall(r"CREATE\s+TABLE\s+`?([A-Za-z0-9_]+)`?", text, re.I)))[:80],
                "years_seen": years[:20],
                "latest_year": years[-1] if years else None,
                "head": " ".join(text[:300].split())}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}", "is_empty_gz": True, "note": "可能是空 gzip/损坏"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--grep", default=None, help="只保留表名/路径包含该词的条目")
    ap.add_argument("--max-bytes", type=int, default=2_000_000)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    root = Path(args.root).resolve()
    if not root.exists():
        print(json.dumps({"ok": False, "error": "root_not_found"}, ensure_ascii=False))
        return 2
    rows = []
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        name = p.name.lower()
        suffix = p.suffix.lower()
        if not (name.startswith("ibdata") or name.startswith("mysql-bin")
                or name.startswith("binlog.") or ".binlog" in name
                or suffix in SQL_EXT or suffix in BIN_EXT or suffix in SQLITE_EXT
                or name.endswith(".sql.gz")):
            continue
        try:
            size = p.stat().st_size
        except Exception:
            continue
        item = {"path": str(p), "name": p.name, "size": size,
                "mtime": p.stat().st_mtime, "type": "other"}
        if name.endswith(".sql.gz"):
            item["type"] = "sql_gz"
            item.update(gz_info(p, args.max_bytes))
        elif suffix in SQL_EXT:
            item["type"] = "sql_dump"
            item.update(sql_info(p, args.max_bytes))
        elif name.startswith("mysql-bin") or name.startswith("binlog.") or ".binlog" in name:
            item["type"] = "binlog"
            item["hint"] = "用 mysql_ibd_reader.py binlog 或 mysqlbinlog --no-defaults 解析；注意 binlog 可能覆盖旧库"
        elif name.startswith("ibdata"):
            item["type"] = "ibdata"
        elif suffix in BIN_EXT:
            item["type"] = "innodb_file"
        elif suffix in SQLITE_EXT:
            item["type"] = "sqlite"
            try:
                import sqlite3
                uri = p.resolve().as_uri()
                try:
                    conn = sqlite3.connect(uri + "?mode=ro", uri=True, timeout=5)
                    tabs = [r[0] for r in conn.execute(
                        "select name from sqlite_master where type='table' limit 80")]
                except sqlite3.OperationalError:
                    conn = sqlite3.connect(uri + "?mode=ro&immutable=1", uri=True, timeout=5)
                    tabs = [r[0] for r in conn.execute(
                        "select name from sqlite_master where type='table' limit 80")]
                item["tables"] = tabs
                conn.close()
            except Exception as e:
                item["error"] = f"{type(e).__name__}: {e}"
        rows.append(item)
    if args.grep:
        g = args.grep.casefold()
        rows = [r for r in rows
                if g in r["path"].casefold()
                or any(g in str(t).casefold() for t in (r.get("tables") or []))]
    rows.sort(key=lambda r: (r["type"], -r["size"]))
    summary = {}
    for r in rows:
        summary[r["type"]] = summary.get(r["type"], 0) + 1
    report = {"ok": True, "root": str(root), "count": len(rows),
              "summary": summary, "items": rows,
              "hint": "优先选覆盖题目时间段的完整 dump/备份；空 gzip/旧年份 dump 不能当答案。"}
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

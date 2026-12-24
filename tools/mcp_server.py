#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""π-forensics MCP 工具服务器（只读）。

暴露高频、结构化的取证能力；长尾命令仍走 CLI + skill。
所有工具只读，输出截断，拒绝写入检材目录。

注册（Pi）：
  用户级：~/.pi/agent/mcp.json
  项目级：<project>/.pi/mcp.json
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

from mcp.server.fastmcp import FastMCP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DISK = HERE / "disk.py"
PY = sys.executable


def _resolve_tool(key: str, *names: str) -> Path:
    try:
        tp = ROOT / "config" / "tool_paths.json"
        if tp.is_file():
            raw = (json.loads(tp.read_text(encoding="utf-8-sig")).get("paths") or {}).get(key)
            if raw:
                w = shutil.which(str(raw))
                if w:
                    return Path(w)
                if os.path.exists(str(raw)):
                    return Path(str(raw))
    except Exception:
        pass
    for n in names:
        w = shutil.which(n)
        if w:
            return Path(w)
    return Path(names[0] if names else key)


VOL = _resolve_tool("vol", "vol", "vol3", "volatility3")
TSHARK = _resolve_tool("tshark", "tshark")
FFPROBE = _resolve_tool("ffprobe", "ffprobe")
EVIDENCE_ROOT = Path(os.environ.get("PF_EVIDENCE_ROOT") or "/path/to/evidence")

mcp = FastMCP("pf-tools")


def _json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)


def _run(cmd: list[str], timeout: int = 300) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        out = p.stdout or ""
        if p.returncode != 0:
            out += "\n[stderr]\n" + (p.stderr or "")[-2000:]
        return out[-20000:]
    except subprocess.TimeoutExpired:
        return _json({"error": "timeout", "cmd": cmd[:3]})
    except Exception as e:
        return _json({"error": f"{type(e).__name__}: {e}"})


def _disk(*args: str) -> str:
    return _run([PY, "-I", str(DISK), *args])


@mcp.tool()
def toolbox_list() -> str:
    """列出本地可用的取证工具、路径与专家域（只读）。"""
    data = json.loads((HERE / "toolbox.json").read_text(encoding="utf-8")) if (HERE / "toolbox.json").exists() else {}
    return _json(data)


@mcp.tool()
def disk_info(image: str) -> str:
    """镜像概况：OS、主机名、分区、文件系统（支持 E01/raw）。"""
    return _disk("info", image)


@mcp.tool()
def disk_ls(image: str, path: str = "/", limit: int = 100) -> str:
    """列出镜像内目录（只读）。"""
    return _disk("ls", image, path, "--limit", str(min(limit, 500)))


@mcp.tool()
def disk_read(image: str, path: str, max_bytes: int = 20000) -> str:
    """读取镜像内文本文件（超长截断，二进制转 hex）。"""
    return _disk("cat", image, path, "--max-bytes", str(min(max_bytes, 200000)))


@mcp.tool()
def disk_hash(image: str, path: str) -> str:
    """计算镜像内文件的 SHA256。"""
    return _disk("hash", image, path)


@mcp.tool()
def disk_plugin(image: str, plugin: str) -> str:
    """运行 dissect.target 插件（如 users/bashhistory/cronjobs/authorized_keys）。"""
    return _disk("plugin", image, plugin)


@mcp.tool()
def memory_plugin(image: str, plugin: str, extra: str = "") -> str:
    """运行 Volatility3 插件（如 windows.info/windows.pslist）。"""
    if not VOL.exists():
        return _json({"error": "vol 不存在", "path": str(VOL)})
    cmd = [str(VOL), "-f", image, plugin]
    if extra.strip():
        cmd += extra.split()
    return _run(cmd, timeout=1200)


@mcp.tool()
def tshark_query(pcap: str, display_filter: str = "", fields: str = "", limit: int = 100) -> str:
    """tshark 查询（只读）：可选显示过滤与字段列表。"""
    if not TSHARK.exists():
        return _json({"error": "tshark 不存在", "path": str(TSHARK)})
    cmd = [str(TSHARK), "-r", pcap, "-c", str(min(limit, 2000))]
    if display_filter:
        cmd += ["-Y", display_filter]
    if fields:
        cmd += ["-T", "fields", "-E", "separator=\t"] + [f"-e {f.strip()}" for f in fields.split(",") if f.strip()]
    return _run(cmd, timeout=300)


@mcp.tool()
def media_info(path: str) -> str:
    """媒体文件/录屏信息（ffprobe JSON）。"""
    if not FFPROBE.exists():
        return _json({"error": "ffprobe 不存在", "path": str(FFPROBE)})
    return _run([str(FFPROBE), "-v", "quiet", "-print_format", "json",
                 "-show_format", "-show_streams", path], timeout=120)


@mcp.tool()
def sqlite_query(db: str, sql: str, limit: int = 100) -> str:
    """只读 SQLite 查询（只允许 SELECT/WITH/PRAGMA）。"""
    if not re.match(r"^\s*(SELECT|WITH|PRAGMA)\b", sql, re.I):
        return _json({"error": "只允许 SELECT/WITH/PRAGMA"})
    if str(EVIDENCE_ROOT) in str(Path(db)):
        # 读取检材是允许的，这里仅提示；不写入
        pass
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        cur = con.execute(sql)
        rows = [dict(r) for _, r in zip(range(min(limit, 1000)), cur)]
        con.close()
        return _json({"db": db, "count": len(rows), "rows": rows})
    except Exception as e:
        return _json({"error": f"{type(e).__name__}: {e}"})


@mcp.tool()
def hash_file(path: str, algo: str = "sha256") -> str:
    """计算本地文件哈希（流式，只读）。"""
    h = hashlib.new(algo)
    n = 0
    try:
        with open(path, "rb") as f:
            while True:
                b = f.read(1024 * 1024)
                if not b:
                    break
                h.update(b)
                n += len(b)
        return _json({"path": path, "algo": algo, "bytes": n, "hash": h.hexdigest()})
    except Exception as e:
        return _json({"error": f"{type(e).__name__}: {e}"})


@mcp.tool()
def strings_search(path: str, pattern: str = ".", limit: int = 50) -> str:
    """在文件中搜索可打印字符串（流式，只读）。pattern 为正则。"""
    try:
        rgx = re.compile(pattern)
    except re.error as e:
        return _json({"error": f"regex: {e}"})
    hits = []
    buf = b""
    try:
        with open(path, "rb") as f:
            while len(hits) < limit:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                buf += chunk
                parts = re.split(rb"[^\x20-\x7e]{2,}", buf)
                for s in parts:
                    if len(s) >= 4:
                        t = s.decode("latin-1")
                        if rgx.search(t):
                            hits.append(t[:300])
                            if len(hits) >= limit:
                                break
                buf = parts[-1][-4096:]
        return _json({"path": path, "pattern": pattern, "count": len(hits), "hits": hits})
    except Exception as e:
        return _json({"error": f"{type(e).__name__}: {e}"})


if __name__ == "__main__":
    mcp.run()

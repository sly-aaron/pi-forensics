#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LovelyCarve CLI 后端（只读，支持 1.7.x 与 1.3.x 自动兼容）。

优点：Rust CLI，E01/VMDK/VHDX/raw/TAR 统一，单次 ls/cat/stat/hash ~0.10-0.25s；
路径首段用 /part:N 或 /tar:（根列表中的卷 ID），其余与镜像内路径一致。
"""
from __future__ import annotations

import json
import posixpath
import re
import subprocess
import time
from pathlib import Path

_LC_CANDIDATES = (
    Path(r"lovelycarve-cli"),
    Path(r"lovelycarve-cli"),
)
LC = next((p for p in _LC_CANDIDATES if p.exists()), _LC_CANDIDATES[0])
_VER_CACHE: dict[str, tuple[int, int, int]] = {}


def _lc_version(exe: Path) -> tuple[int, int, int]:
    key = str(exe)
    if key in _VER_CACHE:
        return _VER_CACHE[key]
    ver = (1, 3, 0)
    try:
        p = subprocess.run([key, "--version"], capture_output=True, timeout=10)
        text = (p.stdout or b"").decode("utf-8", "replace").strip()
        m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text)
        if m:
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    except Exception:
        pass
    _VER_CACHE[key] = ver
    return ver


class LCImage:
    def __init__(self, image: str):
        if not LC.exists():
            raise FileNotFoundError(str(LC))
        self.image = str(image)
        self._exe = Path(LC)
        self._v17 = _lc_version(self._exe) >= (1, 7, 0)
        self._alias = Path(self.image).stem
        self.kind = "lovelycarve"
        self.open_seconds = 0.0
        t0 = time.time()
        self.volume = self._pick_volume()
        self.open_seconds = round(time.time() - t0, 3)

    def _to_lc(self, path: str) -> str:
        p = str(path).replace("\\", "/")
        if not p.startswith("/"):
            p = "/" + p
        if not self._v17:
            return p
        pref = "/" + self._alias
        if p == "/":
            return pref
        if p == pref or p.startswith(pref + "/"):
            return p
        return pref + p

    def _strip_alias(self, path: str) -> str:
        if not self._v17 or not isinstance(path, str):
            return path
        pref = "/" + self._alias
        if path == pref:
            return "/"
        if path.startswith(pref + "/"):
            return path[len(pref):]
        return path

    def _run(self, args: list[str], timeout: int = 300, binary: bool = False):
        cmd = [str(self._exe), "-q", "--image", self.image] + args
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
        if binary:
            return p.returncode, p.stdout, p.stderr.decode("utf-8", "replace")
        return (p.returncode, p.stdout.decode("utf-8", "replace"),
                p.stderr.decode("utf-8", "replace"))

    def _list_raw(self, path: str, page_size: int = 200):
        if self._v17:
            return self._run(["ls", self._to_lc(path), "--limit", str(min(page_size, 5000)), "--json"])
        return self._run(["files", "list", "--path", path, "--page-size", str(min(page_size, 500))])

    def _pick_volume(self) -> str:
        rc, out, err = self._list_raw("/")
        if rc != 0:
            raise RuntimeError(f"lovelycarve list / failed: {err[-300:]}")
        data = json.loads(out)
        items = [it for it in data.get("items", []) if it.get("kind") == "dir" and it.get("size")]
        if not items:
            items = [it for it in data.get("items", []) if it.get("kind") == "dir"]
        if not items:
            raise RuntimeError("lovelycarve: 没有可用分区")
        best = max(items, key=lambda x: x.get("size") or 0)
        return "/" + best["id"]  # part:N or tar:

    def resolve(self, path: str) -> str:
        p = str(path).replace("\\", "/")
        if not p.startswith("/"):
            p = "/" + p
        if p == "/":
            return self.volume
        if p.startswith("/part:") or p.startswith("/分区") or p.startswith("/tar:"):
            return p
        return self.volume + p

    def listdir(self, path: str, limit: int = 200) -> list[dict]:
        target = self.resolve(path)
        rc, out, err = self._list_raw(target, limit)
        if rc != 0:
            raise RuntimeError(err[-300:])
        data = json.loads(out)
        rows = []
        for it in data.get("items", []):
            if str(it.get("id", "")).startswith("unalloc:"):
                continue
            if len(rows) >= limit:
                break
            ts = it.get("timestamps") or {}
            rows.append({
                "name": it.get("name"),
                "dir": it.get("kind") == "dir",
                "size": it.get("size") or 0,
                "mtime": ts.get("modified"),
                "id": it.get("id"),
                "inode": it.get("inode"),
            })
        return rows

    def read(self, path: str, max_bytes: int | None = None) -> bytes:
        resolved = self.resolve(path)
        if self._v17:
            args = ["cat", self._to_lc(resolved)]
        else:
            args = ["files", "read", resolved]
        if max_bytes:
            args += ["--length", str(max_bytes)]
        rc, out, err = self._run(args, binary=True)
        if rc != 0:
            raise RuntimeError(err[-300:] or "lovelycarve read failed")
        return out

    def stat(self, path: str) -> dict:
        resolved = self.resolve(path)
        if self._v17:
            rc, out, err = self._run(["stat", self._to_lc(resolved), "--json"])
        else:
            rc, out, err = self._run(["files", "get", resolved])
        if rc != 0:
            raise RuntimeError(err[-300:])
        d = json.loads(out)
        ts = d.get("timestamps") or {}
        return {
            "path": self._strip_alias(d.get("path") or resolved),
            "is_dir": d.get("kind") == "dir",
            "is_file": d.get("kind") == "file",
            "size": d.get("size") or 0,
            "mtime": ts.get("modified"),
            "atime": ts.get("accessed"),
            "ctime": ts.get("mftChanged") or ts.get("created"),
            "node_id": d.get("id"),
        }

    def hash(self, path: str) -> dict:
        resolved = self.resolve(path)
        if self._v17:
            rc, out, err = self._run(["hash", self._to_lc(resolved), "--json"])
        else:
            rc, out, err = self._run(["files", "hash", resolved])
        if rc != 0:
            raise RuntimeError(err[-300:])
        d = json.loads(out)
        if self._v17 and isinstance(d.get("items"), list) and d["items"]:
            d = d["items"][0]
        return {"path": resolved, "size": d.get("bytesHashed") or 0,
                "sha256": d.get("sha256"), "md5": d.get("md5"), "sha1": d.get("sha1")}

    def extract(self, path: str, dest: str) -> dict:
        resolved = self.resolve(path)
        if self._v17:
            rc, out, err = self._run(["export", self._to_lc(resolved), "-o", dest, "--json"])
        else:
            rc, out, err = self._run(["files", "export", resolved, "--destination", dest])
        if rc != 0:
            raise RuntimeError(err[-300:])
        try:
            d = json.loads(out)
            if self._v17 and isinstance(d.get("items"), list) and d["items"]:
                d = d["items"][0]
        except Exception:
            d = {}
        return {"path": resolved, "out": dest,
                "bytes": d.get("bytesWritten") or d.get("size") or 0,
                "sha256": d.get("sha256")}

    def find(self, pattern: str, base: str = "/", limit: int = 200) -> list[str]:
        """BFS 文件名搜索（有界）。"""
        pat = pattern.lower().replace("*", "")
        hits = []
        stack = [self.resolve(base)]
        seen = 0
        while stack and seen < limit * 20:
            cur = stack.pop()
            try:
                rows = self.listdir(cur, 500)
            except Exception:
                continue
            for r in rows:
                seen += 1
                if pat in (r["name"] or "").lower():
                    hits.append(posixpath.join(cur, r["name"]))
                    if len(hits) >= limit:
                        return hits
                if r["dir"] and seen < limit * 20:
                    stack.append(posixpath.join(cur, r["name"]))
        return hits

    def grep(self, path: str, pattern: str, limit: int = 100) -> list[dict]:
        data = self.read(path)
        text = data.decode("utf-8", "replace")
        rgx = re.compile(pattern, re.I)
        hits = []
        for i, line in enumerate(text.splitlines(), 1):
            if rgx.search(line):
                hits.append({"line": i, "text": line[:300]})
                if len(hits) >= limit:
                    break
        return hits

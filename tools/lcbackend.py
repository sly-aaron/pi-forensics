#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LovelyCarve 只读后端（支持 lovelycarve-cli 1.7.x / 1.3.x，以及 PyPI `lovelycarve` Python 库）。

优点：Rust 引擎，E01/VMDK/VHDX/raw/TAR 统一，跨平台支持 Windows / Linux / macOS；
路径首段用 /part:N 或 /tar:（根列表中的卷 ID），其余与镜像内路径一致。
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _find_lc_cli() -> Path | None:
    cands: list[Path] = []
    env_p = os.environ.get("PF_LOVELYCARVE_CLI")
    if env_p:
        cands.append(Path(env_p))
    try:
        tp = _ROOT / "config" / "tool_paths.json"
        if tp.is_file():
            raw = (json.loads(tp.read_text(encoding="utf-8-sig")).get("paths") or {}).get("lovelycarve_cli")
            if raw:
                w = shutil.which(str(raw))
                cands.append(Path(w) if w else Path(str(raw)))
    except Exception:
        pass
    w = shutil.which("lovelycarve-cli")
    if w:
        cands.append(Path(w))
    name = "lovelycarve-cli.exe" if os.name == "nt" else "lovelycarve-cli"
    cands.append(_ROOT / "tools" / name)
    if os.name != "nt":
        cands.extend([
            Path.home() / ".local" / "bin" / "lovelycarve-cli",
            Path("/Applications/LovelyCarve.app/Contents/MacOS/lovelycarve-cli"),
            Path.home() / "Applications" / "LovelyCarve.app" / "Contents" / "MacOS" / "lovelycarve-cli",
            Path("/usr/local/bin/lovelycarve-cli"),
            Path("/opt/homebrew/bin/lovelycarve-cli"),
        ])
    for p in cands:
        try:
            if p.is_file() and (os.name == "nt" or os.access(p, os.X_OK)):
                return p
        except OSError:
            continue
    return None


def _import_pylc():
    try:
        import lovelycarve as _pylc
        return _pylc
    except Exception:
        return None


LC = _find_lc_cli() or Path("lovelycarve-cli")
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


def _iso(val):
    if val is None:
        return None
    return val.isoformat() if hasattr(val, "isoformat") else str(val)


class LCImage:
    def __init__(self, image: str):
        self.image = str(image)
        cli = LC if (LC.is_file() and (os.name == "nt" or os.access(LC, os.X_OK))) else _find_lc_cli()
        self._exe = Path(cli) if cli else None
        self._pylc_img = None
        if self._exe is None:
            pylc = _import_pylc()
            if pylc is None:
                raise FileNotFoundError("lovelycarve-cli not found and Python package 'lovelycarve' is not installed")
            self._pylc_img = pylc.open(self.image)
            self._v17 = True
        else:
            self._v17 = _lc_version(self._exe) >= (1, 7, 0)
        self._alias = Path(self.image).stem
        self.kind = "lovelycarve"
        self.open_seconds = 0.0
        t0 = time.time()
        self.volume = self._pick_volume()
        self.open_seconds = round(time.time() - t0, 3)

    def close(self):
        if self._pylc_img is not None:
            try:
                self._pylc_img.close()
            except Exception:
                pass
            self._pylc_img = None

    def _pylib_node(self, resolved: str):
        img = self._pylc_img
        segs = [s for s in resolved.split("/") if s]
        vols = list(getattr(img, "volumes", ()) or ())
        vol_map = {str(getattr(v, "id", "")): v for v in vols if getattr(v, "id", None)}
        if segs and segs[0] in vol_map:
            vid, rel = segs[0], segs[1:]
        else:
            vid, rel = self.volume.lstrip("/"), segs
        vol_obj = img.volume(vid)
        node = vol_obj.root if hasattr(vol_obj, "root") else vol_obj
        return (node / "/".join(rel)) if rel else node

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
        if self._pylc_img is not None:
            vols = [v for v in (getattr(self._pylc_img, "volumes", ()) or ()) if getattr(v, "id", None)]
            if not vols:
                raise RuntimeError("lovelycarve: 没有可用分区")
            best = max(vols, key=lambda v: int(getattr(v, "size", 0) or 0))
            return "/" + str(best.id)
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
        if self._pylc_img is not None:
            node = self._pylib_node(target)
            rows = []
            for entry in node.iterdir():
                eid = str(getattr(entry, "id", "") or "")
                if eid.startswith("unalloc:"):
                    continue
                if len(rows) >= limit:
                    break
                st = entry.stat()
                is_dir = (str(getattr(st, "kind", "")).lower() == "dir") or (
                    callable(getattr(entry, "is_dir", None)) and entry.is_dir()
                )
                rows.append({
                    "name": entry.name,
                    "dir": is_dir,
                    "size": int(getattr(st, "size", 0) or 0),
                    "mtime": _iso(getattr(st, "modified", None)),
                    "id": eid,
                    "inode": getattr(st, "inode", None),
                })
            return rows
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
        if self._pylc_img is not None:
            node = self._pylib_node(resolved)
            with node.open() as stream:
                return bytes(stream.read(max_bytes) if max_bytes else stream.read())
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
        if self._pylc_img is not None:
            node = self._pylib_node(resolved)
            st = node.stat()
            is_dir = (str(getattr(st, "kind", "")).lower() == "dir") or (
                callable(getattr(node, "is_dir", None)) and node.is_dir()
            )
            return {
                "path": resolved,
                "is_dir": is_dir,
                "is_file": not is_dir,
                "size": int(getattr(st, "size", 0) or 0),
                "mtime": _iso(getattr(st, "modified", None)),
                "atime": _iso(getattr(st, "accessed", None)),
                "ctime": _iso(getattr(st, "changed", None) or getattr(st, "created", None) or getattr(st, "birth", None)),
                "node_id": getattr(node, "id", None),
            }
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
        if self._pylc_img is not None:
            node = self._pylib_node(resolved)
            h256, hmd5, hsha1 = hashlib.sha256(), hashlib.md5(), hashlib.sha1()
            total = 0
            with node.open() as stream:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    h256.update(chunk); hmd5.update(chunk); hsha1.update(chunk)
            return {"path": resolved, "size": total,
                    "sha256": h256.hexdigest(), "md5": hmd5.hexdigest(), "sha1": hsha1.hexdigest()}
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
        if self._pylc_img is not None:
            node = self._pylib_node(resolved)
            out_p = Path(dest)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            h = hashlib.sha256()
            total = 0
            with node.open() as src, open(out_p, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    h.update(chunk)
                    dst.write(chunk)
            return {"path": resolved, "out": dest, "bytes": total, "sha256": h.hexdigest()}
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

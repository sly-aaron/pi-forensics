#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""快速镜像后端：EWF/raw + pytsk3（只读）。

- E01/EWF：dissect.evidence.EWF 打开流，pytsk3 读分区/文件系统
- raw 分区镜像：直接 pytsk3.FS_Info(offset=0)
- 自动选择最大的可识别文件系统分区
- 符号链接自动解析（例如 /etc/os-release -> /usr/lib/os-release）
"""
from __future__ import annotations

import hashlib
import posixpath
import time
from pathlib import Path

import pytsk3


class FastImage:
    def __init__(self, image: str):
        self.image = str(image)
        self.kind = "fast"
        self._ewf = None
        self._fh = None
        self._img = None
        self._fs = None
        self._offset = 0
        self.open_seconds = 0.0
        t0 = time.time()
        self._open()
        self.open_seconds = round(time.time() - t0, 3)

    def _open(self):
        p = Path(self.image)
        if p.suffix.lower() in (".e01", ".ewf", ".ex01"):
            from dissect.evidence import EWF
            self._ewf = EWF(self.image)
            self._fh = self._ewf.open()
            size = self._ewf.size
        else:
            self._fh = open(self.image, "rb")
            self._fh.seek(0, 2)
            size = self._fh.tell()

        class Img(pytsk3.Img_Info):
            def __init__(self, f, sz):
                self._f = f
                self._sz = sz
                super().__init__()

            def read(self, offset, size):
                self._f.seek(offset)
                return self._f.read(size)

            def get_size(self):
                return self._sz

        self._img = Img(self._fh, size)
        self._fs = self._pick_fs()

    def _pick_fs(self):
        # 先试 offset=0（raw 分区镜像直接是文件系统）；失败再解析分区表
        try:
            fs = pytsk3.FS_Info(self._img, offset=0)
            self._offset = 0
            return fs
        except Exception:
            pass
        try:
            vol = pytsk3.Volume_Info(self._img)
            cands = []
            for part in vol:
                if part.len <= 1:
                    continue
                off = part.start * 512
                try:
                    fs = pytsk3.FS_Info(self._img, offset=off)
                    cands.append((part.len, off, fs, part.desc.decode("utf-8", "replace")))
                except Exception:
                    continue
            if cands:
                cands.sort(reverse=True)
                self._offset = cands[0][1]
                return cands[0][2]
        except Exception:
            pass
        fs = pytsk3.FS_Info(self._img, offset=0)
        self._offset = 0
        return fs

    @property
    def fs(self):
        return self._fs

    def _open_path(self, path: str, depth: int = 0):
        if depth > 8:
            raise RuntimeError("符号链接层数过深")
        f = self._fs.open(path)
        meta = f.info.meta
        if meta and meta.type == pytsk3.TSK_FS_META_TYPE_LNK:
            link = meta.link
            if isinstance(link, bytes):
                link = link.decode("utf-8", "replace")
            if link:
                if not link.startswith("/"):
                    link = posixpath.normpath(posixpath.join(posixpath.dirname(path), link))
                return self._open_path(link, depth + 1)
        return f

    def listdir(self, path: str, limit: int = 200) -> list[dict]:
        d = self._fs.open_dir(path)
        rows = []
        for i, e in enumerate(d):
            if i >= limit:
                break
            meta = e.info.meta
            rows.append({
                "name": e.info.name.name.decode("utf-8", "replace") if e.info.name else "?",
                "dir": bool(meta and meta.type == pytsk3.TSK_FS_META_TYPE_DIR),
                "size": int(meta.size) if meta else 0,
                "mtime": int(meta.mtime) if meta and meta.mtime else None,
            })
        return rows

    def stat(self, path: str) -> dict:
        f = self._open_path(path)
        meta = f.info.meta
        return {
            "path": path,
            "is_dir": bool(meta and meta.type == pytsk3.TSK_FS_META_TYPE_DIR),
            "is_file": bool(meta and meta.type == pytsk3.TSK_FS_META_TYPE_REG),
            "size": int(meta.size) if meta else 0,
            "mtime": int(meta.mtime) if meta and meta.mtime else None,
            "atime": int(meta.atime) if meta and meta.atime else None,
            "ctime": int(meta.ctime) if meta and meta.ctime else None,
        }

    def read(self, path: str, max_bytes: int | None = None) -> bytes:
        f = self._open_path(path)
        meta = f.info.meta
        size = int(meta.size) if meta else 0
        n = size if max_bytes is None else min(size, max_bytes)
        if n <= 0:
            return b""
        out = []
        off = 0
        while off < n:
            chunk = f.read_random(off, min(1024 * 1024, n - off))
            if not chunk:
                break
            out.append(chunk)
            off += len(chunk)
        return b"".join(out)

    def hash(self, path: str) -> dict:
        f = self._open_path(path)
        meta = f.info.meta
        size = int(meta.size) if meta else 0
        h = hashlib.sha256()
        off = 0
        while off < size:
            chunk = f.read_random(off, 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            off += len(chunk)
        return {"path": path, "size": size, "sha256": h.hexdigest()}

    def extract(self, path: str, dest: str) -> dict:
        f = self._open_path(path)
        meta = f.info.meta
        size = int(meta.size) if meta else 0
        h = hashlib.sha256()
        n = 0
        with open(dest, "wb") as out:
            off = 0
            while off < size:
                chunk = f.read_random(off, 1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
                n += len(chunk)
                off += len(chunk)
        return {"path": path, "out": dest, "bytes": n, "sha256": h.hexdigest()}

    def walk(self, base: str = "/", limit: int = 2000):
        stack = [base]
        seen = 0
        while stack and seen < limit:
            cur = stack.pop()
            try:
                d = self._fs.open_dir(cur)
            except Exception:
                continue
            for e in d:
                seen += 1
                if seen > limit:
                    break
                name = e.info.name.name.decode("utf-8", "replace") if e.info.name else "?"
                if name in (".", ".."):
                    continue
                full = posixpath.join(cur, name)
                yield full, e
                meta = e.info.meta
                if meta and meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                    stack.append(full)

    def find(self, pattern: str, base: str = "/", limit: int = 200) -> list[str]:
        pat = pattern.lower().replace("*", "")
        hits = []
        for full, e in self.walk(base, limit * 10):
            if pat in posixpath.basename(full).lower():
                hits.append(full)
                if len(hits) >= limit:
                    break
        return hits

    def grep(self, path: str, pattern: str, limit: int = 100) -> list[dict]:
        import re
        rgx = re.compile(pattern, re.I)
        data = self.read(path)
        text = data.decode("utf-8", "replace")
        hits = []
        for i, line in enumerate(text.splitlines(), 1):
            if rgx.search(line):
                hits.append({"line": i, "text": line[:300]})
                if len(hits) >= limit:
                    break
        return hits

    def close(self):
        try:
            if self._fh:
                self._fh.close()
        except Exception:
            pass

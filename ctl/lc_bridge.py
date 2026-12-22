"""LovelyCarve-backed bounded reads from registered image sources.

Supports LovelyCarve CLI 1.7.x (case-based persistent daemon + Dokan read-only
mounts + native inspect/sqlite/identify) with automatic backward compatibility
for 1.3.x CLI (`sessions` / `files` / `mounts`).

One persistent case/session per image keeps the backing image open for the whole
run; every volume/container root is mounted read-only into a task-local
directory when Dokan is available, and listings/reads (plus large read-only
adapter inputs via ``mounted_path``) are served directly from the mounted view
with CLI fallback for symlinks or when mounting is unavailable.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
import shutil as _shutil
_LC_CANDIDATES = (
    Path(os.environ['PF_LOVELYCARVE_CLI']) if os.environ.get('PF_LOVELYCARVE_CLI') else (_ROOT / 'tools' / 'lovelycarve-cli.exe'),
    Path(_shutil.which('lovelycarve-cli')) if _shutil.which('lovelycarve-cli') else (_ROOT / 'tools' / 'lovelycarve-cli.exe'),
    _ROOT / 'tools' / 'lovelycarve-cli.exe',
)
_LC = next((p for p in _LC_CANDIDATES if p.exists()), _LC_CANDIDATES[0])
_SUBPROC_KW = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
MAX_READ_BYTES = 32 * 1024 * 1024
MAX_EXTRACT_BYTES = 512 * 1024 * 1024
_MAX_LIST = 1000
_TIMEOUT = 60
_SESSION_PREFIX = 'pforensic-'
_CASE_ALIAS = 'ev'
_VERSION_CACHE: dict[str, tuple[int, int, int]] = {}


class LCError(ValueError):
    pass


def _safe_name(value):
    text = re.sub(r'[^A-Za-z0-9_.\-]+', '_', str(value or '')).strip('._ ')
    return (text or 'src')[:60]


def _lc_version(exe: Path | None = None) -> tuple[int, int, int]:
    target = Path(exe or _LC)
    key = str(target)
    if key in _VERSION_CACHE:
        return _VERSION_CACHE[key]
    ver = (1, 3, 0)
    try:
        p = subprocess.run([key, '--version'], capture_output=True, timeout=10, **_SUBPROC_KW)
        text = (p.stdout or b'').decode('utf-8', 'replace').strip()
        m = re.search(r'(\d+)\.(\d+)(?:\.(\d+))?', text)
        if m:
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    except Exception:
        pass
    _VERSION_CACHE[key] = ver
    return ver


def _is_v17(exe: Path | None = None) -> bool:
    return _lc_version(exe) >= (1, 7, 0)


class LCBackend:
    def __init__(self, image_path, check=None, mount_root=None):
        self.image = str(Path(image_path).resolve())
        self.check = check or (lambda: False)
        if not _LC.exists():
            raise LCError('lovelycarve_cli_missing')
        self._exe = Path(_LC)
        self._v17 = _is_v17(self._exe)
        self.mount_root = Path(mount_root) if mount_root else None
        self._volume = None
        self._roots_cache = None
        self._session = None
        self._session_failed = False
        self._case_dir = None
        self._mounts = None
        self._mount_errors = {}
        self._mount_created = set()
        self._list_cache = {}
        self._read_cache = {}
        self._version = None
        self._lock = threading.RLock()

    @property
    def cli_version(self) -> tuple[int, int, int]:
        return _lc_version(self._exe)

    # ----- source version -------------------------------------------------
    def version(self):
        if self._version is None:
            st = Path(self.image).stat()
            self._version = f'{st.st_size}:{st.st_mtime_ns}'
        return self._version

    def _invalidate(self):
        self._list_cache.clear()
        self._read_cache.clear()
        self._version = None

    def _check_version(self):
        v = self.version()
        if self._version is not None and v != self._version:
            self._invalidate()
        self._version = v

    # ----- alias & path translation (v1.7.0) ------------------------------
    def _active_alias(self) -> str:
        if self._session:
            return _CASE_ALIAS
        return Path(self.image).stem

    def _alias_prefix(self) -> str:
        return '/' + self._active_alias()

    def _to_lc_path(self, path: str) -> str:
        p = self._norm(path)
        if not self._v17:
            return p
        pref = self._alias_prefix()
        if p == '/':
            return pref
        if p == pref or p.startswith(pref + '/'):
            return p
        return pref + p

    def _strip_alias(self, path: str) -> str:
        if not self._v17 or not isinstance(path, str):
            return path
        pref = self._alias_prefix()
        if path == pref:
            return '/'
        if path.startswith(pref + '/'):
            return path[len(pref):]
        return path

    def _normalize_items(self, items: list[dict]) -> list[dict]:
        if not self._v17:
            return items
        out = []
        for it in items:
            if not isinstance(it, dict):
                continue
            row = dict(it)
            if isinstance(row.get('path'), str):
                row['path'] = self._strip_alias(row['path'])
            out.append(row)
        return out

    # ----- process helpers ------------------------------------------------
    @staticmethod
    def _err_detail(stderr_bytes, default='lc_failed'):
        text = (stderr_bytes or b'').decode('utf-8', 'replace').strip()
        if not text:
            return default
        try:
            obj = json.loads(text)
            err = obj.get('error') if isinstance(obj, dict) else None
            if isinstance(err, dict):
                code = str(err.get('code') or '').strip()
                msg = str(err.get('message') or '').strip()
                msg = re.sub(r'[A-Za-z]:\\[^\s"\']+', '<path>', msg)
                if code and msg:
                    return f'{default}:{code}:{msg[:140]}'
                if msg:
                    return f'{default}:{msg[:140]}'
        except ValueError:
            pass
        clean = re.sub(r'[A-Za-z]:\\[^\s"\']+', '<path>', text.splitlines()[-1])
        return f'{default}:{clean[:140]}'

    def _raw_run(self, args, binary=False, timeout=_TIMEOUT, check=True):
        if check:
            self.check()
        if not isinstance(args, list) or not args:
            raise LCError('invalid_lc_args')
        cmd = [str(self._exe), '-q'] + args
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=timeout, **_SUBPROC_KW)
        except subprocess.TimeoutExpired:
            raise LCError('lc_timeout')
        if p.returncode != 0:
            raise LCError(self._err_detail(p.stderr))
        return p.stdout if binary else p.stdout.decode('utf-8', 'replace')

    def _case_path(self) -> Path:
        h = hashlib.sha256(self.image.encode('utf-8')).hexdigest()[:12]
        name = f'{_safe_name(Path(self.image).stem)}-{h}'
        if self.mount_root is not None:
            return self.mount_root.parent.parent / 'lc-cases' / name
        return Path(tempfile.gettempdir()) / 'pforensic-lc-cases' / name

    def _ensure_session_v17(self):
        cdir = self._case_path()
        cdir.parent.mkdir(parents=True, exist_ok=True)
        opened = False
        if (cdir / 'case.json').is_file() or cdir.exists():
            try:
                self._raw_run(['case', 'open', str(cdir), '--json'])
                opened = True
            except LCError:
                opened = False
        if not opened:
            try:
                self._raw_run(['case', 'new', str(cdir), '--name', _SESSION_PREFIX + cdir.name[-12:], '--open', '--json'])
                opened = True
            except LCError:
                self._session_failed = True
                return
        # Ensure the evidence is registered under the fixed ASCII alias.
        try:
            out = self._raw_run(['-C', str(cdir), 'ls', '/', '--json'])
            data = json.loads(out)
            names = {str(it.get('name') or '') for it in (data.get('items') or [])}
        except (LCError, ValueError):
            names = set()
        if _CASE_ALIAS not in names:
            try:
                self._raw_run(['-C', str(cdir), 'evidence', 'add', self.image, '--as', _CASE_ALIAS, '--json'])
            except LCError:
                # Re-check in case another process added it concurrently
                try:
                    out = self._raw_run(['-C', str(cdir), 'ls', '/', '--json'])
                    data = json.loads(out)
                    if not any(str(it.get('name') or '') == _CASE_ALIAS for it in (data.get('items') or [])):
                        self._session_failed = True
                        return
                except (LCError, ValueError):
                    self._session_failed = True
                    return
        self._case_dir = cdir
        self._session = str(cdir)

    def _ensure_session(self):
        with self._lock:
            if self._session is not None or self._session_failed:
                return
            if self._v17:
                self._ensure_session_v17()
                return
            name = _SESSION_PREFIX + hashlib.sha256(self.image.encode()).hexdigest()[:12]
            try:
                out = self._raw_run(['sessions', 'get', name])
                running = '"running":true' in out or '"running": true' in out
            except LCError:
                running = False
            if not running:
                try:
                    self._raw_run(['-i', self.image, 'sessions', 'open', name])
                except LCError:
                    self._session_failed = True
                    return
            self._session = name

    def _run(self, args, binary=False, timeout=_TIMEOUT, allow_incomplete=False):
        self.check()
        self._check_version()
        self._ensure_session()
        if self._v17:
            if self._session:
                cmd = [str(self._exe), '-q', '-C', self._session] + args
            else:
                cmd = [str(self._exe), '-q', '--image', self.image] + args
        else:
            if self._session:
                cmd = [str(self._exe), '-q', '--session', self._session] + args
            else:
                cmd = [str(self._exe), '-q', '--image', self.image] + args
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=timeout, **_SUBPROC_KW)
        except subprocess.TimeoutExpired:
            raise LCError('lc_timeout')
        # LovelyCarve 1.7.0 uses exit code 2 (incompleteResult) when results/analyze
        # succeeds with valid JSON on stdout while emitting non-fatal warnings on stderr.
        ok_incomplete = (self._v17 and allow_incomplete and p.returncode == 2
                         and bool((p.stdout or b'').strip()))
        if p.returncode != 0 and not ok_incomplete:
            raise LCError(self._err_detail(p.stderr))
        return p.stdout if binary else p.stdout.decode('utf-8', 'replace')

    def close(self):
        # Cleanup must not be blocked by a cancelled/expired run check: the
        # runtime calls this from its finally block after stop or timeout.
        with self._lock:
            if self._session:
                try:
                    if self._v17:
                        self._raw_run(['case', 'close', self._session, '--json'], check=False)
                    else:
                        self._raw_run(['sessions', 'close', self._session], check=False)
                except LCError:
                    pass
                self._session = None

    # ----- roots / mounts -------------------------------------------------
    def _roots(self):
        if self._roots_cache is not None:
            return self._roots_cache
        if self._v17:
            self._ensure_session()
            out = self._run(['ls', self._to_lc_path('/'), '--limit', '500', '--json'])
            data = json.loads(out)
            self._roots_cache = self._normalize_items(data.get('items') or [])
        else:
            out = self._run(['files', 'list', '--path', '/', '--page-size', '500'])
            data = json.loads(out)
            self._roots_cache = data.get('items') or []
        return self._roots_cache

    def _root_ids(self):
        ids = []
        try:
            for it in self._roots():
                if it.get('kind') == 'dir' and it.get('id'):
                    ids.append('/' + str(it['id']))
        except LCError:
            pass
        return ids

    def _pick_volume(self):
        dirs = [it for it in self._roots() if it.get('kind') == 'dir']
        if not dirs:
            raise LCError('no_lc_volume')
        best = max(dirs, key=lambda it: int(it.get('size') or 0))
        return '/' + best['id']

    def _ensure_mounts(self):
        with self._lock:
            if self._mounts is not None:
                return self._mounts
            self._mounts = {}
            if self.mount_root is None:
                return self._mounts
            try:
                self.mount_root.mkdir(parents=True, exist_ok=True)
            except OSError:
                return self._mounts
            try:
                roots = self._roots()
            except LCError:
                return self._mounts
            if self._v17 and not self._session:
                # v1.7.0 mount requires an open case daemon
                return self._mounts
            existing = {}
            try:
                ml_cmd = ['mount', '--json'] if self._v17 else ['mounts', 'list']
                data = json.loads(self._run(ml_cmd))
                for m in data if isinstance(data, list) else data.get('items') or []:
                    if isinstance(m, dict) and m.get('rootNodeId') and m.get('mountPoint'):
                        existing['/' + str(m['rootNodeId'])] = Path(m['mountPoint'])
            except (LCError, ValueError):
                existing = {}

            for it in roots:
                if it.get('kind') != 'dir' or not it.get('id'):
                    continue
                rid = '/' + str(it['id'])
                if rid in existing:
                    self._mounts[rid] = existing[rid]
                    continue
                target = self.mount_root / _safe_name(it['id'])
                try:
                    # A stale junction keeps the directory non-empty for mkdir.
                    # os.rmdir removes only the junction itself, never its target.
                    if hasattr(os.path, 'isjunction') and os.path.isjunction(target):
                        os.rmdir(target)
                    elif target.exists() and not any(target.iterdir()):
                        os.rmdir(target)
                    target.mkdir(parents=True, exist_ok=True)
                    if self._v17:
                        self._run(['mount', self._to_lc_path(rid), str(target), '--json'])
                    else:
                        self._run(['mounts', 'create', rid, '--mount-point', str(target)])
                    ready = target.is_dir()
                    if not ready:
                        import time as _time
                        for _ in range(40):
                            _time.sleep(0.05)
                            if target.is_dir():
                                ready = True
                                break
                    if not ready:
                        raise LCError('mount_point_missing')
                    self._mounts[rid] = target
                    self._mount_created.add(rid)
                except (LCError, OSError) as exc:
                    self._mount_errors[rid] = str(exc)[:120] or 'mount_failed'
                    self._mounts.pop(rid, None)
            return self._mounts

    @property
    def mount_root_path(self):
        return str(self.mount_root) if self.mount_root is not None else ''

    def mounted_roots_map(self):
        """Return currently mounted read-only root directories {root_id: path}."""
        if not self._mounts:
            return {}
        out = {}
        for rid, mp in sorted(self._mounts.items()):
            try:
                if mp.is_dir():
                    out[rid] = str(mp)
            except OSError:
                pass
        return out

    def mount_info(self):
        """Read-only mount manifest/coverage for this source (never a host path)."""
        if self._mounts is None:
            return {'mode': 'uninitialized', 'mounted_roots': 0, 'roots': [],
                    'coverage': 'readonly_mount_lazy_with_cli_fallback'}
        mounts = self._mounts
        mode = 'dokan' if mounts else 'cli'
        entries = []
        for rid in sorted(self._mount_created | set(mounts)):
            if rid in mounts:
                try:
                    exists = mounts[rid].is_dir()
                except OSError:
                    exists = False
                entries.append({'root': rid, 'mode': 'dokan' if exists else 'cli',
                                'mounted': bool(exists), 'reason': 'ok' if exists else 'mount_point_missing'})
            else:
                entries.append({'root': rid, 'mode': 'cli', 'mounted': False,
                                'reason': self._mount_errors.get(rid, 'mount_failed')})
        return {'mode': mode, 'mounted_roots': len(mounts), 'roots': entries,
                'coverage': 'readonly_mount_with_cli_fallback'}

    def _cleanup_run(self, args, timeout=_TIMEOUT):
        """Run a cleanup CLI call without cancellation checks or new sessions."""
        base = [str(self._exe), '-q']
        if self._v17:
            if not self._session:
                raise LCError('no_active_case')
            base += ['-C', self._session]
        else:
            if self._session:
                base += ['--session', self._session]
            else:
                base += ['--image', self.image]
        try:
            p = subprocess.run(base + list(args), capture_output=True, timeout=timeout, **_SUBPROC_KW)
        except subprocess.TimeoutExpired:
            raise LCError('lc_timeout')
        if p.returncode != 0:
            raise LCError('lc_failed')
        return p.stdout.decode('utf-8', 'replace')

    def release_mounts(self):
        """Unmount only mounts created under this instance's private mount root."""
        if self.mount_root is None:
            return {}
        released = []
        try:
            ml_cmd = ['mount', '--json'] if self._v17 else ['mounts', 'list']
            data = json.loads(self._cleanup_run(ml_cmd))
            rows = data if isinstance(data, list) else data.get('items') or []
        except (LCError, ValueError):
            rows = []
        root = os.path.normcase(os.path.abspath(str(self.mount_root)))
        for m in rows:
            if not isinstance(m, dict) or not m.get('id') or not m.get('mountPoint'):
                continue
            # Do NOT call Path.resolve() here: on Windows, Dokan mount points are
            # volume reparse points that resolve to \\?\Volume{...}\ instead of
            # the mount directory path.
            mp = os.path.normcase(os.path.abspath(str(m['mountPoint'])))
            if mp == root or mp.startswith(root + os.sep):
                try:
                    if self._v17:
                        self._cleanup_run(['umount', str(m['id']), '-y', '--json'])
                    else:
                        self._cleanup_run(['mounts', 'delete', str(m['id']), '-f'])
                    released.append(str(m.get('rootNodeId') or m['id']))
                except LCError:
                    pass
        self._mounts = None
        self._mount_created.clear()
        self._list_cache.clear()
        self._read_cache.clear()
        return {'released': released, 'mode': 'dokan'}

    def _mount_for(self, path):
        mounts = self._ensure_mounts()
        if not mounts:
            return None
        p = self._norm(path)
        if p == '/':
            return None
        for rid, base in mounts.items():
            if p == rid:
                return base
            if p.startswith(rid + '/'):
                rel = p[len(rid) + 1:]
                return base.joinpath(*rel.split('/'))

        try:
            vol = self.volume
        except LCError:
            return None
        base = mounts.get(vol)
        if base is None:
            return None
        rel = p[len(vol):] if p.startswith(vol) else p.lstrip('/')
        return base.joinpath(*rel.split('/'))

    def mounted_path(self, path):
        """Return a read-only local Path inside the Dokan mount if available.

        Intended strictly for internal read-only adapter invocation (e.g.
        large registry hives >64 MiB); callers must never expose this path to
        the model. Returns None when unmounted, missing, directory, or symlink.
        """
        m = self._mount_for(path)
        if m is None:
            return None
        try:
            if not m.is_symlink() and m.is_file():
                return m
        except OSError:
            return None
        return None

    # ----- path helpers ---------------------------------------------------
    @staticmethod
    def _norm(path):
        p = str(path).replace(chr(92), '/')
        if not p.startswith('/'):
            p = '/' + p
        return p

    @property
    def volume(self):
        if self._volume is None:
            self._volume = self._pick_volume()
        return self._volume

    def resolve(self, path):
        p = self._norm(path)
        if p == '/':
            return '/'
        if p.startswith('/part:') or p.startswith('/分区') or p.startswith('/tar:'):
            return p
        for rid in self._root_ids():
            if p == rid or p.startswith(rid + '/'):
                return p
        return self.volume + p

    # ----- listings -------------------------------------------------------
    def listdir(self, path='/', limit=_MAX_LIST):
        p = self._norm(path)
        key = ('list', p, limit)
        cached = self._list_cache.get(key)
        if cached is not None:
            return cached
        items = None
        mount = self._mount_for(p)
        if mount is not None and mount.is_dir():
            items = self._list_from_mount(mount, p, limit)
        if items is None:
            items = self._list_via_lc(p, limit)
        self._list_cache[key] = items
        return items

    def _list_from_mount(self, mount, p, limit):
        try:
            entries = list(os.scandir(mount))
        except OSError:
            return None
        items = []
        for entry in sorted(entries, key=lambda e: e.name.lower()):
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if entry.is_symlink():
                kind = 'symlink'
            elif entry.is_dir(follow_symlinks=False):
                kind = 'dir'
            else:
                kind = 'file'
            rel = p.rstrip('/') + '/' + entry.name if p != '/' else '/' + entry.name
            link = None
            if entry.is_symlink():
                try:
                    link = os.readlink(entry.path)
                except OSError:
                    link = None
            items.append(dict(id=rel, name=entry.name, kind=kind, size=info.st_size,
                              deleted=False, linkTarget=link))
            if len(items) >= limit:
                break
        return items

    def _list_via_lc(self, p, limit):
        if p == '/':
            return list(self._roots())[:limit]
        root_ids = self._root_ids()
        if p in root_ids or p.startswith('/part:') or p.startswith('/分区') or p.startswith('/tar:'):
            targets = [p]
        else:
            targets = []
            try:
                targets.append(self.volume + p)
            except LCError:
                pass
            for rid in root_ids:
                cand = rid + p
                if cand not in targets:
                    targets.append(cand)
        last = None
        for target in targets:
            try:
                if self._v17:
                    out = self._run(['ls', self._to_lc_path(target),
                                     '--limit', str(min(5000, limit)), '--json'])
                else:
                    out = self._run(['files', 'list', '--path', target,
                                     '--page-size', str(min(500, limit))])
            except LCError as exc:
                last = exc
                continue
            data = json.loads(out)
            items = self._normalize_items(data.get('items') or [])
            return items[:limit]
        raise last or LCError('lc_list_failed')

    def stat(self, path):
        resolved = self.resolve(path)
        if self._v17:
            out = self._run(['stat', self._to_lc_path(resolved), '--json'])
            data = json.loads(out)
            if isinstance(data, dict):
                for k in ('path', 'parent'):
                    if isinstance(data.get(k), str):
                        data[k] = self._strip_alias(data[k])
            return data
        out = self._run(['files', 'get', resolved])
        return json.loads(out)

    # ----- reads ----------------------------------------------------------
    def read(self, path, max_bytes=MAX_READ_BYTES):
        p = self._norm(path)
        key = ('read', p, max_bytes)
        cached = self._read_cache.get(key)
        if cached is not None:
            return cached
        data = None
        mount = self._mount_for(p)
        if mount is not None:
            data = self._read_from_mount(mount, max_bytes)
        if data is None:
            data = self._read_via_lc(p, max_bytes)
        if len(data) > max_bytes:
            raise LCError('lc_read_too_large')
        self._read_cache[key] = data
        return data

    def _read_from_mount(self, mount, max_bytes):
        if mount.is_dir():
            raise LCError('lc_read_not_found')
        try:
            with open(mount, 'rb') as handle:
                return handle.read(max_bytes)
        except OSError:
            pass
        try:
            real = os.path.realpath(mount)
            if real and Path(real) != Path(mount):
                with open(real, 'rb') as handle:
                    return handle.read(max_bytes)
        except OSError:
            return None
        return None

    def _read_via_lc(self, p, max_bytes):
        root_ids = self._root_ids()
        if (p.startswith('/part:') or p.startswith('/tar:') or p in root_ids
                or any(p.startswith(rid + '/') for rid in root_ids)):
            candidates = [p]
        else:
            candidates = []
            try:
                candidates.append(self.volume + p)
            except LCError:
                pass
            for rid in root_ids:
                cand = rid + p
                if cand not in candidates:
                    candidates.append(cand)
        empty_hit = False
        for target in candidates:
            try:
                if self._v17:
                    out = self._run(['cat', self._to_lc_path(target), '--length', str(max_bytes)], binary=True)
                else:
                    out = self._run(['files', 'read', target, '--length', str(max_bytes)], binary=True)
            except LCError:
                continue
            if len(out) > max_bytes:
                raise LCError('lc_read_too_large')
            if out:
                return out
            empty_hit = True
        if empty_hit:
            return b''
        raise LCError('lc_read_not_found')

    def extract_to(self, path, dest, max_bytes=MAX_EXTRACT_BYTES):
        """Stream an image file to disk without loading it into memory.

        Returns (size, sha256_hex). Raises LCError('lc_read_too_large') if the
        file exceeds max_bytes. Uses Dokan mount when available, else streams
        `lovelycarve-cli cat`.
        """
        p = self._norm(path)
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(f'{dest.name}.tmp.{threading.get_ident()}')
        try:
            mount = self._mount_for(p)
            if mount is not None and not mount.is_dir():
                try:
                    if mount.is_file():
                        h = hashlib.sha256()
                        total = 0
                        with open(mount, 'rb') as src, open(tmp, 'wb') as dst:
                            while True:
                                chunk = src.read(1024 * 1024)
                                if not chunk:
                                    break
                                total += len(chunk)
                                if total > max_bytes:
                                    raise LCError('lc_read_too_large')
                                h.update(chunk)
                                dst.write(chunk)
                        os.replace(tmp, dest)
                        return total, h.hexdigest()
                except LCError:
                    raise
                except OSError:
                    pass
            self.check()
            self._check_version()
            self._ensure_session()
            root_ids = self._root_ids()
            if (p.startswith('/part:') or p.startswith('/tar:') or p in root_ids
                    or any(p.startswith(rid + '/') for rid in root_ids)):
                candidates = [p]
            else:
                candidates = []
                try:
                    candidates.append(self.volume + p)
                except LCError:
                    pass
                for rid in root_ids:
                    cand = rid + p
                    if cand not in candidates:
                        candidates.append(cand)
            last_err = None
            for target in candidates:
                if self._v17:
                    base_cmd = [str(self._exe), '-q', '-C', self._session] if self._session else [str(self._exe), '-q', '--image', self.image]
                    cmd = base_cmd + ['cat', self._to_lc_path(target), '--length', str(max_bytes + 1)]
                else:
                    base_cmd = [str(self._exe), '-q', '--session', self._session] if self._session else [str(self._exe), '-q', '--image', self.image]
                    cmd = base_cmd + ['files', 'read', target, '--length', str(max_bytes + 1)]
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **_SUBPROC_KW)
                h = hashlib.sha256()
                total = 0
                try:
                    with open(tmp, 'wb') as dst:
                        while True:
                            chunk = proc.stdout.read(1024 * 1024)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > max_bytes:
                                proc.kill()
                                proc.wait(timeout=5)
                                raise LCError('lc_read_too_large')
                            h.update(chunk)
                            dst.write(chunk)
                    stderr_bytes = proc.stderr.read() if proc.stderr else b''
                    rc = proc.wait(timeout=max(_TIMEOUT, 180))
                except LCError:
                    raise
                except Exception as exc:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                    last_err = LCError(str(exc))
                    continue
                if rc == 0:
                    os.replace(tmp, dest)
                    return total, h.hexdigest()
                last_err = LCError(self._err_detail(stderr_bytes))
            raise last_err or LCError('lc_read_not_found')
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass

    def hash(self, path):
        resolved = self.resolve(path)
        if self._v17:
            out = self._run(['hash', self._to_lc_path(resolved), '--json'])
            d = json.loads(out)
            items = d.get('items') if isinstance(d, dict) else None
            if isinstance(items, list) and items and isinstance(items[0], dict):
                return items[0].get('sha256') or ''
            return (d.get('sha256') or '') if isinstance(d, dict) else ''
        out = self._run(['files', 'hash', resolved])
        d = json.loads(out)
        return d.get('sha256') or ''

    # ----- v1.7.0 native forensic helpers (read-only, bounded) ------------
    def inspect(self, path, fmt='auto', timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        resolved = self.resolve(path)
        out = self._run(['inspect', self._to_lc_path(resolved), '--as', str(fmt or 'auto'), '--json'],
                        timeout=timeout)
        return json.loads(out)

    def identify(self, path, timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        resolved = self.resolve(path)
        out = self._run(['identify', self._to_lc_path(resolved), '--json'], timeout=timeout)
        return json.loads(out)

    def sqlite_tables(self, path, timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        resolved = self.resolve(path)
        out = self._run(['sqlite', 'tables', self._to_lc_path(resolved), '--json'], timeout=timeout)
        return json.loads(out)

    def sqlite_query(self, path, sql, limit=200, timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        resolved = self.resolve(path)
        out = self._run(['sqlite', 'query', self._to_lc_path(resolved), str(sql),
                         '--limit', str(limit), '--json'], timeout=timeout)
        return json.loads(out)

    # ----- v1.7.0 plugin analyzer helpers (read-only, bounded) ------------
    def analyze_ls(self, timeout=30):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        if not self._session:
            raise LCError('lc_case_required')
        out = self._run(['analyze', 'ls', '--json'], timeout=timeout, allow_incomplete=True)
        data = json.loads(out)
        targets = []
        for t in (data.get('targets') or []):
            if not isinstance(t, dict):
                continue
            targets.append({
                'id': t.get('id', ''),
                'kind': t.get('kind', ''),
                'label': t.get('label', ''),
                'analyzers': list(t.get('analyzers') or []),
            })
        return {'targets': targets}

    def analyze_run(self, plugin_spec, target=None, timeout=90):
        if not self._v17:
            raise LCError('lc_v17_required')
        with self._lock:
            self._ensure_session()
            if not self._session:
                raise LCError('lc_case_required')
            cmd = ['analyze', 'run', str(plugin_spec)]
            if target is not None and str(target) != '':
                cmd += ['--target', str(target)]
            cmd += ['--wait', '--json']
            out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        data = json.loads(out)
        tasks = []
        for t in (data.get('tasks') or []):
            if not isinstance(t, dict):
                continue
            tasks.append({
                'analyzer': t.get('analyzer'),
                'status': t.get('status'),
                'recordCount': int(t.get('recordCount') or 0),
                'recordTypes': dict(t.get('recordTypes') or {}),
                'target': t.get('target'),
                'error': t.get('error'),
            })
        return {'created': int(data.get('created') or len(tasks)), 'tasks': tasks}

    def results_rows(self, record_type, target=None, analyzer=None, keyword=None, limit=50, timeout=30):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        if not self._session:
            raise LCError('lc_case_required')
        lim = max(1, min(int(limit or 50), 200))
        cmd = ['results', 'rows', str(record_type), '--limit', str(lim)]
        if target is not None:
            cmd += ['--target', str(target)]
        if analyzer:
            cmd += ['--analyzer', str(analyzer)]
        if keyword:
            cmd += ['--keyword', str(keyword)]
        cmd += ['--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        data = json.loads(out)
        raw_items = data.get('items') if isinstance(data, dict) else None
        if raw_items is None and isinstance(data, dict):
            raw_items = data.get('rows') or []
        rows = []
        for it in (raw_items or [])[:lim]:
            if not isinstance(it, dict):
                continue
            sources = []
            for s in (it.get('sources') or []):
                if isinstance(s, dict):
                    src = dict(s)
                    if isinstance(src.get('address'), str):
                        src['address'] = self._strip_alias(src['address'])
                    sources.append({k: src[k] for k in ('address', 'path', 'root', 'note') if k in src})
            rows.append({
                'recordType': it.get('recordType') or str(record_type),
                'title': it.get('title'),
                'values': it.get('values') if isinstance(it.get('values'), dict) else {},
                'sources': sources[:3],
            })
        return {'recordType': str(record_type), 'total': len(rows), 'rows': rows}

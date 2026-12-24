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
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]


def _resolve_lc_exe() -> Path:
    env_p = os.environ.get('LOVELYCARVE_CLI', '').strip()
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    for cfg_rel, section, keys in (
        ('config/tool_paths.json', 'paths', ('lovelycarve_cli', 'lovelycarve')),
        ('tools/toolbox.json', 'tools', ('lovelycarve_cli', 'lovelycarve')),
    ):
        try:
            cfg = json.loads((_ROOT / cfg_rel).read_text(encoding='utf-8-sig'))
            sec = cfg.get(section) if isinstance(cfg, dict) else None
            if isinstance(sec, dict):
                for k in keys:
                    val = sec.get(k)
                    raw = val.get('path') if isinstance(val, dict) else val
                    if isinstance(raw, str) and raw.strip() and Path(raw).is_file():
                        return Path(raw)
        except (OSError, ValueError):
            pass
    bundled = _ROOT / 'tools' / 'lovelycarve-cli.exe'
    if bundled.is_file():
        return bundled
    found = shutil.which('lovelycarve-cli') or shutil.which('lovelycarve-cli.exe')
    if found:
        return Path(found)
    return bundled


_LC = _resolve_lc_exe()
_SUBPROC_KW = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
MAX_READ_BYTES = 32 * 1024 * 1024
MAX_EXTRACT_BYTES = 512 * 1024 * 1024
_MAX_LIST = 1000
_MAX_LIST_CACHE = 512
_MAX_READ_CACHE_BYTES = 64 * 1024 * 1024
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
        self._read_cache_bytes = 0
        self._version = None
        self._lock = threading.RLock()

    def _assert_not_cancelled(self):
        if self.check():
            raise LCError('lc_cancelled')

    @staticmethod
    def _parse_json(text):
        try:
            return json.loads(text)
        except (ValueError, TypeError):
            raise LCError('lc_invalid_json')

    @property
    def cli_version(self) -> tuple[int, int, int]:
        return _lc_version(self._exe)

    # ----- source version -------------------------------------------------
    def version(self):
        st = Path(self.image).stat()
        v = f'{st.st_size}:{st.st_mtime_ns}'
        if self._version is None:
            self._version = v
        return v

    def _invalidate(self):
        with self._lock:
            self._list_cache.clear()
            self._read_cache.clear()
            self._read_cache_bytes = 0
            self._version = None

    def _check_version(self):
        try:
            st = Path(self.image).stat()
        except OSError:
            raise LCError('lc_image_missing')
        v = f'{st.st_size}:{st.st_mtime_ns}'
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
        if self._session is None and not self._session_failed:
            self._ensure_session()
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
            self._assert_not_cancelled()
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
                # Rotate a corrupted leftover case directory so `case new` can succeed.
                if cdir.exists():
                    try:
                        cdir = cdir.with_name(f'{cdir.name}-{os.getpid()}-{int(time.time())}')
                    except OSError:
                        pass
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
            data = self._parse_json(out)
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
                    data = self._parse_json(out)
                    if not any(str(it.get('name') or '') == _CASE_ALIAS for it in (data.get('items') or [])):
                        try:
                            self._raw_run(['case', 'close', str(cdir), '--json'], check=False)
                        except LCError:
                            pass
                        self._session_failed = True
                        return
                except (LCError, ValueError):
                    try:
                        self._raw_run(['case', 'close', str(cdir), '--json'], check=False)
                    except LCError:
                        pass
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
        self._assert_not_cancelled()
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
            if self._mounts:
                try:
                    self.release_mounts()
                except Exception:
                    pass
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
        with self._lock:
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
        with self._lock:
            mounts_snap = dict(self._mounts) if self._mounts else {}
        if not mounts_snap:
            return {}
        out = {}
        for rid, mp in sorted(mounts_snap.items()):
            try:
                if mp.is_dir():
                    out[rid] = str(mp)
            except OSError:
                pass
        return out

    def mount_info(self):
        """Read-only mount manifest/coverage for this source (never a host path)."""
        with self._lock:
            if self._mounts is None:
                return {'mode': 'uninitialized', 'mounted_roots': 0, 'roots': [],
                        'coverage': 'readonly_mount_lazy_with_cli_fallback'}
            mounts = dict(self._mounts)
            created = set(self._mount_created)
            errors = dict(self._mount_errors)
        mode = 'dokan' if mounts else 'cli'
        entries = []
        for rid in sorted(created | set(mounts) | set(errors)):
            if rid in mounts:
                try:
                    exists = mounts[rid].is_dir()
                except OSError:
                    exists = False
                entries.append({'root': rid, 'mode': 'dokan' if exists else 'cli',
                                'mounted': bool(exists), 'reason': 'ok' if exists else 'mount_point_missing'})
            else:
                entries.append({'root': rid, 'mode': 'cli', 'mounted': False,
                                'reason': errors.get(rid, 'mount_failed')})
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
        with self._lock:
            released = []
            try:
                ml_cmd = ['mount', '--json'] if self._v17 else ['mounts', 'list']
                data = self._parse_json(self._cleanup_run(ml_cmd))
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
            self._read_cache_bytes = 0
            return {'released': released, 'mode': 'dokan'}

    @staticmethod
    def _safe_rel_join(base: Path, rel: str) -> Path | None:
        if not rel:
            return base
        parts = [seg for seg in rel.split('/') if seg]
        for seg in parts:
            if seg in ('.', '..') or ':' in seg or '\\' in seg or '\x00' in seg:
                return None
        cand = base.joinpath(*parts)
        base_norm = os.path.normcase(os.path.abspath(str(base)))
        cand_norm = os.path.normcase(os.path.abspath(str(cand)))
        if cand_norm != base_norm and not cand_norm.startswith(base_norm + os.sep):
            return None
        return cand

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
                return self._safe_rel_join(base, p[len(rid) + 1:])

        try:
            vol = self.volume
        except LCError:
            return None
        base = mounts.get(vol)
        if base is None:
            return None
        if p == vol:
            return base
        rel = p[len(vol) + 1:] if p.startswith(vol + '/') else p.lstrip('/')
        return self._safe_rel_join(base, rel)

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
        with self._lock:
            cached = self._list_cache.get(key)
        if cached is not None:
            return cached
        items = None
        mount = self._mount_for(p)
        if mount is not None:
            try:
                is_dir = not mount.is_symlink() and mount.is_dir()
            except OSError:
                is_dir = False
            if is_dir:
                items = self._list_from_mount(mount, p, limit)
        if items is None:
            items = self._list_via_lc(p, limit)
        with self._lock:
            if len(self._list_cache) >= _MAX_LIST_CACHE:
                self._list_cache.clear()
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

    def stat(self, path, content=False, timeout=20):
        resolved = self.resolve(path) if path and path != '/' else '/'
        if self._v17:
            self._ensure_session()
            cmd = ['stat', self._to_lc_path(resolved)]
            if content:
                cmd += ['--content']
            cmd += ['--json']
            out = self._run(cmd, timeout=timeout, allow_incomplete=True)
            data = self._parse_json(out)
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
        with self._lock:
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
        with self._lock:
            if len(data) <= _MAX_READ_CACHE_BYTES:
                if self._read_cache_bytes + len(data) > _MAX_READ_CACHE_BYTES:
                    self._read_cache.clear()
                    self._read_cache_bytes = 0
                self._read_cache[key] = data
                self._read_cache_bytes += len(data)
        return data

    def _read_from_mount(self, mount, max_bytes):
        try:
            # Never follow symlinks inside an untrusted forensic image onto the host OS.
            if os.path.islink(mount):
                return None
            if mount.is_dir():
                raise LCError('lc_read_not_found')
            with open(mount, 'rb') as handle:
                return handle.read(max_bytes + 1)
        except LCError:
            raise
        except OSError:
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
            if mount is not None:
                try:
                    is_reg = (not os.path.islink(mount)) and (not mount.is_dir()) and mount.is_file()
                except OSError:
                    is_reg = False
                if is_reg:
                    try:
                        h = hashlib.sha256()
                        total = 0
                        with open(mount, 'rb') as src, open(tmp, 'wb') as dst:
                            while True:
                                self._assert_not_cancelled()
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
            self._assert_not_cancelled()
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
                stderr_chunks = []

                def _drain_stderr(pipe=proc.stderr, acc=stderr_chunks):
                    if pipe is None:
                        return
                    kept = 0
                    try:
                        while True:
                            buf = pipe.read(8192)
                            if not buf:
                                break
                            if kept < 65536:
                                acc.append(buf[:65536 - kept])
                                kept += len(buf)
                    except OSError:
                        pass

                err_thread = threading.Thread(target=_drain_stderr, daemon=True)
                err_thread.start()
                h = hashlib.sha256()
                total = 0
                try:
                    with open(tmp, 'wb') as dst:
                        while True:
                            self._assert_not_cancelled()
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
                    rc = proc.wait(timeout=max(_TIMEOUT, 180))
                    err_thread.join(timeout=5)
                    stderr_bytes = b''.join(stderr_chunks)
                except LCError:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                    raise
                except Exception as exc:
                    try:
                        proc.kill()
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                    last_err = LCError(str(exc))
                    continue
                finally:
                    for pipe in (proc.stdout, proc.stderr):
                        if pipe is not None:
                            try:
                                pipe.close()
                            except OSError:
                                pass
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
                        timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def identify(self, path, timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        resolved = self.resolve(path)
        out = self._run(['identify', self._to_lc_path(resolved), '--json'],
                        timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def sqlite_tables(self, path, timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        resolved = self.resolve(path)
        out = self._run(['sqlite', 'tables', self._to_lc_path(resolved), '--json'],
                        timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def sqlite_query(self, path, sql, limit=50, timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        lim = max(1, min(int(limit or 50), 200))
        resolved = self.resolve(path)
        out = self._run(['sqlite', 'query', self._to_lc_path(resolved), str(sql),
                         '--limit', str(lim), '--json'], timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def sqlite_deleted(self, path, table=None, limit=100, timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        lim = max(1, min(int(limit or 100), 200))
        resolved = self.resolve(path)
        cmd = ['sqlite', 'deleted', self._to_lc_path(resolved), '--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
        if isinstance(data, dict):
            for k in ('items', 'records', 'rows'):
                if isinstance(data.get(k), list):
                    rows = data[k]
                    if table:
                        rows = [r for r in rows if isinstance(r, dict) and str(r.get('table') or '').lower() == str(table).lower()]
                    data[k] = rows[:lim]
        return data

    def volumes(self, timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        out = self._run(['volumes', '--json'], timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
        items = self._normalize_items(data.get('items') or []) if isinstance(data, dict) else []
        return {'items': items}

    def encryption(self, path='/', timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path) if path and path != '/' else '/'
        out = self._run(['encryption', self._to_lc_path(resolved), '--json'], timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def find(self, pattern, under=None, kind=None, deleted=None, min_size=None, max_size=None, limit=200, offset=0, timeout=25):
        """Instant native volume-index search across entire image (zero 35k Dokan walk truncation)."""
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        lim = max(1, min(int(limit or 200), 1000))
        off = max(0, int(offset or 0))
        cmd = ['find', str(pattern), '--limit', str(lim), '--offset', str(off)]
        if under and str(under).strip() not in ('', '/'):
            resolved_under = self.resolve(str(under))
            cmd += ['--under', self._to_lc_path(resolved_under)]
        if kind in ('file', 'dir', 'symlink'):
            cmd += ['--type', kind]
        if deleted is True:
            cmd += ['--deleted']
        elif deleted is False:
            cmd += ['--no-deleted']
        if min_size:
            cmd += ['--min-size', str(min_size)]
        if max_size:
            cmd += ['--max-size', str(max_size)]
        cmd += ['--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
        items = self._normalize_items(data.get('items') or []) if isinstance(data, dict) else []
        return {
            'total': int((data or {}).get('total') or len(items)),
            'truncated': bool((data or {}).get('truncated')),
            'unindexed': list((data or {}).get('unindexed') or []),
            'items': items[:lim],
        }

    def grep(self, pattern, path=None, regex=False, hex_mode=False, ignore_case=True,
             name=None, max_size=None, limit=100, timeout=45):
        """Search file contents inside the read-only image via LovelyCarve native grep."""
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        lim = max(1, min(int(limit or 100), 200))
        cmd = ['grep', str(pattern)]
        if path and str(path).strip() not in ('', '/'):
            resolved_p = self.resolve(str(path))
            cmd += [self._to_lc_path(resolved_p)]
        if regex:
            cmd += ['-E']
        if hex_mode:
            cmd += ['-X']
        if ignore_case and not hex_mode:
            cmd += ['-i']
        if name:
            cmd += ['--name', str(name)]
        if max_size:
            cmd += ['--max-size', str(max_size)]
        cmd += ['--limit', str(lim), '--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
        if isinstance(data, dict) and isinstance(data.get('items'), list):
            data['items'] = self._normalize_items(data['items'])[:lim]
        return data

    def index_ensure(self, timeout=25):
        """Ensure .lcx volume indexes are built for all indexable volumes (0 Dokan walk!)."""
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        vols = (self.volumes(timeout=15) or {}).get('items') or []
        built = []
        for v in vols:
            vid = str(v.get('id') or '')
            idx_st = v.get('index')
            if not vid or vid.startswith(('unsupported:', 'diskgap:')):
                continue
            if idx_st == 'ready':
                continue
            try:
                self._run(['index', 'build', self._to_lc_path('/' + vid), '--json'], timeout=15, allow_incomplete=True)
                built.append(vid)
            except LCError:
                continue
        if built:
            try:
                self._run(['tasks', 'wait', '--json'], timeout=timeout, allow_incomplete=True)
            except LCError:
                pass
        return {'built': built, 'volumes': [(v.get('id'), v.get('index')) for v in (self.volumes(timeout=10) or {}).get('items', [])]}

    def tree(self, path='/', depth=2, name=None, limit=200, timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        d = max(1, min(int(depth or 2), 16))
        lim = max(1, min(int(limit or 200), 1000))
        resolved = self.resolve(path) if path and path != '/' else '/'
        cmd = ['tree', self._to_lc_path(resolved), '--depth', str(d), '--limit', str(lim)]
        if name:
            cmd += ['--name', str(name)]
        cmd += ['--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def text(self, path, encoding=None, offset=0, max_bytes=65536, timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path)
        mb = max(64, min(int(max_bytes or 65536), 512 * 1024))
        cmd = ['text', self._to_lc_path(resolved), '--offset', str(max(0, int(offset or 0))), '--max-bytes', str(mb)]
        if encoding:
            cmd += ['--encoding', str(encoding)]
        cmd += ['--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def strings(self, path, encoding='ascii', min_length=4, limit=200, timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path)
        enc = encoding if encoding in ('ascii', 'utf-8', 'utf-16le', 'utf-16be') else 'ascii'
        ml = max(2, min(int(min_length or 4), 256))
        lim = max(1, min(int(limit or 200), 1000))
        cmd = ['strings', self._to_lc_path(resolved), '--encoding', enc, '--min-length', str(ml), '--limit', str(lim), '--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def file_hash(self, path, algo='md5,sha1,sha256', timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path)
        cmd = ['hash', self._to_lc_path(resolved), '--algo', str(algo or 'md5,sha1,sha256'), '--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def streams(self, path, timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path)
        out = self._run(['streams', self._to_lc_path(resolved), '--json'], timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def vss_ls(self, path='/', timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path) if path and path != '/' else '/'
        out = self._run(['vss', 'ls', self._to_lc_path(resolved), '--json'], timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def ocr(self, path, timeout=30):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path)
        try:
            out = self._run(['ocr', self._to_lc_path(resolved), '--json'], timeout=timeout, allow_incomplete=True)
        except LCError as exc:
            msg = str(exc)
            if any(k in msg for k in ('未启用', 'build-full', 'OCR', 'ocr')):
                raise LCError(
                    'lc_ocr_disabled: 当前 LovelyCarve 1.7 安装包未编译内置 OCR 模块；'
                    '请立刻改用内置多模态工具 view_image(lc_file={"file":镜像ID,"path":"'
                    + str(resolved) + '"}) 直接看图识字，勿重试 lc_analyze(ocr)。'
                )
            raise
        return self._parse_json(out)

    def qr(self, path, timeout=20):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        resolved = self.resolve(path)
        out = self._run(['qr', self._to_lc_path(resolved), '--json'], timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def timeline_ls(self, text=None, from_ts=None, to_ts=None, deleted=False, limit=100, offset=0, timeout=25):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        # Ensure timeline is built if status says empty
        try:
            st = self._parse_json(self._run(['timeline', 'status', '--json'], timeout=10, allow_incomplete=True))
            if isinstance(st, dict) and not st.get('total') and not st.get('built'):
                self._run(['timeline', 'build', '--json'], timeout=25, allow_incomplete=True)
        except LCError:
            pass
        lim = max(1, min(int(limit or 100), 200))
        cmd = ['timeline', 'ls', '--limit', str(lim), '--offset', str(max(0, int(offset or 0)))]
        if text:
            cmd += ['--text', str(text)]
        if from_ts:
            cmd += ['--from', str(from_ts)]
        if to_ts:
            cmd += ['--to', str(to_ts)]
        if deleted:
            cmd += ['--deleted']
        cmd += ['--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def journal(self, path, limit=100, cursor=None, timeout=30):
        """Read NTFS USN or ext4 jbd2 filesystem journal via LovelyCarve 1.7."""
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        lim = max(1, min(int(limit or 100), 200))
        resolved = self.resolve(path)
        cmd = ['journal', self._to_lc_path(resolved), '--limit', str(lim)]
        if cursor:
            cmd += ['--cursor', str(cursor)]
        cmd += ['--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        return self._parse_json(out)

    def unlock(self, path, scheme=None, password=None, recovery_password=None, timeout=45):
        """Unlock BitLocker/LUKS/VeraCrypt/FileVault/APFS/encrypted iOS backup in the read-only LC case."""
        if not self._v17:
            raise LCError('lc_v17_required')
        with self._lock:
            self._ensure_session()
            if not self._session:
                raise LCError('lc_case_required')
            target = self._to_lc_path(path if path and path != '/' else '/')
            cmd = ['unlock', target]
            if scheme:
                cmd += ['--scheme', str(scheme)]
            tmp_pw = None
            try:
                if password is not None and str(password) != '':
                    fd, tmp_pw = tempfile.mkstemp(prefix='lc_pw_', suffix='.txt')
                    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                        fh.write(str(password))
                    cmd += [f'--password=@{tmp_pw}']
                elif recovery_password is not None and str(recovery_password) != '':
                    fd, tmp_pw = tempfile.mkstemp(prefix='lc_rp_', suffix='.txt')
                    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                        fh.write(str(recovery_password))
                    cmd += [f'--recovery-password=@{tmp_pw}']
                cmd += ['--json']
                out = self._run(cmd, timeout=timeout, allow_incomplete=True)
                self._invalidate()
                self._roots_cache = None
                self._volume = None
                if self._mounts is not None and not self._mounts:
                    self._mounts = None
                return self._parse_json(out)
            finally:
                if tmp_pw:
                    try:
                        os.unlink(tmp_pw)
                    except OSError:
                        pass

    def results_ls(self, timeout=20):
        """List all already-published analyzer record types and counts (read-only)."""
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        if not self._session:
            raise LCError('lc_case_required')
        out = self._run(['results', 'ls', '--json'], timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
        items = []
        for it in (data.get('items') or []):
            if not isinstance(it, dict):
                continue
            t = it.get('target') if isinstance(it.get('target'), dict) else {}
            items.append({
                'analyzer': it.get('analyzer'),
                'recordType': it.get('recordType'),
                'label': it.get('label'),
                'count': int(it.get('count') or 0),
                'deleted': it.get('deleted'),
                'target': t.get('id') or '',
                'targetLabel': t.get('label') or '',
            })
        return {'items': items}

    # ----- v1.7.0 plugin analyzer helpers (read-only, bounded) ------------
    def analyze_ls(self, timeout=30):
        if not self._v17:
            raise LCError('lc_v17_required')
        self._ensure_session()
        if not self._session:
            raise LCError('lc_case_required')
        out = self._run(['analyze', 'ls', '--json'], timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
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
            cmd += [f'--target={target}']
        cmd += ['--wait', '--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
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
            cmd += [f'--target={target}']
        if analyzer:
            cmd += [f'--analyzer={analyzer}']
        if keyword:
            cmd += [f'--keyword={keyword}']
        cmd += ['--json']
        out = self._run(cmd, timeout=timeout, allow_incomplete=True)
        data = self._parse_json(out)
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

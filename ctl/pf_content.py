"""Bounded, read-only extraction from explicitly configured local sources.

Sources are named registrations from the caller's configuration: a selected
regular file, a plain mounted directory, a RAW image (.raw/.dd/.img) or an
EWF1 image (.E01). No API accepts an arbitrary host path. A selector resolves
only inside a registered source and only to a regular object that was
explicitly selected or observed. Reader output is data, never an instruction.
Nothing is mounted, executed, or written next to a source. Every call is
bounded in bytes, rows, columns and time, is cooperatively cancellable, and
publishes either one complete new output directory or nothing at all.
"""
from __future__ import annotations

import base64
from contextlib import closing, contextmanager, ExitStack
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import uuid

import pf_volume as _volume
import pf_formats

MiB = 1024 ** 2
MAX_FILE = 64 * MiB
MAX_TOTAL = 128 * MiB
MAX_SOURCE = 16 << 40
_MAX_HASH = 4 << 30
_MAX_DB = 8 * MiB
_SQLITE_FORMATS = {'.sqlite': 'sqlite', '.sqlite3': 'sqlite', '.db': 'sqlite'}
_VOLUME_FORMATS = {'.raw': 'raw', '.dd': 'raw', '.img': 'raw', '.e01': 'e01'}
_TABLE = re.compile(r'[A-Za-z_\u4e00-\u9fff][A-Za-z_0-9\u4e00-\u9fff]{0,127}')


class _Rejected(ValueError):
    """Fixed, data-independent reason code; never carries backend text."""


def _mi(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('invalid ' + name)
    return value


def _name(value, what='name'):
    if (type(value) is not str or not 1 <= len(value) <= 64 or
            not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', value)):
        raise ValueError('invalid ' + what)
    return value


def _link(info):
    return (stat.S_ISLNK(info.st_mode) or
            bool(getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))


_MACOS_SYSTEM_LINKS = {'/tmp': 'private/tmp', '/var': 'private/var', '/etc': 'private/etc'}


def _is_macos_system_link(part, info):
    if sys.platform != 'darwin' or not stat.S_ISLNK(info.st_mode):
        return False
    expected = _MACOS_SYSTEM_LINKS.get(str(part))
    if not expected:
        return False
    try:
        return os.readlink(part) == expected and part.stat().st_uid == 0 and stat.S_ISDIR(part.stat().st_mode)
    except OSError:
        return False


def _plain_parent(path):
    """Every ancestor of path must be a real directory (no links/junctions)."""
    for part in reversed(Path(path).parents):
        info = part.lstat()
        if _is_macos_system_link(part, info):
            continue
        if _link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError('unsafe directory')


def _encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(',', ':')).encode('utf-8', 'backslashreplace') + b'\n'


def _same_handle(stream, before):
    now = os.fstat(stream.fileno())
    return (os.path.samestat(now, before) and now.st_nlink == 1 and
            now.st_size == before.st_size and now.st_mtime_ns == before.st_mtime_ns)


def _hash_file(path, check, limit):
    """SHA-256 of one stable regular file; only a read-only handle is opened."""
    info = path.lstat()
    if _link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise _Rejected('unsafe_file')
    if info.st_size > limit:
        raise _Rejected('max_hash_bytes')
    digest, total = hashlib.sha256(), 0
    with path.open('rb') as stream:
        if not _same_handle(stream, info):
            raise _Rejected('source_changed')
        while total < info.st_size:
            check()
            block = stream.read(min(MiB, info.st_size - total))
            if not block:
                raise _Rejected('source_changed')
            digest.update(block)
            total += len(block)
        if not _same_handle(stream, info):
            raise _Rejected('source_changed')
    check()
    after = path.lstat()
    if _link(after) or not os.path.samestat(info, after):
        raise _Rejected('source_changed')
    return digest.hexdigest()


def _clean_rel(rel, prefix=False, depth=16):
    if type(rel) is not str or not rel or len(rel) > 2048:
        raise _Rejected('invalid_path')
    text = rel
    if prefix:
        if not rel.startswith('/'):
            raise _Rejected('invalid_path')
        text = rel[1:]
    elif rel.startswith('/'):
        raise _Rejected('invalid_path')
    if not text or text.startswith('/') or '\\' in text or any(ord(c) < 32 or c == ':' for c in text):
        raise _Rejected('invalid_path')
    parts = text.split('/')
    if len(parts) > depth or any(p in ('', '.', '..') for p in parts):
        raise _Rejected('invalid_path')
    return '/'.join(parts)


# ---------------------------------------------------------------------------
# Plain mounted directories
# ---------------------------------------------------------------------------
class _Direct:
    """A plain directory tree: every component checked, files need nlink 1."""

    def __init__(self, root):
        self.root = Path(root)

    def resolve(self, rel, allow_prefix=False):
        text = _clean_rel(rel, prefix=allow_prefix)
        current = self.root
        info = current.lstat()
        if _link(info) or not stat.S_ISDIR(info.st_mode):
            raise _Rejected('source_unavailable')
        dev = info.st_dev
        for part in text.split('/'):
            current = current / part
            try:
                info = current.lstat()
            except OSError:
                raise _Rejected('not_found') from None
            if _link(info) or info.st_dev != dev:
                raise _Rejected('unsafe_path')
            if stat.S_ISDIR(info.st_mode):
                continue
            if stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1:
                    raise _Rejected('linked_file')
                continue
            raise _Rejected('not_regular_file')
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise _Rejected('not_regular_file')
        return current, info

    @contextmanager
    def open_file(self, rel, check, limit):
        check()
        path, before = self.resolve(rel)
        if before.st_size > limit:
            raise _Rejected('max_read_bytes')
        with path.open('rb') as stream:
            if not _same_handle(stream, before):
                raise _Rejected('source_changed')
            state = dict(size=before.st_size, stat=before)

            def verify():
                after = path.lstat()
                if (not _same_handle(stream, before) or _link(after) or
                        not os.path.samestat(before, after)):
                    raise _Rejected('source_changed')
            yield stream, state, verify

    def list_files(self, check):
        check()
        root_info = self.root.lstat()
        if _link(root_info) or not stat.S_ISDIR(root_info.st_mode):
            raise _Rejected('source_unavailable')
        dev = root_info.st_dev
        rows, todo, visited, count = [], [('', self.root, 0)], set(), 0
        while todo:
            rel, folder, depth = todo.pop()
            try:
                children = sorted(folder.iterdir(), key=lambda p: p.name)
            except OSError:
                rows.append(dict(path='/' + rel if rel else '/', kind='directory_unreadable'))
                continue
            for item in children:
                count += 1
                if count > 10_000:
                    raise _Rejected('directory_list_limit')
                check()
                try:
                    info = item.lstat()
                except OSError:
                    continue
                name = _volume._component(os.fsencode(item.name))
                if name is None:
                    continue
                child = (rel + '/' if rel else '') + name
                if len(child) > 2048:
                    continue
                if _link(info) or info.st_dev != dev:
                    rows.append(dict(path='/' + child, kind='link'))
                    continue
                if stat.S_ISDIR(info.st_mode):
                    key = os.path.normcase(str(item))
                    if key in visited or depth + 1 >= 16:
                        rows.append(dict(path='/' + child, kind='directory', traversed=False))
                        continue
                    visited.add(key)
                    rows.append(dict(path='/' + child, kind='directory', size=0,
                                     mtime_ns=info.st_mtime_ns))
                    todo.append((child, item, depth + 1))
                elif stat.S_ISREG(info.st_mode):
                    rows.append(dict(path='/' + child, kind='file', size=info.st_size,
                                     mtime_ns=info.st_mtime_ns,
                                     selectable=info.st_nlink == 1))
        return rows


# ---------------------------------------------------------------------------
# RAW / E01 volumes via pf_volume's pinned, read-only handles
# ---------------------------------------------------------------------------
class _Volume:
    def __init__(self, path, limit):
        self.path, self.limit = Path(path), limit

    def _report(self):
        limits = dict((k, v[0]) for k, v in _volume._LIMITS.items())
        limits.update(max_source_bytes=min(MAX_SOURCE, 1 << 40),
                      max_read_bytes=max(1 << 20, min(self.limit, 1 << 30)),
                      max_output_bytes=64 * MiB, max_volumes=256, max_entries=200_000,
                      max_dirs=20_000, max_depth=32)
        return dict(schema='pf_volume/1', scope='allocated_directory_metadata', status='failed',
                    limits=limits, source=None, backend=None,
                    coverage=dict(hashed_bytes=0, read_bytes=0, examined=0, excluded=0,
                                  dirs_attempted=0, dirs_completed=0, records=0,
                                  output_bytes=0, failures=0, duplicate_entries=0,
                                  duplicate_dirs=0, duplicate_volumes=0),
                    volumes=[], errors=[], shards=[])

    @contextmanager
    def session(self, check):
        report = self._report()
        state = dict(report=report, closed=False, files=None, error=None)

        def guard():
            if 'read_error' in report['coverage']:
                state['error'] = report['coverage']['read_error']
                raise _Rejected(report['coverage']['read_error'])
            check()

        def end():
            if state['closed']:
                return
            state['closed'] = True
            if state['files'] is not None:
                try:
                    _volume._stable(state['files'])
                except (OSError, ValueError, _volume._Stop):
                    raise _Rejected('source_changed') from None
        with ExitStack() as stack:
            check()
            try:
                files = _volume._source(self.path, stack, report, guard)
                state['files'] = files
                state['guard'] = guard
                stack.callback(end)
                state['backend'] = stack.enter_context(_volume._open_backend(files, report, guard))
            except _volume._Stop as exc:
                raise _Rejected(str(exc)) from None
            state['source_hash'] = report['source']['sha256']
            state['format'] = report['source']['format']
            state['logical'] = report['source']['logical_bytes']
            yield state

    def volumes(self, state):
        backend = state['backend']
        parts = []
        for i, (part, offset, size) in enumerate(backend.volumes()):
            if i >= 1024:
                raise _Rejected('partition_scan_limit')
            parts.append((part, offset, size))
        return parts

    def filesystem(self, state, offset):
        try:
            fs, root, ftype = state['backend'].filesystem(offset)
        except Exception:
            state['guard']()
            raise _Rejected('filesystem_unavailable') from None
        state['guard']()
        return fs, root, ftype

    def lookup(self, state, sel, check, limit):
        hits = [h for h in self.volumes(state)
                if h[0] == sel['partition'] and h[1] == sel['offset']]
        if len(hits) != 1:
            raise _Rejected('unknown_partition')
        part, offset, size = hits[0]
        if offset < 0 or size <= 0 or offset + size > state['logical']:
            raise _Rejected('invalid_partition')
        fs, root, _ = self.filesystem(state, offset)
        try:
            meta = fs.open_meta(inode=sel['inode'])
            info = meta.info.meta
            kind, flags = int(info.type), int(info.flags)
            msize, maddr = int(info.size), int(info.addr)
        except Exception:
            state['guard']()
            raise _Rejected('not_found') from None
        tsk = state['backend'].tsk
        if (maddr != sel['inode'] or not flags & tsk.TSK_FS_META_FLAG_ALLOC or
                flags & tsk.TSK_FS_META_FLAG_UNALLOC or kind != tsk.TSK_FS_META_TYPE_REG or
                msize < 0):
            raise _Rejected('not_regular_file')
        seen, found = 0, None
        try:
            for entry in state['backend'].entries(fs, sel['parent_inode']):
                state['guard']()
                if isinstance(entry, str):
                    raise _Rejected('invalid_metadata')
                seen += 1
                if seen > 4 * _volume._LIMITS['max_entries'][0]:
                    raise _Rejected('directory_list_limit')
                if isinstance(entry, _volume._Entry) and entry.name and entry.inode == sel['inode']:
                    if entry.kind != 'file':
                        raise _Rejected('not_regular_file')
                    found = entry
                    break
        except _Rejected:
            raise
        except Exception:
            state['guard']()
            raise _Rejected('directory_unreadable') from None
        if found is None:
            raise _Rejected('not_in_observed_directory')
        if found.size != msize:
            raise _Rejected('invalid_metadata')
        if msize > limit:
            raise _Rejected('max_read_bytes')
        return meta, msize

    def list_volume(self, source, check):
        rows = []
        with self.session(check) as state:
            for part, offset, size in self.volumes(state):
                check()
                if offset < 0 or size <= 0 or offset + size > state['logical']:
                    rows.append(dict(partition=part, offset=offset, kind='invalid_partition'))
                    continue
                try:
                    fs, root, ftype = self.filesystem(state, offset)
                except _Rejected:
                    rows.append(dict(partition=part, offset=offset, kind='filesystem_unavailable'))
                    continue
                rows.append(dict(partition=part, offset=offset, bytes=size, root_inode=root,
                                 fs_type=ftype, kind='filesystem'))
                todo, visited, count = [(root, '', 0)], {root}, 0
                while todo:
                    check()
                    parent, prefix, depth = todo.pop()
                    try:
                        iterator = iter(state['backend'].entries(fs, parent))
                    except Exception:
                        state['guard']()
                        rows.append(dict(partition=part, offset=offset, parent_inode=parent,
                                         kind='directory_unreadable'))
                        continue
                    while True:
                        count += 1
                        if count > 50_000:
                            raise _Rejected('volume_list_limit')
                        try:
                            entry = next(iterator)
                        except StopIteration:
                            break
                        except Exception:
                            state['guard']()
                            rows.append(dict(partition=part, offset=offset, parent_inode=parent,
                                             kind='directory_unreadable'))
                            break
                        if entry is None:
                            continue
                        if isinstance(entry, str):
                            rows.append(dict(kind='invalid_metadata', partition=part,
                                             offset=offset, parent_inode=parent))
                            continue
                        comp = _volume._component(entry.name)
                        if comp is None:
                            rows.append(dict(kind='invalid_metadata', partition=part,
                                             offset=offset, parent_inode=parent))
                            continue
                        path = prefix + '/' + comp
                        rows.append(dict(source=source, kind=entry.kind, path=path, size=entry.size,
                                         mtime=entry.mtime, partition=part, offset=offset,
                                         parent_inode=parent, inode=entry.inode,
                                         selectable=entry.kind == 'file'))
                        if (entry.kind == 'directory' and entry.inode not in visited and
                                depth + 1 < 16):
                            visited.add(entry.inode)
                            todo.append((entry.inode, path, depth + 1))
            state['closed'] = True
        return rows

    def stream_file(self, sel, check, limit):
        # Lookup can be done inside the same bounded session that yields
        # chunks; closing that session twice used to fail stability checks.
        @contextmanager
        def opening():
            with self.session(check) as inner:
                meta, size = self.lookup(inner, sel, check, limit)
                state={'source_hash':inner['source_hash'],'format':inner['format'],'size':size}

                def chunks():
                    total = 0
                    block = min(1024 * 1024, max(1, size))
                    while total < size:
                        inner['guard']()
                        want = min(block, size - total)
                        try:
                            data = meta.read_random(total, want)
                        except Exception:
                            inner['guard']()
                            raise _Rejected('volume_read_failed') from None
                        if isinstance(data, bytearray): data = bytes(data)
                        if not isinstance(data, bytes):
                            raise _Rejected('volume_read_failed')
                        if not data or len(data) > want:
                            raise _Rejected('source_changed')
                        total += len(data)
                        yield data
                    inner['guard']()
                    if total != size:
                        raise _Rejected('source_changed')
                try:
                    yield chunks(), size
                finally:
                    inner['closed']=True
        # Materialize one tiny metadata session only to report locator/hash.
        with self.session(check) as probe:
            _meta, size = self.lookup(probe, sel, check, limit)
            source_hash, fmt = probe['source_hash'], probe['format']
            probe['closed'] = True
        locator = dict(kind='image', fmt=fmt, partition=sel['partition'], offset=sel['offset'],
                       parent_inode=sel['parent_inode'], inode=sel['inode'])
        return source_hash, locator, size, opening


# ---------------------------------------------------------------------------
# SQLite: independent standalone snapshots, bounded ordinary-table reads
# ---------------------------------------------------------------------------
def _page_size(header):
    if len(header) < 100 or header[:16] != b'SQLite format 3\x00':
        raise _Rejected('not_sqlite')
    raw = int.from_bytes(header[16:18], 'big')
    size = 65536 if raw == 1 else raw
    if size < 512 or size > 65536 or size & (size - 1):
        raise _Rejected('invalid_sqlite_page_size')
    return size


def _validate_standalone(data):
    """Accept only a complete standalone image that needs no WAL recovery."""
    if len(data) < 100 or data[:16] != b'SQLite format 3\x00':
        raise _Rejected('not_sqlite')
    size = _page_size(data)
    if len(data) % size or len(data) < size:
        raise _Rejected('sqlite_truncated')
    if data[18] != 1 or data[19] != 1:
        raise _Rejected('sqlite_wal_not_standalone')
    # Header bytes 28..32 store the in-header database size in pages (bytes 32..36
    # are the first freelist trunk page number, which is non-zero whenever rows were deleted).
    db_pages = int.from_bytes(data[28:32], 'big')
    actual = len(data) // size
    if db_pages and db_pages != actual:
        raise _Rejected('sqlite_truncated')
    if data[20] >= size - 480:
        raise _Rejected('invalid_sqlite_reserved')
    return size, actual


def _read_exact(path, length, check, limit):
    if length > limit:
        raise _Rejected('snapshot_size_limit')
    data = bytearray()
    with path.open('rb') as stream:
        while len(data) < length:
            check()
            block = stream.read(min(MiB, length - len(data)))
            if not block:
                raise _Rejected('source_changed')
            data.extend(block)
        if stream.read(1):
            raise _Rejected('source_changed')
    return bytes(data)


class _Mem:
    """In-memory SQLite connection over an already validated private blob."""

    def __init__(self, blob, check):
        self.interrupted = []
        db = sqlite3.connect(':memory:')

        def progress():
            try:
                check()
            except Exception as exc:
                self.interrupted.append(exc)
                return 1
            return 1 if self.interrupted else 0
        db.set_progress_handler(progress, 1000)
        try:
            db.deserialize(blob)
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA query_only=ON')
            db.execute('PRAGMA temp_store=MEMORY')
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_DB * 2)
            db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 1024)
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        except sqlite3.Error:
            db.close()
            raise _Rejected('sqlite_snapshot_unreadable') from None
        self.db = db

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.db.close()

    def error(self, message='sqlite_snapshot_unreadable'):
        if self.interrupted:
            return _Rejected('cancelled')
        return _Rejected(message)


def _inspect_snapshot(blob, check):
    size, pages = _validate_standalone(blob)
    with _Mem(blob, check) as mem:
        db = mem.db
        try:
            if db.execute("SELECT 1 FROM main.sqlite_schema "
                          "WHERE type='table' AND rootpage=0 LIMIT 1").fetchone():
                raise _Rejected('virtual_tables_not_supported')
            objects = list(db.execute('PRAGMA main.table_list'))
        except sqlite3.Error:
            raise mem.error() from None
        tables = []
        for row in objects:
            name, typ = row[1], row[2]
            if typ != 'table' or str(name).lower().startswith('sqlite_') or not _TABLE.fullmatch(name):
                continue
            try:
                raw_cols = list(db.execute('PRAGMA main.table_xinfo("' + name + '")'))
            except sqlite3.Error:
                raise mem.error() from None
            cols = []
            for c in raw_cols:
                if c[6]:
                    raise _Rejected('generated_or_hidden_columns_not_supported')
                cols.append(dict(cid=c[0], name=c[1], type=c[2], notnull=bool(c[3]),
                                 default=None if c[4] is None else str(c[4]), pk=c[5]))
            if cols:
                tables.append(dict(name=name, columns=cols))
        if not tables:
            raise _Rejected('no_ordinary_business_tables')
        if mem.interrupted:
            raise _Rejected('cancelled')
        try:
            results = [r[0] for r in db.execute('PRAGMA main.integrity_check')]
        except sqlite3.Error:
            raise mem.error() from None
        if results != ['ok']:
            raise _Rejected('sqlite_integrity_failed')
        return dict(tables=tables, page_size=size, pages=pages)


def _build_snapshot(raw_path, length, out_path, check, limit):
    """Copy one standalone rollback-mode database into an independent file.

    The original database and any -wal/-shm/-journal sidecar are never opened
    by SQLite: source bytes are read once as a bounded blob into a private
    memory connection. WAL-mode or WAL-needed sources are rejected instead of
    being misinterpreted from the main file alone.
    """
    data = _read_exact(raw_path, length, check, min(limit, _MAX_DB))
    _validate_standalone(data)
    with _Mem(data, check) as mem:
        db = mem.db
        try:
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1 << 30)
            db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 1 << 30)
            db.set_progress_handler(None, 0)
            db.execute('PRAGMA query_only=OFF')
            db.execute('PRAGMA trusted_schema=OFF')
            size = int(db.execute('PRAGMA main.page_size').fetchone()[0])
            got = []
            with closing(sqlite3.connect(':memory:')) as target:
                target.deserialize(data)
                target.execute('PRAGMA query_only=OFF')
                target.execute('PRAGMA trusted_schema=OFF')
                target.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1 << 30)
                target.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 1 << 30)
                db.backup(target, pages=-1)
                if target.execute('PRAGMA main.integrity_check').fetchall() != [('ok',)]:
                    raise _Rejected('sqlite_snapshot_failed')
                out = target.serialize()
            if not out or len(out) > min(limit, _MAX_DB):
                raise _Rejected('sqlite_snapshot_failed')
            got.append(out)
        except sqlite3.Error:
            raise _Rejected('sqlite_snapshot_failed') from None
        if not got:
            raise _Rejected('sqlite_snapshot_failed')
        with out_path.open('xb') as stream:
            stream.write(got[0])
        _ = size
        if mem.interrupted:
            raise _Rejected('cancelled')
        check()
    for suffix in ('-journal', '-wal', '-shm'):
        sidecar = Path(str(out_path) + suffix)
        if sidecar.exists():
            sidecar.unlink()
    blob = _read_exact(out_path, out_path.stat().st_size, check, _MAX_DB)
    _validate_standalone(blob)
    return blob, hashlib.sha256(blob).hexdigest()


def _cell(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = bytes(value)
        if len(value) > 65536:
            raise _Rejected('cell_too_large')
        return dict(encoding='base64', data=base64.b64encode(value).decode('ascii'))
    if isinstance(value, str):
        if len(value) > 65536:
            raise _Rejected('cell_too_large')
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _Rejected('non_finite_number')
        return value
    if type(value) in (int, type(None)):
        return value
    raise _Rejected('unsupported_cell_type')


def _query_snapshot(blob, table, limit_rows, limit_bytes, check, metadata):
    size, pages = _validate_standalone(blob)
    allowed = metadata.get('tables')
    if not isinstance(allowed, list) or table not in [t.get('name') for t in allowed]:
        raise _Rejected('table_not_in_snapshot_manifest')
    with _Mem(blob, check) as mem:
        db = mem.db
        try:
            names = [r[1] for r in db.execute('PRAGMA main.table_list')
                     if r[2] == 'table' and not str(r[1]).lower().startswith('sqlite_')]
            if table not in names:
                raise _Rejected('table_not_found')
            cols = list(db.execute('PRAGMA main.table_xinfo("' + table + '")'))
            cursor = db.execute('SELECT * FROM main."' + table + '" NOT INDEXED')
        except sqlite3.Error:
            raise mem.error() from None
        try:
            if any(c[6] for c in cols):
                raise _Rejected('generated_or_hidden_columns_not_supported')
            names = [c[1] for c in cols]
            schema = dict(name=table, columns=[
                dict(cid=c[0], name=c[1], type=c[2], notnull=bool(c[3]),
                     default=None if c[4] is None else _cell(c[4]), pk=c[5]) for c in cols])
            rows, used, truncated, exhausted = [], 0, False, False
            while not truncated and not exhausted:
                try:
                    batch = cursor.fetchmany(min(128, limit_rows - len(rows) + 1))
                except sqlite3.Error:
                    raise mem.error('sqlite_query_failed') from None
                if not batch:
                    exhausted = True
                    break
                for raw in batch:
                    if len(rows) >= limit_rows:
                        truncated = True
                        break
                    if mem.interrupted:
                        raise _Rejected('cancelled')
                    check()
                    row = {n: _cell(v) for n, v in zip(names, raw)}
                    line = _encode(row)
                    if len(line) > 1 << 20:
                        raise _Rejected('row_too_large')
                    if used + len(line) > limit_bytes:
                        truncated = True
                        break
                    rows.append(row)
                    used += len(line)
                if len(batch) < 128 and len(rows) < limit_rows and not truncated:
                    continue
        finally:
            cursor.close()
        if mem.interrupted:
            raise _Rejected('cancelled')
        check()
        return dict(
            schema=schema, rows=rows, row_count=len(rows), truncated=truncated,
            source_hash=metadata['source_hash'], source=metadata['source'],
            path=metadata['path'], source_locator=metadata['source_locator'],
            material=metadata['material'], mid=metadata['mid'],
            limit_rows=limit_rows, limit_bytes=limit_bytes,
            coverage=dict(returned_rows=len(rows), returned_bytes=used,
                          limit_rows=limit_rows, limit_bytes=limit_bytes,
                          complete=not truncated, snapshot_pages=pages,
                          snapshot_page_size=size,
                          mode='independent_standalone_snapshot'))


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------
class ContentStudies:
    """Bounded, read-only studies of explicitly registered local sources.

    ``sources`` maps a name to a registration:
      {'kind': 'file', 'path': existing regular file}
      {'kind': 'directory', 'path': plain directory}
      {'kind': 'mounted', 'root': plain directory, 'file': relative existing file}
      {'kind': 'image', 'path': .raw/.dd/.img/.E01, 'max_read_bytes': optional}
    Only names present in the current ``sources`` registration are accepted.
    """

    def __init__(self, sources, output, *, check=None, max_file=MAX_FILE,
                 max_total=MAX_TOTAL, max_hash_bytes=_MAX_HASH):
        if check is not None and not callable(check):
            raise ValueError('check must be callable')
        _mi(max_file, 'max_file', 1, MAX_FILE)
        _mi(max_total, 'max_total', 1, MAX_TOTAL)
        _mi(max_hash_bytes, 'max_hash_bytes', 1, _MAX_HASH)
        if type(sources) is not dict:
            raise ValueError('named source registrations required')
        out = Path(output)
        if not out.is_absolute():
            raise ValueError('absolute output directory required')
        _plain_parent(out)
        out.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = out.lstat()
        if _link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError('unsafe output directory')
        self.output = out
        self._index_lock = threading.Lock()
        if check is None:
            self.check = lambda: None
        else:
            def _wrapped_check():
                if check():
                    raise _Rejected('cancelled')
            self.check = _wrapped_check
        self.max_file, self.max_total = max_file, max_total
        self.max_hash_bytes = max_hash_bytes
        self.sources = {}
        for name, spec in sources.items():
            self._register(name, spec)

    # ----- registration -----
    def _local(self, value):
        if (type(value) is not str and not isinstance(value, os.PathLike)) or not os.fspath(value):
            raise ValueError('path required')
        raw = os.fspath(value)
        if len(raw) > 4096 or any(ord(c) < 32 for c in raw):
            raise ValueError('invalid path')
        local_p = _volume._local(raw)
        _plain_parent(local_p)
        if _link(local_p.lstat()):
            raise ValueError('symlink or junction not allowed')
        return local_p.resolve(strict=True)

    def _disjoint(self, path):
        target = Path(path)
        if target == self.output or target in self.output.parents or self.output in target.parents:
            raise ValueError('output must be disjoint from sources')

    def _register(self, name, spec):
        _name(name)
        if name in self.sources:
            raise ValueError('duplicate source name')
        if type(spec) is not dict or 'kind' not in spec:
            raise ValueError('invalid source registration')
        kind = spec['kind']
        if kind == 'directory':
            root = self._local(spec.get('path'))
            _plain_parent(root)
            info = root.lstat()
            if _link(info) or not stat.S_ISDIR(info.st_mode):
                raise ValueError('plain directory required')
            self._disjoint(root)
            entry = dict(kind='directory', root=str(root), path=str(root))
        elif kind == 'file':
            path = self._local(spec.get('path'))
            _plain_parent(path)
            info = path.lstat()
            if _link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError('selected regular file required')
            self._disjoint(path)
            entry = dict(kind='file', path=str(path), source_path=str(path))
        elif kind == 'mounted':
            root = self._local(spec.get('source_root'))
            _plain_parent(root)
            info = root.lstat()
            if _link(info) or not stat.S_ISDIR(info.st_mode):
                raise ValueError('plain mounted directory required')
            rel = spec.get('file')
            if type(rel) is not str or not rel:
                raise ValueError('file path required')
            rel = _clean_rel(rel.replace('\\', '/') if os.name == 'nt' else rel)
            _Direct(root).resolve(rel)
            self._disjoint(root)
            entry = dict(kind='mounted', root=str(root), path=rel, source_path=str(root / rel))
        elif kind == 'image':
            path = self._local(spec.get('path'))
            _plain_parent(path)
            fmt = _VOLUME_FORMATS.get(path.suffix.lower())
            info = path.lstat()
            if _link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError('regular image required')
            if not fmt:
                raise ValueError('expected .raw, .dd, .img or .E01')
            if not 0 < info.st_size <= MAX_SOURCE:
                raise ValueError('invalid image size')
            limit = spec.get('max_read_bytes', 512 * MiB)
            _mi(limit, 'max_read_bytes', 1, 8 << 30)
            self._disjoint(path)
            entry = dict(kind='image', format=fmt, path=str(path), source_path=str(path),
                         read_limit=min(limit, 8 << 30))
        else:
            raise ValueError('unsupported source kind')
        self.sources[name] = entry
        return dict(name=name, kind=entry['kind'])

    def add_directory(self, name, path, *, file=None):
        spec = dict(kind='mounted', source_root=path, file=file) if file is not None else dict(kind='directory', path=path)
        return self._register(name, spec)

    def add_image(self, name, path, case=None, *, source_kind='image',
                  max_read_bytes=512 * MiB):
        if case is not None and (type(case) is not str or len(case) > 128):
            raise ValueError('invalid case label')
        if source_kind != 'image':
            raise ValueError('image kind required')
        return self._register(name, dict(kind='image', path=path,
                                         max_read_bytes=max_read_bytes))

    def add_mounted(self, name, root, file):
        return self._register(name, dict(kind='mounted', source_root=root, file=file))

    # ----- listing -----
    def _listed(self, name):
        check = self.check
        check()
        src = self.sources[name]
        kind = src['kind']
        if kind == 'file':
            path = Path(src['path'])
            info = path.lstat()
            if _link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise _Rejected('unsafe_file')
            return [dict(source=name, kind='file', path=src['source_path'],
                         size=info.st_size, mtime_ns=info.st_mtime_ns, selectable=True)]
        if kind == 'mounted':
            _path, info = _Direct(src['root']).resolve(src['path'])
            return [dict(source=name, kind='file', path=src['path'], size=info.st_size,
                         mtime_ns=info.st_mtime_ns, selectable=True)]
        if kind == 'directory':
            return [dict(source=name, **row) for row in _Direct(src['root']).list_files(check)]
        vol = _Volume(src['path'], src['read_limit'])
        rows = vol.list_volume(name, check)
        for row in rows:
            if row.get('kind') == 'file':
                row['source_locator'] = dict(kind='image', fmt=src['format'],
                                             partition=row['partition'], offset=row['offset'],
                                             parent_inode=row['parent_inode'], inode=row['inode'])
        return rows

    def list_files(self, source=None):
        """Metadata of files within the selected registered source scope only."""
        self.check()
        if source is None:
            result = []
            for name in sorted(self.sources):
                try:
                    result.extend(self._listed(name))
                except (_Rejected, OSError):
                    result.append(dict(source=name, error='unavailable'))
            return result
        _name(source, 'source')
        if source not in self.sources:
            raise _Rejected('source_not_registered')
        return self._listed(source)

    # ----- extraction -----
    def original_path(self, selector):
        """Resolve a registered selector to its original local path (internal only)."""
        if type(selector) is not dict or 'source' not in selector:
            raise _Rejected('selector must name a registered source')
        name = _name(selector['source'], 'source')
        kwargs = {k: v for k, v in selector.items() if k != 'source'}
        src = self.sources.get(name)
        if src is None:
            raise _Rejected('source_not_registered')
        check = self.check
        check()
        if src['kind'] == 'image':
            raise _Rejected('image_path_requires_backend')
        if src['kind'] == 'file':
            if kwargs:
                raise _Rejected('configured file takes no path or volume arguments')
            path = Path(src['path'])
            base, rel = _Direct(path.parent), path.name
        elif src['kind'] == 'directory':
            if kwargs.keys() != {'path'}:
                raise _Rejected('directory selector requires exactly path')
            selected = kwargs['path']
            if type(selected) is str and selected.startswith('/'):
                selected = selected[1:]
            base, rel = _Direct(src['root']), _clean_rel(selected)
        else:
            if kwargs.keys() - {'path'}:
                raise _Rejected('mounted selector accepts only path')
            rel = _clean_rel(kwargs.get('path', src['path']))
            if rel != src['path']:
                raise _Rejected('only_configured_mounted_file_is_selectable')
            base, rel = _Direct(src['root']), src['path']
        path, info = base.resolve(rel)
        if info.st_size < 0 or not path.is_file():
            raise _Rejected('not_regular_file')
        return path

    def peek_head(self, selector, max_bytes=4096):
        """Read only a short header from a registered source without extraction."""
        if type(max_bytes) is not int or not 1 <= max_bytes <= 65536:
            raise ValueError('invalid header size')
        if type(selector) is not dict or 'source' not in selector:
            raise _Rejected('selector must name a registered source')
        name = _name(selector['source'], 'source')
        kwargs = {k: v for k, v in selector.items() if k != 'source'}
        src = self.sources.get(name)
        if src is None:
            raise _Rejected('source_not_registered')
        check = self.check
        check()
        if src['kind'] == 'image':
            raise _Rejected('image_header_requires_volume_backend')
        if src['kind'] == 'file':
            if kwargs:
                raise _Rejected('configured file takes no path or volume arguments')
            path = Path(src['path'])
            base, rel = _Direct(path.parent), path.name
        elif src['kind'] == 'directory':
            if kwargs.keys() != {'path'}:
                raise _Rejected('directory selector requires exactly path')
            selected = kwargs['path']
            if type(selected) is str and selected.startswith('/'):
                selected = selected[1:]
            base, rel = _Direct(src['root']), _clean_rel(selected)
        else:
            if kwargs.keys() - {'path'}:
                raise _Rejected('mounted selector accepts only path')
            rel = _clean_rel(kwargs.get('path', src['path']))
            if rel != src['path']:
                raise _Rejected('only_configured_mounted_file_is_selectable')
            base, rel = _Direct(src['root']), src['path']
        path, info = base.resolve(rel)
        with path.open('rb') as stream:
            if not _same_handle(stream, info):
                raise _Rejected('source_changed')
            data = stream.read(min(max_bytes, info.st_size))
            after = path.lstat()
            if _link(after) or not os.path.samestat(info, after):
                raise _Rejected('source_changed')
        check()
        return bytes(data)

    def extract(self, selector, out=None):
        """Extract one selected regular file into a new, published directory."""
        check = self.check
        check()
        if type(selector) is not dict or 'source' not in selector:
            raise _Rejected('selector must name a registered source')
        name = _name(selector['source'], 'source')
        kwargs = {k: v for k, v in selector.items() if k != 'source'}
        src = self.sources.get(name)
        if src is None:
            raise _Rejected('source_not_registered')
        limit = min(self.max_file, src.get('read_limit', MAX_FILE))
        out_dir = None
        if out is not None:
            if type(out) not in (str, os.PathLike):
                raise ValueError('output path required')
            candidate = Path(os.path.abspath(os.fspath(out)))
            if not candidate.is_absolute():
                raise ValueError('absolute output directory required')
            _plain_parent(candidate)
            if candidate.exists() or candidate.is_symlink():
                raise ValueError('new output directory required')
            out_dir = candidate
            for s_entry in self.sources.values():
                for key in ('path', 'root'):
                    if key in s_entry:
                        source_path = Path(os.path.abspath(str(s_entry[key])))
                        if (candidate == source_path or candidate in source_path.parents
                                or source_path in candidate.parents):
                            raise ValueError('output inside source')
        if src['kind'] == 'image':
            return self._extract_volume(src, name, selector, kwargs, out_dir, check, limit)
        if src['kind'] == 'file':
            if kwargs:
                raise _Rejected('configured file takes no path or volume arguments')
            path = Path(src['path'])
            base, rel = _Direct(path.parent), path.name
            label = src['source_path']
            locator = dict(kind='file', path=src['source_path'])
        elif src['kind'] == 'directory':
            if kwargs.keys() != {'path'}:
                raise _Rejected('directory selector requires exactly path')
            selected = kwargs['path']
            # Directory listings use root-relative paths (leading '/'); the
            # extraction selector accepts that canonical form.
            if type(selected) is str and selected.startswith('/'):
                selected = selected[1:]
            rel = _clean_rel(selected)
            base = _Direct(src['root'])
            label = rel
            locator = dict(kind='directory', root=src['root'], path=rel)
        else:  # mounted
            if kwargs.keys() - {'path'}:
                raise _Rejected('mounted selector accepts only path')
            rel = _clean_rel(kwargs.get('path', src['path']))
            if rel != src['path']:
                raise _Rejected('only_configured_mounted_file_is_selectable')
            base = _Direct(src['root'])
            label = src['path']
            locator = dict(kind='mounted', root=src['root'], path=src['path'])
        path, info = base.resolve(rel)
        if info.st_size > limit:
            raise _Rejected('max_read_bytes')
        check()
        source_hash = _hash_file(path, check, self.max_hash_bytes)
        # L2 format probe: read a tiny header prefix and trust magic bytes
        # over the filename suffix.  A .db/.sqlite without the SQLite header
        # (e.g. Windows Thumbs.db) stays raw; a suffix-less SQLite file is
        # still recognized as SQLite.
        head = b''
        try:
            with base.open_file(rel, check, max(limit, 16)) as (stream, state, verify):
                head = stream.read(min(4096, info.st_size))
                verify()
        except _Rejected:
            head = b''
        probe = pf_formats.probe_bytes(head, label, size=info.st_size)
        is_sqlite = probe.get('artifact_kind') == 'sqlite_db'
        with _delivery(self.output, out_dir, check) as box:
            tmp = box['tmp']
            if is_sqlite:
                try:
                    item = self._extract_sqlite(base, rel, name, source_hash, label, locator,
                                                info, check, limit, tmp)
                except _Rejected:
                    item = self._extract_bytes(base, rel, name, source_hash, label, locator,
                                               info, check, limit, tmp)
            else:
                item = self._extract_bytes(base, rel, name, source_hash, label, locator,
                                           info, check, limit, tmp)
            final = box['final']()
            item['id'] = box['id']
            item['dir'] = str(final)
            item['dir_name'] = final.name
            item['material'] = str(final / item['material_name'])
            item['format_probe'] = probe
            item['artifact_kind'] = probe.get('artifact_kind')
            manifest = dict(schema='pf_content/1',
                            item={k: v for k, v in item.items() if k not in ('dir_name', 'dir', 'id')},
                            item_id=item['id'], dir_name=final.name,
                            files=[dict(name=item['material_name'], sha256=item['sha256'],
                                        length=item['length'])])
            (tmp / 'manifest.json').write_bytes(_encode(manifest))
            check()
        self._record(item)
        return item

    def _extract_bytes(self, base, rel, name, source_hash, label, locator, info,
                       check, limit, tmp):
        material = tmp / 'material.bin'
        digest, length = hashlib.sha256(), 0
        with base.open_file(rel, check, limit) as (stream, state, verify):
            if state['size'] != info.st_size or not os.path.samestat(state['stat'], info):
                raise _Rejected('source_changed')
            with material.open('xb') as out:
                while length < state['size']:
                    check()
                    block = stream.read(min(MiB, state['size'] - length))
                    if not block:
                        raise _Rejected('source_changed')
                    length += len(block)
                    digest.update(block)
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
            verify()
            check()
        after = base.resolve(rel)[1]
        if not os.path.samestat(after, info) or after.st_size != info.st_size:
            raise _Rejected('source_changed')
        return dict(
            source=name, source_hash=source_hash, path=label, kind='raw',
            source_locator=locator, material_name='material.bin',
            sha256=digest.hexdigest(), length=length,
            coverage=dict(read_bytes=length, material_bytes=length, complete=True,
                          hash_scope='extracted_content'))

    def _extract_sqlite(self, base, rel, name, source_hash, label, locator, info,
                        check, limit, tmp):
        raw = tmp / 'source-bytes.tmp'
        digest, length = hashlib.sha256(), 0
        with base.open_file(rel, check, limit) as (stream, state, verify):
            if state['size'] != info.st_size or not os.path.samestat(state['stat'], info):
                raise _Rejected('source_changed')
            with raw.open('xb') as out:
                while length < state['size']:
                    check()
                    block = stream.read(min(MiB, state['size'] - length))
                    if not block:
                        raise _Rejected('source_changed')
                    length += len(block)
                    digest.update(block)
                    out.write(block)
            verify()
            check()
        try:
            material = tmp / 'material.sqlite'
            blob, out_hash = _build_snapshot(raw, length, material, check, limit)
        finally:
            raw.unlink(missing_ok=True)
        check()
        inspected = _inspect_snapshot(blob, check)
        check()
        return dict(
            source=name, source_hash=source_hash, path=label, kind='sqlite',
            source_locator=locator, material_name='material.sqlite',
            sha256=out_hash, length=len(blob), tables=inspected['tables'],
            coverage=dict(read_bytes=length, material_bytes=len(blob), complete=True,
                          snapshot='independent_standalone',
                          source_snapshot_sha256=digest.hexdigest(),
                          source_snapshot_bytes=length, source_wal_mode=False,
                          page_size=inspected['page_size'], pages=inspected['pages']))

    def _extract_volume(self, src, name, selector, kwargs, out_dir, check, limit):
        if set(kwargs) == {'path'}:
            want = _clean_rel(kwargs['path'], prefix=True)
            check()
            rows = self._listed(name)
            hits = [r for r in rows if r.get('kind') == 'file' and r.get('path') == '/' + want]
            if len(hits) != 1:
                raise _Rejected('path_not_observed_in_source')
            row = hits[0]
            sel = dict(partition=row['partition'], offset=row['offset'],
                       parent_inode=row['parent_inode'], inode=row['inode'])
            label = row['path']
        else:
            if kwargs.keys() != {'partition', 'offset', 'parent_inode', 'inode'}:
                raise _Rejected('volume_selector_requires_partition_offset_parent_inode')
            part, offset, parent, inode = (kwargs['partition'], kwargs['offset'],
                                           kwargs['parent_inode'], kwargs['inode'])
            if not (part is None or type(part) is int and 0 <= part < 128):
                raise _Rejected('invalid_partition')
            if any(type(x) is not int or x < 0 for x in (offset, parent, inode)) or offset % 512:
                raise _Rejected('invalid_volume_locator')
            sel = dict(partition=part, offset=offset, parent_inode=parent, inode=inode)
            label = None
        vol = _Volume(src['path'], src['read_limit'])
        source_hash, locator, msize, opening = vol.stream_file(sel, check, limit)
        if msize > limit:
            raise _Rejected('max_read_bytes')
        with _delivery(self.output, out_dir, check) as box:
            tmp = box['tmp']
            with opening() as (chunks, size_expected):
                if size_expected != msize:
                    raise _Rejected('source_changed')
                stream_iter = iter(chunks)
                first = next(stream_iter, b'')
                head = first[:4096]
                probe = pf_formats.probe_bytes(head, label or '', size=msize)
                is_sqlite = probe.get('artifact_kind') == 'sqlite_db'
                import itertools
                chunks = itertools.chain([first], stream_iter)
                if is_sqlite:
                    raw = tmp / 'source-bytes.tmp'
                    total = 0
                    with raw.open('xb') as out:
                        for block in chunks:
                            total += len(block)
                            if total > limit:
                                raise _Rejected('max_read_bytes')
                            out.write(block)
                    if total != msize:
                        raise _Rejected('source_changed')
                    try:
                        material = tmp / 'material.sqlite'
                        blob, out_hash = _build_snapshot(raw, total, material, check, limit)
                    finally:
                        raw.unlink(missing_ok=True)
                    check()
                    inspected = _inspect_snapshot(blob, check)
                    item = dict(
                        source=name, source_hash=source_hash, path=label, kind='sqlite',
                        source_locator=locator, material_name='material.sqlite',
                        sha256=out_hash, length=len(blob), tables=inspected['tables'],
                        coverage=dict(read_bytes=total, material_bytes=len(blob), complete=True,
                                      snapshot='independent_standalone',
                                      page_size=inspected['page_size'],
                                      pages=inspected['pages']))
                else:
                    material = tmp / 'material.bin'
                    total, digest = 0, hashlib.sha256()
                    with material.open('xb') as out:
                        for block in chunks:
                            total += len(block)
                            if total > limit:
                                raise _Rejected('max_read_bytes')
                            digest.update(block)
                            out.write(block)
                        out.flush()
                        os.fsync(out.fileno())
                    if total != msize:
                        raise _Rejected('source_changed')
                    item = dict(
                        source=name, source_hash=source_hash, path=label, kind='raw',
                        source_locator=locator, material_name='material.bin',
                        sha256=digest.hexdigest(), length=total,
                        coverage=dict(read_bytes=total, material_bytes=total, complete=True,
                                      hash_scope='extracted_content'))
            check()
            final = box['final']()
            item['id'] = box['id']
            item['dir'] = str(final)
            item['dir_name'] = final.name
            item['material'] = str(final / item['material_name'])
            item['format_probe'] = probe
            item['artifact_kind'] = probe.get('artifact_kind')
            manifest = dict(schema='pf_content/1',
                            item={k: v for k, v in item.items() if k not in ('dir_name', 'dir', 'id')},
                            item_id=item['id'], dir_name=final.name,
                            files=[dict(name=item['material_name'], sha256=item['sha256'],
                                        length=item['length'])])
            (tmp / 'manifest.json').write_bytes(_encode(manifest))
            check()
        self._record(item)
        return item

    def _record(self, item):
        index_path = self.output / 'index.json'
        with self._index_lock:
            try:
                loaded = json.loads(index_path.read_text(encoding='utf8'))
                if type(loaded) is not dict:
                    loaded = {}
            except (OSError, ValueError):
                loaded = {}
            loaded[item['id']] = item
            tmp = self.output / ('.index.' + uuid.uuid4().hex + '.tmp')
            try:
                tmp.write_bytes(_encode(loaded))
                for attempt in range(8):
                    try:
                        os.replace(tmp, index_path)
                        break
                    except PermissionError:
                        if attempt == 7:
                            raise
                        time.sleep(0.01 * (attempt + 1))
            finally:
                tmp.unlink(missing_ok=True)

    def _index(self):
        try:
            loaded = json.loads((self.output / 'index.json').read_text(encoding='utf8'))
        except (OSError, ValueError):
            return {}
        return loaded if type(loaded) is dict else {}

    # ----- bounded SQLite snapshot reads -----
    def open_snapshot(self, mid, table, *, limit_rows=100, limit_bytes=MiB):
        """Read a bounded number of rows from an ordinary table snapshot."""
        _mi(limit_rows, 'limit_rows', 1, 1_000_000)
        _mi(limit_bytes, 'limit_bytes', 1, 8 * MiB)
        if type(mid) is not str or not re.fullmatch(r'[0-9a-f]{32}', mid):
            raise _Rejected('invalid_extraction_id')
        if type(table) is not str or not _TABLE.fullmatch(table) or table.lower().startswith('sqlite_'):
            raise _Rejected('ordinary_table_name_required')
        check = self.check
        check()
        item = self._index().get(mid)
        if type(item) is not dict or item.get('kind') != 'sqlite':
            raise _Rejected('unknown_sqlite_snapshot')
        name = item.get('source')
        if name not in self.sources:
            raise _Rejected('snapshot_source_not_registered')
        directory = self.output / str(item.get('dir_name', ''))
        if directory.parent != self.output:
            raise _Rejected('snapshot_manifest_mismatch')
        try:
            manifest = json.loads((directory / 'manifest.json').read_bytes())
        except (OSError, ValueError, TypeError):
            raise _Rejected('snapshot_manifest_unavailable') from None
        try:
            expected = manifest['item']
            files = manifest['files']
            item_id = manifest['item_id']
            dir_name = manifest['dir_name']
        except (TypeError, KeyError):
            raise _Rejected('snapshot_manifest_mismatch') from None
        if (type(manifest) is not dict or manifest.get('schema') != 'pf_content/1' or
                type(expected) is not dict or type(files) is not list or len(files) != 1 or
                item_id != mid or dir_name != item.get('dir_name') or
                expected.get('source') != name or
                expected.get('source_hash') != item.get('source_hash') or
                files[0].get('name') != expected.get('material_name') or
                files[0].get('sha256') != expected.get('sha256') or
                files[0].get('length') != expected.get('length')):
            raise _Rejected('snapshot_manifest_mismatch')
        material_name = expected.get('material_name')
        if material_name not in ('material.sqlite',):
            raise _Rejected('snapshot_manifest_mismatch')
        material = directory / material_name
        try:
            info = material.lstat()
        except OSError:
            raise _Rejected('snapshot_material_unavailable') from None
        if (_link(info) or not stat.S_ISREG(info.st_mode) or
                info.st_size != expected.get('length') or info.st_size > _MAX_DB):
            raise _Rejected('snapshot_material_changed')
        blob = _read_exact(material, info.st_size, check, _MAX_DB)
        if hashlib.sha256(blob).hexdigest() != expected.get('sha256'):
            raise _Rejected('snapshot_material_changed')
        _validate_standalone(blob)
        recorded = expected.get('source_hash')
        if not recorded or type(recorded) is not str:
            raise _Rejected('snapshot_source_hash_missing')
        src = self.sources[name]
        is_image = src['kind'] == 'image'
        if is_image:
            self._verify_image_snapshot(src, expected, check)
        elif self._source_hash(src, expected, check) != recorded:
            raise _Rejected('source_changed')
        metadata = dict(source_hash=recorded, source=name, path=expected.get('path'),
                        source_locator=expected.get('source_locator'),
                        material=str(material), mid=mid, tables=expected.get('tables'))
        result = _query_snapshot(blob, table, limit_rows, limit_bytes, check, metadata)
        check()
        if is_image:
            self._verify_image_snapshot(src, expected, check)
        elif self._source_hash(src, expected, check) != recorded:
            raise _Rejected('source_changed')
        return dict(result, source_hash=recorded, path=expected.get('path'),
                    source_locator=expected.get('source_locator'), material=str(material))

    def _verify_image_snapshot(self, src, item, check):
        """Re-read one volume entry through the pinned backend, never a path-open.

        The snapshot is a derived standalone copy. Verify its digest against a
        fresh extraction whose source hash and item hash must still match the
        recorded values; this avoids trusting a stale cached extraction.
        """
        label = item.get('path')
        if type(label) is not str or not label.startswith('/'):
            raise _Rejected('snapshot_manifest_mismatch')
        # Confirm the current volume listing still exposes this exact entry and
        # its locator, then hash the extracted bytes via the same bounded reader.
        rows = self._listed(item.get('source'))
        hits = [r for r in rows if r.get('kind') == 'file' and r.get('path') == label]
        if len(hits) != 1:
            raise _Rejected('source_changed')
        row = hits[0]
        loc = item.get('source_locator') or {}
        for key in ('partition', 'offset', 'parent_inode', 'inode'):
            if loc.get(key) != row.get(key):
                raise _Rejected('source_changed')
        # Re-extract by the validated volume path so filename-based format
        # detection (SQLite snapshot vs raw bytes) matches the original item.
        selector = dict(source=item.get('source'), path=label)
        fresh = self.extract(selector)
        try:
            if fresh.get('source_hash') != item.get('source_hash'):
                raise _Rejected('source_changed')
            if fresh.get('sha256') != item.get('sha256'):
                raise _Rejected('source_changed')
        finally:
            pass

    def _source_hash(self, src, item, check):
        kind = src['kind']
        loc = item.get('source_locator') or {}
        if type(loc) is not dict:
            raise _Rejected('snapshot_manifest_mismatch')
        if kind == 'file':
            if loc.get('path') != src['source_path']:
                raise _Rejected('snapshot_manifest_mismatch')
            return _hash_file(Path(src['path']), check, self.max_hash_bytes)
        if kind == 'mounted':
            if loc.get('path') != src['path'] or loc.get('root') != src['root']:
                raise _Rejected('snapshot_manifest_mismatch')
            path, _ = _Direct(src['root']).resolve(src['path'])
            return _hash_file(path, check, self.max_hash_bytes)
        if kind == 'directory':
            rel = loc.get('path')
            if type(rel) is not str or loc.get('root') != src['root']:
                raise _Rejected('snapshot_manifest_mismatch')
            path, _ = _Direct(src['root']).resolve(rel)
            return _hash_file(path, check, self.max_hash_bytes)
        raise _Rejected('image_snapshot_requires_reextraction')

    def close(self):
        return None


@contextmanager
def _delivery(output, out_dir, check):
    """Stage in a private temp dir; publish one new directory on success only."""
    _plain_parent(output)
    current = output.lstat()
    if _link(current) or not stat.S_ISDIR(current.st_mode):
        raise _Rejected('output_unavailable')
    ident = uuid.uuid4().hex
    parent = out_dir.parent if out_dir is not None else output
    if out_dir is not None and not parent.exists():
        raise _Rejected('output_unavailable')
    tmp = Path(tempfile.mkdtemp(prefix='.pf-content-', dir=str(parent)))
    state = dict(tmp=tmp, id=ident, published=False)

    def final():
        if out_dir is not None:
            return out_dir
        return output / ('c-' + ident)
    state['final'] = final
    try:
        yield state
        check()
        target = final()
        if target.exists() or target.is_symlink():
            raise _Rejected('output_exists')
        if not os.path.samestat(current, output.lstat()):
            raise _Rejected('output_changed')
        os.chmod(tmp, 0o700)
        os.rename(tmp, target)
        state['published'] = True
    finally:
        if not state['published']:
            shutil.rmtree(tmp, ignore_errors=True)

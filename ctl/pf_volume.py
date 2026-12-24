"""Offline, allocated directory metadata only. Run with python -I -B pf_volume.py IMAGE NEW_DIR.

Use a stable local snapshot and a trusted private output parent. No mounting,
file extraction, host path resolution of image names, or command backends.
The source digest covers the physical file(s) in segment order, not decoded
EWF sectors. Offsets and inodes refer to the decoded image. Times are TSK's
integer Unix seconds (zero may mean unknown). Only manifest.json commits a
run; check its status before using the derived JSONL with pf_media.read_json.
Limits and cancellation are cooperative, not a sandbox for native parsers.
"""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from typing import NamedTuple


MiB = 1024 ** 2
# default, minimum, hard maximum. Keep every shard within pf_media's bounds.
_LIMITS = {
    'max_source_bytes': (1 << 40, 1, 16 << 40),
    'max_read_bytes': (512 * MiB, 1, 8 << 30),
    'max_seconds': (1800, 1, 86400),
    'max_volumes': (32, 1, 128),
    'max_entries': (100_000, 1, 500_000),
    'max_dirs': (10_000, 1, 50_000),
    'max_depth': (32, 1, 128),
    'max_output_bytes': (128 * MiB, 1, 512 * MiB),
    'shard_bytes': (4 * MiB, 1, 8 * MiB),
    'shard_records': (10_000, 1, 100_000),
}
_MAX_SHARDS = 512
_MAX_SEGMENTS = 99
_MAX_PATH = 4096
_MAX_RECORD = 9216


class _Stop(Exception):
    """A fixed, safe reason code; never include backend exception text."""


def _local(value):
    text = os.fspath(value)
    if (not isinstance(text, str) or not text or len(text) > 4096 or
            text.startswith(('\\\\', '//')) or any(ord(c) < 32 for c in text)):
        raise ValueError('local path required')
    path = Path(text)
    if '..' in path.parts or not path.name or (path.drive and not path.is_absolute()):
        raise ValueError('invalid path')
    path = path.absolute()
    if os.name == 'nt':
        import ctypes
        if (not re.fullmatch('[A-Za-z]:', path.drive) or
                any(':' in part or part.endswith((' ', '.')) or
                    re.fullmatch(r'(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])', part.split('.')[0].rstrip())
                    for part in path.parts[1:]) or
                ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 5, 6)):
            raise ValueError('local drive required')
    elif '://' in text or '\\' in text:
        raise ValueError('local path required')
    return path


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


def _checked(path, directory=False):
    info = path.lstat()
    if directory and _is_macos_system_link(path, info):
        return path.stat()
    if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400 or
            not (stat.S_ISDIR(info.st_mode) if directory else
                 stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
        raise ValueError('unsafe path')
    return info


def _directory(path):
    for folder in (*reversed(path.parents), path):
        info = _checked(folder, True)
    return info


def _segments(image, check):
    if image.suffix.lower() != '.e01':
        return [image]
    # Avoid globbing untrusted names or letting the library discover files.
    parts = {}
    with os.scandir(image.parent) as files:
        for i, item in enumerate(files):
            check()
            if i >= 50_000:
                raise _Stop('segment_scan_limit')
            path = image.parent / item.name
            if path.stem.casefold() != image.stem.casefold():
                continue
            ext = path.suffix.lower()
            if ext == '.eaa':
                raise _Stop('segment_limit')
            if re.fullmatch(r'\.e[0-9]{2}', ext):
                number = int(ext[2:])
                if not number or number in parts or number > _MAX_SEGMENTS:
                    raise _Stop('ambiguous_segments')
                parts[number] = path
    if parts.get(1) != image or set(parts) != set(range(1, len(parts) + 1)):
        raise _Stop('missing_segment')
    return [parts[n] for n in sorted(parts)]


def _stable(files):
    for path, stream, before in files:
        _directory(path.parent)
        now = _checked(path)
        if now.st_ctime_ns != before.st_ctime_ns:
            raise _Stop('source_changed')
        for info in (now, os.fstat(stream.fileno())):
            if (not os.path.samestat(before, info) or info.st_size != before.st_size or
                    info.st_mtime_ns != before.st_mtime_ns or info.st_nlink != 1):
                raise _Stop('source_changed')


def _source(image, stack, report, check):
    paths = _segments(image, check)
    files = []
    total = 0
    for path in paths:
        check()
        before = _checked(path)
        total += before.st_size
        if total > report['limits']['max_source_bytes']:
            raise _Stop('max_source_bytes')
        if not before.st_size:
            raise _Stop('empty_source')
        stream = stack.enter_context(path.open('rb'))
        files.append((path, stream, before))
    _stable(files)
    digest = hashlib.sha256()
    segments = []
    ewf = image.suffix.lower() == '.e01'
    for path, stream, before in files:
        remaining = before.st_size
        part = hashlib.sha256() if len(files) > 1 else digest
        while remaining:
            check()
            block = stream.read(min(MiB, remaining))
            if not block:
                raise _Stop('source_changed')
            digest.update(block)
            if part is not digest:
                part.update(block)
            remaining -= len(block)
            report['coverage']['hashed_bytes'] += len(block)
        stream.seek(0)
        segments.append(dict(name=path.name, bytes=before.st_size, sha256=part.hexdigest()))
    _stable(files)
    report['source'] = dict(format='e01' if ewf else 'raw', bytes=total, segments=segments,
                            sha256=digest.hexdigest(), hash_scope='physical_segments_in_order')
    if ewf:
        for number, (_, stream, before) in enumerate(files, 1):
            check()
            header = stream.read(13)
            if (header[:8] != b'EVF\x09\x0d\x0a\xff\x00' or
                    int.from_bytes(header[9:11], 'little') != number or before.st_size < 89):
                raise _Stop('invalid_e01_header')
            stream.seek(-76, 2)
            end = stream.read(16).rstrip(b'\0')
            if end != (b'done' if number == len(files) else b'next'):
                raise _Stop('incomplete_e01')
            stream.seek(0)
    return files


class _Entry(NamedTuple):
    name: bytes
    inode: int
    kind: str
    size: int
    mtime: int = 0
    atime: int = 0
    ctime: int = 0
    crtime: int = 0


class _Tsk:
    def __init__(self, tsk, image, report):
        self.tsk, self.image, self.report = tsk, image, report

    def volumes(self):
        t = self.tsk
        coverage = self.report['coverage']
        try:
            table = t.Volume_Info(self.image)
        except OSError:
            # An unpartitioned image normally has no recognizable volume system.
            coverage['discovery'] = 'offset_zero_fallback'
            yield None, 0, self.image.get_size()
            return
        coverage['discovery'] = 'partition_table'
        block = int(table.info.block_size)
        for i, part in enumerate(table):
            if i >= 1024:
                raise _Stop('partition_scan_limit')
            flags = int(part.flags)
            if (flags & t.TSK_VS_PART_FLAG_ALLOC and
                    not flags & (t.TSK_VS_PART_FLAG_META | t.TSK_VS_PART_FLAG_UNALLOC)):
                yield int(part.addr), int(part.start) * block, int(part.len) * block

    def filesystem(self, offset):
        fs = self.tsk.FS_Info(self.image, offset=offset)
        return fs, int(fs.info.root_inum), int(fs.info.ftype)

    def entries(self, fs, inode, raw=False):
        t = self.tsk
        kinds = {t.TSK_FS_META_TYPE_DIR: 'directory', t.TSK_FS_META_TYPE_REG: 'file',
                 t.TSK_FS_META_TYPE_LNK: 'symlink'}
        for item in fs.open_dir(inode=inode):
            info = item.info
            name = info.name
            if not name or not name.name:
                yield 'invalid_metadata'
                continue
            if (name.name in (b'.', b'..') or not name.flags & t.TSK_FS_NAME_FLAG_ALLOC or
                    name.flags & t.TSK_FS_NAME_FLAG_UNALLOC or
                    name.type in (t.TSK_FS_NAME_TYPE_VIRT, t.TSK_FS_NAME_TYPE_VIRT_DIR)):
                yield None
                continue
            if raw:
                yield _Entry(name.name, int(name.meta_addr), 'file', None, None, None, None, None)
                continue
            meta = info.meta
            if not meta or int(meta.addr) != int(name.meta_addr):
                yield 'invalid_metadata'
                continue
            if (not meta.flags & t.TSK_FS_META_FLAG_ALLOC or meta.flags & t.TSK_FS_META_FLAG_UNALLOC or
                    meta.type in (t.TSK_FS_META_TYPE_VIRT, t.TSK_FS_META_TYPE_VIRT_DIR)):
                yield None
                continue
            kind = kinds.get(int(meta.type), 'special')
            if name.type == t.TSK_FS_NAME_TYPE_LNK:
                kind = 'symlink'
            yield _Entry(name.name, int(meta.addr), kind, int(meta.size), int(meta.mtime),
                         int(meta.atime), int(meta.ctime), int(meta.crtime))


@contextmanager
def _open_backend(files, report, check):
    try:
        import pytsk3 as tsk
    except (ImportError, OSError):
        raise _Stop('pytsk3_unavailable')
    report['backend'] = 'pytsk3'
    with ExitStack() as stack:
        stream = files[0][1]
        size = report['source']['bytes']
        ewf = None
        if report['source']['format'] == 'e01':
            try:
                import pyewf
            except (ImportError, OSError):
                raise _Stop('pyewf_unavailable')
            report['backend'] += '+pyewf'
            ewf = pyewf.handle()
            ewf.open_file_objects([s for _, s, _ in files], mode='r')
            stack.callback(ewf.close)
            size = ewf.get_media_size()
        if not 0 < size <= 16 << 40:
            raise _Stop('invalid_media_size')
        report['source']['logical_bytes'] = size
        coverage = report['coverage']

        # Pin the same read-only handles used for hashing. Never pass a user
        # filename to TSK, whose automatic formats may open additional paths.
        class Image(tsk.Img_Info):
            def get_size(self):
                return size

            def read(self, offset, length):
                # A native callback may swallow Python exceptions. Latch errors
                # and stop subsequent reads, then check again outside TSK.
                if 'read_error' in coverage:
                    return b''
                try:
                    check()
                    if offset < 0 or not 0 <= length <= 16 * MiB:
                        raise _Stop('invalid_read')
                    length = min(length, max(0, size - offset))
                    if not length:
                        return b''
                    if coverage['read_bytes'] + length > report['limits']['max_read_bytes']:
                        raise _Stop('max_read_bytes')
                    coverage['read_bytes'] += length
                    if ewf is None:
                        stream.seek(offset)
                        data = stream.read(length)
                    else:
                        data = ewf.read_buffer_at_offset(length, offset)
                    if len(data) != length:
                        raise _Stop('short_read')
                    return data
                except _Stop as exc:
                    coverage['read_error'] = str(exc)
                except KeyboardInterrupt:
                    coverage['read_error'] = 'cancelled'
                except Exception:
                    coverage['read_error'] = 'read_failed'
                return b''

        image = Image(url='', type=tsk.TSK_IMG_TYPE_EXTERNAL)
        stack.callback(image.close)
        yield _Tsk(tsk, image, report)


def _json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(',', ':')).encode('utf-8', 'backslashreplace') + b'\n'


def _write(path, data):
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


class _Shards:
    def __init__(self, folder, report):
        self.folder, self.report = folder, report
        self.buffer = bytearray()
        self.count = 0

    def flush(self):
        if not self.count:
            return
        shards = self.report['shards']
        name = f'entries-{len(shards) + 1:05}.jsonl'
        _write(self.folder / name, self.buffer)
        shards.append(dict(path=name, records=self.count, bytes=len(self.buffer),
                           sha256=hashlib.sha256(self.buffer).hexdigest()))
        self.buffer.clear()
        self.count = 0

    def add(self, record):
        limits, coverage = self.report['limits'], self.report['coverage']
        line = _json(record)
        if len(line) > min(_MAX_RECORD, limits['shard_bytes']):
            raise _Stop('record_too_large')
        if coverage['output_bytes'] + len(line) > limits['max_output_bytes']:
            raise _Stop('max_output_bytes')
        if self.count >= limits['shard_records'] or len(self.buffer) + len(line) > limits['shard_bytes']:
            self.flush()
        if len(self.report['shards']) >= _MAX_SHARDS:
            raise _Stop('shard_limit')
        self.buffer.extend(line)
        self.count += 1
        coverage['output_bytes'] += len(line)
        coverage['records'] += 1


def _issue(report, reason, offset=None, inode=None):
    report['coverage']['failures'] += 1
    if len(report['errors']) < 64:
        report['errors'].append(dict(reason=reason, offset=offset, inode=inode))


def _component(raw):
    # A reversible display component, never a host filename.
    if not raw or len(raw) > 1024 or b'/' in raw or b'\0' in raw:
        return None
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        return ''.join(f'%{b:02X}' for b in raw)
    return ''.join(f'%{ord(c):02X}' if c in '%\\' or ord(c) < 32 or ord(c) == 127 else c for c in text)


def _walk(backend, fs, volume, report, writer, check):
    limits, counts = report['limits'], report['coverage']
    offset, root = volume['offset'], volume['root_inode']
    pending = [(root, '', 0)]
    visited = {root}
    while pending:
        check()
        parent, prefix, depth = pending.pop()
        if counts['dirs_attempted'] >= limits['max_dirs']:
            raise _Stop('max_dirs')
        counts['dirs_attempted'] += 1
        seen = set()
        entries = iter(backend.entries(fs, parent))
        while True:
            check()
            try:
                entry = next(entries)
            except StopIteration:
                check()
                counts['dirs_completed'] += 1
                break
            except Exception:
                check()
                _issue(report, 'directory_failed', offset, parent)
                break
            check()
            counts['examined'] += 1
            if counts['examined'] > 4 * limits['max_entries'] + 1024:
                raise _Stop('scan_limit')
            if entry is None:
                counts['excluded'] += 1
                continue
            if isinstance(entry, str):
                _issue(report, entry, offset, parent)
                continue
            if entry.name in (b'.', b'..'):
                counts['excluded'] += 1
                continue
            name = _component(entry.name)
            if name is None or entry.inode < 0 or entry.size < 0:
                _issue(report, 'invalid_metadata', offset, parent)
                continue
            path = prefix + '/' + name
            if len(path.encode('utf-8')) > _MAX_PATH:
                _issue(report, 'path_limit', offset, parent)
                continue
            key = (entry.inode, entry.name)
            if key in seen:
                counts['duplicate_entries'] += 1
                continue
            if counts['records'] >= limits['max_entries']:
                raise _Stop('max_entries')
            seen.add(key)
            ref = dict(source_sha256=report['source']['sha256'], partition=volume['partition'],
                       offset=offset, parent_inode=parent, inode=entry.inode)
            writer.add(dict(locator=ref, path=path, kind=entry.kind, size=entry.size,
                            mtime=entry.mtime, ctime=entry.ctime, atime=entry.atime, crtime=entry.crtime))
            volume['records'] += 1
            if entry.kind == 'directory':
                if entry.inode in visited:
                    counts['duplicate_dirs'] += 1
                elif depth + 1 >= limits['max_depth']:
                    _issue(report, 'max_depth', offset, entry.inode)
                elif counts['dirs_attempted'] + len(pending) >= limits['max_dirs']:
                    _issue(report, 'max_dirs', offset, entry.inode)
                else:
                    visited.add(entry.inode)
                    pending.append((entry.inode, path, depth + 1))


def _scan(backend, report, writer, check):
    counts = report['coverage']
    seen = set()
    for i, (part, offset, size) in enumerate(backend.volumes()):
        check()
        if i >= report['limits']['max_volumes']:
            raise _Stop('max_volumes')
        if offset in seen:
            counts['duplicate_volumes'] += 1
            continue
        vol = dict(partition=part, offset=offset, bytes=size, records=0, status='failed')
        report['volumes'].append(vol)
        if offset < 0 or size <= 0 or offset + size > report['source']['logical_bytes']:
            _issue(report, 'invalid_partition', offset)
            continue
        seen.add(offset)
        try:
            fs, root, kind = backend.filesystem(offset)
        except Exception:
            check()
            _issue(report, 'filesystem_failed', offset)
            continue
        check()
        vol.update(root_inode=root, fs_type=kind, status='incomplete')
        before, completed = counts['failures'], counts['dirs_completed']
        _walk(backend, fs, vol, report, writer, check)
        vol['status'] = 'ok' if counts['failures'] == before else 'partial'
        if not vol['records'] and completed == counts['dirs_completed']:
            vol['status'] = 'failed'
        del fs
    check()
    if not report['volumes']:
        raise _Stop('no_allocated_volumes')


def index_image(image, output, *, cancelled=None, **options):
    """Return the committed manifest. Invalid arguments or unsafe output raise.

    The output directory must be new; partial results identify gaps, failed
    and cancelled runs publish no rows. cancelled is an optional zero-arg poll.
    """
    if options.keys() - _LIMITS.keys() or (cancelled is not None and not callable(cancelled)):
        raise ValueError('invalid option')
    limits = {}
    for key, (default, minimum, maximum) in _LIMITS.items():
        n = options.get(key, default)
        if type(n) is not int or not minimum <= n <= maximum:
            raise ValueError('invalid ' + key)
        limits[key] = n
    image, output = _local(image), _local(output)
    if image.suffix.lower() not in ('.dd', '.raw', '.img', '.e01') or image == output:
        raise ValueError('expected .dd, .raw, .img or .E01 and a new output directory')
    _directory(image.parent)
    _checked(image)
    _directory(output.parent)
    output.mkdir(mode=0o700)
    original = _directory(output)
    deadline = time.monotonic() + limits['max_seconds']
    counts = dict(hashed_bytes=0, read_bytes=0, examined=0, excluded=0, dirs_attempted=0,
                  dirs_completed=0, records=0, output_bytes=0, failures=0, duplicate_entries=0,
                  duplicate_dirs=0, duplicate_volumes=0)
    report = dict(schema='pf_volume/1', scope='allocated_directory_metadata', status='failed',
                  limits=limits, coverage=counts, source=None, backend=None, volumes=[], errors=[], shards=[])

    def check():
        if 'read_error' in counts:
            raise _Stop(counts['read_error'])
        if cancelled is not None and cancelled():
            raise _Stop('cancelled')
        if time.monotonic() >= deadline:
            raise _Stop('max_seconds')

    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        folder = Path(temp)
        writer = _Shards(folder, report)
        reason = None
        try:
            with ExitStack() as stack:
                check()
                files = _source(image, stack, report, check)
                try:
                    check()
                    with _open_backend(files, report, check) as backend:
                        _scan(backend, report, writer, check)
                    check()
                finally:
                    try:
                        _stable(files)
                    except (OSError, ValueError, _Stop):
                        raise _Stop('source_changed')
        except KeyboardInterrupt:
            reason = 'cancelled'
        except _Stop as exc:
            reason = str(exc)
        except Exception:
            reason = counts.get('read_error', 'source_or_backend_failed')
        if reason:
            _issue(report, reason)
            report['stop_reason'] = reason
        if reason == 'cancelled':
            report['status'] = 'cancelled'
        elif not counts['failures']:
            report['status'] = 'ok'
        elif (reason not in ('source_changed', 'source_or_backend_failed') and
              (counts['records'] or counts['dirs_completed'])):
            report['status'] = 'partial'
        if report['status'] in ('ok', 'partial'):
            writer.flush()
        else:
            report['shards'].clear()
        counts['published_records'] = sum(s['records'] for s in report['shards'])
        counts['complete'] = report['status'] == 'ok'
        _write(folder / 'manifest.json', _json(report))
        if not os.path.samestat(original, _directory(output)):
            raise ValueError('output changed')
        for shard in report['shards']:
            (folder / shard['path']).rename(output / shard['path'])
        (folder / 'manifest.json').rename(output / 'manifest.json')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('image')
    parser.add_argument('output', help='new local directory in a trusted existing parent')
    for key, (default, minimum, maximum) in _LIMITS.items():
        parser.add_argument('--' + key.replace('_', '-'), type=int, default=default,
                            help=f'{minimum}..{maximum} (default {default})')
    try:
        result = index_image(**vars(parser.parse_args(argv)))
    except (OSError, ValueError, TypeError):
        print('{"status":"failed","reason":"invalid_arguments_or_io"}')
        return 2
    except KeyboardInterrupt:
        return 130
    print(json.dumps(dict(status=result['status'], records=result['coverage']['published_records'],
                          errors=result['errors'][:3], manifest='manifest.json')))
    return {'ok': 0, 'partial': 1, 'failed': 2, 'cancelled': 130}[result['status']]


if __name__ == '__main__':
    raise SystemExit(main())

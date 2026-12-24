"""Allocated directory metadata only, from a stable local snapshot (see pf_volume).

One bounded LovelyCarve JSONL process (Windows Job Object or POSIX process group);
no resident session, case or user-supplied command. LC reopens the source by name.
Use a trusted private parent. The in-process pf_volume fallback retains its
cooperative limits.
"""
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shutil as _shutil
import signal
import subprocess
import sys
import tempfile
import time


# Private instance, not sys.modules: reuse validation, hashing, traversal,
# abort/commit and sharding without changing pf_volume for other callers.
_spec = importlib.util.spec_from_file_location('_volume', Path(__file__).with_name('pf_volume.py'))
v = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(v)
_tsk, _scan = v._open_backend, v._scan
_ROOT = Path(__file__).resolve().parents[1]


def _find_lc_cli() -> Path:
    env_p = os.environ.get('PF_LOVELYCARVE_CLI')
    if env_p:
        return Path(env_p)
    try:
        tp = _ROOT / 'config' / 'tool_paths.json'
        if tp.is_file():
            cfg = (json.loads(tp.read_text(encoding='utf-8-sig')) or {}).get('paths') or {}
            raw = cfg.get('lovelycarve_cli')
            if raw:
                resolved = _shutil.which(str(raw)) or (str(raw) if Path(str(raw)).exists() else '')
                if resolved:
                    return Path(resolved)
    except Exception:
        pass
    found = _shutil.which('lovelycarve-cli')
    if found:
        return Path(found)
    name = 'lovelycarve-cli.exe' if os.name == 'nt' else 'lovelycarve-cli'
    local = _ROOT / 'tools' / name
    if local.exists():
        return local
    if sys.platform == 'darwin':
        for mac_cand in (
            Path('/Applications/LovelyCarve.app/Contents/MacOS/lovelycarve-cli'),
            Path.home() / 'Applications' / 'LovelyCarve.app' / 'Contents' / 'MacOS' / 'lovelycarve-cli',
        ):
            if mac_cand.is_file():
                return mac_cand
    return Path(name)


_LC = _find_lc_cli()
_PAGE = 256
_MEMORY = 384 * v.MiB


class _Retry(Exception):
    """Discard the LC attempt. Only fixed reason codes are published."""


def _require(condition, reason='invalid_response'):
    if not condition:
        raise _Retry(reason)


def _number(n):
    _require(type(n) is int and 0 <= n < 1 << 63)
    return n


def _posix_proc_read_bytes(pid: int) -> int:
    """Read Linux /proc/<pid>/io byte counters when available (0 on macOS)."""
    if not sys.platform.startswith('linux'):
        return 0
    try:
        text = Path(f'/proc/{pid}/io').read_text(encoding='ascii', errors='ignore')
    except OSError:
        return 0
    rchar = read_bytes = 0
    for line in text.splitlines():
        if line.startswith('read_bytes:'):
            try:
                read_bytes = int(line.split(':', 1)[1].strip())
            except ValueError:
                pass
        elif line.startswith('rchar:'):
            try:
                rchar = int(line.split(':', 1)[1].strip())
            except ValueError:
                pass
    return max(read_bytes, rchar)


@contextmanager
def _session_posix(image, check, report):
    try:
        lc_path = v._local(_LC)
        v._directory(lc_path.parent)
        v._checked(lc_path)
    except (OSError, ValueError):
        raise _Retry('unavailable')
    _require(os.access(lc_path, os.X_OK), 'unavailable')

    with tempfile.TemporaryDirectory() as tmp:
        args = [str(lc_path), '-q', '--timezone', 'UTC', '--image', str(image), 'session', '--jobs', '1']
        env = {k: os.environ[k] for k in ('PATH', 'HOME', 'LANG', 'LC_ALL', 'LD_LIBRARY_PATH',
                                          'DYLD_LIBRARY_PATH') if k in os.environ}
        env.update(TMPDIR=tmp, TEMP=tmp, TMP=tmp)
        check()
        try:
            proc = subprocess.Popen(
                args, cwd=tmp, env=env, bufsize=0, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            raise _Retry('launch_failed')
        try:
            fd = proc.stdout.fileno()
            serial = 0

            def poll(deadline):
                check()
                _require(time.monotonic() < deadline, 'cli_timeout')
                n = _posix_proc_read_bytes(proc.pid)
                if n:
                    report['coverage']['read_bytes'] = max(report['coverage'].get('read_bytes', 0), n)
                    if report['coverage']['read_bytes'] > report['limits']['max_read_bytes']:
                        raise v._Stop('max_read_bytes')

            def request(command, **params):
                nonlocal serial
                serial += 1
                deadline = time.monotonic() + 15
                poll(deadline)
                data = v._json(dict(id=str(serial), command=command, args=params))
                _require(len(data) <= 4096 and proc.stdin.write(data) == len(data), 'cli_request')
                line = bytearray()
                while not line.endswith(b'\n'):
                    poll(deadline)
                    ready, _, _ = select.select([fd], [], [], 0.005)
                    if not ready:
                        _require(proc.poll() is None, 'cli_exit')
                        continue
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        _require(False, 'cli_exit')
                    _require(len(line) + len(chunk) <= 2 * v.MiB, 'response_limit')
                    line.extend(chunk)
                reply = json.loads(line.decode('utf-8'))
                _require(reply['id'] == str(serial) and not reply.get('error') and
                         isinstance(reply.get('result'), dict), 'cli_error')
                return reply['result']

            yield request
            proc.stdin.close()
            deadline = time.monotonic() + 3
            while proc.poll() is None:
                poll(deadline)
                time.sleep(.01)
            _require(proc.returncode == 0, 'cli_exit')
            poll(deadline)
        finally:
            try:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                try:
                    if proc.poll() is None:
                        proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
            for stream in (proc.stdin, proc.stdout):
                try:
                    if stream and not stream.closed:
                        stream.close()
                except OSError:
                    pass


@contextmanager
def _session(image, check, report):
    if os.name != 'nt':
        with _session_posix(image, check, report) as request:
            yield request
        return
    try:
        v._directory(v._local(_LC).parent)
        v._checked(_LC)
    except (OSError, ValueError):
        raise _Retry('unavailable')
    try:
        import ctypes
        import msvcrt
        import _winapi
        import win32job as j
    except ImportError:
        raise _Retry('unavailable')

    with tempfile.TemporaryDirectory() as tmp, closing(j.CreateJobObject(None, '')) as job:
        kind = j.JobObjectExtendedLimitInformation
        info = j.QueryInformationJobObject(job, kind)
        info['BasicLimitInformation'].update(ActiveProcessLimit=1, LimitFlags=(
            j.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | j.JOB_OBJECT_LIMIT_JOB_MEMORY |
            j.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE))
        info['JobMemoryLimit'] = _MEMORY
        j.SetInformationJobObject(job, kind, info)
        args = [_LC, '-q', '--timezone', 'UTC', '--image', image, 'session', '--jobs', '1']
        env = dict(SystemRoot=os.environ['SystemRoot'], TEMP=tmp, TMP=tmp)
        check()
        proc = subprocess.Popen(args, cwd=tmp, env=env, bufsize=0, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW | 4)  # suspended
        try:
            j.AssignProcessToJobObject(job, int(proc._handle))
            resume = ctypes.WinDLL('ntdll').NtResumeProcess
            _require(resume(ctypes.c_void_p(int(proc._handle))) == 0, 'launch_failed')
            fd = proc.stdout.fileno()
            handle = msvcrt.get_osfhandle(fd)
            serial = 0

            def poll(deadline):
                check()
                _require(time.monotonic() < deadline, 'cli_timeout')
                stats = j.QueryInformationJobObject(job, j.JobObjectBasicAndIoAccountingInformation)
                # Includes pipe and startup I/O, not a decoded-sector counter.
                n = stats['IoInfo']['ReadTransferCount']
                report['coverage']['read_bytes'] = n
                if n > report['limits']['max_read_bytes']:
                    raise v._Stop('max_read_bytes')

            def request(command, **params):
                nonlocal serial
                serial += 1
                deadline = time.monotonic() + 15
                poll(deadline)
                data = v._json(dict(id=str(serial), command=command, args=params))
                _require(len(data) <= 4096 and proc.stdin.write(data) == len(data), 'cli_request')
                line = bytearray()
                while not line.endswith(b'\n'):
                    poll(deadline)
                    n = _winapi.PeekNamedPipe(handle, 0)[0]
                    if not n:
                        _require(proc.poll() is None, 'cli_exit')
                        time.sleep(.005)
                        continue
                    _require(len(line) + n <= 2 * v.MiB, 'response_limit')
                    line.extend(os.read(fd, min(n, 65536)))
                reply = json.loads(line.decode('utf-8'))
                _require(reply['id'] == str(serial) and not reply.get('error') and
                         isinstance(reply.get('result'), dict), 'cli_error')
                return reply['result']

            yield request
            proc.stdin.close()
            deadline = time.monotonic() + 3
            while proc.poll() is None:
                poll(deadline)
                time.sleep(.01)
            _require(proc.returncode == 0, 'cli_exit')
            poll(deadline)
        finally:
            try:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
            for pipe in (proc.stdin, proc.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass


class _Lovely:
    def __init__(self, request, image, report):
        self.request, self.report = request, report
        meta = request('images get')
        source = report['source']
        ewf = source['format'] == 'e01'
        size = _number(meta['sizeBytes'])
        sector = _number(meta['sectorSize'])
        _require(Path(meta['path']) == image and meta['rawReadMode'] == 'strict' and
                 meta['sourceFormat'] == ('ewf' if ewf else 'raw') and
                 meta['onDiskBytes'] == source['bytes'] and 0 < size <= 16 << 40 and
                 (meta['ewf']['segmentCount'] == len(source['segments']) if ewf else size == source['bytes'])
                 and sector in (512, 1024, 2048, 4096) and meta['partitions'] and
                 meta['tableScheme'] in ('volume', 'mbr', 'gpt'), 'unrecognized_image')
        self.parts = {}
        ids = set()
        _require(len(meta['partitions']) <= 1024, 'partition_scan_limit')
        for p in meta['partitions']:
            part, kind = _number(p['id']), p['kind']
            offset, length = _number(p['startLba']) * sector, _number(p['lengthLba']) * sector
            _require(kind in ('fat12', 'fat16', 'fat32', 'exfat', 'ntfs', 'ext2', 'ext3', 'ext4')
                     and length and offset + length <= size and part not in ids and offset not in self.parts,
                     'unrecognized_volume')
            ids.add(part)
            self.parts[offset] = (part, length, kind)
        end = 0
        for start in sorted(self.parts):
            _require(start >= end, 'overlapping_volumes')
            end = start + self.parts[start][1]
        if meta['tableScheme'] == 'volume':
            _require(len(self.parts) == 1 and 0 in self.parts and end == size, 'ambiguous_volume')
        source['logical_bytes'] = size
        report['coverage'].update(discovery='lovelycarve_images_get', read_scope='job_io_polled',
                                  unknown_zone_times=0, inode_scope='lovelycarve; root=0 (synthetic)')

    def volumes(self):
        for offset, (part, length, _) in self.parts.items():
            yield part, offset, length

    def filesystem(self, offset):
        part, _, kind = self.parts[offset]
        self.ids = {0: f'part:{part}'}
        self.id_bytes = 0
        return part, 0, kind

    def _time(self, value):
        if not value:
            return 0
        stamp = datetime.fromisoformat(value)
        if stamp.tzinfo is None:
            self.report['coverage']['unknown_zone_times'] += 1
            return 0
        return int(stamp.timestamp())

    error = None

    def entries(self, part, inode):
        # pf_volume._walk catches iterator errors. Propagate via its next
        # check instead (including a one-shot cancellation or I/O limit).
        try:
            yield from self._pages(part, inode)
        except Exception as exc:
            self.error = exc

    def _pages(self, part, inode):
        parent = self.ids.pop(inode)
        cursor, count, total = None, 0, None
        while True:
            params = dict(parentId=parent, pageSize=_PAGE)
            if cursor is not None:
                params['cursor'] = cursor
            page = self.request('files list', **params)
            items = page['items']
            _require(isinstance(items, list) and len(items) <= _PAGE and page['truncated'] is False)
            if page.get('total') is not None:
                _require(total is None or total == page['total'])
                total = _number(page['total'])
            count += len(items)
            for item in items:
                node = item['id']
                _require(item['parentId'] == parent and isinstance(node, str) and node)
                if item['deleted'] is True or node.startswith(('unalloc:', 'sysfile:', 'deleted:')):
                    yield None
                    continue
                _require(item['deleted'] is False and re.fullmatch(
                    rf'(?:fat|exfat|ntfs|ext[234]?):part:{part}:[a-zA-Z0-9:._-]+', node))
                kind = {'dir': 'directory', 'file': 'file', 'symlink': 'symlink'}[item['kind']]
                if item.get('linkTarget') is not None:
                    kind = 'symlink'
                num = _number(item['inode'])
                name = item['name'].encode('utf-8')
                _require(num and v._component(name) and name not in (b'.', b'..'))
                if kind == 'directory':
                    self.id_bytes += len(node.encode('utf-8'))
                    _require(self.id_bytes <= 8 * v.MiB and num not in self.ids)
                    self.ids[num] = node
                ts = item['timestamps']
                yield v._Entry(name, num, kind, _number(item['size']), self._time(ts['modified']),
                               self._time(ts['accessed']), self._time(ts['mftChanged']),
                               self._time(ts.get('birth') or ts['created']))
            nxt = page['nextCursor']
            if nxt is None:
                _require(total is None or count == total, 'incomplete_page')
                return
            _require(items and isinstance(nxt, str) and nxt and nxt != cursor and
                     (total is None or count < total), 'invalid_cursor')
            cursor = nxt


def _prefer(files, report, writer, check):
    counts = report['coverage']
    initial = counts.copy()
    report['backend'] = 'lovelycarve'
    try:
        image = files[0][0]
        with _session(image, check, report) as request:
            backend = _Lovely(request, image, report)

            def checked():
                if backend.error is not None:
                    raise backend.error
                check()

            _scan(backend, report, writer, checked)
            _require(not counts['duplicate_entries'] and not counts['duplicate_dirs'], 'ambiguous_listing')
            _require(all(vol['records'] for vol in report['volumes']), 'empty_listing')
        return
    except v._Stop:
        raise
    except _Retry as exc:
        reason = str(exc)
    except Exception:
        reason = 'cli_or_protocol_failed'

    # Never mix two inode namespaces. Roll back only our unpublished shards;
    # retain the original digest, deadline, cancellation and I/O budget.
    report['fallback'] = dict(from_backend='lovelycarve', to_backend='pf_volume', reason=reason,
                              read_bytes=counts['read_bytes'])
    for shard in report['shards']:
        (writer.folder / shard['path']).unlink()
    writer.buffer.clear()
    writer.count = 0
    initial['read_bytes'] = counts['read_bytes']
    counts.clear()
    counts.update(initial)
    report.update(backend='pf_volume', errors=[], volumes=[], shards=[])
    report['source'].pop('logical_bytes', None)
    check()
    v._stable(files)
    with _tsk(files, report, check) as backend:
        _scan(backend, report, writer, check)


v._open_backend = lambda files, report, check: nullcontext(files)
v._scan = _prefer


def index_image(image: Path, output: Path, *, cancelled=None, **options):
    """pf_volume/1, with optional fallback provenance. Output must not exist."""
    return v.index_image(image, output, cancelled=cancelled, **options)


def list_metadata(image: Path, limit: int, cancelled=None):
    """On-demand preview: manifest summary plus items; no persistent shards."""
    if type(limit) is not int or not 1 <= limit <= 1000:
        raise ValueError('invalid limit')
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp) / 'index'
        result = index_image(image, folder, cancelled=cancelled, max_entries=limit,
                             max_output_bytes=4 * v.MiB, max_seconds=60)
        rows = []
        for shard in result.pop('shards'):
            with (folder / shard['path']).open('rb') as stream:
                rows.extend(json.loads(line) for line in stream)
        return dict(result, items=rows)

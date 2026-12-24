"""Read-only tools for an offline directory of approved, non-sensitive records.

Use a stable local snapshot and a separate, trusted, private work directory.
No tool accepts a path. Indexes contain positions, not record contents.
"""

from bisect import bisect_right
import codecs
from contextlib import contextmanager
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import threading
import uuid
import weakref


# Isolated consumers also load pf_media by filename without ctl on sys.path.
_spec = importlib.util.spec_from_file_location('pf_analysis', Path(__file__).with_name('pf_analysis.py'))
_analysis = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_analysis)
_fspec = importlib.util.spec_from_file_location('pf_formats', Path(__file__).with_name('pf_formats.py'))
_formats = importlib.util.module_from_spec(_fspec)
_fspec.loader.exec_module(_formats)

_FORMATS = {'.txt': 'lines', '.log': 'lines', '.csv': 'csv',
            '.json': 'json', '.jsonl': 'jsonl', '.ndjson': 'jsonl'}
_READERS = {'read_lines': ('lines',), 'read_csv': ('csv',),
            'read_json': ('json', 'jsonl'), 'search': tuple(set(_FORMATS.values()))}
_MAX_BYTES = 8 * 1024 * 1024
_MAX_RECORDS = 1_000_000
_MAX_RAW = 1024 * 1024
_CHUNK = 256 * 1024
# One entry per chunk: complete line breaks, next line offset, chunk SHA-256.
_SPARSE = struct.Struct('>QQ32s')
_MAX_CHUNKS = 1_000_000
_MAX_START = _MAX_CHUNKS * _CHUNK + 1
_SPAN = struct.Struct('>II')
_INDEX_VERSION = 'spans-v1'
_LOCKS = weakref.WeakValueDictionary()
_LOCK_GUARD = threading.Lock()


def _tools():
    descriptions = {
        'analyze': _analysis.DESCRIPTION,
        'misc_info': '8 MiB 内的普通图片、ZIP、TAR 文件格式、宽高或成员数量，一次读取。',
        'file_stat': '只读文件元数据。',
        'sha256': '计算整个文件的 SHA-256。',
        'file_hash': 'sha256 的同义入口。',
        'read_lines': '读取 UTF-8 .txt/.log 文本行。',
        'read_csv': '读取 UTF-8 CSV 逻辑行（含表头，逗号分隔）。',
        'read_json': '读取 UTF-8 JSON 顶层数组元素或单值、JSONL/NDJSON 非空记录。',
        'search': '在上述四类记录中按字面子串检索，区分大小写，不执行表达式。',
        'probe_format': '读取文件头最多 4KB，按魔数判断真实格式/类型，并用首 64 字节十六进制与扩展名对照；不执行、不修改文件，不产生证据。',
    }
    tools = {}
    for name, description in descriptions.items():
        props = {'media_id': {'type': 'string', 'minLength': 1, 'maxLength': 512,
                              'description': 'catalog 中的 id'}}
        required = ['media_id']
        if name == 'analyze':
            props['plan'] = _analysis.plan_schema()
            required.append('plan')
        if name in _READERS:
            upper = _MAX_START if name in ('read_lines', 'search') else _MAX_RECORDS + 1
            props.update(start={'type': 'integer', 'minimum': 1, 'maximum': upper, 'default': 1,
                                'description': '起始记录号（含），不是命中序号'},
                         limit={'type': 'integer', 'minimum': 1, 'maximum': 100, 'default': 20})
        if name == 'search':
            props['query'] = {'type': 'string', 'minLength': 1, 'maxLength': 256}
            required.append('query')
        tools[name] = {'description': description, 'parameters': {
            'type': 'object', 'properties': props, 'required': required,
            'additionalProperties': False}}
    tools['probe_format'] = {'description': descriptions['probe_format'], 'parameters': {
        'type': 'object', 'properties': {'media_id': {'type': 'string', 'minLength': 1, 'maxLength': 512}},
        'required': ['media_id'], 'additionalProperties': False}}
    return tools


def probe_file_record(path):
    """Bounded first-bytes probe for a media file; returns JSON-ready facts."""
    import pf_formats
    with path.open('rb') as stream:
        head = stream.read(pf_formats.PROBE_BYTES)
    return pf_formats.probe_bytes(head, path.name, size=path.lstat().st_size)



_SCHEMA = _tools()


def _encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(',', ':')).encode('utf-8', 'backslashreplace')


class _Rejected(ValueError):
    pass


def _argument(schema, value, label):
    """Validate and detach the small JSON subset used by the tool contracts."""
    kind = schema['type']
    allowed = kind if isinstance(kind, list) else [kind]
    actual = {dict: 'object', str: 'string', int: 'integer', float: 'number',
              bool: 'boolean', type(None): 'null'}.get(type(value))
    if actual not in allowed and not (actual == 'integer' and 'number' in allowed):
        raise _Rejected(f'{label} 类型应为 {"/".join(allowed)}')
    if actual == 'object':
        props = schema.get('properties', {})
        extra = schema['additionalProperties']
        if len(value) > schema.get('maxProperties', len(props)):
            raise _Rejected(f'{label} 参数过多')
        result = {}
        for key, item in value.items():
            if type(key) is not str or len(key) > 128:
                raise _Rejected(f'{label} 参数名无效')
            if 'propertyNames' in schema:
                _argument(schema['propertyNames'], key, 'where 列名')
            rule = props.get(key, extra)
            if not rule:
                raise _Rejected(f'{label} 不允许额外参数')
            result[key] = _argument(rule, item, key if key in props else 'where 值')
        for key in schema.get('required', ()):
            if key not in result:
                raise _Rejected(f'缺少 {key}')
        if 'if' in schema and all(result[k] in rule['enum']
                                  for k, rule in schema['if']['properties'].items()):
            for key in schema['then']['required']:
                if key not in result:
                    raise _Rejected(f'此操作需要 {key}')
        return result
    if actual == 'string':
        if not schema.get('minLength', 0) <= len(value) <= schema['maxLength']:
            raise _Rejected(f'{label} 长度无效，最多 {schema["maxLength"]} 字符')
        if 'pattern' in schema and not re.fullmatch(schema['pattern'], value):
            raise _Rejected(f'{label} 名称无效')
        if 'enum' in schema and value not in schema['enum']:
            raise _Rejected(f'{label} 仅允许 {"/".join(schema["enum"])}')
        if re.search(r'[\ud800-\udfff]', value):
            raise _Rejected(f'{label} 编码无效')
    if actual in ('integer', 'number') and not schema['minimum'] <= value <= schema['maximum']:
        raise _Rejected(f'{label} 范围 {schema["minimum"]}..{schema["maximum"]}')
    return value


def _arguments(tool, args):
    if type(tool) is not str or len(tool) > 64 or tool not in _SCHEMA:
        raise _Rejected('未知工具')
    return _argument(_SCHEMA[tool]['parameters'], args, tool)


def validate_args(tool, args) -> None:
    """Validate only the contract; never resolve an ID or create a receipt."""
    _arguments(tool, args)


class _Cancelled(Exception):
    pass


def _link(info):
    return stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


_MACOS_SYSTEM_LINKS = {'/tmp': 'private/tmp', '/var': 'private/var', '/etc': 'private/etc'}


def _is_macos_system_link(part, info):
    """Allow macOS's SIP-protected root symlinks (/tmp, /var, /etc -> private/*)."""
    if sys.platform != 'darwin' or not stat.S_ISLNK(info.st_mode):
        return False
    expected = _MACOS_SYSTEM_LINKS.get(str(part))
    if not expected:
        return False
    try:
        return os.readlink(part) == expected and part.stat().st_uid == 0 and stat.S_ISDIR(part.stat().st_mode)
    except OSError:
        return False


def _directory(path, create=False):
    """Check each component before descending, including Windows junctions."""
    if os.name == 'nt' and path.drive.startswith('\\\\'):
        raise ValueError('local directories required')
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            if not create:
                raise
            part.mkdir(mode=0o700, exist_ok=True)
            info = part.lstat()
        if _is_macos_system_link(part, info):
            info = part.stat()
            continue
        if _link(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError('unsafe directory')
    return info


def _regular(path):
    info = path.lstat()
    if _link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('unsafe file')
    return info


def _version(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _same_handle(stream, before):
    # On Windows fstat and lstat can report different meanings of ctime.
    current = os.fstat(stream.fileno())
    return (os.path.samestat(current, before) and current.st_size == before.st_size
            and current.st_mtime_ns == before.st_mtime_ns)


@contextmanager
def _checked_stream(path, limit=None):
    _directory(path.parent)
    before = _regular(path)
    if limit is not None and before.st_size > limit:
        raise _Rejected('文件超过读取上限')
    with path.open('rb') as stream:
        if not _same_handle(stream, before):
            raise _Rejected('读取前文件变化')
        try:
            yield stream, _version(before)
        finally:
            # A bounded read may close its iterator as soon as limit is met.
            if not _same_handle(stream, before):
                raise _Rejected('读取中文件变化')
    _directory(path.parent)
    if _version(_regular(path)) != _version(before):
        raise _Rejected('文件已替换')


def _blocks(stream, remaining, check):
    while remaining:
        check()
        length = min(remaining, _CHUNK)
        block = stream.read(length)
        if len(block) != length:
            raise _Rejected('读取中文件变化')
        yield block
        remaining -= length
    check()


def _read(path, limit=None, check=lambda: None, keep=True):
    """Hash and optionally retain the very same bytes, bounded even if a file grows."""
    digest = hashlib.sha256()
    data = bytearray()
    with _checked_stream(path, limit) as (stream, version):
        for block in _blocks(stream, version[2], check):
            digest.update(block)
            if keep:
                data.extend(block)
    return data, digest.hexdigest(), version



def _full_sha256(path):
    digest = hashlib.sha256()
    with _checked_stream(path) as (stream, version):
        for block in _blocks(stream, version[2], lambda: None):
            digest.update(block)
    return digest.hexdigest()


def _write_new(path, data):
    _directory(path.parent)
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _publish(path, data):
    # Only complete indexes become visible. Neither branch replaces an existing file.
    temp = path.with_name(uuid.uuid4().hex + '.tmp')
    _write_new(temp, data)
    try:
        try:
            if os.name == 'nt':
                temp.rename(path)
            else:
                os.link(temp, path)
        except FileExistsError:
            pass  # A different process won publication.
    finally:
        temp.unlink(missing_ok=True)


def _checkpoint(path, data):
    # Only this disposable hint is mutable; published indexes stay immutable.
    temp = path.with_name(uuid.uuid4().hex + '.tmp')
    _write_new(temp, data)
    try:
        try:
            _regular(path)
        except FileNotFoundError:
            pass
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def _sealed(key, data):
    digest = hashlib.sha256(key.encode())
    digest.update(data)
    return digest.digest() + data


def _load_sparse(path, limit, check):
    data, _, _ = _read(path, 32 + limit, check)
    body = memoryview(data)[32:]
    digest = hashlib.sha256(path.name.encode())
    digest.update(body)
    if data[:32] != digest.digest():
        raise _Rejected('索引校验失败')
    return body


def _line_boundary(block, base, count, offset, previous_cr, final):
    # Defer a trailing CR until we know whether it is part of CRLF.
    if previous_cr:
        block = b'\r' + block
        base -= 1
    if not final and block.endswith(b'\r'):
        block = block[:-1]
    count += block.count(b'\n') + block.count(b'\r') - block.count(b'\r\n')
    last = max(block.rfind(b'\n'), block.rfind(b'\r'))
    return count, base + last + 1 if last >= 0 else offset


def _reject_constant(_):
    raise ValueError('invalid JSON number')


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate JSON key')
    return result


_JSON = json.JSONDecoder(parse_constant=_reject_constant, object_pairs_hook=_unique_object)
_WS = re.compile(r'[ \t\r\n]*')


def _json_spans(text, check):
    pos = _WS.match(text).end()
    if text[pos:pos + 1] != '[':
        _JSON.decode(text)
        yield pos, len(text)
        return
    pos = _WS.match(text, pos + 1).end()
    if text[pos:pos + 1] != ']':
        while True:
            check()
            _, end = _JSON.raw_decode(text, pos)
            yield pos, end
            pos = _WS.match(text, end).end()
            if text[pos:pos + 1] != ',':
                break
            pos = _WS.match(text, pos + 1).end()
    if text[pos:pos + 1] != ']' or _WS.match(text, pos + 1).end() != len(text):
        raise ValueError('invalid JSON array')


def _spans(text, kind, check):
    if kind == 'json':
        yield from _json_spans(text, check)
        return
    stream = io.StringIO(text, newline='')
    rows = csv.reader(stream, strict=True) if kind == 'csv' else stream
    start = 0
    for row in rows:
        check()
        end = stream.tell()
        if kind != 'jsonl' or row.strip():
            if kind == 'jsonl':
                _JSON.decode(row)
            yield start, end
        start = end


def _value(kind, record):
    if kind == 'lines':
        return record.rstrip('\r\n')
    if kind == 'csv':
        return next(csv.reader(io.StringIO(record, newline=''), strict=True))
    return _JSON.decode(record)


class MediaService:
    def __init__(self, root: Path, work: Path):
        self.root = Path(os.path.abspath(root))
        self.work = Path(os.path.abspath(work))
        self._root_info = _directory(self.root)
        if self.root.is_relative_to(self.work) or self.work.is_relative_to(self.root):
            raise ValueError('root and work must be disjoint')
        self._work_info = _directory(self.work, create=True)
        self._base = self.work / 'media'
        self.tools = _tools()
        self.cancelled = lambda: False
        self._catalog_lock = threading.RLock()
        self._paths = None

    def _check(self):
        if self.cancelled and self.cancelled():
            raise _Cancelled()

    def _output(self, name):
        if not os.path.samestat(self._work_info, _directory(self.work)):
            raise ValueError('work directory changed')
        target = self._base / name
        _directory(target, create=True)
        return target

    def catalog(self) -> list[dict]:
        """Refresh the ID map. Do not follow links, mounts or special files."""
        with self._catalog_lock:
            if not os.path.samestat(self._root_info, _directory(self.root)):
                raise ValueError('media root changed')
            paths = {}
            items = []
            todo = [self.root]
            while todo:
                folder = todo.pop()
                _directory(folder)
                for path in folder.iterdir():
                    if self.cancelled():
                        raise InterruptedError('检材清单已取消')
                    try:
                        info = path.lstat()
                    except FileNotFoundError:
                        continue
                    if _link(info) or info.st_dev != self._root_info.st_dev:
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        todo.append(path)
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        rel = path.relative_to(self.root).as_posix()
                        mid = 'm_' + hashlib.sha256(os.fsencode(path)).hexdigest()[:32]
                        paths[mid] = path
                        items.append({'id': mid, 'path': rel, 'size': info.st_size})
            self._paths = paths
            return sorted(items, key=lambda item: item['path'])

    def _source(self, mid):
        with self._catalog_lock:
            if self._paths is None:
                try:
                    self.catalog()
                except InterruptedError as exc:
                    raise _Cancelled() from exc
            path = self._paths.get(mid)
        if path is None or not os.path.samestat(self._root_info, _directory(self.root)):
            raise _Rejected('未知检材 ID 或根目录变化')
        return path

    def _build_index(self, text, kind):
        spans = bytearray()
        for start, end in _spans(text, kind, self._check):
            if len(spans) >= _MAX_RECORDS * _SPAN.size:
                raise _Rejected('记录数量超过上限')
            spans.extend(_SPAN.pack(start, end))
        return spans

    def _index(self, mid, digest, text, kind):
        key = f'{_INDEX_VERSION}-{kind}-{mid}-{digest}'
        path = self._output('indexes') / (key + '.idx')
        # Shared across instances; unrelated versions do not wait on each other.
        with _LOCK_GUARD:
            lock = _LOCKS.setdefault(path, threading.Lock())
        while not lock.acquire(timeout=0.05):
            self._check()
        try:
            self._check()
            try:
                path.lstat()
            except FileNotFoundError:
                spans = self._build_index(text, kind)
                self._check()
                _publish(path, hashlib.sha256(key.encode() + spans).digest() + spans)
            data, _, _ = _read(path, 32 + _MAX_RECORDS * _SPAN.size, self._check)
            spans = data[32:]
            if len(spans) % _SPAN.size or data[:32] != hashlib.sha256(key.encode() + spans).digest():
                raise _Rejected('索引校验失败')
            return spans
        finally:
            lock.release()

    def _sparse_index(self, path, mid, size):
        if size > _MAX_CHUNKS * _CHUNK:
            raise _Rejected('文件超过稀疏索引上限')
        hint = self._output('indexes') / f'lines-v1-{mid}-{size}.state'
        with _LOCK_GUARD:
            lock = _LOCKS.setdefault(hint, threading.Lock())
        while not lock.acquire(timeout=0.05):
            self._check()
        try:
            return self._scan_lines(path, size, hint)
        finally:
            lock.release()

    def _scan_lines(self, path, size, hint):
        # A hint is either a completed index's digest or a cancelled prefix.
        # Never infer content identity from stat, even when resuming a prefix.
        capacity = ((size + _CHUNK - 1) // _CHUNK) * _SPARSE.size
        try:
            cached = _load_sparse(hint, capacity, self._check)
        except FileNotFoundError:
            cached = b''
        previous = None
        if len(cached) == 32:
            previous = cached.hex()
            cached = _load_sparse(hint.with_suffix(f'.{previous}.idx'), capacity, self._check)
            if len(cached) != capacity:
                raise _Rejected('无效稀疏索引')
        if len(cached) % _SPARSE.size:
            raise _Rejected('无效续建位置')

        digest = hashlib.sha256()
        decoder = codecs.getincrementaldecoder('utf-8')()
        entries = bytearray()
        count = offset = 0
        previous_cr = False
        with _checked_stream(path, size) as (stream, version):
            if version[2] != size:
                raise _Rejected('检材已变更')
            try:
                for i, block in enumerate(_blocks(stream, size, self._check)):
                    base = i * _CHUNK
                    final = base + len(block) == size
                    digest.update(block)
                    block_sha = hashlib.sha256(block).digest()
                    decoder.decode(block, final=final)
                    if b'\x00' in block:
                        raise _Rejected('不支持二进制记录')
                    pos = len(entries)
                    if pos < len(cached) and cached[pos + 16:pos + _SPARSE.size] == block_sha:
                        count, offset, _ = _SPARSE.unpack_from(cached, pos)
                    else:
                        cached = b''  # All following cumulative positions depend on this block.
                        count, offset = _line_boundary(block, base, count, offset, previous_cr, final)
                    entries.extend(_SPARSE.pack(count, offset, block_sha))
                    previous_cr = block.endswith(b'\r')
            except _Cancelled:
                if len(entries) > len(cached):
                    _checkpoint(hint, _sealed(hint.name, entries))
                raise
        sha = digest.hexdigest()
        if sha != previous:
            index = hint.with_suffix(f'.{sha}.idx')
            self._check()
            _publish(index, _sealed(index.name, entries))
            if _load_sparse(index, capacity, self._check) != entries:
                raise _Rejected('索引校验失败')
            _checkpoint(hint, _sealed(hint.name, digest.digest()))
        return entries, sha, version

    def _large_lines(self, path, version, entries, start, query):
        # Seek to the last safe line start at or before the requested line.
        chunks = range(len(entries) // _SPARSE.size)
        i = bisect_right(chunks, start - 1,
                         key=lambda n: _SPARSE.unpack_from(entries, n * _SPARSE.size)[0])
        count, offset = 0, 0
        if i:
            count, offset, _ = _SPARSE.unpack_from(entries, (i - 1) * _SPARSE.size)
        if not 0 <= count < start or not 0 <= offset <= version[2]:
            raise _Rejected('无效记录位置')
        first, skip = divmod(offset, _CHUNK)
        needle = query.encode('utf-8') if query is not None else b''
        pending = bytearray()
        oversized = previous_cr = False
        with _checked_stream(path) as (stream, current):
            if current != version:
                raise _Rejected('检材已变更')
            stream.seek(first * _CHUNK)
            blocks = _blocks(stream, version[2] - first * _CHUNK, self._check)
            for n, block in enumerate(blocks, first):
                _, _, expected = _SPARSE.unpack_from(entries, n * _SPARSE.size)
                if hashlib.sha256(block).digest() != expected:
                    raise _Rejected('检材已变更')
                if n == first:
                    block = block[skip:]
                    if not offset:
                        block = block.removeprefix(codecs.BOM_UTF8)
                if previous_cr:
                    block = block.removeprefix(b'\n')
                previous_cr = block.endswith(b'\r')
                parts = block.replace(b'\r\n', b'\n').replace(b'\r', b'\n').split(b'\n')
                for j, part in enumerate(parts):
                    if not j % 4096:
                        self._check()
                    end = j < len(parts) - 1
                    if count + 1 >= start:
                        pending.extend(part)
                        if len(pending) > _MAX_RAW:
                            oversized = True
                            if needle in pending:
                                raise _Rejected('单行结果过大')
                            # Keep only the possible prefix of a cross-block match.
                            del pending[:-len(needle)]
                    if not end and n + 1 < len(chunks):
                        continue
                    if not end and not (pending or oversized):
                        break
                    count += 1
                    if count >= start and needle in pending:
                        if oversized:
                            raise _Rejected('单行结果过大')
                        yield count, pending.decode('utf-8')
                    pending.clear()
                    oversized = False

    def _records(self, mid, digest, data, kind, args):
        text = data.decode('utf-8-sig')
        if '\x00' in text:
            raise _Rejected('不支持二进制记录')
        spans = self._index(mid, digest, text, kind)
        start, limit = args.get('start', 1), args.get('limit', 20)
        query = args.get('query')
        unit = {'lines': 'line', 'csv': 'row'}.get(kind, 'record')
        def selected():
            for i in range(start - 1, len(spans) // _SPAN.size):
                self._check()
                a, b = _SPAN.unpack_from(spans, i * _SPAN.size)
                if not 0 <= a < b <= len(text):
                    raise _Rejected('无效记录位置')
                value = _value(kind, text[a:b])
                if query is not None:
                    searchable = value if isinstance(value, str) else _encode(value).decode()
                    if query not in searchable:
                        continue
                yield i + 1, value
        return self._collect(selected(), unit, start, limit)

    @staticmethod
    def _collect(records, unit, start, limit):
        items = []
        size = 0
        for number, value in records:
            item = {unit: number, 'value': value}
            size += len(_encode(item)) + 1
            if size > _MAX_RAW - 1024:
                raise _Rejected('结果过大，请减小 limit')
            items.append(item)
            if len(items) == limit:
                break
        positions = ','.join(str(item[unit]) for item in items) or f'from:{start}'
        return items, f'{unit}={positions}'

    validate_args = staticmethod(validate_args)

    def _run(self, tool, args, receipt):
        check = _analysis.budget(self._check) if tool == 'analyze' else self._check
        check()
        mid = args['media_id']
        path = self._source(mid)
        rel = path.relative_to(self.root).as_posix()
        receipt['locator'] = rel
        reading = tool in _READERS
        kind = _FORMATS.get(path.suffix.lower())
        if tool == 'analyze':
            if path.suffix.lower() in _analysis.SQLITE_SUFFIXES:
                kind = 'sqlite'
            if kind not in ('csv', 'json', 'jsonl', 'sqlite'):
                raise _Rejected('分析仅支持 CSV、JSON、JSONL 或普通 SQLite')
            if ('table' in args['plan']) != (kind == 'sqlite'):
                raise _Rejected('仅 SQLite 需要且必须指定 plan.table')
        if reading and kind not in _READERS[tool]:
            raise _Rejected('文件格式不在工具白名单内')
        if tool == 'probe_format':
            pf_formats = _formats
            head = bytearray()
            with _checked_stream(path) as (stream, version):
                head.extend(stream.read(pf_formats.PROBE_BYTES))
            data, digest, version = head, hashlib.sha256(head).hexdigest(), version
            # Full-file digest is reported as a prefix digest marker only; the
            # probe itself is not evidence for content answers.
            receipt.update(source_sha256=_full_sha256(path), source_stat=version,
                           locator=rel, prefix_bytes=len(head),
                           prefix_sha256=digest, evidence_role='format_probe')
            probe = pf_formats.probe_bytes(bytes(head), path.name, size=version[2])
            try:
                import pf_adapters
                probe = pf_formats.annotate_registry(probe, pf_adapters.default_registry())
            except Exception:
                pass
            check()
            return [dict(probe)]
        large = False
        start = args.get('start', 1)
        if reading and kind == 'lines':
            _directory(path.parent)
            size = _regular(path).st_size
            large = size > _MAX_BYTES
        if not large and start > _MAX_RECORDS + 1:
            raise _Rejected('无效参数 start')
        if large:
            entries, digest, version = self._sparse_index(path, mid, size)
        else:
            keep = reading or tool in ('misc_info', 'analyze')
            data, digest, version = _read(path, _MAX_BYTES if keep else None, check, keep)
        receipt.update(source_sha256=digest, source_stat=version)
        if tool == 'analyze':
            items, stats = _analysis.analyze(data, kind, args['plan'], check)
            receipt['analysis'] = dict(stats, format=kind)
        elif reading:
            if large:
                records = self._large_lines(path, version, entries, start, args.get('query'))
                try:
                    items, location = self._collect(records, 'line', start, args.get('limit', 20))
                finally:
                    records.close()
            else:
                items, location = self._records(mid, digest, data, kind, args)
            receipt['locator'] += '#' + location
        elif tool == 'misc_info':
            from pf_misc import inspect_bytes
            details = inspect_bytes(bytes(data))
            items = [details] if details else []
        elif tool == 'file_stat':
            items = [{'path': rel, 'size': version[2], 'mtime_ns': version[3]}]
        else:
            items = [{'sha256': digest}]
        check()
        _directory(path.parent)
        if _version(_regular(path)) != version:
            raise _Rejected('检材已变更')
        return items

    def call(self, tool: str, args: dict) -> dict:
        tool = tool if type(tool) is str and len(tool) <= 64 else ''
        call_id = uuid.uuid4().hex
        receipt = {'call_id': call_id, 'tool': tool, 'args': {}, 'locator': '',
                   'media_id': '', 'source_sha256': ''}
        try:
            # Only persist a bounded, validated snapshot, never rejected input.
            args = _arguments(tool, args)
            receipt.update(args=args, media_id=args['media_id'])
            items = self._run(tool, args, receipt)
            status = 'ok' if items else 'empty'
            summary = f'{len(items)} 条：' + _encode(items).decode()[:1200] if items else '没有匹配记录'
        except _Cancelled:
            status, summary = 'cancelled', '已取消'
        except (_Rejected, _analysis.AnalysisError) as exc:
            status, summary = 'error', str(exc)
        except (OSError, ValueError, OverflowError, RecursionError, csv.Error):
            status, summary = 'error', '文件不可用、路径不安全或记录格式无效'
        if status in ('ok', 'empty'):
            raw = _encode({'items': items})
        else:
            raw = _encode({'status': status, 'message': summary})
        folder = self._output('calls') / call_id
        folder.mkdir(mode=0o700)
        path = folder / 'raw.json'
        receipt.update(status=status, summary=summary, raw_ref=str(path),
                       sha256=hashlib.sha256(raw).hexdigest())
        if tool == 'analyze' and receipt['args']:
            # The canonical plan is the DSL source. Replay using call('analyze', args).
            code = _encode(receipt['args']['plan'])
            code_path = folder / 'plan.json'
            receipt.update(dsl_version=_analysis.VERSION, code_ref=str(code_path),
                           code_sha256=hashlib.sha256(code).hexdigest())
            _write_new(code_path, code)
        _write_new(path, raw)
        _write_new(folder / 'receipt.json', _encode(receipt))
        return receipt

    def validate(self, receipt: dict, verified_sources=None) -> bool:
        """Never open a caller's raw_ref. Pass a fresh, private dict only for
        one verification batch on a stable snapshot; by default always rehash.
        """
        try:
            if type(receipt) is not dict or receipt.get('status') not in ('ok', 'empty'):
                return False
            cid = receipt['call_id']
            if not re.fullmatch('[0-9a-f]{32}', cid):
                return False
            folder = self._base / 'calls' / cid
            if receipt['raw_ref'] != str(folder / 'raw.json'):
                return False
            if not os.path.samestat(self._work_info, _directory(self.work)):
                return False
            saved, _, _ = _read(folder / 'receipt.json', _MAX_RAW)
            if saved != _encode(receipt):
                return False
            if receipt['tool'] == 'analyze':
                validate_args('analyze', receipt['args'])
                code_path = folder / 'plan.json'
                if (receipt['dsl_version'] != _analysis.VERSION or receipt['code_ref'] != str(code_path)
                        or receipt['args']['media_id'] != receipt['media_id']):
                    return False
                code, code_sha, _ = _read(code_path, _MAX_RAW, self._check)
                if code_sha != receipt['code_sha256'] or code != _encode(receipt['args']['plan']):
                    return False
            _, raw_sha, _ = _read(folder / 'raw.json', _MAX_RAW, keep=False)
            if raw_sha != receipt['sha256']:
                return False
            source = self._source(receipt['media_id'])
            self._check()
            _directory(source.parent)
            version = _version(_regular(source))
            if version != receipt['source_stat']:
                return False
            key = (source, tuple(version))
            if verified_sources is not None:
                if type(verified_sources) is not dict:
                    return False
                if key in verified_sources:
                    return verified_sources[key] == receipt['source_sha256']
            _, digest, actual = _read(source, check=self._check, keep=False)
            if digest != receipt['source_sha256'] or actual != version:
                return False
            if verified_sources is not None:
                verified_sources[key] = digest
            return True
        except (KeyError, TypeError, ValueError, OSError, OverflowError, RecursionError,
                _Rejected, _Cancelled):
            return False

"""Offline L1 interpreter. Its entire source language is a versioned JSON plan.

Only the caller resolves a catalog ID and reads/hashes a bounded snapshot. No
paths, expressions, user SQL or callbacks from the plan reach a data reader.
"""

from contextlib import closing
import csv
from decimal import Context, Decimal, Inexact, localcontext
import io
import json
import re
import time


VERSION = 'pf-analysis-v1'
MAX_BYTES = 8 * 1024 * 1024
MAX_ROWS = 100_000
MAX_SECONDS = 5
_MAX_RECORD = 65536
_MAX_COLUMNS = 256
_MAX_VALUE = 4096
SQLITE_SUFFIXES = ('.db', '.sqlite', '.sqlite3')
_TABLE_NAME = r'^[A-Za-z_\u4e00-\u9fff][A-Za-z_0-9\u4e00-\u9fff]{0,127}$'
DESCRIPTION = ('只读分析 UTF-8 CSV（首行表头）、JSON 对象或对象数组、JSONL、普通 SQLite（必填 plan.table）。'
               '上限 8 MiB、10 万行、5 秒。where 为各列同时等值；CSV 列是文本。'
               'sum/min/max 仅数值，count 计行或指定列非 null 数，project 只返回唯一标量。')


class AnalysisError(ValueError):
    """Short, data-independent feedback suitable for the caller."""


def plan_schema():
    name = {'type': 'string', 'minLength': 1, 'maxLength': 128,
            'pattern': r'^(?!\s*$)[^\x00-\x1f]+(?![\s\S])'}
    scalar = {'type': ['string', 'number', 'boolean', 'null'], 'maxLength': 512,
              'minimum': -10**38, 'maximum': 10**38}
    operations = ['sum', 'min', 'max', 'project']
    return {
        'type': 'object', 'required': ['op'], 'additionalProperties': False,
        'properties': {
            'op': {'type': 'string', 'enum': [*operations, 'count'], 'maxLength': 16},
            'field': name,
            'where': {'type': 'object', 'maxProperties': 8, 'propertyNames': name,
                      'additionalProperties': scalar},
            'table': {'type': 'string', 'maxLength': 128,
                      'pattern': _TABLE_NAME,
                      'description': '仅 SQLite，显式指定普通表名'},
        },
        'if': {'properties': {'op': {'enum': operations}}},
        'then': {'required': ['field']},
    }


def budget(cancel_check):
    deadline = time.monotonic() + MAX_SECONDS

    def check():
        cancel_check()
        if time.monotonic() >= deadline:
            raise AnalysisError('分析超时')
    return check


def _number(value):
    text = str(value).strip()
    if len(text) > 64 or not re.fullmatch(r'[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,3})?', text):
        raise AnalysisError('需要有限十进制数')
    number = Decimal(text)
    if number.as_tuple().exponent < -38 or abs(number) > 10**38:
        raise AnalysisError('数值超出范围')
    return number


def _scalar(value):
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        result = float(value)
        if Decimal(str(result)) != value:
            raise AnalysisError('结果不能无损表示为 JSON 数值')
        return result
    if type(value) is str:
        if len(value) > _MAX_VALUE:
            raise AnalysisError('投影值过长')
        value.encode('utf-8')
    elif type(value) not in (int, bool, float, type(None)):
        raise AnalysisError('需要标量字段')
    return value


def _object(pairs):
    row = dict(pairs)
    if len(row) > _MAX_COLUMNS or len(row) != len(pairs):
        raise AnalysisError('列数过多或 JSON 键重复')
    return row


_JSON = json.JSONDecoder(object_pairs_hook=_object, parse_int=_number,
                         parse_float=_number, parse_constant=_number)
_WS = re.compile(r'[ \t\r\n]*')


def _json_rows(text):
    # Bound the decoder's input even for a single deeply nested/oversize row.
    # Reuse a sliding window instead of copying 64 KiB per small record.
    pos = _WS.match(text).end()
    if not text.startswith('[', pos):
        if len(text) > _MAX_RECORD:
            raise AnalysisError('单条记录过长')
        yield _JSON.decode(text)
        return
    pos = _WS.match(text, pos + 1).end()
    base, window = 0, ''
    if not text.startswith(']', pos):
        while True:
            if not text.startswith('{', pos):
                raise AnalysisError('JSON 记录必须是对象')
            if pos + _MAX_RECORD > base + len(window) and base + len(window) < len(text):
                base, window = pos, text[pos:pos + 2 * _MAX_RECORD]
            row, end = _JSON.raw_decode(window, pos - base)
            if base + end - pos > _MAX_RECORD:
                raise AnalysisError('单条记录过长')
            yield row
            pos = _WS.match(text, base + end).end()
            if not text.startswith(',', pos):
                break
            pos = _WS.match(text, pos + 1).end()
    if not text.startswith(']', pos) or _WS.match(text, pos + 1).end() != len(text):
        raise AnalysisError('无效 JSON 数组')


def _text_rows(data, kind, keys, check):
    text = data.decode('utf-8-sig')
    if '\x00' in text:
        raise AnalysisError('不支持二进制记录')
    if kind == 'json':
        yield from _json_rows(text)
        return
    stream = io.StringIO(text, newline='')
    start = 0

    def lines():
        while line := stream.readline(_MAX_RECORD + 1):
            check()
            if stream.tell() - start > _MAX_RECORD:
                raise AnalysisError('单条记录过长')
            yield line

    if kind == 'jsonl':
        for line in lines():
            start = stream.tell()
            if line.strip():
                yield _JSON.decode(line)
        return
    rows = csv.reader(lines(), strict=True)
    names = next(rows, [])
    if (not names or len(names) > _MAX_COLUMNS or len(set(names)) != len(names)
            or not all(n.strip() for n in names) or not keys.issubset(names)):
        raise AnalysisError('CSV 表头无效或缺少指定列')
    start = stream.tell()
    for values in rows:
        start = stream.tell()
        if not values:
            continue
        if len(values) != len(names):
            raise AnalysisError('CSV 列数不一致')
        yield dict(zip(names, values))


def _sqlite_rows(data, table, keys, check):
    # Never open the originating DB or sidecars. Only accept a standalone,
    # rollback-format snapshot; deny views, virtual and generated tables.
    import sqlite3
    if (not hasattr(sqlite3.Connection, 'deserialize') or sqlite3.sqlite_version_info < (3, 37)
            or data[:16] != b'SQLite format 3\x00' or data[18:20] != b'\x01\x01'
            or not re.fullmatch(_TABLE_NAME, table) or table.lower().startswith('sqlite_')):
        raise AnalysisError('需要独立普通 SQLite 快照及业务表')
    interrupted = None

    def progress():
        nonlocal interrupted
        try:
            check()
        except Exception as exc:  # SQLite otherwise converts cancellation to OperationalError.
            interrupted = exc
            return 1
        return 0

    try:
        with closing(sqlite3.connect(':memory:')) as db:
            db.deserialize(data)
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA query_only=ON')
            db.execute('PRAGMA temp_store=MEMORY')
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, _MAX_RECORD)
            db.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, _MAX_COLUMNS)
            db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            db.set_progress_handler(progress, 1000)
            if db.execute("SELECT 1 FROM main.sqlite_schema WHERE type='table' AND rootpage=0 LIMIT 1").fetchone():
                raise AnalysisError('不支持含虚拟表的数据库')
            if not any(row[1:3] == (table, 'table') for row in db.execute('PRAGMA main.table_list')):
                raise AnalysisError('须指定已有普通表')
            # table is a schema-checked identifier; no user expression or SQL.
            columns = list(db.execute(f'PRAGMA main.table_xinfo("{table}")'))
            if any(c[6] for c in columns) or not keys.issubset(c[1] for c in columns):
                raise AnalysisError('不支持生成列或缺少指定列')
            names = [c[1] for c in columns]
            for values in db.execute(f'SELECT * FROM main."{table}" NOT INDEXED'):
                yield dict(zip(names, values))
    except sqlite3.Error as exc:
        if interrupted is not None:
            raise interrupted from exc
        raise AnalysisError('SQLite 快照不可用或超过限制') from exc


def _equal(actual, target):
    if type(actual) is bool or type(target) is bool:
        return actual is target
    if isinstance(actual, (Decimal, int, float)) and type(target) in (int, float):
        return Decimal(str(actual)) == Decimal(str(target))
    return actual == target


def analyze(data, kind, plan, check):
    """Execute a validated plan. Never return partial or ambiguous results."""
    if len(data) > MAX_BYTES or kind not in ('csv', 'json', 'jsonl', 'sqlite'):
        raise AnalysisError('不支持的分析格式或大小')
    op, field = plan['op'], plan.get('field')
    where = plan.get('where', {})
    keys = set(where)
    if field is not None:
        keys.add(field)
    if kind == 'sqlite':
        rows = _sqlite_rows(data, plan['table'], keys, check)
    else:
        rows = _text_rows(data, kind, keys, check)
    scanned = matched = count = 0
    result = None
    # 38 integral + 38 fractional places + 5 digits of row-count headroom.
    with closing(rows), localcontext(Context(prec=82)) as context:
        context.traps[Inexact] = True
        for row in rows:
            check()
            scanned += 1
            if scanned > MAX_ROWS:
                raise AnalysisError('分析记录数超过上限')
            if not isinstance(row, dict) or not keys.issubset(row):
                raise AnalysisError('需要对象记录且包含指定字段')
            if not all(_equal(row[k], v) for k, v in where.items()):
                continue
            matched += 1
            value = row.get(field)
            if op == 'count':
                count += field is None or value is not None
                continue
            if value is None:
                raise AnalysisError('分析字段不能为 null')
            if op == 'project':
                if type(value) is float:
                    value = _number(value)
                value = _scalar(value)
                if result is not None and not _equal(result, value):
                    raise AnalysisError('project 需要唯一值，请收紧 where')
                result = value
            else:
                number = value if isinstance(value, Decimal) else _number(value)
                if result is None:
                    result = number
                elif op == 'sum':
                    result += number
                elif op == 'min':
                    result = min(result, number)
                elif op == 'max':
                    result = max(result, number)
    check()
    if op == 'count':
        result = count
    items = [] if result is None else [{'value': _scalar(result)}]
    return items, {'scanned': scanned, 'matched': matched}

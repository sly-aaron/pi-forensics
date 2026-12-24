"""L1 analysis workspace over caller-supplied, in-memory business records.

The trusted caller passes ``inputs``: a mapping of media id -> list of record
dicts (already parsed, non-sensitive business records -- not paths). The Agent
only ever supplies a versioned structured plan; there is no expression, SQL,
callback or path evaluation. Every tool call is an isolated run with its own
version, input/output digests and receipt/artifact directory, and is fully
replayable through ``replay`` as long as the caller can supply the same
snapshot bytes (``load_snapshot`` or construction-time ``inputs``).

Receipts are shaped like ``pf_media.MediaService.call`` results:
``call_id, status, tool, args, media_id, source_sha256, locator, raw_ref
(absolute), sha256, summary`` plus input/output digests and run identity.
"""

import functools
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import time
import uuid


# Loaded by absolute location: no ctl on sys.path is needed under python -I.
def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_media = _load('pf_media')

VERSION = 'pf-workbench-v1'
PLAN_VERSION = 'workbench-plan-v1'
MAX_RECORDS = 100_000
MAX_COLUMNS = 128
MAX_STRING = 4096
MAX_OUTPUT_ITEMS = 10_000
MAX_RAW = 4 * 1024 * 1024

DEFAULT_LIMITS = {
    'max_records': MAX_RECORDS,
    'max_steps': 32,
    'max_ops': 2_000_000,
    'max_output_items': MAX_OUTPUT_ITEMS,
    'timeout_seconds': 10.0,
}


class WorkbenchError(ValueError):
    """Short, data-independent feedback for the caller."""


class _Cancelled(Exception):
    pass


def _encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(',', ':')).encode('utf-8', 'backslashreplace')


def _sha(data):
    return hashlib.sha256(data).hexdigest()


_CTRL = re.compile('[' + chr(92) + 'x00-' + chr(92) + 'x1f]')


# --------------------------------------------------------------------------
# Plan schema (finite, closed; validated by the same routine every time)
# --------------------------------------------------------------------------

def _name(description=None):
    rule = {'type': 'string', 'minLength': 1, 'maxLength': 128,
            'pattern': r'^(?!\s*$)[^\x00-\x1f]+(?![\s\S])'}
    if description:
        rule['description'] = description
    return rule


_FLOAT = {'type': 'number', 'minimum': -1e300, 'maximum': 1e300}
_INT = {'type': 'integer', 'minimum': -(10**15), 'maximum': 10**15}
_SCALAR = {'type': ['string', 'number', 'boolean', 'null'], 'maxLength': 512,
           'minimum': -(10**38), 'maximum': 10**38}
_STR_OP = {'type': 'string', 'enum': ['contains', 'prefix', 'suffix', 'eq', 'ne', 'in', 'regex', 'gt', 'ge', 'lt', 'le']}
_NUM_OP = {'type': 'string', 'enum': ['eq', 'ne', 'gt', 'ge', 'lt', 'le']}
_EXPR_OPS = ['upper', 'lower', 'trim', 'length', 'concat', 'coalesce', 'hash']
_DATE_OPS = ['unix_s', 'unix_ms', 'unix_us', 'iso', 'sqlite_us', 'sqlite_s', 'sqlite_ms']


def _schema():
    ops = {}
    _COND = {'type': 'object', 'additionalProperties': False, 'required': ['op'], 'properties': {
        'op': _STR_OP,
        'value': {'type': ['string', 'number', 'boolean', 'null', 'array'], 'maxLength': 512,
                  'minimum': -(10**38), 'maximum': 10**38},
        'ci': {'type': 'boolean'}}}
    _GROUP = {'type': 'object', 'minProperties': 1, 'maxProperties': 16,
              'propertyNames': _name(), 'additionalProperties': _COND}
    ops['filter'] = {
        'description': ('定向筛选。where: 列 -> {op, value[, ci]} 全部成立（AND）；'
                        'any: 若干此类条件组之一成立（OR）；两者同时给出需都成立。'
                        '字符串列: contains/prefix/suffix/eq/ne/gt/ge/lt/le/in/regex；'
                        '数值列(先 cast): eq/ne/gt/ge/lt/le；布尔列: eq/ne。'
                        'ci=true 作用于字符串相等/包含类与 regex；in 的 value 是 1..64 个值数组。'),
        'props': {'where': _GROUP,
                  'any': {'type': 'array', 'minItems': 1, 'maxItems': 8, 'items': _GROUP}},
        'required': []}
    ops['select'] = {
        'description': '选择/重命名/新增可用列。columns: 输出列名 -> 源列名字符串（拷贝），或 {"op":...} 表达式；最多 64 列。',
        'props': {'columns': {'type': 'object', 'minProperties': 1, 'maxProperties': 64,
                              'propertyNames': _name(), 'additionalProperties': {
                                  'type': ['string', 'object'], 'minLength': 1, 'maxLength': 128,
                                  'properties': {
                                      'op': {'type': 'string', 'enum': _EXPR_OPS},
                                      'column': _name(),
                                      'columns': {'type': 'array', 'minItems': 1, 'maxItems': 8, 'items': _name()},
                                      'sep': {'type': 'string', 'maxLength': 4},
                                      'algorithm': {'type': 'string', 'enum': ['sha256', 'sha1']},
                                  }}}},
        'required': ['columns']}
    ops['sort'] = {
        'description': '单列排序，稳定排序。column 为列名，order=asc|desc，nulls=last|first（默认 last）。',
        'props': {'column': _name(), 'order': {'type': 'string', 'enum': ['asc', 'desc']},
                  'nulls': {'type': 'string', 'enum': ['last', 'first']}},
        'required': ['column']}
    ops['normalize'] = {
        'description': ('规范化字符串列并写回该列。trim 去首尾空白；collapse 把连续空白折叠为单空格；'
                        'delimiters 指定统一分隔符（如 "-"）并把分隔符两侧及重复分隔符规整，同时去首尾该分隔符；'
                        'upper/lower 大小写转换；ucase_ascii 仅大写 ASCII 字母。空串/空白串结果视为 null。'),
        'props': {'column': _name(), 'trim': {'type': 'boolean'}, 'collapse': {'type': 'boolean'},
                  'delimiters': {'type': 'string', 'minLength': 1, 'maxLength': 4},
                  'upper': {'type': 'boolean'}, 'lower': {'type': 'boolean'}},
        'required': ['column']}
    ops['rename'] = {
        'description': '列重命名/删除。rename: 旧列 -> 新列；drop: 要删除的列名列表。',
        'props': {'rename': {'type': 'object', 'maxProperties': 64, 'propertyNames': _name(),
                             'additionalProperties': _name()},
                  'drop': {'type': 'array', 'maxItems': 64, 'items': _name()}},
        'required': []}
    ops['cast'] = {
        'description': '把列转为 decimal 数值或 string 文本；to=decimal 时无法解析的值为 null（strict=false）或报错（strict=true）；to=str 时 null 保留。',
        'props': {'column': _name(), 'to': {'type': 'string', 'enum': ['decimal', 'str']},
                  'strict': {'type': 'boolean'}},
        'required': ['column', 'to']}
    ops['group'] = {
        'description': ('按列分组聚合（等价 group-by）。by: 分组列；metrics: 指标列表 {name, op(count|count_nonnull|sum|min|max|'
                        'median|distinct|list|min_date|max_date), column?, limit?}。'
                        '输出每个分组一行：by 列 + 指标列，按分组键排序，最多 max_output_items 行。'),
        'props': {'by': {'type': 'array', 'minItems': 1, 'maxItems': 4, 'items': _name()},
                  'metrics': {'type': 'array', 'minItems': 1, 'maxItems': 16, 'items': {
                      'type': 'object', 'additionalProperties': False, 'required': ['name', 'op'],
                      'properties': {
                          'name': _name(),
                          'op': {'type': 'string', 'enum': ['count', 'count_nonnull', 'sum', 'min', 'max',
                                                            'median', 'distinct', 'list', 'min_date', 'max_date']},
                          'column': _name(),
                          'limit': {'type': 'integer', 'minimum': 1, 'maximum': 1000},
                      }}}},
        'required': ['by', 'metrics']}
    ops['date'] = {
        'description': ('日期归一为 UTC ISO-8601 文本 YYYY-MM-DDTHH:MM:SSZ（毫秒为 .mmm）。'
                        'format: unix_s/unix_ms/unix_us/iso/sqlite_us/sqlite_s/sqlite_ms（默认 iso）。'
                        'offset_minutes 为输入时间相对 UTC 的偏移（默认 0）；integer=true 输出秒整数。'
                        '无法解析值为 null（strict=true 则报错）。'),
        'props': {'column': _name(), 'format': {'type': 'string', 'enum': _DATE_OPS},
                  'offset_minutes': {'type': 'integer', 'minimum': -1440, 'maximum': 1440},
                  'integer': {'type': 'boolean'}, 'strict': {'type': 'boolean'}},
        'required': ['column']}
    ops['datediff'] = {
        'description': ('两列日期差（右列 - 左列），输出到 out（默认 <right>_minus_<left>）。'
                        'unit: seconds|minutes|hours|days|days_float；可给 left/right 各自的 format 与 offset_minutes。'),
        'props': {'left': _name(), 'right': _name(), 'out': _name(),
                  'unit': {'type': 'string', 'enum': ['seconds', 'minutes', 'hours', 'days', 'days_float']},
                  'left_format': {'type': 'string', 'enum': _DATE_OPS},
                  'right_format': {'type': 'string', 'enum': _DATE_OPS},
                  'left_offset_minutes': {'type': 'integer', 'minimum': -1440, 'maximum': 1440},
                  'right_offset_minutes': {'type': 'integer', 'minimum': -1440, 'maximum': 1440}},
        'required': ['left', 'right']}
    ops['hash'] = {
        'description': ('对一列（或几个列按顺序拼接，分隔符 sep）的值计算 sha256/sha1，输出到 out。'
                        'mode=value（默认，列值按 JSON 数组编码后求摘要）或 mode=digest_field（列为 64 位 sha256，'
                        '须在调用方 source_hash 原件映射中命中，按 record_index 取该行路径，输出规范化路径的截断 sha256[0:32]）。'),
        'props': {'column': _name(), 'columns': {'type': 'array', 'maxItems': 8, 'items': _name()},
                  'out': _name(), 'algorithm': {'type': 'string', 'enum': ['sha256', 'sha1']},
                  'sep': {'type': 'string', 'maxLength': 4},
                  'mode': {'type': 'string', 'enum': ['value', 'digest_field']},
                  'record_index': {'type': 'integer', 'minimum': 0, 'maximum': MAX_RECORDS}},
        'required': []}
    ops['extract'] = {
        'description': ('正则提取：column 为源列，pattern（≤200 字符，禁止反向引用）在文本中 re.finditer 匹配，'
                        '取组 group（默认 0）；每个非 null 提取值写入 out 列（列表）。'
                        'all=true（默认）取全部匹配，否则取第一个；max_matches ≤ 100；trim/collapse/upper 可选作用于提取值。'),
        'props': {'column': _name(), 'pattern': {'type': 'string', 'minLength': 1, 'maxLength': 200},
                  'group': {'type': 'integer', 'minimum': 0, 'maximum': 32},
                  'out': {'type': 'string', 'minLength': 1, 'maxLength': 128, 'pattern': r'^(?!\s*$)[^\x00-\x1f]+$'},
                  'all': {'type': 'boolean'}, 'max_matches': {'type': 'integer', 'minimum': 1, 'maximum': 100},
                  'trim': {'type': 'boolean'}, 'collapse': {'type': 'boolean'}, 'upper': {'type': 'boolean'},
                  'as_date': {'type': 'object', 'additionalProperties': False,
                              'properties': {'format': {'type': 'string', 'enum': _DATE_OPS},
                                             'offset_minutes': {'type': 'integer', 'minimum': -1440, 'maximum': 1440},
                                             'integer': {'type': 'boolean'}},
                              'required': ['format']}},
        'required': ['column', 'pattern']}
    ops['top'] = {'description': '保留前 n 行（≤ max_output_items）。',
                  'props': {'n': {'type': 'integer', 'minimum': 1, 'maximum': MAX_OUTPUT_ITEMS}}, 'required': ['n']}

    props = {'op': {'type': 'string', 'enum': list(ops) + ['limit']},
             'label': {'type': 'string', 'maxLength': 64}}
    for spec in ops.values():
        props.update(spec['props'])
    step = {'type': 'object', 'additionalProperties': False, 'required': ['op'], 'properties': props}
    plan = {
        'type': 'object', 'additionalProperties': False, 'required': ['source', 'steps'],
        'properties': {
            'plan_version': {'type': 'string', 'enum': [PLAN_VERSION]},
            'source': _name('inputs 中的 media_id'),
            'steps': {'type': 'array', 'minItems': 1, 'maxItems': 64, 'items': step},
        }}
    return {'plan': plan, 'ops': ops}


_SCHEMA = _schema()


def plan_schema():
    """JSON Schema for the structured plan (dict). Safe to mutate by callers; copy returned."""
    return json.loads(json.dumps(_SCHEMA['plan']))


def _validate_plan(plan):
    """Strict finite validation. Raises WorkbenchError with a short message."""
    if type(plan) is not dict:
        raise WorkbenchError('plan 必须是对象')
    allowed_plan = {'source', 'steps', 'plan_version'}
    if set(plan) - allowed_plan or 'source' not in plan or 'steps' not in plan:
        raise WorkbenchError('plan 仅允许 source、steps、plan_version')
    source = plan['source']
    if type(source) is not str or not re.fullmatch(_SCHEMA['plan']['properties']['source']['pattern'], source):
        raise WorkbenchError('source 无效')
    if plan.get('plan_version', PLAN_VERSION) != PLAN_VERSION:
        raise WorkbenchError('不支持的 plan_version')
    steps = plan['steps']
    if type(steps) is not list or not 1 <= len(steps) <= 64:
        raise WorkbenchError('steps 需要 1..64 步')
    for i, step in enumerate(steps):
        _validate_step(step, i)
    return {'plan_version': PLAN_VERSION, 'source': source,
            'steps': [dict({'op': s['op']}, **s) for s in steps]}


def _validate_step(step, i):
    label = f'步骤 {i + 1}'
    if type(step) is not dict or type(step.get('op')) is not str or (step['op'] not in _SCHEMA['ops'] and step['op'] != 'limit'):
        raise WorkbenchError(f'{label}: 未知或缺失的 op')
    op = step['op']
    spec = _SCHEMA['ops']['top' if op == 'limit' else op]
    # limit is an alias of top with n
    allowed = set(spec['props']) | {'op', 'label'}
    if op == 'limit':
        allowed = {'op', 'label', 'n'}
    extra = set(step) - allowed
    if extra:
        raise WorkbenchError(f'{label}: {op} 不允许参数 {sorted(extra)[0]}')
    for key in spec['required']:
        if key not in step:
            raise WorkbenchError(f'{label}: {op} 需要 {key}')
    for key, value in step.items():
        if key == 'label':
            if type(value) is not str or len(value) > 64:
                raise WorkbenchError(f'{label}: label 无效')
            continue
        if key in ('op',):
            continue
        if op == 'limit' and key == 'n':
            if type(value) is not int or not 1 <= value <= MAX_OUTPUT_ITEMS:
                raise WorkbenchError(f'{label}: n 范围 1..{MAX_OUTPUT_ITEMS}')
            continue
        tpl = spec['props'].get(key)
        if tpl is None:
            continue
        _check_value(tpl, value, f'{label}.{key}')
    _semantic(step, label)


def _check_value(schema, value, where):
    kind = schema['type']
    allowed = kind if isinstance(kind, list) else [kind]
    actual = {dict: 'object', list: 'array', str: 'string', int: 'integer', float: 'number',
              bool: 'boolean', type(None): 'null'}.get(type(value))
    if actual not in allowed and not (actual == 'integer' and 'number' in allowed):
        raise WorkbenchError(f'{where} 类型无效')
    if actual == 'object':
        props = schema.get('properties', {})
        extra = schema.get('additionalProperties', False)
        if not isinstance(extra, dict) and (set(value) - set(props)):
            raise WorkbenchError(f'{where} 不允许额外参数')
        if 'minProperties' in schema and len(value) < schema['minProperties']:
            raise WorkbenchError(f'{where} 项数过少')
        if len(value) > schema.get('maxProperties', len(props) or 0) and isinstance(extra, dict):
            raise WorkbenchError(f'{where} 项数过多')
        for key, item in value.items():
            if type(key) is not str or len(key) > 128:
                raise WorkbenchError(f'{where} 参数名无效')
            if 'propertyNames' in schema:
                _check_value(schema['propertyNames'], key, f'{where} 列名')
            _check_value(props.get(key, extra), item, f'{where}.{key}' if key in props else f'{where} 值')
        for key in schema.get('required', ()):
            if key not in value:
                raise WorkbenchError(f'{where} 缺少 {key}')
        return
    if actual == 'array':
        if 'minItems' in schema and len(value) < schema['minItems']:
            raise WorkbenchError(f'{where} 项数过少')
        if 'maxItems' in schema and len(value) > schema['maxItems']:
            raise WorkbenchError(f'{where} 项数过多')
        rule = schema.get('items')
        if rule is None:
            for item in value:
                if type(item) not in (str, int, float, bool, type(None)):
                    raise WorkbenchError(f'{where} 数组项需要标量')
                if type(item) is str and len(item) > 512:
                    raise WorkbenchError(f'{where} 数组项过长')
            return
        for item in value:
            _check_value(rule, item, where)
        return
    if actual == 'string':
        if not schema.get('minLength', 0) <= len(value) <= schema.get('maxLength', 10**9):
            raise WorkbenchError(f'{where} 长度无效')
        if 'pattern' in schema and not re.fullmatch(schema['pattern'], value):
            raise WorkbenchError(f'{where} 名称无效')
        if 'enum' in schema and value not in schema['enum']:
            raise WorkbenchError(f'{where} 仅允许 {"/".join(schema["enum"])}')
        if re.search(r'[\ud800-\udfff]', value):
            raise WorkbenchError(f'{where} 编码无效')
        return
    if actual in ('integer', 'number'):
        if not schema['minimum'] <= value <= schema['maximum']:
            raise WorkbenchError(f'{where} 超出范围')
        if actual == 'number' and (value != value or value in (float('inf'), float('-inf'))):
            raise WorkbenchError(f'{where} 需要有限数值')


def _compile_pattern(pattern, where, ignorecase=False):
    """Compile a bounded regex; reject extensions that enable backtracking blowups.

    Normal regexes (character classes, ranges, groups, alternation, plain
    repetitions) are allowed; backreferences, lookarounds, inline flags and
    quantified groups are refused.
    """
    if type(pattern) is not str or not 1 <= len(pattern) <= 200:
        raise WorkbenchError(f'{where}: pattern 长度 1..200')
    if re.search(r'\\[1-9]|\(\?P[=<]', pattern):
        raise WorkbenchError(f'{where}: pattern 不允许反向引用或命名组')
    masked = re.sub(r'\(\?:', '', pattern)
    if re.search(r'\(\?|\)[+*]{1,2}|\)\{[0-9]', masked):
        raise WorkbenchError(f'{where}: 不允许内联旗标、分组重复或嵌套重复')
    if any(x in pattern for x in ('**', '++', '}{', '}*', '}+', '}?')):
        raise WorkbenchError(f'{where}: 不允许叠加重复')
    if re.search(r'[{]\d+,\d+[}]', pattern):
        m = re.search(r'[{](\d+),(\d+)[}]', pattern)
        if int(m.group(2)) > 64:
            raise WorkbenchError(f'{where}: 重复范围过大')
    try:
        return re.compile(pattern, re.IGNORECASE if ignorecase else 0)
    except (re.error, OverflowError) as exc:
        raise WorkbenchError(f'{where}: pattern 无效') from exc


def _semantic(step, label):
    op = step['op'] if step['op'] != 'limit' else 'top'
    for key, value in step.items():
        if key in ('pattern',):
            _compile_pattern(value, label)
        if key == 'where' or (key == 'any'):
            groups = [value] if key == 'where' else value
            for group in groups:
                for col, rule in group.items():
                    v = rule.get('value')
                    if rule['op'] in ('in',):
                        if type(v) is not list or not 1 <= len(v) <= 64 or not all(type(x) in (str, int, float, bool) for x in v):
                            raise WorkbenchError(f'{label}: in 需要 1..64 个标量数组')
                    elif rule['op'] == 'regex':
                        if type(v) is not str:
                            raise WorkbenchError(f'{label}: regex 需要字符串')
                        _compile_pattern(v, label)
                    elif type(v) is list:
                        raise WorkbenchError(f'{label}: {rule["op"]} 需要标量值')
                    elif rule['op'] in ('gt', 'ge', 'lt', 'le') and (type(v) not in (int, float, str, type(None)) or type(v) is bool):
                        raise WorkbenchError(f'{label}: {rule["op"]} 值类型无效')
        if key == 'columns' and type(value) is dict:
            for out, expr in value.items():
                if type(expr) is dict:
                    if expr.get('op') not in _EXPR_OPS:
                        raise WorkbenchError(f'{label}: 不支持的列表达式')
                    if expr.get('op') in ('upper', 'lower', 'trim', 'length'):
                        if set(expr) != {'op', 'column'}:
                            raise WorkbenchError(f'{label}: {expr["op"]} 需要且仅需要 column')
                    elif expr.get('op') in ('concat', 'coalesce', 'hash'):
                        allowed = {'op', 'columns', 'sep', 'algorithm'} if expr['op'] != 'coalesce' else {'op', 'columns'}
                        if set(expr) - allowed or not expr.get('columns'):
                            raise WorkbenchError(f'{label}: {expr["op"]} 需要 columns')
                        if expr['op'] == 'hash' and 'sep' in expr:
                            raise WorkbenchError(f'{label}: hash 表达式不支持 sep')
                    if expr.get('op') in ('concat', 'coalesce') and 'sep' in expr and type(expr['sep']) is not str:
                        raise WorkbenchError(f'{label}: sep 需要字符串')
        if key == 'delimiters' and type(value) is not str:
            raise WorkbenchError(f'{label}: delimiters 无效')
    if op in ('cast',):
        pass
    if op == 'rename' and not step.get('rename') and not step.get('drop'):
        raise WorkbenchError(f'{label}: rename 需要 rename 或 drop')


# --------------------------------------------------------------------------
# Value helpers
# --------------------------------------------------------------------------

_NUM_RE = re.compile(r'[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,3})?')
_DATE_TEXT = re.compile(
    r'(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})'
    r'(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,6}))?)?'
    r'\s*(Z|z|[+-]\d{2}:?\d{2})?)?$')


def _exact_float(value):
    """Decimal for a float via its shortest decimal text (what the caller wrote)."""
    from decimal import Decimal
    return Decimal(repr(value))


def _number(value, where='数值', strict=True):
    from decimal import Decimal
    if type(value) is bool:
        raise WorkbenchError(f'{where} 需要数值')
    if type(value) is int:
        if abs(value) > 10**38:
            raise WorkbenchError(f'{where} 超出范围')
        return value
    if type(value) is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise WorkbenchError(f'{where} 需要有限数')
        if abs(value) > 10**38:
            raise WorkbenchError(f'{where} 超出范围')
        return _exact_float(value)
    if type(value) is str:
        text = value.strip()
        if len(text) > 64 or not _NUM_RE.fullmatch(text):
            if strict:
                raise WorkbenchError(f'{where} 需要有限十进制数')
            return None
        return _num_or_none(text)
    if value is None:
        return None
    raise WorkbenchError(f'{where} 需要数值')


def _num_or_none(text):
    try:
        return int(text) if re.fullmatch(r'[+-]?[0-9]+', text) else _dec_or_none(text)
    except ValueError:
        return None


def _dec_or_none(text):
    from decimal import Decimal, InvalidOperation
    try:
        number = Decimal(text)
    except InvalidOperation:
        return None
    if number.as_tuple().exponent < -38 or abs(number) > 10**38:
        return None
    return number


def _date_parts(value, fmt='iso', offset_minutes=0):
    """Return integer epoch seconds (float seconds for sub-second) or None."""
    if value is None:
        return None
    off = offset_minutes * 60
    if fmt == 'unix_s':
        n = _number(value, '日期', strict=False)
        return None if n is None else _dec_epoch(n)
    if fmt in ('unix_ms', 'unix_us'):
        n = _number(value, '日期', strict=False)
        if n is None:
            return None
        from decimal import Decimal
        scale = 1000 if fmt == 'unix_ms' else 10**6
        return _dec_epoch(Decimal(n) / scale)
    if fmt in ('sqlite_us', 'sqlite_s', 'sqlite_ms'):
        n = _number(value, '日期', strict=False)
        if n is None:
            return None
        from decimal import Decimal
        scale = {'sqlite_us': 10**6, 'sqlite_ms': 10**3, 'sqlite_s': 1}[fmt]
        return _dec_epoch(Decimal(n) / scale)
    if type(value) not in (str, int, float):
        return None
    if type(value) in (int, float):
        return None
    m = _DATE_TEXT.fullmatch(value.strip())
    if not m:
        return None
    from decimal import Decimal
    import calendar
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    hour = int(m.group(4) or 0)
    minute = int(m.group(5) or 0)
    second = int(m.group(6) or 0)
    frac = m.group(7) or ''
    if not (1 <= month <= 12 and 1 <= day <= 31 and 0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59):
        return None
    try:
        base = calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))
    except (OverflowError, ValueError):
        return None
    # verify calendar-valid date
    import datetime
    try:
        datetime.datetime(year, month, day)
    except ValueError:
        return None
    tz = m.group(8)
    tz_off = 0
    if tz and tz not in ('Z', 'z'):
        sign = 1 if tz[0] == '+' else -1
        tz = tz[1:].replace(':', '')
        hours, minutes = int(tz[:2]), int(tz[2:])
        if hours > 23 or minutes > 59:
            return None
        tz_off = sign * (hours * 60 + minutes)
    # value is expressed at the described local offset; convert to UTC.
    # An explicit zone in the text takes precedence over offset_minutes.
    epoch = base - (tz_off if tz else off)
    if frac:
        epoch_s = Decimal(epoch) + Decimal('0.' + frac)
        # check datetime range again
        return epoch_s
    return epoch


def _dec_epoch(n):
    from decimal import Decimal
    if isinstance(n, int):
        return n
    d = Decimal(n) if not isinstance(n, Decimal) else n
    if d == d.to_integral_value():
        return int(d)
    return float(d)


def _fmt_date(epoch, integer=False):
    if epoch is None:
        return None
    if integer:
        import math
        return int(math.floor(epoch))
    from decimal import Decimal
    import datetime
    d = Decimal(str(epoch))
    total_ms = int((d * 1000).to_integral_value())
    whole, ms = divmod(total_ms, 1000)
    try:
        dt = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=whole)
    except OverflowError:
        return None
    if ms == 0:
        return dt.strftime('%Y-%m-%dT%H:%M:%SZ')
    return dt.strftime('%Y-%m-%dT%H:%M:%S') + f'.{ms:03d}Z'


# --------------------------------------------------------------------------
# Table model
# --------------------------------------------------------------------------

class _Table:
    __slots__ = ('columns', 'rows')

    def __init__(self, columns, rows):
        self.columns = list(columns)
        self.rows = rows


def _scalar_out(value):
    from decimal import Decimal
    if isinstance(value, Decimal):
        if value == value.to_integral_value():
            return int(value)
        result = float(value)
        if Decimal(str(result)) != value:
            # keep shortest decimal that round-trips within the float's 15 significant digits
            q = value.quantize(Decimal(1).scaleb(value.adjusted() - 14))
            result = float(q)
            if Decimal(str(result)) != q:
                raise WorkbenchError('结果不能无损表示为 JSON 数值')
        return result
    if type(value) is str and len(value) > MAX_STRING:
        return value[:MAX_STRING]
    return value


def _row_output(row, columns):
    return [_scalar_out(row.get(c)) for c in columns]


def _match_number(value):
    from decimal import Decimal
    if type(value) is bool or value is None:
        return None
    if type(value) is Decimal:
        return value
    if type(value) is int:
        return Decimal(value)
    if type(value) is float:
        if value != value or value in (float('inf'), float('-inf')) or abs(value) > 1e300:
            return None
        return _exact_float(value)
    if type(value) is str:
        text = value.strip()
        if len(text) > 64 or not _NUM_RE.fullmatch(text):
            return None
        return _dec_or_none(text)
    return None


def _apply(kind, value, spec):
    (op, target), ci = spec
    if kind == 'num':
        if value is None:
            return False if op != 'ne' else True
        v = _match_number(value)
        if v is None:
            return op == 'ne'
        return {'eq': v == target, 'ne': v != target, 'gt': v > target,
                'ge': v >= target, 'lt': v < target, 'le': v <= target}[op]
    if kind == 'bool':
        if value is None:
            return op == 'ne'
        return (value is target) if op == 'eq' else (value is not target)
    # string column; handle None BEFORE coercing scalars to text
    if value is None:
        if op == 'in':
            return None in target
        if op == 'eq':
            return target is None
        if op == 'ne':
            return target is not None
        return False
    if type(value) is not str:
        value = _text(value)
    if ci and (type(target) is str or op == 'in'):
        value = value.lower()
    if op == 'regex':
        return target.search(value) is not None
    if op == 'in':
        return value in target
    if type(target) is not str:
        return op == 'ne'
    text = value.lower() if ci else value
    if op == 'contains':
        return target in text
    if op == 'prefix':
        return text.startswith(target)
    if op == 'suffix':
        return text.endswith(target)
    return {'eq': text == target, 'ne': text != target, 'gt': text > target,
            'ge': text >= target, 'lt': text < target, 'le': text <= target}[op]


def _text(value):
    from decimal import Decimal
    if type(value) is bool:
        return 'true' if value else 'false'
    if isinstance(value, Decimal):
        return format(value, 'f')
    return str(value)


# --------------------------------------------------------------------------
# Interpreter
# --------------------------------------------------------------------------

class _Run:
    def __init__(self, workbench, snapshot, check):
        self.wb = workbench
        self.snapshot = snapshot
        self.check = check
        self.ops = 0
        self.steps = []
        self.limits = workbench.limits
        self.output_truncated = False

    def bump(self, n=1):
        self.ops += n
        if self.ops > self.limits['max_ops']:
            raise WorkbenchError('计算量超过上限')
        self.check()

    def execute(self, plan):
        from decimal import Decimal
        columns = self.snapshot['columns']
        table = _Table(columns, [dict(r) for r in self.snapshot['rows']])
        results = []
        for i, step in enumerate(plan['steps']):
            if i >= self.limits['max_steps']:
                raise WorkbenchError('步骤数超过上限')
            self.check()
            before = len(table.rows)
            cols_before = list(table.columns)
            table, result = self._step(step, table)
            results.append({'index': i + 1, 'op': step['op'], 'label': step.get('label', ''),
                            'input_rows': before, 'output_rows': len(table.rows),
                            'columns': list(table.columns),
                            **({'result': result} if result is not None else {})})
        return table, results

    def _step(self, step, table):
        op = step['op'] if step['op'] != 'limit' else 'top'
        if op == 'top':
            n = step['n']
            return _Table(table.columns, table.rows[:n]), None
        handler = getattr(self, '_op_' + op)
        out = handler(step, table)
        return out

    # -- filter
    def _op_filter(self, step, table):
        where, any_groups = step.get('where'), step.get('any')
        for col in list(where or {}) + [c for g in (any_groups or []) for c in g]:
            if col not in table.columns:
                raise WorkbenchError(f'filter: 未知列 {col}')
        # source column types: the first non-null value fixes the filter typing
        types = {}
        for c in table.columns:
            for row in table.rows:
                v = row.get(c)
                if v is not None:
                    types[c] = 'bool' if type(v) is bool else ('num' if type(v) in (int, float) else 'str')
                    break
            types.setdefault(c, 'str')

        def prepare(group):
            out = {}
            for col, rule in group.items():
                op, target = rule['op'], rule.get('value')
                kind = types[col]
                if kind == 'num':
                    if op in ('contains', 'prefix', 'suffix', 'regex', 'in'):
                        raise WorkbenchError('filter: 字符串操作不能用于数值列')
                    tn = _match_number(target)
                    if tn is None:
                        raise WorkbenchError('filter: 数值比较需要数值 value')
                    out[col] = (op, tn)
                elif kind == 'bool':
                    if op not in ('eq', 'ne') or type(target) is not bool:
                        raise WorkbenchError('filter: 布尔列仅支持 eq/ne 与布尔 value')
                    out[col] = (op, target)
                else:
                    if op == 'in':
                        if not isinstance(target, list) or not all(
                                type(t) in (str, int, float, bool) or t is None for t in target):
                            raise WorkbenchError('filter: in 需要标量数组')
                        pool = [None if t is None else (t if type(t) is str else _text(t)) for t in target]
                        if rule.get('ci') is True:
                            pool = [t.lower() if type(t) is str else t for t in pool]
                        out[col] = (op, frozenset(pool))
                    elif op == 'regex':
                        if type(target) is not str:
                            raise WorkbenchError('filter: regex 需要字符串 value')
                        out[col] = (op, _compile_pattern(target, 'filter',
                                                         ignorecase=rule.get('ci') is True))
                    elif op in ('contains', 'prefix', 'suffix'):
                        if type(target) is not str:
                            raise WorkbenchError('filter: 字符串比较需要字符串 value')
                        out[col] = (op, target.lower() if rule.get('ci') is True else target)
                    else:
                        if type(target) not in (str, int, float, bool) and target is not None:
                            raise WorkbenchError('filter: value 需要标量')
                        if type(target) is str and rule.get('ci') is True:
                            target = target.lower()
                        out[col] = (op, target)
                out[col] = (out[col], rule.get('ci') is True)
            return out

        where, any_groups = prepare(where or {}), [prepare(g) for g in (any_groups or [])]
        rows = []
        for row in table.rows:
            self.bump(1 + len(where) + 2 * len(any_groups))
            if where and not all(_apply(types[c], row.get(c), spec) for c, spec in where.items()):
                continue
            if any_groups and not any(all(_apply(types[c], row.get(c), spec) for c, spec in g.items())
                                      for g in any_groups):
                continue
            rows.append(row)
        if len(rows) > self.limits['max_records']:
            raise WorkbenchError('记录数超过上限')
        return _Table(table.columns, rows), None

    def _as_text(self, value):
        if type(value) is bool:
            return 'true' if value else 'false'
        if type(value) is float:
            return repr(value)
        if type(value).__name__ == 'Decimal':
            return format(value, 'f')
        return str(value)

    # -- select
    def _op_select(self, step, table):
        specs = step['columns']
        if len(table.columns) > MAX_COLUMNS:
            raise WorkbenchError('列数超过上限')
        exprs = {}
        for out, expr in specs.items():
            if type(expr) is str:
                if expr not in table.columns:
                    raise WorkbenchError(f'select: 未知列 {expr}')
            else:
                exprs[out] = expr
        new_rows = []
        for row in table.rows:
            self.bump(max(1, len(specs)))
            nr = {}
            for out, expr in specs.items():
                if type(expr) is str:
                    nr[out] = row.get(expr)
                else:
                    nr[out] = self._expr(expr, row, table)
            new_rows.append(nr)
        return _Table(list(specs), new_rows), None

    def _expr(self, expr, row, table):
        from decimal import Decimal
        op = expr['op']
        vals = [row.get(c) for c in expr.get('columns', [])]
        if op in ('upper', 'lower', 'trim', 'length'):
            if expr['column'] not in table.columns:
                raise WorkbenchError('select: 未知列')
            v = row.get(expr['column'])
            if v is None:
                return None
            text = v if type(v) is str else self._as_text(v)
            if op == 'upper':
                return text.upper()
            if op == 'lower':
                return text.lower()
            if op == 'trim':
                return text.strip() or None
            return len(text)
        if op == 'concat':
            if not expr.get('columns'):
                raise WorkbenchError('concat 需要 columns')
            for c in expr['columns']:
                if c not in table.columns:
                    raise WorkbenchError('select: 未知列')
            sep = expr.get('sep', '')
            return sep.join('' if v is None else (v if type(v) is str else self._as_text(v)) for v in vals)
        if op == 'coalesce':
            if not expr.get('columns'):
                raise WorkbenchError('coalesce 需要 columns')
            for c in expr['columns']:
                if c not in table.columns:
                    raise WorkbenchError('select: 未知列')
            for v in vals:
                if v is not None:
                    return v
            return None
        if op == 'hash':
            if not expr.get('columns'):
                raise WorkbenchError('hash 需要 columns')
            for c in expr['columns']:
                if c not in table.columns:
                    raise WorkbenchError('select: 未知列')
            alg = expr.get('algorithm', 'sha256')
            text = _encode(vals)
            return getattr(hashlib, alg)(text).hexdigest()
        raise WorkbenchError('不支持的列表达式')

    # -- sort
    def _op_sort(self, step, table):
        col = step['column']
        if col not in table.columns:
            raise WorkbenchError(f'sort: 未知列 {col}')
        order = step.get('order', 'asc')
        nulls = step.get('nulls', 'last')
        rows = table.rows

        from decimal import Decimal

        def key(row):
            self.bump()
            v = row.get(col)
            if v is None:
                return (1 if nulls == 'last' else -1, 0, None)
            if type(v) is bool:
                return (0, 0, Decimal(int(v)))
            if type(v) is Decimal:
                return (0, 0, v)
            if type(v) in (int, float):
                return (0, 0, Decimal(v) if type(v) is int else _exact_float(v))
            return (0, 1, str(v))

        decorated = [(key(row), i, row) for i, row in enumerate(rows)]

        def full(a, b):
            (ka, _, _), (kb, _, _) = a, b
            if ka[0] != kb[0]:
                return -1 if ka[0] < kb[0] else 1
            if ka[0] != 0:
                return 0  # nulls keep original order, always at the requested end
            if ka[1] != kb[1]:
                return -1 if ka[1] < kb[1] else 1
            r = (ka[2] > kb[2]) - (ka[2] < kb[2])
            return -r if order == 'desc' else r

        decorated.sort(key=functools.cmp_to_key(full))
        return _Table(table.columns, [row for _, _, row in decorated]), None

    # -- normalize
    def _op_normalize(self, step, table):
        col = step['column']
        if col not in table.columns:
            raise WorkbenchError(f'normalize: 未知列 {col}')
        delims = step.get('delimiters')
        trim, collapse = step.get('trim', False) or bool(delims), step.get('collapse', False)
        upper, lower = step.get('upper', False), step.get('lower', False)
        if upper and lower:
            raise WorkbenchError('normalize: upper/lower 不能同时使用')
        delim = delims[0] if delims else None
        delim_chars = set(delims) if delims else set()
        if delim_chars & set('0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'):
            raise WorkbenchError('normalize: delimiters 不能含字母或数字')
        for row in table.rows:
            self.bump()
            v = row.get(col)
            if v is None:
                continue
            text = v if type(v) is str else (self._as_text(v) if type(v) is not bool else ('true' if v else 'false'))
            if delim_chars:
                out = []
                for ch in text:
                    if ch in delim_chars:
                        out.append(delim)
                    else:
                        out.append(ch)
                text = ''.join(out)
                parts = [p.strip() for p in text.split(delim)]
                parts = [p for p in parts if p]
                delim = delims[0]
                text = delim.join(parts)
            if collapse:
                text = ' '.join(text.split())
            elif trim:
                text = text.strip()
            if upper:
                text = text.upper()
            if lower:
                text = text.lower()
            row[col] = text if text != '' else None
        return _Table(table.columns, table.rows), None

    # -- rename / drop
    def _op_rename(self, step, table):
        rename = step.get('rename') or {}
        drop = step.get('drop') or []
        for col in list(rename) + list(drop):
            if col not in table.columns:
                raise WorkbenchError(f'rename: 未知列 {col}')
        new_cols = []
        for c in table.columns:
            if c in drop:
                continue
            new_cols.append(rename.get(c, c))
        if len(set(new_cols)) != len(new_cols):
            raise WorkbenchError('rename: 列名冲突')
        if len(new_cols) > MAX_COLUMNS:
            raise WorkbenchError('列数超过上限')
        for row in table.rows:
            self.bump()
            nr = {}
            for c in table.columns:
                if c in drop:
                    continue
                nr[rename.get(c, c)] = row.get(c)
            row.clear()
            row.update(nr)
        return _Table(new_cols, table.rows), None

    # -- cast
    def _op_cast(self, step, table):
        from decimal import Decimal
        col, to = step['column'], step['to']
        if col not in table.columns:
            raise WorkbenchError(f'cast: 未知列 {col}')
        strict = step.get('strict', False)
        for row in table.rows:
            self.bump()
            v = row.get(col)
            if v is None:
                continue
            if to == 'decimal':
                n = _number(v, strict=strict)
                row[col] = n if n is None else _scalar_out(n)
            else:
                if type(v) is str:
                    continue
                row[col] = self._as_text(v)
        return _Table(table.columns, table.rows), None

    # -- group
    def _op_group(self, step, table):
        from decimal import Decimal
        by, metrics = step['by'], step['metrics']
        for c in by:
            if c not in table.columns:
                raise WorkbenchError(f'group: 未知列 {c}')
        names = []
        for m in metrics:
            if m['name'] in names or m['name'] in by:
                raise WorkbenchError('group: 指标名冲突')
            names.append(m['name'])
            if m['op'] != 'count' and m.get('column') not in table.columns:
                raise WorkbenchError(f'group: 未知列 {m.get("column")}')
        if len(by) + len(metrics) > MAX_COLUMNS:
            raise WorkbenchError('group: 列数过多')
        groups = {}
        for row in table.rows:
            self.bump()
            key = tuple(row.get(c) for c in by)
            # hashable key
            hkey = tuple('n' if v is None else ('b' + self._as_text(v) if type(v) is bool else
                                                ('s' + v if type(v) is str else 'x' + repr(v))) for v in key)
            g = groups.get(hkey)
            if g is None:
                if len(groups) >= self.limits['max_output_items']:
                    raise WorkbenchError('group: 分组数超过上限')
                g = {'key': key, 'n': 0, 'vals': [[] for _ in metrics]}
                groups[hkey] = g
            g['n'] += 1
            for j, m in enumerate(metrics):
                if m['op'] in ('count', 'count_nonnull', 'list', 'distinct'):
                    g['vals'][j].append(row.get(m.get('column')))
                else:
                    g['vals'][j].append(row.get(m['column']))
        out_rows = []
        for g in groups.values():
            self.bump()
            rec = {c: g['key'][i] for i, c in enumerate(by)}
            for m, vals in zip(metrics, g['vals']):
                rec[m['name']] = self._metric(m, vals, g['n'])
            out_rows.append(rec)

        def gkey(rec):
            out = []
            for c in by:
                v = rec.get(c)
                if v is None:
                    out.append((1, 0, ''))
                elif type(v) is bool:
                    out.append((0, 0, int(v)))
                elif type(v) in (int, float):
                    out.append((0, 1, _number(v)))
                else:
                    out.append((0, 2, str(v)))
            return out

        def cmp(a, b):
            ka, kb = gkey(a), gkey(b)
            for x, y in zip(ka, kb):
                if x == y:
                    continue
                try:
                    return -1 if x < y else 1
                except TypeError:
                    return -1 if str(x[2]) < str(y[2]) else 1
            return 0
        out_rows.sort(key=functools.cmp_to_key(cmp))
        columns = list(by) + [m['name'] for m in metrics]
        return _Table(columns, out_rows), {'groups': len(out_rows), 'matched': sum(g['n'] for g in groups.values())}

    def _metric(self, m, vals, n):
        from decimal import Decimal
        op = m['op']
        if op == 'count':
            return n
        present = [v for v in vals if v is not None]
        if op == 'count_nonnull':
            return len(present)
        if op == 'distinct':
            seen = {}
            for v in present:
                key = ('b' + self._as_text(v)) if type(v) is bool else ('s' + v if type(v) is str else ('x' + repr(v)))
                seen[key] = True
            return len(seen)
        if op == 'list':
            limit = m.get('limit', 100)
            out = []
            for v in present:
                out.append(_scalar_out(v))
                if len(out) >= limit:
                    break
            return out
        if op in ('sum', 'min', 'max', 'median'):
            nums = []
            for v in present:
                nv = _number(v, 'group 数值')
                if nv is None:
                    raise WorkbenchError('group: 数值列不能为 null')
                nums.append(nv if isinstance(nv, Decimal) else Decimal(nv))
            if not nums:
                return None
            if op == 'sum':
                total = sum(nums, Decimal(0))
                return _scalar_out(total)
            if op == 'min':
                return _scalar_out(min(nums))
            if op == 'max':
                return _scalar_out(max(nums))
            s = sorted(nums)
            k = len(s)
            if k % 2:
                med = s[k // 2]
            else:
                med = (s[k // 2 - 1] + s[k // 2]) / 2
            return _scalar_out(med)
        if op in ('min_date', 'max_date'):
            epochs = []
            for v in present:
                e = _date_parts(v, m.get('format', 'iso'), m.get('offset_minutes', 0))
                if e is None:
                    raise WorkbenchError('group: 日期无法解析')
                epochs.append(e)
            if not epochs:
                return None
            return _fmt_date(min(epochs) if op == 'min_date' else max(epochs))
        raise WorkbenchError('未知指标')

    # -- date
    def _op_date(self, step, table):
        col = step['column']
        if col not in table.columns:
            raise WorkbenchError(f'date: 未知列 {col}')
        fmt = step.get('format', 'iso')
        off = step.get('offset_minutes', 0)
        integer = step.get('integer', False)
        strict = step.get('strict', False)
        for row in table.rows:
            self.bump()
            v = row.get(col)
            if v is None:
                continue
            e = _date_parts(v, fmt, off)
            if e is None:
                if strict:
                    raise WorkbenchError('date: 日期无法解析')
                row[col] = None
                continue
            row[col] = _fmt_date(e, integer)
        return _Table(table.columns, table.rows), None

    # -- datediff
    def _op_datediff(self, step, table):
        from decimal import Decimal
        left, right = step['left'], step['right']
        for c in (left, right):
            if c not in table.columns:
                raise WorkbenchError(f'datediff: 未知列 {c}')
        out = step.get('out') or f'{right}_minus_{left}'
        if out in table.columns and out not in (left, right):
            raise WorkbenchError('datediff: 输出列已存在')
        unit = step.get('unit', 'seconds')
        divisor = {'seconds': 1, 'minutes': 60, 'hours': 3600, 'days': 86400}.get(unit)
        for row in table.rows:
            self.bump()
            lv, rv = row.get(left), row.get(right)
            le = _date_parts(lv, step.get('left_format', 'iso'), step.get('left_offset_minutes', 0)) if lv is not None else None
            re_ = _date_parts(rv, step.get('right_format', 'iso'), step.get('right_offset_minutes', 0)) if rv is not None else None
            if le is None or re_ is None:
                row[out] = None
                continue
            diff = Decimal(str(re_)) - Decimal(str(le))
            if unit == 'days_float':
                days = diff / Decimal(86400)
                result = float(days)
                if result in (float('inf'), float('-inf')) or result != result:
                    raise WorkbenchError('datediff: 数值超出范围')
                row[out] = result
            else:
                row[out] = int(diff / Decimal(divisor)) if diff >= 0 else -int((-diff) / Decimal(divisor))
        cols = table.columns + ([] if out in table.columns else [out])
        return _Table(cols, table.rows), None

    # -- hash
    def _op_hash(self, step, table):
        cols = []
        if step.get('column'):
            cols = [step['column']]
        if step.get('columns'):
            cols = list(step['columns'])
        if not cols:
            raise WorkbenchError('hash: 需要 column 或 columns')
        for c in cols:
            if c not in table.columns:
                raise WorkbenchError(f'hash: 未知列 {c}')
        alg = step.get('algorithm', 'sha256')
        out = step.get('out') or ('_'.join(cols) + f'_{alg}')
        if out in table.columns and out not in cols:
            raise WorkbenchError('hash: 输出列已存在')
        if step.get('sep') is not None:
            raise WorkbenchError('hash: 暂不支持 sep，多列按 JSON 数组编码')
        mode = step.get('mode', 'value')
        if mode == 'digest_field':
            # 把已知原件（source_hash 提供的 64 位 sha256）映射为该行路径截断 sha256 证据。
            if len(cols) != 1:
                raise WorkbenchError('hash: digest_field 仅支持单列')
            if alg != 'sha256':
                raise WorkbenchError('hash: digest_field 仅支持 sha256')
            src = self.wb.source_hash.get(self.snapshot['media_id'])
            if src is None:
                raise WorkbenchError('hash: digest_field 需要调用方提供的 source_hash')
            rindex = step.get('record_index', 0)
            by_digest = src['by_digest']
            for row in table.rows:
                self.bump()
                d = row.get(cols[0])
                if d is None:
                    row[out] = None
                    continue
                if type(d) is not str or not re.fullmatch(r'[0-9a-f]{64}', d):
                    raise WorkbenchError('hash: digest_field 列值必须是 64 位小写十六进制')
                cells = by_digest.get(d)
                if cells is None:
                    row[out] = None
                    continue
                if not 0 <= rindex < len(cells):
                    raise WorkbenchError('hash: record_index 超出范围')
                norm = cells[rindex].replace('\\', '/')
                row[out] = _sha(norm.encode('utf-8'))[:32]
        else:
            for row in table.rows:
                self.bump(max(1, len(cols)))
                if any(row.get(c) is None for c in cols):
                    row[out] = None
                    continue
                material = _encode([row.get(c) for c in cols])
                row[out] = getattr(hashlib, alg)(material).hexdigest()
        columns = table.columns + ([] if out in table.columns else [out])
        return _Table(columns, table.rows), None

    # -- extract
    def _op_extract(self, step, table):
        col = step['column']
        if col not in table.columns:
            raise WorkbenchError(f'extract: 未知列 {col}')
        pattern = step['pattern']
        rx = _compile_pattern(pattern, 'extract')
        group = step.get('group', 0)
        out = step.get('out') or f'{col}_extract'
        if out in table.columns and out != col:
            raise WorkbenchError('extract: 输出列已存在')
        all_ = step.get('all', True)
        max_matches = step.get('max_matches', 100)
        trim, collapse, upper = step.get('trim'), step.get('collapse'), step.get('upper')
        for row in table.rows:
            self.bump()
            v = row.get(col)
            if v is None:
                row[out] = None
                continue
            text = v if type(v) is str else self._as_text(v)
            found = []
            for m in rx.finditer(text):
                try:
                    g = m.group(group)
                except IndexError:
                    raise WorkbenchError('extract: 组号不存在')
                if g is None:
                    continue
                if trim:
                    g = g.strip()
                if collapse:
                    g = ' '.join(g.split())
                if upper:
                    g = g.upper()
                if len(g) > MAX_STRING:
                    raise WorkbenchError('extract: 提取值过长')
                if 'as_date' in step:
                    opt = step['as_date']
                    epoch = _date_parts(g, opt['format'], opt.get('offset_minutes', 0))
                    g = _fmt_date(epoch, opt.get('integer', False))
                found.append(g)
                if len(found) >= max_matches or not all_:
                    break
            row[out] = found or None
        columns = table.columns + ([] if out in table.columns else [out])
        return _Table(columns, table.rows), None


# --------------------------------------------------------------------------
# Workspace
# --------------------------------------------------------------------------

def _snapshot_bytes(records, columns):
    payload = {
        'kind': 'workbench-snapshot-v1',
        'columns': columns,
        'rows': records,
    }
    try:
        return _encode(payload)
    except (TypeError, ValueError) as exc:
        raise WorkbenchError('记录含不可序列化的值') from exc


def _check_scalar_row(row):
    for k, v in row.items():
        if type(k) is not str or not 1 <= len(k) <= 128 or re.search(r'[\x00-\x1f]', k):
            raise WorkbenchError('列名无效')
        if type(v) is str:
            if len(v) > MAX_STRING:
                raise WorkbenchError('字符串值过长')
            try:
                v.encode('utf-8')
            except UnicodeEncodeError as exc:
                raise WorkbenchError('字符串编码无效') from exc
        elif type(v) not in (int, float, bool, type(None)):
            raise WorkbenchError('字段需要标量')
        elif type(v) is float and (v != v or v in (float('inf'), float('-inf'))):
            raise WorkbenchError('字段需要有限数值')
        elif type(v) is int and abs(v) > 10**38:
            raise WorkbenchError('整数超出范围')
    return row


def _canonical_records(records, max_records=MAX_RECORDS):
    if type(records) is not list:
        raise WorkbenchError('记录需要列表')
    columns = []
    seen = set()
    out = []
    for row in records:
        if type(row) is not dict:
            raise WorkbenchError('每条记录必须是对象')
        if len(row) > MAX_COLUMNS:
            raise WorkbenchError('列数超过上限')
        clean = {}
        for k, v in row.items():
            if type(k) is not str or not 1 <= len(k) <= 128 or re.search(r'[\x00-\x1f]', k):
                raise WorkbenchError('列名无效')
            if type(v) is str:
                if len(v) > MAX_STRING:
                    raise WorkbenchError('字符串值过长')
                try:
                    v.encode('utf-8')
                except UnicodeEncodeError as exc:
                    raise WorkbenchError('字符串编码无效') from exc
            elif type(v) not in (int, float, bool, type(None)):
                raise WorkbenchError('字段需要标量')
            if type(v) is float and (v != v or v in (float('inf'), float('-inf'))):
                raise WorkbenchError('字段需要有限数值')
            if k not in seen:
                seen.add(k)
                columns.append(k)
            clean[k] = v
        out.append(clean)
        if len(out) > max_records:
            raise WorkbenchError('记录数超过上限')
    if len(columns) > MAX_COLUMNS:
        raise WorkbenchError('列数超过上限')
    return out, sorted(columns)


class AnalysisWorkspace:
    """Bounded, replayable L1 analysis over caller-provided record tables.

    inputs: {media_id: list[dict]} -- already parsed, benign business records.
    tables: optional {media_id: list[dict]} extra named tables (same rules).
    load_snapshot: optional callable(media_id) -> list[dict] | bytes, used by
        replay and by snapshot loading for ids absent from ``inputs``.
    cancel: optional callable() -> bool; polled between bounded operations.
    source_hash: {media_id: {'files': [(sha256hex, [path, ...]), ...]}}; a
        known local original mapping used only by hash mode=digest_field.
    """

    def __init__(self, inputs: dict, tables=None, load_snapshot=None, cancel=None,
                 *, work=None, limits=None, version=VERSION, source_hash=None):
        if not isinstance(inputs, dict):
            raise WorkbenchError('inputs 需要 {media_id: records}')
        if load_snapshot is not None and not callable(load_snapshot):
            raise WorkbenchError('load_snapshot 需要可调用对象')
        if cancel is not None and not callable(cancel):
            raise WorkbenchError('cancel 需要可调用对象')
        if len(version) > 64:
            raise WorkbenchError('version 过长')
        self.version = version
        self._inputs = {}
        self._snapshots = {}
        self.cancel = cancel
        self.load_snapshot = load_snapshot
        self.source_hash = self._check_source_hash(source_hash)
        self.limits = dict(DEFAULT_LIMITS)
        if limits:
            for k, v in limits.items():
                if k not in DEFAULT_LIMITS:
                    raise WorkbenchError(f'未知资源上限 {k}')
                if type(v) not in (int, float) or not 0 < v <= DEFAULT_LIMITS[k] * 4:
                    raise WorkbenchError(f'资源上限 {k} 无效')
                self.limits[k] = v
        self._origin = set()
        base = os.path.abspath(str(work)) if work else os.path.abspath(
            os.path.join(os.environ.get('TEMP') or os.environ.get('TMPDIR') or '/tmp',
                         f'pf_workbench_{os.getpid()}_{uuid.uuid4().hex[:8]}'))
        self.work = Path(base)
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._runs = self.work / 'runs'
        self._runs.mkdir(mode=0o700, exist_ok=True)
        try:
            for mid, records in self._all_inputs(inputs, tables).items():
                self._snapshots[mid] = self._canonical(mid, records)
                self._origin.add(mid)
        except BaseException:
            shutil.rmtree(self.work, ignore_errors=True)
            raise
        self.tools = self._tools()

    # -- construction helpers
    @staticmethod
    def _all_inputs(inputs, tables):
        merged = {}
        for name, source in (('inputs', inputs), ('tables', tables)):
            if source is None:
                continue
            if not isinstance(source, dict):
                raise WorkbenchError(f'{name} 需要 {{media_id: records}}')
            for mid, rec in source.items():
                if type(mid) is not str or not 1 <= len(mid) <= 512 or not mid.strip():
                    raise WorkbenchError('media_id 无效')
                if mid in merged:
                    raise WorkbenchError(f'media_id 重复: {mid}')
                merged[mid] = rec
        return merged

    @staticmethod
    def _check_source_hash(source_hash):
        if source_hash is None:
            return {}
        if not isinstance(source_hash, dict):
            raise WorkbenchError('source_hash 需要 {media_id: {"files": [...]}}')
        out = {}
        for mid, spec in source_hash.items():
            if type(mid) is not str or not 1 <= len(mid) <= 512:
                raise WorkbenchError('source_hash media_id 无效')
            if not isinstance(spec, dict) or not isinstance(spec.get('files'), list) or not spec['files']:
                raise WorkbenchError('source_hash 条目需要非空 files 列表')
            files = []
            for item in spec['files']:
                if not isinstance(item, (list, tuple)) or len(item) != 2:
                    raise WorkbenchError('source_hash files 需要 [sha256, [paths...]]')
                digest, cells = item
                if type(digest) is not str or not re.fullmatch(r'[0-9a-f]{64}', digest):
                    raise WorkbenchError('source_hash 需要小写 64 位十六进制 sha256')
                if (not isinstance(cells, (list, tuple)) or not cells
                        or len(cells) > MAX_RECORDS or not all(type(c) is str and 0 < len(c) <= MAX_STRING for c in cells)):
                    raise WorkbenchError('source_hash 路径列表无效')
                files.append((digest, list(cells)))
            out[mid] = {'files': files, 'by_digest': {d: cells for d, cells in files}}
        return out

    def _canonical(self, mid, records):
        if isinstance(records, (bytes, bytearray)):
            try:
                records = json.loads(bytes(records).decode('utf-8'))
            except (UnicodeDecodeError, ValueError) as exc:
                raise WorkbenchError('快照字节不是有效 JSON') from exc
        if type(records) is list:
            rows, columns = _canonical_records(records, self.limits['max_records'])
        elif isinstance(records, dict) and set(records) == {'kind', 'columns', 'rows'}                 and records.get('kind') == 'workbench-snapshot-v1':
            columns, rows = records['columns'], records['rows']
            if (type(columns) is not list or not 1 <= len(columns) <= MAX_COLUMNS
                    or not all(type(c) is str and 0 < len(c) <= 128 and not _CTRL.search(c) for c in columns)
                    or len(set(columns)) != len(columns) or type(rows) is not list):
                raise WorkbenchError('快照列/行无效')
            if len(rows) > self.limits['max_records']:
                raise WorkbenchError('记录数超过上限')
            for row in rows:
                if type(row) is not dict or set(row) != set(columns):
                    raise WorkbenchError('快照行必须是对象且恰好包含声明的列')
                _check_scalar_row(row)
            rows = [{c: row[c] for c in columns} for row in rows]
        elif isinstance(records, dict) and set(records) == {'columns', 'rows'}:
            columns, rows = records['columns'], records['rows']
            if (type(columns) is not list or not 1 <= len(columns) <= MAX_COLUMNS
                    or not all(type(c) is str and 0 < len(c) <= 128 and not _CTRL.search(c) for c in columns)
                    or len(set(columns)) != len(columns) or type(rows) is not list):
                raise WorkbenchError('快照列/行无效')
            if len(rows) > self.limits['max_records']:
                raise WorkbenchError('记录数超过上限')
            out = []
            for row in rows:
                if type(row) is not dict or set(row) - set(columns):
                    raise WorkbenchError('快照行必须是对象且只用声明的列')
                _check_scalar_row(row)
                out.append({c: row.get(c) for c in columns})
            rows = out
        else:
            raise WorkbenchError('记录需要列表或快照对象')
        data = _snapshot_bytes(rows, columns)
        if len(data) > MAX_RAW:
            raise WorkbenchError('快照字节数超过上限')
        return {'columns': columns, 'rows': rows, 'sha256': _sha(data), 'size': len(data)}

    def _load(self, mid):
        snap = self._snapshots.get(mid)
        if snap is not None:
            return snap
        if self.load_snapshot is None:
            raise WorkbenchError(f'未知来源 {mid}')
        try:
            records = self.load_snapshot(mid)
        except Exception as exc:
            raise WorkbenchError('快照不可用') from exc
        if records is None:
            raise WorkbenchError(f'未知来源 {mid}')
        snap = self._canonical(mid, records)
        self._snapshots[mid] = snap
        return snap

    def _check_cancel(self):
        if self.cancel is not None and self.cancel():
            raise _Cancelled()

    # -- tools
    def _tools(self):
        plan = plan_schema()
        return {
            'analyze': {
                'description': ('对内存记录表执行结构化步骤计划，返回结果表。不执行字符串表达式、SQL、回调或路径。'
                                f'plan_version={PLAN_VERSION}；上限 {int(self.limits["max_records"])} 记录、'
                                f'{int(self.limits["max_steps"])} 步、{int(self.limits["timeout_seconds"])} 秒。'),
                'parameters': {'type': 'object', 'additionalProperties': False, 'required': ['media_id', 'plan'],
                               'properties': {
                                   'media_id': {'type': 'string', 'minLength': 1, 'maxLength': 512},
                                   'plan': plan}},
            },
            'schema': {
                'description': '返回分析计划的 JSON Schema 与版本。',
                'parameters': {'type': 'object', 'additionalProperties': False, 'required': [],
                               'properties': {}},
            },
        }

    def validate_args(self, tool, args):
        """Validate only the contract; never resolve an id or create a receipt."""
        try:
            self._arguments(tool, args)
        except WorkbenchError:
            return False
        return True

    def _arguments(self, tool, args):
        if type(tool) is not str or tool not in self.tools:
            raise WorkbenchError('未知工具')
        if type(args) is not dict:
            raise WorkbenchError('args 需要对象')
        if tool == 'schema':
            if args:
                raise WorkbenchError('schema 不接受参数')
            return {}
        if set(args) != {'media_id', 'plan'}:
            raise WorkbenchError('analyze 需要且仅允许 media_id、plan')
        mid = args['media_id']
        if type(mid) is not str or not 1 <= len(mid) <= 512 or not mid.strip():
            raise WorkbenchError('media_id 无效')
        return {'media_id': mid, 'plan': _validate_plan(args['plan'])}

    # -- call
    def call(self, tool: str, args: dict) -> dict:
        tool = tool if type(tool) is str and len(tool) <= 64 else ''
        call_id = uuid.uuid4().hex
        run_id = uuid.uuid4().hex
        receipt = {'call_id': call_id, 'tool': tool, 'args': {}, 'locator': '', 'media_id': '',
                   'source_sha256': '', 'run_id': run_id, 'version': self.version,
                   'plan_version': PLAN_VERSION}
        items = None
        stats = None
        try:
            self._check_cancel()
            args = self._arguments(tool, args)
            receipt.update(args=args, media_id=args.get('media_id', ''))
            if tool == 'schema':
                items = [{'version': self.version, 'plan_version': PLAN_VERSION, 'schema': plan_schema(),
                          'limits': {k: self.limits[k] for k in sorted(self.limits)}}]
            else:
                items, stats, receipt = self._analyze(args, receipt)
            status = 'ok' if items else 'empty'
            summary = f'{len(items)} 条：' + _encode(items).decode()[:1200] if items else '没有匹配记录'
        except _Cancelled:
            status, summary = 'cancelled', '已取消'
        except WorkbenchError as exc:
            status, summary = 'error', str(exc)
        except (ValueError, TypeError, OverflowError, RecursionError, re.error):
            status, summary = 'error', '参数或记录无效'
        if status in ('ok', 'empty'):
            raw = _encode({'items': items})
        else:
            raw = _encode({'status': status, 'message': summary})
            for key in ('source_sha256', 'input_sha256', 'input_records', 'input_columns',
                        'input_bytes', 'snapshot_id', 'snapshot_origin', 'locator', 'code_ref',
                        'code_sha256', 'output_sha256', 'items_ref', 'items_sha256', 'stats_ref',
                        'stats_sha256'):
                receipt.pop(key, None)
        folder = self._runs / run_id
        folder.mkdir(mode=0o700)
        path = folder / 'raw.json'
        receipt.update(status=status, summary=_scrub(summary, self.work), raw_ref=str(path),
                       sha256=_sha(raw))
        if tool == 'analyze' and receipt['args']:
            plan_bytes = _encode(receipt['args']['plan'])
            plan_path = folder / 'plan.json'
            _write(plan_path, plan_bytes)
            receipt.update(code_ref=str(plan_path), code_sha256=_sha(plan_bytes),
                           output_sha256=receipt['sha256'])
            if items is not None:
                items_bytes = _encode({'items': items})
                items_path = folder / 'items.json'
                _write(items_path, items_bytes)
                receipt.update(items_ref=str(items_path), items_sha256=_sha(items_bytes))
                if stats is not None:
                    stats_path = folder / 'stats.json'
                    stats_bytes = _encode(stats)
                    _write(stats_path, stats_bytes)
                    receipt.update(stats_ref=str(stats_path), stats_sha256=_sha(stats_bytes),
                                   steps=stats['steps_count'])
        _write(path, raw)
        _write(folder / 'receipt.json', _encode(receipt))
        return receipt

    def _analyze(self, args, receipt):
        mid = args['media_id']
        plan = args['plan']
        if plan['source'] != mid:
            raise WorkbenchError('plan.source 必须等于 media_id')
        snap = self._load(mid)
        receipt.update(locator=mid, source_sha256=snap['sha256'], input_sha256=snap['sha256'],
                       input_records=len(snap['rows']), input_columns=len(snap['columns']),
                       input_bytes=snap['size'], snapshot_id=snap['sha256'][:16],
                       snapshot_origin=('inputs' if mid in self._origin else 'load_snapshot'))
        limits = self.limits
        check = self._checker()

        snap_view = {'media_id': mid, 'columns': snap['columns'], 'rows': snap['rows']}
        run = _Run(self, snap_view, check)
        table, steps = run.execute(plan)
        if len(table.rows) > limits['max_output_items']:
            table = _Table(table.columns, table.rows[:int(limits['max_output_items'])])
            truncated = True
        else:
            truncated = False
        items = [{'row': i + 1, 'value': _row_output(row, table.columns)}
                 for i, row in enumerate(table.rows)]
        stats = {'steps_count': len(steps), 'steps': steps, 'columns': list(table.columns),
                 'rows': len(items), 'truncated': truncated, 'ops': run.ops}
        check()
        return items, stats, receipt

    # -- validation / replay
    _RECEIPT_KEYS = {'call_id', 'tool', 'args', 'locator', 'media_id', 'source_sha256', 'run_id',
                     'version', 'plan_version', 'status', 'summary', 'raw_ref', 'sha256', 'code_ref',
                     'code_sha256', 'output_sha256', 'items_ref', 'items_sha256', 'stats_ref',
                     'stats_sha256', 'steps', 'input_sha256', 'input_records', 'input_columns',
                     'input_bytes', 'snapshot_id', 'snapshot_origin'}

    def validate(self, receipt, verified_sources=None) -> bool:
        """True only if the receipt, plan, artifacts and (re)computed input digest match."""
        try:
            if type(receipt) is not dict or receipt.get('status') not in ('ok', 'empty'):
                return False
            if set(receipt) - self._RECEIPT_KEYS:
                return False
            if receipt['tool'] == 'analyze' and not self._RECEIPT_KEYS - {'stats_ref'} <= set(receipt):
                return False
            if receipt['tool'] == 'schema' and set(receipt) != {'call_id', 'tool', 'args', 'locator', 'media_id',
                    'source_sha256', 'run_id', 'version', 'plan_version', 'status', 'summary', 'raw_ref', 'sha256'}:
                return False
            if receipt.get('version') != self.version:
                return False
            cid = receipt['call_id']
            run_id = receipt['run_id']
            if not re.fullmatch('[0-9a-f]{32}', cid) or not re.fullmatch('[0-9a-f]{32}', run_id):
                return False
            folder = self._runs / run_id
            if receipt['raw_ref'] != str(folder / 'raw.json'):
                return False
            if not (self.work == Path(self.work).resolve() and self._runs.is_dir()):
                return False
            saved, _, _ = _media._read(folder / 'receipt.json', MAX_RAW)
            if saved != _encode(receipt):
                return False
            items_bytes = stats_bytes = None
            if receipt['tool'] == 'analyze':
                self._arguments('analyze', receipt['args'])
                plan_path = folder / 'plan.json'
                if (receipt.get('plan_version') != PLAN_VERSION or receipt.get('code_ref') != str(plan_path)
                        or receipt['args']['media_id'] != receipt['media_id']):
                    return False
                code, code_sha, _ = _media._read(plan_path, MAX_RAW)
                if code_sha != receipt['code_sha256'] or code != _encode(receipt['args']['plan']):
                    return False
                snap = self._load(receipt['media_id'])
                if snap['sha256'] != receipt['input_sha256'] or snap['sha256'] != receipt['source_sha256']:
                    return False
                if receipt.get('output_sha256') != receipt['sha256']:
                    return False
                items_bytes, items_sha, _ = _media._read(folder / 'items.json', MAX_RAW)
                if items_sha != receipt['items_sha256']:
                    return False
                stats_path = folder / 'stats.json'
                if receipt.get('stats_ref') != str(stats_path) or 'stats_sha256' not in receipt:
                    return False
                stats_bytes, stats_sha, _ = _media._read(stats_path, MAX_RAW)
                if stats_sha != receipt['stats_sha256']:
                    return False
            elif receipt['tool'] != 'schema':
                return False
            raw_bytes, raw_sha, _ = _media._read(folder / 'raw.json', MAX_RAW)
            if raw_sha != receipt['sha256']:
                return False
            if items_bytes is not None and raw_bytes != items_bytes:
                return False
            if items_bytes is None and receipt['tool'] == 'analyze':
                return False
            if receipt['tool'] == 'analyze':
                if verified_sources is not None:
                    if type(verified_sources) is not dict:
                        return False
                    key = (receipt['media_id'], receipt['input_sha256'])
                    if key in verified_sources:
                        if verified_sources[key] != receipt['source_sha256']:
                            return False
                    else:
                        verified_sources[key] = receipt['source_sha256']
                snap = self._load(receipt['media_id'])
                if snap['sha256'] != receipt['input_sha256']:
                    return False
                check = self._checker()
                run = _Run(self, {'media_id': receipt['media_id'], 'columns': snap['columns'],
                                  'rows': snap['rows']}, check)
                table, steps = run.execute(receipt['args']['plan'])
                limit = int(self.limits['max_output_items'])
                truncated = len(table.rows) > limit
                rows = table.rows[:limit]
                items = [{'row': i + 1, 'value': _row_output(r, table.columns)} for i, r in enumerate(rows)]
                if _encode({'items': items}) != items_bytes:
                    return False
                stats = {'steps_count': len(steps), 'steps': steps, 'columns': list(table.columns),
                         'rows': len(rows), 'truncated': truncated, 'ops': run.ops}
                if _encode(stats) != stats_bytes:
                    return False
                check()
            return True
        except (KeyError, TypeError, ValueError, OSError, OverflowError, RecursionError,
                WorkbenchError, _Cancelled):
            return False

    def _checker(self):
        deadline = time.monotonic() + float(self.limits['timeout_seconds'])

        def check():
            self._check_cancel()
            if time.monotonic() >= deadline:
                raise WorkbenchError('分析超时')
        return check

    def replay(self, receipt, inputs=None, *, verified_sources=None):
        """Recompute a receipt from its canonical plan.

        Returns a new receipt (new call/run ids). The caller may pass ``inputs``
        (same shape as the constructor) or rely on ``load_snapshot`` for the
        media id. The new receipt's output digest must equal the original; the
        replay verifies the original still validates when its source is unchanged.
        Raises WorkbenchError when the plan cannot be replayed or digests differ.
        """
        if type(receipt) is not dict or receipt.get('tool') != 'analyze':
            raise WorkbenchError('只能重放 analyze 回执')
        args = _validate_args_only(receipt.get('args'))
        mid = args['media_id']
        if inputs is not None:
            if not isinstance(inputs, dict) or mid not in inputs:
                raise WorkbenchError('replay 未提供该来源的记录')
            self._snapshots[mid] = self._canonical(mid, inputs[mid])
        snap = self._load(mid)
        expected_input = receipt.get('input_sha256')
        if expected_input and snap['sha256'] != expected_input:
            raise WorkbenchError('输入快照已变化，无法重放原回执')
        if verified_sources is not None and type(verified_sources) is not dict:
            raise WorkbenchError('verified_sources 需要字典')
        fresh = self.call('analyze', {'media_id': mid, 'plan': args['plan']})
        if fresh['status'] not in ('ok', 'empty'):
            raise WorkbenchError(f'重放失败: {fresh["summary"]}')
        if (fresh['sha256'] != receipt.get('sha256') or fresh['items_sha256'] != receipt.get('items_sha256')
                or fresh['input_sha256'] != receipt.get('input_sha256')):
            raise WorkbenchError('重放输出摘要不一致')
        if fresh['source_sha256'] != receipt.get('source_sha256'):
            raise WorkbenchError('重放来源摘要不一致')
        if verified_sources is not None:
            key = (mid, fresh['input_sha256'])
            if verified_sources.setdefault(key, fresh['source_sha256']) != fresh['source_sha256']:
                raise WorkbenchError('来源摘要与已核验值不一致')
        return fresh


def _scrub(text, work):
    # Never echo the private work directory into Agent-visible summaries.
    for needle in {str(work), str(Path(work).resolve())}:
        text = text.replace(needle, '<work>')
    return text


def _validate_args_only(args):
    if type(args) is not dict or set(args) != {'media_id', 'plan'}:
        raise WorkbenchError('args 需要 media_id、plan')
    mid = args['media_id']
    if type(mid) is not str or not 1 <= len(mid) <= 512 or not mid.strip():
        raise WorkbenchError('media_id 无效')
    return {'media_id': mid, 'plan': _validate_plan(args['plan'])}


def _write(path, data):
    with open(path, 'xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())

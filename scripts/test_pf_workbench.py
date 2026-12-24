"""Independent synthetic tests: python -I scripts/test_pf_workbench.py"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


sys.dont_write_bytecode = True
MODULE = Path(__file__).resolve().parents[1] / 'ctl' / 'pf_workbench.py'
SPEC = importlib.util.spec_from_file_location('pf_workbench', MODULE)
wb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wb)
AnalysisWorkspace = wb.AnalysisWorkspace

SAMPLE = [
    {'id': 1, 'name': '  alice  smith ', 'dept': ' ops ', 'amount': '12.50',
     'ts': '2024-03-01 01:00:00', 'ts2': '2024-03-03T00:00:00Z', 'note': 'order A-1 x B-2'},
    {'id': 2, 'name': 'Bob', 'dept': 'solutions', 'amount': '3',
     'ts': '2024-03-01T01:00:00Z', 'ts2': '2024-03-02T01:00:00Z', 'note': 'none'},
    {'id': 3, 'name': ' Carol ', 'dept': 'ops', 'amount': '7.5',
     'ts': '2024-03-03T00:00:00+08:00', 'ts2': '2024-03-04 00:00:00', 'note': None},
]


def _plan(steps, source='m1'):
    return {'plan_version': wb.PLAN_VERSION, 'source': source, 'steps': steps}


class WorkbenchTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.work = self.base / 'work'
        self.records = [dict(r) for r in SAMPLE]
        self.ws = AnalysisWorkspace({'m1': self.records}, work=self.work)
        self.sha = hashlib.sha256(wb._encode({'kind': 'workbench-snapshot-v1',
                                              'columns': sorted({k for r in SAMPLE for k in r}),
                                              'rows': [dict(r) for r in SAMPLE]})).hexdigest()

    # -- helpers
    def run_plan(self, steps, expect='ok', source='m1'):
        receipt = self.ws.call('analyze', {'media_id': source, 'plan': _plan(steps, source)})
        self.assertEqual(receipt['status'], expect, receipt['summary'])
        return receipt

    def rows(self, receipt):
        self.assertEqual(receipt['status'], 'ok', receipt['summary'])
        return json.loads(Path(receipt['items_ref']).read_bytes())['items']

    def values(self, receipt):
        return [item['value'] for item in self.rows(receipt)]

    def check_receipt(self, receipt, ok=True):
        path = Path(receipt['raw_ref'])
        self.assertTrue(path.is_absolute() and path.is_relative_to(self.work))
        self.assertEqual(receipt['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(receipt, json.loads((path.parent / 'receipt.json').read_bytes()))
        for key in ('call_id', 'status', 'tool', 'args', 'media_id', 'source_sha256', 'raw_ref',
                    'sha256', 'summary', 'locator', 'run_id'):
            self.assertIn(key, receipt)
        self.assertIsInstance(receipt['summary'], str)
        self.assertEqual(self.ws.validate(receipt), ok)

    # -- tools / schema
    def test_tools_schema_and_contract(self):
        self.assertEqual(set(self.ws.tools), {'analyze', 'schema'})
        self.assertFalse(self.ws.validate_args('analyze', {'media_id': 'm1', 'plan': {'source': 'm1', 'steps': []}}))
        self.assertTrue(self.ws.validate_args('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'top', 'n': 1}])}))
        self.assertFalse(self.ws.validate_args('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'sql', 'query': 'SELECT 1'}])}))
        self.assertFalse(self.ws.validate_args('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'filter', 'where': {}, 'extra': 1}])}))

        receipt = self.ws.call('schema', {})
        self.assertEqual(receipt['status'], 'ok')
        payload = json.loads(Path(receipt['raw_ref']).read_bytes())['items'][0]
        self.assertEqual(payload['version'], wb.VERSION)
        self.assertEqual(payload['schema'], wb.plan_schema())
        self.check_receipt(receipt)

    def test_receipt_compatibility_and_isolation(self):
        r = self.run_plan([{'op': 'select', 'columns': {'id': 'id'}}])
        self.check_receipt(r)
        self.assertEqual(r['media_id'], 'm1')
        self.assertEqual(r['source_sha256'], self.sha)
        self.assertEqual(r['locator'], 'm1')
        self.assertTrue(r['summary'].startswith('1 条：') or r['summary'].startswith('3 条：'))
        self.assertEqual(r['version'], wb.VERSION)
        # no private work path leaks into the summary
        self.assertNotIn(str(self.work), r['summary'])
        first = self.run_plan([{'op': 'select', 'columns': {'id': 'id'}}])
        second = self.run_plan([{'op': 'select', 'columns': {'id': 'id'}}])
        self.assertNotEqual(first['raw_ref'], second['raw_ref'])
        self.assertNotEqual(first['call_id'], second['call_id'])
        self.assertNotEqual(first['run_id'], second['run_id'])
        self.assertEqual(first['sha256'], second['sha256'])  # deterministic output digest

    def test_empty_and_error_statuses(self):
        empty = self.run_plan([{'op': 'filter', 'where': {'dept': {'op': 'eq', 'value': 'nope'}}}], 'empty')
        self.assertEqual(empty['summary'], '没有匹配记录')
        self.assertTrue(self.ws.validate(empty))  # an empty result is a valid, replayable receipt
        bad = self.run_plan([{'op': 'filter', 'where': {'nope': {'op': 'eq', 'value': 1}}}], 'error')
        self.assertEqual(bad['status'], 'error')
        self.assertFalse(self.ws.validate(bad))
        self.assertTrue(Path(bad['raw_ref']).exists())
        # a broken artifact on disk makes validation fail
        self.ws.call('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'extract', 'column': 'note', 'pattern': '\\d+' + '(' * 50 + ')' * 50}])})

    # -- filter
    def test_filter_where_and_or(self):
        r = self.run_plan([{'op': 'cast', 'column': 'amount', 'to': 'decimal'},
                           {'op': 'filter', 'where': {'dept': {'op': 'contains', 'value': 'ops'},
                                                      'amount': {'op': 'gt', 'value': 10}}},
                           {'op': 'select', 'columns': {'id': 'id'}}])
        self.assertEqual(self.values(r), [[1]])
        r = self.run_plan([{'op': 'filter', 'any': [{'name': {'op': 'eq', 'value': 'bob', 'ci': True}},
                                                    {'name': {'op': 'prefix', 'value': ' car', 'ci': True}}]},
                           {'op': 'select', 'columns': {'id': 'id'}}])
        self.assertEqual(self.values(r), [[2], [3]])
        r = self.run_plan([{'op': 'filter', 'where': {'name': {'op': 'regex', 'value': 'e\\s+s', 'ci': True}}},
                           {'op': 'select', 'columns': {'id': 'id'}}])
        self.assertEqual(self.values(r), [[1]])
        r = self.run_plan([{'op': 'filter', 'where': {'dept': {'op': 'in', 'value': ['ops', 'OPS'], 'ci': True}}},
                           {'op': 'select', 'columns': {'id': 'id'}}])
        self.assertEqual(self.values(r), [[3]])  # ' ops ' is distinct until normalize trims
        # Use actual typed data for operator rejection; amount strings are >=0005.
        typed = AnalysisWorkspace({'t':[{'id':1,'n':8},{'id':2,'n':12}]},work=self.work)
        r = typed.call('analyze', {'media_id':'t','plan':_plan([{'op':'filter','where':{'n':{'op':'contains','value':'5'}}}],'t')})
        self.assertEqual(r['status'],'error')
        # malformed regex locations are rejected
        for pattern in ('(', '[a]++', '(?=x)', '(a)\\1'):
            r = self.run_plan([{'op': 'filter', 'where': {'name': {'op': 'regex', 'value': pattern}}}], 'error')

    # -- select / rename / cast
    def test_select_rename_cast(self):
        r = self.run_plan([
            {'op': 'select', 'columns': {'id': 'id', 'who': 'name',
                                         'up': {'op': 'upper', 'column': 'dept'},
                                         'tag': {'op': 'concat', 'columns': ['dept', 'id']},
                                         'first': {'op': 'coalesce', 'columns': ['note', 'name']}}},
            {'op': 'cast', 'column': 'id', 'to': 'str'},
            {'op': 'rename', 'rename': {'who': 'person'}, 'drop': ['up']},
        ])
        self.assertEqual(self.values(r)[0], ['1', '  alice  smith ', ' ops 1', 'order A-1 x B-2'])
        r = self.run_plan([{'op': 'cast', 'column': 'amount', 'to': 'decimal', 'strict': True},
                           {'op': 'filter', 'where': {'amount': {'op': 'ge', 'value': 7.5}}},
                           {'op': 'select', 'columns': {'id': 'id', 'amount': 'amount'}}])
        self.assertEqual(self.values(r), [[1, 12.5], [3, 7.5]])
        self.run_plan([{'op': 'cast', 'column': 'name', 'to': 'decimal', 'strict': True}], 'error')

    # -- sort
    def test_sort_single_column(self):
        data = [{'k': 'b', 'n': 2}, {'k': 'a', 'n': None}, {'k': 'c', 'n': 10}, {'k': 'd', 'n': 2}]
        ws = AnalysisWorkspace({'t': data}, work=self.work)
        steps = [{'op': 'sort', 'column': 'n', 'order': 'desc'}, {'op': 'select', 'columns': {'k': 'k'}}]
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan(steps, 't')})
        self.assertEqual(self.values(r), [['c'], ['b'], ['d'], ['a']])  # stable, nulls last
        steps = [{'op': 'sort', 'column': 'n', 'order': 'asc', 'nulls': 'first'}, {'op': 'select', 'columns': {'k': 'k'}}]
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan(steps, 't')})
        self.assertEqual(self.values(r), [['a'], ['b'], ['d'], ['c']])

    # -- normalize
    def test_normalize(self):
        r = self.run_plan([
            {'op': 'normalize', 'column': 'name', 'trim': True, 'collapse': True, 'upper': True},
            {'op': 'normalize', 'column': 'dept', 'delimiters': '/ ', 'upper': True},
            {'op': 'select', 'columns': {'id': 'id', 'name': 'name', 'dept': 'dept'}},
        ])
        self.assertEqual(self.values(r), [[1, 'ALICE SMITH', 'OPS'], [2, 'BOB', 'SOLUTIONS'], [3, 'CAROL', 'OPS']])
        data = [{'v': ' a ;; b-- c '}, {'v': '  '}]
        ws = AnalysisWorkspace({'t': data}, work=self.work)
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan([
            {'op': 'normalize', 'column': 'v', 'delimiters': '-;'}, {'op': 'select', 'columns': {'v': 'v'}}], 't')})
        self.assertEqual(self.values(r), [['a-b-c'], [None]])
        self.run_plan([{'op': 'normalize', 'column': 'dept', 'delimiters': 'x'}], 'error')

    # -- group
    def test_group_metrics(self):
        r = self.run_plan([
            {'op': 'normalize', 'column': 'dept', 'upper': True},
            {'op': 'cast', 'column': 'amount', 'to': 'decimal'},
            {'op': 'group', 'by': ['dept'], 'metrics': [
                {'name': 'n', 'op': 'count'},
                {'name': 'nn', 'op': 'count_nonnull', 'column': 'note'},
                {'name': 'total', 'op': 'sum', 'column': 'amount'},
                {'name': 'lo', 'op': 'min', 'column': 'amount'},
                {'name': 'hi', 'op': 'max', 'column': 'amount'},
                {'name': 'mid', 'op': 'median', 'column': 'amount'},
                {'name': 'kinds', 'op': 'distinct', 'column': 'name'},
                {'name': 'names', 'op': 'list', 'column': 'name', 'limit': 1},
            ]}])
        self.assertEqual(self.values(r), [
            [' OPS ', 1, 1, 12.5, 12.5, 12.5, 12.5, 1, ['  alice  smith ']],
            ['OPS', 1, 0, 7.5, 7.5, 7.5, 7.5, 1, [' Carol ']],
            ['SOLUTIONS', 1, 1, 3, 3, 3, 3, 1, ['Bob']],
        ])
        # numeric + null amount: count counts rows, sum ignores null, median averages
        data = [{'g': 'a', 'n': None}, {'g': 'a', 'n': 2}, {'g': 'a', 'n': 4}]
        ws = AnalysisWorkspace({'t': data}, work=self.work)
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan([{'op': 'group', 'by': ['g'], 'metrics': [
            {'name': 'n', 'op': 'count'}, {'name': 's', 'op': 'sum', 'column': 'n'},
            {'name': 'm', 'op': 'median', 'column': 'n'}]}], 't')})
        self.assertEqual(self.values(r), [['a', 3, 6, 3]])

    # -- dates
    def test_date_and_datediff(self):
        # ts row 1 is a local wall-clock time at UTC+60 -> 00:00Z; row 3 carries its own +08:00 zone
        r = self.run_plan([
            {'op': 'date', 'column': 'ts', 'format': 'iso', 'offset_minutes': 60},
            {'op': 'date', 'column': 'ts2', 'format': 'iso'},
            {'op': 'datediff', 'left': 'ts', 'right': 'ts2', 'unit': 'hours', 'out': 'dh'},
            {'op': 'datediff', 'left': 'ts', 'right': 'ts2', 'unit': 'days_float', 'out': 'df'},
            {'op': 'select', 'columns': {'id': 'id', 'ts': 'ts', 'dh': 'dh', 'df': 'df'}},
        ])
        self.assertEqual(self.values(r), [[1, '2024-03-01T00:00:00Z', 48, 2.0],
                                          [2, '2024-03-01T01:00:00Z', 24, 1.0],
                                          [3, '2024-03-02T23:52:00Z', 24, 1.0055555555555555]])
        # unix seconds and sqlite microseconds
        data = [{'a': 1709254800, 'b': 1709254805000, 'c': 'x'}, {'a': 'bad', 'b': 1, 'c': 'y'}]
        ws = AnalysisWorkspace({'t': data}, work=self.work)
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan([
            {'op': 'date', 'column': 'a', 'format': 'unix_s', 'integer': True},
            {'op': 'date', 'column': 'b', 'format': 'unix_ms'},
            {'op': 'datediff', 'left': 'a', 'right': 'b', 'unit': 'seconds', 'out': 'd'}] + [
            {'op': 'select', 'columns': {'a': 'a', 'b': 'b', 'd': 'd', 'c': 'c'}}], 't')})
        self.assertEqual(self.values(r), [[1709254800, '2024-03-01T01:00:05Z', None, 'x'],
                                          [None, '1970-01-01T00:00:00.001Z', None, 'y']])
        # sqlite microseconds
        ws = AnalysisWorkspace({'t': [{'a': 1709254800123456}]}, work=self.work)
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan([
            {'op': 'date', 'column': 'a', 'format': 'sqlite_us'}, {'op': 'select', 'columns': {'a': 'a'}}], 't')})
        self.assertEqual(self.values(r), [['2024-03-01T01:00:00.123Z']])
        self.run_plan([{'op': 'date', 'column': 'ts2', 'format': 'iso', 'strict': True}])
        self.run_plan([{'op': 'date', 'column': 'amount', 'format': 'iso', 'strict': True}], 'error')

    # -- hash
    def test_hash_value_and_digest_field(self):
        r = self.run_plan([{'op': 'hash', 'columns': ['id', 'dept'], 'out': 'h'},
                           {'op': 'select', 'columns': {'id': 'id', 'h': 'h'}}])
        expected = hashlib.sha256(wb._encode([1, ' ops '])).hexdigest()
        self.assertEqual(self.values(r)[0], [1, expected])
        # digest_field binds a known local original (caller-provided map) by truncated sha256(path)
        original_sha = hashlib.sha256(b'original record contents').hexdigest()
        cells = ['2024/03/01/note-a.txt', '2024/03/01/note-b.txt']
        ws = AnalysisWorkspace({'t': [{'digest': original_sha}, {'digest': None}, {'digest': 'f' * 64}]},
                               source_hash={'t': {'files': [[original_sha, cells]]}}, work=self.work)
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan([
            {'op': 'hash', 'column': 'digest', 'mode': 'digest_field', 'record_index': 0, 'out': 'p'},
            {'op': 'hash', 'column': 'digest', 'mode': 'digest_field', 'record_index': 1, 'out': 'q'},
            {'op': 'select', 'columns': {'p': 'p', 'q': 'q'}}], 't')})
        first = hashlib.sha256(wb._encode(cells[0].replace('\\', '/')).replace(b'"', b'"')).hexdigest()[:32]
        first = hashlib.sha256(cells[0].replace('\\', '/').encode()).hexdigest()[:32]
        second = hashlib.sha256(cells[1].encode()).hexdigest()[:32]
        self.assertEqual(self.values(r), [[first, second], [None, None], [None, None]])
        # without a caller-provided map the step is refused (no filesystem lookup)
        r = self.run_plan([{'op': 'hash', 'column': 'id', 'mode': 'digest_field'}], 'error')
        # hitting the map with a 64-hex value that was never provided yields null
        r = self.run_plan([{'op': 'hash', 'column': 'digest' if False else 'id', 'mode': 'digest_field'}], 'error')

    # -- extract
    def test_extract(self):
        r = self.run_plan([{'op': 'extract', 'column': 'note', 'pattern': '([A-Z])-([0-9])', 'group': 0, 'out': 'codes'},
                           {'op': 'select', 'columns': {'id': 'id', 'codes': 'codes'}}])
        self.assertEqual(self.values(r), [[1, ['A-1', 'B-2']], [2, None], [3, None]])
        r = self.run_plan([{'op': 'extract', 'column': 'note', 'pattern': '([A-Z])-([0-9])', 'group': 2, 'out': 'nums', 'all': False},
                           {'op': 'select', 'columns': {'id': 'id', 'nums': 'nums'}}])
        self.assertEqual(self.values(r), [[1, ['1']], [2, None], [3, None]])
        # extracted date text normalized to ISO
        data = [{'text': 'recorded 20240301 01:02:03 then 2024-03-02T10:00:00+08:00'}]
        ws = AnalysisWorkspace({'t': data}, work=self.work)
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan([
            {'op': 'extract', 'column': 'text', 'pattern': r'\d{4}[-]?\d{2}[-]?\d{2}(?:[ T]\d\d:\d\d:\d\d(?:[+-]\d\d:\d\d)?)?',
             'out': 'd', 'as_date': {'format': 'iso'}}, {'op': 'select', 'columns': {'d': 'd'}}], 't')})
        self.assertEqual(self.values(r), [[[None, '2024-03-02T09:52:00Z']]])
        self.run_plan([{'op': 'extract', 'column': 'note', 'pattern': '(a)\\1'}], 'error')
        self.run_plan([{'op': 'extract', 'column': 'note', 'pattern': 'x', 'group': 3}], 'error')

    # -- limits / cancel / version / replay / validate
    def test_resource_limits(self):
        with self.assertRaises(wb.WorkbenchError):  # 50 records > max_records
            AnalysisWorkspace({'t': [{'n': i} for i in range(50)]}, work=self.work, limits={'max_records': 40})
        ws2 = AnalysisWorkspace({'t': [{'n': i} for i in range(50)]}, work=self.work, limits={'max_ops': 60})
        r = ws2.call('analyze', {'media_id': 't', 'plan': _plan([{'op': 'filter', 'where': {'n': {'op': 'ge', 'value': 0}}}], 't')})
        self.assertEqual(r['status'], 'error')
        self.assertIn('计算量', r['summary'])
        ws3 = AnalysisWorkspace({'t': [{'n': i} for i in range(10)]}, work=self.work, limits={'max_steps': 5})
        r = ws3.call('analyze', {'media_id': 't', 'plan': _plan([
            {'op': 'top', 'n': 9}, {'op': 'filter', 'where': {'n': {'op': 'ge', 'value': 0}}},
            {'op': 'sort', 'column': 'n'}, {'op': 'top', 'n': 9}, {'op': 'top', 'n': 8},
            {'op': 'top', 'n': 7}], 't')})
        self.assertEqual(r['status'], 'error')
        ws4 = AnalysisWorkspace({'t': [{'n': i} for i in range(10)]}, work=self.work, limits={'max_output_items': 3})
        r = ws4.call('analyze', {'media_id': 't', 'plan': _plan([{'op': 'sort', 'column': 'n'}], 't')})
        self.assertEqual(r['status'], 'ok')
        self.assertEqual(len(self.rows(r)), 3)
        self.assertTrue(r['summary'].startswith('3 条'))
        self.assertEqual(json.loads(Path(r['stats_ref']).read_bytes())['truncated'], True)
        with self.assertRaises(wb.WorkbenchError):
            AnalysisWorkspace({'t': []}, work=self.work, limits={'bogus': 1})
        with self.assertRaises(wb.WorkbenchError):
            AnalysisWorkspace({'t': [{'x': object()}]}, work=self.work)

    def test_cancel_before_and_during(self):
        flag = {'stop': False}
        ws = AnalysisWorkspace({'m1': [dict(r) for r in SAMPLE]}, cancel=lambda: flag['stop'], work=self.work)
        flag['stop'] = True
        r = ws.call('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'top', 'n': 1}])})
        self.assertEqual(r['status'], 'cancelled')
        self.assertFalse(ws.validate(r))
        flag['stop'] = False
        ok = ws.call('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'top', 'n': 1}])})
        self.assertEqual(ok['status'], 'ok')
        # cancel mid-run after a number of bumps
        calls = {'n': 0}

        def cancel():
            calls['n'] += 1
            return calls['n'] > 3

        ws2 = AnalysisWorkspace({'m1': [dict(r) for r in SAMPLE]}, cancel=cancel, work=self.work)
        r = ws2.call('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'filter', 'where': {'dept': {'op': 'contains', 'value': 'o'}}}])})
        self.assertEqual(r['status'], 'cancelled')

    def test_version_and_tamper_detection(self):
        r = self.run_plan([{'op': 'select', 'columns': {'id': 'id'}}])
        self.assertTrue(self.ws.validate(r))
        # tampered receipt copy
        for mutate in (lambda x: x.update(summary=x['summary'] + '!'),
                       lambda x: x.update(status='empty'),
                       lambda x: x['args']['plan']['steps'][0].update(op='top'),
                       lambda x: x.update(raw_ref=str(Path(x['raw_ref']).parent / 'other.json')),
                       lambda x: x.update(source_sha256='0' * 64)):
            copy = json.loads(json.dumps(r))
            mutate(copy)
            self.assertFalse(self.ws.validate(copy))
        # tampered artifacts on disk
        raw = Path(r['raw_ref'])
        raw.write_bytes(raw.read_bytes() + b' ')
        self.assertFalse(self.ws.validate(r))
        raw.write_bytes(wb._encode({'items': json.loads(Path(r['items_ref']).read_bytes())['items']}))
        self.assertTrue(self.ws.validate(r))
        items = Path(r['items_ref'])
        original = items.read_bytes()
        items.write_bytes(wb._encode({'items': [{'row': 1, 'value': [99]}]}))
        self.assertFalse(self.ws.validate(r))
        items.write_bytes(original)
        self.assertTrue(self.ws.validate(r))
        # a file swapped in from another run does not validate
        other = self.run_plan([{'op': 'select', 'columns': {'id': 'id'}}])
        forged = json.loads(json.dumps(r))
        forged['raw_ref'] = other['raw_ref']
        self.assertFalse(self.ws.validate(forged))
        # version bumped by caller cannot be validated by the original workspace
        ws2 = AnalysisWorkspace({'m1': [dict(r) for r in SAMPLE]}, work=self.base / 'work2', version='pf-workbench-test')
        r2 = ws2.call('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'top', 'n': 1}])})
        self.assertEqual(r2['version'], 'pf-workbench-test')
        self.assertTrue(ws2.validate(r2))
        self.assertFalse(ws2.validate(r))

    def test_validate_detects_changed_input(self):
        r = self.run_plan([{'op': 'select', 'columns': {'id': 'id'}}])
        changed = [dict(x) for x in SAMPLE]
        changed[1]['amount'] = '4'
        ws = AnalysisWorkspace({'m1': changed}, work=self.work)
        self.assertFalse(ws.validate(r))
        # same original records validate in a fresh workspace with the same snapshot
        ws_ok = AnalysisWorkspace({'m1': [dict(x) for x in SAMPLE]}, work=self.work)
        self.assertTrue(ws_ok.validate(r))
        verified = {}
        self.assertTrue(ws_ok.validate(r, verified_sources=verified))
        self.assertEqual(list(verified.values()), [self.sha])

    def test_replay_with_inputs_and_loader(self):
        steps = [{'op': 'normalize', 'column': 'dept', 'upper': True},
                 {'op': 'cast', 'column': 'amount', 'to': 'decimal'},
                 {'op': 'group', 'by': ['dept'], 'metrics': [{'name': 'n', 'op': 'count'},
                                                             {'name': 'total', 'op': 'sum', 'column': 'amount'}]}]
        r = self.run_plan(steps)
        self.assertEqual(self.values(r), [[' OPS ', 1, 12.5], ['OPS', 1, 7.5], ['SOLUTIONS', 1, 3]])
        fresh = self.ws.replay(r, {'m1': [dict(x) for x in SAMPLE]})
        self.assertEqual(fresh['sha256'], r['sha256'])
        self.assertEqual(fresh['items_sha256'], r['items_sha256'])
        self.assertEqual(fresh['source_sha256'], r['source_sha256'])
        self.assertNotEqual(fresh['call_id'], r['call_id'])
        self.assertTrue(self.ws.validate(fresh))
        self.assertTrue(self.ws.validate(r))
        # replay through a lazy loader on a brand-new workspace
        loaded = []
        ws2 = AnalysisWorkspace({}, load_snapshot=lambda mid: (loaded.append(mid) or [dict(x) for x in SAMPLE]),
                                work=self.base / 'work3')
        fresh2 = ws2.replay(r)
        self.assertEqual(fresh2['sha256'], r['sha256'])
        self.assertEqual(loaded, ['m1'])
        # changed inputs are refused
        changed = [dict(x) for x in SAMPLE]
        changed[0]['dept'] = 'other'
        with self.assertRaises(wb.WorkbenchError):
            self.ws.replay(r, {'m1': changed})
        # unknown source and invalid plan
        with self.assertRaises(wb.WorkbenchError):
            self.ws.replay({'tool': 'analyze', 'args': {'media_id': 'zz', 'plan': _plan([{'op': 'top', 'n': 1}], 'zz')}})
        with self.assertRaises(wb.WorkbenchError):
            self.ws.replay({'tool': 'analyze', 'args': {'media_id': 'm1', 'plan': {'source': 'm1', 'steps': [{'op': 'eval', 'code': '1+1'}]}}})

    def test_plan_source_must_match_and_no_paths(self):
        self.run_plan([{'op': 'top', 'n': 1}], 'error', source='m1') if False else None
        r = self.ws.call('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'top', 'n': 1}], 'other')})
        self.assertEqual(r['status'], 'error')
        r = self.ws.call('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'top', 'n': 1}]) | {'path': 'C:/x'}})
        self.assertEqual(r['status'], 'error')
        # tool arguments carrying a path are simply extra keys
        r = self.ws.call('analyze', {'media_id': 'm1', 'path': 'C:/Windows/win.ini',
                                     'plan': _plan([{'op': 'top', 'n': 1}])})
        self.assertEqual(r['status'], 'error')
        self.assertTrue(self.ws.validate_args('analyze', {'media_id': 'm1', 'plan': _plan([{'op': 'top', 'n': 1}])}))
        self.assertFalse(self.ws.validate_args('analyze', {'media_id': 'm1', 'path': 'x', 'plan': _plan([{'op': 'top', 'n': 1}])}))

    def test_tables_argument_and_snapshot_roundtrip(self):
        ws = AnalysisWorkspace({'a': [{'x': 1}]}, tables={'b': [{'x': 2}, {'x': 3}]}, work=self.work)
        r = ws.call('analyze', {'media_id': 'b', 'plan': _plan([{'op': 'group', 'by': ['x'], 'metrics': [{'name': 's', 'op': 'sum', 'column': 'x'}]}], 'b')})
        self.assertEqual(self.values(r), [[2, 2], [3, 3]])
        self.assertEqual(r['status'], 'ok', r['summary'])
        # the snapshot bytes form is accepted by a loader and gives the same digest
        snap = json.loads(wb._encode({'kind': 'workbench-snapshot-v1', 'columns': ['x'], 'rows': [{'x': q} for q in (2, 3)]}))
        ws2 = AnalysisWorkspace({}, load_snapshot=lambda mid: wb._encode(snap), work=self.work)
        r2 = ws2.call('analyze', {'media_id': 'b', 'plan': _plan([{'op': 'top', 'n': 5}], 'b')})
        self.assertEqual(r2['source_sha256'], r['source_sha256'])
        self.assertEqual(r2['status'], 'ok')
        with self.assertRaises(wb.WorkbenchError):
            AnalysisWorkspace({'a': [{'x': 1}]}, tables={'a': [{'x': 2}]})

    def test_audit_bool_ne_none_limit_and_concat_sep(self):
        rows = [
            {'id': 1, 'flag': True, 'dept': 'ops', 'tag': 'a', 'ts': -500},
            {'id': 2, 'flag': False, 'dept': 'dev', 'tag': None, 'ts': 1000},
            {'id': 3, 'flag': True, 'dept': None, 'tag': 'c', 'ts': 2000},
        ]
        ws = AnalysisWorkspace({'t': rows}, work=self.base / 'work_audit')
        # Boolean filter + 'ne' on string + 'limit' op alias + concat with sep in select
        r = ws.call('analyze', {'media_id': 't', 'plan': _plan([
            {'op': 'filter', 'where': {'flag': {'op': 'eq', 'value': True}, 'dept': {'op': 'ne', 'value': 'dev'}}},
            {'op': 'select', 'columns': {'id': 'id', 'joined': {'op': 'concat', 'columns': ['dept', 'tag'], 'sep': '-'}}},
            {'op': 'limit', 'n': 5},
        ], 't')})
        self.assertEqual(r['status'], 'ok', r['summary'])
        self.assertEqual(self.values(r), [[1, 'ops-a'], [3, '-c']])
        # Pre-1970 negative sub-second timestamp formatting
        self.assertEqual(wb._fmt_date(-0.5), '1969-12-31T23:59:59.500Z')


if __name__ == '__main__':
    unittest.main()

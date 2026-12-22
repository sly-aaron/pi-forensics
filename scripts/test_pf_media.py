"""Independent synthetic tests: python -I scripts/test_pf_media.py"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


sys.dont_write_bytecode = True
MODULE = Path(__file__).resolve().parents[1] / 'ctl' / 'pf_media.py'
SPEC = importlib.util.spec_from_file_location('pf_media', MODULE)
media = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(media)
MediaService = media.MediaService


class MediaTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root, self.work = self.base / 'records', self.base / 'work'
        self.root.mkdir()
        self.service = MediaService(self.root, self.work)

    def add(self, rel, data):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return next(row['id'] for row in self.service.catalog() if row['path'] == rel)

    def check(self, receipt, status='ok'):
        self.assertEqual(receipt['status'], status, receipt)
        path = Path(receipt['raw_ref'])
        self.assertTrue(path.is_absolute() and path.is_relative_to(self.work))
        self.assertEqual(receipt['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(receipt, json.loads((path.parent / 'receipt.json').read_bytes()))
        self.assertIsInstance(receipt['summary'], str)
        self.assertTrue({'source_sha256', 'media_id', 'locator', 'args', 'call_id', 'tool'} <= receipt.keys())
        self.assertEqual(self.service.validate(receipt), status in ('ok', 'empty'))
        return json.loads(path.read_bytes()).get('items')

    def call(self, tool, mid, status='ok', **args):
        return self.check(self.service.call(tool, dict(media_id=mid, **args)), status)

    def indexes(self):
        return list(self.work.rglob('*.idx'))

    def test_catalog_and_streaming_digest(self):
        self.assertEqual(self.service.catalog(), [])
        payload = b'\x00\xff' * 300000
        mid = self.add('sub/样本.bin', payload)
        same = self.add('a.bin', payload)
        self.assertNotEqual(mid, same)
        self.assertEqual(self.service.catalog(), [
            {'id': same, 'path': 'a.bin', 'size': len(payload)},
            {'id': mid, 'path': 'sub/样本.bin', 'size': len(payload)}])
        self.assertEqual(MediaService(self.root, self.work).catalog(), self.service.catalog())
        self.assertEqual(self.call('file_stat', mid)[0]['size'], len(payload))
        for tool in ('file_hash', 'sha256'):
            r = self.service.call(tool, {'media_id': mid})
            digest = hashlib.sha256(payload).hexdigest()
            self.assertEqual(self.check(r), [{'sha256': digest}])
            self.assertIn(digest, r['summary'])
            self.assertEqual(r['source_sha256'], digest)
            self.assertEqual(r['locator'], 'sub/样本.bin')
        self.call('read_lines', mid, 'error')
        self.assertEqual((self.root / 'sub/样本.bin').read_bytes(), payload)
        self.assertEqual(len(self.service.catalog()), 2)
        self.assertFalse(self.indexes())

    def test_text_and_literal_search(self):
        mid = self.add('a.log', '\ufeff中文\r\n.*\n\n.*end')
        self.assertEqual(self.call('read_lines', mid, limit=1), [{'line': 1, 'value': '中文'}])
        self.assertEqual(self.call('read_lines', mid, start=3, limit=1), [{'line': 3, 'value': ''}])
        r = self.service.call('search', {'media_id': mid, 'query': '.*'})
        self.assertEqual(r['locator'], 'a.log#line=2,4')
        self.assertEqual([x['line'] for x in self.check(r)], [2, 4])
        self.assertEqual(self.call('search', mid, 'empty', query='END'), [])
        self.call('read_lines', mid, 'empty', start=5)
        self.assertEqual(len(self.indexes()), 1)
        self.call('read_lines', self.add('zero.txt', ''), 'empty')

    def test_large_sparse_seek_and_literal_search(self):
        rows = 1_100_000
        payload = b'example\n' * rows + '中文.*\r\n\rfinal'.encode()
        mid = self.add('large.log', payload)
        r = self.service.call('read_lines', {'media_id': mid, 'start': rows + 1})
        self.assertEqual(self.check(r), [{'line': rows + 1, 'value': '中文.*'},
                                         {'line': rows + 2, 'value': ''},
                                         {'line': rows + 3, 'value': 'final'}])
        self.assertEqual(r['source_sha256'], hashlib.sha256(payload).hexdigest())
        self.assertEqual(r['locator'], 'large.log#line=1100001,1100002,1100003')
        index, = self.indexes()
        self.assertLess(index.stat().st_size, 4096)
        with patch.object(media, '_line_boundary', side_effect=AssertionError('rebuilt')):
            self.service = MediaService(self.root, self.work)
            self.assertEqual(self.call('search', mid, query='.*', start=rows),
                             [{'line': rows + 1, 'value': '中文.*'}])
            self.call('search', mid, 'empty', query='.*', start=rows + 2)
            self.call('read_lines', mid, 'empty', start=rows + 4)
        self.assertEqual((self.root / 'large.log').read_bytes(), payload)
        index.write_bytes(b'damaged')
        self.call('read_lines', mid, 'error')
        self.assertEqual(index.read_bytes(), b'damaged')

    def test_large_cancel_resume_and_same_stat_change(self):
        payload = b'old\n' + b'example\n' * 1_050_000
        mid = self.add('resume.txt', payload)
        with patch.object(media, '_line_boundary', wraps=media._line_boundary) as build:
            self.service.cancelled = lambda: build.call_count >= 5
            self.call('read_lines', mid, 'cancelled')
            self.assertFalse(self.indexes())
            self.service = MediaService(self.root, self.work)
            r = self.service.call('read_lines', {'media_id': mid, 'limit': 1})
            self.assertEqual(self.check(r), [{'line': 1, 'value': 'old'}])
            self.assertEqual(build.call_count, (len(payload) + media._CHUNK - 1) // media._CHUNK)
        path = self.root / 'resume.txt'
        info = path.stat()
        with path.open('r+b') as stream:
            stream.write(b'a\nb\n')
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertFalse(self.service.validate(r))
        self.assertEqual(self.call('read_lines', mid, start=1_050_002),
                         [{'line': 1_050_002, 'value': 'example'}])
        self.assertEqual(len(self.indexes()), 2)

    def test_large_boundaries_and_oversized_line(self):
        chunk = media._CHUNK
        first = b'\xef\xbb\xbf' + b'x' * (chunk - 4) + b'\r'
        second = b'\n' + b'y' * (chunk - 2) + '中'.encode() + b'!\rnext\n'
        payload = first + second + b'z' * media._MAX_BYTES + b'\nlast\r\n'
        mid = self.add('mixed.txt', payload)
        self.assertEqual(self.call('read_lines', mid, limit=1)[0]['value'], 'x' * (chunk - 4))
        self.assertEqual(self.call('search', mid, query='中!', start=2),
                         [{'line': 2, 'value': 'y' * (chunk - 2) + '中!'}])
        self.assertEqual(self.call('read_lines', mid, start=3, limit=1), [{'line': 3, 'value': 'next'}])
        self.call('read_lines', mid, 'error', start=4)
        self.call('search', mid, 'error', query='zzz')
        self.assertEqual(self.call('search', mid, query='last'), [{'line': 5, 'value': 'last'}])
        self.call('read_lines', mid, 'empty', start=6)

    def test_large_bounded_reads_and_search_cancellation(self):
        mid = self.add('bounded.log', b'abc\n' * (media._MAX_BYTES // 4 + 1))
        original = Path.open
        reads = []

        def guarded(path, *args, **kwargs):
            stream = original(path, *args, **kwargs)
            if path == self.root / 'bounded.log':
                self.assertEqual(args, ('rb',))
                read = stream.read

                def bounded(length=-1):
                    self.assertTrue(0 < length <= media._CHUNK)
                    reads.append(length)
                    return read(length)
                stream.read = bounded
            return stream

        with patch.object(Path, 'open', guarded):
            self.service.cancelled = lambda: sum(reads) > media._MAX_BYTES + 4
            self.call('search', mid, 'cancelled', query='absent')
            self.assertEqual(len(self.indexes()), 1)
            self.service.cancelled = lambda: False
            self.assertEqual(self.call('read_lines', mid, start=2_097_153), [{'line': 2_097_153, 'value': 'abc'}])

    def test_large_invalid_tail_and_structured_cap(self):
        data = b'ok\n' + b'a' * media._MAX_BYTES
        for rel, tail in [('bad.log', b'\xe4'), ('nul.txt', b'\x00'), ('big.csv', b'\n')]:
            self.call('search', self.add(rel, data + tail), 'error', query='ok', limit=1)
        self.assertFalse(self.indexes())

    def test_validate_batch_only_reuses_source(self):
        mid = self.add('batch.txt', 'one\ntwo')
        a, b = [self.service.call('read_lines', {'media_id': mid, 'start': n}) for n in (1, 2)]
        batch = {}
        with patch.object(media, '_read', wraps=media._read) as read:
            self.assertTrue(self.service.validate(a, batch))
            self.assertTrue(self.service.validate(b, batch))
            self.assertTrue(self.service.validate(b))
            self.assertEqual(sum(c.args[0] == self.root / 'batch.txt' for c in read.call_args_list), 2)
        Path(b['raw_ref']).write_bytes(b'changed')
        self.assertFalse(self.service.validate(b, batch))
        (self.root / 'batch.txt').write_bytes(b'changed size')
        self.assertFalse(self.service.validate(a, batch))

    def test_csv_and_json(self):
        mid = self.add('表.csv', 'id,note\r\n1,"一,二\r\n三"\r\n2,四\r\n')
        self.assertEqual(self.call('read_csv', mid, start=2, limit=1),
                         [{'row': 2, 'value': ['1', '一,二\r\n三']}])
        self.assertEqual(self.call('search', mid, query='四')[0]['row'], 3)
        mid = self.add('a.json', ' [ \n{"a":[1,2]}, true, 3, null ] \n')
        self.assertEqual([r['value'] for r in self.call('read_json', mid)], [{'a': [1, 2]}, True, 3, None])
        self.assertEqual(self.call('search', mid, query='true')[0]['record'], 2)
        self.call('read_json', self.add('b.json', '[]'), 'empty')
        self.assertEqual(self.call('read_json', self.add('c.json', '{"key":"v"}'))[0]['value'], {'key': 'v'})
        mid = self.add('d.ndjson', '{"x":1}\n\n  [3,4]\n')
        self.assertEqual(self.call('read_json', mid, start=2), [{'record': 2, 'value': [3, 4]}])

    def test_gateway_and_invalid_records(self):
        mid = self.add('a.log', 'demo')
        self.assertIn('sha256', json.loads(json.dumps(self.service.tools)))
        self.service.tools['extra'] = {}
        for tool, args in [('extra', {}), ('search', {}), ('search', {'query': ''}),
                           ('read_lines', {'path': 'a.log'}), ('read_lines', {'start': True}),
                           ('read_lines', {'limit': 101}), ('read_csv', {}), ('search', {'query': []})]:
            self.call(tool, mid, 'error', **args)
        self.call('file_stat', '../a.log', 'error')
        self.check(self.service.call('sha256', None), 'error')
        for rel, text in [('bad.csv', '"unfinished'), ('a.txt', b'\xff'), ('nul.txt', b'a\x00'),
                          ('a.json', '[1,]'), ('b.json', '[1]x'), ('c.json', '{"a":1,"a":2}'),
                          ('d.jsonl', '{}\nnot json')]:
            self.call('search', self.add(rel, text), 'error', query='abc')
        self.assertFalse(self.indexes())

    def test_misc_info_real_png(self):
        from io import BytesIO
        from PIL import Image

        with BytesIO() as stream:
            Image.new('RGB', (17, 9), 'blue').save(stream, format='PNG')
            mid = self.add('synthetic.png', stream.getvalue())
        with patch.object(sys, 'path', [str(MODULE.parent), *sys.path]):
            self.assertEqual(self.call('misc_info', mid), [{'format': 'PNG', 'width': 17, 'height': 9}])

    def test_validate_args_is_pure_and_shared(self):
        base = {'media_id': 'not-in-catalog'}
        valid = [('analyze', dict(base, plan={'op': 'count'})),
                 ('analyze', dict(base, plan={'op': 'project', 'field': '金额', 'where': {'ok': False}})),
                 ('read_csv', dict(base, limit=100)), ('search', dict(base, query='单')),
                 ('file_hash', base), ('misc_info', base)]
        with patch.object(self.service, '_source', side_effect=AssertionError('resolved ID')):
            for tool, args in valid:
                self.assertIsNone(self.service.validate_args(tool, args))
                self.assertIsNone(media.validate_args(tool, args))
        self.assertFalse(list(self.work.iterdir()))
        self.assertIn('plan', self.service.tools['analyze']['parameters']['required'])
        self.service.tools['analyze']['parameters']['properties']['plan']['properties']['op']['enum'].append('run')
        bad = [('other', base), ('file_stat', None), ('read_csv', dict(base, start=True)),
               ('read_json', dict(base, limit=101)), ('search', dict(base, query='')),
               ('sha256', dict(base, path='x')), ('analyze', dict(base, sql='select 1'))]
        for plan in [None, [], {}, {'op': 'run'}, {'op': 'sum'}, {'op': 'project', 'field': ' '},
                     {'op': 'count', 'table': 'bad;select'}, {'op': 'count', 'code': 'anything'},
                     {'op': 'count', 'where': {'x': [1]}}, {'op': 'count', 'where': {'x': {'eq': 1}}},
                     {'op': 'count', 'where': {'x': float('nan')}}, {'op': 'max', 'field': 'x'*129},
                     {'op': 'count', 'where': {str(i): i for i in range(9)}}]:
            bad.append(('analyze', dict(base, plan=plan)))
        for tool, args in bad:
            with self.subTest(tool=tool, args=args), self.assertRaises(ValueError) as err:
                self.service.validate_args(tool, args)
            self.assertLess(len(str(err.exception)), 120)
            r = self.service.call(tool, args)
            self.check(r, 'error')
            self.assertEqual(r['summary'], str(err.exception))
            self.assertEqual(r['args'], {})

    def test_analyze_formats_and_operations(self):
        rows = [{'unit': 'A', 'amount': 0.1}, {'unit': 'A', 'amount': 0.2}, {'unit': 'B', 'amount': 10}]
        for path, payload in [('d.CSV', '\ufeffunit,amount,note\r\nA,0.1,"x\ny"\r\nA,0.2,z\r\nB,10,x'),
                              ('d.json', json.dumps(rows)),
                              ('d.ndjson', '\n\n'.join(map(json.dumps, rows)))]:
            mid = self.add(path, payload)
            for op, expected in [('min', 0.1), ('max', 0.2), ('sum', 0.3), ('count', 2)]:
                plan = {'op': op, 'field': 'amount', 'where': {'unit': 'A'}}
                self.assertEqual(self.call('analyze', mid, plan=plan), [{'value': expected}])
            self.assertEqual(self.call('analyze', mid, plan={'op': 'count'}), [{'value': 3}])
            plan = {'op': 'project', 'field': 'unit'}
            self.call('analyze', mid, 'error', plan=plan)
            self.assertEqual(self.call('analyze', mid, plan=dict(plan, where={'unit': 'A'})), [{'value': 'A'}])
            self.assertEqual(self.call('analyze', mid, 'empty', plan=dict(plan, where={'unit': 'C'})), [])
            self.assertEqual(self.call('analyze', mid, plan={'op': 'count', 'where': {'unit': 'C'}}), [{'value': 0}])
        mid = self.add('single.json', '{"unit":"A","amount":42}')
        self.assertEqual(self.call('analyze', mid, plan={'op': 'project', 'field': 'amount'}), [{'value': 42}])
        mid = self.add('typed.jsonl', '{"a":true,"b":1}\n{"a":1,"b":null}\n')
        self.assertEqual(self.call('analyze', mid, plan={'op': 'count', 'field': 'b'}), [{'value': 1}])
        self.assertEqual(self.call('analyze', mid, plan={'op': 'count', 'where': {'a': 1}}), [{'value': 1}])
        self.call('analyze', mid, 'error', plan={'op': 'project', 'field': 'a'})

    def test_analysis_replay_and_integrity(self):
        payload = b'unit,amount\nA,21\nB,7\nA,21\n'
        mid = self.add('r.csv', payload)
        plan = {'op': 'sum', 'where': {'unit': 'A'}, 'field': 'amount'}
        r = self.service.call('analyze', {'media_id': mid, 'plan': plan})
        plan['where']['unit'] = 'B'
        self.assertEqual(self.check(r), [{'value': 42}])
        self.assertEqual(r['analysis'], {'scanned': 3, 'matched': 2, 'format': 'csv'})
        self.assertEqual(r['source_sha256'], hashlib.sha256(payload).hexdigest())
        self.assertEqual(r['locator'], 'r.csv')
        code = Path(r['code_ref'])
        self.assertEqual(code.parent, Path(r['raw_ref']).parent)
        saved = code.read_bytes()
        self.assertEqual(hashlib.sha256(saved).hexdigest(), r['code_sha256'])
        self.assertEqual(json.loads(saved), r['args']['plan'])
        self.service = MediaService(self.root, self.work)
        replay = self.service.call('analyze', {'media_id': mid, 'plan': json.loads(saved)})
        self.check(replay)
        self.assertEqual(replay['sha256'], r['sha256'])
        self.assertNotEqual(replay['call_id'], r['call_id'])
        batch = {}
        self.assertTrue(self.service.validate(r, batch))
        code.write_bytes(b'{}')
        self.assertFalse(self.service.validate(r, batch))
        code.write_bytes(saved)
        self.assertTrue(self.service.validate(r))
        (self.root / 'r.csv').write_bytes(payload.replace(b'21', b'22'))
        self.assertFalse(self.service.validate(r))

    def test_analysis_rejects_bad_or_partial_results(self):
        for file, text in [('x.txt', 'amount\n1'), ('a.csv', 'amount,amount\n1,2'),
                           ('b.csv', 'amount,x\n3,4\n5'), ('c.csv', 'amount\n1+2'),
                           ('d.csv', 'amount\nNaN'), ('e.csv', 'amount\n1e999999999'),
                           ('a.json', '[{"amount":2},]'), ('b.json', '[{"amount":false}]'),
                           ('c.json', '{"amount":1,"amount":2}'), ('d.json', '[{"amount":1},{}]'),
                           ('e.json', '{"amount":1e999}'), ('f.json', '{"amount":{}}'),
                           ('a.jsonl', '{"amount":2}\nno'), ('b.jsonl', 'x'*70000),
                           ('x.csv', b'x' * (media._MAX_BYTES + 1))]:
            with self.subTest(file=file):
                self.call('analyze', self.add(file, text), 'error', plan={'op': 'sum', 'field': 'amount'})
        mid = self.add('oversize.json', json.dumps({'x': 'a'*4097}))
        self.call('analyze', mid, 'error', plan={'op': 'project', 'field': 'x'})
        self.call('analyze', mid, 'error', plan={'op': 'count', 'table': 'events'})
        self.assertFalse(self.indexes())

    def test_analysis_limits_and_cancel(self):
        mid = self.add('many.json', '[' + ','.join(['{"n":1}'] * 20000) + ']')
        plan = {'op': 'sum', 'field': 'n'}
        with patch.object(media._analysis, 'MAX_ROWS', 100):
            self.call('analyze', mid, 'error', plan=plan)
        with patch.object(media._analysis, 'MAX_SECONDS', 0):
            self.call('analyze', mid, 'error', plan=plan)
        ticks = iter(range(1000))
        self.service.cancelled = lambda: next(ticks) > 25
        self.call('analyze', mid, 'cancelled', plan=plan)
        self.service.cancelled = lambda: False
        self.assertEqual(self.call('analyze', mid, plan=plan), [{'value': 20000}])

    @unittest.skipUnless(hasattr(sqlite3.Connection, 'deserialize') and sqlite3.sqlite_version_info >= (3, 37),
                         'SQLite snapshot API unavailable')
    def test_analysis_sqlite_snapshot(self):
        db = sqlite3.connect(':memory:')
        try:
            db.executescript('CREATE TABLE events(unit TEXT, amount INTEGER);'
                             "INSERT INTO events VALUES ('A',1),('B',8),('A',2);"
                             'CREATE VIEW indirect AS SELECT * FROM events;'
                             'CREATE TABLE derived(x, y AS (2*x));')
            payload = db.serialize()
        finally:
            db.close()
        mid = self.add('events.sqlite3', payload)
        plan = {'op': 'sum', 'table': 'events', 'field': 'amount', 'where': {'unit': 'A'}}
        self.assertEqual(self.call('analyze', mid, plan=plan), [{'value': 3}])
        for table in ('indirect', 'derived', 'sqlite_schema', 'unknown', 'events; DROP TABLE events'):
            self.call('analyze', mid, 'error', plan=dict(plan, table=table))
        self.call('analyze', mid, 'error', plan={'op': 'count'})
        self.call('analyze', mid, 'error', plan=dict(plan, sql='SELECT * FROM events'))
        self.call('analyze', mid, 'error', plan=dict(plan, field='amount + 1'))
        self.assertEqual((self.root / 'events.sqlite3').read_bytes(), payload)
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_validate_tampering_and_restart(self):
        mid = self.add('data.txt', 'one')
        r = self.service.call('read_lines', {'media_id': mid})
        self.check(r)
        self.assertTrue(MediaService(self.root, self.work).validate(json.loads(json.dumps(r))))
        for change in [{'summary': 'another'}, {'raw_ref': str(self.root / 'data.txt')},
                       {'locator': 'other'}, {'call_id': '../xx'}, {'args': {}}, {'source_sha256': '0' * 64}]:
            self.assertFalse(self.service.validate(dict(r, **change)))
        raw = Path(r['raw_ref'])
        raw.write_bytes(b'changed')
        self.assertFalse(self.service.validate(r))
        self.assertFalse(self.service.validate(dict(r, sha256=hashlib.sha256(b'changed').hexdigest())))
        raw.unlink()
        self.assertFalse(self.service.validate(r))
        self.assertFalse(self.service.validate(None))

    def test_distinct_files_and_same_size_version_change(self):
        a, b = self.add('one.txt', 'old'), self.add('two.txt', 'old')
        r = self.service.call('read_lines', {'media_id': a})
        self.check(r)
        self.call('read_lines', b)
        previous = {path: path.read_bytes() for path in self.indexes()}
        self.assertEqual(len(previous), 2)
        path = self.root / 'one.txt'
        info = path.stat()
        path.write_bytes(b'new')
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertFalse(self.service.validate(r))
        self.assertEqual(self.call('read_lines', a)[0]['value'], 'new')
        self.assertEqual(len(self.indexes()), 3)
        for path, data in previous.items():
            self.assertEqual(path.read_bytes(), data)
        (self.root / 'one.txt').unlink()
        self.call('sha256', a, 'error')

    def test_thread_single_build_and_disk_reuse(self):
        mid = self.add('events.txt', 'demo\n' * 200)
        services = [self.service, MediaService(self.root, self.work)]
        barrier = threading.Barrier(8, timeout=10)

        def read(i):
            barrier.wait()
            return services[i % 2].call('read_lines', {'media_id': mid, 'start': i + 1})

        with patch.object(MediaService, '_build_index', autospec=True, side_effect=MediaService._build_index) as build:
            with ThreadPoolExecutor(max_workers=8) as pool:
                calls = list(pool.map(read, range(8)))
            self.check(MediaService(self.root, self.work).call('search', {'media_id': mid, 'query': 'demo'}))
            self.assertEqual(build.call_count, 1)
        self.assertEqual(len({r['call_id'] for r in calls}), 8)
        self.assertEqual(len({r['raw_ref'] for r in calls}), 8)
        self.assertEqual(len(self.indexes()), 1)
        for i, r in enumerate(calls):
            self.assertEqual(self.check(r)[0]['line'], i + 1)

    def test_cancellation_mid_build_and_recovery(self):
        mid = self.add('events.txt', 'x\n' * 100)
        ticks = iter(range(1000))
        self.service.cancelled = lambda: next(ticks) > 12
        self.call('read_lines', mid, 'cancelled')
        self.assertFalse(self.indexes())
        self.service.cancelled = lambda: False
        self.call('read_lines', mid)
        self.service.cancelled = lambda: True
        self.call('sha256', mid, 'cancelled')

    def test_corrupt_index_is_not_replaced(self):
        mid = self.add('a.txt', 'demo')
        self.call('read_lines', mid)
        index, = self.indexes()
        index.write_bytes(b'damaged')
        self.call('read_lines', mid, 'error')
        self.assertEqual(index.read_bytes(), b'damaged')

    def test_disjoint_roots_and_hardlinks(self):
        for path in (self.base, self.root, self.root / 'new'):
            with self.assertRaises(ValueError):
                MediaService(self.root, path)
        self.assertFalse((self.root / 'new').exists())
        mid = self.add('a.log', 'x')
        os.link(self.root / 'a.log', self.base / 'other.log')
        self.call('read_lines', mid, 'error')
        self.assertEqual(self.service.catalog(), [])

    def test_symlink_substitution(self):
        mid = self.add('sub/one.txt', 'inside')
        outside = self.base / 'other'
        (self.root / 'sub').rename(outside)
        try:
            (self.root / 'sub').symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            if os.name != 'nt' or exc.winerror != 1314:
                raise
            # Creating a junction, unlike a Windows symlink, needs no elevation.
            import _winapi
            _winapi.CreateJunction(str(outside), str(self.root / 'sub'))
        self.call('read_lines', mid, 'error')
        self.assertEqual(self.service.catalog(), [])
        with self.assertRaises(ValueError):
            MediaService(self.root / 'sub', self.work)
        with self.assertRaises(ValueError):
            MediaService(self.root, self.root / 'sub')


class ProbeFormatTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name);self.root=self.base/'m';self.work=self.base/'w';self.root.mkdir()
        self.svc=MediaService(self.root,self.work)
    def add(self,name,data):
        p=self.root/name;p.write_bytes(data)
        return next(r['id'] for r in self.svc.catalog() if r['path']==name)
    def test_probe_magic_and_receipt(self):
        mid=self.add('noext',b'SQLite format 3'+bytes([0])+bytes(100))
        r=self.svc.call('probe_format',{'media_id':mid})
        self.assertEqual(r['status'],'ok',r)
        body=json.loads(Path(r['raw_ref']).read_text(encoding='utf8'))['items'][0]
        self.assertEqual(body['artifact_kind'],'sqlite_db')
        self.assertTrue(body['adapted'])
        self.assertTrue(body['head_hex'].startswith('53514c69746520666f726d6174203300'))
        self.assertTrue(self.svc.validate(r))
        # full-file source hash is still recorded
        import hashlib
        self.assertEqual(r['source_sha256'],hashlib.sha256((self.root/'noext').read_bytes()).hexdigest())
    def test_probe_unknown_and_suffix_mismatch(self):
        mid=self.add('fake.png',b'plain text file')
        body=json.loads(Path(self.svc.call('probe_format',{'media_id':mid})['raw_ref']).read_text(encoding='utf8'))['items'][0]
        self.assertEqual(body['artifact_kind'],'text')
        self.assertTrue(body['extension_mismatch'])
        mid2=self.add('blob.bin',bytes(range(16))*20)
        body2=json.loads(Path(self.svc.call('probe_format',{'media_id':mid2})['raw_ref']).read_text(encoding='utf8'))['items'][0]
        self.assertEqual(body2['artifact_kind'],'unknown_binary')
        self.assertFalse(body2['adapted'])
        self.assertEqual(body2['reason'],'unknown_format')
    def test_probe_tamper_and_oversize(self):
        # Only a prefix is read; mutation invalidates validate via source stat/raw hash
        mid=self.add('big.bin',bytes(1000))
        r=self.svc.call('probe_format',{'media_id':mid})
        self.assertTrue(self.svc.validate(r))
        Path(r['raw_ref']).write_bytes(b'{}')
        self.assertFalse(self.svc.validate(r))


if __name__ == '__main__':
    unittest.main(verbosity=2)

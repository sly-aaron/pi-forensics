"""Synthetic only. python -I -B scripts/test_pf_volume.py [-v]; -S for stdlib only."""

from contextlib import contextmanager, redirect_stdout, redirect_stderr
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib


def load(name):
    path = Path(__file__).resolve().parents[1] / 'ctl' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load('pf_volume')
media = load('pf_media')
Entry = v._Entry
HAVE_TSK = importlib.util.find_spec('pytsk3') is not None
HAVE_EWF = importlib.util.find_spec('pyewf') is not None


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Fake:
    def __init__(self, tree, volumes=((0, 0, 512),)):
        self.tree = tree
        self.vols = volumes
        self.opened = []

    @contextmanager
    def open(self, files, report, check):
        assert all(not f.writable() and f.tell() == 0 for _, f, _ in files)
        report['source']['logical_bytes'] = 4096
        report['backend'] = 'synthetic'
        yield self

    def volumes(self):
        yield from self.vols

    def filesystem(self, offset):
        if offset == 1024:
            raise OSError('private backend details')
        return offset, 2, 99

    def entries(self, fs, inode):
        self.opened.append((fs, inode))
        for item in self.tree[inode]:
            if isinstance(item, Exception):
                raise item
            yield item


def fat12():
    """A 1.44 MiB floppy, one allocated file, a directory and one child."""
    b = bytearray(2880 * 512)
    b[:11] = b'\xeb\x3c\x90MSDOS5.0'
    struct.pack_into('<HBHBHHBHHHII', b, 11, 512, 1, 1, 2, 224, 2880, 240, 9, 18, 2, 0, 0)
    b[38] = 41
    b[43:62] = b'NO NAME    FAT12   '
    b[510:512] = b'\x55\xaa'
    b[512:520] = b[5120:5128] = b'\xf0\xff\xff\xff\xff\xff\xff\x0f'

    def entry(pos, name, attr, cluster, size=0):
        struct.pack_into('<11sB10xHHHI', b, pos, name, attr, 0, 0x5821, cluster, size)

    root, sub = 19 * 512, 34 * 512
    entry(root, b'HELLO   TXT', 32, 2, 12)
    entry(root + 32, b'SUB        ', 16, 3)
    entry(root + 64, b'\xe5ELETED TXT', 32, 0)
    entry(sub, b'.          ', 16, 3)
    entry(sub + 32, b'..         ', 16, 0)
    entry(sub + 64, b'CHILD   BIN', 32, 4, 1)
    b[16896:16908] = b'NOT_EXPORTED'
    return bytes(b)


def partitioned(data):
    mbr = bytearray(512)
    struct.pack_into('<B3sB3sII', mbr, 446, 0, b'\x00\x02\x00', 1, b'\x01\x12\x4f', 1, len(data) // 512)
    mbr[510:] = b'\x55\xaa'
    return bytes(mbr) + data


def ewf_image(data):
    """Minimal synthetic EWF1, uncompressed chunks with Adler-32 trailers."""
    b = bytearray(b'EVF\x09\x0d\x0a\xff\x00\x01\x01\x00\x00\x00')

    def checked(blob):
        return blob + struct.pack('<I', zlib.adler32(blob))

    def section(name, payload):
        size = 0 if name == b'done' else len(payload) + 76
        b.extend(checked(struct.pack('<16sQQ40x', name, len(b) + size, size)) + payload)

    section(b'header', zlib.compress(b'1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\tr\n\t\t\t\t\t1\t\t\t\t0\t0\n\n'))
    chunks = len(data) // 32768
    volume = checked(struct.pack('<B3xIIIQ1024x', 1, chunks, 64, 512, len(data) // 512))
    section(b'volume', volume)
    pos = len(b) + 76
    section(b'sectors', b''.join(checked(data[i:i + 32768]) for i in range(0, len(data), 32768)))
    offsets = b''.join(struct.pack('<I', pos + i * 32772) for i in range(chunks))
    table = checked(struct.pack('<I16x', chunks)) + checked(offsets)
    section(b'table', table)
    section(b'table2', table)
    section(b'data', volume)
    section(b'done', b'')
    return bytes(b)


class VolumeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.image = self.base / 'synthetic.raw'
        self.image.write_bytes(bytes(4096))
        self.output = self.base / 'derived'

    def fake(self, backend, **kwargs):
        with patch.object(v, '_open_backend', backend.open):
            return v.index_image(self.image, self.output, **kwargs)

    def records(self, report):
        self.assertEqual(json.loads((self.output / 'manifest.json').read_bytes()), report)
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {'manifest.json'} | {s['path'] for s in report['shards']})
        rows = []
        for shard in report['shards']:
            raw = (self.output / shard['path']).read_bytes()
            self.assertNotIn(b'NOT_EXPORTED', raw)
            self.assertEqual(sha(raw), shard['sha256'])
            self.assertEqual(len(raw), shard['bytes'])
            self.assertLessEqual(len(raw), report['limits']['shard_bytes'])
            self.assertEqual(len(raw.splitlines()), shard['records'])
            rows.extend(json.loads(line) for line in raw.splitlines())
        self.assertEqual(len(rows), report['coverage']['published_records'])
        return rows

    def test_shards_media_service_cycle_and_hardlink(self):
        a = Entry(b'one', 3, 'file', 31, mtime=17)
        backend = Fake({2: [None, a, a, a._replace(name=b'two'), Entry(b'sub', 4, 'directory', 0),
                            Entry(b'link', 5, 'symlink', 0)],
                        4: [Entry(b'loop', 2, 'directory', 0), Entry('测试'.encode(), 8, 'file', 9)]},
                       [(1, 512, 512), (2, 512, 512)])
        report = self.fake(backend, shard_records=2)
        self.assertEqual(report['status'], 'ok')
        self.assertEqual(backend.opened, [(512, 2), (512, 4)])
        self.assertEqual(len(report['shards']), 3)
        rows = self.records(report)
        self.assertEqual([r['path'] for r in rows], ['/one', '/two', '/sub', '/link', '/sub/loop', '/sub/测试'])
        self.assertEqual(rows[0]['mtime'], 17)
        self.assertEqual(rows[-1]['locator'], dict(source_sha256=sha(self.image.read_bytes()),
                                                   partition=1, offset=512, parent_inode=4, inode=8))
        for key in ('duplicate_volumes', 'duplicate_entries', 'duplicate_dirs'):
            self.assertEqual(report['coverage'][key], 1)
        service = media.MediaService(self.output, self.base / 'work')
        items = []
        for obj in service.catalog():
            receipt = service.call('read_json', dict(media_id=obj['id'], limit=100))
            self.assertEqual(receipt['status'], 'ok')
            self.assertTrue(service.validate(receipt))
            values = [it['value'] for it in json.loads(Path(receipt['raw_ref']).read_bytes())['items']]
            if obj['path'] == 'manifest.json':
                self.assertEqual(values, [report])
            else:
                items.extend(values)
        self.assertEqual(items, rows)

    def test_byte_sharding_and_escaped_names(self):
        report = self.fake(Fake({2: [Entry(n, 2, 'file', 1) for n in (b'x\\y\n%', b'\xff')]}), shard_bytes=400)
        self.assertEqual(len(report['shards']), 2)
        self.assertEqual([x['path'] for x in self.records(report)], ['/x%5Cy%0A%25', '/%FF'])

    def test_partial_scope_and_sanitized_failures(self):
        backend = Fake({2: [Entry(b'../outside', 5, 'file', 1), Entry(b'valid', 6, 'file', 1),
                            OSError('private backend details')]}, [(1, 0, 512), (2, 1024, 512), (3, -1, 1)])
        report = self.fake(backend)
        self.assertEqual(report['status'], 'partial')
        self.assertFalse(report['coverage']['complete'])
        self.assertEqual(report['coverage']['failures'], 4)
        self.assertNotIn('private', str(report))
        self.assertEqual(self.records(report)[0]['path'], '/valid')
        self.assertFalse((self.base / 'outside').exists())

    def test_limits(self):
        tree = {2: [Entry(b'sub', 3, 'directory', 0), Entry(b'next', 4, 'file', 2)], 3: []}
        for option, n, reason in [('max_depth', 1, 'max_depth'), ('max_dirs', 1, 'max_dirs'),
                                  ('max_entries', 1, 'max_entries'), ('max_source_bytes', 10, 'max_source_bytes'),
                                  ('max_output_bytes', 10, 'max_output_bytes'), ('shard_bytes', 1, 'record_too_large'),
                                  ('max_volumes', 1, 'max_volumes')]:
            with self.subTest(option=option):
                self.output = self.base / option
                report = self.fake(Fake(tree, [(0, 0, 512), (1, 512, 512)]), **{option: n})
                self.assertIn(report['status'], ('failed', 'partial'))
                self.assertEqual(report['errors'][0]['reason'], reason)
                self.records(report)

    def test_ignored_entries_are_bounded(self):
        result = self.fake(Fake({2: [None] * 5000}), max_entries=1)
        self.assertEqual(result['stop_reason'], 'scan_limit')
        self.assertLess(result['coverage']['examined'], 5000)

    def test_time_limit(self):
        with patch.object(v.time, 'monotonic', side_effect=[0, 5]):
            report = self.fake(Fake({}), max_seconds=1)
        self.assertEqual(report['stop_reason'], 'max_seconds')
        self.assertFalse(self.records(report))

    def test_cancel_discards_staged_rows(self):
        def tree():
            for i in range(6):
                yield Entry(str(i).encode(), i, 'file', 1)
            self.stop = True
        self.stop = False
        report = self.fake(Fake({2: tree()}), shard_records=1, cancelled=lambda: self.stop)
        self.assertEqual(report['status'], 'cancelled')
        self.assertEqual(report['coverage']['records'], 6)
        self.assertFalse(self.records(report))
        self.assertEqual(set(self.base.iterdir()), {self.image, self.output})

    def test_source_mutation_fails_closed(self):
        def tree():
            yield Entry(b'ok', 3, 'file', 1)
            with self.image.open('ab') as f:
                f.write(b'x')
        result = self.fake(Fake({2: tree()}))
        self.assertEqual(result['stop_reason'], 'source_changed')
        self.assertFalse(self.records(result))

    def test_options_and_no_overwrite(self):
        for kw in (dict(max_dirs=True), dict(max_entries=0), dict(shard_bytes=8 * v.MiB + 1),
                   dict(command='ignored'), dict(max_depth=1.5), dict(cancelled=1)):
            with self.assertRaises(ValueError):
                v.index_image(self.image, self.output, **kw)
        for path in ('//invalid/share/x.dd', r'\\.\PhysicalDrive0', '../bad.dd', 'https://invalid/x.dd', self.base,
                     self.image.with_suffix('.zip')):
            with self.assertRaises((ValueError, OSError)):
                v.index_image(path, self.output)
        self.assertFalse(self.output.exists())
        with self.assertRaises(ValueError):
            v.index_image(self.image, self.image)
        self.output.mkdir()
        with self.assertRaises(FileExistsError):
            v.index_image(self.image, self.output)
        self.assertEqual(self.image.read_bytes(), bytes(4096))

    def test_hardlink_rejected(self):
        try:
            os.link(self.image, self.base / 'alias.dd')
        except OSError:
            self.skipTest('hard links unavailable')
        with self.assertRaises(ValueError):
            v.index_image(self.image, self.output)

    def test_missing_dependencies(self):
        with patch.dict(sys.modules, {'pytsk3': None}):
            report = v.index_image(self.image, self.output)
        self.assertEqual(report['stop_reason'], 'pytsk3_unavailable')
        self.assertEqual(report['source']['sha256'], sha(self.image.read_bytes()))
        self.assertFalse(self.records(report))

    def test_split_source_order_and_gap(self):
        self.image = self.image.with_suffix('.E01')
        first = b'EVF\x09\x0d\x0a\xff\x00\x01\x01\0\0\0next' + bytes(72)
        second = first[:9] + b'\x02\0\0\0done' + bytes(72)
        self.image.write_bytes(first)
        self.image.with_suffix('.E03').write_bytes(second)
        result = self.fake(Fake({2: []}))
        self.assertEqual(result['stop_reason'], 'missing_segment')
        self.image.with_suffix('.E03').rename(self.image.with_suffix('.e02'))
        self.output = self.base / 'split'
        result = self.fake(Fake({2: []}))
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['source']['sha256'], sha(first + second))
        self.assertEqual([s['sha256'] for s in result['source']['segments']], [sha(first), sha(second)])
        self.image.with_suffix('.e02').unlink()
        self.output = self.base / 'missing-end'
        self.assertEqual(self.fake(Fake({2: []}))['stop_reason'], 'incomplete_e01')

    def test_cli_whitelist(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            v.main([str(self.image), str(self.output), '--max-ent', '7'])
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(v.main([str(self.image), str(self.output), '--max-entries', '0']), 2)
        self.assertEqual(json.loads(out.getvalue())['status'], 'failed')
        self.assertFalse(self.output.exists())

    def native(self, data, ext, offset):
        self.image = self.image.with_suffix(ext)
        self.image.write_bytes(data)
        with redirect_stdout(io.StringIO()) as out:
            code = v.main([str(self.image), str(self.output), '--shard-records', '2'])
        self.assertEqual(code, 0, out.getvalue())
        result = json.loads((self.output / 'manifest.json').read_bytes())
        self.assertEqual(result['source']['sha256'], sha(data))
        self.assertEqual(self.image.read_bytes(), data)
        self.assertEqual(result['volumes'][0]['offset'], offset)
        self.assertEqual(result['coverage']['dirs_completed'], 2)
        self.assertGreater(result['coverage']['read_bytes'], 0)
        rows = self.records(result)
        self.assertEqual([r['path'] for r in rows], ['/HELLO.TXT', '/SUB', '/SUB/CHILD.BIN'])
        self.assertEqual(rows[0]['size'], 12)
        self.assertEqual(rows[1]['locator']['inode'], rows[2]['locator']['parent_inode'])
        self.assertEqual(rows[2]['locator']['offset'], offset)
        self.assertEqual(result['source']['logical_bytes'], 2880 * 512 + offset)

    @unittest.skipUnless(HAVE_TSK, 'optional pytsk3')
    def test_native_raw(self):
        self.native(fat12(), '.raw', 0)

    @unittest.skipUnless(HAVE_TSK, 'optional pytsk3')
    def test_native_mbr_dd(self):
        self.native(partitioned(fat12()), '.dd', 512)

    @unittest.skipUnless(HAVE_TSK and HAVE_EWF, 'optional pytsk3 and pyewf')
    def test_native_e01(self):
        self.native(ewf_image(fat12()), '.E01', 0)

    @unittest.skipUnless(HAVE_TSK, 'optional pytsk3')
    def test_native_read_budget(self):
        self.image.write_bytes(fat12())
        result = v.index_image(self.image, self.output, max_read_bytes=1)
        self.assertEqual(result['stop_reason'], 'max_read_bytes')
        self.assertFalse(self.records(result))


if __name__ == '__main__':
    unittest.main()

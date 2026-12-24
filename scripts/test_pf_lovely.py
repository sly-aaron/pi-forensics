"""Synthetic only. python -I -B scripts/test_pf_lovely.py -v"""
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


def _lc_supports_v13_session(exe: Path) -> bool:
    if not exe.is_file() or (os.name != 'nt' and not os.access(exe, os.X_OK)):
        return False
    try:
        p = subprocess.run([str(exe), '--version'], capture_output=True, text=True, timeout=5)
        m = re.search(r'(\d+)\.(\d+)', p.stdout or '')
        if m and (int(m.group(1)), int(m.group(2))) >= (1, 7):
            return False
    except Exception:
        return False
    return True


fixtures = runpy.run_path(str(Path(__file__).with_name('test_pf_volume.py')))
lc = fixtures['load']('pf_lovely')
fat = fixtures['fat12']()
native = (
    _lc_supports_v13_session(lc._LC)
    and (os.name != 'nt' or bool(importlib.util.find_spec('win32job')))
)


class LovelyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.image = self.base / '合成 sample.raw'
        self.image.write_bytes(fat)
        self.out = self.base / 'new'

    def rows(self, report):
        self.assertEqual(json.loads((self.out / 'manifest.json').read_bytes()), report)
        self.assertEqual(report['schema'], 'pf_volume/1')
        rows = []
        for shard in report['shards']:
            data = (self.out / shard['path']).read_bytes()
            self.assertNotIn(b'NOT_EXPORTED', data)
            self.assertEqual(fixtures['sha'](data), shard['sha256'])
            rows.extend(json.loads(line) for line in data.splitlines())
        self.assertEqual(len(rows), report['coverage']['published_records'])
        self.assertEqual(len(list(self.out.iterdir())), 1 + len(report['shards']))
        return rows

    @unittest.skipUnless(native, 'local LovelyCarve and Windows jobs')
    def test_local_cli_paged(self):
        for ext, blob, offset in [('raw', fat, 0), ('dd', fixtures['partitioned'](fat), 512),
                                  ('E01', fixtures['ewf_image'](fat), 0)]:
            with self.subTest(ext=ext), patch.object(lc, '_PAGE', 2):
                self.image = self.image.with_suffix('.' + ext)
                self.image.write_bytes(blob)
                before = self.image.stat().st_mtime_ns
                self.out = self.base / ext
                r = lc.index_image(self.image, self.out, shard_records=1)
                self.assertEqual(r['backend'], 'lovelycarve', r)
                self.assertEqual(r['status'], 'ok')
                self.assertEqual(r['source']['sha256'], fixtures['sha'](blob))
                self.assertEqual(r['source']['logical_bytes'], len(fat) + offset)
                self.assertEqual(r['coverage']['dirs_completed'], 2)
                rows = self.rows(r)
                self.assertEqual([x['path'] for x in rows], ['/HELLO.TXT', '/SUB', '/SUB/CHILD.BIN'])
                self.assertEqual(rows[0]['size'], 12)
                self.assertEqual(rows[1]['locator']['inode'], rows[2]['locator']['parent_inode'])
                self.assertEqual(rows[2]['locator']['offset'], offset)
                self.assertEqual(self.image.stat().st_mtime_ns, before)
                self.assertEqual(self.image.read_bytes(), blob)

    @unittest.skipUnless(native, 'local LovelyCarve and Windows jobs')
    def test_cli_budget_and_preview(self):
        r = lc.index_image(self.image, self.out, max_read_bytes=1)
        self.assertEqual(r['stop_reason'], 'max_read_bytes')
        self.assertFalse(self.rows(r))
        preview = lc.list_metadata(self.image, 1)
        self.assertEqual(preview['backend'], 'lovelycarve')
        self.assertEqual(preview['status'], 'partial')
        self.assertEqual(preview['stop_reason'], 'max_entries')
        self.assertFalse(preview['coverage']['complete'])
        self.assertEqual(len(preview['items']), 1)
        self.assertNotIn('shards', preview)

    @unittest.skipUnless(fixtures['HAVE_TSK'], 'optional pytsk3')
    def test_missing_cli_real_fallback(self):
        with patch.object(lc, '_LC', self.base / 'absent.exe'):
            r = lc.index_image(self.image, self.out)
        self.assertEqual(r['fallback']['reason'], 'unavailable')
        self.assertEqual(r['backend'], 'pytsk3')
        self.assertEqual(len(self.rows(r)), 3)

    @contextmanager
    def session(self, image, check, report):
        def request(cmd, **args):
            if cmd == 'images get':
                return dict(path=str(image), rawReadMode='strict', sourceFormat='raw', sizeBytes=len(fat),
                            onDiskBytes=len(fat), sectorSize=512, tableScheme='volume',
                            partitions=[] if self.mode == 'unknown' else [
                                dict(id=0, kind='fat12', startLba=0, lengthLba=2880)])
            self.assertEqual(cmd, 'files list')
            if args.get('cursor'):
                if self.mode == 'cancel':
                    raise lc.v._Stop('cancelled')
                if self.mode == 'timeout':
                    raise lc.v._Stop('max_seconds')
                return dict(truncated=True, nextCursor=None, items=[])
            items = [dict(parentId='part:0', id=f'fat:part:0:{i}', deleted=False, kind='file',
                          name=f'test{i}', inode=i, size=5, timestamps=dict(accessed=None, created=None,
                          modified='2024-01-01T00:00:00Z', mftChanged=None)) for i in (1, 2)]
            return dict(items=items, truncated=False, nextCursor=None if self.mode == 'exit' else 'next')
        yield request
        if self.mode == 'exit':
            raise OSError('private CLI error')

    def test_unreliable_or_exit_rolls_back_all_shards(self):
        fallback = fixtures['Fake']({2: [lc.v._Entry(b'fallback', 10, 'file', 0)]})
        for self.mode in ('unknown', 'truncated', 'exit'):
            self.out = self.base / self.mode
            with self.subTest(mode=self.mode), patch.object(lc, '_session', self.session), \
                    patch.object(lc, '_tsk', fallback.open):
                r = lc.index_image(self.image, self.out, shard_records=1)
                self.assertEqual(r['fallback']['to_backend'], 'pf_volume')
                self.assertEqual(r['status'], 'ok')
                self.assertNotIn('private', str(r))
                self.assertEqual([row['path'] for row in self.rows(r)], ['/fallback'])

    def test_mid_page_stop_not_retried(self):
        for self.mode in ('cancel', 'timeout'):
            self.out = self.base / self.mode
            with self.subTest(mode=self.mode), patch.object(lc, '_session', self.session):
                r = lc.index_image(self.image, self.out, shard_records=1)
                self.assertNotIn('fallback', r)
                self.assertFalse(r['coverage']['complete'])
                if self.mode == 'cancel':
                    self.assertEqual(r['status'], 'cancelled')
                    self.assertFalse(self.rows(r))
                else:
                    self.assertEqual(r['status'], 'partial')
                    self.assertEqual(self.rows(r)[0]['mtime'], 1704067200)

    def test_new_output_and_arguments(self):
        for limit in (0, True, 1001):
            with self.assertRaises(ValueError):
                lc.list_metadata(self.image, limit)
        with self.assertRaises(ValueError):
            lc.index_image(self.image, self.out, command='invalid')
        self.assertFalse(self.out.exists())
        with patch.object(lc, '_session') as session:
            r = lc.index_image(self.image, self.out, cancelled=lambda: True)
            self.assertEqual(r['status'], 'cancelled')
            self.assertFalse(self.rows(r))
            with self.assertRaises(FileExistsError):
                lc.index_image(self.image, self.out)
            session.assert_not_called()


if __name__ == '__main__':
    unittest.main()

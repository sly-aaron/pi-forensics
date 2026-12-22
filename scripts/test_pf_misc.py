"""Independent, synthetic, in-memory tests: python -I scripts/test_pf_misc.py"""

import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
import tarfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

sys.dont_write_bytecode = True
from PIL import Image

MODULE = Path(__file__).resolve().parents[1] / 'ctl' / 'pf_misc.py'
SPEC = importlib.util.spec_from_file_location('pf_misc', MODULE)
misc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(misc)
inspect_bytes = misc.inspect_bytes


def image_bytes(fmt, mode='RGB', size=(17, 9), **kwargs):
    out = io.BytesIO()
    with Image.new(mode, size, 1) as image:
        image.save(out, format=fmt, **kwargs)
    return out.getvalue()


def chunk(tag, payload):
    return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', zlib.crc32(tag + payload))


def zip_bytes(names, method=zipfile.ZIP_STORED, stream=None):
    out = stream if stream is not None else io.BytesIO()
    with zipfile.ZipFile(out, 'w', compression=method) as archive:
        for name in names:
            archive.writestr(name, b'' if name.endswith('/') else b'ordinary data')
        archive.comment = b'archive metadata'
    return out.getvalue()


def tar_bytes():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        directory = tarfile.TarInfo('folder/')
        directory.type = tarfile.DIRTYPE
        archive.addfile(directory)
        item = tarfile.TarInfo('folder/file.txt')
        item.size = 3
        archive.addfile(item, io.BytesIO(b'abc'))
    return out.getvalue()


class MiscTests(unittest.TestCase):
    def test_image_facts(self):
        for fmt in ('PNG', 'GIF', 'JPEG', 'BMP'):
            for mode in ('RGB', 'L'):
                with self.subTest(fmt=fmt, mode=mode):
                    data = image_bytes(fmt, mode)
                    facts = inspect_bytes(data)
                    self.assertEqual(facts, {'format': fmt, 'width': 17, 'height': 9})
                    self.assertEqual(json.loads(json.dumps(facts)), facts)
                    with Image.open(io.BytesIO(data)) as ref:
                        self.assertEqual((facts['format'], facts['width'], facts['height']),
                                         (ref.format, *ref.size))

    def test_encoded_not_rotated_size(self):
        exif = Image.Exif()
        exif[274] = 6
        data = image_bytes('JPEG', progressive=True, exif=exif)
        self.assertEqual(inspect_bytes(data), {'format': 'JPEG', 'width': 17, 'height': 9})

    def test_gif_all_frames(self):
        data = image_bytes('GIF', save_all=True, loop=0,
                           append_images=[Image.new('RGB', (17, 9), 'blue')])
        self.assertEqual(inspect_bytes(data), {'format': 'GIF', 'width': 17, 'height': 9})
        self.assertEqual(inspect_bytes(data[:-6] + b';'), {})

    def test_partial_files_and_trailing_junk(self):
        for data in [image_bytes(f) for f in ('PNG', 'GIF', 'JPEG', 'BMP')] + [zip_bytes(['a'])]:
            for end in range(len(data)):
                self.assertEqual(inspect_bytes(data[:end]), {}, (data[:4], end))
            self.assertEqual(inspect_bytes(data + b'junk'), {})
            self.assertEqual(inspect_bytes(b'prefix' + data), {})

    def test_png_crc_row_stream_and_limits(self):
        data = image_bytes('PNG')
        for offset in (17, 29, 43, -1):
            bad = bytearray(data)
            bad[offset] ^= 1
            self.assertEqual(inspect_bytes(bytes(bad)), {})
        for w, h in ((0, 9), (17, 0), (65536, 1), (4096, 4096)):
            hdr = chunk(b'IHDR', struct.pack('>II', w, h) + data[24:29])
            self.assertEqual(inspect_bytes(data[:8] + hdr + data[33:]), {})
        rows = bytes(9 * (17 * 3 + 1))
        for content in (rows[:-1], rows + b'\0', b'\5' + rows[1:], bytes(512000)):
            bad = data[:33] + chunk(b'IDAT', zlib.compress(content)) + data[-12:]
            self.assertEqual(inspect_bytes(bad), {})
        self.assertEqual(inspect_bytes(image_bytes('PNG', 'RGBA', (800, 600)))['width'], 800)

    def test_invalid_headers(self):
        jpg = image_bytes('JPEG')
        bmp = image_bytes('BMP')
        gif = image_bytes('GIF')
        for data in (jpg[:jpg.index(b'\xff\xda')] + b'\xff\xd9', jpg + jpg,
                     bmp[:18] + bytes(4) + bmp[22:], bmp[:10] + bytes(4) + bmp[14:],
                     gif[:6] + bytes(4) + gif[10:], gif[:13] + b';'):
            self.assertEqual(inspect_bytes(data), {})

    def test_zip_counts(self):
        class Stream(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation('not seekable')

        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            for names in ([], ['folder/', 'folder/说明.txt', 'nested.zip']):
                for stream in (None, Stream()):
                    data = zip_bytes(names, method, stream)
                    with zipfile.ZipFile(io.BytesIO(data)) as ref:
                        count = len(ref.infolist())
                    self.assertEqual(inspect_bytes(data), {'format': 'ZIP', 'member_count': count})

    def test_zip_inconsistent_records(self):
        data = zip_bytes(['a', 'b'])
        central = data.index(b'PK\x01\x02')
        end = data.index(b'PK\x05\x06')
        for offset in (4, 6, 14, 18, 22, 26, 30, central, central + 42, central + 46,
                       end + 4, end + 8, end + 10, end + 12, end + 16, end + 20):
            bad = bytearray(data)
            bad[offset] ^= 1
            self.assertEqual(inspect_bytes(bytes(bad)), {}, offset)
        self.assertEqual(inspect_bytes(data[:end + 8] + b'\1\0\1\0' + data[end + 12:]), {})

    def test_zip_extra_and_member_bound(self):
        entry = zipfile.ZipInfo('item')
        entry.extra = struct.pack('<HH', 0x1234, 1) + b'x'
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            archive.writestr(entry, b'a')
        data = out.getvalue()
        self.assertEqual(inspect_bytes(data), {'format': 'ZIP', 'member_count': 1})
        self.assertEqual(inspect_bytes(data.replace(entry.extra, b'\x34\x12\x02\0x')), {})
        names = [str(i) for i in range(misc.MAX_MEMBERS)]
        self.assertEqual(inspect_bytes(zip_bytes(names))['member_count'], misc.MAX_MEMBERS)
        self.assertEqual(inspect_bytes(zip_bytes(names + ['one-more'])), {})

    def test_tar_checksums_extent_and_end(self):
        data = tar_bytes()
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as ref:
            count = len(ref.getmembers())
        self.assertEqual(inspect_bytes(data), {'format': 'TAR', 'member_count': count})
        for bad in (data[:2048], data[:-1], data + data, b'x' + data[1:],
                    data[:512] + b'x' + data[513:], data[:1536] + bytes(512)):
            self.assertEqual(inspect_bytes(bad), {})

    def test_no_member_reads_or_file_io(self):
        samples = [zip_bytes(['a'], zipfile.ZIP_DEFLATED), tar_bytes(),
                   *(image_bytes(f) for f in ('PNG', 'JPEG', 'GIF', 'BMP'))]
        with (patch('builtins.open', side_effect=AssertionError),
              patch('io.open', side_effect=AssertionError),
              patch.object(zipfile.ZipFile, 'open', side_effect=AssertionError),
              patch.object(tarfile.TarFile, 'extractfile', side_effect=AssertionError)):
            for data in samples:
                self.assertTrue(inspect_bytes(data))

    def test_unsupported_and_budget(self):
        for data in (None, b'', 'image.png', bytearray(image_bytes('PNG')), b'ordinary text',
                     bytes(10240), b'PK\x03\x04', b'GIF89a', b'BM', b'\xff\xd8\xff'):
            self.assertEqual(inspect_bytes(data), {})
        large = b'BM' + bytes(misc.MAX_BYTES - 1)
        with patch.object(misc, '_bmp', side_effect=AssertionError):
            self.assertEqual(inspect_bytes(large), {})
        with patch.object(misc, 'MAX_MEMBERS', 1):
            self.assertEqual(inspect_bytes(zip_bytes(['a', 'b'])), {})
            self.assertEqual(inspect_bytes(tar_bytes()), {})
            self.assertEqual(inspect_bytes(zip_bytes(['a']))['member_count'], 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)

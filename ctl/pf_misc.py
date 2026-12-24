"""Bounded metadata from one complete in-memory file. No path or suffix input.

Recompute by passing the same complete bytes to inspect_bytes. Image dimensions
are encoded canvas pixels (no EXIF rotation); archive counts include explicit
folders and repeated entries, not implicit parents or nested contents. ZIP counts
correspond to len(ZipFile(...).infolist()), TAR to len(getmembers()) for the
accepted subset. Container checks do not attest to member payload integrity.
"""

import io
import re
import struct
import tarfile
import zlib

from PIL import GifImagePlugin, ImageFile, JpegImagePlugin


MAX_BYTES = 8 * 1024 * 1024
MAX_MEMBERS = 4096
_MAX_PIXELS = 16_000_000
_MAX_SIDE = 32768
_MAX_BLOCKS = 4096
_PNG = b'\x89PNG\r\n\x1a\n'


def _require(ok):
    if not ok:
        raise ValueError('unsupported or incomplete metadata')


def _size(w, h):
    _require(0 < w <= _MAX_SIDE and 0 < h <= _MAX_SIDE and w * h <= _MAX_PIXELS)
    return w, h


def _png(data):
    # Static, non-interlaced PNG. Check every CRC, including IEND. Validate
    # the exact filtered row stream without loading ancillary text or profiles.
    pos = 8
    palette = started = ended = False
    decoder = zlib.decompressobj()
    produced = 0
    for index in range(_MAX_BLOCKS):
        length, tag = struct.unpack_from('>I4s', data, pos)
        end = pos + 8 + length
        crc, = struct.unpack_from('>I', data, end)
        _require(crc == zlib.crc32(memoryview(data)[pos + 4:end]))
        _require(re.fullmatch(rb'[A-Za-z]{2}[A-Z][A-Za-z]', tag))
        body = memoryview(data)[pos + 8:end]
        pos = end + 4
        if index == 0:
            _require(tag == b'IHDR' and length == 13)
            w, h, bits, color, compression, filt, interlace = struct.unpack('>IIBBBBB', body)
            _size(w, h)
            channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color)
            _require(channels and compression == filt == interlace == 0)
            _require(bits in (1, 2, 4, 8, 16) and (bits >= 8 or color in (0, 3)))
            _require(color != 3 or bits <= 8)
            stride = 1 + (w * bits * channels + 7) // 8
            expected = stride * h
            _require(expected <= 64 * 1024 * 1024)
        elif tag == b'PLTE':
            _require(not started and not palette and color not in (0, 4))
            _require(0 < length <= 768 and length % 3 == 0)
            _require(color != 3 or length <= 3 * (1 << bits))
            palette = True
        elif tag == b'IDAT':
            _require(not ended and (color != 3 or palette))
            started = True
            # Keep both output and zlib's copied unconsumed input bounded.
            for start in range(0, length, 65536):
                pending = body[start:start + 65536]
                while pending:
                    block = decoder.decompress(pending, min(262144, expected - produced + 1))
                    _require(not decoder.unused_data and produced + len(block) <= expected)
                    _require(all(f <= 4 for f in block[(-produced) % stride::stride]))
                    produced += len(block)
                    pending = decoder.unconsumed_tail
        elif tag == b'IEND':
            _require(not length and pos == len(data) and decoder.eof and produced == expected)
            return w, h
        else:
            _require(tag[0] & 32 and tag not in (b'acTL', b'fcTL', b'fdAT'))
            ended = started
    raise ValueError('too many PNG chunks')


def _decode(data, plugin, size, frames=1):
    # Only the selected in-memory decoder, never probe arbitrary plugins.
    _require(not ImageFile.LOAD_TRUNCATED_IMAGES)
    with io.BytesIO(data) as stream, plugin(stream) as image:
        for frame in range(frames):
            image.seek(frame)
            _require(image.size == size)
            image.load()
    return size


def _jpeg(data):
    # Bound both marker count and progressive scan work before decoding. Skip
    # APP/COM metadata so the decoder need not interpret embedded documents.
    pos = 2
    size = None
    scans = 0
    parts = [data[:2]]
    for _ in range(_MAX_BLOCKS):
        _require(data[pos] == 255)
        while pos + 1 < len(data) and data[pos + 1] == 255:
            pos += 1
        marker = data[pos + 1]
        if marker == 0xd9:
            _require(scans and pos + 2 == len(data))
            parts.append(data[pos:])
            return _decode(b''.join(parts), JpegImagePlugin.JpegImageFile, size)
        length, = struct.unpack_from('>H', data, pos + 2)
        end = pos + 2 + length
        _require(length >= 2 and end <= len(data))
        if marker in (0xc0, 0xc1, 0xc2):
            _require(size is None and length >= 11 and data[pos + 4] == 8)
            h, w, channels = struct.unpack_from('>HHB', data, pos + 5)
            _require(channels in (1, 3, 4) and length == 8 + 3 * channels)
            size = _size(w, h)
        elif marker == 0xda:
            scans += 1
            _require(size and scans <= 16 and length >= 8 and length == 6 + 2 * data[pos + 4])
            # Exclude byte stuffing (0xFF 0x00), restart markers (0xFF 0xD0-0xD7),
            # and consecutive 0xFF fill bytes before markers.
            stop = re.compile(rb'\xff+[^\x00\xd0-\xd7\xff]').search(data, end)
            _require(stop and stop.start() > end)
            end = stop.start()
        elif 0xe0 <= marker <= 0xef or marker == 0xfe:
            pos = end
            continue
        else:
            _require(marker in (0xc4, 0xdb, 0xdd))
        parts.append(data[pos:end])
        pos = end
    raise ValueError('too many JPEG markers')


def _gif(data):
    w, h = _size(*struct.unpack_from('<HH', data, 6))
    flags = data[10]
    pos = 13 + ((6 << (flags & 7)) if flags & 128 else 0)
    frames = blocks = 0
    # Keep only raster blocks. Avoid accumulating comments or processing
    # application-specific extensions in the decoder.
    parts = [data[:pos]]
    while pos < len(data):
        start = pos
        marker = data[pos]
        pos += 1
        if marker == 0x3b:
            _require(frames and pos == len(data))
            parts.append(b';')
            return _decode(b''.join(parts), GifImagePlugin.GifImageFile, (w, h), frames)
        if marker == 0x2c:
            frames += 1
            _require(frames <= 128 and frames * w * h <= _MAX_PIXELS)
            x, y, fw, fh, flags = struct.unpack_from('<HHHHB', data, pos)
            _require(fw and fh and x + fw <= w and y + fh <= h)
            pos += 9 + ((6 << (flags & 7)) if flags & 128 else 0)
            _require(2 <= data[pos] <= 8 and data[pos + 1])
            pos += 1
        else:
            _require(marker == 0x21)
            pos += 1  # extension label
        while True:
            blocks += 1
            _require(blocks <= 65536)
            length = data[pos]
            pos += length + 1
            if not length:
                break
        if marker == 0x2c:
            parts.append(data[start:pos])
    raise ValueError('missing GIF trailer')


def _bmp(data):
    # Uncompressed Windows BITMAPINFOHEADER, with exact padded row extent.
    length, reserved, offset, dib, w, h, planes, bits, compression, raster = struct.unpack_from(
        '<IIIIiiHHII', data, 2)
    _require(length == len(data) and not reserved and dib == 40 and planes == 1)
    _require(not compression and bits in (1, 4, 8, 16, 24, 32))
    w, h = _size(w, abs(h))
    colors, = struct.unpack_from('<I', data, 46)
    if bits <= 8:
        colors = colors or 1 << bits
        _require(colors <= 1 << bits)
    total = ((w * bits + 31) // 32) * 4 * h
    _require(offset == 54 + 4 * colors and raster in (0, total) and offset + total == length)
    return w, h


def _zip_extra(data, pos, length):
    end = pos + length
    _require(end <= len(data))
    while pos < end:
        _require(pos + 4 <= end)
        field, size = struct.unpack_from('<HH', data, pos)
        _require(field != 1)  # no ZIP64 size/offset overrides
        pos += 4 + size
    _require(pos == end)


def _zip(data):
    # Classic single-disk ZIP, in local-record order. Never open a member.
    floor = max(0, len(data) - 65557)
    search_end = len(data)
    end = -1
    disk = start = entries = count = length = central = comment = 0
    while search_end >= floor + 22:
        cand = data.rfind(b'PK\x05\x06', floor, search_end)
        if cand < 0:
            break
        if cand + 22 <= len(data):
            d, s, e, c, ln, ctr, cm = struct.unpack_from('<4H2IH', data, cand + 4)
            if cand + 22 + cm == len(data):
                end, disk, start, entries, count, length, central, comment = cand, d, s, e, c, ln, ctr, cm
                break
        search_end = cand + 3
    _require(end >= 0)
    _require(end + 22 + comment == len(data) and disk == start == 0)
    _require(entries == count <= MAX_MEMBERS and central + length == end)
    pos, local = central, 0
    for _ in range(count):
        _require(data[pos:pos + 4] == b'PK\x01\x02')
        flags, method, crc, packed, raw, n, extra, note, volume, offset = struct.unpack_from(
            '<HH4xIIIHHHH6xI', data, pos + 8)
        _require(not volume and offset == local and n and not flags & ~0x80e)
        _require(method in (0, 8) and raw != 0xffffffff)
        _require((packed == raw and not flags & 6) if method == 0 else packed >= 2)
        _require(data[local:local + 4] == b'PK\x03\x04')
        _require(data[local + 4:local + 14] == data[pos + 6:pos + 16])
        local_n, local_extra = struct.unpack_from('<HH', data, local + 26)
        name = data[pos + 46:pos + 46 + n]
        _require(n == local_n and b'\0' not in name and name == data[local + 30:local + 30 + n])
        if flags & 0x800:
            name.decode('utf-8')
        _zip_extra(data, pos + 46 + n, extra)
        _zip_extra(data, local + 30 + n, local_extra)
        values = struct.unpack_from('<III', data, local + 14)
        local += 30 + n + local_extra + packed
        if flags & 8:
            _require(values == (0, 0, 0))
            if data.startswith(b'PK\x07\x08', local):
                local += 4
            values = struct.unpack_from('<III', data, local)
            local += 12
        _require(values == (crc, packed, raw) and local <= central)
        pos += 46 + n + extra + note
        _require(pos <= end)
    _require(pos == end and local == central)
    return count


def _tar(data):
    # Uncompressed ustar regular files and directories only. No extension
    # records, link resolution, recursive archive handling or member reads.
    _require(len(data) % 512 == 0)
    pos = count = 0
    while pos + 1024 <= len(data):
        header = data[pos:pos + 512]
        if header == bytes(512):
            _require(count and data.count(b'\0', pos) == len(data) - pos)
            return count
        _require(count < MAX_MEMBERS and header[257:263] in (b'ustar\0', b'ustar '))
        info = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
        _require(info.name and info.type in (b'0', b'\0', b'5') and info.size >= 0)
        _require(not info.isdir() or info.size == 0)
        pos += 512 + ((info.size + 511) // 512) * 512
        count += 1
    raise ValueError('missing TAR terminator')


def inspect_bytes(data: bytes) -> dict:
    """Return JSON-ready facts or {} on unknown, incomplete or over-budget input.

    Supply the whole file, never a prefix. format is uppercase; widths/heights
    and member_count are integers. Missing fields mean no supported evidence.
    """
    if type(data) is not bytes or not 0 < len(data) <= MAX_BYTES:
        return {}
    try:
        if data.startswith(_PNG):
            fmt, size = 'PNG', _png(data)
        elif data.startswith(b'\xff\xd8\xff'):
            fmt, size = 'JPEG', _jpeg(data)
        elif data.startswith((b'GIF87a', b'GIF89a')):
            fmt, size = 'GIF', _gif(data)
        elif data.startswith(b'BM'):
            fmt, size = 'BMP', _bmp(data)
        elif data.startswith((b'PK\x03\x04', b'PK\x05\x06')):
            return {'format': 'ZIP', 'member_count': _zip(data)}
        elif data[257:263] in (b'ustar\0', b'ustar '):
            return {'format': 'TAR', 'member_count': _tar(data)}
        else:
            return {}
        return {'format': fmt, 'width': size[0], 'height': size[1]}
    except (ValueError, OSError, EOFError, IndexError, KeyError, SyntaxError, OverflowError,
            struct.error, zlib.error, tarfile.TarError):
        return {}

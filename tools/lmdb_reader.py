#!/usr/bin/env python3
"""Pure-Python zero-dependency LMDB (.mdb / data.mdb) forensic reader & deleted-page scanner.

Supports 64-bit and 32-bit little-endian LMDB v1 files (magic 0xBEEFC0DE):
  - Parses meta pages 0 & 1 and picks the active (highest txnid) root
  - Recursively walks B+tree branch/leaf/overflow pages for MAIN_DBI and named sub-databases
  - Decodes UTF-8 / JSON / UTF-16LE keys & values cleanly (hex fallback for binary)
  - Includes raw page scanning (`scan`) to recover deleted records from freelist/unreferenced pages

Usage:
  python tools/lmdb_reader.py info <path.mdb> [--json]
  python tools/lmdb_reader.py dump <path.mdb> [--db NAME] [--query KW] [--limit 200] [--json]
  python tools/lmdb_reader.py scan <path.mdb> [--query KW] [--limit 200] [--json]
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

LMDB_MAGIC = 0xBEEFC0DE

# LMDB page flags
P_BRANCH = 0x01
P_LEAF = 0x02
P_OVERFLOW = 0x04
P_META = 0x08
P_DIRTY = 0x10
P_LEAF2 = 0x20
P_SUBP = 0x40

# LMDB node flags
F_BIGDATA = 0x01
F_SUBDATA = 0x02
F_DUPDATA = 0x04


def _decode_bytes(b: bytes, max_len: int = 4000) -> str:
    if not b:
        return ''
    sample = b[:max_len]
    try:
        txt = sample.decode('utf-8')
        printable = sum(1 for c in txt if c.isprintable() or c in '\r\n\t')
        if len(txt) == 0 or printable / len(txt) >= 0.85:
            return txt
    except UnicodeDecodeError:
        pass
    # Try UTF-16LE if many null bytes at odd offsets
    if len(sample) >= 6 and sample[1::2].count(0) > len(sample) // 4:
        try:
            txt16 = sample[: len(sample) - (len(sample) % 2)].decode('utf-16le')
            printable = sum(1 for c in txt16 if c.isprintable() or c in '\r\n\t')
            if txt16 and printable / len(txt16) >= 0.85:
                return txt16
        except UnicodeDecodeError:
            pass
    return 'hex:' + sample[:256].hex()


def _parse_db_desc(buf: bytes, off: int, bits: int) -> dict[str, Any]:
    if bits == 64:
        # MDB_db on 64-bit: I(pad), H(flags), H(depth), Q(branch), Q(leaf), Q(overflow), Q(entries), Q(root) = 48 bytes
        pad, flags, depth, br, lf, ov, entries, root = struct.unpack_from('<IHHQQQQQ', buf, off)
        return {
            'pad': pad, 'flags': flags, 'depth': depth,
            'branch_pages': br, 'leaf_pages': lf, 'overflow_pages': ov,
            'entries': entries, 'root': root, 'size': 48,
        }
    pad, flags, depth, br, lf, ov, entries, root = struct.unpack_from('<IHHIIIII', buf, off)
    return {
        'pad': pad, 'flags': flags, 'depth': depth,
        'branch_pages': br, 'leaf_pages': lf, 'overflow_pages': ov,
        'entries': entries, 'root': root, 'size': 28,
    }


def _detect_meta(data: bytes) -> dict[str, Any]:
    if len(data) < 160:
        raise ValueError('file too small to be LMDB')
    # Detect header layout:
    #   - 64-bit LMDB v2 / lmdb-js: 24-byte page header (pgno u64 + txnid u64 + pad u16 + flags u16 + lower u16 + upper u16), magic at +24
    #   - 64-bit LMDB v1:           16-byte page header (pgno u64 + pad u32 + flags u16 + lower u16 + upper u16), magic at +16
    #   - 32-bit LMDB v1:           12-byte page header (pgno u32 + pad u16 + flags u16 + lower u16 + upper u16), magic at +12
    bits = 0
    hdr_sz = 16
    v2_hdr = False
    for cand_bits, cand_hdr, cand_v2 in ((64, 24, True), (64, 16, False), (32, 12, False)):
        if struct.unpack_from('<I', data, cand_hdr)[0] == LMDB_MAGIC:
            bits, hdr_sz, v2_hdr = cand_bits, cand_hdr, cand_v2
            break
    if not bits:
        for psize in (4096, 8192, 16384, 32768, 65536):
            for cand_bits, cand_hdr, cand_v2 in ((64, 24, True), (64, 16, False), (32, 12, False)):
                if len(data) > psize + cand_hdr + 4 and struct.unpack_from('<I', data, psize + cand_hdr)[0] == LMDB_MAGIC:
                    bits, hdr_sz, v2_hdr = cand_bits, cand_hdr, cand_v2
                    break
            if bits:
                break
    if not bits:
        raise ValueError('LMDB magic 0xBEEFC0DE not found')

    metas = []

    def _read_meta_at(base_off: int) -> dict[str, Any] | None:
        if base_off + hdr_sz + 136 > len(data):
            return None
        if v2_hdr:
            pgno, _ptxn, _pad, pflags, _lower, _upper = struct.unpack_from('<QQHHHH', data, base_off)
            magic, ver = struct.unpack_from('<II', data, base_off + 24)
            if magic != LMDB_MAGIC:
                return None
            _addr, mapsize = struct.unpack_from('<QQ', data, base_off + 32)
            free_db = _parse_db_desc(data, base_off + 48, 64)
            main_db = _parse_db_desc(data, base_off + 96, 64)
            last_pg, txnid = struct.unpack_from('<QQ', data, base_off + 144)
        elif bits == 64:
            pgno, _pad, pflags, _lower, _upper = struct.unpack_from('<QIHHH', data, base_off)
            magic, ver = struct.unpack_from('<II', data, base_off + 16)
            if magic != LMDB_MAGIC:
                return None
            _addr, mapsize = struct.unpack_from('<QQ', data, base_off + 24)
            free_db = _parse_db_desc(data, base_off + 40, 64)
            main_db = _parse_db_desc(data, base_off + 88, 64)
            last_pg, txnid = struct.unpack_from('<QQ', data, base_off + 136)
        else:
            pgno, _pad, pflags, _lower, _upper = struct.unpack_from('<IHHHH', data, base_off)
            magic, ver = struct.unpack_from('<II', data, base_off + 12)
            if magic != LMDB_MAGIC:
                return None
            _addr, mapsize = struct.unpack_from('<II', data, base_off + 20)
            free_db = _parse_db_desc(data, base_off + 28, 32)
            main_db = _parse_db_desc(data, base_off + 56, 32)
            last_pg, txnid = struct.unpack_from('<II', data, base_off + 84)
        psize = free_db['pad']
        if psize not in (1024, 2048, 4096, 8192, 16384, 32768, 65536):
            psize = 4096
        return {
            'bits': bits, 'hdr_sz': hdr_sz, 'v2_hdr': v2_hdr, 'page_size': psize, 'pgno': pgno,
            'version': ver, 'mapsize': mapsize, 'last_pg': last_pg, 'txnid': txnid,
            'free_db': free_db, 'main_db': main_db,
        }

    m0 = _read_meta_at(0)
    if m0:
        metas.append(m0)
        m1 = _read_meta_at(m0['page_size'])
        if m1:
            metas.append(m1)
    else:
        for psize in (4096, 8192, 16384):
            m1 = _read_meta_at(psize)
            if m1:
                metas.append(m1)
                break
    if not metas:
        raise ValueError('failed to parse LMDB meta pages')
    active = max(metas, key=lambda m: m['txnid'])
    active['all_metas'] = [{'pgno': m['pgno'], 'txnid': m['txnid'], 'entries': m['main_db']['entries']} for m in metas]
    return active


class LMDBReader:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self.meta = _detect_meta(self.data)
        self.bits = self.meta['bits']
        self.hdr_sz = self.meta['hdr_sz']
        self.v2_hdr = bool(self.meta.get('v2_hdr'))
        self.psize = self.meta['page_size']
        self.num_pages = len(self.data) // self.psize
        self.invalid_pgno = (1 << self.bits) - 1

    def _page_slice(self, pgno: int) -> tuple[int, int]:
        off = pgno * self.psize
        if off < 0 or off + self.hdr_sz > len(self.data):
            raise ValueError(f'page out of bounds: {pgno}')
        return off, min(off + self.psize, len(self.data))

    def _read_page_hdr(self, buf: bytes, base: int) -> tuple[int, int, int, int]:
        if self.v2_hdr:
            pgno, _ptxn, _pad, flags, lower, upper = struct.unpack_from('<QQHHHH', buf, base)
        elif self.bits == 64:
            pgno, _pad, flags, lower, upper = struct.unpack_from('<QIHHH', buf, base)
        else:
            pgno, _pad, flags, lower, upper = struct.unpack_from('<IHHHH', buf, base)
        return pgno, flags, lower, upper

    def _read_overflow(self, pgno: int, vlen: int) -> bytes:
        off = pgno * self.psize + self.hdr_sz
        if off < 0 or off >= len(self.data):
            return b''
        return self.data[off: off + vlen]

    def _walk_tree(self, root_pgno: int, *, buf: bytes | None = None, base_off: int = 0,
                   visited: set[int] | None = None, is_subpage: bool = False) -> list[tuple[bytes, bytes, int]]:
        """Walk LMDB B+tree (or inline subpage) returning [(key_bytes, val_bytes, node_flags)]."""
        if visited is None:
            visited = set()
        if not is_subpage:
            if root_pgno == self.invalid_pgno or root_pgno >= self.num_pages or root_pgno in visited:
                return []
            visited.add(root_pgno)
            buf = self.data
            base_off, end_off = self._page_slice(root_pgno)
        else:
            assert buf is not None
            end_off = len(buf)

        _pgno, flags, lower, upper = self._read_page_hdr(buf, base_off)
        # LMDB v2 (lmdb-js) stores lower as byte count of ptrs (relative to hdr_sz); v1 stores offset from page start
        nkeys = max(0, (lower // 2) if self.v2_hdr else ((lower - self.hdr_sz) // 2))
        out: list[tuple[bytes, bytes, int]] = []

        node_base = (base_off + self.hdr_sz) if self.v2_hdr else base_off
        if flags & P_BRANCH:
            for i in range(nkeys):
                ptr_off = base_off + self.hdr_sz + i * 2
                if ptr_off + 2 > end_off:
                    break
                n_off = struct.unpack_from('<H', buf, ptr_off)[0]
                abs_n = node_base + n_off
                if abs_n + 8 > end_off:
                    break
                if self.bits == 64:
                    lo, hi, _nf, _ks = struct.unpack_from('<HHHH', buf, abs_n)
                    child = lo | (hi << 16) | (_nf << 32)
                else:
                    lo, hi = struct.unpack_from('<HH', buf, abs_n)
                    child = lo | (hi << 16)
                out.extend(self._walk_tree(child, visited=visited))
        elif flags & P_LEAF2:
            # Fixed-size dup keys only (no values)
            ksize = upper
            if ksize > 0:
                pos = base_off + self.hdr_sz
                while pos + ksize <= end_off and len(out) < 50000:
                    out.append((buf[pos: pos + ksize], b'', 0))
                    pos += ksize
        elif flags & P_LEAF:
            for i in range(nkeys):
                ptr_off = base_off + self.hdr_sz + i * 2
                if ptr_off + 2 > end_off:
                    break
                n_off = struct.unpack_from('<H', buf, ptr_off)[0]
                abs_n = node_base + n_off
                if abs_n + 8 > end_off:
                    break
                lo, hi, nflags, ksize = struct.unpack_from('<HHHH', buf, abs_n)
                dsize = lo | (hi << 16)
                kstart = abs_n + 8
                kend = kstart + ksize
                if kend > end_off:
                    break
                key = buf[kstart:kend]
                if nflags & F_BIGDATA:
                    if kend + (8 if self.bits == 64 else 4) > end_off:
                        val = b''
                    else:
                        ov_pg = struct.unpack_from('<Q' if self.bits == 64 else '<I', buf, kend)[0]
                        val = self._read_overflow(ov_pg, dsize)
                else:
                    val = buf[kend: min(end_off, kend + dsize)]
                out.append((key, val, nflags))
        return out

    def dump_all(self, db_filter: str = '', query: str = '', limit: int = 200) -> dict[str, Any]:
        main_root = self.meta['main_db']['root']
        top_items = self._walk_tree(main_root)
        databases: dict[str, list[dict[str, Any]]] = {}
        q_low = (query or '').lower().strip()
        total_matched = 0

        def _add_record(db_name: str, k_bytes: bytes, v_bytes: bytes):
            nonlocal total_matched
            db_clean = db_name.rstrip('\x00')
            if db_filter and db_clean.lower() != db_filter.lower():
                return
            ks = _decode_bytes(k_bytes).rstrip('\x00')
            vs = _decode_bytes(v_bytes)
            # For binary/msgpack payloads (e.g. lmdb-js), also extract readable UTF-8/base64-JSON text preview
            preview = ''
            if vs.startswith('hex:'):
                frags = []
                decoded_hits = []
                for m in re.finditer(rb'[\x20-\x7e]{4,}', v_bytes[:65536]):
                    s = m.group(0).decode('ascii', errors='ignore').strip()
                    if not s:
                        continue
                    b64_cand = s
                    if 'eyJ' in s and not s.startswith('eyJ'):
                        idx_ey = s.find('eyJ')
                        if 0 < idx_ey <= 3:
                            b64_cand = s[idx_ey:]
                    if len(b64_cand) >= 24 and re.fullmatch(r'[A-Za-z0-9+/=_-]+', b64_cand):
                        try:
                            import base64
                            pad = '=' * (-len(b64_cand) % 4)
                            dec = base64.b64decode(b64_cand + pad, validate=False).decode('utf-8', errors='strict')
                            if dec.lstrip().startswith(('{', '[')):
                                decoded_hits.append(dec[:2400])
                                continue
                        except Exception:
                            pass
                    frags.append(s)
                combined = decoded_hits + frags
                if combined:
                    preview = ' | '.join(combined)[:3000]
            if q_low and (q_low not in ks.lower() and q_low not in vs.lower() and q_low not in preview.lower()):
                return
            total_matched += 1
            arr = databases.setdefault(db_clean, [])
            if len(arr) < limit:
                entry: dict[str, Any] = {'key': ks, 'value': vs, 'val_len': len(v_bytes)}
                if preview:
                    entry['text_preview'] = preview
                if vs.startswith(('{', '[')):
                    try:
                        entry['json'] = json.loads(vs)
                    except Exception:
                        pass
                arr.append(entry)

        for key, val, nflags in top_items:
            if nflags & F_SUBDATA:
                sub_name = _decode_bytes(key)
                desc_sz = 48 if self.bits == 64 else 28
                if len(val) >= desc_sz:
                    sub_desc = _parse_db_desc(val, 0, self.bits)
                    sub_items = self._walk_tree(sub_desc['root'])
                    for sk, sv, sf in sub_items:
                        if sf & F_SUBDATA and len(sv) >= self.hdr_sz:
                            # Inline sub-page (DUPSORT)
                            for dk, dv, _ in self._walk_tree(0, buf=sv, base_off=0, is_subpage=True):
                                _add_record(sub_name, sk, dk or dv)
                        else:
                            _add_record(sub_name, sk, sv)
            else:
                if nflags & F_DUPDATA and (nflags & F_SUBDATA):
                    pass
                _add_record('__main__', key, val)

        return {
            'file': str(self.path),
            'size': len(self.data),
            'bits': self.bits,
            'page_size': self.psize,
            'num_pages': self.num_pages,
            'txnid': self.meta['txnid'],
            'main_entries': self.meta['main_db']['entries'],
            'total_matched': total_matched,
            'databases': {k: {'count': len(v), 'records': v} for k, v in databases.items()},
        }

    def scan_raw(self, query: str = '', limit: int = 200) -> dict[str, Any]:
        """Scan all pages (including freed/unreferenced pages) for UTF-8 text / JSON / CJK fragments."""
        q_low = (query or '').lower().strip()
        # Extract contiguous UTF-8 printable/CJK runs of length >= 6 bytes
        chunks: list[dict[str, Any]] = []
        seen: set[str] = set()
        # Scan page by page so each hit records its page number for forensic provenance
        for pg in range(self.num_pages):
            pg_data = self.data[pg * self.psize: (pg + 1) * self.psize]
            # Split on null bytes / control bytes
            for m in re.finditer(rb'[\x20-\x7e\x09\x0a\x0d\x80-\xff]{6,}', pg_data):
                raw = m.group(0)
                try:
                    txt = raw.decode('utf-8')
                except UnicodeDecodeError:
                    txt = raw.decode('utf-8', errors='ignore')
                txt = txt.strip()
                if len(txt) < 6:
                    continue
                # Filter out random binary noise that survived errors='ignore'
                good = sum(1 for c in txt if c.isprintable() or c in '\r\n\t')
                if good / max(len(txt), 1) < 0.85:
                    continue
                if q_low and q_low not in txt.lower():
                    continue
                if txt in seen:
                    continue
                seen.add(txt)
                chunks.append({'page': pg, 'offset': pg * self.psize + m.start(), 'text': txt[:2000]})
                if len(chunks) >= limit:
                    break
            if len(chunks) >= limit:
                break
        return {
            'file': str(self.path),
            'page_size': self.psize,
            'num_pages': self.num_pages,
            'hits': len(chunks),
            'fragments': chunks,
        }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description='Pure-Python LMDB (.mdb) forensic reader & scanner')
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name in ('info', 'dump', 'scan'):
        sp = sub.add_parser(name)
        sp.add_argument('path', help='Path to .mdb / data.mdb file')
        sp.add_argument('--db', default='', help='Filter by sub-database name (dump)')
        sp.add_argument('--query', '-q', default='', help='Case-insensitive keyword filter')
        sp.add_argument('--limit', type=int, default=200, help='Max records/fragments')
        sp.add_argument('--json', action='store_true', dest='as_json', help='JSON output')
    args = ap.parse_args(argv)
    rdr = LMDBReader(args.path)
    if args.cmd == 'info':
        out = {
            'file': str(rdr.path), 'size': len(rdr.data), 'bits': rdr.bits,
            'page_size': rdr.psize, 'num_pages': rdr.num_pages,
            'txnid': rdr.meta['txnid'], 'main_db': rdr.meta['main_db'],
            'free_db': rdr.meta['free_db'], 'metas': rdr.meta['all_metas'],
        }
    elif args.cmd == 'dump':
        out = rdr.dump_all(db_filter=args.db, query=args.query, limit=args.limit)
    else:
        out = rdr.scan_raw(query=args.query, limit=args.limit)
    print(json.dumps(out, ensure_ascii=False, indent=None if args.as_json else 2))
    return 0


if __name__ == '__main__':
    sys.exit(main())

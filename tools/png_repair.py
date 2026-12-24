#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""General forensic PNG diagnostic & repair tool.

Handles common CTF/forensic PNG corruptions in one command:
  1. Missing/corrupted 8-byte PNG signature or leading garbage offset
  2. Modified IHDR width/height repaired via exact IHDR CRC32 brute-force
  3. Chunk type/CRC inspection, common single-byte chunk-name fixups & missing IEND
  4. Truncated or partially corrupted IDAT streams recovered via incremental
     zlib decompression + full PNG scanline unfiltering (None/Sub/Up/Average/Paeth)
  5. Trailing data after IEND + tEXt/zTXt/iTXt metadata extraction

Usage:
  python -I tools/png_repair.py --input damaged.png --out-dir scratch/png_fix
Output: single-line JSON summary.
"""
from __future__ import annotations

import argparse
import json
import struct
import zlib
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
MAX_DECOMP_BYTES = 128 * 1024 * 1024


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_rows(raw_bytes: bytes, width: int, height: int, bit_depth: int, color_type: int):
    """Reconstruct as many valid pixel rows as possible from partial/complete raw scanlines."""
    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in channels_map or bit_depth not in (8, 16):
        return None, 0, f"unsupported_mode(ct={color_type},bd={bit_depth})"
    ch = channels_map[color_type]
    bpp = ch * (bit_depth // 8)
    stride = width * bpp
    row_size = 1 + stride
    max_rows = min(height, len(raw_bytes) // row_size)
    if max_rows <= 0:
        return None, 0, "no_complete_scanline"

    prev = bytearray(stride)
    rows = []
    bad_filters = 0
    for y in range(max_rows):
        off = y * row_size
        ftype = raw_bytes[off]
        cur = bytearray(raw_bytes[off + 1 : off + 1 + stride])
        if ftype == 0:
            pass
        elif ftype == 1:  # Sub
            for i in range(bpp, stride):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif ftype == 2:  # Up
            for i in range(stride):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif ftype == 3:  # Average
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:  # Paeth
            for i in range(stride):
                a = cur[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + _paeth(a, b, c)) & 0xFF
        else:
            # Corrupted filter byte: fall back to raw bytes without aborting recovery
            bad_filters += 1
        rows.append(bytes(cur))
        prev = cur
    return rows, bad_filters, "ok"


def _write_clean_png(out_path: Path, width: int, height: int, bit_depth: int, color_type: int,
                     rows: list[bytes], plte: bytes | None = None):
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, len(rows), bit_depth, color_type, 0, 0, 0)
    raw_scan = b"".join(b"\x00" + r for r in rows)
    idat = zlib.compress(raw_scan, level=6)
    parts = [PNG_SIG, _chunk(b"IHDR", ihdr)]
    if plte is not None:
        parts.append(_chunk(b"PLTE", plte))
    parts.append(_chunk(b"IDAT", idat))
    parts.append(_chunk(b"IEND", b""))
    out_path.write_bytes(b"".join(parts))


def _salvage_zlib(idat_blob: bytes, max_bytes: int = MAX_DECOMP_BYTES) -> tuple[bytes, str]:
    """Extract maximum decompressed bytes even from a truncated or mid-corrupted zlib stream."""
    # Fast path: bounded streaming decompress
    d = zlib.decompressobj()
    try:
        out = d.decompress(idat_blob, max_bytes)
        if not d.unconsumed_tail and len(out) < max_bytes:
            out += d.flush(max_bytes - len(out))
        if d.unconsumed_tail:
            return out[:max_bytes], "capped_max_bytes"
        return out, "complete" if d.eof else "truncated_flushed"
    except zlib.error:
        pass
    # Slow salvage: feed small blocks so bytes before the corrupt block survive
    d2 = zlib.decompressobj()
    chunks = []
    total = 0
    step = 4096
    pos = 0
    n = len(idat_blob)
    while pos < n and total < max_bytes:
        blk = idat_blob[pos : pos + step]
        try:
            piece = d2.decompress(blk, max_bytes - total)
            chunks.append(piece)
            total += len(piece)
            pos += step
            if d2.unconsumed_tail:
                break
        except zlib.error:
            # Narrow down byte-by-byte inside the failing 4KB block
            if step > 1:
                step = max(1, step // 16)
                continue
            break
    try:
        if total < max_bytes:
            chunks.append(d2.flush(max_bytes - total))
    except zlib.error:
        pass
    return b"".join(chunks)[:max_bytes], "partial_salvaged"


def _parse_chunks(data: bytes):
    chunks = []
    pos = 8
    n = len(data)
    while pos + 8 <= n:
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        d_start = pos + 8
        d_end = d_start + length
        if d_end + 4 <= n:
            cdata = data[d_start:d_end]
            crc_stored = struct.unpack(">I", data[d_end : d_end + 4])[0]
            crc_calc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
            chunks.append({
                "offset": pos, "type": ctype, "length": length,
                "data": cdata, "crc_ok": (crc_stored == crc_calc),
                "crc_stored": crc_stored, "crc_calc": crc_calc,
                "truncated": False,
            })
            pos = d_end + 4
            if ctype == b"IEND":
                break
        else:
            # Truncated final chunk (very common in damaged IDAT!)
            cdata = data[d_start:n]
            chunks.append({
                "offset": pos, "type": ctype, "length": length,
                "data": cdata, "crc_ok": False,
                "crc_stored": None, "crc_calc": None,
                "truncated": True,
            })
            pos = n
            break
    trailing = data[pos:] if pos < n else b""
    return chunks, trailing


def _bruteforce_ihdr_wh(ihdr_data: bytes, target_crc: int, max_dim: int = 4096):
    if len(ihdr_data) != 13:
        return None
    w0, h0 = struct.unpack(">II", ihdr_data[:8])
    tail = ihdr_data[8:]
    # First try keeping width fixed (most CTF height edits only shrink height)
    if 1 <= w0 <= max_dim:
        prefix = b"IHDR" + struct.pack(">I", w0)
        for h in range(1, max_dim + 1):
            if (zlib.crc32(prefix + struct.pack(">I", h) + tail) & 0xFFFFFFFF) == target_crc:
                return (w0, h)
    # Next try keeping height fixed
    if 1 <= h0 <= max_dim:
        for w in range(1, max_dim + 1):
            if (zlib.crc32(b"IHDR" + struct.pack(">II", w, h0) + tail) & 0xFFFFFFFF) == target_crc:
                return (w, h0)
    return None


def repair_png(in_path: Path, out_dir: Path) -> dict:
    raw = in_path.read_bytes()
    out_dir.mkdir(parents=True, exist_ok=True)
    report: dict = {
        "input": str(in_path),
        "input_bytes": len(raw),
        "actions": [],
        "chunks": [],
        "text_chunks": [],
        "outputs": [],
    }

    # 1. Locate / fix PNG signature
    sig_pos = raw.find(PNG_SIG)
    if sig_pos > 0:
        report["actions"].append(f"stripped_leading_bytes:{sig_pos}")
        data = raw[sig_pos:]
    elif sig_pos == 0:
        data = raw
    else:
        # Check if IHDR exists at byte 12 (corrupted 8-byte signature)
        if len(raw) >= 29 and raw[12:16] == b"IHDR":
            report["actions"].append("fixed_corrupted_signature")
            data = PNG_SIG + raw[8:]
        else:
            ihdr_pos = raw.find(b"IHDR")
            if ihdr_pos >= 12:
                report["actions"].append(f"reconstructed_sig_from_ihdr_offset:{ihdr_pos}")
                data = PNG_SIG + raw[ihdr_pos - 4 :]
            else:
                report["ok"] = False
                report["error"] = "no_png_signature_or_ihdr"
                return report

    chunks, trailing = _parse_chunks(data)
    for c in chunks:
        report["chunks"].append({
            "type": c["type"].decode("latin1"),
            "offset": c["offset"],
            "length": c["length"],
            "actual_len": len(c["data"]),
            "crc_ok": c["crc_ok"],
            "truncated": c["truncated"],
        })
        if c["type"] in (b"tEXt", b"iTXt"):
            report["text_chunks"].append(c["data"].decode("utf-8", errors="replace")[:300])
        elif c["type"] == b"zTXt" and b"\x00" in c["data"]:
            k, _, rest = c["data"].partition(b"\x00")
            try:
                zd = zlib.decompressobj()
                val = zd.decompress(rest[1:], 65536).decode("utf-8", errors="replace")[:300]
                report["text_chunks"].append(f"{k.decode('latin1')}={val}")
            except Exception:
                pass

    if trailing:
        tr_path = out_dir / "trailing_data.bin"
        tr_path.write_bytes(trailing)
        report["trailing_bytes"] = len(trailing)
        report["trailing_head_hex"] = trailing[:32].hex()
        report["trailing_file"] = str(tr_path)
        report["actions"].append(f"extracted_trailing:{len(trailing)}B")

    ihdr_chunks = [c for c in chunks if c["type"] == b"IHDR"]
    if not ihdr_chunks or len(ihdr_chunks[0]["data"]) != 13:
        report["ok"] = False
        report["error"] = "missing_or_invalid_ihdr"
        return report

    ihdr = ihdr_chunks[0]
    w, h, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", ihdr["data"])
    report["ihdr"] = {
        "width": w, "height": h, "bit_depth": bit_depth,
        "color_type": color_type, "interlace": interlace, "crc_ok": ihdr["crc_ok"],
    }

    # 2. Repair IHDR width/height if CRC mismatch
    repaired_wh = None
    if not ihdr["crc_ok"] and ihdr["crc_stored"] is not None:
        repaired_wh = _bruteforce_ihdr_wh(ihdr["data"], ihdr["crc_stored"])
        if repaired_wh:
            w, h = repaired_wh
            ihdr["data"] = struct.pack(">IIBBBBB", w, h, bit_depth, color_type, comp, filt, interlace)
            ihdr["crc_ok"] = True
            report["actions"].append(f"repaired_ihdr_wh:{w}x{h}")
            # Save direct IHDR-patched PNG
            patched = bytearray(data)
            p_off = ihdr["offset"] + 8
            patched[p_off : p_off + 8] = struct.pack(">II", w, h)
            p_out = out_dir / "repaired_ihdr.png"
            p_out.write_bytes(bytes(patched))
            report["outputs"].append(str(p_out))

    # 3. Collect all IDAT payloads (including case-damaged idat/iDAT) & PLTE
    plte = next((c["data"] for c in chunks if c["type"] == b"PLTE"), None)
    idat_parts = [c["data"] for c in chunks if c["type"].upper() == b"IDAT"]
    if not idat_parts:
        report["ok"] = False
        report["error"] = "no_idat_chunks"
        return report
    idat_blob = b"".join(idat_parts)

    # 4. Salvage zlib stream and unfilter recoverable scanlines into a clean PNG
    raw_scan, zstatus = _salvage_zlib(idat_blob)
    report["zlib_status"] = zstatus
    report["decompressed_bytes"] = len(raw_scan)
    if interlace == 0 and raw_scan:
        rows, bad_f, ustatus = _unfilter_rows(raw_scan, w, h, bit_depth, color_type)
        report["unfilter_status"] = ustatus
        report["recovered_rows"] = len(rows) if rows else 0
        report["expected_rows"] = h
        report["bad_filter_rows"] = bad_f
        if rows:
            clean_out = out_dir / "repaired_clean.png"
            _write_clean_png(clean_out, w, h, bit_depth, color_type, rows, plte=plte)
            report["outputs"].append(str(clean_out))
            report["actions"].append(f"rebuilt_clean_png:{w}x{len(rows)}_of_{h}")

    # 5. Also verify PIL loadability on produced outputs
    pil_ok = []
    try:
        from PIL import Image, ImageFile
        ImageFile.LOAD_TRUNCATED_IMAGES = True
        for op in report["outputs"]:
            try:
                with Image.open(op) as im:
                    im.load()
                    pil_ok.append({"file": op, "size": list(im.size), "mode": im.mode})
            except Exception as exc:
                pil_ok.append({"file": op, "error": str(exc)[:120]})
    except ImportError:
        pass
    if pil_ok:
        report["pil_check"] = pil_ok
    report["ok"] = bool(report["outputs"])
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="Forensic PNG repair & partial IDAT salvage")
    ap.add_argument("pos_input", nargs="?", help="Optional positional damaged PNG file path")
    ap.add_argument("-i", "--input", dest="opt_input", help="Damaged PNG file path")
    ap.add_argument("-o", "--out-dir", dest="out_dir", required=True, help="Output directory (e.g. scratch/png_fix)")
    args = ap.parse_args()
    inp = args.opt_input or args.pos_input
    if not inp:
        ap.error("the following arguments are required: --input (or positional input)")
    res = repair_png(Path(inp), Path(args.out_dir))
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 2


if __name__ == "__main__":
    raise SystemExit(main())

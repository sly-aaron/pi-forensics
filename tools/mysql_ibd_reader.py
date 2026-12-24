#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
纯 Python 零依赖 MySQL InnoDB (.ibd/.frm/SDI) 与 Binlog 物理取证直读器。

无需启动 mysqld 服务，直接只读解析：
  1. MySQL 8.0 InnoDB .ibd（页内 FIL_PAGE_SDI=17853 压缩 JSON 表结构 + 叶子页物理记录）
  2. MySQL 5.7 InnoDB .ibd + .frm（.frm 二进制列定义 + 叶子页物理记录）
  3. 同步恢复活记录（_deleted=0）与已删除记录（PAGE_FREE 链表及堆内 delete-marked 槽位，_deleted=1）
  4. MySQL Binary Log（binlog.000xxx）中的 QUERY_EVENT 与 ROW 事件（WRITE/UPDATE/DELETE_ROWS 前后镜像）

子命令：
  python -I tools/mysql_ibd_reader.py inspect  --ibd path/to/t.ibd [--frm path/to/t.frm] [--json]
  python -I tools/mysql_ibd_reader.py export   --ibd path/to/t.ibd [--frm path/to/t.frm] [--out out.sqlite] [--include-deleted] [--limit 5000] [--json]
  python -I tools/mysql_ibd_reader.py binlog   --input path/to/binlog.000001 [--out out.sqlite] [--keyword xxx] [--limit 5000] [--json]
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sqlite3
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

# InnoDB page types (FIL_PAGE_TYPE at offset 24)
FIL_PAGE_INDEX = 17855       # 0x45bf B-tree node
FIL_PAGE_SDI = 17853         # 0x45bd MySQL 8.0 Serialized Dictionary Information
FIL_PAGE_FSP_HDR = 8         # File Space Header
FIL_PAGE_INODE = 3

# MySQL internal field type codes (enum_field_types)
MYSQL_TYPE_DECIMAL = 0
MYSQL_TYPE_TINY = 1
MYSQL_TYPE_SHORT = 2
MYSQL_TYPE_LONG = 3
MYSQL_TYPE_FLOAT = 4
MYSQL_TYPE_DOUBLE = 5
MYSQL_TYPE_NULL = 6
MYSQL_TYPE_TIMESTAMP = 7
MYSQL_TYPE_LONGLONG = 8
MYSQL_TYPE_INT24 = 9
MYSQL_TYPE_DATE = 10
MYSQL_TYPE_TIME = 11
MYSQL_TYPE_DATETIME = 12
MYSQL_TYPE_YEAR = 13
MYSQL_TYPE_NEWDATE = 14
MYSQL_TYPE_VARCHAR = 15
MYSQL_TYPE_BIT = 16
MYSQL_TYPE_TIMESTAMP2 = 17
MYSQL_TYPE_DATETIME2 = 18
MYSQL_TYPE_TIME2 = 19
MYSQL_TYPE_JSON = 245
MYSQL_TYPE_NEWDECIMAL = 246
MYSQL_TYPE_ENUM = 247
MYSQL_TYPE_SET = 248
MYSQL_TYPE_TINY_BLOB = 249
MYSQL_TYPE_MEDIUM_BLOB = 250
MYSQL_TYPE_LONG_BLOB = 251
MYSQL_TYPE_BLOB = 252
MYSQL_TYPE_VAR_STRING = 253
MYSQL_TYPE_STRING = 254
MYSQL_TYPE_GEOMETRY = 255

# MySQL 8.0 dd_object column types (dd::enum_column_types, 1-indexed)
DD_COL_TYPE_MAP = {
    1: "DECIMAL",
    2: "TINYINT",
    3: "SMALLINT",
    4: "INT",
    5: "FLOAT",
    6: "DOUBLE",
    7: "NULL",
    8: "TIMESTAMP",
    9: "BIGINT",
    10: "MEDIUMINT",
    11: "DATE",
    12: "TIME",
    13: "DATETIME",
    14: "YEAR",
    15: "DATE",
    16: "VARCHAR",
    17: "BIT",
    18: "TIMESTAMP2",
    19: "DATETIME2",
    20: "TIME2",
    21: "NEWDECIMAL",
    22: "ENUM",
    23: "SET",
    24: "TINYBLOB",
    25: "MEDIUMBLOB",
    26: "LONGBLOB",
    27: "BLOB",
    28: "VARCHAR",
    29: "CHAR",
    30: "GEOMETRY",
    31: "JSON",
}

FRM_TYPE_MAP = {
    MYSQL_TYPE_DECIMAL: "DECIMAL",
    MYSQL_TYPE_TINY: "TINYINT",
    MYSQL_TYPE_SHORT: "SMALLINT",
    MYSQL_TYPE_LONG: "INT",
    MYSQL_TYPE_FLOAT: "FLOAT",
    MYSQL_TYPE_DOUBLE: "DOUBLE",
    MYSQL_TYPE_TIMESTAMP: "TIMESTAMP",
    MYSQL_TYPE_LONGLONG: "BIGINT",
    MYSQL_TYPE_INT24: "MEDIUMINT",
    MYSQL_TYPE_DATE: "DATE",
    MYSQL_TYPE_TIME: "TIME",
    MYSQL_TYPE_DATETIME: "DATETIME",
    MYSQL_TYPE_YEAR: "YEAR",
    MYSQL_TYPE_NEWDATE: "DATE",
    MYSQL_TYPE_VARCHAR: "VARCHAR",
    MYSQL_TYPE_BIT: "BIT",
    MYSQL_TYPE_TIMESTAMP2: "TIMESTAMP2",
    MYSQL_TYPE_DATETIME2: "DATETIME2",
    MYSQL_TYPE_TIME2: "TIME2",
    MYSQL_TYPE_JSON: "JSON",
    MYSQL_TYPE_NEWDECIMAL: "NEWDECIMAL",
    MYSQL_TYPE_ENUM: "ENUM",
    MYSQL_TYPE_SET: "SET",
    MYSQL_TYPE_TINY_BLOB: "TINYBLOB",
    MYSQL_TYPE_MEDIUM_BLOB: "MEDIUMBLOB",
    MYSQL_TYPE_LONG_BLOB: "LONGBLOB",
    MYSQL_TYPE_BLOB: "BLOB",
    MYSQL_TYPE_VAR_STRING: "VARCHAR",
    MYSQL_TYPE_STRING: "CHAR",
    MYSQL_TYPE_GEOMETRY: "GEOMETRY",
}

VAR_TYPES = {"VARCHAR", "VARBINARY", "BLOB", "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "TEXT", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "JSON", "GEOMETRY"}
BLOB_TYPES = {"BLOB", "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "TEXT", "TINYTEXT", "MEDIUMTEXT", "LONGTEXT", "JSON", "GEOMETRY"}


def detect_page_size(data: bytes) -> int:
    """Detect InnoDB page size from FSP_SPACE_FLAGS on page 0 (default 16384)."""
    if len(data) < 64:
        return 16384
    try:
        # FSP_SPACE_FLAGS is at offset 38 + 16 = 54
        flags = struct.unpack_from(">I", data, 54)[0]
        ssize = (flags >> 6) & 0x0F
        if ssize == 0:
            return 16384
        if 1 <= ssize <= 7:
            return 1 << (ssize + 9)
    except Exception:
        pass
    return 16384


def _decode_sdi_from_ibd(data: bytes, page_size: int) -> list[dict[str, Any]]:
    """Extract MySQL 8.0 SDI JSON objects from FIL_PAGE_SDI pages."""
    objs: list[dict[str, Any]] = []
    num_pages = len(data) // page_size
    for pno in range(num_pages):
        off = pno * page_size
        page = data[off : off + page_size]
        ptype = struct.unpack_from(">H", page, 24)[0]
        if ptype != FIL_PAGE_SDI:
            continue
        # Walk records in SDI leaf page (level at 38+26=64)
        level = struct.unpack_from(">H", page, 64)[0]
        if level != 0:
            continue
        # Infimum is at offset 99 (compact)
        cur = 99
        visited = set()
        for _ in range(4096):
            if cur in visited or cur < 99 or cur >= page_size - 8:
                break
            visited.add(cur)
            nxt_rel = struct.unpack_from(">h", page, cur - 2)[0]
            if cur != 99:
                # SDI record layout (COMPACT):
                # type(4B) + id(8B) + trx_id(6B) + roll_ptr(7B) + uncomp_len(4B) + comp_len(4B) + zlib_data
                # Variable-length header precedes the 5-byte fixed record header.
                info_bits = (page[cur - 5] >> 4) & 0x0F
                deleted = bool(info_bits & 0x02)
                if not deleted and cur + 33 < page_size:
                    try:
                        # Fixed 4+8+6+7+4+4 = 33 bytes
                        uncomp_len, comp_len = struct.unpack_from(">II", page, cur + 25)
                        if 2 <= comp_len <= page_size and cur + 33 + comp_len <= page_size:
                            blob = page[cur + 33 : cur + 33 + comp_len]
                            raw_json = zlib.decompress(blob)
                            if len(raw_json) == uncomp_len or raw_json.lstrip().startswith(b"{"):
                                objs.append(json.loads(raw_json.decode("utf-8", "replace")))
                    except Exception:
                        pass
            if nxt_rel == 0:
                break
            cur = (cur + nxt_rel) & 0xFFFF
            if cur == 112:  # Supremum
                break
        # Fallback brute-force zlib stream scan on SDI page if record walk missed external/unusual layout
        if not objs:
            pos = 99
            while True:
                idx = page.find(b"\x78\x9c", pos)
                if idx < 0:
                    idx = page.find(b"\x78\xda", pos)
                if idx < 0:
                    break
                try:
                    dec = zlib.decompress(page[idx:])
                    if dec.lstrip().startswith(b"{") and b"dd_object" in dec:
                        objs.append(json.loads(dec.decode("utf-8", "replace")))
                except Exception:
                    pass
                pos = idx + 2
    return objs


def _schema_from_sdi(sdi_objs: list[dict[str, Any]]) -> dict[str, Any] | None:
    for obj in sdi_objs:
        if obj.get("dd_object_type") != "Table":
            continue
        dd = obj.get("dd_object") or {}
        tname = dd.get("name") or "table"
        cols = []
        raw_cols = dd.get("columns") or []
        by_opx = {}
        for c in raw_cols:
            if not isinstance(c, dict):
                continue
            cname = str(c.get("name") or "")
            # hidden: 1=Visible, 2=SE(DB_TRX_ID/DB_ROLL_PTR/DB_ROW_ID), 3=SQL, 4=User
            hidden = int(c.get("hidden") or 1)
            if hidden != 1 or cname in ("DB_TRX_ID", "DB_ROLL_PTR", "DB_ROW_ID"):
                continue
            ctype_id = int(c.get("type") or 0)
            ctype = DD_COL_TYPE_MAP.get(ctype_id, "VARCHAR")
            col_utf8 = str(c.get("column_type_utf8") or "").lower()
            if "text" in col_utf8:
                ctype = "TEXT"
            elif "varbinary" in col_utf8:
                ctype = "VARBINARY"
            elif "binary" in col_utf8 and ctype == "CHAR":
                ctype = "BINARY"
            elif "char" in col_utf8 and ctype == "CHAR":
                ctype = "CHAR"
            elif "decimal" in col_utf8 or "numeric" in col_utf8:
                ctype = "NEWDECIMAL"
            elif "datetime" in col_utf8:
                ctype = "DATETIME2"
            elif "timestamp" in col_utf8:
                ctype = "TIMESTAMP2"
            elif "time" in col_utf8 and "datetime" not in col_utf8 and "timestamp" not in col_utf8:
                ctype = "TIME2"
            char_len = int(c.get("char_length") or 0)
            num_prec = int(c.get("numeric_precision") or 0)
            num_scale = int(c.get("numeric_scale") or 0)
            dt_prec = int(c.get("datetime_precision") or 0)
            col_def = {
                "name": cname,
                "type": ctype,
                "nullable": bool(c.get("is_nullable", True)),
                "unsigned": bool(c.get("is_unsigned", False)),
                "char_length": char_len,
                "precision": num_prec,
                "scale": num_scale,
                "datetime_precision": dt_prec,
                "collation_id": int(c.get("collation_id") or 0),
                "column_type_utf8": col_utf8,
                "ordinal": int(c.get("ordinal_position") or len(cols) + 1),
                "is_pk": False,
            }
            cols.append(col_def)
            by_opx[int(c.get("ordinal_position") or len(cols))] = col_def

        pk_names: list[str] = []
        indexes = dd.get("indexes") or []
        for idx in indexes:
            if not isinstance(idx, dict):
                continue
            if int(idx.get("type") or 0) == 1 or str(idx.get("name") or "").upper() == "PRIMARY":
                for el in idx.get("elements") or []:
                    if not isinstance(el, dict):
                        continue
                    c_opx = int(el.get("column_opx", -1))
                    if 0 <= c_opx < len(raw_cols):
                        rc = raw_cols[c_opx]
                        if int(rc.get("hidden") or 1) == 1:
                            nm = str(rc.get("name") or "")
                            if nm and nm not in pk_names:
                                pk_names.append(nm)
                break
        for c in cols:
            if c["name"] in pk_names:
                c["is_pk"] = True
        return {
            "table": tname,
            "schema_source": "sdi",
            "columns": cols,
            "pk_columns": pk_names,
        }
    return None


def _schema_from_frm(frm_path: Path) -> dict[str, Any] | None:
    """Minimal MySQL 5.7 .frm binary parser for column names, types, nullability, lengths."""
    raw = frm_path.read_bytes()
    if len(raw) < 64 or raw[:2] != b"\xfe\x01":
        return None
    io_size = struct.unpack_from("<H", raw, 6)[0] or 4096
    # Column info section offset (form_pos)
    # In MySQL .frm header: keyinfo at offset 0x1000, form_info at io_size * n
    # Locate form_pos via header offsets:
    # bytes 10..14: length; bytes 28..30: key_length; bytes 34..36: max_rows
    # Standard MySQL frm layout: form_pos is stored at offset 64+... or locate 0xff names block.
    # More reliably, read `screens_pos` from header:
    # offset 6: io_size (2B), offset 14: tmp_key_length (2B), offset 16: rec_length (2B)
    # form_pos is at offset 0x000a? No: in sql/table.cc:
    #   keyinfo_offset = io_size (usually 0x1000)
    #   form_pos = uint4korr(head + 64) if present? Actually form_pos = io_size * ((uint2korr(head+14)+io_size-1)//io_size) + ...
    # Let's compute using standard table.cc formula:
    #   pos = ((uint4korr(head + 6) ... )) -> Actually head[6..8]=io_size,
    #   In MySQL 5.x: key_pos = io_size; if head[2]==9/10:
    #   form_pos is at the next io_size boundary after key_info, OR find `0x00 0x00` + column metadata block.
    # Let's read the exact offset stored at offset 258 (0x102) or scan page boundaries!
    rec_pos = struct.unpack_from("<H", raw, 16)[0]
    # Look for the form_info block which starts with two bytes of screen info and at offset +258 has n_fields:
    form_pos = None
    # Standard formula in mysqlfrm / table.cc:
    # form_pos = ((key_pos + key_length + io_size - 1) // io_size) * io_size + ...
    # Even simpler: at offset 6 + ... actually `head[64:]` contains `forminfo` length? No,
    # In MySQL 5.5-5.7 .frm:
    #   offset 0x06 (2B): io_size
    #   offset 0x0e (2B): key_info_length (if < 0xffff)
    #   offset 0x10 (2B): rec_length
    #   offset 0x2f (4B): key_info_length (if extended)
    #   form_pos = ((io_size + key_info_len) rounded up to io_size) + rec_info_pages
    # And inside the `column_info` block (at `col_info_pos = form_pos + 288`):
    #   col_info_pos + 0 (2B): n_fields
    #   col_info_pos + 2 (2B): pos_len (length of field_name + screen area)
    #   col_info_pos + 4 (2B): tot_length
    #   col_info_pos + 6 (2B): no_empty
    #   col_info_pos + 8 (2B): int_length
    #   col_info_pos + 10 (2B): n_length (length of \xff-delimited field names!)
    # Let's find the exact `col_info_pos` by validating the `\xff`-delimited column name list!
    cols: list[dict[str, Any]] = []
    # Scan for the \xff-delimited column names block right after field descriptors (17 bytes each)
    # Try standard candidate form_pos values first (multiples of 512/4096)
    candidates = []
    for base in range(io_size, len(raw) - 320, 512):
        col_pos = base + 288
        if col_pos + 20 > len(raw):
            break
        n_fields = struct.unpack_from("<H", raw, col_pos)[0]
        if not (1 <= n_fields <= 512):
            continue
        pos_len = struct.unpack_from("<H", raw, col_pos + 2)[0]
        n_length = struct.unpack_from("<H", raw, col_pos + 10)[0]
        fields_start = col_pos + 28 + pos_len
        names_start = fields_start + n_fields * 17
        if names_start + n_length <= len(raw) and n_length >= n_fields + 2:
            if raw[names_start : names_start + 1] == b"\xff" and raw[names_start + n_length - 1 : names_start + n_length] in (b"\xff", b"\x00"):
                names_blob = raw[names_start : names_start + n_length]
                parts = [p.decode("utf-8", "replace") for p in names_blob.strip(b"\x00").split(b"\xff") if p]
                if len(parts) == n_fields and all(re.fullmatch(r"[A-Za-z0-9_$\u4e00-\u9fff]{1,64}", p) for p in parts):
                    candidates.append((col_pos, n_fields, fields_start, parts))
                    break
    if not candidates:
        return None
    col_pos, n_fields, fields_start, names = candidates[0]
    for i in range(n_fields):
        f_off = fields_start + i * 17
        f_len = struct.unpack_from("<H", raw, f_off + 3)[0]
        pack_flag = struct.unpack_from("<H", raw, f_off + 8)[0]
        ftype_code = raw[f_off + 13]
        ctype = FRM_TYPE_MAP.get(ftype_code, "VARCHAR")
        nullable = bool(pack_flag & 32768)  # FIELDFLAG_MAYBE_NULL
        # Actual MySQL 5.7 sql/field.h:
        #   FIELDFLAG_DECIMAL = 1 (SET for SIGNED integers/decimals, CLEAR for UNSIGNED)
        #   FIELDFLAG_MAYBE_NULL = 32768
        is_signed_int = bool(pack_flag & 1)
        scale = (pack_flag >> 8) & 0x1F if ctype in ("DECIMAL", "NEWDECIMAL") else 0
        if ctype in ("DECIMAL", "NEWDECIMAL"):
            # .frm field_length is display width (includes sign char if signed + dot if scale > 0)
            overhead = (1 if is_signed_int else 0) + (1 if scale > 0 else 0)
            dec_prec = max(scale + 1, f_len - overhead)
        else:
            dec_prec = f_len
        cols.append({
            "name": names[i],
            "type": ctype,
            "nullable": nullable,
            "unsigned": (not is_signed_int) if ctype in ("TINYINT", "SMALLINT", "MEDIUMINT", "INT", "BIGINT", "DECIMAL", "NEWDECIMAL") else False,
            "char_length": f_len,
            "precision": dec_prec,
            "scale": scale,
            "datetime_precision": 0,
            "collation_id": 0,
            "column_type_utf8": ctype.lower(),
            "ordinal": i + 1,
            "is_pk": False,
        })
    # Try to parse PRIMARY KEY from key_info section at offset io_size
    pk_names: list[str] = []
    try:
        kpos = io_size
        n_keys = raw[kpos]
        if 1 <= n_keys <= 64:
            # First key header is at kpos + 6 (8 bytes each key header: flags(2), key_len(2), key_parts(1), alg(1), block_size(2))
            k_flags, k_len, k_parts = struct.unpack_from("<HHB", raw, kpos + 6)
            part_off = kpos + 6 + 8
            # If first key is PRIMARY (usually unique flag bit 0 = 1)
            if (k_flags & 1) and 1 <= k_parts <= len(cols):
                for pi in range(k_parts):
                    fieldnr = struct.unpack_from("<H", raw, part_off + pi * 9)[0] & 0x3FFF
                    if 1 <= fieldnr <= len(cols):
                        nm = cols[fieldnr - 1]["name"]
                        if nm not in pk_names:
                            pk_names.append(nm)
    except Exception:
        pass
    for c in cols:
        if c["name"] in pk_names:
            c["is_pk"] = True
    return {
        "table": frm_path.stem,
        "schema_source": "frm",
        "columns": cols,
        "pk_columns": pk_names,
    }


def _decimal_byte_size(precision: int, scale: int) -> int:
    intg = max(0, precision - scale)
    frac = max(0, scale)
    dig2bytes = (0, 1, 1, 2, 2, 3, 3, 4, 4, 4)
    return (intg // 9) * 4 + dig2bytes[intg % 9] + (frac // 9) * 4 + dig2bytes[frac % 9]


def _decode_newdecimal(buf: bytes, precision: int, scale: int) -> str:
    if not buf:
        return "0"
    b = bytearray(buf)
    negative = not bool(b[0] & 0x80)
    b[0] ^= 0x80
    if negative:
        for i in range(len(b)):
            b[i] ^= 0xFF
    dig2bytes = (0, 1, 1, 2, 2, 3, 3, 4, 4, 4)
    intg = max(0, precision - scale)
    frac = max(0, scale)
    pos = 0
    int_parts = []
    intg0 = intg // 9
    intg0x = intg % 9
    if intg0x:
        sz = dig2bytes[intg0x]
        val = int.from_bytes(b[pos : pos + sz], "big")
        pos += sz
        int_parts.append(str(val))
    for _ in range(intg0):
        val = int.from_bytes(b[pos : pos + 4], "big")
        pos += 4
        int_parts.append(f"{val:09d}" if int_parts else str(val))
    int_str = "".join(int_parts).lstrip("0") or "0"
    frac_parts = []
    frac0 = frac // 9
    frac0x = frac % 9
    for _ in range(frac0):
        val = int.from_bytes(b[pos : pos + 4], "big")
        pos += 4
        frac_parts.append(f"{val:09d}")
    if frac0x:
        sz = dig2bytes[frac0x]
        val = int.from_bytes(b[pos : pos + sz], "big")
        pos += sz
        frac_parts.append(f"{val:0{frac0x}d}")
    sign = "-" if negative else ""
    if frac_parts:
        return f"{sign}{int_str}.{''.join(frac_parts)}"
    return f"{sign}{int_str}"


def _fixed_size(col: dict[str, Any]) -> int | None:
    t = col["type"]
    if t in VAR_TYPES:
        return None
    if t == "TINYINT":
        return 1
    if t == "SMALLINT":
        return 2
    if t == "MEDIUMINT":
        return 3
    if t == "INT":
        return 4
    if t == "BIGINT":
        return 8
    if t == "FLOAT":
        return 4
    if t == "DOUBLE":
        return 8
    if t == "YEAR":
        return 1
    if t == "DATE":
        return 3
    if t in ("TIMESTAMP",):
        return 4
    if t == "DATETIME":
        return 8
    if t == "TIMESTAMP2":
        fsp = int(col.get("datetime_precision") or 0)
        return 4 + (fsp + 1) // 2
    if t == "DATETIME2":
        fsp = int(col.get("datetime_precision") or 0)
        return 5 + (fsp + 1) // 2
    if t == "TIME2":
        fsp = int(col.get("datetime_precision") or 0)
        return 3 + (fsp + 1) // 2
    if t == "TIME":
        return 3
    if t in ("DECIMAL", "NEWDECIMAL"):
        p = int(col.get("precision") or 10)
        s = int(col.get("scale") or 0)
        return _decimal_byte_size(p, s)
    if t == "ENUM":
        return 1 if int(col.get("char_length") or 1) <= 1 else 2
    if t == "SET":
        return max(1, min(8, int(col.get("char_length") or 1)))
    if t == "BIT":
        return max(1, (int(col.get("char_length") or 1) + 7) // 8)
    if t in ("CHAR", "BINARY"):
        # Single-byte charset CHAR (latin1/ascii/binary) is fixed-length;
        # multi-byte charset CHAR (utf8mb3/utf8mb4) is variable-length in COMPACT/DYNAMIC.
        cl = int(col.get("char_length") or 1)
        cid = int(col.get("collation_id") or 0)
        if t == "CHAR" and cl > 0:
            if cid in (8, 11, 47, 48, 49, 63, 65):
                return cl
            return None
        return cl
    return None


def _decode_field(col: dict[str, Any], raw: bytes) -> Any:
    t = col["type"]
    unsigned = bool(col.get("unsigned"))
    try:
        if t in ("TINYINT", "SMALLINT", "MEDIUMINT", "INT", "BIGINT"):
            n = len(raw)
            v = int.from_bytes(raw, "big", signed=False)
            if not unsigned:
                msb = 1 << (n * 8 - 1)
                v = v - msb
            return v
        if t == "FLOAT" and len(raw) == 4:
            return round(struct.unpack("<f", raw)[0], 6)
        if t == "DOUBLE" and len(raw) == 8:
            return struct.unpack("<d", raw)[0]
        if t == "YEAR" and len(raw) == 1:
            return 1900 + raw[0] if raw[0] else 0
        if t == "DATE" and len(raw) == 3:
            v = int.from_bytes(raw, "big") ^ 0x800000
            day = v & 0x1F
            month = (v >> 5) & 0x0F
            year = v >> 9
            return f"{year:04d}-{month:02d}-{day:02d}"
        if t == "TIMESTAMP" and len(raw) == 4:
            v = struct.unpack(">I", raw)[0]
            return datetime.datetime.fromtimestamp(v, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if v else "0000-00-00 00:00:00"
        if t == "TIMESTAMP2" and len(raw) >= 4:
            v = struct.unpack(">I", raw[:4])[0]
            return datetime.datetime.fromtimestamp(v, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if v else "0000-00-00 00:00:00"
        if t == "DATETIME" and len(raw) == 8:
            v = struct.unpack(">Q", raw)[0] ^ (1 << 63)
            d, tm = divmod(v, 1000000)
            y, mo = divmod(d, 10000)
            mo, dy = divmod(mo, 100)
            h, mn = divmod(tm, 10000)
            mn, sc = divmod(mn, 100)
            return f"{y:04d}-{mo:02d}-{dy:02d} {h:02d}:{mn:02d}:{sc:02d}"
        if t == "DATETIME2" and len(raw) >= 5:
            v = int.from_bytes(raw[:5], "big") ^ (1 << 39)
            ym = (v >> 22) & 0x1FFFF
            year, month = divmod(ym, 13)
            day = (v >> 17) & 0x1F
            hour = (v >> 12) & 0x1F
            minute = (v >> 6) & 0x3F
            sec = v & 0x3F
            return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{sec:02d}"
        if t == "TIME2" and len(raw) >= 3:
            v = int.from_bytes(raw[:3], "big") - 0x800000
            neg = v < 0
            v = abs(v)
            h = (v >> 12) & 0x3FF
            m = (v >> 6) & 0x3F
            s = v & 0x3F
            return f"{'-' if neg else ''}{h:02d}:{m:02d}:{s:02d}"
        if t in ("DECIMAL", "NEWDECIMAL"):
            return _decode_newdecimal(raw, int(col.get("precision") or 10), int(col.get("scale") or 0))
        if t in ("VARBINARY", "BINARY", "BLOB", "TINYBLOB", "MEDIUMBLOB", "LONGBLOB", "GEOMETRY"):
            try:
                txt = raw.decode("utf-8")
                if all(ch.isprintable() or ch in "\r\n\t" for ch in txt):
                    return txt
            except UnicodeDecodeError:
                pass
            return "0x" + raw.hex()
        if t in ("ENUM", "SET", "BIT"):
            return int.from_bytes(raw, "big")
        return raw.decode("utf-8", "replace").rstrip("\x00")
    except Exception:
        return "0x" + raw.hex()


def _clustered_order(schema: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    cols = schema["columns"]
    pk_names = schema.get("pk_columns") or []
    by_name = {c["name"]: c for c in cols}
    pk_cols = [by_name[n] for n in pk_names if n in by_name]
    has_implicit_row_id = not bool(pk_cols)
    pk_set = {c["name"] for c in pk_cols}
    non_pk = [c for c in cols if c["name"] not in pk_set]
    return pk_cols, non_pk, has_implicit_row_id


def _parse_compact_record(page: bytes, rec_off: int, pk_cols: list[dict[str, Any]], non_pk: list[dict[str, Any]], has_implicit_row_id: bool) -> dict[str, Any] | None:
    if rec_off < 120 or rec_off >= len(page) - 8:
        return None
    all_cols = pk_cols + non_pk
    nullable_cols = [c for c in all_cols if c.get("nullable")]
    null_bytes = (len(nullable_cols) + 7) // 8
    # Read backwards from rec_off - 5: first NULL bitmap, then variable-length field sizes
    hdr_end = rec_off - 5
    if hdr_end - null_bytes < 99:
        return None
    null_bitmap = page[hdr_end - null_bytes : hdr_end]
    null_map: dict[str, bool] = {}
    for i, c in enumerate(nullable_cols):
        byte_idx = null_bytes - 1 - (i // 8)
        bit_idx = i % 8
        null_map[c["name"]] = bool(null_bitmap[byte_idx] & (1 << bit_idx))

    var_lens: dict[str, int] = {}
    cur_hdr = hdr_end - null_bytes - 1
    for c in all_cols:
        if null_map.get(c["name"]):
            continue
        if _fixed_size(c) is not None:
            continue
        if cur_hdr < 99:
            return None
        b1 = page[cur_hdr]
        cur_hdr -= 1
        max_len = int(c.get("char_length") or 255)
        is_blob = c["type"] in BLOB_TYPES
        if (b1 & 0x80) and (max_len > 255 or is_blob):
            if cur_hdr < 99:
                return None
            b2 = page[cur_hdr]
            cur_hdr -= 1
            if b1 & 0x40:
                # External off-page pointer: 14-bit length in InnoDB COMPACT/DYNAMIC
                # already includes the trailing 20-byte external page pointer.
                var_lens[c["name"]] = ((b1 & 0x3F) << 8) | b2
            else:
                var_lens[c["name"]] = ((b1 & 0x3F) << 8) | b2
        else:
            var_lens[c["name"]] = b1

    pos = rec_off
    row: dict[str, Any] = {}
    if has_implicit_row_id:
        pos += 6  # DB_ROW_ID
    for c in pk_cols:
        if null_map.get(c["name"]):
            row[c["name"]] = None
            continue
        flen = _fixed_size(c)
        if flen is None:
            flen = var_lens.get(c["name"], 0)
        if pos + flen > len(page) - 8:
            return None
        row[c["name"]] = _decode_field(c, page[pos : pos + flen])
        pos += flen
    # Skip DB_TRX_ID (6B) + DB_ROLL_PTR (7B)
    pos += 13
    for c in non_pk:
        if null_map.get(c["name"]):
            row[c["name"]] = None
            continue
        flen = _fixed_size(c)
        if flen is None:
            flen = var_lens.get(c["name"], 0)
        if pos + flen > len(page) - 8:
            return None
        row[c["name"]] = _decode_field(c, page[pos : pos + flen])
        pos += flen
    return row


def parse_ibd(ibd_path: Path, frm_path: Path | None = None, include_deleted: bool = True, limit: int = 50000) -> dict[str, Any]:
    data = ibd_path.read_bytes()
    page_size = detect_page_size(data)
    num_pages = len(data) // page_size
    page_types: dict[int, int] = {}
    for pno in range(num_pages):
        pt = struct.unpack_from(">H", data, pno * page_size + 24)[0]
        page_types[pt] = page_types.get(pt, 0) + 1

    sdi_objs = _decode_sdi_from_ibd(data, page_size)
    schema = _schema_from_sdi(sdi_objs)
    if schema is None and frm_path and frm_path.is_file():
        schema = _schema_from_frm(frm_path)
    if schema is None:
        # Auto-check sibling .frm with same stem
        sib_frm = ibd_path.with_suffix(".frm")
        if sib_frm.is_file():
            schema = _schema_from_frm(sib_frm)

    rows: list[dict[str, Any]] = []
    deleted_count = 0
    active_count = 0
    leaf_pages = 0
    clustered_index_id = None

    if schema is not None:
        pk_cols, non_pk, has_implicit_row_id = _clustered_order(schema)
        # First pass: find the smallest index_id with leaf pages (clustered index is always first/smallest)
        index_ids = []
        for pno in range(num_pages):
            page = data[pno * page_size : (pno + 1) * page_size]
            if struct.unpack_from(">H", page, 24)[0] != FIL_PAGE_INDEX:
                continue
            level = struct.unpack_from(">H", page, 64)[0]
            idx_id = struct.unpack_from(">Q", page, 66)[0]
            if level == 0:
                index_ids.append(idx_id)
        if index_ids:
            clustered_index_id = min(index_ids)

        for pno in range(num_pages):
            if len(rows) >= limit:
                break
            page = data[pno * page_size : (pno + 1) * page_size]
            if struct.unpack_from(">H", page, 24)[0] != FIL_PAGE_INDEX:
                continue
            level = struct.unpack_from(">H", page, 64)[0]
            idx_id = struct.unpack_from(">Q", page, 66)[0]
            if level != 0 or (clustered_index_id is not None and idx_id != clustered_index_id):
                continue
            n_heap = struct.unpack_from(">H", page, 42)[0]
            is_compact = bool(n_heap & 0x8000)
            if not is_compact:
                continue
            leaf_pages += 1
            seen_offs: set[int] = set()

            # 1. Walk active record chain from Infimum (99)
            cur = 99
            visited = set()
            for _ in range(4096):
                if cur in visited or cur < 99 or cur >= page_size - 8 or len(rows) >= limit:
                    break
                visited.add(cur)
                nxt_rel = struct.unpack_from(">h", page, cur - 2)[0]
                if cur != 99 and cur != 112:
                    info_bits = (page[cur - 5] >> 4) & 0x0F
                    is_del = 1 if (info_bits & 0x02) else 0
                    if include_deleted or not is_del:
                        rec = _parse_compact_record(page, cur, pk_cols, non_pk, has_implicit_row_id)
                        if rec is not None:
                            rec["_page"] = pno
                            rec["_offset"] = cur
                            rec["_deleted"] = is_del
                            rows.append(rec)
                            seen_offs.add(cur)
                            if is_del:
                                deleted_count += 1
                            else:
                                active_count += 1
                if nxt_rel == 0:
                    break
                cur = (cur + nxt_rel) & 0xFFFF
                if cur == 112:
                    break

            # 2. Walk PAGE_FREE linked list (offset 44) to recover physically freed/deleted records!
            if include_deleted:
                free_cur = struct.unpack_from(">H", page, 44)[0]
                free_vis = set()
                for _ in range(4096):
                    if free_cur in free_vis or free_cur < 120 or free_cur >= page_size - 8 or len(rows) >= limit:
                        break
                    free_vis.add(free_cur)
                    nxt_rel = struct.unpack_from(">h", page, free_cur - 2)[0]
                    if free_cur not in seen_offs:
                        rec = _parse_compact_record(page, free_cur, pk_cols, non_pk, has_implicit_row_id)
                        if rec is not None:
                            rec["_page"] = pno
                            rec["_offset"] = free_cur
                            rec["_deleted"] = 1
                            rows.append(rec)
                            seen_offs.add(free_cur)
                            deleted_count += 1
                    if nxt_rel == 0:
                        break
                    free_cur = (free_cur + nxt_rel) & 0xFFFF

    return {
        "file": str(ibd_path),
        "page_size": page_size,
        "num_pages": num_pages,
        "page_types": {str(k): v for k, v in sorted(page_types.items())},
        "leaf_pages": leaf_pages,
        "coverage": "physical_scan",
        "schema": schema,
        "active_rows": active_count,
        "deleted_rows": deleted_count,
        "total_rows": len(rows),
        "rows": rows,
    }


def export_ibd_to_sqlite(parsed: dict[str, Any], out_sqlite: Path) -> dict[str, Any]:
    schema = parsed.get("schema")
    if not schema:
        raise ValueError("未能从 .ibd (SDI) 或 .frm 提取表结构，无法导出 SQLite")
    out_sqlite.parent.mkdir(parents=True, exist_ok=True)
    if out_sqlite.exists():
        out_sqlite.unlink()
    conn = sqlite3.connect(str(out_sqlite))
    try:
        tname = re.sub(r"[^A-Za-z0-9_]", "_", str(schema.get("table") or "ibd_table"))
        cols = [c["name"] for c in schema["columns"]]
        safe_cols = [f'"{c.replace(chr(34), chr(34)*2)}"' for c in cols]
        ddl = f'CREATE TABLE "{tname}" ("_page" INTEGER, "_offset" INTEGER, "_deleted" INTEGER, ' + ", ".join(f"{sc} TEXT" for sc in safe_cols) + ")"
        conn.execute(ddl)
        conn.execute('CREATE TABLE "_table_meta" ("key" TEXT PRIMARY KEY, "value" TEXT)')
        meta_items = [
            ("table", tname),
            ("source_file", parsed["file"]),
            ("schema_source", schema.get("schema_source", "")),
            ("coverage", parsed["coverage"]),
            ("active_rows", str(parsed["active_rows"])),
            ("deleted_rows", str(parsed["deleted_rows"])),
        ]
        conn.executemany('INSERT INTO "_table_meta" VALUES (?, ?)', meta_items)
        placeholders = ", ".join(["?"] * (3 + len(cols)))
        ins = f'INSERT INTO "{tname}" VALUES ({placeholders})'
        batch = []
        for r in parsed["rows"]:
            vals = [r.get("_page"), r.get("_offset"), r.get("_deleted")]
            for c in cols:
                v = r.get(c)
                vals.append(None if v is None else str(v))
            batch.append(tuple(vals))
        conn.executemany(ins, batch)
        conn.commit()
    finally:
        conn.close()
    return {
        "sqlite": str(out_sqlite),
        "table": tname,
        "columns": ["_page", "_offset", "_deleted"] + cols,
        "active_rows": parsed["active_rows"],
        "deleted_rows": parsed["deleted_rows"],
        "total_rows": parsed["total_rows"],
        "coverage": parsed["coverage"],
    }


# ---------------- MySQL Binlog Row/Query Event Parser ----------------

def _read_lenenc_int(buf: bytes, pos: int) -> tuple[int, int]:
    b = buf[pos]
    if b < 0xFB:
        return b, pos + 1
    if b == 0xFC:
        return struct.unpack_from("<H", buf, pos + 1)[0], pos + 3
    if b == 0xFD:
        return int.from_bytes(buf[pos + 1 : pos + 4], "little"), pos + 4
    if b == 0xFE:
        return struct.unpack_from("<Q", buf, pos + 1)[0], pos + 9
    return 0, pos + 1


def _parse_table_map_metadata(col_types: list[int], meta_bytes: bytes) -> list[int]:
    metas = []
    pos = 0
    for ct in col_types:
        if ct in (MYSQL_TYPE_FLOAT, MYSQL_TYPE_DOUBLE, MYSQL_TYPE_BLOB, MYSQL_TYPE_TINY_BLOB,
                  MYSQL_TYPE_MEDIUM_BLOB, MYSQL_TYPE_LONG_BLOB, MYSQL_TYPE_JSON, MYSQL_TYPE_GEOMETRY,
                  MYSQL_TYPE_TIMESTAMP2, MYSQL_TYPE_DATETIME2, MYSQL_TYPE_TIME2):
            metas.append(meta_bytes[pos] if pos < len(meta_bytes) else 0)
            pos += 1
        elif ct in (MYSQL_TYPE_VARCHAR, MYSQL_TYPE_BIT, MYSQL_TYPE_NEWDECIMAL,
                    MYSQL_TYPE_VAR_STRING, MYSQL_TYPE_STRING, MYSQL_TYPE_ENUM, MYSQL_TYPE_SET):
            if pos + 2 <= len(meta_bytes):
                if ct in (MYSQL_TYPE_VARCHAR, MYSQL_TYPE_BIT):
                    metas.append(struct.unpack_from("<H", meta_bytes, pos)[0])
                else:
                    metas.append(struct.unpack_from(">H", meta_bytes, pos)[0])
            else:
                metas.append(0)
            pos += 2
        else:
            metas.append(0)
    return metas


def _decode_binlog_row(buf: bytes, pos: int, col_types: list[int], col_metas: list[int], col_bitmap: bytes) -> tuple[list[Any], int]:
    used_cols = [i for i in range(len(col_types)) if (col_bitmap[i // 8] >> (i % 8)) & 1]
    null_len = (len(used_cols) + 7) // 8
    null_bm = buf[pos : pos + null_len]
    pos += null_len
    vals: list[Any] = []
    for ui, ci in enumerate(used_cols):
        if (null_bm[ui // 8] >> (ui % 8)) & 1:
            vals.append(None)
            continue
        ct = col_types[ci]
        meta = col_metas[ci]
        if ct == MYSQL_TYPE_TINY:
            vals.append(struct.unpack_from("<b", buf, pos)[0]); pos += 1
        elif ct == MYSQL_TYPE_SHORT:
            vals.append(struct.unpack_from("<h", buf, pos)[0]); pos += 2
        elif ct == MYSQL_TYPE_INT24:
            vals.append(int.from_bytes(buf[pos : pos + 3], "little", signed=True)); pos += 3
        elif ct == MYSQL_TYPE_LONG:
            vals.append(struct.unpack_from("<i", buf, pos)[0]); pos += 4
        elif ct == MYSQL_TYPE_LONGLONG:
            vals.append(struct.unpack_from("<q", buf, pos)[0]); pos += 8
        elif ct == MYSQL_TYPE_FLOAT:
            vals.append(round(struct.unpack_from("<f", buf, pos)[0], 6)); pos += 4
        elif ct == MYSQL_TYPE_DOUBLE:
            vals.append(struct.unpack_from("<d", buf, pos)[0]); pos += 8
        elif ct == MYSQL_TYPE_YEAR:
            vals.append(1900 + buf[pos] if buf[pos] else 0); pos += 1
        elif ct == MYSQL_TYPE_DATE:
            v = int.from_bytes(buf[pos : pos + 3], "little"); pos += 3
            vals.append(f"{v >> 9:04d}-{(v >> 5) & 0x0F:02d}-{v & 0x1F:02d}")
        elif ct == MYSQL_TYPE_TIMESTAMP:
            v = struct.unpack_from("<I", buf, pos)[0]; pos += 4
            vals.append(datetime.datetime.fromtimestamp(v, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if v else "0000-00-00 00:00:00")
        elif ct == MYSQL_TYPE_TIMESTAMP2:
            v = struct.unpack_from(">I", buf, pos)[0]
            fsp_bytes = (meta + 1) // 2
            pos += 4 + fsp_bytes
            vals.append(datetime.datetime.fromtimestamp(v, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S") if v else "0000-00-00 00:00:00")
        elif ct == MYSQL_TYPE_DATETIME:
            v = struct.unpack_from("<Q", buf, pos)[0]; pos += 8
            d, tm = divmod(v, 1000000)
            y, mo = divmod(d, 10000); mo, dy = divmod(mo, 100)
            h, mn = divmod(tm, 10000); mn, sc = divmod(mn, 100)
            vals.append(f"{y:04d}-{mo:02d}-{dy:02d} {h:02d}:{mn:02d}:{sc:02d}")
        elif ct == MYSQL_TYPE_DATETIME2:
            v = int.from_bytes(buf[pos : pos + 5], "big") ^ (1 << 39)
            fsp_bytes = (meta + 1) // 2
            pos += 5 + fsp_bytes
            ym = (v >> 22) & 0x1FFFF
            year, month = divmod(ym, 13)
            vals.append(f"{year:04d}-{month:02d}-{(v >> 17) & 0x1F:02d} {(v >> 12) & 0x1F:02d}:{(v >> 6) & 0x3F:02d}:{v & 0x3F:02d}")
        elif ct == MYSQL_TYPE_TIME2:
            v = int.from_bytes(buf[pos : pos + 3], "big") - 0x800000
            pos += 3 + (meta + 1) // 2
            neg = v < 0; v = abs(v)
            vals.append(f"{'-' if neg else ''}{(v >> 12) & 0x3FF:02d}:{(v >> 6) & 0x3F:02d}:{v & 0x3F:02d}")
        elif ct == MYSQL_TYPE_NEWDECIMAL:
            prec = (meta >> 8) & 0xFF
            scale = meta & 0xFF
            sz = _decimal_byte_size(prec, scale)
            vals.append(_decode_newdecimal(buf[pos : pos + sz], prec, scale))
            pos += sz
        elif ct in (MYSQL_TYPE_VARCHAR, MYSQL_TYPE_VAR_STRING):
            lsz = 1 if meta < 256 else 2
            slen = buf[pos] if lsz == 1 else struct.unpack_from("<H", buf, pos)[0]
            pos += lsz
            vals.append(buf[pos : pos + slen].decode("utf-8", "replace"))
            pos += slen
        elif ct == MYSQL_TYPE_STRING:
            real_type = (meta >> 8) & 0xFF
            max_len = meta & 0xFF
            if (real_type & 0x30) != 0x30:
                max_len |= ((real_type & 0x30) ^ 0x30) << 4
                real_type |= 0x30
            if real_type in (MYSQL_TYPE_ENUM, MYSQL_TYPE_SET):
                sz = max_len or 1
                vals.append(int.from_bytes(buf[pos : pos + sz], "little"))
                pos += sz
            else:
                lsz = 1 if max_len < 256 else 2
                slen = buf[pos] if lsz == 1 else struct.unpack_from("<H", buf, pos)[0]
                pos += lsz
                vals.append(buf[pos : pos + slen].decode("utf-8", "replace"))
                pos += slen
        elif ct in (MYSQL_TYPE_BLOB, MYSQL_TYPE_TINY_BLOB, MYSQL_TYPE_MEDIUM_BLOB, MYSQL_TYPE_LONG_BLOB, MYSQL_TYPE_JSON, MYSQL_TYPE_GEOMETRY):
            lsz = max(1, min(4, meta or 2))
            slen = int.from_bytes(buf[pos : pos + lsz], "little")
            pos += lsz
            raw_b = buf[pos : pos + slen]
            pos += slen
            try:
                txt = raw_b.decode("utf-8")
                vals.append(txt if all(ch.isprintable() or ch in "\r\n\t" for ch in txt) else "0x" + raw_b[:128].hex())
            except UnicodeDecodeError:
                vals.append("0x" + raw_b[:128].hex())
        elif ct == MYSQL_TYPE_BIT:
            nbits = ((meta >> 8) * 8) + (meta & 0xFF)
            sz = (nbits + 7) // 8
            vals.append(int.from_bytes(buf[pos : pos + sz], "big"))
            pos += sz
        else:
            raise ValueError(f"unsupported binlog col_type={ct}")
    return vals, pos


def parse_binlog(binlog_path: Path, keyword: str = "", limit: int = 5000) -> dict[str, Any]:
    raw = binlog_path.read_bytes()
    if len(raw) < 4 or raw[:4] != b"\xfe\x62\x69\x6e":
        raise ValueError("不是有效的 MySQL Binlog 文件（缺少 \\xfe\\x62\\x69\\x6e 魔数）")
    pos = 4
    table_maps: dict[int, dict[str, Any]] = {}
    events: list[dict[str, Any]] = []
    kw = keyword.casefold().strip()
    checksum_len = 0  # Auto-detected from FORMAT_DESCRIPTION_EVENT (type 15)

    while pos + 19 <= len(raw) and len(events) < limit:
        ts, ev_type, server_id, ev_size, log_pos, flags = struct.unpack_from("<IBIIIH", raw, pos)
        if ev_size < 19 or pos + ev_size > len(raw):
            break
        payload = raw[pos + 19 : pos + ev_size]
        pos += ev_size
        ts_str = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        if ev_type == 15:  # FORMAT_DESCRIPTION_EVENT
            # If MySQL 5.6.1+ CRC32 checksum alg byte at payload[-5] == 1
            if len(payload) >= 60 and payload[-5] == 1:
                checksum_len = 4
            continue

        body = payload[:-checksum_len] if (checksum_len and len(payload) > checksum_len) else payload

        if ev_type == 2:  # QUERY_EVENT
            if len(body) >= 13:
                schema_len = body[8]
                status_vars_len = struct.unpack_from("<H", body, 11)[0]
                q_off = 13 + status_vars_len
                db = body[q_off : q_off + schema_len].decode("utf-8", "replace")
                sql = body[q_off + schema_len + 1 :].decode("utf-8", "replace").strip()
                if sql.upper() in ("BEGIN", "COMMIT"):
                    continue
                item = {"ts_utc": ts_str, "event": "QUERY", "db": db, "table": "", "sql": sql}
                if not kw or kw in json.dumps(item, ensure_ascii=False).casefold():
                    events.append(item)
        elif ev_type == 19:  # TABLE_MAP_EVENT
            try:
                tid = int.from_bytes(body[:6], "little")
                p = 8  # skip 6B table_id + 2B flags
                db_len = body[p]; p += 1
                db_name = body[p : p + db_len].decode("utf-8", "replace"); p += db_len + 1
                tb_len = body[p]; p += 1
                tb_name = body[p : p + tb_len].decode("utf-8", "replace"); p += tb_len + 1
                ncols, p = _read_lenenc_int(body, p)
                ctypes = list(body[p : p + ncols]); p += ncols
                mlen, p = _read_lenenc_int(body, p)
                mbytes = body[p : p + mlen]
                cmetas = _parse_table_map_metadata(ctypes, mbytes)
                table_maps[tid] = {"db": db_name, "table": tb_name, "col_types": ctypes, "col_metas": cmetas}
            except Exception:
                pass
        elif ev_type in (23, 24, 25, 30, 31, 32):  # WRITE/UPDATE/DELETE_ROWS (v1/v2)
            ev_name = {23: "WRITE_ROWS", 30: "WRITE_ROWS", 24: "UPDATE_ROWS", 31: "UPDATE_ROWS", 25: "DELETE_ROWS", 32: "DELETE_ROWS"}[ev_type]
            is_v2 = ev_type >= 30
            try:
                tid = int.from_bytes(body[:6], "little")
                tm = table_maps.get(tid)
                if not tm:
                    continue
                p = 8  # table_id(6) + flags(2)
                if is_v2:
                    extra_len = struct.unpack_from("<H", body, p)[0]
                    p += max(2, extra_len)
                ncols, p = _read_lenenc_int(body, p)
                bm_len = (ncols + 7) // 8
                bm1 = body[p : p + bm_len]; p += bm_len
                bm2 = None
                if ev_name == "UPDATE_ROWS":
                    bm2 = body[p : p + bm_len]; p += bm_len
                while p < len(body) and len(events) < limit:
                    before_vals, p = _decode_binlog_row(body, p, tm["col_types"], tm["col_metas"], bm1)
                    after_vals = None
                    if ev_name == "UPDATE_ROWS" and bm2 is not None and p < len(body):
                        after_vals, p = _decode_binlog_row(body, p, tm["col_types"], tm["col_metas"], bm2)
                    item = {
                        "ts_utc": ts_str,
                        "event": ev_name,
                        "db": tm["db"],
                        "table": tm["table"],
                        "before": before_vals if ev_name != "WRITE_ROWS" else None,
                        "after": after_vals if ev_name == "UPDATE_ROWS" else (before_vals if ev_name == "WRITE_ROWS" else None),
                    }
                    if not kw or kw in json.dumps(item, ensure_ascii=False).casefold():
                        events.append(item)
            except Exception:
                pass

    return {
        "file": str(binlog_path),
        "tables_mapped": sorted({f"{v['db']}.{v['table']}" for v in table_maps.values()}),
        "total_events": len(events),
        "events": events,
    }


def export_binlog_to_sqlite(parsed: dict[str, Any], out_sqlite: Path) -> dict[str, Any]:
    out_sqlite.parent.mkdir(parents=True, exist_ok=True)
    if out_sqlite.exists():
        out_sqlite.unlink()
    conn = sqlite3.connect(str(out_sqlite))
    try:
        conn.execute(
            'CREATE TABLE "binlog_events" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, '
            '"ts_utc" TEXT, "event" TEXT, "db" TEXT, "table_name" TEXT, "sql" TEXT, "before_json" TEXT, "after_json" TEXT)'
        )
        rows = [
            (
                ev.get("ts_utc"),
                ev.get("event"),
                ev.get("db"),
                ev.get("table"),
                ev.get("sql"),
                json.dumps(ev["before"], ensure_ascii=False) if ev.get("before") is not None else None,
                json.dumps(ev["after"], ensure_ascii=False) if ev.get("after") is not None else None,
            )
            for ev in parsed["events"]
        ]
        conn.executemany(
            'INSERT INTO "binlog_events" ("ts_utc","event","db","table_name","sql","before_json","after_json") VALUES (?,?,?,?,?,?,?)',
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return {"sqlite": str(out_sqlite), "total_events": len(rows), "tables_mapped": parsed["tables_mapped"]}


def main() -> None:
    ap = argparse.ArgumentParser(description="纯 Python MySQL .ibd/.frm/SDI 与 Binlog 物理取证直读器")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="检查 .ibd 页分布与提取表结构（SDI/.frm）")
    p_ins.add_argument("--ibd", required=True)
    p_ins.add_argument("--frm", default=None)
    p_ins.add_argument("--json", action="store_true")

    p_exp = sub.add_parser("export", help="解析 .ibd 物理记录（含已删除记录）并输出 JSON 或 SQLite")
    p_exp.add_argument("--ibd", required=True)
    p_exp.add_argument("--frm", default=None)
    p_exp.add_argument("--out", default=None, help="导出 SQLite 路径")
    p_exp.add_argument("--include-deleted", action="store_true", default=True)
    p_exp.add_argument("--no-deleted", dest="include_deleted", action="store_false")
    p_exp.add_argument("--limit", type=int, default=50000)
    p_exp.add_argument("--json", action="store_true")

    p_bin = sub.add_parser("binlog", help="解析 MySQL binlog QUERY 与 ROW 事件（含 UPDATE/DELETE 前后镜像）")
    p_bin.add_argument("--input", required=True)
    p_bin.add_argument("--out", default=None, help="导出 SQLite 路径")
    p_bin.add_argument("--keyword", default="")
    p_bin.add_argument("--limit", type=int, default=5000)
    p_bin.add_argument("--json", action="store_true")

    args = ap.parse_args()
    if args.cmd == "inspect":
        res = parse_ibd(Path(args.ibd), Path(args.frm) if args.frm else None, include_deleted=True, limit=20)
        summary = {k: v for k, v in res.items() if k != "rows"}
        summary["sample_rows"] = res["rows"][:5]
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    elif args.cmd == "export":
        res = parse_ibd(Path(args.ibd), Path(args.frm) if args.frm else None, include_deleted=args.include_deleted, limit=args.limit)
        if args.out:
            info = export_ibd_to_sqlite(res, Path(args.out))
            print(json.dumps(info, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "binlog":
        res = parse_binlog(Path(args.input), keyword=args.keyword, limit=args.limit)
        if args.out:
            info = export_binlog_to_sqlite(res, Path(args.out))
            print(json.dumps(info, ensure_ascii=False, indent=2))
        else:
            print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

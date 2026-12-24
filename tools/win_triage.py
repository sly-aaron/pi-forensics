#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Windows 高频取证痕迹纯 Python 快速分诊工具（只读、零挂起、结构化 JSON 输出）。

覆盖最易耗费大量试错轮次的 5 类 Windows 硬核取证载体：
  1. tz       : 读取 SYSTEM 注册表 Hive 的 TimeZoneInformation（ActiveTimeBias/Bias/TimeZoneKeyName）与 ComputerName，换算精确 UTC 偏移
  2. lnk      : 纯 Python 解析 MS-SHLLINK (.lnk) 二进制头（MAC 时间戳、目标大小、卷序列号、本地路径、相对路径、命令行参数）
  3. prefetch : 解析 Windows Prefetch (.pf，支持 Win10/11 MAM 压缩与 SCCA v17/23/26/30，提取程序名、运行次数、历次运行 UTC 时间)
  4. timeline : 只读解析 Windows Timeline ActivitiesCache.db（ActivityType=6 应用聚焦与 ActivityType=16 剪贴板 Base64 载荷）
  5. leveldb  : 扫描 Chrome/Edge/MetaMask/Electron LevelDB (*.ldb/*.log)，提取以太坊钱包地址、加密 vault 与关键词命中
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import json
import os
import re
import sqlite3
import struct
import sys
from pathlib import Path
from typing import Any


_EPOCH_1601 = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def _filetime_to_utc(ft: int) -> str | None:
    if not ft or ft < 116444736000000000 or ft > 200000000000000000:
        return None
    sec, rem = divmod(ft, 10_000_000)
    dt = _EPOCH_1601 + datetime.timedelta(seconds=sec, microseconds=rem // 10)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _format_utc_offset(offset_minutes: int) -> str:
    if offset_minutes == 0:
        return "UTC"
    sign = "+" if offset_minutes > 0 else "-"
    a = abs(offset_minutes)
    h, m = divmod(a, 60)
    return f"UTC{sign}{h}" if m == 0 else f"UTC{sign}{h}:{m:02d}"


# ---------------- 1. SYSTEM Hive TimeZoneInformation ----------------

def _regipy_tz_from_system(hive_path: Path) -> dict[str, Any] | None:
    try:
        from regipy.registry import RegistryHive
    except Exception:
        return None
    try:
        hive = RegistryHive(str(hive_path))
        cs_idx = 1
        try:
            sel = hive.get_key(r"\Select")
            for v in sel.iter_values():
                if v.name.lower() == "current" and isinstance(v.value, int) and v.value > 0:
                    cs_idx = v.value
                    break
        except Exception:
            pass
        cs_name = f"ControlSet{cs_idx:03d}"
        tz_key = None
        for cand in (rf"\{cs_name}\Control\TimeZoneInformation", r"\ControlSet001\Control\TimeZoneInformation", r"\ControlSet002\Control\TimeZoneInformation"):
            try:
                tz_key = hive.get_key(cand)
                break
            except Exception:
                continue
        if tz_key is None:
            return None
        vals: dict[str, Any] = {}
        for v in tz_key.iter_values():
            vals[v.name] = v.value
        bias_raw = vals.get("ActiveTimeBias")
        if bias_raw is None:
            bias_raw = vals.get("Bias")
        bias_min = None
        if isinstance(bias_raw, int):
            bias_min = bias_raw - (1 << 32) if bias_raw >= (1 << 31) else bias_raw
        out: dict[str, Any] = {
            "source": str(hive_path),
            "engine": "regipy",
            "control_set": cs_name,
            "tz_name": str(vals.get("TimeZoneKeyName") or vals.get("StandardName") or "").strip("\x00 "),
            "standard_name": str(vals.get("StandardName") or "").strip("\x00 "),
            "active_time_bias_min": bias_min,
            "utc_offset": _format_utc_offset(-bias_min) if bias_min is not None else "",
        }
        try:
            cn_key = hive.get_key(rf"\{cs_name}\Control\ComputerName\ComputerName")
            for v in cn_key.iter_values():
                if v.name.lower() == "computername":
                    out["computer_name"] = str(v.value).strip("\x00 ")
                    break
        except Exception:
            pass
        return out
    except Exception:
        return None


def _binary_tz_from_system(hive_path: Path) -> dict[str, Any] | None:
    """Zero-dependency fallback: scan SYSTEM hive nk/vk cells for TimeZoneInformation."""
    try:
        raw = hive_path.read_bytes()
    except OSError:
        return None
    if len(raw) < 4096 or raw[:4] != b"regf":
        return None
    idx = raw.find(b"TimeZoneInformation")
    if idx < 0:
        return None
    # Scan nearby window for vk records: b"vk" + name_len(2) + data_len(4) + data_off(4) + data_type(4) + flags(2) + spare(2) + name
    win_start = max(4096, idx - 8192)
    win_end = min(len(raw), idx + 65536)
    bias_min: int | None = None
    tz_name = ""
    pos = win_start
    while True:
        vk = raw.find(b"vk", pos, win_end)
        if vk < 0 or vk + 20 > win_end:
            break
        pos = vk + 2
        nlen, dlen, doff, dtype, flags = struct.unpack_from("<HIIIH", raw, vk + 2)
        if not (1 <= nlen <= 64) or vk + 20 + nlen > win_end:
            continue
        name = raw[vk + 20 : vk + 20 + nlen].decode("ascii", "ignore")
        if name in ("ActiveTimeBias", "Bias") and dtype == 4 and (dlen & 0x80000000):
            val = doff - (1 << 32) if doff >= (1 << 31) else doff
            if -840 <= val <= 840:
                if name == "ActiveTimeBias" or bias_min is None:
                    bias_min = val
        elif name in ("TimeZoneKeyName", "StandardName") and dtype == 1 and not (dlen & 0x80000000) and 4 <= dlen <= 256:
            cell_off = 4096 + doff + 4
            if 4096 <= cell_off and cell_off + dlen <= len(raw):
                txt = raw[cell_off : cell_off + dlen].decode("utf-16le", "ignore").strip("\x00 ")
                if txt and (name == "TimeZoneKeyName" or not tz_name):
                    tz_name = txt
    if bias_min is None and not tz_name:
        return None
    return {
        "source": str(hive_path),
        "engine": "binary_hive_scan",
        "tz_name": tz_name,
        "active_time_bias_min": bias_min,
        "utc_offset": _format_utc_offset(-bias_min) if bias_min is not None else "",
    }


def extract_windows_timezone(hive_path: Path) -> dict[str, Any]:
    res = _regipy_tz_from_system(hive_path)
    if res is None:
        res = _binary_tz_from_system(hive_path)
    if res is None:
        raise ValueError(f"未能从 SYSTEM Hive 提取 TimeZoneInformation: {hive_path}")
    return res


# ---------------- 2. Pure-Python MS-SHLLINK (.lnk) Parser ----------------

def _read_cstr(buf: bytes, off: int, encoding: str = "mbcs") -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off)
    if end < 0:
        end = len(buf)
    try:
        return buf[off:end].decode("utf-8" if encoding == "utf-8" else ("gbk" if os.name == "nt" else "latin-1"), "replace")
    except Exception:
        return buf[off:end].decode("latin-1", "replace")


def _read_wstr(buf: bytes, off: int) -> str:
    if off < 0 or off + 2 > len(buf):
        return ""
    cur = off
    while cur + 2 <= len(buf):
        if buf[cur : cur + 2] == b"\x00\x00":
            break
        cur += 2
    return buf[off:cur].decode("utf-16le", "replace")


def parse_lnk_file(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if len(raw) < 76 or struct.unpack_from("<I", raw, 0)[0] != 0x0000004C:
        raise ValueError("不是有效的 Windows LNK 文件")
    flags = struct.unpack_from("<I", raw, 20)[0]
    file_attrs = struct.unpack_from("<I", raw, 24)[0]
    c_ft, a_ft, w_ft = struct.unpack_from("<QQQ", raw, 28)
    target_size = struct.unpack_from("<I", raw, 52)[0]
    show_cmd = struct.unpack_from("<I", raw, 60)[0]
    pos = 76
    # HasLinkTargetIDList (0x01)
    if flags & 0x01 and pos + 2 <= len(raw):
        id_sz = struct.unpack_from("<H", raw, pos)[0]
        pos += 2 + id_sz
    local_base_path = ""
    common_path_suffix = ""
    volume_serial = ""
    drive_type = None
    # HasLinkInfo (0x02)
    if flags & 0x02 and pos + 4 <= len(raw):
        li_start = pos
        li_size = struct.unpack_from("<I", raw, li_start)[0]
        if li_size >= 28 and li_start + li_size <= len(raw):
            li_hdr_sz, li_flags, vol_off, lbp_off, _, cps_off = struct.unpack_from("<IIIIII", raw, li_start + 4)
            if li_flags & 0x01:  # VolumeIDAndLocalBasePath
                if vol_off and li_start + vol_off + 16 <= li_start + li_size:
                    _, drive_type, vser = struct.unpack_from("<III", raw, li_start + vol_off)
                    volume_serial = f"{vser:08X}"
                if li_hdr_sz >= 0x24 and li_start + 36 <= li_start + li_size:
                    lbp_u_off, cps_u_off = struct.unpack_from("<II", raw, li_start + 28)
                    if lbp_u_off:
                        local_base_path = _read_wstr(raw, li_start + lbp_u_off)
                    if cps_u_off:
                        common_path_suffix = _read_wstr(raw, li_start + cps_u_off)
                if not local_base_path and lbp_off:
                    local_base_path = _read_cstr(raw, li_start + lbp_off)
                if not common_path_suffix and cps_off:
                    common_path_suffix = _read_cstr(raw, li_start + cps_off)
        pos += li_size
    is_unicode = bool(flags & 0x80)
    str_fields: dict[str, str] = {}
    for mask, fname in ((0x04, "name"), (0x08, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"), (0x40, "icon_location")):
        if flags & mask and pos + 2 <= len(raw):
            cnt = struct.unpack_from("<H", raw, pos)[0]
            pos += 2
            blen = cnt * 2 if is_unicode else cnt
            if pos + blen <= len(raw):
                s = raw[pos : pos + blen].decode("utf-16le" if is_unicode else "latin-1", "replace")
                str_fields[fname] = s
                pos += blen
    full_path = local_base_path
    if common_path_suffix:
        full_path = (local_base_path.rstrip("\\") + "\\" + common_path_suffix.lstrip("\\")) if local_base_path else common_path_suffix
    return {
        "file": str(path),
        "target_size": target_size,
        "file_attributes": f"0x{file_attrs:08x}",
        "creation_utc": _filetime_to_utc(c_ft),
        "access_utc": _filetime_to_utc(a_ft),
        "write_utc": _filetime_to_utc(w_ft),
        "volume_serial": volume_serial,
        "drive_type": drive_type,
        "local_base_path": full_path,
        "show_cmd": show_cmd,
        **str_fields,
    }


# ---------------- 3. Windows Prefetch (.pf) Parser ----------------

def _decompress_mam(raw: bytes) -> bytes:
    if len(raw) < 8 or raw[:4] != b"MAM\x04":
        return raw
    uncomp_size = struct.unpack_from("<I", raw, 4)[0]
    if uncomp_size <= 0 or uncomp_size > 64 * 1024 * 1024:
        raise ValueError(f"异常 MAM 解压大小: {uncomp_size}")
    if os.name == "nt":
        ntdll = ctypes.windll.ntdll
        fmt = 0x0004  # COMPRESSION_FORMAT_XPRESS_HUFF
        ws_buf = ctypes.c_ulong(0)
        ws_frag = ctypes.c_ulong(0)
        st = ntdll.RtlGetCompressionWorkSpaceSize(ctypes.c_ushort(fmt), ctypes.byref(ws_buf), ctypes.byref(ws_frag))
        if st != 0:
            raise RuntimeError(f"RtlGetCompressionWorkSpaceSize failed: 0x{st & 0xFFFFFFFF:x}")
        out_buf = (ctypes.c_ubyte * uncomp_size)()
        comp_buf = (ctypes.c_ubyte * (len(raw) - 8)).from_buffer_copy(raw[8:])
        workspace = (ctypes.c_ubyte * ws_buf.value)()
        final_sz = ctypes.c_ulong(0)
        st = ntdll.RtlDecompressBufferEx(
            ctypes.c_ushort(fmt),
            out_buf,
            ctypes.c_ulong(uncomp_size),
            comp_buf,
            ctypes.c_ulong(len(raw) - 8),
            ctypes.byref(final_sz),
            workspace,
        )
        if st != 0:
            raise RuntimeError(f"RtlDecompressBufferEx failed: 0x{st & 0xFFFFFFFF:x}")
        return bytes(out_buf[: final_sz.value])
    raise RuntimeError("非 Windows 环境暂不支持 MAM\\x04 压缩 Prefetch 解压")


def parse_prefetch_file(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    compressed = False
    if raw[:4] == b"MAM\x04":
        raw = _decompress_mam(raw)
        compressed = True
    if len(raw) < 84 or raw[4:8] != b"SCCA":
        raise ValueError("不是有效的 Prefetch (SCCA) 文件")
    version = struct.unpack_from("<I", raw, 0)[0]
    exe_name = raw[16:76].decode("utf-16le", "ignore").split("\x00", 1)[0]
    pf_hash = f"{struct.unpack_from('<I', raw, 76)[0]:08X}"
    run_count = None
    last_runs: list[str] = []
    if version == 17 and len(raw) >= 148:
        ft = struct.unpack_from("<Q", raw, 120)[0]
        ts = _filetime_to_utc(ft)
        if ts:
            last_runs.append(ts)
        run_count = struct.unpack_from("<I", raw, 144)[0]
    elif version == 23 and len(raw) >= 156:
        ft = struct.unpack_from("<Q", raw, 128)[0]
        ts = _filetime_to_utc(ft)
        if ts:
            last_runs.append(ts)
        run_count = struct.unpack_from("<I", raw, 152)[0]
    elif version in (26, 30, 31) and len(raw) >= 212:
        for i in range(8):
            ft = struct.unpack_from("<Q", raw, 128 + i * 8)[0]
            ts = _filetime_to_utc(ft)
            if ts:
                last_runs.append(ts)
        # Prefetch v30 v2 (Win10 1903+) & v31 (Win11) have FileMetricsOffset==0x128 -> run_count at 200;
        # Prefetch v26 & v30 v1 (Win10 pre-1903) have FileMetricsOffset==0x130 -> run_count at 208.
        fm_off = struct.unpack_from("<I", raw, 84)[0] if len(raw) >= 88 else 0
        if version == 31 or (version == 30 and fm_off == 0x128):
            rc_off = 200
        elif version == 30 and fm_off == 0x130:
            rc_off = 208
        else:
            rc_off = 200 if version in (30, 31) else 208
        if rc_off + 4 <= len(raw):
            run_count = struct.unpack_from("<I", raw, rc_off)[0]
    return {
        "file": str(path),
        "version": version,
        "compressed": compressed,
        "executable_name": exe_name,
        "prefetch_hash": pf_hash,
        "run_count": run_count,
        "last_run_times_utc": last_runs,
    }


# ---------------- 4. Windows Timeline (ActivitiesCache.db) ----------------

def _unix_to_utc(ts: Any) -> str | None:
    try:
        v = int(ts)
        if v <= 0:
            return None
        return (datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(seconds=v)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def parse_timeline_db(db_path: Path, keyword: str = "", limit: int = 200) -> dict[str, Any]:
    uri = db_path.resolve().as_uri()
    try:
        conn = sqlite3.connect(uri + "?mode=ro", uri=True)
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
    except sqlite3.OperationalError:
        conn = sqlite3.connect(uri + "?mode=ro&immutable=1", uri=True)
    kw = keyword.casefold().strip()
    entries: list[dict[str, Any]] = []
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for tbl in ("Activity", "ActivityOperation"):
            if tbl not in tables or len(entries) >= limit:
                continue
            cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{tbl}")')]
            wanted = [c for c in ("AppId", "ActivityType", "StartTime", "EndTime", "LastModifiedTime", "Payload", "ClipboardPayload") if c in cols]
            if not wanted:
                continue
            sql = f'SELECT {", ".join(wanted)} FROM "{tbl}" ORDER BY StartTime DESC'
            for row in conn.execute(sql):
                rec = dict(zip(wanted, row))
                atype = rec.get("ActivityType")
                payload_raw = rec.get("Payload")
                clip_raw = rec.get("ClipboardPayload")
                decoded_clip = []
                for blob in (clip_raw, payload_raw):
                    if isinstance(blob, (bytes, bytearray)):
                        s = blob.decode("utf-8", "replace")
                    elif isinstance(blob, str):
                        s = blob
                    else:
                        continue
                    try:
                        obj = json.loads(s)
                        if isinstance(obj, list):
                            for item in obj:
                                if isinstance(item, dict) and item.get("content"):
                                    try:
                                        b = base64.b64decode(item["content"])
                                        decoded_clip.append(b.decode("utf-8", "replace"))
                                    except Exception:
                                        decoded_clip.append(str(item["content"]))
                        elif isinstance(obj, dict):
                            for k in ("displayText", "description", "contentUri", "appDisplayName", "shellContentDescription"):
                                if obj.get(k):
                                    decoded_clip.append(f"{k}={obj[k]}")
                    except Exception:
                        if s.strip():
                            decoded_clip.append(s[:300])
                item = {
                    "table": tbl,
                    "activity_type": atype,
                    "app_id": str(rec.get("AppId") or "")[:200],
                    "start_utc": _unix_to_utc(rec.get("StartTime")),
                    "end_utc": _unix_to_utc(rec.get("EndTime")),
                    "decoded": decoded_clip[:8],
                }
                if not kw or kw in json.dumps(item, ensure_ascii=False).casefold():
                    entries.append(item)
                    if len(entries) >= limit:
                        break
    finally:
        conn.close()
    return {"db": str(db_path), "count": len(entries), "entries": entries}


# ---------------- 5. LevelDB (Browser / MetaMask / Electron) Scanner ----------------

def scan_leveldb(root_dir: Path, keyword: str = "", limit: int = 100) -> dict[str, Any]:
    eth_addrs: set[str] = set()
    vaults: list[dict[str, Any]] = []
    hits: list[dict[str, Any]] = []
    kw_b = keyword.encode("utf-8") if keyword else b""
    kw_u16 = keyword.encode("utf-16le") if keyword else b""
    files = sorted(p for p in root_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".ldb", ".log"))
    for fp in files:
        try:
            with fp.open("rb") as fh:
                raw = fh.read(32 * 1024 * 1024)
        except OSError:
            continue
        for m in re.finditer(rb"\b0x[0-9a-fA-F]{40}\b", raw):
            eth_addrs.add(m.group(0).decode("ascii"))
        for m in re.finditer(rb'\{"data":"[A-Za-z0-9+/=]{16,}","iv":"[A-Za-z0-9+/=]{8,}","salt":"[A-Za-z0-9+/=]{8,}"\}', raw):
            if len(vaults) < 20:
                vaults.append({"file": fp.name, "vault": m.group(0).decode("ascii", "replace")[:600]})
        if kw_b and len(hits) < limit:
            idx = 0
            low = raw.lower()
            kw_low = kw_b.lower()
            while len(hits) < limit:
                pos = low.find(kw_low, idx)
                if pos < 0:
                    break
                snip = raw[max(0, pos - 60) : min(len(raw), pos + len(kw_b) + 120)].decode("utf-8", "replace")
                snip = re.sub(r"[\x00-\x1f]+", " ", snip).strip()
                hits.append({"file": fp.name, "offset": pos, "encoding": "utf-8", "snippet": snip[:240]})
                idx = pos + len(kw_b)
            # Also search UTF-16LE (Chromium/Electron IndexedDB stores JS strings as UTF-16LE!)
            if kw_u16 and len(hits) < limit:
                idx16 = 0
                while len(hits) < limit:
                    pos = raw.find(kw_u16, idx16)
                    if pos < 0:
                        break
                    snip = raw[max(0, pos - 100) : min(len(raw), pos + len(kw_u16) + 200)].decode("utf-16le", "replace")
                    snip = re.sub(r"[\x00-\x1f]+", " ", snip).strip()
                    hits.append({"file": fp.name, "offset": pos, "encoding": "utf-16le", "snippet": snip[:240]})
                    idx16 = pos + len(kw_u16)
    return {
        "dir": str(root_dir),
        "files_scanned": len(files),
        "eth_addresses": sorted(eth_addrs)[:100],
        "vaults": vaults,
        "keyword_hits": hits,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Windows 高频取证痕迹纯 Python 快速分诊工具")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_tz = sub.add_parser("tz", help="读取 SYSTEM Hive 时区与计算机名")
    p_tz.add_argument("--system-hive", required=True)

    p_lnk = sub.add_parser("lnk", help="解析单个或目录下所有 .lnk 快捷方式")
    p_lnk.add_argument("--input", required=True)
    p_lnk.add_argument("--limit", type=int, default=200)

    p_pf = sub.add_parser("prefetch", help="解析单个或目录下所有 .pf Prefetch 文件")
    p_pf.add_argument("--input", required=True)
    p_pf.add_argument("--limit", type=int, default=200)

    p_tl = sub.add_parser("timeline", help="只读解析 Windows Timeline ActivitiesCache.db")
    p_tl.add_argument("--db", required=True)
    p_tl.add_argument("--keyword", default="")
    p_tl.add_argument("--limit", type=int, default=200)

    p_ldb = sub.add_parser("leveldb", help="扫描浏览器扩展/MetaMask LevelDB 目录")
    p_ldb.add_argument("--dir", required=True)
    p_ldb.add_argument("--keyword", default="")
    p_ldb.add_argument("--limit", type=int, default=100)

    args = ap.parse_args()
    if args.cmd == "tz":
        print(json.dumps(extract_windows_timezone(Path(args.system_hive)), ensure_ascii=False, indent=2))
    elif args.cmd == "lnk":
        inp = Path(args.input)
        files = [inp] if inp.is_file() else sorted(p for p in inp.rglob("*.lnk") if p.is_file())[: args.limit]
        out = []
        for f in files:
            try:
                out.append(parse_lnk_file(f))
            except Exception as exc:
                out.append({"file": str(f), "error": str(exc)})
        print(json.dumps({"count": len(out), "items": out}, ensure_ascii=False, indent=2))
    elif args.cmd == "prefetch":
        inp = Path(args.input)
        files = [inp] if inp.is_file() else sorted(p for p in inp.rglob("*.pf") if p.is_file())[: args.limit]
        out = []
        for f in files:
            try:
                out.append(parse_prefetch_file(f))
            except Exception as exc:
                out.append({"file": str(f), "error": str(exc)})
        print(json.dumps({"count": len(out), "items": out}, ensure_ascii=False, indent=2))
    elif args.cmd == "timeline":
        print(json.dumps(parse_timeline_db(Path(args.db), keyword=args.keyword, limit=args.limit), ensure_ascii=False, indent=2))
    elif args.cmd == "leveldb":
        print(json.dumps(scan_leveldb(Path(args.dir), keyword=args.keyword, limit=args.limit), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

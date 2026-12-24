#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多米诺“钥匙链”破链工具箱（iOS 加密备份 / VeraCrypt AES-XTS / Office 哈希清洗 / 共享口令字典）。

提炼自实战取证知识库，专为无 GUI / 无管理员权限 / 自动化容器与备份解密设计：
  1. ios-hash    : 解析 iOS Manifest.plist BackupKeyBag TLV，直接提取 Hashcat -m 14800 / -m 14700 哈希串
  2. ios-check   : 纯 Python 两阶段 PBKDF2(SHA256->SHA1) + RFC3394 快速验证口令列表（零外部依赖）
  3. ios-decrypt : 用已知口令解密 iOS 加密备份的 Manifest.db（及可选指定文件，支持 iOS 10.3+ 4096B 分块）
  4. vc-info     : 纯 Python 解密 VeraCrypt AES-XTS 卷头（支持 --password-file 防引号转义、--hidden 隐藏卷、大小端自动检测，导出 64B 主密钥）
  5. vc-extract  : 用口令或已有 64B 主密钥（--master-key-hex，解决“旧头/改密复用主密钥”题型）流式解密 VeraCrypt 卷为明文 RAW 镜像
  6. office-hash : 调用 office2john 提取并清洗哈希（自动剥离文件名前缀并识别 -m 9400/9500/9600/9700）
  7. dict-add    : 向共享 scratch/passwords.txt 去重追加口令线索并可选生成常见组合变体
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any


# ---------------- AES / RFC3394 / XTS primitives ----------------

def _aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return dec.update(data) + dec.finalize()
    except ImportError:
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_ECB).decrypt(data)


def _aes_ecb_encrypt(key: bytes, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(data) + enc.finalize()
    except ImportError:
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_ECB).encrypt(data)


def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return dec.update(data) + dec.finalize()
    except ImportError:
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


def rfc3394_unwrap(kek: bytes, wrapped: bytes) -> bytes | None:
    """RFC 3394 AES Key Unwrap; returns unwrapped key or None if IV != 0xA6A6A6A6A6A6A6A6."""
    if len(wrapped) < 16 or len(wrapped) % 8 != 0:
        return None
    n = (len(wrapped) // 8) - 1
    a = struct.unpack(">Q", wrapped[:8])[0]
    r = [wrapped[8 * (i + 1) : 8 * (i + 2)] for i in range(n)]
    for j in range(5, -1, -1):
        for i in range(n - 1, -1, -1):
            t = n * j + (i + 1)
            blk = _aes_ecb_decrypt(kek, struct.pack(">Q", a ^ t) + r[i])
            a = struct.unpack(">Q", blk[:8])[0]
            r[i] = blk[8:]
    if a != 0xA6A6A6A6A6A6A6A6:
        return None
    return b"".join(r)


def _gf128_mul_alpha(tweak: bytes) -> bytes:
    """Multiply 128-bit tweak by x in GF(2^128) (IEEE P1619 XTS)."""
    v = int.from_bytes(tweak, "little")
    carry = v >> 127
    v = ((v << 1) & ((1 << 128) - 1)) ^ (0x87 if carry else 0)
    return v.to_bytes(16, "little")


def _aes_xts_decrypt_sector(k1: bytes, k2: bytes, sector_data: bytes, unit_no: int, endian: str = "little") -> bytes:
    """Decrypt one 512-byte (or N*16-byte) AES-XTS data unit."""
    if endian == "little":
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            tweak_iv = unit_no.to_bytes(16, "little")
            dec = Cipher(algorithms.AES(k1 + k2), modes.XTS(tweak_iv)).decryptor()
            return dec.update(sector_data) + dec.finalize()
        except Exception:
            pass
    tweak_plain = unit_no.to_bytes(16, endian)
    tweak = _aes_ecb_encrypt(k2, tweak_plain)
    out = bytearray(len(sector_data))
    for off in range(0, len(sector_data), 16):
        blk = sector_data[off : off + 16]
        xored = bytes(a ^ b for a, b in zip(blk, tweak))
        dec = _aes_ecb_decrypt(k1, xored)
        out[off : off + 16] = bytes(a ^ b for a, b in zip(dec, tweak))
        tweak = _gf128_mul_alpha(tweak)
    return bytes(out)


# ---------------- iOS Encrypted Backup (BackupKeyBag TLV) ----------------

def parse_ios_keybag(plist_path: Path) -> dict[str, Any]:
    pl = plistlib.loads(plist_path.read_bytes())
    is_enc = bool(pl.get("IsEncrypted", False))
    kb_raw = pl.get("BackupKeyBag")
    if not isinstance(kb_raw, (bytes, bytearray)):
        raise ValueError("Manifest.plist 不含 BackupKeyBag 字节字段")
    pos = 0
    header: dict[str, bytes] = {}
    classes: dict[int, dict[str, bytes]] = {}
    cur_class: int | None = None
    while pos + 8 <= len(kb_raw):
        tag = kb_raw[pos : pos + 4].decode("ascii", "replace")
        length = struct.unpack_from(">I", kb_raw, pos + 4)[0]
        pos += 8
        if pos + length > len(kb_raw):
            break
        val = kb_raw[pos : pos + length]
        pos += length
        if tag == "UUID" and cur_class is not None:
            cur_class = None
        if tag == "CLAS":
            cur_class = struct.unpack(">I", val)[0] if len(val) == 4 else 0
            classes.setdefault(cur_class, {})
            continue
        if cur_class is None:
            header[tag] = val
        else:
            classes[cur_class][tag] = val

    vers = struct.unpack(">I", header["VERS"])[0] if "VERS" in header and len(header["VERS"]) == 4 else 0
    dpic = struct.unpack(">I", header["DPIC"])[0] if "DPIC" in header and len(header["DPIC"]) == 4 else 0
    dpsl = header.get("DPSL", b"")
    iter_cnt = struct.unpack(">I", header["ITER"])[0] if "ITER" in header and len(header["ITER"]) == 4 else 0
    salt = header.get("SALT", b"")

    # Select first class with WPKY (passcode-wrapped: WRAP & 2 != 0)
    chosen_cls = None
    chosen_wpky = b""
    for cls_id, fields in sorted(classes.items()):
        wrap_flags = struct.unpack(">I", fields["WRAP"])[0] if "WRAP" in fields and len(fields["WRAP"]) == 4 else 0
        if "WPKY" in fields and (wrap_flags & 2):
            chosen_cls = cls_id
            chosen_wpky = fields["WPKY"]
            break
    if not chosen_wpky:
        for cls_id, fields in sorted(classes.items()):
            if "WPKY" in fields:
                chosen_cls = cls_id
                chosen_wpky = fields["WPKY"]
                break

    if dpic and dpsl:
        # iOS 10.2+ -> hashcat -m 14800
        mode = 14800
        hash_line = f"$itunes_backup$*10*{chosen_wpky.hex()}*{iter_cnt}*{salt.hex()}*{dpic}*{dpsl.hex()}"
    else:
        # iOS < 10.2 -> hashcat -m 14700
        mode = 14700
        hash_line = f"$itunes_backup$*9*{chosen_wpky.hex()}*{iter_cnt}*{salt.hex()}**"

    return {
        "plist": str(plist_path),
        "is_encrypted": is_enc,
        "version": vers,
        "hashcat_mode": mode,
        "hash_line": hash_line,
        "dpic": dpic,
        "dpsl_hex": dpsl.hex(),
        "iter": iter_cnt,
        "salt_hex": salt.hex(),
        "class_id": chosen_cls,
        "wpky_hex": chosen_wpky.hex(),
        "classes_count": len(classes),
        "_raw_header": header,
        "_raw_classes": classes,
        "_manifest_key": pl.get("ManifestKey"),
    }


def derive_ios_passcode_key(password: str, info: dict[str, Any]) -> bytes:
    pw_bytes = password.encode("utf-8")
    dpic = int(info.get("dpic") or 0)
    dpsl = bytes.fromhex(info.get("dpsl_hex") or "")
    iter_cnt = int(info.get("iter") or 10000)
    salt = bytes.fromhex(info.get("salt_hex") or "")
    if dpic and dpsl:
        stage1 = hashlib.pbkdf2_hmac("sha256", pw_bytes, dpsl, dpic, dklen=32)
    else:
        stage1 = pw_bytes
    return hashlib.pbkdf2_hmac("sha1", stage1, salt, iter_cnt, dklen=32)


def test_ios_password(password: str, info: dict[str, Any]) -> dict[int, bytes] | None:
    kek = derive_ios_passcode_key(password, info)
    wpky = bytes.fromhex(info["wpky_hex"])
    if rfc3394_unwrap(kek, wpky) is None:
        return None
    unwrapped: dict[int, bytes] = {}
    for cls_id, fields in (info.get("_raw_classes") or {}).items():
        if "WPKY" in fields:
            uk = rfc3394_unwrap(kek, fields["WPKY"])
            if uk is not None:
                unwrapped[cls_id] = uk
    return unwrapped


def _unpad_pkcs7(data: bytes) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= 16 and data.endswith(bytes([pad]) * pad):
        return data[:-pad]
    return data


def decrypt_ios_backup(backup_dir: Path, password: str, out_dir: Path, target_pattern: str = "", limit: int = 0) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    plist_path = backup_dir / "Manifest.plist"
    manifest_db_in = backup_dir / "Manifest.db"
    if not plist_path.is_file():
        raise FileNotFoundError(f"未找到 Manifest.plist: {plist_path}")

    # Prefer iphone_backup_decrypt if installed in environment
    try:
        from iphone_backup_decrypt import EncryptedBackup
        eb = EncryptedBackup(backup_directory=str(backup_dir), passphrase=password)
        out_db = out_dir / "Manifest.db"
        eb.save_manifest_file(str(out_db))
        extracted = []
        if target_pattern or limit > 0:
            conn = sqlite3.connect(str(out_db))
            try:
                cur = conn.execute("SELECT fileID, domain, relativePath FROM Files WHERE flags=1")
                for fid, dom, rpath in cur:
                    if target_pattern and not re.search(target_pattern, f"{dom}/{rpath}", re.I):
                        continue
                    safe_parts = [re.sub(r'[<>:"|?*\\]', "_", s) for s in f"{dom}/{rpath}".replace("\\", "/").split("/") if s and s not in (".", "..")]
                    dest = (out_dir / "files").joinpath(*safe_parts) if safe_parts else (out_dir / "files" / fid)
                    if not dest.resolve().is_relative_to((out_dir / "files").resolve()):
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        try:
                            eb.extract_file(relative_path=rpath, domain=dom, output_filename=str(dest))
                        except TypeError:
                            eb.extract_file(relative_path=rpath, output_filename=str(dest))
                        extracted.append({"fileID": fid, "domain": dom, "relativePath": rpath, "output": str(dest)})
                    except Exception:
                        pass
                    if limit > 0 and len(extracted) >= limit:
                        break
            finally:
                conn.close()
        return {"engine": "iphone_backup_decrypt", "manifest_db": str(out_db), "extracted_count": len(extracted), "extracted": extracted[:50]}
    except ImportError:
        pass

    # Pure-Python fallback (RFC3394 + AES-256-CBC)
    info = parse_ios_keybag(plist_path)
    class_keys = test_ios_password(password, info)
    if class_keys is None:
        raise ValueError("口令错误，BackupKeyBag RFC3394 解包校验失败")
    mkey_blob = info.get("_manifest_key")
    if not isinstance(mkey_blob, (bytes, bytearray)) or len(mkey_blob) < 4 + 40:
        raise ValueError("Manifest.plist 缺少有效的 ManifestKey")
    m_cls = struct.unpack_from("<I", mkey_blob, 0)[0]
    m_wrapped = bytes(mkey_blob[4:])
    if m_cls not in class_keys:
        raise ValueError(f"未解出 ManifestKey 所需 class_key={m_cls}")
    db_key = rfc3394_unwrap(class_keys[m_cls], m_wrapped)
    if db_key is None:
        raise ValueError("ManifestKey 解包失败")
    enc_db = manifest_db_in.read_bytes()
    dec_db = _unpad_pkcs7(_aes_cbc_decrypt(db_key, b"\x00" * 16, enc_db))
    if not dec_db.startswith(b"SQLite format 3\x00"):
        raise ValueError("解密后的 Manifest.db 头部不是 SQLite format 3")
    out_db = out_dir / "Manifest.db"
    out_db.write_bytes(dec_db)

    extracted = []
    if target_pattern or limit > 0:
        conn = sqlite3.connect(str(out_db))
        try:
            cur = conn.execute("SELECT fileID, domain, relativePath, file FROM Files WHERE flags=1")
            for fid, dom, rpath, fblob in cur:
                if target_pattern and not re.search(target_pattern, f"{dom}/{rpath}", re.I):
                    continue
                src_file = backup_dir / fid[:2] / fid
                if not src_file.is_file():
                    src_file = backup_dir / fid
                if not src_file.is_file() or not fblob:
                    continue
                try:
                    meta = plistlib.loads(fblob)
                    objs = meta.get("$objects") or []
                    ekey = None
                    pclass = None
                    fsize = None
                    for o in objs:
                        if isinstance(o, dict) and "EncryptionKey" in o:
                            ref = o["EncryptionKey"]
                            idx = getattr(ref, "data", ref)
                            if isinstance(idx, int) and idx < len(objs):
                                ek_obj = objs[idx]
                                ekey = ek_obj.get("NS.data") if isinstance(ek_obj, dict) else ek_obj
                            pclass = o.get("ProtectionClass")
                            fsize = o.get("Size")
                            break
                    if not isinstance(ekey, (bytes, bytearray)) or len(ekey) < 44 or pclass not in class_keys:
                        continue
                    fkey = rfc3394_unwrap(class_keys[int(pclass)], bytes(ekey[4:]))
                    if fkey is None:
                        continue
                    raw_enc = src_file.read_bytes()
                    dec = _aes_cbc_decrypt(fkey, b"\x00" * 16, raw_enc)
                    if isinstance(fsize, int) and 0 <= fsize <= len(dec):
                        dec = dec[:fsize]
                    else:
                        dec = _unpad_pkcs7(dec)
                    safe_parts = [re.sub(r'[<>:"|?*\\]', "_", s) for s in f"{dom}/{rpath}".replace("\\", "/").split("/") if s and s not in (".", "..")]
                    dest = (out_dir / "files").joinpath(*safe_parts) if safe_parts else (out_dir / "files" / fid)
                    if not dest.resolve().is_relative_to((out_dir / "files").resolve()):
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(dec)
                    extracted.append({"fileID": fid, "domain": dom, "relativePath": rpath, "output": str(dest), "size": len(dec)})
                except Exception:
                    continue
                if limit > 0 and len(extracted) >= limit:
                    break
        finally:
            conn.close()

    return {
        "engine": "pure_python",
        "manifest_db": str(out_db),
        "manifest_db_bytes": len(dec_db),
        "extracted_count": len(extracted),
        "extracted": extracted[:50],
    }


# ---------------- VeraCrypt AES-XTS Header & Master-Key Reuse ----------------

def _vc_derive_header_key(password_bytes: bytes, salt: bytes, hash_name: str, pim: int = 0) -> bytes:
    if hash_name == "sha512":
        iters = 500000 if pim <= 0 else (15000 + pim * 1000)
        return hashlib.pbkdf2_hmac("sha512", password_bytes, salt, iters, dklen=64)
    if hash_name == "sha256":
        iters = 500000 if pim <= 0 else (15000 + pim * 1000)
        return hashlib.pbkdf2_hmac("sha256", password_bytes, salt, iters, dklen=64)
    if hash_name == "whirlpool":
        iters = 500000 if pim <= 0 else (15000 + pim * 1000)
        return hashlib.pbkdf2_hmac("whirlpool", password_bytes, salt, iters, dklen=64)
    raise ValueError(f"不支持的 VeraCrypt 哈希算法: {hash_name}")


def _parse_vc_header_bytes(dec: bytes) -> dict[str, Any] | None:
    if len(dec) != 448 or dec[:4] != b"VERA":
        return None
    # Verify header CRC32 (bytes 188..192 = crc32(dec[0..188])) and key area CRC32 (bytes 8..12 = crc32(dec[192..448]))
    key_crc_stored = struct.unpack_from(">I", dec, 8)[0]
    hdr_crc_stored = struct.unpack_from(">I", dec, 188)[0]
    if (zlib.crc32(dec[192:448]) & 0xFFFFFFFF) != key_crc_stored:
        return None
    if (zlib.crc32(dec[0:188]) & 0xFFFFFFFF) != hdr_crc_stored:
        return None
    ver, min_ver = struct.unpack_from(">HH", dec, 4)
    hidden_vol_size = struct.unpack_from(">Q", dec, 28)[0]
    vol_size = struct.unpack_from(">Q", dec, 36)[0]
    enc_area_start = struct.unpack_from(">Q", dec, 44)[0]
    enc_area_len = struct.unpack_from(">Q", dec, 52)[0]
    flags = struct.unpack_from(">I", dec, 60)[0]
    sector_size = struct.unpack_from(">I", dec, 64)[0] or 512
    master_key = dec[192:256]  # 64 bytes for AES-256-XTS (k1=32B, k2=32B)
    return {
        "magic": "VERA",
        "header_version": ver,
        "min_program_version": f"0x{min_ver:04x}",
        "hidden_volume_size": hidden_vol_size,
        "volume_size": vol_size,
        "encrypted_area_start": enc_area_start,
        "encrypted_area_length": enc_area_len,
        "flags": flags,
        "sector_size": sector_size,
        "master_key_hex": master_key.hex(),
    }


def vc_decrypt_header(container: Path, password_bytes: bytes, *, hidden: bool = False, pim: int = 0, hash_alg: str = "auto") -> dict[str, Any]:
    hdr_off = 65536 if hidden else 0
    with container.open("rb") as fh:
        fh.seek(hdr_off)
        hdr = fh.read(512)
    if len(hdr) < 512:
        raise ValueError(f"容器长度不足以读取偏移 {hdr_off} 处的 512B 卷头")
    salt = hdr[:64]
    enc_hdr = hdr[64:512]
    algs = ["sha512", "sha256"] if hash_alg == "auto" else [hash_alg]
    for alg in algs:
        try:
            hkey = _vc_derive_header_key(password_bytes, salt, alg, pim=pim)
        except Exception:
            continue
        k1, k2 = hkey[:32], hkey[32:64]
        for endian in ("little", "big"):
            dec = _aes_xts_decrypt_sector(k1, k2, enc_hdr, 0, endian=endian)
            parsed = _parse_vc_header_bytes(dec)
            if parsed is not None:
                parsed.update({
                    "container": str(container),
                    "header_offset": hdr_off,
                    "hidden": hidden,
                    "hash_alg": alg,
                    "pim": pim,
                    "endian": endian,
                })
                return parsed
    raise ValueError("VeraCrypt 卷头解密失败（口令/PIM/算法不匹配，或非 AES-XTS 容器）")


def vc_extract_volume(container: Path, out_raw: Path, master_key: bytes, *, start_offset: int, length: int, sector_size: int = 512, endian: str = "little") -> dict[str, Any]:
    if len(master_key) != 64:
        raise ValueError("AES-256-XTS 主密钥必须为 64 字节（128 位十六进制）")
    k1, k2 = master_key[:32], master_key[32:64]
    out_raw.parent.mkdir(parents=True, exist_ok=True)
    fsize = container.stat().st_size
    if length <= 0:
        length = max(0, fsize - start_offset - 131072)  # exclude trailing 128 KiB backup headers
    length = min(length, max(0, fsize - start_offset))
    sectors = length // sector_size
    written = 0
    with container.open("rb") as src, out_raw.open("wb") as dst:
        src.seek(start_offset)
        base_unit = start_offset // 512
        for i in range(sectors):
            buf = src.read(sector_size)
            if len(buf) < sector_size:
                break
            # VeraCrypt always uses 512-byte XTS data units even when logical sector_size > 512
            if sector_size == 512:
                dst.write(_aes_xts_decrypt_sector(k1, k2, buf, base_unit + i, endian=endian))
            else:
                parts = []
                subs = sector_size // 512
                for s in range(subs):
                    parts.append(_aes_xts_decrypt_sector(k1, k2, buf[s * 512 : (s + 1) * 512], base_unit + i * subs + s, endian=endian))
                dst.write(b"".join(parts))
            written += sector_size
    # Quick filesystem magic check on decrypted raw image (read only 4 KiB to avoid OOM on large volumes)
    with out_raw.open("rb") as fh:
        head = fh.read(4096)
    fs_hint = "unknown"
    if b"NTFS    " in head[:16]:
        fs_hint = "NTFS"
    elif b"EXFAT   " in head[:16]:
        fs_hint = "exFAT"
    elif b"FAT32" in head[:128] or b"FAT16" in head[:128] or b"FAT12" in head[:128]:
        fs_hint = "FAT"
    elif len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        fs_hint = "ext2/3/4"
    return {
        "container": str(container),
        "output": str(out_raw),
        "start_offset": start_offset,
        "bytes_written": written,
        "sector_size": sector_size,
        "endian": endian,
        "fs_hint": fs_hint,
    }


# ---------------- Office Hash Cleaner ----------------

def _find_office2john() -> Path | None:
    env_p = os.environ.get("OFFICE2JOHN_PATH", "").strip()
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    cfg = Path(__file__).resolve().parent.parent / "config" / "tool_paths.json"
    if cfg.is_file():
        try:
            data = json.loads(cfg.read_text(encoding="utf-8-sig"))
            sections = [data.get("paths") if isinstance(data.get("paths"), dict) else {}, data]
            for sec in sections:
                for k in ("office2john", "john_bin", "john"):
                    raw_val = sec.get(k)
                    val = raw_val.get("path") if isinstance(raw_val, dict) else raw_val
                    if isinstance(val, str) and val.strip():
                        p = Path(val.strip())
                        if p.is_file() and "office2john" in p.name.lower():
                            return p
                        cand = p.parent / "office2john.py"
                        if cand.is_file():
                            return cand
        except Exception:
            pass
    for name in ("office2john.py", "office2john"):
        w = shutil.which(name)
        if w:
            return Path(w)
    j = shutil.which("john") or shutil.which("john.exe")
    if j:
        cand = Path(j).resolve().parent / "office2john.py"
        if cand.is_file():
            return cand
    return None


def extract_office_hash(doc_path: Path) -> dict[str, Any]:
    o2j = _find_office2john()
    if o2j is None:
        raise FileNotFoundError("未找到 office2john.py（请检查 PATH 或 config/tool_paths.json）")
    cmd = [sys.executable, str(o2j), str(doc_path)] if o2j.suffix.lower() == ".py" else [str(o2j), str(doc_path)]
    cp = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
    raw_out = (cp.stdout or "").strip()
    if not raw_out:
        raise RuntimeError(f"office2john 未输出哈希: {(cp.stderr or '').strip()[:240]}")
    line = raw_out.splitlines()[0].strip()
    # Strip "filename:" prefix so hashcat receives pure $office$... or $oldoffice$...
    m = re.search(r"(\$(?:old)?office\$\S+)", line)
    if not m:
        raise ValueError(f"无法识别 office2john 输出格式: {line[:120]}")
    h = m.group(1)
    mode = 9600
    if h.startswith("$office$*2007*"):
        mode = 9400
    elif h.startswith("$office$*2010*"):
        mode = 9500
    elif h.startswith("$office$*2013*"):
        mode = 9600
    elif h.startswith("$oldoffice$"):
        mode = 9700
    return {"input": str(doc_path), "hashcat_mode": mode, "hash_line": h}


# ---------------- Shared Password Dictionary Accumulator ----------------

def add_to_dict(dict_path: Path, items: list[str], expand: bool = False) -> dict[str, Any]:
    dict_path.parent.mkdir(parents=True, exist_ok=True)
    existing: list[str] = []
    seen: set[str] = set()
    if dict_path.is_file():
        for ln in dict_path.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if s and s not in seen:
                seen.add(s)
                existing.append(s)
    added = 0
    cand_list = []
    for it in items:
        s = str(it).strip()
        if not s:
            continue
        cand_list.append(s)
        if expand:
            cand_list.extend([s.lower(), s.upper(), s.capitalize(), s + "123", s + "123456", s + "@123", s + "2024", s + "2025", s + "2026"])
    for c in cand_list:
        if c and c not in seen:
            seen.add(c)
            existing.append(c)
            added += 1
    dict_path.write_text("\n".join(existing) + ("\n" if existing else ""), encoding="utf-8")
    return {"file": str(dict_path), "added": added, "total": len(existing)}


def generate_quick_dates(out_path: Path, start_year: int = 1970, end_year: int = 2026, include_pins: bool = True) -> dict[str, Any]:
    """Generate a compact YYYYMMDD birthday/date + common numeric PIN wordlist for fast probing / hashcat."""
    import datetime as _dt
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if include_pins:
        lines.extend(["1234", "0000", "1111", "6666", "8888", "123456", "000000", "111111", "666666", "888888", "12345678", "88888888"])
    cur = _dt.date(start_year, 1, 1)
    end = _dt.date(end_year, 12, 31)
    one = _dt.timedelta(days=1)
    while cur <= end:
        lines.append(cur.strftime("%Y%m%d"))
        cur += one
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"file": str(out_path), "count": len(lines), "start_year": start_year, "end_year": end_year}


def _check_zip_password_strict(zip_path: Path, password: str) -> dict[str, Any] | None:
    """Strictly verify a ZIP password (ZipCrypto or WinZip AES) via full decompression + CRC32 + magic.

    Prevents the classic 1/256 ZipCrypto 1-byte header collision false positive!
    """
    import zipfile
    pw_bytes = password.encode("utf-8")
    openers = []
    try:
        import pyzipper
        openers.append(("pyzipper", pyzipper.AESZipFile))
    except ImportError:
        pass
    openers.append(("zipfile", zipfile.ZipFile))
    for eng, cls in openers:
        try:
            with cls(str(zip_path), "r") as zf:
                members = [info for info in zf.infolist() if not info.is_dir() and info.file_size > 0]
                if not members:
                    return None
                # Pick smallest non-empty member (prefer <= 16 MiB) for full CRC32 verification
                members.sort(key=lambda x: x.file_size)
                target = members[0]
                data = zf.read(target.filename, pwd=pw_bytes)
                if len(data) != target.file_size:
                    continue
                if (zlib.crc32(data) & 0xFFFFFFFF) != (target.CRC & 0xFFFFFFFF):
                    continue
                # Sanity check known magic for common office/sqlite/png/pdf payloads if extension matches
                ext = Path(target.filename).suffix.lower()
                if ext in (".xlsx", ".docx", ".pptx", ".zip") and not data.startswith(b"PK\x03\x04"):
                    continue
                if ext in (".xls", ".doc", ".ppt") and not data.startswith(b"\xd0\xcf\x11\xe0"):
                    continue
                if ext == ".pdf" and not data.startswith(b"%PDF"):
                    continue
                if ext == ".png" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
                    continue
                if ext in (".sqlite", ".db") and not data.startswith(b"SQLite format 3\x00"):
                    continue
                return {
                    "engine": eng,
                    "password": password,
                    "verified_member": target.filename,
                    "size": len(data),
                    "crc32": f"0x{target.CRC:08x}",
                    "head_hex": data[:16].hex(),
                }
        except Exception:
            continue
    return None


def main() -> None:
    ap = argparse.ArgumentParser(description="多米诺钥匙链破链工具箱")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ih = sub.add_parser("ios-hash", help="从 iOS Manifest.plist 提取 hashcat -m 14800/14700 哈希")
    p_ih.add_argument("--plist", required=True)

    p_ic = sub.add_parser("ios-check", help="纯 Python 快速验证 iOS 加密备份口令/字典")
    p_ic.add_argument("--plist", required=True)
    p_ic.add_argument("--password", default=None)
    p_ic.add_argument("--wordlist", default=None)

    p_id = sub.add_parser("ios-decrypt", help="用已知口令解密 iOS 备份 Manifest.db 与目标文件")
    p_id.add_argument("--backup-dir", required=True)
    p_id.add_argument("--password", required=True)
    p_id.add_argument("--out-dir", required=True)
    p_id.add_argument("--pattern", default="")
    p_id.add_argument("--limit", type=int, default=0)

    p_vi = sub.add_parser("vc-info", help="纯 Python 解密 VeraCrypt AES-XTS 卷头并导出主密钥")
    p_vi.add_argument("--container", required=True)
    p_vi.add_argument("--password", default=None)
    p_vi.add_argument("--password-file", default=None)
    p_vi.add_argument("--pim", type=int, default=0)
    p_vi.add_argument("--hidden", action="store_true")
    p_vi.add_argument("--hash", default="auto", choices=["auto", "sha512", "sha256", "whirlpool"])

    p_ve = sub.add_parser("vc-extract", help="用口令或 64B 主密钥流式解密 VeraCrypt 卷为 RAW 镜像")
    p_ve.add_argument("--container", required=True)
    p_ve.add_argument("--out", required=True)
    p_ve.add_argument("--password", default=None)
    p_ve.add_argument("--password-file", default=None)
    p_ve.add_argument("--master-key-hex", default=None)
    p_ve.add_argument("--pim", type=int, default=0)
    p_ve.add_argument("--hidden", action="store_true")
    p_ve.add_argument("--offset", type=int, default=-1)
    p_ve.add_argument("--size", type=int, default=-1)
    p_ve.add_argument("--hash", default="auto", choices=["auto", "sha512", "sha256", "whirlpool"])
    p_ve.add_argument("--endian", default="auto", choices=["auto", "little", "big"])

    p_oh = sub.add_parser("office-hash", help="提取并清洗 Office 哈希，自动识别 hashcat -m")
    p_oh.add_argument("--input", required=True)

    p_zc = sub.add_parser("zip-check", help="严格验证 ZIP 口令/字典（支持 ZipCrypto 与 AES，强制完整解压+CRC32+魔数校验，杜绝 1/256 碰撞误判）")
    p_zc.add_argument("--zip", required=True)
    p_zc.add_argument("--password", default=None)
    p_zc.add_argument("--wordlist", default=None)
    p_zc.add_argument("--extract-dir", default=None, help="匹配成功后自动解压到目标目录")

    p_da = sub.add_parser("dict-add", help="向共享口令字典去重追加线索")
    p_da.add_argument("--file", required=True)
    p_da.add_argument("--items", nargs="+", required=True)
    p_da.add_argument("--expand", action="store_true")

    p_gd = sub.add_parser("gen-dates", help="生成 8 位 YYYYMMDD 生日/日期 + 常见短数字快速试探字典")
    p_gd.add_argument("--out", required=True)
    p_gd.add_argument("--start-year", type=int, default=1970)
    p_gd.add_argument("--end-year", type=int, default=2026)
    p_gd.add_argument("--no-pins", action="store_true")

    args = ap.parse_args()
    if args.cmd == "ios-hash":
        info = parse_ios_keybag(Path(args.plist))
        out = {k: v for k, v in info.items() if not k.startswith("_")}
        print(json.dumps(out, ensure_ascii=False, indent=2))
    elif args.cmd == "ios-check":
        info = parse_ios_keybag(Path(args.plist))
        cands = []
        if args.password is not None:
            cands.append(args.password)
        if args.wordlist:
            cands.extend(ln.rstrip("\r\n") for ln in Path(args.wordlist).read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
        found = None
        for pw in cands:
            if test_ios_password(pw, info) is not None:
                found = pw
                break
        print(json.dumps({"tested": len(cands), "matched": found is not None, "password": found}, ensure_ascii=False, indent=2))
        if found is None:
            raise SystemExit(1)
    elif args.cmd == "ios-decrypt":
        res = decrypt_ios_backup(Path(args.backup_dir), args.password, Path(args.out_dir), target_pattern=args.pattern, limit=args.limit)
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "vc-info":
        if args.password_file:
            pw_b = Path(args.password_file).read_bytes().rstrip(b"\r\n")
        elif args.password is not None:
            pw_b = args.password.encode("utf-8")
        else:
            ap.error("需要 --password 或 --password-file")
        res = vc_decrypt_header(Path(args.container), pw_b, hidden=args.hidden, pim=args.pim, hash_alg=args.hash)
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "vc-extract":
        endian = "little" if args.endian == "auto" else args.endian
        start_off = args.offset
        vol_len = args.size
        sector_sz = 512
        if args.master_key_hex:
            mkey = bytes.fromhex(args.master_key_hex.strip())
            if start_off < 0:
                start_off = 131072
            if vol_len < 0:
                vol_len = 0
        else:
            if args.password_file:
                pw_b = Path(args.password_file).read_bytes().rstrip(b"\r\n")
            elif args.password is not None:
                pw_b = args.password.encode("utf-8")
            else:
                ap.error("需要 --master-key-hex 或 --password / --password-file")
            hdr = vc_decrypt_header(Path(args.container), pw_b, hidden=args.hidden, pim=args.pim, hash_alg=args.hash)
            mkey = bytes.fromhex(hdr["master_key_hex"])
            endian = hdr["endian"] if args.endian == "auto" else args.endian
            if start_off < 0:
                start_off = int(hdr["encrypted_area_start"])
            if vol_len < 0:
                vol_len = int(hdr["encrypted_area_length"])
            sector_sz = int(hdr["sector_size"] or 512)
        res = vc_extract_volume(Path(args.container), Path(args.out), mkey, start_offset=start_off, length=vol_len, sector_size=sector_sz, endian=endian)
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "office-hash":
        res = extract_office_hash(Path(args.input))
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "zip-check":
        zp = Path(args.zip)
        cands = []
        if args.password is not None:
            cands.append(args.password)
        if args.wordlist:
            cands.extend(ln.rstrip("\r\n") for ln in Path(args.wordlist).read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
        hit = None
        for pw in cands:
            hit = _check_zip_password_strict(zp, pw)
            if hit is not None:
                break
        out = {"zip": str(zp), "tested": len(cands), "matched": hit is not None, **(hit or {})}
        if hit and args.extract_dir:
            ed = Path(args.extract_dir).resolve()
            ed.mkdir(parents=True, exist_ok=True)
            import zipfile
            if hit.get("engine") == "pyzipper":
                import pyzipper
                cls = pyzipper.AESZipFile
            else:
                cls = zipfile.ZipFile
            extracted_files = []
            with cls(str(zp), "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    rel_parts = [s for s in info.filename.replace("\\", "/").split("/") if s and s not in (".", "..")]
                    if not rel_parts:
                        continue
                    dest = (ed.joinpath(*rel_parts)).resolve()
                    if not dest.is_relative_to(ed):
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(info.filename, pwd=hit["password"].encode("utf-8")))
                    extracted_files.append(str(dest.relative_to(ed)))
            out["extracted_dir"] = str(ed)
            out["extracted_files"] = extracted_files[:50]
        print(json.dumps(out, ensure_ascii=False, indent=2))
        if hit is None:
            raise SystemExit(1)
    elif args.cmd == "dict-add":
        res = add_to_dict(Path(args.file), args.items, expand=args.expand)
        print(json.dumps(res, ensure_ascii=False, indent=2))
    elif args.cmd == "gen-dates":
        res = generate_quick_dates(Path(args.out), start_year=args.start_year, end_year=args.end_year, include_pins=not args.no_pins)
        print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

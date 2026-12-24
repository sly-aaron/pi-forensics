"""Case-opening deterministic read-only pre-study (0 model calls).

Executed once during Runtime.prepare() (bounded and cancellable):
  1. Archive evidence (.rar/.zip/.7z): builds a complete archive_index.txt and
     pre-extracts core high-value forensic DBs & plists (bounded <= 120 MiB)
     into runtime/content-study/prestudy/<src>/extracted/ in < 1s so Turn 1 can
     query CallHistory/SMS/Accounts/Manifest and user DBs immediately.
  2. Disk images (LovelyCarve 1.7): builds a zero-truncation semantic recon card
     using instant native `.lcx` volume-index `lc.find()` queries (NO slow 45s
     Dokan os.walk!), plus runs fast target-matched LC 1.7 analyzers
     (linuxinfo/linuxops/wintraces/iosbackup/harmonyos) and persists non-zero
     record counts to prestudy/img_<src>/lc_recon.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any

from pf_store import atomic

_SUBPROC_KW = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
_MAX_EXTRACT_TOTAL_BYTES = 900 * 1024 * 1024
_MAX_ARCHIVE_FULL_BYTES = 1200 * 1024 * 1024
_MAX_SINGLE_EXTRACT_BYTES = 40 * 1024 * 1024
_LARGE_MEDIA_SKIP_BYTES = 4 * 1024 * 1024
_HUGE_MEDIA_EXTS = {
    '.mp4', '.mov', '.avi', '.mkv', '.m4v', '.wmv', '.flv', '.webm',
    '.mp3', '.wav', '.flac', '.aac', '.m4a', '.ogg',
    '.ipa', '.apk', '.dmg', '.iso', '.e01', '.ex01', '.vmdk', '.vhd', '.vhdx', '.raw', '.dd', '.img', '.pkg',
}

_CORE_ARCHIVE_BASENAMES = {
    'callhistory.storedata', 'callhistory.storedata-wal', 'callhistory.storedata-shm',
    'sms.db', 'sms.db-wal', 'sms.db-shm',
    'accounts3.sqlite', 'accounts3.sqlite-wal', 'accounts3.sqlite-shm',
    'addressbook.sqlitedb', 'addressbook.sqlitedb-wal', 'addressbook.sqlitedb-shm',
    'notestore.sqlite', 'notestore.sqlite-wal', 'notestore.sqlite-shm',
    'notes.sqlite', 'notes.sqlite-wal', 'notes.sqlite-shm',
    'manifest.db', 'manifest.plist', 'info.plist', 'status.plist',
    'history.db', 'chatstorage.sqlite', 'mm.sqlite', 'enmicromsg.db', 'local.db',
    'activitiescache.db', 'web data', 'login data',
}

_CORE_ARCHIVE_SUBSTR = (
    'callhistory', 'library/sms/', 'library/accounts/', 'library/addressbook/',
    'com.apple.mobilemail', 'com.apple.accountsd', 'com.apple.appleaccount',
    '.info.json', '/manifest.plist', '/info.plist',
)

_OS_NOISE_PARTS = (
    '/ostree/repo', '/usr/lib/', '/usr/share/', '/usr/include/', '/usr/bin/', '/usr/sbin/',
    '/lib/modules/', '/lib/firmware/', '/proc/', '/sys/', '/snap/', '/var/cache/',
    '/var/lib/apt/', '/var/lib/dpkg/', '/linglong/layers/', '/windows/winsxs/',
    '/windows/system32/', '/windows/syswow64/', 'node_modules/', '__pycache__/',
    '/site-packages/', '/dist-packages/',
    '/userfonts/', '/fontassets/', '/assetsv2/', '/mobileasset/', '/mediaanalysisd/',
    '/library/caches/', '/intelligenceplatform/',
)
_BLOAT_EXTS = {'.ttc', '.ttf', '.otf', '.woff', '.woff2', '.car', '.dylib', '.framework'}
_FORENSIC_TEXT_DB_EXTS = {
    '.db', '.sqlite', '.sqlite3', '.storedata', '.mdb', '.plist', '.json', '.xml',
    '.txt', '.log', '.csv', '.tsv', '.html', '.htm', '.md', '.conf', '.ini', '.cfg',
    '.vcf', '.ics', '.eml', '.msg', '.wal', '.shm', '.sql', '.ldb', '.realm',
}
_FORENSIC_DOC_IMG_EXTS = {
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
    '.png', '.jpg', '.jpeg', '.heic', '.webp', '.gif', '.bmp', '.svg',
    '.zip', '.rar', '.7z', '.tar', '.gz',
}
_NGINX_BOILER = {
    'koi-utf', 'koi-win', 'win-utf', 'mime.types', 'fastcgi_params', 'fastcgi.conf',
    'proxy_params', 'scgi_params', 'uwsgi_params',
}
_USER_MARKERS = ('/desktop/', '/documents/', '/downloads/', '/home/', '/users/', '/桌面/', '/文档/', '/_dde_data/home/')


def _find_7z() -> str:
    cands: list[str] = []
    try:
        tp = Path(__file__).resolve().parents[1] / 'config' / 'tool_paths.json'
        if tp.is_file():
            cfg = (json.loads(tp.read_text(encoding='utf-8-sig')) or {}).get('paths') or {}
            for k in ('sevenzip', '7z', '7za'):
                v = cfg.get(k)
                if isinstance(v, str) and v.strip():
                    cands.append(v.strip())
    except Exception:
        pass
    for name in ('7z', '7zz', '7za'):
        w = shutil.which(name)
        if w:
            cands.append(w)
    if os.name == 'nt':
        cands.extend([
            r'C:\Program Files\7-Zip\7z.exe',
            r'C:\Program Files (x86)\7-Zip\7z.exe',
        ])
    for cand in cands:
        if cand and Path(cand).is_file():
            return str(cand)
    return ''


def _safe_dir_name(src: str) -> str:
    raw = str(src or 'src')
    cleaned = re.sub(r'[^A-Za-z0-9_.-]+', '_', raw).strip('._')
    if cleaned and cleaned == raw and len(cleaned) <= 48:
        return cleaned
    tag = hashlib.sha256(raw.encode('utf-8', errors='replace')).hexdigest()[:8]
    return f'{(cleaned or "src")[:40]}_{tag}'


safe_prestudy_dir = _safe_dir_name


def _is_core_archive_member(rel_path: str, size: int) -> bool:
    if size < 0 or size > _MAX_SINGLE_EXTRACT_BYTES:
        return False
    low = rel_path.replace('\\', '/').lower()
    low_rooted = '/' + low.lstrip('/')
    if any(nd in low_rooted for nd in _OS_NOISE_PARTS):
        return False
    base = low.rsplit('/', 1)[-1]
    if base in _CORE_ARCHIVE_BASENAMES:
        return True
    if base.endswith(('.mdb', '.sqlite', '.sqlite3', '.storedata', '.sqlite-wal', '.sqlite-shm', '.db-wal', '.db-shm')):
        return True
    if any(k in low for k in _CORE_ARCHIVE_SUBSTR) and base.endswith(('.db', '.sqlite', '.sqlite3', '.storedata', '.plist', '.json', '.mdb', '-wal', '-shm')):
        return True
    return False


def _should_skip_full_extract_member(rel_path: str, size: int) -> bool:
    """Return True only for unsafe paths, OS/font/cache noise, or oversized media/image blobs."""
    norm_p = rel_path.replace('\\', '/')
    if norm_p.startswith('/') or '..' in norm_p.split('/') or ':' in norm_p.split('/')[0]:
        return True
    if size < 0 or size > _MAX_SINGLE_EXTRACT_BYTES:
        return True
    low = norm_p.lower()
    low_rooted = '/' + low.lstrip('/')
    if any(nd in low_rooted for nd in _OS_NOISE_PARTS):
        return True
    ext = Path(low).suffix
    if ext in _BLOAT_EXTS:
        return True
    if ext in _HUGE_MEDIA_EXTS and size > _LARGE_MEDIA_SKIP_BYTES:
        return True
    return False


def _archive_member_priority(rel_path: str, size: int) -> tuple[int, int]:
    """Rank forensic value BEFORE filling extraction byte budget so fonts/blobs never starve DBs/plists."""
    low = rel_path.replace('\\', '/').lower()
    base = low.rsplit('/', 1)[-1]
    ext = Path(base).suffix
    if base in _CORE_ARCHIVE_BASENAMES or base.endswith(('-wal', '-shm')):
        return (0, size)
    if ext in _FORENSIC_TEXT_DB_EXTS:
        return (1, size)
    if ext in _FORENSIC_DOC_IMG_EXTS:
        return (2, size)
    return (3, size)


def _prestudy_archive(src_name: str, orig_path: Path, out_dir: Path, check_cancel) -> dict[str, Any] | None:
    """Build archive_index.txt and pre-extract archive contents (full non-huge-media for <=1.2GiB archives)."""
    summary_p = out_dir / 'summary.json'
    orig_size = orig_path.stat().st_size
    if summary_p.is_file():
        try:
            loaded = json.loads(summary_p.read_text(encoding='utf-8'))
            if isinstance(loaded, dict) and loaded.get('_v') == 2 and loaded.get('source_size') == orig_size:
                return loaded
        except Exception:
            pass
    out_dir.mkdir(parents=True, exist_ok=True)
    idx_p = out_dir / 'archive_index.txt'
    ext_dir = out_dir / 'extracted'
    low_name = orig_path.name.lower()
    entries: list[tuple[str, int]] = []
    sz_bin = ''
    selected: list[str] = []
    skipped_large: list[str] = []
    full_mode = bool(orig_size <= _MAX_ARCHIVE_FULL_BYTES)

    if low_name.endswith('.zip'):
        try:
            with zipfile.ZipFile(orig_path, 'r') as zf:
                for info in zf.infolist():
                    if check_cancel():
                        return None
                    if not info.is_dir():
                        entries.append((info.filename, int(info.file_size or 0)))
                idx_p.write_text('\n'.join(f'{p}\t{s}' for p, s in entries), encoding='utf-8')
                total_b = 0
                ranked_z = sorted(
                    (i for i in zf.infolist() if not i.is_dir() and not (i.flag_bits & 0x1)),
                    key=lambda i: _archive_member_priority(i.filename, int(i.file_size or 0)),
                )
                for info in ranked_z:
                    safe_rel = info.filename.replace('\\', '/').lstrip('/')
                    if '..' in safe_rel.split('/'):
                        continue
                    want = (not _should_skip_full_extract_member(info.filename, info.file_size)) if full_mode else _is_core_archive_member(info.filename, info.file_size)
                    if not want:
                        if full_mode and info.file_size > _LARGE_MEDIA_SKIP_BYTES:
                            skipped_large.append(info.filename)
                        continue
                    if total_b + info.file_size > _MAX_EXTRACT_TOTAL_BYTES:
                        skipped_large.append(info.filename)
                        continue
                    dest = ext_dir / safe_rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        with zf.open(info, 'r') as src_f, dest.open('wb') as dst_f:
                            shutil.copyfileobj(src_f, dst_f)
                        selected.append(str(dest))
                        total_b += info.file_size
                    except Exception:
                        pass
        except Exception:
            return None
    elif low_name.endswith(('.rar', '.7z')):
        sz_bin = _find_7z()
        if not sz_bin:
            return None
        try:
            cp = subprocess.run([sz_bin, 'l', '-slt', '-sccUTF-8', str(orig_path)],
                                capture_output=True, text=True, timeout=20,
                                encoding='utf-8', errors='replace', **_SUBPROC_KW)
            if cp.returncode != 0 or not cp.stdout:
                return None
            cur_p, cur_s, is_dir = '', 0, False
            for ln in cp.stdout.splitlines():
                if ln.startswith('Path = '):
                    if cur_p and not is_dir:
                        entries.append((cur_p, cur_s))
                    cur_p = ln[7:].strip()
                    cur_s = 0
                    is_dir = False
                elif ln.startswith('Size = '):
                    try:
                        cur_s = int(ln[7:].strip() or 0)
                    except ValueError:
                        cur_s = 0
                elif ln.startswith('Folder = +'):
                    is_dir = True
            if cur_p and not is_dir:
                entries.append((cur_p, cur_s))
            if entries and Path(entries[0][0]).name.lower() == orig_path.name.lower():
                entries = entries[1:]
            idx_p.write_text('\n'.join(f'{p}\t{s}' for p, s in entries), encoding='utf-8')
            want_paths: list[str] = []
            exclude_paths: list[str] = []
            unsafe_present = False
            total_b = 0
            # Prioritize forensic DBs/plists/docs/images & smallest files first so big blobs never starve real evidence
            ranked_entries = sorted(entries, key=lambda ps: _archive_member_priority(ps[0], ps[1]))
            for p, s in ranked_entries:
                norm_p = p.replace('\\', '/')
                if norm_p.startswith('/') or '..' in norm_p.split('/') or ':' in norm_p.split('/')[0]:
                    unsafe_present = True
                    continue
                if full_mode:
                    if _should_skip_full_extract_member(p, s) or (total_b + s > _MAX_EXTRACT_TOTAL_BYTES):
                        exclude_paths.append(p)
                        skipped_large.append(p)
                    else:
                        want_paths.append(p)
                        total_b += s
                else:
                    if _is_core_archive_member(p, s) and total_b + s <= _MAX_EXTRACT_TOTAL_BYTES:
                        want_paths.append(p)
                        total_b += s
            if want_paths and not check_cancel():
                ext_dir.mkdir(parents=True, exist_ok=True)
                listfile = out_dir / '_extract_list.txt'
                excludefile = out_dir / '_exclude_list.txt'
                try:
                    # Fast path: when full_mode has no unsafe paths and few exclusions,
                    # single-pass `7z x` with `-xr@excludefile` is 5-10x faster than a 10,000-line `@listfile`!
                    if full_mode and not unsafe_present and len(exclude_paths) <= 500:
                        cmd = [sz_bin, 'x', '-y', '-p-', '-scsUTF-8', f'-o{ext_dir}', str(orig_path)]
                        if exclude_paths:
                            excludefile.write_text('\n'.join(exclude_paths), encoding='utf-8')
                            cmd.append(f'-x@{excludefile}')
                    else:
                        listfile.write_text('\n'.join(want_paths), encoding='utf-8')
                        cmd = [sz_bin, 'x', '-y', '-p-', '-scsUTF-8', f'-o{ext_dir}', str(orig_path), f'@{listfile}']
                    cp2 = subprocess.run(
                        cmd,
                        capture_output=True, text=True, timeout=45,
                        encoding='utf-8', errors='replace', **_SUBPROC_KW,
                    )
                    if cp2.returncode in (0, 1):
                        for fp in sorted(ext_dir.rglob('*')):
                            if fp.is_file():
                                selected.append(str(fp))
                finally:
                    for tf in (listfile, excludefile):
                        try:
                            tf.unlink(missing_ok=True)
                        except OSError:
                            pass
        except Exception:
            return None
    else:
        return None

    selected.sort(key=lambda p: (
        0 if any(k in p.lower() for k in ('callhistory', 'sms.db', 'accounts3', 'addressbook', 'manifest.', 'notestore')) else (
            1 if p.lower().endswith(('.mdb', '.sqlite', '.sqlite3', '.db')) else 2
        ),
        len(p), p.lower()
    ))
    full_ok = bool(full_mode and len(selected) >= max(1, len(entries) - len(skipped_large) - 5))
    doc = {
        '_v': 2,
        'source': src_name,
        'source_size': orig_size,
        'total_entries': len(entries),
        'archive_index': str(idx_p),
        'extracted_dir': str(ext_dir) if selected else '',
        'extracted_count': len(selected),
        'full_non_media_extract': full_ok,
        'skipped_large_media_count': len(skipped_large),
        'skipped_large_media_sample': skipped_large[:10],
        'extracted_files': selected[:30],
        'extract_note': (
            f'已全量预解包 {len(selected)}/{len(entries)} 个非大媒体文件到 extracted_dir，可直接检索所有 DB/plist/App 沙箱；'
            + (f'仅跳过 {len(skipped_large)} 个大媒体/超大文件，如需某文件可用 7z x 按需单解。' if skipped_large else '全部文件均已就绪，无需重复解压原归档。')
            if full_ok else
            f'仅预解包核心文件 {len(selected)}/{len(entries)} 个；若在 extracted_dir 找不到目标文件，务必先查 archive_index 再用 7z x 从原归档补解！'
        ),
    }
    if sz_bin:
        doc['7z_path'] = sz_bin
    try:
        atomic(summary_p, doc)
    except OSError:
        pass
    return doc


def _build_lc_recon_card(lc, check_cancel, deadline: float) -> dict[str, Any]:
    """Build a compact <=2.5KB forensic recon card directly via fast LC 1.7 `find` queries (0 Dokan walk!)."""
    buckets: dict[str, list[str]] = {
        'large_suspicious': [],
        'databases': [],
        'backups_containers': [],
        'server_configs_logs': [],
        'user_highlights': [],
    }
    seen: dict[str, set[str]] = {k: set() for k in buckets}

    def _add(b: str, val: str, cap: int):
        if len(buckets[b]) < cap and val not in seen[b]:
            seen[b].add(val)
            buckets[b].append(val)

    def _is_noise(low: str, name: str) -> bool:
        return any(nd in low for nd in _OS_NOISE_PARTS) or name.startswith(('initramfs', 'vmlinuz')) or name.endswith(('.pyc', '.so', '.mo'))

    def _q(pattern: str, *, min_size: str | None = None, limit: int = 120) -> list[dict]:
        if check_cancel() or time.monotonic() >= deadline:
            return []
        try:
            res = lc.find(pattern, kind='file', deleted=False, min_size=min_size, limit=limit, timeout=10) or {}
            return list(res.get('items') or [])
        except Exception:
            return []

    # 1. Large suspicious non-media files (>= 8 MiB) in user dirs
    non_media_ext = {'.xlsx', '.xls', '.docx', '.doc', '.txt', '.dat', '.bin', '.hc', '.tc', '.vc', '.img', ''}
    for it in _q('*', min_size='8M', limit=160):
        p = str(it.get('path') or '')
        low = p.lower()
        name = p.rsplit('/', 1)[-1].lower()
        ext = ('.' + name.rsplit('.', 1)[1]) if '.' in name else ''
        sz = int(it.get('size') or 0)
        if _is_noise(low, name):
            continue
        if ext in non_media_ext and any(k in low for k in _USER_MARKERS):
            _add('large_suspicious', f'{p} ({sz // (1024*1024)}MB)', 8)

    # 2. High-value forensic DBs (*.db, *.sqlite*, *.mdb) — generic OS + user/web/opt/docker paths
    db_pri = ('manifest.db', 'photos.sqlite', 'activitiescache.db',
              'sms.db', 'callhistory', 'accounts', 'history.db', 'notes.sqlite',
              'local.db', 'enmicromsg', 'chat.db', 'app.db', 'data.db')
    app_data_markers = ('/var/www/', '/opt/', '/srv/', '/data/', '/var/lib/docker/volumes/', '/var/lib/docker/overlay2/')
    for pat in ('*.mdb', '*.db', '*.sqlite*'):
        for it in _q(pat, limit=150):
            p = str(it.get('path') or '')
            low = p.lower()
            name = p.rsplit('/', 1)[-1].lower()
            sz = int(it.get('size') or 0)
            if _is_noise(low, name):
                continue
            in_docker = ('/docker/overlay2/' in low or '/docker/volumes/' in low)
            if any(k in name for k in db_pri) or any(k in low for k in _USER_MARKERS) or any(m in low for m in app_data_markers) or in_docker:
                tag = f' [docker, {sz // 1024}KB]' if (in_docker and sz > 0) else (' [docker]' if in_docker else '')
                _add('databases', f'{p}{tag}', 16)

    # 3. Backups / encrypted containers / archives in user space
    for pat in ('Manifest.plist', '*.hc', '*.kdbx', '*.rar', '*.7z', '*.zip'):
        for it in _q(pat, limit=80):
            p = str(it.get('path') or '')
            low = p.lower()
            name = p.rsplit('/', 1)[-1].lower()
            if _is_noise(low, name):
                continue
            if pat == '*.zip' and not (any(k in low for k in _USER_MARKERS) or 'backup' in low):
                continue
            _add('backups_containers', p, 10)

    # 4. Server configs, nginx, binlog, .ibd, .sql dumps, autostart/user scripts
    for pat in ('*.conf', '*.ibd', 'binlog.*', '*.sql', '*.sh', '*.desktop'):
        for it in _q(pat, limit=120):
            p = str(it.get('path') or '')
            low = p.lower()
            name = p.rsplit('/', 1)[-1].lower()
            sz = int(it.get('size') or 0)
            if _is_noise(low, name):
                continue
            in_docker = ('/docker/overlay2/' in low or '/docker/volumes/' in low)
            if pat == '*.conf':
                if '/etc/nginx/' in low and name not in _NGINX_BOILER and '/modules-' not in low:
                    _add('server_configs_logs', p, 16)
            elif pat in ('*.ibd', 'binlog.*'):
                tag = f' [docker, {sz // 1024}KB]' if (in_docker and sz > 0) else (' [docker]' if in_docker else '')
                _add('server_configs_logs', f'{p}{tag}', 16)
            elif pat == '*.sql':
                if any(k in low for k in _USER_MARKERS) or any(m in low for m in app_data_markers) or in_docker or '/var/backups/' in low:
                    tag = f' [docker, {sz // 1024}KB]' if (in_docker and sz > 0) else (' [docker]' if in_docker else '')
                    _add('server_configs_logs', f'{p}{tag}', 16)
            elif pat in ('*.sh', '*.desktop'):
                if any(k in low for k in _USER_MARKERS) or '/autostart/' in low or '/usrlocal/bin/' in low or '/usr/local/bin/' in low:
                    _add('user_highlights', p, 10)

    return {k: v for k, v in buckets.items() if v}


def _prestudy_image(bridge, src_name: str, lc, pre_root: Path, check_cancel, deadline: float) -> dict[str, Any] | None:
    """Fast LC 1.7 image pre-study: native `find` recon card + target-matched analyzers (0 Dokan walk!)."""
    if check_cancel() or time.monotonic() >= deadline:
        return None
    if not getattr(lc, '_v17', False):
        return None
    out_dir = pre_root / f'img_{_safe_dir_name(src_name)}'
    lc_recon_p = out_dir / 'lc_recon.json'
    if lc_recon_p.is_file():
        try:
            loaded = json.loads(lc_recon_p.read_text(encoding='utf-8'))
            if isinstance(loaded, dict) and loaded.get('_v') == 1:
                return loaded
        except Exception:
            pass

    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    # Ensure persistent LC 1.7 case is open AND build .lcx volume indexes if not yet ready (0 Dokan walk!)
    try:
        lc._ensure_session()
        if hasattr(lc, 'index_ensure'):
            rem = max(4.0, min(15.0, deadline - time.monotonic() - 3.0))
            lc.index_ensure(timeout=int(rem))
    except Exception:
        return None

    card = _build_lc_recon_card(lc, check_cancel, min(deadline, time.monotonic() + 8.0))
    targets_out: list[dict[str, Any]] = []
    ran_plugins: list[str] = []
    non_zero: dict[str, int] = {}

    if hasattr(lc, 'analyze_ls') and not check_cancel() and time.monotonic() < deadline - 1:
        try:
            ls_res = lc.analyze_ls(timeout=12) or {}
            targets = ls_res.get('targets') or []
            targets_out = [{'id': t.get('id'), 'kind': t.get('kind'), 'label': t.get('label')} for t in targets[:6]]
            for t in targets:
                if check_cancel() or time.monotonic() >= deadline - 1:
                    break
                tid = str(t.get('id') or '')
                tkind = str(t.get('kind') or '').lower()
                avail = set(t.get('analyzers') or [])
                to_run: list[str] = []
                if tkind == 'os.linux':
                    if any(a.startswith('org.piforensics.linuxops/') for a in avail):
                        to_run.append('org.piforensics.linuxops')
                    for cand in (
                        'org.lovelycarve.linuxinfo/services', 'org.lovelycarve.linuxinfo/users',
                        'org.lovelycarve.linuxinfo/cron', 'org.lovelycarve.linuxinfo/history',
                        'org.lovelycarve.linuxinfo/logins', 'org.lovelycarve.linuxinfo/network',
                        'org.lovelycarve.linuxinfo/timezone', 'org.lovelycarve.linuxinfo/recent',
                        'org.lovelycarve.linuxinfo/system_info',
                    ):
                        if cand in avail:
                            to_run.append(cand)
                elif tkind == 'os.windows':
                    if any(a.startswith('org.piforensics.wintraces/') for a in avail):
                        to_run.append('org.piforensics.wintraces')
                elif tkind in ('app.chrome', 'app.edge'):
                    if any(a.startswith('org.piforensics.winbrowser/') for a in avail):
                        to_run.append('org.piforensics.winbrowser')
                elif 'ios' in tkind:
                    for cand in (
                        'org.lovelycarve.iosbackup/ios_backup', 'org.lovelycarve.iosbackup/ios_comm',
                        'org.lovelycarve.iosbackup/ios_connect', 'org.lovelycarve.iosbackup/ios_media',
                    ):
                        if cand in avail:
                            to_run.append(cand)
                elif 'harmony' in tkind:
                    for cand in (
                        'org.lovelycarve.harmonyos/harmony_overview', 'org.lovelycarve.harmonyos/harmony_comm',
                        'org.lovelycarve.harmonyos/harmony_apps', 'org.lovelycarve.harmonyos/harmony_pim',
                    ):
                        if cand in avail:
                            to_run.append(cand)
                elif tkind == 'evidence':
                    if 'org.forensicflow.collector/git_forensics' in avail:
                        try:
                            git_hits = (lc.find('HEAD', limit=15, timeout=5) or {}).get('items') or []
                            if any('/.git/' in str(it.get('path') or '').lower() for it in git_hits):
                                to_run.append('org.forensicflow.collector/git_forensics')
                        except Exception:
                            pass
                for plugin in to_run:
                    if check_cancel() or time.monotonic() >= deadline - 1:
                        break
                    try:
                        lc.analyze_run(plugin, target=tid or None, timeout=12)
                        ran_plugins.append(plugin)
                    except Exception:
                        continue
            rls = lc.results_ls(timeout=8) if hasattr(lc, 'results_ls') else {'items': []}
            for it in (rls.get('items') or []):
                cnt = int(it.get('count') or 0)
                rt = str(it.get('recordType') or '')
                if rt and cnt > 0:
                    non_zero[rt] = non_zero.get(rt, 0) + cnt
        except Exception:
            pass

    doc = {
        '_v': 1,
        'source': src_name,
        'elapsed_s': round(time.monotonic() - t0, 2),
        'recon': card,
        'targets': targets_out,
        'ran_plugins': ran_plugins,
        'lc_results': non_zero,
    }
    try:
        atomic(lc_recon_p, doc)
    except OSError:
        pass
    return doc


def run_case_prestudy(runtime, max_seconds: float = 35.0) -> dict[str, Any]:
    """Run bounded deterministic case-opening pre-study across registered sources (0 model calls)."""
    bridge = getattr(runtime, 'content', None)
    if bridge is None or not getattr(bridge, '_sources', None):
        return {}
    check_cancel = getattr(runtime, 'cancelled', lambda: False)
    deadline = time.monotonic() + max(5.0, float(max_seconds or 35.0))
    pre_root = bridge.root / 'prestudy'
    results: dict[str, Any] = {}

    # 1. Pre-study non-image archives (.rar/.zip/.7z) FIRST (~0.7s each, huge Turn-1 ROI!)
    seen_archive_srcs: set[str] = set()
    for mid, row in sorted(bridge._sources.items()):
        if check_cancel() or time.monotonic() >= deadline:
            break
        if row.get('lc'):
            continue
        src = str(row.get('source') or '')
        if not src or src in seen_archive_srcs:
            continue
        try:
            orig_p = bridge.original_path(mid)
        except Exception:
            orig_p = None
        if orig_p is not None and str(orig_p).lower().endswith(('.rar', '.zip', '.7z')):
            p = Path(orig_p)
            if p.is_file() and p.stat().st_size >= 4096:
                seen_archive_srcs.add(src)
                res = _prestudy_archive(src, p, pre_root / _safe_dir_name(src), check_cancel)
                if res:
                    results[src] = res

    # 2. Pre-study LC 1.7 disk images using instant native `.lcx` `find` + analyzers (NO slow Dokan walk!)
    for src, lc in sorted(getattr(bridge, '_lc_sources', {}).items()):
        if check_cancel() or time.monotonic() >= deadline:
            break
        if lc is None:
            continue
        res = _prestudy_image(bridge, src, lc, pre_root, check_cancel, deadline)
        if res:
            results[src] = res

    return results

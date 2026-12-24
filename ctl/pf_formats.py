"""Bounded header-byte format probing for the L2 artifact access layer.

The probe reads only a short prefix supplied by the caller (never a path) and
uses magic signatures first, with the filename suffix only as a hint.  It never
executes, extracts or modifies a source.  ``adapted`` means either an L2 direct
parser exists or a declared L3 capability maps to the artifact kind; callers
with an AdapterRegistry should call :func:`annotate_registry` to replace
declared capabilities with locally available ones.
"""
from __future__ import annotations

import struct
from pathlib import Path

SCHEMA = 'pf-format-probe-v1'
PROBE_BYTES = 4096
HEAD_HEX_BYTES = 64
MAX_PROBE_INPUT = 65536

# artifact_kind -> metadata used to decide adaptation, expert routing and hints.
_FORMATS = {
    'empty': dict(format='Empty', l2=None, caps=(), expert='open_ended', note='文件为空'),
    'sqlite_db': dict(format='SQLite 3', l2='content.sqlite', caps=('records',),
                      expert='server_db', note='可按普通表只读查询'),
    'png_image': dict(format='PNG', l2='content.image_meta', caps=('metadata',),
                      expert='file_stego', note='可读尺寸/校验块；OCR 用 run_python'),
    'jpeg_image': dict(format='JPEG', l2='content.image_meta', caps=('metadata',),
                       expert='file_stego', note='可读尺寸；OCR 用 run_python'),
    'gif_image': dict(format='GIF', l2='content.image_meta', caps=('metadata',),
                      expert='file_stego', note='可读尺寸/帧；OCR 用 run_python'),
    'bmp_image': dict(format='BMP', l2='content.image_meta', caps=('metadata',),
                      expert='file_stego', note='可读尺寸/像素布局'),
    'webp_image': dict(format='WebP', l2=None, caps=('metadata', 'media_info'),
                       expert='file_stego', note='用 exiftool/ffprobe 或 run_python(PIL)'),
    'zip_archive': dict(format='ZIP', l2='content.archive_meta', caps=('archive_list', 'metadata'),
                        expert='file_stego', note='可列目录（7z list）；成员正文读取后二次探测'),
    'tar_archive': dict(format='TAR', l2='content.archive_meta', caps=('archive_list', 'metadata'),
                        expert='file_stego', note='可列目录；容器内文件需读取后二次探测'),
    'gzip_archive': dict(format='gzip', l2=None, caps=('archive_list',),
                         expert='file_stego', note='用 7z list 查看内容'),
    '7z_archive': dict(format='7-Zip', l2=None, caps=('archive_list',),
                       expert='file_stego', note='用 7z list 查看内容'),
    'rar_archive': dict(format='RAR', l2=None, caps=('archive_list',),
                        expert='file_stego', note='用 7z list 查看内容'),
    'bzip2_archive': dict(format='bzip2', l2=None, caps=('archive_list',),
                          expert='file_stego', note='用 7z 或 run_python(bz2)'),
    'xz_archive': dict(format='xz', l2=None, caps=('archive_list',),
                       expert='file_stego', note='用 7z 或 run_python(lzma)'),
    'pdf_document': dict(format='PDF', l2=None, caps=('metadata',),
                         expert='file_stego', note='元数据用 exiftool；正文用 run_python(fitz)'),
    'office_document': dict(format='Office/OLE 文档', l2=None, caps=('metadata', 'office_analysis'),
                            expert='file_stego', note='可用 oletools/oledump；无宏时按 zip/ole 解包'),
    'xml_document': dict(format='XML', l2='content.text', caps=('metadata',),
                         expert='file_stego', note='按 UTF-8 文本读取'),
    'html_document': dict(format='HTML', l2='content.text', caps=('metadata',),
                          expert='file_stego', note='按 UTF-8 文本读取'),
    'pe_executable': dict(format='PE (Windows)', l2=None, caps=('binary_strings', 'metadata'),
                          expert='reverse', note='可用 strings/exiftool；深度反汇编用已登记工具或 run_python(pefile)'),
    'elf_executable': dict(format='ELF', l2=None, caps=('binary_strings', 'metadata'),
                           expert='reverse', note='可用 strings；反汇编/符号用已登记工具'),
    'macho_executable': dict(format='Mach-O', l2=None, caps=('binary_strings', 'metadata'),
                             expert='reverse', note='可用 strings/exiftool'),
    'java_class': dict(format='Java class', l2=None, caps=('binary_strings', 'metadata'),
                       expert='reverse', note='可用 strings；反编译可用 jadx/已登记工具'),
    'dex_bytecode': dict(format='Dalvik DEX', l2=None, caps=('apk_analysis', 'binary_strings'),
                         expert='reverse', note='用 jadx/apktool 适配器'),
    'apk_archive': dict(format='APK (Android package)', l2=None,
                        caps=('apk_analysis', 'archive_list', 'binary_strings'),
                        expert='reverse', note='用 jadx/apktool/7z 适配器'),
    'registry_hive': dict(format='Windows registry hive', l2=None, caps=('registry_analysis',),
                          expert='win_artifact', note='用 regipy 适配器；先合并 .LOG1/.LOG2'),
    'evtx_log': dict(format='Windows EVTX', l2=None, caps=('evtx_timeline',),
                     expert='timeline_log', note='用 hayabusa/chainsaw 适配器'),
    'pcap_capture': dict(format='PCAP', l2=None, caps=('pcap_analysis',),
                         expert='net_traffic', note='用 tshark 适配器'),
    'pcapng_capture': dict(format='PCAPNG', l2=None, caps=('pcap_analysis',),
                           expert='net_traffic', note='用 tshark 适配器'),
    'ewf_image': dict(format='EWF/E01 镜像', l2='lc.readonly', caps=('disk_filesystem', 'disk_image_access'),
                      expert='open_ended', note='由 LovelyCarve 只读会话/挂载视图访问'),
    'disk_image': dict(format='磁盘/卷镜像', l2='lc.readonly', caps=('disk_filesystem', 'disk_image_access'),
                       expert='open_ended', note='由 LovelyCarve 只读访问；文件系统可用 sleuthkit 适配器'),
    'memory_dump': dict(format='内存转储', l2=None, caps=('memory_analysis', 'binary_strings'),
                        expert='mem_forensics', note='用 volatility3 适配器；字符串扫描用 strings'),
    'text': dict(format='UTF-8 文本', l2='content.text', caps=('metadata',),
                 expert='file_stego', note='按文本行读取'),
    'json_data': dict(format='JSON/JSONL', l2='content.records', caps=('records',),
                      expert='server_db', note='按 JSON/JSONL 记录读取'),
    'csv_table': dict(format='CSV 表格', l2='content.records', caps=('records',),
                      expert='server_db', note='按 CSV 记录读取'),
    'audio_video': dict(format='音视频/媒体容器', l2=None, caps=('media_info',),
                        expert='file_stego', note='用 ffprobe 适配器；抽帧/转码用 ffmpeg/run_python'),
    'unknown_binary': dict(format='未知二进制', l2=None, caps=(),
                           expert='open_ended', note='未识别魔数；可用 strings/run_python/申请能力'),
}

# Suffix hints are only used to disambiguate magic-less formats such as a raw
# memory dump or raw disk image; they never override an explicit magic header.
_SUFFIX_HINTS = {
    '.sqlite': 'sqlite_db', '.sqlite3': 'sqlite_db', '.db': 'sqlite_db',
    '.png': 'png_image', '.jpg': 'jpeg_image', '.jpeg': 'jpeg_image',
    '.gif': 'gif_image', '.bmp': 'bmp_image', '.webp': 'webp_image',
    '.zip': 'zip_archive', '.tar': 'tar_archive', '.gz': 'gzip_archive',
    '.7z': '7z_archive', '.rar': 'rar_archive', '.bz2': 'bzip2_archive',
    '.xz': 'xz_archive', '.pdf': 'pdf_document',
    '.doc': 'office_document', '.docx': 'office_document', '.xls': 'office_document',
    '.xlsx': 'office_document', '.ppt': 'office_document', '.pptx': 'office_document',
    '.xml': 'xml_document', '.html': 'html_document', '.htm': 'html_document',
    '.exe': 'pe_executable', '.dll': 'pe_executable', '.sys': 'pe_executable',
    '.elf': 'elf_executable', '.class': 'java_class', '.dex': 'dex_bytecode',
    '.apk': 'apk_archive', '.hiv': 'registry_hive', '.dat': None,
    '.evtx': 'evtx_log', '.pcap': 'pcap_capture', '.pcapng': 'pcapng_capture',
    '.cap': 'pcap_capture', '.e01': 'ewf_image', '.ex01': 'ewf_image',
    '.dd': 'disk_image', '.img': 'disk_image', '.vhd': 'disk_image',
    '.vmdk': 'disk_image', '.vhdx': 'disk_image',
    '.raw': 'disk_image', '.mem': 'memory_dump', '.dmp': 'memory_dump',
    '.vmem': 'memory_dump', '.lime': 'memory_dump', '.json': 'json_data',
    '.jsonl': 'json_data', '.ndjson': 'json_data', '.csv': 'csv_table',
    '.tsv': 'csv_table', '.log': 'text', '.txt': 'text', '.md': 'text',
    '.mp4': 'audio_video', '.mkv': 'audio_video', '.avi': 'audio_video',
    '.mov': 'audio_video', '.wav': 'audio_video', '.mp3': 'audio_video',
    '.flac': 'audio_video', '.ogg': 'audio_video', '.webm': 'audio_video',
}


def _result(kind, *, confidence='high', suffix='', mismatch=False, reason='ok', head=b'', size=None):
    meta = _FORMATS[kind]
    l2 = meta.get('l2')
    caps = list(meta.get('caps', ()))
    adapted = bool(l2 or caps) and kind not in ('unknown_binary', 'empty')
    if kind == 'empty':
        reason = 'empty_file'
    elif kind == 'unknown_binary':
        reason = 'unknown_format'
    hint = meta.get('note', '')
    if not adapted and kind != 'empty':
        hint = (hint + '；') if hint else ''
        hint += '未适配格式，可 request_capability 查看已登记适配器，或用 run_python/run_command 分析'
    doc = {
        'schema': SCHEMA,
        'artifact_kind': kind,
        'format': meta['format'],
        'confidence': confidence,
        'extension': suffix,
        'extension_mismatch': bool(mismatch),
        'l2_adapter': l2,
        'l3_capabilities': caps,
        'expert': meta.get('expert', 'open_ended'),
        'adapted': adapted,
        'reason': reason,
        'hint': hint,
        'head_hex': head[:HEAD_HEX_BYTES].hex(),
    }
    if isinstance(size, int) and size >= 0:
        doc['size'] = size
    return doc


def probe_bytes(data, name='', size=None):
    """Return a JSON-ready format probe from a bounded prefix of bytes."""
    if type(data) is not bytes:
        data = bytes(data or b'')
    head = data[:MAX_PROBE_INPUT]
    suffix = Path(str(name or '')).suffix.lower()
    hint_kind = _SUFFIX_HINTS.get(suffix)
    if not head:
        return _result('empty', suffix=suffix, reason='empty_file', head=b'', size=size)

    def found(kind, confidence='high', mismatch=None):
        if mismatch is None:
            mismatch = bool(hint_kind and hint_kind != kind and suffix not in ('',))
        return _result(kind, confidence=confidence, suffix=suffix, mismatch=mismatch,
                       head=head, size=size)

    # Images ---------------------------------------------------------------
    if head.startswith(b'\x89PNG\r\n\x1a\n'):
        return found('png_image')
    if head.startswith(b'\xff\xd8\xff'):
        return found('jpeg_image')
    if head.startswith((b'GIF87a', b'GIF89a')):
        return found('gif_image')
    if head.startswith(b'BM') and (len(head) >= 26 or suffix == '.bmp'):
        header_size = struct.unpack_from('<I', head, 14)[0] if len(head) >= 18 else 0
        ok = (len(head) >= 26 and head[6:10] == b'\x00\x00\x00\x00'
              and header_size in (12, 40, 52, 56, 108, 124))
        if ok or suffix == '.bmp':
            return found('bmp_image', 'high' if ok else 'low')
    if head[:4] == b'RIFF' and head[8:12] == b'WEBP':
        return found('webp_image')
    if head[:4] == b'RIFF' and head[8:12] in (b'WAVE', b'AVI '):
        return found('audio_video')
    if head[4:8] == b'ftyp':
        return found('audio_video')
    if head[:4] == b'OggS' or head.startswith(b'ID3') or head[:2] == b'\xff\xfb':
        return found('audio_video', 'medium')

    # Documents / databases / registries --------------------------------
    if head.startswith(b'%PDF-'):
        return found('pdf_document')
    if head.startswith(b'SQLite format 3\x00'):
        return found('sqlite_db')
    if head.startswith(b'regf'):
        return found('registry_hive')
    if head.startswith(b'ElfFile\x00'):
        return found('evtx_log')
    if head.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'):
        return found('office_document')
    if head.startswith(b'{\\rtf'):
        return found('office_document', 'medium')

    # Archives / compression --------------------------------------------
    if head.startswith((b'PK\x03\x04', b'PK\x05\x06', b'PK\x07\x08')):
        if b'AndroidManifest.xml' in head or suffix == '.apk':
            return found('apk_archive', 'high' if suffix == '.apk' else 'medium')
        if suffix in ('.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm') or b'[Content_Types].xml' in head:
            return found('office_document', 'high' if suffix in ('.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm') else 'medium')
        return found('zip_archive')
    if head[257:263] in (b'ustar\x00', b'ustar '):
        return found('tar_archive', 'high')
    if head.startswith(b'\x1f\x8b'):
        return found('gzip_archive')
    if head.startswith(b'7z\xbc\xaf\x27\x1c'):
        return found('7z_archive')
    if head.startswith(b'Rar!\x1a\x07'):
        return found('rar_archive')
    if head.startswith(b'BZh'):
        return found('bzip2_archive')
    if head.startswith(b'\xfd7zXZ\x00'):
        return found('xz_archive')
    if head.startswith(b'\x28\xb5\x2f\xfd'):
        return found('unknown_binary', 'medium', mismatch=False)

    # Network captures ---------------------------------------------------
    if head[:4] in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
                    b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
        return found('pcap_capture')
    if head.startswith(b'\x0a\x0d\x0d\x0a'):
        return found('pcapng_capture')

    # Executables / bytecode (check before loose MBR/ext2 signatures) ----
    if head.startswith(b'MZ') and (b'PE\x00\x00' in head or len(head) < 64 or suffix in ('.exe', '.dll', '.sys')):
        return found('pe_executable', 'high' if b'PE\x00\x00' in head else 'medium')
    if head.startswith(b'\x7fELF'):
        return found('elf_executable')
    if head[:4] in (b'\xfe\xed\xfa\xce', b'\xce\xfa\xed\xfe',
                    b'\xfe\xed\xfa\xcf', b'\xcf\xfa\xed\xfe'):
        return found('macho_executable')
    if head.startswith(b'\xca\xfe\xba\xbe'):
        return found('java_class')
    if head.startswith(b'dex\n'):
        return found('dex_bytecode')

    # Disk / memory / container images ----------------------------------
    if head.startswith(b'EVF\x09\x0d\x0a\xff\x00'):
        return found('ewf_image')
    if head.startswith(b'vhdxfile'):
        return found('disk_image')
    if head.startswith(b'QFI\xfb'):
        return found('disk_image')
    if head.startswith((b'KDMV', b'COWD')):
        return found('disk_image')
    if head.startswith(b'LUKS\xba\xbe'):
        return found('disk_image', 'medium')
    if head.startswith(b'MDMP') or head.startswith(b'PAGEDU'):
        return found('memory_dump')
    if head[3:11] == b'NTFS    ' or head[:4] == b'NTFS':
        return found('disk_image')
    if head[54:62].startswith((b'FAT12', b'FAT16', b'FAT')) or head[82:90].startswith(b'FAT32'):
        return found('disk_image')
    if head[3:11] == b'-FVE-FS-':
        return found('disk_image', 'medium')
    if len(head) >= 1082 and head[1080:1082] == b'\x53\xef':
        return found('disk_image', 'medium')
    if len(head) >= 520 and head[512:520] == b'EFI PART':
        return found('disk_image', 'medium')
    if len(head) >= 512 and head[510:512] == b'\x55\xaa':
        if len(head) >= 512 + 16 and any(head[446 + i * 16 + 4] for i in range(4)):
            return found('disk_image', 'medium')
        return found('disk_image', 'low')
    if head[:4] == b'ISO\x00' or (suffix == '.iso' and len(head) > 32773 and head[32769:32774] == b'CD001'):
        return found('disk_image', 'medium')

    # Text-like data -----------------------------------------------------
    text = _decode_text_prefix(head)
    if text is not None:
        stripped = text.lstrip('\ufeff \t\r\n')
        low = stripped[:256].casefold()
        if low.startswith(('<?xml', '<html', '<!doctype html')):
            return found('xml_document' if low.startswith('<?xml') else 'html_document',
                         'medium')
        if stripped.startswith(('[', '{')):
            return found('json_data', 'medium')
        if suffix in ('.csv', '.tsv') or _looks_like_csv(stripped):
            return found('csv_table', 'high' if suffix in ('.csv', '.tsv') else 'medium')
        return found('text', 'medium')

    # No magic but strong suffix information for formats without leading bytes.
    if hint_kind in ('memory_dump', 'disk_image') and suffix in (
            '.raw', '.mem', '.vmem', '.lime', '.dmp', '.dd', '.img', '.vhd', '.vmdk', '.vhdx'):
        kind = 'memory_dump' if suffix in ('.mem', '.vmem', '.lime', '.dmp') else 'disk_image'
        return found(kind, 'low', mismatch=False)
    if hint_kind in ('text', 'json_data', 'csv_table') and text is not None:
        return found(hint_kind, 'low', mismatch=False)

    return _result('unknown_binary', confidence='low', suffix=suffix, head=head, size=size)


def _decode_text_prefix(head):
    """Return decoded text when the prefix is plausible UTF-8/UTF-16 text."""
    if not head:
        return None
    try:
        if head.startswith(b'\xff\xfe') or head.startswith(b'\xfe\xff'):
            text = head.decode('utf-16', 'strict')
        elif head.startswith(b'\xef\xbb\xbf'):
            text = head.decode('utf-8-sig', 'strict')
        else:
            text = head.decode('utf-8', 'strict')
    except UnicodeDecodeError:
        # A truncated multi-byte UTF-8 sequence at the end of a bounded prefix
        # should be trimmed (up to 3 bytes) before falling back to GBK.
        text = None
        if head.startswith(b'\xff\xfe') or head.startswith(b'\xfe\xff'):
            try:
                text = head[:-1].decode('utf-16', 'strict')
            except (UnicodeDecodeError, UnicodeError):
                return None
        else:
            enc = 'utf-8-sig' if head.startswith(b'\xef\xbb\xbf') else 'utf-8'
            for trim in (1, 2, 3):
                if len(head) > trim:
                    try:
                        text = head[:-trim].decode(enc, 'strict')
                        break
                    except UnicodeDecodeError:
                        continue
            if text is None:
                try:
                    text = head.decode('gbk', 'strict')
                except (UnicodeDecodeError, UnicodeError):
                    return None
    if not text:
        return None
    if '\x00' in text:
        return None
    controls = sum(1 for ch in text if ord(ch) < 32 and ch not in '\r\n\t')
    if controls > max(2, len(text) // 50):
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in '\r\n\t')
    if printable < len(text) * 0.85:
        return None
    return text


def _looks_like_csv(text):
    lines = [line for line in text.splitlines()[:6] if line.strip()]
    if len(lines) < 2:
        return False
    for delimiter in (',', '\t', ';'):
        counts = {line.count(delimiter) for line in lines[:4]}
        if len(counts) == 1 and counts.pop() >= 1:
            return True
    return False


def probe_file(path):
    """Safe bounded probe of a local ordinary file (for internal callers/tests)."""
    with open(path, 'rb') as stream:
        data = stream.read(PROBE_BYTES)
    return probe_bytes(data, str(path))


def annotate_registry(probe, registry):
    """Replace declared L3 capabilities with locally available adapters."""
    if not isinstance(probe, dict) or registry is None:
        return probe
    doc = dict(probe)
    declared = list(doc.get('l3_capabilities') or [])
    available = []
    missing = []
    for cap in declared:
        try:
            if registry.has_capability(cap):
                available.append(cap)
            else:
                missing.append(cap)
        except Exception:
            missing.append(cap)
    l2 = doc.get('l2_adapter')
    l2_ok = l2 == 'lc.readonly' or bool(l2)
    # L2 direct parsers already cover declared basic capabilities; adapters
    # for those formats are optional enhancements, not missing requirements.
    doc['available_capabilities'] = available
    doc['missing_capabilities'] = [] if l2_ok else missing
    adapted = bool(l2_ok or available) and doc.get('artifact_kind') not in ('unknown_binary', 'empty')
    doc['adapted'] = adapted
    if not adapted:
        if doc.get('artifact_kind') in ('unknown_binary', 'empty'):
            doc['reason'] = doc.get('reason') or (
                'empty_file' if doc.get('artifact_kind') == 'empty' else 'unknown_format')
        else:
            doc['reason'] = 'capability_missing'
            hint = doc.get('hint') or ''
            if '未适配格式' not in hint:
                hint = (hint + '；') if hint else ''
                hint += '未适配格式，可 request_capability 申请适配器或改用 run_python/run_command'
            doc['hint'] = hint
    return doc


__all__ = ['SCHEMA', 'PROBE_BYTES', 'probe_bytes', 'probe_file', 'annotate_registry', '_FORMATS']

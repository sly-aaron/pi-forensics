"""Bounded, deterministic derived facts (L2) over private extracted copies.

Every derived record carries provenance: source identity/hash comes from the
extraction entry, ``parser`` and ``parser_version`` identify this module,
``coverage`` declares what was and was not examined, and ``time_semantics``
states whether values are raw stored fields or filesystem metadata.  This
module never opens an original path supplied by a model: it only receives a
private material path produced by the authorized content layer.
"""
from __future__ import annotations

import csv
import json
import math
from pathlib import Path
import tarfile
import zipfile

import pf_formats

PARSER = 'pf_derive'
PARSER_VERSION = 'pf-derive-v1'
MAX_FACTS_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 200
MAX_COLUMNS = 64
MAX_EXIF = 32

COMPACT_PROBE_KEYS = ('schema', 'artifact_kind', 'format', 'confidence', 'extension',
                      'extension_mismatch', 'l2_adapter', 'l3_capabilities',
                      'available_capabilities', 'missing_capabilities', 'expert',
                      'adapted', 'reason', 'hint', 'head_hex')


def compact_probe(probe):
    if not isinstance(probe, dict):
        return {}
    out = {k: probe[k] for k in COMPACT_PROBE_KEYS if k in probe}
    if isinstance(out.get('l3_capabilities'), list):
        out['l3_capabilities'] = list(out['l3_capabilities'])[:12]
    return out


def _image_facts(path):
    facts = {}
    try:
        from PIL import Image, ExifTags
        with Image.open(path) as image:
            facts['width'], facts['height'] = image.size
            facts['format'] = image.format
            exif = {}
            try:
                raw = image.getexif()
                for key, value in list(raw.items())[:MAX_EXIF]:
                    name = ExifTags.TAGS.get(key, str(key))
                    if isinstance(value, (bytes, bytearray)):
                        value = 'hex:' + bytes(value[:64]).hex()
                    elif isinstance(value, float) and not math.isfinite(value):
                        value = str(value)
                    elif not isinstance(value, (str, int, float, bool)) and value is not None:
                        value = str(value)[:200]
                    exif[str(name)] = value
            except Exception:
                exif = {}
            if exif:
                facts['exif'] = exif
    except Exception:
        pass
    return facts


def _archive_facts(path, kind):
    members = []
    truncated = False
    try:
        if kind in ('zip_archive', 'apk_archive'):
            with zipfile.ZipFile(path, 'r') as archive:
                infos = archive.infolist()
                if len(infos) > MAX_ARCHIVE_MEMBERS:
                    truncated = True
                for info in infos[:MAX_ARCHIVE_MEMBERS]:
                    members.append({'name': info.filename[:512], 'size': info.file_size,
                                    'dir': info.is_dir(), 'encrypted': bool(info.flag_bits & 1)})
        elif kind == 'tar_archive':
            with tarfile.open(path, 'r:') as archive:
                count = 0
                for info in archive:
                    if count >= MAX_ARCHIVE_MEMBERS:
                        truncated = True
                        break
                    count += 1
                    members.append({'name': info.name[:512], 'size': int(info.size or 0),
                                    'dir': info.isdir(), 'encrypted': False})
    except Exception as exc:
        return {'members': [], 'error': type(exc).__name__, 'truncated': False}
    return {'members': members, 'total_listed': len(members), 'truncated': truncated}


def _csv_facts(path):
    try:
        with open(path, 'r', encoding='utf-8-sig', errors='strict', newline='') as handle:
            reader = csv.reader(handle)
            header = next(reader, None)
            if not header:
                return {'columns': []}
            return {'columns': header[:MAX_COLUMNS], 'column_count': len(header)}
    except Exception:
        return {}


def _json_facts(path):
    try:
        raw = path.read_bytes()
        if len(raw) > 8 * 1024 * 1024:
            return {'kind': 'large_or_streaming'}
        text = raw.decode('utf-8-sig')
        try:
            data = json.loads(text)
            if isinstance(data, list):
                return {'top_type': 'array', 'records': len(data),
                        'keys': sorted({k for row in data[:30] if isinstance(row, dict) for k in row})[:MAX_COLUMNS]}
            if isinstance(data, dict):
                return {'top_type': 'object', 'keys': sorted(data)[:MAX_COLUMNS]}
            return {'top_type': type(data).__name__}
        except ValueError:
            lines = [line for line in text.splitlines() if line.strip()]
            keys = set()
            for line in lines[:50]:
                try:
                    row = json.loads(line)
                    if isinstance(row, dict):
                        keys.update(row)
                except ValueError:
                    break
            return {'top_type': 'jsonl', 'records': len(lines), 'keys': sorted(keys)[:MAX_COLUMNS]}
    except Exception:
        return {}


def summarize(entry, material_path=None, registry=None):
    """Return derived facts and provenance for one extracted entry."""
    probe = entry.get('format_probe') if isinstance(entry, dict) else None
    if not isinstance(probe, dict):
        if material_path and Path(material_path).is_file():
            try:
                probe = pf_formats.probe_file(material_path)
            except OSError:
                probe = {}
        else:
            probe = {}
    if registry is not None:
        try:
            probe = pf_formats.annotate_registry(probe, registry)
        except Exception:
            pass
    probe = compact_probe(probe)
    kind = probe.get('artifact_kind') or (entry or {}).get('artifact_kind') or 'unknown_binary'
    facts = {}
    path = Path(material_path) if material_path else None
    if path and path.is_file():
        if kind in ('png_image', 'jpeg_image', 'gif_image', 'bmp_image', 'webp_image'):
            facts = _image_facts(path)
        elif kind in ('zip_archive', 'apk_archive', 'tar_archive'):
            facts = _archive_facts(path, kind)
        elif kind == 'csv_table':
            facts = _csv_facts(path)
        elif kind == 'json_data':
            facts = _json_facts(path)
    if kind == 'sqlite_db' or (entry or {}).get('kind') == 'sqlite':
        tables = (entry or {}).get('tables') or []
        facts = {'tables': tables[:64], 'table_count': len(tables)}
    # Content coverage comes from the extraction entry where available.
    cov = (entry or {}).get('coverage') if isinstance((entry or {}).get('coverage'), dict) else {}
    coverage = {
        'complete': bool(cov.get('complete', False)),
        'read_bytes': cov.get('read_bytes'),
        'material_bytes': cov.get('material_bytes', (entry or {}).get('length')),
        'fact_scope': 'bounded_header_and_listing' if kind in (
            'zip_archive', 'apk_archive', 'tar_archive') else 'extracted_material',
    }
    feedback=''
    unsupported=bool(probe) and not probe.get('adapted', False) and kind not in ('unknown_binary','empty')
    if feedback is None:feedback=''
    if probe and not probe.get('adapted', False) and kind not in ('empty',):
        missing=list(probe.get('missing_capabilities') or [])
        caps=list(probe.get('l3_capabilities') or [])
        reason=probe.get('reason') or ('unknown_format' if kind=='unknown_binary' else 'capability_missing' if missing else 'unsupported')
        feedback=f"格式未适配: artifact_kind={kind}, format={probe.get('format') or kind}, reason={reason}, head_hex={(probe.get('head_hex') or '')[:64] or 'n/a'}"
        if caps:feedback+='; 需要能力='+','.join(caps[:6])
        if missing:feedback+='; 本机缺失适配器='+','.join(missing[:6])
        feedback+='; 可调用 request_capability(name=能力组)、probe_format 或 run_python/run_command 自行解析'
    return {
        'parser': PARSER,
        'parser_version': PARSER_VERSION,
        'parser_args': {'mode': 'bounded_extract_summary'},
        'source_id': (entry or {}).get('source'),
        'locator': (entry or {}).get('path'),
        'source_sha256': (entry or {}).get('source_hash'),
        'parent_evidence': None,
        'artifact_kind': kind,
        'format': probe.get('format'),
        'adapted': bool(probe.get('adapted', False)),
        'unsupported_format': bool(probe) and not probe.get('adapted', False)
            and kind not in ('unknown_binary', 'empty'),
        'format_feedback': feedback,
        'format_probe': probe,
        'facts': facts,
        'coverage': coverage,
        'time_semantics': {
            'kind': 'raw_stored_fields',
            'timezone': 'not_normalized',
            'note': '派生值保持原件字段/元数据原样；时间语义与格式由使用该值的工具或题目契约另行声明',
        },
        'source': (entry or {}).get('source'),
        'material_sha256': (entry or {}).get('sha256'),
    }


__all__ = ['PARSER', 'PARSER_VERSION', 'compact_probe', 'summarize']

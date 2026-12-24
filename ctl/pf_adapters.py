"""L3 capability adapter registry built from local toolbox/tool_paths metadata.

A registry entry is a *declaration + local pin* for a read-only, offline tool:
it records path, version, SHA-256, accepted artifact kinds, argument schema,
timeout, silent-failure classification and exit-code semantics.  Building the
registry never launches a process.  ``invoke`` only runs an adapter after the
runtime has authorized input files and staged them under the call directory;
it enforces fixed argv (no shell), timeout, output bounds, read-only working
directory and error classification.  Adapter receipts use the same contract as
other receipts (call_id/status/source_sha256/summary/raw_ref/sha256).
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

SCHEMA = 'pf-adapters-v1'
ROOT = Path(__file__).resolve().parents[1]
MAX_OUTPUT = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 60
MAX_TIMEOUT = 240
_VERSION_FALLBACK = {
    'ffprobe': 'ffmpeg-latest', 'sevenzip': '25.01', 'sleuthkit': '4.15.0',
    'strings': '2.54', 'oletools': '0.60.2', 'tshark': '4.6.9',
}
_DEFAULT_REGISTRY = {}

# Each adapter declares a capability_id, tool key, local binary/Python script,
# argv template (list; never a shell string), accepted args and artifact kinds.
# Only tools used in read-only analysis are listed here; no cracking/mounting
# or interactive GUI tools are exposed as first-class L3 adapters.
_ADAPTERS = {
    'lovelycarve': {
        'tool': 'lovelycarve_cli', 'kind': 'image', 'expert': 'disk',
        'caps': ['disk_image_access', 'disk_filesystem', 'file_list', 'file_read', 'file_hash'],
        'input_types': ['ewf_image', 'disk_image', 'tar_archive', 'zip_archive'],
        'transport': 'l2', 'invocable': False, 'use': 'lc_list/lc_path/probe_format',
        'argv': ['-q', '--image', '{path}', 'ls', '/', '--json'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 60, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': '用 path="/" 或 "/part:1" 列目录；具体文件用 lc_path/lc_list（LC 1.7.0 + Dokan 只读挂载）',
    },
    'sleuthkit': {
        'tool': 'fls', 'kind': 'image', 'expert': 'disk',
        'caps': ['disk_filesystem', 'file_list', 'deleted_files'],
        'input_types': ['disk_image', 'ewf_image'],
        'accepts_original': True,
        'argv': ['-r', '-p', '{path}'], 'template_args': ['path'], 'optional': ['path'],
        'defaults': {}, 'timeout': 120, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'fls 只读列目录；只适合未加密镜像',
    },
    'tshark': {
        'tool': 'tshark', 'kind': 'network', 'expert': 'network',
        'caps': ['pcap_analysis', 'pcap_summary', 'http', 'dns'],
        'input_types': ['pcap_capture', 'pcapng_capture'],
        'accepts_original': True,
        'argv': ['-r', '{path}', '-q', '-z', 'io,phs'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 120, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'tshark 汇总协议层次；固定只读，不接受编辑或抓包参数',
    },
    'volatility3': {
        'tool': 'volatility3', 'kind': 'memory', 'expert': 'memory',
        'caps': ['memory_analysis', 'memory_info', 'process_list'],
        'input_types': ['memory_dump', 'disk_image'],
        'accepts_original': True,
        'argv': ['--offline', '-q', '-f', '{path}', 'windows.info'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 240, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'volatility3 静默读取系统信息；插件名固定',
    },
    'memprocfs': {
        'tool': 'memprocfs', 'kind': 'memory', 'expert': 'memory',
        'caps': ['memory_analysis', 'memory_info'],
        'input_types': ['memory_dump'],
        'accepts_original': True,
        'invocable': False, 'use': 'volatility3 (MemProcFS requires interactive Dokan/FUSE mount)',
        'argv': ['-device', '{path}', '-forensic', '1'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 240, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'MemProcFS 需要交互挂载；内存分析请使用 volatility3 适配器',
    },
    'regipy': {
        'tool': 'regipy', 'kind': 'windows', 'expert': 'windows',
        'caps': ['registry_analysis', 'registry_dump'],
        'input_types': ['registry_hive'], 'accepts_original': True,
        'argv': ['dump', '{path}', '{key}'],
        'template_args': ['path', 'key'], 'optional': ['key'],
        'defaults': {'key': '\\'}, 'timeout': 120,
        'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'regipy dump <hive> <key>；只读解析注册表键',
    },
    'hayabusa': {
        'tool': 'hayabusa', 'kind': 'windows', 'expert': 'timeline',
        'caps': ['evtx_timeline', 'evtx_summary'],
        'input_types': ['evtx_log'],
        'argv': ['log-metrics', '-f', '{path}'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 180, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'hayabusa 日志摘要；事件时间线需固定规则目录',
    },
    'chainsaw': {
        'tool': 'chainsaw', 'kind': 'windows', 'expert': 'timeline',
        'caps': ['evtx_rules', 'evtx_search'],
        'input_types': ['evtx_log'],
        'argv': ['dump', '{path}'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 180, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'chainsaw dump 事件日志；不加载外部规则/网络',
    },
    'exiftool': {
        'tool': 'exiftool', 'kind': 'metadata', 'expert': 'media',
        'caps': ['metadata', 'image_metadata'],
        'input_types': ['png_image', 'jpeg_image', 'gif_image', 'bmp_image', 'webp_image',
                        'pdf_document', 'office_document', 'pe_executable', 'audio_video',
                        'zip_archive', 'apk_archive'],
        'argv': ['-charset', 'filename=utf8', '-json', '-G1', '-s', '-x', 'System:FileModifyDate',
                 '-x', 'System:FileAccessDate', '-x', 'System:FileCreateDate',
                 '-x', 'System:FileInodeChangeDate', '{path}'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 60, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'exiftool -json 只读取元数据',
    },
    'ffprobe': {
        'tool': 'ffprobe', 'kind': 'media', 'expert': 'media',
        'caps': ['media_info', 'media_probe'],
        'input_types': ['audio_video'],
        'argv': ['-v', 'error', '-show_entries', 'format=format_name,duration,size',
                 '-show_entries', 'stream=index,codec_type,codec_name,width,height',
                 '-of', 'json', '{path}'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 90, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'ffprobe 读取媒体流信息',
    },
    'sevenzip': {
        'tool': 'sevenzip', 'kind': 'archive', 'expert': 'file_stego',
        'caps': ['archive_list', 'archive_extract'],
        'input_types': ['zip_archive', 'tar_archive', 'gzip_archive', '7z_archive',
                        'rar_archive', 'bzip2_archive', 'xz_archive', 'apk_archive'],
        'argv': ['l', '-slt', '{path}'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 90, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': '7z l 只列成员，不解压写入源目录',
    },
    'strings': {
        'tool': 'strings', 'kind': 'binary', 'expert': 'open_ended',
        'caps': ['binary_strings'],
        'input_types': ['pe_executable', 'elf_executable', 'macho_executable',
                        'unknown_binary', 'memory_dump', 'pdf_document'],
        'argv': ['-a', '-n', '6', '{path}'],
        'template_args': ['path'], 'optional': ['path'], 'defaults': {},
        'timeout': 60, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'strings 读取可打印字符串',
    },
    'jadx': {
        'tool': 'jadx', 'kind': 'reverse', 'expert': 'reverse',
        'caps': ['apk_analysis', 'apk_decompile'],
        'input_types': ['apk_archive', 'dex_bytecode'],
        'argv': ['--no-res', '-d', '{out}', '{path}'],
        'template_args': ['path', 'out'], 'optional': ['path'],
        'defaults': {}, 'timeout': 240,
        'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'jadx 反编译 APK 到调用目录 out/（不写源目录）',
        'needs_out': True, 'allowed_suffix': ('.apk', '.dex'),
    },
    'apktool': {
        'tool': 'apktool', 'kind': 'reverse', 'expert': 'reverse',
        'caps': ['apk_analysis', 'apk_resources'],
        'input_types': ['apk_archive'],
        'argv': ['d', '{path}', '-o', '{out}', '-f'],
        'template_args': ['path', 'out'], 'optional': ['path'],
        'defaults': {}, 'timeout': 240,
        'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'apktool 解码 APK 资源到调用目录 out/',
        'needs_out': True, 'allowed_suffix': ('.apk',),
    },
    'olevba': {
        'tool': 'oletools', 'kind': 'docs', 'expert': 'file_stego',
        'caps': ['office_analysis', 'office_macro'],
        'input_types': ['office_document'],
        'argv': ['-I', '{script}', '{path}'],
        'template_args': ['path', 'script'], 'optional': ['path'], 'defaults': {},
        'timeout': 120, 'silent_fail': ['empty', 'unsupported', 'truncated'],
        'exit_codes': {'0': 'ok'}, 'example': 'oletools olevba 只读提取宏信息',
        'script_relative': 'oletools/olevba.py', 'interpreter': 'python',
        'allowed_suffix': ('.doc', '.docm', '.xls', '.xlsm', '.ppt', '.pptm', '.bin'),
    },
}

# capability group -> adapter ids that provide it (for request_capability)
CAPABILITY_GROUPS = {
    'metadata': ['exiftool'],
    'text': [],
    'records': [],
    'aggregate': [],
    'navigation': [],
    'content': [],
    'image_metadata': ['exiftool'],
    'media_info': ['ffprobe'],
    'archive_list': ['sevenzip'],
    'pcap_analysis': ['tshark'],
    'pcap_summary': ['tshark'],
    'memory_analysis': ['volatility3', 'memprocfs'],
    'memory_info': ['volatility3', 'memprocfs'],
    'process_list': ['volatility3'],
    'disk_filesystem': ['sleuthkit', 'lovelycarve'],
    'disk_image_access': ['lovelycarve'],
    'registry_analysis': ['regipy'],
    'registry_dump': ['regipy'],
    'evtx_timeline': ['hayabusa'],
    'evtx_summary': ['hayabusa'],
    'evtx_rules': ['chainsaw'],
    'evtx_search': ['chainsaw'],
    'apk_analysis': ['jadx', 'apktool'],
    'apk_decompile': ['jadx'],
    'apk_resources': ['apktool'],
    'office_analysis': ['olevba'],
    'office_macro': ['olevba'],
    'binary_strings': ['strings'],
}

_PARAM_SCHEMA = {
    'file_id': {'type': 'string', 'description': '内容ID（由主控按授权范围解析后暂存，不向模型暴露宿主机路径）'},
    'path': {'type': 'string', 'description': '归档/镜像内相对路径（仅部分适配器使用）'},
    'key': {'type': 'string', 'description': '注册表键（默认根键）'},
    'out': {'type': 'string', 'description': '仅调用目录内的输出子目录，由主控生成'},
}

_SILENT_RE = re.compile(r'(no (?:such )?file|cannot open|unsupported|not supported|'
                        r'not an? (?:valid|supported)|invalid (?:argument|format)|'
                        r'access denied|permission denied|error reading|unable to parse)', re.I)
_BAT_META_RE = re.compile(r'[&|<>^%"!\r\n]')


class AdapterError(ValueError):
    pass


_TOOL_ALIASES = {
    'lovelycarve_cli': ('lovelycarve-cli',),
    'fls': ('fls',),
    'tshark': ('tshark',),
    'volatility3': ('vol', 'vol3', 'volatility3'),
    'memprocfs': ('memprocfs',),
    'regipy': ('regipy', 'regipy-dump'),
    'hayabusa': ('hayabusa',),
    'chainsaw': ('chainsaw',),
    'exiftool': ('exiftool',),
    'ffprobe': ('ffprobe',),
    'sevenzip': ('7z', '7zz', '7za'),
    'strings': ('strings',),
    'jadx': ('jadx', 'jadx-cli'),
    'apktool': ('apktool',),
    'olevba': ('olevba', 'olevba3'),
}


def _which_native(name: str) -> str | None:
    """Resolve CLI on PATH; on Linux/WSL avoid Windows /mnt/<drive> interop if possible."""
    hit = shutil.which(name)
    if hit and os.name != 'nt' and hit.startswith('/mnt/'):
        for base in os.environ.get('PATH', '').split(os.pathsep):
            if not base or base.startswith('/mnt/'):
                continue
            cand = Path(base) / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        return None
    if not hit and os.name != 'nt':
        # Check macOS .app bundles for common forensic tools when not symlinked into PATH.
        mac_map = {
            'lovelycarve-cli': (
                Path('/Applications/LovelyCarve.app/Contents/MacOS/lovelycarve-cli'),
                Path.home() / 'Applications' / 'LovelyCarve.app' / 'Contents' / 'MacOS' / 'lovelycarve-cli',
            ),
            'tshark': (Path('/Applications/Wireshark.app/Contents/MacOS/tshark'),),
            'veracrypt': (Path('/Applications/VeraCrypt.app/Contents/MacOS/VeraCrypt'),),
        }
        for cand in mac_map.get(name, ()):
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
    return hit


class AdapterRegistry:
    """Local, pinned, read-only capability adapters (L3).

    Root defaults to the project root.  ``toolbox`` and ``tool_paths`` are read
    only to obtain declared paths/versions/kinds; paths are always pinned with
    a live existence/size check and SHA-256 computed at load time.  No process
    is started while loading.
    """

    def __init__(self, root=None, *, toolbox=None, tool_paths=None, adapters=None):
        self.root = Path(root or ROOT).resolve()
        self._explicit_config = (toolbox is not None or tool_paths is not None)
        self._toolbox = self._load_json(toolbox if toolbox is not None else self.root / 'tools' / 'toolbox.json')
        self._tool_paths = self._load_json(tool_paths if tool_paths is not None else self.root / 'config' / 'tool_paths.json')
        self._decl = dict(_ADAPTERS if adapters is None else adapters)
        self._entries = {}
        self._load()

    @staticmethod
    def _load_json(path):
        try:
            if isinstance(path, dict):
                return path
            p = Path(path)
            if not p.is_file():
                return {}
            data = json.loads(p.read_text(encoding='utf-8-sig'))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _resolve_path(self, adapter_id, spec):
        tool_key = spec.get('tool')
        tools = self._toolbox.get('tools', {}) if isinstance(self._toolbox.get('tools'), dict) else {}
        paths = self._tool_paths.get('paths', {}) if isinstance(self._tool_paths.get('paths'), dict) else {}
        info = tools.get(tool_key, {}) if isinstance(tools.get(tool_key), dict) else {}
        raw = info.get('path')
        if not raw:
            raw = paths.get(tool_key)
        if not raw and tool_key == 'volatility3':
            raw = paths.get('vol')
        if not raw:
            # Some adapters map to a wrapper script inside a directory tool.
            raw = paths.get(adapter_id)
        if spec.get('script_relative') and raw and Path(raw).is_dir():
            raw = str(Path(raw) / spec['script_relative'])
        if not raw:
            return None, 'tool_path_missing'
        p = Path(raw)
        is_bare = (not p.is_absolute() and '/' not in str(raw) and '\\' not in str(raw))
        if is_bare:
            hit = _which_native(str(raw))
            if not hit:
                for alias in _TOOL_ALIASES.get(tool_key, ()):
                    hit = _which_native(alias)
                    if hit:
                        break
            if hit:
                p = Path(hit)
            else:
                for base in os.environ.get('PATH', '').split(os.pathsep):
                    cand = Path(base) / raw
                    if cand.is_file():
                        p = cand
                        break
                else:
                    return None, 'tool_path_missing'
        elif not p.is_absolute():
            return None, 'tool_path_missing'
        try:
            p = p.resolve(strict=True)
        except OSError:
            return None, 'tool_path_missing'
        if not p.is_file():
            return None, 'tool_path_missing'
        return p, ''

    @staticmethod
    def _sha256(path, limit=512 * 1024 * 1024):
        h = hashlib.sha256()
        total = 0
        with open(path, 'rb') as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    raise AdapterError('tool_too_large')
                h.update(chunk)
        return h.hexdigest()

    def _load(self):
        for aid, spec in sorted(self._decl.items()):
            tool = spec.get('tool', aid)
            tools = self._toolbox.get('tools', {}) if isinstance(self._toolbox.get('tools'), dict) else {}
            info = tools.get(tool, {}) if isinstance(tools.get(tool), dict) else {}
            path, err = self._resolve_path(aid, spec)
            entry = {
                'capability_id': aid,
                'adapter_id': aid,
                'tool': tool,
                'kind': spec.get('kind', ''),
                'expert': spec.get('expert', ''),
                'capabilities': list(spec.get('caps', [])),
                'input_types': list(spec.get('input_types', [])),
                'path': '',
                'version': info.get('version') or spec.get('version') or _VERSION_FALLBACK.get(tool, '') or '',
                'sha256': '',
                'available': False,
                'reason': err or 'unavailable',
                'readonly': True,
                'offline': True,
                'argv': list(spec.get('argv', [])),
                'params': {},
                'accepts_original': bool(spec.get('accepts_original', False)),
                'transport': spec.get('transport', 'cli'),
                'invocable': bool(spec.get('invocable', True)),
                'use': spec.get('use', 'run_adapter'),
                'timeout': int(spec.get('timeout', DEFAULT_TIMEOUT)),
                'silent_fail': list(spec.get('silent_fail', [])),
                'exit_codes': dict(spec.get('exit_codes', {'0': 'ok'})),
                'example': spec.get('example', ''),
            }
            for arg in spec.get('template_args', []):
                if arg == 'out':
                    entry['params']['out'] = dict(_PARAM_SCHEMA['out'])
                elif arg == 'key':
                    entry['params']['key'] = dict(_PARAM_SCHEMA['key'], default=spec.get('defaults', {}).get('key', '\\'))
                elif arg == 'path':
                    entry['params']['path'] = dict(_PARAM_SCHEMA['path'])
            if path is not None:
                try:
                    if spec.get('interpreter'):
                        runner = self._resolve_interpreter(spec['interpreter'])
                        if runner is None:
                            raise AdapterError('interpreter_missing')
                        entry['interpreter_path'] = str(runner)
                    entry['path'] = str(path)
                    entry['sha256'] = self._sha256(path)
                    entry['available'] = True
                    entry['reason'] = 'ok'
                except (OSError, AdapterError) as exc:
                    entry['reason'] = str(exc) or 'tool_unreadable'
            self._entries[aid] = entry

    def _resolve_interpreter(self, key):
        tools = self._toolbox.get('tools', {}) if isinstance(self._toolbox.get('tools'), dict) else {}
        raw = None
        if isinstance(tools.get(key), dict):
            raw = tools[key].get('path')
        if not raw:
            raw = (self._tool_paths.get('paths') or {}).get(key)
        if raw:
            try:
                return Path(raw).resolve(strict=True)
            except OSError:
                pass
        import sys
        return Path(sys.executable) if sys.executable else None

    def _public(self, entry):
        """Expose only capability metadata, never host paths or raw argv."""
        out = {k: v for k, v in entry.items() if k not in ('path', 'argv', 'sha256', 'interpreter_path')}
        props = {'file': {'type': 'string', 'description': '内容ID（与 lc_file 二选一）'},
                 'lc_file': {'type': 'object', 'description': '{"file":内容ID,"path":"/镜像内路径"}'}}
        for name in sorted(entry.get('params') or {}):
            props[name] = dict(entry['params'][name])
        props['timeout'] = {'type': 'integer', 'minimum': 1, 'maximum': MAX_TIMEOUT}
        out['input_schema'] = {'type': 'object', 'properties': props,
                               'required': ['adapter'], 'additionalProperties': False}
        return out

    def describe(self, include_unavailable=True):
        rows = []
        for aid in sorted(self._entries):
            e = self._entries[aid]
            if not include_unavailable and not e['available']:
                continue
            rows.append(self._public(e))
        return {'schema': SCHEMA, 'readonly': True, 'offline': True,
                'adapter_count': len(rows),
                'available_count': sum(1 for r in rows if r['available']),
                'adapters': rows}

    def get(self, adapter_id):
        return self._entries.get(adapter_id)

    def has_capability(self, capability):
        return any(e['available'] and capability in e['capabilities']
                   for e in self._entries.values())

    def adapters_for_capability(self, capability):
        return [self._public(e) for e in self._entries.values()
                if e['available'] and capability in e['capabilities']]

    def adapters_for_kind(self, kind):
        return [self._public(e) for e in self._entries.values()
                if e['available'] and kind in e['input_types']]

    def resolve(self, name):
        """Find an available adapter by adapter id, tool, or capability name."""
        name = str(name or '').strip()
        if not name:
            return None, 'missing'
        if name in self._entries:
            e = self._entries[name]
            return (self._public(e), 'ok') if e['available'] else (None, e['reason'])
        matches = [e for e in self._entries.values()
                   if e['available'] and (e['tool'] == name or name in e['capabilities'])]
        if matches:
            return self._public(sorted(matches, key=lambda x: x['capability_id'])[0]), 'ok'
        return None, 'capability_missing'

    def path_for(self, adapter_id):
        e = self._entries.get(adapter_id)
        return Path(e['path']) if e and e['available'] else None

    def validate_args(self, adapter_id, args):
        e = self._entries.get(adapter_id)
        if not e:
            raise AdapterError('unknown_adapter')
        if not e['available']:
            raise AdapterError('adapter_unavailable:' + e['reason'])
        if not e.get('invocable', True):
            raise AdapterError('not_invocable_via_run_adapter: use ' + str(e.get('use') or 'L2 tools'))
        if not isinstance(args, dict):
            raise AdapterError('args must be object')
        allowed = set(e['params']) | {'file_id'}
        extra = set(args) - allowed
        if extra:
            raise AdapterError('unsupported args: ' + ','.join(sorted(extra)))
        if 'file_id' not in args or not isinstance(args['file_id'], str) or not args['file_id']:
            raise AdapterError('file_id required')
        if 'key' in args and (not isinstance(args['key'], str) or not 1 <= len(args['key']) <= 256
                              or args['key'].startswith('-') or '..' in args['key']
                              or any(ord(ch) < 32 for ch in args['key'])):
            raise AdapterError('invalid key')
        if 'path' in args and (not isinstance(args['path'], str) or not args['path'].startswith('/')
                               or len(args['path']) > 1024 or '..' in args['path']):
            raise AdapterError('invalid path')
        if 'out' in args:
            raise AdapterError('out is generated by controller')
        return True

    def build_argv(self, adapter_id, staged_path, args=None, out_dir=None):
        """Build a fixed argv list; only controller-provided paths are inserted."""
        e = self._entries.get(adapter_id)
        if not e or not e['available']:
            raise AdapterError('adapter_unavailable')
        args = args or {}
        spec = self._decl.get(adapter_id, {})
        values = {'path': str(staged_path)}
        if out_dir is not None:
            values['out'] = str(out_dir)
        if 'key' in e['params']:
            key_val = str(args.get('key', e['params']['key'].get('default', '\\')))
            if adapter_id == 'regipy':
                key_val = key_val.replace('/', '\\').strip() or '\\'
                if not key_val.startswith('\\'):
                    key_val = '\\' + key_val
            values['key'] = key_val
        if any('{script}' in token for token in e['argv']) or e['tool'] == 'oletools':
            script = Path(e['path'])
            if e['tool'] == 'oletools' and script.name != 'olevba.py':
                script = script / 'olevba.py'
            values['script'] = str(script)
        argv = [e.get('interpreter_path') or e['path']]
        for token in e['argv']:
            # Validate placeholders against the template token itself, NOT the
            # substituted value (Windows Registry keys legitimately contain
            # GUID braces like {4d36e972-e325-11ce-bfc1-08002be10318}).
            for ph in re.findall(r'\{([^}]*)\}', token):
                if ph not in values:
                    raise AdapterError('unresolved argv placeholder')
            value = token
            for key, val in values.items():
                value = value.replace('{' + key + '}', val)
            argv.append(value)
        if adapter_id == 'hayabusa' and not any(t in ('-c', '--rules-config') for t in argv):
            rules_cfg = Path(e['path']).parent / 'rules' / 'config'
            if rules_cfg.is_dir():
                argv.extend(['-c', str(rules_cfg), '-q', '-K', '-Q'])
        if os.name == 'nt' and str(argv[0]).lower().endswith(('.bat', '.cmd')):
            for tok in argv[1:]:
                if _BAT_META_RE.search(str(tok)):
                    raise AdapterError('unsafe_batch_arg')
        return argv

    @staticmethod
    def _decode(data):
        if not data:
            return ''
        try:
            return data.decode('utf-8')
        except UnicodeDecodeError:
            try:
                return data.decode('gbk')
            except UnicodeDecodeError:
                return data.decode('utf-8', 'replace')

    def invoke(self, adapter_id, staged_path, args=None, *, work_dir, timeout=None, check=None, out_dir=None):
        """Run one pinned adapter read-only and return bounded output metadata.

        Never uses a shell.  The process runs with cwd inside the call work
        directory; ``out_dir`` must stay inside work_dir.
        """
        e = self._entries.get(adapter_id)
        if not e or not e['available']:
            raise AdapterError('adapter_unavailable')
        if not e.get('invocable', True):
            raise AdapterError('not_invocable_via_run_adapter: use ' + str(e.get('use') or 'L2 tools'))
        work = Path(work_dir)
        work.mkdir(parents=True, exist_ok=True)
        work = work.resolve(strict=True)
        if out_dir is not None:
            target = Path(out_dir).resolve()
            target.relative_to(work)
            target.mkdir(parents=True, exist_ok=True)
            out_dir = target
        argv = self.build_argv(adapter_id, staged_path, args or {}, out_dir=out_dir)
        limit = int(timeout or e['timeout'] or DEFAULT_TIMEOUT)
        limit = max(1, min(limit, MAX_TIMEOUT))
        check = check or (lambda: False)
        env = {k: os.environ[k] for k in ('SYSTEMROOT', 'WINDIR', 'PATH', 'TEMP', 'TMP', 'TMPDIR',
                                          'COMSPEC', 'HOME', 'USERPROFILE', 'PYTHONIOENCODING',
                                          'PYTHONUTF8', 'JAVA_HOME', 'PATHEXT', 'APPDATA',
                                          'LOCALAPPDATA', 'LANG', 'LC_ALL', 'LC_CTYPE',
                                          'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH',
                                          'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME') if k in os.environ}
        env.update(PYTHONIOENCODING='utf-8', PYTHONUTF8='1')
        started = time.monotonic()
        timed_out = False
        stdout = stderr = b''
        rc = 1
        # Redirect to files inside work_dir rather than pipes: large outputs
        # from tshark/fls/volatility must not fill a pipe and deadlock while
        # the supervisor is polling for exit.
        out_path = work / '.adapter.stdout.tmp'
        err_path = work / '.adapter.stderr.tmp'
        try:
            with out_path.open('wb') as out_f, err_path.open('wb') as err_f:
                kw = dict(creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)) if os.name == 'nt' else {}
                proc = subprocess.Popen(argv, cwd=str(work), env=env, stdin=subprocess.DEVNULL,
                                        stdout=out_f, stderr=err_f,
                                        start_new_session=(os.name != 'nt'), **kw)
                try:
                    while True:
                        if proc.poll() is not None:
                            break
                        if check():
                            self._kill(proc)
                            raise AdapterError('cancelled')
                        if time.monotonic() - started > limit:
                            timed_out = True
                            self._kill(proc)
                            break
                        time.sleep(.03)
                    rc = proc.returncode if proc.returncode is not None else 1
                finally:
                    if proc.poll() is None:
                        self._kill(proc)
            with out_path.open('rb') as rf:
                stdout = rf.read(MAX_OUTPUT + 1)
            with err_path.open('rb') as ef:
                stderr = ef.read(MAX_OUTPUT // 2 + 1)
        except FileNotFoundError:
            raise AdapterError('tool_path_missing')
        except OSError as exc:
            raise AdapterError('spawn_failed:' + type(exc).__name__)
        finally:
            try: out_path.unlink(missing_ok=True)
            except OSError: pass
            try: err_path.unlink(missing_ok=True)
            except OSError: pass
        stdout_truncated = len(stdout) > MAX_OUTPUT
        if stdout_truncated:
            stdout = stdout[:MAX_OUTPUT]
        if len(stderr) > MAX_OUTPUT // 2:
            stderr = stderr[:MAX_OUTPUT // 2]
        text = self._normalize_output(self._decode(stdout), staged_path, work)
        err_text = self._normalize_output(self._decode(stderr), staged_path, work)
        issues = []
        if timed_out:
            issues.append('timeout')
        if rc != 0:
            issues.append('exit_nonzero')
        if not text.strip() and not err_text.strip():
            issues.append('empty_output')
        stripped_text = text.lstrip()
        check_stdout_silent = len(stripped_text) < 512 and not stripped_text.startswith(('[', '{'))
        if _SILENT_RE.search(err_text) or (check_stdout_silent and _SILENT_RE.search(stripped_text)):
            issues.append('silent_fail_hint')
        if stdout_truncated:
            issues.append('truncated')
        status = 'ok' if rc == 0 and not timed_out else ('timeout' if timed_out else 'error')
        if status == 'ok' and 'empty_output' in issues:
            status = 'empty'
        elif status == 'ok' and 'silent_fail_hint' in issues:
            status = 'error'
        return {
            'adapter_id': adapter_id,
            'status': status,
            'exit_code': rc,
            'timed_out': timed_out,
            'issues': issues,
            'stdout': text,
            'stderr': err_text,
            'stdout_sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
            'stderr_sha256': hashlib.sha256(err_text.encode('utf-8')).hexdigest(),
            'duration_s': round(time.monotonic() - started, 4),
            'argv_sha256': hashlib.sha256(json.dumps(argv, ensure_ascii=False).encode()).hexdigest(),
            'out_files': self._list_out(out_dir, work) if out_dir is not None else [],
        }


    @staticmethod
    def _normalize_output(text, staged_path, work):
        """Remove transient staging paths so output is replay-stable and
        never discloses host/task directories to the model."""
        if not text:
            return text
        tokens = []
        sp = Path(staged_path)
        for label, value in (('<INPUT>', staged_path), ('<INPUT_DIR>', sp.parent),
                             ('<WORK>', work)):
            raw = str(value)
            variants = {raw, Path(raw).as_posix(), raw.replace(chr(92), '/')}
            try:
                variants.add(str(Path(raw).resolve()))
                variants.add(Path(raw).resolve().as_posix())
            except OSError:
                pass
            for v in variants:
                if v and v not in ('/', '.'):
                    tokens.append((v, label))
        for v, label in sorted(tokens, key=lambda x: -len(x[0])):
            text = text.replace(v, label)
        return text

    @staticmethod
    def _kill(proc):
        try:
            if os.name == 'nt':
                subprocess.run(['taskkill', '/F', '/T', '/PID', str(proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000))
            else:
                os.killpg(proc.pid, 9)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=3)
        except Exception:
            pass

    @staticmethod
    def _list_out(out_dir, work):
        rows = []
        total = 0
        target = Path(out_dir)
        if not target.is_dir():
            return rows
        for path in sorted(target.rglob('*')):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                rel = path.resolve().relative_to(work).as_posix()
                info = path.stat()
            except (OSError, ValueError):
                continue
            if len(rows) >= 64 or total + info.st_size > MAX_OUTPUT:
                break
            total += info.st_size
            rows.append({'path': rel, 'size': info.st_size})
        return rows

    def capability_inventory(self):
        out = {}
        for cap, ids in CAPABILITY_GROUPS.items():
            adapters = [self._public(self._entries[a]) for a in ids
                        if a in self._entries and self._entries[a]['available']]
            out[cap] = {'available': bool(adapters), 'adapters': [a['capability_id'] for a in adapters]}
        # Also expose adapter-specific capabilities not in the fixed map.
        for e in self._entries.values():
            for cap in e['capabilities']:
                out.setdefault(cap, {'available': False, 'adapters': []})
                if e['available'] and e['capability_id'] not in out[cap]['adapters']:
                    out[cap]['adapters'].append(e['capability_id'])
                    out[cap]['available'] = True
        return out



def local_tool_paths(root=None):
    """Return available local CLI tools from toolbox/tool_paths metadata.

    Used by the controller to expose fixed absolute paths to the model (the
    model has no PATH for most of them).  Never called with evidence paths.
    """
    base = Path(root or ROOT).resolve()
    def load(path):
        try:
            data = json.loads(path.read_text(encoding='utf-8-sig'))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}
    toolbox = load(base / 'tools' / 'toolbox.json')
    tool_paths = load(base / 'config' / 'tool_paths.json')
    tools = toolbox.get('tools', {}) if isinstance(toolbox, dict) else {}
    paths = tool_paths.get('paths', {}) if isinstance(tool_paths, dict) else {}
    out = {}
    for key, info in tools.items():
        if not isinstance(info, dict):
            continue
        iface = str(info.get('iface', ''))
        raw = info.get('path')
        if not raw or 'cli' not in iface:
            continue
        try:
            p = Path(raw)
            if not p.is_absolute():
                continue
            p = p.resolve(strict=True)
        except OSError:
            continue
        if not p.is_file():
            continue
        out[str(key)] = {'path': str(p), 'kind': info.get('kind', ''), 'iface': iface,
                         'note': str(info.get('note', ''))[:160]}
    for key, raw in paths.items():
        if key in out or not isinstance(raw, str):
            continue
        try:
            p = Path(raw).resolve(strict=True)
        except OSError:
            continue
        if p.is_file():
            out[str(key)] = {'path': str(p), 'kind': 'path-override', 'iface': 'cli', 'note': ''}
    return out


def default_registry(root=None):
    """Cached registry for the project (reused across Runtime instances)."""
    base = Path(root or ROOT).resolve()
    key = str(base)
    reg = _DEFAULT_REGISTRY.get(key)
    if reg is None:
        reg = AdapterRegistry(base)
        _DEFAULT_REGISTRY[key] = reg
    return reg


__all__ = ['SCHEMA', 'AdapterRegistry', 'AdapterError', 'CAPABILITY_GROUPS', '_ADAPTERS',
           'default_registry', 'local_tool_paths']

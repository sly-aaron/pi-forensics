"""Offline, read-only capability discovery (L2) and local help search (L3).

This module is data-only: it never starts a process, executes a registered
program, accesses the network, or reads task/evidence/answer/config/auth/key
files.  Local capability information comes only from an explicitly supplied
roster/registry, plus tools a caller manually approves with :meth:`register`.
Documentation search reads ordinary Markdown/text files under the project's
``docs`` and ``.agents/skills`` trees (or explicitly supplied roots) and
reports exact UTF-8 byte offsets.  Document text, including hostile text, is
never interpreted as an instruction.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import threading
from typing import Any, Mapping, Sequence


__all__ = ['CapabilityBroker', 'CatalogError', 'MAX_DOC_BYTES']

_MAX_ROSTER_BYTES = 4 * 1024 * 1024
_MAX_TOOL_BYTES = 512 * 1024 * 1024
MAX_DOC_BYTES = 1024 * 1024
_MAX_DOCS = 256
_MAX_SCAN_HITS = 500
_MAX_HITS_PER_DOC = 64
_MAX_QUERY_CHARS = 128
_MAX_LIMIT = 20
_DOC_ROOT_NAMES = ('docs', '.agents/skills')
_DOC_SUFFIXES = ('.md', '.txt', '.rst')

# A capability named after process spawning is never discoverable from a
# roster or registration, regardless of what a record says.
_FORBIDDEN_CAPABILITIES = frozenset({
    'process_launch', 'process_launching', 'process_start', 'process_spawn',
    'spawn', 'launch', 'exec', 'execute', 'shell', 'terminal', 'run_command',
})
_FORBIDDEN_REQUIREMENTS = frozenset({
    'process_launch', 'process-launch', 'process_launching', 'process-launching',
    'process_start', 'process-start', 'process_spawn', 'process-spawn',
    'spawn', 'launch', 'exec', 'execute', 'shell', 'terminal', 'run_command',
})
_LAUNCH_KEYS = frozenset({
    'launch', 'launch_command', 'exec', 'execute', 'spawn', 'process_launch',
    'shell', 'shell_command', 'command', 'cmd',
})
_APPROVAL_TRUE_KEYS = ('approved', 'verified', 'pinned', 'manual_verified',
                       'manually_verified', 'human_verified')
_PIN_KEYS = ('approval', 'verification', 'pin')
_DOC_BLOCKED_NAMES = re.compile(
    r'(?:^|[._-])(?:answer|answers|eval|evaluation|record|records|trace|transcript|'
    r'credential|credentials|secret|secrets|key|keys|token|tokens|auth|password|'
    r'config|case|cases|evidence|sample|samples|task|tasks|样本|答案|检材|密钥|任务)(?:$|[._-])',
    re.I)
_HASH = re.compile(r'^[0-9a-f]{64}$')
_SHELL_META = re.compile(r'[|;&><`$\r\n]|\(')
_NETWORK_WORDS = re.compile(
    r'(?:\b(?:curl|wget|nc|ncat|ssh|scp|ftp|telnet|invoke-webrequest|'
    r'start-bitstransfer)\b|https?://|\b(?:socket|urllib|requests?)\b)', re.I)
_PROCESS_WORDS = re.compile(
    r'\b(?:subprocess|process_start|process_launch|spawn|popen|cmd\.exe|'
    r'powershell|bash|cscript|wscript|os\.system)\b', re.I)
_DANGEROUS_PATH = re.compile(
    r'^(?:/proc|/sys|/dev|\\\\\.\\|\\\\|.*(?:^|[/\\])(?:auth|credentials?|'
    r'secrets?|config|tasks?|answers?|keys?|cases?|evidence)(?:[/\\.]|$))',
    re.I)
_WRITE_HINTS = frozenset({
    'out', 'output', 'dest', 'destination', 'target_file', 'output_file',
    'write_path', 'delete', 'write', 'modify',
})
_WRITE_PRECONDITIONS = frozenset({
    'write', 'network', 'persistent', 'process_launch', 'exec', 'execute',
})


class CatalogError(ValueError):
    """Invalid data or a request rejected by the catalog's safety boundary."""


def _real_path(path: str | os.PathLike[str]) -> Path:
    try:
        return Path(os.path.realpath(os.fspath(path))).resolve(strict=False)
    except (TypeError, ValueError, OSError) as exc:
        raise CatalogError('路径无效') from exc


def _same_path(left: str | os.PathLike[str], right: Path) -> bool:
    try:
        return os.path.normcase(os.path.abspath(os.fspath(left))) == \
            os.path.normcase(str(right))
    except (TypeError, ValueError, OSError):
        return False


def _within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _regular_info(path: Path) -> os.stat_result:
    """Reject links, directories, special files and multiply-linked files."""
    try:
        if not _same_path(path, _real_path(path)):
            raise CatalogError('不接受链接或重定向路径')
        info = os.lstat(path)
    except CatalogError:
        raise
    except (OSError, TypeError, ValueError, RuntimeError) as exc:
        raise CatalogError('文件不可读取') from exc
    if not stat.S_ISREG(info.st_mode):
        raise CatalogError('仅接受普通文件')
    if info.st_nlink != 1:
        raise CatalogError('链接计数的普通文件不接受')
    if getattr(info, 'st_file_attributes', 0) & 0x400:
        raise CatalogError('不接受重解析点')
    return info


def _identity(info: os.stat_result) -> tuple[int, int, int, int]:
    return (info.st_size, info.st_mtime_ns, info.st_dev, info.st_ino)


def _read_regular(path: Path, limit: int, *, trusted_root: Path | None = None) -> bytes:
    if trusted_root is not None and not _within(path, trusted_root):
        raise CatalogError('路径越出可信目录')
    before = _regular_info(path)
    try:
        with path.open('rb') as stream:
            data = stream.read(limit + 1)
        after = _regular_info(path)
    except CatalogError:
        raise
    except (OSError, RuntimeError) as exc:
        raise CatalogError('文件不可读取') from exc
    if len(data) > limit:
        raise CatalogError('文件超过只读上限')
    if _identity(before) != _identity(after):
        raise CatalogError('文件在读取时发生变化')
    return data


def _sha256_file(path: Path) -> str:
    before = _regular_info(path)
    hasher = hashlib.sha256()
    total = 0
    try:
        with path.open('rb') as stream:
            while True:
                chunk = stream.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > _MAX_TOOL_BYTES:
                    raise CatalogError('工具文件超过哈希上限')
                hasher.update(chunk)
        after = _regular_info(path)
    except CatalogError:
        raise
    except (OSError, RuntimeError) as exc:
        raise CatalogError('工具文件不可哈希') from exc
    if _identity(before) != _identity(after) or total != before.st_size:
        raise CatalogError('工具文件在哈希时发生变化')
    return hasher.hexdigest()


def _safe_capabilities(row: Mapping[str, Any]) -> list[str]:
    raw = row.get('capability', row.get('capabilities', []))
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    result: list[str] = []
    for item in raw:
        if type(item) is not str:
            continue
        cap = item.strip()
        if not cap or len(cap) > 100 or any(ord(ch) < 32 for ch in cap):
            continue
        if cap.lower() in _FORBIDDEN_CAPABILITIES:
            continue
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}', cap):
            continue
        if cap not in result:
            result.append(cap)
    return result


def _has_forbidden_capability(row: Mapping[str, Any]) -> bool:
    raw = row.get('capability', row.get('capabilities', []))
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return False
    return any(type(item) is str and item.strip().lower() in _FORBIDDEN_CAPABILITIES
               for item in raw)


def _launch_keys_present(row: Mapping[str, Any]) -> bool:
    return any(str(key).lower() in _LAUNCH_KEYS for key in row)


def _declared_readonly(row: Mapping[str, Any]) -> bool:
    """Conservative check that a roster row describes a read-only helper.

    This is still only a hint.  ``resolve`` additionally requires a manually
    pinned path/version/SHA-256 entry and verifies the current bytes.
    """
    if row.get('read_only') is not True and row.get('readonly') is not True:
        return False
    if row.get('offline') is not True:
        return False
    if row.get('network') is True or row.get('writes') is True or \
            row.get('survives_task') is True or row.get('persistent') is True:
        return False
    if _launch_keys_present(row) or _has_forbidden_capability(row):
        return False
    if str(row.get('risk', '')).strip().lower() in _WRITE_PRECONDITIONS:
        return False
    command = row.get('cmd_template')
    if command is not None:
        if type(command) is not str or not command or len(command) > 2000:
            return False
        if _SHELL_META.search(command) or _NETWORK_WORDS.search(command) or \
                _PROCESS_WORDS.search(command):
            return False
    inputs = row.get('input')
    if isinstance(inputs, Mapping):
        for key, value in inputs.items():
            if str(key).lower() in _WRITE_HINTS:
                return False
            if isinstance(value, str):
                lowered = value.lower()
                if 'write' in lowered or 'append' in lowered or 'delete' in lowered:
                    return False
                if _DANGEROUS_PATH.search(value):
                    return False
    elif inputs:
        return False
    preconditions = row.get('precond', [])
    if isinstance(preconditions, (list, tuple)):
        if any(str(item).strip().lower() in _WRITE_PRECONDITIONS for item in preconditions):
            return False
    elif preconditions:
        return False
    implementation = row.get('impl')
    if implementation is not None:
        if type(implementation) is not str or not implementation.strip() or len(implementation) > 300:
            return False
        if _SHELL_META.search(implementation) or _NETWORK_WORDS.search(implementation) or \
                _DANGEROUS_PATH.search(implementation):
            return False
    return True


def _pin_data(row: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Return an explicitly manually approved record, or None."""
    if not _declared_readonly(row):
        return None
    merged = dict(row)
    for key in _PIN_KEYS:
        nested = row.get(key)
        if isinstance(nested, Mapping):
            merged.update(nested)
    if _launch_keys_present(merged):
        return None
    if not _declared_readonly(merged):
        return None
    approved = any(merged.get(key) is True for key in _APPROVAL_TRUE_KEYS)
    if not approved:
        for key in ('review_status', 'approval_status', 'status'):
            value = merged.get(key)
            if isinstance(value, str) and value.strip().lower() in {'approved', 'verified', 'pinned'}:
                approved = True
                break
    if not approved:
        return None
    if merged.get('network') is True or merged.get('writes') is True or \
            merged.get('survives_task') is True:
        return None
    if _has_forbidden_capability(merged):
        return None
    return merged


def _entry_name(row: Mapping[str, Any]) -> str | None:
    for key in ('name', 'id', 'tool'):
        value = row.get(key)
        if type(value) is str and value.strip():
            return value.strip()
    return None


def _normalise_registry(data: Any) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}

    def check_name(name: Any) -> str:
        if type(name) is not str or not name.strip() or len(name) > 100 or \
                any(ord(ch) < 32 for ch in name):
            raise CatalogError('registry 工具名称无效')
        return name.strip()

    def add(name: Any, row: Any) -> None:
        key = check_name(name)
        if not isinstance(row, Mapping):
            raise CatalogError('registry 工具条目必须为对象')
        clean = {k: v for k, v in row.items() if isinstance(k, str)}
        if key in entries:
            merged = dict(entries[key])
            merged.update(clean)
            entries[key] = merged
        else:
            entries[key] = clean

    def add_collection(collection: Any) -> None:
        if collection is None:
            return
        if isinstance(collection, Mapping):
            for name, row in collection.items():
                if isinstance(row, Mapping):
                    add(name, row)
                elif isinstance(row, str):
                    continue
                else:
                    raise CatalogError('registry 工具条目必须为对象')
            return
        if isinstance(collection, (list, tuple)):
            for row in collection:
                if not isinstance(row, Mapping):
                    raise CatalogError('registry 工具条目必须为对象')
                name = _entry_name(row)
                if name is None:
                    raise CatalogError('registry 条目缺少 name/id')
                add(name, row)
            return
        raise CatalogError('registry collection 必须为对象或列表')

    if isinstance(data, list):
        add_collection(data)
    elif isinstance(data, Mapping):
        handled = False
        for key in ('tools', 'approved_tools', 'approved', 'roster'):
            if key in data and not isinstance(data[key], bool):
                add_collection(data[key])
                handled = True
        if not handled:
            for name, row in data.items():
                if name in {'schema', 'note', 'defaults'} and not isinstance(row, Mapping):
                    continue
                if isinstance(row, Mapping):
                    add(name, row)
                elif isinstance(row, str):
                    continue
                else:
                    raise CatalogError('registry 工具条目必须为对象')
    else:
        raise CatalogError('registry 必须为 JSON 对象或列表')
    return entries


def _load_registry(path: Path) -> dict[str, dict[str, Any]]:
    try:
        raw = _read_regular(path, _MAX_ROSTER_BYTES)
        data = json.loads(raw.decode('utf-8-sig'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CatalogError('registry 不是有效的 UTF-8 JSON') from exc
    return _normalise_registry(data)


def _fixed_tool_path(value: Any, base: Path | None) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise CatalogError('工具登记需要固定本地 path')
    text = os.fspath(value)
    if not isinstance(text, str) or not text.strip() or '\x00' in text or \
            any(ch in text for ch in '\r\n'):
        raise CatalogError('工具路径无效')
    candidate = Path(text)
    if not candidate.is_absolute():
        if base is None:
            raise CatalogError('登记 path 必须为绝对路径')
        candidate = base / candidate
        root = _real_path(base)
        resolved = _real_path(candidate)
        if not _within(resolved, root):
            raise CatalogError('相对工具路径越出项目目录')
    else:
        resolved = _real_path(candidate)
    if _DANGEROUS_PATH.search(str(resolved)):
        raise CatalogError('工具路径位于禁止读取的区域')
    return resolved


class CapabilityBroker:
    """Offline broker for pinned read-only tools and project help documents.

    ``registry`` may be a path to a JSON roster, an already-decoded roster
    mapping/list, or None to use ``root/tools/tool_registry.json`` when it
    exists.  A roster row is visible metadata only; resolving a tool requires
    an explicit manual pin (``approved``/``verified``/``pinned`` true plus
    fixed path, version and SHA-256) or a call to :meth:`register`.
    """

    def __init__(self, root: str | os.PathLike[str] | None = None, *, registry: Any = None,
                 docs_roots: Sequence[str | os.PathLike[str]] | None = None,
                 offline: bool = True,
                 trusted_tools: Mapping[str, Mapping[str, Any]] | None = None):
        if offline is not True:
            raise CatalogError('本机目录仅支持 offline=True，不提供网络能力')
        default_root = Path(__file__).resolve().parents[1] if root is None else root
        self.root = _real_path(default_root)
        if not self.root.is_dir():
            raise CatalogError('项目根目录不存在')
        if registry is None:
            candidate = self.root / 'tools' / 'tool_registry.json'
            self.registry_path: Path | None = candidate if candidate.is_file() else None
            self._registry = _load_registry(candidate) if candidate.is_file() else {}
        elif isinstance(registry, (Mapping, list, tuple)):
            self.registry_path = None
            self._registry = _normalise_registry(registry)
        else:
            candidate = Path(registry)
            if not candidate.is_absolute():
                candidate = self.root / candidate
            candidate = _real_path(candidate)
            self.registry_path = candidate
            self._registry = _load_registry(candidate)
        roots = docs_roots if docs_roots is not None else tuple(
            self.root / name for name in _DOC_ROOT_NAMES)
        self.doc_roots = tuple(_real_path(item) for item in roots)
        self.offline = True
        self.network = False
        self._lock = threading.RLock()
        self._registrations: dict[str, dict[str, Any]] = {}
        if trusted_tools is not None:
            if not isinstance(trusted_tools, Mapping):
                raise CatalogError('trusted_tools 必须为对象')
            for name, record in trusted_tools.items():
                if not isinstance(record, Mapping):
                    raise CatalogError('trusted_tools 条目必须为对象')
                self.register(name, record=record)

    # ------------------------------------------------------------------ L2
    def _describe_row(self, name: str, row: Mapping[str, Any]) -> dict[str, Any] | None:
        if _has_forbidden_capability(row) or str(name).strip().lower() in _FORBIDDEN_CAPABILITIES:
            return None
        caps = _safe_capabilities(row)
        if not caps:
            return None
        declared = _declared_readonly(row)
        result = {
            'name': name,
            'capabilities': caps,
            'available': False,
            'read_only': bool(declared),
            'offline': True,
            'source': 'registry',
            'evidence': [],
        }
        pin = _pin_data(row)
        if pin is None:
            result['reason'] = 'not_pinned' if declared else 'not_read_only'
            return result
        evidence, reason = self._verify_pin(name, pin, source='registry')
        if evidence is None:
            result['reason'] = reason
        else:
            result.update(available=True, read_only=True, evidence=['manual-pin+sha256'],
                          path=evidence['path'], version=evidence['version'],
                          sha256=evidence['sha256'])
        return result

    def describe(self) -> dict[str, Any]:
        """Return offline capability metadata; no command strings or secrets."""
        tools: dict[str, dict[str, Any]] = {}
        for name, row in sorted(self._registry.items()):
            described = self._describe_row(name, row)
            if described is not None:
                tools[name] = described
        with self._lock:
            registrations = {name: dict(item) for name, item in self._registrations.items()}
        for name, item in sorted(registrations.items()):
            evidence, reason = self._verify_pin(name, item, source='registration')
            entry = {
                'name': name,
                'capabilities': _safe_capabilities(item),
                'available': evidence is not None,
                'read_only': True,
                'offline': True,
                'source': 'registration',
                'evidence': ['explicit-approved-registration'] if evidence else [],
            }
            if evidence is None:
                entry['reason'] = reason
            else:
                entry.update(path=evidence['path'], version=evidence['version'],
                             sha256=evidence['sha256'])
            tools[name] = entry
        labels = []
        for root in self.doc_roots:
            try:
                labels.append(root.relative_to(self.root).as_posix())
            except ValueError:
                labels.append(root.as_posix())
        return {
            'schema': 'pi-forensics-catalog-v1',
            'layer': 'L2/L3',
            'capabilities_layer': 'L2',
            'docs_layer': 'L3',
            'offline': True,
            'network': False,
            'read_only': True,
            'tools': [tools[name] for name in sorted(tools)],
            'docs': {'roots': labels, 'formats': list(_DOC_SUFFIXES),
                     'max_doc_bytes': MAX_DOC_BYTES, 'max_limit': _MAX_LIMIT},
        }

    def _verify_pin(self, name: str, pinned: Mapping[str, Any], *,
                    source: str) -> tuple[dict[str, Any] | None, str]:
        caps = _safe_capabilities(pinned)
        if _has_forbidden_capability(pinned):
            return None, 'forbidden_capability'
        path_value = pinned.get('path', pinned.get('executable', pinned.get('bin')))
        version = pinned.get('version', pinned.get('tool_version'))
        digest = pinned.get('sha256', pinned.get('hash', pinned.get('sha256sum')))
        missing_fields = []
        if path_value is None:
            missing_fields.append('path')
        if version is None:
            missing_fields.append('version')
        if digest is None:
            missing_fields.append('sha256')
        if missing_fields:
            return None, 'not_pinned:' + ','.join(missing_fields)
        if not isinstance(version, str) or not version.strip() or len(version) > 128 or \
                any(ord(ch) < 32 for ch in version):
            return None, 'invalid_version'
        if type(digest) is not str or not _HASH.fullmatch(digest.strip().lower()):
            return None, 'invalid_hash'
        base = self.root if source == 'registry' else None
        try:
            tool_path = _fixed_tool_path(path_value, base)
            actual = _sha256_file(tool_path)
        except CatalogError:
            return None, 'verification_failed'
        if actual != digest.strip().lower():
            return None, 'hash_changed'
        return {
            'name': name,
            'path': tool_path.as_posix(),
            'version': version,
            'sha256': actual,
            'capabilities': caps,
            'read_only': True,
            'offline': True,
            'source': source,
            'approval': 'manual-pin+sha256',
            'executed': False,
        }, ''

    def register(self, name: str, path: Any = None, version: str | None = None,
                 sha256: str | None = None, capabilities: Sequence[str] | None = None, *,
                 record: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """Manually approve and pin one local read-only helper without running it.

        ``path`` may also be a mapping carrying ``path``, ``version``, ``sha256``
        (or ``hash``) and ``capabilities``.  The SHA-256 is always computed from
        the actual file; when a digest is supplied it must match.  The path,
        version and digest then cannot be replaced under the same name.
        """
        values: Mapping[str, Any] = {}
        if isinstance(path, Mapping) and version is None and sha256 is None and capabilities is None:
            values = path
            path = None
        if record is not None:
            if not isinstance(record, Mapping):
                raise CatalogError('登记记录必须为对象')
            merged = dict(record)
            if path is not None:
                merged['path'] = path
            if version is not None:
                merged['version'] = version
            if sha256 is not None:
                merged['sha256'] = sha256
            if capabilities is not None:
                merged['capabilities'] = capabilities
            values = merged
            path = version = sha256 = capabilities = None
        if path is None:
            path = values.get('path', values.get('executable', values.get('bin')))
        if version is None:
            version = values.get('version', values.get('tool_version'))
        if sha256 is None:
            sha256 = values.get('sha256', values.get('hash', values.get('sha256sum')))
        if capabilities is None:
            capabilities = values.get('capabilities', values.get('capability'))
        if type(name) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', name) or \
                name.strip().lower() in _FORBIDDEN_CAPABILITIES:
            raise CatalogError('工具名称无效')
        if not isinstance(version, str) or not version.strip() or len(version) > 128 or \
                any(ord(ch) < 32 for ch in version):
            raise CatalogError('登记需要固定 version')
        if not isinstance(capabilities, (list, tuple, str)) and capabilities is not None:
            raise CatalogError('capabilities 必须为字符串列表')
        if capabilities is None:
            caps = _safe_capabilities(self._registry.get(name, {}))
        elif isinstance(capabilities, str):
            caps = _safe_capabilities({'capability': [capabilities]})
        else:
            caps = _safe_capabilities({'capability': list(capabilities)})
        if capabilities is not None:
            raw_caps = [capabilities] if isinstance(capabilities, str) else list(capabilities)
            if any(type(cap) is not str or not cap.strip() or
                   cap.strip().lower() in _FORBIDDEN_CAPABILITIES or
                   not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}', cap.strip())
                   for cap in raw_caps):
                raise CatalogError('capability 名称无效或不可暴露')
        if not isinstance(path, os.PathLike) and type(path) is not str:
            raise CatalogError('登记需要固定本地 path')
        if not os.path.isabs(os.fspath(path)):
            raise CatalogError('登记 path 必须为绝对路径')
        tool_path = _fixed_tool_path(path, None)
        if _DANGEROUS_PATH.search(tool_path.as_posix()):
            raise CatalogError('工具路径位于禁止读取的区域')
        actual = _sha256_file(tool_path)
        if sha256 is not None:
            if type(sha256) is not str or not _HASH.fullmatch(sha256.strip().lower()):
                raise CatalogError('批准哈希必须为 64 位 SHA-256')
            if sha256.strip().lower() != actual:
                raise CatalogError('批准哈希与工具文件不符')
        item = {
            'name': name,
            'path': tool_path.as_posix(),
            'version': version,
            'sha256': actual,
            'capabilities': caps,
            'read_only': True,
            'offline': True,
            'approved': True,
            'source': 'registration',
        }
        with self._lock:
            previous = self._registrations.get(name)
            if previous is not None and previous != item:
                raise CatalogError('同一工具不能静默更换固定路径、版本或哈希')
            self._registrations[name] = item
        return dict(item)

    @staticmethod
    def _allowed_set(allowed_ids: Any) -> set[str]:
        if allowed_ids is None:
            return set()
        if isinstance(allowed_ids, Mapping):
            return {str(key) for key, value in allowed_ids.items()
                    if value is not False and value is not None}
        if isinstance(allowed_ids, str):
            return {allowed_ids}
        if isinstance(allowed_ids, (list, tuple, set, frozenset)):
            return {item for item in allowed_ids if isinstance(item, str)}
        raise CatalogError('allowed_ids 必须为字符串列表或映射')

    @staticmethod
    def _is_allowed(allowed: set[str], name: str, requirement: str,
                    caps: Sequence[str], path: str | None = None) -> bool:
        if not allowed:
            return False
        wanted = {name, requirement, *caps}
        if wanted.intersection(allowed):
            return True
        if path is not None:
            for item in allowed:
                if item and _same_path(item, Path(path)):
                    return True
        return False

    def resolve(self, requirement: str, allowed_ids: Any, offline: bool = True) -> dict[str, Any]:
        """Resolve a capability to verified, manually approved read-only tools.

        No process is launched.  ``allowed_ids`` is a fail-closed allow-list
        (tool IDs, capability IDs, or pinned paths).  Registry declarations
        without a manual pin never become available; a changed file hash or
        missing file invalidates a pin and returns a missing reason.
        """
        if type(requirement) is not str or not requirement.strip():
            raise CatalogError('requirement 必须为非空字符串')
        requirement = requirement.strip()
        if offline is not True:
            return {'available': False, 'requirement': requirement,
                    'reason': 'network_disabled', 'missing': [requirement], 'evidence': []}
        normalised = requirement.lower().replace(' ', '_')
        if normalised in _FORBIDDEN_REQUIREMENTS or any(
                part in _FORBIDDEN_CAPABILITIES for part in normalised.split('.')):
            return {'available': False, 'requirement': requirement,
                    'reason': 'process_launch_not_exposed',
                    'missing': [requirement], 'evidence': []}
        allowed = self._allowed_set(allowed_ids)
        with self._lock:
            registrations = {name: dict(item) for name, item in self._registrations.items()}
        candidates: list[tuple[str, dict[str, Any], str]] = []
        for name, row in sorted(self._registry.items()):
            if _has_forbidden_capability(row) or str(name).strip().lower() in _FORBIDDEN_CAPABILITIES:
                continue
            caps = _safe_capabilities(row)
            if requirement == name or requirement in caps:
                candidates.append((name, dict(row), 'registry'))
        for name, row in sorted(registrations.items()):
            caps = _safe_capabilities(row)
            if requirement == name or requirement in caps:
                candidates.append((name, dict(row), 'registration'))
        if not candidates:
            return {'available': False, 'requirement': requirement,
                    'reason': 'capability_missing', 'missing': [requirement],
                    'evidence': [], 'details': []}
        evidence: list[dict[str, Any]] = []
        details: list[dict[str, Any]] = []
        for name, row, source in candidates:
            caps = _safe_capabilities(row)
            cand_path = row.get('path')
            if not isinstance(cand_path, str):
                cand_path = None
                if source == 'registry':
                    for pk in _PIN_KEYS:
                        nested = row.get(pk)
                        if isinstance(nested, Mapping) and isinstance(nested.get('path'), str):
                            cand_path = nested.get('path')
                            break
            if not self._is_allowed(allowed, name, requirement, caps, path=cand_path):
                details.append({'name': name, 'reason': 'not_in_allowlist'})
                continue
            if source == 'registry':
                pinned = _pin_data(row)
                if pinned is None:
                    details.append({'name': name,
                                    'reason': 'not_pinned' if _declared_readonly(row) else 'not_read_only'})
                    continue
                entry, reason = self._verify_pin(name, pinned, source='registry')
            else:
                entry, reason = self._verify_pin(name, row, source='registration')
            if entry is None:
                details.append({'name': name, 'reason': reason})
            else:
                evidence.append(entry)
        if evidence:
            return {
                'available': True,
                'requirement': requirement,
                'evidence': evidence,
                'capabilities': sorted({cap for item in evidence for cap in item['capabilities']}),
            }
        priority = ('hash_changed', 'verification_failed', 'invalid_hash',
                    'invalid_version', 'forbidden_capability', 'not_read_only',
                    'not_pinned', 'not_in_allowlist')
        reasons = {item['reason'].split(':', 1)[0] for item in details}
        reason = next((item for item in priority if item in reasons), 'not_pinned')
        return {'available': False, 'requirement': requirement, 'reason': reason,
                'missing': [requirement], 'evidence': [], 'details': details}

    # ------------------------------------------------------------------ L3
    def _is_link_dir(self, path: Path) -> bool:
        try:
            info = os.lstat(path)
            return stat.S_ISLNK(info.st_mode) or bool(
                getattr(info, 'st_file_attributes', 0) & 0x400)
        except OSError:
            return True

    def _doc_files(self) -> list[tuple[Path, Path, str, str]]:
        """Return (root, path, relative source, kind) for safe doc files only."""
        found: list[tuple[Path, Path, str, str]] = []
        seen: set[str] = set()
        for root in self.doc_roots:
            try:
                if root.is_symlink() or not root.is_dir():
                    continue
                info = os.stat(root, follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode) or self._is_link_dir(root):
                    continue
                for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
                    current = Path(dirpath)
                    dirnames[:] = sorted(
                        name for name in dirnames
                        if not name.startswith('.') and not self._is_link_dir(current / name))
                    for filename in sorted(filenames):
                        if filename.startswith('.'):
                            continue
                        if not filename.lower().endswith(_DOC_SUFFIXES):
                            continue
                        if _DOC_BLOCKED_NAMES.search(filename):
                            continue
                        path = current / filename
                        try:
                            rel = path.relative_to(root)
                            if not rel.parts or any(part.startswith('.') for part in rel.parts[:-1]):
                                continue
                            if not _same_path(path, _real_path(path)):
                                continue
                            info = _regular_info(path)
                            if info.st_size > MAX_DOC_BYTES:
                                continue
                        except (CatalogError, OSError, ValueError):
                            continue
                        key = os.path.normcase(str(path))
                        if key in seen:
                            continue
                        seen.add(key)
                        source = rel.as_posix()
                        kind = 'skill-help' if filename.lower() == 'skill.md' or \
                            'skills' in {part.lower() for part in path.parts} else 'format-help'
                        found.append((root, path, source, kind))
                        if len(found) >= _MAX_DOCS:
                            return found
            except (CatalogError, OSError):
                continue
        return found

    @staticmethod
    def _snippet(text: str, start: int, end: int, radius: int = 96) -> str:
        left = max(0, start - radius)
        right = min(len(text), end + radius)
        value = text[left:right].replace('\r', ' ').replace('\n', ' ')
        if left:
            value = '…' + value
        if right < len(text):
            value += '…'
        return value

    def search_docs(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Literal, byte-addressed search over trusted project documentation.

        Only ordinary .md/.txt/.rst files under the configured docs/skills
        roots are read.  Results are help text with exact UTF-8 ``offset`` and
        ``length`` into the original file bytes; no missing text is recast as
        a document.  Hostile instructions in a file remain inert data.
        """
        if type(query) is not str:
            raise CatalogError('query 必须为字符串')
        q = query.strip()
        if not q:
            return []
        if len(q) > _MAX_QUERY_CHARS:
            raise CatalogError(f'query 不能超过 {_MAX_QUERY_CHARS} 字符')
        if '\x00' in q:
            raise CatalogError('query 不能包含 NUL')
        if type(limit) is not int or isinstance(limit, bool) or limit <= 0:
            raise CatalogError('limit 必须为正整数')
        limit = min(limit, _MAX_LIMIT)
        needle = q.encode('utf-8')
        files = self._doc_files()
        # Search skill help before general docs so limits do not hide it.
        files.sort(key=lambda item: (0 if item[3] == 'skill-help' else 1, item[2]))
        hits: list[dict[str, Any]] = []
        scanned_hits = 0
        for root, path, source, kind in files:
            if scanned_hits >= _MAX_SCAN_HITS:
                break
            try:
                raw = _read_regular(path, MAX_DOC_BYTES, trusted_root=root)
                text = raw.decode('utf-8')
            except (CatalogError, UnicodeDecodeError):
                continue
            start = 0
            per_file = 0
            while per_file < _MAX_HITS_PER_DOC and scanned_hits < _MAX_SCAN_HITS:
                position = raw.find(needle, start)
                if position < 0:
                    break
                line_start = raw.rfind(b'\n', 0, position) + 1
                line = raw.count(b'\n', 0, position) + 1
                byte_column = position - line_start + 1
                char_pos = len(raw[:position].decode('utf-8'))
                char_line_start = len(raw[:line_start].decode('utf-8'))
                match = raw[position:position + len(needle)].decode('utf-8')
                hits.append({
                    'snippet': self._snippet(text, char_pos, char_pos + len(match)),
                    'match': match,
                    'source': source,
                    'path': path.as_posix(),
                    'offset': position,
                    'length': len(needle),
                    'byte_end': position + len(needle),
                    'line': line,
                    'column': char_pos - char_line_start + 1,
                    'byte_column': byte_column,
                    'kind': kind,
                })
                scanned_hits += 1
                per_file += 1
                start = position + max(1, len(needle))
        hits.sort(key=lambda hit: (0 if hit['kind'] == 'skill-help' else 1,
                                   hit['source'], hit['offset']))
        return hits[:limit]

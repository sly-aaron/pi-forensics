"""Persistent Pi RPC session process (P1/P2).

This is the persistent counterpart to :class:`pf_session.PiSession`: one Pi
process stays alive for a ``(question, role, expert)`` session and accepts
successive JSON-lines ``prompt`` commands on stdin.  It removes the per-step
Node/Pi startup cost and lets the caller keep a bounded, expert-bound
conversation context.  The legacy single-shot ``PiSession`` remains unchanged.

RPC protocol: Pi's *RPC mode* (``pi --mode rpc --no-session``).  stdout carries
JSONL records: ``response`` records correlated by id, and session events
(``message_update``, ``message_end``, ``turn_end``, ``tool_execution_*``,
``agent_settled``, ...).  stderr is diagnostics, not protocol data.

The Runtime remains the only evidence-database writer.  This module never
executes forensic tools itself; in tool mode the Pi extension calls the
Runtime's ToolGateway over HTTP, and the Runtime records every callback as a
receipt.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import queue
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from pf_session import SessionError, _check_rate, _object, _unique, filter_pi_flags, pi_cli_caps


class _PersistentProcess:
    """Start one child and keep a Windows Job / POSIX process group alive."""

    def __init__(self, command, *, cwd, env, stderr=None):
        self.command = command
        self.cwd = str(cwd)
        self.env = env
        self.stderr = stderr if stderr is not None else subprocess.DEVNULL
        self.proc = None
        self._job = None
        self._kernel = None
        self._wt = None

    def start(self):
        if os.name == 'nt':
            import ctypes as ct
            from ctypes import wintypes as wt

            class Limits(ct.Structure):
                _fields_ = [('times', ct.c_int64 * 2), ('flags', wt.DWORD),
                            ('working_sets', ct.c_size_t * 2), ('active', wt.DWORD),
                            ('affinity', ct.c_size_t), ('priority', wt.DWORD),
                            ('scheduling', wt.DWORD), ('io', ct.c_uint64 * 6),
                            ('memory', ct.c_size_t * 4)]

            kernel = ct.WinDLL('kernel32', use_last_error=True)
            kernel.CreateJobObjectW.restype = wt.HANDLE
            kernel.CreateJobObjectW.argtypes = [ct.c_void_p, wt.LPCWSTR]
            job = wt.HANDLE(kernel.CreateJobObjectW(None, None))
            if not job:
                raise SessionError('launch_failed', 'cannot create job object')
            limits = Limits()
            limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not kernel.SetInformationJobObject(job, 9, ct.byref(limits), ct.sizeof(limits)):
                kernel.CloseHandle(job)
                raise SessionError('launch_failed', 'cannot configure job object')
            proc = subprocess.Popen(
                self.command, cwd=self.cwd, env=self.env, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=self.stderr,
                creationflags=subprocess.CREATE_NO_WINDOW | 0x4,  # CREATE_SUSPENDED
                bufsize=0)
            try:
                resume = ct.WinDLL('ntdll').NtResumeProcess
                resume.argtypes = [wt.HANDLE]
                handle = wt.HANDLE(int(proc._handle))
                if not kernel.AssignProcessToJobObject(job, handle):
                    raise SessionError('launch_failed', 'cannot assign job object')
                if resume(handle) != 0:
                    raise SessionError('launch_failed', 'cannot resume suspended child')
            except BaseException:
                kernel.TerminateJobObject(job, 1)
                kernel.CloseHandle(job)
                try:
                    proc.kill()
                    proc.wait(timeout=1)
                except Exception:
                    pass
                for stream in (proc.stdin, proc.stdout):
                    try:
                        if stream is not None:
                            stream.close()
                    except Exception:
                        pass
                raise
            self._kernel, self._wt, self._job = kernel, wt, job
            self.proc = proc
            return proc
        proc = subprocess.Popen(
            self.command, cwd=self.cwd, env=self.env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=self.stderr,
            start_new_session=True, bufsize=0)
        self.proc = proc
        return proc

    def alive(self):
        return bool(self.proc is not None and self.proc.poll() is None)

    def terminate(self, wait=1.0):
        proc = self.proc
        if proc is None:
            return
        if os.name == 'nt' and self._job is not None:
            try:
                self._kernel.TerminateJobObject(self._job, 1)
            except Exception:
                pass
            try:
                proc.wait(timeout=max(0.05, wait))
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=0.5)
                except Exception:
                    pass
            try:
                self._kernel.CloseHandle(self._job)
            except Exception:
                pass
            self._job = None
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, OSError):
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=max(0.05, wait))
            except Exception:
                pass
        for stream in (proc.stdin, proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        self.proc = None


def _empty_usage():
    return {'input': 0, 'output': 0, 'cacheRead': 0, 'cacheWrite': 0,
            'totalTokens': 0}


def _add_usage(total, item):
    if not isinstance(item, dict):
        return
    for key in ('input', 'output', 'cacheRead', 'cacheWrite', 'totalTokens'):
        try:
            val = int(item.get(key) or 0)
        except (TypeError, ValueError):
            val = 0
        if val:
            total[key] = int(total.get(key) or 0) + val
    # Some providers only report totalTokens; keep a coherent sum when the
    # component fields are absent.
    if not any(total.get(k) for k in ('input', 'output', 'cacheRead', 'cacheWrite')):
        try:
            total['totalTokens'] = max(int(total.get('totalTokens') or 0),
                                       int(item.get('totalTokens') or 0))
        except (TypeError, ValueError):
            pass


def _text_of_content(content):
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ''
    parts = []
    for block in content:
        if isinstance(block, dict) and block.get('type') == 'text' and isinstance(block.get('text'), str):
            parts.append(block['text'])
    return ''.join(parts)


def _has_tool_call(message):
    if not isinstance(message, dict):
        return False
    if message.get('stopReason') == 'toolUse' or message.get('toolCalls'):
        return True
    content = message.get('content')
    if isinstance(content, list):
        return any(isinstance(b, dict) and b.get('type') in ('toolCall', 'tool_call', 'tool_use')
                   for b in content)
    return False


_DSML_INVOKE = re.compile(
    r'<[｜|]+DSML[｜|]+\s*invoke\s+[^>]*?name=["\']([^"\']+)["\'][^>]*>(.*?)(?:</[｜|]+DSML[｜|]+\s*invoke\s*>|</[｜|]+DSML[｜|]+\s*(?:function_)?calls\s*>|$)',
    re.S,
)
_DSML_PARAM = re.compile(
    r'<[｜|]+DSML[｜|]+\s*parameter\s+([^>]+)>(.*?)(?:</[｜|]+DSML[｜|]+\s*parameter\s*>|(?=<[｜|]+DSML[｜|]+\s*(?:parameter|/invoke|/(?:function_)?calls))|$)',
    re.S,
)


def _load_json_tolerant(raw_val: str):
    """Parse one JSON value, tolerating literal newlines, invalid regex escapes, and stray trailing '}'."""
    text = (raw_val or '').strip()
    if not text:
        raise ValueError('empty')
    candidates = [text]
    fixed_esc = re.sub(r'\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})|\\', lambda m: m.group(0) if len(m.group(0)) > 1 else r'\\\\', text)
    if fixed_esc != text:
        candidates.append(fixed_esc)
    for cand in candidates:
        try:
            return json.loads(cand, object_pairs_hook=_unique)
        except ValueError:
            pass
        try:
            return json.loads(cand, strict=False, object_pairs_hook=_unique)
        except ValueError:
            pass
        try:
            dec = json.JSONDecoder(strict=False, object_pairs_hook=_unique)
            obj, end = dec.raw_decode(cand)
            rest = cand[end:].strip()
            if not rest or set(rest) <= {'}', ']'}:
                return obj
            # Handle inline self-refinement where a thinking model emits two
            # back-to-back complete JSON objects ("{...}{...}") without prose.
            if isinstance(obj, dict) and rest.startswith('{'):
                last_obj = obj
                pos = end
                ok_chain = True
                while True:
                    while pos < len(cand) and cand[pos].isspace():
                        pos += 1
                    if pos >= len(cand):
                        break
                    nxt, pos = dec.raw_decode(cand, pos)
                    if not isinstance(nxt, dict):
                        ok_chain = False
                        break
                    last_obj = nxt
                if ok_chain:
                    return last_obj
        except ValueError:
            pass
    raise ValueError('invalid json')


def _parse_dsml_action(text: str) -> dict | None:
    """Convert a leaked DeepSeek DSML single tool invocation into a strict JSON action.

    The returned dict still goes through Runtime.accept() schema validation and
    authorization; this only prevents a warm RPC session from crashing when
    DeepSeek slips into native XML tool syntax in --no-tools step mode.
    """
    raw = text or ''
    # Handle malformed mixed DSML+JSON like:
    # 1) <｜｜DSML｜｜ invoke name="tool":"lc_list","args":{...}}
    # 2) <｜｜DSML｜｜ invoke name="run_python","args":{"code":"...","timeout":90}}
    mixed = re.search(r'name="tool"\s*:\s*', raw)
    if mixed and 'DSML' in raw:
        tail = '{' + raw[mixed.start() + 5:]
        tail = re.sub(r'</[｜|]+DSML[\s\S]*$', '', tail).strip()
        try:
            parsed = _load_json_tolerant(tail)
            if isinstance(parsed, dict) and isinstance(parsed.get('tool'), str):
                return _object(json.dumps(parsed, ensure_ascii=False, allow_nan=False))
        except (ValueError, SessionError):
            pass

    mixed2 = re.search(r'invoke\s+name="([^"]+)"\s*,\s*"args"\s*:\s*', raw)
    if mixed2 and 'DSML' in raw:
        tname = mixed2.group(1).strip()
        tail = re.sub(r'</[｜|]+DSML[\s\S]*$', '', raw[mixed2.end():]).strip()
        try:
            parsed_args = _load_json_tolerant(tail)
            if isinstance(parsed_args, dict) and tname:
                return _object(json.dumps({'tool': tname, 'args': parsed_args}, ensure_ascii=False, allow_nan=False))
        except (ValueError, SessionError):
            pass

    m = _DSML_INVOKE.search(raw)
    if m:
        tool_name = m.group(1).strip()
        body = m.group(2)
    elif 'DSML' in raw and _DSML_PARAM.search(raw):
        # DeepSeek occasionally omits the <invoke> tag and jumps straight to <parameter name="args">
        tool_name = ''
        body = raw
    else:
        return None
    params = {}
    for pm in _DSML_PARAM.finditer(body):
        attrs_raw, raw_val = pm.group(1), pm.group(2)
        m_name = re.search(r'name=["\']([^"\']+)["\']', attrs_raw)
        if not m_name:
            continue
        pname = m_name.group(1).strip()
        m_str = re.search(r'string=["\'](true|false)["\']', attrs_raw)
        is_str = m_str.group(1) if m_str else None
        if is_str == 'false' or (pname == 'args' and raw_val.lstrip().startswith('{')):
            try:
                params[pname] = _load_json_tolerant(raw_val)
            except ValueError:
                if is_str == 'false' and pname != 'args':
                    return None
                params[pname] = raw_val
        else:
            params[pname] = raw_val
    # Fallback when DeepSeek emits <invoke name="run_python"> with direct JSON or raw code
    # instead of nested <parameter> tags (root cause of empty args={} slips).
    if not params and body.strip():
        cleaned_body = re.sub(r'</?[｜|]+DSML[｜|]+[^>]*>', '', body).strip()
        if cleaned_body.startswith('{'):
            try:
                parsed_body = _load_json_tolerant(cleaned_body)
                if isinstance(parsed_body, dict):
                    params = parsed_body
            except ValueError:
                pass
        if not params and tool_name == 'run_python' and cleaned_body:
            fence = re.search(r'```(?:python|py)?\s*\n(.*?)```', cleaned_body, re.S | re.I)
            params = {'code': (fence.group(1) if fence else cleaned_body).strip()}
        elif not params and tool_name == 'run_command' and cleaned_body:
            fence = re.search(r'```(?:bash|sh|shell|powershell|cmd)?\s*\n(.*?)```', cleaned_body, re.S | re.I)
            params = {'command': (fence.group(1) if fence else cleaned_body).strip()}
    if not tool_name or tool_name in ('tool_use', 'function', 'call'):
        if isinstance(params.get('args'), dict):
            if 'code' in params['args']:
                tool_name = 'run_python'
            elif 'command' in params['args']:
                tool_name = 'run_command'
            elif 'adapter' in params['args']:
                tool_name = 'run_adapter'
            elif 'action' in params['args'] and 'file' in params['args']:
                tool_name = 'lc_analyze'
        elif 'code' in params:
            tool_name = 'run_python'
        elif 'command' in params:
            tool_name = 'run_command'
    if not tool_name or tool_name in ('tool_use', 'function', 'call'):
        return None
    if 'args' in params and isinstance(params['args'], dict) and len(params) == 1:
        action = {'tool': tool_name, 'args': params['args']}
    elif tool_name == 'forensics' and isinstance(params.get('tool'), str):
        action = {'tool': params['tool'], 'args': params.get('args') if isinstance(params.get('args'), dict) else {}}
    else:
        action = {'tool': tool_name, 'args': params}
    return _object(json.dumps(action, ensure_ascii=False, allow_nan=False))


def _normalize_action(obj):
    """Normalize minor model JSON wrapper slips (top-level timeout, missing/double args, batch items)."""
    if not isinstance(obj, dict):
        return obj
    if isinstance(obj.get('batch'), list):
        norm_batch = [_normalize_action(item) if isinstance(item, dict) else item for item in obj['batch']]
        return dict(obj, batch=norm_batch)
    if not isinstance(obj.get('tool'), str):
        return obj
    args = obj.get('args')
    if obj['tool'] == 'batch' and isinstance(args, dict):
        items = args.get('batch') or args.get('calls') or args.get('tools') or args.get('items')
        if isinstance(items, list):
            return _normalize_action({'batch': items})
    if obj['tool'] in ('tool', 'tool_call', 'function', 'call') and isinstance(args, dict):
        inner_tool = args.get('tool') or args.get('name') or args.get('function')
        if isinstance(inner_tool, str) and inner_tool.strip():
            inner_args = args.get('args') if isinstance(args.get('args'), dict) else args.get('arguments')
            if not isinstance(inner_args, dict):
                inner_args = {k: v for k, v in args.items() if k not in ('tool', 'name', 'function', 'args', 'arguments')}
            obj = {'tool': inner_tool.strip(), 'args': inner_args}
            args = inner_args
        else:
            # Infer concrete tool name from argument signature when model emits {"tool":"tool","args":{...}}
            inferred = ''
            if any(k in args for k in ('code', 'python_code', 'python_script', 'code_str', 'script', 'python')):
                inferred = 'run_python'
            elif any(k in args for k in ('command', 'cmd', 'shell', 'bash')):
                inferred = 'run_command'
            elif 'call_id' in args:
                inferred = 'read_ref'
            elif 'adapter' in args:
                inferred = 'run_adapter'
            elif 'value' in args and any(k in args for k in ('unit', 'to_tz', 'from_tz', 'diff_with')):
                inferred = 'time_calc'
            elif 'scratch_path' in args or ('question' in args and ('file' in args or 'lc_file' in args)):
                inferred = 'view_image'
            elif 'file' in args and 'action' in args:
                inferred = 'lc_analyze'
            elif 'file' in args and 'path' in args:
                inferred = 'lc_path' if 'max_bytes' in args else 'lc_list'
            if inferred:
                obj = {'tool': inferred, 'args': args}
    if args is None and len(obj) > 1:
        # Model placed tool arguments at top level alongside "tool"
        args = {k: v for k, v in obj.items() if k != 'tool'}
        obj = {'tool': obj['tool'], 'args': args}
    elif isinstance(args, dict) and not args and len(obj) > 2:
        # Model emitted {"tool": "run_python", "args": {}, "code": "..."}
        extra_top = {k: v for k, v in obj.items() if k not in ('tool', 'args')}
        args = dict(extra_top)
        obj = {'tool': obj['tool'], 'args': args}
    if isinstance(args, str) and args.lstrip().startswith('{'):
        try:
            parsed = _load_json_tolerant(args)
            if isinstance(parsed, dict):
                args = parsed
                obj = dict(obj, args=args)
        except ValueError:
            pass
    if isinstance(args, dict):
        # Recursively unwrap nested {"args": {...}} or {"tool": "...", "args": {...}} inside args
        for _ in range(3):
            if not isinstance(args.get('args'), dict):
                break
            inner = dict(args['args'])
            outer_rest = {k: v for k, v in args.items() if k not in ('args', 'tool', 'name', 'function')}
            for k, v in outer_rest.items():
                inner.setdefault(k, v)
            inner_tool = args.get('tool') or args.get('name')
            if isinstance(inner_tool, str) and inner_tool.strip() and obj.get('tool') in ('tool', 'tool_call', 'function', 'call'):
                obj = dict(obj, tool=inner_tool.strip())
            args = inner
            obj = dict(obj, args=args)
        args = dict(args)
        if args.get('tool') == obj.get('tool'):
            args.pop('tool', None)
        tool_name = obj.get('tool')
        if tool_name in ('run_python', 'run_command', 'run_adapter'):
            for extra in ('description', 'reason', 'comment', 'note', 'purpose', 'explanation', 'title', 'thought',
                          'cwd', 'workdir', 'working_dir', 'encoding', 'output', 'name', 'label', 'step', 'id', 'lang', 'language'):
                args.pop(extra, None)
            if 'timeout' not in args:
                for talias in ('timeout_s', 'timeout_sec', 'timeout_seconds'):
                    if talias in args:
                        args['timeout'] = args.pop(talias)
                        break
            tval = args.get('timeout')
            if isinstance(tval, float) and tval.is_integer():
                args['timeout'] = int(tval)
            elif isinstance(tval, str) and tval.strip().isdigit():
                args['timeout'] = int(tval.strip())
        if tool_name in ('run_python', 'run_command'):
            if 'file' in args and 'files' not in args:
                fv = args.pop('file')
                if isinstance(fv, str) and fv.strip():
                    args['files'] = [fv.strip()]
                elif isinstance(fv, list):
                    args['files'] = fv
            if 'lc_file' in args and 'lc_files' not in args:
                lfv = args.pop('lc_file')
                if isinstance(lfv, dict):
                    args['lc_files'] = [lfv]
                elif isinstance(lfv, list):
                    args['lc_files'] = lfv
        if tool_name == 'run_python':
            if isinstance(args.get('code'), list) and all(isinstance(x, str) for x in args['code']):
                args['code'] = '\n'.join(args['code'])
            if not (isinstance(args.get('code'), str) and args['code'].strip()):
                for alias in ('python_code', 'python_script', 'code_str', 'script', 'python', 'source', 'src', 'py', 'body', 'content', 'program', 'snippet', 'cmd', 'command', 'text'):
                    val = args.get(alias)
                    if isinstance(val, list) and all(isinstance(x, str) for x in val):
                        val = '\n'.join(val)
                    if isinstance(val, str) and val.strip():
                        args.pop(alias, None)
                        args['code'] = val
                        break
            if isinstance(args.get('files'), str) and args['files'].strip():
                args['files'] = [args['files'].strip()]
        elif tool_name == 'run_command':
            if isinstance(args.get('command'), list) and all(isinstance(x, str) for x in args['command']):
                args['command'] = '\n'.join(args['command'])
            if not (isinstance(args.get('command'), str) and args['command'].strip()):
                for alias in ('cmd', 'shell', 'bash', 'sh', 'script', 'code', 'content', 'text'):
                    val = args.get(alias)
                    if isinstance(val, list) and all(isinstance(x, str) for x in val):
                        val = '\n'.join(val)
                    if isinstance(val, str) and val.strip():
                        args.pop(alias, None)
                        args['command'] = val
                        break
            if isinstance(args.get('files'), str) and args['files'].strip():
                args['files'] = [args['files'].strip()]
        obj = dict(obj, args=args)
        for tkey in ('timeout', 'timeout_s', 'timeout_sec'):
            if tkey in obj and set(obj) == {'tool', 'args', tkey}:
                merged = dict(args)
                merged.setdefault('timeout', obj[tkey])
                obj = {'tool': obj['tool'], 'args': merged}
                break
    return obj


def _rescue_fenced_code_into_empty_args(obj: dict, raw_text: str) -> dict:
    """If model emitted {"tool":"run_python","args":{}} alongside a fenced code block, recover it."""
    if not isinstance(obj, dict):
        return obj
    tool = obj.get('tool')
    args = obj.get('args') if isinstance(obj.get('args'), dict) else {}
    if tool == 'run_python' and not str(args.get('code') or '').strip():
        m = re.search(r'```(?:python|py)\s*\n(.*?)```', raw_text or '', re.S | re.I)
        if m and m.group(1).strip():
            return dict(obj, args=dict(args, code=m.group(1).strip()))
    elif tool == 'run_command' and not str(args.get('command') or '').strip():
        m = re.search(r'```(?:bash|sh|shell|cmd|powershell)\s*\n(.*?)```', raw_text or '', re.S | re.I)
        if m and m.group(1).strip():
            return dict(obj, args=dict(args, command=m.group(1).strip()))
    return obj


def _rpc_action_object(text: str) -> dict:
    """Parse one JSON action object; tolerate leaked </think> prefix, a single
    markdown code fence, strict=False literal newlines, or DSML tool call."""
    try:
        return _rescue_fenced_code_into_empty_args(_normalize_action(_object(text)), text)
    except SessionError:
        stripped = (text or '').strip()
        if '</think>' in stripped:
            after_think = stripped.rsplit('</think>', 1)[-1].strip()
            if after_think:
                stripped = after_think
                try:
                    return _rescue_fenced_code_into_empty_args(_normalize_action(_object(stripped)), stripped)
                except SessionError:
                    pass
        if stripped.startswith('```') and stripped.endswith('```'):
            lines = stripped.splitlines()
            if len(lines) >= 3 and lines[0].startswith('```') and lines[-1].strip() == '```':
                inner = '\n'.join(lines[1:-1]).strip()
                try:
                    return _rescue_fenced_code_into_empty_args(_normalize_action(_object(inner)), stripped)
                except SessionError:
                    try:
                        parsed = _load_json_tolerant(inner)
                        if isinstance(parsed, dict):
                            return _rescue_fenced_code_into_empty_args(
                                _normalize_action(_object(json.dumps(parsed, ensure_ascii=False, allow_nan=False))),
                                stripped,
                            )
                    except ValueError:
                        pass
        try:
            parsed = _load_json_tolerant(stripped)
            if isinstance(parsed, dict):
                return _rescue_fenced_code_into_empty_args(
                    _normalize_action(_object(json.dumps(parsed, ensure_ascii=False, allow_nan=False))),
                    stripped,
                )
        except ValueError:
            pass
        if '</' in stripped and 'DSML' in stripped:
            no_dsml_tail = re.sub(r'</[｜|]+DSML[\s\S]*$', '', stripped).strip()
            if no_dsml_tail and no_dsml_tail != stripped:
                try:
                    parsed = _load_json_tolerant(no_dsml_tail)
                    if isinstance(parsed, dict):
                        return _rescue_fenced_code_into_empty_args(
                            _normalize_action(_object(json.dumps(parsed, ensure_ascii=False, allow_nan=False))),
                            stripped,
                        )
                except ValueError:
                    pass
        dsml = _parse_dsml_action(stripped)
        if dsml is not None:
            return _rescue_fenced_code_into_empty_args(_normalize_action(dsml), stripped)
        # Handle {"tool":"run_python","args":{}} followed by a fenced ```python ... ``` block
        m_fence = re.search(r'```(?:python|py|bash|sh|shell|cmd|powershell)\s*\n(.*?)```', stripped, re.S | re.I)
        if m_fence:
            lead = (stripped[:m_fence.start()] + stripped[m_fence.end():]).strip()
            if lead.startswith('{'):
                try:
                    parsed = _load_json_tolerant(lead)
                    if isinstance(parsed, dict):
                        return _rescue_fenced_code_into_empty_args(
                            _normalize_action(_object(json.dumps(parsed, ensure_ascii=False, allow_nan=False))),
                            stripped,
                        )
                except (ValueError, SessionError):
                    pass
        raise


class PiRpcSession:
    """One persistent Pi RPC process (scoped to one session key by manager)."""

    def __init__(self, binary, model, provider='', *, use_pi_profile=False,
                 cwd=None, session_id=None, mode='step', gateway_url='',
                 gateway_token='', extension=None, session_dir=None,
                 session_name=None, system_prompt=None, extra_env=None,
                 idle_seconds=180.0):
        self.binary = str(binary)
        self.model = str(model)
        self.provider = str(provider or '')
        self.use_pi_profile = bool(use_pi_profile)
        self.mode = mode if mode in ('step', 'tools') else 'step'
        self.cwd = Path(cwd) if cwd else None
        self.session_id = str(session_id or '')
        self.gateway_url = str(gateway_url or '')
        self.gateway_token = str(gateway_token or '')
        self.extension = str(extension) if extension else None
        self.session_dir = Path(session_dir) if session_dir else None
        self.session_name = session_name
        self.system_prompt = system_prompt
        self.extra_env = dict(extra_env or {})
        self.idle_seconds = float(idle_seconds or 0)
        self._proc = None
        self._tree = None
        self._queue = None
        self._reader = None
        self._stderr_path = None
        self._lock = threading.RLock()
        self._seq = 0
        self._closed = False
        self._started_at = None
        self._last_used = None
        self._stderr_handle = None
        self._settle_on_agent_end = False

    # ----- command/env ------------------------------------------------------
    @staticmethod
    def _binary_path(binary):
        binary = shutil.which(str(binary))
        if not binary or (os.name == 'nt' and Path(binary).suffix.lower() != '.exe'):
            raise SessionError('launch_failed', 'native Pi executable required')
        return os.path.abspath(binary)

    def _command(self):
        binary = self._binary_path(self.binary)
        if self.mode == 'step':
            flags = ['--mode', 'rpc', '--no-session', '--no-tools', '--no-builtin-tools',
                     '--no-mcp', '--no-extensions', '--no-skills', '--no-prompt-templates',
                     '--no-themes', '--no-context-files', '--no-approve', '--offline']
            prompt = self.system_prompt or 'Return exactly one JSON action object. Do not call tools.'
        else:
            flags = ['--mode', 'rpc', '--no-session', '--no-builtin-tools',
                     '--no-mcp', '--no-extensions', '--no-skills', '--no-prompt-templates',
                     '--no-themes', '--no-context-files', '--no-approve', '--offline']
            prompt = self.system_prompt or (
                'You are a forensics assistant in a persistent session. Use the registered '
                'forensics tool for forensic actions. When done, reply with exactly one JSON '
                'object (candidate or abstain) and no Markdown.')
            if self.extension:
                flags += ['-e', self.extension]
        self._settle_on_agent_end = not pi_cli_caps(binary).get('auth_check', True)
        flags = filter_pi_flags(binary, flags)
        command = [binary, *flags, '--system-prompt', prompt]
        for option, value in (('--model', self.model), ('--provider', self.provider)):
            if value:
                if value.startswith(('-', '@')) or '\0' in value:
                    raise SessionError('launch_failed', 'invalid model or provider')
                command.extend([option, value])
        return command

    def _env(self, run_dir):
        env = dict(os.environ)
        env.update(PI_CODING_AGENT_DIR=str(run_dir / 'agent'),
                   PI_CODING_AGENT_SESSION_DIR=str(run_dir / 'sessions'),
                   PI_TELEMETRY='0')
        if self.use_pi_profile:
            if 'PI_CODING_AGENT_DIR' in os.environ:
                env['PI_CODING_AGENT_DIR'] = os.environ['PI_CODING_AGENT_DIR']
            else:
                env.pop('PI_CODING_AGENT_DIR', None)
        env.update(self.extra_env)
        if self.gateway_url:
            env['PF_TOOL_GATEWAY_URL'] = self.gateway_url
            env['PF_TOOL_GATEWAY_TOKEN'] = self.gateway_token
            env['PF_SESSION_ID'] = self.session_id
            env['PF_TOOL_MODE'] = self.mode
        return env

    @property
    def alive(self):
        tree = self._tree
        return bool(tree is not None and tree.alive() and not self._closed)

    @property
    def pid(self):
        tree = self._tree
        proc = tree.proc if tree is not None else None
        return proc.pid if proc is not None else None

    # ----- lifecycle --------------------------------------------------------
    def start(self):
        with self._lock:
            if self._closed:
                raise SessionError('session_closed')
            if self.alive:
                return
            self._shutdown_locked()
            self._closed = False
            directory = self.cwd or Path(tempfile.mkdtemp(prefix='pi-rpc-'))
            directory = Path(directory)
            directory.mkdir(parents=True, exist_ok=True)
            self.cwd = directory
            command = self._command()
            run_meta = self.session_dir or directory
            run_meta.mkdir(parents=True, exist_ok=True)
            env = self._env(run_meta)
            stderr_path = run_meta / 'rpc-stderr.log'
            try:
                self._stderr_handle = stderr_path.open('ab')
            except OSError:
                self._stderr_handle = None
            tree = _PersistentProcess(command, cwd=directory, env=env, stderr=self._stderr_handle)
            try:
                proc = tree.start()
            except BaseException:
                if self._stderr_handle is not None:
                    try:
                        self._stderr_handle.close()
                    except Exception:
                        pass
                    self._stderr_handle = None
                raise
            self._tree = tree
            self._queue = queue.Queue(maxsize=4096)
            self._reader = threading.Thread(target=self._read_loop, args=(proc, self._queue),
                                            name='pf-rpc-reader', daemon=True)
            self._reader.start()
            self._started_at = time.time()
            self._last_used = self._started_at
            return proc

    def _read_loop(self, proc, q):
        max_line = 16 * 1024 * 1024
        try:
            stream = proc.stdout
            while True:
                line = stream.readline(max_line + 1)
                if not line:
                    break
                if len(line) > max_line and not line.endswith(b'\n'):
                    q.put(('oversize', None))
                    break
                q.put(('line', line))
        except Exception:
            pass
        finally:
            try:
                q.put_nowait(('eof', None))
            except Exception:
                pass

    def _shutdown_locked(self):
        tree = self._tree
        self._tree = None
        self._reader = None
        self._queue = None
        if tree is not None:
            try:
                tree.terminate()
            except Exception:
                pass
        try:
            if self._stderr_handle is not None:
                self._stderr_handle.close()
        except Exception:
            pass
        self._stderr_handle = None

    def close(self):
        with self._lock:
            self._closed = True
            self._shutdown_locked()

    def _send(self, record):
        payload = json.dumps(record, ensure_ascii=False, separators=(',', ':')).encode('utf-8') + b'\n'
        try:
            with self._lock:
                tree = self._tree
                if tree is None or not tree.alive() or tree.proc is None or tree.proc.stdin is None:
                    raise SessionError('pi_error', 'rpc process exited')
                tree.proc.stdin.write(payload)
                tree.proc.stdin.flush()
        except SessionError:
            raise
        except (BrokenPipeError, OSError, ValueError, AttributeError) as exc:
            raise SessionError('pi_error', 'rpc stdin write failed') from exc

    def _abort_quietly(self):
        try:
            with self._lock:
                tree = self._tree
                if tree is None or not tree.alive() or tree.proc is None or tree.proc.stdin is None:
                    return
                tree.proc.stdin.write(b'{"type":"abort"}\n')
                tree.proc.stdin.flush()
        except Exception:
            pass

    def _drain_queue(self, q):
        while q is not None:
            try:
                kind, _ = q.get_nowait()
                if kind == 'eof':
                    raise SessionError('pi_error', 'rpc process exited')
            except queue.Empty:
                break

    # ----- one prompt turn --------------------------------------------------
    def _process_record(self, rec, state, req_id, step_mode):
        kind = rec.get('type')
        if not isinstance(kind, str):
            raise SessionError('invalid_result')
        if any(rec.get(k) in (429, '429') for k in ('status', 'statusCode', 'code')):
            _check_rate(rec)
        if kind == 'response':
            if rec.get('id') == req_id or rec.get('id') is None:
                if not rec.get('success'):
                    detail = rec.get('error') or rec.get('message') or ''
                    _check_rate(rec)
                    raise SessionError('pi_error', str(detail)[:300] or 'rpc prompt rejected')
                data = rec.get('data') if isinstance(rec.get('data'), dict) else {}
                if data.get('disposition') == 'handled':
                    raise SessionError('invalid_result', 'rpc prompt handled without run')
                state['response_ok'] = True
            return
        if kind == 'extension_error':
            _check_rate(rec)
            raise SessionError('pi_error', str(rec.get('error') or 'extension_error')[:300])
        if kind in ('auto_retry_start', 'auto_retry_end'):
            detail = rec.get('errorMessage') or rec.get('finalError') or ''
            if detail:
                _check_rate(rec)
            if kind == 'auto_retry_end' and rec.get('success') is False:
                _check_rate(rec)
                raise SessionError('pi_error', str(detail)[:300] or 'auto_retry_failed')
            return
        if kind and ('error' in kind or kind in ('rate_limited',)):
            detail = rec.get('error') or rec.get('errorMessage') or rec.get('message') or ''
            _check_rate(rec)
            raise SessionError('pi_error', str(detail)[:300] or kind)
        if rec.get('error') or rec.get('errorMessage'):
            detail = rec.get('error') or rec.get('errorMessage')
            _check_rate(rec)
            raise SessionError('pi_error', str(detail)[:300])
        if kind in ('tool_execution_start', 'tool_execution_end', 'tool_execution_update'):
            if step_mode:
                raise SessionError('invalid_result', 'unexpected tool event')
            if kind == 'tool_execution_end':
                state['tool_events'].append(dict(
                    toolCallId=rec.get('toolCallId'), toolName=rec.get('toolName'),
                    isError=bool(rec.get('isError')),
                    durationMs=rec.get('durationMs')))
            return
        if kind == 'message_end':
            msg = rec.get('message')
            if not isinstance(msg, dict):
                return
            if msg.get('role') != 'assistant':
                return
            reason = msg.get('stopReason')
            if msg.get('errorMessage') or reason in ('error', 'aborted'):
                if reason == 'aborted' and state.get('aborted'):
                    return
                _check_rate(msg)
                raise SessionError('pi_error', str(msg.get('errorMessage') or reason)[:300])
            content = msg.get('content')
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get('type') in ('toolCall', 'tool_call', 'tool_use'):
                        if step_mode:
                            raise SessionError('invalid_result', 'unexpected tool call')
            text = _text_of_content(content)
            state['pending'] = dict(text=text, usage=msg.get('usage') or {},
                                    model=msg.get('model'), provider=msg.get('provider'),
                                    stopReason=reason, has_tool=_has_tool_call(msg))
            return
        if kind == 'turn_end':
            msg = rec.get('message')
            if isinstance(msg, dict) and msg.get('role') == 'assistant':
                if msg.get('errorMessage') or msg.get('stopReason') in ('error', 'aborted'):
                    if not (msg.get('stopReason') == 'aborted' and state.get('aborted')):
                        _check_rate(msg)
                        raise SessionError('pi_error', str(msg.get('errorMessage') or msg.get('stopReason'))[:300])
                else:
                    state['turns'] += 1
                    _add_usage(state['usage'], msg.get('usage') or {})
                    if isinstance(msg.get('model'), str):
                        state['actual']['model'] = msg.get('model')
                    if isinstance(msg.get('provider'), str):
                        state['actual']['provider'] = msg.get('provider')
                    if not _has_tool_call(msg):
                        text = _text_of_content(msg.get('content'))
                        if text:
                            state['last_text'] = text
                    elif step_mode:
                        raise SessionError('invalid_result', 'unexpected tool call')
            elif isinstance(state['pending'], dict):
                pend = state['pending']
                state['turns'] += 1
                _add_usage(state['usage'], pend.get('usage') or {})
                if isinstance(pend.get('model'), str):
                    state['actual']['model'] = pend.get('model')
                if isinstance(pend.get('provider'), str):
                    state['actual']['provider'] = pend.get('provider')
                if pend.get('text') and not pend.get('has_tool'):
                    state['last_text'] = pend['text']
            state['pending'] = None
            return
        if kind == 'agent_end':
            messages = rec.get('messages')
            if state['turns'] == 0 and isinstance(messages, list):
                # Minimal fake/edge servers may omit turn_end; count the last
                # assistant message once so model usage/call accounting works.
                for msg in reversed(messages):
                    if isinstance(msg, dict) and msg.get('role') == 'assistant':
                        if msg.get('errorMessage') or msg.get('stopReason') in ('error', 'aborted'):
                            _check_rate(msg)
                            raise SessionError('pi_error', str(msg.get('errorMessage') or msg.get('stopReason'))[:300])
                        state['turns'] += 1
                        _add_usage(state['usage'], msg.get('usage') or {})
                        text = _text_of_content(msg.get('content'))
                        if text and not _has_tool_call(msg):
                            state['last_text'] = text
                        break
            if self._settle_on_agent_end:
                # Upstream @mariozechner/pi-coding-agent (0.73.x) terminates RPC
                # turns with agent_end and does not emit agent_settled.
                if state.get('aborted') or state.get('cancelled'):
                    raise SessionError('cancelled' if state.get('cancelled') else 'pi_error', 'aborted')
                state['settled'] = True
            return
        if kind == 'agent_settled':
            if rec.get('aborted'):
                raise SessionError('cancelled' if state.get('cancelled') else 'pi_error', 'aborted')
            state['settled'] = True
            return
        if kind == 'compaction_start':
            state['compactions'] += 1
            return
        if kind == 'compaction_end':
            if isinstance(rec.get('result'), dict):
                state['compaction_tokens_before'] += int(rec['result'].get('tokensBefore') or 0)
                state['compaction_tokens_after'] += int(rec['result'].get('estimatedTokensAfter') or 0)
            return
        # Other benign progress events (message_start, message_update, turn_start,
        # agent_start, session_info_changed, ...) are ignored.  message_update
        # can still carry a provider error through assistantMessageEvent.
        delta = rec.get('assistantMessageEvent')
        if isinstance(delta, dict) and delta.get('type') == 'error':
            _check_rate(str(delta.get('error') or delta.get('reason') or ''))
            raise SessionError('pi_error', str(delta.get('error') or delta.get('reason') or 'stream error')[:300])
        return

    def run(self, prompt, directory=None, timeout=120.0, cancelled=None):
        """Send one prompt and wait for ``agent_settled``; returns the JSON action."""
        start = time.monotonic()
        cancelled = cancelled or (lambda: False)
        deadline = start + max(0.05, float(timeout))
        with self._lock:
            if self._closed:
                raise SessionError('session_closed')
            need_start = (self._tree is None or not self._tree.alive())
            if need_start and self.cwd is None and directory is not None:
                self.cwd = Path(directory)
        if need_start:
            self.start()
        if not isinstance(prompt, str):
            raise SessionError('invalid_result', 'prompt must be text')

        def check():
            if cancelled():
                raise SessionError('cancelled')
            if time.monotonic() >= deadline:
                raise SessionError('timeout')

        try:
            check()
            with self._lock:
                self._seq += 1
                req_id = f'pf-{self._seq}'
                q = self._queue
            if q is None:
                raise SessionError('pi_error', 'rpc process exited')
            self._drain_queue(q)
            state = dict(pending=None, usage=_empty_usage(), turns=0, last_text=None,
                         actual={}, settled=False, response_ok=False, tool_events=[],
                         compactions=0, compaction_tokens_before=0,
                         compaction_tokens_after=0, aborted=False, cancelled=False)
            self._last_used = time.time()
            self._send({'id': req_id, 'type': 'prompt', 'message': prompt})
            step_mode = self.mode == 'step'
            while not state['settled']:
                try:
                    remaining = deadline - time.monotonic()
                    if cancelled():
                        state['cancelled'] = True
                        raise SessionError('cancelled')
                    if remaining <= 0:
                        raise SessionError('timeout')
                    kind, payload = q.get(timeout=min(0.05, remaining))
                except queue.Empty:
                    continue
                if kind == 'oversize':
                    raise SessionError('invalid_result', 'rpc line exceeded 16 MiB')
                if kind == 'eof':
                    tree = self._tree
                    code = tree.proc.poll() if tree and tree.proc else None
                    raise SessionError('pi_error', f'rpc process exited ({code})')
                try:
                    text = payload.decode('utf-8')
                    if not text.strip():
                        continue
                    rec = _object(text)
                except (UnicodeError, SessionError):
                    detail = payload.decode('utf-8', 'replace')
                    _check_rate(detail)
                    raise SessionError('invalid_result') from None
                self._process_record(rec, state, req_id, step_mode)
            # Some servers emit only message_end without turn_end; account the
            # pending assistant message once.
            if state['turns'] == 0 and isinstance(state['pending'], dict):
                state['turns'] = 1
                _add_usage(state['usage'], state['pending'].get('usage') or {})
                if state['pending'].get('text') and not state['pending'].get('has_tool'):
                    state['last_text'] = state['pending']['text']
            if state['last_text'] is None:
                if self._stderr_handle is not None:
                    try:
                        self._stderr_handle.write(b'[pf_rpc] invalid_result: last_text is None\n')
                        self._stderr_handle.flush()
                    except Exception:
                        pass
                raise SessionError('invalid_result')
            try:
                action = _rpc_action_object(state['last_text'])
            except SessionError:
                if self._stderr_handle is not None:
                    try:
                        raw_txt = state['last_text'] or ''
                        head = raw_txt[:300].replace('\n', '\\n')
                        tail = (' ... ' + raw_txt[-300:].replace('\n', '\\n')) if len(raw_txt) > 300 else ''
                        snippet = (head + tail).encode('utf-8', 'replace')
                        self._stderr_handle.write(b'[pf_rpc] invalid_result: ' + snippet + b'\n')
                        self._stderr_handle.flush()
                    except Exception:
                        pass
                raise
            if (isinstance(action, dict) and action.get('tool') in ('run_python', 'run_command')
                    and isinstance(action.get('args'), dict)
                    and not str(action['args'].get('code' if action['tool'] == 'run_python' else 'command') or '').strip()
                    and self._stderr_handle is not None):
                try:
                    raw_txt = state['last_text'] or ''
                    snip = raw_txt[:500].replace('\n', '\\n').encode('utf-8', 'replace')
                    self._stderr_handle.write(b'[pf_rpc] empty_code_action: ' + snip + b'\n')
                    self._stderr_handle.flush()
                except Exception:
                    pass
            self._last_used = time.time()
            return dict(action=action, usage=state['usage'],
                        elapsed=round(time.monotonic() - start, 4),
                        model_turns=max(1, state['turns']),
                        session_id=self.session_id or '',
                        tool_events=state['tool_events'],
                        compactions=state['compactions'],
                        actual=dict(state['actual']))
        except SessionError as exc:
            if exc.code in ('cancelled', 'timeout'):
                self._abort_quietly()
            # Drop the process on any protocol/model failure so a subsequent
            # attempt cannot inherit a half-finished turn.
            try:
                with self._lock:
                    self._shutdown_locked()
            except Exception:
                pass
            raise
        except Exception as exc:
            try:
                with self._lock:
                    self._shutdown_locked()
            except Exception:
                pass
            raise SessionError('session_error', type(exc).__name__) from exc

    def new_session(self, timeout=10.0):
        """Reset the conversation state inside the same Pi process (if idle)."""
        if not self.alive:
            return False
        with self._lock:
            self._seq += 1
            req_id = f'new-{self._seq}'
            q = self._queue
        if q is None:
            return False
        try:
            self._drain_queue(q)
        except SessionError:
            return False
        try:
            self._send({'id': req_id, 'type': 'new_session'})
        except SessionError:
            return False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                kind, payload = q.get(timeout=0.05)
            except queue.Empty:
                continue
            if kind in ('eof', 'oversize'):
                return False
            try:
                rec = _object(payload.decode('utf-8'))
            except Exception:
                continue
            if rec.get('type') == 'response' and rec.get('id') == req_id:
                return bool(rec.get('success'))
        return False

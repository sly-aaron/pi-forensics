"""One ephemeral Pi JSON turn. Actions are untrusted data, never dispatched here.

Each run creates a private pi-* child of directory. Treat its raw events and
stderr as sensitive: Pi may echo the entire input. Use a trusted native binary.

Context boundary: this module does not carry conversation history between
calls. The caller (Runtime.build_prompt) enforces the per-turn prompt byte and
character limits (64,000 bytes / 42,000 chars) and rebuilds context from
durable structured state; a single turn is therefore stateless and bounded.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
from contextlib import contextmanager
from typing import Callable


class SessionError(RuntimeError):
    def __init__(self, code: str, message: str = "", retry_after: float | None = None):
        super().__init__(message or code)
        self.code = code
        self.retry_after = retry_after


_FLAGS = (
    "-p", "--mode", "json", "--no-session", "--no-tools", "--no-builtin-tools",
    "--no-mcp", "--no-extensions", "--no-skills", "--no-prompt-templates",
    "--no-themes", "--no-context-files", "--no-approve", "--offline",
    "--system-prompt", "Return exactly one JSON action object. Do not call tools.",
)
_PI_CAPS_CACHE: dict[tuple[str, int, int], dict[str, bool]] = {}


def pi_cli_caps(binary: str) -> dict[str, bool]:
    """Detect optional Pi CLI flags/subcommands supported by *binary*.

    Only narrows capabilities when ``binary --help`` actually prints Pi's own
    CLI help (identified by ``--no-tools`` and ``--no-session``). Non-Pi
    executables (such as Python test stubs) retain all default flags.
    """
    full = {"no_mcp": True, "no_approve": True, "session_id": True, "auth_check": True}
    try:
        path = os.path.abspath(binary)
        st = os.stat(path)
        key = (path, st.st_mtime_ns, st.st_size)
    except OSError:
        return full
    cached = _PI_CAPS_CACHE.get(key)
    if cached is not None:
        return dict(cached)
    caps = dict(full)
    try:
        proc = subprocess.run(
            [path, "--help"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
        help_text = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if "--no-tools" in help_text and "--no-session" in help_text:
            caps["no_mcp"] = "--no-mcp" in help_text
            caps["no_approve"] = "--no-approve" in help_text
            caps["session_id"] = "--session-id" in help_text
            caps["auth_check"] = bool(re.search(r"^\s*pi\s+auth\b", help_text, re.M))
    except Exception:
        pass
    _PI_CAPS_CACHE[key] = caps
    return dict(caps)


def filter_pi_flags(binary: str, flags) -> list[str]:
    """Drop optional Pi CLI flags unsupported by the installed *binary*."""
    caps = pi_cli_caps(binary)
    drop: set[str] = set()
    if not caps["no_mcp"]:
        drop.add("--no-mcp")
    if not caps["no_approve"]:
        drop.add("--no-approve")
    return [f for f in flags if f not in drop]
_RATE = re.compile(
    r"\b429\b|too many requests|rate[ _-]?limit(?:ed|ing|[ _-]?(?:exceeded|error))?\b|请求过于频繁|限流", re.I
)
_DELAY = re.compile(
    r'(retry[ _-]?after(?:[ _-]?(?:ms|seconds))?|delayMs|retry in|try again in)'
    r'["\s:=]+(\d+(?:\.\d+)?)\s*(ms|s)?', re.I
)


def _check_rate(detail) -> None:
    text = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False)
    if _RATE.search(text):
        delay = None
        match = _DELAY.search(text)
        if match:
            field, value, unit = match.groups()
            delay = float(value)
            if field.lower().endswith("ms") or (unit or "").lower() == "ms":
                delay /= 1000
            if not math.isfinite(delay):
                delay = None
        raise SessionError("rate_limited", retry_after=delay)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def _object(text: str) -> dict:
    try:
        value = json.loads(text, object_pairs_hook=_unique)
        if not isinstance(value, dict):
            raise ValueError
        # Reject NaN/Infinity (including overflowing exponents) and lone surrogates.
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
        return value
    except (ValueError, RecursionError):
        raise SessionError("invalid_result") from None


class _Turn:
    """Only completed assistant messages count, not deltas or echoed user text."""
    def __init__(self):
        self.answer = None
        self.usage = {}
        self.identity = {}
        self.seen = set()

    def event(self, line: bytes) -> None:
        if not line.strip():
            return
        try:
            event = _object(line.decode("utf-8"))
        except (UnicodeError, SessionError):
            _check_rate(line.decode("utf-8", "replace"))
            raise SessionError("invalid_result") from None
        kind = event.get("type")
        if any(event.get(k) in (429, "429") for k in ("status", "statusCode", "code")):
            _check_rate(event)
        if event.get("error") or event.get("errorMessage") or (
            isinstance(kind, str) and ("error" in kind or "retry" in kind or kind == "rate_limited")
        ):
            _check_rate(event)
            raise SessionError("pi_error")  # no autonomous retries
        if not isinstance(kind, str):
            raise SessionError("invalid_result")
        if kind.startswith("tool_") or event.get("toolResults"):
            raise SessionError("invalid_result", "unexpected tool event")
        delta = event.get("assistantMessageEvent")
        if isinstance(delta, dict):
            if str(delta.get("type")).lower().startswith("toolcall"):
                raise SessionError("invalid_result")
            if delta.get("type") == "error":
                _check_rate(delta)
                raise SessionError("pi_error")
        messages = event.get("messages") if kind == "agent_end" else [event.get("message", {})]
        if not isinstance(messages, list):
            raise SessionError("invalid_result")
        for msg in messages:
            if not isinstance(msg, dict):
                raise SessionError("invalid_result")
            if msg.get("role") == "toolResult":
                raise SessionError("invalid_result")
            if msg.get("role") != "assistant":
                continue
            reason = msg.get("stopReason")
            if msg.get("errorMessage") or reason in ("error", "aborted"):
                _check_rate(msg)
                raise SessionError("pi_error")
            content = msg.get("content")
            if reason == "toolUse" or msg.get("toolCalls") or (
                isinstance(content, list) and any(isinstance(b, dict) and b.get("type") in
                                                 ("toolCall", "tool_use", "tool_call") for b in content)
            ):
                raise SessionError("invalid_result", "unexpected tool call")
            if kind not in ("message_end", "turn_end", "agent_end"):
                continue
            if kind in self.seen or reason not in (None, "stop"):
                raise SessionError("invalid_result")
            self.seen.add(kind)
            if isinstance(content, list):
                if not all(isinstance(b, dict) and (b.get("type") == "thinking" or
                           (b.get("type") == "text" and isinstance(b.get("text"), str))) for b in content):
                    raise SessionError("invalid_result")
                content = "".join(b["text"] for b in content if b["type"] == "text")
            if not isinstance(content, str) or (self.answer is not None and self.answer != content):
                raise SessionError("invalid_result")
            self.answer = content
            if isinstance(msg.get("usage"), dict):
                self.usage = msg["usage"]
            self.identity.update({k: msg[k] for k in ("provider", "model") if isinstance(msg.get(k), str)})


if os.name == "nt":
    import ctypes as ct
    from ctypes import wintypes as wt

    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, including pointer-sized fields.
    class _Limits(ct.Structure):
        _fields_ = [("times", ct.c_int64 * 2), ("flags", wt.DWORD),
                    ("working_sets", ct.c_size_t * 2), ("active", wt.DWORD),
                    ("affinity", ct.c_size_t), ("priority", wt.DWORD), ("scheduling", wt.DWORD),
                    ("io", ct.c_uint64 * 6), ("memory", ct.c_size_t * 4)]

    _kernel = ct.WinDLL("kernel32", use_last_error=True)
    _kernel.CreateJobObjectW.restype = wt.HANDLE
    _resume = ct.WinDLL("ntdll").NtResumeProcess
    _resume.argtypes = [wt.HANDLE]

    @contextmanager
    def _windows_job():
        job = wt.HANDLE(_kernel.CreateJobObjectW(None, None))
        if not job:
            raise ct.WinError(ct.get_last_error())
        try:
            limits = _Limits()
            limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not _kernel.SetInformationJobObject(job, 9, ct.byref(limits), ct.sizeof(limits)):
                raise ct.WinError(ct.get_last_error())
            yield job
        finally:
            _kernel.CloseHandle(job)


@contextmanager
def _tree(command, **kwargs):
    if os.name == "nt":
        # Never allow Pi to spawn a child before assignment. Popen discards
        # the primary thread handle, so resume via the process handle.
        with _windows_job() as job:
            flags = subprocess.CREATE_NO_WINDOW | 0x4  # CREATE_SUSPENDED
            proc = subprocess.Popen(command, creationflags=flags, **kwargs)
            try:
                handle = wt.HANDLE(int(proc._handle))
                if not _kernel.AssignProcessToJobObject(job, handle):
                    raise ct.WinError(ct.get_last_error())
                if _resume(handle) != 0:
                    raise SessionError("launch_failed", "cannot resume isolated process")
                yield proc
            finally:
                _kernel.TerminateJobObject(job, 1)
                if proc.poll() is None:
                    proc.kill()  # also covers failure to assign the suspended child
                proc.wait()
                # TerminateJobObject is asynchronous. The parent can exit before
                # grandchildren release their cwd. Wait for the entire job, not just Pi.
                deadline = time.monotonic() + 3
                accounting = (wt.DWORD * 12)()  # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
                while True:
                    if not _kernel.QueryInformationJobObject(job, 1, ct.byref(accounting),
                                                              ct.sizeof(accounting), None):
                        raise ct.WinError(ct.get_last_error())
                    if accounting[10] == 0:  # ActiveProcesses
                        break
                    if time.monotonic() >= deadline:
                        raise SessionError('cleanup_timeout')
                    time.sleep(.01)
    else:
        proc = subprocess.Popen(command, start_new_session=True, **kwargs)
        try:
            yield proc
        finally:
            try:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()


def _monitor(proc, stdout, stderr, turn, check):
    # Independent file handles, not readline() on a pipe: a silent process,
    # a partial line or a descendant holding stdout open cannot block checks.
    pending = bytearray()
    diagnostic = b""
    while True:
        check()
        done = proc.poll() is not None
        err = stderr.read(65536)
        if err:
            diagnostic = diagnostic[-1024:] + err
            _check_rate(diagnostic.decode("utf-8", "replace"))
        data = stdout.read(65536)
        if data:
            lines = data.split(b"\n")
            pending.extend(lines[0])
            if len(lines) > 1:
                turn.event(bytes(pending))
                for line in lines[1:-1]:
                    turn.event(line)
                pending = bytearray(lines[-1])
            if len(pending) > 16 * 1024 * 1024:
                raise SessionError("invalid_result", "oversized Pi event")
            # A retry diagnostic may be flushed without a trailing newline.
            # Only inspect complete objects as events; user text can contain 429.
            if pending and len(pending) <= 65536:
                if not pending.lstrip().startswith(b"{"):
                    _check_rate(pending.decode("utf-8", "replace"))
                elif pending.rstrip().endswith(b"}"):
                    try:
                        json.loads(pending)
                    except (ValueError, RecursionError):
                        pass  # possibly the end of a nested object, not the event
                    else:
                        turn.event(bytes(pending))
                        pending.clear()
        if data or err:
            continue
        if done:
            turn.event(bytes(pending))
            if proc.returncode:
                raise SessionError("pi_error", f"Pi exited with status {proc.returncode}")
            if turn.answer is None:
                raise SessionError("invalid_result")
            return _object(turn.answer)
        time.sleep(0.025)


class PiSession:
    def __init__(self, binary: str, model: str, provider: str = "", *, use_pi_profile=False):
        self.use_pi_profile = use_pi_profile
        self.binary = binary
        self.model = model
        self.provider = provider

    def _command(self):
        binary = shutil.which(self.binary)
        if not binary or (os.name == "nt" and Path(binary).suffix.lower() != ".exe"):
            raise SessionError("launch_failed", "native Pi executable required")
        abs_bin = os.path.abspath(binary)
        command = [abs_bin, *filter_pi_flags(abs_bin, _FLAGS)]
        for option, value in (("--model", self.model), ("--provider", self.provider)):
            if value:
                if value.startswith(("-", "@")) or "\0" in value:
                    raise SessionError("launch_failed", "invalid model or provider")
                command.extend([option, value])
        return command

    def run(self, prompt: str, directory: Path, timeout: float, cancelled: Callable[[], bool]) -> dict:
        start = time.monotonic()

        def check():
            if cancelled():
                raise SessionError("cancelled")
            if not math.isfinite(timeout) or time.monotonic() - start >= timeout:
                raise SessionError("timeout")

        try:
            check()
            command = self._command()
            payload = prompt.encode("utf-8")
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            run = Path(tempfile.mkdtemp(prefix="pi-", dir=directory)).resolve()
            work = run / "work"
            work.mkdir()
            env = dict(os.environ, PI_CODING_AGENT_DIR=str(run / "agent"),
                       PI_CODING_AGENT_SESSION_DIR=str(run / "sessions"), PI_TELEMETRY="0")
            if self.use_pi_profile:
                # Let Pi resolve its own configured provider. Never copy auth into a case.
                if 'PI_CODING_AGENT_DIR' in os.environ:
                    env['PI_CODING_AGENT_DIR'] = os.environ['PI_CODING_AGENT_DIR']
                else:
                    env.pop('PI_CODING_AGENT_DIR', None)
            turn = _Turn()
            fingerprint = {"command": command, "model": self.model, "provider": self.provider,
                           "prompt_sha256": hashlib.sha256(payload).hexdigest(), "actual": turn.identity,
                           "status": "failed"}
            try:
                # stdin avoids command length limits, @file expansion and argv exposure.
                with (tempfile.TemporaryFile(dir=run) as source,
                      (run / "events.jsonl").open("xb") as out,
                      (run / "stderr.log").open("xb") as err,
                      (run / "events.jsonl").open("rb") as events,
                      (run / "stderr.log").open("rb") as diagnostics):
                    source.write(payload)
                    source.seek(0)
                    check()
                    with _tree(command, cwd=work, env=env, stdin=source, stdout=out, stderr=err) as proc:
                        action = _monitor(proc, events, diagnostics, turn, check)
                fingerprint["status"] = "ok"
            except SessionError as exc:
                fingerprint["status"] = exc.code
                fingerprint["retry_after"] = exc.retry_after
                raise
            finally:
                elapsed = time.monotonic() - start
                fingerprint.update(elapsed=elapsed, usage=turn.usage)
                (run / "fingerprint.json").write_text(json.dumps(fingerprint, indent=2), encoding="utf-8")
            return {"action": action, "usage": turn.usage, "elapsed": elapsed}
        except SessionError:
            raise
        except Exception as exc:
            raise SessionError("session_error", type(exc).__name__) from exc

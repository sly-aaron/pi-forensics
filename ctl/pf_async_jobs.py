"""Runtime-managed controlled background async job manager (solve-only).

Allows solve sessions to offload long-running read-only compute jobs (e.g.
hashcat/john/keychain_unlock password cracking or bulk archive extraction) to a
bounded background pool without blocking the model turn or starving other
workers. Every job is process-tree tracked and torn down automatically when the
runtime closes; verify sessions are strictly forbidden from using bg_job.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any

import pf_exec
from pf_store import atomic

_SUBPROC_KW = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
MAX_CONCURRENT_JOBS = 2
MAX_JOB_TIMEOUT = 600
MAX_TAIL_CHARS = 3000


class _BgJob:
    def __init__(self, job_id: str, label: str, qid: str, block_id: str,
                 job_dir: Path, kind: str, timeout: int):
        self.job_id = job_id
        self.label = label
        self.qid = qid
        self.block_id = block_id
        self.job_dir = job_dir
        self.kind = kind
        self.timeout = timeout
        self.stdout_path = job_dir / 'stdout.txt'
        self.stderr_path = job_dir / 'stderr.txt'
        self.started_at = time.monotonic()
        self.ended_at: float | None = None
        self.status = 'running'  # running | ok | error | timeout | cancelled
        self.exit_code: int | None = None
        self.proc: subprocess.Popen | None = None
        self.job_kernel: Any = None
        self.job_handle: Any = None
        self.done_event = threading.Event()

    def elapsed_s(self) -> float:
        end = self.ended_at if self.ended_at is not None else time.monotonic()
        return round(max(0.0, end - self.started_at), 2)

    @staticmethod
    def _tail(path: Path, limit: int = MAX_TAIL_CHARS) -> str:
        try:
            if not path.is_file():
                return ''
            max_bytes = max(1024, int(limit) * 3)
            with path.open('rb') as fh:
                fh.seek(0, os.SEEK_END)
                sz = fh.tell()
                fh.seek(max(0, sz - max_bytes), os.SEEK_SET)
                data = fh.read(max_bytes)
            return data.decode('utf-8', errors='replace')[-limit:]
        except OSError:
            return ''

    def snapshot(self, include_output: bool = True) -> dict[str, Any]:
        out_files = []
        try:
            for p in sorted(self.job_dir.iterdir()):
                if p.is_file() and p.name not in ('runner.py', 'stdout.txt', 'stderr.txt', 'manifest.json'):
                    out_files.append({'name': p.name, 'path': str(p), 'size': p.stat().st_size})
        except OSError:
            pass
        doc: dict[str, Any] = {
            'job_id': self.job_id,
            'label': self.label,
            'qid': self.qid,
            'block_id': self.block_id,
            'status': self.status,
            'exit_code': self.exit_code,
            'elapsed_s': self.elapsed_s(),
            'timeout_s': self.timeout,
            'job_dir': str(self.job_dir),
            'output_files': out_files[:20],
        }
        if include_output:
            doc['stdout_tail'] = self._tail(self.stdout_path)
            err_tail = self._tail(self.stderr_path, 1200)
            if err_tail:
                doc['stderr_tail'] = err_tail
        return doc


class AsyncJobManager:
    """Process-tree tracked background job pool owned by Runtime."""

    def __init__(self, max_concurrent: int = MAX_CONCURRENT_JOBS):
        self.max_concurrent = max(1, int(max_concurrent or MAX_CONCURRENT_JOBS))
        self._lock = threading.RLock()
        self._jobs: dict[str, _BgJob] = {}
        self._closed = False

    def _pop_job_handle(self, job: _BgJob) -> tuple[Any, Any]:
        with self._lock:
            jk, jh = job.job_kernel, job.job_handle
            job.job_kernel = None
            job.job_handle = None
            return jk, jh

    def _running_count(self) -> int:
        return sum(1 for j in self._jobs.values() if j.status == 'running')

    def _update_index(self, scratch_dir: Path, block_id: str) -> None:
        try:
            idx_dir = scratch_dir / 'bg_jobs'
            idx_dir.mkdir(parents=True, exist_ok=True)
            with self._lock:
                items = [
                    j.snapshot(include_output=False)
                    for j in self._jobs.values()
                    if not block_id or j.block_id == block_id
                ]
            atomic(idx_dir / 'index.json', {'updated_at': time.strftime('%Y-%m-%dT%H:%M:%S'), 'jobs': items})
        except Exception:
            pass

    def start(self, *, qid: str, block_id: str, scratch_dir: Path,
              kind: str, source: str, label: str = '', timeout: int = 300,
              manifest: dict[str, Any] | None = None, meta_dir: Path | None = None,
              vc_mount_log: Path | None = None) -> dict[str, Any]:
        with self._lock:
            if self._closed:
                raise RuntimeError('async_job_manager_closed')
            if self._running_count() >= self.max_concurrent:
                raise ValueError(f'后台异步任务槽已满（最多同时 {self.max_concurrent} 个），请先 bg_job(action="status") 检查或 cancel 旧任务')
            job_id = f'bg_{uuid.uuid4().hex[:10]}'
            tmo = max(5, min(int(timeout or 300), MAX_JOB_TIMEOUT))
            job_dir = Path(scratch_dir) / 'bg_jobs' / job_id
            job_dir.mkdir(parents=True, exist_ok=True)
            if manifest is not None:
                try:
                    (job_dir / 'manifest.json').write_text(
                        json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
                except OSError:
                    pass
            job = _BgJob(job_id, str(label or kind)[:80], qid, str(block_id or ''), job_dir, kind, tmo)
            self._jobs[job_id] = job

        extra_env = {
            'PF_SCRATCH_DIR': str(Path(scratch_dir).resolve()),
            'PF_BG_JOB_DIR': str(job_dir.resolve()),
            'PF_BG_MANIFEST': str((job_dir / 'manifest.json').resolve()),
        }
        if meta_dir is not None and Path(meta_dir).is_dir():
            extra_env['PF_META_DIR'] = str(Path(meta_dir).resolve())
        if vc_mount_log is not None:
            extra_env['PF_VC_MOUNT_LOG'] = str(Path(vc_mount_log).resolve())
        env = pf_exec._env(extra_env)

        if kind == 'python':
            runner = job_dir / 'runner.py'
            runner.write_text(source, encoding='utf-8')
            argv = [sys.executable, '-I', '-B', '-X', 'utf8', str(runner)]
        else:
            argv = ([os.environ.get('COMSPEC', 'cmd.exe'), '/d', '/s', '/c', source]
                    if os.name == 'nt' else ['/bin/sh', '-c', source])

        out_fh = job.stdout_path.open('wb')
        err_fh = job.stderr_path.open('wb')
        try:
            proc, j_kern, j_hdl = pf_exec._win_job_spawn(
                argv, cwd=Path(scratch_dir).resolve(), env=env,
                stdout=out_fh, stderr=err_fh, stdin=subprocess.DEVNULL)
            aborted = False
            with self._lock:
                if self._closed or job.status == 'cancelled':
                    aborted = True
                    job.status = 'cancelled'
                    if job.ended_at is None:
                        job.ended_at = time.monotonic()
                else:
                    job.proc = proc
                    job.job_kernel = j_kern
                    job.job_handle = j_hdl
            if aborted:
                pf_exec._win_job_close(j_kern, j_hdl, terminate=True)
                pf_exec._kill(proc)
                out_fh.close()
                err_fh.close()
                job.done_event.set()
                raise RuntimeError('async_job_manager_closed')
        except Exception:
            try:
                out_fh.close()
            except OSError:
                pass
            try:
                err_fh.close()
            except OSError:
                pass
            with self._lock:
                if job.status == 'running':
                    job.status = 'error'
                if job.ended_at is None:
                    job.ended_at = time.monotonic()
                job.done_event.set()
            raise

        def _watch():
            try:
                try:
                    rc = proc.wait(timeout=tmo)
                    with self._lock:
                        if job.status == 'running':
                            job.exit_code = int(rc)
                            job.status = 'ok' if rc == 0 else 'error'
                except subprocess.TimeoutExpired:
                    jk, jh = self._pop_job_handle(job)
                    pf_exec._win_job_close(jk, jh, terminate=True)
                    pf_exec._kill(proc)
                    with self._lock:
                        if job.status == 'running':
                            job.status = 'timeout'
            finally:
                jk, jh = self._pop_job_handle(job)
                pf_exec._win_job_close(jk, jh, terminate=True)
                try:
                    out_fh.close()
                except OSError:
                    pass
                try:
                    err_fh.close()
                except OSError:
                    pass
                with self._lock:
                    if job.ended_at is None:
                        job.ended_at = time.monotonic()
                self._update_index(Path(scratch_dir), str(block_id or ''))
                job.done_event.set()

        threading.Thread(target=_watch, daemon=True, name=f'pf-bg-{job_id}').start()
        self._update_index(Path(scratch_dir), str(block_id or ''))
        return job.snapshot(include_output=False)

    def status(self, job_id: str | None = None, block_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if job_id:
                job = self._jobs.get(job_id)
                if job is None:
                    raise ValueError(f'unknown bg job_id: {job_id}')
                return job.snapshot(include_output=True)
            items = [
                j.snapshot(include_output=True)
                for j in self._jobs.values()
                if not block_id or j.block_id == block_id
            ]
            return {'running': self._running_count(), 'max_concurrent': self.max_concurrent, 'jobs': items}

    def wait(self, job_id: str, wait_s: float = 15.0) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise ValueError(f'unknown bg job_id: {job_id}')
        job.done_event.wait(timeout=max(1.0, min(float(wait_s or 15.0), 60.0)))
        with self._lock:
            return job.snapshot(include_output=True)

    def cancel(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise ValueError(f'unknown bg job_id: {job_id}')
            proc = job.proc
            if job.status == 'running':
                job.status = 'cancelled'
                job.ended_at = time.monotonic()
        jk, jh = self._pop_job_handle(job)
        if jh is not None:
            pf_exec._win_job_close(jk, jh, terminate=True)
        if proc is not None and proc.poll() is None:
            pf_exec._kill(proc)
        job.done_event.set()
        with self._lock:
            return job.snapshot(include_output=True)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            running = [j for j in self._jobs.values() if j.proc is not None and j.proc.poll() is None]
            for j in running:
                if j.status == 'running':
                    j.status = 'cancelled'
                    j.ended_at = time.monotonic()
        for j in running:
            try:
                jk, jh = self._pop_job_handle(j)
                pf_exec._win_job_close(jk, jh, terminate=True)
            except Exception:
                pass
            try:
                pf_exec._kill(j.proc)
            except Exception:
                pass
            j.done_event.set()

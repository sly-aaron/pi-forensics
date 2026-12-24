"""Unrestricted method execution with auditable receipts (no OS sandbox).

The model may write arbitrary Python or commands. Program ownership of state,
evidence and final submission remains unchanged: code runs in an isolated work
directory, authorized content is staged under inputs/, output is bounded and
recorded, and replay checks the code/input/result digest.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

MAX_FILES = 64
MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_OUTPUT_FILES = 64
MAX_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_STREAM = 1024 * 1024
MAX_RESULT = 256 * 1024
DEFAULT_TIMEOUT = 30
MAX_TIMEOUT = 240


class ExecError(ValueError):
    pass


def _canon(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False,
                      separators=(',', ':'))


def _safe_part(value, fallback='source'):
    text = re.sub(r'[^A-Za-z0-9_.\-$\u4e00-\u9fff]+', '_', str(value or '')).strip('._ ')
    return (text or fallback)[:80]


def _is_reparse_or_link(path: Path) -> bool:
    try:
        st = os.lstat(path)
        if os.name == 'nt' and (getattr(st, 'st_file_attributes', 0) & 0x0400):
            return True
        return path.is_symlink()
    except OSError:
        return True


def _snapshot_dir(root: Path | None, limit_files: int = 128, max_bytes: int = 32 * 1024 * 1024):
    """Hash bounded files in a persistent scratch directory for replay auditing."""
    if root is None or not root.is_dir():
        return []
    items = []
    total = 0
    for dp, dn, fn in os.walk(str(root), followlinks=False):
        dn[:] = sorted(d for d in dn if not _is_reparse_or_link(Path(dp) / d))
        for fname in sorted(fn):
            if len(items) >= limit_files:
                return items
            path = Path(dp) / fname
            if _is_reparse_or_link(path):
                continue
            try:
                rel = path.relative_to(root).as_posix()
                sz = path.stat().st_size
                if sz > max_bytes or total + sz > max_bytes * 4:
                    items.append({'path': rel, 'size': sz, 'sha256': ''})
                    continue
                data = path.read_bytes()
                total += len(data)
                items.append({'path': rel, 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()})
            except OSError:
                continue
    return items


def _attach_dir_link(link_path: Path, target_dir: Path) -> bool:
    """Expose target_dir at link_path using a Windows junction or POSIX symlink."""
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        if link_path.exists() or link_path.is_symlink():
            return True
        if os.name == 'nt':
            # Use native _winapi.CreateJunction instead of cmd.exe /c mklink /J
            # to eliminate cmd metacharacter (&|<>^%) injection and breakage.
            import _winapi
            _winapi.CreateJunction(str(target_dir.resolve()), str(link_path))
            return link_path.exists()
        os.symlink(str(target_dir.resolve()), str(link_path), target_is_directory=True)
        return True
    except Exception:
        return False


def stage_inputs(bridge, ids, work, *, fresh=False, lc_inputs=None, alias_flat=True,
                 scratch_dir=None, mounted_roots=None, meta_dir=None, readonly_files=None,
                 image_indexes=None, prestudy=None):
    """Copy authorized extracted materials into work/inputs and write manifest.

    lc_inputs are image paths read through the Artifact Access Layer (LovelyCarve)
    and staged as ordinary files so arbitrary code can analyze them.
    """
    work = Path(work)
    inputs = work / 'inputs'
    inputs.mkdir(parents=True, exist_ok=True)
    manifest = []
    seen = set()
    total = 0
    if len(ids) > MAX_FILES:
        raise ExecError('授权输入文件过多')
    if lc_inputs and len(lc_inputs) + len(ids) > MAX_FILES:
        raise ExecError('授权输入文件过多')
    for mid in ids:
        if not isinstance(mid, str) or mid in seen:
            continue
        seen.add(mid)
        entry = bridge.extract(mid, fresh=fresh) if fresh else bridge.extract(mid)
        src = Path(entry['dir']) / entry['material_name']
        if not src.is_file():
            raise ExecError('授权材料不存在')
        src_sz = src.stat().st_size
        if src_sz > MAX_INPUT_BYTES or total + src_sz > MAX_INPUT_BYTES:
            raise ExecError('授权输入总大小超限')
        data = src.read_bytes()
        total += len(data)
        source = _safe_part(entry.get('source'), 'source')
        original = entry.get('path') or entry.get('material_name') or 'file'
        base = Path(str(original).replace(chr(92), '/')).name or 'file'
        base = _safe_part(base, 'file')
        target_dir = inputs / source
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / base
        if target.exists():
            target = target_dir / (Path(base).stem + '_' + mid[:8] + Path(base).suffix)
        target.write_bytes(data)
        manifest.append(dict(id=mid, source=entry.get('source'), path=entry.get('path'),
                             staged='inputs/' + target.relative_to(inputs).as_posix(),
                             source_hash=entry.get('source_hash'), sha256=hashlib.sha256(data).hexdigest(),
                             size=len(data)))
    seen_lc = set()
    for spec in lc_inputs or []:
        if not isinstance(spec, dict):
            raise ExecError('lc_files 项必须为对象')
        mid = spec.get('file'); image_path = spec.get('path')
        max_bytes = spec.get('max_bytes', MAX_INPUT_BYTES)
        if not isinstance(mid, str) or not isinstance(image_path, str) or not image_path.startswith('/'):
            raise ExecError('lc_files 需要 file 与 /image-path')
        if '\\' in image_path or '\x00' in image_path or any(seg in ('..', '.') for seg in image_path.split('/') if seg):
            raise ExecError('lc_files 路径含非法片段')
        lc_key = (mid, image_path)
        if lc_key in seen_lc:
            continue
        seen_lc.add(lc_key)
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_INPUT_BYTES:
            raise ExecError('lc_files max_bytes 无效')
        row = bridge.raw_item(mid)
        if not row.get('lc'):
            raise ExecError('lc_files 只能引用镜像内容源')
        source = _safe_part(row.get('source'), 'source')
        base = _safe_part(Path(image_path).name or 'file', 'file')
        target_dir = inputs / source
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / base
        if target.exists():
            target = target_dir / (Path(base).stem + '_' + hashlib.sha256(image_path.encode()).hexdigest()[:8] + Path(base).suffix)
        if 'max_bytes' not in spec and hasattr(bridge, 'lc_extract_cached'):
            try:
                cache_path, sz, sha = bridge.lc_extract_cached(mid, image_path, max_bytes=max_bytes)
            except Exception as exc:
                if 'lc_read_too_large' in str(exc):
                    raise ExecError(
                        f'lc_file {image_path} 超过 lc_files 暂存上限({max_bytes // 1048576}MiB)，'
                        '请改用 run_adapter 或 lc_analyze 分析')
                raise
            if sz > MAX_INPUT_BYTES or total + sz > MAX_INPUT_BYTES:
                raise ExecError('授权输入总大小超限')
            total += sz
            # Always copy (never hardlink) from shared lc-cache into writable work/inputs
            # so solve scripts opening SQLite/files read-write cannot poison verify/replay cache!
            shutil.copy2(cache_path, target)
            try:
                os.chmod(target, 0o666)
            except OSError:
                pass
            # Automatically bundle -wal/-shm sidecars alongside cached SQLite DBs
            # so WAL transactions are preserved without re-reading the image.
            if hasattr(bridge, 'lc_extract_sqlite_sidecars'):
                for suf, sc_path, _sc_sz, _sc_sha in bridge.lc_extract_sqlite_sidecars(mid, image_path):
                    sc_target = target.with_name(target.name + suf)
                    try:
                        shutil.copy2(sc_path, sc_target)
                        os.chmod(sc_target, 0o666)
                    except OSError:
                        pass
            manifest.append(dict(id='lc:' + mid + ':' + image_path, source=row.get('source'),
                                 path=image_path, lc_path=image_path,
                                 staged='inputs/' + target.relative_to(inputs).as_posix(),
                                 source_hash=hashlib.sha256((mid + ':' + image_path).encode()).hexdigest(),
                                 image_source_hash=row.get('source_hash') or '',
                                 sha256=sha, size=sz, lc=True))
            continue
        data = bridge.lc_read(mid, image_path, max_bytes=max_bytes)
        if 'max_bytes' not in spec and len(data) >= max_bytes:
            raise ExecError(
                f'lc_file {image_path} 达到 lc_files 暂存上限({max_bytes // 1048576}MiB)，可能已被截断；'
                '请改用 run_adapter(..., lc_file=...) 或 lc_analyze 调用插件')
        if len(data) > MAX_INPUT_BYTES or total + len(data) > MAX_INPUT_BYTES:
            raise ExecError('授权输入总大小超限')
        total += len(data)
        target.write_bytes(data)
        manifest.append(dict(id='lc:' + mid + ':' + image_path, source=row.get('source'),
                             path=image_path, lc_path=image_path,
                             staged='inputs/' + target.relative_to(inputs).as_posix(),
                             source_hash=hashlib.sha256((mid + ':' + image_path).encode()).hexdigest(),
                             image_source_hash=row.get('source_hash') or '',
                             sha256=hashlib.sha256(data).hexdigest(), size=len(data), lc=True))
    if alias_flat:
        src_counts = {}
        for item in manifest:
            s = item.get('source') or ''
            src_counts[s] = src_counts.get(s, 0) + 1
        for item in manifest:
            # Always alias explicit lc_files and single-file sources; skip multi-file
            # directory sources so os.walk('inputs') never double-counts directory trees.
            if not item.get('lc') and src_counts.get(item.get('source') or '', 0) > 1:
                continue
            staged_rel = item.get('staged') or ''
            if not staged_rel.startswith('inputs/'):
                continue
            src_path = work / staged_rel
            flat_name = src_path.name
            if not flat_name or flat_name == 'manifest.json':
                continue
            flat_path = inputs / flat_name
            if not flat_path.exists() and src_path.is_file():
                has_wal = any(src_path.with_name(src_path.name + suf).is_file() for suf in ('-wal', '-shm'))
                try:
                    if has_wal:
                        shutil.copy2(src_path, flat_path)
                        for suf in ('-wal', '-shm'):
                            sc_src = src_path.with_name(src_path.name + suf)
                            sc_dst = flat_path.with_name(flat_path.name + suf)
                            if sc_src.is_file() and not sc_dst.exists():
                                shutil.copy2(sc_src, sc_dst)
                    else:
                        os.link(src_path, flat_path)
                except OSError:
                    try:
                        shutil.copy2(src_path, flat_path)
                    except OSError:
                        pass
    doc = dict(files=manifest, total_bytes=total)
    if scratch_dir is not None:
        sdir = Path(scratch_dir)
        sdir.mkdir(parents=True, exist_ok=True)
        linked = _attach_dir_link(work / 'scratch', sdir)
        doc['scratch'] = 'scratch' if linked else str(sdir)
    if mounted_roots:
        doc['mounted_roots'] = mounted_roots
    if image_indexes:
        doc['image_indexes'] = image_indexes
    if readonly_files:
        doc['readonly_files'] = readonly_files
    if prestudy:
        doc['prestudy'] = prestudy
    if meta_dir is not None and Path(meta_dir).is_dir():
        doc['meta_dir'] = str(Path(meta_dir))
    (inputs / 'manifest.json').write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding='utf-8')
    return manifest


_LOCAL_TOOL_DIRS_CACHE: list[str] | None = None


def _local_tool_path_dirs() -> list[str]:
    """Resolve and cache parent directories of all registered local_tools executables."""
    global _LOCAL_TOOL_DIRS_CACHE
    if _LOCAL_TOOL_DIRS_CACHE is not None:
        return _LOCAL_TOOL_DIRS_CACHE
    dirs: list[str] = []
    seen: set[str] = set()
    try:
        proj_root = Path(__file__).resolve().parents[1]
        tools_dir = proj_root / 'tools'
        if tools_dir.is_dir():
            s = str(tools_dir.resolve())
            seen.add(s.casefold())
            dirs.append(s)
        import pf_adapters
        lt = pf_adapters.local_tool_paths(proj_root) or {}
        for info in lt.values():
            raw = info.get('path') if isinstance(info, dict) else str(info or '')
            if not raw:
                continue
            p = Path(raw)
            if p.is_file():
                parent = str(p.parent.resolve())
                key = parent.casefold()
                if key not in seen:
                    seen.add(key)
                    dirs.append(parent)
    except Exception:
        pass
    _LOCAL_TOOL_DIRS_CACHE = dirs
    return dirs


def _env(extra=None):
    keep = ('PATH', 'SYSTEMROOT', 'WINDIR', 'COMSPEC', 'TEMP', 'TMP', 'HOME',
            'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'PATHEXT', 'COMSPEC')
    env = {k: os.environ[k] for k in keep if k in os.environ}
    # Inject all registered local_tools directories (hashcat, john, 7z, tshark, bkcrack, lovelycarve-cli, etc.)
    # after existing system PATH so Windows system utilities are never shadowed while shutil.which() works out of the box.
    tool_dirs = _local_tool_path_dirs()
    if tool_dirs:
        cur_path = env.get('PATH', '')
        cur_seen = {p.strip().casefold() for p in cur_path.split(os.pathsep) if p.strip()}
        add = [d for d in tool_dirs if d.casefold() not in cur_seen]
        if add:
            env['PATH'] = (cur_path + os.pathsep + os.pathsep.join(add)) if cur_path else os.pathsep.join(add)
    proj_tools = Path(__file__).resolve().parents[1] / 'tools'
    if proj_tools.is_dir():
        env['PF_TOOLS_DIR'] = str(proj_tools.resolve())
    env.update(PYTHONIOENCODING='utf-8', PYTHONUTF8='1')
    if extra:
        for k, v in extra.items():
            if v is not None:
                env[str(k)] = str(v)
    return env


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


def _read_cap(path, limit=MAX_STREAM):
    try:
        with Path(path).open('rb') as fh:
            data = fh.read(limit + 1)
    except OSError:
        return '', False
    truncated = len(data) > limit
    chunk = data[:limit]
    try:
        text = chunk.decode('utf-8')
    except UnicodeDecodeError as exc:
        if truncated and exc.reason == 'unexpected end of data' and exc.start >= len(chunk) - 3:
            try:
                text = chunk[:exc.start].decode('utf-8')
                return text, truncated
            except UnicodeDecodeError:
                pass
        try:
            text = chunk.decode('gbk')
        except UnicodeDecodeError:
            text = chunk.decode('utf-8', 'replace')
    return text, truncated


def _parse_result(work, stdout):
    rp = work / 'result.json'
    if not rp.is_file() and (work / 'work' / 'result.json').is_file():
        rp = work / 'work' / 'result.json'
    if rp.is_file():
        try:
            raw = rp.read_bytes()
            if len(raw) <= MAX_RESULT:
                return json.loads(raw.decode('utf-8-sig')), 'result.json'
        except (OSError, ValueError, UnicodeDecodeError):
            pass
    text = stdout.strip()
    if text:
        try:
            return json.loads(text), 'stdout-json'
        except (ValueError, RecursionError):
            pass
        # Tolerant fallback for scripts that print diagnostics before the final
        # answer object: only accept a standalone JSON object that explicitly
        # carries an answer field.
        for line in reversed(text.splitlines()):
            line = line.strip()
            if not (line.startswith('{') and line.endswith('}')):
                continue
            try:
                obj = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(obj, dict) and any(k in obj for k in ('answer', 'final_answer')):
                return obj, 'stdout-json'
        return text[:MAX_RESULT], 'stdout-text'
    return None, 'none'


def _outputs(work):
    result = []
    total = 0
    work = Path(work)
    for dp, dn, fn in os.walk(str(work), followlinks=False):
        rel_dp = Path(dp).relative_to(work).as_posix()
        if rel_dp == '.':
            dn[:] = sorted(d for d in dn if d not in ('inputs', 'scratch', 'receipts') and not _is_reparse_or_link(Path(dp) / d))
        else:
            dn[:] = sorted(d for d in dn if not _is_reparse_or_link(Path(dp) / d))
        for fname in sorted(fn):
            path = Path(dp) / fname
            if _is_reparse_or_link(path):
                continue
            try:
                rel = path.relative_to(work).as_posix()
                info = path.stat()
                if len(result) >= MAX_OUTPUT_FILES or total + info.st_size > MAX_OUTPUT_BYTES:
                    continue
                data = path.read_bytes()
                total += len(data)
                result.append(dict(path=rel, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
            except OSError:
                continue
    return result


def _win_job_create():
    """Create a Windows Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (returns (kernel, job) or (None, None))."""
    if os.name != 'nt':
        return None, None
    try:
        import ctypes as ct
        from ctypes import wintypes as wt

        class _Limits(ct.Structure):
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
            return None, None
        limits = _Limits()
        limits.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel.SetInformationJobObject(job, 9, ct.byref(limits), ct.sizeof(limits)):
            kernel.CloseHandle(job)
            return None, None
        return kernel, job
    except Exception:
        return None, None


def _win_job_spawn(argv, *, cwd, env, stdout, stderr, stdin=subprocess.DEVNULL):
    """Spawn a child process inside a Windows Job Object so every grandchild is killed on close."""
    no_win = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
    if os.name != 'nt':
        proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=stdin,
                                stdout=stdout, stderr=stderr, start_new_session=True)
        return proc, None, None
    kernel, job = _win_job_create()
    if job is None:
        proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=stdin,
                                stdout=stdout, stderr=stderr, creationflags=no_win)
        return proc, None, None
    proc = None
    try:
        import ctypes as ct
        from ctypes import wintypes as wt
        proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=stdin,
                                stdout=stdout, stderr=stderr,
                                creationflags=no_win | 0x4)  # CREATE_SUSPENDED
        resume = ct.WinDLL('ntdll').NtResumeProcess
        resume.argtypes = [wt.HANDLE]
        handle = wt.HANDLE(int(proc._handle))
        assigned = bool(kernel.AssignProcessToJobObject(job, handle))
        if resume(handle) != 0:
            raise OSError('NtResumeProcess failed')
        if not assigned:
            kernel.CloseHandle(job)
            return proc, None, None
        return proc, kernel, job
    except Exception:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
        try:
            kernel.TerminateJobObject(job, 1)
            kernel.CloseHandle(job)
        except Exception:
            pass
        proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=stdin,
                                stdout=stdout, stderr=stderr, creationflags=no_win)
        return proc, None, None


def _win_job_close(kernel, job, *, terminate=True):
    """Terminate all remaining descendant processes in the Job Object and close its handle."""
    if kernel is None or job is None:
        return
    if terminate:
        try:
            kernel.TerminateJobObject(job, 1)
        except Exception:
            pass
    try:
        kernel.CloseHandle(job)
    except Exception:
        pass


def run_process(command, work, *, timeout=DEFAULT_TIMEOUT, check=None, kind='python', source='', extra_env=None):
    """Run arbitrary Python/command in work; return bounded result metadata."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= MAX_TIMEOUT:
        raise ExecError(f'timeout 必须为 1..{MAX_TIMEOUT} 秒')
    check = check or (lambda: False)
    stdout_path = work.parent / 'stdout.txt'
    stderr_path = work.parent / 'stderr.txt'
    if kind == 'python':
        script = work.parent / 'runner.py'
        script.write_text(source, encoding='utf-8')
        argv = [sys.executable, '-B', '-X', 'utf8', str(script)]
        cwd = work
    else:
        argv = ([os.environ.get('COMSPEC', 'cmd.exe'), '/d', '/s', '/c', source]
                if os.name == 'nt' else ['/bin/sh', '-c', source])
        cwd = work
    started = time.monotonic()
    timed_out = False
    cancelled = False
    exit_code = None
    with stdout_path.open('wb') as out, stderr_path.open('wb') as err:
        proc, job_kernel, job_handle = _win_job_spawn(
            argv, cwd=cwd, env=_env(extra_env), stdout=out, stderr=err, stdin=subprocess.DEVNULL)
        try:
            while True:
                code = proc.poll()
                if code is not None:
                    exit_code = code
                    break
                if check():
                    cancelled = True
                    _win_job_close(job_kernel, job_handle, terminate=True)
                    job_kernel = job_handle = None
                    _kill(proc)
                    break
                if time.monotonic() - started > timeout:
                    timed_out = True
                    _win_job_close(job_kernel, job_handle, terminate=True)
                    job_kernel = job_handle = None
                    _kill(proc)
                    break
                time.sleep(.025)
        finally:
            # Always terminate any surviving grandchild processes (e.g., bf_worker.py / hashcat)
            # when the tool turn ends so no orphan process outlives the run!
            _win_job_close(job_kernel, job_handle, terminate=True)
            if proc.poll() is None:
                _kill(proc)
    stdout, out_cut = _read_cap(stdout_path)
    stderr, err_cut = _read_cap(stderr_path)
    if cancelled:
        raise ExecError('cancelled')
    result, origin = _parse_result(work, stdout)
    if result is None and kind == 'command':
        result = stdout[:MAX_RESULT]
        origin = 'stdout-text'
    try:
        result_digest = hashlib.sha256(_canon(result).encode('utf-8')).hexdigest()
    except (TypeError, ValueError):
        result = str(result)[:MAX_RESULT]
        result_digest = hashlib.sha256(_canon(result).encode('utf-8')).hexdigest()
    return dict(stdout=stdout, stderr=stderr, stdout_truncated=out_cut, stderr_truncated=err_cut,
                exit_code=exit_code, timed_out=timed_out, duration_s=round(time.monotonic()-started, 3),
                result=result, result_origin=origin, result_sha256=result_digest,
                outputs=_outputs(work), inputs=None, isolation='workdir')


def execute(bridge, ids, work, *, kind='python', code='', timeout=DEFAULT_TIMEOUT,
            check=None, fresh=False, lc_inputs=None, alias_flat=True,
            scratch_dir=None, mounted_roots=None, meta_dir=None, readonly_files=None,
            image_indexes=None, prestudy=None, vc_mount_log=None):
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    sdir = Path(scratch_dir) if scratch_dir else None
    scratch_before = _snapshot_dir(sdir) if sdir is not None else None
    manifest = stage_inputs(bridge, ids, work, fresh=fresh, lc_inputs=lc_inputs,
                            alias_flat=alias_flat, scratch_dir=sdir,
                            mounted_roots=mounted_roots, meta_dir=meta_dir,
                            readonly_files=readonly_files,
                            image_indexes=image_indexes, prestudy=prestudy)
    extra_env = {}
    if sdir is not None:
        extra_env['PF_SCRATCH_DIR'] = str(sdir.resolve())
    if meta_dir is not None:
        extra_env['PF_META_DIR'] = str(Path(meta_dir).resolve())
    if vc_mount_log is not None:
        extra_env['PF_VC_MOUNT_LOG'] = str(Path(vc_mount_log).resolve())
    result = run_process(code, work, timeout=timeout, check=check, kind=kind, source=code, extra_env=extra_env)
    result['inputs'] = manifest
    if sdir is not None:
        result['scratch_dir'] = str(sdir)
        result['scratch_before'] = scratch_before
        result['scratch_after'] = _snapshot_dir(sdir)
    return result

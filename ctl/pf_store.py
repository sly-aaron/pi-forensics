"""Local single-owner journal and cross-process resource permits (stdlib only)."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(',', ':'))


def digest(obj):
    return hashlib.sha256(encode(obj).encode('utf-8')).hexdigest()


def atomic(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name('.' + path.name + '.' + uuid.uuid4().hex)
    try:
        with tmp.open('x', encoding='utf-8') as f:
            f.write(encode(obj))
            f.flush()
            os.fsync(f.fileno())
        # On Windows a reader may briefly prevent a rename.
        for n in range(6):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if n == 5:
                    raise
                time.sleep(.01 * (n + 1))
    finally:
        tmp.unlink(missing_ok=True)


class Permit:
    """OS locks are automatically released even on hard process exit."""
    def __init__(self, path):
        self.path = Path(path)
        self.f = None

    def acquire(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        f = self.path.open('a+b')
        try:
            if os.name == 'nt':
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            return False
        self.f = f
        return True

    def release(self):
        if self.f:
            self.f.close()
            self.f = None

    def __enter__(self):
        if not self.acquire():
            raise RuntimeError('任务已有主控，拒绝重复启动: ' + str(self.path))
        return self

    def __exit__(self, *exc):
        self.release()


class Pool:
    """Acquire all permits or none; no worker holds a slot while cooling down."""
    def __init__(self, root):
        self.root = Path(root)

    def take(self, limits):
        held = []
        try:
            for resource, limit in sorted(limits.items()):
                for slot in range(limit):
                    token = Permit(self.root / f'{digest(resource)[:24]}.{slot}.lock')
                    if token.acquire():
                        held.append(token)
                        break
                else:
                    return None
            result, held = held, []
            return result
        finally:
            for token in held:
                token.release()

    def _model_state(self, key):
        # One atomic replacement publishes both the window and the deadline.
        path = self.root / (digest(key) + '.until')
        for attempt in range(5):
            try:
                state = json.loads(path.read_text(encoding='utf-8'))
                break
            except FileNotFoundError:
                return {'until': 0.0}
            except (PermissionError, OSError, ValueError):
                if attempt == 4:
                    return {'until': 0.0}
                time.sleep(0.01 * (attempt + 1))
        if not isinstance(state, dict):  # Legacy numeric deadline from defer().
            return {'until': float(state)}
        return state

    @contextmanager
    def _update_model(self, key):
        lock = Permit(self.root / (digest(key) + '.update'))
        for _ in range(100):
            if lock.acquire():
                try:
                    state = self._model_state(key)
                    before = state.copy()
                    yield state
                    if state != before:
                        atomic(self.root / (digest(key) + '.until'), state)
                    return
                finally:
                    lock.release()
            time.sleep(.01)
        raise RuntimeError('模型冷却状态写入超时')

    def cooldown(self, key):
        return self._model_state(key)['until']

    def defer(self, key, seconds):
        with self._update_model(key) as state:
            state['until'] = max(state['until'], time.time() + seconds)
            return state['until']

    def window(self, key: str, limit: int) -> int:
        """Effective width for this caller, independent of the cooldown gate."""
        return max(0, min(limit, self._model_state(key).get('window', limit)))

    def model_feedback(self, key: str, limit: int, outcome: str, retry_after: float = 0) -> None:
        if outcome not in ('ok', 'rate_limited', 'error'):
            raise ValueError('未知模型反馈: ' + str(outcome))
        if outcome == 'error' or limit <= 0:
            return
        with self._update_model(key) as state:
            now = time.time()
            width = min(limit, state.get('window', limit))
            if outcome == 'rate_limited':
                state['window'] = max(1, width // 2)
                delay = retry_after if retry_after > 0 else 1.0
                state['until'] = max(state['until'], now + delay)
            elif now >= state['until'] and width < limit:
                state['window'] = width + 1

    def take_model(self, key: str, limit: int) -> list | None:
        """Nonblocking admission; only the ordinary slot permit outlives this call."""
        gate = Permit(self.root / (digest(key) + '.update'))
        if limit <= 0 or not gate.acquire():
            return None
        try:
            state = self._model_state(key)
            if time.time() < state['until']:
                return None
            width = min(limit, state.get('window', limit))
            resource = 'model:' + key
            # A narrower window (or caller) does not revoke high-numbered slots.
            # Under the gate the live count can only decrease as requests finish.
            busy = 0
            prefix = digest(resource)[:24] + '.'
            # Unlike glob(), listdir propagates scan errors rather than admitting
            # against a potentially incomplete count.
            for name in os.listdir(self.root):
                if not name.startswith(prefix) or not name.endswith('.lock'):
                    continue
                probe = Permit(self.root / name)
                if probe.acquire():
                    probe.release()
                else:
                    busy += 1
                    if busy >= width:
                        return None
            return self.take({resource: width})
        finally:
            gate.release()


class Journal:
    """Only the event loop writes. Epoch + revision CAS rejects late or duplicate replies."""
    def __init__(self, root):
        self.root = Path(root)
        self.owner = Permit(self.root / 'owner.lock')
        self.epoch = uuid.uuid4().hex
        self._undo = None

    def __enter__(self):
        self.owner.__enter__()
        try:
            self.db = sqlite3.connect(self.root / 'state.sqlite3', timeout=5)
            self.db.executescript('''
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY, started REAL, state TEXT, config TEXT);
            CREATE TABLE IF NOT EXISTS current(qid TEXT PRIMARY KEY, revision INTEGER, row TEXT);
            CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, run TEXT, ts REAL, qid TEXT,
                revision INTEGER, kind TEXT, row TEXT, UNIQUE(qid,revision));
            ''')
            return self
        except BaseException:
            if hasattr(self, 'db'):
                self.db.close()
            self.owner.release()
            raise

    def __exit__(self, *exc):
        try:
            self.db.close()
        finally:
            self.owner.release()

    @contextmanager
    def batch(self):
        """Commit ready writes together. Never wait for a tool or model inside."""
        if self._undo is not None:
            raise RuntimeError('不允许嵌套写入批次')
        self._undo = {}
        try:
            with self.db:
                self.db.execute('BEGIN')
                yield self
        except BaseException:
            # Repeated saves need provisional revisions for CAS. Undo only the
            # metadata owned by save(), including keys absent before insertion.
            for row, original in self._undo.values():
                for field in ('revision', 'epoch', 'updated'):
                    if field in original:
                        row[field] = original[field]
                    else:
                        row.pop(field, None)
            raise
        finally:
            self._undo = None

    def _transaction(self):
        return self.batch() if self._undo is None else nullcontext()

    def start(self, config):
        with self._transaction():
            self.db.execute("UPDATE runs SET state='interrupted' WHERE state='running'")
            self.db.execute('INSERT INTO runs VALUES(?,?,?,?)',
                            (self.epoch, time.time(), 'running', encode(config)))

    def finish(self, state):
        with self._transaction():
            self.db.execute('UPDATE runs SET state=? WHERE id=?', (state, self.epoch))

    def load(self):
        return {qid: json.loads(row) for qid, row in self.db.execute('SELECT qid,row FROM current')}

    def save(self, row, kind, token):
        qid = row['qid']
        epoch, prev = token
        if epoch != self.epoch:
            raise RuntimeError('过期租约: ' + qid)
        new = dict(row, revision=prev + 1, epoch=epoch, updated=time.time())
        body = encode(new)
        with self._transaction():
            if not prev:
                result = self.db.execute('INSERT OR IGNORE INTO current VALUES(?,?,?)', (qid, 1, body))
            else:
                result = self.db.execute('UPDATE current SET revision=?,row=? WHERE qid=? AND revision=?',
                                         (prev + 1, body, qid, prev))
            if result.rowcount != 1:
                raise RuntimeError('重复或迟到的作业回执: ' + qid)
            self.db.execute('INSERT INTO events(run,ts,qid,revision,kind,row) VALUES(?,?,?,?,?,?)',
                            (epoch, new['updated'], qid, prev + 1, kind, body))
            if id(row) not in self._undo:
                original = {k: row[k] for k in ('revision', 'epoch', 'updated') if k in row}
                self._undo[id(row)] = (row, original)
            row.update(new)

    def replay(self):
        rows = {}
        for qid, revision, body in self.db.execute('SELECT qid,revision,row FROM events ORDER BY seq'):
            if rows.get(qid, {}).get('revision', 0) + 1 != revision:
                raise RuntimeError('事件序列断裂: ' + qid)
            rows[qid] = json.loads(body)
        return rows

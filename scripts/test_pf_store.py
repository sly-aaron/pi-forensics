"""Offline pool and journal tests. All locks and databases live in temporary directories."""
import multiprocessing
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ctl'))
from pf_store import Journal, Permit, Pool, atomic, digest


def _contend(root, ready, results, release):
    pool = Pool(root)
    with patch('pf_store.time.time', return_value=101):
        cooling = pool.take_model('shared', 4)
    ready.wait(timeout=20)
    with patch('pf_store.time.time', return_value=110):
        held = pool.take_model('shared', 4)
        pool.model_feedback('growth', 8, 'ok')
        results.put((cooling is None, held is not None))
    if not release.wait(timeout=20):
        raise TimeoutError('parent did not release contenders')
    for permit in held or []:
        permit.release()


class StoreTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.pool = Pool(self.root)

    def take(self, key, limit):
        tokens = self.pool.take_model(key, limit)
        self.assertIsInstance(tokens, list)
        self.assertEqual(len(tokens), 1)
        self.assertIsInstance(tokens[0], Permit)
        self.addCleanup(tokens[0].release)
        return tokens[0]

    @patch('pf_store.time.time')
    def test_shared_aimd_and_cooldown(self, clock):
        clock.return_value = 100
        other = Pool(self.root)
        self.assertEqual(self.pool.window('a', 8), 8)
        self.pool.model_feedback('a', 8, 'rate_limited', 7.5)
        self.assertEqual(other.window('a', 8), 4)
        self.assertEqual(other.cooldown('a'), 107.5)
        self.assertIsNone(other.take_model('a', 8))
        self.take('b', 1)
        clock.return_value = 102
        other.model_feedback('a', 8, 'ok')
        self.assertEqual(self.pool.window('a', 8), 4)
        other.model_feedback('a', 8, 'rate_limited', 1)
        self.assertEqual(self.pool.cooldown('a'), 107.5)
        self.assertEqual(self.pool.window('a', 8), 2)
        clock.return_value = 107.5
        self.take('a', 8).release()
        other.model_feedback('a', 8, 'error')
        self.assertEqual(self.pool.window('a', 8), 2)
        other.model_feedback('a', 8, 'ok')
        self.assertEqual(self.pool.window('a', 8), 3)
        for _ in range(8):
            self.pool.model_feedback('a', 4, 'ok')
        self.assertEqual(other.window('a', 8), 4)
        self.assertEqual(other.window('a', 1), 1)
        self.assertIsNone(other.take_model('a', 0))
        with self.assertRaises(ValueError):
            other.model_feedback('a', 8, 'invalid')

    @patch('pf_store.time.time', return_value=100)
    def test_legacy_deadline_and_minimum_window(self, clock):
        atomic(self.root / (digest('a') + '.until'), 102.0)
        self.assertIsNone(self.pool.take_model('a', 3))
        self.assertEqual(self.pool.defer('a', 1), 102.0)
        clock.return_value = 103
        self.pool.model_feedback('a', 1, 'rate_limited')
        self.assertGreater(self.pool.cooldown('a'), 103)
        self.assertEqual(self.pool.window('a', 4), 1)
        self.assertIsNone(self.pool.take_model('a', 4))
        self.pool.defer('a', 60)
        self.assertEqual(self.pool.window('a', 4), 1)
        clock.return_value = self.pool.cooldown('a')
        self.take('a', 4)
        self.assertIsNone(self.pool.take({'model:a': 1}))

    @patch('pf_store.time.time')
    def test_shrink_counts_high_slots_and_smaller_callers(self, clock):
        clock.return_value = 100
        held = [self.take('a', 6) for _ in range(6)]
        self.pool.model_feedback('a', 6, 'rate_limited', 2)
        for token in held[:3]:
            token.release()
        clock.return_value = 103
        self.assertIsNone(self.pool.take_model('a', 6))
        held[3].release()
        self.assertIsNone(self.pool.take_model('a', 2))
        self.take('a', 6)
        self.assertIsNone(self.pool.take_model('a', 6))
        held[4].release()
        self.take('a', 6)
        self.assertIsNone(self.pool.take_model('a', 6))

    def test_process_race_with_high_slot_and_concurrent_feedback(self):
        slots = [self.take('shared', 4) for _ in range(4)]
        with patch('pf_store.time.time', return_value=100):
            self.pool.model_feedback('shared', 4, 'rate_limited', 5)
            self.pool.model_feedback('growth', 2, 'rate_limited', 5)
        for token in slots[:3]:
            token.release()
        # Width two, but slot three is still live. Exactly one child can enter.
        ctx = multiprocessing.get_context('spawn')
        ready, results, release = ctx.Barrier(4), ctx.Queue(), ctx.Event()
        children = []
        try:
            for _ in range(4):
                child = ctx.Process(target=_contend, args=(self.root, ready, results, release))
                child.start()
                children.append(child)
            reports = [results.get(timeout=30) for _ in children]
            self.assertTrue(all(blocked for blocked, _ in reports))
            self.assertEqual(sum(admitted for _, admitted in reports), 1)
            self.assertIsNone(self.pool.take_model('shared', 4))
            self.assertEqual(self.pool.window('growth', 8), 5)
        finally:
            release.set()
            for child in children:
                child.join(5)
                if child.is_alive():
                    child.kill()
                    child.join()
            results.close()
        self.assertTrue(all(child.exitcode == 0 for child in children))
        self.take('shared', 4)
        self.assertIsNone(self.pool.take_model('shared', 4))

    def test_batch_single_commit_and_standalone_save(self):
        with Journal(self.root) as journal, closing(sqlite3.connect(self.root / 'state.sqlite3')) as reader:
            journal.start({})
            row = {'qid': 'a'}
            journal.save(row, 'first', (journal.epoch, 0))
            count = lambda: reader.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            self.assertEqual(count(), 1)
            trace = []
            journal.db.set_trace_callback(trace.append)
            with journal.batch():
                journal.save(row, 'second', (journal.epoch, 1))
                journal.save(row, 'third', (journal.epoch, row['revision']))
                journal.save({'qid': 'b'}, 'new', (journal.epoch, 0))
                self.assertEqual(count(), 1)
            self.assertEqual(trace.count('COMMIT'), 1)
            self.assertEqual(count(), 4)
            self.assertEqual(row['revision'], 3)
            self.assertEqual(journal.load(), journal.replay())
            journal.finish('done')

    def test_commit_failure_rolls_back_provisional_revision(self):
        def deny_commit(action, arg, *_):
            if action == sqlite3.SQLITE_TRANSACTION and arg == 'COMMIT':
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        with Journal(self.root) as journal:
            row = {'qid': 'a', 'revision': 0, 'epoch': 'previous'}
            journal.db.set_authorizer(deny_commit)
            with self.assertRaises(sqlite3.DatabaseError):
                with journal.batch():
                    journal.save(row, 'first', (journal.epoch, 0))
                    self.assertEqual(row['revision'], 1)
            journal.db.set_authorizer(None)
            self.assertEqual(row, {'qid': 'a', 'revision': 0, 'epoch': 'previous'})
            self.assertEqual(journal.load(), {})
            self.assertEqual(journal.replay(), {})
            journal.save(row, 'retry', (journal.epoch, 0))
            self.assertEqual(journal.load(), {'a': row})

    def test_batch_rollback_restores_caller_metadata_and_cas(self):
        with Journal(self.root) as journal:
            a, b = {'qid': 'a'}, {'qid': 'b'}
            journal.save(a, 'first', (journal.epoch, 0))
            original = a.copy()
            with self.assertRaises(RuntimeError):
                with journal.batch():
                    journal.save(a, 'second', (journal.epoch, 1))
                    journal.save(a, 'third', (journal.epoch, 2))
                    journal.save(b, 'new', (journal.epoch, 0))
                    journal.save(a, 'duplicate', (journal.epoch, 1))
            self.assertEqual(a, original)
            self.assertEqual(b, {'qid': 'b'})
            self.assertEqual(journal.load(), {'a': original})
            self.assertEqual(journal.load(), journal.replay())
            with self.assertRaises(KeyboardInterrupt):
                with journal.batch():
                    journal.save(b, 'new', (journal.epoch, 0))
                    raise KeyboardInterrupt
            self.assertEqual(b, {'qid': 'b'})
            journal.save(a, 'retry', (journal.epoch, 1))
            with self.assertRaises(RuntimeError):
                journal.save(a, 'stale', ('expired', 2))
            self.assertEqual(journal.replay(), {'a': a})


if __name__ == '__main__':
    unittest.main(verbosity=2)

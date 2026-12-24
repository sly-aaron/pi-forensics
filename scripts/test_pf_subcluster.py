"""Unit tests for two-level block/sub-cluster scheduling, intra-group eject,
LC 1.7 incompleteResult/OCR fallback, and calibrated mid-confidence gates.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'ctl'))

import lc_bridge
import pf_policy
import pf_reason
import pf_runtime
import pf_subcluster


class SubclusterClassifierTests(unittest.TestCase):
    def test_multi_carrier_block_orders_host_before_encrypted_carriers(self):
        root_blocks = {
            'B1': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6', 'Q7', 'Q8', 'Q9'],
            'B5': ['Q59', 'Q60', 'Q61', 'Q62', 'Q63', 'Q64', 'Q65', 'Q66'],
        }
        specs = {
            'Q1': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '导致计算机自动关机的自启服务执行哪个脚本？'},
            'Q2': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '伪装成系统更新的自启服务单元文件中 After 原值？'},
            'Q3': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '找出解锁苹果备份的口令（8位数字）。'},
            'Q4': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '恢复 U 盘中被删除的技术方案文件，需先解开 U 盘 BitLocker 加密分区。'},
            'Q5': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '苹果备份中配置的 iCloud 账户邮箱是什么？'},
            'Q6': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '华为备份清单记录的备份时间是什么？'},
            'Q7': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '从 VeraCrypt 隐藏卷的回收站恢复文件。'},
            'Q8': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '维克日记中记录清理痕迹的日期是什么？'},
            'Q9': {'media_ids': ['b1_pc', 'b1_usb', 'b1_huawei'], 'text': '找出外层卷中的加密 RAR 口令。'},
            'Q59': {'media_ids': ['b5_srv', 'b5_video'], 'text': '比对附件《线索视频.mp4》的画面确定服务器目标成片。'},
            'Q60': {'media_ids': ['b5_srv', 'b5_video'], 'text': '第1题目标成片生成任务的本地工作台登录账号是什么？'},
            'Q61': {'media_ids': ['b5_srv', 'b5_video'], 'text': '目标成片首次通过分享链接被下载的最早时间是多少？'},
            'Q62': {'media_ids': ['b5_srv', 'b5_video'], 'text': '目标成片关联的分享链接是什么？'},
            'Q63': {'media_ids': ['b5_srv', 'b5_video'], 'text': '/etc/fstab 中挂载到 /opt/vsynth 的卷名称？'},
            'Q64': {'media_ids': ['b5_srv', 'b5_video'], 'text': '服务器上 nginx 站点 server_name 配置的域名是什么？'},
            'Q65': {'media_ids': ['b5_srv', 'b5_video'], 'text': 'MySQL 数据库 wms 的出库单表 outbound_order 某函数计算结果？'},
            'Q66': {'media_ids': ['b5_srv', 'b5_video'], 'text': '通过 SSH 密码方式登录成功多少次？'},
        }
        q_info, ordered = pf_subcluster.classify_block_subclusters(root_blocks, specs, {})
        # B1: Tier-0 host (Q1, Q2, Q3, Q8) must precede Tier-1 (Q5, Q6, Q9) and Tier-2 (Q4 usb, Q7 vc_hidden)
        self.assertEqual(q_info['Q1']['tier'], 0)
        self.assertEqual(q_info['Q3']['tier'], 0)
        self.assertEqual(q_info['Q3']['carrier'], 'host')
        self.assertEqual(q_info['Q5']['tier'], 1)
        self.assertEqual(q_info['Q5']['cluster'], 'B1:ios_backup')
        self.assertEqual(q_info['Q6']['cluster'], 'B1:android_huawei')
        self.assertEqual(q_info['Q4']['tier'], 2)
        self.assertEqual(q_info['Q7']['tier'], 2)
        self.assertEqual(ordered['B1'][:4], ['Q1', 'Q2', 'Q3', 'Q8'])
        self.assertEqual(set(ordered['B1'][-2:]), {'Q4', 'Q7'})
        # B5: Tier-0 independent server ops/DB (Q63..Q66) precede Tier-1 video chain (Q59..Q62),
        # and MySQL Q65 is NOT misclassified as reverse!
        self.assertFalse(q_info['Q65']['solo'])
        self.assertEqual(q_info['Q65']['topic'], 'app_db')
        self.assertEqual(ordered['B5'][:4], ['Q63', 'Q64', 'Q65', 'Q66'])
        self.assertEqual(ordered['B5'][4:], ['Q59', 'Q60', 'Q61', 'Q62'])

    def test_work_steal_prefers_lowest_tier_non_colliding_cluster(self):
        q_info = {
            'Q1': {'cluster': 'B1:host:sys_ops', 'tier': 0},
            'Q2': {'cluster': 'B1:host:app_db', 'tier': 0},
            'Q3': {'cluster': 'B1:host:app_db', 'tier': 0},
            'Q4': {'cluster': 'B1:host:app_db', 'tier': 0},
            'Q5': {'cluster': 'B1:android_huawei', 'tier': 1},
            'Q6': {'cluster': 'B1:usb', 'tier': 2},
            'Q7': {'cluster': 'B1:usb', 'tier': 2},
        }
        pool = ['Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6', 'Q7']
        chosen, clusters, min_tier = pf_subcluster.select_work_steal_batch(
            pool, take_n=3, active_clusters={'B1:host:sys_ops'}, q_info=q_info
        )
        self.assertEqual(min_tier, 0)
        self.assertEqual(chosen, ['Q2', 'Q3', 'Q4'])
        self.assertEqual(clusters, ['B1:host:app_db'])
        # Should NOT pull Tier-2 usb when Tier-0/1 exist
        chosen2, clusters2, _ = pf_subcluster.select_work_steal_batch(
            ['Q5', 'Q6', 'Q7'], take_n=2, active_clusters=set(), q_info=q_info
        )
        self.assertEqual(chosen2, ['Q5'])
        self.assertEqual(clusters2, ['B1:android_huawei'])


class SubclusterGroupingAndEjectTests(unittest.TestCase):
    def test_same_subcluster_grouping_and_isolation(self):
        rt = object.__new__(pf_runtime.Runtime)
        rt.group_size = 3
        rt.block_sessions = True
        rt.specs = {
            q: {'evidence_mode': 'free', 'media_ids': ['m1'], 'deps': []}
            for q in ('Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6')
        }
        rt.rows = {
            q: {'qid': q, 'role': 'solve', 'status': 'pending', 'turn': 0, 'reopen_count': 0}
            for q in ('Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6')
        }
        rt.rows['Q5']['_group_isolated'] = True
        rt.expert_routing = {}
        rt.sessions = None
        rt.question_subblock = {q: 'B1' for q in rt.specs}
        rt.question_root_block = {q: 'B1' for q in rt.specs}
        rt.subblocks = {'B1': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6']}
        rt.root_blocks = {'B1': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5', 'Q6']}
        rt.question_subcluster = {
            'Q1': {'cluster': 'B1:host:sys_ops', 'tier': 0, 'solo': False},
            'Q2': {'cluster': 'B1:usb', 'tier': 2, 'solo': False},
            'Q3': {'cluster': 'B1:host:sys_ops', 'tier': 0, 'solo': False},
            'Q4': {'cluster': 'B1:host:reverse', 'tier': 1, 'solo': True},
            'Q5': {'cluster': 'B1:host:sys_ops', 'tier': 0, 'solo': False},
            'Q6': {'cluster': 'B1:host:sys_ops', 'tier': 0, 'solo': False},
        }
        rt.active_questions = set()
        rt.running = {}
        rt._group_member_owner = {}
        rt._group_lock = threading.Lock()

        # Q1 skips Q2 (different cluster), Q4 (solo), Q5 (_group_isolated), and groups with Q3 & Q6!
        grp = rt._ensure_solve_group(rt.rows['Q1'])
        self.assertEqual(grp, ['Q1', 'Q3', 'Q6'])
        # Q4 (solo) runs alone
        self.assertEqual(rt._ensure_solve_group(rt.rows['Q4']), ['Q4'])
        # Q5 (_group_isolated) runs alone
        self.assertEqual(rt._ensure_solve_group(rt.rows['Q5']), ['Q5'])

    def test_intra_group_defer_ejects_leader_and_accepts_siblings(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            raw_p = tdp / 'raw1.json'
            raw_bytes = json.dumps({
                'result_origin': 'result.json',
                'result': {'answers': {'Q2': 'ans2', 'Q3': 'ans3'}},
                'inputs': [{'id': 'm1'}],
            }).encode('utf-8')
            raw_p.write_bytes(raw_bytes)
            card = {
                'call_id': 'c1', 'tool': 'run_python', 'status': 'ok',
                'raw_ref': str(raw_p), 'sha256': hashlib.sha256(raw_bytes).hexdigest(),
                'summary': 'ok', 'media_ids': ['m1'], 'args': {'files': ['m1']},
            }
            rt = object.__new__(pf_runtime.Runtime)
            rt.run_dir = tdp
            rt.group_size = 3
            rt.block_sessions = True
            rt.fast_sweep_tools = 10
            rt.reopen_limit = 1
            rt.verify_mode = 'tiered'
            rt.mode = 'all'
            rt.resolved_schedule = 'solve_first'
            rt.harvestfile = tdp / 'harvest.flag'
            rt.sessions = None
            rt.started = 0.0
            rt.active_questions = {'Q1'}
            rt.admitted = set()
            rt.q_tokens = {'Q1': 100, 'Q2': 0, 'Q3': 0}
            rt.counters = dict(
                candidates=0, group_batch_solved=0, first_candidate_s=None,
                tiered_fast_l2=0, replans=0, group_hard_ejects=0, pass1_deferred=0,
            )
            rt._group_lock = threading.Lock()
            rt._group_member_owner = {'Q2': 'Q1', 'Q3': 'Q1'}
            rt.specs = {
                q: {'qid': q, 'evidence_mode': 'free', 'media_ids': ['m1'], 'deps': [], 'text': f'Ask {q}', 'intent': {}}
                for q in ('Q1', 'Q2', 'Q3')
            }
            rt.rows = {
                'Q1': {'qid': 'Q1', 'role': 'solve', 'status': 'solving', 'turn': 4, 'reopen_count': 0,
                       'receipts': {'solve': [card], 'verify': []}, '_group_qids': ['Q1', 'Q2', 'Q3'], 'ledgers': {}},
                'Q2': {'qid': 'Q2', 'role': 'solve', 'status': 'pending', 'turn': 0, 'reopen_count': 0,
                       'receipts': {'solve': [], 'verify': []}, 'ledgers': {}},
                'Q3': {'qid': 'Q3', 'role': 'solve', 'status': 'pending', 'turn': 0, 'reopen_count': 0,
                       'receipts': {'solve': [], 'verify': []}, 'ledgers': {}},
            }
            rt.done = lambda rr: rr.get('status') in ('verified', 'verified_light', 'blocked', 'insufficient', 'conflict')
            rt._pre_submit_format_issue = lambda sp, ans: ''
            rt._can_tiered_fast_l2 = lambda mr: None
            rt._harvest_partial_clues_to_shared_facts = lambda r, note='': None
            rt._record_block_pitfall = lambda r, note='': None
            rt._restore_solve_backup = lambda r, note='': None
            rt.save = lambda r, ev: None

            action = {
                'answers': {
                    'Q2': {'answer': 'ans2', 'confidence': 0.58, 'reason': 'mid_conf_valid'},
                    'Q3': {'answer': 'ans3', 'confidence': 0.95, 'reason': 'high_conf'},
                },
                'defer': ['Q1'],
                'evidence': ['c1'],
            }
            book = pf_policy.ledger(rt.rows['Q1'])
            res = rt._accept_group_answers(rt.rows['Q1'], action, {'c1': card}, book)
            self.assertEqual(res, 'checkpoint')
            # Q2 at 0.58 confidence MUST enter drafted (not dropped as skip_low_conf!)
            self.assertEqual(rt.rows['Q2']['status'], 'drafted')
            self.assertEqual(rt.rows['Q3']['status'], 'drafted')
            self.assertEqual(rt.rows['Q1']['status'], 'blocked')
            self.assertEqual(rt.rows['Q1']['reason'], 'pass1_deferred_hard')
            self.assertTrue(rt.rows['Q1'].get('_group_isolated'))
            self.assertEqual(rt.counters['group_hard_ejects'], 1)

    def test_reopen_brief_attaches_fresh_shared_facts(self):
        rt = object.__new__(pf_runtime.Runtime)
        rt._verify_source_hints = lambda r: {'sources': ['b1_pc'], 'note': 'x'}
        rt._reopen_hint_for = lambda st, rsn: 'retry'
        rt._shared_scratch_facts = lambda q, role: {'ios_backup_password': '20200725'}
        brief = rt._build_reopen_brief({'qid': 'Q14', 'receipts': {'solve': []}, 'solve': {}}, 'blocked', 'pass1_deferred_hard')
        self.assertEqual(brief.get('shared_facts_available'), {'ios_backup_password': '20200725'})


class LCBridgeAndConfidenceGateTests(unittest.TestCase):
    def test_sqlite_query_allows_incomplete_result_exit_code_2(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'fake.e01'
            img.write_bytes(b'fake')
            lc = object.__new__(lc_bridge.LCBackend)
            lc.image = str(img)
            lc._exe = Path('lovelycarve-cli.exe')
            lc._v17 = True
            lc._session = str(Path(td) / 'case')
            lc._session_failed = False
            lc._version = None
            lc._lock = threading.RLock()
            lc._list_cache = {}
            lc._read_cache = {}
            lc._read_cache_bytes = 0
            lc.cancel = None
            lc.resolve = lambda p: p
            lc._ensure_session = lambda: None
            lc._assert_not_cancelled = lambda: None

            fake_proc = subprocess.CompletedProcess(
                args=['lovelycarve-cli'],
                returncode=2,
                stdout=b'{"columns":["id","val"],"rows":[[1,"short..."]]}',
                stderr=b'{"warning":{"code":"incompleteResult","details":{"fields":{"shortenedCells":true}}}}',
            )
            with mock.patch.object(lc_bridge.subprocess, 'run', return_value=fake_proc):
                res = lc.sqlite_query('/part:1/app.db', 'select * from t')
            self.assertEqual(res['rows'], [[1, 'short...']])

            # OCR disabled returns actionable view_image fallback guidance
            ocr_err = subprocess.CompletedProcess(
                args=['lovelycarve-cli'],
                returncode=1,
                stdout=b'',
                stderr='{"error":{"code":"internal","message":"文字识别（OCR）未启用：请用 just build-full 构建"}}'.encode('utf-8'),
            )
            with mock.patch.object(lc_bridge.subprocess, 'run', return_value=ocr_err):
                with self.assertRaises(lc_bridge.LCError) as ctx:
                    lc.ocr('/part:1/pic.png')
            self.assertIn('view_image', str(ctx.exception))

    def test_pf_reason_decide_promotes_058_solve_with_090_verify(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            raw_s = tdp / 'rs.json'
            raw_sb = json.dumps({'result_origin': 'result.json', 'result': {'answer': '20200725'}, 'inputs': [{'id': 'm1'}], 'tag': 's'}).encode('utf-8')
            raw_s.write_bytes(raw_sb)
            raw_v = tdp / 'rv.json'
            raw_vb = json.dumps({'result_origin': 'result.json', 'result': {'answer': '20200725'}, 'inputs': [{'id': 'm1'}], 'tag': 'v'}).encode('utf-8')
            raw_v.write_bytes(raw_vb)
            rec_s = {'call_id': 'c1', 'role': 'solve', 'tool': 'run_python', 'status': 'ok', 'locator': 'run_python', 'raw_ref': str(raw_s),
                     'sha256': hashlib.sha256(raw_sb).hexdigest(), 'source_sha256': 'a' * 64, 'media_id': 'm1', 'media_ids': ['m1'], 'args': {'files': ['m1']}}
            rec_v = {'call_id': 'c2', 'role': 'verify', 'tool': 'run_python', 'status': 'ok', 'locator': 'run_python', 'raw_ref': str(raw_v),
                     'sha256': hashlib.sha256(raw_vb).hexdigest(), 'source_sha256': 'a' * 64, 'media_id': 'm1', 'media_ids': ['m1'], 'args': {'files': ['m1']}}
            spec = {'qid': 'Q4', 'evidence_mode': 'free', 'media_ids': ['m1'], 'question_type': 'fill_blank'}
            solve = {'answer': '20200725', 'confidence': 0.58, 'evidence': ['c1'], 'artifact': {}, 'alternatives': [], 'reason': 's'}
            verify = {'answer': '20200725', 'confidence': 0.90, 'evidence': ['c2'], 'artifact': {}, 'alternatives': [], 'reason': 'v'}
            dec = pf_reason.decide(spec, solve, verify, [rec_s], [rec_v])
            self.assertEqual(dec['status'], 'verified_light')


if __name__ == '__main__':
    unittest.main(verbosity=2)

"""Offline tests for P0/P1/P2: session-experts, persistent RPC, tool gateway.

Run with python -I -B -X utf8 scripts/test_pf_concurrency.py. Never invokes a
real model or external network; the fake RPC CLI speaks Pi's JSONL protocol.
"""
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CTL = ROOT / 'ctl'
sys.path.insert(0, str(CTL))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pf_experts
import pf_reason
import pf_rpc
import pf_runtime as rt
import pf_tool_gateway
from pf_session import SessionError
from test_pf_runtime import fixture, Model, atomic


# ---------------------------------------------------------------------------
# Fake Pi RPC CLI (speaks the subset of Pi RPC mode used by PiRpcSession)
# ---------------------------------------------------------------------------
def fake_rpc_cli():
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stdin.reconfigure(encoding='utf-8')

    def send(obj):
        sys.stdout.write(json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\n')
        sys.stdout.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
        except ValueError:
            continue
        kind = cmd.get('type')
        if kind == 'new_session':
            send({'id': cmd.get('id'), 'type': 'response', 'command': 'new_session',
                  'success': True, 'data': {'cancelled': False}})
            continue
        if kind == 'abort':
            send({'type': 'response', 'command': 'abort', 'success': True})
            continue
        if kind != 'prompt':
            continue
        req = cmd.get('id')
        msg = str(cmd.get('message') or '')
        send({'id': req, 'type': 'response', 'command': 'prompt', 'success': True,
              'data': {'disposition': 'started'}})
        if msg == 'hang':
            time.sleep(30)
            continue
        if msg == 'rate':
            send({'type': 'message_end', 'message': {
                'role': 'assistant', 'content': [{'type': 'text', 'text': '{}'}],
                'stopReason': 'error', 'errorMessage': 'HTTP 429 Too Many Requests'}})
            send({'type': 'agent_settled', 'aborted': False})
            continue
        if msg == 'toolcall':
            send({'type': 'tool_execution_start', 'toolCallId': 't1', 'toolName': 'forensics', 'args': {}})
            send({'type': 'tool_execution_end', 'toolCallId': 't1', 'toolName': 'forensics',
                  'result': {'content': []}, 'isError': False, 'durationMs': 2})
        action = {'echo': msg}
        usage = {'input': 10, 'output': 2, 'cacheRead': 0, 'cacheWrite': 0,
                 'totalTokens': 12}
        message = {'role': 'assistant',
                   'content': [{'type': 'text', 'text': json.dumps(action, ensure_ascii=False)}],
                   'usage': usage, 'model': 'fake-model', 'provider': 'fake',
                   'stopReason': 'stop'}
        send({'type': 'turn_start'})
        send({'type': 'message_update', 'usage': usage,
              'assistantMessageEvent': {'type': 'text_delta', 'delta': 'x'}})
        send({'type': 'message_end', 'message': message})
        send({'type': 'turn_end', 'message': message, 'toolResults': []})
        send({'type': 'agent_end', 'messages': [message]})
        send({'type': 'agent_settled', 'aborted': False})
    return 0


class FakeRpcSession(pf_rpc.PiRpcSession):
    def _command(self):
        return [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--fake-rpc']


class RpcSessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def make(self, mode='step', **kw):
        return FakeRpcSession(sys.executable, 'fake-model', 'fake-provider',
                              cwd=self.base / ('work-' + mode), session_id='s-test',
                              mode=mode, **kw)

    def test_command_flags_and_env(self):
        step = pf_rpc.PiRpcSession(sys.executable, 'm', 'p', mode='step')
        cmd = step._command()
        self.assertEqual(cmd[1:3], ['--mode', 'rpc'])
        self.assertIn('--no-session', cmd)
        self.assertIn('--no-tools', cmd)
        self.assertIn('--offline', cmd)
        self.assertNotIn('-e', cmd)
        tools = pf_rpc.PiRpcSession(sys.executable, 'm', 'p', mode='tools',
                                    extension=str(CTL / 'pi_forensics_extension.ts'),
                                    gateway_url='http://127.0.0.1:1', gateway_token='tok',
                                    session_id='s1')
        tcmd = tools._command()
        self.assertIn('--no-builtin-tools', tcmd)
        self.assertNotIn('--no-tools', tcmd)
        self.assertIn('-e', tcmd)
        env = tools._env(self.base / 'meta')
        self.assertEqual(env['PF_TOOL_GATEWAY_URL'], 'http://127.0.0.1:1')
        self.assertEqual(env['PF_TOOL_GATEWAY_TOKEN'], 'tok')
        self.assertEqual(env['PF_SESSION_ID'], 's1')

    def test_persistent_process_reuses_pid_and_parses_events(self):
        s = self.make('step')
        try:
            r1 = s.run('first', timeout=5, cancelled=lambda: False)
            pid = s.pid
            self.assertEqual(r1['action'], {'echo': 'first'})
            self.assertEqual(r1['usage']['input'], 10)
            self.assertEqual(r1['usage']['output'], 2)
            self.assertEqual(r1['model_turns'], 1)
            self.assertTrue(s.alive)
            r2 = s.run('second', timeout=5, cancelled=lambda: False)
            self.assertEqual(r2['action'], {'echo': 'second'})
            self.assertEqual(s.pid, pid, 'persistent process must be reused')
        finally:
            s.close()
        self.assertFalse(s.alive)

    def test_timeout_cancels_and_kills_process(self):
        s = self.make('step')
        started = time.monotonic()
        with self.assertRaises(SessionError) as ctx:
            s.run('hang', timeout=0.25, cancelled=lambda: False)
        self.assertEqual(ctx.exception.code, 'timeout')
        self.assertLess(time.monotonic() - started, 3)
        self.assertFalse(s.alive)

    def test_step_rejects_tool_events_tools_mode_accepts(self):
        step = self.make('step')
        try:
            with self.assertRaises(SessionError) as ctx:
                step.run('toolcall', timeout=5, cancelled=lambda: False)
            self.assertEqual(ctx.exception.code, 'invalid_result')
        finally:
            step.close()
        tools = self.make('tools')
        try:
            out = tools.run('toolcall', timeout=5, cancelled=lambda: False)
            self.assertEqual(out['action'], {'echo': 'toolcall'})
            self.assertEqual(len(out['tool_events']), 1)
            self.assertEqual(out['tool_events'][0]['toolName'], 'forensics')
        finally:
            tools.close()

    def test_rate_limit_event(self):
        s = self.make('step')
        try:
            with self.assertRaises(SessionError) as ctx:
                s.run('rate', timeout=5, cancelled=lambda: False)
            self.assertEqual(ctx.exception.code, 'rate_limited')
        finally:
            s.close()


# ---------------------------------------------------------------------------
# Runtime helpers
# ---------------------------------------------------------------------------
def independent_fixture(base, count=3):
    """Fixture whose questions have no dependencies (for window tests)."""
    task, media = fixture(base, count)
    atomic(task / 'question-specs.json', {
        f'Q{i}': {'answer_type': 'size'} for i in range(1, count + 1)})
    return task, media


class P0SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def test_session_binding_profiles_routing_and_manifest(self):
        task, media = fixture(self.base, 1)
        seen = []

        class M(Model):
            def run(self, text, directory, timeout, cancelled):
                seen.append(json.loads(text.splitlines()[-1]))
                return super().run(text, directory, timeout, cancelled)

        out = rt.Runtime(task, media, M(), model_key='fake', pool_root=self.base / 'pool',
                         questions=['Q1']).run()
        self.assertEqual(out['verified'], 1)
        self.assertTrue(all(p['control']['session']['session_id'] for p in seen))
        self.assertTrue(all(p['control']['session']['expert_id'] for p in seen))
        self.assertTrue(all(p['control']['session']['verify_profile'] for p in seen))
        self.assertTrue(all(p['control']['session']['budget']['hard_cost'] > 0 for p in seen))
        run_dir = task / 'runtime' / 'runs' / out['run_id']
        routing = json.loads((run_dir / 'session-routing.json').read_text(encoding='utf-8'))
        self.assertEqual(routing['schema'], 'pf-session-routing-v1')
        self.assertEqual(routing['sessions']['Q1']['solve']['advisory'], True)
        self.assertIn('budget_profile', routing['sessions']['Q1']['solve'])
        self.assertEqual(routing['sessions']['Q1']['solve']['verify_profile'],
                         routing['sessions']['Q1']['verify']['verify_profile'])
        manifest = json.loads((run_dir / 'manifest.json').read_text(encoding='utf-8'))
        self.assertEqual(manifest['session_policy']['mode'], 'legacy')
        self.assertIn('sessions', manifest)
        self.assertIn('Q1', manifest['sessions'])
        self.assertEqual(out['metrics']['sessions_created'], 2)
        self.assertGreaterEqual(out['metrics']['sessions_active_peak'], 1)
        self.assertIn('Q1', out['sessions'][0]['qid'] if out['sessions'] else '')
        self.assertEqual({s['role'] for s in out['sessions']}, {'solve', 'verify'})

    def test_question_window_serializes_question_admission(self):
        task, media = independent_fixture(self.base, 3)
        order = []

        class M(Model):
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                order.append(p['spec']['qid'])
                return super().run(text, directory, timeout, cancelled)

        out = rt.Runtime(task, media, M(), model_key='fake', pool_root=self.base / 'pool',
                         workers=1, model_slots=1, question_window=1).run()
        self.assertEqual(out['verified'], 3)
        grouped = []
        for q in order:
            if not grouped or grouped[-1] != q:
                grouped.append(q)
        # Once a question starts it must complete before the next enters the
        # single-question window; no interleaving A-B-A.
        self.assertEqual(len(grouped), len(set(grouped)), order)
        self.assertEqual(set(grouped), {'Q1', 'Q2', 'Q3'})

    def test_session_slots_and_reserved_verify_slots(self):
        task, media = independent_fixture(self.base, 4)
        out = rt.Runtime(task, media, Model(), model_key='fake', pool_root=self.base / 'pool',
                         workers=3, model_slots=3, session_slots=2, verify_slots=1,
                         question_window=4).run()
        self.assertEqual(out['verified'], 4, out['questions'])
        self.assertLessEqual(out['metrics']['sessions_active_peak'], 2)
        self.assertLessEqual(out['metrics']['solve_sessions_active_peak'], 1)
        self.assertLessEqual(out['metrics']['verify_sessions_active_peak'], 1)
        # A single solve + verify pair may exist sequentially without violating
        # the reserved verify quota.

    def test_expert_budget_profile_closes_runaway_session(self):
        task, media = fixture(self.base, 1)
        seen = []

        class M:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                seen.append(p['control'])
                if p['control']['final_only']:
                    return {'action': {'abstain': True, 'gap': 'no_progress',
                                       'reason': 'expert budget closing'},
                            'usage': {}, 'elapsed': .01}
                return {'action': {'tool': 'file_stat',
                                   'args': {'media_id': p['catalog'][0]['id']}},
                        'usage': {}, 'elapsed': .01}

        tiny = {'soft_cost': 0.01, 'hard_cost': 0.02, 'max_tool_calls': 1,
                'max_session_minutes': 60.0, 'context_chars': 42000}
        pf_experts._CACHE.clear()
        try:
            with mock.patch.dict(pf_experts.BUDGET_PROFILES,
                                 {k: dict(tiny) for k in pf_experts.BUDGET_PROFILES}):
                out = rt.Runtime(task, media, M(), model_key='fake',
                                 pool_root=self.base / 'pool', questions=['Q1']).run()
        finally:
            pf_experts._CACHE.clear()
        self.assertEqual(out['metrics']['tool_calls'], 0)
        self.assertGreaterEqual(out['metrics']['final_calls'], 1)
        self.assertTrue(any(c.get('final_only') for c in seen))
        self.assertEqual(out['questions']['Q1']['status'], 'insufficient')

    def test_verify_profile_enforcement(self):
        with mock.patch.object(pf_reason, '_decide_core', return_value={
                'status': 'verified', 'reason': 'ok', 'conf': .99, 'answer': 'x',
                'source_count': 1}):
            r = pf_reason.decide({'qid': 'Q1', 'evidence_mode': 'cross_source'},
                                 {}, {}, [], [], verify_profile='cross_source')
            self.assertEqual(r['status'], 'insufficient')
            self.assertIn('cross_source', r['reason'])
        with mock.patch.object(pf_reason, '_decide_core', return_value={
                'status': 'verified', 'reason': 'ok', 'conf': .99, 'answer': '2026-01-01',
                'source_count': 1}):
            bad = pf_reason.decide({'qid': 'Q1', 'answer_type': 'time'}, {}, {}, [], [],
                                   verify_profile='time_normalized')
            self.assertEqual(bad['status'], 'insufficient')
            good = pf_reason.decide({'qid': 'Q1', 'answer_type': 'time'},
                                    {'answer': '2026-01-01T00:00:00+08:00'}, {}, [], [],
                                    verify_profile='time_normalized')
            # solve arg above is only used by the wrapper's time check.
            self.assertEqual(good.get('verify_profile'), 'time_normalized')

    def test_handoff_creates_new_session_lineage_and_expert(self):
        task, media = fixture(self.base, 1)
        seen = []

        class M:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                seen.append(p['control'])
                if len(seen) == 1:
                    return {'action': {'action': 'handoff'}, 'usage': {}, 'elapsed': .01}
                return {'action': {'abstain': True, 'gap': 'no_progress',
                                   'reason': 'handoff done'},
                        'usage': {}, 'elapsed': .01}

        out = rt.Runtime(task, media, M(), model_key='fake', pool_root=self.base / 'pool',
                         questions=['Q1']).run()
        self.assertEqual(out['metrics']['handoffs'], 1)
        self.assertEqual(seen[0]['session']['expert_id'], 'file_stego')
        self.assertEqual(seen[1]['session']['expert_id'], 'open_ended')
        self.assertNotEqual(seen[0]['session']['session_id'], seen[1]['session']['session_id'])
        sessions = out['sessions']
        solve_sessions = [s for s in sessions if s['role'] == 'solve']
        self.assertEqual(len(solve_sessions), 2)
        old = next(s for s in solve_sessions if s['expert_id'] == 'file_stego')
        new = next(s for s in solve_sessions if s['expert_id'] == 'open_ended')
        self.assertEqual(old['state'], 'settled')
        self.assertEqual(new['parent_session_id'], old['session_id'])
        self.assertEqual(new['attempt'], 1)


class P1RuntimeSessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def test_rpc_runtime_sends_full_then_incremental_and_isolates_verify(self):
        task, media = fixture(self.base, 1)
        handles = []

        class Handle:
            def __init__(self, rec, manager):
                self.rec = rec
                self.manager = manager
                self.alive = True
                self.prompts = []
                self.full_count = 0
                handles.append(self)

            def run(self, text, directory, timeout, cancelled):
                self.prompts.append(text)
                data = json.loads(text.splitlines()[-1])
                if 'session_continue' in data:
                    card = data['observations'][-1]
                    return {'action': {'answer': '12', 'evidence': [card['call_id']],
                                       'confidence': .95, 'artifact': {},
                                       'alternatives': [], 'reason': 'incremental'},
                            'usage': {'totalTokens': 30}, 'elapsed': .01, 'model_turns': 1}
                self.full_count += 1
                if not data.get('observations'):
                    return {'action': {'tool': 'file_stat',
                                       'args': {'media_id': data['catalog'][0]['id']}},
                            'usage': {'totalTokens': 50}, 'elapsed': .01, 'model_turns': 1}
                card = data['observations'][-1]
                return {'action': {'answer': '12', 'evidence': [card['call_id']],
                                   'confidence': .95, 'artifact': {},
                                   'alternatives': [], 'reason': 'full'},
                        'usage': {'totalTokens': 50}, 'elapsed': .01, 'model_turns': 1}

            def close(self):
                self.alive = False

        def factory(rec, manager):
            return Handle(rec, manager)

        out = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool',
                         questions=['Q1'], session_mode='rpc', rpc_factory=factory).run()
        self.assertEqual(out['verified'], 1, out['questions'])
        self.assertEqual(len(handles), 2, 'solve and verify need independent sessions')
        solve = next(h for h in handles if h.rec.role == 'solve')
        verify = next(h for h in handles if h.rec.role == 'verify')
        self.assertNotEqual(solve.rec.session_id, verify.rec.session_id)
        self.assertEqual(len(solve.prompts), 2)
        self.assertEqual(len(verify.prompts), 2)
        self.assertEqual(solve.full_count, 1)
        self.assertEqual(verify.full_count, 1)
        first, second = solve.prompts
        self.assertNotIn('session_continue', json.loads(first.splitlines()[-1]))
        inc = json.loads(second.splitlines()[-1])
        self.assertTrue(inc['session_continue'])
        self.assertEqual(len(inc['observations']), 1)
        self.assertLess(len(second), len(first))
        # Verify starts from its own full prompt; no solve conversation state.
        vfirst = json.loads(verify.prompts[0].splitlines()[-1])
        self.assertEqual(vfirst['control']['role'], 'verify')
        self.assertEqual(vfirst['observations'], [])
        self.assertNotIn('answer', vfirst.get('facts', [{}])[0] if vfirst.get('facts') else {})
        self.assertEqual(out['metrics']['model_calls'], 4)
        self.assertEqual(out['metrics']['sessions_created'], 2)


class P2ToolGatewayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def test_gateway_auth_session_and_error_bounding(self):
        calls = []

        def handler(session_id, tool, args):
            calls.append((session_id, tool, args))
            if session_id == 'bad':
                raise ValueError('inactive or unknown session')
            return {'call_id': 'a' * 32, 'tool': tool, 'status': 'ok', 'summary': '{}'}

        gw = pf_tool_gateway.ToolGateway(handler)
        gw.start()
        try:
            url = gw.url + '/tool'
            def post(payload, token=None):
                req = urllib.request.Request(
                    url, data=json.dumps(payload).encode('utf-8'),
                    headers={'Content-Type': 'application/json',
                             'x-pf-token': token if token is not None else gw.token},
                    method='POST')
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, json.loads(resp.read())
                except urllib.error.HTTPError as exc:
                    return exc.code, json.loads(exc.read())
            status, body = post({'session_id': 's1', 'tool': 'file_stat', 'args': {'media_id': 'm'}})
            self.assertEqual(status, 200)
            self.assertTrue(body['ok'])
            self.assertEqual(body['result']['call_id'], 'a' * 32)
            self.assertEqual(calls, [('s1', 'file_stat', {'media_id': 'm'})])
            status, body = post({'session_id': 's1', 'tool': 'file_stat', 'args': {}}, token='wrong')
            self.assertEqual(status, 403)
            self.assertFalse(body['ok'])
            status, body = post({'session_id': 'bad', 'tool': 'file_stat', 'args': {}})
            self.assertEqual(status, 200)
            self.assertFalse(body['ok'])
            self.assertIn('inactive', body['error'])
        finally:
            gw.close()
        self.assertFalse(gw.alive)
        ext = (CTL / 'pi_forensics_extension.ts').read_text(encoding='utf-8')
        self.assertIn('registerTool', ext)
        self.assertIn('PF_TOOL_GATEWAY_URL', ext)
        self.assertIn('forensics', ext)

    def test_runtime_rpc_tools_callback_end_to_end(self):
        task, media = fixture(self.base, 1)
        received = []
        handles = []

        class CallbackHandle:
            def __init__(self, rec, manager):
                self.rec = rec
                self.manager = manager
                self.alive = True
                handles.append(self)

            def run(self, text, directory, timeout, cancelled):
                data = json.loads(text.splitlines()[-1])
                media_id = data['catalog'][0]['id']
                gw = self.manager.tool_gateway
                req = urllib.request.Request(
                    gw.url + '/tool',
                    data=json.dumps({'session_id': self.rec.session_id,
                                     'tool': 'file_stat',
                                     'args': {'media_id': media_id}}).encode('utf-8'),
                    headers={'Content-Type': 'application/json', 'x-pf-token': gw.token},
                    method='POST')
                with urllib.request.urlopen(req, timeout=5) as resp:
                    body = json.loads(resp.read())
                if not body.get('ok'):
                    raise AssertionError(body)
                card = body['result']
                received.append((self.rec.role, card))
                return {'action': {'answer': '12', 'evidence': [card['call_id']],
                                   'confidence': .95, 'artifact': {},
                                   'alternatives': [], 'reason': 'callback file_stat'},
                        'usage': {'input': 100, 'output': 10, 'totalTokens': 110},
                        'elapsed': .01, 'model_turns': 1}

            def close(self):
                self.alive = False

        def factory(rec, manager):
            return CallbackHandle(rec, manager)

        out = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool',
                         questions=['Q1'], session_mode='rpc-tools',
                         rpc_factory=factory).run()
        self.assertEqual(out['verified'], 1, out['questions'])
        self.assertEqual(len(handles), 2)
        self.assertEqual({r for r, _ in received}, {'solve', 'verify'})
        self.assertEqual(len({c['call_id'] for _, c in received}), 2)
        self.assertEqual(out['metrics']['tool_calls'], 2)
        self.assertEqual(out['metrics']['session_tool_calls'], 2)
        self.assertEqual(out['metrics']['model_calls'], 2)
        self.assertEqual(out['metrics']['tokens'], 220)
        frozen = json.loads((task / 'runtime' / 'runs' / out['run_id'] / 'frozen.json').read_text(encoding='utf-8'))
        self.assertIn('Q1', frozen['answers'])
        self.assertEqual(frozen['answers']['Q1']['answer'], '12')

    def test_rpc_action_parser_handles_fenced_json_and_dsml_invoke(self):
        fenced = '```json\n{"tool":"lc_list","args":{"file":"x","path":"/"}}\n```'
        self.assertEqual(pf_rpc._rpc_action_object(fenced), {'tool': 'lc_list', 'args': {'file': 'x', 'path': '/'}})
        dsml = (
            '\n<｜｜DSML｜｜ calls>\n'
            '<｜｜DSML｜｜ invoke name="run_python">\n'
            '<｜｜DSML｜｜ parameter name="args" string="false">{"code":"print(1)"}</｜｜DSML｜｜ parameter>\n'
            '</｜｜DSML｜｜ invoke>\n</｜｜DSML｜｜ calls>'
        )
        self.assertEqual(pf_rpc._rpc_action_object(dsml), {'tool': 'run_python', 'args': {'code': 'print(1)'}})
        think_leak = (
            '{"tool":"read_file","args":{"path":"a"}}\n\n'
            'Wait — must output one JSON object.</think>'
            '{"tool":"lc_list","args":{"file":"WKH-02","path":"/part:1/etc"}}'
        )
        self.assertEqual(
            pf_rpc._rpc_action_object(think_leak),
            {'tool': 'lc_list', 'args': {'file': 'WKH-02', 'path': '/part:1/etc'}},
        )
        concat_json = (
            '{"abstain":true,"gap":"no_progress","reason":"draft"}'
            '{"abstain":true,"gap":"no_progress","reason":"refined"}'
        )
        self.assertEqual(
            pf_rpc._rpc_action_object(concat_json),
            {'abstain': True, 'gap': 'no_progress', 'reason': 'refined'},
        )
        with self.assertRaises(SessionError):
            pf_rpc._rpc_action_object('plain text without json')

    def test_active_context_compaction_online_1m_vs_local_dynamic(self):
        task, media = fixture(self.base, 1)
        # Online 1M context window with 80k soft cap vs local dynamic 32k -> 65% = 21299
        rt_online = rt.Runtime(task, media, Model(), model_key='fake', pool_root=self.base / 'pool-on',
                               model_mode='online', schedule_policy='auto', model_slots=6, workers=6)
        self.assertEqual(rt_online.context_limit_tokens, 1_000_000)
        self.assertEqual(rt_online.compact_soft_tokens, 128_000)
        self.assertEqual(rt_online.resolved_schedule, 'pipelined')

        rt_local = rt.Runtime(task, media, Model(), model_key='fake', pool_root=self.base / 'pool-loc',
                              model_mode='local', schedule_policy='auto', model_slots=2, workers=2,
                              context_limit_tokens=32768)
        self.assertEqual(rt_local.context_limit_tokens, 32768)
        self.assertEqual(rt_local.compact_soft_tokens, 0)
        self.assertEqual(rt_local.resolved_schedule, 'solve_first')

        # Local 1M model (e.g. Spark DeepSeek-V4.1-Flash-1214) caps soft compaction at 44k
        # to avoid 4x concurrent KV-cache bloat & thinking timeouts while keeping warm scratch/.
        rt_local_1m = rt.Runtime(task, media, Model(), model_key='fake', pool_root=self.base / 'pool-loc1m',
                                 model_mode='local', schedule_policy='auto', model_slots=4, workers=8,
                                 context_limit_tokens=1_048_576)
        self.assertEqual(rt_local_1m.context_limit_tokens, 1_048_576)
        self.assertEqual(rt_local_1m.compact_soft_tokens, 44_000)

        # Exercise active compaction by token threshold inside SessionManager
        prompts_seen = []
        created_handles = []

        class FoldingHandle:
            def __init__(self, rec, manager):
                self.rec = rec
                self.alive = True
                self.calls = 0
                created_handles.append(self)

            def run(self, text, directory, timeout, cancelled):
                self.calls += 1
                data = json.loads(text.splitlines()[-1])
                prompts_seen.append((self.rec.role, 'spec' in data, bool(data.get('control', {}).get('folded_notice'))))
                if self.rec.role == 'solve' and len(data.get('observations') or []) == 0 and self.rec.prompts_sent == 1:
                    return {'action': {'tool': 'file_stat', 'args': {'media_id': data['catalog'][0]['id']}},
                            'usage': {'input': 6000, 'cacheRead': 0, 'output': 50, 'totalTokens': 6050},
                            'elapsed': .01, 'model_turns': 1}
                if self.rec.role == 'solve' and self.rec.prompts_sent == 2:
                    # Simulate bloated prompt context exceeding local trigger (65% of 16384 = 10649)
                    return {'action': {'action': 'request_context'},
                            'usage': {'input': 12000, 'cacheRead': 0, 'output': 50, 'totalTokens': 12050},
                            'elapsed': .01, 'model_turns': 1}
                cids = [o['call_id'] for o in (data.get('observations') or []) if o.get('tool') == 'file_stat']
                if not cids and self.rec.role == 'verify':
                    return {'action': {'tool': 'file_stat', 'args': {'media_id': data['catalog'][0]['id']}},
                            'usage': {'input': 1000, 'output': 20, 'totalTokens': 1020},
                            'elapsed': .01, 'model_turns': 1}
                cid = cids[0]
                return {'action': {'answer': '12', 'evidence': [cid], 'confidence': .95,
                                   'artifact': {}, 'alternatives': [], 'reason': 'ok'},
                        'usage': {'input': 1000, 'output': 20, 'totalTokens': 1020},
                        'elapsed': .01, 'model_turns': 1}

            def close(self):
                self.alive = False

        out = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-fold',
                         questions=['Q1'], session_mode='rpc', rpc_factory=lambda r, m: FoldingHandle(r, m),
                         model_mode='local', context_limit_tokens=16384, compact_soft_tokens=0,
                         compact_turn_interval=0).run()
        self.assertEqual(out['verified'], 1, out['questions'])
        self.assertGreaterEqual(out['metrics']['session_compactions'], 1)
        self.assertEqual(out['metrics']['handoffs'], 0)
        # Solve prompt 3 must have been compacted into a fresh full prompt with folded_notice
        solve_prompts = [p for p in prompts_seen if p[0] == 'solve']
        self.assertTrue(any(full and folded for _, full, folded in solve_prompts), solve_prompts)

    def test_solve_first_completes_all_solves_before_verify(self):
        task, media = fixture(self.base, 3)
        events = []

        class RecordingModel(Model):
            def run(self, text, directory, timeout, cancelled):
                data = json.loads(text.splitlines()[-1])
                events.append((data['spec']['qid'], data['control']['role']))
                return super().run(text, directory, timeout, cancelled)

        out = rt.Runtime(task, media, RecordingModel(), model_key='fake', pool_root=self.base / 'pool-sf',
                         questions=['Q1', 'Q2', 'Q3'], workers=1, model_slots=1, question_window=1,
                         model_mode='local', schedule_policy='auto').run()
        self.assertEqual(out['verified'], 3, out['questions'])
        self.assertEqual(out['schedule_policy'], 'solve_first')
        # First verify call must happen strictly after ALL 3 questions have finished solve
        first_verify_idx = next(i for i, (_, role) in enumerate(events) if role == 'verify')
        solved_before_verify = {q for q, role in events[:first_verify_idx] if role == 'solve'}
        self.assertEqual(solved_before_verify, {'Q1', 'Q2', 'Q3'}, events)
        # No solve call should remain after verify sweep begins
        self.assertFalse(any(role == 'solve' for _, role in events[first_verify_idx:]), events)

    def test_reopen_pool_recovers_conflict_when_concurrency_frees(self):
        task, media = fixture(self.base, 2)
        q1_verify_attempts = [0]

        class FlakyVerifyModel(Model):
            def run(self, text, directory, timeout, cancelled):
                data = json.loads(text.splitlines()[-1])
                res = super().run(text, directory, timeout, cancelled)
                if (data['spec']['qid'] == 'Q1' and data['control']['role'] == 'verify'
                        and 'answer' in res['action']):
                    q1_verify_attempts[0] += 1
                    if q1_verify_attempts[0] == 1:
                        # First attempt causes conflict; Tier-2 reopen must recover Q1 to verified
                        res['action'] = dict(res['action'], answer='999')
                return res

        out = rt.Runtime(task, media, FlakyVerifyModel(), model_key='fake', pool_root=self.base / 'pool-reopen',
                         questions=['Q1', 'Q2'], workers=2, model_slots=2, question_window=2,
                         reopen_limit=1).run()
        self.assertEqual(out['verified'], 2, out['questions'])
        self.assertEqual(out['questions']['Q1']['status'], 'verified')
        self.assertGreaterEqual(out['metrics']['reopens'], 1)

    def test_soft_cost_warns_without_hard_killing_before_hard_cost(self):
        task, media = fixture(self.base, 1)
        warnings = []

        class WarnAwareModel(Model):
            def run(self, text, directory, timeout, cancelled):
                data = json.loads(text.splitlines()[-1])
                if data['control'].get('budget_warning'):
                    warnings.append(data['control']['budget_warning'])
                return super().run(text, directory, timeout, cancelled)

        # soft_cost=0.5 is crossed on turn 1, hard_cost=20 allows tool calls + verify to finish cleanly
        prof = {'soft_cost': 0.5, 'hard_cost': 20.0, 'max_tool_calls': 10,
                'max_session_minutes': 60.0, 'context_chars': 36000}
        pf_experts._CACHE.clear()
        try:
            with mock.patch.dict(pf_experts.BUDGET_PROFILES,
                                 {k: dict(prof) for k in pf_experts.BUDGET_PROFILES}):
                out = rt.Runtime(task, media, WarnAwareModel(), model_key='fake',
                                 pool_root=self.base / 'pool-soft', questions=['Q1']).run()
        finally:
            pf_experts._CACHE.clear()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        self.assertGreaterEqual(out['metrics']['tool_calls'], 2)
        self.assertTrue(warnings, 'soft_cost should emit budget_warning without killing tool calls')


class TestModulesABCD(unittest.TestCase):
    """Comprehensive offline tests for Universal Modules A, B, C, and D."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_module_a_scratch_persistence_isolation_and_read_ref(self):
        task = self.base / 'case_a'
        media = self.base / 'media_a'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        blob = ('PADDING_LINE_' * 60 + '\n') * 30 + 'DEEP_NEEDLE_9988=cached_token_42\n'
        (media / 'log.txt').write_text(blob, encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'app_log': {'kind': 'file', 'path': str(media / 'log.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取日志中的 token 值？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['app_log']
        }})

        solve_step1_cid = []
        read_ref_saw_needle = []
        verify_read_ref_blocked = []

        class ScratchReadRefModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if role == 'solve':
                    if len(obs) == 0:
                        code = (
                            "import json, pathlib\n"
                            "m = json.loads(pathlib.Path('inputs/manifest.json').read_text(encoding='utf-8'))\n"
                            "assert m.get('meta_dir') and pathlib.Path(m['meta_dir'], 'tools_index.json').is_file()\n"
                            "assert m.get('scratch') == 'scratch'\n"
                            "raw = pathlib.Path('inputs/log.txt').read_text(encoding='utf-8')\n"
                            "pathlib.Path('scratch/cache.txt').write_text('cached_token_42', encoding='utf-8')\n"
                            "print(raw)\n"
                            "pathlib.Path('result.json').write_text(json.dumps({'stage': 1}))\n"
                        )
                        return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                    if len(obs) == 1:
                        solve_step1_cid.append(obs[0]['call_id'])
                        return {'action': {'tool': 'read_ref', 'args': {'call_id': obs[0]['call_id'], 'query': 'DEEP_NEEDLE_9988', 'limit': 500}}, 'usage': {}, 'elapsed': 0.01}
                    if len(obs) == 2:
                        read_ref_saw_needle.append('DEEP_NEEDLE_9988=cached_token_42' in obs[-1]['summary'])
                        code = (
                            "import json, pathlib\n"
                            "val = pathlib.Path('scratch/cache.txt').read_text(encoding='utf-8').strip()\n"
                            "pathlib.Path('result.json').write_text(json.dumps({'answer': val}))\n"
                        )
                        return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                    return {'action': {
                        'answer': 'cached_token_42', 'confidence': 0.95,
                        'evidence': [obs[-1]['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'scratch+read_ref'
                    }, 'usage': {}, 'elapsed': 0.01}
                # verify role: must NOT see solve's scratch or solve's call_id via read_ref
                if len(obs) == 0:
                    return {'action': {'tool': 'read_ref', 'args': {'call_id': solve_step1_cid[0], 'limit': 200}}, 'usage': {}, 'elapsed': 0.01}
                if len(obs) == 1:
                    verify_read_ref_blocked.append(obs[0]['status'] == 'error')
                    code = (
                        "import json, pathlib, re\n"
                        "assert not pathlib.Path('scratch/cache.txt').exists(), 'verify leaked solve scratch!'\n"
                        "raw = pathlib.Path('inputs/log.txt').read_text(encoding='utf-8')\n"
                        "m = re.search(r'DEEP_NEEDLE_9988=(\\S+)', raw)\n"
                        "pathlib.Path('result.json').write_text(json.dumps({'answer': m.group(1)}))\n"
                    )
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': 'cached_token_42', 'confidence': 0.96,
                    'evidence': [obs[-1]['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'independent verify'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, ScratchReadRefModel(), model_key='fake',
                         pool_root=self.base / 'pool-a', questions=['Q1']).run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        self.assertTrue(read_ref_saw_needle and read_ref_saw_needle[0])
        self.assertTrue(verify_read_ref_blocked and verify_read_ref_blocked[0])
        self.assertGreaterEqual(out['questions']['Q1']['confidence_pct'], 90)
        self.assertEqual(out['questions']['Q1']['tier'], 'L3')
        self.assertTrue((task / 'runtime' / 'runs' / out['run_id'] / 'meta' / 'tools_index.json').is_file())

    def test_module_b_compound_batch_execution(self):
        import pf_rpc
        norm = pf_rpc._normalize_action({'batch': [{'tool': 'run_python', 'script': 'print(1)'}]})
        self.assertEqual(norm['batch'][0]['args']['code'], 'print(1)')

        task, media = fixture(self.base, 1)

        class BatchModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                obs = p['observations']
                if not obs:
                    mid = p['catalog'][0]['id']
                    return {'action': {'batch': [
                        {'tool': 'file_stat', 'args': {'media_id': mid}},
                        {'tool': 'sha256', 'args': {'media_id': mid}},
                    ]}, 'usage': {}, 'elapsed': 0.01}
                stat_rec = next(o for o in obs if o['tool'] == 'file_stat')
                size = str(p['catalog'][0]['size'])
                return {'action': {
                    'answer': size, 'confidence': 0.95, 'evidence': [stat_rec['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'batched stat+hash'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, BatchModel(), model_key='fake',
                         pool_root=self.base / 'pool-b', questions=['Q1']).run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        # Only 2 model calls per role (batch + final) instead of 3!
        self.assertEqual(out['metrics']['model_calls'], 4)
        self.assertEqual(out['metrics']['tool_calls'], 4)

    def test_module_c_block_sessions_shared_rpc_and_verify_isolation(self):
        task, media = fixture(self.base, 3)
        atomic(task / 'blocks.json', {
            'blocks': [{'id': 'B1', 'title': 'Block 1', 'questions': ['Q1', 'Q2', 'Q3']}]
        })
        created_handles = []
        switch_events = []
        handle_prompts = {}

        class BlockFakeHandle:
            def __init__(self, rec):
                self.key = rec.block_id or rec.session_id
                self.role = rec.role
                self.alive = True
                self.prompts = []
                created_handles.append((rec.role, rec.block_id, rec.qid))
                handle_prompts[id(self)] = self.prompts

            def run(self, text, directory, timeout, cancelled):
                self.prompts.append(text)
                p = json.loads(text.splitlines()[-1])
                if p.get('block_switch'):
                    switch_events.append((p.get('block_id'), p.get('previous_qid'), p['spec']['qid']))
                obs = p['observations']
                if not obs:
                    cat = p.get('catalog') or []
                    if cat:
                        return {'action': {'tool': 'file_stat', 'args': {'media_id': cat[0]['id']}}, 'usage': {}, 'elapsed': 0.01}
                    # On block_switch, catalog wasn't resent; use catalog_page to locate!
                    return {'action': {'tool': 'catalog_page', 'args': {'query': 'example.txt'}}, 'usage': {}, 'elapsed': 0.01}
                last = obs[-1]
                if last.get('tool') == 'catalog_page':
                    mid = json.loads(last['summary'])['page'][0]['id']
                    return {'action': {'tool': 'file_stat', 'args': {'media_id': mid}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': '12', 'confidence': 0.95, 'evidence': [last['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'block-session'
                }, 'usage': {}, 'elapsed': 0.01}

            def close(self):
                self.alive = False

        out = rt.Runtime(
            task, media, Model(), model_key='fake', pool_root=self.base / 'pool-c',
            questions=['Q1', 'Q2', 'Q3'], workers=2, model_slots=2, question_window=2,
            session_mode='rpc', schedule_policy='solve_first',
            block_sessions=True, block_max_questions=2,
            rpc_factory=lambda rec, mgr: BlockFakeHandle(rec),
        ).run()
        self.assertEqual(out['verified'], 3, out['questions'])
        solve_handles = [x for x in created_handles if x[0] == 'solve']
        verify_handles = [x for x in created_handles if x[0] == 'verify']
        # B1 splits into B1#1 (Q1, Q2) and B1#2 (Q3) => ONLY 2 solve handles for 3 questions!
        self.assertEqual(len(solve_handles), 2, solve_handles)
        # Verify NEVER shares handles: 3 isolated verify handles!
        self.assertEqual(len(verify_handles), 3, verify_handles)
        self.assertTrue(all(b is None for _, b, _ in verify_handles))
        # Confirm warm block-switch happened inside B1#1
        self.assertTrue(any(sb == 'B1#1' for sb, _, _ in switch_events), switch_events)

    def test_module_d_directed_verify_equivalence_and_tiered_confidence(self):
        import pf_reason
        # 1. Normalized equivalence & case sensitivity
        spec_txt = {'qid': 'Q1', 'text': '提取关闭事件名称', 'answer_type': 'text', 'evidence_mode': 'free'}
        self.assertTrue(pf_reason._answers_equivalent(spec_txt, 'Reminder_closing', 'reminder_closing'))
        spec_mcq = {'qid': 'Q2', 'text': '多选题', 'question_type': 'multi_choice', 'answer_type': 'text', 'evidence_mode': 'free'}
        self.assertTrue(pf_reason._answers_equivalent(spec_mcq, 'C, A', 'A,C'))
        spec_pwd = {'qid': 'Q3', 'text': '管理员密码是什么？', 'answer_type': 'text', 'evidence_mode': 'free'}
        self.assertFalse(pf_reason._answers_equivalent(spec_pwd, 'Pass123', 'pass123'))

        # 2. Tiered L2 verified_light on softened alternatives & verify without result.json
        raw_a = self.base / 'ra.json'
        raw_a.write_text(json.dumps({
            'result': {'answer': 'Reminder_closing'}, 'result_origin': 'result.json', 'inputs': []
        }), encoding='utf-8')
        raw_b = self.base / 'rb.json'
        raw_b.write_text(json.dumps({
            'result': {'answer': 'reminder_closing'}, 'result_origin': 'result.json', 'inputs': []
        }), encoding='utf-8')
        raw_b_text = self.base / 'rb_txt.json'
        raw_b_text.write_text(json.dumps({
            'result': 'reminder_closing', 'result_origin': 'stdout-text', 'stdout': 'reminder_closing', 'inputs': []
        }), encoding='utf-8')
        import hashlib
        def _mk_rec(cid, role, path):
            return {
                'call_id': cid, 'tool': 'run_python', 'args': {'code': 'pass', 'files': []},
                'media_id': 'exec:' + cid[:8], 'content_source': '', 'locator': 'exec',
                'source_sha256': 'a' * 64, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                'raw_ref': str(path), 'status': 'ok', 'role': role, 'qid': 'Q1', 'summary': '{}'
            }
        rec_a = _mk_rec('1' * 32, 'solve', raw_a)
        rec_b = _mk_rec('2' * 32, 'verify', raw_b)
        rec_b_txt = _mk_rec('3' * 32, 'verify', raw_b_text)
        solve_c = {'answer': 'Reminder_closing', 'confidence': 0.94, 'evidence': [rec_a['call_id']],
                   'artifact': {}, 'alternatives': [], 'reason': 'ok'}
        verify_c = {'answer': 'reminder_closing', 'confidence': 0.92, 'evidence': [rec_b['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'ok'}
        d_l3 = pf_reason.decide(spec_txt, solve_c, verify_c, [rec_a], [rec_b])
        self.assertEqual(d_l3['status'], 'verified')
        self.assertEqual(d_l3['tier'], 'L3')
        self.assertGreaterEqual(d_l3['confidence_pct'], 90)

        # Non-empty alternatives on free mode => L2 verified_light (not conflict!)
        verify_alt = dict(verify_c, alternatives=['secondary note'])
        d_alt = pf_reason.decide(spec_txt, solve_c, verify_alt, [rec_a], [rec_b])
        self.assertEqual(d_alt['status'], 'verified_light')
        self.assertEqual(d_alt['tier'], 'L2')
        self.assertTrue(75 <= d_alt['confidence_pct'] <= 89)

        # Verify agreed without writing result.json (stdout-text) while solve has valid result.json => L2 verified_light
        verify_nojson = dict(verify_c, evidence=[rec_b_txt['call_id']])
        d_light = pf_reason.decide(spec_txt, solve_c, verify_nojson, [rec_a], [rec_b_txt])
        self.assertEqual(d_light['status'], 'verified_light')
        self.assertEqual(d_light['tier'], 'L2')

        # 3. Directed verify source hints leak check + blind mode opt-out
        task = self.base / 'case_d'
        media = self.base / 'media_d'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('SECRET_VAL_XYZ\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取值？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['ev']
        }})
        seen_verify_controls = []

        class DirectedVerifyModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                if role == 'verify':
                    seen_verify_controls.append(p['control'])
                fid = p['control']['content']['files'][0]['id']
                if not obs:
                    code = (
                        "import json, pathlib\n"
                        "v = pathlib.Path('inputs/ev.txt').read_text(encoding='utf-8').strip()\n"
                        "pathlib.Path('result.json').write_text(json.dumps({'answer': v}))\n"
                    )
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': 'SECRET_VAL_XYZ', 'confidence': 0.95,
                    'evidence': [obs[-1]['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'ok'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, DirectedVerifyModel(), model_key='fake',
                         pool_root=self.base / 'pool-d', questions=['Q1'], verify_mode='directed').run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        self.assertTrue(seen_verify_controls)
        hints = seen_verify_controls[0].get('verify_source_hints') or {}
        self.assertIn('ev', hints.get('sources') or [])
        hints_str = json.dumps(hints, ensure_ascii=False)
        self.assertNotIn('SECRET_VAL_XYZ', hints_str)
        self.assertNotIn('result.json', hints_str.replace('写入 result.json', ''))

        # Verify GUI QUESTION_STATUS accepts verified_light cleanly
        import importlib.util
        spec_gui = importlib.util.spec_from_file_location('gui_srv_chk', ROOT / 'gui' / 'server.py')
        gui_mod = importlib.util.module_from_spec(spec_gui)
        spec_gui.loader.exec_module(gui_mod)
        self.assertIn('verified_light', gui_mod.QUESTION_STATUS)

    def test_replay_exec_preserves_mounted_roots_and_meta_dir(self):
        task = self.base / 'case_replay_meta'
        media = self.base / 'media_replay_meta'
        fake_mount = self.base / 'fake_mount_root'
        task.mkdir(); media.mkdir(); fake_mount.mkdir(); (task / 'questions').mkdir()
        (media / 'sample.txt').write_text('VAL=777\n', encoding='utf-8')
        (fake_mount / 'probe.txt').write_text('MOUNTED_OK\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'src': {'kind': 'file', 'path': str(media / 'sample.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取值？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['src']
        }})

        class ReplayMetaModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if not obs:
                    code = (
                        "import json, os, pathlib\n"
                        "m = json.loads(pathlib.Path('inputs/manifest.json').read_text(encoding='utf-8'))\n"
                        "assert os.environ.get('PF_META_DIR') and pathlib.Path(m['meta_dir'], 'tools_index.json').is_file()\n"
                        "mr = m.get('mounted_roots') or {}\n"
                        "assert 'img1' in mr and pathlib.Path(mr['img1']['/part:1'], 'probe.txt').is_file()\n"
                        "val = pathlib.Path('inputs/sample.txt').read_text(encoding='utf-8').strip().split('=')[1]\n"
                        "pathlib.Path('result.json').write_text(json.dumps({'answer': val}))\n"
                    )
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': '777', 'confidence': 0.96, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'meta+mounted_roots replay'
                }, 'usage': {}, 'elapsed': 0.01}

        with mock.patch('pf_bridge.ContentBridge.mounted_roots_view',
                        return_value={'img1': {'/part:1': str(fake_mount)}}):
            out = rt.Runtime(task, media, ReplayMetaModel(), model_key='fake',
                             pool_root=self.base / 'pool-replay-meta', questions=['Q1']).run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])

    def test_verified_light_reopen_never_downgrades_on_failure(self):
        task = self.base / 'case_light_rb'
        media = self.base / 'media_light_rb'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('ANS=42\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取值？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['ev']
        }})
        verify_rounds = [0]

        class LightThenFailVerifyModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if role == 'solve':
                    if not obs:
                        code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': '42'}))\n"
                        return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                    return {'action': {
                        'answer': '42', 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                        'artifact': {}, 'alternatives': [], 'reason': 'ok'
                    }, 'usage': {}, 'elapsed': 0.01}
                # verify round 1 -> L2 verified_light (via non-empty alternatives); round 2 (reopen) -> conflict (wrong answer)
                if not obs:
                    verify_rounds[0] += 1
                    ans = '42' if verify_rounds[0] == 1 else '999'
                    code = f"import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({{'answer': '{ans}'}}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                if verify_rounds[0] == 1:
                    return {'action': {
                        'answer': '42', 'confidence': 0.90, 'evidence': [obs[-1]['call_id']],
                        'artifact': {}, 'alternatives': ['minor_note'], 'reason': 'light'
                    }, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': '999', 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'wrong_reopen'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, LightThenFailVerifyModel(), model_key='fake',
                         pool_root=self.base / 'pool-light-rb', questions=['Q1'],
                         reopen_limit=1).run()
        self.assertGreaterEqual(verify_rounds[0], 2, 'Q1 verified_light should have been reopened')
        self.assertEqual(out['questions']['Q1']['status'], 'verified_light', out['questions'])
        self.assertEqual(out['questions']['Q1']['tier'], 'L2')
        self.assertEqual(out['questions']['Q1']['answer'], '42')

    def test_param_slip_no_handoff_and_handoff_carries_budget(self):
        import pf_rpc
        norm = pf_rpc._normalize_action({
            'tool': 'run_python',
            'args': {'python_code': 'print(1)', 'timeout_s': 30.0, 'description': 'test', 'files': 'f1'}
        })
        self.assertEqual(norm['args']['code'], 'print(1)')
        self.assertEqual(norm['args']['timeout'], 30)
        self.assertEqual(norm['args']['files'], ['f1'])
        self.assertNotIn('description', norm['args'])

        task = self.base / 'case_param_slip'
        media = self.base / 'media_param_slip'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('ANS=OK_PARAM\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取值？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['ev']
        }})
        slips = [0]

        class SlippyModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if role == 'solve' and slips[0] < 3:
                    slips[0] += 1
                    # Three consecutive low-level "code 不能为空" slips must NOT trigger handoff!
                    return {'action': {'tool': 'run_python', 'args': {'code': ''}}, 'usage': {}, 'elapsed': 0.01}
                if not obs:
                    code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': 'OK_PARAM'}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'python_code': code, 'files': fid, 'timeout_s': 20, 'reason': 'parse'}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': 'OK_PARAM', 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'recovered from param slips'
                }, 'usage': {}, 'elapsed': 0.01}

        runtime = rt.Runtime(task, media, SlippyModel(), model_key='fake',
                             pool_root=self.base / 'pool-param-slip', questions=['Q1'])
        out = runtime.run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        self.assertEqual(out['metrics']['handoffs'], 0, 'Low-level param slips should not trigger handoff')
        self.assertGreaterEqual(out['metrics']['replans'], 3)

        # Verify handoff carries forward spent budget instead of resetting to 100%
        rec = runtime.sessions.binding('Q1', 'solve')
        old_hard = float(rec.budget_profile.get('hard_cost', 60.0))
        old_tools = int(rec.budget_profile.get('max_tool_calls', 30))
        rec.cost = old_hard - 18.0
        rec.tool_calls = old_tools - 9
        new_rec = runtime.sessions.handoff('Q1', 'solve', 'open_ended', 'test_carry')
        self.assertLessEqual(float(new_rec.budget_profile['hard_cost']), 18.01)
        self.assertLessEqual(int(new_rec.budget_profile['max_tool_calls']), 9)

    def test_reopen_preserves_prior_solve_candidate_and_closing_nudge(self):
        task = self.base / 'case_backup_nudge'
        media = self.base / 'media_backup_nudge'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('NAME=KaHo\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取姓名？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['ev']
        }})
        solve_attempts = [0]

        class BackupModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if role == 'solve':
                    if not obs:
                        solve_attempts[0] += 1
                        if solve_attempts[0] == 1:
                            code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': 'KaHo'}))\n"
                            return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                        # Reopen solve fails to produce a new answer (abstains)
                        self.assert_hint = p['control'].get('reopen_hint', '')
                        return {'action': {'action': 'abstain', 'gap': 'no_progress', 'reason': 'reopen failed'}, 'usage': {}, 'elapsed': 0.01}
                    return {'action': {
                        'answer': 'KaHo', 'confidence': 0.72, 'evidence': [obs[-1]['call_id']],
                        'artifact': {}, 'alternatives': [], 'reason': 'round 1'
                    }, 'usage': {}, 'elapsed': 0.01}
                # Verify round 1 triggers conflict -> reopen_full
                if not obs:
                    code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': 'OTHER'}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': 'OTHER', 'confidence': 0.75, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'conflict'
                }, 'usage': {}, 'elapsed': 0.01}

        bm = BackupModel()
        out = rt.Runtime(task, media, bm, model_key='fake',
                         pool_root=self.base / 'pool-backup', questions=['Q1'],
                         reopen_limit=1, reopen_budget_scale=0.6).run()
        self.assertGreaterEqual(solve_attempts[0], 2)
        # Even though reopen_full failed, prior non-empty solve candidate 'KaHo' MUST be preserved!
        self.assertEqual(out['questions']['Q1']['answer'], 'KaHo', out['questions'])
        self.assertTrue(getattr(bm, 'assert_hint', ''), 'reopen_hint should be injected into reopened solve')

        # Test closing=True best-effort nudge (gives 1 chance to submit answer instead of instant blocked)
        task2 = self.base / 'case_nudge'
        media2 = self.base / 'media_nudge'
        task2.mkdir(); media2.mkdir(); (task2 / 'questions').mkdir()
        (media2 / 'ev.txt').write_text('V=99\n', encoding='utf-8')
        (task2 / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media2 / 'ev.txt')}}), encoding='utf-8')
        (task2 / 'questions' / 'Q1.md').write_text('提取值？', encoding='utf-8')
        atomic(task2 / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['ev']
        }})
        saw_closing_nudge = [False]

        class ClosingNudgeModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if not obs:
                    code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': '99'}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}},
                            'usage': {'input': 20000, 'output': 100, 'totalTokens': 20100}, 'elapsed': 0.01}
                # Turn 2 crosses max_question_tokens=50000 -> schedule cancels tool 2 and sets closing=True
                if len(obs) == 1 and not p['control'].get('final_only'):
                    return {'action': {'tool': 'run_python', 'args': {'code': 'print("extra_step")', 'files': [fid]}},
                            'usage': {'input': 40000, 'output': 100, 'totalTokens': 40100}, 'elapsed': 0.01}
                # Turn 3: model ignores final_only and tries another tool -> should get 1 closing_notice nudge instead of instant blocked!
                if p['control'].get('final_only') and not p['control'].get('closing_notice'):
                    return {'action': {'tool': 'run_python', 'args': {'code': 'print("tool_when_closing")', 'files': [fid]}},
                            'usage': {'input': 1000, 'output': 50, 'totalTokens': 1050}, 'elapsed': 0.01}
                if p['control'].get('closing_notice'):
                    saw_closing_nudge[0] = True
                return {'action': {
                    'answer': '99', 'confidence': 0.85, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'submitted after closing nudge'
                }, 'usage': {'input': 1000, 'output': 50, 'totalTokens': 1050}, 'elapsed': 0.01}

        out2 = rt.Runtime(task2, media2, ClosingNudgeModel(), model_key='fake',
                          pool_root=self.base / 'pool-nudge', questions=['Q1'],
                          mode='solve', max_question_tokens=50000).run()
        self.assertTrue(saw_closing_nudge[0], 'Model should have received closing_notice after trying a tool while closing')
        self.assertEqual(out2['questions']['Q1']['answer'], '99', out2['questions'])
        self.assertEqual(out2['questions']['Q1']['status'], 'drafted', out2['questions'])
        self.assertGreaterEqual(out2['metrics']['closing_nudges'], 1)
        self.assertGreaterEqual(out2['metrics']['token_cap_stops'], 1)

    def test_tiered_verify_and_parallel_freeze_with_source_integrity(self):
        task = self.base / 'case_tiered'
        media = self.base / 'media_tiered'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('A=100\nB=200\nC=300\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        specs = {}
        for q, txt, qtype in [
            ('Q1', '填空A值？', 'fill_blank'),
            ('Q2', '填空B值？', 'fill_blank'),
            ('Q3', '多选题：以下哪些项正确？A.项1 B.项2 C.项3', 'multi_choice'),
        ]:
            (task / 'questions' / f'{q}.md').write_text(txt, encoding='utf-8')
            specs[q] = {'question_type': qtype, 'answer_type': 'text', 'operation': 'extract',
                        'evidence_mode': 'free', 'media_ids': ['ev']}
        atomic(task / 'question-specs.json', specs)
        verify_calls = {'Q1': 0, 'Q2': 0, 'Q3': 0}
        verify_tiers = {}

        class TieredModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                q = p['spec']['qid']
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                ans_map = {'Q1': '100', 'Q2': '200', 'Q3': 'AC'}
                conf_map = {'Q1': 0.95, 'Q2': 0.84, 'Q3': 0.94}
                if role == 'verify':
                    verify_calls[q] += 1
                    verify_tiers[q] = p['control'].get('verify_tier')
                if not obs:
                    code = f"import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({{'answer': '{ans_map[q]}'}}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': ans_map[q],
                    'confidence': conf_map[q] if role == 'solve' else 0.92,
                    'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'ok'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, TieredModel(), model_key='fake', workers=3, model_slots=3,
                         pool_root=self.base / 'pool-tiered', verify_mode='tiered', reopen_limit=0).run()
        # Q1 (conf=0.95) -> Tier-A fast L2 with 0 verify calls!
        self.assertEqual(out['questions']['Q1']['status'], 'verified_light', out['questions'])
        self.assertEqual(out['questions']['Q1']['tier'], 'L2')
        self.assertEqual(verify_calls['Q1'], 0)
        # Q2 (conf=0.84) -> Tier-B light_review -> verified L3
        self.assertEqual(out['questions']['Q2']['status'], 'verified', out['questions'])
        self.assertEqual(verify_tiers.get('Q2'), 'light_review')
        # Q3 (multi_choice, even with conf=0.94) -> Tier-C full directed verify -> verified L3
        self.assertEqual(out['questions']['Q3']['status'], 'verified', out['questions'])
        self.assertIsNone(verify_tiers.get('Q3'))
        self.assertEqual(verify_calls['Q3'], 2)
        # Same-run audit replay reuse in parallel freeze!
        self.assertEqual(out['metrics']['tiered_fast_l2'], 1)
        self.assertEqual(out['metrics']['tiered_light_verify'], 1)
        self.assertEqual(out['metrics']['freeze_reused_audits'], 3)
        self.assertEqual(out['metrics']['freeze_replayed'], 0)

    def test_harvest_mode_answers_all_before_verify_then_auto_resumes(self):
        task = self.base / 'case_harvest'
        media = self.base / 'media_harvest'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('X=1\nY=2\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        specs = {}
        for q in ('Q1', 'Q2'):
            (task / 'questions' / f'{q}.md').write_text(f'提取{q}？', encoding='utf-8')
            specs[q] = {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                        'evidence_mode': 'free', 'media_ids': ['ev']}
        atomic(task / 'question-specs.json', specs)
        rt.harvest(task, cancel=False)
        timeline = []

        class HarvestModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                q = p['spec']['qid']
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if not obs:
                    timeline.append((role, q))
                    val = '1' if q == 'Q1' else '2'
                    code = f"import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({{'answer': '{val}'}}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                val = '1' if q == 'Q1' else '2'
                return {'action': {
                    'answer': val, 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'ok'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, HarvestModel(), model_key='fake', workers=2, model_slots=2,
                         pool_root=self.base / 'pool-harvest', schedule_policy='pipelined').run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified')
        self.assertEqual(out['questions']['Q2']['status'], 'verified')
        self.assertFalse((task / 'runtime' / 'harvest.flag').exists(), 'harvest.flag should auto-clear after all answered')
        # First 2 entries in timeline must BOTH be solve (verify gated until all questions answered!)
        self.assertEqual([r for r, _ in timeline[:2]], ['solve', 'solve'], timeline)
        self.assertEqual([r for r, _ in timeline[2:4]], ['verify', 'verify'], timeline)

    def test_reopen_brief_verify_grace_reopen_l2_timezone_and_net_traffic_routing(self):
        import pf_experts
        # 1. net_traffic routing picks up PCAP block/file context
        pcap_spec = {'qid': 'Q120', 'text': '分析服务器网络封包，找出攻击者连接的端口？', 'intent': {'route': 'records'}}
        routed = pf_experts.select(pcap_spec, context_hint='WKH-03 网络封包 capture.pcapng')
        self.assertEqual(routed[0], 'net_traffic', routed)

        # 2. reopen_brief passed ONLY to reopened solve (never verify), timezone_rule injected on time question
        task = self.base / 'case_brief_tz'
        media = self.base / 'media_brief_tz'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('TS=17:56:33\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('用户最后登录的时间是什么？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['ev']
        }})
        seen_solve_brief = []
        seen_verify_brief = []
        seen_tz_rule = []
        solve_round = [0]

        class BriefTzModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if p['control'].get('timezone_rule'):
                    seen_tz_rule.append(role)
                if role == 'solve' and p['control'].get('reopen_brief'):
                    seen_solve_brief.append(p['control']['reopen_brief'])
                if role == 'verify' and p['control'].get('reopen_brief'):
                    seen_verify_brief.append(p['control']['reopen_brief'])
                if role == 'solve':
                    if not obs:
                        solve_round[0] += 1
                        ans = '09:56:33' if solve_round[0] == 1 else '17:56:33'
                        code = f"import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({{'answer': '{ans}'}}))\n"
                        return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                    ans = '09:56:33' if solve_round[0] == 1 else '17:56:33'
                    return {'action': {
                        'answer': ans, 'confidence': 0.85, 'evidence': [obs[-1]['call_id']],
                        'artifact': {}, 'alternatives': [], 'reason': 'ok'
                    }, 'usage': {}, 'elapsed': 0.01}
                # Verify always returns 17:56:33 -> conflict in round 1, verified in round 2!
                if not obs:
                    code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': '17:56:33'}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}}, 'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': '17:56:33', 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'verified tz'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, BriefTzModel(), model_key='fake',
                         pool_root=self.base / 'pool-brief-tz', questions=['Q1'],
                         reopen_limit=1).run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        self.assertTrue(seen_tz_rule, 'timezone_rule should be injected for time questions')
        self.assertTrue(seen_solve_brief, 'reopen_brief should be injected into reopened solve')
        self.assertEqual(seen_solve_brief[0].get('prev_solve_answer'), '09:56:33')
        self.assertIn('ev', (seen_solve_brief[0].get('visited_paths') or {}).get('sources') or [])
        self.assertEqual(seen_verify_brief, [], 'reopen_brief MUST NEVER leak to verify!')

        # 3. tiered mode defaults reopen_l2=False (L2 NOT reopened even when reopen_limit=1) + max_question_tokens verify grace
        task2 = self.base / 'case_grace_l2'
        media2 = self.base / 'media_grace_l2'
        task2.mkdir(); media2.mkdir(); (task2 / 'questions').mkdir()
        (media2 / 'ev.txt').write_text('A=1\nB=2\n', encoding='utf-8')
        (task2 / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media2 / 'ev.txt')}}), encoding='utf-8')
        (task2 / 'questions' / 'Q1.md').write_text('提取A？', encoding='utf-8')
        (task2 / 'questions' / 'Q2.md').write_text('提取B？', encoding='utf-8')
        atomic(task2 / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']},
            'Q2': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']},
        })
        verify_ran = {'Q1': 0, 'Q2': 0}

        class GraceAndNoReopenL2Model:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                q = p['spec']['qid']
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if role == 'verify':
                    verify_ran[q] += 1
                if not obs:
                    ans = '1' if q == 'Q1' else '2'
                    code = f"import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({{'answer': '{ans}'}}))\n"
                    tok = 20000 if (q == 'Q2' and role == 'solve') else 1000
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}},
                            'usage': {'input': tok, 'output': 50, 'totalTokens': tok + 50}, 'elapsed': 0.01}
                if q == 'Q2' and role == 'solve' and not p['control'].get('final_only'):
                    # Second solve step crosses max_question_tokens=50000 -> schedule cancels tool & sets closing=True + token_cap_hit=True
                    return {'action': {'tool': 'run_python', 'args': {'code': 'print("extra")', 'files': [fid]}},
                            'usage': {'input': 40000, 'output': 50, 'totalTokens': 40050}, 'elapsed': 0.01}
                ans = '1' if q == 'Q1' else '2'
                conf = 0.95 if q == 'Q1' else (0.84 if role == 'solve' else 0.92)
                return {'action': {
                    'answer': ans, 'confidence': conf, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'ok'
                }, 'usage': {'input': 1000, 'output': 50, 'totalTokens': 1050}, 'elapsed': 0.01}

        out2 = rt.Runtime(task2, media2, GraceAndNoReopenL2Model(), model_key='fake', workers=2, model_slots=2,
                          pool_root=self.base / 'pool-grace-l2', verify_mode='tiered',
                          reopen_limit=1, max_question_tokens=50000).run()
        # Q1 fast L2 stays L2 and is NOT reopened because tiered defaults reopen_l2=False!
        self.assertEqual(out2['questions']['Q1']['status'], 'verified_light')
        self.assertEqual(verify_ran['Q1'], 0)
        self.assertEqual(out2['metrics']['reopens'], 0)
        # Q2 hit max_question_tokens during solve, yet verify STILL got +350k grace and verified L3!
        self.assertEqual(out2['questions']['Q2']['status'], 'verified', out2['questions'])
        self.assertGreaterEqual(verify_ran['Q2'], 2)
        self.assertTrue(out2['questions']['Q2']['token_cap_hit'])

    def test_unknown_tool_self_corrects_without_handoff(self):
        task = self.base / 'case_unknown_tool'
        media = self.base / 'media_unknown_tool'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'cap.txt').write_text('PASS=admin123\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'cap': {'kind': 'file', 'path': str(media / 'cap.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取管理员密码？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['cap']
        }})
        feedbacks = []
        slips = [0]

        class UnknownToolModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                fb = (p['control'].get('progress') or {}).get('feedback') or p['control'].get('feedback') or ''
                if not fb and 'tools_index.json' in text:
                    fb = text
                if fb:
                    feedbacks.append(fb)
                if role == 'solve' and slips[0] < 2:
                    slips[0] += 1
                    # 2 consecutive unknown CLI tool calls must stay in-session (0 handoff) with tools_index hint
                    return {'action': {'tool': 'tshark', 'args': {'cmd': '-r test.pcap'}},
                            'usage': {}, 'elapsed': 0.01}
                if not obs:
                    code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': 'admin123'}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}},
                            'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': 'admin123', 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'ok'
                }, 'usage': {}, 'elapsed': 0.01}

        out = rt.Runtime(task, media, UnknownToolModel(), model_key='fake',
                         pool_root=self.base / 'pool-unknown-tool', questions=['Q1']).run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        self.assertEqual(out['metrics']['handoffs'], 0, '2 unknown-tool slips must self-correct without handoff')
        self.assertGreaterEqual(out['metrics']['replans'], 2)
        self.assertTrue(any('tools_index.json' in fb and 'tshark' in fb for fb in feedbacks), feedbacks)

    def test_carrier_first_routing_and_in_session_load_expert(self):
        import pf_experts
        # 1. Bare pcap -> net_traffic directly; Disk image asking about network packet -> carrier (server_db) + suggested net_traffic
        pcap_spec = {'qid': 'Q120', 'text': '请根据参赛材料 WKH-03 回答：分析无线网络封包侧录纪录中的 HTTP POST 密码？', 'intent': {'route': 'records'}}
        bare_rt = pf_experts.routing(pcap_spec, context_hint='WKH-03 网络封包 capture.pcapng', carrier_is_disk_image=False)
        self.assertEqual(bare_rt['primary'], 'net_traffic')
        self.assertEqual(bare_rt['suggested_load_experts'], [])

        disk_rt = pf_experts.routing(pcap_spec, context_hint='WKH-03 网络封包 WKH-03.E01', carrier_is_disk_image=True)
        self.assertEqual(disk_rt['primary'], 'server_db', disk_rt)
        self.assertEqual(disk_rt['suggested_load_experts'], ['net_traffic'], disk_rt)

        # 2. In-session load_expert delivers playbook ONCE without handoff or session restart, and exports PF_META_DIR/experts/index.json
        task = self.base / 'case_load_expert'
        media = self.base / 'media_load_expert'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('PORT=2020\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('分析无线网络封包端口？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['ev']
        }})
        seen_playbooks = []
        session_ids = []
        step = [0]

        class LoadExpertModel:
            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                obs = p['observations']
                fid = p['control']['content']['files'][0]['id']
                if role == 'solve':
                    session_ids.append((p['control'].get('session') or {}).get('session_id'))
                    pb = p['control'].get('loaded_expert_playbook')
                    seen_playbooks.append(pb)
                    step[0] += 1
                    if step[0] == 1:
                        return {'action': {'action': 'load_expert', 'name': 'net_traffic'},
                                'usage': {}, 'elapsed': 0.01}
                if not obs:
                    code = "import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({'answer': '2020'}))\n"
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': [fid]}},
                            'usage': {}, 'elapsed': 0.01}
                return {'action': {
                    'answer': '2020', 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'ok'
                }, 'usage': {}, 'elapsed': 0.01}

        runtime = rt.Runtime(task, media, LoadExpertModel(), model_key='fake',
                             pool_root=self.base / 'pool-load-expert', questions=['Q1'])
        out = runtime.run()
        self.assertEqual(out['questions']['Q1']['status'], 'verified', out['questions'])
        self.assertEqual(out['metrics']['handoffs'], 0, 'load_expert must NOT trigger handoff')
        self.assertEqual(out['metrics']['expert_loads'], 1)
        # Same session_id before and after load_expert!
        self.assertEqual(len(set(session_ids)), 1, session_ids)
        # Playbook delivered ONCE on turn 2, then cleared on turn 3 (zero repeat bloat)!
        self.assertIsNone(seen_playbooks[0])
        self.assertIsInstance(seen_playbooks[1], dict)
        self.assertEqual(seen_playbooks[1]['expert_id'], 'net_traffic')
        self.assertIsNone(seen_playbooks[2], 'playbook should not be resent after delivery')
        # PF_META_DIR/experts/index.json and net_traffic.md exported cleanly
        self.assertTrue((runtime.meta_dir / 'experts' / 'index.json').is_file())
        self.assertTrue((runtime.meta_dir / 'experts' / 'net_traffic.md').is_file())

    def test_natural_blocks_shared_scratch_and_dynamic_split_events(self):
        task = self.base / 'case_dyn_block'
        media = self.base / 'media_dyn_block'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('KEY=VALUE\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        specs = {}
        for i in range(1, 6):
            q = f'Q{i}'
            (task / 'questions' / f'{q}.md').write_text(f'提取第 {i} 项值？', encoding='utf-8')
            specs[q] = {'question_type': 'fill_blank', 'answer_type': 'text',
                        'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']}
        atomic(task / 'question-specs.json', specs)
        atomic(task / 'blocks.json', {
            'blocks': [{'id': 'B1', 'title': 'Natural Block 1', 'questions': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5']}]
        })

        seen_shared = {}
        verify_shared = []
        handle_creations = []
        scout_qid = [None]

        class DynFakeHandle:
            def __init__(self, rec):
                self.key = rec.block_id or rec.session_id
                self.role = rec.role
                self.alive = True
                self.work_dir = rec.work_dir
                self.new_sessions = 0
                handle_creations.append((rec.role, rec.block_id, str(rec.work_dir)))

            def new_session(self):
                self.new_sessions += 1
                return True

            def close(self):
                self.alive = False

            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                role = p['control']['role']
                qid = p['spec']['qid']
                obs = p['observations']
                if role == 'verify':
                    verify_shared.append(p['control'].get('shared_scratch_files'))
                else:
                    if scout_qid[0] is None:
                        scout_qid[0] = qid
                    if p['control'].get('shared_scratch_files'):
                        seen_shared[qid] = p['control']['shared_scratch_files']
                if not obs:
                    fid = p['control']['content']['files'][0]['id'] if p['control'].get('content') else None
                    idx = qid[1:]
                    if role == 'solve' and qid == scout_qid[0]:
                        # First question acts as scout: writes shared recon file into scratch/ and finishes!
                        code = (
                            "import json, pathlib\n"
                            "pathlib.Path('scratch/block_index.json').write_text(json.dumps({'found': 'ok'}))\n"
                            f"pathlib.Path('result.json').write_text(json.dumps({{'answer': 'V{idx}'}}))\n"
                        )
                    else:
                        code = (
                            "import json, pathlib\n"
                            f"pathlib.Path('result.json').write_text(json.dumps({{'answer': 'V{idx}'}}))\n"
                        )
                    args = {'code': code, 'files': [fid]} if fid else {'code': code}
                    # Simulate high context on scout so Event A clean-rotates before next sibling reuses B1
                    usage = {'input': 90000, 'cacheRead': 0, 'output': 50, 'totalTokens': 90050} if (role == 'solve' and qid == scout_qid[0]) else {'input': 2000, 'output': 50, 'totalTokens': 2050}
                    return {'action': {'tool': 'run_python', 'args': args}, 'usage': usage, 'elapsed': 0.01}
                idx = qid[1:]
                return {'action': {
                    'answer': f'V{idx}', 'confidence': 0.95, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'ok'
                }, 'usage': {'input': 1000, 'output': 50, 'totalTokens': 1050}, 'elapsed': 0.01}

        runtime = rt.Runtime(
            task, media, None, model_key='fake', pool_root=self.base / 'pool-dyn-blk',
            questions=['Q1', 'Q2', 'Q3', 'Q4', 'Q5'], workers=3, model_slots=3, question_window=5,
            session_mode='rpc', schedule_policy='pipelined', verify_mode='tiered',
            block_sessions=True, block_max_questions=0, compact_soft_tokens=128_000,
            rpc_factory=lambda rec, mgr: DynFakeHandle(rec),
        )
        out = runtime.run()
        self.assertEqual(out['verified_light'] + out['verified'], 5, out['questions'])
        # Startup kept natural block B1 intact; after Q1 recon, Event C work-stealing fanned out dynamic subblocks!
        self.assertGreaterEqual(out['metrics'].get('work_steals', 0), 1, out['metrics'])
        self.assertGreaterEqual(out['metrics'].get('dynamic_splits', 0), 1, out['metrics'])
        self.assertEqual(out['metrics']['handoffs'], 0)
        # All solve handles (original B1 + dynamically stolen B1#D*) shared the EXACT same block_B1/work dir!
        solve_wdirs = {wd for role, _, wd in handle_creations if role == 'solve'}
        self.assertEqual(len(solve_wdirs), 1, handle_creations)
        self.assertTrue(any('block_B1' in wd for wd in solve_wdirs), solve_wdirs)
        # Siblings saw Q1's scratch/block_index.json via control.shared_scratch_files!
        self.assertTrue(any(any('block_index.json' in f['path'] for f in files) for files in seen_shared.values()), seen_shared)
        # Verify never sees solve's shared_scratch_files
        self.assertTrue(all(v is None for v in verify_shared), verify_shared)

        # Direct unit check of Event B (detach_straggler): preserves live handle without closing it!
        import pf_session_manager as psm
        mgr2 = psm.SessionManager(
            runtime, specs, {}, mode='rpc', session_slots=2,
            block_sessions=True, question_subblock={'Q1': 'B1', 'Q2': 'B1'},
            question_root_block={'Q1': 'B1', 'Q2': 'B1'},
            rpc_factory=lambda rec, mgr: DynFakeHandle(rec),
        )
        self.assertTrue(mgr2.acquire('Q1', 'solve'))
        h_before, _ = mgr2._ensure_handle(mgr2.binding('Q1', 'solve'))
        self.assertFalse(mgr2.acquire('Q2', 'solve'))  # Q2 blocked on blk:B1 while Q1 holds it
        self.assertTrue(mgr2.detach_straggler('Q1'))
        self.assertTrue(h_before.alive)  # Live handle NOT closed!
        self.assertIs(mgr2._handles.get(mgr2.binding('Q1', 'solve').session_id), h_before)
        self.assertTrue(mgr2.acquire('Q2', 'solve'))  # Q2 immediately unblocked on blk:B1!
        mgr2.close()

    def test_shared_facts_isolation_heavy_fastpaths_and_verify_yield_ordering(self):
        # 1. Verify heavy-forensics playbooks expose fast-path recipes and updated keywords
        import pf_experts
        pf_experts._CACHE.clear()
        pkgs = pf_experts.load_packages()
        self.assertIn('shared_facts.json', pkgs['mem_forensics']['guidance'].get('主路径', ''))
        self.assertIn('shared_facts.json', pkgs['reverse']['guidance'].get('主路径', ''))
        self.assertIn('shared_facts.json', pkgs['file_stego']['guidance'].get('主路径', ''))
        self.assertIn('veracrypt', pkgs['file_stego']['route_keywords'])
        self.assertIn('ransom', pkgs['mem_forensics']['route_keywords'])

        # 2. Verify solve-only shared_facts.json propagation & strict verify isolation + tiered skip/yield ordering
        task = self.base / 'case_dir23'
        media = self.base / 'media_dir23'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('KEY=PASS_42\nVAL1=ALPHA\nVAL2=BETA\nVAL3=A,B\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'blocks.json').write_text(json.dumps({
            'blocks': [{'id': 'B1', 'title': '加密链测试', 'questions': ['Q1', 'Q2', 'Q3']}]
        }, ensure_ascii=False), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取 VAL1？', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('（多选）提取 VAL3？\nA. 一\nB. 二', encoding='utf-8')
        (task / 'questions' / 'Q3.md').write_text('提取 VAL2？', encoding='utf-8')
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['ev']},
            'Q2': {'question_type': 'multi_choice', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['ev']},
            'Q3': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['ev']},
        })

        seen_shared_facts = {}
        verify_order = []

        class Dir23Handle:
            def __init__(self, rec):
                self.rec = rec
                self.alive = True
                self.step = 0

            def new_session(self):
                return True

            def close(self):
                self.alive = False

            def run(self, text, directory, timeout, cancelled):
                self.step += 1
                p = json.loads(text.splitlines()[-1])
                q = p['spec']['qid']
                role = p['control']['role']
                if role == 'solve':
                    if 'shared_facts' in p['control']:
                        seen_shared_facts[(q, role)] = p['control']['shared_facts']
                else:
                    if 'shared_facts' in p['control'] or 'shared_scratch_files' in p['control']:
                        seen_shared_facts[(q, role)] = 'LEAKED'
                    if q not in verify_order:
                        verify_order.append(q)
                obs = p.get('observations') or []
                fid = (p['control'].get('content') or {}).get('files', [{}])[0].get('id', '')
                ans_map = {'Q1': 'ALPHA', 'Q2': 'A,B', 'Q3': 'BETA'}
                ans = ans_map[q]
                if not obs:
                    if q == 'Q1' and role == 'solve':
                        code = (
                            "import json, pathlib\n"
                            "pathlib.Path('scratch/shared_facts.json').write_text(json.dumps({'vc_pass': 'PASS_42'}))\n"
                            "pathlib.Path('result.json').write_text(json.dumps({'answer': 'ALPHA'}))\n"
                        )
                    else:
                        code = f"import json, pathlib\npathlib.Path('result.json').write_text(json.dumps({{'answer': {ans!r}}}))\n"
                    args = {'code': code, 'files': [fid]} if fid else {'code': code, 'files': []}
                    return {'action': {'tool': 'run_python', 'args': args},
                            'usage': {'input': 500, 'output': 60, 'totalTokens': 560}, 'elapsed': 0.01}
                # Q1 conf=0.45 (<0.80 -> skip doomed blind verify, preserve solve answer for reopen)
                # Q2 multi_choice conf=0.92 -> full verify (yield rank 2)
                # Q3 conf=0.82 -> light_review verify (yield rank 3, must run BEFORE Q2!)
                conf_map = {'Q1': 0.45, 'Q2': 0.92, 'Q3': 0.82}
                conf = conf_map[q] if role == 'solve' else 0.92
                return {'action': {
                    'answer': ans, 'confidence': conf, 'evidence': [obs[-1]['call_id']],
                    'artifact': {}, 'alternatives': [], 'reason': 'done'
                }, 'usage': {'input': 500, 'output': 60, 'totalTokens': 560}, 'elapsed': 0.01}

        out = rt.Runtime(
            task, media, Model(), model_key='fake', workers=2, model_slots=1,
            question_window=1, session_mode='rpc', block_sessions=True,
            schedule_policy='solve_first', verify_mode='tiered', reopen_limit=0,
            pool_root=self.base / 'pool-dir23',
            rpc_factory=lambda rec, mgr: Dir23Handle(rec),
        ).run()

        self.assertEqual(seen_shared_facts.get(('Q2', 'solve')), {'vc_pass': 'PASS_42'}, seen_shared_facts)
        self.assertEqual(seen_shared_facts.get(('Q3', 'solve')), {'vc_pass': 'PASS_42'}, seen_shared_facts)
        for qk in ('Q1', 'Q2', 'Q3'):
            self.assertNotIn((qk, 'verify'), seen_shared_facts, 'verify must never receive solve shared_facts')
        # Q1 (<0.80) skips doomed blind verify completely; Q3 (light_review) verifies BEFORE Q2 (full)!
        self.assertEqual(verify_order, ['Q3', 'Q2'], f'expected [Q3, Q2] (skipping Q1), got {verify_order}')
        self.assertEqual(out['questions']['Q1']['status'], 'insufficient')
        self.assertEqual(out['questions']['Q1']['answer'], 'ALPHA')
        self.assertEqual(out['questions']['Q2']['status'], 'verified')
        self.assertEqual(out['questions']['Q3']['status'], 'verified')

        # 3. Verify transient pi_error gets extra retry resilience (up to 5 retries even when retries=2)
        rt_retry = rt.Runtime(task, media, Model(), model_key='fake', retries=2, pool_root=self.base / 'pool-retry')
        row_t = {'qid': 'Q1', 'status': 'solving', 'attempt': 0, 'reason': '', 'ready': 0}
        for i in range(4):
            rt_retry.failure(row_t, 'pi_error')
            self.assertEqual(row_t['status'], 'solving', f'pi_error attempt {i+1} should retry, not fail')
            self.assertEqual(row_t['reason'], 'retry:pi_error')
        self.assertEqual(row_t['attempt'], 4)
        # Normal timeout still obeys retries=2
        row_to = {'qid': 'Q2', 'status': 'solving', 'attempt': 0, 'reason': '', 'ready': 0}
        rt_retry.failure(row_to, 'timeout')
        rt_retry.failure(row_to, 'timeout')
        self.assertEqual(row_to['status'], 'solving')
        rt_retry.failure(row_to, 'timeout')
        self.assertEqual(row_to['status'], 'failed')

    def test_xiezhi_four_root_fixes(self):
        """Verify Xiezhi 82Q root fixes:
        1. Oversized non-image files (stageable=False) exposed via inputs/manifest.json['readonly_files'] + replay check.
        2. tools_index.json auto-registers project tools/*.py helpers (vc_mount, png_repair, image_carrier, etc.).
        3. tools/png_repair.py repairs IHDR height corruption via CRC32 and salvages truncated IDAT scanlines.
        4. Local solve budget relaxes max_tool_calls above 8; solve abstain/checkpoint harvests partial clues to shared_facts.json without leaking to verify.
        """
        import struct
        import zlib
        import subprocess

        # 1. png_repair.py: IHDR height corruption + truncated IDAT partial-row salvage
        png_tool = Path(__file__).resolve().parents[1] / 'tools' / 'png_repair.py'
        self.assertTrue(png_tool.is_file(), f'missing {png_tool}')

        def _make_png(w, h, rgb=(10, 120, 220)):
            def _chunk(ct, data):
                return struct.pack('>I', len(data)) + ct + data + struct.pack('>I', zlib.crc32(ct + data) & 0xffffffff)
            ihdr = struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0)
            raw_rows = b''.join(b'\x00' + bytes(rgb) * w for _ in range(h))
            idat = zlib.compress(raw_rows)
            return b'\x89PNG\r\n\x1a\n' + _chunk(b'IHDR', ihdr) + _chunk(b'IDAT', idat) + _chunk(b'IEND', b'')

        good_png = _make_png(24, 30, (25, 180, 90))
        # Corrupt IHDR height from 30 -> 10 (leaving original CRC so CRC brute-force recovers 30)
        bad_ihdr = bytearray(good_png)
        bad_ihdr[20:24] = struct.pack('>I', 10)
        p_ihdr = self.base / 'bad_ihdr.png'
        p_ihdr_dir = self.base / 'fixed_ihdr_dir'
        p_ihdr.write_bytes(bytes(bad_ihdr))
        r1 = subprocess.run([sys.executable, str(png_tool), '--input', str(p_ihdr), '--out-dir', str(p_ihdr_dir)],
                            capture_output=True, text=True, timeout=30)
        self.assertEqual(r1.returncode, 0, r1.stderr)
        j1 = json.loads(r1.stdout.strip().splitlines()[-1])
        self.assertTrue(j1['ok'], j1)
        self.assertIn('repaired_ihdr_wh:24x30', j1.get('actions') or [], j1)
        self.assertEqual(j1.get('expected_rows'), 30, j1)
        self.assertTrue((p_ihdr_dir / 'repaired_ihdr.png').is_file())

        # Truncated IDAT (cut off last 50% of compressed PNG, no IEND)
        # Use non-repeating row patterns so compressed IDAT is multi-block and truncates mid-image
        ihdr2 = struct.pack('>IIBBBBB', 40, 40, 8, 2, 0, 0, 0)
        rows2 = b''.join(
            b'\x00' + bytes(v for x in range(40) for v in ((x * 7 + y * 13) % 251, (x * 3 + y * 5) % 251, (x + y * 17) % 251))
            for y in range(40)
        )
        comp2 = zlib.compress(rows2, 1)
        trunc_idat = comp2[:len(comp2) // 2]
        trunc_png = (
            b'\x89PNG\r\n\x1a\n'
            + struct.pack('>I', len(ihdr2)) + b'IHDR' + ihdr2 + struct.pack('>I', zlib.crc32(b'IHDR' + ihdr2) & 0xffffffff)
            + struct.pack('>I', len(trunc_idat)) + b'IDAT' + trunc_idat
        )
        p_trunc = self.base / 'trunc.png'
        p_trunc_dir = self.base / 'fixed_trunc_dir'
        p_trunc.write_bytes(trunc_png)
        r2 = subprocess.run([sys.executable, str(png_tool), '--input', str(p_trunc), '--out-dir', str(p_trunc_dir)],
                            capture_output=True, text=True, timeout=30)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        j2 = json.loads(r2.stdout.strip().splitlines()[-1])
        self.assertTrue(j2['ok'], j2)
        self.assertGreater(j2.get('recovered_rows', 0), 5, j2)
        self.assertTrue((p_trunc_dir / 'repaired_clean.png').is_file())

        # 3. tools_index.json auto-registers helpers + readonly_files manifest + partial clue harvest
        task = self.base / 'task-xiezhi-fix'
        media = self.base / 'media-xiezhi-fix'
        (task / 'questions').mkdir(parents=True)
        media.mkdir(parents=True)
        dmp = media / 'HACKER.dmp'
        dmp.write_bytes(b'MEMDUMP_MAGIC_KEY=ABCD1234' + b'\x00' * 1024)
        (task / 'content-sources.json').write_text(
            json.dumps({'e_dmp': {'kind': 'file', 'path': str(dmp)}}), encoding='utf-8')
        (task / 'blocks.json').write_text(json.dumps({
            'blocks': [
                {'id': 'B6A', 'title': '内存取证-A', 'questions': ['Q1']},
                {'id': 'B6B-C1', 'title': '内存取证-B', 'questions': ['Q2']},
            ]
        }, ensure_ascii=False), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('分析 HACKER.dmp 内存镜像的进程？', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('提取 HACKER.dmp 中的 KEY？', encoding='utf-8')
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['e_dmp']},
            'Q2': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['e_dmp']},
        })

        seen_manifest = {}
        seen_shared = {}

        class FixModel:
            def __init__(self):
                self.name = 'fake-xiezhi'
                self.calls = 0

        class FixHandle:
            def __init__(self, rec):
                self.rec = rec
                self.alive = True

            def new_session(self):
                return True

            def close(self):
                self.alive = False

            def run(self, text, directory, timeout, cancelled):
                p = json.loads(text.splitlines()[-1])
                q = p['spec']['qid']
                role = p['control']['role']
                if 'shared_facts' in p['control']:
                    seen_shared[(q, role)] = p['control']['shared_facts']
                obs = p.get('observations') or []
                if q == 'Q1' and role == 'solve':
                    if not obs:
                        # Use files=[] and read readonly_files from inputs/manifest.json!
                        code = (
                            "import json, pathlib\n"
                            "m = json.loads(pathlib.Path('inputs/manifest.json').read_text(encoding='utf-8'))\n"
                            "rf = m.get('readonly_files') or []\n"
                            "raw = pathlib.Path(rf[0]['original_path']).read_bytes()[:64].decode('ascii','ignore') if rf else ''\n"
                            "print(json.dumps({'ro_count': len(rf), 'snippet': raw}))\n"
                        )
                        return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': []}},
                                'usage': {'input': 300, 'output': 40, 'totalTokens': 340}, 'elapsed': 0.01}
                    seen_manifest['Q1'] = obs[-1]
                    # Abstain on Q1 to trigger _harvest_partial_clues_to_shared_facts!
                    return {'action': {'abstain': True, 'gap': 'no_progress', 'reason': 'Found MEMDUMP_MAGIC_KEY in HACKER.dmp'},
                            'usage': {'input': 300, 'output': 40, 'totalTokens': 340}, 'elapsed': 0.01}
                # Q2 solve & verify: check Q2 solve sees _partial_Q1, verify NEVER sees it
                if not obs:
                    code = (
                        "import json, pathlib\n"
                        "m = json.loads(pathlib.Path('inputs/manifest.json').read_text(encoding='utf-8'))\n"
                        "p = pathlib.Path(m['readonly_files'][0]['original_path'])\n"
                        "txt = p.read_bytes()[:32].decode('ascii','ignore')\n"
                        "key = txt.split('KEY=')[1][:8]\n"
                        "pathlib.Path('result.json').write_text(json.dumps({'answer': key}))\n"
                    )
                    return {'action': {'tool': 'run_python', 'args': {'code': code, 'files': []}},
                            'usage': {'input': 300, 'output': 40, 'totalTokens': 340}, 'elapsed': 0.01}
                return {'action': {'answer': 'ABCD1234', 'confidence': 0.82 if role == 'solve' else 0.92,
                                   'evidence': [obs[-1]['call_id']],
                                   'artifact': {}, 'alternatives': [], 'reason': 'found'},
                        'usage': {'input': 300, 'output': 40, 'totalTokens': 340}, 'elapsed': 0.01}

        # Force HACKER.dmp to be unstageable (simulate >64MB oversized non-image .dmp file)
        import pf_bridge
        orig_stageable = pf_bridge.ContentBridge.stageable
        pf_bridge.ContentBridge.stageable = lambda self_b, mid, limit=64 * 1024 * 1024: False
        try:
            engine = rt.Runtime(
                task, media, FixModel(), model_key='fake', workers=1, model_slots=1,
                question_window=1, session_mode='rpc', block_sessions=True,
                model_mode='local', schedule_policy='solve_first', verify_mode='tiered',
                reopen_limit=0, pool_root=self.base / 'pool-xiezhi-fix',
                rpc_factory=lambda rec, mgr: FixHandle(rec),
            )
            out = engine.run()
            # Check relaxed local solve budget (cost 24/40 aligned with max_tool_calls <=16) while verify stays <=6
            sb_solve = engine.sessions.records[('Q1', 'solve')].budget_profile
            sb_verify = engine.sessions.records[('Q1', 'verify')].budget_profile
            self.assertGreater(int(sb_solve.get('max_tool_calls', 0)), 8, sb_solve)
            self.assertLessEqual(int(sb_solve.get('max_tool_calls', 0)), 16, sb_solve)
            self.assertGreaterEqual(float(sb_solve.get('hard_cost', 0)), 24.0, sb_solve)
            self.assertLessEqual(float(sb_solve.get('hard_cost', 0)), 40.0, sb_solve)
            self.assertLessEqual(int(sb_verify.get('max_tool_calls', 0)), 6, sb_verify)
            # Check step_cost() never charges 8+ MiB penalty on zero-copy unstageable files
            fake_row = {'qid': 'Q1', 'role': 'solve', 'next_call': {'tool': 'run_python', 'args': {'code': 'pass', 'files': []}}, 'receipts': {}}
            scost, _ = engine.step_cost(fake_row, 'tool')
            self.assertLessEqual(scost, 1.5, f'unstageable readonly file should not explode step_cost: {scost}')
            # Check B6A and B6B-C1 unified into single natural root block 'B6' sharing one scratch/
            self.assertEqual(engine.question_root_block.get('Q1'), 'B6')
            self.assertEqual(engine.question_root_block.get('Q2'), 'B6')
            self.assertEqual(engine.sessions.records[('Q1', 'solve')].work_dir,
                             engine.sessions.records[('Q2', 'solve')].work_dir)
            # Check local mode did NOT wipe warm block session on Q1->Q2 switch (no premature dynamic_splits)
            self.assertEqual(out['metrics'].get('dynamic_splits', 0), 0, out['metrics'])
            # Check tools_index.json registered helper scripts
            tidx = json.loads((engine.meta_dir / 'tools_index.json').read_text(encoding='utf-8'))
            for helper_key in ('vc_mount', 'png_repair', 'image_carrier', 'bitlocker_keys', 'mft_query'):
                self.assertIn(helper_key, tidx.get('local_tools') or {}, f'missing {helper_key} in tools_index.json')
        finally:
            pf_bridge.ContentBridge.stageable = orig_stageable

        self.assertEqual(out['questions']['Q1']['status'], 'insufficient')
        self.assertEqual(out['questions']['Q2']['status'], 'verified')
        self.assertEqual(out['questions']['Q2']['answer'], 'ABCD1234')
        # Q2 solve received Q1's harvested partial clue; Q2 verify did NOT!
        self.assertIn('_partial_Q1', seen_shared.get(('Q2', 'solve')) or {}, seen_shared)
        self.assertNotIn(('Q2', 'verify'), seen_shared, 'verify must never receive harvested solve partial clues')

    def test_dynamic_block_v2_event_c_priority_window_no_clog_and_detach_headroom(self):
        """Regression test for the 4 unified (online+local) dynamic-block fixes:
        1. active_questions never admits a 2nd solve sibling from the same sub-block (no window clogging),
           and solve_target aligns with question_window even when model_slots < question_window.
        2. Event C (work_steal) runs BEFORE Event B and steals tail siblings without detaching
           normal high-token warm questions (no 0.70x token false-detach).
        3. Event B (straggler_detach) is bounded by remaining idle_slots, never over-detaches,
           and detached attempt=0 questions keep 1.25x block compaction headroom (no 55k->44k cliff).
        4. Event A records context_rotations + rec.compactions without inflating dynamic_splits,
           while Event B/C persist to dynamic-splits.jsonl and session-routing.json.
        """
        task = self.base / 'case_dyn_v2'
        media = self.base / 'media_dyn_v2'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('OK=1\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        specs = {}
        for i in range(1, 9):
            q = f'Q{i}'
            (task / 'questions' / f'{q}.md').write_text(f'提取项 {i}？', encoding='utf-8')
            specs[q] = {'question_type': 'fill_blank', 'answer_type': 'text',
                        'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']}
        atomic(task / 'question-specs.json', specs)
        atomic(task / 'blocks.json', {
            'blocks': [
                {'id': 'B1', 'title': 'Block 1', 'questions': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5']},
                {'id': 'B2', 'title': 'Block 2', 'questions': ['Q6', 'Q7', 'Q8']},
            ]
        })

        class DummyHandle:
            def __init__(self, rec):
                self.alive = True
                self.new_sessions = 0
                self.work_dir = rec.work_dir
            def new_session(self):
                self.new_sessions += 1
                return True
            def close(self):
                self.alive = False
            def run(self, text, directory, timeout, cancelled):
                return {'action': {'answer': 'OK', 'confidence': 0.95, 'evidence': [], 'artifact': {},
                                   'alternatives': [], 'reason': 'ok'},
                        'usage': {'input': 500, 'cacheRead': 0, 'output': 20, 'totalTokens': 520}, 'elapsed': 0.01}

        runtime = rt.Runtime(
            task, media, None, model_key='fake', pool_root=self.base / 'pool-dyn-v2',
            workers=5, model_slots=3, question_window=4, model_mode='local',
            context_limit_tokens=1_048_576, compact_soft_tokens=44_000,
            session_mode='rpc', schedule_policy='solve_first', verify_mode='tiered',
            block_sessions=True, block_max_questions=0,
            rpc_factory=lambda rec, mgr: DummyHandle(rec),
        )
        import pf_session_manager as psm
        def _wire_blocks(eng):
            eng.root_blocks = {'B1': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5'], 'B2': ['Q6', 'Q7', 'Q8']}
            eng.subblocks = {'B1': ['Q1', 'Q2', 'Q3', 'Q4', 'Q5'], 'B2': ['Q6', 'Q7', 'Q8']}
            eng.question_root_block = {q: ('B1' if int(q[1:]) <= 5 else 'B2') for q in eng.order}
            eng.question_subblock = dict(eng.question_root_block)
            eng.rows = {
                q: {'qid': q, 'role': 'solve', 'status': 'pending', 'revision': 0, 'turn': 0, 'attempt': 0,
                    'next_call': None, 'solve': {}, 'verify': {}, 'receipts': {'solve': [], 'verify': []}, 'ledgers': {}}
                for q in eng.order
            }
            eng.sessions = psm.SessionManager(
                eng, eng.specs, {}, mode='rpc',
                session_slots=0, block_sessions=True,
                question_subblock=eng.question_subblock, question_root_block=eng.question_root_block,
                context_limit_tokens=1_048_576, compact_soft_tokens=44_000,
                rpc_factory=lambda rec, mgr: DummyHandle(rec),
            )

        runtime.run_dir = runtime.root / 'runs' / 'unit_dyn_v2'
        runtime.run_dir.mkdir(parents=True, exist_ok=True)
        _wire_blocks(runtime)
        # Simulate Q1 active on B1 (high tokens=38k > 0.70*44k, 7 turns, 200s — normal local question, NOT straggler)
        # and Q6 active on B2 (recon_ready on both B1 and B2).
        self.assertTrue(runtime.sessions.acquire('Q1', 'solve'))
        self.assertTrue(runtime.sessions.acquire('Q6', 'solve'))
        r1 = runtime.sessions.binding('Q1', 'solve')
        r6 = runtime.sessions.binding('Q6', 'solve')
        h1, _ = runtime.sessions._ensure_handle(r1)
        h6, _ = runtime.sessions._ensure_handle(r6)
        r1.prompts_sent = 7; r1.model_turns = 7; r1.elapsed_s = 200.0; r1.prompt_tokens_last = 38_000
        runtime.sessions._handle_prompt_tokens_last['blk:B1'] = 38_000
        r6.prompts_sent = 3; r6.model_turns = 3; r6.elapsed_s = 40.0; r6.prompt_tokens_last = 12_000
        runtime.rows['Q1']['status'] = 'solving'
        runtime.rows['Q6']['status'] = 'solving'
        runtime.block_recon_ready.update({'B1', 'B2'})

        # solve_target must be 4 (= question_window), NOT 3 (= model_slots), so idle_slots = 4 - 2 = 2!
        runtime._maybe_dynamic_split_blocks(busy={'Q1', 'Q6'}, solve_only_phase=True)
        # Event C ran FIRST and absorbed both idle slots via work_steals; Event B did NOT false-detach Q1!
        self.assertEqual(runtime.sessions.work_steals, 2, runtime.sessions.summary())
        self.assertEqual(runtime.sessions.straggler_detaches, 0, runtime.sessions.summary())
        self.assertEqual(runtime.sessions.dynamic_splits, 2, runtime.sessions.summary())
        self.assertEqual(r1.block_id, 'B1')  # Q1 kept its warm block handle untouched!
        self.assertTrue(h1.alive)
        # Tail questions were stolen to B1#D2 / B2#D2 (contiguous locality!) and persisted to routing + jsonl
        self.assertIn('B1#D2', runtime.subblocks)
        splits_log = (runtime.run_dir / 'dynamic-splits.jsonl').read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(splits_log), 2)
        self.assertEqual(json.loads(splits_log[0])['kind'], 'work_steal')
        sr = json.loads((runtime.run_dir / 'session-routing.json').read_text(encoding='utf-8'))
        self.assertTrue(any('#D' in (v.get('solve') or {}).get('block_id', '') for v in sr['sessions'].values()))

        # Now verify Event B safety valve: when NO block is recon_ready (simulate fresh B1/B2 both stuck >= 12 turns),
        # with ONLY 1 idle slot left (question_window=3, 2 active), Event B detaches AT MOST 1 straggler!
        runtime2 = rt.Runtime(
            task, media, None, model_key='fake', pool_root=self.base / 'pool-dyn-v2b',
            workers=3, model_slots=3, question_window=3, model_mode='local',
            context_limit_tokens=1_048_576, compact_soft_tokens=44_000,
            session_mode='rpc', schedule_policy='solve_first', verify_mode='tiered',
            block_sessions=True, block_max_questions=0,
            rpc_factory=lambda rec, mgr: DummyHandle(rec),
        )
        runtime2.run_dir = runtime2.root / 'runs' / 'unit_dyn_v2b'
        runtime2.run_dir.mkdir(parents=True, exist_ok=True)
        _wire_blocks(runtime2)
        self.assertTrue(runtime2.sessions.acquire('Q1', 'solve'))
        self.assertTrue(runtime2.sessions.acquire('Q6', 'solve'))
        s1 = runtime2.sessions.binding('Q1', 'solve')
        s6 = runtime2.sessions.binding('Q6', 'solve')
        runtime2.sessions._ensure_handle(s1)
        runtime2.sessions._ensure_handle(s6)
        s1.prompts_sent = 13; s1.model_turns = 13; s1.elapsed_s = 360.0; s1.turns_since_compact = 5; s1.prompt_tokens_last = 48_000
        s6.prompts_sent = 12; s6.model_turns = 12; s6.elapsed_s = 310.0; s6.turns_since_compact = 5; s6.prompt_tokens_last = 48_000
        runtime2.rows['Q1']['status'] = 'solving'
        runtime2.rows['Q6']['status'] = 'solving'
        # Mid-flight guard (H4): while Q1/Q6 are in busy, Event B must NOT race-detach them!
        runtime2._maybe_dynamic_split_blocks(busy={'Q1', 'Q6'}, solve_only_phase=True)
        self.assertEqual(runtime2.sessions.straggler_detaches, 0, runtime2.sessions.summary())
        # Between steps (busy empty): neither B1 nor B2 is recon_ready yet -> Event C cannot run;
        # idle_slots = 3 - 2 = 1 -> Event B detaches ONLY Q1!
        runtime2._maybe_dynamic_split_blocks(busy=set(), solve_only_phase=True)
        self.assertEqual(runtime2.sessions.straggler_detaches, 1, runtime2.sessions.summary())
        self.assertIsNone(s1.block_id)
        self.assertEqual(s6.block_id, 'B2')  # Did NOT over-detach Q6!
        # Detached attempt=0 Q1 retains 1.25x block headroom (55k), so 48k tokens does NOT trigger immediate compaction!
        self.assertFalse(runtime2.sessions.maybe_compact('Q1', 'solve'))
        # At 56k (> 55k), compaction triggers normally.
        s1.prompt_tokens_last = 56_000
        self.assertTrue(runtime2.sessions.maybe_compact('Q1', 'solve'))

        # Verify Event A increments context_rotations + rec.compactions without inflating dynamic_splits!
        runtime2.sessions.release('Q6', 'solve', state='settled', reason='role_changed')
        runtime2.sessions._handle_last_qid['blk:B2'] = 'Q6'
        runtime2.sessions._handle_prompt_tokens_last['blk:B2'] = 52_000  # >= 55k * 0.90 (49.5k)
        runtime2.sessions.acquire('Q7', 'solve')
        ds_before = runtime2.sessions.dynamic_splits
        rot_before = runtime2.sessions.context_rotations
        runtime2.sessions.run_for('Q7', 'solve', runtime2.run_dir, 10.0, lambda: False, lambda full: 'prompt')
        self.assertEqual(runtime2.sessions.dynamic_splits, ds_before)
        self.assertEqual(runtime2.sessions.context_rotations, rot_before + 1)
        self.assertEqual(runtime2.sessions.binding('Q7', 'solve').compactions, 1)

        # Verify active_questions window never admits a 2nd solve sibling from the same sub-block!
        runtime3 = rt.Runtime(
            task, media, None, model_key='fake', pool_root=self.base / 'pool-dyn-v2c',
            workers=4, model_slots=3, question_window=4, model_mode='local',
            session_mode='rpc', schedule_policy='solve_first', verify_mode='tiered',
            block_sessions=True, block_max_questions=0,
            rpc_factory=lambda rec, mgr: DummyHandle(rec),
        )
        runtime3.run_dir = runtime3.root / 'runs' / 'unit_dyn_v2c'
        runtime3.run_dir.mkdir(parents=True, exist_ok=True)
        _wire_blocks(runtime3)
        # Pre-seed active_questions with Q1 (B1) and Q6 (B2); 2 window slots remain, NO recon_ready yet.
        # schedule() must NOT pull Q2 (B1) or Q7 (B2) into active_questions!
        runtime3.end = time.monotonic() + 3600
        runtime3.started = time.monotonic()
        runtime3.stopfile = runtime3.root / 'stop-unit-v2c'
        runtime3.store = rt.Journal(runtime3.root)
        runtime3.store.__enter__()
        try:
            runtime3.store.start({})
            class NoopExec:
                def submit(self, *a, **kw):
                    class F:
                        def done(self): return False
                    return F()
            runtime3.schedule(NoopExec())
            # Only 2 sub-blocks exist (B1, B2) -> active_questions MUST have at most 2 solve questions (1 per sub-block)!
            self.assertEqual(len(runtime3.active_questions), 2, runtime3.active_questions)
            sbs_in_win = {runtime3.question_subblock[q] for q in runtime3.active_questions}
            self.assertEqual(sbs_in_win, {'B1', 'B2'})
        finally:
            for _, _, held, _, _ in list(runtime3.running.values()):
                for p in held:
                    try:
                        p.release()
                    except Exception:
                        pass
            runtime3.running.clear()
            runtime3.store.__exit__(None, None, None)
        runtime.sessions.close(); runtime2.sessions.close(); runtime3.sessions.close()

    def test_audit_dep_deadlock_cascade_and_global_closing_freeze(self):
        task = self.base / 'case_audit_deadlock'
        media = self.base / 'media_audit_deadlock'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('OK=1\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('求 Q1？', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('基于 Q1 求 Q2？', encoding='utf-8')
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['ev']},
            'Q2': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['ev'], 'deps': ['Q1']},
        })

        class AbstainHandle:
            def __init__(self, rec):
                self.rec = rec; self.alive = True
            def new_session(self): return True
            def close(self): self.alive = False
            def run(self, text, directory, timeout, cancelled):
                return {'action': {'abstain': True, 'gap': 'artifact_missing', 'reason': 'not_found'},
                        'usage': {'input': 500, 'output': 20, 'totalTokens': 520}, 'elapsed': 0.01}

        runtime = rt.Runtime(
            task, media, None, model_key='fake', pool_root=self.base / 'pool-audit-dl',
            workers=1, model_slots=1, question_window=1,
            session_mode='rpc', schedule_policy='solve_first', verify_mode='directed',
            reopen_limit=0, rpc_factory=lambda rec, mgr: AbstainHandle(rec),
        )
        out = runtime.run()
        self.assertIn(out['state'], ('completed', 'partial'), out)
        self.assertEqual(out['done'], 2)
        self.assertEqual(out['questions']['Q1']['status'], 'insufficient')
        self.assertEqual(out['questions']['Q2']['status'], 'blocked')

    def test_global_closing_promotes_drafted_tiered_l2_and_replay_premounts(self):
        task = self.base / 'case_gc_l2'
        media = self.base / 'media_gc_l2'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('ANS=OK_42\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(
            json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('求 ANS？', encoding='utf-8')
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
                   'evidence_mode': 'free', 'media_ids': ['ev']},
        })
        runtime = rt.Runtime(
            task, media, None, model_key='fake', pool_root=self.base / 'pool-gc-l2',
            workers=1, model_slots=1, question_window=1, budget=1000,
            session_mode='rpc', schedule_policy='pipelined', verify_mode='tiered',
            reopen_limit=0,
        )
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_gc_l2'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-gc-l2'
            runtime.started = time.monotonic()
            runtime.end = runtime.started + 1000
            runtime.store.start({})
            runtime.prepare()
            cio = runtime._get_reader('Q1', 'solve')
            scope_q1 = runtime.content_scope(runtime.rows['Q1'])
            rec = cio.call('run_python', {'code': "import json; json.dump({'answer':'OK_42'}, open('result.json','w'))", 'files': sorted(scope_q1)[:1]}, runtime.run_dir / 'Q1' / 'solve' / '1', allowed=scope_q1)
            self.assertEqual(rec['status'], 'ok', rec)
            runtime.rows['Q1'].update({
                'status': 'drafted', 'role': 'verify', 'turn': 1,
                'receipts': {'solve': [rec], 'verify': []},
                'solve': {'answer': 'OK_42', 'confidence': 0.85, 'evidence': [rec['call_id']], 'alternatives': [], 'reason': 'ok'},
                'verify': None, 'decision': None, 'closing': False, 'reason': '',
            })
            runtime.active_questions.clear()
            runtime.running.clear()
            runtime.started = time.monotonic() - 950
            runtime.end = time.monotonic() + 50  # <= 10% of 1000s -> global_closing=True
            class NoopExec:
                def submit(self, *a, **kw): raise AssertionError('no submit expected')
            runtime.schedule(NoopExec())
            self.assertTrue(runtime._closed_early)
            self.assertEqual(runtime.rows['Q1']['status'], 'verified_light')
            self.assertEqual(runtime.rows['Q1']['reason'], 'tiered_closing_replayed_l2')
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_time_calc_builtin_strict_ambiguity_and_diff(self):
        task = self.base / 'case_tc'
        media = self.base / 'media_tc'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'a.txt').write_text('hello\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'a': {'kind': 'file', 'path': str(media / 'a.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('时间换算', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['a']}})
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-tc', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_tc'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-tc'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            cio = runtime._get_reader('Q1', 'solve')
            # 10-digit unix_s auto + diff_with
            r1 = cio.call('time_calc', {'value': '1700000000', 'to_tz': 'UTC+8', 'diff_with': '1700003600'}, runtime.run_dir / 'Q1' / 'solve' / '1', qid='Q1')
            self.assertEqual(r1['status'], 'ok', r1)
            d1 = json.loads(Path(r1['raw_ref']).read_text(encoding='utf-8'))
            self.assertEqual(d1['unit'], 'unix_s')
            self.assertEqual(d1['utc'], '2023-11-14 22:13:20')
            self.assertEqual(d1['local'], '2023-11-15 06:13:20')
            self.assertEqual(d1['diff']['seconds'], 3600.0)
            self.assertTrue(cio.replay(r1))
            self.assertTrue(cio.sources_intact(r1))
            # Ambiguous 9-digit value in auto mode must fail with explicit hint
            r2 = cio.call('time_calc', {'value': '721779200', 'unit': 'auto'}, runtime.run_dir / 'Q1' / 'solve' / '2', qid='Q1')
            self.assertEqual(r2['status'], 'error')
            self.assertIn('apple_2001', r2['summary'])
            # Explicit apple_2001 succeeds
            r3 = cio.call('time_calc', {'value': '721779200', 'unit': 'apple_2001', 'to_tz': 'UTC'}, runtime.run_dir / 'Q1' / 'solve' / '3', qid='Q1')
            self.assertEqual(r3['status'], 'ok', r3)
            d3 = json.loads(Path(r3['raw_ref']).read_text(encoding='utf-8'))
            self.assertEqual(d3['utc'], '2023-11-15 22:13:20')
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_view_image_builtin_vision_mock_and_verify_isolation(self):
        import base64
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading as _th
        seen_urls = []
        class _VisionHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                ln = int(self.headers.get('Content-Length', 0))
                body = json.loads(self.rfile.read(ln).decode('utf-8'))
                for part in body['messages'][0]['content']:
                    if part.get('type') == 'image_url':
                        seen_urls.append(part['image_url']['url'][:30])
                out = json.dumps({'choices': [{'message': {'content': 'ID=110101199001011234'}}]}).encode('utf-8')
                self.send_response(200); self.send_header('Content-Type', 'application/json'); self.end_headers()
                self.wfile.write(out)
            def log_message(self, *a): pass
        srv = HTTPServer(('127.0.0.1', 0), _VisionHandler)
        port = srv.server_address[1]
        t = _th.Thread(target=srv.serve_forever, daemon=True); t.start()
        # 1x1 red PNG
        png_bytes = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==')
        task = self.base / 'case_vi'
        media = self.base / 'media_vi'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'card.png').write_bytes(png_bytes)
        (task / 'content-sources.json').write_text(json.dumps({'card': {'kind': 'file', 'path': str(media / 'card.png')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('读取图片身份证号', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['card']}})
        old_env = {k: os.environ.get(k) for k in ('PF_VISION_BASE_URL', 'PF_VISION_MODEL', 'PF_VISION_API_KEY')}
        os.environ['PF_VISION_BASE_URL'] = f'http://127.0.0.1:{port}/v1'
        os.environ['PF_VISION_MODEL'] = 'mock-vl'
        os.environ['PF_VISION_API_KEY'] = 'test-key'
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-vi', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_vi'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-vi'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            cio_solve = runtime._get_reader('Q1', 'solve')
            mid = sorted(runtime.content_scope({'qid': 'Q1'}))[0]
            rec = cio_solve.call('view_image', {'file': mid, 'question': '提取身份证号'}, runtime.run_dir / 'Q1' / 'solve' / '1', allowed={mid}, qid='Q1')
            self.assertEqual(rec['status'], 'ok', rec)
            doc = json.loads(Path(rec['raw_ref']).read_text(encoding='utf-8'))
            self.assertEqual(doc['mode'], 'vision')
            self.assertEqual(doc['visual_text'], 'ID=110101199001011234')
            self.assertTrue(seen_urls and seen_urls[0].startswith('data:image/png;base64,'))
            self.assertTrue(cio_solve.replay(rec))
            # scratch_path works inside solve scratch, blocked for verify
            s_dir = Path(runtime.session_scratch_dir('Q1', 'solve'))
            s_dir.mkdir(parents=True, exist_ok=True)
            (s_dir / 'rep.png').write_bytes(png_bytes)
            rec_s = cio_solve.call('view_image', {'scratch_path': 'scratch/rep.png'}, runtime.run_dir / 'Q1' / 'solve' / '2', allowed={mid}, qid='Q1')
            self.assertEqual(rec_s['status'], 'ok', rec_s)
            cio_verify = runtime._get_reader('Q1', 'verify')
            rec_v = cio_verify.call('view_image', {'scratch_path': 'scratch/rep.png'}, runtime.run_dir / 'Q1' / 'verify' / '1', allowed={mid}, qid='Q1')
            self.assertEqual(rec_v['status'], 'error')
            self.assertIn('不存在', rec_v['summary'])
        finally:
            srv.shutdown(); srv.server_close()
            for k, v in old_env.items():
                if v is None: os.environ.pop(k, None)
                else: os.environ[k] = v
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_pre_submit_format_gate_decoy_guard_trunc_loop_and_pitfalls(self):
        # 1) Pre-submit format gate checks
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '问值'}, '未知'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '【答案格式：abc.example.com.】'}, 'foo.bar.com'))
        self.assertIsNone(rt.Runtime._pre_submit_format_issue({'text': '【答案格式：abc.example.com.】'}, 'foo.bar.com.'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '内核版本【答案格式：4.25.0】'}, '3.10.0-1160.el7'))
        self.assertIsNone(rt.Runtime._pre_submit_format_issue({'text': '内核版本【答案格式：4.25.0】'}, '3.10.0'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '使用工具名称【答案格式：frp】'}, 'fscan.zip'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': 'HTTP请求头名称【答案格式：User-Agent】'}, 'X-Auth: 12345'))
        # 2) Sanitized pitfalls never leak secrets & never visible to verify
        s = rt.Runtime._sanitize_pitfall('主机 10.20.30.40 含 flag{real_secret} 哈希 deadbeef12345678 密码 987654321 加密失败')
        self.assertNotIn('10.20.30.40', s)
        self.assertNotIn('real_secret', s)
        self.assertNotIn('deadbeef', s)
        self.assertNotIn('987654321', s)
        # 3) End-to-end accept() check for decoy flag guard, trunc anti-loop & verify isolation
        task = self.base / 'case_gate'
        media = self.base / 'media_gate'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'bin.exe').write_bytes(b'MZ' + b'\x00' * 100 + b'flag{V1ctory_decoy}\x00')
        (task / 'content-sources.json').write_text(json.dumps({'b': {'kind': 'file', 'path': str(media / 'bin.exe')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('逆向分析恶意程序并找出真实flag', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('同块第二题', encoding='utf-8')
        atomic(task / 'blocks.json', {'blocks': [{'id': 'B1', 'questions': ['Q1', 'Q2'], 'media_ids': ['b']}]})
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['b']},
            'Q2': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['b']},
        })
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-gate', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_gate'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-gate'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            cio = runtime._get_reader('Q1', 'solve')
            mid = sorted(runtime.content_scope({'qid': 'Q1'}))[0]
            # Strings-only receipt triggers decoy flag guard
            rec = cio.call('run_python', {'code': "import re, json; json.dump({'answer':'flag{V1ctory_decoy}'}, open('result.json','w')) # strings", 'files': [mid]}, runtime.run_dir / 'Q1' / 'solve' / '1', allowed={mid}, qid='Q1')
            r1 = runtime.rows['Q1']
            r1['receipts']['solve'].append(rec)
            ev = runtime.accept(r1, {'action': {'answer': 'flag{V1ctory_decoy}', 'confidence': 0.9, 'evidence': [rec['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'strings'}})
            self.assertEqual(ev, 'replan')
            self.assertEqual(runtime.counters['decoy_flag_nudges'], 1)
            self.assertTrue(r1.get('_fmt_grace'))
            # Password live-verification gate nudges diary-only VeraCrypt password submission
            r2 = runtime.rows['Q2']
            runtime.specs['Q2']['text'] = '恢复日记异常邮件隐藏信息，用其中哪个口令能解锁 VeraCrypt 外层卷？'
            cio2 = runtime._get_reader('Q2', 'solve')
            rec_pw = cio2.call('run_python', {'code': "import base64, json; json.dump({'answer':'nowayisway308'}, open('result.json','w'))", 'files': [mid]}, runtime.run_dir / 'Q2' / 'solve' / '1', allowed={mid}, qid='Q2')
            r2['receipts']['solve'].append(rec_pw)
            ev_pw = runtime.accept(r2, {'action': {'answer': 'nowayisway308', 'confidence': 0.9, 'evidence': [rec_pw['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'from diary'}})
            self.assertEqual(ev_pw, 'replan')
            self.assertEqual(runtime.counters['password_verify_nudges'], 1)
            # DSML unclosed parameter & direct-JSON inside <invoke> recover code cleanly
            import pf_rpc as _rpc
            a1 = _rpc._rpc_action_object('<｜DSML｜invoke name="run_python"><｜DSML｜parameter string="true" name="code">print(123)</｜DSML｜invoke>')
            self.assertEqual(a1, {'tool': 'run_python', 'args': {'code': 'print(123)'}})
            a2 = _rpc._rpc_action_object('<｜DSML｜invoke name="run_python">{"code": "print(456)"}</｜DSML｜invoke>')
            self.assertEqual(a2, {'tool': 'run_python', 'args': {'code': 'print(456)'}})
            a3 = _rpc._rpc_action_object('{"tool":"run_python","args":{}}\n```python\nprint(789)\n```')
            self.assertEqual(a3['args']['code'], 'print(789)')
            # Pitfall recorded on Q1 solve visible in Q2 solve control(), NOT in Q2 verify control()
            runtime._record_block_pitfall(r1, '加密容器口令在 192.168.1.5 备注里失败')
            cv_solve = runtime.control(runtime.rows['Q2'])
            self.assertTrue(cv_solve.get('block_pitfalls'))
            r2_v = dict(runtime.rows['Q2'], role='verify')
            cv_verify = runtime.control(r2_v)
            self.assertNotIn('block_pitfalls', cv_verify)
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_zero_model_direct_single_file_hash_and_size(self):
        import hashlib as _hl
        task = self.base / 'case_zm'
        media = self.base / 'media_zm'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        payload = b'ForensicTestPayload2026!\n'
        (media / 'sample.bin').write_bytes(payload)
        (task / 'content-sources.json').write_text(json.dumps({'sample': {'kind': 'file', 'path': str(media / 'sample.bin')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('计算该检材文件的 SHA256 值（全大写）', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('该检材文件的字节数是多少？', encoding='utf-8')
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['sample']},
            'Q2': {'question_type': 'fill_blank', 'answer_type': 'size', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['sample']},
        })
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-zm',
                             workers=1, model_slots=1, question_window=2, budget=300,
                             session_mode='rpc', verify_mode='tiered')
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_zm'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-zm'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            class NoopExec:
                def submit(self, *a, **kw): raise AssertionError('zero-model fast-path should NOT invoke model!')
            runtime.schedule(NoopExec())
            self.assertEqual(runtime.counters['zero_model_direct'], 2)
            self.assertEqual(runtime.counters['model_calls'], 0)
            self.assertEqual(runtime.rows['Q1']['status'], 'verified_light')
            self.assertEqual(runtime.rows['Q1']['solve']['answer'], _hl.sha256(payload).hexdigest().upper())
            self.assertEqual(runtime.rows['Q2']['status'], 'verified_light')
            self.assertEqual(runtime.rows['Q2']['solve']['answer'], str(len(payload)))
            self.assertTrue(runtime.valid(runtime.rows['Q1'], replay=True))
            self.assertTrue(runtime.valid(runtime.rows['Q2'], replay=True))
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_mysql_ibd_reader_synthetic_ibd_and_binlog(self):
        import sqlite3 as _sq, struct as _st, zlib as _zl
        sys.path.insert(0, str(ROOT / 'tools'))
        import mysql_ibd_reader as mir
        # 1) Synthetic MySQL 8.0 .ibd with Page 0 (FSP), Page 1 (SDI), Page 2 (INDEX leaf with 1 active + 1 deleted row)
        ps = 16384
        ibd = bytearray(ps * 3)
        # Page 1: FIL_PAGE_SDI (17853)
        p1 = ps
        _st.pack_into('>H', ibd, p1 + 24, mir.FIL_PAGE_SDI)
        _st.pack_into('>H', ibd, p1 + 64, 0)  # level 0
        sdi_obj = {
            'dd_object_type': 'Table',
            'dd_object': {
                'name': 'users',
                'columns': [
                    {'name': 'id', 'type': 4, 'hidden': 1, 'is_nullable': False, 'is_unsigned': False, 'ordinal_position': 1, 'column_type_utf8': 'int'},
                    {'name': 'name', 'type': 16, 'hidden': 1, 'is_nullable': True, 'is_unsigned': False, 'char_length': 64, 'ordinal_position': 2, 'column_type_utf8': 'varchar(64)'},
                ],
                'indexes': [{'name': 'PRIMARY', 'type': 1, 'elements': [{'column_opx': 0}]}],
            },
        }
        sdi_raw = json.dumps(sdi_obj).encode('utf-8')
        sdi_comp = _zl.compress(sdi_raw)
        rec_off = 140
        _st.pack_into('>h', ibd, p1 + 99 - 2, rec_off - 99)  # infimum -> rec
        _st.pack_into('>h', ibd, p1 + rec_off - 2, 112 - rec_off)  # rec -> supremum
        _st.pack_into('>II', ibd, p1 + rec_off + 25, len(sdi_raw), len(sdi_comp))
        ibd[p1 + rec_off + 33 : p1 + rec_off + 33 + len(sdi_comp)] = sdi_comp
        # Page 2: FIL_PAGE_INDEX (17855), compact leaf page
        p2 = ps * 2
        _st.pack_into('>H', ibd, p2 + 24, mir.FIL_PAGE_INDEX)
        _st.pack_into('>H', ibd, p2 + 42, 0x8004)  # compact flag
        _st.pack_into('>H', ibd, p2 + 64, 0)       # leaf level 0
        _st.pack_into('>Q', ibd, p2 + 66, 100)     # clustered index_id
        def _put_row(off, row_id, name_str, deleted_flag):
            nb = name_str.encode('utf-8')
            ibd[p2 + off - 7] = len(nb)    # varlen
            ibd[p2 + off - 6] = 0          # null bitmap (not null)
            ibd[p2 + off - 5] = (0x20 if deleted_flag else 0x00)  # info_bits bit 1 (0x02 << 4 = 0x20)
            _st.pack_into('>I', ibd, p2 + off, row_id ^ 0x80000000)
            ibd[p2 + off + 17 : p2 + off + 17 + len(nb)] = nb
        _put_row(160, 1, 'alice', False)
        _put_row(240, 2, 'bob_deleted', True)
        _st.pack_into('>h', ibd, p2 + 99 - 2, 160 - 99)
        _st.pack_into('>h', ibd, p2 + 160 - 2, 240 - 160)
        _st.pack_into('>h', ibd, p2 + 240 - 2, 112 - 240)
        ibd_path = self.base / 'users.ibd'
        ibd_path.write_bytes(bytes(ibd))
        parsed = mir.parse_ibd(ibd_path)
        self.assertEqual(parsed['active_rows'], 1)
        self.assertEqual(parsed['deleted_rows'], 1)
        out_sq = self.base / 'users_out.sqlite'
        info = mir.export_ibd_to_sqlite(parsed, out_sq)
        self.assertEqual(info['total_rows'], 2)
        conn = _sq.connect(str(out_sq))
        rows = conn.execute('SELECT _deleted, id, name FROM users ORDER BY CAST(id AS INT)').fetchall()
        conn.close()
        self.assertEqual(rows, [(0, '1', 'alice'), (1, '2', 'bob_deleted')])
        # 2) Synthetic MySQL binlog with QUERY + TABLE_MAP + UPDATE_ROWS_V2
        def _ev(ts, etype, payload):
            sz = 19 + len(payload)
            return _st.pack('<IBIIIH', ts, etype, 1, sz, 0, 0) + payload
        q_body = _st.pack('<IIBHH', 1, 0, 4, 0, 0) + b'shop\x00' + b'DROP TABLE tmp'
        tm_body = (1).to_bytes(6, 'little') + b'\x00\x00' + b'\x04shop\x00' + b'\x05items\x00' + b'\x02' + bytes([mir.MYSQL_TYPE_LONG, mir.MYSQL_TYPE_VARCHAR]) + b'\x02' + _st.pack('<H', 64)
        upd_body = (1).to_bytes(6, 'little') + b'\x00\x00' + _st.pack('<H', 2) + b'\x02' + b'\x03' + b'\x03' + (b'\x00' + _st.pack('<i', 7) + b'\x03old') + (b'\x00' + _st.pack('<i', 7) + b'\x03new')
        bl_path = self.base / 'binlog.000001'
        bl_path.write_bytes(b'\xfebin' + _ev(1700000000, 2, q_body) + _ev(1700000001, 19, tm_body) + _ev(1700000002, 31, upd_body))
        bres = mir.parse_binlog(bl_path)
        self.assertEqual(bres['total_events'], 2)
        self.assertEqual(bres['events'][0]['sql'], 'DROP TABLE tmp')
        self.assertEqual(bres['events'][1]['before'], [7, 'old'])
        self.assertEqual(bres['events'][1]['after'], [7, 'new'])

    def test_keychain_unlock_ios_keybag_and_veracrypt_master_key_reuse(self):
        import hashlib as _hl, plistlib as _pl, struct as _st, zlib as _zl
        sys.path.insert(0, str(ROOT / 'tools'))
        import keychain_unlock as ku
        # 1) Synthetic iOS Manifest.plist BackupKeyBag TLV + RFC3394 wrap
        def _rfc3394_wrap(kek, plain):
            n = len(plain) // 8
            a = 0xA6A6A6A6A6A6A6A6
            r = [plain[8 * i : 8 * (i + 1)] for i in range(n)]
            for j in range(6):
                for i in range(n):
                    blk = ku._aes_ecb_encrypt(kek, _st.pack('>Q', a) + r[i])
                    a = _st.unpack('>Q', blk[:8])[0] ^ (n * j + i + 1)
                    r[i] = blk[8:]
            return _st.pack('>Q', a) + b''.join(r)
        def _tlv(tag, val):
            return tag.encode('ascii') + _st.pack('>I', len(val)) + val
        dpsl = b'\x11' * 20; salt = b'\x22' * 20; dpic = 100; iters = 100
        pw = 'TestPass2026!'
        kek = _hl.pbkdf2_hmac('sha1', _hl.pbkdf2_hmac('sha256', pw.encode(), dpsl, dpic, dklen=32), salt, iters, dklen=32)
        ck = b'\x33' * 32
        wpky = _rfc3394_wrap(kek, ck)
        kb = _tlv('VERS', _st.pack('>I', 3)) + _tlv('DPSL', dpsl) + _tlv('DPIC', _st.pack('>I', dpic)) + _tlv('SALT', salt) + _tlv('ITER', _st.pack('>I', iters)) + _tlv('CLAS', _st.pack('>I', 3)) + _tlv('WRAP', _st.pack('>I', 2)) + _tlv('WPKY', wpky)
        plist_p = self.base / 'Manifest.plist'
        plist_p.write_bytes(_pl.dumps({'IsEncrypted': True, 'BackupKeyBag': kb}))
        info = ku.parse_ios_keybag(plist_p)
        self.assertEqual(info['hashcat_mode'], 14800)
        self.assertTrue(info['hash_line'].startswith('$itunes_backup$*10*'))
        self.assertIsNotNone(ku.test_ios_password(pw, info))
        self.assertIsNone(ku.test_ios_password('WrongPass', info))
        # 2) Synthetic VeraCrypt AES-256-XTS container + master-key reuse after password change
        def _xts_enc(k1, k2, data, unit_no):
            tweak = ku._aes_ecb_encrypt(k2, unit_no.to_bytes(16, 'little'))
            out = bytearray(len(data))
            for off in range(0, len(data), 16):
                blk = data[off : off + 16]
                x = bytes(a ^ b for a, b in zip(blk, tweak))
                enc = ku._aes_ecb_encrypt(k1, x)
                out[off : off + 16] = bytes(a ^ b for a, b in zip(enc, tweak))
                tweak = ku._gf128_mul_alpha(tweak)
            return bytes(out)
        mkey = bytes(range(64))
        vc_salt = b'\x55' * 64
        # Build valid 448B header
        plain_hdr = bytearray(448)
        plain_hdr[0:4] = b'VERA'
        _st.pack_into('>HH', plain_hdr, 4, 5, 0x010b)
        _st.pack_into('>Q', plain_hdr, 36, 512)
        _st.pack_into('>Q', plain_hdr, 44, 512)  # encrypted_area_start = 512
        _st.pack_into('>Q', plain_hdr, 52, 512)  # encrypted_area_length = 512
        _st.pack_into('>I', plain_hdr, 64, 512)  # sector_size = 512
        plain_hdr[192:256] = mkey
        _st.pack_into('>I', plain_hdr, 8, _zl.crc32(plain_hdr[192:448]) & 0xFFFFFFFF)
        _st.pack_into('>I', plain_hdr, 188, _zl.crc32(plain_hdr[0:188]) & 0xFFFFFFFF)
        hkey = _hl.pbkdf2_hmac('sha512', b'oldpw', vc_salt, 16000, dklen=64)  # pim=1 -> 15000+1000=16000 fast!
        enc_hdr = _xts_enc(hkey[:32], hkey[32:], bytes(plain_hdr), 0)
        plain_sec = b'\xeb\x52\x90NTFS    ' + b'\x00' * 501
        enc_sec = _xts_enc(mkey[:32], mkey[32:], plain_sec, 1)  # unit 512//512 = 1
        vc_p = self.base / 'vol.hc'
        vc_p.write_bytes(vc_salt + enc_hdr + enc_sec)
        hinfo = ku.vc_decrypt_header(vc_p, b'oldpw', pim=1, hash_alg='sha512')
        self.assertEqual(hinfo['master_key_hex'], mkey.hex())
        # Overwrite header (simulate password change!) and decrypt volume via master_key_hex alone
        vc_changed = self.base / 'vol_changed.hc'
        vc_changed.write_bytes(b'\x99' * 512 + enc_sec)
        raw_out = self.base / 'vol_dec.raw'
        eres = ku.vc_extract_volume(vc_changed, raw_out, bytes.fromhex(hinfo['master_key_hex']), start_offset=512, length=512)
        self.assertEqual(eres['fs_hint'], 'NTFS')
        self.assertEqual(raw_out.read_bytes(), plain_sec)

    def test_audit_fixes_time_calc_precision_zero_model_guard_and_ibd_time2(self):
        # 1) time_calc exact integer divmod (18-digit FILETIME, 19-digit unix_ns, pre-1970, mixed diff_with)
        from pf_content_io import ContentIO
        b1 = ContentIO._eval_time_calc({'value': '1700000000123456789', 'unit': 'unix_ns', 'to_tz': 'UTC'})
        self.assertEqual(b1['epoch_s'], 1700000000)
        self.assertIn('.123456Z', b1['utc_iso'])
        b_neg = ContentIO._eval_time_calc({'value': '-86400', 'unit': 'unix_s', 'to_tz': 'UTC'})
        self.assertEqual(b_neg['utc'], '1969-12-31 00:00:00')
        b_mix = ContentIO._eval_time_calc({'value': '1700000000', 'unit': 'unix_s', 'to_tz': 'UTC', 'diff_with': '2023-11-14 23:13:20'})
        self.assertEqual(b_mix['diff']['seconds'], 3600.0)
        # 2) Pre-submit format gate: datetime contract + header value NOT false-flagged
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '登录时间【答案格式：2023-01-01 08:00:00】'}, '2023/01/01 08:00:00'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '登录时间【答案格式：2023-01-01 08:00:00】'}, '2023-01-01T08:00:00'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '登录时间【答案格式：2023-01-01 08:00:00】'}, '2023-01-01 08:00:00+08:00'))
        self.assertIsNone(rt.Runtime._pre_submit_format_issue({'text': '登录时间【答案格式：2023-01-01 08:00:00】'}, '2025-05-12 09:30:00'))
        self.assertIsNone(rt.Runtime._pre_submit_format_issue({'text': 'HTTP请求头中Host字段的值是什么【答案格式：myhost】'}, '192.168.1.1:8080'))
        # 3) Zero-model direct MUST NOT hijack non-file MD5 or MB-unit size questions
        task = self.base / 'case_zm_guard'
        media = self.base / 'media_zm_guard'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'auth.txt').write_text('admin:secret\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'auth': {'kind': 'file', 'path': str(media / 'auth.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('管理员账号口令的 MD5 值是多少？', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('该文件大小是多少 MB？', encoding='utf-8')
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['auth']},
            'Q2': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['auth']},
        })
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-zmg', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_zmg'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-zmg'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            self.assertFalse(runtime._try_zero_model_direct(runtime.rows['Q1']))
            self.assertFalse(runtime._try_zero_model_direct(runtime.rows['Q2']))
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)
        # 4) mysql_ibd_reader negative TIME2 decoding
        sys.path.insert(0, str(ROOT / 'tools'))
        import mysql_ibd_reader as mir
        neg_val = 0x800000 - ((1 << 12) | (2 << 6) | 3)
        self.assertEqual(mir._decode_field({'type': 'TIME2'}, neg_val.to_bytes(3, 'big')), '-01:02:03')

    def test_evidence_timezone_probe_and_win_triage_tool(self):
        import base64 as _b64, plistlib as _pl, sqlite3 as _sq, struct as _st
        sys.path.insert(0, str(ROOT / 'tools'))
        import win_triage as wt
        # 1) Synthetic LNK file
        lnk = bytearray(76)
        _st.pack_into('<I', lnk, 0, 0x0000004C)
        _st.pack_into('<I', lnk, 20, 0x08 | 0x20 | 0x80)  # relative_path + arguments + unicode
        _st.pack_into('<Q', lnk, 28, 133444736000000000)  # 2023-11-14 22:13:20 UTC
        _st.pack_into('<I', lnk, 52, 4096)
        rel = '..\\secret.doc'.encode('utf-16le')
        arg = '--open'.encode('utf-16le')
        lnk += _st.pack('<H', len(rel) // 2) + rel + _st.pack('<H', len(arg) // 2) + arg
        lnk_p = self.base / 'sample.lnk'
        lnk_p.write_bytes(bytes(lnk))
        lres = wt.parse_lnk_file(lnk_p)
        self.assertEqual(lres['target_size'], 4096)
        self.assertEqual(lres['creation_utc'], '2023-11-14 22:13:20')
        self.assertEqual(lres['relative_path'], '..\\secret.doc')
        self.assertEqual(lres['arguments'], '--open')
        # 2) Synthetic Prefetch v30
        pf = bytearray(220)
        _st.pack_into('<I', pf, 0, 30)
        pf[4:8] = b'SCCA'
        nb = 'NOTEPAD.EXE'.encode('utf-16le')
        pf[16:16 + len(nb)] = nb
        _st.pack_into('<I', pf, 76, 0x1234ABCD)
        _st.pack_into('<Q', pf, 128, 133444736000000000)
        _st.pack_into('<I', pf, 200, 7)
        pf_p = self.base / 'NOTEPAD.EXE-1234ABCD.pf'
        pf_p.write_bytes(bytes(pf))
        pres = wt.parse_prefetch_file(pf_p)
        self.assertEqual(pres['executable_name'], 'NOTEPAD.EXE')
        self.assertEqual(pres['run_count'], 7)
        self.assertEqual(pres['last_run_times_utc'], ['2023-11-14 22:13:20'])
        # 3) Synthetic ActivitiesCache.db (clipboard Base64 payload)
        tdb = self.base / 'ActivitiesCache.db'
        conn = _sq.connect(str(tdb))
        conn.execute('CREATE TABLE Activity (AppId TEXT, ActivityType INT, StartTime INT, EndTime INT, Payload BLOB, ClipboardPayload BLOB)')
        clip_json = json.dumps([{'formatName': 'Text', 'content': _b64.b64encode(b'MyWalletPass2026').decode('ascii')}]).encode('utf-8')
        conn.execute('INSERT INTO Activity VALUES (?, ?, ?, ?, ?, ?)', ('Notepad', 16, 1700000000, 1700000010, b'{}', clip_json))
        conn.commit(); conn.close()
        tres = wt.parse_timeline_db(tdb, keyword='MyWalletPass')
        self.assertEqual(tres['count'], 1)
        self.assertIn('MyWalletPass2026', tres['entries'][0]['decoded'])
        # 4) Synthetic LevelDB MetaMask scan
        ldb_dir = self.base / 'ext_ldb'
        ldb_dir.mkdir()
        (ldb_dir / '000001.ldb').write_bytes(b'prefix 0xAbCdEf0123456789012345678901234567890123 {"data":"QUFBQUFBQUFBQUFBQUFBQQ==","iv":"QkJCQkJCQkJCQg==","salt":"Q0NDQ0NDQ0NDQw=="}')
        sres = wt.scan_leveldb(ldb_dir, keyword='AbCdEf')
        self.assertIn('0xAbCdEf0123456789012345678901234567890123', sres['eth_addresses'])
        self.assertEqual(len(sres['vaults']), 1)
        # 5) Automatic evidence timezone probe injected into control() (both solve & verify)
        tz_posix = rt.Runtime._parse_posix_tz_footer(b'TZif2' + b'\x00' * 30 + b'\nCST-8\n')
        self.assertEqual(tz_posix['utc_offset'], 'UTC+8')
        task = self.base / 'case_tz'
        media = self.base / 'media_tz'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'Info.plist').write_bytes(_pl.dumps({'LocalTimeZone': 'Asia/Shanghai'}))
        (task / 'content-sources.json').write_text(json.dumps({'info': {'kind': 'file', 'path': str(media / 'Info.plist')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('用户最后一次登录的时间是什么？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {'question_type': 'fill_blank', 'answer_type': 'datetime', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['info']}})
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-tz', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_tz'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-tz'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            c_solve = runtime.control(runtime.rows['Q1'])
            self.assertEqual(c_solve['evidence_timezone']['tz_name'], 'Asia/Shanghai')
            self.assertEqual(c_solve['evidence_timezone']['utc_offset'], 'UTC+8')
            c_verify = runtime.control(dict(runtime.rows['Q1'], role='verify'))
            self.assertEqual(c_verify['evidence_timezone']['utc_offset'], 'UTC+8')
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_mid_confidence_targeted_verify_and_anti_anchor_pivot(self):
        task = self.base / 'case_mid'
        media = self.base / 'media_mid'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'data.txt').write_text('secret=42\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'d': {'kind': 'file', 'path': str(media / 'data.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取 secret 值', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['d']}})
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-mid',
                             workers=1, model_slots=1, budget=600, session_mode='rpc', verify_mode='tiered')
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_mid'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-mid'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 600
            runtime.store.start({}); runtime.prepare()
            r1 = runtime.rows['Q1']
            # 1) Gentle stuck self-check fires ONLY after 4 consecutive misses (never at mid-budget)
            bk = rt.policy.ledger(r1)
            bk['consec_miss'] = 3
            self.assertNotIn('pivot_notice', runtime.control(r1))
            bk['consec_miss'] = 4
            c1 = runtime.control(r1)
            self.assertIn('pivot_notice', c1)
            self.assertEqual(runtime.counters['pivot_nudges'], 1)
            c2 = runtime.control(r1)
            self.assertNotIn('pivot_notice', c2)
            # 2) Mid-confidence solve (0.72) routes to targeted_review (not skip_low_conf)
            mid = sorted(runtime.content_scope({'qid': 'Q1'}))[0]
            cio_s = runtime._get_reader('Q1', 'solve')
            rec_s = cio_s.call('run_python', {'code': "import json; json.dump({'answer':'42'}, open('result.json','w'))", 'files': [mid]}, runtime.run_dir / 'Q1' / 'solve' / '1', allowed={mid}, qid='Q1')
            r1['receipts']['solve'].append(rec_s)
            ev = runtime.accept(r1, {'action': {'answer': '42', 'confidence': 0.72, 'evidence': [rec_s['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'mid'}})
            self.assertEqual(ev, 'candidate')
            self.assertEqual(r1['status'], 'drafted')
            self.assertEqual(r1['role'], 'verify')
            self.assertEqual(r1['verify_tier'], 'targeted_review')
            self.assertEqual(runtime.counters['tiered_targeted_verify'], 1)
            cv = runtime.control(r1)
            self.assertEqual(cv.get('verify_tier'), 'targeted_review')
            self.assertIn('Tier-C', cv.get('verify_notice', ''))
            # 3) High-confidence blind verify (0.90) promotes mid-conf solve to L2 verified_light;
            #    low-confidence verify (0.75) stays insufficient!
            cio_v = runtime._get_reader('Q1', 'verify')
            rec_v = cio_v.call('run_python', {'code': "import json; json.dump({'answer':'42'}, open('result.json','w'))", 'files': [mid]}, runtime.run_dir / 'Q1' / 'verify' / '1', allowed={mid}, qid='Q1')
            r1['receipts']['verify'].append(rec_v)
            d_low = rt.decide(runtime.specs['Q1'], r1['solve'], {'answer': '42', 'confidence': 0.75, 'evidence': [rec_v['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'v'}, r1['receipts']['solve'], r1['receipts']['verify'])
            self.assertEqual(d_low['status'], 'insufficient')
            d_hi = rt.decide(runtime.specs['Q1'], r1['solve'], {'answer': '42', 'confidence': 0.90, 'evidence': [rec_v['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'v'}, r1['receipts']['solve'], r1['receipts']['verify'])
            self.assertEqual(d_hi['status'], 'verified_light')
            self.assertEqual(d_hi['tier'], 'L2')
            self.assertEqual(d_hi['answer'], '42')
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_fs_index_shared_facts_no_recursion_routing_warm_fmt_and_auth_vision(self):
        import base64 as _b64, gzip as _gz, zipfile as _zf
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading as _th
        # 1) Warm 1-shot format feedback catches example-echo, whitespace, tool version suffix, header payload
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '卡号【答案格式：6222351234482925678】'}, '6222351234482925678'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '手机型号【答案格式：小米17至尊版】'}, '一加Ace 5 至尊版'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '图片隐写工具名称是什么？【答案格式：outguess.zip】'}, 'steghide-0.5.1-win32'))
        self.assertIsNotNone(rt.Runtime._pre_submit_format_issue({'text': '哪条 非标准 HTTP 头 泄露了密钥【答案格式：A-Admin-Admin】'}, 'X-Admin-Token-TOKEN_LEAK{abc}'))
        # 2) Expert routing respects block_chain & Windows BitLocker / mining keywords
        import pf_experts
        sel_bl = pf_experts.select({'text': 'E盘 BitLocker 恢复密钥末尾六位是多少？'}, block_chain='win_artifact')
        self.assertEqual(sel_bl[0], 'win_artifact')
        sel_mine = pf_experts.select({'text': '门罗币钱包地址后6位是什么？'}, block_chain='win_artifact')
        self.assertEqual(sel_mine[0], 'win_artifact')
        # 3) shared_facts.json anti-recursion & explicit-key priority + 1-shot warm format pass-through
        task = self.base / 'case_sf'
        media = self.base / 'media_sf'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'a.txt').write_text('hello\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'a': {'kind': 'file', 'path': str(media / 'a.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('手机型号是什么？【答案格式：小米17至尊版】', encoding='utf-8')
        atomic(task / 'blocks.json', {'blocks': [{'id': 'B1', 'questions': ['Q1'], 'chain': 'mobile_app_db'}]})
        atomic(task / 'question-specs.json', {'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['a']}})
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-sf', workers=1, model_slots=1, budget=300, block_sessions=True, verify_mode='tiered')
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_sf'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-sf'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            r1 = runtime.rows['Q1']
            # Recursive shared_facts receipt must NOT be harvested into shared_facts.json
            sdir = runtime.session_scratch_dir('Q1', 'solve')
            (sdir / 'shared_facts.json').write_text(json.dumps({'real_pw': 'Pass123'}), encoding='utf-8')
            r1['receipts']['solve'].append({'status': 'ok', 'args': {'code': 'print(open("scratch/shared_facts.json").read())'}, 'summary': '_partial_Q23 shared_facts.json'})
            runtime._harvest_partial_clues_to_shared_facts(r1, note='abstain')
            sf_data = runtime._shared_scratch_facts('Q1', 'solve')
            self.assertEqual(sf_data.get('real_pw'), 'Pass123')
            self.assertNotIn('last_obs', sf_data.get('_partial_Q1') or {})
            # 1-shot warm format nudge warns ONCE, then allows pass-through if AI confirms!
            r1['receipts']['solve'].clear()
            mid = sorted(runtime.content_scope({'qid': 'Q1'}))[0]
            cio = runtime._get_reader('Q1', 'solve')
            rec = cio.call('run_python', {'code': "import json; json.dump({'answer':'一加Ace 5 至尊版'}, open('result.json','w'))", 'files': [mid]}, runtime.run_dir / 'Q1' / 'solve' / '1', allowed={mid}, qid='Q1')
            r1['receipts']['solve'].append(rec)
            ev1 = runtime.accept(r1, {'action': {'answer': '一加Ace 5 至尊版', 'confidence': 0.92, 'evidence': [rec['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'ok'}})
            self.assertEqual(ev1, 'replan')
            self.assertIn('热调整建议', rt.policy.ledger(r1).get('feedback', ''))
            # Second submit of the same confirmed value MUST pass (no rigid hard-block!)
            ev2 = runtime.accept(r1, {'action': {'answer': '一加Ace 5 至尊版', 'confidence': 0.92, 'evidence': [rec['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'confirmed'}})
            self.assertNotEqual(ev2, 'replan')
            # 4) ContentBridge.ensure_fs_index builds gzipped fs_index.jsonl.gz once
            fake_mount = self.base / 'fake_mount'
            (fake_mount / 'Users' / 'Admin').mkdir(parents=True)
            (fake_mount / 'Users' / 'Admin' / 'secret.txt').write_text('abc', encoding='utf-8')
            class _FakeLC:
                def mounted_roots_map(self): return {'/part:1': str(fake_mount)}
            runtime.content._lc_sources['mock_img'] = _FakeLC()
            idx_p = runtime.content.ensure_fs_index('mock_img')
            self.assertTrue(idx_p and Path(idx_p).is_file())
            with _gz.open(idx_p, 'rt', encoding='utf-8') as gz:
                lines = [json.loads(l) for l in gz]
            self.assertTrue(any(it['p'].endswith('Users/Admin/secret.txt') for it in lines))
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)
        # 5) view_image loads API key from sibling auth.json & sends Authorization Bearer header
        got_auth = []
        class _AuthHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get('Content-Length', 0) or 0)
                if n > 0:
                    self.rfile.read(n)
                got_auth.append(self.headers.get('Authorization', ''))
                out = json.dumps({'choices': [{'message': {'content': 'OK_AUTH'}}]}).encode('utf-8')
                self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(out))); self.end_headers()
                self.wfile.write(out)
            def log_message(self, *a): pass
        srv = HTTPServer(('127.0.0.1', 0), _AuthHandler)
        port = srv.server_address[1]
        t = _th.Thread(target=srv.serve_forever, daemon=True); t.start()
        pi_dir = self.base / 'pi_cfg'
        pi_dir.mkdir()
        (pi_dir / 'models.json').write_text(json.dumps({
            'providers': {'SparkTest': {'baseUrl': f'http://127.0.0.1:{port}/v1', 'apiKey': '', 'models': [{'id': 'vl-1', 'input': ['text', 'image']}]}}
        }), encoding='utf-8')
        (pi_dir / 'auth.json').write_text(json.dumps({'sparktest': {'type': 'api_key', 'key': 'sk-from-auth-json'}}), encoding='utf-8')
        old_env = {k: os.environ.get(k) for k in ('PF_VISION_BASE_URL', 'PF_VISION_MODEL', 'PF_VISION_API_KEY', 'PI_MODELS_JSON')}
        for k in ('PF_VISION_BASE_URL', 'PF_VISION_MODEL', 'PF_VISION_API_KEY'):
            os.environ.pop(k, None)
        os.environ['PI_MODELS_JSON'] = str(pi_dir / 'models.json')
        try:
            from pf_content_io import ContentIO
            cio_v = ContentIO.__new__(ContentIO)
            cio_v.runtime = type('R', (), {'provider': 'deepseek', 'model': 'deepseek-flash', 'model_key': ''})()
            ep = cio_v._resolve_vision_endpoint()
            self.assertIsNotNone(ep)
            self.assertEqual(ep['api_key'], 'sk-from-auth-json')
            png_bytes = _b64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==')
            txt = cio_v._call_vision_api(ep, png_bytes, 'image/png', 'test')
            self.assertEqual(txt, 'OK_AUTH')
            self.assertEqual(got_auth, ['Bearer sk-from-auth-json'])
        finally:
            srv.shutdown(); srv.server_close()
            for k, v in old_env.items():
                if v is None: os.environ.pop(k, None)
                else: os.environ[k] = v
        # 6) keychain_unlock zip-check strict CRC32 + magic verification
        sys.path.insert(0, str(ROOT / 'tools'))
        import keychain_unlock as ku
        zp = self.base / 'enc_test.zip'
        try:
            import pyzipper
            with pyzipper.AESZipFile(str(zp), 'w', compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
                zf.setpassword(b'17706223971')
                zf.writestr('data.xlsx', b'PK\x03\x04' + b'0' * 32)
            self.assertIsNone(ku._check_zip_password_strict(zp, 'wrongpass'))
            ok_zip = ku._check_zip_password_strict(zp, '17706223971')
            self.assertIsNotNone(ok_zip)
            self.assertEqual(ok_zip['verified_member'], 'data.xlsx')
        except ImportError:
            pass
        # 7) Verify P0 audit fixes: extra SKILL.md sections delivered, dot-ext matching,
        #    pivot_notice/evidence_timezone/block_pitfalls survive incremental & block-switch prompts!
        pf_experts._CACHE.clear()
        p_sdb = pf_experts.prompt_payload({'text': 'mysql 备份订单'}, forced_expert='server_db')
        self.assertTrue(any('数据恢复顺序' in k for k in p_sdb['packages'][0]['guidance']))
        p_win = pf_experts.prompt_payload({'text': 'windows bitlocker'}, forced_expert='win_artifact')
        self.assertTrue(any('Windows 加密卷与残留配置' in k for k in p_win['packages'][0]['guidance']))
        p_mob = pf_experts.prompt_payload({'text': '手机备份'}, forced_expert='mobile_app_db')
        self.assertIn('time_calc', p_mob['packages'][0]['guidance']['主路径'])
        self.assertEqual(pf_experts.select({'text': '分析 memory.raw 获取进程'})[0], 'mem_forensics')
        # Verify incremental & block-switch prompt lean dicts preserve pivot_notice / evidence_timezone / block_pitfalls
        r1 = runtime.rows['Q1']
        r1['role'] = 'solve'
        r1['closing'] = False
        runtime.specs['Q1']['text'] = '求手机最后开机时间（精确到秒）'
        runtime.question_root_block['Q1'] = 'B1'
        runtime._block_pitfalls['B1'] = ['TEST_PITFALL_1']
        mids_q1 = sorted(runtime.content_scope({'qid': 'Q1'}))
        src_k = str((runtime.content.raw_item(mids_q1[0]) or {}).get('source') or mids_q1[0]) if mids_q1 else 'src1'
        runtime._evidence_tz_cache[src_k] = {'tz_name': 'Asia/Shanghai', 'utc_offset': 'UTC+8', 'origin': '/etc/timezone'}
        class _DummyRec:
            session_id = 's1'; sent_receipts = 0; block_id = 'B1'; block_switch_from = 'Q0'
        book_r1 = rt.policy.ledger(r1)
        book_r1['consec_miss'] = 4
        book_r1['pivot_nudged'] = False
        inc_txt = runtime.build_incremental_prompt(r1, _DummyRec())
        self.assertIn('受阻自检', inc_txt)
        book_r1['pivot_nudged'] = False
        sw_txt = runtime.build_block_switch_prompt(r1, _DummyRec())
        self.assertIn('受阻自检', sw_txt)
        self.assertIn('TEST_PITFALL_1', sw_txt)
        self.assertIn('Asia/Shanghai', sw_txt)
        # Verify tools_index.json["local_tools"] uses uniform dict schema
        ti = json.loads((runtime.meta_dir / 'tools_index.json').read_text(encoding='utf-8'))
        self.assertTrue(ti['local_tools'])
        for tk, tv in ti['local_tools'].items():
            self.assertIsInstance(tv, dict, f'local_tools[{tk}] should be dict, got {type(tv)}')
            self.assertIn('path', tv)
            self.assertIn('kind', tv)
            self.assertIn('iface', tv)
        # Verify open_ended SKILL.md no longer has legacy STATUS: EXIT or work/QX/ wording
        p_oe = pf_experts.prompt_payload({'text': '未知类型混合题'}, forced_expert='open_ended')
        oe_guidance = json.dumps(p_oe['packages'][0]['guidance'], ensure_ascii=False)
        self.assertNotIn('STATUS: EXIT', oe_guidance)
        self.assertNotIn('work/QX/', oe_guidance)
        self.assertIn('"name":"<expert_id>"', p_oe['packages'][0]['guidance']['主路径'])

    def test_group_batch_solve_pass1_defer_recon_and_tool_infer(self):
        import pf_rpc as _rpc
        # 1) Module 4: {"tool":"tool","args":{...}} auto-infers concrete tool name
        self.assertEqual(_rpc._rpc_action_object('{"tool":"tool","args":{"code":"print(1)"}}'),
                         {'tool': 'run_python', 'args': {'code': 'print(1)'}})
        self.assertEqual(_rpc._rpc_action_object('{"tool":"tool","args":{"command":"ls"}}'),
                         {'tool': 'run_command', 'args': {'command': 'ls'}})
        self.assertEqual(_rpc._rpc_action_object('{"tool":"tool","args":{"call_id":"' + 'a' * 32 + '"}}'),
                         {'tool': 'read_ref', 'args': {'call_id': 'a' * 32}})
        # 2) Modules 1, 2, 3 end-to-end
        task = self.base / 'case_grp'
        media = self.base / 'media_grp'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'data.txt').write_text('Q1=alpha\nQ2=beta\nQ3=gamma\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'ev': {'kind': 'file', 'path': str(media / 'data.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('从数据中提取字段1', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('从数据中提取字段2', encoding='utf-8')
        (task / 'questions' / 'Q3.md').write_text('从数据中提取字段3', encoding='utf-8')
        (task / 'questions' / 'Q4.md').write_text('逆向分析木马 launcher.exe 找出恶意 C2', encoding='utf-8')
        atomic(task / 'blocks.json', {'blocks': [{'id': 'B1', 'questions': ['Q1', 'Q2', 'Q3', 'Q4'], 'media_ids': ['ev']}]})
        atomic(task / 'question-specs.json', {
            f'Q{i}': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']}
            for i in range(1, 5)
        })
        runtime = rt.Runtime(
            task, media, None, model_key='fake', pool_root=self.base / 'pool-grp',
            workers=2, model_slots=2, question_window=2, budget=3600,
            model_mode='local', session_mode='rpc', verify_mode='tiered',
            block_sessions=True, reopen_limit=1,
        )
        self.assertEqual(runtime.group_size, 3)
        self.assertEqual(runtime.fast_sweep_tools, 10)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_grp'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-grp'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 3600
            runtime.store.start({}); runtime.prepare()
            # Module 3: 0-round semantic recon card from mounted fs_index
            fake_mnt = self.base / 'fake_recon_mnt'
            (fake_mnt / 'home' / 'u' / 'Desktop').mkdir(parents=True)
            (fake_mnt / 'etc' / 'nginx' / 'sites-available').mkdir(parents=True)
            (fake_mnt / 'var' / 'lib' / 'mysql').mkdir(parents=True)
            (fake_mnt / 'home' / 'u' / 'Desktop' / 'big_vc.xlsx').write_bytes(b'\x00' * (9 * 1024 * 1024))
            (fake_mnt / 'home' / 'u' / 'workbench.db').write_bytes(b'SQLite format 3\x00')
            (fake_mnt / 'etc' / 'nginx' / 'sites-available' / 'site.conf').write_text('server_name a.com;', encoding='utf-8')
            (fake_mnt / 'var' / 'lib' / 'mysql' / 'binlog.000003').write_bytes(b'\xfebin')
            class _FakeLCRecon:
                def mounted_roots_map(self): return {'/part:1': str(fake_mnt)}
            runtime.content._lc_sources['mock_srv'] = _FakeLCRecon()
            recon = runtime.content.recon_summary_view({'mock_srv'})
            self.assertIn('mock_srv', recon)
            self.assertTrue(any('big_vc.xlsx' in x for x in recon['mock_srv'].get('large_suspicious', [])))
            self.assertTrue(any('workbench.db' in x for x in recon['mock_srv'].get('databases', [])))
            self.assertTrue(any('binlog.000003' in x for x in recon['mock_srv'].get('server_configs_logs', [])))
            # Module 2: Pass 1 single-question cap is 10 tool calls / 5.0 min before grouping
            rec_q4 = runtime.sessions.binding('Q4', 'solve')
            self.assertEqual(rec_q4.budget_profile['max_tool_calls'], 10)
            self.assertEqual(rec_q4.budget_profile['max_session_minutes'], 5.0)
            # Defer Q4 after Pass 1 exhaustion -> tagged pass1_deferred_hard -> Pass 2 restores full 16 tools + same expert + shared work_dir
            q4_orig_work = rec_q4.work_dir
            q4_orig_exp = rec_q4.expert_id
            runtime.checkpoint(runtime.rows['Q4'], 'budget_exhausted_checkpointed')
            self.assertEqual(runtime.rows['Q4']['reason'], 'pass1_deferred_hard')
            self.assertEqual(runtime.counters['pass1_deferred'], 1)
            runtime.reopen_row(runtime.rows['Q4'])
            rec_q4_p2 = runtime.sessions.binding('Q4', 'solve')
            self.assertEqual(rec_q4_p2.expert_id, q4_orig_exp)
            self.assertEqual(rec_q4_p2.work_dir, q4_orig_work)
            self.assertEqual(rec_q4_p2.budget_profile['max_tool_calls'], 16)
            self.assertEqual(rec_q4_p2.budget_profile['max_session_minutes'], 10.0)
            # Module 1: Block-group solve packs Q1, Q2, Q3 (excludes reverse Q4), scales budget, supports partial submit + independent replay
            r1 = runtime.rows['Q1']
            ctrl1 = runtime.control(r1)
            self.assertEqual([x['qid'] for x in ctrl1.get('group_specs', [])], ['Q1', 'Q2', 'Q3'])
            self.assertEqual(runtime._group_member_owner.get('Q2'), 'Q1')
            self.assertEqual(runtime._group_member_owner.get('Q3'), 'Q1')
            self.assertEqual(runtime.sessions.binding('Q1', 'solve').budget_profile['max_tool_calls'], 14)
            mid = sorted(runtime.content_scope({'qid': 'Q1'}))[0]
            cio = runtime._get_reader('Q1', 'solve')
            # Batch submit without result.json triggers friendly _fmt_grace (not hard bad+=1 / handoff)
            rec_norj = cio.call('run_python', {
                'code': "print('alpha beta')",
                'files': [mid],
            }, runtime.run_dir / 'Q1' / 'solve' / '0', allowed={mid}, qid='Q1')
            r1['receipts']['solve'].append(rec_norj)
            ev_grace = runtime.accept(r1, {'action': {
                'answers': {
                    'Q1': {'answer': 'alpha', 'confidence': 0.95, 'reason': 'batch1'},
                    'Q2': {'answer': 'beta', 'confidence': 0.96, 'reason': 'batch2'},
                },
                'evidence': [rec_norj['call_id']],
            }})
            self.assertEqual(ev_grace, 'replan')
            self.assertTrue(r1.get('_fmt_grace'))
            self.assertEqual(r1['ledgers']['solve'].get('bad', 0), 0)
            self.assertIn('"Q1":"alpha"', r1['ledgers']['solve'].get('feedback', ''))
            rec = cio.call('run_python', {
                'code': "import json; json.dump({'answers': {'Q1': 'alpha', 'Q2': 'beta'}}, open('result.json', 'w'))",
                'files': [mid],
            }, runtime.run_dir / 'Q1' / 'solve' / '1', allowed={mid}, qid='Q1')
            self.assertEqual(rec['status'], 'ok', rec)
            r1['receipts']['solve'].append(rec)
            ev = runtime.accept(r1, {'action': {
                'answers': {
                    'Q1': {'answer': 'alpha', 'confidence': 0.95, 'reason': 'batch1'},
                    'Q2': {'answer': 'beta', 'confidence': 0.96, 'reason': 'batch2'},
                },
                'evidence': [rec['call_id']],
            }})
            self.assertEqual(ev, 'tiered_fast_l2')
            self.assertEqual(runtime.rows['Q1']['status'], 'verified_light')
            self.assertEqual(runtime.rows['Q1']['solve']['answer'], 'alpha')
            self.assertEqual(runtime.rows['Q2']['status'], 'verified_light')
            self.assertEqual(runtime.rows['Q2']['solve']['answer'], 'beta')
            self.assertEqual(runtime.counters['group_batch_solved'], 2)
            # Independent replay passes for BOTH leader Q1 and member Q2!
            self.assertTrue(runtime.valid(runtime.rows['Q1'], replay=True))
            self.assertTrue(runtime.valid(runtime.rows['Q2'], replay=True))
            # Unsolved Q3 was cleanly released back to normal scheduling!
            self.assertNotIn('Q3', runtime._group_member_owner)
            self.assertEqual(runtime.rows['Q3']['status'], 'pending')
        finally:
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_bg_job_survives_steps_job_object_kills_grandchild_and_vc_cleanup(self):
        import inspect, subprocess, pf_exec, lc_bridge
        # 1) lc_bridge.LCBackend.stat has unified signature (content=False, timeout=20)
        sig = inspect.signature(lc_bridge.LCBackend.stat)
        self.assertIn('content', sig.parameters)
        self.assertIn('timeout', sig.parameters)
        # 2) pf_exec Job Object kills spawned grandchild process on parent exit
        wdir = self.base / 'job_obj_test' / 'work'
        wdir.mkdir(parents=True)
        pid_file = wdir / 'grandchild.pid'
        code = (
            "import subprocess, sys, time, pathlib\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid), encoding='utf-8')\n"
            "time.sleep(0.2)\n"
        )
        res = pf_exec.run_process(code, wdir, timeout=10, kind='python', source=code)
        self.assertEqual(res['exit_code'], 0)
        self.assertTrue(pid_file.is_file())
        gc_pid = int(pid_file.read_text(encoding='utf-8').strip())
        # Give OS a moment to reap terminated job member, then confirm grandchild is dead
        time.sleep(0.3)
        if os.name == 'nt':
            import ctypes
            SYNCHRONIZE = 0x00100000
            h = ctypes.windll.kernel32.OpenProcess(SYNCHRONIZE, False, gc_pid)
            alive = False
            if h:
                wait_rc = ctypes.windll.kernel32.WaitForSingleObject(h, 0)
                ctypes.windll.kernel32.CloseHandle(h)
                alive = (wait_rc == 0x102)  # WAIT_TIMEOUT -> still running
            self.assertFalse(alive, f'grandchild PID {gc_pid} leaked after run_process exit!')
        # 3) vc_mount.py --dismount-log safety guard never touches non-VeraCrypt real drives (e.g. C:)
        vc_log = self.base / 'vc_mounts_test.jsonl'
        vc_log.write_text(
            json.dumps({'event': 'mount', 'letter': 'C', 'volume': 'fake'}) + '\n'
            + json.dumps({'event': 'mount', 'letter': 'Q', 'volume': 'fake'}) + '\n'
            + json.dumps({'event': 'dismount', 'letter': 'Q'}) + '\n',
            encoding='utf-8',
        )
        cp = subprocess.run(
            [sys.executable, '-I', '-B', '-X', 'utf8', str(ROOT / 'tools' / 'vc_mount.py'),
             '--dismount-log', str(vc_log), '--timeout', '5'],
            capture_output=True, text=True, timeout=15, encoding='utf-8',
        )
        self.assertEqual(cp.returncode, 0, cp.stderr or cp.stdout)
        doc = json.loads(cp.stdout.strip().splitlines()[-1])
        self.assertTrue(doc['ok'])
        self.assertEqual(doc['dismounted'], [])
        if os.name == 'nt':
            self.assertTrue(any(x.get('letter') == 'C' for x in doc.get('skipped', [])))
        self.assertFalse(vc_log.exists())
        # 4) Verify collect() / schedule() in pf_runtime.py do NOT close self.async_jobs mid-run
        task = self.base / 'case_bg_live'
        media = self.base / 'media_bg_live'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'a.txt').write_text('hello\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'a': {'kind': 'file', 'path': str(media / 'a.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('读取内容', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['a']}})
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-bg-live', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_bg_live'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-bg-live'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            self.assertIsNotNone(runtime.async_jobs)
            cio = runtime._get_reader('Q1', 'solve')
            scope = runtime.content_scope(runtime.rows['Q1'])
            rec_bg = cio.call('bg_job', {'action': 'start', 'code': 'import time; time.sleep(5); print("DONE")', 'timeout': 30},
                              runtime.run_dir / 'Q1' / 'solve' / 'bg1', allowed=scope, qid='Q1')
            self.assertEqual(rec_bg['status'], 'ok', rec_bg)
            job_id = json.loads(rec_bg['summary'])['job_id']
            # Simulate a model step completing through collect(): async_jobs MUST remain alive!
            class _FakeFut:
                def result(self):
                    return {'action': {'tool': 'read_content', 'args': {'file': sorted(scope)[0]}},
                            'usage': {'totalTokens': 10}, 'model_turns': 1}
            fut = _FakeFut()
            runtime.running[fut] = ('Q1', (runtime.store.epoch, runtime.rows['Q1']['revision']), [], 'model', time.monotonic())
            runtime.collect(fut)
            self.assertIsNotNone(runtime.async_jobs, 'collect() prematurely closed async_jobs!')
            st_bg = runtime.async_jobs.status(job_id=job_id)
            self.assertEqual(st_bg['status'], 'running')
            # 5) Verify CONTROL_FIELD_SCOPE contract table guarantees key control fields survive inc/switch
            import pf_prompts
            inc_keys = set(pf_prompts.control_keys_for('inc'))
            sw_keys = set(pf_prompts.control_keys_for('switch'))
            for k in ('pivot_notice', 'harvest_notice', 'closing_notice', 'loaded_expert_playbook'):
                self.assertIn(k, inc_keys)
                self.assertIn(k, sw_keys)
            for k in ('evidence_timezone', 'block_pitfalls', 'recon_summary', 'group_specs', 'shared_facts'):
                self.assertIn(k, sw_keys)
        finally:
            if getattr(runtime, 'async_jobs', None) is not None:
                runtime.async_jobs.close()
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_generalization_no_exam_hardcoding_and_generic_docker_db_discovery(self):
        import gzip
        import pf_prestudy
        import pf_bridge

        banned = (
            'vic-diary', 'mimaguanjia', 'vsynth-data', 'uos-ai', 'doubao',
            'spammimic-offline', 'diary.mdb', 'workbench.db', 'tracker_bindings',
            'local_favorite.db', 'vyg-', '线索视频', '目标成片',
        )
        for rel in ('ctl/pf_prestudy.py', 'ctl/pf_bridge.py', 'ctl/pf_subcluster.py'):
            src = (ROOT / rel).read_text(encoding='utf-8')
            for tok in banned:
                self.assertNotIn(tok, src, f'exam-specific token {tok!r} leaked into {rel}')

        # Generic archive DB extraction: arbitrary app .mdb/.sqlite3 accepted, OS noise rejected
        self.assertTrue(pf_prestudy._is_core_archive_member('AppData/custom_vault/records.mdb', 4096))
        self.assertTrue(pf_prestudy._is_core_archive_member('home/alice/notes/journal.sqlite3', 8192))
        self.assertFalse(pf_prestudy._is_core_archive_member('usr/lib/python3/test.sqlite3', 4096))

        # Generic Docker overlay2/volumes + user DB discovery in recon card
        idx_p = self.base / 'generic_fs_index.jsonl.gz'
        rows = [
            {'r': '/part:1', 'p': 'var/lib/docker/overlay2/abc123/diff/var/lib/mysql/erp/orders.ibd', 's': 65536},
            {'r': '/part:1', 'p': 'var/lib/docker/volumes/app_data/_data/service.db', 's': 16384},
            {'r': '/part:1', 'p': 'var/lib/docker/volumes/db_bak/_data/dump.sql', 's': 32768},
            {'r': '/part:1', 'p': 'home/bob/Documents/custom_notes.mdb', 's': 12288},
        ]
        with gzip.open(idx_p, 'wt', encoding='utf-8') as gz:
            for row in rows:
                gz.write(json.dumps(row) + '\n')
        recon = pf_bridge.ContentBridge._build_recon_from_index(idx_p)
        dbs = recon.get('databases') or []
        srv = recon.get('server_configs_logs') or []
        self.assertTrue(any('service.db' in x and '[docker' in x for x in dbs), dbs)
        self.assertTrue(any('custom_notes.mdb' in x for x in dbs), dbs)
        self.assertTrue(any('orders.ibd' in x and '[docker' in x for x in srv), srv)
        self.assertTrue(any('dump.sql' in x and '[docker' in x for x in srv), srv)

    def test_view_image_header_and_crc_self_diagnostics(self):
        import struct
        import zlib
        import pf_content_io

        def _make_chunk(ctype: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
            return struct.pack('>I', len(data)) + ctype + data + struct.pack('>I', crc)

        sig = b'\x89PNG\r\n\x1a\n'
        ihdr_data = struct.pack('>IIBBBBB', 4, 4, 8, 2, 0, 0, 0)
        idat_data = zlib.compress(b'\x00' + b'\x00\x00\x00' * 4)
        valid_png = sig + _make_chunk(b'IHDR', ihdr_data) + _make_chunk(b'IDAT', idat_data) + _make_chunk(b'IEND', b'')

        # 1) Valid PNG -> clean diagnostic
        diag_ok, non_img_ok = pf_content_io.ContentIO._diagnose_image_bytes(valid_png)
        self.assertEqual(diag_ok, '')
        self.assertFalse(non_img_ok)

        # 2) Tampered PNG height (breaks IHDR CRC32) -> reports IHDR CRC32 + png_repair hint
        tampered_png = bytearray(valid_png)
        tampered_png[20:24] = struct.pack('>I', 2)  # tamper height without updating CRC
        diag_crc, non_img_crc = pf_content_io.ContentIO._diagnose_image_bytes(bytes(tampered_png))
        self.assertFalse(non_img_crc)
        self.assertIn('IHDR CRC32', diag_crc)
        self.assertIn('png_repair', diag_crc)

        # 3) PNG with appended hidden ZIP after IEND -> reports trailing data
        stego_png = valid_png + b'PK\x03\x04' + b'X' * 64
        diag_trail, non_img_trail = pf_content_io.ContentIO._diagnose_image_bytes(stego_png)
        self.assertFalse(non_img_trail)
        self.assertIn('IEND 后存在 68B 附加数据', diag_trail)

        # 4) Disguised ZIP renamed as .png -> fails fast in _call_view_image without Vision API
        zip_fake = b'PK\x03\x04' + b'\x00' * 64
        diag_zip, non_img_zip = pf_content_io.ContentIO._diagnose_image_bytes(zip_fake)
        self.assertTrue(non_img_zip)
        self.assertIn('ZIP/DOCX/APK', diag_zip)

        # 5) Truncated JPEG missing EOI
        trunc_jpg = b'\xff\xd8\xff\xe0' + b'\x00' * 32
        diag_jpg, non_img_jpg = pf_content_io.ContentIO._diagnose_image_bytes(trunc_jpg)
        self.assertFalse(non_img_jpg)
        self.assertIn('FFD9(EOI)', diag_jpg)

        # 6) End-to-end _call_view_image integration: disguised ZIP fails fast; broken PNG appends header_diag
        task = self.base / 'case_vi_diag'
        media = self.base / 'media_vi_diag'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'disguised.png').write_bytes(zip_fake)
        (media / 'broken.png').write_bytes(bytes(tampered_png))
        (task / 'content-sources.json').write_text(json.dumps({
            'disguised': {'kind': 'file', 'path': str(media / 'disguised.png')},
            'broken': {'kind': 'file', 'path': str(media / 'broken.png')},
        }), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('查看图片', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {
            'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract',
            'evidence_mode': 'free', 'media_ids': ['disguised', 'broken'],
        }})
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-vi-diag', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_vi_diag'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-vi-diag'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            cio = runtime._get_reader('Q1', 'solve')
            scope = runtime.content_scope(runtime.rows['Q1'])
            id_by_src = {cio.bridge.raw_item(m)['source']: m for m in scope}
            with mock.patch.object(cio, '_resolve_vision_endpoints', return_value=[]):
                rec_zip = cio.call('view_image', {'file': id_by_src['disguised']}, runtime.run_dir / 'vi_zip', allowed=scope, qid='Q1')
                self.assertEqual(rec_zip['status'], 'error')
                self.assertIn('ZIP/DOCX/APK', rec_zip['summary'])
                with mock.patch.object(cio, '_fallback_rapidocr', side_effect=RuntimeError('cannot identify image')):
                    rec_brk = cio.call('view_image', {'file': id_by_src['broken']}, runtime.run_dir / 'vi_brk', allowed=scope, qid='Q1')
                self.assertEqual(rec_brk['status'], 'error')
                self.assertIn('IHDR CRC32', rec_brk['summary'])
                self.assertIn('png_repair', rec_brk['summary'])
        finally:
            if getattr(runtime, 'async_jobs', None) is not None:
                runtime.async_jobs.close()
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_closing_without_evidence_auto_bind_and_grace(self):
        import hashlib
        task = self.base / 'case_close_ev'
        media = self.base / 'media_close_ev'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('FLAG_42\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('提取值', encoding='utf-8')
        (task / 'questions' / 'Q2.md').write_text('提取值2', encoding='utf-8')
        atomic(task / 'question-specs.json', {
            'Q1': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']},
            'Q2': {'question_type': 'fill_blank', 'answer_type': 'text', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']},
        })
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-close-ev', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_close_ev'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-close-ev'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            # Case A: Q1 is closing, model omitted evidence=[], but a prior ok run_python receipt ALREADY wrote matching result.json
            r1 = runtime.rows['Q1']
            r1['status'] = 'solving'; r1['closing'] = True
            raw_p = runtime.run_dir / 'q1_ok.json'
            raw_b = json.dumps({
                'result_origin': 'result.json',
                'result': {'answer': 'FLAG_42'},
                'inputs': [{'id': 'ev'}],
            }).encode('utf-8')
            raw_p.write_bytes(raw_b)
            rec1 = {
                'call_id': 'c_match_1', 'tool': 'run_python', 'status': 'ok',
                'raw_ref': str(raw_p), 'sha256': hashlib.sha256(raw_b).hexdigest(),
                'source_sha256': 'a' * 64, 'media_id': 'ev', 'media_ids': ['ev'],
                'args': {'files': ['ev']}, 'summary': '{}',
            }
            r1['receipts']['solve'].append(rec1)
            out_a = runtime.accept(r1, {'action': {
                'answer': 'FLAG_42', 'confidence': 0.92, 'evidence': [],
                'artifact': {}, 'alternatives': [], 'reason': 'closing forgot evidence',
            }})
            self.assertEqual(out_a, 'candidate')
            self.assertEqual(r1['solve']['evidence'], ['c_match_1'])
            self.assertEqual(r1['solve']['answer'], 'FLAG_42')

            # Case B: Q2 is closing, evidence=[], prior receipt is stdout-only (no matching result.json) -> 1 grace turn, then insufficient
            r2 = runtime.rows['Q2']
            r2['status'] = 'solving'; r2['closing'] = True
            raw_p2 = runtime.run_dir / 'q2_txt.json'
            raw_b2 = json.dumps({'result_origin': 'stdout-text', 'stdout': 'other', 'inputs': [{'id': 'ev'}]}).encode('utf-8')
            raw_p2.write_bytes(raw_b2)
            rec2 = {
                'call_id': 'c_helper_2', 'tool': 'read_content', 'status': 'ok',
                'raw_ref': str(raw_p2), 'sha256': hashlib.sha256(raw_b2).hexdigest(),
                'source_sha256': 'b' * 64, 'media_id': 'ev', 'media_ids': ['ev'],
                'args': {'file': 'ev'}, 'summary': '{}',
            }
            r2['receipts']['solve'].append(rec2)
            out_b1 = runtime.accept(r2, {'action': {
                'answer': 'NEED_JSON', 'confidence': 0.85, 'evidence': [],
                'artifact': {}, 'alternatives': [], 'reason': 'closing no json yet',
            }})
            self.assertEqual(out_b1, 'replan')
            self.assertFalse(r2['closing'])
            self.assertTrue(r2.get('_fmt_grace'))
            # If the grace turn still ends in closing with empty evidence -> cleanly terminates as closing_without_evidence
            r2['closing'] = True
            out_b2 = runtime.accept(r2, {'action': {
                'answer': 'NEED_JSON', 'confidence': 0.85, 'evidence': [],
                'artifact': {}, 'alternatives': [], 'reason': 'still unbound',
            }})
            self.assertEqual(out_b2, 'insufficient')
            self.assertEqual(r2['reason'], 'closing_without_evidence')
        finally:
            if getattr(runtime, 'async_jobs', None) is not None:
                runtime.async_jobs.close()
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)

    def test_deep_audit_fixes_bg_job_candidate_norm_zero_ans_choice_and_prestudy_keys(self):
        import hashlib
        import pf_reason
        import pf_prestudy
        import pf_bridge

        # 1) pf_runtime imports subprocess cleanly
        self.assertTrue(hasattr(rt, 'subprocess'))

        # 2) Chinese prestudy dir keys match identically across pf_prestudy & pf_bridge without collision
        self.assertEqual(pf_prestudy._safe_dir_name('检材2'), pf_bridge._prestudy_dir_key('检材2'))
        self.assertNotEqual(pf_prestudy._safe_dir_name('手机备份'), pf_prestudy._safe_dir_name('电脑镜像'))
        self.assertEqual(pf_prestudy._safe_dir_name('WKH-02'), 'WKH-02')

        # 3) pf_reason._values extracts group answers[qid] even when spec['field'] is set
        raw_grp = self.base / 'grp_field.json'
        raw_gb = json.dumps({'result_origin': 'result.json', 'result': {'answers': {'Q5': 'ok_val'}}, 'inputs': [{'id': 'm1'}]}).encode('utf-8')
        raw_grp.write_bytes(raw_gb)
        rec_grp = {'call_id': 'a' * 32, 'tool': 'run_python', 'status': 'ok', 'raw_ref': str(raw_grp),
                   'sha256': hashlib.sha256(raw_gb).hexdigest(), 'media_id': 'm1', 'args': {'files': ['m1']}}
        spec_grp = {'qid': 'Q5', 'evidence_mode': 'free', 'field': 'some_col', 'media_ids': ['m1']}
        self.assertEqual(list(pf_reason._values(spec_grp, rec_grp, pf_reason._read_items(rec_grp))), ['ok_val'])

        # 4) Choice questions with count/datetime answer_type pass check_format and time_normalized verify
        spec_ch_cnt = {'qid': 'Q6', 'question_type': 'single_choice', 'answer_type': 'count', 'output_format': 'A', 'evidence_mode': 'free'}
        self.assertIsNone(pf_reason.check_format(spec_ch_cnt, 'A'))
        spec_ch_dt = {'qid': 'Q7', 'question_type': 'single_choice', 'answer_type': 'datetime', 'evidence_mode': 'free', 'media_ids': ['m1']}
        raw_s = self.base / 'ch_s.json'; raw_sb = json.dumps({'result_origin': 'result.json', 'result': {'answer': 'B'}, 'inputs': [{'id': 'm1'}], 'k': 1}).encode('utf-8'); raw_s.write_bytes(raw_sb)
        raw_v = self.base / 'ch_v.json'; raw_vb = json.dumps({'result_origin': 'result.json', 'result': {'answer': 'B'}, 'inputs': [{'id': 'm1'}], 'k': 2}).encode('utf-8'); raw_v.write_bytes(raw_vb)
        rec_s = {'call_id': '1' * 32, 'role': 'solve', 'qid': 'Q7', 'tool': 'run_python', 'status': 'ok', 'locator': 'exec',
                 'raw_ref': str(raw_s), 'sha256': hashlib.sha256(raw_sb).hexdigest(), 'source_sha256': 'a' * 64, 'media_id': 'm1', 'args': {'files': ['m1']}}
        rec_v = {'call_id': '2' * 32, 'role': 'verify', 'qid': 'Q7', 'tool': 'run_python', 'status': 'ok', 'locator': 'exec',
                 'raw_ref': str(raw_v), 'sha256': hashlib.sha256(raw_vb).hexdigest(), 'source_sha256': 'a' * 64, 'media_id': 'm1', 'args': {'files': ['m1']}}
        cand_s = {'answer': 'B', 'confidence': 0.95, 'evidence': [rec_s['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'ok'}
        cand_v = {'answer': 'B', 'confidence': 0.95, 'evidence': [rec_v['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'ok'}
        dec_ch = pf_reason.decide(spec_ch_dt, cand_s, cand_v, [rec_s], [rec_v], verify_profile='time_normalized')
        self.assertEqual(dec_ch['status'], 'verified', dec_ch)

        # 5) bg_job targets/step_cost/media_id/decide + accept() numeric 0 + candidate canonicalization + empty generator guard
        task = self.base / 'case_audit_deep'
        media = self.base / 'media_audit_deep'
        task.mkdir(); media.mkdir(); (task / 'questions').mkdir()
        (media / 'ev.txt').write_text('0\n', encoding='utf-8')
        (task / 'content-sources.json').write_text(json.dumps({'ev': {'kind': 'file', 'path': str(media / 'ev.txt')}}), encoding='utf-8')
        (task / 'questions' / 'Q1.md').write_text('总数是多少？', encoding='utf-8')
        atomic(task / 'question-specs.json', {'Q1': {'question_type': 'fill_blank', 'answer_type': 'count', 'operation': 'extract', 'evidence_mode': 'free', 'media_ids': ['ev']}})
        runtime = rt.Runtime(task, media, None, model_key='fake', pool_root=self.base / 'pool-audit-deep', workers=1, model_slots=1, budget=300)
        runtime.store = rt.Journal(runtime.root)
        runtime.store.__enter__()
        try:
            runtime.run_id = 'unit_audit_deep'
            runtime.run_dir = runtime.root / 'runs' / runtime.run_id
            runtime.run_dir.mkdir(parents=True, exist_ok=True)
            runtime.stopfile = runtime.root / 'stop-audit-deep'
            runtime.started = time.monotonic(); runtime.end = runtime.started + 300
            runtime.store.start({}); runtime.prepare()
            r1 = runtime.rows['Q1']
            r1['status'] = 'solving'
            r1['next_call'] = {'tool': 'bg_job', 'args': {'action': 'status'}}
            self.assertEqual(runtime.targets(r1), [])
            self.assertGreater(runtime.step_cost(r1, 'tool')[0], 0.0)
            r1['next_call'] = None
            cio = runtime._get_reader('Q1', 'solve')
            scope = runtime.content_scope(r1)
            rec_bg = cio.call('bg_job', {'action': 'status'}, runtime.run_dir / 'Q1' / 'solve' / 'bg_st', allowed=scope, qid='Q1')
            self.assertEqual(rec_bg['status'], 'ok')
            self.assertTrue(rec_bg.get('media_id', '').startswith('bg_job:'))
            self.assertTrue(cio.sources_intact(rec_bg))
            r1['receipts']['solve'].append(rec_bg)
            # Non-scalar run_python (empty _reason_values generator) must NOT auto-bind during closing!
            raw_empty = runtime.run_dir / 'empty_py.json'
            raw_eb = json.dumps({'result_origin': 'result.json', 'result': {'items': [1, 2]}, 'inputs': [{'id': 'ev'}]}).encode('utf-8')
            raw_empty.write_bytes(raw_eb)
            rec_empty = {'call_id': 'e' * 32, 'role': 'solve', 'qid': 'Q1', 'tool': 'run_python', 'status': 'ok', 'locator': 'exec',
                         'raw_ref': str(raw_empty), 'sha256': hashlib.sha256(raw_eb).hexdigest(),
                         'source_sha256': 'a' * 64, 'media_id': 'ev', 'args': {'files': ['ev']}}
            r1['receipts']['solve'].append(rec_empty)
            r1['closing'] = True
            res_grace = runtime.accept(r1, {'action': {'answer': 0, 'confidence': 0.9, 'evidence': []}})
            self.assertEqual(res_grace, 'replan', 'empty _reason_values generator must NOT falsely auto-bind')
            # Real run_python returning numeric 0 + extra LLM keys + missing artifact/reason + dup evidence -> canonicalized cleanly!
            raw_z = runtime.run_dir / 'zero_py.json'
            raw_zb = json.dumps({'result_origin': 'result.json', 'result': {'answer': 0}, 'inputs': [{'id': 'ev'}]}).encode('utf-8')
            raw_z.write_bytes(raw_zb)
            rec_z = {'call_id': 'f' * 32, 'role': 'solve', 'qid': 'Q1', 'tool': 'run_python', 'status': 'ok', 'locator': 'exec',
                     'raw_ref': str(raw_z), 'sha256': hashlib.sha256(raw_zb).hexdigest(),
                     'source_sha256': 'a' * 64, 'media_id': 'ev', 'args': {'files': ['ev']}}
            r1['receipts']['solve'].append(rec_z)
            r1['closing'] = False
            res_zero = runtime.accept(r1, {'action': {
                'answer': 0, 'confidence': None, 'evidence': [rec_z['call_id'], rec_z['call_id']],
                'extra_llm_note': 'strip_me',
            }})
            self.assertEqual(res_zero, 'candidate')
            self.assertEqual(r1['solve']['answer'], '0')
            self.assertEqual(r1['solve']['evidence'], [rec_z['call_id']])
            self.assertTrue(pf_reason._candidate(r1['solve']))
            # Verify decide() handles bg_job receipt sitting in solve_receipts without KeyError!
            raw_zv = runtime.run_dir / 'zero_v.json'
            raw_zvb = json.dumps({'result_origin': 'result.json', 'result': {'answer': 0}, 'inputs': [{'id': 'ev'}], 'v': 1}).encode('utf-8')
            raw_zv.write_bytes(raw_zvb)
            rec_zv = {'call_id': 'd' * 32, 'role': 'verify', 'qid': 'Q1', 'tool': 'run_python', 'status': 'ok', 'locator': 'exec',
                      'raw_ref': str(raw_zv), 'sha256': hashlib.sha256(raw_zvb).hexdigest(),
                      'source_sha256': 'a' * 64, 'media_id': 'ev', 'args': {'files': ['ev']}}
            r1['solve']['confidence'] = 0.95
            cand_zv = {'answer': '0', 'confidence': 0.95, 'evidence': [rec_zv['call_id']], 'artifact': {}, 'alternatives': [], 'reason': 'ok'}
            dec_bg = pf_reason.decide(runtime.specs['Q1'], r1['solve'], cand_zv, r1['receipts']['solve'], [rec_zv])
            self.assertEqual(dec_bg['status'], 'verified', dec_bg)
        finally:
            if getattr(runtime, 'async_jobs', None) is not None:
                runtime.async_jobs.close()
            if getattr(runtime, 'sessions', None) is not None:
                runtime.sessions.close()
            runtime.store.__exit__(None, None, None)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--fake-rpc']:
        sys.exit(fake_rpc_cli())
    unittest.main(verbosity=2)

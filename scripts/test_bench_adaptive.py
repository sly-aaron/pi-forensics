"""Fast offline checks. Full wall-clock ladder lives in bench_adaptive.py."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench_adaptive as bench


class AdaptiveTests(unittest.TestCase):
    def test_regression(self):
        with patch.object(bench.rt.PiSession, 'run', side_effect=AssertionError('offline only')):
            row = bench.run_case('regression', 4, 4, delay=0)
        self.assertTrue(row['passed'], row)
        self.assertEqual(row['categories'], {'文件属性': 3, '文档与图片': 3, '数据库与表格': 4,
                                            '时间线': 3, '跨检材关联': 3, '未知格式': 2, '证据缺失': 2})
        self.assertEqual((row['total'], row['solvable'], row['correct'], row['included']), (20, 18, 18, 18))
        self.assertCountEqual(row['abstained'], ['Q19', 'Q20'])
        self.assertEqual(row['untraced'], [])
        self.assertEqual(row['metrics']['audit_calls'], 18)
        self.assertEqual(row['metrics']['candidates'], 18)
        self.assertEqual(row['metrics']['reused'], 0)

    def test_session_needs_evidence_and_follows_changed_value(self):
        session = bench.OfflineSession(0)
        spec = dict(qid='Q987', answer_type='int', media_ids=['m'], analysis=dict(op='sum', field='amount'))
        payload = dict(spec=spec, catalog=[dict(id='m', size=999)], observations=[])

        def reply():
            text = 'discarded preamble\n' + json.dumps(payload)
            return session.run(text, None, 1, lambda: False)['action']

        self.assertEqual(reply(), dict(tool='analyze', args=dict(media_id='m', plan=spec['analysis'])))
        card = dict(status='ok', call_id='receipt1', media_id='m')
        payload['observations'].append(card)
        for value in (11, 0, 37):
            card['summary'] = '1 条：' + json.dumps([dict(value=value)])
            self.assertEqual(reply()['answer'], str(value))
            self.assertEqual(reply()['evidence'], ['receipt1'])
        card['status'] = 'empty'
        self.assertEqual(reply()['gap'], 'artifact_missing')
        self.assertTrue(reply()['reason'])
        self.assertNotIn('answer', reply())
        card['status'] = 'error'
        self.assertNotEqual(reply()['gap'], 'artifact_missing')

    def test_independent_grading_and_reuse(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder).resolve()
            task, media, refs, groups = bench.make_case(base, 'model')
            refs['Q1'] = 'incorrect-reference'

            def engine():
                return bench.rt.Runtime(task, media, bench.OfflineSession(0), pool_root=base/'pool',
                                        model_key='offline', budget=30)

            first = engine()
            view = first.run()
            result = bench.score(first, view, refs, groups, base/'ref.json')
            self.assertEqual(result['included'], 8)
            self.assertEqual(result['correct'], 7)
            self.assertFalse(result['passed'])
            m = view['metrics']
            for k in ('model_p50_s', 'model_p95_s', 'calls_s', 'token_s', 'goodput'):
                self.assertGreater(m[k], 0, k)
            self.assertGreaterEqual(m['tool_wait_s'], 0)
            self.assertEqual(m['rate_429'], 0)
            again = engine().run()['metrics']
            self.assertEqual(again['reused'], 8)
            self.assertEqual((again['model_calls'], again['candidates'], again['goodput']), (0, 0, 0))

    def test_pressure_layout(self):
        for scenario, sources, models in [('model', 8, 8), ('same_source', 1, 0),
                                          ('multi_source', 8, 0), ('mixed', 8, 4)]:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as folder:
                task, media, refs, groups = bench.make_case(Path(folder).resolve(), scenario)
                self.assertEqual(len(refs), 8)
                self.assertEqual(list(groups.values()).count('model'), models)
                self.assertEqual(len(list(media.iterdir())), sources)
                specs = bench.rt.load_specs(task)
                self.assertEqual(len({s['media_ids'][0] for s in specs.values()}), sources)

    def test_no_implicit_provider_call(self):
        import io
        for options in (['--live-model','fake/example','--max-calls','96'],
                        ['--allow-online','--live-model','fake/example'],
                        ['--allow-online','--max-calls','96']):
            with patch.object(sys,'argv',['bench',*options]), patch.object(sys,'stderr',io.StringIO()), \
                    patch.object(bench,'provider_trial') as run:
                with self.assertRaises(SystemExit) as exc:
                    bench.main()
                self.assertEqual(exc.exception.code,2)
                run.assert_not_called()

    def test_live_cost_and_step_gates(self):
        for rate,passed,reason in [(0,True,'insufficient_call_budget'),(.01,True,'rate_or_quality_gate'),
                                  (0,False,'rate_or_quality_gate')]:
            row = dict(passed=passed,model_slots=1,metrics=dict(model_calls=32,rate_429=rate,
                       peak_models=1,calls_s=1,model_p50_s=1,model_p95_s=1))
            with patch.object(bench,'provider_trial',return_value=row) as run:
                result=bench.live_benchmark('fake/example',96 if passed and not rate else 500,'stress',8)
                run.assert_called_once_with('fake/example',96,1,'model')
                self.assertEqual(result['stop_reason'],reason)
                self.assertEqual(result['calls_spent'],32)
                self.assertFalse(result['passed'])

    def test_undersubscribed_rung_never_recommended(self):
        curve = [dict(model_slots=n, passed=True, metrics=dict(peak_models=8, calls_s=n,
                 rate_429=0, model_p50_s=1, model_p95_s=1.1)) for n in (8,12,16)]
        self.assertEqual(bench.knee(curve), 8)
        self.assertFalse(curve[-1]['saturated'])

    def test_ladder_and_strict_knee(self):
        self.assertEqual(bench.MODEL_STEPS, (1, 2, 3, 4, 6, 8, 12, 16))
        curve = [dict(model_slots=n, passed=True, metrics=dict(peak_models=n, calls_s=rate, rate_429=limited,
                                                              model_p50_s=1, model_p95_s=p95))
                 for n, rate, limited, p95 in [(1, 10, 0, 1), (2, 12, .009, 1.99), (3, 20, .01, 1),
                                                (4, 30, 0, 2), (6, 33, 0, 1), (8, 24, 0, 1)]]
        self.assertEqual(bench.knee(curve), 2)
        self.assertFalse(any(p['eligible'] for p in curve[2:]))
        curve[2]['metrics']['rate_429'] = 0
        self.assertEqual(bench.knee(curve), 3)
        for point in curve:
            point['passed'] = False
        self.assertIsNone(bench.knee(curve))


if __name__ == '__main__':
    unittest.main(verbosity=2)

"""Synthetic-only checks: python -I -B scripts/test_pf_reason.py"""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


module = importlib.util.spec_from_file_location(
    'pf_reason', Path(__file__).resolve().parents[1] / 'ctl' / 'pf_reason.py')
reason = importlib.util.module_from_spec(module)
module.loader.exec_module(reason)


class Questions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        q = self.root / 'questions'
        q.mkdir()
        (q / 'Q1.md').write_text('---\nquestion: Q1\n---\n【原题】\n\n手册.txt 的文件大小是多少字节？', encoding='utf-8-sig')
        (q / 'Q2.md').write_text('# Q2\n【题型】单选（平台 type=1）\n请选择\nA. 蓝色\n（平台分值：2.5；平台 subjectId：5）', encoding='utf-8')
        (q / 'Q3.md').write_text('---\ndeps: "Q1，Q2"\nscore: 2\nrequire_artifact: false\n---\n手册.txt 第 2 行是什么？', encoding='utf-8')

    def put(self, name, value):
        (self.root / name).write_text(json.dumps(value), encoding='utf-8')

    def test_current_formats_and_dependencies(self):
        self.put('blocks.json', {'blocks': [{'id': 'B1', 'questions': ['Q2']},
                                            {'id': 'B2', 'questions': ['Q1'], 'depends_on': ['B1']}]})
        self.put('question-specs.json', {'Q1': {'media_ids': ['M1'], 'require_artifact': True, 'score': 3}})
        specs = reason.load_specs(self.root)
        self.assertEqual(list(specs), ['Q2', 'Q1', 'Q3'])
        self.assertEqual(specs['Q1']['deps'], ['Q2'])
        self.assertEqual(specs['Q1']['answer_type'], 'size')
        self.assertEqual(specs['Q1']['media_ids'], ['M1'])
        self.assertTrue(specs['Q1']['require_artifact'])
        self.assertEqual(specs['Q2']['score'], 2.5)
        self.assertIn('A. 蓝色', specs['Q2']['text'])
        self.assertEqual(specs['Q3']['deps'], ['Q1', 'Q2'])
        self.assertEqual(specs['Q3']['line'], 2)
        self.assertFalse(specs['Q3']['require_artifact'])

    def test_contract_and_analysis_scope(self):
        plan = {'op':'sum', 'field':'amount', 'where':{'unit':'A'}, 'table':'payments'}
        row = dict(text='【题型】填空题\n订单金额合计？', analysis=plan, media_ids=['M1'],
                   evidence_mode='deterministic', capability_requires=['structured_records'])
        self.put('question-specs.json', {'Q4':row})
        spec = reason.load_specs(self.root)['Q4']
        self.assertEqual(spec['question_type'], 'fill_blank')
        self.assertEqual(spec['answer_type'], 'amount')
        self.assertEqual(spec['operation'], 'sum')
        self.assertEqual(spec['target_field'], 'amount')
        ctx = json.loads(reason.prompt(spec, 'verify', [], {}, [], []).splitlines()[-1])['spec']
        self.assertEqual(ctx['analysis'], plan)
        self.assertEqual(ctx['capability_requires'], ['structured_records'])
        for patch in [dict(media_ids=[]), dict(media_ids=['M1','M1']), dict(evidence_mode='cross_source'),
                      dict(field='other'), dict(operation='max'), dict(capability_requires='records'),
                      dict(analysis={'op':'sum'}), dict(analysis=dict(plan, table='a.b')),
                      dict(analysis=dict(plan, where=[])), dict(analysis=dict(plan, limit=1)),
                      dict(analysis={'op':'median','field':'amount'})]:
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.put('question-specs.json', {'Q4':dict(row, **patch)})
                reason.load_specs(self.root)

    def test_bad_graph(self):
        for deps in (['Q1'], ['Q3'], ['Q99']):
            self.put('question-specs.json', [{'qid': 'Q1', 'deps': deps}])
            with self.assertRaises(ValueError):
                reason.load_specs(self.root)
        self.put('question-specs.json', {})
        self.put('blocks.json', [{'id': 'B1', 'questions': ['Q1'], 'depends_on': ['B3']}])
        with self.assertRaises(ValueError):
            reason.load_specs(self.root)

    def test_priority(self):
        base = reason.priority({'score': 1}, .5, 1, 1)
        for score, conf, downstream, cost in [(2,.5,1,1), (1,.1,1,1), (1,.5,2,1), (1,.5,1,.5)]:
            self.assertGreater(reason.priority({'score': score}, conf, downstream, cost), base)
        with self.assertRaises(ValueError):
            reason.priority({}, float('nan'), 1, 1)

    def test_blind_prompt(self):
        spec = dict(reason.load_specs(self.root)['Q3'], candidate='HIDDEN')
        for role, other in [('solve', 'verify'), ('verify', 'solve')]:
            prompt = reason.prompt(spec, role, [], {}, [
                {'role': other, 'status': 'ok', 'call_id': 'HIDDEN'},
                {'role': role, 'status': 'ok', 'call_id': 'OWN', 'candidate': 'HIDDEN'}], [
                {'status': 'verified', 'qid': 'Q1', 'answer': 'GOOD'},
                {'status': 'conflict', 'qid': 'Q2', 'answer': 'HIDDEN'},
                {'status': 'verified', 'qid': 'Q3', 'answer': 'HIDDEN'}])
            self.assertIn('OWN', prompt)
            self.assertIn('GOOD', prompt)
            self.assertNotIn('HIDDEN', prompt)
            self.assertEqual(len([json.loads(x) for x in prompt.splitlines() if x.startswith('{')]), 4)
        with self.assertRaises(ValueError):
            reason.prompt(spec, 'other', [], {}, [], [])


class Arbitration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.spec = dict(qid='Q1', text='poem.txt 第 2 行是什么？', answer_type='line',
                         line=2, require_artifact=True, media_ids=['M1'])
        self.a = self.receipt('a')
        self.b = self.receipt('b')

    def receipt(self, cid, value='春天', mid='M1', source=b'same', tool='read_lines', items=None):
        if items is None:
            items = [{'line': 1, 'value': '标题'}, {'line': 2, 'value': value}]
        raw = json.dumps({'items': items}).encode()
        path = self.root / f'{cid}.json'
        path.write_bytes(raw)
        return dict(call_id=cid, tool=tool, args={'media_id': mid}, media_id=mid,
                    locator='poem.txt#line=1,2' if tool == 'read_lines' else 'poem.txt',
                    status='ok', raw_ref=str(path), sha256=hashlib.sha256(raw).hexdigest(),
                    source_sha256=hashlib.sha256(source).hexdigest(), summary='摘要非证据')

    def candidate(self, r, value='春天'):
        return dict(answer=value, confidence=.91, reason='直接读取', evidence=[r['call_id']],
                    artifact=dict(call_id=r['call_id'], locator=r['locator']), alternatives=[])

    def result(self, value='春天', **other):
        second = self.candidate(self.b, value)
        second.update(other)
        return reason.decide(self.spec, self.candidate(self.a, value), second, [self.a], [self.b])

    def test_single_file_independent_recomputation(self):
        result = self.result()
        self.assertEqual(result['status'], 'verified')
        self.assertEqual(result['source_count'], 1)
        self.assertEqual(len(result['cards']), 2)
        self.assertEqual(self.result('标题')['status'], 'conflict')
        self.assertEqual(self.result('春')['status'], 'conflict')
        self.assertEqual(self.result('摘要非证据')['status'], 'conflict')
        self.spec['answer_type'] = 'size'
        kwargs = dict(tool='file_stat', items=[dict(path='poem.txt', size=27)])
        self.a, self.b = self.receipt('a', **kwargs), self.receipt('b', **kwargs)
        self.assertEqual(self.result('27')['status'], 'verified')
        self.assertEqual(self.result('7')['status'], 'conflict')
        self.spec['answer_type'] = 'sha256'
        digest = self.a['source_sha256']
        kwargs = dict(tool='file_hash', items=[{'sha256': digest}])
        self.a, self.b = self.receipt('a', **kwargs), self.receipt('b', **kwargs)
        self.assertEqual(self.result(digest)['status'], 'verified')

    def test_real_receipt_protocol_on_synthetic_text(self):
        media_spec = importlib.util.spec_from_file_location('pf_media', Path(module.origin).with_name('pf_media.py'))
        media = importlib.util.module_from_spec(media_spec)
        media_spec.loader.exec_module(media)
        folder = self.root / 'synthetic'
        folder.mkdir()
        (folder / 'poem.txt').write_text('标题\n春天\n', encoding='utf-8')
        service = media.MediaService(folder, self.root / 'work')
        self.spec['media_ids'] = [service.catalog()[0]['id']]
        self.a, self.b = [service.call('read_lines', {'media_id': self.spec['media_ids'][0]}) for _ in range(2)]
        self.assertTrue(service.validate(self.a) and service.validate(self.b))
        self.assertEqual(self.result()['status'], 'verified')
        self.spec['text'] = 'notes.txt 第 2 行是什么？'
        self.assertNotEqual(self.result()['status'], 'verified')

    def test_record_projection_and_time(self):
        self.spec = dict(qid='Q1', answer_type='datetime', media_ids=['M1'], target_field='created_at',
                         record=2, evidence_mode='deterministic')
        stamp = '2026-01-01T08:00:00+08:00'
        def read(cid, date=stamp):
            return self.receipt(cid, tool='read_json', items=[
                dict(record=1, value={'created_at':'2025-01-01T00:00:00Z'}),
                dict(record=2, value={'created_at':date, 'updated_at':'2026-01-02T00:00:00Z'})])
        self.a, self.b = read('a'), read('b')
        self.assertEqual(self.result(stamp)['status'], 'verified')
        self.assertEqual(self.result('2025-01-01T00:00:00Z')['status'], 'conflict')
        self.assertEqual(self.result('2026-01-02T00:00:00Z')['status'], 'conflict')
        self.b = read('b', '2026-01-01T08:00:00')
        self.assertEqual(self.result(stamp)['status'], 'insufficient')
        self.b = read('b')
        self.spec.pop('record')
        self.assertEqual(self.result(stamp)['status'], 'insufficient')

    def test_analyze_exact_binding(self):
        plan = dict(op='sum', field='amount', where={'unit':1}, table='orders')
        base = dict(qid='Q1', media_ids=['M1'], analysis=plan, evidence_mode='deterministic')
        def read(cid, p, value=15):
            r = self.receipt(cid, tool='analyze', items=[{'value':value}])
            r['args']['plan'] = p
            return r
        for p, val in [(plan,15), ({'op':'count'},0), (dict(plan, op='max'),9),
                       (dict(plan, op='min'),1.5), (dict(plan, op='project'),'A')]:
            self.spec = dict(base, analysis=p)
            self.a, self.b = read('a', p, val), read('b', p, val)
            self.assertEqual(self.result(str(val))['status'], 'verified')
        self.spec = base
        self.a = read('a', plan)
        for patch in [dict(op='min'), dict(field='tax'), dict(where={'unit':True}),
                      dict(where={'unit':1.0}), dict(table='backup'), dict(limit=9)]:
            self.b = read('b', dict(plan, **patch))
            self.assertEqual(self.result('15')['status'], 'insufficient')
        for val in [None, [], {}, True, float('nan')]:
            self.b = read('b', plan, val)
            self.assertEqual(self.result('15')['status'], 'insufficient')
        self.b = read('b', plan, 16)
        self.assertEqual(self.result('15')['status'], 'conflict')
        self.b = read('b', plan)
        for patch in [dict(media_ids=[]), dict(media_ids=['M1','M2']), dict(evidence_mode='direct'),
                      dict(evidence_mode='cross_source'), dict(analysis=None)]:
            self.spec = dict(base, **patch)
            self.assertEqual(self.result('15')['status'], 'insufficient')
        self.spec = base
        self.b = self.a
        self.assertEqual(self.result('15')['status'], 'insufficient')

    def test_analyze_media_service(self):
        mod = importlib.util.spec_from_file_location('pf_media', Path(module.origin).with_name('pf_media.py'))
        media = importlib.util.module_from_spec(mod)
        mod.loader.exec_module(media)
        folder = self.root / 'files'
        folder.mkdir()
        (folder / 'ledger.csv').write_text('unit,amount\nA,10\nB,6\nA,5\n', encoding='utf8')
        service = media.MediaService(folder, self.root / 'work')
        mid = service.catalog()[0]['id']
        plan = dict(op='sum', field='amount', where={'unit':'A'})
        self.spec = dict(qid='Q1', media_ids=[mid], analysis=plan, evidence_mode='deterministic')
        self.a, self.b = [service.call('analyze', {'media_id':mid, 'plan':plan}) for _ in range(2)]
        self.assertTrue(service.validate(self.a) and service.validate(self.b))
        self.assertEqual(self.result('15')['status'], 'verified')
        self.assertEqual(self.result('21')['status'], 'conflict')

    def test_no_model_override(self):
        for edit in [dict(answer='秋天'), dict(alternatives=['秋天']), dict(artifact={}),
                     dict(artifact={'call_id': 'a', 'locator': self.a['locator']}),
                     dict(evidence=['a']), dict(confidence=float('nan')), dict(verified=True)]:
            self.assertNotEqual(self.result(**edit)['status'], 'verified')
        self.assertEqual(reason.decide(self.spec, {}, {'abstain': True}, [], [])['status'], 'insufficient')

    def test_receipt_fail_closed(self):
        for k, v in [('status','error'), ('media_id','M2'), ('source_sha256','1'*64),
                     ('raw_ref',self.a['raw_ref']), ('call_id','a'), ('role','solve')]:
            self.b = dict(self.receipt('b'), **{k: v})
            self.assertEqual(self.result()['status'], 'insufficient')
        self.b = self.receipt('b')
        Path(self.b['raw_ref']).write_bytes(b'{}')
        self.assertEqual(self.result()['status'], 'insufficient')

    def test_selection_time_entity_and_lineage(self):
        rule = dict(equals={'unit':'A'}, time_field='at', start='2026-01-01T00:00:00Z',
                    end='2026-02-01T00:00:00Z', sources={'a.json':'primary','b.json':'audit'})
        self.spec = dict(qid='Q2', answer_type='text', field='season', selection=reason._selection(rule))
        def receipt(cid, stamp):
            values = [dict(unit='B',at=stamp,season='冬天'),
                      dict(unit='A',at='2025-12-31T23:59:59Z',season='冬天'),
                      dict(unit='A',at=stamp,season='春天')]
            r = self.receipt(cid, mid=cid, source=cid.encode(), tool='read_json',
                             items=[dict(record=i+1,value=v) for i,v in enumerate(values)])
            r['locator'] = cid+'.json#record=1,2,3'
            return r
        self.a = receipt('a','2026-01-01T08:00:00+08:00')
        self.b = receipt('b','2026-01-01T00:00:00Z')
        self.assertEqual(self.result()['status'],'verified')
        self.assertNotEqual(self.result('冬天')['status'],'verified')
        rule['sources']['b.json']='primary'
        self.assertEqual(self.result()['status'],'insufficient')
        rule['sources']['b.json']='audit'
        for t in ('2026-02-01T00:00:00Z','2026-01-01T12:00:00','n/a'):
            self.b = receipt('b',t)
            self.assertNotEqual(self.result()['status'],'verified')

    def test_invalid_selection(self):
        for rule in ({'start':'2026-01-01'}, {'typo':1}, {'sources':{}}, {'equals':{'x':False}}):
            with self.assertRaises(ValueError): reason._selection(rule)

    def test_cross_source(self):
        self.spec = dict(qid='Q2', answer_type='text', field='season', media_ids=['M1', 'M2'])
        def record(cid, mid, source, value='春天'):
            return self.receipt(cid, mid=mid, source=source, tool='read_json',
                                items=[dict(record=1, value={'season': value, 'other': '秋天'})])
        self.a = record('a', 'M1', b'first')
        self.b = record('b', 'M2', b'first')
        self.assertEqual(self.result()['status'], 'insufficient')
        self.b = record('b', 'M2', b'second')
        self.assertEqual(self.result()['status'], 'verified')
        self.assertEqual(self.result('秋天')['status'], 'conflict')
        extra = record('c', 'M2', b'second', '秋天')
        result = reason.decide(self.spec, self.candidate(self.a), self.candidate(self.b),
                               [self.a], [self.b, extra])
        self.assertEqual(result['status'], 'conflict')

    def test_audit_format_decimal_choice_anagram_and_float_evidence(self):
        # "保留2位小数" must not be misread as 2-character length constraint
        self.assertIsNone(reason.check_format({'output_format': '保留2位小数'}, '123.45'))
        # Text answers must NOT treat anagrams as equivalent
        self.assertFalse(reason._answers_equivalent({'answer_type': 'text', 'question_type': 'fill_blank'}, 'CAFE', 'FACE'))
        # Multi-choice answers DO normalize letter order
        self.assertTrue(reason._answers_equivalent({'answer_type': 'text', 'question_type': 'multiple_choice'}, 'BC', 'CB'))
        # Float values in evidence must be extracted by _values
        items = [dict(record=1, value={'score': 98.5})]
        rec = self.receipt('f1', tool='read_json', items=items)
        self.assertIn('98.5', list(reason._values({'field': 'score'}, rec, items)))
        # When solve is absent and only verify passes, status must NEVER promote to L3 verified
        self.spec = dict(qid='Q9', answer_type='text', media_ids=['M1'])
        res = reason.decide(self.spec, None, self.candidate(self.b), [], [self.b])
        self.assertNotEqual(res['status'], 'verified', res)
        self.assertNotEqual(res['tier'], 'L3')


if __name__ == '__main__':
    unittest.main()

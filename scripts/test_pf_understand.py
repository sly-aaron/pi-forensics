import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ctl'))
import pf_runtime as rt
import pf_understand as u
from pf_reason import prompt

class Understanding(unittest.TestCase):
    def plan(self, *texts):
        return u.attach({f'Q{i}':dict(qid=f'Q{i}',text=t,deps=[]) for i,t in enumerate(texts,1)})

    def test_template(self):
        stem,p=u.parse('【原题】\n【题型】单选题\n请根据镜像文件 IMG-WIN-01 回答以下问题:\n创建时间？\n选项：\nA 订单号 AB1234')
        self.assertEqual(p['route'],'timeline')
        self.assertNotIn('AB1234',stem)
        self.assertEqual(p['media'],['WIN01'])

    def test_contract_separation_and_direct_protection(self):
        d = self.plan('【题型】填空题\n订单.json 的第 2 条记录的字段 `created_at` 是什么时间？【答案格式：ISO8601】',
                      '【题型】单选题\n照片.png 的图片宽度？\n选项：\nA. 100',
                      '照片.png 的图片宽度？', '账本.csv 第 3 行第 2 列是什么？')
        first = d['Q1']
        self.assertEqual([first[k] for k in ('question_type','answer_type','target_entity','target_field',
                         'operation','output_format','record','evidence_mode')],
                         ['fill_blank','datetime','record','created_at','extract','ISO8601',2,'deterministic'])
        self.assertEqual(d['Q2']['question_type'], 'single_choice')
        self.assertEqual(d['Q2']['evidence_mode'], 'cross_source')
        self.assertEqual(d['Q3']['answer_type'], 'width')
        self.assertEqual(d['Q4']['field'], '2')
        self.assertEqual(d['Q4']['record'], 3)
        s = dict(qid='Q1', text='照片.png 的图片宽度？', deps=[], evidence_mode='cross_source', answer_type='text')
        u.attach({'Q1':s})
        self.assertEqual((s['answer_type'], s['evidence_mode']), ('text', 'cross_source'))

    def test_across_media(self):
        d=self.plan('检材1 中订单号 AB1234 的名称','检材2 中订单号 AB1234 的交易时间')
        self.assertEqual(d['Q2']['intent']['related_media'],['检材1'])
        self.assertFalse(d['Q2']['deps'])
        self.assertLess(u.rank({'path':'检材1/a.json'},d['Q2']),u.rank({'path':'else/a.json'},d['Q2']))

    def test_reference(self):
        d=self.plan('检材1 的金额','检材2 中与上题有关的时间','根据第1题的答案计算总和')
        self.assertFalse(d['Q2']['deps'])
        self.assertEqual(d['Q3']['deps'],['Q1'])
        self.assertEqual(d['Q2']['intent']['links'][0]['relation'],'context')

    def test_scope_is_not_expanded(self):
        d=self.plan('检材1 的金额','检材2 中与上题有关的时间')
        s=dict(d['Q2'],media_ids=['x'])
        payload=json.loads(prompt(s,'verify',[dict(id='x'),dict(id='y')],{},[],[dict(qid='Q1',answer='HIDDEN',status='verified')]).splitlines()[-1])
        self.assertEqual(payload['catalog'],[dict(id='x')]);self.assertFalse(payload['facts'])

    def test_dispatch_gate_and_locate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); task=root/'case'; media=root/'media'; media.mkdir();(task/'questions').mkdir(parents=True)
            (task/'questions/Q1.md').write_text('检材1 记录号 AB1234 的名称',encoding='utf8')
            for i in range(2): (media/f'{i}.txt').write_text('AB1234',encoding='utf8')
            paper=rt.digest(u.attach(rt.raw_specs(task)))
            rt.atomic(task/'evaluation-scope.json',dict(questions={'Q1':False},coverage='partial',paper=paper))
            engine=rt.Runtime(task,media,None,model_key='offline',pool_root=root/'pool')
            view=engine.run();self.assertEqual(view['metrics']['model_calls'],0)
            self.assertEqual(view['questions']['Q1']['reason'],'evaluation_scope_excluded')
            row={'qid':'Q1','next_call':{'tool':'locate_records','args':{'query':'AB1234'}}}
            card=engine.invoke(row,root/'test')
            self.assertEqual(card['status'],'navigation')
            self.assertEqual(len(json.loads(card['summary'])['matches']),2)
            engine.specs['Q1']['media_ids']=[engine.catalog[0]['id']]
            self.assertEqual(len(json.loads(engine.invoke(row,root/'test')['summary'])['matches']),1)

    def test_same_image_two_shards(self):
        import pf_reason as reason
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); src=root/'src';src.mkdir()
            for n in (1,2):
                (src/f'{n}.jsonl').write_text(json.dumps({'name':'alpha','locator':{'inode':n,'source_sha256':'b'*64}}))
            service=rt.MediaService(src,root/'work')
            a,b=[service.call('read_json',dict(media_id=i['id'])) for i in service.catalog()]
            def ans(c):return dict(answer='alpha',confidence=.95,evidence=[c['call_id']],artifact={},alternatives=[],reason='record')
            out=reason.decide(dict(qid='Q1',field='name',answer_type='text'),ans(a),ans(b),[a],[b])
            self.assertEqual(out['status'],'insufficient')

if __name__=='__main__': unittest.main()

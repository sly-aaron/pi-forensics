"""Synthetic policy tests, no Pi or network."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_pf_runtime import fixture, Model, rt


class Policy(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.task,self.media=fixture(self.base,1)
        self.model=Model()
        self.seen=[]

    def execute(self,fn,**options):
        def run(text,directory,timeout,cancelled):
            ctx=json.loads(text.splitlines()[-1]);self.seen.append(ctx)
            return {'action':fn(ctx),'usage':{'totalTokens':17}}
        self.model.run=run
        self.engine=rt.Runtime(self.task,self.media,self.model,model_key='test',pool_root=self.base/'pool',**options)
        return self.engine.run()

    @staticmethod
    def gap():
        return dict(abstain=True,gap='artifact_missing',reason='没有对应记录')

    def test_replan_short_query(self):
        def choose(ctx):
            step=len(self.seen)
            if step==1:return dict(tool='locate_records',args={'query':'AB'})
            if step==2:
                self.assertIn('query',ctx['control']['ledger']['feedback'])
                return dict(tool='locate_records',args={'query':'订单'})
            return self.gap()
        v=self.execute(choose)
        self.assertEqual(v['metrics']['tool_calls'],1)
        self.assertEqual(v['metrics']['replans'],1)
        self.assertEqual(v['questions']['Q1']['gap'],'artifact_missing')

    def test_duplicate_then_final(self):
        def choose(ctx):
            if ctx['control']['final_only']:
                self.assertEqual(ctx['tools'],{})
                return self.gap()
            return dict(tool='search',args=dict(media_id=ctx['catalog'][0]['id'],query='missing'))
        v=self.execute(choose)
        self.assertEqual(v['metrics']['tool_calls'],1)
        self.assertGreater(v['metrics']['duplicates'],0)
        self.assertEqual(v['metrics']['final_calls'],1)

    def test_nonrepeating_empty(self):
        def choose(ctx):
            if ctx['control']['final_only']: return self.gap()
            return dict(tool='search',args=dict(media_id=ctx['catalog'][0]['id'],query=str(len(self.seen))))
        v=self.execute(choose,cost_budget=50,turns=2)
        self.assertEqual(v['metrics']['tool_calls'],6)
        self.assertEqual(self.seen[3]['control']['ledger']['route'],'open_ended')
        self.assertEqual(v['questions']['Q1']['reason'],'abstained_artifact_missing')

    def test_checkpoint_retain_receipt(self):
        def choose(ctx):
            return dict(tool='file_stat',args=dict(media_id=ctx['catalog'][0]['id']))
        out=self.execute(choose,max_calls=2)
        self.assertTrue(out['questions']['Q1']['checkpoint'])
        self.assertTrue(self.seen[-1]['control']['final_only'])
        v=self.execute(lambda ctx:self.gap())
        self.assertTrue(self.seen[-1]['observations'])
        self.assertTrue(self.seen[-1]['control']['ledger']['tried'])
        self.assertEqual(v['metrics']['tool_calls'],0)

    def test_first_pass(self):
        for i in range(2,11):
            (self.task/'questions'/f'Q{i}.md').write_text('文件大小？',encoding='utf-8')
        v=self.execute(lambda ctx:dict(action='request_context'),workers=1,max_calls=10)
        self.assertEqual(len({x['spec']['qid'] for x in self.seen}),10)
        self.assertEqual(v['metrics']['model_calls'],10)

    def test_missing_capability(self):
        v=self.execute(lambda ctx:dict(action='request_capability',name='not_installed'))
        self.assertEqual(v['questions']['Q1']['reason'],'waiting_capability')
        self.assertTrue(v['questions']['Q1']['checkpoint'])

    def test_paged_search_reads_only_selected_sources(self):
        for i in range(8):
            (self.media/f'p{i}.txt').write_text('订单',encoding='utf-8')
        def choose(ctx):
            obs=ctx['observations']
            offset=json.loads(obs[-1]['summary'])['next_offset'] if obs else 0
            if offset is None:
                return self.gap()
            return dict(tool='locate_records',args={'query':'订单','offset':offset})
        view=self.execute(choose,cost_budget=40)
        pages=[json.loads(o['summary']) for o in self.seen[-1]['observations']]
        self.assertEqual([x['scanned'] for x in pages],[4,4,1])
        self.assertEqual([x['next_offset'] for x in pages],[4,8,None])
        self.assertEqual(len({m['media_id'] for x in pages for m in x['matches']}),8)
        self.assertEqual(view['metrics']['physical_reads'],9)
        self.assertEqual(view['metrics']['tool_calls'],3)

    def test_equivalent_defaults(self):
        for tool,defaults in [('locate_records',{'offset':0}),('search',{'limit':20,'start':1})]:
            first={'tool':tool,'args':{'query':'订单'}}
            other={'tool':tool,'args':{'query':'订单',**defaults}}
            self.assertEqual(rt.policy.signature(first),rt.policy.signature(other))

    def test_declared_missing_no_calls(self):
        rt.atomic(self.task/'question-specs.json',{'Q1':{'capability_requires':['missing_reader']}})
        v=self.execute(lambda ctx:self.fail('unexpected model call'))
        self.assertEqual(v['metrics']['model_calls'],0)
        self.assertEqual(v['questions']['Q1']['reason'],'waiting_capability')

    def test_routes_and_unsupported_gap_are_live(self):
        self.assertIn('unsupported_format',rt.policy.GAPS)
        for route in ('misc','records','files','general','timeline'):
            self.assertIn(route,rt.policy.ROUTES)
            self.assertTrue(rt.policy.ROUTES[route])
        self.assertIn('probe_format',rt.policy.CAPS['metadata'])
        env=rt.policy.capability_inventory({'probe_format'})['metadata']
        self.assertTrue(env['available'])

    def test_docs_are_not_evidence(self):
        def choose(ctx):
            if len(self.seen)==1:return dict(action='lookup_docs',name='csv')
            self.assertFalse(ctx['observations'])
            self.assertTrue(ctx['control']['ledger']['requests'])
            return self.gap()
        v=self.execute(choose)
        self.assertEqual(v['verified'],0)
        self.assertEqual(v['metrics']['tokens'],34)

if __name__=='__main__':unittest.main()

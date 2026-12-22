import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
from test_pf_runtime import fixture, Model, rt, atomic
import pf_eval as e


class Evaluation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.task,self.media = fixture(self.base)
        self.key = self.base/'key.json'

    def execute(self, **opts):
        r = rt.Runtime(self.task,self.media,Model(),model_key='mock',pool_root=self.base/'pool',**opts)
        r.run()
        key = e.template(e.load(r.run_dir)[0])
        key['answers'] = {q:['12'] for q in key['answers']}
        atomic(self.key,key)
        return r.run_dir

    def test_wrong_paper_missing_rows(self):
        run=self.execute()
        key=e.read(self.key)
        for change in [dict(paper='other'),dict(answers={'Q1':['12']})]:
            atomic(self.key,{**key,**change})
            with self.assertRaises(ValueError): e.evaluate(run,self.key)

    def test_sealed_tamper_even_if_rehashed(self):
        run=self.execute()
        path=run/'frozen.json'; data=e.read(path); data.pop('sha256')
        data['answers']['Q1']['answer']='changed'
        atomic(path,dict(data,sha256=e.digest(data)))
        with self.assertRaises(ValueError): e.load(run)

    def test_subset_dependency(self):
        run=self.execute(questions=['Q4'])
        with self.assertRaises(ValueError): e.evaluate(run,self.key)
        summary=e.evaluate(run,self.key,True)['summary']
        self.assertEqual((summary['total'],summary['correct']),(1,1))

    def test_no_key(self):
        run=self.execute()
        self.assertIsNone(e.evaluate(run)['summary']['accuracy'])
        with self.assertRaises(ValueError): e.evaluate(run,self.media/'key.json')
        with self.assertRaises(ValueError): e.external(self.task/'report.json',run,e.load(run)[0])

    def test_unverified_not_credited(self):
        run=self.execute(mode='solve')
        result=e.evaluate(run,self.key)['summary']
        self.assertEqual((result['included'],result['correct'],result['total']),(0,0,4))
        self.assertEqual(result['withheld_correct'],3)

    def test_same_length_different_source(self):
        first=e.evaluate(self.execute(),self.key)
        (self.media/'example.txt').write_bytes(b'changed data')
        second=e.evaluate(self.execute(rerun=True),self.key)
        with self.assertRaises(ValueError): e.compare(first,second)

    def test_cached_run_not_independent(self):
        first=e.evaluate(self.execute(),self.key)
        cached=e.evaluate(self.execute(),self.key)
        self.assertEqual(cached['summary']['calls']['reused'],4)
        self.assertEqual(cached['summary']['correct'],4)
        with self.assertRaises(ValueError): e.compare(first,cached)

    def test_paired(self):
        a=self.execute(); first=e.evaluate(a,self.key)
        b=self.execute(rerun=True); second=e.evaluate(b,self.key)
        self.assertEqual(e.compare(first,second)['delta_points'],0)
        with self.assertRaises(ValueError): e.compare(first,first)
        with self.assertRaises(ValueError): e.compare(first,dict(second,conditions='different'))

if __name__=='__main__':
    unittest.main()

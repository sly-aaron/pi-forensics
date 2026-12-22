"""Offline integration and failure injection; no model access or preexisting case."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

CTL = Path(__file__).resolve().parents[1] / 'ctl'
sys.path.insert(0, str(CTL))
import pf_runtime as rt
from pf_store import Journal, Pool, atomic


class Model:
    def __init__(self):
        self.calls = []
        self.fault = None
        self.started = threading.Event()

    def run(self, text, directory, timeout, cancelled):
        payload = json.loads(text.splitlines()[-1])
        self.calls.append((directory.parent.name, payload))
        self.started.set()
        time.sleep(.02)
        if self.fault == 'hang':
            while not cancelled():
                time.sleep(.01)
            raise rt.SessionError('cancelled')
        if self.fault == '429':
            self.fault = None
            raise rt.SessionError('rate_limited')
        cards = payload['observations']
        if self.fault == 'no_ref':
            action = {'answer':'bad','evidence':['x']}
        elif not cards:
            action = {'tool':'file_stat','args':{'media_id':payload['catalog'][0]['id']}}
        elif self.fault == 'crash':
            os._exit(33)
        else:
            value = str(payload['catalog'][0]['size'])
            action = {'answer':value,'evidence':[cards[-1]['call_id']], 'confidence':.95,
                      'artifact':{}, 'alternatives':[], 'reason':'file size'}
        return {'action':action, 'usage':{}, 'elapsed':.02}


def fixture(base, count=4):
    task, media = base/'case',base/'input'
    media.mkdir()
    (media/'example.txt').write_bytes(b'example data')
    (task/'questions').mkdir(parents=True)
    (task/'state.md').write_text('---\nmaterial_root: '+json.dumps(str(media))+'\n---\n', encoding='utf-8')
    for n in range(1,count+1):
        (task/'questions'/f'Q{n}.md').write_text(f'---\nquestion: Q{n}\nanswer_type: size\n---\nexample.txt 的文件大小是多少字节？只返回整数。',encoding='utf-8')
    atomic(task/'question-specs.json', {f'Q{i}':{'answer_type':'size', 'deps':['Q1'] if i==4 else []} for i in range(1,count+1)})
    return task,media


class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.task, self.media = fixture(self.base)
        self.model = Model()

    def engine(self, **kwargs):
        return rt.Runtime(self.task, self.media, self.model, model_key='fake', pool_root=self.base/'pool', **kwargs)

    def test_parallel_blind_dependency_and_replay(self):
        out = self.engine().run()
        self.assertEqual(out['verified'],4, out)
        self.assertEqual(out['metrics']['peak_models'],2)
        self.assertTrue(all('answer' not in p['spec'] for role,p in self.model.calls if role=='verify'))
        self.assertTrue(all(p['facts'] for role,p in self.model.calls if p['spec']['qid']=='Q4'))
        frozen = self.task/'runtime'/'runs'/out['run_id']/'frozen.json'
        self.assertEqual(len(json.loads(frozen.read_text(encoding='utf-8'))['answers']),4)
        self.assertEqual(self.engine().run()['metrics']['model_calls'],0)
        (self.media/'example.txt').write_bytes(b'changed data')
        changed = self.engine().run()
        self.assertGreater(changed['metrics']['model_calls'],0)
        self.assertEqual(changed['verified'],4)

    def test_crash_recovery(self):
        p = subprocess.run([sys.executable,'-I','-X','utf8',__file__,'crash',str(self.base)],timeout=12)
        self.assertEqual(p.returncode,33)
        self.assertEqual(rt.read_status(self.task)['state'],'interrupted')
        out=self.engine(questions=['Q1']).run()
        self.assertEqual(out['verified'],1,out)
        self.assertEqual(out['metrics']['tool_calls'],1)  # only the blind verification

    def test_cancel_and_exclusive(self):
        self.model.fault='hang'
        result=[]
        t=threading.Thread(target=lambda:result.append(self.engine().run()))
        t.start()
        self.assertTrue(self.model.started.wait(4))
        try:
            with self.assertRaises(RuntimeError):
                self.engine().run()
        finally:
            rt.stop(self.task)
            t.join(4)
        self.assertFalse(t.is_alive())
        self.assertEqual(result[0]['state'],'cancelled')
        self.assertEqual(result[0]['active'],0)
        self.model.fault=None
        self.assertEqual(self.engine().run()['verified'],4)

    def test_deadline(self):
        self.model.fault='hang'
        self.assertEqual(self.engine(budget=.25).run()['state'],'expired')

    def test_429(self):
        self.model.fault='429'
        out=self.engine(questions=['Q1']).run()
        self.assertEqual(out['metrics']['rate_limited'],1)
        self.assertEqual(out['verified'],1,out)

    def test_unbound(self):
        self.model.fault='no_ref'
        out=self.engine().run()
        self.assertEqual(out['verified'],0)
        self.assertEqual(out['questions']['Q4']['status'],'blocked')
        self.assertEqual(out['state'],'partial')

    def test_solve_then_verify(self):
        self.assertEqual(self.engine(questions=['Q1'],mode='solve').run()['verified'],0)
        out=self.engine(questions=['Q1'],mode='verify').run()
        self.assertEqual(out['verified'],1,out)
        self.assertEqual(out['metrics']['model_calls'],2)

    def test_stale_and_duplicate(self):
        with Journal(self.base/'db') as db:
            db.start({})
            r={'qid':'Q1'}
            db.save(r,'x',(db.epoch,0))
            with self.assertRaises(RuntimeError): db.save(r,'x',(db.epoch,0))
            with self.assertRaises(RuntimeError): db.save(r,'x',('retired',1))
            self.assertEqual(db.load(),db.replay())

    def test_partial_rerun_invalidates_descendants(self):
        self.assertEqual(self.engine().run()['verified'],4)
        out = self.engine(questions=['Q1'], rerun=True).run()
        self.assertEqual(out['verified'],1)
        self.assertEqual(out['questions']['Q4']['status'],'blocked')
        self.assertEqual(out['questions']['Q2']['status'],'verified')
        self.assertFalse(out['questions']['Q2']['in_scope'])
        self.assertEqual(self.engine().run()['verified'],4)

    def test_catalog_navigation_is_not_evidence(self):
        for n in range(120):
            (self.media / f'a{n:03}.txt').write_text(str(n))
        original = self.model.run
        def navigate(text, directory, timeout, cancelled):
            result = original(text, directory, timeout, cancelled)
            data = self.model.calls[-1][1]
            if not data['observations']:
                result['action'] = {'tool':'catalog_page', 'args':{'query':'a115'}}
            elif len(data['observations']) == 1:
                self.assertIn('a115.txt',data['observations'][0]['summary'])
                result['action'] = {'tool':'file_stat','args':{'media_id':data['catalog'][0]['id']}}
            return result
        self.model.run = navigate
        out = self.engine(questions=['Q1']).run()
        self.assertEqual(out['verified'],1,out)
        self.assertEqual(out['metrics']['tool_calls'],4)

    def test_low_confidence_cannot_freeze(self):
        original = self.model.run
        def low(*args):
            result = original(*args)
            if 'answer' in result['action']:
                result['action']['confidence'] = .79
            return result
        self.model.run = low
        out = self.engine(questions=['Q1']).run()
        self.assertEqual(out['questions']['Q1']['status'],'insufficient')
        frozen = self.task/'runtime'/'runs'/out['run_id']/'frozen.json'
        self.assertFalse(json.loads(frozen.read_text(encoding='utf-8'))['answers'])

    def test_budget_no_overrun(self):
        out=self.engine(max_calls=2).run()
        self.assertEqual(out['metrics']['model_calls'],2)
        self.assertEqual(out['state'],'partial')
        self.assertEqual(out['verified'],0)

    def test_disk_reserve(self):
        out=self.engine(reserve_mb=10**12).run()
        self.assertEqual(out['metrics']['model_calls'],0)
        self.assertEqual(out['questions']['Q1']['reason'],'disk_reserve')

    def test_audit_checkpoint(self):
        engine=self.engine(questions=['Q1'])
        out=engine.run()
        self.assertEqual(out['verified'],1,out['questions'])
        self.assertEqual(out['metrics']['audit_calls'],1)
        self.assertGreater(out['metrics']['first_verified_s'],out['metrics']['first_candidate_s'])
        with Journal(self.task/'runtime') as db:
            kinds=[row[0] for row in db.db.execute('SELECT kind FROM events ORDER BY seq')]
            self.assertEqual(kinds[-3:],['blind_candidate','lease:audit','adjudicate'])

    def test_slot_reclaim(self):
        pool=Pool(self.base/'pool')
        tokens=pool.take({'model':1})
        self.assertIsNone(pool.take({'model':1}))
        tokens[0].release()
        pool.take({'model':1})[0].release()


class QueryModel:
    """Synthetic blind model: requests docs/capability once, then queries SQLite."""
    def __init__(self):
        self.calls=[]

    def run(self, text, directory, timeout, cancelled):
        payload=json.loads(text.splitlines()[-1]);self.calls.append(payload)
        control=payload['control']; requests=control['ledger'].get('requests',[])
        if not requests:
            return {'action':{'action':'lookup_docs','name':'sqlite'},'usage':{},'elapsed':.01}
        if len(requests)==1:
            hits=requests[-1]['result']
            if not isinstance(hits,list) or not hits or not any('path' in h or 'snippet' in h for h in hits if isinstance(h,dict)):
                raise RuntimeError('broker docs missing: %r' % (hits,))
            return {'action':{'action':'request_capability','name':'content'},'usage':{},'elapsed':.01}
        if not payload['observations']:
            if control['role']=='verify':
                assert 'answer' not in payload['spec'] and not payload['facts']
            plan={'plan_version':'workbench-plan-v1','source':'orders','steps':[
                {'op':'filter','where':{'unit':{'op':'eq','value':'A'},'status':{'op':'eq','value':'done'}}},
                {'op':'group','by':['unit'],'metrics':[{'name':'total','op':'sum','column':'amount'}]}]}
            return {'action':{'tool':'query_table','args':{'file':control['content']['files'][0]['id'],'table':'orders','plan':plan}},'usage':{},'elapsed':.01}
        return {'action':{'answer':'16','evidence':[payload['observations'][-1]['call_id']],'confidence':.94,'artifact':{},'alternatives':[],'reason':'filtered sum'},'usage':{},'elapsed':.01}


class ContentIntegration(unittest.TestCase):
    def test_full_query_runtime_verified_and_broker_integration(self):
        import sqlite3
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        base=Path(tmp.name);task=base/'case';media=base/'input';media.mkdir(parents=True);task.mkdir()
        db=media/'business.sqlite';c=sqlite3.connect(db)
        c.execute('create table orders(id integer, amount integer, unit text, status text)')
        c.executemany('insert into orders values(?,?,?,?)',[(1,7,'A','done'),(2,9,'A','done'),(3,100,'B','done'),(4,400,'A','cancelled')]);c.commit();c.close()
        (task/'content-sources.json').write_text(json.dumps({'orders':{'kind':'file','path':str(db)}}),encoding='utf8')
        (task/'questions').mkdir();(task/'questions'/'Q1.md').write_text('A单位已完成订单金额合计是多少？',encoding='utf8')
        rule={'table':'orders','source':'orders','steps':[
            {'op':'filter','where':{'unit':{'op':'eq','value':'A'},'status':{'op':'eq','value':'done'}}},
            {'op':'group','by':['unit'],'metrics':[{'name':'total','op':'sum','column':'amount'}]}]}
        atomic(task/'question-specs.json',{'Q1':{
            'question_type':'fill_blank','answer_type':'amount','operation':'aggregate','field':'total',
            'output_format':'整数','evidence_mode':'deterministic','media_ids':['orders'],'query':rule}})
        model=QueryModel();out=rt.Runtime(task,media,model,model_key='fake',pool_root=base/'pool',questions=['Q1']).run()
        self.assertEqual(out['state'],'completed',out)
        self.assertEqual(out['verified'],1,out['questions'])
        self.assertEqual(out['questions']['Q1']['answer'],'16')
        self.assertEqual(out['questions']['Q1']['status'],'verified')
        # Both roles got their own query receipt; docs/capability requests stayed non-evidence.
        for role in ('solve','verify'):
            sent=[p for p in model.calls if p['control']['role']==role]
            self.assertTrue(any(p['observations'] for p in sent),role)
            self.assertEqual(sent[-1]['observations'][-1]['tool'],'query_table')
            self.assertEqual(sum(x['kind']=='request_capability' for x in sent[-1]['control']['ledger']['requests']),1)
            self.assertTrue(all(x['kind'] in ('lookup_docs','request_capability') for x in sent[-1]['control']['ledger']['requests']))
        self.assertGreaterEqual(len(model.calls),8)
        q=out['questions']['Q1'];self.assertEqual(q['conf'],0.94)
        frozen=task/'runtime'/'runs'/out['run_id']/'frozen.json'
        self.assertIn('Q1',json.loads(frozen.read_text(encoding='utf8'))['answers'])

class FreeModel:
    """Synthetic model using unrestricted Python across two materials."""
    def __init__(self): self.calls=[]
    def run(self,text,directory,timeout,cancelled):
        p=json.loads(text.splitlines()[-1]);self.calls.append(p);obs=p['observations'];ctrl=p['control']
        if not obs:
            files=[x['id'] for x in ctrl['content']['files']]
            code='''import json,sqlite3,pathlib
base=pathlib.Path("inputs")
orders=list(sqlite3.connect(base/"orders"/"orders.sqlite").execute("select amount,customer from orders"))
crm=json.loads((base/"crm"/"customers.json").read_text())
vip={x["name"] for x in crm if x["vip"]}
pathlib.Path("result.json").write_text(json.dumps({"total":sum(a for a,c in orders if c in vip)}))
'''
            return {'action':{'tool':'run_python','args':{'code':code,'files':files}},'usage':{},'elapsed':.01}
        return {'action':{'answer':'12','evidence':[obs[-1]['call_id']],'confidence':.95,'artifact':{},'alternatives':[],'reason':'join'},'usage':{},'elapsed':.01}


class FreeIntegration(unittest.TestCase):
    def test_multi_material_free_runtime_verified(self):
        import sqlite3
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        base=Path(tmp.name);task=base/'case';media=base/'input';media.mkdir(parents=True);task.mkdir();(task/'questions').mkdir()
        db=media/'orders.sqlite';c=sqlite3.connect(db)
        c.execute('create table orders(id integer, amount integer, customer text)')
        c.executemany('insert into orders values(?,?,?)',[(1,7,'Alice'),(2,9,'Bob'),(3,5,'Alice')]);c.commit();c.close()
        (media/'customers.json').write_text(json.dumps([{'name':'Alice','vip':True},{'name':'Bob','vip':False}]),encoding='utf8')
        (task/'content-sources.json').write_text(json.dumps({'orders':{'kind':'file','path':str(db)},'crm':{'kind':'file','path':str(media/'customers.json')}}),encoding='utf8')
        (task/'questions'/'Q1.md').write_text('VIP客户订单金额合计是多少？',encoding='utf8')
        atomic(task/'question-specs.json',{'Q1':{'question_type':'fill_blank','answer_type':'amount','operation':'aggregate','field':'total','evidence_mode':'free','media_ids':['orders','crm'],'output_format':'整数'}})
        model=FreeModel();out=rt.Runtime(task,media,model,model_key='fake',pool_root=base/'pool',questions=['Q1'],max_calls=20).run()
        self.assertEqual(out['state'],'completed',out);self.assertEqual(out['verified'],1,out['questions'])
        self.assertEqual(out['questions']['Q1']['answer'],'12');self.assertEqual(out['questions']['Q1']['status'],'verified')
        self.assertGreater(out['metrics']['replay_bytes'],0)
        self.assertGreaterEqual(out['metrics']['replay_s'],0)
        self.assertGreaterEqual(out['metrics']['replay_wait_s'],0)
        frozen=task/'runtime'/'runs'/out['run_id']/'frozen.json'
        self.assertIn('Q1',json.loads(frozen.read_text(encoding='utf8'))['answers'])
        self.assertEqual({p['control']['role'] for p in model.calls},{'solve','verify'})

    def _setup_free_case(self, base):
        import sqlite3
        task=base/'case';media=base/'input';media.mkdir(parents=True);task.mkdir();(task/'questions').mkdir()
        db=media/'orders.sqlite';c=sqlite3.connect(db)
        c.execute('create table orders(id integer, amount integer, customer text)')
        c.executemany('insert into orders values(?,?,?)',[(1,7,'Alice'),(2,9,'Bob'),(3,5,'Alice')]);c.commit();c.close()
        (media/'customers.json').write_text(json.dumps([{'name':'Alice','vip':True},{'name':'Bob','vip':False}]),encoding='utf8')
        (task/'content-sources.json').write_text(json.dumps({'orders':{'kind':'file','path':str(db)},'crm':{'kind':'file','path':str(media/'customers.json')}}),encoding='utf8')
        (task/'questions'/'Q1.md').write_text('VIP客户订单金额合计是多少？',encoding='utf8')
        atomic(task/'question-specs.json',{'Q1':{'question_type':'fill_blank','answer_type':'amount','operation':'aggregate','field':'total','evidence_mode':'free','media_ids':['orders','crm'],'output_format':'整数'}})
        return task,media

    def test_multi_material_free_solve_then_verify_cross_run(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        base=Path(tmp.name);task,media=self._setup_free_case(base);model=FreeModel()
        first=rt.Runtime(task,media,model,model_key='fake',pool_root=base/'pool',questions=['Q1'],max_calls=10,mode='solve').run()
        self.assertEqual(first['verified'],0);self.assertEqual(first['questions']['Q1']['status'],'drafted')
        second=rt.Runtime(task,media,model,model_key='fake',pool_root=base/'pool',questions=['Q1'],max_calls=20,mode='verify').run()
        self.assertEqual(second['verified'],1,second)
        self.assertEqual(second['questions']['Q1']['status'],'verified')
        self.assertEqual(second['questions']['Q1']['answer'],'12')

    def test_multi_material_source_change_invalidates_old_candidate(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        base=Path(tmp.name);task,media=self._setup_free_case(base);model=FreeModel()
        rt.Runtime(task,media,model,model_key='fake',pool_root=base/'pool',questions=['Q1'],max_calls=10,mode='solve').run()
        (media/'customers.json').write_text(json.dumps([{'name':'Alice','vip':False},{'name':'Bob','vip':True}]),encoding='utf8')
        out=rt.Runtime(task,media,model,model_key='fake',pool_root=base/'pool',questions=['Q1'],max_calls=20,mode='verify').run()
        self.assertEqual(out['verified'],0)
        self.assertNotEqual(out['questions']['Q1']['status'],'verified')

class FormatAdapterIntegration(unittest.TestCase):
    """Format probe feedback, adapter request_capability and expert guidance."""
    def test_unsupported_format_is_surfaced_to_model_and_status(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);task,media=fixture(base,1)
            (media/'weird.bin').write_bytes(b'\x00\xff\x01\x02'*1000)
            atomic(task/'content-sources.json',{'weird':{'kind':'file','path':str(media/'weird.bin')}})
            seen=[]
            class M:
                def run(self,text,directory,timeout,cancelled):
                    p=json.loads(text.splitlines()[-1]);seen.append(p)
                    return {'action':{'abstain':True,'gap':'unsupported_format','reason':'unknown bytes'},'usage':{},'elapsed':.01}
            out=rt.Runtime(task,media,M(),model_key='fake',pool_root=base/'pool',questions=['Q1']).run()
            ctrl=seen[0]['control']
            self.assertIn('unknown_binary',ctrl['formats'])
            gap=ctrl['format_unadapted'][0]
            self.assertEqual(gap['path'],'weird.bin')
            self.assertIn('head_hex',gap)
            self.assertIn('格式未适配',gap['feedback'])
            self.assertIn('format_notice',ctrl)
            self.assertTrue(ctrl['expert']['selected'])
            self.assertTrue(ctrl['expert']['advisory'])
            self.assertIn('入口判断',ctrl['expert']['packages'][0]['guidance'])
            self.assertEqual(ctrl['route'],'files')
            self.assertEqual(ctrl['route_capabilities'],['metadata','navigation','content'])
            self.assertIn('probe_format',ctrl['capabilities']['metadata']['tools'])
            self.assertTrue(ctrl['capabilities']['metadata']['available'])
            self.assertIn('pcap_analysis',ctrl['capabilities'])
            self.assertIsInstance(ctrl['adapters'], list)
            self.assertEqual(seen[0]['spec']['qid'],'Q1')
            self.assertEqual(out['questions']['Q1']['gap'],'unsupported_format')
            status=json.loads((task/'runtime'/'status.json').read_text(encoding='utf8'))
            self.assertEqual(status['format_gaps'][0]['artifact_kind'],'unknown_binary')
            self.assertFalse(list((task/'runtime').rglob('material.bin')))
            self.assertEqual(seen[0]['control']['context']['limit_bytes'],64000)
            self.assertEqual(seen[0]['control']['context']['limit_chars'],42000)

    def test_probe_format_tool_returns_magic_and_replays_without_extraction(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);task,media=fixture(base,1)
            import sqlite3
            db=media/'nodb.bin'
            con=sqlite3.connect(db);con.execute('create table t(x integer)');con.commit();con.close()
            atomic(task/'content-sources.json',{'nodb':{'kind':'file','path':str(db)}})
            seen=[]
            class M:
                def run(self,text,directory,timeout,cancelled):
                    p=json.loads(text.splitlines()[-1]);seen.append(p)
                    ctrl=p['control']
                    if ctrl['role']=='solve' and not p['observations']:
                        fid=[x['id'] for x in ctrl['content']['files'] if x['source']=='nodb'][0]
                        return {'action':{'tool':'probe_format','args':{'file':fid}},'usage':{},'elapsed':.01}
                    if ctrl['role']=='solve':
                        obs=p['observations'][-1]
                        if obs.get('artifact_kind')=='sqlite_db' and obs.get('status')=='ok':
                            return {'action':{'abstain':True,'gap':'semantics_ambiguous','reason':'probe ok'},'usage':{},'elapsed':.01}
                    return {'action':{'abstain':True,'gap':'no_progress','reason':'stop'},'usage':{},'elapsed':.01}
            out=rt.Runtime(task,media,M(),model_key='fake',pool_root=base/'pool',questions=['Q1']).run()
            self.assertGreaterEqual(out['metrics']['format_probes'],1)
            rec=[c for p in seen for c in p['observations']][0]
            body=json.loads(rec['summary'])
            self.assertEqual(rec['tool'],'probe_format')
            self.assertEqual(body['probe']['artifact_kind'],'sqlite_db')
            self.assertTrue(body['adapted'])
            self.assertTrue(body['probe']['head_hex'].startswith('53514c69746520666f726d6174203300'))
            self.assertNotEqual(out['questions']['Q1']['status'],'verified')

    def test_request_capability_lists_adapters_and_adapter_receipt_closed_loop(self):
        import pf_adapters
        if not (pf_adapters.default_registry().get('exiftool') or {}).get('available'):
            self.skipTest('exiftool not installed locally')
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);task,media=fixture(base,1)
            from PIL import Image
            img=media/'photo.dat'
            Image.new('RGB',(9,5),'green').save(img,'PNG')
            atomic(task/'content-sources.json',{'photo':{'kind':'file','path':str(img)}})
            calls=[]
            class M:
                def run(self,text,directory,timeout,cancelled):
                    p=json.loads(text.splitlines()[-1]);calls.append(p)
                    ctrl=p['control'];obs=p['observations']
                    req=ctrl['ledger']['requests']
                    if ctrl['role']=='solve' and not req:
                        return {'action':{'action':'request_capability','name':'metadata'},'usage':{},'elapsed':.01}
                    if ctrl['role']=='solve' and len([x for x in req if x['kind']=='request_capability'])==1 and not obs:
                        fid=ctrl['content']['files'][0]['id']
                        return {'action':{'tool':'run_adapter','args':{'adapter':'exiftool','file':fid}},'usage':{},'elapsed':.01}
                    return {'action':{'abstain':True,'gap':'no_progress','reason':'done'},'usage':{},'elapsed':.01}
            out=rt.Runtime(task,media,M(),model_key='fake',pool_root=base/'pool',questions=['Q1']).run()
            self.assertEqual(calls[0]['control']['expert']['selected'],['file_stego'])
            self.assertIn('png_image',calls[0]['control']['formats'])
            later=[p for p in calls if any(x['kind']=='request_capability' for x in p['control']['ledger']['requests'])]
            resp=later[0]['control']['ledger']['requests'][-1]['result']
            self.assertTrue(resp['adapters'])
            self.assertTrue(resp['tools'])
            self.assertEqual(resp['adapters'][0]['capability_id'],'exiftool')
            self.assertNotIn('path',resp['adapters'][0])
            self.assertGreaterEqual(out['metrics']['adapter_calls'],1)

    def test_context_limit_trims_or_reports(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);task,media=fixture(base,1)
            sizes=[]
            class M:
                def run(self,text,directory,timeout,cancelled):
                    sizes.append((len(text),len(text.encode('utf8'))))
                    p=json.loads(text.splitlines()[-1])
                    if not p['observations']:
                        return {'action':{'tool':'file_stat','args':{'media_id':p['catalog'][0]['id']}},'usage':{},'elapsed':.01}
                    return {'action':{'abstain':True,'gap':'no_progress','reason':'x'},'usage':{},'elapsed':.01}
            out=rt.Runtime(task,media,M(),model_key='fake',pool_root=base/'pool',questions=['Q1']).run()
            self.assertTrue(all(b<=64000 and c<=42000 for c,b in sizes))
            self.assertGreater(out['metrics']['context_max_bytes'],0)

    def test_expert_routing_artifact_and_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d);task,media=fixture(base,1)
            class M:
                def run(self,text,directory,timeout,cancelled):
                    return {'action':{'abstain':True,'gap':'no_progress','reason':'x'},'usage':{},'elapsed':.01}
            out=rt.Runtime(task,media,M(),model_key='fake',pool_root=base/'pool',questions=['Q1']).run()
            run_dir=task/'runtime'/'runs'/out['run_id']
            route=json.loads((run_dir/'expert-routing.json').read_text(encoding='utf8'))
            self.assertIn('Q1',route)
            self.assertTrue(route['Q1']['advisory'])
            manifest=json.loads((run_dir/'manifest.json').read_text(encoding='utf8'))
            self.assertIn('expert_routing',manifest)
            self.assertIn('context',manifest)
            self.assertEqual(manifest['context']['limit_bytes'],64000)


if __name__ == '__main__':
    if sys.argv[1:2]==['crash']:
        base=Path(sys.argv[2]); model=Model(); model.fault='crash'
        rt.Runtime(base/'case',base/'input',model,model_key='fake',pool_root=base/'pool',questions=['Q1']).run()
    else:
        unittest.main(verbosity=2)

"""End to end content, query, independent verification and byte tamper tests."""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ctl'))
import pf_bridge, pf_content_io, pf_reason, pf_workbench


class ContentTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name);self.task=self.base/'case';self.media=self.task/'media';self.media.mkdir(parents=True)
        self.db=self.media/'business.sqlite';db=sqlite3.connect(self.db)
        db.execute('create table orders(id integer, amount integer, unit text, status text)')
        db.executemany('insert into orders values(?,?,?,?)',[(1,7,'A','done'),(2,9,'A','done'),(3,100,'B','done'),(4,400,'A','cancelled')]);db.commit();db.close()
        (self.media/'catalog.json').write_text(json.dumps([{'code':'X','who':'Ada'},{'code':'Y','who':'Bob'}]),encoding='utf8')
        (self.task/'content-sources.json').write_text(json.dumps({'orders':{'kind':'file','path':str(self.db)},'other':{'kind':'file','path':str(self.media/'catalog.json')}}),encoding='utf8')
        class Runtime:
            root=self.task/'runtime';cancelled=lambda _:False
        self.runtime=Runtime();self.runtime.task=self.task;self.runtime.media_root=self.media
        self.bridge=pf_bridge.ContentBridge(self.runtime)
        self.items={r['source']:r['id'] for r in self.bridge.discovery()['files']}
        self.io=pf_content_io.ContentIO(self.runtime,self.bridge,self.runtime.root,'solve')

    def query(self,table='orders',**kw):
        plan={'plan_version':pf_workbench.PLAN_VERSION,'source':self.items['orders'],'steps':[
        {'op':'filter','where':{'unit':{'op':'eq','value':'A'},'status':{'op':'eq','value':'done'}}},
        {'op':'group','by':['unit'],'metrics':[{'name':'total','op':'sum','column':'amount'}]}]}
        return self.io.call('query_table',{'file':self.items['orders'],'table':table,'plan':plan},self.base/'calls'/__import__('uuid').uuid4().hex)

    def test_body_and_fields(self):
        a=self.io.call('read_table',{'file':self.items['orders'],'table':'orders'},self.base/'r')
        self.assertEqual(a['status'],'ok',a);self.assertEqual(a['total'],4)
        self.assertIn('amount',a['summary']);self.assertTrue(self.io.replay(a))
        b=self.io.call('read_content',{'file':self.items['other'],'limit':1},self.base/'c')
        self.assertEqual(b['status'],'ok',b);self.assertIn('Ada',b['summary']);self.assertTrue(self.io.replay(b))
        bad=self.io.call('read_content',{'file':self.items['orders']},self.base/'s')
        self.assertEqual(bad['status'],'error')

    def test_plan_and_bad_table_and_tamper(self):
        a=self.query();self.assertEqual(a['status'],'ok',a);self.assertIn('16]',a['summary']);self.assertFalse(self.io.valid(dict(a,summary='16')))
        self.assertTrue(self.io.replay(a))
        b=self.query('missing');self.assertEqual(b['status'],'error')
        self.assertNotIn('data',b['summary'])

    def test_direct_answer_projection_and_format(self):
        a=self.io.call('read_table',{'file':self.items['orders'],'table':'orders','limit':3},self.base/'m')
        self.assertEqual(json.loads(Path(a['raw_ref']).read_text(encoding='utf8'))['rows'][0]['amount'],7)
        verifier=pf_content_io.ContentIO(self.runtime,self.bridge,self.runtime.root,'verify')
        other=verifier.call('read_table',{'file':self.items['orders'],'table':'orders','limit':3},self.base/'independent')
        rec=[{'value':r} for r in json.loads(Path(a['raw_ref']).read_text(encoding='utf8'))['rows']]
        spec={'qid':'Q1','field':'amount','answer_type':'int','media_ids':[a['media_id']],'evidence_mode':'deterministic','record':1,'text':'金额','output_format':'阿拉伯数字'}
        self.assertEqual(list(pf_reason._values(spec,a,rec)),['7'])  # record=1, not select from all rows
        self.assertEqual(list(pf_reason._values(dict(spec,record=2),a,rec)),['9'])
        self.assertTrue(self.io.replay(a)); self.assertTrue(verifier.replay(other))
        c={'answer':'7','evidence':[a['call_id']],'confidence':.95,'artifact':{},'alternatives':[],'reason':'field'}
        d={'answer':'7','evidence':[other['call_id']],'confidence':.91,'artifact':{},'alternatives':[],'reason':'field'}
        self.assertEqual(pf_reason.decide(spec,c,d,[a],[other])['status'],'verified')
        self.assertEqual(pf_reason.decide(spec,c,c,[a],[a])['status'],'insufficient')
        self.assertNotEqual(pf_reason.decide(spec,dict(c,answer='7.0'),dict(d,answer='7.0'),[a],[other])['status'],'verified')

    def test_query_contract_independent_and_source_change(self):
        a=self.query();verifier=pf_content_io.ContentIO(self.runtime,self.bridge,self.runtime.root,'verify');b=verifier.call('query_table',a['args'],self.base/'c2')
        rule={'table':'orders','source':'orders','steps':a['args']['plan']['steps']}
        spec={'qid':'Q1','text':'A单位已完成订单金额合计','operation':'aggregate','answer_type':'amount',
              'question_type':'fill_blank','media_ids':['orders'],'query':rule,
              'evidence_mode':'deterministic','field':'total','output_format':'整数'}
        self.assertEqual(list(pf_reason._values(spec,a,pf_reason._read_items(a))),['16'])
        wrong=dict(a,args=dict(a['args'],plan=dict(a['args']['plan'],steps=[{'op':'count','column':'id','as':'total'}])))
        with self.assertRaises(ValueError):list(pf_reason._values(spec,wrong,pf_reason._read_items(a)))
        c={'answer':'16','evidence':[a['call_id']],'confidence':.95,'artifact':{},'alternatives':[],'reason':'query'}
        d={'answer':'16','evidence':[b['call_id']],'confidence':.92,'artifact':{},'alternatives':[],'reason':'query'}
        self.assertEqual(pf_reason.decide(spec,c,d,[a],[b])['status'],'verified')
        # A source edit must invalidate replay even though the derived snapshot is unchanged.
        db=sqlite3.connect(self.db);db.execute('update orders set amount=8 where id=1');db.commit();db.close()
        self.assertFalse(self.io.replay(a))
    def test_script_contract_independent_and_tamper(self):
        a=self.io.call('describe_content',{'file':self.items['orders']},self.base/'meta')
        self.assertEqual(a['status'],'ok',a);self.assertIn('orders',a['summary']);self.assertTrue(self.io.replay(a))
        expr='sum(r["amount"] for r in rows if r["unit"] == "A" and r["status"] == "done")'
        args={'file':self.items['orders'],'table':'orders','expression':expr}
        q=self.io.call('analyze_script',args,self.base/'s');verifier=pf_content_io.ContentIO(self.runtime,self.bridge,self.runtime.root,'verify')
        v=verifier.call('analyze_script',args,self.base/'v2')
        self.assertEqual(q['status'],'ok',q);self.assertEqual(v['status'],'ok',v)
        spec={'qid':'Q1','text':'A单位已完成订单金额合计','operation':'aggregate','answer_type':'amount',
              'question_type':'fill_blank','media_ids':['orders'],'script':{'table':'orders','source':'orders','expression':expr},
              'evidence_mode':'deterministic','output_format':'整数'}
        self.assertEqual(list(pf_reason._values(spec,q,pf_reason._read_items(q))),['16'])
        c={'answer':'16','evidence':[q['call_id']],'confidence':.95,'artifact':{},'alternatives':[],'reason':'script'}
        d={'answer':'16','evidence':[v['call_id']],'confidence':.93,'artifact':{},'alternatives':[],'reason':'script'}
        self.assertEqual(pf_reason.decide(spec,c,d,[q],[v])['status'],'verified')
        with self.assertRaises(ValueError):self.io.call('analyze_script',dict(args,expression='__import__("os")'),self.base/'bad')
        # Changing the expression inside a receipt cannot satisfy the pinned contract.
        tampered=dict(q,args=dict(q['args'],expression='sum(r["amount"] for r in rows)'))
        with self.assertRaises(ValueError):list(pf_reason._values(spec,tampered,pf_reason._read_items(q)))
        self.assertTrue(self.io.replay(q));self.assertTrue(verifier.replay(v))

    def test_directory_csv_and_e01_content(self):
        import importlib.util as iu
        hp=Path(__file__).with_name('test_pf_volume.py');spec=iu.spec_from_file_location('test_pf_volume_harness',hp);harness=iu.module_from_spec(spec);spec.loader.exec_module(harness)
        src=self.media/'folder';src.mkdir();(src/'note.txt').write_text('alpha',encoding='utf8')
        (src/'rows.csv').write_text(chr(105)+'d,unit,amount'+chr(10)+'1,A,7'+chr(10)+'2,B,9'+chr(10),encoding='utf8')
        img=self.media/'synthetic.E01';img.write_bytes(harness.ewf_image(harness.fat12()))
        (self.task/'content-sources.json').write_text(json.dumps({
            'folder':{'kind':'directory','path':str(src)},
            'disk':{'kind':'image','path':str(img),'label':'合成盘'}}),encoding='utf8')
        bridge=pf_bridge.ContentBridge(self.runtime);self.addCleanup(bridge.close);files={r['source']:r for r in bridge.discovery()['files']}
        io=pf_content_io.ContentIO(self.runtime,bridge,self.runtime.root,'solve')
        self.assertIn('folder',files)
        if 'disk' not in files:
            self.skipTest('lovelycarve-cli not installed locally')
        self.assertEqual(files['disk'].get('access'),'lovelycarve')
        self.assertTrue(bridge.is_image(files['disk']['id']))
        csv=[k for k,r in bridge._sources.items() if r['source']=='folder' and r['path'].endswith('rows.csv')][0]
        # CSV is read as text/content; table reads are for SQLite. Read the bounded text and verify replay.
        txt=io.call('read_content',{'file':csv,'limit':10},self.base/'csv')
        self.assertEqual(txt['status'],'ok',txt);self.assertIn('"amount":"7"',str(txt['summary']));self.assertTrue(io.replay(txt))
        disk=files['disk']['id']
        root=io.call('lc_list',{'file':disk,'path':'/'},self.base/'lcroot')
        self.assertEqual(root['status'],'ok',root);self.assertIn('part:0',root['summary']);self.assertTrue(io.replay(root))
        ls=io.call('lc_list',{'file':disk,'path':'/part:0'},self.base/'lspart')
        self.assertEqual(ls['status'],'ok',ls);self.assertIn('HELLO.TXT',ls['summary']);self.assertTrue(io.replay(ls))
        out=io.call('lc_path',{'file':disk,'path':'/HELLO.TXT'},self.base/'e01')
        self.assertEqual(out['status'],'ok',out);self.assertIn('NOT_EXPORTED',str(out['summary']))
        self.assertTrue(io.replay(out));self.assertEqual(out['content_source'],'disk')
        # Raw E01 cannot be handed to code execution as a staged input.
        with self.assertRaises(ValueError):
            io.call('run_python',{'code':'print(1)','files':[disk]},self.base/'badimg')
        # An image path read through LC can be staged for arbitrary code.
        code='import pathlib;print(pathlib.Path("inputs/disk/HELLO.TXT").read_text())'
        run=io.call('run_python',{'code':code,'files':[],'lc_files':[{'file':disk,'path':'/HELLO.TXT'}]},self.base/'lcfiles')
        self.assertEqual(run['status'],'ok',run);self.assertIn('NOT_EXPORTED',json.dumps(run,ensure_ascii=False))
        self.assertTrue(io.replay(run))

    def test_e01_sqlite_snapshot_and_replay(self):
        import sqlite3, struct, importlib.util as iu
        hp=Path(__file__).with_name('test_pf_volume.py')
        spec=iu.spec_from_file_location('test_pf_volume_e01_harness',hp)
        harness=iu.module_from_spec(spec);spec.loader.exec_module(harness)
        db=self.base/'embedded.db';c=sqlite3.connect(db)
        c.execute('create table t(id integer, amount integer)')
        c.executemany('insert into t values(?,?)',[(1,7),(2,16)]);c.commit();c.close()
        payload=db.read_bytes();b=bytearray(harness.fat12());root=19*512
        b[root:root+11]=b'DATA    DB '
        struct.pack_into('<I',b,root+28,len(payload))
        clusters=(len(payload)+511)//512
        for cl in range(2,2+clusters):
            nxt=cl+1 if cl<2+clusters-1 else 0xfff;off=512+(cl*3)//2
            if cl%2==0:
                b[off]=nxt&255;b[off+1]=(b[off+1]&0xf0)|((nxt>>8)&15)
            else:
                b[off]=(b[off]&0x0f)|((nxt&15)<<4);b[off+1]=(nxt>>4)&255
        b[16896:16896+len(payload)]=payload
        image=self.media/'embedded.E01';image.write_bytes(harness.ewf_image(bytes(b)))
        (self.task/'content-sources.json').write_text(json.dumps({'disk':{'kind':'image','path':str(image)}}),encoding='utf8')
        bridge=pf_bridge.ContentBridge(self.runtime);self.addCleanup(bridge.close);items={r['source']:r['id'] for r in bridge.discovery()['files']}
        if 'disk' not in items:
            self.skipTest('lovelycarve-cli not installed locally')
        disk=items['disk']
        io=pf_content_io.ContentIO(self.runtime,bridge,self.runtime.root,'solve')
        ls=io.call('lc_list',{'file':disk,'path':'/part:0'},self.base/'lsdb')
        self.assertEqual(ls['status'],'ok',ls);self.assertIn('DATA.DB',ls['summary'])
        raw=io.call('lc_path',{'file':disk,'path':'/DATA.DB','max_bytes':65536},self.base/'dbraw')
        self.assertEqual(raw['status'],'ok',raw);self.assertTrue(io.replay(raw))
        # The LC reader stages image paths as files, so code execution can
        # run SQLite analysis on the extracted database bytes.
        code='''import pathlib,sqlite3
p=pathlib.Path("inputs/disk/DATA.DB")
c=sqlite3.connect("file:"+str(p)+"?mode=ro",uri=True)
print(c.execute("select sum(amount) from t").fetchone()[0])'''
        run=io.call('run_python',{'code':code,'files':[],'lc_files':[{'file':disk,'path':'/DATA.DB'}]},self.base/'dbrun')
        self.assertEqual(run['status'],'ok',run);self.assertIn('23',json.dumps(run,ensure_ascii=False));self.assertTrue(io.replay(run))

    def test_free_python_multi_material_and_replay(self):
        db=self.media/'orders.sqlite';c=sqlite3.connect(db)
        c.execute('create table orders(id integer, amount integer, customer text)')
        c.executemany('insert into orders values(?,?,?)',[(1,7,'Alice'),(2,9,'Bob'),(3,5,'Alice')]);c.commit();c.close()
        (self.media/'customers.json').write_text(json.dumps([{'name':'Alice','vip':True},{'name':'Bob','vip':False}]),encoding='utf8')
        (self.task/'content-sources.json').write_text(json.dumps({'orders':{'kind':'file','path':str(db)},'crm':{'kind':'file','path':str(self.media/'customers.json')}}),encoding='utf8')
        bridge=pf_bridge.ContentBridge(self.runtime);ids={x['source']:x['id'] for x in bridge.discovery()['files']}
        io=pf_content_io.ContentIO(self.runtime,bridge,self.runtime.root,'solve');ver=pf_content_io.ContentIO(self.runtime,bridge,self.runtime.root,'verify')
        code='''import json,sqlite3,pathlib
base=pathlib.Path("inputs")
orders=list(sqlite3.connect(base/"orders"/"orders.sqlite").execute("select amount,customer from orders"))
crm=json.loads((base/"crm"/"customers.json").read_text())
vip={x["name"] for x in crm if x["vip"]}
pathlib.Path("result.json").write_text(json.dumps({"total":sum(a for a,c in orders if c in vip)}))
'''
        args={'code':code,'files':[ids['orders'],ids['crm']]}
        a=io.call('run_python',args,self.base/'free-a');v=ver.call('run_python',args,self.base/'free-v')
        self.assertEqual(a['status'],'ok',a);self.assertEqual(v['status'],'ok',v)
        self.assertTrue(io.valid(a));self.assertTrue(ver.valid(v));self.assertTrue(io.replay(a));self.assertTrue(ver.replay(v))
        spec={'qid':'Q1','text':'VIP客户订单金额合计','question_type':'fill_blank','answer_type':'amount',
              'operation':'aggregate','field':'total','evidence_mode':'free','media_ids':['orders','crm'],'output_format':'整数'}
        self.assertEqual(list(pf_reason._values(spec,a,pf_reason._read_items(a))),['12'])
        c={'answer':'12','evidence':[a['call_id']],'confidence':.95,'artifact':{},'alternatives':[],'reason':'join'}
        d={'answer':'12','evidence':[v['call_id']],'confidence':.93,'artifact':{},'alternatives':[],'reason':'join'}
        self.assertEqual(pf_reason.decide(spec,c,d,[a],[v])['status'],'verified')
        self.assertFalse(io.replay(dict(a,result_sha256='0'*64)))

    def test_explicit_content_source_mismatch_and_missing_rejected(self):
        outside=self.base/'outside.txt';outside.write_text('x',encoding='utf8')
        (self.task/'content-sources.json').write_text(json.dumps({'bad':{'kind':'file','path':str(outside)}}),encoding='utf8')
        with self.assertRaises(ValueError):pf_bridge.ContentBridge(self.runtime)
        (self.task/'content-sources.json').write_text(json.dumps({'bad':{'kind':'file','path':str(self.media/'missing.txt')}}),encoding='utf8')
        with self.assertRaises(ValueError):pf_bridge.ContentBridge(self.runtime)

    def test_free_mode_requires_execution_value(self):
        # Both roles cite authenticated content receipts but no answer-bearing
        # execution receipt: free mode must not verify by agreement alone.
        a=self.io.call('read_content',{'file':self.items['other'],'limit':1},self.base/'ra')
        verifier=pf_content_io.ContentIO(self.runtime,self.bridge,self.runtime.root,'verify')
        b=verifier.call('read_content',{'file':self.items['other'],'limit':1},self.base/'rb')
        spec={'qid':'Q1','text':'谁?','question_type':'fill_blank','answer_type':'text',
              'operation':'extract','evidence_mode':'free','media_ids':['other']}
        c={'answer':'Ada','evidence':[a['call_id']],'confidence':.95,'artifact':{},'alternatives':[],'reason':'read'}
        d={'answer':'Ada','evidence':[b['call_id']],'confidence':.93,'artifact':{},'alternatives':[],'reason':'read'}
        self.assertEqual(pf_reason.decide(spec,c,d,[a],[b])['status'],'insufficient')

class FormatProbeBridgeTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name);self.task=self.base/'case';self.media=self.task/'media';self.media.mkdir(parents=True)
        self.runtime_task=self.task
    def make(self, files, sources):
        (self.task/'content-sources.json').write_text(json.dumps(sources),encoding='utf8')
        class Runtime:
            root=self.task/'runtime';cancelled=lambda _:False
        from pf_adapters import default_registry
        Runtime.adapters=default_registry()
        r=Runtime();r.task=self.task;r.media_root=self.media
        self.bridge=pf_bridge.ContentBridge(r);self.addCleanup(self.bridge.close);self.runtime=r
        self.io=pf_content_io.ContentIO(r,self.bridge,r.root,'solve')
        return {x['source']:x['id'] for x in self.bridge.discovery()['files']}
    def test_magic_over_suffix_full_extract_and_read(self):
        db=self.media/'blob.dat'
        c=sqlite3.connect(db);c.execute('create table t(id integer, note text)');c.executemany('insert into t values(?,?)',[(1,'a'),(2,'b')]);c.commit();c.close()
        (self.media/'fake.sqlite').write_text('not a database at all',encoding='utf8')
        (self.media/'weird.bin').write_bytes(bytes([0,255,1,2])*100)
        ids=self.make([],{'blob':{'kind':'file','path':str(db)},'fake':{'kind':'file','path':str(self.media/'fake.sqlite')},'weird':{'kind':'file','path':str(self.media/'weird.bin')}})
        desc=self.io.call('describe_content',{'file':ids['blob']},self.base/'d1')
        self.assertEqual(desc['status'],'ok',desc);self.assertEqual(desc['artifact_kind'],'sqlite_db')
        body=json.loads(Path(desc['raw_ref']).read_text(encoding='utf8'))
        self.assertEqual(body['format_probe']['artifact_kind'],'sqlite_db')
        self.assertTrue(body['format_probe']['adapted'])
        self.assertTrue(self.io.valid(desc));self.assertTrue(self.io.replay(desc))
        rows=self.io.call('read_table',{'file':ids['blob'],'table':'t'},self.base/'rt1')
        self.assertEqual(rows['status'],'ok',rows);self.assertIn('b',rows['summary'])
        # Misleading suffix: text file named .sqlite is not treated as SQLite.
        fake=self.io.call('describe_content',{'file':ids['fake']},self.base/'d2')
        self.assertEqual(fake['status'],'ok',fake)
        fbody=json.loads(Path(fake['raw_ref']).read_text(encoding='utf8'))
        self.assertEqual(fbody['format_probe']['artifact_kind'],'text')
        self.assertTrue(fbody['format_probe']['extension_mismatch'])
        # Unsupported binary returns explicit feedback and cannot be read as lines.
        bad=self.io.call('read_content',{'file':ids['weird']},self.base/'rbad')
        self.assertEqual(bad['status'],'error');self.assertIn('格式未适配',str(bad['summary']))
        self.assertIn('head_hex=',str(bad['summary']))
        # Derived record persisted with provenance fields.
        derived=list((self.task/'runtime').rglob('derived/*.json'))
        self.assertTrue(derived)
        rec=json.loads(derived[0].read_text(encoding='utf8'))
        for key in ('parser','parser_version','coverage','time_semantics','source_sha256','locator','artifact_kind'):
            self.assertIn(key,rec)
    def test_probe_format_tool_and_replay_no_extract(self):
        db=self.media/'noext'
        c=sqlite3.connect(db);c.execute('create table t(x int)');c.commit();c.close()
        ids=self.make([],{'db':{'kind':'file','path':str(db)}})
        rec=self.io.call('probe_format',{'file':ids['db']},self.base/'p1')
        self.assertEqual(rec['status'],'ok',rec)
        self.assertEqual(rec['artifact_kind'],'sqlite_db')
        self.assertTrue(rec['format_adapted'])
        self.assertIn('53514c69746520666f726d6174203300',rec['summary'])
        self.assertTrue(self.io.valid(rec));self.assertTrue(self.io.replay(rec))
        self.assertFalse(list((self.task/'runtime').rglob('material.bin')))
        # Invalid probe args rejected.
        with self.assertRaises(ValueError):self.io.call('probe_format',{'file':ids['db'],'path':'/x'},self.base/'pbad')
    def test_adapter_receipt_replay_and_gap(self):
        from PIL import Image
        import io as _io
        img=self.media/'pic.bin';buf=_io.BytesIO();Image.new('RGB',(6,4),'red').save(buf,'PNG');img.write_bytes(buf.getvalue())
        bad=self.media/'trunc.zip';bad.write_bytes(b'PK'+bytes([3,4])+bytes(20))
        ids=self.make([],{'pic':{'kind':'file','path':str(img)},'bad':{'kind':'file','path':str(bad)}})
        if not (getattr(self.runtime, 'adapters', None) and (self.runtime.adapters.get('exiftool') or {}).get('available')):
            self.skipTest('exiftool not installed locally')
        ok=self.io.call('run_adapter',{'adapter':'exiftool','file':ids['pic']},self.base/'a1')
        self.assertEqual(ok['status'],'ok',ok)
        self.assertEqual(ok['adapter_id'],'exiftool')
        self.assertTrue(self.io.valid(ok));self.assertTrue(self.io.replay(ok))
        self.assertNotIn(str(self.base),ok['summary'])
        if (self.runtime.adapters.get('sevenzip') or {}).get('available'):
            gap=self.io.call('run_adapter',{'adapter':'sevenzip','file':ids['bad']},self.base/'a2')
            self.assertIn(gap['status'],('error','empty'))
            self.assertTrue(self.io.valid(gap))
            self.assertFalse(self.io.replay(gap))  # only ok/empty receipts replay
        with self.assertRaises(ValueError):self.io.call('run_adapter',{'adapter':'lovelycarve','file':ids['pic']},self.base/'a3')
        with self.assertRaises(ValueError):self.io.call('run_adapter',{'adapter':'no-such','file':ids['pic']},self.base/'a4')
    def test_adapter_rejected_as_evidence_citation(self):
        import pf_reason
        from PIL import Image
        import io as _io
        img=self.media/'pic2.dat';buf=_io.BytesIO();Image.new('RGB',(5,4),'red').save(buf,'PNG');img.write_bytes(buf.getvalue())
        ids=self.make([],{'pic':{'kind':'file','path':str(img)}})
        if not (getattr(self.runtime, 'adapters', None) and (self.runtime.adapters.get('exiftool') or {}).get('available')):
            self.skipTest('exiftool not installed locally')
        rec=self.io.call('run_adapter',{'adapter':'exiftool','file':ids['pic']},self.base/'a5')
        spec={'qid':'Q1','text':'图片宽高','question_type':'fill_blank','answer_type':'text',
              'operation':'extract','evidence_mode':'free','media_ids':['pic']}
        c={'answer':'5','evidence':[rec['call_id']],'confidence':.95,'artifact':{},'alternatives':[],'reason':'x'}
        out=pf_reason.decide(spec,c,c,[rec],[rec])
        self.assertEqual(out['status'],'insufficient')
    def test_adapter_lc_mounted_zero_copy_and_replay(self):
        from PIL import Image
        import io as _io
        img_file=self.media/'disk.img';img_file.write_bytes(b'EWF-DUMMY-IMAGE')
        mounted_pic=self.base/'fake_dokan_mount'/'sample.png'
        mounted_pic.parent.mkdir(parents=True,exist_ok=True)
        buf=_io.BytesIO();Image.new('RGB',(8,6),'blue').save(buf,'PNG');mounted_pic.write_bytes(buf.getvalue())
        ids=self.make([],{'disk':{'kind':'image','path':str(img_file)}})
        if 'disk' not in ids:
            self.skipTest('lovelycarve-cli not installed locally')
        mid=ids['disk']
        class _FakeMountedLC:
            image=str(img_file)
            def mounted_path(self,path):
                return mounted_pic if path=='/part:0/sample.png' else None
            def read(self,path,max_bytes=1024*1024):
                raise AssertionError('should not copy via lc_read when Dokan mounted_path exists')
        self.bridge._lc_sources['disk']=_FakeMountedLC()
        if not (getattr(self.runtime, 'adapters', None) and (self.runtime.adapters.get('exiftool') or {}).get('available')):
            self.skipTest('exiftool not installed locally')
        rec=self.io.call('run_adapter',{'adapter':'exiftool','lc_file':{'file':mid,'path':'/part:0/sample.png'}},self.base/'a_mnt')
        self.assertEqual(rec['status'],'ok',rec)
        self.assertTrue(rec.get('original_input'))
        self.assertTrue(rec.get('lc_inputs') and rec['lc_inputs'][0].get('mounted'))
        self.assertNotIn(str(mounted_pic.parent),json.dumps(rec))
        self.assertTrue(self.io.valid(rec))
        self.assertTrue(self.io.replay(rec))
    def test_lc_analyze_list_run_rows_and_replay(self):
        img_file=self.media/'disk_an.img';img_file.write_bytes(b'EWF-DUMMY-AN')
        ids=self.make([],{'disk':{'kind':'image','path':str(img_file)}})
        if 'disk' not in ids:
            self.skipTest('lovelycarve-cli not installed locally')
        mid=ids['disk']
        class _FakeAnalyzeLC:
            image=str(img_file)
            def analyze_ls(self):
                return {'targets':[{'id':'windows@part:0','kind':'os.windows','label':'Windows 11','analyzers':['org.piforensics.wintraces/hosts']}]}
            def analyze_run(self,plugin,target=None):
                return {'created':1,'tasks':[{'analyzer':'org.piforensics.wintraces/hosts','status':'success','recordCount':1,'recordTypes':{'wintraces.host':1},'target':target,'error':None}]}
            def results_rows(self,record_type,target=None,analyzer=None,keyword=None,limit=50):
                return {'recordType':record_type,'total':1,'rows':[{'recordType':record_type,'title':'192.168.1.1 -> demo','values':{'ip':'192.168.1.1','hosts':'demo'},'sources':[{'address':'/part:0/Windows/System32/drivers/etc/hosts'}]}]}
        self.bridge._lc_sources['disk']=_FakeAnalyzeLC()
        r_ls=self.io.call('lc_analyze',{'file':mid,'action':'list'},self.base/'an_ls')
        self.assertEqual(r_ls['status'],'ok',r_ls)
        self.assertTrue(self.io.valid(r_ls));self.assertTrue(self.io.replay(r_ls))
        r_run=self.io.call('lc_analyze',{'file':mid,'action':'run','plugin':'org.piforensics.wintraces','target':'windows@part:0'},self.base/'an_run')
        self.assertEqual(r_run['status'],'ok',r_run)
        self.assertIn('192.168.1.1',r_run['summary'])
        self.assertTrue(self.io.valid(r_run));self.assertTrue(self.io.replay(r_run))
        r_rows=self.io.call('lc_analyze',{'file':mid,'action':'rows','record_type':'wintraces.host','limit':10},self.base/'an_rows')
        self.assertEqual(r_rows['status'],'ok',r_rows)
        self.assertTrue(self.io.valid(r_rows));self.assertTrue(self.io.replay(r_rows))
        with self.assertRaises(ValueError):
            self.io.call('lc_analyze',{'file':mid,'action':'run'},self.base/'an_bad')


class DerivedLedgerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name);self.task=self.base/'case';self.media=self.task/'media';self.media.mkdir(parents=True)
    def make_bridge(self, sources):
        (self.task/'content-sources.json').write_text(json.dumps(sources),encoding='utf8')
        class Runtime:
            root=self.task/'runtime';cancelled=lambda _:False
            class store: epoch='run1'
        from pf_adapters import default_registry
        class R:
            root=self.task/'runtime';cancelled=lambda _:False
            adapters=default_registry()
            store=type('S',(),{'epoch':'run1'})()
        r=R();r.task=self.task;r.media_root=self.media
        self.b=r
        self.bridge=pf_bridge.ContentBridge(r)
        self.io=pf_content_io.ContentIO(r,self.bridge,r.root,'solve')
        self.last_bridge=self.bridge
        return {x['source']:x['id'] for x in self.bridge.discovery()['files']}
    def test_supersede_on_source_change_and_orphan_on_removal(self):
        img=self.media/'pic.bin'
        from PIL import Image
        import io as _io
        buf=_io.BytesIO();Image.new('RGB',(7,5),'red').save(buf,'PNG');img.write_bytes(buf.getvalue())
        ids=self.make_bridge({'pic':{'kind':'file','path':str(img)}})
        d1=self.io.call('describe_content',{'file':ids['pic']},self.base/'d1')
        self.assertEqual(d1['status'],'ok',d1)
        active=self.bridge.derived_index()
        self.assertEqual(len(active),1,active)
        self.assertEqual(active[0]['status'],'active')
        old=active[0]['derivation_id']
        ledger=json.loads((self.task/'runtime'/'content-study'/'derived-ledger.json').read_text(encoding='utf8'))
        self.assertEqual(ledger['records'][old]['status'],'active')
        # New source generation: re-extract and store a new derivation.
        buf=_io.BytesIO();Image.new('RGB',(8,6),'blue').save(buf,'PNG');img.write_bytes(buf.getvalue())
        self.bridge._items.clear()
        ids=self.make_bridge({'pic':{'kind':'file','path':str(img)}})
        d2=self.io.call('describe_content',{'file':ids['pic']},self.base/'d2')
        self.assertEqual(d2['status'],'ok',d2)
        active=self.bridge.derived_index()
        self.assertEqual(len(active),1,active)
        self.assertNotEqual(active[0]['derivation_id'],old)
        allrows=self.bridge.derived_index(include_inactive=True)
        byid={r['derivation_id']:r for r in allrows}
        self.assertEqual(byid[old]['status'],'superseded')
        self.assertEqual(byid[old]['superseded_by'],active[0]['derivation_id'])
        # Removing the registered source orphans active derivations without
        # touching the source file.
        other=self.media/'other.txt';other.write_text('different',encoding='utf8')
        self.make_bridge({'other':{'kind':'file','path':str(other)}})
        b3=self.last_bridge
        status=b3.derived_status()
        self.assertGreaterEqual(status['counts'].get('orphaned',0),1,status)
        self.assertEqual(b3.derived_index(),[])
        self.assertTrue(list((self.task/'runtime'/'content-study'/'derived').glob('*.json')))
    def test_reconcile_revokes_on_in_place_source_change(self):
        from PIL import Image
        import io as _io
        img=self.media/'pic2.bin'
        buf=_io.BytesIO();Image.new('RGB',(7,5),'red').save(buf,'PNG');img.write_bytes(buf.getvalue())
        ids=self.make_bridge({'pic':{'kind':'file','path':str(img)}})
        d=self.io.call('describe_content',{'file':ids['pic']},self.base/'dd')
        self.assertEqual(d['status'],'ok',d)
        self.assertEqual(len(self.bridge.derived_index()),1)
        # Edit the source in place, then start a fresh bridge: active derivation
        # is revoked and excluded even before re-reading the file.
        buf=_io.BytesIO();Image.new('RGB',(9,7),'green').save(buf,'PNG');img.write_bytes(buf.getvalue())
        self.make_bridge({'pic':{'kind':'file','path':str(img)}})
        self.assertEqual(self.last_bridge.derived_index(),[])
        status=self.last_bridge.derived_status()
        self.assertGreaterEqual(status['counts'].get('revoked',0),1,status)
        # Reading the new generation creates a fresh active derivation.
        ids={x['source']:x['id'] for x in self.last_bridge.discovery()['files']}
        io2=pf_content_io.ContentIO(self.b,self.last_bridge,self.b.root,'solve')
        d2=io2.call('describe_content',{'file':ids['pic']},self.base/'dd2')
        self.assertEqual(d2['status'],'ok',d2)
        rows=self.last_bridge.derived_index()
        self.assertEqual(len(rows),1,rows)
        self.assertEqual(rows[0]['status'],'active')
    def test_ledger_is_idempotent_across_restart(self):
        img=self.media/'a.txt';img.write_text('hello',encoding='utf8')
        ids=self.make_bridge({'a':{'kind':'file','path':str(img)}})
        for i in range(3):
            self.io.call('describe_content',{'file':ids['a']},self.base/f'd{i}')
        rows=self.bridge.derived_index()
        self.assertEqual(len(rows),1,rows)
        self.assertEqual(self.bridge.derived_status()['counts'],{'active':1})


class ContentScopeTests(unittest.TestCase):
    def test_lc_path_citation_accepted_when_media_ids_uses_source_name(self):
        # Real-run regression: lc_path/lc_list receipts carry a content ID in
        # media_id and the logical source name in content_source.  A question
        # scoped by source name (IMG-LINUX-01) must still accept that citation.
        import hashlib
        import pf_reason
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);raw=root/'raw.json'
            raw.write_text(json.dumps({'items':[{'value':'2026.1'}],'rows':[{'value':'2026.1'}]}),encoding='utf8')
            sha=hashlib.sha256(raw.read_bytes()).hexdigest()
            rec={'call_id':'a'*32,'tool':'lc_path','args':{'file':'c'*24,'path':'/part:1/etc/os-release'},
                 'media_id':'c'*24,'content_source':'IMG-LINUX-01','locator':'/part:1/etc/os-release',
                 'source_sha256':'b'*64,'sha256':sha,'raw_ref':str(raw),'status':'ok',
                 'role':'solve','qid':'Q1','summary':'x'}
            spec={'qid':'Q1','text':'版本','media_ids':['IMG-LINUX-01'],'evidence_mode':'free',
                  'answer_type':'text','operation':'extract'}
            cand={'answer':'2026.1','confidence':.95,'evidence':[rec['call_id']],
                  'artifact':{},'alternatives':[],'reason':'x'}
            cards,obs=pf_reason._cards(spec,'solve',cand,[rec],set(),{})
            self.assertEqual(len(cards),1)
            self.assertEqual(cards[0]['tool'],'lc_path')

    def test_exec_preserves_dollar_filenames_and_puts_result_before_inputs(self):
        # Real-run regression (Q34): NTFS $I*/$MFT names must keep leading '$'
        # when staged, and run_python summary must put result/stdout ahead of
        # large input lists so prompt truncation never hides script output.
        import pf_exec
        self.assertEqual(pf_exec._safe_part('$IENB2OX.txt'), '$IENB2OX.txt')
        self.assertEqual(pf_exec._safe_part('$MFT'), '$MFT')
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); media=base/'media'; media.mkdir()
            src_dir=media/'recbin'; src_dir.mkdir()
            for i in range(12):
                (src_dir/f'$I{i:06d}.txt').write_text(f'item-{i}', encoding='utf-8')
            (base/'content-sources.json').write_text(json.dumps({
                'IMG-WIN-01':{'kind':'directory','path':str(src_dir)}
            }), encoding='utf-8')
            class _Rt:
                root=base/'runtime'; task=base; media_root=media; cancelled=lambda _:False
            b=_Rt()
            bridge=pf_bridge.ContentBridge(b)
            io=pf_content_io.ContentIO(b,bridge,b.root,'solve')
            rec=io.call('run_python', {
                'code': (
                    "import json, os\n"
                    "names = sorted(f for _,_,fs in os.walk('inputs') for f in fs if f.startswith('$I'))\n"
                    "out = {'answer': names[-1], 'count': len(names)}\n"
                    "open('result.json','w',encoding='utf-8').write(json.dumps(out))\n"
                    "print(json.dumps(out))\n"
                )
            }, base/'exec_dollar')
            self.assertEqual(rec['status'], 'ok', rec)
            summary=json.loads(rec['summary'])
            self.assertEqual(summary['result']['count'], 12)
            self.assertEqual(summary['result']['answer'], '$I000011.txt')
            self.assertIn('$I000011.txt', summary['stdout'])
            self.assertEqual(summary['inputs_total'], 12)


if __name__=='__main__':unittest.main()

"""Authorized content discovery/query adapter. All evidence is a committed receipt."""
from __future__ import annotations
import json
from pathlib import Path
from pf_store import atomic, digest
from pf_workbench import plan_schema, AnalysisWorkspace, WorkbenchError, _validate_plan
from pf_content import _Rejected, _cell


class ContentMCP:
    def __init__(self, runtime, bridge, directory):
        self.runtime=runtime;self.bridge=bridge;self.path=Path(directory);self.path.mkdir(exist_ok=True)
        self.table=q_schema={}
        self.tools={
            'inventory': {'description':'查看任务授权文件索引，不依赖专家名。','args':{'query':''}},
            'peek': {'description':'看授权文件结构或某表的列；不返回被截断正文。','args':{'file':'file_id','table':''}},
            'load_table': {'description':'读取表前若干记录、导出快照给 run_query；少于限制不代表表总行数。','args':{'file':'file_id','table':'可选','limit':1000}},
            'run_query': {'description':'对 load_table 的 readonly file_id 执行 plan，无外部路径/命令。','args':{'plan':{'source':'file_id','plan_version':'workbench-plan-v1','steps':[{'op':'top','n':5}]}}},
        }

    def schema(self):
        return {'plan':plan_schema()}

    def validate(self,tool,args):
        if tool not in self.tools or not isinstance(args,dict):raise ValueError('未知内容工具或参数')
        allowed={'inventory':{'query'},'peek':{'file','table'},'load_table':{'file','table','limit'},'run_query':{'plan'}}[tool]
        if set(args)-allowed:raise ValueError('不符合参数契约')
        if tool=='run_query':
            plan=_validate_plan(args.get('plan'))
            if plan['source'] not in self.bridge._sources:raise ValueError('来源不在授权范围')
            if self.runtime.cancelled():raise ValueError('已取消')
        if tool=='inventory' and (not isinstance(args.get('query',''),str) or len(args.get('query',''))>80):raise ValueError('query 格式')
        if tool in ('peek','load_table'):
            if args.get('file') not in self.bridge._sources:raise ValueError('未授权文件')
            if args.get('table') is not None and not isinstance(args.get('table'),str):raise ValueError('表名格式')
            if tool=='load_table' and type(args.get('limit',100)) is not int or not 1<=args.get('limit',100)<=5000:raise ValueError('limit 1..5000')

    def call(self,tool,args):
        self.validate(tool,args); ident=self.runtime.store.epoch+'-'+__import__('uuid').uuid4().hex
        folder=self.path/ident;folder.mkdir(mode=0o700)
        receipt={'call_id':ident,'tool':tool,'args':args,'media_id':'','status':'error','summary':''}
        try:
            if tool=='inventory':
                rows=self.bridge.catalog(args.get('query',''));items=[{'file':r['id'],'path':r['path'],'size':r.get('size'),'type':Path(r['path']).suffix} for r in rows[:60]]
                rece={
                } if False else dict(status='navigation',summary=json.dumps({'files':items,'complete':len(rows)<=60},ensure_ascii=False),partial=len(rows)>60)
            elif tool in ('peek','load_table'):
                mid=args['file'];table=args.get('table') or None
                if tool=='peek':
                    data=self.bridge.tables(mid)
                    source=self.bridge.extract(mid)
                    if table is None:
                        des=dict(file=mid,sha256=source['source_hash'],material_sha256=source['sha256'],kind=source['kind'],tables=[{'name':t['name'],'columns':[c['name'] for c in t['columns']]} for t in source.get('tables',[])],path=source['path'],truncated_tables=len(source.get('tables',[]))>100)
                    else:
                        r,c,item=self.bridge.rows(mid,table);des=dict(file=mid,table=table,rows=r[:12],schema=sorted({k for row in r[:12] for k in row}),complete=c and len(r)<=12)
                    receipt.update(media_id=mid,source_sha256=source['source_hash']);rece={'status':'navigation','summary':json.dumps(des,ensure_ascii=False),'partial':bool(des.get('truncated_tables'))}
                else:
                    source=self.bridge.extract(mid);rows,complete,item=self.bridge.rows(mid,table)
                    limit=args.get('limit',100);cols=list(dict.fromkeys(k for row in rows[:5000] for k in row))[:128]
                    if len(cols)>128:raise ValueError('too many columns')
                    norm=[{k:row.get(k) for k in cols} for row in rows[:limit]]
                    receipt.update(media_id=mid,source_sha256=source['source_hash'],locator=source['path']+('#'+table if table else ''),
                                   source_snapshot_sha256=source['sha256'],source_locator=source['source_locator'],rows_scanned=len(rows),complete=complete and len(rows)<=limit)
                    rece=dict(status='ok',summary=json.dumps(dict(rows=norm,columns=cols,rows_read=len(rows),rows_returned=len(norm),truncated=not(complete and len(rows)<=limit),source_sha256=source['source_hash']),ensure_ascii=False))
            else:
                p=args['plan'];mid=p['source'];source=self.bridge.extract(mid)
                data=self.bridge.rows(mid)
                # Read raw/JSON rows only when they are structurally a table;
                # SQLite uses query-like loads on a declared ordinary table.
                snapshots={mid:data[0]};key=mid
                if source.get('kind')=='sqlite':
                    raise ValueError('请先对指定普通表 load_table，并为该表使用 file id')
                ws=AnalysisWorkspace(snapshots,work=str(self.path/ident/'query'),cancel=self.runtime.cancelled)
                receipt.update(media_id=mid,source_sha256=source['source_hash'],locator=source['path'],source_snapshot_sha256=source['sha256'],source_locator=source['source_locator'])
                raw=ws.call('analyze',{'media_id':mid,'plan':_validate_plan(p)})
                for key in ('run_id','code_ref','items_ref','stats_ref'):
                    if key in raw:receipt[key]=raw[key]
                if raw['status'] not in ('ok','empty'):raise WorkbenchError(raw['summary'])
                receipt['dsl_version']=raw['version'];rece=dict(status=raw['status'],summary=raw['summary'])
                # Keep independent raw output under this coordinator receipt;
                # verify code plan on the original extracted snapshot.
                raw_path=folder/'raw.json'; atomic(raw_path,dict(items=json.loads(Path(raw['raw_ref']).read_bytes())['items']))
        except (_Rejected,WorkbenchError,ValueError,KeyError,OSError) as exc:
            reason=str(exc) if isinstance(exc,(WorkbenchError,_Rejected)) else '文件或参数不可用/越界'
            rece={'status':'error','summary':'不可读取或越界：'+reason[:240]}
        rawpath=folder/'raw.json'
        if not rawpath.exists():atomic(rawpath,rece)
        receipt['raw_ref']=str(rawpath);receipt['sha256']=__import__('hashlib').sha256(rawpath.read_bytes()).hexdigest();receipt.update(rece)
        atomic(folder/'receipt.json',receipt);return receipt

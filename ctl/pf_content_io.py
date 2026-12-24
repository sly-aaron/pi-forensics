"""Authorized, versioned content tools. Receipts are not model-authored evidence."""
from __future__ import annotations
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re,shutil,struct,threading,urllib.request,urllib.error,uuid,zlib
try:
    from zoneinfo import ZoneInfo as _ZoneInfo
except Exception:
    _ZoneInfo = None
_RAPIDOCR_LOCK = threading.Lock()
_RAPIDOCR_INST = None
_VISION_STATE_LOCK = threading.Lock()
_VISION_AUTH_FAILED: set[tuple[str, str, str]] = set()
from pf_store import atomic, encode
from pf_workbench import AnalysisWorkspace, WorkbenchError, _validate_plan
import pf_script
import pf_exec
import pf_formats
import pf_derive

TOOLS=('lc_analyze','run_python','run_command','bg_job','view_image','time_calc','read_ref','lc_list','lc_path','probe_format','run_adapter','describe_content','read_content','read_table','query_table','analyze_script')
CONTENT_TOOL_SPECS={
 'describe_content':{'description':'查看授权文件类型、格式和 SQLite 普通表及列，file为文件ID；结果仅为模式说明。','parameters':{'type':'object','additionalProperties':False}},
 'read_content':{'description':'从授权文件读有界文本/记录，file为文件ID。','parameters':{'type':'object','additionalProperties':False}},
 'read_table':{'description':'读 SQLite 表的列和若干行，file为文件ID、table为表名。','parameters':{'type':'object','additionalProperties':False}},
 'query_table':{'description':'用受限步骤计划分析指定普通表，不执行代码或SQL。','parameters':{'type':'object','additionalProperties':False}},
 'analyze_script':{'description':'用受限表达式分析 SQLite 普通表；只读 rows/columns，支持白名单函数和推导式。','parameters':{'type':'object','additionalProperties':False}},
 'run_python':{'description':'执行任意 Python 代码。args: code(必填), files(可选内容ID列表), lc_files(可选镜像内路径列表，如 [{"file":"镜像ID","path":"/part:1/etc/os-release"}]), timeout(1..240)。授权内容在 inputs/<源名>/<文件名> 与 inputs/<文件名>（清单见 inputs/manifest.json，含只读挂载点 mounted_roots）；持久跨步工作区在 scratch/（同会话可复用中间产物）；最终答案写入 result.json。','parameters':{'type':'object','additionalProperties':False}},
 'run_command':{'description':'执行任意本地命令（Python/CLI 工具等）。args: command(必填), files(可选), lc_files(可选), timeout(1..240)。授权内容在 inputs/，持久跨步工作区在 scratch/；输出与命令存回执，可重放。','parameters':{'type':'object','additionalProperties':False}},
 'lc_path':{'description':'从 LovelyCarve 大镜像内容源读取指定路径；args: file(内容ID), path(镜像内路径), max_bytes(可选)。','parameters':{'type':'object','additionalProperties':False}},
 'lc_list':{'description':'【仅查已知单层目录】列出镜像内单个已知路径目录项；严禁用 lc_list 逐层盲猜 /etc、/usr、/Roota 等未知路径！全盘找文件/看多级目录/搜内容一律优先用 lc_analyze(action="find"|"tree"|"grep"|"rows")。args: file(内容ID), path(镜像内路径，默认/)。','parameters':{'type':'object','additionalProperties':False}},
 'lc_analyze':{'description':'【磁盘镜像首选·全量 LovelyCarve 1.7 只读取证接口（0 拷贝、零截断）】全盘找文件(find)、多级目录(tree)、搜内容(grep 须配 name 如 *.service 或精准 path)、读文本(text)、结构化插件表(results/rows/run)、查库及已删恢复(sqlite_tables/sqlite_query/sqlite_deleted)、结构解析(inspect)、哈希/流/卷影/二维码/时间线/解锁一律优先调本工具！镜像内图片识字改用 view_image(lc_file=...)。args: file(镜像ID), action(list|run|results|rows|find|grep|tree|stat|text|strings|hash|streams|vss|volumes|encryption|inspect|identify|sqlite_tables|sqlite_query|sqlite_deleted|qr|timeline|journal|unlock|index_build)。','parameters':{'type':'object','additionalProperties':False}},
 'probe_format':{'description':'用魔数/文件头十六进制探测授权文件或镜像内路径的真实格式、artifact_kind、是否已适配，以及未适配时需要的 L3 能力；args: file(内容ID), path(可选，仅镜像内路径)。不修改文件，不产生证据。','parameters':{'type':'object','additionalProperties':False}},
 'run_adapter':{'description':'运行已登记的 L3 只读适配器分析授权文件（不是白名单限制，PATH 外工具也可试）。args: adapter(适配器ID或能力组), file(内容ID，与 lc_file 二选一), lc_file(可选 {"file":镜像ID,"path":"/镜像内路径"}), key(可选，regipy 注册表键), timeout(1..240)。结果为分析辅助并落地回执，可重放；最终结论仍需用 run_python/run_command 生成可复算 result.json。','parameters':{'type':'object','additionalProperties':False}},
 'read_ref':{'description':'只读分页翻看或关键词检索本会话历史回执落盘的完整 raw.json（当 summary 被截断时使用）；args: call_id(必填), offset(可选，默认0), limit(可选，1..6000，默认2400), query(可选，按关键词过滤行)。仅作只读翻阅，不产生答案证据。','parameters':{'type':'object','additionalProperties':False}},
 'time_calc':{'description':'零开销确定性取证时间换算与时差计算。args: value(必填,时间戳或日期串), unit(可选,默认auto仅自动识别10位unix_s/13位unix_ms/18位filetime，其余位数须显式填 apple_2001|apple_2001_ns|webkit|unix_us|unix_ns|ole|hfs|iso), from_tz(默认UTC), to_tz(默认UTC+8), diff_with(可选,第二个时间值，计算精确时间差)。','parameters':{'type':'object','additionalProperties':False}},
 'view_image':{'description':'直接调用多模态视觉模型看图识别截图/身份证/聊天记录/视频帧/修复后PNG（若端点不支持视觉则自动回退本地RapidOCR）。args: file(授权图片ID)、lc_file({"file":镜像ID,"path":"/镜像内图片路径"}) 或 scratch_path("scratch/..."本会话沙箱内图片) 三选一；question(可选，指定要读取的目标字段)。结果为只读分析辅助，最终答案仍用 run_python 写入 result.json。','parameters':{'type':'object','additionalProperties':False}},
 'bg_job':{'description':'受控后台异步任务（仅 solve 可用，严禁用于 verify）：用于长时间口令爆破（hashcat/john/keychain_unlock）或大压缩包解包，不阻塞当前回合。args: action(start|status|wait|cancel), code或command(action=start必填), label(可选), timeout(5..600，默认300), job_id(wait/cancel必填, status可选), wait_s(wait时1..60，默认15)。结果写入 scratch/bg_jobs/<job_id>/ 且同板块共享，最终答案仍须用 run_python 核验并写入 result.json。','parameters':{'type':'object','additionalProperties':False}},
}


def _format_feedback(probe):
    if not isinstance(probe,dict):return ''
    if probe.get('adapted'):return ''
    kind=probe.get('artifact_kind') or 'unknown_binary'
    fmt=probe.get('format') or kind
    missing=list(probe.get('missing_capabilities') or [])
    caps=list(probe.get('l3_capabilities') or [])
    head=(probe.get('head_hex') or '')[:64]
    reason=probe.get('reason') or ('unknown_format' if kind=='unknown_binary' else 'capability_missing' if missing else 'ok')
    text=f"格式未适配: artifact_kind={kind}, format={fmt}, reason={reason}, head_hex={head or 'n/a'}"
    if caps:text+='; 需要能力='+','.join(caps[:6])
    if missing:text+='; 本机缺失适配器='+','.join(missing[:6])
    text+='; 可调用 request_capability(name=能力组) 或 run_python/run_command 自行解析'
    return text


def _compact_derivation(derivation):
    if not isinstance(derivation,dict):return derivation
    out=dict(derivation)
    probe=out.get('format_probe')
    if isinstance(probe,dict):out['format_probe']=pf_derive.compact_probe(probe)
    facts=out.get('facts')
    if isinstance(facts,dict) and isinstance(facts.get('members'),list):
        members=facts['members']
        out['facts']=dict(facts,members=members[:12],members_truncated=len(members)>12)
    return out


def _fresh_probe(engine,receipt):
    args=receipt.get('args') or {};mid=args['file'];row=engine.bridge.raw_item(mid)
    if engine.bridge.is_image(mid):
        data=engine.bridge.lc_read(mid,args['path'],max_bytes=pf_formats.PROBE_BYTES)
        probe=pf_formats.probe_bytes(data,args['path'],size=None)
    else:
        head=None
        try:
            sel=engine.bridge._selector(row)
            head=engine.bridge.studies.peek_head(sel,max_bytes=pf_formats.PROBE_BYTES)
        except Exception:
            head=None
        if head is not None:
            probe=pf_formats.probe_bytes(head,row.get('path') or '',size=row.get('size'))
        else:
            entry=engine.bridge.extract(mid,fresh=True)
            probe=dict(entry.get('format_probe') or {})
    reg=getattr(engine.bridge,'adapters',None)
    if reg is not None:
        try:probe=pf_formats.annotate_registry(probe,reg)
        except Exception:pass
    return {'probe':pf_derive.compact_probe(probe)}


class ContentIO:
    def __init__(self, runtime, bridge, root, role):
        self.runtime=runtime;self.bridge=bridge;self.role=role
        self.base=Path(root)/'content-io'/role;self.base.mkdir(parents=True,exist_ok=True)

    def authorize(self,tool,args,allowed):
        if tool not in TOOLS or type(args) is not dict:raise ValueError('unknown content operation')
        if tool=='read_ref':
            opts={'call_id','offset','limit','query'}
            if (set(args)-opts or not isinstance(args.get('call_id'),str)
                    or not re.fullmatch(r'[0-9a-f]{32}', args['call_id'].strip())):
                raise ValueError('read_ref 需要 32 位十六进制 call_id 及可选 offset/limit/query')
            off=args.get('offset',0)
            lim=args.get('limit',2400)
            if type(off) is not int or off<0:
                raise ValueError('read_ref offset 须为非负整数')
            if type(lim) is not int or not 1<=lim<=6000:
                raise ValueError('read_ref limit 须在 1..6000 之间')
            if 'query' in args and args['query'] is not None and (not isinstance(args['query'],str) or len(args['query'])>256):
                raise ValueError('read_ref query 无效')
            return True
        if tool=='time_calc':
            opts={'value','unit','from_tz','to_tz','diff_with','diff_unit'}
            if set(args)-opts:
                raise ValueError('time_calc 仅支持 value/unit/from_tz/to_tz/diff_with/diff_unit')
            if 'value' not in args or args.get('value') is None or not str(args.get('value')).strip():
                raise ValueError('time_calc 缺少 value')
            allowed_units={'auto','unix_s','unix_ms','unix_us','unix_ns','filetime','webkit','apple_2001','apple_2001_ns','ole','hfs','iso'}
            unit=str(args.get('unit') or 'auto').strip().lower()
            if unit not in allowed_units:
                raise ValueError('time_calc unit 无效，可选: '+', '.join(sorted(allowed_units)))
            if 'diff_unit' in args and args.get('diff_unit') is not None:
                du=str(args.get('diff_unit')).strip().lower()
                if du not in allowed_units:
                    raise ValueError('time_calc diff_unit 无效')
            return True
        if tool=='view_image':
            opts={'file','lc_file','scratch_path','question'}
            if set(args)-opts:
                raise ValueError('view_image 仅支持 file/lc_file/scratch_path/question')
            has_f=bool(args.get('file'))
            has_lc=isinstance(args.get('lc_file'),dict)
            has_sc=bool(args.get('scratch_path'))
            if sum((has_f,has_lc,has_sc))!=1:
                raise ValueError('view_image 必须在 file、lc_file、scratch_path 中精确三选一')
            if has_f:
                mid=args['file']
                if not isinstance(mid,str) or mid not in allowed or mid not in self.bridge._sources:
                    raise ValueError('view_image file 不在授权范围')
                if self.bridge.is_image(mid):
                    raise ValueError('镜像内图片请通过 lc_file={"file":镜像ID,"path":"/镜像内路径"} 传入')
            elif has_lc:
                item=args['lc_file']
                if set(item)-{'file','path'}:
                    raise ValueError('view_image lc_file 仅允许 file 与 path')
                mid=item.get('file');ip=item.get('path')
                if not isinstance(mid,str) or mid not in allowed or mid not in self.bridge._sources or not self.bridge.is_image(mid):
                    raise ValueError('view_image lc_file.file 须为已授权镜像 ID')
                if not isinstance(ip,str) or not ip.startswith('/') or '\\' in ip or '\x00' in ip or any(s in ('.','..') for s in ip.split('/') if s):
                    raise ValueError('view_image lc_file.path 无效')
            else:
                sp=str(args.get('scratch_path') or '').replace('\\','/').strip()
                if not sp or sp.startswith('/') or ':' in sp or '\x00' in sp or '..' in sp.split('/'):
                    raise ValueError('view_image scratch_path 须为相对本会话 scratch/ 的安全路径')
            if 'question' in args and args['question'] is not None and (not isinstance(args['question'],str) or len(args['question'])>500):
                raise ValueError('view_image question 无效')
            return True
        if tool=='bg_job':
            if self.role!='solve':raise ValueError('bg_job is solve-only')
            opts={'action','code','command','label','timeout','job_id','wait_s'}
            if set(args)-opts:raise ValueError('bg_job args invalid')
            action=args.get('action','status')
            if action not in ('start','status','wait','cancel'):raise ValueError('bg_job action must be start|status|wait|cancel')
            if action=='start':
                has_c=isinstance(args.get('code'),str) and bool(args['code'].strip())
                has_cmd=isinstance(args.get('command'),str) and bool(args['command'].strip())
                if has_c==has_cmd:raise ValueError('bg_job action=start requires exactly one of code or command')
            if action in ('wait','cancel') and (not isinstance(args.get('job_id'),str) or not args['job_id'].strip()):
                raise ValueError(f'bg_job action={action} requires job_id')
            return True
        if tool=='lc_analyze':
            opts={'file','action','plugin','target','record_type','analyzer','keyword','limit',
                  'pattern','path','under','kind','deleted','min_size','max_size','offset',
                  'regex','hex','ignore_case','format','sql','table','cursor','scheme',
                  'password','recovery_password','name','depth','encoding','min_length',
                  'max_bytes','algo','content','from_ts','to_ts','text'}
            if set(args)-opts or not isinstance(args.get('file'),str):raise ValueError('lc_analyze args invalid')
            mid=args['file']
            if mid not in allowed or mid not in self.bridge._sources:raise ValueError('file not in authorized read scope')
            if not self.bridge.is_image(mid):raise ValueError('lc_analyze requires image content')
            action=args.get('action','list')
            valid_actions=('list','run','results','rows','find','grep','tree','stat','text','strings',
                           'hash','streams','vss','volumes','encryption','inspect','identify',
                           'sqlite_tables','sqlite_query','sqlite_deleted','ocr','qr','timeline',
                           'journal','unlock','index_build')
            if action not in valid_actions:raise ValueError(f'lc_analyze action must be one of {"|".join(valid_actions)}')
            if action=='run' and (not isinstance(args.get('plugin'),str) or not args['plugin'].strip()):
                raise ValueError('lc_analyze action=run requires plugin')
            if action=='rows' and (not isinstance(args.get('record_type'),str) or not args['record_type'].strip()):
                raise ValueError('lc_analyze action=rows requires record_type')
            if action in ('find','grep') and (not isinstance(args.get('pattern'),str) or not args['pattern'].strip()):
                raise ValueError(f'lc_analyze action={action} requires pattern')
            if action in ('inspect','identify','sqlite_tables','sqlite_query','sqlite_deleted','journal','unlock','stat','text','strings','hash','streams','ocr','qr'):
                p_arg=args.get('path')
                if not isinstance(p_arg,str) or not p_arg.startswith('/'):
                    raise ValueError(f'lc_analyze action={action} requires /image-path in path')
            if action=='sqlite_query' and (not isinstance(args.get('sql'),str) or not args['sql'].strip()):
                raise ValueError('lc_analyze action=sqlite_query requires sql')
            for k in ('plugin','target','record_type','analyzer','keyword','pattern','path','under','kind','min_size','max_size','format','table','cursor','scheme','name','encoding','algo','from_ts','to_ts','text'):
                if k in args and args[k] is not None and (not isinstance(args[k],str) or len(args[k])>512):
                    raise ValueError(f'lc_analyze {k} invalid')
            if 'sql' in args and args['sql'] is not None and (not isinstance(args['sql'],str) or len(args['sql'])>2000):
                raise ValueError('lc_analyze sql invalid')
            lim=args.get('limit',30)
            if type(lim) is not int or not 1<=lim<=500:raise ValueError('lc_analyze limit must be 1..500')
            return True
        if tool=='probe_format':
            if set(args)-{'file','path'} or not isinstance(args.get('file'),str):raise ValueError('probe_format args use file and optional path only')
            if args['file'] not in allowed or args['file'] not in self.bridge._sources:raise ValueError('file not in authorized read scope')
            if 'path' in args:
                if not isinstance(args['path'],str) or not args['path'].startswith('/'):raise ValueError('path must start with /')
                if '\\' in args['path'] or '\x00' in args['path'] or any(s in ('.','..') for s in args['path'].split('/') if s):
                    raise ValueError('path traversal not allowed')
                if not self.bridge.is_image(args['file']):raise ValueError('path is only valid for image content')
            elif self.bridge.is_image(args['file']):
                raise ValueError('image probe_format requires an inner path')
            return True
        if tool=='run_adapter':
            for extra in ('description','reason','comment','note','purpose','explanation','title'):
                args.pop(extra,None)
            if 'timeout' not in args:
                for talias in ('timeout_s','timeout_sec','timeout_seconds'):
                    if talias in args:
                        args['timeout']=args.pop(talias)
                        break
            if isinstance(args.get('timeout'),float) and args['timeout'].is_integer():
                args['timeout']=int(args['timeout'])
            elif isinstance(args.get('timeout'),str) and args['timeout'].strip().isdigit():
                args['timeout']=int(args['timeout'].strip())
            opts={'adapter','file','lc_file','key','timeout'}
            if set(args)-opts:raise ValueError('run_adapter args only allow adapter/file/lc_file/key/timeout')
            adapter=args.get('adapter')
            if not isinstance(adapter,str) or not adapter.strip():raise ValueError('adapter required')
            reg=getattr(self.bridge,'adapters',None)
            if reg is None:raise ValueError('adapter registry unavailable')
            found,reason=reg.resolve(adapter)
            if not found:raise ValueError('adapter unavailable: '+str(reason))
            if found.get('invocable',True) is False:
                raise ValueError('adapter is exposed through '+str(found.get('use') or 'L2 tools')+', use that tool instead of run_adapter')
            accepts_original=bool(found.get('accepts_original'))
            has_file='file' in args and args.get('file') is not None
            has_lc='lc_file' in args and args.get('lc_file') is not None
            if has_file==has_lc:raise ValueError('run_adapter requires exactly one of file or lc_file')
            if has_file:
                mid=args['file']
                if not isinstance(mid,str) or mid not in allowed or mid not in self.bridge._sources:raise ValueError('file not in authorized read scope')
                if self.bridge.is_image(mid) and not accepts_original:raise ValueError('image must be passed via lc_file or lc_path')
                if not self.bridge.is_image(mid) and not self.bridge.stageable(mid) and not accepts_original:
                    raise ValueError('file too large for adapter staging; use lc_file on an inner path or run_python')
            else:
                item=args['lc_file']
                if not isinstance(item,dict) or set(item)-{'file','path'}:raise ValueError('lc_file allows file and path only')
                mid=item.get('file');ip=item.get('path')
                if not isinstance(mid,str) or mid not in allowed or mid not in self.bridge._sources:raise ValueError('lc_file not in authorized read scope')
                if not self.bridge.is_image(mid):raise ValueError('lc_file requires image content')
                if not isinstance(ip,str) or not ip.startswith('/') or '\\' in ip or '\x00' in ip or any(s in ('.','..') for s in ip.split('/') if s):
                    raise ValueError('lc_file path must start with / and contain no traversal segments')
            if 'key' in args:
                if 'key' not in (found.get('params') or {}):raise ValueError('adapter does not accept key')
                if not isinstance(args['key'],str) or len(args['key'])>256:raise ValueError('invalid key')
            if 'path' in args:
                if 'path' not in (found.get('params') or {}):raise ValueError('adapter does not accept path')
                if not isinstance(args['path'],str) or len(args['path'])>512:raise ValueError('invalid path')
            t=args.get('timeout',60)
            if type(t) is not int or not 1<=t<=240:raise ValueError('timeout must be 1..240')
            return True
        if tool in ('run_python','run_command'):
            for _ in range(3):
                if not isinstance(args.get('args'),dict):break
                inner=dict(args.pop('args'))
                for k,v in inner.items():args.setdefault(k,v)
            if args.get('tool')==tool:args.pop('tool',None)
            if 'file' in args and 'files' not in args:
                fv=args.pop('file')
                if isinstance(fv,str) and fv.strip():args['files']=[fv.strip()]
                elif isinstance(fv,list):args['files']=fv
            if 'lc_file' in args and 'lc_files' not in args:
                lfv=args.pop('lc_file')
                if isinstance(lfv,dict):args['lc_files']=[lfv]
                elif isinstance(lfv,list):args['lc_files']=lfv
            if tool=='run_python':
                if isinstance(args.get('code'),list) and all(isinstance(x,str) for x in args['code']):
                    args['code']='\n'.join(args['code'])
                if not isinstance(args.get('code'),str) or not args['code'].strip():
                    for alias in ('python_code','python_script','code_str','script','python','source','src','py','body','content','program','snippet','cmd','command','text'):
                        val=args.get(alias)
                        if isinstance(val,list) and all(isinstance(x,str) for x in val):
                            val='\n'.join(val)
                        if isinstance(val,str) and val.strip():
                            args.pop(alias,None)
                            args['code']=val
                            break
            if tool=='run_command':
                if isinstance(args.get('command'),list) and all(isinstance(x,str) for x in args['command']):
                    args['command']='\n'.join(args['command'])
                if not isinstance(args.get('command'),str) or not args['command'].strip():
                    for alias in ('cmd','shell','bash','sh','script','code','content','text'):
                        val=args.get(alias)
                        if isinstance(val,list) and all(isinstance(x,str) for x in val):
                            val='\n'.join(val)
                        if isinstance(val,str) and val.strip():
                            args.pop(alias,None)
                            args['command']=val
                            break
            for extra in ('description','reason','comment','note','purpose','explanation','title','thought',
                          'cwd','workdir','working_dir','encoding','output','name','label','step','id','lang','language'):
                args.pop(extra,None)
            if 'timeout' not in args:
                for talias in ('timeout_s','timeout_sec','timeout_seconds'):
                    if talias in args:
                        args['timeout']=args.pop(talias)
                        break
            if isinstance(args.get('timeout'),float) and args['timeout'].is_integer():
                args['timeout']=int(args['timeout'])
            elif isinstance(args.get('timeout'),str) and args['timeout'].strip().isdigit():
                args['timeout']=int(args['timeout'].strip())
            if isinstance(args.get('files'),str) and args['files'].strip():
                args['files']=[args['files'].strip()]
            opts={'code','files','lc_files','timeout'} if tool=='run_python' else {'command','files','lc_files','timeout'}
            extra_keys=sorted(set(args)-opts)
            if extra_keys:raise ValueError(f'执行参数仅允许 code/command、files、lc_files、timeout（收到多余键: {extra_keys}）')
            if tool=='run_python' and (not isinstance(args.get('code'),str) or not args['code'].strip()):
                raise ValueError(f'code 不能为空（收到参数键: {sorted(args.keys())}，必须传非空字符串 code）')
            if tool=='run_command' and (not isinstance(args.get('command'),str) or not args['command'].strip()):
                raise ValueError(f'command 不能为空（收到参数键: {sorted(args.keys())}，必须传非空字符串 command）')
            files=args.get('files')
            if files is None:
                files=[x for x in sorted(allowed) if self.bridge.stageable(x)]
            if not isinstance(files,list) or any(not isinstance(x,str) for x in files):
                raise ValueError('files 必须为内容 ID 列表')
            if any(x not in allowed or x not in self.bridge._sources for x in files):
                raise ValueError('files 超出本题授权内容范围')
            lc_files=args.get('lc_files',[])
            if lc_files is None:lc_files=[]
            # Models sometimes copy the auto-filled image id into files even
            # though lc_files already names the intended image path.  When
            # lc_files is provided, drop image ids from files BEFORE checking bad.
            if lc_files:
                files=[x for x in files if not self.bridge.is_image(x)]
            bad=[x for x in files if self.bridge.is_image(x)]
            if bad:
                raise ValueError('E01/RAW 镜像必须用 lc_list/lc_path 读取，或用 lc_files 指定镜像内路径；不能直接打开镜像原始文件')
            huge=[x for x in files if not self.bridge.stageable(x)]
            if huge:
                rows=[self.bridge.raw_item(x) for x in huge]
                desc='; '.join(f"{r.get('source')}:{r.get('path')}({r.get('size')}B)" for r in rows)
                raise ValueError('文件过大不能整体暂存到 inputs/（超大文件的只读原始路径已自动写入 inputs/manifest.json["readonly_files"]，请传 files=[] 后在 Python 脚本里用 original_path 流式只读打开，严禁修改原件）: '+desc)
            if not isinstance(lc_files,list) or len(lc_files)>8:raise ValueError('lc_files 必须为至多 8 项的列表')
            for item in lc_files:
                if not isinstance(item,dict) or set(item)-{'file','path','max_bytes'}:
                    raise ValueError('lc_files 项仅允许 file、path、max_bytes')
                mid=item.get('file');ip=item.get('path');mb=item.get('max_bytes',pf_exec.MAX_INPUT_BYTES)
                if mid not in allowed or mid not in self.bridge._sources:raise ValueError('lc_files 超出本题授权内容范围')
                if not self.bridge.is_image(mid):raise ValueError('lc_files 只能引用镜像内容源')
                if not isinstance(ip,str) or not ip.startswith('/'):raise ValueError('lc_files 需要 /image-path')
                if '\\' in ip or '\x00' in ip or any(s in ('.','..') for s in ip.split('/') if s):
                    raise ValueError('lc_files 路径含非法片段')
                if type(mb) is not int or not 1<=mb<=pf_exec.MAX_INPUT_BYTES:raise ValueError('lc_files max_bytes 无效')
            t=args.get('timeout',pf_exec.DEFAULT_TIMEOUT)
            if type(t) is not int or not 1<=t<=pf_exec.MAX_TIMEOUT:raise ValueError('timeout 必须为 1..240 秒')
            return True
        opts={'describe_content':{'file'},'read_content':{'file','start','limit'},'read_table':{'file','table','start','limit'},'query_table':{'file','table','plan'},'analyze_script':{'file','table','expression'},'lc_path':{'file','path','max_bytes'},'lc_list':{'file','path'}}[tool]
        if set(args)-opts or not isinstance(args.get('file'),str):raise ValueError('content args must use file id and schema fields only')
        if args['file'] not in allowed or args['file'] not in self.bridge._sources:raise ValueError('file not in authorized read scope')
        for name,maximum in (('start',100000),('limit',100)):
            n=args.get(name,1 if name=='start' else 20)
            if type(n) is not int or not 1<=n<=maximum:raise ValueError('invalid paging')
        if tool=='query_table':
            if not isinstance(args.get('table'),str) or not args['table']:raise ValueError('ordinary table name required')
            p=_validate_plan(args['plan'])
            entry=self.bridge.raw_item(args['file'])
            if p['source'] not in (args['file'],args['table'],entry['source']):raise ValueError('plan source mismatch')
        if tool=='analyze_script':
            if not isinstance(args.get('table'),str) or not args['table'].strip():raise ValueError('ordinary table name required')
            pf_script.validate_expression(args.get('expression'))
        return True

    def _key(self,entry):
        for k,v in self.bridge._sources.items():
            if v['source']==entry['source'] and v['path']==entry['path']:return k
        raise ValueError('extraction is not authorized')

    def _run_plan(self,entry,table,plan,work):
        p=_validate_plan(plan);snap=self.bridge.open_sqlite(self._key(entry),table)
        if not snap['coverage']['complete']:raise ValueError('query requires complete table snapshot')
        if snap['source_hash']!=entry['source_hash']:raise ValueError('source changed')
        source=plan['source'];data=snap['rows'];cols=snap['schema']['columns']
        normalized=[{c['name']:r.get(c['name']) for c in cols} for r in data]
        aliases={self._key(entry):normalized,table:normalized,entry['source']:normalized}
        source=p['source']
        ws=AnalysisWorkspace(aliases,work=str(work),cancel=self.runtime.cancelled,version='pf-content-query-v1')
        return ws,ws.call('analyze',{'media_id':source,'plan':dict(p,source=source)}),snap

    def call(self,tool,args,directory,allowed=None,qid=None):
        allowed=set(self.bridge._sources) if allowed is None else set(allowed)
        self.authorize(tool,args,allowed)
        folder=self.base/__import__('uuid').uuid4().hex;folder.mkdir(mode=0o700,parents=True,exist_ok=False)
        receipt=dict(tool=tool,args=args,call_id=folder.name,status='error',source_sha256='',summary='',role=self.role)
        if tool=='read_ref':
            return self._call_read_ref(args,folder,receipt,qid)
        if tool=='time_calc':
            return self._call_time_calc(args,folder,receipt)
        if tool=='view_image':
            return self._call_view_image(args,folder,receipt,qid)
        if tool=='bg_job':
            return self._call_bg_job(args,folder,receipt,allowed,qid=qid)
        if tool in ('run_python','run_command'):
            return self._call_exec(tool,args,folder,receipt,allowed,qid=qid)
        if tool=='lc_path':
            return self._call_lc_path(args,folder,receipt)
        if tool=='lc_list':
            return self._call_lc_list(args,folder,receipt)
        if tool=='lc_analyze':
            return self._call_lc_analyze(args,folder,receipt)
        if tool=='probe_format':
            return self._call_probe_format(args,folder,receipt,allowed)
        if tool=='run_adapter':
            return self._call_adapter(args,folder,receipt,allowed)
        try:
            file=args['file'];entry=self.bridge.extract(file);source=entry['source_hash'];table=args.get('table')
            receipt.update(media_id=file,content_source=entry['source'],source_sha256=source,locator=entry['path'],source_version=entry['source_locator'],source_snapshot_sha256=entry['sha256'],snapshot_hash=entry['sha256'],table=table,complete=True)
            if tool=='describe_content':
                derivation=entry.get('derivation') or {}
                probe=entry.get('format_probe') or {}
                body=dict(kind=entry.get('kind'),path=entry.get('path'),source=entry.get('source'),
                          tables=entry.get('tables') or [],coverage=entry.get('coverage') or {},size=entry.get('length'),
                          artifact_kind=entry.get('artifact_kind'),format_probe=probe,derivation=derivation,
                          format_feedback=derivation.get('format_feedback') or '')
                atomic(folder/'raw.json',body)
                compact=dict(body,format_probe=pf_derive.compact_probe(probe),derivation=_compact_derivation(derivation))
                receipt.update(status='ok',summary=encode(compact)[:1400],total=len(body['tables']),
                               artifact_kind=entry.get('artifact_kind'),
                               format_adapted=probe.get('adapted') if isinstance(probe,dict) else None,
                               format_feedback=body['format_feedback'])
                if body['format_feedback']:receipt['format_gap']='capability_missing'
            elif tool=='analyze_script':
                snap=self.bridge.open_sqlite(file,table)
                cols=[c['name'] for c in snap['schema']['columns']]
                rows=[{c:r.get(c) for c in cols} for r in snap['rows']]
                result,stats=pf_script.execute(args['expression'],rows,cols,check=self.runtime.cancelled)
                doc=dict(result=result,stats=stats)
                raw=json.dumps(doc,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()
                if len(raw)>pf_script.MAX_RESULT_BYTES:raise ValueError('script result exceeds limit')
                atomic(folder/'raw.json',doc);atomic(folder/'code.txt',args['expression'])
                receipt.update(status='ok',summary=encode(doc)[:1400],columns=cols,
                               complete=bool(snap.get('coverage',{}).get('complete')),
                               snapshot_hash=snap['source_hash'],input_sha256=snap['source_hash'],
                               code_ref=str(folder/'code.txt'),output_ref=str(folder/'raw.json'),
                               code_sha256=hashlib.sha256(args['expression'].encode()).hexdigest(),
                               output_sha256=hashlib.sha256(encode(doc).encode()).hexdigest(),stats=stats)
            elif tool=='query_table':
                ws,actual,snap=self._run_plan(entry,table,args['plan'],folder/'analysis')
                if actual['status'] not in ('ok','empty'):raise ValueError(actual['summary'])
                doc=json.loads(Path(actual['raw_ref']).read_bytes())
                stats_ref=actual.get('stats_ref')
                if not stats_ref:raise ValueError('query result schema unavailable')
                stats_bytes=Path(stats_ref).read_bytes()
                if hashlib.sha256(stats_bytes).hexdigest()!=actual.get('stats_sha256'):raise ValueError('query stats digest mismatch')
                stats=json.loads(stats_bytes);columns=stats.get('columns')
                if (not isinstance(columns,list) or not columns or stats.get('truncated')):
                    raise ValueError('query result schema incomplete or truncated')
                if not isinstance(doc.get('items'),list) or len(doc['items'])!=stats.get('rows'):
                    raise ValueError('query result rows mismatch')
                atomic(folder/'stats.json',stats)
                atomic(folder/'execution',dict(plan=args['plan'],source=args['plan']['source'],table=table))
                atomic(folder/'raw.json',doc)
                receipt.update(status=actual['status'],summary=actual['summary'],code_ref=actual['code_ref'],code_sha256=actual['code_sha256'],items_sha256=actual['items_sha256'],snapshot_hash=snap['source_hash'],columns=columns,stats_sha256=actual.get('stats_sha256'),execution=dict(plan=args['plan'],table=table,version=actual['version'],input_sha256=actual['input_sha256']))
            elif tool=='read_table':
                table=args['table'];snap=self.bridge.open_sqlite(file,table);rows=snap['rows'];start=args.get('start',1);limit=args.get('limit',20);selected=rows[start-1:start-1+limit];bi=bool(snap.get('coverage',{}).get('complete'))
                atomic(folder/'raw.json',dict(items=[{'value':r} for r in selected],rows=selected))
                receipt.update(status='ok' if selected else 'empty',summary=encode(selected)[:1400],complete=bi,total=len(rows) if bi else None,start=start)
            else:
                if entry['kind']=='sqlite':raise ValueError('read SQLite with read_table and table name')
                rows=self.bridge.read_rows(file,None);start=args.get('start',1);limit=args.get('limit',20);selected=rows[start-1:start-1+limit];cols=list(dict.fromkeys(k for r in rows[:30] for k in r));text=selected if entry['path'].lower().endswith(('.csv','.json','.jsonl','.ndjson')) else [r.get('value','') for r in selected]
                if len(cols)>256:raise ValueError('too many columns')
                if all(isinstance(r,dict) for r in selected) and cols and len(cols)>=2: text=[{c:r.get(c) for c in cols} for r in selected]
                else:text=[r.get('value','') if isinstance(r,dict) else r for r in selected] if not entry['path'].lower().endswith(('.csv','.json','.jsonl','.ndjson')) else selected
                atomic(folder/'raw.json',dict(items=[{'value':r} for r in text],rows=text,columns=cols))
                receipt.update(status='ok' if selected else 'empty',summary=encode(text)[:1400],complete=True,total=len(rows),start=start)
            receipt['raw_ref']=str(folder/'raw.json');receipt['execution_sha256']=receipt.get('items_sha256') or receipt.get('code_sha256') or ''
            atomic(folder/'contract.json',receipt)
        except (ValueError,KeyError,OSError,WorkbenchError) as exc:
            receipt['summary']='不可读取或参数不可用: '+str(exc)[:220]
            atomic(folder/'raw.json',receipt)
        receipt['sha256']=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    @staticmethod
    def _lc_compact_listing(path, items, limit=6000):
        """Compact directory listing for the receipt summary / prompt.

        Full LC entries carry verbose timestamps; keeping only identity fields
        lets the model actually see directory names within the context budget.
        The full payload remains in raw.json for replay and audit.
        """
        total = len(items)
        brief = []
        for it in items:
            if not isinstance(it, dict):
                continue
            row = {k: it[k] for k in ('id', 'name', 'kind', 'size', 'deleted', 'linkTarget') if k in it}
            brief.append(row)
        # Fit as many compact rows as possible while keeping valid JSON and
        # leaving room for the path/total/truncated fields.
        while brief:
            doc = dict(path=path, total=total, items=brief, truncated=len(brief) < total)
            text = encode(doc)
            if len(text) <= limit:
                return text
            brief = brief[:max(0, int(len(brief) * 0.75))]
        return encode(dict(path=path, total=total, items=[], truncated=total > 0))

    @staticmethod
    def _lc_listing_path(path):
        if not isinstance(path,str):return False
        p=path.rstrip('/')
        if path=='/' or path.endswith('/'):return True
        # Container/volume roots such as /part:1 or /tar: are directories.
        return p.count('/')==1 and ':' in p

    def _call_lc_list(self,args,folder,receipt):
        file=args.get('file');path=args.get('path') or '/'
        receipt['args']=dict(args)
        try:
            if not isinstance(path,str) or not path.startswith('/'):raise ValueError('lc_list requires /image-path')
            items=self.bridge.lc_list(file,path)
            shown='/' if path=='/' else path.rstrip('/')
            doc={'path':shown,'items':items[:200],'total':len(items)}
            raw=encode(doc)
            atomic(folder/'raw.json',doc)
            sha=hashlib.sha256(raw.encode('utf-8') if isinstance(raw,str) else raw).hexdigest()
            summary=self._lc_compact_listing(shown,items[:200])
            lc=self.bridge._lc_sources.get(self.bridge.raw_item(file).get('source'))
            mount=(lc.mount_info() if lc is not None and hasattr(lc,'mount_info') else {})
            receipt.update(status='ok',media_id=file,content_source=self.bridge.raw_item(file).get('source'),
                           source_sha256=self.bridge.raw_item(file).get('source_hash') or sha,
                           locator=shown,source_version=[],source_snapshot_sha256=sha,
                           snapshot_hash=sha,complete=True,summary=summary,
                           raw_ref=str(folder/'raw.json'),lc_path=path,lc_sha256=sha,
                           execution_sha256=sha,code_sha256=sha,mount_mode=mount.get('mode','unknown'))
        except Exception as exc:
            receipt['summary']='lc_list failed: '+str(exc)[:300]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((Path(receipt['raw_ref'])).read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _run_lc_analyze_doc(self,file,args):
        action=args.get('action','list')
        limit=args.get('limit',30)
        if action=='list':
            res=self.bridge.lc_analyze_ls(file)
            return {'action':'list','targets':res.get('targets') or []}
        if action=='run':
            plugin=str(args['plugin']).strip();target=args.get('target')
            if isinstance(target,str) and target.strip() in ('','ev','evidence','/'):
                target=None
            # Tolerate common model typos:
            # 1) "org.lovelycarve.iosbackup:ios_apps" or "org.lovelycarve.iosbackup.ios_comm" -> ".../..."
            if '/' not in plugin and ':' in plugin:
                plugin=plugin.replace(':','/',1)
            if '/' not in plugin:
                parts=plugin.split('.')
                if len(parts)==4 and parts[0] in ('org','com','io','net'):
                    plugin='.'.join(parts[:3])+'/'+parts[3]
            # 2) target accidentally carries "<plugin>/<analyzer>" or bare "<analyzer>"
            if isinstance(target,str) and '@' not in target:
                if '/' in target and (target.startswith(plugin+'/') or target.split('/')[0].count('.')>=2):
                    plugin=target
                    target=None
                elif '/' not in plugin and '.' in plugin and target and '/' not in target:
                    plugin=plugin+'/'+target
                    target=None
            # 3) bare analyzer name like "ios_whatsapp" -> resolve via analyze_ls()
            if '/' not in plugin and '.' not in plugin:
                try:
                    ls_targets=(self.bridge.lc_analyze_ls(file) or {}).get('targets') or []
                    for t in ls_targets:
                        for a in (t.get('analyzers') or []):
                            if str(a).endswith('/'+plugin):
                                plugin=str(a)
                                if target is None and t.get('id'):
                                    target=t.get('id')
                                break
                        if '/' in plugin:
                            break
                except Exception:
                    pass
            run_res=self.bridge.lc_analyze_run(file,plugin,target=target)
            tasks=run_res.get('tasks') or []
            preview={}
            remaining=limit
            for t in tasks:
                if remaining<=0 or t.get('status')!='success':continue
                for rtype,cnt in sorted((t.get('recordTypes') or {}).items()):
                    if remaining<=0 or not cnt or rtype in preview:continue
                    try:
                        r=self.bridge.lc_results_rows(file,rtype,target=target,analyzer=t.get('analyzer'),limit=min(remaining,20))
                        preview[rtype]=r.get('rows') or []
                        remaining-=len(preview[rtype])
                    except Exception:
                        pass
            return {'action':'run','plugin':plugin,'target':target,'tasks':tasks,'preview':preview}
        if action=='results':
            return {'action':'results',**(self.bridge.lc_results_ls(file) or {})}
        if action=='volumes':
            return {'action':'volumes',**(self.bridge.lc_volumes(file) or {})}
        if action=='encryption':
            return {'action':'encryption','data':self.bridge.lc_encryption(file,args.get('path') or '/')}
        if action=='find':
            res=self.bridge.lc_find(file,args['pattern'],under=args.get('under') or args.get('path'),
                                    kind=args.get('kind'),deleted=args.get('deleted'),
                                    min_size=args.get('min_size'),max_size=args.get('max_size'),
                                    limit=limit,offset=int(args.get('offset') or 0))
            return {'action':'find','pattern':args['pattern'],**(res or {})}
        if action=='grep':
            res=self.bridge.lc_grep(file,args['pattern'],path=args.get('path') or args.get('under'),
                                    regex=bool(args.get('regex')),hex_mode=bool(args.get('hex')),
                                    ignore_case=bool(args.get('ignore_case',True)),
                                    name=args.get('name'),max_size=args.get('max_size'),limit=limit)
            return {'action':'grep','pattern':args['pattern'],'result':res}
        if action=='index_build':
            return {'action':'index_build','result':self.bridge.lc_index_ensure(file)}
        if action=='tree':
            return {'action':'tree','path':args.get('path') or '/','result':self.bridge.lc_tree(file,args.get('path') or '/',depth=int(args.get('depth') or 2),name=args.get('name'),limit=limit)}
        if action=='stat':
            return {'action':'stat','path':args['path'],'result':self.bridge.lc_stat(file,args['path'],content=bool(args.get('content')))}
        if action=='text':
            return {'action':'text','path':args['path'],'result':self.bridge.lc_text(file,args['path'],encoding=args.get('encoding'),offset=int(args.get('offset') or 0),max_bytes=int(args.get('max_bytes') or 65536))}
        if action=='strings':
            return {'action':'strings','path':args['path'],'result':self.bridge.lc_strings(file,args['path'],encoding=args.get('encoding') or 'ascii',min_length=int(args.get('min_length') or 4),limit=limit)}
        if action=='hash':
            return {'action':'hash','path':args['path'],'result':self.bridge.lc_file_hash(file,args['path'],algo=args.get('algo') or 'md5,sha1,sha256')}
        if action=='streams':
            return {'action':'streams','path':args['path'],'result':self.bridge.lc_streams(file,args['path'])}
        if action=='vss':
            return {'action':'vss','path':args.get('path') or '/','result':self.bridge.lc_vss_ls(file,args.get('path') or '/')}
        if action=='ocr':
            return {'action':'ocr','path':args['path'],'result':self.bridge.lc_ocr(file,args['path'])}
        if action=='qr':
            return {'action':'qr','path':args['path'],'result':self.bridge.lc_qr(file,args['path'])}
        if action=='timeline':
            return {'action':'timeline','result':self.bridge.lc_timeline_ls(file,text=args.get('text') or args.get('keyword'),from_ts=args.get('from_ts'),to_ts=args.get('to_ts'),deleted=bool(args.get('deleted')),limit=min(limit,200),offset=int(args.get('offset') or 0))}
        if action=='inspect':
            return {'action':'inspect','path':args['path'],'result':self.bridge.lc_inspect(file,args['path'],fmt=args.get('format') or 'auto')}
        if action=='identify':
            return {'action':'identify','path':args['path'],'result':self.bridge.lc_identify(file,args['path'])}
        if action=='sqlite_tables':
            return {'action':'sqlite_tables','path':args['path'],'result':self.bridge.lc_sqlite_tables(file,args['path'])}
        if action=='sqlite_query':
            return {'action':'sqlite_query','path':args['path'],'sql':args['sql'],'result':self.bridge.lc_sqlite_query(file,args['path'],args['sql'],limit=min(limit,200))}
        if action=='sqlite_deleted':
            return {'action':'sqlite_deleted','path':args['path'],'result':self.bridge.lc_sqlite_deleted(file,args['path'],table=args.get('table'),limit=min(limit,200))}
        if action=='journal':
            return {'action':'journal','path':args['path'],'result':self.bridge.lc_journal(file,args['path'],limit=min(limit,200),cursor=args.get('cursor'))}
        if action=='unlock':
            return {'action':'unlock','path':args['path'],'result':self.bridge.lc_unlock(file,args['path'],scheme=args.get('scheme'),password=args.get('password'),recovery_password=args.get('recovery_password'))}
        rtype=args['record_type']
        res=self.bridge.lc_results_rows(file,rtype,target=args.get('target'),analyzer=args.get('analyzer'),
                                        keyword=args.get('keyword'),limit=limit)
        return {'action':'rows','recordType':rtype,'target':args.get('target'),'analyzer':args.get('analyzer'),
                'keyword':args.get('keyword'),'total':res.get('total',0),'rows':res.get('rows') or []}

    def _call_lc_analyze(self,args,folder,receipt):
        file=args.get('file');action=args.get('action','list')
        receipt['args']=dict(args)
        try:
            row=self.bridge.raw_item(file)
            doc=self._run_lc_analyze_doc(file,args)
            raw=encode(doc)
            atomic(folder/'raw.json',doc)
            sha=hashlib.sha256(raw.encode('utf-8') if isinstance(raw,str) else raw).hexdigest()
            sum_doc=doc
            if action=='list' and isinstance(doc.get('targets'),list):
                compact_targets=[]
                for t in doc['targets']:
                    grouped={}
                    for a in (t.get('analyzers') or []):
                        pid,_,aid=str(a).partition('/')
                        grouped.setdefault(pid,[]).append(aid or a)
                    compact_targets.append({'id':t.get('id',''),'kind':t.get('kind',''),'label':t.get('label',''),'plugins':grouped})
                sum_doc={'action':'list','targets':compact_targets}
            summary=json.dumps(sum_doc,ensure_ascii=False,separators=(',',':'),allow_nan=False)[:2600]
            receipt.update(status='ok',media_id=file,content_source=row.get('source'),
                           source_sha256=row.get('source_hash') or sha,
                           locator=f'lc_analyze:{action}',source_version=[file],
                           source_snapshot_sha256=sha,snapshot_hash=sha,complete=True,
                           summary=summary,raw_ref=str(folder/'raw.json'),lc_sha256=sha)
        except Exception as exc:
            receipt['summary']='lc_analyze failed: '+str(exc)[:300]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((Path(receipt['raw_ref'])).read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _call_lc_path(self,args,folder,receipt):
        file=args.get('file');path=args.get('path');max_bytes=args.get('max_bytes',1024*1024)
        receipt['args']=dict(args)
        try:
            if not isinstance(path,str) or not path.startswith('/'):raise ValueError('lc_path requires /image-path')
            if type(max_bytes) is not int or not 1<=max_bytes<=16*1024*1024:raise ValueError('max_bytes invalid')
            if self._lc_listing_path(path):
                # Directory/root listing request: return LC directory JSON so
                # the model can discover partitions and paths inside the image.
                row=self.bridge.raw_item(file)
                if not row.get('lc'):raise ValueError('not an LC image source')
                items=self.bridge.lc_list(file,path)
                shown='/' if path=='/' else path.rstrip('/')
                doc={'path':shown,'items':items[:200],'total':len(items)}
                raw=encode(doc)
                atomic(folder/'raw.json',doc)
                sha=hashlib.sha256(raw).hexdigest() if isinstance(raw,bytes) else hashlib.sha256(raw.encode('utf-8')).hexdigest()
                summary=self._lc_compact_listing(shown,items[:200])
                receipt.update(status='ok',media_id=file,content_source=row.get('source'),
                               source_sha256=row.get('source_hash') or sha,locator=shown,source_version=[],source_snapshot_sha256=sha,
                               snapshot_hash=sha,complete=True,summary=summary,
                               raw_ref=str(folder/'raw.json'),lc_path=path,lc_sha256=sha,lc_size=len(raw),
                               execution_sha256=sha,code_sha256=sha)
                receipt['sha256']=sha
                atomic(folder/'receipt.json',receipt)
                return receipt
            data=self.bridge.lc_read(file,path,max_bytes=max_bytes)
            sha=hashlib.sha256(data).hexdigest()
            folder.joinpath('raw.bin').write_bytes(data)
            preview=None
            if b'\x00' not in data[:4096]:
                try:
                    preview=data[:4096].decode('utf-8-sig')
                except UnicodeDecodeError:
                    preview=None
            probe=pf_formats.probe_bytes(data,path,size=len(data))
            reg=getattr(self.bridge,'adapters',None)
            if reg is not None:
                try:probe=pf_formats.annotate_registry(probe,reg)
                except Exception:pass
            probe=pf_derive.compact_probe(probe)
            doc={'path':path,'size':len(data),'sha256':sha,'artifact_kind':probe.get('artifact_kind'),
                 'format_probe':probe,'format_feedback':_format_feedback(probe)}
            if preview is not None:
                doc['text']=preview
                doc['text_truncated']=len(data)>len(preview.encode('utf-8'))
            else:
                doc['head_hex']=data[:256].hex()
            atomic(folder/'raw.json',doc)
            meta_sha=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
            fb=_format_feedback(probe)
            receipt.update(status='ok',media_id=file,content_source=self.bridge.raw_item(file).get('source'),
                           source_sha256=self.bridge.raw_item(file).get('source_hash') or sha,locator=path,
                           source_version=[],source_snapshot_sha256=sha,snapshot_hash=sha,complete=True,
                           summary=encode(doc)[:1400],raw_meta_sha256=meta_sha,
                           raw_ref=str(folder/'raw.bin'),lc_path=path,lc_sha256=sha,lc_size=len(data),
                           execution_sha256=sha,code_sha256=sha,artifact_kind=probe.get('artifact_kind'),
                           format_probe=probe,format_feedback=fb)
            if fb:receipt['format_gap']='capability_missing'
        except Exception as exc:
            receipt['summary']='lc_path failed: '+str(exc)[:300]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((folder/'raw.bin').read_bytes()).hexdigest() if receipt.get('tool')=='lc_path' and receipt.get('status')=='ok' else hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _call_probe_format(self,args,folder,receipt,allowed):
        file=args['file'];row=self.bridge.raw_item(file)
        receipt['args']=dict(args);receipt['media_id']=file
        try:
            if self.bridge.is_image(file):
                path=args['path']
                data=self.bridge.lc_read(file,path,max_bytes=pf_formats.PROBE_BYTES)
                probe=pf_formats.probe_bytes(data,path,size=None)
                source_sha=row.get('source_hash') or __import__('pf_store').digest(['lc',file,path])
                locator=path
            else:
                # Prefer a bounded header-only read; only fall back to full
                # extraction when the registered source has no direct peek.
                head=None
                try:
                    row0=self.bridge.raw_item(file)
                    sel=self.bridge._selector(row0)
                    head=self.bridge.studies.peek_head(sel,max_bytes=pf_formats.PROBE_BYTES)
                except Exception:
                    head=None
                if head is not None:
                    probe=pf_formats.probe_bytes(head,row.get('path') or '',size=row.get('size'))
                    source_sha=row.get('source_hash') or ''
                    locator=row.get('path')
                else:
                    entry=self.bridge.extract(file)
                    probe=dict(entry.get('format_probe') or {})
                    source_sha=entry.get('source_hash') or ''
                    locator=entry.get('path')
            reg=getattr(self.bridge,'adapters',None)
            if reg is not None:
                try:probe=pf_formats.annotate_registry(probe,reg)
                except Exception:pass
            probe=pf_derive.compact_probe(probe)
            fb=_format_feedback(probe)
            body={'probe':probe,'format_feedback':fb,'adapted':bool(probe.get('adapted',False))}
            atomic(folder/'raw.json',body)
            receipt.update(status='ok',content_source=row.get('source'),source_sha256=source_sha,
                           locator=locator,source_snapshot_sha256=hashlib.sha256(encode(body).encode('utf-8')).hexdigest(),
                           snapshot_hash=hashlib.sha256(encode(body).encode('utf-8')).hexdigest(),complete=True,
                           raw_ref=str(folder/'raw.json'),artifact_kind=probe.get('artifact_kind'),
                           format_probe=probe,format_adapted=bool(probe.get('adapted')),
                           format_feedback=fb,summary=encode(body)[:1400])
            if fb and not probe.get('adapted'):receipt['format_gap']='capability_missing'
        except Exception as exc:
            receipt['summary']='probe_format failed: '+str(exc)[:300]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _call_adapter(self,args,folder,receipt,allowed):
        reg=getattr(self.bridge,'adapters',None)
        receipt['args']=dict(args)
        work=folder/'work';work.mkdir(mode=0o700,parents=True,exist_ok=True)
        try:
            if reg is None:raise ValueError('adapter registry unavailable')
            found,reason=reg.resolve(args['adapter'])
            if not found:raise ValueError('adapter unavailable: '+str(reason))
            adapter_id=found['capability_id']
            if not adapter_id or adapter_id not in getattr(reg,'_entries',{}):
                raise ValueError('adapter unavailable: unknown adapter id')
            mid=args.get('file') or (args.get('lc_file') or {}).get('file')
            row=self.bridge.raw_item(mid);receipt['media_id']=mid
            accepts_original=bool(found.get('accepts_original'))
            has_direct_file='file' in args and args.get('file') is not None
            original_mode=bool(accepts_original and has_direct_file and (self.bridge.is_image(mid) or not self.bridge.stageable(mid)))
            if original_mode:
                # Large source (image/memory/pcap/large file): pass the original
                # read-only path directly to a fixed read-only adapter; never
                # copy it to work and never expose it to the model.
                staged=self.bridge.original_path(mid)
                locator=(args.get('lc_file') or {}).get('path') or row.get('path')
                source_sha=row.get('source_hash') or self.bridge.fingerprint(mid)
                source_snapshot=source_sha;lc_inputs=[]
                source_version=[mid]
                receipt['original_input']=True
            elif self.bridge.is_image(mid):
                ip=args['lc_file']['path']
                # chainsaw uses Rust memmap2 which fails CreateFileMapping on Dokan read-only mounts;
                # give it a local staged copy (up to 64 MiB), while regipy/hayabusa/etc. run zero-copy.
                use_mount=(adapter_id!='chainsaw' and hasattr(self.bridge,'lc_mounted_path'))
                mounted=self.bridge.lc_mounted_path(mid,ip) if use_mount else None
                if mounted is not None and mounted.is_file():
                    # Zero-copy read-only access via LovelyCarve Dokan mount:
                    # handles >64 MiB hives/evtx without truncation or staging copy.
                    st=mounted.stat()
                    staged=mounted
                    locator=ip;source_sha=row.get('source_hash') or self.bridge.fingerprint(mid)
                    source_snapshot=__import__('pf_store').digest(['lc-mount',source_sha,ip,st.st_size])
                    lc_inputs=[{'id':'lc:'+mid+':'+ip,'source':row.get('source'),'lc_path':ip,'sha256':source_snapshot,'size':st.st_size,'mounted':True}]
                    source_version=['lc:'+mid+':'+ip]
                    original_mode=True
                    receipt['original_input']=True
                elif hasattr(self.bridge,'lc_extract_cached'):
                    lc_cap=512*1024*1024 if adapter_id in ('regipy','hayabusa','chainsaw','tshark','exiftool','sevenzip') else 64*1024*1024
                    cache_path,sz,sha=self.bridge.lc_extract_cached(mid,ip,max_bytes=lc_cap)
                    staged=work/'input'/Path(ip).name
                    staged.parent.mkdir(parents=True,exist_ok=True)
                    try:
                        os.link(cache_path,staged)
                    except OSError:
                        shutil.copy2(cache_path,staged)
                    locator=ip;source_sha=row.get('source_hash') or sha
                    source_snapshot=sha;lc_inputs=[{'id':'lc:'+mid+':'+ip,'source':row.get('source'),'lc_path':ip,'sha256':sha,'size':sz}]
                    source_version=['lc:'+mid+':'+ip]
                else:
                    lc_cap=64*1024*1024 if adapter_id in ('regipy','hayabusa','chainsaw','tshark','exiftool','sevenzip') else 16*1024*1024
                    data=self.bridge.lc_read(mid,ip,max_bytes=lc_cap)
                    if len(data)>=lc_cap:
                        raise ValueError(f'lc_file 超过适配器只读提取上限({lc_cap//1048576}MiB)，可能被截断；请换轻量 hive/文件或用 run_python 处理')
                    staged=work/'input'/Path(ip).name
                    staged.parent.mkdir(parents=True,exist_ok=True)
                    staged.write_bytes(data)
                    locator=ip;source_sha=row.get('source_hash') or hashlib.sha256(data).hexdigest()
                    source_snapshot=hashlib.sha256(data).hexdigest();lc_inputs=[{'id':'lc:'+mid+':'+ip,'source':row.get('source'),'lc_path':ip,'sha256':source_snapshot,'size':len(data)}]
                    source_version=['lc:'+mid+':'+ip]
            else:
                entry=self.bridge.extract(mid)
                src=Path(entry['dir'])/entry['material_name']
                data=src.read_bytes()
                staged=work/'input'/Path(str(entry.get('path') or entry['material_name'])).name
                staged.parent.mkdir(parents=True,exist_ok=True)
                staged.write_bytes(data)
                locator=entry.get('path');source_sha=entry.get('source_hash') or entry.get('sha256')
                source_snapshot=entry.get('sha256');lc_inputs=[]
                source_version=[mid]
            out_dir=(work/'out') if adapter_id in ('jadx','apktool') else None
            if out_dir is not None:out_dir.mkdir(parents=True,exist_ok=True)
            call_args=dict(args)
            probe_args={'file_id':mid}
            if 'key' in call_args:probe_args['key']=call_args['key']
            if 'path' in call_args:probe_args['path']=call_args['path']
            reg.validate_args(adapter_id,probe_args)
            result=reg.invoke(adapter_id,staged,call_args,work_dir=work,timeout=args.get('timeout'),
                              check=self.runtime.cancelled,out_dir=out_dir)
            doc={k:result[k] for k in ('adapter_id','status','exit_code','timed_out','issues','stdout',
                                       'stderr','stdout_sha256','stderr_sha256','duration_s','argv_sha256','out_files')}
            doc.update(adapter=adapter_id,args={k:v for k,v in args.items() if k not in ('timeout',)},
                       source=row.get('source'),locator=locator,sha256_input=source_snapshot,
                       original_input=bool(original_mode))
            if lc_inputs:doc['lc_inputs']=lc_inputs
            atomic(folder/'raw.json',doc)
            status='ok' if result['status']=='ok' and result.get('stdout','').strip() else result['status']
            if result['status']=='ok' and not result.get('stdout','').strip() and result.get('stderr','').strip():
                status='error'
            unsupported=any(x in ('silent_fail_hint','unsupported','empty_output') for x in result.get('issues',[]))
            ad_stdout=result.get('stdout','') or ''
            if ad_stdout.lstrip().startswith(('{','[')):
                try:
                    ad_stdout=json.dumps(json.loads(ad_stdout),ensure_ascii=False,separators=(',',':'),allow_nan=False)
                except ValueError:
                    pass
            receipt.update(status=status,content_source=row.get('source'),source_sha256=source_sha,
                           locator=locator,source_version=source_version,
                           source_snapshot_sha256=source_snapshot,snapshot_hash=source_snapshot,
                           raw_ref=str(folder/'raw.json'),adapter_id=adapter_id,
                           adapter_issues=result.get('issues',[]),exit_code=result.get('exit_code'),
                           lc_inputs=lc_inputs,complete=True,original_input=bool(original_mode),
                           adapter_gap=('unsupported_or_failed' if unsupported else ''),
                           summary=json.dumps({'adapter':adapter_id,'status':status,'exit_code':result.get('exit_code'),
                                               'issues':result.get('issues',[]),'stdout':ad_stdout[:3600],
                                               'stderr':result.get('stderr','')[-450:]},
                                              ensure_ascii=False,separators=(',',':'),allow_nan=False)[:4200])
        except Exception as exc:
            receipt['summary']='adapter failed: '+str(exc)[:300]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _replay_adapter(self,receipt):
        try:
            saved=json.loads(Path(receipt['raw_ref']).read_bytes())
            args=receipt.get('args') or {};reg=getattr(self.bridge,'adapters',None)
            if reg is None:return False
            saved_id=saved.get('adapter') or receipt.get('adapter_id')
            found=reg.get(saved_id) if saved_id else None
            if not found or not found.get('available'):
                found,reason=reg.resolve(args['adapter'])
            if not found:return False
            adapter_id=found.get('capability_id');mid=args.get('file') or (args.get('lc_file') or {}).get('file')
            fresh=work=Path(receipt['raw_ref']).parent/('replay-'+uuid.uuid4().hex[:8])
            work.mkdir(parents=True,exist_ok=True)
            accepts_original=bool(found.get('accepts_original'))
            has_direct_file='file' in args and args.get('file') is not None
            original_mode=bool(accepts_original and has_direct_file and (self.bridge.is_image(mid) or not self.bridge.stageable(mid)))
            if original_mode:
                row=self.bridge.raw_item(mid)
                current=row.get('source_hash') or self.bridge.fingerprint(mid)
                if current!=receipt.get('source_sha256'):return False
                staged=self.bridge.original_path(mid)
            elif self.bridge.is_image(mid):
                ip=args['lc_file']['path']
                was_mounted=any(isinstance(x,dict) and x.get('mounted') for x in (saved.get('lc_inputs') or []))
                mounted=self.bridge.lc_mounted_path(mid,ip) if (was_mounted and hasattr(self.bridge,'lc_mounted_path')) else None
                if was_mounted:
                    if mounted is None or not mounted.is_file():return False
                    row=self.bridge.raw_item(mid)
                    source_sha=row.get('source_hash') or self.bridge.fingerprint(mid)
                    if source_sha!=receipt.get('source_sha256'):return False
                    cur_snap=__import__('pf_store').digest(['lc-mount',source_sha,ip,mounted.stat().st_size])
                    if cur_snap!=saved.get('sha256_input'):return False
                    staged=mounted
                elif hasattr(self.bridge,'lc_extract_cached'):
                    lc_cap=512*1024*1024 if adapter_id in ('regipy','hayabusa','chainsaw','tshark','exiftool','sevenzip') else 64*1024*1024
                    cache_path,sz,sha=self.bridge.lc_extract_cached(mid,ip,max_bytes=lc_cap)
                    if sha!=saved.get('sha256_input'):return False
                    staged=work/'input'/Path(ip).name
                    staged.parent.mkdir(parents=True,exist_ok=True)
                    try:
                        os.link(cache_path,staged)
                    except OSError:
                        shutil.copy2(cache_path,staged)
                else:
                    lc_cap=64*1024*1024 if adapter_id in ('regipy','hayabusa','chainsaw','tshark','exiftool','sevenzip') else 16*1024*1024
                    data=self.bridge.lc_read(mid,ip,max_bytes=lc_cap)
                    if len(data)>=lc_cap:
                        raise ValueError(f'lc_file 超过适配器只读提取上限({lc_cap//1048576}MiB)，可能被截断；请换轻量 hive/文件或用 run_python 处理')
                    if hashlib.sha256(data).hexdigest()!=saved.get('sha256_input'):return False
                    staged=work/'input'/Path(ip).name
                    staged.parent.mkdir(parents=True,exist_ok=True);staged.write_bytes(data)
            else:
                entry=self.bridge.extract(mid,fresh=True)
                if entry.get('source_hash')!=receipt.get('source_sha256'):return False
                data=(Path(entry['dir'])/entry['material_name']).read_bytes()
                if hashlib.sha256(data).hexdigest()!=saved.get('sha256_input'):return False
                staged=work/'input'/Path(str(entry.get('path') or entry['material_name'])).name
                staged.parent.mkdir(parents=True,exist_ok=True);staged.write_bytes(data)
            out_dir=(work/'out') if adapter_id in ('jadx','apktool') else None
            result=reg.invoke(adapter_id,staged,args or {},work_dir=work,timeout=args.get('timeout'),
                              check=self.runtime.cancelled,out_dir=out_dir)
            return (result.get('stdout_sha256')==saved.get('stdout_sha256')
                    and result.get('stderr_sha256')==saved.get('stderr_sha256')
                    and result.get('exit_code')==saved.get('exit_code')
                    and result.get('timed_out')==saved.get('timed_out'))
        except Exception:
            return False

    def _call_read_ref(self,args,folder,receipt,qid):
        """Read or grep a paginated slice from an earlier receipt's raw.json in the same (qid, role)."""
        target_cid=args['call_id'].strip()
        offset=int(args.get('offset',0))
        limit=int(args.get('limit',2400))
        query=str(args.get('query') or '').strip()
        try:
            target_card=None
            if qid and hasattr(self.runtime,'rows') and qid in self.runtime.rows:
                for c in (self.runtime.rows[qid].get('receipts') or {}).get(self.role) or []:
                    if c.get('call_id')==target_cid:
                        target_card=c
                        break
                if target_card is None and hasattr(self.runtime, '_callback_contexts'):
                    with self.runtime._callback_lock:
                        ctxs = list(self.runtime._callback_contexts.values())
                    for ctx in ctxs:
                        crow = ctx.get('row') or {}
                        if crow.get('qid') == qid and crow.get('role') == self.role:
                            with ctx['lock']:
                                for c in ctx.get('receipts') or []:
                                    if c.get('call_id') == target_cid:
                                        target_card = c
                                        break
                        if target_card is not None:
                            break
            elif not qid:
                # Standalone test fallback without qid: role-scoped folder lookup under self.base
                cand=(self.base/target_cid/'raw.json').resolve()
                if cand.is_relative_to(self.base.resolve()) and cand.is_file():
                    target_card={'call_id':target_cid,'raw_ref':str(cand),'source_sha256':'','media_id':'ref:'+target_cid[:16]}
            if target_card is None or not target_card.get('raw_ref'):
                raise ValueError('未找到本角色对应的历史回执 call_id')
            raw_path=Path(target_card['raw_ref'])
            if raw_path.name=='raw.bin' and raw_path.with_name('raw.json').is_file():
                raw_path=raw_path.with_name('raw.json')
            if not raw_path.is_file():
                raise ValueError('回执原始文件不存在')
            with raw_path.open('rb') as _rfh:
                raw_bytes=_rfh.read(8*1024*1024)
            text=raw_bytes.decode('utf-8','replace')
            # Unpack compact single-line JSON receipts so stdout/stderr/text keep real lines
            # for both pagination and keyword filtering.
            if raw_path.suffix.lower()=='.json':
                try:
                    parsed=json.loads(text)
                    if isinstance(parsed,dict):
                        parts=[]
                        for key in ('stdout','stderr','text'):
                            val=parsed.get(key)
                            if isinstance(val,str) and val:
                                parts.append(f'[{key}]\n'+val)
                        meta={k:v for k,v in parsed.items() if k not in ('stdout','stderr','text')}
                        if meta:
                            parts.append('[meta]\n'+json.dumps(meta,ensure_ascii=False,indent=2))
                        if parts:
                            text='\n'.join(parts)
                    else:
                        text=json.dumps(parsed,ensure_ascii=False,indent=2)
                except ValueError:
                    pass
            if query:
                qlow=query.casefold()
                hits=[]
                for ln in text.splitlines():
                    if qlow in ln.casefold():
                        if len(ln)>limit:
                            idx=ln.casefold().find(qlow)
                            lo=max(0,idx-120)
                            hi=min(len(ln),idx+max(len(query)+240,min(limit,600)))
                            hits.append(ln[lo:hi])
                        else:
                            hits.append(ln)
                text='\n'.join(hits)
            total_len=len(text)
            chunk=text[offset:offset+limit]
            body={'call_id':target_cid,'query':query,'offset':offset,'limit':limit,
                  'total_chars':total_len,'has_more':offset+len(chunk)<total_len,'text':chunk}
            atomic(folder/'raw.json',body)
            receipt.update(status='ok',media_id=target_card.get('media_id') or 'ref:'+target_cid[:16],
                           content_source=target_card.get('content_source') or '',
                           source_sha256=target_card.get('source_sha256') or hashlib.sha256(raw_bytes).hexdigest(),
                           locator='read_ref:'+target_cid,complete=True,
                           raw_ref=str(folder/'raw.json'),
                           summary=json.dumps(body,ensure_ascii=False,separators=(',',':'))[:6200])
        except Exception as exc:
            receipt['summary']='read_ref 失败: '+str(exc)[:240]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    @staticmethod
    def _parse_tz(value):
        if not value:
            return timezone.utc, 'UTC'
        s=str(value).strip()
        su=s.upper()
        if su in ('UTC','GMT','Z'):
            return timezone.utc, 'UTC'
        alias={'CST':'UTC+8','HKT':'UTC+8','SGT':'UTC+8','BJT':'UTC+8','JST':'UTC+9','KST':'UTC+9','EST':'UTC-5','EDT':'UTC-4','PST':'UTC-8','PDT':'UTC-7'}
        if su in alias:
            s=alias[su]
        m=re.fullmatch(r'(?:UTC|GMT)?\s*([+-])\s*(\d{1,2})(?::?(\d{2}))?', s, re.I)
        if m:
            sign=1 if m.group(1)=='+' else -1
            off=timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0))*sign
            return timezone(off), f"UTC{'+' if sign>0 else '-'}{int(m.group(2))}" + (f":{int(m.group(3)):02d}" if m.group(3) and int(m.group(3)) else '')
        if _ZoneInfo is not None:
            try:
                return _ZoneInfo(s), s
            except Exception:
                pass
        raise ValueError(f'无法识别的时区: {value}（可用 UTC、UTC+8、UTC-5、Asia/Shanghai 等）')

    @classmethod
    def _parse_time_value(cls, raw_val, unit, src_tz):
        raw=str(raw_val).strip()
        u=str(unit or 'auto').strip().lower()
        dt=None
        used=u
        if u in ('auto','iso') and (u=='iso' or any(ch in raw for ch in ('-','/',':','T',' '))):
            try:
                iso_s=re.sub(r'[Zz]$','+00:00',raw)
                cand=datetime.fromisoformat(iso_s)
                if cand.tzinfo is None:
                    cand=cand.replace(tzinfo=src_tz)
                dt=cand.astimezone(timezone.utc)
                used='iso'
            except Exception:
                for fmt in ('%Y-%m-%d %H:%M:%S.%f','%Y-%m-%d %H:%M:%S','%Y/%m/%d %H:%M:%S',
                            '%Y-%m-%d %H:%M','%Y/%m/%d %H:%M','%Y-%m-%d','%Y/%m/%d',
                            '%d/%m/%Y %H:%M:%S','%d-%m-%Y %H:%M:%S','%Y%m%d%H%M%S'):
                    try:
                        dt=datetime.strptime(raw, fmt).replace(tzinfo=src_tz).astimezone(timezone.utc)
                        used='iso'
                        break
                    except Exception:
                        continue
            if u=='iso' and dt is None:
                raise ValueError(f'无法按 ISO/日期串解析时间: {raw}')
        if dt is None:
            is_int=bool(re.fullmatch(r'[+-]?\d+', raw))
            iv=None
            if is_int:
                iv=int(raw)
                f=float(iv)
            else:
                try:
                    f=float(raw)
                except Exception:
                    raise ValueError(f'无法解析时间值: {raw}')
            int_part=raw.split('.')[0].lstrip('+-')
            digits=len(re.sub(r'[^0-9]','',int_part))
            if u=='auto':
                # Strict anti-ambiguity rule: auto ONLY accepts 10-digit unix_s,
                # 13-digit unix_ms, and 18-digit Windows FILETIME.
                if digits==10:
                    used='unix_s'
                elif digits==13:
                    used='unix_ms'
                elif digits==18:
                    used='filetime'
                else:
                    raise ValueError(
                        f'数值 {raw} 为 {digits} 位整数，auto 模式仅自动识别 10位(unix_s)/13位(unix_ms)/18位(filetime) 以防单位猜错；'
                        '请显式传入 unit（可选: unix_s|unix_ms|unix_us|unix_ns|filetime|webkit|apple_2001|apple_2001_ns|ole|hfs|iso）'
                    )
            else:
                used=u
            epoch_1970=datetime(1970,1,1,tzinfo=timezone.utc)
            epoch_1601=datetime(1601,1,1,tzinfo=timezone.utc)
            epoch_2001=datetime(2001,1,1,tzinfo=timezone.utc)
            if used=='unix_s':
                dt=epoch_1970+(timedelta(seconds=iv) if is_int else timedelta(seconds=f))
            elif used=='unix_ms':
                if is_int:
                    sec, rem=divmod(iv, 1000)
                    dt=epoch_1970+timedelta(seconds=sec, milliseconds=rem)
                else:
                    dt=epoch_1970+timedelta(milliseconds=f)
            elif used=='unix_us':
                if is_int:
                    sec, rem=divmod(iv, 1_000_000)
                    dt=epoch_1970+timedelta(seconds=sec, microseconds=rem)
                else:
                    dt=epoch_1970+timedelta(microseconds=f)
            elif used=='unix_ns':
                if is_int:
                    sec, rem_ns=divmod(iv, 1_000_000_000)
                    dt=epoch_1970+timedelta(seconds=sec, microseconds=rem_ns//1000)
                else:
                    dt=epoch_1970+timedelta(microseconds=f/1000.0)
            elif used=='filetime':
                if is_int:
                    sec, rem_100ns=divmod(iv, 10_000_000)
                    dt=epoch_1601+timedelta(seconds=sec, microseconds=rem_100ns//10)
                else:
                    dt=epoch_1601+timedelta(microseconds=f/10.0)
            elif used=='webkit':
                if is_int:
                    sec, rem_us=divmod(iv, 1_000_000)
                    dt=epoch_1601+timedelta(seconds=sec, microseconds=rem_us)
                else:
                    dt=epoch_1601+timedelta(microseconds=f)
            elif used=='apple_2001':
                dt=epoch_2001+(timedelta(seconds=iv) if is_int else timedelta(seconds=f))
            elif used=='apple_2001_ns':
                if is_int:
                    sec, rem_ns=divmod(iv, 1_000_000_000)
                    dt=epoch_2001+timedelta(seconds=sec, microseconds=rem_ns//1000)
                else:
                    dt=epoch_2001+timedelta(microseconds=f/1000.0)
            elif used=='ole':
                dt=datetime(1899,12,30,tzinfo=timezone.utc)+timedelta(days=f)
            elif used=='hfs':
                dt=datetime(1904,1,1,tzinfo=timezone.utc)+(timedelta(seconds=iv) if is_int else timedelta(seconds=f))
            else:
                raise ValueError(f'不支持的时间单位 unit={used}')
        return dt, used

    @classmethod
    def _eval_time_calc(cls, args):
        src_tz, src_name=cls._parse_tz(args.get('from_tz') or 'UTC')
        dst_tz, dst_name=cls._parse_tz(args.get('to_tz') or 'UTC+8')
        unit=str(args.get('unit') or 'auto').strip().lower()
        dt, used=cls._parse_time_value(args['value'], unit, src_tz)
        local=dt.astimezone(dst_tz)
        epoch=dt.timestamp()
        body={
            'input': str(args['value']).strip(),
            'unit': used,
            'from_tz': src_name,
            'to_tz': dst_name,
            'utc': dt.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
            'utc_iso': dt.astimezone(timezone.utc).isoformat().replace('+00:00','Z'),
            'local': local.strftime('%Y-%m-%d %H:%M:%S'),
            'local_iso': local.isoformat(),
            'epoch_s': int(epoch),
            'epoch_ms': int(round(epoch*1000)),
            'offset': local.strftime('%z'),
        }
        if args.get('diff_with') is not None and str(args.get('diff_with')).strip():
            dw_raw=str(args['diff_with']).strip()
            if args.get('diff_unit'):
                du=str(args['diff_unit']).strip().lower()
            elif unit!='auto' and any(ch in dw_raw for ch in ('-','/',':','T',' ')):
                du='iso'
            elif unit=='iso' and re.fullmatch(r'[+-]?\d+(?:\.\d+)?', dw_raw):
                du='auto'
            else:
                du=unit
            dt2, used2=cls._parse_time_value(dw_raw, du, src_tz)
            local2=dt2.astimezone(dst_tz)
            delta=(dt2-dt).total_seconds()
            ad=abs(delta)
            days, rem=divmod(int(ad), 86400)
            hrs, rem=divmod(rem, 3600)
            mins, secs=divmod(rem, 60)
            body['diff_target']={
                'input': str(args['diff_with']).strip(),
                'unit': used2,
                'utc': dt2.astimezone(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
                'local': local2.strftime('%Y-%m-%d %H:%M:%S'),
                'epoch_s': int(dt2.timestamp()),
            }
            body['diff']={
                'seconds': round(delta, 6),
                'abs_seconds': round(ad, 6),
                'minutes': round(delta/60.0, 4),
                'hours': round(delta/3600.0, 4),
                'days': round(delta/86400.0, 6),
                'hms': f"{'-' if delta<0 else ''}{days}d {hrs:02d}:{mins:02d}:{secs:02d}",
            }
        return body

    def _call_time_calc(self,args,folder,receipt):
        receipt['args']=dict(args)
        try:
            body=self._eval_time_calc(args)
            atomic(folder/'raw.json',body)
            body_sha=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
            receipt.update(status='ok',media_id='time_calc:'+body_sha[:16],
                           content_source='time_calc',source_sha256=body_sha,
                           locator='time_calc',source_version=[],
                           source_snapshot_sha256=body_sha,snapshot_hash=body_sha,
                           complete=True,raw_ref=str(folder/'raw.json'),
                           summary=encode(body)[:1600])
        except Exception as exc:
            receipt['summary']='time_calc 失败: '+str(exc)[:360]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    @staticmethod
    def _vision_fail_key(burl, model, api_key):
        kh = hashlib.sha256(str(api_key or '').encode('utf-8')).hexdigest()[:12]
        return (str(burl or '').rstrip('/'), str(model or ''), kh)

    def _resolve_vision_endpoints(self):
        env_url=(os.environ.get('PF_VISION_BASE_URL') or '').strip().rstrip('/')
        env_model=(os.environ.get('PF_VISION_MODEL') or '').strip()
        env_key=(os.environ.get('PF_VISION_API_KEY') or '').strip()
        if env_url and env_model:
            if not env_url.lower().startswith(('http://','https://')):
                return []
            with _VISION_STATE_LOCK:
                if self._vision_fail_key(env_url, env_model, env_key) in _VISION_AUTH_FAILED:
                    return []
            return [{'base_url': env_url, 'model': env_model, 'api_key': env_key, 'provider': 'env'}]
        cfg_env=(os.environ.get('PI_MODELS_JSON') or '').strip()
        cfg_path=Path(cfg_env) if cfg_env else (Path.home()/'.pi'/'agent'/'models.json')
        if not cfg_path.is_file():
            return []
        try:
            data=json.loads(cfg_path.read_text(encoding='utf-8-sig'))
        except Exception:
            return []
        providers=data.get('providers') if isinstance(data,dict) else None
        if not isinstance(providers,dict):
            return []
        auth_map={}
        auth_path=cfg_path.with_name('auth.json')
        if auth_path.is_file():
            try:
                raw_auth=json.loads(auth_path.read_text(encoding='utf-8-sig'))
                if isinstance(raw_auth,dict):
                    auth_map={str(k).lower(): v for k, v in raw_auth.items()}
            except Exception:
                pass
        preferred_prov=str(getattr(self.runtime,'provider','') or '').strip().lower()
        preferred_model=str(getattr(self.runtime,'model','') or '').strip().lower()
        mk=str(getattr(self.runtime,'model_key','') or '').strip()
        if mk and (not preferred_prov or not preferred_model):
            sep='/' if '/' in mk else (':' if ':' in mk else '')
            if sep:
                p_part, m_part = mk.split(sep, 1)
                if not preferred_prov: preferred_prov=p_part.strip().lower()
                if not preferred_model: preferred_model=m_part.strip().lower()
        candidates=[]
        for pname, pcfg in providers.items():
            if not isinstance(pcfg,dict):
                continue
            burl=str(pcfg.get('baseUrl') or pcfg.get('base_url') or '').strip().rstrip('/')
            akey_raw=str(pcfg.get('apiKey') or pcfg.get('api_key') or '').strip()
            if akey_raw and re.fullmatch(r'[A-Z][A-Z0-9_]{2,64}', akey_raw):
                akey=os.environ.get(akey_raw,'').strip()
            else:
                akey=akey_raw
            if not akey:
                a_entry=auth_map.get(pname.lower())
                if isinstance(a_entry,dict):
                    akey=str(a_entry.get('key') or a_entry.get('access') or a_entry.get('apiKey') or a_entry.get('token') or '').strip()
                elif isinstance(a_entry,str):
                    akey=a_entry.strip()
            if not akey:
                akey=os.environ.get(re.sub(r'[^A-Za-z0-9]+', '_', pname).upper() + '_API_KEY', '').strip()
            if not burl or not burl.lower().startswith(('http://','https://')):
                continue
            for m in (pcfg.get('models') or []):
                if not isinstance(m,dict):
                    continue
                inp=m.get('input') or []
                if 'image' not in [str(x).lower() for x in inp]:
                    continue
                mid=str(m.get('id') or '').strip()
                if not mid:
                    continue
                with _VISION_STATE_LOCK:
                    if self._vision_fail_key(burl, mid, akey) in _VISION_AUTH_FAILED:
                        continue
                score=0
                if akey:
                    score+=4
                if preferred_prov and pname.lower()==preferred_prov:
                    score+=2
                if preferred_model and mid.lower()==preferred_model:
                    score+=1
                candidates.append((score, pname, {'base_url': burl, 'model': mid, 'api_key': akey, 'provider': pname}))
        candidates.sort(key=lambda x: (-x[0], x[1]))
        return [c[2] for c in candidates]

    def _resolve_vision_endpoint(self):
        eps = self._resolve_vision_endpoints()
        return eps[0] if eps else None

    @staticmethod
    def _prepare_image_for_vision(raw_bytes):
        mime='application/octet-stream'
        if raw_bytes[:3]==b'\xff\xd8\xff':
            mime='image/jpeg'
        elif raw_bytes[:8]==b'\x89PNG\r\n\x1a\n':
            mime='image/png'
        elif raw_bytes[:4]==b'RIFF' and raw_bytes[8:12]==b'WEBP':
            mime='image/webp'
        dims=None
        out_bytes=raw_bytes
        try:
            from PIL import Image
            im=Image.open(io.BytesIO(raw_bytes))
            dims=[im.width, im.height]
            needs_reencode=(mime not in ('image/png','image/jpeg') or max(im.width, im.height)>1600 or len(raw_bytes)>2*1024*1024)
            if needs_reencode:
                if max(im.width, im.height)>1600:
                    im.thumbnail((1600,1600))
                buf=io.BytesIO()
                if im.mode in ('RGBA','LA') or (im.mode=='P' and 'transparency' in im.info):
                    im.convert('RGBA').save(buf, format='PNG', optimize=True)
                    mime='image/png'
                else:
                    im.convert('RGB').save(buf, format='JPEG', quality=88)
                    mime='image/jpeg'
                out_bytes=buf.getvalue()
        except Exception:
            pass
        return out_bytes, mime, dims

    def _call_vision_api(self, endpoint, img_bytes, mime, question):
        b64=base64.b64encode(img_bytes).decode('ascii')
        prompt=(
            '请严格、客观地读取这张数字取证图片中的所有可见信息（文字、数字、代码、时间戳、路径、IP、金额、表格、按钮状态等）。'
            '逐字准确转写关键字段，禁止臆测或脑补看不清的字符；若某处模糊请明确标注[模糊]。'
        )
        if question:
            prompt+=f'\n重点回答以下取证观察目标：{question}'
        payload={
            'model': endpoint['model'],
            'messages': [{
                'role': 'user',
                'content': [
                    {'type': 'text', 'text': prompt},
                    {'type': 'image_url', 'image_url': {'url': f'data:{mime};base64,{b64}'}},
                ],
            }],
            'temperature': 0.0,
            'max_tokens': 1024,
        }
        burl=str(endpoint.get('base_url') or '').strip().rstrip('/')
        if not burl.lower().startswith(('http://','https://')):
            raise ValueError('视觉端点 URL 必须为 http:// 或 https://')
        url=burl if burl.endswith('/chat/completions') else (burl+'/chat/completions')
        headers={'Content-Type': 'application/json'}
        if endpoint.get('api_key'):
            headers['Authorization']='Bearer '+endpoint['api_key']
        req=urllib.request.Request(url, data=json.dumps(payload).encode('utf-8'), headers=headers, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                body=json.loads(resp.read().decode('utf-8','replace'))
        except urllib.error.HTTPError as he:
            if he.code in (401, 403):
                with _VISION_STATE_LOCK:
                    _VISION_AUTH_FAILED.add(self._vision_fail_key(burl, endpoint.get('model'), endpoint.get('api_key')))
            raise
        msg=((body.get('choices') or [{}])[0].get('message') or {})
        raw_content=msg.get('content')
        if isinstance(raw_content, list):
            text='\n'.join(str(p.get('text') or '').strip() for p in raw_content if isinstance(p,dict) and p.get('text')).strip()
        else:
            text=str(raw_content or '').strip()
        if not text:
            text=str(msg.get('reasoning_content') or '').strip()
        if not text:
            raise ValueError('视觉模型返回空内容')
        return text

    @staticmethod
    def _fallback_rapidocr(img_bytes):
        global _RAPIDOCR_INST
        from rapidocr_onnxruntime import RapidOCR
        import numpy as np
        from PIL import Image, ImageOps
        im=Image.open(io.BytesIO(img_bytes)).convert('RGB')
        with _RAPIDOCR_LOCK:
            if _RAPIDOCR_INST is None:
                _RAPIDOCR_INST=RapidOCR()
            res, _=_RAPIDOCR_INST(np.array(im))
        lines=[item[1] for item in (res or []) if isinstance(item,(list,tuple)) and len(item)>=2 and str(item[1]).strip()]
        if len(lines) < 3 and max(im.width, im.height) <= 2200:
            try:
                up = ImageOps.autocontrast(im.resize((im.width * 2, im.height * 2)))
                with _RAPIDOCR_LOCK:
                    res2, _ = _RAPIDOCR_INST(np.array(up))
                seen = set(lines)
                for item in (res2 or []):
                    if isinstance(item, (list, tuple)) and len(item) >= 2:
                        t = str(item[1]).strip()
                        if t and t not in seen:
                            seen.add(t)
                            lines.append(t)
            except Exception:
                pass
        return lines

    @staticmethod
    def _diagnose_image_bytes(raw_bytes: bytes) -> tuple[str, bool]:
        """Generic zero-dependency image header / CRC32 / truncation self-diagnostics.
        Returns (diagnostic_message, is_confirmed_non_image)."""
        n = len(raw_bytes or b'')
        if n < 8:
            return f'文件过短({n}B)，不是有效图像', True
        head = raw_bytes[:16]
        # 1. Disguised non-image container / binary magic
        non_img_magics = (
            (b'PK\x03\x04', 'ZIP/DOCX/APK 归档(504B0304)'),
            (b'PK\x05\x06', '空 ZIP 归档(504B0506)'),
            (b'Rar!\x1a\x07', 'RAR 压缩包'),
            (b'7z\xbc\xaf\x27\x1c', '7z 压缩包'),
            (b'%PDF-', 'PDF 文档'),
            (b'SQLite format 3\x00', 'SQLite 数据库'),
            (b'\x7fELF', 'ELF 可执行文件'),
            (b'\x1f\x8b', 'GZIP 压缩流'),
        )
        for sig, label in non_img_magics:
            if raw_bytes.startswith(sig):
                return f'文件魔数实为 {label}，并非图像文件（请按真实格式解析）', True
        if raw_bytes[:2] == b'MZ' and n >= 64:
            return '文件魔数实为 PE/MZ 可执行文件，并非图像文件', True

        notes: list[str] = []
        # 2. PNG structural + IHDR CRC32 + chunk truncation / trailing data check
        if raw_bytes.startswith(b'\x89PNG\r\n\x1a\n'):
            if n < 33:
                return f'PNG 文件截断(仅 {n}B，不足完整 IHDR 块)', False
            ihdr_len = struct.unpack('>I', raw_bytes[8:12])[0]
            ihdr_type = raw_bytes[12:16]
            if ihdr_type != b'IHDR' or ihdr_len != 13:
                notes.append(f'PNG 首块异常(type={ihdr_type!r}, len={ihdr_len})')
            else:
                w, h = struct.unpack('>II', raw_bytes[16:24])
                stored_crc = struct.unpack('>I', raw_bytes[29:33])[0]
                calc_crc = zlib.crc32(raw_bytes[12:29]) & 0xFFFFFFFF
                if stored_crc != calc_crc or w == 0 or h == 0:
                    notes.append(
                        f'PNG IHDR CRC32 校验失败(存储=0x{stored_crc:08x}, 计算=0x{calc_crc:08x}, 声明尺寸={w}x{h})：'
                        '宽高或头字段可能被篡改，请优先用 run_adapter(adapter="png_repair") 或基于 IHDR CRC32 反算真实宽高后再看图'
                    )
            pos = 8
            seen_iend = False
            iend_end = -1
            truncated_chunk = ''
            chunks = 0
            while pos + 12 <= n and chunks < 512:
                clen = struct.unpack('>I', raw_bytes[pos:pos + 4])[0]
                ctype = raw_bytes[pos + 4:pos + 8]
                cend = pos + 12 + clen
                if cend > n:
                    truncated_chunk = ctype.decode('ascii', errors='replace')
                    break
                if ctype == b'IEND':
                    seen_iend = True
                    iend_end = cend
                    break
                pos = cend
                chunks += 1
            if truncated_chunk:
                notes.append(f'PNG {truncated_chunk} 块截断(超出文件长度 {n}B)，图像可能损坏，可尝试 png_repair 或脚本修复')
            elif not seen_iend:
                notes.append('PNG 缺失 IEND 结束块，文件可能截断，可尝试 png_repair 修复')
            elif iend_end < n:
                trailing = n - iend_end
                if trailing > 0:
                    notes.append(f'PNG IEND 后存在 {trailing}B 附加数据(前8B={raw_bytes[iend_end:iend_end + 8].hex()})，可能隐藏附加文件/隐写')
            return '；'.join(notes), False

        # 3. JPEG EOI truncation / trailing data check
        if raw_bytes.startswith(b'\xff\xd8\xff'):
            eoi = raw_bytes.rfind(b'\xff\xd9')
            if eoi < 0:
                notes.append('JPEG 缺失尾部标记 FFD9(EOI)，图像可能截断')
            else:
                trailing = n - (eoi + 2)
                if trailing > 16:
                    notes.append(f'JPEG EOI(FFD9) 后存在 {trailing}B 附加数据(前8B={raw_bytes[eoi + 2:eoi + 10].hex()})，可能隐藏附加文件/隐写')
            return '；'.join(notes), False

        # 4. Other known image magics (no anomaly) vs unknown magic
        if (raw_bytes.startswith((b'GIF87a', b'GIF89a', b'BM', b'II*\x00', b'MM\x00*'))
                or (raw_bytes[:4] == b'RIFF' and raw_bytes[8:12] == b'WEBP')):
            return '', False
        return f'未识别的图像魔数(前12B={head[:12].hex()})，文件可能已损坏、加密或非图像格式', False

    def _call_view_image(self,args,folder,receipt,qid):
        receipt['args']=dict(args)
        question=str(args.get('question') or '').strip()
        max_img_bytes=16*1024*1024
        try:
            if args.get('file'):
                mid=args['file']
                row=self.bridge.raw_item(mid)
                if self.bridge.stageable(mid):
                    entry=self.bridge.extract(mid)
                    raw_bytes=(Path(entry['dir'])/entry['material_name']).read_bytes()
                    source_sha=entry.get('source_hash') or entry.get('sha256') or ''
                else:
                    orig=self.bridge.original_path(mid)
                    with open(orig,'rb') as fh:
                        raw_bytes=fh.read(max_img_bytes+1)
                    source_sha=row.get('source_hash') or self.bridge.fingerprint(mid)
                locator=row.get('path') or mid
                content_source=row.get('source') or ''
                media_id=mid
            elif isinstance(args.get('lc_file'),dict):
                mid=args['lc_file']['file'];ip=args['lc_file']['path']
                row=self.bridge.raw_item(mid)
                mounted=self.bridge.lc_mounted_path(mid,ip) if hasattr(self.bridge,'lc_mounted_path') else None
                if mounted is not None and mounted.is_file():
                    with open(mounted,'rb') as fh:
                        raw_bytes=fh.read(max_img_bytes+1)
                else:
                    raw_bytes=self.bridge.lc_read(mid,ip,max_bytes=max_img_bytes+1)
                locator=ip
                content_source=row.get('source') or ''
                source_sha=row.get('source_hash') or self.bridge.fingerprint(mid)
                media_id=mid
            else:
                if not qid or not hasattr(self.runtime,'session_scratch_dir'):
                    raise ValueError('scratch_path 仅在会话上下文内可用')
                scratch_root=Path(self.runtime.session_scratch_dir(qid, self.role)).resolve()
                sp=str(args.get('scratch_path') or '').replace('\\','/').strip()
                if sp.startswith('scratch/'):
                    sp=sp[len('scratch/'):]
                target=(scratch_root/sp).resolve()
                if not target.is_relative_to(scratch_root):
                    raise ValueError('scratch_path 越出当前角色沙箱目录')
                if not target.is_file():
                    raise ValueError(f'scratch 内图片不存在: {sp}')
                with open(target,'rb') as fh:
                    raw_bytes=fh.read(max_img_bytes+1)
                locator='scratch/'+sp
                content_source='scratch:'+self.role
                source_sha=hashlib.sha256(raw_bytes).hexdigest()
                media_id='scratch:'+source_sha[:16]
            if not raw_bytes:
                raise ValueError('图片文件为空')
            if len(raw_bytes)>max_img_bytes:
                raise ValueError(f'图片超过 {max_img_bytes//1048576} MiB 上限')
            img_sha=hashlib.sha256(raw_bytes).hexdigest()
            header_diag, is_non_image = self._diagnose_image_bytes(raw_bytes)
            send_bytes, mime, dims=self._prepare_image_for_vision(raw_bytes)
            if is_non_image and dims is None:
                raise ValueError(f'文件并非有效图像；文件头诊断：{header_diag}')
            endpoints=self._resolve_vision_endpoints()
            endpoint=endpoints[0] if endpoints else None
            mode='vision'
            answer_text=''
            ocr_lines=[]
            vision_err=''
            if endpoints:
                for cand_ep in endpoints[:2]:
                    try:
                        answer_text=self._call_vision_api(cand_ep, send_bytes, mime, question)
                        endpoint=cand_ep
                        vision_err=''
                        break
                    except Exception as vexc:
                        vision_err=f'{type(vexc).__name__}: {str(vexc)[:240]}'
            else:
                vision_err='no vision-capable endpoint configured'
            if not answer_text:
                mode='ocr_fallback'
                try:
                    ocr_lines=self._fallback_rapidocr(raw_bytes)
                    answer_text='\n'.join(ocr_lines) if ocr_lines else '(OCR 未检出清晰文字)'
                except Exception as oexc:
                    diag_suffix = f'；文件头诊断：{header_diag}' if header_diag else ''
                    raise ValueError(f'视觉调用失败({vision_err}) 且 RapidOCR 回退失败({oexc}){diag_suffix}')
            body={
                'mode': mode,
                'provider': (endpoint or {}).get('provider','') if mode=='vision' else 'rapidocr',
                'model': (endpoint or {}).get('model','') if mode=='vision' else 'RapidOCR',
                'locator': locator,
                'image_sha256': img_sha,
                'image_bytes': len(raw_bytes),
                'dimensions': dims,
                'question': question,
                'visual_text': answer_text,
                'ocr_lines': ocr_lines[:100] if ocr_lines else [],
                'vision_error': vision_err,
            }
            if header_diag:
                body['header_diagnostic'] = header_diag
            atomic(folder/'raw.json',body)
            summary_obj={
                'mode': mode,
                'locator': locator,
                'dimensions': dims,
                'visual_text': answer_text[:2800],
            }
            if header_diag:
                summary_obj['header_diagnostic'] = header_diag
            if vision_err and mode!='vision':
                summary_obj['vision_error']=vision_err
            receipt.update(status='ok',media_id=media_id,content_source=content_source,
                           source_sha256=source_sha,locator=locator,
                           source_version=[media_id],source_snapshot_sha256=img_sha,
                           snapshot_hash=img_sha,complete=True,
                           raw_ref=str(folder/'raw.json'),
                           summary=json.dumps(summary_obj,ensure_ascii=False,separators=(',',':'))[:3200])
        except Exception as exc:
            receipt['summary']='view_image 失败: '+str(exc)[:600]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _call_bg_job(self,args,folder,receipt,allowed,qid=None):
        receipt['args']=dict(args)
        try:
            mgr=getattr(self.runtime,'async_jobs',None)
            if mgr is None:
                from pf_async_jobs import AsyncJobManager
                mgr=AsyncJobManager()
                self.runtime.async_jobs=mgr
            action=args.get('action','status')
            sdir=self.runtime.session_scratch_dir(qid,self.role) if (qid and hasattr(self.runtime,'session_scratch_dir')) else (folder/'scratch')
            sdir=Path(sdir);sdir.mkdir(parents=True,exist_ok=True)
            rec_b=self.runtime.sessions.binding(qid,self.role) if (qid and getattr(self.runtime,'sessions',None)) else None
            blk=str((getattr(rec_b,'root_block_id',None) or getattr(rec_b,'block_id',None) or '') if rec_b else '')
            if action=='start':
                allowed_srcs={self.bridge.raw_item(x).get('source') for x in allowed if x in self.bridge._sources}
                ro=[]
                for x in sorted(allowed):
                    if x not in self.bridge._sources or self.bridge.is_image(x):
                        continue
                    try:
                        rx=self.bridge.raw_item(x);op=self.bridge.original_path(x)
                        if op and Path(op).is_file():
                            ro.append({'id':x,'source':rx.get('source'),'path':rx.get('path'),'original_path':str(Path(op).resolve())})
                    except Exception:
                        continue
                m_roots=self.bridge.mounted_roots_view(allowed_srcs) if hasattr(self.bridge,'mounted_roots_view') else {}
                pre_all=getattr(self.runtime,'prestudy',None) or {}
                manifest={'readonly_files':ro,'mounted_roots':m_roots,
                          'prestudy':{k:v for k,v in pre_all.items() if k in allowed_srcs},
                          'meta_dir':str(Path(self.runtime.meta_dir).resolve()) if getattr(self.runtime,'meta_dir',None) else ''}
                kind='python' if isinstance(args.get('code'),str) and args['code'].strip() else 'command'
                src=args['code'] if kind=='python' else args['command']
                doc=mgr.start(qid=str(qid or ''),block_id=blk,scratch_dir=sdir,kind=kind,source=src,
                              label=str(args.get('label') or ''),timeout=int(args.get('timeout') or 300),
                              manifest=manifest,meta_dir=getattr(self.runtime,'meta_dir',None),
                              vc_mount_log=getattr(self.runtime,'vc_mount_log',None))
            elif action=='wait':
                doc=mgr.wait(str(args['job_id']),wait_s=float(args.get('wait_s') or 15.0))
            elif action=='cancel':
                doc=mgr.cancel(str(args['job_id']))
            else:
                doc=mgr.status(job_id=args.get('job_id'),block_id=blk or None)
            raw=encode(doc)
            atomic(folder/'raw.json',doc)
            sha=hashlib.sha256(raw.encode('utf-8') if isinstance(raw,str) else raw).hexdigest()
            summary=json.dumps(doc,ensure_ascii=False,separators=(',',':'),allow_nan=False)[:2600]
            receipt.update(status='ok',media_id='bg_job:'+sha[:16],content_source='bg_job',
                           locator=f'bg_job:{action}',source_sha256=sha,
                           source_snapshot_sha256=sha,snapshot_hash=sha,complete=True,
                           summary=summary,raw_ref=str(folder/'raw.json'))
        except Exception as exc:
            receipt['summary']='bg_job failed: '+str(exc)[:300]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((Path(receipt['raw_ref'])).read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _call_exec(self,tool,args,folder,receipt,allowed,qid=None):
        # Mirror authorize(): images are never staged as raw files; their
        # contents travel through lc_files instead.
        allowed_files=[x for x in sorted(allowed) if self.bridge.stageable(x)]
        raw_files=args.get('files')
        files=sorted(dict.fromkeys(x for x in (allowed_files if raw_files is None else raw_files)
                                   if isinstance(x,str) and not self.bridge.is_image(x) and self.bridge.stageable(x)))
        norm=dict(args,files=files);receipt['args']=norm
        work=folder/'work';work.mkdir(mode=0o700,parents=True,exist_ok=True)
        try:
            source=args.get('code') if tool=='run_python' else args.get('command')
            scratch_dir=self.runtime.session_scratch_dir(qid,self.role) if (qid and hasattr(self.runtime,'session_scratch_dir')) else None
            allowed_srcs={self.bridge.raw_item(x).get('source') for x in allowed if x in self.bridge._sources}
            mounted_roots=self.bridge.mounted_roots_view(allowed_srcs) if hasattr(self.bridge,'mounted_roots_view') else {}
            image_indexes=self.bridge.image_indexes_view(allowed_srcs) if hasattr(self.bridge,'image_indexes_view') else {}
            readonly_files=[]
            staged_set=set(files)
            for x in sorted(allowed):
                if x not in self.bridge._sources or self.bridge.is_image(x) or x in staged_set:
                    continue
                try:
                    row_x=self.bridge.raw_item(x)
                    orig_p=self.bridge.original_path(x)
                    if orig_p and Path(orig_p).is_file():
                        readonly_files.append({
                            'id': x,
                            'source': row_x.get('source'),
                            'path': row_x.get('path'),
                            'original_path': str(Path(orig_p).resolve()),
                            'size': row_x.get('size'),
                            'source_hash': row_x.get('source_hash') or self.bridge.fingerprint(x),
                        })
                except Exception:
                    continue
            meta_dir=getattr(self.runtime,'meta_dir',None)
            prestudy_all=getattr(self.runtime,'prestudy',None) or {}
            prestudy_scoped={k:v for k,v in prestudy_all.items() if k in allowed_srcs} if prestudy_all else None
            result=pf_exec.execute(self.bridge,files,work,kind='python' if tool=='run_python' else 'command',
                                   code=source,timeout=args.get('timeout',pf_exec.DEFAULT_TIMEOUT),
                                   check=self.runtime.cancelled,lc_inputs=args.get('lc_files') or [],
                                   alias_flat=True,scratch_dir=scratch_dir,
                                   mounted_roots=mounted_roots,meta_dir=meta_dir,
                                   readonly_files=readonly_files,
                                   image_indexes=image_indexes,
                                   prestudy=prestudy_scoped,
                                   vc_mount_log=getattr(self.runtime,'vc_mount_log',None))
            if scratch_dir:
                self._ensure_scratch_writable(scratch_dir)
            doc=dict(stdout=result['stdout'],stderr=result['stderr'],exit_code=result['exit_code'],
                     timed_out=result['timed_out'],duration_s=result['duration_s'],result=result['result'],
                     result_origin=result['result_origin'],result_sha256=result['result_sha256'],
                     outputs=result['outputs'],inputs=result['inputs'],isolation=result.get('isolation','workdir'),
                     workdir=str(work),stdout_truncated=result['stdout_truncated'],stderr_truncated=result['stderr_truncated'])
            if result.get('scratch_dir'):
                doc['scratch_dir']=result['scratch_dir']
                doc['scratch_before']=result.get('scratch_before') or []
                doc['scratch_after']=result.get('scratch_after') or []
            if mounted_roots:
                doc['mounted_roots']=mounted_roots
            if image_indexes:
                doc['image_indexes']=image_indexes
            if prestudy_scoped:
                doc['prestudy']=prestudy_scoped
            if readonly_files:
                doc['readonly_files']=readonly_files
            if meta_dir is not None:
                doc['meta_dir']=str(Path(meta_dir).resolve())
            lc_inputs=[{'id':x['id'],'source':x.get('source'),'lc_path':x.get('lc_path'),'sha256':x.get('sha256'),'size':x.get('size')}
                       for x in result['inputs'] if x.get('lc')]
            if lc_inputs:doc['lc_inputs']=lc_inputs
            atomic(folder/'raw.json',doc)
            atomic(folder/('source.json' if tool=='run_python' else 'command.json'),
                   {'code':source} if tool=='run_python' else {'command':source})
            inputs=result['inputs']
            prov_items=inputs if inputs else readonly_files
            digest=__import__('pf_store').digest(sorted((x['id'],x.get('source_hash') or '') for x in prov_items))
            snapshot=__import__('pf_store').digest(sorted((x['id'],x.get('sha256') or x.get('source_hash') or '') for x in prov_items))
            code_sha=hashlib.sha256(source.encode('utf-8')).hexdigest()
            status='ok' if result['exit_code']==0 and not result['timed_out'] and result['result'] is not None else 'error'
            # Preserve result/stdout/stderr first in summary order (never use
            # sort_keys=True here, or a large inputs list crowds out result/stdout
            # under prompt truncation). Keep stderr tail so Python tracebacks show
            # the actual exception line.
            res_preview=result['result']
            try:
                res_json=json.dumps(res_preview,ensure_ascii=False,separators=(',',':'),allow_nan=False)
                if len(res_json)>1200:
                    res_preview={'_truncated':True,'preview':res_json[:1100]}
            except (TypeError,ValueError):
                res_preview=str(res_preview)[:800]
            stderr_text=result['stderr'] or ''
            if len(stderr_text)>500:
                stderr_text='...'+stderr_text[-497:]
            stdout_text=result['stdout'] or ''
            if len(stdout_text)>1500:
                stdout_text=stdout_text[:1500]+'...'
            summary_obj={'exit_code':result['exit_code'],'result':res_preview,
                         'stdout':stdout_text,'stderr':stderr_text,
                         'outputs':[{'path':o['path'],'size':o['size']} for o in result['outputs'][:8]],
                         'inputs_total':len(inputs),
                         'inputs':[x['staged'] for x in inputs[:10]]}
            summary_str=json.dumps(summary_obj,ensure_ascii=False,separators=(',',':'),allow_nan=False)[:3000]
            receipt.update(status=status,media_id='exec:'+digest[:20],
                           content_source=','.join(sorted({str(x.get('source')) for x in prov_items if x.get('source')})),
                           source_sha256=digest,locator='exec',source_version=[x.get('id') for x in prov_items if x.get('id')],
                           source_snapshot_sha256=snapshot,snapshot_hash=snapshot,code_sha256=code_sha,
                           result_sha256=result['result_sha256'],output_ref=str(folder/'raw.json'),complete=True,
                           lc_inputs=lc_inputs,
                           summary=summary_str)
            if status=='error' and not receipt['summary']:
                receipt['summary']='执行失败: '+str(result['stderr'])[:400]
            receipt['raw_ref']=str(folder/'raw.json');receipt['execution_sha256']=code_sha
        except Exception as exc:
            receipt['summary']='执行不可用: '+str(exc)[:300]
            atomic(folder/'raw.json',receipt)
            receipt['raw_ref']=str(folder/'raw.json')
        receipt['sha256']=hashlib.sha256((folder/'raw.json').read_bytes()).hexdigest()
        atomic(folder/'receipt.json',receipt)
        return receipt

    def _receipt_folder(self,receipt):
        raw_ref=receipt.get('raw_ref') if isinstance(receipt,dict) else None
        if not isinstance(raw_ref,str):return None
        raw=Path(raw_ref)
        if not raw.is_absolute() or raw.name not in ('raw.json','raw.bin'):return None
        folder=raw.parent;cid=receipt.get('call_id','')
        if folder.name!=cid or folder.parent.name!=self.role or folder.parent.parent.name!='content-io':
            return None
        try:
            folder.resolve().relative_to(Path(self.base).resolve())
        except (OSError,ValueError):
            # Legacy receipts may live in an older run directory; still allow
            # if they are under the runtime root.
            try:
                folder.resolve().relative_to(Path(self.runtime.root).resolve())
            except (OSError,ValueError):return None
        return folder

    @staticmethod
    def _ensure_scratch_writable(scratch_dir):
        """Clear Windows read-only bit on files copied from read-only lc-mount into scratch/."""
        if not scratch_dir:
            return
        import stat
        root = Path(scratch_dir)
        if not root.is_dir():
            return
        try:
            for dirpath, _dirnames, filenames in os.walk(root):
                for fn in filenames:
                    p = os.path.join(dirpath, fn)
                    try:
                        if os.path.islink(p):
                            continue
                        st = os.stat(p)
                        if not (st.st_mode & stat.S_IWRITE):
                            os.chmod(p, st.st_mode | stat.S_IWRITE)
                    except OSError:
                        pass
        except OSError:
            pass

    def _replay_exec(self,receipt):
        try:
            saved=json.loads(Path(receipt['raw_ref']).read_bytes())
            args=receipt.get('args') or {};files=sorted(args.get('files') or [])
            saved_inputs=saved.get('inputs',[])
            expected={x['id']:x.get('source_hash') for x in saved_inputs if not x.get('lc')}
            if sorted(expected)!=files:return False
            for mid in files:
                e=self.bridge.extract(mid,fresh=True)
                if e.get('source_hash')!=expected.get(mid):return False
            lc_saved=[x for x in saved_inputs if x.get('lc')]
            for x in lc_saved:
                raw_id=str(x.get('id',''))
                parts=raw_id.split(':',2)
                if len(parts)!=3 or parts[0]!='lc':return False
                mid=parts[1];path=parts[2]
                if path!=x.get('lc_path'):return False
                if hasattr(self.bridge,'lc_extract_cached'):
                    _, _, sha=self.bridge.lc_extract_cached(mid,path,max_bytes=pf_exec.MAX_INPUT_BYTES)
                    if sha!=x.get('sha256'):return False
                else:
                    data=self.bridge.lc_read(mid,path,max_bytes=max(1,int(x.get('size') or 0)))
                    if hashlib.sha256(data).hexdigest()!=x.get('sha256'):return False
            folder=self._receipt_folder(receipt)
            if folder is None:return False
            work=folder/('replay-'+uuid.uuid4().hex[:8])
            source=args.get('code') if receipt['tool']=='run_python' else args.get('command')
            scratch_dir=saved.get('scratch_dir') if isinstance(saved.get('scratch_dir'),str) and Path(saved['scratch_dir']).is_dir() else None
            if scratch_dir:
                self._ensure_scratch_writable(scratch_dir)
            mounted_roots=None
            saved_mr=saved.get('mounted_roots') if isinstance(saved.get('mounted_roots'),dict) else None
            if saved_mr:
                # Ensure Dokan read-only mounts are initialized before cross-run replay
                # (saved_mr keys are source names in _lc_sources, not content IDs).
                lc_map = getattr(self.bridge, '_lc_sources', {}) or {}
                for src_name in saved_mr:
                    lc_obj = lc_map.get(src_name)
                    if lc_obj is not None and hasattr(lc_obj, '_ensure_mounts'):
                        try:
                            lc_obj._ensure_mounts()
                        except Exception:
                            pass
                if hasattr(self.bridge,'mounted_roots_view'):
                    mounted_roots=self.bridge.mounted_roots_view(set(saved_mr.keys()))
                if not mounted_roots:
                    mounted_roots={k:v for k,v in saved_mr.items() if isinstance(v,dict)}
            readonly_files=saved.get('readonly_files') if isinstance(saved.get('readonly_files'),list) else None
            if readonly_files:
                for rf in readonly_files:
                    mid_r=rf.get('id') if isinstance(rf,dict) else None
                    if not mid_r or mid_r not in self.bridge._sources:
                        return False
                    orig_p = rf.get('original_path')
                    if isinstance(orig_p, str) and orig_p:
                        p_obj = Path(orig_p)
                        if not p_obj.is_file():
                            return False
                        if rf.get('size') is not None and p_obj.stat().st_size != int(rf['size']):
                            return False
                    cur_h=self.bridge.raw_item(mid_r).get('source_hash') or self.bridge.fingerprint(mid_r)
                    if rf.get('source_hash') and cur_h!=rf.get('source_hash'):
                        return False
            meta_dir=getattr(self.runtime,'meta_dir',None)
            if meta_dir is None and isinstance(saved.get('meta_dir'),str) and Path(saved['meta_dir']).is_dir():
                meta_dir=Path(saved['meta_dir'])
            image_indexes=None
            saved_idx=saved.get('image_indexes') if isinstance(saved.get('image_indexes'),dict) else None
            if saved_idx:
                if all(isinstance(v, str) and Path(v).is_file() for v in saved_idx.values()):
                    image_indexes=saved_idx
                elif hasattr(self.bridge,'image_indexes_view'):
                    image_indexes=self.bridge.image_indexes_view(set(saved_idx.keys())) or None
            prestudy_saved=saved.get('prestudy') if isinstance(saved.get('prestudy'),dict) else None
            if prestudy_saved is None and getattr(self.runtime,'prestudy',None):
                prestudy_saved=getattr(self.runtime,'prestudy',None)
            result=pf_exec.execute(self.bridge,files,work,kind='python' if receipt['tool']=='run_python' else 'command',
                                   code=source,timeout=args.get('timeout',pf_exec.DEFAULT_TIMEOUT),
                                   check=self.runtime.cancelled,fresh=True,lc_inputs=args.get('lc_files') or [],
                                   alias_flat=True,scratch_dir=scratch_dir,
                                   mounted_roots=mounted_roots,meta_dir=meta_dir,
                                   readonly_files=readonly_files,
                                   image_indexes=image_indexes,
                                   prestudy=prestudy_saved,
                                   vc_mount_log=getattr(self.runtime,'vc_mount_log',None))
            return (result.get('exit_code')==saved.get('exit_code') and
                    result.get('result_sha256')==saved.get('result_sha256') and
                    result.get('timed_out')==saved.get('timed_out'))
        except (OSError,ValueError,KeyError,TypeError,pf_exec.ExecError):return False

    def replay(self,receipt):
        if not self.valid(receipt) or receipt.get('status') not in ('ok','empty'):return False
        try:
            if receipt.get('tool')=='read_ref':
                return True
            if receipt.get('tool')=='time_calc':
                saved=json.loads(Path(receipt['raw_ref']).read_bytes())
                return self._eval_time_calc(receipt.get('args') or {})==saved
            if receipt.get('tool')=='view_image':
                return self.sources_intact(receipt)
            if receipt.get('tool')=='bg_job':
                return True
            if receipt.get('tool') in ('run_python','run_command'):
                return self._replay_exec(receipt)
            if receipt.get('tool')=='lc_list':
                return self.sources_intact(receipt)
            if receipt.get('tool')=='lc_analyze':
                # Auxiliary read-only LC 1.7 CLI searches/analyzers (e.g. parallel grep/find/timeline)
                # are not guaranteed byte-identical across re-runs; verify receipt + image source integrity
                # instead of rejecting verified answers as stale_evidence.
                return self.sources_intact(receipt)
            if receipt.get('tool')=='lc_path':
                args=receipt.get('args') or {};path=args.get('path')
                if self._lc_listing_path(path):
                    return self.sources_intact(receipt)
                data=self.bridge.lc_read(receipt['media_id'],path,args.get('max_bytes',1024*1024))
                return hashlib.sha256(data).hexdigest()==receipt.get('lc_sha256')
            if receipt['tool']=='probe_format':
                saved=json.loads(Path(receipt['raw_ref']).read_bytes())
                return saved.get('probe')==_fresh_probe(self,receipt)['probe']
            if receipt['tool']=='run_adapter':
                return self._replay_adapter(receipt)
            mid=receipt['media_id']; e=self.bridge.extract(mid,fresh=True)
            if e.get('source_hash')!=receipt.get('source_sha256'):return False
            self.bridge._items[mid]=e
            if receipt['tool']=='describe_content':
                saved=json.loads(Path(receipt['raw_ref']).read_bytes())
                return (saved.get('kind')==e.get('kind') and saved.get('path')==e.get('path')
                        and saved.get('source')==e.get('source') and saved.get('tables')==(e.get('tables') or [])
                        and saved.get('size')==e.get('length')
                        and saved.get('artifact_kind')==e.get('artifact_kind')
                        and saved.get('format_feedback')==((e.get('derivation') or {}).get('format_feedback') or ''))
            if receipt['tool']=='analyze_script':
                table=receipt['args']['table'];expression=receipt['args']['expression']
                snap=self.bridge.open_sqlite(mid,table)
                cols=[c['name'] for c in snap['schema']['columns']]
                rows=[{c:r.get(c) for c in cols} for r in snap['rows']]
                result,stats=pf_script.execute(expression,rows,cols,check=self.runtime.cancelled)
                doc=dict(result=result,stats=stats);raw=encode(doc).encode()
                return (hashlib.sha256(raw).hexdigest()==receipt.get('output_sha256')
                        and hashlib.sha256(expression.encode()).hexdigest()==receipt.get('code_sha256')
                        and json.loads(Path(receipt['raw_ref']).read_bytes())==doc)
            if receipt['tool']=='query_table':
                folder=self._receipt_folder(receipt)
                if folder is None:return False
                p=_validate_plan(receipt['args']['plan'])
                ws,actual,snap=self._run_plan(e,receipt['args']['table'],p,folder/'replay')
                return actual.get('items_sha256')==receipt.get('items_sha256') and actual.get('code_sha256')==receipt.get('code_sha256') and actual.get('status')==receipt.get('status')
            if receipt['tool']=='read_table':
                snap=self.bridge.studies.open_snapshot(self.bridge.extract(receipt['media_id'])['id'],receipt['args']['table'],limit_rows=100000,limit_bytes=8*1024**2)
                a=receipt['args'];start=a.get('start',1);lim=a.get('limit',20)
                return snap['rows'][start-1:start-1+lim]==json.loads(Path(receipt['raw_ref']).read_bytes())['rows']
            if receipt['tool']=='read_content':
                rows=json.loads(Path(receipt['raw_ref']).read_bytes())['rows'];a=receipt['args'];start=a.get('start',1);lim=a.get('limit',20)
                fresh=self.bridge.read_rows(receipt['media_id'],None)[start-1:start-1+lim]
                if receipt['locator'].lower().endswith(('.json','.jsonl','.ndjson','.csv')):
                    if rows == fresh:
                        return True
                    if all(isinstance(r, dict) for r in fresh) and fresh:
                        cols = list(dict.fromkeys(k for r in fresh[:30] for k in r))
                        shaped = [{c: r.get(c) for c in cols} for r in fresh]
                        return rows == shaped
                    return False
                return rows==[r.get('value','') for r in fresh] if not all(isinstance(r,dict) for r in rows) else rows==fresh
        except (OSError,ValueError,KeyError,TypeError,WorkbenchError):return False
        return False

    def sources_intact(self,receipt):
        """Fast integrity check of on-disk source hashes without re-executing scripts."""
        if not self.valid(receipt):return False
        if receipt.get('status') not in ('ok','empty'):return True
        tool=receipt.get('tool')
        try:
            if tool in ('read_ref','run_adapter','time_calc','bg_job'):
                return True
            if tool=='view_image':
                args=receipt.get('args') or {}
                if args.get('file'):
                    mid=args['file']
                    if mid not in self.bridge._sources or self.bridge.is_image(mid):
                        return False
                    if self.bridge.stageable(mid):
                        e=self.bridge.extract(mid,fresh=True)
                        cur_sha=e.get('source_hash')
                    else:
                        row=self.bridge.raw_item(mid)
                        cur_sha=row.get('source_hash') or self.bridge.fingerprint(mid)
                    if receipt.get('source_sha256') and cur_sha and cur_sha!=receipt.get('source_sha256'):
                        return False
                elif isinstance(args.get('lc_file'),dict):
                    mid=args['lc_file'].get('file')
                    row=self.bridge._sources.get(mid)
                    if not row:return False
                    lc=self.bridge._lc_sources.get(row.get('source'))
                    if lc is None:return False
                    st=Path(lc.image).stat()
                    cur_ver=__import__('pf_store').digest(['lc',row.get('source'),str(Path(lc.image).resolve()),st.st_size,st.st_mtime_ns])
                    expected_ver=receipt.get('source_sha256') or row.get('source_hash')
                    if expected_ver and cur_ver!=expected_ver:return False
                elif args.get('scratch_path'):
                    qid_r = receipt.get('qid')
                    if qid_r and hasattr(self.runtime, 'session_scratch_dir'):
                        sroot = Path(self.runtime.session_scratch_dir(qid_r, self.role)).resolve()
                        sp = str(args.get('scratch_path') or '').replace('\\', '/').strip()
                        if sp.startswith('scratch/'):
                            sp = sp[len('scratch/'):]
                        tpath = (sroot / sp).resolve()
                        if not tpath.is_relative_to(sroot) or not tpath.is_file():
                            return False
                        if receipt.get('source_sha256'):
                            if hashlib.sha256(tpath.read_bytes()).hexdigest() != receipt['source_sha256']:
                                return False
                return True
            if tool in ('run_python','run_command'):
                saved=json.loads(Path(receipt['raw_ref']).read_bytes())
                args=receipt.get('args') or {};files=sorted(args.get('files') or [])
                saved_inputs=saved.get('inputs',[])
                expected={x['id']:x.get('source_hash') for x in saved_inputs if not x.get('lc')}
                if sorted(expected)!=files:return False
                for mid in files:
                    e=self.bridge.extract(mid,fresh=True)
                    if e.get('source_hash')!=expected.get(mid):return False
                for x in saved_inputs:
                    if not x.get('lc'):continue
                    parts=str(x.get('id','')).split(':',2)
                    if len(parts)!=3 or parts[0]!='lc':return False
                    mid=parts[1]
                    row=self.bridge._sources.get(mid)
                    if not row:return False
                    lc=self.bridge._lc_sources.get(row.get('source'))
                    if lc is None:return False
                    st=Path(lc.image).stat()
                    cur_ver=__import__('pf_store').digest(['lc',row.get('source'),str(Path(lc.image).resolve()),st.st_size,st.st_mtime_ns])
                    expected_ver = x.get('image_source_hash') or row.get('source_hash')
                    if expected_ver and cur_ver != expected_ver:return False
                for rf in (saved.get('readonly_files') or []):
                    mid_r=rf.get('id') if isinstance(rf,dict) else None
                    if not mid_r or mid_r not in self.bridge._sources:return False
                    orig_p = rf.get('original_path')
                    if isinstance(orig_p, str) and orig_p:
                        p_obj = Path(orig_p)
                        if not p_obj.is_file():return False
                        if rf.get('size') is not None and p_obj.stat().st_size != int(rf['size']):return False
                    cur_h=self.bridge.raw_item(mid_r).get('source_hash') or self.bridge.fingerprint(mid_r)
                    if rf.get('source_hash') and cur_h!=rf.get('source_hash'):
                        return False
                return True
            if tool in ('lc_list','lc_path','lc_analyze'):
                row=self.bridge._sources.get(receipt.get('media_id'))
                if not row:return False
                lc=self.bridge._lc_sources.get(row.get('source'))
                if lc is None:return False
                st=Path(lc.image).stat()
                cur_ver=__import__('pf_store').digest(['lc',row.get('source'),str(Path(lc.image).resolve()),st.st_size,st.st_mtime_ns])
                expected_ver = receipt.get('source_sha256') or row.get('source_hash')
                if expected_ver and cur_ver != expected_ver:return False
                return True
            if tool=='probe_format':
                mid=receipt.get('media_id')
                if mid and mid in self.bridge._sources and not self.bridge.is_image(mid):
                    e=self.bridge.extract(mid,fresh=True)
                    if receipt.get('source_sha256') and e.get('source_hash')!=receipt.get('source_sha256'):
                        return False
                return True
            mid=receipt.get('media_id')
            if mid and mid in self.bridge._sources:
                e=self.bridge.extract(mid,fresh=True)
                if e.get('source_hash')!=receipt.get('source_sha256'):
                    return False
            return True
        except (OSError,ValueError,KeyError,TypeError):
            return False

    def valid(self,receipt):
        if not isinstance(receipt,dict):return False
        if receipt.get('status') not in ('ok','empty','error','timeout'):return False
        try:
            if receipt.get('role')!=self.role:return False
            cid=receipt.get('call_id','')
            if not isinstance(cid,str) or not re.fullmatch(r'[0-9a-f]{32}',cid):return False
            folder=self._receipt_folder(receipt)
            if folder is None:return False
            if receipt.get('tool')=='lc_path':
                raw_name='raw.bin' if receipt.get('raw_ref','').endswith('raw.bin') else 'raw.json'
                if Path(receipt.get('raw_ref','')).resolve()!=folder.resolve()/raw_name:return False
            else:
                if Path(receipt.get('raw_ref','')).resolve()!=folder.resolve()/'raw.json':return False
            if json.loads((folder/'receipt.json').read_text(encoding='utf8'))!=receipt:return False
            if receipt.get('tool')=='lc_path':
                raw_path=folder/'raw.bin' if receipt.get('raw_ref','').endswith('raw.bin') else folder/'raw.json'
            else:
                raw_path=folder/'raw.json'
            raw=raw_path.read_bytes();return hashlib.sha256(raw).hexdigest()==receipt['sha256']
        except (OSError,ValueError,KeyError):return False

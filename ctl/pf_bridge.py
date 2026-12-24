"""Fenced interface between the coordinator and authorized content tools."""
from __future__ import annotations
import csv
import gzip
import hashlib
import json
import os
import re
import threading
import time
from pathlib import Path
from pf_content import ContentStudies
from lc_bridge import LCBackend,LCError
from pf_store import digest, atomic
import pf_formats
import pf_derive


def _safe_mount_name(value):
    import re
    text=re.sub(r'[^A-Za-z0-9_.\-]+', '_', str(value or 'src')).strip('._ ')
    return (text or 'src')[:60]


_DERIVED_LOCK = threading.RLock()


def _norm_locator(value):
    text = str(value or '').replace('\\', '/')
    return text.lstrip('/')


def _format_feedback(derivation):
    """Actionable feedback for unsupported/unadapted artifacts (never raises)."""
    if not isinstance(derivation,dict):return ''
    probe=derivation.get('format_probe') if isinstance(derivation.get('format_probe'),dict) else derivation
    kind=probe.get('artifact_kind') or derivation.get('artifact_kind') or 'unknown_binary'
    fmt=probe.get('format') or kind
    missing=list(probe.get('missing_capabilities') or [])
    caps=list(probe.get('l3_capabilities') or [])
    head=(probe.get('head_hex') or '')[:64]
    reason=probe.get('reason') or ('unknown_format' if kind=='unknown_binary' else 'capability_missing' if missing else 'ok')
    if probe.get('adapted'):
        return ''
    text=f"格式未适配: artifact_kind={kind}, format={fmt}, reason={reason}, head_hex={head or 'n/a'}"
    if caps:
        text+='; 需要能力='+','.join(caps[:6])
    if missing:
        text+='; 本机缺失适配器='+','.join(missing[:6])
    text+='; 可调用 request_capability(name=能力组) 或 run_python/run_command 自行解析'
    return text


def _clean_lc_path(path) -> str:
    """Validate and normalize an image-internal path, rejecting traversal/host escapes."""
    if not isinstance(path, str) or not path:
        raise ValueError('invalid image path')
    if '\\' in path or '\x00' in path or any(ord(c) < 32 for c in path):
        raise ValueError('invalid characters in image path')
    p = path if path.startswith('/') else '/' + path
    segs = [s for s in p.split('/') if s]
    for idx, seg in enumerate(segs):
        if seg in ('.', '..'):
            raise ValueError('path traversal not allowed in image path')
        # Allow ':' ONLY in the first volume-root segment (e.g. part:0, tar:foo)
        if ':' in seg and idx > 0:
            raise ValueError('invalid drive/colon segment in image path')
    return p


class ContentBridge:
    def __init__(self, runtime):
        self.runtime=runtime;self.root=runtime.root/'content-study';self.work=self.root/'queries'
        self.work.mkdir(parents=True,exist_ok=True)
        self.studies=ContentStudies({},self.work/'paged',check=runtime.cancelled,max_file=64*1024**2)
        self._sources={};self._items={};self._lc_sources={};self._labels={};self._source_probes={};self._probe_cache={}
        self._lc_extract_locks={};self._lc_extract_guard=threading.Lock()
        self._lc_io_sems={};self._fs_index_locks={};self._fs_indexes={};self._lc_sidecar_missing=set()
        self.adapters=getattr(runtime,'adapters',None)
        p=runtime.task/'content-sources.json'
        config=json.loads(p.read_text(encoding='utf8')) if p.is_file() else {}
        if not isinstance(config,dict):raise ValueError('content-sources.json must be an object')
        for name,spec in config.items():
            if not isinstance(spec,dict):raise ValueError('invalid content source: '+str(name))
            raw=spec.get('path')
            if not isinstance(raw,str) or not raw.strip():raise ValueError('content source path required: '+str(name))
            try:path=Path(raw).resolve(strict=True)
            except OSError as exc:raise ValueError('content source missing: '+str(name)) from exc
            if not path.is_relative_to(runtime.media_root):
                raise ValueError('content source outside material_root: '+str(name))
            typ=spec.get('kind')
            label=str(spec.get('label') or name)
            self._labels[name]=label
            if typ=='file':self.studies.add_mounted(name,path.parent,path.name)
            elif typ=='directory':self.studies.add_directory(name,path)
            elif typ=='image':
                # Artifact Access Layer: LovelyCarve is the first-class backend
                # for image bodies. One named session per image keeps the image
                # open; volumes are mounted read-only under runtime/lc-mount so
                # navigation is served from the filesystem, not per-call CLI.
                try:
                    mount_root=runtime.root/'lc-mount'/_safe_mount_name(name)
                    self._lc_sources[name]=LCBackend(path,check=runtime.cancelled,mount_root=mount_root)
                except Exception:
                    self._lc_sources[name]=None
            else:raise ValueError('unsupported authorized content: '+str(name))
            try:
                with open(path,'rb') as _h:
                    _head=_h.read(pf_formats.PROBE_BYTES) if path.is_file() else b''
                if _head:
                    self._source_probes[name]=pf_formats.probe_bytes(_head,path.name,size=path.stat().st_size)
            except OSError:
                pass
        for name in sorted(self.studies.sources):
            try:
                entries=self.studies.list_files(name)
            except Exception:
                # pf_content listing failed (e.g. source_changed on large
                # image); fall back to LovelyCarve ONLY for image sources.
                sinfo = self.studies.sources[name]
                if sinfo.get('kind') == 'image':
                    try:
                        self._lc_sources[name]=LCBackend(sinfo.get('source_path') or sinfo['path'],
                                                         check=self.runtime.cancelled,
                                                         mount_root=runtime.root/'lc-mount'/_safe_mount_name(name))
                    except Exception:
                        self._lc_sources[name]=None
                entries=[]
            for entry in entries:
                if entry.get('selectable'):
                    key='c'+digest([name,entry['path'],entry.get('inode'),entry.get('offset'),entry.get('partition')])[:24]
                    self._sources[key]=dict(entry,id=key)
        for name,lc in self._lc_sources.items():
            if lc is None:continue
            key='c'+digest(['lc',name])[:24]
            image_size=0
            try:
                st=Path(lc.image).stat();image_size=st.st_size
                version=digest(['lc',name,str(Path(lc.image).resolve()),st.st_size,st.st_mtime_ns])
            except OSError:
                version=digest(['lc',name])
            # Logical size stays 0: image bytes are read bounded via LC and
            # must not be charged as if staged. Original size is metadata only.
            probe=self._source_probes.get(name)
            if probe and self.adapters is not None:
                try:probe=pf_formats.annotate_registry(probe,self.adapters)
                except Exception:pass
            self._sources[key]=dict(source=name,path='/',kind='image',size=0,image_size=image_size,
                                    selectable=True,lc=True,id=key,source_hash=version,
                                    label=self._labels.get(name,name),
                                    artifact_kind=(probe or {}).get('artifact_kind'),
                                    format_probe=pf_derive.compact_probe(probe) if probe else {})
        store=getattr(runtime,'store',None)
        self._run_id=str(getattr(store,'epoch',None) or getattr(runtime,'run_id',None) or 'adhoc')
        self._ledger_path=self.root/'derived-ledger.json'
        try:
            self.reconcile_derived()
        except Exception:
            pass

    def close(self):
        """Best-effort cleanup for LC sessions created by this bridge."""
        for lc in list(getattr(self,'_lc_sources',{}).values()):
            if lc is None: continue
            try:
                if hasattr(lc,'release_mounts'): lc.release_mounts()
            except Exception:
                pass
            try:
                if hasattr(lc,'close'): lc.close()
            except Exception:
                pass

    def discovery(self):
        rows=[]
        for k,r in self._sources.items():
            row={v:r[v] for v in ('path','source','size','kind','label','artifact_kind') if v in r}
            if r.get('lc'):row['access']='lovelycarve'
            probe=r.get('format_probe') or {}
            if probe:
                row['format']=probe.get('format')
                row['adapted']=probe.get('adapted')
                if not probe.get('adapted',True):row['format_feedback']='格式未适配: request_capability 或 run_python'
            rows.append(dict(id=k,**row))
        return dict(files=rows[:100],truncated=len(self._sources)>100)

    def labels(self):
        return dict(self._labels)

    def bind_media(self,text):
        """Auto-bind a question to authorized sources by label/name, file stem, or carrier kind."""
        if not isinstance(text,str) or not text:return []
        low=text.casefold()
        hits=[]
        for name,label in sorted(self._labels.items()):
            for token in {name,label}:
                if token and token.casefold() in low and name not in hits:
                    hits.append(name)
        if hits:
            return hits
        # Tier 2: match distinctive file stems / basenames belonging to a source
        # (e.g. 'EduRATSample' -> jiancai4, 'traffic_lab' -> jiancai5).
        stem_hits=[]
        for row in self._sources.values():
            src=row.get('source')
            p=str(row.get('path') or '')
            if not src or not p or src in stem_hits:
                continue
            bn=Path(p).name.casefold()
            stem=Path(p).stem.casefold()
            for tok in (bn, stem):
                if len(tok)>=5 and tok in low and src not in stem_hits:
                    stem_hits.append(src)
                    break
        if stem_hits:
            return sorted(stem_hits)
        # Tier 3: match unambiguous forensic carrier kinds (memory dump / pcap / standalone exe)
        # against non-image sources when neither source name nor file stem appears in text.
        src_exts={}
        src_lc={}
        for row in self._sources.values():
            src=row.get('source')
            if not src: continue
            if row.get('lc'): src_lc[src]=True
            ext=Path(str(row.get('path') or '')).suffix.casefold()
            if ext: src_exts.setdefault(src,set()).add(ext)
        mem_kw=bool(re.search(r'内存|勒索|volatility|memdump|\.dmp\b|\.vmem\b|ransom', low))
        pcap_kw=bool(re.search(r'流量|抓包|\.pcap|pcapng|wireshark|tshark|dns\s*查询|icmp|telnet|ftp', low))
        rev_kw=bool(re.search(r'逆向|恶意样本|木马样本|pyinstaller|反编译|c2\s*地址', low))
        kind_hits=[]
        if mem_kw:
            kind_hits=[s for s,exts in sorted(src_exts.items()) if not src_lc.get(s) and (exts & {'.dmp','.vmem','.mem','.raw'})]
        if not kind_hits and pcap_kw:
            kind_hits=[s for s,exts in sorted(src_exts.items()) if not src_lc.get(s) and (exts & {'.pcap','.pcapng','.cap'})]
        if not kind_hits and rev_kw:
            kind_hits=[s for s,exts in sorted(src_exts.items()) if not src_lc.get(s) and (exts & {'.exe','.elf','.dll'}) and not (exts & {'.dmp','.vmem','.mem','.pcap','.pcapng'})]
        return kind_hits

    def is_image(self,mid):
        row=self._sources.get(mid)
        return bool(row and (row.get('lc') or row.get('kind')=='image'))

    def stageable(self,mid,limit=64*1024*1024):
        row=self._sources.get(mid)
        if not row or self.is_image(mid):return False
        size=row.get('size')
        return isinstance(size,int) and 0<=size<=limit

    def _lc_io_sem(self, source_name):
        with self._lc_extract_guard:
            sem = self._lc_io_sems.get(source_name)
            if sem is None:
                sem = threading.Semaphore(3)
                self._lc_io_sems[source_name] = sem
            return sem

    def lc_list(self,mid,path='/'):
        row=self.raw_item(mid)
        if not row.get('lc'):raise ValueError('not an image source')
        lc=self._lc_sources.get(row['source'])
        if lc is None:raise ValueError('lovelycarve unavailable')
        with self._lc_io_sem(row['source']):
            items=lc.listdir(path or '/')
        return items

    def raw_item(self,mid):
        if mid not in self._sources:raise ValueError('unknown content id')
        return self._sources[mid]

    def fingerprint(self,mid):
        row=self.raw_item(mid)
        return digest([row['source'],row['path'],row.get('inode'),row.get('offset'),row.get('partition')])

    def _selector(self,row):
        src=self.studies.sources.get(row['source'],{})
        if src.get('kind')=='file':
            return dict(source=row['source'])
        if row.get('path'):
            # Path selection lets the content layer recognize formats such as
            # SQLite by their original filename while re-validating the listing.
            return dict(source=row['source'],path=row['path'])
        if all(k in row for k in ('partition','offset','parent_inode','inode')):
            return dict(source=row['source'],**{k:row[k] for k in ('partition','offset','parent_inode','inode')})
        raise ValueError('volume selector unavailable')

    def extract(self,mid,fresh=False):
        row=self.raw_item(mid)
        if row.get('lc'):
            # LC image entries represent the volume root, not a single file;
            # extraction materialization is handled by lc_read.
            return dict(source=row['source'],path=row['path'],kind='lc-image',material_name='lc',
                        sha256='',length=0,dir='',lc=True)
        if fresh:
            entry=self.studies.extract(self._selector(row),out=None)
        elif mid not in self._items:
            entry=self.studies.extract(self._selector(row),out=None);self._items[mid]=entry
        else:
            entry=self._items[mid]
        if not entry.get('path') and row.get('path'):
            entry['path']=row['path']
        if not row.get('lc'):
            material=Path(entry.get('dir',''))/entry.get('material_name','')
            summary=pf_derive.summarize(entry, material if material.is_file() else None, self.adapters)
            try:
                original=self.original_path(mid);st=original.stat()
                summary['source_version_hint']=digest([st.st_size,st.st_mtime_ns])
            except (OSError,ValueError,KeyError):
                pass
            entry['format_probe']=summary['format_probe']
            entry['artifact_kind']=summary['artifact_kind']
            entry['derivation']=summary
            row['artifact_kind']=summary['artifact_kind']
            row['format_probe']=summary['format_probe']
            if summary.get('unsupported_format'):
                row['format_feedback']=summary.get('format_feedback') or _format_feedback(summary)
            try:
                self._store_derived(entry,summary)
            except (OSError,ValueError):
                pass
        return entry

    def _derived_dir(self):
        return self.root/'derived'

    def _load_ledger(self):
        try:
            data=json.loads(self._ledger_path.read_text(encoding='utf8'))
            if not isinstance(data,dict) or data.get('schema')!='pf-derived-ledger-v1':
                raise ValueError('bad ledger')
            if not isinstance(data.get('records'),dict):
                raise ValueError('bad records')
            data.setdefault('events',[])
            return data
        except (OSError,ValueError):
            return {'schema':'pf-derived-ledger-v1','records':{},'events':[],'updated_at':None}

    def _save_ledger(self,ledger):
        ledger=dict(ledger)
        ledger['schema']='pf-derived-ledger-v1'
        ledger['updated_at']=time.strftime('%Y-%m-%dT%H:%M:%S')
        events=ledger.get('events') or []
        if len(events)>500:
            ledger['events']=events[-500:]
        atomic(self._ledger_path,ledger)

    @staticmethod
    def _record_meta(record,status='active',run_id='adhoc',reason='',superseded_by=None,event='created'):
        source=record.get('source_id') or record.get('source')
        locator=record.get('locator')
        return {
            'derivation_id':record.get('derivation_id'),
            'status':status,
            'reason':reason,
            'superseded_by':superseded_by,
            'source':source,
            'locator':locator,
            'source_sha256':record.get('source_sha256'),
            'material_sha256':record.get('material_sha256'),
            'parser_version':record.get('parser_version'),
            'artifact_kind':record.get('artifact_kind'),
            'source_version_hint':record.get('source_version_hint'),
            'created_run':run_id if event=='created' else record.get('created_run') or run_id,
            'last_run_id':run_id,
            'event':event,
            'updated_at':time.strftime('%Y-%m-%dT%H:%M:%S'),
        }

    def _ledger_event(self,ledger,did,meta,event,run_id,reason=''):
        events=ledger.setdefault('events',[])
        events.append({'derivation_id':did,'event':event,'status':meta.get('status'),
                       'reason':reason or meta.get('reason') or '',
                       'superseded_by':meta.get('superseded_by'),
                       'run_id':run_id,'at':time.strftime('%Y-%m-%dT%H:%M:%S')})

    def reconcile_derived(self):
        """Reconcile derived records with the current source generation.

        Derived records are append-only immutable files; their lifecycle
        (active / superseded / orphaned / revoked) is kept in an append-only
        ledger.  Records whose source was removed, whose source content/version
        changed, or whose locator no longer exists are never returned as active
        derivations; old files remain on disk for audit.
        """
        with _DERIVED_LOCK:
            ledger=self._load_ledger()
            records=ledger['records']
            changed=False
            for path in sorted(self._derived_dir().glob('*.json')) if self._derived_dir().is_dir() else []:
                if path.name.startswith('_'):
                    continue
                try:
                    rec=json.loads(path.read_text(encoding='utf8'))
                except (OSError,ValueError):
                    continue
                if not isinstance(rec,dict):
                    continue
                did=rec.get('derivation_id') or path.stem
                if did not in records:
                    meta=self._record_meta(dict(rec,derivation_id=did),'active',run_id='legacy',event='discovered')
                    meta['created_run']='legacy'
                    records[did]=meta
                    changed=True
            active_names=set(self._labels)
            rows_by_key={}
            for mid,row in self._sources.items():
                src=row.get('source')
                if row.get('lc'):
                    rows_by_key[(src,'')]=mid
                else:
                    rows_by_key[(src,_norm_locator(row.get('path')))]=mid
            running=self._run_id
            for did,meta in list(records.items()):
                if meta.get('status')!='active':
                    continue
                source=meta.get('source')
                if source not in active_names:
                    meta.update(status='orphaned',reason='source_not_registered',
                                superseded_by=None,last_run_id=running,
                                updated_at=time.strftime('%Y-%m-%dT%H:%M:%S'))
                    self._ledger_event(ledger,did,meta,'orphaned',running)
                    changed=True
                    continue
                lc=self._lc_sources.get(source)
                if lc is not None:
                    lc_rows=[row for row in self._sources.values() if row.get('lc') and row.get('source')==source]
                    current=lc_rows[0].get('source_hash') if lc_rows else None
                    if current and meta.get('source_sha256') and meta['source_sha256']!=current:
                        meta.update(status='superseded',reason='source_version_changed',
                                    superseded_by=None,last_run_id=running,
                                    updated_at=time.strftime('%Y-%m-%dT%H:%M:%S'))
                        self._ledger_event(ledger,did,meta,'superseded',running)
                        changed=True
                    continue
                loc=_norm_locator(meta.get('locator'))
                mid=rows_by_key.get((source,loc))
                if mid is None:
                    meta.update(status='orphaned',reason='locator_not_observed',
                                superseded_by=None,last_run_id=running,
                                updated_at=time.strftime('%Y-%m-%dT%H:%M:%S'))
                    self._ledger_event(ledger,did,meta,'orphaned',running)
                    changed=True
                    continue
                hint=meta.get('source_version_hint')
                if hint:
                    try:
                        p=self.original_path(mid)
                        st=p.stat()
                        current=digest([st.st_size,st.st_mtime_ns])
                    except (OSError,ValueError):
                        current=None
                    if current is not None and current!=hint:
                        meta.update(status='revoked',reason='source_version_changed',
                                    superseded_by=None,last_run_id=running,
                                    updated_at=time.strftime('%Y-%m-%dT%H:%M:%S'))
                        self._ledger_event(ledger,did,meta,'revoked',running)
                        changed=True
            if changed:
                self._save_ledger(ledger)

    def _store_derived(self,entry,summary):
        """Persist one bounded derived record with provenance (atomic, idempotent).

        When a new generation of the same source/locator is stored (different
        source hash, material hash, parser version or artifact kind), previous
        active derivations for that source/locator are marked superseded in the
        ledger and excluded from the active derived index.
        """
        key=digest([summary.get('source'),summary.get('source_sha256'),summary.get('locator'),
                    summary.get('material_sha256'),summary.get('parser_version'),summary.get('artifact_kind')])[:32]
        target=self._derived_dir()/f'{key}.json'
        if not target.is_file():
            target.parent.mkdir(parents=True,exist_ok=True)
            import os,uuid
            tmp=target.with_name(target.name+'.'+uuid.uuid4().hex[:8]+'.tmp')
            try:
                tmp.write_text(json.dumps(dict(summary,derivation_id=key),ensure_ascii=False,indent=2),encoding='utf8')
                os.replace(tmp,target)
            finally:
                tmp.unlink(missing_ok=True)
        with _DERIVED_LOCK:
            ledger=self._load_ledger()
            records=ledger['records']
            source=summary.get('source_id') or summary.get('source')
            locator=_norm_locator(summary.get('locator'))
            for did,meta in list(records.items()):
                if did==key or meta.get('status') not in ('active','revoked'):
                    continue
                if meta.get('source')!=source or _norm_locator(meta.get('locator'))!=locator:
                    continue
                if (meta.get('source_sha256')!=summary.get('source_sha256')
                        or meta.get('material_sha256')!=summary.get('material_sha256')
                        or meta.get('parser_version')!=summary.get('parser_version')
                        or meta.get('artifact_kind')!=summary.get('artifact_kind')):
                    meta.update(status='superseded',reason='source_or_parser_changed',
                                superseded_by=key,last_run_id=self._run_id,
                                updated_at=time.strftime('%Y-%m-%dT%H:%M:%S'))
                    self._ledger_event(ledger,did,meta,'superseded',self._run_id)
            old=records.get(key) or {}
            meta=self._record_meta(dict(summary,derivation_id=key),'active',run_id=self._run_id,
                                   event='updated' if old else 'created')
            meta['created_run']=old.get('created_run') or self._run_id
            records[key]=meta
            self._ledger_event(ledger,key,meta,'active',self._run_id)
            self._save_ledger(ledger)
        return key

    def probe_scoped(self,scope,text=''):
        """Best-effort bounded format probe for question-scoped small files."""
        rows=[]
        if not scope:return rows
        low=str(text or '').casefold()
        candidates=[]
        for mid in sorted(scope):
            row=self._sources.get(mid)
            if not row or row.get('lc'):continue
            size=row.get('size')
            if not isinstance(size,int) or size>8*1024*1024:continue
            name=str(row.get('path') or '').rsplit('/',1)[-1].casefold()
            score=(0 if name and name in low else 1,
                   0 if str(row.get('path') or '').lower().endswith(('.db','.sqlite','.sqlite3','.json','.jsonl','.csv','.log','.txt','.evtx','.pcap','.pcapng')) else 1,
                   name)
            candidates.append((score,mid))
        candidates.sort()
        for _,mid in candidates[:12]:
            try:
                row=self._sources.get(mid) or {}
                entry=self._items.get(mid) or {}
                probe=entry.get('format_probe') if entry else None
                if not probe:
                    head=None
                    try:
                        head=self.studies.peek_head(self._selector(row),max_bytes=pf_formats.PROBE_BYTES)
                    except Exception:
                        head=None
                    if head is None:
                        if mid in self._items:probe=self._items[mid].get('format_probe') or {}
                        else:probe=self.probe(mid)
                    else:
                        probe=pf_formats.probe_bytes(head,row.get('path') or '',size=row.get('size'))
                        if self.adapters is not None:
                            try:probe=pf_formats.annotate_registry(probe,self.adapters)
                            except Exception:pass
                probe=pf_derive.compact_probe(probe)
                fb=(entry.get('derivation') or {}).get('format_feedback') or row.get('format_feedback') or ''
                if not fb and not probe.get('adapted',True):
                    fb=(f"格式未适配: artifact_kind={probe.get('artifact_kind')}, format={probe.get('format')}, "
                        f"reason={probe.get('reason')}, head_hex={(probe.get('head_hex') or '')[:64] or 'n/a'}")
                item={'id':mid,'source':row.get('source'),'path':row.get('path'),
                      'size':row.get('size'),
                      'artifact_kind':probe.get('artifact_kind') or row.get('artifact_kind'),
                      'format':probe.get('format'),'adapted':bool(probe.get('adapted')),
                      'head_hex':(probe.get('head_hex') or '')[:64],
                      'reason':probe.get('reason'),'feedback':fb,
                      'l3_capabilities':probe.get('l3_capabilities') or [],
                      'missing_capabilities':probe.get('missing_capabilities') or []}
                self._probe_cache[mid]=dict(probe)
                rows.append(item)
            except Exception:
                continue
        return rows

    def format_gaps(self):
        gaps={}
        for mid,row in self._sources.items():
            probe=dict(row.get('format_probe') or {})
            if not probe and mid in self._probe_cache:probe=dict(self._probe_cache[mid])
            if probe and probe.get('adapted') is False:
                gaps[mid]={'id':mid,'source':row.get('source'),'path':row.get('path'),
                           'artifact_kind':probe.get('artifact_kind'),'format':probe.get('format'),
                           'reason':probe.get('reason'),
                           'missing_capabilities':probe.get('missing_capabilities') or []}
        return list(gaps.values())

    def derived_index(self,include_inactive=False):
        with _DERIVED_LOCK:
            ledger=self._load_ledger()
            records=ledger.get('records') or {}
            rows=[]
            keys=('derivation_id','parser','parser_version','artifact_kind','source_id',
                  'source_sha256','locator','material_sha256','adapted','unsupported_format')
            for did,meta in sorted(records.items()):
                if not include_inactive and meta.get('status')!='active':
                    continue
                record={}
                path=self._derived_dir()/f'{did}.json'
                try:
                    data=json.loads(path.read_text(encoding='utf8'))
                    if isinstance(data,dict):record=data
                except (OSError,ValueError):
                    pass
                row={k:record.get(k) for k in keys}
                for k in ('source_sha256','locator','material_sha256','parser_version','artifact_kind'):
                    if row.get(k) in (None,''):
                        row[k]=meta.get(k)
                if not row.get('source_id'):
                    row['source_id']=meta.get('source')
                row.update(status=meta.get('status'),reason=meta.get('reason') or '',
                           superseded_by=meta.get('superseded_by'),last_run_id=meta.get('last_run_id'))
                rows.append(row)
            return rows

    def derived_status(self):
        rows=self.derived_index(include_inactive=True)
        counts={}
        for row in rows:
            status=row.get('status') or 'unknown'
            counts[status]=counts.get(status,0)+1
        return dict(total=len(rows),counts=counts)

    def probe_cached(self,mid):
        if mid in self._probe_cache:return dict(self._probe_cache[mid])
        return self.probe(mid)

    def original_path(self,mid):
        """Internal original path for an authorized source (never returned to model)."""
        row=self.raw_item(mid)
        if row.get('lc'):
            lc=self._lc_sources.get(row['source'])
            if lc is None:raise ValueError('lovelycarve unavailable')
            return Path(lc.image)
        src=self.studies.sources.get(row.get('source'))
        if src and src.get('kind')=='image':
            lc=self._lc_sources.get(row['source'])
            if lc is not None:return Path(lc.image)
        return self.studies.original_path(self._selector(row))

    def probe(self,mid):
        row=self.raw_item(mid)
        if row.get('lc'):
            probe=row.get('format_probe') or {}
            return dict(probe)
        entry=self.extract(mid)
        return dict(entry.get('format_probe') or {})

    def describe(self,mid):
        row=self.raw_item(mid)
        if row.get('lc'):
            probe=dict(row.get('format_probe') or {})
            return dict(kind='lc-image',path=row.get('path'),source=row.get('source'),
                        size=row.get('image_size'),source_sha256=row.get('source_hash'),
                        locator=row.get('path'),artifact_kind=row.get('artifact_kind'),
                        format_probe=probe,derivation=None,
                        format_feedback=_format_feedback({'format_probe':probe,'artifact_kind':row.get('artifact_kind')}) if probe and not probe.get('adapted',True) else '')
        entry=self.extract(mid)
        derivation=entry.get('derivation') or {}
        return dict(kind=entry.get('kind'),path=entry.get('path'),source=entry.get('source'),
                    size=entry.get('length'),source_sha256=entry.get('source_hash'),
                    locator=entry.get('path'),artifact_kind=entry.get('artifact_kind'),
                    format_probe=entry.get('format_probe') or {},
                    tables=entry.get('tables') or [],
                    coverage=derivation.get('coverage') or entry.get('coverage') or {},
                    derivation=derivation,
                    format_feedback=_format_feedback(derivation) if derivation.get('unsupported_format') else '')

    def peek(self,mid):
        return self.extract(mid)

    def open_sqlite(self,mid,table,limit_rows=100000):
        entry=self.extract(mid)
        if entry.get('kind')!='sqlite':raise ValueError('not a SQLite material')
        return self.studies.open_snapshot(entry['id'],table,limit_rows=limit_rows,limit_bytes=8*1024**2)

    def lc_read(self,file,path,max_bytes=1024*1024):
        row=self.raw_item(file)
        if not row.get('lc'):raise ValueError('not an image source')
        lc=self._lc_sources.get(row['source'])
        if lc is None:raise ValueError('lovelycarve unavailable')
        p=_clean_lc_path(str(path))
        return lc.read(p,max_bytes=max_bytes)

    def lc_extract_cached(self,file,path,max_bytes=512*1024*1024):
        """Extract an image file once into a shared read-only cache on disk.

        Returns (cache_path, size, sha256). Subsequent calls across solve,
        verify, and replay hit disk cache in <1ms and copy into work/.
        """
        row=self.raw_item(file)
        if not row.get('lc'):raise ValueError('not an image source')
        lc=self._lc_sources.get(row['source'])
        if lc is None:raise ValueError('lovelycarve unavailable')
        p=_clean_lc_path(str(path))
        src_hash=row.get('source_hash') or self.fingerprint(file)
        key=hashlib.sha256(f'{file}|{src_hash}|{p}'.encode('utf-8')).hexdigest()[:24]
        with self._lc_extract_guard:
            lock=self._lc_extract_locks.setdefault(key,threading.Lock())
        cdir=self.root/'lc-cache'/key
        blob=cdir/'blob.bin'
        meta_path=cdir/'meta.json'
        with lock:
            if blob.is_file() and meta_path.is_file():
                try:
                    meta=json.loads(meta_path.read_text(encoding='utf-8'))
                    if (meta.get('source_hash')==src_hash and meta.get('path')==p
                            and int(meta.get('size',-1))==blob.stat().st_size
                            and int(meta.get('size',0))<=max_bytes
                            and isinstance(meta.get('sha256'),str) and len(meta['sha256'])==64):
                        return blob, int(meta['size']), meta['sha256']
                except (OSError,ValueError,TypeError):
                    pass
            cdir.mkdir(parents=True,exist_ok=True)
            if blob.exists():
                try:
                    os.chmod(blob, 0o666)
                except OSError:
                    pass
            with self._lc_io_sem(row['source']):
                if hasattr(lc,'extract_to'):
                    sz,sha=lc.extract_to(p,blob,max_bytes=max_bytes)
                else:
                    data=lc.read(p,max_bytes=max_bytes)
                    if len(data)>max_bytes:raise ValueError('lc_read_too_large')
                    tmp_blob = cdir / f'.blob.{os.getpid()}.{threading.get_ident()}.tmp'
                    tmp_blob.write_bytes(data)
                    os.replace(tmp_blob, blob)
                    sz,sha=len(data),hashlib.sha256(data).hexdigest()
            try:
                os.chmod(blob, 0o444)
            except OSError:
                pass
            atomic(meta_path,{'file':file,'path':p,'source_hash':src_hash,'size':sz,'sha256':sha})
            return blob, sz, sha

    def lc_extract_sqlite_sidecars(self, file, path, max_bytes=128*1024*1024):
        """Best-effort extract -wal and -shm sidecars for an image SQLite DB into shared disk cache."""
        p = str(path or '')
        base_low = Path(p).name.lower()
        chromium_dbs = {
            'history', 'cookies', 'login data', 'web data', 'top sites',
            'shortcuts', 'favicons', 'media history', 'network action predictor',
        }
        if not (re.search(r'\.(?:db|sqlite|sqlite3|db3)$', base_low, re.I) or base_low in chromium_dbs):
            return []
        out = []
        for suf in ('-wal', '-shm'):
            sp = p + suf
            miss_key = (file, sp)
            with self._lc_extract_guard:
                if miss_key in self._lc_sidecar_missing:
                    continue
            # Fast mounted existence check to avoid spawning CLI subprocesses for absent sidecars
            mp = self.lc_mounted_path(file, sp)
            if mp is not None and not mp.is_file():
                with self._lc_extract_guard:
                    self._lc_sidecar_missing.add(miss_key)
                continue
            try:
                cpath, sz, sha = self.lc_extract_cached(file, sp, max_bytes=max_bytes)
                if sz > 0:
                    out.append((suf, cpath, sz, sha))
                else:
                    with self._lc_extract_guard:
                        self._lc_sidecar_missing.add(miss_key)
            except Exception:
                with self._lc_extract_guard:
                    self._lc_sidecar_missing.add(miss_key)
                continue
        return out

    def ensure_fs_index(self, source_name, max_per_root=35000, max_depth=10):
        """Build a single-flight gzipped JSONL directory index once per mounted image source.

        Lazily initializes mounts if needed, enforces a per-partition entry cap so /part:1
        never starves /part:2, and checks runtime cancellation while walking.
        """
        if source_name in self._fs_indexes:
            idx_p = self._fs_indexes[source_name]
            if idx_p and Path(idx_p).is_file():
                return idx_p
        lc = self._lc_sources.get(source_name)
        if lc is None or not hasattr(lc, 'mounted_roots_map'):
            return None
        with self._lc_extract_guard:
            lock = self._fs_index_locks.setdefault(source_name, threading.Lock())
        with lock:
            if source_name in self._fs_indexes:
                idx_p = self._fs_indexes[source_name]
                if idx_p and Path(idx_p).is_file():
                    return idx_p
            try:
                if not getattr(lc, '_mounts', None) and hasattr(lc, '_ensure_mounts'):
                    lc._ensure_mounts()
                mounts = lc.mounted_roots_map() or {}
            except Exception:
                return None
            if not mounts:
                return None
            ver = 'v1'
            for r in self._sources.values():
                if r.get('lc') and r.get('source') == source_name and r.get('source_hash'):
                    ver = str(r['source_hash'])[:12]
                    break
            idx_dir = self.root / 'image-index' / f'{_safe_mount_name(source_name)}_{ver}'
            idx_path = idx_dir / 'fs_index.jsonl.gz'
            if idx_path.is_file() and idx_path.stat().st_size > 20:
                self._fs_indexes[source_name] = str(idx_path)
                return str(idx_path)
            idx_dir.mkdir(parents=True, exist_ok=True)
            skip_dirs = {
                'winsxs', 'system volume information', 'node_modules',
                '$patchcache$', 'servicing', 'assembly', 'installer',
                'proc', 'sys', 'dev', 'run',
            }
            tmp_path = idx_dir / f'.fs_index.{os.getpid()}.{threading.get_ident()}.tmp'
            check_cancel = getattr(self.runtime, 'cancelled', lambda: False)
            try:
                with self._lc_io_sem(source_name):
                    with gzip.open(tmp_path, 'wt', encoding='utf-8', compresslevel=1) as gz:
                        for vroot, host_root in sorted(mounts.items()):
                            rp = Path(host_root)
                            if not rp.is_dir():
                                continue
                            root_cnt = 0
                            truncated = False
                            base_depth = len(rp.parts)
                            for dp, dn, fn in os.walk(str(rp), followlinks=False):
                                if check_cancel():
                                    raise InterruptedError('fs_index_cancelled')
                                cur_p = Path(dp)
                                depth = len(cur_p.parts) - base_depth
                                if depth >= max_depth:
                                    dn[:] = []
                                else:
                                    dn[:] = [d for d in dn if d.lower() not in skip_dirs]
                                rel_dir = '' if depth == 0 else cur_p.relative_to(rp).as_posix()
                                for name in fn:
                                    rel = f'{rel_dir}/{name}' if rel_dir else name
                                    sz = -1
                                    try:
                                        sz = (cur_p / name).stat().st_size
                                    except OSError:
                                        pass
                                    gz.write(json.dumps({'r': vroot, 'p': rel, 's': sz}, ensure_ascii=False, separators=(',', ':')) + '\n')
                                    root_cnt += 1
                                    if root_cnt >= max_per_root:
                                        truncated = True
                                        break
                                if truncated:
                                    break
                            if truncated:
                                gz.write(json.dumps({'r': vroot, '_truncated': True, 'cap': max_per_root}, ensure_ascii=False, separators=(',', ':')) + '\n')
                if idx_path.exists():
                    try:
                        os.chmod(idx_path, 0o666)
                    except OSError:
                        pass
                os.replace(tmp_path, idx_path)
                try:
                    os.chmod(idx_path, 0o444)
                except OSError:
                    pass
                self._fs_indexes[source_name] = str(idx_path)
                return str(idx_path)
            except Exception:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                return None

    @staticmethod
    def _build_recon_from_index(idx_path: Path) -> dict:
        """Build a compact <=2KB semantic forensic recon card from fs_index.jsonl.gz (0 model calls)."""
        buckets = {
            'large_suspicious': [],
            'databases': [],
            'backups_containers': [],
            'server_configs_logs': [],
            'indexeddb_notes': [],
        }
        non_media_ext = {'.xlsx', '.xls', '.docx', '.doc', '.txt', '.dat', '.bin', '.hc', '.tc', '.vc', '.img', ''}
        db_pri = ('manifest.db', 'workbench.db', 'diary.mdb', 'photos.sqlite', 'activitiescache.db',
                  'sms.db', 'callhistory', 'mimaguanjia', 'accounts', 'history.db', 'notes.sqlite',
                  'local.db', 'local_favorite.db', 'tracker_bindings', 'enmicromsg', 'wcdb_contact', 'message_')
        try:
            with gzip.open(idx_path, 'rt', encoding='utf-8', errors='replace') as gz:
                for line in gz:
                    try:
                        it = json.loads(line)
                    except Exception:
                        continue
                    if it.get('_truncated'):
                        continue
                    r = str(it.get('r') or '')
                    p = str(it.get('p') or '')
                    sz = int(it.get('s') or 0)
                    full = f'{r}/{p}' if r else p
                    low = full.lower()
                    name = p.rsplit('/', 1)[-1].lower()
                    ext = ('.' + name.rsplit('.', 1)[1]) if '.' in name else ''
                    # 1. Suspicious large non-media files (>= 8 MiB) in user/desktop/doc dirs or containers
                    if sz >= 8 * 1024 * 1024 and ext in non_media_ext and any(k in low for k in ('desktop', 'document', 'download', 'home/', 'users/', '桌面', '文档')):
                        if len(buckets['large_suspicious']) < 8:
                            buckets['large_suspicious'].append(f'{full} ({sz // (1024*1024)}MB)')
                    # 2. High-value forensic databases
                    if ext in ('.sqlite', '.sqlite3', '.db', '.mdb', '.storedata') or name in ('history', 'web data', 'login data'):
                        is_hi = any(k in name for k in db_pri)
                        if is_hi and len(buckets['databases']) < 16:
                            buckets['databases'].append(full)
                    # 3. Backups, plists, encrypted containers
                    if name in ('manifest.plist', 'info.plist', 'spammimic-offline.html') or ext in ('.hc', '.tc', '.vc', '.kdbx', '.rar', '.7z') or (ext == '.zip' and any(k in low for k in ('desktop', 'download', 'home/', 'users/', 'backup', '桌面'))):
                        if len(buckets['backups_containers']) < 14:
                            buckets['backups_containers'].append(full)
                    # 4. Server configs, binlogs, auth logs, git reflog, systemd
                    if ('/etc/nginx/' in low or '/etc/systemd/system/' in low or '/var/lib/mysql/binlog' in low
                            or low.endswith('/etc/fstab') or low.endswith('/var/log/auth.log')
                            or low.endswith('.git/logs/head') or name.endswith('.ibd')):
                        if len(buckets['server_configs_logs']) < 16:
                            buckets['server_configs_logs'].append(full)
                    # 5. IndexedDB / LevelDB / diary / calendar / notes
                    if ('indexeddb' in low and ext in ('.log', '.ldb')) or ('local extension settings' in low and ext in ('.log', '.ldb')) or any(k in low for k in ('diary', 'calendar', 'vic-diary', 'uos-ai', 'doubao')):
                        if len(buckets['indexeddb_notes']) < 10:
                            buckets['indexeddb_notes'].append(full)
        except Exception:
            pass
        return {k: v for k, v in buckets.items() if v}

    def recon_summary_view(self, allowed_sources=None):
        """Return compact <=2KB semantic forensic recon card per allowed source (0 model calls)."""
        out = {}
        for name, lc in sorted(self._lc_sources.items()):
            if allowed_sources is not None and name not in allowed_sources:
                continue
            if lc is None:
                continue
            idx_str = self.ensure_fs_index(name)
            if not idx_str:
                continue
            idx_p = Path(idx_str)
            rec_p = idx_p.with_name('recon_summary.json')
            card = None
            if rec_p.is_file():
                try:
                    card = json.loads(rec_p.read_text(encoding='utf-8'))
                except Exception:
                    card = None
            if card is None:
                card = self._build_recon_from_index(idx_p)
                try:
                    rec_p.write_text(json.dumps(card, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
                except OSError:
                    pass
            if card:
                out[name] = card
        # Also peek non-image ZIP archives quickly (<0.3s, namelist only, no extraction)
        for mid, row in sorted(self._sources.items()):
            src = row.get('source')
            if allowed_sources is not None and src not in allowed_sources:
                continue
            if row.get('lc') or src in out:
                continue
            orig = row.get('original_path') or ''
            if isinstance(orig, str) and orig.lower().endswith('.zip') and Path(orig).is_file():
                try:
                    import zipfile
                    with zipfile.ZipFile(orig, 'r') as zf:
                        names = zf.namelist()[:60]
                    hi = [n for n in names if any(k in n.lower() for k in ('manifest', 'info.plist', '.info.json', '.db', '.sqlite', 'backup'))][:12]
                    if hi:
                        out[src] = {'archive_highlights': hi, 'total_entries_sampled': len(names)}
                except Exception:
                    pass
        return out

    def image_indexes_view(self, allowed_sources=None):
        """Return ready local fs_index.jsonl.gz paths per allowed mounted image source."""
        out = {}
        for name, lc in sorted(self._lc_sources.items()):
            if allowed_sources is not None and name not in allowed_sources:
                continue
            if lc is None:
                continue
            p = self.ensure_fs_index(name)
            if p:
                out[name] = p
        return out

    def lc_mounted_path(self,file,path):
        """Return read-only Dokan-mounted Path for an image entry if mounted.

        Internal only: used by read-only adapters to avoid copying/truncating
        large files (e.g. 125 MiB SOFTWARE registry hive). Never exposed to model.
        """
        row=self.raw_item(file)
        if not row.get('lc'):return None
        lc=self._lc_sources.get(row['source'])
        if lc is None or not hasattr(lc,'mounted_path'):return None
        try:
            p=_clean_lc_path(str(path))
            return lc.mounted_path(p)
        except Exception:
            return None

    def mounted_roots_view(self, allowed_sources=None):
        """Return active read-only Dokan mount roots per source (lazily mounting if needed)."""
        out={}
        for name,lc in sorted(self._lc_sources.items()):
            if allowed_sources is not None and name not in allowed_sources:
                continue
            if lc is not None and hasattr(lc,'mounted_roots_map'):
                try:
                    if not getattr(lc,'_mounts',None) and hasattr(lc,'_ensure_mounts'):
                        lc._ensure_mounts()
                    m=lc.mounted_roots_map()
                    if m:out[name]=m
                except Exception:
                    pass
        return out

    def _lc_for(self,file):
        row=self.raw_item(file)
        if not row.get('lc'):raise ValueError('not an image source')
        lc=self._lc_sources.get(row['source'])
        if lc is None:raise ValueError('lovelycarve unavailable')
        return lc

    def lc_analyze_ls(self,file):
        lc=self._lc_for(file)
        if not hasattr(lc,'analyze_ls'):raise ValueError('lc_analyze unavailable')
        return lc.analyze_ls()

    def lc_analyze_run(self,file,plugin,target=None):
        lc=self._lc_for(file)
        if not hasattr(lc,'analyze_run'):raise ValueError('lc_analyze unavailable')
        return lc.analyze_run(plugin,target=target)

    def lc_results_rows(self,file,record_type,target=None,analyzer=None,keyword=None,limit=50):
        lc=self._lc_for(file)
        if not hasattr(lc,'results_rows'):raise ValueError('lc_analyze unavailable')
        return lc.results_rows(record_type,target=target,analyzer=analyzer,keyword=keyword,limit=limit)

    def read_rows(self,file,table=None,limit=10000):
        entry=self.extract(file);kind=entry['kind'];path=Path(entry['dir'])/entry['material_name']
        if kind=='lc-image':raise ValueError('LC image: choose a path')
        if table is not None:
            d=self.open_sqlite(file,table)
            return d['rows'][:limit]
        if kind=='sqlite':raise ValueError('SQLite: choose a table')
        probe=entry.get('format_probe') or {}
        akind=probe.get('artifact_kind') or entry.get('artifact_kind')
        if path.stat().st_size > 8 * 1024**2:
            raise ValueError('content exceeds 8 MiB')
        raw=path.read_bytes()
        text_kinds={'text','json_data','csv_table','xml_document','html_document'}
        if akind in ('unknown_binary','empty') or (akind and akind not in text_kinds and akind!='sqlite_db'):
            detail=_format_feedback(entry.get('derivation') or {'format_probe':probe,'artifact_kind':akind})
            raise ValueError('该格式未适配为文本/记录，不能按行读取；'+(detail or '请使用 describe_content/run_python 或申请能力'))
        if akind=='json_data' or (not akind and entry['path'].lower().endswith(('.json','.jsonl','.ndjson'))):
            decoded = raw.decode('utf-8-sig')
            try:
                data = json.loads(decoded)
                if isinstance(data, list):
                    rows = [x if isinstance(x, dict) else {'value': x} for x in data[:limit]]
                    return rows
                if isinstance(data, dict):
                    return [data]
                return [{'value': data}]
            except ValueError:
                pass
            lines=[l for l in decoded.splitlines() if l.strip()]
            if len(lines)>100000:raise ValueError('records too many')
            return [x for l in lines[:limit] for x in [json.loads(l)] if isinstance(x,dict)]
        if akind=='csv_table' or (not akind and entry['path'].lower().endswith('.csv')):
            reader=csv.DictReader(raw.decode('utf-8-sig').splitlines())
            out_rows = []
            for row in reader:
                out_rows.append(row)
                if len(out_rows) >= limit:
                    break
            return out_rows
        return [{'line':i,'value':line} for i,line in enumerate(raw.decode('utf-8-sig').splitlines()[:limit],1)]

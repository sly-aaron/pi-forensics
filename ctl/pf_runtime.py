"""Program-owned forensic workflow. Only the coordinator commits durable state."""
from __future__ import annotations

import json
import os
import math
import pf_policy as policy
import re
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime
from pathlib import Path

from pf_bridge import ContentBridge
from pf_catalog import CapabilityBroker,CatalogError
from pf_adapters import default_registry as adapter_registry, local_tool_paths
import pf_experts
import pf_formats
import pf_subcluster
from pf_content_io import ContentIO,TOOLS as CONTENT_TOOLS,CONTENT_TOOL_SPECS
from pf_store import Journal, Pool, Permit, atomic, digest, encode
from pf_media import MediaService
from pf_session import PiSession, SessionError
from pf_reason import load_specs as raw_specs, validate_graph, priority, prompt, decide, check_format as _reason_check_format, _answers_equivalent as _reason_answers_equivalent, _read_items as _reason_read_items, _values as _reason_values
import pf_understand as understand


def load_specs(task):
    specs = understand.attach(raw_specs(task))
    validate_graph(specs)
    scope_file = Path(task) / 'evaluation-scope.json'
    policy = scope_file
    if policy.is_file():
        scope = json.loads(policy.read_text(encoding='utf-8'))
        if set(scope['questions']) != set(specs) or scope['paper'] != digest(specs):
            raise ValueError('评测许可范围与卷面不匹配')
        for q,spec in specs.items():
            spec['intent']['coverage'] = scope['coverage']
            spec['dispatch'] = scope['questions'][q] is True
    return specs

TERMINAL = {'verified', 'verified_light', 'conflict', 'insufficient', 'blocked', 'failed'}

from pf_gates import GatesMixin, _is_multi_choice_spec
from pf_scheduler import SchedulerMixin
from pf_prompts import (
    PromptsMixin, CONTROL_FIELD_SCOPE, control_keys_for,
    CONTEXT_LIMIT_BYTES, CONTEXT_LIMIT_CHARS, CONTEXT_STAGES, CONTEXT_KEEP_TEXT,
)


def read_status(task):
    root = Path(task) / 'runtime'
    path = root / 'status.json'
    view = None
    for attempt in range(5):
        try:
            view = json.loads(path.read_text(encoding='utf-8'))
            break
        except FileNotFoundError:
            return {'state': 'idle'}
        except (PermissionError, OSError, ValueError):
            if attempt == 4:
                return {'state': 'idle'}
            time.sleep(0.01 * (attempt + 1))
    if view['state'] == 'running':
        owner = Permit(root / 'owner.lock')
        if owner.acquire():
            owner.release()
            view.update(state='interrupted', active=0)
    return view


def stop(task):
    task_p = Path(task)
    view = read_status(task_p)
    if view['state'] != 'running':
        return view['state']
    atomic(task_p / 'runtime' / ('stop-' + view['run_id']), {'requested': time.time()})
    return 'stop_requested'


def harvest(task, cancel=False):
    root = Path(task) / 'runtime'
    flag = root / 'harvest.flag'
    view = read_status(Path(task))
    if cancel:
        try:
            flag.unlink()
        except FileNotFoundError:
            pass
        return {'state': view.get('state', 'idle'), 'harvest_active': False}
    root.mkdir(parents=True, exist_ok=True)
    atomic(flag, {'requested': time.time()})
    return {'state': view.get('state', 'idle'), 'harvest_active': True}


_PARAM_SLIP_MARKERS = (
    'code 不能为空', 'command 不能为空', '执行参数仅允许', '重复工具及参数',
    'batch 中所有', 'batch 须为', 'batch 每项', 'batch 子调用',
    '期待 JSON 对象', '缺答案或回执引用', 'evidence 含不存在', 'invalid_action',
    'args only allow', 'schema fields only', 'timeout 必须', 'timeout must',
    'lc_files', 'files 必须为', 'files 超出', 'lc_file allows',
)


def _is_param_slip(why: str) -> bool:
    s = str(why or '')
    return any(m in s for m in _PARAM_SLIP_MARKERS)


def select(specs, task, questions=None, blocks=None):
    keys = set(specs)
    if blocks:
        ids = {b.upper() for b in ([blocks] if isinstance(blocks, str) else blocks)}
        raw_b = json.loads((Path(task) / 'blocks.json').read_text(encoding='utf-8-sig'))
        data = raw_b.get('blocks', []) if isinstance(raw_b, dict) else (raw_b if isinstance(raw_b, list) else [])
        matched = [b for b in data if isinstance(b, dict) and str(b.get('id', '')).upper() in ids]
        if {str(b['id']).upper() for b in matched} != ids:
            raise ValueError('未知板块')
        keys = {str(q).upper() for b in matched for q in b['questions']}
    if questions is not None:
        wanted = {str(q).upper() for q in questions}
        if not wanted <= keys:
            raise ValueError('题号不存在或不属于指定板块')
        keys = wanted
    if not keys or not keys <= set(specs):
        raise ValueError('选题范围为空或含未知题号')
    return keys


def fresh(q, previous, fingerprint):
    return dict(qid=q, revision=previous.get('revision', 0), version=previous.get('version', 0) + 1,
                fingerprint=fingerprint, role='solve', status='pending', reason='', solve={}, verify={},
                receipts={'solve': [], 'verify': []}, turn=0, attempt=0, next_call=None, metrics={})


class Runtime(GatesMixin, PromptsMixin, SchedulerMixin):
    def __init__(self, task, media_root, session, *, model_key, workers=4, model_slots=2,
                 tool_slots=4, timeout=120, budget=3600, turns=10, retries=2,
                 max_calls=0, reserve_mb=128, cost_budget=0, disk_slots=2, disk_group=None, pool_root=None, mode='all', rerun=False, questions=None, blocks=None,
                 session_mode='legacy', question_window=0, session_slots=0, verify_slots=0,
                 pi_max_live=0, idle_seconds=180, idle_turns=2, rpc_factory=None,
                 model_mode='online', schedule_policy='pipelined', reopen_limit=0,
                 context_limit_tokens=0, compact_soft_tokens=0, compact_turn_interval=0,
                 block_sessions=False, block_max_questions=0, verify_mode='directed',
                 max_question_tokens=0, reopen_budget_scale=0.65, reopen_l2=None,
                 group_size=0, fast_sweep_tools=0):
        self.task = Path(task).resolve()
        self.root = self.task / 'runtime'
        self.media_root = Path(media_root).resolve(strict=True)
        if not self.media_root.is_dir() or self.task.is_relative_to(self.media_root):
            raise ValueError('必须指定独立的只读检材目录，不可包含任务目录')
        if self.media_root.is_relative_to(self.root):
            raise ValueError('检材与程序产物不可重叠')
        if not (1 <= workers <= 64 and 1 <= model_slots <= 32 and 1 <= tool_slots <= 64):
            raise ValueError('资源配额越界')
        if not (0 < timeout <= 86400 and 0 <= budget <= 604800 and 1 <= turns <= 64 and 0 <= retries <= 8):
            raise ValueError('运行预算越界')
        if mode not in ('all','solve','verify'):
            raise ValueError('未知运行模式')
        if max_calls < 0 or reserve_mb < 0:
            raise ValueError('资源限额不得为负数')
        if session_mode not in ('legacy', 'rpc', 'rpc-tools'):
            raise ValueError('未知 session_mode')
        if schedule_policy not in ('auto', 'pipelined', 'solve_first'):
            raise ValueError('未知 schedule_policy')
        if not (0 <= reopen_limit <= 5):
            raise ValueError('reopen_limit 越界')
        if verify_mode not in ('directed', 'blind', 'tiered'):
            raise ValueError('未知 verify_mode')
        if not (0 <= session_slots <= 64 and 0 <= verify_slots <= 64 and 0 <= pi_max_live <= 128 and 0 <= question_window <= 10000):
            raise ValueError('会话/题窗配额越界')
        if session_slots and verify_slots > session_slots:
            raise ValueError('verify_slots 不得高于 session_slots')
        self.max_calls, self.reserve_mb = max_calls, reserve_mb
        self.session, self.model_key = session, model_key
        self.session_mode, self.question_window = session_mode, int(question_window or 0)
        self.session_slots, self.verify_slots = int(session_slots or 0), int(verify_slots or 0)
        self.pi_max_live = int(pi_max_live or 0)
        self.idle_seconds, self.idle_turns = idle_seconds, idle_turns
        self.model_mode = 'local' if str(model_mode or '').lower() == 'local' else 'online'
        self.schedule_policy = schedule_policy
        if schedule_policy == 'auto' and mode == 'all':
            self.resolved_schedule = 'solve_first' if (self.model_mode == 'local' or model_slots <= 3) else 'pipelined'
        elif schedule_policy == 'solve_first' and mode == 'all':
            self.resolved_schedule = 'solve_first'
        else:
            self.resolved_schedule = 'pipelined'
        self.schedule_phase = 'solve_sweep' if self.resolved_schedule == 'solve_first' else 'pipelined'
        self.reopen_limit = int(reopen_limit or 0)
        if context_limit_tokens and int(context_limit_tokens) > 0:
            self.context_limit_tokens = max(4096, int(context_limit_tokens))
        else:
            self.context_limit_tokens = 1_000_000 if self.model_mode == 'online' else 32_768
        if compact_soft_tokens and int(compact_soft_tokens) > 0:
            self.compact_soft_tokens = int(compact_soft_tokens)
        elif self.model_mode == 'local' and self.context_limit_tokens >= 256_000:
            # Local single-node servers (e.g. DGX Spark at 4 concurrency) degrade sharply
            # above ~50k tokens/slot (4x KV-cache pressure, 240s thinking timeouts, context rot);
            # compact at 44k while preserving 100% of warm scratch/ files & SQLite state.
            self.compact_soft_tokens = 44_000
        else:
            # Online 1M caps soft compaction at 128k; smaller local windows (16k/32k/64k/128k)
            # use 65% dynamically (compact_soft_tokens=0).
            self.compact_soft_tokens = 128_000 if self.model_mode == 'online' else 0
        self.compact_turn_interval = max(0, int(compact_turn_interval if compact_turn_interval is not None else 0))
        self.block_sessions = bool(block_sessions)
        self.block_max_questions = max(0, min(32, int(block_max_questions or 0)))
        raw_gs = int(group_size or 0)
        if raw_gs > 0:
            self.group_size = max(1, min(6, raw_gs))
        elif self.block_sessions and self.model_mode == 'local' and mode == 'all':
            self.group_size = 3
        else:
            self.group_size = 1
        raw_fst = int(fast_sweep_tools or 0)
        if raw_fst > 0:
            self.fast_sweep_tools = max(4, min(24, raw_fst))
        elif self.model_mode == 'local' and self.reopen_limit > 0 and mode == 'all':
            self.fast_sweep_tools = 10
        else:
            self.fast_sweep_tools = 0
        self.verify_mode = str(verify_mode or 'directed')
        self.max_question_tokens = max(0, int(max_question_tokens or 0))
        self.reopen_budget_scale = max(0.25, min(1.0, float(reopen_budget_scale if reopen_budget_scale is not None else 0.65)))
        self.reopen_l2 = (self.verify_mode != 'tiered') if reopen_l2 is None else bool(reopen_l2)
        self.started_at_iso = None
        self.harvestfile = self.root / 'harvest.flag'
        self.rpc_factory = rpc_factory
        self.sessions = None
        self.tool_gateway = None
        self.async_jobs = None
        self.vc_mount_log = self.root / 'vc_mounts.jsonl'
        self.prestudy = {}
        self.meta_dir = None
        self.subblocks = {}
        self.question_subblock = {}
        self.question_subcluster = {}
        self.root_blocks = {}
        self.root_block_titles = {}
        self.question_root_block = {}
        self.block_recon_ready = set()
        self._dynamic_subblock_seq = {}
        self._callback_contexts = {}
        self._callback_lock = threading.Lock()
        self._readers_lock = threading.Lock()
        self._counters_lock = threading.Lock()
        self._block_pitfalls = {}
        self._block_pitfalls_lock = threading.Lock()
        self._group_member_owner = {}
        self._group_lock = threading.Lock()
        self._evidence_tz_cache = {}
        self._evidence_tz_lock = threading.Lock()
        self._closed_early = False
        self._image_trees = {}
        self._local_image_trees = self._image_trees
        self._local_tree_lock = threading.Lock()
        self.active_questions = set()
        self.pool = Pool(pool_root or Path.home() / '.pi-forensics' / 'resource-locks')
        self.workers, self.models, self.tools = workers, model_slots, tool_slots
        self.timeout, self.budget, self.turns, self.retries = timeout, budget, turns, retries
        self.mode, self.rerun = mode, rerun
        self.specs = load_specs(self.task)
        self.order = validate_graph(self.specs)
        self.requested = select(self.specs, self.task, questions, blocks)
        self.keys = set(self.requested)
        self.fanout = dict.fromkeys(self.order, 0)
        for q in reversed(self.order):
            if q in self.keys:
                for dep in self.specs[q]['deps']:
                    self.keys.add(dep)
                    self.fanout[dep] += 1
        self.running = {}
        self.halt = threading.Event()
        self.state = 'running'
        self.rows = {}
        self.previous = {}
        self.last_publish = 0
        self.counters = dict(model_calls=0, tool_calls=0, retries=0, rate_limited=0,
                             audit_calls=0, peak_audits=0, peak_models=0, peak_tools=0, peak_workers=0,
                             first_candidate_s=None, first_verified_s=None, reused=0)
        if not math.isfinite(cost_budget) or cost_budget < 0 or not 1 <= disk_slots <= 32:
            raise ValueError('成本或磁盘配额不合法')
        self.disks = dict.fromkeys(policy.devices(self.media_root,disk_group),disk_slots)
        n = max(1,sum(self.specs[q].get('dispatch',True) for q in self.keys))
        if not self.budget:
            self.budget = max(3600, min(28800, n * 180))
        per_q = max(64, turns * 8.0) if self.mode == 'all' else max(28, turns * 3.6)
        self.cost_budget = cost_budget or n * per_q
        self.cost_cap = self.cost_budget * max(.15, 1/n)
        self.floor = .70*self.cost_budget/n
        self.cap = max(1,math.floor(max(.15,1/n)*max_calls)) if max_calls else math.inf
        self.costs = dict.fromkeys(self.keys,0.)
        self.calls = dict.fromkeys(self.keys,0)
        self.q_tokens = dict.fromkeys(self.keys, 0)
        self.queued, self.estimate = {}, {}
        self.latencies=[]
        self.counters.update(cost=0.,tokens=0,tool_wait_s=0.,replans=0,duplicates=0,final_calls=0,
                             physical_reads=0,read_mib=0.,model_window=self.models,candidates=0,
                             replay_wait_s=0.,replay_s=0.,replay_bytes=0,
                             context_trims=0,context_max_bytes=0,context_max_chars=0,
                             context_limits=0,adapter_calls=0,format_probes=0,
                             unsupported_formats=0,expert_selected=0,expert_loads=0,
                             sessions_created=0,solve_sessions_created=0,verify_sessions_created=0,
                             sessions_active_peak=0,session_prompt_tokens=0,session_completion_tokens=0,
                             session_cache_tokens=0,session_model_calls=0,session_tool_calls=0,handoffs=0,
                             session_compactions=0,reopens=0,
                             tiered_fast_l2=0,tiered_light_verify=0,tiered_targeted_verify=0,
                             freeze_reused_audits=0,freeze_replayed=0,
                             closing_nudges=0,token_cap_stops=0,
                             context_rotations=0,dynamic_splits=0,straggler_detaches=0,work_steals=0,
                             zero_model_direct=0,decoy_flag_nudges=0,format_gate_nudges=0,
                             pivot_nudges=0,password_verify_nudges=0,
                             group_batch_solved=0,pass1_deferred=0,
                             group_hard_ejects=0,prestudy_recon_blocks=0,full_load_scout_yields=0,
                             sessions_by_expert={})
        self.admitted=set()

    def measure(self):
        elapsed=max(.001,time.monotonic()-self.started)
        self.counters.update(model_p50_s=policy.percentile(self.latencies,.5),
                             model_p95_s=policy.percentile(self.latencies,.95),
                             token_s=round(self.counters['tokens']/elapsed,2),
                             calls_s=round(self.counters['model_calls']/elapsed,3),
                             rate_429=self.counters['rate_limited']/max(1,self.counters['model_calls']),
                             goodput=round(60*self.counters['candidates']/elapsed,3),
                             admitted=len(self.admitted))

    def adapter_capability_inventory(self):
        if not getattr(self,'adapters',None):return {}
        try:return self.adapters.capability_inventory()
        except Exception:return {}

    def capabilities_view(self):
        merged=policy.capability_inventory(self.available_tools())
        for cap,entry in self.adapter_capability_inventory().items():
            if cap in merged:
                merged[cap]=dict(merged[cap],adapters=entry.get('adapters',[]),
                                 available=bool(merged[cap].get('available') or entry.get('available')))
            else:
                merged[cap]={'available':bool(entry.get('available')),'tools':[],
                             'adapters':entry.get('adapters',[])}
        return merged

    def capabilities_prompt_view(self):
        full=self.capabilities_view()
        slim={}
        for k,v in full.items():
            if not isinstance(v,dict):continue
            row={'available':bool(v.get('available'))}
            if v.get('tools'):row['tools']=v['tools']
            if v.get('adapters'):row['adapters']=v['adapters']
            slim[k]=row
        return slim

    def adapters_view(self):
        if not getattr(self,'adapters',None):return []
        rows=[]
        for aid in sorted(self.adapters._entries):
            e=self.adapters.get(aid)
            if e and e.get('available'):
                rows.append({'capability_id':aid,'tool':e.get('tool'),
                             'params':sorted((e.get('params') or {}).keys())})
        return rows

    def local_tools_view(self):
        tools=getattr(self,'local_tools',{}) or {}
        core={'tshark','capinfos','exiftool','ffprobe','ffmpeg','regipy','hayabusa','chainsaw',
              'lovelycarve','sevenzip','7z','strings','sqlite3','fls','icat','mmls',
              'volatility3','vol','jadx','apktool','yara','tesseract'}
        slim={k:v.get('path') for k,v in sorted(tools.items())
              if k.lower() in core and isinstance(v,dict) and v.get('path')}
        if not slim:
            slim={k:v.get('path') for k,v in sorted(tools.items())[:12] if isinstance(v,dict) and v.get('path')}
        return slim

    def capability_available(self,cap):
        names=policy.CAPS.get(cap,[cap])
        if any(t in self.available_tools() for t in names):return True
        if getattr(self,'adapters',None) and self.adapters.has_capability(cap):return True
        return False

    def cancelled(self):
        return self.halt.is_set() or self.stopfile.exists() or time.monotonic() >= self.end

    def save(self, row, kind, token=None):
        self.store.save(row, kind, token or (self.store.epoch, row['revision']))
        self.rows[row['qid']] = row

    def done(self, row):
        return row['status'] in TERMINAL or (self.mode == 'solve' and row['status'] == 'drafted')

    def publish(self, force=False):
        if not force and time.monotonic() - self.last_publish < .5:
            return
        self.last_publish = time.monotonic()
        self.counters['model_window']=self.pool.window(self.model_key,self.models)
        self.measure()
        questions = {}
        for q, r in {**self.previous, **self.rows}.items():
            dec = r.get('decision') or {}
            qrow = dict(in_scope=q in self.keys, status=r['status'], reason=r['reason'], version=r['version'],
                        answer=r['solve'].get('answer', ''), conf=dec.get('conf'),
                        confidence_pct=dec.get('confidence_pct'), tier=dec.get('tier'),
                        role=r['role'], turn=r['turn'], revision=r['revision'],cost=self.costs.get(q),
                        tokens=self.q_tokens.get(q, 0), reopen_count=r.get('reopen_count', 0),
                        token_cap_hit=bool(r.get('token_cap_hit', False)),
                        checkpoint=r.get('checkpoint',False),gap=r.get('gap'))
            if r.get('detail'):
                qrow['detail'] = str(r['detail'])[:300]
            questions[q] = qrow
        mounts={}
        if hasattr(self,'content') and self.content is not None:
            for name,lc in sorted(getattr(self.content,'_lc_sources',{}).items()):
                if lc is not None and hasattr(lc,'mount_info'):
                    try:mounts[name]=lc.mount_info()
                    except Exception:mounts[name]={'mode':'unknown','coverage':'unavailable'}
        format_gaps=[]
        try:
            if hasattr(self,'content') and self.content is not None:
                format_gaps=self.content.format_gaps()
        except Exception:
            format_gaps=[]
        with self._counters_lock:
            if getattr(self,'sessions',None) is not None:
                try:
                    sm=self.sessions.summary()
                    for k,v in sm.items():
                        if k!='mode': self.counters[k]=v
                    self.counters['sessions_active_peak']=max(int(self.counters.get('sessions_active_peak') or 0),
                                                              int(sm.get('sessions_active') or 0))
                except Exception:
                    pass
            metrics_snapshot = dict(self.counters)
        self.view = dict(run_id=self.store.epoch, state=self.state, pid=os.getpid(),
                         total=len(self.keys), active=len(self.running), questions=questions,
                         done=sum(self.done(r) for r in self.rows.values()),
                         verified=sum(r['status']=='verified' for r in self.rows.values()),
                         verified_light=sum(r['status']=='verified_light' for r in self.rows.values()),
                         schedule_policy=self.resolved_schedule, schedule_phase=self.schedule_phase,
                         reopen_limit=self.reopen_limit, reopen_l2=self.reopen_l2,
                         block_sessions=self.block_sessions, verify_mode=self.verify_mode,
                         max_question_tokens=self.max_question_tokens,
                         reopen_budget_scale=self.reopen_budget_scale,
                         harvest_active=bool(self.harvestfile.exists()),
                         started_at=self.started_at_iso,
                         elapsed_s=round(time.monotonic() - self.started, 2),
                         metrics=metrics_snapshot, updated_at=datetime.now().isoformat(timespec='seconds'))
        if getattr(self,'sessions',None) is not None:
            try:
                self.view['sessions']=self.sessions.public_state()
            except Exception:
                pass
        if mounts:self.view['mounts']=mounts
        if format_gaps:self.view['format_gaps']=format_gaps[:32]
        try:
            if hasattr(self,'content') and self.content is not None:
                derived=self.content.derived_index()
                if derived:self.view['derived']=derived[:64]
                dstats=self.content.derived_status()
                if dstats.get('total'):self.view['derived_status']=dstats
        except Exception:
            pass
        atomic(self.root / 'status.json', self.view)

    def _replay_sig(self, row):
        """Deterministic signature of answer-bearing receipts for same-run audit replay reuse."""
        cited = set()
        for r0 in ('solve', 'verify'):
            cand = row.get(r0) or {}
            ev = cand.get('evidence') if isinstance(cand, dict) else None
            if isinstance(ev, list):
                cited.update(x for x in ev if isinstance(x, str))
        cards = []
        for role in ('solve', 'verify'):
            for c in (row.get('receipts') or {}).get(role) or []:
                if c.get('status') in ('ok', 'empty') and (not cited or c.get('call_id') in cited):
                    cards.append((role, c.get('call_id'), c.get('tool'), c.get('sha256'), c.get('source_sha256')))
        return digest([row.get('candidate_hash'), sorted(cited), cards])

    def _get_reader(self, qid, role):
        with self._readers_lock:
            meta = self.readers.get((qid, role))
            if meta is None:
                meta = ContentIO(self, self.content, self.run_dir, role)
                self.readers[(qid, role)] = meta
            return meta

    def valid(self, row, verified_sources=None, replay=False, check_sources=False):
        ctx = verified_sources if isinstance(verified_sources, dict) and isinstance(verified_sources.get('content_receipts'),dict) else None
        sources = {} if verified_sources is None else verified_sources
        # Only answer-bearing (cited) receipts must reproduce exactly on
        # replay. Exploratory run_python stdout may legitimately contain
        # cwd/timestamps; the receipt bytes are still authenticated via
        # ContentIO.valid() and source hashes are checked for cited inputs.
        cited=set()
        for r0 in ('solve','verify'):
            cand=row.get(r0) or {}
            ev=cand.get('evidence') if isinstance(cand,dict) else None
            if isinstance(ev,list):
                cited.update(x for x in ev if isinstance(x,str))
        for role in ('solve','verify'):
            for receipt in row['receipts'][role]:
                if receipt.get('tool') in CONTENT_TOOLS and 'role' in receipt:
                    meta = self._get_reader(row['qid'], role)
                    if receipt.get('status') not in ('ok','empty'):
                        # Failed/timeout tool calls are retained for audit but never
                        # carry evidence; they must not invalidate later verified candidates.
                        continue
                    ok = bool(meta) and meta.valid(receipt)
                    if ctx is not None: ok = ok and ctx['content_receipts'].get(receipt['call_id'],{}).get('sha256')==receipt.get('sha256')
                    if ok and receipt.get('status') in ('ok','empty') and receipt.get('call_id') in cited:
                        if replay:
                            # Adapter outputs are auxiliary analysis, never direct
                            # citation evidence; verify receipt bytes only during
                            # batch validation to avoid re-running heavy tools.
                            if receipt.get('tool')!='run_adapter':
                                ok = meta.replay(receipt)
                        elif check_sources:
                            ok = meta.sources_intact(receipt)
                    if not ok: return False
                elif receipt.get('status') == 'ok' and not self.media.validate(receipt, verified_sources=sources):
                    return False
        return True

    def _source_lock_key(self, source):
        return 'source:'+digest([str(self.media_root),'source',str(source)])


    def _source_lock_count(self, source):
        """Read-only content access shares the source lock; writers are rare."""
        src=self.content.studies.sources.get(source) or {}
        src_path = str(src.get('path') or '')
        if src.get('kind')=='image' or (src_path and any(
                lc and lc.image.endswith(src_path) for lc in self.content._lc_sources.values())):
            return max(1, self.tools)
        return 1

    def _target_lock_key(self, mid):
        if isinstance(mid,str) and mid.startswith('content:'):
            fid=mid[8:]
            if fid in self.content._sources:
                src=self.content.raw_item(fid).get('source')
                if src:return self._source_lock_key(src)
        return 'media:'+digest([str(self.media_root),str(mid)])

    def _merge_receipt_locks(self, resources, receipts):
        for card in receipts:
            if card.get('status')!='ok':continue
            srcs=set()
            if card.get('tool') in CONTENT_TOOLS:
                if card.get('tool') in ('run_python','run_command'):
                    for fid in card.get('source_version') or []:
                        if isinstance(fid,str) and fid.startswith('lc:'):
                            mid=fid.split(':',2)[1]
                            row=self.content._sources.get(mid)
                            if row and row.get('source'):srcs.add(row['source'])
                        else:
                            row=self.content._sources.get(fid)
                            if row and row.get('source'):srcs.add(row['source'])
                else:
                    row=self.content._sources.get(card.get('media_id'))
                    if row and row.get('source'):srcs.add(row['source'])
            if srcs:
                for src in srcs:resources[self._source_lock_key(src)]=self._source_lock_count(src)
            else:
                resources[self._target_lock_key(card.get('media_id',''))]=1
        return resources

    def row_lock_resources(self, row):
        resources={**self.disks,'tools':self.tools}
        for cards in row.get('receipts',{}).values():
            self._merge_receipt_locks(resources,cards)
        return resources

    def _row_replay_bytes(self, row):
        total=0
        for cards in row.get('receipts',{}).values():
            for card in cards:
                if card.get('status')!='ok':continue
                if card.get('tool') in ('run_python','run_command'):
                    for fid in card.get('source_version') or []:
                        if isinstance(fid,str) and fid.startswith('lc:'):
                            total+=int(card.get('lc_size') or 0)
                        else:
                            rowc=self.content._sources.get(fid)
                            if rowc:total+=int(rowc.get('size') or 0)
                elif card.get('tool') in CONTENT_TOOLS:
                    if card.get('tool')=='lc_path':
                        total+=int(card.get('lc_size') or 0)
                    else:
                        rowc=self.content._sources.get(card.get('media_id'))
                        if rowc:total+=int(rowc.get('size') or 0)
        return total

    def take_wait(self, resources):
        started=time.monotonic()
        while not self.cancelled():
            held=self.pool.take(resources)
            if held:return held,time.monotonic()-started
            time.sleep(.05)
        raise InterruptedError('资源等待取消')

    def batch_valid(self, row, sources):
        has_content=any(r.get('tool') in CONTENT_TOOLS for cards in row.get('receipts',{}).values() for r in cards)
        while not self.cancelled():
            held = self.pool.take(self.row_lock_resources(row))
            if held:
                try:
                    return self.valid(row, sources, replay=has_content)
                finally:
                    for token in held:
                        token.release()
            time.sleep(.05)
        raise InterruptedError('批量复核取消')

    def prepare(self):
        self.media = MediaService(self.media_root, self.root / 'media')
        self.media.cancelled = self.cancelled
        project_root=Path(__file__).resolve().parents[1]
        self.broker=CapabilityBroker(project_root)
        try:self.adapters=adapter_registry(project_root)
        except Exception:self.adapters=None
        try:self.local_tools=local_tool_paths(project_root)
        except Exception:self.local_tools={}
        self.registry_paths={}
        if self.adapters is not None:
            for aid in sorted(self.adapters._entries):
                item=self.adapters.get(aid) or {}
                if item.get('available'):
                    self.registry_paths[aid]={'path':item['path'],'version':item.get('version',''),
                                              'sha256':item.get('sha256','')}
            try:
                atomic(self.run_dir/'adapters.json',
                       {'schema':'pf-adapters-manifest-v1','adapters':self.registry_paths,
                        'expert_packages':sorted(pf_experts.load_packages(project_root))})
            except OSError:pass
        self.content=ContentBridge(self)
        self.readers={};self.content_sources={k:self.content.fingerprint(k) for k in self.content._sources}
        self.catalog = self.media.catalog()
        self.by_id = {str(item['id']): item for item in self.catalog}
        self.identity = digest([str(self.media_root), self.catalog, self.media.tools, self.model_key,
                                [digest(Path(__file__).with_name(f).read_bytes().hex()) for f in
                                 ('pf_runtime.py','pf_session.py','pf_reason.py','pf_media.py','pf_understand.py','pf_misc.py','pf_policy.py','pf_analysis.py','pf_content.py','pf_content_io.py','pf_bridge.py','pf_workbench.py','lc_bridge.py','pf_exec.py','pf_formats.py','pf_derive.py','pf_adapters.py','pf_experts.py','pf_session_manager.py','pf_rpc.py','pf_tool_gateway.py')]])
        self.expert_routing={}
        block_hints={}
        # Parse blocks.json FIRST so root_blocks / question_root_block / root_block_titles
        # are available when content_scope() runs inside expert_routing!
        block_hints = {}
        block_chains = {}
        self.question_group = {}
        self.question_heavy = {}
        self.subblocks = {}
        self.question_subblock = {}
        self.question_subcluster = {}
        self.root_blocks = {}
        self.root_block_titles = {}
        self.question_root_block = {}
        self.block_recon_ready = set()
        self._dynamic_subblock_seq = {}
        raw_blocks = []
        try:
            blocks_path = self.task / 'blocks.json'
            if blocks_path.is_file():
                bdata = json.loads(blocks_path.read_text(encoding='utf-8-sig'))
                brows = bdata.get('blocks', bdata) if isinstance(bdata, dict) else bdata
                if isinstance(brows, list):
                    for blk in brows:
                        if not isinstance(blk, dict):
                            continue
                        bid = str(blk.get('id') or '').strip().upper()
                        _rb_base = bid.split('-', 1)[0] if bid else ''
                        root_bid = re.sub(r'^([A-Z]+\d+)[A-Z]+$', r'\1', _rb_base) if _rb_base else ''
                        bexp = str(blk.get('expert') or '').lower()
                        bchain = str(blk.get('chain') or '').strip()
                        bt = ' '.join(str(blk.get(k) or '') for k in ('title', 'expert', 'chain'))
                        bqs = [str(bq).upper() for bq in (blk.get('questions') or []) if str(bq).upper() in self.specs]
                        if bid and bqs:
                            raw_blocks.append((bid, bqs))
                        for qkey in bqs:
                            block_hints[qkey] = bt
                            if bchain:
                                block_chains[qkey] = bchain
                            if root_bid:
                                self.question_group[qkey] = root_bid
                            if bexp in ('media', 'video', 'ocr'):
                                self.question_heavy[qkey] = 1
        except Exception:
            pass
        by_root = {}
        root_order = []
        for bid, bqs in raw_blocks:
            in_scope = [q for q in bqs if q in self.keys]
            if not in_scope:
                continue
            _rb_base = bid.split('-', 1)[0] or bid
            rb = re.sub(r'^([A-Z]+\d+)[A-Z]+$', r'\1', _rb_base) or _rb_base
            if rb not in by_root:
                by_root[rb] = []
                root_order.append(rb)
            for q in in_scope:
                if q not in by_root[rb]:
                    by_root[rb].append(q)
                bh = block_hints.get(q)
                if bh:
                    prev_t = self.root_block_titles.get(rb, '')
                    if bh not in prev_t:
                        self.root_block_titles[rb] = (prev_t + ' ' + bh).strip()
        for rb in root_order:
            self.root_blocks[rb] = list(by_root[rb])
            for q in by_root[rb]:
                self.question_root_block[q] = rb
        try:
            for q,s in self.specs.items():
                scoped_ids = [mid for mid in sorted(self.content_scope({'qid': q}))[:12] if mid in self.content._sources]
                scoped_paths=' '.join(
                    str(self.content.raw_item(mid).get('path') or '') + ' ' + str(self.content.raw_item(mid).get('source') or '')
                    for mid in scoped_ids
                )
                has_disk_image = any(
                    str(self.content.raw_item(mid).get('kind') or '').lower() in ('lc_image', 'disk_image', 'image', 'e01', 'raw_image')
                    or str(self.content.raw_item(mid).get('path') or '').lower().endswith(('.e01', '.ex01', '.dd', '.raw', '.img', '.vmdk', '.vhd', '.vhdx', '.aff4'))
                    for mid in scoped_ids
                )
                has_bare_pcap = any(
                    str(self.content.raw_item(mid).get('path') or '').lower().endswith(('.pcap', '.pcapng', '.cap'))
                    for mid in scoped_ids
                )
                carrier_is_disk = bool(has_disk_image and not has_bare_pcap)
                ctx_hint=(block_hints.get(q,'') + ' ' + scoped_paths).strip()
                item=pf_experts.routing(s,kinds=s.get('artifact_kinds'),capability_inventory=self.capabilities_view(),
                                        context_hint=ctx_hint,carrier_is_disk_image=carrier_is_disk,
                                        block_chain=block_chains.get(q,''))
                self.expert_routing[q]=item
            atomic(self.run_dir / 'expert-routing.json', self.expert_routing)
        except Exception:
            self.expert_routing={}
        for q in self.specs:
            if q not in self.question_group:
                rt_info=self.expert_routing.get(q) or {}
                sel=rt_info.get('selected') or []
                self.question_group[q]=str(sel[0]) if sel else ('m:' + ','.join(self.specs[q].get('media_ids') or ()))
            if q not in self.question_heavy:
                rt_info=self.expert_routing.get(q) or {}
                sel=[str(x).lower() for x in (rt_info.get('selected') or [])]
                self.question_heavy[q]=1 if (sel and sel[0] in ('media','video','ocr')) else 0
        # Level-2 Semantic Sub-Cluster classification within each natural root block:
        # preserves natural whole blocks as the shared-brain boundary (scratch/ + shared_facts.json),
        # while tagging per-question carrier/topic/tier so group batching stays coherent and
        # multi-tier blocks naturally solve Tier-0 host/key questions before Tier-1/2 encrypted carriers.
        try:
            self.question_subcluster, ordered_roots = pf_subcluster.classify_block_subclusters(
                self.root_blocks, self.specs, self.expert_routing, getattr(self, 'content', None)
            )
            if self.block_max_questions == 0:
                for rb, oqids in ordered_roots.items():
                    if oqids:
                        self.root_blocks[rb] = list(oqids)
                        by_root[rb] = list(oqids)
            if self.question_subcluster:
                atomic(self.run_dir / 'subclusters.json', {
                    'schema': 'pf-subclusters-v1',
                    'questions': self.question_subcluster,
                    'ordered_root_blocks': {rb: list(self.root_blocks.get(rb) or []) for rb in root_order},
                })
        except Exception:
            self.question_subcluster = {}
        # Keep coherent natural root blocks intact unless caller explicitly specifies
        # a static chunk cap (block_max_questions > 0).
        if self.block_max_questions == 0 or self.model_mode == 'local' or self.block_max_questions >= 8:
            grouped_blocks = [(rb, list(by_root[rb])) for rb in root_order]
        else:
            grouped_blocks = [(bid, [q for q in bqs if q in self.keys]) for bid, bqs in raw_blocks]
        cap = self.block_max_questions  # 0 => natural whole blocks (dynamic split at runtime)
        assigned_sb = set()
        for bid, in_scope in grouped_blocks:
            if not in_scope:
                continue
            if cap <= 0 or len(in_scope) <= cap:
                self.subblocks[bid] = list(in_scope)
                for q in in_scope:
                    self.question_subblock[q] = bid
                    assigned_sb.add(q)
            else:
                n_chunks = math.ceil(len(in_scope) / cap)
                chunk_sz = math.ceil(len(in_scope) / n_chunks)
                for idx in range(0, len(in_scope), chunk_sz):
                    chunk = in_scope[idx:idx + chunk_sz]
                    sb_id = f'{bid}#{idx // chunk_sz + 1}'
                    self.subblocks[sb_id] = list(chunk)
                    for q in chunk:
                        self.question_subblock[q] = sb_id
                        assigned_sb.add(q)
        # Fallback grouping by question_group for unassigned questions (e.g. cases without blocks.json)
        unassigned = [q for q in self.order if q in self.keys and q not in assigned_sb]
        if unassigned:
            by_grp = {}
            for q in unassigned:
                gk = re.sub(r'[^A-Za-z0-9_-]+', '_', str(self.question_group.get(q) or 'G0'))[:24] or 'G0'
                by_grp.setdefault(gk, []).append(q)
            for gk, qs in by_grp.items():
                rb = f'G_{gk}'
                self.root_blocks[rb] = list(qs)
                for q in qs:
                    self.question_root_block[q] = rb
                if cap <= 0 or len(qs) <= cap:
                    self.subblocks[rb] = list(qs)
                    for q in qs:
                        self.question_subblock[q] = rb
                else:
                    for idx in range(0, len(qs), cap):
                        chunk = qs[idx:idx + cap]
                        sb_id = f'{rb}#{idx // cap + 1}'
                        self.subblocks[sb_id] = list(chunk)
                        for q in chunk:
                            self.question_subblock[q] = sb_id
        # Module A: write read-only run-level metadata directory for out-of-band tool/tree lookup.
        self.meta_dir = self.run_dir / 'meta'
        try:
            self.meta_dir.mkdir(parents=True, exist_ok=True)
            merged_local_tools = dict(self.local_tools or {})
            for _tk, _tf, _note in (
                ('vc_mount', 'vc_mount.py', 'VeraCrypt 加密卷挂载与卸载'),
                ('png_repair', 'png_repair.py', 'PNG 头/CRC/宽高修复与隐藏像素提取'),
                ('malware_triage', 'malware_triage.py', '恶意样本静态速检与字符串/节区分析'),
                ('image_carrier', 'image_carrier.py', '镜像载体快速探测'),
                ('bitlocker_keys', 'bitlocker_keys.py', 'BitLocker 恢复密钥批量扫描'),
                ('mft_query', 'mft_query.py', 'NTFS $MFT 路径与时间线查询'),
                ('db_inventory', 'db_inventory.py', 'SQLite/MySQL/binlog/SQL 备份盘点'),
                ('residual_scan', 'residual_scan.py', '明文/残留凭证与配置速扫'),
                ('time_normalize', 'time_normalize.py', '多格式时间戳规范化'),
                ('mysql_ibd_reader', 'mysql_ibd_reader.py', 'InnoDB .ibd 与 binlog 离线解析'),
                ('keychain_unlock', 'keychain_unlock.py', 'iOS Keychain / Office / Zip / VeraCrypt 口令核验'),
                ('lmdb_reader', 'lmdb_reader.py', '纯Python零依赖 LMDB (.mdb/data.mdb，含v1/v2及已删页扫描) 速读'),
                ('win_triage', 'win_triage.py', 'Windows 注册表/Prefetch/Timeline/LevelDB 快速分诊'),
                ('capability_probe', 'capability_probe.py', '本地工具与 Python 库能力探测'),
                ('readpst_wsl', 'readpst_wsl.py', 'Outlook PST/OST 邮件解析'),
            ):
                _tp = project_root / 'tools' / _tf
                if _tk not in merged_local_tools and _tp.is_file():
                    merged_local_tools[_tk] = {
                        'path': str(_tp),
                        'kind': 'builtin-helper',
                        'iface': 'python',
                        'note': _note,
                    }
            for _tk, _env_key, _bin_name, _note in (
                ('diec', 'DIEC_BIN', 'diec', 'Detect It Easy 查壳 CLI'),
                ('idat', 'IDAT_BIN', 'idat', 'IDA Pro 无头分析 CLI'),
                ('jadx_abc', 'JADX_ABC_JAR', '', 'HarmonyOS ABC 反编译工具'),
            ):
                if _tk in merged_local_tools:
                    continue
                _cand = os.environ.get(_env_key, '').strip()
                if not _cand and _bin_name:
                    _cand = shutil.which(_bin_name) or shutil.which(_bin_name + '.exe') or ''
                if _cand and Path(_cand).is_file():
                    merged_local_tools[_tk] = {
                        'path': _cand,
                        'kind': 'env-cli',
                        'iface': 'cli',
                        'note': _note,
                    }
            atomic(self.meta_dir / 'tools_index.json', dict(
                schema='pf-tools-index-v1',
                adapters=self.adapters_view(),
                local_tools=merged_local_tools,
                content_tools=CONTENT_TOOL_SPECS,
                capabilities=self.capabilities_view(),
            ))
            pf_experts.export_playbooks(self.meta_dir / 'experts', project_root)
        except OSError:
            pass
        adapters_meta={}
        if self.adapters is not None:
            for aid,item in sorted(self.registry_paths.items()):
                adapters_meta[aid]={'version':item.get('version',''),'sha256':item.get('sha256','')}
        # P0: bind one session worker per (question, role), with the expert
        # package's knowledge/budget/verify profile recorded durably.
        if self.session_mode=='rpc-tools' and self.tool_gateway is None:
            try:
                from pf_tool_gateway import ToolGateway
                self.tool_gateway=ToolGateway(self.handle_tool_callback)
                self.tool_gateway.start()
            except Exception:
                self.tool_gateway=None
        try:
            from pf_session_manager import SessionManager
            self.sessions=SessionManager(
                self, self.specs, self.expert_routing, mode=self.session_mode,
                backend=self.session,
                binary=getattr(self.session,'binary','') or '',
                model=getattr(self.session,'model','') or '',
                provider=getattr(self.session,'provider','') or '',
                use_pi_profile=bool(getattr(self.session,'use_pi_profile',True)),
                session_slots=self.session_slots, verify_slots=self.verify_slots,
                pi_max_live=self.pi_max_live, idle_seconds=self.idle_seconds,
                idle_turns=self.idle_turns, tool_gateway=self.tool_gateway,
                rpc_factory=self.rpc_factory,
                context_limit_tokens=self.context_limit_tokens,
                compact_soft_tokens=self.compact_soft_tokens,
                compact_turn_interval=self.compact_turn_interval,
                block_sessions=self.block_sessions,
                question_subblock=self.question_subblock,
                question_root_block=self.question_root_block)
        except Exception:
            self.sessions=None
        try:
            from pf_async_jobs import AsyncJobManager
            self.async_jobs = AsyncJobManager()
        except Exception:
            self.async_jobs = None
        # Case-opening deterministic read-only pre-study (0 model calls):
        # pre-extract core DBs from .rar/.zip archives + build v3 fs_index + run fast LC 1.7 analyzers
        if self.mode == 'all' and getattr(self, 'content', None) is not None and not self.cancelled():
            has_real_heavy = bool(getattr(self.content, '_lc_sources', None))
            if not has_real_heavy:
                for mid, row in (self.content._sources or {}).items():
                    if row.get('lc'):
                        continue
                    try:
                        op = self.content.original_path(mid)
                        if op is not None and str(op).lower().endswith(('.rar', '.zip', '.7z')) and op.is_file() and op.stat().st_size >= 100_000:
                            has_real_heavy = True
                            break
                    except Exception:
                        continue
            if has_real_heavy:
                try:
                    import pf_prestudy
                    self.prestudy = pf_prestudy.run_case_prestudy(self, max_seconds=60.0) or {}
                except Exception:
                    self.prestudy = {}
            # Prestudy already ran LC 1.7 index/find/plugins or archive index/DB extraction:
            # immediately mark matching natural blocks recon_ready so idle slots can work-steal
            # without being blocked behind a slow scout question!
            if isinstance(self.prestudy, dict) and self.root_blocks and self.block_sessions:
                prestudy_ready_srcs = set()
                # pf_prestudy.run_case_prestudy() returns flat {src_name: doc}
                for sname, info in self.prestudy.items():
                    if not isinstance(info, dict):
                        continue
                    src_key = str(info.get('source') or sname)
                    is_ready = bool(
                        info.get('recon') or info.get('lc_results') or info.get('ran_plugins')
                        or info.get('archive_index') or int(info.get('extracted_count') or 0) > 0
                    )
                    if is_ready:
                        prestudy_ready_srcs.add(src_key)
                if prestudy_ready_srcs:
                    for rb, qids in self.root_blocks.items():
                        if rb in self.block_recon_ready:
                            continue
                        for q_rb in qids:
                            scoped_srcs = {
                                self.content.raw_item(m).get('source')
                                for m in self.content_scope({'qid': q_rb})
                                if m in self.content._sources
                            }
                            if scoped_srcs & prestudy_ready_srcs:
                                self.block_recon_ready.add(rb)
                                self.counters['prestudy_recon_blocks'] += 1
                                self._record_dynamic_split_event(
                                    'prestudy_recon_ready', root_block=rb,
                                    sources=sorted(scoped_srcs & prestudy_ready_srcs),
                                )
                                break
        session_meta={}
        if self.sessions is not None:
            for (q,role),rec in sorted(self.sessions.records.items()):
                session_meta.setdefault(q,{})[role]=dict(
                    session_id=rec.session_id, expert_id=rec.expert_id,
                    route=rec.route, verify_profile=rec.verify_profile,
                    budget_profile=dict(rec.budget_profile))
        manifest = dict(schema=2, cost_budget=self.cost_budget,disks=self.disks, content=[self.content.fingerprint(k) for k in self.content._sources], run_id=self.store.epoch, input=self.identity, specs=self.specs,
                        catalog=self.catalog, model=self.model_key, selected=sorted(self.requested),
                        paper=digest(self.specs), mode=self.mode, budget=self.budget, turns=self.turns,
                        timeout=self.timeout, retries=self.retries, workers=self.workers,
                        max_calls=self.max_calls, reserve_mb=self.reserve_mb,
                        model_slots=self.models, tool_slots=self.tools, media_root=str(self.media_root),
                        adapters=adapters_meta, local_tools=self.local_tools,
                        expert_packages=sorted(pf_experts.load_packages() or {}),
                        expert_routing={q:(self.expert_routing.get(q) or {}).get('selected',[]) for q in sorted(self.specs)},
                        session_policy=dict(mode=self.session_mode, question_window=self.question_window,
                                            session_slots=self.session_slots, verify_slots=self.verify_slots,
                                            pi_max_live=self.pi_max_live, idle_seconds=self.idle_seconds,
                                            idle_turns=self.idle_turns,
                                            model_mode=self.model_mode,
                                            schedule_policy=self.schedule_policy,
                                            resolved_schedule=self.resolved_schedule,
                                            reopen_limit=self.reopen_limit,
                                            reopen_l2=self.reopen_l2,
                                            context_limit_tokens=self.context_limit_tokens,
                                            compact_soft_tokens=self.compact_soft_tokens,
                                            compact_turn_interval=self.compact_turn_interval,
                                            block_sessions=self.block_sessions,
                                            block_max_questions=self.block_max_questions,
                                            subblocks_count=len(self.subblocks),
                                            verify_mode=self.verify_mode,
                                            max_question_tokens=self.max_question_tokens,
                                            reopen_budget_scale=self.reopen_budget_scale,
                                            strategy=('persistent_rpc_block_sessions'
                                                      if (self.session_mode!='legacy' and self.block_sessions)
                                                      else 'persistent_rpc_expert_sessions'
                                                      if self.session_mode!='legacy' else 'legacy_step_sessions')),
                        sessions=session_meta,
                        context=dict(limit_bytes=CONTEXT_LIMIT_BYTES,limit_chars=CONTEXT_LIMIT_CHARS,
                                     stages=[dict(observations=count,keep=keep,summary_chars=cap) for count,keep,cap in CONTEXT_STAGES],
                                     strategy=('persistent_rpc_incremental_with_structured_rebuild'
                                               if self.session_mode!='legacy' else 'stateless_each_turn_rebuild_from_structured_state'),
                                     text_arg_clip=CONTEXT_KEEP_TEXT,
                                     trim_order=['observation_count','summary_bytes','catalog_count','minimal_fallback'],
                                     overflow='context_limit'))
        self.manifest_hash = digest(manifest)
        atomic(self.run_dir / 'manifest.json', manifest)
        atomic(self.run_dir / 'routing.json', {q:s['intent'] for q,s in self.specs.items()})
        old = self.store.load()
        sources = {}
        for q in self.order:
            if self.cancelled():
                return
            spec = self.specs[q]
            versions = [self.rows.get(d, self.previous.get(d, {})).get('version') for d in spec['deps']]
            fp = digest([self.identity, spec, versions])
            r = old.get(q, {})
            if q not in self.keys:
                if not r:
                    continue
                if r['fingerprint'] != fp:
                    r = fresh(q, r, fp)
                    r.update(status='blocked', reason='题面、来源清单或上游版本改变，需重新求解')
                    self.store.save(r, 'invalidate_dependency', (self.store.epoch, r['revision']))
                self.previous[q] = r
                continue
            reset = not r or r.get('fingerprint') != fp or not self.batch_valid(r, sources)
            if reset or (self.rerun and q in self.requested and self.mode != 'verify'):
                r = fresh(q, r, fp)
            elif self.rerun and q in self.requested and self.mode == 'verify' and r['solve']:
                r.update(status='drafted', role='verify', verify={}, next_call=None, turn=0,
                         attempt=0, reason='', version=r['version']+1)
                r.pop('audit_pending',None)
                r.pop('deferred',None)
                r['closing']=False
                r.get('ledgers',{}).pop('verify',None)
                r['receipts']['verify'] = []
                r.pop('decision', None)
                for stale_k in ('verify_tier', '_audited_replay_sig', '_light_backup', 'gap', 'ready', 'token_cap_hit'):
                    r.pop(stale_k, None)
            elif r['status'] in ('failed','blocked','solving','verifying'):
                r.update(status='drafted' if r['role']=='verify' else 'pending', reason='', attempt=0)
            if r.pop('checkpoint',False):
                r.update(status='drafted' if r['role']=='verify' else 'pending',reason='',attempt=0,closing=False)
                policy.ledger(r)['switches']=0
                if r.get('deferred'): r['next_call']=r.pop('deferred')
                r.pop('ready',None)
                r.pop('gap',None)
            if self.mode == 'verify' and not r['solve']:
                r.update(status='blocked', reason='无有效的新内核候选，请先求解')
            requirements=spec.get('capability_requires',[])
            missing=[cap for cap in requirements if not self.capability_available(cap)]
            if not spec.get('dispatch', True):
                r.update(status='blocked', reason='evaluation_scope_excluded')
            elif missing:
                r.update(gap='capability_missing', missing=missing)
                self.checkpoint(r,'waiting_capability')
            elif spec['media_ids'] and not set(spec['media_ids'])<=self.media_available():
                r.update(gap='artifact_missing')
                self.checkpoint(r,'waiting_evidence')
            if r['status']=='verified':
                self.counters['reused'] += 1
            policy.ledger(r)
            self.save(r, 'prepare')
            self.publish()

    def permits(self, row):
        call = row['next_call']
        if row.get('audit_pending'):
            return self.pool.take(self.row_lock_resources(row))
        if not call:
            return self.pool.take_model(self.model_key,self.models)
        resources={**self.disks,'tools':self.tools}
        for mid in self.targets(row):
            if mid.startswith('content:'):
                fid=mid[8:]
                if fid in self.content._sources:
                    src=self.content.raw_item(fid).get('source')
                    if src:
                        resources[self._source_lock_key(src)]=self._source_lock_count(src)
                        continue
            resources[self._target_lock_key(mid)] = 1
        return self.pool.take(resources)

    def locate_page(self,row):
        spec=self.specs[row['qid']]
        offset=row['next_call']['args'].get('offset',0)
        items=[c for c in self.catalog if (not spec['media_ids'] or c['id'] in spec['media_ids']) and
               Path(c['path']).suffix.lower() in ('.json','.jsonl','.ndjson','.txt','.log','.csv')]
        items.sort(key=lambda c:understand.rank(c,spec))
        end=offset+4
        return items[offset:end], end if end<len(items) else None

    def is_content_call(self,call):
        tool=call.get('tool') if isinstance(call,dict) else None
        args=call.get('args') if isinstance(call,dict) else None
        if tool not in CONTENT_TOOLS:return False
        # probe_format exists in both layers; media_id selects the media layer.
        if tool=='probe_format' and isinstance(args,dict) and 'media_id' in args:return False
        return True

    def content_targets(self,row):
        call=row['next_call']
        if call['tool'] in ('run_python','run_command'):
            return ['exec:'+call['call_id']] if 'call_id' in call else ['exec']
        if not self.is_content_call(call):
            return [call['args']['media_id']] if isinstance(call.get('args'),dict) and 'media_id' in call['args'] else []
        args=call.get('args') or {}
        f=args.get('file')
        if f is None and isinstance(args.get('lc_file'),dict):
            f=args['lc_file'].get('file')
        if not isinstance(f,str):return ['content:unknown']
        entry=self.content._items.get(f)
        if not entry:return ['content:'+f]
        return ['content:'+entry['source']+':'+entry['path']]

    def _targets_for_call(self, row, call):
        if call['tool'] in ('run_python','run_command'):
            args = call.get('args') or {}
            raw_files = args.get('files')
            files = sorted(self.content_scope(row)) if raw_files is None else list(raw_files)
            lc_fids = [
                lf['file'] for lf in (args.get('lc_files') or [])
                if isinstance(lf, dict) and isinstance(lf.get('file'), str)
            ]
            return ['content:' + f for f in dict.fromkeys([*files, *lc_fids])]
        if self.is_content_call(call):
            args=call.get('args') or {}
            if call['tool'] in ('read_ref','time_calc','bg_job'):
                return []
            if call['tool']=='view_image':
                if args.get('scratch_path'):
                    return []
                fid=args.get('file') or (args.get('lc_file') or {}).get('file') if isinstance(args.get('lc_file'),dict) else args.get('file')
                return ['content:'+str(fid)] if fid else []
            fid=args.get('file') or (args.get('lc_file') or {}).get('file') if isinstance(args.get('lc_file'),dict) else args.get('file')
            return ['content:'+str(fid or 'unknown')]
        if call['tool']=='locate_records':
            page,_=self.locate_page(dict(row, next_call=call))
            return [item['id'] for item in page]
        return [call['args']['media_id']] if 'media_id' in (call.get('args') or {}) else []

    def targets(self,row):
        call=row['next_call']
        if isinstance(call, dict) and isinstance(call.get('batch'), list):
            seen=[]; seen_set=set()
            for sub in call['batch']:
                for t in self._targets_for_call(row, sub):
                    if t not in seen_set:
                        seen_set.add(t); seen.append(t)
            return seen
        return self._targets_for_call(row, call)

    def _invoke_single_call(self, row, call, directory):
        if self.is_content_call(call):
            self.content_authorize(row, call)
        else:
            policy.validate(self.media, call['tool'], call['args'], self.allowed(row))
        if call['tool'] == 'locate_records':
            query = call['args'].get('query')
            row_tmp = dict(row, next_call=call)
            sources, next_offset = self.locate_page(row_tmp)
            hits = []; errors = 0
            for item in sources:
                if self.cancelled(): return None
                card = self.media.call('search', dict(media_id=item['id'], query=query, limit=2))
                if card['status'] == 'ok':
                    hits.append(dict(media_id=item['id'], locator=card['locator'], call_id=card['call_id']))
                elif card['status'] != 'empty': errors += 1
            return dict(status='navigation', tool='locate_records', call_id=directory.name,
                        args=dict(call['args']),
                        summary=encode(dict(matches=hits, errors=errors, scanned=len(sources),
                                            next_offset=next_offset, partial=bool(errors or next_offset))))
        if call['tool'] == 'catalog_page':
            args = call['args']
            offset = args.get('offset', 0)
            search = args.get('query', '')
            if type(offset) is not int or offset < 0 or not isinstance(search, str):
                raise ValueError('invalid_action')
            scope = self.specs[row['qid']].get('media_ids')
            matches = [x for x in self.catalog if (not scope or x['id'] in scope)
                       and search.casefold() in x['path'].casefold()]
            if self.content._sources:
                for mid in sorted(self.content_scope(row)):
                    x = self.content.raw_item(mid)
                    hay = (str(x.get('source', '')) + '/' + str(x.get('path', ''))).casefold()
                    if search.casefold() in hay:
                        matches.append(dict(id=mid, path=x.get('path'), source=x.get('source'),
                                            size=x.get('size'), kind=x.get('kind', 'content')))
            for x in matches:
                x.setdefault('media_id', x.get('id'))
            return dict(status='navigation', tool='catalog_page', call_id=directory.name,
                        args=dict(call['args']),
                        summary=encode({'total': len(matches), 'page': matches[offset:offset+8]}))
        if self.is_content_call(call):
            return self.invoke_content(row, call, directory)
        return self.media.call(call['tool'], call['args'])

    def invoke(self, row, directory):
        call = row['next_call']
        if self.cancelled():
            return None
        if row.get('audit_pending'):
            if digest([row['solve'],row['receipts']['solve']]) != row['candidate_hash'] or not self.valid(row, replay=True):
                return dict(status='insufficient', reason='stale_evidence', conf=0.)
            profile=(self.sessions.verify_profile(row['qid'],'verify')
                     if getattr(self,'sessions',None) else None)
            loaded_vp = row.get('_loaded_verify_profile')
            if loaded_vp in ('time_normalized', 'cross_source') and profile in (None, '', 'independent_recompute'):
                profile = loaded_vp
            dec = decide(self.specs[row['qid']], row['solve'], row['verify'],
                         row['receipts']['solve'], row['receipts']['verify'],
                         verify_profile=profile)
            return dict(dec, _audited_replay_sig=self._replay_sig(row))
        if call:
            if isinstance(call, dict) and isinstance(call.get('batch'), list):
                batch_results = []
                for idx, sub in enumerate(call['batch']):
                    if self.cancelled():
                        return None
                    sub_dir = directory / f'b{idx}'
                    sub_dir.mkdir(parents=True, exist_ok=True)
                    card = self._invoke_single_call(row, sub, sub_dir)
                    if card is None:
                        return None
                    batch_results.append((sub, card))
                return dict(status='ok', batch_results=batch_results)
            return self._invoke_single_call(row, call, directory)
        step_cap = min(self.timeout, 95) if (self.model_mode == 'local' and row.get('closing')) else self.timeout
        timeout = min(step_cap, max(.05, self.end - time.monotonic()))
        if self.session_mode in ('rpc','rpc-tools') and getattr(self,'sessions',None) is not None:
            rec=self.sessions.binding(row['qid'],row['role'])
            if rec is None:
                raise RuntimeError('session_binding_missing')
            def prompt_for(full):
                if full:
                    text=self.build_prompt(row)
                    rec.sent_receipts=len(row['receipts'].get(row['role'],[]))
                    return text
                if getattr(rec, 'block_switch_from', None):
                    return self.build_block_switch_prompt(row, rec)
                return self.build_incremental_prompt(row,rec)
            cb_ctx=None
            if self.session_mode=='rpc-tools':
                profile=rec.budget_profile or {}
                limit=max(1,int(profile.get('max_tool_calls') or 100)-int(rec.tool_calls))
                cb_ctx=dict(session_id=rec.session_id,row=row,directory=directory,
                            receipts=[],max_tools=limit,lock=threading.Lock())
                with self._callback_lock:
                    self._callback_contexts[rec.session_id]=cb_ctx
            try:
                result=self.sessions.run_for(row['qid'],row['role'],directory,timeout,
                                             self.cancelled,prompt_for)
            finally:
                if cb_ctx is not None:
                    with self._callback_lock:
                        self._callback_contexts.pop(rec.session_id,None)
            if cb_ctx is not None and cb_ctx['receipts']:
                result['callbacks']=list(cb_ctx['receipts'])
            text=result.pop('_prompt_text','')
            return dict(result, prompt_sha256=digest(text))
        text = self.build_prompt(row)
        result = self.session.run(text, directory, timeout, self.cancelled)
        if getattr(self,'sessions',None) is not None:
            rec=self.sessions.binding(row['qid'],row['role'])
            if rec is not None:
                rec.sent_receipts=len(row['receipts'].get(row['role'],[]))
                rec.prompts_sent+=1
        return dict(result, prompt_sha256=digest(text))

    def _public_receipt(self, card):
        keep=('call_id','tool','status','summary','media_id','content_source','locator',
              'source_sha256','sha256','artifact_kind','format_feedback','format_gap',
              'complete','total','start','columns','tables','coverage','size',
              'result_origin','result_sha256','lc_path','lc_size','exit_code')
        return {k:card.get(k) for k in keep if k in card}

    def execute_tool_card(self, row, tool, args, directory):
        """Execute one authorized tool for the callback gateway (P2).

        Reuses the same validation and receipt producers as the legacy action
        path.  It does not mutate the row; the callback caller buffers the
        returned receipt and collect() commits it before adjudication.
        """
        call=dict(tool=tool,args=args)
        if self.is_content_call(call):
            self.content_authorize(row,call)
        else:
            policy.validate(self.media,call['tool'],call['args'],self.allowed(row))
        if tool=='locate_records':
            query=call['args'].get('query')
            sources,next_offset=self.locate_page(dict(row, next_call=call))
            hits=[]; errors=0
            for item in sources:
                if self.cancelled(): return None
                card=self.media.call('search',dict(media_id=item['id'],query=query,limit=2))
                if card['status']=='ok':
                    hits.append(dict(media_id=item['id'],locator=card['locator'],call_id=card['call_id']))
                elif card['status']!='empty': errors+=1
            return dict(status='navigation',tool='locate_records',call_id=directory.name,
                        args=dict(call['args']),
                        summary=encode(dict(matches=hits,errors=errors,scanned=len(sources),
                                            next_offset=next_offset,partial=bool(errors or next_offset))))
        if tool=='catalog_page':
            args=call['args']; offset=args.get('offset',0); search=args.get('query','')
            if type(offset) is not int or offset<0 or not isinstance(search,str):
                raise ValueError('invalid_action')
            scope=self.specs[row['qid']].get('media_ids')
            matches=[x for x in self.catalog if (not scope or x['id'] in scope)
                     and search.casefold() in x['path'].casefold()]
            if self.content._sources:
                for mid in sorted(self.content_scope(row)):
                    x=self.content.raw_item(mid)
                    hay=(str(x.get('source',''))+'/'+str(x.get('path',''))).casefold()
                    if search.casefold() in hay:
                        matches.append(dict(id=mid,path=x.get('path'),source=x.get('source'),
                                            size=x.get('size'),kind=x.get('kind','content')))
            for x in matches:x.setdefault('media_id',x.get('id'))
            return dict(status='navigation',tool='catalog_page',call_id=directory.name,
                        args=dict(call['args']),
                        summary=encode({'total':len(matches),'page':matches[offset:offset+8]}))
        if self.is_content_call(call):
            role=row['role']
            engine=self._get_reader(row['qid'], role)
            return engine.call(tool,args,directory,allowed=self.content_scope(row),qid=row['qid'])
        return self.media.call(tool,args)

    def handle_tool_callback(self, session_id, tool, args):
        """HTTP callback entry: execute one model tool call for an active session."""
        with self._callback_lock:
            ctx=self._callback_contexts.get(session_id)
        if ctx is None:
            raise ValueError('inactive or unknown session')
        row=ctx['row']
        if not isinstance(tool,str) or tool not in self.available_tools():
            raise ValueError('unknown or unavailable tool')
        if not isinstance(args,dict):
            raise ValueError('tool args must be an object')
        call=dict(tool=tool,args=args)
        if tool=='catalog_page' or tool=='locate_records':
            pass
        else:
            # Validation before acquiring permits keeps invalid model calls
            # cheap and returns actionable errors to Pi.
            if self.is_content_call(call):
                self.content_authorize(row,call)
            else:
                policy.validate(self.media,tool,args,self.allowed(row))
        with ctx['lock']:
            started_n = int(ctx.get('started', 0))
            if started_n >= ctx['max_tools']:
                raise ValueError('tool callback budget exhausted for this session')
            ctx['started'] = started_n + 1
            cb_idx = started_n + 1
        resources={**self.disks,'tools':self.tools}
        for target_id in self._targets_for_call(row, call):
            if isinstance(target_id, str) and target_id.startswith('content:'):
                fid = target_id[8:]
                if fid in self.content._sources:
                    src = self.content.raw_item(fid).get('source')
                    if src:
                        resources[self._source_lock_key(src)] = self._source_lock_count(src)
            elif isinstance(target_id, str) and target_id:
                resources[self._target_lock_key(target_id)] = 1
        held=None
        while not self.cancelled():
            held=self.pool.take(resources)
            if held: break
            time.sleep(.05)
        if held is None:
            raise ValueError('cancelled')
        cb_dir = ctx['directory'] / f'cb_{cb_idx}'
        cb_dir.mkdir(parents=True, exist_ok=True)
        try:
            card=self.execute_tool_card(row,tool,args,cb_dir)
        finally:
            for token in held:
                token.release()
        if card is None:
            raise ValueError('cancelled')
        with ctx['lock']:
            ctx['receipts'].append(card)
        return self._public_receipt(card)

    def invoke_content(self,row,call,directory):
        engine=self._get_reader(row['qid'], row['role'])
        return engine.call(call['tool'],call['args'],directory,allowed=self.content_scope(row),qid=row['qid'])

    def content_scope(self,row):
        q=row['qid']; spec=self.specs[q]; ids=spec.get('media_ids',[])
        scope=set(self.content._sources)
        if not ids:
            # Auto-bind by question text so a question never sees all images.
            bound=self.content.bind_media(spec.get('text',''))
            named={mid for mid in scope if self.content.raw_item(mid).get('source') in bound}
            if named:return named
            # Fallback: inherit block-level source binding from root block title + siblings
            # so questions that omit "检材N" (e.g. B4 reverse / B5 pcap / B6 memdump)
            # never cross-contaminate onto another disk/pcap source.
            rb=getattr(self,'question_root_block',{}).get(q)
            if rb:
                parts=[getattr(self,'root_block_titles',{}).get(rb,'')]
                for sq in (getattr(self,'root_blocks',{}).get(rb) or [])[:25]:
                    stxt=str((self.specs.get(sq) or {}).get('text') or '')
                    if stxt: parts.append(stxt[:300])
                b_bound=self.content.bind_media(' '.join(parts))
                b_named={mid for mid in scope if self.content.raw_item(mid).get('source') in b_bound}
                if b_named:return b_named
        if ids:
            named={mid for mid in scope if mid in ids or self.content.raw_item(mid).get('source') in ids}
            if named: scope=named
            else:
                source=(spec.get('query') or {}).get('source') or (spec.get('script') or {}).get('source')
                if source:
                    scope={mid for mid in scope if self.content.raw_item(mid)['source']==source}
        return scope

    def content_authorize(self,row,call):
        engine=self._get_reader(row['qid'], row['role'])
        engine.authorize(call['tool'],call['args'],self.content_scope(row))

    def failure(self, r, code, retry_after=0, detail=''):
        if detail and str(detail).strip() != str(code):
            r['detail'] = str(detail).strip()[:500]
        if code == 'rate_limited':
            self.counters['rate_limited'] += 1
        if code == 'timeout' and r.get('closing') and self.model_mode == 'local':
            # Never burn 2x more timeouts retrying a closing thinking spiral on local GPU;
            # checkpoint immediately so slots advance to pending questions.
            self.checkpoint(r, reason='closing_timeout')
            return
        max_att = (max(self.retries, 5)
                   if (code in ('pi_error', 'rate_limited') and self.retries > 0)
                   else self.retries)
        if code in ('rate_limited','invalid_result','timeout','process_error','pi_error') and r['attempt'] < max_att:
            r['attempt'] += 1
            if code in ('pi_error', 'rate_limited'):
                base_wait = min(25.0, 2.0 * (2 ** (r['attempt'] - 1)))
            elif code == 'timeout':
                base_wait = min(30.0, 1.5 * (2 ** (r['attempt'] - 1)))
            else:
                base_wait = .25 * 2 ** r['attempt']
            wait_s = max(float(retry_after or 0), base_wait)
            r['ready'] = time.time() + wait_s
            r['reason'] = 'retry:' + code
            self.counters['retries'] += 1
        else:
            if not self._restore_light_backup(r, f'failed:{code}'):
                self._restore_solve_backup(r, f'failed:{code}')
                r.update(status='failed', reason=code)

    def allowed(self,r):
        return set(self.specs[r['qid']]['media_ids'] or self.by_id).intersection(self.by_id)

    def media_available(self):
        names=set(self.by_id)|set(self.content._sources)
        names.update(row['source'] for row in self.content._sources.values())
        return names

    def checkpoint(self,r,reason='budget_exhausted_checkpointed'):
        if r.get('role') == 'solve':
            self._release_group_members(r['qid'])
        if r.get('_light_backup'):
            self._restore_light_backup(r, f'checkpoint:{reason}')
            return 'verified_light'
        if r.get('role') == 'verify' and reason in ('budget_exhausted_checkpointed', 'closing_timeout', 'global_closing') and r.get('solve'):
            dec = self._can_promote_verify_light(r)
            if dec is not None:
                r.update(status='verified_light', decision=dec, reason=dec['reason'],
                         checkpoint=False, closing=False, next_call=None)
                return 'verified_light'
        if r.get('role') == 'solve' and not r.get('solve'):
            self._harvest_partial_clues_to_shared_facts(r, note=f'checkpoint:{reason}')
            self._record_block_pitfall(r, f'同板块前题触发 {reason}')
            if (reason in ('budget_exhausted_checkpointed', 'closing_timeout') and self.fast_sweep_tools > 0
                    and self.reopen_limit > 0 and r.get('reopen_count', 0) == 0):
                reason = 'pass1_deferred_hard'
                r['_group_isolated'] = True
                self.counters['pass1_deferred'] += 1
        self._restore_solve_backup(r, f'checkpoint:{reason}')
        r.update(status='blocked',checkpoint=True,reason=reason,closing=False)
        return 'checkpoint'

    def replan(self,r,why,*,param_slip=None):
        book=policy.ledger(r)
        r.update(next_call=None,attempt=0)
        self.counters['replans']+=1
        is_unknown_tool = '未知工具' in str(why or '')
        if is_unknown_tool:
            avail = ', '.join(sorted(self.available_tools())[:14])
            book['feedback'] = (
                f'参数或动作无效，不得原样重试：{why[:120]}。'
                f'本机 CLI/外部软件（如 tshark/exiftool/7z/volatility 等）不能直接作为 tool 名调用；'
                f'可用内置工具：{avail}。请用 run_python 读取 PF_META_DIR/tools_index.json 获取本地工具/适配器路径，'
                f'并通过 run_command、run_python 或 run_adapter 执行。'
            )
            book['unknown_tool_bad'] = int(book.get('unknown_tool_bad', 0)) + 1
            if book['unknown_tool_bad'] >= 3:
                book['bad'] += 1
                book['unknown_tool_bad'] = 0
        else:
            book['feedback']='参数或动作无效，不得原样重试：'+why[:200]
            is_param = _is_param_slip(why) if param_slip is None else bool(param_slip)
            if is_param:
                book['param_bad'] = int(book.get('param_bad', 0)) + 1
                if book['param_bad'] >= 4:
                    book['bad'] += 1
                    book['param_bad'] = 0
            else:
                book['bad'] += 1
        if book['bad']>=2:
            policy.reroute(book,book['feedback'])
            if getattr(self,'sessions',None) is not None:
                self.sessions.handoff(r['qid'],r['role'],'open_ended',why)
            book['bad']=0
            book['param_bad']=0
            book['unknown_tool_bad']=0
        return 'replan'

    def available_tools(self):
        names=set(self.media.tools)|set(policy.NAV)
        if self.content._sources:names.update(CONTENT_TOOLS)
        return names

    def request(self,r,action):
        book=policy.ledger(r)
        kind=action['action']; name=str(action.get('name',''))[:80]
        if kind=='request_capability':
            if name=='lookup_docs':
                target=(action.get('args') or {}).get('name') if isinstance(action.get('args'),dict) else ''
                return self.request(r,dict(action,action='lookup_docs',name=str(target or '')))
            tools=[t for t in policy.CAPS.get(name,[name]) if t in self.available_tools()]
            adapters=[];missing=[];reason=''
            if getattr(self,'adapters',None):
                try:
                    found,reason=self.adapters.resolve(name)
                    if found:adapters.append(found)
                    elif reason not in ('capability_missing',):missing.append(reason)
                    for alt in [name]+list(policy.ROUTES.get(name,[])):
                        pass
                    if not adapters:
                        for alt in policy.ROUTES.get(name,[]):
                            for cand in self.adapters.adapters_for_capability(alt):
                                if cand not in adapters:adapters.append(cand)
                except Exception:
                    pass
            if not tools and not adapters:
                r['gap']='capability_missing'
                book['requests'].append(dict(kind=kind,name=name,
                                             result={'available':False,'reason':reason or 'capability_missing','tools':[],'adapters':[]}))
                return self.checkpoint(r,'waiting_capability')
            response={'tools':tools,'adapters':adapters,'capability':name,
                      'lease':self.store.epoch,'scope':'current question only',
                      'mode':'registered read-only adapter',
                      'note':'适配器只读、离线；用 run_adapter(adapter=ID, file/lc_file=...) 调用其分析辅助，结论仍应落 result.json 证据。'}
        elif kind=='lookup_docs':
            try:
                hits=self.broker.search_docs(name,limit=3)
            except CatalogError:
                hits=[]
            response=hits or policy.DOCS.get(name) or self.media.tools.get(name) or policy.NAV.get(name) or policy.CAPS.get(name)
            if not response: return self.replan(r,'仅可查本地文档索引、能力或注册工具名')
        elif kind=='request_artifact':
            if name not in self.allowed(r):
                r['gap']='artifact_missing'
                return self.checkpoint(r,'waiting_evidence')
            response=self.by_id[name]
        elif kind=='request_context':
            response={'dependencies':self.specs[r['qid']]['deps'],'hint':'仅使用任务卡上的已验证事实'}
        elif kind=='load_expert':
            target = name or str(((action.get('args') or {}).get('name') or (action.get('args') or {}).get('expert_id') or '') if isinstance(action.get('args'), dict) else '').strip()
            target = target.strip().lower()
            pkgs = pf_experts.load_packages()
            valid = sorted(e for e in pkgs if e != 'open_ended')
            if target not in pkgs:
                response = {'loaded': False, 'reason': f'未知专家 {target!r}', 'valid_experts': valid,
                            'note': '请使用 valid_experts 中的专家 ID 调用 load_expert，或在 PF_META_DIR/experts/index.json 查看目录。'}
            else:
                loaded = book.setdefault('loaded_experts', [])
                if target in loaded:
                    response = {'loaded': True, 'already_loaded': True, 'expert_id': target,
                                'note': '该专家手册已在当前会话加载过，可直接继续执行工具分析。'}
                elif len(loaded) >= 3:
                    response = {'loaded': False, 'reason': '单会话最多按需加载 3 个专家手册', 'loaded_experts': list(loaded)}
                else:
                    loaded.append(target)
                    self.counters['expert_loads'] += 1
                    r['loaded_experts'] = list(loaded)
                    pb = pf_experts.playbook(target, self.capabilities_view())
                    vp = pb.get('verify_profile')
                    if vp in ('time_normalized', 'cross_source'):
                        r['_loaded_verify_profile'] = vp
                    r['_pending_expert_playbook'] = pb
                    exp_file = str((self.meta_dir / 'experts' / f'{target}.md')) if getattr(self, 'meta_dir', None) is not None else ''
                    response = {'loaded': True, 'expert_id': target, 'verify_profile': vp, 'file': exp_file,
                                'note': '完整专家手册已随本轮 control.loaded_expert_playbook 一次性送达，请直接继续执行工具。'}
        elif kind=='handoff':
            policy.reroute(book,'主动切换到无专家路径模式')
            if getattr(self,'sessions',None) is not None:
                self.sessions.handoff(r['qid'],r['role'],'open_ended','handoff')
            response='open_ended'
        elif kind=='request_budget':
            ok=bool(book['seen']) and book['extensions']<2 and self.costs[r['qid']]<self.cost_cap*.8
            book['extensions']+=int(ok)
            response={'granted':ok,'extra_soft_units':self.floor*.25 if ok else 0}
        else: return self.replan(r,'未知动作')
        book['requests'].append(dict(kind=kind,name=name,result=response))
        if len(book['requests'])>=3 and all(x['kind']==kind for x in book['requests'][-3:]):
            policy.reroute(book,'反复请求未产生证据')
        return 'request:'+kind

    def _absorb_callbacks(self, r, callbacks):
        """Commit tool receipts produced inside a P2 persistent Pi turn."""
        role=r['role']; q=r['qid']
        for card in callbacks:
            if not isinstance(card,dict):
                continue
            tool=card.get('tool')
            policy.observe(r, {'tool':tool, 'args':card.get('args') or {}}, card)
            r['receipts'][role].append(card)
            self.counters['tool_calls']+=1
            self.counters['physical_reads']+=1
            self.costs[q]+=0.3
            self.counters['cost']+=0.3
            if tool in ('run_adapter','probe_format'):
                self.counters['adapter_calls' if tool=='run_adapter' else 'format_probes']+=1
            if card.get('format_gap'):
                self.counters['unsupported_formats']+=1
                policy.ledger(r)['feedback']=str(card.get('format_feedback') or
                    '格式未适配，可 request_capability 或改用 run_python/run_adapter')[:300]
            if getattr(self,'sessions',None) is not None:
                self.sessions.note_step(q,role,'tool',0.3)
        return len(callbacks)

    def accept(self, r, result):
        role = r['role']
        if r.pop('audit_pending',False):
            audit_sig = result.pop('_audited_replay_sig', None) if isinstance(result, dict) else None
            if audit_sig:
                r['_audited_replay_sig'] = audit_sig
            if result['status'] == 'verified':
                r.pop('_light_backup', None)
                r.pop('_solve_backup', None)
                r.update(status=result['status'],decision=result,reason=result['reason'])
                if self.counters['first_verified_s'] is None:
                    self.counters['first_verified_s'] = round(time.monotonic()-self.started,4)
            elif r.get('_light_backup'):
                self._restore_light_backup(r, f"audit:{result['status']}:{result.get('reason','')}")
            else:
                r.update(status=result['status'],decision=result,reason=result['reason'])
            return 'adjudicate'
        if r['next_call']:
            if isinstance(r['next_call'], dict) and isinstance(r['next_call'].get('batch'), list) and isinstance(result, dict) and isinstance(result.get('batch_results'), list):
                batch_items = result['batch_results']
                for sub_call, sub_card in batch_items:
                    policy.observe(r, sub_call, sub_card)
                    r['receipts'][role].append(sub_card)
                    tool = str(sub_call.get('tool'))
                    if tool in ('run_adapter', 'probe_format'):
                        self.counters['adapter_calls' if tool == 'run_adapter' else 'format_probes'] += 1
                    if sub_card.get('format_gap'):
                        self.counters['unsupported_formats'] += 1
                        policy.ledger(r)['feedback'] = str(sub_card.get('format_feedback') or '格式未适配，可 request_capability 或改用 run_python/run_adapter')[:300]
                if len(batch_items) > 1:
                    self.counters['tool_calls'] += len(batch_items) - 1
                if role == 'solve' and batch_items:
                    bk_b = policy.ledger(r)
                    if all(sc.get('status') in ('error', 'timeout', 'empty') for _, sc in batch_items):
                        bk_b['consec_miss'] = int(bk_b.get('consec_miss') or 0) + 1
                    else:
                        bk_b['consec_miss'] = 0
                r.update(next_call=None, reason='', attempt=0)
                return 'tool:batch'
            policy.observe(r,r['next_call'],result)
            r['receipts'][role].append(result)
            tool=str(r['next_call'].get('tool'))
            if tool in ('run_adapter','probe_format'):
                self.counters['adapter_calls' if tool=='run_adapter' else 'format_probes']+=1
            if result.get('format_gap'):
                self.counters['unsupported_formats']+=1
                policy.ledger(r)['feedback']=str(result.get('format_feedback') or '格式未适配，可 request_capability 或改用 run_python/run_adapter')[:300]
            bk_tool = policy.ledger(r)
            if role == 'solve':
                if result.get('status') in ('error', 'timeout', 'empty'):
                    bk_tool['consec_miss'] = int(bk_tool.get('consec_miss') or 0) + 1
                else:
                    bk_tool['consec_miss'] = 0
            if role == 'solve' and result.get('status') in ('error', 'timeout'):
                sm = str(result.get('summary') or '')
                if any(k in sm.lower() for k in ('encrypt', 'password', 'timeout', 'cipher', 'corrupt', '加密', '密码', '超时', '不存在', '超过')):
                    self._record_block_pitfall(r, f'{tool}: {sm[:90]}')
            r.update(next_call=None, reason='', attempt=0)
            return 'tool:' + str(result.get('status'))
        action = result['action']
        r.pop('_pending_expert_playbook', None)
        book=policy.ledger(r)
        r['metrics'][str(r['revision'])] = {k:result.get(k) for k in ('usage','elapsed','prompt_sha256')}
        if not isinstance(action,dict):
            return self.checkpoint(r) if r.get('closing') else self.replan(r,'期待 JSON 对象')
        action=action.copy()
        for key in ('next_planned','open_hypotheses'):
            values=action.pop(key,None)
            if isinstance(values,list): book[key]=[str(x)[:160] for x in values[:3]]
        kind=action.get('action')
        if kind=='candidate':action.pop('action')
        if action.get('abstain') is True or kind=='abstain':
            gap=action.get('gap') or action.get('reason_code')
            if not isinstance(gap,str) or gap not in policy.GAPS or not isinstance(action.get('reason'),str) or not action['reason'].strip():
                return self.checkpoint(r) if r.get('closing') else self.replan(r,'弃答须含 gap 和 reason')
            if self._restore_light_backup(r, f'abstain:{gap}'):
                return 'verified_light'
            if r.get('role') == 'solve':
                self._release_group_members(r['qid'])
                self._harvest_partial_clues_to_shared_facts(r, note=f'abstain:{gap}: {action["reason"]}')
                self._record_block_pitfall(r, f'abstain({gap}): {action["reason"]}')
                if (r.get('closing') and not r.get('solve') and self.fast_sweep_tools > 0
                        and self.reopen_limit > 0 and r.get('reopen_count', 0) == 0):
                    return self.checkpoint(r, 'budget_exhausted_checkpointed')
            self._restore_solve_backup(r, f'abstain:{gap}')
            r.update(status='insufficient',gap=gap,reason='abstained_'+gap,detail=str(action['reason'])[:500])
            return 'abstain'
        if r.get('closing') and ('answer' not in action and 'answers' not in action or 'tool' in action or 'batch' in action or kind not in (None,'candidate')):
            ok_cards = [c for c in (r.get('receipts') or {}).get(role) or [] if c.get('status') == 'ok']
            if book.get('closing_nudge', 0) < 1 and ok_cards:
                book['closing_nudge'] = int(book.get('closing_nudge', 0)) + 1
                self.counters['closing_nudges'] += 1
                r.update(next_call=None, attempt=0, closing=True)
                book['feedback'] = (
                    '预算已用尽，禁止再调用工具！请立即基于已有成功回执提交当前最优候选答案 JSON'
                    '（{"answer":"...","evidence":[已有call_id],"confidence":0.75,"alternatives":[]}）。'
                )
                return 'replan'
            return self.checkpoint(r)
        if kind=='propose_analysis': action={'tool':'analyze','args':action.get('args')}
        elif kind and kind not in ('candidate','tool'): return self.request(r,action)
        if 'batch' in action:
            raw_batch = action.get('batch')
            if not isinstance(raw_batch, list) or not (1 <= len(raw_batch) <= 6):
                return self.replan(r, 'batch 须为 1~6 项工具调用列表')
            valid_calls = []
            batch_sigs = set()
            for item in raw_batch:
                if not isinstance(item, dict) or not isinstance(item.get('tool'), str):
                    return self.replan(r, 'batch 每项须包含 {"tool": "...", "args": {...}}')
                sub_call = dict(tool=item['tool'], args=item.get('args') if isinstance(item.get('args'), dict) else {})
                try:
                    if self.is_content_call(sub_call):
                        self.content_authorize(r, sub_call)
                    else:
                        policy.validate(self.media, sub_call['tool'], sub_call['args'], self.allowed(r))
                except (TypeError, ValueError) as exc:
                    return self.replan(r, f'batch 子调用 {sub_call["tool"]} 参数无效: {exc}')
                sig = policy.signature(sub_call)
                if sig in book['tried'] or sig in batch_sigs:
                    self.counters['duplicates'] += 1
                    continue
                batch_sigs.add(sig)
                valid_calls.append(sub_call)
            if not valid_calls:
                return self.replan(r, 'batch 中所有工具调用均已执行过，请复用已有回执或更换路径')
            book['bad'] = 0
            book['param_bad'] = 0
            book['unknown_tool_bad'] = 0
            r.update(next_call={'batch': valid_calls, 'tool': 'batch', 'args': {'count': len(valid_calls)}},
                     turn=r['turn'] + 1, reason='', attempt=0)
            return 'intent'
        if 'tool' in action:
            call=dict(tool=action['tool'],args=action.get('args'))
            if call.get('tool') == 'tool' and isinstance(call.get('args'), dict) and isinstance(call['args'].get('tool'), str):
                call = dict(tool=call['args']['tool'], args=call['args'].get('args'))
            try:
                if self.is_content_call(call):self.content_authorize(r,call)
                else:policy.validate(self.media,call['tool'],call['args'],self.allowed(r))
            except (TypeError,ValueError) as exc:
                msg = str(exc)
                if '未知工具' in msg and call.get('tool'):
                    msg = f'未知工具 "{call["tool"]}"，请 request_capability'
                return self.replan(r, msg)
            if policy.signature(call) in book['tried']:
                self.counters['duplicates']+=1
                hint='重复工具及参数，复用已有回执或更换路径'
                sig=policy.signature(call)
                for prev in reversed(r['receipts'][role]):
                    if policy.signature({'tool':prev.get('tool'),'args':prev.get('args')})==sig:
                        hint+=f"（已有 call_id={prev.get('call_id','')}: {str(prev.get('summary',''))[:500]}）"
                        break
                return self.replan(r,hint)
            book['bad']=0
            book['param_bad']=0
            book['unknown_tool_bad']=0
            r.update(next_call=call,turn=r['turn']+1,reason='',attempt=0)
            return 'intent'
        if type(action.get('answer')) in (int, float) and not isinstance(action.get('answer'), bool) and math.isfinite(action['answer']):
            action['answer'] = str(action['answer'])
        if role == 'solve' and isinstance(action.get('answers'), dict) and action['answers'] and not str(action.get('answer') or '').strip():
            cards = {c['call_id']: c for c in r['receipts'][role] if c.get('status') == 'ok'}
            return self._accept_group_answers(r, action, cards, book)
        if not str(action.get('answer') or '').strip():
            return self.checkpoint(r) if r.get('closing') else self.replan(r,'缺答案或回执引用')
        if not isinstance(action.get('evidence'), list):
            if r.get('closing'):
                action['evidence'] = []
            else:
                return self.replan(r, '缺答案或回执引用')
        cards = {c['call_id']:c for c in r['receipts'][role] if c.get('status')=='ok'}
        if not action['evidence'] or any(not isinstance(k,str) or k not in cards for k in action['evidence']):
            if r.get('closing'):
                # Generic closing-phase recovery (zero fabrication):
                # 1) Deterministically auto-bind the newest ok run_python/run_command receipt
                #    whose verifiable result.json/stdout-json ALREADY matches action['answer'].
                ans_probe = str(action['answer']).strip()
                spec_probe = self.specs[r['qid']]
                matched_cid = ''
                for prev in reversed(r['receipts'][role]):
                    if prev.get('status') != 'ok' or prev.get('tool') not in ('run_python', 'run_command'):
                        continue
                    try:
                        p_items = _reason_read_items(prev)
                        p_vals = list(_reason_values(spec_probe, prev, p_items))
                        if p_vals and all(_reason_answers_equivalent(spec_probe, v, ans_probe) for v in p_vals):
                            matched_cid = str(prev['call_id'])
                            break
                    except Exception:
                        continue
                if matched_cid:
                    action['evidence'] = [matched_cid]
                elif cards and book.get('closing_ev_grace', 0) < 1:
                    # 2) Grant 1 final grace turn to write result.json and bind its call_id.
                    book['closing_ev_grace'] = 1
                    r.update(next_call=None, attempt=0, closing=False)
                    r['_fmt_grace'] = True
                    book['feedback'] = (
                        f'收口提交缺少有效的 result.json 回执引用（evidence 为空或 call_id 无效）。'
                        f'给你最后 1 次工具回合：请立即执行 run_python 将最终答案 {{"answer":"{ans_probe[:120]}"}} '
                        '写入 result.json，并用该回执的 call_id 作为 evidence 重新提交。'
                    )[:300]
                    self.counters['replans'] += 1
                    return 'replan'
                else:
                    if self._restore_light_backup(r, 'closing_without_evidence'):
                        return 'verified_light'
                    self._restore_solve_backup(r, 'closing_without_evidence')
                    r.update(status='insufficient',gap='no_progress',reason='closing_without_evidence')
                    return 'insufficient'
            else:
                if book.get('bad', 0) < 2:
                    return self.replan(r, 'evidence 含不存在或未成功的 call_id，请仅引用本轮已成功回执的 call_id')
                raise ValueError('unbound_evidence')
        raw_conf = action.get('confidence', 0.6)
        try:
            confidence = float(0.6 if raw_conf is None else raw_conf)
        except (TypeError, ValueError):
            return self.replan(r, 'confidence 必须为 0~1 的数值')
        if not 0 <= confidence <= 1:
            raise ValueError('invalid_confidence')
        spec = self.specs[r['qid']]
        nudge_cap = 2
        if spec.get('evidence_mode') == 'free' and book.get('fmt_nudge', 0) < nudge_cap:
            def _fmt_replan(msg, allow_tool_grace=False):
                r.update(next_call=None, attempt=0)
                if r.get('closing'):
                    r['closing'] = False
                if allow_tool_grace:
                    r['_fmt_grace'] = True
                book['feedback'] = msg[:300]
                book['fmt_nudge'] = book.get('fmt_nudge', 0) + 1
                self.counters['replans'] += 1
                return 'replan'
            ans_str = str(action['answer']).strip()
            if ans_str.casefold() in {'未知', '无法确定', '不确定', '无法获取', '未找到', '无结果', '待确认', '无法判断', '暂无', 'n/a', 'na', 'none', 'null', 'unknown', 'tbd'}:
                self.counters['format_gate_nudges'] += 1
                return _fmt_replan(f'禁止提交占位词 "{ans_str}" 作为答案；如确实证据不足请改用 abstain JSON。')
            qtxt = str(spec.get('text') or '')
            is_choice = (spec.get('question_type') in ('single_choice', 'multi_choice', 'multiple_choice', 'choice')
                         or ('A.' in qtxt and 'B.' in qtxt)
                         or ('A、' in qtxt and 'B、' in qtxt)
                         or ('单选' in qtxt) or ('多选' in qtxt))
            if is_choice and not re.fullmatch(r'[A-Ha-h](?:[\s,，、]*[A-Ha-h])*', ans_str):
                m_let = re.match(r'^([A-Ha-h])[\.\、\)\s:：].+', ans_str)
                if m_let:
                    letter = m_let.group(1).upper()
                    return _fmt_replan(
                        f'本题为选择题，answer 与 result.json 中的 answer 必须只填选项字母（如 "{letter}"），'
                        f'严禁附带选项正文（你提交了 "{ans_str[:40]}"）。请用一次 run_python 写入 {{"answer":"{letter}"}} 并重新提交。',
                        allow_tool_grace=True,
                    )
                return _fmt_replan(
                    f'本题为选择题，answer 与 result.json 必须只填对应选项字母（如 "A"/"B"/"C"/"D" 或多选 "AC"），'
                    f'严禁直接填选项正文（你提交了 "{ans_str[:40]}"）。请核对题干选项对应字母，用一次 run_python 写入 {{"answer":"字母"}} 并重新提交。',
                    allow_tool_grace=True,
                )
            if action.get('alternatives') and confidence >= 0.60:
                return _fmt_replan(
                    f'你的 confidence={confidence:.2f} 但 alternatives 非空（任何非空 alternatives 都会直接判 conflict）。'
                    f'若已确定唯一答案、alternatives 仅为已排除项或说明，请将其改为空列表 [] 后重新提交。'
                )
            cited_recs = [cards[cid] for cid in action['evidence'] if cid in cards]
            vals = set()
            text_cids, good_cids = [], []
            missing_media_err = False
            for rec in cited_recs:
                try:
                    items = _reason_read_items(rec)
                    rv = set(_reason_values(spec, rec, items))
                    vals.update(rv)
                    if rv:
                        good_cids.append(rec['call_id'])
                    if rec.get('tool') in ('run_python', 'run_command'):
                        raw_doc = json.loads(Path(rec['raw_ref']).read_text(encoding='utf-8'))
                        if raw_doc.get('result_origin') not in ('result.json', 'stdout-json'):
                            text_cids.append(rec['call_id'])
                except ValueError as exc:
                    if '缺少题目检材' in str(exc):
                        missing_media_err = True
                except Exception:
                    pass
            if not vals:
                if missing_media_err:
                    return _fmt_replan(
                        f'所引回执未绑定题目检材（无法复算）。请不要传空 files=[]（省略 files 或传入题目检材 ID）重新执行一次 run_python 写入 result.json（{{"answer":"{ans_str}"}}），并引用该回执重新提交。',
                        allow_tool_grace=True,
                    )
                return _fmt_replan(
                    f'所引回执缺少含 {{"answer":"{ans_str}"}} 的 result.json（无法复算）。'
                    f'请用一次 run_python 把最终答案写入 result.json（{{"answer":"{ans_str}"}}），并仅引用该最终回执重新提交 answer。',
                    allow_tool_grace=True,
                )
            if not all(_reason_answers_equivalent(spec, v, ans_str) for v in vals):
                return _fmt_replan(
                    f'所引回执 result.json 提取值 {sorted(vals)} 与提交 answer="{ans_str}" 不一致。'
                    f'请核实真实答案后用一次 run_python 写入准确 result.json（{{"answer":"最终值"}}），并仅引用该新回执重新提交。',
                    allow_tool_grace=True,
                )
            if text_cids and good_cids:
                # Auto-prune auxiliary stdout-text receipts in place when valid result.json
                # receipts already match ans_str, avoiding an unnecessary 20-50s LLM replan turn.
                text_set = set(text_cids)
                pruned = [cid for cid in action['evidence'] if cid not in text_set]
                if pruned:
                    action['evidence'] = pruned
                    text_cids = []
            fmt_err = self._pre_submit_format_issue(spec, ans_str)
            if fmt_err and book.get('soft_fmt_nudged', 0) < 1:
                book['soft_fmt_nudged'] = int(book.get('soft_fmt_nudged', 0)) + 1
                self.counters['format_gate_nudges'] += 1
                return _fmt_replan(
                    f'【格式热调整建议·仅提示1次】{fmt_err}（如核实检材原始值确为此样，直接再次提交将放行）',
                    allow_tool_grace=True,
                )
            if book.get('decoy_nudge', 0) < 1 and self._looks_like_decoy_flag_submission(r, role, ans_str):
                book['decoy_nudge'] = int(book.get('decoy_nudge', 0)) + 1
                self.counters['decoy_flag_nudges'] += 1
                return _fmt_replan(
                    f'【防诱饵复核】你提交的 "{ans_str[:48]}" 可能是程序埋藏的假 flag 诱饵！'
                    '请完整追踪真实校验/解密逻辑（含二次 XOR+Base64 或同目录 *.enc 加密载荷解密），实证确认真 flag 后再写入 result.json 提交。',
                    allow_tool_grace=True,
                )
            if book.get('pw_verify_nudge', 0) < 1 and self._unverified_password_submission(r, role, ans_str):
                book['pw_verify_nudge'] = int(book.get('pw_verify_nudge', 0)) + 1
                self.counters['password_verify_nudges'] += 1
                return _fmt_replan(
                    f'【口令实测验真】你提交了候选口令 "{ans_str[:32]}"，但回执中未见对目标加密容器/备份的实测解锁！'
                    '同一日记/备忘录常藏多个诱饵口令，请先用 keychain_unlock(vc-info/ios-check) 或对应解密库实测解开目标容器确认无误后再写入 result.json 提交。',
                    allow_tool_grace=True,
                )
        book['fmt_nudge'] = 0
        book['closing_nudge'] = 0
        book['param_bad'] = 0
        book['unknown_tool_bad'] = 0
        r.pop('_fmt_grace', None)
        action = {
            'answer': str(action['answer']),
            'confidence': float(confidence),
            'evidence': list(dict.fromkeys(action['evidence'])),
            'artifact': action['artifact'] if isinstance(action.get('artifact'), dict) else {},
            'alternatives': list(action['alternatives']) if isinstance(action.get('alternatives'), list) else [],
            'reason': str(action.get('reason') or 'submitted').strip() or 'submitted',
        }
        r[role] = action
        r.update(turn=0, attempt=0, reason='')
        if role == 'solve':
            self._release_group_members(r['qid'])
            r.pop('_solve_backup', None)
            r.pop('reopen_hint', None)
            r.pop('reopen_brief', None)
            r['_solve_tokens_at_submit'] = int(self.q_tokens.get(r['qid'], 0))
            self.counters['candidates']+=1
            r.pop('deferred',None)
            cand_hash = digest([action, r['receipts']['solve']])
            r['candidate_hash'] = cand_hash
            if self.counters['first_candidate_s'] is None:
                self.counters['first_candidate_s'] = round(time.monotonic()-self.started,4)
            if self.verify_mode == 'tiered' and self.mode == 'all':
                fast_dec = self._can_tiered_fast_l2(r)
                if fast_dec is not None:
                    self.counters['tiered_fast_l2'] += 1
                    r.update(status='verified_light', role='verify', closing=False,
                             candidate_hash=cand_hash, decision=fast_dec,
                             reason=fast_dec['reason'], verify_tier='fast_l2')
                    self.active_questions.discard(r['qid'])
                    return 'tiered_fast_l2'
                if spec.get('evidence_mode') == 'free' and (confidence < 0.80 or bool(action.get('alternatives'))):
                    # Calibrated Tier-C targeted verification: for mid-confidence (0.55..0.79)
                    # single-answer solves with time remaining, route to blind targeted review
                    # (high-confidence independent verify >= 0.85 promotes to L2 verified_light).
                    rem_s = self.end - time.monotonic()
                    if (0.55 <= confidence < 0.80 and not action.get('alternatives')
                            and not self.harvestfile.exists() and rem_s > 120):
                        r['verify_tier'] = 'targeted_review'
                        self.counters['tiered_targeted_verify'] += 1
                    else:
                        skip_reason = 'solve_alternatives_skip_verify' if action.get('alternatives') else 'solve_low_confidence_skip_verify'
                        r.update(status='insufficient', role='solve', closing=False,
                                 candidate_hash=cand_hash, verify_tier='skip_low_conf',
                                 reason=skip_reason)
                        self.active_questions.discard(r['qid'])
                        return 'insufficient'
                elif (0.80 <= confidence < 0.85 and not _is_multi_choice_spec(spec) and not action.get('alternatives')) or r.get('token_cap_hit'):
                    r['verify_tier'] = 'light_review'
                    self.counters['tiered_light_verify'] += 1
                    if getattr(self, 'sessions', None) is not None:
                        self.sessions.apply_verify_tier(r['qid'], 'light_review')
                elif confidence < 0.50 or bool(action.get('alternatives')):
                    r['verify_tier'] = 'low_conf'
                else:
                    r['verify_tier'] = 'full'
            elif r.get('token_cap_hit') and self.mode == 'all':
                r['verify_tier'] = 'light_review'
                if getattr(self, 'sessions', None) is not None:
                    self.sessions.apply_verify_tier(r['qid'], 'light_review')
            r.update(status='drafted', role='verify', closing=False, candidate_hash=cand_hash)
            if self.resolved_schedule == 'solve_first' or self.harvestfile.exists():
                self.active_questions.discard(r['qid'])
            return 'candidate'
        r['audit_pending'] = True
        return 'blind_candidate'

    def step_cost(self,r,kind):
        if kind=='model': return 1.,0
        if kind=='audit':
            mids={c['media_id'] for cards in r['receipts'].values() for c in cards if c.get('status')=='ok' and c.get('media_id')}
        else: mids=self.targets(r)
        sizes=[]
        for mid in mids:
            if mid.startswith('content:'):
                cid=mid[8:]
                row=self.content.raw_item(cid)
                # LC image sources and unstageable/readonly_files (>64 MiB, e.g. 8.5GB .dmp)
                # are accessed zero-copy; never charge multi-GB metadata as staged bytes.
                is_zero_copy=bool(row.get('lc') or not self.content.stageable(cid))
                sizes.append(0 if is_zero_copy else row.get('size',8192))
            else:
                sizes.append(self.by_id.get(mid,{}).get('size',8192))
        # Keep per-step count & size surcharge bounded so multi-file directory sources
        # (10-50 files) or 10-30 MiB binaries/pcaps never trigger instant budget death.
        mib=min(16.0,sum(sizes)/1048576)
        size_surcharge=min(1.0, 0.05*mib)
        base_charge=min(1.5, .3*max(1,len(mids)))
        return base_charge+size_surcharge,mib

    def collect(self,future):
        q,token,held,kind,start=self.running.pop(future)
        r=self.rows[q];event='error';outcome='error';retry_after=0
        elapsed=time.monotonic()-start
        self.estimate[kind]=.8*self.estimate.get(kind,elapsed)+.2*elapsed
        self.costs[q]+=elapsed*.01; self.counters['cost']+=elapsed*.01
        r['step_s']=elapsed
        if getattr(self,'sessions',None) is not None:
            self.sessions.note_step(q,r['role'],'elapsed',0.0,elapsed)
        try:
            result=future.result()
            if self.cancelled(): return
            if kind=='model':
                outcome='ok'
                usage=result.get('usage') or {}
                step_toks=int(usage.get('totalTokens') or sum(usage.get(k,0) or 0 for k in ('input','output','cacheRead','cacheWrite')))
                self.counters['tokens']+=step_toks
                self.q_tokens[q]=self.q_tokens.get(q, 0)+step_toks
                turns=int(result.get('model_turns') or 0)
                if turns>1:
                    self.counters['model_calls']+=turns-1
                if getattr(self,'sessions',None) is not None:
                    self.sessions.note_usage(q,r['role'],usage,turns)
                callbacks=result.pop('callbacks',None) if isinstance(result,dict) else None
                if callbacks:
                    self._absorb_callbacks(r,callbacks)
            event=self.accept(r,result)
        except SessionError as exc:
            if exc.code=='rate_limited': outcome='rate_limited';retry_after=exc.retry_after or 0
            if exc.code in ('pi_error', 'rate_limited') and getattr(self, 'sessions', None) is not None:
                self.sessions.refund_transient_step(q, r['role'], kind, float(r.get('charge') or 0.0), elapsed)
            self.failure(r, exc.code, retry_after, detail=str(exc))
        except (ValueError, TypeError, KeyError, OSError, RuntimeError) as exc:
            code=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
            if code=='invalid_action':event=self.replan(r,code)
            else:self.failure(r, code[:160], detail=str(exc))
        finally:
            try:
                if kind=='model':
                    self.latencies.append(elapsed)
                    self.pool.model_feedback(self.model_key,self.models,outcome,retry_after)
            finally:
                for permit in held:permit.release()
        self.save(r,event,token)
        if getattr(self,'sessions',None) is not None:
            self.sessions.sync_with_rows(self.rows)

    def loop(self):
        with ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix='pf') as executor:
            try:
                while not self.cancelled() and not self._closed_early:
                    self.schedule(executor)
                    self.publish()
                    if self._closed_early:
                        return
                    if self.running:
                        ready, _ = wait(list(self.running), timeout=.1, return_when=FIRST_COMPLETED)
                        if ready:
                            with self.store.batch():
                                for future in ready: self.collect(future)
                    elif all(self.done(r) for r in self.rows.values()):
                        return
                    else:
                        time.sleep(.05)
            finally:
                if self.running:
                    self.halt.set()
                    wait(list(self.running))
                    for _, _, tokens, _, _ in self.running.values():
                        for token in tokens:
                            token.release()
                    self.running.clear()

    def freeze(self):
        accepted, light_accepted, sources = {}, {}, {}
        to_check = [q for q in self.order if q in self.rows and self.rows[q]['status'] in ('verified', 'verified_light')]
        # Pre-create ContentIO readers on the coordinator thread so parallel freeze is strictly thread-safe.
        for q in to_check:
            for role in ('solve', 'verify'):
                if (q, role) not in self.readers:
                    self.readers[(q, role)] = ContentIO(self, self.content, self.run_dir, role)

        def _check_one(q):
            r = self.rows[q]
            has_content = any(receipt.get('tool') in CONTENT_TOOLS for receipts in r['receipts'].values() for receipt in receipts)
            same_run_audited = bool(r.get('_audited_replay_sig') and r.get('_audited_replay_sig') == self._replay_sig(r))
            local_sources = {}
            tokens, waited = self.take_wait(self.row_lock_resources(r))
            started = time.monotonic()
            replayed_full = False
            try:
                if same_run_audited:
                    # Fast path: replay already succeeded in this same run; still verify receipt bytes & on-disk source hashes!
                    ok = self.valid(r, local_sources, replay=False, check_sources=has_content)
                else:
                    replayed_full = bool(has_content)
                    ok = self.valid(r, local_sources, replay=has_content)
            finally:
                for token in tokens:
                    token.release()
                elapsed = round(time.monotonic() - started, 4)
            return q, ok, round(waited, 4), elapsed, self._row_replay_bytes(r), same_run_audited, replayed_full

        validity = {}
        freeze_workers = min(max(1, self.workers), 8, max(1, len(to_check)))
        if freeze_workers <= 1 or len(to_check) <= 1:
            results_list = [_check_one(q) for q in to_check]
        else:
            with ThreadPoolExecutor(max_workers=freeze_workers, thread_name_prefix='pf-freeze') as fexec:
                results_list = list(fexec.map(_check_one, to_check))
        for q, ok, waited, elapsed, rbytes, reused_audit, replayed_full in results_list:
            validity[q] = ok
            self.counters['replay_wait_s'] = round(self.counters['replay_wait_s'] + waited, 4)
            self.counters['replay_s'] = round(self.counters['replay_s'] + elapsed, 4)
            self.counters['replay_bytes'] += rbytes
            if reused_audit:
                self.counters['freeze_reused_audits'] += 1
            elif replayed_full:
                self.counters['freeze_replayed'] += 1

        for q in to_check:
            r = self.rows[q]
            invalid = not validity.get(q, False)
            if invalid or any(dep not in accepted for dep in self.specs[q]['deps']):
                r.update(status='insufficient', reason='来源或依赖变化，撤销验证')
                self.save(r, 'invalidate')
                continue
            entry = dict(answer=r['solve']['answer'], version=r['version'],
                         candidate_hash=r.get('candidate_hash'), evidence=r['solve'].get('evidence', []),
                         verification=(r.get('verify') or {}).get('evidence', []),
                         decision=r.get('decision') or {})
            if r['status'] == 'verified':
                accepted[q] = entry
            else:
                light_accepted[q] = entry
        self.measure()
        frozen = dict(schema=2, run_id=self.store.epoch, selected=sorted(self.requested),
                      manifest_sha256=self.manifest_hash, answers=accepted,
                      light_answers=light_accepted,
                      confidence={q: {'confidence_pct': (r.get('decision') or {}).get('confidence_pct'),
                                      'tier': (r.get('decision') or {}).get('tier')} for q, r in self.rows.items()},
                      metrics=self.counters,
                      elapsed_s=round(time.monotonic()-self.started, 4),
                      outcomes={q:dict(status=r['status'], revision=r['revision'],
                                       candidate=r['solve'].get('answer'),
                                       confidence=r['solve'].get('confidence')) for q,r in self.rows.items()})
        if self.store.replay() != self.store.load():
            raise RuntimeError('事件回放与数据库当前状态不一致')
        if self.cancelled():
            raise InterruptedError('冻结前已停止')
        try:
            ev_index=[]
            for q in sorted(self.rows):
                r=self.rows[q]
                for role in ('solve','verify'):
                    for c in r['receipts'][role]:
                        if c.get('status') not in ('ok','empty'):continue
                        ev_index.append({'qid':q,'role':role,'call_id':c.get('call_id'),'tool':c.get('tool'),
                                         'status':c.get('status'),'media_id':c.get('media_id'),
                                         'source_sha256':c.get('source_sha256'),'locator':c.get('locator'),
                                         'sha256':c.get('sha256'),
                                         'artifact_kind':c.get('artifact_kind')})
            atomic(self.run_dir / 'evidence-index.json',
                   dict(schema='pf-evidence-index-v1', run_id=self.store.epoch, entries=ev_index[:2000],
                        total=len(ev_index),
                        note='回执级证据索引；答案级裁决与独立性以 frozen.json 和事务日志为准'))
        except Exception:
            pass
        atomic(self.run_dir / 'frozen.json', dict(frozen,sha256=digest(frozen)))

    def _cleanup_vc_mounts(self):
        """Force-dismount any VeraCrypt drive letters mounted during this run (prevents leaked virtual drives)."""
        log_p = getattr(self, 'vc_mount_log', None)
        if not log_p or not Path(log_p).is_file():
            return {'dismounted': []}
        vc_script = Path(__file__).resolve().parents[1] / 'tools' / 'vc_mount.py'
        if not vc_script.is_file():
            return {'dismounted': []}
        kw = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
        try:
            cp = subprocess.run(
                [sys.executable, '-I', '-B', '-X', 'utf8', str(vc_script),
                 '--dismount-log', str(log_p), '--timeout', '15'],
                capture_output=True, text=True, timeout=90,
                encoding='utf-8', errors='replace', **kw,
            )
            out = (cp.stdout or '').strip().splitlines()
            if out:
                return json.loads(out[-1])
        except Exception:
            pass
        return {'dismounted': []}

    def run(self):
        with Journal(self.root) as self.store:
            self.run_dir = self.root / 'runs' / self.store.epoch
            self.stopfile = self.root / ('stop-'+self.store.epoch)
            self.started = time.monotonic()
            self.started_at_iso = datetime.now().isoformat(timespec='seconds')
            self.end = self.started + self.budget
            self.store.start(dict(cost_budget=self.cost_budget,disks=self.disks,mode=self.mode, model=self.model_key, workers=self.workers,
                                  model_slots=self.models, tool_slots=self.tools, timeout=self.timeout,
                                  budget=self.budget, max_calls=self.max_calls, reserve_mb=self.reserve_mb, selected=sorted(self.requested)))
            self.publish(True)
            try:
                self.prepare()
                if not self.cancelled():
                    self.loop()
                if self.cancelled():
                    self.state = 'expired' if time.monotonic() >= self.end else 'cancelled'
                    if (self.state == 'expired' and self.verify_mode == 'tiered'
                            and not getattr(self, '_closed_early', False)
                            and not self.halt.is_set() and not self.stopfile.exists()):
                        # Rescue already-solved high-confidence drafted/verifying answers before exiting expired.
                        prev_end = self.end
                        try:
                            self.end = time.monotonic() + 30.0
                            self._finalize_global_closing()
                        except Exception:
                            pass
                        finally:
                            self.end = prev_end
                else:
                    self.freeze()
                    self.state = 'partial' if any(r['status'] not in ('verified','drafted') for r in self.rows.values()) else 'completed'
            except InterruptedError:
                if not self.cancelled():
                    self.state = 'failed'
                    raise
                self.state = 'expired' if time.monotonic() >= self.end else 'cancelled'
                if (self.state == 'expired' and self.verify_mode == 'tiered'
                        and not getattr(self, '_closed_early', False)
                        and not self.halt.is_set() and not self.stopfile.exists()):
                    prev_end = self.end
                    try:
                        self.end = time.monotonic() + 30.0
                        self._finalize_global_closing()
                    except Exception:
                        pass
                    finally:
                        self.end = prev_end
            except BaseException:
                self.state = 'failed'
                raise
            finally:
                for r in self.rows.values():
                    if not self.done(r):
                        started=(r.get('status')!='pending' or r.get('turn',0)>0
                                 or bool(r.get('solve')) or bool(r.get('verify'))
                                 or bool(r.get('next_call')) or bool(r.get('audit_pending'))
                                 or any((r.get('receipts') or {}).values()))
                        if started:
                            self.checkpoint(r,self.state)
                            self.save(r,'interrupt')
                if getattr(self,'async_jobs',None) is not None:
                    try:
                        self.async_jobs.close()
                    except Exception:
                        pass
                    self.async_jobs=None
                if getattr(self,'sessions',None) is not None:
                    try:
                        self.sessions.close()
                    except Exception:
                        pass
                if getattr(self,'tool_gateway',None) is not None:
                    try:
                        self.tool_gateway.close()
                    except Exception:
                        pass
                    self.tool_gateway=None
                try:
                    self._cleanup_vc_mounts()
                except Exception:
                    pass
                try:
                    if hasattr(self,'content') and self.content is not None:
                        for lc in getattr(self.content,'_lc_sources',{}).values():
                            if lc is None: continue
                            try:
                                if hasattr(lc,'release_mounts'):
                                    lc.release_mounts()
                            except Exception:
                                pass
                            try:
                                if hasattr(lc,'close'):
                                    lc.close()
                            except Exception:
                                pass
                except Exception:
                    pass
                self.store.finish(self.state)
                self.publish(True)
            return self.view

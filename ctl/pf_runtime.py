"""Program-owned forensic workflow. Only the coordinator commits durable state."""
from __future__ import annotations

import json
import os
import math
import pf_policy as policy
import re
import shutil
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

# Context budget for one model turn.  The prompt is rebuilt from a compact
# observation window on every call; there is no conversation replay.  Limits
# are checked as UTF-8 bytes and characters because native Pi providers count
# tokens differently, so bytes are the conservative upper bound.
CONTEXT_LIMIT_BYTES = 64000
CONTEXT_LIMIT_CHARS = 42000
CONTEXT_STAGES = ((100, 12, 1400), (40, 10, 700), (10, 8, 320), (3, 6, 160))
CONTEXT_KEEP_TEXT = 240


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


def _is_multi_choice_spec(spec: dict) -> bool:
    qtype = str((spec or {}).get('question_type') or '').lower()
    if qtype in ('multi_choice', 'multiple_choice'):
        return True
    txt = str((spec or {}).get('text') or '')
    return ('多选' in txt) or ('不定项' in txt)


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


class Runtime:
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
        self.meta_dir = None
        self.subblocks = {}
        self.question_subblock = {}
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

    def session_scratch_dir(self, qid, role):
        """Return persistent cross-step scratch/ directory isolated per role (or solve sub-block)."""
        if getattr(self, 'sessions', None) is not None:
            rec = self.sessions.binding(qid, role)
            if rec is not None and rec.work_dir is not None:
                p = Path(rec.work_dir) / 'scratch'
                p.mkdir(parents=True, exist_ok=True)
                return p
        p = self.run_dir / 'scratch' / str(role) / str(qid)
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _shared_scratch_files(self, qid, role='solve', limit=20):
        """List non-empty files already present in this natural block's shared scratch/."""
        if role != 'solve':
            return []
        sdir = self.session_scratch_dir(qid, role)
        if not sdir.is_dir():
            return []
        items = []
        try:
            for p in sorted(sdir.rglob('*')):
                if not p.is_file():
                    continue
                try:
                    sz = p.stat().st_size
                except OSError:
                    continue
                if sz <= 0:
                    continue
                rel = p.relative_to(sdir).as_posix()
                items.append({'path': 'scratch/' + rel, 'bytes': sz})
                if len(items) >= limit:
                    break
        except OSError:
            return []
        return items

    def _shared_scratch_facts(self, qid, role='solve', max_chars=1500):
        """Read bounded solve-only shared clues from this block's scratch/shared_facts.json.

        Strictly isolated from verify: verify sessions never read solve scratch or shared_facts.
        """
        if role != 'solve':
            return None
        sdir = self.session_scratch_dir(qid, role)
        if not sdir.is_dir():
            return None
        for fname in ('shared_facts.json', '_facts.json'):
            fp = sdir / fname
            if not fp.is_file():
                continue
            try:
                raw = fp.read_text(encoding='utf-8', errors='replace').strip()
                if not raw:
                    continue
                parsed = json.loads(raw)
                compact = json.dumps(parsed, ensure_ascii=False, separators=(',', ':'))
                if len(compact) <= max_chars:
                    return parsed
                if isinstance(parsed, dict):
                    # Prioritize explicit structured clues BEFORE auto-harvested _partial_* notes
                    # so real passwords/paths/keys are never crowded out by partial logs.
                    ordered_items = (
                        [(k, v) for k, v in parsed.items() if not str(k).startswith('_partial_')]
                        + [(k, v) for k, v in parsed.items() if str(k).startswith('_partial_')]
                    )
                    clipped = {}
                    used = 2
                    for k, v in ordered_items:
                        entry = json.dumps({str(k): v}, ensure_ascii=False, separators=(',', ':'))
                        if used + len(entry) > max_chars:
                            clipped['_truncated'] = True
                            break
                        clipped[str(k)] = v
                        used += len(entry)
                    return clipped
                return {'_preview': compact[:max_chars - 24] + '...', '_truncated': True}
            except Exception:
                continue
        return None

    def _harvest_partial_clues_to_shared_facts(self, r, note=''):
        """Auto-save partial forensic clues from a solve abstain/checkpoint into block shared_facts.json.

        Strictly solve-only: verify sessions never read or write solve scratch/shared_facts.json.
        """
        if not isinstance(r, dict) or r.get('role') != 'solve' or not self.block_sessions:
            return False
        q = str(r.get('qid') or '').strip()
        if not q:
            return False
        paths = []
        for card in (r.get('receipts') or {}).get('solve') or []:
            if not isinstance(card, dict) or card.get('status') not in ('ok', 'empty'):
                continue
            args = card.get('args') if isinstance(card.get('args'), dict) else {}
            code_or_cmd = str(args.get('code') or args.get('command') or '')
            sm = str(card.get('summary') or '').strip()
            # Guard against recursive self-pollution: never harvest receipts that read/print
            # shared_facts.json or _partial_* blobs back into shared_facts.json.
            if any(tok in code_or_cmd or tok in sm for tok in ('shared_facts.json', '_facts.json', '_partial_')):
                continue
            p = args.get('path')
            if isinstance(p, str) and p.startswith('/') and p != '/' and p not in paths:
                paths.append(p[:140])
            for lf in (args.get('lc_files') or []):
                if isinstance(lf, dict) and isinstance(lf.get('path'), str):
                    lp = lf['path'][:140]
                    if lp not in paths:
                        paths.append(lp)
        clean_note = re.sub(r'\s+', ' ', str(note or '')).strip()
        if any(tok in clean_note for tok in ('shared_facts.json', '_partial_')):
            clean_note = clean_note.split('shared_facts', 1)[0].strip()
        clean_note = clean_note[:160]
        if not clean_note and not paths:
            return False
        entry = {}
        if clean_note:
            entry['note'] = clean_note
        if paths:
            entry['paths'] = paths[:4]
        sdir = self.session_scratch_dir(q, 'solve')
        try:
            sdir.mkdir(parents=True, exist_ok=True)
            fp = sdir / 'shared_facts.json'
            data = {}
            if fp.is_file():
                try:
                    loaded = json.loads(fp.read_text(encoding='utf-8', errors='replace'))
                    if isinstance(loaded, dict):
                        data = loaded
                    else:
                        return False
                except Exception:
                    # Never wipe an existing shared_facts.json if another worker is mid-write
                    return False
            data[f'_partial_{q}'] = entry
            # Keep at most 8 _partial_* entries so shared_facts.json stays compact.
            pkeys = [k for k in data if str(k).startswith('_partial_')]
            if len(pkeys) > 8:
                for old_k in pkeys[:-8]:
                    data.pop(old_k, None)
            atomic(fp, data)
            return True
        except OSError:
            return False

    def _verify_yield_rank(self, r):
        """Rank verify candidates by expected L3 conversion yield (higher = run first)."""
        if not isinstance(r, dict) or r.get('role') != 'verify':
            return 0
        tier = str(r.get('verify_tier') or '')
        sv = r.get('solve') if isinstance(r.get('solve'), dict) else {}
        try:
            conf = float(sv.get('confidence', 0.6))
        except (TypeError, ValueError):
            conf = 0.6
        has_alts = bool(sv.get('alternatives'))
        if tier == 'light_review':
            return 3
        if tier == 'low_conf' or has_alts or conf < 0.50:
            return 0
        if conf >= 0.65:
            return 2
        return 1

    def _verify_source_hints(self, r):
        """Extract read-only source/file paths visited during solve for directed verify.

        Strictly excludes any answer, code, summary, or reasoning text.
        """
        sources = set()
        lc_paths = {}
        file_ids = set()
        for card in (r.get('receipts') or {}).get('solve') or []:
            if not isinstance(card, dict) or card.get('status') not in ('ok', 'empty'):
                continue
            tool = card.get('tool')
            args = card.get('args') if isinstance(card.get('args'), dict) else {}
            if card.get('content_source'):
                for s in str(card['content_source']).split(','):
                    if s.strip():
                        sources.add(s.strip())
            mid = card.get('media_id')
            if isinstance(mid, str) and mid and not mid.startswith(('exec:', 'ref:')):
                file_ids.add(mid)
            if tool in ('lc_path', 'lc_list', 'probe_format') and isinstance(args.get('file'), str):
                p = args.get('path')
                if isinstance(p, str) and p.startswith('/') and p != '/':
                    lc_paths.setdefault(args['file'], set()).add(p)
            if tool == 'run_adapter' and isinstance(args.get('lc_file'), dict):
                f = args['lc_file'].get('file'); p = args['lc_file'].get('path')
                if isinstance(f, str) and isinstance(p, str) and p.startswith('/'):
                    lc_paths.setdefault(f, set()).add(p)
            if tool in ('run_python', 'run_command'):
                for lf in args.get('lc_files') or []:
                    if isinstance(lf, dict) and isinstance(lf.get('file'), str) and isinstance(lf.get('path'), str):
                        lc_paths.setdefault(lf['file'], set()).add(lf['path'])
                for fid in args.get('files') or []:
                    if isinstance(fid, str):
                        file_ids.add(fid)
                if not sources and card.get('raw_ref'):
                    try:
                        raw_doc = json.loads(Path(card['raw_ref']).read_text(encoding='utf-8'))
                        mr = raw_doc.get('mounted_roots')
                        if isinstance(mr, dict):
                            for src_name in mr:
                                if isinstance(src_name, str) and src_name.strip():
                                    sources.add(src_name.strip())
                    except Exception:
                        pass
        hints = {}
        if sources:
            hints['sources'] = sorted(sources)[:8]
        if file_ids:
            hints['file_ids'] = sorted(file_ids)[:12]
        if lc_paths:
            hints['lc_paths'] = {k: sorted(v)[:12] for k, v in sorted(lc_paths.items())}
        if hints:
            hints['note'] = '以下仅列出求解阶段访问过的只读检材路径供快速定位（不含答案、代码或推理）；请独立复算并写入 result.json。'
        return hints

    def control(self, r):
        q=r['qid']; book=policy.ledger(r)
        remaining=min(self.cost_cap-self.costs[q],self.cost_budget-self.counters['cost'])
        rec=self.sessions.binding(q,r['role']) if getattr(self,'sessions',None) else None
        session=None
        budget_warning=''
        if rec is not None:
            session=dict(session_id=rec.session_id, expert_id=rec.expert_id,
                         expert_fallback=rec.expert_fallback, attempt=rec.attempt,
                         verify_profile=rec.verify_profile,
                         block_id=rec.block_id,
                         missing_capabilities=list(rec.missing_capabilities),
                         budget=dict(rec.budget_profile))
            sb=self.sessions.budget_state(q,r['role'])
            max_tc=int((rec.budget_profile or {}).get('max_tool_calls') or 0)
            last_tool_warn=(max_tc>0 and rec.tool_calls>=max_tc-1)
            if (sb.get('near') or last_tool_warn) and not sb.get('over'):
                budget_warning='【最后1步预警】本题即将达到预算上限，请把剩余探查与写入 result.json({"answer":值}) 合并到本轮最后一次 run_python，或直接基于已有回执提交最终答案 JSON！'
        ctrl=dict(role=r['role'],final_only=r.get('closing',False),remaining_cost=round(remaining,2),
                  remaining_s=round(self.end-time.monotonic(),2),ledger=policy.facts_for_model(book),
                  requires=self.specs[q].get('capability_requires',[]),
                  route=self.specs[q].get('intent',{}).get('route','general'),
                  route_capabilities=policy.ROUTES.get(self.specs[q].get('intent',{}).get('route','general'),[]),
                  scratch_dir='scratch',
                  session=session)
        if self.session_mode in ('rpc', 'rpc-tools') and getattr(self, 'meta_dir', None) is not None:
            # Module A file-pointer strategy: keep only a compact 1-line adapter ID index inline;
            # full capabilities matrix, adapter schemas, and local_tools absolute paths live in PF_META_DIR/tools_index.json.
            ctrl['adapters'] = [a['capability_id'] for a in self.adapters_view()]
            ctrl['meta_index'] = str(self.meta_dir)
            ctrl['tools_index_note'] = '完整能力表/适配器参数/local_tools本机路径见 inputs/manifest.json["meta_dir"]/tools_index.json（Python脚本可直接读取PF_META_DIR/tools_index.json，勿浪费轮次猜测路径）。'
        else:
            ctrl['capabilities'] = self.capabilities_prompt_view()
            ctrl['adapters'] = self.adapters_view()
            ctrl['local_tools'] = self.local_tools_view()
            ctrl['docs'] = sorted(set(policy.DOCS)|set(policy.NAV))
            if getattr(self, 'meta_dir', None) is not None:
                ctrl['meta_index'] = str(self.meta_dir)
        if r['role'] == 'verify' and self.verify_mode in ('directed', 'tiered'):
            hints = self._verify_source_hints(r)
            if hints:
                ctrl['verify_mode'] = self.verify_mode
                ctrl['verify_source_hints'] = hints
            if r.get('verify_tier') == 'light_review':
                ctrl['verify_tier'] = 'light_review'
                ctrl['verify_notice'] = (
                    '分层验证(Tier-B 轻复核)：请用 1~2 次最小工具调用独立核验关键检材路径并写入 result.json 提交，避免重走冗长探索。'
                )
            elif r.get('verify_tier') == 'targeted_review':
                ctrl['verify_tier'] = 'targeted_review'
                ctrl['verify_notice'] = (
                    '分层验证(Tier-C 定向复核)：求解方对本题存在一定不确定性，请基于原始检材路径独立复核并重点排查遗漏表/已删记录/时区/编码/解密分支后写入 result.json 提交。'
                )
        if r['role'] == 'solve' and self.block_sessions and rec is not None and (rec.block_id or getattr(rec, 'root_block_id', None)):
            rb_id = getattr(rec, 'root_block_id', None) or rec.block_id
            sib_qids = self.root_blocks.get(rb_id) or self.subblocks.get(rec.block_id) or []
            upcoming = [
                {'qid': sq, 'preview': re.sub(r'\s+', ' ', str((self.specs.get(sq) or {}).get('text') or '')).strip()[:100]}
                for sq in sib_qids
                if sq != q and not self.done(self.rows.get(sq, {'status': 'pending'}))
            ]
            shared_files = self._shared_scratch_files(q, 'solve')
            if shared_files:
                ctrl['shared_scratch_files'] = shared_files
                ctrl['shared_scratch_note'] = (
                    '同自然板块前题已在共享 scratch/ 落盘上述分析产物（如目录索引/解析汇总表/vol缓存/已解压目录）；'
                    '请首轮优先直接读取复用 scratch/ 文件，严禁重复全盘扫描镜像！'
                )
            shared_facts = self._shared_scratch_facts(q, 'solve')
            if shared_facts is not None:
                ctrl['shared_facts'] = shared_facts
                ctrl['shared_facts_note'] = (
                    '同板块前题已在 scratch/shared_facts.json 记录跨题共享线索（口令/容器挂载路径/内存缓存/关键数据库位置等，非本题答案）；'
                    '请优先直接复用并独立核验本题目标。'
                )
            if upcoming:
                ctrl['block_siblings'] = upcoming[:10]
                ctrl['block_siblings_note'] = (
                    f'本自然板块（{rb_id}）共有 {len(upcoming) + 1} 道同源题共享同一 scratch/ 工作区；'
                    '发现跨题关键线索（密码/解密容器路径/内存vol缓存目录/核心DB路径）时，'
                    '请顺手合并写入 scratch/shared_facts.json（JSON字典），并把通用提取表落盘到 scratch/，供同胞题直接复用免重复开荒！'
                )
            group_qids = self._ensure_solve_group(r)
            if len(group_qids) > 1:
                ctrl['group_specs'] = [
                    {
                        'qid': gq,
                        'text': str((self.specs.get(gq) or {}).get('text') or ''),
                        'output_format': str((self.specs.get(gq) or {}).get('output_format') or ''),
                        'question_type': str((self.specs.get(gq) or {}).get('question_type') or ''),
                    }
                    for gq in group_qids
                ]
                ctrl['group_solve_note'] = (
                    f'【同源题群批解（本组共 {len(group_qids)} 题: {", ".join(group_qids)}）】'
                    '请优先用 1~2 个综合 run_python 脚本一次性提取并计算本组各题所需数据，将各题最终答案写入 '
                    'result.json({"answers":{"Q1":"值1","Q2":"值2",...}}) 后，以 '
                    '{"answers":{"Q1":{"answer":"值1","confidence":0.95,"reason":"..."},...},"evidence":["call_id"]} 一次提交！'
                    '支持部分提交：若某题暂时卡住，先提交已算出的题，未提交题会自动单独处理，切勿被 1 题拖死整组。'
                )
        if r['role'] == 'solve' and r.get('turn', 0) <= 1 and hasattr(self, 'content') and self.content is not None and hasattr(self.content, 'recon_summary_view'):
            try:
                allowed_srcs = {self.content.raw_item(m).get('source') for m in self.content_scope(r) if m in self.content._sources}
                recon = self.content.recon_summary_view(allowed_srcs)
                if recon:
                    recon_s = json.dumps(recon, ensure_ascii=False, separators=(',', ':'))
                    if len(recon_s) <= 2600:
                        ctrl['recon_summary'] = recon
                    else:
                        ctrl['recon_summary'] = recon_s[:2500]
            except Exception:
                pass
        if r['role'] == 'solve':
            pitfalls = self._get_block_pitfalls(q)
            if pitfalls:
                ctrl['block_pitfalls'] = pitfalls
                ctrl['block_pitfalls_note'] = '同板块前题已脱敏避坑提示（仅作排雷参考，不含任何答案值）。'
        if r['role'] == 'solve' and self.model_mode == 'local':
            ctrl['local_efficiency_rule'] = (
                '【离线效率模式】当前本地模型单步约15~25秒，严禁多轮单行脚本逐个查表名/列名/单字段，更严禁连续多次 lc_list 逐层盲翻目录（inputs/manifest.json["mounted_roots"] 已有本地只读挂载盘时，1次 run_python 批量扫描目标子目录并落盘索引到 scratch/，但严禁对整盘 /tar: 或 /part:1 无限制 os.walk 导致60s超时——先列顶层目录再定向遍历 media/0、data/<包名>、property、Users、part_2 并加深度/数量上限）！'
                '单次 run_python 必须合并探查多表多字段并提取目标数据；禁对 SOFTWARE/SYSTEM 整库递归 regipy walk（改用 get_key 精确路径或二进制关键词搜索再定位键，避免240s超时）；'
                '大内存镜像/超大非镜像文件无需 files 暂存，直接用 files=[] 在 run_python 中读取 inputs/manifest.json["readonly_files"] 里的 original_path 分块流式读取；'
                '大镜像文件经 lc_files 暂存或 lc-mount 读取后可顺手复制到 scratch/ 供同胞题复用；'
                '看图/身份证/聊天截图/视频帧/修复后PNG 优先调用内置 view_image(file/lc_file/scratch_path, question) 直接多模态视觉识别（若视觉不可用会自动回退本地 RapidOCR），无需先写 OCR 脚本；时间戳换算与时差直接用内置 time_calc(value, unit, to_tz, diff_with)；'
                'AES加密ZIP用 pyzipper.AESZipFile，加密Office用 msoffcrypto，Windows 时区/LNK/Prefetch/Timeline/LevelDB 用 win_triage，MySQL 裸 .ibd/.frm 或 binlog 用 PF_META_DIR/tools_index.json["local_tools"]["mysql_ibd_reader"] 免启动 mysqld 直读（含已删记录），iOS加密备份/VeraCrypt/ZIP验密/Office 钥匙链用 keychain_unlock；'
                '大镜像搜文件优先直接读取 inputs/manifest.json["image_indexes"] 指向的本地 fs_index.jsonl.gz 毫秒级检索，避免多并发 os.walk 挂载盘；'
                '提交答案务必逐字严扣【答案格式：...】示例（如示例 4.25.0 只留三段版本号 3.10.0 不带 -1160.el7 后缀；问工具名不带 .zip/版本号；有多个恢复密钥/备份文件时须核对盘符/目标再取；FQDN/请求头/路径严格匹配示例标点与大小写）；'
                '一旦脚本已算出答案（含单选字母 A/B/C/D），务必在同一次脚本末尾直接写 result.json({"answer":值}) 或末行 print(json.dumps({"answer":值})) 走 stdout-json，严禁只 print 纯文本导致二次补跑浪费 2 轮，争取 2~5 轮收敛本题。'
            )
        if r['role'] == 'solve' and r.get('reopen_hint'):
            ctrl['reopen_hint'] = str(r['reopen_hint'])[:320]
        if r['role'] == 'solve' and isinstance(r.get('reopen_brief'), dict):
            ctrl['reopen_brief'] = r['reopen_brief']
        spec_cur = self.specs.get(q) or {}
        intent_cur = spec_cur.get('intent') or {}
        if (intent_cur.get('target') == 'time' or intent_cur.get('route') == 'timeline'
                or re.search(r'时间|日期|时区|UTC|GMT|何时|哪天|几点|上线|下线|登录|关机', str(spec_cur.get('text') or ''), re.I)):
            ev_tz = self._probe_evidence_timezone(q)
            if ev_tz:
                ctrl['evidence_timezone'] = ev_tz
            ctrl['timezone_rule'] = (
                '【时间/时区核验】1)先看题干是否指明时区(如UTC+0/UTC+8/香港时间/本地时间)；'
                '2)未指明则优先参照上方 evidence_timezone（或查 TimeZoneInformation、/etc/timezone、LocalTimeZone）；'
                '3)严禁盲转UTC+8或直接提交未换算的UTC/CoreData(2001)原值，直接调内置 time_calc(value,unit,from_tz,to_tz) 核对 UTC 与目标时区及是否跨天后再写 result.json。'
            )
        if (r['role'] == 'solve' and not r.get('closing') and not book.get('pivot_nudged')):
            # Only emit a gentle, non-forcing check when truly stuck (4+ consecutive failed/empty tool calls);
            # NEVER interrupt normal multi-step exploration at mid-budget.
            if int(book.get('consec_miss') or 0) >= 4:
                book['pivot_nudged'] = True
                with self._counters_lock:
                    self.counters['pivot_nudges'] += 1
                ctrl['pivot_notice'] = (
                    '【受阻自检】最近连续 4 次工具调用均未得到有效结果。请快速核查是否存在路径/编码(如UTF-16LE)/权限假设偏差；'
                    '若当前思路仍成立可继续推进，确属死路再换查已删记录/WAL/binlog/注册表(win_triage)或切换子载体专家。'
                )
        if r['role'] == 'solve' and self.harvestfile.exists():
            ctrl['harvest_notice'] = (
                '当前处于【立即收尾】保底模式：请尽快收敛并写入 result.json 提交当前最优候选答案，完成后系统将自动继续验证。'
            )
        if r.get('closing') and book.get('closing_nudge', 0) > 0:
            ctrl['closing_notice'] = (
                '预算已达上限，严禁再调用工具！禁止长篇推演（简短思考<300字），请立即基于已有回执直接输出最终候选答案 JSON'
                '（{"answer":"...","evidence":[已有call_id],"confidence":0.6,"alternatives":[]}）或 abstain JSON。'
            )
        elif r.get('closing'):
            budget_warning = (
                '【预算已用尽·最终提交】严禁再调用任何工具！禁止长篇推演（简短思考<300字），'
                '请立刻基于已有成功回执直接输出最终答案 JSON 或 abstain JSON。'
            )
        if budget_warning:
            ctrl['budget_warning']=budget_warning
        if r.get('_pending_expert_playbook'):
            ctrl['loaded_expert_playbook'] = r['_pending_expert_playbook']
        return ctrl

    def _image_tree(self, source_name):
        """Pre-scan compact 2-3 level read-only directory tree once per image (online & local)."""
        with self._local_tree_lock:
            if source_name in self._image_trees:
                return self._image_trees[source_name]
        tree = {}
        try:
            lc = self.content._lc_sources.get(source_name)
            if lc is None:
                return tree
            roots = lc.listdir('/', limit=16) or []
            root_paths = []
            for item in roots:
                if str(item.get('kind') or '') not in ('dir', 'directory', 'folder'):
                    continue
                p = str(item.get('path') or item.get('id') or item.get('name') or '').strip()
                if p:
                    if not p.startswith('/'):
                        p = '/' + p
                    root_paths.append(p)
            tree['/'] = root_paths[:8]
            hot_dirs = {'users', 'home', 'etc', 'var', 'root', 'windows', 'opt', 'srv', 'www', 'mobile', 'logs', 'media', 'property', 'system', 'data'}
            user_parents = {'users', 'home'}
            # Pass 1: record EVERY top-level partition root (/part:0, /part:1, /part:2, /tar:) FIRST
            # so trimming inline control['image_tree'] never drops later partitions like /part:2!
            pending_subdirs = []
            for rp in root_paths[:6]:
                try:
                    entries = lc.listdir(rp, limit=80) or []
                except Exception:
                    continue
                dirs_list = []
                files_list = []
                for it in entries:
                    nm = str(it.get('name') or '').strip()
                    if not nm or nm.startswith('$') or nm in ('.', '..'):
                        continue
                    kind = str(it.get('kind') or '')
                    is_dir = kind in ('dir', 'directory', 'folder')
                    if is_dir:
                        dirs_list.append(nm + '/')
                        if nm.lower() in hot_dirs:
                            pending_subdirs.append((nm, rp.rstrip('/') + '/' + nm))
                    else:
                        files_list.append(nm)
                tree[rp] = dirs_list[:20] + files_list[:10]
            # Pass 2: expand hot subdirs (persisted in full to meta/image_trees.json)
            for nm, sp in pending_subdirs[:14]:
                try:
                    sub_entries = lc.listdir(sp, limit=60) or []
                except Exception:
                    continue
                snames = []
                for sit in sub_entries:
                    snm = str(sit.get('name') or '').strip()
                    if not snm or snm.startswith('$') or snm in ('.', '..'):
                        continue
                    sk = str(sit.get('kind') or '')
                    is_sdir = sk in ('dir', 'directory', 'folder')
                    snames.append(snm + ('/' if is_sdir else ''))
                    if is_sdir and nm.lower() in user_parents and snm.lower() not in ('public', 'default', 'default user', 'all users') and len(tree) < 24:
                        up = sp + '/' + snm
                        try:
                            uent = lc.listdir(up, limit=40) or []
                            tree[up] = [str(u.get('name') or '') + ('/' if str(u.get('kind') or '') in ('dir','directory','folder') else '')
                                        for u in uent if str(u.get('name') or '') and not str(u.get('name') or '').startswith('$')][:20]
                        except Exception:
                            pass
                tree[sp] = snames[:25]
                if nm.lower() == 'windows' and len(tree) < 26:
                    for win_sub in ('System32/config', 'System32/Tasks'):
                        wp = sp + '/' + win_sub
                        try:
                            went = lc.listdir(wp, limit=30) or []
                            if went:
                                tree[wp] = [str(w.get('name') or '') for w in went if str(w.get('name') or '') and not str(w.get('name') or '').startswith('$')][:16]
                        except Exception:
                            pass
                if nm.lower() == 'var' and len(tree) < 26:
                    vp = sp + '/log'
                    try:
                        vent = lc.listdir(vp, limit=30) or []
                        if vent:
                            tree[vp] = [str(v.get('name') or '') for v in vent if str(v.get('name') or '') and not str(v.get('name') or '').startswith('$')][:20]
                    except Exception:
                        pass
        except Exception:
            pass
        # Persist the FULL un-truncated tree to meta/image_trees.json before trimming the inline prompt copy.
        full_tree = dict(tree)
        inline_tree = dict(tree)
        try:
            while len(inline_tree) > 2 and len(json.dumps(inline_tree, ensure_ascii=False, separators=(',', ':'))) > 2200:
                inline_tree.pop(next(reversed(inline_tree)))
        except Exception:
            pass
        with self._local_tree_lock:
            self._image_trees[source_name] = inline_tree
            if not hasattr(self, '_image_trees_full'):
                self._image_trees_full = {}
            self._image_trees_full[source_name] = full_tree
            snapshot = dict(self._image_trees_full)
        if getattr(self, 'meta_dir', None) is not None and full_tree:
            try:
                atomic(self.meta_dir / 'image_trees.json', snapshot)
            except OSError:
                pass
        return inline_tree

    _local_image_tree = _image_tree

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

    def build_prompt(self, r):
        spec = self.specs[r['qid']]
        facts = [{'qid':d, 'status':'verified', 'answer':self.rows[d]['solve']['answer'], 'version':self.rows[d]['version']}
                 for d in spec['deps'] if self.rows[d]['status']=='verified']
        rec_cur = self.sessions.binding(r['qid'], r['role']) if getattr(self, 'sessions', None) is not None else None
        folded = bool(rec_cur is not None and getattr(rec_cur, 'compactions', 0) > 0)
        raw_cards = r['receipts'][r['role']]
        obs = []
        keep_tail = 6 if folded else len(raw_cards)
        split_at = max(0, len(raw_cards) - keep_tail)
        for idx, card in enumerate(raw_cards):
            if folded and idx < split_at:
                # Fold older receipts into compact 1-line digests while keeping
                # their call_ids and compact args citable so the model never
                # repeats an already-executed tool call after compaction.
                raw_args = card.get('args')
                compact_args = None
                if isinstance(raw_args, dict):
                    compact_args = {}
                    for ak, av in raw_args.items():
                        if ak in ('code', 'command') and isinstance(av, str):
                            compact_args[ak] = av[:120] + ('...' if len(av) > 120 else '')
                        elif isinstance(av, str):
                            compact_args[ak] = av[:160]
                        elif isinstance(av, list):
                            compact_args[ak] = av[:4]
                        else:
                            compact_args[ak] = av
                item = {
                    'call_id': card.get('call_id'),
                    'tool': card.get('tool'),
                    'status': card.get('status'),
                    'folded': True,
                    'summary': str(card.get('summary') or '')[:240],
                }
                if compact_args:
                    item['args'] = compact_args
                obs.append(item)
                continue
            x = {k:v for k,v in card.items() if k not in ('raw_ref','stderr','command')}
            if x.get('tool') in ('run_python','run_command') and isinstance(x.get('args'),dict):
                a=dict(x['args'])
                for k in ('code','command'):
                    if isinstance(a.get(k),str) and len(a[k])>CONTEXT_KEEP_TEXT:
                        a[k]=a[k][:CONTEXT_KEEP_TEXT]+'...'
                if isinstance(a.get('files'),list):a['files']=a['files'][:8]
                if isinstance(a.get('lc_files'),list):a['lc_files']=a['lc_files'][:4]
                x['args']=a
            if (x.get('tool')=='lc_list' or (x.get('tool')=='lc_path' and x.get('lc_path','').rstrip('/').count('/')<=1)) and x.get('status')=='ok':
                try:
                    doc=json.loads(x.get('summary',''))
                    items=doc.get('items') or []
                    brief=[{k:i[k] for k in ('id','name','kind','size','deleted','linkTarget') if k in i} for i in items]
                    while brief:
                        text=json.dumps({'path':doc.get('path'),'total':doc.get('total'),
                                         'truncated':bool(doc.get('truncated')) or len(brief)<len(items),
                                         'items':brief},ensure_ascii=False,separators=(',',':'))
                        if len(text)<=2400:break
                        brief=brief[:max(0,int(len(brief)*.75))]
                    x['summary']=json.dumps({'path':doc.get('path'),'total':doc.get('total'),
                                             'truncated':bool(doc.get('truncated')) or len(brief)<len(items),
                                             'items':brief},ensure_ascii=False,separators=(',',':'))
                except Exception: pass
            obs.append(x)
        scope = set(spec.get('media_ids') or [])
        has_content=bool(self.content._sources)
        scoped_content=self.content_scope(r) if has_content else set()
        # Bug A fix: when a question is authorized via content-sources and does NOT explicitly
        # reference legacy self.catalog media IDs, do not dump unrelated media catalog files or
        # the 12 legacy media.tools schemas (~7k chars of dead context) into the prompt!
        explicit_media_hit = bool(scope and any(i['id'] in scope for i in self.catalog))
        content_only_q = bool(has_content and scoped_content and not explicit_media_hit)
        if content_only_q:
            catalog = []
            tools = {'catalog_page': policy.NAV['catalog_page']}
        else:
            catalog = [{'id':i['id'], 'path':i['path'], 'size':i['size']} for i in self.catalog
                       if not scope or i['id'] in scope]
            catalog.sort(key=lambda x: understand.rank(x,spec))
            tools = ({'catalog_page': policy.NAV['catalog_page']}
                     if (has_content and not catalog)
                     else {**self.media.tools, **policy.NAV})
        formats=[]; format_gaps=[]; mount_info={}
        if has_content: tools.update({k:CONTENT_TOOL_SPECS[k] for k in CONTENT_TOOLS})
        control=self.control(r)
        if folded:
            control['folded_notice'] = (
                f'会话已主动折叠压缩（第 {rec_cur.compactions} 次，旧回执已摘要保留 call_id）；'
                '请基于已有发现继续收敛，不要重复已验证的探索步骤。'
            )
        if has_content:
            disc=self.content.discovery()
            scoped=self.content_scope(r)
            if scoped and len(scoped)<len(self.content._sources):
                disc={'files':[f for f in disc['files'] if f['id'] in scoped],'truncated':False}
            for f in disc.get('files',[]):
                if f.get('format'):formats.append(f.get('artifact_kind') or '')
                if f.get('adapted') is False or f.get('format_feedback'):
                    gap=dict(id=f.get('id'),source=f.get('source'),path=f.get('path'),
                             artifact_kind=f.get('artifact_kind'),format=f.get('format'),
                             head_hex=(f.get('head_hex') or '')[:64],
                             feedback=f.get('format_feedback') or '')
                    try:
                        probe=self.content.probe_cached(f['id']) if f.get('id') else {}
                        if isinstance(probe,dict) and probe:
                            gap.update({k:probe.get(k) for k in ('artifact_kind','format','reason',
                                       'head_hex','l3_capabilities','missing_capabilities','adapted',
                                       'hint') if k in probe})
                            if not gap.get('feedback'):
                                gap['feedback']=('格式未适配: '+str(probe.get('reason') or 'capability_missing'))
                    except Exception: pass
                    format_gaps.append(gap)
            images=[f for f in disc['files'] if f.get('access')=='lovelycarve']
            if images:
                control['image_sources']=[{'id':f['id'],'label':f.get('label') or f.get('source')} for f in images]
                if all(f.get('access') == 'lovelycarve' for f in disc.get('files', [])) and not catalog:
                    tools = {k: v for k, v in tools.items() if k in CONTENT_TOOLS or k == 'catalog_page'}
                img_trees = {}
                for f in images[:2]:
                    sname = f.get('source')
                    if sname:
                        tr = self._image_tree(sname)
                        if tr:
                            img_trees[f['id']] = tr
                if img_trees:
                    control['image_tree'] = img_trees
                control['image_rule']=(
                    '已预扫镜像目录树见 control.image_tree（完整缓存见 meta_index/image_trees.json），勿从 / 逐层重复 lc_list；'
                    '直接用 run_python(lc_files=[{"file":镜像ID,"path":"/part:N/..."}]) 一次批量提取目标文件、解析并写 result.json({"answer":值})，'
                    '也可通过 inputs/manifest.json["mounted_roots"] 只读访问已挂载分区，或用 lc_analyze/run_adapter 调用专业解析器。'
                    '同会话内 scratch/ 持久保留跨步产物；单个 lc_files 自动映射到 inputs/<源名>/<文件名> 与 inputs/<文件名>。'
                )
                try:
                    lc=self.content._lc_sources.get(images[0].get('source'))
                    if lc is not None and hasattr(lc,'mount_info'):
                        mount_info=lc.mount_info()
                except Exception: mount_info={}
            try:
                scoped_probes=self.content.probe_scoped(scoped,spec.get('text',''))
            except Exception:
                scoped_probes=[]
            for rowp in scoped_probes:
                if rowp.get('artifact_kind'):formats.append(rowp.get('artifact_kind'))
                if not rowp.get('adapted',True):
                    gap=dict(id=rowp.get('id'),source=rowp.get('source'),path=rowp.get('path'),
                             artifact_kind=rowp.get('artifact_kind'),format=rowp.get('format'),
                             head_hex=rowp.get('head_hex'),reason=rowp.get('reason'),
                             feedback=rowp.get('feedback') or '',
                             l3_capabilities=rowp.get('l3_capabilities') or [],
                             missing_capabilities=rowp.get('missing_capabilities') or [])
                    if not any(g.get('id')==gap['id'] for g in format_gaps):format_gaps.append(gap)
            # Compact format inventory for small probeable files only (bounded
            # context cost); it tells the model what kinds exist without
            # forcing extraction of large or unknown files.
            inventory=[{k:r.get(k) for k in ('id','source','path','size','artifact_kind','format','adapted','reason','head_hex','missing_capabilities') if r.get(k) is not None}
                       for r in scoped_probes[:8] if isinstance(r.get('size'),int) and r.get('size')<=8*1024*1024]
            if inventory:control['format_inventory']=inventory
            if any(not r.get('adapted',True) for r in scoped_probes):
                control.setdefault('format_notice','部分检材格式未适配/缺少本地适配器，请参考 control.format_unadapted 与 control.format_inventory。')
            control.update(content=disc,content_mode=self.mode)
            formats=sorted({x for x in formats if x})
            if formats or format_gaps:
                control['formats']=formats
                control['format_unadapted']=format_gaps[:8]
                if format_gaps:
                    control['format_notice']=('部分检材格式未适配/缺少本地适配器。必须参考 control.format_unadapted：'
                                              '其中给出 artifact_kind、前 64 字节 hex、缺失能力与建议。'
                                              '可用 probe_format 查看任意镜像内文件；可 request_capability(name="能力组") '
                                              '查看真实可用适配器，或用 run_adapter/run_python/run_command 自行解析；'
                                              '若确实无法处理，abstain 的 gap 使用 unsupported_format 或 capability_missing。')
            if mount_info:
                control['mount_info']=mount_info
        try:
            rec_bound=self.sessions.binding(r['qid'],r['role']) if getattr(self,'sessions',None) else None
            rt_info=self.expert_routing.get(r['qid']) or {}
            expert=pf_experts.prompt_payload(spec,kinds=formats,
                                             capability_inventory=self.capabilities_view(),
                                             reroute=policy.ledger(r).get('route')=='open_ended',
                                             forced_expert=rec_bound.expert_id if rec_bound is not None else None,
                                             carrier_is_disk_image=bool(rt_info.get('carrier_is_disk_image')),
                                             suggested_load_experts=rt_info.get('suggested_load_experts'),
                                             loaded_experts=policy.ledger(r).get('loaded_experts'))
            control['expert']=expert
            if expert.get('selected'):self.counters['expert_selected']+=1
        except Exception:
            pass
        if policy.ledger(r).get('route')=='open_ended':
            spec=dict(spec,intent=dict(spec['intent'],route='open_ended',guide='换证据来源或申请新能力'))
        last_error=None
        for stage,(count,keep,cap) in enumerate(CONTEXT_STAGES):
            trimmed=[]
            for x in obs[-keep:]:
                y=dict(x)
                if 'summary' in y:y['summary']=str(y.get('summary',''))[:cap]
                trimmed.append(y)
            ctx_stats=dict(limit_bytes=CONTEXT_LIMIT_BYTES,limit_chars=CONTEXT_LIMIT_CHARS,
                           stage=stage,observations_total=len(obs),observations_kept=len(trimmed),
                           catalog_kept=min(len(catalog),count),trimmed=(len(trimmed)<len(obs) or
                           any(len(str(o.get('summary','')))>cap for o in obs[-keep:])),
                           receipt_history='full receipts remain in ledger/state; next turn rebuilds from structured state')
            ctrl=dict(control,context=ctx_stats)
            text = policy.command_prompt(prompt(spec, r['role'], catalog[:count], tools, trimmed, facts),ctrl)
            size=len(text.encode('utf-8')); chars=len(text)
            if ctx_stats['trimmed']:self.counters['context_trims']+=1
            if size <= CONTEXT_LIMIT_BYTES and chars <= CONTEXT_LIMIT_CHARS:
                self.counters['context_max_bytes']=max(self.counters.get('context_max_bytes',0),size)
                self.counters['context_max_chars']=max(self.counters.get('context_max_chars',0),chars)
                return text
            last_error=(size,chars)
        trimmed=[dict(x,summary=str(x.get('summary',''))[:120]) if 'summary' in x else dict(x) for x in obs[-1:]]
        ctx_stats=dict(limit_bytes=CONTEXT_LIMIT_BYTES,limit_chars=CONTEXT_LIMIT_CHARS,
                       stage=4,observations_total=len(obs),observations_kept=len(trimmed),
                       catalog_kept=min(len(catalog),1),trimmed=True,minimal=True)
        ctrl=dict(control,context=ctx_stats)
        text = policy.command_prompt(prompt(spec, r['role'], catalog[:1], tools, trimmed, facts[:2]),ctrl)
        size=len(text.encode('utf-8')); chars=len(text)
        if size <= CONTEXT_LIMIT_BYTES and chars <= CONTEXT_LIMIT_CHARS:
            self.counters['context_max_bytes']=max(self.counters.get('context_max_bytes',0),size)
            self.counters['context_max_chars']=max(self.counters.get('context_max_chars',0),chars)
            return text
        self.counters['context_limits']+=1
        raise ValueError('context_limit')

    def build_incremental_prompt(self, r, rec):
        """Compact follow-up prompt for a persistent Pi session (P1).

        The static role/expert/tool contracts and old observations were already
        sent in this Pi process's initial prompt.  Only new observations and a
        reduced control delta are appended; full receipts remain in SQLite and
        on disk.  On process restart SessionManager requests a full prompt.
        """
        spec=self.specs[r['qid']]
        role=r['role']; cards=r['receipts'][role]
        new=[]
        for card in cards[rec.sent_receipts:]:
            x={k:v for k,v in card.items() if k not in ('raw_ref','stderr','command')}
            if x.get('tool') in ('run_python','run_command') and isinstance(x.get('args'),dict):
                a=dict(x['args'])
                for k in ('code','command'):
                    if isinstance(a.get(k),str) and len(a[k])>CONTEXT_KEEP_TEXT:
                        a[k]=a[k][:CONTEXT_KEEP_TEXT]+'...'
                if isinstance(a.get('files'),list):a['files']=a['files'][:8]
                if isinstance(a.get('lc_files'),list):a['lc_files']=a['lc_files'][:4]
                x['args']=a
            if 'summary' in x:x['summary']=str(x.get('summary',''))[:2400]
            new.append(x)
        rec.sent_receipts=len(cards)
        facts=[{'qid':d,'status':'verified','answer':self.rows[d]['solve']['answer'],
                'version':self.rows[d]['version']} for d in spec.get('deps',[])
               if self.rows[d].get('status')=='verified']
        ctrl=self.control(r)
        lean={k:ctrl.get(k) for k in ('role','final_only','remaining_cost','remaining_s',
                                      'ledger','verify_tier','verify_notice','reopen_hint',
                                      'pivot_notice','harvest_notice','closing_notice','budget_warning',
                                      'loaded_expert_playbook') if k in ctrl}
        payload=dict(session_id=rec.session_id,session_continue=True,
                     spec={'qid':r['qid'],'role':role,
                           'question_type':spec.get('question_type'),
                           'answer_type':spec.get('answer_type'),
                           'output_format':spec.get('output_format'),
                           'media_ids':spec.get('media_ids',[]),
                           'require_artifact':spec.get('require_artifact',False)},
                     observations=new,facts=facts,control=lean)
        text=('会话续接：只给出本轮新增观察与最新控制信息；前面已发送的题面、工具契约、专家知识和历史观察仍在同一会话上下文中。只输出一个 JSON 对象，不加 Markdown 或额外解释。' +
              chr(10) + json.dumps(payload,ensure_ascii=False,separators=(',',':'),allow_nan=False))
        # Keep the incremental frame bounded; full receipts stay in SQLite.
        if len(text.encode('utf-8'))>CONTEXT_LIMIT_BYTES or len(text)>CONTEXT_LIMIT_CHARS:
            for x in payload['observations']:
                if 'summary' in x:x['summary']=str(x['summary'])[:CONTEXT_KEEP_TEXT]
            text=('会话续接（已压缩旧观察；完整回执在状态/回执目录，可复用 call_id 引用）：' +
                  chr(10) + json.dumps(payload,ensure_ascii=False,separators=(',',':'),allow_nan=False))
        return text

    def build_block_switch_prompt(self, r, rec):
        """Compact continuation prompt when a shared sub-block RPC handle moves to the next sibling question."""
        spec = self.specs[r['qid']]
        role = r['role']
        prev_qid = getattr(rec, 'block_switch_from', None) or ''
        cards = r['receipts'][role]
        rec.sent_receipts = len(cards)
        facts = [{'qid': d, 'status': 'verified', 'answer': self.rows[d]['solve']['answer'],
                  'version': self.rows[d]['version']} for d in spec.get('deps', [])
                 if self.rows[d].get('status') == 'verified']
        ctrl = self.control(r)
        lean = {k: ctrl.get(k) for k in ('role', 'final_only', 'remaining_cost', 'remaining_s',
                                         'ledger', 'scratch_dir', 'meta_index', 'session',
                                         'shared_scratch_files', 'shared_scratch_note',
                                         'shared_facts', 'shared_facts_note',
                                         'block_pitfalls', 'block_pitfalls_note',
                                         'loaded_expert_playbook',
                                         'evidence_timezone', 'timezone_rule',
                                         'pivot_notice', 'harvest_notice', 'closing_notice',
                                         'budget_warning', 'block_siblings', 'block_siblings_note',
                                         'group_specs', 'group_solve_note', 'recon_summary') if k in ctrl}
        if bool(self.content._sources):
            disc = self.content.discovery()
            scoped = self.content_scope(r)
            if scoped and len(scoped) < len(self.content._sources):
                disc = {'files': [f for f in disc['files'] if f['id'] in scoped], 'truncated': False}
            lean['content'] = disc
        elif self.catalog:
            scope_m = set(spec.get('media_ids') or [])
            lean['catalog'] = [x for x in self.catalog if not scope_m or x.get('id') in scope_m][:12]
        payload = dict(
            session_id=rec.session_id,
            block_switch=True,
            block_id=rec.block_id,
            previous_qid=prev_qid,
            spec={k: spec[k] for k in ('qid', 'text', 'question_type', 'answer_type', 'output_format',
                                       'media_ids', 'require_artifact', 'evidence_mode', 'intent') if k in spec},
            observations=[],
            facts=facts,
            control=lean,
        )
        prefix = (
            f'板块共享会话切换至下一题 {r["qid"]}（同板块前题为 {prev_qid}）：'
            '同源镜像目录树、工具契约与 scratch/ 中间产物均已保留在当前会话与工作区中，可直接复用已有发现与 scratch/ 文件。'
            '注意：严禁引用前题的 call_id 作为本题 evidence，请为本题独立执行工具并在同一次脚本内直接写入 result.json({"answer":值})（或末行 print JSON）后提交，避免只打印纯文本再补跑。'
            '只输出一个 JSON 对象（{"tool":...} / {"batch":[...]} / 最终答案 JSON），不加 Markdown 或额外解释。\n'
        )
        text = prefix + json.dumps(payload, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
        if len(text.encode('utf-8')) > CONTEXT_LIMIT_BYTES or len(text) > CONTEXT_LIMIT_CHARS:
            if isinstance(lean.get('content'), dict) and isinstance(lean['content'].get('files'), list):
                lean['content'] = {'files': lean['content']['files'][:24], 'truncated': True}
            if isinstance(lean.get('block_siblings'), list):
                lean['block_siblings'] = lean['block_siblings'][:8]
            text = prefix + json.dumps(payload, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
        return text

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
            if call['tool'] in ('read_ref','time_calc'):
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

    def _can_promote_verify_light(self, r):
        """Module D: check if a solve candidate qualifies for L2 verified_light when verify hits budget."""
        spec = self.specs.get(r['qid']) or {}
        if spec.get('evidence_mode') != 'free':
            return None
        solve = r.get('solve')
        if not isinstance(solve, dict) or not str(solve.get('answer') or '').strip():
            return None
        if solve.get('alternatives'):
            return None
        try:
            conf = float(solve.get('confidence', 0.0))
        except (TypeError, ValueError):
            return None
        if conf < 0.85:
            return None
        ans = str(solve['answer']).strip()
        if _reason_check_format(spec, ans):
            return None
        cards = {c['call_id']: c for c in (r.get('receipts') or {}).get('solve') or [] if c.get('status') == 'ok'}
        ev = solve.get('evidence') if isinstance(solve.get('evidence'), list) else []
        if not ev or any(cid not in cards for cid in ev):
            return None
        vals = set()
        for cid in ev:
            try:
                items = _reason_read_items(cards[cid])
                vals.update(_reason_values(spec, cards[cid], items))
            except Exception:
                continue
        if len(vals) != 1 or not _reason_answers_equivalent(spec, next(iter(vals)), ans):
            return None
        if not self.valid(r, replay=True):
            return None
        r['_audited_replay_sig'] = self._replay_sig(r)
        pct = max(75, min(85, int(round(conf * 100)) - 12))
        return dict(
            status='verified_light',
            reason='solve_replayed_verify_budget_exhausted',
            conf=float(min(conf, 0.99)),
            confidence_pct=pct,
            tier='L2',
            answer=ans,
        )

    def _can_tiered_fast_l2(self, r):
        """Tiered verification (Tier-A): fast self-consistent replay promotion to L2 verified_light."""
        spec = self.specs.get(r['qid']) or {}
        if spec.get('evidence_mode') != 'free' or _is_multi_choice_spec(spec):
            return None
        # Never fast-track an upstream prerequisite to L2 when reopen_l2 is disabled,
        # otherwise downstream dependent questions would permanently block on '上游事实未验证'.
        if self.fanout.get(r['qid'], 0) > 0 and not self.reopen_l2:
            return None
        solve = r.get('solve')
        if not isinstance(solve, dict) or not str(solve.get('answer') or '').strip():
            return None
        if solve.get('alternatives'):
            return None
        try:
            conf = float(solve.get('confidence', 0.0))
        except (TypeError, ValueError):
            return None
        if conf < 0.85:
            return None
        ans = str(solve['answer']).strip()
        if _reason_check_format(spec, ans):
            return None
        cards = {c['call_id']: c for c in (r.get('receipts') or {}).get('solve') or [] if c.get('status') == 'ok'}
        ev = solve.get('evidence') if isinstance(solve.get('evidence'), list) else []
        if not ev or any(cid not in cards for cid in ev):
            return None
        vals = set()
        for cid in ev:
            try:
                items = _reason_read_items(cards[cid])
                vals.update(_reason_values(spec, cards[cid], items))
            except Exception:
                continue
        if len(vals) != 1 or not _reason_answers_equivalent(spec, next(iter(vals)), ans):
            return None
        if not self.valid(r, replay=True):
            return None
        r['_audited_replay_sig'] = self._replay_sig(r)
        pct = max(82, min(89, int(round(conf * 100)) - 8))
        return dict(
            status='verified_light',
            reason='tiered_fast_replayed_l2',
            conf=float(min(conf, 0.99)),
            confidence_pct=pct,
            tier='L2',
            answer=ans,
        )

    def _restore_solve_backup(self, r, failed_outcome=''):
        """Preserve prior non-empty solve candidate if a reopen_full fails without producing a new answer."""
        backup = r.pop('_solve_backup', None)
        if not isinstance(backup, dict):
            return False
        if str((r.get('solve') or {}).get('answer') or '').strip():
            return False
        prev_solve = backup.get('solve') or {}
        if not str(prev_solve.get('answer') or '').strip():
            return False
        r['solve'] = dict(prev_solve)
        r['receipts']['solve'] = list(backup.get('receipts_solve') or [])
        if backup.get('candidate_hash'):
            r['candidate_hash'] = backup['candidate_hash']
        hist = r.setdefault('reopen_history', [])
        if hist:
            hist[-1]['restored_solve_backup'] = failed_outcome or 'reopen_empty'
        return True

    def _restore_light_backup(self, r, failed_outcome=''):
        """Never allow a verified_light (L2) reopen upgrade attempt to downgrade."""
        backup = r.pop('_light_backup', None)
        if not isinstance(backup, dict):
            return False
        r.update(
            status='verified_light',
            verify=backup.get('verify') or {},
            decision=backup.get('decision') or {},
            reason=backup.get('reason') or 'verified_light_preserved',
            checkpoint=False,
            closing=False,
            next_call=None,
        )
        r['receipts']['verify'] = list(backup.get('receipts_verify') or [])
        hist = r.setdefault('reopen_history', [])
        if hist:
            hist[-1]['rollback_to_light'] = failed_outcome or 'non_verified'
        return True

    @staticmethod
    def _parse_posix_tz_footer(raw_bytes):
        """Parse TZif v2/v3 footer (e.g. 'CST-8', 'UTC0', 'EST5EDT,...') to a normalized UTC offset."""
        if not raw_bytes or not raw_bytes.startswith(b'TZif'):
            return None
        lines = [ln.strip() for ln in raw_bytes[-128:].decode('ascii', 'ignore').splitlines() if ln.strip()]
        if not lines:
            return None
        spec = lines[-1]
        m = re.match(r'^(<[^>\s]{1,12}>|[A-Za-z]{2,8})([+-]?\d{1,2})(?::(\d{2}))?', spec)
        if not m:
            return None
        abbr = m.group(1).strip('<>')
        # POSIX TZ sign is inverted relative to ISO UTC offset (e.g., CST-8 means UTC+8)
        hrs = int(m.group(2))
        mins = int(m.group(3) or 0)
        total_min = -(hrs * 60 + (mins if hrs >= 0 else -mins))
        if total_min == 0:
            off_str = 'UTC'
        else:
            sign = '+' if total_min > 0 else '-'
            ah, am = divmod(abs(total_min), 60)
            off_str = f'UTC{sign}{ah}' if am == 0 else f'UTC{sign}{ah}:{am:02d}'
        return {'tz_name': f'{abbr} ({spec})', 'utc_offset': off_str, 'origin': '/etc/localtime'}

    def _probe_source_timezone(self, mid):
        """Probe system timezone once per content source (Linux /etc/timezone, Windows SYSTEM hive, iOS plist)."""
        if not hasattr(self, 'content') or self.content is None or mid not in self.content._sources:
            return None
        row = self.content.raw_item(mid)
        src_key = str(row.get('source') or mid)
        with self._evidence_tz_lock:
            if src_key in self._evidence_tz_cache:
                return self._evidence_tz_cache[src_key]
        found = None
        try:
            # 1) Image source (via mounted roots or bounded lc_read)
            if self.content.is_image(mid):
                lc = self.content._lc_sources.get(src_key)
                if lc is not None:
                    # Try mounted roots first (fast local read, zero CLI spawn)
                    mounts = getattr(lc, '_mounts', None) or {}
                    for m_root in mounts.values():
                        mp = Path(m_root)
                        if not mp.is_dir():
                            continue
                        tz_f = mp / 'etc' / 'timezone'
                        if tz_f.is_file():
                            txt = tz_f.read_text(encoding='utf-8', errors='replace').strip().splitlines()
                            if txt and txt[0].strip():
                                found = {'source': src_key, 'tz_name': txt[0].strip(), 'origin': '/etc/timezone'}
                                break
                        lt_f = mp / 'etc' / 'localtime'
                        if lt_f.is_file():
                            parsed = self._parse_posix_tz_footer(lt_f.read_bytes()[:8192])
                            if parsed:
                                found = {'source': src_key, **parsed}
                                break
                        for win_rel in ('Windows/System32/config/SYSTEM', 'WINDOWS/system32/config/SYSTEM'):
                            sys_hive = mp / win_rel
                            if sys_hive.is_file():
                                try:
                                    tools_dir = str(Path(__file__).resolve().parents[1] / 'tools')
                                    if tools_dir not in sys.path:
                                        sys.path.insert(0, tools_dir)
                                    import win_triage as _wt
                                    wt_res = _wt.extract_windows_timezone(sys_hive)
                                    found = {
                                        'source': src_key,
                                        'tz_name': wt_res.get('tz_name') or wt_res.get('standard_name') or '',
                                        'utc_offset': wt_res.get('utc_offset') or '',
                                        'active_time_bias_min': wt_res.get('active_time_bias_min'),
                                        'origin': win_rel,
                                    }
                                    break
                                except Exception:
                                    pass
                        if found:
                            break
                    # Fallback via lc_read on known partition roots for /etc/timezone & /etc/localtime
                    if not found:
                        tree = self._image_tree(src_key) or {}
                        part_roots = [rp for rp in tree.keys() if rp and rp != '/']
                        for rpath in part_roots[:6]:
                            try:
                                raw_tz = lc.read(rpath.rstrip('/') + '/etc/timezone', max_bytes=256)
                                txt = raw_tz.decode('utf-8', 'replace').strip().splitlines()
                                if txt and txt[0].strip():
                                    found = {'source': src_key, 'tz_name': txt[0].strip(), 'origin': rpath.rstrip('/') + '/etc/timezone'}
                                    break
                            except Exception:
                                pass
                            try:
                                raw_lt = lc.read(rpath.rstrip('/') + '/etc/localtime', max_bytes=8192)
                                parsed = self._parse_posix_tz_footer(raw_lt)
                                if parsed:
                                    found = {'source': src_key, **parsed, 'origin': rpath.rstrip('/') + '/etc/localtime'}
                                    break
                            except Exception:
                                pass
            else:
                # 2) Directory/file source: probe the source root directory once (not arbitrary scope[0])
                # so caching None never poisons other files inside the same directory source.
                src_info = (getattr(self.content.studies, 'sources', {}) or {}).get(src_key) or {}
                src_root = Path(str(src_info.get('root') or self.content.original_path(mid)))
                orig = Path(str(self.content.original_path(mid)))
                search_roots = []
                if src_root.is_dir():
                    search_roots.append(src_root)
                elif orig.is_file():
                    search_roots.append(orig.parent)
                candidates = []
                if orig.is_file() and orig.name.lower() in ('timezone', 'localtime', 'system', 'info.plist', 'manifest.plist'):
                    candidates.append(orig)
                for sr in search_roots:
                    for rel_c in ('Info.plist', 'Manifest.plist', 'etc/timezone', 'etc/localtime',
                                  'Windows/System32/config/SYSTEM', 'WINDOWS/system32/config/SYSTEM',
                                  'SYSTEM', 'timezone', 'localtime'):
                        cp = sr / rel_c
                        if cp.is_file() and cp not in candidates:
                            candidates.append(cp)
                for cp in candidates:
                    nm_l = cp.name.lower()
                    if nm_l == 'timezone':
                        txt = cp.read_text(encoding='utf-8', errors='replace').strip().splitlines()
                        if txt and txt[0].strip():
                            found = {'source': src_key, 'tz_name': txt[0].strip(), 'origin': cp.name}
                            break
                    elif nm_l == 'localtime':
                        parsed = self._parse_posix_tz_footer(cp.read_bytes()[:8192])
                        if parsed:
                            found = {'source': src_key, **parsed}
                            break
                    elif cp.name.upper() == 'SYSTEM':
                        try:
                            tools_dir = str(Path(__file__).resolve().parents[1] / 'tools')
                            if tools_dir not in sys.path:
                                sys.path.insert(0, tools_dir)
                            import win_triage as _wt
                            wt_res = _wt.extract_windows_timezone(cp)
                            found = {
                                'source': src_key,
                                'tz_name': wt_res.get('tz_name') or wt_res.get('standard_name') or '',
                                'utc_offset': wt_res.get('utc_offset') or '',
                                'active_time_bias_min': wt_res.get('active_time_bias_min'),
                                'origin': cp.name,
                            }
                            break
                        except Exception:
                            pass
                    elif cp.name in ('Info.plist', 'Manifest.plist'):
                        try:
                            import plistlib
                            pl = plistlib.loads(cp.read_bytes())
                            for tk in ('LocalTimeZone', 'TimeZone', 'TimeZoneName'):
                                if isinstance(pl, dict) and pl.get(tk):
                                    found = {'source': src_key, 'tz_name': str(pl[tk]).strip(), 'origin': cp.name}
                                    break
                            if found:
                                break
                        except Exception:
                            pass
        except Exception:
            found = None
        if found and not found.get('utc_offset') and found.get('tz_name'):
            tz_n = found['tz_name']
            known = {
                'Asia/Shanghai': 'UTC+8', 'Asia/Hong_Kong': 'UTC+8', 'Asia/Chongqing': 'UTC+8',
                'Asia/Taipei': 'UTC+8', 'Asia/Singapore': 'UTC+8', 'PRC': 'UTC+8', 'China Standard Time': 'UTC+8',
                'Asia/Tokyo': 'UTC+9', 'Asia/Seoul': 'UTC+9', 'UTC': 'UTC', 'Etc/UTC': 'UTC', 'GMT': 'UTC',
            }
            if tz_n in known:
                found['utc_offset'] = known[tz_n]
        with self._evidence_tz_lock:
            self._evidence_tz_cache[src_key] = found
        return found

    def _probe_evidence_timezone(self, qid):
        scope = sorted(self.content_scope({'qid': qid})) if hasattr(self, 'content') and self.content is not None else []
        for mid in scope[:6]:
            res = self._probe_source_timezone(mid)
            if res:
                return res
        return None

    @staticmethod
    def _sanitize_pitfall(raw_msg):
        """Strip concrete values/secrets/hashes/long digits so cross-question hints never leak answers."""
        if not raw_msg:
            return ''
        s = re.sub(r'\s+', ' ', str(raw_msg)).strip()
        s = re.sub(r'flag\{[^}]{1,128}\}', '<FLAG>', s, flags=re.I)
        s = re.sub(r'\b[0-9a-fA-F]{8,}\b', '<HEX>', s)
        s = re.sub(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', '<IP>', s)
        s = re.sub(r'\d{6,}', '<NUM>', s)
        s = re.sub(r'["\'`][^"\'`]{10,}["\'`]', '"<STR>"', s)
        s = s.strip(' ;,，。')
        return s[:72]

    def _record_block_pitfall(self, r, raw_msg):
        if r.get('role') != 'solve':
            return
        rb = self.question_root_block.get(r['qid']) or self.question_group.get(r['qid'])
        if not rb:
            return
        clean = self._sanitize_pitfall(raw_msg)
        if len(clean) < 8:
            return
        with self._block_pitfalls_lock:
            items = self._block_pitfalls.setdefault(rb, [])
            if clean not in items:
                items.append(clean)
                if len(items) > 4:
                    del items[:-4]

    def _get_block_pitfalls(self, qid):
        rb = self.question_root_block.get(qid) or self.question_group.get(qid)
        if not rb:
            return []
        with self._block_pitfalls_lock:
            items = list(self._block_pitfalls.get(rb) or [])
        out = []
        total = 0
        for item in reversed(items):
            if len(out) >= 2:
                break
            if total + len(item) > 160:
                continue
            out.append(item)
            total += len(item)
        out.reverse()
        return out

    @staticmethod
    def _pre_submit_format_issue(spec, ans_str):
        """Pre-submit format gate: catch placeholders, output_format violations, and 【答案格式：...】 mismatches."""
        val = str(ans_str or '').strip()
        if not val:
            return '答案为空'
        placeholders = {
            '未知', '无法确定', '不确定', '无法获取', '未找到', '无结果', '待确认',
            '无法判断', '暂无', 'n/a', 'na', 'none', 'null', 'unknown', 'tbd',
        }
        if val.casefold() in placeholders:
            return f'禁止提交占位词 "{val}" 作为答案；如确实证据不足请改用 abstain JSON'
        base_err = _reason_check_format(spec, val)
        if base_err:
            return f'答案 "{val[:48]}" 不符合格式要求({base_err})，请按题干格式修正后写入 result.json 重交'
        qtxt = str(spec.get('text') or '')
        fmt_field = str(spec.get('output_format') or '')
        comb = qtxt + '\n' + fmt_field
        # Extract explicit 【答案格式：...】 or （格式：...） example
        ex = ''
        m_ex = re.search(r'[【\[（(]\s*(?:答案格式|格式示例|格式要求|输出格式)\s*[：:]\s*([^】\]）)\n]{2,80})', comb)
        if m_ex:
            ex = m_ex.group(1).strip()
        if ex:
            # Strip Chinese lead-in like "如 xxx" / "例如 xxx" / "示例 xxx"
            ex_tok = re.sub(r'^(?:例如|如|示例|形如|格式如)\s*[：:]?\s*', '', ex).strip().strip('"\'`。；;')
            ex_tok = re.split(r'[，,；;（(]', ex_tok, maxsplit=1)[0].strip()
            # 0) Literal copy of the format example value (e.g. submitting the sample card number from 【答案格式：6222351234482925678】)
            if (len(ex_tok) >= 6 and val == ex_tok
                    and not any(k in ex_tok for k in ('实际', '填写', '数字', '英文', '大写', '小写'))
                    and (re.search(r'\d{4,}', ex_tok) or '.' in ex_tok or '_' in ex_tok or '-' in ex_tok)):
                return f'你提交的 "{val}" 与题干【答案格式】示例完全相同！请核对这是否是示例占位值而非检材真实记录（若检材真实值确与此完全一致可再次确认提交）'
            # 1) Unwanted flag{} wrapper when explicitly forbidden
            if any(k in comb for k in ('不含flag{', '去掉flag{', '不含 flag{', '仅填花括号内', '不要带flag{')) and re.match(r'^flag\{.*\}$', val, re.I):
                return f'题干要求不含 flag{{}} 外壳，请去掉外层 flag{{}} 后写入 result.json 重交'
            # 2) FQDN trailing dot contract (e.g., example.com. vs example.com)
            if re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.', ex_tok):
                if re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', val):
                    return f'答案格式示例 "{ex_tok}" 末尾带点号(.)，而你提交了 "{val}"（缺少末尾点号）；请核对是否应补齐末尾点号后写入 result.json 重交'
            elif re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+', ex_tok) and not ex_tok.endswith('.'):
                if re.fullmatch(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.', val):
                    return f'答案格式示例 "{ex_tok}" 末尾不带点号，而你提交了 "{val}"；请核对是否应去掉末尾点号后写入 result.json 重交'
            # 3) Version segment contract (e.g., example 4.25.0 without distro suffix -1160.el7)
            if re.fullmatch(r'\d+(?:\.\d+){1,3}', ex_tok):
                if re.match(r'^\d+(?:\.\d+){1,3}[-_][A-Za-z0-9._-]+$', val):
                    return f'答案格式示例为纯数字版本号 "{ex_tok}"，你提交的 "{val}" 多了发行版后缀；请核对是否仅保留对应段版本号写入 result.json 重交'
            # 4) Bare tool/software name without archive or version-platform suffix (.zip / -0.5.1-win32)
            if any(k in qtxt for k in ('工具名称', '工具名', '软件名称', '软件名', '程序名')):
                if (not re.search(r'\.(?:zip|rar|7z|gz|tgz|tar|exe|msi)$', ex_tok, re.I)
                        and re.search(r'\.(?:zip|rar|7z|tar\.gz|tgz)$', val, re.I)):
                    return f'题目问工具/软件名称（示例 "{ex_tok}"），不应包含压缩包后缀（你提交了 "{val}"）；请核对后写入 result.json 重交'
                if re.search(r'[-_]\d+\.\d+(?:\.\d+)?(?:[-_](?:win32|win64|x64|x86|linux|amd64|setup|portable))?$', val, re.I):
                    return f'题目问工具/软件名称，你提交的 "{val}" 带有版本号/平台后缀；请核对是否只需纯工具名（如去掉版本号后缀）再写入 result.json 重交'
            # 5) HTTP header name without appended ": value" or "-TOKEN_LEAK{...}"
            asks_hdr_name = (
                any(k in qtxt for k in ('请求头名称', '请求头名', '响应头名称', '响应头名', '头部字段名', '头字段', 'header name', '非标准 http 头', '非标准http头'))
                or (any(k in qtxt for k in ('请求头', '响应头', 'HTTP头', '头部字段', 'header', 'HTTP 头'))
                    and not any(k in qtxt for k in ('的值', '内容', '参数值', '地址', 'URL', '端口')))
            )
            if asks_hdr_name and ':' not in ex_tok and re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{1,40}', ex_tok):
                if ':' in val or '{' in val or (len(val) > len(ex_tok) + 12 and val.count('-') >= ex_tok.count('-') + 2):
                    return f'题目问 HTTP 头字段名（示例 "{ex_tok}"），不应附带头值/花括号载荷（你提交了 "{val[:48]}"）；请核对是否仅填字段名写入 result.json 重交'
            # 5b) Compact model/device name without internal spaces when example has no spaces (e.g. 小米17至尊版 vs 一加Ace 5 至尊版)
            if (' ' not in ex_tok and ' ' in val
                    and re.search(r'[\u4e00-\u9fff]', ex_tok) and re.search(r'[\u4e00-\u9fff]', val)
                    and not re.search(r'\d{4}[-/]\d{2}[-/]\d{2}', val)):
                return f'题干格式示例 "{ex_tok}" 不含空格，你提交的 "{val}" 含有空格；请核对是否应去除中间空格以匹配示例风格（如确需保留空格可再次确认提交）'
            # 6) Datetime format contract (separator '-' vs '/', ISO 'T'/'Z' suffix, seconds precision)
            m_dt_ex = re.fullmatch(r'(\d{4})([-/.])(\d{2})\2(\d{2})(?:([ T])(\d{2}:\d{2}(?::\d{2})?))?(Z|[+-]\d{2}:?\d{2})?', ex_tok)
            if m_dt_ex:
                ex_sep = m_dt_ex.group(2)
                ex_tsep = m_dt_ex.group(5)
                ex_hms = m_dt_ex.group(6)
                ex_tz = m_dt_ex.group(7)
                m_dt_val = re.fullmatch(r'(\d{4})([-/.])(\d{2})\2(\d{2})(?:([ T])(\d{2}:\d{2}(?::\d{2})?))?(Z|[+-]\d{2}:?\d{2})?', val)
                if m_dt_val:
                    v_sep, v_tsep, v_hms, v_tz = m_dt_val.group(2), m_dt_val.group(5), m_dt_val.group(6), m_dt_val.group(7)
                    if v_sep != ex_sep:
                        return f'日期分隔符应与示例 "{ex_tok}" 一致（用 "{ex_sep}" 而非 "{v_sep}"）；请修正格式后写入 result.json 重交'
                    if ex_hms and not v_hms:
                        return f'答案格式示例 "{ex_tok}" 含时分秒，而你提交了 "{val}"（缺少时间部分）；请补全后写入 result.json 重交'
                    if not ex_hms and v_hms:
                        return f'答案格式示例 "{ex_tok}" 仅需日期，而你提交了 "{val}"；请仅保留日期后写入 result.json 重交'
                    if ex_tsep == ' ' and v_tsep == 'T':
                        return f'答案格式示例 "{ex_tok}" 使用空格分隔日期与时间（非 ISO 字母 T）；请修正后写入 result.json 重交'
                    if not ex_tz and v_tz:
                        return f'答案格式示例 "{ex_tok}" 不带时区后缀，而你提交了 "{val}"；请核对目标时区并去掉后缀 "{v_tz}" 后写入 result.json 重交'
                    if ex_hms and v_hms and ex_hms.count(':') != v_hms.count(':'):
                        return f'时间精度应与示例 "{ex_tok}" 一致（你提交了 "{val}"）；请调整到对应精度写入 result.json 重交'
        return None

    def _looks_like_decoy_flag_submission(self, r, role, ans_str):
        """Guard against raw-strings or single-stage decoy flag{...} submissions on reverse questions."""
        if role != 'solve':
            return False
        if not re.search(r'flag\{[^}]{4,}\}', str(ans_str or ''), re.I):
            return False
        spec = self.specs.get(r['qid']) or {}
        rt = self.expert_routing.get(r['qid']) or {}
        selected = [str(x).lower() for x in (rt.get('selected') or [])]
        qtxt = str(spec.get('text') or '').lower()
        is_rev = ('reverse' in selected or any(k in qtxt for k in ('逆向', '木马', '恶意程序', '反编译', 'apk', 'exe', 'elf', 'pyc', 'decrypt', '解密')))
        if not is_rev:
            return False
        ok_cards = [c for c in (r.get('receipts') or {}).get(role) or [] if c.get('status') == 'ok']
        if not ok_cards:
            return False
        real_rev_markers = (
            'idat', 'jadx', 'apktool', 'pyinstxtractor', 'capstone', 'dis.dis', 'marshal.loads', 'marshal',
            'uncompyle', 'pycdc', 'objdump', 'radare', 'r2 ', 'r2pipe', 'ghidra', 'pefile', 'elftools',
            'xor', 'aes', 'rc4', 'des', 'cipher', 'cryptography', 'decrypt', 'b64decode', 'base64', 'rot13',
            'fromhex', 'unhexlify', 'struct.unpack', 'angr', 'z3', 'frida',
            'zlib.decompress', 'dex', 'smali', 'wasm', 'check_flag', 'decrypt_flag', 'ida',
        )
        saw_strings_only = False
        has_real_rev = False
        saw_b64_or_check = False
        for c in ok_cards:
            tool = str(c.get('tool') or '')
            if tool == 'run_adapter' and str(c.get('adapter_id') or '').lower() in ('jadx', 'apktool', 'objdump', 'radare2'):
                has_real_rev = True
            args = c.get('args') or {}
            blob = ' '.join(str(args.get(k) or '') for k in ('code', 'command', 'adapter')).lower()
            if any(m in blob for m in real_rev_markers):
                has_real_rev = True
            if any(m in blob for m in ('b64decode', 'base64', 'check_flag', 'decrypt_flag', 'dis.dis', 'jadx', 'idat', 'ghidra', 'radare')):
                saw_b64_or_check = True
            if 'strings' in blob or 're.findall' in blob or 'flag{' in blob:
                saw_strings_only = True
        if saw_strings_only and not has_real_rev:
            return True
        if len(ok_cards) <= 2 and not saw_b64_or_check and hasattr(self, 'content') and self.content is not None:
            has_enc = any(
                str((self.content._sources.get(mid) or {}).get('path') or '').lower().endswith('.enc')
                for mid in self.content_scope(r)
            )
            if has_enc:
                return True
        return False

    def _unverified_password_submission(self, r, role, ans_str):
        """Require live container/backup unlock verification before accepting password answers."""
        if role != 'solve' or not str(ans_str or '').strip():
            return False
        spec = self.specs.get(r['qid']) or {}
        qtxt = str(spec.get('text') or '')
        asks_unlock_pw = bool(
            re.search(r'口令|密码', qtxt)
            and re.search(r'解锁|解密|解包|挂载|打开|VeraCrypt|外层卷|隐藏卷|加密卷|苹果备份|iOS.*备份|华为.*备份|BitLocker|加密\s*(?:RAR|ZIP|压缩包|分区)', qtxt, re.I)
        )
        if not asks_unlock_pw:
            return False
        ok_cards = [c for c in (r.get('receipts') or {}).get(role) or [] if c.get('status') == 'ok']
        if not ok_cards:
            return False
        verify_markers = (
            'vc-info', 'vc-extract', 'vc_mount', 'vc_decrypt_header', 'ios-check', 'ios-decrypt',
            'zip-check', 'test_ios_password', 'rfc3394', 'iphone_backup_decrypt', 'pyzipper', 'rarfile',
            'unrar', '7z', 'msoffcrypto', 'bdemount', 'bitlocker', 'hashcat', 'john',
            'aes_xts', 'keychain_unlock', 'vera', 'manifest.db', 'cryptography', 'pbkdf2',
        )
        for c in ok_cards:
            args = c.get('args') or {}
            blob = (' '.join(str(args.get(k) or '') for k in ('code', 'command', 'adapter')) + ' ' + str(c.get('summary') or '')).lower()
            if any(m in blob for m in verify_markers):
                return False
        return True

    def _try_zero_model_direct(self, r):
        """Zero-model deterministic fast-path for unambiguous single-file byte-size / MD5 / SHA1 / SHA256 questions."""
        if r.get('role') != 'solve' or r.get('status') != 'pending' or r.get('turn', 0) != 0:
            return False
        if not hasattr(self, 'content') or self.content is None:
            return False
        if r.get('solve') or r.get('next_call') or (r.get('receipts') or {}).get('solve'):
            return False
        q = r['qid']
        spec = self.specs.get(q) or {}
        if spec.get('evidence_mode') != 'free':
            return False
        if spec.get('question_type') in ('single_choice', 'multi_choice', 'multiple_choice', 'choice'):
            return False
        if self.fanout.get(q, 0) > 0 and self.verify_mode == 'tiered' and not self.reopen_l2:
            return False
        if any(self.rows[d]['status'] != 'verified' for d in spec.get('deps') or []):
            return False
        scope = sorted(self.content_scope(r))
        if len(scope) != 1 or scope[0] not in self.content._sources:
            return False
        mid = scope[0]
        if self.content.is_image(mid):
            return False
        # Avoid blocking the scheduler main thread by hashing huge (>256 MiB) files synchronously
        try:
            row_meta = self.content.raw_item(mid)
            fsize = int(row_meta.get('size') or 0)
            if fsize > 256 * 1024 * 1024:
                return False
            src_basename = Path(str(row_meta.get('path') or row_meta.get('source') or '')).name
        except Exception:
            src_basename = ''
        qtxt = str(spec.get('text') or '')
        if re.search(
            r'镜像|分区|压缩包|解压|\.zip|\.tar|\.rar|\.7z|里面|内部|其中|哪个文件|表|数据库|删除|恢复|木马|恶意|截图|流量|pcap|内存|密码|口令|'
            r'字符串|flag|内容|字段|列|消息|记录|日志|附件|脚本|webshell|载荷|payload|安装包|证书|公钥|私钥|签名|明文|密文|解密|还原|导出|提取|'
            r'前\s*\d+\s*位|后\s*\d+\s*位|截断|第\s*\d+|合并|拼接|去重|总和|一共|多少个|多选|单选|A\.|A、',
            qtxt, re.I
        ):
            return False
        # Reject if question mentions a different explicit filename than the single authorized file
        mentioned_files = re.findall(r'\b[A-Za-z0-9_-]{2,40}\.(?:txt|csv|json|db|sqlite|log|py|sh|exe|dll|apk|png|jpg|pdf|docx|xlsx|xml|ini|conf|cfg|bin|raw|dmp|evtx|pcap|pcapng|ibd|frm)\b', qtxt, re.I)
        if src_basename and mentioned_files and not any(fn.casefold() == src_basename.casefold() for fn in mentioned_files):
            return False
        kind = spec.get('answer_type') or ''
        hits = []
        if kind == 'sha256' or re.search(r'\bSHA-?256\b', qtxt, re.I):
            hits.append('sha256')
        if re.search(r'\bSHA-?1\b', qtxt, re.I):
            hits.append('sha1')
        if re.search(r'\bMD5\b', qtxt, re.I):
            hits.append('md5')
        if kind == 'size' or re.search(r'文件大小|字节数|字节大小|byte\s*size', qtxt, re.I):
            hits.append('size')
        if len(hits) != 1:
            return False
        metric = hits[0]
        if metric == 'size' and re.search(r'\b(?:KB|KiB|MB|MiB|GB|GiB)\b|千字节|兆字节|行数|字数|字符数|条数', qtxt, re.I):
            return False
        # Positive subject check: ensure question asks about the authorized file itself
        has_file_subject = (
            kind in ('sha256', 'size')
            or bool(re.search(r'该文件|此文件|该检材|此检材|检材文件|原文件|样本文件|本文件|文件本身', qtxt))
            or (bool(src_basename) and src_basename.casefold() in qtxt.casefold())
        )
        if not has_file_subject:
            return False
        fmt_comb = qtxt + ' ' + str(spec.get('output_format') or '')
        want_upper = ('大写' in fmt_comb and '小写' not in fmt_comb)
        stageable = self.content.stageable(mid)
        files_arg = [mid] if stageable else []
        code = (
            "import hashlib, json, os\n"
            "from pathlib import Path\n"
            "mf = json.loads(Path('inputs/manifest.json').read_text(encoding='utf-8'))\n"
            "if mf.get('files'):\n"
            "    target = Path(mf['files'][0]['staged'])\n"
            "else:\n"
            "    target = Path(mf['readonly_files'][0]['original_path'])\n"
            f"metric = {metric!r}\n"
            "if metric == 'size':\n"
            "    val = str(target.stat().st_size)\n"
            "else:\n"
            "    h = hashlib.new(metric)\n"
            "    with target.open('rb') as fh:\n"
            "        for chunk in iter(lambda: fh.read(1024 * 1024), b''):\n"
            "            h.update(chunk)\n"
            f"    val = h.hexdigest().upper() if {want_upper!r} else h.hexdigest().lower()\n"
            "Path('result.json').write_text(json.dumps({'answer': val}, ensure_ascii=False), encoding='utf-8')\n"
        )
        try:
            reader = self._get_reader(q, 'solve')
            directory = self.run_dir / q / 'solve' / str(r['revision'])
            directory.mkdir(parents=True, exist_ok=True)
            card = reader.call('run_python', {'code': code, 'files': files_arg, 'timeout': 60}, directory, allowed=set(scope), qid=q)
            if card.get('status') != 'ok':
                return False
            items = _reason_read_items(card)
            vals = list(_reason_values(spec, card, items))
            if len(vals) != 1:
                return False
            ans = str(vals[0]).strip()
            if _reason_check_format(spec, ans):
                return False
            r['receipts']['solve'].append(card)
            solve_action = {
                'answer': ans,
                'confidence': 0.99,
                'evidence': [card['call_id']],
                'artifact': {},
                'alternatives': [],
                'reason': f'零模型确定性单文件{metric}直算',
            }
            r['solve'] = solve_action
            cand_hash = digest([solve_action, r['receipts']['solve']])
            r['candidate_hash'] = cand_hash
            self.counters['zero_model_direct'] += 1
            self.counters['candidates'] += 1
            self.admitted.add(q)
            if self.counters['first_candidate_s'] is None:
                self.counters['first_candidate_s'] = round(time.monotonic() - self.started, 4)
            if self.verify_mode == 'tiered' and self.mode == 'all':
                dec = dict(status='verified_light', reason='zero_model_direct_l2', conf=0.99,
                           confidence_pct=95, tier='L2', answer=ans)
                r.update(status='verified_light', role='verify', closing=False,
                         candidate_hash=cand_hash, decision=dec, reason='zero_model_direct_l2',
                         verify_tier='fast_l2', _audited_replay_sig=self._replay_sig(r))
                self.counters['tiered_fast_l2'] += 1
                self.active_questions.discard(q)
            elif self.mode == 'solve':
                r.update(status='drafted', role='solve', closing=False, candidate_hash=cand_hash, reason='zero_model_direct')
                self.active_questions.discard(q)
            else:
                r.update(status='drafted', role='verify', closing=False, candidate_hash=cand_hash, reason='zero_model_direct')
            self.save(r, 'zero_model_direct')
            return True
        except Exception:
            return False

    def _finalize_global_closing(self):
        """Promote valid drafted high-confidence tiered candidates via local replay before closing."""
        for rr in self.rows.values():
            if not self.done(rr):
                if (self.verify_mode == 'tiered' and rr.get('status') == 'drafted'
                        and isinstance(rr.get('solve'), dict)
                        and str(rr['solve'].get('answer') or '').strip()):
                    sp = self.specs[rr['qid']]
                    ans = str(rr['solve'].get('answer') or '').strip()
                    s_conf = float(rr['solve'].get('confidence') or 0.0)
                    ev = rr['solve'].get('evidence') if isinstance(rr['solve'].get('evidence'), list) else []
                    cards = {c['call_id']: c for c in (rr.get('receipts') or {}).get('solve') or [] if c.get('status') == 'ok'}
                    vals = set()
                    for cid in ev:
                        if cid in cards:
                            try:
                                items = _reason_read_items(cards[cid])
                                vals.update(_reason_values(sp, cards[cid], items))
                            except Exception:
                                continue
                    val_ok = (len(vals) == 1 and _reason_answers_equivalent(sp, next(iter(vals)), ans))
                    if (sp.get('evidence_mode') == 'free' and not _is_multi_choice_spec(sp)
                            and s_conf >= 0.80 and not rr['solve'].get('alternatives')
                            and not (self.fanout.get(rr['qid'], 0) > 0 and not self.reopen_l2)
                            and ev and all(cid in cards for cid in ev) and val_ok
                            and not _reason_check_format(sp, ans)):
                        try:
                            if self.valid(rr, replay=True):
                                pct = min(89, max(78, int(round(s_conf * 92))))
                                dec = {
                                    'status': 'verified_light',
                                    'reason': 'tiered_closing_replayed_l2',
                                    'conf': round(s_conf, 3),
                                    'confidence_pct': pct,
                                    'tier': 'L2',
                                    'answer': ans,
                                    'source_count': 1,
                                }
                                rr.update(status='verified_light', role='verify', closing=False,
                                          decision=dec, reason='tiered_closing_replayed_l2',
                                          verify_tier='fast_l2',
                                          _audited_replay_sig=self._replay_sig(rr))
                                self.counters['tiered_fast_l2'] += 1
                                self.save(rr, 'tiered_fast_l2')
                                continue
                        except Exception:
                            pass
                self.save(rr, self.checkpoint(rr, 'global_closing'))
        self._closed_early = True

    def _ensure_solve_group(self, r):
        """Form/return a stable same-block solve group of up to self.group_size questions."""
        q = r['qid']
        if r.get('role') != 'solve' or self.group_size <= 1 or not self.block_sessions:
            return [q]
        existing = r.get('_group_qids')
        if isinstance(existing, list) and existing:
            # Keep still-unsolved members plus leader
            return [gq for gq in existing if gq == q or not self.done(self.rows.get(gq, {'status': 'pending'}))]
        if r.get('reopen_count', 0) > 0 or r.get('turn', 0) > 0:
            return [q]
        spec = self.specs.get(q) or {}
        if spec.get('evidence_mode') != 'free':
            return [q]
        rt_info = self.expert_routing.get(q) or {}
        sel = [str(x).lower() for x in (rt_info.get('selected') or [])]
        if sel and sel[0] in ('reverse', 'mem_forensics'):
            return [q]
        rec = self.sessions.binding(q, 'solve') if getattr(self, 'sessions', None) is not None else None
        sb_id = (rec.block_id if rec is not None else None) or self.question_subblock.get(q)
        rb_id = (getattr(rec, 'root_block_id', None) if rec is not None else None) or self.question_root_block.get(q) or sb_id
        if not rb_id:
            return [q]
        pool_qids = list(self.subblocks.get(sb_id) or self.root_blocks.get(rb_id) or [])
        lead_media = tuple(sorted(spec.get('media_ids') or []))
        grp = [q]
        with self._group_lock:
            busy_qids = {job[0] for job in self.running.values()}
            for cand in pool_qids:
                if len(grp) >= self.group_size:
                    break
                if cand == q or cand in self.active_questions or cand in busy_qids:
                    continue
                if cand in self._group_member_owner and self._group_member_owner[cand] != q:
                    continue
                crow = self.rows.get(cand)
                if crow is None or crow.get('status') != 'pending' or crow.get('role') != 'solve':
                    continue
                if crow.get('reopen_count', 0) > 0 or crow.get('solve'):
                    continue
                cspec = self.specs.get(cand) or {}
                if cspec.get('evidence_mode') != 'free':
                    continue
                if tuple(sorted(cspec.get('media_ids') or [])) != lead_media:
                    continue
                cdeps = set(cspec.get('deps') or [])
                if any(self.rows[d]['status'] != 'verified' for d in cdeps) or (cdeps & set(grp)):
                    continue
                crt = self.expert_routing.get(cand) or {}
                csel = [str(x).lower() for x in (crt.get('selected') or [])]
                if csel and csel[0] in ('reverse', 'mem_forensics'):
                    continue
                grp.append(cand)
            if len(grp) > 1:
                for gm in grp[1:]:
                    self._group_member_owner[gm] = q
        r['_group_qids'] = grp
        if len(grp) > 1 and getattr(self, 'sessions', None) is not None:
            self.sessions.scale_group_budget(q, len(grp))
        return grp

    def _release_group_members(self, leader_qid):
        """Release any unsolved group members so they immediately re-enter normal scheduling."""
        with self._group_lock:
            to_del = [gm for gm, owner in self._group_member_owner.items() if owner == leader_qid]
            for gm in to_del:
                self._group_member_owner.pop(gm, None)
        lrow = self.rows.get(leader_qid)
        if isinstance(lrow, dict):
            lrow.pop('_group_qids', None)

    def _accept_group_answers(self, r, action, cards, book):
        """Accept multi-question batch solve submission, dispatching independent per-Q receipts & L2/verify."""
        q_lead = r['qid']
        raw_ans_map = action.get('answers')
        if not isinstance(raw_ans_map, dict) or not raw_ans_map:
            return self.replan(r, 'answers 须为非空 {题号: {answer, confidence, reason}} 字典')
        ev_list = action.get('evidence')
        if not isinstance(ev_list, list) or not ev_list or any(not isinstance(k, str) or k not in cards for k in ev_list):
            if book.get('bad', 0) < 2:
                return self.replan(r, '批量提交的 evidence 须仅引用本轮已成功回执的 call_id')
            raise ValueError('unbound_evidence')
        allowed_qids = set(r.get('_group_qids') or [q_lead])
        allowed_qids.add(q_lead)
        cited_recs = [cards[cid] for cid in ev_list if cid in cards]
        accepted_qids = []
        rejected_notes = []
        for raw_k, raw_v in raw_ans_map.items():
            mq = str(raw_k or '').strip().upper()
            if mq not in allowed_qids or mq not in self.rows or mq not in self.specs:
                continue
            mr = self.rows[mq]
            if self.done(mr) or mr.get('role') != 'solve':
                continue
            mspec = self.specs[mq]
            if isinstance(raw_v, dict):
                ans_val = raw_v.get('answer')
                conf = float(raw_v.get('confidence', action.get('confidence', 0.9)))
                mreason = str(raw_v.get('reason') or action.get('reason') or 'group_batch_solve')
                malts = list(raw_v.get('alternatives') or [])
                mev = raw_v.get('evidence') if isinstance(raw_v.get('evidence'), list) and raw_v.get('evidence') else ev_list
            else:
                ans_val = raw_v
                conf = float(action.get('confidence', 0.9))
                mreason = str(action.get('reason') or 'group_batch_solve')
                malts = []
                mev = ev_list
            if type(ans_val) in (int, float) and not isinstance(ans_val, bool):
                ans_val = str(ans_val)
            ans_str = str(ans_val or '').strip()
            if not ans_str or not (0 <= conf <= 1):
                rejected_notes.append(f'{mq}:答案或置信度无效')
                continue
            fmt_err = self._pre_submit_format_issue(mspec, ans_str)
            if fmt_err and not r.get('_group_fmt_warned'):
                rejected_notes.append(f'{mq}:{fmt_err[:60]}')
                continue
            # Match extracted values from result.json for this specific qid
            vals = set()
            good_cids, text_cids = [], []
            for cid in mev:
                rec = cards.get(cid)
                if rec is None:
                    continue
                try:
                    items = _reason_read_items(rec)
                    rv = set(_reason_values(mspec, rec, items))
                    if rv:
                        vals.update(rv)
                        good_cids.append(cid)
                    if rec.get('tool') in ('run_python', 'run_command'):
                        raw_doc = json.loads(Path(rec['raw_ref']).read_text(encoding='utf-8'))
                        if raw_doc.get('result_origin') not in ('result.json', 'stdout-json'):
                            text_cids.append(cid)
                except Exception:
                    pass
            if not vals or not all(_reason_answers_equivalent(mspec, v, ans_str) for v in vals):
                rejected_notes.append(f'{mq}:result.json缺少或与"{ans_str[:24]}"不符')
                continue
            clean_ev = [cid for cid in mev if cid in good_cids] if (text_cids and good_cids) else [cid for cid in mev if cid in cards]
            if not clean_ev:
                rejected_notes.append(f'{mq}:缺少有效回执')
                continue
            # Attach authenticated receipts to member row (non-leader gets shallow copy of cited receipts)
            if mq != q_lead:
                exist_cids = {c.get('call_id') for c in (mr.get('receipts') or {}).get('solve') or []}
                for cid in clean_ev:
                    if cid not in exist_cids:
                        mr['receipts']['solve'].append(dict(cards[cid]))
            m_action = {
                'answer': ans_str,
                'confidence': conf,
                'evidence': clean_ev,
                'artifact': {},
                'alternatives': malts,
                'reason': mreason,
            }
            mr['solve'] = m_action
            mr.update(turn=0, attempt=0, reason='')
            mr.pop('_solve_backup', None)
            mr.pop('reopen_hint', None)
            mr.pop('reopen_brief', None)
            mr.pop('deferred', None)
            mr['_solve_tokens_at_submit'] = int(self.q_tokens.get(mq, 0))
            self.counters['candidates'] += 1
            self.counters['group_batch_solved'] += 1
            self.admitted.add(mq)
            cand_hash = digest([m_action, mr['receipts']['solve']])
            mr['candidate_hash'] = cand_hash
            if self.counters['first_candidate_s'] is None:
                self.counters['first_candidate_s'] = round(time.monotonic() - self.started, 4)
            if self.verify_mode == 'tiered' and self.mode == 'all':
                fast_dec = self._can_tiered_fast_l2(mr)
                if fast_dec is not None:
                    self.counters['tiered_fast_l2'] += 1
                    mr.update(status='verified_light', role='verify', closing=False,
                              candidate_hash=cand_hash, decision=fast_dec,
                              reason=fast_dec['reason'], verify_tier='fast_l2')
                    self.active_questions.discard(mq)
                elif mspec.get('evidence_mode') == 'free' and (conf < 0.65 or bool(malts)):
                    skip_reason = 'solve_alternatives_skip_verify' if malts else 'solve_low_confidence_skip_verify'
                    mr.update(status='insufficient', role='solve', closing=False,
                              candidate_hash=cand_hash, verify_tier='skip_low_conf', reason=skip_reason)
                    self.active_questions.discard(mq)
                else:
                    mr.update(status='drafted', role='verify', closing=False, candidate_hash=cand_hash)
                    if self.resolved_schedule == 'solve_first' or self.harvestfile.exists():
                        self.active_questions.discard(mq)
            else:
                mr.update(status='drafted', role='verify', closing=False, candidate_hash=cand_hash)
                if self.resolved_schedule == 'solve_first' or self.harvestfile.exists():
                    self.active_questions.discard(mq)
            if mq != q_lead:
                self.save(mr, 'group_batch_solved')
            accepted_qids.append(mq)
        if not accepted_qids:
            r['_group_fmt_warned'] = True
            return self.replan(r, '批量提交未通过校验: ' + '; '.join(rejected_notes[:4])[:220])
        book['fmt_nudge'] = 0; book['closing_nudge'] = 0; book['param_bad'] = 0; book['unknown_tool_bad'] = 0
        r.pop('_fmt_grace', None); r.pop('_group_fmt_warned', None)
        if q_lead in accepted_qids:
            self._release_group_members(q_lead)
            return 'tiered_fast_l2' if r.get('status') == 'verified_light' else 'group_batch_solved'
        # Partial batch submit: non-leader members accepted, keep leader alive (or release remaining)
        remaining_grp = [gq for gq in (r.get('_group_qids') or [q_lead]) if gq == q_lead or not self.done(self.rows.get(gq, {'status': 'pending'}))]
        r['_group_qids'] = remaining_grp
        with self._group_lock:
            for gm in list(self._group_member_owner):
                if self._group_member_owner.get(gm) == q_lead and gm not in remaining_grp:
                    self._group_member_owner.pop(gm, None)
        book['feedback'] = f'已收录同组题 {accepted_qids}；请继续提交剩余题 {remaining_grp}' + (f'（未通过项: {"; ".join(rejected_notes[:2])}）' if rejected_notes else '')
        r.update(next_call=None, attempt=0)
        return 'replan'

    def checkpoint(self,r,reason='budget_exhausted_checkpointed'):
        if r.get('role') == 'solve':
            self._release_group_members(r['qid'])
        if r.get('_light_backup'):
            self._restore_light_backup(r, f'checkpoint:{reason}')
            return 'verified_light'
        if r.get('role') == 'verify' and reason == 'budget_exhausted_checkpointed' and r.get('solve'):
            dec = self._can_promote_verify_light(r)
            if dec is not None:
                r.update(status='verified_light', decision=dec, reason=dec['reason'],
                         checkpoint=False, closing=False, next_call=None)
                return 'verified_light'
        if r.get('role') == 'solve' and not r.get('solve'):
            self._harvest_partial_clues_to_shared_facts(r, note=f'checkpoint:{reason}')
            self._record_block_pitfall(r, f'同板块前题触发 {reason}')
            if (reason == 'budget_exhausted_checkpointed' and self.fast_sweep_tools > 0
                    and self.reopen_limit > 0 and r.get('reopen_count', 0) == 0):
                reason = 'pass1_deferred_hard'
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
                    '（{"answer":"...","evidence":[已有call_id],"confidence":0.6,"alternatives":[]}）。'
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
        if role == 'solve' and isinstance(action.get('answers'), dict) and action['answers'] and not str(action.get('answer') or '').strip():
            cards = {c['call_id']: c for c in r['receipts'][role] if c.get('status') == 'ok'}
            return self._accept_group_answers(r, action, cards, book)
        if not str(action.get('answer') or '').strip() or not isinstance(action.get('evidence'),list):
            return self.checkpoint(r) if r.get('closing') else self.replan(r,'缺答案或回执引用')
        cards = {c['call_id']:c for c in r['receipts'][role] if c.get('status')=='ok'}
        if not action['evidence'] or any(not isinstance(k,str) or k not in cards for k in action['evidence']):
            if r.get('closing'):
                if self._restore_light_backup(r, 'closing_without_evidence'):
                    return 'verified_light'
                self._restore_solve_backup(r, 'closing_without_evidence')
                r.update(status='insufficient',gap='no_progress',reason='closing_without_evidence')
                return 'insufficient'
            if book.get('bad', 0) < 2:
                return self.replan(r, 'evidence 含不存在或未成功的 call_id，请仅引用本轮已成功回执的 call_id')
            raise ValueError('unbound_evidence')
        confidence = float(action.get('confidence', 0.6))
        if not 0 <= confidence <= 1:
            raise ValueError('invalid_confidence')
        if type(action.get('answer')) in (int, float) and not isinstance(action.get('answer'), bool):
            action['answer'] = str(action['answer'])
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
                except Exception:
                    pass
            if not vals:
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
                    # Calibrated Tier-C targeted verification: for mid-confidence (0.65..0.79)
                    # single-answer solves with time remaining, route to blind targeted review
                    # (high-confidence independent verify >= 0.85 promotes to L2 verified_light).
                    rem_s = self.end - time.monotonic()
                    if (0.65 <= confidence < 0.80 and not action.get('alternatives')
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
            mids={c['media_id'] for cards in r['receipts'].values() for c in cards if c['status']=='ok'}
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

    def is_reopenable(self, r):
        if self.reopen_limit <= 0:
            return False
        if r.get('reopen_count', 0) >= self.reopen_limit:
            return False
        q = r['qid']
        if self.max_question_tokens > 0 and self.q_tokens.get(q, 0) >= self.max_question_tokens:
            return False
        reason = str(r.get('reason') or '')
        if r['status'] == 'failed':
            if reason not in ('pi_error', 'timeout', 'rate_limited'):
                return False
        elif r['status'] not in ('conflict', 'insufficient', 'blocked', 'verified_light'):
            return False
        if r['status'] == 'verified_light' and not self.reopen_l2:
            return False
        if reason in ('evaluation_scope_excluded', 'waiting_capability', 'waiting_evidence'):
            return False
        if reason.startswith('上游事实未验证'):
            return False
        # ROI gating: skip reopening empty-answer abstained_no_progress questions that already burned >=1.5M tokens.
        if (r['status'] == 'insufficient' and reason == 'abstained_no_progress'
                and not str((r.get('solve') or {}).get('answer') or '').strip()
                and self.q_tokens.get(q, 0) >= 1_500_000):
            return False
        return True

    def _reopen_hint_for(self, prev_status, prev_reason):
        rlow = str(prev_reason or '').lower()
        if 'stale_evidence' in rlow:
            return '上轮候选因重放不一致(stale_evidence)未通过复核，请确保脚本确定性输出 result.json，勿依赖临时路径或时间。'
        if prev_status == 'conflict':
            return '上轮求解与独立验证出现分歧(conflict)，请重新核实原始检材关键字段、编码及题目答案格式要求。'
        if 'budget' in rlow:
            return '上轮预算耗尽中断，请直奔最关键检材路径，减少探索步数并尽快写入 result.json 提交。'
        if 'low' in rlow or 'conf' in rlow:
            return '上轮置信度不足，请补充直接原始证据并确认唯一答案后再提交。'
        return f'上轮状态为 {prev_status}（{prev_reason or "未收敛"}），请换路径核实原始检材并写入 result.json 提交。'

    def _build_reopen_brief(self, r, prev_status, prev_reason):
        """Deterministically compress round-1 solve exploration into a <=1.2KB handoff card for reopened solve ONLY."""
        visited = self._verify_source_hints(r)
        visited.pop('note', None)
        dead_ends = []
        for card in (r.get('receipts') or {}).get('solve') or []:
            if not isinstance(card, dict):
                continue
            if card.get('status') in ('empty', 'error', 'timeout'):
                loc = str(card.get('locator') or (card.get('args') or {}).get('path') or card.get('media_id') or '')[:80]
                sm = str(card.get('summary') or '')[:100]
                dead_ends.append({'tool': card.get('tool'), 'status': card.get('status'), 'locator': loc, 'note': sm})
                if len(dead_ends) >= 5:
                    break
        prev_ans = str((r.get('solve') or {}).get('answer') or '').strip()
        brief = {
            'prev_status': prev_status,
            'prev_reason': str(prev_reason or '')[:120],
            'guidance': self._reopen_hint_for(prev_status, prev_reason),
            'visited_paths': visited,
            'dead_ends': dead_ends,
            'note': '以下为上轮探索的确定性压缩简报（仅提供给求解参考，不可直接复用旧 call_id；请独立核验并重新写 result.json）。',
        }
        if prev_ans:
            brief['prev_solve_answer'] = prev_ans[:120]
        return brief

    def reopen_row(self, r):
        q = r['qid']
        prev_status = r['status']
        prev_reason = str(r.get('reason') or '')
        hist = r.setdefault('reopen_history', [])
        hist.append({
            'attempt': r.get('reopen_count', 0) + 1,
            'status': prev_status,
            'reason': prev_reason,
            'solve_answer': (r.get('solve') or {}).get('answer'),
            'verify_answer': (r.get('verify') or {}).get('answer'),
        })
        r['reopen_count'] = r.get('reopen_count', 0) + 1
        r['version'] = r.get('version', 0) + 1
        self.counters['reopens'] += 1
        self.costs[q] = max(0.0, self.costs.get(q, 0.0) - self.floor)
        if prev_status in ('blocked', 'verified_light') and r.get('solve') and r.get('candidate_hash'):
            if prev_status == 'verified_light':
                r['_light_backup'] = {
                    'verify': dict(r.get('verify') or {}),
                    'receipts_verify': list((r.get('receipts') or {}).get('verify') or []),
                    'decision': dict(r.get('decision') or {}),
                    'reason': prev_reason,
                }
            r.update(status='drafted', role='verify', verify={}, next_call=None,
                     turn=0, attempt=0, reason='', closing=False)
            r.pop('audit_pending', None)
            r.pop('deferred', None)
            r.pop('checkpoint', None)
            r.pop('decision', None)
            r.pop('gap', None)
            r.pop('verify_tier', None)
            r['receipts']['verify'] = []
            r.get('ledgers', {}).pop('verify', None)
            if getattr(self, 'sessions', None) is not None:
                self.sessions.reset_for_reopen(q, roles=('verify',), reason='reopen_verify',
                                               budget_scale=self.reopen_budget_scale)
        else:
            prev_solve = r.get('solve') or {}
            if isinstance(prev_solve, dict) and str(prev_solve.get('answer') or '').strip():
                r['_solve_backup'] = {
                    'solve': dict(prev_solve),
                    'receipts_solve': list((r.get('receipts') or {}).get('solve') or []),
                    'candidate_hash': r.get('candidate_hash'),
                    'prev_status': prev_status,
                    'prev_reason': prev_reason,
                }
            reopen_brief = self._build_reopen_brief(r, prev_status, prev_reason)
            r.update(status='pending', role='solve', solve={}, verify={},
                     receipts={'solve': [], 'verify': []}, next_call=None,
                     turn=0, attempt=0, reason='', closing=False,
                     reopen_hint=self._reopen_hint_for(prev_status, prev_reason),
                     reopen_brief=reopen_brief)
            for k in ('audit_pending', 'deferred', 'checkpoint', 'decision', 'candidate_hash', 'gap', 'ready', 'verify_tier'):
                r.pop(k, None)
            r['ledgers'] = {}
            if getattr(self, 'sessions', None) is not None:
                if prev_reason == 'pass1_deferred_hard':
                    self.sessions.reset_for_reopen(q, roles=('solve', 'verify'), fallback_expert=None,
                                                   reason='reopen_deferred_hard', budget_scale=1.0)
                else:
                    self.sessions.reset_for_reopen(q, roles=('solve', 'verify'), fallback_expert='open_ended',
                                                   reason='reopen_full', budget_scale=self.reopen_budget_scale)
        policy.ledger(r)
        self.save(r, 'reopen')

    def _record_dynamic_split_event(self, kind, **info):
        """Append one lightweight observability record to run_dir/dynamic-splits.jsonl."""
        try:
            payload = dict(ts=round(time.time(), 3), kind=str(kind), **info)
            path = self.run_dir / 'dynamic-splits.jsonl'
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('a', encoding='utf-8') as fh:
                fh.write(json.dumps(payload, ensure_ascii=False) + '\n')
        except Exception:
            pass

    def _maybe_dynamic_split_blocks(self, busy, solve_only_phase):
        """Runtime dynamic block splitting (Events C & B) on natural root blocks.

        Order & invariants (shared by both online and local modes):
        - Event C (Post-Recon Work-Stealing) runs FIRST whenever all natural root blocks
          have started and idle solve capacity exists: steals trailing waiting siblings
          from a recon_ready sub-block into a new dynamic sub-block (rb#D*) sharing the
          SAME natural-block scratch/ directory, without disturbing the active warm handle.
        - Event B (True Straggler Detach) runs SECOND as a safety valve ONLY if idle
          capacity still remains and an active solve question is genuinely long-running
          (turns/elapsed threshold — never raw context token count!), bounded by remaining
          idle slots so it never over-detaches or starves Event C.
        """
        if not (self.block_sessions and getattr(self, 'sessions', None) is not None and self.workers > 1):
            return
        if self.block_max_questions > 0:
            # Explicit static cap mode (e.g. legacy callers/unit tests) keeps fixed sub-blocks.
            return
        # 1. Refresh recon_ready status per natural root block.
        for rb, qids in self.root_blocks.items():
            if rb in self.block_recon_ready:
                continue
            for q in qids:
                rr = self.rows.get(q)
                if rr is None:
                    continue
                if rr.get('solve') or rr.get('status') in ('drafted', 'verified', 'verified_light', 'conflict', 'insufficient'):
                    self.block_recon_ready.add(rb)
                    break
                ok_tools = sum(1 for c in (rr.get('receipts') or {}).get('solve') or [] if c.get('status') == 'ok')
                if ok_tools >= 2 and self._shared_scratch_files(q, 'solve', limit=1):
                    self.block_recon_ready.add(rb)
                    break

        # Align solve_target with actual solve window/worker capacity (do not cap below
        # question_window just because model_slots is 1 lower for tool I/O overlap).
        solve_target = self.workers
        if self.question_window > 0:
            solve_target = min(solve_target, self.question_window)
        elif self.models:
            solve_target = min(solve_target, self.models)
        if self.sessions.session_slots > 0:
            s_cap, _ = self.sessions._role_limits()
            if s_cap is not None:
                solve_target = min(solve_target, s_cap)

        def _waiting_siblings(sb_id, exclude_q=None):
            out = []
            for sq in self.subblocks.get(sb_id) or []:
                if sq == exclude_q:
                    continue
                rr = self.rows.get(sq)
                rec = self.sessions.binding(sq, 'solve')
                if (rr is not None and not self.done(rr) and rr.get('role') == 'solve'
                        and rr.get('status') == 'pending' and rec is not None
                        and not rec.active and rec.prompts_sent == 0 and rec.state == 'idle'
                        and not any(self.rows[d]['status'] != 'verified' for d in self.specs[sq]['deps'])):
                    out.append(sq)
            return out

        def _idle_solve_slots():
            active_cnt = sum(1 for rec in self.sessions.records.values() if rec.active and rec.role == 'solve')
            unlaunched = sum(
                1 for sb_id, members in self.subblocks.items()
                if members and _waiting_siblings(sb_id)
                and not any(rec.active and rec.role == 'solve' and rec.block_id == sb_id
                            for rec in self.sessions.records.values())
            )
            return max(0, solve_target - active_cnt - unlaunched)

        idle_slots = _idle_solve_slots()
        if idle_slots <= 0:
            return

        # Never steal/split slots away from an untouched natural root block that hasn't started yet!
        unstarted_runnable_root = False
        for rb, qids in self.root_blocks.items():
            has_started = any(
                (rec := self.sessions.binding(q, 'solve')) is not None and (rec.active or rec.prompts_sent > 0)
                for q in qids
            )
            has_runnable = any(
                (rr := self.rows.get(q)) is not None and not self.done(rr) and rr.get('role') == 'solve'
                and not (solve_only_phase and rr['status'] == 'drafted')
                and not any(self.rows[d]['status'] != 'verified' for d in self.specs[q]['deps'])
                for q in qids
            )
            if has_runnable and not has_started:
                unstarted_runnable_root = True
                break

        # 2. Event C FIRST: Post-Recon Work-Stealing into stable dynamic sub-blocks (rb#D*)
        #    while preserving every existing active warm handle untouched.
        if not unstarted_runnable_root:
            max_handles_per_root = max(2, min(solve_target, 4 if self.model_mode == 'local' else 5))
            while idle_slots > 0:
                best_choice = None
                for sb_id, members in list(self.subblocks.items()):
                    if not members:
                        continue
                    rb = self.question_root_block.get(members[0]) or sb_id.split('#', 1)[0]
                    if rb not in self.block_recon_ready:
                        continue
                    waiting = _waiting_siblings(sb_id)
                    if not waiting:
                        continue
                    sb_busy = any(
                        rec.active and rec.role == 'solve' and rec.block_id == sb_id
                        for rec in self.sessions.records.values()
                    )
                    if not sb_busy and len(waiting) < 2:
                        continue
                    steal_pool = waiting[1:] if (sb_busy and len(waiting) >= 2) else (waiting if sb_busy else waiting[1:])
                    if not steal_pool:
                        continue
                    rb_total_live_sbs = sum(
                        1 for s_id, mems in self.subblocks.items()
                        if mems and (self.question_root_block.get(mems[0]) or s_id.split('#', 1)[0]) == rb
                        and (any(rec.active and rec.role == 'solve' and rec.block_id == s_id
                                 for rec in self.sessions.records.values())
                             or bool(_waiting_siblings(s_id)))
                    )
                    if rb_total_live_sbs >= max_handles_per_root:
                        continue
                    cand = (len(steal_pool), -rb_total_live_sbs, sb_id, rb, steal_pool)
                    if best_choice is None or cand[:2] > best_choice[:2]:
                        best_choice = cand
                if best_choice is None:
                    break
                _, _, sb_id, rb, steal_pool = best_choice
                take_n = max(1, math.ceil(len(steal_pool) / (idle_slots + 1)))
                # Steal from the tail so both original and dynamic sub-blocks keep contiguous question locality.
                chosen = steal_pool[-take_n:]
                seq = self._dynamic_subblock_seq.get(rb, 1) + 1
                self._dynamic_subblock_seq[rb] = seq
                new_sb = f'{rb}#D{seq}'
                moved = self.sessions.steal_to_new_subblock(chosen, new_sb)
                if not moved:
                    break
                moved_set = set(moved)
                self.subblocks[sb_id] = [q for q in self.subblocks[sb_id] if q not in moved_set]
                self.subblocks[new_sb] = list(moved)
                for q in moved:
                    self.question_subblock[q] = new_sb
                self.counters['work_steals'] += 1
                self.counters['dynamic_splits'] += 1
                self._record_dynamic_split_event(
                    'work_steal', root_block=rb, from_subblock=sb_id, to_subblock=new_sb,
                    moved=list(moved), remaining_in_source=len(self.subblocks[sb_id]),
                )
                idle_slots -= 1

        # 3. Event B SECOND (safety valve): ONLY if idle solve slots still remain (e.g. a block
        #    is not yet recon_ready because its scout question is genuinely stuck), detach at most
        #    idle_slots true stragglers without ever triggering on raw context token count.
        if idle_slots <= 0:
            return
        straggler_turns = 14 if self.model_mode == 'online' else 12
        straggler_s = 180.0 if self.model_mode == 'online' else 300.0
        min_turns_for_time = 6
        active_solve_recs = [
            rec for rec in self.sessions.records.values()
            if rec.active and rec.role == 'solve' and rec.block_id
        ]
        # Prefer detaching the longest-running true straggler first.
        active_solve_recs.sort(key=lambda r: (r.elapsed_s, r.model_turns), reverse=True)
        for rec in active_solve_recs:
            if idle_slots <= 0:
                break
            if rec.qid in busy:
                continue
            sb_id = rec.block_id
            if not sb_id:
                continue
            waiting = _waiting_siblings(sb_id, exclude_q=rec.qid)
            if not waiting:
                continue
            by_turns = rec.model_turns >= straggler_turns
            by_elapsed = rec.elapsed_s >= straggler_s and rec.model_turns >= min_turns_for_time
            if not (by_turns or by_elapsed):
                continue
            if self.sessions.detach_straggler(rec.qid):
                if sb_id in self.subblocks and rec.qid in self.subblocks[sb_id]:
                    self.subblocks[sb_id] = [x for x in self.subblocks[sb_id] if x != rec.qid]
                self.question_subblock.pop(rec.qid, None)
                rb = getattr(rec, 'root_block_id', None) or self.question_root_block.get(rec.qid)
                if rb:
                    self.block_recon_ready.add(rb)
                self.counters['straggler_detaches'] += 1
                self.counters['dynamic_splits'] += 1
                self._record_dynamic_split_event(
                    'straggler_detach', qid=rec.qid, root_block=rb, from_subblock=sb_id,
                    turns=rec.model_turns, elapsed_s=round(rec.elapsed_s, 1),
                    reason='turns' if by_turns else 'elapsed', waiting_siblings=len(waiting),
                )
                idle_slots -= 1

    def schedule(self, executor):
        busy={job[0] for job in self.running.values()}
        eligible=[]; now=time.monotonic()
        if getattr(self,'sessions',None) is not None:
            self.sessions.sync_with_rows(self.rows)
            try:
                self.sessions.reap_idle({job[0] for job in self.running.values()})
            except Exception:
                pass
        global_closing=(self.budget>=600 and (
            self.end-time.monotonic()<=min(300.0, self.budget*.1)
            or (self.cost_budget-self.counters['cost'])<=self.cost_budget*.1))
        # Cascade failed/non-verified terminal dependencies BEFORE solve_first /
        # question_window / reopen checks so dependent questions never deadlock the loop.
        for q_dep in self.order:
            r_dep = self.rows.get(q_dep)
            if r_dep is None or q_dep in busy or self.done(r_dep):
                continue
            unmet_dep = [self.rows[d] for d in self.specs[q_dep]['deps'] if self.rows[d]['status'] != 'verified']
            if unmet_dep and any(self.done(d) for d in unmet_dep):
                # Only block permanently once no unmet terminal dep can still be reopened.
                if not any(self.done(d) and self.is_reopenable(d) for d in unmet_dep):
                    r_dep.update(status='blocked', reason='上游事实未验证: ' + ','.join(d['qid'] for d in unmet_dep))
                    self.save(r_dep, 'blocked')
        solve_only_phase = False
        harvest_active = self.harvestfile.exists()
        if harvest_active:
            # Re-admit empty-answer blocked/insufficient questions once so every dispatchable question gets a shot at a best-effort answer.
            for qh in self.order:
                rh = self.rows.get(qh)
                if rh is None or not self.specs[qh].get('dispatch', True):
                    continue
                if rh.get('_harvest_retried') or str((rh.get('solve') or {}).get('answer') or '').strip():
                    continue
                hreason = str(rh.get('reason') or '')
                if rh['status'] in ('blocked', 'insufficient') and hreason not in ('evaluation_scope_excluded', 'waiting_capability', 'waiting_evidence') and not hreason.startswith('上游事实未验证'):
                    if not any(self.rows[d]['status'] != 'verified' for d in self.specs[qh]['deps']):
                        rh['_harvest_retried'] = True
                        self.costs[qh] = max(0.0, self.costs.get(qh, 0.0) - self.floor * 0.5)
                        rh.update(status='pending', role='solve', next_call=None, turn=0, attempt=0,
                                  reason='', closing=False,
                                  reopen_hint='立即收尾保底模式：请尽快提取核心证据并提交当前最优候选答案。')
                        for k_pop in ('checkpoint', 'deferred', 'gap', 'ready', 'audit_pending'):
                            rh.pop(k_pop, None)
                        rh.get('ledgers', {}).pop('solve', None)
                        policy.ledger(rh)
                        if getattr(self, 'sessions', None) is not None:
                            self.sessions.reset_for_reopen(qh, roles=('solve',), fallback_expert='open_ended',
                                                           reason='harvest_retry', budget_scale=0.5)
                        self.save(rh, 'harvest_retry')
            unanswered = [
                rr for qh, rr in self.rows.items()
                if self.specs[qh].get('dispatch', True)
                and not self.done(rr)
                and rr['status'] in ('pending', 'solving')
                and not str((rr.get('solve') or {}).get('answer') or '').strip()
                and not any(self.rows[d]['status'] != 'verified' for d in self.specs[qh]['deps'])
            ]
            if unanswered:
                solve_only_phase = True
                self.schedule_phase = 'harvest_answers'
                for rr in unanswered:
                    if rr['qid'] not in busy and rr['status'] == 'solving' and not rr.get('closing'):
                        ok_cnt = sum(1 for c in (rr.get('receipts') or {}).get('solve') or [] if c.get('status') == 'ok')
                        if rr.get('turn', 0) >= 3 or ok_cnt >= 2:
                            rr['closing'] = True
            else:
                try:
                    self.harvestfile.unlink()
                except OSError:
                    pass
                harvest_active = False

        if not harvest_active:
            if self.resolved_schedule == 'solve_first' and self.mode == 'all':
                # Only count runnable/active solve work so a dependency-blocked pending question
                # never prevents its upstream dependency from entering verify_sweep.
                has_unsolved = any(
                    rr['status'] == 'solving' or (
                        rr['status'] == 'pending'
                        and not any(self.rows[d]['status'] != 'verified' for d in self.specs[qu]['deps'])
                    )
                    for qu, rr in self.rows.items() if not self.done(rr)
                )
                verify_reserve_ratio = (0.08 if (self.verify_mode == 'tiered' and self.model_mode == 'local')
                                        else (0.15 if self.verify_mode == 'tiered' else 0.35))
                verify_reserve_hit = (self.budget >= 600 and (self.end - time.monotonic()) <= self.budget * verify_reserve_ratio)
                if has_unsolved and not verify_reserve_hit:
                    solve_only_phase = True
                    self.schedule_phase = 'solve_sweep'
                elif any(rr['status'] in ('drafted', 'verifying') or rr.get('audit_pending') for rr in self.rows.values() if not self.done(rr)):
                    self.schedule_phase = 'verify_sweep'
                else:
                    self.schedule_phase = 'reopen_sweep' if self.reopen_limit > 0 else 'verify_sweep'
            else:
                self.schedule_phase = 'pipelined'

        # Tier-2 Reopen Pool: only when no Tier-1 (pending/drafted) un-admitted
        # work remains and concurrency slots are genuinely free.
        if self.reopen_limit > 0 and not global_closing and not solve_only_phase:
            win_cap = self.question_window if self.question_window > 0 else self.workers
            active_tier1 = [q for q, rr in self.rows.items()
                            if not self.done(rr) and q not in self.active_questions]
            cur_in_flight = len(self.active_questions) if self.question_window > 0 else len(busy)
            if not active_tier1 and cur_in_flight < win_cap:
                reopen_cands = [
                    rr for q in self.order
                    if (rr := self.rows.get(q)) is not None and self.is_reopenable(rr)
                    and not any(self.rows[d]['status'] != 'verified' for d in self.specs[q]['deps'])
                ]
                def _reopen_rank(rr):
                    st = rr['status']
                    rsn = str(rr.get('reason') or '')
                    if st == 'blocked' and (rr.get('solve') or rsn in ('pass1_deferred_hard', 'closing_timeout', 'budget_exhausted_checkpointed')):
                        tier = 0
                    elif st == 'insufficient':
                        tier = 1
                    elif st == 'conflict':
                        tier = 2
                    elif st == 'verified_light':
                        tier = 4
                    else:
                        tier = 3
                    return (tier, rr.get('reopen_count', 0), -float(self.specs[rr['qid']].get('score', 1)))
                reopen_cands.sort(key=_reopen_rank)
                slots_free = max(0, win_cap - cur_in_flight)
                for rr in reopen_cands[:slots_free]:
                    self.reopen_row(rr)
                    self.schedule_phase = 'reopen_sweep'

        if not global_closing:
            self._maybe_dynamic_split_blocks(busy, solve_only_phase)

        if self.question_window>0:
            for q in list(self.active_questions):
                rr=self.rows.get(q)
                if rr is None or self.done(rr) or (solve_only_phase and rr['status'] == 'drafted'):
                    self.active_questions.discard(q)
            # Evict any unstarted pending solve question whose shared sub-block handle is
            # already held by another active sibling so it never clogs question_window slots.
            if self.block_sessions and getattr(self, 'sessions', None) is not None:
                held_solve_sbs = {
                    rec.block_id for rec in self.sessions.records.values()
                    if rec.active and rec.role == 'solve' and rec.attempt == 0 and rec.block_id
                }
                for q in list(self.active_questions):
                    if q in busy:
                        continue
                    rr = self.rows.get(q)
                    rec = self.sessions.binding(q, 'solve')
                    if (rr is not None and rr.get('role') == 'solve' and rr.get('status') == 'pending'
                            and rec is not None and not rec.active and rec.attempt == 0
                            and rec.block_id and rec.block_id in held_solve_sbs):
                        self.active_questions.discard(q)
            if not global_closing and len(self.active_questions)<self.question_window:
                if self.question_window==1:
                    cands1 = [
                        q for q in self.order
                        if q not in self.active_questions
                        and (rr := self.rows.get(q)) is not None and not self.done(rr)
                        and not (solve_only_phase and rr['status'] == 'drafted')
                        and not any(self.rows[d]['status'] != 'verified' for d in self.specs[q]['deps'])
                    ]
                    if cands1:
                        order_idx1 = {q: i for i, q in enumerate(self.order)}
                        best1 = min(cands1, key=lambda q: (
                            -self._verify_yield_rank(self.rows[q]) if self.rows[q].get('role') == 'verify' else 0,
                            order_idx1[q],
                        ))
                        self.active_questions.add(best1)
                else:
                    order_idx={q:i for i,q in enumerate(self.order)}
                    gmap=(self.question_subblock if self.block_sessions and self.question_subblock
                          else getattr(self,'question_group',{}))
                    hmap=getattr(self,'question_heavy',{})
                    warm_blocks=set()
                    if self.block_sessions and getattr(self,'sessions',None) is not None:
                        with self.sessions._lock:
                            handle_keys = list(getattr(self.sessions,'_handles',{}))
                        for hkey in handle_keys:
                            if isinstance(hkey,str) and hkey.startswith('blk:'):
                                warm_blocks.add(hkey[4:])
                    active_by_group={}
                    active_solve_sbs=set()
                    for aq in self.active_questions:
                        gk=gmap.get(aq,'')
                        active_by_group[gk]=active_by_group.get(gk,0)+1
                        if self.block_sessions and (ar := self.rows.get(aq)) is not None and ar.get('role') == 'solve':
                            arec = self.sessions.binding(aq, 'solve') if getattr(self, 'sessions', None) is not None else None
                            asb = arec.block_id if (arec is not None and arec.attempt == 0) else (gmap.get(aq) if arec is None else None)
                            if asb:
                                active_solve_sbs.add(asb)
                    def _cand_solve_sb(cq):
                        if not self.block_sessions or self.rows[cq].get('role') != 'solve':
                            return None
                        crec = self.sessions.binding(cq, 'solve') if getattr(self, 'sessions', None) is not None else None
                        if crec is not None:
                            return crec.block_id if crec.attempt == 0 else None
                        return gmap.get(cq)
                    with self._group_lock:
                        claimed_members = set(self._group_member_owner.keys())
                    candidates=[q for q in self.order
                                if q not in self.active_questions
                                and q not in claimed_members
                                and (rr:=self.rows.get(q)) is not None and not self.done(rr)
                                and not (solve_only_phase and rr['status'] == 'drafted')
                                and not any(self.rows[d]['status']!='verified' for d in self.specs[q]['deps'])]
                    while len(self.active_questions)<self.question_window and candidates:
                        # In block_sessions mode, never admit a 2nd solve question from a sub-block
                        # that already occupies a window slot (it would block on sessions.acquire()
                        # and starve dynamically stolen sub-blocks from entering active_questions).
                        admissible = [
                            q for q in candidates
                            if (csb := _cand_solve_sb(q)) is None or csb not in active_solve_sbs
                        ]
                        if not admissible:
                            break
                        best=min(admissible, key=lambda q:(
                            -self._verify_yield_rank(self.rows[q]) if self.rows[q].get('role') == 'verify' else 0,
                            active_by_group.get(gmap.get(q,''),0),
                            0 if (gmap.get(q,'') in warm_blocks and active_by_group.get(gmap.get(q,''),0)==0) else 1,
                            hmap.get(q,0),
                            order_idx[q],
                        ))
                        self.active_questions.add(best)
                        gk=gmap.get(best,'')
                        active_by_group[gk]=active_by_group.get(gk,0)+1
                        bsb = _cand_solve_sb(best)
                        if bsb:
                            active_solve_sbs.add(bsb)
                        candidates.remove(best)
            elif global_closing and not self.active_questions and not self.running:
                self._finalize_global_closing()
                return
        if self.question_window <= 0 and global_closing and not self.running:
            self._finalize_global_closing()
            return
        for q,r in self.rows.items():
            if q in busy or self.done(r) or time.time()<r.get('ready',0): continue
            if self.question_window>0 and q not in self.active_questions: continue
            if solve_only_phase and r['role'] == 'verify' and not r.get('audit_pending'): continue
            spec=self.specs[q]
            unmet=[self.rows[d] for d in spec['deps'] if self.rows[d]['status']!='verified']
            if unmet:
                if any(self.done(d) for d in unmet):
                    r.update(status='blocked',reason='上游事实未验证: '+','.join(d['qid'] for d in unmet))
                    self.save(r,'blocked')
                continue
            if r['role'] == 'solve' and r['status'] == 'pending' and not r.get('next_call') and not r.get('audit_pending'):
                if self._try_zero_model_direct(r):
                    continue
            kind='audit' if r.get('audit_pending') else ('tool' if r['next_call'] else 'model')
            queued=self.queued.setdefault(q,now)
            price,mib=self.step_cost(r,kind)
            conf=float(r['solve'].get('confidence',.6))
            book=policy.ledger(r)
            score=priority(spec,conf,self.fanout[q],max(.2,price+self.estimate.get(kind,0)))
            score*=(1+sum(x['gain'] for x in book['signals'])/6)/(1+book['switches'])
            v_yield = self._verify_yield_rank(r) if r['role'] == 'verify' else 0
            eligible.append((kind=='audit',kind=='tool',q not in self.admitted,self.costs[q]<self.floor,
                             r['role']=='verify',v_yield,score+(now-queued)/10,-queued,q,kind,price,mib))
        if not eligible or self.cancelled(): return
        disk_low = self.reserve_mb and shutil.disk_usage(self.root).free < self.reserve_mb*1024**2
        unavailable=set()
        for *_,q,kind,price,mib in sorted(eligible,reverse=True):
            if len(self.running)>=self.workers or time.monotonic()>=self.end: break
            r=self.rows[q]; book=policy.ledger(r)
            remaining=self.cost_budget-self.counters['cost']
            per=self.cost_cap-self.costs[q]
            calls=self.max_calls-self.counters['model_calls'] if self.max_calls else math.inf
            reserve=1.0 if kind=='tool' else 0.0
            nudge_grace = bool(kind == 'model' and r.get('closing') and book.get('closing_nudge', 0) == 1 and calls > 0)
            if (not nudge_grace) and (min(per,remaining)<price+reserve or (kind=='model' and (calls<=0 or self.calls[q]>=self.cap))):
                if kind=='tool' and min(per,remaining)>=1 and calls>0 and self.calls[q]<self.cap:
                    r.update(closing=True,deferred=r['next_call'],next_call=None)
                    self.save(r,'close_budget')
                else:
                    self.save(r,self.checkpoint(r))
                continue
            has_fmt_grace = bool(r.get('_fmt_grace'))
            if self.max_question_tokens > 0:
                eff_tok_cap = (max(self.max_question_tokens, int(r.get('_solve_tokens_at_submit') or 0) + 350_000)
                               if r['role'] == 'verify' else self.max_question_tokens)
                if self.q_tokens.get(q, 0) >= eff_tok_cap:
                    r['token_cap_hit'] = True
                    if kind == 'tool':
                        if not has_fmt_grace:
                            r.update(closing=True, deferred=r['next_call'], next_call=None)
                            self.counters['token_cap_stops'] += 1
                            self.save(r, 'close_token_cap')
                            continue
                    elif kind == 'model' and not r.get('closing') and not has_fmt_grace:
                        r['closing'] = True
                        self.counters['token_cap_stops'] += 1
            if disk_low:
                self.save(r,self.checkpoint(r,'disk_reserve')); continue
            # A failed permit set can be skipped for this pass only. Other media
            # and the other pool can still make progress without a lock storm.
            if kind=='tool': key=('io',tuple(sorted(self.targets(r))))
            elif kind=='audit': key=('io',tuple(sorted({c['media_id'] for cards in r['receipts'].values()
                                                      for c in cards if c.get('status')=='ok'})))
            else: key=('model',self.model_key)
            if key in unavailable: continue
            if self.cancelled(): break
            role_now=r['role']
            if getattr(self,'sessions',None) is not None:
                sb=self.sessions.budget_state(q,role_now)
                if sb.get('over'):
                    if kind=='tool':
                        if not has_fmt_grace:
                            r.update(closing=True,deferred=r['next_call'],next_call=None)
                            self.save(r,'close_session_budget')
                            continue
                    elif kind=='model' and not r.get('closing') and not has_fmt_grace:
                        r['closing']=True
            held=self.permits(r)
            if held is None:
                unavailable.add(key)
                continue
            prev_sess_active = bool(getattr(self, 'sessions', None) is not None and self.sessions.is_active(q, role_now))
            if getattr(self,'sessions',None) is not None and not self.sessions.acquire(q,role_now):
                for t in held: t.release()
                continue
            try:
                if kind == 'tool' and has_fmt_grace:
                    r.pop('_fmt_grace', None)
                start=time.monotonic()
                delay=start-self.queued.pop(q)
                if kind=='model':
                    allowance=min(self.cost_cap,self.floor*(1+book['extensions']*.25))
                    rec_role=self.sessions.binding(q,role_now) if getattr(self,'sessions',None) else None
                    role_cost=rec_role.cost if rec_role is not None else self.costs[q]
                    near=(min(per,remaining)<2 or self.calls[q]+1>=self.cap or calls<=1 or
                          self.costs[q]>=self.cost_cap*.9 or remaining<=self.cost_budget*.1 or
                          self.end-time.monotonic()<=min(300.0, self.budget*.1))
                    if (not has_fmt_grace) and (book['switches']>=2 or near or (role_cost>=allowance and not any(x['gain'] for x in book['signals']))):
                        r['closing']=True
                    self.calls[q]+=1; self.admitted.add(q)
                    if r.get('closing'): self.counters['final_calls']+=1
                elif kind=='tool':
                    self.counters['tool_wait_s']+=delay
                    self.counters['physical_reads']+=len(self.targets(r))
                self.counters['read_mib']+=mib
                self.costs[q]+=price; self.counters['cost']+=price
                if getattr(self,'sessions',None) is not None:
                    self.sessions.note_step(q,role_now,kind,price)
                r.update(status='solving' if r['role']=='solve' else 'verifying',
                         charge=price,queued_s=delay)
                self.save(r,'lease:'+kind)
                token=(self.store.epoch,r['revision'])
                directory=self.run_dir / q / r['role'] / str(r['revision'])
                f=executor.submit(self.invoke,r,directory)
                self.running[f]=(q,token,held,kind,start)
            except BaseException:
                if getattr(self, 'sessions', None) is not None and not prev_sess_active:
                    try:
                        self.sessions.release(q, role_now, 'idle', 'submit_failed')
                    except Exception:
                        pass
                for t in held:t.release()
                raise
            self.counters[kind+'_calls']+=1
            metric='peak_'+kind+'s'
            self.counters[metric]=max(self.counters[metric],sum(j[3]==kind for j in self.running.values()))
            self.counters['peak_workers']=max(self.counters['peak_workers'],len(self.running))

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
                else:
                    self.freeze()
                    self.state = 'partial' if any(r['status'] not in ('verified','drafted') for r in self.rows.values()) else 'completed'
            except InterruptedError:
                if not self.cancelled():
                    self.state = 'failed'
                    raise
                self.state = 'expired' if time.monotonic() >= self.end else 'cancelled'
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

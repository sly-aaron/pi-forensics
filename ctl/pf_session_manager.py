"""Per-role session workers: expert binding, quotas, durable metadata and (P1/P2)
persistent Pi RPC process hooks.

The manager is intentionally small and pure-Python.  The Runtime remains the
only writer of SQLite state; the manager records session metadata, enforces
session/Pi quotas before a worker starts, and delegates actual model turns to
either:
  * the legacy single-shot backend (``backend.run``), or
  * a persistent ``PiRpcSession`` handle in ``rpc`` / ``rpc-tools`` mode.

Expert packages remain advisory about tool access; their *session profile*
(knowledge, budget_profile, verify_profile) is executable metadata consumed by
the Runtime and adjudicator.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

from pf_store import atomic


def _session_id(run_id, qid, role, expert_id, attempt):
    raw = f'{run_id}|{qid}|{role}|{expert_id}|{attempt}'.encode('utf-8')
    return 's_' + hashlib.sha256(raw).hexdigest()[:16]


class SessionRecord:
    """Durable metadata for one (question, role) session worker."""
    __slots__ = (
        'session_id', 'task_id', 'qid', 'role', 'expert_id', 'expert_fallback',
        'route', 'input_kinds', 'budget_profile', 'verify_profile',
        'capability_requires', 'satisfied_capabilities', 'missing_capabilities',
        'attempt', 'parent_session_id', 'state', 'active', 'created_at',
        'last_active_at', 'prompts_sent', 'model_turns', 'tool_calls', 'cost',
        'elapsed_s', 'prompt_tokens', 'completion_tokens', 'cache_tokens',
        'total_tokens', 'last_error', 'work_dir', 'handle', 'force_full',
        'prompt_tokens_last', 'state_reason', 'sent_receipts',
        'turns_since_compact', 'compactions', 'block_id', 'root_block_id', 'block_switch_from')

    def __init__(self, *, task_id, qid, role, run_id, expert_id, expert_fallback,
                 route, input_kinds, budget_profile, verify_profile,
                 capability_requires=(), satisfied_capabilities=(),
                 missing_capabilities=(), attempt=0, parent_session_id=None,
                 work_dir=None, block_id=None, root_block_id=None):
        self.session_id = _session_id(run_id, qid, role, expert_id, attempt)
        self.task_id = str(task_id)
        self.qid = str(qid)
        self.role = str(role)
        self.expert_id = str(expert_id or 'open_ended')
        self.expert_fallback = str(expert_fallback or 'open_ended')
        self.route = str(route or 'general')
        self.input_kinds = sorted(set(input_kinds or []))
        self.budget_profile = dict(budget_profile or {})
        self.verify_profile = str(verify_profile or 'independent_recompute')
        self.capability_requires = list(capability_requires or [])
        self.satisfied_capabilities = list(satisfied_capabilities or [])
        self.missing_capabilities = list(missing_capabilities or [])
        self.attempt = int(attempt)
        self.parent_session_id = parent_session_id
        self.state = 'idle'
        self.active = False
        self.created_at = time.time()
        self.last_active_at = self.created_at
        self.prompts_sent = 0
        self.model_turns = 0
        self.tool_calls = 0
        self.cost = 0.0
        self.elapsed_s = 0.0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.cache_tokens = 0
        self.total_tokens = 0
        self.last_error = ''
        self.work_dir = Path(work_dir) if work_dir else None
        self.handle = None
        self.force_full = False
        self.prompt_tokens_last = 0
        self.state_reason = ''
        self.sent_receipts = 0
        self.turns_since_compact = 0
        self.compactions = 0
        self.block_id = str(block_id) if block_id else None
        self.root_block_id = str(root_block_id) if root_block_id else self.block_id
        self.block_switch_from = None

    def public(self, include_work=False):
        row = dict(
            session_id=self.session_id, task_id=self.task_id, qid=self.qid,
            role=self.role, expert_id=self.expert_id,
            expert_fallback=self.expert_fallback, route=self.route,
            input_kinds=self.input_kinds, attempt=self.attempt,
            parent_session_id=self.parent_session_id, state=self.state,
            active=self.active, prompts_sent=self.prompts_sent,
            model_turns=self.model_turns, tool_calls=self.tool_calls,
            cost=round(self.cost, 4), elapsed_s=round(self.elapsed_s, 3),
            prompt_tokens=self.prompt_tokens,
            completion_tokens=self.completion_tokens,
            cache_tokens=self.cache_tokens, total_tokens=self.total_tokens,
            verify_profile=self.verify_profile,
            budget_profile=dict(self.budget_profile),
            capability_requires=self.capability_requires,
            missing_capabilities=self.missing_capabilities,
            created_at=self.created_at,
            last_active_at=self.last_active_at,
            last_error=self.last_error, state_reason=self.state_reason,
            prompt_tokens_last=self.prompt_tokens_last,
            turns_since_compact=self.turns_since_compact,
            compactions=self.compactions,
            block_id=self.block_id,
            root_block_id=self.root_block_id,
        )
        if include_work and self.work_dir:
            row['work_dir'] = str(self.work_dir)
        return row

    def routing(self):
        return dict(
            session_id=self.session_id, role=self.role, expert_id=self.expert_id,
            expert_fallback=self.expert_fallback, attempt=self.attempt,
            parent_session_id=self.parent_session_id, route=self.route,
            input_kinds=self.input_kinds,
            budget_profile=dict(self.budget_profile),
            verify_profile=self.verify_profile,
            capability_requires=self.capability_requires,
            satisfied_capabilities=self.satisfied_capabilities,
            missing_capabilities=self.missing_capabilities,
            block_id=self.block_id,
            root_block_id=self.root_block_id,
            advisory=True,
        )


class SessionManager:
    """Manage session records, quotas, expert bindings and persistent RPC handles."""

    def __init__(self, runtime, specs, expert_routing, *, mode='legacy',
                 backend=None, binary='', model='', provider='',
                 use_pi_profile=True, session_slots=0, verify_slots=0,
                 pi_max_live=0, idle_seconds=180.0, idle_turns=2,
                 tool_gateway=None, rpc_factory=None,
                 context_limit_tokens=1_000_000, compact_token_ratio=0.65,
                 compact_soft_tokens=128_000, compact_turn_interval=0,
                 block_sessions=False, question_subblock=None,
                 question_root_block=None):
        self.runtime = runtime
        self.specs = specs
        self.expert_routing = dict(expert_routing or {})
        self.mode = mode if mode in ('legacy', 'rpc', 'rpc-tools') else 'legacy'
        self.backend = backend
        self.binary = binary
        self.model = model
        self.provider = provider
        self.use_pi_profile = bool(use_pi_profile)
        self.session_slots = max(0, int(session_slots or 0))
        self.verify_slots = max(0, int(verify_slots or 0))
        self.pi_max_live = max(0, int(pi_max_live or 0))
        self.idle_seconds = float(idle_seconds or 0)
        self.idle_turns = int(idle_turns or 0)
        self.context_limit_tokens = max(4096, int(context_limit_tokens or 1_000_000))
        self.compact_token_ratio = max(0.25, min(0.95, float(compact_token_ratio or 0.65)))
        self.compact_soft_tokens = max(0, int(compact_soft_tokens or 0))
        self.compact_turn_interval = max(0, int(compact_turn_interval or 0))
        self.block_sessions = bool(block_sessions)
        self.question_subblock = dict(question_subblock or {})
        self.question_root_block = dict(question_root_block or {})
        self.tool_gateway = tool_gateway
        self.rpc_factory = rpc_factory
        self.records = {}
        self.archived = []
        self._lock = threading.RLock()
        self._handles = {}
        self._handle_last_qid = {}
        self._handle_turns = {}
        self._handle_prompt_tokens_last = {}
        self._handle_last_active = {}
        self._closed = False
        self.handoffs = 0
        self.compactions = 0
        self.context_rotations = 0
        self.dynamic_splits = 0
        self.straggler_detaches = 0
        self.work_steals = 0
        self.active_peak = 0
        self.solve_peak = 0
        self.verify_peak = 0
        root = getattr(runtime, 'run_dir', None) or (getattr(runtime, 'root', None) / 'runs' / 'adhoc')
        self.root = Path(root) / 'sessions'
        try:
            self.root.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        run_id = str(getattr(getattr(runtime, 'store', None), 'epoch', '') or
                     getattr(runtime, 'run_id', '') or 'adhoc')
        self.run_id = run_id
        task_id = getattr(getattr(runtime, 'task', None), 'name', 'task')
        keys = set(getattr(runtime, 'keys', None) or specs)
        import pf_experts
        inventory = None
        try:
            inventory = runtime.capabilities_view()
        except Exception:
            pass
        for q in sorted(keys, key=lambda x: (len(x), x)):
            if q not in specs:
                continue
            spec = specs[q]
            routing = self.expert_routing.get(q) or {}
            primary = str(routing.get('primary') or
                          (routing.get('selected') or ['open_ended'])[0])
            fallback = str(routing.get('fallback') or 'open_ended')
            kinds = routing.get('input_kinds') or spec.get('artifact_kinds') or []
            profile = pf_experts.session_profile(primary, capability_inventory=inventory, spec=spec)
            for role in ('solve', 'verify'):
                sb_id = self.question_subblock.get(q) if (self.block_sessions and role == 'solve') else None
                rb_id = (self.question_root_block.get(q) or sb_id) if (self.block_sessions and role == 'solve') else None
                work_dir = (self.root / f'block_{rb_id}' / 'work' if rb_id
                            else self.root / _session_id(run_id, q, role, primary, 0) / 'work')
                bprof = dict(profile.get('budget_profile') or {})
                if getattr(runtime, 'model_mode', 'online') == 'local' and role == 'solve':
                    # Pass 1 fast-sweep cap (default 10 tool calls / 5.0 min when reopen_limit > 0)
                    # prevents single hard questions from burning 40%+ of 90-min capacity before
                    # all questions are swept; Pass 2 reopen restores full 16-tool / 10-min budget.
                    fs_tools = int(getattr(runtime, 'fast_sweep_tools', 0) or 0)
                    gsz = int(getattr(runtime, 'group_size', 1) or 1)
                    # Give the scout (first question) of each natural block full headroom in single-Q mode
                    # so archive extraction / initial recon never gets choked at 10 tools.
                    rb_list = (getattr(runtime, 'root_blocks', None) or {}).get(rb_id) or []
                    is_scout = bool(gsz <= 1 and rb_list and rb_list[0] == q)
                    cap_tools = (16 if is_scout else (fs_tools if fs_tools > 0 else 16))
                    cap_min = (9.0 if is_scout else (5.0 if (fs_tools > 0 and fs_tools <= 10) else 10.0))
                    if bprof.get('soft_cost', 0):
                        bprof['soft_cost'] = min(float(bprof['soft_cost']), 24.0)
                    if bprof.get('hard_cost', 0):
                        bprof['hard_cost'] = min(float(bprof['hard_cost']), 40.0)
                    if bprof.get('max_tool_calls', 0):
                        bprof['max_tool_calls'] = min(int(bprof['max_tool_calls']), cap_tools)
                    if bprof.get('max_session_minutes', 0):
                        bprof['max_session_minutes'] = min(float(bprof['max_session_minutes']), cap_min)
                elif getattr(runtime, 'model_mode', 'online') == 'local' and role == 'verify':
                    # Local verify has verify_source_hints pointing to exact evidence paths;
                    # cap verify budgets so stuck verifiers never burn 30+ turns and starve solving.
                    if bprof.get('soft_cost', 0):
                        bprof['soft_cost'] = min(float(bprof['soft_cost']), 5.0)
                    if bprof.get('hard_cost', 0):
                        bprof['hard_cost'] = min(float(bprof['hard_cost']), 9.0)
                    if bprof.get('max_tool_calls', 0):
                        bprof['max_tool_calls'] = min(int(bprof['max_tool_calls']), 6)
                    if bprof.get('max_session_minutes', 0):
                        bprof['max_session_minutes'] = min(float(bprof['max_session_minutes']), 4.0)
                rec = SessionRecord(
                    task_id=task_id, qid=q, role=role, run_id=run_id,
                    expert_id=primary, expert_fallback=fallback,
                    route=routing.get('route', (spec.get('intent') or {}).get('route', 'general')),
                    input_kinds=kinds,
                    budget_profile=bprof,
                    verify_profile=profile.get('verify_profile'),
                    capability_requires=profile.get('capability_requires') or [],
                    satisfied_capabilities=profile.get('satisfied_capabilities') or [],
                    missing_capabilities=profile.get('missing_capabilities') or [],
                    attempt=0, work_dir=work_dir, block_id=sb_id, root_block_id=rb_id)
                self.records[(q, role)] = rec
        self._write_routing()

    # ----- persistence/views ------------------------------------------------
    def _write_routing(self):
        doc = dict(
            schema='pf-session-routing-v1', run_id=self.run_id,
            mode=self.mode, policy=dict(
                session_slots=self.session_slots, verify_slots=self.verify_slots,
                pi_max_live=self.pi_max_live, idle_seconds=self.idle_seconds,
                idle_turns=self.idle_turns),
            sessions={},
        )
        for (q, role), rec in sorted(self.records.items()):
            doc['sessions'].setdefault(q, {})[role] = rec.routing()
        if self.archived:
            doc['history'] = [rec.routing() for rec in self.archived]
        try:
            atomic(self.root.parent / 'session-routing.json', doc)
        except Exception:
            pass

    def binding(self, qid, role='solve'):
        with self._lock:
            return self.records.get((qid, role))

    def _all_records(self):
        return list(self.records.values()) + list(self.archived)

    def public_state(self):
        with self._lock:
            recs = list(self._all_records())
            return [rec.public() for rec in sorted(recs, key=lambda r: (r.created_at, r.session_id))]

    def summary(self):
        with self._lock:
            recs = self._all_records()
            by_expert = {}
            for rec in recs:
                by_expert[rec.expert_id] = by_expert.get(rec.expert_id, 0) + 1
            live_handles = sum(1 for h in self._handles.values() if getattr(h, 'alive', False))
            return dict(
                sessions_created=len(recs),
                solve_sessions_created=sum(1 for r in recs if r.role == 'solve'),
                verify_sessions_created=sum(1 for r in recs if r.role == 'verify'),
                sessions_active=sum(1 for r in recs if r.active),
                sessions_active_peak=self.active_peak,
                solve_sessions_active=sum(1 for r in recs if r.active and r.role == 'solve'),
                solve_sessions_active_peak=self.solve_peak,
                verify_sessions_active=sum(1 for r in recs if r.active and r.role == 'verify'),
                verify_sessions_active_peak=self.verify_peak,
                sessions_by_expert=by_expert,
                session_prompt_tokens=sum(r.prompt_tokens for r in recs),
                session_completion_tokens=sum(r.completion_tokens for r in recs),
                session_cache_tokens=sum(r.cache_tokens for r in recs),
                session_model_calls=sum(r.model_turns for r in recs),
                session_tool_calls=sum(r.tool_calls for r in recs),
                handoffs=self.handoffs,
                session_compactions=self.compactions,
                context_rotations=self.context_rotations,
                dynamic_splits=self.dynamic_splits,
                straggler_detaches=self.straggler_detaches,
                work_steals=self.work_steals,
                context_limit_tokens=self.context_limit_tokens,
                compact_trigger_tokens=self.compact_trigger_tokens(),
                pi_live_handles=live_handles,
                mode=self.mode,
            )

    # ----- quotas -----------------------------------------------------------
    def _role_limits(self):
        cap = self.session_slots
        if cap <= 0:
            return None, None
        phase = getattr(self.runtime, 'schedule_phase', 'pipelined')
        # In single-role sweep phases (solve_first), let the active role use
        # the full session_slots capacity instead of reserving idle slots for
        # a phase-gated role or capping verify_sweep at verify_slots.
        if phase in ('solve_sweep', 'harvest_answers'):
            return cap, max(1, min(cap, self.verify_slots)) if self.verify_slots > 0 else cap
        if phase == 'verify_sweep':
            return max(1, cap - max(0, self.verify_slots)) if self.verify_slots > 0 else cap, cap
        verify_cap = self.verify_slots if self.verify_slots > 0 else cap
        solve_cap = max(1, cap - max(0, self.verify_slots)) if self.verify_slots > 0 else cap
        verify_cap = max(1, min(cap, verify_cap))
        return solve_cap, verify_cap

    def _active_counts(self):
        solve = sum(1 for r in self.records.values() if r.active and r.role == 'solve')
        verify = sum(1 for r in self.records.values() if r.active and r.role == 'verify')
        return solve, verify

    def is_active(self, qid, role):
        with self._lock:
            rec = self.records.get((qid, role))
            return bool(rec and rec.active)

    def _handle_key(self, rec):
        # In rpc-tools mode, PF_SESSION_ID is baked into the Pi process env at startup,
        # so sibling questions cannot share a blk: process without mismatched callback IDs.
        if (self.block_sessions and self.mode != 'rpc-tools'
                and rec.role == 'solve' and rec.attempt == 0 and rec.block_id):
            return f'blk:{rec.block_id}'
        return rec.session_id

    def _has_remaining_block_siblings(self, rec):
        if not rec.block_id or rec.role != 'solve':
            return False
        for r in self.records.values():
            if r is rec:
                continue
            if r.role == 'solve' and r.attempt == 0 and r.block_id == rec.block_id and r.state in ('idle', 'active'):
                return True
        return False

    def acquire(self, qid, role):
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return True
            if rec.active:
                return True
            hkey = self._handle_key(rec)
            # Enforce at most 1 active solve question per shared sub-block handle
            # so sibling questions reuse the warm RPC process sequentially without contention.
            if hkey.startswith('blk:'):
                if any(r.active and r is not rec and self._handle_key(r) == hkey for r in self.records.values()):
                    return False
            total = sum(1 for r in self.records.values() if r.active)
            solve, verify = self._active_counts()
            solve_cap, verify_cap = self._role_limits()
            if self.session_slots > 0:
                if total >= self.session_slots:
                    return False
                if role == 'solve' and solve_cap is not None and solve >= solve_cap:
                    return False
                if role == 'verify' and verify_cap is not None and verify >= verify_cap:
                    return False
            if self.mode != 'legacy' and self.pi_max_live > 0:
                live_hkeys = {hk for hk, h in self._handles.items() if getattr(h, 'alive', False)}
                pending_active_hkeys = {
                    self._handle_key(r) for r in self.records.values()
                    if r.active and self._handle_key(r) not in live_hkeys
                }
                effective_live = len(live_hkeys) + len(pending_active_hkeys)
                has_handle = bool(hkey in live_hkeys)
                if not has_handle and effective_live >= self.pi_max_live:
                    if not self._evict_idle():
                        return False
            rec.active = True
            rec.state = 'active'
            rec.state_reason = ''
            rec.last_active_at = time.time()
            solve_after, verify_after = self._active_counts()
            self.active_peak = max(self.active_peak, solve_after + verify_after)
            self.solve_peak = max(self.solve_peak, solve_after)
            self.verify_peak = max(self.verify_peak, verify_after)
            return True

    def _evict_idle(self):
        now = time.time()
        active_hkeys = {self._handle_key(r) for r in self.records.values() if r.active}
        candidates = []
        fallback = []
        for hkey in list(self._handles):
            if hkey in active_hkeys:
                continue
            h = self._handles.get(hkey)
            if not getattr(h, 'alive', False):
                # Prune dead handles without claiming we freed a live pi_max_live slot.
                self._close_handle(hkey)
                continue
            last_ts = self._handle_last_active.get(hkey, 0.0)
            fallback.append((last_ts, hkey))
            if self.idle_seconds and (now - last_ts) >= self.idle_seconds:
                candidates.append((last_ts, hkey))
        pool = candidates or fallback
        if not pool:
            return False
        _, hkey = min(pool)
        self._close_handle(hkey)
        return True

    def release(self, qid, role, state='closed', reason=''):
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return
            was_active = rec.active
            rec.active = False
            rec.state = state
            rec.state_reason = reason
            hkey = self._handle_key(rec)
            if hkey.startswith('blk:'):
                if state in ('failed', 'dead') or not self._has_remaining_block_siblings(rec):
                    self._close_handle(hkey)
            elif state in ('closed', 'settled', 'failed', 'dead'):
                self._close_handle(hkey)
            return was_active

    def reap_idle(self, busy_qids=()):
        """Close idle process handles; next access rebuilds a full prompt."""
        if self.mode == 'legacy' or not self.idle_seconds:
            return 0
        reaped = 0
        now = time.time()
        busy = set(busy_qids)
        with self._lock:
            busy_hkeys = {self._handle_key(r) for (q, _), r in self.records.items() if q in busy}
            for hkey in list(self._handles):
                if hkey in busy_hkeys:
                    continue
                last_ts = self._handle_last_active.get(hkey, 0.0)
                if now - last_ts < self.idle_seconds:
                    continue
                if self._close_handle(hkey):
                    for rec in self.records.values():
                        if self._handle_key(rec) == hkey:
                            rec.force_full = True
                            if rec.active:
                                rec.state_reason = 'idle_evicted'
                    reaped += 1
        return reaped

    def sync_with_rows(self, rows):
        """Release sessions whose row changed role or reached a terminal state."""
        if not rows:
            return
        with self._lock:
            for (q, role), rec in list(self.records.items()):
                row = rows.get(q)
                if row is None or not rec.active:
                    continue
                if row.get('role') != role:
                    self.release(q, role, 'settled', 'role_changed')
                elif row.get('status') in ('verified', 'verified_light', 'conflict', 'insufficient',
                                           'blocked', 'failed'):
                    self.release(q, role, 'settled', str(row.get('status')))

    def handoff(self, qid, role, new_expert='open_ended', reason=''):
        """Archive the current session binding and create a new expert session."""
        with self._lock:
            old = self.records.get((qid, role))
            if old is None:
                return None
            spec = self.specs.get(qid, {})
            new_expert = str(new_expert or 'open_ended')
            try:
                import pf_experts
                inventory = self.runtime.capabilities_view() if hasattr(self.runtime, 'capabilities_view') else None
                profile = pf_experts.session_profile(new_expert, capability_inventory=inventory, spec=spec)
            except Exception:
                profile = dict(budget_profile={}, verify_profile='independent_recompute',
                               capability_requires=[], satisfied_capabilities=[], missing_capabilities=[])
            old_hkey = self._handle_key(old)
            if old_hkey == old.session_id:
                self._close_handle(old_hkey)
            else:
                other_active = any(
                    r.active and r is not old and self._handle_key(r) == old_hkey
                    for r in self.records.values()
                )
                if not other_active and (
                    old.active or self._handle_last_qid.get(old_hkey) == qid
                    or not self._has_remaining_block_siblings(old)
                ):
                    self._close_handle(old_hkey)
            old.handle = None
            old.active = False
            old.state = 'settled'
            old.state_reason = 'handoff:' + str(reason or '')[:120]
            self.archived.append(old)
            attempt = old.attempt + 1
            # Carry forward spent budget so handoffs never reset hard limits and multiply cost 2x-4x.
            new_bp = dict(profile.get('budget_profile') or old.budget_profile or {})
            old_bp = dict(old.budget_profile or {})
            old_hard = float(old_bp.get('hard_cost', 0) or 0)
            old_soft = float(old_bp.get('soft_cost', 0) or 0)
            old_tools = int(old_bp.get('max_tool_calls', 0) or 0)
            old_min = float(old_bp.get('max_session_minutes', 0) or 0)
            if old_hard > 0:
                base_hard = float(new_bp.get('hard_cost', old_hard) or old_hard)
                rem_hard = max(12.0, min(base_hard, old_hard - old.cost))
                new_bp['hard_cost'] = round(rem_hard, 2)
                base_soft = float(new_bp.get('soft_cost', old_soft or rem_hard * 0.6) or (rem_hard * 0.6))
                new_bp['soft_cost'] = round(min(base_soft, max(6.0, rem_hard * 0.6)), 2)
            if old_tools > 0:
                base_tools = int(new_bp.get('max_tool_calls', old_tools) or old_tools)
                new_bp['max_tool_calls'] = max(6, min(base_tools, old_tools - old.tool_calls))
            if old_min > 0:
                base_min = float(new_bp.get('max_session_minutes', old_min) or old_min)
                new_bp['max_session_minutes'] = round(max(3.0, min(base_min, old_min - old.elapsed_s / 60.0)), 2)
            rec = SessionRecord(
                task_id=old.task_id, qid=qid, role=role, run_id=self.run_id,
                expert_id=new_expert, expert_fallback='open_ended',
                route=old.route, input_kinds=old.input_kinds,
                budget_profile=new_bp,
                verify_profile=profile.get('verify_profile'),
                capability_requires=profile.get('capability_requires') or [],
                satisfied_capabilities=profile.get('satisfied_capabilities') or [],
                missing_capabilities=profile.get('missing_capabilities') or [],
                attempt=attempt, parent_session_id=old.session_id,
                work_dir=self.root / _session_id(self.run_id, qid, role, new_expert, attempt) / 'work')
            self.records[(qid, role)] = rec
            self.handoffs += 1
            self._write_routing()
            return rec

    # ----- metrics / budgets ------------------------------------------------
    def note_step(self, qid, role, kind, price=0.0, elapsed=0.0):
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return
            rec.last_active_at = time.time()
            rec.cost += max(0.0, float(price or 0.0))
            rec.elapsed_s += max(0.0, float(elapsed or 0.0))
            if kind == 'model':
                rec.model_turns += 1
            elif kind == 'tool':
                rec.tool_calls += 1

    def refund_transient_step(self, qid, role, kind, price=0.0, elapsed=0.0):
        """Do not let transient network/provider hiccups (pi_error/429) burn a question's budget."""
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return
            rec.cost = max(0.0, rec.cost - max(0.0, float(price or 0.0)))
            rec.elapsed_s = max(0.0, rec.elapsed_s - max(0.0, float(elapsed or 0.0)))
            if kind == 'model' and rec.model_turns > 0:
                rec.model_turns -= 1

    def note_usage(self, qid, role, usage, model_turns=0):
        if not isinstance(usage, dict):
            return
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return
            inp = int(usage.get('input') or 0)
            out = int(usage.get('output') or 0)
            cache = int(usage.get('cacheRead') or 0) + int(usage.get('cacheWrite') or 0)
            total = int(usage.get('totalTokens') or (inp + out + cache))
            rec.prompt_tokens += inp
            rec.completion_tokens += out
            rec.cache_tokens += cache
            rec.total_tokens += total
            rec.prompt_tokens_last = inp + cache
            self._handle_prompt_tokens_last[self._handle_key(rec)] = inp + cache
            if model_turns:
                rec.model_turns += max(0, int(model_turns) - 1)

    def compact_trigger_tokens(self):
        hard = max(4096, int(self.context_limit_tokens * self.compact_token_ratio))
        if self.compact_soft_tokens > 0:
            return min(hard, self.compact_soft_tokens)
        return hard

    def maybe_compact(self, qid, role):
        """Actively fold a bloated RPC session back to a compact structured state.

        Triggers when prompt context reaches compact_trigger_tokens() (scaled
        dynamically from online 1M ceiling or local model contextWindow) or
        after compact_turn_interval turns on the same handle. Closes the old
        process cleanly without counting as a failure or handoff; the next turn
        sends a freshly condensed full prompt built from durable SQLite state.
        """
        if self.mode == 'legacy':
            return False
        h = None
        hkey = None
        by_tokens = False
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return False
            hkey = self._handle_key(rec)
            if hkey not in self._handles:
                return False
            is_block = hkey.startswith('blk:')
            # Detached attempt-0 solve questions keep the same block headroom so
            # detaching a straggler never causes an immediate 55k->44k self-compaction cliff.
            has_block_headroom = is_block or bool(
                self.block_sessions and rec.role == 'solve' and rec.attempt == 0 and rec.root_block_id
            )
            turns_cur = self._handle_turns.get(hkey, rec.turns_since_compact) if is_block else rec.turns_since_compact
            tokens_cur = self._handle_prompt_tokens_last.get(hkey, rec.prompt_tokens_last) if is_block else rec.prompt_tokens_last
            if turns_cur < 2:
                return False
            trigger = self.compact_trigger_tokens()
            turn_cap = self.compact_turn_interval
            if has_block_headroom:
                if (getattr(self.runtime, 'model_mode', 'online') != 'local'
                        and self.context_limit_tokens >= 256_000 and self.compact_soft_tokens == 0):
                    trigger = max(trigger, min(128_000, int(self.context_limit_tokens * self.compact_token_ratio)))
                elif getattr(self.runtime, 'model_mode', 'online') == 'local' and trigger > 0:
                    # Give warm local block sessions ~25% more headroom (e.g. 44k -> 55k)
                    # so 2-3 sibling questions share the same KV-cache prefix before rotating.
                    trigger = min(max(trigger, int(trigger * 1.25)), int(self.context_limit_tokens * 0.75))
            by_tokens = trigger > 0 and tokens_cur >= trigger
            by_turns = turn_cap > 0 and turns_cur >= turn_cap
            if not (by_tokens or by_turns):
                return False
            h = self._handles.get(hkey)
        # Perform blocking RPC new_session outside self._lock so scheduler threads never stall.
        reused = False
        if h is not None and getattr(h, 'alive', False) and callable(getattr(h, 'new_session', None)):
            try:
                reused = bool(h.new_session())
            except Exception:
                reused = False
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return False
            cur_hkey = self._handle_key(rec)
            if not reused:
                if self._handles.get(cur_hkey) is h:
                    self._close_handle(cur_hkey)
                rec.handle = None
            else:
                self._handle_last_qid.pop(cur_hkey, None)
                self._handle_turns[cur_hkey] = 0
                self._handle_prompt_tokens_last[cur_hkey] = 0
            rec.force_full = True
            rec.turns_since_compact = 0
            rec.prompt_tokens_last = 0
            rec.compactions += 1
            self.compactions += 1
            rec.state_reason = 'context_compacted_tokens' if by_tokens else 'context_compacted_turns'
            return True

    def detach_straggler(self, qid, reason='straggler_detach'):
        """Event B: detach a slow/active solve question from its shared block handle.

        Transfers its live Pi RPC handle to rec.session_id with ZERO restart and ZERO
        KV-Cache loss, keeps work_dir on the natural block's shared scratch/, and
        immediately unblocks waiting siblings on blk:<old_block_id>.
        """
        with self._lock:
            rec = self.records.get((qid, 'solve'))
            if rec is None or not rec.active or not rec.block_id or rec.attempt != 0:
                return False
            old_sb = rec.block_id
            old_hkey = f'blk:{old_sb}'
            new_hkey = rec.session_id
            if old_hkey in self._handles:
                self._handles[new_hkey] = self._handles.pop(old_hkey)
                self._handle_last_qid.pop(old_hkey, None)
                self._handle_last_qid[new_hkey] = qid
                moved_turns = self._handle_turns.pop(old_hkey, rec.turns_since_compact)
                self._handle_turns[new_hkey] = moved_turns
                rec.turns_since_compact = max(rec.turns_since_compact, moved_turns)
                self._handle_prompt_tokens_last[new_hkey] = self._handle_prompt_tokens_last.pop(
                    old_hkey, rec.prompt_tokens_last)
                self._handle_last_active[new_hkey] = self._handle_last_active.pop(old_hkey, time.time())
            rec.block_id = None
            rec.state_reason = str(reason or 'straggler_detach')
            self.question_subblock.pop(qid, None)
            self.straggler_detaches += 1
            self.dynamic_splits += 1
            self._write_routing()
            return True

    def steal_to_new_subblock(self, qids, new_sb_id):
        """Event C: move untouched idle solve question(s) into a new dynamic sub-block handle.

        Preserves rec.work_dir (natural root block's shared scratch/) so stolen parallel
        workers immediately read artifacts already dumped by the block's scout question.
        """
        moved = []
        with self._lock:
            for q in qids:
                rec = self.records.get((q, 'solve'))
                if rec is None or rec.active or rec.attempt != 0 or rec.prompts_sent > 0 or rec.state != 'idle':
                    continue
                rec.block_id = str(new_sb_id)
                self.question_subblock[q] = str(new_sb_id)
                moved.append(q)
            if moved:
                self.work_steals += 1
                self.dynamic_splits += 1
                self._write_routing()
        return moved

    def reset_for_reopen(self, qid, roles=('solve', 'verify'), fallback_expert='open_ended',
                         reason='reopen', budget_scale=1.0):
        """Archive previous role session(s) and allocate fresh isolated sessions for reopen."""
        scale = max(0.25, min(1.0, float(budget_scale or 1.0)))
        with self._lock:
            for role in roles:
                old = self.records.get((qid, role))
                if old is None:
                    continue
                old_hkey = self._handle_key(old)
                if old_hkey == old.session_id:
                    self._close_handle(old_hkey)
                else:
                    other_active = any(
                        r.active and r is not old and self._handle_key(r) == old_hkey
                        for r in self.records.values()
                    )
                    if not other_active and (
                        old.active or self._handle_last_qid.get(old_hkey) == qid
                        or not self._has_remaining_block_siblings(old)
                    ):
                        self._close_handle(old_hkey)
                old.handle = None
                old.active = False
                old.state = 'reopened'
                old.state_reason = reason
                self.archived.append(old)
                expert = fallback_expert if (role == 'solve' and fallback_expert) else old.expert_id
                try:
                    import pf_experts
                    prof = pf_experts.session_profile(expert)
                except Exception:
                    prof = {}
                bp = dict(prof.get('budget_profile') or old.budget_profile or {})
                if scale < 1.0 and bp:
                    if bp.get('soft_cost'):
                        bp['soft_cost'] = round(max(8.0, float(bp['soft_cost']) * scale), 2)
                    if bp.get('hard_cost'):
                        bp['hard_cost'] = round(max(16.0, float(bp['hard_cost']) * scale), 2)
                    if bp.get('max_tool_calls'):
                        bp['max_tool_calls'] = max(8, int(round(int(bp['max_tool_calls']) * scale)))
                    if bp.get('max_session_minutes'):
                        bp['max_session_minutes'] = round(max(4.0, float(bp['max_session_minutes']) * scale), 2)
                if getattr(self.runtime, 'model_mode', 'online') == 'local' and bp:
                    if role == 'solve':
                        if bp.get('soft_cost'): bp['soft_cost'] = min(float(bp['soft_cost']), 24.0)
                        if bp.get('hard_cost'): bp['hard_cost'] = min(float(bp['hard_cost']), 40.0)
                        if bp.get('max_tool_calls'): bp['max_tool_calls'] = min(int(bp['max_tool_calls']), 16)
                        if bp.get('max_session_minutes'): bp['max_session_minutes'] = min(float(bp['max_session_minutes']), 10.0)
                    elif role == 'verify':
                        if bp.get('soft_cost'): bp['soft_cost'] = min(float(bp['soft_cost']), 5.0)
                        if bp.get('hard_cost'): bp['hard_cost'] = min(float(bp['hard_cost']), 9.0)
                        if bp.get('max_tool_calls'): bp['max_tool_calls'] = min(int(bp['max_tool_calls']), 6)
                        if bp.get('max_session_minutes'): bp['max_session_minutes'] = min(float(bp['max_session_minutes']), 4.0)
                attempt = old.attempt + 1
                preserve_work = (reason == 'reopen_deferred_hard' and role == 'solve' and old.work_dir is not None)
                new_work_dir = old.work_dir if preserve_work else (self.root / _session_id(self.run_id, qid, role, expert, attempt) / 'work')
                rec = SessionRecord(
                    task_id=old.task_id, qid=qid, role=role, run_id=self.run_id,
                    expert_id=expert, expert_fallback='open_ended',
                    route=old.route, input_kinds=old.input_kinds,
                    budget_profile=bp,
                    verify_profile=prof.get('verify_profile') or old.verify_profile,
                    capability_requires=prof.get('capability_requires') or (),
                    satisfied_capabilities=old.satisfied_capabilities,
                    missing_capabilities=(),
                    attempt=attempt, parent_session_id=old.session_id,
                    work_dir=new_work_dir,
                    root_block_id=old.root_block_id if preserve_work else None)
                self.records[(qid, role)] = rec
            self._write_routing()

    def scale_group_budget(self, qid, group_k):
        """Give a k-question batch modest initial headroom without defeating Pass-1 fast-sweep."""
        k = max(1, int(group_k or 1))
        if k <= 1:
            return
        with self._lock:
            rec = self.records.get((qid, 'solve'))
            if rec is None or rec.attempt > 0:
                return
            bp = dict(rec.budget_profile or {})
            if not bp.get('_group_scaled'):
                base_tc = int(bp.get('max_tool_calls') or 0)
                if base_tc > 0:
                    if base_tc <= 12:
                        # Pass-1 fast-sweep: keep tight cap (e.g. 10 -> 14 for k=3) so a single hard Q cannot burn 19 tools
                        bp['max_tool_calls'] = min(14, base_tc + 2 * (k - 1))
                    else:
                        factor = 1.0 + (k - 1) * 0.35
                        bp['max_tool_calls'] = min(22, max(base_tc, int(round(base_tc * factor))))
                base_min = float(bp.get('max_session_minutes') or 0)
                if base_min > 0:
                    if base_min <= 6.0:
                        bp['max_session_minutes'] = min(7.0, round(base_min + 0.75 * (k - 1), 1))
                    else:
                        bp['max_session_minutes'] = min(13.0, round(base_min * (1.0 + (k - 1) * 0.35), 1))
                cost_factor = 1.0 + (k - 1) * 0.25 if (base_tc and base_tc <= 12) else (1.0 + (k - 1) * 0.35)
                if bp.get('soft_cost'):
                    bp['soft_cost'] = round(float(bp['soft_cost']) * cost_factor, 2)
                if bp.get('hard_cost'):
                    bp['hard_cost'] = round(float(bp['hard_cost']) * cost_factor, 2)
                bp['_group_scaled'] = k
                rec.budget_profile = bp

    def reward_group_progress(self, qid, solved_count=1):
        """Grant modest bonus headroom when a batch leader lands partial sibling answers."""
        n = max(1, int(solved_count or 1))
        with self._lock:
            rec = self.records.get((qid, 'solve'))
            if rec is None or rec.attempt > 0:
                return
            bp = dict(rec.budget_profile or {})
            if bp.get('max_tool_calls'):
                bp['max_tool_calls'] = min(24, int(bp['max_tool_calls']) + 3 * n)
            if bp.get('max_session_minutes'):
                bp['max_session_minutes'] = min(14.0, round(float(bp['max_session_minutes']) + 1.5 * n, 1))
            if bp.get('soft_cost'):
                bp['soft_cost'] = round(float(bp['soft_cost']) + 6.0 * n, 2)
            if bp.get('hard_cost'):
                bp['hard_cost'] = round(float(bp['hard_cost']) + 10.0 * n, 2)
            rec.budget_profile = bp

    def grant_progress_grace(self, qid, role='solve', extra_tools=2, extra_minutes=1.5):
        """Grant a one-time finishing grace when a question just made active tool progress."""
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return False
            bp = dict(rec.budget_profile or {})
            if bp.get('_progress_grace_used'):
                return False
            if bp.get('max_tool_calls'):
                bp['max_tool_calls'] = int(bp['max_tool_calls']) + int(extra_tools)
            if bp.get('max_session_minutes'):
                bp['max_session_minutes'] = round(float(bp['max_session_minutes']) + float(extra_minutes), 1)
            if bp.get('hard_cost'):
                bp['hard_cost'] = round(float(bp['hard_cost']) + 6.0, 2)
            bp['_progress_grace_used'] = True
            rec.budget_profile = bp
            return True

    def apply_verify_tier(self, qid, tier='full'):
        """Tighten verify session budget for Tier-B lightweight review in tiered verify mode."""
        if tier != 'light_review':
            return
        with self._lock:
            rec = self.records.get((qid, 'verify'))
            if rec is None:
                return
            bp = dict(rec.budget_profile or {})
            is_local = getattr(self.runtime, 'model_mode', 'online') == 'local'
            bp['soft_cost'] = min(float(bp.get('soft_cost') or (4.0 if is_local else 8.0)), 4.0 if is_local else 8.0)
            bp['hard_cost'] = min(float(bp.get('hard_cost') or (7.0 if is_local else 18.0)), 7.0 if is_local else 18.0)
            bp['max_tool_calls'] = min(int(bp.get('max_tool_calls') or (4 if is_local else 6)), 4 if is_local else 6)
            bp['max_session_minutes'] = min(float(bp.get('max_session_minutes') or (3.0 if is_local else 5.0)), 3.0 if is_local else 5.0)
            rec.budget_profile = bp

    def budget_state(self, qid, role):
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                return dict(near=False, over=False, reason='')
            profile = rec.budget_profile or {}
            soft = float(profile.get('soft_cost', 0) or 0)
            hard = float(profile.get('hard_cost', 0) or 0)
            max_tools = int(profile.get('max_tool_calls', 0) or 0)
            max_min = float(profile.get('max_session_minutes', 0) or 0)
            reasons = []
            over = False
            if hard > 0 and rec.cost >= hard:
                over = True; reasons.append('expert_hard_cost')
            if max_tools > 0 and rec.tool_calls >= max_tools:
                over = True; reasons.append('expert_max_tool_calls')
            if max_min > 0 and rec.elapsed_s >= max_min * 60:
                over = True; reasons.append('expert_max_session_minutes')
            near = over or (soft > 0 and rec.cost >= soft)
            if soft > 0 and rec.cost >= soft and 'expert_soft_cost' not in reasons:
                reasons.append('expert_soft_cost')
            return dict(near=near, over=over, reason=','.join(reasons))

    def verify_profile(self, qid, role='verify'):
        rec = self.records.get((qid, role)) or self.records.get((qid, 'solve'))
        return rec.verify_profile if rec is not None else None

    # ----- persistent RPC session execution (P1/P2) -------------------------
    def _make_handle(self, rec):
        if self.rpc_factory is not None:
            return self.rpc_factory(rec, self)
        from pf_rpc import PiRpcSession
        gateway = None
        token = ''
        if self.tool_gateway is not None:
            gateway = self.tool_gateway.url
            token = self.tool_gateway.token
        return PiRpcSession(
            self.binary, self.model, self.provider, use_pi_profile=self.use_pi_profile,
            cwd=rec.work_dir, session_id=rec.session_id, mode='tools' if self.mode == 'rpc-tools' else 'step',
            gateway_url=gateway, gateway_token=token, extension=self.tool_gateway.extension_path if self.tool_gateway else None,
            session_dir=self.root / rec.session_id, session_name=rec.session_id)

    def _ensure_handle(self, rec):
        with self._lock:
            if self._closed:
                from pf_session import SessionError
                raise SessionError('session_closed')
            hkey = self._handle_key(rec)
            h = self._handles.get(hkey)
            if h is not None:
                try:
                    if getattr(h, 'alive', False):
                        rec.handle = h
                        return h, False
                except Exception:
                    pass
                self._close_handle(hkey)
            if rec.work_dir is not None:
                rec.work_dir.mkdir(parents=True, exist_ok=True)
            h = self._make_handle(rec)
            self._handles[hkey] = h
            self._handle_last_active[hkey] = time.time()
            rec.handle = h
            return h, True

    def _close_handle(self, handle_key):
        with self._lock:
            h = self._handles.pop(handle_key, None)
            self._handle_last_qid.pop(handle_key, None)
            self._handle_turns.pop(handle_key, None)
            self._handle_prompt_tokens_last.pop(handle_key, None)
            self._handle_last_active.pop(handle_key, None)
        if h is not None:
            try:
                h.close()
            except Exception:
                pass
        return h is not None

    def _drop_handle(self, rec, broken=False, expected_handle=None):
        with self._lock:
            hkey = self._handle_key(rec)
            if expected_handle is None or self._handles.get(hkey) is expected_handle:
                self._close_handle(hkey)
            rec.handle = None
            rec.force_full = True
            if broken:
                rec.state = 'dead'
                rec.state_reason = 'process_broken'
        return None

    def run_for(self, qid, role, directory, timeout, cancelled, prompt_fn):
        """Run one model step for an RPC session.

        ``prompt_fn(full: bool)`` returns the prompt text.  A full prompt is
        sent only when the session process is new (or restarted after a crash);
        subsequent turns send a compact incremental context because the Pi
        process retains conversation history in memory.  In block-session mode,
        switching to a sibling question on the same warm block handle sets
        ``rec.block_switch_from`` so the caller sends a compact block-switch prompt.
        """
        with self._lock:
            rec = self.records.get((qid, role))
            if rec is None:
                raise ValueError('unknown session')
            if not rec.active:
                if not self.acquire(qid, role):
                    raise RuntimeError('session_slots_full')
        compacted = self.maybe_compact(qid, role)
        handle, started = self._ensure_handle(rec)
        need_rotate = False
        with self._lock:
            hkey = self._handle_key(rec)
            prev_qid = self._handle_last_qid.get(hkey) if hkey.startswith('blk:') else None
            is_block_switch = bool(not started and not rec.force_full and hkey.startswith('blk:') and prev_qid not in (None, qid))
            if is_block_switch:
                tokens_cur = int(self._handle_prompt_tokens_last.get(hkey, 0) or 0)
                trigger = self.compact_trigger_tokens()
                is_local = getattr(self.runtime, 'model_mode', 'online') == 'local'
                if not is_local and self.context_limit_tokens >= 256_000 and self.compact_soft_tokens == 0:
                    trigger = max(trigger, min(128_000, int(self.context_limit_tokens * self.compact_token_ratio)))
                elif is_local and trigger > 0:
                    trigger = min(max(trigger, int(trigger * 1.25)), int(self.context_limit_tokens * 0.75))
                switch_ratio = 0.90 if is_local else 0.65
                prev_rec = self.records.get((prev_qid, role))
                prev_polluted = (
                    prev_rec is None
                    or prev_rec.state in ('reopened', 'failed', 'dead')
                    or 'reopen' in str(prev_rec.state_reason or '')
                    or str(prev_rec.state_reason or '') in ('blocked', 'failed')
                )
                need_rotate = bool((trigger > 0 and tokens_cur >= int(trigger * switch_ratio)) or prev_polluted)
        if need_rotate:
            reused_proc = False
            if handle is not None and getattr(handle, 'alive', False) and callable(getattr(handle, 'new_session', None)):
                try:
                    reused_proc = bool(handle.new_session())
                except Exception:
                    reused_proc = False
            if not reused_proc:
                with self._lock:
                    cur_hkey = self._handle_key(rec)
                    if self._handles.get(cur_hkey) is handle:
                        self._close_handle(cur_hkey)
                    rec.handle = None
                handle, started = self._ensure_handle(rec)
            with self._lock:
                cur_hkey = self._handle_key(rec)
                self._handle_last_qid.pop(cur_hkey, None)
                self._handle_turns[cur_hkey] = 0
                self._handle_prompt_tokens_last[cur_hkey] = 0
                rec.force_full = True
                rec.turns_since_compact = 0
                rec.prompt_tokens_last = 0
                rec.compactions += 1
                rec.state_reason = 'context_rotated_on_switch'
                self.context_rotations += 1
                self.compactions += 1
                compacted = True
                is_block_switch = False
        with self._lock:
            cur_hkey = self._handle_key(rec)
            full = bool(started or rec.force_full or (rec.prompts_sent == 0 and not is_block_switch))
            rec.block_switch_from = prev_qid if is_block_switch else None
        text = prompt_fn(full)
        with self._lock:
            now = time.time()
            rec.last_active_at = now
            cur_hkey = self._handle_key(rec)
            self._handle_last_active[cur_hkey] = now
            rec.prompts_sent += 1
            rec.force_full = False
            rec.state = 'active'
            wdir = rec.work_dir or Path(directory)
        try:
            result = handle.run(text, wdir, timeout, cancelled)
        except Exception as exc:
            # Any session-level error (timeout, cancel, provider crash) drops
            # the process so the next attempt starts a clean session and sends
            # a full prompt rebuilt from durable state.
            self._drop_handle(rec, broken=True, expected_handle=handle)
            with self._lock:
                rec.block_switch_from = None
                rec.last_error = str(getattr(exc, 'code', '') or type(exc).__name__)
            raise
        with self._lock:
            cur_hkey = self._handle_key(rec)
            if self._handles.get(cur_hkey) is handle:
                self._handle_last_qid[cur_hkey] = qid
                self._handle_turns[cur_hkey] = self._handle_turns.get(cur_hkey, 0) + 1
            rec.turns_since_compact += 1
            rec.block_switch_from = None
        return dict(result, _prompt_text=text, _full_prompt=full,
                    _block_switch=is_block_switch,
                    _compacted=compacted, _session_id=rec.session_id)

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for sid in list(self._handles):
                self._close_handle(sid)
            for rec in self.records.values():
                rec.active = False
                rec.handle = None
                if rec.state not in ('settled', 'closed', 'failed', 'dead'):
                    rec.state = 'closed'

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

"""Concurrent admission scheduler, dynamic block splitting (Events A/B/C + yield),
same-block group batch solving, Tier-2 reopen pool, and global closing promotion.

Extracted from pf_runtime.py as SchedulerMixin so Runtime stays modular with 100% API compatibility.
"""
from __future__ import annotations

import json
import math
import shutil
import time
from pathlib import Path

import pf_policy as policy
import pf_subcluster
from pf_gates import _is_multi_choice_spec
from pf_reason import (
    priority,
    check_format as _reason_check_format,
    _answers_equivalent as _reason_answers_equivalent,
    _read_items as _reason_read_items,
    _values as _reason_values,
)
from pf_store import digest


class SchedulerMixin:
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

    def _finalize_global_closing(self):
        """Promote valid drafted high-confidence tiered candidates via local replay before closing."""
        for rr in self.rows.values():
            if not self.done(rr):
                if (self.verify_mode == 'tiered' and rr.get('status') in ('drafted', 'verifying')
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
                            and s_conf >= 0.58 and not rr['solve'].get('alternatives')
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
        if r.get('reopen_count', 0) > 0 or r.get('turn', 0) > 0 or r.get('_group_isolated'):
            return [q]
        spec = self.specs.get(q) or {}
        if spec.get('evidence_mode') != 'free':
            return [q]
        rt_info = self.expert_routing.get(q) or {}
        sel = [str(x).lower() for x in (rt_info.get('selected') or [])]
        if sel and sel[0] in ('reverse', 'mem_forensics'):
            return [q]
        sc_map = getattr(self, 'question_subcluster', None) or {}
        lead_sc = sc_map.get(q) or {}
        if lead_sc.get('solo'):
            return [q]
        lead_cluster = lead_sc.get('cluster') or ''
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
                if crow.get('reopen_count', 0) > 0 or crow.get('solve') or crow.get('_group_isolated'):
                    continue
                cspec = self.specs.get(cand) or {}
                if cspec.get('evidence_mode') != 'free':
                    continue
                if tuple(sorted(cspec.get('media_ids') or [])) != lead_media:
                    continue
                cand_sc = sc_map.get(cand) or {}
                if cand_sc.get('solo'):
                    continue
                if lead_cluster and cand_sc.get('cluster') and cand_sc['cluster'] != lead_cluster:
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
        missing_rjson = {}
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
                raw_c = raw_v.get('confidence', action.get('confidence', 0.9))
                try:
                    conf = float(0.9 if raw_c is None else raw_c)
                except (TypeError, ValueError):
                    rejected_notes.append(f'{mq}:置信度格式无效')
                    continue
                mreason = str(raw_v.get('reason') or action.get('reason') or 'group_batch_solve').strip() or 'group_batch_solve'
                malts = list(raw_v['alternatives']) if isinstance(raw_v.get('alternatives'), list) else []
                mev = raw_v.get('evidence') if isinstance(raw_v.get('evidence'), list) and raw_v.get('evidence') else ev_list
            else:
                ans_val = raw_v
                raw_c = action.get('confidence', 0.9)
                try:
                    conf = float(0.9 if raw_c is None else raw_c)
                except (TypeError, ValueError):
                    conf = 0.9
                mreason = str(action.get('reason') or 'group_batch_solve').strip() or 'group_batch_solve'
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
                missing_rjson[mq] = ans_str
                rejected_notes.append(f'{mq}:result.json缺少或与"{ans_str[:24]}"不符')
                continue
            clean_ev = list(dict.fromkeys(
                [cid for cid in mev if cid in good_cids] if (text_cids and good_cids) else [cid for cid in mev if cid in cards]
            ))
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
                elif mspec.get('evidence_mode') == 'free' and (conf < 0.55 or bool(malts)):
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
            if missing_rjson and book.get('fmt_nudge', 0) < 2:
                rjson_sample = json.dumps({'answers': missing_rjson}, ensure_ascii=False, separators=(',', ':'))
                r.update(next_call=None, attempt=0)
                if r.get('closing'):
                    r['closing'] = False
                r['_fmt_grace'] = True
                book['feedback'] = (
                    f'所引回执缺少含 {rjson_sample} 的 result.json（无法复算）。'
                    f'请用一次 run_python 把上述 JSON 写入 result.json，并仅引用该最终回执重新提交 answers。'
                )[:340]
                book['fmt_nudge'] = book.get('fmt_nudge', 0) + 1
                self.counters['replans'] += 1
                return 'replan'
            r['_group_fmt_warned'] = True
            return self.replan(r, '批量提交未通过校验: ' + '; '.join(rejected_notes[:4])[:220], param_slip=True)
        book['fmt_nudge'] = 0; book['closing_nudge'] = 0; book['param_bad'] = 0; book['unknown_tool_bad'] = 0
        r.pop('_fmt_grace', None); r.pop('_group_fmt_warned', None)
        # Intra-group hard-question eject: honor explicit "defer"/"hard" QIDs so 1 hard question
        # is isolated into its own single-Q group / Pass-2 pool instead of stalling the block.
        raw_defer = action.get('defer') if action.get('defer') is not None else action.get('hard')
        if isinstance(raw_defer, str):
            raw_defer = [raw_defer]
        defer_set = set()
        if isinstance(raw_defer, list):
            for item in raw_defer:
                dq = str(item or '').strip().upper()
                if dq in allowed_qids and dq not in accepted_qids:
                    defer_set.add(dq)
        original_grp = list(r.get('_group_qids') or [q_lead])
        ejected_qids = []
        for dq in sorted(defer_set):
            if dq == q_lead or dq not in self.rows:
                continue
            drow = self.rows[dq]
            if self.done(drow) or drow.get('role') != 'solve':
                continue
            drow['_group_isolated'] = True
            with self._group_lock:
                if self._group_member_owner.get(dq) == q_lead:
                    self._group_member_owner.pop(dq, None)
            self.counters['group_hard_ejects'] += 1
            if (self.fast_sweep_tools > 0 and self.reopen_limit > 0
                    and drow.get('reopen_count', 0) == 0 and not drow.get('solve')):
                self.checkpoint(drow, 'budget_exhausted_checkpointed')
                self.save(drow, 'group_hard_eject')
            else:
                self.save(drow, 'group_hard_isolate')
            self._record_dynamic_split_event(
                'group_hard_eject', qid=dq, leader_qid=q_lead,
                deferred=(drow.get('reason') == 'pass1_deferred_hard'),
            )
            ejected_qids.append(dq)
        if q_lead in accepted_qids:
            # If the group already spent >= 3 successful tools and intentionally left a sibling
            # unsolved during partial submit, isolate that sibling so it runs solo next time.
            ok_tool_cnt = sum(1 for c in (r.get('receipts') or {}).get('solve') or [] if c.get('status') == 'ok')
            if ok_tool_cnt >= 3:
                for gm in original_grp:
                    if gm != q_lead and gm not in accepted_qids and gm not in defer_set and gm in self.rows:
                        gmrow = self.rows[gm]
                        if not self.done(gmrow) and not gmrow.get('solve'):
                            gmrow['_group_isolated'] = True
            self._release_group_members(q_lead)
            return 'tiered_fast_l2' if r.get('status') == 'verified_light' else 'group_batch_solved'
        # Partial batch submit: non-leader members accepted!
        remaining_grp = [
            gq for gq in original_grp
            if gq == q_lead or (gq not in defer_set and not self.done(self.rows.get(gq, {'status': 'pending'})))
        ]
        # If the leader itself was explicitly deferred OR is the sole leftover during closing,
        # eject the leader cleanly so the warm block handle immediately moves to the next batch!
        if q_lead in defer_set or (remaining_grp == [q_lead] and r.get('closing')):
            r['_group_isolated'] = True
            self._release_group_members(q_lead)
            self.counters['group_hard_ejects'] += 1
            self._record_dynamic_split_event(
                'group_hard_eject', qid=q_lead, leader_qid=q_lead,
                accepted_siblings=list(accepted_qids),
                reason='leader_deferred' if q_lead in defer_set else 'leader_closing_eject',
            )
            return self.checkpoint(r, 'budget_exhausted_checkpointed')
        if getattr(self, 'sessions', None) is not None and hasattr(self.sessions, 'reward_group_progress'):
            self.sessions.reward_group_progress(q_lead, len(accepted_qids))
        r['_group_partial_solved'] = int(r.get('_group_partial_solved') or 0) + len(accepted_qids)
        r['_group_qids'] = remaining_grp
        with self._group_lock:
            for gm in list(self._group_member_owner):
                if self._group_member_owner.get(gm) == q_lead and gm not in remaining_grp:
                    self._group_member_owner.pop(gm, None)
        eject_note = f'；已单摘难题 {ejected_qids} 到独立组延后' if ejected_qids else ''
        book['feedback'] = (
            f'已收录同组题 {accepted_qids}{eject_note}；请继续提交剩余题 {remaining_grp}'
            '（若某剩余题明显卡死需爆破/深度逆向，可直接 abstain 或附 "defer":["难题号"] 单摘延后，避免拖慢本板块）'
            + (f'（未通过项: {"; ".join(rejected_notes[:2])}）' if rejected_notes else '')
        )
        r.update(next_call=None, attempt=0)
        return 'replan'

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
            # Full-load Pass-1 Blocker Yield: when all solve slots are occupied (idle_slots == 0),
            # Event B cannot spawn an extra concurrent handle. If an active Pass-1 solve question
            # with >= 2 waiting siblings has stalled with 0 landed answers, nudge it into a single
            # closing submit turn (allowing partial submit + defer of the hard question) so it
            # yields the warm block handle to easy siblings instead of blocking a 30+ Q block!
            if self.fast_sweep_tools > 0 and self.reopen_limit > 0:
                base_yield_s = 210.0 if self.model_mode == 'local' else 150.0
                for rec in self.sessions.records.values():
                    if not (rec.active and rec.role == 'solve' and rec.block_id and rec.attempt == 0):
                        continue
                    if rec.qid in busy:
                        continue
                    rr = self.rows.get(rec.qid)
                    if (rr is None or rr.get('reopen_count', 0) > 0 or rr.get('solve')
                            or rr.get('closing') or rr.get('_full_load_yielded')
                            or rr.get('_group_partial_solved')):
                        continue
                    waiting = _waiting_siblings(rec.block_id, exclude_q=rec.qid)
                    if len(waiting) < 2:
                        continue
                    grp_len = len(rr.get('_group_qids') or [rec.qid])
                    need_s = base_yield_s + (60.0 if grp_len > 1 else 0.0)
                    need_turns = 7 if grp_len > 1 else 6
                    if rec.elapsed_s >= need_s and rec.model_turns >= need_turns:
                        rr['_full_load_yielded'] = True
                        rr['closing'] = True
                        bk_y = policy.ledger(rr)
                        bk_y['feedback'] = (
                            f'【满载板块让位收尾】本题已耗时 {int(rec.elapsed_s)}s（{rec.model_turns}轮）且同板块后方仍有 {len(waiting)} 道待解同胞题；'
                            '请立即基于已有回执提交已确认的答案（多题组可只交已解出题并附 "defer":["难题号"]），'
                            '未解出的难题将自动转入独立单题组延后深挖，释放本板块热会话给后续易题！'
                        )
                        self.counters['full_load_scout_yields'] += 1
                        rb = getattr(rec, 'root_block_id', None) or self.question_root_block.get(rec.qid)
                        if rb:
                            self.block_recon_ready.add(rb)
                        self._record_dynamic_split_event(
                            'full_load_yield', qid=rec.qid, root_block=rb, subblock=rec.block_id,
                            elapsed_s=round(rec.elapsed_s, 1), turns=rec.model_turns,
                            group_size=grp_len, waiting_siblings=len(waiting),
                        )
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
                # Tier- and subcluster-aware steal: prefer lowest-tier unblocked whole sub-clusters
                # that do not collide with the source handle's currently active sub-cluster.
                sc_map = getattr(self, 'question_subcluster', None) or {}
                active_clusters = {
                    (sc_map.get(rec.qid) or {}).get('cluster')
                    for rec in self.sessions.records.values()
                    if rec.active and rec.role == 'solve' and rec.block_id == sb_id
                }
                active_clusters.discard(None)
                chosen, stolen_clusters, steal_tier = pf_subcluster.select_work_steal_batch(
                    steal_pool, take_n, active_clusters, sc_map
                )
                if not chosen:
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
                    stolen_clusters=stolen_clusters, min_tier=steal_tier,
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

        # Tier-2 Reopen Pool: recover deferred/insufficient questions either globally once all
        # Tier-1 work is admitted, OR per-block as soon as a natural block finishes all its
        # pending questions and concurrency slots are free (so 1h runs actually recover Pass-1
        # deferred scout/hard questions instead of ending with reopens=0).
        if self.reopen_limit > 0 and not global_closing:
            win_cap = self.question_window if self.question_window > 0 else self.workers
            active_tier1 = [q for q, rr in self.rows.items()
                            if not self.done(rr) and q not in self.active_questions]
            cur_in_flight = len(self.active_questions) if self.question_window > 0 else len(busy)
            reopen_pool = []
            if not solve_only_phase and not active_tier1 and cur_in_flight < win_cap:
                reopen_pool = [
                    rr for q in self.order
                    if (rr := self.rows.get(q)) is not None and self.is_reopenable(rr)
                    and not any(self.rows[d]['status'] != 'verified' for d in self.specs[q]['deps'])
                ]
            elif cur_in_flight < win_cap and self.root_blocks:
                # Per-block early recovery: if a natural block has NO remaining pending/solving
                # questions and has pass1_deferred_hard / insufficient questions, recover them now!
                for rb_id, rb_qids in self.root_blocks.items():
                    has_unrun = any(
                        self.rows[bq]['status'] in ('pending', 'solving')
                        for bq in rb_qids if bq in self.rows
                    )
                    if has_unrun:
                        continue
                    for bq in rb_qids:
                        rr = self.rows.get(bq)
                        if rr is None or not self.is_reopenable(rr):
                            continue
                        if rr.get('status') in ('blocked', 'insufficient') and (
                            rr.get('reason') in ('pass1_deferred_hard', 'closing_timeout', 'budget_exhausted_checkpointed')
                            or rr.get('status') == 'insufficient'
                        ):
                            if not any(self.rows[d]['status'] != 'verified' for d in self.specs[bq]['deps']):
                                reopen_pool.append(rr)
            if reopen_pool:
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
                reopen_pool.sort(key=_reopen_rank)
                slots_free = max(0, win_cap - cur_in_flight)
                for rr in reopen_pool[:slots_free]:
                    self.reopen_row(rr)
                    if not solve_only_phase:
                        self.schedule_phase = 'reopen_sweep'

        if not global_closing:
            self._maybe_dynamic_split_blocks(busy, solve_only_phase)

        if self.question_window>0:
            for q in list(self.active_questions):
                rr=self.rows.get(q)
                if rr is None or self.done(rr) or (solve_only_phase and rr.get('role') == 'verify' and not rr.get('audit_pending')):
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
                        and not (solve_only_phase and rr.get('role') == 'verify' and not rr.get('audit_pending'))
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
                                and not (solve_only_phase and rr.get('role') == 'verify' and not rr.get('audit_pending'))
                                and not any(self.rows[d]['status']!='verified' for d in self.specs[q]['deps'])]
                    sc_map_adm = getattr(self, 'question_subcluster', None) or {}
                    def _cand_tier(cq):
                        if self.block_max_questions > 0 or self.rows[cq].get('role') != 'solve':
                            return 0
                        return int((sc_map_adm.get(cq) or {}).get('tier', 0))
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
                            _cand_tier(q),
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
            elif global_closing and not self.active_questions and not self.running and not any(rr.get('audit_pending') for rr in self.rows.values() if not self.done(rr)):
                self._finalize_global_closing()
                return
        if self.question_window <= 0 and global_closing and not self.running and not any(rr.get('audit_pending') for rr in self.rows.values() if not self.done(rr)):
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
            if kind != 'audit' and (not nudge_grace) and (min(per,remaining)<price+reserve or (kind=='model' and (calls<=0 or self.calls[q]>=self.cap))):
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
                                                      for c in cards if c.get('status')=='ok' and c.get('media_id')})))
            else: key=('model',self.model_key)
            if key in unavailable: continue
            if self.cancelled(): break
            role_now=r['role']
            if getattr(self,'sessions',None) is not None:
                sb=self.sessions.budget_state(q,role_now)
                if sb.get('over'):
                    # One-time active-progress grace (+2 tools / +1.5m) when a solve question just had
                    # productive tool:ok progress (prevents strangling Q1/Q4/Q35 1 step before answer).
                    solve_recs = (r.get('receipts') or {}).get('solve') or []
                    last_ok = bool(solve_recs and solve_recs[-1].get('status') == 'ok')
                    if (role_now == 'solve' and last_ok and int(book.get('consec_miss') or 0) == 0
                            and hasattr(self.sessions, 'grant_progress_grace')
                            and self.sessions.grant_progress_grace(q, role_now)):
                        sb = self.sessions.budget_state(q, role_now)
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


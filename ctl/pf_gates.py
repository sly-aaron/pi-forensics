"""Deterministic pre-submit gates, timezone probes, shared scratch facts, and zero-model/tiered eligibility.

Extracted from pf_runtime.py as GatesMixin so Runtime stays modular with 100% API compatibility.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

import pf_policy as policy
from pf_content_io import TOOLS as CONTENT_TOOLS
from pf_reason import (
    check_format as _reason_check_format,
    _answers_equivalent as _reason_answers_equivalent,
    _read_items as _reason_read_items,
    _values as _reason_values,
)
from pf_store import atomic, digest


def _is_multi_choice_spec(spec: dict) -> bool:
    qtype = str((spec or {}).get('question_type') or '').lower()
    if qtype in ('multi_choice', 'multiple_choice'):
        return True
    txt = str((spec or {}).get('text') or '')
    return ('多选' in txt) or ('不定项' in txt)


class GatesMixin:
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


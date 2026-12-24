"""Prompt builders and declarative control-plane projection (full / incremental / block-switch).

CONTROL_FIELD_SCOPE is the single source of truth declaring which control keys appear in
incremental continuation frames ('inc') and sibling block-switch frames ('switch'), preventing
silent control-field drops across prompt variants.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pf_experts
import pf_formats
import pf_policy as policy
import pf_understand as understand
from pf_content_io import TOOLS as CONTENT_TOOLS, CONTENT_TOOL_SPECS
from pf_reason import prompt
from pf_store import atomic

# Context budget for one model turn. Limits are checked as UTF-8 bytes and characters.
CONTEXT_LIMIT_BYTES = 64000
CONTEXT_LIMIT_CHARS = 42000
CONTEXT_STAGES = ((100, 12, 1400), (40, 10, 700), (10, 8, 320), (3, 6, 160))
CONTEXT_KEEP_TEXT = 240

# Single source of truth for control-plane field propagation across prompt variants.
# Any new control field added in control(r) should be declared here once.
CONTROL_FIELD_SCOPE: dict[str, tuple[str, ...]] = {
    'role': ('full', 'inc', 'switch'),
    'final_only': ('full', 'inc', 'switch'),
    'remaining_cost': ('full', 'inc', 'switch'),
    'remaining_s': ('full', 'inc', 'switch'),
    'ledger': ('full', 'inc', 'switch'),
    'verify_tier': ('full', 'inc'),
    'verify_notice': ('full', 'inc'),
    'reopen_hint': ('full', 'inc'),
    'reopen_brief': ('full',),
    'pivot_notice': ('full', 'inc', 'switch'),
    'harvest_notice': ('full', 'inc', 'switch'),
    'closing_notice': ('full', 'inc', 'switch'),
    'budget_warning': ('full', 'inc', 'switch'),
    'loaded_expert_playbook': ('full', 'inc', 'switch'),
    'scratch_dir': ('full', 'switch'),
    'meta_index': ('full', 'switch'),
    'session': ('full', 'switch'),
    'shared_scratch_files': ('full', 'switch'),
    'shared_scratch_note': ('full', 'switch'),
    'shared_facts': ('full', 'switch'),
    'shared_facts_note': ('full', 'switch'),
    'block_pitfalls': ('full', 'switch'),
    'block_pitfalls_note': ('full', 'switch'),
    'evidence_timezone': ('full', 'switch'),
    'timezone_rule': ('full', 'switch'),
    'block_siblings': ('full', 'switch'),
    'block_siblings_note': ('full', 'switch'),
    'group_specs': ('full', 'switch'),
    'group_solve_note': ('full', 'switch'),
    'recon_summary': ('full', 'switch'),
}


def control_keys_for(variant: str) -> tuple[str, ...]:
    """Return ordered control keys scoped to a prompt variant ('full' | 'inc' | 'switch')."""
    return tuple(k for k, scopes in CONTROL_FIELD_SCOPE.items() if variant in scopes)


class PromptsMixin:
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
                    '首轮请同时阅读 group_specs 全部题目，用 1~2 个综合 run_python 一次性提取并计算本组各题所需证据！'
                    '提交前务必用一次 run_python 把已算出的最终答案写入 result.json（格式 {"answers":{"Q1":"值1","Q2":"值2"}}），'
                    '然后仅引用该写入 result.json 的 call_id 提交 {"answers":{"Q1":{"answer":"值1","confidence":0.95,"reason":"..."},...},"evidence":["call_id"]}。'
                    '【难题单摘规则】若组内某题探查 3~4 轮仍卡住（如口令爆破/深度逆向/大文件），切勿被 1 道难题拖死整组！'
                    '立刻先算出并提交其余易题，并在提交 JSON 中附 "defer":["难题号"]，系统会自动把难题弹出为独立单题组延后深挖，本板块热会话立即推进下一批易题！'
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
                '【离线效率与 LC 1.7 优先规则】本地模型单步约20s，严禁逐层 lc_list 盲猜路径，严禁对 Dokan mounted_roots 做 os.walk！'
                '1) 磁盘镜像查文件/服务/配置/日志/SQLite 一律首轮直接用 lc_analyze：查插件结构化表用 results/rows、全盘找文件用 find（如 *.service/*.db/*.mdb/nginx）、看层级用 tree、搜内容用 grep(配 name 或精准 path)、读文件用 text、查库用 sqlite_tables/sqlite_query/sqlite_deleted；看图/截图直调内置 view_image(lc_file=...)；'
                '2) 单次 run_python 合并多表多字段探查，大文件/压缩包优先复用 inputs/manifest.json["prestudy"] 或 readonly_files 流式读取，禁整库递归 regipy walk；'
                '3) 本机取证 CLI 与 PF_TOOLS_DIR（lmdb_reader/mysql_ibd_reader/keychain_unlock/win_triage）已注入 PATH 可直接调用，耗时爆破/解包丢 bg_job 异步执行；'
                '4) 算出答案立刻在同一次脚本末尾写 result.json({"answer":值}) 或 print(json.dumps({"answer":值}))，严禁只 print 纯文本浪费轮次，力争 2~5 轮收敛。'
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
        if has_content:
            tools.update({k:CONTENT_TOOL_SPECS[k] for k in CONTENT_TOOLS if not (k == 'bg_job' and r.get('role') != 'solve')})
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
                    '【磁盘镜像 LC 1.7 优先边界】'
                    '1) 开案预研已跑完匹配插件（见 recon_summary.<镜像>.lc_results），优先用 lc_analyze(rows/results/run) 读结构化结果，用 lc_analyze(find/tree/grep(配name或精准path)/text/stat/hash/strings/streams/vss/sqlite_*/inspect/qr/timeline/unlock) 一步直达镜像内目标；严禁用 lc_list 逐层盲猜未知目录（如 Deepin OSTree），严禁在 run_python 中对 Dokan mounted_roots 做 os.walk；图片/截图识字直接调内置多模态 view_image(lc_file={"file":镜像ID,"path":"/镜像内路径"})（勿调 lc_analyze(ocr)）；'
                    '2) 仅外部独立工具（LMDB→lmdb_reader、LevelDB→win_triage、MySQL裸.ibd/binlog→mysql_ibd_reader、加密容器/iOS备份→keychain_unlock/hashcat/bg_job）才直读 inputs/manifest.json["mounted_roots"]；'
                    '3) 最终答案用 run_python 写入 result.json（单题 {"answer":值} 或题群 {"answers":{...}}）提交，中间产物存 scratch/ 供同板块复用。'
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
        # Promote grouped sibling questions directly into the top-level prompt spec (like bare DSH)
        # so the model treats all K grouped questions as equal first-class tasks on Turn 0.
        grp_specs = control.get('group_specs')
        if r['role'] == 'solve' and isinstance(grp_specs, list) and len(grp_specs) > 1:
            parts = [f'【同源题群批解模式：本批共 {len(grp_specs)} 道同检材题目，请一次性联合提取并在 result.json({{"answers":{{...}}}}) 批量提交】']
            for gs in grp_specs:
                fmt_s = f'（格式：{gs["output_format"]}）' if gs.get('output_format') else ''
                parts.append(f'### {gs["qid"]}{fmt_s}\n{gs.get("text") or ""}')
            spec = dict(spec, text='\n\n'.join(parts))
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
        lean = {k: ctrl.get(k) for k in control_keys_for('inc') if k in ctrl}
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
        lean = {k: ctrl.get(k) for k in control_keys_for('switch') if k in ctrl}
        if bool(self.content._sources):
            disc = self.content.discovery()
            scoped = self.content_scope(r)
            if scoped and len(scoped) < len(self.content._sources):
                disc = {'files': [f for f in disc['files'] if f['id'] in scoped], 'truncated': False}
            lean['content'] = disc
        elif self.catalog:
            scope_m = set(spec.get('media_ids') or [])
            lean['catalog'] = [x for x in self.catalog if not scope_m or x.get('id') in scope_m][:12]
        spec_out = {k: spec[k] for k in ('qid', 'text', 'question_type', 'answer_type', 'output_format',
                                         'media_ids', 'require_artifact', 'evidence_mode', 'intent') if k in spec}
        grp_specs = lean.get('group_specs')
        is_grp_switch = bool(role == 'solve' and isinstance(grp_specs, list) and len(grp_specs) > 1)
        if is_grp_switch:
            parts = [f'【同源题群批解模式：本批共 {len(grp_specs)} 道同子簇同检材题目，请一次性联合提取并在 result.json({{"answers":{{...}}}}) 批量提交】']
            for gs in grp_specs:
                fmt_s = f'（格式：{gs["output_format"]}）' if gs.get('output_format') else ''
                parts.append(f'### {gs["qid"]}{fmt_s}\n{gs.get("text") or ""}')
            spec_out['text'] = '\n\n'.join(parts)
        payload = dict(
            session_id=rec.session_id,
            block_switch=True,
            block_id=rec.block_id,
            previous_qid=prev_qid,
            spec=spec_out,
            observations=[],
            facts=facts,
            control=lean,
        )
        batch_hint = (
            '本次为同子簇多题批解，请在脚本末尾统一写入 result.json({"answers":{"题号":"值",...}}) 并批量提交（卡壳难题可附 "defer":["难题号"] 单摘）。'
            if is_grp_switch else
            '请为本题独立执行工具并在同一次脚本内直接写入 result.json({"answer":值})（或末行 print JSON）后提交，避免只打印纯文本再补跑。'
        )
        prefix = (
            f'板块共享会话切换至下一批 {r["qid"]}（同板块前题为 {prev_qid}）：'
            '同源镜像目录树、工具契约与 scratch/ 中间产物均已保留在当前会话与工作区中，可直接复用已有发现与 scratch/ 文件。'
            f'注意：严禁引用前题的 call_id 作为本次 evidence；{batch_hint}'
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
        # Attach fresh block-level shared_facts (passwords/keys/mount paths discovered by
        # sibling sub-clusters while this hard question was deferred) for Pass-2 handoff.
        try:
            sf = self._shared_scratch_facts(r['qid'], 'solve')
            if isinstance(sf, dict) and sf:
                brief['shared_facts_available'] = sf
        except Exception:
            pass
        return brief


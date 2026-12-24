"""Structured expert knowledge packages restored from legacy chain SKILLs.

The old 8 chains + open_ended under ``.agents/skills/chains/<id>/SKILL.md`` are
parsed into JSON-ready packages:
``expert_id/input_types/route_keywords/capability_requires/budget_hint/
verify_profile/guidance/exit_conditions``.  An expert package is *advisory*:
it suggests an entry path, tools and exit clauses; it is never a tool
allow-list and never grants data access.  Runtime injects at most two relevant
packages as bounded guidance; ``open_ended`` is always available as fallback.
"""
from __future__ import annotations

import math
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]

META = {
    'mem_forensics': {
        'route_keywords': ['内存', '内存镜像', '内存取证', 'volatility', '.raw', '.mem', '.dmp',
                           '.vmem', 'lsass', 'malfind', 'pslist', 'pstree', 'psscan', 'hashdump',
                           '内存转储', '勒索', 'ransom', '密钥标记'],
        'input_types': ['memory_dump'], 'capability_requires': ['memory_analysis'],
        'route_hints': ['memory'], 'budget_hint': 'medium-high',
        'verify_profile': 'independent_recompute',
        'tools': ['volatility3', 'memprocfs', 'strings'],
    },
    'net_traffic': {
        'route_keywords': ['pcap', 'pcapng', '流量', '数据包', '网络封包', '封包', '抓包', '报文',
                           '回连', 'c2', '五元组', '端口', 'dns', 'http', 'tcp', 'udp', 'tls',
                           'usb pcap', 'wireshark', 'tshark', '源ip', '目的ip', '攻击ip'],
        'input_types': ['pcap_capture', 'pcapng_capture'], 'capability_requires': ['pcap_analysis'],
        'route_hints': ['network'], 'budget_hint': 'medium',
        'verify_profile': 'independent_recompute',
        'tools': ['tshark'],
    },
    'file_stego': {
        'route_keywords': ['隐写', 'lsb', '图片', '音频', '压缩包', '文件尾', '容器', 'binwalk',
                           '密码', '加密', 'stego', 'zsteg', 'steghide', 'mp3stego', 'ocr',
                           '二维码', 'qr', '频谱', '波形', '位平面', 'bitplane', 'exif',
                           '魔数', '未知文件', '无扩展名', '压缩', '文档',
                           'veracrypt', '隐藏卷', '加密卷', '解密', '口令'],
        'input_types': ['png_image', 'jpeg_image', 'gif_image', 'bmp_image', 'webp_image',
                        'zip_archive', 'tar_archive', 'pdf_document', 'office_document',
                        'audio_video', 'unknown_binary'],
        'capability_requires': ['archive_list', 'metadata'],
        'route_hints': ['misc', 'files'], 'budget_hint': 'medium',
        'verify_profile': 'independent_recompute',
        'tools': ['exiftool', 'ffprobe', 'sevenzip', 'strings', 'jadx', 'apktool', 'olevba'],
    },
    'mobile_app_db': {
        'route_keywords': ['微信', 'whatsapp', 'telegram', 'qq', '手机', 'ios', 'android',
                           '备份', '聊天', '联系人', 'app', 'apk', '应用数据', 'imessage',
                           '相簿', '相片'],
        'input_types': ['sqlite_db', 'apk_archive'], 'capability_requires': ['records'],
        'route_hints': ['records'], 'budget_hint': 'high',
        'verify_profile': 'independent_recompute',
        'tools': ['jadx', 'apktool', 'ileapp', 'aleapp'],
    },
    'server_db': {
        'route_keywords': ['服务器', '数据库', 'mysql', 'mariadb', 'nginx', 'apache', 'docker',
                           '站点', 'sql', 'web', '后台', 'php', 'redis', 'mongodb', '订单',
                           '字段', '交易', '表格', '数据表', '账单', '统计'],
        'input_types': ['sqlite_db', 'csv_table', 'json_data', 'text'],
        'capability_requires': ['records'],
        'route_hints': ['records'], 'budget_hint': 'medium',
        'verify_profile': 'independent_recompute',
        'tools': ['mysql', 'sqlite3'],
    },
    'reverse': {
        'route_keywords': ['apk', 'jar', 'exe', 'dll', 'so', 'dex', 'abc', '逆向', '加固', '脱壳',
                           '反编译', 'jadx', 'ida', 'dnspy', '协议还原', '木马', '恶意样本',
                           '远控', 'rat', 'c2', '互斥体', 'mutex', 'pyinstaller', '涉诈',
                           'shellcode', 'webshell', '宏'],
        'input_types': ['pe_executable', 'elf_executable', 'macho_executable', 'dex_bytecode',
                        'apk_archive', 'java_class', 'unknown_binary'],
        'capability_requires': ['binary_strings'],
        'route_hints': ['general'], 'budget_hint': 'medium-high',
        'verify_profile': 'independent_recompute',
        'tools': ['malware_triage', 'diec', 'pyinstxtractor', 'upx', 'jadx', 'apktool', 'idat', 'strings'],
    },
    'timeline_log': {
        'route_keywords': ['evtx', '日志', '时间线', '事件', '登录', '关机', '开机',
                           '时间戳', 'syslog', 'auth.log', 'journal', 'timeline'],
        'input_types': ['evtx_log', 'text'], 'capability_requires': ['evtx_timeline'],
        'route_hints': ['timeline'], 'budget_hint': 'medium',
        'verify_profile': 'time_normalized',
        'tools': ['hayabusa', 'chainsaw', 'plaso_log2timeline'],
    },
    'win_artifact': {
        'route_keywords': ['windows', '注册表', 'registry', 'ntuser', 'usb', '浏览器', 'prefetch',
                           'amcache', 'shimcache', 'recentdocs', 'userassist', '回收站',
                           'recycle', '$recycle', 'sam', 'ntds', 'mft', '$mft',
                           '文件系统', 'lnk', 'jumplist', '事件日志',
                           'bitlocker', '恢复密钥', '加密盘', 'timeline', '剪贴板',
                           '挖矿', '矿工', 'xmrig', '门罗', '钱包', 'metamask', '微信'],
        'input_types': ['registry_hive', 'evtx_log', 'disk_image'],
        'capability_requires': ['registry_analysis'],
        'route_hints': ['timeline', 'files'], 'budget_hint': 'medium-high',
        'verify_profile': 'cross_source',
        'tools': ['win_triage', 'regipy', 'hayabusa', 'chainsaw', 'mftbrowser'],
    },
    'open_ended': {
        'route_keywords': ['未知', '无扩展名', '混合', '其他'], 'input_types': [],
        'capability_requires': [], 'route_hints': ['general', 'open_ended'],
        'budget_hint': 'medium', 'verify_profile': 'adaptive',
        'tools': [],
    },
}

ROUTE_TO_EXPERT = {
    'misc': 'file_stego', 'timeline': 'timeline_log', 'records': 'server_db',
    'files': 'file_stego', 'general': 'open_ended',
}

# Session-level default budgets attached to an expert package. They are
# *starting quotas* for one (qid, role) session; the Runtime's global/task
# cost pool and fairness caps still apply and can extend via request_budget.
# Values are deliberately generous enough not to interfere with short tasks;
# they prevent one expert session from running away on a long/pathological
# question. Units follow Runtime cost accounting (model step = 1, tool step =
# 0.3 + bounded source MiB charge).
BUDGET_PROFILES = {
    'low': {'soft_cost': 18.0, 'hard_cost': 42.0, 'max_tool_calls': 30,
            'max_session_minutes': 15.0, 'context_chars': 36000},
    'medium': {'soft_cost': 28.0, 'hard_cost': 60.0, 'max_tool_calls': 42,
               'max_session_minutes': 20.0, 'context_chars': 36000},
    'medium-high': {'soft_cost': 36.0, 'hard_cost': 75.0, 'max_tool_calls': 50,
                    'max_session_minutes': 25.0, 'context_chars': 36000},
    'high': {'soft_cost': 42.0, 'hard_cost': 90.0, 'max_tool_calls': 60,
             'max_session_minutes': 30.0, 'context_chars': 36000},
}

_SECTION_ORDER = ('入口判断', '主路径', '分支', '陷阱', '自检')
# Safety guardrail only (prevents runaway >4KB single sections; never clips normal SKILL.md playbooks).
_MAX_SECTION_CHARS = 4000
_CACHE = {}


def _parse_skill(text):
    meta = {}
    body = text
    if text.lstrip('\ufeff').startswith('---'):
        parts = re.split(r'^---\s*$', text.lstrip('\ufeff'), maxsplit=2, flags=re.M)
        if len(parts) == 3:
            _, header, body = parts
            for line in header.splitlines():
                key, sep, val = line.partition(':')
                if sep and key.strip() in ('name', 'description'):
                    meta[key.strip()] = val.strip().strip('"\'')
    sections = {}
    current = None
    buffer = []
    for line in body.splitlines():
        if line.startswith('## '):
            if current is not None:
                sections[current] = '\n'.join(buffer).strip()
            current = line[3:].strip()
            buffer = []
        elif current is not None:
            buffer.append(line)
    if current is not None:
        sections[current] = '\n'.join(buffer).strip()
    return meta, sections


def _clip(text, limit=_MAX_SECTION_CHARS):
    text = re.sub(r'\n{3,}', '\n\n', str(text or '').strip())
    return text if len(text) <= limit else text[:limit - 1] + '…'


def load_packages(root=None):
    base = Path(root or ROOT)
    chain_dir = base / '.agents' / 'skills' / 'chains'
    key = str(chain_dir)
    if key in _CACHE:
        return _CACHE[key]
    packages = {}
    for expert_id, meta in META.items():
        skill = chain_dir / expert_id / 'SKILL.md'
        try:
            raw = skill.read_text(encoding='utf-8-sig') if skill.is_file() else ''
        except OSError:
            raw = ''
        parsed_meta, sections = _parse_skill(raw)
        title = parsed_meta.get('name', 'chain-' + expert_id)
        description = parsed_meta.get('description', '')
        guidance = {}
        for name in _SECTION_ORDER:
            if name in sections:
                guidance[name] = _clip(sections[name])
        # Keep extra sections (e.g., Windows 加密卷与残留配置, 数据恢复顺序) in guidance.
        for name, text in sections.items():
            if name not in guidance and not name.startswith('退出'):
                guidance[name] = _clip(text, 1600)
        exit_text = '证据不足或当前专家链路不匹配时，直接输出合法 JSON：{"action":"load_expert","name":"<其他专家>"} 或 {"abstain":true,"gap":"artifact_missing","reason":"..."}（严禁输出非 JSON 的 STATUS: EXIT 文本）。'
        packages[expert_id] = {
            'expert_id': expert_id,
            'title': title,
            'description': description,
            'source': f'.agents/skills/chains/{expert_id}/SKILL.md' if raw else '',
            'input_types': list(meta['input_types']),
            'route_keywords': list(meta['route_keywords']),
            'capability_requires': list(meta['capability_requires']),
            'route_hints': list(meta['route_hints']),
            'budget_hint': meta['budget_hint'],
            'budget_profile': dict(BUDGET_PROFILES[meta['budget_hint']]),
            'verify_profile': meta['verify_profile'],
            'tools_hint': list(meta['tools']),
            'guidance': guidance,
            'exit_conditions': exit_text or '证据不足或链路假设不符时输出缺口并切换专家/请求能力。',
            'advisory': True,
        }
    _CACHE[key] = packages
    return packages


def _text_of(spec):
    parts = [str(spec.get('text', '')),
             str((spec.get('intent') or {}).get('route', '')),
             ' '.join((spec.get('intent') or {}).get('filenames', []) or [])]
    return ' '.join(parts).casefold()


def _carrier_expert_for_disk_image(text: str) -> str:
    """Pick the best filesystem/OS entry expert when evidence is a mounted disk image."""
    t = str(text or '').casefold()
    if any(k in t for k in ('iphone', 'ios', 'android', 'whatsapp', 'wechat', '微信', '手机备份', 'fc-01')):
        return 'mobile_app_db'
    if any(k in t for k in ('windows', 'ntuser', 'registry', '注册表', 'evtx', 'mft', 'sam', 'c:\\', 'com-01')):
        return 'win_artifact'
    return 'server_db'


def _kw_in_text(kw: str, text: str) -> bool:
    k = kw.casefold()
    # Dot-prefixed file extensions ('.raw', '.mem', '.dmp', '.vmem', '.pcap') follow
    # alphanumeric stem characters (e.g. 'mem.raw'), so only guard the right boundary.
    if k.startswith('.') and k.isascii():
        return bool(re.search(re.escape(k) + r'(?![a-z0-9])', text))
    # Short/ASCII keywords (like 'so', 'dex', 'rat', 'exe', 'ida', 'sam', 'app', 'c2')
    # must match on ASCII token boundaries so 'json'/'index'/'operation'/'sample' don't misroute.
    if k.isascii():
        return bool(re.search(r'(?<![a-z0-9])' + re.escape(k) + r'(?![a-z0-9])', text))
    return k in text


def select(spec, kinds=None, limit=2, reroute=False, context_hint='', carrier_is_disk_image=False, block_chain=''):
    """Rank expert packages for one QuestionSpec; advisory only."""
    if reroute:
        return ['open_ended']
    packages = load_packages()
    text = (_text_of(spec) + ' ' + str(context_hint or '')).casefold()
    kinds = set(kinds or spec.get('artifact_kinds') or [])
    intent = spec.get('intent') or {}
    route = intent.get('route', '')
    hints = {route}
    bchain = str(block_chain or '').strip()
    scores = {}
    for eid, pkg in packages.items():
        if eid == 'open_ended':
            continue
        score = 0
        for kw in pkg['route_keywords']:
            if _kw_in_text(kw, text):
                score += 2
        score += 3 * len(kinds.intersection(pkg['input_types']))
        if any(h in pkg['route_hints'] for h in hints if h):
            score += 1
        if 'misc' in hints and eid == 'file_stego':
            score += 1
        if bchain and bchain != 'open_ended' and eid == bchain:
            score += 4
        if eid == 'win_artifact' and any(tok in text for tok in ('bitlocker', '恢复密钥', 'xmrig', '门罗币', 'activitiescache')):
            score += 4
        if eid == 'net_traffic' and any(tok in text for tok in ('.pcap', '.pcapng', '网络封包', '流量包', '抓包')):
            score += 6
        scores[eid] = score
    ordered = sorted(scores, key=lambda e: (-scores[e], -len(packages[e]['input_types']), e))
    chosen = [e for e in ordered[:limit] if scores[e] >= 2]
    if not chosen:
        chosen = [ROUTE_TO_EXPERT.get(route, 'open_ended')]
    # Carrier-first rule: if authorized evidence is a disk image (no bare pcap/pcapng file)
    # yet net_traffic ranked first, enter via the disk/OS carrier expert first and keep
    # net_traffic as the secondary on-demand playbook via load_expert.
    has_bare_pcap = bool(re.search(r'\.(?:pcapng|pcap|cap)(?:$|\s|[,;)])', str(context_hint or '').casefold()))
    if carrier_is_disk_image and not has_bare_pcap and bchain != 'net_traffic' and chosen and chosen[0] == 'net_traffic':
        carrier = _carrier_expert_for_disk_image(text)
        rest = [e for e in chosen if e != carrier]
        chosen = [carrier] + rest
    return chosen[:limit]


def guidance(expert_id, capability_inventory=None):
    packages = load_packages()
    pkg = packages.get(expert_id) or packages['open_ended']
    doc = dict(pkg)
    if capability_inventory is not None:
        missing = []
        available = []
        for cap in doc['capability_requires']:
            entry = capability_inventory.get(cap)
            if isinstance(entry, dict) and entry.get('available'):
                available.append(cap)
            else:
                missing.append(cap)
        doc['satisfied_capabilities'] = available
        doc['missing_capabilities'] = missing
    return doc


def playbook(expert_id, capability_inventory=None):
    """Compact on-demand expert playbook returned by in-session load_expert."""
    g = guidance(expert_id, capability_inventory)
    # Include extra domain sections (e.g. 数据恢复顺序, Windows 加密卷与残留配置) too!
    sections = {k: v for k, v in (g.get('guidance') or {}).items() if v}
    return {
        'schema': 'pf-expert-playbook-v1',
        'expert_id': g['expert_id'],
        'title': g['title'],
        'description': g.get('description', ''),
        'verify_profile': g['verify_profile'],
        'capability_requires': g['capability_requires'],
        'missing_capabilities': g.get('missing_capabilities', []),
        'guidance': sections,
        'exit_conditions': g.get('exit_conditions', '')[:240],
        'cli_note': '外部 CLI（如 tshark/exiftool/volatility/7z）严禁直接作为 tool 名调用；须经 run_python 读 PF_META_DIR/tools_index.json 后用 run_command/run_python/run_adapter 执行。',
        'advisory': True,
    }


def export_playbooks(target_dir, root=None):
    """Write all expert playbooks and a 1-line index under PF_META_DIR/experts/."""
    import json
    base = Path(target_dir)
    base.mkdir(parents=True, exist_ok=True)
    packages = load_packages(root)
    index = {}
    for eid, pkg in packages.items():
        md_lines = [f"# {pkg.get('title', eid)} ({eid})", '', pkg.get('description', ''), '']
        for sec, body in (pkg.get('guidance') or {}).items():
            md_lines.extend([f"## {sec}", body, ''])
        if pkg.get('exit_conditions'):
            md_lines.extend(['## 退出条款', pkg['exit_conditions'], ''])
        md_path = base / f'{eid}.md'
        md_path.write_text('\n'.join(md_lines), encoding='utf-8')
        index[eid] = {
            'title': pkg.get('title', eid),
            'description': pkg.get('description', '')[:160],
            'verify_profile': pkg.get('verify_profile', 'independent_recompute'),
            'file': str(md_path),
        }
    (base / 'index.json').write_text(
        json.dumps({'schema': 'pf-experts-index-v1', 'experts': index}, ensure_ascii=False, indent=2),
        encoding='utf-8',
    )
    return index


def prompt_payload(spec, kinds=None, capability_inventory=None, reroute=False,
                   forced_expert=None, context_hint='', carrier_is_disk_image=False,
                   suggested_load_experts=None, loaded_experts=None, block_chain=''):
    """Compact guidance block injected into control.expert (bounded size)."""
    if forced_expert:
        ids = [str(forced_expert)]
    else:
        ids = select(spec, kinds=kinds, reroute=reroute, context_hint=context_hint,
                     carrier_is_disk_image=carrier_is_disk_image, block_chain=block_chain)
    items = []
    for eid in ids:
        g = guidance(eid, capability_inventory)
        # Deliver all parsed guidance sections including domain-specific sections
        # (e.g. 数据恢复顺序, Windows 加密卷与残留配置), excluding only 自检 to save tokens.
        guidance_sections = {k: v for k, v in (g.get('guidance') or {}).items()
                             if k != '自检' and v}
        items.append({
            'expert_id': g['expert_id'], 'title': g['title'],
            'capability_requires': g['capability_requires'],
            'missing_capabilities': g.get('missing_capabilities', []),
            'verify_profile': g['verify_profile'],
            'tools_hint': g['tools_hint'],
            'guidance': guidance_sections,
            'exit_conditions': g.get('exit_conditions', '')[:240],
            'advisory': True,
        })
    avail = [e for e in META if e != 'open_ended']
    payload = {
        'schema': 'pf-experts-v1', 'selected': ids, 'advisory': True,
        'note': '专家包仅提供建议路径/陷阱，不是工具白名单；任何已登记能力均可使用。发现镜像内嵌流量包/压缩包/数据库/日志/APK等子载体时，可在同会话调用 {"action":"load_expert","name":"<expert_id>"} 按需加载手册（不切会话、保缓存）。',
        'available_experts': avail,
        'packages': items,
    }
    if loaded_experts:
        payload['loaded_experts'] = list(loaded_experts)
    sugg = [e for e in (suggested_load_experts or []) if e in META and e not in ids and e not in (loaded_experts or [])]
    if sugg:
        payload['suggested_load_experts'] = sugg
        payload['next_stage_hint'] = (
            f'当前检材为整盘镜像，目标涉及子载体（建议后续加载：{", ".join(sugg)}）。'
            f'请先按当前载体定位镜像内目标文件并落盘 scratch/，找到后再同会话调用 '
            f'{{"action":"load_expert","name":"{sugg[0]}"}} 获取专项分析手册。'
        )
    return payload


def session_profile(expert_id, capability_inventory=None, spec=None):
    """Return the executable session profile for one expert.

    The package remains advisory for tool permissions (tools stay visible), but
    its knowledge start, budget profile and verify profile are *session data*
    consumed by the Runtime/SessionManager and adjudicator.
    """
    packages = load_packages()
    pkg = packages.get(expert_id) or packages['open_ended']
    doc = {
        'schema': 'pf-expert-session-profile-v1',
        'expert_id': pkg['expert_id'],
        'expert_title': pkg.get('title', ''),
        'knowledge': {k: v for k, v in (pkg.get('guidance') or {}).items() if v},
        'exit_conditions': pkg.get('exit_conditions', ''),
        'budget_profile': dict(pkg.get('budget_profile') or BUDGET_PROFILES['medium']),
        'verify_profile': pkg.get('verify_profile', 'independent_recompute'),
        'capability_requires': list(pkg.get('capability_requires', [])),
        'tools_hint': list(pkg.get('tools_hint', [])),
        'advisory': True,
    }
    if isinstance(spec, dict):
        # A QuestionSpec may override the default profile; the package still
        # supplies the knowledge/exit clauses.
        override = spec.get('budget_profile')
        if isinstance(override, dict):
            merged = dict(doc['budget_profile'])
            for key in ('soft_cost', 'hard_cost', 'max_tool_calls',
                        'max_session_minutes', 'context_chars'):
                val = override.get(key)
                if (isinstance(val, (int, float)) and not isinstance(val, bool)
                        and math.isfinite(val) and val > 0):
                    merged[key] = val
            doc['budget_profile'] = merged
        if isinstance(spec.get('verify_profile'), str) and spec['verify_profile']:
            doc['verify_profile'] = spec['verify_profile'][:64]
    if capability_inventory is not None:
        missing, satisfied = [], []
        for cap in doc['capability_requires']:
            entry = capability_inventory.get(cap)
            if isinstance(entry, dict) and entry.get('available'):
                satisfied.append(cap)
            else:
                missing.append(cap)
        doc['satisfied_capabilities'] = satisfied
        doc['missing_capabilities'] = missing
    return doc


def routing(spec, kinds=None, capability_inventory=None, context_hint='', carrier_is_disk_image=False, block_chain=''):
    """Deterministic routing record persisted with the run (advisory)."""
    raw_selected = select(spec, kinds=kinds, context_hint=context_hint, carrier_is_disk_image=False, block_chain=block_chain)
    pkg = prompt_payload(spec, kinds=kinds, capability_inventory=capability_inventory,
                         context_hint=context_hint, carrier_is_disk_image=carrier_is_disk_image,
                         block_chain=block_chain)
    selected = list(pkg['selected'])
    primary = selected[0] if selected else 'open_ended'
    route = (spec.get('intent') or {}).get('route', 'general')
    fallback = selected[1] if len(selected) > 1 else 'open_ended'
    suggested_load = []
    if carrier_is_disk_image and raw_selected and raw_selected[0] != primary and raw_selected[0] != 'open_ended':
        suggested_load = [raw_selected[0]]
    profile = session_profile(primary, capability_inventory=capability_inventory, spec=spec)
    return {'schema': 'pf-expert-routing-v1', 'selected': selected,
            'primary': primary, 'fallback': fallback,
            'suggested_load_experts': suggested_load,
            'carrier_is_disk_image': bool(carrier_is_disk_image),
            'route': route, 'input_kinds': sorted(set(kinds or [])),
            'budget_profile': profile['budget_profile'],
            'verify_profile': profile['verify_profile'],
            'capability_requires': profile['capability_requires'],
            'missing_capabilities': profile.get('missing_capabilities', []),
            'advisory': True}


def catalog(root=None):
    packages = load_packages(root)
    return {eid: {k: v for k, v in pkg.items() if k != 'guidance'} for eid, pkg in packages.items()}


__all__ = ['META', 'ROUTE_TO_EXPERT', 'BUDGET_PROFILES', 'load_packages', 'select', 'guidance',
           'playbook', 'export_playbooks', 'prompt_payload', 'session_profile', 'routing', 'catalog']

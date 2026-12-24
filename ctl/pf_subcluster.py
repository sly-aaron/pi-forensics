"""Two-level block/sub-cluster classification and tier-aware work-stealing helpers.

Architecture:
  - Level 1 (Natural Root Block, e.g. B1..B5):
      Defines the SHARED BRAIN boundary — one shared scratch/ directory, one
      shared_facts.json key/clue ledger, and one pitfall memory per natural case
      block so keys uncovered on a host disk flow effortlessly to secondary
      carriers (USB/mobile backups/encrypted containers).
  - Level 2 (Semantic Carrier/Topic Sub-Cluster inside each Root Block):
      Defines the BATCHING and PARALLELISM boundary:
        * Rule A: group_size>1 batches ONLY combine questions from the SAME
          sub-cluster (never mixing e.g. systemd config with VeraCrypt/Huawei).
        * Rule B: multi-tier blocks stably order Tier-0 (primary host & key
          discovery) ahead of Tier-1 (secondary carriers / dependent chains) and
          Tier-2 (downstream encrypted containers) so key-unlock chains flow
          naturally.
        * Rule C: Event C work-stealing steals lowest-tier, non-colliding whole
          sub-clusters first instead of blindly slicing the block tail.
"""
from __future__ import annotations

import re
from collections import OrderedDict
from typing import Any

# Generic carrier cues (language-agnostic DFIR terms, not exam-specific).
_RE_VC_HIDDEN = re.compile(
    r'隐藏卷|隐蔽卷|hidden\s*volume|outer\s*and\s*hidden', re.I
)
_RE_VC_OUTER = re.compile(
    r'veracrypt|外层卷|加密卷|加密容器|保险箱|truecrypt|\.vc\b|\.tc\b', re.I
)
_RE_USB_CARRIER = re.compile(
    r'u盘|u\s*盘|移动硬盘|优盘|闪存盘|bitlocker|usb\s*(?:drive|disk|partition)|加密分区', re.I
)
_RE_IOS_CARRIER = re.compile(
    r'苹果备份|iphone\s*备份|ios\s*备份|itunes\s*备份|苹果手机|苹果微信|苹果照片|icloud|manifest\.plist', re.I
)
_RE_ANDROID_CARRIER = re.compile(
    r'华为备份|华为手机|华为微信|鸿蒙|harmonyos|安卓备份|android\s*备份|小米备份|miui|oppo|vivo', re.I
)
_RE_VIDEO_DEP = re.compile(
    r'附件.*视频|视频.*画面|配音|成片|第\s*1\s*题.*(?:目标|视频|成片)|上一题|前述目标', re.I
)
_RE_PC_HOST = re.compile(
    r'计算机|电脑|桌面|deepin|ubuntu|centos|windows|主机|服务器|浏览器|自启服务|systemd|/etc/|nginx|mysql|redis|ssh', re.I
)

# Generic topic cues within a carrier.
_RE_TOPIC_REVERSE = re.compile(
    r'逆向|反编译|反汇编|加壳|脱壳|木马|外联|导入表|pe文件|elf\b|apk\b|dex\b|\.so\b|\.exe\b|flag\.enc|静态分析|动态调试', re.I
)
_RE_TOPIC_CRYPTO = re.compile(
    r'口令|密码|密钥|恢复密钥|解密|解锁|加密\s*rar|加密\s*zip|加密\s*7z|爆破|hashcat|john|passphrase|pin码', re.I
)
_RE_TOPIC_SYS = re.compile(
    r'自启|服务|systemd|单元文件|cron|计划任务|fstab|挂载|卷序列号|分区|uuid|nginx|apache|docker|ssh|登录|'
    r'用户|sudo|环境变量|ip地址|端口|主机名|时区|内核|版本|git|提交|commit|reflog|防火墙|iptables|注册表|prefetch|evtx|lnk', re.I
)
_RE_TOPIC_APP_DB = re.compile(
    r'数据库|sqlite|mysql|lmdb|leveldb|日记|日历|账本|聊天|微信|qq|通话|短信|通讯录|联系人|备忘录|笔记|'
    r'邮件|邮箱|账户|账号|网盘|浏览器|历史记录|书签|下载|闪传|安装包|构建号|序列号|备份清单|备份时间|登录账号|订单|单据|台账|分享链接', re.I
)
_RE_TOPIC_MEDIA = re.compile(
    r'照片|图片|截图|经度|纬度|exif|二维码|qr|ocr|隐写|png|jpg|jpeg|bmp|音频|录音|视频|回收站|已删除|被删除|恢复.*文件', re.I
)


def _source_carrier_tag(src_name: str, src_path: str = '') -> str:
    s = f'{src_name} {src_path}'.lower()
    if any(k in s for k in ('huawei', 'harmony', 'android', 'xiaomi', 'miui', 'oppo', 'vivo')):
        return 'android_huawei'
    if any(k in s for k in ('ios', 'iphone', 'itunes', 'apple')):
        return 'ios_backup'
    if any(k in s for k in ('usb', 'udisk', 'bitlocker')):
        return 'usb'
    if any(k in s for k in ('video', '.mp4', '.mov', '.avi', '.mkv')):
        return 'video'
    if any(k in s for k in ('pcap', 'pcapng', 'traffic')):
        return 'net'
    if any(k in s for k in ('rev', 'malware', '.exe', '.elf', '.apk')):
        return 'reverse'
    return 'host'


def _block_has_multi_carriers(qids: list[str], specs: dict[str, dict], content_bridge: Any) -> set[str]:
    """Return distinct carrier tags present across the media sources of this root block."""
    tags: set[str] = set()
    sources = getattr(content_bridge, '_sources', None) or {}
    for q in qids:
        sp = specs.get(q) or {}
        for mid in (sp.get('media_ids') or []):
            if mid in sources:
                row = content_bridge.raw_item(mid) or {}
                tags.add(_source_carrier_tag(str(row.get('source') or mid), str(row.get('path') or '')))
            else:
                tags.add(_source_carrier_tag(str(mid), ''))
    return tags


def classify_question(
    rb_id: str,
    qid: str,
    spec: dict[str, Any],
    expert_info: dict[str, Any] | None,
    block_carriers: set[str],
    block_has_encryption: bool,
) -> dict[str, Any]:
    """Classify one question into a generic (carrier, topic, tier, solo) sub-cluster."""
    txt = str(spec.get('text') or '')
    rt = expert_info or {}
    sel = [str(x).lower() for x in (rt.get('selected') or [])]
    primary_exp = sel[0] if sel else ''
    multi_carrier = len(block_carriers) > 1 or ('host' in block_carriers and bool(block_carriers - {'host'}))

    # 1. Detect carrier within the block.
    carrier = 'host'
    tier = 0
    reason = 'primary_host'

    if _RE_VC_HIDDEN.search(txt):
        carrier = 'vc_hidden'
        tier = 2
        reason = 'hidden_encrypted_volume'
    elif _RE_VC_OUTER.search(txt):
        # Finding the VC password inside a host diary/email is Tier-1 (unlocks VC),
        # while reading inside an already-unlocked outer volume is also Tier-1.
        carrier = 'vc_outer'
        tier = 1
        reason = 'encrypted_container'
    elif multi_carrier and _RE_USB_CARRIER.search(txt) and not _RE_IOS_CARRIER.search(txt):
        carrier = 'usb'
        tier = 2 if block_has_encryption else 1
        reason = 'secondary_usb_carrier'
    elif multi_carrier and _RE_ANDROID_CARRIER.search(txt):
        carrier = 'android_huawei'
        tier = 1
        reason = 'secondary_mobile_carrier'
    elif multi_carrier and _RE_IOS_CARRIER.search(txt):
        # Asking on the PC host for the password that unlocks an iOS backup belongs to host Tier-0!
        if _RE_TOPIC_CRYPTO.search(txt) and re.search(r'找出.*解锁|解锁.*口令|解锁.*密码|获取.*密码', txt):
            carrier = 'host'
            tier = 0
            reason = 'host_unlock_key_for_ios'
        elif re.search(r'浏览器访问\s*iphone|电脑通过\s*iphone|电脑上的闪传', txt, re.I):
            carrier = 'host'
            tier = 0
            reason = 'host_side_transfer_artifact'
        else:
            carrier = 'ios_backup'
            tier = 1
            reason = 'secondary_ios_carrier'
    elif multi_carrier and _RE_VIDEO_DEP.search(txt):
        carrier = 'video_chain'
        tier = 1
        reason = 'video_dependent_chain'

    # 2. Detect topic within carrier.
    solo = False
    if primary_exp in ('reverse', 'mem_forensics'):
        topic = primary_exp
        solo = True
        tier = max(tier, 1)
    elif _RE_TOPIC_REVERSE.search(txt) and 'net' not in block_carriers and not re.search(r'mysql|sqlite|数据库', txt, re.I):
        topic = 'reverse'
        solo = True
        tier = max(tier, 1)
    elif _RE_TOPIC_CRYPTO.search(txt):
        topic = 'crypto_key'
        # Host-side key discovery stays Tier-0 so keys are found BEFORE encrypted carriers!
    elif _RE_TOPIC_SYS.search(txt) and not _RE_TOPIC_APP_DB.search(txt):
        topic = 'sys_ops'
    elif _RE_TOPIC_APP_DB.search(txt):
        topic = 'app_db'
    elif _RE_TOPIC_MEDIA.search(txt):
        topic = 'media_file'
    else:
        topic = 'general'

    # For secondary carriers (e.g. ios_backup / android_huawei / usb / vc_outer / vc_hidden / video_chain),
    # keep all non-solo questions on that carrier in ONE coherent carrier sub-cluster so small 3-8Q
    # secondary carriers don't fragment into 1-Q orphans (host-side questions still split cleanly by topic!).
    if carrier != 'host' and not solo:
        cluster = f'{rb_id}:{carrier}'
    else:
        cluster = f'{rb_id}:{carrier}:{topic}'
    return {
        'qid': qid,
        'root_block': rb_id,
        'cluster': cluster,
        'carrier': carrier,
        'topic': topic,
        'tier': int(tier),
        'solo': bool(solo),
        'reason': reason,
    }


def classify_block_subclusters(
    root_blocks: dict[str, list[str]],
    specs: dict[str, dict[str, Any]],
    expert_routing: dict[str, dict[str, Any]],
    content_bridge: Any = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    """Classify all questions across natural root blocks into semantic sub-clusters.

    Returns:
      - q_info: {qid: {cluster, carrier, topic, tier, solo, reason, root_block}}
      - ordered_root_blocks: {rb_id: [qids stably ordered by (tier, orig_idx) when multi-tier]}
    """
    q_info: dict[str, dict[str, Any]] = {}
    ordered_root_blocks: dict[str, list[str]] = {}

    for rb_id, qids in root_blocks.items():
        if not qids:
            ordered_root_blocks[rb_id] = []
            continue
        block_carriers = _block_has_multi_carriers(qids, specs, content_bridge)
        joined_text = ' '.join(str((specs.get(q) or {}).get('text') or '') for q in qids)
        block_has_encryption = bool(
            re.search(r'bitlocker|veracrypt|luks|加密分区|隐藏卷|解锁.*密码|解锁.*口令', joined_text, re.I)
        )
        # Also detect implicit multi-carrier blocks where single media_id holds multiple devices
        if len(block_carriers) <= 1:
            if _RE_PC_HOST.search(joined_text) and (
                _RE_IOS_CARRIER.search(joined_text)
                or _RE_ANDROID_CARRIER.search(joined_text)
                or _RE_USB_CARRIER.search(joined_text)
                or _RE_VIDEO_DEP.search(joined_text)
            ):
                block_carriers.add('host')
                if _RE_IOS_CARRIER.search(joined_text):
                    block_carriers.add('ios_backup')
                if _RE_ANDROID_CARRIER.search(joined_text):
                    block_carriers.add('android_huawei')
                if _RE_USB_CARRIER.search(joined_text):
                    block_carriers.add('usb')
                if _RE_VIDEO_DEP.search(joined_text):
                    block_carriers.add('video')

        tiers_seen: set[int] = set()
        for q in qids:
            info = classify_question(
                rb_id, q, specs.get(q) or {}, expert_routing.get(q),
                block_carriers, block_has_encryption,
            )
            q_info[q] = info
            tiers_seen.add(info['tier'])

        # Only stably reorder by tier when a natural block has >= 6 questions AND
        # genuinely spans multiple tiers (e.g. PC host + encrypted USB/backup, or
        # independent server ops + video-dependent chain). Single-tier or small blocks
        # keep exact original question order.
        if len(qids) >= 6 and len(tiers_seen) > 1:
            indexed = list(enumerate(qids))
            indexed.sort(key=lambda pair: (q_info[pair[1]]['tier'], pair[0]))
            ordered_root_blocks[rb_id] = [q for _, q in indexed]
        else:
            ordered_root_blocks[rb_id] = list(qids)

    return q_info, ordered_root_blocks


def select_work_steal_batch(
    steal_pool: list[str],
    take_n: int,
    active_clusters: set[str],
    q_info: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str], int]:
    """Select coherent sub-cluster(s) for Event C work-stealing.

    Prioritizes:
      1. Lowest dependency tier first (Tier-0 host/unblocked before Tier-1/Tier-2 encrypted),
      2. Sub-clusters NOT currently being worked on by the source handle (avoid file contention),
      3. Larger intact sub-clusters (so the stolen worker immediately gets full 3-Q batches).

    Returns (chosen_qids, stolen_cluster_names, min_tier).
    """
    if not steal_pool or take_n <= 0:
        return [], [], 0

    grouped: OrderedDict[str, list[str]] = OrderedDict()
    for q in steal_pool:
        ck = (q_info.get(q) or {}).get('cluster') or '_default'
        grouped.setdefault(ck, []).append(q)

    # Fallback: if there is only one cluster in the pool, steal contiguously from the tail
    # (preserving original contiguous locality).
    if len(grouped) <= 1:
        chosen = steal_pool[-take_n:]
        ck = next(iter(grouped.keys()))
        tier = min(((q_info.get(q) or {}).get('tier', 0) for q in chosen), default=0)
        return chosen, [ck], tier

    ranked = []
    for idx, (ck, members) in enumerate(grouped.items()):
        min_tier = min((q_info.get(q) or {}).get('tier', 0) for q in members)
        collides = 1 if ck in active_clusters else 0
        # Prefer lower tier, non-colliding cluster, and larger intact clusters
        ranked.append((min_tier, collides, -len(members), idx, ck, members))
    ranked.sort(key=lambda x: x[:4])

    chosen: list[str] = []
    chosen_clusters: list[str] = []
    best_tier = ranked[0][0]
    for min_tier, _col, _neg_len, _idx, ck, members in ranked:
        if len(chosen) >= take_n:
            break
        # Do not pull a Tier-2 encrypted cluster into a Tier-0 steal batch if we already
        # picked ready Tier-0 work!
        if chosen and min_tier > best_tier and min_tier >= 2:
            break
        need = take_n - len(chosen)
        if len(members) <= need:
            chosen.extend(members)
        else:
            # Keep contiguous slice from the tail of this cluster
            chosen.extend(members[-need:])
        chosen_clusters.append(ck)

    return chosen, chosen_clusters, best_tier

"""Deterministic intent extraction. A clue is neither an access grant nor evidence."""
import re
from collections import Counter, defaultdict
from pathlib import Path

MEDIA = re.compile(r'(?<![A-Za-z0-9])(?:[A-Z]{2,6}[-_]\d{1,3})(?![A-Za-z0-9])|检材\s*[:：#]?\s*(?:[A-Za-z]\d{0,2}|\d{1,3}|[一二三四五六七八九十]+)', re.I)
FILE = re.compile(r'[\w.-]{1,90}\.(?:txt|log|jsonl?|ndjson|csv|png|jpe?g|gif|bmp|webp|zip|pdf|xlsx|docx|mp4|heic)(?![a-z0-9_])', re.I)
FORMS = {'填空':'fill_blank', '单选':'single_choice', '多选':'multiple_choice',
         '判断':'true_false', '简答':'short_answer', '问答':'short_answer'}
DIRECT = ('size', 'line', 'sha256', 'width', 'height', 'format', 'member_count')


def question_type(label):
    return FORMS.get(label.removesuffix('题'), label)


def _direct(stem):
    # Only complete, single-value requests; no guesses from options or tool results.
    if ('\n' in stem or len(stem) > 100 or re.search(r'合计|总计|对比|比较|最大|最小|分别|相差|推断|之和|总共|多个|两份|两个', stem)
            or len(re.findall(r'\.[a-zA-Z0-9]{1,8}(?![a-zA-Z0-9])', stem)) > 1):
        return None
    for kind, expr in [('size', r'(?:文件大小|大小为多少|多少个?字节)(?:是|为|多少|字节|[（(]字节[）)]|\s)*'),
                       ('line', r'第\s*[1-9]\d*\s*行(?:的|内容|文本|是|为|什么|\s)*'),
                       ('sha256', r'SHA-?256(?:值|是|为|多少|什么|\s)*')]:
        if re.fullmatch(r'[^，。；？,;?]*' + expr + r'[？?。]?', stem, re.I):
            return kind
    return None


def _projection(stem):
    # A literal key/column, never a translation of a semantic hint such as “金额”.
    keys = re.findall(r'(?:字段名?|键名?)\s*[:：=]?\s*[`“"「\']?([A-Za-z_][A-Za-z0-9_.-]*)', stem)
    keys += re.findall(r'[`“"「\']([^`”"」\'\n]{1,80})[`”"」\']\s*字段', stem)
    keys += re.findall(r'第\s*([1-9]\d*)\s*列', stem)
    positions = re.findall(r'第\s*([1-9]\d*)\s*(?:条(?:记录|数据)?|个记录|行)', stem)
    out = {}
    if len(keys) == 1:
        out['target_field'] = keys[0]
        if len(positions) == 1:
            out['record'] = int(positions[0])
    return out
TYPES = [('time',r'时间|日期|何时|哪天|几点'),('count',r'数量|多少[个条份次张台]|总数|共计|几次'),
         ('amount',r'金额|多少钱|多少元|收入|支出'),('path',r'路径|目录|文件位置'),('version',r'版本'),
         ('name',r'名字|名称|姓名|文件名'),('location',r'地址|地点|位置'),('identifier',r'编号|号码|账号|标识|ID\b')]
GUIDES = {'misc':'先用 probe_format/misc_info 按魔数确认真实格式与元数据；遇到未适配格式读取 control.format_unadapted 并 request_capability 或 run_python，不重复扫描。',
          'timeline':'【时区硬规则】先看题干是否指明时区(如UTC+0/UTC+8/香港时间/本地时间)；未指明则先查检材系统时区(TimeZoneInformation、/etc/timezone、LocalTimeZone)，严禁盲转UTC+8或直接提交未换算的UTC原值；脚本内同时打印UTC与换算后时间并核对跨天日期。日志/EVTX 可用 hayabusa/chainsaw。',
          'records':'先定记录范围、实体、字段和去重键。导出副本不能互证；SQLite 按 magics 识别，无需相信扩展名。',
          'files':'优先定位完整路径和所属卷；镜像内查探遵循 control.image_rule（默认 lc_analyze），再读取最小记录。',
          'general':'先定位来源/探测格式；证据不足则使用分类 gap 弃答。'}
ROUTE_HINTS = {'misc':['file_stego'],'timeline':['timeline_log'],'records':['server_db'],
               'files':['file_stego'],'general':['open_ended']}


def tags(text):
    return sorted({re.sub(r'[\s:#：_-]','',v.upper()) for v in MEDIA.findall(text) if v.split('-')[0].upper() not in ('UTC','GMT','JAN','FEB','MAR','APR','MAY','JUN','JUL','AUG','SEP','OCT','NOV','DEC')})


def parse(text):
    stem = re.split(r'(?m)^\s*选项\s*[:：]', text)[0]
    heading = re.findall(r'(?m)^\s*请根据[^\n]{0,100}回答以下[^\n]*',stem)
    for line in heading:
        stem = stem.replace(line,'')
    form = re.search(r'【题型】\s*([^（(\n]+)', stem)
    stem = re.sub(r'(?m)^\s*(?:【题型】.*|【原题】|# Q\d+|[（(]平台分值.*)\s*','',stem)
    stem = re.sub(r'^\s*\d+[.、]\s*','',stem).strip()
    fmt = re.findall(r'【(?:答案|填写|提交)?格式[：:]([^】]{1,100})】',stem)
    stem = re.split(r'【(?:答案|填写|提交)?格式[：:]', stem)[0]
    extra = re.search(r'[（(](?:答案格式|作答提示)[:：]([^）)\n]{1,100})[）)]?', stem)
    if extra:
        fmt.append(extra[1].strip())
        stem = (stem[:extra.start()] + ' ' + stem[extra.end():]).strip()
    filenames = sorted(set(FILE.findall(stem)))
    target = next((k for k,r in TYPES if re.search(r,stem[-60:],re.I)),'unknown')
    if re.search('图片|照片|像素|压缩包|真实格式|文件格式|分辨率|图像|多媒体',stem):
        route = 'misc'
    elif target=='time': route = 'timeline'
    elif re.search(r'交易|记录|字段|订单|表格|数据表|账单|统计',stem): route = 'records'
    elif filenames or '文件' in stem: route = 'files'
    else: route = 'general'
    out = dict(target=target,route=route,guide=GUIDES[route],expert_hint=ROUTE_HINTS.get(route,['open_ended']),
               media=tags(stem+' '+' '.join(heading)),
               filenames=filenames,format=fmt[:1], zone=re.findall(r'(?:UTC|GMT)[+-]\d{1,2}|北京时间',stem,re.I)[:2])
    if route=='misc' and len(filenames)==1 and not re.search('选项[:：]|分别|总和|最[大小]|缩略|修改前|修改后|原图|隐藏',text):
        fields = [k for k,expr in [('width','宽度|宽多少'),('height','高度|高多少'),('member_count','压缩包.*(?:成员数|条目数)'),('format','真实格式|实际格式')] if re.search(expr,stem)]
        if len(fields)==1: out['direct_hint']=fields[0]
    out['question_type'] = question_type(form[1].strip()) if form else 'unknown'
    if out['question_type'] in ('unknown', 'fill_blank', 'short_answer') and not re.search(r'选项\s*[:：]', text):
        direct = _direct(stem) or out.get('direct_hint')
        if direct:
            out['direct_hint'] = direct
        out.update(_projection(stem))
    else:
        out.pop('direct_hint', None)
    operation = next((op for op, expr in [('sum','合计|之和|求和|总金额|总和'), ('max','最大|最高'),
                     ('min','最小|最低'), ('count','数量|多少[个条份次张台]|总数|几次')]
                     if re.search(expr, stem)), 'extract')
    if out.get('direct_hint'):
        operation = 'extract'
    out.update(operation=operation, output_format=fmt[0].strip() if fmt else None,
               target_entity='file' if out.get('direct_hint') else
                             'business_event' if route == 'timeline' else
                             'record' if route == 'records' or out.get('target_field') else 'unknown',
               answer_type=out.get('direct_hint') or ('datetime' if target == 'time' else
                           'text' if target == 'unknown' else target))
    return stem,out


def contract(row, p):
    """Separate form, value, entity, projection and operation; never infer an analysis plan."""
    form = question_type(row.get('question_type', p['question_type']))
    kind = row.get('answer_type')
    if kind and question_type(kind) in FORMS.values():  # legacy form stored as value type
        if form == 'unknown':
            form = question_type(kind)
        kind = None
    plan = row.get('analysis', {})
    field = row.get('field') or row.get('target_field') or plan.get('field')
    if not field and not plan and kind not in DIRECT:
        field = p.get('target_field')
    hint = p.get('direct_hint')
    if (not plan and not field and form in ('unknown', 'fill_blank', 'short_answer')
            and (hint in ('size', 'line', 'sha256') or
                 ('evidence_mode' not in row and not row.get('require_artifact')))
            and (kind is None or kind == 'text' and 'evidence_mode' not in row) and hint):
        kind = hint
    if not kind:
        kind = ('count' if plan.get('op') == 'count' else 'text' if hint else p['answer_type'])
    operation = row.get('operation', plan.get('op', 'extract' if kind in DIRECT else p['operation']))
    record = row.get('record', p.get('record') if field and not plan else None)
    mode = 'direct' if kind in DIRECT else 'cross_source'
    if (record and field and not plan and not row.get('selection') and operation == 'extract'
            and len(p['filenames']) == 1 and form in ('unknown', 'fill_blank', 'short_answer')):
        mode = 'deterministic'
    out = dict(question_type=form, answer_type=kind, operation=operation,
               target_entity=row.get('target_entity', 'file' if kind in DIRECT else
                                     'record' if field or plan else p['target_entity']),
               target_field=field, output_format=row.get('output_format', p['output_format']),
               evidence_mode=row.get('evidence_mode', mode))
    if field:
        out['field'] = field
    if record is not None:
        out['record'] = record
    return out


def attach(specs):
    numbers={int(q[1:]):q for q in specs}
    index=defaultdict(list)
    refs={}
    for q,s in specs.items():
        text,p=parse(s['text'])
        s.update(contract(s, p))
        s['intent']=p
        refs[q]={}
        def refer(n, hard):
            other=numbers.get(n)
            if other and other!=q:
                refs[q][other]='requires_result' if hard else 'context'
                if hard and n<int(q[1:]) and other not in s['deps']:
                    s['deps'].append(other)
        for m in re.finditer(r'上(?:一)?题|第\s*(\d+)\s*题|\bQ(\d+)\b',text,re.I):
            num=m.group(1) or m.group(2)
            refer(int(num) if num else int(q[1:])-1, bool(re.match(r'(?:的)?(?:答案|求得的结果|计算结果)',text[m.end():])))
        anchors = {f.casefold() for f in p['filenames']}
        anchors.update(v.casefold() for v in re.findall(r'[“「《]([^”」》\n]{3,32})[”」》]',text))
        anchors.update(v.casefold() for v in re.findall(r'(?:订单号|记录号|合同编号|单号)\s*[:：]?\s*([a-zA-Z0-9-]{4,30})',text))
        for v in anchors: index[v].append(q)
    for group in index.values():
        if 2<=len(group)<=8:
            for q in group:
                for other in group:
                    if q!=other: refs[q].setdefault(other,'shared_label')
    for q,s in specs.items():
        p=s['intent']; p['links']=[]
        for other,kind in sorted(refs[q].items(),key=lambda kv:(kv[1]=='shared_label',kv[0]))[:8]:
            op=specs[other]['intent']
            p['links'].append(dict(qid=other,relation=kind,media=op['media'],target=op['target'],filenames=op['filenames'][:3]))
        p['related_media']=sorted({v for link in p['links'] for v in link['media']}-set(p['media']))
    return specs


def rank(item,spec):
    plan=spec.get('intent',{})
    path=item['path']; name=Path(path).name.casefold()
    if name in spec['text'].casefold(): return 0
    labels=set(tags(path))
    if labels.intersection(plan.get('media',[])): return 1
    if labels.intersection(plan.get('related_media',[])): return 2
    if any(name==v.casefold() for link in plan.get('links',[]) for v in link['filenames']): return 3
    return 4


def stats(specs):
    plans=[s['intent'] for s in specs.values()]
    return dict(routes=dict(Counter(p['route'] for p in plans)), media_hints=sum(bool(p['media']) for p in plans),
                links=sum(bool(p['links']) for p in plans), cross_media=sum(bool(p['related_media'] and p['media']) for p in plans),
                targets=dict(Counter(p['target'] for p in plans)))

"""Offline engineering benchmark, not a model, provider or physical disk calibration.

python -I -B -X utf8 scripts/bench_adaptive.py [--suite regression|stress]
Only generated inputs, fresh Runtime/Media workspaces and the local pf_eval scorer.
The scripted session reads just the final JSON prompt line. It has no answer key.
"""
import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import time
import zipfile
import zlib

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ctl'))
import pf_eval
import pf_runtime as rt
from pf_store import atomic


MODEL_STEPS = (1, 2, 3, 4, 6, 8, 12, 16)
TOOL_STEPS = (1, 2, 4, 8)
CATEGORIES = {'文件属性': 3, '文档与图片': 3, '数据库与表格': 4, '时间线': 3,
              '跨检材关联': 3, '未知格式': 2, '证据缺失': 2}
NOTICE = ('仅说明合成任务的调度、取证、裁决和评分工程链路。模拟延迟及 token 用量，'
          '不测真实模型能力或供应商配额；临时文件同盘且可能命中系统缓存。'
          '8 题最多同时运行 8 个模型调用，12/16 为配置档，不代表实达并发。')


def png(width, height):
    def chunk(name, data):
        return struct.pack('>I', len(data)) + name + data + struct.pack('>I', zlib.crc32(name + data))
    header = struct.pack('>IIBBBBB', width, height, 8, 0, 0, 0, 0)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header)
            + chunk(b'IDAT', zlib.compress(bytes((width + 1) * height))) + chunk(b'IEND', b''))


def regression(media, add):
    """Construct ground truth from the source data, independently of Media/Runtime."""
    note = 'Garden notes\n青松园\nAutumn\n'.encode()
    (media / 'notes.txt').write_bytes(note)
    with zipfile.ZipFile(media / 'docs.zip', 'w') as archive:
        for name in ('spring', 'summer', 'autumn'):
            archive.writestr(name + '.txt', name)
    (media / 'garden.png').write_bytes(png(31, 17))
    add('文件属性', 'notes.txt', 'size', len(note), '文件大小为多少字节？')
    add('文件属性', 'notes.txt', 'sha256', hashlib.sha256(note).hexdigest(), 'SHA256 是什么？')
    add('文件属性', 'docs.zip', 'member_count', 3, '压缩包的成员数？')
    add('文档与图片', 'notes.txt', 'line', '青松园', '第2行内容是什么？', line=2)
    add('文档与图片', 'garden.png', 'width', 31, '图片像素宽度？')
    add('文档与图片', 'garden.png', 'height', 17, '图片像素高度？')

    rows = [('oak', 8), ('pine', 17), ('oak', 6), ('birch', 4)]
    (media / 'plants.csv').write_text('tree,amount\n' + ''.join(f'{k},{v}\n' for k, v in rows), encoding='utf-8')
    with closing(sqlite3.connect(media / 'stock.db')) as db, db:
        db.execute('CREATE TABLE stock(tree TEXT, amount INTEGER)')
        db.executemany('INSERT INTO stock VALUES (?,?)', rows)
    for source, text, plan, ref in [
        ('plants.csv', 'amount 合计？', dict(op='sum', field='amount'), sum(v for _, v in rows)),
        ('plants.csv', 'amount 最小值？', dict(op='min', field='amount'), min(v for _, v in rows)),
        ('stock.db', 'stock 表中 oak 记录数？', dict(table='stock', op='count', where={'tree': 'oak'}),
         sum(k == 'oak' for k, _ in rows)),
        ('stock.db', 'stock 表中 amount 最大值？', dict(table='stock', op='max', field='amount'),
         max(v for _, v in rows))]:
        add('数据库与表格', source, 'int', ref, text, evidence_mode='deterministic', analysis=plan)

    # Independent record families, opposite order, distractors and an offset boundary.
    sources = ['diary.json', 'survey.json']
    events = [('A', 8, 'sow'), ('A', 9, 'water'), ('A', 10, 'check'),
              ('A', 11, 'close'), ('B', 9, 'inspect'), ('C', 10, 'collect')]
    for i, name in enumerate(sources):
        data = [dict(plot=k, at=f'2025-04-02T{h - 8*i:02d}:00:00+0{8 - 8*i}:00',
                     event=v, log=name) for k, h, v in events]
        atomic(media / name, data[::-1] if i else data)
    families = dict(zip(sources, ['field', 'office']))
    for _, h, event in events[:3]:
        window = dict(equals={'plot': 'A'}, time_field='at', sources=families,
                      start=f'2025-04-02T{h:02d}:00:00+08:00', end=f'2025-04-02T{h+1:02d}:00:00+08:00')
        add('时间线', sources, 'text', event, f"地块 A 在 [{window['start']}, {window['end']}) 的事件？",
            field='event', selection=window)
    for k, h, event in events[3:]:
        rule = dict(equals={'plot': k, 'event': event}, sources=families)
        add('跨检材关联', sources, 'text', k, f'两份记录中发生 {event} 的地块？', field='plot', selection=rule)

    (media / 'tile.dat').write_bytes(png(11, 6))
    with zipfile.ZipFile(media / 'bundle.unknown', 'w') as archive:
        archive.writestr('readme.txt', note)
    for name, fmt in [('tile.dat', 'PNG'), ('bundle.unknown', 'ZIP')]:
        add('未知格式', name, 'format', fmt, '不依赖扩展名，真实格式是什么？')
    add('证据缺失', 'notes.txt', 'line', None, '第9行内容是什么？', line=9)
    add('证据缺失', sources, 'text', None, '两份记录中地块 Z 的事件？', field='event',
        selection=dict(equals={'plot': 'Z'}, sources=families))


def pressure(media, add, scenario):
    # Equal bytes per IO source. Even with one shared source each question has
    # its own line/locator. Every reader indexes or re-reads actual local bytes.
    for n in range(1, 9):
        if scenario == 'model' or (scenario == 'mixed' and n % 2):
            name = f'plot{n}.txt'
            data = b'plant' * (10 + n)
            (media / name).write_bytes(data)
            add('model', name, 'size', len(data), '文件大小为多少字节？')
        else:
            source = 0 if scenario == 'same_source' else n
            name = f'log{source}.txt'
            if not (media / name).exists():
                with (media / name).open('wb') as stream:
                    for line in range(1, 9):
                        stream.write(f'sample-{source}-{line}\n'.encode() + b'x' * (256 * 1024) + b'\n')
            index = 2*n - 1
            add('io', name, 'line', f'sample-{source}-{n}', f'第{index}行内容是什么？', line=index)


def make_case(base, scenario):
    task, media = base / 'task', base / 'media'
    task.mkdir()
    media.mkdir()
    specs, keys, groups = {}, {}, {}

    def add(group, names, kind, reference, text, **fields):
        q = f'Q{len(specs)+1}'
        paths = [names] if isinstance(names, str) else names
        specs[q] = dict(text='、'.join(paths) + '：' + text, answer_type=kind, media_ids=paths, **fields)
        keys[q] = None if reference is None else str(reference)
        groups[q] = group

    if scenario == 'regression':
        regression(media, add)
        if Counter(groups.values()) != CATEGORIES:
            raise ValueError('20 题类别不符合 §9.2')
    else:
        pressure(media, add, scenario)
    service = rt.MediaService(media, base / 'catalog')
    ids = {item['path']: item['id'] for item in service.catalog()}
    for spec in specs.values():
        spec['media_ids'] = [ids[path] for path in spec['media_ids']]
    atomic(task / 'question-specs.json', specs)
    return task, media, keys, groups


def matches(record, selection):
    if any(record.get(k) != v for k, v in selection['equals'].items()):
        return False
    if 'time_field' in selection:
        parse = datetime.fromisoformat
        return parse(selection['start']) <= parse(record[selection['time_field']]) < parse(selection['end'])
    return True


def action(payload):
    """Scripted protocol peer. No qid routing, catalog answers or raw file access."""
    spec, cards = payload['spec'], payload['observations']
    kind = spec['answer_type']
    missing = dict(abstain=True, gap='artifact_missing', reason='指定记录缺失')
    if any(c['status'] not in ('ok', 'empty') for c in cards):
        return dict(abstain=True, gap='capability_missing', reason='工具未能读取指定来源')
    if any(c['status'] == 'empty' for c in cards):
        return missing
    seen = {c['media_id'] for c in cards}
    for mid in spec['media_ids']:
        if mid in seen:
            continue
        args = {'media_id': mid}
        if 'analysis' in spec:
            tool = 'analyze'
            args['plan'] = spec['analysis']
        elif 'selection' in spec:
            tool = 'read_json'
        elif kind == 'line':
            tool = 'read_lines'
            args.update(start=spec['line'], limit=1)
        else:
            tool = {'size': 'file_stat', 'sha256': 'sha256'}.get(kind, 'misc_info')
        return dict(tool=tool, args=args)

    answers = set()
    for card in cards:
        items = json.loads(card['summary'].partition('：')[2])
        if 'selection' in spec:
            values = [item['value'][spec['field']] for item in items if matches(item['value'], spec['selection'])]
        else:
            key = 'value' if kind == 'line' or 'analysis' in spec else kind
            values = [item[key] for item in items]
        if not values:
            return missing
        answers.update(map(str, values))
    if len(answers) != 1:
        return dict(abstain=True, gap='semantics_ambiguous', reason='没有唯一取值')
    artifact = {k: cards[0][k] for k in ('call_id', 'locator')} if spec.get('require_artifact') else {}
    return dict(answer=answers.pop(), evidence=[c['call_id'] for c in cards], artifact=artifact,
                confidence=.95, alternatives=[], reason='按指定字段读取工具回执')


class OfflineSession:
    def __init__(self, delay):
        self.delay = delay

    def run(self, text, directory, timeout, cancelled):
        start = time.monotonic()
        payload = json.loads(text.splitlines()[-1])
        if self.delay and payload['spec']['answer_type'] == 'size':
            time.sleep(self.delay)
        reply = action(payload)
        # Explicitly synthetic usage: one token per four UTF-8 bytes, rounded up.
        incoming = (len(text.encode()) + 3) // 4
        outgoing = (len(json.dumps(reply, ensure_ascii=False).encode()) + 3) // 4
        return dict(action=reply, elapsed=time.monotonic()-start,
                    usage=dict(input=incoming, output=outgoing, totalTokens=incoming + outgoing))


def score(engine, view, keys, groups, key_path):
    manifest, sealed = pf_eval.load(engine.run_dir)
    # pf_eval needs a non-empty reference for every row; no string is credited
    # for a missing case. Its only success path below is an explicit abstention.
    atomic(key_path, dict(paper=manifest['paper'], answers={q: [v or '<no answer>'] for q, v in keys.items()}))
    report = pf_eval.evaluate(engine.run_dir, key_path)
    missing = {q for q, v in keys.items() if v is None}
    solved = {q for q, row in report['rows'].items() if row['hit']} - missing
    abstained, untraced, errors = [], [], {}
    for q, row in engine.rows.items():
        if (q in missing and row['status'] == 'insufficient' and not row['solve'] and not row['verify']
                and row.get('gap') == 'artifact_missing' and row.get('detail') and q not in sealed['answers']
                and row['receipts']['solve'] and all(c['status'] in ('ok', 'empty') for c in row['receipts']['solve'])):
            abstained.append(q)
        if q not in solved and q not in abstained:
            errors[q] = [row['status'], row['reason']]
        if q not in sealed['answers']:
            continue
        answer = sealed['answers'][q]
        for role, field in [('solve', 'evidence'), ('verify', 'verification')]:
            receipts = {c['call_id']: c for c in row['receipts'][role] if c['status'] == 'ok'}
            cited = [receipts.get(cid) for cid in answer[field]]
            if (not cited or any(not c or not c['locator'] or not engine.media.validate(c) for c in cited)
                    or {c['media_id'] for c in cited} != set(engine.specs[q]['media_ids'])):
                untraced.append([q, role])
    metrics = view['metrics']
    checks = dict(terminal=view['active'] == 0 and view['done'] == len(keys)
                  and all(r['status'] in rt.TERMINAL for r in engine.rows.values()),
                  valid=len(solved) >= (15 if missing else 8),
                  no_false_evidence=set(abstained) == missing and not report['summary']['wrong_included'],
                  no_invalid_repeats=not metrics['duplicates'] and not metrics['replans'],
                  classified=all(r['status'] == 'verified' or (r['status'] == 'insufficient' and r.get('gap')
                                 and r.get('detail')) for r in engine.rows.values()),
                  traceable=not untraced, fresh=metrics['reused'] == 0)
    return dict(total=len(keys), categories=dict(Counter(groups.values())), correct=len(solved),
                solvable=len(keys)-len(missing), abstained=abstained, errors=errors, untraced=untraced,
                included=len(sealed['answers']), checks=checks, passed=all(checks.values()))


def run_case(scenario, models, tools, delay=.035):
    with tempfile.TemporaryDirectory(prefix='pf-adaptive-') as folder:
        base = Path(folder).resolve()
        task, media, keys, groups = make_case(base, scenario)
        engine = rt.Runtime(task, media, OfflineSession(delay), model_key='synthetic-only',
                            pool_root=base / 'pool', workers=16, model_slots=models, tool_slots=tools,
                            disk_slots=tools, budget=60, max_calls=12*len(keys))
        start = time.monotonic()
        view = engine.run()
        wall_s = time.monotonic() - start
        if view['state'] not in ('partial', 'completed'):
            raise RuntimeError(f"{scenario}: no sealed run ({view['state']})")
        result = score(engine, view, keys, groups, base / 'reference.json')
        metrics = view['metrics']
        return dict(scenario=scenario, model_slots=models, tool_slots=tools, disk_slots=tools,
                    budget_s=engine.budget, max_calls=engine.max_calls, model_delay_s=delay,
                    wall_s=round(wall_s, 5), state=view['state'], metrics=metrics, **result)


def knee(curve):
    """§3.4 strict limits, comparing with the immediately preceding rung."""
    best = None
    previous = None
    for point in curve:
        m = point['metrics']
        rate = m['calls_s']
        gain = (rate - previous) / previous if previous else None
        point['marginal_gain'] = gain
        point['saturated'] = m.get('peak_models', 0) >= point['model_slots']
        point['eligible'] = bool(point['passed'] and point['saturated'] and rate > 0 and m['rate_429'] < .01
                                 and m['model_p95_s'] < 2*m['model_p50_s']
                                 and (previous is None or (gain is not None and gain > .10)))
        if point['eligible']:
            best = point['model_slots']
        previous = rate
    return best


def stress():
    model = [run_case('model', n, 4) for n in MODEL_STEPS]
    result = dict(model=model, n_star=knee(model))
    for name in ('same_source', 'multi_source'):
        result[name] = [run_case(name, 4, n) for n in TOOL_STEPS]
    result['mixed'] = [run_case('mixed', n, 8-n) for n in (2, 4, 6)]
    return result


def provider_trial(model, max_calls, slots, scenario):
    """Only program-generated inputs. Never read any user task, even in live mode."""
    from forensics_ctl import find_pi_bin
    provider, name = model.split('/', 1)
    session = rt.PiSession(find_pi_bin(None), name, provider, use_pi_profile=True)
    with tempfile.TemporaryDirectory(prefix='pf-live-synthetic-') as temp:
        base = Path(temp).resolve()
        task, media, keys, groups = make_case(base, scenario)
        engine = rt.Runtime(task, media, session, model_key=model, workers=16,
                            model_slots=slots, tool_slots=4, disk_slots=2, budget=600,
                            max_calls=max_calls, retries=1, timeout=90)
        view = engine.run()
        result = dict(scenario=scenario, model=model, model_slots=slots, state=view['state'],
                      metrics=view['metrics'], passed=False)
        if view['state'] in ('partial', 'completed'):
            result.update(score(engine, view, keys, groups, base/'reference.json'))
        identities = set()
        for path in engine.run_dir.rglob('fingerprint.json'):
            meta = json.loads(path.read_text(encoding='utf-8'))
            if meta.get('status') == 'ok':
                actual = meta.get('actual', {})
                identities.add(str(actual.get('provider'))+'/'+str(actual.get('model')))
        result['actual_models'] = sorted(identities)
        if identities != {model}:
            result['passed'] = False
        return result


def live_benchmark(model, max_calls, suite, ceiling):
    report = dict(synthetic=True, engineering_only=False, paid_model=model, passed=True,
                  notice='合成输入，真实 Pi。按同一轮剩余调用量限额逐档执行；未实达、未通过或未执行的档位不推荐。')
    remaining = max_calls
    if suite != 'stress':
        row = provider_trial(model, min(240,remaining), min(4,ceiling), 'regression')
        report['regression'] = row
        report['passed'] = row['passed']
        remaining -= row['metrics']['model_calls']
    if suite != 'regression' and report['passed']:
        curve = []
        for n in MODEL_STEPS:
            if n>ceiling: break
            if remaining < 96:
                report.update(passed=False,stop_reason='insufficient_call_budget')
                break
            row = provider_trial(model,96,n,'model')
            remaining -= row['metrics']['model_calls']
            curve.append(row)
            if row['metrics']['rate_429'] >= .01 or not row['passed']:
                report.update(passed=False,stop_reason='rate_or_quality_gate')
                break
        report['stress'] = dict(model=curve,n_star=knee(curve))
    report['calls_spent'] = max_calls-remaining
    return report


def main():
    parser = argparse.ArgumentParser(description=NOTICE)
    parser.add_argument('--suite', choices=('all', 'stress', 'regression'), default='all')
    parser.add_argument('--live-model', metavar='PROVIDER/MODEL', help='仅合成题，显式启用真实 Pi')
    parser.add_argument('--allow-online', action='store_true', help='同意向供应商发送合成任务并产生调用费用')
    parser.add_argument('--max-calls', type=int, help='所有档位合计的 Pi 调用硬上限')
    parser.add_argument('--ceiling', type=int, choices=MODEL_STEPS, default=4)
    args = parser.parse_args()
    if args.live_model is not None or args.allow_online or args.max_calls is not None:
        if not (args.allow_online and args.live_model and '/' in args.live_model and
                all(args.live_model.split('/',1)) and args.max_calls and 0<args.max_calls<=1008):
            parser.error('真实标定须明确提供 --allow-online --live-model PROVIDER/MODEL --max-calls 1..1008')
        live = live_benchmark(args.live_model,args.max_calls,args.suite,args.ceiling)
        print(json.dumps(live, ensure_ascii=False, indent=2, allow_nan=False))
        return 0 if live['passed'] else 1
    report = dict(synthetic=True, engineering_only=True, notice=NOTICE, passed=True)
    if args.suite != 'stress':
        report['regression'] = run_case('regression', 4, 4, delay=0)
        report['passed'] = report['regression']['passed']
    if args.suite != 'regression':
        report['stress'] = stress()
        report['passed'] &= all(p['passed'] for curve in report['stress'].values()
                                if isinstance(curve, list) for p in curve)
    print(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())

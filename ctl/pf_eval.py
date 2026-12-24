"""Read-only scoring of sealed runtime results. No model, task writers or plugins."""
import argparse
import json
import math
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from pf_store import digest


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for k,v in pairs:
        require(k not in result, '重复字段或题号')
        result[k] = v
    return result


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique)


def load(run):
    run = Path(run).resolve(strict=True)
    manifest = read(run/'manifest.json')
    sealed = read(run/'frozen.json')
    require(manifest.get('schema') == sealed.get('schema') == 2, '旧快照不具备卷面绑定，不能作为新版成绩')
    checksum = sealed.pop('sha256')
    require(checksum == digest(sealed) and sealed['manifest_sha256'] == digest(manifest), '冻结摘要或清单错误')
    require(run.name == sealed['run_id'] == manifest['run_id'], '运行编号不匹配')
    specs = manifest['specs']
    scope = sealed['selected']
    require(manifest['paper']==digest(specs), '卷面指纹不匹配')
    require(scope and scope == sorted(set(scope)) == manifest['selected'] and set(scope)<=set(specs), '计分范围错误')
    db = run.parent.parent/'state.sqlite3'
    with closing(sqlite3.connect(db.as_uri()+'?mode=ro',uri=True)) as conn:
        row = conn.execute('SELECT state,config FROM runs WHERE id=?',(run.name,)).fetchone()
        require(row and row[0] in ('partial','completed'), '未封卷或运行未正常结束')
        config = json.loads(row[1])
        require(all(manifest.get(k)==v for k,v in config.items()), '运行配置不一致')
        latest = {qid:json.loads(value) for qid,value in conn.execute(
            'SELECT qid,row FROM events WHERE run=? AND kind!=? ORDER BY seq',(run.name,'invalidate_dependency'))}
    require(set(latest)==set(sealed['outcomes']), '实际题目集合不符')
    require(set(sealed['answers'])=={q for q,r in latest.items() if r['status']=='verified'}, '收录集合不符')
    for q,r in latest.items():
        out = sealed['outcomes'][q]
        require(out==dict(status=r['status'],revision=r['revision'],candidate=r['solve'].get('answer'),
                          confidence=r['solve'].get('confidence')), '题目快照与事务记录不符')
        if q in sealed['answers']:
            a = sealed['answers'][q]
            require(a==dict(answer=r['solve']['answer'],version=r['version'],candidate_hash=r['candidate_hash'],
                            evidence=r['solve']['evidence'],verification=r['verify']['evidence'],decision=r['decision']),
                    '冻结结果与事务记录不符')
    require(set(scope)<=set(latest), '缺少题目记录')
    # Only observed non-synthetic media can be attested without rereading an entire image set.
    observed = {}
    for row in latest.values():
        for receipts in row['receipts'].values():
            for card in receipts:
                mid = card.get('media_id')
                if (card.get('status') in ('ok', 'empty') and card.get('source_sha256')
                        and mid and not str(mid).startswith('exec:')):
                    observed.setdefault(mid, set()).add(card['source_sha256'])
    sealed['observed'] = {mid: sorted(hashes) for mid, hashes in observed.items()}
    if isinstance(sealed.get('light_answers'), dict):
        require(set(sealed['light_answers']) == {q for q, r in latest.items() if r['status'] == 'verified_light'},
                '轻验证收录集合不符')
        for q, la in sealed['light_answers'].items():
            r = latest[q]
            require(la.get('answer') == r['solve'].get('answer') and la.get('candidate_hash') == r.get('candidate_hash'),
                    '轻验证冻结结果与事务记录不符')
    return manifest,sealed


def template(manifest):
    return dict(paper=manifest['paper'],answers={q:[] for q in manifest['specs']})


def external(path,run,manifest):
    p = Path(path).resolve()
    task = Path(run).resolve().parents[2]
    for root in (task,Path(manifest['media_root']).resolve(),Path(__file__).resolve().parents[1]):
        require(not p.is_relative_to(root), '评分表和报告必须放在项目、任务和检材目录之外')
    if p.exists():
        require(p.is_file() and p.stat().st_nlink==1, '不接受非常规文件或硬链接')
    return p


def evaluate(run, key_path=None, subset=False):
    m,s = load(run)
    scope = s['selected']
    require(subset or set(scope)==set(m['specs']), '定向轮必须显式指定 --subset')
    key = None
    if key_path is not None:
        key = read(external(key_path,run,m))
        require(key['paper']==m['paper'] and set(key['answers'])==set(m['specs']), '错卷或缺少参考题号')
        for refs in key['answers'].values():
            require(isinstance(refs,list) and refs and all(isinstance(v,str) and v.strip() for v in refs), '参考答案须为非空字符串数组')
    rows = {}
    points = earned = 0
    for q in scope:
        out = s['outcomes'][q]
        score = float(m['specs'][q]['score'])
        require(math.isfinite(score) and score >= 0, '分值非法')
        points += score
        answer = s['answers'].get(q)
        candidate = out['candidate']
        row = dict(status=out['status'], candidate=bool(candidate), included=bool(answer))
        if key:
            refs = {str(v).strip() for v in key['answers'][q]}
            hit = bool(answer and str(answer['answer']).strip() in refs)
            if hit:
                earned += score
            cand_hit = bool(candidate is not None and str(candidate).strip() in refs)
            row.update(hit=hit, candidate_hit=cand_hit, high=bool(candidate and (out['confidence'] or 0) >= .8))
        rows[q] = row
    values = rows.values()
    n = len(rows)
    count = sum(r['included'] for r in values)
    config = {k:m[k] for k in ('paper','selected','model','mode','timeout','turns','budget','retries','workers','model_slots','tool_slots','max_calls','reserve_mb')}
    config.update(catalog=digest(m['catalog']), observed=digest(s['observed']),
                  cost_budget=m.get('cost_budget'), disks=m.get('disks'))
    summary = dict(total=n, candidates=sum(r['candidate'] for r in values),included=count, coverage=count/n,
                   elapsed_s=s['elapsed_s'], calls=s['metrics'], accuracy=None)
    if key:
        hits = sum(r['hit'] for r in values)
        summary.update(correct=hits,accuracy=hits/n,precision=hits/count if count else None,
                       earned=earned,possible=points,wrong_included=count-hits,
                       withheld_correct=sum(r['candidate_hit'] and not r['included'] for r in values),
                       high_confidence=sum(r['high'] for r in values),
                       high_wrong=sum(r['high'] and not r['candidate_hit'] for r in values))
    return dict(run_id=s['run_id'],conditions=digest(config),key_hash=digest(key),summary=summary,rows=rows)


def compare(a,b):
    require(a['run_id'] != b['run_id'], '同一运行不可自比')
    require(a['conditions']==b['conditions'] and a['key_hash']==b['key_hash'], '配置、样本或评分口径不同，不可直接比较')
    require(a['summary']['accuracy'] is not None, '无参考表不能比较正确性')
    require(not any(r['summary']['calls'].get('reused', 0) for r in (a,b)), '复用已验证结果的轮次不能作为独立对照')
    return dict(gained=[q for q,r in b['rows'].items() if r['hit'] and not a['rows'][q]['hit']],
                lost=[q for q,r in a['rows'].items() if r['hit'] and not b['rows'][q]['hit']],
                delta_points=b['summary']['earned']-a['summary']['earned'])


def main():
    parser=argparse.ArgumentParser(description='隔离评分：只读新内核冻结轮，不调用模型')
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--key',type=Path)
    parser.add_argument('--baseline',type=Path)
    parser.add_argument('--subset',action='store_true')
    parser.add_argument('--template',action='store_true')
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    try:
        m,_=load(args.run)
        out=external(args.out,args.run,m)
        if args.template:
            report=template(m)
        else:
            report=evaluate(args.run,args.key,args.subset)
            if args.baseline:
                external(out,args.baseline,load(args.baseline)[0])
                report['comparison']=compare(evaluate(args.baseline,args.key,args.subset),report)
        out.parent.mkdir(exist_ok=True,parents=True)
        with out.open('x',encoding='utf-8') as f:
            json.dump(report,f,ensure_ascii=False,indent=2,allow_nan=False)
        print(json.dumps(report.get('summary',{'questions':len(m['specs'])}),ensure_ascii=False))
    except (ValueError,KeyError,TypeError,OSError,sqlite3.Error) as exc:
        parser.error(str(exc))


if __name__=='__main__':
    main()

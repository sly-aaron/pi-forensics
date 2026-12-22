#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
π-forensics P0/P2 sidecar.

集中放置不依赖主控的通用能力：
  - case/ JSONL sidecar（evidence/answers/reqs/trace/state/reports）
  - 数字置信度、证据规范化、验证完整性审计
  - 外部答案表解析与 ground-truth 评分
  - 两阶段时间预算与验证优先级
  - 咨询请求去重哈希

主控 forensics_ctl.py 只做薄集成；本模块不 import 主控，避免循环依赖。
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------------------
# 基础
# ---------------------------------------------------------------------------


def now_iso() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S")


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, float(v)))


def read_text(p: Path) -> str:
    return p.read_text(encoding="utf-8-sig")


def write_text(p: Path, s: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(s, encoding="utf-8", newline="\n")


def sha256_text(s: str) -> str:
    return hashlib.sha256(str(s).encode("utf-8")).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_jsonl(p: Path) -> list[dict]:
    out = []
    if not p.exists():
        return out
    for line in read_text(p).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            continue
    return out


def append_jsonl(p: Path, obj: dict) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def read_json(p: Path, default=None):
    try:
        return json.loads(read_text(p))
    except Exception:
        return default


# ---------------------------------------------------------------------------
# case/ sidecar
# ---------------------------------------------------------------------------


def case_dir(task: Path) -> Path:
    return Path(task) / "case"


def ensure_case(task: Path) -> Path:
    d = case_dir(task)
    for sub in ("", "trace", "state", "reports"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    return d


def sidecar_paths(task: Path) -> dict[str, Path]:
    d = ensure_case(task)
    return {
        "case": d,
        "evidence": d / "evidence.jsonl",
        "answers": d / "answers.jsonl",
        "reqs": d / "reqs.jsonl",
        "trace": d / "trace",
        "state": d / "state",
        "reports": d / "reports",
        "runtime": d / "state" / "runtime.json",
        "budget": d / "state" / "budget.json",
    }


def trace_event(task: Path, qid: str, actor: str, action: str,
                from_state: str = "", to_state: str = "",
                reason: str = "", io_hash: str = "", **extra) -> None:
    p = sidecar_paths(task)["trace"] / f"{str(qid).upper()}.jsonl"
    append_jsonl(p, {
        "ts": now_iso(), "actor": actor, "action": action,
        "qid": str(qid).upper(), "from_state": from_state, "to_state": to_state,
        "reason": str(reason or "")[:500], "io_hash": io_hash, **extra,
    })


def write_runtime(task: Path, payload: dict) -> None:
    p = sidecar_paths(task)["runtime"]
    write_text(p, json.dumps({"updated_at": now_iso(), **payload}, ensure_ascii=False, indent=2))


def write_budget(task: Path, payload: dict) -> None:
    p = sidecar_paths(task)["budget"]
    write_text(p, json.dumps({"updated_at": now_iso(), **payload}, ensure_ascii=False, indent=2))


def read_budget(task: Path) -> dict:
    p = sidecar_paths(task)["budget"]
    return read_json(p, {}) or {}


def append_evidence(task: Path, record: dict) -> None:
    append_jsonl(sidecar_paths(task)["evidence"], {"ts": now_iso(), **record})


def append_answer(task: Path, record: dict) -> None:
    append_jsonl(sidecar_paths(task)["answers"], {"ts": now_iso(), **record})


def append_req(task: Path, record: dict) -> None:
    append_jsonl(sidecar_paths(task)["reqs"], {"ts": now_iso(), **record})


def write_verify_report(task: Path, qid: str, payload: dict) -> Path:
    p = sidecar_paths(task)["reports"] / f"verify_{str(qid).upper()}.md"
    lines = [
        f"# 验证报告 {str(qid).upper()}",
        "",
        f"- 时间：{now_iso()}",
        f"- verdict：{payload.get('verdict', '')}",
        f"- conf：{payload.get('conf', '')}",
        f"- 三维：hetero={payload.get('hetero')} cross={payload.get('cross')} format={payload.get('format')}",
        f"- 通过维度：{payload.get('passed', '')}",
        "",
        "## 候选答案",
        "",
        f"`{payload.get('candidate_answer', '')}`",
        "",
        "## 最终答案",
        "",
        f"`{payload.get('final_answer', '')}`",
        "",
        "## 证据",
        "",
    ]
    ev = payload.get("evidence") or []
    if isinstance(ev, list):
        for e in ev:
            lines.append(f"- {e}")
    else:
        lines.append(str(ev))
    lines += ["", "## 理由", "", str(payload.get("reason", "")), ""]
    write_text(p, "\n".join(lines))
    return p


# ---------------------------------------------------------------------------
# front matter（与主控格式兼容的最小解析）
# ---------------------------------------------------------------------------


def read_front_matter(p: Path) -> dict:
    if not p.exists():
        return {}
    t = read_text(p)
    if not t.startswith("---"):
        return {}
    parts = t.split("---", 2)
    if len(parts) < 3:
        return {}
    fm: dict = {}
    for line in parts[1].strip().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            try:
                v = json.loads(v)
            except Exception:
                v = v.strip('"')
        fm[k.strip()] = v
    return fm


def write_front_matter(p: Path, fm: dict, body: str) -> None:
    lines = ["---"]
    for k, v in fm.items():
        if isinstance(v, bool):
            s = "true" if v else "false"
        elif isinstance(v, (int, float)):
            s = str(v)
        else:
            s = json.dumps(str(v), ensure_ascii=False)
        lines.append(f"{k}: {s}")
    lines.append("---")
    text = "\n".join(lines) + "\n"
    if body:
        text += "\n" + body.rstrip() + "\n"
    write_text(p, text)


# ---------------------------------------------------------------------------
# 置信度 / 证据
# ---------------------------------------------------------------------------

CONF_LABELS = {
    "very high": 0.97, "very-high": 0.97, "high": 0.90,
    "medium-high": 0.85, "medium": 0.75, "medium-low": 0.65,
    "low": 0.55, "very low": 0.40, "very-low": 0.40,
}


def conf_value(res: dict, default: float | None = 0.60) -> float | None:
    """从 RESULT 中取数字置信度；兼容 conf / confidence / confidence_score。"""
    if not isinstance(res, dict):
        return default
    for key in ("conf", "confidence_score", "confidence_value"):
        v = res.get(key)
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            return clamp(float(v))
        if isinstance(v, str):
            s = v.strip().rstrip("%")
            try:
                f = float(s)
                if "%" in v:
                    f /= 100.0
                return clamp(f)
            except Exception:
                pass
    label = str(res.get("confidence", "")).strip().casefold()
    if label in CONF_LABELS:
        return CONF_LABELS[label]
    # 允许 "0.9" 这类字符串出现在 confidence 字段
    try:
        return clamp(float(label))
    except Exception:
        return default


def as_bool(v, default: bool = False) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    s = str(v or "").strip().casefold()
    if s in ("true", "yes", "1", "y", "是", "通过", "pass"):
        return True
    if s in ("false", "no", "0", "n", "否", "不通过", "fail", ""):
        return False
    return default


def conf_label(conf: float | None) -> str:
    if conf is None:
        return ""
    if conf >= 0.95:
        return "very-high"
    if conf >= 0.90:
        return "high"
    if conf >= 0.80:
        return "medium-high"
    if conf >= 0.60:
        return "medium"
    if conf >= 0.45:
        return "low"
    return "very-low"


def _resolve_ref(task: Path, ref: str) -> Path | None:
    if not ref:
        return None
    p = Path(str(ref))
    if p.is_absolute():
        return p if p.exists() else None
    q = Path(task) / p
    if q.exists():
        return q
    # work/QX 下的相对引用也可能只写文件名
    for base in (Path(task) / "work", Path(task) / "findings", Path(task)):
        q = base / p
        if q.exists():
            return q
    return None


def normalize_evidence(items, task: Path, qid: str, cmd_sha256: str = "") -> list[dict]:
    """把 worker/verifier 的 evidence 统一成可审计记录。"""
    out: list[dict] = []
    if not isinstance(items, list):
        return out
    for e in items:
        if isinstance(e, str):
            detail, ref, etype = e, "", "note"
        elif isinstance(e, dict):
            detail = e.get("detail") or e.get("fact") or e.get("note") or json.dumps(e, ensure_ascii=False)
            ref = str(e.get("ref") or e.get("raw_ref") or e.get("source") or "")
            etype = str(e.get("type") or e.get("tool") or "note")
        else:
            detail, ref, etype = str(e), "", "note"
        resolved = _resolve_ref(task, ref)
        digest = ""
        if resolved is not None:
            try:
                digest = sha256_file(resolved)
            except Exception:
                digest = ""
        out.append({
            "qid": str(qid).upper(),
            "fact": str(detail)[:1000],
            "source": ref,
            "raw_ref": ref,
            "tool": etype,
            "cmd_sha256": cmd_sha256,
            "sha256": digest,
            "exists": resolved is not None,
            "ts": now_iso(),
        })
    return out


def evidence_gate(evidence: list[dict], conf: float | None) -> dict:
    """返回证据门禁结果；不直接改状态，由主控决定。"""
    n = len(evidence or [])
    direct = sum(1 for e in (evidence or []) if e.get("exists") or e.get("sha256"))
    distinct_sources = len({str(e.get("source", "")).split("/")[0] for e in (evidence or []) if e.get("source")})
    gate = "ok"
    capped = conf
    if n == 0:
        gate = "no_evidence"
        capped = min(float(conf if conf is not None else 0.6), 0.60)
    elif direct == 0:
        gate = "no_raw_ref"
        capped = min(float(conf if conf is not None else 0.6), 0.70)
    return {
        "gate": gate, "evidence_count": n, "direct_count": direct,
        "distinct_sources": distinct_sources, "conf_capped": capped,
    }


# ---------------------------------------------------------------------------
# 验证完整性审计
# ---------------------------------------------------------------------------


def _verification_log_has(task: Path, qid: str) -> bool:
    p = Path(task) / "verification.md"
    if not p.exists():
        return False
    text = read_text(p)
    return bool(re.search(rf"^###\s+{re.escape(str(qid).upper())}\s*[：:]", text, re.M))


def _adjudication_log_has(task: Path, qid: str) -> bool:
    p = Path(task) / "verification.md"
    if not p.exists():
        return False
    text = read_text(p)
    return bool(re.search(rf"^###\s+ADJUDICATE\s+{re.escape(str(qid).upper())}\b", text, re.M))


def verification_audit(task: Path) -> list[dict]:
    """逐题检查“已验证”是否有 verdict / 时间 / 验证日志或报告。"""
    task = Path(task)
    rows: list[dict] = []
    answers = sorted((task / "answers").glob("Q*.md"), key=lambda p: int(p.stem[1:]) if p.stem[1:].isdigit() else 0)
    for p in answers:
        qid = p.stem.upper()
        fm = read_front_matter(p)
        status = str(fm.get("status", "未作答"))
        if status not in ("已验证", "用户确认不需验证"):
            continue
        verdict = str(fm.get("verifier_verdict", "") or "")
        verified_at = str(fm.get("verified_at", "") or "")
        adjudicated_at = str(fm.get("adjudicated_at", "") or "")
        report = (case_dir(task) / "reports" / f"verify_{qid}.md").exists()
        user_confirmed = status == "用户确认不需验证"
        logged = _verification_log_has(task, qid) or (
            user_confirmed and _adjudication_log_has(task, qid))
        if user_confirmed:
            ok = bool(adjudicated_at or fm.get("adjudication_reason")) and (logged or report)
        else:
            ok = bool(verdict and verified_at) and (logged or report)
        rows.append({
            "qid": qid, "status": status, "verdict": verdict,
            "verified_at": verified_at, "adjudicated_at": adjudicated_at,
            "logged": logged, "report": report, "ok": ok,
            "answer": str(fm.get("answer", ""))[:120],
        })
    return rows


def audit_summary(rows: list[dict]) -> dict:
    bad = [r for r in rows if not r["ok"]]
    return {
        "total": len(rows), "ok": len(rows) - len(bad), "bad": len(bad),
        "bad_qids": [r["qid"] for r in bad],
    }


# ---------------------------------------------------------------------------
# 答案表解析与评分
# ---------------------------------------------------------------------------


def _strip_note(s: str) -> str:
    s = str(s or "").strip().strip("`").strip()
    s = s.replace("**", "").replace("__", "")
    m = re.search(r"\s*[（(]([^）)]*)[）)]\s*$", s)
    if m:
        note = m.group(1)
        prefix = s[:m.start()].strip()
        # 说明性括号：标准答案/原文/注/另有/次/学校/选项/简写/存疑
        if any(k in note for k in ("标准答案", "原文", "另有", "简写", "存疑", "待确认", "选项", "注")):
            s = prefix
        elif re.fullmatch(r"[A-Ea-e]", prefix):
            # A（2026-08-04 09:51:53）这类“选项字母 + 选项原文”统一取字母。
            s = prefix
        elif len(prefix) <= 2 and len(note) <= 16:
            s = prefix
    return s.strip()


def _letters(s: str) -> str | None:
    if re.fullmatch(r"[A-Ea-e\s、,，;；/]+", s):
        letters = sorted(set(re.findall(r"[A-Ea-e]", s.upper())))
        if letters:
            return "".join(letters)
    return None


def _norm_num(s: str) -> str | None:
    t = s.replace(",", "").replace("，", "").strip()
    if re.fullmatch(r"-?\d+(?:\.\d+)?", t):
        try:
            f = float(t)
            return str(int(f)) if f.is_integer() else str(f)
        except Exception:
            return t
    return None


def _norm_date(s: str) -> str | None:
    m = re.fullmatch(r"(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?", s.strip())
    if not m:
        return None
    y, mo, d, hh, mm, ss = m.groups()
    out = f"{int(y):04d}-{int(mo):02d}-{int(d):02d}"
    if hh is not None:
        out += f" {int(hh):02d}:{int(mm):02d}:{int(ss or 0):02d}"
    return out


def _norm_path(s: str) -> str:
    t = s.replace("\\", "/").casefold().strip()
    # 路径尾斜杠、DNS 尾点属于表示差异，不代表不同答案。
    t = t.rstrip("/").rstrip(".")
    return t or s.strip().casefold()


def canonical_answer(s: str) -> str:
    s = _strip_note(s)
    s = s.replace("（", "(").replace("）", ")")
    s = re.sub(r"\s+", " ", s).strip()
    s = re.sub(r"\s*/\s*", "/", s)
    letters = _letters(s)
    if letters:
        return letters
    s = s.casefold()
    s = s.replace("，", ",").replace("：", ":").replace("；", ";")
    if re.fullmatch(r"[\d,]+", s):
        s = s.replace(",", "")
    return s


def answer_match(actual: str, expected: str, loose: bool = False, alternatives: bool = True) -> bool:
    # 选项字母 + 选项文本（D（25H2））与纯选项文本（25H2）等价。
    for x, y in ((str(actual or ""), str(expected or "")), (str(expected or ""), str(actual or ""))):
        m = re.fullmatch(r"\s*([A-Ea-e])\s*[（(]([^）)]+)[）)]\s*", x)
        if m and answer_match(m.group(2), y, alternatives=alternatives):
            return True
    a = canonical_answer(actual)
    e = canonical_answer(expected)
    if not a or not e:
        return False
    if a == e:
        return True
    # 中文/混合实体名里的空格通常只是排版差异（如“一加Ace 5 至尊版”）。
    if any("\u4e00" <= ch <= "\u9fff" for ch in a + e):
        if re.sub(r"\s+", "", a) == re.sub(r"\s+", "", e):
            return True
    # “10:06:12 或 10:06:18” 这类二选一写法；判断两版是否一致时关闭。
    if alternatives:
        for x, y in ((a, e), (e, a)):
            if "或" in y:
                for part in re.split(r"或", y):
                    if answer_match(x, part, alternatives=False):
                        return True
    # 日期 + 更完整时间：2026-07-28 vs 2026-07-28 10:21:23
    da, de = _norm_date(a), _norm_date(e)
    if da and de:
        if da == de:
            return True
        if len(da) == 10 and de.startswith(da + " "):
            return True
        if len(de) == 10 and da.startswith(de + " "):
            return True
    # 省略号：23458…81234 vs 2345897609881234
    for x, y in ((a, e), (e, a)):
        if "…" in x or "..." in x:
            parts = re.split(r"…|\.\.\.", x)
            if len(parts) >= 2 and y.startswith(parts[0].strip()) and y.endswith(parts[-1].strip()):
                return True
    na, ne = _norm_num(a), _norm_num(e)
    if na is not None and ne is not None and na == ne:
        return True
    if _norm_path(a) == _norm_path(e):
        return True
    if loose and (a in e or e in a):
        return True
    return False


def _extract_hint(*values: str) -> str:
    for v in values:
        m = re.search(r"标准答案[为是]?\s*([^）)]+)", str(v or ""))
        if m:
            return m.group(1).strip()
    return ""


def parse_answer_key(path: Path) -> list[dict]:
    """解析“答案速查表”表格：| 题号 | 公众号 | 西电 | 一致? |。"""
    text = read_text(Path(path))
    # 优先取“附二/速查表”之后的最后一张 4 列表
    m = re.search(r"##\s*附二[^\n]*\n(.*)", text, re.S)
    section = m.group(1) if m else text
    rows: list[dict] = []
    for line in section.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        if not re.fullmatch(r"\d+", cells[0]):
            continue
        no = int(cells[0])
        rows.append({
            "no": no, "qid": f"Q{no}",
            "gongzhonghao": cells[1], "xidian": cells[2], "flag": cells[3],
            "standard_hint": _extract_hint(cells[1], cells[2]),
        })
    # 去重，保留最后一条（速查表）
    by = {r["no"]: r for r in rows}
    return [by[k] for k in sorted(by)]


def score_task(task: Path, key_rows: list[dict], prefer: str = "consensus",
               only_qids: set[str] | None = None) -> dict:
    """按答案表评分；only_qids 用于只评子集（定向重测）。"""
    task = Path(task)
    if only_qids:
        key_rows = [r for r in key_rows if str(r.get("qid")) in only_qids]
    details = []
    counts = {"consensus": 0, "consensus_correct": 0, "consensus_wrong": 0,
              "conflict": 0, "conflict_match_one": 0, "conflict_match_none": 0,
              "missing": 0, "answered": 0, "empty_evidence": 0,
              "high_conf": 0, "high_conf_wrong": 0,
              "standard_hint_total": 0, "standard_hint_match": 0, "standard_hint_miss": 0}
    for row in key_rows:
        qid = row["qid"]
        fm = read_front_matter(task / "answers" / f"{qid}.md")
        actual = str(fm.get("answer", "") or "").strip()
        status = str(fm.get("status", ""))
        conf = conf_value(fm, default=None)
        evidence = str(fm.get("evidence_refs", "") or "")
        gz, xd = row.get("gongzhonghao", ""), row.get("xidian", "")
        # 以两版答案是否实际一致判定冲突，避免依赖 ✅/⚠️/存疑 等不同标记。
        is_conflict = bool(gz and xd and not answer_match(gz, xd, alternatives=False))
        hint = str(row.get("standard_hint", "") or "")
        rec = {
            "qid": qid, "actual": actual, "status": status,
            "conf": conf, "evidence": evidence,
            "gongzhonghao": gz, "xidian": xd, "flag": row.get("flag", ""),
            "standard_hint": hint,
            "consensus": not is_conflict, "match": None, "expected": "",
        }
        if hint:
            counts["standard_hint_total"] += 1
            rec["hint_match"] = bool(actual and answer_match(actual, hint))
            if rec["hint_match"]:
                counts["standard_hint_match"] += 1
            else:
                counts["standard_hint_miss"] += 1
        if not actual:
            counts["missing"] += 1
            rec["match"] = "missing"
        else:
            counts["answered"] += 1
        if not evidence:
            counts["empty_evidence"] += 1
        if conf is not None and conf >= 0.8:
            counts["high_conf"] += 1
        if is_conflict:
            counts["conflict"] += 1
            m_gz = answer_match(actual, gz) if actual and gz else False
            m_xd = answer_match(actual, xd) if actual and xd else False
            if m_gz or m_xd:
                counts["conflict_match_one"] += 1
                rec["match"] = "match_one"
                rec["match_source"] = "gongzhonghao" if m_gz else "xidian"
                rec["expected"] = gz if m_gz else xd
            else:
                counts["conflict_match_none"] += 1
                rec["match"] = "match_none"
                rec["expected"] = f"{gz} | {xd}"
        else:
            counts["consensus"] += 1
            expected = gz or xd
            rec["expected"] = expected
            ok = answer_match(actual, expected) if actual else False
            if ok:
                counts["consensus_correct"] += 1
                rec["match"] = "correct"
            else:
                counts["consensus_wrong"] += 1
                rec["match"] = "wrong"
                if conf is not None and conf >= 0.8:
                    counts["high_conf_wrong"] += 1
        details.append(rec)
    total = len(key_rows)
    consensus = counts["consensus"]
    conflict = counts["conflict"]
    if prefer == "gongzhonghao":
        # 冲突题按公众号版本算一次“偏好正确率”，仅作参考
        pref_correct = sum(1 for d in details if d["consensus"] and d["match"] == "correct") + \
            sum(1 for d in details if not d["consensus"] and d["actual"] and
                answer_match(d["actual"], d.get("gongzhonghao", "")))
        pref_total = total
    elif prefer == "xidian":
        pref_correct = sum(1 for d in details if d["consensus"] and d["match"] == "correct") + \
            sum(1 for d in details if not d["consensus"] and d["actual"] and
                answer_match(d["actual"], d.get("xidian", "")))
        pref_total = total
    else:
        pref_correct = counts["consensus_correct"] + counts["conflict_match_one"]
        pref_total = consensus + conflict
    summary = {
        "task": str(task), "answer_key_rows": total,
        "consensus_total": consensus, "consensus_correct": counts["consensus_correct"],
        "consensus_wrong": counts["consensus_wrong"],
        "consensus_accuracy": round(counts["consensus_correct"] / consensus, 4) if consensus else None,
        "conflict_total": conflict, "conflict_match_one": counts["conflict_match_one"],
        "conflict_match_none": counts["conflict_match_none"],
        "answered": counts["answered"], "missing": counts["missing"],
        "empty_evidence": counts["empty_evidence"],
        "high_conf": counts["high_conf"], "high_conf_wrong": counts["high_conf_wrong"],
        "standard_hint_total": counts["standard_hint_total"],
        "standard_hint_match": counts["standard_hint_match"],
        "standard_hint_miss": counts["standard_hint_miss"],
        "prefer": prefer, "prefer_correct": pref_correct, "prefer_total": pref_total,
        "prefer_accuracy": round(pref_correct / pref_total, 4) if pref_total else None,
        "counts": counts,
    }
    return {"summary": summary, "details": details}


def score_report_md(result: dict) -> str:
    s = result["summary"]
    lines = [
        "# Ground-truth 评分报告",
        "",
        f"- 任务：`{s['task']}`",
        f"- 答案表：{s['answer_key_rows']} 题；两版一致 {s['consensus_total']}，冲突 {s['conflict_total']}",
        f"- 已作答：{s['answered']}；空答案：{s['missing']}",
        f"- **一致题正确率：{s['consensus_accuracy']}（{s['consensus_correct']}/{s['consensus_total']}）**",
        f"- 冲突题：命中任一版本 {s['conflict_match_one']}，两版都不中 {s['conflict_match_none']}",
        f"- 高置信（≥0.8）答案：{s['high_conf']}，其中错误 {s['high_conf_wrong']}",
        f"- 无证据答案：{s['empty_evidence']}",
        f"- 官方提示答案（标准答案括注）：{s['standard_hint_total']} 题，命中 {s['standard_hint_match']}，未中 {s['standard_hint_miss']}",
        f"- 偏好口径（{s['prefer']}）：{s['prefer_accuracy']}（{s['prefer_correct']}/{s['prefer_total']}）",
        "",
        "## 逐题",
        "",
        "| 题号 | 实际 | 期望（一致题/冲突题） | 判定 | conf | 状态 |",
        "|---|---|---|---|---:|---|",
    ]
    for d in result["details"]:
        lines.append(
            f"| {d['qid']} | `{str(d['actual'])[:80]}` | `{str(d['expected'])[:80]}` | "
            f"{d['match']} | {d['conf'] if d['conf'] is not None else ''} | {d['status']} |"
        )
    return "\n".join(lines) + "\n"


def stability_compare(tasks: list[Path], key_rows: list[dict] | None = None) -> dict:
    """比较多次运行/多个任务在同一 qid 上的答案是否稳定。"""
    task_list = [Path(t) for t in tasks]
    qids = []
    if key_rows:
        qids = [r["qid"] for r in key_rows]
    else:
        for t in task_list:
            for p in (t / "answers").glob("Q*.md"):
                if p.stem.upper() not in qids:
                    qids.append(p.stem.upper())
        qids.sort(key=lambda q: int(q[1:]) if q[1:].isdigit() else 0)
    rows = []
    for qid in qids:
        vals = []
        metas = []
        for t in task_list:
            fm = read_front_matter(t / "answers" / f"{qid}.md")
            vals.append(str(fm.get("answer", "") or ""))
            metas.append({
                "prompt_sha256": str(fm.get("prompt_sha256", "") or ""),
                "chain": str(fm.get("chain", "") or ""),
                "model": str(fm.get("model", "") or ""),
            })
        canon = [canonical_answer(v) for v in vals]
        stable = len(set(canon)) <= 1
        pshas = [m["prompt_sha256"] for m in metas if m["prompt_sha256"]]
        chains = [m["chain"] for m in metas if m["chain"]]
        models = [m["model"] for m in metas if m["model"]]
        rec = {"qid": qid, "answers": vals, "stable": stable, "meta": metas,
               "prompt_changed": (len(set(pshas)) > 1) if len(pshas) >= 2 else None,
               "chain_changed": (len(set(chains)) > 1) if len(chains) >= 2 else None,
               "model_changed": (len(set(models)) > 1) if len(models) >= 2 else None,
               "prompt_meta_missing": len(pshas) < len(metas)}
        if key_rows:
            key = next((r for r in key_rows if r["qid"] == qid), None)
            if key:
                rec["expected"] = key.get("gongzhonghao") if "⚠" not in key.get("flag", "") else \
                    f"{key.get('gongzhonghao')} | {key.get('xidian')}"
                rec["correct"] = [answer_match(v, key.get("gongzhonghao", "")) or
                                  answer_match(v, key.get("xidian", "")) for v in vals]
        rows.append(rec)
    stable_n = sum(1 for r in rows if r["stable"])
    return {
        "tasks": [str(t) for t in task_list],
        "total": len(rows), "stable": stable_n, "flip": len(rows) - stable_n,
        "flip_rate": round((len(rows) - stable_n) / len(rows), 4) if rows else None,
        "rows": rows,
    }


# ---------------------------------------------------------------------------
# 预算 / 优先级 / REQ
# ---------------------------------------------------------------------------


def make_budget(total_s: int, run_ratio: float = 0.60, verify_ratio: float = 0.30) -> dict:
    now = time.time()
    total_s = max(60, int(total_s))
    run_end = now + total_s * run_ratio
    verify_end = now + total_s * (run_ratio + verify_ratio)
    return {
        "started_at": now_iso(), "started_epoch": now, "total_s": total_s,
        "run_ratio": run_ratio, "verify_ratio": verify_ratio,
        "buffer_ratio": round(1 - run_ratio - verify_ratio, 2),
        "run_end_epoch": run_end, "verify_end_epoch": verify_end,
        "buffer_end_epoch": now + total_s,
        "run_end": datetime.fromtimestamp(run_end).astimezone().strftime("%Y-%m-%dT%H:%M:%S"),
        "verify_end": datetime.fromtimestamp(verify_end).astimezone().strftime("%Y-%m-%dT%H:%M:%S"),
        "buffer_end": datetime.fromtimestamp(now + total_s).astimezone().strftime("%Y-%m-%dT%H:%M:%S"),
    }


def budget_phase(budget: dict) -> str:
    if not budget:
        return "run"
    now = time.time()
    if now < float(budget.get("run_end_epoch", 0) or 0):
        return "run"
    if now < float(budget.get("verify_end_epoch", 0) or 0):
        return "verify"
    if now < float(budget.get("buffer_end_epoch", 0) or 0):
        return "buffer"
    return "expired"


def budget_remaining(budget: dict) -> dict:
    now = time.time()
    return {
        "phase": budget_phase(budget),
        "total_remaining_s": max(0, round(float(budget.get("buffer_end_epoch", now)) - now, 1)),
        "phase_remaining_s": max(0, round(
            (float(budget.get("run_end_epoch", now)) if budget_phase(budget) == "run" else
             float(budget.get("verify_end_epoch", now)) if budget_phase(budget) == "verify" else
             float(budget.get("buffer_end_epoch", now))) - now, 1)),
    }


def verify_priority(score: float = 1.0, conf: float | None = 0.6, deps: int = 0) -> float:
    return float(score or 1.0) * (1.0 - clamp(conf if conf is not None else 0.6)) * \
        math.log(1.0 + max(0, int(deps or 0)))


def req_hash(need: str, files: list | None = None) -> str:
    norm = re.sub(r"\s+", " ", str(need or "")).strip().casefold()
    fs = sorted(str(f).replace("\\", "/").casefold() for f in (files or []))
    return sha256_text(norm + "|" + "|".join(fs))[:16]

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P0-P2 治理能力回归测试（不调用模型，不写权威任务）。"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ctl"))
import forensics_ctl as fc  # noqa: E402
import pf_plus as pf  # noqa: E402

WORK = ROOT.parent / "work" / "_governance_test"
FULL = ROOT / "tasks" / "fulltest-20261126-1"
KEY = ROOT / "benchmarks" / "2026-meiya-individual-answers.md"


def check(name: str, cond: bool, detail: str = "") -> None:
    if not cond:
        raise AssertionError(f"{name} failed: {detail}")
    print(f"  OK {name}")


def make_task(name: str = "task") -> Path:
    task = WORK / name
    if task.exists():
        shutil.rmtree(task)
    qfile = WORK / f"{name}-questions.txt"
    qfile.parent.mkdir(parents=True, exist_ok=True)
    qfile.write_text("Q1：测试题，字段值是什么？\n", encoding="utf-8")
    args = argparse.Namespace(task=str(task), questions=str(qfile),
                              material=str(ROOT / "sandbox" / "material"), mode="normal")
    with contextlib.redirect_stdout(io.StringIO()):
        fc.cmd_init(args)
    return task


def seed_verified(task: Path, with_multi: bool = False) -> None:
    st = fc.load_state(task)
    work = task / "work" / "Q1"
    work.mkdir(parents=True, exist_ok=True)
    (work / "out.txt").write_text("db_host=10.20.30.40\n", encoding="utf-8")
    raw = task / "logs" / "fake-solve.jsonl"
    raw.parent.mkdir(parents=True, exist_ok=True)
    raw.write_text('{"type":"assistant"}\n', encoding="utf-8")
    res = {
        "question": "Q1", "answer": "10.20.30.40", "status": "unverified", "level": "L1",
        "conf": 0.88,
        "evidence": [{"type": "file", "ref": "work/Q1/out.txt", "raw_ref": "work/Q1/out.txt",
                      "detail": "out.txt 显示 db_host=10.20.30.40"}],
        "commands": ["cat out.txt"], "notes": "governance test",
    }
    fc.commit_answer(task, "Q1", res, raw, 1.2, st)
    ver = {
        "question": "Q1", "verdict": "pass", "level": "L2",
        "candidate_answer": "10.20.30.40", "final_answer": "10.20.30.40",
        "verify": {"hetero": True, "cross": True, "format": True}, "conf": 0.95,
        "evidence": [{"type": "file", "ref": "work/Q1/out.txt", "raw_ref": "work/Q1/out.txt",
                      "detail": "独立复算一致"}],
        "commands": ["cat out.txt"], "reason": "三维全过",
    }
    vraw = task / "logs" / "fake-verify.jsonl"
    vraw.write_text('{"type":"assistant"}\n', encoding="utf-8")
    fc.commit_verify(task, "Q1", ver, vraw, 1.0, st, "BATCH-GOV")
    if with_multi:
        fm, body = fc.read_fm(task / "answers" / "Q1.md")
        fm.update({"multi_solution": "agree", "multi_answer": "10.20.30.40",
                   "multi_conf": "0.86", "multi_at": fc.now_iso()})
        fc.write_fm(task / "answers" / "Q1.md", fm, body)


def finalize_args(task: Path, **kw):
    base = dict(task=str(task), include_skipped=True, allow_unverified=False,
                allow_audit_gaps=False, allow_low_conf=False,
                require_multi_solution=False)
    base.update(kw)
    return argparse.Namespace(**base)


def test_answer_key() -> None:
    print("[1] answer key / normalization")
    rows = pf.parse_answer_key(KEY)
    check("128 rows", len(rows) == 128, str(len(rows)))
    result = pf.score_task(FULL, rows)
    s = result["summary"]
    check("113 consensus", s["consensus_total"] == 113, str(s["consensus_total"]))
    check("113/113 consensus correct", s["consensus_correct"] == 113,
          f"{s['consensus_correct']}/{s['consensus_total']}")
    check("official hints 3", s["standard_hint_total"] == 3, str(s["standard_hint_total"]))
    check("option text equivalence", pf.answer_match("D（25H2）", "25H2"))
    check("date prefix", pf.answer_match("2026-07-28", "2026-07-28 10:21:23"))
    check("ellipsis", pf.answer_match("23458…81234", "2345897609881234"))
    check("multi-choice letters", pf.answer_match("A、D", "AD"))


def test_audit() -> None:
    print("[2] verification audit / gates")
    rows = pf.verification_audit(FULL)
    summary = pf.audit_summary(rows)
    check("audit totals", summary["total"] == summary["ok"] + summary["bad"], str(summary))
    check("full task audit clean", summary["bad"] == 0, str(summary.get("bad_qids")))
    # 构造一个已知缺口，确认审计能识别
    task = make_task("audit_gap")
    seed_verified(task)
    p = task / "answers" / "Q1.md"
    fm, body = fc.read_fm(p)
    fm.pop("verifier_verdict", None)
    fm.pop("verified_at", None)
    fc.write_fm(p, fm, body)
    gap = pf.audit_summary(pf.verification_audit(task))
    check("fixture gap detected", gap["bad"] == 1, str(gap))


def test_sidecar_and_gates() -> None:
    print("[3] sidecar + commit gates")
    task = make_task("sidecar")
    seed_verified(task)
    fm, _ = fc.read_fm(task / "answers" / "Q1.md")
    check("verified", fm.get("status") == "已验证", str(fm.get("status")))
    check("verify_passed", fm.get("verify_passed") == "3", str(fm.get("verify_passed")))
    check("conf numeric", fm.get("conf") == "0.95", str(fm.get("conf")))
    check("evidence count", fm.get("evidence_count") == "1", str(fm.get("evidence_count")))
    for name in ("evidence.jsonl", "answers.jsonl", "reports/verify_Q1.md",
                 "state/runtime.json", "trace/Q1.jsonl"):
        check(f"sidecar {name}", (task / "case" / name).exists())
    check("audit ok", pf.verification_audit(task)[0]["ok"])
    with contextlib.redirect_stdout(io.StringIO()):
        fc.cmd_finalize(finalize_args(task))
    check("finalize ok", (task / "writeup.md").exists())

    # 审计缺口 → exit 3
    g1 = WORK / "gate_audit"
    if g1.exists():
        shutil.rmtree(g1)
    shutil.copytree(task, g1)
    fm, body = fc.read_fm(g1 / "answers" / "Q1.md")
    fm.pop("verifier_verdict", None)
    fm.pop("verified_at", None)
    fc.write_fm(g1 / "answers" / "Q1.md", fm, body)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_finalize(finalize_args(g1))
        raise AssertionError("audit gate did not fire")
    except SystemExit as e:
        check("audit gate exit 3", e.code == 3, str(e.code))

    # 无证据 → exit 4
    g2 = WORK / "gate_evidence"
    if g2.exists():
        shutil.rmtree(g2)
    shutil.copytree(task, g2)
    fm, body = fc.read_fm(g2 / "answers" / "Q1.md")
    fm["evidence_refs"] = ""
    fc.write_fm(g2 / "answers" / "Q1.md", fm, body)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_finalize(finalize_args(g2))
        raise AssertionError("evidence gate did not fire")
    except SystemExit as e:
        check("evidence gate exit 4", e.code == 4, str(e.code))

    # 缺多解法 → exit 5
    g3 = WORK / "gate_multi"
    if g3.exists():
        shutil.rmtree(g3)
    shutil.copytree(task, g3)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_finalize(finalize_args(g3, require_multi_solution=True))
        raise AssertionError("multi-solution gate did not fire")
    except SystemExit as e:
        check("multi gate exit 5", e.code == 5, str(e.code))


def test_chains() -> None:
    print("[4] chain routing")
    cases = {
        "内存镜像 .raw，找进程和注入": "mem_forensics",
        "分析 pcap 流量中的回连 C2": "net_traffic",
        "图片 LSB 隐写和 binwalk 嵌套": "file_stego",
        "iPhone WhatsApp 备份聊天记录": "mobile_app_db",
        "服务器 mysql 数据库和 nginx 日志": "server_db",
        "APK 逆向 加固 脱壳": "reverse",
        "EVTX 日志时间线": "timeline_log",
        "NTUSER.DAT 注册表 USB 记录": "win_artifact",
        "完全无法归类的跨域混装题": "open_ended",
    }
    for text, want in cases.items():
        got = fc.route_chain(text, "")
        check(f"route {want}", got == want, f"{got} != {want}")
    check("chain files 9", len(list((ROOT / ".agents/skills/chains").glob("*/SKILL.md"))) == 9)


def test_budget() -> None:
    print("[5] budget / priority")
    b = pf.make_budget(600, 0.6, 0.3)
    check("phase run", pf.budget_phase(b) == "run", pf.budget_phase(b))
    b["run_end_epoch"] = 1
    b["verify_end_epoch"] = 9999999999
    check("phase verify", pf.budget_phase(b) == "verify", pf.budget_phase(b))
    b["verify_end_epoch"] = 1
    b["buffer_end_epoch"] = 9999999999
    check("phase buffer", pf.budget_phase(b) == "buffer", pf.budget_phase(b))
    b["buffer_end_epoch"] = 1
    check("phase expired", pf.budget_phase(b) == "expired", pf.budget_phase(b))
    check("priority ordering", pf.verify_priority(3, 0.6, 2) > pf.verify_priority(1, 0.9, 0))


def test_consult() -> None:
    print("[6] REQ dedup / limit")
    task = make_task("consult")
    ns = argparse.Namespace(task=str(task), frm="Q1", need="same need",
                            files=["a.txt"], reason="", urgency="normal", force=False)
    with contextlib.redirect_stdout(io.StringIO()):
        fc.cmd_consult_request(ns)
        fc.cmd_consult_request(ns)
    check("dedup one file", len(list((task / "consult").glob("*.json"))) == 1,
          str(len(list((task / "consult").glob("*.json")))))
    for i in range(2):
        ns2 = argparse.Namespace(task=str(task), frm="Q1", need=f"other {i}",
                                 files=[f"{i}.txt"], reason="", urgency="normal", force=False)
        with contextlib.redirect_stdout(io.StringIO()):
            fc.cmd_consult_request(ns2)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        fc.cmd_consult_request(argparse.Namespace(
            task=str(task), frm="Q1", need="fourth", files=["d.txt"],
            reason="", urgency="normal", force=False))
    check("limit refused", "refused" in out.getvalue(), out.getvalue())
    check("3 requests", len(list((task / "consult").glob("*.json"))) == 3)


def test_tool_run() -> None:
    print("[7] tool_run summary / silent fail")
    out = WORK / "tool_strings.txt"
    proc = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(ROOT / "tools" / "tool_run.py"),
         "--tool", "strings_scan", "--arg",
         f"file={ROOT / 'sandbox' / 'material' / 'notes.txt'}", "--out", str(out)],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    data = json.loads(proc.stdout)
    check("tool ok", data.get("status") == "ok", str(data))
    check("sha256", len(data.get("sha256", "")) == 64)
    check("summary", bool(data.get("summary")))
    bad = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(ROOT / "tools" / "tool_run.py"),
         "--tool", "disk_info", "--arg", f"image={WORK / 'missing.E01'}",
         "--out", str(WORK / "tool_missing.txt")],
        capture_output=True, text=True, encoding="utf-8", errors="replace")
    bdata = json.loads(bad.stdout)
    check("silent fail detected", bdata.get("status") == "silent_fail", str(bdata))


def test_remote_cmd() -> None:
    print("[8] multi-machine command")
    m = fc.get_machine("node1")
    task = Path("tasks/fulltest-20261126-1").resolve()
    rt = fc.map_task_path(task, m)
    check("windows task path", rt.endswith("fulltest-20261126-1") and
          ("C:\\pi-forensics" in rt or "Shared Folders" in rt), rt)
    cmd = fc.build_remote_worker_cmd(m, ["worker-solve", "--task", rt, "--question", "Q1"])
    check("windows ctl", "forensics_ctl.py" in cmd and "C:\\pi-forensics" in cmd, cmd)
    check("no posix mount", "/mnt/share" not in cmd, cmd)
    check("local check", fc.get_machine("local").get("transport") == "local")


def test_leader_policy() -> None:
    print("[9] Leader policy")
    task = make_task("leader_policy")
    env = dict(**__import__("os").environ)
    env["PF_LEADER_POLICY"] = "1"
    proc = subprocess.run(
        [sys.executable, "-I", "-X", "utf8", str(ROOT / "ctl" / "forensics_ctl.py"),
         "finalize", "--task", str(task)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    check("finalize refused", proc.returncode == 3, str(proc.returncode))
    check("refused json", "refused" in (proc.stdout or ""), proc.stdout[:200])


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    test_answer_key()
    test_audit()
    test_sidecar_and_gates()
    test_chains()
    test_budget()
    test_consult()
    test_tool_run()
    test_remote_cmd()
    test_leader_policy()
    print("\nGOVERNANCE_OK")


if __name__ == "__main__":
    main()

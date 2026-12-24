#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
π-forensics 观察控制台（本地 Web GUI）

- 只读展示：任务状态、题目详情、作业队列、Leader 决策日志、worker 事件流
- 可执行：程序主控启动/停止、单题解题/验证、按块解题、汇总；旧任务只读
- 所有操作都走 forensics_ctl.py 的既有命令，GUI 不直接改状态文件

启动：
  python -I gui/server.py --task sandbox --port 8765
打开：
  http://127.0.0.1:8765/
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import io
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
import urllib.request

os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONIOENCODING", "utf-8")

FROZEN = bool(getattr(sys, "frozen", False))
RESOURCE_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent)) if FROZEN \
    else Path(__file__).resolve().parent.parent
APP_ROOT = Path(os.environ.get("PI_FORENSICS_ROOT") or
                (Path(sys.executable).resolve().parent if FROZEN else RESOURCE_ROOT))
ROOT = RESOURCE_ROOT
CTL = ROOT / "ctl" / "forensics_ctl.py"
if str(ROOT / "ctl") not in sys.path:
    sys.path.insert(0, str(ROOT / "ctl"))
try:
    import pf_plus as pf
except Exception:  # GUI 仍可在无 sidecar 的旧包上启动
    pf = None
TASKS = APP_ROOT / "tasks"
INDEX = ROOT / "gui" / "index.html"
MODELS = ROOT / "config" / "models.json"
TOOL_REGISTRY = ROOT / "tools" / "tool_registry.json"
TOOL_PATHS = ROOT / "config" / "tool_paths.json"
MACHINES = ROOT / "config" / "machines.json"
MCP_CONFIG = ROOT / "config" / "mcp.json"
INBOX = APP_ROOT / "inbox"
DEFAULT_TASK = "sandbox"
SERVER_BIND = "127.0.0.1"
AUTH_TOKEN = ""

LOGIN_HTML = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>π-forensics 登录</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--text:#e6edf3;--dim:#8b949e;--blue:#58a6ff;--red:#f85149}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:14px/1.6 -apple-system,"Segoe UI","Microsoft YaHei",sans-serif}
.card{width:min(420px,92vw);background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:26px;box-shadow:0 24px 70px #0008}
h1{margin:0 0 4px;font-size:22px}.hint{color:var(--dim);font-size:12px;margin-bottom:18px}
input{width:100%;background:#0b0f14;border:1px solid var(--line);color:var(--text);border-radius:8px;padding:11px 12px;font-size:14px}
button{width:100%;margin-top:10px;background:#1f6feb;border:1px solid #1f6feb;color:#fff;border-radius:8px;padding:11px;font-size:14px;cursor:pointer}
button:hover{filter:brightness(1.1)}.err{color:var(--red);font-size:12px;min-height:18px;margin-top:8px}
code{background:#21262d;padding:1px 5px;border-radius:4px;font-size:12px}
</style></head><body>
<div class="card">
  <h1>π-forensics</h1>
  <div class="hint">请输入主控机启动时打印的访问 token。token 只用于本机/局域网鉴权，不会发送到外部。</div>
  <input id="tok" type="password" placeholder="访问 token" autofocus>
  <button id="go">进入控制台</button>
  <div class="err" id="err"></div>
  <div class="hint" style="margin-top:14px">启动命令示例：<code>python gui/server.py --lan --token &lt;token&gt;</code></div>
</div>
<script>
async function login(){
  const err=document.getElementById('err'); err.textContent='';
  try{
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({token:document.getElementById('tok').value.trim()})});
    const d=await r.json().catch(()=>({}));
    if(!r.ok || !d.ok) throw new Error(d.error||'token 不正确');
    location.reload();
  }catch(e){ err.textContent=e.message; }
}
document.getElementById('go').onclick=login;
document.getElementById('tok').addEventListener('keydown',e=>{ if(e.key==='Enter') login(); });
</script>
</body></html>"""



def read_text(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8")
    except Exception:
        return ""


def read_fm(p: Path) -> tuple[dict, str]:
    t = read_text(p)
    if not t.startswith("---"):
        return {}, t
    parts = t.split("---", 2)
    if len(parts) < 3:
        return {}, t
    fm = {}
    for ln in parts[1].strip().splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
                try:
                    v = json.loads(v)
                except Exception:
                    v = v.strip('"')
            fm[k.strip()] = v
    return fm, parts[2].lstrip("\n")


def safe_task(name: str) -> Path:
    p = (TASKS / name).resolve()
    if TASKS.resolve() not in p.parents and p != TASKS.resolve():
        raise ValueError("非法任务路径")
    if not (p / "state.md").exists():
        raise ValueError(f"任务不存在或未初始化：{name}")
    return p


def safe_qid(raw: str | None) -> str:
    q = ("Q1" if raw is None else str(raw)).strip().upper()
    if not re.fullmatch(r"Q\d+", q):
        raise ValueError(f"非法题号：{raw}")
    return q


def qids(task: Path) -> list[str]:
    return sorted([p.stem for p in (task / "questions").glob("Q*.md") if re.fullmatch(r"Q\d+", p.stem)],
                  key=lambda x: int(x[1:]))


def load_blocks(task: Path) -> list[dict]:
    p = task / "blocks.json"
    if not p.exists():
        return []
    try:
        d = json.loads(read_text(p) or "{}")
    except Exception:
        return []
    blocks = d.get("blocks") if isinstance(d, dict) else d
    return blocks if isinstance(blocks, list) else []


RUNTIME_STATES = {"running", "completed", "cancelled", "failed", "expired", "partial"}
QUESTION_STATUS = {
    "pending": "待处理", "solving": "解题中", "drafted": "未验证", "verifying": "验证中",
    "verified": "已验证", "verified_light": "轻验证", "conflict": "存在冲突", "insufficient": "证据不足",
    "failed": "失败", "blocked": "被阻塞",
}
# GUI 只记录自己启动的进程，覆盖 Popen 到首份新快照之间的空窗，不写任务状态。
_launches: dict[Path, tuple[subprocess.Popen, str, Path]] = {}
_writers: dict[Path, threading.Lock] = {}
_interrupted: dict[Path, str] = {}


def runtime_status(task: Path) -> dict:
    path = task / "runtime" / "status.json"
    status = {}
    try:
        status = json.loads(path.read_text(encoding="utf-8-sig"))
        if (not isinstance(status, dict) or str(status.get("state")) not in RUNTIME_STATES
                or not status.get("run_id") or not isinstance(status.get("questions"), dict)
                or any(not isinstance(r, dict) or str(r.get("status")) not in QUESTION_STATUS
                       for r in status["questions"].values())):
            raise ValueError("状态字段不完整")
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        return {"state": "unknown", "error": f"无法读取 runtime/status.json：{exc}", "questions": {}}
    launch = _launches.get(task)
    if launch:
        proc, previous, log = launch
        code = proc.poll()
        if status.get("run_id", "") == previous:
            if code is None:
                return {"state": "starting", "pid": proc.pid, "questions": {}}
            return {"state": "failed", "run_id": previous, "questions": {},
                    "error": f"主控退出（{code}），未生成新状态。请检查 logs/{log.name}"}
        if code is not None and status.get("state") == "running" and status.get("pid") == proc.pid:
            return {**status, "state": "failed", "error": f"主控退出（{code}），未写入终态。请检查 logs/{log.name}"}
    if status.get("state") == "running" and _interrupted.get(task) == status["run_id"]:
        return {**status, "state": "failed", "active": 0, "error": "主控已中断，可重新启动。"}
    return status


def execution_info(task: Path) -> dict:
    rt = runtime_status(task)
    jobs = []
    for path in sorted((task / "jobs").glob("*.json")):
        job = _load_json_file(path, None)
        if not isinstance(job, dict):
            job = {"status": "unknown", "error": "旧作业记录不可读"}
        jobs.append({**job, "file": path.name})
    unfinished = any(j.get("status") not in ("done", "failed", "stopped", "cancelled", "expired", "completed")
                     for j in jobs)
    # init 也会生成 jobs/、state/runtime.json、空答案模板，不能以它们的存在判断旧任务。
    legacy = not rt and (bool(jobs) or any((task / "logs").glob("leader-*.jsonl"))
                         or read_fm(task / "state.md")[0].get("phase") in ("verify", "finalize", "done")
                         or any(a.get("answer") or a.get("status") not in (None, "", "未作答")
                                for a, _ in (answer_status(task, q) for q in qids(task))))
    reason = ""
    if unfinished:
        reason = "存在未完成或无法确认状态的旧作业，任务只读，请新建任务。"
    elif legacy:
        reason = "旧任务只读，不自动迁移。请新建任务使用程序主控。"
    elif rt.get("state") == "unknown":
        reason = rt["error"]
    elif rt.get("state") in ("starting", "running"):
        reason = "程序主控运行中，禁止聊天和其他并发写入。"
    return {"runtime": rt or None, "legacy": legacy, "write_blocked": reason,
            "jobs": jobs if legacy else []}


def _derive_tier(status: str, tier: str | None = None) -> str:
    if tier in ("L0", "L1", "L2", "L3"):
        return str(tier)
    if status == "verified":
        return "L3"
    if status == "verified_light":
        return "L2"
    if status in ("insufficient", "drafted", "verifying"):
        return "L1"
    return "L0"


def _session_stats_by_qid(rt: dict | None) -> dict[str, dict]:
    stats: dict[str, dict] = {}
    for s in ((rt or {}).get("sessions") or []):
        if not isinstance(s, dict):
            continue
        qid = str(s.get("qid") or "").upper()
        if not qid:
            continue
        cur = stats.setdefault(qid, {
            "tokens_in": 0, "tokens_cache": 0, "tokens_out": 0, "tokens_total": 0,
            "compactions": 0, "model_turns": 0, "tool_calls": 0,
            "elapsed_s": 0.0, "solve_s": 0.0, "verify_s": 0.0,
            "expert_id": "", "verify_profile": "", "block_id": "", "est_rmb": 0.0,
        })
        ti = int(s.get("prompt_tokens") or 0)
        tc = int(s.get("cache_tokens") or 0)
        to = int(s.get("completion_tokens") or 0)
        el = float(s.get("elapsed_s") or 0.0)
        cur["tokens_in"] += ti
        cur["tokens_cache"] += tc
        cur["tokens_out"] += to
        cur["tokens_total"] += ti + tc + to
        cur["compactions"] += int(s.get("compactions") or 0)
        cur["model_turns"] += int(s.get("model_turns") or 0)
        cur["tool_calls"] += int(s.get("tool_calls") or 0)
        cur["elapsed_s"] = round(cur["elapsed_s"] + el, 2)
        if s.get("role") == "verify":
            cur["verify_s"] = round(cur["verify_s"] + el, 2)
        else:
            cur["solve_s"] = round(cur["solve_s"] + el, 2)
        if s.get("expert_id"):
            cur["expert_id"] = str(s["expert_id"])
        if s.get("verify_profile"):
            cur["verify_profile"] = str(s["verify_profile"])
        if s.get("block_id"):
            cur["block_id"] = str(s["block_id"])
    for cur in stats.values():
        cur["est_rmb"] = round((cur["tokens_in"] * 2.0 + cur["tokens_cache"] * 0.2 + cur["tokens_out"] * 3.0) / 1e6, 4)
    return stats


def _runtime_timing_summary(task: Path, rt: dict | None) -> dict:
    rt = rt or {}
    m = rt.get("metrics") or {}
    sessions = [s for s in (rt.get("sessions") or []) if isinstance(s, dict)]
    solve_s = 0.0
    verify_s = 0.0
    reopen_s = 0.0
    handoff_s = 0.0
    t_min = None
    t_max = None
    for s in sessions:
        el = float(s.get("elapsed_s") or 0.0)
        role = s.get("role")
        att = int(s.get("attempt") or 0)
        sr = str(s.get("state_reason") or "")
        if sr.startswith("handoff"):
            handoff_s += el
        elif att > 0:
            reopen_s += el
        if role == "verify":
            verify_s += el
        else:
            solve_s += el
        ca = s.get("created_at")
        la = s.get("last_active_at")
        if isinstance(ca, (int, float)) and ca > 0:
            t_min = ca if t_min is None else min(t_min, ca)
        if isinstance(la, (int, float)) and la > 0:
            t_max = la if t_max is None else max(t_max, la)
    elapsed_s = rt.get("elapsed_s")
    rid = str(rt.get("run_id") or "")
    if elapsed_s is None and rid:
        fp = task / "runtime" / "runs" / rid / "frozen.json"
        if fp.is_file():
            try:
                fdoc = json.loads(fp.read_text(encoding="utf-8"))
                if isinstance(fdoc, dict) and isinstance(fdoc.get("elapsed_s"), (int, float)):
                    elapsed_s = float(fdoc["elapsed_s"])
            except Exception:
                pass
    if elapsed_s is None and t_min is not None:
        end_t = time.time() if rt.get("state") in ("running", "starting") else (t_max or t_min)
        elapsed_s = max(0.0, end_t - t_min)
    started_at = rt.get("started_at")
    if not started_at and t_min is not None:
        try:
            started_at = time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(t_min))
        except Exception:
            started_at = ""
    return {
        "elapsed_s": round(float(elapsed_s or 0.0), 1),
        "started_at": str(started_at or ""),
        "solve_worker_s": round(solve_s, 1),
        "verify_worker_s": round(verify_s, 1),
        "reopen_worker_s": round(reopen_s, 1),
        "handoff_worker_s": round(handoff_s, 1),
        "replay_s": round(float(m.get("replay_s") or 0.0), 1),
        "first_candidate_s": m.get("first_candidate_s"),
        "first_verified_s": m.get("first_verified_s"),
    }


def _load_manifest_policy(task: Path, rt: dict | None) -> dict:
    rid = str((rt or {}).get("run_id") or "")
    if not rid:
        return {}
    mp = task / "runtime" / "runs" / rid / "manifest.json"
    if not mp.is_file():
        return {}
    try:
        doc = json.loads(mp.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            return {}
        budget = doc.get("budget") if isinstance(doc.get("budget"), dict) else {}
        model_val = str(doc.get("model") or "")
        provider_val = str(doc.get("provider") or "")
        if not provider_val and "/" in model_val:
            provider_val, model_val = model_val.split("/", 1)
        return {
            "session_policy": doc.get("session_policy") or {},
            "budget_duration": doc.get("budget_duration") if doc.get("budget_duration") is not None else budget.get("duration"),
            "cost_budget": doc.get("cost_budget") if doc.get("cost_budget") is not None else budget.get("cost"),
            "workers": doc.get("workers") if doc.get("workers") is not None else budget.get("workers"),
            "timeout": doc.get("timeout") if doc.get("timeout") is not None else budget.get("timeout"),
            "mode": doc.get("mode"),
            "model": model_val or doc.get("model"),
            "provider": provider_val or doc.get("provider"),
        }
    except Exception:
        return {}


def answer_status(task: Path, qid: str, runtime: dict | None = None) -> tuple[dict, str]:
    af, body = read_fm(task / "answers" / f"{qid}.md")
    # 单题/按块快照只覆盖本轮涉及的题；空答案也必须覆盖旧答案。
    row = (runtime or {}).get("questions", {}).get(qid)
    if row:
        rst = row["status"]
        tier = _derive_tier(rst, row.get("tier"))
        af.update(
            status=QUESTION_STATUS[rst],
            runtime_status=rst,
            answer=row.get("answer", ""),
            reason=row.get("reason", ""),
            level=tier,
            tier=tier,
            confidence_pct=row.get("confidence_pct"),
            conf=row.get("conf"),
            role=row.get("role", ""),
            turn=row.get("turn", 0),
            cost=row.get("cost", 0.0),
            checkpoint=bool(row.get("checkpoint", False)),
            gap=row.get("gap", ""),
        )
    return af, body


def answered(row: dict) -> bool:
    if row.get("runtime_status"):
        return row["runtime_status"] in ("drafted", "verifying", "verified", "verified_light", "conflict")
    return row.get("status") not in (None, "", "未作答", "证据不足")


def blocks_payload(task: Path, status: dict | None = None, runtime: dict | None = None) -> dict:
    blocks = load_blocks(task)
    rt = runtime if runtime is not None else runtime_status(task)
    if status is None:
        status = {q: answer_status(task, q, rt)[0] for q in qids(task)}
    qstats = _session_stats_by_qid(rt)
    def _block_entry(base: dict, qs: list[str]) -> dict:
        rows = [status.get(q, {}) for q in qs]
        t_in = sum(qstats.get(q, {}).get("tokens_in", 0) for q in qs)
        t_cac = sum(qstats.get(q, {}).get("tokens_cache", 0) for q in qs)
        t_out = sum(qstats.get(q, {}).get("tokens_out", 0) for q in qs)
        t_tot = t_in + t_cac + t_out
        comps = sum(qstats.get(q, {}).get("compactions", 0) for q in qs)
        el_s = round(sum(qstats.get(q, {}).get("elapsed_s", 0.0) for q in qs), 1)
        sv_s = round(sum(qstats.get(q, {}).get("solve_s", 0.0) for q in qs), 1)
        vf_s = round(sum(qstats.get(q, {}).get("verify_s", 0.0) for q in qs), 1)
        hit = round(t_cac / (t_in + t_cac) * 100, 1) if (t_in + t_cac) > 0 else 0.0
        rmb = round((t_in * 2.0 + t_cac * 0.2 + t_out * 3.0) / 1e6, 3)
        return {
            **base,
            "questions": qs,
            "total": len(qs),
            "done": sum(map(answered, rows)),
            "verified": sum(1 for r in rows if r.get("status") == "已验证"),
            "verified_light": sum(1 for r in rows if r.get("status") == "轻验证"),
            "conflict": sum(1 for r in rows if r.get("status") == "存在冲突"),
            "insufficient": sum(1 for r in rows if r.get("status") == "证据不足"),
            "blocked": sum(1 for r in rows if r.get("status") == "被阻塞"),
            "active": sum(1 for r in rows if r.get("runtime_status") in ("solving", "verifying")),
            "tokens_total": t_tot,
            "tokens_in": t_in,
            "tokens_cache": t_cac,
            "tokens_out": t_out,
            "cache_hit_pct": hit,
            "compactions": comps,
            "elapsed_s": el_s,
            "solve_s": sv_s,
            "verify_s": vf_s,
            "est_rmb": rmb,
        }
    out = []
    for b in blocks:
        qs = [str(x).upper() for x in (b.get("questions") or [])]
        out.append(_block_entry(b, qs))
    assigned = {q for b in out for q in b["questions"]}
    unassigned = [q for q in status if q not in assigned]
    if unassigned:
        out.append(_block_entry({"id": "B0", "title": "未分块", "expert": "", "virtual": True}, unassigned))
    return {"blocks": out}


def block_for_qid(task: Path, qid: str) -> dict | None:
    q = qid.upper()
    for b in load_blocks(task):
        if q in [str(x).upper() for x in (b.get("questions") or [])]:
            return b
    return None


def finalize_blockers(task: Path) -> dict[str, int]:
    rt = runtime_status(task)
    allowed = ("已验证", "轻验证", "用户确认不需验证") if rt is not None else ("已验证", "用户确认不需验证")
    counts: dict[str, int] = {}
    for q in qids(task):
        status = answer_status(task, q, rt)[0].get("status", "未作答")
        if status not in allowed:
            counts[status] = counts.get(status, 0) + 1
    return counts


def settings_payload() -> dict:
    try:
        cfg = json.loads(read_text(MODELS) or "{}")
    except Exception:
        cfg = {}
    # 兼容旧配置：旧版只有 solve/verify/consult，没有 worker 字段。
    for mode in ("online", "local"):
        sec = cfg.get(mode)
        if isinstance(sec, dict) and not sec.get("worker"):
            sec["worker"] = sec.get("solve") or sec.get("verify") or sec.get("consult") or ""
    return {"active": cfg.get("active", "online"), "config": cfg, "path": str(MODELS)}


def _pi_bin() -> str:
    env = os.environ.get("PI_BIN")
    if env and Path(env).exists():
        return env
    found = shutil.which("pi")
    if found and (os.name == "nt" or not found.startswith("/mnt/")):
        return found
    for c in (Path.home() / ".local" / "bin" / "pi",
              Path("/usr/local/bin/pi"),
              Path("/opt/homebrew/bin/pi"),
              Path.home() / ".npm-global" / "bin" / "pi",
              Path.home() / "Downloads" / "pi-windows-x64" / "pi.exe",
              Path.home() / "Downloads" / "pi-windows-x64" / "pi"):
        if c.exists():
            return str(c)
    raise ValueError("找不到 pi 可执行文件；请设置 PI_BIN")


def _pi_agent_dir() -> Path:
    return Path.home() / ".pi" / "agent"


def _load_models_store() -> dict:
    return _load_json_file(_pi_agent_dir() / "models-store.json", {}) or {}


def _load_models_json() -> dict:
    """Pi 实际读取的用户配置；provider 必须写在这里才会生效。"""
    return _load_json_file(_pi_agent_dir() / "models.json", {}) or {}


def _load_auth_store() -> dict:
    return _load_json_file(_pi_agent_dir() / "auth.json", {}) or {}


def _pi_configured_providers() -> dict:
    """合并 models.json（生效配置）与 models-store.json（目录缓存）。"""
    out: dict[str, dict] = {}
    store = _load_models_store()
    for pid, pdata in store.items():
        if isinstance(pdata, dict):
            out[pid] = dict(pdata)
    cfg = _load_models_json()
    for pid, pdata in (cfg.get("providers") or {}).items():
        if not isinstance(pdata, dict):
            continue
        cur = out.setdefault(pid, {})
        merged = {**cur, **pdata}
        if pdata.get("models") is not None:
            merged["models"] = list(pdata.get("models") or [])
        out[pid] = merged
    return out


PROTOCOLS = ["openai-completions", "openai-responses", "anthropic-messages",
             "google-generative-ai"]
INPUT_KINDS = ["text", "image"]
THINKING_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"]


def models_payload() -> dict:
    """Pi 的 provider/model 目录 + 当前角色配置；API key 永不返回。"""
    store = _pi_configured_providers()
    auth = _load_auth_store()
    cfg = settings_payload()
    providers = []
    flat = []
    for pid, pdata in store.items():
        if not isinstance(pdata, dict):
            continue
        models = pdata.get("models") or []
        base_url = str(pdata.get("baseUrl") or "")
        provider_api = str(pdata.get("api") or "")
        rows = []
        for m in models:
            if not isinstance(m, dict):
                continue
            mid = str(m.get("id") or "")
            if not mid:
                continue
            row = {
                "id": mid,
                "name": str(m.get("name") or mid),
                "value": f"{pid}/{mid}",
                "api": str(m.get("api") or provider_api),
                "baseUrl": str(m.get("baseUrl") or base_url),
                "contextWindow": m.get("contextWindow"),
                "maxTokens": m.get("maxTokens"),
                "reasoning": bool(m.get("reasoning")),
                "input": list(m.get("input") or ["text"]),
                "images": "image" in (m.get("input") or []),
                "thinkingLevels": sorted((m.get("thinkingLevelMap") or {}).keys()),
            }
            rows.append(row)
            flat.append(row)
            base_url = base_url or row["baseUrl"]
            provider_api = provider_api or row["api"]
        providers.append({
            "id": pid,
            "name": str(pdata.get("name") or pid),
            "baseUrl": base_url,
            "api": provider_api,
            "auth": "ready" if pid in auth else "missing",
            "authType": str((auth.get(pid) or {}).get("type") or "") if isinstance(auth.get(pid), dict) else "",
            "models": rows,
        })
    providers.sort(key=lambda x: x["id"].casefold())
    flat.sort(key=lambda x: (x["value"].casefold()))
    cfg_data = cfg.get("config") or {}
    pi_bin_str = ""
    if (Path.home() / ".pi" / "agent").exists():
        try:
            pi_bin_str = _pi_bin()
        except ValueError:
            pi_bin_str = ""
    return {
        "providers": providers,
        "models": flat,
        "active": cfg.get("active", "online"),
        "config": cfg_data,
        "path": cfg.get("path"),
        "protocols": PROTOCOLS,
        "inputs": INPUT_KINDS,
        "thinkingLevels": THINKING_LEVELS,
        "models_json": str(_pi_agent_dir() / "models.json"),
        "auth_path": str(_pi_agent_dir() / "auth.json"),
        "pi_bin": pi_bin_str,
    }


def model_test(provider: str, model: str = "", ping: bool = False) -> dict:
    from pf_session import filter_pi_flags, pi_cli_caps
    provider = str(provider or "").strip()
    model = str(model or "").strip()
    if not provider:
        raise ValueError("provider 不能为空")
    model_id = model.split("/", 1)[-1] if "/" in model else model
    pi_bin = _pi_bin()
    caps = pi_cli_caps(pi_bin)
    t0 = time.monotonic()
    if caps.get("auth_check", True):
        cmd = [pi_bin, "auth", "check", "--provider", provider, "--json"]
        if model_id:
            cmd += ["--model", model_id]
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=30,
                              cwd=str(ROOT))
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        try:
            data = json.loads(out.splitlines()[-1]) if out else {}
        except Exception:
            data = {"raw": out[-800:]}
        ok = proc.returncode == 0
    else:
        # Pi 0.73.x 等上游版本没有 `pi auth check` 子命令：检查 auth/models 配置并核对 --list-models
        auth = _load_auth_store()
        providers_cfg = _pi_configured_providers()
        p_cfg = providers_cfg.get(provider) if isinstance(providers_cfg.get(provider), dict) else {}
        has_auth = bool(auth.get(provider) or (isinstance(p_cfg, dict) and p_cfg.get("apiKey")))
        proc = subprocess.run([pi_bin, "--list-models"], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=20, cwd=str(ROOT))
        # pi 0.73.x writes --list-models table to stderr on some builds
        combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        err = "" if proc.returncode == 0 else (proc.stderr or "").strip()
        listed = False
        for line in combined.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == provider:
                if not model_id or parts[1] == model_id:
                    listed = True
                    break
        ok = (proc.returncode == 0) and has_auth and (listed or not model_id)
        data = {
            "provider": provider,
            "model": model_id,
            "authConfigured": has_auth,
            "modelListed": listed,
            "fallbackCheck": "list-models",
        }
        if not ok and not err:
            if not has_auth:
                err = f"provider '{provider}' 未在 auth.json/models.json 中配置凭据"
            elif model_id and not listed:
                err = f"model '{provider}/{model_id}' 不在 pi --list-models 列表中"
    res = {
        "ok": ok,
        "provider": provider,
        "model": model,
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "result": data,
        "stderr": err[-800:],
    }
    if ping and res["ok"] and model_id:
        t1 = time.monotonic()
        base_flags = ["-p", "--no-session", "--no-tools", "--no-builtin-tools",
                      "--no-mcp", "--no-extensions", "--no-skills", "--no-prompt-templates",
                      "--no-themes", "--no-context-files", "--no-approve", "--offline"]
        pcmd = [pi_bin, *filter_pi_flags(pi_bin, base_flags),
                "--provider", provider, "--model", model_id, "Reply only: OK"]
        pproc = subprocess.run(pcmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                               encoding="utf-8", errors="replace", timeout=30,
                               cwd=str(ROOT))
        res["ping_ok"] = pproc.returncode == 0
        res["ping_latency_ms"] = int((time.monotonic() - t1) * 1000)
        res["ping_reply"] = (pproc.stdout or "").strip()[-300:]
        if pproc.returncode != 0:
            res["ok"] = False
            res["stderr"] = ((res["stderr"] + "\n" + (pproc.stderr or "")).strip())[-800:]
    return res


def save_model_settings(body: dict) -> dict:
    cfg = settings_payload().get("config") or {}
    active = str(body.get("active") or cfg.get("active") or "online").lower()
    if active not in ("online", "local"):
        raise ValueError("active 只能是 online/local")
    cfg["active"] = active
    incoming = body.get("config")
    if not isinstance(incoming, dict):
        incoming = body
    for mode in ("online", "local"):
        src = incoming.get(mode) if isinstance(incoming.get(mode), dict) else {}
        dst = cfg.setdefault(mode, {})
        if src:
            for key in ("leader", "worker"):
                if key in src:
                    dst[key] = str(src.get(key) or "").strip()
            if "max_workers" in src:
                try:
                    n = int(src["max_workers"])
                except Exception:
                    raise ValueError(f"{mode}.max_workers 不是整数")
                if not 1 <= n <= 64:
                    raise ValueError(f"{mode}.max_workers 必须在 1–64")
                dst["max_workers"] = n
    MODELS.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"ok": True, **settings_payload()}


def add_model_provider(body: dict) -> dict:
    """写入 Pi 实际读取的 ~/.pi/agent/models.json；同时刷新 models-store 缓存。"""
    pid = str(body.get("provider") or "").strip()
    model_id = str(body.get("model") or "").strip()
    base_url = str(body.get("baseUrl") or "").strip()
    api_key = str(body.get("apiKey") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{2,40}", pid):
        raise ValueError("provider 只能是 2–40 位字母/数字/._-")
    if not model_id:
        raise ValueError("model 不能为空")
    if not base_url:
        raise ValueError("baseUrl 不能为空")
    api = str(body.get("api") or "openai-completions").strip()
    if api not in PROTOCOLS:
        raise ValueError(f"api 必须是 {', '.join(PROTOCOLS)}")
    inputs = body.get("input")
    if not isinstance(inputs, list) or not inputs:
        inputs = ["text"]
    inputs = [str(x) for x in inputs if str(x) in INPUT_KINDS] or ["text"]
    reasoning = bool(body.get("reasoning", False))
    ctx = int(body.get("contextWindow") or 128000)
    max_tokens = int(body.get("maxTokens") or 8192)

    model_obj = {
        "id": model_id,
        "name": str(body.get("modelName") or model_id),
        "reasoning": reasoning,
        "input": inputs,
        "contextWindow": ctx,
        "maxTokens": max_tokens,
    }
    if body.get("thinkingLevels"):
        lv = [str(x) for x in body["thinkingLevels"] if str(x) in THINKING_LEVELS]
        if lv:
            model_obj["thinkingLevelMap"] = {x: x for x in lv}

    cfg = _load_models_json()
    providers = cfg.setdefault("providers", {})
    entry = providers.get(pid)
    if not isinstance(entry, dict):
        entry = {}
    entry["name"] = str(body.get("providerName") or entry.get("name") or pid)
    entry["baseUrl"] = base_url
    entry["api"] = api
    models = entry.get("models")
    if not isinstance(models, list):
        models = []
    replaced = False
    for i, m in enumerate(models):
        if isinstance(m, dict) and str(m.get("id")) == model_id:
            models[i] = {**m, **model_obj}
            replaced = True
            break
    if not replaced:
        models.append(model_obj)
    entry["models"] = models
    providers[pid] = entry
    cfg["$schema"] = cfg.get("$schema") or "https://pi.dev/schemas/models.schema.json"
    _write_json_file(_pi_agent_dir() / "models.json", cfg)

    # 目录缓存同步一份，GUI 不依赖它，但保持两边一致。
    store = _load_models_store()
    cached = store.get(pid) if isinstance(store.get(pid), dict) else {}
    cached_models = cached.get("models") if isinstance(cached.get("models"), list) else []
    cached_models = [m for m in cached_models if not (isinstance(m, dict) and m.get("id") == model_id)]
    cached_models.append({**model_obj, "api": api, "baseUrl": base_url, "provider": pid, "type": "chat"})
    store[pid] = {**cached, "name": entry["name"], "models": cached_models}
    _write_json_file(_pi_agent_dir() / "models-store.json", store)

    if api_key:
        auth = _load_auth_store()
        auth[pid] = {"type": "api_key", "key": api_key}
        _write_json_file(_pi_agent_dir() / "auth.json", auth)
    return {"ok": True, **models_payload()}


def delete_model_provider(body: dict) -> dict:
    pid = str(body.get("provider") or "").strip()
    if not pid:
        raise ValueError("provider 不能为空")
    cfg = _load_models_json()
    providers = cfg.get("providers") if isinstance(cfg.get("providers"), dict) else {}
    if pid in providers:
        providers.pop(pid, None)
        _write_json_file(_pi_agent_dir() / "models.json", cfg)
    store = _load_models_store()
    if pid in store:
        store.pop(pid, None)
        _write_json_file(_pi_agent_dir() / "models-store.json", store)
    auth = _load_auth_store()
    if pid in auth:
        auth.pop(pid, None)
        _write_json_file(_pi_agent_dir() / "auth.json", auth)
    return {"ok": True, **models_payload()}


def discover_models(body: dict) -> dict:
    """向 OpenAI 兼容端点拉取 /models 列表；不发模型推理请求，不消耗 token。"""
    base_url = str(body.get("baseUrl") or "").strip().rstrip("/")
    provider = str(body.get("provider") or "").strip()
    api_key = str(body.get("apiKey") or "").strip()
    auth = _load_auth_store()
    cfg = _pi_configured_providers()
    entry = cfg.get(provider) if provider else {}
    entry = entry if isinstance(entry, dict) else {}
    configured_base = str(entry.get("baseUrl") or "").strip().rstrip("/")
    if not base_url:
        base_url = configured_base
    if not base_url:
        raise ValueError("需要 baseUrl，或先选择已配置的 provider")
    parsed = urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("baseUrl 必须以 http:// 或 https:// 开头且包含有效主机名")
    # Never forward stored provider credentials to a different origin than configured.
    same_origin = False
    if configured_base:
        cp = urlparse(configured_base)
        same_origin = (parsed.scheme.lower() == cp.scheme.lower()
                       and parsed.netloc.lower() == cp.netloc.lower())
    if not api_key and provider and same_origin:
        if isinstance(auth.get(provider), dict):
            api_key = str(auth[provider].get("key") or "")
        if not api_key:
            cfg_key = str(entry.get("apiKey") or "")
            if cfg_key and not cfg_key.startswith(("$", "!")):
                api_key = cfg_key
    url = base_url + "/models"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    if api_key:
        req.add_header("Authorization", f"Bearer {api_key}")
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            payload = json.loads(r.read().decode("utf-8", "replace"))
    except Exception as e:
        raise ValueError(f"拉取失败：{e}")
    items = payload.get("data") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        raise ValueError("端点返回格式不是 {data:[...]}")
    models = []
    for it in items:
        if isinstance(it, dict) and it.get("id"):
            models.append({"id": str(it["id"]),
                           "name": str(it.get("name") or it["id"]),
                           "owned_by": str(it.get("owned_by") or "")})
        elif isinstance(it, str):
            models.append({"id": it, "name": it, "owned_by": ""})
    models.sort(key=lambda x: x["id"].casefold())
    return {"ok": True, "baseUrl": base_url, "count": len(models), "models": models}


def default_parallel() -> int:
    """Use the active mode's max_workers for runtime."""
    s = settings_payload()
    cfg = (s.get("config") or {}).get(s.get("active", "online"), {}) or {}
    try:
        return max(1, int(cfg.get("max_workers", 2)))
    except Exception:
        return 2


def save_settings(body: dict) -> dict:
    try:
        cfg = json.loads(read_text(MODELS) or "{}")
    except Exception:
        cfg = {}
    active = str(body.get("active") or cfg.get("active") or "online").lower()
    if active not in ("online", "local"):
        raise ValueError("active 只能是 online/local")
    cfg["active"] = active
    incoming = body.get("config")
    if isinstance(incoming, dict):
        for mode in ("online", "local"):
            src = incoming.get(mode)
            if not isinstance(src, dict):
                continue
            dst = cfg.setdefault(mode, {})
            for role in ("leader", "worker", "solve", "verify", "consult"):
                if src.get(role):
                    dst[role] = str(src[role]).strip()
            if "max_workers" in src:
                try:
                    n = int(src["max_workers"])
                except Exception:
                    raise ValueError(f"{mode}.max_workers 不是整数")
                if not 1 <= n <= 32:
                    raise ValueError(f"{mode}.max_workers 必须在 1–32")
                dst["max_workers"] = n
    MODELS.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"ok": True, **settings_payload()}


def _load_json_file(p: Path, default):
    try:
        return json.loads(read_text(p))
    except Exception:
        return default


def _write_json_file(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _session_meta(p: Path) -> dict:
    """Fast JSONL session metadata: supports pi v2 (message_end) and v3 (message)."""
    st = p.stat()
    sid = p.stem
    messages = 0
    last = ""
    try:
        with open(p, "rb") as f:
            data = f.read()
        messages = data.count(b'"type":"message"') + data.count(b'"type": "message"')
        tail = data[-65536:].decode("utf-8", errors="ignore").splitlines()
        for line in reversed(tail):
            line = line.strip()
            if not line or '"message"' not in line:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                continue
            if ev.get("type") == "session" and ev.get("id"):
                sid = str(ev["id"])
            if ev.get("type") in ("message", "message_end"):
                m = ev.get("message") or {}
                txt = _content_text(m.get("content")).strip()
                if txt:
                    last = txt[-600:]
                    break
        # session id often appears only in the first line
        if sid == p.stem:
            head = data[:8192].decode("utf-8", errors="ignore").splitlines()
            for line in head:
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if ev.get("type") == "session" and ev.get("id"):
                    sid = str(ev["id"])
                    break
    except Exception:
        pass
    return {"session_id": sid, "messages": messages, "last": last, "size": st.st_size,
            "mtime": int(st.st_mtime)}


def sessions_payload(limit: int = 600, task_filter: str = "") -> dict:
    rows = []
    root = TASKS
    if not root.exists():
        return {"sessions": [], "tasks": []}
    tasks = [p for p in root.iterdir() if p.is_dir() and (p / "state.md").exists()]
    if task_filter:
        tasks = [p for p in tasks if p.name == task_filter]
    for task in tasks:
        sd = task / "sessions"
        if not sd.exists():
            continue
        for p in sd.glob("*.jsonl"):
            try:
                meta = _session_meta(p)
            except Exception:
                continue
            sid = meta["session_id"]
            low = sid.lower()
            role = "worker"
            qid = ""
            block = ""
            if "leader" in low:
                role = "leader"
            elif "verify" in low:
                role = "verifier"
            elif "consult" in low:
                role = "consult"
            elif "solve" in low:
                role = "solver"
            m = re.search(r"(Q\d+)", sid, re.I)
            if m:
                qid = m.group(1).upper()
            m = re.search(r"(B\d[\w-]*)", sid, re.I)
            if m:
                block = m.group(1).upper()
            rows.append({
                "task": task.name,
                "file": p.name,
                "rel": f"sessions/{p.name}",
                "session_id": sid,
                "role": role,
                "qid": qid,
                "block": block,
                "size": meta["size"],
                "mtime": meta["mtime"],
                "messages": meta["messages"],
                "tokens_estimate": round(meta["size"] / 3),
                "last": meta["last"],
            })
    rows.sort(key=lambda x: x["mtime"], reverse=True)
    return {"sessions": rows[:max(1, limit)], "tasks": sorted(p.name for p in tasks)}


def _bounded_find(roots: list[Path], names: set[str], max_depth: int = 4,
                  budget_s: float = 8.0) -> str:
    """Breadth-first, depth/time bounded filename search (never full-disk rglob)."""
    import time as _t
    t0 = _t.time()
    skip = {"windowsapps", "$recycle.bin", "node_modules", ".git", "cache"}
    for root in roots:
        if not root.exists():
            continue
        queue = [(root, 0)]
        while queue:
            if _t.time() - t0 > budget_s:
                return ""
            d, depth = queue.pop(0)
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            if e.is_file(follow_symlinks=(os.name != "nt")) and e.name.lower() in names:
                                return str(Path(e.path))
                            if e.is_dir(follow_symlinks=False) and depth < max_depth:
                                if e.name.lower() not in skip:
                                    queue.append((Path(e.path), depth + 1))
                        except OSError:
                            continue
            except OSError:
                continue
    return ""


def _which_prefer_native(name: str) -> str:
    if not name:
        return ""
    hit = shutil.which(name)
    if hit and os.name != "nt" and hit.startswith("/mnt/"):
        for base in os.environ.get("PATH", "").split(os.pathsep):
            if not base or base.startswith("/mnt/"):
                continue
            cand = Path(base) / name
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        return ""
    return str(hit) if hit else ""


def detect_tool_paths() -> dict:
    data = _load_json_file(TOOL_PATHS, {}) or {}
    current = dict(data.get("paths") or {})
    if not current:
        example = _load_json_file(ROOT / "config" / "tool_paths.example.json", {}) or {}
        current = dict(example.get("paths") or {})
    found = {}
    missing = []
    if os.name == "nt":
        search_names = {
            "binwalk": ["binwalk.exe"], "foremost": ["foremost.exe"],
            "hashcat": ["hashcat.exe"], "john": ["john.exe"],
            "vol": ["vol.exe"], "tshark": ["tshark.exe"],
            "exiftool": ["exiftool.exe", "ExifTool.exe"],
            "regipy": ["regipy.bat", "regipy.exe"], "hayabusa": ["hayabusa.exe"],
            "chainsaw": ["chainsaw.exe"], "jadx": ["jadx-cli.bat", "jadx.bat", "jadx.exe"],
            "apktool": ["apktool.bat"], "zsteg": ["zsteg.bat"],
            "steghide": ["steghide.exe"], "bulk_extractor": ["bulk_extractor64.exe", "bulk_extractor.exe"],
            "fls": ["fls.exe"], "icat": ["icat.exe"], "mysql": ["mysql.exe"],
            "sqlite3": ["sqlite3.exe"], "sevenzip": ["7z.exe"],
            "ileapp": ["ileapp.exe"], "aleapp": ["aleapp.exe"], "dcode": ["DCode.exe"],
            "veracrypt": ["VeraCrypt.exe"], "lovelycarve_cli": ["lovelycarve-cli.exe"],
            "ffprobe": ["ffprobe.exe"], "ffmpeg": ["ffmpeg.exe"],
        }
        default_roots = [ROOT / "tools", Path(os.environ.get("ProgramFiles", r"C:\Program Files"))]
    else:
        search_names = {
            "binwalk": ["binwalk"], "foremost": ["foremost"],
            "hashcat": ["hashcat"], "john": ["john"],
            "vol": ["vol", "vol3", "volatility3"], "tshark": ["tshark"],
            "exiftool": ["exiftool"],
            "regipy": ["regipy", "regipy-dump"], "hayabusa": ["hayabusa"],
            "chainsaw": ["chainsaw"], "jadx": ["jadx", "jadx-cli"],
            "apktool": ["apktool"], "zsteg": ["zsteg"],
            "steghide": ["steghide"], "bulk_extractor": ["bulk_extractor"],
            "fls": ["fls"], "icat": ["icat"], "mysql": ["mysql"],
            "mysqld": ["mysqld"], "mysqlbinlog": ["mysqlbinlog"],
            "sqlite3": ["sqlite3"], "sevenzip": ["7z", "7zz", "7za"],
            "ileapp": ["ileapp"], "aleapp": ["aleapp"],
            "veracrypt": ["veracrypt", "VeraCrypt"],
            "lovelycarve_cli": ["lovelycarve-cli"],
            "readpst": ["readpst"], "ffprobe": ["ffprobe"], "ffmpeg": ["ffmpeg"],
            "strings": ["strings"], "olevba": ["olevba"], "tesseract": ["tesseract"],
            "memprocfs": ["memprocfs"],
        }
        default_roots = [
            Path("/usr/bin"), Path("/usr/local/bin"), Path("/usr/sbin"),
            Path("/opt/homebrew/bin"), Path.home() / ".local" / "bin",
            ROOT / "tools", Path("/opt"),
        ]
        if sys.platform == "darwin":
            default_roots.extend([
                Path("/Applications/LovelyCarve.app/Contents/MacOS"),
                Path.home() / "Applications" / "LovelyCarve.app" / "Contents" / "MacOS",
                Path("/Applications/Wireshark.app/Contents/MacOS"),
                Path("/Applications/VeraCrypt.app/Contents/MacOS"),
            ])
    keys = list(current.keys()) or list(search_names.keys())
    for key in keys:
        val = str(current.get(key) or "").strip()
        if val:
            if Path(val).is_absolute() and os.path.exists(val):
                found[key] = val
                continue
            hit = _which_prefer_native(val)
            if hit:
                found[key] = hit
                continue
        cands = list(search_names.get(key, []))
        if key not in cands:
            cands.append(key)
        hit = ""
        for cand in cands:
            hit = _which_prefer_native(cand)
            if hit:
                break
        if hit:
            found[key] = hit
        else:
            missing.append(key)
    raw_roots = os.environ.get("PF_TOOL_ROOTS") or os.environ.get("PF_TOOL_SEARCH_ROOTS") or ""
    env_roots = [Path(r) for r in raw_roots.split(os.pathsep) if r.strip()]
    roots = env_roots + [r for r in default_roots if r not in env_roots]
    for key in list(missing):
        names = {n.lower() for n in search_names.get(key, [])}
        if not names:
            continue
        hit = _bounded_find(roots, names)
        if hit:
            found[key] = hit
            missing.remove(key)
    return {"found": found, "missing": missing, "roots": [str(r) for r in roots],
            "current": current}


def experts_payload(task: Path | None = None) -> dict:
    """Return all expert packages, budget profiles, route table, and live task expert binding stats."""
    ctl_dir = str(ROOT / "ctl")
    if ctl_dir not in sys.path:
        sys.path.insert(0, ctl_dir)
    import pf_experts
    pkgs = pf_experts.load_packages()
    rt = runtime_status(task) if task is not None else {}
    rt_qs = (rt or {}).get("questions") or {}
    sessions = (rt or {}).get("sessions") or []

    # Load persisted expert-routing.json / session-routing.json if available
    rid = str((rt or {}).get("run_id") or "")
    routing_map: dict[str, dict] = {}
    if task is not None and rid:
        for fn in ("expert-routing.json", "session-routing.json"):
            p = task / "runtime" / "runs" / rid / fn
            if p.is_file():
                try:
                    doc = json.loads(p.read_text(encoding="utf-8"))
                    if fn == "expert-routing.json" and isinstance(doc, dict):
                        qmap = doc.get("questions") if isinstance(doc.get("questions"), dict) else doc
                        for q, rinfo in qmap.items():
                            if isinstance(rinfo, dict):
                                routing_map[str(q).upper()] = rinfo
                except Exception:
                    pass

    # Aggregate live stats per expert
    exp_stats: dict[str, dict] = {}
    for eid in pkgs:
        exp_stats[eid] = {
            "sessions": 0, "active": 0, "qids": [], "verified": 0, "verified_light": 0,
            "conflict": 0, "insufficient": 0, "blocked": 0,
            "tokens_total": 0, "tokens_in": 0, "tokens_cache": 0, "tokens_out": 0,
            "compactions": 0, "handoffs_out": 0, "est_rmb": 0.0,
        }
    seen_q_by_exp: dict[str, set[str]] = {eid: set() for eid in pkgs}
    for s in sessions:
        if not isinstance(s, dict):
            continue
        eid = str(s.get("expert_id") or "open_ended")
        st_e = exp_stats.setdefault(eid, {
            "sessions": 0, "active": 0, "qids": [], "verified": 0, "verified_light": 0,
            "conflict": 0, "insufficient": 0, "blocked": 0,
            "tokens_total": 0, "tokens_in": 0, "tokens_cache": 0, "tokens_out": 0,
            "compactions": 0, "handoffs_out": 0, "est_rmb": 0.0,
        })
        st_e["sessions"] += 1
        if s.get("active"):
            st_e["active"] += 1
        ti = int(s.get("prompt_tokens") or 0)
        tc = int(s.get("cache_tokens") or 0)
        to = int(s.get("completion_tokens") or 0)
        st_e["tokens_in"] += ti
        st_e["tokens_cache"] += tc
        st_e["tokens_out"] += to
        st_e["tokens_total"] += ti + tc + to
        st_e["compactions"] += int(s.get("compactions") or 0)
        if str(s.get("state_reason") or "").startswith("handoff"):
            st_e["handoffs_out"] += 1
        qid = str(s.get("qid") or "").upper()
        if qid:
            seen_q_by_exp.setdefault(eid, set()).add(qid)

    for q, rinfo in routing_map.items():
        eid = str(rinfo.get("primary") or "open_ended")
        seen_q_by_exp.setdefault(eid, set()).add(q)

    for eid, qset in seen_q_by_exp.items():
        st_e = exp_stats.get(eid)
        if not st_e:
            continue
        qlist = sorted(qset, key=lambda x: (int(re.sub(r"\D+", "", x) or 0), x))
        st_e["qids"] = qlist
        for q in qlist:
            qrow = rt_qs.get(q) or {}
            qst = qrow.get("status")
            if qst == "verified":
                st_e["verified"] += 1
            elif qst == "verified_light":
                st_e["verified_light"] += 1
            elif qst == "conflict":
                st_e["conflict"] += 1
            elif qst == "insufficient":
                st_e["insufficient"] += 1
            elif qst == "blocked":
                st_e["blocked"] += 1
        st_e["est_rmb"] = round((st_e["tokens_in"] * 2.0 + st_e["tokens_cache"] * 0.2 + st_e["tokens_out"] * 3.0) / 1e6, 3)

    ordered_ids = [k for k in sorted(pkgs.keys()) if k != "open_ended"] + (["open_ended"] if "open_ended" in pkgs else [])
    items = []
    for eid in ordered_ids:
        pkg = pkgs[eid]
        items.append({
            "expert_id": eid,
            "title": pkg.get("title") or eid,
            "description": pkg.get("description") or "",
            "route_keywords": list(pkg.get("route_keywords") or []),
            "route_hints": list(pkg.get("route_hints") or []),
            "input_types": list(pkg.get("input_types") or []),
            "capability_requires": list(pkg.get("capability_requires") or []),
            "tools_hint": list(pkg.get("tools_hint") or []),
            "budget_hint": pkg.get("budget_hint") or "medium",
            "budget_profile": pkg.get("budget_profile") or {},
            "verify_profile": pkg.get("verify_profile") or "independent_recompute",
            "guidance": pkg.get("guidance") or {},
            "exit_conditions": pkg.get("exit_conditions") or "",
            "advisory": True,
            "stats": exp_stats.get(eid) or {},
        })
    return {
        "schema": "pf-gui-experts-v1",
        "task": task.name if task is not None else "",
        "experts": items,
        "route_to_expert": dict(pf_experts.ROUTE_TO_EXPERT),
        "budget_profiles": dict(pf_experts.BUDGET_PROFILES),
        "principle": "能力全量可见（不按专家裁剪工具池）+ 专家知识按需注入会话前缀 + 预算/验证档案会话级绑定 + open_ended 全能兜底",
    }


def tool_settings_payload() -> dict:
    registry = _load_json_file(TOOL_REGISTRY, {}) or {}
    path_data = _load_json_file(TOOL_PATHS, {}) or {}
    machines = _load_json_file(MACHINES, {}) or {}
    mcp = _load_json_file(MCP_CONFIG, {}) or {}
    paths = dict(registry.get("defaults") or {})
    paths.update(path_data.get("paths") or {})
    node1 = ((machines.get("machines") or {}).get("node1") or {})
    node1.setdefault("shared_host_path", "")
    node1.setdefault("shared_guest_path", "")
    node1.setdefault("tasks_subdir", r"pf-forensics\tasks")
    tools = []
    for tid, t in (registry.get("tools") or {}).items():
        tools.append({
            "id": tid,
            "impl": t.get("impl", ""),
            "kind": t.get("kind", "cli"),
            "capability": t.get("capability") or [],
            "input": t.get("input") or {},
            "tested": bool(t.get("tested", True)),
            "cmd_template": t.get("cmd_template") or "",
        })
    return {
        "paths": paths,
        "tools": sorted(tools, key=lambda x: x["id"]),
        "machines": machines,
        "node1": node1,
        "mcp": mcp,
        "mcp_path": str(MCP_CONFIG),
        "tool_count": len(tools),
    }


def save_tool_settings(body: dict) -> dict:
    paths = body.get("paths")
    if isinstance(paths, dict):
        _write_json_file(TOOL_PATHS, {
            "schema": "pi-forensics-tool-paths-v1",
            "note": "tool_run.py 的路径变量覆盖表；可在 GUI「工具设置」里修改。相对路径按 PATH 解析。",
            "paths": {str(k): str(v) for k, v in paths.items()},
        })
    machines = body.get("machines")
    if isinstance(machines, dict):
        cur = _load_json_file(MACHINES, {}) or {}
        cur.setdefault("schema", "pi-forensics-machines-v1")
        cur.setdefault("note", "多机 worker 配置；GUI 工具设置可编辑。")
        cur["machines"] = machines.get("machines", machines)
        node1 = (cur["machines"] or {}).get("node1") or {}
        host_shared = str(node1.get("shared_host_path") or "").strip()
        guest_shared = str(node1.get("shared_guest_path") or "").strip()
        sub = str(node1.get("tasks_subdir") or "").strip().strip("\\/")
        if guest_shared and sub:
            node1["task_root"] = str(Path(guest_shared) / sub)
        cur["machines"]["node1"] = node1
        _write_json_file(MACHINES, cur)
    mcp = body.get("mcp")
    if mcp is not None:
        if isinstance(mcp, str):
            mcp = json.loads(mcp or "{}")
        if not isinstance(mcp, dict):
            raise ValueError("mcp 必须是 JSON 对象或字符串")
        _write_json_file(MCP_CONFIG, mcp)
    return tool_settings_payload()


def summary_payload(task: Path) -> dict:
    rt = runtime_status(task)
    rows = []
    for q in qids(task):
        af, body = answer_status(task, q, rt)
        b = block_for_qid(task, q) or {}
        rows.append({
            "id": q,
            "block": b.get("id", ""),
            "block_title": b.get("title", ""),
            "expert": b.get("expert", "") or af.get("expert", ""),
            "status": af.get("status", "未作答"),
            "runtime_status": af.get("runtime_status", ""),
            "level": af.get("level", "L0"),
            "tier": af.get("tier", af.get("level", "L0")),
            "confidence_pct": af.get("confidence_pct"),
            "answer": af.get("answer", ""),
            "confidence": af.get("conf", af.get("confidence", "")),
            "reason": af.get("reason", ""),
            "evidence_refs": af.get("evidence_refs", ""),
            "notes": body.replace("## 解题笔记", "").strip()[:500],
        })
    lines = ["# 题目答案汇总", "", "| 板块 | 题号 | 专家 | 状态 | 等级 | 置信度 | 答案 |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        pct = f"{r['confidence_pct']}%" if r.get("confidence_pct") is not None else "-"
        lines.append(f"| {r['block'] or '-'} | {r['id']} | {r['expert'] or '-'} | {r['status']} | {r['level']} | {pct} | {str(r['answer']).replace('|','\\|')} |")
    return {"rows": rows, "markdown": "\n".join(lines) + "\n"}


# ---------------------------------------------------------------------------
# 只读治理面板：governance / trace / multi / session inspector
# ---------------------------------------------------------------------------


def _jsonl_rows(p: Path, limit: int = 4000) -> list[dict]:
    rows = []
    if not p.exists():
        return rows
    for line in read_text(p).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                rows.append(obj)
        except Exception:
            continue
    return rows[-limit:]


def _read_json_file(p: Path, default=None):
    try:
        return json.loads(read_text(p))
    except Exception:
        return default


def governance_payload(task: Path) -> dict:
    case = task / "case"
    budget = _read_json_file(case / "state" / "budget.json", {}) or {}
    runtime = _read_json_file(case / "state" / "runtime.json", {}) or {}
    audit_rows = pf.verification_audit(task) if pf else []
    audit_sum = pf.audit_summary(audit_rows) if pf else {"total": 0, "ok": 0, "bad": 0, "bad_qids": []}
    status_counts: dict[str, int] = {}
    no_evidence, low_conf, multi_ok, multi_missing = [], [], [], []
    confs = []
    for q in qids(task):
        af, _ = answer_status(task, q)
        st = str(af.get("status", "未作答"))
        status_counts[st] = status_counts.get(st, 0) + 1
        if st not in ("已验证", "用户确认不需验证"):
            continue
        if not str(af.get("evidence_refs", "") or "").strip():
            no_evidence.append(q)
        c = pf.conf_value(af, default=None) if pf else None
        if c is not None:
            confs.append(c)
            if c < 0.80:
                low_conf.append(q)
        if af.get("multi_solution"):
            multi_ok.append(q)
        else:
            multi_missing.append(q)
    gaps = [r for r in audit_rows if not r.get("ok")]
    registry = _read_json_file(ROOT / "tools" / "tool_registry.json", {}) or {}
    chains_dir = ROOT / ".agents" / "skills" / "chains"
    return {
        "task": task.name,
        "phase": runtime.get("phase", ""),
        "updated_at": runtime.get("updated_at", ""),
        "budget": budget,
        "budget_remaining": pf.budget_remaining(budget) if (pf and budget) else None,
        "audit": {"summary": audit_sum, "gaps": gaps},
        "gates": {
            "no_evidence": no_evidence,
            "low_conf": low_conf,
            "multi_missing": multi_missing,
        },
        "status_counts": status_counts,
        "conf": {
            "count": len(confs),
            "avg": round(sum(confs) / len(confs), 3) if confs else None,
            "min": min(confs) if confs else None,
            "max": max(confs) if confs else None,
        },
        "multi": {"covered": len(multi_ok), "missing": len(multi_missing),
                  "qids": multi_ok},
        "trace_files": len(list((case / "trace").glob("*.jsonl"))) if (case / "trace").exists() else 0,
        "evidence_records": len(_jsonl_rows(case / "evidence.jsonl")),
        "answer_records": len(_jsonl_rows(case / "answers.jsonl")),
        "chains": [p.name for p in sorted(chains_dir.iterdir()) if (p / "SKILL.md").exists()] if chains_dir.exists() else [],
        "tool_count": len((registry.get("tools") or {})),
        "leader_policy": "PF_LEADER_POLICY=1（agent 启动时由 controller 注入）",
    }


def trace_payload(task: Path, qid: str) -> dict:
    qid = safe_qid(qid)
    case = task / "case"
    trace = _jsonl_rows(case / "trace" / f"{qid}.jsonl")
    evidence = [r for r in _jsonl_rows(case / "evidence.jsonl")
                if str(r.get("qid", "")).upper() == qid]
    af, abody = answer_status(task, qid)
    report_p = case / "reports" / f"verify_{qid}.md"
    multi = []
    wd = task / "work" / qid
    if wd.exists():
        for p in sorted(wd.glob("alt-*.json")):
            d = _read_json_file(p, {}) or {}
            multi.append({"file": p.name, "tag": d.get("tag", ""),
                          "answer": d.get("answer", ""), "conf": d.get("conf"),
                          "expert": d.get("expert", ""), "chain": d.get("chain", "")})
    commands_p = task / "commands" / f"{qid}.md"
    findings_p = task / "findings" / f"{qid}.md"
    verification_excerpt = ""
    vp = task / "verification.md"
    if vp.exists():
        txt = read_text(vp)
        m = re.search(rf"^###\s+{re.escape(qid)}\s*[：:].*?(?=^###\s+|\Z)", txt, re.M | re.S)
        verification_excerpt = (m.group(0)[:3000] if m else "")
    return {
        "qid": qid,
        "answer": af,
        "answer_body": abody,
        "trace": trace,
        "evidence": evidence,
        "commands_text": read_text(commands_p)[:12000] if commands_p.exists() else "",
        "findings_text": read_text(findings_p)[:12000] if findings_p.exists() else "",
        "verification_excerpt": verification_excerpt,
        "verify_report": read_text(report_p) if report_p.exists() else "",
        "multi_candidates": multi,
    }


def multi_payload(task: Path) -> dict:
    rows = []
    for q in qids(task):
        af, _ = answer_status(task, q)
        wd = task / "work" / q
        alts = []
        if wd.exists():
            for p in sorted(wd.glob("alt-*.json")):
                d = _read_json_file(p, {}) or {}
                alts.append({"file": p.name, "tag": d.get("tag", ""),
                             "answer": d.get("answer", ""), "conf": d.get("conf"),
                             "expert": d.get("expert", ""), "chain": d.get("chain", ""),
                             "status": d.get("status", "")})
        if af.get("multi_solution") or alts:
            rows.append({
                "qid": q, "main": af.get("answer", ""), "status": af.get("status", ""),
                "multi_solution": af.get("multi_solution", ""),
                "multi_answer": af.get("multi_answer", ""),
                "multi_conf": af.get("multi_conf", ""),
                "multi_tag": af.get("multi_tag", ""),
                "alts": alts,
            })
    return {"total": len(qids(task)), "covered": len(rows), "rows": rows}


def session_payload(task: Path, rel: str) -> dict:
    p = (task / rel).resolve()
    if not p.exists():
        p = (task / "logs" / rel).resolve()
    if task.resolve() not in p.parents or p.suffix != ".jsonl":
        raise ValueError("非法日志路径")
    layers, tools, messages = [], [], []
    chars = {"system": 0, "user": 0, "assistant": 0, "tool": 0}
    for line in _tail_lines(p, 8 * 1024 * 1024):
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        typ = str(ev.get("type", ""))
        if typ == "message_start":
            sections = ((ev.get("message") or {}).get("sections") or {})
            for k, v in sections.items():
                if isinstance(v, str) and v.strip():
                    layers.append({"kind": f"system:{k}", "chars": len(v), "preview": v[:500]})
                    chars["system"] += len(v)
        elif typ in ("message_end", "message"):
            m = ev.get("message") or {}
            role = str(m.get("role", ""))
            content = m.get("content")
            sections = m.get("sections") or {}
            for k, v in sections.items():
                if isinstance(v, str) and v.strip():
                    layers.append({"kind": f"system:{k}", "chars": len(v), "preview": v[:500]})
                    chars["system"] += len(v)
            text = _content_text(content)
            if role == "system":
                chars["system"] += len(text)
                if text.strip():
                    layers.append({"kind": "system", "chars": len(text), "preview": text[:500]})
            elif role == "user":
                chars["user"] += len(text)
                layers.append({"kind": "user", "chars": len(text), "preview": text[:500]})
            elif role in ("toolResult", "tool"):
                chars["tool"] += len(text)
                tools.append({"ts": ev.get("timestamp", ""), "kind": "toolResult",
                              "name": "result", "summary": text[:600]})
            else:
                chars["assistant"] += len(text)
            if isinstance(content, list):
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    if b.get("type") == "toolCall":
                        name = b.get("name", "tool")
                        arg = json.dumps(b.get("arguments", {}), ensure_ascii=False)[:600]
                        tools.append({"ts": ev.get("timestamp", ""), "kind": "toolCall",
                                      "name": name, "summary": arg})
                        chars["tool"] += len(arg)
                    elif b.get("type") == "toolResult":
                        txt = _content_text(b.get("content"))
                        tools.append({"ts": ev.get("timestamp", ""), "kind": "toolResult",
                                      "name": b.get("name", "tool"), "summary": txt[:600]})
                        chars["tool"] += len(txt)
            if text.strip():
                messages.append({"role": role, "chars": len(text), "preview": text[:300]})
        elif typ.startswith("tool_execution"):
            name = str(ev.get("toolName") or ev.get("name") or ev.get("tool") or "")
            payload = ev.get("arguments") or ev.get("args") or ev.get("result") or {}
            summary = json.dumps(payload, ensure_ascii=False)[:600] if not isinstance(payload, str) else payload[:600]
            tools.append({"ts": ev.get("timestamp", ""), "kind": typ, "name": name, "summary": summary})
            chars["tool"] += len(summary)
    total_chars = sum(chars.values())
    return {
        "file": p.name, "bytes": p.stat().st_size,
        "layers": layers[:30], "messages": messages[-80:],
        "tools": tools[-200:],
        "chars": chars,
        "tokens_estimate": {
            "zh_3chars": round(total_chars / 3),
            "en_4chars": round(total_chars / 4),
        },
    }


def export_session_bytes(task: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        patterns = [
            "logs/*.jsonl", "case/trace/*.jsonl", "case/evidence.jsonl",
            "case/answers.jsonl", "case/reqs.jsonl", "case/state/*.json",
            "case/reports/*", "answers/*.md", "work/*/alt-*.json",
            "state.md", "next.md", "verification.md", "leader-log.md",
            "runtime/status.json",
        ]
        rt = runtime_status(task)
        rid = str((rt or {}).get("run_id") or "")
        if rid:
            patterns.extend([
                f"runtime/runs/{rid}/manifest.json",
                f"runtime/runs/{rid}/frozen.json",
                f"runtime/runs/{rid}/evidence-index.json",
                f"runtime/runs/{rid}/session-routing.json",
                f"runtime/runs/{rid}/expert-routing.json",
                f"runtime/runs/{rid}/dynamic-splits.jsonl",
            ])
        seen = set()
        for pat in patterns:
            for p in task.glob(pat):
                if not p.is_file() or p in seen:
                    continue
                seen.add(p)
                try:
                    z.write(p, p.relative_to(task).as_posix())
                except Exception:
                    continue
        try:
            z.writestr("governance.json", json.dumps(governance_payload(task),
                                                     ensure_ascii=False, indent=2))
        except Exception:
            pass
        z.writestr("EXPORT-INFO.txt",
                   f"task={task.name}\nexported_at={time.strftime('%Y-%m-%dT%H:%M:%S')}\n"
                   f"note=logs + runtime snapshots + case trace/evidence/answers + alt candidates; no material binaries\n")
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 案件元数据
# ---------------------------------------------------------------------------

CASE_FILE = "case.json"


def load_case(task: Path) -> dict:
    fm, _ = read_fm(task / "state.md")
    base = {
        "schema": "pi-forensics-case-v1",
        "id": task.name,
        "title": task.name,
        "evidence_root": fm.get("material_root", ""),
        "tags": [],
        "status": "active",
        "created_at": fm.get("created_at", ""),
        "updated_at": fm.get("updated_at", ""),
        "notes": "",
    }
    try:
        d = json.loads(read_text(task / CASE_FILE) or "{}")
        if isinstance(d, dict):
            base.update(d)
    except Exception:
        pass
    if not isinstance(base.get("tags"), list):
        base["tags"] = [str(base.get("tags"))] if base.get("tags") else []
    if base.get("status") not in ("active", "archived"):
        base["status"] = "active"
    return base


def save_case(task: Path, meta: dict) -> dict:
    meta = dict(meta)
    meta["schema"] = "pi-forensics-case-v1"
    meta["id"] = task.name
    meta["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    (task / CASE_FILE).write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta


def case_payload(task: Path) -> dict:
    meta = load_case(task)
    qs = qids(task)
    rt = runtime_status(task)
    rows = [answer_status(task, q, rt)[0] for q in qs]
    return {
        **meta,
        "task": task.name,
        "total": len(qs),
        "done": sum(map(answered, rows)),
        "verified": sum(1 for r in rows if r.get("status") == "已验证"),
        "path": str(task),
    }


def cases_payload(status: str = "all", tag: str = "", text: str = "") -> dict:
    items = []
    if TASKS.exists():
        for p in sorted(TASKS.iterdir()):
            if not (p.is_dir() and (p / "state.md").exists()):
                continue
            try:
                c = case_payload(p)
            except Exception:
                continue
            if status != "all" and c.get("status") != status:
                continue
            if tag and tag not in (c.get("tags") or []):
                continue
            if text:
                hay = " ".join([c.get("task", ""), c.get("title", ""), c.get("evidence_root", ""),
                                ",".join(c.get("tags") or [])]).lower()
                if text.lower() not in hay:
                    continue
            items.append(c)
    return {"items": items}


def case_export_bytes(task: Path) -> bytes:
    names = ["case.json", "state.md", "next.md", "brief.md", "leader-log.md",
             "chat-log.md", "errors.md", "verification.md", "writeup.md",
             "blocks.json", "important/INFO.md", "runtime/status.json"]
    rt = runtime_status(task)
    rid = str((rt or {}).get("run_id") or "")
    if rid:
        for fn in ("manifest.json", "frozen.json", "evidence-index.json",
                   "session-routing.json", "expert-routing.json", "dynamic-splits.jsonl"):
            names.append(f"runtime/runs/{rid}/{fn}")
    files = [task / n for n in names if (task / n).is_file()]
    for sub in ("questions", "answers", "commands", "findings", "final-answers"):
        files.extend(sorted((task / sub).glob("*.md")))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for p in files:
            z.write(p, f"{task.name}/{p.relative_to(task).as_posix()}")
    return buf.getvalue()


def safe_task_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        name = "case-" + time.strftime("%Y%m%d-%H%M%S")
    if name in (".", "..") or ".." in name or name.startswith(".") or name.endswith("."):
        raise ValueError("任务名不能包含路径穿越或以点开头/结尾")
    if not re.fullmatch(r"[\w\u4e00-\u9fff.-]{1,64}", name):
        raise ValueError("任务名只能包含中英文、数字、下划线、点和短横线")
    return name


def create_task(body: dict) -> dict:
    name = safe_task_name(body.get("name", ""))
    task_dir = TASKS / name
    if task_dir.exists():
        raise ValueError(f"任务已存在：{name}")
    material = Path(str(body.get("material") or "")).expanduser()
    if not material.is_dir():
        raise ValueError(f"检材目录不存在：{material}")
    qtext = str(body.get("questions_text") or "").strip()
    qpath = str(body.get("questions_path") or "").strip()
    qfile = None
    tmp = None
    if qtext:
        INBOX.mkdir(parents=True, exist_ok=True)
        tmp = INBOX / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}.txt"
        tmp.write_text(qtext, encoding="utf-8")
        qfile = tmp
    elif qpath:
        qfile = Path(qpath).expanduser()
        if not qfile.is_file():
            raise ValueError(f"题目文件不存在：{qfile}")
    else:
        raise ValueError("需要粘贴题目，或提供题目文件路径")
    cmd = [sys.executable, "-X", "utf8", "-I", str(CTL), "init", "--task", str(task_dir),
           "--questions", str(qfile), "--material", str(material.resolve()), "--mode", "normal"]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    if tmp:
        try:
            tmp.unlink()
        except Exception:
            pass
    if proc.returncode != 0:
        shutil.rmtree(task_dir, ignore_errors=True)
        raise ValueError((proc.stderr or proc.stdout or "init 失败")[-1000:])
    return {"ok": True, "task": name, "output": proc.stdout[-500:]}


def state_payload(task: Path) -> dict:
    fm, _ = read_fm(task / "state.md")
    info = execution_info(task)
    rt = info["runtime"]
    answers = {q: answer_status(task, q, rt)[0] for q in qids(task)}
    blocks = blocks_payload(task, answers, rt)["blocks"]
    bmap = {q: b for b in blocks for q in b.get("questions", [])}
    qstats = _session_stats_by_qid(rt)
    qs = []
    for q, af in answers.items():
        _, qbody = read_fm(task / "questions" / f"{q}.md")
        qtext = qbody.replace("【原题】", "").strip().splitlines()
        b = bmap.get(q) or {}
        st_q = qstats.get(q) or {}
        qs.append({
            "id": q,
            "status": af.get("status", "未作答"),
            "level": af.get("level", "L0"),
            "tier": af.get("tier", af.get("level", "L0")),
            "confidence_pct": af.get("confidence_pct"),
            "answer": af.get("answer", ""),
            "answered": answered(af),
            "runtime_status": af.get("runtime_status", ""),
            "reason": af.get("reason", ""),
            "conf": af.get("conf", ""),
            "role": af.get("role", ""),
            "turn": af.get("turn", 0),
            "cost": af.get("cost", 0.0),
            "checkpoint": bool(af.get("checkpoint", False)),
            "gap": af.get("gap", ""),
            "evidence_count": af.get("evidence_count", ""),
            "multi_solution": af.get("multi_solution", ""),
            "verifier_verdict": af.get("verifier_verdict", ""),
            "chain": af.get("chain", ""),
            "evidence_refs": af.get("evidence_refs", ""),
            "expert": st_q.get("expert_id") or b.get("expert", "") or af.get("expert", ""),
            "verify_profile": st_q.get("verify_profile", ""),
            "block_session_id": st_q.get("block_id", ""),
            "tokens_total": st_q.get("tokens_total", 0),
            "tokens_in": st_q.get("tokens_in", 0),
            "tokens_cache": st_q.get("tokens_cache", 0),
            "tokens_out": st_q.get("tokens_out", 0),
            "compactions": st_q.get("compactions", 0),
            "model_turns": st_q.get("model_turns", 0),
            "tool_calls": st_q.get("tool_calls", 0),
            "elapsed_s": st_q.get("elapsed_s", 0.0),
            "solve_s": st_q.get("solve_s", 0.0),
            "verify_s": st_q.get("verify_s", 0.0),
            "est_rmb": st_q.get("est_rmb", 0.0),
            "block": b.get("id", ""),
            "block_title": b.get("title", ""),
            "question": (qtext[0] if qtext else "")[:100],
        })
    m = (rt or {}).get("metrics") or {}
    t_in = int(m.get("session_prompt_tokens") or 0)
    t_cac = int(m.get("session_cache_tokens") or 0)
    t_out = int(m.get("session_completion_tokens") or 0)
    t_tot = int(m.get("tokens") or (t_in + t_cac + t_out))
    hit_pct = round(t_cac / (t_in + t_cac) * 100, 1) if (t_in + t_cac) > 0 else 0.0
    est_rmb = round((t_in * 2.0 + t_cac * 0.2 + t_out * 3.0) / 1e6, 3)
    timing = _runtime_timing_summary(task, rt)
    harvest_active = bool((rt or {}).get("harvest_active")) or (task / "runtime" / "harvest.flag").is_file()
    overview = {
        "total": len(qs),
        "done": int((rt or {}).get("done") or sum(1 for x in qs if x["runtime_status"] in ("verified", "verified_light", "conflict", "insufficient", "blocked", "failed"))),
        "answered": sum(1 for x in qs if x["answered"]),
        "verified": sum(1 for x in qs if x["status"] == "已验证"),
        "verified_light": sum(1 for x in qs if x["status"] == "轻验证"),
        "conflict": sum(1 for x in qs if x["status"] == "存在冲突"),
        "insufficient": sum(1 for x in qs if x["status"] == "证据不足"),
        "blocked": sum(1 for x in qs if x["status"] == "被阻塞"),
        "failed": sum(1 for x in qs if x["status"] == "失败"),
        "active": sum(1 for x in qs if x["runtime_status"] in ("solving", "verifying")),
        "pending": sum(1 for x in qs if x["runtime_status"] in ("", "pending")),
        "tokens_total": t_tot,
        "tokens_in": t_in,
        "tokens_cache": t_cac,
        "tokens_out": t_out,
        "cache_hit_pct": hit_pct,
        "est_rmb": est_rmb,
        "compactions": int(m.get("session_compactions") or 0),
        "context_rotations": int(m.get("context_rotations") or 0),
        "dynamic_splits": int(m.get("dynamic_splits") or 0),
        "work_steals": int(m.get("work_steals") or 0),
        "straggler_detaches": int(m.get("straggler_detaches") or 0),
        "reopens": int(m.get("reopens") or 0),
        "handoffs": int(m.get("handoffs") or 0),
        "model_calls": int(m.get("model_calls") or 0),
        "tool_calls": int(m.get("tool_calls") or 0),
        "rate_limited": int(m.get("rate_limited") or 0),
        "model_p50_s": m.get("model_p50_s"),
        "model_p95_s": m.get("model_p95_s"),
        "elapsed_s": timing["elapsed_s"],
        "started_at": timing["started_at"],
        "stage_timing": timing,
        "harvest_active": harvest_active,
        "tiered_fast_l2": int(m.get("tiered_fast_l2") or 0),
        "tiered_light_verify": int(m.get("tiered_light_verify") or 0),
        "tiered_targeted_verify": int(m.get("tiered_targeted_verify") or 0),
        "freeze_reused_audits": int(m.get("freeze_reused_audits") or 0),
        "freeze_replayed": int(m.get("freeze_replayed") or 0),
        "pivot_nudges": int(m.get("pivot_nudges") or 0),
        "password_verify_nudges": int(m.get("password_verify_nudges") or 0),
        "zero_model_direct": int(m.get("zero_model_direct") or 0),
        "decoy_flag_nudges": int(m.get("decoy_flag_nudges") or 0),
        "format_gate_nudges": int(m.get("format_gate_nudges") or 0),
    }
    leader_logs = sorted((task / "logs").glob("leader-*.jsonl"), key=lambda x: x.stat().st_mtime) if (task / "logs").exists() else []
    return {
        "task": task.name,
        "phase": fm.get("phase", ""),
        "revision": fm.get("revision", 0),
        "material_root": fm.get("material_root", ""),
        "questions": qs,
        "blocks": blocks,
        "overview": overview,
        "manifest": _load_manifest_policy(task, rt),
        **info,
        "leader_log": leader_logs[-1].name if info["legacy"] and leader_logs else "",
    }


def _read_sqlite_row(task: Path, qid: str) -> dict | None:
    db = task / "runtime" / "state.sqlite3"
    if not db.is_file():
        return None
    con = None
    try:
        con = sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=ro", uri=True, timeout=1.0)
        cur = con.execute("SELECT row FROM current WHERE qid=?", (qid,))
        r = cur.fetchone()
        if r and r[0]:
            obj = json.loads(r[0])
            return obj if isinstance(obj, dict) else None
    except Exception:
        return None
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass
    return None


def question_detail_payload(task: Path, qid: str) -> dict:
    qid = safe_qid(qid)
    base = q_payload(task, qid)
    rt = runtime_status(task)
    row = _read_sqlite_row(task, qid) or {}
    sessions = [s for s in ((rt or {}).get("sessions") or []) if isinstance(s, dict) and str(s.get("qid") or "").upper() == qid]
    def _fmt_receipts(items: list) -> list[dict]:
        out = []
        for idx, c in enumerate(items or []):
            if not isinstance(c, dict):
                continue
            args_str = ""
            try:
                args_str = json.dumps(c.get("args") or {}, ensure_ascii=False, separators=(",", ":"))
            except Exception:
                args_str = str(c.get("args") or "")
            out.append({
                "index": idx + 1,
                "call_id": str(c.get("call_id") or ""),
                "tool": str(c.get("tool") or ""),
                "status": str(c.get("status") or ""),
                "media_id": str(c.get("media_id") or ""),
                "content_source": str(c.get("content_source") or ""),
                "locator": str(c.get("locator") or ""),
                "sha256": str(c.get("sha256") or "")[:16],
                "args": args_str[:1200],
                "summary": str(c.get("summary") or "")[:2000],
            })
        return out
    receipts_raw = row.get("receipts") if isinstance(row.get("receipts"), dict) else {}
    rt_q = ((rt or {}).get("questions") or {}).get(qid) or {}
    dec = row.get("decision") if isinstance(row.get("decision"), dict) else {}
    t_in = sum(int(s.get("prompt_tokens") or 0) for s in sessions)
    t_cac = sum(int(s.get("cache_tokens") or 0) for s in sessions)
    t_out = sum(int(s.get("completion_tokens") or 0) for s in sessions)
    q_solve_s = round(sum(float(s.get("elapsed_s") or 0.0) for s in sessions if s.get("role") != "verify"), 1)
    q_verify_s = round(sum(float(s.get("elapsed_s") or 0.0) for s in sessions if s.get("role") == "verify"), 1)
    base.update({
        "runtime_row": {
            "status": row.get("status") or rt_q.get("status") or "",
            "role": row.get("role") or rt_q.get("role") or "",
            "turn": row.get("turn", rt_q.get("turn", 0)),
            "cost": rt_q.get("cost", 0.0),
            "reason": row.get("reason") or rt_q.get("reason") or "",
            "gap": row.get("gap") or rt_q.get("gap") or "",
            "checkpoint": bool(row.get("checkpoint", rt_q.get("checkpoint", False))),
            "reopen_count": int(row.get("reopen_count") or 0),
            "reopen_history": list(row.get("reopen_history") or []),
            "candidate_hash": str(row.get("candidate_hash") or ""),
        },
        "solve": row.get("solve") if isinstance(row.get("solve"), dict) else {},
        "verify": row.get("verify") if isinstance(row.get("verify"), dict) else {},
        "decision": {
            "status": dec.get("status") or rt_q.get("status") or "",
            "tier": _derive_tier(str(dec.get("status") or rt_q.get("status") or ""), dec.get("tier") or rt_q.get("tier")),
            "confidence_pct": dec.get("confidence_pct", rt_q.get("confidence_pct")),
            "conf": dec.get("conf", rt_q.get("conf")),
            "reason": dec.get("reason") or rt_q.get("reason") or "",
            "source_count": dec.get("source_count"),
        },
        "receipts": {
            "solve": _fmt_receipts(receipts_raw.get("solve") or []),
            "verify": _fmt_receipts(receipts_raw.get("verify") or []),
        },
        "sessions": sessions,
        "tokens": {
            "in": t_in, "cache": t_cac, "out": t_out, "total": t_in + t_cac + t_out,
            "cache_hit_pct": round(t_cac / (t_in + t_cac) * 100, 1) if (t_in + t_cac) > 0 else 0.0,
            "est_rmb": round((t_in * 2.0 + t_cac * 0.2 + t_out * 3.0) / 1e6, 4),
            "compactions": sum(int(s.get("compactions") or 0) for s in sessions),
            "model_turns": sum(int(s.get("model_turns") or 0) for s in sessions),
            "tool_calls": sum(int(s.get("tool_calls") or 0) for s in sessions),
        },
        "timing": {
            "total_s": round(q_solve_s + q_verify_s, 1),
            "solve_s": q_solve_s,
            "verify_s": q_verify_s,
        },
    })
    return base


def q_payload(task: Path, qid: str) -> dict:
    qid = safe_qid(qid)
    _, qbody = read_fm(task / "questions" / f"{qid}.md")
    qtext = qbody.replace("【原题】", "").strip()
    af, abody = answer_status(task, qid, runtime_status(task))
    ff, _ = read_fm(task / "final-answers" / f"{qid}.md")
    cmds = read_text(task / "commands" / f"{qid}.md")
    findings = read_text(task / "findings" / f"{qid}.md")
    b = block_for_qid(task, qid) or {}
    work = []
    wd = task / "work" / qid
    if wd.exists():
        for p in sorted(wd.rglob("*")):
            if p.is_file():
                work.append({"path": str(p.relative_to(task)), "size": p.stat().st_size})
    logs = []
    for p in sorted((task / "logs").glob(f"*{qid}*.jsonl"), key=lambda x: x.stat().st_mtime):
        logs.append({"name": p.name, "size": p.stat().st_size, "mtime": int(p.stat().st_mtime)})
    block_logs = []
    if b.get("id"):
        for p in sorted((task / "logs").glob(f"*{b['id']}*.jsonl"), key=lambda x: x.stat().st_mtime):
            block_logs.append({"name": p.name, "size": p.stat().st_size, "mtime": int(p.stat().st_mtime)})
    sid = f"{b.get('id')}-solve-a1" if b.get("id") else f"{qid}-solve-a1"
    return {
        "id": qid, "question_text": qtext, "answer_fm": af, "answer_body": abody,
        "final_fm": ff, "commands": cmds, "findings": findings,
        "work": work, "logs": logs, "block_logs": block_logs,
        "block": b, "expert": b.get("expert", "") or af.get("expert", ""),
        "notes": abody.replace("## 解题笔记", "").strip(),
        "session_cmd": f'pi --session-dir "{task / "sessions"}" --session-id {sid}',
        "verify_session_cmd": f'pi --session-dir "{task / "sessions"}" --session-id {qid}-verify-a1',
    }


def candidates_payload(task: Path) -> dict:
    p = task / "important" / "skill-candidates.jsonl"
    recs: dict[str, dict] = {}
    for line in read_text(p).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        cid = ev.get("id")
        if not cid:
            continue
        if "title" in ev:
            recs[cid] = dict(ev)
        elif cid in recs:
            if ev.get("event") == "approved":
                recs[cid].update({"status": "已提炼", "target": ev.get("target", "")})
            elif ev.get("event") == "rejected":
                recs[cid].update({"status": "拒绝"})
    return {"items": list(recs.values())}


def _message_from_event(ev: dict) -> dict | None:
    if ev.get("type") not in ("message_end", "message"):
        return None
    m = ev.get("message") or {}
    role = m.get("role", "")
    blocks = []
    c = m.get("content")
    if isinstance(c, str) and c.strip():
        blocks.append({"kind": "text", "text": c})
    elif isinstance(c, list):
        for b in c:
            if not isinstance(b, dict):
                continue
            t = b.get("type")
            if t == "text" and b.get("text"):
                blocks.append({"kind": "text", "text": b["text"]})
            elif t == "thinking" and (b.get("thinking") or b.get("text")):
                blocks.append({"kind": "thinking",
                               "text": str(b.get("thinking") or b.get("text"))})
            elif t == "toolCall":
                blocks.append({"kind": "tool", "name": b.get("name", "tool"),
                               "args": json.dumps(b.get("arguments", {}), ensure_ascii=False)[:800]})
            elif t == "toolResult":
                txt = b.get("content")
                if isinstance(txt, list):
                    txt = "".join(x.get("text", "") for x in txt if isinstance(x, dict))
                blocks.append({"kind": "result", "text": str(txt)[:1500]})
    return {"role": role, "blocks": blocks} if blocks else None


def transcript_payload(task: Path, rel: str) -> dict:
    p = (task / rel).resolve()
    if not p.exists():
        p = (task / "logs" / rel).resolve()
    if task.resolve() not in p.parents or p.suffix != ".jsonl":
        raise ValueError("非法日志路径")
    msgs = []
    for line in read_text(p).splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        msg = _message_from_event(ev)
        if msg:
            msgs.append(msg)
    return {"file": p.name, "messages": msgs[-400:], "bytes": p.stat().st_size}


def session_tail(task: Path, rel: str, offset: int) -> dict:
    """增量读取会话 JSONL：返回自 offset 之后的新消息。"""
    p = (task / rel).resolve()
    if not p.exists():
        p = (task / "logs" / rel).resolve()
    if task.resolve() not in p.parents or p.suffix != ".jsonl":
        raise ValueError("非法日志路径")
    size = p.stat().st_size
    if offset < 0 or offset > size:
        offset = 0
    with open(p, "rb") as f:
        f.seek(offset)
        data = f.read()
    # 最后一行可能还没写完：回退到最后一个换行，避免解析半行
    if data and not data.endswith(b"\n"):
        cut = data.rfind(b"\n") + 1
        data = data[:cut]
    new_offset = offset + len(data)
    msgs, events = [], []
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        msg = _message_from_event(ev)
        if msg:
            msgs.append(msg)
        if str(ev.get("type", "")).startswith("tool_execution"):
            events.append({"type": ev.get("type"), "tool": ev.get("toolName") or ev.get("name") or "",
                           "timestamp": ev.get("timestamp", "")})
    return {"offset": new_offset, "size": size, "messages": msgs, "events": events}


def reports_payload(task: Path) -> dict:
    rows = []
    for rel in ("writeup.md",):
        p = task / rel
        if p.exists():
            rows.append({"name": rel, "rel": rel, "size": p.stat().st_size,
                         "mtime": int(p.stat().st_mtime)})
    rd = task / "case" / "reports"
    if rd.exists():
        for p in rd.glob("*.md"):
            rows.append({"name": p.name, "rel": f"case/reports/{p.name}",
                         "size": p.stat().st_size, "mtime": int(p.stat().st_mtime)})
    rows.sort(key=lambda x: x["mtime"], reverse=True)
    return {"reports": rows}


def logs_payload(task: Path) -> dict:
    d = task / "logs"
    rows = []
    if d.exists():
        for p in sorted(d.glob("*.jsonl"), key=lambda x: x.stat().st_mtime):
            rows.append({"name": p.name, "size": p.stat().st_size,
                         "mtime": int(p.stat().st_mtime)})
    return {"logs": rows}


def _tail_lines(p: Path, max_bytes: int = 262144) -> list[str]:
    try:
        size = p.stat().st_size
        with open(p, "rb") as f:
            if size > max_bytes:
                f.seek(-max_bytes, 2)
            data = f.read()
    except Exception:
        return []
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]  # drop partial first line
    return lines


def _content_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(x.get("text", "") for x in content if isinstance(x, dict))
    return str(content or "")


_ACTIVITY_CACHE: dict[str, tuple] = {}


def _activity_events(p: Path, limit: int = 14) -> list[dict]:
    # 只读尾部 512 KB；按 mtime/size 缓存，GUI 轮询不会反复扫大日志。
    try:
        st = p.stat()
        key = (st.st_mtime_ns, st.st_size)
    except Exception:
        return []
    cached = _ACTIVITY_CACHE.get(str(p))
    if cached and cached[0] == key:
        return cached[1][-limit:]
    events = []
    for line in _tail_lines(p, max_bytes=512 * 1024):
        if "tool_execution_" not in line and '"message_end"' not in line:
            continue
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        typ = ev.get("type")
        if typ == "tool_execution_start":
            args = ev.get("args") or {}
            detail = args.get("command") or args.get("path") or args.get("pattern") or \
                json.dumps(args, ensure_ascii=False)
            events.append({"kind": "tool", "name": ev.get("toolName", "tool"),
                           "text": str(detail)[:500]})
        elif typ == "tool_execution_end":
            res = ev.get("result") or {}
            text = _content_text(res.get("content"))
            events.append({"kind": "result", "name": ev.get("toolName", "tool"),
                           "text": str(text)[:700], "error": bool(ev.get("isError")),
                           "duration_ms": ev.get("durationMs")})
        elif typ == "message_end":
            m = ev.get("message") or {}
            if m.get("role") == "assistant":
                text = _content_text(m.get("content")).strip()
                if text:
                    events.append({"kind": "text", "text": text[:900]})
    _ACTIVITY_CACHE[str(p)] = (key, events)
    if len(_ACTIVITY_CACHE) > 128:
        _ACTIVITY_CACHE.clear()
    return events[-limit:]


def activity_payload(task: Path) -> dict:
    rt = runtime_status(task)
    if rt:
        events = []
        rid = str(rt.get("run_id") or "")
        if rid:
            sp = task / "runtime" / "runs" / rid / "dynamic-splits.jsonl"
            for row in _jsonl_rows(sp, limit=30):
                events.append({"kind": "dynamic_split", **row})
        for s in sorted((rt.get("sessions") or []),
                        key=lambda x: float((x or {}).get("last_active_at") or 0),
                        reverse=True)[:20]:
            if isinstance(s, dict):
                events.append({
                    "kind": "session",
                    "qid": s.get("qid"), "role": s.get("role"),
                    "expert": s.get("expert_id"), "block": s.get("block_id"),
                    "state": "active" if s.get("active") else s.get("state"),
                    "turns": s.get("model_turns"), "tools": s.get("tool_calls"),
                    "tokens": s.get("total_tokens"),
                })
        return {"runtime": rt, "items": [], "events": events, "count": len(rt["questions"])}
    jobs = []
    jd = task / "jobs"
    files = sorted(jd.glob("*.json"), key=lambda x: x.stat().st_mtime) if jd.exists() else []
    logs = task / "logs"
    for jf in files:
        try:
            d = json.loads(read_text(jf) or "{}")
        except Exception:
            continue
        kind = d.get("kind", "")
        label = d.get("block") or d.get("question") or "Leader"
        raw = None
        if kind == "leader":
            cand = sorted(logs.glob("leader-*.jsonl"), key=lambda x: x.stat().st_mtime) if logs.exists() else []
            raw = cand[-1] if cand else None
        elif d.get("block"):
            cand = sorted(logs.glob(f"solve-{d['block']}-*.jsonl"), key=lambda x: x.stat().st_mtime) if logs.exists() else []
            raw = cand[-1] if cand else None
        elif d.get("question"):
            cand = sorted(logs.glob(f"verify-{d['question']}-*.jsonl"), key=lambda x: x.stat().st_mtime) if logs.exists() else []
            raw = cand[-1] if cand else None
        events = _activity_events(raw) if raw and d.get("status") == "running" else []
        if kind == "leader":
            session = "leader"
        elif d.get("block"):
            session = f"{d['block']}-solve-a{d.get('attempt', 1)}"
        elif d.get("question"):
            session = f"{d['question']}-verify-a{d.get('attempt', 1)}"
        else:
            session = ""
        jobs.append({
            "id": d.get("id", jf.stem), "kind": kind, "label": label,
            "session": session, "attempt": d.get("attempt", 0),
            "status": d.get("status", ""), "expert": d.get("expert", ""),
            "questions": d.get("questions") or ([d["question"]] if d.get("question") else []),
            "started_at": d.get("started_at", ""), "pid": d.get("pid"),
            "heartbeat_at": d.get("heartbeat_at", ""),
            "lease_seconds": d.get("lease_seconds", 0),
            "raw_log": raw.name if raw else "", "events": events,
        })
    # Collapse old failed attempts: only show the latest attempt per block/session.
    grouped = {}
    for j in jobs:
        key = "Leader" if j["kind"] == "leader" else j["label"]
        score = (j["status"] == "running", j.get("attempt", 0), j.get("started_at", ""))
        old = grouped.get(key)
        if old is None or score > (old["status"] == "running", old.get("attempt", 0), old.get("started_at", "")):
            grouped[key] = j
    jobs = [j for j in grouped.values() if j.get("status") in ("running", "done")]
    jobs.sort(key=lambda x: (x["status"] != "running", x["started_at"]), reverse=False)
    return {"items": jobs[-12:], "count": len(jobs)}


def spawn(cmd: list[str], cwd: Path, log: Path) -> subprocess.Popen:
    popen_kw: dict = {}
    if os.name == "nt":
        popen_kw["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0) |
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | 0x08000000
        )
    else:
        popen_kw["start_new_session"] = True
    log.parent.mkdir(parents=True, exist_ok=True)
    with open(log, "w", encoding="utf-8") as lf:
        proc = subprocess.Popen(cmd, cwd=str(cwd), stdout=lf, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, **popen_kw)
    return proc


@contextmanager
def task_writer(task: Path, *, stopping: bool = False):
    # ThreadingHTTPServer: 从检查到启动不可交错；聊天期间同一任务也不能反向启动。
    lock = _writers.setdefault(task, threading.Lock())
    if not lock.acquire(blocking=False):
        raise ValueError("该任务已有写操作进行中")
    try:
        info = execution_info(task)
        rt = info["runtime"] or {}
        if stopping:
            if rt.get("state") not in ("running", "starting"):
                raise ValueError(info["write_blocked"] or "没有运行中的程序主控")
        elif info["write_blocked"]:
            raise ValueError(info["write_blocked"])
        yield rt
    finally:
        lock.release()


def start_runtime(task: Path, body: dict, previous: dict) -> dict:
    action = body["action"]
    workers = body.get("workers", body.get("max_parallel"))
    if workers in (None, ""):
        workers = default_parallel()
    timeout = body.get("timeout", 120)
    if not str(workers).isdigit() or not 1 <= int(workers) <= 64:
        raise ValueError("并发数应为 1 到 64 的整数")
    if not str(timeout).isdigit() or int(timeout) < 1:
        raise ValueError("每次模型调用超时应为正整数（秒）")
    mode = {"solve_q": "solve", "rework_q": "solve", "verify_q": "verify",
            "solve_block": "solve"}.get(action, "all")
    if action in ("leader_start", "leader_watch") and body.get("mode") in ("all", "solve", "verify"):
        mode = str(body["mode"])
    cmd = [sys.executable, "-X", "utf8", "-I", str(CTL), "runtime", "--task", task.name,
           "--workers", str(workers), "--timeout", str(timeout), "--mode", mode]
    for key in ("model", "provider"):
        value = str(body.get(key) or "").strip()
        if value:
            cmd += ["--" + key, value]
    # Full CLI parity: append optional runtime flags only when explicitly supplied
    choice_flags = {
        "session_mode": ("--session-mode", ("legacy", "rpc", "rpc-tools")),
        "model_mode": ("--model-mode", ("auto", "online", "local")),
        "schedule_policy": ("--schedule-policy", ("auto", "pipelined", "solve_first")),
        "verify_mode": ("--verify-mode", ("directed", "blind", "tiered")),
    }
    for key, (flag, allowed_vals) in choice_flags.items():
        val = body.get(key)
        if val not in (None, ""):
            sval = str(val).strip()
            if sval not in allowed_vals:
                raise ValueError(f"{key} 必须为 {'/'.join(allowed_vals)}")
            cmd += [flag, sval]
    if "block_sessions" in body and body.get("block_sessions") is not None:
        cmd.append("--block-sessions" if bool(body["block_sessions"]) else "--no-block-sessions")
    if "reopen_l2" in body and body.get("reopen_l2") is not None:
        cmd.append("--reopen-l2" if bool(body["reopen_l2"]) else "--no-reopen-l2")
    int_flags = {
        "block_max_questions": ("--block-max-questions", 0, 32),
        "reopen_limit": ("--reopen-limit", 0, 5),
        "question_window": ("--question-window", 0, 64),
        "model_slots": ("--model-slots", 0, 32),
        "tool_slots": ("--tool-slots", 0, 64),
        "disk_slots": ("--disk-slots", 0, 32),
        "session_slots": ("--session-slots", 0, 64),
        "verify_slots": ("--verify-slots", 0, 64),
        "pi_max_live": ("--pi-max-live", 0, 128),
        "context_window": ("--context-window", 0, 10_000_000),
        "compact_tokens": ("--compact-tokens", 0, 10_000_000),
        "compact_turns": ("--compact-turns", 0, 200),
        "budget_duration": ("--budget-duration", 0, 604800),
        "max_calls": ("--max-calls", 0, 100000),
        "retries": ("--retries", 0, 8),
        "reserve_mb": ("--reserve-mb", 0, 1048576),
        "max_question_tokens": ("--max-question-tokens", 0, 100_000_000),
    }
    for key, (flag, lo, hi) in int_flags.items():
        val = body.get(key)
        if val not in (None, ""):
            try:
                ival = int(val)
            except (TypeError, ValueError):
                raise ValueError(f"{key} 必须为整数")
            if not lo <= ival <= hi:
                raise ValueError(f"{key} 范围应为 {lo}..{hi}")
            cmd += [flag, str(ival)]
    float_flags = {
        "cost_budget": ("--cost-budget", 0.0, 1e7),
        "idle_seconds": ("--idle-seconds", 0.0, 86400.0),
        "reopen_budget_scale": ("--reopen-budget-scale", 0.25, 1.0),
    }
    for key, (flag, lo, hi) in float_flags.items():
        val = body.get(key)
        if val not in (None, ""):
            try:
                fval = float(val)
            except (TypeError, ValueError):
                raise ValueError(f"{key} 必须为数字")
            if not lo <= fval <= hi:
                raise ValueError(f"{key} 范围应为 {lo}..{hi}")
            cmd += [flag, str(fval)]
    if action == "solve_block":
        bid = str(body.get("block") or "").strip().upper()
        if not bid or not any(b.get("id") == bid for b in load_blocks(task)):
            raise ValueError("板块 id 为空或不存在")
        cmd += ["--block", bid]
    elif action in ("solve_q", "rework_q", "verify_q"):
        q = str(body.get("question") or "").strip().upper()
        if q not in qids(task):
            raise ValueError("题号为空或不存在")
        cmd += ["--questions", q, "--rerun"]
    else:
        if body.get("block"):
            bid = str(body.get("block") or "").strip().upper()
            if not any(b.get("id") == bid for b in load_blocks(task)):
                raise ValueError("板块 id 不存在")
            cmd += ["--block", bid]
        if body.get("questions"):
            raw_qs = body.get("questions")
            if isinstance(raw_qs, str):
                qlist = [x.strip().upper() for x in re.split(r"[\s,，]+", raw_qs) if x.strip()]
            elif isinstance(raw_qs, list):
                qlist = [str(x).strip().upper() for x in raw_qs if str(x).strip()]
            else:
                raise ValueError("questions 格式无效")
            valid_qs = set(qids(task))
            bad = [x for x in qlist if x not in valid_qs]
            if bad:
                raise ValueError(f"题号不存在: {', '.join(bad)}")
            if qlist:
                cmd += ["--questions", *qlist]
    if body.get("rerun") is True and "--rerun" not in cmd:
        cmd.append("--rerun")
    log = task / "logs" / f"gui-runtime-{time.time_ns()}.log"
    proc = spawn(cmd, task.parent, log)
    _launches[task] = (proc, previous.get("run_id", ""), log)
    return {"ok": True, "pid": proc.pid, "mode": mode, "workers": int(workers), "timeout": int(timeout)}


def do_action(body: dict) -> dict:
    action = body.get("action", "")
    if action == "save_settings":
        return save_settings(body)
    if action == "set_mode":
        return save_settings({"active": body.get("mode", "online")})
    task = safe_task(body.get("task", ""))
    if action in ("diagnostic", "platform_status"):
        return task_action(task, body)
    if action in ("harvest_now", "harvest_cancel"):
        info = execution_info(task)
        if info["legacy"]:
            raise ValueError(info["write_blocked"])
        cmd = [sys.executable, "-X", "utf8", "-I", str(CTL), "runtime-harvest", "--task", task.name]
        if action == "harvest_cancel":
            cmd.append("--cancel")
        proc = subprocess.run(cmd, cwd=str(task.parent), capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=30)
        if proc.returncode:
            raise ValueError((proc.stderr or proc.stdout or "切换立即收尾模式失败")[-800:])
        try:
            res = json.loads(proc.stdout)
        except ValueError:
            res = {}
        return {"ok": True, "harvest_active": bool(res.get("harvest_active", action == "harvest_now")),
                "output": proc.stdout.strip()}
    with task_writer(task, stopping=action == "leader_stop") as rt:
        if action in ("leader_start", "leader_watch", "solve_q", "verify_q", "rework_q", "solve_block"):
            return start_runtime(task, body, rt)
        if action == "leader_stop":
            proc = subprocess.run([sys.executable, "-X", "utf8", "-I", str(CTL), "runtime-stop",
                                   "--task", task.name], cwd=str(task.parent), capture_output=True,
                                  text=True, encoding="utf-8", errors="replace", timeout=30)
            if proc.returncode:
                raise ValueError((proc.stderr or proc.stdout or "停止主控失败")[-800:])
            try:
                result = json.loads(proc.stdout)
            except ValueError:
                result = {}
            state = result.get("state") if isinstance(result, dict) else None
            if state == "interrupted" and rt.get("run_id"):
                _interrupted[task] = rt["run_id"]
            elif state == "idle" or (rt.get("state") == "starting" and state not in (None, "stop_requested")):
                raise ValueError("本轮主控尚未就绪，请刷新状态后重试停止。")
            return {"ok": True, "output": proc.stdout.strip()}
        return task_action(task, body)


def task_action(task: Path, body: dict) -> dict:
    action = body.get("action", "")
    now = time.strftime("%Y%m%d-%H%M%S")
    if action == "set_material":
        path = str(body.get("material") or "").strip()
        if not path:
            raise ValueError("检材目录不能为空")
        proc = subprocess.run([sys.executable, "-X", "utf8", "-I", str(CTL), "set-material",
                               "--task", str(task), "--path", path],
                              cwd=str(task), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=30)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or proc.stdout or "更新检材失败")[-800:])
        return {"ok": True, "material_root": path, "output": proc.stdout}
    if action == "platform_import_doc":
        doc = str(body.get("doc") or "").strip()
        if not doc:
            raise ValueError("接口文档路径不能为空")
        proc = subprocess.run([sys.executable, "-X", "utf8", "-I", str(CTL), "platform-import-doc",
                               "--task", str(task), "--doc", doc],
                              cwd=str(task), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=30)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or proc.stdout or "导入失败")[-800:])
        return {"ok": True, "output": proc.stdout.strip()}
    if action == "platform_fetch":
        token = str(body.get("token") or "").strip()
        if not token:
            raise ValueError("需要平台 token（sessionStorage.access_token）")
        env = {**os.environ, "EXAM_PLATFORM_TOKEN": token}
        cmd = [sys.executable, "-X", "utf8", "-I", str(CTL), "platform-fetch",
               "--task", str(task), "--base", str(body.get("base") or ""),
               "--user-id", str(body.get("user_id") or ""),
               "--exam-id", str(body.get("exam_id") or ""),
               "--exam-name", str(body.get("exam_name") or "测试"),
               "--record-id", str(body.get("record_id") or "")]
        proc = subprocess.run(cmd, cwd=str(task), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=180, env=env)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or proc.stdout or "抓取失败")[-1200:])
        return {"ok": True, "output": proc.stdout.strip()}
    if action == "platform_status":
        proc = subprocess.run([sys.executable, "-X", "utf8", "-I", str(CTL), "platform-status",
                               "--task", str(task)],
                              cwd=str(task), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=30)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or proc.stdout or "状态读取失败")[-800:])
        try:
            return {"ok": True, "platform": json.loads(proc.stdout)}
        except Exception:
            return {"ok": True, "output": proc.stdout.strip()}
    if action == "platform_submit":
        if not body.get("yes"):
            raise ValueError("平台写操作需要确认")
        token = str(body.get("token") or "").strip()
        if not token:
            raise ValueError("需要平台 token")
        q = str(body.get("question") or "").upper()
        env = {**os.environ, "EXAM_PLATFORM_TOKEN": token}
        cmd = [sys.executable, "-X", "utf8", "-I", str(CTL), "platform-submit",
               "--task", str(task), "--question", q, "--yes"]
        if body.get("stage"):
            cmd.append("--stage")
        proc = subprocess.run(cmd, cwd=str(task), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120, env=env)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or proc.stdout or "提交失败")[-1200:])
        return {"ok": True, "output": proc.stdout.strip()}
    if action == "platform_submit_all":
        plan = bool(body.get("plan"))
        if not plan and not body.get("yes"):
            raise ValueError("平台批量写操作需要确认")
        token = str(body.get("token") or "").strip()
        if not token:
            raise ValueError("需要平台 token")
        env = {**os.environ, "EXAM_PLATFORM_TOKEN": token}
        cmd = [sys.executable, "-X", "utf8", "-I", str(CTL), "platform-submit-all",
               "--task", str(task)]
        if plan:
            cmd.append("--plan")
        else:
            cmd.append("--yes")
            if body.get("auto_stage"):
                cmd.append("--auto-stage")
        proc = subprocess.run(cmd, cwd=str(task), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=600, env=env)
        if proc.returncode != 0:
            raise ValueError((proc.stderr or proc.stdout or "批量提交失败")[-1600:])
        return {"ok": True, "output": proc.stdout.strip()}
    if action == "finalize":
        rt = runtime_status(task)
        allow_unverified = bool(body.get("allow_unverified"))
        blocked = finalize_blockers(task)
        if blocked and not allow_unverified:
            detail = ", ".join(f"{k}={v}" for k, v in sorted(blocked.items()))
            return {"ok": False, "error": f"还有未验证题目（{detail}），不能 finalize；请先运行验证或传 allow_unverified=true。"}
        if rt is not None:
            # Modern runtime task: finalize directly from authoritative runtime/status.json + summary_payload.
            sp = summary_payload(task)
            fa_dir = task / "final-answers"
            fa_dir.mkdir(parents=True, exist_ok=True)
            included = 0
            total = 0
            for row in sp.get("rows") or []:
                total += 1
                q = str(row.get("id") or "")
                st_label = str(row.get("status") or "未作答")
                ans = str(row.get("answer") or "").strip()
                tier = str(row.get("level") or row.get("tier") or "L0")
                ok = bool(ans) and (st_label in ("已验证", "轻验证", "用户确认不需验证") or allow_unverified)
                if ok:
                    included += 1
                body_md = (
                    f"---\nquestion: {q}\nanswer: {json.dumps(ans if ok else '', ensure_ascii=False)}\n"
                    f"status_snapshot: {st_label}\nlevel: {tier}\n"
                    f"included: {'yes' if ok else 'no'}\n---\n\n"
                    + ("（由 runtime/status.json 归档派生）\n" if ok else f"未进入提交区：当前状态「{st_label}」。\n")
                )
                (fa_dir / f"{q}.md").write_text(body_md, encoding="utf-8")
            writeup_path = task / "writeup.md"
            writeup_path.write_text(str(sp.get("markdown") or ""), encoding="utf-8")
            return {"ok": True, "mode": "runtime", "submitted": included, "total": total,
                    "writeup": str(writeup_path)}
        proc = spawn([sys.executable, "-X", "utf8", "-I", str(CTL), "finalize", "--task", str(task)],
                    task, task / "logs" / f"gui-finalize-{now}.log")
        return {"ok": True, "pid": proc.pid}
    if action == "distill":
        proc = spawn([sys.executable, "-X", "utf8", "-I", str(CTL), "distill", "--task", str(task)],
                    task, task / "logs" / f"gui-distill-{now}.log")
        return {"ok": True, "pid": proc.pid}
    if action == "distill_approve":
        proc = spawn([sys.executable, "-X", "utf8", "-I", str(CTL), "distill-approve", "--task", str(task),
                     "--id", body.get("id", "")],
                    task, task / "logs" / f"gui-distill-approve-{now}.log")
        return {"ok": True, "pid": proc.pid}
    if action == "chat":
        sid = body.get("session", "leader")
        msg = body.get("message", "")
        proc = subprocess.run([sys.executable, "-X", "utf8", "-I", str(CTL), "chat", "--task", str(task),
                               "--session", sid, "--message", msg],
                              cwd=str(task), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=300)
        return {"ok": proc.returncode == 0, "reply": proc.stdout,
                "error": (proc.stderr or "")[-800:],
                "history": read_text(task / "chat-log.md")}
    if action == "diagnostic":
        kind = str(body.get("kind") or "")
        cmd = [sys.executable, "-X", "utf8", "-I", str(CTL)]
        if kind == "verify-audit":
            cmd += ["verify-audit", "--task", str(task)]
        elif kind == "benchmark":
            key = str(body.get("answer_key") or "").strip()
            if not key:
                raise ValueError("benchmark 诊断需要指定 answer_key 路径")
            cmd += ["benchmark", "--task", str(task), "--answer-key", key]
        elif kind == "stability":
            tasks = body.get("tasks") or []
            key = str(body.get("answer_key") or "").strip()
            if not tasks or not key:
                raise ValueError("stability 诊断需要指定 tasks 列表与 answer_key 路径")
            cmd += ["stability", "--tasks", *[str(t) for t in tasks], "--answer-key", key, "--verbose"]
        elif kind == "remote-check":
            machine = str(body.get("machine") or "node1")
            cmd += ["remote-check", "--machine", machine]
        else:
            raise ValueError("未知诊断类型")
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=300)
        return {"ok": proc.returncode == 0, "output": proc.stdout,
                "error": (proc.stderr or "")[-1200:]}
    return {"ok": False, "error": f"未知操作：{action}"}


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        try:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            # 浏览器刷新/关闭页面会中断连接，不应影响 GUI 主进程。
            return

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            return

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _cookie(self, name: str) -> str:
        raw = self.headers.get("Cookie", "") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == name:
                return v
        return ""

    def _authorized(self) -> bool:
        if not AUTH_TOKEN:
            return True
        tok = self.headers.get("Authorization", "") or ""
        if tok.lower().startswith("bearer "):
            tok = tok[7:].strip()
        else:
            tok = self._cookie("pf_token")
        try:
            return secrets.compare_digest(tok, AUTH_TOKEN)
        except Exception:
            return False

    def _set_auth_cookie(self, clear: bool = False) -> None:
        if clear:
            cookie = "pf_token=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"
        else:
            cookie = ("pf_token=" + AUTH_TOKEN +
                      "; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax")
        self.send_header("Set-Cookie", cookie)

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        try:
            if AUTH_TOKEN and not self._authorized():
                if u.path in ("/", "/index.html"):
                    qtok = qs.get("token", [""])[0]
                    if qtok and secrets.compare_digest(qtok, AUTH_TOKEN):
                        self.send_response(302)
                        self._set_auth_cookie()
                        self.send_header("Location", "/")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    body = LOGIN_HTML.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._json({"error": "unauthorized"}, 401)
                return
            if u.path == "/" or u.path == "/index.html":
                self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
                return
            if u.path == "/api/state":
                task = safe_task(qs.get("task", [""])[0])
                self._json(state_payload(task))
                return
            if u.path == "/api/q":
                task = safe_task(qs.get("task", [""])[0])
                self._json(q_payload(task, qs.get("q", ["Q1"])[0].upper()))
                return
            if u.path == "/api/question_detail":
                task = safe_task(qs.get("task", [""])[0])
                self._json(question_detail_payload(task, qs.get("q", ["Q1"])[0].upper()))
                return
            if u.path == "/api/transcript":
                task = safe_task(qs.get("task", [""])[0])
                self._json(transcript_payload(task, qs.get("file", [""])[0]))
                return
            if u.path == "/api/chat":
                task = safe_task(qs.get("task", [""])[0])
                self._json({"history": read_text(task / "chat-log.md")})
                return
            if u.path == "/api/candidates":
                task = safe_task(qs.get("task", [""])[0])
                self._json(candidates_payload(task))
                return
            if u.path == "/api/text":
                task = safe_task(qs.get("task", [""])[0])
                rel = qs.get("file", [""])[0]
                allowed = {"leader-log.md", "brief.md", "chat-log.md", "errors.md", "next.md", "state.md", "writeup.md"}
                safe_report = False
                if rel.startswith("case/reports/") and rel.endswith(".md"):
                    p = (task / rel).resolve()
                    safe_report = (task / "case" / "reports").resolve() in p.parents
                if rel not in allowed and not safe_report:
                    self._json({"error": "不允许读取该文件"}, 400)
                    return
                self._json({"file": rel, "text": read_text(task / rel)})
                return
            if u.path == "/api/reports":
                task = safe_task(qs.get("task", [""])[0])
                self._json(reports_payload(task))
                return
            if u.path == "/api/governance":
                task = safe_task(qs.get("task", [""])[0])
                self._json(governance_payload(task))
                return
            if u.path == "/api/trace":
                task = safe_task(qs.get("task", [""])[0])
                self._json(trace_payload(task, qs.get("q", ["Q1"])[0]))
                return
            if u.path == "/api/multi":
                task = safe_task(qs.get("task", [""])[0])
                self._json(multi_payload(task))
                return
            if u.path == "/api/session":
                task = safe_task(qs.get("task", [""])[0])
                self._json(session_payload(task, qs.get("file", [""])[0]))
                return
            if u.path == "/api/export_session":
                task = safe_task(qs.get("task", [""])[0])
                body = export_session_bytes(task)
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{task.name}-session.zip"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if u.path == "/api/session_download":
                task = safe_task(qs.get("task", [""])[0])
                rel = qs.get("file", [""])[0]
                if not rel.startswith("sessions/"):
                    rel = "sessions/" + rel
                p = (task / rel).resolve()
                if task.resolve() not in p.parents or p.suffix != ".jsonl" or not p.exists():
                    raise ValueError("非法会话文件")
                body = p.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{p.name}"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            if u.path == "/api/tasks":
                names = [p.name for p in TASKS.iterdir() if (p / "state.md").exists()] if TASKS.exists() else []
                latest = None
                if names:
                    latest = max(names, key=lambda n: (TASKS / n / "state.md").stat().st_mtime)
                self._json({"tasks": sorted(names), "default": latest or DEFAULT_TASK,
                            "pinned_default": DEFAULT_TASK})
                return
            if u.path == "/api/blocks":
                task = safe_task(qs.get("task", [""])[0])
                self._json(blocks_payload(task))
                return
            if u.path == "/api/logs":
                task = safe_task(qs.get("task", [""])[0])
                self._json(logs_payload(task))
                return
            if u.path == "/api/activity":
                task = safe_task(qs.get("task", [""])[0])
                self._json(activity_payload(task))
                return
            if u.path == "/api/summary":
                task = safe_task(qs.get("task", [""])[0])
                self._json(summary_payload(task))
                return
            if u.path == "/api/settings":
                self._json(settings_payload())
                return
            if u.path == "/api/models":
                self._json(models_payload())
                return
            if u.path == "/api/experts":
                tname = qs.get("task", [""])[0]
                task = safe_task(tname) if tname else None
                self._json(experts_payload(task))
                return
            if u.path == "/api/tool_settings":
                self._json(tool_settings_payload())
                return
            if u.path == "/api/tools_detect":
                self._json(detect_tool_paths())
                return
            if u.path == "/api/sessions":
                self._json(sessions_payload(int(qs.get("limit", ["600"])[0] or 600),
                                            qs.get("task", [""])[0]))
                return
            if u.path == "/api/session_view":
                task = safe_task(qs.get("task", [""])[0])
                rel = qs.get("file", [""])[0]
                if not rel.startswith("sessions/"):
                    rel = "sessions/" + rel
                self._json(transcript_payload(task, rel))
                return
            if u.path == "/api/session_tail":
                task = safe_task(qs.get("task", [""])[0])
                rel = qs.get("file", [""])[0]
                if not rel.startswith("sessions/"):
                    rel = "sessions/" + rel
                self._json(session_tail(task, rel, int(qs.get("offset", ["0"])[0] or 0)))
                return
            if u.path == "/api/server_info":
                port = qs.get("port", ["8765"])[0]
                ips = []
                try:
                    for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                        ip = info[4][0]
                        if not ip.startswith("127.") and ip not in ips:
                            ips.append(ip)
                except Exception:
                    pass
                self._json({"hostname": socket.gethostname(), "bind": SERVER_BIND,
                            "port": port, "urls": [f"http://{ip}:{port}/" for ip in ips],
                            "auth": bool(AUTH_TOKEN),
                            "warning": ("已启用 token 鉴权" if AUTH_TOKEN else
                                        "未启用鉴权；仅在可信本机网络使用")})
                return
            if u.path == "/api/cases":
                self._json(cases_payload(qs.get("status", ["all"])[0],
                                         qs.get("tag", [""])[0],
                                         qs.get("q", [""])[0]))
                return
            if u.path == "/api/case":
                task = safe_task(qs.get("task", [""])[0])
                self._json(case_payload(task))
                return
            if u.path == "/api/case_export":
                task = safe_task(qs.get("task", [""])[0])
                body = case_export_bytes(task)
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{task.name}-case.zip"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            self._json({"error": "not found"}, 404)
        except Exception as e:
            self._json({"error": str(e)}, 400)

    def do_POST(self):
        u = urlparse(self.path)
        if u.path not in ("/api/action", "/api/create_task", "/api/case_update",
                          "/api/tool_settings", "/api/login", "/api/logout",
                          "/api/models_save", "/api/model_test", "/api/model_provider",
                          "/api/model_delete", "/api/model_discover"):
            self._json({"error": "not found"}, 404)
            return
        # Reject cross-origin browser POST requests (CSRF protection on localhost)
        origin = (self.headers.get("Origin") or "").strip()
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if origin:
            op = urlparse(origin)
            if op.netloc.lower() != host_hdr:
                self._json({"ok": False, "error": "cross_origin_rejected"}, 403)
                return
        try:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                n = int(raw_len)
            except ValueError:
                self._json({"ok": False, "error": "invalid Content-Length"}, 400)
                return
            if n < 0 or n > 10 * 1024 * 1024:
                self._json({"ok": False, "error": "request body too large"}, 413)
                return
            body = json.loads(self.rfile.read(n) or b"{}")
            if u.path == "/api/login":
                tok = str(body.get("token") or "")
                if AUTH_TOKEN and secrets.compare_digest(tok, AUTH_TOKEN):
                    data = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(200)
                    self._set_auth_cookie()
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                self._json({"ok": False, "error": "token 不正确"}, 401)
                return
            if u.path == "/api/logout":
                data = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self._set_auth_cookie(clear=True)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if AUTH_TOKEN and not self._authorized():
                self._json({"error": "unauthorized"}, 401)
                return
            if u.path == "/api/models_save":
                self._json(save_model_settings(body))
            elif u.path == "/api/model_test":
                self._json(model_test(str(body.get("provider") or ""),
                                      str(body.get("model") or ""),
                                      ping=bool(body.get("ping", False))))
            elif u.path == "/api/model_provider":
                self._json(add_model_provider(body))
            elif u.path == "/api/model_delete":
                self._json(delete_model_provider(body))
            elif u.path == "/api/model_discover":
                self._json(discover_models(body))
            elif u.path == "/api/create_task":
                self._json(create_task(body))
            elif u.path == "/api/tool_settings":
                self._json({"ok": True, **save_tool_settings(body)})
            elif u.path == "/api/case_update":
                task = safe_task(body.get("task", ""))
                meta = load_case(task)
                if "title" in body:
                    meta["title"] = str(body.get("title") or task.name)
                if "tags" in body:
                    tags = body.get("tags") or []
                    if isinstance(tags, str):
                        tags = [x.strip() for x in tags.split(",") if x.strip()]
                    meta["tags"] = sorted(set(str(x).strip() for x in tags if str(x).strip()))
                if "status" in body:
                    status = str(body.get("status") or "active")
                    if status not in ("active", "archived"):
                        raise ValueError("status 只能是 active/archived")
                    meta["status"] = status
                if "notes" in body:
                    meta["notes"] = str(body.get("notes") or "")
                with task_writer(task):
                    save_case(task, meta)
                self._json({"ok": True, "case": case_payload(task)})
            else:
                self._json(do_action(body))
        except Exception as e:
            self._json({"ok": False, "error": str(e)}, 400)

    def log_message(self, *a):
        pass


def _raise_nofile_limit(target: int = 4096) -> None:
    if os.name == "nt":
        return
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = target if hard == resource.RLIM_INFINITY else min(target, hard)
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except Exception:
        pass


def main():
    _raise_nofile_limit()
    ap = argparse.ArgumentParser()
    ap.add_argument("--task", default="sandbox")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--host", default=None, help="绑定地址；默认 127.0.0.1，--lan 时为 0.0.0.0")
    ap.add_argument("--lan", action="store_true", help="允许局域网客户端访问（无内置鉴权，仅可信网络）")
    ap.add_argument("--token", default=None, help="访问 token；--lan 且未指定时自动生成")
    ap.add_argument("--no-auth", action="store_true", help="显式关闭 token 鉴权（不推荐）")
    ap.add_argument("--open", action="store_true", help="启动后用默认浏览器打开")
    args = ap.parse_args()
    host = args.host or ("0.0.0.0" if args.lan else "127.0.0.1")
    global DEFAULT_TASK, SERVER_BIND, AUTH_TOKEN
    DEFAULT_TASK = Path(args.task).name if args.task else "sandbox"
    SERVER_BIND = host
    AUTH_TOKEN = ""
    if not args.no_auth:
        non_local = host not in ("127.0.0.1", "localhost", "::1")
        AUTH_TOKEN = args.token or (secrets.token_urlsafe(12) if (args.lan or non_local) else "")
    srv = ThreadingHTTPServer((host, args.port), Handler)
    ips = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    print(f"[gui] 本机 http://127.0.0.1:{args.port}/  默认任务：{args.task}")
    if host == "0.0.0.0":
        for ip in ips:
            print(f"[gui] 局域网 http://{ip}:{args.port}/")
    if AUTH_TOKEN:
        print(f"[gui] 访问 token：{AUTH_TOKEN}")
        print("[gui] 首次打开页面需输入 token；也可用 http://<ip>:<port>/?token=<token> 自动登录。")
    else:
        print("[gui] 鉴权已关闭（仅建议本机临时使用）。")
    if args.open:
        import webbrowser
        webbrowser.open(f"http://127.0.0.1:{args.port}/")
    srv.serve_forever()


if __name__ == "__main__":
    main()

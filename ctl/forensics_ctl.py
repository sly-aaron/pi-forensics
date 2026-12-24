#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
π-forensics 主控程序（Pi 版自主取证智能体）

角色划分：
  - 主控（本程序）：唯一权威状态写入者。负责初始化任务、调度 worker、串行提交状态、
    运行验证、汇总 final-answers、生成 writeup。流程全部写死在程序里。
  - 做题 worker（pi 子进程）：独立会话，只负责一道题；自由使用 read/bash/write 等工具；
    只写 work/<QX>/ 下的产物；最后输出 <RESULT> JSON 块。不碰权威状态文件。
  - 验证 worker（pi 子进程）：独立会话，只用原始检材重新取证，不复用做题结论；
    输出 <RESULT> 验证结论。

设计对应范师傅原则：
  - 流程写死、做题自由（求解/验证都交给模型，状态由程序管）
  - 上下文落盘：每题一个会话（--no-session），状态在文件里，不靠会话记忆
  - 交叉验证：验证阶段独立取证，L0-L3 等级
  - 模型无关：--provider/--model 透传，默认用 pi 自己的配置

用法示例：
  python forensics_ctl.py init --task tasks/sandbox --questions sandbox/questions.txt --material sandbox/material
  python forensics_ctl.py auto --task tasks/sandbox --workers 2
  python forensics_ctl.py status --task tasks/sandbox
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
CTL_DIR = Path(__file__).resolve().parent
if str(CTL_DIR) not in sys.path:
    sys.path.insert(0, str(CTL_DIR))
import pf_plus as pf  # noqa: E402  （P0/P2 sidecar）
SKILL_DIR = ROOT / ".agents" / "skills"
SOLVE_SKILL = SKILL_DIR / "pi-forensics-solve" / "SKILL.md"
VERIFY_SKILL = SKILL_DIR / "pi-forensics-verify" / "SKILL.md"
LEADER_SKILL = SKILL_DIR / "pi-forensics-leader" / "SKILL.md"
CONSULT_SKILL = SKILL_DIR / "pi-forensics-consult" / "SKILL.md"
CTL_PATH = Path(__file__).resolve()
TOOLBOX = ROOT / "tools" / "toolbox.json"
TOOL_REGISTRY = ROOT / "tools" / "tool_registry.json"
MODELS = ROOT / "config" / "models.json"
MACHINES = ROOT / "config" / "machines.json"

LOCK = threading.Lock()
NO_WINDOW = 0x08000000 if os.name == "nt" else 0

# D1：Leader 受限动作空间。只允许观察、派单、审批、重试、升级和分块；
# 不允许直接答题、写答案、验证、提交、finalize、平台写操作。
LEADER_ALLOWED = {
    "status", "jobs", "events", "collect", "block-status", "blocks-list",
    "blocks-set", "blocks-revise", "blocks-auto-split", "case-map",
    "dispatch", "consult-list", "consult-approve", "consult-reject",
    "consult-status", "rework", "escalate", "brief", "brief-check",
    "toolbox", "session-cmd", "platform-status",
}


def child_env() -> dict:
    """Leader 派生的 worker/consult 进程必须脱离 Leader 策略。"""
    env = os.environ.copy()
    env.pop("PF_LEADER_POLICY", None)
    return env

STATUSES = {
    "未作答", "未验证", "已验证", "用户确认不需验证", "猜测",
    "无解答", "验证失败", "证据不足", "存在冲突",
}

STATUS_MAP = {
    "unverified": "未验证",
    "verified": "已验证",
    "insufficient": "证据不足",
    "guessed": "猜测",
    "guess": "猜测",
    "no_answer": "无解答",
    "no-answer": "无解答",
    "conflict": "存在冲突",
    "failed": "验证失败",
    "skipped": "用户确认不需验证",
}


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------

def now_iso() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S")


def now_stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def read_text(p: Path) -> str:
    # utf-8-sig 兼容 Windows 工具/编辑器写出的 BOM。
    return p.read_text(encoding="utf-8-sig")


def write_text(p: Path, s: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(s, encoding="utf-8", newline="\n")


def yaml_value(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def write_fm(p: Path, fm: dict, body: str = "") -> None:
    lines = ["---"]
    for k, v in fm.items():
        lines.append(f"{k}: {yaml_value(v)}")
    lines.append("---")
    text = "\n".join(lines) + "\n"
    if body:
        text += "\n" + body.rstrip() + "\n"
    write_text(p, text)


def read_fm(p: Path) -> tuple[dict, str]:
    if not p.exists():
        return {}, ""
    t = read_text(p)
    if not t.startswith("---"):
        return {}, t
    parts = t.split("---", 2)
    if len(parts) < 3:
        return {}, t
    fm: dict = {}
    for ln in parts[1].strip().splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
            try:
                v = json.loads(v)
            except Exception:
                v = v.strip('"')
        fm[k.strip()] = v
    return fm, parts[2].lstrip("\n")


def append_text(p: Path, s: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8", newline="\n") as f:
        f.write(s.rstrip() + "\n\n")


def find_pi_bin(arg: str | None) -> str:
    if arg:
        return arg
    env = os.environ.get("PI_BIN")
    if env:
        return env
    found = shutil.which("pi")
    if found:
        return found
    candidates = [
        Path.home() / ".local" / "bin" / "pi",
        Path("/usr/local/bin/pi"),
        Path("/opt/homebrew/bin/pi"),
        Path.home() / ".npm-global" / "bin" / "pi",
        Path.home() / "Downloads" / "pi-windows-x64" / "pi.exe",
        Path.home() / "Downloads" / "pi-windows-x64" / "pi",
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    raise SystemExit("找不到 pi 可执行文件，请用 --pi-bin 指定路径")


def models_cfg() -> dict:
    if not MODELS.exists():
        return {}
    try:
        return json.loads(read_text(MODELS))
    except Exception:
        return {}


def active_mode() -> str:
    return models_cfg().get("active", "online")


def role_model(role: str, mode: str | None = None) -> str | None:
    """按角色解析模型。

    Leader 与 Worker 是两条独立配置线：Leader 只用 leader；所有 worker 角色
    （solve/verify/consult）统一用 worker。保留旧配置的 solve/verify/consult
    作为向后兼容回退，但不再让 worker 继承 Leader 模型。
    """
    cfg = models_cfg()
    mode = mode or cfg.get("active", "online")
    sec = cfg.get(mode) if isinstance(cfg.get(mode), dict) else {}
    if role == "leader":
        keys = ("leader",)
    else:
        keys = ("worker", role, "solve")
    for key in keys:
        v = sec.get(key) if isinstance(sec, dict) else None
        if not v:
            v = cfg.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def mode_workers(mode: str | None = None) -> int:
    cfg = models_cfg()
    mode = mode or cfg.get("active", "online")
    sec = cfg.get(mode) if isinstance(cfg.get(mode), dict) else {}
    try:
        return int(sec.get("max_workers", 2))
    except Exception:
        return 2


# ---------------------------------------------------------------------------
# 多机（SSH + 共享任务目录）
# ---------------------------------------------------------------------------


def load_machines() -> dict:
    default = {
        "machines": {
            "local": {
                "transport": "local", "python": sys.executable,
                "project_root": str(ROOT), "task_root": str(ROOT / "tasks"),
                "material_root": "", "workers": 2,
            }
        }
    }
    if not MACHINES.exists():
        return default
    try:
        d = json.loads(read_text(MACHINES))
        if not isinstance(d, dict):
            return default
        d.setdefault("machines", {})
        d["machines"].setdefault("local", default["machines"]["local"])
        return d
    except Exception:
        return default


def get_machine(name: str | None):
    if not name:
        return None
    cfg = load_machines()
    m = (cfg.get("machines") or {}).get(name)
    if not m:
        raise SystemExit(f"机器不存在：{name}；可用：{sorted((cfg.get('machines') or {}))}")
    out = dict(m)
    out["name"] = name
    out.setdefault("transport", "local")
    return out


def remote_join(base: str, *parts) -> str:
    s = str(base).replace("\\", "/").rstrip("/")
    for p in parts:
        s += "/" + str(p).replace("\\", "/").strip("/")
    return s


def machine_is_windows(machine: dict | None) -> bool:
    return bool(machine and str(machine.get("shell") or "").lower() == "cmd")


def map_task_path(task: Path, machine: dict | None) -> str:
    if not machine or machine.get("transport", "local") == "local":
        return str(task)
    root = machine.get("task_root")
    if not root:
        return str(task)
    try:
        rel = Path(task).resolve().relative_to((ROOT / "tasks").resolve()).as_posix()
    except Exception:
        rel = Path(task).name
    if machine_is_windows(machine):
        return str(Path(str(root)) / rel)
    return remote_join(str(root), rel)


def map_material_path(local_material: str, machine: dict | None) -> str:
    if not machine or machine.get("transport", "local") == "local":
        return local_material
    return str(machine.get("material_root") or local_material or "")


def replace_argv_value(argv: list, key: str, value: str) -> list:
    out = list(argv)
    for i, x in enumerate(out):
        if x == key and i + 1 < len(out):
            out[i + 1] = str(value)
            return out
    out += [key, str(value)]
    return out


def _remote_quote(value, shell: str = "posix") -> str:
    s = str(value)
    if shell == "cmd":
        if any(ch in s for ch in (' ', '\t', '&', '|', '>', '<', '^', '"')):
            return '"' + s.replace('"', '\\"') + '"'
        return s
    return shlex.quote(s)


def build_remote_worker_cmd(machine: dict, worker_argv: list) -> str:
    shell = str(machine.get("shell") or "posix")
    project = str(machine.get("project_root") or "")
    ctl_rel = str(machine.get("ctl") or "ctl/forensics_ctl.py")
    python = str(machine.get("python") or ("python" if shell == "cmd" else "python3"))
    if project and shell != "cmd":
        ctl_path = remote_join(project, ctl_rel)
    elif project:
        ctl_path = str(Path(project) / ctl_rel)
    else:
        ctl_path = ctl_rel
    cd = ""
    if project:
        cd = (f"cd {_remote_quote(project, shell)} && " if shell != "cmd"
              else f'cd /d {_remote_quote(project, shell)} && ')
    inner = (f"{_remote_quote(python, shell)} -I {_remote_quote(ctl_path, shell)} "
             + " ".join(_remote_quote(x, shell) for x in worker_argv))
    return cd + inner


def ssh_command(machine: dict, remote_cmd: str) -> list:
    host = str(machine.get("host") or "")
    user = str(machine.get("user") or "")
    target = f"{user}@{host}" if user else host
    opts = machine.get("ssh_options") or ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
    port = str(machine.get("port") or 22)
    return ["ssh", *[str(x) for x in opts], "-p", port, target, remote_cmd]


class _NoPidProc:
    """paramiko 后台线程没有本地 PID；watchdog 看到 pid=None 会跳过 kill。"""
    pid = None


def _paramiko_password(machine: dict) -> str:
    return os.environ.get(str(machine.get("password_env") or "PF_SSH_PASS"), "")


def _paramiko_exec(machine: dict, remote_cmd: str, logfile: Path) -> None:
    """在后台线程里用 paramiko 跑远程命令，把 stdout/stderr 写到本地日志。"""
    try:
        import paramiko
        pwd = _paramiko_password(machine)
        if not pwd:
            raise RuntimeError(f"缺少环境变量 {machine.get('password_env') or 'PF_SSH_PASS'}")
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(str(machine.get("host")), port=int(machine.get("port") or 22),
                       username=str(machine.get("user") or ""), password=pwd,
                       timeout=8, banner_timeout=8, auth_timeout=8,
                       look_for_keys=False, allow_agent=False)
        try:
            _stdin, stdout, stderr = client.exec_command(remote_cmd, timeout=None)
            with open(logfile, "ab") as lf:
                for stream, prefix in ((stdout, b""), (stderr, b"[stderr] ")):
                    while True:
                        chunk = stream.read(4096)
                        if not chunk:
                            break
                        if isinstance(chunk, str):
                            chunk = chunk.encode("utf-8", errors="replace")
                        if prefix:
                            lf.write(prefix)
                        lf.write(chunk)
                        lf.flush()
        finally:
            client.close()
    except Exception as e:
        try:
            with open(logfile, "ab") as lf:
                import traceback; lf.write(f"[paramiko-error] {type(e).__name__}: {e}\n{traceback.format_exc()[-1200:]}\n".encode("utf-8"))
        except Exception:
            pass


def _detached_popen_kw() -> dict:
    if os.name == "nt":
        flags = (getattr(subprocess, "DETACHED_PROCESS", 0) |
                 getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | NO_WINDOW)
        return {"creationflags": flags}
    return {"start_new_session": True}


def spawn_worker(task: Path, machine: dict | None, worker_argv: list, logfile: Path):
    """启动本地或远程 worker；远程要求任务目录/检材路径在目标机可见（共享盘或同路径）。"""
    popen_kw = _detached_popen_kw()
    if machine and machine.get("transport", "local") != "local":
        remote_task = map_task_path(task, machine)
        argv = replace_argv_value(worker_argv, "--task", remote_task)
        for i, x in enumerate(argv):
            if x == "--job-file" and i + 1 < len(argv):
                jf_name = Path(argv[i + 1]).name
                argv[i + 1] = (str(Path(remote_task) / "jobs" / jf_name)
                               if machine_is_windows(machine)
                               else remote_join(remote_task, "jobs", jf_name))
        st = load_state(task)
        mat = map_material_path(st["fm"].get("material_root", ""), machine)
        if mat:
            argv = replace_argv_value(argv, "--material-root", mat)
        remote_cmd = build_remote_worker_cmd(machine, argv)
        if str(machine.get("auth") or "") == "password":
            # 不能在 dispatch 的 daemon 线程里跑：dispatch 退出会杀掉线程。
            # 用独立 helper 进程承载 paramiko 会话，生命周期与远程命令一致。
            logfile.parent.mkdir(parents=True, exist_ok=True)
            helper = [sys.executable, "-I", str(CTL_PATH), "remote-exec",
                      "--machine", str(machine.get("name") or ""),
                      "--log", str(logfile), "--command", remote_cmd]
            with open(logfile, "a", encoding="utf-8") as lf:
                proc = subprocess.Popen(helper, cwd=str(task), stdout=subprocess.DEVNULL,
                                        stderr=lf, stdin=subprocess.DEVNULL,
                                        env=child_env(), **popen_kw)
            return proc
        cmd = ssh_command(machine, remote_cmd)
        with open(logfile, "w", encoding="utf-8") as lf:
            proc = subprocess.Popen(cmd, stdout=lf, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL,
                                    env=child_env(), **popen_kw)
        return proc
    cmd = [sys.executable, "-I", str(CTL_PATH)] + [str(x) for x in worker_argv]
    with open(logfile, "w", encoding="utf-8") as lf:
        proc = subprocess.Popen(cmd, cwd=str(task), stdout=lf, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL,
                                env=child_env(), **popen_kw)
    return proc


def cmd_remote_list(args) -> None:
    cfg = load_machines()
    rows = []
    for name, m in (cfg.get("machines") or {}).items():
        rows.append({
            "machine": name, "transport": m.get("transport", "local"),
            "host": m.get("host", ""), "user": m.get("user", ""),
            "project_root": m.get("project_root", ""), "task_root": m.get("task_root", ""),
            "material_root": m.get("material_root", ""), "workers": m.get("workers", ""),
        })
    print(json.dumps({"machines": rows}, ensure_ascii=False, indent=2))


def cmd_remote_check(args) -> None:
    machine = get_machine(args.machine)
    if not machine:
        raise SystemExit("需要 --machine")
    if machine.get("transport", "local") == "local":
        proc = subprocess.run([sys.executable, "-c", "import sys; print(sys.version)"],
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        project = Path(machine.get("project_root") or ROOT)
        task_root = Path(machine.get("task_root") or (ROOT / "tasks"))
        out = {"machine": machine["name"], "transport": "local", "ok": proc.returncode == 0,
               "python": (proc.stdout or "").strip().splitlines()[:1],
               "project_exists": project.exists(), "task_root_exists": task_root.exists(),
               "stderr": (proc.stderr or "")[-300:]}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return
    shell = str(machine.get("shell") or "posix")
    python = str(machine.get("python") or "python3")
    project = str(machine.get("project_root") or "")
    task_root = str(machine.get("task_root") or "")
    if str(machine.get("auth") or "") == "password":
        try:
            import paramiko
            pwd = _paramiko_password(machine)
            if not pwd:
                raise RuntimeError(f"缺少环境变量 {machine.get('password_env') or 'PF_SSH_PASS'}")
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(str(machine.get("host")), port=int(machine.get("port") or 22),
                           username=str(machine.get("user") or ""), password=pwd,
                           timeout=8, banner_timeout=8, auth_timeout=8,
                           look_for_keys=False, allow_agent=False)
            if shell == "cmd":
                cmd = (f"hostname & ver & {_remote_quote(python, shell)} --version & "
                       f"if exist {_remote_quote(project, shell)} echo PROJECT_OK & "
                       f"if exist {_remote_quote(task_root, shell)} echo TASK_OK")
            else:
                cmd = (f"hostname; uname -a; {_remote_quote(python, shell)} --version 2>&1; "
                       f"test -d {_remote_quote(project, shell)} && echo PROJECT_OK; "
                       f"test -d {_remote_quote(task_root, shell)} && echo TASK_OK")
            _in, out, err = client.exec_command(cmd, timeout=20)
            text = out.read().decode("utf-8", errors="replace")
            errt = err.read().decode("utf-8", errors="replace")
            client.close()
            print(json.dumps({
                "machine": machine["name"], "transport": "ssh", "auth": "password",
                "ok": True, "output": text.strip().splitlines()[:8],
                "project_ok": "PROJECT_OK" in text,
                "task_root_ok": "TASK_OK" in text,
                "stderr": errt[-300:],
            }, ensure_ascii=False, indent=2))
        except Exception as e:
            print(json.dumps({"machine": machine["name"], "transport": "ssh",
                              "auth": "password", "ok": False,
                              "error": f"{type(e).__name__}: {e}"},
                             ensure_ascii=False, indent=2))
        return
    py_cmd = f"{_remote_quote(python, shell)} -c {_remote_quote('import sys; print(sys.version)', shell)}"
    try:
        proc = subprocess.run(ssh_command(machine, py_cmd), capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=20)
    except Exception as e:
        print(json.dumps({"machine": machine["name"], "transport": "ssh", "ok": False,
                          "error": f"{type(e).__name__}: {e}"}, ensure_ascii=False, indent=2))
        return
    path_cmd = f"test -d {_remote_quote(project, shell)} && echo PROJECT_OK; " \
               f"test -d {_remote_quote(task_root, shell)} && echo TASK_OK"
    proc2 = None
    if shell != "cmd":
        try:
            proc2 = subprocess.run(ssh_command(machine, path_cmd), capture_output=True, text=True,
                                   encoding="utf-8", errors="replace", timeout=20)
        except Exception:
            proc2 = None
    out = {
        "machine": machine["name"], "transport": "ssh",
        "ok": proc.returncode == 0,
        "python": (proc.stdout or "").strip().splitlines()[:1],
        "python_stderr": (proc.stderr or "")[-300:],
        "project_ok": bool(proc2 and "PROJECT_OK" in (proc2.stdout or "")),
        "task_root_ok": bool(proc2 and "TASK_OK" in (proc2.stdout or "")),
        "path_stderr": (proc2.stderr or "")[-300:] if proc2 else "",
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))


def cmd_remote_exec(args) -> None:
    """内部命令：独立进程承载 paramiko 远程命令，输出写日志。"""
    machine = get_machine(args.machine)
    if not machine:
        raise SystemExit("需要 --machine")
    log = Path(args.log).resolve()
    log.parent.mkdir(parents=True, exist_ok=True)
    _paramiko_exec(machine, args.command, log)


def apply_role_model(args, role: str) -> str | None:
    if not getattr(args, "model", None):
        m = role_model(role, getattr(args, "model_mode", None))
        if m:
            args.model = m
    return getattr(args, "model", None)


def cmd_mode(args) -> None:
    cfg = models_cfg()
    if getattr(args, "set", None):
        cfg["active"] = args.set
        write_text(MODELS, json.dumps(cfg, ensure_ascii=False, indent=2))
        print(json.dumps({"active": args.set}, ensure_ascii=False))
        return
    print(json.dumps(cfg, ensure_ascii=False, indent=2))


def expert_skill(name: str | None) -> Path | None:
    if not name:
        return None
    p = SKILL_DIR / f"expert-{name}" / "SKILL.md"
    return p if p.exists() else None


CHAIN_DIR = SKILL_DIR / "chains"
CHAIN_NAMES = [
    "mem_forensics", "net_traffic", "file_stego", "mobile_app_db",
    "server_db", "reverse", "timeline_log", "win_artifact", "open_ended",
]
CHAIN_KEYWORDS = {
    "mem_forensics": ["内存", "内存镜像", "内存取证", "volatility", ".raw", ".mem",
                     ".dmp", ".vmem", "lsass", "malfind", "pslist", "pstree", "psscan",
                     "hashdump"],
    "net_traffic": ["pcap", "pcapng", "流量", "数据包", "抓包", "回连", "c2", "五元组",
                    "端口", "dns", "http", "tcp", "udp", "usb pcap", "wireshark", "tshark"],
    "file_stego": ["隐写", "lsb", "图片", "音频", "压缩包", "文件尾", "容器", "binwalk",
                   "密码", "加密", "stego", "zsteg", "steghide", "mp3stego", "ocr",
                   "二维码", "qr", "频谱", "波形", "位平面", "bitplane", "exif",
                   "魔数", "未知文件", "无扩展名"],
    "mobile_app_db": ["微信", "whatsapp", "telegram", "qq", "手机", "ios", "android",
                      "备份", "聊天", "联系人", "app", "apk", "应用数据", "imessage"],
    "server_db": ["服务器", "数据库", "mysql", "mariadb", "nginx", "apache", "docker",
                  "站点", "sql", "web", "后台", "php", "redis", "mongodb"],
    "reverse": ["apk", "jar", "exe", "dll", "so", "dex", "逆向", "加固", "脱壳",
                "反编译", "jadx", "ida", "dnspy", "协议还原"],
    "timeline_log": ["evtx", "日志", "时间线", "事件", "登录", "关机", "开机",
                     "时间戳", "syslog", "auth.log", "journal", "timeline"],
    "win_artifact": ["注册表", "registry", "ntuser", "usb", "浏览器", "prefetch",
                     "amcache", "shimcache", "recentdocs", "userassist", "回收站",
                     "mft", "$mft", "文件系统", "lnk", "jumplist"],
}
EXPERT_CHAIN = {
    "memory": "mem_forensics", "network": "net_traffic", "stego": "file_stego",
    "media": "file_stego", "crypto": "file_stego", "docs": "file_stego",
    "mobile": "mobile_app_db", "windows": "win_artifact", "linux": "timeline_log",
    "disk": "win_artifact", "reverse": "reverse", "ir": "timeline_log",
    "toolbox": "open_ended",
}


def chain_skill(name: str | None) -> Path | None:
    if not name:
        return None
    p = CHAIN_DIR / str(name) / "SKILL.md"
    return p if p.exists() else None


def route_chain(text: str | None, expert: str | None = None) -> str:
    """按题面关键词选专家链；没有命中时回退到 domain→chain 映射或 open_ended。"""
    t = str(text or "").casefold()
    scores = {name: sum(1 for kw in kws if kw in t) for name, kws in CHAIN_KEYWORDS.items()}
    # 专家域只作为轻量先验，不压过明确的题面关键词。
    mapped = EXPERT_CHAIN.get(str(expert or "").casefold())
    if mapped:
        scores[mapped] = scores.get(mapped, 0) + 3
    best = max(CHAIN_NAMES[:-1], key=lambda n: (scores.get(n, 0), -CHAIN_NAMES.index(n)))
    return best if scores.get(best, 0) > 0 else (mapped or "open_ended")


def kill_tree(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
    else:
        try:
            os.killpg(pid, signal.SIGTERM)
        except Exception:
            try:
                os.kill(pid, signal.SIGTERM)
            except Exception:
                pass


def pid_alive(pid: int) -> bool:
    """Check worker liveness; do not treat a stale job file as running forever."""
    if not pid:
        return False
    try:
        import psutil  # installed in the standard runtime; optional fallback below
        return bool(psutil.pid_exists(int(pid)))
    except Exception:
        pass
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False
    except Exception:
        return True


def process_activity(pid: int) -> dict:
    """Process-tree activity sample: CPU/IO/children, not just wall-clock.

    A worker waiting on a long `vc_header.py` child still has active CPU/IO in the
    tree; a genuinely stuck worker has no CPU/IO delta. This is the primary
    non-time-based liveness signal used by orchestrate.
    """
    if not pid:
        return {}
    try:
        import psutil
    except Exception:
        return {}
    try:
        root = psutil.Process(int(pid))
        procs = [root]
        try:
            procs += root.children(recursive=True)
        except Exception:
            pass
        cpu = 0.0
        rss = 0
        read = write = 0
        alive = 0
        for p in procs:
            try:
                if not p.is_running():
                    continue
                alive += 1
                t = p.cpu_times()
                cpu += float(t.user) + float(t.system)
                rss += int(p.memory_info().rss)
                try:
                    io = p.io_counters()
                    read += int(io.read_bytes)
                    write += int(io.write_bytes)
                except Exception:
                    pass
            except Exception:
                continue
        return {"cpu": cpu, "rss": rss, "read": read, "write": write,
                "children": max(0, alive - 1), "alive": alive}
    except Exception:
        return {}


def task_paths(task: Path) -> dict:
    return {
        "questions": task / "questions",
        "answers": task / "answers",
        "commands": task / "commands",
        "findings": task / "findings",
        "final": task / "final-answers",
        "work": task / "work",
        "important": task / "important",
        "logs": task / "logs",
        "sessions": task / "sessions",
        "jobs": task / "jobs",
        "case": task / "case",
    }


def ensure_task(task_str: str) -> Path:
    task = Path(task_str).resolve()
    if not (task / "state.md").exists():
        raise SystemExit(f"任务目录未初始化：{task}（先运行 init）")
    return task


# ---------------------------------------------------------------------------
# 案件元数据（每个任务一份 case.json）
# ---------------------------------------------------------------------------

CASE_FILE = "case.json"


def default_case(task: Path) -> dict:
    st = load_state(task) if (task / "state.md").exists() else {"fm": {}}
    fm = st.get("fm", {})
    return {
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


def load_case(task: Path) -> dict:
    base = default_case(task)
    p = task / CASE_FILE
    if p.exists():
        try:
            d = json.loads(read_text(p))
            if isinstance(d, dict):
                base.update(d)
        except Exception:
            pass
    if not isinstance(base.get("tags"), list):
        base["tags"] = [str(base.get("tags"))] if base.get("tags") else []
    if base.get("status") not in ("active", "archived"):
        base["status"] = "active"
    return base


def save_case(task: Path, data: dict) -> dict:
    data = dict(data)
    data["schema"] = "pi-forensics-case-v1"
    data["id"] = task.name
    data["updated_at"] = now_iso()
    write_json(task / CASE_FILE, data)
    return data


def case_summary(task: Path) -> dict:
    meta = load_case(task)
    qs = all_qids(task)
    rows = []
    for q in qs:
        af, _ = read_fm(task / "answers" / f"{q}.md")
        rows.append(af)
    return {
        **meta,
        "task": task.name,
        "total": len(qs),
        "done": sum(1 for r in rows if r.get("status") not in (None, "", "未作答")),
        "verified": sum(1 for r in rows if r.get("status") == "已验证"),
    }


CASE_MAP_DIR = "case-map"


def case_map_paths(task: Path) -> dict[str, Path]:
    d = task / CASE_MAP_DIR
    return {
        "dir": d,
        "manifest": d / "manifest.json",
        "index": d / "evidence-index.json",
        "users": d / "users.json",
        "credentials": d / "credentials.index",
        "dependencies": d / "dependencies.json",
        "findings": d / "global-findings.md",
        "readme": d / "README.md",
    }


def _case_file_entries(root: Path, max_entries: int, max_depth: int = 8) -> tuple[list[dict], bool]:
    entries = []
    truncated = False
    if not root.exists():
        return entries, truncated
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        depth = len(rel_dir.parts)
        if depth >= max_depth:
            dirnames[:] = []
        dirnames[:] = [d for d in dirnames if d not in {".git", "System Volume Information", "$RECYCLE.BIN"}]
        for name in filenames:
            if len(entries) >= max_entries:
                truncated = True
                return entries, truncated
            p = Path(dirpath) / name
            try:
                st = p.stat()
            except Exception:
                continue
            entries.append({
                "path": str(p.relative_to(root)).replace("\\", "/"),
                "size": st.st_size,
                "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
                "ext": p.suffix.lower(),
            })
    return entries, truncated


def build_case_map(task: Path, max_entries: int = 20000) -> dict:
    """建立全局只读证据地图；只索引路径/大小/来源，不复制秘密值。"""
    st = load_state(task)
    material = st["fm"].get("material_root", "")
    paths = case_map_paths(task)
    paths["dir"].mkdir(parents=True, exist_ok=True)
    evidence, ev_trunc = _case_file_entries(Path(material), max_entries) if material else ([], False)
    work, work_trunc = _case_file_entries(task / "work", max_entries)
    all_entries = ([{"source": "evidence", **x} for x in evidence] +
                   [{"source": "work", **x} for x in work])
    # 只索引指针，不写入密码/令牌明文；worker 需要时回读原始文件。
    hint = re.compile(r"(pass(word)?|cred|secret|token|ntlm|hash|shadow|sam|config|database|\.db$|\.sqlite$)", re.I)
    creds = []
    for x in all_entries:
        if hint.search(x["path"]):
            creds.append({"source": x["source"], "path": x["path"], "size": x["size"],
                          "reason": "path-keyword"})
    user_paths = []
    for x in all_entries:
        low = x["path"].lower()
        if any(k in low for k in ("ntuser.dat", "usrclass.dat", "profilelist", "sam", "security")):
            user_paths.append({"source": x["source"], "path": x["path"], "size": x["size"]})
    blocks = load_blocks(task).get("blocks", [])
    deps = {
        "blocks": {str(b.get("id")): b.get("questions", []) for b in blocks},
        "questions": {str(q): b.get("id") for b in blocks for q in b.get("questions", [])},
        "note": "依赖由 Leader 根据题目/证据链维护；这里只保存当前块-题映射。",
    }
    manifest = {
        "schema": "pi-forensics-case-map-v1",
        "task": task.name,
        "material_root": material,
        "generated_at": now_iso(),
        "entries": len(all_entries),
        "evidence_entries": len(evidence),
        "work_entries": len(work),
        "truncated": ev_trunc or work_trunc,
        "max_entries_per_root": max_entries,
        "paths": {k: str(v) for k, v in paths.items() if k != "dir"},
    }
    index = {"schema": "pi-forensics-evidence-index-v1", "generated_at": now_iso(),
             "entries": all_entries}
    write_json(paths["manifest"], manifest)
    write_json(paths["index"], index)
    write_json(paths["users"], {"schema": "pi-forensics-users-v1",
                                "generated_at": now_iso(), "paths": user_paths})
    write_json(paths["dependencies"], deps)
    write_text(paths["credentials"],
               "# 凭据索引（只保存来源指针，不保存明文）\n\n" +
               "\n".join(f"- [{x['source']}] `{x['path']}` ({x['size']} bytes)" for x in creds[:500]) +
               "\n")
    findings = [
        "# 全局共享发现 / Case Map",
        "",
        f"- 任务：`{task.name}`",
        f"- 检材：`{material or '未指定'}`",
        f"- 生成时间：{now_iso()}",
        f"- 索引条目：{len(all_entries)}（evidence={len(evidence)}, work={len(work)}）",
        f"- 截断：{'是' if manifest['truncated'] else '否'}",
        "",
        "## 使用规则",
        "",
        "1. 先查 `case-map/evidence-index.json` / `credentials.index` / `users.json`，再回读原始证据。",
        "2. 索引只证明“文件存在/路径”，不是答案证据；结论必须来自原始文件、命令或查询。",
        "3. 密码/令牌只保存指针，不在 prompt、日志或全局发现中输出明文。",
        "4. 新发现的跨板块事实追加到本文件；Leader 用 `blocks-revise` 调整依赖。",
        "",
        "## 已索引的关键路径",
        "",
    ]
    for x in creds[:80]:
        findings.append(f"- `{x['path']}`（{x['source']}，凭据/配置候选）")
    for x in user_paths[:80]:
        findings.append(f"- `{x['path']}`（{x['source']}，用户/注册表候选）")
    write_text(paths["findings"], "\n".join(findings) + "\n")
    write_text(paths["readme"],
               "# Case Map\n\n"
               "`manifest.json`、`evidence-index.json`、`users.json`、`credentials.index`、"
               "`dependencies.json`、`global-findings.md`。\n\n"
               "这是全局只读索引，不是答案来源；worker 可读取任务目录下任意只读材料。\n")
    return manifest


def case_map_summary(task: Path) -> str:
    p = case_map_paths(task)["manifest"]
    if not p.exists():
        return "（Case Map 尚未生成，先运行 case-map）"
    d = read_json(p)
    return (f"entries={d.get('entries', 0)} evidence={d.get('evidence_entries', 0)} "
            f"work={d.get('work_entries', 0)} truncated={d.get('truncated', False)}")


def ensure_case_map(task: Path) -> None:
    if not case_map_paths(task)["manifest"].exists():
        try:
            build_case_map(task)
        except Exception as e:
            print(f"[case-map] 自动生成失败（继续运行）：{e}", file=sys.stderr)


def cmd_case_map(args) -> None:
    task = ensure_task(args.task)
    manifest = build_case_map(task, getattr(args, "max_entries", 20000))
    if getattr(args, "json", False):
        print(json.dumps(manifest, ensure_ascii=False, indent=2))
    else:
        print(f"[case-map] {case_map_summary(task)}")
        print(f"[case-map] {case_map_paths(task)['index']}")


def cmd_case_list(args) -> None:
    root = Path(args.tasks_dir).resolve()
    items = []
    if root.exists():
        for p in sorted(root.iterdir()):
            if p.is_dir() and (p / "state.md").exists():
                try:
                    items.append(case_summary(p))
                except Exception:
                    continue
    if getattr(args, "status", "all") != "all":
        items = [x for x in items if x.get("status") == args.status]
    if getattr(args, "tag", None):
        items = [x for x in items if args.tag in (x.get("tags") or [])]
    if getattr(args, "json", False):
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return
    print("| 任务 | 标题 | 状态 | 进度 | 已验证 | 检材 | 标签 | 更新 |")
    print("|---|---|---|---|---|---|---|---|")
    for x in items:
        print(f"| {x['task']} | {x.get('title','')[:28]} | {x.get('status','')} | "
              f"{x.get('done',0)}/{x.get('total',0)} | {x.get('verified',0)} | "
              f"{str(x.get('evidence_root',''))[:36]} | {','.join(x.get('tags') or [])} | {x.get('updated_at','')} |")


def cmd_case_update(args) -> None:
    task = ensure_task(args.task)
    meta = load_case(task)
    if args.title is not None:
        meta["title"] = args.title
    if args.tags is not None:
        tags = []
        for t in args.tags:
            tags.extend([x.strip() for x in str(t).split(",") if x.strip()])
        meta["tags"] = sorted(set(tags))
    if args.status is not None:
        meta["status"] = args.status
    if args.notes is not None:
        meta["notes"] = args.notes
    save_case(task, meta)
    print(json.dumps(meta, ensure_ascii=False, indent=2))


def cmd_case_archive(args) -> None:
    task = ensure_task(args.task)
    meta = load_case(task)
    meta["status"] = "archived"
    save_case(task, meta)
    print(json.dumps({"task": task.name, "status": "archived"}, ensure_ascii=False))


def cmd_case_restore(args) -> None:
    task = ensure_task(args.task)
    meta = load_case(task)
    meta["status"] = "active"
    save_case(task, meta)
    print(json.dumps({"task": task.name, "status": "active"}, ensure_ascii=False))


def _case_export_files(task: Path) -> list[Path]:
    files = []
    for name in ("case.json", "state.md", "next.md", "brief.md", "leader-log.md",
                 "chat-log.md", "errors.md", "verification.md", "writeup.md",
                 "blocks.json", "important/INFO.md"):
        p = task / name
        if p.exists():
            files.append(p)
    for sub in ("questions", "answers", "commands", "findings", "final-answers"):
        files.extend(sorted((task / sub).glob("*.md")))
    return files


def cmd_case_export(args) -> None:
    task = ensure_task(args.task)
    out = Path(args.out).resolve() if args.out else (task / f"{task.name}-case.zip")
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p in _case_export_files(task):
            z.write(p, f"{task.name}/{p.relative_to(task)}")
    print(json.dumps({"export": str(out), "files": len(_case_export_files(task)),
                      "bytes": out.stat().st_size}, ensure_ascii=False))


def all_qids(task: Path) -> list[str]:
    qdir = task / "questions"
    if not qdir.exists():
        return []
    qids = [p.stem for p in qdir.glob("Q*.md") if re.fullmatch(r"Q\d+", p.stem)]
    return sorted(qids, key=lambda x: int(x[1:]))


# ---------------------------------------------------------------------------
# 板块（一个专家在同一个会话里解一组题）
# ---------------------------------------------------------------------------

BLOCKS_FILE = "blocks.json"


def load_blocks(task: Path) -> dict:
    p = task / BLOCKS_FILE
    if not p.exists():
        return {"version": 1, "blocks": []}
    try:
        d = json.loads(read_text(p))
    except Exception as e:
        return {"version": 1, "blocks": [], "error": f"{type(e).__name__}: {e}"}
    if isinstance(d, list):
        d = {"version": 1, "blocks": d}
    if not isinstance(d, dict):
        return {"version": 1, "blocks": []}
    d.setdefault("version", 1)
    d.setdefault("blocks", [])
    return d


def save_blocks(task: Path, blocks: list[dict]) -> None:
    write_json(task / BLOCKS_FILE, {"version": 1, "updated_at": now_iso(), "blocks": blocks})


def set_block_chain(task: Path, bid: str, chain: str) -> bool:
    data = load_blocks(task)
    changed = False
    for b in data.get("blocks", []):
        if str(b.get("id", "")).upper() == str(bid).upper():
            if str(b.get("chain", "")) != chain:
                b["chain"] = chain
                changed = True
    if changed:
        save_blocks(task, data["blocks"])
    return changed


def block_map(task: Path) -> dict[str, dict]:
    return {str(b.get("id")).upper(): b for b in load_blocks(task).get("blocks", []) if b.get("id")}


def block_for_qid(task: Path, qid: str) -> dict | None:
    q = qid.upper()
    for b in load_blocks(task).get("blocks", []):
        if q in [str(x).upper() for x in b.get("questions", [])]:
            return b
    return None


def get_block(task: Path, block_id: str) -> dict | None:
    return block_map(task).get(block_id.upper())


def normalize_blocks(task: Path, items: list) -> list[dict]:
    """校验 blocks-set 输入，保证所有题号都被分配且不重复。"""
    known = all_qids(task)
    known_set = set(known)
    seen: dict[str, str] = {}
    out: list[dict] = []
    for i, raw in enumerate(items):
        if not isinstance(raw, dict):
            raise ValueError(f"第 {i+1} 个板块不是对象")
        bid = str(raw.get("id") or f"B{i+1}").strip().upper()
        if not re.fullmatch(r"[A-Z0-9_-]{1,24}", bid):
            raise ValueError(f"非法板块 id：{bid}")
        qs = []
        for q in raw.get("questions") or []:
            q = str(q).strip().upper()
            if not re.fullmatch(r"Q\d+", q):
                raise ValueError(f"非法题号：{q}")
            if q not in known_set:
                raise ValueError(f"题号不存在：{q}")
            if q in seen:
                raise ValueError(f"题号 {q} 同时出现在 {seen[q]} 和 {bid}")
            seen[q] = bid
            qs.append(q)
        if not qs:
            raise ValueError(f"板块 {bid} 没有题目")
        # 不强制拆块：题目之间的证据链往往比“每块 10 题”更重要。
        # 推荐 4–10 题，强相关板块可到 20 题左右；超过 20 题才提示拆分。
        if len(qs) > 10:
            print(f"[blocks-set] 提示：板块 {bid} 有 {len(qs)} 题，超过推荐值 10；"
                  f"若题目同属一个板块/证据链可以保留，避免拆散后重复探索。", file=sys.stderr)
        out.append({
            "id": bid,
            "title": str(raw.get("title") or bid),
            "expert": str(raw.get("expert") or "").strip().lower(),
            "chain": str(raw.get("chain") or "").strip().lower(),
            "questions": qs,
            "rationale": str(raw.get("rationale") or ""),
        })
    missing = [q for q in known if q not in seen]
    if missing:
        out.append({"id": "B0", "title": "未分块", "expert": "", "chain": "",
                    "questions": missing, "rationale": "blocks-set 未分配的题目，自动兜底"})
    return out


def cmd_blocks_set(args) -> None:
    task = ensure_task(args.task)
    raw = args.json
    if args.file:
        raw = read_text(Path(args.file).resolve())
    if not raw:
        raise SystemExit("blocks-set 需要 --json 或 --file")
    data = json.loads(raw)
    items = data.get("blocks") if isinstance(data, dict) else data
    if not isinstance(items, list) or not items:
        raise SystemExit("板块数据必须是非空数组，或 {blocks:[...]}")
    blocks = normalize_blocks(task, items)
    save_blocks(task, blocks)
    print(json.dumps({"status": "ok", "blocks": blocks}, ensure_ascii=False, indent=2))


def _normalize_status_payload(d: dict, bid: str) -> dict:
    if not isinstance(d, dict):
        return {}
    d["block"] = str(d.get("block") or bid).upper()
    for key in ("done", "pending"):
        val = d.get(key)
        d[key] = [str(x).upper() for x in val] if isinstance(val, list) else []
    chains = d.get("chains")
    out = []
    if isinstance(chains, list):
        for ch in chains:
            if not isinstance(ch, dict):
                continue
            qs = [str(x).upper() for x in (ch.get("questions") or []) if str(x).upper().startswith("Q")]
            out.append({**ch, "questions": qs})
    d["chains"] = out
    d.setdefault("blockers", [])
    d.setdefault("requests", [])
    d.setdefault("context_estimate", 0)
    d.setdefault("tool_calls", 0)
    d.setdefault("suggested_action", "continue")
    return d


def block_status(task: Path, bid: str) -> dict:
    p = task / "work" / bid / "status.json"
    d = read_json(p)
    # 容错修复：worker 可能把 Windows 路径写成非法 JSON 转义（如 \C）。
    if not d and p.exists():
        raw = read_text(p)
        fixed = _repair_json_text(raw) or raw
        repaired = _load_json_candidate(fixed)
        if isinstance(repaired, dict):
            try:
                p.with_suffix(".json.bad").write_text(raw, encoding="utf-8")
                write_json(p, repaired)
                append_text(task / "errors.md",
                            f"## STATUS-REPAIR-{bid}-{now_stamp()}\n\n"
                            f"- 时间：{now_iso()}\n- 文件：`{p}`\n"
                            f"- 原因：status.json JSON 解析失败，已用容错解析修复\n")
            except Exception:
                pass
            d = repaired
    if not isinstance(d, dict):
        d = {}
    d.setdefault("block", bid)
    return _normalize_status_payload(d, bid)


def cmd_block_status(args) -> None:
    task = ensure_task(args.task)
    bids = [args.block.upper()] if getattr(args, "block", None) else \
        [str(b.get("id")).upper() for b in load_blocks(task).get("blocks", [])]
    out = {}
    for bid in bids:
        d = block_status(task, bid)
        d["answers"] = {
            q: read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答")
            for q in (get_block(task, bid) or {}).get("questions", [])
        }
        jobs = sorted(jobs_dir(task).glob(f"solve-block-{bid}-a*.json"),
                      key=lambda p: p.stat().st_mtime)
        d["latest_job"] = read_json(jobs[-1]).get("id", "") if jobs else ""
        out[bid] = d
    if getattr(args, "json", False):
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return
    for bid, d in out.items():
        print(f"- {bid}: done={len(d.get('done') or [])} pending={len(d.get('pending') or [])} "
              f"blockers={d.get('blockers') or []} suggested={d.get('suggested_action', '')}")


def cmd_blocks_auto_split(args) -> None:
    """按 worker 的 evidence chains 拆分未完成题目，保留已完成题目在原块。"""
    task = ensure_task(args.task)
    block = get_block(task, args.block)
    if not block:
        raise SystemExit(f"板块不存在：{args.block}")
    bid = str(block.get("id")).upper()
    status = block_status(task, bid)
    chains = status.get("chains") or []
    if not isinstance(chains, list) or not chains:
        raise SystemExit(f"{bid} 的 status.json 没有 chains；worker 还没有汇报证据链")
    pending = {str(q).upper() for q in (status.get("pending") or [])}
    if not pending:
        pending = {str(q).upper() for q in block.get("questions", [])
                   if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"}
    groups: list[tuple[str, str, list[str]]] = []
    covered: set[str] = set()
    for i, ch in enumerate(chains, 1):
        if not isinstance(ch, dict):
            continue
        qs = [str(q).upper() for q in (ch.get("questions") or []) if str(q).upper() in pending]
        qs = [q for q in qs if q not in covered]
        if not qs:
            continue
        cid = str(ch.get("id") or f"chain-{i}")[:18]
        groups.append((f"{bid}-C{i}", f"{cid} / {ch.get('evidence', '')}"[:100], qs))
        covered.update(qs)
    leftovers = sorted(pending - covered)
    if leftovers:
        groups.append((f"{bid}-C{len(groups)+1}", "未归入 evidence chain 的题目", leftovers))
    if not groups:
        print(json.dumps({"block": bid, "status": "noop", "reason": "没有待拆分的未作答题"}, ensure_ascii=False))
        return
    if len(groups) <= 1 and not leftovers:
        print(json.dumps({"block": bid, "status": "noop", "reason": "只有一个证据链，不需要拆"}, ensure_ascii=False))
        return
    ops = []
    for new_id, title, qs in groups:
        ops.append({"op": "create", "block": {
            "id": new_id, "title": title, "expert": block.get("expert", ""),
            "questions": qs, "rationale": f"auto-split {bid} by evidence chain",
            "io_class": block.get("io_class") or block_io_class(block),
            "image_key": block.get("image_key") or block_image_key(block),
        }})
        for q in qs:
            ops.append({"op": "move", "questions": [q], "to": new_id})
    if getattr(args, "dry_run", False):
        print(json.dumps({"block": bid, "ops": ops}, ensure_ascii=False, indent=2))
        return
    cmd_blocks_revise(argparse.Namespace(task=str(task), json=json.dumps({"ops": ops}),
                                         file=None))


def cmd_blocks_revise(args) -> None:
    """局部调整板块：split / merge / move / create / delete，不覆盖未涉及的块。"""
    task = ensure_task(args.task)
    raw = args.json
    if getattr(args, "file", None):
        raw = read_text(Path(args.file).resolve())
    if not raw:
        raise SystemExit("blocks-revise 需要 --json 或 --file")
    payload = json.loads(raw)
    ops = payload.get("ops") if isinstance(payload, dict) else payload
    if not isinstance(ops, list) or not ops:
        raise SystemExit("blocks-revise 需要非空 ops 数组")
    data = load_blocks(task)
    blocks = [dict(b) for b in data.get("blocks", [])]
    if not blocks:
        raise SystemExit("当前没有板块，先用 blocks-set")

    def find(bid: str):
        return next((b for b in blocks if str(b.get("id")).upper() == str(bid).upper()), None)

    for i, op in enumerate(ops):
        if not isinstance(op, dict):
            raise SystemExit(f"第 {i+1} 个 op 不是对象")
        kind = str(op.get("op") or "").lower()
        if kind == "split":
            src = find(op.get("block", ""))
            if not src:
                raise SystemExit(f"split 源板块不存在：{op.get('block')}")
            into = op.get("into") or []
            covered = [str(q).upper() for x in into for q in (x.get("questions") or [])]
            if set(covered) != {str(q).upper() for q in src.get("questions", [])}:
                raise SystemExit(f"split 必须覆盖源板块全部题目：{src.get('id')}")
            blocks.remove(src)
            for x in into:
                nb = {"id": str(x.get("id")).upper(), "title": x.get("title") or str(x.get("id")),
                      "expert": x.get("expert") or src.get("expert", ""),
                      "questions": [str(q).upper() for q in x.get("questions") or []],
                      "rationale": x.get("rationale") or f"split from {src.get('id')}",
                      "io_class": x.get("io_class", src.get("io_class", "")),
                      "image_key": x.get("image_key", src.get("image_key", ""))}
                blocks.append(nb)
        elif kind == "merge":
            ids = [str(x).upper() for x in (op.get("blocks") or [])]
            srcs = [find(x) for x in ids]
            if any(x is None for x in srcs):
                raise SystemExit(f"merge 板块不存在：{ids}")
            qs = [str(q).upper() for b in srcs for q in b.get("questions", [])]
            if len(qs) != len(set(qs)):
                raise SystemExit("merge 后题目重复")
            into = op.get("into") or {}
            nb = {"id": str(into.get("id") or ids[0]).upper(),
                  "title": into.get("title") or "+".join(ids),
                  "expert": into.get("expert") or srcs[0].get("expert", ""),
                  "questions": qs, "rationale": into.get("rationale") or f"merge {ids}"}
            blocks = [b for b in blocks if str(b.get("id")).upper() not in ids]
            blocks.append(nb)
        elif kind == "move":
            qids = [str(q).upper() for q in (op.get("questions") or [])]
            target_id = str(op.get("to") or "").upper()
            if not qids or not target_id:
                raise SystemExit("move 需要 questions 和 to")
            target = find(target_id)
            if not target:
                target = {"id": target_id, "title": target_id, "expert": op.get("expert", ""),
                          "questions": [], "rationale": "created by move"}
                blocks.append(target)
            for q in qids:
                for b in blocks:
                    if b is target:
                        continue
                    if q in [str(x).upper() for x in b.get("questions", [])]:
                        b["questions"] = [x for x in b.get("questions", []) if str(x).upper() != q]
                if q not in [str(x).upper() for x in target.get("questions", [])]:
                    target.setdefault("questions", []).append(q)
            blocks = [b for b in blocks if b.get("questions")]
        elif kind == "create":
            b = op.get("block") or {}
            if not b.get("id") or not b.get("questions"):
                raise SystemExit("create 需要 block.id 和 questions")
            blocks.append({"id": str(b["id"]).upper(), "title": b.get("title") or str(b["id"]),
                           "expert": b.get("expert", ""),
                           "questions": [str(q).upper() for q in b["questions"]],
                           "rationale": b.get("rationale", "created"),
                           "io_class": b.get("io_class", ""),
                           "image_key": b.get("image_key", "")})
        elif kind == "delete":
            bid = str(op.get("block") or "").upper()
            b = find(bid)
            if not b:
                raise SystemExit(f"delete 板块不存在：{bid}")
            if b.get("questions"):
                raise SystemExit(f"delete 只能删除空板块：{bid}")
            blocks.remove(b)
        else:
            raise SystemExit(f"未知 op：{kind}")
    blocks = normalize_blocks(task, blocks)
    save_blocks(task, blocks)
    append_text(task / "blocks-log.jsonl",
                json.dumps({"at": now_iso(), "ops": ops, "blocks": [b.get("id") for b in blocks]},
                           ensure_ascii=False) + "\n")
    print(json.dumps({"status": "ok", "blocks": blocks}, ensure_ascii=False, indent=2))


def cmd_blocks_list(args) -> None:
    task = ensure_task(args.task)
    data = load_blocks(task)
    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    for b in data.get("blocks", []):
        print(f"- {b.get('id')} | {b.get('title')} | expert={b.get('expert') or '-'} | {','.join(b.get('questions', []))}")
    if not data.get("blocks"):
        print("（未分块）")


def cmd_set_material(args) -> None:
    task = ensure_task(args.task)
    p = Path(args.path).expanduser().resolve()
    if not p.is_dir():
        raise SystemExit(f"检材目录不存在：{p}")
    st = load_state(task)
    st["fm"]["material_root"] = str(p)
    st["fm"]["updated_at"] = now_iso()
    save_state(task, st)
    meta = load_case(task)
    meta["evidence_root"] = str(p)
    save_case(task, meta)
    print(json.dumps({"status": "ok", "material_root": str(p)}, ensure_ascii=False))


def _platform_file(task: Path) -> Path:
    return task / "important" / "platform.json"


def _load_platform(task: Path) -> dict:
    p = _platform_file(task)
    return read_json(p) if p.exists() else {}


def _save_platform(task: Path, data: dict) -> None:
    p = _platform_file(task)
    p.parent.mkdir(parents=True, exist_ok=True)
    write_json(p, data)


def _platform_token(args) -> str:
    token = getattr(args, "token", None) or os.environ.get("EXAM_PLATFORM_TOKEN", "")
    if not token:
        raise SystemExit("需要 --token 或环境变量 EXAM_PLATFORM_TOKEN；不要把 token 写入磁盘")
    return token


def _extract_endpoints_data(raw: str, suffix: str) -> dict:
    """Load endpoints.json, or the endpoints block inside a Markdown document.

    The platform note contains several unrelated ```json blocks (login response,
    examples) before 附录A.  Scan for a block that actually contains an
    ``endpoints`` array instead of blindly taking the first one.
    """
    if suffix.lower() == ".json":
        data = json.loads(raw)
        if isinstance(data, dict) and "endpoints" in data:
            return data
        raise SystemExit("JSON 文件缺少 endpoints 数组")

    scopes = [raw]
    marker = "# 附录A · endpoints.json"
    if marker in raw:
        scopes.insert(0, raw.split(marker, 1)[1])
    errors = []
    for scope in scopes:
        for m in re.finditer(r"```json\s*(.*?)\s*```", scope, re.S):
            try:
                data = json.loads(m.group(1))
            except json.JSONDecodeError as exc:
                errors.append(str(exc))
                continue
            if isinstance(data, dict) and "endpoints" in data:
                return data
    detail = f"；最后一个解析错误：{errors[-1]}" if errors else ""
    raise SystemExit(f"Markdown 中未找到可解析的 endpoints JSON 代码块{detail}")


def cmd_platform_import_doc(args) -> None:
    # The endpoint document may be imported before the first fetch; do not
    # require an initialized task (platform-fetch will run init afterwards).
    task = Path(args.task).resolve()
    doc = Path(args.doc).expanduser().resolve()
    if not doc.exists():
        raise SystemExit(f"接口文档不存在：{doc}")
    raw = read_text(doc)
    data = _extract_endpoints_data(raw, doc.suffix)
    if not isinstance(data, dict) or "endpoints" not in data:
        raise SystemExit("接口文档缺少 endpoints 数组")
    out = task / "important" / "platform-endpoints.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    write_text(out, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"status": "ok", "doc": str(out), "endpoints": len(data["endpoints"])},
                     ensure_ascii=False))


def cmd_platform_fetch(args) -> None:
    from tools.exam_platform import ExamClient, fetch_questions_partial, question_markdown

    task = Path(args.task).resolve()
    token = _platform_token(args)
    client = ExamClient(args.base, token=token)
    record = client.record(args.record_id)
    rec = (record.get("data") or {}) if isinstance(record, dict) else {}
    start_ms = int(rec.get("startTime") or rec.get("start_time") or 0)
    questions, read_errors = fetch_questions_partial(client, args.record_id)
    if not questions:
        detail = f"：{read_errors[0]['error']}" if read_errors else ""
        raise SystemExit(f"平台未返回任何可读题目{detail}")

    initialized = (task / "state.md").exists()
    old_platform = _load_platform(task) if initialized else {}
    if old_platform and str(old_platform.get("record_id") or "") not in ("", str(args.record_id)):
        raise SystemExit("该任务已绑定其他 examRecordId；请使用新任务，避免把两场考试混在一起")
    old_qids = all_qids(task) if initialized else []
    sid_to_qid = {str(m.get("subject_id")): q for q, m in
                  (old_platform.get("questions") or {}).items() if m.get("subject_id")}
    if not initialized:
        for i, q in enumerate(questions, 1):
            q.qid = f"Q{i}"
    else:
        used = set(old_qids) | set((old_platform.get("questions") or {}).keys())
        next_n = max([int(m.group(1)) for q in used
                      if (m := re.match(r"Q(\d+)$", q.upper()))] + [0]) + 1
        for q in questions:
            if q.subject_id in sid_to_qid:
                q.qid = sid_to_qid[q.subject_id]
            else:
                while f"Q{next_n}" in used:
                    next_n += 1
                q.qid = f"Q{next_n}"
                used.add(q.qid)
                next_n += 1

    p = task_paths(task)
    for d in p.values():
        d.mkdir(parents=True, exist_ok=True)
    new_qids = [q.qid for q in questions if q.qid not in old_qids]
    for q in questions:
        write_text(p["questions"] / f"{q.qid}.md", question_markdown(q))
        if q.qid in new_qids:
            write_fm(p["answers"] / f"{q.qid}.md",
                     {"question": q.qid, "answer": "", "status": "未作答", "level": "L0",
                      "confidence": "", "updated_at": now_iso()},
                     "## 解题笔记\n\n（待填写）\n")
            write_text(p["commands"] / f"{q.qid}.md", f"# {q.qid} 命令记录（追加式）\n\n")
            write_text(p["findings"] / f"{q.qid}.md", f"# {q.qid} 发现记录（追加式）\n\n")
            write_fm(p["final"] / f"{q.qid}.md",
                     {"question": q.qid, "answer": "", "status_snapshot": "未作答",
                      "level": "L0", "included": "no"},
                     "（由 answers 派生，未提交时保留原因）\n")

    if not initialized:
        raw_lines = []
        for q in questions:
            raw_lines.append(f"{q.qid}：{q.text}")
            for o in q.options:
                raw_lines.append(f"{o.get('optionName')}. {o.get('optionContent')}")
            raw_lines.append("")
        raw_file = p["important"] / "platform-questions.raw.txt"
        write_text(raw_file, "\n".join(raw_lines) + "\n")
        cmd_init(argparse.Namespace(task=str(task), questions=str(raw_file),
                                    material=None, mode="normal"))
    elif new_qids:
        st = load_state(task)
        for qid in new_qids:
            st["attempts"].setdefault(qid, 0)
            st["qstatus"].setdefault(qid, "未作答")
        save_state(task, st)

    platform = old_platform or {
        "base": args.base.rstrip("/"), "user_id": args.user_id,
        "exam_id": args.exam_id, "exam_name": args.exam_name,
        "record_id": args.record_id, "start_time_ms": start_ms,
        "imported_at": now_iso(),
    }
    platform.update({"base": args.base.rstrip("/"), "user_id": args.user_id,
                     "exam_id": args.exam_id, "exam_name": args.exam_name,
                     "record_id": args.record_id, "fetched_at": now_iso(),
                     "start_time_ms": start_ms, "read_errors": read_errors})
    platform["questions"] = platform.get("questions") or {}
    for q in questions:
        old_meta = platform["questions"].get(q.qid) or {}
        platform["questions"][q.qid] = {
            **old_meta,
            "subject_id": q.subject_id, "type": q.typ, "type_label": q.type_label,
            "score": q.score, "answer_id": q.answer_id or old_meta.get("answer_id"),
            "submit_count": q.submit_count, "start_time_ms": q.start_time_ms or start_ms,
        }
    _save_platform(task, platform)

    bd = load_blocks(task)
    blocks = bd.get("blocks") or []
    p1 = next((b for b in blocks if str(b.get("id")).upper() == "P1"), None)
    if p1 is None:
        blocks.append({"id": "P1", "title": "平台题目", "expert": "",
                       "questions": [q.qid for q in questions],
                       "rationale": "imported from exam platform"})
    else:
        merged = list(p1.get("questions") or [])
        for q in questions:
            if q.qid not in merged:
                merged.append(q.qid)
        p1["questions"] = merged
    save_blocks(task, blocks)
    print(json.dumps({"status": "ok", "task": str(task), "questions": len(questions),
                      "new": new_qids, "read_errors": read_errors,
                      "record_id": args.record_id, "mapping": str(_platform_file(task))},
                     ensure_ascii=False))


def cmd_platform_status(args) -> None:
    task = ensure_task(args.task)
    platform = _load_platform(task)
    if not platform:
        raise SystemExit("任务没有 platform.json；先 platform-fetch")
    rows = []
    for q, meta in (platform.get("questions") or {}).items():
        fm, _ = read_fm(task / "answers" / f"{q}.md")
        rows.append({"question": q, "answer": fm.get("answer", ""),
                     "status": fm.get("status", ""), **meta})
    print(json.dumps(platform | {"questions": rows}, ensure_ascii=False, indent=2))


def cmd_platform_submit(args) -> None:
    from tools.exam_platform import ExamClient, fmt_answer

    if not getattr(args, "yes", False):
        raise SystemExit("平台写操作需要显式 --yes 确认")
    task = ensure_task(args.task)
    platform = _load_platform(task)
    qid = args.question.upper()
    meta = (platform.get("questions") or {}).get(qid)
    if not meta:
        raise SystemExit(f"platform.json 中没有 {qid}")
    fm, _ = read_fm(task / "answers" / f"{qid}.md")
    answer = str(fm.get("answer") or "").strip()
    if not answer:
        raise SystemExit(f"{qid} 没有答案")
    client = ExamClient(platform["base"], token=_platform_token(args))
    payload_answer = fmt_answer(answer, int(meta.get("type", 0)))
    start_ms = int(meta.get("start_time_ms") or platform.get("start_time_ms") or 0)
    resp = client.save_answer(
        platform["user_id"], platform["exam_id"], platform["record_id"],
        meta["subject_id"], payload_answer, int(meta.get("type", 0)), start_ms,
        answer_id=meta.get("answer_id"),
    )
    if int(resp.get("code", 0)) != 200:
        raise SystemExit(f"平台拒绝提交：{json.dumps(resp, ensure_ascii=False)}")
    ans = ((resp.get("data") or {}).get("answer") or {})
    meta.update({"answer_id": ans.get("id") or meta.get("answer_id"),
                 "submit_count": int(ans.get("submitCount") or (int(meta.get("submit_count", 0)) + 1)),
                 "last_submit_at": now_iso()})
    platform["questions"][qid] = meta
    _save_platform(task, platform)
    if getattr(args, "stage", False):
        sresp = client.stage_submit(platform["user_id"], platform["exam_id"], platform["record_id"])
        print(json.dumps({"submit": resp, "stage": sresp}, ensure_ascii=False, indent=2))
    else:
        print(json.dumps(resp, ensure_ascii=False, indent=2))


def _platform_qid_key(qid: str) -> tuple:
    m = re.search(r"(\d+)", qid)
    return (int(m.group(1)) if m else 9999, qid)


def _platform_question_order(platform: dict) -> list[str]:
    return sorted((platform.get("questions") or {}).keys(), key=_platform_qid_key)


def _platform_locks(client, record_id: str) -> dict[str, bool] | None:
    """Return subjectId -> readable (readLock=false), or None if unavailable."""
    try:
        resp = client.subject_status(record_id)
    except RuntimeError:
        return None
    rows = (resp.get("data") or []) if isinstance(resp, dict) else []
    if not isinstance(rows, list) or not rows:
        return None
    locks = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        sid = str(row.get("subjectId") or "")
        if sid:
            locks[sid] = not bool(row.get("readLock"))
    return locks or None


def cmd_platform_submit_all(args) -> None:
    from tools.exam_platform import ExamClient, fmt_answer

    task = ensure_task(args.task)
    platform = _load_platform(task)
    if not platform:
        raise SystemExit("任务没有 platform.json")
    plan_only = bool(getattr(args, "plan", False))
    if not plan_only and not getattr(args, "yes", False):
        raise SystemExit("平台批量写操作需要显式 --yes 确认")
    client = ExamClient(platform["base"], token=_platform_token(args))
    qids = _platform_question_order(platform)
    if not qids:
        raise SystemExit("platform.json 没有题目")
    locks = _platform_locks(client, platform["record_id"])

    if plan_only:
        plan = []
        for qid in qids:
            meta = platform["questions"][qid]
            fm, _ = read_fm(task / "answers" / f"{qid}.md")
            sid = str(meta.get("subject_id") or "")
            plan.append({
                "question": qid,
                "subject_id": sid,
                "answer": str(fm.get("answer") or "").strip(),
                "submit_count": int(meta.get("submit_count") or 0),
                "readable": locks.get(sid) if locks is not None else None,
            })
        print(json.dumps({"status": "plan", "locks_available": locks is not None,
                          "questions": plan}, ensure_ascii=False, indent=2))
        return

    stop = False
    sent, skipped, errors = [], [], []
    remaining = list(qids)
    stages = 0
    max_stages = int(getattr(args, "max_stages", 10) or 10)

    while remaining and not stop:
        batch = []
        for qid in remaining:
            meta = platform["questions"][qid]
            sid = str(meta.get("subject_id") or "")
            if locks is not None and not locks.get(sid, True):
                continue
            batch.append(qid)
        if not batch:
            if not getattr(args, "auto_stage", False) or stages >= max_stages:
                errors.append("没有可提交题目；可能需要 stageSubmit 解锁")
                break
            sresp = client.stage_submit(platform["user_id"], platform["exam_id"],
                                        platform["record_id"])
            stages += 1
            if int(sresp.get("code", 0)) != 200:
                errors.append(f"阶段提交被拒：{json.dumps(sresp, ensure_ascii=False)}")
                break
            new_locks = _platform_locks(client, platform["record_id"])
            if not new_locks:
                errors.append("阶段提交后无法读取 subject-status")
                break
            if not any(new_locks.get(str(platform["questions"][q].get("subject_id") or ""), True)
                       for q in remaining):
                errors.append("阶段提交后题目仍未解锁")
                break
            locks = new_locks
            continue

        for qid in batch:
            meta = platform["questions"][qid]
            fm, _ = read_fm(task / "answers" / f"{qid}.md")
            answer = str(fm.get("answer") or "").strip()
            if not answer:
                skipped.append({"question": qid, "reason": "本地无答案"})
                remaining.remove(qid)
                continue
            if int(meta.get("submit_count") or 0) >= 2 and not getattr(args, "force", False):
                skipped.append({"question": qid, "reason": "submitCount 已达 2"})
                remaining.remove(qid)
                continue
            resp = client.save_answer(
                platform["user_id"], platform["exam_id"], platform["record_id"],
                meta["subject_id"], fmt_answer(answer, int(meta.get("type", 0))),
                int(meta.get("type", 0)),
                int(meta.get("start_time_ms") or platform.get("start_time_ms") or 0),
                answer_id=meta.get("answer_id"),
            )
            if int(resp.get("code", 0)) != 200:
                errors.append(f"{qid}: {json.dumps(resp, ensure_ascii=False)}")
                stop = True
                break
            ans = ((resp.get("data") or {}).get("answer") or {})
            meta.update({"answer_id": ans.get("id") or meta.get("answer_id"),
                         "submit_count": int(ans.get("submitCount") or 0),
                         "last_submit_at": now_iso()})
            platform["questions"][qid] = meta
            _save_platform(task, platform)
            sent.append(qid)
            remaining.remove(qid)
            print(f"[ok] {qid} submitCount={meta['submit_count']}")

    if getattr(args, "stage", False) and not stop:
        print(json.dumps(client.stage_submit(platform["user_id"], platform["exam_id"],
                                             platform["record_id"]), ensure_ascii=False))
    finished = False
    if getattr(args, "finish", False) and not stop and not remaining and not errors:
        resp = client.submit(platform["user_id"], platform["exam_id"], platform["record_id"])
        finished = int(resp.get("code", 0)) == 200
        print(json.dumps(resp, ensure_ascii=False))
    _save_platform(task, platform)
    print(json.dumps({"status": "ok" if not errors else "partial",
                      "submitted": sent, "skipped": skipped, "stages": stages,
                      "remaining": remaining, "errors": errors, "finished": finished},
                     ensure_ascii=False))


def load_state(task: Path) -> dict:
    fm, body = read_fm(task / "state.md")
    st = {"fm": fm, "body": body, "attempts": {}, "qstatus": {}}
    for k, v in fm.items():
        if k.startswith("attempts_"):
            try:
                st["attempts"][k[len("attempts_"):]] = int(v)
            except Exception:
                st["attempts"][k[len("attempts_"):]] = 0
    for q in all_qids(task):
        af, _ = read_fm(task / "answers" / f"{q}.md")
        st["qstatus"][q] = af.get("status", "未作答")
    return st


def save_state(task: Path, st: dict) -> None:
    qids = all_qids(task)
    done = sum(1 for q in qids if st["qstatus"].get(q) in ("未验证", "已验证", "用户确认不需验证", "猜测", "无解答", "验证失败", "证据不足", "存在冲突"))
    verified = sum(1 for q in qids if st["qstatus"].get(q) == "已验证")
    fm = dict(st["fm"])
    fm.update({
        "schema": "pi-forensics-v1",
        "updated_at": now_iso(),
        "revision": int(fm.get("revision", 0)) + 1,
        "questions_total": len(qids),
        "questions_done": done,
        "questions_verified": verified,
    })
    for q in qids:
        fm[f"attempts_{q}"] = st["attempts"].get(q, 0)
    rows = ["| 题号 | 状态 | 等级 | 尝试 |", "|---|---|---|---|"]
    for q in qids:
        af, _ = read_fm(task / "answers" / f"{q}.md")
        rows.append(f"| {q} | {st['qstatus'].get(q, '未作答')} | {af.get('level', '-')} | {st['attempts'].get(q, 0)} |")
    body = "## 进度总览\n\n" + "\n".join(rows) + "\n"
    write_fm(task / "state.md", fm, body)
    st["fm"] = fm
    st["body"] = body
    try:
        pf.write_runtime(task, {
            "phase": fm.get("phase", ""), "revision": fm.get("revision", 0),
            "questions_total": len(qids), "questions_done": done,
            "questions_verified": verified, "qstatus": st["qstatus"],
        })
    except Exception:
        pass


def pending_questions(task: Path, st: dict) -> list[str]:
    return [q for q in all_qids(task)
            if st["qstatus"].get(q, "未作答") in ("未作答", "证据不足")
            and st["attempts"].get(q, 0) < 3]


# ---------------------------------------------------------------------------
# 题目拆分与初始化
# ---------------------------------------------------------------------------

def split_questions(raw: str) -> list[tuple[str, str]]:
    pattern = re.compile(r"(?m)^\s*(Q\d+)\s*[：:、.]\s*")
    marks = list(pattern.finditer(raw))
    if not marks:
        paras = [p.strip() for p in re.split(r"\n\s*\n", raw.strip()) if p.strip()]
        return [(f"Q{i+1}", p) for i, p in enumerate(paras)]
    out = []
    for i, m in enumerate(marks):
        start = m.end()
        end = marks[i + 1].start() if i + 1 < len(marks) else len(raw)
        qid = m.group(1).upper()
        out.append((qid, raw[start:end].strip()))
    return out


def cmd_init(args) -> None:
    task = Path(args.task).resolve()
    qfile = Path(args.questions).resolve()
    material = Path(args.material).resolve() if args.material else None
    raw = read_text(qfile)
    qs = split_questions(raw)
    if not qs:
        raise SystemExit("没有解析到任何题目")
    p = task_paths(task)
    for d in p.values():
        d.mkdir(parents=True, exist_ok=True)
    write_text(p["important"] / "questions.raw.txt", raw)
    for qid, text in qs:
        write_fm(p["questions"] / f"{qid}.md",
                 {"question": qid, "created_at": now_iso()},
                 f"【原题】\n\n{text}\n")
        write_fm(p["answers"] / f"{qid}.md",
                 {"question": qid, "answer": "", "status": "未作答", "level": "L0",
                  "confidence": "", "updated_at": now_iso()},
                 "## 解题笔记\n\n（待填写）\n")
        write_text(p["commands"] / f"{qid}.md", f"# {qid} 命令记录（追加式）\n\n")
        write_text(p["findings"] / f"{qid}.md", f"# {qid} 发现记录（追加式）\n\n")
        write_fm(p["final"] / f"{qid}.md",
                 {"question": qid, "answer": "", "status_snapshot": "未作答", "level": "L0",
                  "included": "no"},
                 "（由 answers 派生，未提交时保留原因）\n")
    info = [
        "# 环境与检材信息",
        "",
        f"- 任务目录：`{task}`",
        f"- 题目文件：`{qfile}`",
        f"- 检材目录：`{material}`" if material else "- 检材目录：（未指定）",
        f"- 创建时间：{now_iso()}",
        f"- 题目数量：{len(qs)}",
        "",
        "## 题目清单",
        "",
    ]
    for qid, text in qs:
        first = text.splitlines()[0][:80] if text else ""
        info.append(f"- **{qid}**：{first}")
    write_text(p["important"] / "INFO.md", "\n".join(info) + "\n")
    write_text(task / "errors.md", "# 错误与禁止重复路径（追加式）\n\n")
    write_text(task / "verification.md", "# 验证批次（追加式）\n\n")
    write_text(task / "leader-log.md", "# Leader 决策日志（追加式）\n\n")
    st = {"fm": {"schema": "pi-forensics-v1", "task": task.name, "mode": args.mode,
                 "phase": "solve", "revision": 0, "created_at": now_iso(),
                 "material_root": str(material) if material else ""},
          "attempts": {q: 0 for q, _ in qs}, "qstatus": {q: "未作答" for q, _ in qs}}
    save_state(task, st)
    save_case(task, {
        "title": task.name,
        "evidence_root": str(material) if material else "",
        "tags": [],
        "status": "active",
        "created_at": now_iso(),
        "notes": "",
    })
    write_text(task / "next.md",
               "phase: solve\n"
               f"pending: {','.join(q for q, _ in qs)}\n"
               "next_action: 解题\n"
               "auto_continue: true\n")
    print(f"[init] 任务已创建：{task}（{len(qs)} 题，检材：{material or '未指定'}）")


# ---------------------------------------------------------------------------
# pi 调用与输出解析
# ---------------------------------------------------------------------------

def extract_final_text(stdout: str) -> str | None:
    last = None
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if ev.get("type") == "message_end":
            msg = ev.get("message") or {}
            if msg.get("role") == "assistant":
                txt = content_to_text(msg.get("content"))
                if txt:
                    last = txt
        elif ev.get("type") == "agent_end":
            for msg in ev.get("messages") or []:
                if msg.get("role") == "assistant":
                    txt = content_to_text(msg.get("content"))
                    if txt:
                        last = txt
    return last


def content_to_text(content) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for b in content:
            if isinstance(b, dict) and b.get("type") == "text":
                parts.append(b.get("text", ""))
        return "".join(parts)
    return ""


RESULT_RE = re.compile(r"<RESULT>\s*(\{.*?\})\s*</RESULT>", re.S)
FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.S)


def parse_result(text: str | None) -> dict | None:
    rs = parse_results(text)
    return rs[-1] if rs else None


def _repair_json_text(s: str) -> str | None:
    """修复模型常见的 JSON 问题：非法转义、缺 }, ], 引号或尾随逗号。"""
    s = s.strip()
    # 去掉可能被一起截进来的闭合标签/代码围栏。
    s = re.sub(r"</RESULT>.*$", "", s, flags=re.S).strip()
    s = re.sub(r"```$", "", s).strip()
    if not s.startswith("{"):
        return None
    # 模型常把路径写成 "\$MFT" / "\U..."，JSON 不认这些转义，补成 "\\$MFT"。
    # 必须按字符扫描，避免把合法的 "\\" 再转义一次。
    fixed = []
    i = 0
    valid_esc = set('\\"/bfnrtu')
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt in valid_esc:
                fixed.append(s[i:i + 2])
                i += 2
                continue
            fixed.append("\\\\")
            i += 1
            continue
        fixed.append(ch)
        i += 1
    s = "".join(fixed)
    stack = []
    in_str = False
    esc = False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            stack.append("}")
        elif ch == "[":
            stack.append("]")
        elif ch in "}]":
            if stack and stack[-1] == ch:
                stack.pop()
    if in_str:
        s += '"'
    s = re.sub(r",\s*$", "", s)
    s += "".join(reversed(stack))
    return s


def _load_json_candidate(candidate: str):
    try:
        return json.loads(candidate, strict=False)
    except Exception:
        pass
    try:
        import json5  # 可选依赖；兼容 trailing comma / 单引号等模型常见写法
        return json5.loads(candidate)
    except Exception:
        pass
    try:
        import json_repair  # 可选依赖；修复缺逗号/未转义引号等
        return json_repair.loads(candidate)
    except Exception:
        return None


def parse_results(text: str | None) -> list[dict]:
    """解析板块 worker 的 <RESULT> 块。

    兼容：缺少 </RESULT>、JSON 尾部缺 }/]、trailing comma、未转义控制字符。
    """
    if not text:
        return []
    found: list[dict] = []
    decoder = json.JSONDecoder(strict=False)
    starts = list(re.finditer(r"<RESULT>", text))
    # 1) 逐个 <RESULT> 提取，优先严格解码，失败再做尾部修复。
    for idx, m in enumerate(starts):
        i = m.end()
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text) or text[i] != "{":
            continue
        next_start = starts[idx + 1].start() if idx + 1 < len(starts) else len(text)
        end_tag = text.find("</RESULT>", i)
        end = end_tag if 0 <= end_tag < next_start else next_start
        segment = text[i:end].strip()
        obj = None
        for candidate in (segment, _repair_json_text(segment)):
            if not candidate:
                continue
            obj = _load_json_candidate(candidate)
            if isinstance(obj, dict):
                break
            obj = None
        if obj:
            found.append(obj)
    # 2) 兼容 ```json 数组/对象
    if not found:
        for m in FENCE_RE.findall(text):
            try:
                obj = json.loads(m)
            except Exception:
                continue
            if isinstance(obj, dict):
                if isinstance(obj.get("answers"), list):
                    found.extend([x for x in obj["answers"] if isinstance(x, dict)])
                elif obj.get("question"):
                    found.append(obj)
            elif isinstance(obj, list):
                found.extend([x for x in obj if isinstance(x, dict)])
    out: dict[str, dict] = {}
    for i, obj in enumerate(found):
        q = str(obj.get("question") or "").upper()
        if not q:
            q = f"__unassigned_{i}"
        out[q] = obj
    return list(out.values())


def _truncate_log_value(v, limit: int, tail: bool = False):
    if isinstance(v, str):
        if len(v) > limit:
            if tail:
                # 最终 assistant 文本里的 <RESULT> 通常在末尾，截断时必须保留尾部。
                return f"...[log truncated {len(v)-limit} chars]...\n" + v[-limit:]
            return v[:limit] + f"\n...[log truncated {len(v)-limit} chars]"
        return v
    if isinstance(v, dict):
        return {k: _truncate_log_value(x, limit, tail) for k, x in v.items()}
    if isinstance(v, list):
        return [_truncate_log_value(x, limit, tail) for x in v]
    return v


def compact_log_line(line: str) -> str | None:
    """把 pi 原始 JSONL 压成可审计的瘦日志。

    丢弃 message_update 的逐 token 流（最终内容在 message_end），并截断
    工具输出中的超长字符串，避免单个板块日志膨胀到几十 MB。
    """
    line = line.strip()
    if not line:
        return None
    try:
        ev = json.loads(line)
    except Exception:
        return json.dumps({"type": "raw", "text": line[:4000]}, ensure_ascii=False)
    if not isinstance(ev, dict):
        return json.dumps({"type": "raw", "text": line[:4000]}, ensure_ascii=False)
    etype = ev.get("type", "")
    if etype == "message_update":
        return None
    if etype in ("tool_execution_start", "tool_execution_end", "tool_execution_update"):
        ev = _truncate_log_value(ev, 6000)
        ev["_log_compact"] = True
    elif etype in ("message_end", "agent_end"):
        ev = _truncate_log_value(ev, 200000, tail=True)
    else:
        ev = _truncate_log_value(ev, 20000)
    return json.dumps(ev, ensure_ascii=False)


def run_pi(task: Path, prompt: str, system_files: list[Path], args, log_name: str,
           session_id: str | None = None, env_extra: dict | None = None,
           tools: str | None = None) -> tuple[str, Path]:
    pi_bin = find_pi_bin(getattr(args, "pi_bin", None))
    cmd = [pi_bin, "-p", "--mode", "json"]
    if session_id:
        # 命名会话：保存在任务目录内，人工可随时接管调试
        from pf_session import pi_cli_caps
        sdir = task / "sessions"
        if pi_cli_caps(pi_bin).get("session_id", True):
            cmd += ["--session-dir", str(sdir), "--session-id", session_id]
        else:
            sdir.mkdir(parents=True, exist_ok=True)
            cmd += ["--session-dir", str(sdir), "--session", str(sdir / f"{session_id}.jsonl")]
    else:
        cmd += ["--no-session"]
    provider = getattr(args, "provider", None)
    model = getattr(args, "model", None)
    if provider:
        cmd += ["--provider", provider]
    if model:
        cmd += ["--model", model]
    for f in system_files:
        if f.exists():
            cmd += ["--append-system-prompt", str(f)]
    if tools:
        cmd += ["--tools", tools]
    cmd.append(prompt)
    t0 = time.time()
    env = None
    if env_extra:
        env = {**os.environ, **env_extra}
    log_path = task / "logs" / f"{log_name}-{now_stamp()}.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    timeout = int(getattr(args, "timeout", 900) or 900)
    stream_errors: list[str] = []
    proc = subprocess.Popen(cmd, cwd=str(task), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                            errors="replace", env=env, creationflags=NO_WINDOW)

    job_file = getattr(args, "job_file", None)
    if job_file:
        try:
            update_job(Path(job_file), heartbeat_at=now_iso())
        except Exception:
            pass

    def pump() -> None:
        last_hb = 0.0
        ps = None
        try:
            import psutil  # 可选依赖；缺失时只记心跳
            ps = psutil
        except Exception:
            ps = None
        try:
            with open(log_path, "w", encoding="utf-8", newline="") as lf:
                assert proc.stdout is not None
                for line in proc.stdout:
                    out = compact_log_line(line)
                    if out:
                        lf.write(out + "\n")
                        lf.flush()
                    if job_file and time.time() - last_hb >= 10:
                        last_hb = time.time()
                        fields = {"heartbeat_at": now_iso()}
                        if ps is not None:
                            try:
                                p = ps.Process(proc.pid)
                                io = p.io_counters()
                                fields.update({
                                    "io_read_bytes": int(io.read_bytes),
                                    "io_write_bytes": int(io.write_bytes),
                                    "rss_bytes": int(p.memory_info().rss),
                                    "cpu_percent": round(float(p.cpu_percent(interval=None)), 1),
                                })
                            except Exception:
                                pass
                        try:
                            update_job(Path(job_file), **fields)
                        except Exception:
                            pass
        except Exception as e:
            stream_errors.append(f"{type(e).__name__}: {e}")

    reader = threading.Thread(target=pump, name=f"pi-log-{log_name}", daemon=True)
    reader.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        kill_tree(proc.pid)
        try:
            proc.wait(timeout=10)
        except Exception:
            pass
    finally:
        reader.join(timeout=10)
        try:
            if proc.stdout:
                proc.stdout.close()
        except Exception:
            pass
    if timed_out:
        raise subprocess.TimeoutExpired(cmd, timeout)
    raw = read_text(log_path)
    text = extract_final_text(raw)
    if proc.returncode != 0:
        raise RuntimeError(f"pi 退出码 {proc.returncode}；日志={log_path}；stderr 已合并")
    if not text:
        detail = f"；日志采集错误：{stream_errors[-1]}" if stream_errors else ""
        raise RuntimeError(f"pi 没有返回可解析的 assistant 文本；日志={log_path}{detail}")
    return text, log_path


def tool_routing_text(block: dict) -> str:
    """给 solve prompt 的默认工具路由；这是优先级建议，不是白名单。"""
    expert = str(block.get("expert") or "").lower()
    text = f"{block.get('title', '')} {' '.join(str(q) for q in block.get('questions', []))}".lower()
    lines = [
        f"结构化工具网关：`python -I {ROOT / 'tools' / 'tool_run.py'} --tool <id> --arg key=value ... --out work/QX/raw.txt`；"
        f"原始输出落盘、返回 JSON 摘要（含 silent_fail / sha256）。可用 id 见 `{ROOT / 'tools' / 'tool_registry.json'}`；这不是白名单，也可直接用 bash。",
        "镜像读取：`disk.py`（E01/VMDK/VHDX→lovelycarve，raw→fast）→ Sleuthkit → `dissect.target`。",
        "文件/目录：`disk.py ls/stat/cat/find/grep` → `fls/icat` → 原始字节搜索。",
        "路径失败 2 条命令或 2 分钟无结果，立即换下一条；不要在同一路径反复调参。",
    ]
    if expert == "windows" or any(k in text for k in ("windows", "com-01", "注册表", "hive", "ntuser", "evtx", "mft", "prefetch")):
        lines += [
            "注册表：`regipy` → `python-registry` → `dissect.regf` → 原始 hive + LOG/事务回放。",
            "MFT/$SI/$FILE_NAME/ADS：`tools/mft_query.py` → `dissect.target` MFT 记录 → `pytsk3/icat` → 全盘 MFT 解析（最后手段）。",
            "EVTX：`python-evtx`/`pyevtx` 过滤 EventID → `dissect.eventlog` → 原始 XML/strings。",
            "Prefetch/UserAssist/RecentDocs/计划任务：`disk.py plugin` 或 `dissect.target`。",
            "浏览器：`sqlite3` 只读查询 History/Login Data/Web Data。",
        ]
    if expert == "linux" or any(k in text for k in ("linux", "wkh-02", "wkh-03", "kali", "树莓派")):
        lines += [
            "ext4：`disk.py ls/cat/grep` → `dissect.target` → `debugfs/tsk`。",
            "系统日志：`journalctl --file` / `syslog` / `auth.log` / `kern.log`，先 grep 时间与关键词。",
        ]
    if expert == "network" or any(k in text for k in ("pcap", "封包", "network", "流量")):
        lines += [
            "pcap：`tshark -r -Y` / `-T fields` → `follow stream` → `dpkt/scapy` 重组 → 原始字节 grep。",
        ]
    if expert == "mobile" or any(k in text for k in ("iphone", "whatsapp", "fc-01", "ios", "android")):
        lines += [
            "手机备份：`sqlite3` 只读 → `Manifest.db` → iLEAPP/ALEAPP。",
        ]
    if expert == "media" or any(k in text for k in ("视频", "图像", "照片", "ocr", "媒体")):
        lines += [
            "媒体：`ffprobe/ffmpeg` → `tesseract/PIL` → `ExifTool`。",
        ]
    if expert == "memory" or any(k in text for k in ("内存", "memory", "ram")):
        lines += [
            "内存：Volatility3 `vol.py` → MemProcFS → `strings/grep`。",
        ]
    lines.append("以上只是默认顺序；任何工具都可用，但换了路线要在 notes 里写原因和结果。")
    return "\n".join(f"- {x}" for x in lines)


def preflight_block(task: Path) -> str:
    return (
        f"\n# 主控预检（worker 启动前已运行）\n"
        f"- 先读 `{task / 'work' / '_shared' / 'preflight' / 'PREFLIGHT.md'}`："
        f"能力/DB/BitLocker/残留/图片已扫过一遍。\n"
        f"- 预检只给候选；E01/tar 内部文件还要用 `disk.py find`/`extract` 定位后，"
        f"再对文件跑 `image_carrier`/`db_inventory`/`bitlocker_keys`/`residual_scan`。\n"
        f"- 报告里已有候选时先复核它们，不要从零重写脚本。\n"
    )


def artifact_block() -> str:
    return (
        "\n# artifact 选择纪律（选择口径题必做）\n"
        "若题目问 备份/恢复密钥/创建时间/管理员密码/登录路径/模型/接入商/品牌/哪份/哪次：\n"
        "1. 先写 `work/<Q>/ARTIFACTS.md`，列 `path | type | generation_time | covers_question_period | why_excluded`；\n"
        "2. 只选类型匹配、覆盖题目时间段、代际正确的那一个；旧 dump/旧密钥/install.lock≠创建时间；\n"
        "3. 有未解决竞争项 → ambiguous/insufficient，不要硬选；\n"
        "- 网站/系统创建时间：应用配置/数据库里若有 `build/create_time/addtime/install_time`，优先它；文件系统 crtime/birthtime 只作旁证，不得覆盖应用层时间。\n"
        "- 接入商/插件：配置里出现 `payapi/epay` 等字段时，接入商名称优先该配置字段/插件标识；品牌展示名放 alternatives。\n"
        "- 备份文件：区分 SQL dump / 备份归档 / 数据目录；题目说“备份文件”时优先完整备份归档，旧年份 dump 不算。\n"
        "没有 ARTIFACTS.md，verify 会判未验证，conf≤0.79。\n"
    )


def evidence_gap_block() -> str:
    """四类高频证据缺口的通用补齐顺序。"""
    return (
        "\n# 四类证据补齐（按题型，不是白名单）\n"
        "- 隐藏卷/图片载体：先跑 `image_carrier`（LSB/位平面/二维码/EXIF/尾附加/strings），"
        "再 `vc_mount`；不要只读图片文本行就判 insufficient。\n"
        "- BitLocker：先跑 `bitlocker_keys`，只使用 `matched_protector=true` 的密钥；"
        "unmatched 多为旧密钥/诱饵/其他卷。\n"
        "- 数据库：先跑 `db_inventory`，列出 dump/ibd/ibdata/binlog/gz 的表、年份、大小；"
        "选覆盖题目时间段的完整备份，旧年份 dump/空 gzip 不能当答案。\n"
        "- 挖矿/残留配置：先跑 `residual_scan_dir` 或 `residual_scan_image`，"
        "关键字 xmrig/monero/stratum/wallet/config.json；删除项也要扫。\n"
    )


def ensure_preflight(task: Path, material_root: str) -> Path:
    """主控级预检：在 worker 启动前跑一遍能力/DB/密钥/残留/图片。

    只做一次，结果落 work/_shared/preflight/，prompt 引用。
    这样即使用户模型不主动用工具，至少关键 artifact 已经被扫过一遍。
    """
    outdir = task / "work" / "_shared" / "preflight"
    outdir.mkdir(parents=True, exist_ok=True)
    meta_path = outdir / "preflight.json"
    md_path = outdir / "PREFLIGHT.md"
    try:
        old = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    except Exception:
        old = {}
    if old.get("material_root") == str(material_root) and md_path.exists():
        return md_path
    lock = outdir / "preflight.lock"
    try:
        fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        # 另一个 worker 正在跑预检：等它完成，避免 4 个 worker 同时扫检材。
        for _ in range(90):
            if md_path.exists():
                return md_path
            time.sleep(1)
        return md_path
    try:
        return _run_preflight(task, material_root, outdir, meta_path, md_path)
    finally:
        try:
            os.close(fd)
        except Exception:
            pass
        try:
            lock.unlink()
        except Exception:
            pass


def _run_preflight(task: Path, material_root: str, outdir: Path,
                   meta_path: Path, md_path: Path) -> Path:
    def run(argv, timeout=180):
        try:
            p = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=timeout)
            return p.returncode, (p.stdout or "")[:200000], (p.stderr or "")[:4000]
        except Exception as e:
            return 2, "", f"{type(e).__name__}: {e}"

    py = sys.executable
    results = {"material_root": str(material_root), "generated_at": now_iso(), "steps": {}}
    rc, out, err = run([py, "-I", "-X", "utf8", str(ROOT / "tools" / "capability_probe.py"), "--json"], 60)
    results["steps"]["capability_probe"] = {"rc": rc, "stdout": out[-4000:], "stderr": err}

    root = Path(material_root) if material_root else None
    if root and root.exists() and root.is_dir():
        for name, argv in (
            ("db_inventory", [py, "-I", "-X", "utf8", str(ROOT / "tools" / "db_inventory.py"),
                              "--root", str(root), "--max-bytes", "500000"]),
            ("bitlocker_keys", [py, "-I", "-X", "utf8", str(ROOT / "tools" / "bitlocker_keys.py"),
                                "--root", str(root), "--max-bytes", "500000"]),
            ("residual_scan", [py, "-I", "-X", "utf8", str(ROOT / "tools" / "residual_scan.py"),
                               "--root", str(root), "--keywords",
                               "xmrig,monero,stratum,wallet,config.json,payapi,veracrypt",
                               "--max-file-mb", "2", "--limit", "80"]),
        ):
            rc, out, err = run(argv, 180)
            results["steps"][name] = {"rc": rc, "stdout": out[-20000:], "stderr": err}

        # 顶层图片预检（最多 8 张，避免遍历整盘）
        imgs = []
        for pat in ("*.png", "*.jpg", "*.jpeg", "*.bmp"):
            for p in list(root.rglob(pat))[:8]:
                if p.is_file() and p.stat().st_size <= 50 * 1024 * 1024:
                    imgs.append(p)
            if len(imgs) >= 8:
                break
        carrier = []
        for i, p in enumerate(imgs[:8]):
            out_i = outdir / "carrier" / f"{i}_{p.stem[:40]}"
            rc, out, err = run([py, "-I", "-X", "utf8", str(ROOT / "tools" / "image_carrier.py"),
                                "--file", str(p), "--out", str(out_i), "--max", "20"], 120)
            carrier.append({"file": str(p), "rc": rc, "out": str(out_i), "stderr": err})
        results["steps"]["image_carrier"] = {"images": carrier}

        # E01 内部候选：用 lovelycarve 平铺+导出，再跑对应工具（每镜像限 4 张图/2 个 SQL）
        e01s = [p for p in root.iterdir()
                if p.is_file() and p.suffix.lower() in (".e01", ".e1")][:4]
        e01_res = []
        for img in e01s:
            item = {"image": str(img), "images": [], "keys": [], "dbs": []}
            vpaths = []
            for kw in ("png", "jpg", "jpeg", "bmp"):
                vpaths += _lc_flat(str(img), kw, 30)
            # 去重并优先 Pictures/Users
            vpaths = list(dict.fromkeys(vpaths))[:4]
            base = outdir / "e01" / img.stem[:40]
            for i, vp in enumerate(vpaths):
                dest = base / f"img{i}{Path(vp).suffix or '.bin'}"
                if _lc_export(str(img), vp, dest):
                    out_i = base / f"carrier{i}"
                    rc, out, err = run([py, "-I", "-X", "utf8",
                                        str(ROOT / "tools" / "image_carrier.py"),
                                        "--file", str(dest), "--out", str(out_i),
                                        "--max", "20"], 120)
                    item["images"].append({"vpath": vp, "export": str(dest),
                                           "rc": rc, "out": str(out_i)})
            # 恢复密钥/文本
            kpaths = []
            for kw in ("recovery", "bitlocker"):
                kpaths += _lc_flat(str(img), kw, 200)
            kpaths = [x for x in dict.fromkeys(kpaths)
                      if x.lower().endswith((".txt", ".bmp", ".png", ".json"))][:4]
            kdir = base / "keys"
            for i, vp in enumerate(kpaths):
                dest = kdir / f"key{i}{Path(vp).suffix or '.txt'}"
                if _lc_export(str(img), vp, dest):
                    item["keys"].append(str(dest))
            if item["keys"]:
                rc, out, err = run([py, "-I", "-X", "utf8",
                                    str(ROOT / "tools" / "bitlocker_keys.py"),
                                    "--root", str(kdir), "--max-bytes", "1000000"], 90)
                item["keys_result"] = {"rc": rc, "stdout": out[-5000:], "stderr": err}
            # SQL 备份
            spaths = _lc_flat(str(img), ".sql", 80)
            spaths = [x for x in dict.fromkeys(spaths) if x.lower().endswith(".sql")][:2]
            sdir = base / "dbs"
            for i, vp in enumerate(spaths):
                dest = sdir / f"db{i}.sql"
                if _lc_export(str(img), vp, dest):
                    item["dbs"].append(str(dest))
            if item["dbs"]:
                rc, out, err = run([py, "-I", "-X", "utf8",
                                    str(ROOT / "tools" / "db_inventory.py"),
                                    "--root", str(sdir), "--max-bytes", "500000"], 90)
                item["dbs_result"] = {"rc": rc, "stdout": out[-8000:], "stderr": err}
            e01_res.append(item)
        results["steps"]["e01"] = e01_res
    else:
        results["steps"]["note"] = "material_root 不是目录（可能是 E01/tar）；E01 内部候选需 worker 用 disk.py find/extract 后再跑对应工具。"

    meta_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = ["# 主控预检（worker 启动前已运行）", "",
             f"- 检材根：`{material_root}`",
             f"- 时间：{results['generated_at']}", ""]
    for name, val in results["steps"].items():
        if name == "capability_probe":
            lines.append(f"- 能力探测：rc={val.get('rc')}（完整 JSON 见 preflight.json）")
        elif name == "db_inventory":
            try:
                d = json.loads(val.get("stdout") or "{}")
                lines.append(f"- 数据库清单：{d.get('summary')}；items={d.get('count')}")
            except Exception:
                lines.append(f"- 数据库清单：rc={val.get('rc')}")
        elif name == "bitlocker_keys":
            try:
                d = json.loads(val.get("stdout") or "{}")
                lines.append(f"- BitLocker 密钥：count={d.get('count')} matched={len(d.get('matched') or [])}")
            except Exception:
                lines.append(f"- BitLocker 密钥：rc={val.get('rc')}")
        elif name == "residual_scan":
            try:
                d = json.loads(val.get("stdout") or "{}")
                lines.append(f"- 残留扫描：hits={d.get('count')}（xmrig/monero/stratum/wallet/config.json/payapi/veracrypt）")
            except Exception:
                lines.append(f"- 残留扫描：rc={val.get('rc')}")
        elif name == "image_carrier":
            lines.append(f"- 图片载体：{len(val.get('images') or [])} 张已跑 LSB/QR/EXIF/尾附加")
        elif name == "e01":
            lines.append(f"- E01 内部：{len(val or [])} 个镜像已做候选导出")
            for it in (val or []):
                lines.append(
                    f"  - `{Path(it.get('image','')).name}`：图片 {len(it.get('images') or [])}，"
                    f"密钥文件 {len(it.get('keys') or [])}，SQL {len(it.get('dbs') or [])}")
    lines += ["", "E01/tar 内部候选仍需 worker 用 `disk.py find`/`extract` 定位后再对文件跑对应工具。",
              "预检结果不是答案，只是候选清单；必须回读原始证据。", ""]
    md_path.write_text("\n".join(lines), encoding="utf-8")
    return md_path


def _lc_exe() -> str:
    for env_key in ("PF_LOVELYCARVE_CLI", "LOVELYCARVE_CLI"):
        env_p = os.environ.get(env_key, "").strip()
        if env_p and os.path.exists(env_p):
            return env_p
    for cfg_rel, section, keys in (
        ("config/tool_paths.json", "paths", ("lovelycarve_cli", "lovelycarve")),
        ("tools/toolbox.json", "tools", ("lovelycarve_cli", "lovelycarve")),
    ):
        try:
            cfg = json.loads((ROOT / cfg_rel).read_text(encoding="utf-8-sig"))
            sec = cfg.get(section) if isinstance(cfg, dict) else None
            if isinstance(sec, dict):
                for k in keys:
                    val = sec.get(k)
                    raw = val.get("path") if isinstance(val, dict) else val
                    if isinstance(raw, str) and raw.strip():
                        w = shutil.which(raw)
                        if w:
                            return w
                        if os.path.exists(raw):
                            return raw
        except (OSError, ValueError):
            pass
    bundled = ROOT / "tools" / ("lovelycarve-cli.exe" if os.name == "nt" else "lovelycarve-cli")
    if bundled.is_file():
        return str(bundled)
    if os.name != "nt":
        for p in (
            Path.home() / ".local" / "bin" / "lovelycarve-cli",
            Path("/Applications/LovelyCarve.app/Contents/MacOS/lovelycarve-cli"),
            Path.home() / "Applications" / "LovelyCarve.app" / "Contents" / "MacOS" / "lovelycarve-cli",
            Path("/usr/local/bin/lovelycarve-cli"),
            Path("/opt/homebrew/bin/lovelycarve-cli"),
        ):
            if p.is_file() and os.access(p, os.X_OK):
                return str(p)
    return shutil.which("lovelycarve-cli") or shutil.which("lovelycarve-cli.exe") or ""


def _lc_is_v17(lc: str) -> bool:
    try:
        p = subprocess.run([lc, "--version"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=10)
        m = re.search(r"(\d+)\.(\d+)", p.stdout or "")
        return bool(m and (int(m.group(1)), int(m.group(2))) >= (1, 7))
    except Exception:
        return False


def _interesting_evidence_path(p: str) -> bool:
    low = p.casefold()
    if any(x in low for x in ("/windows/", "/winsxs/", "/program files/",
                              "/programdata/microsoft/", "/$recycle.bin/")):
        return False
    return any(x in low for x in ("/users/", "/home/", "/root/", "/opt/", "/tmp/",
                                  "/backup/", "/var/www/", "/usr/share/nginx/",
                                  "/var/lib/mysql/"))


def _lc_flat(image: str, keyword: str, limit: int = 30) -> list[str]:
    lc = _lc_exe()
    if not lc:
        return []
    if _lc_is_v17(lc):
        try:
            sys.path.insert(0, str(ROOT / "tools"))
            from lcbackend import LCImage
            img = LCImage(image)
            hits = img.find(keyword, base="/", limit=limit * 3)
            out = []
            for h in hits:
                # Strip leading /part:N so callers expecting volume-relative paths keep working
                rel = re.sub(r"^/(?:part:\d+|tar:)", "", h) or h
                if _interesting_evidence_path(rel):
                    out.append(rel)
                    if len(out) >= limit:
                        break
            return out
        except Exception:
            return []
    try:
        p = subprocess.run([lc, "-q", "files", "flat", "list", "--image", image,
                            "--path", "/part:1", "--allow-all-files",
                            "--keyword", keyword, "--limit", str(limit),
                            "--fields", "path"],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=90)
        data = json.loads(p.stdout or "{}")
        return [str(x.get("path") or "") for x in (data.get("items") or [])
                if _interesting_evidence_path(str(x.get("path") or ""))]
    except Exception:
        return []


def _lc_export(image: str, vpath: str, dest: Path) -> bool:
    lc = _lc_exe()
    if not lc:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        if _lc_is_v17(lc):
            alias = Path(image).stem
            rel = vpath if vpath.startswith("/") else "/" + vpath
            lc_path = f"/{alias}{rel}" if rel.startswith(("/part:", "/tar:")) else f"/{alias}/part:1{rel}"
            p = subprocess.run([lc, "-q", "--image", image, "export",
                                lc_path, "-o", str(dest), "--json"],
                               capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=120)
            return p.returncode == 0 and dest.exists()
        p = subprocess.run([lc, "-q", "-i", image, "files", "export",
                            "/part:1" + vpath, "--destination", str(dest)],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=120)
        return p.returncode == 0 and dest.exists()
    except Exception:
        return False


def build_tool_manifest(expert: str = "", chain: str = "", max_chars: int = 1800) -> str:
    """紧凑工具清单：只给相关组，不给完整 registry，避免离线上下文膨胀。

    完整 command_template/输入 schema 仍在 tools/tool_registry.json，按需查看。
    """
    groups = [
        f"能力探测: `\"{sys.executable}\" -I -X utf8 \"{ROOT / 'tools' / 'capability_probe.py'}\" --json`（未知/misc 题先跑；只报能力，不限定流程）",
        "镜像: disk_info(image) / disk_ls(image,path) / disk_cat / disk_hash / disk_find / disk_extract / mft_query / tsk_fls / tsk_icat",
        "SQLite: sqlite_query(db,sql)；CLI 路径见 config/tool_paths.json 的 sqlite3",
        "MySQL: mysql_query / mysql8_query；5.7 与 8.0 的 mysqld/mysqlbinlog 路径见 config/tool_paths.json（mysqlbinlog 需 --no-defaults）；SQL dump 也可用 Python 直接解析，不强制服务端",
        "加密/压缩: veracrypt_mount(volume,password,letter) / sevenzip_extract(archive,out) / hashcat_crack / john_crack",
        (f"VC: 必须用 `\"{sys.executable}\" -I \"{ROOT / 'tools' / 'vc_mount.py'}\" --volume <vol> --letter V --password <pw> [--keyfile <k>]`；卸载加 `--dismount V`。不要从 bash 直调 VeraCrypt.exe（msys 会把全角密码传坏，报“解析命令行时出错”）；隐藏卷用隐藏密码自动匹配；不要 `/readonly`、`/hp`，不要重写 VC 头 KDF。"
         if os.name == "nt" else
         f"VC: 必须用 `\"{sys.executable}\" -I \"{ROOT / 'tools' / 'vc_mount.py'}\" --volume <vol> --mount-point <dir> --password <pw> [--keyfile <k>]`（也可传 `--letter V` 自动映射临时挂载点）；卸载加 `--dismount <dir>`；隐藏卷用隐藏密码自动匹配，不要重写 VC 头 KDF。"),
        "时间/字符串: time_normalize / strings_scan",
        "载体: image_carrier(file,out) —— 图片 LSB/位平面/二维码/EXIF/尾附加/strings；VC 隐藏卷口令题先跑",
        "BitLocker: bitlocker_keys(path) —— 枚举恢复密钥并按 protector ID 匹配，旧密钥/诱饵会被标 unmatched",
        "数据库: db_inventory(path) —— 列 dump/ibd/ibdata/binlog/gz 的表、年份、大小，先选对备份",
        "残留: residual_scan_dir(path) / residual_scan_image(image) —— 删除项/残留 xmrig/wallet/stratum/config",
    ]
    e = f"{expert} {chain}".casefold()
    if any(k in e for k in ("windows", "win_artifact", "registry")):
        groups.append("注册表/日志: regipy_recover / hayabusa_timeline / chainsaw_hunt / mft_query")
    if any(k in e for k in ("linux", "server", "server_db")):
        groups.append("Linux/服务: disk_* / strings_scan / mysql_query / sqlite_query / time_normalize")
    if "memory" in e or "mem_" in e:
        groups.append("内存: vol_info / vol_pslist / vol_cmdline / vol_malfind / vol_filescan / vol_hashdump / vol_netscan")
    if "network" in e or "net_" in e:
        groups.append("流量: tshark_summary / tshark_http / tshark_dns")
    if "mobile" in e or "mobile_" in e:
        groups.append("手机: sqlite_query / browser_history / browser_logins / ios_backup / android_backup / ileapp / aleapp")
    if "reverse" in e:
        groups.append("逆向: strings_scan / binwalk / jadx_decompile / apktool_decode / olevba")
    if "media" in e or "stego" in e or "file_stego" in e:
        groups.append("媒体/隐写: exiftool / binwalk / foremost_carve / zsteg_scan / steghide_info / bulk_extractor")
    body = "\n".join(f"- {g}" for g in groups)
    limit = int(os.environ.get("PF_TOOL_MANIFEST_CHARS", str(max_chars)) or max_chars)
    text = (f"# 工具清单（紧凑；完整定义见 {ROOT / 'tools' / 'tool_registry.json'}，不要整份读入）\n"
            f"{body}\n"
            f"- 统一调用：`\"{sys.executable}\" -I \"{ROOT / 'tools' / 'tool_run.py'}\" --tool <id> --arg key=value ...`；"
            f"也可直接用 bash/python，工具不是白名单。\n")
    return text[:max(400, limit)]


def build_solver_prompt(task: Path, qid: str, material_root: str,
                        chain: str | None = None, work_subdir: str | None = None) -> str:
    qpath = task / "questions" / f"{qid}.md"
    hint_path = task / "work" / qid / "HINT.md"
    hint = read_text(hint_path).strip() if hint_path.exists() else ""
    hint_block = f"\n# 人工提示（优先遵守）\n\n{hint}\n" if hint else ""
    shared = task / CASE_MAP_DIR
    qtext = read_text(qpath)[:200] if qpath.exists() else ""
    routing = tool_routing_text({"title": qtext, "questions": [qid]})
    wdir = task / "work" / qid
    if work_subdir:
        wdir = wdir / str(work_subdir)
    wdir_rel = wdir.relative_to(task).as_posix()
    chain_block = (f"\n# 专家链提示\n\n当前注入：`{chain or 'open_ended'}`。"
                   f"这是建议路径，不是工具白名单；若证据形态与本链假设不符，"
                   f"立即按链内退出条款改走 open_ended 或其他链。\n")
    tool_manifest = build_tool_manifest(chain=chain or "")
    return f"""你是 π-forensics 的做题 worker，当前题目：{qid}。

任务目录（你的工作目录，所有产物放这里）：{task}
项目根（工具/配置/技能都在这里，命令必须用绝对路径）：{ROOT}
题目原文（先读）：{qpath}
检材根目录：{material_root or "（未指定，请仅依据题目原文）"}
工作产物目录：{wdir}（不存在就创建）
{chain_block}{artifact_block()}{preflight_block(task)}{hint_block}{tool_manifest}{evidence_gap_block()}
# 全局共享证据层（只读，优先使用）
- 证据索引：{shared / "evidence-index.json"}
- 凭据/配置指针：{shared / "credentials.index"}
- 用户/SID 候选：{shared / "users.json"}
- 跨板块发现：{shared / "global-findings.md"}
- 共享证据缓存：{shared / "cache"}/（需要重复读取的 hive/evtx/log 先查这里，避免重复解压）
你可以读取任务目录下任何只读材料，也可以跨板块查找密码、用户映射和已有发现；不要只看当前题。索引只用于定位，答案证据必须回读原始文件/数据库/日志。
# 工具优先（通用纪律）
- 先查 `{ROOT / 'tools' / 'tool_registry.json'}` 与 `{ROOT / 'config' / 'tool_paths.json'}`；已装的 CLI/Python 库优先，不要自己重写底层算法。
- 禁止重写 VeraCrypt/BitLocker/KDF/数据库引擎/哈希破解等底层算法；只有工具确实不可用才自研，并在 notes 写原因。
- 严禁读取 `_pf_benchmarks`、`_评分答案`、`benchmark*` 等评分/答案文件；评分数据不是检材。
- 共享派生文件放 `work/_shared/<topic>`；先查是否已有提取物，避免重复解压/重复扫描整盘镜像。
- 若同一问题存在多个候选 artifact（多份恢复密钥/备份/时间源/数据库/配置），先列到 `work/<Q>/ARTIFACTS.md`，按题面指定来源选择；不要把“第一个自洽的”当答案。选择口径题（备份/创建时间/管理员密码/登录路径/模型/恢复密钥/版本）必须写该文件，列 `path | type | generation_time | covers_question_period | why_excluded`，再作答。
- 单条命令超过 120 秒必须加 `timeout` 并写进度日志；不要用无输出的长时间爆破。
- 不要用 multiprocessing 起几十个进程做并行爆破/扫描；单进程工具优先，确需并行时子进程 ≤4。
工作纪律：
0. **第一步必须列出检材根目录**（例如 `ls "<检材根目录>"`），确认真实路径后再操作；严禁猜测文件名/路径；不要用 codemode/MCP 工具猜路径，优先 bash + CLI。
1. 只处理 {qid}，不读不写其他题目的 work 目录。
2. 只读、可复现、低频地使用命令；同一命令同一参数最多执行一次；空结果视为负证据，换路径/工具/过滤条件。
3. 证据优先：把关键命令输出、哈希、查询结果保存到 {task / "work" / qid} 下，答案必须能由这些产物复现。
4. 不猜：证据不足时如实标记 insufficient。
5. 严禁修改 answers/、state.md、next.md、commands/、findings/、final-answers/、verification.md——这些由主控写入。
6. 严格按题目要求的答案格式作答；中文题面问地点/地址/房间/名称时，答案保留检材原文语言（通常中文），不要翻译成英文。
7. 单题最多约 8–10 分钟；每条路径最多 2 条命令或 2 分钟，空结果/报错/无进展立即换下一条路径。全部路径失败才标 insufficient。

# 默认工具路由（优先级建议，不是白名单）
{routing}

跨专项咨询（需要其他专项能力或其他题证据时，走异步审批）：
  提交请求：
  "{sys.executable}" -I "{CTL_PATH}" consult-request --task "{task}" --from {qid} --need "具体问题" --files <最小文件列表>
  等待结果：
  "{sys.executable}" -I "{CTL_PATH}" consult-wait --task "{task}" --id <REQ-...> --timeout 300
  - 只传最小文件列表，不要把整段对话/整题上下文传过去；
  - Leader 审批后返回 JSON；结论要用之前先回读原始来源，不能直接当答案证据。

最后必须输出且只输出一个 <RESULT> 块（JSON），格式：
<RESULT>
{{"question": "{qid}", "answer": "答案字符串", "status": "unverified", "level": "L1", "conf": 0.86, "confidence": "high|medium|low", "evidence": [{{"type": "file|command|query", "ref": "{wdir_rel}/...", "raw_ref": "{wdir_rel}/...", "detail": "证据说明"}}], "commands": ["实际执行的关键命令"], "notes": "简述推理链和边界"}}
</RESULT>
`conf` 必须是 0.00–0.99 的数字；无直接证据时 ≤0.60；不要写 verified（verified 只能由独立验证器产生）。"""


def build_block_solver_prompt(task: Path, block: dict, material_root: str,
                              chain: str | None = None) -> str:
    bid = str(block.get("id"))
    qids = [str(q).upper() for q in block.get("questions", [])]
    lines = []
    for q in qids:
        lines.append(f"- {q}：{task / 'questions' / f'{q}.md'}")
    qlist = "\n".join(lines)
    chain_block = (f"\n# 专家链提示\n\n当前注入：`{chain or 'open_ended'}`。"
                   f"这是建议路径，不是工具白名单；若证据形态与本链假设不符，"
                   f"立即按链内退出条款改走 open_ended 或其他链。\n")
    tool_manifest = build_tool_manifest(expert=str(block.get("expert") or ""),
                                        chain=str(chain or block.get("chain") or ""))
    return f"""你是 π-forensics 的板块做题专家，当前板块：{bid}（{block.get('title', '')}）。
本板块题目（必须在同一个会话里全部解决）：
{qlist}

任务目录（你的工作目录）：{task}
项目根（工具/配置/技能都在这里，命令必须用绝对路径）：{ROOT}
检材根目录：{material_root or "（未指定，请仅依据题目原文）"}
板块产物目录：{task / "work" / bid}（每题仍建议写到 {task / "work"}/QX，便于 GUI 按题查看）
{chain_block}{artifact_block()}{preflight_block(task)}{tool_manifest}{evidence_gap_block()}
# 全局共享证据层（只读，优先使用）
- 证据索引：{task / CASE_MAP_DIR / "evidence-index.json"}
- 凭据/配置指针：{task / CASE_MAP_DIR / "credentials.index"}
- 用户/SID 候选：{task / CASE_MAP_DIR / "users.json"}
- 跨板块发现：{task / CASE_MAP_DIR / "global-findings.md"}
- 共享证据缓存：{task / CASE_MAP_DIR / "cache"}/（需要重复读取的 hive/evtx/log 先查这里，避免重复解压）
你可以读取任务目录下任何只读材料，也可以跨板块查找密码、用户映射和已有发现；不要只看本块题目。索引只用于定位，答案证据必须回读原始文件/数据库/日志。

# 工具优先（通用纪律）
- 先查 `{ROOT / 'tools' / 'tool_registry.json'}` 与 `{ROOT / 'config' / 'tool_paths.json'}`；已装的 CLI/Python 库优先，不要自己重写底层算法。
- 禁止重写 VeraCrypt/BitLocker/KDF/数据库引擎/哈希破解等底层算法；只有工具确实不可用才自研，并在 notes 写原因。
- 严禁读取 `_pf_benchmarks`、`_评分答案`、`benchmark*` 等评分/答案文件；评分数据不是检材。
- 共享派生文件放 `work/_shared/<topic>`；先查是否已有提取物，避免重复解压/重复扫描整盘镜像。
- 若同一问题存在多个候选 artifact（多份恢复密钥/备份/时间源/数据库/配置），先列到 `work/<Q>/ARTIFACTS.md`，按题面指定来源选择；不要把“第一个自洽的”当答案。选择口径题（备份/创建时间/管理员密码/登录路径/模型/恢复密钥/版本）必须写该文件，列 `path | type | generation_time | covers_question_period | why_excluded`，再作答。
- 单条命令超过 120 秒必须加 `timeout` 并写进度日志；不要用无输出的长时间爆破。
- 不要用 multiprocessing 起几十个进程做并行爆破/扫描；单进程工具优先，确需并行时子进程 ≤4。

工作纪律：
0. 第一步必须 `ls "<检材根目录>"`，确认真实路径；严禁猜测文件名/路径；不要用 codemode/MCP 工具猜路径，优先 bash + CLI。
   完成轻量证据扫描后，**先写一次 status.json 的 chains**（按 registry hive / 数据库 / pcap / 用户目录等证据链分组），再开始逐题；不要等做完几题才汇报。
1. 这是**一个板块的连续工作**：先整体看一遍所有题目，共享检材探索和工具输出，但**每道题的答案/证据必须独立可复现**，不能把一道题的结论直接复制给另一道题。
2. 只读、可复现、低频；同一命令同一参数最多执行一次；空结果视为负证据，换路径/工具/过滤条件。
3. 每题的关键命令和证据分别落盘；最后按题目分别给出结论。
4. 不猜：证据不足的题目如实标记 insufficient。
5. 严禁修改 answers/、state.md、next.md、commands/、findings/、final-answers/、verification.md——这些由主控写入。
6. 严格按每道题要求的答案格式作答；中文题面问地点/地址/房间/名称时，答案保留检材原文语言（通常中文），不要翻译成英文。
7. **单题预算与快速降级**：普通题 5–8 分钟；单题最多约 8–10 分钟。每条取证路径最多 2 条命令或 2 分钟，空结果/报错/无进展就立即换下一条路径，不要在同一路径反复调参。卡住时先把已得结论写入 results/QX.json（可标 insufficient），继续下一题；全部路径都失败才最终标 insufficient。必须保证整个板块在超时前为每道题输出 `<RESULT>`，不能因为一题拖死整块。
   7.1 **NTFS 底层题（$MFT / $SI / $FILE_NAME / ADS / 文件头）默认先走快速路径**：
   `python -I {ROOT / 'tools' / 'mft_query.py'} --image "<E01>" --path "\\Users\\...\\file.ext" [--ads Zone.Identifier] [--magic]`
   该工具通过 NTFS MFT 索引按路径直接定位记录，通常 10–30 秒完成。它不是白名单：如果它报错、路径不支持或题目要求全盘搜索，可以继续用 dissect/tsk/自写解析器，但要记录为什么降级。
8. **增量落盘（重要）**：每完成一题，立即把该题的 `<RESULT>` JSON（单个对象，不带标签）写入
   `{task / "work" / bid / "results"}/QX.json`（目录不存在先创建），然后再做下一题。这样即使板块超时，主控也能从已落盘的结果恢复，而不是整块归零。最后仍要在回复中输出全部 `<RESULT>` 块。
9. **状态反馈**：每完成 1–2 题更新 `{task / "work" / bid / "status.json"}`：
   `{{"block":"{bid}","done":["Q1"],"pending":["Q2"],"blockers":[],"requests":[],"context_estimate":0,"tool_calls":0,"suggested_action":"continue|split|merge|reassign","chains":[{{"id":"registry-RunMRU","questions":["Q47","Q48"],"evidence":"NTUSER.DAT","state":"open"}}]}}`。
   `chains` 按**证据链**分组（同一 registry hive / 同一数据库 / 同一 pcap / 同一用户目录），不是按题号平均切。若某条证据链太慢或上下文过大，Leader 可据此拆分；不要停下来等，先继续其他题。

# 默认工具路由（优先级建议，不是白名单）
{tool_routing_text(block)}

最后必须为**每一道题**输出一个独立的 <RESULT> 块（不要只输出一个数组，也不要把多题合并成一个块）：
<RESULT>
{{"question": "Q1", "answer": "答案字符串", "status": "unverified", "level": "L1", "conf": 0.86, "confidence": "high|medium|low", "evidence": [{{"type": "file|command|query", "ref": "work/Q1/...", "raw_ref": "work/Q1/...", "detail": "证据说明"}}], "commands": ["实际执行的关键命令"], "notes": "该题推理链和边界"}}
</RESULT>
<RESULT>
{{"question": "Q2", ...}}
</RESULT>
`conf` 必须是 0.00–0.99 的数字；无直接证据时 ≤0.60；不要写 verified。

必须覆盖本板块全部题号：{", ".join(qids)}。"""


def build_verifier_prompt(task: Path, qid: str, cand: dict, material_root: str,
                          adversarial: bool = False) -> str:
    extra = ""
    if adversarial:
        extra = ("\n# 对抗验证模式\n你现在要**尝试推翻**候选答案：假设它是错的，主动寻找反证、替代解释和边界条件。\n"
                 "找不到反证才判 pass；找到反证判 fail；证据互相矛盾判 conflict。\n")
    hint_path = task / "work" / qid / "HINT.md"
    hint = read_text(hint_path).strip() if hint_path.exists() else ""
    hint_block = f"\n# 人工提示（优先遵守）\n\n{hint}\n" if hint else ""
    return f"""你是 π-forensics 的独立验证 worker，验证题目：{qid}。

任务目录：{task}
项目根（工具/配置/技能都在这里，命令必须用绝对路径）：{ROOT}
题目原文（先读）：{task / "questions" / f"{qid}.md"}
检材根目录：{material_root or "（未指定）"}
候选答案：{cand.get("answer", "")}
候选等级：{cand.get("level", "L1")}
候选证据引用：{cand.get("evidence_refs", "")}
{extra}{hint_block}
验证纪律：
1. 不得把候选答案当作搜索条件，不得直接采信候选证据；必须从原始检材重新取证。严禁读取 `_pf_benchmarks`、`_评分答案`、`benchmark*` 等评分/答案文件。
2. 优先用与候选不同的路径/工具/查询复核（多解法探索）。
3. 允许使用同一套只读工具链（`{ROOT / 'tools' / 'disk.py'}`、vol、tshark 等），但必须换用不同文件/查询/数据源；**不要为了“独立”去重新实现 dissect/pytsk3 底层 API，也不要阅读第三方库源码**——用现成 CLI。
4. 单题最多 12 条命令；单条命令必须加 `timeout`，**单条 ≤300 秒**；工具报错先看 expert 技能/`--help`，不要花时间逆向库。
5. 验证是复核，不是重新解题：禁止无界扫描、无界爆破、自研 KDF/容器头解密；这些属于 solve 阶段，验证只做最小复核。
6. 独立性判定：同库不同导出、UI 与其直接 API 属于同一证据链；源码/持久化数据/运行态/独立日志可构成不同证据层。
7. 金额、统计、排行榜、业务状态至少需要两类独立证据（L2）。
8. **三维逐项判定**：
   - hetero：是否用不同工具/不同路径复算过同一结果？
   - cross：是否有 ≥2 个**独立证据单元**支持同一事实？不同文件/数据库/日志算；同一文件内的请求与响应、两条独立流、两个互证字段也算；同一字段重复读取不算。
   - format：答案类型/范围/时间/ID 存在性是否自洽？
   过 3 项才算 verified；只过 2 项最高为未验证（conf 可保留但不得标 verified）；只过 1 项 conf 不得超过 0.79；没有直接证据 conf 不得超过 0.60。
9. 题目问的是实体本身（头名/工具名/路径/账号/时间）时，答案只能是该实体，不得把值、文件名、URL 拼接进去。问“工具名称”时，即使题面格式示例写成 `xxx.zip`，答案也应是工具名（如 `steghide`），不是下载文件名；除非题目明确问“文件名”。中文题面问地点/地址/房间/名称时，答案保留检材原文语言（通常中文），英文翻译判 fail 或 insufficient。
10. 若答案依赖题面未明示的筛选口径（如“重点客户”的年龄/名单定义、“活跃用户”的统计窗口），即使只有一个数据源，也必须 `ambiguous=true` 或 `verdict=insufficient`，不得 pass；口径推断不能当确定事实。
11. `cross` 在同一 artifact 内成立仅限**事实提取**（号码/口令/路径/哈希/计数）。若题目是**选择口径**（哪份备份/哪个数据库/哪个时间/哪个品牌/哪次登录/哪条记录），`cross` 必须来自第二个独立 artifact，或题面明确指定来源；否则 `ambiguous=true` 或 `verdict=insufficient`，不得 pass。
12. 同一问题若有多个 artifact 能支撑不同答案（多个恢复密钥、多个时间源、多个账户），必须列 alternatives 并设 ambiguous:true；无法确定题目指定来源时 verdict=insufficient，禁止 pass。
13. 选择口径题必须输出 `artifact` 对象（type/path/generation_time/matches_question/covers_question_period/alternatives/rejected）；缺对象、matches_question=false、covers_question_period=false 或 alternatives（未解决的竞争项）非空 → ambiguous=true，不得 verified；已排除的候选放 rejected 并写 why_excluded。
14. 先独立复核得到结果，再与候选比较；不要为候选答案构造理由。
15. 输出 <RESULT> 块：
<RESULT>
{{"question": "{qid}", "verdict": "pass|fail|insufficient|conflict", "level": "L0|L1|L2|L3", "candidate_answer": "{cand.get('answer', '')}", "final_answer": "复核后的答案", "verify": {{"hetero": true, "cross": true, "format": true}}, "conf": 0.95, "ambiguous": false, "alternatives": [], "artifact": {{"type": "sql_dump|db_dir|backup_archive|registry|log|metadata|memory|other", "path": "...", "generation_time": "...", "matches_question": true, "covers_question_period": true, "alternatives": [], "rejected": [{{"path": "...", "why_excluded": "..."}}]}}, "evidence": [{{"type": "file|command|query", "ref": "work/{qid}/verify/...", "raw_ref": "work/{qid}/verify/...", "detail": "证据说明"}}], "commands": ["验证命令"], "reason": "结论理由"}}
</RESULT>
JSON 字符串内不要直接放未转义的双引号或原始换行；需要引用 JSON/路径时写成转义字符串（例如 `\\\"` / `\\\\`）。"""


def build_block_verifier_prompt(task: Path, block: dict, material_root: str,
                                candidates: list[dict], adversarial: bool = False) -> str:
    bid = str(block.get("id")).upper()
    lines = []
    for c in candidates:
        q = c["question"]
        lines.append(f"- {q}: 候选=`{c.get('answer', '')}` 等级={c.get('level', 'L1')} "
                     f"证据引用={c.get('evidence_refs', '')} 题目={task / 'questions' / f'{q}.md'}")
    extra = ""
    if adversarial:
        extra = ("\n# 对抗验证模式\n尝试推翻每个候选答案；找不到反证才 pass。\n")
    hint_path = task / "work" / bid / "HINT.md"
    hint = read_text(hint_path).strip() if hint_path.exists() else ""
    hint_block = f"\n# 人工提示（优先遵守）\n\n{hint}\n" if hint else ""
    return f"""你是 π-forensics 的块级独立验证 worker，验证板块：{bid}。

任务目录：{task}
项目根（工具/配置/技能都在这里，命令必须用绝对路径）：{ROOT}
检材根目录：{material_root or "（未指定）"}
{extra}{hint_block}
本板块候选答案（必须逐题验证，不得合并答案）：
{chr(10).join(lines)}

验证纪律：
1. 先读本板块所有题目；同一板块共享检材探索/提取结果，但每道题必须从原始证据独立复核。
2. 不得把候选答案当搜索条件，不得直接采信候选证据；必须回读原始文件/数据库/日志。严禁读取 `_pf_benchmarks`、`_评分答案`、`benchmark*` 等评分/答案文件。
3. 单题最多 12 条命令；单条命令必须加 `timeout`，**单条 ≤300 秒**；整个板块优先复用同一批证据提取，禁止每题重复扫描整盘镜像。
4. 验证是复核，不是重新解题：禁止无界扫描、无界爆破、自研 KDF/容器头解密；这些属于 solve 阶段。
4. 每道题输出一个独立 <RESULT> 块（不要输出数组，不要把多题合并成一个块）：
<RESULT>
{{"question": "{candidates[0]['question'] if candidates else 'Q1'}", "verdict": "pass|fail|insufficient|conflict", "level": "L0|L1|L2|L3", "candidate_answer": "候选", "final_answer": "复核答案", "verify": {{"hetero": true, "cross": true, "format": true}}, "conf": 0.95, "ambiguous": false, "alternatives": [], "artifact": {{"type": "sql_dump|db_dir|backup_archive|registry|log|metadata|memory|other", "path": "...", "generation_time": "...", "matches_question": true, "covers_question_period": true, "alternatives": [], "rejected": [{{"path": "...", "why_excluded": "..."}}]}}, "evidence": [{{"type": "file|command|query", "ref": "work/{bid}/verify/...", "raw_ref": "work/{bid}/verify/...", "detail": "证据说明"}}], "commands": ["验证命令"], "reason": "理由"}}
</RESULT>
三维判定规则：过 3 项才算 verified；2 项最高未验证；只过 1 项 conf≤0.79；无直接证据 conf≤0.60。
cross 指 ≥2 个独立证据单元，不要求不同文件：同一 pcap 的请求/响应、两条独立流、两个互证字段可算；同一字段重复读取不算。
题目问实体本身（头名/工具名/路径/账号/时间）时，答案只能是该实体，不得拼接值/文件名/URL。问“工具名称”时，即使格式示例是 `xxx.zip`，也答工具名而不是下载文件名。中文题面问地点/地址/房间/名称时，答案保留原文语言，英文翻译判 fail/insufficient。
若答案依赖题面未明示的筛选口径（“重点客户”的年龄/名单定义、“活跃用户”的统计窗口等），即使只有一个数据源，也必须 ambiguous=true 或 verdict=insufficient，不得 pass。
cross 在同一 artifact 内成立仅限事实提取（号码/口令/路径/哈希/计数）；选择口径题（哪份备份/哪个库/哪个时间/哪个品牌/哪次登录）必须靠第二个独立 artifact 或题面明确指定来源，否则 ambiguous 或 insufficient。
选择口径题必须输出 artifact 对象（type/path/generation_time/matches_question/covers_question_period/alternatives/rejected）：缺对象、matches_question=false、covers_question_period=false 或 alternatives（未解决竞争项）非空 → ambiguous=true，不得 verified；已排除项放 rejected。
同一问题多个 artifact 能支撑不同答案时必须 ambiguous:true 并列 alternatives；无法确定题目指定来源时 verdict=insufficient。
必须覆盖本板块全部待验证题：{', '.join(c['question'] for c in candidates)}。
JSON 字符串内不要直接放未转义的双引号或原始换行；需要引用 JSON/路径时写成转义字符串（例如 `\\\"` / `\\\\`）。"""


# ---------------------------------------------------------------------------
# 状态提交
# ---------------------------------------------------------------------------

def next_seq(text: str, prefix: str) -> int:
    nums = [int(m) for m in re.findall(rf"{re.escape(prefix)}(\d{{3,}})", text)]
    return (max(nums) + 1) if nums else 1


def append_commands(task: Path, qid: str, commands: list, actor: str, raw_log: Path) -> None:
    p = task / "commands" / f"{qid}.md"
    text = read_text(p) if p.exists() else ""
    seq = next_seq(text, f"CMD-{qid}-")
    blocks = []
    for c in commands or []:
        if isinstance(c, dict):
            cmd = c.get("command") or c.get("cmd") or json.dumps(c, ensure_ascii=False)
            out = c.get("output") or c.get("result") or ""
        else:
            cmd = str(c)
            out = ""
        blocks.append(
            f"## CMD-{qid}-{seq:03d} | {actor} | {now_iso()}\n\n"
            f"```bash\n{cmd}\n```\n" + (f"\n关键输出：\n```\n{out}\n```\n" if out else "")
        )
        seq += 1
    blocks.append(f"原始事件流：`{raw_log}`\n")
    append_text(p, "\n".join(blocks))


def append_findings(task: Path, qid: str, evidence: list, answer: str, actor: str) -> list[str]:
    p = task / "findings" / f"{qid}.md"
    text = read_text(p) if p.exists() else ""
    seq = next_seq(text, f"FINDING-{qid}-")
    refs = []
    blocks = []
    for e in evidence or []:
        if isinstance(e, str):
            detail, ref, etype = e, "", "note"
        else:
            detail = e.get("detail") or json.dumps(e, ensure_ascii=False)
            ref = e.get("ref") or ""
            etype = e.get("type") or "note"
        fid = f"FINDING-{qid}-{seq:03d}"
        refs.append(fid)
        blocks.append(
            f"## {fid} | {actor} | {now_iso()}\n\n"
            f"- 类型：{etype}\n"
            f"- 结论：{detail}\n"
            + (f"- 来源：`{ref}`\n" if ref else "")
        )
        seq += 1
    if answer:
        blocks.append(f"答案快照：`{answer}`\n")
    append_text(p, "\n".join(blocks))
    return refs


def answer_options(question_text: str) -> dict[str, str]:
    """从题干中提取选项字母 -> 选项文本。"""
    out = {}
    for m in re.finditer(r"(?m)^\s*([A-Z])[\.、:：\)]\s*(.+?)\s*$", question_text):
        out[m.group(1).upper()] = m.group(2).strip()
    return out


def extract_format_hint(qtext: str) -> str:
    """从完整题目原文中取“答案格式”提示；题目与格式不拆开，避免丢掉上下文语义。"""
    text = str(qtext or "")
    for pat in (
        r"【\s*答案格式\s*[:：]\s*([^】]+)】",
        r"（\s*答案格式\s*[:：]\s*([^）]+)）",
        r"\(\s*答案格式\s*[:：]\s*([^)]+)\)",
    ):
        m = re.search(pat, text, flags=re.S)
        if m:
            return m.group(1).strip()
    return ""


def apply_format_rules(answer: str, qtext: str, hint: str) -> tuple[str, str]:
    """只做格式归一化；规则来自完整题面/格式提示，不改语义。

    注意：格式示例本身可能携带提示（如“纯数字”“全大写”“无 0x”“引号内原文”），
    因此不对题目与格式做拆分，始终把完整 qtext 一起传入。
    """
    raw = str(answer or "").strip()
    if not raw:
        return raw, ""
    if raw.strip().casefold() in ("insufficient", "unknown", "none", "n/a", "na",
                                  "未作答", "证据不足", "无法确定"):
        return raw, ""
    s = raw.strip().strip("`").strip()
    notes = []
    h = f"{hint}\n{qtext}"

    if "引号内原文" in h or "引号内" in h:
        t = s.strip().strip('"').strip("'").strip("“”‘’")
        if t != s:
            notes.append("strip-quotes")
            s = t
    if "纯数字" in hint:
        t = re.sub(r"\D", "", s)
        if t and t != s:
            notes.append("digits-only")
            s = t
    if "无空格" in h:
        t = re.sub(r"\s+", "", s)
        if t and t != s:
            notes.append("no-space")
            s = t
    if re.search(r"无\s*0x", h, flags=re.I):
        t = re.sub(r"0x", "", s, flags=re.I)
        if t != s:
            notes.append("strip-0x")
            s = t
    # 是否题：答案只能是“是/否”，后面的解释不能带进答案字段。
    if "是否" in qtext and re.match(r"^(是|否)(?:[，,。；;：:\s]|$)", s):
        t = s[0]
        if t != s:
            notes.append("yes-no-first-char")
            s = t
    # “大小写需完全一致”不是大小写转换指令，必须跳过。
    if "大小写" not in h:
        if ("字母全部大写" in h) or ("全大写" in h) or (hint.strip() == "大写"):
            t = s.upper()
            if t != s:
                notes.append("upper")
                s = t
        elif ("英文小写" in h) or ("全小写" in h) or (hint.strip() == "小写"):
            t = s.lower()
            if t != s:
                notes.append("lower")
                s = t
    if any(x in h for x in ("取后6位", "取后六位", "末尾六位", "后6位", "后六位")):
        t = s[-6:]
        if t != s:
            notes.append("last-6")
            s = t
    # 版本号格式：题面示例是 4.25.0 / 1.00.1 这类 2–3 段数字时，
    # 只保留同样段数，避免把 uname -r 的完整补丁串当成答案。
    parts = hint.strip().split(".")
    if 2 <= len(parts) <= 3 and all(p.isdigit() for p in parts):
        want = len(parts)
        # 纯数字点分版本：段数超出就截断。
        m = re.fullmatch(r"(\d+(?:\.\d+){1,3})", s.strip())
        if m:
            segs = m.group(1).split(".")
            if len(segs) > want:
                t = ".".join(segs[:want])
                notes.append("version-trim")
                s = t
        else:
            # 带后缀的版本串（如 3.10.0-1160.119.1.el7.x86_64）：
            # 只截取开头的数字点分前缀，保留语义上的主版本；后缀（-1160...）丢弃。
            m = re.match(r"(\d+(?:\.\d+){1,3})(.*)$", s.strip())
            if m:
                segs = m.group(1).split(".")
                suffix = m.group(2)
                if len(segs) > want or (len(segs) == want and suffix):
                    t = ".".join(segs[:want])
                    notes.append("version-prefix-trim")
                    s = t
    if notes:
        return s, "format:" + ",".join(notes) + f": {raw} -> {s}"
    return raw, ""


def artifact_required(qtext: str) -> bool:
    """选择口径题：答案取决于“选哪个 artifact”，必须显式列出候选与排除理由。"""
    t = str(qtext or "").casefold()
    if any(k in t for k in ("备份", "恢复密钥", "创建时间", "接入商", "品牌",
                            "哪份", "哪个库", "哪次", "模型")):
        return True
    if "登录" in t and any(k in t for k in ("路径", "目录", "后台")):
        return True
    if any(k in t for k in ("后台", "管理员", "数据库")) and "密码" in t:
        return True
    return False


def answer_semantic_flags(task: Path, qid: str, answer: str) -> list[str]:
    """通用实体类型/问法检查：只标 ambiguous，不直接改答案。"""
    qtext = read_text(task / "questions" / f"{qid}.md") if (task / "questions" / f"{qid}.md").exists() else ""
    a = str(answer or "").strip()
    flags: list[str] = []
    if not a or a.casefold() in ("insufficient", "unknown", "证据不足", "未作答", "n/a"):
        return flags
    # “哪条 HTTP 头”应回答头名，不是“头名-值”或 JSON 值。
    if "头" in qtext and any(k in qtext for k in ("哪条", "哪个", "什么")):
        if "{" in a or "=" in a or a.count("-") >= 3:
            flags.append("asked-header-name-but-answer-looks-like-header-value")
    # “工具名称”不应回答下载文件名/压缩包名；题面格式示例是文件名也不能改变问法。
    if "工具" in qtext and "名称" in qtext and re.search(r"\.(zip|rar|7z|exe|tar|gz)$", a, re.I):
        flags.append("asked-tool-name-but-answer-looks-like-filename")
    # “后6位/末尾六位”必须正好 6 位（数字或字母数字）。
    if any(k in qtext for k in ("后6位", "后六位", "末尾六位")):
        if len(re.sub(r"[^0-9A-Za-z]", "", a)) != 6:
            flags.append("asked-last-6-but-answer-length-mismatch")
    # 中文题面问地点/地址/房间，答案却是整句英文：多半是模型翻译，不是检材原文。
    if (re.search(r"[\u4e00-\u9fff]", qtext)
            and any(k in qtext for k in ("地点", "地址", "房间", "室", "在哪", "哪里", "接头"))
            and re.search(r"[A-Za-z]{2,}", a)
            and not re.search(r"[\u4e00-\u9fff]", a)):
        flags.append("asked-chinese-location-but-answer-is-english")
    if artifact_required(qtext) and not (task / "work" / qid / "ARTIFACTS.md").exists():
        flags.append("missing-artifacts-manifest")
    return flags


def normalize_answer(task: Path, qid: str, answer: str) -> tuple[str, str]:
    """独立答案格式层：只做格式归一化，不改变语义、不清空证据。"""
    raw = str(answer or "").strip()
    if not raw:
        return raw, ""
    qpath = task / "questions" / f"{qid}.md"
    qtext = read_text(qpath) if qpath.exists() else ""
    hint = extract_format_hint(qtext)
    options = answer_options(qtext)
    is_single = "单选题" in qtext
    is_multi = "多选题" in qtext
    cleaned = raw.strip().strip("`").strip()
    cleaned = re.sub(r"^(?:答案|answer)\s*[:：]\s*", "", cleaned, flags=re.I).strip()
    if (is_single or is_multi) and options:
        letters = "".join(dict.fromkeys(re.findall(r"[A-Z]", cleaned.upper())))
        valid = "".join(x for x in letters if x in options)
        # 单题答案带解释：只保留开头的选项字母（如 "A. 2026-..." -> "A"）。
        m = re.match(r"^\s*([A-Z])(?:[\.、:：\)）]|\s|$)", cleaned.upper())
        if is_single and m and m.group(1) in options:
            return m.group(1), f"single-choice: {raw} -> {m.group(1)}"
        if is_single:
            # 有些 worker 直接输出选项原文（如 "png"），映射回字母。
            exact = cleaned.casefold().strip()
            for letter, text in options.items():
                if exact == str(text).casefold().strip():
                    return letter, f"single-choice-text: {raw} -> {letter}"
        if is_multi and valid:
            canonical = "".join(x for x in options if x in valid)
            if canonical != raw:
                return canonical, f"multi-choice: {raw} -> {canonical}"
    # 填空题：按完整题面/格式提示做格式归一化（不改变语义）。
    if not (is_single or is_multi):
        normalized, note = apply_format_rules(cleaned, qtext, hint)
        if note:
            return normalized, note
    # 填空题只做轻量清理，不改写数值/日期语义。
    if cleaned != raw and (is_single or is_multi):
        return cleaned, f"trim: {raw} -> {cleaned}"
    return raw, ""


def normalize_answer_file(task: Path, qid: str, apply: bool = False) -> dict:
    p = task / "answers" / f"{qid}.md"
    fm, body = read_fm(p)
    old = str(fm.get("answer", ""))
    new, note = normalize_answer(task, qid, old)
    if apply and new != old:
        if old:
            fm["raw_answer"] = old
        fm["answer"] = new
        fm["format_normalized"] = "yes"
        fm["format_note"] = note
        fm["updated_at"] = now_iso()
        write_fm(p, fm, body)
    return {"question": qid, "old": old, "new": new, "changed": new != old, "note": note}


def cmd_normalize_answer(args) -> None:
    task = ensure_task(args.task)
    qids = [args.question.upper()] if getattr(args, "question", None) else all_qids(task)
    out = [normalize_answer_file(task, q, bool(getattr(args, "apply", False))) for q in qids]
    print(json.dumps(out if len(out) != 1 else out[0], ensure_ascii=False, indent=2))


def commit_answer(task: Path, qid: str, res: dict, raw_log: Path, elapsed: float, st: dict,
                  expert: str | None = None) -> None:
    with LOCK:
        raw_answer = str(res.get("answer", "")).strip()
        answer, format_note = normalize_answer(task, qid, raw_answer)
        claimed_verified = str(res.get("status", "")).lower() in ("verified", "已验证")
        status = STATUS_MAP.get(str(res.get("status", "unverified")).lower(), "未验证")
        # D5：做题 worker 不能自证；verified 只能由 commit_verify 产生。
        if status == "已验证":
            status = "未验证"
        if not answer and status not in ("证据不足", "无解答"):
            status = "证据不足"
        level = str(res.get("level") or "L1")
        fm, _ = read_fm(task / "answers" / f"{qid}.md")
        old_status = str(fm.get("status", "未作答"))
        cmds = res.get("commands") or []
        cmd_sha = pf.sha256_text("\n".join(str(c) for c in cmds))
        ev_raw = res.get("evidence") or []
        ev = pf.normalize_evidence(ev_raw, task, qid, cmd_sha)
        conf = pf.conf_value(res, default=0.60)
        gate = pf.evidence_gate(ev, conf)
        conf = gate["conf_capped"]
        solve_flags = answer_semantic_flags(task, qid, answer)
        if solve_flags:
            conf = min(float(conf), 0.79)
            if status not in ("证据不足", "无解答"):
                status = "未验证"
        append_commands(task, qid, cmds, "solver", raw_log)
        refs = append_findings(task, qid, ev_raw, answer, "solver")
        for eid, e in zip(refs, ev):
            pf.append_evidence(task, {**e, "eid": eid, "conf": conf, "actor": "solver"})
        fm.update({
            "question": qid,
            "answer": answer,
            "status": status,
            "level": level,
            "confidence": str(res.get("confidence") or ""),
            "conf": f"{conf:.2f}",
            "confidence_label": pf.conf_label(conf),
            "evidence_refs": ",".join(refs),
            "evidence_count": str(len(ev)),
            "evidence_gate": gate["gate"],
            "cmd_sha256": cmd_sha,
            "raw_refs": ",".join(str(e.get("raw_ref", "")) for e in ev),
            "expert": expert or "",
            "chain": str(res.get("_chain") or ""),
            "model": str(res.get("_model") or ""),
            "prompt_sha256": str(res.get("_prompt_sha256") or ""),
            "updated_at": now_iso(),
            "elapsed_sec": f"{elapsed:.1f}",
            "solve_semantic_flags": json.dumps(solve_flags, ensure_ascii=False)[:500],
        })
        if claimed_verified:
            fm["solver_claimed_verified"] = "yes"
        # 新一次 solve 会改变答案/证据版本：旧验证结论必须失效，不能沿用。
        had_verdict = bool(fm.get("verifier_verdict") or fm.get("verified_at"))
        for key in ("verifier_verdict", "verified_at", "verify_hetero", "verify_cross",
                    "verify_format", "verify_passed", "low_conf", "multi_solution",
                    "multi_answer", "multi_conf", "multi_at", "multi_expert", "multi_chain", "multi_tag"):
            fm.pop(key, None)
        if had_verdict:
            fm["verification_invalidated_at"] = now_iso()
        if format_note:
            fm["raw_answer"] = raw_answer
            fm["format_normalized"] = "yes"
            fm["format_note"] = format_note
        body = "## 解题笔记\n\n" + (str(res.get("notes") or "（无）")) + "\n"
        write_fm(task / "answers" / f"{qid}.md", fm, body)
        pf.append_answer(task, {
            "qid": qid, "ans": answer, "conf": conf, "confidence_label": pf.conf_label(conf),
            "evidence": refs, "evidence_count": len(ev), "evidence_gate": gate["gate"],
            "method": f"expert:{expert}" if expert else "solver", "verify": None,
            "chain": str(res.get("_chain") or ""),
            "model": str(res.get("_model") or ""),
            "prompt_sha256": str(res.get("_prompt_sha256") or ""),
            "attempt": int(fm.get("attempt", 0) or 0) or None, "round": 1,
            "status": status, "actor": "solver", "cmd_sha256": cmd_sha,
        })
        pf.trace_event(task, qid, "solver", "commit_answer", old_status, status,
                       reason=str(res.get("notes") or "")[:300],
                       io_hash=pf.sha256_file(raw_log) if Path(raw_log).exists() else "")
        st["qstatus"][qid] = status
        print(f"[solve] {qid} -> {status} | {level} | conf={conf:.2f} | "
              f"证据={len(ev)}({gate['gate']}) | 答案={answer[:60]!r} ({elapsed:.1f}s)")


def commit_error(task: Path, qid: str, err: str) -> None:
    with LOCK:
        append_text(task / "errors.md",
                    f"## ERROR-{qid}-{now_stamp()}\n\n- 时间：{now_iso()}\n- 题目：{qid}\n- 错误：{err}\n")


def solve_one(task: Path, qid: str, material_root: str, args, attempt: int = 1,
              expert: str | None = None, chain: str | None = None,
              work_subdir: str | None = None) -> tuple[dict, Path, float]:
    t0 = time.time()
    prompt = build_solver_prompt(task, qid, material_root, chain=chain,
                                 work_subdir=work_subdir)
    skills = [SOLVE_SKILL]
    ep = expert_skill(expert)
    if ep:
        skills.append(ep)
    cp = chain_skill(chain)
    if cp:
        skills.append(cp)
    sid = f"{qid}-solve-a{attempt}" + (f"-{Path(work_subdir).name}" if work_subdir else "")
    text, log = run_pi(task, prompt, skills, args, f"solve-{qid}-a{attempt}", session_id=sid,
                       tools="read,bash,write,grep,find,ls")
    res = parse_result(text)
    if not res:
        raise RuntimeError(f"{qid} 结果无法解析为 JSON；原始文本尾部：{text[-400:]}")
    res["_prompt_sha256"] = pf.sha256_text(prompt)
    res["_chain"] = chain or ""
    res["_model"] = str(getattr(args, "model", "") or "")
    return res, log, time.time() - t0


def solve_block(task: Path, block: dict, material_root: str, args, attempt: int = 1,
                chain: str | None = None) -> tuple[list[dict], Path, float]:
    t0 = time.time()
    bid = str(block.get("id")).upper()
    prompt = build_block_solver_prompt(task, block, material_root, chain=chain)
    skills = [SOLVE_SKILL]
    ep = expert_skill(block.get("expert"))
    if ep:
        skills.append(ep)
    cp = chain_skill(chain)
    if cp:
        skills.append(cp)
    sid = f"{bid}-solve-a{attempt}"
    text, log = run_pi(task, prompt, skills, args, f"solve-{bid}-a{attempt}", session_id=sid,
                       tools="read,bash,write,grep,find,ls")
    results = parse_results(text)
    if not results:
        raise RuntimeError(f"板块 {bid} 未解析到任何 <RESULT>；原始文本尾部：{text[-500:]}")
    psha = pf.sha256_text(prompt)
    for r in results:
        r["_prompt_sha256"] = psha
        r["_chain"] = chain or ""
        r["_model"] = str(getattr(args, "model", "") or "")
    return results, log, time.time() - t0


def max_block_attempt(task: Path, bid: str) -> int:
    nums = []
    for p in jobs_dir(task).glob(f"solve-block-{bid}-a*.json"):
        m = re.search(r"-a(\d+)-", p.name)
        if m:
            nums.append(int(m.group(1)))
    d = task / "sessions"
    if d.exists():
        for p in d.glob(f"*_{bid}-solve-a*.jsonl"):
            m = re.search(r"-a(\d+)\.jsonl$", p.name)
            if m:
                nums.append(int(m.group(1)))
    return max(nums, default=0)


def iso_age_seconds(value: str | None) -> float:
    if not value:
        return 0.0
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            now = datetime.now()
        else:
            now = datetime.now(dt.tzinfo)
        return max(0.0, (now - dt).total_seconds())
    except Exception:
        return 0.0


def answer_signature(task: Path, qid: str) -> str:
    fm, _ = read_fm(task / "answers" / f"{qid}.md")
    payload = {k: str(fm.get(k, "")) for k in ("answer", "status", "level", "evidence_refs")}
    return hashlib.sha1(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def verify_one(task: Path, qid: str, material_root: str, args, attempt: int = 1,
               adversarial: bool = False) -> tuple[dict, Path, float]:
    af, _ = read_fm(task / "answers" / f"{qid}.md")
    t0 = time.time()
    prompt = build_verifier_prompt(task, qid, af, material_root, adversarial)
    sid = f"{qid}-verify-a{attempt}"
    text, log = run_pi(task, prompt, [VERIFY_SKILL], args, f"verify-{qid}-a{attempt}", session_id=sid,
                       tools="read,bash,write,grep,find,ls")
    res = parse_result(text)
    if not res:
        raise RuntimeError(f"{qid} 验证结果无法解析；原始文本尾部：{text[-400:]}")
    res["_prompt_sha256"] = pf.sha256_text(prompt)
    res["_model"] = str(getattr(args, "model", "") or "")
    return res, log, time.time() - t0


def verify_block(task: Path, block: dict, material_root: str, args,
                 candidates: list[dict], attempt: int = 1,
                 adversarial: bool = False) -> tuple[list[dict], Path, float]:
    bid = str(block.get("id")).upper()
    t0 = time.time()
    prompt = build_block_verifier_prompt(task, block, material_root, candidates, adversarial)
    text, log = run_pi(task, prompt, [VERIFY_SKILL], args, f"verify-block-{bid}-a{attempt}",
                       session_id=f"{bid}-verify-a{attempt}",
                       tools="read,bash,write,grep,find,ls")
    results = parse_results(text)
    if not results:
        raise RuntimeError(f"块 {bid} 验证结果无法解析；原始文本尾部：{text[-500:]}")
    psha = pf.sha256_text(prompt)
    for r in results:
        r["_prompt_sha256"] = psha
        r["_model"] = str(getattr(args, "model", "") or "")
    return results, log, time.time() - t0


# ---------------------------------------------------------------------------
# 运行阶段
# ---------------------------------------------------------------------------

def partial_missing(task: Path, blocks: list[dict]) -> list[str]:
    """找出“板块作业 done 但结果 partial”的缺题，供单题自动补派。"""
    ids = {str(b.get("id")).upper() for b in blocks}
    latest: dict[str, dict] = {}
    for p in jobs_dir(task).glob("solve-block-*.json"):
        d = read_json(p)
        bid = str(d.get("block") or "").upper()
        if bid not in ids:
            continue
        try:
            attempt = int(d.get("attempt") or 0)
        except Exception:
            attempt = 0
        if bid not in latest or attempt >= int(latest[bid].get("attempt") or 0):
            latest[bid] = d
    missing = []
    for bid, d in latest.items():
        if d.get("status") != "done":
            continue
        res = d.get("result") or {}
        if not res.get("partial"):
            continue
        for q in res.get("missing") or []:
            q = str(q).upper()
            fm, _ = read_fm(task / "answers" / f"{q}.md")
            if fm.get("status", "未作答") == "未作答":
                missing.append(q)
    return list(dict.fromkeys(missing))


def mark_exhausted_blocks(task: Path, blocks: list[dict], min_attempts: int = 2) -> list[str]:
    """整块连续失败达到上限后，把仍未作答的题标成证据不足，避免无限重跑。"""
    marked = []
    st = load_state(task)
    for b in blocks:
        bid = str(b.get("id")).upper()
        if max_block_attempt(task, bid) < min_attempts:
            continue
        for q in b.get("questions", []):
            fm, _ = read_fm(task / "answers" / f"{q}.md")
            if fm.get("status", "未作答") != "未作答":
                continue
            res = {"question": q, "answer": "", "status": "insufficient", "level": "L0",
                   "confidence": "low", "notes": f"板块 {bid} 连续 {min_attempts} 次失败，标记证据不足，等待人工复核"}
            src = latest_block_log(task, bid) or (task / "logs" / f"exhausted-{bid}.jsonl")
            commit_answer(task, q, res, src, 0.0, st, expert=b.get("expert"))
            marked.append(q)
    if marked:
        st["fm"]["phase"] = "solve"
        save_state(task, st)
        print(f"[run-blocks] 连续失败板块标记证据不足：{marked}", flush=True)
    return marked


def auto_approve_consults(task: Path, timeout: int = 300) -> None:
    """run-blocks 收尾：批准 pending 咨询并等待结果，避免 Q48 这类请求永远挂着。"""
    approved = []
    for req in consult_items(task):
        if req.get("status") != "pending":
            continue
        ns = argparse.Namespace(task=str(task), id=req.get("id"), by="run-blocks")
        try:
            cmd_consult_approve(ns)
            approved.append(req.get("id"))
        except Exception as e:
            print(f"[run-blocks] consult {req.get('id')} 批准失败：{e}", flush=True)
    if not approved:
        return
    deadline = time.time() + timeout
    while time.time() < deadline:
        states = [read_json(consult_dir(task) / f"{cid}.json").get("status")
                  for cid in approved]
        if all(s in ("done", "failed", "rejected") for s in states):
            break
        time.sleep(2)
    print(f"[run-blocks] consult 处理完成：{approved}", flush=True)


VERIFY_STATUSES = ("未验证", "猜测", "证据不足", "验证失败", "存在冲突")


def _task_model_args(args) -> list[str]:
    flags = []
    if getattr(args, "model_mode", None):
        flags += ["--model-mode", args.model_mode]
    if getattr(args, "provider", None):
        flags += ["--provider", args.provider]
    if getattr(args, "model", None):
        flags += ["--model", args.model]
    if getattr(args, "pi_bin", None):
        flags += ["--pi-bin", args.pi_bin]
    return flags


def _dispatch_job(task: Path, argv: list[str]) -> tuple[str, str]:
    cmd = [sys.executable, "-I", str(CTL_PATH), "dispatch", "--task", str(task)] + argv
    proc = subprocess.run(cmd, cwd=str(task), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)
    for line in reversed((proc.stdout or "").splitlines()):
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if obj.get("job"):
            return str(obj["job"]), ""
        if obj.get("status") in ("refused", "error"):
            return "", str(obj.get("reason") or obj.get("status"))
    return "", (proc.stderr or proc.stdout or "dispatch failed")[-300:]


def _eligible_verify(task: Path, qid: str) -> bool:
    fm, _ = read_fm(task / "answers" / f"{qid}.md")
    return (fm.get("status", "未作答") in VERIFY_STATUSES and
            (bool(fm.get("answer")) or fm.get("status") == "证据不足"))


def question_meta(task: Path, qid: str) -> dict:
    fm, _ = read_fm(task / "questions" / f"{qid}.md")
    try:
        score = float(fm.get("score", 1) or 1)
    except Exception:
        score = 1.0
    deps = str(fm.get("deps", "") or "")
    dep_list = [x.strip() for x in re.split(r"[,，;；\s]+", deps) if x.strip()]
    return {"score": score, "deps": dep_list}


def block_verify_priority(task: Path, block: dict) -> float:
    vals = []
    for q in block.get("questions", []):
        q = str(q).upper()
        af, _ = read_fm(task / "answers" / f"{q}.md")
        conf = pf.conf_value(af, default=0.60)
        meta = question_meta(task, q)
        vals.append(pf.verify_priority(meta["score"], conf, len(meta["deps"])))
    return max(vals) if vals else 0.0


def _enqueue_verify(task: Path, block: dict, queue: list[dict], queued: set[str],
                    chunk: int = 0) -> None:
    bid = str(block.get("id")).upper()
    candidates = block_verify_candidates(task, block)
    if not candidates:
        return
    prio = block_verify_priority(task, block)
    if chunk and len(candidates) > chunk:
        for i in range(0, len(candidates), chunk):
            subset = candidates[i:i + chunk]
            vid = f"{bid}-V{i // chunk + 1}"
            if vid in queued:
                continue
            queue.append({"kind": "verify_block", "bid": bid, "vid": vid,
                          "questions": [c["question"] for c in subset], "tries": 0,
                          "priority": prio})
            queued.add(vid)
        return
    if bid in queued:
        return
    queue.append({"kind": "verify_block", "bid": bid, "tries": 0, "priority": prio})
    queued.add(bid)


def block_io_class(block: dict) -> str:
    """粗略的 I/O 分类，用于限制同一镜像上的重扫描并发。"""
    explicit = str(block.get("io_class") or "").strip().lower()
    if explicit in ("heavy", "medium", "light"):
        return explicit
    key = block_image_key(block)
    if key in ("JC01", "JC02", "JC12", "JC13", "JC14"):
        return "heavy"
    if key in ("JC03", "JC04", "JC05"):
        return "medium"
    expert = str(block.get("expert") or "").lower()
    text = f"{block.get('title', '')} {' '.join(str(q) for q in block.get('questions', []))}".lower()
    heavy_words = (
        "mft", "ntfs", "文件系统", "recycle", "回收站", "prefetch", "usn",
        "evtx", "事件日志", "安全事件", "defender", "pcap", "封包", "network",
        "内存", "memory", "全盘", "镜像", "disk", "carve",
    )
    medium_words = (
        "注册表", "registry", "hive", "ntuser", "runmru", "userassist",
        "recentdocs", "browser", "浏览器", "sqlite", "数据库", "whatsapp",
        "手机", "备份", "日志", "linux", "树莓派",
    )
    if expert in ("network", "memory") or any(w in text for w in heavy_words):
        return "heavy"
    if expert in ("windows", "linux", "mobile", "media") or any(w in text for w in medium_words):
        return "medium"
    return "light"


def block_image_key(block: dict) -> str:
    """从板块标题识别所属检材，用于每镜像 I/O 限额；识别不了就返回 *。"""
    text = str(block.get("title") or "")
    m = re.search(r"检材\s*0?(\d{1,2})", text)
    if m:
        return f"JC{int(m.group(1)):02d}"
    # 校赛/通用标题 → 检材编号（没有显式“检材NN”时按关键词映射）
    keyword_map = (
        ("windows", "JC01"), ("win-", "JC01"),
        ("linux", "JC02"),
        ("u盘", "JC03"), ("移动存储", "JC03"),
        ("手机备份", "JC05"), ("备份-", "JC05"),
        ("手机", "JC04"), ("android", "JC04"), ("mobile", "JC04"),
        ("木马通信", "JC06"), ("木马流量", "JC06"),
        ("网站入侵", "JC07"), ("入侵流量", "JC07"),
        ("样本a", "JC08"), ("样本b", "JC09"),
        ("访问日志", "JC10"), ("资金流水", "JC11"),
        ("web系统盘", "JC12"), ("web服务器", "JC12"),
        ("业务平台", "JC14"),
    )
    low = text.casefold()
    for kw, name in keyword_map:
        if kw in low:
            return name
    patterns = (
        ("COM-01", r"com[\s_-]*0?1"),
        ("FC-01", r"fc[\s_-]*0?1"),
        ("WKH-02", r"wkh[\s_-]*0?2"),
        ("WKH-03", r"wkh[\s_-]*0?3"),
        ("VTM-1", r"vtm[\s_-]*1"),
        ("VTM-2", r"vtm[\s_-]*2"),
    )
    for name, pat in patterns:
        if re.search(pat, text, re.I):
            return name
    # CT-1620 的板块编号兜底：B4-C5 这类子块标题里没有检材名。
    prefix_map = {
        "B1": "VTM", "B2": "FC-01", "B3": "COM-01", "B4": "COM-01", "B5": "COM-01",
        "B6": "WKH-02", "B7": "WKH-03", "B8": "WKH-03", "B9": "WKH-03",
    }
    base = str(block.get("id") or "").upper().split("-")[0]
    if base in prefix_map:
        return prefix_map[base]
    return "*"


def block_progress_sig(task: Path, bid: str) -> tuple:
    """板块进度信号：结果文件数量/最新 mtime/status 中 done 数量。"""
    results = task / "work" / bid / "results"
    files = list(results.glob("Q*.json")) if results.exists() else []
    mtimes = []
    for p in files:
        try:
            mtimes.append(p.stat().st_mtime_ns)
        except OSError:
            pass
    status = block_status(task, bid)
    done = status.get("done") if isinstance(status.get("done"), list) else []
    return (len(files), max(mtimes) if mtimes else 0, len(done))


def split_depth(bid: str) -> int:
    b = str(bid).upper()
    return b.count("-C") + b.count("-F")


def maybe_auto_split(task: Path, bid: str, max_depth: int, group_size: int = 3,
                     max_groups: int = 4) -> bool:
    """controller 主动拆分：优先按 chains；chains 不足时按题号小组兜底。"""
    if split_depth(bid) >= max_depth:
        return False
    block = get_block(task, bid)
    if not block:
        return False
    # 原子块：同一加密卷/数据库/证据链上的题不可拆，拆开只会重复劳动。
    if block.get("atomic"):
        return False
    status = block_status(task, bid)
    chains = status.get("chains") if isinstance(status.get("chains"), list) else []
    pending = [str(q).upper() for q in (status.get("pending") or [])]
    if len(pending) < 2:
        pending = [str(q).upper() for q in block.get("questions", [])
                   if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"]
    if len(pending) < 2:
        return False
    before = {str(b.get("id")).upper() for b in load_blocks(task).get("blocks", [])}

    # 1) 有至少两条 chain 时，优先按证据链拆。
    if len(chains) >= 2:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                cmd_blocks_auto_split(argparse.Namespace(task=str(task), block=bid, dry_run=False))
        except (SystemExit, Exception):
            pass
        after = {str(b.get("id")).upper() for b in load_blocks(task).get("blocks", [])}
        if len(after) > len(before):
            return True

    # 2) fallback：只在 pending 较多且 chains 不足时，按题号分组。
    if len(pending) < max(4, group_size):
        return False
    size = max(2, group_size, (len(pending) + max_groups - 1) // max_groups)
    groups = [pending[i:i + size] for i in range(0, len(pending), size)]
    if len(groups) < 2:
        return False
    ops = []
    for i, qs in enumerate(groups, 1):
        new_id = f"{bid}-C{i}"
        if new_id in before:
            new_id = f"{bid}-F{i}"
        ops.append({"op": "create", "block": {
            "id": new_id,
            "title": f"fallback group {i} / {block.get('title', '')}"[:100],
            "expert": block.get("expert", ""),
            "chain": block.get("chain", ""),
            "questions": qs,
            "rationale": f"watchdog fallback split {bid}: no usable chains",
            "io_class": block.get("io_class") or block_io_class(block),
            "image_key": block.get("image_key") or block_image_key(block),
        }})
        for q in qs:
            ops.append({"op": "move", "questions": [q], "to": new_id})
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            cmd_blocks_revise(argparse.Namespace(task=str(task), json=json.dumps({"ops": ops}),
                                                 file=None))
    except (SystemExit, Exception):
        return False
    after = {str(b.get("id")).upper() for b in load_blocks(task).get("blocks", [])}
    return len(after) > len(before)


def block_deps_ready(task: Path, block: dict) -> bool:
    """通用依赖门：depends_on 指向的板块仍有未作答题时，本块不派发。"""
    for dep in block.get("depends_on") or []:
        db = get_block(task, str(dep))
        if not db:
            continue
        for q in db.get("questions", []):
            if read_fm(task / "answers" / f"{str(q).upper()}.md")[0].get("status", "未作答") == "未作答":
                return False
    return True


def block_stall_threshold(block: dict, base: int, single: int = 1200,
                          small: int = 900, heavy: int = 1200) -> int:
    """按块大小/IO 类型给不同的无进展阈值，避免单题块被过早 kill。"""
    n = len(block.get("questions") or [])
    if n <= 1:
        return max(base, single)
    if n <= 3:
        return max(base, small)
    if block_io_class(block) == "heavy":
        return max(base, heavy)
    return base


def presplit_oversized_blocks(task: Path, threshold: int = 16, size: int = 8,
                              dry_run: bool = False) -> list[dict]:
    """把过大的板块预先拆成多个执行会话；不是题目上限，可用 --no-presplit 关闭。"""
    if threshold <= 0 or size < 2:
        return []
    blocks = load_blocks(task).get("blocks", [])
    ops = []
    planned = []
    for b in blocks:
        bid = str(b.get("id") or "").upper()
        qs = [str(q).upper() for q in b.get("questions", [])]
        if b.get("atomic") or len(qs) <= threshold:
            continue
        groups = [qs[i:i + size] for i in range(0, len(qs), size)]
        if len(groups) < 2:
            continue
        planned.append({"block": bid, "questions": len(qs), "groups": [len(x) for x in groups]})
        for i, sub in enumerate(groups, 1):
            nid = f"{bid}-P{i}"
            ops.append({"op": "create", "block": {
                "id": nid, "title": f"{b.get('title', bid)} / part {i}",
                "expert": b.get("expert", ""), "chain": b.get("chain", ""),
                "questions": sub,
                "rationale": f"pre-split oversized {bid} ({len(qs)} questions)",
                "io_class": b.get("io_class") or block_io_class(b),
                "image_key": b.get("image_key") or block_image_key(b),
            }})
            for q in sub:
                ops.append({"op": "move", "questions": [q], "to": nid})
    if not ops:
        return planned
    if dry_run:
        return planned
    with contextlib.redirect_stdout(io.StringIO()):
        cmd_blocks_revise(argparse.Namespace(task=str(task), json=json.dumps({"ops": ops}),
                                             file=None))
    return planned


def cmd_orchestrate(args) -> None:
    """统一调度：solve 优先，verify 使用空槽；不设全局 DDL。"""
    task = ensure_task(args.task)
    ensure_case_map(task)
    mode_dry = bool(getattr(args, "dry_run", False))
    workers = int(getattr(args, "workers", 0) or mode_workers(getattr(args, "model_mode", None)))
    remote_names = [x.strip() for x in str(getattr(args, "machines", "") or "").split(",") if x.strip()]
    for _name in remote_names:
        get_machine(_name)

    def pick_remote(key) -> str:
        if not remote_names:
            return ""
        return remote_names[sum(ord(c) for c in str(key)) % len(remote_names)]
    presplit = bool(getattr(args, "presplit", True))
    presplit_threshold = max(0, int(getattr(args, "presplit_threshold", 16)))
    presplit_size = max(2, int(getattr(args, "presplit_size", 8)))
    if presplit:
        planned = presplit_oversized_blocks(task, presplit_threshold, presplit_size, dry_run=mode_dry)
        if planned:
            action = "计划拆分" if mode_dry else "已拆分"
            print(f"[orchestrate] {action}超大板块：{planned}", flush=True)
    max_solve = int(getattr(args, "max_solve_attempts", 2))
    max_verify = int(getattr(args, "max_verify_attempts", 2))
    fallback_open_ended = bool(getattr(args, "fallback_open_ended", True))
    verify_chunk = max(0, int(getattr(args, "verify_chunk", 8)))
    verify_enabled = bool(getattr(args, "verify", True))
    consult_enabled = bool(getattr(args, "consult", True))
    poll = max(1, int(getattr(args, "poll", 3)))
    auto_split = bool(getattr(args, "auto_split", True))
    no_progress_split = max(30, int(getattr(args, "no_progress_split", 1800)))
    activity_grace = max(30, int(getattr(args, "activity_grace", 300)))
    no_progress_hard = max(no_progress_split, int(getattr(args, "no_progress_hard", 3600)))
    single_stall = max(no_progress_split, int(getattr(args, "single_block_stall", 2400)))
    small_stall = max(no_progress_split, int(getattr(args, "small_block_stall", 1800)))
    heavy_stall = max(no_progress_split, int(getattr(args, "heavy_block_stall", 2400)))
    max_split_depth = max(1, int(getattr(args, "max_split_depth", 2)))
    split_group_size = max(2, int(getattr(args, "split_group_size", 3)))
    max_fallback_groups = max(2, int(getattr(args, "max_fallback_groups", 4)))
    io_aware = bool(getattr(args, "io_aware", True))
    heavy_workers = max(1, int(getattr(args, "heavy_workers", 6)))
    heavy_per_image = max(1, int(getattr(args, "heavy_per_image", 3)))
    per_image_workers = max(1, int(getattr(args, "per_image_workers", 6)))
    watchdog_stall_kill = bool(getattr(args, "watchdog_stall_kill", True))
    max_worker_descendants = max(4, int(getattr(args, "max_worker_descendants", 24) or 24))
    resource_abuse_grace = max(60, int(getattr(args, "resource_abuse_grace", 600) or 600))
    solve_q: list[dict] = []
    verify_q: list[dict] = []
    queued_solve: set[str] = set()
    queued_verify: set[str] = set()
    blocks = load_blocks(task).get("blocks", [])
    if not blocks:
        raise SystemExit("没有板块；先 blocks-set 或 blocks-revise")

    def solve_key(t: dict) -> str:
        return str(t.get("bid")) if t.get("kind") == "solve_block" else str(t.get("qid"))

    def enqueue_solve(t: dict) -> None:
        key = solve_key(t)
        if key not in queued_solve:
            queued_solve.add(key)
            solve_q.append(t)
    for b in blocks:
        bid = str(b.get("id")).upper()
        qs = [str(q).upper() for q in b.get("questions", [])]
        missing = [q for q in qs
                   if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"]
        if missing and block_deps_ready(task, b):
            if len(missing) == len(qs):
                enqueue_solve({"kind": "solve_block", "bid": bid, "tries": 0})
            else:
                for q in missing:
                    enqueue_solve({"kind": "solve_q", "bid": bid, "qid": q, "tries": 0})
        else:
            _enqueue_verify(task, b, verify_q, queued_verify, verify_chunk)
    if not verify_enabled:
        verify_q.clear()
        queued_verify.clear()
    pending_consult = [x.get("id") for x in consult_items(task)
                       if x.get("status") == "pending"] if consult_enabled else []
    consult_running: dict[str, float] = {}
    print(f"[orchestrate] workers={workers} solve={len(solve_q)} verify={len(verify_q)} "
          f"consult={len(pending_consult)} verify_idle={'on' if verify_enabled else 'off'}",
          flush=True)
    if mode_dry:
        print(json.dumps({"solve": solve_q, "verify": verify_q, "dry_run": True},
                         ensure_ascii=False, indent=2))
        return

    running: dict[str, dict] = {}
    done_solve = done_verify = 0
    failed_solve = failed_verify = 0
    watchdog_splits = watchdog_noops = watchdog_stalls = 0
    t0 = time.time()
    use_budget = bool(getattr(args, "two_phase", False) or getattr(args, "budget_duration", 0))
    budget = pf.read_budget(task) if use_budget else {}
    if use_budget and (not budget or (getattr(args, "budget_duration", 0)
                                      and pf.budget_phase(budget) == "expired")):
        budget = pf.make_budget(int(getattr(args, "budget_duration", 0) or 3600))
        pf.write_budget(task, budget)
    last_bphase = None

    def enqueue_missing_blocks() -> None:
        """拆分/失败后重新扫描 blocks.json，只把仍有未作答题的块入队。"""
        running_bids = {str(x.get("bid")) for x in running.values() if x.get("bid")}
        for b in load_blocks(task).get("blocks", []):
            bid = str(b.get("id")).upper()
            if bid in queued_solve or bid in running_bids:
                continue
            qs = [str(q).upper() for q in b.get("questions", [])]
            missing = [q for q in qs
                       if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"]
            if not missing or not block_deps_ready(task, b):
                continue
            if len(missing) == len(qs):
                enqueue_solve({"kind": "solve_block", "bid": bid, "tries": 0})
            else:
                for q in missing:
                    enqueue_solve({"kind": "solve_q", "bid": bid, "qid": q, "tries": 0})

    def can_start(t: dict) -> bool:
        if not io_aware:
            return True
        key = t.get("image_key") or "*"
        # 所有会打开同一镜像的任务都受总量限制；light 任务通常 image_key=* 不受影响。
        if key != "*":
            same_total = sum(1 for x in running.values() if (x.get("image_key") or "*") == key)
            if same_total >= per_image_workers:
                return False
        if t.get("io_class") != "heavy":
            return True
        heavy_running = [x for x in running.values() if x.get("io_class") == "heavy"]
        if len(heavy_running) >= heavy_workers:
            return False
        same_image = sum(1 for x in heavy_running if (x.get("image_key") or "*") == key)
        return same_image < heavy_per_image

    def enrich_io(t: dict) -> dict:
        if not t.get("io_class"):
            b = get_block(task, str(t.get("bid") or "")) or {"id": t.get("bid", ""),
                                                              "questions": []}
            t["io_class"] = block_io_class(b)
            t["image_key"] = block_image_key(b)
        return t

    # 控制器重启时接管已有 running 作业；PID 已死的立即回收，避免重复派单/永久占槽。
    for jf in jobs_dir(task).glob("*.json"):
        d = read_json(jf)
        if d.get("status") != "running":
            continue
        jid = str(d.get("id") or jf.stem)
        pid = d.get("pid")
        if pid and not pid_alive(int(pid)):
            update_job(jf, status="failed", finished_at=now_iso(),
                       error="worker-pid-gone: 控制器重启时发现进程已退出")
            print(f"[orchestrate] reap stale {jid}", flush=True)
            continue
        kind = str(d.get("kind") or "")
        if kind == "solve-block":
            running[jid] = {"kind": "solve_block", "bid": str(d.get("block") or "").upper(),
                            "tries": max(0, int(d.get("attempt") or 1) - 1)}
            queued_solve.add(str(d.get("block") or "").upper())
        elif kind == "verify-block":
            bid = str(d.get("block") or "").upper()
            running[jid] = {"kind": "verify_block", "bid": bid,
                            "vid": str(d.get("verify_id") or bid).upper(),
                            "tries": max(0, int(d.get("attempt") or 1) - 1)}
            queued_verify.add(str(d.get("verify_id") or bid).upper())
        # 接管时重置心跳：停机期间的时间不能算进 lease/看门狗，否则重启即被误杀。
        update_job(jf, heartbeat_at=now_iso(), adopted_at=now_iso())
        print(f"[orchestrate] adopt running {jid}", flush=True)
    while solve_q or verify_q or running or consult_running or pending_consult:
        bphase = pf.budget_phase(budget) if budget else "run"
        allow_solve = (not budget) or bphase in ("run", "buffer")
        allow_verify = (not budget) or bphase in ("verify", "buffer")
        if budget and bphase == "expired":
            print("[orchestrate] budget expired; stop dispatching", flush=True)
            break
        if budget and bphase in ("verify", "buffer") and bphase != last_bphase:
            for _b in load_blocks(task).get("blocks", []):
                _enqueue_verify(task, _b, verify_q, queued_verify, verify_chunk)
            last_bphase = bphase
        elif bphase != last_bphase:
            last_bphase = bphase
        # consult 也是 worker，占一个并发槽；完成/失败后释放。
        for cid in list(consult_running):
            req = read_json(consult_dir(task) / f"{cid}.json")
            if req.get("status") in ("done", "failed", "rejected"):
                consult_running.pop(cid, None)
        # 依赖块解除后重新扫描；函数内部会跳过 queued/running。
        enqueue_missing_blocks()
        # 0) controller watchdog：长时间没有新结果就主动拆分，不依赖 worker 自报 split。
        if auto_split:
            now = time.time()
            for jid, t in list(running.items()):
                if t.get("kind") != "solve_block":
                    continue
                bid = str(t.get("bid") or "").upper()
                if not bid:
                    continue
                jf = jobs_dir(task) / f"{jid}.json"
                d = read_json(jf)
                sig = block_progress_sig(task, bid)
                if sig != t.get("progress_sig"):
                    t["progress_sig"] = sig
                    t["progress_at"] = now
                    continue
                # 非时间型活跃检测：worker 进程树仍有 CPU/IO 增量，说明在算，
                # 不因为“暂时没有新结果文件”而拆块/杀进程。
                act = (process_activity(int(d.get("pid") or 0))
                       if d.get("status") == "running" and d.get("pid") else {})
                # 资源滥用门：单个 worker 起几十个进程做并行爆破/扫描时，
                # 即使 CPU 一直很忙也要在宽限期后终止，避免吃掉整个并发窗口。
                if act and int(act.get("children", 0)) > max_worker_descendants:
                    if not t.get("abuse_since"):
                        t["abuse_since"] = now
                        print(f"[orchestrate] {bid} 子进程 {act.get('children')} 个，"
                              f"进入资源观察期 {resource_abuse_grace}s", flush=True)
                    elif now - float(t.get("abuse_since") or now) >= resource_abuse_grace:
                        pid = d.get("pid")
                        if pid:
                            kill_tree(int(pid))
                        update_job(jf, status="failed", finished_at=now_iso(),
                                   error=f"resource-abuse: 子进程 {act.get('children')} 个，"
                                         f"超过 {max_worker_descendants} 且持续 "
                                         f"{resource_abuse_grace}s")
                        running.pop(jid, None)
                        failed_solve += 1
                        watchdog_stalls += 1
                        print(f"[orchestrate] resource-abuse kill {bid} "
                              f"(children={act.get('children')})", flush=True)
                        continue
                else:
                    t.pop("abuse_since", None)
                prev_act = t.get("activity") or {}
                if act and prev_act:
                    d_cpu = float(act.get("cpu", 0)) - float(prev_act.get("cpu", 0))
                    d_io = (int(act.get("read", 0)) + int(act.get("write", 0))
                            - int(prev_act.get("read", 0)) - int(prev_act.get("write", 0)))
                    if d_cpu >= 0.20 or d_io >= 512 * 1024:
                        t["activity"] = act
                        t["progress_at"] = now
                        continue
                if act:
                    t["activity"] = act
                if t.get("split_attempted"):
                    continue
                block = get_block(task, bid) or {"id": bid, "questions": []}
                stall_threshold = block_stall_threshold(
                    block, no_progress_split, single_stall, small_stall, heavy_stall)
                no_result_for = now - float(t.get("progress_at") or now)
                if no_result_for < stall_threshold:
                    continue
                jf = jobs_dir(task) / f"{jid}.json"
                d = read_json(jf)
                if d.get("status") != "running":
                    continue
                # 活跃度：日志/心跳仍在更新时，允许延长到 hard cap，避免误杀长扫描。
                log_age = 0.0
                try:
                    log_age = now - Path(d.get("log", "")).stat().st_mtime
                except Exception:
                    pass
                hb_age = iso_age_seconds(d.get("heartbeat_at") or d.get("started_at"))
                if (log_age < activity_grace and hb_age < activity_grace
                        and no_result_for < no_progress_hard):
                    continue
                t["split_attempted"] = True
                if maybe_auto_split(task, bid, max_split_depth, split_group_size,
                                    max_fallback_groups):
                    pid = d.get("pid")
                    if pid:
                        kill_tree(int(pid))
                    update_job(jf, status="failed", finished_at=now_iso(),
                               error=f"watchdog-split: {bid} 无进展超过 {no_progress_split}s，已按 chains/题目组拆分")
                    running.pop(jid, None)
                    failed_solve += 1
                    watchdog_splits += 1
                    print(f"[orchestrate] watchdog split {bid} (no progress {no_progress_split}s)", flush=True)
                    enqueue_missing_blocks()
                elif watchdog_stall_kill:
                    block = get_block(task, bid) or {"id": bid, "questions": []}
                    missing = [str(q).upper() for q in block.get("questions", [])
                               if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"]
                    pid = d.get("pid")
                    if pid:
                        kill_tree(int(pid))
                    update_job(jf, status="failed", finished_at=now_iso(),
                               error=f"watchdog-stall: {bid} 无进展超过 {no_progress_split}s，提前杀死并按新上下文重试")
                    running.pop(jid, None)
                    failed_solve += 1
                    watchdog_stalls += 1
                    print(f"[orchestrate] watchdog kill+retry {bid} (stall {no_progress_split}s)", flush=True)
                    if t.get("tries", 0) + 1 < max_solve and missing:
                        enqueue_solve({"kind": "solve_block", "bid": bid,
                                       "tries": t.get("tries", 0) + 1})
                    else:
                        for q in missing:
                            enqueue_solve({"kind": "solve_q", "bid": bid, "qid": q, "tries": 0})
                else:
                    watchdog_noops += 1
                    print(f"[orchestrate] watchdog: {bid} 无进展，但没有可拆的 chains/题目，继续等待", flush=True)
        # 1) 收取已结束作业
        for jid, t in list(running.items()):
            jf = jobs_dir(task) / f"{jid}.json"
            d = read_json(jf)
            # PID 存活兜底：worker 进程已退出但 job 文件仍写 running 时，立即回收，
            # 避免关闭 stall-kill 后永久占用并发槽。
            if d.get("status") == "running" and d.get("pid") and not pid_alive(int(d["pid"])):
                update_job(jf, status="failed", finished_at=now_iso(),
                           error="worker-pid-gone: 进程已退出但作业未正常收尾")
                d = read_json(jf)
            # 只做单作业 lease，不设全局 DDL；心跳/日志都停了才判定卡死。
            lease = int(d.get("lease_seconds") or 0)
            if d.get("status") == "running" and lease:
                age = iso_age_seconds(d.get("heartbeat_at") or d.get("started_at"))
                log_age = 0.0
                try:
                    log_age = time.time() - Path(d.get("log", "")).stat().st_mtime
                except Exception:
                    pass
                if age > lease * 1.5 and log_age > lease:
                    pid = d.get("pid")
                    if pid:
                        kill_tree(int(pid))
                    update_job(jf, status="failed", finished_at=now_iso(),
                               error="job lease expired（无心跳/无日志）")
                    d = read_json(jf)
            if d.get("status") not in ("done", "failed"):
                continue
            running.pop(jid, None)
            if t["kind"] == "verify_block":
                bid = str(t.get("bid")).upper()
                vid = str(t.get("vid") or bid).upper()
                if d.get("status") == "done":
                    done_verify += 1
                    print(f"[orchestrate] verify block {vid} -> done", flush=True)
                else:
                    failed_verify += 1
                    err = str(d.get("error", ""))
                    print(f"[orchestrate] verify block {vid} -> failed: {err[-160:]}", flush=True)
                    b = get_block(task, bid)
                    if b and t["tries"] < max_verify and block_verify_candidates(task, b):
                        t["tries"] += 1
                        verify_q.append(t)
                        queued_verify.add(vid)
            else:
                ok = d.get("status") == "done"
                if ok:
                    done_solve += 1
                else:
                    failed_solve += 1
                bid = t.get("bid", "")
                block = get_block(task, bid) or {"id": bid, "questions": []}
                missing = [str(q).upper() for q in block.get("questions", [])
                           if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"]
                if t["kind"] == "solve_q":
                    q = t.get("qid", "")
                    if q in missing and t["tries"] + 1 < max_solve:
                        next_chain = t.get("chain", "")
                        if fallback_open_ended and t["tries"] >= 1:
                            next_chain = "open_ended"
                            if set_block_chain(task, bid, "open_ended"):
                                pf.trace_event(task, bid, "controller", "fallback_open_ended",
                                               str(t.get("chain", "")), "open_ended",
                                               reason="single question retry exhausted")
                        enqueue_solve({"kind": "solve_q", "bid": bid, "qid": q,
                                       "tries": t["tries"] + 1, "chain": next_chain})
                    elif not missing and verify_enabled:
                        _enqueue_verify(task, block, verify_q, queued_verify, verify_chunk)
                else:
                    if not missing:
                        if verify_enabled:
                            _enqueue_verify(task, block, verify_q, queued_verify, verify_chunk)
                    elif not ok and t["tries"] + 1 < max_solve:
                        # 整块失败优先原块重试；第二次起可切 open_ended。
                        next_chain = t.get("chain", "")
                        if fallback_open_ended and t["tries"] >= 1:
                            next_chain = "open_ended"
                            if set_block_chain(task, bid, "open_ended"):
                                pf.trace_event(task, bid, "controller", "fallback_open_ended",
                                               str(t.get("chain", "")), "open_ended",
                                               reason="block retry next")
                        enqueue_solve({"kind": "solve_block", "bid": bid,
                                       "tries": t["tries"] + 1, "chain": next_chain})
                    else:
                        # 重试耗尽或 partial：只补缺题，避免整块重做；兜底切 open_ended。
                        if fallback_open_ended and missing:
                            if set_block_chain(task, bid, "open_ended"):
                                pf.trace_event(task, bid, "controller", "fallback_open_ended",
                                               str(block.get("chain", "")), "open_ended",
                                               reason="solve attempts exhausted")
                        for q in missing:
                            enqueue_solve({"kind": "solve_q", "bid": bid,
                                           "qid": q, "tries": 0,
                                           "chain": "open_ended" if fallback_open_ended else ""})
        # 2) 优先 solve，verify 只在有空槽且块不在 solve 时启动
        busy_blocks = {str(t.get("bid")) for t in solve_q
                       if t.get("bid") and str(t.get("kind", "")).startswith("solve")}
        busy_blocks |= {str(t.get("bid")) for t in running.values()
                        if t.get("bid") and str(t.get("kind", "")).startswith("solve")}
        while len(running) + len(consult_running) < workers:
            if not solve_q and pending_consult:
                cid = pending_consult.pop(0)
                try:
                    cmd_consult_approve(argparse.Namespace(task=str(task), id=cid, by="orchestrate"))
                    consult_running[cid] = time.time()
                    print(f"[orchestrate] consult {cid} -> running", flush=True)
                except Exception as e:
                    print(f"[orchestrate] consult {cid} approve failed: {e}", flush=True)
                continue
            t = None
            # T_run/buffer 允许 solve；T_verify 只做验证。
            if allow_solve:
                for i, cand in enumerate(solve_q):
                    if can_start(enrich_io(cand)):
                        t = solve_q.pop(i)
                        queued_solve.discard(solve_key(t))
                        break
            if t is None and allow_verify:
                # verify 不能和同一块的 solve 并行；按 priority 高到低。
                eligible = [(i, c) for i, c in enumerate(verify_q)
                            if c.get("bid") not in busy_blocks and can_start(enrich_io(c))]
                if eligible:
                    i, _c = max(eligible, key=lambda x: float(x[1].get("priority", 0) or 0))
                    t = verify_q.pop(i)
            if not t:
                break
            if t["kind"] == "verify_block":
                bid = str(t["bid"]).upper()
                vid = str(t.get("vid") or bid).upper()
                qsub = [str(q).upper() for q in (t.get("questions") or [])]
                b = get_block(task, bid)
                cands = block_verify_candidates(task, b) if b else []
                if qsub:
                    cands = [c for c in cands if c["question"] in qsub]
                if not b or not cands:
                    queued_verify.discard(vid)
                    continue
                t["io_class"] = block_io_class(b)
                t["image_key"] = block_image_key(b)
                argv = ["--kind", "verify", "--block", bid,
                        "--timeout", str(getattr(args, "timeout", 1800))]
                if vid != bid:
                    argv += ["--verify-id", vid]
                if qsub:
                    argv += ["--verify-questions", *qsub]
                _rname = pick_remote(vid)
                if _rname:
                    argv += ["--remote", _rname]
                argv += _task_model_args(args)
                jid, err = _dispatch_job(task, argv)
                if not jid:
                    print(f"[orchestrate] verify block {vid} dispatch failed: {err}", flush=True)
                    queued_verify.discard(vid)
                    failed_verify += 1
                    continue
                running[jid] = t
                queued_verify.discard(vid)
                update_job(jobs_dir(task) / f"{jid}.json",
                           io_class=t.get("io_class"), image_key=t.get("image_key"))
            else:
                bid = t["bid"]
                b = get_block(task, bid) or {"id": bid, "questions": []}
                t["io_class"] = block_io_class(b)
                t["image_key"] = block_image_key(b)
                if t["kind"] == "solve_block":
                    argv = ["--kind", "solve", "--block", bid,
                            "--timeout", str(getattr(args, "timeout", 900))] + _task_model_args(args)
                    if t.get("tries", 0) > 0:
                        # 失败/超时后的整块重试只补未作答题目；已提交的题不再重做。
                        argv.append("--only-missing")
                else:
                    argv = ["--kind", "solve", "--question", t["qid"],
                            "--timeout", str(getattr(args, "timeout", 900))] + _task_model_args(args)
                if t.get("chain"):
                    argv += ["--chain", str(t["chain"])]
                _rname = pick_remote(bid)
                if _rname:
                    argv += ["--remote", _rname]
                jid, err = _dispatch_job(task, argv)
                if not jid:
                    print(f"[orchestrate] solve {bid} dispatch failed: {err}", flush=True)
                    failed_solve += 1
                    continue
                running[jid] = t
                busy_blocks.add(bid)
                if t["kind"] == "solve_block":
                    t["progress_at"] = time.time()
                    t["progress_sig"] = block_progress_sig(task, bid)
                update_job(jobs_dir(task) / f"{jid}.json",
                           io_class=t.get("io_class"), image_key=t.get("image_key"))
        if not running and not consult_running and not pending_consult:
            if not (allow_solve and solve_q) and not (allow_verify and verify_q):
                if budget and bphase in ("run", "verify"):
                    rem = pf.budget_remaining(budget)["phase_remaining_s"]
                    if rem > 0:
                        time.sleep(min(poll, max(1, rem)))
                        continue
                break
        time.sleep(poll)
    st = load_state(task)
    remaining = [q for q in all_qids(task)
                 if st["qstatus"].get(q) not in ("已验证", "用户确认不需验证")]
    phase = "solve" if any(st["qstatus"].get(q, "未作答") == "未作答" for q in all_qids(task)) \
        else ("finalize" if not remaining else "verify")
    st["fm"]["phase"] = phase
    save_state(task, st)
    write_next(task, st, phase)
    print(json.dumps({"solve_done": done_solve, "solve_failed": failed_solve,
                      "verify_done": done_verify, "verify_failed": failed_verify,
                      "watchdog_splits": watchdog_splits, "watchdog_stalls": watchdog_stalls,
                      "watchdog_noops": watchdog_noops,
                      "remaining": len(remaining), "phase": phase,
                      "budget": pf.budget_remaining(budget) if budget else None,
                      "elapsed_sec": round(time.time() - t0, 1)},
                     ensure_ascii=False), flush=True)


def cmd_run_blocks(args) -> None:
    """Deterministic block runner: dispatch all blocks, no Leader reasoning."""
    task = ensure_task(args.task)
    ensure_case_map(task)
    data = load_blocks(task)
    blocks = data.get("blocks", [])
    if getattr(args, "block", None):
        want = {x.upper() for x in args.block}
        blocks = [b for b in blocks if str(b.get("id")).upper() in want]
    if not blocks:
        raise SystemExit("没有可运行的板块")
    workers = getattr(args, "workers", 0) or mode_workers(getattr(args, "model_mode", None))
    pending = []
    running: dict[str, str] = {}
    for b in blocks:
        bid = str(b.get("id")).upper()
        qs = [str(q).upper() for q in b.get("questions", [])]
        todo = [q for q in qs if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") in ("未作答", "证据不足")]
        if not todo:
            continue
        active = None
        for p in jobs_dir(task).glob(f"solve-block-{bid}-a*.json"):
            d = read_json(p)
            if d.get("status") == "running":
                active = p.stem
                break
        if active:
            running[bid] = active
        else:
            pending.append(b)
    done = []
    failed = []
    t0 = time.time()
    print(f"[run-blocks] blocks={len(pending)} workers={workers} timeout={args.timeout}s", flush=True)
    while pending or running:
        for bid, jid in list(running.items()):
            d = read_json(jobs_dir(task) / f"{jid}.json")
            if d.get("status") in ("done", "failed"):
                running.pop(bid, None)
                (done if d.get("status") == "done" else failed).append((bid, jid, d.get("error", "")))
                print(f"[run-blocks] {bid} -> {d.get('status')} ({jid})", flush=True)
        while pending and len(running) < workers:
            b = pending.pop(0)
            bid = str(b.get("id")).upper()
            cmd = [sys.executable, "-I", str(CTL_PATH), "dispatch", "--task", str(task),
                   "--kind", "solve", "--block", bid, "--timeout", str(args.timeout)]
            if getattr(args, "model_mode", None):
                cmd += ["--model-mode", args.model_mode]
            proc = subprocess.run(cmd, cwd=str(task), capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=60)
            jid = ""
            for line in reversed((proc.stdout or "").splitlines()):
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if obj.get("job"):
                    jid = obj["job"]
                    break
            if not jid:
                failed.append((bid, "", (proc.stderr or proc.stdout or "dispatch failed")[-300:]))
                print(f"[run-blocks] {bid} dispatch failed: {(proc.stderr or proc.stdout)[-300:]}", flush=True)
                continue
            running[bid] = jid
            print(f"[run-blocks] {bid} -> {jid} (running={len(running)})", flush=True)
        if running or pending:
            time.sleep(args.poll)
    print(json.dumps({"done": len(done), "failed": len(failed),
                      "failed_blocks": [x[0] for x in failed],
                      "elapsed_sec": round(time.time() - t0, 1)}, ensure_ascii=False), flush=True)
    if failed and getattr(args, "retry_failed", 1) > 0:
        retry_ids = []
        for bid, _, _ in failed:
            b = next((x for x in blocks if str(x.get("id")).upper() == bid), None)
            if not b:
                continue
            todo = [q for q in b.get("questions", [])
                    if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"]
            if todo and len(todo) == len(b.get("questions", [])):
                retry_ids.append(bid)
        if retry_ids:
            print(f"[run-blocks] 失败整块自动重试一次（保留相关题目）：{retry_ids}", flush=True)
            retry_args = argparse.Namespace(**vars(args))
            retry_args.block = retry_ids
            retry_args.retry_failed = 0
            retry_args.verify = False
            retry_args.consult_auto = False
            retry_args.recover = False
            retry_args.timeout = int(float(args.timeout) * 1.5)
            cmd_run_blocks(retry_args)
    if getattr(args, "recover", True):
        missing = partial_missing(task, blocks)
        if missing:
            print(f"[run-blocks] partial 缺题自动单题补派：{missing}", flush=True)
            recover_args = argparse.Namespace(**vars(args))
            recover_args.questions = missing
            recover_args.max_attempts = 1
            cmd_run(recover_args)
    if getattr(args, "mark_insufficient", True):
        mark_exhausted_blocks(task, blocks, 2)
    if getattr(args, "consult_auto", True):
        auto_approve_consults(task, getattr(args, "consult_timeout", 300))
    # P0：solve 完成后自动进入独立验证；可通过 --no-verify 显式跳过。
    if getattr(args, "verify", True):
        verify_qids = []
        for b in blocks:
            for q in b.get("questions", []):
                status = read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答")
                if status in ("未验证", "猜测", "证据不足", "验证失败", "存在冲突"):
                    verify_qids.append(str(q).upper())
        if verify_qids:
            print(f"[run-blocks] 自动验证 {len(verify_qids)} 题...", flush=True)
            verify_args = argparse.Namespace(**vars(args))
            verify_args.questions = verify_qids
            verify_args.all = False
            verify_args.adversarial = False
            cmd_verify(verify_args)
        else:
            print("[run-blocks] 没有需要自动验证的题目。", flush=True)


def cmd_run(args) -> None:
    task = ensure_task(args.task)
    ensure_case_map(task)
    apply_role_model(args, "solve")
    if getattr(args, "workers", 0) <= 0:
        args.workers = mode_workers(getattr(args, "model_mode", None))
    st = load_state(task)
    material_root = st["fm"].get("material_root", "")
    todo = pending_questions(task, st)
    if args.questions:
        want = {q.upper() for q in args.questions}
        todo = [q for q in todo if q in want]
    if not todo:
        print("[run] 没有待解题（可能已全部处理）。")
        return
    print(f"[run] 待解题：{todo}；并发 {args.workers}；pi={find_pi_bin(getattr(args, 'pi_bin', None))}")
    pending = list(todo)
    running = {}
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        while pending or running:
            while pending and len(running) < args.workers:
                q = pending.pop(0)
                attempt = next_attempt(task, "solve", q, st["attempts"].get(q, 0))
                st["attempts"][q] = attempt
                running[ex.submit(solve_one, task, q, material_root, args, attempt)] = q
            if not running:
                break
            done, _ = wait(list(running), return_when=FIRST_COMPLETED)
            for fut in done:
                q = running.pop(fut)
                try:
                    res, log, elapsed = fut.result()
                    commit_answer(task, q, res, log, elapsed, st)
                except Exception as e:
                    commit_error(task, q, f"{type(e).__name__}: {e}")
                    print(f"[solve] {q} 失败（第 {st['attempts'].get(q, 0)} 次）：{e}")
                    if st["attempts"].get(q, 0) < args.max_attempts:
                        pending.append(q)
                save_state(task, st)
    st["fm"]["phase"] = "verify"
    save_state(task, st)
    write_next(task, st, "verify")
    print("[run] 解题阶段完成。下一步：verify")


def write_next(task: Path, st: dict, phase: str) -> None:
    pending = [q for q in all_qids(task)
               if st["qstatus"].get(q) not in ("已验证", "用户确认不需验证", "无解答")]
    if phase == "done":
        write_text(task / "next.md",
                   "phase: done\n"
                   "pending: \n"
                   "next_action: 全部完成\n"
                   "auto_continue: false\n")
        return
    action = {"verify": "验证答案", "finalize": "汇总 final-answers 与 writeup"}.get(phase, "解题")
    write_text(task / "next.md",
               f"phase: {phase}\n"
               f"pending: {','.join(pending)}\n"
               f"next_action: {action}\n"
               "auto_continue: true\n")


def commit_verify_block_results(task: Path, bid: str, candidates: list[dict],
                                results: list[dict], log: Path, elapsed: float,
                                st: dict, batch: str, before: dict) -> tuple[list[str], list[str]]:
    byq = {str(r.get("question", "")).upper(): r for r in results if r.get("question")}
    missing = []
    stale = []
    for c in candidates:
        q = c["question"]
        res = byq.get(q)
        if not res:
            missing.append(q)
            commit_error(task, q, f"块 {bid} 未返回 {q} 的验证 <RESULT>")
            continue
        if answer_signature(task, q) != before.get(q):
            stale.append(q)
            commit_error(task, q, f"{q} 候选答案在验证期间变化，丢弃本次验证")
            continue
        commit_verify(task, q, res, log, elapsed, st, batch)
    return missing, stale


def cmd_verify(args) -> None:
    task = ensure_task(args.task)
    apply_role_model(args, "verify")
    if getattr(args, "workers", 0) <= 0:
        args.workers = mode_workers(getattr(args, "model_mode", None))
    st = load_state(task)
    material_root = st["fm"].get("material_root", "")
    qids = all_qids(task)
    if args.questions:
        want = {q.upper() for q in args.questions}
        qids = [q for q in qids if q in want]
    if getattr(args, "all", False):
        targets = qids
    else:
        targets = [q for q in qids if st["qstatus"].get(q) in ("未验证", "猜测", "证据不足", "验证失败", "存在冲突")]

        def _q_prio(q: str) -> float:
            fm, _ = read_fm(task / "answers" / f"{q}.md")
            meta = question_meta(task, q)
            return pf.verify_priority(meta["score"], pf.conf_value(fm, default=0.60),
                                      len(meta["deps"]))
        targets.sort(key=_q_prio, reverse=True)
    if not targets:
        remaining = [q for q in all_qids(task)
                     if st["qstatus"].get(q) not in ("已验证", "用户确认不需验证")]
        phase = "finalize" if not remaining else "verify"
        st["fm"]["phase"] = phase
        save_state(task, st)
        write_next(task, st, phase)
        print(f"[verify] 没有需要验证的题目；当前仍有 {len(remaining)} 题未验证，阶段={phase}")
        return
    batch = f"BATCH-{now_stamp()}"
    adv = bool(getattr(args, "adversarial", False))
    append_text(task / "verification.md",
                f"## {batch} START\n\n- 模式：独立复核{'（对抗）' if adv else ''}\n- 题目：{','.join(targets)}\n- 时间：{now_iso()}\n")
    print(f"[verify] 验证题目：{targets}；并发 {args.workers}")
    target_set = set(targets)
    pending = list(targets)
    if not getattr(args, "per_question", False):
        groups: dict[str, tuple[dict, list[dict]]] = {}
        ungrouped = []
        for q in targets:
            b = block_for_qid(task, q)
            if not b:
                ungrouped.append(q)
                continue
            bid = str(b.get("id")).upper()
            if bid not in groups:
                cands = [c for c in block_verify_candidates(task, b) if c["question"] in target_set]
                if cands:
                    groups[bid] = (b, cands)
        group_running = {}
        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            for bid, (b, cands) in groups.items():
                before = {c["question"]: answer_signature(task, c["question"]) for c in cands}
                attempt = next_attempt(task, "verify-block", bid)
                fut = ex.submit(verify_block, task, b, material_root, args, cands, attempt, adv)
                group_running[fut] = (bid, b, cands, before)
            for fut in as_completed(group_running):
                bid, b, cands, before = group_running[fut]
                try:
                    results, log, elapsed = fut.result()
                    missing, stale = commit_verify_block_results(
                        task, bid, cands, results, log, elapsed, st, batch, before)
                    print(f"[verify] block {bid}: {len(cands)-len(missing)-len(stale)} 题完成"
                          f"{', stale='+','.join(stale) if stale else ''}"
                          f"{', missing='+','.join(missing) if missing else ''}")
                except Exception as e:
                    for c in cands:
                        commit_error(task, c["question"], f"block verify {type(e).__name__}: {e}")
                    print(f"[verify] block {bid} 失败：{e}")
                save_state(task, st)
        pending = ungrouped
    running = {}
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        while pending or running:
            while pending and len(running) < args.workers:
                q = pending.pop(0)
                attempt = next_attempt(task, "verify", q)
                running[ex.submit(verify_one, task, q, material_root, args, attempt,
                                  adversarial=adv)] = q
            if not running:
                break
            done, _ = wait(list(running), return_when=FIRST_COMPLETED)
            for fut in done:
                q = running.pop(fut)
                try:
                    res, log, elapsed = fut.result()
                    commit_verify(task, q, res, log, elapsed, st, batch)
                except Exception as e:
                    commit_error(task, q, f"verify {type(e).__name__}: {e}")
                    print(f"[verify] {q} 失败：{e}")
                save_state(task, st)
    append_text(task / "verification.md", f"## {batch} COMPLETE\n\n- 时间：{now_iso()}\n")
    remaining = [q for q in all_qids(task)
                 if st["qstatus"].get(q) not in ("已验证", "用户确认不需验证")]
    phase = "finalize" if not remaining else "verify"
    st["fm"]["phase"] = phase
    save_state(task, st)
    write_next(task, st, phase)
    if remaining:
        print(f"[verify] 验证阶段完成，但仍有 {len(remaining)} 题未通过验证；下一步：verify")
    else:
        print("[verify] 验证阶段完成。下一步：finalize")


def commit_verify(task: Path, qid: str, res: dict, raw_log: Path, elapsed: float, st: dict, batch: str) -> None:
    with LOCK:
        verdict = str(res.get("verdict", "insufficient")).lower()
        level = str(res.get("level") or "L1")
        cur, _ = read_fm(task / "answers" / f"{qid}.md")
        old_status = cur.get("status", "未验证")
        old_answer = cur.get("answer", "")
        raw_new = str(res.get("final_answer") or old_answer).strip()
        new_answer, format_note = normalize_answer(task, qid, raw_new)
        cmds = res.get("commands") or []
        cmd_sha = pf.sha256_text("\n".join(str(c) for c in cmds))
        ev_raw = res.get("evidence") or []
        ev = pf.normalize_evidence(ev_raw, task, qid, cmd_sha)
        verify_obj = res.get("verify") if isinstance(res.get("verify"), dict) else {}
        hetero = pf.as_bool(verify_obj.get("hetero", res.get("hetero")), False)
        cross = pf.as_bool(verify_obj.get("cross", res.get("cross")), False)
        fmt = pf.as_bool(verify_obj.get("format", res.get("format")), False)
        ambiguous = pf.as_bool(res.get("ambiguous", verify_obj.get("ambiguous")), False)
        alternatives = res.get("alternatives") or verify_obj.get("alternatives") or []
        if not isinstance(alternatives, list):
            alternatives = [alternatives]
        qtext = read_text(task / "questions" / f"{qid}.md") if (task / "questions" / f"{qid}.md").exists() else ""
        artifact = res.get("artifact") or verify_obj.get("artifact") or {}
        if not isinstance(artifact, dict):
            artifact = {}
        artifact_match = pf.as_bool(artifact.get("matches_question"), False)
        artifact_covers = pf.as_bool(artifact.get("covers_question_period"), True)
        artifact_alts = artifact.get("alternatives") or []
        if not isinstance(artifact_alts, list):
            artifact_alts = [artifact_alts]
        # 第四维：选择口径题必须证明“选的是题目要的 artifact”，
        # 而不是只在选中的 artifact 内部自洽。
        if artifact_required(qtext):
            if (not artifact) or (not artifact_match) or (not artifact_covers) or artifact_alts:
                ambiguous = True
        semantic_flags = answer_semantic_flags(task, qid, new_answer)
        if semantic_flags:
            ambiguous = True
        # 兼容旧 verifier：没有显式三维时按证据源与答案形态做保守推断。
        if not verify_obj and not any(k in res for k in ("hetero", "cross", "format")):
            sources = {str(e.get("source", "")).replace("\\", "/").split("/")[0]
                       for e in ev if e.get("source")}
            cross = len(sources) >= 2
            fmt = bool(new_answer)
            hetero = bool(res.get("alt_method") or res.get("method2") or res.get("hetero"))
        passed = sum(1 for x in (hetero, cross, fmt) if x)
        conf = pf.conf_value(res, default=None)
        if conf is None:
            conf = {3: 0.97, 2: 0.92, 1: 0.85, 0: 0.65}.get(passed, 0.65)
        if passed < 2:
            conf = min(float(conf), 0.79)
        evidence_gate = pf.evidence_gate(ev, conf)
        conf = evidence_gate["conf_capped"]
        if ambiguous:
            conf = min(float(conf), 0.79)
        if verdict == "pass":
            # 通用质量门：三维全过才算 verified；2 维只能进入未验证/复核池。
            status = "已验证" if (passed >= 3 and conf >= 0.80 and not ambiguous) else "未验证"
        elif verdict == "fail":
            # fail 表示“候选不成立”。若验证器给出了不同的新答案，
            # 新答案只算“待复核”，不能直接标已验证——它还没有作为候选被独立验证过。
            corrected = bool(new_answer) and new_answer.strip() != (old_answer or "").strip()
            status = "未验证" if corrected else "验证失败"
        elif verdict == "conflict":
            status = "存在冲突"
        else:
            status = "证据不足"
        append_commands(task, qid, cmds, "verifier", raw_log)
        refs = append_findings(task, qid, ev_raw, new_answer, "verifier")
        for eid, e in zip(refs, ev):
            pf.append_evidence(task, {**e, "eid": eid, "conf": conf, "actor": "verifier"})
        fm, _ = read_fm(task / "answers" / f"{qid}.md")
        if old_answer and new_answer != old_answer:
            fm["previous_answer"] = old_answer
        fm.update({
            "answer": new_answer,
            "status": status,
            "level": level,
            "verifier_verdict": verdict,
            "verify_prompt_sha256": str(res.get("_prompt_sha256") or ""),
            "verifier_model": str(res.get("_model") or ""),
            "verify_hetero": "true" if hetero else "false",
            "verify_cross": "true" if cross else "false",
            "verify_format": "true" if fmt else "false",
            "verify_passed": str(passed),
            "verify_ambiguous": "true" if ambiguous else "false",
            "verify_alternatives": json.dumps(alternatives, ensure_ascii=False)[:1000],
            "verify_artifact_type": str(artifact.get("type") or "")[:120],
            "verify_artifact_path": str(artifact.get("path") or "")[:500],
            "verify_artifact_generation": str(artifact.get("generation_time") or "")[:120],
            "verify_artifact_match": "true" if artifact_match else "false",
            "verify_artifact_covers": "true" if artifact_covers else "false",
            "verify_artifact_alternatives": json.dumps(artifact_alts, ensure_ascii=False)[:1000],
            "verify_semantic_flags": json.dumps(semantic_flags, ensure_ascii=False)[:500],
            "conf": f"{conf:.2f}",
            "confidence_label": pf.conf_label(conf),
            "evidence_count": str(len(ev)),
            "evidence_gate": evidence_gate["gate"],
            "low_conf": "yes" if (status != "已验证" or conf < 0.80) else "no",
            "evidence_refs": (fm.get("evidence_refs", "") + "," + ",".join(refs)).strip(","),
        })
        if status == "已验证":
            fm["verified_at"] = now_iso()
        elif "verified_at" in fm:
            fm.pop("verified_at", None)
        if format_note:
            fm["raw_answer"] = raw_new
            fm["format_normalized"] = "yes"
            fm["format_note"] = format_note
        body = "## 解题笔记\n\n" + (cur_body_note(task, qid)) + "\n\n## 验证说明\n\n" + str(res.get("reason") or "") + "\n"
        write_fm(task / "answers" / f"{qid}.md", fm, body)
        st["qstatus"][qid] = status
        append_text(task / "verification.md",
                    f"### {qid}：{old_status} -> {status}\n\n"
                    f"- 候选答案：`{old_answer}`\n- 最终答案：`{new_answer}`\n"
                    f"- 等级：{level}；verdict={verdict}；三维 hetero={hetero} cross={cross} format={fmt}；"
                    f"通过 {passed}/3；conf={conf:.2f}；耗时 {elapsed:.1f}s\n"
                    f"- 证据：{','.join(refs) if refs else '（无）'}\n"
                    f"- 理由：{res.get('reason', '')}\n")
        pf.append_answer(task, {
            "qid": qid, "ans": new_answer, "conf": conf, "confidence_label": pf.conf_label(conf),
            "evidence": refs, "evidence_count": len(ev), "method": "verifier",
            "verify": {"hetero": hetero, "cross": cross, "format": fmt, "passed": passed},
            "verdict": verdict, "attempt": None, "round": 1, "status": status,
            "actor": "verifier", "cmd_sha256": cmd_sha,
            "prompt_sha256": str(res.get("_prompt_sha256") or ""),
            "model": str(res.get("_model") or ""),
        })
        pf.write_verify_report(task, qid, {
            "verdict": verdict, "conf": conf, "hetero": hetero, "cross": cross,
            "format": fmt, "passed": passed, "candidate_answer": old_answer,
            "final_answer": new_answer, "evidence": refs, "reason": res.get("reason", ""),
        })
        pf.trace_event(task, qid, "verifier", "commit_verify", old_status, status,
                       reason=str(res.get("reason", ""))[:300],
                       io_hash=pf.sha256_file(raw_log) if Path(raw_log).exists() else "",
                       verdict=verdict, passed=passed, conf=conf)
        print(f"[verify] {qid}: {old_status} -> {status} | {level} | verdict={verdict} | "
              f"dims={passed}/3 | conf={conf:.2f} ({elapsed:.1f}s)")


def cur_body_note(task: Path, qid: str) -> str:
    _, body = read_fm(task / "answers" / f"{qid}.md")
    m = re.search(r"## 解题笔记\s*\n+(.*?)(?=\n## |\Z)", body, re.S)
    return (m.group(1).strip() if m else "")


# ---------------------------------------------------------------------------
# 任务队列（Leader 通过 dispatch / jobs / collect 驱动 worker）
# ---------------------------------------------------------------------------

def jobs_dir(task: Path) -> Path:
    d = task / "jobs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def write_json(p: Path, obj) -> None:
    write_text(p, json.dumps(obj, ensure_ascii=False, indent=2))


def read_json(p: Path):
    try:
        return json.loads(read_text(p))
    except Exception:
        try:
            raw = read_text(p)
            fixed = _repair_json_text(raw) or raw
            obj = _load_json_candidate(fixed)
            return obj if isinstance(obj, (dict, list)) else {}
        except Exception:
            return {}


def count_jobs(task: Path, kind: str, qid: str) -> int:
    return len(list(jobs_dir(task).glob(f"{kind}-{qid}-a*.json")))


def max_attempt(task: Path, kind: str, qid: str) -> int:
    nums = []
    for p in jobs_dir(task).glob(f"{kind}-{qid}-a*.json"):
        m = re.search(r"-a(\d+)-", p.name)
        if m:
            nums.append(int(m.group(1)))
    d = task / "sessions"
    if d.exists():
        for p in d.glob(f"*_{qid}-{kind}-a*.jsonl"):
            m = re.search(r"-a(\d+)\.jsonl$", p.name)
            if m:
                nums.append(int(m.group(1)))
    return max(nums, default=0)


def next_attempt(task: Path, kind: str, qid: str, current: int = 0) -> int:
    return max(current, max_attempt(task, kind, qid)) + 1


def update_job(path: Path, **kw) -> None:
    d = read_json(path)
    d.update(kw)
    write_json(path, d)


def cmd_dispatch(args) -> None:
    task = ensure_task(args.task)
    if getattr(args, "chain", None) and args.chain not in CHAIN_NAMES:
        print(json.dumps({"status": "error", "reason": f"未知专家链：{args.chain}",
                          "allowed": CHAIN_NAMES}, ensure_ascii=False))
        return
    machine = get_machine(getattr(args, "remote", None))
    if getattr(args, "block", None):
        bid = args.block.upper()
        block = get_block(task, bid)
        if not block:
            print(json.dumps({"status": "error", "reason": f"板块不存在：{bid}"}, ensure_ascii=False))
            return
        if args.kind == "verify":
            apply_role_model(args, "verify")
            qsub = [str(q).upper() for q in (getattr(args, "verify_questions", None) or [])]
            candidates = block_verify_candidates(task, block)
            if qsub:
                candidates = [c for c in candidates if c["question"] in qsub]
            vid = str(getattr(args, "verify_id", None) or bid).upper()
            if not candidates:
                print(json.dumps({"status": "done", "skipped": True,
                                  "reason": "板块没有待验证题目"}, ensure_ascii=False))
                return
            for p in jobs_dir(task).glob(f"verify-block-{vid}-a*.json"):
                d = read_json(p)
                if d.get("status") == "running":
                    print(json.dumps({"status": "refused", "reason": "验证分块已有 running 作业",
                                      "job": d.get("id")}, ensure_ascii=False))
                    return
            attempt = max_attempt(task, "verify-block", vid) + 1
            jid = f"verify-block-{vid}-a{attempt}-{now_stamp()}"
            jobfile = jobs_dir(task) / f"{jid}.json"
            logfile = task / "logs" / f"job-{jid}.log"
            worker_argv = ["worker-verify-block",
                           "--task", str(task), "--block", bid,
                           "--verify-id", vid,
                           "--job-file", str(jobfile), "--attempt", str(attempt),
                           "--timeout", str(getattr(args, "timeout", 1800))]
            if qsub:
                worker_argv += ["--questions", *qsub]
            if getattr(args, "provider", None):
                worker_argv += ["--provider", args.provider]
            if getattr(args, "model", None):
                worker_argv += ["--model", args.model]
            if getattr(args, "pi_bin", None):
                worker_argv += ["--pi-bin", args.pi_bin]
            if getattr(args, "adversarial", False):
                worker_argv.append("--adversarial")
            write_json(jobfile, {
                "id": jid, "kind": "verify-block", "question": vid, "block": bid,
                "verify_id": vid,
                "questions": [c["question"] for c in candidates], "attempt": attempt,
                "model": getattr(args, "model", None) or "",
                "provider": getattr(args, "provider", None) or "",
                "machine": machine["name"] if machine else "",
                "remote_task": map_task_path(task, machine) if machine else "",
                "lease_seconds": int(getattr(args, "timeout", 1800) or 1800),
                "heartbeat_at": now_iso(), "status": "running", "pid": None,
                "started_at": now_iso(), "log": str(logfile), "collected": False,
            })
            pf.trace_event(task, vid, "controller", "dispatch_verify", "", "routed",
                           reason=f"job={jid}", machine=machine["name"] if machine else "")
            proc = spawn_worker(task, machine, worker_argv, logfile)
            update_job(jobfile, pid=proc.pid)
            print(json.dumps({"job": jid, "block": bid, "kind": "verify-block",
                              "machine": machine["name"] if machine else "",
                              "questions": [c["question"] for c in candidates],
                              "attempt": attempt, "pid": proc.pid, "status": "running"},
                             ensure_ascii=False))
            return
        if args.kind != "solve":
            print(json.dumps({"status": "error", "reason": "板块模式支持 solve/verify"}, ensure_ascii=False))
            return
        apply_role_model(args, "solve")
        for p in jobs_dir(task).glob(f"solve-block-{bid}-a*.json"):
            d = read_json(p)
            if d.get("status") == "running":
                try:
                    age = time.time() - p.stat().st_mtime
                except Exception:
                    age = 0
                if age < getattr(args, "timeout", 900):
                    print(json.dumps({"status": "refused", "reason": "板块已有 running 作业",
                                      "job": d.get("id")}, ensure_ascii=False))
                    return
        attempt = max_block_attempt(task, bid) + 1
        jid = f"solve-block-{bid}-a{attempt}-{now_stamp()}"
        jobfile = jobs_dir(task) / f"{jid}.json"
        logfile = task / "logs" / f"job-{jid}.log"
        chain = getattr(args, "chain", None) or block.get("chain")
        if not chain:
            qt = " ".join(
                read_text(task / "questions" / f"{q}.md")[:1200]
                for q in block.get("questions", [])
                if (task / "questions" / f"{q}.md").exists()
            )
            chain = route_chain(qt, block.get("expert"))
        worker_argv = ["worker-solve-block",
                       "--task", str(task), "--block", bid,
                       "--job-file", str(jobfile), "--attempt", str(attempt),
                       "--timeout", str(getattr(args, "timeout", 900)),
                       "--chain", str(chain)]
        if getattr(args, "only_missing", False):
            worker_argv.append("--only-missing")
        if block.get("expert"):
            worker_argv += ["--expert", block["expert"]]
        if getattr(args, "material_root", None):
            worker_argv += ["--material-root", args.material_root]
        if getattr(args, "provider", None):
            worker_argv += ["--provider", args.provider]
        if getattr(args, "model", None):
            worker_argv += ["--model", args.model]
        if getattr(args, "pi_bin", None):
            worker_argv += ["--pi-bin", args.pi_bin]
        write_json(jobfile, {
            "id": jid, "kind": "solve-block", "question": bid, "block": bid,
            "questions": block.get("questions", []), "attempt": attempt,
            "expert": block.get("expert") or "", "chain": chain,
            "status": "running", "pid": None,
            "model": getattr(args, "model", None) or "",
            "provider": getattr(args, "provider", None) or "",
            "machine": machine["name"] if machine else "",
            "remote_task": map_task_path(task, machine) if machine else "",
            "lease_seconds": int(getattr(args, "timeout", 900) or 900),
            "heartbeat_at": now_iso(),
            "started_at": now_iso(), "log": str(logfile), "collected": False,
        })
        pf.trace_event(task, bid, "controller", "dispatch_solve", "", "routed",
                       reason=f"job={jid}", chain=chain,
                       machine=machine["name"] if machine else "")
        proc = spawn_worker(task, machine, worker_argv, logfile)
        update_job(jobfile, pid=proc.pid)
        print(json.dumps({"job": jid, "block": bid, "questions": block.get("questions", []),
                          "attempt": attempt, "pid": proc.pid, "status": "running",
                          "machine": machine["name"] if machine else ""},
                         ensure_ascii=False))
        return
    qid = args.question.upper() if args.question else ""
    if not qid:
        print(json.dumps({"status": "error", "reason": "dispatch 需要 --question 或 --block"}, ensure_ascii=False))
        return
    kind = args.kind
    apply_role_model(args, "solve" if kind == "solve" else "verify")
    expect_version = answer_signature(task, qid) if kind == "verify" else ""
    for p in jobs_dir(task).glob(f"{kind}-{qid}-a*.json"):
        d = read_json(p)
        if d.get("status") == "running":
            try:
                age = time.time() - p.stat().st_mtime
            except Exception:
                age = 0
            if age < getattr(args, "timeout", 900):
                print(json.dumps({"status": "refused", "reason": "已有 running 作业",
                                  "job": d.get("id")}, ensure_ascii=False))
                return
    attempt = next_attempt(task, kind, qid)
    jid = f"{kind}-{qid}-a{attempt}-{now_stamp()}"
    jobfile = jobs_dir(task) / f"{jid}.json"
    logfile = task / "logs" / f"job-{jid}.log"
    chain = getattr(args, "chain", None) if kind == "solve" else ""
    if kind == "solve" and not chain:
        qp = task / "questions" / f"{qid}.md"
        chain = route_chain(read_text(qp)[:1500] if qp.exists() else "",
                            getattr(args, "expert", None))
    worker_argv = ["worker-solve" if kind == "solve" else "worker-verify",
                   "--task", str(task), "--question", qid,
                   "--job-file", str(jobfile),
                   "--attempt", str(attempt),
                   "--timeout", str(getattr(args, "timeout", 900))]
    if kind == "solve":
        worker_argv += ["--chain", str(chain)]
    if getattr(args, "material_root", None):
        worker_argv += ["--material-root", args.material_root]
    if getattr(args, "provider", None):
        worker_argv += ["--provider", args.provider]
    if getattr(args, "model", None):
        worker_argv += ["--model", args.model]
    if getattr(args, "pi_bin", None):
        worker_argv += ["--pi-bin", args.pi_bin]
    if getattr(args, "expert", None):
        worker_argv += ["--expert", args.expert]
    if kind == "verify" and getattr(args, "adversarial", False):
        worker_argv.append("--adversarial")
    if kind == "verify" and expect_version:
        worker_argv += ["--expect-version", expect_version]
    write_json(jobfile, {
        "id": jid, "kind": kind, "question": qid, "attempt": attempt,
        "expert": getattr(args, "expert", None) or "",
        "chain": chain,
        "adversarial": bool(getattr(args, "adversarial", False)),
        "model": getattr(args, "model", None) or "",
        "provider": getattr(args, "provider", None) or "",
        "machine": machine["name"] if machine else "",
        "remote_task": map_task_path(task, machine) if machine else "",
        "answer_version": expect_version,
        "lease_seconds": int(getattr(args, "timeout", 900) or 900),
        "heartbeat_at": now_iso(),
        "status": "running", "pid": None, "started_at": now_iso(),
        "log": str(logfile), "collected": False,
    })
    pf.trace_event(task, qid, "controller", f"dispatch_{kind}", "", "routed",
                   reason=f"job={jid}", chain=chain,
                   machine=machine["name"] if machine else "")
    proc = spawn_worker(task, machine, worker_argv, logfile)
    update_job(jobfile, pid=proc.pid)
    print(json.dumps({"job": jid, "question": qid, "kind": kind, "attempt": attempt,
                      "pid": proc.pid, "status": "running",
                      "machine": machine["name"] if machine else ""},
                     ensure_ascii=False))


def event_snapshot(task: Path) -> dict:
    jobs = {}
    for p in jobs_dir(task).glob("*.json"):
        d = read_json(p)
        jid = str(d.get("id") or p.stem)
        jobs[jid] = {"status": d.get("status", ""), "block": d.get("block", ""),
                     "question": d.get("question", ""), "attempt": d.get("attempt", 0),
                     "finished_at": d.get("finished_at", "")}
    st = load_state(task)
    statuses = {}
    for p in (task / "work").glob("*/status.json"):
        d = read_json(p)
        statuses[p.parent.name.upper()] = {
            "mtime": p.stat().st_mtime, "done": d.get("done") or [],
            "pending": d.get("pending") or [], "suggested": d.get("suggested_action", ""),
            "chains": len(d.get("chains") or []),
        }
    return {"jobs": jobs, "statuses": statuses, "phase": st["fm"].get("phase", ""),
            "revision": st["fm"].get("revision", "")}


def cmd_events(args) -> None:
    """Controller 事件长轮询：Leader 不再 sleep，等状态/作业实际变化。"""
    task = ensure_task(args.task)
    cursor_path = task / "events-cursor.json"
    old = read_json(cursor_path)
    current = event_snapshot(task)
    if not old:
        write_json(cursor_path, current)
        print(json.dumps({"events": [], "baseline": True, **current}, ensure_ascii=False))
        return
    deadline = time.time() + max(1, int(getattr(args, "timeout", 60)))
    while time.time() < deadline:
        current = event_snapshot(task)
        events = []
        old_jobs = old.get("jobs", {})
        for jid, d in current["jobs"].items():
            prev = old_jobs.get(jid)
            if not prev or prev.get("status") != d.get("status"):
                events.append({"kind": "job", "id": jid, **d})
        old_statuses = old.get("statuses", {})
        for bid, d in current.get("statuses", {}).items():
            prev = old_statuses.get(bid)
            if not prev or prev.get("mtime") != d.get("mtime"):
                events.append({"kind": "block_status", "block": bid, **d})
        if current.get("phase") != old.get("phase") or str(current.get("revision")) != str(old.get("revision")):
            events.append({"kind": "state", "phase": current.get("phase"),
                           "revision": current.get("revision")})
        if events:
            write_json(cursor_path, current)
            print(json.dumps({"events": events, "phase": current.get("phase"),
                              "revision": current.get("revision")}, ensure_ascii=False))
            return
        time.sleep(1)
    print(json.dumps({"events": [], "timeout": True, "phase": current.get("phase"),
                      "revision": current.get("revision")}, ensure_ascii=False))


def cmd_jobs(args) -> None:
    task = ensure_task(args.task)
    rows = []
    for p in sorted(jobs_dir(task).glob("*.json"), key=lambda x: x.stat().st_mtime):
        d = read_json(p)
        d["file"] = p.name
        rows.append(d)
    if getattr(args, "json", False):
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return
    print("| job | 题号 | 类型 | 状态 | 尝试 | 开始 | 结果 |")
    print("|---|---|---|---|---|---|---|")
    for d in rows:
        ans = str((d.get("result") or {}).get("answer", ""))[:24]
        print(f"| {d.get('id')} | {d.get('question')} | {d.get('kind')} | {d.get('status')} | {d.get('attempt')} | {d.get('started_at', '')} | {ans} |")


def cmd_collect(args) -> None:
    task = ensure_task(args.task)
    jobs = []
    if getattr(args, "job", None):
        jobs = [jobs_dir(task) / f"{args.job}.json"]
    else:
        for p in sorted(jobs_dir(task).glob("*.json"), key=lambda x: x.stat().st_mtime):
            d = read_json(p)
            if d.get("status") in ("done", "failed") and not d.get("collected"):
                jobs.append(p)
    out = []
    for p in jobs:
        if not p.exists():
            continue
        d = read_json(p)
        if not d:
            continue
        out.append(d)
        if not getattr(args, "peek", False):
            update_job(p, collected=True)
    print(json.dumps(out, ensure_ascii=False, indent=2))


def finish_job(job_file, payload: dict) -> None:
    if not job_file:
        return
    path = Path(job_file)
    if payload.get("status") == "done":
        update_job(path, status="done", finished_at=now_iso(), result=payload)
    else:
        update_job(path, status="failed", finished_at=now_iso(), error=payload.get("error"))


def cmd_worker_solve(args) -> None:
    task = ensure_task(args.task)
    st = load_state(task)
    qid = args.question.upper()
    material_root = getattr(args, "material_root", None) or st["fm"].get("material_root", "")
    try:
        ensure_preflight(task, material_root)
    except Exception:
        pass
    expert = getattr(args, "expert", None)
    chain = getattr(args, "chain", None)
    if not chain or chain not in CHAIN_NAMES:
        qp = task / "questions" / f"{qid}.md"
        chain = route_chain(read_text(qp)[:1500] if qp.exists() else "", expert)
    apply_role_model(args, "solve")
    if getattr(args, "job_file", None):
        try:
            update_job(Path(args.job_file), model=getattr(args, "model", None) or "")
        except Exception:
            pass
    tag = str(getattr(args, "tag", "") or "").strip()
    work_subdir = f"alt-{tag}" if tag else None
    no_commit = bool(getattr(args, "no_commit", False))
    payload = {"question": qid, "kind": "solve", "expert": expert or "",
               "chain": chain, "tag": tag, "model": getattr(args, "model", None) or ""}
    try:
        attempt = args.attempt or next_attempt(task, "solve", qid)
        res, log, elapsed = solve_one(task, qid, material_root, args, attempt,
                                      expert=expert, chain=chain,
                                      work_subdir=work_subdir)
        if no_commit:
            cand = {
                "question": qid, "tag": tag or "alt", "expert": expert or "",
                "chain": chain, "answer": res.get("answer", ""),
                "conf": pf.conf_value(res, default=0.60),
                "level": res.get("level", ""), "status": res.get("status", ""),
                "evidence": res.get("evidence") or [], "commands": res.get("commands") or [],
                "notes": res.get("notes", ""), "log": str(log),
                "elapsed_sec": round(elapsed, 1), "created_at": now_iso(),
            }
            out = task / "work" / qid / f"alt-{tag or 'alt'}.json"
            write_json(out, cand)
            payload.update({"status": "candidate", "attempt": attempt,
                            "candidate": str(out), "answer": cand["answer"],
                            "conf": cand["conf"], "level": cand["level"], "log": str(log)})
        else:
            commit_answer(task, qid, res, log, elapsed, st, expert=expert)
            st["fm"]["phase"] = "solve"
            save_state(task, st)
            payload.update({"status": "done", "attempt": attempt, "answer": res.get("answer"),
                            "answer_status": st["qstatus"].get(qid), "level": res.get("level"),
                            "log": str(log)})
    except Exception as e:
        commit_error(task, qid, f"worker-solve {type(e).__name__}: {e}")
        payload.update({"status": "failed", "error": f"{type(e).__name__}: {e}"})
    finish_job(getattr(args, "job_file", None), payload)
    print(json.dumps(payload, ensure_ascii=False))


def block_checkpoints(task: Path, bid: str) -> dict[str, dict]:
    """读取板块 worker 每完成一题就落盘的 work/<block>/results/QX.json。"""
    out: dict[str, dict] = {}
    d = task / "work" / bid / "results"
    if not d.exists():
        return out
    for p in sorted(d.glob("*.json")):
        try:
            obj = read_json(p)
        except Exception:
            obj = {}
        if not isinstance(obj, dict) or not obj:
            obj = parse_result(read_text(p))
        if not isinstance(obj, dict):
            continue
        q = str(obj.get("question") or p.stem).upper()
        if re.fullmatch(r"Q\d+", q):
            obj["question"] = q
            out[q] = obj
    return out


def latest_block_log(task: Path, bid: str) -> Path | None:
    logs = sorted((task / "logs").glob(f"solve-block-{bid}-*.jsonl"), key=lambda p: p.stat().st_mtime)
    return logs[-1] if logs else None


def cmd_recover_block(args) -> None:
    """Recover answers from a block log when the worker produced <RESULT> but parsing failed."""
    task = ensure_task(args.task)
    block = get_block(task, args.block)
    if not block:
        raise SystemExit(f"板块不存在：{args.block}")
    log = Path(args.log).resolve()
    if not log.exists():
        raise SystemExit(f"日志不存在：{log}")
    text = extract_final_text(read_text(log))
    results = parse_results(text)
    byq = {str(r.get("question", "")).upper(): r for r in results if r.get("question")}
    # 日志没有闭合 RESULT 时，优先用 worker 的逐题检查点补齐。
    for q, obj in block_checkpoints(task, str(block.get("id")).upper()).items():
        byq.setdefault(q, obj)
    st = load_state(task)
    qids = [str(q).upper() for q in block.get("questions", [])]
    committed = {}
    missing = []
    for qid in qids:
        res = byq.get(qid)
        if not res:
            missing.append(qid)
            continue
        commit_answer(task, qid, res, log, 0.0, st, expert=block.get("expert"))
        committed[qid] = res.get("answer", "")
    st["fm"]["phase"] = "solve"
    save_state(task, st)
    print(json.dumps({"block": block.get("id"), "committed": committed,
                      "missing": missing}, ensure_ascii=False, indent=2))


def cmd_worker_solve_block(args) -> None:
    task = ensure_task(args.task)
    block = get_block(task, args.block)
    if not block:
        raise SystemExit(f"板块不存在：{args.block}")
    st = load_state(task)
    material_root = getattr(args, "material_root", None) or st["fm"].get("material_root", "")
    try:
        ensure_preflight(task, material_root)
    except Exception:
        pass
    apply_role_model(args, "solve")
    if getattr(args, "job_file", None):
        try:
            update_job(Path(args.job_file), model=getattr(args, "model", None) or "")
        except Exception:
            pass
    bid = str(block.get("id")).upper()
    qids = [str(q).upper() for q in block.get("questions", [])]
    # 增量重试：只解尚未作答的题，避免超时/失败后整块重做已提交的题。
    # 默认关闭，GUI 手动“重跑板块”仍会重做整块；orchestrate 仅在重试时传 --only-missing。
    if getattr(args, "only_missing", False):
        qids = [q for q in qids
                if read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") == "未作答"]
        if not qids:
            print(json.dumps({"block": block.get("id"), "skipped": True,
                              "reason": "没有未作答题目（增量重试）"}, ensure_ascii=False))
            return
        block = {**block, "questions": qids}
    chain = getattr(args, "chain", None) or block.get("chain")
    if not chain or chain not in CHAIN_NAMES:
        text = " ".join(
            read_text(task / "questions" / f"{q}.md")[:1200]
            for q in qids if (task / "questions" / f"{q}.md").exists()
        )
        chain = route_chain(text, block.get("expert"))
    payload = {"block": bid, "kind": "solve-block", "questions": qids,
               "expert": block.get("expert") or "", "chain": chain,
               "model": getattr(args, "model", None) or "", "answers": {}}
    attempt = args.attempt or (max_block_attempt(task, bid) + 1)
    status_path = task / "work" / bid / "status.json"
    if not status_path.exists():
        write_json(status_path, {
            "block": bid, "done": [], "pending": qids,
            "blockers": [], "requests": [], "context_estimate": 0, "tool_calls": 0,
            "suggested_action": "continue",
            "chains": [{"id": "initial", "questions": qids,
                        "evidence": block.get("rationale", "initial block scan"),
                        "state": "open"}],
        })
    results: list[dict] = []
    log: Path | None = None
    elapsed = 0.0
    error: Exception | None = None
    stop_monitor = threading.Event()
    monitor_committed: set[str] = set()

    def monitor_checkpoints() -> None:
        """板块运行中增量提交检查点，让 GUI/答案区不必等整块结束。"""
        while not stop_monitor.wait(5):
            try:
                for q, obj in block_checkpoints(task, bid).items():
                    if q in monitor_committed:
                        continue
                    cur, _ = read_fm(task / "answers" / f"{q}.md")
                    if cur.get("status", "未作答") not in ("未作答", "证据不足"):
                        continue
                    src = latest_block_log(task, bid) or (task / "logs" / f"checkpoint-{bid}.jsonl")
                    commit_answer(task, q, obj, src, 0.0, st, expert=block.get("expert"))
                    monitor_committed.add(q)
                    save_state(task, st)
            except Exception:
                pass

    monitor = threading.Thread(target=monitor_checkpoints, name=f"checkpoint-{bid}", daemon=True)
    monitor.start()
    try:
        results, log, elapsed = solve_block(task, block, material_root, args, attempt, chain=chain)
    except Exception as e:
        error = e
    finally:
        stop_monitor.set()
        monitor.join(timeout=5)
    # 超时/失败时，worker 逐题落盘的检查点仍然可以提交，避免整块归零。
    checkpoints = block_checkpoints(task, bid)
    byq = {str(r.get("question", "")).upper(): r for r in results if r.get("question")}
    for q, obj in checkpoints.items():
        byq.setdefault(q, obj)  # 最终完整输出优先，缺失时用检查点
    source_log = log or latest_block_log(task, bid) or (task / "logs" / f"checkpoint-{bid}.jsonl")
    missing = []
    for qid in qids:
        res = byq.get(qid)
        if not res:
            missing.append(qid)
            commit_error(task, qid, f"板块 {bid} 未返回 {qid} 的 <RESULT>")
            continue
        commit_answer(task, qid, res, source_log, elapsed, st, expert=block.get("expert"))
        payload["answers"][qid] = {
            "answer": res.get("answer", ""),
            "status": st["qstatus"].get(qid, ""),
            "level": res.get("level", ""),
        }
    if error is not None and not payload["answers"]:
        commit_error(task, bid, f"worker-solve-block {type(error).__name__}: {error}")
        payload.update({"status": "failed", "error": f"{type(error).__name__}: {error}",
                        "attempt": attempt})
    else:
        st["fm"]["phase"] = "solve"
        save_state(task, st)
        payload.update({"status": "done", "attempt": attempt, "partial": bool(missing),
                        "missing": missing, "elapsed_sec": round(elapsed, 1),
                        "log": str(source_log), "recovered_checkpoints": len(checkpoints)})
        if missing:
            payload["warning"] = f"板块 {bid} 缺少题号：{', '.join(missing)}"
        if error is not None:
            payload["warning"] = (payload.get("warning", "") +
                                  f"；运行异常但已从检查点恢复 {len(payload['answers'])} 题：{error}").strip("；")
    finish_job(getattr(args, "job_file", None), payload)
    print(json.dumps(payload, ensure_ascii=False))


def cmd_worker_verify(args) -> None:
    task = ensure_task(args.task)
    st = load_state(task)
    qid = args.question.upper()
    material_root = getattr(args, "material_root", None) or st["fm"].get("material_root", "")
    apply_role_model(args, "verify")
    if getattr(args, "job_file", None):
        try:
            update_job(Path(args.job_file), model=getattr(args, "model", None) or "")
        except Exception:
            pass
    expected = str(getattr(args, "expect_version", "") or "")
    payload = {"question": qid, "kind": "verify",
               "model": getattr(args, "model", None) or "",
               "expected_version": expected,
               "adversarial": bool(getattr(args, "adversarial", False))}
    try:
        if expected and answer_signature(task, qid) != expected:
            raise RuntimeError("候选答案已变化，验证作业失效（stale before）")
        attempt = args.attempt or next_attempt(task, "verify", qid)
        res, log, elapsed = verify_one(task, qid, material_root, args, attempt,
                                       adversarial=bool(getattr(args, "adversarial", False)))
        if expected and answer_signature(task, qid) != expected:
            raise RuntimeError("候选答案在验证期间变化，丢弃本次验证（stale after）")
        batch = f"BATCH-{now_stamp()}"
        append_text(task / "verification.md",
                    f"## {batch} START\n\n- 模式：独立复核（worker 单题）\n- 题目：{qid}\n"
                    f"- 对抗：{'是' if getattr(args, 'adversarial', False) else '否'}\n- 时间：{now_iso()}\n")
        commit_verify(task, qid, res, log, elapsed, st, batch)
        append_text(task / "verification.md", f"## {batch} COMPLETE\n\n- 时间：{now_iso()}\n")
        st["fm"]["phase"] = "verify"
        save_state(task, st)
        payload.update({"status": "done", "attempt": attempt, "verdict": res.get("verdict"),
                        "answer": res.get("final_answer"), "answer_status": st["qstatus"].get(qid),
                        "level": res.get("level"), "log": str(log)})
    except Exception as e:
        commit_error(task, qid, f"worker-verify {type(e).__name__}: {e}")
        payload.update({"status": "failed", "error": f"{type(e).__name__}: {e}"})
    finish_job(getattr(args, "job_file", None), payload)
    print(json.dumps(payload, ensure_ascii=False))


def block_verify_candidates(task: Path, block: dict) -> list[dict]:
    out = []
    for q in block.get("questions", []):
        q = str(q).upper()
        fm, _ = read_fm(task / "answers" / f"{q}.md")
        if fm.get("status", "未作答") not in VERIFY_STATUSES:
            continue
        if not fm.get("answer") and fm.get("status") != "证据不足":
            continue
        out.append({"question": q, "answer": fm.get("answer", ""), "level": fm.get("level", "L1"),
                    "evidence_refs": fm.get("evidence_refs", "")})
    return out


def cmd_worker_verify_block(args) -> None:
    task = ensure_task(args.task)
    block = get_block(task, args.block)
    if not block:
        raise SystemExit(f"板块不存在：{args.block}")
    st = load_state(task)
    material_root = getattr(args, "material_root", None) or st["fm"].get("material_root", "")
    apply_role_model(args, "verify")
    candidates = block_verify_candidates(task, block)
    qsub = [str(q).upper() for q in (getattr(args, "questions", None) or [])]
    if qsub:
        candidates = [c for c in candidates if c["question"] in qsub]
    bid = str(getattr(args, "verify_id", None) or block.get("id")).upper()
    block = {**block, "id": bid, "questions": [c["question"] for c in candidates]}
    payload = {"block": bid, "kind": "verify-block", "questions": [c["question"] for c in candidates],
               "answers": {}, "model": getattr(args, "model", None) or ""}
    if not candidates:
        payload.update({"status": "done", "skipped": True, "reason": "没有待验证题目"})
        finish_job(getattr(args, "job_file", None), payload)
        print(json.dumps(payload, ensure_ascii=False))
        return
    before = {c["question"]: answer_signature(task, c["question"]) for c in candidates}
    try:
        attempt = args.attempt or next_attempt(task, "verify-block", bid)
        results, log, elapsed = verify_block(task, block, material_root, args, candidates, attempt,
                                             adversarial=bool(getattr(args, "adversarial", False)))
        byq = {str(r.get("question", "")).upper(): r for r in results if r.get("question")}
        batch = f"BATCH-{now_stamp()}"
        append_text(task / "verification.md",
                    f"## {batch} START\n\n- 模式：块级独立复核（{bid}）\n"
                    f"- 题目：{','.join(payload['questions'])}\n- 时间：{now_iso()}\n")
        missing = []
        stale = []
        for c in candidates:
            q = c["question"]
            res = byq.get(q)
            if not res:
                missing.append(q)
                commit_error(task, q, f"块 {bid} 未返回 {q} 的验证 <RESULT>")
                continue
            if answer_signature(task, q) != before[q]:
                stale.append(q)
                commit_error(task, q, f"{q} 候选答案在验证期间变化，丢弃本次验证")
                continue
            commit_verify(task, q, res, log, elapsed, st, batch)
            payload["answers"][q] = {"verdict": res.get("verdict"), "status": st["qstatus"].get(q),
                                     "answer": res.get("final_answer"), "level": res.get("level")}
        append_text(task / "verification.md", f"## {batch} COMPLETE\n\n- 时间：{now_iso()}\n")
        st["fm"]["phase"] = "verify"
        save_state(task, st)
        payload.update({"status": "done", "attempt": attempt, "missing": missing, "stale": stale,
                        "elapsed_sec": round(elapsed, 1), "log": str(log)})
    except Exception as e:
        commit_error(task, bid, f"worker-verify-block {type(e).__name__}: {e}")
        payload.update({"status": "failed", "error": f"{type(e).__name__}: {e}"})
    finish_job(getattr(args, "job_file", None), payload)
    print(json.dumps(payload, ensure_ascii=False))


def cmd_rework(args) -> None:
    task = ensure_task(args.task)
    st = load_state(task)
    qid = args.question.upper()
    fm, body = read_fm(task / "answers" / f"{qid}.md")
    old = fm.get("answer", "")
    old_status = str(fm.get("status", "未作答"))
    if old:
        fm["previous_answer"] = old
    fm.update({"answer": "", "status": "未作答", "level": "L0", "reworked_at": now_iso()})
    for key in ("verifier_verdict", "verified_at", "verify_hetero", "verify_cross",
                "verify_format", "verify_passed", "low_conf", "multi_solution",
                "multi_answer", "multi_conf", "multi_at", "multi_tag"):
        fm.pop(key, None)
    write_fm(task / "answers" / f"{qid}.md", fm, body)
    st["qstatus"][qid] = "未作答"
    append_text(task / "errors.md",
                f"## REWORK-{qid}-{now_stamp()}\n\n- 时间：{now_iso()}\n- 题目：{qid}\n"
                f"- 原答案：`{old}`\n- 原因：{args.reason or '主控要求重做'}\n")
    pf.trace_event(task, qid, "leader", "rework", old_status, "未作答",
                   reason=args.reason or "主控要求重做")
    save_state(task, st)
    print(json.dumps({"question": qid, "status": "rework", "previous_answer": old}, ensure_ascii=False))


def cmd_adjudicate(args) -> None:
    """人工裁定：写入答案/状态，用于解决 conflict/insufficient 或标为用户确认。"""
    task = ensure_task(args.task)
    st = load_state(task)
    qid = args.question.upper()
    fm, body = read_fm(task / "answers" / f"{qid}.md")
    old = fm.get("answer", "")
    old_status = str(fm.get("status", "未作答"))
    new = args.answer if args.answer is not None else old
    new, format_note = normalize_answer(task, qid, new)
    status = args.status
    if status not in ("已验证", "用户确认不需验证", "证据不足", "存在冲突"):
        raise SystemExit(f"adjudicate 不支持的状态：{status}")
    if old and new != old:
        fm["previous_answer"] = old
    fm.update({
        "answer": new,
        "status": status,
        "level": args.level or fm.get("level", "L2"),
        "adjudicated_at": now_iso(),
        "adjudication_reason": args.reason or "",
    })
    # 人工降级后不能保留原来的高置信：未验证/冲突/不足必须有对应的置信上限。
    try:
        old_conf = float(fm.get("conf") or 0.60)
    except Exception:
        old_conf = 0.60
    if status == "证据不足":
        old_conf = min(old_conf, 0.60)
    elif status == "存在冲突":
        old_conf = min(old_conf, 0.79)
    elif status == "已验证":
        old_conf = max(old_conf, 0.80)
    fm["conf"] = f"{old_conf:.2f}"
    fm["confidence_label"] = pf.conf_label(old_conf)
    fm["low_conf"] = "yes" if (status != "已验证" or old_conf < 0.80) else "no"
    if format_note:
        fm["format_normalized"] = "yes"
        fm["format_note"] = format_note
    body = "## 解题笔记\n\n" + cur_body_note(task, qid) + \
           "\n\n## 人工裁定\n\n" + (args.reason or "（无）") + "\n"
    write_fm(task / "answers" / f"{qid}.md", fm, body)
    st["qstatus"][qid] = status
    append_text(task / "verification.md",
                f"### ADJUDICATE {qid}\n\n- 时间：{now_iso()}\n"
                f"- 旧答案：`{old}`\n- 新答案：`{new}`\n"
                f"- 状态：{status}\n- 理由：{args.reason or '（无）'}\n")
    save_state(task, st)
    pf.append_answer(task, {
        "qid": qid, "ans": new, "conf": pf.conf_value(fm, default=None),
        "method": "human-adjudication", "verify": None,
        "status": status, "actor": "adjudicator",
        "reason": args.reason or "", "previous_answer": old,
    })
    pf.trace_event(task, qid, "adjudicator", "adjudicate", old_status, status,
                   reason=args.reason or "")
    print(json.dumps({"question": qid, "answer": new, "status": status}, ensure_ascii=False))


def cmd_escalate(args) -> None:
    """Leader 的 escalate 动作：转 open_ended 或转人工，不直接改答案。"""
    task = ensure_task(args.task)
    st = load_state(task)
    qid = args.question.upper()
    fm, body = read_fm(task / "answers" / f"{qid}.md")
    old_status = str(fm.get("status", "未作答"))
    fm["escalated_at"] = now_iso()
    fm["escalation_to"] = args.to
    fm["escalation_reason"] = args.reason or ""
    if args.to == "open_ended":
        fm["chain"] = "open_ended"
        if fm.get("status") in ("已验证", "用户确认不需验证"):
            fm["status"] = "未验证"
        st["qstatus"][qid] = fm.get("status", "未验证")
        write_fm(task / "answers" / f"{qid}.md", fm, body)
        append_text(task / "errors.md",
                    f"## ESCALATE-{qid}-{now_stamp()}\n\n- 时间：{now_iso()}\n"
                    f"- 方向：open_ended\n- 原因：{args.reason or '形态不符/连续失败'}\n")
        pf.trace_event(task, qid, "leader", "escalate", old_status,
                       str(fm.get("status", "未验证")), reason=args.reason or "open_ended")
        save_state(task, st)
        if getattr(args, "dispatch", False):
            ns = argparse.Namespace(
                task=str(task), question=qid, block=None, kind="solve",
                verify_id=None, verify_questions=None, expert=None, chain="open_ended",
                material_root=None, adversarial=False, model_mode=None,
                timeout=int(getattr(args, "timeout", 900) or 900),
                provider=getattr(args, "provider", None),
                model=getattr(args, "model", None),
                pi_bin=getattr(args, "pi_bin", None),
            )
            cmd_dispatch(ns)
    else:
        fm["status"] = "证据不足"
        write_fm(task / "answers" / f"{qid}.md", fm, body)
        st["qstatus"][qid] = "证据不足"
        append_text(task / "errors.md",
                    f"## ESCALATE-{qid}-{now_stamp()}\n\n- 时间：{now_iso()}\n"
                    f"- 方向：human\n- 原因：{args.reason or '需要人工'}\n")
        pf.trace_event(task, qid, "leader", "escalate", old_status, "证据不足",
                       reason=args.reason or "human")
        save_state(task, st)
    print(json.dumps({"question": qid, "to": args.to, "status": fm.get("status", ""),
                      "reason": args.reason or ""}, ensure_ascii=False))


def cmd_session_cmd(args) -> None:
    task = ensure_task(args.task)
    if args.role == "leader":
        sid = "leader"
    else:
        if getattr(args, "block", None):
            qid = args.block.upper()
        else:
            qid = (args.question or "Q1").upper()
        sid = f"{qid}-{args.phase}-a{args.attempt}"
    print(f'pi --session-dir "{task / "sessions"}" --session-id {sid}')


# ---------------------------------------------------------------------------
# Leader Agent（大脑）：自主规划、派活、复核、改派
# ---------------------------------------------------------------------------

def build_leader_prompt(task: Path, args) -> str:
    st = load_state(task)
    material = st["fm"].get("material_root", "")
    py = sys.executable
    ctl = str(CTL_PATH)
    common = ""
    if getattr(args, "pi_bin", None):
        common += f' --pi-bin "{args.pi_bin}"'
    return f"""你是 π-forensics 的任务主控 Agent（队长）。你的职责是完全自主地完成取证任务，并保持过程可观察、可接管。

任务目录：{task}
检材根目录：{material or "（未指定）"}
你的 pi 会话 ID：leader（保存在任务目录 sessions/ 下，人类可以随时接管）

# 你只能通过下列命令调度（用 bash 执行；不要手动运行 pi，不要直接编辑 answers/state/next/commands/findings/verification.md）

查看状态（JSON）：
  "{py}" -I "{ctl}" status --task "{task}" --json

派发解题作业（后台执行，立即返回 job id）：
  "{py}" -I "{ctl}" dispatch --task "{task}" --kind solve --question QX{common}

写入板块划分（Leader 先分析检材/题目，把题目按专家域分成板块）：
  "{py}" -I "{ctl}" blocks-set --task "{task}" --json '[{{"id":"B1","title":"Linux基础","expert":"linux","questions":["Q1","Q2"],"rationale":"..."}}]'

查看板块：
  "{py}" -I "{ctl}" blocks-list --task "{task}" --json

生成/刷新全局证据地图（先做一次）：
  "{py}" -I "{ctl}" case-map --task "{task}"

查看 worker 状态/阻塞/建议：
  "{py}" -I "{ctl}" block-status --task "{task}" --block B1 --json

动态拆分/合并/移动题目（根据 status，不要一次分死）：
  "{py}" -I "{ctl}" blocks-revise --task "{task}" --json '{{"ops":[...]}}'

按 worker 汇报的证据链自动拆分（先 --dry-run 看 ops）：
  "{py}" -I "{ctl}" blocks-auto-split --task "{task}" --block B3 --dry-run
  "{py}" -I "{ctl}" blocks-auto-split --task "{task}" --block B3

按板块派发（同一个专家会话解整个板块，强烈推荐）：
  "{py}" -I "{ctl}" dispatch --task "{task}" --kind solve --block B1{common}

块级验证作业（一个板块一个 verifier，优先使用）：
  "{py}" -I "{ctl}" dispatch --task "{task}" --kind verify --block B1{common}

单题验证（只用于补验证个别高风险题）：
  "{py}" -I "{ctl}" dispatch --task "{task}" --kind verify --question QX{common}

查看作业队列（JSON，含 running/done/failed）：
  "{py}" -I "{ctl}" jobs --task "{task}" --json

等待 controller 事件（推荐；不要用 shell sleep 轮询）：
  "{py}" -I "{ctl}" events --task "{task}" --timeout 60

收取已完成作业的结果（JSON）：
  "{py}" -I "{ctl}" collect --task "{task}"

重做某题（清空答案，保留历史）：
  "{py}" -I "{ctl}" rework --task "{task}" --question QX --reason "原因"

升级（转 open_ended 或转人工；不直接改答案）：
  "{py}" -I "{ctl}" escalate --task "{task}" --question QX --to open_ended --reason "形态不符/连续失败" [--dispatch]
  "{py}" -I "{ctl}" escalate --task "{task}" --question QX --to human --reason "需要人工"

收敛：全部题验证通过后，输出 <LEADER_DONE>。外层 controller 会自动 finalize；
Leader 无权调用 finalize（受限动作空间）。

生成上下文简报（文件即记忆；上下文变长时先跑它）：
  "{py}" -I "{ctl}" brief --task "{task}"

上下文用量自检：
  "{py}" -I "{ctl}" brief-check --task "{task}" --limit 120000

工具与专家：
  "{py}" -I "{ctl}" toolbox --json

派发时按题型指定专家（disk/linux/windows/memory/network/media/docs/reverse/stego/toolbox）：
  "{py}" -I "{ctl}" dispatch --task "{task}" --kind solve --question QX --expert linux

高风险板块对抗验证（金额/统计/关键结论）：
  "{py}" -I "{ctl}" dispatch --task "{task}" --kind verify --block B1 --adversarial

咨询请求审批（每轮轮询 jobs 后顺带处理）：
  "{py}" -I "{ctl}" consult-list --task "{task}" --json
  "{py}" -I "{ctl}" consult-approve --task "{task}" --id REQ-...
  "{py}" -I "{ctl}" consult-reject --task "{task}" --id REQ-... --reason "原因"

读题/读日志：直接用 read/grep/ls/bash 查看 questions/、logs/、work/、jobs/、consult/。

# 工作流程（必须遵守）
1. 先 `status --json` + 读 questions/ 与 important/INFO.md；运行一次 `case-map`，再 `ls` 检材根目录，按证据链/应用/用户/主机建立初始依赖图。
2. **动态分块**：板块是调度单位，不是信息边界。通常 4–10 题，强相关可到 20 题左右；不要为了小块硬拆证据链。没有固定块数，按题目依赖和 worker 反馈调整。每块指定一个 `expert`，同一板块共享一个 session。
3. 逐板块 `dispatch --kind solve --block BK`；同一板块只允许一个 running 作业；不同板块可并行，**同时最多 {args.max_parallel} 个 running**。用 `events --timeout 60` 等 controller 状态变化，再 `collect`/`block-status`；**不要用 shell sleep 轮询**。板块作业结果包含 `answers`/`missing`，缺题单独补派。
4. **根据反馈重平衡**：读 `work/<block>/status.json` 的 `chains`；出现 `suggested_action=split`、`context_estimate` 过高、进度停滞或某条证据链卡住时，优先 `blocks-auto-split --block BK --dry-run` 看按证据链的拆法，再执行；需要人工指定时用 `blocks-revise`。不要等作业超时才拆。有 `requests`（如服务器密码）时先查 `case-map/credentials.index`，找不到再转 consult。
5. 失败或证据不足：读该题/该板块的 logs/work，决定是否 `rework` 后重新 dispatch；同一题最多重做 2 次。
6. verify 不是“最后一道门”：solve 板块完成后即可 `dispatch --kind verify --block BK`；块级 verifier 共享该板块证据提取，但逐题独立判定。高风险题再加单题 `--adversarial`。答案版本变化时旧 verify 结果必须重跑。
7. 验证失败或冲突：`rework` 后重新走解题+验证。
8. 全部验证通过后：输出 <LEADER_DONE>，由外层 controller 自动 finalize；不要自己调用 finalize/verify/提交。

# 规则
- 不得绕过 dispatch 直接让 worker 改状态；不得伪造答案；不得跳过验证。
- 每一步决策追加到 leader-log.md（时间、动作、理由、job id）。
- **controller 事件驱动**：用 `events --timeout 60` 等待作业/状态变化；不要用 shell `sleep` 轮询。`events` 返回 job/state 变化事件，Leader 据此决策。
- 每次 dispatch/collect 后核对 `status --json`，发现状态漂移立即停止并记录。
- 人类可能在 GUI 里随时插话询问；回答要基于文件事实。
- 每轮轮询 jobs 后检查 `consult-list`：pending 请求要么批准（approve）要么拒绝（reject），并记录理由；批准的请求会异步执行，结果在 consult/<id>.json。
- 专家路由：先 `toolbox --json` 看可用工具与专家；每个板块的 `expert` 选一个主专家（disk/linux/windows/memory/mobile/network/media/docs/reverse/crypto/stego/ir/toolbox）；不确定就用 toolbox。
- 金额/统计/高风险题：验证时加 `--adversarial`（验证者会尝试推翻答案）。
- 上下文自检：每完成一批后运行 `brief-check --limit 120000`；若 trigger=true，运行 `brief`，然后执行 `echo handoff > brief-handoff.flag`，输出 `<NEED_REINCARNATE>` 并结束本轮（外层 watch 会用 --from-brief 自动接力，不要硬撑上下文）。
- 结束时输出 <LEADER_DONE> 块，包含：完成数/验证数/未完成题/关键决策/耗时感受。"""


def mark_gui_leader(task: Path, status: str) -> None:
    """GUI 直接启动的 Leader 进程结束时同步状态；watch 的 pid 不同则不处理。"""
    jf = task / "jobs" / "leader-gui.json"
    if not jf.exists():
        return
    d = read_json(jf)
    if d.get("status") == "running" and d.get("pid") == os.getpid():
        d.update({"status": status, "finished_at": now_iso()})
        write_json(jf, d)


def cmd_agent(args) -> None:
    task = ensure_task(args.task)
    ensure_case_map(task)
    apply_role_model(args, "leader")
    if getattr(args, "max_parallel", None) is None:
        args.max_parallel = mode_workers(getattr(args, "model_mode", None))
    (task / "sessions").mkdir(exist_ok=True)
    jobs_dir(task)
    st = load_state(task)
    brief = build_brief(task, st)
    write_text(task / "brief.md", brief)
    sid = getattr(args, "session_id", None) or "leader"
    prompt = build_leader_prompt(task, args)
    if getattr(args, "from_brief", False):
        sid = args.session_id or f"leader-r-{now_stamp()}"
        prompt = prompt + "\n\n# 当前上下文简报（已压缩，文件即记忆）\n\n" + brief + \
                 "\n\n请从这份简报继续任务，不要重复已完成的工作；仍然通过 dispatch/jobs/collect 调度。"
    try:
        text, log = run_pi(task, prompt, [LEADER_SKILL], args, f"leader-{sid}", session_id=sid,
                           tools="bash,read,grep,find,ls",
                           env_extra={"PF_LEADER_POLICY": "1"})
    except Exception as e:
        append_text(task / "errors.md", f"## LEADER-ERROR-{now_stamp()}\n\n- 时间：{now_iso()}\n- 错误：{type(e).__name__}: {e}\n")
        mark_gui_leader(task, "failed")
        print(f"[agent] Leader 运行失败：{e}")
        raise SystemExit(1)
    append_text(task / "leader-log.md", f"\n## LEADER-RUN {now_iso()} | session={sid}\n\n{text}\n\n- 原始事件流：`{log}`\n")
    mark_gui_leader(task, "done")
    print(text)
    # D1：Leader 不直接 finalize；全部题收敛后由外层程序汇总。
    if not getattr(args, "no_auto_finalize", False):
        st2 = load_state(task)
        qids = all_qids(task)
        if all(st2["qstatus"].get(q) in ("已验证", "用户确认不需验证") for q in qids):
            try:
                cmd_finalize(argparse.Namespace(
                    task=str(task), include_skipped=True, allow_unverified=False,
                    allow_audit_gaps=False, allow_low_conf=False))
            except SystemExit as e:
                print(f"[agent] 自动 finalize 被门禁阻止（exit={e.code}）；"
                      f"请运行 verify-audit / 补验证后再 finalize。")
    print(f"\n[agent] Leader 结束；会话：{sid}；事件流：{log}")


# ---------------------------------------------------------------------------
# 上下文压缩：brief（文件即记忆）与 Leader 续接
# ---------------------------------------------------------------------------

def build_brief(task: Path, st: dict) -> str:
    qids = all_qids(task)
    lines = [
        f"# 任务简报（brief）— {task.name}",
        "",
        f"- 生成时间：{now_iso()}",
        f"- 阶段：{st['fm'].get('phase', '')}",
        f"- 检材：{st['fm'].get('material_root', '') or '未指定'}",
        f"- Case Map：{case_map_summary(task)}",
        "",
        "## 题目与答案现状",
        "",
        "| 题号 | 状态 | 等级 | 答案 | 证据 |",
        "|---|---|---|---|---|",
    ]
    for q in qids:
        af, _ = read_fm(task / "answers" / f"{q}.md")
        lines.append(f"| {q} | {af.get('status', '未作答')} | {af.get('level', 'L0')} | `{str(af.get('answer', ''))[:60]}` | {af.get('evidence_refs', '')} |")
    blocks = load_blocks(task).get("blocks", [])
    if blocks:
        lines += ["", "## 板块", "", "| 板块 | 专家 | 题号 |", "|---|---|---|"]
        for b in blocks:
            lines.append(f"| {b.get('id')} · {b.get('title','')} | {b.get('expert','') or '-'} | {', '.join(b.get('questions', []))} |")
    err = read_text(task / "errors.md") if (task / "errors.md").exists() else ""
    if err.strip():
        lines += ["", "## 未决问题 / 错误（尾部）", "", "```", err.strip()[-1500:], "```"]
    ll = read_text(task / "leader-log.md") if (task / "leader-log.md").exists() else ""
    if ll.strip():
        lines += ["", "## 最近决策（尾部）", "", "```", ll.strip()[-2500:], "```"]
    lines += ["", "## 下一步", "", "- 按 next.md 与任务队列继续；不要重复已收敛的题。"]
    return "\n".join(lines) + "\n"


def cmd_brief(args) -> None:
    task = ensure_task(args.task)
    st = load_state(task)
    text = build_brief(task, st)
    write_text(task / "brief.md", text)
    if getattr(args, "print", False):
        print(text)
    else:
        print(str(task / "brief.md"))


# ---------------------------------------------------------------------------
# GUI/终端会话：和 Leader 或某个 worker 直接对话
# ---------------------------------------------------------------------------

def cmd_chat(args) -> None:
    task = ensure_task(args.task)
    sid = args.session or "leader"
    msg = args.message
    if not msg:
        raise SystemExit("需要 --message")
    if sid == "leader":
        skills = [LEADER_SKILL]
    elif "-verify-" in sid:
        skills = [VERIFY_SKILL]
    else:
        skills = [SOLVE_SKILL]
    text, log = run_pi(task, msg, skills, args, f"chat-{sid}", session_id=sid,
                       tools=("bash,read,grep,find,ls" if sid == "leader" else "read,bash,write,grep,find,ls"))
    append_text(task / "chat-log.md",
                f"## {now_iso()} | human -> {sid}\n\n{msg}\n\n### reply\n\n{text}\n")
    print(text)


# ---------------------------------------------------------------------------
# 跨专项咨询（consult）：调用其他 agent 能力，只传递精简上下文
# ---------------------------------------------------------------------------

def build_consult_prompt(task: Path, frm: str, need: str, files: list) -> str:
    st = load_state(task)
    material = st["fm"].get("material_root", "")
    file_block = "\n".join(f"- {f}" for f in files) if files else "（未指定，请只根据问题文字回答）"
    return f"""你是 π-forensics 的专项咨询 agent。只回答下面这一个问题，不要扩展任务。

任务目录：{task}
检材根目录：{material or "（未指定）"}
发起方：{frm}
问题：{need}
可参考的文件（相对任务目录或绝对路径）：
{file_block}

规则：
1. 只回答该问题；需要读文件时直接读，不要猜测。
2. 不修改任何状态文件、answers、commands、findings、verification。
3. 输出且只输出一个 <CONSULT_RESULT> 块：
<CONSULT_RESULT>
{{"answer": "结论", "evidence": [{{"ref": "文件或命令", "detail": "依据"}}], "confidence": "high|medium|low", "boundary": "适用边界/注意事项"}}
</CONSULT_RESULT>"""


def parse_consult_result(text: str) -> dict:
    m = re.search(r"<CONSULT_RESULT>\s*(\{.*?\})\s*</CONSULT_RESULT>", text, re.S)
    if m:
        try:
            return json.loads(m.group(1))
        except Exception:
            pass
    return {"answer": text.strip()[-800:], "evidence": [], "confidence": "low", "boundary": "未按格式输出"}


def cmd_consult(args) -> None:
    task = ensure_task(args.task)
    apply_role_model(args, "consult")
    depth = int(os.environ.get("PF_CONSULT_DEPTH", "0"))
    if depth >= 2:
        print(json.dumps({"status": "refused", "reason": "consult 嵌套深度超限（>2）"}, ensure_ascii=False))
        return
    sid = f"consult-{args.frm}-{now_stamp()}"
    try:
        text, log = run_pi(task, build_consult_prompt(task, args.frm, args.need, args.files or []),
                           [CONSULT_SKILL], args, f"consult-{args.frm}",
                           session_id=sid, env_extra={"PF_CONSULT_DEPTH": str(depth + 1)},
                           tools="read,bash,grep,find,ls")
        payload = parse_consult_result(text)
        payload.update({"status": "done", "from": args.frm, "session": sid, "log": str(log)})
    except Exception as e:
        payload = {"status": "failed", "from": args.frm, "error": f"{type(e).__name__}: {e}"}
    print(json.dumps(payload, ensure_ascii=False))


# ---------------------------------------------------------------------------
# 异步咨询：worker 提交请求 -> Leader 审批 -> 专项 agent 执行
# ---------------------------------------------------------------------------

def consult_dir(task: Path) -> Path:
    d = task / "consult"
    d.mkdir(parents=True, exist_ok=True)
    return d


def consult_items(task: Path) -> list[dict]:
    items = []
    for p in sorted(consult_dir(task).glob("*.json"), key=lambda x: x.stat().st_mtime):
        d = read_json(p)
        if d:
            d["file"] = p.name
            items.append(d)
    return items


def cmd_consult_request(args) -> None:
    task = ensure_task(args.task)
    files = list(args.files or [])
    h = pf.req_hash(args.need, files)
    items = consult_items(task)
    # 1) 去重：同一 need+files 已有 pending/running/done，直接复用。
    for it in items:
        ih = str(it.get("hash") or pf.req_hash(it.get("need", ""), it.get("files") or []))
        if ih != h:
            continue
        if it.get("status") in ("pending", "running", "done"):
            out = {"request": it.get("id"), "status": it.get("status"),
                   "dedup": True, "hash": h}
            if it.get("status") == "done":
                out["result"] = it.get("result")
                out["cached"] = True
            print(json.dumps(out, ensure_ascii=False))
            return
    # 2) 同题限流：pending/running/done 合计 ≤3。
    same = [x for x in items if x.get("from") == args.frm
            and x.get("status") in ("pending", "running", "done")]
    if len(same) >= 3 and not getattr(args, "force", False):
        print(json.dumps({"status": "refused", "reason": "同一题 consult 请求已达 3 次",
                          "from": args.frm, "count": len(same)}, ensure_ascii=False))
        return
    # 3) 深度限制：consult 内再 consult 最多 2 层。
    depth = int(os.environ.get("PF_CONSULT_DEPTH", "0"))
    if depth >= 2:
        print(json.dumps({"status": "refused", "reason": "consult 嵌套深度超限（>2）",
                          "depth": depth}, ensure_ascii=False))
        return
    cid = f"REQ-{now_stamp()}-{args.frm}-{h[:6]}"
    req = {"id": cid, "from": args.frm, "need": args.need, "files": files,
           "hash": h, "depth": depth, "status": "pending",
           "reason": getattr(args, "reason", "") or "",
           "urgency": getattr(args, "urgency", "normal") or "normal",
           "created_at": now_iso()}
    write_json(consult_dir(task) / f"{cid}.json", req)
    pf.append_req(task, {**req, "rid": cid, "event": "request"})
    print(json.dumps({"request": cid, "status": "pending", "hash": h,
                      "dedup": False}, ensure_ascii=False))


def cmd_consult_list(args) -> None:
    task = ensure_task(args.task)
    items = consult_items(task)
    if getattr(args, "json", False):
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return
    print("| 请求 | 发起 | 状态 | 问题 |")
    print("|---|---|---|---|")
    for d in items:
        print(f"| {d.get('id')} | {d.get('from')} | {d.get('status')} | {str(d.get('need', ''))[:40]} |")


def cmd_consult_approve(args) -> None:
    task = ensure_task(args.task)
    p = consult_dir(task) / f"{args.id}.json"
    req = read_json(p)
    if not req:
        raise SystemExit(f"请求不存在：{args.id}")
    if req.get("status") != "pending":
        raise SystemExit(f"请求状态不是 pending：{req.get('status')}")
    req.update({"status": "running", "approved_by": args.by or "leader", "approved_at": now_iso()})
    write_json(p, req)
    pf.append_req(task, {**req, "rid": args.id, "event": "approve"})
    log = task / "logs" / f"consult-{args.id}.log"
    with open(log, "w", encoding="utf-8") as lf:
        proc = subprocess.Popen([sys.executable, "-I", str(CTL_PATH), "consult-run",
                                 "--task", str(task), "--id", args.id],
                                cwd=str(task), stdout=lf, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL,
                                env=child_env(), **_detached_popen_kw())
    req["pid"] = proc.pid
    write_json(p, req)
    print(json.dumps({"request": args.id, "status": "running", "pid": proc.pid}, ensure_ascii=False))


def cmd_consult_reject(args) -> None:
    task = ensure_task(args.task)
    p = consult_dir(task) / f"{args.id}.json"
    req = read_json(p)
    if not req:
        raise SystemExit(f"请求不存在：{args.id}")
    req.update({"status": "rejected", "rejected_by": args.by or "leader",
                "reason": args.reason or "", "finished_at": now_iso()})
    write_json(p, req)
    pf.append_req(task, {**req, "rid": args.id, "event": "reject",
                         "reason": args.reason or ""})
    print(json.dumps({"request": args.id, "status": "rejected"}, ensure_ascii=False))


def cmd_consult_run(args) -> None:
    task = ensure_task(args.task)
    apply_role_model(args, "consult")
    p = consult_dir(task) / f"{args.id}.json"
    req = read_json(p)
    if not req:
        return
    depth = int(os.environ.get("PF_CONSULT_DEPTH", "0"))
    if depth >= 2:
        req.update({"status": "failed", "error": "consult 嵌套深度超限（>2）", "finished_at": now_iso()})
        write_json(p, req)
        return
    try:
        text, log = run_pi(task, build_consult_prompt(task, req.get("from", ""), req.get("need", ""), req.get("files") or []),
                           [CONSULT_SKILL], args, f"consult-{req['id']}",
                           session_id=f"consult-{req['id']}", env_extra={"PF_CONSULT_DEPTH": str(depth + 1)},
                           tools="read,bash,grep,find,ls")
        payload = parse_consult_result(text)
        req.update({"status": "done", "result": payload, "log": str(log), "finished_at": now_iso()})
    except Exception as e:
        req.update({"status": "failed", "error": f"{type(e).__name__}: {e}", "finished_at": now_iso()})
    write_json(p, req)
    if req.get("hash") and req.get("status") == "done":
        cache = consult_dir(task) / "cache"
        cache.mkdir(parents=True, exist_ok=True)
        write_json(cache / f"{req['hash']}.json", {
            "hash": req["hash"], "need": req.get("need", ""), "files": req.get("files") or [],
            "result": req.get("result"), "finished_at": req.get("finished_at", now_iso()),
        })
    if req.get("status") == "done" and isinstance(req.get("result"), dict):
        result = req["result"]
        pf.append_evidence(task, {
            "eid": f"CONSULT-{req['id']}", "qid": req.get("from", ""),
            "fact": str(result.get("answer", ""))[:1000], "source": ",".join(req.get("files") or []),
            "tool": "consult", "raw_ref": str(req.get("log", "")),
            "conf": pf.conf_value(result, default=0.70), "actor": "consult",
        })
    pf.append_req(task, {**req, "rid": str(req.get("id") or args.id),
                         "event": "finished"})


def cmd_consult_status(args) -> None:
    task = ensure_task(args.task)
    p = consult_dir(task) / f"{args.id}.json"
    print(json.dumps(read_json(p), ensure_ascii=False, indent=2))


def cmd_consult_wait(args) -> None:
    task = ensure_task(args.task)
    p = consult_dir(task) / f"{args.id}.json"
    deadline = time.time() + args.timeout
    while time.time() < deadline:
        req = read_json(p)
        if req and req.get("status") in ("done", "failed", "rejected"):
            print(json.dumps(req, ensure_ascii=False, indent=2))
            return
        time.sleep(2)
    req = read_json(p)
    out = {"request": args.id, "status": (req or {}).get("status", "missing"), "error": "wait 超时"}
    print(json.dumps(out, ensure_ascii=False))


# ---------------------------------------------------------------------------
# 上下文阈值自检 + 自动接力
# ---------------------------------------------------------------------------

def leader_session_files(task: Path) -> list[Path]:
    return sorted((task / "sessions").glob("*_leader*.jsonl"), key=lambda p: p.stat().st_mtime)


def cmd_brief_check(args) -> None:
    task = ensure_task(args.task)
    files = leader_session_files(task)
    latest = files[-1] if files else None
    size = latest.stat().st_size if latest else 0
    est = int(size / 3)  # UTF-8 中文约 3 字节/token 的保守估算
    print(json.dumps({"session": latest.name if latest else "", "bytes": size,
                      "tokens_est": est, "limit": args.limit,
                      "trigger": est > args.limit}, ensure_ascii=False))


def latest_leader_session(task: Path) -> Path | None:
    files = sorted((task / "sessions").glob("*_leader*.jsonl"), key=lambda p: p.stat().st_mtime)
    return files[-1] if files else None


def cmd_watch(args) -> None:
    task = ensure_task(args.task)
    flag = task / "brief-handoff.flag"
    hard = getattr(args, "hard_limit_bytes", 0) or 0
    for rnd in range(1, args.max_rounds + 1):
        use_brief = flag.exists() or rnd > 1
        if flag.exists():
            try:
                flag.unlink()
            except Exception:
                pass
        cmd = [sys.executable, "-I", str(CTL_PATH), "agent", "--task", str(task),
               "--max-parallel", str(args.max_parallel), "--timeout", str(args.timeout)]
        if use_brief:
            cmd.append("--from-brief")
        print(f"[watch] round {rnd} | from_brief={use_brief} | hard_limit={hard or 'off'}")
        proc = subprocess.Popen(cmd, cwd=str(task))
        killed = False
        while proc.poll() is None:
            time.sleep(2)
            if hard > 0:
                sf = latest_leader_session(task)
                if sf and sf.stat().st_size > hard:
                    flag.write_text("handoff", encoding="utf-8")
                    print(f"[watch] 会话 {sf.name} 超过 {hard} 字节，强制接力并终止本轮")
                    kill_tree(proc.pid)
                    killed = True
                    break
        try:
            proc.wait(timeout=30)
        except Exception:
            pass
        if killed:
            continue
        if not flag.exists():
            print("[watch] 无接力标记，结束")
            jf = task / "jobs" / "leader-gui.json"
            if jf.exists():
                d = read_json(jf)
                if d.get("status") == "running" and d.get("pid") == os.getpid():
                    d.update({"status": "done", "finished_at": now_iso()})
                    write_json(jf, d)
            return
    print("[watch] 达到最大轮次，结束")


def cmd_toolbox(args) -> None:
    data = json.loads(read_text(TOOLBOX)) if TOOLBOX.exists() else {}
    registry = json.loads(read_text(TOOL_REGISTRY)) if TOOL_REGISTRY.exists() else {}
    data["chains"] = CHAIN_NAMES
    if getattr(args, "json", False):
        data["tool_registry"] = registry
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    print("可用工具：")
    for k, v in (data.get("tools") or {}).items():
        print(f"- {k} [{v.get('iface', '?')}]: {v.get('path', '(python lib)')}")
    print("\n专家域：")
    for k, v in (data.get("experts") or {}).items():
        print(f"- {k}: {v}")
    if data.get("expert_skills"):
        print("\n专家技能文件：")
        for k, v in data["expert_skills"].items():
            print(f"- {k}: {v.get('skill', '')}")
    if data.get("mcp"):
        print("\nMCP：")
        for k, v in data["mcp"].items():
            print(f"- {k}: {v.get('status', '')} {v.get('server', v.get('example', ''))}")
    print("\n专家链：", ", ".join(CHAIN_NAMES))
    if registry.get("tools"):
        print("\n结构化工具（tool_run.py）：")
        for k, v in registry["tools"].items():
            print(f"- {k}: {', '.join(v.get('capability') or [])} "
                  f"[{v.get('output_kind', '?')}] p95={((v.get('cost_s') or {}).get('p95', '?'))}s")
    print("\n缺失工具：", ", ".join(data.get("missing") or []))
    if data.get("matrix_ref"):
        print("\n完整分工矩阵：", data["matrix_ref"])
    if data.get("interface_matrix_ref"):
        print("接口分类矩阵：", data["interface_matrix_ref"])
    if data.get("backends"):
        print("\n读取后端：")
        for k, v in data["backends"].items():
            print(f"- {k}: {v}")


# ---------------------------------------------------------------------------
# 经验蒸馏（Phase 2）：已验证题目 -> 候选 -> 人工确认 -> 技能文件
# ---------------------------------------------------------------------------

def candidates_path(task: Path) -> Path:
    return task / "important" / "skill-candidates.jsonl"


def candidate_records(task: Path) -> list[dict]:
    p = candidates_path(task)
    recs: dict[str, dict] = {}
    if not p.exists():
        return []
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
                recs[cid].update({"status": "拒绝", "reason": ev.get("reason", "")})
    return list(recs.values())


def genericize(text: str, task: Path, answer: str) -> str:
    st = load_state(task)
    material = st["fm"].get("material_root", "")
    reps = []
    for raw, var in [(str(task), "${TASK_DIR}"), (material, "${MATERIAL_ROOT}")]:
        if not raw:
            continue
        for variant in {raw, raw.replace("\\", "\\\\"), raw.replace("\\", "/")}:
            reps.append((variant, var))
    for a, b in sorted(reps, key=lambda x: -len(x[0])):
        text = text.replace(a, b)
    text = re.sub(r"\$\{MATERIAL_ROOT\}[\\/]+", "${MATERIAL_ROOT}/", text)
    text = re.sub(r"\$\{TASK_DIR\}[\\/]+", "${TASK_DIR}/", text)
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "${TARGET_IP}", text)
    text = re.sub(r"\b[0-9a-fA-F]{64}\b", "${HASH}", text)
    if answer and len(str(answer)) >= 4:
        text = text.replace(str(answer), "${ANSWER}")
    return text


def cmd_distill(args) -> None:
    task = ensure_task(args.task)
    records = candidate_records(task)
    known_fp = {r.get("fingerprint") for r in records}
    qids = [q for q in all_qids(task) if read_fm(task / "answers" / f"{q}.md")[0].get("status") == "已验证"]
    added = []
    seq = len(records) + 1
    date = datetime.now().strftime("%Y%m%d")
    for q in qids:
        af, _ = read_fm(task / "answers" / f"{q}.md")
        _, qbody = read_fm(task / "questions" / f"{q}.md")
        qtext = qbody.replace("【原题】", "").strip()
        first = (qtext.splitlines() or [""])[0]
        first = re.split(r"答案格式[：:]", first)[0].strip()[:50]
        cmds = read_text(task / "commands" / f"{q}.md") if (task / "commands" / f"{q}.md").exists() else ""
        blocks = re.findall(r"```bash\n(.*?)\n```", cmds, re.S)
        steps = []
        seen = set()
        for b in blocks:
            s = genericize(b.strip(), task, str(af.get("answer", "")))
            if s and s not in seen:
                seen.add(s)
                steps.append(s)
        steps = steps[:5]
        findings = re.findall(r"## (FINDING-[\w-]+-\d+)", read_text(task / "findings" / f"{q}.md")
                              if (task / "findings" / f"{q}.md").exists() else "")
        if not steps and not findings:
            continue
        title = f"方法：{first}"
        fp = __import__("hashlib").sha1((title + "|" + "|".join(steps)).encode("utf-8")).hexdigest()
        if fp in known_fp:
            continue
        cid = f"LEARNING-{date}-{seq:03d}"
        seq += 1
        rec = {
            "id": cid, "task": task.name, "question": q, "title": title,
            "trigger": f"当题目涉及：{first}",
            "steps": steps, "boundary": f"本题验证等级 {af.get('level', 'L1')}；证据 {len(findings)} 条；适用边界需人工复核",
            "evidence": findings, "status": "候选", "fingerprint": fp, "created_at": now_iso(),
        }
        append_text(candidates_path(task), json.dumps(rec, ensure_ascii=False))
        added.append(cid)
        known_fp.add(fp)
    print(json.dumps({"added": added, "total": len(candidate_records(task))}, ensure_ascii=False))


def cmd_distill_list(args) -> None:
    task = ensure_task(args.task)
    recs = candidate_records(task)
    if getattr(args, "json", False):
        print(json.dumps(recs, ensure_ascii=False, indent=2))
        return
    print("| 候选 | 状态 | 题目 | 标题 | 目标技能 |")
    print("|---|---|---|---|---|")
    for r in recs:
        print(f"| {r.get('id')} | {r.get('status', '候选')} | {r.get('question', '')} | {str(r.get('title', ''))[:36]} | {r.get('target', '')} |")


def cmd_distill_approve(args) -> None:
    task = ensure_task(args.task)
    recs = {r["id"]: r for r in candidate_records(task)}
    rec = recs.get(args.id)
    if not rec:
        raise SystemExit(f"候选不存在：{args.id}")
    target = args.target or f"distilled-{args.id.lower().replace('_', '-')}"
    path = SKILL_DIR / target / "SKILL.md"
    steps = "\n".join(f"```bash\n{s}\n```" if s else "" for s in rec.get("steps", []))
    section = (f"\n## 蒸馏经验 {rec['id']}\n\n"
               f"**触发条件**：{rec.get('trigger', '')}\n\n"
               f"**步骤**：\n\n{steps}\n\n"
               f"**边界**：{rec.get('boundary', '')}\n\n")
    if path.exists():
        append_text(path, section)
    else:
        write_text(path, f"""---
name: {target}
description: 从实战任务中蒸馏的取证方法集合（{rec.get('title', '')}）。
---

# {target}

{section}""")
    append_text(candidates_path(task), json.dumps(
        {"id": rec["id"], "event": "approved", "target": target, "at": now_iso()}, ensure_ascii=False))
    print(json.dumps({"id": rec["id"], "status": "已提炼", "target": target,
                      "path": str(path)}, ensure_ascii=False))


def cmd_distill_reject(args) -> None:
    task = ensure_task(args.task)
    append_text(candidates_path(task), json.dumps(
        {"id": args.id, "event": "rejected", "reason": args.reason or "", "at": now_iso()}, ensure_ascii=False))
    print(json.dumps({"id": args.id, "status": "拒绝"}, ensure_ascii=False))


# ---------------------------------------------------------------------------
# 汇总与报告
# ---------------------------------------------------------------------------

def cmd_finalize(args) -> None:
    task = ensure_task(args.task)
    st = load_state(task)
    qids = all_qids(task)
    # P0 门禁 1：所有题都必须已验证（或显式标记为用户确认不需验证）才允许 finalize。
    statuses = {q: read_fm(task / "answers" / f"{q}.md")[0].get("status", "未作答") for q in qids}
    allowed = {"已验证", "用户确认不需验证"}
    blocked = [(q, s) for q, s in statuses.items() if s not in allowed]
    if blocked and not getattr(args, "allow_unverified", False):
        counts: dict[str, int] = {}
        for _, s in blocked:
            counts[s] = counts.get(s, 0) + 1
        detail = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
        print(f"[finalize] 拒绝：还有 {len(blocked)} 题未完成验证（{detail}）。"
              f"先运行 verify；确需带风险汇总请显式加 --allow-unverified。")
        for q, s in blocked[:20]:
            print(f"  - {q}: {s}")
        raise SystemExit(2)
    # P0 门禁 2：verified 必须有 verdict / 时间 / 验证日志或报告；否则视为审计缺口。
    if not getattr(args, "allow_audit_gaps", False):
        audit = pf.verification_audit(task)
        gaps = [r for r in audit if not r["ok"]]
        if gaps:
            print(f"[finalize] 拒绝：{len(gaps)} 题标记为已验证但缺少可审计验证记录。"
                  f"先运行 verify-audit；确需带缺口汇总请显式加 --allow-audit-gaps。")
            for r in gaps[:20]:
                print(f"  - {r['qid']}: verdict={r['verdict'] or '-'} "
                      f"log={'yes' if r['logged'] else 'no'} report={'yes' if r['report'] else 'no'}")
            raise SystemExit(3)
    # P0 门禁 3：无证据/极低置信的答案不允许进入提交区（可显式豁免）。
    hard_gate: list[tuple[str, str]] = []
    low_conf_qids: list[str] = []
    for q in qids:
        fm, _ = read_fm(task / "answers" / f"{q}.md")
        status = fm.get("status", "未作答")
        if status not in allowed:
            continue
        conf = pf.conf_value(fm, default=None)
        ev = str(fm.get("evidence_refs", "") or "").strip()
        if not ev:
            hard_gate.append((q, "无证据"))
        elif conf is not None and conf < 0.60:
            hard_gate.append((q, f"conf={conf:.2f}<0.60"))
        elif conf is not None and conf < 0.80:
            low_conf_qids.append(q)
    if hard_gate and not getattr(args, "allow_low_conf", False):
        print(f"[finalize] 拒绝：{len(hard_gate)} 题无证据或置信度过低。"
              f"先补证据/重验；确需带风险汇总请显式加 --allow-low-conf。")
        for q, why in hard_gate[:20]:
            print(f"  - {q}: {why}")
        raise SystemExit(4)
    # P1 多解法门禁（可选）：高价值题要求至少第二路独立解法。
    multi_missing = []
    if getattr(args, "require_multi_solution", False):
        for q in qids:
            fm, _ = read_fm(task / "answers" / f"{q}.md")
            if fm.get("status") in allowed and not fm.get("multi_solution"):
                multi_missing.append(q)
        if multi_missing and not getattr(args, "allow_low_conf", False):
            print(f"[finalize] 拒绝：{len(multi_missing)} 题缺少多解法对比。"
                  f"先运行 multi-solution；或加 --allow-low-conf 豁免。")
            for q in multi_missing[:20]:
                print(f"  - {q}: no multi_solution")
            raise SystemExit(5)
    included = 0
    for q in qids:
        fm, _ = read_fm(task / "answers" / f"{q}.md")
        status = fm.get("status", "未作答")
        ans = fm.get("answer", "")
        ok = status == "已验证" or (args.include_skipped and status == "用户确认不需验证")
        if ok and ans:
            included += 1
        low = q in low_conf_qids or str(fm.get("low_conf", "")) == "yes"
        write_fm(task / "final-answers" / f"{q}.md",
                 {"question": q, "answer": ans if ok else "", "status_snapshot": status,
                  "level": fm.get("level", "L0"), "conf": fm.get("conf", ""),
                  "low_conf": "yes" if low else "no",
                  "included": "yes" if (ok and ans) else "no"},
                 "（由 answers 派生）\n" if ok else f"未进入提交区：当前状态「{status}」。\n")
    writeup = build_writeup(task, st)
    write_text(task / "writeup.md", writeup)
    ok, problems = check_final(task)
    print(f"[finalize] 已生成 final-answers（提交区 {included}/{len(qids)}）与 writeup.md")
    if low_conf_qids:
        print(f"[finalize] low_conf 提交：{len(low_conf_qids)} 题（{', '.join(low_conf_qids[:20])}）")
    print("[finalize] 一致性检查：" + ("通过 [OK]" if ok else "失败 [FAIL]"))
    for pb in problems:
        print("  - " + pb)
    st["fm"]["phase"] = "done"
    save_state(task, st)
    pf.write_runtime(task, {"phase": "done", "questions_total": len(qids),
                            "questions_verified": sum(1 for q in qids if statuses.get(q) == "已验证"),
                            "qstatus": st["qstatus"]})
    pf.trace_event(task, "_finalize", "controller", "finalize",
                   str(st["fm"].get("phase", "")), "done",
                   reason=f"submitted={included}/{len(qids)}")
    write_next(task, st, "done")


def cmd_benchmark(args) -> None:
    task = ensure_task(args.task)
    key = Path(args.answer_key).resolve()
    if not key.exists():
        raise SystemExit(f"答案表不存在：{key}")
    rows = pf.parse_answer_key(key)
    if not rows:
        raise SystemExit(f"答案表没有解析到题目：{key}")
    result = pf.score_task(task, rows, prefer=args.prefer,
                           only_qids=({p.stem for p in (task / "answers").glob("Q*.md")}
                                      if getattr(args, "only_present", False) else None))
    # 评分报告含官方答案，必须放在任务目录/项目根之外；
    # 否则 solve/verify worker 能直接读到 case/reports 或 reports/benchmarks 里的答案表。
    bench_root = Path(os.environ.get("PF_BENCHMARK_DIR", str(ROOT.parent / "_pf_benchmarks")))
    reports = bench_root / task.name
    reports.mkdir(parents=True, exist_ok=True)
    suffix = "" if args.prefer == "consensus" else f"_{args.prefer}"
    stem = f"benchmark_{task.name}{suffix}"
    md = pf.score_report_md(result)
    write_text(reports / f"{stem}.md", md)
    write_json(reports / f"{stem}.json", result)
    print(json.dumps(result["summary"], ensure_ascii=False, indent=2))
    print(f"[benchmark] 报告：{reports / f'{stem}.md'}", file=sys.stderr)
    if getattr(args, "verbose", False):
        print(md, file=sys.stderr)


def cmd_stability(args) -> None:
    tasks = [ensure_task(t) for t in args.tasks]
    rows = pf.parse_answer_key(Path(args.answer_key).resolve()) if args.answer_key else None
    result = pf.stability_compare(tasks, rows)
    if args.out:
        out = Path(args.out).resolve()
    else:
        out = pf.sidecar_paths(tasks[0])["reports"] / f"stability_{now_stamp()}.json"
    write_json(out, result)
    summary = {k: v for k, v in result.items() if k != "rows"}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print(f"[stability] 报告：{out}", file=sys.stderr)
    if getattr(args, "verbose", False):
        for r in result["rows"]:
            if not r["stable"]:
                def _tri(v):
                    return "unknown" if v is None else str(v)
                print(f"  FLIP {r['qid']}: {' | '.join(str(x) for x in r['answers'])}"
                      f" | chain_changed={_tri(r.get('chain_changed'))}"
                      f" model_changed={_tri(r.get('model_changed'))}"
                      f" prompt_changed={_tri(r.get('prompt_changed'))}",
                      file=sys.stderr)


def cmd_verify_audit(args) -> None:
    task = ensure_task(args.task)
    rows = pf.verification_audit(task)
    summary = pf.audit_summary(rows)
    if getattr(args, "fix", False):
        changed = []
        for r in rows:
            if r["ok"]:
                continue
            p = task / "answers" / f"{r['qid']}.md"
            fm, body = read_fm(p)
            fm["status"] = "未验证"
            fm.pop("verifier_verdict", None)
            fm.pop("verified_at", None)
            fm["updated_at"] = now_iso()
            fm["audit_rollback"] = "yes"
            write_fm(p, fm, body)
            append_text(task / "verification.md",
                        f"### {r['qid']}：审计回退\n\n- 原因：缺少 verdict/验证日志/验证报告\n"
                        f"- 时间：{now_iso()}\n")
            pf.trace_event(task, r["qid"], "auditor", "audit_rollback",
                           r["status"], "未验证", reason="missing verifier verdict/log/report")
            changed.append(r["qid"])
        if changed:
            st = load_state(task)
            save_state(task, st)
            summary = pf.audit_summary(pf.verification_audit(task))
        print(f"[verify-audit] 已回退 {len(changed)} 题：{', '.join(changed)}")
    if getattr(args, "json", False):
        print(json.dumps({"summary": summary, "rows": rows}, ensure_ascii=False, indent=2))
        return
    print(f"[verify-audit] 可审计 {summary['ok']}/{summary['total']}；缺口 {summary['bad']}")
    if summary["bad"]:
        print("| 题号 | 状态 | verdict | 日志 | 报告 | 答案 |")
        print("|---|---|---|---|---|---|")
        for r in rows:
            if r["ok"]:
                continue
            print(f"| {r['qid']} | {r['status']} | {r['verdict'] or '-'} | "
                  f"{'yes' if r['logged'] else 'no'} | {'yes' if r['report'] else 'no'} | "
                  f"`{str(r['answer'])[:50]}` |")


ALT_EXPERT = {
    "windows": "toolbox", "mobile": "toolbox", "linux": "toolbox",
    "network": "toolbox", "memory": "toolbox", "reverse": "toolbox",
    "stego": "toolbox", "crypto": "toolbox", "docs": "toolbox",
    "media": "toolbox", "disk": "toolbox", "ir": "toolbox",
    "toolbox": "windows",
}


def cmd_budget_init(args) -> None:
    task = ensure_task(args.task)
    budget = pf.make_budget(args.duration, args.run_ratio, args.verify_ratio)
    pf.write_budget(task, budget)
    print(json.dumps({**budget, "phase": pf.budget_phase(budget)}, ensure_ascii=False, indent=2))


def cmd_budget_status(args) -> None:
    task = ensure_task(args.task)
    budget = pf.read_budget(task)
    if not budget:
        print(json.dumps({"task": str(task), "budget": None,
                          "hint": "先运行 budget-init --duration <秒>"}, ensure_ascii=False))
        return
    print(json.dumps({**budget, **pf.budget_remaining(budget)}, ensure_ascii=False, indent=2))


def _multi_qids(task: Path, args) -> list[str]:
    if getattr(args, "question", None):
        return [str(args.question).upper()]
    if getattr(args, "block", None):
        b = get_block(task, str(args.block))
        if not b:
            raise SystemExit(f"板块不存在：{args.block}")
        return [str(q).upper() for q in b.get("questions", [])]
    return all_qids(task)


def cmd_multi_solution(args) -> None:
    """对高风险题跑第二路独立解法，比较主答案；分歧则标冲突。"""
    task = ensure_task(args.task)
    if getattr(args, "chain", None) and args.chain not in CHAIN_NAMES:
        raise SystemExit(f"未知专家链：{args.chain}；可用：{CHAIN_NAMES}")
    apply_role_model(args, "solve")
    st = load_state(task)
    material_root = getattr(args, "material_root", None) or st["fm"].get("material_root", "")
    qids = _multi_qids(task, args)
    maxq = int(getattr(args, "max_questions", 0) or 0)
    if maxq > 0:
        qids = qids[:maxq]
    tag = str(getattr(args, "tag", "") or "multi1").strip()
    results = []
    for qid in qids:
        ap = task / "answers" / f"{qid}.md"
        fm, body = read_fm(ap)
        main = str(fm.get("answer", "") or "").strip()
        if not main:
            results.append({"qid": qid, "status": "skipped", "reason": "主答案为空"})
            continue
        main_expert = str(fm.get("expert", "") or "toolbox")
        alt_expert = getattr(args, "expert", None) or ALT_EXPERT.get(main_expert, "toolbox")
        alt_chain = getattr(args, "chain", None) or "open_ended"
        if getattr(args, "dry_run", False):
            results.append({"qid": qid, "status": "plan", "main": main,
                            "alt_expert": alt_expert, "alt_chain": alt_chain})
            continue
        try:
            res, log, elapsed = solve_one(
                task, qid, material_root, args, attempt=int(getattr(args, "attempt", 0) or 1),
                expert=alt_expert, chain=alt_chain, work_subdir=f"alt-{tag}")
            cand = {
                "question": qid, "tag": tag, "expert": alt_expert, "chain": alt_chain,
                "answer": res.get("answer", ""), "conf": pf.conf_value(res, default=0.60),
                "level": res.get("level", ""), "status": res.get("status", ""),
                "evidence": res.get("evidence") or [], "commands": res.get("commands") or [],
                "notes": res.get("notes", ""), "log": str(log),
                "elapsed_sec": round(elapsed, 1), "created_at": now_iso(),
            }
            out = task / "work" / qid / f"alt-{tag}.json"
            write_json(out, cand)
            agree = pf.answer_match(main, cand["answer"], loose=bool(getattr(args, "loose", False)))
            fm.update({
                "multi_solution": "agree" if agree else "disagree",
                "multi_answer": cand["answer"],
                "multi_conf": f"{cand['conf']:.2f}",
                "multi_expert": alt_expert,
                "multi_chain": alt_chain,
                "multi_tag": tag,
                "multi_at": now_iso(),
            })
            if not agree and not getattr(args, "keep_status", False):
                fm["status"] = "存在冲突"
                st["qstatus"][qid] = "存在冲突"
            write_fm(ap, fm, body)
            pf.append_answer(task, {
                "qid": qid, "ans": cand["answer"], "conf": cand["conf"],
                "method": f"multi-solution:{alt_expert}/{alt_chain}",
                "verify": {"multi_solution": agree, "main_answer": main},
                "status": fm.get("status", ""), "actor": "multi-solution",
                "tag": tag, "candidate": str(out),
            })
            rep = pf.sidecar_paths(task)["reports"] / f"multi_{qid}.md"
            write_text(rep, "\n".join([
                f"# 多解法对比 {qid}", "",
                f"- 主答案：`{main}`（expert={main_expert}）",
                f"- 第二路：`{cand['answer']}`（expert={alt_expert}, chain={alt_chain}, conf={cand['conf']:.2f}）",
                f"- 判定：{'一致' if agree else '分歧'}", "",
                f"- 候选文件：`{out}`", "",
            ]))
            pf.trace_event(task, qid, "multi-solution", "multi_compare",
                           str(fm.get("status", "")), str(fm.get("status", "")),
                           reason="agree" if agree else "disagree",
                           io_hash=pf.sha256_file(log) if Path(log).exists() else "")
            results.append({"qid": qid, "status": "agree" if agree else "disagree",
                            "main": main, "alt": cand["answer"], "conf": cand["conf"],
                            "candidate": str(out)})
        except Exception as e:
            commit_error(task, qid, f"multi-solution {type(e).__name__}: {e}")
            results.append({"qid": qid, "status": "failed", "error": f"{type(e).__name__}: {e}"})
    save_state(task, st)
    print(json.dumps({"tag": tag, "results": results}, ensure_ascii=False, indent=2))


def cmd_compare_solutions(args) -> None:
    """比较已存在的 alt-<tag>.json 与主答案（不重新跑模型）。"""
    task = ensure_task(args.task)
    st = load_state(task)
    tag = str(getattr(args, "tag", "") or "multi1")
    qids = _multi_qids(task, args)
    out = []
    for qid in qids:
        af = task / "answers" / f"{qid}.md"
        fm, body = read_fm(af)
        main = str(fm.get("answer", "") or "").strip()
        cp = task / "work" / qid / f"alt-{tag}.json"
        if not cp.exists():
            out.append({"qid": qid, "status": "missing_candidate", "file": str(cp)})
            continue
        cand = read_json(cp) or {}
        alt = str(cand.get("answer", "") or "").strip()
        agree = pf.answer_match(main, alt, loose=bool(getattr(args, "loose", False)))
        fm.update({"multi_solution": "agree" if agree else "disagree",
                   "multi_answer": alt, "multi_conf": f"{pf.conf_value(cand, default=0.6):.2f}",
                   "multi_tag": tag, "multi_at": now_iso()})
        if not agree and getattr(args, "apply", False):
            fm["status"] = "存在冲突"
            st["qstatus"][qid] = "存在冲突"
        write_fm(af, fm, body)
        out.append({"qid": qid, "status": "agree" if agree else "disagree",
                    "main": main, "alt": alt})
    save_state(task, st)
    print(json.dumps({"tag": tag, "results": out}, ensure_ascii=False, indent=2))


def model_summary() -> str:
    cfg = models_cfg()
    mode = cfg.get("active", "online")
    sec = cfg.get(mode) if isinstance(cfg.get(mode), dict) else {}
    return (f"{mode}（leader={role_model('leader', mode) or '-'}, "
            f"worker={role_model('solve', mode) or '-'}, "
            f"max_workers={sec.get('max_workers', '-')}）")


def build_writeup(task: Path, st: dict) -> str:
    qids = all_qids(task)
    info_fm, _ = read_fm(task / "answers" / f"{qids[0]}.md") if qids else ({}, "")
    material = st["fm"].get("material_root", "")
    lines = [
        f"# 🏆 {task.name} 取证报告",
        "",
        "---",
        "",
        "💡 **报告元数据**",
        f"- **生成时间**：{now_iso()}",
        "- **生成方式**：π-forensics 主控程序（确定性汇总，不重新验证）",
        f"- **任务目录**：`{task}`",
        "",
        "## 🛠️ 工具链与环境底座",
        "",
        "| 组件分类 | 部署详情 |",
        "|---|---|",
        "| 自动化编排 | π-forensics（Pi Harness + 自研主控） |",
        f"| 基座大模型 | {model_summary()} |",
        "| 运行架构 | 本地（本地文件状态机 + Pi 子进程 worker；在线模型） |",
        f"| 检材根目录 | `{material or '未指定'}` |",
        "",
        "## 📊 考题最终答案汇总看板",
        "",
        "| 板块 | 题号 | 核心考点 | 权威标准答案 | 状态 | 等级 | 核心证据链检索摘要 |",
        "|:---:|:---:|---|---|:---:|---:|---|",
    ]
    for q in qids:
        qfm, qbody = read_fm(task / "questions" / f"{q}.md")
        af, _ = read_fm(task / "answers" / f"{q}.md")
        ff, _ = read_fm(task / "final-answers" / f"{q}.md")
        qtext = (qbody.replace("【原题】", "").strip().splitlines() or [""])[0][:50]
        qtext = re.split(r"答案格式[：:]", qtext)[0].strip()[:40]
        ans = ff.get("answer", "") or af.get("answer", "")
        status = af.get("status", "未作答")
        level = af.get("level", "L0")
        refs = af.get("evidence_refs", "")
        b = block_for_qid(task, q) or {}
        lines.append(f"| {b.get('id', '—')} | {q} | {qtext} | `{ans}` | {status} | {level} | {refs or '—'} |")
    lines += [
        "",
        "## ⚔️ 深度取证与解题全链路复盘",
        "",
    ]
    for q in qids:
        _, qbody = read_fm(task / "questions" / f"{q}.md")
        af, _ = read_fm(task / "answers" / f"{q}.md")
        cmds, _ = read_fm(task / "commands" / f"{q}.md")
        fbody = read_text(task / "commands" / f"{q}.md") if (task / "commands" / f"{q}.md").exists() else ""
        fnd = read_text(task / "findings" / f"{q}.md") if (task / "findings" / f"{q}.md").exists() else ""
        lines += [
            f"### 🧩 {q} 题目摘要",
            "",
            f"* **题目**：{qbody.replace('【原题】', '').strip()}",
            f"* **标准答案**：`{af.get('answer', '')}`",
            f"* **状态等级**：{af.get('status', '')} / {af.get('level', '')}",
            f"* **解题主线**：见 work/{q}/ 与 findings 记录",
            f"* **💡 关键证据**：{af.get('evidence_refs', '') or '—'}",
            "* **🛠️ 核心命令**：",
            "",
        ]
        cmd_blocks = re.findall(r"```bash\n(.*?)\n```", fbody, re.S)
        if cmd_blocks:
            for cb in cmd_blocks[:5]:
                lines += ["```bash", cb.strip(), "```", ""]
        else:
            lines += ["（状态文件未记录命令）", ""]
        lines += ["* **📋 证据索引**：", "", "```", fnd.strip()[:1200] or "（无）", "```", ""]
    lines += [
        "## 🛑 未完成或不可提交题目审计",
        "",
    ]
    bad = [q for q in qids if read_fm(task / "answers" / f"{q}.md")[0].get("status") not in ("已验证",)]
    if bad:
        for q in bad:
            af, _ = read_fm(task / "answers" / f"{q}.md")
            lines.append(f"- **{q}**：{af.get('status', '未作答')}（未进入提交区）")
    else:
        lines.append("- 全部题目已验证，提交区收敛 ✅")
    lines += [
        "",
        "## 📂 附录：自动化取证证据大索引",
        "",
        "### 1. 物理证据链索引映射表 (Findings Matrix)",
        "",
        "| 题号 | 证据编号 | 证据摘要 |",
        "|---|---|---|",
    ]
    for q in qids:
        fnd = read_text(task / "findings" / f"{q}.md") if (task / "findings" / f"{q}.md").exists() else ""
        for m in re.finditer(r"## (FINDING-\w+-\d+).*?\n\n(.*?)(?=\n## |\Z)", fnd, re.S):
            detail = " ".join(m.group(2).split())[:80]
            lines.append(f"| {q} | {m.group(1)} | {detail} |")
    lines += [
        "",
        "### 2. 物理执行指令索引快照表 (Commands Log)",
        "",
        "| 题号 | 命令编号 | 命令 |",
        "|---|---|---|",
    ]
    for q in qids:
        fbody = read_text(task / "commands" / f"{q}.md") if (task / "commands" / f"{q}.md").exists() else ""
        for m in re.finditer(r"## (CMD-\w+-\d+).*?```bash\n(.*?)\n```", fbody, re.S):
            cmd = " ".join(m.group(2).split())[:60]
            lines.append(f"| {q} | {m.group(1)} | `{cmd}` |")
    lines += ["", "---", "", "`- 全链路取证闭环完成 -`", ""]
    return "\n".join(lines)


def getattr_args_model(task: Path) -> str:
    mf = task / "run-meta.json"
    if mf.exists():
        try:
            d = json.loads(read_text(mf))
            return d.get("model") or "pi 默认模型"
        except Exception:
            pass
    return "pi 默认模型（见 pi /status）"


def check_final(task: Path) -> tuple[bool, list[str]]:
    problems = []
    for q in all_qids(task):
        af, _ = read_fm(task / "answers" / f"{q}.md")
        ff, _ = read_fm(task / "final-answers" / f"{q}.md")
        status = af.get("status", "")
        if status == "已验证":
            if ff.get("included") != "yes":
                problems.append(f"{q}: 已验证但未进入提交区")
            elif (ff.get("answer") or "") != (af.get("answer") or ""):
                problems.append(f"{q}: final-answers 与 answers 不一致")
    return (not problems), problems


def cmd_status(args) -> None:
    task = ensure_task(args.task)
    st = load_state(task)
    rt_stat = {}
    try:
        import pf_runtime as _prt
        rt_stat = _prt.read_status(task)
    except Exception:
        rt_stat = {}
    rt_qs = rt_stat.get("questions") if isinstance(rt_stat, dict) and isinstance(rt_stat.get("questions"), dict) else {}
    _st_zh = {
        "pending": "待处理", "solving": "解题中", "drafted": "未验证", "verifying": "验证中",
        "verified": "已验证", "verified_light": "轻验证", "conflict": "存在冲突",
        "insufficient": "证据不足", "failed": "失败", "blocked": "被阻塞",
    }
    def _row_for(q: str) -> dict:
        af, _ = read_fm(task / "answers" / f"{q}.md")
        r = rt_qs.get(q)
        if isinstance(r, dict):
            rst = str(r.get("status") or "")
            af.update(
                status=_st_zh.get(rst, rst or af.get("status", "未作答")),
                level=r.get("tier") or ("L3" if rst == "verified" else "L2" if rst == "verified_light" else af.get("level", "L0")),
                answer=r.get("answer", af.get("answer", "")),
                conf=r.get("conf", af.get("conf", "")),
            )
        return af
    if getattr(args, "json", False):
        qs = []
        for q in all_qids(task):
            af = _row_for(q)
            qs.append({"id": q, "status": af.get("status", "未作答"),
                       "level": af.get("level", "L0"),
                       "answer": af.get("answer", ""),
                       "conf": af.get("conf", ""),
                       "evidence_count": af.get("evidence_count", ""),
                       "low_conf": af.get("low_conf", ""),
                       "evidence_refs": af.get("evidence_refs", "")})
        jd = task / "jobs"
        jobs = []
        if jd.exists():
            for p in sorted(jd.glob("*.json"), key=lambda x: x.stat().st_mtime):
                jobs.append(read_json(p))
        leader_logs = sorted((task / "logs").glob("leader-*.jsonl")) if (task / "logs").exists() else []
        data = {
            "task": str(task),
            "phase": st["fm"].get("phase", ""),
            "revision": st["fm"].get("revision", 0),
            "material_root": st["fm"].get("material_root", ""),
            "runtime_state": rt_stat.get("state", "") if isinstance(rt_stat, dict) else "",
            "questions": qs,
            "blocks": load_blocks(task).get("blocks", []),
            "jobs": jobs,
            "leader_log": str(leader_logs[-1]) if leader_logs else "",
        }
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    print(f"任务：{task}")
    rt_s = f"  主控：{rt_stat.get('state')}" if isinstance(rt_stat, dict) and rt_stat.get("state") else ""
    print(f"阶段：{st['fm'].get('phase', '-')}  修订：{st['fm'].get('revision', '-')}{rt_s}")
    print("| 题号 | 状态 | 等级 | 答案 |")
    print("|---|---|---|---|")
    for q in all_qids(task):
        af = _row_for(q)
        ans = str(af.get("answer", ""))[:40]
        print(f"| {q} | {af.get('status', '未作答')} | {af.get('level', '-')} | {ans} |")


def cmd_auto(args) -> None:
    t0 = time.time()
    args.mode = "normal"
    args.max_attempts = getattr(args, "max_attempts", 2)
    print("=== 阶段 1/3：解题 ===")
    cmd_run(args)
    if getattr(args, "verify", True):
        print("=== 阶段 2/3：独立验证 ===")
        cmd_verify(args)
    print("=== 阶段 3/3：汇总 ===")
    cmd_finalize(args)
    print(f"[auto] 全流程完成，用时 {time.time() - t0:.1f}s")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def cmd_runtime(args):
    import pf_runtime as rt
    task = ensure_task(args.task)
    if args.cmd == 'runtime-check':
        specs = rt.load_specs(task)
        if not specs:
            raise ValueError('空题卷')
        kinds = {}
        for spec in specs.values():
            kind = spec['answer_type']
            kinds[kind] = kinds.get(kind, 0) + 1
        review = [q for q,s in specs.items() if s['evidence_mode']=='cross_source' and not s.get('field')]
        counts = {k:sum(bool(s.get(k)) for s in specs.values()) for k in ('deps','field','selection','media_ids')}
        try:
            from pf_adapters import default_registry, local_tool_paths
            import pf_experts
            reg=default_registry()
            adapters=reg.describe(include_unavailable=False)
            experts={e:None for e in pf_experts.load_packages()}
            runtime_meta={'adapters':adapters['available_count'],
                          'adapter_ids':[a['capability_id'] for a in adapters['adapters']],
                          'local_tools':len(local_tool_paths()),
                          'experts':sorted(experts),
                          'context':{'limit_bytes':rt.CONTEXT_LIMIT_BYTES,'limit_chars':rt.CONTEXT_LIMIT_CHARS}}
        except Exception:
            runtime_meta={}
        print(json.dumps(dict(total=len(specs), types=kinds, configured=counts, review_count=len(review),
                              review_qids=review, intent=rt.understand.stats(specs), paper=rt.digest(specs),
                              runtime=runtime_meta), ensure_ascii=False))
        return
    if args.cmd in ('runtime-status', 'runtime-stop', 'runtime-harvest'):
        if args.cmd == 'runtime-status':
            result = rt.read_status(task)
        elif args.cmd == 'runtime-stop':
            result = {'state': rt.stop(task)}
        else:
            result = rt.harvest(task, cancel=bool(getattr(args, 'cancel', False)))
        print(json.dumps(result, ensure_ascii=False))
        return
    material = read_fm(task / 'state.md')[0].get('material_root')
    if not material:
        raise RuntimeError('任务未绑定只读检材目录')
    cfg = getattr(args, 'model_mode', None)
    active_mode = cfg or (models_cfg().get('active') or 'online')
    model = getattr(args, 'model', None) or role_model('solve', cfg)
    provider = getattr(args, 'provider', None) or ''
    if not model:
        raise RuntimeError('请在模型设置中选择 Worker 模型')
    if '/' in model:
        prefix, model = model.split('/', 1)
        provider = provider or prefix
    mode = getattr(args, 'mode', None) if args.cmd == 'runtime' else None
    if args.cmd == 'run' or not getattr(args, 'verify', True):
        mode = 'solve'
    elif args.cmd == 'verify':
        mode = 'verify'
    if getattr(args, 'machines', None) or getattr(args, 'remote', None):
        raise RuntimeError('新内核仅支持本机作业，未启动远端任务')
    worker_count = getattr(args, 'workers', None) or getattr(args, 'max_parallel', None) or mode_workers(cfg)
    if active_mode == 'local':
        model_slots = getattr(args, 'model_slots', 0) or min(4, max(1, worker_count))
    else:
        model_slots = getattr(args, 'model_slots', 0) or min(12, max(4, worker_count))
    tool_slots = getattr(args, 'tool_slots', 0) or min(16, max(6, worker_count))
    disk_slots = getattr(args, 'disk_slots', 0) or min(8, max(4, worker_count))
    # Decouple thread-pool workers from model_slots so short tool/audit calls never
    # starve behind in-flight LLM requests (model_slots/tool_slots still enforce hard limits).
    effective_workers = min(64, max(worker_count, model_slots + min(6, tool_slots)))
    if active_mode == 'local':
        question_window = getattr(args, 'question_window', 0) or min(6, model_slots + 1)
    else:
        question_window = getattr(args, 'question_window', 0) or min(24, max(8, worker_count))
    step_timeout = getattr(args, 'timeout', 0) or (150 if active_mode == 'local' else 120)
    block_max_q = getattr(args, 'block_max_questions', 0) or 0
    verify_mode = getattr(args, 'verify_mode', None) or ('tiered' if active_mode == 'local' else 'directed')
    ctx_window = getattr(args, 'context_window', 0) or 0
    if not ctx_window:
        if active_mode == 'local':
            ctx_window = 32768
            _think_tags = {'off', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max'}
            base_model = model.rsplit(':', 1)[0] if (':' in model and model.rsplit(':', 1)[1].lower() in _think_tags) else model
            _found_ctx = False
            for p_name in ('models.json', 'models-store.json'):
                try:
                    p_file = Path.home() / '.pi' / 'agent' / p_name
                    if not p_file.is_file(): continue
                    raw_m = json.loads(p_file.read_text(encoding='utf-8'))
                    provs = raw_m.get('providers', raw_m) if isinstance(raw_m, dict) else {}
                    pdata = provs.get(provider) if isinstance(provs, dict) else None
                    for item in (pdata.get('models') or [] if isinstance(pdata, dict) else []):
                        if isinstance(item, dict) and str(item.get('id') or '') in (model, base_model) and item.get('contextWindow'):
                            ctx_window = int(item['contextWindow'])
                            _found_ctx = True
                            break
                except Exception:
                    pass
                if _found_ctx:
                    break
        else:
            ctx_window = 1_000_000
    model_key = f'{provider}/{model}'
    session = rt.PiSession(find_pi_bin(getattr(args, 'pi_bin', None)), model, provider, use_pi_profile=True)
    runtime = rt.Runtime(task, material, session, model_key=model_key, workers=effective_workers,
                         model_slots=model_slots, tool_slots=tool_slots,
                         max_calls=getattr(args, 'max_calls', 0), reserve_mb=getattr(args, 'reserve_mb', 128),
                         cost_budget=getattr(args, 'cost_budget', 0), disk_slots=disk_slots,
                         disk_group=getattr(args, 'disk_group', None),
                         timeout=step_timeout, budget=getattr(args, 'budget_duration', 0) or 0,
                         turns=getattr(args, 'turns', 10), retries=getattr(args, 'retries', 2),
                         mode=mode or 'all', questions=getattr(args, 'questions', None),
                         blocks=getattr(args, 'block', None), rerun=getattr(args, 'rerun', False) or getattr(args, 'all', False),
                         session_mode=getattr(args, 'session_mode', 'rpc'),
                         question_window=question_window,
                         session_slots=getattr(args, 'session_slots', 0),
                         verify_slots=getattr(args, 'verify_slots', 0),
                         pi_max_live=getattr(args, 'pi_max_live', 0),
                         idle_seconds=getattr(args, 'idle_seconds', 600),
                         idle_turns=getattr(args, 'idle_turns', 2),
                         model_mode=active_mode,
                         schedule_policy=getattr(args, 'schedule_policy', 'auto'),
                         reopen_limit=getattr(args, 'reopen_limit', 1),
                         context_limit_tokens=ctx_window,
                         compact_soft_tokens=getattr(args, 'compact_tokens', 0),
                         compact_turn_interval=getattr(args, 'compact_turns', 0),
                         block_sessions=getattr(args, 'block_sessions', True),
                         block_max_questions=block_max_q,
                         group_size=getattr(args, 'group_size', 0),
                         fast_sweep_tools=getattr(args, 'fast_sweep_tools', 0),
                         verify_mode=verify_mode,
                         max_question_tokens=getattr(args, 'max_question_tokens', 2_500_000),
                         reopen_budget_scale=getattr(args, 'reopen_budget_scale', 0.65),
                         reopen_l2=getattr(args, 'reopen_l2', None))
    result = runtime.run()
    print(json.dumps({k:v for k,v in result.items() if k != 'questions'}, ensure_ascii=False))
    if result['state'] != 'completed':
        raise SystemExit({'partial':4, 'expired':5, 'cancelled':6}.get(result['state'], 2))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="π-forensics：Pi 上的自主取证智能体主控")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_common(p):
        p.add_argument("--task", required=True, help="任务目录")
        p.add_argument("--workers", type=int, default=0, help="并发 worker 数（0=按模型模式）")
        p.add_argument("--model-mode", choices=["online", "local"], default=None,
                       help="模型模式（online=deepseek-flash 高并发；local=本地模型）")
        p.add_argument("--timeout", type=int, default=900, help="单个 worker 超时（秒）")
        p.add_argument("--provider", default=None, help="pi provider（默认用 pi 配置）")
        p.add_argument("--model", default=None, help="pi model（默认用 pi 配置）")
        p.add_argument("--pi-bin", default=None, help="pi 可执行文件路径")
        p.add_argument("--questions", nargs="*", default=None, help="只处理指定题号")

    p = sub.add_parser('runtime', help='程序主控：只读证据、独立求解和盲验')
    add_common(p)
    p.add_argument('--model-slots', type=int, default=0, help='模型并发上限（0=按 workers 自动扩缩）')
    p.add_argument('--tool-slots', type=int, default=0, help='工具并发上限（0=按 workers 自动扩缩）')
    p.add_argument('--budget-duration', type=int, default=0, help='运行时长预算秒（0=按题数自动估算）')
    p.add_argument('--turns', type=int, default=10, help='兼容旧参数，仅影响默认预算，不作轮数限制')
    p.add_argument('--cost-budget', type=float, default=0, help='整轮成本池，0 按可派题数估算')
    p.add_argument('--disk-slots', type=int, default=0, help='每物理盘读取并发上限（0=按 workers 自动扩缩）')
    p.add_argument('--disk-group', help='手工设定共用磁盘组，适用于无法探测的共享设备')
    p.add_argument('--retries', type=int, default=2)
    p.add_argument('--max-calls', type=int, default=0, help='本轮 Pi 调用总上限（0 不另限）')
    p.add_argument('--reserve-mb', type=int, default=128, help='任务盘最小剩余 MiB')
    p.add_argument('--mode', choices=['all','solve','verify'], default='all')
    p.add_argument('--block')
    p.add_argument('--rerun', action='store_true')
    p.add_argument('--session-mode', choices=['legacy','rpc','rpc-tools'], default='rpc',
                   help='legacy=单步临时 Pi；rpc=持久 Pi RPC 会话；rpc-tools=Pi 工具扩展回调（P2）')
    p.add_argument('--question-window', type=int, default=0, help='每任务活跃题窗（0=按 workers 自动扩缩）')
    p.add_argument('--session-slots', type=int, default=0, help='并发角色会话上限（0=按 workers）')
    p.add_argument('--verify-slots', type=int, default=0, help='verify 会话保留槽位（0=不保留）')
    p.add_argument('--pi-max-live', type=int, default=0, help='全局 Pi 进程硬上限（0=不限）')
    p.add_argument('--idle-seconds', type=float, default=600, help='空闲 Pi 会话回收阈值（秒）')
    p.add_argument('--idle-turns', type=int, default=2, help='空闲 Pi 会话回收轮数')
    p.add_argument('--schedule-policy', choices=['auto', 'pipelined', 'solve_first'], default='auto',
                   help='auto=离线/低并发先全解后盲验、在线高并发交错并行；pipelined=交错；solve_first=先全解后盲验')
    p.add_argument('--reopen-limit', type=int, default=1,
                   help='非 verified 题（conflict/insufficient/blocked）在空闲并发时自动回炉攻坚次数（0=关闭）')
    p.add_argument('--context-window', type=int, default=0,
                   help='模型上下文窗口上限 token（0=在线默认 1M，离线按模型配置动态获取）')
    p.add_argument('--compact-tokens', type=int, default=0,
                   help='主动上下文折叠软阈值 token（0=在线默认 128k 保 91%%+ KV-Cache 与长记忆，离线按模型窗口 65%%）')
    p.add_argument('--compact-turns', type=int, default=0,
                   help='同一 RPC 会话连续多少轮后主动折叠压缩（默认 0=仅按 token 阈值，避免过早打断热缓存）')
    p.add_argument('--block-sessions', dest='block_sessions', action='store_true', default=True,
                   help='启用板块级共享会话（同子板块最多 6 题共享热 Pi RPC 进程与 scratch/，verify 严格隔离，默认启用）')
    p.add_argument('--no-block-sessions', dest='block_sessions', action='store_false',
                   help='关闭板块级共享会话，退回每题独立会话')
    p.add_argument('--block-max-questions', type=int, default=0,
                   help='单个子板块静态切块上限（默认 0=自然整块入场+运行期三事件动态拆分+共享 scratch/；>0 强制静态切块）')
    p.add_argument('--group-size', type=int, default=0,
                   help='同源题群批解规模（默认 0=离线板块模式自动 3 题/组，在线默认 1；设 1 关闭组题批解，范围 1..6）')
    p.add_argument('--fast-sweep-tools', type=int, default=0,
                   help='Pass 1 快扫单题工具调用初筛上限（默认 0=离线且开启回炉时自动 10 轮，超限暂挂待全卷扫完后 Pass 2 满额攻坚）')
    p.add_argument('--verify-mode', choices=['directed', 'blind', 'tiered'], default=None,
                   help='默认在线 directed、离线 tiered（Tier-A 零模型重放直通L2 / Tier-B 轻复核 / Tier-C 完整定向）；blind=无路径盲验')
    p.add_argument('--max-question-tokens', type=int, default=2_500_000,
                   help='单题累计 token 硬上限（跨会话/handoff/reopen 合计，0=不限，默认 2500000）')
    p.add_argument('--reopen-budget-scale', type=float, default=0.65,
                   help='回炉重开会话的预算缩放比例（0.25~1.0，默认 0.65）')
    p.add_argument('--reopen-l2', dest='reopen_l2', action='store_true', default=None,
                   help='允许空闲回炉尝试将 L2 轻验证升级为 L3（directed/blind 模式默认开启）')
    p.add_argument('--no-reopen-l2', dest='reopen_l2', action='store_false',
                   help='禁止回炉 L2 轻验证，仅回炉未通过题（tiered 分层模式默认关闭以加速自动 freeze）')
    p.set_defaults(func=cmd_runtime, timeout=0)
    for name in ('runtime-status', 'runtime-stop', 'runtime-check'):
        p = sub.add_parser(name)
        p.add_argument('--task', required=True)
        p.set_defaults(func=cmd_runtime)
    p = sub.add_parser('runtime-harvest', help='热切换立即收尾模式：优先保底全卷出答案，完成后自动恢复正常验证')
    p.add_argument('--task', required=True)
    p.add_argument('--cancel', action='store_true', help='取消立即收尾模式')
    p.set_defaults(func=cmd_runtime)

    p = sub.add_parser("init", help="初始化任务目录")
    p.add_argument("--task", required=True)
    p.add_argument("--questions", required=True, help="题目文本文件（Q1：... 格式）")
    p.add_argument("--material", default=None, help="检材/材料根目录")
    p.add_argument("--mode", default="normal", choices=["normal", "fast", "competition-fast"])
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("run", help="解题阶段")
    add_common(p)
    p.add_argument("--max-attempts", type=int, default=2)
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("run-blocks", help="确定性并行调度所有板块（不经 Leader 规划）")
    add_common(p)
    p.add_argument("--block", nargs="*", default=None, help="只跑指定板块 id")
    p.add_argument("--poll", type=int, default=5, help="轮询秒数")
    p.add_argument("--no-verify", dest="verify", action="store_false",
                   help="只解题，不自动进入验证阶段")
    p.add_argument("--no-consult", dest="consult_auto", action="store_false",
                   help="不自动批准 pending 咨询")
    p.add_argument("--no-recover", dest="recover", action="store_false",
                   help="不自动补派 partial 板块的缺题")
    p.add_argument("--retry-failed", type=int, default=1,
                   help="整块失败后自动重试次数（默认 1；保留原板块，不拆题）")
    p.add_argument("--no-mark-insufficient", dest="mark_insufficient", action="store_false",
                   help="连续失败后不要把未作答题标为证据不足")
    p.add_argument("--consult-timeout", type=int, default=300, help="等待咨询结果秒数")
    p.set_defaults(func=cmd_run_blocks, verify=True, consult_auto=True, recover=True,
                   mark_insufficient=True)

    p = sub.add_parser("orchestrate", help="统一调度 solve/verify：verify 使用空闲并发")
    add_common(p)
    p.add_argument("--poll", type=int, default=3, help="轮询秒数")
    p.add_argument("--two-phase", action="store_true",
                   help="按 T_run/T_verify/T_buffer 两阶段调度（需要 --budget-duration 或已有 budget）")
    p.add_argument("--budget-duration", type=int, default=0,
                   help="总预算秒数；设置后自动启用两阶段并写 case/state/budget.json")
    p.add_argument("--machines", default=None,
                   help="逗号分隔的机器名（config/machines.json）；按块轮询远程派发")
    p.add_argument("--fallback-open-ended", dest="fallback_open_ended",
                   action="store_true", default=True,
                   help="板块/单题连续失败后自动切 open_ended（默认开）")
    p.add_argument("--no-fallback-open-ended", dest="fallback_open_ended",
                   action="store_false", help="关闭自动 open_ended 兜底")
    p.add_argument("--no-verify", dest="verify", action="store_false",
                   help="只跑 solve，不调度 verify")
    p.add_argument("--no-consult", dest="consult", action="store_false",
                   help="不自动批准 pending 咨询")
    p.add_argument("--max-solve-attempts", type=int, default=2,
                   help="单块/单题最多 solve 尝试次数（含首次）")
    p.add_argument("--max-verify-attempts", type=int, default=2,
                   help="单题最多 verify 尝试次数")
    p.add_argument("--verify-chunk", type=int, default=8,
                   help="verify 块超过多少题时按块拆成多个 verifier（0=不拆，默认 8）")
    p.add_argument("--presplit", dest="presplit", action="store_true", default=True,
                   help="启动前把超过阈值的板块预拆成多个执行会话")
    p.add_argument("--no-presplit", dest="presplit", action="store_false",
                   help="关闭超大板块预拆")
    p.add_argument("--presplit-threshold", type=int, default=16,
                   help="超过多少题触发预拆（默认 16）")
    p.add_argument("--presplit-size", type=int, default=8,
                   help="预拆后每组题数（默认 8）")
    p.add_argument("--auto-split", dest="auto_split", action="store_true", default=True,
                   help="controller 检测到板块长时间无进展时自动按 evidence chains 拆分")
    p.add_argument("--no-auto-split", dest="auto_split", action="store_false",
                   help="关闭 controller 自动拆分")
    p.add_argument("--no-progress-split", type=int, default=1800,
                   help="板块多少秒没有新结果就触发自动拆分（默认 1800；重检材可再调大）")
    p.add_argument("--activity-grace", type=int, default=300,
                   help="日志/心跳在多少秒内仍更新就视为活跃，不 kill（默认 300）")
    p.add_argument("--no-progress-hard", type=int, default=3600,
                   help="即使日志活跃，超过多少秒无结果也强制处理（默认 3600）")
    p.add_argument("--single-block-stall", type=int, default=2400,
                   help="单题块无进展阈值（默认 2400）")
    p.add_argument("--small-block-stall", type=int, default=1800,
                   help="2–3 题块无进展阈值（默认 1800）")
    p.add_argument("--heavy-block-stall", type=int, default=2400,
                   help="heavy 块无进展阈值（默认 2400）")
    p.add_argument("--max-split-depth", type=int, default=2,
                   help="最多拆分几层，默认 2")
    p.add_argument("--max-fallback-groups", type=int, default=4,
                   help="fallback 最多拆成几组（默认 4）")
    p.add_argument("--io-aware", dest="io_aware", action="store_true", default=True,
                   help="按镜像限制 heavy 扫描并发，避免多个 worker 同时扫同一 E01")
    p.add_argument("--no-io-aware", dest="io_aware", action="store_false",
                   help="关闭 I/O 分层并发限制")
    p.add_argument("--heavy-workers", type=int, default=6,
                   help="全局 heavy 扫描并发上限（默认 6）")
    p.add_argument("--heavy-per-image", type=int, default=3,
                   help="同一镜像同时运行的 heavy 扫描上限（默认 3）")
    p.add_argument("--per-image-workers", type=int, default=6,
                   help="同一镜像同时运行的任意任务上限（默认 6）")
    p.add_argument("--split-group-size", type=int, default=3,
                   help="watchdog fallback 拆分时每组题数（默认 3）")
    p.add_argument("--watchdog-stall-kill", dest="watchdog_stall_kill", action="store_true", default=True,
                   help="无进展且无法拆分时提前 kill 并按新上下文重试")
    p.add_argument("--no-watchdog-stall-kill", dest="watchdog_stall_kill", action="store_false",
                   help="无进展时不提前 kill，等作业自身超时")
    p.add_argument("--max-worker-descendants", type=int, default=24,
                   help="单个 worker 允许的最大子进程数；超过且持续 grace 秒则终止（默认 24）")
    p.add_argument("--resource-abuse-grace", type=int, default=600,
                   help="子进程数超限后观察多少秒再终止（默认 600）")
    p.add_argument("--dry-run", action="store_true", help="只打印初始调度队列，不启动作业")
    p.set_defaults(func=cmd_orchestrate, verify=True, consult=True, auto_split=True, io_aware=True)

    p = sub.add_parser("verify", help="独立验证阶段")
    add_common(p)
    p.add_argument("--all", action="store_true", help="包括已验证题目")
    p.add_argument("--adversarial", action="store_true", help="对抗验证：尝试推翻候选答案")
    p.add_argument("--per-question", action="store_true",
                   help="退回单题验证；默认按板块块级验证")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("finalize", help="汇总 final-answers 并生成 writeup")
    p.add_argument("--task", required=True)
    p.add_argument("--include-skipped", action="store_true", help="把用户确认不需验证的题也纳入提交区")
    p.add_argument("--allow-unverified", action="store_true",
                   help="显式允许存在未验证题时生成汇总（未验证题仍不会进入提交区）")
    p.add_argument("--allow-audit-gaps", action="store_true",
                   help="允许 verified 缺 verdict/日志/报告的旧任务通过（会记录风险）")
    p.add_argument("--allow-low-conf", action="store_true",
                   help="允许无证据或 conf<0.60 的答案进入提交区（会记录 low_conf）")
    p.add_argument("--require-multi-solution", action="store_true",
                   help="要求每题都有 multi_solution 对比（高价值赛制建议开启）")
    p.set_defaults(func=cmd_finalize)

    p = sub.add_parser("benchmark", help="用外部答案表给任务打 ground-truth 评分")
    p.add_argument("--task", required=True)
    p.add_argument("--answer-key", required=True, help="双版答案 markdown 或答案速查表")
    p.add_argument("--prefer", choices=["consensus", "gongzhonghao", "xidian"],
                   default="consensus", help="冲突题偏好口径（默认只统计一致题）")
    p.add_argument("--verbose", action="store_true", help="打印逐题报告")
    p.add_argument("--only-present", action="store_true",
                   help="只评任务里实际存在的题目（定向重测子集，不把未建题算错）")
    p.set_defaults(func=cmd_benchmark)

    p = sub.add_parser("stability", help="对比多次运行/多个任务的答案稳定性")
    p.add_argument("--tasks", nargs="+", required=True, help="两个或更多任务目录")
    p.add_argument("--answer-key", default=None, help="可选：同时计算每题正确性")
    p.add_argument("--out", default=None, help="输出 JSON 路径")
    p.add_argument("--verbose", action="store_true", help="打印翻转题")
    p.set_defaults(func=cmd_stability)

    p = sub.add_parser("verify-audit", help="审计 verified 是否有 verdict/日志/报告")
    p.add_argument("--task", required=True)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fix", action="store_true", help="把缺审计记录的题回退为未验证")
    p.set_defaults(func=cmd_verify_audit)

    p = sub.add_parser("budget-init", help="初始化 T_run/T_verify/T_buffer 预算")
    p.add_argument("--task", required=True)
    p.add_argument("--duration", type=int, required=True, help="总预算秒数")
    p.add_argument("--run-ratio", type=float, default=0.60)
    p.add_argument("--verify-ratio", type=float, default=0.30)
    p.set_defaults(func=cmd_budget_init)

    p = sub.add_parser("budget-status", help="查看当前预算阶段与剩余时间")
    p.add_argument("--task", required=True)
    p.set_defaults(func=cmd_budget_status)

    p = sub.add_parser("multi-solution", help="对高风险题跑第二路独立解法并比较")
    p.add_argument("--task", required=True)
    p.add_argument("--question", default=None)
    p.add_argument("--block", default=None)
    p.add_argument("--expert", default=None, help="第二路专家域（默认 toolbox）")
    p.add_argument("--chain", default="open_ended", help="第二路专家链（默认 open_ended）")
    p.add_argument("--tag", default="multi1", help="候选标记")
    p.add_argument("--max-questions", type=int, default=0, help="最多处理几题（0=全部）")
    p.add_argument("--attempt", type=int, default=1)
    p.add_argument("--loose", action="store_true", help="宽松比较（包含即算一致）")
    p.add_argument("--keep-status", action="store_true", help="分歧时不改主状态")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--material-root", default=None)
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_multi_solution)

    p = sub.add_parser("compare-solutions", help="比较已有 alt 候选与主答案")
    p.add_argument("--task", required=True)
    p.add_argument("--question", default=None)
    p.add_argument("--block", default=None)
    p.add_argument("--tag", default="multi1")
    p.add_argument("--loose", action="store_true")
    p.add_argument("--apply", action="store_true", help="分歧时把状态改为存在冲突")
    p.set_defaults(func=cmd_compare_solutions)

    p = sub.add_parser("normalize-answer", help="答案格式归一化（不重做、不清空证据）")
    p.add_argument("--task", required=True)
    p.add_argument("--question", default=None)
    p.add_argument("--apply", action="store_true", help="写回 answers；默认只预览")
    p.set_defaults(func=cmd_normalize_answer)

    p = sub.add_parser("status", help="查看进度")
    p.add_argument("--task", required=True)
    p.add_argument("--json", action="store_true", help="输出机器可读 JSON")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("case-map", help="生成全局只读证据地图（manifest/index/users/credentials）")
    p.add_argument("--task", required=True)
    p.add_argument("--max-entries", type=int, default=20000, help="每个根目录最多索引条目")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_case_map)

    p = sub.add_parser("case-list", help="案件列表（按 case.json / 任务进度）")
    p.add_argument("--tasks-dir", default=str(ROOT / "tasks"))
    p.add_argument("--status", choices=["all", "active", "archived"], default="all")
    p.add_argument("--tag", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_case_list)

    p = sub.add_parser("case-update", help="更新案件标题/标签/状态/备注")
    p.add_argument("--task", required=True)
    p.add_argument("--title", default=None)
    p.add_argument("--tags", nargs="*", default=None)
    p.add_argument("--status", choices=["active", "archived"], default=None)
    p.add_argument("--notes", default=None)
    p.set_defaults(func=cmd_case_update)

    p = sub.add_parser("case-archive", help="归档案件（不移动目录）")
    p.add_argument("--task", required=True)
    p.set_defaults(func=cmd_case_archive)

    p = sub.add_parser("case-restore", help="恢复归档案件")
    p.add_argument("--task", required=True)
    p.set_defaults(func=cmd_case_restore)

    p = sub.add_parser("case-export", help="导出案件状态文件为 zip（不含检材/大产物）")
    p.add_argument("--task", required=True)
    p.add_argument("--out", default=None)
    p.set_defaults(func=cmd_case_export)

    p = sub.add_parser("worker-solve", help="前台执行单题解题（供 dispatch/人工调试）")
    p.add_argument("--task", required=True)
    p.add_argument("--question", required=True)
    p.add_argument("--job-file", default=None)
    p.add_argument("--attempt", type=int, default=0)
    p.add_argument("--expert", default=None, help="专家域：disk/linux/windows/memory/...")
    p.add_argument("--chain", default=None, help="专家链：mem_forensics/net_traffic/.../open_ended")
    p.add_argument("--material-root", default=None, help="覆盖任务登记的检材根目录（多机路径映射）")
    p.add_argument("--tag", default=None, help="候选标记（alt 求解时写入 work/QX/alt-<tag>.json）")
    p.add_argument("--no-commit", action="store_true", help="只产出候选，不写主答案（多解法用）")
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_worker_solve)

    p = sub.add_parser("worker-solve-block", help="前台执行板块解题（一个会话解一组题）")
    p.add_argument("--task", required=True)
    p.add_argument("--block", required=True)
    p.add_argument("--job-file", default=None)
    p.add_argument("--attempt", type=int, default=0)
    p.add_argument("--expert", default=None)
    p.add_argument("--chain", default=None, help="专家链：mem_forensics/net_traffic/.../open_ended")
    p.add_argument("--material-root", default=None, help="覆盖任务登记的检材根目录（多机路径映射）")
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--only-missing", action="store_true", help="增量重试：只解未作答题目")
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_worker_solve_block)

    p = sub.add_parser("recover-block", help="从板块日志回收 <RESULT>（解析失败时）")
    p.add_argument("--task", required=True)
    p.add_argument("--block", required=True)
    p.add_argument("--log", required=True)
    p.set_defaults(func=cmd_recover_block)

    p = sub.add_parser("blocks-set", help="写入板块划分（Leader/GUI 调用）")
    p.add_argument("--task", required=True)
    p.add_argument("--json", default=None, help="板块 JSON 数组字符串")
    p.add_argument("--file", default=None, help="板块 JSON 文件")
    p.set_defaults(func=cmd_blocks_set)

    p = sub.add_parser("blocks-list", help="查看板块划分")
    p.add_argument("--task", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_blocks_list)

    p = sub.add_parser("block-status", help="读取 worker 的进度/阻塞/建议反馈")
    p.add_argument("--task", required=True)
    p.add_argument("--block", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_block_status)

    p = sub.add_parser("blocks-revise", help="动态拆分/合并/移动板块（不覆盖未涉及块）")
    p.add_argument("--task", required=True)
    p.add_argument("--json", default=None)
    p.add_argument("--file", default=None)
    p.set_defaults(func=cmd_blocks_revise)

    p = sub.add_parser("blocks-auto-split", help="按 worker 的 evidence chains 自动拆分未完成题")
    p.add_argument("--task", required=True)
    p.add_argument("--block", required=True)
    p.add_argument("--dry-run", action="store_true", help="只输出 ops，不写 blocks")
    p.set_defaults(func=cmd_blocks_auto_split)

    p = sub.add_parser("set-material", help="更新任务检材路径（只登记，不写入检材）")
    p.add_argument("--task", required=True)
    p.add_argument("--path", required=True)
    p.set_defaults(func=cmd_set_material)

    p = sub.add_parser("platform-import-doc", help="导入比赛平台 endpoints.json / Markdown 接口文档")
    p.add_argument("--task", required=True)
    p.add_argument("--doc", required=True)
    p.set_defaults(func=cmd_platform_import_doc)

    p = sub.add_parser("platform-fetch", help="从比赛平台抓题到任务（只读+建答案行，不自动提交）")
    p.add_argument("--task", required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--token", default=None)
    p.add_argument("--user-id", required=True)
    p.add_argument("--exam-id", required=True)
    p.add_argument("--exam-name", default="测试")
    p.add_argument("--record-id", required=True)
    p.set_defaults(func=cmd_platform_fetch)

    p = sub.add_parser("platform-status", help="查看平台题号/本地答案/提交次数")
    p.add_argument("--task", required=True)
    p.set_defaults(func=cmd_platform_status)

    p = sub.add_parser("platform-submit", help="提交单题到比赛平台（必须 --yes）")
    p.add_argument("--task", required=True)
    p.add_argument("--question", required=True)
    p.add_argument("--token", default=None)
    p.add_argument("--stage", action="store_true", help="提交后执行阶段提交")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(func=cmd_platform_submit)

    p = sub.add_parser("platform-submit-all", help="批量提交本地答案（必须 --yes；--finish 才交卷）")
    p.add_argument("--task", required=True)
    p.add_argument("--token", default=None)
    p.add_argument("--stage", action="store_true", help="全部完成后做一次阶段提交")
    p.add_argument("--auto-stage", action="store_true",
                   help="按 subject-status.readLock 自动阶段解锁后继续提交")
    p.add_argument("--max-stages", type=int, default=10)
    p.add_argument("--plan", action="store_true", help="只读计划：显示题目/答案/提交次数/可答状态")
    p.add_argument("--force", action="store_true", help="即使 submitCount 已达 2 也重提（会消耗额度/可能被拒）")
    p.add_argument("--finish", action="store_true", help="全部成功后才交卷（不可撤回）")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(func=cmd_platform_submit_all)

    p = sub.add_parser("worker-verify", help="前台执行单题验证（供 dispatch/人工调试）")
    p.add_argument("--task", required=True)
    p.add_argument("--question", required=True)
    p.add_argument("--job-file", default=None)
    p.add_argument("--attempt", type=int, default=0)
    p.add_argument("--adversarial", action="store_true", help="对抗验证：尝试推翻候选答案")
    p.add_argument("--expect-version", default="", help="候选答案签名；变化则丢弃本次验证")
    p.add_argument("--material-root", default=None, help="覆盖任务登记的检材根目录（多机路径映射）")
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_worker_verify)

    p = sub.add_parser("worker-verify-block", help="前台执行块级验证（一个板块一个 verifier）")
    p.add_argument("--task", required=True)
    p.add_argument("--block", required=True)
    p.add_argument("--verify-id", default=None)
    p.add_argument("--questions", nargs="*", default=None)
    p.add_argument("--job-file", default=None)
    p.add_argument("--attempt", type=int, default=0)
    p.add_argument("--adversarial", action="store_true")
    p.add_argument("--material-root", default=None, help="覆盖任务登记的检材根目录（多机路径映射）")
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--timeout", type=int, default=1800)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_worker_verify_block)

    p = sub.add_parser("dispatch", help="后台派发一个 worker 作业（即返回）")
    p.add_argument("--task", required=True)
    p.add_argument("--question", default=None)
    p.add_argument("--block", default=None, help="板块 id：一个会话解一组题（目前仅 solve）")
    p.add_argument("--kind", required=True, choices=["solve", "verify"])
    p.add_argument("--verify-id", default=None)
    p.add_argument("--verify-questions", nargs="*", default=None)
    p.add_argument("--expert", default=None, help="专家域：disk/linux/windows/memory/network/media/docs/reverse/stego")
    p.add_argument("--chain", default=None, help="专家链：mem_forensics/net_traffic/.../open_ended")
    p.add_argument("--material-root", default=None, help="覆盖任务登记的检材根目录（多机路径映射）")
    p.add_argument("--remote", default=None, help="机器名（config/machines.json）；省略=本机")
    p.add_argument("--adversarial", action="store_true", help="验证时启用对抗模式")
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--only-missing", action="store_true", help="板块 solve 增量重试：只解未作答题目")
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_dispatch)

    p = sub.add_parser("events", help="Controller 事件长轮询（Leader 用，不再 sleep）")
    p.add_argument("--task", required=True)
    p.add_argument("--timeout", type=int, default=60)
    p.set_defaults(func=cmd_events)

    p = sub.add_parser("jobs", help="查看作业队列")
    p.add_argument("--task", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_jobs)

    p = sub.add_parser("collect", help="收取已完成作业的结果")
    p.add_argument("--task", required=True)
    p.add_argument("--job", default=None)
    p.add_argument("--peek", action="store_true", help="只查看，不标记已收取")
    p.set_defaults(func=cmd_collect)

    p = sub.add_parser("rework", help="重做某题（保留历史）")
    p.add_argument("--task", required=True)
    p.add_argument("--question", required=True)
    p.add_argument("--reason", default=None)
    p.set_defaults(func=cmd_rework)

    p = sub.add_parser("escalate", help="Leader 升级：转 open_ended 或转人工")
    p.add_argument("--task", required=True)
    p.add_argument("--question", required=True)
    p.add_argument("--to", required=True, choices=["open_ended", "human"])
    p.add_argument("--reason", default=None)
    p.add_argument("--dispatch", action="store_true", help="转 open_ended 后立即派单")
    p.add_argument("--timeout", type=int, default=900)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_escalate)

    p = sub.add_parser("adjudicate", help="人工裁定 conflict/insufficient，或标记用户确认")
    p.add_argument("--task", required=True)
    p.add_argument("--question", required=True)
    p.add_argument("--answer", default=None)
    p.add_argument("--status", default="用户确认不需验证",
                   choices=["已验证", "用户确认不需验证", "证据不足", "存在冲突"])
    p.add_argument("--level", default=None)
    p.add_argument("--reason", default=None)
    p.set_defaults(func=cmd_adjudicate)

    p = sub.add_parser("session-cmd", help="打印接管某个会话的 pi 命令")
    p.add_argument("--task", required=True)
    p.add_argument("--role", required=True, choices=["leader", "worker"])
    p.add_argument("--question", default=None)
    p.add_argument("--block", default=None, help="板块 id（板块会话）")
    p.add_argument("--phase", default="solve", choices=["solve", "verify"])
    p.add_argument("--attempt", type=int, default=1)
    p.set_defaults(func=cmd_session_cmd)

    p = sub.add_parser("agent", help="启动 Leader Agent（自主规划与调度）")
    p.add_argument("--task", required=True)
    p.add_argument("--timeout", type=int, default=3600)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.add_argument("--max-parallel", type=int, default=None)
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--session-id", default=None, help="Leader 会话 ID（默认 leader；from-brief 时自动新建）")
    p.add_argument("--from-brief", action="store_true",
                   help="压缩上下文续接：读 brief.md 开新 Leader 会话")
    p.add_argument("--no-auto-finalize", action="store_true",
                   help="Leader 收敛后不自动 finalize（默认由外层程序汇总）")
    p.set_defaults(func=cmd_agent)

    p = sub.add_parser("brief", help="生成任务简报（压缩上下文用，文件即记忆）")
    p.add_argument("--task", required=True)
    p.add_argument("--print", action="store_true", help="直接打印简报内容")
    p.set_defaults(func=cmd_brief)

    p = sub.add_parser("chat", help="和 Leader / 某个 worker 会话直接对话")
    p.add_argument("--task", required=True)
    p.add_argument("--session", default="leader", help="leader 或 QX-solve-aN / QX-verify-aN")
    p.add_argument("--message", required=True)
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_chat)

    p = sub.add_parser("consult", help="跨专项咨询：以精简上下文调用一次专项 agent（同步）")
    p.add_argument("--task", required=True)
    p.add_argument("--from", dest="frm", required=True, help="发起题号，如 Q5")
    p.add_argument("--need", required=True, help="要咨询的具体问题")
    p.add_argument("--files", nargs="*", default=None, help="允许参考的最小文件列表")
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--timeout", type=int, default=300)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_consult)

    p = sub.add_parser("consult-request", help="提交异步咨询请求（等待 Leader 审批）")
    p.add_argument("--task", required=True)
    p.add_argument("--from", dest="frm", required=True)
    p.add_argument("--need", required=True)
    p.add_argument("--files", nargs="*", default=None)
    p.add_argument("--reason", default=None, help="为什么需要这条线索")
    p.add_argument("--urgency", default="normal", choices=["normal", "high", "blocking"])
    p.add_argument("--force", action="store_true", help="跳过同题 3 次限流")
    p.set_defaults(func=cmd_consult_request)

    p = sub.add_parser("consult-list", help="查看咨询请求队列")
    p.add_argument("--task", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_consult_list)

    p = sub.add_parser("consult-approve", help="Leader 批准咨询请求并启动专项 agent")
    p.add_argument("--task", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--by", default=None)
    p.set_defaults(func=cmd_consult_approve)

    p = sub.add_parser("consult-reject", help="Leader 拒绝咨询请求")
    p.add_argument("--task", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--reason", default=None)
    p.add_argument("--by", default=None)
    p.set_defaults(func=cmd_consult_reject)

    p = sub.add_parser("consult-run", help="内部：执行已批准的咨询请求")
    p.add_argument("--task", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--model-mode", choices=["online", "local"], default=None)
    p.add_argument("--timeout", type=int, default=600)
    p.add_argument("--provider", default=None)
    p.add_argument("--model", default=None)
    p.add_argument("--pi-bin", default=None)
    p.set_defaults(func=cmd_consult_run)

    p = sub.add_parser("consult-status", help="查看单个咨询请求状态")
    p.add_argument("--task", required=True)
    p.add_argument("--id", required=True)
    p.set_defaults(func=cmd_consult_status)

    p = sub.add_parser("consult-wait", help="等待咨询结果（worker 用）")
    p.add_argument("--task", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--timeout", type=int, default=600)
    p.set_defaults(func=cmd_consult_wait)

    p = sub.add_parser("brief-check", help="估算 Leader 上下文用量，判断是否需要 brief")
    p.add_argument("--task", required=True)
    p.add_argument("--limit", type=int, default=120000)
    p.set_defaults(func=cmd_brief_check)

    p = sub.add_parser("watch", help="自动接力：Leader 触发 brief 后自动以简报续接")
    p.add_argument("--task", required=True)
    p.add_argument("--max-parallel", type=int, default=2)
    p.add_argument("--timeout", type=int, default=3600)
    p.add_argument("--max-rounds", type=int, default=5)
    p.add_argument("--hard-limit-bytes", type=int, default=0,
                   help="硬监控：Leader 会话文件超过该字节数就强制终止并接力（0=关闭）")
    p.set_defaults(func=cmd_watch)

    p = sub.add_parser("toolbox", help="查看可用工具与专家域")
    p.add_argument("--task", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_toolbox)

    p = sub.add_parser("remote-list", help="列出 config/machines.json 中的机器")
    p.set_defaults(func=cmd_remote_list)

    p = sub.add_parser("remote-check", help="检查本机/SSH 远程 worker 连通性与路径")
    p.add_argument("--machine", required=True)
    p.set_defaults(func=cmd_remote_check)

    p = sub.add_parser("remote-exec", help="内部：paramiko 执行远程命令并写日志")
    p.add_argument("--machine", required=True)
    p.add_argument("--log", required=True)
    p.add_argument("--command", required=True)
    p.set_defaults(func=cmd_remote_exec)

    p = sub.add_parser("mode", help="查看/切换模型模式（online/local）")
    p.add_argument("--set", choices=["online", "local"], default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_mode)

    p = sub.add_parser("distill", help="从已验证题目蒸馏技能候选")
    p.add_argument("--task", required=True)
    p.set_defaults(func=cmd_distill)

    p = sub.add_parser("distill-list", help="查看技能候选")
    p.add_argument("--task", required=True)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_distill_list)

    p = sub.add_parser("distill-approve", help="确认候选并写入技能库")
    p.add_argument("--task", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--target", default=None)
    p.set_defaults(func=cmd_distill_approve)

    p = sub.add_parser("distill-reject", help="拒绝候选")
    p.add_argument("--task", required=True)
    p.add_argument("--id", required=True)
    p.add_argument("--reason", default=None)
    p.set_defaults(func=cmd_distill_reject)

    p = sub.add_parser("auto", help="一键：解题 -> 验证 -> 汇总")
    add_common(p)
    p.add_argument("--verify", action="store_true", default=True)
    p.add_argument("--no-verify", dest="verify", action="store_false")
    p.add_argument("--include-skipped", action="store_true", default=False)
    p.add_argument("--max-attempts", type=int, default=2)
    p.set_defaults(func=cmd_auto)

    return ap


def _raise_nofile_limit(target: int = 4096) -> None:
    """macOS defaults to a 256 soft FD limit; bump safely for concurrent workers."""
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


def main() -> None:
    _raise_nofile_limit()
    ap = build_parser()
    args = ap.parse_args()
    if str(os.environ.get("PF_LEADER_POLICY", "")).strip() == "1" and args.cmd not in LEADER_ALLOWED:
        print(json.dumps({
            "status": "refused",
            "reason": "leader policy：该命令不在 Leader 受限动作空间内",
            "cmd": args.cmd, "allowed": sorted(LEADER_ALLOWED),
        }, ensure_ascii=False))
        raise SystemExit(3)
    try:
        if args.cmd in {'agent','watch','orchestrate','auto','run','run-blocks','verify'} and os.environ.get('PF_LEGACY_RUNTIME') != '1':
            print('[runtime] 已转入程序主控；旧版专用调度选项不适用于新内核。', file=sys.stderr)
            cmd_runtime(args)
        elif args.cmd in {'dispatch','worker-solve','worker-solve-block','worker-verify','worker-verify-block','chat','consult','consult-run','multi-solution'} and os.environ.get('PF_LEGACY_RUNTIME') != '1':
            raise RuntimeError('旧的直接模型调用入口已隔离；请使用 runtime --questions 或 --block')
        else:
            args.func(args)
    except (RuntimeError, ValueError, OSError) as exc:
        # Platform/network errors are user-facing; do not dump a traceback into
        # the GUI action panel for an expired token or a dead connection.
        print(f"[error] {exc}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()

"""Headless GUI smoke test: server, page assets, action validation, doc import."""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable
CTL = ROOT / "ctl" / "forensics_ctl.py"
TASK = ROOT / "tasks" / "_gui-smoke"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def get(url: str, data: dict | None = None) -> tuple[int, bytes]:
    body = None
    headers = {}
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def post_action(port: int, payload: dict) -> dict:
    status, raw = get(f"http://127.0.0.1:{port}/api/action", payload)
    return json.loads(raw.decode("utf-8"))


def main() -> int:
    if TASK.exists():
        shutil.rmtree(TASK, ignore_errors=True)
    subprocess.run([PY, "-I", "-X", "utf8", str(CTL), "init", "--task", str(TASK),
                    "--questions", str(ROOT / "sandbox" / "questions.txt"),
                    "--material", str(ROOT / "sandbox")],
                   cwd=str(ROOT), check=True, capture_output=True, text=True)
    port = free_port()
    log = tempfile.NamedTemporaryFile(prefix="pi-gui-smoke-", suffix=".log", delete=False)
    proc = subprocess.Popen([PY, "-I", "-X", "utf8", str(ROOT / "gui" / "server.py"),
                             "--task", "tasks/_gui-smoke", "--port", str(port)],
                            cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT)
    try:
        base = f"http://127.0.0.1:{port}"
        for _ in range(40):
            try:
                status, raw = get(base + "/api/tasks")
                if status == 200:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("GUI server did not start")

        tasks = json.loads(raw.decode("utf-8"))
        assert "_gui-smoke" in tasks["tasks"], tasks

        status, raw = get(base + "/")
        html = raw.decode("utf-8")
        assert status == 200
        for marker in ("比赛平台", "生成提交区", "btnPlatformSubmitAll",
                       "platformAutoStage", "答案总览"):
            assert marker in html, marker

        d = post_action(port, {"task": "_gui-smoke", "action": "solve_block", "block": ""})
        assert d["ok"] is False and "板块" in d["error"], d

        doc = ROOT / "tasks" / "_gui-smoke" / "platform-smoke.md"
        doc.write_text("# 附录A · endpoints.json\n\n```json\n"
                       "{\"endpoints\":[{\"method\":\"GET\",\"path\":\"/x\"}]}\n```\n",
                       encoding="utf-8")
        d = post_action(port, {"task": "_gui-smoke", "action": "platform_import_doc",
                               "doc": str(doc)})
        assert d["ok"] is True and '"endpoints": 1' in d["output"], d

        d = post_action(port, {"task": "_gui-smoke", "action": "platform_status"})
        assert d["ok"] is False and "platform.json" in d["error"], d

        d = post_action(port, {"task": "_gui-smoke", "action": "platform_submit_all",
                               "plan": True, "token": "x"})
        assert d["ok"] is False and "platform.json" in d["error"], d

        print("GUI_SMOKE_OK")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
        Path(log.name).unlink(missing_ok=True)
        shutil.rmtree(TASK, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

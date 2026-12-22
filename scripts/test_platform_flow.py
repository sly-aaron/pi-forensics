"""Offline end-to-end test for platform import/fetch/submit-all.

Runs a local fake exam platform; no real credentials, network, or evidence.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
CTL = ROOT / "ctl" / "forensics_ctl.py"
PY = sys.executable

SUBJECTS = [
    {"subjectId": "s1", "type": 0},
    {"subjectId": "s2", "type": 3},
    {"subjectId": "s3", "type": 5},
    {"subjectId": "s4", "type": 0},
]
STATE = {"unlocked": {"s1", "s2"}, "answers": {}, "saves": [], "stages": 0}
ALLOW_LOCKED_READS = False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/exam/v1/examRecord/rec1":
            self._json({"code": 200, "data": {"id": "rec1", "startTime": 1000}})
            return
        if path == "/api/exam/v1/examRecord/rec1/subject-status":
            self._json({"code": 200, "data": [
                {**s, "readLock": s["subjectId"] not in STATE["unlocked"],
                 "complete": s["subjectId"] in STATE["answers"]}
                for s in SUBJECTS
            ]})
            return
        if path == "/api/exam/v1/subject/subjectAnswer":
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            sid = (q.get("subjectId") or [""])[0]
            meta = next((s for s in SUBJECTS if s["subjectId"] == sid), None)
            if not meta:
                self._json({"code": 404, "msg": "no subject"})
                return
            if sid not in STATE["unlocked"] and not ALLOW_LOCKED_READS:
                self._json({"code": 401, "msg": "题目未解锁", "data": None})
                return
            self._json({"code": 200, "data": {
                "id": sid, "subjectName": f"<p>题目 {sid}*_</p>", "type": meta["type"],
                "score": 5, "options": [] if meta["type"] == 5 else [
                    {"id": "o1", "optionName": "A", "optionContent": "甲"},
                    {"id": "o2", "optionName": "B", "optionContent": "乙"},
                ],
                "scoreJudgement": {"multiChoice": "多选题" if meta["type"] == 3 else ""},
                "answer": {"id": f"a-{sid}", "answer": None, "submitCount": 0,
                           "startTime": 1000},
            }})
            return
        self._json({"code": 404, "msg": "not found"}, 404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        if path == "/api/exam/v1/answer/saveAndNext":
            sid = body.get("subjectId")
            if sid not in STATE["unlocked"]:
                self._json({"code": 401, "msg": "题目未解锁"})
                return
            STATE["answers"][sid] = body.get("answer")
            STATE["saves"].append({"subjectId": sid, "answer": body.get("answer"),
                                   "type": body.get("type")})
            self._json({"code": 200, "data": {"answer": {
                "id": f"a-{sid}", "answer": body.get("answer"), "submitCount": 1,
            }}})
            return
        if path == "/api/exam/v1/answer/stageSubmit":
            STATE["stages"] += 1
            STATE["unlocked"] = {s["subjectId"] for s in SUBJECTS}
            self._json({"code": 200, "data": True})
            return
        if path == "/api/exam/v1/answer/submit":
            self._json({"code": 200, "data": True})
            return
        self._json({"code": 404, "msg": "not found"}, 404)


def run(*args, task: Path | None = None) -> subprocess.CompletedProcess:
    cmd = [PY, "-I", "-X", "utf8", str(CTL), *args]
    if task is not None:
        cmd += ["--task", str(task)]
    return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)


def post_json(base: str, path: str, obj: dict) -> dict:
    req = urllib.request.Request(base + path, data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    try:
        with tempfile.TemporaryDirectory(prefix="pi-platform-test-") as td:
            task = Path(td) / "task"
            doc = Path(td) / "platform.md"
            doc.write_text(
                "# 示例\n\n```json\n{\"decoy\": true} // 注释块，不能选\n```\n\n"
                "# 附录A · endpoints.json\n\n```json\n"
                "{\"endpoints\":[{\"method\":\"GET\",\"path\":\"/x\"}]}\n```\n",
                encoding="utf-8",
            )
            p = run("platform-import-doc", "--doc", str(doc), task=task)
            assert p.returncode == 0, p.stderr
            out = json.loads(p.stdout)
            assert out["endpoints"] == 1, out

            # First fetch: only s1/s2 are readable; s3/s4 must be recorded as errors.
            p = run("platform-fetch", "--base", base, "--token", "test",
                    "--user-id", "u1", "--exam-id", "e1", "--exam-name", "测试",
                    "--record-id", "rec1", task=task)
            assert p.returncode == 0, p.stderr
            first = json.loads(p.stdout.strip().splitlines()[-1])
            assert first["questions"] == 2, first
            assert len(first["read_errors"]) == 2, first
            assert first["new"] == ["Q1", "Q2"], first

            # Unlock, then fetch again: incremental merge must add Q3/Q4 and keep Q1/Q2.
            post_json(base, "/api/exam/v1/answer/stageSubmit", {})
            p = run("platform-fetch", "--base", base, "--token", "test",
                    "--user-id", "u1", "--exam-id", "e1", "--exam-name", "测试",
                    "--record-id", "rec1", task=task)
            assert p.returncode == 0, p.stderr
            second = json.loads(p.stdout.strip().splitlines()[-1])
            assert second["questions"] == 4, second
            assert second["new"] == ["Q3", "Q4"], second

            # Fill local answers directly; this test is about the platform layer.
            for qid, ans in {"Q1": "C", "Q2": "A,C", "Q3": "water", "Q4": "B"}.items():
                ap = task / "answers" / f"{qid}.md"
                text = ap.read_text(encoding="utf-8")
                text = text.replace('answer: ""', f'answer: "{ans}"', 1)
                ap.write_text(text, encoding="utf-8")

            p = run("platform-submit-all", "--token", "test", "--plan", task=task)
            assert p.returncode == 0, p.stderr
            plan = json.loads(p.stdout)
            assert plan["locks_available"] is True, plan
            readable = {x["question"]: x["readable"] for x in plan["questions"]}
            assert readable == {"Q1": True, "Q2": True, "Q3": True, "Q4": True}, readable

            # Reset the fake platform to the initial locked state, then let
            # submit-all discover the stage boundary itself.
            STATE.update({"unlocked": {"s1", "s2"}, "answers": {}, "saves": [], "stages": 0})
            p = run("platform-submit-all", "--token", "test", "--yes", "--auto-stage",
                    task=task)
            assert p.returncode == 0, p.stderr
            result = json.loads(p.stdout.strip().splitlines()[-1])
            assert result["submitted"] == ["Q1", "Q2", "Q3", "Q4"], result
            assert result["stages"] == 1, result
            assert result["errors"] == [], result
            assert STATE["stages"] == 1, STATE
            assert [s["subjectId"] for s in STATE["saves"]] == ["s1", "s2", "s3", "s4"]
            by_sid = {s["subjectId"]: s for s in STATE["saves"]}
            assert by_sid["s2"]["answer"] == "A,C", by_sid
            assert by_sid["s3"]["answer"] == '["water"]', by_sid
            print("PLATFORM_FLOW_OK")
            return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())

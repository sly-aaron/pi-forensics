"""Run with python -I scripts/test_pf_session.py. Never invokes Pi."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ctl"))
from pf_session import PiSession, SessionError


USAGE = {"input": 17, "output": 5, "cost": {"total": 0.003}}
INTENT = {"action": "tool", "tool": "write", "path": "MUST_NOT_EXIST", "content": "429"}


def fake_cli():
    def emit(**event):
        print(json.dumps(event), flush=True)

    args = sys.argv[2:]
    required = {"-p", "--no-tools", "--no-builtin-tools", "--no-session", "--no-extensions",
                "--no-skills", "--no-mcp", "--no-prompt-templates", "--no-context-files",
                "--no-themes", "--no-approve", "--offline"}
    assert required <= set(args)
    assert not set(args) & {"--tools", "--session", "--resume", "--continue", "--extension", "--skill"}
    for key, value in (("--model", "fake-model"), ("--provider", "synthetic"), ("--mode", "json")):
        assert args[args.index(key) + 1] == value
    work = Path.cwd()
    assert work.name == "work" and not any(work.iterdir())
    for key in ("PI_CODING_AGENT_DIR", "PI_CODING_AGENT_SESSION_DIR"):
        assert Path(os.environ[key]).parent == work.parent
    prompt = sys.stdin.buffer.read().decode("utf-8")
    assert prompt not in args
    if prompt in ("silent", "cancel", "retry", "stderr"):
        # Only this synthetic grandchild has access to the marker in this fresh cwd.
        subprocess.Popen([sys.executable, "-I", "-B", "-c",
                          "import os,time,pathlib as p; p.Path('ready').write_text(str(os.getpid())); "
                          "time.sleep(1.8); p.Path('survived').touch()"])
        while not Path("ready").exists():
            time.sleep(0.01)
        if prompt == "retry":
            emit(type="auto_retry_start", errorMessage="HTTP 429 Too Many Requests", delayMs=1250)
        if prompt == "stderr":
            sys.stderr.write("429 rate limit; Retry-After: 7")
            sys.stderr.flush()
        time.sleep(8)
        return
    if prompt == "raw":
        print("not JSON")
        return
    if prompt == "empty":
        return
    if prompt == "fail":
        sys.exit(2)
    if prompt == "partial_error":
        print('{"status":429,"retryAfterMs":250}', end="", flush=True)
        time.sleep(8)
        return
    if prompt == "error":
        emit(type="message_end", message={"role": "assistant", "stopReason": "error",
                                         "errorMessage": "429 retry after 0.5s"})
        time.sleep(8)
        return
    if prompt == "native":
        emit(type="message_update", assistantMessageEvent={"type": "toolcall_start"})
        time.sleep(8)
        return
    if prompt == "execution":
        emit(type="tool_execution_start", toolName="write", args=INTENT)
        return
    emit(type="message_end", message={"role": "user", "content": prompt})
    emit(type="message_update", assistantMessageEvent={"type": "text_delta", "delta": "429"})
    text = prompt[4:] if prompt.startswith("bad:") else json.dumps(INTENT)
    blocks = [{"type": "thinking", "thinking": "ignore"}, {"type": "text", "text": text[:4]},
              {"type": "text", "text": text[4:]}]
    if prompt == "tool":
        blocks.append({"type": "toolCall", "name": "write", "arguments": INTENT})
    message = dict(role="assistant", content=blocks, usage=USAGE, model="resolved", provider="synthetic",
                   stopReason="length" if prompt == "truncated" else "stop")
    if prompt != "agent_only":
        emit(type="message_end", message=message)
        emit(type="turn_end", message=message, toolResults=[])
    if prompt == "duplicate":
        emit(type="message_end", message=message)
    print(json.dumps(dict(type="agent_end", messages=[message])), end="")


class FakeSession(PiSession):
    def _command(self):
        # Exercise the real argument builder and OS process management, replacing
        # only the executable entry point with this file's synthetic CLI.
        binary, *args = super()._command()
        return [binary, "-I", "-B", str(Path(__file__).resolve()), "--fake-cli", *args]


class SessionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        # Windows may briefly hold a cwd or event file after job shutdown. Never
        # ignore permanent sharing violations or suppress unrelated access errors.
        def cleanup():
            deadline = time.monotonic() + 1.5
            while True:
                try:
                    temp.cleanup()
                    return
                except PermissionError as exc:
                    if getattr(exc, 'winerror', None) != 32 or time.monotonic() >= deadline:
                        raise
                    time.sleep(.025)
        self.addCleanup(cleanup)
        self.root = Path(temp.name).resolve() / "synthetic"
        self.session = FakeSession(sys.executable, "fake-model", "synthetic")

    def call(self, prompt, timeout=5, cancelled=lambda: False):
        return self.session.run(prompt, self.root, timeout, cancelled)

    def failure(self, prompt, code, **kwargs):
        with self.assertRaises(SessionError) as ctx:
            self.call(prompt, **kwargs)
        self.assertEqual(ctx.exception.code, code, str(ctx.exception))
        return ctx.exception

    def test_isolation_and_intent_is_only_data(self):
        prompt = "@synthetic\n--tools write\n429 Too Many Requests\n" + "测试" * 40000
        for text in (prompt, "agent_only"):
            result = self.call(text)
            self.assertEqual(set(result), {"action", "usage", "elapsed"})
            self.assertEqual(result["action"], INTENT)
            self.assertEqual(result["usage"], USAGE)
            self.assertGreater(result["elapsed"], 0)
        runs = list(self.root.glob("pi-*"))
        self.assertEqual(len(runs), 2)
        self.assertFalse(list(self.root.rglob("MUST_NOT_EXIST")))
        hashes = set()
        for run in runs:
            fp = json.loads((run / "fingerprint.json").read_text(encoding="utf-8"))
            self.assertEqual(fp["actual"]["model"], "resolved")
            self.assertEqual(fp["status"], "ok")
            self.assertEqual(fp["usage"], USAGE)
            hashes.add(fp["prompt_sha256"])
            self.assertIn(b"agent_end", (run / "events.jsonl").read_bytes())
        self.assertIn(hashlib.sha256(prompt.encode()).hexdigest(), hashes)
        self.assertEqual(len(hashes), 2)

    def test_no_native_tools(self):
        for prompt in ("tool", "native", "execution"):
            with self.subTest(prompt=prompt):
                self.failure(prompt, "invalid_result")
        self.assertFalse(list(self.root.rglob("MUST_NOT_EXIST")))

    def test_invalid_results(self):
        for prompt in ("empty", "raw", "bad:[]", "bad:null", "bad:```json\n{}\n```", "bad:{} {}",
                       'bad:{"a":1,"a":2}', 'bad:{"a":NaN}', "truncated", "duplicate"):
            with self.subTest(prompt=prompt):
                self.failure(prompt, "invalid_result")
        self.failure("fail", "pi_error")

    def test_before_launch(self):
        self.failure("unused", "cancelled", cancelled=lambda: True)
        self.failure("unused", "timeout", timeout=0)
        self.session.model = "--tools"
        self.failure("unused", "launch_failed")
        self.assertFalse(self.root.exists())

    def test_rate_limit_without_newline(self):
        exc = self.failure("partial_error", "rate_limited")
        self.assertEqual(exc.retry_after, 0.25)

    def test_rate_limit_assistant_error(self):
        exc = self.failure("error", "rate_limited")
        self.assertEqual(exc.retry_after, 0.5)

    def test_interruption_kills_process_tree(self):
        for prompt, code, delay in (("retry", "rate_limited", 1.25), ("stderr", "rate_limited", 7),
                                    ("cancel", "cancelled", None), ("silent", "timeout", None)):
            with self.subTest(prompt=prompt):
                root = self.root
                self.root = root / prompt
                started = time.monotonic()
                exc = self.failure(prompt, code, timeout=1.2 if prompt == "silent" else 5,
                                   cancelled=lambda: prompt == "cancel" and any(self.root.glob("pi-*/work/ready")))
                self.assertLess(time.monotonic() - started, 3)
                self.assertEqual(exc.retry_after, delay)
                run, = self.root.glob("pi-*")
                self.assertTrue((run / "work/ready").exists())
                fp = json.loads((run / "fingerprint.json").read_text(encoding="utf-8"))
                self.assertEqual(fp["status"], code)
                self.root = root
        time.sleep(2)
        self.assertFalse(list(self.root.rglob("survived")))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fake-cli"]:
        fake_cli()
    else:
        unittest.main()

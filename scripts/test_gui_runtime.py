"""离线 GUI 分流回归：python -I -B scripts/test_gui_runtime.py；不启动服务或真实 CLI。"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gui_runtime_server", ROOT / "gui" / "server.py")
gui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gui)


class GuiRuntimeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tasks = Path(tmp.name).resolve()
        self.task = self.tasks / "合成任务"
        for sub in ("questions", "answers", "jobs", "state", "runtime"):
            (self.task / sub).mkdir(parents=True)
        self.write("state.md", "---\nphase: solve\nrevision: 1\n---\n")
        self.write("state/runtime.json", {"phase": "solve"})
        self.write("blocks.json", {"blocks": [{"id": "B1", "questions": ["Q1", "Q2"]}]})
        for q in ("Q1", "Q2"):
            self.write(f"questions/{q}.md", "合成题目")
            self.write(f"answers/{q}.md", '---\nstatus: 未作答\nanswer: ""\n---\n')
        self.enterContext(patch.multiple(gui, TASKS=self.tasks, MODELS=self.tasks / "unused.json",
                                         _launches={}, _writers={}, _interrupted={}))
        self.popen = self.enterContext(patch.object(gui.subprocess, "Popen"))
        self.proc = self.popen.return_value
        self.proc.pid = 1234
        self.proc.poll.return_value = None
        self.run = self.enterContext(patch.object(gui.subprocess, "run"))
        self.run.return_value.returncode = 0
        self.run.return_value.stdout = "ok"
        self.run.return_value.stderr = ""

    def write(self, rel, data):
        (self.task / rel).write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def status(self, state="running", run_id="a", **extra):
        rt = {"run_id": run_id, "state": state, "pid": 1234, "total": 2, "done": 1,
              "verified": 1, "active": ["Q2"] if state == "running" else [], "updated_at": "now",
              "questions": {"Q1": {"status": "verified", "answer": "新答案", "reason": ""},
                            "Q2": {"status": "failed", "answer": "", "reason": "模拟失败"}}, **extra}
        self.write("runtime/status.json", rt)
        return rt

    def action(self, action, **kwargs):
        return gui.do_action({"task": self.task.name, "action": action, **kwargs})

    def files(self):
        return {p.relative_to(self.task): p.read_bytes() for p in self.task.rglob("*") if p.is_file()}

    def test_new_task_and_start_window(self):
        self.assertFalse(gui.state_payload(self.task)["legacy"])
        self.action("leader_start", max_parallel=3, timeout=45, model="m", provider="p")
        cmd = self.popen.call_args.args[0]
        self.assertEqual(cmd[5:], ["runtime", "--task", self.task.name, "--workers", "3", "--timeout", "45",
                                   "--mode", "all", "--model", "m", "--provider", "p"])
        self.assertEqual(self.popen.call_args.kwargs["cwd"], str(self.tasks))
        self.assertEqual(gui.state_payload(self.task)["runtime"]["state"], "starting")
        for action in ("leader_start", "solve_q", "chat"):
            with self.assertRaisesRegex(ValueError, "运行中"):
                self.action(action, question="Q1")
        self.popen.assert_called_once()
        self.run.assert_not_called()
        self.assertFalse(list((self.task / "jobs").iterdir()))
        self.assertFalse(list((self.task / "runtime").iterdir()))

    def test_manual_routes(self):
        for i, (action, params, args) in enumerate([
                ("solve_q", {"question": "q1"}, ["solve", "--questions", "Q1", "--rerun"]),
                ("verify_q", {"question": "Q2"}, ["verify", "--questions", "Q2", "--rerun"]),
                ("rework_q", {"question": "Q1"}, ["solve", "--questions", "Q1", "--rerun"]),
                ("solve_block", {"block": "b1"}, ["solve", "--block", "B1"]),
                ("leader_watch", {}, ["all"])]):
            with self.subTest(action=action):
                self.action(action, **params)
                cmd = self.popen.call_args.args[0]
                self.assertEqual(cmd[5:12], ["runtime", "--task", self.task.name, "--workers", "2", "--timeout", "120"])
                self.assertEqual(cmd[12:], ["--mode", *args])
                self.status("completed", str(i))

    def test_reject_bad_arguments(self):
        for action, args in [("solve_block", {"block": "B0"}), ("verify_q", {"question": "Q3"}),
                             ("leader_start", {"workers": 0}), ("leader_start", {"timeout": -1})]:
            with self.assertRaises(ValueError):
                self.action(action, **args)
        self.popen.assert_not_called()

    def test_latest_snapshot_overrides_markdown_and_old_history(self):
        self.write("jobs/old.json", {"status": "done"})
        self.write("answers/Q2.md", "---\nanswer: 旧答案\nstatus: 已验证\n---\n")
        rt = self.status("partial")
        before = self.files()
        st = gui.state_payload(self.task)
        self.assertEqual(st["runtime"], rt)
        self.assertEqual(st["jobs"], [])
        self.assertEqual(st["questions"][0]["answer"], "新答案")
        self.assertFalse(st["questions"][1]["answered"])
        self.assertEqual(st["questions"][1]["reason"], "模拟失败")
        self.assertEqual(gui.q_payload(self.task, "Q2")["answer_fm"]["answer"], "")
        self.assertEqual(gui.summary_payload(self.task)["rows"][1]["status"], "失败")
        self.assertEqual(gui.blocks_payload(self.task)["blocks"][0]["verified"], 1)
        self.assertEqual(gui.case_payload(self.task)["done"], 1)
        self.assertEqual(gui.activity_payload(self.task)["runtime"], rt)
        self.assertEqual(self.files(), before)
        self.status("completed", "b", questions={"Q1": {"status": "drafted", "answer": "草稿"}})
        rows = gui.state_payload(self.task)["questions"]
        self.assertEqual([q["answer"] for q in rows], ["草稿", "旧答案"])

    def test_running_stop_and_terminal_states(self):
        self.status()
        before = self.files()
        for action in ("chat", "leader_start", "verify_q", "finalize", "set_material"):
            with self.assertRaisesRegex(ValueError, "禁止"):
                self.action(action)
        self.action("leader_stop")
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args[0][5:], ["runtime-stop", "--task", self.task.name])
        self.assertEqual(self.run.call_args.kwargs["cwd"], str(self.tasks))
        self.assertEqual(self.files(), before)
        with self.assertRaises(ValueError):
            self.action("chat")  # 停止请求成功并非已经结束
        for state in ("completed", "cancelled", "failed", "expired", "partial"):
            self.status(state)
            info = gui.state_payload(self.task)
            self.assertEqual(info["runtime"]["state"], state)
            self.assertFalse(info["write_blocked"])
        self.assertTrue(self.action("chat", message="合成消息")["ok"])

    def test_legacy_read_only(self):
        for job in ({"status": "running"}, {"status": "done"}, "{"):
            self.write("jobs/leader-gui.json", job)
            before = self.files()
            self.assertTrue(gui.state_payload(self.task)["legacy"])
            for action in ("leader_start", "leader_stop", "solve_block", "chat", "rework_q"):
                with self.assertRaisesRegex(ValueError, "只读"):
                    self.action(action)
            self.assertEqual(before, self.files())
        (self.task / "jobs/leader-gui.json").unlink()
        self.write("answers/Q1.md", "---\nstatus: 未验证\n---\n")
        self.assertTrue(gui.state_payload(self.task)["legacy"])
        self.run.assert_not_called()
        self.popen.assert_not_called()

    def test_unreadable_snapshot_and_launch_failure(self):
        self.write("runtime/status.json", "{")
        with self.assertRaisesRegex(ValueError, "无法读取"):
            self.action("chat")
        self.status("completed")
        self.action("leader_start")
        self.assertEqual(gui.runtime_status(self.task)["state"], "starting")
        self.proc.poll.return_value = 2
        rt = gui.runtime_status(self.task)
        self.assertEqual(rt["state"], "failed")
        self.assertIn("退出", rt["error"])
        self.assertEqual(self.status("running", "new", pid=2345), gui.runtime_status(self.task))

    def test_stop_not_ready_and_interrupted(self):
        self.action("leader_start")
        self.run.return_value.stdout = '{"state":"idle"}'
        with self.assertRaisesRegex(ValueError, "尚未就绪"):
            self.action("leader_stop")
        self.status()
        before = self.files()
        self.run.return_value.stdout = '{"state":"interrupted"}'
        self.action("leader_stop")
        self.assertEqual(gui.runtime_status(self.task)["state"], "failed")
        self.assertEqual(before, self.files())
        self.status(run_id="next")
        self.assertEqual(gui.runtime_status(self.task)["state"], "running")

    def test_chat_already_writing(self):
        def during_chat(*args, **kwargs):
            with self.assertRaisesRegex(ValueError, "写操作"):
                self.action("leader_start")
            return self.run.return_value
        self.run.side_effect = during_chat
        self.action("chat", message="合成消息")
        self.popen.assert_not_called()

    def test_cli_parity_flags_and_verified_light_detail(self):
        self.action(
            "leader_start",
            workers=8, timeout=180, mode="all", provider="deepseek", model="deepseek-flash",
            session_mode="rpc", schedule_policy="solve_first", verify_mode="directed",
            block_sessions=False, block_max_questions=4, reopen_limit=2,
            question_window=6, model_slots=4, compact_tokens=48000, compact_turns=14,
            questions="Q1, Q2", rerun=True,
        )
        cmd = self.popen.call_args.args[0]
        for expected in (
            "--workers", "8", "--timeout", "180", "--mode", "all",
            "--session-mode", "rpc", "--schedule-policy", "solve_first",
            "--verify-mode", "directed", "--no-block-sessions",
            "--block-max-questions", "4", "--reopen-limit", "2",
            "--question-window", "6", "--model-slots", "4",
            "--compact-tokens", "48000", "--compact-turns", "14",
            "--questions", "Q1", "Q2", "--rerun",
        ):
            self.assertIn(expected, cmd)
        self.status("completed", "light1", questions={
            "Q1": {"status": "verified", "answer": "A", "reason": "ok", "confidence_pct": 96, "tier": "L3"},
            "Q2": {"status": "verified_light", "answer": "B", "reason": "light", "confidence_pct": 82, "tier": "L2"},
        })
        st = gui.state_payload(self.task)
        self.assertEqual(st["overview"]["verified"], 1)
        self.assertEqual(st["overview"]["verified_light"], 1)
        self.assertEqual(st["questions"][1]["status"], "轻验证")
        self.assertEqual(st["questions"][1]["tier"], "L2")
        self.assertEqual(st["questions"][1]["confidence_pct"], 82)
        det = gui.question_detail_payload(self.task, "Q2")
        self.assertEqual(det["decision"]["tier"], "L2")
        self.assertEqual(det["decision"]["confidence_pct"], 82)
        exps = gui.experts_payload(self.task)
        self.assertGreaterEqual(len(exps["experts"]), 9)
        self.assertIn("open_ended", [e["expert_id"] for e in exps["experts"]])
        self.assertIn("budget_profiles", exps)

    def test_timing_harvest_and_tiered_cli_flags(self):
        self.action(
            "leader_start",
            workers=6, timeout=150, verify_mode="tiered",
            max_question_tokens=2000000, reopen_budget_scale=0.6, reopen_l2=False,
        )
        cmd = self.popen.call_args.args[0]
        for expected in (
            "--verify-mode", "tiered",
            "--max-question-tokens", "2000000",
            "--reopen-budget-scale", "0.6",
            "--no-reopen-l2",
        ):
            self.assertIn(expected, cmd)
        self.status("running", "run_h1", questions={
            "Q1": {"status": "solving", "answer": "", "reason": ""},
            "Q2": {"status": "verified", "answer": "B", "reason": "ok", "confidence_pct": 95, "tier": "L3"},
        })
        # Hot-toggle harvest while running
        self.run.return_value.stdout = '{"state":"running","harvest_active":true}'
        res_on = self.action("harvest_now")
        self.assertTrue(res_on["harvest_active"])
        self.assertIn("runtime-harvest", self.run.call_args.args[0])
        self.run.return_value.stdout = '{"state":"running","harvest_active":false}'
        res_off = self.action("harvest_cancel")
        self.assertFalse(res_off["harvest_active"])
        self.assertIn("--cancel", self.run.call_args.args[0])
        # Timing fields in state & question_detail
        st_path = self.task / "runtime" / "status.json"
        doc = json.loads(st_path.read_text(encoding="utf-8"))
        doc["elapsed_s"] = 123.4
        doc["started_at"] = "2026-12-22T18:00:00"
        doc["sessions"] = [
            {"qid": "Q2", "role": "solve", "elapsed_s": 12.5, "prompt_tokens": 1000, "cache_tokens": 2000, "completion_tokens": 100, "total_tokens": 3100},
            {"qid": "Q2", "role": "verify", "elapsed_s": 8.2, "prompt_tokens": 800, "cache_tokens": 1000, "completion_tokens": 80, "total_tokens": 1880},
        ]
        st_path.write_text(json.dumps(doc), encoding="utf-8")
        st = gui.state_payload(self.task)
        self.assertEqual(st["overview"]["elapsed_s"], 123.4)
        self.assertEqual(st["overview"]["stage_timing"]["solve_worker_s"], 12.5)
        self.assertEqual(st["overview"]["stage_timing"]["verify_worker_s"], 8.2)
        q2 = next(x for x in st["questions"] if x["id"] == "Q2")
        self.assertEqual(q2["elapsed_s"], 20.7)
        self.assertEqual(q2["solve_s"], 12.5)
        self.assertEqual(q2["verify_s"], 8.2)
        det = gui.question_detail_payload(self.task, "Q2")
        self.assertEqual(det["timing"]["total_s"], 20.7)

    def test_audit_security_guards_qid_taskname_and_discover_ssrf(self):
        # safe_qid rejects path traversal / malformed qids
        for bad in ("../state", "Q1/../../etc", "abc", ""):
            with self.assertRaises(ValueError):
                gui.safe_qid(bad)
        self.assertEqual(gui.safe_qid("q12"), "Q12")
        # safe_task_name rejects dot/traversal names
        for bad in (".", "..", "a..b", ".hidden"):
            with self.assertRaises(ValueError):
                gui.safe_task_name(bad)
        # discover_models rejects non-http schemes
        with self.assertRaises(ValueError):
            gui.discover_models({"baseUrl": "file:///etc/passwd"})
        # case_export_bytes includes runtime/status.json
        self.status("completed", "run_exp1", questions={
            "Q1": {"status": "verified", "answer": "A", "reason": "ok", "tier": "L3"},
            "Q2": {"status": "verified", "answer": "B", "reason": "ok", "tier": "L3"},
        })
        import io, zipfile
        raw = gui.case_export_bytes(self.task)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
        self.assertTrue(any(n.endswith("runtime/status.json") for n in names), names)

    def test_model_mode_telemetry_and_runtime_finalize(self):
        self.action("leader_start", workers=4, timeout=120, model_mode="online")
        cmd = self.popen.call_args.args[0]
        self.assertIn("--model-mode", cmd)
        self.assertIn("online", cmd)
        with self.assertRaises(ValueError):
            self.status("completed", "run_mm1")
            self.action("leader_start", workers=4, timeout=120, model_mode="invalid")
        self.status("completed", "run_fin1",
                    metrics={"pivot_nudges": 3, "tiered_targeted_verify": 5,
                             "password_verify_nudges": 2, "zero_model_direct": 4},
                    questions={
                        "Q1": {"status": "verified", "answer": "ANS1", "reason": "ok", "tier": "L3"},
                        "Q2": {"status": "verified_light", "answer": "ANS2", "reason": "light", "tier": "L2"},
                    })
        ov = gui.state_payload(self.task)["overview"]
        self.assertEqual(ov["pivot_nudges"], 3)
        self.assertEqual(ov["tiered_targeted_verify"], 5)
        self.assertEqual(ov["password_verify_nudges"], 2)
        self.assertEqual(ov["zero_model_direct"], 4)
        res = self.action("finalize")
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "runtime")
        self.assertEqual(res["submitted"], 2)
        self.assertTrue((self.task / "final-answers" / "Q1.md").is_file())
        self.assertTrue((self.task / "final-answers" / "Q2.md").is_file())
        self.assertIn("ANS2", (self.task / "final-answers" / "Q2.md").read_text(encoding="utf-8"))
        self.assertTrue((self.task / "writeup.md").is_file())


if __name__ == "__main__":
    unittest.main()

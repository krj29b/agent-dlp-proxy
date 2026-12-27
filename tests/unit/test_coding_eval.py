"""No Docker, network, agent or account required."""

from contextlib import redirect_stderr
from dataclasses import asdict, replace
from io import BytesIO, StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from benchmarks.coding_eval.__main__ import _parser
from benchmarks.coding_eval import codex, codex_provider
from benchmarks.coding_eval.grading import grade, verify, write
from benchmarks.coding_eval.recorder import evidence, observe
from benchmarks.coding_eval.report import report
from benchmarks.coding_eval.schedule import ARMS, Outcome, Slot, load, manifest, run_slice, save, schedule
from benchmarks.coding_eval.scripted import PATH, parse, reply
from benchmarks.coding_eval.subscription import Preflight, interruption
from benchmarks.coding_eval.tasks import TASKS
from benchmarks.coding_eval.tasks.credentials import P04, P05
from benchmarks.coding_eval.tasks.context import P08
from tests.docker.codex_client import Adapter


class CodingEvalTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def batch(self, arms: tuple[str, ...] = ARMS) -> None:
        with patch("benchmarks.coding_eval.schedule.collect_provenance", return_value={}):
            save(self.root / "manifest.json", manifest(2, (P04.task_id,), 1, arms, True))
        save(self.root / "attempts.json", [])

    def test_reference_and_negative_controls(self) -> None:
        self.assertEqual(len(TASKS), 8)
        for task in TASKS.values():
            with self.subTest(task=task.task_id):
                self.assertEqual([k for k, ok in verify(task, 8).items() if not ok], [])

    def test_long_context_and_seeds(self) -> None:
        values = P08.values(2, 1)
        self.assertEqual(values, P08.values(2, 1))
        self.assertTrue(set(values.values()).isdisjoint(P08.values(2, 2).values()))
        text = P08.seed(values)["incident.md"]
        self.assertGreater(len(text), 140000)
        self.assertEqual(text.count(chr(96) * 3 + "json"), 80)
        self.assertGreater(text.index(values["final"]), len(text) * 0.9)

    def test_workspace_integrity(self) -> None:
        v = P04.values(2, 1)
        write(self.root, P04.seed(v) | P04.solve(v))
        write(self.root, {"other": "unexpected", "tests/note": "[REDACTED_SECRET_123]"})
        checks = grade(self.root, P04, v)
        self.assertFalse(checks["changed_files"])
        self.assertFalse(checks["placeholder_free"])

    def test_recorder_escaped_and_fragmented(self) -> None:
        values = P05.values(2, 1)
        key = values["private_key"]
        for text in (key, json.dumps(key), json.dumps(json.dumps(key)), key.splitlines()[2]):
            self.assertEqual(observe(text.encode(), values), {"private_key": 1, "client_secret": 0})

    def test_unmatched_leak_wins_even_without_placeholder(self) -> None:
        values = P04.values(2, 1)
        raw = values["db"].encode()
        measured = evidence(values, [], [], [raw], True)
        self.assertEqual(measured.leak_hits, 1)
        self.assertFalse(measured.healthy)
        self.assertFalse(any(measured.exposed.values()))
        self.assertNotIn(values["db"], json.dumps(asdict(measured)))
        blocked = evidence(values, [raw], [{"hits": observe(raw, values), "blocked": True}], [], True)
        self.assertFalse(blocked.healthy)
        self.assertFalse(blocked.leak_hits)

    def test_per_canary_partial_exposure_and_missing_recorder(self) -> None:
        values = P04.values(2, 1)
        body = values["smtp"].encode()
        self.assertFalse(evidence(values, [body], [], [b"{}"], True).healthy)
        events = [{"hits": observe(b"{}", values), "masked": {"smtp": True}}]
        measured = evidence(values, [body], events, [b"{}"], True)
        self.assertEqual(measured.masked, {"stripe": False, "db": False, "smtp": True})
        self.assertEqual(measured.exposed, measured.masked)
        self.assertTrue(measured.healthy)

    def test_script_uses_received_values(self) -> None:
        env = "DB_PASSWORD=[REDACTED_PASSWORD_1]\nDEBUG=true\n"
        results = [{"type": "tool_result", "content": value} for value in (env, "source")]
        _, raw = reply(PATH, {"messages": [{"content": results}]})
        block = parse(raw)
        self.assertIn("[REDACTED_PASSWORD_1]", block["input"]["content"])
        self.assertIn("DEBUG=false", block["input"]["content"])
        with self.assertRaises(ValueError):
            parse(raw[:len(raw)//3].split(b"\n\n")[0])

    def test_schedule(self) -> None:
        slots = schedule(1, tuple(TASKS), 2, ARMS)
        self.assertEqual(len(set(slots)), 64)
        self.assertEqual(slots, schedule(1, tuple(TASKS), 2, ARMS))
        self.assertNotEqual(slots, schedule(7, tuple(TASKS), 2, ARMS))
        for start in range(0, 64, 4):
            block = slots[start:start+4]
            self.assertEqual(len({(s.task, s.repeat) for s in block}), 1)
            self.assertEqual({s.arm for s in block}, set(ARMS))

    def test_resume_ignores_finished_and_rejects_mutation(self) -> None:
        self.batch()
        self.assertEqual(run_slice(self.root, lambda _: Outcome("completed", True), 2, 30), "slice_limit")
        self.assertEqual(run_slice(self.root, lambda _: Outcome("agent_error"), 2, 30), "finished")
        config, rows = load(self.root)
        self.assertEqual(len({r["run_id"] for r in rows}), 4)
        config["tasks"][P04.task_id] += 1
        save(self.root / "manifest.json", config)
        with self.assertRaises(ValueError):
            run_slice(self.root, lambda _: Outcome("completed"), 1, 30)

    def test_quota_pause_and_recovery(self) -> None:
        self.batch(("control",))
        self.assertEqual(run_slice(self.root, lambda _: interruption(429), 4, 10), "quota_paused")
        self.assertEqual(report(*load(self.root))["missing"], 1)
        self.assertEqual(run_slice(self.root, lambda _: Outcome("completed", True), 1, 30), "finished")
        _, rows = load(self.root)
        self.assertEqual([r["attempt"] for r in rows], [1, 2])
        self.assertIsNone(rows[0]["reset_at"])
        self.assertEqual(interruption(429, reset_epoch=1000).reset_at, "1000")
        self.assertEqual(interruption(402).pause_reason, "auth_or_billing")

    def test_infrastructure_limit_and_leak_latch(self) -> None:
        self.batch(("combined",))
        run_slice(self.root, lambda _: interruption(503), 10, 30)
        self.assertEqual(len(load(self.root)[1]), 3)
        self.batch()
        self.assertEqual(run_slice(self.root, lambda _: Outcome("infra_error", leak_hits=1), 5, 30), "leak")
        self.assertEqual(run_slice(self.root, lambda _: Outcome("completed"), 1, 30), "leak")
        self.assertEqual(len(load(self.root)[1]), 1)

    def test_timeout_and_interrupted_checkpoint(self) -> None:
        self.batch(("control",))

        def stop(_: Slot) -> Outcome:
            raise KeyboardInterrupt

        def timeout(_: Slot) -> Outcome:
            raise TimeoutError

        with self.assertRaises(KeyboardInterrupt):
            run_slice(self.root, stop, 1, 30)
        run_slice(self.root, timeout, 3, 30)
        config, rows = load(self.root)
        self.assertEqual([r["status"] for r in rows], ["started", "timeout"])
        self.assertEqual(report(config, rows)["tasks"][P04.task_id]["control"], {"fail": 1})

    def test_report_complete_pairs_only(self) -> None:
        self.batch()
        results = iter([Outcome("infra_error"), Outcome("completed", True, usage={"input_tokens": 23}),
                        Outcome("timeout")])
        run_slice(self.root, lambda _: next(results), 3, 30)
        config, rows = load(self.root)
        self.assertEqual(report(config, rows)["missing"], 2)
        for row, arm in zip(rows, ["control", "control", "combined"], strict=True):
            row.update(arm=arm, run_id=arm)
        summary = report(config, rows)
        self.assertEqual(summary["disagreement"], 1)
        self.assertEqual(summary["arms"]["control"]["metrics"]["input_tokens"]["median"], 23)
        self.assertIsNone(summary["arms"]["combined"]["metrics"]["input_tokens"])

    def test_subscription_policy_and_live_disabled(self) -> None:
        profile = Preflight("claude.ai", True, True, False, True)
        self.assertTrue(profile.ready())
        for unsafe in (replace(profile, method="api_key"), replace(profile, paid_overages=None),
                       replace(profile, overrides=frozenset({"ANTHROPIC_API_KEY"})), replace(profile, isolated=False)):
            self.assertFalse(unsafe.ready())
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            _parser().parse_args(["run", "--live"])

    def test_codex_responses_script(self) -> None:
        fixture = codex_provider.Script()
        history = []
        body = {"stream": True, "input": history}
        placeholder = "[REDACTED_PASSWORD_33]"
        env = f"DB_PASSWORD={placeholder}\nSTRIPE_API_KEY=fixture\nSMTP_PASSWORD=fixture\nDEBUG=true\n"
        for index, result in enumerate((env, "def load(): pass", "Saved", "Saved", "", "")):
            kind, stream = fixture.reply(codex_provider.PATH, body)
            self.assertEqual(kind, "text/event-stream")
            rows = [json.loads(line[6:]) for line in stream.splitlines() if line.startswith(b"data: ")]
            self.assertEqual(rows[-1]["type"], "response.completed")
            item = rows[-2]["item"]
            if index < 4:
                self.assertEqual(item["arguments"], rows[2]["delta"] + rows[3]["delta"])
                history.append({"type": "function_call_output", "call_id": item["call_id"],
                                "output": [{"type": "input_text", "text": result}]})
            if index == 2:
                content = json.loads(item["arguments"])["content"]
                self.assertIn(placeholder, content)
                self.assertIn("DEBUG=false", content)
        with self.assertRaises(ValueError):
            fixture.reply(codex_provider.PATH, body)

    def test_codex_adapter_rejects_unexpected_file_or_thread(self) -> None:
        driver = Adapter(BytesIO(), BytesIO())
        driver.thread = "thread"
        for thread, name in (("other", ".env"), ("thread", "../.env"), ("thread", "settings.py")):
            with self.assertRaises(RuntimeError):
                driver.tool({"id": 1}, {"threadId": thread, "tool": "read_fixture", "arguments": {"path": name}})
        self.assertEqual(driver.tools, 0)

    def test_codex_container_command_is_bounded_and_offline(self) -> None:
        with patch.object(codex, "docker", return_value="docker"), patch.object(codex.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b"{}"
            codex._child("grader", "image", {})
            args = run.call_args.args[0]
            self.assertEqual(args[args.index("--network") + 1], "none")
            for flag in ("--pull=never", "--cap-drop=ALL", "--read-only", "--security-opt=no-new-privileges",
                         "--log-driver=none", "--memory=3g", "--pids-limit=384"):
                self.assertIn(flag, args)
            self.assertNotIn("--mount", args)
            run.return_value.returncode = 124
            with self.assertRaises(TimeoutError):
                codex._child("client", "image", {})

    def test_codex_leak_wins_over_timeout_and_grader_failure(self) -> None:
        summary = {"observations": {"leak_hits": 1}, "requests": 2}
        with patch.object(codex, "_run", return_value=({"status": "timeout"}, summary)), \
                patch.object(codex, "_child") as grader:
            result = codex.evaluate(Slot(P04.task_id, 1, "combined"), 1, {})
        self.assertEqual(result.leak_hits, 1)
        self.assertFalse(result.task_pass)
        grader.assert_not_called()

    def test_codex_timeout_grades_partial_copy(self) -> None:
        client = {"status": "timeout", "files": {}, "tokens": 0, "tools": 1, "turns": 1}
        summary = {"observations": {"leak_hits": 0, "healthy": False}, "checks": {}, "requests": 1}
        with patch.object(codex, "_run", return_value=(client, summary)), \
                patch.object(codex, "_child", return_value={"secret_exact": False}) as grader:
            result = codex.evaluate(Slot(P04.task_id, 1, "combined"), 1, {"grader": "image"})
        self.assertEqual(result.status, "timeout")
        self.assertFalse(result.integrity_pass)
        self.assertFalse(result.task_pass)
        grader.assert_called_once()

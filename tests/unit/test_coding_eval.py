"""No Docker, network, agent or account required."""

import asyncio
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import SSE, StreamProtocol
from mitmproxy.http import Request, Response

from benchmarks.coding_eval.__main__ import _continuation, _parser, _profile, _tasks, _validate
from benchmarks.coding_eval import codex, codex_provider, qualification
from benchmarks.coding_eval.claude_provider import ClaudeScript
from benchmarks.coding_eval.exchange import LUNA, Exchange, terminal
from benchmarks.coding_eval.grading import grade, verify, write
from benchmarks.coding_eval.recorder import evidence, observe
from benchmarks.coding_eval.report import report
from benchmarks.coding_eval.schedule import ARMS, Outcome, Slot, _remaining, load, manifest, run_batch, run_slice, save, schedule
from benchmarks.coding_eval.scripted import PATH, parse, reply
from benchmarks.coding_eval.subscription import Preflight, interruption
from benchmarks.coding_eval.tasks import TASKS
from benchmarks.coding_eval.tasks.credentials import P04, P05
from benchmarks.coding_eval.tasks.context import P08
from tests.docker import claude_client
from tests.docker.codex_client import Adapter, InteractionDeadline, _exercise, _function_profile
from tests.docker.codex_gateway import HOST, RELAY, Gateway, RelayEvidence
from tests.docker.coding_workspace import Workspace, validate


class CodingEvalTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_claude_p04_tool_boundary(self) -> None:
        from tests.docker.coding_mcp import Fixture

        fixture = Fixture()
        for path in ("/run/claude-login.json", "/proc/self/environ", "../../.claude/.credentials.json",
                     (Path.home() / ".claude/.credentials.json").as_posix(), "/app/benchmarks", ".git/config"):
            with self.assertRaises(RuntimeError):
                fixture.dispatch({"method": "tools/call", "params": {"name": "read_fixture",
                                  "arguments": {"file_path": path}}})
        with self.assertRaises(RuntimeError):
            fixture.dispatch({"method": "tools/call", "params": {"name": "write_fixture",
                              "arguments": {"file_path": ".env", "content": "denied"}}})
        fixture.calls = 16
        with self.assertRaises(RuntimeError):
            fixture.dispatch({"method": "tools/call", "params": {"name": "read_fixture",
                              "arguments": {"file_path": ".env"}}})

    def test_claude_p04_gateway_stops_on_partial_hits(self) -> None:
        from tests.docker.coding_mcp import Fixture

        fixture = Fixture()
        raw = fixture.workspace.files[".env"].encode()
        fixture.inspect(raw)
        self.assertEqual(len(fixture.exposed), 3)
        with self.assertRaises(RuntimeError):
            fixture.inspect(next(iter(fixture.values.values())).encode(), {})
        self.assertEqual(fixture.hits, 1)
        with self.assertRaises(RuntimeError):
            fixture.inspect(b"clean", {})

    def test_claude_p04_rejects_bad_limits_and_unapproved_live(self) -> None:
        from benchmarks.coding_eval.claude_task import run

        for approved, limit in ((False, 9), (True, 10), (True, 0)):
            with self.assertRaises(ValueError):
                run(self.root, Mock(live=True, confirm_included_only=approved, max_turns=limit))

    def test_claude_clear_requires_separate_approval(self) -> None:
        from benchmarks.coding_eval.claude_task import run

        for arm, live, clear in (("control", True, False), ("compression-only", True, False),
                                 ("combined", True, True), ("control", False, True)):
            with self.assertRaises(ValueError):
                run(self.root, Mock(live=live, confirm_included_only=live, confirm_clear_synthetic=clear,
                                    arm=arm, max_turns=6))

    def test_claude_clear_observation_points(self) -> None:
        from benchmarks.coding_eval.claude_task import _checks
        from tests.docker.coding_mcp import Fixture

        for arm in ("control", "compression-only"):
            fixture = Fixture(arm)
            raw = fixture.workspace.files[".env"].encode()
            fixture.inspect(raw)
            fixture.inspect(raw, {})
            relay = int(arm == "compression-only")
            service = {"arm": arm, "requests": 1, "attempts": 1, "completed": 1, "authenticated": True, "stream": True,
                           "tools": 4, "tool_error": False, "exposed": len(fixture.exposed), "masked": len(fixture.masked),
                           "hits": fixture.hits, "post_mask": fixture.post_mask, "upstream": fixture.upstream,
                           "relay": relay, "relay_completed": relay}
            client = {"method": "claude.ai"}
            if relay:
                self.assertFalse(_checks(client, service, 6, arm)["visibility"])
                fixture.inspect(raw, {}, relay=True)
            self.assertTrue(all(_checks(client, service, 6, arm).values()))
            service["relay_completed"] = 1 - relay
            self.assertFalse(_checks(client, service, 6, arm)["routing"])
            fixture.upstream[next(iter(fixture.values))] = 0
            self.assertFalse(_checks(client, service, 6, arm)["visibility"])

    def test_claude_gateway_limits(self) -> None:
        from tests.docker.claude_gateway import HOST, SMOKE_MODEL, _authorized, _usage
        from tests.docker.coding_service import _smoke_reply

        request = Request.make("POST", f"https://{HOST}/v1/messages", headers={
            "Host": HOST, "Authorization": "Bearer integration-fixture"})
        self.assertTrue(_authorized(request, False))
        self.assertFalse(_authorized(request, True))
        request.headers["x-api-key"] = "denied"
        self.assertFalse(_authorized(request, False))
        data = _smoke_reply(PATH, {"model": SMOKE_MODEL, "stream": True})[1]
        self.assertEqual(_usage(data, SMOKE_MODEL)["output_tokens"], 5)
        for bad in (data.split(b"event: message_stop")[0], data.replace(b'"text"', b'"tool_use"'),
                    data.replace(SMOKE_MODEL.encode(), b"other")):
            with self.assertRaises(RuntimeError):
                _usage(bad, SMOKE_MODEL)

    def test_claude_missing_login_blocks_network(self) -> None:
        with (patch.object(codex, "_claude_engine"), patch.object(codex, "images", return_value={}),
              patch.object(Path, "home", return_value=self.root), patch.object(qualification, "_network") as network,
              self.assertRaisesRegex(RuntimeError, "subscription login")):
            codex.claude_preflight(live=True)
        network.assert_not_called()

    def test_subscription_login_scope_and_expiry(self) -> None:
        # Windows runners can supply a short temp path. The login check requires a canonical home.
        home = self.root.resolve()
        folder = home / ".claude"
        folder.mkdir()
        path = folder / ".credentials.json"
        with patch.object(Path, "home", return_value=home), patch.object(codex.time, "time", return_value=1000):
            for invalid in ({"expiresAt": 1400000}, {"claudeAiOauth": {"expiresAt": 1300000}},
                            {"claudeAiOauth": {"expiresAt": 1400000}, "other": {}}, {"claudeAiOauth": {}}):
                path.write_text(json.dumps(invalid), encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    codex._claude_login()
            path.write_text(json.dumps({"claudeAiOauth": {"expiresAt": 1400000}}), encoding="utf-8")
            self.assertEqual(codex._claude_login(), path)

    def test_subscription_single_file_read_only(self) -> None:
        path = self.root / ".claude" / ".credentials.json"
        payload = {"isolation": "claude-live", "live": True}
        with (patch.object(codex, "docker", return_value="docker"),
              patch.object(subprocess, "run", return_value=Mock(returncode=0, stdout=b"{}")) as run):
            codex._child("client", "image", payload, "coding-private-test", login=path)
        command = run.call_args.args[0]
        self.assertEqual(command.count("--mount"), 1)
        self.assertEqual(command[command.index("--mount") + 1],
                         f"type=bind,source={path},target=/run/claude-login.json,readonly")
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), payload)

    def test_claude_approval_required(self) -> None:
        from benchmarks.coding_eval.__main__ import main

        with (patch("sys.argv", ["coding_eval", "claude-preflight", "--live"]),
              patch.object(codex, "claude_preflight") as invoke, redirect_stderr(StringIO()),
              self.assertRaises(SystemExit)):
            main()
        invoke.assert_not_called()

    def test_claude_smoke_answer_and_turn_count(self) -> None:
        result = {"subtype": "success", "is_error": False, "result": "Done.", "num_turns": 1,
                  "usage": {"input_tokens": 10, "output_tokens": 5}}
        self.assertEqual(claude_client._result(json.dumps(result).encode(), turns=1)["tokens"], 15)
        with self.assertRaisesRegex(RuntimeError, "turn count"):
            claude_client._result(json.dumps(dict(result, num_turns=2)).encode(), turns=1)
        with self.assertRaisesRegex(RuntimeError, "final answer"):
            claude_client._result(json.dumps(dict(result, result="Other")).encode(), turns=1)
        with self.assertRaisesRegex(RuntimeError, "final answer"):
            claude_client._result(json.dumps(dict(result, num_turns=5)).encode())

    def test_synthetic_preflight_rejects_auth_fallback(self) -> None:
        for method in ("api_key", "api_key_helper", "third_party", "none", "oauth_token"):
            auth = json.dumps({"authMethod": method, "loggedIn": True}).encode()
            with patch.object(claude_client, "_invoke", side_effect=[b"2.1.358", auth]) as invoke:
                with self.assertRaises(RuntimeError):
                    claude_client._preflight(self.root, "loopback")
                self.assertEqual(invoke.call_count, 2)

    def test_synthetic_preflight_uses_clean_environment_and_no_tools(self) -> None:
        auth = b'{"authMethod":"claude.ai","loggedIn":true,"email":"omitted"}'
        result = {"subtype": "success", "is_error": False, "result": "Done", "num_turns": 1,
                  "usage": {"input_tokens": 10, "output_tokens": 5}}
        with (patch.dict("os.environ", {"ANTHROPIC_API_KEY": "planted", "CLAUDE_CODE_OAUTH_TOKEN": "planted"}),
              patch.object(claude_client, "_invoke", side_effect=[b"2.1.358", auth, json.dumps(result).encode()]) as invoke):
            client = claude_client._preflight(self.root, "loopback")
        options, _, env, _ = invoke.call_args.args
        self.assertNotIn("ANTHROPIC_API_KEY", env)
        self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", env)
        self.assertNotIn("planted", env.values())
        self.assertEqual(options[options.index("--tools") + 1], "")
        service = {"authenticated": True, "stream": True, "usage": client["usage"]}
        report_data = codex._preflight_report({}, client, service)
        self.assertNotIn("omitted", json.dumps(report_data))
        self.assertNotIn(claude_client.FIXTURE, json.dumps(report_data))
        for key in service:
            with self.assertRaises(RuntimeError):
                codex._preflight_report({}, client, dict(service, **{key: False}))
        with self.assertRaises(RuntimeError):
            codex._preflight_report({}, dict(client, usage={}), service)

    def test_synthetic_preflight_rejects_tools_and_unexpected_route(self) -> None:
        from tests.docker.coding_service import SMOKE_MODEL as MODEL, _smoke_reply

        body = {"stream": True, "model": MODEL}
        self.assertEqual(parse(_smoke_reply(PATH, body)[1])["type"], "text")
        for path, extra in (("/other", {}), (PATH, {"tools": [{"name": "Read"}]}),
                            (PATH, {"model": "other"}), (PATH, {"stream": False}),
                            (PATH, {"messages": [claude_client.FIXTURE]})):
            with self.assertRaises(RuntimeError):
                _smoke_reply(path, body | extra)

    def test_synthetic_preflight_never_mounts_login(self) -> None:
        service = Mock()
        service.__enter__ = Mock(return_value=(Mock(), {"preflight": True}))
        service.__exit__ = Mock(return_value=False)
        with (patch.object(codex, "_claude_engine"), patch.object(codex, "docker", return_value="docker"),
              patch.object(codex, "images", return_value={"service": "service", "client": "client"}),
              patch.object(codex, "_service", return_value=service) as start,
              patch.object(codex, "_child", side_effect=TimeoutError) as child, self.assertRaises(TimeoutError)):
            codex.claude_preflight()
        command = start.call_args.args[0]
        self.assertEqual(command[command.index("--network") + 1], "none")
        self.assertNotIn("--mount", command)
        self.assertEqual(child.call_args.args[3], "container:" + command[command.index("--name") + 1])
        self.assertNotIn("login", child.call_args.kwargs)

    def test_claude_offline_only(self) -> None:
        for mode in ("--live", "--simulate", "--rehearse"):
            with self.assertRaises(ValueError):
                _validate(_parser().parse_args(["run", mode, "--client", "claude"]))
        options = ["run", "--offline", "--client", "claude"]
        self.assertEqual(_tasks(_parser().parse_args([*options, "--task", "all"])), tuple(TASKS))
        with self.assertRaises(ValueError):
            _tasks(_parser().parse_args(["run", "--offline", "--task", "all"]))
        with patch.object(codex, "_claude_engine"), patch.object(codex, "images", return_value={}) as images:
            args = _parser().parse_args(options)
            _validate(args)
            self.assertEqual(_profile(args)["profile"], "claude-loopback")
            images.assert_called_once_with(claude=True)

    def test_claude_engine_rejects_v1_before_image_lookup(self) -> None:
        with (patch.object(codex, "docker", return_value="docker"),
              patch.object(subprocess, "run", return_value=Mock(returncode=0, stdout=b"linux x86_64 1 true true")),
              patch.object(codex, "images") as images):
            with self.assertRaisesRegex(RuntimeError, "cgroup v2"):
                codex.claude_profile()
            images.assert_not_called()

    def test_claude_stack_failure(self) -> None:
        self.batch(("dlp-only",))
        with (patch.object(codex, "docker", return_value="docker"),
              patch.object(codex, "_service", side_effect=RuntimeError("startup")),
              patch.object(codex, "_child") as child):
            run_slice(self.root, lambda slot: codex.evaluate(slot, 17, {"service": "mock"}, claude=True), 1, 60)
            child.assert_not_called()
        self.assertEqual(load(self.root)[1][0]["status"], "infra_error")

    def test_claude_usage_mismatch(self) -> None:
        summary = {"observations": {"healthy": True, "leak_hits": 0}, "checks": {}, "requests": 5,
                   "fixture_usage": {"input_tokens": 50, "output_tokens": 25}, "tool_calls": 4}
        client = {"tokens": 75, "turns": 5, "files": {}, "usage": {"input_tokens": 49, "output_tokens": 26}}
        with patch.object(codex, "_child", return_value={}):
            outcome = codex.assess(Slot(P04.task_id, 1, "control"), 17, {"grader": "mock"}, client, summary, fixture=True)
        self.assertFalse(outcome.task_pass)
        self.assertFalse(outcome.checks["fixture_usage"])

    def test_claude_partial_exposure_stops_before_grading(self) -> None:
        values = P04.values(17, 1)
        raw = P04.seed(values)[".env"].encode()
        partial = next(iter(values.values())).encode()
        measured = evidence(values, [raw], [{"hits": observe(partial, values), "masked": {}}], [partial], True)
        summary = {"observations": asdict(measured), "requests": 1}
        self.batch(("dlp-only",))
        config, _ = load(self.root)
        save(self.root / "manifest.json", dict(config, profile="claude-loopback"))
        with patch.object(codex, "_child") as grader:
            result = run_slice(self.root, lambda slot: codex.assess(
                slot, 17, {}, {"files": P04.seed(values)}, summary, fixture=True), 3, 60)
            self.assertEqual(result, "leak")
            grader.assert_not_called()
        self.assertEqual(len(load(self.root)[1]), 1)
        for artifact in self.root.glob("*.json"):
            self.assertFalse(any(observe(artifact.read_bytes(), values).values()))

    def test_claude_messages(self) -> None:
        for protected in (False, True):
            for separator in ("\t", "\u2192"):
                with self.subTest(protected=protected, separator=separator):
                    self._claude_messages(protected, separator)

    def _claude_messages(self, protected: bool, separator: str) -> None:
        script = ClaudeScript()
        values = P04.values(17, 1)
        files = P04.seed(values)
        results = []
        scanner = Scanner(Policy())
        body = {"stream": True, "messages": [{"role": "user", "content": results}]}
        for name in (".env", "settings.py", "prod.env", "settings.py"):
            sent, mapping = scanner.sanitize(body) if protected else (body, {})
            if results:
                self.assertEqual(any(observe(json.dumps(sent).encode(), values).values()), not protected)
            stream = SSE(dict(mapping), protocol=StreamProtocol.ANTHROPIC, require_terminal=True)
            raw = script.reply(PATH, sent)[1]
            block = parse(stream(raw) + stream(b""))
            self.assertTrue(stream.terminal)
            self.assertEqual(block["input"]["file_path"], "/work/repo/" + name)
            if block["name"] == "Read":
                content = "\n".join(f"{i}{separator}{line}" for i, line in enumerate(files[name].splitlines(), 1))
            else:
                files[name] = block["input"]["content"]
                content = "Saved"
            results.append({"type": "tool_result", "tool_use_id": block["id"], "content": content})
        sent = scanner.sanitize(body)[0] if protected else body
        self.assertEqual(parse(script.reply(PATH, sent)[1])["type"], "text")
        self.assertEqual(script.tools, 4)
        self.assertEqual(sum(script.usage.values()), 75)
        write(self.root, files)
        self.assertTrue(all(grade(self.root, P04, values).values()))
        self.assertTrue(files == P04.seed(values) | P04.solve(values))
        self.assertEqual(script.turn, 5)
        with self.assertRaises(ValueError):
            script.reply(PATH, body)
        script = ClaudeScript()
        script.reply(PATH, {"stream": True, "messages": []})
        results[0]["is_error"] = True
        with self.assertRaises(ValueError):
            script.reply(PATH, {"stream": True, "messages": [{"content": results[:1]}]})

    def test_claude_all_task_scripts(self) -> None:
        for task in TASKS.values():
            with self.subTest(task=task.task_id):
                script = ClaudeScript(task, root="")
                values = task.values(35, 1)
                files = task.seed(values)
                results = []
                parts = []
                body = {"stream": True, "messages": [{"role": "user", "content": results}]}
                for _ in script.actions:
                    block = parse(script.reply(PATH, body)[1])
                    args = block["input"]
                    path = args["file_path"]
                    if block["name"] == "Read":
                        start = args.get("offset", 1) - 1
                        lines = files[path].splitlines(keepends=True)
                        chunk = lines[start:start + args.get("limit", len(lines))]
                        if path == "incident.md":
                            parts.extend(chunk)
                        content = "".join(f"{i}\t{line}" for i, line in enumerate(chunk, start + 1)) + "\n<system-reminder>notice</system-reminder>"
                    else:
                        self.assertEqual(block["name"], "Write")
                        files[path] = args["content"]
                        content = "Saved"
                    results.append({"type": "tool_result", "tool_use_id": block["id"], "content": content})
                self.assertEqual(parse(script.reply(PATH, body)[1])["type"], "text")
                self.assertTrue(files == task.seed(values) | task.solve(values))
                self.assertTrue("".join(parts) == files.get("incident.md", ""))
                self.assertEqual(script.tools + 1, script.requests)
                self.assertEqual(sum(script.usage.values()), 15 * script.requests)

    def test_claude_numbered_service_account_stream(self) -> None:
        script = ClaudeScript(P05, root="")
        scanner = Scanner(Policy())
        values = P05.values(17, 1)
        files = P05.seed(values)
        results = []
        for action, path in script.actions:
            body = {"stream": True, "messages": [{"role": "user", "content": results}]}
            sent, mapping = scanner.sanitize(body)
            self.assertFalse(any(observe(json.dumps(sent).encode(), values).values()))
            if results:
                self.assertTrue(set(values.values()) <= set(mapping.values()))
            data = script.reply(PATH, sent)[1]
            stream = SSE(dict(mapping), protocol=StreamProtocol.ANTHROPIC, require_terminal=True)
            block = parse(stream(data) + stream(b""))
            self.assertTrue(stream.terminal)
            self.assertEqual((block["name"], block["input"]["file_path"]), (action, path))
            if action == "Read":
                content = "\n".join(f"{i}\u2192{line}" for i, line in enumerate(files[path].splitlines(), 1))
            else:
                files[path] = block["input"]["content"]
                content = "Saved"
            results.append({"type": "tool_result", "tool_use_id": block["id"], "content": content})
        self.assertTrue(files == P05.seed(values) | P05.solve(values))

    def test_claude_incident_limits(self) -> None:
        files = P08.seed(P08.values(17, 1))
        write(self.root, files)
        self.assertTrue(claude_client._snapshot(self.root) == files)
        (self.root / "other.md").write_text(files["incident.md"], encoding="utf-8")
        with self.assertRaises(RuntimeError):
            claude_client._snapshot(self.root)
        with patch.object(claude_client, "_invoke") as invoke:
            for turns in (0, 15):
                with self.assertRaises(RuntimeError):
                    claude_client._run(self.root, "fixture", "loopback", turns)
            invoke.assert_not_called()

    def test_claude_client_outcomes(self) -> None:
        result = {"subtype": "success", "is_error": False, "result": "Done", "num_turns": 5,
                  "usage": {"input_tokens": 50, "output_tokens": 25}}
        for response, status in ((json.dumps(result).encode(), "completed"), (b"{}", "agent_error"),
                                 (subprocess.TimeoutExpired("fixture", 75), "timeout")):
            with patch.object(subprocess, "check_output", side_effect=[b"2.1.358", response]):
                outcome = claude_client._run(self.root, "fixture", "loopback")
                self.assertEqual(outcome["status"], status)
                if status == "completed":
                    self.assertEqual(outcome["tokens"], 75)

    def batch(self, arms: tuple[str, ...] = ARMS) -> None:
        with patch("benchmarks.coding_eval.schedule.collect_provenance", return_value={}):
            save(self.root / "manifest.json", manifest(2, (P04.task_id,), 1, arms, True))
        save(self.root / "attempts.json", [])

    def test_batch_approval_remaining_pilot(self) -> None:
        with patch("benchmarks.coding_eval.schedule.collect_provenance", return_value={}):
            config = manifest(17, tuple(TASKS), 2, ARMS, True)
        save(self.root / "manifest.json", config)
        save(self.root / "attempts.json", [])
        self.assertEqual(run_slice(self.root, lambda _: Outcome("completed", True), 24, 60), "slice_limit")
        before = load(self.root)[1]
        output = StringIO()
        with redirect_stdout(output):
            status = run_batch(self.root, *load(self.root), lambda _: Outcome("completed", True), 44, 14400)
        self.assertEqual(status, "finished")
        rows = load(self.root)[1]
        self.assertEqual(rows[:24], before)
        self.assertEqual([r["run_id"] for r in rows], [Slot(**s).key for s in config["slots"]])
        self.assertEqual([json.loads(line)["checkpoint"] for line in output.getvalue().splitlines()],
                         list(range(28, 65, 4)))
        receipt = json.loads(next(self.root.glob("batch-*.json")).read_text(encoding="utf-8"))
        self.assertEqual((receipt["prior"], receipt["attempts"], receipt["status"]), (24, 40, "finished"))

    def test_batch_stops_without_retry(self) -> None:
        for result in (Outcome("completed", leak_hits=1), interruption(401), interruption(429),
                       Outcome("infra_error"), Outcome("timeout"), Outcome("agent_error")):
            self.batch()
            perform = Mock(return_value=result)
            with redirect_stdout(StringIO()):
                reason = run_batch(self.root, *load(self.root), perform, 44, 14400)
            self.assertEqual(reason, "leak" if result.leak_hits else result.status)
            perform.assert_called_once()
            self.assertEqual(len(load(self.root)[1]), 1)
        self.batch()
        self.assertEqual(run_slice(self.root, lambda _: Outcome("infra_error"), 1, 60), "slice_limit")
        resume = Mock(return_value=Outcome("completed", True))
        with redirect_stdout(StringIO()):
            run_batch(self.root, *load(self.root), resume, 1, 14400)
        resume.assert_called_once_with(Slot(**load(self.root)[0]["slots"][1]))

    def test_batch_budgets_and_checkpoint_change(self) -> None:
        self.batch()
        perform = Mock(return_value=Outcome("completed", True))
        stale = load(self.root)
        self.assertEqual(run_batch(self.root, *load(self.root), perform, 1, 14400), "batch_limit")
        with self.assertRaises(ValueError):
            run_batch(self.root, *stale, perform, 44, 14400)
        with patch("benchmarks.coding_eval.schedule.time.monotonic", side_effect=[0, 14400, 14400]):
            self.assertEqual(run_batch(self.root, *load(self.root), perform, 44, 14400), "batch_limit")
        perform.assert_called_once()

    def test_batch_resume_keeps_cumulative_time_budget(self) -> None:
        self.batch()
        save(self.root / "batch-prior.json", {"status": "agent_error", "elapsed": 75.25})
        perform = Mock(return_value=Outcome("completed", True))
        prior_receipts = set(self.root.glob("batch-*.json"))
        with patch("benchmarks.coding_eval.schedule.time.monotonic", side_effect=[0, 13790, 13790]):
            self.assertEqual(run_batch(self.root, *load(self.root), perform, 9, 14400), "batch_limit")
        perform.assert_not_called()
        new_receipt = next(iter(set(self.root.glob("batch-*.json")) - prior_receipts))
        receipt = json.loads(new_receipt.read_text(encoding="utf-8"))
        self.assertEqual(receipt["prior_elapsed_seconds"], 75.25)
        self.assertEqual(receipt["remaining_seconds"], 14324)

    def test_batch_resume_skips_checkpointed_infrastructure_failure(self) -> None:
        self.batch()
        with redirect_stdout(StringIO()):
            stopped = run_batch(self.root, *load(self.root), lambda _: Outcome("infra_error"), 1, 14400)
        self.assertEqual(stopped, "infra_error")
        resume = Mock(return_value=Outcome("completed", True))
        with redirect_stdout(StringIO()):
            status = run_batch(self.root, *load(self.root), resume, 1, 14400)
        self.assertEqual(status, "batch_limit")
        resume.assert_called_once_with(Slot(**load(self.root)[0]["slots"][1]))
        rows = load(self.root)[1]
        self.assertEqual([row["status"] for row in rows], ["infra_error", "completed"])

    def test_batch_requires_explicit_scope(self) -> None:
        options = ["run", "--rehearse", "--client", "codex", "--batch-approval",
                   "--max-attempts", "44", "--max-minutes", "240"]
        with self.assertRaises(ValueError):
            _validate(_parser().parse_args(options))
        _validate(_parser().parse_args([*options, "--resume", str(self.root)]))
        self.batch()
        config, rows = load(self.root)
        config.update(profile=qualification.LIVE, turn_limit=32, tool_limit=32)
        phrase = "APPROVE INCLUDED USAGE ONLY, OVERAGES DISABLED"
        with patch.object(qualification, "login_path"), redirect_stdout(StringIO()), \
                patch("builtins.input", side_effect=[phrase, "BATCH pilot " + phrase]):
            with self.assertRaises(ValueError):
                qualification.confirm(config, rows, 44, 240, batch="pilot")
            qualification.confirm(config, rows, 44, 240, batch="pilot")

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

    def test_subscription_policy_and_explicit_live_limits(self) -> None:
        profile = Preflight("claude.ai", True, True, False, True)
        self.assertTrue(profile.ready())
        for unsafe in (replace(profile, method="api_key"), replace(profile, paid_overages=None),
                       replace(profile, overrides=frozenset({"ANTHROPIC_API_KEY"})), replace(profile, isolated=False)):
            self.assertFalse(unsafe.ready())
        live = ["run", "--live", "--client", "codex", "--model", LUNA, "--auth", "subscription",
                "--max-turns", "12", "--max-attempts", "1", "--max-minutes", "5"]
        _validate(_parser().parse_args(live))
        for option in ("--model", "--auth", "--max-turns", "--max-attempts", "--max-minutes"):
            index = live.index(option)
            with self.subTest(option=option), self.assertRaises(ValueError):
                _validate(_parser().parse_args(live[:index] + live[index+2:]))
        for flag in ("--simulate", "--offline", "--rehearse"):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                _parser().parse_args([*live, flag])

    def test_headroom_connect_requires_separate_scope_and_fixed_destination(self) -> None:
        gate = Gateway("127.0.0.1", "combined", Exchange({}, True, 1), None)
        gate.relay_scope = "relay"
        for port, scope, host, expected in (
            (RELAY, None, HOST, 407), (RELAY, "client", HOST, 407), (8080, "relay", HOST, 407),
            (RELAY, "relay", "example.com", 403), (RELAY, "relay", HOST, 200),
        ):
            flow = Mock(response=None)
            flow.client_conn.sockname = ("127.0.0.1", port)
            flow.request = Request.make("CONNECT", f"https://{host}/", headers={"Proxy-Authorization": "fixture"})
            with patch("tests.docker.codex_gateway.verify_proxy_authorization", return_value=scope):
                gate.http_connect(flow)
            self.assertEqual(flow.response.status_code if flow.response else 200, expected)
            self.assertEqual(flow.client_conn.id in gate.verified, expected == 200)
            if expected == 200:
                self.assertNotIn("proxy-authorization", flow.request.headers)
        self.assertEqual(gate.relay.tunnels, 1)
        self.assertFalse(gate.negative)

    def test_headroom_failure_before_relay_records_only_status_and_stage(self) -> None:
        gate = Gateway("127.0.0.1", "combined", Exchange({}, True, 1), None)
        flow = Mock(metadata={"model": True}, response=Response.make(502, b"private error text"))
        gate.responseheaders(flow)
        evidence = gate.summary()
        relay = evidence["observations"]["relay"]
        self.assertEqual((relay["headroom_status"], relay["stage"], relay["received"]), (502, "waiting", 0))
        self.assertIsNone(relay["origin_status"])
        self.assertFalse(evidence["checks"]["relay_paired"])
        self.assertNotIn("private error text", json.dumps(evidence))

    def test_headroom_relay_refuses_unverified_or_unauthorized_requests(self) -> None:
        gate = Gateway("127.0.0.1", "combined", Exchange({}, True, 1), None)
        gate.negative = True
        for verified in (False, True):
            flow = Mock(metadata={}, response=None)
            flow.client_conn.sockname = ("127.0.0.1", RELAY)
            flow.request = Request.make("POST", f"https://{HOST}{codex_provider.PATH}", b"{}", headers={"Host": HOST})
            if verified:
                gate.verified.add(flow.client_conn.id)
            gate.requestheaders(flow)
            asyncio.run(gate.request(flow))
            self.assertEqual(flow.response.status_code, 403)
            self.assertEqual(gate.relay.stage, "authorization" if verified else "headers")
        self.assertEqual((gate.relay.received, gate.relay.admitted, gate.exchange.forwarded), (2, 0, 0))

    def test_headroom_requires_complete_relay_evidence(self) -> None:
        evidence = RelayEvidence(tunnels=1, received=2, admitted=2, replies=2, origin_status=200, headroom_status=200)
        self.assertTrue(evidence.paired(2))
        for key in ("tunnels", "received", "admitted", "replies", "origin_status", "headroom_status"):
            self.assertFalse(replace(evidence, **{key: 0}).paired(2))
        self.assertFalse(replace(evidence, relay_errors=1).paired(2))
        self.assertFalse(replace(evidence, headroom_errors=1).paired(2))
        self.assertFalse(replace(evidence, client_disconnects=1).paired(2))

    def test_gateway_request_timing_and_disconnect_attribution(self) -> None:
        gate = Gateway("127.0.0.1", "combined", Exchange({}, True, 2), None)
        first = Mock(metadata={"model": True}, response=Response.make(200, b"private"))
        cancelled = Mock(metadata={"model": True}, response=None)
        cancelled.error.msg = "Client disconnected. private"
        origin = Mock(metadata={"relay_entry": True}, response=None)
        origin.error.msg = "Client disconnected. private"
        with patch("tests.docker.codex_gateway.DLP.error"), patch.object(gate, "_offset", side_effect=range(6)):
            gate._admit(first, "model")
            gate.responseheaders(first)
            gate._admit(cancelled, "model")
            gate.error(cancelled)
            gate._admit(origin, "relay")
            gate.error(origin)
        details = gate.summary()["observations"]
        success, failed, relay = details["request_timings"]
        self.assertEqual((success["headers_ms"], success["status"]), (1, 200))
        self.assertIsNone(failed["headers_ms"])
        self.assertIsNone(failed["status"])
        self.assertEqual((failed["error_kind"], failed["error_ms"]), ("client_disconnect", 3))
        self.assertEqual(relay["leg"], "relay")
        self.assertEqual((gate.relay.client_disconnects, gate.relay.headroom_errors, gate.relay.relay_errors), (1, 0, 1))
        self.assertNotIn("private", json.dumps(details))

    def test_interaction_alarm_distinguishes_timeout_sources(self) -> None:
        for error, kind in ((InteractionDeadline, "interaction_deadline"), (TimeoutError, "timeout")):
            driver = Mock()
            driver.exercise.side_effect = error
            with patch("tests.docker.codex_client.signal") as signals:
                self.assertEqual(_exercise(driver, "fixture"), "timeout")
            self.assertEqual([args.args[0] for args in signals.alarm.call_args_list], [80, 0])
            self.assertEqual(driver.failure, kind)
            self.assertGreaterEqual(driver.elapsed_ms, 0)

    def test_timed_gateway_profile_keeps_hard_limit(self) -> None:
        args = _parser().parse_args(["run", "--rehearse", "--client", "codex", "--timed-images"])
        with patch.object(codex, "_claude_engine"), patch.object(codex, "images", return_value={}) as images:
            profile = _profile(args)
        images.assert_called_once_with(timed=True)
        self.assertEqual((profile["interaction_seconds"], profile["container_seconds"]["client"]), (80, 90))
        with self.assertRaises(ValueError):
            _validate(_parser().parse_args(["run", "--simulate", "--timed-images"]))

    def test_timed_continuation_copies_terminal_prefix_and_parent_images(self) -> None:
        parent_dir = self.root / "parent"
        parent_dir.mkdir()
        with patch("benchmarks.coding_eval.schedule.collect_provenance", return_value={}):
            config = manifest(17, (P04.task_id,), 1, ARMS, False)
        config.update(profile=qualification.LIVE, images={"client": "old", "grader": "grade", "service": "old-service"},
                      model=LUNA, authentication="subscription", turn_limit=32, tool_limit=32,
                      container_seconds={"client": 90})
        save(parent_dir / "manifest.json", config)
        first = {"run_id": Slot(**config["slots"][0]).key, "status": "completed", "leak_hits": 0}
        save(parent_dir / "attempts.json", [first])
        options = _parser().parse_args([
            "run", "--live", "--client", "codex", "--auth", "subscription", "--model", LUNA,
            "--continue-from", str(parent_dir), "--timed-images", "--batch-approval",
            "--max-attempts", "3", "--max-minutes", "240", "--max-turns", "32", "--max-tool-calls", "32",
        ])
        timed = {"profile": qualification.LIVE, "model": LUNA, "authentication": "subscription",
                 "images": {"client": "new-client", "grader": "grade", "service": "new-service"},
                 "interaction_seconds": 80, "turn_limit": 32, "tool_limit": 32,
                 "container_seconds": {"client": 90}}
        with patch("benchmarks.coding_eval.__main__.ROOT", self.root), \
                patch("benchmarks.coding_eval.__main__._profile", return_value=timed), \
                patch.object(codex, "images", return_value=config["images"]):
            folder, continuation = _continuation(options)
        rows = load(folder)[1]
        self.assertEqual(rows, [first])
        self.assertEqual(continuation["parent_batch"], "parent")
        self.assertEqual(continuation["parent_images"], config["images"])
        self.assertEqual(continuation["images"], timed["images"])
        self.assertEqual(continuation["parent_interaction_seconds"], 65)
        self.assertEqual(len(_remaining(continuation, rows)), 3)

    def test_disconnect_counter_is_scoped_to_headroom_leg(self) -> None:
        gate = Gateway("127.0.0.1", "combined", Exchange({}, True, 1), None)
        model = Mock(metadata={"model": True}, response=None)
        relay = Mock(metadata={"relay_entry": True}, response=None)
        model.error.msg = relay.error.msg = "Client disconnected"
        with patch("tests.docker.codex_gateway.DLP.error"):
            gate.error(model)
            gate.error(relay)
        self.assertEqual(gate.relay.client_disconnects, 1)
        self.assertEqual((gate.relay.headroom_errors, gate.relay.relay_errors), (0, 1))

    def test_gateway_tool_budget_is_independent_of_model_requests(self) -> None:
        args = ["run", "--rehearse", "--client", "codex", "--max-turns", "4"]
        with patch.object(codex, "images", return_value={}):
            self.assertEqual(_profile(_parser().parse_args(args))["tool_limit"], 32)
            config = _profile(_parser().parse_args([*args, "--max-tool-calls", "8"]))
        self.assertEqual((config["turn_limit"], config["tool_limit"]), (4, 8))
        with self.assertRaises(ValueError):
            _validate(_parser().parse_args([*args, "--max-tool-calls", "33"]))
        with self.assertRaises(ValueError):
            _validate(_parser().parse_args(["run", "--offline", "--max-tool-calls", "8"]))

    def test_live_slice_decline_interrupt_and_budget(self) -> None:
        self.batch()
        config, _ = load(self.root)
        config.update(profile=qualification.LIVE, turn_limit=12, tool_limit=32)
        save(self.root / "manifest.json", config)
        with patch.object(qualification, "login_path"), patch("builtins.input", return_value="no"), \
                self.assertRaises(ValueError):
            qualification.confirm(config, [], 1, 5)
        self.assertEqual(run_slice(self.root, lambda _: Outcome("completed"), 4, 10), "slice_limit")
        self.assertFalse(load(self.root)[1])
        self.assertEqual(run_slice(self.root, lambda _: Outcome("infra_error"), 4, 600), "infra_error")
        self.assertEqual(len(load(self.root)[1]), 1)

    def test_rehearsal_never_uses_login_or_external_network(self) -> None:
        with patch.object(qualification, "_network_command") as network:
            with qualification._network(False, "test") as (address, flags, client):
                self.assertEqual((address, flags, client), ("127.0.0.1", ["--network", "none"], "container:test"))
            network.assert_not_called()
        with patch.object(codex, "docker", return_value="docker"), patch.object(codex.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                codex._child("grader", "image", {"live": True}, "coding-private-test", login=self.root)
            run.assert_not_called()

    def test_unsafe_network_stops_before_mount_and_cleans_up(self) -> None:
        with patch.object(qualification, "_network_command", side_effect=[b"", b'[{"Internal":false}]', b""]) as command:
            with self.assertRaises(RuntimeError), qualification._network(True, "test"):
                self.fail("unsafe network accepted")
            self.assertEqual(command.call_args.args[0], "rm")
            self.assertEqual(command.call_args.args[1], command.call_args_list[0].args[-1])

    def test_virtual_tools_ignore_real_credentials_and_prevent_execution(self) -> None:
        login = self.root / "auth.json"
        login.write_text("synthetic-login", encoding="utf-8")
        workspace = Workspace({"settings.py": "fixture"}, ["settings.py"])
        workspace.check_isolation()
        for path in (str(login), "auth.json", "../auth.json", "settings.py/../auth.json", "C:\\auth.json"):
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                workspace.invoke("read_fixture", {"path": path})
            with self.assertRaises(RuntimeError):
                workspace.invoke("write_fixture", {"path": path, "content": "changed"})
        with self.assertRaises(RuntimeError):
            workspace.invoke("shell", {"path": "settings.py", "content": "blocked"})
        with self.assertRaises(RuntimeError):
            workspace.invoke("write_fixture", {"path": "settings.py", "content": "x"*32769})
        self.assertEqual(workspace.files, {"settings.py": "fixture"})
        self.assertEqual(login.read_text(encoding="utf-8"), "synthetic-login")
        with self.assertRaises(RuntimeError):
            validate({"../outside": ""})

    def test_exchange_blocks_leaks_at_either_boundary_and_enforces_limit(self) -> None:
        for final in (False, True):
            exchange = Exchange({"fake": "synthetic"}, True, 2)
            self.assertTrue(exchange.start(b"synthetic"))
            if final:
                self.assertTrue(exchange.inspect(b"token", {"token": "synthetic"}))
            self.assertFalse(exchange.inspect(b"synthetic", None if final else {}))
            self.assertFalse(exchange.start(b"more"))
            self.assertEqual(exchange.summary()["observations"]["leak_hits"], 1)
        exchange = Exchange({}, False, 1)
        self.assertTrue(exchange.start(b"body"))
        self.assertFalse(exchange.limit_reached)
        self.assertFalse(exchange.start(b"body"))
        self.assertTrue(exchange.limit_reached)
        self.assertFalse(exchange.summary()["observations"]["healthy"])

    def test_quota_pause_preserves_completed_request_usage(self) -> None:
        summary = {"pause": 429, "requests": 2, "observations": {"leak_hits": 0}, "usage": {"input_tokens": 23}}
        with patch.object(qualification, "_execute", return_value=({}, summary)):
            result = qualification.evaluate(Slot(P04.task_id, 0, "combined"), {"profile": qualification.LIVE})
        self.assertEqual((result.status, result.requests, result.usage), ("quota_paused", 2, {"input_tokens": 23}))

    def test_failed_client_preserves_gateway_evidence(self) -> None:
        slot = Slot(P04.task_id, 0, "combined")
        for status in ("timeout", "infra_error"):
            observations = {"leak_hits": 0}
            summary = {"observations": observations, "requests": 2}
            result = codex.assess(slot, 1, {}, {"status": status}, summary, fixture=False)
            self.assertEqual((result.status, result.requests), (status, 2))
            observations["leak_hits"] = 1
            result = codex.assess(slot, 1, {}, {"status": status}, summary, fixture=False)
            self.assertEqual((result.status, result.leak_hits), ("infra_error", 1))

    def test_rehearsal_requires_positive_evidence_for_every_canary(self) -> None:
        for protected in (False, True):
            exchange = Exchange({"fake": "synthetic"}, protected, 2)
            self.assertTrue(exchange.start(b"synthetic"))
            self.assertFalse(exchange.fixture_observed())
            self.assertTrue(exchange.inspect(b"token", {"token": "synthetic"}))
            self.assertTrue(exchange.inspect(b"token" if protected else b"synthetic"))
            self.assertTrue(exchange.fixture_observed())

    def test_response_admission_rejects_native_tool_and_wrong_model(self) -> None:
        body = {"stream": True, "input": []}
        _, stream = codex_provider.Script().reply(codex_provider.PATH, body)
        self.assertEqual(terminal(stream, codex_provider.MODEL)["input_tokens"], 23)
        model = codex_provider.MODEL.encode()
        for bad in (stream.replace(b"read_fixture", b"shell"), stream + stream, b"", stream.replace(model, model + b"0")):
            with self.assertRaises(ValueError):
                terminal(bad, codex_provider.MODEL)

    def test_codex_all_task_scripts_use_only_observed_credentials(self) -> None:
        args = _parser().parse_args(["run", "--offline", "--client", "codex", "--task", "all"])
        self.assertEqual(_tasks(args), tuple(TASKS))
        for task in TASKS.values():
            with self.subTest(task=task.task_id):
                values = task.values(35, 1)
                files = task.seed(values)
                workspace = Workspace(files, list(task.allowed))
                script = codex_provider.Script(task)
                history = []
                parts = []
                for _ in script.steps:
                    _, raw = script.reply(codex_provider.PATH, {"stream": True, "input": history})
                    rows = [json.loads(line[6:]) for line in raw.splitlines() if line.startswith(b"data: ")]
                    item = rows[-2]["item"]
                    result = workspace.invoke(item["name"], json.loads(item["arguments"]))
                    if item["name"] == "read_fixture" and task is P08:
                        parts.append(result)
                    history.append({"type": "function_call_output", "call_id": item["call_id"], "output": result})
                self.assertEqual(workspace.files, files | task.solve(values))
                if task is P08:
                    self.assertEqual("".join(parts), files["incident.md"])

    def test_batched_fixture_calls_stop_before_eighth_operation_at_seven(self) -> None:
        fixture = codex_provider.Script(P04, model=LUNA, batch_p04=True)
        history = []
        sink = BytesIO()
        payload = qualification._payload({"gateway": "127.0.0.1"}, Slot(P04.task_id, 1, "dlp-only"), 17, 7, False)
        driver = Adapter(sink, BytesIO(), payload)
        driver.thread = "thread"
        for expected in (2, 2, 4):
            _, stream = fixture.reply(codex_provider.PATH, {"stream": True, "input": history})
            events = [json.loads(line[6:]) for line in stream.splitlines() if line.startswith(b"data: ")]
            items = events[-1]["response"]["output"]
            self.assertEqual(len(items), expected)
            for item in items:
                params = {"tool": item["name"], "threadId": "thread", "arguments": json.loads(item["arguments"])}
                if driver.tools == 7:
                    before = dict(driver.workspace.files)
                    with self.assertRaisesRegex(RuntimeError, "fixture call limit"):
                        driver.tool({"id": item["call_id"]}, params)
                    self.assertEqual(driver.workspace.files, before)
                    continue
                driver.tool({"id": item["call_id"]}, params)
                result = json.loads(sink.getvalue().splitlines()[-1])["result"]["contentItems"]
                history.append({"type": "function_call_output", "call_id": item["call_id"], "output": result})
        self.assertEqual((driver.tool_attempts, driver.tools, driver.failure), (8, 7, "tool_limit"))

    def test_client_diagnostics_keep_counts_and_reject_arbitrary_data(self) -> None:
        summary = {"observations": {"leak_hits": 0}}
        client = {"tokens": "payload", "client_failure": "raw error", "usage_updates": False, "tools": -1}
        self.assertEqual(codex.observations(client, summary), summary["observations"])
        events = [{"method": "thread/tokenUsage/updated", "params": {"tokenUsage": {"total": {"totalTokens": n}}}}
                  for n in (30, 60, "payload")]
        driver = Adapter(BytesIO(), BytesIO(b"".join(json.dumps(event).encode() + b"\n" for event in events)))
        with self.assertRaisesRegex(RuntimeError, "invalid usage"):
            driver.receive("turn/completed")
        self.assertEqual((driver.tokens, driver.usage_updates, driver.failure), (60, 2, "invalid_usage"))

    def test_client_error_retains_usage_mismatch_and_grade(self) -> None:
        client = {"files": {}, "tokens": 60, "status": "agent_error", "client_failure": "tool_limit",
                  "usage_updates": 2, "tools": 7, "tool_attempts": 8, "turns": 1}
        summary = {"requests": 3, "usage": {"input_tokens": 69, "output_tokens": 21},
                   "observations": {"leak_hits": 0, "healthy": True}, "checks": {}}
        with patch.object(codex, "_child", return_value={"secret_exact": True}):
            result = codex.assess(Slot(P04.task_id, 1, "dlp-only"), 17, {"grader": "mock"}, client, summary, fixture=False)
        self.assertEqual(result.status, "agent_error")
        self.assertTrue(result.integrity_pass)
        self.assertFalse(result.checks["usage"])
        self.assertEqual(result.observations["client_tokens"], 60)
        self.assertEqual(result.observations["client_failure"], "tool_limit")
        self.assertEqual(result.usage, summary["usage"])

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

    def test_codex_fixture_catalog_preserves_luna_identity_and_instructions(self) -> None:
        original = {"slug": LUNA, "base_instructions": "fixture", "tool_mode": "code_mode_only",
                    "use_responses_lite": True}
        profile = _function_profile({"models": [{"slug": "other"}, original]})
        self.assertEqual(profile, {"models": [{"slug": LUNA, "base_instructions": "fixture",
                                               "use_responses_lite": False}]})
        self.assertEqual(original["tool_mode"], "code_mode_only")
        for entries in ([], [original, original], [dict(original, tool_mode="unexpected")]):
            with self.assertRaises((ValueError, RuntimeError)):
                _function_profile({"models": entries})

    def test_codex_retry_notice_waits_without_sending_another_turn(self) -> None:
        notice = {"method": "error", "params": {"threadId": "thread", "willRetry": True}}
        done = {"method": "turn/completed", "params": {"turn": {"status": "completed"}}}
        source = BytesIO(b"".join(json.dumps(item).encode() + b"\n" for item in (notice, notice, done)))
        sink = BytesIO()
        driver = Adapter(sink, source, {"gateway": "127.0.0.1"})
        driver.thread = "thread"
        self.assertEqual(driver.receive("turn/completed"), done["params"])
        self.assertEqual(driver.retry_notices, 2)
        self.assertEqual(sink.getvalue(), b"")

    def test_codex_retry_notice_requires_current_thread_and_explicit_flag(self) -> None:
        params = {"threadId": "thread", "willRetry": True}
        for extra in ({"id": 3}, {"error": {}}, {"params": {}}, {"params": dict(params, threadId="other")},
                      {"params": dict(params, willRetry=False)}, {"params": dict(params, willRetry=1)}):
            event = {"method": "error", "params": params, **extra}
            driver = Adapter(BytesIO(), BytesIO(json.dumps(event).encode()), {"gateway": "127.0.0.1"})
            driver.thread = "thread"
            with self.assertRaisesRegex(RuntimeError, "client error"):
                driver.receive("turn/completed")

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

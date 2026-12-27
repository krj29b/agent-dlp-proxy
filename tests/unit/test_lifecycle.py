import argparse
import json
import os
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

import psutil

from agent_dlp import cli as agent_dlp
from agent_dlp import config as runtime_config
from agent_dlp import diagnostics
from agent_dlp.config import (
    DEFAULT_CONFIG,
    Mode,
    RoutePolicy,
    load_runtime_config,
)
from agent_dlp.dlp import policy as policy_module
from agent_dlp.dlp.policy import (
    Policy,
    PolicyError,
)
from agent_dlp.stack import health as stack_health
from agent_dlp.stack import manager as stack
from agent_dlp.stack import runner as service_runner
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack.state import Phase, StackState, StateError, read_state, write_state
from agent_dlp.stack.stats import format_dlp_stats, format_headroom_stats


class LifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path: Path = Path(folder.name) / "processes.json"
        self.config = replace(DEFAULT_CONFIG, state_dir=self.path.parent, mode=Mode.DLP_ONLY)
        self.record: dict[str, Any] = {"pid": 42, "created": 100.0, "name": "mitmdump", "port": self.config.proxy_port}
        state_patch = patch.object(stack, "STATE", self.path)
        state_patch.start()
        self.addCleanup(state_patch.stop)
        policy_root_patch = patch.object(policy_module, "ROOT", self.path.parent)
        policy_root_patch.start()
        self.addCleanup(policy_root_patch.stop)

    def _state(self, phase: Phase) -> StackState:
        return StackState(
            processes=[self.record],
            config=self.config.fingerprint(),
            policy=Policy().fingerprint(),
            mode=self.config.mode,
            phase=phase,
        )

    def test_status_reports_transitions_and_interrupted_operation(self) -> None:
        for phase in (Phase.STARTING, Phase.STOPPING):
            with self.subTest(phase=phase), patch.object(stack_health, "owned_process", return_value=Mock()) as owner:
                write_state(self.path, replace(self._state(phase), operator={"pid": 43, "created": 100.0}))
                self.assertEqual(stack.status(self.config)["state"], phase)
                owner.return_value = None
                report = stack.status(self.config)
                self.assertEqual((report["state"], report["reason"]), (Phase.FAILED, "OPERATION_INTERRUPTED"))

    def test_status_detects_unowned_listener_and_dependency_crash(self) -> None:
        self.config.ca_bundle.touch()
        write_state(self.path, self._state(Phase.READY))
        with (patch.object(stack_health, "owned_process", return_value=Mock()) as owner,
              patch.object(stack_health, "listening", return_value=True),
              patch.object(stack_health, "has_listener", return_value=False) as listener,
              patch.object(stack_health, "ready", return_value=True) as probe):
            report = stack.status(self.config)
            self.assertEqual((report["state"], report["reason"]), (Phase.DEGRADED, "COMPONENT_UNREADY"))
            probe.assert_not_called()
            listener.return_value = True
            self.assertEqual(stack.status(self.config)["protection"], "enabled_on_mapped_routes")
            owner.return_value = None
            report = stack.status(self.config)
            self.assertEqual(report["state"], Phase.DEGRADED)
            self.assertEqual(report["components"][0]["state"], "port_conflict")
        # A reboot leaves the READY record behind, and the next launch has to start the stack again.
        with (patch.object(stack_health, "owned_process", return_value=None),
              patch.object(stack_health, "listening", return_value=False), patch.object(stack, "start") as start):
            report = stack.status(self.config)
            self.assertEqual((report["state"], report["reason"]), (Phase.STOPPED, "STALE_STATE"))
            stack.ensure(self.config)
            start.assert_called_once()

    def test_reused_pid_and_stale_registry_are_never_signaled(self) -> None:
        write_state(self.path, StackState(processes=[self.record]))
        reused = Mock(create_time=Mock(return_value=100.001))
        with (patch.object(psutil, "Process", return_value=reused), patch.object(stack_health, "listening", return_value=False),
              patch.object(stack, "_terminate") as terminate):
            report = stack.status(self.config)
            self.assertEqual((report["state"], report["reason"]), (Phase.STOPPED, "STALE_STATE"))
            stack.stop(self.config)
            stack.stop(self.config)
            terminate.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_start_failure_is_recoverable_only_through_explicit_management(self) -> None:
        with (patch.object(stack, "launch_services", side_effect=RuntimeError("synthetic startup failure")) as launch,
              patch.object(stack, "protect_ca_directory") as protect,
              patch.object(stack_health, "listening", return_value=False)):
            with self.assertRaisesRegex(RuntimeError, "synthetic startup failure"):
                stack.start(self.config)
            self.assertEqual((stack.status(self.config)["state"], read_state(self.path).failure), (Phase.FAILED, "START_FAILED"))
            with self.assertRaisesRegex(RuntimeError, "START_FAILED"):
                stack.ensure(self.config)
            launch.assert_called_once()
            protect.assert_called_once_with(self.config.ca_dir)

    def test_shutdown_timeout_leaves_failed_registry(self) -> None:
        write_state(self.path, self._state(Phase.READY))
        service = Mock(children=Mock(return_value=[]))
        with (
            patch.object(stack_health, "owned_processes", return_value={42: service}),
            patch.object(psutil, "wait_procs", return_value=([], [service])),
            self.assertRaisesRegex(RuntimeError, "could not be stopped"),
        ):
            stack.stop(self.config)
        service.terminate.assert_called_once()
        service.kill.assert_called_once()
        self.assertEqual(read_state(self.path).failure, "STOP_FAILED")

    def test_restart_warns_before_disrupting_sessions_and_preserves_config(self) -> None:
        write_state(self.path, self._state(Phase.READY))
        owner = Mock(
            children=Mock(return_value=[]),
            net_connections=Mock(return_value=[SimpleNamespace(laddr=(runtime_config.LOOPBACK, self.config.proxy_port), status=psutil.CONN_LISTEN)]),
        )
        with (patch.object(stack_health, "owned_processes", return_value={42: owner}),
              patch.object(stack_health, "listening", side_effect=lambda port: port == self.config.proxy_port),
              patch.object(stack, "start") as start,
              redirect_stderr(output := StringIO()), patch.object(stack, "_terminate") as terminate):
            def check_warning(owners: object, config: object) -> None:
                self.assertIn("may interrupt active agent sessions", output.getvalue())
                self.assertEqual(read_state(self.path).phase, Phase.STOPPING)

            terminate.side_effect = check_warning
            stack.restart(self.config)
        owner.children.assert_called_once()
        start.assert_called_once_with(self.config)
        self.assertFalse(self.path.exists())

    def test_concurrent_lifecycle_operation_cannot_take_the_same_lock(self) -> None:
        with stack.stack_lock(), self.assertRaisesRegex(RuntimeError, "in progress"), stack.stack_lock():
            self.fail("A competing lifecycle operation acquired the lock")

    def test_status_json_keeps_mode_and_protection_separate(self) -> None:
        fake = replace(self.config, mode=Mode.COMPRESSION_ONLY)
        with redirect_stdout(output := StringIO()), patch.object(stack_health, "listening", return_value=False):
            args = ["--mode", fake.mode, "--state-dir", str(fake.state_dir), "status", "--json"]
            self.assertEqual(agent_dlp.main(args), 0)
        report = json.loads(output.getvalue())
        self.assertEqual((report["schema_version"], report["state"]), (1, "STOPPED"))
        self.assertEqual((report["mode"], report["protection"]), ("compression-only", "disabled"))
        self.assertEqual(report["configured_route_policy"], "compatible")
        self.assertIsNone(report["active_route_policy"])
        self.assertEqual(report["functional_health"]["status"], "not_applicable")

    def test_ready_status_reports_active_route_policy_and_scope(self) -> None:
        with (
            patch.object(stack_health, "owned_process", return_value=Mock()),
            patch.object(stack_health, "has_listener", return_value=True),
            patch.object(stack_health, "ready", return_value=True),
            patch.object(diagnostics, "_protocol_probe") as probe,
        ):
            for policy in RoutePolicy:
                overrides = {
                    "mode": Mode.DLP_ONLY,
                    "state_dir": str(self.path.parent),
                    "ca_dir": str(self.path.parent / "ca"),
                    "route_policy": policy,
                }
                configured = load_runtime_config(overrides=overrides)
                configured.ca_bundle.touch()
                write_state(self.path, replace(self._state(Phase.READY), config=configured.fingerprint()))
                args = [f"--{key.replace('_', '-')}={value}" for key, value in overrides.items()]
                with self.subTest(policy=policy), redirect_stdout(output := StringIO()):
                    self.assertEqual(agent_dlp.main([*args, "status"]), 0)
                    self.assertEqual(stack.status(configured)["active_route_policy"], policy)
                action = "blocked" if policy == RoutePolicy.STRICT else "passed through without scanning"
                self.assertIn(f"requests on intercepted API hosts are {action}", output.getvalue())
                self.assertIn("Coverage is limited to traffic intercepted by this proxy.", output.getvalue())
                self.assertIn("Functional DLP health not run", output.getvalue())
        probe.assert_not_called()

    def test_ready_status_reports_sanitized_functional_failure(self) -> None:
        config = load_runtime_config(overrides={
            "mode": Mode.DLP_ONLY, "state_dir": str(self.path.parent), "ca_dir": str(self.path.parent / "ca"),
        })
        config.ca_bundle.touch()
        write_state(self.path, replace(self._state(Phase.READY), config=config.fingerprint()))
        fixture = diagnostics.Diagnostic("PROBE_FIXTURE", "pass", 1)
        failed = diagnostics.Diagnostic("PROBE_REQUEST_ACCEPTANCE", "fail", 0, "Check the scanner.")
        route = diagnostics.RouteResult("openai.responses", "json", (failed,))
        with (
            patch.object(agent_dlp, "load_runtime_config", return_value=config),
            patch.object(stack_health, "owned_process", return_value=Mock()),
            patch.object(stack_health, "has_listener", return_value=True),
            patch.object(stack_health, "ready", return_value=True),
            patch.object(diagnostics, "_runtime", return_value=diagnostics.Diagnostic("RUNTIME_MISSING", "pass", 0)),
            patch.object(diagnostics, "_protocol_probe", return_value=([fixture], [route])),
        ):
            with redirect_stdout(output := StringIO()):
                self.assertEqual(agent_dlp.main(["status", "--protocol-probe", "--json"]), 1)
            report = json.loads(output.getvalue())
            self.assertEqual(report["state"], "READY")
            health = report["functional_health"]
            self.assertEqual(health["status"], "fail")
            self.assertEqual(health["routes"][0]["stages"][0]["id"], failed.id)
            with redirect_stdout(output := StringIO()):
                self.assertEqual(agent_dlp.main(["status", "--protocol-probe"]), 1)
            self.assertIn("Functional DLP health fail (isolated synthetic probe", output.getvalue())
            self.assertIn(failed.id, output.getvalue())

    def test_service_logs_retain_only_two_bounded_segments(self) -> None:
        log = self.path.with_name("service.log")
        with (Path(os.devnull).open("wb") as sink, patch.object(service_runner, "LOG_LIMIT", 8192),
              service_runner.RollingLog(log, sink.fileno()) as data):
            self.assertTrue(data.writable())
            self.assertEqual(data.fileno(), sink.fileno())
            data.write(b"x" * 24576 + b"tail")
        self.assertEqual(log.read_bytes(), b"tail")
        self.assertEqual(log.with_suffix(".log.1").stat().st_size, 8192)

    def test_stack_helpers_stats_snapshots_and_legacy_actions(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cfg = replace(DEFAULT_CONFIG, state_dir=root)
            self.assertFalse(stack_health.listening(1))
            with patch.object(stack_health.socket, "create_connection", return_value=nullcontext()):
                self.assertTrue(stack_health.listening(cfg.proxy_port))
            with patch.object(stack_health, "listening", return_value=False):
                self.assertFalse(stack_health.ready(cfg.proxy_port, cfg))
            (root / "mitmdump.log").write_text(cfg.mode.proxy_ready_message, encoding="utf-8")
            with patch.object(stack_health, "listening", return_value=True):
                self.assertTrue(stack_health.ready(cfg.proxy_port, cfg))
            fake_resp = SimpleNamespace(status=200)
            with patch.object(stack_health, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(fake_resp)))):
                self.assertTrue(stack_health.ready(cfg.openai_port, cfg))
            with patch.object(stack_health, "build_opener", side_effect=OSError):
                self.assertFalse(stack_health.ready(cfg.openai_port, cfg))

            with patch.object(psutil, "Process", side_effect=psutil.NoSuchProcess(1)):
                self.assertIsNone(stack_health.owned_process({"pid": 1, "created": 1.0}))
            with patch.object(psutil, "Process", side_effect=psutil.AccessDenied(1)), self.assertRaises(StateError):
                stack_health.owned_process({"pid": 1, "created": 1.0})

            conn = SimpleNamespace(laddr=(runtime_config.LOOPBACK, cfg.proxy_port), status=psutil.CONN_LISTEN)
            owner = Mock(children=Mock(return_value=[]), net_connections=Mock(return_value=[conn]))
            self.assertTrue(stack_health.has_listener(owner, cfg.proxy_port))
            self.assertFalse(stack_health.has_listener(Mock(children=Mock(side_effect=psutil.AccessDenied(1))), cfg.proxy_port))
            with self.assertRaises(FileNotFoundError):
                stack._bounded_command("mitmdump", [str(root / "missing.exe")], root / "m.log")

            stats_payload = json.dumps({
                "summary": {
                    "api_requests": 2,
                    "compression": {"requests_compressed": 1, "total_tokens_before": 100, "total_tokens_saved_all_layers": 25},
                    "cost": {"total_saved_usd": 0.5},
                },
            }).encode("utf-8")
            with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: stats_payload))))):
                live = stack_stats.headroom_live_stats(cfg.openai_port)
            assert live is not None
            self.assertEqual((live["source"], live["tokens_before"], live["tokens_saved"]), ("live", 100, 25))
            with patch.object(stack_stats, "build_opener", side_effect=OSError):
                self.assertIsNone(stack_stats.headroom_live_stats(cfg.openai_port))

            (root / "openai.log.1").write_text("PERF tok_before=40 total_saved=10\nignored\n", encoding="utf-8")
            (root / "openai.log").write_text("PERF tok_before=60 total_saved=0\n", encoding="utf-8")
            from_logs = stack_stats.headroom_log_stats("openai", cfg)
            assert from_logs is not None
            self.assertEqual((from_logs["requests"], from_logs["compressed"], from_logs["tokens_before"], from_logs["tokens_saved"]), (2, 1, 100, 10))
            self.assertIn("offline", "\n".join(format_headroom_stats([("openai", 8782, None)])))
            self.assertIn("No stats file", "\n".join(format_dlp_stats(root / "missing-stats.json")))

            with patch.object(stack_stats, "headroom_live_stats", return_value=None):
                snapshot = stack_stats.format_stats_snapshot(config=cfg)
            self.assertIn("Headroom", snapshot)
            self.assertIn("DLP", snapshot)

            seen_ports: list[int] = []

            def fake_live(port: int) -> dict[str, Any]:
                seen_ports.append(port)
                return {
                    "source": "live", "requests": port % 10, "compressed": 0,
                    "tokens_before": 0, "tokens_saved": 0, "compression_pct": 0.0, "saved_usd": 0.0,
                }

            with patch.object(stack_stats, "headroom_live_stats", side_effect=fake_live):
                ordered = stack_stats.format_stats_snapshot(config=cfg)
            self.assertEqual(set(seen_ports), set(cfg.headroom.values()))
            self.assertLess(ordered.index("anthropic"), ordered.index("openai"))
            self.assertLess(ordered.index("openai"), ordered.index("google"))

            for bad_body in ("", "{corrupt", '["not-a-dict"]'):
                cfg.stats_file.write_text(bad_body, encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, "unreadable or corrupt"):
                    format_dlp_stats(cfg.stats_file)
            with (patch.object(stack_stats, "headroom_live_stats", return_value=None),
                  redirect_stderr(err_out := StringIO())):
                self.assertEqual(agent_dlp.main(["--state-dir", str(root), "stats"]), 1)
            self.assertIn("unreadable or corrupt", err_out.getvalue())

            with patch.object(stack_stats, "stats") as stats_mock:
                stack._legacy_action(argparse.Namespace(action="stats", watch=None, recent=0, json=False), cfg)
                stats_mock.assert_called_once()
            with patch.object(stack, "stack_lock", return_value=nullcontext()), patch.object(stack, "stop") as stop_mock:
                stack._legacy_action(argparse.Namespace(action="stop", agent_env=None), cfg)
                stop_mock.assert_called_once()
            with (
                patch.object(stack, "stack_lock", return_value=nullcontext()),
                patch.object(stack, "is_ready", return_value=True),
                redirect_stdout(out := StringIO()),
            ):
                stack._legacy_action(argparse.Namespace(action="agent-env", agent_env="json"), cfg)
                self.assertEqual(json.loads(out.getvalue())["proxy"], cfg.proxy_url)

    def test_stack_state_validation_and_agent_cli_diagnostics_branches(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            state_file = root / "processes.json"
            state_file.write_text("x" * 9000, encoding="utf-8")
            with self.assertRaises(StateError):
                read_state(state_file)
            for bad in (
                json.dumps({"processes": []}),
                json.dumps({"config": "c", "processes": [{"pid": 1, "created": 1.0, "name": "bad"}]}),
                json.dumps({"config": "c", "processes": [{"pid": 1, "created": 1.0, "port": 99999}]}),
                json.dumps({"config": "c", "processes": [], "operator": {"pid": 0, "created": 1.0}}),
                json.dumps({"config": "c", "processes": [], "policy": 123}),
            ):
                state_file.write_text(bad, encoding="utf-8")
                with self.assertRaises(StateError):
                    read_state(state_file)
            with patch.object(Path, "replace", side_effect=[PermissionError, None]), patch("agent_dlp.stack.fs.time.sleep"):
                write_state(state_file, StackState(config="ok"))

            self.assertEqual(agent_dlp._npm_command(root / "missing.cmd", "codex"), [])
            bad_shim = root / "bad.cmd"
            bad_shim.write_text('"%_prog%" "%dp0%\\node_modules\\..\\evil.js" %*', encoding="utf-8")
            self.assertEqual(agent_dlp._npm_command(bad_shim, "codex"), [])

            with (
                redirect_stdout(out := StringIO()),
                patch.object(stack, "status", return_value={
                    "state": Phase.DEGRADED, "mode": Mode.COMBINED, "configured_mode": Mode.COMBINED,
                    "configured_route_policy": RoutePolicy.STRICT, "active_route_policy": None,
                    "protection": "unverified", "reason": "CONFIG_MISMATCH",
                    "remediation": "Restart", "components": [{"name": "mitmdump", "port": 8080, "state": "unready"}],
                }),
            ):
                self.assertEqual(agent_dlp.main(["status"]), 0)
            self.assertIn("CONFIG_MISMATCH. Restart", out.getvalue())

            with redirect_stdout(cfg_out := StringIO()):
                self.assertEqual(agent_dlp.main(["config", "show"]), 0)
            self.assertIn("proxy_port =", cfg_out.getvalue())

            for exc, code in ((FileNotFoundError(), 3), (OSError(), 1)):
                with (
                    redirect_stderr(StringIO()),
                    patch.object(agent_dlp, "_dispatch", side_effect=exc),
                ):
                    self.assertEqual(agent_dlp.main(["status"]), code)

            # Diagnostics unit branches (preflight, text formatting, probe helpers).
            with redirect_stdout(doc_out := StringIO()):
                rc = diagnostics.doctor(
                    config_file=None, overrides={"mode": "invalid"}, protocol_probe=False, json_output=False,
                )
            self.assertEqual(rc, 2)
            self.assertIn("CONFIG_INVALID fail", doc_out.getvalue())

            comp_cfg = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY)
            self.assertEqual(diagnostics._policy(comp_cfg).status, "not_applicable")
            with patch.object(diagnostics, "load_policy", side_effect=PolicyError("bad")):
                self.assertEqual(diagnostics._policy(DEFAULT_CONFIG).status, "fail")
            with patch.object(diagnostics, "find_spec", side_effect=ImportError):
                self.assertEqual(diagnostics._runtime(DEFAULT_CONFIG).status, "fail")

            sse_ok = (
                b'data: {"type":"response.output_text.delta","delta":"hello"}\n\n'
                b'data: {"type":"response.function_call_arguments.delta","delta":"{\\"value\\":\\"world\\"}"}\n\n'
                b'data: [DONE]\n\n'
            )
            self.assertEqual(diagnostics._stream_echo(sse_ok), ("hello", "world"))
            with self.assertRaises(ValueError):
                diagnostics._stream_echo(b'data: {"type":"response.output_text.delta","delta":"x"}\n\n')
            with self.assertRaises(ValueError):
                diagnostics._stream_echo(b'data: {"type":"response.output_text.delta","delta":""}\n\n'
                                         b'data: {"type":"response.function_call_arguments.delta","delta":"{\\"value\\":\\"w\\"}"}\n\n'
                                         b'data: [DONE]\n\n')

            class FakeHttpResp:
                def __init__(self, status: int, mime: str, body: bytes) -> None:
                    self.status = status
                    self._mime = mime
                    self._body = body
                    self.length = 0

                def getheader(self, _name: str, default: str = "") -> str:
                    return self._mime or default

                def read(self, _n: int = -1) -> bytes:
                    return self._body

                def __enter__(self) -> "FakeHttpResp":
                    return self

                def __exit__(self, *_args: object) -> None:
                    return None

            json_body = json.dumps({"output": [{"content": [{"text": "CANARY"}]}]}).encode()
            mock_services = Mock(
                response=Mock(side_effect=[
                    FakeHttpResp(200, "application/json", json_body),
                    FakeHttpResp(200, "text/event-stream", sse_ok),
                    FakeHttpResp(500, "application/json", b"{}"),
                    FakeHttpResp(200, "application/json", b"x" * (65 * 1024)),
                    FakeHttpResp(200, "application/json", json_body),
                ]),
                events=Mock(return_value=[{"recognized": True, "accepted": True}]),
                provider=Mock(requests=Mock(return_value=[("/v1/responses", {"input": "[REDACTED_SECRET_123]"})])),
            )
            case = SimpleNamespace(host="api.openai.com", path="/v1/responses?probe=1", body={"input": "x", "metadata": {}})
            self.assertEqual(diagnostics._response_echo(mock_services, cast(Any, case), "json"), ("CANARY",))
            self.assertEqual(diagnostics._response_echo(mock_services, cast(Any, case), "sse"), ("hello", "world"))
            self.assertIsNone(diagnostics._response_echo(mock_services, cast(Any, case), "json"))
            self.assertIsNone(diagnostics._response_echo(mock_services, cast(Any, case), "json"))
            with patch("tests.test_integration.CANARY", "CANARY"):
                self.assertEqual(diagnostics._forwarded(mock_services, "/v1/responses", 0, Mode.COMBINED), (True, 1))
                self.assertEqual(diagnostics._forwarded(mock_services, "/other", 0, Mode.COMBINED), (False, 1))
                self.assertEqual(diagnostics._restoration(Mode.COMPRESSION_ONLY, True, ("CANARY",)).status, "not_applicable")
                self.assertEqual(diagnostics._restoration(Mode.COMBINED, False, None).status, "not_run")
                self.assertEqual(diagnostics._restoration(Mode.COMBINED, True, ("CANARY",)).status, "pass")
                result = diagnostics.probe_route(mock_services, cast(Any, case), "json", Mode.COMBINED)
                self.assertEqual(result.route, diagnostics.ROUTE_LABEL)
            with redirect_stdout(probe_txt := StringIO()):
                diagnostics._emit_text(Mode.COMBINED, [diagnostics.Diagnostic("PROBE_FIXTURE", "pass", 1)], [result])
            self.assertIn("openai.responses (json)", probe_txt.getvalue())

    def test_components_preserves_named_records_on_mode_mismatch_and_supports_legacy_unnamed(self) -> None:
        dlp_cfg = replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY)
        combined_records = [
            {"pid": 1, "created": 10.0, "name": "anthropic", "port": dlp_cfg.anthropic_port},
            {"pid": 2, "created": 10.0, "name": "openai", "port": dlp_cfg.openai_port},
            {"pid": 3, "created": 10.0, "name": "google", "port": dlp_cfg.google_port},
            {"pid": 42, "created": 10.0, "name": "mitmdump", "port": dlp_cfg.proxy_port},
        ]
        combined_state = StackState(processes=combined_records, mode=Mode.COMBINED, phase=Phase.READY)
        mitm_owner = cast(psutil.Process, Mock())
        owners: dict[int, psutil.Process] = {
            1: cast(psutil.Process, Mock()),
            2: cast(psutil.Process, Mock()),
            3: cast(psutil.Process, Mock()),
            42: mitm_owner,
        }
        with (
            patch.object(stack_health, "has_listener", side_effect=lambda owner, port: owner is mitm_owner and port == dlp_cfg.proxy_port),
            patch.object(stack_health, "ready", return_value=True),
        ):
            components = stack_health.components(dlp_cfg, combined_state, owners, probe=True)
        self.assertEqual(components, [{"name": "mitmdump", "port": dlp_cfg.proxy_port, "state": "ready"}])

        combined_cfg = replace(DEFAULT_CONFIG, mode=Mode.COMBINED)
        partial_state = StackState(
            processes=[{"pid": 42, "created": 10.0, "name": "mitmdump", "port": combined_cfg.proxy_port}],
            mode=Mode.COMBINED,
            phase=Phase.READY,
        )
        with (
            patch.object(stack_health, "has_listener", return_value=True),
            patch.object(stack_health, "ready", return_value=True),
            patch.object(stack_health, "listening", return_value=False),
        ):
            partial = stack_health.components(combined_cfg, partial_state, {42: mitm_owner}, probe=True)
        self.assertEqual(
            partial,
            [
                {"name": "anthropic", "port": combined_cfg.anthropic_port, "state": "stopped"},
                {"name": "openai", "port": combined_cfg.openai_port, "state": "stopped"},
                {"name": "google", "port": combined_cfg.google_port, "state": "stopped"},
                {"name": "mitmdump", "port": combined_cfg.proxy_port, "state": "ready"},
            ],
        )

        legacy_state = StackState(processes=[{"pid": 10, "created": 10.5}], phase=Phase.READY)
        legacy_owner = cast(psutil.Process, Mock())
        with (
            patch.object(stack_health, "has_listener", side_effect=lambda owner, port: owner is legacy_owner and port == dlp_cfg.proxy_port),
            patch.object(stack_health, "ready", return_value=True),
        ):
            legacy = stack_health.components(dlp_cfg, legacy_state, {10: legacy_owner}, probe=True)
        self.assertEqual(legacy, [{"name": "mitmdump", "port": dlp_cfg.proxy_port, "state": "ready"}])

    def test_stop_binds_cleanup_to_started_registry_across_config_changes(self) -> None:
        from agent_dlp.proxy.session import create_session, session_exists, sessions_dir

        with tempfile.TemporaryDirectory() as folder_a, tempfile.TemporaryDirectory() as folder_b:
            cfg_a = replace(DEFAULT_CONFIG, state_dir=Path(folder_a), mode=Mode.DLP_ONLY)
            cfg_b = replace(DEFAULT_CONFIG, state_dir=Path(folder_b), mode=Mode.DLP_ONLY)
            cfg_a.ca_dir.mkdir(parents=True, exist_ok=True)
            (cfg_a.ca_dir / "mitmproxy-ca-cert.pem").write_text("cert", encoding="utf-8")
            cfg_b.ca_dir.mkdir(parents=True, exist_ok=True)
            (cfg_b.ca_dir / "mitmproxy-ca-cert.pem").write_text("cert", encoding="utf-8")
            foreign_b = sessions_dir(cfg_b.state_dir) / "foreign.json"
            foreign_b.parent.mkdir(parents=True, exist_ok=True)
            foreign_b.write_bytes(b'{"owner":"b"}')
            creds_b = create_session(cfg_b.state_dir)

            with (
                patch.object(stack, "protect_ca_directory"),
                patch.object(stack, "service_environment", return_value={}),
                patch.object(stack, "service_commands", return_value=[]),
                patch.object(stack, "launch_services", return_value=[]) as launch,
                patch.object(stack, "wait_until_ready"),
                patch.object(stack_health, "listening", return_value=False),
                redirect_stdout(StringIO()),
            ):
                def write_starting(*_args: object, **kwargs: object) -> list[Any]:
                    write_state(self.path, StackState(
                        processes=[self.record],
                        config=cfg_a.fingerprint(),
                        policy=Policy().fingerprint(),
                        mode=cfg_a.mode,
                        phase=Phase.STARTING,
                        session_registry=cast(dict[str, str] | None, kwargs.get("session_registry")),
                    ))
                    return []

                launch.side_effect = write_starting
                stack.start(cfg_a)

            creds_a = create_session(cfg_a.state_dir)
            unrelated_a = sessions_dir(cfg_a.state_dir) / "keep.json"
            unrelated_a.write_bytes(b'{"owner":"other"}')

            # Stop using config B must retire only A's owned records and preserve B completely.
            with patch.object(stack_health, "owned_processes", return_value={}):
                stack.stop(cfg_b)
            self.assertFalse(session_exists(cfg_a.state_dir, creds_a.scope_id))
            self.assertEqual(unrelated_a.read_bytes(), b'{"owner":"other"}')
            self.assertTrue(session_exists(cfg_b.state_dir, creds_b.scope_id))
            self.assertEqual(foreign_b.read_bytes(), b'{"owner":"b"}')

            # Repeated stop with no running stack is a silent no-op.
            with redirect_stderr(err := StringIO()):
                stack.stop(cfg_b)
            self.assertEqual(err.getvalue(), "")
            self.assertTrue(session_exists(cfg_b.state_dir, creds_b.scope_id))

            # Legacy process state without session_registry must never bulk-delete config.state_dir.
            write_state(self.path, StackState(processes=[self.record], config=cfg_b.fingerprint(), phase=Phase.READY))
            with patch.object(stack_health, "owned_processes", return_value={}), redirect_stderr(legacy_err := StringIO()):
                stack.stop(cfg_b)
            self.assertTrue(session_exists(cfg_b.state_dir, creds_b.scope_id))
            self.assertIn("session files", legacy_err.getvalue())

            # Interrupted startup retires only the started registry's owned records.
            creds_a2 = create_session(cfg_a.state_dir)
            reg_id = json.loads((sessions_dir(cfg_a.state_dir) / ".agent-dlp-sessions.json").read_text(encoding="utf-8"))["registry_id"]
            write_state(self.path, StackState(
                processes=[self.record],
                config=cfg_a.fingerprint(),
                phase=Phase.STARTING,
                session_registry={"state_dir": str(cfg_a.state_dir.resolve()), "registry_id": reg_id},
            ))
            with patch.object(stack_health, "owned_processes", return_value={}):
                stack.stop(cfg_b)
            self.assertFalse(session_exists(cfg_a.state_dir, creds_a2.scope_id))
            self.assertTrue(session_exists(cfg_b.state_dir, creds_b.scope_id))

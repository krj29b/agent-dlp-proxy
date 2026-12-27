import argparse
import json
import os
import sys
import tempfile
import unittest
from contextlib import chdir, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from runpy import run_path
from shutil import copyfile, which
from subprocess import run
from typing import Any, cast
from unittest.mock import Mock, patch

from agent_dlp import cli as agent_dlp
from agent_dlp import diagnostics
from agent_dlp.config import (
    DEFAULT_CONFIG,
    ConfigError,
    Mode,
    VaultScope,
    load_runtime_config,
)
from agent_dlp.dlp.policy import (
    PolicyError,
)
from agent_dlp.proxy.routes import (
    DEFAULT_ROUTES,
    AgentSpec,
)
from agent_dlp.proxy.session import (
    sessions_dir,
)
from agent_dlp.proxy.telemetry import (
    DLPStats,
)
from agent_dlp.stack import manager as stack
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack.stats import format_dlp_stats
from scripts import installation
from tests.unit.support import ROOT


class AgentCliTests(unittest.TestCase):
    def test_plain_doctor_does_not_start_a_fixture_or_touch_stack_state(self) -> None:
        runtime = diagnostics.Diagnostic("RUNTIME_MISSING", "pass", 0)
        with (patch.object(diagnostics, "load_runtime_config", return_value=DEFAULT_CONFIG),
              patch.object(diagnostics, "_runtime", return_value=runtime),
              patch.object(diagnostics, "load_policy") as policy,
              patch.object(diagnostics, "_protocol_probe") as probe,
              patch.object(stack, "stack_lock") as lock,
              redirect_stdout(output := StringIO())):
            self.assertEqual(agent_dlp.main(["doctor", "--json"]), 0)
        policy.assert_called_once_with(None)
        probe.assert_not_called()
        lock.assert_not_called()
        report = json.loads(output.getvalue())
        self.assertEqual(report["check"], "preflight")
        self.assertEqual(report["routes"], [])
        self.assertTrue(report["dlp_enabled"])

    def test_doctor_protocol_probe_validates_policy_and_runtime_modules(self) -> None:
        runtime_ok = diagnostics.Diagnostic("RUNTIME_MISSING", "pass", 0)
        with (patch.object(diagnostics, "load_runtime_config", return_value=DEFAULT_CONFIG),
              patch.object(diagnostics, "_runtime", return_value=runtime_ok),
              patch.object(diagnostics, "load_policy", side_effect=PolicyError("bad policy")),
              patch.object(diagnostics, "_protocol_probe") as probe,
              redirect_stdout(output := StringIO())):
            self.assertEqual(agent_dlp.main(["doctor", "--protocol-probe", "--json"]), 2)
        probe.assert_not_called()
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "fail")
        self.assertEqual([item["id"] for item in report["diagnostics"]], ["RUNTIME_MISSING", "POLICY_INVALID"])
        self.assertEqual(report["diagnostics"][1]["status"], "fail")

        with (patch.object(Path, "is_file", return_value=True),
              patch.object(diagnostics, "find_spec", side_effect=lambda name: None if name == "backports.zstd" else object())):
            rt_missing = diagnostics._runtime(DEFAULT_CONFIG)
            self.assertEqual((rt_missing.status, rt_missing.count), ("fail", 1))
        with (patch.object(Path, "is_file", return_value=True),
              patch.object(diagnostics, "find_spec", side_effect=ModuleNotFoundError("backports"))):
            rt_exc = diagnostics._runtime(DEFAULT_CONFIG)
            self.assertEqual(rt_exc.status, "fail")

    def test_help_and_version(self) -> None:
        output = StringIO()
        with redirect_stdout(output), self.assertRaises(SystemExit) as exit_info:
            agent_dlp.main(["--help"])
        self.assertEqual(exit_info.exception.code, 0)
        self.assertIn("Start the selected mode", output.getvalue())
        with redirect_stdout(output := StringIO()):
            self.assertEqual(agent_dlp.main(["--version"]), 0)
        self.assertRegex(output.getvalue(), r"^agent-dlp \d+\.\d+\.\d+\n$")

    def test_wheel_version_without_checkout(self) -> None:
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(agent_dlp, "ROOT", Path(folder)),
            patch("importlib.metadata.version", return_value="1.2.3") as installed_version,
            redirect_stdout(output := StringIO()),
        ):
            self.assertEqual(agent_dlp.main(["--version"]), 0)
        installed_version.assert_called_once_with("agent-dlp-proxy")
        self.assertEqual(output.getvalue(), "agent-dlp 1.2.3\n")

    def test_rejects_invalid_invocations(self) -> None:
        for args in ([], ["run", "unknown"], ["run", "agy"], ["status", "--watch"], ["stop", "--watch"]):
            with self.subTest(args=args), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exit_info:
                agent_dlp.main(args)
            self.assertEqual(exit_info.exception.code, 2)

    def test_management_delegates_and_keeps_stats_options(self) -> None:
        lock = Mock(return_value=nullcontext())
        with patch.multiple(stack, stack_lock=lock, start=Mock(), stop=Mock()), patch.object(stack_stats, "stats") as stats_mock:
            self.assertEqual(agent_dlp.main(["start"]), 0)
            self.assertEqual(agent_dlp.main(["stop"]), 0)
            self.assertEqual(agent_dlp.main(["stats", "--watch", "--recent", "0"]), 0)
            config = load_runtime_config()
            cast(Mock, stack.start).assert_called_once_with(config)
            cast(Mock, stack.stop).assert_called_once_with(config, warn=True, save_stats=None)
            stats_mock.assert_called_once_with(
                watch=2.0, recent=0, config=config, json_output=False, export_path=None,
            )
            self.assertEqual(lock.call_count, 2)
            cast(Mock, stack.stop).reset_mock()
            stats_mock.reset_mock()
            self.assertEqual(agent_dlp.main(["stats", "--export", "snap.json"]), 0)
            self.assertEqual(agent_dlp.main(["stop", "--save-stats", "final.json"]), 0)
            stats_mock.assert_called_once_with(
                watch=None, recent=8, config=config, json_output=False, export_path=Path("snap.json"),
            )
            cast(Mock, stack.stop).assert_called_once_with(config, warn=True, save_stats=Path("final.json"))

    def test_invalid_stats_options_are_usage_errors(self) -> None:
        for args in (
            ["--watch", "nan"], ["--watch", "0"], ["--recent", "-1"], ["--json", "--watch"],
            ["--export", "out.json", "--watch"],
        ):
            with self.subTest(args=args), redirect_stderr(StringIO()), patch.object(stack_stats, "stats") as stats:
                self.assertEqual(agent_dlp.main(["stats", *args]), 2)
                stats.assert_not_called()

    def test_stats_json_modes_and_legacy_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.object(stack_stats, "headroom_live_stats", return_value=None):
            root = Path(folder)
            path = root / "dlp-stats.json"
            for mode in Mode:
                report = self._stats_json(root, mode)
                self.assertEqual((report["schema_version"], report["mode"]), (1, mode.value))
                self.assertEqual(report["dlp"], {"available": False} if mode.dlp_enabled else None)
                self.assertEqual(report["headroom"] is not None, mode.uses_headroom)
            path.write_text(json.dumps({"requests": 12, "blocked": 7, "recent": [
                {"endpoint": "api.example/first"}, {"endpoint": "api.example/last"},
            ], "unrecognized": "private fixture"}), encoding="utf-8")
            report = self._stats_json(root, Mode.DLP_ONLY, "--recent", "1")["dlp"]
            self.assertEqual((report["stats_schema_version"], report["requests"], report["blocked"]), (1, 12, 7))
            self.assertIsNone(report["blocked_by_status"])
            self.assertEqual(report["recent"], [{"endpoint": "api.example/last"}])
            self.assertNotIn("unrecognized", report)
            row = format_dlp_stats(path)[3].split()
            self.assertEqual(row, ["12", "0", "0", "-", "-", "-", "-", "7", "0", "0"])
            self.assertEqual(self._stats_json(root, Mode.DLP_ONLY, "--recent", "0")["dlp"]["recent"], [])

    def _stats_json(self, root: Path, mode: Mode, *options: str) -> dict[str, Any]:
        with redirect_stdout(out := StringIO()):
            code = agent_dlp.main(["--mode", mode.value, "--state-dir", str(root), "stats", "--json", *options])
        self.assertEqual(code, 0)
        return json.loads(out.getvalue())

    def test_stack_stats_entry_point_json_and_sanitized_errors(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"DLP_MODE": "dlp-only", "DLP_STATE_DIR": folder}):
            root = Path(folder)
            stats = DLPStats(root / "dlp-stats.json")
            stats.reset()
            stats.record_request({"[REDACTED_SECRET_1]": "private fixture"}, endpoint="api.example/static")
            with redirect_stdout(out := StringIO()):
                self._run_stack_stats("--json", "--recent", "0")
            report = json.loads(out.getvalue())["dlp"]
            self.assertEqual((report["stats_schema_version"], report["requests"], report["recent"]), (2, 1, []))
            self.assertEqual(report, self._stats_json(root, Mode.DLP_ONLY, "--recent", "0")["dlp"])
            stats.path.write_text('{"schema_version":2,"performance":"private fixture"}', encoding="utf-8")
            self._assert_stack_stats_error(1, "unreadable or corrupt", "--json")
            self._assert_stack_stats_error(2, "--json cannot be combined with --watch", "--json", "--watch")
            with patch.object(Path, "read_text", side_effect=PermissionError("private fixture")):
                self._assert_stack_stats_error(1, "unreadable or corrupt", "--json")

    def _run_stack_stats(self, *args: str) -> None:
        with patch.object(sys, "argv", [str(ROOT / "src" / "agent_dlp" / "stack" / "manager.py"), "stats", *args]):
            run_path(sys.argv[0], run_name="__main__")

    def _assert_stack_stats_error(self, code: int, message: str, *args: str) -> None:
        with redirect_stdout(out := StringIO()), redirect_stderr(err := StringIO()), self.assertRaises(SystemExit) as exc:
            self._run_stack_stats(*args)
        self.assertEqual(exc.exception.code, code)
        self.assertEqual(out.getvalue(), "")
        self.assertIn(message, err.getvalue())
        self.assertNotIn("private fixture", err.getvalue())

    def test_run_preserves_arguments_environment_and_child_status(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            bundle = root / "ca-bundle.pem"
            bundle.touch()
            receipt = root / "agent.json"
            code = (
                "import json, os, sys; from pathlib import Path; "
                "Path(sys.argv[1]).write_text(json.dumps([sys.argv[2:], os.environ['HTTPS_PROXY'], "
                "os.environ['NODE_EXTRA_CA_CERTS']]), encoding='utf-8'); sys.exit(23)"
            )
            arguments = ["two words", "zażółć", "", 'a"b', "&|<>%!", "--", "/path with spaces"]
            command = [sys.executable, "-c", code, str(receipt)]
            with (patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
                  patch.object(agent_dlp, "_agent_command", return_value=command)):
                options = ["--state-dir", str(root), "--proxy-port", "19080"]
                self.assertEqual(agent_dlp.main([*options, "run", "codex", "--", *arguments]), 23)
                config = cast(Mock, stack.ensure).call_args.args[0]
                self.assertEqual(config.proxy_port, 19080)
                self.assertEqual(config.vault_scope, VaultScope.SESSION)
            saved_args, proxy_url, ca_bundle = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(saved_args, arguments)
            self.assertRegex(proxy_url, r"^http://dlp-[0-9a-f]{32}:[A-Za-z0-9_-]+@127\.0\.0\.1:19080$")
            self.assertEqual(ca_bundle, str(bundle))
            self.assertEqual(
                [p for p in sessions_dir(root).glob("*.json") if p.name != ".agent-dlp-sessions.json"], [],
            )
            with (patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
                  patch.object(agent_dlp, "_agent_command", return_value=command)):
                shared_options = ["--state-dir", str(root), "--proxy-port", "19080", "--vault-scope", "shared"]
                self.assertEqual(agent_dlp.main([*shared_options, "run", "codex", "--", *arguments]), 23)
            self.assertEqual(
                json.loads(receipt.read_text(encoding="utf-8")), [arguments, "http://127.0.0.1:19080", str(bundle)],
            )

    def test_run_skill_arguments_are_opt_in_and_precede_forwarded_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            workspace = root / "worktree"
            workspace.mkdir()
            skill = root / "skill with spaces {skill_file}"
            skill.mkdir()
            (skill / "SKILL.md").touch()
            pack = root / "agents.toml"
            templates = ["--test-root", "{skill_root}", "--test-dir={skill_dir}", "--test-file", "{skill_file}"]
            pack.write_text(
                f'schema_version = 1\n[[agents]]\nname = "codex"\nskill_args = {json.dumps(templates)}\n',
                encoding="utf-8",
            )
            (root / "ca-bundle.pem").touch()
            options = ["--routes-files", str(pack), "--state-dir", str(root), "run"]
            forwarded = ["two words", "--flag"]
            with (chdir(workspace),
                  patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
                  patch.object(agent_dlp, "_agent_command", return_value=["test-agent"]),
                  patch.object(agent_dlp.subprocess, "Popen", return_value=Mock(wait=Mock(return_value=23))) as launch):
                self.assertEqual(agent_dlp.main([*options, "codex", "--", *forwarded]), 23)
                self.assertEqual(launch.call_args.args[0], ["test-agent", *forwarded])
                for directory, flags in (
                    (ROOT / "skills" / "agent-dlp", []),
                    (skill, ["--skill-dir", str(Path("..") / skill.name)]),
                ):
                    with self.subTest(directory=directory):
                        self.assertEqual(agent_dlp.main([*options, "--with-skill", *flags, "codex", "--", *forwarded]), 23)
                        self.assertEqual(launch.call_args.args[0], [
                            "test-agent", "--test-root", str(directory.parent), f"--test-dir={directory}",
                            "--test-file", str(directory / "SKILL.md"), *forwarded,
                        ])
            self.assertEqual(list(workspace.iterdir()), [])
            with redirect_stdout(output := StringIO()):
                self.assertEqual(agent_dlp.main(["--routes-files", str(pack), "config", "show", "--json"]), 0)
            self.assertEqual(json.loads(output.getvalue())["agents"], [
                {"name": "codex", "skill_args": templates}, {"name": "claude"}, {"name": "opencode"},
            ])

    def test_run_skill_errors_before_preparing_stack(self) -> None:
        routes = DEFAULT_ROUTES.merge((), (AgentSpec("codex", ("--test-file", "{skill_file}")),))
        with (tempfile.TemporaryDirectory() as folder,
              patch.object(agent_dlp, "load_runtime_config", return_value=replace(DEFAULT_CONFIG, routes=routes)),
              patch.object(agent_dlp, "_prepare_run_stack") as prepare):
            root = Path(folder)
            for directory in (root / "missing", root):
                with redirect_stderr(output := StringIO()):
                    self.assertEqual(agent_dlp.main(["run", "--with-skill", "--skill-dir", str(directory), "codex"]), 2)
                self.assertIn("regular, non-symlink SKILL.md", output.getvalue())
            with redirect_stderr(output := StringIO()):
                self.assertEqual(agent_dlp.main(["run", "--with-skill", "claude"]), 2)
            self.assertIn("Agent 'claude' has no skill_args configured", output.getvalue())
            prepare.assert_not_called()

    def test_run_skill_rejects_nonregular_manifest(self) -> None:
        routes = DEFAULT_ROUTES.merge((), (AgentSpec("codex", ("{skill_file}",)),))
        config = replace(DEFAULT_CONFIG, routes=routes)
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            (directory / "SKILL.md").mkdir()
            with self.assertRaisesRegex(ConfigError, "regular, non-symlink SKILL.md"):
                agent_dlp._resolve_skill_args("codex", config, with_skill=True, skill_dir=directory)

    def test_run_skill_rejects_symlink_manifest(self) -> None:
        routes = DEFAULT_ROUTES.merge((), (AgentSpec("codex", ("{skill_file}",)),))
        config = replace(DEFAULT_CONFIG, routes=routes)
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder)
            target = directory / "target.md"
            target.touch()
            try:
                (directory / "SKILL.md").symlink_to(target)
            except OSError:
                self.skipTest("Creating symlinks requires local OS permissions.")
            with self.assertRaisesRegex(ConfigError, "regular, non-symlink SKILL.md"):
                agent_dlp._resolve_skill_args("codex", config, with_skill=True, skill_dir=directory)

    def test_launch_requires_agent_policy_and_ready_stack(self) -> None:
        for error, status in ((PolicyError("Invalid policy"), 2), (RuntimeError("Stack unready"), 1)):
            with (self.subTest(status=status), redirect_stderr(StringIO()),
                  patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
                  patch.multiple(stack, stack_lock=nullcontext, ensure=Mock(side_effect=error)),
                  patch.object(agent_dlp.subprocess, "Popen") as launch):
                self.assertEqual(agent_dlp.main(["run", "codex"]), status)
                launch.assert_not_called()
        with redirect_stderr(StringIO()), patch.object(agent_dlp, "which", return_value=None), patch.object(stack, "ensure") as ensure:
            self.assertEqual(agent_dlp.main(["run", "codex"]), 127)
            ensure.assert_not_called()

    def test_missing_ca_bundle_and_interrupt(self) -> None:
        with (tempfile.TemporaryDirectory() as folder, redirect_stderr(StringIO()),
              patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
              patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
              patch.object(agent_dlp.subprocess, "Popen", side_effect=KeyboardInterrupt) as launch):
            args = ["--state-dir", folder, "run", "codex"]
            self.assertEqual(agent_dlp.main(args), 1)
            launch.assert_not_called()
            (Path(folder) / "ca-bundle.pem").touch()
            self.assertEqual(agent_dlp.main([*args, "--verbose"]), 130)
            self.assertEqual(launch.call_args.args[0], ["codex", "--verbose"])

    def test_compression_only_warns_before_launch_and_legacy_wrapper_rejects_it(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "ca-bundle.pem").touch()
            output = StringIO()
            args = ["--mode", "compression-only", "--state-dir", folder, "run", "codex"]
            with (redirect_stderr(output), patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
                  patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
                  patch.object(agent_dlp.subprocess, "Popen", return_value=Mock(wait=Mock(return_value=0))) as launch):
                self.assertEqual(agent_dlp.main(args), 0)
                self.assertEqual(agent_dlp.main([*args[:-1], "--legacy-wrapper", "codex"]), 2)
                launch.assert_called_once()
                cast(Mock, stack.ensure).assert_called_once()
            self.assertIn("DLP disabled (unprotected)", output.getvalue())
            self.assertIn("Legacy safe-* launchers require DLP", output.getvalue())
        config = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY)
        for action in ("ensure", "agent-env"):
            with self.subTest(action=action), patch.object(stack, "stack_lock") as lock:
                with self.assertRaisesRegex(ConfigError, "Legacy safe-.* require DLP"):
                    stack._legacy_action(argparse.Namespace(action=action, agent_env="text"), config)
                lock.assert_not_called()

    def test_legacy_wrapper_reports_stats_and_preserves_agent_exit(self) -> None:
        with (tempfile.TemporaryDirectory() as folder, redirect_stderr(StringIO()) as stderr,
              redirect_stdout(StringIO()) as stdout,
              patch.object(agent_dlp, "_agent_command", return_value=["claude"]),
              patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
              patch.object(stack_stats, "format_stats_snapshot", side_effect=["session stats", OSError()]) as stats,
              patch.object(agent_dlp.subprocess, "Popen", return_value=Mock(wait=Mock(return_value=27))) as launch):
            (Path(folder) / "ca-bundle.pem").touch()
            args = ["--state-dir", folder, "run", "--legacy-wrapper", "claude", "--", "--", "two words"]
            self.assertEqual(agent_dlp.main(args), 27)
            self.assertEqual(agent_dlp.main(args), 27)
            self.assertEqual(launch.call_args.args[0], ["claude", "--", "two words"])
            self.assertEqual(stats.call_count, 2)
            self.assertEqual(stdout.getvalue(), "")
            self.assertEqual(stderr.getvalue(), "\nsession stats\n")

    def test_windows_child_status_preserves_all_bits(self) -> None:
        with (tempfile.TemporaryDirectory() as folder, patch.object(agent_dlp.sys, "platform", "win32"),
              patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
              patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
              patch.object(agent_dlp.subprocess, "Popen", return_value=Mock(wait=Mock(return_value=0xC000013A)))):
            (Path(folder) / "ca-bundle.pem").touch()
            self.assertEqual(agent_dlp.main(["--state-dir", folder, "run", "codex"]), -1073741510)

    def test_opencode_uses_a_private_server(self) -> None:
        with (tempfile.TemporaryDirectory() as folder,
              patch.object(agent_dlp, "_agent_command", return_value=["opencode"]),
              patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
              patch.object(stack_stats, "format_stats_snapshot", return_value="session stats"),
              redirect_stderr(StringIO()),
              patch.object(agent_dlp.subprocess, "Popen", return_value=Mock(wait=Mock(return_value=23))) as launch):
            (Path(folder) / "ca-bundle.pem").touch()
            options = ["--state-dir", folder, "run"]
            forwarded = ["run", "--model", "openai/gpt-4o", "two words"]
            for wrapper_flags in ([], ["--legacy-wrapper"]):
                self.assertEqual(agent_dlp.main([*options, *wrapper_flags, "opencode", "--", *forwarded]), 23)
                self.assertEqual(launch.call_args.args[0], ["opencode", "--standalone", *forwarded])
                self.assertRegex(launch.call_args.kwargs["env"]["HTTPS_PROXY"], r"^http://dlp-[0-9a-f]{32}:")
            for option in ("--server", "--server=http://localhost:4096", "--standalone=false", "--no-standalone"):
                self.assertEqual(agent_dlp.main([*options, "opencode", "--", "run", option]), 2)
            self.assertEqual(launch.call_count, 2)

    def test_opencode_serve_as_an_option_value_still_uses_private_server(self) -> None:
        for flag in ("--prompt", "-p", "--session", "-s"):
            with self.subTest(flag=flag):
                args = [flag, "serve"]
                self.assertEqual(agent_dlp._opencode_args(args), ["--standalone", *args])

    def test_opencode_api_uses_the_correct_server_mode(self) -> None:
        with (tempfile.TemporaryDirectory() as folder,
              patch.object(agent_dlp, "_agent_command", return_value=["opencode"]),
              patch.multiple(stack, stack_lock=nullcontext, ensure=Mock(side_effect=lambda _: print("stack ready"))),
              patch.object(stack_stats, "format_stats_snapshot", return_value="session stats"),
              redirect_stdout(stdout := StringIO()), redirect_stderr(stderr := StringIO()),
              patch.object(agent_dlp.subprocess, "Popen", return_value=Mock(wait=Mock(return_value=0))) as launch):
            (Path(folder) / "ca-bundle.pem").touch()
            options = ["--state-dir", folder, "run"]
            api = ["api", "get", "/openapi.json"]
            for wrapper_flags in ([], ["--legacy-wrapper"]):
                command = [*options, *wrapper_flags, "opencode", "--"]
                self.assertEqual(agent_dlp.main([*command, *api]), 0)
                self.assertEqual(launch.call_args.args[0], ["opencode", "--standalone", *api])
                serve = ["--log-level", "warn", "serve", "--hostname", "127.0.0.1", "--port", "4096"]
                self.assertEqual(agent_dlp.main([*command, *serve]), 0)
                self.assertEqual(launch.call_args.args[0], ["opencode", *serve])
                self.assertRegex(launch.call_args.kwargs["env"]["HTTPS_PROXY"], r"^http://dlp-[0-9a-f]{32}:")
                self.assertEqual(agent_dlp.main([*command, *serve, "--service"]), 2)
            self.assertEqual(launch.call_count, 4)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("stack ready", stderr.getvalue())

    def test_windows_npm_shim_uses_direct_node_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            shim, node = root / "codex.cmd", root / "node.exe"
            target = root / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
            target.parent.mkdir(parents=True)
            target.touch()
            node.touch()
            shim.write_text('@ECHO off\nendLocal & "%_prog%" "%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js" %*\n',
                            encoding="utf-8")
            with patch.object(agent_dlp.sys, "platform", "win32"), patch.object(agent_dlp, "which", return_value=str(shim)):
                self.assertEqual(agent_dlp._agent_command("codex"), [str(node), str(target)])
                shim.write_text(
                    '@ECHO off\r\nSETLOCAL\r\n@node "%~dp0\\node_modules\\@openai\\codex\\bin\\codex.js" %*\r\nENDLOCAL\r\nEXIT /b %errorlevel%\r\n',
                    encoding="utf-8",
                )
                self.assertEqual(agent_dlp._agent_command("codex"), [str(node), str(target)])
                shim.write_text(
                    '"%_prog%" %NODE_OPTIONS% "%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js" %*\r\nEXIT /b %errorlevel%\r\n',
                    encoding="utf-8",
                )
                self.assertEqual(agent_dlp._agent_command("codex"), [str(node), str(target)])
                shim.write_text('"%_prog%" "%dp0%\\node_modules\\..\\outside.js" %*\n', encoding="utf-8")
                with self.assertRaises(agent_dlp.AgentUnavailable):
                    agent_dlp._agent_command("codex")
                shim.write_text("@echo arbitrary batch command", encoding="utf-8")
                with self.assertRaises(agent_dlp.AgentUnavailable):
                    agent_dlp._agent_command("codex")

    def test_windows_opencode_npm_shim_uses_native_binary(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            shim = root / "opencode.cmd"
            target = root / "node_modules" / "@opencode" / "cli" / "bin" / "opencode.exe"
            target.parent.mkdir(parents=True)
            shim.write_text('"%dp0%\\node_modules\\@opencode\\cli\\bin\\opencode.exe"   %*\n', encoding="utf-8")
            with patch.object(agent_dlp.sys, "platform", "win32"), patch.object(agent_dlp, "which", return_value=str(shim)):
                with self.assertRaises(agent_dlp.AgentUnavailable):
                    agent_dlp._agent_command("opencode")
                target.touch()
                self.assertEqual(agent_dlp._agent_command("opencode"), [str(target)])
                shim.write_text('"%dp0%\\node_modules\\other\\opencode.exe" %*\n', encoding="utf-8")
                with self.assertRaises(agent_dlp.AgentUnavailable):
                    agent_dlp._agent_command("opencode")

    def test_installed_bash_launchers_preserve_exit_and_arguments(self) -> None:
        bash = which("bash")
        if bash is None:
            self.skipTest("Bash is unavailable")
        with tempfile.TemporaryDirectory(prefix="dlp cli ") as folder:
            root = Path(folder).resolve()
            self._copy_installer(root)
            python = root / ".venvs/runtime/bin/python"
            python.parent.mkdir(parents=True)
            python.write_bytes(b'#!/usr/bin/env bash\nprintf "%s\\n" "$@"\nif [[ "$4" == run ]]; then exit 27; fi\n')
            python.chmod(0o755)
            self._check_bash_launcher(bash, root, ["install-wrappers.sh", "--bin-dir", "wrapper bin", "--no-path-update"], 0)
            version = self._check_bash_launcher(bash, root, ["wrapper bin/agent-dlp", "--version"], 0)
            self.assertEqual(version, ["-P", "-m", "agent_dlp", "--version"])
            args = ["--", "two words", "zażółć", ""]
            for agent in ("codex", "claude", "opencode"):
                with self.subTest(agent=agent):
                    lines = self._check_bash_launcher(bash, root, [f"wrapper bin/safe-{agent}", *args], 27)
                    self.assertEqual(lines, ["-P", "-m", "agent_dlp", "run", "--legacy-wrapper", agent, "--", *args])
                    cmd = root / "wrapper bin" / f"safe-{agent}.cmd"
                    if cmd.is_file():
                        self.assertIn(f'-P -m agent_dlp run --legacy-wrapper {agent} -- %*', cmd.read_text())

    def test_launchers_ignore_planted_cwd_module_and_upgrade_legacy_cmd(self) -> None:
        bash = which("bash")
        if bash is None:
            self.skipTest("Bash is unavailable")
        with tempfile.TemporaryDirectory(prefix="dlp safe-p ") as folder:
            untrusted = Path(folder).resolve() / "untrusted"
            untrusted.mkdir()
            (untrusted / "tomllib.py").write_text("raise SystemExit(99)\n", encoding="utf-8")
            lines = self._check_bash_launcher(bash, untrusted, [str(ROOT / "agent-dlp.sh"), "--version"], 0)
            self.assertTrue(lines)
            self.assertRegex(lines[0], r"^agent-dlp \d+\.\d+\.\d+")
            # Verify scripts/installation.py recognizes and upgrades legacy pre-(-P) .cmd wrappers.
            bin_dir = Path(folder).resolve() / "bin"
            bin_dir.mkdir()
            current_cmd = b'@echo off\r\n"C:\\rt\\python.exe" -P -m agent_dlp %*\r\n'
            legacy_cmd = b'@echo off\r\n"C:\\rt\\python.exe" -m agent_dlp %*\r\n'
            cmd_path = bin_dir / "agent-dlp.cmd"
            cmd_path.write_bytes(legacy_cmd)
            self.assertTrue(installation.matches(cmd_path, current_cmd))
            installation.install(bin_dir, {cmd_path: current_cmd})
            self.assertEqual(cmd_path.read_bytes(), current_cmd)

    def test_audit_006_ctrl_c_waits_for_graceful_child_and_merges_corp_env(self) -> None:
        # Finding 11: _wait_for_agent does not kill child on KeyboardInterrupt; lets it finish and returns status.
        calls = [0]

        def slow_wait() -> int:
            calls[0] += 1
            if calls[0] == 1:
                raise KeyboardInterrupt
            return 17

        fake_proc = Mock(wait=Mock(side_effect=slow_wait), poll=Mock(return_value=None))
        self.assertEqual(agent_dlp._wait_for_agent(fake_proc), 17)
        fake_proc.kill.assert_not_called()
        self.assertEqual(calls[0], 2)

        # Finding 12: _agent_environment merges NO_PROXY and valid user PEM CAs, rejecting private keys.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            base_bundle = root / "ca-bundle.pem"
            base_bundle.write_text("-----BEGIN CERTIFICATE-----\nBASE\n-----END CERTIFICATE-----\n", encoding="utf-8")
            corp_ca = root / "corp-ca.pem"
            corp_ca.write_text("-----BEGIN CERTIFICATE-----\nCORP\n-----END CERTIFICATE-----\n", encoding="utf-8")
            bad_key = root / "priv.pem"
            bad_key.write_text("-----BEGIN " + "PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n", encoding="utf-8")
            cfg = replace(DEFAULT_CONFIG, state_dir=root)
            with patch.dict(
                os.environ,
                {"NO_PROXY": "git.corp, localhost, .internal.corp", "SSL_CERT_FILE": str(corp_ca), "CURL_CA_BUNDLE": str(bad_key)},
                clear=False,
            ), redirect_stderr(StringIO()):
                env = agent_dlp._agent_environment(cfg)
            self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,git.corp,.internal.corp")
            merged_path = Path(env["SSL_CERT_FILE"])
            self.assertEqual(env["REQUESTS_CA_BUNDLE"], str(merged_path))
            self.assertEqual(env["NODE_EXTRA_CA_CERTS"], str(merged_path))
            merged_text = merged_path.read_text(encoding="utf-8")
            self.assertIn("BASE", merged_text)
            self.assertIn("CORP", merged_text)
            self.assertNotIn("PRIVATE KEY", merged_text)

    def _copy_installer(self, root: Path) -> None:
        (root / "scripts").mkdir(parents=True)
        for name in ("install-wrappers.sh", "agent-dlp.sh", "stats.sh", "stop-stack.sh", "scripts/installation.py"):
            copyfile(ROOT / name, root / name)

    def test_wrapper_ownership_and_repeated_removal(self) -> None:
        bash = which("bash")
        if bash is None:
            self.skipTest("Bash is unavailable")
        with tempfile.TemporaryDirectory(prefix="dlp ownership ") as folder:
            root = Path(folder).resolve()
            other = root / "second"
            self._copy_installer(root)
            self._copy_installer(other)
            shared = root / "shared bin"
            command = ["install-wrappers.sh", "--bin-dir", str(shared), "--no-path-update"]
            remove = [*command, "--remove-wrappers"]
            self._check_bash_launcher(bash, root, command, 0)
            foreign = shared / "unrelated"
            foreign.write_bytes(b"keep")
            target = shared / "safe-ai-stop"
            original = target.read_bytes()
            preview = self._check_bash_launcher(bash, root, [*command, "--preview-removal"], 0)
            self.assertTrue(any("Would remove" in line for line in preview))
            self._check_bash_launcher(bash, other, remove, 1)
            self._check_bash_launcher(bash, other, command, 1)
            self.assertEqual(target.read_bytes(), original)
            target.write_bytes(b"modified")
            self._check_bash_launcher(bash, root, remove, 1)
            self.assertEqual(target.read_bytes(), b"modified")
            self.assertTrue((shared / "agent-dlp").is_file())
            target.rename(root / "saved")
            (root / "logs").mkdir()
            registry = root / "logs/processes.json"
            registry.write_bytes(b"{}")
            self._check_bash_launcher(bash, root, remove, 1)
            registry.rename(root / "saved-registry")
            self._check_bash_launcher(bash, root, remove, 0)
            self._check_bash_launcher(bash, root, remove, 0)
            self.assertEqual(list(shared.iterdir()), [foreign])
            self.assertEqual(foreign.read_bytes(), b"keep")

    def test_environment_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.object(installation, "ROOT", Path(folder).resolve()):
            env = installation.ROOT / ".venvs/runtime"
            env.mkdir(parents=True)
            config = env / "pyvenv.cfg"
            config.write_bytes(b"version = 3.12")
            with self.assertRaisesRegex(ValueError, "No installer"):
                installation.review_environments()
            installation.record("runtime")
            with patch("builtins.print"):
                installation.review_environments()
            config.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "Modified"):
                installation.review_environments()
            self.assertEqual(config.read_bytes(), b"changed")

    def test_wrapper_path_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            with self.assertRaises(ValueError):
                installation.check_directory(root / ".." / "bin")
            source = root / "original"
            source.write_bytes(b"fixture")
            alias = root / "agent-dlp"
            alias.hardlink_to(source)
            with self.assertRaises(ValueError):
                installation.matches(alias, b"fixture")
            link = root / "linked"
            try:
                link.symlink_to(root, target_is_directory=True)
            except OSError:
                self.skipTest("Directory symlinks unavailable")
            with self.assertRaises(ValueError):
                installation.check_directory(link / "bin")

    def _check_bash_launcher(
        self, bash: str, root: Path, command: list[str], status: int,
    ) -> list[str]:
        env = {**os.environ, "AGENT_DLP_INSTALL_PYTHON": Path(sys.executable).as_posix()}
        result = run([bash, *command], cwd=root, env=env, check=False, capture_output=True, encoding="utf-8")  # noqa: S603
        self.assertEqual(result.returncode, status, result.stderr)
        return result.stdout.splitlines()

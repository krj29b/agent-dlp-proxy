import argparse
import asyncio
import base64
from collections import Counter, deque
from collections.abc import Callable, Sequence
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import chdir, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import date, timedelta
import errno
import gzip
from io import BytesIO, StringIO
from itertools import groupby
import json
import os
from pathlib import Path
import re
from runpy import run_path
from shutil import copyfile, which
import stat
from subprocess import Popen, run
import sys
import tempfile
from threading import BoundedSemaphore, Event
import time
from types import SimpleNamespace
from typing import Any, cast
import unittest
from unittest.mock import Mock, patch
import zlib

from backports import zstd as zstd_codec
from mitmproxy import connection, ctx, exceptions, options
from mitmproxy.http import HTTPFlow, Request, Response
from mitmproxy.proxy import commands, events
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.layers import http as proxy_http
from mitmproxy.proxy.layers.http._events import RequestData, RequestEndOfMessage, RequestHeaders
from mitmproxy.proxy.layers.http._hooks import HttpErrorHook, HttpRequestHook
import psutil
from ruamel.yaml import YAML

from agent_dlp import cli as agent_dlp
from agent_dlp import config as runtime_config
from agent_dlp import diagnostics
from agent_dlp.config import (
    DEFAULT_CONFIG, ENV_KEYS, SNAPSHOT_ENV, ConfigError, Mode, RoutePolicy, VaultScope, child_runtime_config,
    load_runtime_config,
)
from agent_dlp.dlp import encoded as encoded_module
from agent_dlp.dlp import engine as engine_module
from agent_dlp.dlp import local as local_dlp
from agent_dlp.dlp import policy as policy_module
from agent_dlp.dlp import sse as sse_module
from agent_dlp.dlp.encoded import (
    EncodedScanBudget,
    MAX_DECODED_BYTES_PER_REQUEST,
    MAX_ENCODED_CANDIDATE_BYTES,
    MAX_POLICY_VARIANT_TERMS,
    MAX_RAW_CANDIDATES_PER_REQUEST,
    MAX_RESCANNED_RUNS_PER_REQUEST,
)
from agent_dlp.dlp.engine import (
    BudgetExceeded, DEFAULT_SCOPE, IncompleteEvaluation, MAX_MAPPINGS, MAX_SESSION_MAPPINGS,
    MediaBlocked, PolicyBlocked, RequestScanTelemetry, SensitiveJsonField, SessionVault, walk,
)
from agent_dlp.dlp.local import (
    MAX_INPUT_BYTES, MAX_REPORTED_FINDINGS, UnsupportedInputError, read_bounded_file, read_bounded_stdin,
    sanitize_text_input, scan_text_input,
)
from agent_dlp.dlp.policy import (
    DATA_URI_IMAGE_RE, MAX_POLICY_BYTES, MAX_VALIDATION_ERRORS as MAX_POLICY_ERRORS, POLICY_FINGERPRINT_ENV, Policy, PolicyError,
    ProseNerConfig, load_policy,
)
from agent_dlp.dlp.provenance import DETECTOR_SET_VERSION, detector_provenance, detector_set_digest
from agent_dlp.dlp.prose import extract_prose_segments
from agent_dlp.dlp.secrets import _scan_structured, scan_secrets
from agent_dlp.dlp.sse import split_safe_and_hold
from agent_dlp.dlp.types import PRIO_BLOCK, PRIO_LITERAL, PRIO_PII, PRIO_POLICY, PRIO_PROSE, PRIO_SECRET, Span, apply_spans, is_allowed, resolve_spans
from agent_dlp.proxy import addon as dlp_headroom_addon
from agent_dlp.proxy import (
    events as proxy_events,
    request_handler as proxy_request_handler,
    resource_budget as proxy_resource_budget,
    response_handler as proxy_response_handler,
    telemetry as proxy_telemetry,
    transport as proxy_transport,
)
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.events import RequestOutcome
from agent_dlp.proxy.request_handler import classify_request, sanitize_request, scan_uncommitted as _scan_uncommitted
from agent_dlp.proxy.telemetry import (
    DLPStats,
    MAX_ENDPOINT_ENTRIES,
    MAX_EVENT_TOKENS,
    MAX_RECENT_EVENTS,
    count_redactions,
)
from agent_dlp.proxy.transport import route
from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.sse import MAX_BODY, SSE, restore_json
from agent_dlp.proxy.routes import (
    DEFAULT_ROUTES,
    AgentSpec,
    MAX_MATCH_PATH_LEN,
    AmbiguousRouteError,
    RouteError,
    RoutePathTooLongError,
    RouteRegistry,
    RouteSpec,
    load_route_registry,
)
from agent_dlp.proxy.session import (
    clear_sessions, create_session, delete_session, session_exists, sessions_dir, verify_proxy_authorization,
)
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from agent_dlp.stack import fs as stack_fs
from agent_dlp.stack import health as stack_health
from agent_dlp.stack import hook_state as stack_hook_state
from agent_dlp.stack import manager as stack
from agent_dlp.stack import runner as service_runner
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack import stats_render as stack_stats_render
from agent_dlp.stack.state import Phase, StackState, StateError, read_state, write_state
from agent_dlp.stack.stats import format_dlp_stats, format_headroom_stats
from benchmarks import accuracy, conformance, eval_report, leak_corpus
from tests.test_codex_completions import CodexCompletionTests
from tests.test_session_analysis import SessionAnalysisTests
from benchmarks.corpus import build_corpus, corpus_manifest
from benchmarks.coding_fidelity import parse_tool, run_task, summarize
from benchmarks.coding_tasks import TASKS, grade, respond
import benchmarks.runner as benchmark_runner
from benchmarks.token_cache import Session, loopback_session
from benchmarks.token_metrics import Usage, prompt_units, read_usage, reduction, shared_prefix
from benchmarks.protocol_fixtures import TRANSCRIPTS, encode_stream, stream_contract
from benchmarks.regression import assess_timing, run_smoke, smoke_result
from scripts import installation, quality_gate, repo_map, select_tests


ROOT = Path(__file__).resolve().parents[1]


class SkillPackageTests(unittest.TestCase):
    def test_manifest_and_invocation_policy(self) -> None:
        skill = ROOT / "skills" / "agent-dlp"
        document = (skill / "SKILL.md").read_text(encoding="utf-8")
        opening, frontmatter, body = document.split("---\n", 2)
        self.assertEqual(opening, "")
        self.assertLess(len(document.splitlines()), 150)
        yaml = YAML(typ="safe")
        manifest = yaml.load(frontmatter)
        self.assertEqual(manifest["name"], skill.name)
        self.assertIs(manifest["disable-model-invocation"], True)
        self.assertIn("Manual-only", manifest["description"])
        self.assertIn("explicitly", manifest["description"])
        policy = yaml.load((skill / "agents" / "openai.yaml").read_text(encoding="utf-8"))
        self.assertIs(policy["policy"]["allow_implicit_invocation"], False)
        links = [target for target, _ in quality_gate.MD_LINK_RE.findall(body)]
        self.assertCountEqual(links, ["references/scanner-contract.md", "references/safe-workflows.md"])
        for link in links:
            self.assertTrue((skill / link).is_file())

    def test_skill_is_outside_workspace_discovery(self) -> None:
        skill = (ROOT / "skills" / "agent-dlp").resolve()
        for directory in (".agents/skills", ".claude/skills", ".gemini/antigravity/skills"):
            discovery_root = ROOT / directory
            self.assertFalse(skill.is_relative_to(discovery_root.resolve()))
            self.assertFalse((discovery_root / skill.name).exists())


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
            self.assertEqual(list(sessions_dir(root).glob("*.json")), [])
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
                  patch.object(agent_dlp.subprocess, "run", return_value=Mock(returncode=23)) as launch):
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
                  patch.object(agent_dlp.subprocess, "run") as launch):
                self.assertEqual(agent_dlp.main(["run", "codex"]), status)
                launch.assert_not_called()
        with redirect_stderr(StringIO()), patch.object(agent_dlp, "which", return_value=None), patch.object(stack, "ensure") as ensure:
            self.assertEqual(agent_dlp.main(["run", "codex"]), 127)
            ensure.assert_not_called()

    def test_missing_ca_bundle_and_interrupt(self) -> None:
        with (tempfile.TemporaryDirectory() as folder, redirect_stderr(StringIO()),
              patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
              patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
              patch.object(agent_dlp.subprocess, "run", side_effect=KeyboardInterrupt) as launch):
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
                  patch.object(agent_dlp.subprocess, "run", return_value=Mock(returncode=0)) as launch):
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
              patch.object(agent_dlp.subprocess, "run", return_value=Mock(returncode=27)) as launch):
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
              patch.object(agent_dlp.subprocess, "run", return_value=Mock(returncode=0xC000013A))):
            (Path(folder) / "ca-bundle.pem").touch()
            self.assertEqual(agent_dlp.main(["--state-dir", folder, "run", "codex"]), -1073741510)

    def test_opencode_uses_a_private_server(self) -> None:
        with (tempfile.TemporaryDirectory() as folder,
              patch.object(agent_dlp, "_agent_command", return_value=["opencode"]),
              patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
              patch.object(stack_stats, "format_stats_snapshot", return_value="session stats"),
              redirect_stderr(StringIO()),
              patch.object(agent_dlp.subprocess, "run", return_value=Mock(returncode=23)) as launch):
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
              patch.object(agent_dlp.subprocess, "run", return_value=Mock(returncode=0)) as launch):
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
            python.write_bytes(b'#!/usr/bin/env bash\nprintf "%s\\n" "$@"\nif [[ "$3" == run ]]; then exit 27; fi\n')
            python.chmod(0o755)
            self._check_bash_launcher(bash, root, ["install-wrappers.sh", "--bin-dir", "wrapper bin", "--no-path-update"], 0)
            version = self._check_bash_launcher(bash, root, ["wrapper bin/agent-dlp", "--version"], 0)
            self.assertEqual(version, ["-m", "agent_dlp", "--version"])
            args = ["--", "two words", "zażółć", ""]
            for agent in ("codex", "claude", "opencode"):
                with self.subTest(agent=agent):
                    lines = self._check_bash_launcher(bash, root, [f"wrapper bin/safe-{agent}", *args], 27)
                    self.assertEqual(lines, ["-m", "agent_dlp", "run", "--legacy-wrapper", agent, "--", *args])
                    cmd = root / "wrapper bin" / f"safe-{agent}.cmd"
                    if cmd.is_file():
                        self.assertIn(f'-m agent_dlp run --legacy-wrapper {agent} -- %*', cmd.read_text())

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


class LocalScannerTests(unittest.TestCase):
    SECRET = "sk-ant-" + "fixture" * 5
    EMAIL = "fixture-contact" + "@" + "company-canary.pl"
    LITERAL = "[REDACTED_EMAIL_00001]"

    def _invoke(self, *args: str, data: bytes = b"") -> tuple[int, str, str]:
        with (
            patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO(data))),
            redirect_stdout(out := StringIO()), redirect_stderr(err := StringIO()),
        ):
            status = agent_dlp.main(args)
        return status, out.getvalue(), err.getvalue()

    def test_batch_reports_every_input_without_paths_or_values(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            clean, sensitive, invalid = root / "clean", root / self.SECRET, root / "invalid"
            clean.write_bytes(b"ordinary code")
            sensitive.write_text(f"first line\n{self.EMAIL}\n{self.SECRET}", encoding="utf-8")
            invalid.write_bytes(b"\xff")
            paths = [str(p) for p in (clean, root / "missing", sensitive, invalid, clean)]
            status, out, err = self._invoke("scan", "--json", *paths)
            human_status, human, diagnostic = self._invoke("scan", *paths)
            single = json.loads(self._invoke("scan", str(sensitive), "--json")[1])
        self.assertEqual((status, err, human_status), (3, "", 3))
        for value in (root.name, self.EMAIL, self.SECRET):
            self.assertNotIn(value, out + human + diagnostic)
        batch = json.loads(out)
        self.assertEqual((batch["schema_version"], batch["status"], batch["decision"]), (2, "error", "indeterminate"))
        self.assertEqual(batch["summary"], {"inputs_scanned": 3, "inputs_failed": 2, "findings": 2, "truncated": False})
        items = batch["inputs"]
        self.assertEqual([item["input_id"] for item in items], [f"input-{i}" for i in range(1, 6)])
        self.assertEqual([item["summary"]["findings"] for item in items], [0, 0, 2, 0, 0])
        self.assertEqual([items[i]["errors"][0]["code"] for i in (1, 3)], ["unreadable_input", "invalid_utf8"])
        self.assertEqual(items[1]["errors"][0]["input_id"], "input-2")
        self.assertEqual([(f["input_id"], f["line"]) for f in items[2]["findings"]], [("input-3", 2), ("input-3", 3)])
        self.assertEqual(items[2]["detector"], single["detector"])
        self.assertEqual(single["schema_version"], 1)
        self.assertNotIn("input_id", single)
        self.assertIn("input-3: Redact", human)
        self.assertIn("input-4: invalid_utf8", diagnostic)
        self.assertIn("Batch: indeterminate. 3 scanned, 2 failed, 2 finding(s).", human)

    def test_batch_decision_and_per_file_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture"
            path.write_bytes(b"clean")
            args = ("scan", str(path), str(path), "--json")
            status, out, _ = self._invoke(*args)
            self.assertEqual((status, json.loads(out)["decision"]), (0, "allow"))
            path.write_text(f"{self.EMAIL}\n{self.EMAIL}", encoding="utf-8")
            with patch.object(local_dlp, "MAX_REPORTED_FINDINGS", 1):
                status, out, err = self._invoke(*args)
        batch = json.loads(out)
        self.assertEqual((status, err, batch["status"], batch["decision"]), (1, "", "completed", "redact"))
        self.assertEqual(batch["summary"], {"inputs_scanned": 2, "inputs_failed": 0, "findings": 4, "truncated": True})
        self.assertEqual([len(item["findings"]) for item in batch["inputs"]], [1, 1])

    def test_batch_execution_errors_take_precedence_and_continue(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture"
            path.write_bytes(b"fixture")
            missing = str(path.with_name(self.SECRET))
            failures = [IncompleteEvaluation(self.SECRET), RuntimeError(self.SECRET), ()]
            with patch.object(Scanner, "detect_text", side_effect=failures):
                status, out, err = self._invoke("scan", "--json", missing, *([str(path)] * 3), missing)
        self.assertEqual((status, err), (2, ""))
        self.assertNotIn(self.SECRET, out)
        batch = json.loads(out)
        self.assertEqual(batch["decision"], "indeterminate")
        self.assertEqual(batch["summary"]["inputs_failed"], 4)
        self.assertEqual(batch["inputs"][3]["decision"], "allow")
        self.assertEqual([e["code"] for item in batch["inputs"] for e in item["errors"]], [
            "unreadable_input", "incomplete_evaluation", "internal_error", "unreadable_input",
        ])

    def test_batch_streams_and_releases_reports_before_reading_ahead(self) -> None:
        import weakref

        previous: weakref.ReferenceType[local_dlp.ScanReport] | None = None
        emitted = 0

        def emit(report: local_dlp.ScanReport, *, json_output: bool, batch_id: str) -> None:
            nonlocal previous, emitted
            self.assertTrue(json_output)
            self.assertIsNone(previous() if previous else None)
            previous = weakref.ref(report)
            emitted += 1
            self.assertEqual(batch_id, f"input-{emitted}")

        def read(path: Path) -> str:
            self.assertEqual(path.name, str(emitted))
            return "clean"

        with patch.object(agent_dlp, "_emit_scan", emit), patch.object(agent_dlp, "read_bounded_file", read):
            status, _, _ = self._invoke("scan", "--json", *map(str, range(64)))
        self.assertEqual((status, emitted), (0, 64))

    def test_detector_inventory_commands(self) -> None:
        self.assertIn("digit_pair", self._invoke("detectors", "list")[1])
        self.assertIn("rules_digest", self._invoke("detectors", "provenance")[1])
        with patch("agent_dlp.detectors.load_policy") as loader:
            baseline = json.loads(self._invoke("detectors", "provenance", "--json")[1])
            loader.assert_not_called()
            self.assertNotIn("policy_fingerprint", baseline)
            policy = Policy(internal_domains=("private.invalid",))
            loader.return_value = policy
            output = self._invoke("detectors", "provenance", "--json", "--include-policy")[1]
            self.assertEqual(json.loads(output)["policy_fingerprint"], policy.fingerprint())
            self.assertNotIn("private.invalid", output)
        with tempfile.TemporaryDirectory() as folder:
            previous = Path(folder) / "previous.json"
            current = Path(folder) / "current.json"
            previous.write_text(json.dumps(baseline), encoding="utf-8")
            current.write_text(output, encoding="utf-8")
            command = ("detectors", "compare", str(previous), str(current), "--json")
            self.assertFalse(any(json.loads(self._invoke(*command)[1]).values()))
            baseline["groups"][0]["rules_digest"] = "0" * 64
            baseline["groups"].reverse()
            current.write_text(json.dumps(baseline), encoding="utf-8")
            diff = json.loads(self._invoke(*command)[1])
            self.assertEqual(diff["rules_modified"], ["pem"])
            self.assertTrue(diff["order_changed"])
            self.assertTrue(diff["rules_changed"])
            self.assertTrue(diff["implementation_changed"])
            current.write_text("invalid private fixture", encoding="utf-8")
            code, out, err = self._invoke(*command)
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn("private", err)
            self.assertNotIn(folder, err)

    def test_detector_parity_overlap_and_literal_protection(self) -> None:
        scanner = Scanner(Policy(deny_terms=(("PROJECT", "Project Canary"), ("DUPLICATE", self.SECRET))))
        text = f"żółć\r\n{self.SECRET}\n{self.EMAIL} Project Canary\r\n{self.LITERAL}"
        detected = scanner.detect_text(text)
        self.assertEqual(scanner.cache_metrics().entries, 0)
        self.assertEqual(len(scanner.vault), 0)
        self.assertEqual(scanner._detect(text), list(scanner.detect_text(text, include_literals=True)))
        self.assertEqual(scanner._detect(text)[-1].kind, "LITERAL")
        masked, mapping = scanner.sanitize({"text": text})
        proxy_categories = [token.removeprefix("[REDACTED_").rsplit("_", 1)[0] for token in mapping]
        self.assertEqual([span.kind for span in detected], proxy_categories[:-1])
        self.assertNotIn("DUPLICATE", proxy_categories)
        self.assertEqual(restore_json(masked, mapping), {"text": text})
        report = scan_text_input(scanner, text)
        self.assertEqual([finding.line for finding in report.findings], [2, 3, 3])
        self.assertEqual([finding.category for finding in report.findings], proxy_categories[:-1])
        result = sanitize_text_input(scanner, text)
        self.assertEqual(result.report, report)
        self.assertEqual(
            result.output,
            f"żółć\r\n[REDACTED:{proxy_categories[0]}]\n"
            f"[REDACTED:{proxy_categories[1]}] [REDACTED:PROJECT]\r\n{self.LITERAL}",
        )

    def test_allow_and_literal_only_inputs(self) -> None:
        for text in ("", " \r\n\t", "żółć", self.LITERAL):
            with self.subTest(text=text):
                result = sanitize_text_input(Scanner(Policy()), text)
                self.assertEqual(result.output, text)
                self.assertEqual(result.report.decision, "allow")
                self.assertEqual(result.report.findings, ())

    def test_partial_policy_email_overlap_and_contained_literal(self) -> None:
        policy = Policy(deny_terms=(("PROJECT", "Canary fixture-contact"), ("TAG", f"tag {self.LITERAL}!")))
        scanner = Scanner(policy)
        text = f"🔒 Canary {self.EMAIL} / tag {self.LITERAL}!."
        spans = scanner.detect_text(text, include_literals=True)
        self.assertEqual([(span.kind, text[span.start:span.end]) for span in spans], [
            ("PROJECT", "Canary fixture-contact"), ("EMAIL_ADDRESS", "@company-canary.pl"),
            ("TAG", "tag "), ("LITERAL", self.LITERAL), ("TAG", "!"),
        ])
        masked, mapping = scanner.sanitize({"text": text})
        self.assertEqual(restore_json(masked, mapping), {"text": text})

    def test_finding_cap_does_not_limit_redaction(self) -> None:
        count = MAX_REPORTED_FINDINGS + 1
        scanner = Scanner(Policy(deny_terms=(("PROJECT", "Canary term"),)))
        text = "Canary term\n" * count
        result = sanitize_text_input(scanner, text)
        report = result.report
        self.assertEqual(report.summary.findings, count)
        self.assertTrue(report.summary.truncated)
        self.assertEqual(len(report.findings), MAX_REPORTED_FINDINGS)
        self.assertEqual(report.findings[-1].line, MAX_REPORTED_FINDINGS)
        self.assertIn(f"first {MAX_REPORTED_FINDINGS}", local_dlp.format_scan_report(report))
        self.assertEqual(result.output, "[REDACTED:PROJECT]\n" * count)

    def test_cli_metadata_and_canary_leakage(self) -> None:
        data = (f"\ufeffżółć\r\n{self.SECRET}\n{self.EMAIL}").encode()
        status, out, err = self._invoke("scan", "--stdin", "--json", data=data)
        self.assertEqual((status, err), (1, ""))
        report = json.loads(out)
        self.assertEqual(out, json.dumps(report, sort_keys=True) + "\n")
        self.assertEqual((report["schema_version"], report["status"], report["decision"]), (1, "completed", "redact"))
        self.assertEqual(report["summary"], {"inputs_scanned": 1, "inputs_failed": 0, "findings": 2, "truncated": False})
        self.assertEqual([(item["input_id"], item["line"], item["action"]) for item in report["findings"]],
                         [("input-1", 2, "redact"), ("input-1", 3, "redact")])
        human = self._invoke("scan", "--stdin", data=data)
        self.assertIn(f"2: {report['findings'][0]['category']} (redact)", human[1])
        clean = self._invoke("sanitize", "--stdin", data=data)
        self.assertEqual((clean[0], clean[2]), (0, ""))
        self.assertTrue(clean[1].startswith("żółć\r\n[REDACTED:"))
        for canary in (self.SECRET, self.EMAIL):
            self.assertNotIn(canary, out + err + human[1] + human[2] + clean[1] + clean[2])
        self.assertEqual(self._invoke("scan", "--stdin"), (0, "Allow. 0 finding(s).\n", ""))

    def _assert_input_error(self, code: str, *args: str, data: bytes = b"") -> None:
        status, out, err = self._invoke("scan", "--json", *args, data=data)
        self.assertEqual((status, err), (3, ""))
        report = json.loads(out)
        self.assertEqual((report["status"], report["decision"], report["findings"]), ("error", "indeterminate", []))
        self.assertEqual(report["summary"], {"inputs_scanned": 0, "inputs_failed": 1, "findings": 0, "truncated": False})
        self.assertEqual(report["errors"][0]["code"], code)
        status, out, err = self._invoke("sanitize", *args, data=data)
        self.assertEqual((status, out), (3, ""))
        self.assertTrue(err)
        self.assertNotIn(self.SECRET, json.dumps(report) + err)

    def test_rejects_bad_encoding_and_oversize_stdin_and_files(self) -> None:
        self.assertEqual(read_bounded_stdin(BytesIO(b"a" * MAX_INPUT_BYTES)), "a" * MAX_INPUT_BYTES)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / self.SECRET
            for code, data in (
                ("invalid_utf8", b"fixture\xff"),
                ("unsupported_file_type", b"fixture\0"),
                ("input_too_large", b"a" * (MAX_INPUT_BYTES + 1)),
            ):
                with self.subTest(code=code):
                    self._assert_input_error(code, "--stdin", data=data)
                    path.write_bytes(data)
                    self._assert_input_error(code, str(path))

    def test_rejects_special_missing_and_unreadable_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / self.SECRET
            self._assert_input_error("unsupported_file_type", str(root))
            self._assert_input_error("unreadable_input", str(path))
            path.write_bytes(b"fixture")
            with patch.object(os, "open", side_effect=PermissionError(errno.EACCES, self.SECRET)):
                self._assert_input_error("unreadable_input", str(path))
            with patch.object(os, "open", side_effect=OSError(errno.ELOOP, self.SECRET)):
                self._assert_input_error("symlink_rejected", str(path))
            self.assertEqual(self._invoke("scan", str(path)), (0, "Allow. 0 finding(s).\n", ""))
            if sys.platform != "win32":
                fifo = root / "pipe"
                os.mkfifo(fifo)
                self._assert_input_error("unsupported_file_type", str(fifo))

    def test_rejects_link_to_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "source"
            source.write_bytes(b"fixture")
            link = root / "link"
            try:
                link.symlink_to(source)
            except OSError:
                self.skipTest("Creating symlinks requires local OS permissions.")
            self._assert_input_error("symlink_rejected", str(link))
            status, out, _ = self._invoke("scan", "--json", str(link), str(source))
            items = json.loads(out)["inputs"]
            self.assertEqual((status, items[0]["errors"][0]["code"], items[1]["decision"]), (3, "symlink_rejected", "allow"))

    def test_read_failures_use_fixed_diagnostics(self) -> None:
        broken = Mock(spec=BytesIO)
        broken.read.side_effect = OSError(self.SECRET)
        with self.assertRaises(UnsupportedInputError) as exc:
            read_bounded_stdin(broken)
        self.assertEqual(exc.exception.code, "unreadable_input")
        self.assertNotIn(self.SECRET, str(exc.exception))
        with self.assertRaises(UnsupportedInputError):
            read_bounded_file(Path("\0"))

    def test_policy_file_and_config_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy = root / "policy.toml"
            override = root / "override.toml"
            config = root / "runtime.toml"
            policy.write_text("mask_private_ips = false\n[deny_terms]\nPROJECT = ['Project Canary']", encoding="utf-8")
            override.write_text("mask_local_usernames = false", encoding="utf-8")
            config.write_text(
                f'mode = "unused"\n[paths]\ndlp_policy_file = {json.dumps(str(policy))}\nroutes_files = ["absent.toml"]',
                encoding="utf-8",
            )
            private_ip = "10." + "22.33.44"
            data = f"{private_ip}\nProject Canary".encode()
            options = ("--config-file", str(config))
            command = ("sanitize", "--stdin")
            self.assertEqual(self._invoke(*options, *command, data=data), (0, f"{private_ip}\n[REDACTED:PROJECT]", ""))
            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(override)}):
                status, out, err = self._invoke(*options, *command, data=data)
                self.assertEqual((status, err), (0, ""))
                self.assertNotIn(private_ip, out)
                self.assertIn("Project Canary", out)
                self.assertIn("[REDACTED:PROJECT]", self._invoke(*options, "--dlp-policy-file", str(policy), *command, data=data)[1])

    def test_prose_policy_allow_terms_and_local_loading(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch("agent_dlp.dlp.prose.ProseNerScanner") as prose:
            path = Path(folder) / "policy.toml"
            path.write_text('allow_terms = ["Allowed Name"]\n[prose_ner]\nenabled = true', encoding="utf-8")
            prose.return_value.scan.return_value = [Span(0, 12, "PERSON", PRIO_PROSE)]
            self.assertEqual(
                self._invoke("--dlp-policy-file", str(path), "sanitize", "--stdin", data=b"Allowed Name"),
                (0, "Allowed Name", ""),
            )
            prose.assert_called_once_with(ProseNerConfig(enabled=True), local_files_only=True)
            prose.side_effect = RuntimeError(self.SECRET)
            status, out, err = self._invoke("--dlp-policy-file", str(path), "sanitize", "--stdin", data=self.SECRET.encode())
            self.assertEqual((status, out), (2, ""))
            self.assertNotIn(self.SECRET, err)

    def test_usage_and_invalid_policy_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bad = root / self.SECRET
            bad.write_text(f'allow_terms = ["{self.SECRET}"', encoding="utf-8")
            for flag in ("--dlp-policy-file", "--config-file"):
                for command in (("sanitize", "--stdin"), ("scan", "--stdin", "--json")):
                    status, out, err = self._invoke(flag, str(bad), *command, data=self.SECRET.encode())
                    self.assertEqual((status, out), (2, ""))
                    self.assertIn("policy", err)
                    self.assertNotIn(self.SECRET, err)
        for argv in (
            ["scan"], ["scan", "--stdin", self.SECRET], ["scan", "--stdin", self.SECRET, self.SECRET],
            ["sanitize", self.SECRET, self.SECRET], ["sanitize", "--stdin", "--" + self.SECRET],
        ):
            with redirect_stderr(err := StringIO()), redirect_stdout(out := StringIO()), self.assertRaises(SystemExit) as exc:
                agent_dlp.main(argv)
            self.assertEqual((exc.exception.code, out.getvalue()), (2, ""))
            self.assertNotIn(self.SECRET, err.getvalue())

    def test_internal_failure_is_sanitized(self) -> None:
        with patch.object(Scanner, "detect_text", side_effect=RuntimeError(self.SECRET)):
            status, out, err = self._invoke("scan", "--stdin", "--json")
            self.assertEqual((status, err), (2, ""))
            self.assertEqual(json.loads(out)["errors"][0]["code"], "internal_error")
            status, sanitized, diagnostic = self._invoke("sanitize", "--stdin")
            self.assertEqual((status, sanitized), (2, ""))
            self.assertNotIn(self.SECRET, out + diagnostic)

    def test_binary_stdout_handles_short_writes_and_output_errors(self) -> None:
        with patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO("żółć".encode()))):
            output = BytesIO()
            stream = Mock(spec=BytesIO)
            stream.write.side_effect = lambda value: output.write(value[:2])
            with patch.object(sys, "stdout", SimpleNamespace(buffer=SimpleNamespace(raw=stream))):
                self.assertEqual(agent_dlp.main(["sanitize", "--stdin"]), 0)
            self.assertEqual(output.getvalue(), "żółć".encode())
        stream.write.side_effect = BrokenPipeError(self.SECRET)
        with (
            patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO())),
            patch.object(sys, "stdout", SimpleNamespace(buffer=SimpleNamespace(raw=stream))),
            redirect_stderr(err := StringIO()),
        ):
            self.assertEqual(agent_dlp.main(["scan", "--stdin", "--json"]), 2)
        self.assertNotIn(self.SECRET, err.getvalue())

    def test_inspect_matches_scanner_sanitize_compatible_and_strict(self) -> None:
        payload = {
            "model": f"gpt-4o-{self.EMAIL}",
            "password": "short-password-value",
            "messages": [{"role": "user", "content": f"Contact {self.EMAIL} and {self.SECRET} Project Canary"}],
        }
        raw = json.dumps(payload).encode("utf-8")
        with tempfile.TemporaryDirectory() as folder:
            policy_path = Path(folder) / "policy.toml"
            policy_path.write_text('[deny_terms]\nPROJECT = ["Project Canary"]\n', encoding="utf-8")
            scanner = Scanner(load_policy(policy_path))
            expected, expected_map = scanner.sanitize(payload, commit=False, scope=None)
            status, out, err = self._invoke("--dlp-policy-file", str(policy_path), "inspect", "--stdin", "--json", data=raw)
            strict_status, strict_out, strict_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "inspect", "--stdin", "--strict", "--json", data=raw,
            )
            text_status, text_out, text_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "inspect", "--stdin", "--strict", data=raw,
            )
        self.assertEqual((status, err), (0, ""))
        report = json.loads(out)
        self.assertEqual((report["schema_version"], report["status"], report["strict"]), (1, "completed", False))
        self.assertEqual((report["transformed"], report["blocked"]), (True, False))
        self.assertEqual(report["matches"], len(expected_map))
        self.assertIn("PROJECT", report["categories"])
        self.assertIn("SECRET", report["categories"])
        self.assertEqual(report["transformed_request"]["model"], expected["model"])
        self.assertNotIn("short-password-value", out)
        self.assertNotIn(self.SECRET, out)
        self.assertEqual((strict_status, strict_err), (1, ""))
        strict_report = json.loads(strict_out)
        self.assertEqual((strict_report["status"], strict_report["blocked"]), ("error", True))
        self.assertIsNone(strict_report["transformed_request"])
        self.assertEqual(strict_report["errors"][0]["code"], "sensitive_field")
        self.assertNotIn(self.EMAIL, strict_out)
        self.assertNotIn(self.SECRET, strict_out)
        self.assertNotIn("Project Canary", strict_out)
        self.assertEqual((text_status, text_out), (1, ""))
        self.assertIn("sensitive_field:", text_err)

    def test_inspect_omits_reverse_mappings_and_policy_literals_and_handles_warnings(self) -> None:
        raw_policy_term = "UltraSecretProjectCodename"
        payload = {"messages": [{"role": "user", "content": f"See {self.LITERAL} and {raw_policy_term}"}]}
        scanner = Scanner(Policy(deny_terms=(("PROJECT", raw_policy_term),), scan_encoded_values=True))
        with patch.object(engine_module, "EncodedScanBudget") as budget_cls:
            budget_cls.return_value.skipped = 2
            report = local_dlp.inspect_json_input(scanner, json.dumps(payload))
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.categories, {"PROJECT": 1})
        self.assertEqual(len(report.warnings), 2)
        self.assertEqual(scanner.vault_metrics().entries, 0)
        rendered = local_dlp.format_inspect_report(report)
        self.assertIn("Warning:", rendered)
        self.assertIn("Inspect (compatible): transformed, 1 match(es).", rendered)
        self.assertNotIn(raw_policy_term, json.dumps(report.to_dict()) + rendered)
        # Clean unchanged text report
        clean = local_dlp.inspect_json_input(Scanner(Policy()), '{"messages": [{"role": "user", "content": "hi"}]}')
        self.assertFalse(clean.transformed)
        self.assertIn("unchanged, 0 match(es).", local_dlp.format_inspect_report(clean))

    def test_inspect_file_keeps_paths_and_detected_values_out_of_both_channels(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "private-request-canary.json"
            payload = json.dumps({"input": self.SECRET})
            for content, expected in ((payload, 0), (payload[:-1], 3)):
                source.write_text(content, encoding="utf-8")
                for flags in ((), ("--json",)):
                    with self.subTest(status=expected, flags=flags):
                        status, out, err = self._invoke("inspect", str(source), *flags)
                        self.assertEqual(status, expected)
                        self.assertNotIn(source.name, out + err)
                        self.assertNotIn(self.SECRET, out + err)
                        if expected == 0:
                            self.assertIn("[REDACTED_SECRET_", out)
                        elif flags:
                            self.assertEqual(json.loads(out)["errors"][0]["code"], "invalid_json")
                        else:
                            self.assertTrue(err)
                            self.assertEqual(out, "")

    def test_scan_sanitize_and_inspect_block_terms_and_media_images(self) -> None:
        block_term = "UltraBlockedCodename"
        image_uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy_path = root / "block-policy.toml"
            policy_path.write_text(
                f'media_images = "block"\n[block_terms]\nRESTRICTED = ["{block_term}"]\n',
                encoding="utf-8",
            )
            term_file = root / "private-term-canary.txt"
            clean_file = root / "clean.txt"
            term_file.write_text(f"line 1\nMention {block_term}\n", encoding="utf-8")
            clean_file.write_text("clean text\n", encoding="utf-8")

            scan_status, scan_out, scan_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "scan", "--json", str(term_file),
            )
            self.assertEqual((scan_status, scan_err), (1, ""))
            scan_report = json.loads(scan_out)
            self.assertEqual(scan_report["decision"], "deny")
            self.assertEqual(scan_report["findings"][0]["action"], "block")
            self.assertEqual(scan_report["findings"][0]["category"], "RESTRICTED")
            self.assertNotIn(block_term, scan_out)

            batch_status, batch_out, batch_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "scan", "--json", str(clean_file), str(term_file),
            )
            self.assertEqual((batch_status, batch_err), (1, ""))
            self.assertEqual(json.loads(batch_out)["decision"], "deny")

            san_status, san_out, san_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "sanitize", str(term_file),
            )
            self.assertEqual((san_status, san_out), (1, ""))
            self.assertIn("blocked", san_err.lower())
            self.assertNotIn(block_term, san_err)

            term_json = root / "private-block-req.json"
            term_json.write_text(json.dumps({"input": f"Discuss {block_term}"}), encoding="utf-8")
            img_json = root / "private-img-req.json"
            img_json.write_text(json.dumps({
                "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": image_uri}}]}],
            }), encoding="utf-8")
            for src, expected_code, marker in (
                (term_json, "policy_blocked", block_term),
                (img_json, "media_blocked", image_uri),
            ):
                for flags in ((), ("--json",)):
                    with self.subTest(code=expected_code, flags=flags):
                        st, out, err = self._invoke(
                            "--dlp-policy-file", str(policy_path), "inspect", str(src), *flags,
                        )
                        self.assertEqual(st, 1)
                        self.assertNotIn(src.name, out + err)
                        self.assertNotIn(marker, out + err)
                        if flags:
                            rep = json.loads(out)
                            self.assertEqual((rep["status"], rep["blocked"], rep["transformed_request"]), ("error", True, None))
                            self.assertEqual(rep["errors"][0]["code"], expected_code)
                        else:
                            self.assertEqual(out, "")
                            self.assertIn(expected_code, err)

    def test_inspect_rejects_oversize_symlink_invalid_json_and_budget_errors(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertEqual(self._invoke("inspect", "--stdin", "--json", data=b"{not-json")[0], 3)
            bad_json = json.loads(self._invoke("inspect", "--stdin", "--json", data=f'["{self.SECRET}"]'.encode())[1])
            self.assertEqual((bad_json["status"], bad_json["errors"][0]["code"]), ("error", "invalid_json"))
            self.assertNotIn(self.SECRET, json.dumps(bad_json))
            oversize = json.loads(self._invoke("inspect", "--stdin", "--json", data=b"a" * (MAX_INPUT_BYTES + 1))[1])
            self.assertEqual(oversize["errors"][0]["code"], "input_too_large")
            self.assertEqual(self._invoke("inspect", str(root), "--json")[0], 3)
            bad_utf8 = json.loads(self._invoke("inspect", "--stdin", "--json", data=b"\xff\xfe")[1])
            self.assertEqual(bad_utf8["errors"][0]["code"], "invalid_utf8")
            with patch.object(local_dlp, "MAX_BODY", 10):
                too_big = local_dlp.inspect_json_input(Scanner(Policy()), '{"text":"hello world"}')
                self.assertEqual((too_big.status, too_big.errors[0].code), ("error", "request_too_large"))
        scanner = Scanner(Policy())
        cases = (
            (BudgetExceeded(self.SECRET), "mapping_budget"),
            (ValueError("Too many DLP mappings"), "mapping_budget"),
            (IncompleteEvaluation(self.SECRET, status="incomplete"), "incomplete_evaluation"),
            (IncompleteEvaluation(self.SECRET, status="failed"), "internal_error"),
            (RuntimeError(self.SECRET), "internal_error"),
        )
        for exc, expected_code in cases:
            with patch.object(Scanner, "sanitize", side_effect=exc):
                report = local_dlp.inspect_json_input(scanner, '{"a": 1}')
            self.assertEqual((report.status, report.errors[0].code), ("error", expected_code))
            self.assertNotIn(self.SECRET, json.dumps(report.to_dict()))
        with patch.object(Scanner, "sanitize", side_effect=RuntimeError(self.SECRET)):
            status, out, err = self._invoke("inspect", "--stdin", "--json", data=b'{"a":1}')
        self.assertEqual((status, err), (2, ""))
        self.assertEqual(json.loads(out)["errors"][0]["code"], "internal_error")
        self.assertNotIn(self.SECRET, out)

    def test_standalone_subprocess_has_no_proxy_dependencies(self) -> None:
        script = (
            "import sys; from agent_dlp import cli; "
            "assert cli.main(['--ca-dir', 'unused', 'sanitize', '--', sys.argv[1]]) == 0; "
            "assert cli.main(['--ca-dir', 'unused', 'inspect', '--json', '--', sys.argv[2]]) == 0; "
            "assert not {'agent_dlp.stack', 'agent_dlp.stack.manager', 'agent_dlp.diagnostics', 'psutil', 'mitmproxy'} & sys.modules.keys()"
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "-fixture"
            path.write_bytes("\ufeffżółć\r\n".encode())
            json_path = Path(folder) / "req.json"
            json_path.write_text('{"text":"clean"}', encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
            env.pop("DLP_CONFIG_FILE", None)
            result = run(  # noqa: S603
                [sys.executable, "-S", "-c", script, path.name, json_path.name],
                input=b"", capture_output=True, check=False, cwd=folder, env=env, timeout=15,
            )
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            prefix = "żółć\r\n".encode()
            self.assertTrue(result.stdout.startswith(prefix))
            report = json.loads(result.stdout[len(prefix):].decode("utf-8"))
            self.assertEqual((report["status"], report["transformed"], report["matches"]), ("completed", False, 0))


class RuntimeConfigTests(unittest.TestCase):
    def test_mode_selects_only_required_services(self) -> None:
        for mode in Mode:
            with self.subTest(mode=mode):
                config = load_runtime_config(environ={"DLP_MODE": mode.value})
                commands = stack.service_commands(config)
                expected = ("anthropic", "openai", "google", "mitmdump") if mode.uses_headroom else ("mitmdump",)
                self.assertEqual(tuple(name for name, _, _ in commands), expected)
                self.assertEqual(tuple(port for _, port, _ in commands), config.ports)
                if not mode.uses_headroom:
                    self.assertFalse(
                        any(".venvs/headroom" in Path(argument).as_posix() for _, _, args in commands for argument in args),
                    )

    def test_file_environment_and_cli_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config_file = Path(folder) / "settings.toml"
            config_file.write_text(
                '[proxy]\nport=18000\n[headroom]\nopenai_port=18982\n[paths]\nstate_dir="żółte logi"\n',
                encoding="utf-8",
            )
            config = load_runtime_config(
                config_file=str(config_file), environ={"DLP_PROXY_PORT": "18001", "DLP_CA_DIR": "certs"},
                overrides={"proxy_port": "18002"},
            )
            self.assertEqual(config.ports, (8781, 18982, 8783, 18002))
            self.assertEqual(config.state_dir, ROOT / "żółte logi")
            self.assertEqual(config.ca_dir, ROOT / "certs")
            self.assertEqual(config.ca_bundle, config.state_dir / "ca-bundle.pem")
            self.assertEqual(load_runtime_config(environ={"DLP_CONFIG_FILE": str(config_file)}).proxy_port, 18000)
            env = {"DLP_CONFIG_FILE": str(config_file), "DLP_PROXY_PORT": "18001"}
            self.assertEqual(load_runtime_config(environ=env).proxy_port, 18001)

    def test_invalid_explicit_settings(self) -> None:
        for values in (
            {"proxy_port": "65536"}, {"mode": "unknown"}, {"proxy_port": "8781"},
            {"startup_timeout_seconds": "infinity"}, {"shutdown_timeout_seconds": "0"},
            {"state_dir": "\n"}, {"ca_dir": ""}, {"route_policy": "unknown"},
        ):
            with self.subTest(values=values), self.assertRaises(ConfigError):
                load_runtime_config(environ={}, overrides=values)
        with tempfile.TemporaryDirectory() as folder:
            config_file = Path(folder) / "settings.toml"
            with self.assertRaisesRegex(ConfigError, "missing"):
                load_runtime_config(environ={}, config_file=str(config_file))
            for invalid in ("[broken", "[proxy]\nport=true\n", "[proxy]\nunknown=1\n", "schema_version=true\n"):
                with self.subTest(contents=invalid), self.assertRaises(ConfigError):
                    config_file.write_text(invalid, encoding="utf-8")
                    load_runtime_config(environ={}, config_file=str(config_file))

    def test_configured_policy_file_reaches_the_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ):
            for name in ("DLP_POLICY_FILE", "DLP_CONFIG_FILE", POLICY_FINGERPRINT_ENV):
                os.environ.pop(name, None)
            root = Path(folder)
            policy, config_file = root / "team.toml", root / "runtime.toml"
            policy.write_text('[deny_terms]\nPROJECT = ["bluebird"]\n', encoding="utf-8")
            config_file.write_text(f"[paths]\ndlp_policy_file = {json.dumps(str(policy))}\n", encoding="utf-8")
            config = load_runtime_config(config_file=str(config_file))
            self.assertEqual(config.policy_path, policy.resolve())
            self.assertNotEqual(config.fingerprint(), DEFAULT_CONFIG.fingerprint())
            addon = DLP(root / "stats.json")
            with patch.dict(os.environ, {SNAPSHOT_ENV: config.snapshot()}), redirect_stdout(StringIO()):
                self.assertEqual(child_runtime_config(), config)
                with patch("agent_dlp.proxy.addon._disable_script_reload"):
                    addon.running()
            assert addon.scanner is not None
            self.assertNotIn("bluebird", addon.scanner.sanitize({"input": "ask bluebird"})[0]["input"])
            with patch.dict(os.environ, {"DLP_POLICY_FILE": "other.toml"}):
                self.assertIsNone(config.policy_path)
            config_file.write_text("[paths]\ndlp_policy_file = 5\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_runtime_config(config_file=str(config_file))

    def test_child_uses_snapshot_for_addon_routes(self) -> None:
        config = replace(DEFAULT_CONFIG, proxy_port=18000, openai_port=18982, route_policy=RoutePolicy.STRICT)
        env = {SNAPSHOT_ENV: config.snapshot(), "DLP_PROXY_PORT": "invalid"}
        with patch.dict(os.environ, env):
            child = child_runtime_config()
        self.assertEqual(child, config)
        self.assertEqual(route("api.openai.com", "/v1/responses", child), 18982)
        self.assertEqual(stack.service_commands(config)[-1][2][-1], "18000")
        self.assertEqual(stack.service_environment(config)[SNAPSHOT_ENV], config.snapshot())

    def test_config_show_has_only_effective_settings(self) -> None:
        output = StringIO()
        with redirect_stdout(output), patch.dict(os.environ, {"OPENAI_API_KEY": "synthetic-credential"}):
            self.assertEqual(agent_dlp.main(["--proxy-port", "18000", "config", "show", "--json"]), 0)
        self.assertNotIn("synthetic-credential", output.getvalue())
        data = json.loads(output.getvalue())
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["proxy_port"], 18000)

    def test_event_log_config_env_cli_and_validation(self) -> None:
        self.assertFalse(DEFAULT_CONFIG.event_log)
        self.assertEqual(DEFAULT_CONFIG.event_log_file, DEFAULT_CONFIG.state_dir / "dlp-events.jsonl")
        with tempfile.TemporaryDirectory() as folder:
            config_file = Path(folder) / "settings.toml"
            config_file.write_text("[observability]\nevent_log = true\n", encoding="utf-8")
            from_file = load_runtime_config(config_file=str(config_file), environ={})
            self.assertTrue(from_file.event_log)
            self.assertEqual(from_file.event_log_file, from_file.state_dir / "dlp-events.jsonl")
            for raw, expected in (("0", False), ("false", False), ("off", False), ("1", True), ("yes", True), ("on", True)):
                cfg = load_runtime_config(config_file=str(config_file), environ={"DLP_EVENT_LOG": raw})
                self.assertIs(cfg.event_log, expected)
            with redirect_stdout(out := StringIO()), patch.dict(os.environ, {"DLP_EVENT_LOG": "0"}):
                self.assertEqual(agent_dlp.main(["--event-log", "config", "show", "--json"]), 0)
            self.assertTrue(json.loads(out.getvalue())["event_log"])
            with redirect_stdout(out2 := StringIO()), patch.dict(os.environ, {"DLP_EVENT_LOG": "1"}):
                self.assertEqual(agent_dlp.main(["--no-event-log", "config", "show", "--json"]), 0)
            self.assertFalse(json.loads(out2.getvalue())["event_log"])
            with patch.dict(os.environ, {SNAPSHOT_ENV: from_file.snapshot()}):
                self.assertEqual(child_runtime_config(), from_file)
            for invalid in ("maybe", "2", ""):
                with self.assertRaisesRegex(ConfigError, "boolean"):
                    load_runtime_config(environ={"DLP_EVENT_LOG": invalid})
            config_file.write_text('[observability]\nevent_log = "true"\n', encoding="utf-8")
            with self.assertRaisesRegex(ConfigError, "boolean"):
                load_runtime_config(config_file=str(config_file), environ={})

    def test_active_config_change_requires_restart(self) -> None:
        config = replace(DEFAULT_CONFIG, proxy_port=18000)
        with (patch.object(stack_health, "read_state", return_value=StackState(config=DEFAULT_CONFIG.fingerprint())),
              patch.object(stack_health, "owned_processes", return_value={1: object()}),
              patch.object(stack_health, "ready") as ready, patch.object(stack, "start") as start):
            with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH"):
                stack.ensure(config)
            ready.assert_not_called()
            start.assert_not_called()

    def test_mode_switch_requires_stopping_even_when_services_match(self) -> None:
        config = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY)
        self.assertEqual(config.ports, DEFAULT_CONFIG.ports)
        with (patch.object(stack_health, "read_state", return_value=StackState(config=DEFAULT_CONFIG.fingerprint())),
              patch.object(stack_health, "owned_processes", return_value={1: object()}),
              patch.object(stack_health, "ready") as ready, patch.object(stack, "start") as start):
            with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH"):
                stack.ensure(config)
            ready.assert_not_called()
            start.assert_not_called()

    def test_occupied_port_prevents_launch(self) -> None:
        config = replace(DEFAULT_CONFIG, proxy_port=18000)
        with (tempfile.TemporaryDirectory() as folder,
              patch.object(stack, "STATE", Path(folder) / "processes.json"),
              patch.object(stack_health, "listening", side_effect=lambda port: port == config.proxy_port),
              patch.object(stack, "launch_services") as services):
            with self.assertRaisesRegex(RuntimeError, "18000 is already in use"):
                stack.start(config)
            services.assert_not_called()
            self.assertEqual(stack.status(config)["reason"], "PORT_IN_USE")

    def test_process_state_accepts_legacy_records_and_rejects_invalid_entries(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "processes.json"
            records = [{"pid": 10, "created": 10.5}]
            state.write_text(json.dumps(records), encoding="utf-8")
            self.assertEqual(read_state(state), StackState(processes=records))
            state.write_text(json.dumps({"config": "fingerprint", "processes": records}), encoding="utf-8")
            self.assertEqual(read_state(state), StackState(processes=records, config="fingerprint"))
            state.write_text('[{"pid": true, "created": 1}]', encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Invalid stack process state"):
                read_state(state)

    def test_runtime_config_aggregates_multiple_safe_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            config_file = Path(folder) / "bad.toml"
            config_file.write_text(
                'schema_version = 9\n'
                'private_top_key = "private-secret-val"\n'
                'mode = "private-mode"\n'
                '[proxy]\n'
                'port = 99999\n'
                'private_proxy_key = 1\n'
                '[lifecycle]\n'
                'startup_timeout_seconds = -5\n'
                '[observability]\n'
                'event_log = "private-bool"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError) as exc_info:
                load_runtime_config(
                    config_file=str(config_file),
                    environ={"DLP_OPENAI_PORT": "private-port"},
                    overrides={"private_override": "private-value"},
                )
            exc = exc_info.exception
            message = str(exc)
            self.assertGreaterEqual(len(exc.errors), 7)
            for snippet in (
                "schema_version must be 1.",
                "unknown top-level setting",
                "Invalid table or unknown setting in [proxy].",
                "unknown setting",
                "openai_port must be numeric.",
                "mode must be",
                "proxy.port must be",
                "lifecycle.startup_timeout_seconds must be",
                "observability.event_log must be",
            ):
                self.assertIn(snippet, message)
            self.assertNotIn("private", message)

    def test_runtime_config_bounds_validation_errors(self) -> None:
        problems = runtime_config._ConfigProblems(limit=3)
        for idx in range(5):
            problems.add(f"field_{idx} is invalid.")
        with self.assertRaises(ConfigError) as exc_info:
            problems.raise_if_any()
        self.assertEqual(len(exc_info.exception.errors), 3)
        self.assertIn("Additional configuration errors omitted (limit 3).", str(exc_info.exception))


class RouteRegistryTests(unittest.TestCase):
    def test_route_packs_override_agent_skill_args_and_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            first, second = root / "first.toml", root / "second.toml"
            first.write_text(
                'schema_version = 1\n[[agents]]\nname = "codex"\n'
                'skill_args = ["--root", "{skill_root}", "--dir={skill_dir}", "{skill_file}"]\n',
                encoding="utf-8",
            )
            second.write_text(
                'schema_version = 1\n[[agents]]\nname = "codex"\nskill_args = ["--skill", "{skill_file}"]\n'
                '[[agents]]\nname = "codex"\n[[agents]]\nname = "custom-cli"\n',
                encoding="utf-8",
            )
            registry = load_route_registry([first])
            self.assertEqual(registry.agents[0].skill_args, ("--root", "{skill_root}", "--dir={skill_dir}", "{skill_file}"))
            registry = load_route_registry([first, second])
            self.assertEqual(registry.agents, (
                AgentSpec("codex", ("--skill", "{skill_file}")), AgentSpec("claude"), AgentSpec("opencode"),
                AgentSpec("custom-cli"),
            ))
            with patch.dict(os.environ, {SNAPSHOT_ENV: replace(DEFAULT_CONFIG, routes=registry).snapshot()}):
                self.assertEqual(child_runtime_config().routes, registry)

    def test_route_packs_reject_invalid_agent_skill_args(self) -> None:
        invalid: list[object] = [
            [], "not-an-array", [42], [""], ["a" * 257], ["a"] * 17, ["{unknown}"],
            ["{skill_dir!r}"], ["{{skill_dir}}"], ["{skill_dir"], ["a\0b"], ["a\rb"], ["a\nb"],
            ["a;b"], ["a | b"], ["${skill_dir}"], ["a > b"], ["a & b"], ["a`b"], ["a%b"],
        ]
        with tempfile.TemporaryDirectory() as folder:
            pack = Path(folder) / "agents.toml"
            for setting in ["unknown = 1", *(f"skill_args = {json.dumps(value)}" for value in invalid)]:
                with self.subTest(setting=setting):
                    pack.write_text(f'schema_version = 1\n[[agents]]\nname = "codex"\n{setting}\n', encoding="utf-8")
                    with self.assertRaises(RouteError):
                        load_route_registry([pack])

    def test_priority_and_equivalent_overlaps(self) -> None:
        host = "api.openai.com"
        equivalent = RouteSpec(host, "/v1/responses", "openai")
        conflicting = replace(equivalent, headroom_path="/v1/chat/completions")
        registry = DEFAULT_ROUTES.merge((equivalent,), ())
        self.assertEqual(registry.match(host, "/v1/responses"), DEFAULT_ROUTES.routes[1])
        self.assertEqual(replace(registry, routes=registry.routes[::-1]).match(host, "/v1/responses"),
                         DEFAULT_ROUTES.routes[1])
        with self.assertRaises(AmbiguousRouteError):
            DEFAULT_ROUTES.merge((conflicting,), ()).match(host, "/v1/responses")
        winner = replace(conflicting, priority=1)
        registry = DEFAULT_ROUTES.merge((winner,), ())
        self.assertEqual(registry.match("API.OPENAI.COM.", "/v1/responses?k=private"), winner)
        self.assertEqual(registry.match(host, "/v1/responses/compact"), DEFAULT_ROUTES.routes[1])
        fallback = DEFAULT_ROUTES.merge((replace(conflicting, priority=-1),), ())
        self.assertEqual(fallback.match(host, "/v1/responses"), DEFAULT_ROUTES.routes[1])
        with self.assertRaises(RouteError):
            registry.merge((replace(winner, priority=2),), ())
        self.assertEqual(RouteRegistry.from_dict(registry.to_dict()), registry)

    def test_explain_route_reports_only_configured_definitions(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            pack = Path(folder) / "routes.toml"
            definition = (
                'schema_version = 1\n[[routes]]\nhost = "api.openai.com"\n'
                'path_pattern = "/v1/responses.*"\nbackend = "openai"\nlabel = "custom"\n'
            )
            for setting, expected_status, outcome in (
                ("priority = 2\n", 0, "selected"),
                ("", 2, "ambiguous"),
            ):
                pack.write_text(definition + setting, encoding="utf-8")
                with redirect_stdout(output := StringIO()):
                    status = agent_dlp.main([
                        "--routes-files", str(pack), "config", "explain-route", "api.openai.com",
                        "/v1/responses?token=private-query",
                    ])
                report = json.loads(output.getvalue())
                self.assertEqual(status, expected_status)
                self.assertEqual(report["outcome"], outcome)
                self.assertEqual(len(report["matches"]), 2)
                self.assertNotIn("private-query", output.getvalue())
                if expected_status:
                    self.assertIsNone(report["selected"])
                else:
                    self.assertEqual(report["selected"]["priority"], 2)
            report = DEFAULT_ROUTES.explain("private.example", "/private-segment?token=private-query")
            self.assertEqual(report, {"outcome": "unmapped", "selected": None, "matches": []})
            pack.write_text(definition + "priority = true\n", encoding="utf-8")
            with self.assertRaisesRegex(RouteError, "priority must be an integer"):
                load_route_registry((pack,))

    def test_overlapping_routes_fail_closed_or_forward_by_priority_in_every_mode(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            custom = RouteSpec("api.openai.com", "/v1/responses", "openai", headroom_path="/v1/chat/completions")
            for mode in Mode:
                for priority in (0, 1):
                    with self.subTest(mode=mode, priority=priority):
                        registry = DEFAULT_ROUTES.merge((replace(custom, priority=priority),), ())
                        config = replace(DEFAULT_CONFIG, state_dir=root, mode=mode, routes=registry)
                        addon = DLP(root / "dlp-stats.json", routes=registry)
                        with patch.dict(os.environ, {SNAPSHOT_ENV: config.snapshot()}):
                            addon.running()
                        req = FakeRequest(path="/v1/responses?token=private-query", content=b'{"input":"sample"}')
                        flow = FakeFlow(request=req)
                        asyncio.run(addon.request(cast(HTTPFlow, flow)))
                        if priority == 0:
                            self.assertEqual(flow.response.status_code, 503)
                            self.assertNotIn(b"private-query", flow.response.content)
                        else:
                            self.assertIsNone(flow.response)
                        expected_host = "127.0.0.1" if priority and mode.uses_headroom else "api.openai.com"
                        expected_path = "/v1/chat/completions" if priority and mode.uses_headroom else "/v1/responses"
                        self.assertEqual((req.host, req.path), (expected_host, expected_path + "?token=private-query"))
                        addon.done()

    def test_route_patterns_reject_backtracking_risks(self) -> None:
        accepted = (
            "/v1/responses.*",
            "/v1/responses(?:/.*)?",
            "/backend-api/(?:codex/)?responses(?:/compact)?",
            "/openai/deployments/[^/]+/chat/completions",
            "/v1/projects/[^/]+/locations/[^/]+/publishers/google/models/[^/:]+:generateContent",
            "/v1/(?P<kind>chat|embed)/[0-9a-f]{8}",
            "/v1/[a-z]+?/x",
            "/v1/[^/]+$",
            r"/v1/x\.json",
            "/v1/{x}",
        )
        rejected = (
            "/(a+)+", "/((a+))+", "/(a|aa)+$", "/(a|a)*$", r"/(\w|\d)+x", "/.*.*.*x", "/.+/chat",
            "/a?a?a?a?a?a?a?a?a?", "/(?=a)x", r"/(a)\1", r"/\bx", "/(?i)x", "/(?>a+)", "/a++", "/^x", "/x$y",
            "/(?:ab){2}", "/[a-z]+[0-9]+/", "/[^/]+/?x", "/(?:/[^/]+)?(?:/[^/]+)?",
        )
        with tempfile.TemporaryDirectory() as folder:
            pack = Path(folder) / "routes.toml"
            for pattern, expect_ok in [*((p, True) for p in accepted), *((p, False) for p in rejected)]:
                with self.subTest(pattern=pattern):
                    pack.write_text(
                        f'schema_version = 1\n[[routes]]\nhost = "gw.example.com"\n'
                        f"path_pattern = {json.dumps(pattern)}\nbackend = \"openai\"\n",
                        encoding="utf-8",
                    )
                    if expect_ok:
                        self.assertEqual(load_route_registry([pack]).routes[-1].path_pattern, pattern)
                    else:
                        with self.assertRaises(RouteError):
                            load_route_registry([pack])
        self.assertEqual(RouteRegistry.from_dict(DEFAULT_ROUTES.to_dict()), DEFAULT_ROUTES)

    def test_accepted_route_patterns_match_adversarial_paths_quickly(self) -> None:
        specs = tuple(
            RouteSpec("gw.example.com", pattern, "openai")
            for pattern in (
                "/v1/projects/[^/]+/locations/[^/]+/publishers/google/models/[^/:]+:generateContent",
                "/v1/(?:a|b)?(?:c|d)?/[a-z]+?/x",
                "/v1/responses(?:/.*)?",
            )
        )
        registry = RouteRegistry(specs)
        width = MAX_MATCH_PATH_LEN - 64
        paths = ("/v1/projects/" + "a/" * (width // 2), "/v1/" + "a" * width + "!", "/v1/" + "/a" * (width // 2))
        started = time.perf_counter()
        for path in paths:
            self.assertIsNone(registry.match("gw.example.com", path))
        self.assertLess(time.perf_counter() - started, 0.5)

    def test_overlong_route_paths_fail_closed_on_registered_hosts(self) -> None:
        long_path = "/v1/responses/" + "a" * MAX_MATCH_PATH_LEN
        with self.assertRaises(RoutePathTooLongError):
            DEFAULT_ROUTES.match("api.openai.com", long_path)
        self.assertIsNone(DEFAULT_ROUTES.match("unregistered.example", long_path))
        self.assertEqual(DEFAULT_ROUTES.match("api.openai.com", "/v1/responses?" + "q" * 4096), DEFAULT_ROUTES.routes[1])
        self.assertEqual(
            DEFAULT_ROUTES.explain("api.openai.com", long_path),
            {"outcome": "path_too_long", "selected": None, "matches": []},
        )
        with redirect_stdout(output := StringIO()):
            status = agent_dlp.main(["config", "explain-route", "api.openai.com", long_path])
        self.assertEqual(status, 2)
        self.assertEqual(json.loads(output.getvalue())["outcome"], "path_too_long")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            for mode in Mode:
                with self.subTest(mode=mode):
                    config = replace(DEFAULT_CONFIG, state_dir=root, mode=mode, route_policy=RoutePolicy.COMPATIBLE)
                    addon = DLP(root / "dlp-stats.json")
                    with patch.dict(os.environ, {SNAPSHOT_ENV: config.snapshot()}):
                        addon.running()
                    flow = FakeFlow(request=FakeRequest(path=long_path + "?token=private-query", content=b'{"input":"x"}'))
                    addon.requestheaders(cast(HTTPFlow, flow))
                    self.assertIsNone(flow.response)
                    asyncio.run(addon.request(cast(HTTPFlow, flow)))
                    self.assertEqual(flow.response.status_code, 414)
                    self.assertNotIn(b"private-query", flow.response.content)
                    self.assertEqual(flow.request.host, "api.openai.com")
                    if mode.dlp_enabled:
                        self.assertEqual(addon.stats.data["rejected_by_reason"], {"path_length": 1})
                    addon.done()

    def test_default_registry_snapshot_and_pack_precedence(self) -> None:
        self.assertEqual(RouteRegistry.from_dict(DEFAULT_ROUTES.to_dict()), DEFAULT_ROUTES)
        self.assertIn("api.openai.com", DEFAULT_ROUTES.hosts())
        self.assertRegex("api.anthropic.com:443", DEFAULT_ROUTES.allow_hosts_regex())
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            pack = root / "z-ai.toml"
            pack.write_text(
                'schema_version = 1\n'
                '[[agents]]\nname = "custom-cli"\n'
                '[[routes]]\nhost = "api.z.ai"\n'
                'path_pattern = "/api/paas/v4/chat/completions"\n'
                'backend = "openai"\n'
                'forward_base_url = "https://api.z.ai"\n'
                'forward_original_path = true\n'
                'headroom_path = "/v1/chat/completions"\n',
                encoding="utf-8",
            )
            cfg_file = root / "agent-dlp.toml"
            cfg_file.write_text(f'[paths]\nroutes_files = ["{pack.as_posix()}"]\n', encoding="utf-8")
            config = load_runtime_config(config_file=str(cfg_file), environ={})
            self.assertEqual(config.routes_files, (pack,))
            self.assertIn("api.z.ai", config.routes.hosts())
            self.assertIn("custom-cli", config.routes.agent_names())
            self.assertEqual(route("api.z.ai", "/api/paas/v4/chat/completions", config), config.openai_port)
            self.assertIn("api\\.z\\.ai", stack.service_commands(config)[-1][2][8])
            allowed = stack.service_environment(config)["HEADROOM_ALLOWED_BASE_URLS"]
            self.assertIn("https://api.z.ai", allowed)
            self.assertIn("https://generativelanguage.googleapis.com", allowed.split(","))
            with patch.dict(os.environ, {SNAPSHOT_ENV: config.snapshot()}, clear=True):
                self.assertEqual(child_runtime_config(), config)
            old_fp = config.fingerprint()
            pack.write_text(
                'schema_version = 1\n'
                '[[routes]]\nhost = "api.deepseek.com"\n'
                'path_pattern = "/chat/completions"\n'
                'backend = "openai"\n',
                encoding="utf-8",
            )
            env_cfg = load_runtime_config(environ={"DLP_ROUTES_FILES": str(pack)})
            self.assertNotEqual(env_cfg.fingerprint(), old_fp)
            cli_cfg = load_runtime_config(environ={}, overrides={"routes_files": str(pack)})
            self.assertIn("api.deepseek.com", cli_cfg.routes.hosts())

    def test_rejects_invalid_route_packs_and_ssrf_origins(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            missing = root / "missing.toml"
            with self.assertRaises(RouteError):
                load_route_registry((missing,))
            bad_cases = (
                "[broken",
                "schema_version = 2\n",
                "schema_version = 1\nextra = true\n",
                'schema_version = 1\n[[agents]]\nname = "../bad"\n',
                'schema_version = 1\n[[routes]]\nhost = "127.0.0.1"\npath_pattern = "/v1/x"\nbackend = "openai"\n',
                'schema_version = 1\n[[routes]]\nhost = "*.openai.com"\npath_pattern = "/v1/x"\nbackend = "openai"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.z.ai"\npath_pattern = "relative"\nbackend = "openai"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.z.ai"\npath_pattern = "/(a+)+$"\nbackend = "openai"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.z.ai"\npath_pattern = "/v1/x"\nbackend = "unknown"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.z.ai"\npath_pattern = "/v1/x"\nbackend = "openai"\nforward_base_url = "http://api.z.ai"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.z.ai"\npath_pattern = "/v1/x"\nbackend = "openai"\nforward_base_url = "https://127.0.0.1"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.z.ai"\npath_pattern = "/v1/x"\nbackend = "openai"\nforward_base_url = "https://api.z.ai:8443"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.z.ai"\npath_pattern = "/v1/x"\nbackend = "openai"\nheadroom_path = "/../secret"\n',
                'schema_version = 1\n[[routes]]\nhost = "api.openai.com"\npath_pattern = "/v1/(?:chat/completions|responses(?:/compact)?)"\nbackend = "openai"\n',
            )
            pack = root / "bad.toml"
            for content in bad_cases:
                with self.subTest(content=content):
                    pack.write_text(content, encoding="utf-8")
                    with self.assertRaises(ConfigError):
                        load_runtime_config(environ={}, overrides={"routes_files": str(pack)})

    def test_di_addon_rewrites_headroom_path_and_cli_accepts_pack_agent(self) -> None:
        custom_spec = RouteSpec(
            host="api.z.ai",
            path_pattern="/api/paas/v4/chat/completions",
            backend="openai",
            forward_base_url="https://api.z.ai",
            forward_original_path=True,
            headroom_path="/v1/chat/completions",
        )
        registry = DEFAULT_ROUTES.merge((custom_spec,), (AgentSpec("custom-cli"),))
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            addon = DLP(stats_file=root / "dlp-stats.json", routes=registry)
            combined_cfg = replace(DEFAULT_CONFIG, state_dir=root, routes=registry)
            with patch.dict(os.environ, {SNAPSHOT_ENV: combined_cfg.snapshot()}):
                addon.running()
            secret = "sk-test1234567890abcdefghij"
            req = FakeRequest(
                host="api.z.ai",
                path="/api/paas/v4/chat/completions?stream=false",
                content=json.dumps({"messages": [{"role": "user", "content": f"k={secret}"}]}).encode(),
                headers={"content-type": "application/json", "x-headroom-base-url": "https://evil.example"},
            )
            flow = FakeFlow(flow_id="f-zai", request=req)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertIsNone(flow.response)
            self.assertEqual(req.path, "/v1/chat/completions?stream=false")
            self.assertEqual(req.headers["x-headroom-base-url"], "https://api.z.ai")
            self.assertEqual(req.headers["x-headroom-original-path"], "/api/paas/v4/chat/completions")
            assert req.content is not None
            placeholder = json.loads(req.content)["messages"][0]["content"].removeprefix("k=")
            flow.response = FakeMessage(
                content=json.dumps({"choices": [{"message": {"content": placeholder}}]}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow)))
            self.assertEqual(json.loads(flow.response.content)["choices"][0]["message"]["content"], secret)

            dlp_only_cfg = replace(combined_cfg, mode=Mode.DLP_ONLY)
            with patch.dict(os.environ, {SNAPSHOT_ENV: dlp_only_cfg.snapshot()}):
                addon.running()
            direct_req = FakeRequest(
                host="api.z.ai",
                path="/api/paas/v4/chat/completions",
                content=json.dumps({"messages": [{"role": "user", "content": f"k={secret}"}]}).encode(),
                headers={"content-type": "application/json", "x-headroom-base-url": "https://evil.example"},
            )
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow(flow_id="f-zai-direct", request=direct_req))))
            self.assertEqual((direct_req.host, direct_req.path), ("api.z.ai", "/api/paas/v4/chat/completions"))
            self.assertNotIn("x-headroom-base-url", direct_req.headers)

            pack = root / "agents.toml"
            pack.write_text('schema_version = 1\n[[agents]]\nname = "custom-cli"\n', encoding="utf-8")
            (root / "ca-bundle.pem").touch()
            with (patch.multiple(stack, stack_lock=nullcontext, ensure=Mock()),
                  patch.object(agent_dlp, "_agent_command", return_value=["custom-cli"]),
                  patch.object(agent_dlp.subprocess, "run", return_value=Mock(returncode=0)) as launch):
                status = agent_dlp.main(["--routes-files", str(pack), "--state-dir", str(root), "run", "custom-cli"])
                self.assertEqual(status, 0)
                self.assertEqual(launch.call_args.args[0], ["custom-cli"])
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exit_info:
                agent_dlp.main(["--routes-files", str(pack), "run", "not-registered"])
            self.assertEqual(exit_info.exception.code, 2)

            client_pack = root / "client-routes.toml"
            client_pack.write_text(
                'schema_version = 1\n'
                '[[agents]]\nname = "agy"\n'
                '[[routes]]\nhost = "chatgpt.com"\n'
                'path_pattern = "/backend-api/(?:codex/)?responses(?:/compact)?"\n'
                'backend = "openai"\nforward_base_url = "https://chatgpt.com"\nforward_original_path = true\n',
                encoding="utf-8",
            )
            client_cfg = load_runtime_config(environ={}, overrides={"routes_files": str(client_pack)})
            self.assertEqual(route("chatgpt.com", "/backend-api/codex/responses", client_cfg), client_cfg.openai_port)
            self.assertIn("agy", client_cfg.routes.agent_names())

    def test_custom_route_resolves_effective_upstream_and_validates_modes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            pack = root / "gateway.toml"
            pack.write_text(
                'schema_version = 1\n'
                '[[routes]]\nhost = "gateway.internal.example"\n'
                'path_pattern = "/v1/chat/completions"\n'
                'backend = "openai"\n',
                encoding="utf-8",
            )
            combined_cfg = load_runtime_config(environ={}, overrides={"routes_files": str(pack)})
            custom_spec = combined_cfg.routes.match("gateway.internal.example", "/v1/chat/completions")
            assert custom_spec is not None
            self.assertEqual(custom_spec.forward_base_url, "https://gateway.internal.example")
            self.assertEqual(custom_spec.upstream_override, "https://gateway.internal.example")
            self.assertIn("https://gateway.internal.example", stack.service_environment(combined_cfg)["HEADROOM_ALLOWED_BASE_URLS"])
            with patch.dict(os.environ, {SNAPSHOT_ENV: combined_cfg.snapshot()}, clear=True):
                self.assertEqual(child_runtime_config(), combined_cfg)

            addon = DLP(root / "dlp-stats.json", routes=combined_cfg.routes)
            for mode in (Mode.COMBINED, Mode.COMPRESSION_ONLY):
                cfg = replace(combined_cfg, mode=mode)
                with patch.dict(os.environ, {SNAPSHOT_ENV: cfg.snapshot()}):
                    addon.running()
                req = FakeRequest(
                    host="gateway.internal.example",
                    path="/v1/chat/completions",
                    content=b'{"messages":[{"role":"user","content":"hello"}]}',
                    headers={"content-type": "application/json", "x-headroom-base-url": "https://evil.example"},
                )
                asyncio.run(addon.request(cast(HTTPFlow, FakeFlow(flow_id=f"gw-{mode.value}", request=req))))
                self.assertEqual(req.headers["x-headroom-base-url"], "https://gateway.internal.example")
                self.assertEqual(req.port, cfg.openai_port)

            self.assertNotIn("HEADROOM_ALLOWED_BASE_URLS", stack.service_environment(DEFAULT_CONFIG))
            builtin_req = FakeRequest(
                host="api.openai.com",
                path="/v1/chat/completions",
                content=b'{"messages":[{"role":"user","content":"hello"}]}',
                headers={"content-type": "application/json", "x-headroom-base-url": "https://evil.example"},
            )
            with patch.dict(os.environ, {SNAPSHOT_ENV: DEFAULT_CONFIG.snapshot()}):
                addon = DLP(root / "dlp-stats.json")
                addon.running()
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow(flow_id="builtin", request=builtin_req))))
            self.assertNotIn("x-headroom-base-url", builtin_req.headers)

            override_pack = root / "override.toml"
            override_pack.write_text(
                'schema_version = 1\n'
                '[[routes]]\nhost = "gateway.internal.example"\n'
                'path_pattern = "/v1/chat/completions"\n'
                'backend = "openai"\n'
                'forward_base_url = "https://upstream.internal.example"\n',
                encoding="utf-8",
            )
            override_cfg = load_runtime_config(environ={}, overrides={"routes_files": str(override_pack)})
            self.assertIn("https://upstream.internal.example", stack.service_environment(override_cfg)["HEADROOM_ALLOWED_BASE_URLS"])
            with self.assertRaisesRegex(ConfigError, "dlp-only"):
                load_runtime_config(environ={}, overrides={"mode": "dlp-only", "routes_files": str(override_pack)})

            for backend, path_pattern in (
                ("openai", "/v1/responses(?:/compact)?"),
                ("anthropic", "/v1/messages/batches"),
                ("google", "/v1internal:streamGenerateContent"),
            ):
                bad_pack = root / f"bad-{backend}.toml"
                bad_pack.write_text(
                    f'schema_version = 1\n[[routes]]\nhost = "gw.{backend}.internal"\n'
                    f'path_pattern = "{path_pattern}"\nbackend = "{backend}"\n',
                    encoding="utf-8",
                )
                for mode_name in ("combined", "compression-only"):
                    with self.subTest(backend=backend, mode=mode_name), self.assertRaisesRegex(ConfigError, "Headroom path"):
                        load_runtime_config(environ={}, overrides={"mode": mode_name, "routes_files": str(bad_pack)})
                dlp_cfg = load_runtime_config(environ={}, overrides={"mode": "dlp-only", "routes_files": str(bad_pack)})
                self.assertEqual(dlp_cfg.mode, Mode.DLP_ONLY)

    def test_custom_route_telemetry_uses_fixed_metadata_and_never_copies_path(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            pack = root / "telemetry-routes.toml"
            pack.write_text(
                'schema_version = 1\n'
                '[[routes]]\nhost = "gateway.internal.example"\n'
                'path_pattern = "/v1/projects/[a-z0-9-]+/chat/completions"\n'
                'backend = "openai"\n'
                'label_mode = "exact"\n'
                '[[routes]]\nhost = "tagged.internal.example"\n'
                'path_pattern = "/v1/tenants/[a-z0-9-]+/messages"\n'
                'backend = "anthropic"\n'
                'label = "tagged.internal/messages"\n',
                encoding="utf-8",
            )
            cfg = load_runtime_config(environ={}, overrides={"routes_files": str(pack), "state_dir": str(root)})
            addon = DLP(root / "dlp-stats.json", routes=cfg.routes)
            with patch.dict(os.environ, {SNAPSHOT_ENV: cfg.snapshot()}):
                addon.running()

            secret = "sk-test1234567890abcdefghij"
            for proj, tenant in (("project-alpha-99", "tenant-one"), ("project-beta-88", "tenant-two")):
                req = FakeRequest(
                    host="gateway.internal.example",
                    path=f"/v1/projects/{proj}/chat/completions?tenant={tenant}",
                    content=json.dumps({"messages": [{"role": "user", "content": secret}]}).encode(),
                )
                asyncio.run(addon.request(cast(HTTPFlow, FakeFlow(flow_id=f"f-{proj}", request=req))))

            tagged_req = FakeRequest(
                host="tagged.internal.example",
                path="/v1/tenants/secret-org-77/messages?key=k1",
                content=json.dumps({"messages": [{"role": "user", "content": secret}]}).encode(),
            )
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow(flow_id="f-tagged", request=tagged_req))))

            raw_stats = (root / "dlp-stats.json").read_text(encoding="utf-8")
            for dynamic in ("project-alpha-99", "project-beta-88", "tenant-one", "tenant-two", "secret-org-77", "k1", secret):
                self.assertNotIn(dynamic, raw_stats)
            recent = json.loads(raw_stats)["recent"]
            self.assertEqual(len(recent), 3)
            self.assertEqual(recent[0]["endpoint"], "gateway.internal.example/openai")
            self.assertEqual(recent[1]["endpoint"], "gateway.internal.example/openai")
            self.assertEqual(recent[2]["endpoint"], "tagged.internal/messages")
            self.assertEqual([ev["total"] for ev in recent], [1, 1, 1])

            self.assertEqual(cfg.routes.format_label("unknown.example", "/secret/path?x=1"), "unmapped")
            for host, path, expected_label in (
                ("api.openai.com", "/v1/responses?foo=1", "api.openai.com/v1/responses"),
                ("api.openai.com", "/v1/chat/completions", "api.openai.com/v1/chat/completions"),
                ("api.anthropic.com", "/v1/messages", "api.anthropic.com/v1/messages"),
                ("api.anthropic.com", "/v1/messages/count_tokens", "api.anthropic.com/v1/messages/count_tokens"),
                ("generativelanguage.googleapis.com", "/v1beta/models/private:generateContent?key=x",
                 "generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"),
            ):
                self.assertEqual(DEFAULT_ROUTES.format_label(host, path), expected_label)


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


class FakeMessage:
    def __init__(self, content: bytes | None = b"", headers=None):
        self.content = content
        self.headers = dict(headers or {})
        self.stream: Any = None
        self.http_version: Any = "HTTP/1.1"

    @property
    def raw_content(self) -> bytes | None:
        return self.content


class FakeRequest(FakeMessage):
    def __init__(self, *, method="POST", scheme="https", host="api.openai.com", port=443,
                 path="/v1/responses", content: bytes | None = b"{}", headers=None):
        super().__init__(content=content, headers=headers or {"content-type": "application/json"})
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path
        self.host_header = f"{host}:{port}"
        self.trailers: dict[str, str] | None = None


class FakeFlow:
    def __init__(self, flow_id="flow-1", request=None, response: Any = None, client_conn: Any = None):
        self.id = flow_id
        self.request = request or FakeRequest()
        self.response: Any = response
        self.client_conn: Any = client_conn
        self.metadata: dict[str, Any] = {}


class TransportTests(unittest.TestCase):
    def test_scanner_metrics_exclude_uncommitted_mappings_and_count_empty_cache_hits(self) -> None:
        scanner = Scanner(Policy())
        scanner.vault = SessionVault(max_entries=1)
        for _ in range(2):
            sanitize_request(scanner, b'{"input":"Plain fixture"}', commit=False)
        clean = scanner.cache_metrics()
        self.assertEqual((clean.hits, clean.misses, clean.entries, clean.hit_rate_pct), (1, 1, 1, 50))
        _, mapping = sanitize_request(scanner, b'{"password":"first fixture"}', commit=False)
        self.assertEqual(scanner.vault.metrics().reuse_pct, 0)
        self.assertEqual(scanner.vault.metrics().minted_total, 0)
        scanner.commit_mappings(mapping)
        scanner.commit_mappings(mapping)
        sanitize_request(scanner, b'{"password":"second fixture"}')
        vault = scanner.vault.metrics()
        self.assertEqual((vault.entries, vault.capacity, vault.minted_total, vault.reused_total, vault.evictions_total),
                         (1, 1, 2, 1, 1))
        self.assertEqual(vault.occupancy_pct, 100)
        self.assertAlmostEqual(vault.reuse_pct, 100 / 3)
        scanner.clear_vault()
        scanner.reset_metrics()
        self.assertEqual(scanner.vault.metrics().occupancy_pct, 0)
        self.assertEqual(scanner.vault.metrics().minted_total, 0)
        self.assertEqual(scanner.cache_metrics().hit_rate_pct, 0)

    def test_stats_latency_window_and_endpoint_capacity(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "dlp-stats.json")
            stats.reset()
            latency = stats.data["performance"]["scan_latency_ms"]
            self.assertEqual(latency, {"count": 0, "avg": 0.0, "p95": 0.0, "max": 0.0})
            stats.record_scan(5, 1000)
            stats.record_request({}, endpoint="api.example/v1/first")
            self.assertEqual(latency, {"count": 1, "avg": 1000, "p95": 1000, "max": 1000})
            for value in range(1, 257):
                stats.record_scan(5, float(value))
            for index in range(MAX_ENDPOINT_ENTRIES + 1):
                stats.record_request({}, endpoint=f"api.example/v1/static-{index}")
            self.assertEqual(latency, {"count": 257, "avg": (1000 + sum(range(1, 257))) / 257,
                                       "p95": 244, "max": 1000})
            self.assertEqual(stats.data["performance"]["bytes_scanned_total"], 1285)
            endpoints = stats.data["by_endpoint"]
            self.assertEqual((len(endpoints), endpoints["_other"]["requests"]), (64, 3))
            self.assertEqual(sum(row["requests"] for row in endpoints.values()), stats.data["requests"])

    def test_restored_wire_byte_limits(self) -> None:
        token = "[REDACTED_SECRET_123]"
        original = chr(0x2615) + chr(10) + chr(34)
        payload = {"arguments": json.dumps({"key": token}), "other": token}
        expected = sse_module.dump(restore_json(payload, {token: original}))
        body = json.dumps(payload).encode()
        with patch("agent_dlp.proxy.response_handler.MAX_RESTORED_BYTES", len(expected)):
            restored, result = proxy_response_handler.restore_response_body(body, "identity", "application/json", {token: original})
            self.assertEqual((restored, result.placeholders), (expected, 2))
        with patch("agent_dlp.proxy.response_handler.MAX_RESTORED_BYTES", len(expected) - 1), self.assertRaises(sse_module.OutputLimit):
            proxy_response_handler.restore_response_body(body, "identity", "application/json", {token: original})

    def test_restoration_capacity_recovers_after_overload(self) -> None:
        from contextlib import ExitStack

        token = "[REDACTED_SECRET_123]"
        wire = b'data: {"choices":[{"index":0,"delta":{"content":"[REDACTED_SECRET_123]"}}]}\n\ndata: [DONE]\n\n'

        async def exercise() -> None:
            with ExitStack() as active:
                for _ in range(sse_module.MAX_ACTIVE_RESTORATIONS):
                    active.callback(await sse_module.acquire_restoration_slot())
                # A live stream keeps working while every buffered slot is busy.
                live = sse_module.SSE({token: "synthetic"})
                self.assertIn(b"synthetic", live.transform(wire, final=True))
                self.assertFalse(live.failed)
                with (patch.object(sse_module, "RESTORATION_WAIT_SECONDS", 0.02),
                      self.assertRaises(sse_module.OutputLimit)):
                    await sse_module.acquire_restoration_slot()
                waiting = asyncio.create_task(sse_module.acquire_restoration_slot())
                await asyncio.sleep(0.02)
                self.assertFalse(waiting.done())
            (await asyncio.wait_for(waiting, 5))()
            with ExitStack() as active:
                for _ in range(sse_module.MAX_ACTIVE_RESTORATIONS):
                    active.callback(await sse_module.acquire_restoration_slot())
                cancelled = asyncio.create_task(sse_module.acquire_restoration_slot())
                await asyncio.sleep(0.02)
                cancelled.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await cancelled
            with (patch.object(sse_module, "_RESTORE_SLOTS", BoundedSemaphore(1)) as slots,
                  patch.object(sse_module, "_RESTORE_QUEUE", BoundedSemaphore(1)) as queue):
                slots.acquire()
                queue.acquire()
                with self.assertRaisesRegex(sse_module.OutputLimit, "queue is full"):
                    await sse_module.acquire_restoration_slot()

        asyncio.run(exercise())

    def test_over_budget_substitution_bounds_peak_allocation(self) -> None:
        import tracemalloc

        token = "[REDACTED_SECRET_123]"
        limit = 64 * 1024
        raw = json.dumps([token] * 100).encode()
        mapping = {token: "x" * (limit // 2)}
        tracemalloc.start()
        try:
            with patch("agent_dlp.proxy.response_handler.MAX_RESTORED_BYTES", limit), self.assertRaises(sse_module.OutputLimit):
                proxy_response_handler.restore_response_body(raw, "identity", "application/json", mapping)
            _, peak = tracemalloc.get_traced_memory()
            self.assertLess(peak, 8 * limit)
        finally:
            tracemalloc.stop()

    def test_buffered_sse_failure_replaces_entire_response(self) -> None:
        token = "[REDACTED_SECRET_123]"
        with tempfile.TemporaryDirectory() as folder:
            addon = DLP(Path(folder) / "stats.json")
            wire = b'data: {"text":"[REDACTED_SECRET_123]"}\n\ndata: [DONE]\n\n'
            message = FakeMessage(gzip.compress(wire), {"content-type": "text/event-stream", "content-encoding": "gzip"})
            flow = FakeFlow(response=message)
            addon.mappings[flow.id] = {token: "synthetic" * 20}
            with patch("agent_dlp.dlp.sse.MAX_RESTORED_BYTES", len(wire)):
                asyncio.run(addon.response(cast(HTTPFlow, flow)))
            response = cast(HTTPFlow, flow).response
            assert response is not None
            self.assertEqual(response.status_code, 502)
            assert message.content is not None
            self.assertEqual(json.loads(message.content), {"error": {"code": "restoration_limit"}})
            self.assertNotIn("content-encoding", message.headers)

    def test_stream_budget_includes_prior_events_and_terminal_frame(self) -> None:
        data = b'data: {"text":"fixture"}\n\n'
        end = b"data: [DONE]\n\n"
        for split in range(1, len(data + end)):
            with patch("agent_dlp.dlp.sse.MAX_RESTORED_BYTES", len(data + end) - 1):
                stream = SSE({}, require_terminal=True)
            wire = data + end
            result = stream(wire[:split]) + stream(wire[split:]) + stream(b"")
            self.assertTrue(result.startswith(data + b"event: error"))
            self.assertNotIn(end, result)
            self.assertTrue(stream.limit_exceeded)

    def test_provider_streams_require_completion(self) -> None:
        for transcript in TRANSCRIPTS.values():
            frames = transcript("example")
            stream = SSE({}, require_terminal=True)
            stream(encode_stream(frames[:-1]))
            self.assertIn(b"event: error", stream(b""))
            complete = SSE({}, require_terminal=True)
            wire = encode_stream(frames)
            self.assertEqual(complete(wire) + complete(b""), wire)

    def test_provider_failure_with_fragmented_and_buffered_sse(self) -> None:
        token = "[REDACTED_SECRET_123]"
        for path, transcript in TRANSCRIPTS.items():
            spec = next(route for route in DEFAULT_ROUTES.routes if route.compiled().fullmatch(path))
            protocol = proxy_transport.stream_protocol(spec, path)
            delta = encode_stream(transcript(token)[:1])
            wrong = b'data: {"type":"message_stop"}\n\n'
            if protocol == sse_module.StreamProtocol.ANTHROPIC:
                wrong = b"data: [DONE]\n\n"
            if protocol == sse_module.StreamProtocol.RESPONSES:
                delta = encode_stream([("response.output_text.delta", {
                    "type": "response.output_text.delta", "item_id": "m", "delta": token[:8], "sequence_number": 41,
                })])
            for tail in (wrong, b"data: {broken}\n\n"):
                stream = SSE({token: "fixture"}, require_terminal=True, protocol=protocol)
                wire = delta + tail
                output = b"".join(stream(bytes([c])) for c in wire) + stream(b"")
                self.assertIn(b"malformed_stream", output)
                if protocol == sse_module.StreamProtocol.RESPONSES:
                    self.assertIn(b'"sequence_number":42', output)
                self.assertNotIn(wrong, output)
                self.assertFalse(stream.pending)
                with self.assertRaisesRegex(sse_module.MalformedStream, "malformed_stream"):
                    proxy_response_handler.restore_response_body(
                        wire, "identity", "text/event-stream", {token: "fixture"}, protocol=protocol,
                    )

    def test_sse_all_network_boundaries(self):
        person = "[REDACTED_PERSON_1]"
        secret = "[REDACTED_SECRET_2]"
        originals = {person: "Jan Kowalski", secret: 'Tajne"Haslo123\\folder'}
        event = (
            b": heartbeat\r\nevent: delta\r\n"
            + f'data: {{"text":"Łódź {person}",\r\ndata: "secret":"{secret}"}}'.encode()
            + b"\r\n\r\ndata: [DONE]\n\n"
        )
        for split in range(len(event) + 1):
            with self.subTest(split=split):
                stream = SSE(originals.copy())
                parts = [part for part in (event[:split], event[split:]) if part]
                output = b"".join(map(stream, parts)) + stream(b"")
                data = output.split(b"data: ", 2)[1].splitlines()[0]
                self.assertEqual(json.loads(data), {
                    "text": "Łódź Jan Kowalski", "secret": originals[secret],
                })
                self.assertTrue(output.endswith(b"data: [DONE]\n\n"))
                self.assertFalse(stream.mapping)

    def test_response_arguments_and_scope(self):
        token = "[REDACTED_SECRET_22]"
        unknown = "[REDACTED_OTHER_99]"
        original = 'string "with" \\'
        response = {
            "arguments": json.dumps({"text": token, "include": token, "name": token, "status": token}),
            "id": token,
            "unknown": unknown,
        }
        restored = restore_json(response, {token: original})
        self.assertEqual(
            json.loads(restored["arguments"]),
            {"text": original, "include": original, "name": original, "status": original},
        )
        self.assertEqual(restored["id"], original)
        self.assertEqual(restored["unknown"], unknown)
        self.assertEqual(restore_json(response, {}), response)

    def test_exact_routes(self):
        self.assertEqual(route("api.anthropic.com", "/v1/messages"), 8781)
        self.assertEqual(route("api.openai.com", "/v1/responses"), 8782)
        self.assertEqual(
            route("generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"),
            8783,
        )
        self.assertIsNone(route("chatgpt.com", "/backend-api/codex/responses"))
        self.assertIsNone(route("cloudcode-pa.googleapis.com", "/v1internal:streamGenerateContent?alt=sse"))
        self.assertIsNone(route("evil.api.openai.com", "/v1/responses"))
        self.assertIsNone(route("auth.openai.com", "/oauth/token"))

    def test_walk_scans_tool_content_and_preserves_protocol_metadata(self) -> None:
        seen: list[tuple[str, str]] = []
        payload = {
            "tools": [{
                "type": "function",
                "function": {"name": "shell", "description": "Run command on Windows", "parameters": {
                    "type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"],
                }},
            }],
            "input": [{"role": "user", "content": "Hello"}],
            "prompt_cache_key": "abc-123",
        }
        result = walk(payload, lambda text, key: (seen.append((key, text)), text)[1])
        self.assertEqual(result, payload)
        self.assertEqual(seen, [("description", "Run command on Windows"), ("", "command"), ("content", "Hello")])
        self.assertEqual(Scanner(Policy()).sanitize(payload), (payload, {}))

    def test_strict_json_rejects_sensitive_preserved_fields_before_creating_a_vault(self) -> None:
        scanner = Scanner(Policy())
        canary = "sk-ant-" + "strict-fixture" * 4
        card = int("41" + "1" * 14)
        cases = (
            ("key", {"metadata": {canary: "fixture"}}),
            ("key", {"tools": [{"parameters": {"properties": {canary: {"type": "string"}}}}]}),
            ("number", {"messages": [{"content": [{"input": {"numbers": [card]}}]}]}),
            ("number", {"metadata": {"aPi_KeY": 123.5}}),
            ("metadata field", {"tools": [{"type": "function", "name": canary}]}),
            ("metadata field", {"prompt_cache_key": canary}),
            ("metadata field", {"input": [{"type": "compaction", "encrypted_content": canary}]}),
        )
        for field, payload in cases:
            with self.subTest(field=field):
                with self.assertRaisesRegex(SensitiveJsonField, f"^DLP detected sensitive data in a JSON {field}$"):
                    scanner.sanitize({"password": "earlier fixture", **payload}, scope="strict-test", strict=True)
                self.assertEqual(scanner.active_scopes(), ())
                self.assertEqual(scanner.sanitize(payload, commit=False), (payload, {}))

    def test_schema_metadata_skips_do_not_apply_to_nested_examples_or_tool_payloads(self) -> None:
        scanner = Scanner(Policy())
        canary = "sk-ant-" + "schema-fixture" * 4
        schema = {
            "type": "object",
            "properties": {"type": {"type": "string"}, "children": {"items": {"type": "string"}}},
            "default": {"type": canary},
            "examples": [{"type": canary}],
        }
        cases = (
            {"tools": [{"name": "lookup", "input_schema": schema}]},
            {"tools": [{"type": "function", "function": {"name": "lookup", "parameters": schema}}]},
            {"text": {"format": {"type": "json_schema", "name": "fixture", "schema": schema}}},
            {"tools": [{"functionDeclarations": [{"name": "lookup", "parametersJsonSchema": schema}]}]},
            {"generationConfig": {"responseJsonSchema": schema}},
            {"contents": [{"parts": [{"functionCall": {"name": "lookup", "args": {"type": canary}}}]}]},
        )
        for strict in (False, True):
            for index, payload in enumerate(cases):
                with self.subTest(strict=strict, case=index):
                    clean, mapping = scanner.sanitize(payload, commit=False, strict=strict)
                    self.assertNotIn(canary, json.dumps(clean))
                    self.assertEqual(set(mapping.values()), {canary})
                    self.assertEqual(restore_json(clean, mapping), payload)

    def test_walk_scopes_skips_to_scalar_protocol_leaves_and_scans_nested_payloads(self) -> None:
        scanner = Scanner(Policy())
        ant_canary = "sk-ant-" + "fixture" * 5
        dsn_pass = "fixture-dsn-" + "99"
        dsn = f"postgres://admin:{dsn_pass}@10.0.0.8:5432/db"
        user_path = "/Users/Alice/secrets.txt"
        reasoning_canary = "sk-test1234567890abcdefghij"
        payload = {
            "model": "gpt-5-codex",
            "reasoning": {"effort": "high", "summary": "auto"},
            "systemInstruction": {"role": "system", "parts": [{"text": "Follow instructions"}]},
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
            },
            "tool_choice": {"type": "function", "function": {"name": "lookup"}},
            "client_metadata": {"api_key": ant_canary, "status": dsn},
            "tool_output": {"status": dsn, "include": [user_path], "id": ant_canary},
            "messages": [
                {"role": "assistant", "reasoning": f"Using key {reasoning_canary}"},
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_01",
                            "name": "grep",
                            "input": {
                                "include": [user_path],
                                "name": ant_canary,
                                "id": dsn,
                                "status": "ok",
                            },
                        }
                    ],
                },
            ],
            "contents": [
                {
                    "role": "model",
                    "parts": [
                        {"functionCall": {"name": "read_file", "args": {"include": user_path, "id": ant_canary}}},
                        {"functionResponse": {"name": "read_file", "response": {"status": dsn}}},
                    ],
                }
            ],
        }
        sanitized, mapping = scanner.sanitize(payload)
        dumped = json.dumps(sanitized)
        for canary in (ant_canary, dsn_pass, dsn, user_path, reasoning_canary):
            self.assertNotIn(canary, dumped)
        self.assertEqual(sanitized["reasoning"]["effort"], "high")
        self.assertEqual(sanitized["tool_choice"]["function"]["name"], "lookup")
        self.assertEqual(sanitized["messages"][1]["content"][0]["id"], "toolu_01")
        self.assertEqual(sanitized["messages"][1]["content"][0]["name"], "grep")
        self.assertEqual(sanitized["contents"][0]["parts"][0]["functionCall"]["name"], "read_file")
        self.assertEqual(restore_json(sanitized, mapping), payload)

    def test_restore_json_restores_tool_calls_and_snapshots_with_protocol_named_keys(self) -> None:
        scanner = Scanner(Policy())
        user_path = "/Users/Alice/app.py"
        canary = "sk-test1234567890abcdefghij"
        request_payload = {"messages": [{"role": "user", "content": f"Check {user_path} with {canary}"}]}
        _, mapping = scanner.sanitize(request_payload)
        by_orig = {orig: tok for tok, orig in mapping.items()}
        tok_path = f"/Users/{by_orig['Alice']}/app.py"
        tok_canary = by_orig[canary]
        response_payload = {
            "id": "resp_01",
            "status": "completed",
            "output": [
                {
                    "type": "function_call",
                    "id": "fc_01",
                    "name": "grep",
                    "arguments": json.dumps({
                        "include": tok_path,
                        "name": tok_canary,
                        "id": tok_path,
                        "status": tok_canary,
                    }),
                }
            ],
        }
        restored = restore_json(response_payload, mapping)
        args = json.loads(restored["output"][0]["arguments"])
        self.assertEqual(args, {"include": user_path, "name": canary, "id": user_path, "status": canary})
        self.assertEqual(restored["id"], "resp_01")
        self.assertEqual(restored["status"], "completed")

    def test_dlp_stats_counts_categories_without_values(self):
        mapping = {
            "[REDACTED_SECRET_1]": "sk-super-secret",
            "[REDACTED_PERSON_2]": "Jan Kowalski",
            "[REDACTED_LITERAL_3]": "[REDACTED_FAKE_1]",
        }
        self.assertEqual(count_redactions(mapping), {"SECRET": 1, "PERSON": 1})
        with tempfile.TemporaryDirectory() as folder:
            stats_path = Path(folder) / "dlp-stats.json"
            stats = DLPStats(stats_path)
            stats.reset()
            stats.record_request(mapping)
            stats.record_request({})
            stats.record_outcome("rejected")
            raw = stats_path.read_text(encoding="utf-8")
            self.assertNotIn("sk-super-secret", raw)
            self.assertNotIn("Jan Kowalski", raw)
            saved = json.loads(raw)
            self.assertEqual(saved["requests"], 2)
            self.assertEqual(saved["requests_with_redactions"], 1)
            self.assertEqual(saved["secrets_total"], 1)
            self.assertEqual(saved["redactions_total"], 2)
            self.assertEqual(saved["rejected"], 1)
            self.assertEqual(saved["by_kind"], {"PERSON": 1, "SECRET": 1})
            dlp_text = "\n".join(format_dlp_stats(stats_path))
            self.assertIn("Secrets", dlp_text)
            self.assertIn("Categories: PERSON=1, SECRET=1", dlp_text)
        headroom_text = "\n".join(format_headroom_stats([
            ("openai", 8782, {
                "source": "live", "requests": 2, "compressed": 2,
                "tokens_before": 1000, "tokens_saved": 250, "compression_pct": 25.0,
                "saved_usd": 0.125,
            }),
        ]))
        self.assertIn("Tokens In", headroom_text)
        self.assertIn("25.00%", headroom_text)
        self.assertIn("Saved $", headroom_text)
        self.assertIn("$0.1250", headroom_text)

    def test_format_headroom_stats_renders_na_for_unpriced_savings(self) -> None:
        lines = format_headroom_stats([
            ("anthropic", 8781, {
                "source": "live", "requests": 0, "compressed": 0,
                "tokens_before": 0, "tokens_saved": 0, "compression_pct": 0.0,
                "saved_usd": 0.0,
            }),
            ("openai", 8782, {
                "source": "live", "requests": 62, "compressed": 62,
                "tokens_before": 5045919, "tokens_saved": 786588, "compression_pct": 15.59,
                "saved_usd": 0.0,
            }),
        ])
        by_name = {line.split()[0]: line for line in lines[3:] if line.strip() and not line.startswith("-")}
        self.assertTrue(by_name["anthropic"].endswith("$0.0000"))
        self.assertTrue(by_name["openai"].endswith("n/a"))
        self.assertTrue(by_name["total"].endswith("n/a"))

        log_lines = format_headroom_stats([
            ("openai", 8782, {
                "source": "logs", "requests": 2, "compressed": 1,
                "tokens_before": 100, "tokens_saved": 10, "compression_pct": 10.0,
                "saved_usd": 0.0,
            }),
        ])
        log_by_name = {line.split()[0]: line for line in log_lines[3:] if line.strip() and not line.startswith("-")}
        self.assertTrue(log_by_name["openai"].endswith("n/a"))
        self.assertTrue(log_by_name["total"].endswith("n/a"))

    def test_stack_stats_watch_validates_and_stops_on_interrupt(self):
        with self.assertRaises(RuntimeError):
            stack_stats.stats(watch=0)
        printed: list[str] = []
        with (
            patch.object(stack_stats, "format_stats_snapshot", return_value="SNAPSHOT"),
            patch.object(stack_stats.time, "sleep", side_effect=KeyboardInterrupt),
            patch("builtins.print", side_effect=lambda *a, **kw: printed.append(str(a[0]))),
        ):
            stack_stats.stats(watch=1.5)
        self.assertEqual(len(printed), 1)
        self.assertIn("SNAPSHOT", printed[0])
        self.assertIn("every 1.5s", printed[0])

    def test_headroom_live_stats_includes_codex_ws_savings(self) -> None:
        payload = json.dumps({
            "summary": {
                "api_requests": 10,
                "compression": {"requests_compressed": 10, "total_tokens_before": 3000, "total_tokens_saved_all_layers": 100},
                "codex_ws": {"units_total": 50, "units_modified": 10, "tokens_saved": 900},
                "cost": {"total_saved_usd": 0.0},
            },
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: payload))))):
            live = stack_stats.headroom_live_stats(8782)
        assert live is not None
        self.assertEqual((live["tokens_before"], live["tokens_saved"]), (3900, 1000))
        self.assertAlmostEqual(live["compression_pct"], 1000 * 100.0 / 3900, places=4)

        invalid_ws = json.dumps({
            "summary": {
                "api_requests": 1,
                "compression": {"requests_compressed": 1, "total_tokens_before": 100, "total_tokens_saved_all_layers": 20},
                "codex_ws": {"tokens_saved": -5},
            },
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: invalid_ws))))):
            live_invalid = stack_stats.headroom_live_stats(8782)
        assert live_invalid is not None
        self.assertEqual((live_invalid["tokens_before"], live_invalid["tokens_saved"]), (100, 20))

    def test_headroom_live_stats_enriched_and_aggregation(self) -> None:
        full_payload = json.dumps({
            "summary": {
                "mode": "token",
                "api_requests": 12,
                "compression": {"requests_compressed": 10, "total_tokens_before": 100000, "total_tokens_saved_all_layers": 12000},
                "cost": {"total_saved_usd": 0.30},
            },
            "tokens": {"new_input_tokens": 80000, "new_input_savings_percent": 13.04},
            "prefix_cache": {
                "totals": {"cache_read_tokens": 1200000, "hit_rate": 93.75, "bust_count": 0, "net_savings_usd": 0.21},
            },
        }).encode("utf-8")
        second_payload = json.dumps({
            "summary": {
                "mode": "token",
                "api_requests": 4,
                "compression": {"requests_compressed": 4, "total_tokens_before": 20000, "total_tokens_saved_all_layers": 2500},
                "cost": {"total_saved_usd": 0.05},
            },
            "tokens": {"new_input_tokens": 18239, "new_input_savings_percent": 12.05},
            "prefix_cache": {
                "totals": {"cache_read_tokens": 250752, "hit_rate": 93.22, "bust_count": 1, "net_savings_usd": 0.0511},
            },
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: full_payload))))):
            live = stack_stats.headroom_live_stats(8782)
        assert live is not None
        self.assertEqual(live["mode"], "token")
        self.assertEqual((live["new_input_tokens"], live["cache_read_tokens"], live["cache_busts"]), (80000, 1200000, 0))
        self.assertAlmostEqual(live["new_input_savings_pct"], 13.04)
        self.assertAlmostEqual(live["cache_hit_rate_pct"], 93.75)
        self.assertAlmostEqual(live["cache_savings_usd"], 0.21)

        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: second_payload))))):
            live2 = stack_stats.headroom_live_stats(8781)
        assert live2 is not None
        report = stack_stats.headroom_report([("anthropic", 8781, live2), ("openai", 8782, live), ("google", 8783, None)])
        totals = report["totals"]
        self.assertEqual((totals["cache_read_tokens"], totals["new_input_tokens"], totals["cache_busts"]), (1450752, 98239, 1))
        self.assertAlmostEqual(totals["cache_hit_rate_pct"], 1450752 * 100.0 / (1450752 + 98239), places=4)
        self.assertAlmostEqual(totals["new_input_savings_pct"], 14500 * 100.0 / (98239 + 14500), places=4)
        self.assertAlmostEqual(totals["cache_savings_usd"], 0.2611, places=4)
        rendered = "\n".join(stack_stats_render.render_headroom(report))
        self.assertIn("Prefix cache: 93.7% hit (1,450,752 cached / 98,239 new) | 1 busts | New-input compression: 12.9% | Cache saved: $0.2611", rendered)

        # Partial/invalid types and zero denominators stay None and render cleanly.
        bad_payload = json.dumps({
            "summary": {"api_requests": 1, "mode": 123},
            "tokens": {"new_input_tokens": 0, "new_input_savings_percent": -1.0},
            "prefix_cache": {"totals": {"cache_read_tokens": 0, "hit_rate": float("nan") if False else "bad", "bust_count": True, "net_savings_usd": "nope"}},
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: bad_payload))))):
            zero_live = stack_stats.headroom_live_stats(8782)
        assert zero_live is not None
        self.assertIsNone(zero_live["mode"])
        self.assertIsNone(zero_live["cache_busts"])
        zero_report = stack_stats.headroom_report([("openai", 8782, zero_live)])
        self.assertIsNone(zero_report["totals"]["cache_hit_rate_pct"])
        self.assertIsNone(zero_report["totals"]["new_input_savings_pct"])
        zero_rendered = "\n".join(stack_stats_render.render_headroom(zero_report))
        self.assertIn("Prefix cache: 0 cached", zero_rendered)

        offline_rendered = "\n".join(format_headroom_stats([("openai", 8782, None)]))
        self.assertNotIn("Prefix cache:", offline_rendered)
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: b"[]"))))):
            self.assertIsNone(stack_stats.headroom_live_stats(8782))

    def test_stats_export_and_pre_stop_capture(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cfg = runtime_config.RuntimeConfig(mode=Mode.DLP_ONLY, state_dir=root)
            dlp_stats = DLPStats(cfg.stats_file)
            dlp_stats.reset()
            dlp_stats.record_request({"[REDACTED_SECRET_1]": "synthetic fixture"}, endpoint="api.openai.com/v1/responses")
            export_path = root / "exports" / "run-01.json"

            with redirect_stdout(out := StringIO()):
                self.assertEqual(agent_dlp.main(["--mode", "dlp-only", "--state-dir", str(root), "stats", "--export", str(export_path)]), 0)
            self.assertIn("DLP", out.getvalue())
            exported = json.loads(export_path.read_text(encoding="utf-8"))
            self.assertIn("collected_at", exported)
            self.assertEqual(exported["dlp"]["requests"], 1)
            self.assertEqual([p.name for p in export_path.parent.iterdir()], ["run-01.json"])

            with redirect_stdout(json_out := StringIO()):
                stack_stats.stats(recent=0, config=cfg, json_output=True, export_path=export_path)
            self.assertEqual(json.loads(json_out.getvalue())["dlp"]["requests"], 1)

            # Invalid CLI combinations on stack/manager.py entry point.
            for bad_argv in (["--export", str(export_path)], ["--save-stats", str(export_path)]):
                with (
                    patch.object(sys, "argv", [str(ROOT / "src" / "agent_dlp" / "stack" / "manager.py"), "start", *bad_argv]),
                    redirect_stderr(StringIO()),
                    self.assertRaises(SystemExit) as exc,
                ):
                    run_path(sys.argv[0], run_name="__main__")
                self.assertEqual(exc.exception.code, 2)

            # Pre-stop automatic capture when owned processes are running.
            state_path = root / "processes.json"
            write_state(state_path, StackState(
                config=cfg.fingerprint(), mode=Mode.DLP_ONLY, phase=Phase.READY,
                processes=[{"pid": 42, "created": 100.0, "name": "mitmdump", "port": cfg.proxy_port}],
            ))
            events_order: list[str] = []

            def fake_terminate(owners: object, stop_cfg: object) -> None:
                events_order.append("terminate")
                self.assertTrue((root / "last-run-stats.json").is_file())

            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack, "_terminate", side_effect=fake_terminate),
            ):
                stack.stop(cfg)
            self.assertEqual(events_order, ["terminate"])
            captured = json.loads((root / "last-run-stats.json").read_text(encoding="utf-8"))
            self.assertIn("collected_at", captured)
            self.assertEqual(captured["dlp"]["requests"], 1)

            # Repeated stop when already stopped does not overwrite last-run-stats.json.
            (root / "last-run-stats.json").write_text('{"marker": "keep"}', encoding="utf-8")
            with patch.object(stack, "STATE", state_path), patch.object(stack_health, "owned_processes", return_value={}):
                stack.stop(cfg)
            self.assertEqual(json.loads((root / "last-run-stats.json").read_text(encoding="utf-8")), {"marker": "keep"})

            # --save-stats writes to explicit path and fails open if probe raises.
            custom_save = root / "custom-stop.json"
            write_state(state_path, StackState(
                config=cfg.fingerprint(), mode=Mode.DLP_ONLY, phase=Phase.READY,
                processes=[{"pid": 42, "created": 100.0, "name": "mitmdump", "port": cfg.proxy_port}],
            ))
            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack, "_terminate") as term_mock,
            ):
                stack.stop(cfg, save_stats=custom_save)
            term_mock.assert_called_once()
            self.assertTrue(custom_save.is_file())

            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack_stats, "collect_stats", side_effect=OSError("probe failed")),
                patch.object(stack, "_terminate") as term_fail_open,
            ):
                stack.stop(cfg, save_stats=root / "missing.json")
            term_fail_open.assert_called_once()
            self.assertFalse((root / "missing.json").exists())

    def test_read_dlp_report_retries_transient_permission_error(self) -> None:
        body = json.dumps({"schema_version": 2, "requests": 3})
        calls = 0

        def flaky_read(self_path: Path, *args: Any, **kwargs: Any) -> str:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise PermissionError("sharing violation")
            return body

        with patch.object(Path, "read_text", autospec=True, side_effect=flaky_read), patch.object(stack_fs.time, "sleep") as sleep_mock:
            report = stack_dlp_stats.read_dlp_report(Path("dlp-stats.json"), 8)
        self.assertTrue(report["available"])
        self.assertEqual(report["requests"], 3)
        self.assertEqual(calls, 3)
        self.assertEqual(sleep_mock.call_count, 2)

        with (
            patch.object(Path, "read_text", side_effect=PermissionError("locked")),
            patch.object(stack_fs.time, "sleep") as sleep_fail,
            self.assertRaisesRegex(RuntimeError, "unreadable or corrupt"),
        ):
            stack_dlp_stats.read_dlp_report(Path("dlp-stats.json"), 8)
        self.assertEqual(sleep_fail.call_count, 4)

    def test_stack_registry_stays_checkout_scoped_and_atomic_io_retries(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            registry = root / "checkout-logs" / "processes.json"
            cfg = replace(DEFAULT_CONFIG, state_dir=root / "custom-state")
            with patch.object(stack, "STATE", registry):
                with stack.stack_lock():
                    self.assertTrue((registry.parent / "stack.lock").is_file())
                    self.assertFalse((cfg.state_dir / "stack.lock").exists())
                self.assertEqual(stack.status(cfg)["state"], Phase.STOPPED)

                original = StackState(config=cfg.fingerprint(), phase=Phase.STARTING, processes=[])
                fake_proc = Mock(pid=4242, poll=Mock(return_value=None))
                with patch.object(stack_health, "process_identity", return_value={"pid": 4242, "created": 100.0}):
                    updated = stack._record_service(original, "mitmdump", cfg.proxy_port, fake_proc, cfg)
                self.assertEqual(original.processes, [])
                self.assertEqual(len(updated.processes), 1)
                self.assertEqual(read_state(registry).processes, updated.processes)
                self.assertFalse((cfg.state_dir / "processes.json").exists())

            target = root / "export.json"
            with (
                patch.object(Path, "replace", autospec=True, side_effect=[PermissionError("busy"), target]) as replace_mock,
                patch.object(stack_fs.time, "sleep") as sleep_mock,
            ):
                written = stack_fs.write_json_atomic(target, {"ok": True}, allow_nan=False)
            self.assertEqual(written, target)
            self.assertEqual(replace_mock.call_count, 2)
            self.assertEqual(sleep_mock.call_count, 1)

    def test_disable_script_reload_cancels_active_watchers(self) -> None:
        active_task = Mock(done=Mock(return_value=False))
        finished_task = Mock(done=Mock(return_value=True))
        loader = SimpleNamespace(addons=[
            SimpleNamespace(reloadtask=active_task),
            SimpleNamespace(reloadtask=finished_task),
            SimpleNamespace(reloadtask=None),
        ])
        addons = Mock(get=Mock(return_value=loader))
        fake_ctx = SimpleNamespace(master=SimpleNamespace(addons=addons))
        with patch.object(dlp_headroom_addon, "ctx", fake_ctx):
            dlp_headroom_addon._disable_script_reload()
        addons.get.assert_called_once_with("scriptloader")
        active_task.cancel.assert_called_once()
        finished_task.cancel.assert_not_called()

        with patch.object(dlp_headroom_addon, "ctx", SimpleNamespace(master=None)):
            dlp_headroom_addon._disable_script_reload()

    def test_ready_rejects_proxy_after_addon_script_error(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cfg = runtime_config.RuntimeConfig(state_dir=Path(folder))
            log = cfg.state_dir / "mitmdump.log"
            with patch.object(stack_health, "listening", return_value=True):
                self.assertFalse(stack_health.ready(cfg.proxy_port, cfg, scanner_started=False))
                self.assertTrue(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("DLP scanners ready\n", encoding="utf-8")
                self.assertTrue(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("DLP scanners ready\nerror in script addon.py\n", encoding="utf-8")
                self.assertFalse(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("DLP scanners ready\nAddon error: duplicate\n", encoding="utf-8")
                self.assertFalse(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("error in script addon.py\nDLP scanners ready\n", encoding="utf-8")
                self.assertTrue(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))

    def test_stack_ensure_starts_only_when_not_ready(self):
        with (patch.object(stack, "status", side_effect=[{"state": Phase.STOPPED}, {"state": Phase.READY}]),
              patch.object(stack, "start") as start_mock):
            stack.ensure()
            start_mock.assert_called_once_with(DEFAULT_CONFIG)
            start_mock.reset_mock()
            stack.ensure()
            start_mock.assert_not_called()

    def test_stack_detects_exit_of_previously_ready_service(self) -> None:
        ready_child = cast(Popen[bytes], Mock(poll=Mock(side_effect=[None, 1])))
        pending_child = cast(Popen[bytes], Mock(poll=Mock(return_value=None)))
        children = [("openai", 8782, ready_child), ("mitmdump", 8080, pending_child)]
        with (
            patch.object(stack, "_service_ready", side_effect=lambda pid, port, config, timeout: port == 8782) as ready_mock,
            patch.object(stack.time, "sleep"),
            self.assertRaisesRegex(RuntimeError, "openai exited"),
        ):
            stack.wait_until_ready(children)
        self.assertEqual(ready_mock.call_count, 2)

    def test_recent_redactions_feed_caps_events_tokens_and_hides_values(self):
        with tempfile.TemporaryDirectory() as folder:
            stats_path = Path(folder) / "dlp-stats.json"
            dlp_stats = DLPStats(stats_path)
            dlp_stats.reset()
            for idx in range(MAX_RECENT_EVENTS + 3):
                mapping = {
                    f"[REDACTED_SECRET_{idx}_{slot}]": f"raw-secret-{idx}-{slot}"
                    for slot in range(MAX_EVENT_TOKENS + 2)
                }
                mapping[f"[REDACTED_LITERAL_{idx}]"] = "literal-placeholder"
                dlp_stats.record_request(mapping, endpoint=f"api.openai.com/v1/responses-{idx}")
            dlp_stats.record_request({}, endpoint="api.openai.com/v1/clean")

            raw = stats_path.read_text(encoding="utf-8")
            self.assertNotIn("raw-secret-", raw)
            self.assertNotIn("literal-placeholder", raw)
            saved = json.loads(raw)
            recent = saved["recent"]
            self.assertEqual(len(recent), MAX_RECENT_EVENTS)
            self.assertEqual(recent[0]["endpoint"], "api.openai.com/v1/responses-3")
            self.assertEqual(recent[-1]["endpoint"], f"api.openai.com/v1/responses-{MAX_RECENT_EVENTS + 2}")
            self.assertEqual(recent[-1]["total"], MAX_EVENT_TOKENS + 2)
            self.assertEqual(len(recent[-1]["tokens"]), MAX_EVENT_TOKENS)
            self.assertTrue(all("_LITERAL_" not in tok for tok in recent[-1]["tokens"]))

            rendered = "\n".join(format_dlp_stats(stats_path, recent_limit=2))
            self.assertIn("Recent Redactions", rendered)
            self.assertIn(f"api.openai.com/v1/responses-{MAX_RECENT_EVENTS + 2}", rendered)
            self.assertNotIn("api.openai.com/v1/responses-3", rendered.split("Recent Redactions")[1])
            self.assertIn(f"(+{MAX_EVENT_TOKENS} more)", rendered)
            self.assertNotIn("raw-secret-", rendered)

            hidden = "\n".join(format_dlp_stats(stats_path, recent_limit=0))
            self.assertNotIn("Recent Redactions", hidden)
            with self.assertRaises(RuntimeError):
                stack_stats.stats(recent=-1)


class DlpHookTests(unittest.TestCase):
    def test_cancelled_response_keeps_snapshot_until_worker_done(self) -> None:
        async def scenario(folder: str, fail: bool) -> None:
            addon = self._make_addon(folder)
            started, resume = Event(), Event()
            snapshots: list[dict[str, str]] = []

            def paused(*args: Any) -> tuple[bytes, proxy_telemetry.Restoration]:
                snapshots.append(args[3])
                started.set()
                if not resume.wait(5) or fail:
                    raise ValueError("fixture")
                return b"{}", proxy_telemetry.Restoration()

            response = Response.make(200, b"{}")
            response.encode("gzip")
            with patch.object(proxy_response_handler, "restore_response_body", side_effect=paused):
                task = asyncio.create_task(addon._restore_flow_response(
                    response, "application/json", {"placeholder": "fixture"}, scope=None,
                    protocol=sse_module.StreamProtocol.GENERIC,
                ))
                try:
                    self.assertTrue(await asyncio.to_thread(started.wait, 3))
                    charged = addon.resource_metrics()["restoration_snapshot_bytes"]
                    self.assertGreater(charged, 0)
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                    self.assertEqual(addon.resource_metrics()["restoration_snapshot_bytes"], charged)
                    self.assertEqual(snapshots[0]["placeholder"], "fixture")
                finally:
                    resume.set()
                for _ in range(100):
                    if not snapshots[0]:
                        break
                    await asyncio.sleep(0.01)
                self.assertFalse(snapshots[0])
                self.assertEqual(addon.resource_metrics()["restoration_snapshot_bytes"], 0)

        with tempfile.TemporaryDirectory() as folder:
            for fail in (True, False):
                asyncio.run(scenario(folder, fail))

    def test_stalled_event_writer_does_not_block_flows(self) -> None:
        async def scenario(root: Path) -> None:
            path = root / "events.jsonl"
            stats = DLPStats(root / "stats.json", event_log=path)
            started, resume = Event(), Event()
            writer = proxy_events.EventLogWriter
            write = writer.write_lines

            def paused(target: proxy_events.EventLogWriter, lines: Sequence[bytes]) -> None:
                started.set()
                if not resume.wait(5):
                    raise TimeoutError
                write(target, lines)

            with patch.object(writer, "write_lines", paused), patch.object(proxy_events, "MAX_PENDING_EVENTS", 2):
                event = proxy_events.FlowEvent(outcome="protected")
                try:
                    await asyncio.wait_for(stats.record_outcome_async("requests", event=event), 1)
                    self.assertTrue(await asyncio.to_thread(started.wait, 1))
                    for _ in range(4):
                        await stats.record_outcome_async("requests", event=event)
                    self.assertEqual(stats.data["event_log_dropped"], 2)
                finally:
                    resume.set()
                    if stats._background_flush is not None:
                        await stats._background_flush
                self.assertEqual(len(path.read_bytes().splitlines()), 3)

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(scenario(Path(folder)))

    def test_event_log_backlog_limits_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "events.jsonl"
            stats = DLPStats(root / "stats.json", event_log=path, max_event_log_bytes=600)
            event = proxy_events.FlowEvent(outcome="protected")
            with (
                patch.object(proxy_events, "MAX_PENDING_EVENTS", 2),
                patch.object(stats, "_schedule_flush"),
            ):
                for _ in range(4):
                    stats.record_outcome_deferred("requests", event=event)
                self.assertEqual(stats.data["event_log_dropped"], 2)
            stats._flush_pending()
            self.assertLessEqual(path.stat().st_size, 600)
            self.assertTrue(path.with_name("events.jsonl.1").exists())
            with patch.object(proxy_events, "MAX_PENDING_EVENT_BYTES", 10):
                stats.record_outcome("requests", event=event)
            stats.record_outcome("requests", event=replace(event, endpoint="recovered"))
            self.assertIn("recovered", path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(stats.path.read_text(encoding="utf-8"))["event_log_dropped"], 3)

    def test_rewrites_invalidate_body_metadata_only_when_changed(self) -> None:
        headers = dict.fromkeys(("Content-Digest", "Content-MD5", "Signature", "Signature-Input"), "fixture")
        request = Request.make("POST", "https://example.invalid/", b"before", {**headers})
        proxy_transport.prepare_origin(request, 443, b"before")
        self.assertTrue(all(name in request.headers for name in headers))
        proxy_transport.prepare_origin(request, 443, b"after")
        self.assertFalse(any(name in request.headers for name in headers))
        response = Response.make(200, b"before", {**headers, "ETag": '"original"'})
        proxy_transport.replace_body(response, b"before")
        self.assertIn("etag", response.headers)
        proxy_transport.replace_body(response, b"after")
        self.assertNotIn("etag", response.headers)
        self.assertFalse(any(name in response.headers for name in headers))
        self.assertEqual(response.headers["content-length"], "5")

    def test_session_chmod_failure_checks_actual_permissions(self) -> None:
        from agent_dlp.proxy import session

        path = Path("sessions")
        with (
            patch.object(session, "os", SimpleNamespace(name="posix", geteuid=lambda: 42)),
            patch.object(Path, "chmod", side_effect=PermissionError),
            patch.object(Path, "lstat") as info,
        ):
            info.return_value = SimpleNamespace(st_uid=42, st_mode=0o40700)
            session._chmod_owner(path, 0o700)
            info.return_value.st_mode = 0o40755
            with self.assertRaisesRegex(PermissionError, "owner-only"):
                session._chmod_owner(path, 0o700)
            info.return_value.st_uid = 77
            with self.assertRaisesRegex(PermissionError, "owner"):
                session._chmod_owner(path, 0o700)

    def test_stats_warmup_and_overlapping_terminal_hooks(self) -> None:
        async def exercise(addon: DLP) -> None:
            body = b'{"password":"synthetic fixture"}'
            first = FakeFlow("stream", FakeRequest(content=gzip.compress(body), headers={
                "content-type": "application/json", "content-encoding": "gzip",
            }))
            second = FakeFlow("clean", FakeRequest(content=b"{}"))
            await asyncio.gather(*(addon.request(cast(HTTPFlow, flow)) for flow in (first, second)))
            self.assertEqual(addon.stats.data["in_flight"], 2)
            token = next(iter(addon.mappings[first.id]))
            first.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, first))
            stream = first.response.stream
            cut = len(token) // 2
            self.assertNotIn(token[:cut].encode(), b"".join(stream(self._stats_delta(token[:cut]))))
            output = b"".join(stream(self._stats_delta(token[cut:], extra=token)))
            self.assertEqual(output.count(b"synthetic fixture"), 2)
            malformed = f"data: {{ {token}\n\n".encode()
            self.assertIn(b"event: error", b"".join(stream(malformed)))
            addon.error(cast(HTTPFlow, first))
            addon.error(cast(HTTPFlow, first))
            await addon.response(cast(HTTPFlow, first))
            self.assertEqual(addon.stats.data["in_flight"], 1)
            self.assertEqual(stream.inner.mapping, {})
            second.response = FakeMessage(content=b'{"output":"clean"}', headers={"content-type": "application/json"})
            await addon.response(cast(HTTPFlow, second))
            self.assertEqual(second.response.content, b'{"output":"clean"}')
            self.assertFalse(addon.mappings)
            persisted = json.loads(addon.stats.path.read_bytes())
            self.assertEqual(persisted["in_flight"], 0)
            self.assertEqual(persisted["performance"]["bytes_scanned_total"], len(body) + 2)
            self.assertEqual(persisted["restoration"], {
                "responses_json": 1, "responses_sse": 1, "placeholders_restored_total": 2,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 1, "sse_abort": 1, "output_limit": 0},
            })

        with tempfile.TemporaryDirectory() as folder:
            addon = DLP(Path(folder) / "dlp-stats.json")
            addon.running()
            baseline = json.loads(addon.stats.path.read_bytes())
            self.assertEqual(baseline["schema_version"], 2)
            self.assertNotIn("fingerprint_prefix", baseline["policy"])
            self.assertEqual(baseline["requests"], 0)
            self.assertEqual(baseline["vault"]["minted_total"], 0)
            cache = baseline["performance"]["span_cache"]
            self.assertEqual((cache["hits"], cache["misses"]), (0, 0))
            asyncio.run(exercise(addon))

    @staticmethod
    def _stats_delta(text: str, *, extra: str = "") -> bytes:
        frame = {"type": "response.output_text.delta", "item_id": "item", "delta": text, "extra": extra}
        return b"data: " + json.dumps(frame).encode() + b"\n\n"

    def test_sse_discards_substitutions_from_aborted_chunk(self) -> None:
        token = "[REDACTED_SECRET_123]"
        frame = self._stats_delta(token)
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for overflow in (b"x" * (len(frame) + 1), self._stats_delta(token[:12])):
                self._assert_aborted_stream(addon, token, frame, overflow)
            self.assertEqual(addon.stats.data["restoration"], {
                "responses_json": 0, "responses_sse": 2, "placeholders_restored_total": 4,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 0, "sse_abort": 2, "output_limit": 2},
            })

    def _assert_aborted_stream(self, addon: DLP, token: str, frame: bytes, overflow: bytes) -> None:
        stream = SSE({token: "synthetic fixture"}, max_pending_channels=0)
        response = FakeMessage(headers={"content-type": "text/event-stream"})
        response.stream = stream
        flow = cast(HTTPFlow, FakeFlow(response=response))
        addon.mappings[flow.id] = {}
        with patch("agent_dlp.dlp.sse.MAX_BODY", len(frame)), self.assertLogs("ai-dlp"):
            self.assertIn(b"synthetic fixture", stream(frame))
            failed = stream(frame + overflow)
            self.assertIn(b"synthetic fixture", failed)
            self.assertIn(b"event: error", failed)
            self.assertEqual(stream(frame), b"")
        addon.error(flow)
        asyncio.run(addon.response(flow))
        self.assertTrue(stream.aborted)
        self.assertEqual(stream.restored_placeholders, 2)
        self.assertFalse(stream.mapping or stream.pending or stream.buffer or addon.mappings)

    def _make_addon(self, folder: str) -> DLP:
        addon = DLP(Path(folder) / "dlp-stats.json")
        addon.scanner = Scanner(Policy())
        return addon

    def _run_http_request(
        self, addon: DLP, body: bytes, *, connection_error: str | None = None,
    ) -> tuple[HTTPFlow, list[tuple[str, int]], list[bytes]]:
        """Run mitmproxy's HTTP state machine with an in-memory downstream."""
        config = options.Options()
        config.add_option("stream_large_bodies", str | None, None, "")
        config.add_option("body_size_limit", str | None, None, "")
        config.add_option("validate_inbound_headers", bool, True, "")
        context = Context(connection.Client(peername=("127.0.0.1", 1), sockname=("127.0.0.1", 8080)), config)
        proxy_http.HttpLayer(context, proxy_http.HTTPMode.regular)
        stream = proxy_http.HttpStream(context, 1)
        request = Request.make("POST", "https://api.openai.com/v1/responses", body, {
            "content-type": "application/json",
        })
        pending: deque[events.Event] = deque([
            events.Start(), RequestHeaders(1, request, end_stream=False),
            RequestData(1, body), RequestEndOfMessage(1),
        ])
        destinations: list[tuple[str, int]] = []
        downstream: list[bytes] = []
        while pending:
            for command in stream.handle_event(pending.popleft()):
                match command:
                    case HttpRequestHook(flow=flow):
                        asyncio.run(addon.request(flow))
                        pending.appendleft(events.HookCompleted(command))
                    case HttpErrorHook(flow=flow):
                        addon.error(flow)
                        pending.appendleft(events.HookCompleted(command))
                    case commands.StartHook():
                        pending.appendleft(events.HookCompleted(command))
                    case proxy_http.GetHttpConnection(address=address):
                        destinations.append(address)
                        reply = (None, connection_error) if connection_error else (context.server, None)
                        pending.appendleft(proxy_http.GetHttpConnectionCompleted(command, reply))
                    case proxy_http.SendHttp(event=RequestData(data=data)):
                        downstream.append(data)
        return stream.flow, destinations, downstream

    def test_configure_requires_buffered_requests(self) -> None:
        addon = DLP()
        options = SimpleNamespace(stream_large_bodies=None)
        with patch.object(ctx, "options", options, create=True):
            addon.configure({"stream_large_bodies"})
            options.stream_large_bodies = 1024
            addon.configure({"unrelated"})
            with self.assertRaises(exceptions.OptionsError):
                addon.configure({"stream_large_bodies"})

    def test_classify_request_distinguishes_unmapped_and_rejected(self) -> None:
        request = Request.make("POST", "https://api.openai.com/v1/responses", b"{}", {
            "content-type": "application/json",
        })
        self.assertEqual(classify_request(request), (RequestOutcome.PROTECTED, 8782))
        request.method = "GET"
        self.assertEqual(classify_request(request), (RequestOutcome.REJECTED, 8782))
        request.path = "/v1/models"
        self.assertEqual(classify_request(request), (RequestOutcome.UNMAPPED_ALLOWED, None))
        strict = load_runtime_config(environ={"DLP_ROUTE_POLICY": "strict"})
        self.assertEqual(classify_request(request, strict), (RequestOutcome.UNMAPPED_BLOCKED, None))
        compression_only = replace(strict, mode=Mode.COMPRESSION_ONLY)
        self.assertEqual(classify_request(request, compression_only), (RequestOutcome.UNSUPPORTED, None))
        request.host = "auth.openai.com"
        self.assertEqual(classify_request(request, strict), (RequestOutcome.UNSUPPORTED, None))
        self.assertEqual(classify_request(request), (RequestOutcome.UNSUPPORTED, None))

    def test_mapped_request_is_blocked_without_ready_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = DLP(Path(folder) / "dlp-stats.json")
            request = FakeRequest(content=b'{"input":"sample"}')
            flow = FakeFlow(request=request)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertEqual(flow.response.status_code, 503)
            self.assertEqual(request.host, "api.openai.com")
            self.assertEqual(request.content, b'{"input":"sample"}')
            self.assertFalse(addon.mappings)
            self.assertEqual(addon.stats.data["blocked_by_status"], {"403": 0, "413": 0, "422": 0, "503": 1})

    def test_request_rejects_unsupported_formats_with_415(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            with_trailers = FakeRequest()
            with_trailers.trailers = {"x-extra": "sample"}
            bad_cases = [
                FakeRequest(method="GET", headers={"upgrade": "websocket"}),
                FakeRequest(method="GET"),
                FakeRequest(scheme="http"),
                FakeRequest(port=8443),
                FakeRequest(headers={"content-type": "text/plain"}),
                FakeRequest(headers={"content-type": "application/json", "content-encoding": "br"}),
                with_trailers,
            ]
            for req in bad_cases:
                flow = FakeFlow(request=req)
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                self.assertEqual(flow.response.status_code, 415)
            self.assertEqual(addon.stats.data["rejected"], len(bad_cases))
            self.assertEqual(
                addon.stats.data["rejected_by_reason"],
                {
                    "websocket_upgrade": 1,
                    "method": 1,
                    "transport": 2,
                    "content_type": 1,
                    "content_encoding": 1,
                    "trailers": 1,
                },
            )
            rendered = "\n".join(stack_stats.format_dlp_stats(addon.stats.path))
            self.assertIn("415 reasons:", rendered)
            self.assertIn("websocket_upgrade=1", rendered)
            self.assertIn("content_encoding=1", rendered)
            self.assertNotIn("br", rendered)

    def test_compressed_request_bodies_decompress_sanitize_and_block_bombs(self) -> None:
        secret = "sk-ant-api03-compressedBodyCanary1234567890"
        raw_json = json.dumps({"input": f"key={secret}"}).encode("utf-8")
        encoded_cases = [
            ("gzip", gzip.compress(raw_json)),
            ("deflate", zlib.compress(raw_json)),
            ("zstd", zstd_codec.compress(raw_json)),
        ]
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for encoding_name, compressed in encoded_cases:
                req = FakeRequest(
                    headers={"content-type": "application/json", "content-encoding": encoding_name},
                    content=compressed,
                )
                flow = FakeFlow(request=req)
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                self.assertIsNone(flow.response, encoding_name)
                self.assertNotIn("content-encoding", req.headers)
                self.assertNotIn(secret.encode(), req.content or b"")
                self.assertIn(b"[REDACTED_SECRET_", req.content or b"")

            bomb = gzip.compress(b"a" * (MAX_BODY + 1024))
            bomb_req = FakeRequest(
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                content=bomb,
            )
            bomb_flow = FakeFlow(request=bomb_req)
            asyncio.run(addon.request(cast(HTTPFlow, bomb_flow)))
            self.assertEqual(bomb_flow.response.status_code, 413)
            self.assertNotIn(bomb_flow.id, addon.mappings)

            zstd_bomb = zstd_codec.compress(b"a" * (MAX_BODY + 1024))
            zstd_req = FakeRequest(
                headers={"content-type": "application/json", "content-encoding": "zstd"},
                content=zstd_bomb,
            )
            zstd_flow = FakeFlow(request=zstd_req)
            asyncio.run(addon.request(cast(HTTPFlow, zstd_flow)))
            self.assertEqual(zstd_flow.response.status_code, 413)
            self.assertNotIn(zstd_flow.id, addon.mappings)

    def test_single_stream_codec_boundaries(self) -> None:
        limit = 1024
        with patch.object(proxy_transport, "MAX_BODY", limit):
            for encoding, compress in (("gzip", gzip.compress), ("deflate", zlib.compress), ("zstd", zstd_codec.compress)):
                with self.subTest(encoding=encoding):
                    decode = proxy_transport.decode_body
                    for payload in (b"", b"x" * limit):
                        self.assertEqual(decode(compress(payload), encoding), payload)
                    with self.assertRaises(proxy_transport.RequestTooLarge):
                        decode(compress(b"x" * (limit + 1)), encoding)
                    for wire, reason in (
                        (b"", "truncated_compressed_body"),
                        (compress(b"body")[:-1], "truncated_compressed_body"),
                        (b"invalid framing", "invalid_compressed_body"),
                        (compress(b"body") + b"suffix", "trailing_compressed_data"),
                        (compress(b"x" * limit) + compress(b"more"), "trailing_compressed_data"),
                    ):
                        with self.assertRaisesRegex(proxy_transport.BodyEncodingError, reason):
                            decode(wire, encoding)

    def test_trailing_compressed_data_rejected_by_proxy_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for encoding, compress in (("gzip", gzip.compress), ("deflate", zlib.compress), ("zstd", zstd_codec.compress)):
                with self.subTest(encoding=encoding):
                    headers = {"content-type": "application/json", "content-encoding": encoding}
                    content = compress(b"{}") + compress(b"{}")
                    flow = FakeFlow(request=FakeRequest(content=content, headers=headers))
                    with patch.object(addon, "forward") as forward:
                        asyncio.run(addon.request(cast(HTTPFlow, flow)))
                        forward.assert_not_called()
                    self.assertEqual((flow.response.status_code, flow.response.content), (422, b"trailing_compressed_data"))
                    self.assertNotIn(flow.id, addon.mappings)
                    for mime in ("application/json", "text/event-stream"):
                        flow.response = FakeMessage(content, {**headers, "content-type": mime})
                        addon.mappings[flow.id] = {}
                        with self.assertLogs("ai-dlp", level="WARNING"):
                            asyncio.run(addon.response(cast(HTTPFlow, flow)))
                        self.assertEqual(flow.response.status_code, 502)
                        self.assertEqual(json.loads(flow.response.content)["error"]["code"], "trailing_compressed_data")
                        self.assertNotIn(flow.id, addon.mappings)

    def test_request_blocks_oversized_and_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for content, status in ((b"{not-json", 422), (b"x" * (MAX_BODY + 1), 413), (b"[]", 422)):
                flow, destinations, downstream = self._run_http_request(addon, content)
                self.assertEqual((destinations, downstream), ([], []))
                self.assertEqual(flow.response and flow.response.status_code, status)
                self.assertFalse(addon.mappings)

            missing_body = FakeFlow(request=FakeRequest(content=None))
            asyncio.run(addon.request(cast(HTTPFlow, missing_body)))
            self.assertEqual(missing_body.response.status_code, 422)
            self.assertEqual(addon.stats.data["blocked"], 4)
            self.assertEqual(addon.stats.data["blocked_by_status"], {"403": 0, "413": 1, "422": 3, "503": 0})
            self.assertEqual(addon.stats.data["in_flight"], 0)

    def test_policy_block_terms_and_media_images_return_403_without_vault_commits(self) -> None:
        block_term = "SampleBlockedCodename"
        image_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy_path = root / "policy.toml"
            policy_path.write_text(
                f'media_images = "block"\n[block_terms]\nRESTRICTED = ["Sample", "{block_term}"]\n',
                encoding="utf-8",
            )
            stats_path = root / "dlp-stats.json"
            events_path = root / "dlp-events.jsonl"
            addon = DLP(stats_path, event_log_file=events_path)
            with (
                patch.dict(os.environ, {"DLP_POLICY_FILE": str(policy_path), "DLP_MODE": "dlp-only"}),
                redirect_stdout(StringIO()),
            ):
                addon.running()
            assert addon.scanner is not None
            cases = (
                (
                    json.dumps({"input": f"sk-ant-firstsecret1234567890abcdef {block_term}"}).encode("utf-8"),
                    "policy_blocked",
                    block_term,
                ),
                (
                    json.dumps({
                        "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": f"data:image/png;base64,{image_b64}"}}]}],
                    }).encode("utf-8"),
                    "media_blocked",
                    image_b64,
                ),
            )
            for raw, expected_reason, marker in cases:
                flow, destinations, downstream = self._run_http_request(addon, raw)
                self.assertEqual((destinations, downstream), ([], []))
                assert flow.response is not None
                self.assertEqual(flow.response.status_code, 403)
                self.assertNotIn(marker.encode("utf-8"), flow.response.content or b"")
                self.assertNotIn(marker, stats_path.read_text(encoding="utf-8"))
                self.assertNotIn(expected_reason + marker, events_path.read_text(encoding="utf-8"))
            self.assertEqual(addon.scanner.vault_metrics().minted_total, 0)
            self.assertEqual(addon.stats.data["blocked_by_status"]["403"], 2)
            self.assertEqual(addon.stats.data["blocked_by_reason"], {"policy_blocked": 1, "media_blocked": 1})
            rendered = "\n".join(stack_stats.format_dlp_stats(stats_path))
            self.assertIn("2 block", rendered)
            self.assertIn("images=block", rendered)
            self.assertIn("403", rendered)
            self.assertIn("policy_blocked", rendered)
            self.assertIn("media_blocked", rendered)
            event_lines = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line]
            self.assertEqual([e["reason"] for e in event_lines], ["policy_blocked", "media_blocked"])
            for entry in event_lines:
                self.assertTrue(entry["reason_explanation"])
                self.assertTrue(entry["reason_next_step"])

    def test_forwarding_failure_blocks_request_and_clears_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            mapping = {"[REDACTED_SECRET_1]": "synthetic-secret"}
            with (
                patch.object(addon.scanner, "sanitize", return_value=({}, mapping)),
                patch.object(addon, "forward", side_effect=ValueError("synthetic-secret")),
            ):
                flow, destinations, downstream = self._run_http_request(addon, b'{"input":"synthetic-secret"}')
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(flow.response and flow.response.status_code, 422)
            self.assertFalse(addon.mappings)
            self.assertFalse(mapping)
            self.assertEqual(addon.stats.data["blocked"], 1)
            self.assertEqual(addon.stats.data["requests"], 0)
            self.assertEqual(addon.stats.data["vault"]["minted_total"], 0)
            self.assertEqual(addon.stats.data["performance"]["scan_latency_ms"]["count"], 1)
            self.assertNotIn("synthetic-secret", addon.stats.path.read_text(encoding="utf-8"))

    def test_http_layer_sanitizes_tools_before_forwarding(self) -> None:
        description_canary = "sk-test-tool-description-fixture"
        authorization = "Bearer fixture-credential"
        payload = {"tools": [
            {"type": "function", "name": "lookup", "description": f"Fixture {description_canary}"},
            {"type": "mcp", "server_label": "fixture", "headers": {"aUtHoRiZaTiOn": authorization}},
        ]}
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow, destinations, downstream = self._run_http_request(addon, json.dumps(payload).encode())
            self.assertEqual(destinations, [("127.0.0.1", 8782)])
            forwarded = json.loads(b"".join(downstream))
            description = forwarded["tools"][0]["description"]
            header = forwarded["tools"][1]["headers"]["aUtHoRiZaTiOn"]
            self.assertRegex(description, r"^Fixture \[REDACTED_SECRET_\d+\]$")
            self.assertRegex(header, r"^\[REDACTED_SECRET_\d+\]$")
            self.assertEqual(restore_json(forwarded, addon.mappings[flow.id]), payload)
            addon.error(flow)

    def test_http_layer_rejects_strict_json_fields_before_forwarding(self) -> None:
        canary = "sk-ant-" + "strict-fixture" * 4
        body = json.dumps({"input": [{"type": "function_call", "name": canary}]}).encode()
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            addon.config = replace(addon.config, route_policy=RoutePolicy.STRICT)
            flow, destinations, downstream = self._run_http_request(addon, body)
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(flow.response and flow.response.status_code, 422)
            self.assertEqual(flow.response and flow.response.raw_content, b"DLP detected sensitive data in a JSON metadata field")
            self.assertFalse(addon.mappings)
            self.assertNotIn(canary, addon.stats.path.read_text(encoding="utf-8"))

    def test_http_strict_json_preserves_clean_protocol_fields_and_authorization(self) -> None:
        canary = "sk-ant-" + "strict-fixture" * 4
        payload = {
            "model": "claude-sonnet-4-6", "max_tokens": 1024, "temperature": 0.5, "stream": False,
            "messages": [{"role": "user", "content": [{"type": "text", "text": canary}]}],
            "tools": [{"name": "lookup", "input_schema": {"type": "object"}}],
        }
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            addon.config = replace(addon.config, mode=Mode.DLP_ONLY, route_policy=RoutePolicy.STRICT)
            addon.forward = proxy_transport.prepare_origin
            authorization = "Bearer " + canary
            request = Request.make("POST", "https://api.anthropic.com/v1/messages", json.dumps(payload).encode(), {
                "content-type": "application/json", "authorization": authorization,
            })
            flow = FakeFlow(request=request)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertIsNone(flow.response)
            self.assertEqual(request.headers["authorization"], authorization)
            self.assertNotIn(canary.encode(), request.content or b"")
            self.assertEqual(restore_json(json.loads(request.content or b""), addon.mappings[flow.id]), payload)

    def test_http_layer_sends_only_sanitized_request_data(self) -> None:
        secret = "sk-test1234567890abcdefghij"
        body = json.dumps({"input": secret}).encode()
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow, destinations, downstream = self._run_http_request(addon, body)
            self.assertEqual(destinations, [("127.0.0.1", 8782)])
            sanitized = b"".join(downstream)
            self.assertNotIn(secret.encode(), sanitized)
            placeholder = json.loads(sanitized)["input"]
            self.assertRegex(placeholder, r"^\[REDACTED_SECRET_\d+\]$")
            self.assertEqual(addon.mappings[flow.id], {placeholder: secret})
            addon.error(flow)

            with patch.object(addon.scanner, "sanitize", side_effect=RuntimeError("synthetic scanner failure")):
                flow, destinations, downstream = self._run_http_request(addon, body)
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(flow.response and flow.response.status_code, 422)
            self.assertFalse(addon.mappings)

    def test_http_layer_blocks_serialization_failure_and_oversized_output(self) -> None:
        body = b'{"input":"synthetic fixture"}'
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for transformed, status in ((object(), 422), ("x" * 64, 413)):
                with self.subTest(status=status):
                    mapping = {"[REDACTED_SECRET_1]": "synthetic fixture"}
                    with (
                        patch.object(addon.scanner, "sanitize", return_value=({"input": transformed}, mapping)),
                        patch("agent_dlp.proxy.request_handler.MAX_BODY", 64),
                    ):
                        flow, destinations, downstream = self._run_http_request(addon, body)
                    self.assertEqual((destinations, downstream), ([], []))
                    self.assertEqual(flow.response and flow.response.status_code, status)
                    self.assertFalse(addon.mappings)
                    self.assertFalse(mapping)

    def test_http_layer_does_not_fall_back_on_downstream_connect_failure(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow, destinations, downstream = self._run_http_request(
                addon, b'{"input":"sk-test1234567890abcdefghij"}', connection_error="Connection refused",
            )
            self.assertEqual(destinations, [("127.0.0.1", 8782)])
            self.assertEqual(downstream, [])
            self.assertIsNotNone(flow.error)
            self.assertFalse(addon.mappings)
            self.assertEqual(addon.stats.data["in_flight"], 0)
            self.assertEqual(addon.stats.data["restoration"]["responses_json"], 0)

    def test_cancelled_request_discards_late_restoration_mapping(self) -> None:
        async def cancel_request(addon: DLP) -> None:
            flow = FakeFlow()
            mapping = {"[REDACTED_SECRET_1]": "synthetic fixture"}
            started: asyncio.Future[asyncio.Task[Any]] = asyncio.get_running_loop().create_future()
            release = asyncio.Event()

            async def finish_scan(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
                if function is not _scan_uncommitted:
                    return await real_to_thread(function, *args, **kwargs)
                worker = asyncio.current_task()
                assert worker is not None
                started.set_result(worker)
                await release.wait()
                return b"{}", mapping, 2

            real_to_thread = asyncio.to_thread
            with patch("agent_dlp.proxy.request_handler.asyncio.to_thread", new=finish_scan):
                request = asyncio.create_task(addon.request(cast(HTTPFlow, flow)))
                worker = await asyncio.wait_for(started, timeout=2)
                request.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await request
                release.set()
                await worker
            self.assertFalse(mapping)
            self.assertFalse(addon.mappings)
            self.assertEqual(flow.response.status_code, 422)
            self.assertEqual(flow.request.host, "api.openai.com")
            self.assertEqual(addon.stats.data["in_flight"], 0)
            self.assertEqual(addon.stats.data["vault"]["minted_total"], 0)
            self.assertEqual(addon.stats.data["performance"]["scan_latency_ms"]["count"], 0)

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(cancel_request(self._make_addon(folder)))

    def test_gemini_v1_forwarding_uses_route_origin_and_preserves_input(self) -> None:
        host = "generativelanguage.googleapis.com"
        path = "/v1/models/gemini-2.5-flash:generateContent?alt=json"
        spec = DEFAULT_ROUTES.match(host, path)
        assert spec is not None
        gateway = replace(spec, forward_base_url="https://gateway.example")
        self.assertEqual(gateway.headroom_origin(path), "https://gateway.example")
        self.assertIsNone(spec.headroom_origin(path.replace("/v1/", "/v1beta/")))
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for text in ("print('hello')", "sk-test1234567890abcdefghij"):
                request = FakeRequest(
                    host=host, path=path, content=json.dumps({"contents": [{"parts": [{"text": text}]}]}).encode(),
                    headers={"content-type": "application/json", "x-headroom-base-url": "https://wrong.invalid",
                             "x-headroom-original-path": "/other"},
                )
                flow = FakeFlow(request=request)
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                self.assertIsNone(flow.response)
                self.assertEqual(request.headers["x-headroom-base-url"], f"https://{host}")
                self.assertNotIn("x-headroom-original-path", request.headers)
                self.assertEqual(request.path, path)
                self.assertEqual(text.encode() in (request.content or b""), text.startswith("print"))

    def test_stats_omit_gemini_model_identifier(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            request = FakeRequest(
                host="generativelanguage.googleapis.com",
                path="/v1beta/models/private-model:generateContent?key=synthetic-key",
                content=b'{"input":"sk-test1234567890abcdefghij"}',
            )
            flow = FakeFlow(request=request)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertIsNone(flow.response)
            self.assertEqual(request.path, "/v1beta/models/private-model:generateContent?key=synthetic-key")
            stats = addon.stats.path.read_text(encoding="utf-8")
            self.assertIn("generativelanguage.googleapis.com/v1beta/models/{model}:generateContent", stats)
            self.assertEqual(json.loads(stats)["by_endpoint"], {
                "generativelanguage.googleapis.com/v1beta/models/{model}:generateContent": {
                    "requests": 1, "masked": 1, "redactions": 1,
                },
            })
            self.assertNotIn("private-model", stats)
            self.assertNotIn("synthetic-key", stats)

    def test_unwritable_stats_keep_scanner_ready_and_decisions_intact(self) -> None:
        secret = "sk-test1234567890abcdefghij"
        with tempfile.TemporaryDirectory() as folder:
            parent = Path(folder) / "not-a-directory"
            parent.touch()
            addon = DLP(parent / "stats.json")
            with patch("agent_dlp.proxy.addon.Scanner", return_value=Scanner(Policy())), self.assertLogs("ai-dlp") as logs:
                addon.running()
                flow, destinations, downstream = self._run_http_request(addon, json.dumps({"input": secret}).encode())
                self.assertEqual(destinations, [("127.0.0.1", 8782)])
                self.assertEqual(len(downstream), 1)
                self.assertNotIn(secret.encode(), downstream[0])
                addon.error(flow)
                invalid, destinations, downstream = self._run_http_request(addon, secret.encode())
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(invalid.response and invalid.response.raw_content, b"DLP could not sanitize the request")
            self.assertEqual(logs.output, ["WARNING:ai-dlp:DLP could not update local statistics"])

    def test_stats_preserve_snapshot_on_failure_and_recover_from_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "stats.json"
            path.write_text("corrupt", encoding="utf-8")
            stats = DLPStats(path)
            stats.reset()
            previous = path.read_bytes()
            with self.assertLogs("ai-dlp") as logs:
                with patch.object(Path, "replace", side_effect=InterruptedError("synthetic private diagnostic")):
                    stats.record_request({"[REDACTED_SECRET_1]": "synthetic fixture"})
                with patch("agent_dlp.proxy.telemetry.json.dumps", side_effect=TypeError("synthetic private diagnostic")):
                    stats.record_outcome("blocked")
            self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(list(path.parent.iterdir()), [path])
            self.assertEqual(logs.output, ["WARNING:ai-dlp:DLP could not update local statistics"])
            stats.record_outcome("rejected")
            recovered = path.read_text(encoding="utf-8")
            self.assertNotIn("synthetic fixture", recovered)
            self.assertEqual(json.loads(recovered)["blocked"], 1)

    def test_concurrent_stats_updates_keep_counts_and_recent_limit(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "stats.json")
            mapping = {"[REDACTED_SECRET_1]": "synthetic fixture"}
            with ThreadPoolExecutor(max_workers=4) as workers:
                list(workers.map(stats.record_request, [mapping] * 32))
            snapshot = stats.path.read_text(encoding="utf-8")
            self.assertNotIn("synthetic fixture", snapshot)
            payload = json.loads(snapshot)
            self.assertEqual(payload["requests"], 32)
            self.assertEqual(payload["by_kind"], {"SECRET": 32})
            self.assertEqual(len(payload["recent"]), MAX_RECENT_EVENTS)

    def test_stats_retries_newer_generation_after_concurrent_write_failure(self) -> None:
        with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(max_workers=2) as workers:
            stats = DLPStats(Path(folder) / "dlp-stats.json")
            stats.reset()
            started, release, staged = Event(), Event(), Event()
            real_write = stats._write
            real_stage = stats._stage_snapshot

            def write(snapshot: str) -> None:
                if json.loads(snapshot)["requests"] == 1:
                    started.set()
                    if not release.wait(5):
                        raise TimeoutError
                    raise OSError("synthetic write failure")
                real_write(snapshot)

            def stage() -> bool:
                result = real_stage()
                if stats.data["requests"] == 2:
                    staged.set()
                return result

            with (
                patch.object(stats, "_write", side_effect=write),
                patch.object(stats, "_stage_snapshot", side_effect=stage),
                self.assertLogs("ai-dlp"),
            ):
                first = workers.submit(stats.record_request, {})
                self.assertTrue(started.wait(5))
                second = workers.submit(stats.record_request, {})
                try:
                    self.assertTrue(staged.wait(5))
                finally:
                    release.set()
                first.result(timeout=5)
                second.result(timeout=5)
            self.assertEqual(json.loads(stats.path.read_bytes())["requests"], 2)

    def test_event_log_disabled_by_default_and_enabled_lifecycle(self) -> None:
        secret = "sk-test1234567890abcdefghij"
        query_marker = "private-query-value"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Disabled by default: zero event log file created.
            default_addon = self._make_addon(folder)
            req = FakeRequest(path=f"/v1/responses?k={query_marker}", content=json.dumps({"input": secret}).encode())
            flow = FakeFlow("f-default", req)
            asyncio.run(default_addon.request(cast(HTTPFlow, flow)))
            flow.response = FakeMessage(content=json.dumps({"output": next(iter(default_addon.mappings[flow.id]))}).encode(), headers={"content-type": "application/json"})
            asyncio.run(default_addon.response(cast(HTTPFlow, flow)))
            self.assertFalse((root / "dlp-events.jsonl").exists())

            # Enabled via event_log_file.
            events_path = root / "enabled" / "dlp-events.jsonl"
            addon = DLP(root / "enabled" / "dlp-stats.json", event_log_file=events_path)
            addon.scanner = Scanner(Policy())
            addon.stats.reset(policy=Policy(), scanner=addon.scanner, resources=addon.resource_metrics)

            # 1. Protected JSON flow.
            json_flow = FakeFlow("f-json", FakeRequest(path=f"/v1/responses?secret={query_marker}", content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, json_flow)))
            token = next(iter(addon.mappings[json_flow.id]))
            json_flow.response = FakeMessage(content=json.dumps({"output": token}).encode(), headers={"content-type": "application/json"})
            json_flow.response.status_code = 200
            asyncio.run(addon.response(cast(HTTPFlow, json_flow)))
            # Duplicate error hook after response does not double-emit.
            addon.error(cast(HTTPFlow, json_flow))

            # 2. Protected SSE flow.
            sse_flow = FakeFlow("f-sse", FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, sse_flow)))
            sse_token = next(iter(addon.mappings[sse_flow.id]))
            sse_flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            sse_flow.response.status_code = 200
            addon.responseheaders(cast(HTTPFlow, sse_flow))
            b"".join(sse_flow.response.stream(self._stats_delta(sse_token)))
            b"".join(sse_flow.response.stream(b"data: [DONE]\n\n"))
            asyncio.run(addon.response(cast(HTTPFlow, sse_flow)))

            # 3. Error terminal flow followed by duplicate response hook emits once.
            err_flow = FakeFlow("f-err", FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, err_flow)))
            err_flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, err_flow))
            addon.error(cast(HTTPFlow, err_flow))
            asyncio.run(addon.response(cast(HTTPFlow, err_flow)))

            # 4. Rejected 415, 414 path_length, 413 oversize headers, 422 bad encoding, 503 scanner unavailable.
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-415", FakeRequest(method="GET")))))
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-414", FakeRequest(path="/v1/responses/" + ("a" * 2100))))))
            oversize_headers = FakeFlow("f-413h", FakeRequest(headers={"content-type": "application/json", "content-length": str(MAX_BODY + 1)}))
            addon.requestheaders(cast(HTTPFlow, oversize_headers))
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-422", FakeRequest(content=b"not-gzip", headers={"content-type": "application/json", "content-encoding": "gzip"})))))
            saved_scanner = addon.scanner
            addon.scanner = None
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-503", FakeRequest(content=b"{}")))))
            addon.scanner = saved_scanner

            # 5. Compression-only mode emits zero DLP events.
            addon.config = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY)
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-comp", FakeRequest(content=b"{}")))))
            addon.config = DEFAULT_CONFIG

            raw = events_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw)
            self.assertNotIn(query_marker, raw)
            records = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual(len(records), 8)
            self.assertEqual([r["outcome"] for r in records], [
                "protected", "protected", "protected", "rejected", "rejected", "blocked", "blocked", "blocked",
            ])
            self.assertEqual(records[0]["schema_version"], 1)
            self.assertEqual((records[0]["status"], records[0]["response_mime"], records[0]["placeholders_restored"]), (200, "json", 1))
            self.assertEqual((records[0]["redactions_total"], records[0]["by_kind"]), (1, {"SECRET": 1}))
            self.assertEqual((records[1]["response_mime"], records[1]["placeholders_restored"]), ("sse", 1))
            self.assertEqual(records[2]["reason"], "flow_error")
            self.assertEqual((records[3]["status"], records[3]["reason"]), (415, "method"))
            self.assertEqual((records[4]["status"], records[4]["reason"]), (414, "path_length"))
            self.assertEqual((records[5]["status"], records[5]["reason"]), (413, "request_too_large"))
            self.assertEqual((records[6]["status"], records[6]["reason"]), (422, "body_encoding"))
            self.assertEqual((records[7]["status"], records[7]["reason"]), (503, "scanner_unavailable"))

    def test_event_log_rotation_and_fail_open(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            events_path = root / "dlp-events.jsonl"
            stats = DLPStats(root / "dlp-stats.json", event_log=events_path, max_event_log_bytes=600)
            stats.reset()
            for idx in range(5):
                event = proxy_events.FlowEvent(
                    outcome="protected", endpoint=f"api.openai.com/v1/responses-{idx}", status=200,
                    request_bytes=128, scan_ms=1.2, redactions_total=1, by_kind={"SECRET": 1},
                    response_mime="json", placeholders_restored=1,
                )
                stats.record_outcome("requests", event=event)
            backup = root / "dlp-events.jsonl.1"
            self.assertTrue(events_path.is_file())
            self.assertTrue(backup.is_file())
            all_lines = backup.read_text(encoding="utf-8").splitlines() + events_path.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(all_lines), 2)
            self.assertLessEqual(events_path.stat().st_size, 600)

            # Fail-open when event log parent is a file: warns once, preserves stats, recovers.
            blocker = root / "blocked-dir"
            blocker.write_text("file", encoding="utf-8")
            fail_stats = DLPStats(root / "stats2.json", event_log=blocker / "dlp-events.jsonl")
            fail_stats.reset()
            sample_event = proxy_events.FlowEvent(outcome="rejected", endpoint="api.openai.com/v1/responses", status=415, reason="method")
            with self.assertLogs("ai-dlp") as logs:
                fail_stats.record_outcome("rejected", reason="method", status=415, event=sample_event)
                fail_stats.record_outcome("rejected", reason="method", status=415, event=sample_event)
            self.assertEqual(logs.output, ["WARNING:ai-dlp:DLP could not update local event log"])
            self.assertEqual(json.loads((root / "stats2.json").read_text(encoding="utf-8"))["rejected"], 2)
            blocker.unlink()
            fail_stats.record_outcome("rejected", reason="method", status=415, event=sample_event)
            self.assertTrue((blocker / "dlp-events.jsonl").is_file())

    def test_request_routes_openai_sanitizes_and_restores_json_response(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            secret = "sk-test1234567890abcdefghij"
            req = FakeRequest(
                host="api.openai.com",
                path="/v1/responses?foo=1",
                content=json.dumps({"input": f"key={secret}"}).encode(),
                headers={
                    "content-type": "application/json",
                    "x-headroom-base-url": "https://evil.example",
                    "x-headroom-original-path": "/evil",
                },
            )
            flow = FakeFlow(flow_id="f-openai", request=req)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertIsNone(flow.response)
            self.assertEqual((req.scheme, req.host, req.port), ("http", "127.0.0.1", 8782))
            self.assertEqual(req.host_header, "127.0.0.1:8782")
            self.assertNotIn("x-headroom-base-url", req.headers)
            self.assertNotIn("x-headroom-original-path", req.headers)
            assert req.content is not None
            sanitized = json.loads(req.content)
            self.assertNotIn(secret, sanitized["input"])
            placeholder = sanitized["input"].removeprefix("key=")

            flow.response = FakeMessage(
                content=json.dumps({"output": placeholder}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow)))
            self.assertEqual(json.loads(flow.response.content), {"output": secret})
            self.assertNotIn("f-openai", addon.mappings)
            recent = addon.stats.data["recent"]
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["endpoint"], "api.openai.com/v1/responses")
            self.assertEqual(recent[0]["tokens"], [placeholder])
            self.assertNotIn("foo=1", json.dumps(recent))
            self.assertNotIn(secret, json.dumps(recent))

    def test_responseheaders_sets_sse_stream_and_error_clears_mapping(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            mapping = {"[REDACTED_SECRET_1]": "sk-live-secret"}
            addon.mappings["f-sse"] = mapping
            sse_resp = FakeMessage(headers={"content-type": "text/event-stream", "content-length": "99"})
            flow = FakeFlow(flow_id="f-sse", response=sse_resp)
            addon.responseheaders(cast(HTTPFlow, flow))
            self.assertIsInstance(sse_resp.stream.inner, SSE)
            self.assertEqual(sse_resp.stream(b"data: {\"partial\":"), ())
            self.assertNotIn("content-length", sse_resp.headers)
            addon.error(cast(HTTPFlow, flow))
            self.assertNotIn("f-sse", addon.mappings)
            self.assertFalse(mapping)

    def test_passive_transport_diagnostics_record_protocol_framing_and_incomplete_disconnects(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            req = FakeRequest(content=b'{"input":"clean"}')
            req.http_version = "HTTP/1.1"
            flow = FakeFlow(flow_id="f-disc", request=req)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            resp = FakeMessage(headers={"content-type": "text/event-stream", "transfer-encoding": "chunked"})
            resp.http_version = "HTTP/1.1"
            flow.response = resp
            addon.responseheaders(cast(HTTPFlow, flow))
            self.assertEqual(resp.stream(b'event: response.created\ndata: {"type":"response.created"}\n\n'),
                             (b'event: response.created\ndata: {"type":"response.created"}\n\n',))
            addon.error(cast(HTTPFlow, flow))

            h2_req = FakeRequest(content=b'{"input":"clean"}')
            h2_req.http_version = "HTTP/2"
            h2_flow = FakeFlow(flow_id="f-h2", request=h2_req)
            asyncio.run(addon.request(cast(HTTPFlow, h2_flow)))
            h2_resp = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json"})
            h2_resp.http_version = "HTTP/2.0"
            h2_flow.response = h2_resp
            asyncio.run(addon.response(cast(HTTPFlow, h2_flow)))

            other_req = FakeRequest(content=b'{"input":"clean"}')
            other_req.http_version = "WEIRD/9"
            other_flow = FakeFlow(flow_id="f-other", request=other_req)
            asyncio.run(addon.request(cast(HTTPFlow, other_flow)))
            other_resp = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json", "content-length": "15"})
            other_resp.http_version = "HTTP/1.1"
            other_flow.response = other_resp
            asyncio.run(addon.response(cast(HTTPFlow, other_flow)))

            eof_req = FakeRequest(content=b'{"input":"clean"}')
            eof_req.http_version = 123
            eof_flow = FakeFlow(flow_id="f-eof", request=eof_req)
            asyncio.run(addon.request(cast(HTTPFlow, eof_flow)))
            eof_resp = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json"})
            eof_flow.response = eof_resp
            asyncio.run(addon.response(cast(HTTPFlow, eof_flow)))

            persisted = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["transport"], {
                "client_http": {"HTTP/1.1": 1, "HTTP/2.0": 1, "other": 2},
                "response_framing": {"chunked": 1, "h2": 1, "content_length": 1, "eof": 1},
                "flow_errors": 1,
                "disconnect_before_terminal": 1,
                "disconnect_after_terminal": 0,
            })
            rendered = stack_stats.format_stats_snapshot(
                config=replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=Path(folder)),
            )
            self.assertIn("Transport: client HTTP/1.1=1, HTTP/2.0=1, other=2", rendered)
            self.assertIn("framing chunked=1, content_length=1, eof=1, h2=1", rendered)
            self.assertIn("errors 1 (1 before terminal, 0 after terminal)", rendered)

    def test_unclassified_flow_errors_do_not_count_as_stream_disconnects(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for name in ("no-response", "optional", "aborted"):
                flow = FakeFlow(flow_id=name, request=FakeRequest(content=b'{"input":"clean"}'))
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                if name != "no-response":
                    response = FakeMessage(headers={"content-type": "text/event-stream"})
                    stream = SSE({}, require_terminal=name == "aborted")
                    if name == "aborted":
                        stream(b"")
                        self.assertTrue(stream.aborted)
                    response.stream = stream
                    flow.response = response
                addon.error(cast(HTTPFlow, flow))
            transport = json.loads(addon.stats.path.read_text(encoding="utf-8"))["transport"]
            self.assertEqual(transport["flow_errors"], 3)
            self.assertEqual(transport["disconnect_before_terminal"], 0)
            self.assertEqual(transport["disconnect_after_terminal"], 0)

    def test_client_close_after_responses_terminal_before_http_end(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow = FakeFlow(flow_id="tool-call", request=FakeRequest(content=b'{"input":"clean","stream":true}'))
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            response = FakeMessage(headers={"content-type": "text/event-stream", "transfer-encoding": "chunked"})
            response.http_version = "HTTP/1.1"
            flow.response = response
            addon.responseheaders(cast(HTTPFlow, flow))
            terminal = b'event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed"}}\n\n'
            self.assertEqual(response.stream(terminal), (terminal,))
            # The consumer closes after the application event, before the final HTTP chunk.
            addon.error(cast(HTTPFlow, flow))
            stats = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(stats["transport"]["flow_errors"], 1)
            self.assertEqual(stats["transport"]["disconnect_before_terminal"], 0)
            self.assertEqual(stats["transport"]["disconnect_after_terminal"], 1)
            rendered = stack_stats.format_stats_snapshot(
                config=replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=Path(folder)),
            )
            self.assertIn("errors 1 (0 before terminal, 1 after terminal)", rendered)
            self.assertEqual(stats["restoration"]["fallbacks"]["sse_abort"], 0)
            self.assertNotIn(flow.id, addon.mappings)

    def test_compress_mode_limits_and_buffered_sse_response_handling(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            addon = DLP(root / "dlp-stats.json")
            comp_cfg = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY, state_dir=root)
            with patch.dict(os.environ, {SNAPSHOT_ENV: comp_cfg.snapshot()}):
                addon.running()

            oversized = FakeFlow(flow_id="comp-big", request=FakeRequest(content=b"x" * (MAX_BODY + 1)))
            asyncio.run(addon.request(cast(HTTPFlow, oversized)))
            self.assertEqual(oversized.response.status_code, 413)

            invalid = FakeFlow(flow_id="comp-bad", request=FakeRequest(content=b"{not-json"))
            asyncio.run(addon.request(cast(HTTPFlow, invalid)))
            self.assertEqual(invalid.response.status_code, 422)

            stream_flow = FakeFlow(
                flow_id="comp-sse",
                request=FakeRequest(content=b'{"input":"ok"}'),
            )
            asyncio.run(addon.request(cast(HTTPFlow, stream_flow)))
            self.assertTrue(stream_flow.metadata.get("agent_dlp_compression_only"))
            stream_flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, stream_flow))
            self.assertIs(stream_flow.response.stream, True)
            asyncio.run(addon.response(cast(HTTPFlow, stream_flow)))
            self.assertFalse((root / "dlp-stats.json").exists())

            # Buffered SSE response restoration & malformed response warning paths.
            dlp_addon = self._make_addon(folder)
            secret = "sk-test1234567890abcdefghij"
            tok = "[REDACTED_SECRET_12345]"
            dlp_addon.mappings["buf-sse"] = {tok: secret}
            sse_body = f'data: {{"text":"{tok}"}}\n\ndata: [DONE]\n\n'.encode()
            buf_flow = FakeFlow(
                flow_id="buf-sse",
                response=FakeMessage(
                    content=gzip.compress(sse_body),
                    headers={"content-type": "text/event-stream", "content-encoding": "gzip"},
                ),
            )
            asyncio.run(dlp_addon.response(cast(HTTPFlow, buf_flow)))
            self.assertIn(secret.encode(), buf_flow.response.content)

            dlp_addon.mappings["missing-sse"] = {tok: secret}
            missing_flow = FakeFlow(
                flow_id="missing-sse",
                response=FakeMessage(content=None, headers={"content-type": "text/event-stream"}),
            )
            with self.assertLogs("ai-dlp", level="WARNING"):
                asyncio.run(dlp_addon.response(cast(HTTPFlow, missing_flow)))
            self.assertNotIn("missing-sse", dlp_addon.mappings)

            # Gzip response restoration, >32 KiB async offload, content-encoding normalization, and response bomb guard.
            gzip_payload = gzip.compress(json.dumps({"output": tok, "pad": "x" * (40 * 1024)}).encode())
            dlp_addon.mappings["gzip-ok"] = {tok: secret}
            gzip_flow = FakeFlow(
                flow_id="gzip-ok",
                response=FakeMessage(
                    content=gzip_payload,
                    headers={"content-type": "application/json", "content-encoding": " gzip "},
                ),
            )
            asyncio.run(dlp_addon.response(cast(HTTPFlow, gzip_flow)))
            self.assertNotIn("content-encoding", gzip_flow.response.headers)
            self.assertEqual(json.loads(gzip_flow.response.content)["output"], secret)

            bomb_payload = gzip.compress(b"a" * (MAX_BODY + 64))
            dlp_addon.mappings["gzip-bomb"] = {tok: secret}
            bomb_flow = FakeFlow(
                flow_id="gzip-bomb",
                response=FakeMessage(
                    content=bomb_payload,
                    headers={"content-type": "application/json", "content-encoding": "gzip"},
                ),
            )
            with self.assertLogs("ai-dlp", level="WARNING"):
                asyncio.run(dlp_addon.response(cast(HTTPFlow, bomb_flow)))
            self.assertEqual(json.loads(bomb_flow.response.content)["error"]["code"], "restoration_limit")
            self.assertNotIn("gzip-bomb", dlp_addon.mappings)
            self.assertEqual(dlp_addon.stats.data["restoration"], {
                "responses_json": 2, "responses_sse": 2, "placeholders_restored_total": 2,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 1, "sse_abort": 1, "output_limit": 1},
            })

            dlp_addon.mappings["plain-resp"] = {tok: secret}
            plain_flow = FakeFlow(
                flow_id="plain-resp",
                response=FakeMessage(content=b"error text", headers={"content-type": "text/plain"}),
            )
            asyncio.run(dlp_addon.response(cast(HTTPFlow, plain_flow)))
            self.assertNotIn("plain-resp", dlp_addon.mappings)

            for enc in (" identity ", ""):
                dlp_addon.mappings["sse-enc"] = {tok: secret}
                enc_flow = FakeFlow(
                    flow_id="sse-enc",
                    response=FakeMessage(headers={"content-type": "text/event-stream", "content-encoding": enc}),
                )
                dlp_addon.responseheaders(cast(HTTPFlow, enc_flow))
                self.assertIsInstance(enc_flow.response.stream.inner, SSE)
                self.assertEqual(enc_flow.response.stream(b"event: response.in_progress\ndata: {\"type\":"), ())

    def test_dlp_stats_retries_windows_permission_error_and_resets_warning_on_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "stats.json")
            real_replace = Path.replace
            attempts = 0

            def flaky_replace(self_path: Path, target: Path) -> Path:
                nonlocal attempts
                attempts += 1
                if attempts < 3:
                    raise PermissionError("locked")
                return real_replace(self_path, target)

            with patch.object(Path, "replace", autospec=True, side_effect=flaky_replace), patch("agent_dlp.proxy.events.time.sleep"):
                stats.record_outcome("blocked")
            self.assertEqual(attempts, 3)
            self.assertEqual(json.loads(stats.path.read_text(encoding="utf-8"))["blocked"], 1)
            self.assertFalse(stats._warned)

    def _stream_anthropic_placeholder_edit(
        self, addon: DLP, placeholder: str, *, client_conn: Any = None, flow_id: str = "f-turn3-sse",
    ) -> tuple[str, dict[str, Any]]:
        flow = FakeFlow(
            flow_id=flow_id,
            request=FakeRequest(
                host="api.anthropic.com",
                path="/v1/messages",
                content=json.dumps({"messages": [{"role": "user", "content": "Stream edit"}], "stream": True}).encode(),
            ),
            client_conn=client_conn,
        )
        asyncio.run(addon.request(cast(HTTPFlow, flow)))
        self.assertEqual(addon.mappings[flow.id], {})
        flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
        addon.responseheaders(cast(HTTPFlow, flow))
        stream = flow.response.stream
        self.assertIsInstance(stream.inner, SSE)
        cut = len(placeholder) // 2
        arg_json = f'{{"new_string":"project = \\"{placeholder}\\""}}'
        arg_cut = arg_json.index(placeholder) + cut
        events = [
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": f"Apply {placeholder[:cut]}"}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": f"{placeholder[cut:]} done"}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("content_block_delta", {"type": "content_block_delta", "index": 1,
                                     "delta": {"type": "input_json_delta", "partial_json": arg_json[:arg_cut]}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 1,
                                     "delta": {"type": "input_json_delta", "partial_json": arg_json[arg_cut:]}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ]
        wire = CrossEventSseTests._encode_sse(events)
        first_chunks = stream(wire[:37])
        self.assertEqual(first_chunks, ())
        rest_chunks = (*first_chunks, *stream(wire[37:]), *stream(b""))
        parsed = CrossEventSseTests._parse_sse_events(b"".join(rest_chunks))
        asyncio.run(addon.response(cast(HTTPFlow, flow)))
        self.assertNotIn(flow.id, addon.mappings)
        rebuilt_text = "".join(
            ev["delta"]["text"] for ev in parsed
            if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "text_delta"
        )
        rebuilt_json = "".join(
            ev["delta"]["partial_json"] for ev in parsed
            if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "input_json_delta"
        )
        return rebuilt_text, json.loads(rebuilt_json)

    def test_multi_turn_stateful_restoration_across_requests(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            addon = DLP(state_dir / "dlp-stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=state_dir)
            addon.scanner = Scanner(Policy(deny_terms=(("PROJECT", "ProjectPhoenix"),)))
            self.assertEqual(addon.scanner.vault.max_entries, MAX_SESSION_MAPPINGS)
            session = create_session(state_dir)
            conn = SimpleNamespace(id="conn-multi-turn")
            connect_flow = FakeFlow(
                flow_id="f-connect",
                request=FakeRequest(headers={"proxy-authorization": session.proxy_auth_header()}),
                client_conn=conn,
            )
            addon.http_connect(cast(HTTPFlow, connect_flow))
            self.assertNotIn("proxy-authorization", connect_flow.request.headers)

            flow1 = FakeFlow(
                flow_id="f-turn1",
                request=FakeRequest(
                    host="api.anthropic.com",
                    path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "Inspect ProjectPhoenix"}]}).encode(),
                ),
                client_conn=conn,
            )
            asyncio.run(addon.request(cast(HTTPFlow, flow1)))
            assert flow1.request.content is not None
            turn1_text = json.loads(flow1.request.content)["messages"][0]["content"]
            placeholder = turn1_text.removeprefix("Inspect ")
            self.assertRegex(placeholder, r"^\[REDACTED_PROJECT_\d{29}\]$")
            flow1.response = FakeMessage(
                content=json.dumps({"content": [{"type": "text", "text": f"Ack {placeholder}"}]}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow1)))
            self.assertNotIn(flow1.id, addon.mappings)
            self.assertEqual(json.loads(flow1.response.content)["content"][0]["text"], "Ack ProjectPhoenix")

            flow2 = FakeFlow(
                flow_id="f-turn2-json",
                request=FakeRequest(
                    host="api.anthropic.com",
                    path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "Apply follow-up"}]}).encode(),
                ),
                client_conn=conn,
            )
            asyncio.run(addon.request(cast(HTTPFlow, flow2)))
            self.assertEqual(addon.mappings[flow2.id], {})
            flow2.response = FakeMessage(
                content=json.dumps({
                    "type": "message",
                    "content": [
                        {"type": "text", "text": f"Edited {placeholder}"},
                        {"type": "tool_use", "id": "t1", "name": "Edit", "input": {"new_string": placeholder}},
                    ],
                }).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow2)))
            self.assertNotIn(flow2.id, addon.mappings)
            restored_turn2 = json.loads(flow2.response.content)
            self.assertEqual(restored_turn2["content"][0]["text"], "Edited ProjectPhoenix")
            self.assertEqual(restored_turn2["content"][1]["input"]["new_string"], "ProjectPhoenix")

            rebuilt_text, rebuilt_args = self._stream_anthropic_placeholder_edit(addon, placeholder, client_conn=conn)
            self.assertEqual(rebuilt_text, "Apply ProjectPhoenix done")
            self.assertEqual(rebuilt_args, {"new_string": 'project = "ProjectPhoenix"'})
            self.assertEqual(addon.scanner.vault_metrics().entries, 1)
            self.assertEqual(len(addon.scanner.vault), 0)

            headless = DLP(Path(folder) / "headless.json")
            headless.mappings["f-headless"] = {"[REDACTED_SECRET_1]": "headless-secret"}
            hl_flow = FakeFlow(
                flow_id="f-headless",
                response=FakeMessage(
                    content=b'{"text":"[REDACTED_SECRET_1]"}',
                    headers={"content-type": "application/json"},
                ),
            )
            asyncio.run(headless.response(cast(HTTPFlow, hl_flow)))
            self.assertEqual(json.loads(hl_flow.response.content), {"text": "headless-secret"})

    def _assert_vault_lru_and_collision(self) -> None:
        vault = SessionVault(max_entries=3, key=b"k" * 32)
        p1 = vault.resolve("SECRET", "val-1", {})
        p2 = vault.resolve("SECRET", "val-2", {})
        p3 = vault.resolve("SECRET", "val-3", {})
        vault.commit({p1: "val-1", p2: "val-2", p3: "val-3"})
        self.assertEqual(len(vault), 3)
        _, keys_before, _ = vault.snapshot()
        vault.commit({})
        vault.commit({p1: "val-1"})
        _, keys_after, _ = vault.snapshot()
        self.assertIs(keys_before, keys_after)

        p4 = vault.resolve("SECRET", "val-4", {})
        vault.commit({p4: "val-4"})
        snap_map, _, _ = vault.snapshot()
        self.assertEqual(len(vault), 3)
        self.assertNotIn(p2, snap_map)
        self.assertEqual(snap_map, {p1: "val-1", p3: "val-3", p4: "val-4"})

        coll_vault = SessionVault(max_entries=4, key=b"c" * 32)
        digests = [b"\xaa" * 32, b"\xaa" * 32, b"\xbb" * 32, b"\xbb" * 32, b"\xcc" * 32]
        with patch("agent_dlp.dlp.engine.hmac.digest", side_effect=digests):
            first = coll_vault.resolve("SECRET", "one", {})
            coll_vault.commit({first: "one"})
            second = coll_vault.resolve("SECRET", "two", {})
            third = coll_vault.resolve("SECRET", "three", {second: ("SECRET", "two")})
        self.assertEqual(len({first, second, third}), 3)

    async def _cancel_inflight_scan(self, addon: DLP, raw_body: bytes) -> None:
        flow = FakeFlow(flow_id="f-cancel", request=FakeRequest(content=raw_body))
        started: asyncio.Future[asyncio.Task[Any]] = asyncio.get_running_loop().create_future()
        release = asyncio.Event()

        real_to_thread = asyncio.to_thread

        async def slow_scan(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            if fn is not _scan_uncommitted:
                return await real_to_thread(fn, *args, **kwargs)
            worker = asyncio.current_task()
            assert worker is not None
            started.set_result(worker)
            await release.wait()
            return fn(*args, **kwargs)

        with patch("agent_dlp.proxy.request_handler.asyncio.to_thread", new=slow_scan):
            req_task = asyncio.create_task(addon.request(cast(HTTPFlow, flow)))
            worker = await asyncio.wait_for(started, timeout=2)
            req_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await req_task
            release.set()
            await worker

    def test_session_vault_lru_eviction_collision_probe_and_rejected_request_isolation(self) -> None:
        self._assert_vault_lru_and_collision()
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            addon.config = replace(DEFAULT_CONFIG, vault_scope=VaultScope.SHARED)
            assert addon.scanner is not None
            addon.scanner.vault = SessionVault(max_entries=2, key=b"s" * 32)
            for idx, secret in enumerate(("sk-test1111111111abcdefghij", "sk-test2222222222abcdefghij")):
                ok_flow = FakeFlow(
                    flow_id=f"seed-{idx}",
                    request=FakeRequest(content=json.dumps({"input": secret}).encode()),
                )
                asyncio.run(addon.request(cast(HTTPFlow, ok_flow)))
                addon.error(cast(HTTPFlow, ok_flow))
            baseline, _, _ = addon.scanner.vault.snapshot()
            self.assertEqual(len(baseline), 2)

            big_raw = FakeFlow(
                flow_id="f-413-raw",
                request=FakeRequest(content=b'{"input":"' + b"x" * (MAX_BODY + 16) + b'"}'),
            )
            asyncio.run(addon.request(cast(HTTPFlow, big_raw)))
            self.assertEqual(big_raw.response.status_code, 413)

            big_out = FakeFlow(
                flow_id="f-413-out",
                request=FakeRequest(content=b'{"i":"sk-test3333333333abcdefghij"}'),
            )
            with patch("agent_dlp.proxy.request_handler.MAX_BODY", 42):
                asyncio.run(addon.request(cast(HTTPFlow, big_out)))
            self.assertEqual(big_out.response.status_code, 413)

            too_many = FakeFlow(
                flow_id="f-422-cap",
                request=FakeRequest(
                    content=b'{"input":"sk-test4444444444abcdefghij and sk-test5555555555abcdefghij"}',
                ),
            )
            with patch("agent_dlp.dlp.engine.MAX_MAPPINGS", 1), patch.object(addon.scanner, "vault", addon.scanner.vault):
                asyncio.run(addon.request(cast(HTTPFlow, too_many)))
            self.assertEqual(too_many.response.status_code, 422)
            self.assertEqual(MAX_MAPPINGS, 8192)

            asyncio.run(self._cancel_inflight_scan(
                addon, b'{"input":"sk-test6666666666abcdefghij"}',
            ))
            after, _, _ = addon.scanner.vault.snapshot()
            self.assertEqual(after, baseline)

    def test_vendor_secrets_proxy_round_trip_and_stats_privacy(self) -> None:
        vendor_tokens = (
            "tskey-auth-" + "A" * 8 + "-" + "b" * 16,
            "glc_" + "A" * 30 + "+/==",
            "glrt-" + "A" * 20,
            "dp.st." + "A" * 40,
            "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 24,
            "123456789:AA" + "A" * 33,
        )
        assigned_token = "gsk_" + "A" * 40
        content = "\n".join((*vendor_tokens, f'api_key = "{assigned_token}"'))
        payload = {"messages": [{"role": "user", "content": content}]}
        raw_request = json.dumps(payload).encode("utf-8")

        async def exercise(addon: DLP) -> None:
            flow = FakeFlow(
                flow_id="f-vendor-rt",
                request=FakeRequest(content=raw_request, headers={"content-type": "application/json"}),
            )
            await addon.request(cast(HTTPFlow, flow))
            assert flow.request.content is not None
            upstream_body = flow.request.content.decode("utf-8")
            all_tokens = (*vendor_tokens, assigned_token)
            for token in all_tokens:
                self.assertNotIn(token, upstream_body)
            self.assertEqual(len(addon.mappings[flow.id]), len(all_tokens))
            self.assertEqual(addon.stats.data["by_kind"].get("SECRET"), len(all_tokens))

            flow.response = FakeMessage(
                content=flow.request.content,
                headers={"content-type": "application/json"},
            )
            await addon.response(cast(HTTPFlow, flow))
            assert flow.response.content is not None
            self.assertEqual(json.loads(flow.response.content.decode("utf-8")), payload)
            raw_stats = addon.stats.path.read_text(encoding="utf-8")
            for token in all_tokens:
                self.assertNotIn(token, raw_stats)

        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            asyncio.run(exercise(addon))

    @unittest.skipUnless(os.name == "posix", "Requires Unix filesystem permissions")
    def test_session_directory_chmod_failure_uses_disk_mode(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            directory = sessions_dir(root)
            directory.mkdir()
            directory.chmod(0o755)
            with patch.object(Path, "chmod", autospec=True, side_effect=PermissionError) as chmod:
                with self.assertRaisesRegex(PermissionError, "owner-only"):
                    create_session(root)
                chmod.assert_called_once_with(directory, 0o700)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)
            self.assertEqual(list(directory.iterdir()), [])

            directory.chmod(0o700)
            with patch.object(Path, "chmod", autospec=True, side_effect=PermissionError) as chmod:
                credentials = create_session(root)
                chmod.assert_any_call(directory, 0o700)
            record = directory / f"{credentials.scope_id}.json"
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "posix", "Requires Unix filesystem permissions")
    def test_session_record_chmod_failure_uses_disk_mode(self) -> None:
        from agent_dlp.proxy import session

        with tempfile.TemporaryDirectory() as folder:
            record = Path(folder) / "fixture.json"
            record.touch()
            for mode in (0o600, 0o644):
                with self.subTest(mode=oct(mode)):
                    record.chmod(mode)
                    expected = nullcontext() if mode == 0o600 else self.assertRaisesRegex(PermissionError, "owner-only")
                    with patch.object(Path, "chmod", autospec=True, side_effect=PermissionError) as chmod, expected:
                        session._chmod_owner(record, 0o600)
                    chmod.assert_called_once_with(record, 0o600)
                    self.assertEqual(stat.S_IMODE(record.stat().st_mode), mode)

    @unittest.skipUnless(os.name == "posix", "Requires Unix filesystem permissions")
    def test_session_repairs_directory_and_record_permissions(self) -> None:
        from agent_dlp.proxy import session

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            directory = sessions_dir(root)
            directory.mkdir()
            directory.chmod(0o755)
            credentials = create_session(root)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            record = directory / f"{credentials.scope_id}.json"
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)
            fixture = directory / "fixture.json"
            fixture.touch()
            fixture.chmod(0o644)
            session._chmod_owner(fixture, 0o600)
            self.assertEqual(stat.S_IMODE(fixture.stat().st_mode), 0o600)

    def test_session_scope_registry_auth_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            creds = create_session(state_dir)
            self.assertTrue(session_exists(state_dir, creds.scope_id))
            self.assertEqual(verify_proxy_authorization(state_dir, creds.proxy_auth_header()), creds.scope_id)
            self.assertIn(f"dlp-{creds.scope_id}:{creds.token}@127.0.0.1:8080", creds.proxy_url("127.0.0.1", 8080))
            stored = (sessions_dir(state_dir) / f"{creds.scope_id}.json").read_text(encoding="utf-8")
            self.assertNotIn(creds.token, stored)
            wrong = replace(creds, token="wrong-token-value")
            self.assertIsNone(verify_proxy_authorization(state_dir, wrong.proxy_auth_header()))
            for bad in (None, "", "Bearer abc", "Basic !!!", "Basic " + "YWJj", "Basic dXNlcjpwYXNz"):
                self.assertIsNone(verify_proxy_authorization(state_dir, bad))
            self.assertFalse(session_exists(state_dir, "../escape"))
            delete_session(state_dir, "../escape")
            corrupt_id = "a" * 32
            (sessions_dir(state_dir) / f"{corrupt_id}.json").write_text("{bad", encoding="utf-8")
            self.assertIsNone(verify_proxy_authorization(
                state_dir, replace(creds, scope_id=corrupt_id).proxy_auth_header(),
            ))
            (sessions_dir(state_dir) / f"{corrupt_id}.json").write_text(
                json.dumps({"scope_id": corrupt_id, "token_hash": 123}), encoding="utf-8",
            )
            self.assertIsNone(verify_proxy_authorization(
                state_dir, replace(creds, scope_id=corrupt_id).proxy_auth_header(),
            ))
            delete_session(state_dir, creds.scope_id)
            self.assertFalse(session_exists(state_dir, creds.scope_id))
            self.assertIsNone(verify_proxy_authorization(state_dir, creds.proxy_auth_header()))
            create_session(state_dir)
            clear_sessions(state_dir)
            self.assertFalse(sessions_dir(state_dir).exists())
            clear_sessions(state_dir)

    def test_scanner_scoped_vaults_isolate_keys_restoration_eviction_and_deletion(self) -> None:
        scanner = Scanner(Policy())
        secret = "sk-test1234567890abcdefghij"
        _, map_a = scanner.sanitize({"input": secret}, scope="scope-a")
        _, map_b = scanner.sanitize({"input": secret}, scope="scope-b")
        (tok_a,) = map_a.keys()
        (tok_b,) = map_b.keys()
        self.assertNotEqual(tok_a, tok_b)
        snap_a, _, _ = scanner.restoration_snapshot(scope="scope-a")
        snap_b, _, _ = scanner.restoration_snapshot(scope="scope-b")
        self.assertEqual(snap_a, {tok_a: secret})
        self.assertEqual(snap_b, {tok_b: secret})
        self.assertNotIn(tok_a, snap_b)
        _, map_ephemeral = scanner.sanitize({"input": secret}, scope=None)
        (tok_eph,) = map_ephemeral.keys()
        self.assertNotIn(tok_eph, snap_a)
        self.assertEqual(scanner.restoration_snapshot(map_ephemeral, scope=None)[0], map_ephemeral)
        self.assertEqual(scanner.restoration_snapshot(scope="unknown-scope")[0], {})
        scanner.commit_mappings(map_ephemeral, scope=None)
        self.assertEqual(scanner.vault_metrics().minted_total, 2)
        self.assertTrue(scanner.delete_scope("scope-a"))
        self.assertFalse(scanner.delete_scope("scope-a"))
        self.assertEqual(scanner.restoration_snapshot(scope="scope-a")[0], {})
        self.assertEqual(scanner.restoration_snapshot(scope="scope-b")[0], {tok_b: secret})
        self.assertEqual(scanner.vault_metrics().minted_total, 2)
        with patch.object(engine_module, "MAX_VAULT_SCOPES", 2):
            scanner.sanitize({"input": secret}, scope="scope-c")
            scanner.sanitize({"input": secret}, scope="scope-d")
        self.assertNotIn("scope-b", scanner.active_scopes())
        self.assertEqual(set(scanner.active_scopes()), {"scope-c", "scope-d"})
        scanner.sanitize({"input": secret}, scope=DEFAULT_SCOPE)
        self.assertTrue(scanner.delete_scope(DEFAULT_SCOPE))
        self.assertEqual(len(scanner.vault), 0)

    def _connect_scope(self, addon: DLP, state_dir: Path, conn_id: str) -> tuple[Any, Any]:
        session = create_session(state_dir)
        conn = SimpleNamespace(id=conn_id)
        connect = FakeFlow(
            flow_id=f"connect-{conn_id}",
            request=FakeRequest(headers={"proxy-authorization": session.proxy_auth_header()}),
            client_conn=conn,
        )
        addon.http_connect(cast(HTTPFlow, connect))
        self.assertNotIn("proxy-authorization", connect.request.headers)
        return session, conn

    def _roundtrip_json(
        self, addon: DLP, flow_id: str, request_text: str, response_text: str, *, conn: Any = None,
    ) -> tuple[str, str]:
        flow = FakeFlow(
            flow_id=flow_id,
            request=FakeRequest(
                host="api.anthropic.com",
                path="/v1/messages",
                content=json.dumps({"messages": [{"role": "user", "content": request_text}]}).encode(),
            ),
            client_conn=conn,
        )
        asyncio.run(addon.request(cast(HTTPFlow, flow)))
        assert flow.request.content is not None
        sent = json.loads(flow.request.content)["messages"][0]["content"]
        flow.response = FakeMessage(
            content=json.dumps({"content": [{"type": "text", "text": response_text}]}).encode(),
            headers={"content-type": "application/json"},
        )
        asyncio.run(addon.response(cast(HTTPFlow, flow)))
        return sent, json.loads(flow.response.content)["content"][0]["text"]

    def test_follow_up_restores_retained_mapping_after_scoped_eviction(self) -> None:
        older, newer = "ProjectAlpha", "ProjectBravo"
        policy = Policy(deny_terms=(("PROJECT", older), ("PROJECT", newer)))
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            addon = DLP(state_dir / "dlp-stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=state_dir)
            # Fit one PROJECT mapping per scope and keep aggregate capacity available.
            addon.scanner = Scanner(policy, max_scope_vault_bytes=80)
            _, owner = self._connect_scope(addon, state_dir, "owner")
            _, other = self._connect_scope(addon, state_dir, "other")

            old_token, _ = self._roundtrip_json(addon, "old", older, "Acknowledged", conn=owner)
            self.assertRegex(old_token, r"^\[REDACTED_PROJECT_\d{29}\]$")
            _, reply = self._roundtrip_json(addon, "before", "Continue", old_token, conn=owner)
            self.assertEqual(reply, older)

            new_token, _ = self._roundtrip_json(addon, "new", newer, "Acknowledged", conn=owner)
            self.assertRegex(new_token, r"^\[REDACTED_PROJECT_\d{29}\]$")
            self.assertEqual(addon.scanner.vault_metrics().evictions_total, 1)
            literal = "[REDACTED_PROJECT_123]"
            echo = f"{old_token} / {new_token} / {literal}"
            sent, reply = self._roundtrip_json(addon, "after", "Continue", echo, conn=owner)
            self.assertEqual((sent, reply), ("Continue", f"{old_token} / {newer} / {literal}"))
            _, other_reply = self._roundtrip_json(addon, "other", "Continue", echo, conn=other)
            self.assertEqual(other_reply, echo)
            reminted, recovered = self._roundtrip_json(addon, "recover", older, old_token, conn=owner)
            self.assertEqual((reminted, recovered), (old_token, older))
            self.assertFalse(addon.mappings)
            stats = addon.stats.path.read_text(encoding="utf-8")
            self.assertNotIn(older, stats)
            self.assertNotIn(newer, stats)
            restoration = json.loads(stats)["restoration"]
            self.assertEqual(restoration["expected_mapping_misses_total"], 1)
            for token in (old_token, new_token, literal):
                self.assertNotIn(token, json.dumps(restoration))

    def test_mapping_loss_after_total_budget_eviction_and_scope_deletion(self) -> None:
        scanner = Scanner(Policy(), max_total_vault_bytes=80)
        token = "[REDACTED_SECRET_68934404934950295731328178034]"
        other = "[REDACTED_SECRET_66932896049075714478049826545]"
        scanner.commit_mappings({token: "synthetic fixture"}, scope="owner")
        scanner.commit_mappings({other: "synthetic fixture"}, scope="other")
        lost: set[str] = set()
        mapping, _, _ = scanner.restoration_snapshot(scope="owner", lost=lost)
        self.assertEqual((mapping, lost), ({}, {token}))
        self.assertTrue(scanner.delete_scope("owner"))
        lost.clear()
        mapping, _, _ = scanner.restoration_snapshot(scope="owner", lost=lost)
        self.assertEqual((mapping, lost), ({}, set()))

    def test_mapping_loss_history_is_bounded_and_expires(self) -> None:
        vault = SessionVault(max_entries=1)
        tokens = [f"[REDACTED_PROJECT_{index}]" for index in range(5)]
        lost: set[str] = set()
        with (
            patch("agent_dlp.dlp.engine.MAX_LOST_MAPPINGS", 2),
            patch("agent_dlp.dlp.engine.monotonic", return_value=100) as clock,
        ):
            for token in tokens:
                vault.commit({token: "synthetic fixture"})
            vault.snapshot(lost=lost)
            self.assertEqual(lost, set(tokens[2:4]))
            lost.clear()
            vault.snapshot({tokens[2]: "in-flight fixture"}, lost=lost)
            self.assertEqual(lost, {tokens[3]})
            lost.clear()
            clock.return_value += 3600
            vault.snapshot(lost=lost)
            self.assertEqual(lost, set())

    def test_session_cleanup_coalesces_and_runs_while_idle(self) -> None:
        async def exercise(root: Path) -> None:
            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            scanner = Scanner(Policy())
            addon.scanner = scanner
            live, conn = self._connect_scope(addon, root, "live")
            other, _ = self._connect_scope(addon, root, "other")
            for session in (live, other):
                scanner.commit_mappings({"synthetic": "fixture"}, scope=session.scope_id)
            delete_session(root, other.scope_id)
            swept = asyncio.Event()
            original = addon._sweep_deleted_scopes

            def observe() -> None:
                original()
                swept.set()

            with (
                patch("agent_dlp.proxy.addon.SCOPE_SWEEP_SECONDS", 60.0),
                patch.object(addon, "_sweep_deleted_scopes", side_effect=observe) as sweep,
            ):
                timers: list[asyncio.TimerHandle | None] = []
                for index in range(3):
                    flow = FakeFlow(str(index), FakeRequest(content=b'{"input":"clean"}'), client_conn=conn)
                    await addon.request(cast(HTTPFlow, flow))
                    addon.error(cast(HTTPFlow, flow))
                    timers.append(addon._sweep_timer)
                first_timer = timers[0]
                assert first_timer is not None
                self.assertTrue(all(handle is first_timer for handle in timers))
                addon.client_disconnected(conn)
                sweep.assert_not_called()
                self.assertIn(other.scope_id, scanner.active_scopes())
                addon._cancel_sweep()
                with patch("agent_dlp.proxy.addon.SCOPE_SWEEP_SECONDS", 0.01):
                    addon._schedule_sweep()
                async with asyncio.timeout(5):
                    await swept.wait()
                sweep.assert_called_once()
                self.assertEqual(scanner.active_scopes(), (live.scope_id,))
                timer = addon._sweep_timer
                assert timer is not None
                self.assertIsNot(timer, first_timer)
                addon.done()
                self.assertTrue(timer.cancelled())

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(exercise(Path(folder)))

    def test_scope_eviction_refreshes_stats_snapshot(self) -> None:
        async def flush(stats: DLPStats) -> None:
            if stats._background_flush is not None:
                await stats._background_flush

        async def exercise(root: Path) -> None:
            unbound = DLPStats(root / "unbound-stats.json")
            unbound.refresh_deferred()
            self.assertFalse(unbound.path.exists())

            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            scanner = Scanner(Policy())
            addon.scanner = scanner
            addon.stats.reset(scanner=scanner)
            await flush(addon.stats)

            swept_session, _ = self._connect_scope(addon, root, "swept")
            scanner.commit_mappings({"[REDACTED_SECRET_1]": "synthetic-swept"}, scope=swept_session.scope_id)
            addon.stats.refresh_deferred()
            await flush(addon.stats)
            before = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertGreater(before["vault"]["bytes"], 0)
            self.assertEqual(before["vault"]["entries"], 1)

            delete_session(root, swept_session.scope_id)
            addon._sweep_deleted_scopes()
            await flush(addon.stats)
            after_sweep = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(after_sweep["vault"]["bytes"], 0)
            self.assertEqual(after_sweep["vault"]["entries"], 0)

            disc_session, disc_conn = self._connect_scope(addon, root, "disc")
            scanner.commit_mappings({"[REDACTED_SECRET_2]": "synthetic-disc"}, scope=disc_session.scope_id)
            addon.stats.refresh_deferred()
            await flush(addon.stats)
            self.assertGreater(json.loads(addon.stats.path.read_text(encoding="utf-8"))["vault"]["bytes"], 0)

            delete_session(root, disc_session.scope_id)
            addon.client_disconnected(disc_conn)
            await flush(addon.stats)
            after_disc = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(after_disc["vault"]["bytes"], 0)
            self.assertEqual(after_disc["vault"]["entries"], 0)
            addon.done()

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(exercise(Path(folder)))

    def test_revocation_blocks_inflight_json_and_open_stream(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            addon.scanner = Scanner(Policy())
            session, conn = self._connect_scope(addon, root, "active")
            buffered = FakeFlow("json", FakeRequest(), client_conn=conn)
            stream = FakeFlow("sse", FakeRequest(), client_conn=conn)
            for flow in (buffered, stream):
                addon._flow_scopes[flow.id] = session.scope_id
                addon.mappings[flow.id] = {"[REDACTED_PROJECT_1]": "ProjectAlpha"}
            buffered.response = FakeMessage(b'{"text":"[REDACTED_PROJECT_1]"}', {"content-type": "application/json"})
            stream.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, stream))
            delete_session(root, session.scope_id)
            output = b"".join(stream.response.stream(b'data: {"text":"[REDACTED_PROJECT_1]"}\n\n'))
            self.assertIn(b"restoration_failed", output)
            self.assertNotIn(b"ProjectAlpha", output)
            asyncio.run(addon.response(cast(HTTPFlow, stream)))
            asyncio.run(addon.response(cast(HTTPFlow, buffered)))
            self.assertEqual(getattr(buffered.response, "status_code", None), 502)
            self.assertFalse(addon.mappings)
            self.assertFalse(addon._stream_snapshot_bytes)

    def test_vault_scope_isolation_concurrent_turns_deletion_untrusted_and_shutdown(self) -> None:
        with self.assertRaises(ConfigError):
            load_runtime_config(overrides={"vault_scope": "invalid"})
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            addon = DLP(state_dir / "dlp-stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=state_dir)
            addon.scanner = Scanner(Policy(deny_terms=(("PROJECT", "ProjectAlpha"),)))
            sess_a, conn_a = self._connect_scope(addon, state_dir, "conn-a")
            _, conn_b = self._connect_scope(addon, state_dir, "conn-b")

            # Seed two independent conversations concurrently with the same sensitive value.
            flow_a = FakeFlow(
                flow_id="f-a1",
                request=FakeRequest(
                    host="api.anthropic.com", path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "ProjectAlpha"}]}).encode(),
                ),
                client_conn=conn_a,
            )
            flow_b = FakeFlow(
                flow_id="f-b1",
                request=FakeRequest(
                    host="api.anthropic.com", path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "ProjectAlpha"}]}).encode(),
                ),
                client_conn=conn_b,
            )

            async def run_concurrent() -> None:
                await asyncio.gather(
                    addon.request(cast(HTTPFlow, flow_a)),
                    addon.request(cast(HTTPFlow, flow_b)),
                )

            asyncio.run(run_concurrent())
            assert flow_a.request.content is not None and flow_b.request.content is not None
            tok_a = json.loads(flow_a.request.content)["messages"][0]["content"]
            tok_b = json.loads(flow_b.request.content)["messages"][0]["content"]
            self.assertNotEqual(tok_a, tok_b)
            flow_a.response = FakeMessage(
                content=json.dumps({"content": [{"type": "text", "text": tok_b}]}).encode(),
                headers={"content-type": "application/json"},
            )
            flow_b.response = FakeMessage(
                content=json.dumps({"content": [{"type": "text", "text": tok_a}]}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow_a)))
            asyncio.run(addon.response(cast(HTTPFlow, flow_b)))
            self.assertEqual(json.loads(flow_a.response.content)["content"][0]["text"], tok_b)
            self.assertEqual(json.loads(flow_b.response.content)["content"][0]["text"], tok_a)

            # Session B cannot restore Session A's placeholder in SSE either; Session A Turn 2 CAN.
            b_sse_text, b_sse_args = self._stream_anthropic_placeholder_edit(addon, tok_a, client_conn=conn_b, flow_id="f-b-sse")
            self.assertEqual(b_sse_text, f"Apply {tok_a} done")
            self.assertEqual(b_sse_args, {"new_string": f'project = "{tok_a}"'})
            a_sse_text, a_sse_args = self._stream_anthropic_placeholder_edit(addon, tok_a, client_conn=conn_a, flow_id="f-a-sse")
            self.assertEqual(a_sse_text, "Apply ProjectAlpha done")
            self.assertEqual(a_sse_args, {"new_string": 'project = "ProjectAlpha"'})

            # Untrusted / forged and missing sessions cannot access Session A's vault.
            forged_conn = SimpleNamespace(id="conn-forged")
            addon.http_connect(cast(HTTPFlow, FakeFlow(
                flow_id="f-forged-connect",
                request=FakeRequest(headers={"proxy-authorization": replace(sess_a, token="forged").proxy_auth_header()}),
                client_conn=forged_conn,
            )))
            _, forged_reply = self._roundtrip_json(addon, "f-forged", "clean", tok_a, conn=forged_conn)
            self.assertEqual(forged_reply, tok_a)
            _, anon_reply = self._roundtrip_json(addon, "f-anon", "clean", tok_a, conn=None)
            self.assertEqual(anon_reply, tok_a)

            # Deleting Session A releases its mappings immediately.
            delete_session(state_dir, sess_a.scope_id)
            _, after_delete = self._roundtrip_json(addon, "f-a-after-del", "clean", tok_a, conn=conn_a)
            self.assertEqual(after_delete, tok_a)
            self.assertNotIn(sess_a.scope_id, addon.scanner.active_scopes())
            addon.client_disconnected(conn_a)

            # Stack shutdown releases all remaining scopes.
            addon.done()
            self.assertEqual(addon.scanner.active_scopes(), ())
            self.assertEqual(addon.scanner.vault_metrics().entries, 0)
            self.assertFalse(addon.mappings)
            self.assertNotIn("ProjectAlpha", (state_dir / "dlp-stats.json").read_text(encoding="utf-8"))

    def test_byte_budgets_bound_original_values_vault_churn_and_span_cache(self) -> None:
        scanner = Scanner(
            Policy(),
            max_original_bytes=64,
            max_request_mapping_bytes=160,
            max_scope_vault_bytes=260,
            max_total_vault_bytes=420,
            max_cache_bytes=180,
        )
        with self.assertRaises(BudgetExceeded):
            scanner.sanitize({"password": "X" * 65})
        with self.assertRaises(BudgetExceeded):
            scanner.sanitize({"messages": [
                {"password": "A" * 40},
                {"api_key": "B" * 40},
                {"client_secret": "C" * 40},
            ]})
        for idx in range(12):
            scope = f"scope-{idx % 4}"
            secret = f"sk-budget-{idx:02d}-" + ("Q" * 24)
            scanner.sanitize({"messages": [{"role": "user", "content": secret}]}, scope=scope)
            vault_stats = scanner.vault_metrics()
            cache_stats = scanner.cache_metrics()
            self.assertLessEqual(vault_stats.bytes, 420)
            self.assertLessEqual(cache_stats.bytes, 180)
        self.assertGreater(scanner.vault_metrics().evictions_total, 0)
        self.assertGreater(scanner.vault_metrics().peak_bytes, 0)
        self.assertGreater(scanner.cache_metrics().peak_bytes, 0)
        scanner.clear_vault()
        self.assertEqual(scanner.vault_metrics().bytes, 0)

    def test_requestheaders_rejects_oversized_content_length_early(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            addon = DLP(stats_file=Path(tmp) / "stats.json")
            addon.scanner = Scanner(Policy())
            big = FakeFlow(
                flow_id="f-early-413",
                request=FakeRequest(headers={
                    "content-type": "application/json",
                    "content-length": str(MAX_BODY + 1),
                }),
            )
            addon.requestheaders(cast(HTTPFlow, big))
            self.assertEqual(big.response.status_code, 413)
            self.assertIn(b"DLP", big.response.content)
            asyncio.run(addon.request(cast(HTTPFlow, big)))
            self.assertEqual(addon.stats.data["blocked_by_status"]["413"], 1)

            unmapped = FakeFlow(
                flow_id="f-unmapped-big",
                request=FakeRequest(
                    host="example.com",
                    path="/upload",
                    headers={"content-length": str(MAX_BODY + 100)},
                ),
            )
            addon.requestheaders(cast(HTTPFlow, unmapped))
            self.assertIsNone(unmapped.response)

            addon.config = replace(runtime_config.DEFAULT_CONFIG, mode=runtime_config.Mode.COMPRESSION_ONLY)
            comp_big = FakeFlow(
                flow_id="f-comp-413",
                request=FakeRequest(headers={"content-length": str(MAX_BODY + 1)}),
            )
            addon.requestheaders(cast(HTTPFlow, comp_big))
            self.assertEqual(comp_big.response.status_code, 413)
            self.assertIn(b"Proxy", comp_big.response.content)

    def test_scan_admission_bounds_active_queued_pending_bytes_and_cancellation(self) -> None:
        async def scenario() -> tuple[DLP, list[FakeFlow]]:
            with tempfile.TemporaryDirectory() as tmp:
                addon = DLP(
                    stats_file=Path(tmp) / "stats.json",
                    max_active_scans=1,
                    max_queued_scans=1,
                    max_pending_scan_bytes=200,
                )
                addon.scanner = Scanner(Policy())
                addon.config = replace(runtime_config.DEFAULT_CONFIG, vault_scope=runtime_config.VaultScope.SHARED)
                entered, release = Event(), Event()
                real_scan = proxy_request_handler.scan_uncommitted

                def blocked_scan(*args: Any, **kwargs: Any) -> Any:
                    entered.set()
                    release.wait(timeout=5)
                    return real_scan(*args, **kwargs)

                body = b'{"input":"sk-admit1111111111abcdefghij"}'
                f1 = FakeFlow(flow_id="f-a1", request=FakeRequest(content=body))
                f2 = FakeFlow(flow_id="f-a2", request=FakeRequest(content=body))
                f3 = FakeFlow(flow_id="f-a3", request=FakeRequest(content=body))
                with patch("agent_dlp.proxy.request_handler.scan_uncommitted", side_effect=blocked_scan):
                    t1 = asyncio.create_task(addon.request(cast(HTTPFlow, f1)))
                    await asyncio.to_thread(entered.wait, 5)
                    t2 = asyncio.create_task(addon.request(cast(HTTPFlow, f2)))
                    await asyncio.sleep(0.02)
                    await addon.request(cast(HTTPFlow, f3))
                    self.assertEqual(f3.response.status_code, 503)
                    self.assertEqual(addon.resource_metrics()["scans_active"], 1)
                    self.assertEqual(addon.resource_metrics()["scans_queued"], 1)
                    # Cancel queued waiter f2 and active worker f1.
                    t2.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await t2
                    self.assertEqual(addon.resource_metrics()["scans_queued"], 0)
                    t1.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await t1
                    self.assertEqual(addon.resource_metrics()["scans_active"], 1)
                    release.set()
                    for _ in range(50):
                        if addon.resource_metrics()["scans_active"] == 0:
                            break
                        await asyncio.sleep(0.01)
                self.assertEqual(addon.resource_metrics()["scans_active"], 0)
                self.assertEqual(addon.resource_metrics()["pending_scan_bytes"], 0)
                # Pending byte budget rejects a single request exceeding max_pending_scan_bytes.
                f_big = FakeFlow(flow_id="f-big", request=FakeRequest(content=b'{"input":"' + (b"x" * 220) + b'"}'))
                await addon.request(cast(HTTPFlow, f_big))
                self.assertEqual(f_big.response.status_code, 503)
                return addon, [f1, f2, f3, f_big]

        addon, _ = asyncio.run(scenario())
        metrics = addon.resource_metrics()
        self.assertGreaterEqual(metrics["overload_rejections"], 2)
        self.assertEqual(addon.stats.data["blocked_by_status"]["503"], 2)

    def test_scan_admission_cancel_during_handoff(self) -> None:
        async def scenario(cancel_before_release: bool) -> None:
            admission = proxy_resource_budget.ScanAdmission(max_active=1)
            await admission.acquire(1)
            first = asyncio.create_task(admission.acquire(2))
            second = asyncio.create_task(admission.acquire(4))
            third = asyncio.create_task(admission.acquire(8))
            await asyncio.sleep(0)
            if cancel_before_release:
                first.cancel()
                admission.release(1)
            else:
                admission.release(1)
                first.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await first
            await second
            self.assertEqual((admission.active, admission.queued, admission.pending_bytes), (1, 1, 12))
            admission.release(4)
            await third
            admission.release(8)
            self.assertEqual((admission.active, admission.pending_bytes), (0, 0))

        for before in (True, False):
            asyncio.run(scenario(before))

    def test_optional_response_inspection_is_bounded_and_offloaded(self) -> None:
        async def scenario() -> None:
            config = proxy_response_handler
            body = b'{"usage":{"output_tokens":5}}'
            for encoding in ("identity", "gzip"):
                for size in (127, 128, 129):
                    padded = body.ljust(size)
                    raw = gzip.compress(padded) if encoding == "gzip" else padded
                    response = proxy_response_handler.http.Response.make(200, raw)
                    response.headers["content-encoding"] = encoding
                    with (patch.object(config, "MAX_BODY", 128), patch.object(config, "RESPONSE_OFFLOAD_BYTES", 128),
                          patch.object(asyncio, "to_thread", wraps=asyncio.to_thread) as worker):
                        result = await config.inspect_unmapped_response(response, frozenset())
                    self.assertEqual(result.usage.output_tokens, 5 if size <= 128 else 0)
                    self.assertEqual(worker.await_count, int(encoding == "gzip" or size == 128))
                    self.assertEqual(response.raw_content, raw)
                    self.assertEqual(response.headers["content-encoding"], encoding)

        asyncio.run(scenario())

    def test_inflight_and_snapshot_budgets_enforce_limits_and_export_sanitized_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stats_path = Path(tmp) / "dlp-stats.json"
            addon = DLP(
                stats_file=stats_path,
                max_inflight_mapping_bytes=120,
                max_restoration_snapshot_bytes=120,
            )
            addon.scanner = Scanner(Policy(), max_original_bytes=48)
            addon.config = replace(runtime_config.DEFAULT_CONFIG, vault_scope=runtime_config.VaultScope.SHARED)
            secret = "sk-inflight11111111abcdefghij"
            f1 = FakeFlow(flow_id="f-if-1", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            f2 = FakeFlow(flow_id="f-if-2", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, f1)))
            self.assertIsNone(f1.response)
            # Slow upstream holds f1's mapping; second concurrent request hits in-flight byte budget.
            asyncio.run(addon.request(cast(HTTPFlow, f2)))
            self.assertEqual(f2.response.status_code, 503)
            self.assertGreater(addon.resource_metrics()["inflight_mapping_bytes"], 0)

            # Oversized single value fails closed with 413.
            f_val = FakeFlow(flow_id="f-val-413", request=FakeRequest(content=json.dumps({"password": "P" * 60}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, f_val)))
            self.assertEqual(f_val.response.status_code, 413)

            # Complete f1 even after scope vault is cleared (response outlives vault state).
            placeholder = next(iter(addon.mappings[f1.id]))
            addon.scanner.clear_vault()
            f1.response = FakeMessage(
                content=json.dumps({"output": placeholder}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, f1)))
            self.assertEqual(json.loads(f1.response.content)["output"], secret)
            self.assertEqual(addon.resource_metrics()["inflight_mapping_bytes"], 0)
            self.assertEqual(addon.resource_metrics()["restoration_snapshot_bytes"], 0)

            # Snapshot budget exhaustion fails buffered and SSE responses with 502 restoration_limit.
            tight = DLP(stats_file=stats_path, max_restoration_snapshot_bytes=10)
            tight.scanner = Scanner(Policy())
            tight.config = replace(runtime_config.DEFAULT_CONFIG, vault_scope=runtime_config.VaultScope.SHARED)
            f_buf = FakeFlow(flow_id="f-snap-buf", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(tight.request(cast(HTTPFlow, f_buf)))
            f_buf.response = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json"})
            asyncio.run(tight.response(cast(HTTPFlow, f_buf)))
            self.assertEqual(f_buf.response.status_code, 502)
            self.assertEqual(json.loads(f_buf.response.content), {"error": {"code": "restoration_limit"}})

            f_sse = FakeFlow(flow_id="f-snap-sse", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(tight.request(cast(HTTPFlow, f_sse)))
            f_sse.response = FakeMessage(content=b"", headers={"content-type": "text/event-stream"})
            tight.responseheaders(cast(HTTPFlow, f_sse))
            self.assertEqual(f_sse.response.status_code, 502)
            # mitmproxy replaces the error body with the upstream one before the response hook.
            f_sse.response.content = b'data: {"type":"ping"}\n\n'
            asyncio.run(tight.response(cast(HTTPFlow, f_sse)))
            self.assertEqual(json.loads(f_sse.response.content), {"error": {"code": "restoration_limit"}})
            self.assertEqual(f_sse.response.headers["content-type"], "application/json")
            self.assertEqual(tight.resource_metrics()["restoration_snapshot_bytes"], 0)

            # Exported stats & CLI report include resources and contain zero secret values.
            raw_stats = stats_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_stats)
            rendered = "\n".join(format_dlp_stats(stats_path))
            self.assertIn("Resources:", rendered)
            self.assertIn("Budgets (bytes):", rendered)


class CodeFirstScannerTests(unittest.TestCase):
    def setUp(self):
        self.scanner = Scanner(Policy())

    def test_legacy_function_call_and_tool_description_round_trip(self) -> None:
        canary = "sk-test-function-fixture-value"
        payload = {
            "messages": [{"role": "assistant", "function_call": {
                "name": "lookup", "arguments": json.dumps({"query": canary}, separators=(",", ":")),
            }}],
            "tools": [{"type": "function", "function": {"name": "lookup", "description": canary}}],
        }
        sanitized, mapping = self.scanner.sanitize(payload)
        function_call = sanitized["messages"][0]["function_call"]
        placeholder = json.loads(function_call["arguments"])["query"]
        self.assertEqual(mapping, {placeholder: canary})
        self.assertEqual(function_call["name"], "lookup")
        self.assertEqual(sanitized["tools"][0]["function"]["description"], placeholder)
        self.assertEqual(restore_json(sanitized, mapping), payload)

    def test_nested_secret_key_values_use_regular_detectors(self) -> None:
        direct_value = "fixture-value"
        nested_canary = "sk-test-nested-fixture-value"
        payload = {"api_key": direct_value, "password": {"label": direct_value, "value": nested_canary}}
        sanitized, mapping = self.scanner.sanitize(payload)
        self.assertEqual(mapping[sanitized["api_key"]], direct_value)
        self.assertEqual(sanitized["password"]["label"], direct_value)
        self.assertEqual(mapping[sanitized["password"]["value"]], nested_canary)
        self.assertEqual(restore_json(sanitized, mapping), payload)

    def test_canary_secrets_pii_round_trip_and_stats_privacy(self):
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        )
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAnFakeKeyBody==\n-----END RSA PRIVATE KEY-----"
        canaries = [
            "sk-test1234567890abcdefghij",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
            jwt,
            pem,
            "superSecretDbPass99",
            "BearerTopSecretToken98765",
            'Tajne"Haslo123',
            "192.168.1.55",
            "2606:4700:4700::1111",
            "alice.smith@acme-corp.pl",
            "PL61109010140000071219812874",
            "4532-0151-1283-0366",
            "44051401359",
            "526-025-09-95",
            "+48 601 234 567",
            "Polmex Sp. z o.o.",
            "alice_dev",
            "bob_ops",
        ]
        content = (
            f"OpenAI: sk-test1234567890abcdefghij\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
            f"GH=ghp_abcdefghijklmnopqrstuvwxyz1234567890\nJWT={jwt}\n{pem}\n"
            f"DB=postgres://admin:superSecretDbPass99@db.internal/app\n"
            f"Authorization: Bearer BearerTopSecretToken98765\n"
            f'Hasło: Tajne"Haslo123\nIPv4: 192.168.1.55 IPv6: 2606:4700:4700::1111\n'
            f"Email: alice.smith@acme-corp.pl IBAN: PL61109010140000071219812874\n"
            f"CC: 4532-0151-1283-0366 PESEL: 44051401359 NIP: 526-025-09-95\n"
            f"Phone: +48 601 234 567 Firma: Polmex Sp. z o.o.\n"
            r"Win: C:\Users\alice_dev\repo\app.py Linux: /home/bob_ops/app.py"
        )
        payload = {"messages": [{"role": "user", "content": content}], "api_key": "direct-key-value"}
        masked, mapping = self.scanner.sanitize(payload)
        sanitized = masked["messages"][0]["content"]
        for canary in canaries:
            self.assertNotIn(canary, sanitized, f"Canary leaked: {canary}")
        self.assertNotIn("direct-key-value", masked["api_key"])
        self.assertEqual(restore_json(masked, mapping), payload)

        with tempfile.TemporaryDirectory() as folder:
            stats_path = Path(folder) / "dlp-stats.json"
            stats = DLPStats(stats_path)
            stats.reset()
            stats.record_request(mapping)
            raw_stats = stats_path.read_text(encoding="utf-8")
            for canary in (*canaries, "direct-key-value"):
                self.assertNotIn(canary, raw_stats)

    def test_negative_technical_patterns_produce_zero_redactions(self):
        samples = [
            'revision = "8770e1d2b8c273e4dababfaa7d30a7443005ff70"',
            'sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"',
            "def login(password: str, token: Optional[str] = None) -> bool:\n    password = None\n    token = os.getenv('API_TOKEN')",
            "Loopback 127.0.0.1, 0.0.0.0, ::1, doc 192.0.2.10 and 2001:db8::1, version v1.2.3.4",
            "Python slices: parts[::2] = words[375::375] and C++ std::vector<int>",
            "Bad IDs: PESEL 44051401350 NIP 526-025-09-99 IBAN PL00109010140000071219812874 CC 4532-0151-1283-0360",
            "Unix timestamp: 1732728000 and doc email user@example.com and icon@2x.png",
            r"System paths: C:\Users\Public\Documents and /home/root/bin and React Next.js PostgreSQL",
        ]
        for sample in samples:
            with self.subTest(sample=sample[:45]):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redactions for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_email_followed_by_sentence_punctuation_is_masked(self):
        canary = "a.kowalski" + "@" + "company-canary.pl"
        samples = [
            f"The user's email address is {canary}. Use this address only for attribution.",
            f"Contact {canary}.",
            f"Contact {canary}..",
            f"Contact {canary}.\nNext line",
            f"Contact ({canary}).",
        ]
        for sample in samples:
            with self.subTest(sample=sample[-30:]):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertNotIn(canary, masked["text"])
                self.assertEqual(list(mapping.values()), [canary])
                self.assertEqual(restore_json(masked, mapping), {"text": sample})

    def test_email_like_dotted_suffix_is_not_truncated(self):
        canary = "ops" + "@" + "company-canary.pl"
        masked, mapping = self.scanner.sanitize({"text": f"host {canary}.internal and {canary}.v2"})
        self.assertEqual(list(mapping.values()), [f"{canary}.internal"])
        self.assertIn(f"{canary}.v2", masked["text"])

    def test_email_trailing_dot_scan_latency(self):
        payload = "a" * 64 + "@" + ".".join(["b" * 63] * 200) + "." * 5000
        started = time.perf_counter()
        self.scanner.sanitize({"text": payload})
        self.assertLess(time.perf_counter() - started, 1.0)

    @staticmethod
    def _clean_code_files() -> list[Path]:
        return [
            *sorted((ROOT / "src" / "agent_dlp" / "proxy").glob("*.py")),
            *sorted((ROOT / "src" / "agent_dlp" / "stack").glob("*.py")),
            ROOT / "scripts" / "quality_gate.py",
            ROOT / "pyproject.toml",
            ROOT / "README.md",
            *sorted((ROOT / "src" / "agent_dlp" / "dlp").glob("*.py")),
        ]

    def test_clean_code_corpus_zero_false_positives(self) -> None:
        for path in self._clean_code_files():
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                masked, mapping = self.scanner.sanitize({"text": text})
                self.assertFalse(mapping, f"False positives in {path.name}")
                self.assertFalse(Scanner(Policy(scan_normalized_values=True)).detect_text(text), path.name)
                self.assertEqual(masked["text"], text)

    def test_identifier_profile_tradeoffs(self) -> None:
        """F08 study only. Keep experimental rules out of the detector registry."""
        candidates = {
            "PASSPORT": re.compile(r"(?i:\bpassport(?: number)?)[ \t]*[:=][ \t]*([A-Z][0-9]{8})\b"),
            "MRN": re.compile(r"(?i:\b(?:mrn|medical record number))[ \t]*[:=][ \t]*(H-[0-9]{6})\b"),
            "CUI": re.compile(r"(?m)^[ \t]*(CUI)[ \t]*\r?$"),
        }
        cases = [
            ("code", "NPI=⟦US_NPI:1234567893⟧"),
            ("prose", "Provider NPI: ⟦US_NPI:2345678900⟧."),
            ("code", "passport=⟦PASSPORT:A12345678⟧"),
            ("prose", "US passport number: ⟦PASSPORT:B23456789⟧."),
            ("prose", "Passport no. ⟦PASSPORT:C34567890⟧"),
            ("code", "mrn=⟦MRN:H-123456⟧"),
            ("prose", "Medical record number: ⟦MRN:H-234567⟧."),
            ("prose", "Hospital chart ID: ⟦MRN:H-345678⟧"),
            ("code", 'document = """\n⟦CUI:CUI⟧\nSynthetic report\n"""'),
            ("prose", "⟦CUI:CUI⟧\r\nSynthetic memo"),
            ("prose", "⟦CUI:CUI⟧//EXAMPLE\nSynthetic marked memo"),
            ("clean", "NPI=1234567894  # invalid checksum"),
            ("clean", "passport=A12345678  # build target alias"),
            ("clean", "mrn=H-123456  # maintenance request number"),
            ("clean", "enum UiMode {\n    GUI,\n    CUI\n}"),
            ("clean", "passport_count = mrn_count = CUI_COUNT = 0"),
            ("prose", "The passport, MRN and CUI examples are placeholders."),
        ]
        self.assertEqual(sum(format_ == "clean" for format_, _ in cases), 5)
        totals = self._profile_counts(candidates, cases)
        self.assertEqual(totals["US_NPI"], Counter(tp=2))
        for kind, pattern in candidates.items():
            with self.subTest(candidate=kind):
                self.assertEqual(totals[kind], Counter(tp=2, fp=1, fn=1, clean_hits=1))
                for path in self._clean_code_files():
                    self.assertFalse(pattern.search(path.read_text(encoding="utf-8")), path.name)
                start = time.perf_counter()
                for label in ("passport", "MRN", "CUI"):
                    self.assertFalse(pattern.search(label + " " * 100_000 + ":invalid"))
                self.assertLess(time.perf_counter() - start, 1.0)

    def _profile_counts(
        self, candidates: dict[str, re.Pattern[str]], cases: list[tuple[str, str]],
    ) -> dict[str, Counter[str]]:
        totals: dict[str, Counter[str]] = {}
        for index, (format_, marked) in enumerate(cases):
            case = accuracy.fixture(str(index), format_, marked)
            predicted = [
                accuracy.Annotation(span.start, span.end, span.kind)
                for span in self.scanner.detect_text(case.text) if span.kind == "US_NPI"
            ]
            for kind, pattern in candidates.items():
                predicted.extend(accuracy.Annotation(*m.span(1), kind) for m in pattern.finditer(case.text))
            for kind, counts in accuracy.score_spans(case.expected, predicted, overlap=False).items():
                total = totals.setdefault(kind, Counter())
                total.update(tp=counts.tp, fp=counts.fp, fn=counts.fn)
                if format_ == "clean" and counts.fp:
                    total["clean_hits"] += 1
        return totals

    def test_custom_toml_policy_deny_domains_and_allow_terms(self):
        toml_text = (
            'mask_local_usernames = false\n'
            'mask_private_ips = false\n'
            'allow_terms = ["React", "Next.js", "Acme"]\n'
            'internal_domains = ["corp.internal"]\n'
            '[deny_terms]\n'
            'ORGANIZATION = ["SecretBank", "Acme"]\n'
            'PROJECT = ["Project Apollo"]\n'
        )
        with tempfile.TemporaryDirectory() as folder:
            policy_path = Path(folder) / "dlp-policy.toml"
            policy_path.write_text(toml_text, encoding="utf-8")
            policy = load_policy(policy_path)
            scanner = Scanner(policy)
        content = (
            r"Host db.corp.internal, org SecretBank, project Project Apollo, "
            r"denied Acme and React Next.js, IP 192.168.1.55, path C:\Users\alice\repo"
        )
        masked, mapping = scanner.sanitize({"text": content})
        out = masked["text"]
        self.assertNotIn("db.corp.internal", out)
        self.assertNotIn("SecretBank", out)
        self.assertNotIn("Project Apollo", out)
        self.assertNotIn("Acme", out)
        self.assertIn("React Next.js", out)
        self.assertIn("192.168.1.55", out)
        self.assertIn("alice", out)
        self.assertEqual(restore_json(masked, mapping), {"text": content})

        # Default allow_terms must not suppress explicit deny_terms, while still suppressing Layer 4 prose NER.
        azure_scanner = Scanner(Policy(deny_terms=(("PROJECT", "Azure OpenAI"),)))
        masked_azure, map_azure = azure_scanner.sanitize({"text": "Deploy on Azure OpenAI today."})
        self.assertNotIn("Azure OpenAI", masked_azure["text"])
        self.assertEqual(list(map_azure.values()), ["Azure OpenAI"])
        self.assertEqual(
            resolve_spans("Azure OpenAI", [Span(0, 12, "ORGANIZATION", PRIO_PROSE, 0.9)], Policy().allow_terms),
            [],
        )

    def test_block_terms_precedence_secret_keys_normalized_and_literal_isolation(self) -> None:
        term = "Project Falcon"
        secret_canary = "sk-ant-blockoverlap1234567890abcdef"
        policy = Policy(
            allow_terms=frozenset({"project falcon"}),
            deny_terms=(("DENY_CAT", term),),
            block_terms=(("RESTRICTED", term), ("RESTRICTED", secret_canary)),
            scan_normalized_values=True,
        )
        scanner = Scanner(policy)
        # PRIO_BLOCK beats PRIO_SECRET, PRIO_POLICY, and allow_terms; PRIO_LITERAL still beats PRIO_BLOCK.
        resolved = resolve_spans(
            term,
            [Span(0, len(term), "SECRET", PRIO_SECRET), Span(0, len(term), "RESTRICTED", PRIO_BLOCK, action="block")],
            policy.allow_terms,
        )
        self.assertEqual((resolved[0].kind, resolved[0].action), ("RESTRICTED", "block"))
        lit_resolved = resolve_spans(
            "[REDACTED_SECRET_1]",
            [
                Span(0, 19, "RESTRICTED", PRIO_BLOCK, action="block"),
                Span(0, 19, "LITERAL", PRIO_LITERAL),
            ],
            frozenset(),
        )
        self.assertEqual((lit_resolved[0].kind, lit_resolved[0].action), ("LITERAL", "redact"))

        for payload in (
            {"messages": [{"role": "user", "content": f"Working on {term}"}]},
            {"messages": [{"role": "user", "content": f"Token {secret_canary}"}]},
            {"password": f"prefix {term}"},
            {"messages": [{"role": "user", "content": "Pro\u200bject Falcon"}]},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(PolicyBlocked) as err:
                    scanner.sanitize(payload)
                self.assertEqual(err.exception.reason, "policy_blocked")
                self.assertNotIn(term, str(err.exception))
                self.assertEqual(scanner.vault_metrics().minted_total, 0)

        # Second call hits sanitize_cache and must still raise PolicyBlocked.
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({"messages": [{"role": "user", "content": f"Working on {term}"}]})
        # Strict preserved field raises PolicyBlocked rather than SensitiveJsonField.
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({"model": term}, strict=True)
        # Earlier secret in same request must NOT be committed when blocked later.
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({
                "messages": [
                    {"role": "user", "content": "sk-ant-uncommitted9999999999abcdef"},
                    {"role": "user", "content": f"Restricted {term}"},
                ],
            })
        self.assertEqual(scanner.vault_metrics().minted_total, 0)

    def test_media_images_allow_vs_block_across_providers_and_redos(self) -> None:
        image_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        image_uri = f"data:image/png;base64,{image_b64}"
        image_payloads = (
            ("anthropic_base64", {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": image_b64}}]}]}),
            ("anthropic_url", {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "https://img.example.invalid/a.png"}}]}]}),
            ("anthropic_file", {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "file", "file_id": "file-123"}}]}]}),
            ("anthropic_tool_result", {"messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": image_b64}}]}]}]}),
            ("openai_chat_data", {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": image_uri}}]}]}),
            ("openai_chat_url", {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://img.example.invalid/b.png"}}]}]}),
            ("openai_responses_data", {"input": [{"role": "user", "content": [{"type": "input_image", "image_url": image_uri}]}]}),
            ("openai_responses_file", {"input": [{"role": "user", "content": [{"type": "input_image", "file_id": "file-456"}]}]}),
            ("openai_responses_output", {"input": [{"type": "function_call_output", "call_id": "c1", "output": [{"type": "input_image", "image_url": "https://img.example.invalid/c.png"}]}]}),
            ("gemini_inlineData", {"contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": "image/png", "data": image_b64}}]}]}),
            ("gemini_inline_data", {"contents": [{"role": "user", "parts": [{"inline_data": {"mime_type": "image/webp", "data": image_b64}}]}]}),
            ("gemini_fileData", {"contents": [{"role": "user", "parts": [{"fileData": {"mimeType": "image/png", "fileUri": "gs://bucket/a.png"}}]}]}),
            ("gemini_nested", {"generateContentRequest": {"contents": [{"parts": [{"inlineData": {"mimeType": "image/gif", "data": image_b64}}]}]}}),
            ("b64_json", {"data": [{"b64_json": image_b64}]}),
            ("inline_data_uri", {"messages": [{"role": "user", "content": f"See {image_uri}"}]}),
            ("data_uri_secret_key", {"password": image_uri}),
        )
        default_scanner = Scanner(Policy())
        block_scanner = Scanner(Policy(media_images="block"))
        for label, payload in image_payloads:
            with self.subTest(case=label):
                sanitized, mapping = default_scanner.sanitize(payload, commit=False)
                if label == "data_uri_secret_key":
                    self.assertNotIn(image_uri, str(sanitized))
                    self.assertEqual(list(mapping.values()), [image_uri])
                else:
                    self.assertEqual(sanitized, payload)
                with self.assertRaises(MediaBlocked) as err:
                    block_scanner.sanitize(payload)
                self.assertEqual(err.exception.reason, "media_blocked")
                self.assertNotIn(image_b64, str(err.exception))
        # Tool schemas mentioning image_url and non-image PDF/audio payloads remain allowed.
        non_image_payloads = (
            {
                "tools": [{
                    "name": "fetch",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "image_url": {"type": "string", "description": "URL"},
                            "kind": {"type": "string", "enum": ["image", "text"]},
                        },
                    },
                }],
            },
            {"messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQ="}}]}]},
            {"contents": [{"parts": [{"inlineData": {"mimeType": "audio/wav", "data": "UklGRg=="}}]}]},
        )
        for payload in non_image_payloads:
            sanitized, mapping = block_scanner.sanitize(payload, commit=False)
            self.assertEqual((sanitized, mapping), (payload, {}))
        # ReDoS linearity check on DATA_URI_IMAGE_RE.
        started = time.perf_counter()
        self.assertIsNone(DATA_URI_IMAGE_RE.search("data:image/png" + ";" * 20000))
        self.assertLess(time.perf_counter() - started, 0.2)

    def test_nip_and_pesel_require_non_alnum_boundaries_and_context(self) -> None:
        clean_samples = [
            "0123456789abcdef0123456789abcdef",
            "commit_44051401359_rev",
            "id_5260250995_hex",
            "order number 5260250995",
        ]
        for sample in clean_samples:
            with self.subTest(sample=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

        contextual = "Faktura NIP: 5260250995"
        masked_ctx, map_ctx = self.scanner.sanitize({"text": contextual})
        self.assertNotIn("5260250995", masked_ctx["text"])
        self.assertEqual(list(map_ctx.values()), ["5260250995"])
        self.assertEqual(restore_json(masked_ctx, map_ctx), {"text": contextual})

    def test_us_and_pl_structured_ids_round_trip_and_false_positives(self) -> None:
        positive_cases = [
            ("SSN: 123-45-6789", "123-45-6789", "US_SSN"),
            ("Podatkowy (ITIN): 900-70-0001", "900-70-0001", "US_ITIN"),
            ("Employer ID (EIN): 12-3456789", "12-3456789", "US_EIN"),
            ("ABA: 021000021", "021000021", "US_ABA_ROUTING"),
            ("Bank routing 121000358", "121000358", "US_ABA_ROUTING"),
            ("NPI: 1234567893", "1234567893", "US_NPI"),
            ('"npi_number": "2345678900"', "2345678900", "US_NPI"),
            ("National Provider Identifier #1234567893", "1234567893", "US_NPI"),
            ("npi No. 2345678900", "2345678900", "US_NPI"),
            ("Dowód osobisty: ABA300000", "ABA300000", "PL_ID_CARD"),
            ("Dokument: ABA 300000", "ABA 300000", "PL_ID_CARD"),
        ]
        for sample, raw_value, expected_kind in positive_cases:
            with self.subTest(positive=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertNotIn(raw_value, masked["text"])
                self.assertEqual(list(mapping.values()), [raw_value])
                self.assertTrue(any(f"[REDACTED_{expected_kind}_" in token for token in mapping))
                self.assertEqual(restore_json(masked, mapping), {"text": sample})

        clean_cases = [
            "000-45-6789 666-45-6789 123-00-6789 123-45-0000",
            "ITIN: 900-69-0001",
            "unlabeled 900-70-0001",
            "EIN: 00-1234567 EIN: 12-0000000",
            "ticket 12-3456789 build_12-3456789_ok",
            "ABA: 991000021 ABA: 021000022",
            "nanoseconds=021000021 count=121000358",
            "NPI: 1234567894 NPI: 3234567899",
            "NPI: 12345678930 NPI: 1234567893_rev NPI: 1234567893.0",
            "const npiEnabled = true; const epoch = 1234567893;",
            "provider_npi_count=1234567893 NPI\n1234567893",
            "NPI1234567893 NPI: \uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19\uff13",
            "Dowód osobisty: ABC123456",
            "code ABA300000 jira ABA-300000 id_ABA300000_rev",
        ]
        for sample in clean_cases:
            with self.subTest(clean=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_npi_check_digit_and_label_scope(self) -> None:
        for stem, check in (("123456789", 3), ("234567890", 0)):
            for digit in range(10):
                number = f"{stem}{digit}"
                with self.subTest(prefix=stem[0], digit=digit):
                    sample = {"text": f"NPI={number}", "unrelated": f"epoch={number}"}
                    masked, mapping = self.scanner.sanitize(sample)
                    self.assertEqual(list(mapping.values()), [number] if digit == check else [])
                    self.assertEqual(masked["unrelated"], sample["unrelated"])
                    self.assertEqual(restore_json(masked, mapping), sample)

    def test_redos_and_large_payload_latency_budget(self) -> None:
        adversarial = [
            "1" * 150_000,
            ":" * 80_000,
            "-----BEGIN RSA PRIVATE KEY-----\n" * 3_000,
            'password="' + ("a" * 100_000),
            'password=\\"' + ("a" * 100_000),
            'password="' + ("\\a" * 50_000),
            "redis://:" + ("a" * 100_000),
            "glc_" + ("A" * 50_000) + "===",
            "tskey-auth-" + ("A" * 50_000),
            "https://hooks.slack.com/services/T" + ("A" * 50_000),
            "123456789:AA" + ("A" * 50_000),
            ("dp.st." + ("A" * 30) + " ") * 2_000,
            "EIN: " + ("12-" * 20_000),
            "ABA: " + ("02100002" * 15_000),
            "NPI" + (" " * 100_000) + "1234567894",
            "Dowód osobisty: " + ("ABA " * 20_000),
            json.dumps([{"line": f"item_{i}", "val": i} for i in range(12_000)]),
        ]
        start = time.perf_counter()
        for blob in adversarial:
            self.scanner.sanitize({"tools": [{"type": "function", "description": blob}]})
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 1.5, f"Adversarial scan exceeded latency budget: {elapsed:.3f}s")

        clean_sources = "\n".join(
            (ROOT / name).read_text(encoding="utf-8")
            for name in (
                "src/agent_dlp/proxy/addon.py",
                "src/agent_dlp/stack/manager.py",
                "scripts/quality_gate.py",
                "src/agent_dlp/cli.py",
            )
        )
        clean_200k = (clean_sources * ((200_000 // len(clean_sources)) + 1))[:200_000]
        structured_start = time.perf_counter()
        structured_spans = _scan_structured(clean_200k)
        structured_elapsed = time.perf_counter() - structured_start
        self.assertEqual(structured_spans, [])
        self.assertLess(structured_elapsed, 0.15, f"200 KB structured scan regressed: {structured_elapsed:.3f}s")

    def test_vendor_structured_secret_patterns_positive_and_offsets(self) -> None:
        fixtures: tuple[tuple[str, str], ...] = (
            ("tailscale-auth", "tskey-auth-" + "A" * 8 + "-" + "b" * 16),
            ("tailscale-api", "tskey-api-" + "A" * 8 + "-" + "b" * 16),
            ("tailscale-client", "tskey-client-" + "A" * 8 + "-" + "b" * 16),
            ("tailscale-apikey", "tskey-apikey-" + "A" * 8 + "-" + "b" * 16),
            ("grafana-sa", "glsa_" + "A" * 32 + "_" + "a" * 8),
            ("grafana-cloud-0", "glc_" + "A" * 30 + "+/"),
            ("grafana-cloud-1", "glc_" + "A" * 30 + "+/="),
            ("grafana-cloud-2", "glc_" + "A" * 30 + "+/=="),
            ("databricks", "dapi" + "a" * 32),
            ("newrelic", "NRAK-" + "A" * 27),
            ("posthog", "phx_" + "A" * 43),
            ("groq", "gsk_" + "A" * 40),
            ("perplexity", "pplx-" + "A" * 48),
            ("xai", "xai-" + "A" * 80),
            ("replicate", "r8_" + "A" * 37),
            ("fireworks", "fw_" + "A" * 24),
            ("elevenlabs", "sk_" + "a" * 48),
            ("tavily-bare", "tvly-" + "A" * 24),
            ("tavily-dev", "tvly-dev-" + "A" * 24),
            ("tavily-prod", "tvly-prod-" + "A" * 24),
            ("gitlab-pat", "glpat-" + "A" * 20),
            ("gitlab-dt", "gldt-" + "A" * 20),
            ("gitlab-rt", "glrt-" + "A" * 20),
            ("gitlab-oas", "gloas-" + "A" * 20),
            ("gitlab-cbt", "glcbt-" + "A" * 20),
            ("gitlab-agent", "glagent-" + "A" * 20),
            ("gitlab-ft", "glft-" + "A" * 20),
            ("gitlab-imt", "glimt-" + "A" * 20),
            ("gitlab-ptt", "glptt-" + "A" * 20),
            ("gitlab-soat", "glsoat-" + "A" * 20),
            ("dockerhub", "dckr_pat_" + "A" * 27),
            ("rubygems", "rubygems_" + "a" * 48),
            ("nuget", "oy2" + "a" * 43),
            ("atlassian", "ATATT3xFfGF0" + "A" * 100),
            ("bitbucket", "ATBB" + "A" * 28),
            ("postman", "PMAK-" + "a" * 24 + "-" + "b" * 34),
            ("sentry-user", "sntrys_eyJ" + "A" * 50),
            ("sentry-org", "sntryu_" + "a" * 64),
            ("linear", "lin_api_" + "A" * 40),
            ("doppler-pt", "dp.pt." + "A" * 40),
            ("doppler-st", "dp.st." + "A" * 40),
            ("doppler-sa", "dp.sa." + "A" * 40),
            ("doppler-scim", "dp.scim." + "A" * 40),
            ("doppler-audit", "dp.audit." + "A" * 40),
            ("1password", "ops_eyJ" + "A" * 100),
            ("vault-hvs", "hvs." + "A" * 24),
            ("vault-hvb", "hvb." + "A" * 24),
            ("vault-hvr", "hvr." + "A" * 24),
            ("google-oauth", "GOCSPX-" + "A" * 28),
            ("digitalocean-pat", "dop_v1_" + "a" * 64),
            ("digitalocean-oauth", "doo_v1_" + "a" * 64),
            ("digitalocean-refresh", "dor_v1_" + "a" * 64),
            ("supabase-pat", "sbp_" + "a" * 40),
            ("supabase-secret", "sb_secret_" + "A" * 24),
            ("planetscale-tkn", "pscale_tkn_" + "A" * 32),
            ("planetscale-pw", "pscale_pw_" + "A" * 32),
            ("planetscale-oauth", "pscale_oauth_" + "A" * 32),
            ("netlify", "nfp_" + "A" * 40),
            ("fly-org", "fo1_" + "A" * 43),
            ("fly-machine", "fm2_" + "A" * 40),
            ("pulumi", "pul-" + "a" * 40),
            ("slack-xapp", "xapp-1-A0123456789-1234567890-" + "a" * 32),
            ("slack-webhook", "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 24),
            ("discord-main", "https://discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("discord-app", "https://discordapp.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("discord-ptb", "https://ptb.discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("discord-canary", "https://canary.discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("telegram-8", "12345678:AA" + "A" * 33),
            ("telegram-9", "123456789:AA" + "A" * 33),
            ("telegram-10", "1234567890:AA" + "A" * 33),
            ("notion", "ntn_" + "A" * 40),
            ("airtable", "pat" + "A" * 14 + "." + "a" * 64),
            ("shopify-at", "shpat_" + "a" * 32),
            ("shopify-ca", "shpca_" + "A" * 32),
            ("shopify-pa", "shppa_" + "a" * 32),
            ("shopify-ss", "shpss_" + "a" * 32),
            ("square-atp", "sq0atp-" + "A" * 22),
            ("square-csp", "sq0csp-" + "A" * 43),
        )
        allow_terms = Policy().allow_terms
        for label, token in fixtures:
            with self.subTest(vendor=label):
                bare_spans = resolve_spans(token, scan_secrets(token), allow_terms)
                self.assertEqual(len(bare_spans), 1)
                self.assertEqual((bare_spans[0].kind, bare_spans[0].start, bare_spans[0].end), ("SECRET", 0, len(token)))

                quoted = f'output="{token}"'
                quoted_spans = resolve_spans(quoted, scan_secrets(quoted), allow_terms)
                self.assertEqual(len(quoted_spans), 1)
                self.assertEqual(
                    (quoted_spans[0].kind, quoted_spans[0].start, quoted_spans[0].end),
                    ("SECRET", 8, 8 + len(token)),
                )

    def test_vendor_structured_secret_patterns_negative_and_boundaries(self) -> None:
        near_misses = (
            "glsa_" + "A" * 31 + "_" + "a" * 8,
            "glc_" + "A" * 31 + "==",
            "glc_" + "A" * 32 + "===",
            "dapi" + "a" * 31,
            "dapi" + "a" * 33,
            "xdapi" + "a" * 32,
            "DAPI" + "a" * 32,
            "NRAK-" + "A" * 26,
            "NRAK-" + "A" * 28,
            "nrak-" + "A" * 27,
            "phx_" + "A" * 42,
            "gsk_" + "A" * 39,
            "GSK_" + "A" * 40,
            "pplx-" + "A" * 47,
            "pplx-" + "A" * 49,
            "xai-" + "A" * 79,
            "prefix-xai-" + "A" * 80,
            "r8_" + "A" * 36,
            "fw_" + "A" * 19,
            "sk_" + "a" * 47,
            "tvly-" + "A" * 23,
            "glrt-" + "A" * 19,
            "prefix-glrt-" + "A" * 20,
            "GLRT-" + "A" * 20,
            "dckr_pat_" + "A" * 26,
            "rubygems_" + "a" * 47,
            "oy2" + "a" * 42,
            "ATATT3xFfGF0" + "A" * 99,
            "ATBB" + "A" * 27,
            "PMAK-" + "a" * 23 + "-" + "b" * 34,
            "PMAK-" + "a" * 24,
            "sntrys_eyJ" + "A" * 49,
            "sntryu_" + "a" * 63,
            "lin_api_" + "A" * 39,
            "dp.st." + "A" * 39,
            "foo.dp.st." + "A" * 40,
            "ops_eyJ" + "A" * 99,
            "hvb." + "A" * 23,
            "foo-hvb." + "A" * 24,
            "HVB." + "A" * 24,
            "GOCSPX-" + "A" * 27,
            "dop_v1_" + "a" * 63,
            "sbp_" + "a" * 39,
            "sb_secret_" + "A" * 19,
            "pscale_tkn_" + "A" * 31,
            "nfp_" + "A" * 39,
            "fo1_" + "A" * 42,
            "fo1_" + "A" * 44,
            "fm2_" + "A" * 39,
            "pul-" + "a" * 39,
            "prefix-pul-" + "a" * 40,
            "tskey-auth-" + "A" * 8,
            "tskey-invalid-" + "A" * 8 + "-" + "b" * 16,
            "prefix-tskey-auth-" + "A" * 8 + "-" + "b" * 16,
            "xapp-1-A0123456789-1234567890",
            "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 23,
            "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 25,
            "foo.https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 24,
            "https://discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 59,
            "https://discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 69,
            "1234567:AA" + "A" * 33,
            "12345678901:AA" + "A" * 33,
            "123456789:AA" + "A" * 32,
            "123456789:AA" + "A" * 34,
            "123456789:aa" + "A" * 33,
            "ntn_" + "A" * 39,
            "pat" + "A" * 13 + "." + "a" * 64,
            "pat" + "A" * 14 + "." + "a" * 63,
            "shpat_" + "a" * 31,
            "sq0atp-" + "A" * 21,
            "sq0atp-" + "A" * 23,
            "sq0csp-" + "A" * 42,
            "re_" + "A" * 30,
            "key-" + "a" * 32,
            "phc_" + "A" * 43,
            "secret_" + "A" * 43,
        )
        for sample in near_misses:
            with self.subTest(sample=sample[:48]):
                self.assertEqual(scan_secrets(sample), [], f"Unexpected match for: {sample}")
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_quoted_and_punctuated_secret_assignments_round_trip(self) -> None:
        pw_space = "correct horse " + "battery staple"
        pw_punct = "xK9)mP2" + "!qR7"
        pw_semi = "a;b_fixture_" + "12345"
        pw_paren = "MyFixture" + "(2026)!"
        mod_val = "Fixture-" + "89Ab)Cd;72(Ef"
        cases = [
            f'password = "{pw_space}"',
            f'password = "{pw_punct}"',
            f'password = "{pw_semi}"',
            f"password = '{pw_paren}'",
            f'password = "{pw_paren}"',
            f'access_token = "{mod_val}"',
        ]
        values = [pw_space, pw_punct, pw_semi, pw_paren, mod_val]
        for line in cases:
            with self.subTest(line=line):
                masked, mapping = self.scanner.sanitize({"text": line})
                out = masked["text"]
                self.assertTrue(mapping, f"Missed fixture in: {line}")
                for item in values:
                    self.assertNotIn(item, out)
                self.assertIn("[REDACTED_SECRET_", out)
                self.assertEqual(out.count('"'), line.count('"'))
                self.assertEqual(out.count("'"), line.count("'"))
                self.assertEqual(restore_json(masked, mapping), {"text": line})

    def test_embedded_json_masks_secret_keys_and_preserves_formatting(self) -> None:
        raw_compact = '{"output":"{\\"password\\":\\"s3cr3t\\"}"}'
        payload = json.loads(raw_compact)
        masked, mapping = self.scanner.sanitize(payload)
        self.assertEqual(list(mapping.values()), ["s3cr3t"])
        self.assertNotIn("s3cr3t", masked["output"])
        self.assertIn("[REDACTED_SECRET_", masked["output"])
        self.assertEqual(restore_json(masked, mapping), payload)

        pretty_clean = '{\n  "service": "worker",\n  "retries": 3,\n  "enabled": true\n}'
        clean_masked, clean_mapping = self.scanner.sanitize({"output": pretty_clean})
        self.assertEqual(clean_mapping, {})
        self.assertEqual(clean_masked["output"], pretty_clean)

        pretty_secret = '{\n  "host": "db.internal",\n  "password":  "s3cr3t-pw",\n  "port": 5432\n}'
        pm, pm_map = self.scanner.sanitize({"output": pretty_secret})
        self.assertEqual(list(pm_map.values()), ["s3cr3t-pw"])
        self.assertIn('  "password":  "[REDACTED_SECRET_', pm["output"])
        self.assertIn('  "port": 5432\n', pm["output"])
        self.assertEqual(restore_json(pm, pm_map), {"output": pretty_secret})

        # Compatible mode masks secret-looking embedded keys.
        sk_tok = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90"
        km, km_map = self.scanner.sanitize({"output": json.dumps({sk_tok: 1})})
        self.assertEqual(list(km_map.values()), [sk_tok])
        self.assertNotIn(sk_tok, km["output"])
        self.assertEqual(restore_json(km, km_map), {"output": json.dumps({sk_tok: 1})})

        # Hybrid walk preserves labeled raw context (US_NPI) alongside SECRET_KEYS, .pgpass, and .netrc.
        combo = {"output": '{"npi_number":"2345678900","password":"pw"}'}
        cm, cm_map = self.scanner.sanitize(combo)
        self.assertEqual(set(cm_map.values()), {"2345678900", "pw"})
        self.assertIn("[REDACTED_US_NPI_", cm["output"])
        self.assertIn("[REDACTED_SECRET_", cm["output"])
        self.assertEqual(restore_json(cm, cm_map), combo)

        pg_payload = {"output": '{"pg":"db.invalid:5432:appdb:pguser:PgPass42"}'}
        pgm, pgm_map = self.scanner.sanitize(pg_payload)
        self.assertEqual(list(pgm_map.values()), ["PgPass42"])
        self.assertEqual(restore_json(pgm, pgm_map), pg_payload)

        netrc_payload = {"output": '{"cfg":"machine api.invalid login deploy password Netrc42"}'}
        nm, nm_map = self.scanner.sanitize(netrc_payload)
        self.assertEqual(list(nm_map.values()), ["Netrc42"])
        self.assertEqual(restore_json(nm, nm_map), netrc_payload)

    def test_fenced_json_and_nested_depth_limits(self) -> None:
        md_secret = 'Result:\n```json\n{\n  "password": "fence-pw"\n}\n```\nDone.'
        masked, mapping = self.scanner.sanitize({"output": md_secret})
        self.assertEqual(list(mapping.values()), ["fence-pw"])
        self.assertNotIn("fence-pw", masked["output"])
        self.assertEqual(restore_json(masked, mapping), {"output": md_secret})

        md_clean = 'Doc:\n```json\n{\n  "ok": true\n}\n```\nEnd.'
        cm, cm_map = self.scanner.sanitize({"output": md_clean})
        self.assertEqual(cm_map, {})
        self.assertEqual(cm["output"], md_clean)

        # Malformed and unclosed fences fall back to plain-text scanning.
        pw = "fallback-pw-99"
        md_bad = f'```json\n{{not json password="{pw}"\n```'
        bm, bm_map = self.scanner.sanitize({"output": md_bad})
        self.assertEqual(list(bm_map.values()), [pw])
        self.assertEqual(restore_json(bm, bm_map), {"output": md_bad})

        md_open = f'```json\npassword="{pw}"'
        om, om_map = self.scanner.sanitize({"output": md_open})
        self.assertEqual(list(om_map.values()), [pw])
        self.assertEqual(restore_json(om, om_map), {"output": md_open})

        # Depth 8 inspects innermost SECRET_KEYS; depth 9 falls back cleanly.
        inner_ok = '{"password":"pw"}'
        nested_ok = inner_ok
        for _ in range(7):
            nested_ok = json.dumps({"nested": nested_ok})
        ok_masked, ok_map = self.scanner.sanitize({"output": nested_ok})
        self.assertEqual(list(ok_map.values()), ["pw"])
        self.assertNotIn('"pw"', ok_masked["output"])

        nested_deep = inner_ok
        for _ in range(8):
            nested_deep = json.dumps({"nested": nested_deep})
        deep_masked, deep_map = self.scanner.sanitize({"output": nested_deep})
        self.assertEqual(deep_map, {})
        self.assertIn("pw", deep_masked["output"])

    def test_embedded_json_malformed_and_budgets_fail_safe(self) -> None:
        from agent_dlp.dlp import embedded

        pw = "bad-json-pw-42"
        for sample in (
            f'{{bad password="{pw}"',
            f'{{"a": NaN, "password": "{pw}"}}',
            f'{{"a": Infinity, "password": "{pw}"}}',
            "{" + '"a":' * 70 + "1" + "}" * 70,
            '"bare-string"',
            "   ",
        ):
            with self.subTest(sample=sample[:32]):
                masked, _ = self.scanner.sanitize({"output": sample})
                self.assertIsInstance(masked["output"], str)

        self.assertFalse(embedded.looks_like_json_container("   "))
        self.assertFalse(embedded.looks_like_json_container("plain text"))
        self.assertFalse(embedded.looks_like_json_container("{mismatched]"))
        self.assertEqual(embedded.find_json_fences("```json\n{}\n```", 0), [])

        budget_bytes = embedded.EmbeddedJsonBudget(max_bytes=8)
        self.assertIsNone(embedded.transform_embedded_json('{"password":"long"}', depth=0, budget=budget_bytes))
        budget_utf8 = embedded.EmbeddedJsonBudget(max_bytes=12)
        self.assertIsNone(embedded.transform_embedded_json('{"k":"żółć"}', depth=0, budget=budget_utf8))
        budget_nodes = embedded.EmbeddedJsonBudget(max_nodes=2)
        self.assertIsNone(embedded.transform_embedded_json('{"password":"a","b":2}', depth=0, budget=budget_nodes))
        budget_struct = embedded.EmbeddedJsonBudget(max_struct_depth=2)
        self.assertIsNone(embedded.transform_embedded_json('{"password":{"b":{"c":1}}}', depth=0, budget=budget_struct))

        fence_budget = embedded.EmbeddedJsonBudget(max_blocks=1)
        two_fences = '```json\n{"a":1}\n```\n```json\n{"b":2}\n```'
        self.assertEqual(embedded.find_json_fences(two_fences, 1), [(8, 16)])
        self.assertIsNotNone(embedded.transform_fenced_json(two_fences, depth=0, budget=fence_budget))
        self.assertIsNone(embedded.transform_fenced_json(two_fences, depth=0, budget=fence_budget))

    def test_embedded_json_strict_and_block_policies(self) -> None:
        sk_tok = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90"
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": json.dumps({sk_tok: 1})}, strict=True)
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": '{"password": 123456}'}, strict=True)
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": '```json\n{"password": 123456}\n```'}, strict=True)
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": json.dumps({"nested": '{"password": 123456}'})}, strict=True)
        # Strict passes when embedded JSON has no sensitive keys or numeric SECRET_KEYS.
        safe = {"output": '{"password": "secret-string"}'}
        masked, mapping = self.scanner.sanitize(safe, strict=True)
        self.assertEqual(list(mapping.values()), ["secret-string"])
        self.assertEqual(restore_json(masked, mapping), safe)

        block_scanner = Scanner(Policy(block_terms=(("FORBIDDEN", "ProjectObsidian"),)))
        with self.assertRaises(PolicyBlocked):
            block_scanner.sanitize({"output": '{"note": "ProjectObsidian"}'})
        with self.assertRaises(PolicyBlocked):
            block_scanner.sanitize({"output": '{"ProjectObsidian": "x"}'}, strict=True)

        media_scanner = Scanner(Policy(media_images="block"))
        with self.assertRaises(MediaBlocked):
            media_scanner.sanitize({"output": '{"img": "data:image/png;base64,iVBORw0KGgo="}'})

    def test_cli_flags_pgpass_and_netrc_detectors(self) -> None:
        long_pw = "Fixture" + "Long42"
        key_val = "Fixture" + "Key42"
        tok_val = "tok_" + "abc12345"
        pass_val = "My" + "Secret1"
        tok_eq = "mysecret" + "value"
        positives = [
            ("mysql -u root -pFixturePass42 appdb", "FixturePass42"),
            ("mariadb -p'Quoted Pass 42' appdb", "Quoted Pass 42"),
            ('mysqldump -u admin -p"DbDump42!" store', "DbDump42!"),
            ("sshpass -p FixtureSsh42 ssh deploy@db.invalid", "FixtureSsh42"),
            ("sshpass -pFixtureSsh42 ssh deploy@db.invalid", "FixtureSsh42"),
            ("redis-cli -h 10.0.0.5 -a FixtureRedis42", "FixtureRedis42"),
            ("mongosh -u app -p FixtureMongo42", "FixtureMongo42"),
            ("sqlcmd -S db.invalid -U sa -P FixtureSql42", "FixtureSql42"),
            (f"tool --password={long_pw} --verbose", long_pw),
            (f"tool --password {long_pw}", long_pw),
            (f"tool --api-key={key_val}", key_val),
            (f"tool --token {tok_val}", tok_val),
            (f"tool --pass {pass_val}", pass_val),
            (f"tool --token={tok_eq}", tok_eq),
            ("db.invalid:5432:appdb:pguser:FixturePgPass42", "FixturePgPass42"),
            ("*:5432:*:pguser:escaped\\:pass\\\\word", "escaped\\:pass\\\\word"),
            ("machine api.invalid login deploy password FixtureNetrc42", "FixtureNetrc42"),
            ("machine api.invalid\n  login deploy\n  account main\n  password FixtureNetrc42", "FixtureNetrc42"),
            ("default\nlogin deploy\npassword 'Fixture Def 42'", "Fixture Def 42"),
        ]
        for text, secret in positives:
            with self.subTest(case=text):
                spans = scan_secrets(text)
                matched = [text[s.start:s.end] for s in spans if s.kind == "SECRET"]
                self.assertIn(secret, matched, f"Missed {secret!r} in {text!r}: {matched}")

        negatives = [
            "mysql -u root -p appdb",
            "sqlcmd -S db.invalid -U sa -p lowercase",
            "Pass --password when connecting to the database.",
            "Provide --token carefully in production.",
            "tool --password $DB_PASSWORD",
            "tool --password <your_password>",
            "tool --password changeme",
            "tool --password --other-flag",
            "2026-12-24T10:20:30:info:completed",
            "12:34:56:foo:bar",
            "db.invalid:0:appdb:pguser:FixturePgPass42",
            "db.invalid:65536:appdb:pguser:FixturePgPass42",
            "db.invalid:05:appdb:pguser:FixturePgPass42",
            "db.invalid:5432:appdb:pguser:example",
            "machine api.invalid login deploy password changeme",
            "machine api.invalid password secret login deploy",
        ]
        for text in negatives:
            with self.subTest(negative=text):
                self.assertEqual(scan_secrets(text), [], f"False positive in {text!r}")

    def test_cmp001_redos_and_inspect_embedded_json(self) -> None:
        adversarial = [
            "mysql " * 10_000,
            "--password " * 10_000,
            "a:5432:b:c:" + "x" * 50_000,
            "machine a login b " * 5_000,
            "```json\n" * 5_000,
            "[" * 2_000 + "]" * 2_000,
        ]
        start = time.perf_counter()
        for blob in adversarial:
            self.scanner.sanitize({"output": blob})
        self.assertLess(time.perf_counter() - start, 2.0)

        payload = '{"output":"{\\"password\\":\\"inspect-pw-42\\"}"}'
        exit_code, out, err = self._run_inspect_cli(["--stdin", "--json"], payload)
        self.assertEqual(exit_code, 0, err)
        data = json.loads(out)
        self.assertTrue(data["transformed"])
        self.assertFalse(data["blocked"])
        self.assertEqual(data["categories"], {"SECRET": 1})
        self.assertNotIn("inspect-pw-42", out)
        self.assertIn("[REDACTED_SECRET_", data["transformed_request"]["output"])

    def _run_inspect_cli(self, args: list[str], stdin_text: str) -> tuple[int, str, str]:
        stdout = StringIO()
        stderr = StringIO()
        fake_stdin = SimpleNamespace(buffer=BytesIO(stdin_text.encode("utf-8")))
        with patch.object(sys, "stdin", fake_stdin), redirect_stdout(stdout), redirect_stderr(stderr):
            code = agent_dlp.main(["inspect", *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_uri_passwords_escaped_json_and_api_key_headers(self) -> None:
        redis_val = "my_redis_" + "fixture_pass"
        pct_val = "%40utoFixture" + "Pass123"
        uri_paren = "Pass(2026)" + "!"
        esc_pw = "my_escaped_json_" + "fixture_123"
        esc_space = "correct horse; " + "(2026)"
        esc_tok = "Fixture" + "89AbCd72Ef34"
        bearer_val = "BearerFixture" + "Value98765"
        hex_val = "0123456789abcdef" * 2
        positive_cases = [
            # The email detector also covers the host suffix in these two URIs.
            (f"redis://:{redis_val}@db.internal:6379/0", redis_val, "@db.internal"),
            (f"postgres://admin:{pct_val}@db.internal:5432/prod", pct_val, "@db.internal"),
            (f"postgres://admin:{uri_paren}@db.internal:5432/prod", uri_paren),
            (rf'{{\"password\": \"{esc_pw}\"}}', esc_pw),
            (rf'{{\"password\": \"{esc_space}\"}}', esc_space),
            (rf'{{\"access_token\": \"{esc_tok}\"}}', esc_tok),
            (rf'{{\"Authorization\": \"Bearer {bearer_val}\"}}', bearer_val),
            (f'curl -H "x-api-key: {hex_val}"', hex_val),
            (f"curl -H 'api-key: {hex_val}'", hex_val),
            (rf'curl -H \"x-api-key: {hex_val}\"', hex_val),
        ]
        for text, *expected_values in positive_cases:
            with self.subTest(text=text):
                masked, mapping = self.scanner.sanitize({"text": text})
                for expected in expected_values:
                    self.assertNotIn(expected, masked["text"])
                self.assertEqual(list(mapping.values()), expected_values)
                self.assertEqual(masked["text"].count('"'), text.count('"'))
                self.assertEqual(masked["text"].count("'"), text.count("'"))
                self.assertEqual(restore_json(masked, mapping), {"text": text})

        hdr_a = "direct-header-" + "fixture"
        hdr_b = "direct-azure-" + "fixture"
        header_payload = {"x-api-key": hdr_a, "api-key": hdr_b}
        masked_hdr, map_hdr = self.scanner.sanitize(header_payload)
        self.assertEqual(set(map_hdr.values()), {hdr_a, hdr_b})
        self.assertEqual(restore_json(masked_hdr, map_hdr), header_payload)

    def test_assignment_and_uri_false_positive_controls(self) -> None:
        safe_samples = [
            "password = get_secret()",
            'password = "%DB_PASSWORD%"',
            'password = f"hello {x}"',
            'password = ""',
            'password = "placeholder"',
            "postgres://admin:%DB_PASS%@example.com:5432/prod",
            'curl -H "x-api-key: $ANTHROPIC_API_KEY"',
        ]
        for sample in safe_samples:
            with self.subTest(sample=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_cache_stores_no_raw_secrets_and_isolates_prefixes(self) -> None:
        payload = {"text": "Key: sk-test1234567890abcdefghij"}
        masked_a, map_a = self.scanner.sanitize(payload)
        masked_b, map_b = self.scanner.sanitize(payload)
        other_scanner = Scanner(Policy())
        masked_c, map_c = other_scanner.sanitize(payload)
        self.assertEqual(masked_a, masked_b)
        self.assertEqual(map_a, map_b)
        self.assertNotEqual(masked_a["text"], masked_c["text"])
        self.assertEqual(restore_json(masked_a, map_a), payload)
        self.assertEqual(restore_json(masked_b, map_b), payload)
        self.assertEqual(restore_json(masked_c, map_c), payload)
        cache_dump = repr(list(self.scanner.sanitize_cache.values()))
        self.assertNotIn("sk-test1234567890abcdefghij", cache_dump)

    def test_literal_placeholder_in_client_input_cannot_dereference_session_vault(self) -> None:
        secret = "sk-test9999999999abcdefghij"
        masked_turn1, map_turn1 = self.scanner.sanitize({"text": secret})
        p1 = masked_turn1["text"]
        self.assertEqual(map_turn1, {p1: secret})

        turn2_payload = {"text": f"Untrusted literal {p1}", "nested": [p1]}
        masked_turn2, map_turn2 = self.scanner.sanitize(turn2_payload)
        self.assertNotIn(p1, json.dumps(masked_turn2))
        (p2,) = list(map_turn2)
        self.assertTrue(p2.startswith("[REDACTED_LITERAL_"))
        self.assertEqual(map_turn2[p2], p1)

        snap_map, snap_keys, snap_max = self.scanner.restoration_snapshot(map_turn2)
        self.assertEqual(snap_map[p1], secret)
        self.assertEqual(snap_map[p2], p1)

        restored_doc = restore_json(
            {"text": masked_turn2["text"], "arguments": json.dumps({"literal": p2})},
            snap_map,
        )
        self.assertEqual(restored_doc["text"], f"Untrusted literal {p1}")
        self.assertEqual(json.loads(restored_doc["arguments"]), {"literal": p1})
        self.assertNotIn(secret, json.dumps(restored_doc))

        sse_wire = CrossEventSseTests._encode_sse([
            (None, {"type": "response.output_text.delta", "delta": f"Echo {p2[:16]}"}),
            (None, {"type": "response.output_text.delta", "delta": p2[16:]}),
            (None, "[DONE]"),
        ])
        stream = SSE(snap_map, sorted_keys=snap_keys, max_key_len=snap_max)
        sse_out = (stream(sse_wire) + stream(b"")).decode("utf-8")
        self.assertIn(p1, sse_out)
        self.assertNotIn(secret, sse_out)

    def test_prose_segmenter_excludes_code_blocks_diffs_and_numbered_files(self):
        doc = (
            "Jan Kowalski sent a message.\n"
            "```python\ndef helper(x):\n    return x[::2]\n```\n"
            "Use `OrderedDict` here.\n"
        )
        segments = [doc[s:e] for s, e in extract_prose_segments(doc)]
        joined = "\n".join(segments)
        self.assertIn("Jan Kowalski sent a message.", joined)
        self.assertNotIn("def helper", joined)
        self.assertNotIn("OrderedDict", joined)
        self.assertEqual(extract_prose_segments('{"a": 1, "b": 2}'), [])
        self.assertEqual(extract_prose_segments("1: import os\n2: import re\n3: x = 1\n"), [])
        self.assertEqual(extract_prose_segments("diff --git a/x.py b/x.py\n@@ -1 +1 @@\n-old\n+new"), [])


class CrossEventSseTests(unittest.TestCase):
    def test_expected_missing_placeholder_split_across_delta_events(self) -> None:
        token = "[REDACTED_PROJECT_12345]"
        literal = "[REDACTED_PROJECT_123]"
        payloads = [
            (None, {"choices": [{"index": 0, "delta": {"content": part}}]})
            for part in (token[:12], token[12:] + literal)
        ]
        stream = SSE({}, expected_missing=frozenset({token}))
        wire = stream(self._encode_sse([*payloads, (None, "[DONE]")])) + stream(b"")
        observed = "".join(
            event["choices"][0]["delta"]["content"]
            for event in self._parse_sse_events(wire)
            if isinstance(event, dict)
        )
        self.assertEqual(observed, token + literal)
        self.assertEqual(stream.expected_mapping_misses, 1)
        self.assertEqual(stream.restored_placeholders, 0)

    def test_provider_transcripts_are_invariant_under_byte_fragmentation(self) -> None:
        from itertools import pairwise

        placeholder = "[REDACTED_SECRET_123456]"
        original = 'fixture-☕-"quoted"'
        for path, transcript in TRANSCRIPTS.items():
            expected = stream_contract(encode_stream(transcript(original)))
            for separator in (b"\n", b"\r\n"):
                wire = encode_stream(transcript(placeholder), separator)
                for seed in range(5):
                    with self.subTest(path=path, separator=separator, seed=seed):
                        stream = SSE({placeholder: original})
                        offsets = (0, *range(1 + seed, len(wire), 11 + seed * 2), len(wire))
                        restored = b"".join(stream(wire[left:right]) for left, right in pairwise(offsets))
                        self.assertEqual(stream_contract(restored + stream(b"")), expected)

    @staticmethod
    def _parse_sse_events(wire: bytes) -> list[Any]:
        events: list[Any] = []
        for block in wire.split(b"\n\n"):
            if not block.strip():
                continue
            data_lines = [line[5:].lstrip(b" ") for line in block.splitlines() if line.startswith(b"data:")]
            if not data_lines:
                continue
            raw = b"\n".join(data_lines)
            events.append("[DONE]" if raw.strip() == b"[DONE]" else json.loads(raw))
        return events

    @staticmethod
    def _encode_sse(payloads: Sequence[tuple[str | None, Any]]) -> bytes:
        parts: list[bytes] = []
        for event_name, payload in payloads:
            head = f"event: {event_name}\n".encode() if event_name else b""
            body = b"[DONE]" if payload == "[DONE]" else json.dumps(payload, ensure_ascii=False).encode()
            parts.append(head + b"data: " + body + b"\n\n")
        return b"".join(parts)

    @staticmethod
    def _join_chat_tool_args(events: list[Any], tool_index: int) -> str:
        out: list[str] = []
        for ev in events:
            if not isinstance(ev, dict):
                continue
            for tc in ev["choices"][0]["delta"].get("tool_calls", []):
                if tc["index"] == tool_index:
                    out.append(tc["function"]["arguments"])
        return "".join(out)

    def test_anthropic_text_thinking_and_escaped_input_json_deltas(self):
        tok_user = "[REDACTED_USERNAME_11100000]"
        tok_sec = "[REDACTED_SECRET_11100001]"
        secret_val = 'Tajne"Haslo\\123\nline2'
        mapping = {tok_user: "alice_dev", tok_sec: secret_val}

        text_full = rf"Path C:\Users\{tok_user}\app.py ready"
        json_full = f'{{"secret":"{tok_sec}","ok":true}}'
        for step in (1, 2, 5):
            with self.subTest(step=step):
                payloads: list[tuple[str | None, Any]] = []
                for idx in range(0, len(text_full), step):
                    payloads.append(("content_block_delta", {
                        "type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": text_full[idx:idx + step]},
                    }))
                payloads.append(("content_block_stop", {"type": "content_block_stop", "index": 0}))
                for idx in range(0, len(json_full), step):
                    payloads.append(("content_block_delta", {
                        "type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": json_full[idx:idx + step]},
                    }))
                payloads.append(("content_block_stop", {"type": "content_block_stop", "index": 1}))
                wire = self._encode_sse(payloads)
                stream = SSE(mapping.copy())
                out = stream(wire) + stream(b"")
                self.assertEqual(stream.restored_placeholders, 2)
                self.assertEqual(stream.decode_fallbacks, 0)
                events = self._parse_sse_events(out)
                rebuilt_text = "".join(
                    ev["delta"]["text"] for ev in events
                    if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "text_delta"
                )
                rebuilt_json = "".join(
                    ev["delta"]["partial_json"] for ev in events
                    if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "input_json_delta"
                )
                self.assertEqual(rebuilt_text, r"Path C:\Users\alice_dev\app.py ready")
                self.assertEqual(json.loads(rebuilt_json), {"secret": secret_val, "ok": True})

    def test_openai_chat_interleaved_tool_calls_and_finish_flush(self):
        tok_a = "[REDACTED_SECRET_22200000]"
        tok_b = "[REDACTED_IP_ADDRESS_22200001]"
        mapping = {tok_a: 'val"A\\1', tok_b: "192.168.1.55"}
        arg_a = f'{{"k":"{tok_a}"}}'
        arg_b = f'{{"ip":"{tok_b}"}}'
        payloads: list[tuple[str | None, Any]] = [
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"content": "Hi [RED"}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": arg_a[:12]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "function": {"arguments": arg_b[:14]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": arg_a[12:]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "function": {"arguments": arg_b[14:]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
            (None, "[DONE]"),
        ]
        stream = SSE(mapping.copy())
        events = self._parse_sse_events(stream(self._encode_sse(payloads)) + stream(b""))
        content_out = "".join(
            ev["choices"][0]["delta"].get("content", "") for ev in events if isinstance(ev, dict)
        )
        tool_0 = self._join_chat_tool_args(events, 0)
        tool_1 = self._join_chat_tool_args(events, 1)
        self.assertEqual(content_out, "Hi [RED")
        self.assertEqual(json.loads(tool_0), {"k": 'val"A\\1'})
        self.assertEqual(json.loads(tool_1), {"ip": "192.168.1.55"})

    def test_anthropic_thinking_delta_done_flush_and_edge_cases(self):
        tok = "[REDACTED_SECRET_77700000]"
        mapping = {tok: "secret-thought"}
        payloads: list[tuple[str | None, Any]] = [
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Check [RED"}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "ACTED_SECRET_77700000] tail [RED"}}),
            ("message_stop", {"type": "message_stop"}),
        ]
        stream = SSE(mapping.copy())
        events = self._parse_sse_events(stream(self._encode_sse(payloads)) + stream(b""))
        thought = "".join(ev["delta"]["thinking"] for ev in events if ev.get("delta", {}).get("type") == "thinking_delta")
        # Thinking text is signed, so the client must receive exactly what it has to send back.
        self.assertEqual(thought, f"Check {tok} tail [RED")
        block = {"type": "thinking", "thinking": f"Check {tok}", "signature": "c2ln"}
        self.assertEqual(restore_json({"content": [block, {"type": "text", "text": tok}]}, mapping),
                         {"content": [block, {"type": "text", "text": "secret-thought"}]})

        # [DONE] flushes unflushed OpenAI delta buffer; empty mapping & invalid JSON pass through.
        done_wire = self._encode_sse([
            (None, {"id": "c2", "choices": [{"index": 0, "delta": {"content": "Hi [RED"}, "finish_reason": None}]}),
            (None, "[DONE]"),
        ])
        done_stream = SSE(mapping.copy())
        done_events = self._parse_sse_events(done_stream(done_wire) + done_stream(b""))
        self.assertEqual("".join(ev["choices"][0]["delta"].get("content", "") for ev in done_events if isinstance(ev, dict)), "Hi [RED")
        self.assertEqual(SSE({})(done_wire), done_wire)
        bad_json = b"data: {not-json}\n\n"
        self.assertIn(b"event: error", SSE(mapping.copy())(bad_json))
        oversized = SSE(mapping.copy())
        self.assertIn(b"event: error", oversized(b"x" * (MAX_BODY + 1)))
        self.assertTrue(oversized.failed)
        self.assertEqual(oversized(b"more"), b"")

    def test_openai_responses_text_args_and_done_snapshot(self):
        tok = "[REDACTED_SECRET_33300000]"
        secret = 'pw="abc\\def"'
        mapping = {tok: secret}
        full_text = f"Use {tok} now"
        full_args = f'{{"pw":"{tok}"}}'
        payloads: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[:10]}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[10:20]}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[20:]}),
            ("response.output_text.done", {"type": "response.output_text.done", "item_id": "m1", "output_index": 0, "content_index": 0, "text": full_text}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[:14]}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[14:]}),
            ("response.function_call_arguments.done", {"type": "response.function_call_arguments.done", "item_id": "f1", "output_index": 1, "arguments": full_args}),
        ]
        stream = SSE(mapping.copy())
        events = self._parse_sse_events(stream(self._encode_sse(payloads)) + stream(b""))
        delta_text = "".join(ev["delta"] for ev in events if ev.get("type") == "response.output_text.delta")
        done_text = next(ev["text"] for ev in events if ev.get("type") == "response.output_text.done")
        delta_args = "".join(ev["delta"] for ev in events if ev.get("type") == "response.function_call_arguments.delta")
        done_args = next(ev["arguments"] for ev in events if ev.get("type") == "response.function_call_arguments.done")
        self.assertEqual(delta_text, f"Use {secret} now")
        self.assertEqual(done_text, f"Use {secret} now")
        self.assertEqual(json.loads(delta_args), {"pw": secret})
        self.assertEqual(json.loads(done_args), {"pw": secret})

    def test_gemini_and_cloudcode_envelope_with_finish_reason(self):
        tok = "[REDACTED_EMAIL_ADDRESS_44400000]"
        mapping = {tok: "dev@acme.pl"}
        msg = f"Mail {tok} or [RED"
        for wrapped in (False, True):
            with self.subTest(wrapped=wrapped):
                chunks_txt = [msg[:10], msg[10:25], msg[25:]]
                payloads: list[tuple[str | None, Any]] = []
                for idx, piece in enumerate(chunks_txt):
                    cand: dict[str, Any] = {"index": 0, "content": {"role": "model", "parts": [{"text": piece}]}}
                    if idx == len(chunks_txt) - 1:
                        cand["finishReason"] = "STOP"
                    body: dict[str, Any] = {"candidates": [cand]}
                    payloads.append((None, {"response": body} if wrapped else body))
                stream = SSE(mapping.copy())
                events = self._parse_sse_events(stream(self._encode_sse(payloads)) + stream(b""))
                parts = [
                    (ev["response"] if wrapped else ev)["candidates"][0]["content"]["parts"][0]["text"]
                    for ev in events
                ]
                self.assertEqual("".join(parts), "Mail dev@acme.pl or [RED")

    def test_false_alarm_literal_and_combined_tcp_chunk_fuzz(self):
        tok_lit = "[REDACTED_LITERAL_55500000]"
        tok_sec = "[REDACTED_SECRET_55500001]"
        mapping = {tok_lit: "[REDACTED_FAKE_1]", tok_sec: "arr[0]"}
        full = f"Literal {tok_lit} then [RED] and {tok_sec} end [RED"
        payloads: list[tuple[str | None, Any]] = [
            ("content_block_delta", {
                "type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": full[idx:idx + 4]},
            })
            for idx in range(0, len(full), 4)
        ]
        wire = self._encode_sse(payloads)
        for tcp_step in (1, 3, 17, len(wire)):
            with self.subTest(tcp_step=tcp_step):
                stream = SSE(mapping.copy())
                out = b"".join(stream(wire[i:i + tcp_step]) for i in range(0, len(wire), tcp_step)) + stream(b"")
                events = self._parse_sse_events(out)
                rebuilt = "".join(ev["delta"]["text"] for ev in events)
                self.assertEqual(rebuilt, "Literal [REDACTED_FAKE_1] then [RED] and arr[0] end [RED")
                self.assertFalse(stream.pending)
                self.assertFalse(stream.mapping)

    def test_openai_chat_reasoning_content_and_reasoning_deltas(self):
        tok_rc = "[REDACTED_SECRET_88800001]"
        tok_rs = "[REDACTED_EMAIL_ADDRESS_88800002]"
        mapping = {tok_rc: "sk-reason-1", tok_rs: "dev@acme.pl"}
        payloads = [
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning_content": f"Think {tok_rc[:9]}"}, "finish_reason": None}]}),
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning_content": f"{tok_rc[9:]}!"}, "finish_reason": None}]}),
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning": f"Who {tok_rs[:12]}"}, "finish_reason": None}]}),
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning": tok_rs[12:], "content": "ok"}, "finish_reason": "stop"}]}),
        ]
        stream = SSE(mapping.copy())
        events = self._parse_sse_events(stream(self._encode_sse(payloads)) + stream(b""))
        reasoning_content = "".join(ev["choices"][0]["delta"].get("reasoning_content", "") for ev in events)
        reasoning = "".join(ev["choices"][0]["delta"].get("reasoning", "") for ev in events)
        self.assertEqual(reasoning_content, "Think sk-reason-1!")
        self.assertEqual(reasoning, "Who dev@acme.pl")

    def test_adversarial_brackets_keep_pending_bounded_and_fast(self):
        tok = "[REDACTED_SECRET_66600000]"
        mapping = {tok: "real-secret"}
        payloads = [
            (None, {"type": "response.output_text.delta", "item_id": "x", "output_index": 0, "content_index": 0, "delta": "[" * 10})
            for _ in range(500)
        ]
        wire = self._encode_sse(payloads)
        stream = SSE(mapping.copy())
        start = time.perf_counter()
        out = stream(wire) + stream(b"")
        elapsed = time.perf_counter() - start
        events = self._parse_sse_events(out)
        self.assertEqual("".join(ev["delta"] for ev in events), "[" * 5000)
        self.assertLess(elapsed, 0.5)

    def test_openai_responses_scoped_completion_preserves_interleaved_pending_channels(self) -> None:
        tok_text = "[REDACTED_SECRET_77700001]"
        tok_args = "[REDACTED_SECRET_77700002]"
        secret_text = "alpha-secret"
        secret_args = 'arg"with\\slash'
        mapping = {tok_text: secret_text, tok_args: secret_args}
        full_text = f"Lead {tok_text} tail"
        full_args = json.dumps({"pw": tok_args}, separators=(",", ":"))

        text_done_first: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[:12]}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[:14]}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[12:]}),
            ("response.output_text.done", {"type": "response.output_text.done", "item_id": "m1", "output_index": 0, "content_index": 0, "text": full_text}),
            ("response.content_part.done", {"type": "response.content_part.done", "item_id": "m1", "output_index": 0, "content_index": 0}),
            ("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": {"id": "m1"}}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[14:]}),
            ("response.function_call_arguments.done", {"type": "response.function_call_arguments.done", "item_id": "f1", "output_index": 1, "arguments": full_args}),
            ("response.output_item.done", {"type": "response.output_item.done", "output_index": 1, "item": {"id": "f1"}}),
            ("response.completed", {"type": "response.completed", "response": {"id": "r1", "status": "completed"}}),
        ]
        wire = self._encode_sse(text_done_first)
        for step in (1, 3, 7, 19, len(wire)):
            with self.subTest(step=step):
                stream = SSE(mapping.copy())
                out = b"".join(stream(wire[i:i + step]) for i in range(0, len(wire), step)) + stream(b"")
                events = self._parse_sse_events(out)
                self._assert_responses_reconstructed(events, secret_text, secret_args)

    def _assert_responses_reconstructed(self, events: list[Any], secret_text: str, secret_args: str) -> None:
        delta_text = "".join(ev["delta"] for ev in events if ev.get("type") == "response.output_text.delta")
        delta_args = "".join(ev["delta"] for ev in events if ev.get("type") == "response.function_call_arguments.delta")
        self.assertEqual(delta_text, f"Lead {secret_text} tail")
        self.assertEqual(json.loads(delta_args), {"pw": secret_args})
        self.assertEqual(next(ev["text"] for ev in events if ev.get("type") == "response.output_text.done"), delta_text)
        self.assertEqual(
            json.loads(next(ev["arguments"] for ev in events if ev.get("type") == "response.function_call_arguments.done")),
            {"pw": secret_args},
        )

    def test_openai_responses_part_done_and_terminal_stream_flushing(self) -> None:
        tok_text = "[REDACTED_SECRET_77700001]"
        secret_text = "alpha-secret"
        mapping = {tok_text: secret_text}
        full_text = f"Lead {tok_text} tail"

        # Same item with two content parts: content_part.done on part 0 must not flush part 1.
        part_payloads: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": "part0"}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 1, "delta": full_text[:12]}),
            ("response.content_part.done", {"type": "response.content_part.done", "item_id": "m1", "output_index": 0, "content_index": 0}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 1, "delta": full_text[12:]}),
            ("response.completed", {"type": "response.completed"}),
        ]
        part_stream = SSE(mapping.copy())
        part_events = self._parse_sse_events(part_stream(self._encode_sse(part_payloads)) + part_stream(b""))
        part1_text = "".join(
            ev["delta"] for ev in part_events
            if ev.get("type") == "response.output_text.delta" and ev.get("content_index") == 1
        )
        self.assertEqual(part1_text, f"Lead {secret_text} tail")
        self.assertEqual(part_stream.restored_placeholders, 1)

        # Terminal stream events drain remaining partial prefixes exactly once.
        for term_type in ("response.completed", "response.incomplete", "response.failed"):
            with self.subTest(term_type=term_type):
                term_stream = SSE(mapping.copy())
                partial = self._encode_sse([
                    ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": "Hi [RED"}),
                    (term_type, {"type": term_type}),
                ])
                out = term_stream(partial)
                eof_out = term_stream(b"")
                self.assertEqual(eof_out, b"")
                term_events = self._parse_sse_events(out)
                self.assertEqual(
                    "".join(ev["delta"] for ev in term_events if ev.get("type") == "response.output_text.delta"),
                    "Hi [RED",
                )
                self.assertEqual(term_stream.pending_bytes, 0)
                self.assertEqual(term_stream.restored_placeholders, 0)

    def test_sse_pending_channel_and_byte_limits_and_cleanup(self) -> None:
        tok = "[REDACTED_SECRET_99900001]"
        mapping = {tok: "secret-val"}

        def delta_wire(item_id: str, delta: str) -> bytes:
            return self._encode_sse([
                ("response.output_text.delta", {
                    "type": "response.output_text.delta", "item_id": item_id, "output_index": 0, "content_index": 0, "delta": delta,
                }),
            ])

        # Channel count boundary: 2 allowed, 3rd aborts stream and isolates concurrent stream.
        limited_channels = SSE(mapping.copy(), max_pending_channels=2, max_pending_bytes=4096)
        concurrent = SSE(mapping.copy(), max_pending_channels=2, max_pending_bytes=4096)
        self.assertTrue(limited_channels(delta_wire("c1", tok[:6])))
        self.assertTrue(limited_channels(delta_wire("c2", tok[:6])))
        self.assertEqual(len(limited_channels.pending), 2)
        self.assertTrue(concurrent(delta_wire("ok1", tok[:8])))
        with self.assertLogs("ai-dlp", level="WARNING") as logs:
            overflow_out = limited_channels(delta_wire("c3", tok[:6]))
        self.assertIn(b"event: error", overflow_out)
        self.assertTrue(limited_channels.failed)
        self.assertEqual(limited_channels.pending, {})
        self.assertEqual(limited_channels.pending_bytes, 0)
        self.assertEqual(limited_channels.mapping, {})
        self.assertEqual(limited_channels.buffer, bytearray())
        self.assertNotIn("c3", logs.output[0])
        self.assertNotIn("secret-val", logs.output[0])
        self.assertEqual(limited_channels(delta_wire("c4", "ignored")), b"")

        # Concurrent stream still completes normally.
        concurrent_out = concurrent(delta_wire("ok1", tok[8:])) + concurrent(b"")
        self.assertEqual(self._parse_sse_events(concurrent_out)[0]["delta"], "secret-val")
        self.assertEqual(concurrent.pending_bytes, 0)

        # Replacing or completing a pending channel returns its exact budget.
        budget_probe = SSE(mapping.copy())
        budget_probe(delta_wire("b1", tok[:6]))
        one_entry_bytes = budget_probe.pending_bytes
        self.assertGreater(one_entry_bytes, 0)
        budget_probe(delta_wire("b1", tok[6:]))
        self.assertEqual(budget_probe.pending_bytes, 0)

        # Byte limit boundary: exact capacity passes, +1 byte aborts.
        exact_bytes = SSE(mapping.copy(), max_pending_channels=10, max_pending_bytes=one_entry_bytes)
        self.assertTrue(exact_bytes(delta_wire("b1", tok[:6])))
        self.assertEqual(exact_bytes.pending_bytes, one_entry_bytes)
        self.assertTrue(exact_bytes(delta_wire("b1", tok[6:])))
        self.assertEqual(exact_bytes.pending_bytes, 0)
        self.assertTrue(exact_bytes(delta_wire("b1", tok[:6])))
        exact_bytes(b"")
        self.assertEqual(exact_bytes.pending_bytes, 0)

        too_small = SSE(mapping.copy(), max_pending_channels=10, max_pending_bytes=one_entry_bytes - 1)
        with self.assertLogs("ai-dlp", level="WARNING"):
            self.assertIn(b"event: error", too_small(delta_wire("b1", tok[:6])))
        self.assertTrue(too_small.failed)
        self.assertEqual(too_small.pending_bytes, 0)

        # [DONE] + EOF terminal path also releases all pending state.
        done_stream = SSE(mapping.copy())
        done_stream(delta_wire("d1", tok[:6]) + b"data: [DONE]\n\n")
        self.assertEqual(done_stream.pending_bytes, 0)
        self.assertEqual(done_stream.pending, {})
        done_stream(b"")
        self.assertEqual(done_stream.mapping, {})

    def test_gemini_mixed_text_and_non_text_parts_restore_without_double_processing(self) -> None:
        tok_user = "[REDACTED_USERNAME_44500001]"
        tok_lit = "[REDACTED_LITERAL_44500002]"
        tok_sec = "[REDACTED_SECRET_44500003]"
        mapping = {tok_user: "alice_dev", tok_lit: tok_user, tok_sec: "s3cr3t-code"}

        for wrapped in (False, True):
            with self.subTest(wrapped=wrapped):
                mixed = {
                    "candidates": [{
                        "index": 0,
                        "content": {
                            "role": "model",
                            "parts": [
                                {"text": f"Keep literal {tok_lit}"},
                                {
                                    "functionCall": {
                                        "name": "read_file",
                                        "args": {"include": f"/Users/{tok_user}/secret.py"},
                                    },
                                },
                            ],
                        },
                        "finishReason": "STOP",
                    }],
                }
                wire = self._encode_sse([(None, {"response": mixed} if wrapped else mixed)])
                stream = SSE(mapping.copy())
                events = self._parse_sse_events(stream(wire) + stream(b""))
                parts = (events[0]["response"] if wrapped else events[0])["candidates"][0]["content"]["parts"]
                self.assertEqual(parts[0]["text"], f"Keep literal {tok_user}")
                self.assertEqual(parts[1]["functionCall"]["args"]["include"], "/Users/alice_dev/secret.py")

        split_payloads: list[tuple[str | None, Any]] = [
            (None, {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": f"Run {tok_sec[:8]}"}]}}]}),
            (None, {"candidates": [{
                "index": 0,
                "content": {
                    "role": "model",
                    "parts": [
                        {"text": tok_sec[8:]},
                        {"executableCode": {"language": "PYTHON", "code": f"print('{tok_user}')"}},
                    ],
                },
                "finishReason": "STOP",
            }]}),
        ]
        stream = SSE(mapping.copy())
        split_events = self._parse_sse_events(stream(self._encode_sse(split_payloads)) + stream(b""))
        rebuilt = "".join(
            part["text"]
            for ev in split_events
            for part in ev["candidates"][0]["content"]["parts"]
            if "text" in part
        )
        self.assertEqual(rebuilt, "Run s3cr3t-code")
        self.assertEqual(split_events[1]["candidates"][0]["content"]["parts"][1]["executableCode"]["code"], "print('alice_dev')")

        escaped_wire = (
            b'data: {"candidates":[{"index":0,"content":{"role":"model","parts":'
            b'[{"text":"ok"},{"functionCall":{"name":"read","args":{"path":"\\u005bREDACTED_USERNAME_44500001]"}}}]'
            b'},"finishReason":"STOP"}]}\n\n'
        )
        esc_stream = SSE(mapping.copy())
        esc_events = self._parse_sse_events(esc_stream(escaped_wire) + esc_stream(b""))
        self.assertEqual(
            esc_events[0]["candidates"][0]["content"]["parts"][1]["functionCall"]["args"]["path"],
            "alice_dev",
        )

    def test_openai_chat_legacy_function_call_and_mixed_non_slot_fields(self) -> None:
        tok_sec = "[REDACTED_SECRET_44600001]"
        tok_user = "[REDACTED_USERNAME_44600002]"
        secret = 'pw="a\\b"'
        mapping = {tok_sec: secret, tok_user: "alice_dev"}
        full_args = f'{{"pw":"{tok_sec}"}} [RED'
        cut = len(full_args) // 2
        payloads: list[tuple[str | None, Any]] = [
            (None, {"id": "fc1", "choices": [{"index": 0, "delta": {"content": "", "function_call": {"name": "run", "arguments": full_args[:cut]}}, "finish_reason": None}]}),
            (None, {"id": "fc1", "choices": [{"index": 0, "delta": {"content": "", "function_call": {"arguments": full_args[cut:]}}, "finish_reason": "function_call"}]}),
            (None, {"id": "fc1", "choices": [{"index": 0, "delta": {"content": "ok", "audio": {"transcript": f"say {tok_user}"}}, "finish_reason": "stop"}]}),
            (None, "[DONE]"),
        ]
        stream = SSE(mapping.copy())
        events = self._parse_sse_events(stream(self._encode_sse(payloads)) + stream(b""))
        fn_args = "".join(
            ev["choices"][0]["delta"]["function_call"]["arguments"]
            for ev in events
            if isinstance(ev, dict) and "function_call" in ev["choices"][0]["delta"]
        )
        self.assertEqual(fn_args, f'{{"pw":{json.dumps(secret)}}} [RED')
        self.assertEqual(events[2]["choices"][0]["delta"]["audio"]["transcript"], "say alice_dev")

    def test_openai_responses_flush_omits_duplicate_sequence_number(self) -> None:
        tok = "[REDACTED_SECRET_44700001]"
        mapping = {tok: "secret-val"}
        payloads: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {
                "type": "response.output_text.delta",
                "item_id": "m1",
                "output_index": 0,
                "content_index": 0,
                "sequence_number": 1,
                "delta": "Hi [RED",
            }),
            ("response.output_text.done", {
                "type": "response.output_text.done",
                "item_id": "m1",
                "output_index": 0,
                "content_index": 0,
                "sequence_number": 2,
                "text": "Hi [RED",
            }),
        ]
        stream = SSE(mapping.copy())
        events = self._parse_sse_events(stream(self._encode_sse(payloads)) + stream(b""))
        self.assertEqual(len(events), 3)
        flushed_ev = events[1]
        self.assertEqual(flushed_ev["delta"], "[RED")
        self.assertNotIn("sequence_number", flushed_ev)
        seq_nums = [ev["sequence_number"] for ev in events if "sequence_number" in ev]
        self.assertEqual(seq_nums, [1, 2])

    def test_split_safe_and_hold_prefix_index_and_large_mapping_speed(self) -> None:
        mapping = {
            f"[REDACTED_IP_ADDRESS_12345678901234567890123456789{i:05d}]": f"10.0.{i // 256}.{i % 256}"
            for i in range(4096)
        }
        sorted_keys = tuple(sorted(mapping))
        max_len = max(len(key) for key in sorted_keys)
        sample_key = sorted_keys[0]
        cases = (
            ("items[0] = arr[idx]", "items[0] = arr[idx]", ""),
            ("lead [", "lead ", "["),
            ("lead [RED", "lead ", "[RED"),
            ("lead [REDACTED_", "lead ", "[REDACTED_"),
            (f"lead {sample_key[:24]}", "lead ", sample_key[:24]),
            ("lead [REDACTED_FAKE_999", "lead [REDACTED_FAKE_999", ""),
            (f"lead {sample_key}", "lead 10.0.0.0", ""),
        )
        for text, exp_safe, exp_held in cases:
            self.assertEqual(split_safe_and_hold(text, mapping, max_len), (exp_safe, exp_held))
            self.assertEqual(split_safe_and_hold(text, mapping, max_len, sorted_keys=sorted_keys), (exp_safe, exp_held))

        deltas = [f"items[{i}][idx] = values[{i % 7}] + list[str]" for i in range(500)]
        adv_deltas = [f"text [REDACTED_FAKE_{i:05d}" for i in range(500)]
        start = time.perf_counter()
        for delta in deltas + adv_deltas:
            split_safe_and_hold(delta, mapping, max_len, sorted_keys=sorted_keys)
        self.assertLess(time.perf_counter() - start, 0.5)

    def test_sse_fast_path_bypass_for_chat_and_gemini_streams(self) -> None:
        tok = "[REDACTED_SECRET_44800001]"
        mapping = {tok: "top-secret"}
        chat_chunk = self._encode_sse([(
            None,
            {"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": "items[0] = arr[1]"}, "finish_reason": None}]},
        )])
        gemini_chunk = self._encode_sse([(
            None,
            {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": "list[str]"}]}}]},
        )])
        with patch.object(sse_module.json, "loads", wraps=json.loads) as mock_loads:
            stream = SSE(mapping.copy())
            start = time.perf_counter()
            out = stream(chat_chunk * 1000 + gemini_chunk * 1000) + stream(b"")
            elapsed = time.perf_counter() - start
            self.assertEqual(mock_loads.call_count, 2000)
            self.assertEqual(out, chat_chunk * 1000 + gemini_chunk * 1000)
            self.assertLess(elapsed, 0.5)

        for cut in (1, 2, 4, 9, 10):
            prefix, rest = tok[:cut], tok[cut:]
            wire = self._encode_sse([
                (None, {"id": "c1", "choices": [{"index": 0, "delta": {"content": f"v={prefix}"}, "finish_reason": None}]}),
                (None, {"id": "c1", "choices": [{"index": 0, "delta": {"content": rest}, "finish_reason": "stop"}]}),
            ])
            s = SSE(mapping.copy())
            with self.subTest(cut=cut):
                with patch.object(sse_module.json, "loads", wraps=json.loads) as mock_loads:
                    out = s(wire) + s(b"")
                    self.assertEqual(mock_loads.call_count, 2)
                events = self._parse_sse_events(out)
                self.assertEqual("".join(ev["choices"][0]["delta"]["content"] for ev in events), "v=top-secret")

        esc_wire = b'data: {"id":"c1","choices":[{"index":0,"delta":{"content":"\\u005bREDACTED_SECRET_44800001]"},"finish_reason":"stop"}]}\n\n'
        self.assertEqual(self._parse_sse_events(SSE(mapping.copy())(esc_wire))[0]["choices"][0]["delta"]["content"], "top-secret")
        bad_redacted = b"data: {not-json-[REDACTED_SECRET_44800001]\n\n"
        self.assertIn(b"event: error", SSE(mapping.copy())(bad_redacted))


class CredentialCoverageTests(unittest.TestCase):
    """Credentials and identifiers that must be masked in every common spelling."""

    VALUE = "Tr0ub4dorZeta9"

    def setUp(self) -> None:
        self.scanner = Scanner(Policy())

    def _masked(self, payload: Any, *leaked: str) -> dict[str, str]:
        clean, mapping = self.scanner.sanitize(payload, commit=False)
        for value in leaked:
            self.assertNotIn(value, json.dumps(clean, ensure_ascii=False))
        self.assertEqual(restore_json(clean, mapping), payload)
        return mapping

    def test_rejected_assignment_does_not_hide_the_next_one(self) -> None:
        for text in (
            f'token = dict(access_token="{self.VALUE}")', f"password=$NAME&password={self.VALUE}",
            f"password: None, password: {self.VALUE}",
        ):
            with self.subTest(text=text):
                self._masked({"input": text}, self.VALUE)

    def test_ambiguous_names_need_a_random_value(self) -> None:
        for name in ("token", "pwd", "credentials", "csrfToken"):
            for value, masked in ((self.VALUE, True), ("next-page", False), ("/srv/App2Go-v3b", False)):
                for item in (value, [value], {"value": value}):
                    payload = {"messages": [{"content": [{"type": "tool_use", "name": "x", "input": {name: item}}]}]}
                    with self.subTest(name=name, item=item):
                        self.assertEqual(bool(self._masked(payload, *([value] if masked else []))), masked)
        self._masked({"content": [{"type": "tool_use", "name": "x", "input": {"password": {"token": "ordinary"}}}]}, "ordinary")

    def test_terminal_codes_separate_words_for_every_layer(self) -> None:
        scanner = Scanner(Policy(deny_terms=(("PROJECT", "Northwind"),)))
        for code in ("\x1b[32m", "\\x1b[1;31m", "\\u001b[0m"):
            text = f"{code}Northwind{code} {code}10.43.12.7{code} password={code}{self.VALUE}{code}"
            clean, mapping = scanner.sanitize({"content": text}, commit=False)
            with self.subTest(code=code):
                self.assertEqual(sorted(mapping.values()), ["10.43.12.7", "Northwind", self.VALUE])
                self.assertEqual(restore_json(clean, mapping), {"content": text})

    def test_name_and_value_fields_in_tool_arguments(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import evaluate_event
        from agent_dlp.hooks.types import HookMode

        adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
        for name, value, masked in (
            ("DB_PASSWORD", self.VALUE, True), ("GITHUB_TOKEN", self.VALUE, True),
            ("NEXT_TOKEN", "next-page", False), ("LOG_LEVEL", self.VALUE, False),
        ):
            arguments = {"env": [{"value": value, "name": name}]}
            payload = {"messages": [{"content": [{"type": "tool_use", "name": "x", "input": arguments}]}]}
            event = adapter.parse_event({"hook_event_name": "PreToolUse", "tool_name": "x", "tool_input": arguments})
            action = evaluate_event(self.scanner, adapter, event, mode=HookMode.ENFORCE).enforced_action
            with self.subTest(name=name):
                self.assertEqual(bool(self._masked(payload, *([value] if masked else []))), masked)
                self.assertEqual(action == "deny", masked)

    def test_repeated_credential_names_scan_in_linear_time(self) -> None:
        from agent_dlp.dlp.secrets import scan_secrets

        for unit in ("&token=a", "password=", "set('password','", "password or ", "curl -u a", "name: password\n", "docker login ", "A" * 20 + "\n"):
            text = unit * (200_000 // len(unit)) + "-----END PRIVATE KEY-----"
            started = time.process_time()
            scan_secrets(text)
            with self.subTest(unit=unit):
                self.assertLess(time.process_time() - started, 5)

    def test_assignment_names_and_operators(self) -> None:
        value = self.VALUE
        for text in (
            f"DB_PASSWORD={value}", f"export PGPASSWORD={value}", f"MYSQL_ROOT_PASSWORD: {value}",
            f"spring.datasource.password={value}", f'"db_password": "{value}"', f"self.db_password = '{value}'",
            f"$password = '{value}'", f":password => '{value}'", f'password := "{value}"',
            f'password: str = "{value}"', f'password?: string = "{value}"', f"password: str | None = '{value}'",
            f"password: Optional[str] = '{value}'", f"AWS_SECRET_ACCESS_KEY={value}", f"DJANGO_SECRET_KEY='{value}'",
        ):
            with self.subTest(text=text):
                self._masked({"input": text}, value)

    def test_values_that_resemble_references(self) -> None:
        for value in ("$ecretPa55w0rd!", "$2b$12$abcdefghijklmnopqrstuuabcdefghij", "<Xk29fjQ81", "{Xk29fjQ81"):
            with self.subTest(value=value):
                self._masked({"input": f"password={value}"}, value)
        for text in (
            "password=$DB_PASS", "password=${DB_PASS}", "DB_PASSWORD=${DB_PASSWORD:-}", "password=$(cat /run/x)",
            "password: {{ vault_password }}", "password: ${{ secrets.DB_PASSWORD }}", "password=<your-password>",
            "password: { type: 'string' }", "password = get_password()", "password = getpass.getpass('Password: ')",
            "self.api_key = args.api_key", "self.password = password", 'password = config["password"]',
            "password = $_POST['password'];", "this.password = this.form.password", "db_password: !vault |",
            "max_token = 4096", "secret_name: prod-db-creds", "forgot_password: 'Forgot your password?'",
            "password: str", "if password == None:",
        ):
            with self.subTest(text=text):
                self.assertEqual(self._masked({"input": text}), {})
        self.assertEqual(self._masked({"metadata": {"forgot_password": "Forgot your password?"}}), {})

    def test_secret_json_keys_and_nested_values(self) -> None:
        value = self.VALUE
        for name in ("access_token", "accessToken", "client-secret", "private_key", "secretAccessKey", "dbPassword", "aPi_KeY"):
            for arguments in ({name: value}, {name: [value]}, {name: {"value": value}}, {name: [{"current": [value]}]}):
                with self.subTest(arguments=arguments):
                    self._masked({"messages": [{"content": [{"type": "tool_use", "name": "x", "input": arguments}]}]}, value)
                    self._masked({"content": json.dumps(arguments)}, value)
        for name in ("token_count", "tokenizer", "secret_name", "max_tokens", "password_hint"):
            with self.subTest(name=name):
                self.assertEqual(self._masked({"metadata": {name: "plain words"}}), {})
        schema = {"password": {"type": "string", "description": "Login phrase", "minLength": 8}}
        payload = {"messages": [{"content": [{"type": "tool_use", "name": "x", "input": schema}]}]}
        self.assertEqual(self.scanner.sanitize(payload, commit=False, strict=True), (payload, {}))

    def test_truncated_private_keys(self) -> None:
        begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
        lines = ("MIIEowIBAAKCAQEAnFakeKeyBody01", "Zm9vYmFy" + "YmF6cXV4c3ludGhldGlj", "c2hvcnQ=")
        for text in (
            "\n".join((begin, *lines)), "\\n".join((begin, *lines)), f"  1\t{begin}\n  2\t{lines[0]}\n  3\t{lines[1]}",
            f"+{begin}\n+Proc-Type: 4,ENCRYPTED\n+DEK-Info: AES-128-CBC,00\n+\n+{lines[0]}\n+{lines[1]}",
        ):
            with self.subTest(text=text):
                self._masked({"input": text}, *(line for line in lines[:2]))
        self.assertEqual(self._masked({"input": f"The header is {begin} in every file."}), {})

    def test_urls_next_to_email_addresses(self) -> None:
        for text in (
            '{"url":"http://localhost","email":"jane.doe@corp.com"}',
            '[{"site":"https://acme.io","owner":"jane.doe@corp.com"},{"site":"https://b.io","owner":"bob.smith@corp.com"}]',
        ):
            with self.subTest(text=text):
                clean, mapping = self.scanner.sanitize({"input": text}, commit=False)
                self.assertNotIn("jane.doe", clean["input"])
                json.loads(clean["input"])
                self.assertEqual({key.split("_")[1] for key in mapping}, {"EMAIL"})
        self._masked({"input": f"postgres://app:{self.VALUE}@db.corp/x"}, self.VALUE)

    def test_numbers_next_to_other_data(self) -> None:
        for text, value in (
            ("card 4111 1111 1111 1111 12/26 123", "4111 1111 1111 1111"), ("1 4111 1111 1111 1111", "4111 1111 1111 1111"),
            ("4111-1111-1111-1111 123", "4111-1111-1111-1111"), ("4111111111111111 5555555555554444", "5555555555554444"),
            ("DE89 3704 0044 0532 0130 00 BIC COBADEFF", "DE89 3704 0044 0532 0130 00"),
            ("AB12 PL61109010140000071219812874 EUR", "PL61109010140000071219812874"),
            ("Connect to 10.20.30.40.", "10.20.30.40"), ("Connect to 10.20.30.40. Then restart", "10.20.30.40"),
        ):
            with self.subTest(text=text):
                self.assertIn(value, self._masked({"input": text}, value).values())
        for text in ("build 10.20.30.40.5", "id 4111-1111-1111-1111-2"):
            self.assertEqual(self._masked({"input": text}), {})
        internal = Scanner(Policy(internal_domains=("corp.internal",)))
        clean, _ = internal.sanitize({"input": "Open wiki.corp.internal."})
        self.assertRegex(clean["input"], r"^Open \[REDACTED_INTERNAL_DOMAIN_\d+\]\.$")

    def test_path_user_names_with_spaces_and_accents(self) -> None:
        for path, name in (
            (r"C:\Users\Jan Kowalski\Documents", "Jan Kowalski"), ("/Users/Jan Kowalski/x", "Jan Kowalski"),
            ("/Users/Jan\\ Kowalski/x", "Jan\\ Kowalski"), ("/Users/Żaneta/x", "Żaneta"), ("/home/łukasz/x", "łukasz"),
            ("/Users/jan and /tmp/x", "jan"),
        ):
            with self.subTest(path=path):
                self.assertEqual(list(self._masked({"input": path}).values()), [name])

    def test_new_patterns_stay_linear(self) -> None:
        size = 40_000
        for text in (
            "a_" * size, "4 " * size, "PL61 " * (size // 5), "/Users/" + "A " * size, r"\Users\a " * (size // 5),
            "-----BEGIN PRIVATE KEY-----" + "\n" * size, "-----BEGIN PRIVATE KEY-----\n" * (size // 10),
            "password: a" + "|a" * size, "password=${a" * (size // 6), "password=a( " * (size // 6), "a://b" * (size // 4),
        ):
            with self.subTest(prefix=text[:30]):
                started = time.perf_counter()
                self.scanner.sanitize({"input": text}, commit=False)
                self.assertLess(time.perf_counter() - started, 3.0)

    def test_restored_secrets_stay_masked_on_the_next_turn(self) -> None:
        for value in (self.VALUE, 'Tr0ub"4dor\\Zeta9', "correct horse battery staple"):
            with self.subTest(value=value):
                scanner = Scanner(Policy())
                first, mapping = scanner.sanitize({"input": [{"metadata": {"password": value}}]})
                placeholder = first["input"][0]["metadata"]["password"]
                reply = restore_json({"output": f"Connect as admin with {placeholder}."}, mapping)["output"]
                self.assertIn(value, reply)
                for turn in (reply, f"PGCONN='{value}' psql", json.dumps({"command": f"login {value}"})):
                    clean, _ = scanner.sanitize({"input": turn})
                    self.assertNotIn(value, json.dumps(clean))
                    self.assertNotIn(json.dumps(value)[1:-1], clean["input"])
                    self.assertIn("[REDACTED_SECRET_", clean["input"])
        same_request, _ = self.scanner.sanitize({"input": [f"password: {self.VALUE}", f"I will use {self.VALUE} now"]})
        self.assertNotIn(self.VALUE, json.dumps(same_request))
        # Ordinary words that once served as a password are not masked everywhere.
        common = Scanner(Policy())
        common.sanitize({"input": [{"metadata": {"password": "production"}}]})
        self.assertEqual(common.sanitize({"input": "Deploy to production"})[0]["input"], "Deploy to production")

    def test_many_known_secrets_and_overlaps(self) -> None:
        from agent_dlp.dlp.known import MAX_DIRECT_SEARCHES, KnownSecrets, merge_known

        values = [f"synthetic-{index:04d}-value" for index in range(MAX_DIRECT_SEARCHES + 5)]
        known = KnownSecrets(values)
        text = f"a {values[3]} b {values[-1]} c"
        self.assertEqual([text[span.start:span.end] for span in known.find(text)], [values[3], values[-1]])
        self.assertEqual(known.find("short"), [])
        self.assertEqual(KnownSecrets(["12345678", "password", "short1"]).find("12345678 password short1"), [])
        whole = Span(5, 20, "SECRET", 0)
        for existing, expected in (
            ([], [(5, 20)]), ([(8, 12)], [(5, 20)]), ([(5, 20)], [(5, 20)]), ([(0, 30)], [(0, 30)]),
            ([(0, 8)], [(0, 8), (8, 20)]), ([(15, 25)], [(5, 15), (15, 25)]),
        ):
            with self.subTest(existing=existing):
                merged = merge_known([Span(start, end, "EMAIL_ADDRESS", 0) for start, end in existing], [whole])
                self.assertEqual([(span.start, span.end) for span in merged], expected)

    def test_json_text_keeps_its_escaping(self) -> None:
        for value in ('Tr0ub"4dorZ', "Tr0ub\\4dorZ", "line1Zeta\nline2"):
            document = json.dumps({"password": value}, separators=(",", ":"))
            for text in (document, f"```json\n{document}\n```", json.dumps({"file": document}), f"cfg: {document}"):
                with self.subTest(text=text):
                    self._masked({"content": text})
            arguments = {"type": "function_call", "name": "x", "arguments": document}
            self._masked({"input": [arguments]})

    def test_signed_thinking_changes_only_for_credentials(self) -> None:
        def block(text: str) -> dict[str, Any]:
            return {"messages": [{"role": "assistant", "content": [
                {"type": "thinking", "thinking": text, "signature": "c2ln"}]}]}

        payload = block("Mail jane.doe@corp.com at 10.0.0.5")
        self.assertEqual(self.scanner.sanitize(payload, commit=False), (payload, {}))
        clean, _ = self.scanner.sanitize(block(f"password={self.VALUE}"), commit=False)
        self.assertNotIn(self.VALUE, json.dumps(clean))
        unsigned = {"messages": [{"content": [{"type": "thinking", "thinking": "Mail jane.doe@corp.com"}]}]}
        self.assertNotIn("jane.doe@corp.com", json.dumps(self.scanner.sanitize(unsigned, commit=False)[0]))
        with self.assertRaises(PolicyBlocked):
            Scanner(Policy(block_terms=(("PROJECT", "Falcon"),))).sanitize(block("About Falcon"))


class StreamCoverageTests(unittest.TestCase):
    """Placeholders split between events of every supported streaming format."""

    TOKEN = "[REDACTED_SECRET_123456]"

    def test_responses_delta_types(self) -> None:
        secret = 'say "hi"'
        for name, escaped in (
            ("custom_tool_call_input", False), ("reasoning_text", False), ("code_interpreter_call_code", False),
            ("mcp_call_arguments", True), ("function_call_arguments", True),
        ):
            with self.subTest(name=name):
                stream = SSE({self.TOKEN: secret}, protocol=sse_module.StreamProtocol.RESPONSES)
                wire = b"".join(
                    b"data: " + json.dumps({
                        "type": f"response.{name}.delta", "item_id": "i", "output_index": 0, "delta": part,
                    }).encode() + b"\n\n" for part in (self.TOKEN[:9], self.TOKEN[9:])
                )
                wire += b'data: {"type":"response.completed","response":{}}\n\n'
                events = [json.loads(line[6:]) for line in stream.transform(wire, final=True).splitlines() if line.startswith(b"data: ")]
                text = "".join(event.get("delta", "") for event in events)
                self.assertEqual(text, json.dumps(secret)[1:-1] if escaped else secret)

    def test_gemini_json_array(self) -> None:
        def chunk(text: str) -> dict[str, Any]:
            return {"candidates": [{"index": 0, "content": {"parts": [{"text": text}]}}]}

        body = json.dumps([chunk("use " + self.TOKEN[:9]), chunk(self.TOKEN[9:] + " ok")]).encode()
        restored, result = proxy_response_handler.restore_response_body(
            body, "identity", "application/json", {self.TOKEN: "synthetic"},
        )
        texts = [item["candidates"][0]["content"]["parts"][0]["text"] for item in json.loads(restored)]
        self.assertEqual(("".join(texts), result.placeholders), ("use synthetic ok", 1))
        with (patch("agent_dlp.dlp.sse.MAX_RESTORED_BYTES", 40), self.assertRaises(sse_module.OutputLimit)):
            proxy_response_handler.restore_response_body(body, "identity", "application/json", {self.TOKEN: "x" * 80})


class PolicyLoadingTests(unittest.TestCase):
    def test_optional_default_and_explicit_path_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            root = Path(folder)
            with patch.object(policy_module, "ROOT", root):
                self.assertEqual(load_policy(), Policy())
                default = root / "dlp-policy.toml"
                default.write_text("mask_private_ips = false", encoding="utf-8")
                self.assertFalse(load_policy().mask_private_ips)
                with patch.dict(os.environ, {"DLP_POLICY_FILE": "missing.toml"}):
                    with self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"):
                        load_policy()
                    self.assertFalse(load_policy(default).mask_private_ips)
                with self.assertRaisesRegex(PolicyError, "Explicit policy path.*missing"):
                    load_policy(root / "missing.toml")

    def test_unreadable_explicit_policy(self) -> None:
        with (
            patch.object(Path, "open", side_effect=PermissionError("private-path")),
            self.assertRaisesRegex(PolicyError, "^Explicit policy path: cannot read policy file$"),
        ):
            load_policy(Path("private-path"))

    def test_example_policy_file_matches_current_schema(self) -> None:
        example_path = ROOT / "dlp-policy.example.toml"
        loaded = load_policy(example_path)
        self.assertTrue(loaded.mask_private_ips)
        self.assertTrue(loaded.mask_local_usernames)
        self.assertFalse(loaded.prose_ner.enabled)

    def test_invalid_policy_reports_only_safe_configuration_details(self) -> None:
        cases = (
            (b'deny_terms = ["private-value"', "invalid UTF-8 TOML"),
            (b"\xff", "invalid UTF-8 TOML"),
            (b" " * (MAX_POLICY_BYTES + 1), "exceeds"),
            (b'mask_private_ips = "false"', "mask_private_ips must be a boolean"),
            (b"allow_terms = [42]", "allow_terms must be a string"),
            (b'allow_terms = ["  "]', "allow_terms entries must be non-empty"),
            (b'internal_domains = ["*.private-value"]', "literal DNS suffixes"),
            (b"deny_terms = 42", "deny_terms must be a table"),
            (b"[deny_terms]\nprivate-value = 42", "deny_terms category must be an array"),
            (b"prose_ner = 42", "prose_ner must be a table"),
            (b"[prose_ner]\nthreshold = true", "threshold must be a number"),
            (b"[prose_ner]\nthreshold = nan", "threshold must be a number"),
            (b"[prose_ner]\nthreshold = 1.1", "threshold must be a number"),
            (b"private-value = true", "Unknown policy key"),
            (b"[prose_ner]\nprivate-value = true", "prose_ner contains an unknown key"),
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.toml"
            for content, message in cases:
                with self.subTest(message=message):
                    path.write_bytes(content)
                    with self.assertRaisesRegex(PolicyError, message) as error:
                        load_policy(path)
                    self.assertNotIn("private-value", str(error.exception))

    def test_valid_prose_overrides_and_invalid_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
            "DLP_PROSE_NER": " ON ", "DLP_ONNX": "no",
            "DLP_PROSE_EN_MODEL": " custom-model ", "DLP_PROSE_PL_MODEL": " ",
        }, clear=True):
            path = Path(folder) / "policy.toml"
            path.write_text(
                '[prose_ner]\nenabled = false\nthreshold = 1\npolish_model = "original"\n',
                encoding="utf-8",
            )
            self.assertEqual(load_policy(path).prose_ner, ProseNerConfig(True, 1.0, False, "custom-model"))
            with patch.dict(os.environ, {"DLP_ONNX": "invalid"}), self.assertRaisesRegex(PolicyError, "DLP_ONNX must be a boolean"):
                load_policy(path)
            path.write_text("[prose_ner]\nenabled = 1", encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "prose_ner.enabled must be a boolean"):
                load_policy(path)

    def test_invalid_policy_prevents_stack_and_addon_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(root / "missing.toml")}):
                with patch.object(stack, "launch_services") as launch:
                    with self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"):
                        stack.start()
                    launch.assert_not_called()
                with (
                    patch.object(stack, "status", return_value={"state": Phase.READY}),
                    self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"),
                ):
                    stack.ensure()
                addon = DLP(root / "dlp-stats.json")
                with patch("builtins.print") as output:
                    with self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"):
                        addon.running()
                    output.assert_not_called()
                self.assertIsNone(addon.scanner)

    def test_policy_fingerprint_equivalence_and_change_sensitivity(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            root = Path(folder)
            p1 = root / "p1.toml"
            p2 = root / "p2.toml"
            p1.write_text(
                '# comment\n'
                'allow_terms = ["React", "Postgres"]\n'
                'internal_domains = [".corp.internal", "dev.internal", "corp.internal"]\n'
                '[deny_terms]\n'
                'PROJECT = ["Apollo", "Zeus", "Apollo"]\n'
                'ORG = ["SecretBank"]\n'
                '[prose_ner]\n'
                'threshold = 1\n',
                encoding="utf-8",
            )
            p2.write_text(
                'internal_domains = ["dev.internal", "corp.internal"]\n'
                'allow_terms = ["postgres", "react"]\n'
                '[prose_ner]\n'
                'threshold = 1.0\n'
                '[deny_terms]\n'
                'ORG = ["SecretBank"]\n'
                'PROJECT = ["Zeus", "Apollo"]\n',
                encoding="utf-8",
            )
            fp1 = load_policy(p1).fingerprint()
            self.assertEqual(fp1, load_policy(p2).fingerprint())
            self.assertNotIn("Apollo", fp1)
            self.assertNotIn("SecretBank", fp1)

            p2.write_text(p2.read_text(encoding="utf-8").replace("Zeus", "Hera"), encoding="utf-8")
            self.assertNotEqual(fp1, load_policy(p2).fingerprint())

            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(p1)}, clear=True):
                env_fp = load_policy().fingerprint()
                self.assertEqual(env_fp, fp1)
            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(p2)}, clear=True):
                self.assertNotEqual(load_policy().fingerprint(), env_fp)

            for key, value in (
                ("DLP_PROSE_NER", "1"),
                ("DLP_ONNX", "0"),
                ("DLP_PROSE_EN_MODEL", "custom-en"),
                ("DLP_PROSE_PL_MODEL", "custom-pl"),
            ):
                with patch.dict(os.environ, {"DLP_POLICY_FILE": str(p1), key: value}, clear=True):
                    self.assertNotEqual(load_policy().fingerprint(), fp1)

    def test_policy_change_legacy_record_and_invalid_policy_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy_path = root / "policy.toml"
            policy_path.write_text('[deny_terms]\nPROJECT = ["Apollo"]\n', encoding="utf-8")
            state_path = root / "processes.json"
            config = replace(DEFAULT_CONFIG, state_dir=root, mode=Mode.DLP_ONLY)
            record = {"pid": 42, "created": 100.0, "name": "mitmdump", "port": config.proxy_port}
            config.ca_bundle.touch()

            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack_health, "has_listener", return_value=True),
                patch.object(stack_health, "ready", return_value=True),
                patch.dict(os.environ, {"DLP_POLICY_FILE": str(policy_path)}),
            ):
                initial_fp = load_policy().fingerprint()
                write_state(state_path, StackState(
                    processes=[record], config=config.fingerprint(), policy=initial_fp, mode=config.mode, phase=Phase.READY,
                ))
                self.assertEqual(stack.status(config)["state"], Phase.READY)

                # Equivalent rewrite stays READY.
                policy_path.write_text('  [deny_terms]\nPROJECT = ["Apollo", "Apollo"]\n', encoding="utf-8")
                self.assertEqual(stack.status(config)["state"], Phase.READY)

                # Adding a deny term triggers CONFIG_MISMATCH and blocks launch + legacy wrapper.
                policy_path.write_text('[deny_terms]\nPROJECT = ["Apollo", "Athena"]\n', encoding="utf-8")
                report = stack.status(config)
                self.assertEqual((report["state"], report["reason"]), (Phase.DEGRADED, "CONFIG_MISMATCH"))
                with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH"):
                    stack.ensure(config)
                with (
                    redirect_stderr(StringIO()),
                    patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
                    patch.object(agent_dlp.subprocess, "run") as launch,
                ):
                    self.assertEqual(agent_dlp.main(["--mode", "dlp-only", "--state-dir", str(root), "run", "codex"]), 1)
                    launch.assert_not_called()
                for action in ("ensure", "agent-env"):
                    with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH|unready"):
                        stack._legacy_action(argparse.Namespace(action=action, agent_env="text"), config)

                # Legacy state record lacking policy identity requires restart.
                write_state(state_path, StackState(
                    processes=[record], config=config.fingerprint(), policy=None, mode=config.mode, phase=Phase.READY,
                ))
                legacy_report = stack.status(config)
                self.assertEqual((legacy_report["state"], legacy_report["reason"]), (Phase.DEGRADED, "CONFIG_MISMATCH"))
                with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH"):
                    stack.ensure(config)

                # Invalid policy reports POLICY_INVALID in status without crashing and fails ensure().
                policy_path.write_text("unknown_setting = true\n", encoding="utf-8")
                invalid_report = stack.status(config)
                self.assertEqual((invalid_report["state"], invalid_report["reason"]), (Phase.DEGRADED, "POLICY_INVALID"))
                with self.assertRaises(PolicyError):
                    stack.ensure(config)

                # Compression-only mode has no policy dependency.
                comp_cfg = replace(config, mode=Mode.COMPRESSION_ONLY)
                comp_records = [
                    {"pid": 1, "created": 100.0, "name": "anthropic", "port": comp_cfg.anthropic_port},
                    {"pid": 2, "created": 100.0, "name": "openai", "port": comp_cfg.openai_port},
                    {"pid": 3, "created": 100.0, "name": "google", "port": comp_cfg.google_port},
                    {"pid": 42, "created": 100.0, "name": "mitmdump", "port": comp_cfg.proxy_port},
                ]
                write_state(state_path, StackState(
                    processes=comp_records, config=comp_cfg.fingerprint(), policy=None, mode=Mode.COMPRESSION_ONLY, phase=Phase.READY,
                ))
                with patch.object(stack_health, "owned_processes", return_value={1: Mock(), 2: Mock(), 3: Mock(), 42: Mock()}):
                    self.assertEqual(stack.status(comp_cfg)["state"], Phase.READY)

                # TOCTOU startup guard in DLP.running(): mismatch between expected and loaded policy fails closed.
                policy_path.write_text('[deny_terms]\nPROJECT = ["Apollo"]\n', encoding="utf-8")
                addon = DLP(root / "dlp-stats.json")
                with patch.dict(os.environ, {SNAPSHOT_ENV: config.snapshot(), POLICY_FINGERPRINT_ENV: "0" * 64}):
                    with patch("builtins.print") as output, self.assertRaisesRegex(PolicyError, "changed during stack startup"):
                        addon.running()
                    output.assert_not_called()
                    self.assertIsNone(addon.scanner)

    def test_block_terms_and_media_images_validation_and_fingerprint(self) -> None:
        default = Policy()
        self.assertEqual((default.block_terms, default.media_images), ((), "allow"))
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            root = Path(folder)
            p1 = root / "p1.toml"
            p2 = root / "p2.toml"
            p1.write_text('media_images = "block"\n[block_terms]\nPROJECT = ["Falcon", "Eagle", "Falcon"]\n', encoding="utf-8")
            p2.write_text('media_images = "BLOCK"\n[block_terms]\nPROJECT = ["Eagle", "Falcon"]\n', encoding="utf-8")
            pol1, pol2 = load_policy(p1), load_policy(p2)
            self.assertEqual(pol1.fingerprint(), pol2.fingerprint())
            self.assertNotEqual(pol1.fingerprint(), default.fingerprint())
            self.assertEqual(pol1.media_images, "block")
            with patch.dict(os.environ, {"DLP_MEDIA_IMAGES": "allow"}, clear=True):
                overridden = load_policy(p1)
                self.assertEqual(overridden.media_images, "allow")
                self.assertNotEqual(overridden.fingerprint(), pol1.fingerprint())
            for bad_content, expected in (
                (b'media_images = "warn"\n', "media_images must be 'allow' or 'block'"),
                (b"media_images = true\n", "media_images must be 'allow' or 'block'"),
                (b"block_terms = 42\n", "block_terms must be a table"),
                (b"[block_terms]\nsecret-cat = 123\n", "block_terms category must be an array"),
            ):
                p2.write_bytes(bad_content)
                with self.assertRaisesRegex(PolicyError, expected) as err:
                    load_policy(p2)
                self.assertNotIn("warn", str(err.exception))
                self.assertNotIn("secret-cat", str(err.exception))
            with patch.dict(os.environ, {"DLP_MEDIA_IMAGES": "private-invalid"}, clear=True):
                with self.assertRaisesRegex(PolicyError, "DLP_MEDIA_IMAGES must be 'allow' or 'block'") as err:
                    load_policy(p1)
                self.assertNotIn("private-invalid", str(err.exception))
        # Ensure manager projection validates optional media_images and block_terms_count cleanly.
        raw_policy = {
            "deny_terms_count": 0, "block_terms_count": 2, "internal_domains_count": 0, "allow_terms_count": 0,
            "media_images": "block", "mask_local_usernames": True, "mask_private_ips": True, "prose_ner_enabled": False,
        }
        out: dict[str, Any] = {"policy": dict(raw_policy)}
        stack_dlp_stats._project_policy_and_encoded({"policy": raw_policy}, out)
        self.assertEqual(out["policy"]["media_images"], "block")
        self.assertEqual(out["policy"]["block_terms_count"], 2)
        with self.assertRaises(ValueError):
            stack_dlp_stats._project_policy_and_encoded({"policy": {**raw_policy, "media_images": "invalid"}}, {"policy": dict(raw_policy)})

    def test_policy_aggregates_multiple_safe_errors_and_bounds_count(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "multi.toml"
            path.write_text(
                'canary_unknown = true\n'
                'mask_private_ips = "canary-val"\n'
                'internal_domains = ["*.canary-val"]\n'
                '[prose_ner]\n'
                'canary_nested = 1\n'
                'threshold = 2.5\n'
                'enabled = "canary-val"\n',
                encoding="utf-8",
            )
            with self.assertRaises(PolicyError) as exc_info:
                load_policy(path)
            exc = exc_info.exception
            message = str(exc)
            self.assertGreaterEqual(len(exc.errors), 6)
            for snippet in (
                "Unknown policy key",
                "mask_private_ips must be a boolean",
                "internal_domains entries must be literal DNS suffixes",
                "prose_ner contains an unknown key",
                "prose_ner.threshold must be a number",
                "prose_ner.enabled must be a boolean",
            ):
                self.assertIn(snippet, message)
            self.assertNotIn("canary", message)

            many_lines = ["[deny_terms]"] + [f"private_cat_{idx} = 42" for idx in range(MAX_POLICY_ERRORS + 4)]
            path.write_text("\n".join(many_lines) + "\n", encoding="utf-8")
            with self.assertRaises(PolicyError) as bounded_info:
                load_policy(path)
            self.assertEqual(len(bounded_info.exception.errors), MAX_POLICY_ERRORS)
            self.assertIn(f"additional validation errors omitted (limit {MAX_POLICY_ERRORS})", str(bounded_info.exception))
            self.assertNotIn("private_cat", str(bounded_info.exception))

    def test_detector_provenance_identity_execution_and_reports(self) -> None:
        from agent_dlp.stack.telemetry_diff import diff_dlp as _diff_dlp

        digest = detector_set_digest()
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, detector_set_digest())

        base_scanner = Scanner(Policy())
        custom_policy = Policy(deny_terms=(("PROJECT", "PrivateCodename"),), internal_domains=("corp.internal",))
        custom_scanner = Scanner(custom_policy)
        self.assertNotEqual(base_scanner.policy.fingerprint(), custom_policy.fingerprint())
        self.assertEqual(base_scanner.detector_provenance().digest, custom_scanner.detector_provenance().digest)

        idle = custom_scanner.detector_provenance()
        self.assertEqual(idle.version, DETECTOR_SET_VERSION)
        self.assertEqual(idle.digest_prefix, digest[:12])
        self.assertEqual(idle.enabled_layers, ("secrets", "pii", "policy"))
        self.assertEqual(idle.executed_layers, ())
        self.assertEqual(idle.evaluation_status, "complete")

        report = scan_text_input(custom_scanner, "Contact PrivateCodename")
        serialized = report.to_dict()
        self.assertEqual(serialized["detector"]["executed_layers"], ["secrets", "pii", "policy"])
        self.assertEqual(serialized["detector"]["digest"], digest)
        self.assertNotIn("PrivateCodename", json.dumps(serialized))
        self.assertNotIn("detector", local_dlp.error_report("invalid_utf8", "bad").to_dict())

        custom_scanner.reset_metrics()
        self.assertEqual(custom_scanner.detector_provenance().executed_layers, ())
        disabled = detector_provenance(disabled=True)
        self.assertEqual((disabled.enabled_layers, disabled.executed_layers, disabled.evaluation_status), ((), (), "disabled"))

        with tempfile.TemporaryDirectory() as folder, patch.object(stack_stats, "headroom_live_stats", return_value=None):
            root = Path(folder)
            stats = DLPStats(root / "dlp-stats.json")
            stats.reset(policy=custom_policy, scanner=custom_scanner)
            stats._flush_pending()
            cfg = replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=root)
            live = stack_stats.stats_report(config=cfg)
            self.assertEqual(live["detector"]["digest_prefix"], digest[:12])
            self.assertEqual(live["detector"]["detector_digest"], serialized["detector"]["detector_digest"])
            self.assertNotIn(custom_policy.fingerprint()[:12], json.dumps(live))
            self.assertEqual(live["detector"]["executed_layers"], [])
            self.assertEqual(live["dlp"]["detector"], live["detector"])
            diff = _diff_dlp(None, live["dlp"])
            assert diff is not None
            self.assertEqual(diff["detector"], live["detector"])

            comp_cfg = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY, state_dir=root)
            comp = stack_stats.stats_report(config=comp_cfg)
            self.assertIsNone(comp["dlp"])
            self.assertEqual(comp["detector"]["evaluation_status"], "disabled")
            self.assertEqual(comp["detector"]["enabled_layers"], [])

            bad_payload = json.loads((root / "dlp-stats.json").read_text(encoding="utf-8"))
            bad_payload["detector"]["enabled_layers"] = ["unknown_layer"]
            (root / "dlp-stats.json").write_text(json.dumps(bad_payload), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "unreadable or corrupt"):
                stack_dlp_stats.read_dlp_report(root / "dlp-stats.json", 4)

    def test_explicit_incomplete_and_failed_evaluation_semantics(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import evaluate_event
        from agent_dlp.hooks.types import DecisionKind, EventKind, HookMode, NormalizedEvent, ReasonCode

        scanner = Scanner(Policy())
        text = "Contact sample@fixture.invalid with key AKIA" + "Z" * 16

        def raise_incomplete(_text: str, _policy: Policy) -> list[Span]:
            raise IncompleteEvaluation("budget exhausted", status="incomplete")

        def raise_failed(_text: str, _deny: Any, _dom: Any) -> list[Span]:
            raise RuntimeError("boom")

        with patch.object(engine_module, "scan_pii", side_effect=raise_incomplete):
            ev = scanner.evaluate_text(text)
            self.assertFalse(ev.is_complete)
            self.assertEqual(ev.status, "incomplete")
            self.assertEqual(ev.executed_layers, ("secrets", "policy"))
            self.assertEqual(ev.incomplete_layers, ("pii",))
            self.assertEqual([span.kind for span in ev.spans], ["SECRET"])
            with self.assertRaises(IncompleteEvaluation) as info:
                scanner.detect_text(text)
            self.assertEqual(info.exception.status, "incomplete")
            self.assertEqual(info.exception.incomplete_layers, ("pii",))

            # Incomplete evaluation must never populate sanitize_cache.
            with self.assertRaises(IncompleteEvaluation):
                scanner.sanitize({"text": "clean text"}, commit=False)
            self.assertEqual(scanner.cache_metrics().entries, 0)

            local_rep = scan_text_input(scanner, text)
            self.assertEqual((local_rep.status, local_rep.decision), ("error", "indeterminate"))
            self.assertEqual(local_rep.errors[0].code, "incomplete_evaluation")
            assert local_rep.detector is not None
            self.assertEqual(local_rep.detector.evaluation_status, "incomplete")
            self.assertEqual(local_rep.detector.incomplete_layers, ("pii",))
            self.assertEqual(local_rep.to_dict()["detector"]["incomplete_layers"], ["pii"])
            self.assertNotIn("sample@fixture.invalid", json.dumps(local_rep.to_dict()))
            self.assertIsNone(sanitize_text_input(scanner, text).output)

            adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
            assert adapter is not None
            hook_event = NormalizedEvent("claude-code", EventKind.USER_PROMPT_SUBMIT, "UserPromptSubmit", texts=(text,))
            hook_res = evaluate_event(scanner, adapter, hook_event, mode=HookMode.ENFORCE)
            self.assertEqual((hook_res.status, hook_res.decision, hook_res.enforced_action), ("error", DecisionKind.INDETERMINATE, "deny"))
            self.assertEqual(hook_res.reason_code, ReasonCode.SCANNER_ERROR)

            with tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / "sample.txt"
                src.write_text(text, encoding="utf-8")
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(agent_dlp.main(["scan", "--json", str(src)]), 2)
                parsed = json.loads(out.getvalue())
                self.assertEqual(parsed["errors"][0]["code"], "incomplete_evaluation")
                self.assertEqual(parsed["detector"]["evaluation_status"], "incomplete")
                out2, err2 = StringIO(), StringIO()
                with redirect_stdout(out2), redirect_stderr(err2):
                    self.assertEqual(agent_dlp.main(["sanitize", str(src)]), 2)
                self.assertEqual(out2.getvalue(), "")
                self.assertIn("did not complete", err2.getvalue())

        # Subsequent call after transient incomplete failure scans fresh and caches normally.
        sanitized, mapping = scanner.sanitize({"text": "clean text"}, commit=False)
        self.assertEqual((sanitized, mapping), ({"text": "clean text"}, {}))
        self.assertEqual(scanner.cache_metrics().entries, 1)

        # Failed layer takes precedence over incomplete layer.
        with (
            patch.object(engine_module, "scan_pii", side_effect=raise_incomplete),
            patch.object(engine_module, "scan_policy", side_effect=raise_failed),
        ):
            ev_failed = scanner.evaluate_text(text)
            self.assertEqual(ev_failed.status, "failed")
            self.assertEqual(ev_failed.incomplete_layers, ("pii", "policy"))
            rep_failed = scan_text_input(scanner, text)
            self.assertEqual(rep_failed.errors[0].code, "internal_error")
            assert rep_failed.detector is not None
            self.assertEqual(rep_failed.detector.evaluation_status, "failed")

        # Findings truncation stays orthogonal to evaluation completeness.
        with patch.object(local_dlp, "MAX_REPORTED_FINDINGS", 1):
            trunc_rep = scan_text_input(scanner, "a@fixture.invalid b@fixture.invalid")
            self.assertTrue(trunc_rep.summary.truncated)
            self.assertEqual(trunc_rep.summary.findings, 2)
            assert trunc_rep.detector is not None
            self.assertEqual(trunc_rep.detector.evaluation_status, "complete")

        # Stack stats projection validates optional incomplete_layers.
        projected = stack_dlp_stats.project_detector(detector_provenance(incomplete_layers=("pii",)).to_dict())
        self.assertEqual(projected["incomplete_layers"], ["pii"])
        with self.assertRaises(ValueError):
            stack_dlp_stats.project_detector({**detector_provenance().to_dict(), "incomplete_layers": ["bogus"]})

    def test_proxy_incomplete_and_failed_evaluation_fail_closed(self) -> None:
        async def scenario(exc: IncompleteEvaluation, expected_reason: str, expected_body: bytes) -> None:
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                events_path = root / "dlp-events.jsonl"
                addon = DLP(root / "dlp-stats.json")
                addon.stats = DLPStats(root / "dlp-stats.json", event_log=events_path)
                addon.scanner = Scanner(Policy())
                flow = FakeFlow(request=FakeRequest(content=json.dumps({"input": "hello"}).encode("utf-8")))
                with patch.object(engine_module, "scan_pii", side_effect=exc):
                    await addon.request(cast(HTTPFlow, flow))
                addon.stats._flush_pending()
                assert flow.response is not None
                self.assertEqual(flow.response.status_code, 422)
                self.assertEqual(flow.response.raw_content, expected_body)
                self.assertEqual(addon.stats.data["blocked"], 1)
                self.assertEqual(addon.stats.data["blocked_by_status"]["422"], 1)
                self.assertEqual(addon.stats.data["requests"], 0)
                self.assertEqual(addon.scanner.cache_metrics().entries, 0)
                logged = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line]
                self.assertEqual(logged[-1]["reason"], expected_reason)

        asyncio.run(scenario(
            IncompleteEvaluation("budget", status="incomplete"),
            "incomplete_evaluation",
            b"DLP evaluation did not complete",
        ))
        asyncio.run(scenario(
            IncompleteEvaluation("boom", status="failed"),
            "sanitize_error",
            b"DLP could not sanitize the request",
        ))


class RegressionGateTests(unittest.TestCase):
    def test_deterministic_smoke(self) -> None:
        self.assertEqual(run_smoke(), {"benchmark": {"status": "PASS", "failed_phases": []}, "stability": "PASS"})

    def test_timing_classification_and_incompatible_manifest(self) -> None:
        report = benchmark_runner.run_benchmarks(benchmark_runner.BenchmarkConfig(samples=1, warmup=1))
        trial_ids = iter(range(100))

        def trial(value: float) -> dict[str, Any]:
            return {**report, "timestamp_utc": f"fixture-{next(trial_ids)}", "results": [
                {**item, "phases": {phase: {**stats, "samples": 30, "ok": 30, "p95_ms": value}
                                    for phase, stats in item["phases"].items()}}
                for item in report["results"]
            ]}

        before = [trial(value) for value in (9.9, 10.0, 10.1)]
        for values, expected in (((10, 10, 10), "PASS"), ((11.5, 12, 13), "FAIL"), ((10, 11, 12), "INCONCLUSIVE")):
            with self.subTest(expected=expected):
                self.assertEqual(assess_timing(before, [trial(value) for value in values], controlled=True)["status"], expected)
        self.assertEqual(assess_timing([], before, controlled=True)["status"], "NOT_RUN")
        self.assertEqual(assess_timing(before, before, controlled=False)["status"], "INCONCLUSIVE")
        incompatible = {**report, "manifest": {}}
        self.assertEqual(smoke_result(incompatible)["status"], "INCONCLUSIVE")
        self.assertEqual(assess_timing(before, [incompatible] * 3, controlled=True)["status"], "INCONCLUSIVE")
        self.assertEqual(smoke_result({**report, "results": []})["status"], "FAIL")

    def test_span_resolver_matches_reference(self) -> None:
        text = "allow exact secret " * 20
        allow = frozenset({"allow"})
        for offset in range(24):
            starts = [(i * 37 + offset * 13) % len(text) for i in range(96)]
            prios = (PRIO_PROSE, PRIO_PII, PRIO_POLICY, PRIO_SECRET)
            spans = [Span(start, min(len(text), start + (i + offset) % 12), f"K{i}", prios[i % 4], i % 4)
                     for i, start in enumerate(starts)]
            spans.extend((
                Span(0, 5, "ALLOW_PROSE", PRIO_PROSE),
                Span(0, 5, "ALLOW_POLICY", PRIO_POLICY),
                Span(0, 5, "SECRET", PRIO_SECRET),
            ))
            spans.extend(spans[:3])
            resolved = resolve_spans(text, spans, allow)
            self.assertEqual(resolved, self._reference(text, spans, allow))
            self.assertEqual(resolve_spans(text, list(reversed(spans)), allow), resolved)
            self._assert_round_trip(text, resolved)

    def _assert_round_trip(self, text: str, resolved: list[Span]) -> None:
        mapping: dict[str, str] = {}

        def mask(kind: str, original: str) -> str:
            token = f"[REDACTED_{kind}_{len(mapping)}]"
            mapping[token] = original
            return token

        self.assertEqual(restore_json(apply_spans(text, resolved, mask), mapping), text)

    def _reference(self, text: str, spans: list[Span], allow: frozenset[str]) -> list[Span]:
        candidates = [span for span in spans if span.end > span.start
                      and (span.priority > PRIO_PROSE or not is_allowed(text[span.start:span.end], allow))]
        owners: list[Span | None] = [None] * len(text)
        for span in sorted(candidates, key=lambda s: (-s.priority, -s.score, s.start - s.end, s.start, s.kind)):
            if span.priority <= PRIO_PROSE and any(owners[span.start:span.end]):
                continue
            for index in range(span.start, span.end):
                owners[index] = owners[index] or span
        return self._owner_spans(owners)

    def _owner_spans(self, owners: list[Span | None]) -> list[Span]:
        result: list[Span] = []
        start = 0
        for owner, group in groupby(owners):
            end = start + len(list(group))
            if owner:
                result.append(replace(owner, start=start, end=end))
            start = end
        return result


class BenchmarkHarnessTests(unittest.TestCase):
    def test_controlled_stage_budgets_and_incompatible_trials(self) -> None:
        from copy import deepcopy
        from benchmarks.qualification_compare import compare

        report: dict[str, Any] = {
            "schema_version": 1, "suite": "stages", "platform": "test", "python": "3.12",
            "logical_cpus": 4, "machine": "local", "commit": "abc",
            "rows": [
                {"workload": "clean/64KiB", "metric": name, "ok": 100, "samples": 100,
                 "peak_alloc_kib": 1024, "p95_ms": 10}
                for name in ("fresh_request", "json_parse", "secrets", "pii", "policy", "overlap",
                             "cached_sanitize", "serialize", "restore")
            ],
        }
        baseline = [deepcopy(report) for _ in range(3)]
        candidate = deepcopy(baseline)
        self.assertEqual(compare(baseline, candidate)["status"], "PASS")
        candidate[0]["rows"][0]["p95_ms"] = 12
        self.assertEqual(compare(baseline, candidate)["status"], "INCONCLUSIVE")
        for trial in candidate:
            trial["rows"][0]["p95_ms"] = 12
        self.assertEqual(compare(baseline, candidate)["status"], "FAIL")
        for trial in candidate:
            trial["rows"][0]["p95_ms"] = 10
            trial["rows"][2]["peak_alloc_kib"] = 1200
        self.assertEqual(compare(baseline, candidate)["status"], "FAIL")
        candidate[0]["rows"].pop()
        with self.assertRaises(ValueError):
            compare(baseline, candidate)
        with self.assertRaises(ValueError):
            compare(baseline, baseline[:2])
        candidate[0]["machine"] = "other"
        with self.assertRaises(ValueError):
            compare(baseline, candidate)

    def test_scope_profile_checks_live_and_deleted_scopes(self) -> None:
        from benchmarks.scope_profile import measure

        for churn in (False, True):
            for count in (1, 16):
                sweep, delay = asyncio.run(measure(count, 3, churn=churn))
                self.assertEqual((sweep["metric"], delay["metric"]), ("sweep", "callback_delay"))
                self.assertEqual(sweep["ok"], 3)
                self.assertGreaterEqual(delay["p50_ms"], sweep["p50_ms"])
                self.assertFalse(delay["tail_percentiles_reliable"])
        with self.assertRaises(ValueError):
            asyncio.run(measure(0, 3, churn=False))

    def test_queue_profile_burst_and_overload(self) -> None:
        from benchmarks.queue_profile import measure

        rows = asyncio.run(measure("mixed", 1, 25, 1))
        self.assertEqual(len(rows), 12)
        self.assertEqual({row["metric"] for row in rows}, {
            "admission", "dispatch", "worker_wall", "worker_cpu", "completion", "total",
        })
        self.assertTrue(all(row["ok"] == 24 and row["rejected"] == 1 for row in rows))
        self.assertTrue(all(0 <= row["p50_ms"] <= row["p95_ms"] <= row["p99_ms"] for row in rows))
        self.assertTrue(all(row["max_ms"] > 0 for row in rows if row["metric"] == "admission"))
        with self.assertRaises(ValueError):
            asyncio.run(measure("mixed", 1, 0, 1))

    def test_qualification_stage_matrix_and_safe_artifacts(self) -> None:
        from benchmarks.qualification import KINDS, fixture, save, stages

        for kind in KINDS:
            case = fixture(kind, 4)
            self.assertEqual(len(case.body), 4096)
            self.assertNotEqual(case.body, fixture(kind, 4, 1).body)
            rows = [{"workload": kind, **row} for row in stages(case, 2)]
            self.assertEqual({row["metric"] for row in rows}, {
                "json_parse", "secrets", "pii", "policy", "overlap", "cached_sanitize",
                "serialize", "restore", "fresh_request",
            })
            self.assertTrue(all(row["ok"] == 2 and row["peak_alloc_kib"] >= 0 for row in rows))
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                save(root, "stages", rows)
                self.assertEqual(json.loads((root / "stages.json").read_bytes())["rows"], rows)
                for path in root.iterdir():
                    report = path.read_text(encoding="utf-8")
                    self.assertNotIn("compute_checksum", report)
                    self.assertFalse(any(value in report for value in case.expected))
        with self.assertRaises(ValueError):
            fixture("clean", 8193)
        with self.assertRaisesRegex(ValueError, "detections"):
            fixture("mixed", 4).verify(b"{}", {})
        with self.assertRaisesRegex(ValueError, "round trip"):
            fixture("clean", 4).verify(b"{}", {})

    def test_corpus_is_deterministic_and_manifest_verified(self) -> None:
        first = build_corpus(seed=42)
        second = build_corpus(seed=42)
        other = build_corpus(seed=99)
        self.assertEqual([w.digest for w in first], [w.digest for w in second])
        m1 = corpus_manifest(first, seed=42)
        m2 = corpus_manifest(second, seed=42)
        m3 = corpus_manifest(other, seed=99)
        self.assertEqual(m1["manifest_digest"], m2["manifest_digest"])
        self.assertNotEqual(m1["manifest_digest"], m3["manifest_digest"])
        self.assertEqual(
            [w.name for w in first],
            [
                "small_coding",
                "multi_file_context",
                "large_logs",
                "repeated_turns",
                "tool_call_json",
                "sse_stream",
                "concurrent_sessions",
            ],
        )

    def test_runner_records_cold_warm_cached_and_excludes_sensitive_values(self) -> None:
        workloads = build_corpus(seed=7)
        with tempfile.TemporaryDirectory() as folder:
            out_dir = Path(folder)
            buf = StringIO()
            with redirect_stdout(buf):
                rc = benchmark_runner.main([
                    "--suite", "all", "--seed", "7", "--samples", "2", "--warmup", "1",
                    "--output-dir", str(out_dir),
                ])
            self.assertEqual(rc, 0)
            json_text = (out_dir / "benchmark-results.json").read_text(encoding="utf-8")
            md_text = (out_dir / "benchmark-summary.md").read_text(encoding="utf-8")
            report = json.loads(json_text)
            self.assertEqual(report["schema_version"], benchmark_runner.SCHEMA_VERSION)
            self.assertIn("harness_overhead_p50_ms", report)
            by_name = {item["name"]: item for item in report["results"]}
            self.assertEqual(set(by_name["small_coding"]["phases"]), {"cold", "warm", "cached"})
            self.assertEqual(set(by_name["sse_stream"]["phases"]), {"warm"})
            self.assertGreaterEqual(by_name["small_coding"]["phases"]["warm"]["redactions_last"], 2)
            for workload in workloads:
                for value in workload.synthetic_values:
                    self.assertNotIn(value, json_text)
                    self.assertNotIn(value, md_text)

    def test_measure_sample_records_errors_and_timeouts(self) -> None:
        err = benchmark_runner.measure_sample(lambda: (_ for _ in ()).throw(RuntimeError("boom")), 1.0)
        self.assertEqual(err.outcome, "error")
        self.assertEqual(err.error_type, "RuntimeError")

        def slow() -> int:
            time.sleep(0.015)
            return 1

        timeout_res = benchmark_runner.measure_sample(slow, 0.001)
        self.assertEqual(timeout_res.outcome, "timeout")
        self.assertEqual(timeout_res.error_type, "TimeoutExceeded")

    def test_compare_reports_flags_incompatible_manifests_and_computes_deltas(self) -> None:
        base_cfg = benchmark_runner.BenchmarkConfig(suite="sse", seed=11, samples=2, warmup=0)
        base = benchmark_runner.run_benchmarks(base_cfg)
        same = benchmark_runner.run_benchmarks(base_cfg)
        comp_ok = benchmark_runner.compare_reports(base, same)
        self.assertTrue(comp_ok["compatible"])
        self.assertEqual(len(comp_ok["deltas"]), 1)

        with tempfile.TemporaryDirectory() as folder:
            base_file = Path(folder) / "base.json"
            base_file.write_text(json.dumps(base), encoding="utf-8")
            buf = StringIO()
            with redirect_stdout(buf):
                rc = benchmark_runner.main([
                    "--suite", "sse", "--seed", "12", "--samples", "1", "--warmup", "0",
                    "--compare", str(base_file),
                ])
            self.assertEqual(rc, 2)
            self.assertIn("Incompatible comparison", buf.getvalue())


class CodingFidelityTests(unittest.TestCase):
    def test_history_schema_detects_swapped_credentials_after_log_compression(self) -> None:
        task = next(item for item in TASKS if item.name == "history_schema")
        body = task.request_body()
        body["input"] = [body["input"][0], body["input"][-1]]
        for swap in (False, True):
            if swap:
                message = body["input"][0]
                settings = json.loads(message["content"].removeprefix("settings="))
                settings["primary"], settings["backup"] = settings["backup"], settings["primary"]
                message["content"] = "settings=" + json.dumps(settings)
            _, raw = respond("/v1/responses", body)
            facts = json.loads(json.loads(raw)["output"][0]["content"][0]["text"])
            self.assertEqual(grade(task, facts), "fact_mismatch" if swap else "pass")

    def test_fixtures_pass_on_direct_loopback(self) -> None:
        with loopback_session(None, responder=respond) as session:
            rows = [run_task(session, task, None) for task in TASKS]
        self.assertIn("history_schema", [row["task"] for row in rows])
        self.assertEqual([row["outcome"] for row in rows], ["pass"] * len(TASKS))

    def test_grader_rejects_unexpected_edits_and_tool_arguments(self) -> None:
        self.assertEqual(grade(TASKS[0], {"edits": [{"path": "../outside.py"}]}), "patch_mismatch")
        self.assertEqual(grade(TASKS[-1], {"name": "verify_fixture", "arguments": {}}), "invalid_tool_call")
        with self.assertRaises(ValueError):
            parse_tool(b'data: {"type":"response.output_item.added"}\n\n')

    def test_timeout_and_incomplete_response_count_as_attempts(self) -> None:
        def timeout(_case: object) -> tuple[int, bytes]:
            raise TimeoutError

        with loopback_session(None, responder=respond) as live:
            session = Session(live.provider, timeout, list)
            timed_out = run_task(session, TASKS[0], None)
        self.assertEqual(timed_out["outcome"], "timeout")
        summary = summarize([timed_out, {"task": "structured_edit", "outcome": "incomplete"}])
        self.assertEqual(summary["completion_rate"], 0)
        self.assertEqual(summary["timeout_rate"], 0.5)
        self.assertIsNone(summary["invalid_tool_call_rate"])


class TokenMetricTests(unittest.TestCase):
    def test_estimates_compare_prompt_prefixes_without_generation_settings(self) -> None:
        original = prompt_units({"input": "common prefix end", "max_output_tokens": 32})
        same = prompt_units({"max_output_tokens": 64, "input": "common prefix end"})
        changed = prompt_units({"input": "common prefix changed"})
        self.assertEqual(original, same)
        self.assertEqual(shared_prefix(original, same), len(original))
        self.assertLess(shared_prefix(original, changed) or 0, len(original))
        self.assertIsNone(shared_prefix(None, original))
        self.assertIsNone(reduction(0, 0))
        self.assertEqual(reduction(4, 5), -0.25)

    def test_usage_normalizes_provider_shapes_and_keeps_missing_counts_unknown(self) -> None:
        for path, response, expected in (
            ("/v1/responses", {"usage": {"input_tokens": 12, "output_tokens": 2,
                                         "input_tokens_details": {"cached_tokens": 4, "cache_write_tokens": 0}}},
             Usage(12, 2, 4, 0, 8)),
            ("/v1/chat/completions", {"usage": {"prompt_tokens": 12, "completion_tokens": 2}}, Usage(12, 2)),
            ("/v1/messages", {"usage": {"input_tokens": 5, "output_tokens": 2,
                                        "cache_read_input_tokens": 4, "cache_creation_input_tokens": 3}},
             Usage(12, 2, 4, 3, 5)),
            ("/v1/messages", {"usage": {"input_tokens": 0, "output_tokens": 0}}, Usage(None, 0, None, None, 0)),
            ("/v1beta/models/gemini:generateContent", {"usageMetadata": {"promptTokenCount": 12,
                                                                         "candidatesTokenCount": 2,
                                                                         "cachedContentTokenCount": 0}}, Usage(12, 2, 0)),
            ("/v1/responses", {"usage": {"input_tokens": True, "output_tokens": -1}}, Usage()),
        ):
            with self.subTest(path=path, expected=expected):
                self.assertEqual(read_usage(path, response), expected)


class DetectorAccuracyTests(unittest.TestCase):
    def test_corpus_annotations_and_layer_coverage(self) -> None:
        cases = accuracy.evaluation_corpus()
        self.assertEqual(cases, accuracy.evaluation_corpus())
        self.assertEqual(len({case.name for case in cases}), len(cases))
        categories = {
            span.category for case in cases if case.profile == "default" for span in case.expected
        }
        self.assertEqual(categories, accuracy.DEFAULT_CATEGORIES)
        self.assertGreaterEqual(len({case.format for case in cases if not case.expected}), 8)
        for case in cases:
            with self.subTest(fixture=case.name):
                cursor = 0
                for span in case.expected:
                    self.assertLessEqual(cursor, span.start)
                    self.assertLess(span.start, span.end)
                    self.assertLessEqual(span.end, len(case.text))
                    cursor = span.end
        marked = accuracy.fixture("example", "text", "é ⟦SECRET:abcd⟧!")
        self.assertEqual(marked.text, "é abcd!")
        self.assertEqual(marked.expected, (accuracy.Annotation(2, 6, "SECRET"),))
        with self.assertRaisesRegex(ValueError, "malformed-case"):
            accuracy.fixture("malformed-case", "text", "⟦SECRET:⟧")

    def test_exact_and_overlap_matching_count_each_span_once(self) -> None:
        span = accuracy.Annotation
        expected = (span(0, 4, "A"), span(6, 10, "A"), span(12, 16, "B"))
        predicted = (span(1, 9, "A"), span(10, 12, "A"), span(12, 16, "C"))
        self.assertEqual(
            accuracy.score_spans(expected, predicted, overlap=False),
            {"A": accuracy.Counts(0, 2, 2), "B": accuracy.Counts(0, 0, 1), "C": accuracy.Counts(0, 1, 0)},
        )
        self.assertEqual(
            accuracy.score_spans(expected, predicted, overlap=True),
            {"A": accuracy.Counts(1, 1, 1), "B": accuracy.Counts(0, 0, 1), "C": accuracy.Counts(0, 1, 0)},
        )
        self.assertEqual(accuracy.Counts(2, 1, 2).scores(), {"precision": 2 / 3, "recall": 0.5, "f1": 4 / 7})
        self.assertEqual(accuracy.Counts(0, 0, 1).scores(), {"precision": None, "recall": 0.0, "f1": 0.0})

    def test_round_trip_preservation_and_policy_precedence(self) -> None:
        suites = accuracy.run_accuracy()
        evaluation, regression = suites["evaluation"], suites["regression"]
        for row in regression.fixtures:
            with self.subTest(fixture=row.name):
                self.assertTrue(row.exact_spans)
                self.assertTrue(row.round_trip)
                self.assertEqual(row.changed, not row.clean)
        for profile in evaluation.profiles.values():
            self.assertEqual(profile["round_trip"], {"exact": profile["fixtures"], "total": profile["fixtures"]})
            self.assertEqual(profile["clean"]["modified"], 0)
        strict = evaluation.profiles["default"]["strict"]
        self.assertEqual(set(strict["categories"]), accuracy.DEFAULT_CATEGORIES)
        self.assertEqual(strict["micro"]["tp"], sum(cast("int", row["tp"]) for row in strict["categories"].values()))
        recalls = [float(row["recall"] or 0) for row in strict["categories"].values()]
        self.assertAlmostEqual(strict["macro"]["recall"] or 0, sum(recalls) / len(recalls))
        rows = {row.name: row for row in evaluation.fixtures + regression.fixtures}
        self.assertEqual(len(rows), len(evaluation.fixtures) + len(regression.fixtures))
        self.assertEqual(rows["custom-overlap"].predicted_categories, ("POLICY_CONTACT",))
        self.assertEqual(rows["policy-secret-priority"].predicted_categories, ("SECRET",))
        self.assertFalse(rows["policy-toggle"].changed)
        self.assertTrue(rows["tool-arguments"].round_trip)

    def test_offline_reports_do_not_export_annotated_values(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(StringIO()) as stdout:
            self.assertEqual(accuracy.main(["--output-dir", folder]), 0)
            raw_json = (Path(folder) / "accuracy-results.json").read_text(encoding="utf-8")
            markdown = (Path(folder) / "accuracy-summary.md").read_text(encoding="utf-8")
        reports = raw_json + markdown + stdout.getvalue()
        for case in (*accuracy.evaluation_corpus(), *accuracy._regression_cases()):
            with self.subTest(fixture=case.name):
                for span in case.expected:
                    value = case.text[span.start:span.end]
                    self.assertFalse(value in reports)
                    self.assertFalse(json.dumps(value, ensure_ascii=False)[1:-1] in reports)
        report = json.loads(raw_json)
        self.assertTrue(report["regression_passed"])
        self.assertEqual(report["prose_ner"], "disabled")
        self.assertEqual(report["suites"]["evaluation"]["revision"], accuracy.CORPUS_REVISIONS["evaluation"])
        self.assertNotIn("[REDACTED_", reports)
        self.assertIn("Overlapping spans", markdown)


class DetectorIdentityTests(unittest.TestCase):
    def test_identity_golden_and_order(self) -> None:
        from agent_dlp.dlp.identity import aggregate, detector_identity, inventory

        identity = detector_identity()
        self.assertEqual(detector_set_digest(), "fbf891d8482a580c97531591301349ac1c62ff35df2aa60534b4eeea287fa368")
        with patch("agent_dlp.dlp.normalization.ud.unidata_version", "15.0.0"):
            golden = aggregate(inventory())
        self.assertEqual(golden.detector_digest, "b70c21ef383fa51d9bc1adc8dd1f028c2991f51fc6901d4153b591487b6c92f3")
        self.assertEqual(identity.detector_count, 28)
        swapped = aggregate(inventory()[::-1])
        self.assertEqual(identity.rules_digest, swapped.rules_digest)
        self.assertNotEqual(identity.implementation_digest, swapped.implementation_digest)
        self.assertNotEqual(identity.detector_digest, swapped.detector_digest)
        with patch("agent_dlp.dlp.identity.canonical_digest", side_effect=AssertionError):
            data = detector_provenance().to_dict()
        self.assertEqual(data["schema_version"], 2)
        self.assertEqual(data["detector_digest"], identity.detector_digest)
        self.assertLess(len(json.dumps(identity.to_dict())), 1024)

    def test_encoded_layer_identity_and_limits(self) -> None:
        from agent_dlp.dlp import encoded, identity
        from agent_dlp.detectors import _compare, _export

        original = _export()
        groups = identity.inventory()
        with patch.object(encoded, "MAX_DECODED_BYTES_PER_REQUEST", 123):
            changed = identity.aggregate(groups).to_dict()
        diff = _compare(original, {**original, **changed})
        self.assertTrue(diff["encoded_rules_changed"])
        self.assertTrue(diff["rules_changed"])
        self.assertFalse(diff["implementation_changed"])
        self.assertFalse(diff["rules_modified"])
        with patch.object(identity, "ENCODED_REVISION", identity.ENCODED_REVISION + 1):
            changed = identity.aggregate(groups).to_dict()
        diff = _compare(original, {**original, **changed})
        self.assertTrue(diff["encoded_revision_changed"])
        self.assertTrue(diff["implementation_changed"])
        self.assertFalse(diff["rules_changed"])
        with patch.object(encoded, "MAX_MULTILINE_LINES", 100):
            self.assertNotEqual(identity.aggregate(groups).encoded_rules_digest, original["encoded_rules_digest"])

    def test_encoded_execution_and_projection(self) -> None:
        active = Scanner(Policy(scan_encoded_values=True))
        idle = active.detector_provenance().to_dict()
        default = Scanner(Policy()).detector_provenance().to_dict()
        self.assertEqual(default["detector_digest"], idle["detector_digest"])
        self.assertNotIn("encoded", default["enabled_layers"])
        self.assertIn("encoded", idle["enabled_layers"])
        active.evaluate_text("clean", skip_encoded=True)
        self.assertNotIn("encoded", active.detector_provenance().executed_layers)
        result = active.evaluate_text("clean")
        self.assertIn("encoded", result.executed_layers)
        self.assertEqual(active.detector_provenance().executed_layers, result.executed_layers)
        active.reset_metrics()
        self.assertEqual(active.detector_provenance().executed_layers, ())
        self.assertEqual(stack_dlp_stats.project_detector(idle), idle)
        for key in ("encoded_rules_digest", "encoded_revision"):
            with self.assertRaises(ValueError):
                stack_dlp_stats.project_detector({**idle, key: 0})

    def test_rule_and_shared_dependencies(self) -> None:
        from agent_dlp.dlp import identity, pii, secrets

        spec = pii.detector_spec()
        original = {group.id: group for group in identity.inventory()}
        spec["iban_lengths"]["PL"] += 1
        changed = [g.id for g in pii.DETECTORS if identity.group_identity("pii", g, spec) != original[g.id]]
        self.assertEqual(changed, ["iban"])
        spec = secrets.detector_spec()
        spec["non_secret_literals"].append("synthetic")
        changed = [g.id for g in secrets.DETECTORS if identity.group_identity("secrets", g, spec) != original[g.id]]
        self.assertEqual(changed, ["auth_uri", "strong_assign", "moderate_assign", "code_values", "named_fields", "loose_values", "cli_flags", "pgpass", "netrc"])
        group = secrets.DETECTORS[0]
        updated = identity.group_identity("secrets", replace(group, validator_revision=group.validator_revision + 1), spec)
        self.assertEqual(updated.rules_digest, original[group.id].rules_digest)
        self.assertNotEqual(updated.implementation_digest, original[group.id].implementation_digest)

    def test_dependency_inventory_and_patterns(self) -> None:
        from agent_dlp.dlp import identity, pii, secrets

        for layer in (pii, secrets):
            spec = layer.detector_spec()
            registered = {name for group in layer.DETECTORS for name, _ in group.patterns}
            declared = {name for group in layer.DETECTORS for name in group.constants}
            self.assertEqual(registered | declared, set(spec["patterns"]) | (set(spec) - {"patterns"}))
        spec = pii.detector_spec()
        group = pii.DETECTORS[0]
        before = identity.group_identity("pii", group, spec)
        spec["patterns"]["ipv4"][0] += "fixture"
        after = identity.group_identity("pii", group, spec)
        self.assertNotEqual(before.rules_digest, after.rules_digest)
        self.assertEqual(before.implementation_digest, after.implementation_digest)

    def test_registry_validation_and_revision(self) -> None:
        from agent_dlp.dlp import identity, pii

        group = pii.DETECTORS[0]
        assert group.prefilter is not None
        guard = replace(group.prefilter, revision=2)
        updated = replace(group, prefilter=guard)
        spec = pii.detector_spec()
        old = identity.group_identity("pii", group, spec)
        new = identity.group_identity("pii", updated, spec)
        self.assertEqual(old.rules_digest, new.rules_digest)
        self.assertNotEqual(old.implementation_digest, new.implementation_digest)
        for invalid in (
            group, replace(group, id="bad", categories=()), replace(group, id="bad", validator_revision=0),
            replace(group, id="bad", prefilter=guard),
        ):
            with self.assertRaises(ValueError):
                identity._validate_groups((group, invalid))

    def test_old_reports_and_changed_identity(self) -> None:
        from agent_dlp.dlp.identity import detector_identity
        from agent_dlp.stack.telemetry_diff import detector_changed as _detector_changed

        data = detector_provenance(executed=True).to_dict()
        legacy = {key: value for key, value in data.items() if key not in detector_identity().to_dict()}
        self.assertEqual(stack_dlp_stats.project_detector(legacy), legacy)
        self.assertEqual(stack_dlp_stats.project_detector(data), data)
        self.assertIsNone(_detector_changed(legacy, data))
        self.assertFalse(_detector_changed(legacy, legacy))
        self.assertTrue(_detector_changed(data, {**data, "detector_digest": "0" * 64}))
        for invalid in ({"schema_version": 3}, {"rules_digest": "bad"}, {"models": [{"language": "bad"}]}):
            with self.assertRaises(ValueError):
                stack_dlp_stats.project_detector({**data, **invalid})

    def test_optional_model_metadata_is_local_and_cached(self) -> None:
        from agent_dlp.dlp import prose

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.onnx"
            path.write_bytes(b"synthetic model")
            english = SimpleNamespace(model=SimpleNamespace(model_path=path))
            polish = SimpleNamespace(model=SimpleNamespace(config=SimpleNamespace(_commit_hash="private/path")))
            with (
                patch.object(prose, "_load_english_pipeline", return_value=english),
                patch.object(prose, "_load_polish_pipeline", return_value=polish),
            ):
                config = ProseNerConfig(enabled=True, use_onnx=True, polish_model="private/path")
                scanner = Scanner(Policy(prose_ner=config, scan_encoded_values=True))
                evaluation = scanner.evaluate_text("")
                self.assertEqual(evaluation.executed_layers, scanner.detector_provenance().enabled_layers)
            with patch.object(prose, "_artifact_digest", side_effect=AssertionError):
                data = scanner.detector_provenance().to_dict()
            self.assertEqual(stack_dlp_stats.project_detector(data), data)
            self.assertEqual(data["models"][0]["identity_status"], "hashed")
            self.assertEqual(data["models"][1]["identity_status"], "unverified")
            self.assertNotIn("private/path", json.dumps(data))
            self.assertNotIn(path.name, json.dumps(data))
            self.assertNotIn("models", detector_provenance().to_dict())


class LeakCorpusTests(unittest.TestCase):
    def test_nothing_leaks_except_known_gaps(self) -> None:
        report = leak_corpus.run_leak_corpus()
        self.assertEqual(report.leaks, ())
        self.assertEqual(report.outdated_gaps, ())
        self.assertEqual(report.broken_round_trips, ())
        self.assertEqual(report.false_positives, ())
        self.assertTrue(report.passed)
        self.assertGreater(min(report.checks_by_section.values()), 0)

    def test_corpus_is_deterministic_with_unique_names(self) -> None:
        corpus = leak_corpus.load_corpus()
        self.assertEqual(corpus, leak_corpus.load_corpus())
        names = [case.name for case in (*corpus.text_cases, *(case for case, _ in corpus.argument_cases))]
        self.assertEqual(len(set(names)), len(names))
        for case in corpus.text_cases:
            self.assertTrue(any(fragment in case.text for fragment in case.fragments), case.name)
            self.assertNotIn("{v}", case.text, case.name)

    def test_partly_masked_value_counts_as_a_leak(self) -> None:
        fragments = leak_corpus.fragments_of("Tr0ub4dorZeta9")
        for text, expected in (
            ("password=[REDACTED_SECRET_1]", False),
            ("password=[REDACTED_SECRET_1]orZeta9", True),
            ("password=Tr0ub4[REDACTED_SECRET_1]", True),
        ):
            with self.subTest(text=text):
                self.assertEqual(leak_corpus.leaks({"messages": [{"content": text}]}, fragments), expected)

    def test_new_leaks_and_outdated_gaps_fail_without_exposing_values(self) -> None:
        value = "Tr0ub4dorZeta9"
        fragments = leak_corpus.fragments_of(value)
        corpus = replace(
            leak_corpus.load_corpus(),
            text_cases=(
                leak_corpus.LeakCase("singles/open/text", f"remember {value} please", fragments),
                leak_corpus.LeakCase("singles/closed/text", f"host=db password={value} port=1", fragments),
            ),
            argument_cases=(), replay_values=(), clean=(("masked", f"password={value}"),),
            known_gaps=(leak_corpus.KnownGap(("singles/closed/*@message", "singles/absent/*@*"), "fixture"),),
        )
        report = leak_corpus.run_leak_corpus(corpus)
        self.assertFalse(report.passed)
        self.assertEqual(report.leaks, tuple(f"singles/open/text@{route}" for route in leak_corpus.ROUTES))
        self.assertEqual(report.outdated_gaps, ("singles/closed/*@message", "singles/absent/*@*"))
        self.assertIn("clean/masked@message", report.false_positives)
        output = StringIO()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(leak_corpus, "load_corpus", return_value=corpus),
            redirect_stdout(output),
        ):
            path = Path(directory) / "nested" / "report.json"
            self.assertEqual(leak_corpus.main(["--output", str(path)]), 1)
            self.assertEqual(leak_corpus.main(["--list-gaps"]), 0)
            written = path.read_text(encoding="utf-8")
        self.assertIn("singles/open/text@message", written)
        self.assertNotIn(value, written + output.getvalue())


class DetectorConformanceTests(unittest.TestCase):
    def test_registry_order_and_conformance_coverage(self) -> None:
        from agent_dlp.dlp import pii, secrets

        self.assertEqual(
            [rule.id for rule in secrets.DETECTORS],
            ["pem", "structured", "jwt", "auth_uri", "strong_assign", "moderate_assign", "code_values", "named_fields", "loose_values",
             "cookies", "cli_flags", "pgpass", "netrc"],
        )
        self.assertEqual(
            [rule.id for rule in pii.DETECTORS],
            ["ipv4", "ipv6", "email", "iban", "cc", "pesel", "nip", "us_ssn", "us_ein", "us_aba", "us_npi", "pl_id_card", "phone", "polish_org", "path_user"],
        )
        cases = conformance.load_conformance_cases()
        positives = [case.text for case in cases if case.spans]
        negatives = [case.text for case in cases if case.id.startswith("control.clean_")]
        self.assertTrue(negatives)

        def check(name: str, categories: tuple[str, ...], scan: Callable[[str], list[Span]]) -> None:
            with self.subTest(detector=name):
                self.assertEqual({span.kind for text in positives for span in scan(text)}, set(categories))
                self.assertFalse(any(scan(text) for text in negatives))

        for secret in secrets.DETECTORS:
            check(secret.id, secret.categories, secret.scan)
        for rule in pii.DETECTORS:
            check(rule.id, rule.categories, lambda text, scan=rule.scan: scan(text, Policy()))

    def test_prefilters_skip_impossible_groups_on_clean_code(self) -> None:
        from agent_dlp.dlp import pii, secrets
        from agent_dlp.dlp.registry import candidates, pattern_spec

        text = "def add(a, b): return a + b"
        self.assertEqual(
            [rule.id for rule in candidates(pii.DETECTORS, text)],
            ["ipv6", "email", "polish_org", "path_user"],
        )
        self.assertEqual(
            [rule.id for rule in candidates(secrets.DETECTORS, text)],
            ["pem", "structured", "jwt", "auth_uri"],
        )
        with self.assertRaisesRegex(ValueError, "duplicate detector pattern"):
            pattern_spec((pii.DETECTORS[0], pii.DETECTORS[0]))

    def test_card_prefilter_preserves_individually_separated_digits(self) -> None:
        from agent_dlp.dlp.pii import scan_pii

        for separator in (" ", "-"):
            text = separator.join("42" * 8)
            self.assertEqual(scan_pii(text, Policy()), [Span(0, len(text), "CREDIT_CARD", PRIO_PII, 1.0)])

    def test_prefilter_equivalence(self) -> None:
        from agent_dlp.dlp import pii, secrets

        cases = (*conformance.load_conformance_cases(), *accuracy.evaluation_corpus(), *accuracy._regression_cases())
        texts = [case.text for case in cases]
        texts.extend([" ".join("42" * 8), "-".join("42" * 8), "1.1.1.1", "a" * 200_000, "a1 " * 4096])
        unicode_phone = "phone: \u0661\u0662\u0663 \u0664\u0665\u0666 \u0667\u0668\u0669"
        self.assertTrue(pii.scan_pii(unicode_phone, Policy()))
        texts.append(unicode_phone)
        keys = (
            "password", "passwd", "haslo", "has\u0142o", "x-api-key", "apikey", "api_key", "api-key",
            "client_secret", "aws_secret_access_key", "private_key", "secret", "access_token",
            "auth_token", "refresh_token", "api_token", "klucz",
        )
        # Keep the long s intact. Uppercasing it would only test ASCII matching.
        assignment_keys = [key.upper() for key in keys] + ["pa\u017fsword"]
        texts.extend(f'{key} = "Fixture-89AbCd72"' for key in assignment_keys)
        for policy in (Policy(), Policy(mask_private_ips=False, mask_local_usernames=False)):
            for index, text in enumerate(texts):
                with self.subTest(index=index, private=policy.mask_private_ips):
                    expected = [span for secret in secrets.DETECTORS for span in secret.scan(text)]
                    expected.extend(span for rule in pii.DETECTORS for span in rule.scan(text, policy))
                    actual = scan_secrets(text) + pii.scan_pii(text, policy)
                    self.assertEqual(actual, expected)
                    self.assertEqual(
                        resolve_spans(text, actual, policy.allow_terms),
                        resolve_spans(text, expected, policy.allow_terms),
                    )

    def test_corpus_passes_all_surfaces_and_covers_default_categories(self) -> None:
        cases = conformance.load_conformance_cases()
        self.assertGreaterEqual(len(cases), 60)
        covered_default = {
            span.category for case in cases if case.profile == "default" for span in case.spans
        }
        self.assertEqual(covered_default, accuracy.DEFAULT_CATEGORIES)
        report = conformance.run_conformance(cases=cases)
        self.assertEqual(report.cases_failed, 0, report.to_dict()["failures"])
        self.assertEqual(report.cases_passed, len(cases))
        self.assertEqual(report.detector["digest"], detector_set_digest())
        self.assertEqual(report.detector["evaluation_status"], "complete")

    def test_conformance_failure_report_omits_raw_values_and_cli_exit_codes(self) -> None:
        canary = "canary-conformance-secret@fixture.invalid"
        mismatched = conformance.ConformanceCase(
            id="synthetic.mismatch",
            text=f"Mail {canary}",
            profile="default",
            field="text",
            surfaces=conformance.ALL_SURFACES,
            decision="allow",
            categories=(),
            spans=(),
            sanitized_template="Mail untouched",
        )
        report = conformance.run_conformance(cases=(mismatched,))
        self.assertEqual(report.cases_failed, 1)
        self.assertEqual({item.surface for item in report.failures}, set(conformance.ALL_SURFACES))
        serialized = json.dumps(report.to_dict())
        self.assertNotIn(canary, serialized)
        self.assertNotIn("Mail ", serialized)

        with tempfile.TemporaryDirectory() as folder:
            out_path = Path(folder) / "conformance.json"
            stdout = StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(conformance.main(["--output", str(out_path)]), 0)
            self.assertIn("Conformance PASS:", stdout.getvalue())
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["cases_failed"], 0)

            bad_dir = Path(folder) / "bad_corpus"
            bad_dir.mkdir()
            (bad_dir / "fail.jsonl").write_text(
                json.dumps({
                    "id": "bad.expect",
                    "input": f"Mail {canary}",
                    "expect": {"decision": "allow", "categories": [], "spans": []},
                }) + "\n",
                encoding="utf-8",
            )
            fail_out = StringIO()
            with redirect_stdout(fail_out):
                self.assertEqual(conformance.main(["--corpus-dir", str(bad_dir)]), 1)
            self.assertIn("Conformance FAIL:", fail_out.getvalue())
            self.assertNotIn(canary, fail_out.getvalue())

    def test_conformance_loader_rejects_malformed_cases(self) -> None:
        bad_payloads = [
            "[]",
            json.dumps({"id": "", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "profile": "missing", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "field": "", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "include_literals": "yes", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "input_parts": ["x"], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": 123, "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input_parts": [], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input_parts": [{"repeat": ["x", -1]}], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "surfaces": ["unknown"], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "surfaces": ["scanner", "scanner"], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "expect": "bad"}),
            json.dumps({"id": "a", "input": "x", "expect": {"decision": "deny", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "expect": {"decision": "allow", "categories": ["B", "A"], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "expect": {"decision": "allow", "categories": ["A"], "spans": []}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "redact", "categories": ["A"], "spans": [{"start": 0, "end": 5, "category": "A"}]}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "redact", "categories": ["A"], "spans": ["bad"]}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "redact", "categories": ["A"], "spans": [{"start": "0", "end": 1, "category": "A"}]}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "allow", "categories": [], "spans": [], "sanitized_template": 5}}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            empty_dir = Path(folder) / "empty"
            empty_dir.mkdir()
            with self.assertRaises(ValueError):
                conformance.load_conformance_cases(empty_dir)

            for index, raw in enumerate(bad_payloads):
                case_dir = Path(folder) / f"bad_{index}"
                case_dir.mkdir()
                (case_dir / "cases.jsonl").write_text(raw + "\n", encoding="utf-8")
                with self.subTest(index=index), self.assertRaises(ValueError):
                    conformance.load_conformance_cases(case_dir)

            dup_dir = Path(folder) / "dup"
            dup_dir.mkdir()
            line = json.dumps({"id": "same", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}})
            (dup_dir / "cases.jsonl").write_text(f"{line}\n\n{line}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate case id"):
                conformance.load_conformance_cases(dup_dir)


class QualityGateTests(unittest.TestCase):
    def test_repo_hygiene_fails_closed_on_inventory_errors_and_forbidden_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Exported source archive (no .git) passes with explicit unavailable-inventory note.
            (root / ".gitignore").write_text("\n".join(quality_gate.REQUIRED_GITIGNORE) + "\n", encoding="utf-8")
            with redirect_stdout(archive_out := StringIO()):
                self.assertTrue(quality_gate.check_repo_hygiene(root))
            self.assertIn("unavailable outside a Git checkout", archive_out.getvalue())

            # Regular .git directory and linked worktree (.git file) must both be treated as checkouts.
            for setup_git in (lambda p: (p / ".git").mkdir(exist_ok=True), lambda p: ((p / ".git").rmdir(), (p / ".git").write_text("gitdir: ../real\n", encoding="utf-8"))):
                setup_git(root)
                with (
                    patch.object(quality_gate.shutil, "which", return_value="git"),
                    patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0, stdout="README.md\0dlp/engine.py\0")),
                    redirect_stdout(clean_out := StringIO()),
                ):
                    self.assertTrue(quality_gate.check_repo_hygiene(root))
                self.assertIn("2 tracked files checked", clean_out.getvalue())

                for forbidden in ("dlp-policy.toml", "sub/secret.key", "ca-bundle.pem"):
                    with (
                        patch.object(quality_gate.shutil, "which", return_value="git"),
                        patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0, stdout=f"README.md\0{forbidden}\0")),
                        redirect_stdout(bad_out := StringIO()),
                    ):
                        self.assertFalse(quality_gate.check_repo_hygiene(root))
                    self.assertIn(f"FORBIDDEN tracked file: {forbidden}", bad_out.getvalue())

                with (
                    patch.object(quality_gate.shutil, "which", return_value=None),
                    redirect_stderr(no_git_err := StringIO()),
                ):
                    self.assertFalse(quality_gate.check_repo_hygiene(root))
                self.assertIn("Git executable not found", no_git_err.getvalue())

                with (
                    patch.object(quality_gate.shutil, "which", return_value="git"),
                    patch.object(quality_gate, "run", return_value=None),
                    redirect_stderr(launch_err := StringIO()),
                ):
                    self.assertFalse(quality_gate.check_repo_hygiene(root))
                self.assertIn("Could not launch git", launch_err.getvalue())

                with (
                    patch.object(quality_gate.shutil, "which", return_value="git"),
                    patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=128, stdout="")),
                    redirect_stderr(fail_err := StringIO()),
                ):
                    self.assertFalse(quality_gate.check_repo_hygiene(root))
                self.assertIn("git ls-files failed (exit 128)", fail_err.getvalue())

        # A hygiene failure must cause quality_gate.main() to exit non-zero.
        with (
            patch.object(quality_gate, "_resolve_tools", return_value=({"unref": "u", "ruff": "r", "pyright": "p", "shellcheck": "s"}, Mock(), Mock())),
            patch.object(quality_gate, "discover_files", return_value=["stack.py"]),
            patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0)),
            patch.object(quality_gate, "_run_ruff", return_value=True),
            patch.object(quality_gate, "check_complexity", return_value=True),
            patch.object(quality_gate, "_run_pyright", return_value=True),
            patch.object(quality_gate, "_run_shellcheck", return_value=True),
            patch.object(quality_gate, "_run_branch_coverage", return_value=True),
            patch.object(quality_gate, "check_import_boundaries", return_value=True),
            patch.object(quality_gate, "check_doc_links", return_value=True),
            patch.object(quality_gate, "check_exception_register", return_value=True),
            patch.object(quality_gate, "check_repo_hygiene", return_value=False),
            patch.object(sys, "argv", ["quality_gate.py"]),
            redirect_stdout(StringIO()),
        ):
            self.assertEqual(quality_gate.main(), 1)

    def test_branch_coverage_gate_uses_exact_branch_counts_not_statement_blend(self) -> None:
        # High statement coverage (99%) must not mask below-target branch coverage (79/100 < 80%).
        high_stmt_low_branch = {"totals": {"percent_covered": 95.0, "covered_lines": 99, "num_statements": 100, "covered_branches": 79, "num_branches": 100}}
        res_fail = quality_gate._evaluate_branch_totals("All configured sources", high_stmt_low_branch, 80)
        assert res_fail is not None
        self.assertFalse(res_fail.passed)

        # Just below threshold that rounds up on display (654/818 = 79.95% < 80%, 799/1000 = 79.90% < 80%) must FAIL.
        for covered, total, target in ((654, 818, 80), (799, 1000, 80), (849, 1000, 85)):
            below = quality_gate._evaluate_branch_totals("scope", {"totals": {"covered_branches": covered, "num_branches": total}}, target)
            assert below is not None
            self.assertFalse(below.passed, f"{covered}/{total} should fail {target}%")

        # Exact threshold (80/100, 85/100) must PASS.
        for covered, total, target in ((80, 100, 80), (85, 100, 85)):
            exact = quality_gate._evaluate_branch_totals("scope", {"totals": {"covered_branches": covered, "num_branches": total}}, target)
            assert exact is not None
            self.assertTrue(exact.passed, f"{covered}/{total} should pass {target}%")

        # Invalid or missing branch data returns None.
        for bad in (None, {}, {"totals": {}}, {"totals": {"covered_branches": True, "num_branches": 10}}, {"totals": {"covered_branches": 1, "num_branches": 0}}, {"totals": {"covered_branches": 11, "num_branches": 10}}):
            self.assertIsNone(quality_gate._evaluate_branch_totals("scope", bad, 80))

        with tempfile.TemporaryDirectory() as folder:
            json_path = Path(folder) / "cov.json"
            json_path.write_text(json.dumps(high_stmt_low_branch), encoding="utf-8")
            with (
                patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0)),
                redirect_stdout(out := StringIO()),
            ):
                self.assertFalse(quality_gate._check_branch_scope(Path("python"), {}, "All configured sources", 80, json_path))
            self.assertIn("FAIL: All configured sources branch coverage 79/100 (79.00% < 80%)", out.getvalue())

            json_path.write_text(json.dumps({"totals": {"covered_branches": 85, "num_branches": 100}}), encoding="utf-8")
            with (
                patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0)),
                redirect_stdout(pass_out := StringIO()),
            ):
                self.assertTrue(quality_gate._check_branch_scope(Path("python"), {}, "Core DLP and addon", 85, json_path, include="dlp/*"))
            self.assertIn("PASS: Core DLP and addon branch coverage 85/100 (85.00% >= 85%)", pass_out.getvalue())

            with (
                patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=1)),
                redirect_stderr(missing_err := StringIO()),
            ):
                self.assertFalse(quality_gate._check_branch_scope(Path("python"), {}, "Core DLP and addon", 85, json_path))
            self.assertIn("branch coverage data unavailable", missing_err.getvalue())

    def test_exception_register_catches_bare_noqa_file_noqa_pyright_and_duplicates(self) -> None:
        norm = "sample.py"
        cases = (
            ("x = 1  # noqa\n", Counter({("ruff", "noqa", norm): 1})),
            ("x = 1  # NOQA\n", Counter({("ruff", "noqa", norm): 1})),
            ("x = 1  # noqa F401\n", Counter({("ruff", "noqa", norm): 1})),
            ("x = 1  # noqa: S603, E402\n", Counter({("ruff", "S603", norm): 1, ("ruff", "E402", norm): 1})),
            ("x = 1  # note  # noqa: S603\n", Counter({("ruff", "S603", norm): 1})),
            ("# ruff: noqa\nx = 1\n", Counter({("ruff", "ruff:noqa", norm): 1})),
            ("# flake8: noqa\nx = 1\n", Counter({("ruff", "ruff:noqa", norm): 1})),
            ("# ruff: noqa: E402, F401\nx = 1\n", Counter({("ruff", "ruff:noqa:E402", norm): 1, ("ruff", "ruff:noqa:F401", norm): 1})),
            ("# flake8: noqa: E402\nx = 1\n", Counter({("ruff", "ruff:noqa:E402", norm): 1})),
            ("x = 1  # pyright: ignore\n", Counter({("pyright", "pyright-ignore", norm): 1})),
            (
                "x = 1  # pyright: ignore[reportGeneralTypeIssues, reportUnknownMemberType]\n",
                Counter({("pyright", "reportGeneralTypeIssues", norm): 1, ("pyright", "reportUnknownMemberType", norm): 1}),
            ),
            (
                "# pyright: reportPrivateUsage=false, reportUnknownMemberType=none\nx = 1\n",
                Counter({("pyright", "pyright:reportPrivateUsage=false", norm): 1, ("pyright", "pyright:reportUnknownMemberType=none", norm): 1}),
            ),
            ("# pyright: basic\nx = 1\n", Counter({("pyright", "pyright:basic", norm): 1})),
            ("# pyright: off\nx = 1\n", Counter({("pyright", "pyright:off", norm): 1})),
            ("x = 1  # type: ignore\n", Counter({("pyright", "type-ignore", norm): 1})),
            ("x = 1  # type: ignore[arg-type]\n", Counter({("pyright", "arg-type", norm): 1})),
            ("def f():  # unref: ignore\n    pass\n", Counter({("unref", "unref-ignore", norm): 1})),
            ("def f():  # unref: ignore[unused-method]\n    pass\n", Counter({("unref", "unused-method", norm): 1})),
        )
        for snippet, expected in cases:
            with self.subTest(snippet=snippet):
                self.assertEqual(quality_gate._extract_inline(snippet, norm), expected)

        ignored_cases = (
            'text = "# noqa: S603"\n',
            'text = "# pyright: ignore[reportGeneralTypeIssues]"\n',
            "# do not use noqa here\n",
            "# pyright: strict\n",
        )
        for snippet in ignored_cases:
            with self.subTest(ignored=snippet):
                self.assertEqual(quality_gate._extract_inline(snippet, norm), Counter())

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "sample.py").write_text("a = 1  # noqa: S603\nb = 2  # noqa: S603\n", encoding="utf-8")
            agents = root / "AGENTS.md"
            agents.write_text(
                "## Exception register\n\n"
                "| Tool | Rule or threshold | Scope | Rationale |\n"
                "| --- | --- | --- | --- |\n"
                "| ruff | `S603` | `sample.py`, calls | Fixture |\n",
                encoding="utf-8",
            )
            with redirect_stdout(dup_out := StringIO()):
                self.assertFalse(quality_gate.check_exception_register(["sample.py"], root=root, per_file_ignores={}))
            self.assertIn("MISSING in AGENTS.md: ruff S603 in sample.py", dup_out.getvalue())

            agents.write_text(
                "## Exception register\n\n"
                "| Tool | Rule or threshold | Scope | Rationale |\n"
                "| --- | --- | --- | --- |\n"
                "| ruff | `S603` | `sample.py`, calls (2x) | Fixture |\n",
                encoding="utf-8",
            )
            with redirect_stdout(ok_out := StringIO()):
                self.assertTrue(quality_gate.check_exception_register(["sample.py"], root=root, per_file_ignores={}))
            self.assertIn("PASS: 2 active exception(s) match AGENTS.md", ok_out.getvalue())

            (root / "sample.py").write_text("a = 1  # noqa: S603\n", encoding="utf-8")
            with redirect_stdout(stale_out := StringIO()):
                self.assertFalse(quality_gate.check_exception_register(["sample.py"], root=root, per_file_ignores={}))
            self.assertIn("STALE in AGENTS.md: ruff S603 in sample.py", stale_out.getvalue())

        expires = date(2027, 3, 31)
        expected_ids = ["CVE-2026-000001"]
        fixture_exceptions = [
            {
                "runtime": ".venvs/runtime",
                "package": "example",
                "expires": expires.isoformat(),
                "ids": expected_ids,
            }
        ]
        with patch.dict(quality_gate.GATE_CONFIG, {"audit_exceptions": fixture_exceptions}):
            with redirect_stderr(active_err := StringIO()):
                self.assertEqual(
                    quality_gate._active_audit_ignores(".venvs/runtime", today=expires - timedelta(days=30)),
                    expected_ids,
                )
            self.assertEqual(active_err.getvalue(), "")

            with redirect_stderr(warn_err := StringIO()):
                self.assertEqual(
                    quality_gate._active_audit_ignores(".venvs/runtime", today=expires - timedelta(days=7)),
                    expected_ids,
                )
            self.assertIn("WARN: pip-audit exception for .venvs/runtime", warn_err.getvalue())
            self.assertIn("7 day(s) left", warn_err.getvalue())

            with redirect_stderr(exp_err := StringIO()):
                self.assertIsNone(quality_gate._active_audit_ignores(".venvs/runtime", today=expires + timedelta(days=1)))
            self.assertIn("FAIL: expired pip-audit exception for .venvs/runtime", exp_err.getvalue())

    def test_check_doc_links_validates_files_and_heading_anchors(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "docs").mkdir()
            (root / "docs" / "guide.md").write_text(
                "# Guide\n\n## `API` Setup\n\n## Repeated\n\n## Repeated\n\n```md\n# Fake Heading\n```\n",
                encoding="utf-8",
            )
            readme = root / "README.md"
            readme.write_text(
                "# Intro\n\n"
                "[Self](#intro)\n"
                "[Code heading](docs/guide.md#api-setup)\n"
                "[Second](docs/guide.md#repeated-1)\n"
                "```md\n[Ignored](missing.md#nope)\n```\n",
                encoding="utf-8",
            )
            with redirect_stdout(ok_out := StringIO()):
                self.assertTrue(quality_gate.check_doc_links(root))
            self.assertIn("2 tracked Markdown file(s) have zero broken local links or anchors", ok_out.getvalue())

            readme.write_text(
                "# Intro\n\n[Bad self](#missing)\n[Bad target](docs/guide.md#fake-heading)\n[Bad file](docs/none.md)\n",
                encoding="utf-8",
            )
            with redirect_stdout(bad_out := StringIO()):
                self.assertFalse(quality_gate.check_doc_links(root))
            output = bad_out.getvalue()
            self.assertIn("README.md: broken anchor -> #missing", output)
            self.assertIn("README.md: broken anchor -> docs/guide.md#fake-heading", output)
            self.assertIn("README.md: broken link -> docs/none.md", output)


class RepositoryToolTests(unittest.TestCase):
    def test_selects_class_and_method_once_in_suite_order(self) -> None:
        cls = RepositoryToolTests
        method = "RepositoryToolTests.test_selects_class_and_method_once_in_suite_order"
        suite = _selected_suite([cls], [method, cls.__name__, method], argparse.ArgumentParser())
        self.assertEqual(suite.countTestCases(), len(unittest.defaultTestLoader.getTestCaseNames(cls)))
        suite = _selected_suite([cls], [method, method], argparse.ArgumentParser())
        self.assertEqual(list(suite), [cls(method.split(".", 1)[1])])

    def test_rejects_unknown_selector_and_non_test_method(self) -> None:
        for case in ("UnknownTest", "RepositoryToolTests.setUp"):
            with self.subTest(case=case), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as raised:
                _selected_suite([RepositoryToolTests], [case], argparse.ArgumentParser())
            self.assertEqual(raised.exception.code, 2)

    def test_selected_runner_keeps_configuration_isolated(self) -> None:
        def verify_isolation(suite: unittest.TestSuite) -> unittest.TestResult:
            self.assertEqual(suite.countTestCases(), 1)
            self.assertNotIn("DLP_POLICY_FILE", os.environ)
            self.assertNotEqual(policy_module.ROOT, ROOT)
            self.assertEqual(runtime_config.DEFAULT_CONFIG_FILE.parent, policy_module.ROOT)
            return unittest.TestResult()

        with (
            patch.dict(os.environ, {"DLP_POLICY_FILE": "fixture-policy.toml"}),
            patch.object(unittest.TextTestRunner, "run", side_effect=verify_isolation),
        ):
            self.assertEqual(main(["--case", "RepositoryToolTests.test_selected_runner_keeps_configuration_isolated"]), 0)
            self.assertEqual(os.environ["DLP_POLICY_FILE"], "fixture-policy.toml")

    def test_mapping_validates_selectors_and_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            mapping = Path(folder) / "impact.toml"
            for entry in ("bad toml", '[impact]\n"x" = []', '[impact]\n"x" = ["NonexistentTests"]'):
                with self.subTest(entry=entry), self.assertRaises(ValueError):
                    mapping.write_text(entry, encoding="utf-8")
                    select_tests.load_impact(mapping, ROOT / "tests" / "test_dlp.py")
            mapping.write_text('[impact]\n"x" = ["RepositoryToolTests.test_mapping_validates_selectors_and_syntax"]',
                               encoding="utf-8")
            self.assertEqual(len(select_tests.load_impact(mapping, ROOT / "tests" / "test_dlp.py")["x"]), 1)

    def test_known_paths_are_sorted_and_unknown_paths_widen_scope(self) -> None:
        impact = {"folder/": ("TransportTests.test_example", "TransportTests"), "folder/a": ("DlpHookTests",)}
        known = select_tests.select_tests({"folder/z", "folder/a"}, impact)
        self.assertEqual(known.cases, ("DlpHookTests", "TransportTests"))
        unknown = select_tests.select_tests({"folder/a", "other.py"}, impact)
        self.assertEqual(unknown.cases, ())
        self.assertIn("other.py", unknown.fallback)

    @staticmethod
    def _fixture_git(root: Path, *args: str) -> None:
        executable = which("git")
        if executable is None:
            raise FileNotFoundError("Git executable not found")
        run([executable, *args], cwd=root, capture_output=True, check=True)  # noqa: S603

    @unittest.skipUnless(which("git"), "Git is required for the change detection fixture")
    def test_git_finds_base_staged_unstaged_and_untracked_changes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            git = self._fixture_git
            git(root, "init", "-q")
            git(root, "config", "user.email", "fixture@example.invalid")
            git(root, "config", "user.name", "Fixture")
            git(root, "config", "commit.gpgsign", "false")
            (root / "old.py").touch()
            (root / "unstaged.py").touch()
            git(root, "add", "old.py", "unstaged.py")
            git(root, "commit", "-qm", "base")
            git(root, "mv", "old.py", "new.py")
            git(root, "commit", "-qm", "rename")
            (root / "new.py").write_text("# staged edit\n", encoding="utf-8")
            git(root, "add", "new.py")
            (root / "new.py").write_bytes(b"")
            (root / "staged.py").touch()
            git(root, "add", "staged.py")
            (root / "unstaged.py").write_text("# local edit\n", encoding="utf-8")
            (root / "old.py").touch()
            (root / "untracked file.py").touch()
            self.assertEqual(
                select_tests.changed_paths(root, None),
                {"staged.py", "new.py", "old.py", "unstaged.py", "untracked file.py"},
            )
            (root / "old.py").unlink()
            self.assertEqual(
                select_tests.changed_paths(root, "HEAD~1"),
                {"old.py", "new.py", "staged.py", "unstaged.py", "untracked file.py"},
            )
            with patch.dict(os.environ, {"MSYS": "glob", "CYGWIN": "glob"}):
                self.assertEqual(
                    select_tests.changed_paths(root, "HEAD~1"),
                    {"old.py", "new.py", "staged.py", "unstaged.py", "untracked file.py"},
                )
            plan = select_tests.build_plan(root, root / "missing.toml", "invalid-ref")
            self.assertIn("Git change detection failed", plan.fallback)
            plan = select_tests.build_plan(root, root / "missing.toml", None)
            self.assertIn("impact mapping unavailable", plan.fallback)

    def test_git_env_disables_msys_and_cygwin_globbing_on_windows(self) -> None:
        with patch.object(select_tests.os, "name", "posix"):
            self.assertIsNone(select_tests._git_env())
        with (
            patch.object(select_tests.os, "name", "nt"),
            patch.dict(os.environ, {"MSYS": "winsymlinks:nativestrict", "CYGWIN": ""}, clear=True),
        ):
            env = select_tests._git_env()
        self.assertIsNotNone(env)
        assert env is not None
        self.assertEqual(env["MSYS"], "winsymlinks:nativestrict noglob")
        self.assertEqual(env["CYGWIN"], "noglob")

    def test_dry_run_and_failure_propagation(self) -> None:
        with patch.object(select_tests.subprocess, "run", return_value=SimpleNamespace(returncode=7)) as child:
            with redirect_stdout(StringIO()):
                plan = select_tests.TestPlan(("TransportTests",))
                self.assertEqual(select_tests.run_plan(ROOT, plan, execute=False), 0)
                child.assert_not_called()
                self.assertEqual(select_tests.run_plan(ROOT, plan, execute=True), 7)
            command = child.call_args.args[0]
            self.assertEqual(Path(command[0]).parents[1], ROOT / ".venvs/runtime")
            self.assertEqual(command[1:], ["-m", "tests.test_dlp", "--quiet", "--case", "TransportTests"])

    def test_ast_reports_locations_without_source_or_imports(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "fixture.py"
            source.write_text("raise RuntimeError\nclass Example:\n    async def method(self): ...\n", encoding="utf-8")
            symbols = repo_map.read_symbols(source)
            self.assertEqual([(item.name, item.line) for item in symbols], [("Example", 2), ("Example.method", 3)])
            source.write_text("invalid_fixture_text = (", encoding="utf-8")
            with self.assertRaises(ValueError) as raised:
                repo_map.read_symbols(source)
            self.assertNotIn("invalid_fixture_text", str(raised.exception))


class ProseNerTests(unittest.TestCase):
    def test_prose_ner_masks_names_in_prose_but_skips_code(self):
        policy = Policy(prose_ner=ProseNerConfig(enabled=True, threshold=0.80))
        start = time.perf_counter()
        scanner = Scanner(policy)
        print(f"Prose NER load: {time.perf_counter() - start:.3f} s")
        content = (
            "Jan Kowalski z Warszawy pracuje w Polmex Sp. z o.o.\n"
            "Technologie: React, PostgreSQL.\n"
            "```python\nfrom collections import OrderedDict\nparts[::2] = words[375::375]\n```\n"
        )
        payload = {"messages": [{"role": "user", "content": content}]}
        masked, mapping = scanner.sanitize(payload)
        text = masked["messages"][0]["content"]
        for value in ("Jan", "Kowalski", "Warszawy", "Polmex"):
            self.assertNotIn(value, text)
            self.assertTrue(any(value in original for original in mapping.values()), value)
        for kept in ("React", "PostgreSQL", "OrderedDict", "parts[::2]"):
            self.assertIn(kept, text)
        self.assertEqual(restore_json(masked, mapping), payload)


class SessionReportTests(unittest.TestCase):
    def test_private_models_are_grouped_in_stats_and_reports(self) -> None:
        from datetime import UTC, datetime

        from agent_dlp.dlp.usage import UsageSnapshot
        from agent_dlp.proxy.telemetry import Restoration
        from agent_dlp.stack.report import build_session_report, write_session_report

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stats_path = root / "dlp-stats.json"
            stats = DLPStats(stats_path)
            scope = "b" * 32
            now = datetime.now(UTC)
            logs = root / ".claude" / "projects"
            logs.mkdir(parents=True)
            names = ("private-deployment-A", "gpt-4o-private-deployment-B")
            with (logs / "session.jsonl").open("w", encoding="utf-8") as log:
                for model in names:
                    usage = UsageSnapshot(model=model, output_tokens=5)
                    asyncio.run(stats.record_terminal_async("application/json", Restoration(usage=usage), scope=scope))
                    print(json.dumps({"message": {"model": model, "usage": {"output_tokens": 5}}}), file=log)
            stats_text = stats_path.read_text(encoding="utf-8")
            for model in names:
                self.assertNotIn(model, stats_text)
            # A pre-upgrade snapshot may still have raw model names.
            legacy = json.loads(stats_text)
            upstream = legacy["upstream_usage"]
            for block in (upstream, upstream["by_session"][scope]):
                self.assertEqual(block["by_model"]["_other"]["output_tokens"], 10)
                block["by_model"] = {model: {"calls": 1, "output_tokens": 5} for model in names}
            after = {"dlp": stack_dlp_stats.parse_dlp_report(legacy, 0)}
            for session in (scope, None):
                report = build_session_report(agent="claude", mode="combined", scope_id=session, exit_code=0,
                                              started_at=now, ended_at=now, before_stats=None, after_stats=after, home=root,
                                              provenance={})
                saved = write_session_report(root, report, agent="claude", ended_at=now).read_text(encoding="utf-8")
                for model in names:
                    self.assertNotIn(model, saved)
                for block in (report["proxy"]["upstream_usage"], report["agent_log"]):
                    self.assertEqual(block["by_model"]["_other"]["output_tokens"], 10)
                    self.assertEqual(block["total"]["calls"], 2)

    def test_usage_extraction_normalizes_anthropic_openai_and_gemini(self) -> None:
        from agent_dlp.dlp.usage import UsageSnapshot, UsageTracker, extract_usage

        tracker = UsageTracker()
        tracker.observe({
            "type": "message_start",
            "message": {
                "model": "claude-opus-5-5",
                "usage": {
                    "input_tokens": 120,
                    "cache_read_input_tokens": 5000,
                    "cache_creation_input_tokens": 300,
                    "output_tokens": 10,
                },
            },
        })
        tracker.observe({"type": "message_delta", "usage": {"output_tokens": 250}})
        self.assertEqual(
            tracker.snapshot(),
            UsageSnapshot(
                model="claude-opus-5-5",
                uncached_input_tokens=120,
                cache_read_tokens=5000,
                cache_write_tokens=300,
                output_tokens=250,
            ),
        )
        tracker.clear()
        self.assertFalse(tracker.snapshot().has_tokens)

        openai_resp = extract_usage({
            "type": "response.completed",
            "response": {
                "model": "gpt-6.2-sol",
                "usage": {
                    "input_tokens": 1000,
                    "input_tokens_details": {"cached_tokens": 900},
                    "output_tokens": 80,
                    "output_tokens_details": {"reasoning_tokens": 20},
                },
            },
        })
        self.assertEqual(
            openai_resp,
            UsageSnapshot(
                model="gpt-6.2-sol",
                uncached_input_tokens=100,
                cache_read_tokens=900,
                output_tokens=80,
                reasoning_tokens=20,
            ),
        )

        chat_resp = extract_usage({
            "model": "gpt-4o",
            "usage": {
                "prompt_tokens": 500,
                "prompt_tokens_details": {"cached_tokens": 200},
                "completion_tokens": 40,
                "completion_tokens_details": {"reasoning_tokens": 5},
            },
        })
        self.assertEqual((chat_resp.uncached_input_tokens, chat_resp.cache_read_tokens, chat_resp.output_tokens), (300, 200, 40))

        codex_flat = extract_usage({
            "model": "gpt-6.2-sol",
            "usage": {
                "input_tokens": 1200,
                "cached_input_tokens": 900,
                "cache_write_input_tokens": 100,
                "output_tokens": 80,
                "reasoning_output_tokens": 30,
            },
        })
        self.assertEqual(
            codex_flat,
            UsageSnapshot(
                model="gpt-6.2-sol",
                uncached_input_tokens=200,
                cache_read_tokens=900,
                cache_write_tokens=100,
                output_tokens=80,
                reasoning_tokens=30,
            ),
        )

        gemini = extract_usage({
            "modelVersion": "gemini-2.5-pro",
            "response": {
                "usageMetadata": {
                    "promptTokenCount": 400,
                    "cachedContentTokenCount": 100,
                    "candidatesTokenCount": 50,
                    "thoughtsTokenCount": 15,
                },
            },
        })
        self.assertEqual(
            gemini,
            UsageSnapshot(
                model="gemini-2.5-pro",
                uncached_input_tokens=300,
                cache_read_tokens=100,
                output_tokens=50,
                reasoning_tokens=15,
            ),
        )
        self.assertFalse(extract_usage("not-a-dict").has_tokens)
        self.assertFalse(extract_usage({"usage": {"input_tokens": True, "output_tokens": -5}}).has_tokens)

    def test_sse_and_dlp_stats_record_per_session_upstream_usage(self) -> None:
        from agent_dlp.dlp.sse import SSE, StreamProtocol
        from agent_dlp.dlp.usage import UsageSnapshot
        from agent_dlp.proxy.telemetry import Restoration

        stream = SSE({}, require_terminal=True, protocol=StreamProtocol.ANTHROPIC)
        chunk = (
            b'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-opus-5-5",'
            b'"usage":{"input_tokens":50,"cache_read_input_tokens":1000,"cache_creation_input_tokens":20}}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":75}}\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        stream.transform(chunk, final=True)
        self.assertEqual(stream.usage.model, "claude-opus-5-5")
        self.assertEqual(stream.usage.output_tokens, 75)
        self.assertEqual(stream.usage.cache_read_tokens, 1000)

        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "dlp-stats.json")
            res = Restoration.from_stream(stream)
            asyncio.run(stats.record_terminal_async("text/event-stream", res, scope="a" * 32))
            asyncio.run(
                stats.record_terminal_async(
                    "application/json",
                    Restoration(usage=UsageSnapshot(model="", uncached_input_tokens=10, output_tokens=5)),
                    scope=None,
                ),
            )
            upstream = stats.data["upstream_usage"]
            self.assertEqual(upstream["total"]["calls"], 2)
            self.assertEqual(upstream["by_model"]["claude-opus-5-5"]["cache_read_tokens"], 1000)
            self.assertEqual(upstream["by_model"]["_unknown"]["uncached_input_tokens"], 10)
            self.assertEqual(upstream["by_session"]["a" * 32]["total"]["output_tokens"], 75)

            for idx in range(35):
                asyncio.run(
                    stats.record_terminal_async(
                        "application/json",
                        Restoration(usage=UsageSnapshot(model="m", uncached_input_tokens=1)),
                        scope=f"{idx:032x}",
                    ),
                )
            self.assertLessEqual(len(stats.data["upstream_usage"]["by_session"]), 32)

    def test_build_session_report_deltas_and_local_agent_logs(self) -> None:
        from datetime import UTC, datetime, timedelta

        from agent_dlp.stack.agent_logs import collect_agent_log_usage
        from agent_dlp.stack.report import build_session_report, write_session_report

        started = datetime(2026, 12, 4, 16, 0, 0, tzinfo=UTC)
        ended = started + timedelta(seconds=120)
        scope = "b" * 32
        before = {
            "headroom": {
                "services": {
                    "anthropic": {"source": "live", "requests": 10, "compressed": 5, "tokens_before": 1000, "tokens_saved": 100, "saved_usd": 0.1},
                },
                "totals": {"requests": 10, "compressed": 5, "tokens_before": 1000, "tokens_saved": 100, "saved_usd": 0.1},
            },
            "dlp": {
                "requests": 10, "requests_with_redactions": 8, "rejected": 0, "rejected_by_reason": {},
                "blocked": 0, "blocked_by_status": {"413": 0, "422": 0, "503": 0},
                "unmapped_routes": {"allowed": 5, "blocked": 0}, "secrets_total": 0, "redactions_total": 20,
                "by_kind": {"USERNAME": 8}, "by_endpoint": {"api.anthropic.com/v1/messages": {"requests": 10, "masked": 8, "redactions": 20}},
                "restoration": {"responses_json": 1, "responses_sse": 9, "placeholders_restored_total": 4, "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0}},
                "performance": {"bytes_scanned_total": 5000, "scan_latency_ms": {"count": 10, "avg": 5.0, "p95": 10.0, "max": 12.0}, "span_cache": {}},
                "upstream_usage": {"total": {"calls": 10, "uncached_input_tokens": 500, "cache_read_tokens": 1000, "cache_write_tokens": 0, "output_tokens": 200, "reasoning_tokens": 0}, "by_model": {}, "by_session": {}},
            },
        }
        after = {
            "headroom": {
                "services": {
                    "anthropic": {"source": "live", "requests": 15, "compressed": 9, "tokens_before": 3000, "tokens_saved": 500, "saved_usd": 0.35},
                },
                "totals": {"requests": 15, "compressed": 9, "tokens_before": 3000, "tokens_saved": 500, "saved_usd": 0.35},
            },
            "dlp": {
                "requests": 15, "requests_with_redactions": 13, "rejected": 1, "rejected_by_reason": {"websocket_upgrade": 1},
                "blocked": 0, "blocked_by_status": {"413": 0, "422": 0, "503": 0},
                "unmapped_routes": {"allowed": 8, "blocked": 0}, "secrets_total": 2, "redactions_total": 35,
                "by_kind": {"USERNAME": 13, "SECRET": 2},
                "by_endpoint": {"api.anthropic.com/v1/messages": {"requests": 15, "masked": 13, "redactions": 35}},
                "restoration": {"responses_json": 1, "responses_sse": 14, "placeholders_restored_total": 9, "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0}},
                "performance": {"bytes_scanned_total": 12000, "scan_latency_ms": {"count": 15, "avg": 6.0, "p95": 12.0, "max": 15.0}, "span_cache": {}},
                "upstream_usage": {
                    "total": {"calls": 15, "uncached_input_tokens": 700, "cache_read_tokens": 4000, "cache_write_tokens": 100, "output_tokens": 450, "reasoning_tokens": 0},
                    "by_model": {"claude-opus-5-5": {"calls": 5, "uncached_input_tokens": 200, "cache_read_tokens": 3000, "cache_write_tokens": 100, "output_tokens": 250, "reasoning_tokens": 0}},
                    "by_session": {
                        scope: {
                            "total": {"calls": 5, "uncached_input_tokens": 200, "cache_read_tokens": 3000, "cache_write_tokens": 100, "output_tokens": 250, "reasoning_tokens": 0},
                            "by_model": {"claude-opus-5-5": {"calls": 5, "uncached_input_tokens": 200, "cache_read_tokens": 3000, "cache_write_tokens": 100, "output_tokens": 250, "reasoning_tokens": 0}},
                        },
                    },
                },
            },
        }

        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            claude_dir = home / ".claude" / "projects" / "demo"
            claude_dir.mkdir(parents=True)
            claude_log = claude_dir / "session.jsonl"
            claude_log.write_text(
                "\n".join([
                    "{bad json",
                    json.dumps({
                        "timestamp": "2026-12-04T15:00:00Z", "requestId": "old",
                        "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 999, "output_tokens": 99}},
                    }),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:30Z", "requestId": "req-1",
                        "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 200, "cache_read_input_tokens": 3000, "cache_creation_input_tokens": 100, "output_tokens": 20}},
                    }),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:31Z", "requestId": "req-1",
                        "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 200, "cache_read_input_tokens": 3000, "cache_creation_input_tokens": 100, "output_tokens": 250}},
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            os.utime(claude_log, (ended.timestamp(), ended.timestamp()))

            report = build_session_report(
                agent="claude", mode="combined", scope_id=scope, exit_code=0,
                started_at=started, ended_at=ended, before_stats=before, after_stats=after, home=home, provenance={},
            )
            self.assertEqual(report["proxy"]["headroom"]["totals"]["tokens_saved"], 400)
            self.assertEqual(report["proxy"]["headroom"]["totals"]["compression_pct"], 20.0)
            self.assertEqual(report["proxy"]["dlp"]["requests"], 5)
            self.assertEqual(report["proxy"]["dlp"]["by_kind"], {"SECRET": 2, "USERNAME": 5})
            self.assertEqual(report["proxy"]["upstream_usage"]["scope"], "session")
            self.assertEqual(report["proxy"]["upstream_usage"]["total"]["output_tokens"], 250)
            self.assertEqual(report["agent_log"]["source"], "claude_jsonl")
            self.assertEqual(report["agent_log"]["total"]["calls"], 1)
            self.assertEqual(report["agent_log"]["total"]["output_tokens"], 250)

            fallback_report = build_session_report(
                agent="other", mode="combined", scope_id=None, exit_code=0,
                started_at=started, ended_at=ended, before_stats=before, after_stats=after, home=home, provenance={},
            )
            self.assertEqual(fallback_report["proxy"]["upstream_usage"]["scope"], "stack_delta")
            self.assertEqual(fallback_report["proxy"]["upstream_usage"]["total"]["calls"], 5)
            self.assertEqual(fallback_report["agent_log"]["source"], "unsupported")

            codex_dir = home / ".codex" / "sessions" / "2026" / "12" / "04"
            codex_dir.mkdir(parents=True)
            codex_log = codex_dir / "rollout-1.jsonl"
            codex_log.write_text(
                "\n".join([
                    json.dumps({"timestamp": "2026-12-04T16:00:05Z", "payload": {"type": "turn_context", "model": "gpt-6.2-sol"}}),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:10Z",
                        "payload": {
                            "type": "token_count",
                            "info": {"last_token_usage": {"input_tokens": 1000, "input_tokens_details": {"cached_tokens": 800}, "output_tokens": 60, "output_tokens_details": {"reasoning_tokens": 10}}},
                        },
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            os.utime(codex_log, (ended.timestamp(), ended.timestamp()))
            codex_usage = collect_agent_log_usage("codex", started_at=started, ended_at=ended, home=home)
            self.assertEqual(codex_usage["source"], "codex_jsonl")
            self.assertEqual(codex_usage["by_model"]["gpt-6.2-sol"]["cache_read_tokens"], 800)
            self.assertEqual(codex_usage["total"]["uncached_input_tokens"], 200)

            records = [json.loads(line) for line in codex_log.read_text(encoding="utf-8").splitlines()]
            event = records[-1]
            info = event["payload"]["info"]
            info["total_token_usage"] = info["last_token_usage"]
            direct = {
                "type": "token_usage_record", "timestamp": event["timestamp"],
                "payload": {"usage": info["last_token_usage"], "thread_token_usage": info["total_token_usage"]},
            }
            # Two mirrored pairs in opposite orders, followed by one standalone record.
            records.extend([direct, direct, event, direct])
            codex_log.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
            os.utime(codex_log, (ended.timestamp(), ended.timestamp()))
            paired = collect_agent_log_usage("codex", started_at=started, ended_at=ended, home=home)
            self.assertEqual(paired["total"]["calls"], 3)
            self.assertEqual(paired["by_model"]["gpt-6.2-sol"]["calls"], 2)
            self.assertEqual(paired["total"]["cache_read_tokens"], 2400)

            flat_codex = home / ".codex" / "sessions" / "2026" / "12" / "04" / "rollout-flat.jsonl"
            flat_codex.write_text(
                "\n".join([
                    json.dumps({"timestamp": "2026-12-04T16:00:05Z", "payload": {"type": "turn_context", "model": "gpt-6.2-sol"}}),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:15Z",
                        "payload": {
                            "type": "token_count",
                            "info": {"last_token_usage": {
                                "input_tokens": 2000, "cached_input_tokens": 1500, "cache_write_input_tokens": 100,
                                "output_tokens": 75, "reasoning_output_tokens": 25,
                            }},
                        },
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            os.utime(flat_codex, (ended.timestamp(), ended.timestamp()))
            flat_usage = collect_agent_log_usage("codex", started_at=started, ended_at=ended, home=home)
            self.assertEqual(flat_usage["total"]["cache_read_tokens"], 3900)
            self.assertEqual(flat_usage["total"]["cache_write_tokens"], 100)
            self.assertEqual(flat_usage["total"]["reasoning_tokens"], 55)
            self.assertGreater(flat_usage["total"]["cache_hit_rate_pct"], 0.0)

            out_dir = home / "reports"
            out_dir.mkdir()
            written_dir = write_session_report(out_dir, report, agent="claude", ended_at=ended)
            self.assertEqual(written_dir.name, "claude_20261204_160200.json")
            self.assertEqual(json.loads(written_dir.read_text(encoding="utf-8"))["schema_version"], 1)
            with ThreadPoolExecutor(max_workers=2) as pool:
                paths = list(pool.map(lambda i: write_session_report(out_dir, {"run": i}, agent="claude", ended_at=ended), (1, 2)))
            self.assertEqual([json.loads(path.read_text(encoding="utf-8")) for path in paths], [{"run": 1}, {"run": 2}])
            self.assertEqual(json.loads(written_dir.read_text(encoding="utf-8")), report)

            explicit = home / "nested" / "custom.json"
            written_file = write_session_report(explicit, report, agent="claude", ended_at=ended)
            self.assertEqual(written_file, explicit)
            self.assertTrue(explicit.is_file())

    def test_opencode_sqlite_log_usage_respects_window_privacy_and_fallbacks(self) -> None:
        from datetime import UTC, datetime
        import sqlite3

        from agent_dlp.stack.agent_logs import collect_agent_log_usage

        started = datetime(2026, 12, 4, 16, 0, 0, tzinfo=UTC)
        ended = datetime(2026, 12, 4, 16, 2, 0, tzinfo=UTC)
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            # Missing database degrades cleanly to unavailable.
            missing = collect_agent_log_usage("opencode", started_at=started, ended_at=ended, home=home)
            self.assertEqual(missing["source"], "unavailable")
            self.assertEqual(missing["files_matched"], 0)
            self.assertEqual(missing["total"]["calls"], 0)

            db_path = home / ".local" / "share" / "opencode" / "opencode.db"
            db_path.parent.mkdir(parents=True)
            # Corrupt database degrades cleanly to unavailable.
            db_path.write_text("not a sqlite database", encoding="utf-8")
            corrupt = collect_agent_log_usage("opencode", started_at=started, ended_at=ended, home=home)
            self.assertEqual(corrupt["source"], "unavailable")
            db_path.unlink()

            in_window_ms = int(datetime(2026, 12, 4, 16, 0, 30, tzinfo=UTC).timestamp() * 1000)
            out_of_window_ms = int(datetime(2026, 12, 4, 15, 0, 0, tzinfo=UTC).timestamp() * 1000)
            conn = sqlite3.connect(db_path)
            try:
                conn.execute("CREATE TABLE session_message (id TEXT PRIMARY KEY, type TEXT, time_created INTEGER, data TEXT)")
                rows = [
                    (
                        "m-old", "assistant", out_of_window_ms,
                        json.dumps({"model": {"id": "gpt-4o"}, "tokens": {"input": 999, "output": 99, "reasoning": 0, "cache": {"read": 0, "write": 0}}}),
                    ),
                    (
                        "m-user", "user", in_window_ms,
                        json.dumps({"text": "user prompt without tokens"}),
                    ),
                    (
                        "m-bad-json", "assistant", in_window_ms,
                        "{not valid json",
                    ),
                    (
                        "m-non-dict", "assistant", in_window_ms,
                        json.dumps(["unexpected", "list"]),
                    ),
                    (
                        "m-assistant", "assistant", in_window_ms,
                        json.dumps({
                            "model": {"id": "gpt-4o", "providerID": "openai"},
                            "tokens": {"input": 1500, "output": 60, "reasoning": 10, "cache": {"read": 8000, "write": 200}},
                        }),
                    ),
                    (
                        "m-compaction", "compaction", in_window_ms + 1000,
                        json.dumps({
                            "model": {"id": "private-deployment-internal", "providerID": "custom"},
                            "tokens": {"input": 500, "output": 40, "reasoning": 0, "cache": {"read": 1000, "write": 0}},
                        }),
                    ),
                ]
                conn.executemany("INSERT INTO session_message VALUES (?, ?, ?, ?)", rows)
                conn.commit()
            finally:
                conn.close()

            usage = collect_agent_log_usage("opencode", started_at=started, ended_at=ended, home=home)
            self.assertEqual(usage["source"], "opencode_sqlite")
            self.assertEqual(usage["files_matched"], 1)
            self.assertEqual(usage["total"]["calls"], 2)
            self.assertEqual(usage["total"]["uncached_input_tokens"], 2000)
            self.assertEqual(usage["total"]["cache_read_tokens"], 9000)
            self.assertEqual(usage["total"]["cache_write_tokens"], 200)
            self.assertEqual(usage["total"]["output_tokens"], 100)
            self.assertEqual(usage["total"]["reasoning_tokens"], 10)
            self.assertEqual(usage["by_model"]["gpt-4o"]["calls"], 1)
            self.assertEqual(usage["by_model"]["gpt-4o"]["cache_read_tokens"], 8000)
            self.assertEqual(usage["by_model"]["_other"]["calls"], 1)
            self.assertNotIn("private-deployment-internal", json.dumps(usage))

            # Respects XDG_DATA_HOME when home is not explicitly overridden.
            xdg_dir = home / "xdg-data"
            xdg_db = xdg_dir / "opencode" / "opencode.db"
            xdg_db.parent.mkdir(parents=True)
            xdg_db.write_bytes(db_path.read_bytes())
            with patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg_dir)}):
                xdg_usage = collect_agent_log_usage("opencode", started_at=started, ended_at=ended)
            self.assertEqual(xdg_usage["source"], "opencode_sqlite")
            self.assertEqual(xdg_usage["total"]["calls"], 2)

    def test_cli_run_save_report_writes_json_and_preserves_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report_path = root / "out" / "session.json"
            cfg = runtime_config.RuntimeConfig(
                mode=runtime_config.Mode.COMBINED,
                state_dir=root / "state",
            )
            cfg.ca_bundle.parent.mkdir(parents=True, exist_ok=True)
            cfg.ca_bundle.write_text("dummy", encoding="utf-8")
            sample_stats = {"uses_headroom": True, "headroom": None, "dlp": None}
            with (
                patch.object(agent_dlp, "_agent_command", return_value=["claude"]),
                patch.object(stack, "stack_lock", return_value=nullcontext()),
                patch.object(stack, "ensure"),
                patch.object(stack_stats, "stats_report", return_value=sample_stats),
                patch.object(agent_dlp.subprocess, "run", return_value=SimpleNamespace(returncode=7)),
                redirect_stderr(err_out := StringIO()),
            ):
                rc = agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=report_path)
            self.assertEqual(rc, 7)
            self.assertTrue(report_path.is_file())
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["session"]["agent"], "claude")
            self.assertEqual(payload["session"]["exit_code"], 7)
            self.assertIn("saved session report", err_out.getvalue())

            with (
                patch.object(agent_dlp, "_agent_command", return_value=["claude"]),
                patch.object(stack, "stack_lock", return_value=nullcontext()),
                patch.object(stack, "ensure"),
                patch.object(stack_stats, "stats_report", side_effect=OSError("unavailable")),
                patch("agent_dlp.stack.report.write_session_report", side_effect=OSError("disk full")),
                patch.object(agent_dlp.subprocess, "run", return_value=SimpleNamespace(returncode=3)),
                redirect_stderr(fail_err := StringIO()),
            ):
                rc_fail = agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=report_path)
            self.assertEqual(rc_fail, 3)
            self.assertIn("could not save session report", fail_err.getvalue())

    def test_session_report_provenance_unpriced_deltas_and_error_scope(self) -> None:
        from datetime import UTC, datetime

        from agent_dlp.dlp.sse import SSE, StreamProtocol
        from agent_dlp.stack.report import build_session_report, collect_provenance, route_profile_for
        from agent_dlp.stack.telemetry_diff import diff_headroom_row as _diff_headroom_row

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            non_git = collect_provenance(route_profile="built-in", root=root)
            self.assertEqual(non_git, {
                "agent_dlp_version": None, "git_commit": None, "git_dirty": None, "route_profile": "built-in",
            })

            repo = root / "repo"
            repo.mkdir()
            (repo / "pyproject.toml").write_text('[project]\nname = "agent-dlp-proxy"\nversion = "9.8.7"\n', encoding="utf-8")
            RepositoryToolTests._fixture_git(repo, "init")
            RepositoryToolTests._fixture_git(repo, "config", "user.email", "test@example.invalid")
            RepositoryToolTests._fixture_git(repo, "config", "user.name", "Test")
            RepositoryToolTests._fixture_git(repo, "add", "pyproject.toml")
            RepositoryToolTests._fixture_git(repo, "commit", "-m", "init")

            clean_prov = collect_provenance(route_profile="operator-route-pack", root=repo)
            self.assertEqual(clean_prov["agent_dlp_version"], "9.8.7")
            self.assertIsNotNone(clean_prov["git_commit"])
            self.assertFalse(clean_prov["git_dirty"])
            self.assertEqual(clean_prov["route_profile"], "operator-route-pack")

            (repo / "pyproject.toml").write_text('[project]\nname = "agent-dlp-proxy"\nversion = "9.8.7"\n# dirty\n', encoding="utf-8")
            dirty_prov = collect_provenance(route_profile="operator-route-pack", root=repo)
            self.assertTrue(dirty_prov["git_dirty"])

            now = datetime(2026, 12, 9, 1, 0, 0, tzinfo=UTC)
            unpriced = _diff_headroom_row(
                {"requests": 1, "compressed": 1, "tokens_before": 1000, "tokens_saved": 100, "saved_usd": 0.0,
                 "new_input_tokens": 500, "cache_read_tokens": 1000, "cache_busts": 0, "cache_savings_usd": 0.05},
                {"source": "live", "requests": 3, "compressed": 3, "tokens_before": 5000, "tokens_saved": 600, "saved_usd": 0.0,
                 "new_input_tokens": 2000, "cache_read_tokens": 9000, "cache_busts": 1, "cache_savings_usd": 0.25},
            )
            self.assertIsNone(unpriced["saved_usd"])
            self.assertEqual(unpriced["pricing_status"], "unpriced")
            self.assertEqual((unpriced["new_input_tokens"], unpriced["cache_read_tokens"], unpriced["cache_busts"]), (1500, 8000, 1))
            self.assertEqual(unpriced["cache_hit_rate_pct"], 84.21)
            self.assertEqual(unpriced["new_input_savings_pct"], 25.0)
            self.assertEqual(unpriced["cache_savings_usd"], 0.2)

            no_savings = _diff_headroom_row(None, {"source": "live", "requests": 1, "compressed": 0, "tokens_before": 100, "tokens_saved": 0, "saved_usd": 0.0})
            self.assertEqual((no_savings["saved_usd"], no_savings["pricing_status"]), (0.0, "no_savings"))
            self.assertIsNone(no_savings["cache_hit_rate_pct"])

            report = build_session_report(
                agent="codex", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=None, after_stats=None, home=root,
                provenance=dirty_prov,
            )
            self.assertEqual(report["provenance"], dirty_prov)
            self.assertIsNot(report["provenance"], dirty_prov)
            self.assertEqual(route_profile_for(()), "built-in")
            self.assertEqual(route_profile_for((root / "custom.toml",)), "operator-route-pack")

            # CLI _persist_session_report selects operator-route-pack when routes_files is configured.
            cfg = runtime_config.RuntimeConfig(
                mode=runtime_config.Mode.COMBINED,
                state_dir=root / "state",
                routes_files=(root / "custom.toml",),
            )
            with (
                patch.object(stack_stats, "stats_report", return_value=None),
                redirect_stderr(StringIO()),
            ):
                agent_dlp._persist_session_report(
                    root / "cli-report.json",
                    agent="codex", config=cfg, scope_id=None, exit_code=0, started_at=now, before_stats=None,
                )
            cli_payload = json.loads((root / "cli-report.json").read_text(encoding="utf-8"))
            self.assertEqual(cli_payload["provenance"]["route_profile"], "operator-route-pack")

            # DLP.error() retains session scope for upstream_usage recorded before disconnect.
            addon = DLP(root / "err-stats.json")
            addon.scanner = Scanner(Policy())
            addon.stats.reset(policy=Policy(), scanner=addon.scanner)
            flow = FakeFlow("err-usage", FakeRequest(content=b"{}"))
            scope = "c" * 32
            flow.metadata[dlp_headroom_addon.PROTECTED_FLOW] = True
            addon._flow_scopes[flow.id] = scope
            addon.mappings[flow.id] = {}
            stream = SSE({}, require_terminal=True, protocol=StreamProtocol.ANTHROPIC)
            stream.transform(
                b'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4-5",'
                b'"usage":{"input_tokens":40,"cache_read_input_tokens":500,"output_tokens":12}}}\n\n',
                final=False,
            )
            flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            flow.response.stream = stream
            addon.error(cast(HTTPFlow, flow))
            session_usage = addon.stats.data["upstream_usage"]["by_session"][scope]
            self.assertEqual(session_usage["total"]["cache_read_tokens"], 500)
            self.assertEqual(session_usage["by_model"]["claude-sonnet-4-5"]["output_tokens"], 12)

    def test_agent_hook_cli_transcript_pinning_and_mutable_compression(self) -> None:
        from datetime import UTC, datetime
        from io import StringIO

        from agent_dlp.stack import report as stack_report

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            hook_file = root / "evals" / "scope-1" / "agent_hook.json"
            claude_dir = root / ".claude" / "projects" / "proj"
            claude_dir.mkdir(parents=True)
            pinned_claude = claude_dir / "pinned.jsonl"
            other_claude = claude_dir / "other.jsonl"
            now = datetime.now(UTC)
            ts = now.isoformat(timespec="seconds").replace("+00:00", "Z")
            pinned_claude.write_text(
                json.dumps({
                    "timestamp": ts, "requestId": "req-pin",
                    "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 50, "output_tokens": 120}},
                }) + "\n",
                encoding="utf-8",
            )
            other_claude.write_text(
                json.dumps({
                    "timestamp": ts, "requestId": "req-other",
                    "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 999, "output_tokens": 888}},
                }) + "\n",
                encoding="utf-8",
            )

            # Claude hook via stdin strips raw prompts/messages and pins transcript_path.
            claude_payload = json.dumps({
                "session_id": "sess-claude-1",
                "transcript_path": str(pinned_claude),
                "stop_reason": "end_turn",
                "last-assistant-message": "RAW_SECRET_SHOULD_NOT_PERSIST",
            })
            with patch.object(stack_hook_state.sys, "stdin", StringIO(claude_payload)):
                rc = stack_hook_state.main(["--hook", "claude-stop", "--hook-file", str(hook_file)])
            self.assertEqual(rc, 0)
            self.assertNotIn("RAW_SECRET_SHOULD_NOT_PERSIST", hook_file.read_text(encoding="utf-8"))

            hook_state = stack_hook_state.load_agent_hook(hook_file)
            after_stats = {
                "headroom": {
                    "services": {},
                    "totals": {"requests": 1, "compressed": 1, "tokens_before": 1000, "tokens_saved": 200, "saved_usd": 0.01},
                },
                "dlp": {
                    "upstream_usage": {
                        "total": {
                            "calls": 1, "uncached_input_tokens": 100, "cache_read_tokens": 3000,
                            "cache_write_tokens": 100, "output_tokens": 120, "reasoning_tokens": 0,
                        },
                        "by_model": {"gpt-6.2-astra": {"calls": 1, "uncached_input_tokens": 100, "output_tokens": 120}},
                    },
                },
            }
            report = stack_report.build_session_report(
                agent="claude", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=None, after_stats=after_stats,
                home=root, provenance={}, agent_hook=hook_state,
            )
            self.assertEqual(report["agent_hook"]["status"], "captured")
            self.assertEqual(report["agent_hook"]["hook_type"], "claude_session_end")
            self.assertEqual(report["agent_hook"]["transcript_files"], ["pinned.jsonl"])
            self.assertEqual(report["agent_hook"]["turns_observed"], 1)
            self.assertEqual(report["agent_log"]["total"]["output_tokens"], 120)
            self.assertEqual(report["proxy"]["headroom"]["totals"]["mutable_compression_pct"], 50.0)
            self.assertIn("gpt-6.2-astra", report["proxy"]["upstream_usage"]["by_model"])

            # Codex notify hook pins concurrent session by thread-id.
            codex_dir = root / ".codex" / "sessions" / "2026" / "12" / "16"
            codex_dir.mkdir(parents=True)
            codex_target = codex_dir / "rollout-2026-12-16-thread-abc.jsonl"
            codex_other = codex_dir / "rollout-2026-12-16-thread-xyz.jsonl"
            codex_target.write_text(
                json.dumps({
                    "timestamp": ts, "type": "event_msg",
                    "payload": {
                        "type": "token_count", "model": "gpt-6.2-astra",
                        "info": {"last_token_usage": {"input_tokens": 40, "output_tokens": 30}},
                    },
                }) + "\n",
                encoding="utf-8",
            )
            codex_other.write_text(
                json.dumps({
                    "timestamp": ts, "type": "event_msg",
                    "payload": {
                        "type": "token_count", "model": "gpt-6.2-astra",
                        "info": {"last_token_usage": {"input_tokens": 900, "output_tokens": 900}},
                    },
                }) + "\n",
                encoding="utf-8",
            )
            codex_hook = root / "evals" / "scope-2" / "agent_hook.json"
            codex_payload = json.dumps({"type": "agent-turn-complete", "thread-id": "thread-abc", "last-assistant-message": "SECRET"})
            rc_codex = stack_hook_state.main(["--hook", "codex-notify", "--hook-file", str(codex_hook), codex_payload])
            self.assertEqual(rc_codex, 0)
            codex_state = stack_hook_state.load_agent_hook(codex_hook)
            codex_report = stack_report.build_session_report(
                agent="codex", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=None, after_stats=None,
                home=root, provenance={}, agent_hook=codex_state,
            )
            self.assertEqual(codex_report["agent_hook"]["hook_type"], "codex_notify")
            self.assertEqual(codex_report["agent_log"]["total"]["output_tokens"], 30)

    def test_cli_eval_hook_overlays_and_self_report(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cfg = runtime_config.RuntimeConfig(mode=runtime_config.Mode.COMBINED, state_dir=root / "state")
            cfg.ca_bundle.parent.mkdir(parents=True, exist_ok=True)
            cfg.ca_bundle.write_text("dummy", encoding="utf-8")

            with self.assertRaises(runtime_config.ConfigError):
                agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=None, self_report=True)

            eval_dir = root / "evals" / "s1"
            hook_file = eval_dir / "agent_hook.json"
            claude_args, claude_env = agent_dlp._prepare_eval_hooks("claude", ["-p", "hi"], eval_dir, hook_file)
            self.assertEqual(claude_args[0], "--settings")
            self.assertTrue(Path(claude_args[1]).is_file())
            self.assertEqual(claude_env["AGENT_DLP_HOOK_FILE"], str(hook_file))

            codex_args, _ = agent_dlp._prepare_eval_hooks("codex", ["exec", "hi"], eval_dir, hook_file)
            self.assertEqual(codex_args[0], "-c")
            self.assertTrue(codex_args[1].startswith("notify="))

            report_path = root / "out" / "sr.json"
            with (
                patch("agent_dlp.stack.hook_state.eval_artifacts_dir", return_value=eval_dir),
                patch.object(agent_dlp, "_agent_command", return_value=["claude"]),
                patch.object(stack, "stack_lock", return_value=nullcontext()),
                patch.object(stack, "ensure"),
                patch.object(stack_stats, "stats_report", return_value={"uses_headroom": True, "headroom": None, "dlp": None}),
                patch.object(agent_dlp.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="")) as run_mock,
                redirect_stderr(StringIO()),
            ):
                sr_file = eval_dir / "self_report.md"
                sr_file.write_text("# Outcome\nOK\n", encoding="utf-8")
                rc = agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=report_path, self_report=True)
            self.assertEqual(rc, 0)
            claude_calls = [call for call in run_mock.call_args_list if call.args[0][0] == "claude"]
            self.assertEqual(len(claude_calls), 2)
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["agent_hook"]["self_report_path"], str(sr_file))


class EvalReportTests(unittest.TestCase):
    def test_eval_report_buckets_percentiles_headroom_and_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            events_file = root / "dlp-events.jsonl"
            rows = [
                {"outcome": "protected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 500, "scan_ms": 2.0, "redactions_total": 2, "by_kind": {"SECRET": 2}, "response_mime": "json", "placeholders_restored": 2, "decode_errors": 0, "sse_abort": False},
                {"outcome": "protected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 50_000, "scan_ms": 12.5, "redactions_total": 1, "by_kind": {"EMAIL_ADDRESS": 1}, "response_mime": "sse", "placeholders_restored": 1, "decode_errors": 0, "sse_abort": False},
                {"outcome": "protected", "endpoint": "api.anthropic.com/v1/messages", "request_bytes": 250_000, "scan_ms": 40.0, "redactions_total": 0, "by_kind": {}, "response_mime": "sse", "placeholders_restored": 0, "decode_errors": 0, "sse_abort": True},
                {"outcome": "protected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 2_000_000, "scan_ms": 80.0, "redactions_total": 3, "by_kind": {"SECRET": 3}, "response_mime": "other", "placeholders_restored": 0, "decode_errors": 1, "sse_abort": False},
                {"outcome": "rejected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 0, "scan_ms": 0.0, "redactions_total": 0, "by_kind": {}, "response_mime": None, "placeholders_restored": 0, "decode_errors": 0, "sse_abort": False},
            ]
            events_file.write_text(
                "\n".join([*(json.dumps(r) for r in rows), "corrupt-json", "[1,2,3]", ""]) + "\n",
                encoding="utf-8",
            )
            stats_file = root / "stats.json"
            stats_file.write_text(json.dumps({
                "headroom": {"totals": {
                    "requests": 10, "compressed": 8, "tokens_before": 10000, "tokens_saved": 1500,
                    "compression_pct": 15.0, "cache_hit_rate_pct": 90.0, "cache_read_tokens": 9000,
                    "new_input_tokens": 1000, "new_input_savings_pct": 12.0, "cache_busts": 0,
                    "saved_usd": 0.12, "cache_savings_usd": 0.08,
                }},
            }), encoding="utf-8")
            baseline_file = root / "baseline.json"
            baseline_file.write_text(json.dumps({
                "latency": {"overall": {"avg": 30.0, "p95": 70.0, "max": 75.0}},
                "redactions": {"total": 4},
                "restoration": {"placeholders_restored_total": 2, "fallback_events": 1},
                "headroom": {"totals": {"requests": 8, "tokens_saved": 1000, "cache_hit_rate_pct": 85.0}},
            }), encoding="utf-8")

            with redirect_stdout(json_out := StringIO()):
                rc = eval_report.main([str(events_file), "--stats", str(stats_file), "--compare", str(baseline_file), "--json"])
            self.assertEqual(rc, 0)
            report = json.loads(json_out.getvalue())
            self.assertEqual((report["events_total"], report["skipped_lines"]), (5, 2))
            self.assertEqual(report["outcomes"], {"protected": 4, "rejected": 1})
            self.assertEqual(report["redactions"]["total"], 6)
            self.assertEqual(report["redactions"]["by_kind"], {"EMAIL_ADDRESS": 1, "SECRET": 5})
            self.assertEqual(report["latency"]["overall"]["count"], 4)
            self.assertEqual(report["latency"]["overall"]["max"], 80.0)
            self.assertEqual(report["latency"]["by_size"]["<10KB"]["count"], 1)
            self.assertEqual(report["latency"]["by_size"]["10-100KB"]["count"], 1)
            self.assertEqual(report["latency"]["by_size"]["100KB-1MB"]["count"], 1)
            self.assertEqual(report["latency"]["by_size"][">1MB"]["count"], 1)
            self.assertEqual((report["restoration"]["placeholders_restored_total"], report["restoration"]["fallback_events"]), (3, 2))
            self.assertEqual(report["comparison"]["redactions_total"], {"baseline": 4, "current": 6, "delta": 2})
            self.assertEqual(report["comparison"]["headroom_cache_hit_rate_pct"]["delta"], 5.0)

            with redirect_stdout(text_out := StringIO()):
                self.assertEqual(eval_report.main([str(events_file), "--stats", str(stats_file), "--compare", str(baseline_file)]), 0)
            rendered = text_out.getvalue()
            self.assertIn("Events: 5 (skipped malformed: 2)", rendered)
            self.assertIn("Comparison vs baseline", rendered)
            self.assertIn("prefix_cache=90.0%", rendered)

            with redirect_stderr(err_out := StringIO()):
                self.assertEqual(eval_report.main([str(root / "missing.jsonl")]), 2)
            self.assertIn("eval_report:", err_out.getvalue())


class RuntimeHooksTests(unittest.TestCase):
    CANARY = "ghp_" + ("A1b2C3d4E5f6" * 3)

    def _invoke_cli(self, *argv: str, data: bytes = b"") -> tuple[int, str, str]:
        with (
            patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO(data))),
            redirect_stdout(out := StringIO()),
            redirect_stderr(err := StringIO()),
        ):
            code = agent_dlp.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_metrics_errors_preserve_hook_decisions(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "metrics.json"
            args = ("hook", "claude-code", "--mode", "enforce")
            for prompt in ("hello", self.CANARY):
                raw = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": prompt}).encode()
                baseline = self._invoke_cli(*args, data=raw)
                path.write_text('{"by_runtime":[],"by_category":null}', encoding="utf-8")
                with self.assertLogs("agent_dlp.hooks.engine") as logs:
                    self.assertEqual(self._invoke_cli(*args, "--metrics-file", str(path), data=raw), baseline)
                    with patch.object(Path, "replace", side_effect=PermissionError(self.CANARY)):
                        self.assertEqual(self._invoke_cli(*args, "--metrics-file", str(path), data=raw), baseline)
                self.assertNotIn(self.CANARY, str(logs.output))
                self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["by_runtime"], {"claude-code": 1})

    def test_metrics_merge_concurrent_processes(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import execute_hook_stream, record_hook_metric
        from agent_dlp.hooks.types import HookMode

        raw = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": self.CANARY}).encode()
        decision, _ = execute_hook_stream(
            DEFAULT_HOOK_REGISTRY.get("claude-code"), BytesIO(raw), scanner=Scanner(Policy()), mode=HookMode.ENFORCE,
        )
        with tempfile.TemporaryDirectory() as folder, ProcessPoolExecutor(3) as pool:
            path = Path(folder) / "metrics.json"
            jobs = [pool.submit(
                record_hook_metric, path, runtime="claude-code", event_name="UserPromptSubmit",
                decision=decision, elapsed_ms=1,
            ) for _ in range(24)]
            for job in jobs:
                job.result(timeout=30)
            data = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(data["total_events"], 24)
            self.assertEqual(data["by_runtime"], {"claude-code": 24})
            self.assertEqual(data["by_action"], {"deny": 24})
            self.assertTrue(decision.categories)
            self.assertEqual(data["by_category"], dict.fromkeys(decision.categories, 24))

    def test_builtin_adapters_events_envelope_isolation_and_strict_gating(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import execute_hook_stream
        from agent_dlp.hooks.types import DecisionKind, HookMode

        scanner = Scanner(Policy())
        username = os.environ.get("USERNAME") or os.environ.get("USER") or Path.home().name or "alice"
        user_path = f"/home/{username}/workspace/src/app.py"

        # Envelope isolation: cwd, transcript_path, and non-restricted Read file_path must not trigger USERNAME.
        for runtime in ("claude-code", "codex", "gemini-cli", "cursor", "opencode"):
            adapter = DEFAULT_HOOK_REGISTRY.get(runtime)
            event_name = "beforeReadFile" if runtime == "cursor" else "PreToolUse"
            read_payload = {
                "hook_event_name": event_name,
                "cwd": f"/home/{username}/workspace",
                "transcript_path": f"/home/{username}/.logs/session.jsonl",
                "tool_name": "Read",
                "tool_input": {"file_path": user_path},
            }
            decision, wire = execute_hook_stream(
                adapter, BytesIO(json.dumps(read_payload).encode()), scanner=scanner, mode=HookMode.ENFORCE,
            )
            self.assertEqual((runtime, decision.decision, decision.enforced_action, wire.exit_code), (runtime, DecisionKind.ALLOW, "allow", 0))
            self.assertNotIn("permissionDecision", wire.stdout)

        # Sensitive prompt in enforce vs monitor across all 5 runtimes.
        for runtime in ("claude-code", "codex", "gemini-cli", "cursor", "opencode"):
            adapter = DEFAULT_HOOK_REGISTRY.get(runtime)
            raw_prompt = json.dumps(adapter.sample_prompt_payload(f"Auth {self.CANARY}")).encode()
            dec_enf, wire_enf = execute_hook_stream(adapter, BytesIO(raw_prompt), scanner=scanner, mode=HookMode.ENFORCE)
            dec_mon, wire_mon = execute_hook_stream(adapter, BytesIO(raw_prompt), scanner=scanner, mode=HookMode.MONITOR)
            self.assertEqual(dec_enf.enforced_action, "deny")
            self.assertEqual(dec_mon.enforced_action, "allow")
            self.assertNotIn(self.CANARY, wire_enf.stdout + wire_enf.stderr + wire_mon.stdout)

        # Claude and Codex strict mode, lifecycle, post-tool withholding, and unsupported events.
        claude = DEFAULT_HOOK_REGISTRY.get("claude-code")
        codex = DEFAULT_HOOK_REGISTRY.get("codex")
        strict_claude, _ = execute_hook_stream(
            claude, BytesIO(json.dumps(claude.sample_prompt_payload("hi")).encode()), scanner=scanner, mode=HookMode.STRICT,
        )
        strict_codex, wire_codex_strict = execute_hook_stream(
            codex, BytesIO(json.dumps(codex.sample_prompt_payload("hi")).encode()), scanner=scanner, mode=HookMode.STRICT,
        )
        self.assertEqual(strict_claude.decision, DecisionKind.ALLOW)
        self.assertEqual(strict_codex.enforced_action, "deny")
        self.assertEqual(json.loads(wire_codex_strict.stdout)["decision"], "block")

        for ev in ("SessionStart", "SessionEnd"):
            dec_ev, wire_ev = execute_hook_stream(
                claude, BytesIO(json.dumps({"hook_event_name": ev}).encode()), scanner=scanner, mode=HookMode.ENFORCE,
            )
            self.assertEqual((dec_ev.decision, wire_ev.stdout), (DecisionKind.ALLOW, ""))

        post_dec, post_wire = execute_hook_stream(
            codex,
            BytesIO(json.dumps({"hook_event_name": "PostToolUse", "tool_output": {"stdout": self.CANARY}}).encode()),
            scanner=scanner,
            mode=HookMode.ENFORCE,
        )
        self.assertEqual(post_dec.enforced_action, "withhold")
        self.assertNotIn(self.CANARY, post_wire.stdout)
        self.assertIn("withheld", post_wire.stdout)

        unk_dec, _ = execute_hook_stream(
            claude, BytesIO(json.dumps({"hook_event_name": "FutureUnknownEvent"}).encode()), scanner=scanner, mode=HookMode.ENFORCE,
        )
        self.assertEqual((unk_dec.decision, unk_dec.enforced_action), (DecisionKind.UNSUPPORTED, "allow"))

    def test_extensible_registry_with_custom_adapter(self) -> None:
        from collections.abc import Mapping, Sequence

        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY, build_hook_command, parse_hook_command
        from agent_dlp.hooks.engine import execute_hook_stream
        from agent_dlp.hooks.lifecycle import inspect_hooks, install_hooks, uninstall_hooks
        from agent_dlp.hooks.types import (
            CapabilityManifest, EventCapability, EventKind, HookMode, NormalizedDecision, NormalizedEvent, WireResponse,
        )

        class WindsurfTestAdapter:
            runtime = "windsurf"

            def capabilities(self) -> CapabilityManifest:
                return CapabilityManifest(
                    runtime=self.runtime,
                    display_name="Windsurf",
                    qualification_tier="candidate",
                    min_qualified_version=None,
                    crash_fail_closed="unverified",
                    settings_relpath=(".codeium", "windsurf", "hooks.json"),
                    events=(
                        EventCapability(EventKind.USER_PROMPT_SUBMIT, can_block=True, coverage="candidate_prompt"),
                        EventCapability(EventKind.PRE_TOOL_USE, can_block=True, coverage="candidate_pre_tool"),
                    ),
                )

            def parse_event(self, payload: Mapping[str, Any]) -> NormalizedEvent:
                ev = EventKind.PRE_TOOL_USE if payload.get("event") == "pre_run_command" else EventKind.USER_PROMPT_SUBMIT
                text = str(payload.get("command") or payload.get("prompt") or "")
                return NormalizedEvent(self.runtime, ev, str(payload.get("event", "")), texts=(text,) if text else ())

            def format_response(self, event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse:
                return WireResponse(2 if decision.enforced_action != "allow" else 0, json.dumps(decision.to_dict()) + "\n")

            def sample_prompt_payload(self, prompt: str) -> dict[str, Any]:
                return {"event": "pre_user_prompt", "prompt": prompt}

            def merge_install_settings(
                self, existing: Mapping[str, Any], command_argv: Sequence[str], mode: HookMode,
            ) -> dict[str, Any]:
                return {**existing, "agent_dlp_command": build_hook_command(command_argv, self.runtime, mode)}

            def remove_install_settings(self, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
                out = dict(existing)
                removed = out.pop("agent_dlp_command", None) is not None
                return out, removed

            def inspect_installed(self, settings: Mapping[str, Any]) -> tuple[bool, HookMode | None, str | None]:
                cmd = settings.get("agent_dlp_command")
                parsed = parse_hook_command(cmd, self.runtime) if isinstance(cmd, str) else None
                return (True, parsed[1], parsed[0]) if parsed is not None else (False, None, None)

        custom = WindsurfTestAdapter()
        registry = DEFAULT_HOOK_REGISTRY.with_adapter(custom)
        self.assertIn("windsurf", registry.runtimes())
        _, wire = execute_hook_stream(
            registry.get("windsurf"),
            BytesIO(json.dumps({"event": "pre_run_command", "command": f"echo {self.CANARY}"}).encode()),
            scanner=Scanner(Policy()),
            mode=HookMode.ENFORCE,
        )
        self.assertEqual(wire.exit_code, 2)
        self.assertNotIn(self.CANARY, wire.stdout)
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            installed = install_hooks(custom, mode=HookMode.MONITOR, home=home)
            self.assertEqual(installed["state"], "verified")
            status = inspect_hooks(registry, runtime="windsurf", home=home, probe=True)
            self.assertEqual(status["runtimes"][0]["state"], "verified")
            removed = uninstall_hooks(custom, home=home)
            self.assertTrue(removed["changed"])

    def test_hook_arguments_errors_and_paths(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import evaluate_event, execute_hook_stream
        from agent_dlp.hooks.types import HookMode, ReasonCode

        scanner = Scanner(Policy())

        def action(runtime: str, payload: dict[str, Any]) -> tuple[str, ReasonCode]:
            adapter = DEFAULT_HOOK_REGISTRY.get(runtime)
            decision = evaluate_event(scanner, adapter, adapter.parse_event(payload), mode=HookMode.ENFORCE)
            return decision.enforced_action, decision.reason_code

        def claude_tool(tool_input: dict[str, Any]) -> tuple[str, ReasonCode]:
            return action("claude-code", {"hook_event_name": "PreToolUse", "tool_name": "x", "tool_input": tool_input})

        denied, allowed = ("deny", ReasonCode.SENSITIVE_CONTENT), ("allow", ReasonCode.NONE)
        restricted = ("deny", ReasonCode.RESTRICTED_PATH)
        secret_val = "Tr0ub4dor" + "Zeta9"
        for secret_input in ({"password": secret_val}, {"dbPassword": [secret_val]}, {"api_key": {"value": secret_val}}):
            self.assertEqual(claude_tool(secret_input), denied)
        for clean_input in ({"password": "$DB_PASSWORD"}, {"password": {"type": "string"}}, {"command": "cd /home/alice/p && make"}):
            self.assertEqual(claude_tool(clean_input), allowed)
        self.assertEqual(claude_tool({"command": "mail jane.doe@corp.com /home/alice"}), denied)
        for key in ("filePath", "absolute_path", "paths", "FileName"):
            self.assertEqual(claude_tool({key: "/srv/app/.env"}), restricted)
        opencode = {"event": "tool.execute.before", "tool": "read"}
        self.assertEqual(action("opencode", {**opencode, "args": {"filePath": "/srv/app/.env"}}), restricted)
        self.assertEqual(action("opencode", {**opencode, "args": {"filePath": "/home/alice/project/main.py"}}), allowed)

        for runtime in ("claude-code", "codex"):
            for event, field in (("UserPromptSubmit", "decision"), ("PreToolUse", "hookSpecificOutput")):
                _, wire = execute_hook_stream(
                    DEFAULT_HOOK_REGISTRY.get(runtime), BytesIO(json.dumps({"hook_event_name": event, "prompt": "x"}).encode()),
                    scanner=None, mode=HookMode.ENFORCE, policy_error=True,
                )
                self.assertEqual((wire.exit_code, next(iter(json.loads(wire.stdout)))), (0, field))
            _, wire = execute_hook_stream(
                DEFAULT_HOOK_REGISTRY.get(runtime), BytesIO(b"{bad"), scanner=None, mode=HookMode.ENFORCE, policy_error=True,
            )
            self.assertEqual(wire.exit_code, 2)

    def test_installed_command_keeps_policy_and_is_executed(self) -> None:
        from agent_dlp.hooks import lifecycle
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY, build_hook_command, parse_hook_command, split_hook_command
        from agent_dlp.hooks.types import HookMode

        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            policy = home / "team policy.toml"
            policy.write_text('[deny_terms]\nPROJECT = ["bluebird"]\n', encoding="utf-8")
            with chdir(home):
                code, out, err = self._invoke_cli(
                    "--dlp-policy-file", policy.name, "hooks", "install", "--runtime", "claude-code", "--mode", "enforce",
                    "--json", "--home", str(home),
                )
            self.assertEqual((code, err), (0, ""))
            argv = split_hook_command(json.loads(out)["command"])
            self.assertEqual(Path(argv[argv.index("--dlp-policy-file") + 1]).resolve(), policy.resolve())
            status = self._invoke_cli("hooks", "doctor", "--runtime", "claude-code", "--json", "--home", str(home))
            self.assertEqual((status[0], json.loads(status[1])["runtimes"][0]["state"]), (0, "verified"))
            prompt = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "ask bluebird"}).encode()
            code, out, _ = self._invoke_cli(*argv[argv.index("--dlp-policy-file"):], data=prompt)
            self.assertEqual((code, json.loads(out)["decision"]), (0, "block"))

            # An interpreter that cannot run the hook makes the installation degraded.
            broken = [sys.executable, "-c", "raise SystemExit(1)"]
            with patch.object(lifecycle, "resolve_hook_command_prefix", return_value=broken):
                code, out, _ = self._invoke_cli("hooks", "install", "--runtime", "codex", "--json", "--home", str(home))
            self.assertEqual((code, json.loads(out)["state"], json.loads(out)["issues"]), (1, "degraded", ["command_failed"]))
            missing = lifecycle.run_command_probe(
                DEFAULT_HOOK_REGISTRY.get("codex"), Scanner(Policy()), [str(home / "absent")], mode=HookMode.ENFORCE, cwd=home,
            )
            self.assertEqual(missing, "command_failed")

            code, _, _ = self._invoke_cli("hooks", "uninstall", "--runtime", "claude-code", "--home", str(home))
            self.assertEqual(code, 0)
            self.assertNotIn("bluebird", (home / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertNotIn("agent_dlp", (home / ".claude" / "settings.json").read_text(encoding="utf-8"))

            if os.name != "nt":
                linked = home / "venv" / "python"
                linked.parent.mkdir()
                linked.symlink_to(sys.executable)
                with patch.object(sys, "executable", str(linked)):
                    self.assertEqual(lifecycle.resolve_hook_command_prefix()[0], str(linked))
            command = build_hook_command(["other-tool", "--dlp-policy-file", "x"], "codex", HookMode.ENFORCE)
            self.assertIsNone(parse_hook_command(command, "codex"))

    def test_restricted_paths_and_input_fault_injection(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import execute_hook_stream, is_restricted_path
        from agent_dlp.hooks.types import DecisionKind, HookMode, ReasonCode

        for blocked in (".env", "/repo/.env.local", "dlp-policy.toml", ".ssh/id_ed25519", ".mitmproxy/mitmproxy-ca.pem", "tls.key", "home/.aws/credentials", "bad\x00path"):
            self.assertTrue(is_restricted_path(blocked), blocked)
        for allowed in (".env.example", ".env.template", "ca-bundle.pem", "src/main.py", ""):
            self.assertFalse(is_restricted_path(allowed), allowed)

        scanner = Scanner(Policy())
        claude = DEFAULT_HOOK_REGISTRY.get("claude-code")
        path_dec, _ = execute_hook_stream(
            claude,
            BytesIO(json.dumps({"hook_event_name": "PreToolUse", "tool_input": {"file_path": "/proj/.env.production"}}).encode()),
            scanner=scanner,
            mode=HookMode.ENFORCE,
        )
        self.assertEqual((path_dec.decision, path_dec.reason_code, path_dec.enforced_action), (DecisionKind.DENY, ReasonCode.RESTRICTED_PATH, "deny"))

        # Malformed, oversized, NUL, invalid UTF-8, array root, and deep nesting (65 and 1500 levels).
        deep_65 = ("{\"a\":" * 65 + "1" + "}" * 65).encode()
        deep_1500 = ("[" * 1500 + "1" + "]" * 1500).encode()
        fault_inputs = [
            (b"{bad", ReasonCode.INVALID_EVENT),
            (b"[1, 2]", ReasonCode.INVALID_EVENT),
            (b'{"a":"b\x00c"}', ReasonCode.INVALID_EVENT),
            (b"\xff\xfe", ReasonCode.INVALID_EVENT),
            (deep_65, ReasonCode.NESTING_TOO_DEEP),
            (deep_1500, ReasonCode.NESTING_TOO_DEEP),
        ]
        for raw, expected_code in fault_inputs:
            dec, wire = execute_hook_stream(claude, BytesIO(raw), scanner=scanner, mode=HookMode.ENFORCE)
            self.assertEqual((dec.status, dec.reason_code, dec.enforced_action), ("error", expected_code, "deny"))
            self.assertIn("permissionDecision", wire.stdout)
            self.assertEqual((wire.exit_code, wire.stderr), (2, "Agent DLP: check failed; blocked by enforce policy.\n"))

        oversized = b'{"hook_event_name":"UserPromptSubmit","prompt":"' + (b"x" * (8 * 1024 * 1024 + 32)) + b'"}'
        over_dec, _ = execute_hook_stream(claude, BytesIO(oversized), scanner=scanner, mode=HookMode.ENFORCE)
        self.assertEqual((over_dec.reason_code, over_dec.enforced_action), (ReasonCode.INPUT_TOO_LARGE, "deny"))

        # Scanner exception and corrupt policy fail safe without leaking secrets.
        with patch.object(Scanner, "detect_text", side_effect=RuntimeError(self.CANARY)):
            code, out, err = self._invoke_cli(
                "hook", "claude-code", "--mode", "enforce",
                data=json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": "hello"}).encode(),
            )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out)["decision"], "block")
            self.assertNotIn(self.CANARY, out + err)

        with tempfile.TemporaryDirectory() as folder:
            bad_policy = Path(folder) / "bad.toml"
            bad_policy.write_text("allow_terms = [", encoding="utf-8")
            metrics_path = Path(folder) / "metrics.json"
            code, out, err = self._invoke_cli(
                "--dlp-policy-file", str(bad_policy),
                "hook", "gemini-cli", "--mode", "enforce", "--metrics-file", str(metrics_path),
                data=json.dumps({"hook_event_name": "BeforeAgent", "prompt": f"hello {self.CANARY}"}).encode(),
            )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(out)["decision"], "deny")
            self.assertNotIn(self.CANARY, out + metrics_path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(metrics_path.read_text(encoding="utf-8"))["total_events"], 1)

    def test_cli_hooks_install_status_doctor_and_uninstall_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            claude_settings = home / ".claude" / "settings.json"
            claude_settings.parent.mkdir(parents=True)
            original = {
                "env": {"ANTHROPIC_API_KEY": self.CANARY},
                "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo user-hook"}]}]},
            }
            claude_settings.write_text(json.dumps(original), encoding="utf-8")

            # Dry-run preserves file on disk and never reveals existing env secrets.
            code, out, err = self._invoke_cli(
                "hooks", "install", "--runtime", "claude-code", "--mode", "enforce", "--dry-run", "--json", "--home", str(home),
            )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(json.loads(claude_settings.read_text(encoding="utf-8")), original)
            self.assertNotIn(self.CANARY, out)
            self.assertTrue(json.loads(out)["probe_passed"])

            # Live install for claude-code (onFailure=block) and codex (no onFailure, strict refused).
            code, out, _ = self._invoke_cli(
                "hooks", "install", "--runtime", "claude-code", "--mode", "enforce", "--json", "--home", str(home),
            )
            self.assertEqual(code, 0)
            saved_claude = json.loads(claude_settings.read_text(encoding="utf-8"))
            self.assertEqual(saved_claude["env"]["ANTHROPIC_API_KEY"], self.CANARY)
            self.assertEqual(saved_claude["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "echo user-hook")
            self.assertEqual(saved_claude["hooks"]["PreToolUse"][1]["hooks"][0]["onFailure"], "block")

            code, out, err = self._invoke_cli(
                "hooks", "install", "--runtime", "codex", "--mode", "strict", "--home", str(home),
            )
            self.assertEqual((code, out), (2, ""))
            self.assertIn("strict", err)

            code, _, _ = self._invoke_cli(
                "hooks", "install", "--runtime", "codex", "--mode", "enforce", "--home", str(home),
            )
            self.assertEqual(code, 0)
            saved_codex = json.loads((home / ".codex" / "hooks.json").read_text(encoding="utf-8"))
            self.assertNotIn("onFailure", saved_codex["hooks"]["PreToolUse"][0]["hooks"][0])

            # Status -> configured; doctor -> verified.
            code, out, _ = self._invoke_cli("hooks", "status", "--runtime", "claude-code", "--format", "json", "--home", str(home))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["runtimes"][0]["state"], "configured")

            code, out, _ = self._invoke_cli("hooks", "doctor", "--format", "json", "--home", str(home))
            self.assertEqual(code, 0)
            by_rt = {item["runtime"]: item for item in json.loads(out)["runtimes"]}
            self.assertEqual(by_rt["claude-code"]["state"], "verified")
            self.assertEqual(by_rt["codex"]["state"], "verified")
            self.assertEqual(by_rt["cursor"]["state"], "unconfigured")

            # Uninstall preserves user hook and env, and is idempotent.
            code, out, _ = self._invoke_cli("hooks", "uninstall", "--runtime", "claude-code", "--json", "--home", str(home))
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["changed"])
            after = json.loads(claude_settings.read_text(encoding="utf-8"))
            self.assertEqual(after, original)
            code, out, _ = self._invoke_cli("hooks", "uninstall", "--runtime", "claude-code", "--json", "--home", str(home))
            self.assertEqual(code, 0)
            self.assertFalse(json.loads(out)["changed"])

            # Broken settings JSON yields degraded doctor failure (exit 1).
            claude_settings.write_text("{broken", encoding="utf-8")
            code, out, _ = self._invoke_cli("hooks", "doctor", "--runtime", "claude-code", "--json", "--home", str(home))
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(out)["runtimes"][0]["state"], "degraded")

            # Candidate runtimes install/inspect/uninstall and human-readable text format.
            for runtime in ("gemini-cli", "cursor", "opencode"):
                code, out, _ = self._invoke_cli(
                    "hooks", "install", "--runtime", runtime, "--mode", "monitor", "--home", str(home),
                )
                self.assertEqual(code, 0)
                self.assertIn(f"install {runtime}:", out)
                code, out, _ = self._invoke_cli("hooks", "status", "--runtime", runtime, "--home", str(home))
                self.assertEqual(code, 0)
                self.assertIn("state=configured", out)
                code, out, _ = self._invoke_cli("hooks", "uninstall", "--runtime", runtime, "--home", str(home))
                self.assertEqual(code, 0)
                self.assertIn(f"uninstall {runtime}:", out)

    def test_hook_block_terms_and_media_images_decisions(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import execute_hook_stream
        from agent_dlp.hooks.types import DecisionKind, HookMode, ReasonCode

        term = "HookBlockedCodename"
        image_uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        scanner = Scanner(Policy(block_terms=(("RESTRICTED", term),), media_images="block"))
        claude = DEFAULT_HOOK_REGISTRY.get("claude-code")
        codex = DEFAULT_HOOK_REGISTRY.get("codex")

        for text, expected_reason in ((f"Prompt with {term}", ReasonCode.POLICY_BLOCKED), (f"See {image_uri}", ReasonCode.MEDIA_BLOCKED)):
            raw = json.dumps(claude.sample_prompt_payload(text)).encode("utf-8")
            dec_enf, wire_enf = execute_hook_stream(claude, BytesIO(raw), scanner=scanner, mode=HookMode.ENFORCE)
            dec_mon, wire_mon = execute_hook_stream(claude, BytesIO(raw), scanner=scanner, mode=HookMode.MONITOR)
            self.assertEqual((dec_enf.decision, dec_enf.reason_code, dec_enf.enforced_action), (DecisionKind.DENY, expected_reason, "deny"))
            self.assertEqual((dec_mon.decision, dec_mon.reason_code, dec_mon.enforced_action), (DecisionKind.DENY, expected_reason, "allow"))
            self.assertNotIn(term, wire_enf.stdout + wire_enf.stderr + wire_mon.stdout)
            self.assertNotIn(image_uri, wire_enf.stdout + wire_enf.stderr + wire_mon.stdout)

        post_raw = json.dumps({"hook_event_name": "PostToolUse", "tool_output": {"stdout": term}}).encode("utf-8")
        post_dec, post_wire = execute_hook_stream(codex, BytesIO(post_raw), scanner=scanner, mode=HookMode.ENFORCE)
        self.assertEqual((post_dec.decision, post_dec.reason_code, post_dec.enforced_action), (DecisionKind.DENY, ReasonCode.POLICY_BLOCKED, "withhold"))
        self.assertNotIn(term, post_wire.stdout)

    def test_hook_subprocess_runs_without_proxy_dependencies(self) -> None:
        script = (
            "import sys; from agent_dlp import cli; "
            "status = cli.main(); "
            "assert not {'agent_dlp.stack', 'agent_dlp.stack.manager', 'agent_dlp.diagnostics', 'psutil', 'mitmproxy'} & sys.modules.keys(); "
            "sys.exit(status)"
        )
        payload = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": f"leak {self.CANARY}"}).encode()
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        env.pop("DLP_CONFIG_FILE", None)
        result = run(  # noqa: S603
            [sys.executable, "-S", "-c", script, "hook", "claude-code", "--mode", "enforce"],
            input=payload, capture_output=True, check=False, env=env, timeout=15,
        )
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(json.loads(result.stdout.decode("utf-8"))["decision"], "block")
        self.assertNotIn(self.CANARY.encode(), result.stdout)


class NormalizationTests(unittest.TestCase):
    @staticmethod
    def _scanner() -> Scanner:
        return Scanner(Policy(scan_normalized_values=True, deny_terms=(("PROJECT", "office"),)))

    def test_projection_and_round_trip(self) -> None:
        from agent_dlp.dlp.normalization import INVISIBLE

        scanner = self._scanner()
        for value in ["o\ufb03ce", "\uff4fffice", *("of" + c + "fice" for c in INVISIBLE)]:
            payload = {"input": "prefix " + value + " suffix"}
            for _ in range(2):
                counts = RequestScanTelemetry()
                masked, mapping = scanner.sanitize(payload, telemetry=counts)
                self.assertEqual(counts.normalized_detections, 1)
                self.assertEqual(list(mapping.values()), [value])
                self.assertEqual(restore_json(masked, mapping), payload)
                token = next(iter(mapping))
                self.assertEqual(masked["input"], f"prefix {token} suffix")
                self.assertNotIn(value, repr(scanner.sanitize_cache))
        self.assertIn("normalized", scanner.detector_provenance().executed_layers)

    def test_composition_order_and_expansion(self) -> None:
        from agent_dlp.dlp.normalization import NormalizationBudget, inspection_view

        for source, expected, offsets in (
            ("x\ufb03!", "xffi!", [(0, 1), (1, 2), (1, 2), (1, 2), (2, 3)]),
            ("e\u200b\u0301!", "\xe9!", [(0, 3), (3, 4)]),
            ("\u1100\u1161\u11a8", "\uac01", [(0, 3)]),
            ("q\u0315\u0300", "q\u0300\u0315", [(0, 1), (2, 3), (1, 2)]),
        ):
            view = inspection_view(source, NormalizationBudget())
            assert view is not None
            self.assertEqual(view.text, expected)
            self.assertEqual(list(zip(view.starts, view.ends, strict=True)), offsets)
            span = view.project(Span(0, len(expected), "TEST", PRIO_SECRET))
            self.assertEqual((span.start, span.end), (0, len(source)))

    def test_differential(self) -> None:
        import hashlib
        import unicodedata

        from agent_dlp.dlp.normalization import INVISIBLE, NormalizationBudget, inspection_view

        chars = "AB12 !\u0301\u0327\u0315\u1100\u1161\u11a8\ufb03\uff21\u212b\u00e9\u09c7\u09be" + INVISIBLE
        for seed in range(500):
            sample = hashlib.sha256(seed.to_bytes(2)).digest()
            text = "".join(chars[b % len(chars)] for b in sample)
            view = inspection_view(text, NormalizationBudget())
            expected = unicodedata.normalize("NFKC", "".join(c for c in text if c not in INVISIBLE))
            self.assertEqual(view.text if view else text, expected)
            if view:
                self.assertEqual(len(view.starts), len(expected))
                for start, end in zip(view.starts, view.ends, strict=True):
                    self.assertTrue(0 <= start < end <= len(text))

    def test_clean_code_and_ascii_identity(self) -> None:
        from agent_dlp.dlp.normalization import NormalizationBudget, inspection_view

        with patch("agent_dlp.dlp.normalization._Builder", side_effect=AssertionError):
            self.assertIsNone(inspection_view("ascii " * 5000, NormalizationBudget()))
        view = inspection_view("\uff41bc", NormalizationBudget(map_bytes=0))
        assert view is not None
        self.assertIsInstance(view.starts, range)
        for text in ("print('hello')", "def caf\xe9(): return '\u65e5\u672c'", "x = '\u200d'", "\uff21 = 42"):
            self.assertEqual(Scanner(Policy()).detect_text(text), self._scanner().detect_text(text))

    def test_conformance_and_raw_coverage(self) -> None:
        raw = Scanner(Policy())
        active = Scanner(Policy(scan_normalized_values=True))
        for case in conformance.load_conformance_cases():
            if case.text.isascii() or not case.spans:
                self.assertEqual(raw.detect_text(case.text), active.detect_text(case.text), case.id)
        # A raw suffix can match independently after a zero-width separator.
        address = "first\u200blast@company.invalid"
        masked, mapping = active.sanitize({"input": address})
        self.assertNotIn("first", masked["input"])
        self.assertEqual(restore_json(masked, mapping), {"input": address})

    def test_secret_pii_and_sse(self) -> None:
        scanner = self._scanner()
        for text in ("alice\uff20company.invalid", "sk-\u200bproj-SyntheticTokenValue1234567890abcd"):
            clean, mapping = scanner.sanitize({"input": text})
            self.assertEqual(list(mapping.values()), [text])
            token = clean["input"]
            wire = CrossEventSseTests._encode_sse([
                (None, {"type": "response.output_text.delta", "delta": token[:14]}),
                (None, {"type": "response.output_text.delta", "delta": token[14:]}),
                (None, "[DONE]"),
            ])
            stream = SSE(mapping)
            restored = (stream(wire) + stream(b"")).decode()
            self.assertIn(text, restored)

    def test_overlap_preserved_and_exclusions(self) -> None:
        scanner = self._scanner()
        token = next(iter(scanner.sanitize({"input": "office"})[1]))
        payload = {"input": token + " of\u200bfice office"}
        masked, mapping = scanner.sanitize(payload)
        self.assertEqual(restore_json(masked, mapping), payload)
        self.assertIn(token, mapping.values())
        with self.assertRaises(SensitiveJsonField):
            scanner.sanitize({"model": "of\u200bfice"}, strict=True)
        for obj in ({"type": "thinking", "signature": "of\u200bfice"},
                    {"media_type": "image/png", "data": "of\u200bfice"}):
            self.assertTrue(scanner.sanitize(obj)[1])
            payload = {"messages": [{"role": "user", "content": [obj]}]}
            self.assertEqual(scanner.sanitize(payload), (payload, {}))

    def test_budgets_and_no_negative_cache(self) -> None:
        from agent_dlp.dlp.normalization import NormalizationBudget

        scanner = self._scanner()
        for limits in (NormalizationBudget(input_bytes=1), NormalizationBudget(map_bytes=2),
                       NormalizationBudget(output_bytes=2)):
            result = scanner.evaluate_text("of\u200bfice", normalization_budget=limits)
            self.assertEqual((result.status, result.incomplete_layers), ("incomplete", ("normalized",)))
        for text in ("\ufdfa" * 1000, "x" + "\u0300" * 257):
            with self.assertRaises(IncompleteEvaluation):
                scanner.sanitize({"input": text})
            self.assertIsNone(sanitize_text_input(scanner, text).output)
        self.assertFalse(scanner.sanitize_cache)
        with (
            patch("agent_dlp.dlp.engine.NormalizationBudget", return_value=NormalizationBudget(input_bytes=10)),
            self.assertRaises(IncompleteEvaluation),
        ):
            scanner.sanitize({"input": ["\uff41bc", "of\u200bfice"]})
        self.assertTrue(scanner.sanitize({"input": "of\u200bfice"})[1])

    def test_expansion_peak_and_failure_classification(self) -> None:
        import tracemalloc

        from agent_dlp.dlp.normalization import NormalizationBudget, NormalizationLimit, inspection_view

        text = "\ufdfa" * 100_000
        tracemalloc.start()
        try:
            with self.assertRaises(NormalizationLimit):
                inspection_view(text, NormalizationBudget(output_bytes=4096))
            self.assertLess(tracemalloc.get_traced_memory()[1], 1024 * 1024)
        finally:
            tracemalloc.stop()
        with patch("agent_dlp.dlp.engine.inspection_view", side_effect=RuntimeError):
            self.assertEqual(self._scanner().evaluate_text("clean").status, "failed")

    def test_config_legacy_inventory_and_execution(self) -> None:
        from agent_dlp.detectors import _compare, _export

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.toml"
            path.write_text("scan_normalized_values = true\n", encoding="utf-8")
            policy = load_policy(path)
            self.assertTrue(policy.scan_normalized_values)
            self.assertNotEqual(policy.fingerprint(), Policy().fingerprint())
            with patch.dict(os.environ, {"DLP_SCAN_NORMALIZED_VALUES": "0"}):
                self.assertFalse(load_policy(path).scan_normalized_values)
            with patch.dict(os.environ, {"DLP_SCAN_NORMALIZED_VALUES": "invalid"}), self.assertRaises(PolicyError):
                load_policy(path)
        inventory = _export()
        older = {k: v for k, v in inventory.items() if not k.startswith("normalization_")}
        self.assertTrue(_compare(older, inventory)["normalization_rules_changed"])
        scanner = Scanner(Policy(scan_encoded_values=True, scan_normalized_values=True))
        self.assertEqual(scanner.evaluate_text("clean").executed_layers[-2:], ("encoded", "normalized"))
        record = scanner.detector_provenance().to_dict()
        self.assertEqual(stack_dlp_stats.project_detector(record), record)
        with self.assertRaises(ValueError):
            stack_dlp_stats.project_detector({**record, "normalization_revision": 0})

    def test_proxy_and_hook_limits(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import execute_hook_stream
        from agent_dlp.hooks.types import HookMode

        scanner = self._scanner()
        excessive = "z" + "\u0301" * 300
        adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
        assert adapter is not None
        raw = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": excessive}).encode()
        decision, _ = execute_hook_stream(adapter, BytesIO(raw), scanner=scanner, mode=HookMode.ENFORCE)
        self.assertEqual(decision.enforced_action, "deny")

        async def scenario(folder: Path) -> None:
            addon = DLP(folder / "dlp-stats.json")
            addon.scanner = scanner
            addon.stats.reset(policy=scanner.policy, scanner=scanner)
            for value in ("of\u200bfice", "of\u200bfice", excessive):
                flow = FakeFlow(request=FakeRequest(content=json.dumps({"input": value}).encode()))
                await addon.request(cast(HTTPFlow, flow))
                if value == excessive:
                    assert flow.response is not None
                    self.assertEqual(flow.response.status_code, 422)
                    self.assertNotIn(flow.id, addon.mappings)
                else:
                    self.assertIsNone(flow.response)
            addon.stats._flush_pending()
            self.assertEqual(addon.stats.data["normalized_detections"], 2)
            self.assertEqual(addon.stats.data["normalization_incomplete"], 1)

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(scenario(Path(folder)))


class EncodedScanningTests(unittest.TestCase):
    """RFC-008 encoded-value detection, encoded policy terms, budgets, and safety invariants."""

    @staticmethod
    def _synthetic_pem() -> str:
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        body = "\n".join(["MIIE" + ("A" * 60) for _ in range(4)])
        footer = "-----END " + "RSA PRIVATE KEY-----"
        return f"{header}\n{body}\n{footer}\n"

    @staticmethod
    def _synthetic_provider_token() -> str:
        return "sk-" + "proj-" + "SyntheticTokenValue1234567890abcd"

    @staticmethod
    def _wrap_b64(encoded: str, width: int, indent: str = "") -> str:
        lines = [encoded[idx:idx + width] for idx in range(0, len(encoded), width)]
        return "\n".join(f"{indent}{line}" for line in lines)

    def test_proposal_a_canaries_and_json_sse_restoration(self) -> None:
        pem_b64 = base64.b64encode(self._synthetic_pem().encode("utf-8")).decode("ascii")
        env_blob = "password\t=\tSup3rS3cretV4lue!\r\n\t\r\n\t\r\n"
        env_b64 = base64.b64encode(env_blob.encode("utf-8")).decode("ascii")
        token_raw = ("token: " + self._synthetic_provider_token() + "\n").encode("utf-8")
        token_b64url = base64.urlsafe_b64encode(token_raw).decode("ascii").rstrip("=")
        hex_secret = ("api_key=" + "SyntheticHexSecret9876543210").encode("utf-8").hex()

        payload = {
            "messages": [{
                "role": "user",
                "content": (
                    f"client-key-data: {pem_b64}\n"
                    f"env_blob: {env_b64}\n"
                    f"url_token: https://host.example/api/v1/secrets/{token_b64url}\n"
                    f"hex_cfg: {hex_secret}"
                ),
            }],
        }

        # Off by default.
        default_scanner = Scanner(Policy())
        clean_off, map_off = default_scanner.sanitize(payload)
        self.assertEqual(map_off, {})
        self.assertEqual(clean_off, payload)

        # Enabled: all four encoded canaries detected and restored verbatim.
        scanner = Scanner(Policy(scan_encoded_values=True))
        telemetry = RequestScanTelemetry()
        masked, mapping = scanner.sanitize(payload, telemetry=telemetry)
        self.assertEqual(len(mapping), 4)
        self.assertEqual(telemetry.encoded_detections, 4)
        self.assertEqual(telemetry.encoded_scan_skipped, 0)
        rendered = masked["messages"][0]["content"]
        for raw_encoded in (pem_b64, env_b64, token_b64url, hex_secret):
            self.assertNotIn(raw_encoded, rendered)
        self.assertIn("https://host.example/api/v1/secrets/[REDACTED_SECRET_", rendered)
        self.assertEqual(restore_json(masked, mapping), payload)

        # SSE stream restoration returns the exact original encoded runs.
        snap_map, snap_keys, snap_max = scanner.restoration_snapshot(mapping)
        sse_wire = CrossEventSseTests._encode_sse([
            (None, {"type": "response.output_text.delta", "delta": rendered[:40]}),
            (None, {"type": "response.output_text.delta", "delta": rendered[40:]}),
            (None, "[DONE]"),
        ])
        stream = SSE(snap_map, sorted_keys=snap_keys, max_key_len=snap_max)
        sse_out = (stream(sse_wire) + stream(b"")).decode("utf-8")
        for raw_encoded in (pem_b64, env_b64, token_b64url, hex_secret):
            self.assertIn(raw_encoded, sse_out)

    def test_multiline_base64_and_url_slash_and_non_recursive_boundaries(self) -> None:
        pem_b64 = base64.b64encode(self._synthetic_pem().encode("utf-8")).decode("ascii")
        wrapped_64 = self._wrap_b64(pem_b64, 64)
        wrapped_76_yaml = "client-key-data: |\n" + self._wrap_b64(pem_b64, 76, indent="  ")
        single_token = base64.b64encode(
            ("password=" + "SingleLineSecretValue123456789012345678901").encode("utf-8"),
        ).decode("ascii")
        next_line_ident = "some_benign_snake_case_identifier_in_source_file_1234"
        adjacent_text = f"{single_token}\n{next_line_ident}"
        # Standard base64 containing '/' inside payload after a URL path prefix.
        slash_payload = base64.b64encode(
            ("api_key=" + "Token??WithSlashes??1234567890").encode("utf-8"),
        ).decode("ascii")
        self.assertIn("/", slash_payload)
        url_with_slash = f"https://example.invalid/a/b/c/{slash_payload}"
        # Double-encoded secret must NOT be decoded recursively.
        double_b64 = base64.b64encode(single_token.encode("utf-8")).decode("ascii")
        # Layer 2 PII (public IP) inside base64 must NOT trigger Proposal A.
        pii_b64 = base64.b64encode(b"release server 8.8.8.8 version 1.2.3.4 build metadata").decode("ascii")

        scanner = Scanner(Policy(scan_encoded_values=True))
        for sample, expected_original in (
            (wrapped_64, wrapped_64),
            (wrapped_76_yaml, self._wrap_b64(pem_b64, 76, indent="  ").lstrip()),
            (adjacent_text, single_token),
            (url_with_slash, slash_payload),
        ):
            masked, mapping = scanner.sanitize({"text": sample})
            self.assertEqual(len(mapping), 1, f"Expected 1 redaction for sample: {sample[:40]}")
            self.assertEqual(next(iter(mapping.values())), expected_original)
            self.assertEqual(restore_json(masked, mapping)["text"], sample)

        self.assertEqual(scanner.detect_text(double_b64), ())
        self.assertEqual(scanner.detect_text(pii_b64), ())

    def test_proposal_b_encoded_policy_terms_alignments_hex_percent_and_clamping(self) -> None:
        policy = Policy(
            scan_encoded_values=True,
            deny_terms=(("PROJECT", "Project Apollo"), ("CODE", "short")),
        )
        scanner = Scanner(policy)
        # All 3 base64 alignments (k = 0, 1, 2) plus case variants.
        for align in (0, 1, 2):
            for variant in ("Project Apollo", "project apollo", "PROJECT APOLLO"):
                raw = (b"X" * align) + variant.encode("utf-8") + b" trailing bytes!"
                for encoder in (base64.b64encode, base64.urlsafe_b64encode):
                    blob = encoder(raw).decode("ascii")
                    spans = scanner.detect_text(f"blob={blob}")
                    self.assertEqual(len(spans), 1)
                    self.assertEqual((spans[0].kind, spans[0].encoded), ("PROJECT", True))
                    self.assertEqual(f"blob={blob}"[spans[0].start:spans[0].end], blob)

        # Short (< 8 bytes) deny term does not generate encoded variants.
        short_b64 = base64.b64encode(b"prefix short suffix").decode("ascii")
        self.assertEqual(scanner.detect_text(short_b64), ())

        # Hex (lower + upper) extends to enclosing hex run.
        hex_blob = ("0011" + b"Project Apollo".hex() + "2233")
        for sample in (hex_blob, hex_blob.upper()):
            spans = scanner.detect_text(f"hex={sample}")
            self.assertEqual(len(spans), 1)
            self.assertEqual(f"hex={sample}"[spans[0].start:spans[0].end], sample)

        # Percent-encoding masks ONLY the matched variant span, not the whole URL/query string.
        url = "https://example.invalid/search?q=Project%20Apollo&page=2&sort=asc"
        masked, mapping = scanner.sanitize({"text": url})
        self.assertEqual(list(mapping.values()), ["Project%20Apollo"])
        self.assertIn("?q=[REDACTED_PROJECT_", masked["text"])
        self.assertTrue(masked["text"].endswith("&page=2&sort=asc"))
        self.assertEqual(restore_json(masked, mapping)["text"], url)

        # Oversized base64 blob containing a policy term is clamped to <= max_original_bytes (no HTTP 422).
        small_scanner = Scanner(policy, max_original_bytes=128)
        core_b64 = base64.b64encode(b"Project Apollo").decode("ascii").rstrip("=")
        huge_blob = ("A" * 200) + core_b64 + ("B" * 200)
        masked_huge, map_huge = small_scanner.sanitize({"text": huge_blob})
        self.assertEqual(len(map_huge), 1)
        self.assertLessEqual(len(next(iter(map_huge.values())).encode("utf-8")), 128)
        self.assertEqual(restore_json(masked_huge, map_huge)["text"], huge_blob)

    def test_clean_code_and_multimodal_false_positives_zero_findings(self) -> None:
        png_bytes = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) + b"tEXtAuthor\x00Project Apollo"
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        pdf_b64 = base64.b64encode(b"%PDF-1.7\n%Project Apollo\n" + bytes(range(128, 256))).decode("ascii")
        sha1 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        sha256 = "0123456789abcdef" * 4
        sha512_b64 = base64.b64encode(bytes(range(64))).decode("ascii")
        benign_utf8 = base64.b64encode(("Zażółć gęślą jaźń " * 8).encode("utf-8")).decode("ascii")
        source_map = "AAAA,SAAS,IAAI,CAAC,IAAI,EAAE,CAAC,IAAI,CAAC,IAAI,EAAE,CAAC"
        clean_samples = [
            f"data:image/png;base64,{png_b64}",
            f"data:font/woff2;base64,{png_b64}",
            f"data:audio/mpeg;base64,{png_b64}",
            f"data:application/pdf;base64,{pdf_b64}",
            f"integrity = \"sha512-{sha512_b64}\"",
            f"commit {sha1} tree {sha256}",
            "550e8400-e29b-41d4-a716-446655440000 6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            f"//# sourceMappingURL=data:application/json;base64,{benign_utf8}",
            source_map,
            "function min(a,b){return a.map(x=>x.toString(36)).join('_');}",
        ]
        policy = Policy(scan_encoded_values=True, deny_terms=(("PROJECT", "Project Apollo"),))
        scanner = Scanner(policy)
        for sample in clean_samples:
            telemetry = RequestScanTelemetry()
            masked, mapping = scanner.sanitize({"text": sample}, telemetry=telemetry)
            self.assertEqual(mapping, {}, f"Unexpected redaction on clean sample: {sample[:40]}")
            self.assertEqual(telemetry.encoded_scan_skipped, 0)
            self.assertEqual(masked["text"], sample)

        # Multimodal Anthropic/Gemini binary media containers + thinking signature are skipped safely.
        text_secret_b64 = base64.b64encode(("api_key=" + "SyntheticTextMediaSecret12345").encode("utf-8")).decode("ascii")
        multimodal_payload = {
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}},
                    {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": pdf_b64}},
                    {"type": "thinking", "thinking": "safe note", "signature": png_b64},
                    {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": text_secret_b64}},
                ],
            }],
            "contents": [{
                "parts": [
                    {"inlineData": {"mimeType": "image/png", "data": png_b64}},
                    {"inline_data": {"mime_type": "audio/mpeg", "data": png_b64}},
                ],
            }],
        }
        telemetry = RequestScanTelemetry()
        masked_mm, map_mm = scanner.sanitize(multimodal_payload, telemetry=telemetry)
        self.assertEqual(list(map_mm.values()), [text_secret_b64])
        self.assertEqual(telemetry.encoded_detections, 1)
        self.assertEqual(telemetry.encoded_scan_skipped, 0)
        self.assertEqual(masked_mm["messages"][0]["content"][0]["source"]["data"], png_b64)
        self.assertEqual(masked_mm["messages"][0]["content"][1]["source"]["data"], pdf_b64)
        self.assertEqual(masked_mm["messages"][0]["content"][2]["signature"], png_b64)
        self.assertEqual(masked_mm["contents"][0]["parts"][0]["inlineData"]["data"], png_b64)
        self.assertEqual(masked_mm["contents"][0]["parts"][1]["inline_data"]["data"], png_b64)

    def test_budget_exhaustion_does_not_poison_cache_and_isolates_strict_and_raw_noise(self) -> None:
        scanner = Scanner(Policy(scan_encoded_values=True))
        secret_b64 = base64.b64encode(("password=" + "TrailingBudgetSecret123456").encode("utf-8")).decode("ascii")
        benign_printable = base64.b64encode(b"benign printable text run for budget test 0123456789").decode("ascii")

        # 1. Non-printable binary/hash noise (>256 raw matches) must NOT starve genuine secret at the end.
        noisy_binary = base64.b64encode(bytes(range(128, 176))).decode("ascii")
        sha256_noise = "0123456789abcdef" * 4
        noisy_payload = {
            "messages": [
                {"role": "user", "content": " ".join([noisy_binary, sha256_noise] * 200)},
                {"role": "user", "content": f"tail={secret_b64}"},
            ],
        }
        t_noise = RequestScanTelemetry()
        _, map_noise = scanner.sanitize(noisy_payload, telemetry=t_noise)
        self.assertEqual(list(map_noise.values()), [secret_b64])
        self.assertEqual(t_noise.encoded_scan_skipped, 0)

        # 2. Exhausting rescanned-run budget skips tail leaf without poisoning sanitize_cache.
        scanner2 = Scanner(Policy(scan_encoded_values=True))
        tail_leaf = f"important_tail={secret_b64}"
        exhausting_payload = {
            "messages": [
                {"role": "user", "content": " ".join([benign_printable] * (MAX_RESCANNED_RUNS_PER_REQUEST + 2))},
                {"role": "user", "content": tail_leaf},
            ],
        }
        t1 = RequestScanTelemetry()
        _, map1 = scanner2.sanitize(exhausting_payload, telemetry=t1)
        self.assertEqual(map1, {})
        self.assertGreater(t1.encoded_scan_skipped, 0)

        # Turn 2 resends the exact same tail leaf with ample budget: must NOT hit a poisoned empty cache.
        t2 = RequestScanTelemetry()
        _, map2 = scanner2.sanitize({"messages": [{"role": "user", "content": tail_leaf}]}, telemetry=t2)
        self.assertEqual(list(map2.values()), [secret_b64])
        self.assertEqual(t2.encoded_detections, 1)
        self.assertEqual(t2.encoded_scan_skipped, 0)

        # 3. Oversized printable candidate (> max_encoded_bytes) is skipped via encoded_scan_skipped, not BudgetExceeded.
        oversized_printable = base64.b64encode(b"A" * 210_000).decode("ascii")
        self.assertGreater(len(oversized_printable), MAX_ENCODED_CANDIDATE_BYTES)
        t_big = RequestScanTelemetry()
        _, map_big = scanner2.sanitize({"text": oversized_printable}, telemetry=t_big)
        self.assertEqual(map_big, {})
        self.assertEqual(t_big.encoded_scan_skipped, 1)

        # 4. strict=True _check_preserved pre-pass is isolated from leaf sanitization budget.
        strict_payload = {
            "messages": [
                {"role": "user", "content": " ".join([benign_printable] * 200)},
                {"role": "user", "content": f"strict_tail={secret_b64}"},
            ],
        }
        _, map_strict = Scanner(Policy(scan_encoded_values=True)).sanitize(strict_payload, strict=True)
        self.assertEqual(list(map_strict.values()), [secret_b64])

    def test_policy_env_provenance_cli_hooks_and_proxy_stats_plumbing(self) -> None:
        # Policy TOML, env override, fingerprint, and provenance.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pol_path = root / "dlp-policy.toml"
            pol_path.write_text("scan_encoded_values = true\n", encoding="utf-8")
            pol_on = load_policy(pol_path)
            self.assertTrue(pol_on.scan_encoded_values)
            self.assertNotEqual(pol_on.fingerprint(), Policy().fingerprint())
            with patch.dict(os.environ, {"DLP_SCAN_ENCODED_VALUES": "0"}):
                self.assertFalse(load_policy(pol_path).scan_encoded_values)
            with patch.dict(os.environ, {"DLP_SCAN_ENCODED_VALUES": "notabool"}), self.assertRaises(PolicyError):
                load_policy(pol_path)

            scanner = Scanner(pol_on)
            self.assertIn("encoded", scanner.detector_provenance().enabled_layers)
            self.assertNotIn("encoded", Scanner(Policy()).detector_provenance().enabled_layers)

            # Standalone CLI fails closed as indeterminate on encoded budget exhaustion.
            benign_run = base64.b64encode(b"benign printable text run for cli exhaustion 0123456").decode("ascii")
            exhaust_text = " ".join([benign_run] * (MAX_RESCANNED_RUNS_PER_REQUEST + 3))
            rep = scan_text_input(scanner, exhaust_text)
            self.assertEqual((rep.status, rep.decision), ("error", "indeterminate"))
            self.assertEqual(rep.errors[0].code, "incomplete_evaluation")
            assert rep.detector is not None
            self.assertEqual(rep.detector.incomplete_layers, ("encoded",))
            projected = stack_dlp_stats.project_detector(rep.detector.to_dict())
            self.assertEqual(projected["incomplete_layers"], ["encoded"])
            self.assertNotIn("encoded", projected["executed_layers"])
            self.assertIsNone(sanitize_text_input(scanner, exhaust_text).output)

            # Runtime hooks fail closed on encoded budget exhaustion in enforce mode.
            from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
            from agent_dlp.hooks.engine import execute_hook_stream
            from agent_dlp.hooks.types import DecisionKind, HookMode

            adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
            assert adapter is not None
            raw_event = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": exhaust_text}).encode("utf-8")
            decision, _ = execute_hook_stream(adapter, BytesIO(raw_event), scanner=scanner, mode=HookMode.ENFORCE)
            self.assertEqual((decision.status, decision.decision, decision.enforced_action), ("error", DecisionKind.INDETERMINATE, "deny"))

            # Proxy DLPStats counts encoded_detections on both cache miss AND cache hit, not on failed flows.
            async def run_proxy_turns() -> tuple[dict[str, Any], dict[str, Any]]:
                stats_file = root / "dlp-stats.json"
                addon = DLP(stats_file)
                addon.scanner = Scanner(pol_on)
                addon.stats.reset(policy=pol_on, scanner=addon.scanner)
                secret_b64 = base64.b64encode(("password=" + "ProxyEncodedSecret12345").encode("utf-8")).decode("ascii")
                body = json.dumps({"input": f"cfg={secret_b64}"}).encode("utf-8")
                for _ in range(2):
                    flow = FakeFlow(request=FakeRequest(content=body))
                    await addon.request(cast(HTTPFlow, flow))
                    self.assertIsNone(flow.response)
                # Failed flow must not increment encoded_detections.
                bad_flow = FakeFlow(request=FakeRequest(content=body))
                with patch.object(addon, "forward", side_effect=RuntimeError("boom")):
                    await addon.request(cast(HTTPFlow, bad_flow))
                addon.stats._flush_pending()
                cfg = replace(DEFAULT_CONFIG, state_dir=root)
                return dict(addon.stats.data), stack_stats.stats_report(config=cfg)

            raw_stats, report = asyncio.run(run_proxy_turns())
            self.assertEqual(raw_stats["encoded_detections"], 2)
            self.assertEqual(raw_stats["encoded_scan_skipped"], 0)
            self.assertTrue(raw_stats["policy"]["scan_encoded_values"])
            self.assertEqual(report["dlp"]["encoded_detections"], 2)
            self.assertTrue(report["dlp"]["policy"]["scan_encoded_values"])

            from agent_dlp.stack.telemetry_diff import diff_dlp as _diff_dlp

            diff = _diff_dlp(None, report["dlp"])
            assert diff is not None
            self.assertEqual(diff["encoded_detections"], 2)

    def test_encoded_redos_and_budget_limits_stay_within_latency_budget(self) -> None:
        many_terms = tuple(("TERM", f"SensitiveTerm_{idx:04d}") for idx in range(MAX_POLICY_VARIANT_TERMS + 20))
        scanner = Scanner(Policy(scan_encoded_values=True, deny_terms=many_terms))
        self.assertEqual(len(scanner._encoded_policy.base64_patterns), 1)
        adversarial = [
            ("A" * 50_000) + "====",
            ("A+" * 10_000) + ("_-" * 10_000),
            "a" * 100_001,
            ("Zm9vYmFy" * 4 + " ") * (MAX_RAW_CANDIDATES_PER_REQUEST + 500),
            ("  " + ("A" * 64) + "\n") * 200 + "  not_base64!\n",
            base64.b64encode(b"B" * 220_000).decode("ascii"),
            base64.b64encode(b"C" * 10_000).decode("ascii") + " " * 2,
        ]
        start = time.perf_counter()
        skipped_total = 0
        for blob in adversarial:
            telemetry = RequestScanTelemetry()
            scanner.sanitize({"text": blob}, telemetry=telemetry)
            skipped_total += telemetry.encoded_scan_skipped
        elapsed = time.perf_counter() - start
        self.assertGreater(skipped_total, 0)
        self.assertLess(elapsed, 1.5, f"Encoded adversarial scan exceeded 1.5s budget: {elapsed:.3f}s")
        self.assertEqual(
            (
                MAX_DECODED_BYTES_PER_REQUEST,
                MAX_ENCODED_CANDIDATE_BYTES,
                MAX_RESCANNED_RUNS_PER_REQUEST,
                MAX_RAW_CANDIDATES_PER_REQUEST,
            ),
            (2 * 1024 * 1024, 256 * 1024, 256, 8192),
        )
        # Direct budget unit check for decoded-byte cap and invalid prefix.
        tiny_budget = EncodedScanBudget(max_decoded_bytes=16)
        self.assertFalse(tiny_budget.can_rescan(32))
        self.assertEqual(tiny_budget.skipped, 1)
        self.assertIsNone(encoded_module._decode_utf8_prefix(b"\xff\xfe\xfd\xfc"))

    def test_encoded_block_terms_prioritized_and_block(self) -> None:
        import base64

        block_term = "UltraBlockedEncodedTerm"
        encoded_b64 = base64.b64encode(block_term.encode("utf-8")).decode("ascii")
        filler_deny = tuple(("PROJECT", f"FillerTermNumber{i:04d}") for i in range(MAX_POLICY_VARIANT_TERMS))
        scanner = Scanner(Policy(
            scan_encoded_values=True,
            block_terms=(("RESTRICTED", block_term),),
            deny_terms=filler_deny,
        ))
        with self.assertRaises(PolicyBlocked) as err:
            scanner.sanitize({"messages": [{"role": "user", "content": f"Blob {encoded_b64}"}]})
        self.assertEqual(err.exception.reason, "policy_blocked")
        self.assertNotIn(block_term, str(err.exception))
        self.assertEqual(scanner.vault_metrics().minted_total, 0)
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({"password": encoded_b64})


class ProxyModuleTests(unittest.TestCase):
    def test_events_helpers_and_serialization(self) -> None:
        self.assertIsNone(proxy_events.event_mime(""))
        self.assertEqual(proxy_events.event_mime("text/event-stream"), "sse")
        self.assertEqual(proxy_events.event_mime("application/json"), "json")
        self.assertEqual(proxy_events.event_mime("application/problem+json"), "json")
        self.assertEqual(proxy_events.event_mime("text/plain"), "other")
        self.assertIsNone(proxy_events.explain_reason(None))
        self.assertIsNone(proxy_events.explain_reason("unknown_reason"))
        required_codes = (
            "request_too_large", "body_encoding", "sensitive_field", "mapping_budget",
            "capacity_exceeded", "incomplete_evaluation", "sanitize_error",
            "websocket_upgrade", "method", "transport", "content_type",
            "content_encoding", "trailers", "unsupported",
            "path_length", "ambiguous_route", "scanner_unavailable", "cancelled", "flow_error",
            "session_revoked", "restoration_limit", "restoration_failed", "malformed_stream",
            "truncated_compressed_body", "trailing_compressed_data",
            "invalid_compressed_body", "unsupported_content_encoding",
            "policy_blocked", "media_blocked",
        )
        for code in required_codes:
            info = proxy_events.explain_reason(code)
            self.assertIsNotNone(info, code)
            assert info is not None
            self.assertTrue(info.explanation)
            self.assertTrue(info.next_step)
        event = proxy_events.FlowEvent(
            outcome=RequestOutcome.PROTECTED.value,
            endpoint="api.openai.com/v1/responses",
            status=200,
            request_bytes=64,
            scan_ms=1.234,
            redactions_total=2,
            by_kind={"SECRET": 1, "EMAIL": 1},
            response_mime="sse",
            placeholders_restored=2,
        )
        raw = proxy_events.serialize_event(event, session_started_at="2026-12-23T00:00:00Z", vault_entries=5)
        self.assertTrue(raw.endswith("\n"))
        parsed = json.loads(raw)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["scan_ms"], 1.23)
        self.assertEqual(parsed["by_kind"], {"EMAIL": 1, "SECRET": 1})
        self.assertEqual(parsed["vault_entries"], 5)
        self.assertNotIn("reason_explanation", parsed)
        self.assertNotIn("reason_next_step", parsed)
        blocked_event = proxy_events.FlowEvent(
            outcome=RequestOutcome.FAILED.value,
            endpoint="api.openai.com/v1/responses",
            status=422,
            reason="sensitive_field",
        )
        blocked_parsed = json.loads(
            proxy_events.serialize_event(blocked_event, session_started_at="2026-12-23T00:00:00Z", vault_entries=0)
        )
        self.assertEqual(blocked_parsed["reason_explanation"], proxy_events.REASON_EXPLANATIONS["sensitive_field"].explanation)
        self.assertEqual(blocked_parsed["reason_next_step"], proxy_events.REASON_EXPLANATIONS["sensitive_field"].next_step)

    def test_stats_tracks_blocked_by_reason_and_renders_explanations(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stats_path = root / "dlp-stats.json"
            stats = DLPStats(stats_path)
            stats.record_outcome(RequestOutcome.REJECTED, reason="method", status=415)
            stats.record_outcome(RequestOutcome.FAILED, reason="mapping_budget", status=413)
            self.assertEqual(stats.data["blocked_by_reason"], {"mapping_budget": 1})
            rendered = "\n".join(format_dlp_stats(stats_path))
            self.assertIn("Blocked reasons: mapping_budget=1", rendered)
            self.assertIn("Reason explanations:", rendered)
            self.assertIn("mapping_budget:", rendered)
            self.assertIn("method:", rendered)
            cfg = replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=root)
            report = stack_stats.stats_report(config=cfg)
            self.assertEqual(report["dlp"]["blocked_by_reason"], {"mapping_budget": 1})
            self.assertEqual(set(report["dlp"]["reason_explanations"]), {"mapping_budget", "method"})
            # Legacy stats files without blocked_by_reason remain valid.
            legacy = dict(stats.data)
            legacy.pop("blocked_by_reason", None)
            stats_path.write_text(json.dumps(legacy), encoding="utf-8")
            legacy_report = stack_stats.stats_report(config=cfg)
            self.assertEqual(legacy_report["dlp"]["blocked_by_reason"], {})
            self.assertEqual(set(legacy_report["dlp"]["reason_explanations"]), {"method"})

    def test_resource_budget_and_metrics_formatting(self) -> None:
        admission = proxy_resource_budget.ScanAdmission(max_active=2, max_queued=3, max_pending_bytes=500)
        inflight = proxy_resource_budget.ResourceBudget(100)
        snapshots = proxy_resource_budget.ResourceBudget(60)
        self.assertTrue(inflight.reserve(40))
        self.assertFalse(inflight.reserve(70))
        inflight.release(0)
        inflight.release(10)
        lost = {"[REDACTED_SECRET_1]"}
        reserved = proxy_resource_budget.reserve_snapshot_budget(snapshots, {"[REDACTED_SECRET_2]": "val"}, lost)
        self.assertGreater(reserved, 0)
        metrics = proxy_resource_budget.format_resource_metrics(admission, inflight, snapshots)
        self.assertEqual(metrics["inflight_mapping_bytes"], 30)
        self.assertEqual(metrics["inflight_mapping_peak_bytes"], 40)
        self.assertEqual(metrics["restoration_snapshot_bytes"], reserved)
        self.assertEqual(metrics["overload_rejections"], 1)
        inflight.reset()
        snapshots.reset()
        self.assertEqual(inflight.snapshot(), (0, 0, 100, 0))

    def test_telemetry_flow_meta_and_terminal_event_helpers(self) -> None:
        mapping = {"[REDACTED_SECRET_1]": "s1", "[REDACTED_LITERAL_1]": "lit"}
        meta = proxy_telemetry.build_flow_meta(
            endpoint="api.openai.com/v1/responses",
            request_bytes=128,
            scan_ms=2.5,
            mapping=mapping,
        )
        self.assertEqual(meta["redactions_total"], 1)
        self.assertEqual(meta["by_kind"], {"SECRET": 1})
        self.assertIsNone(
            proxy_telemetry.build_terminal_event(False, meta, status=200, mime="application/json", result=proxy_telemetry.Restoration())
        )
        event = proxy_telemetry.build_terminal_event(
            True, meta, status=200, mime="text/event-stream", result=proxy_telemetry.Restoration(placeholders=1),
        )
        assert event is not None
        self.assertEqual(event.response_mime, "sse")
        self.assertEqual(event.placeholders_restored, 1)

    def test_request_handler_failure_classification_and_compression_only(self) -> None:
        cases = (
            (proxy_transport.RequestTooLarge(), 413, "request_too_large"),
            (proxy_transport.BodyEncodingError("bad"), 422, "body_encoding"),
            (proxy_resource_budget.CapacityExceeded("full"), 503, "capacity_exceeded"),
            (RuntimeError("boom"), 422, "sanitize_error"),
        )
        for exc, status, reason in cases:
            got_status, _, got_reason = proxy_request_handler.classify_protection_failure(exc)
            self.assertEqual((got_status, got_reason), (status, reason))

        req = Request.make("POST", "https://api.openai.com/v1/responses", b'{"ok":true}', {"content-type": "application/json"})
        err = asyncio.run(proxy_request_handler.prepare_compression_only(req, 8782, None, proxy_transport.prepare_origin))
        self.assertIsNone(err)
        bad_req = Request.make("POST", "https://api.openai.com/v1/responses", b"{not-json", {"content-type": "application/json"})
        bad_err = asyncio.run(proxy_request_handler.prepare_compression_only(bad_req, 8782, None, proxy_transport.prepare_origin))
        assert bad_err is not None
        self.assertEqual(bad_err.status_code, 422)

    def test_transport_and_response_handler_helpers(self) -> None:
        req = Request.make("POST", "https://api.openai.com/v1/responses", b"{}", {"content-length": "2"})
        self.assertEqual(proxy_transport.declared_content_length(req), 2)
        req.headers["content-length"] = "invalid"
        self.assertIsNone(proxy_transport.declared_content_length(req))
        self.assertEqual(proxy_transport.client_http_version(req), "HTTP/1.1")
        req.http_version = "HTTP/2"
        self.assertEqual(proxy_transport.client_http_version(req), "HTTP/2.0")
        resp = Response.make(200, b"{}")
        proxy_transport.write_restoration_error(resp, "session_revoked")
        self.assertEqual(resp.status_code, 502)
        self.assertEqual(json.loads(resp.content or b""), {"error": {"code": "session_revoked"}})
        self.assertIsNone(proxy_response_handler.terminal_at_disconnect(resp))
        self.assertEqual(proxy_response_handler.finish_stream(resp), proxy_telemetry.Restoration())
        copied, keys, max_len = proxy_response_handler.restoration_snapshot(None, {"b": "2", "aa": "1"})
        self.assertEqual((copied, keys, max_len), ({"b": "2", "aa": "1"}, ("aa", "b"), 2))


def _selected_suite(
    classes: Sequence[type[unittest.TestCase]], selectors: Sequence[str], parser: argparse.ArgumentParser,
) -> unittest.TestSuite:
    loader = unittest.defaultTestLoader
    requested = set(selectors)
    remaining = set(requested)
    suite = unittest.TestSuite()
    for cls in classes:
        remaining.discard(cls.__name__)
        for method in loader.getTestCaseNames(cls):
            qualified = f"{cls.__name__}.{method}"
            remaining.discard(qualified)
            if not requested or cls.__name__ in requested or qualified in requested:
                suite.addTest(cls(method))
    if remaining:
        parser.error(f"unknown or unavailable --case: {', '.join(sorted(remaining))}")
    return suite


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport-only", action="store_true")
    parser.add_argument("--with-prose-ner", action="store_true")
    parser.add_argument("--quiet", action="store_true", help="Summarize results and show failing test output")
    parser.add_argument(
        "--case",
        action="append",
        default=[],
        metavar="TEST",
        help="Run Class or Class.test_method (repeatable)",
    )
    args = parser.parse_args(argv)
    classes: list[type[unittest.TestCase]] = [
        ProxyModuleTests, TransportTests, CrossEventSseTests, StreamCoverageTests, DlpHookTests,
    ]
    if not args.transport_only:
        classes.extend((
            AgentCliTests, LocalScannerTests, RuntimeConfigTests, RouteRegistryTests, LifecycleTests,
            CodeFirstScannerTests, CredentialCoverageTests, NormalizationTests, EncodedScanningTests, PolicyLoadingTests, BenchmarkHarnessTests, RegressionGateTests,
            TokenMetricTests, CodingFidelityTests, DetectorAccuracyTests, DetectorIdentityTests, DetectorConformanceTests, LeakCorpusTests,
            QualityGateTests, RepositoryToolTests,
            SessionReportTests, SkillPackageTests, EvalReportTests, SessionAnalysisTests, CodexCompletionTests,
            RuntimeHooksTests,
        ))
    if args.with_prose_ner:
        classes.append(ProseNerTests)
    tests = _selected_suite(classes, args.case, parser)
    operational_keys = {
        *ENV_KEYS.values(), "DLP_CONFIG_FILE", SNAPSHOT_ENV, POLICY_FINGERPRINT_ENV,
        "DLP_POLICY_FILE", "DLP_SCAN_NORMALIZED_VALUES", "DLP_SCAN_ENCODED_VALUES", "DLP_PROSE_NER", "DLP_ONNX",
        "DLP_PROSE_EN_MODEL", "DLP_PROSE_PL_MODEL",
    }
    env = {key: value for key, value in os.environ.items() if key not in operational_keys}
    with (
        tempfile.TemporaryDirectory() as folder,
        patch.dict(os.environ, env, clear=True),
        patch.object(runtime_config, "DEFAULT_CONFIG_FILE", Path(folder) / "agent-dlp.toml"),
        patch.object(policy_module, "ROOT", Path(folder)),
    ):
        runner = unittest.TextTestRunner(verbosity=0 if args.quiet else 2, buffer=args.quiet)
        return int(not runner.run(tests).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())

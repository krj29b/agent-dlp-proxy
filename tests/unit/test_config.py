import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from agent_dlp import cli as agent_dlp
from agent_dlp import config as runtime_config
from agent_dlp.config import (
    DEFAULT_CONFIG,
    SNAPSHOT_ENV,
    ConfigError,
    Mode,
    RoutePolicy,
    child_runtime_config,
    load_runtime_config,
)
from agent_dlp.dlp.policy import (
    POLICY_FINGERPRINT_ENV,
)
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.transport import route
from agent_dlp.stack import health as stack_health
from agent_dlp.stack import manager as stack
from agent_dlp.stack.state import StackState, read_state
from tests.unit.support import ROOT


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

    def test_upstream_proxy_and_extra_ca_bundle_config_and_wiring(self) -> None:
        from types import SimpleNamespace
        from typing import Any, cast
        from agent_dlp.proxy.addon import DLP
        from agent_dlp.stack import manager as stack

        cfg = load_runtime_config(
            overrides={"upstream_proxy": "http://egress.corp:3128", "mode": "dlp-only"},
            environ={},
        )
        self.assertEqual(cfg.upstream_proxy, "http://egress.corp:3128")
        cmds = {name: cmd for name, _, cmd in stack.service_commands(cfg)}
        self.assertIn("upstream:http://egress.corp:3128", cmds["mitmdump"])

        combined = load_runtime_config(
            overrides={"upstream_proxy": "http://egress.corp:3128", "mode": "combined"},
            environ={},
        )
        env = stack.service_environment(combined)
        self.assertEqual(env["HTTPS_PROXY"], "http://egress.corp:3128")
        self.assertIn("localhost,127.0.0.1", env["NO_PROXY"])
        addon = DLP()
        addon.config = combined
        ext_data = SimpleNamespace(server=SimpleNamespace(address=("api.openai.com", 443), via=None))
        addon.server_connect(cast(Any, ext_data))
        self.assertEqual(ext_data.server.via, ("http", ("egress.corp", 3128)))
        local_data = SimpleNamespace(server=SimpleNamespace(address=("127.0.0.1", 8781), via=None))
        addon.server_connect(cast(Any, local_data))
        self.assertIsNone(local_data.server.via)

        for bad in (
            "http://user:pass@egress.corp:3128",
            "http://127.0.0.1:8080",
            "socks5://egress.corp:1080",
            "http://egress.corp:3128/path",
        ):
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                load_runtime_config(overrides={"upstream_proxy": bad}, environ={})

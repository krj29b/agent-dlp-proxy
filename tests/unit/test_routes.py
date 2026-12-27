import asyncio
import json
import os
import tempfile
import time
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import cast
from unittest.mock import Mock, patch

from mitmproxy.http import HTTPFlow

from agent_dlp import cli as agent_dlp
from agent_dlp.config import (
    DEFAULT_CONFIG,
    SNAPSHOT_ENV,
    ConfigError,
    Mode,
    RoutePolicy,
    child_runtime_config,
    load_runtime_config,
)
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.routes import (
    DEFAULT_ROUTES,
    MAX_MATCH_PATH_LEN,
    AgentSpec,
    AmbiguousRouteError,
    RouteError,
    RoutePathTooLongError,
    RouteRegistry,
    RouteSpec,
    load_route_registry,
)
from agent_dlp.proxy.transport import route
from agent_dlp.stack import manager as stack
from tests.unit.support import FakeFlow, FakeMessage, FakeRequest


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
                  patch.object(agent_dlp.subprocess, "Popen", return_value=Mock(wait=Mock(return_value=0))) as launch):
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

"""Management CLI for the local agent-dlp-proxy checkout."""

import argparse
from collections.abc import Sequence
from contextlib import suppress
import json
import math
import os
from pathlib import Path, PureWindowsPath
import re
from shutil import which
import subprocess
import sys
import tomllib

from dlp.policy import PolicyError
from diagnostics import doctor
from runtime_config import ENV_KEYS, LOOPBACK, ConfigError, RuntimeConfig, load_runtime_config
import stack


NPM_TARGET = re.compile(
    r'(?:^|&)[ \t]*@?"?(?:%_prog%|node(?:\.exe)?)"?[ \t]+(?:%NODE_OPTIONS%[ \t]+)?'
    r'"(?:%dp0%|%~dp0)\\(node_modules\\[^"\r\n]+)"[ \t]+%\*[ \t]*$',
    re.IGNORECASE | re.MULTILINE,
)


class UsageError(ValueError):
    """A command option has an invalid value."""


class AgentUnavailable(RuntimeError):
    """The selected agent has no supported executable."""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-dlp", description="Manage the local DLP and Headroom stack.")
    parser.add_argument("--version", action="store_true", help="Show the project version")
    parser.add_argument("--config-file", help="Select the runtime configuration TOML file")
    for key, variable in ENV_KEYS.items():
        parser.add_argument("--" + key.replace("_", "-"), help=f"Override {variable} and the configuration file")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    run = commands.add_parser("run", help="Start the selected mode and run a coding agent")
    run.add_argument("--legacy-wrapper", action="store_true", help=argparse.SUPPRESS)
    run.add_argument("agent", help="Agent CLI name (default: codex, claude)")
    run.add_argument("agent_args", nargs=argparse.REMAINDER, metavar="ARG", help="Arguments forwarded to the agent")
    commands.add_parser("start", help="Start the stack and wait for readiness")
    commands.add_parser("stop", help="Stop the stack")
    commands.add_parser("restart", help="Stop owned services and start with the selected configuration")
    status = commands.add_parser("status", help="Report the lifecycle state and protection")
    status.add_argument("--json", action="store_true", help="Print versioned JSON")
    stats = commands.add_parser("stats", help="Show aggregate proxy statistics")
    stats.add_argument("--watch", nargs="?", const=2.0, type=float, metavar="SECONDS", help="Refresh stats (default: 2s)")
    stats.add_argument("--recent", type=int, default=8, metavar="COUNT", help="Show this many recent events (0 to hide)")
    diagnostics = commands.add_parser("doctor", help="Check local runtime prerequisites")
    diagnostics.add_argument("--protocol-probe", action="store_true", help="Run synthetic JSON and SSE fixtures on loopback")
    diagnostics.add_argument("--json", action="store_true", help="Print versioned JSON")
    config = commands.add_parser("config", help="Inspect the effective runtime configuration")
    config_actions = config.add_subparsers(dest="config_action", required=True)
    show = config_actions.add_parser("show", help="Print effective configuration")
    show.add_argument("--json", action="store_true", help="Print versioned JSON")
    return parser


def _npm_command(shim: Path) -> list[str]:
    # Stdlib subprocess can hand a Windows batch file to cmd.exe implicitly.
    # Resolve the standard npm shim to its Node entry point instead.
    try:
        source = shim.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return []
    match = NPM_TARGET.search(source)
    if match is None:
        return []
    relative = PureWindowsPath(match[1])
    if relative.anchor or ".." in relative.parts:
        return []
    target = shim.parent.joinpath(*relative.parts)
    node = shim.with_name("node.exe")
    executable = str(node) if node.is_file() else which("node.exe")
    if executable and target.is_file():
        return [executable, str(target)]
    return []


def _agent_command(agent: str) -> list[str]:
    found = which(agent)
    if found is None:
        raise AgentUnavailable(f"{agent} was not found on PATH.")
    path = Path(found).absolute()
    if sys.platform != "win32" or path.suffix.lower() == ".exe":
        return [str(path)]
    if path.suffix.lower() == ".cmd":
        command = _npm_command(path)
        if command:
            return command
    raise AgentUnavailable(f"{agent} requires a Windows executable or a standard npm shim with Node.js.")


def _agent_environment(config: RuntimeConfig) -> dict[str, str]:
    env = os.environ.copy()
    proxy = config.proxy_url
    bundle = str(config.ca_bundle)
    env.update(
        HTTP_PROXY=proxy, HTTPS_PROXY=proxy, NO_PROXY=f"localhost,{LOOPBACK}",
        NODE_EXTRA_CA_CERTS=bundle, SSL_CERT_FILE=bundle, REQUESTS_CA_BUNDLE=bundle,
        CODEX_CA_CERTIFICATE=bundle,
    )
    if sys.platform != "win32":
        env.update(http_proxy=proxy, https_proxy=proxy, no_proxy=env["NO_PROXY"])
    return env


def _run_agent(agent: str, arguments: list[str], config: RuntimeConfig, *, legacy_wrapper: bool) -> int:
    command = _agent_command(agent)
    if legacy_wrapper and not config.mode.dlp_enabled:
        raise ConfigError("Legacy safe-* launchers require DLP. Use agent-dlp run for compression-only mode.")
    with stack.stack_lock():
        stack.ensure(config)
    if not config.ca_bundle.is_file():
        raise RuntimeError("Missing CA bundle. Run agent-dlp start to prepare the stack.")
    if not config.mode.dlp_enabled:
        print(config.mode.summary, file=sys.stderr)
    forwarded = arguments[1:] if not legacy_wrapper and arguments[:1] == ["--"] else arguments
    try:
        child = subprocess.run([*command, *forwarded], env=_agent_environment(config), check=False)  # noqa: S603
    except OSError as exc:
        raise AgentUnavailable(f"Could not launch {agent}. Check the installed executable.") from exc
    if legacy_wrapper:
        # A statistics failure must preserve the agent's exit status.
        with suppress(Exception):
            print(f"\n{stack.format_stats_snapshot(config=config)}", file=sys.stderr)
    return _child_exit_status(child.returncode)


def _child_exit_status(returncode: int) -> int:
    if sys.platform == "win32":
        # Windows reports a DWORD. SystemExit accepts its signed equivalent.
        return returncode - (1 << 32) if returncode >= (1 << 31) else returncode
    if returncode < 0:
        return 128 - returncode
    return returncode


def _stats(watch: float | None, recent: int, config: RuntimeConfig) -> None:
    if recent < 0:
        raise UsageError("--recent must be 0 or greater.")
    if watch is not None and (not math.isfinite(watch) or watch <= 0):
        raise UsageError("--watch interval must be a positive finite number.")
    stack.stats(watch=watch, recent=recent, config=config)


def _show_status(config: RuntimeConfig, json_output: bool) -> None:
    report = stack.status(config)
    if json_output:
        print(json.dumps(report))
        return
    print(f"State {report['state']}")
    print(f"Mode {report['mode'] or 'unknown'} (configured {report['configured_mode']})")
    print("Protection " + str(report["protection"]).replace("_", " "))
    if report["reason"]:
        print(f"{report['reason']}. {report['remediation']}")
    for component in report["components"]:
        print(f"  {component['name']} on port {component['port']} {component['state']}")


def _show_config(config: RuntimeConfig, json_output: bool) -> None:
    data = {**config.settings(), "dlp_enabled": config.mode.dlp_enabled}
    if json_output:
        print(json.dumps({"schema_version": 1, **data}, sort_keys=True))
    else:
        for key, value in sorted(data.items()):
            print(f"{key} = {value}")


def _dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    overrides = {key: value for key in ENV_KEYS if (value := getattr(args, key)) is not None}
    if args.command == "doctor":
        return doctor(
            config_file=args.config_file, overrides=overrides, protocol_probe=args.protocol_probe, json_output=args.json,
        )
    config = load_runtime_config(config_file=args.config_file, overrides=overrides)
    if args.command == "run":
        allowed_agents = config.routes.agent_names()
        if args.agent not in allowed_agents:
            choices = ", ".join(allowed_agents)
            parser.error(f"argument agent: invalid choice: {args.agent!r} (choose from {choices})")
        return _run_agent(args.agent, args.agent_args, config, legacy_wrapper=args.legacy_wrapper)
    if args.command == "config":
        _show_config(config, args.json)
    elif args.command == "status":
        _show_status(config, args.json)
    elif args.command == "stats":
        _stats(args.watch, args.recent, config)
    else:
        with stack.stack_lock():
            if args.command == "stop":
                stack.stop(config, warn=True)
            else:
                {"start": stack.start, "restart": stack.restart}[args.command](config)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.version:
        with (stack.ROOT / "pyproject.toml").open("rb") as metadata:
            print(f"agent-dlp {tomllib.load(metadata)['project']['version']}")
        return 0
    if args.command is None:
        parser.error("a command is required")
    try:
        return _dispatch(args, parser)
    except (UsageError, PolicyError, ConfigError) as exc:
        print(f"agent-dlp: {exc}", file=sys.stderr)
        return 2
    except AgentUnavailable as exc:
        print(f"agent-dlp: {exc}", file=sys.stderr)
        return 127
    except (ImportError, FileNotFoundError):
        print("agent-dlp: A required runtime or executable is missing. Run ./install.sh.", file=sys.stderr)
        return 3
    except RuntimeError as exc:
        print(f"agent-dlp: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("agent-dlp: Could not access the stack's local files or services.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

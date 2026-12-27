"""Management CLI for the local agent-dlp-proxy checkout.

Provides subcommands for stack lifecycle management (``start``, ``stop``,
``restart``, ``status``, ``stats``, ``doctor``, ``config``), launching coding
agents through the proxy (``run``), offline text scanning (``scan``,
``sanitize``), and agent-native runtime hooks (``hook``, ``hooks``).
"""

import argparse
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext, redirect_stdout, suppress
from dataclasses import asdict
from datetime import UTC, datetime
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shlex
from shutil import which
import stat
import subprocess
import sys
import tomllib
from typing import Any, Never
from uuid import uuid4

from agent_dlp.dlp.engine import Scanner
from agent_dlp.detectors import add_detector_commands, run_detectors
from agent_dlp.dlp.local import (
    InspectReport, ScanReport, ScanSummary, UnsupportedInputError, error_report, format_inspect_report,
    format_scan_report, inspect_error_report, inspect_json_input, read_bounded_file, read_bounded_stdin,
    sanitize_text_input, scan_text_input,
)
from agent_dlp.dlp.policy import PolicyError, load_policy
from agent_dlp.config import (
    BOOL_KEYS, DEFAULT_CONFIG, ENV_KEYS, LOOPBACK, ROOT, ConfigError, RoutePolicy, RuntimeConfig, VaultScope,
    load_runtime_config, local_policy_path, local_selection_options,
)
from agent_dlp.proxy.session import SessionCredentials, create_session, delete_session


NPM_TARGET = re.compile(
    r'(?:^|&)[ \t]*@?"?(?:%_prog%|node(?:\.exe)?)"?[ \t]+(?:%NODE_OPTIONS%[ \t]+)?'
    r'"(?:%dp0%|%~dp0)\\(node_modules\\[^"\r\n]+)"[ \t]+%\*[ \t]*$',
    re.IGNORECASE | re.MULTILINE,
)
OPENCODE_NPM_TARGET = re.compile(
    r'^@?"(?:%dp0%\\|%~dp0)(node_modules\\@opencode\\cli\\bin\\opencode\.exe)"[ \t]+%\*[ \t]*$',
    re.IGNORECASE | re.MULTILINE,
)


class AgentUnavailable(RuntimeError):
    """The selected agent has no supported executable."""


LOCAL_COMMANDS = ("scan", "sanitize", "inspect")
HOOK_COMMANDS = ("hook", "hooks")
HOOK_RUNTIMES = ("claude-code", "codex", "cursor", "gemini-cli", "opencode")
HOOK_MODES = ("monitor", "enforce", "strict")
LOCAL_USAGE_ERROR = "specify --stdin or file paths (one path for sanitize or inspect). See the command's --help."


class _ArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass returning a concise usage error for local scan commands."""

    def error(self, message: str) -> Never:
        """Override error formatting for ``scan`` and ``sanitize`` subcommands."""
        if self.prog.rsplit(" ", 1)[-1] in LOCAL_COMMANDS:
            message = LOCAL_USAGE_ERROR
        super().error(message)


def _add_local_arguments(scan: argparse.ArgumentParser, sanitize: argparse.ArgumentParser) -> None:
    scan.add_argument("--stdin", action="store_true", help="Read UTF-8 bytes instead of files")
    scan.add_argument("paths", metavar="path", nargs="*", help="Scan one or more files in order")
    scan.add_argument("--json", action="store_true", help="Print a versioned JSON report")
    source = sanitize.add_mutually_exclusive_group(required=True)
    source.add_argument("--stdin", action="store_true", help="Read UTF-8 bytes from standard input")
    source.add_argument("path", nargs="?", help="Read a single local file")


def _add_inspect_command(commands: Any) -> None:
    """Register the offline proxy-walker ``inspect`` subcommand."""
    inspect_cmd = commands.add_parser(
        "inspect",
        help="Preview the proxy JSON walker offline without network calls or reverse mappings",
        description=(
            "Run the proxy JSON request walker locally against a JSON object. "
            "Never writes proxy logs/stats and never outputs reverse mappings. "
            "Warning: transformed_request prints any undetected input text to stdout."
        ),
    )
    source = inspect_cmd.add_mutually_exclusive_group(required=True)
    source.add_argument("--stdin", action="store_true", help="Read a UTF-8 JSON object from standard input")
    source.add_argument("path", nargs="?", help="Read a single local UTF-8 JSON file")
    inspect_cmd.add_argument("--strict", action="store_true", help="Check preserved JSON fields under strict policy")
    inspect_cmd.add_argument("--json", action="store_true", help="Print a versioned JSON report")


def _add_hooks_output_flags(subparser: argparse.ArgumentParser) -> None:
    """Attach ``--json``, ``--format``, and hidden ``--home`` options to a hooks subcommand."""
    subparser.add_argument("--json", action="store_true", help="Print versioned JSON")
    subparser.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    subparser.add_argument("--home", type=Path, help=argparse.SUPPRESS)


def _add_hook_commands(commands: Any) -> None:
    """Register the synchronous ``hook`` adapter and ``hooks`` lifecycle subcommands."""
    hook = commands.add_parser("hook", help="Run a synchronous agent runtime DLP hook adapter on stdin")
    hook.add_argument("runtime", choices=HOOK_RUNTIMES, help="Target agent runtime")
    hook.add_argument("--mode", choices=HOOK_MODES, default="enforce", help="Hook enforcement mode")
    hook.add_argument("--metrics-file", type=Path, metavar="PATH", help="Optional aggregate hook metrics JSON path")

    hooks = commands.add_parser("hooks", help="Manage and inspect agent-native DLP runtime hooks")
    actions = hooks.add_subparsers(dest="hooks_action", required=True)
    status = actions.add_parser("status", help="Report configured runtime hook status")
    status.add_argument("--runtime", choices=HOOK_RUNTIMES, help="Inspect one runtime")
    status.add_argument("--probe", action="store_true", help="Run synthetic hook readiness probes")
    _add_hooks_output_flags(status)

    doctor = actions.add_parser("doctor", help="Verify runtime hook configuration and readiness")
    doctor.add_argument("--runtime", choices=HOOK_RUNTIMES, help="Verify one runtime")
    _add_hooks_output_flags(doctor)

    install = actions.add_parser("install", help="Install opt-in runtime hook settings")
    install.add_argument("--runtime", required=True, choices=HOOK_RUNTIMES, help="Target agent runtime")
    install.add_argument("--mode", choices=HOOK_MODES, default="monitor", help="Installed hook mode")
    install.add_argument("--dry-run", action="store_true", help="Preview changes without writing settings")
    _add_hooks_output_flags(install)

    uninstall = actions.add_parser("uninstall", help="Remove Agent DLP entries from runtime hook settings")
    uninstall.add_argument("--runtime", required=True, choices=HOOK_RUNTIMES, help="Target agent runtime")
    uninstall.add_argument("--dry-run", action="store_true", help="Preview removal without writing settings")
    _add_hooks_output_flags(uninstall)


def _parser() -> argparse.ArgumentParser:
    """Construct the top-level ``agent-dlp`` CLI argument parser."""
    parser = _ArgumentParser(prog="agent-dlp", description="Scan local text or manage the DLP and Headroom stack.")
    parser.add_argument("--version", action="store_true", help="Show the project version")
    parser.add_argument("--config-file", help="Select the runtime configuration TOML file")
    parser.add_argument("--dlp-policy-file", help="Select the policy TOML file for scan, sanitize, or inspect")
    for key, variable in ENV_KEYS.items():
        flag = "--" + key.replace("_", "-")
        if key in BOOL_KEYS:
            parser.add_argument(
                flag, action=argparse.BooleanOptionalAction, default=None,
                help=f"Override {variable} and the configuration file",
            )
        else:
            parser.add_argument(flag, help=f"Override {variable} and the configuration file")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    run = commands.add_parser("run", help="Start the selected mode and run a coding agent")
    run.add_argument("--legacy-wrapper", action="store_true", help=argparse.SUPPRESS)
    run.add_argument("--with-skill", action="store_true", help="Pass the agent-dlp skill using the configured agent arguments")
    run.add_argument("--skill-dir", type=Path, metavar="PATH", help="Override the directory containing SKILL.md for --with-skill")
    run.add_argument(
        "--save-report", type=Path, metavar="PATH",
        help="Save a JSON session report (proxy deltas, upstream usage, and local agent logs) on exit",
    )
    run.add_argument(
        "--self-report", action="store_true",
        help="Ask the agent for a bounded post-task qualitative self-report (requires --save-report)",
    )
    run.add_argument("agent", help="Agent CLI name (built in: codex, claude, opencode)")
    run.add_argument("agent_args", nargs=argparse.REMAINDER, metavar="ARG", help="Arguments forwarded to the agent")
    commands.add_parser("start", help="Start the stack and wait for readiness")
    stop_parser = commands.add_parser("stop", help="Stop the stack")
    stop_parser.add_argument(
        "--save-stats", type=Path, metavar="PATH",
        help="Capture combined stats snapshot to PATH before stopping services",
    )
    commands.add_parser("restart", help="Stop owned services and start with the selected configuration")
    status = commands.add_parser("status", help="Report the lifecycle state and protection")
    status.add_argument("--json", action="store_true", help="Print versioned JSON")
    status.add_argument("--protocol-probe", action="store_true", help="Check DLP with isolated loopback fixtures")
    stats = commands.add_parser("stats", help="Show aggregate proxy statistics")
    stats.add_argument("--json", action="store_true", help="Print versioned JSON")
    stats.add_argument("--watch", nargs="?", const=2.0, type=float, metavar="SECONDS", help="Refresh stats (default: 2s)")
    stats.add_argument("--recent", type=int, default=8, metavar="COUNT", help="Show this many recent events (0 to hide)")
    stats.add_argument("--export", type=Path, metavar="PATH", help="Atomically export combined stats JSON to PATH")
    diagnostics = commands.add_parser("doctor", help="Check local runtime prerequisites")
    diagnostics.add_argument("--protocol-probe", action="store_true", help="Run synthetic JSON and SSE fixtures on loopback")
    diagnostics.add_argument("--json", action="store_true", help="Print versioned JSON")
    config = commands.add_parser("config", help="Inspect the effective runtime configuration")
    config_actions = config.add_subparsers(dest="config_action", required=True)
    show = config_actions.add_parser("show", help="Print effective configuration")
    show.add_argument("--json", action="store_true", help="Print versioned JSON")
    explain = config_actions.add_parser("explain-route", help="Show route matches for a host and request path")
    explain.add_argument("host", help="DNS hostname without a port")
    explain.add_argument("path", help="Request path")
    _add_local_arguments(
        commands.add_parser("scan", help="Check UTF-8 text locally for sensitive data"),
        commands.add_parser("sanitize", help="Write redacted UTF-8 text to standard output"),
    )
    _add_inspect_command(commands)
    add_detector_commands(commands)
    _add_hook_commands(commands)
    return parser


def _npm_command(shim: Path, agent: str) -> list[str]:
    """Resolve a Windows npm ``.cmd`` shim to a direct native or Node.js argv list."""
    # Stdlib subprocess can hand a Windows batch file to cmd.exe implicitly.
    # Resolve the standard npm shim to its Node entry point instead.
    try:
        source = shim.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return []
    if agent == "opencode" and (native := OPENCODE_NPM_TARGET.search(source)):
        target = shim.parent.joinpath(*PureWindowsPath(native[1]).parts)
        return [str(target)] if target.is_file() else []
    return _node_command(shim, source)


def _node_command(shim: Path, source: str) -> list[str]:
    """Extract a ``[node.exe, script]`` command from a standard npm ``.cmd`` shim."""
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
    """Locate an allowlisted coding agent executable on PATH safely on all platforms."""
    found = which(agent)
    if found is None:
        raise AgentUnavailable(f"{agent} was not found on PATH.")
    path = Path(found).absolute()
    if sys.platform != "win32" or path.suffix.lower() == ".exe":
        return [str(path)]
    if path.suffix.lower() == ".cmd":
        command = _npm_command(path, agent)
        if command:
            return command
    raise AgentUnavailable(f"{agent} requires a Windows executable or a supported npm shim.")


def _agent_environment(config: RuntimeConfig, session: SessionCredentials | None = None) -> dict[str, str]:
    """Build the child process environment with proxy URL, merged NO_PROXY, and merged CA bundle."""
    from agent_dlp.stack.ca import collect_extra_ca_pem, merge_no_proxy, write_merged_ca_bundle

    env = os.environ.copy()
    proxy = session.proxy_url(LOOPBACK, config.proxy_port) if session is not None else config.proxy_url
    no_proxy = merge_no_proxy(env.get("NO_PROXY") or env.get("no_proxy"))
    extra_pem = collect_extra_ca_pem(config, env, strict_config=False)
    bundle_path = write_merged_ca_bundle(config.ca_bundle, extra_pem, config.state_dir)
    bundle = str(bundle_path)
    env.update(
        HTTP_PROXY=proxy, HTTPS_PROXY=proxy, NO_PROXY=no_proxy,
        NODE_EXTRA_CA_CERTS=bundle, SSL_CERT_FILE=bundle, REQUESTS_CA_BUNDLE=bundle,
        CURL_CA_BUNDLE=bundle, CODEX_CA_CERTIFICATE=bundle,
    )
    if sys.platform != "win32":
        env.update(http_proxy=proxy, https_proxy=proxy, no_proxy=no_proxy)
    return env


@contextmanager
def _launcher_session(config: RuntimeConfig) -> Iterator[SessionCredentials | None]:
    """Create and clean up an isolated proxy session credential for one agent launch."""
    if not config.mode.dlp_enabled or config.vault_scope != VaultScope.SESSION:
        yield None
        return
    session = create_session(config.state_dir)
    try:
        yield session
    finally:
        delete_session(config.state_dir, session.scope_id)


def _capture_stats_safe(config: RuntimeConfig) -> dict[str, Any] | None:
    """Capture a combined stats snapshot, suppressing errors during report handling."""
    from agent_dlp.stack import stats as stack_stats

    with suppress(Exception):
        return stack_stats.stats_report(config=config)
    return None


def _persist_session_report(
    target: Path,
    *,
    agent: str,
    config: RuntimeConfig,
    scope_id: str | None,
    exit_code: int,
    started_at: datetime,
    before_stats: Mapping[str, Any] | None,
    agent_hook: Mapping[str, Any] | None = None,
) -> None:
    """Build and atomically write a session evaluation report on agent exit."""
    from agent_dlp.stack.report import build_session_report, collect_provenance, route_profile_for, write_session_report

    ended_at = datetime.now(UTC)
    after_stats = _capture_stats_safe(config)
    try:
        report = build_session_report(
            agent=agent,
            mode=str(config.mode),
            scope_id=scope_id,
            exit_code=exit_code,
            started_at=started_at,
            ended_at=ended_at,
            before_stats=before_stats,
            after_stats=after_stats,
            provenance=collect_provenance(route_profile=route_profile_for(config.routes_files)),
            agent_hook=agent_hook,
        )
        written = write_session_report(target, report, agent=agent, ended_at=ended_at)
        print(f"agent-dlp: saved session report to {written}", file=sys.stderr)
    except Exception as exc:
        print(f"agent-dlp: could not save session report: {exc}", file=sys.stderr)


def _prepare_eval_hooks(
    agent: str, launch_args: list[str], eval_dir: Path, hook_file: Path,
) -> tuple[list[str], dict[str, str]]:
    """Inject eval lifecycle hook arguments and env vars for supported agents."""
    eval_dir.mkdir(parents=True, exist_ok=True)
    extra_env = {"AGENT_DLP_HOOK_FILE": str(hook_file), "AGENT_DLP_SCOPE_ID": eval_dir.name}
    base_cmd = [sys.executable, "-P", "-m", "agent_dlp.stack.report", "--hook"]
    if agent == "claude" and "--settings" not in launch_args:
        hook_cmd = shlex.join([*base_cmd, "claude-stop", "--hook-file", str(hook_file)])
        overlay = {
            "hooks": {
                "Stop": [{"hooks": [{"type": "command", "command": hook_cmd}]}],
                "SessionEnd": [{"hooks": [{"type": "command", "command": hook_cmd}]}],
            },
        }
        settings_path = eval_dir / "claude-hooks.json"
        settings_path.write_text(json.dumps(overlay, indent=2) + "\n", encoding="utf-8")
        return ["--settings", str(settings_path), *launch_args], extra_env
    if agent == "codex" and not any(arg.startswith("notify=") for arg in launch_args):
        notify_cmd = [*base_cmd, "codex-notify", "--hook-file", str(hook_file)]
        return ["-c", f"notify={json.dumps(notify_cmd)}", *launch_args], extra_env
    return launch_args, extra_env


def _self_report_args(agent: str, hook_state: Mapping[str, Any], self_report_file: Path) -> list[str] | None:
    """Return follow-up CLI args asking Claude or Codex to write a brief self-report."""
    session_id = hook_state.get("session_id")
    sid = session_id if isinstance(session_id, str) and session_id else None
    prompt = (
        f"Write a brief qualitative self-report (task outcome, tool issues, friction) "
        f"to {self_report_file} and stop."
    )
    if agent == "claude":
        return ["--resume", sid, "-p", prompt] if sid else ["-p", prompt]
    if agent == "codex":
        return ["exec", "resume", sid, prompt] if sid else ["exec", prompt]
    return None


def _prepare_run_stack(agent: str, config: RuntimeConfig, *, legacy_wrapper: bool) -> list[str]:
    """Resolve the agent command, ensure the stack is ready, and verify the CA bundle."""
    from agent_dlp.stack import manager as stack

    command = _agent_command(agent)
    if legacy_wrapper and not config.mode.dlp_enabled:
        raise ConfigError("Legacy safe-* launchers require DLP. Use agent-dlp run for compression-only mode.")
    # OpenCode API clients consume stdout as JSON (or use it for the stdio transport).
    output = redirect_stdout(sys.stderr) if agent == "opencode" else nullcontext()
    with output, stack.stack_lock():
        stack.ensure(config)
    if not config.ca_bundle.is_file():
        raise RuntimeError("Missing CA bundle. Run agent-dlp start to prepare the stack.")
    if not config.mode.dlp_enabled:
        print(config.mode.summary, file=sys.stderr)
    return command


def _skill_manifest(skill_dir: Path | None) -> Path:
    """Resolve and validate a regular non-symlink ``SKILL.md`` manifest path."""
    error = "Skill directory must contain a regular, non-symlink SKILL.md file."
    try:
        directory = (skill_dir or ROOT / "skills" / "agent-dlp").expanduser().resolve(strict=True)
        skill_file = directory / "SKILL.md"
        info = skill_file.lstat()
    except (OSError, RuntimeError, ValueError):
        raise ConfigError(error) from None
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ConfigError(error)
    return skill_file


def _resolve_skill_args(
    agent: str, config: RuntimeConfig, *, with_skill: bool, skill_dir: Path | None,
) -> list[str]:
    """Expand configured ``--with-skill`` CLI argument templates for ``agent``."""
    if not with_skill:
        return []
    spec = next((item for item in config.routes.agents if item.name == agent), None)
    if spec is None or not spec.skill_args:
        raise ConfigError(
            f"Agent '{agent}' has no skill_args configured. "
            f'Add [[agents]] name = "{agent}" with skill_args in a route pack.'
        )
    skill_file = _skill_manifest(skill_dir)
    directory = skill_file.parent
    paths = {"skill_dir": str(directory), "skill_file": str(skill_file), "skill_root": str(directory.parent)}
    return [argument.format_map(paths) for argument in spec.skill_args]


def _opencode_foreground_serve(options: Sequence[str]) -> bool:
    """Return True if OpenCode arguments select the foreground ``serve`` subcommand."""
    # Only global flags can precede this subcommand. Interactive flags such as
    # --prompt and -p select the root command even when their value is "serve".
    flags = iter(options)
    for argument in flags:
        option, equals, _ = argument.partition("=")
        if option in {"--log-level", "--completions"}:
            if not equals:
                next(flags, None)
        elif argument not in {"--help", "-h", "--version", "-v", "--wizard", "--print-logs"}:
            return argument == "serve"
    return False


def _opencode_args(arguments: list[str]) -> list[str]:
    """Ensure OpenCode runs standalone inside this launch's managed proxy session."""
    # A shared or remote service would run outside this launch's proxy session.
    options = arguments[:arguments.index("--")] if "--" in arguments else arguments
    for argument in options:
        option = argument.partition("=")[0]
        if option in {"--server", "--standalone", "--no-standalone", "--service"}:
            raise ConfigError(f"agent-dlp manages the OpenCode server; omit {option}.")
    if _opencode_foreground_serve(options):
        return arguments
    return ["--standalone", *arguments]


def _eval_context(
    agent: str,
    launch_args: list[str],
    env: dict[str, str],
    *,
    save_report: Path | None,
    self_report: bool,
    scope_id: str | None,
) -> tuple[list[str], Path | None, Path | None]:
    if self_report and save_report is None:
        raise ConfigError("--self-report requires --save-report.")
    if save_report is None:
        return launch_args, None, None
    from agent_dlp.stack.hook_state import eval_artifacts_dir

    eval_dir = eval_artifacts_dir(scope_id or uuid4().hex[:12])
    hook_file = eval_dir / "agent_hook.json"
    updated_args, extra_env = _prepare_eval_hooks(agent, launch_args, eval_dir, hook_file)
    env.update(extra_env)
    return updated_args, eval_dir, hook_file


def _build_frozen_report(
    *,
    agent: str,
    config: RuntimeConfig,
    scope_id: str | None,
    exit_code: int,
    started_at: datetime,
    before_stats: Mapping[str, Any] | None,
    hook_file: Path,
) -> tuple[dict[str, Any], datetime, dict[str, Any]]:
    """Capture ending counters, logs, and hook state immediately after the main child exits."""
    from agent_dlp.stack.hook_state import load_agent_hook, record_agent_hook
    from agent_dlp.stack.report import build_session_report, collect_provenance, route_profile_for

    ended_at = datetime.now(UTC)
    after_stats = _capture_stats_safe(config)
    hook_state = load_agent_hook(hook_file) or record_agent_hook(hook_file, hook_type="process_exit")
    report = build_session_report(
        agent=agent,
        mode=str(config.mode),
        scope_id=scope_id,
        exit_code=exit_code,
        started_at=started_at,
        ended_at=ended_at,
        before_stats=before_stats,
        after_stats=after_stats,
        provenance=collect_provenance(route_profile=route_profile_for(config.routes_files)),
        agent_hook=hook_state,
    )
    return report, ended_at, hook_state


def _self_report_command(
    agent: str,
    command: list[str],
    hook_state: Mapping[str, Any],
    eval_dir: Path | None,
    *,
    self_report: bool,
) -> list[str] | None:
    if not self_report or eval_dir is None:
        return None
    sr_args = _self_report_args(agent, hook_state, eval_dir / "self_report.md")
    return [*command, *sr_args] if sr_args else None


def _run_self_report_turn(
    sr_cmd: list[str] | None,
    env: Mapping[str, str],
    hook_file: Path,
    eval_dir: Path,
    report: dict[str, Any],
) -> None:
    """Run the optional reporting child without mutating the task's frozen numeric report."""
    from agent_dlp.stack.hook_state import attach_self_report_path

    if sr_cmd is None:
        return
    sr_env = {key: value for key, value in env.items() if key != "AGENT_DLP_HOOK_FILE"}
    with suppress(OSError, subprocess.SubprocessError):
        subprocess.run(sr_cmd, env=sr_env, timeout=60, check=False)  # noqa: S603
    sr_file = eval_dir / "self_report.md"
    if sr_file.is_file():
        attach_self_report_path(hook_file, str(sr_file))
        report["agent_hook"]["self_report_path"] = str(sr_file)


def _write_frozen_report(
    target: Path | None,
    frozen: tuple[dict[str, Any], datetime, dict[str, Any]] | None,
    *,
    agent: str,
) -> None:
    """Atomically persist a frozen session report without altering the child exit status."""
    if target is None or frozen is None:
        return
    from agent_dlp.stack.report import write_session_report

    try:
        written = write_session_report(target, frozen[0], agent=agent, ended_at=frozen[1])
        print(f"agent-dlp: saved session report to {written}", file=sys.stderr)
    except Exception as exc:
        print(f"agent-dlp: could not save session report: {exc}", file=sys.stderr)


def _emit_legacy_stats(config: RuntimeConfig, *, legacy_wrapper: bool) -> None:
    if not legacy_wrapper:
        return
    from agent_dlp.stack import stats as stack_stats

    # A statistics failure must preserve the agent's exit status.
    with suppress(Exception):
        print(f"\n{stack_stats.format_stats_snapshot(config=config)}", file=sys.stderr)


def _capture_and_self_report(
    *,
    agent: str,
    command: list[str],
    config: RuntimeConfig,
    scope_id: str | None,
    exit_code: int,
    started_at: datetime,
    before_stats: Mapping[str, Any] | None,
    save_report: Path | None,
    hook_file: Path | None,
    eval_dir: Path | None,
    self_report: bool,
    env: Mapping[str, str],
) -> tuple[dict[str, Any], datetime, dict[str, Any]] | None:
    """Freeze task metrics immediately after exit, then run the optional self-report turn."""
    if save_report is None or hook_file is None or eval_dir is None:
        return None
    frozen = _build_frozen_report(
        agent=agent, config=config, scope_id=scope_id, exit_code=exit_code,
        started_at=started_at, before_stats=before_stats, hook_file=hook_file,
    )
    sr_cmd = _self_report_command(agent, command, frozen[2], eval_dir, self_report=self_report)
    _run_self_report_turn(sr_cmd, env, hook_file, eval_dir, frozen[0])
    return frozen


def _wait_for_agent(proc: subprocess.Popen[bytes]) -> int:
    """Wait for the launched agent without force-killing it on Ctrl+C; forward SIGTERM."""
    import signal
    import threading

    in_main = threading.current_thread() is threading.main_thread()
    prev_int: Any = None
    prev_term: Any = None
    if in_main:
        prev_int = signal.signal(signal.SIGINT, signal.SIG_IGN)
        if hasattr(signal, "SIGTERM"):
            def _forward_term(_signum: int, _frame: Any) -> None:
                if proc.poll() is None:
                    with suppress(OSError):
                        proc.terminate()
            prev_term = signal.signal(signal.SIGTERM, _forward_term)
    try:
        while True:
            try:
                return proc.wait()
            except KeyboardInterrupt:
                continue
    finally:
        if in_main:
            signal.signal(signal.SIGINT, prev_int)
            if prev_term is not None and hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, prev_term)


def _run_agent(
    agent: str,
    arguments: list[str],
    config: RuntimeConfig,
    *,
    legacy_wrapper: bool,
    save_report: Path | None = None,
    self_report: bool = False,
    with_skill: bool = False,
    skill_dir: Path | None = None,
) -> int:
    if self_report and save_report is None:
        raise ConfigError("--self-report requires --save-report.")
    skill_args = _resolve_skill_args(agent, config, with_skill=with_skill, skill_dir=skill_dir)
    forwarded = arguments[1:] if not legacy_wrapper and arguments[:1] == ["--"] else arguments
    launch_args = _opencode_args([*skill_args, *forwarded]) if agent == "opencode" else [*skill_args, *forwarded]
    command = _prepare_run_stack(agent, config, legacy_wrapper=legacy_wrapper)
    started_at = datetime.now(UTC)
    before_stats = _capture_stats_safe(config) if save_report is not None else None
    with _launcher_session(config) as session:
        scope_id = session.scope_id if session is not None else None
        env = _agent_environment(config, session)
        launch_args, eval_dir, hook_file = _eval_context(
            agent, launch_args, env, save_report=save_report, self_report=self_report, scope_id=scope_id,
        )
        try:
            child_proc = subprocess.Popen([*command, *launch_args], env=env)  # noqa: S603
        except OSError as exc:
            raise AgentUnavailable(f"Could not launch {agent}. Check the installed executable.") from exc
        exit_code = _child_exit_status(_wait_for_agent(child_proc))
        frozen = _capture_and_self_report(
            agent=agent, command=command, config=config, scope_id=scope_id, exit_code=exit_code,
            started_at=started_at, before_stats=before_stats, save_report=save_report,
            hook_file=hook_file, eval_dir=eval_dir, self_report=self_report, env=env,
        )
    _write_frozen_report(save_report, frozen, agent=agent)
    _emit_legacy_stats(config, legacy_wrapper=legacy_wrapper)
    return exit_code


def _child_exit_status(returncode: int) -> int:
    """Normalize a child process return code to a platform-appropriate exit status."""
    if sys.platform == "win32":
        # Windows reports a DWORD. SystemExit accepts its signed equivalent.
        return returncode - (1 << 32) if returncode >= (1 << 31) else returncode
    if returncode < 0:
        return 128 - returncode
    return returncode


def _show_status(config: RuntimeConfig, json_output: bool, *, protocol_probe: bool) -> int:
    """Print stack lifecycle status and optional synthetic functional health results."""
    from agent_dlp.diagnostics import print_status_health, status_health
    from agent_dlp.stack import manager as stack

    report = stack.status(config)
    health = status_health(config, protocol_probe=protocol_probe)
    exit_code = int(health.status == "fail")
    if json_output:
        print(json.dumps({**report, "functional_health": asdict(health)}))
        return exit_code
    print(f"State {report['state']}")
    print(f"Mode {report['mode'] or 'unknown'} (configured {report['configured_mode']})")
    print("Protection " + str(report["protection"]).replace("_", " "))
    if policy := report["active_route_policy"]:
        action = "blocked" if policy == RoutePolicy.STRICT else "passed through without scanning"
        print(f"Route policy {policy}. Unregistered requests on intercepted API hosts are {action}.")
        print("Coverage is limited to traffic intercepted by this proxy.")
    if report["reason"]:
        print(f"{report['reason']}. {report['remediation']}")
    for component in report["components"]:
        print(f"  {component['name']} on port {component['port']} {component['state']}")
    print_status_health(health)
    return exit_code


def _show_config(config: RuntimeConfig, json_output: bool) -> None:
    """Print the resolved runtime configuration as text or versioned JSON."""
    data = {**config.settings(), "dlp_enabled": config.mode.dlp_enabled}
    if json_output:
        agents = [agent.to_dict() for agent in config.routes.agents]
        print(json.dumps({"schema_version": 1, **data, "agents": agents}, sort_keys=True))
    else:
        for key, value in sorted(data.items()):
            print(f"{key} = {value}")


def _inspect_config(args: argparse.Namespace, config: RuntimeConfig) -> int:
    """Handle ``config show`` and ``config explain-route`` subcommands."""
    if args.config_action == "show":
        _show_config(config, args.json)
        return 0
    result = config.routes.explain(args.host, args.path)
    print(json.dumps({"schema_version": 1, "mode": config.mode, **result}, sort_keys=True))
    return 2 if result["outcome"] in ("ambiguous", "path_too_long") else 0


def _cli_overrides(args: argparse.Namespace) -> dict[str, str]:
    """Collect explicit CLI flag overrides into a string dict keyed by config field."""
    overrides: dict[str, str] = {}
    for key in ENV_KEYS:
        value = getattr(args, key)
        if value is not None:
            overrides[key] = ("true" if value else "false") if isinstance(value, bool) else str(value)
    return overrides


def _dispatch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    overrides = _cli_overrides(args)
    if args.command == "doctor":
        from agent_dlp.diagnostics import doctor

        return doctor(
            config_file=args.config_file, overrides=overrides, protocol_probe=args.protocol_probe, json_output=args.json,
        )
    from agent_dlp.stack import manager as stack, stats as stack_stats

    if args.command == "stats":
        stack_stats.validate_stats_options(args.watch, args.recent, args.json, export_path=args.export)
        config = load_runtime_config(config_file=args.config_file, overrides=overrides)
        stack_stats.stats(
            watch=args.watch, recent=args.recent, config=config, json_output=args.json, export_path=args.export,
        )
        return 0
    config = load_runtime_config(config_file=args.config_file, overrides=overrides)
    if args.command == "run":
        allowed_agents = config.routes.agent_names()
        if args.agent not in allowed_agents:
            choices = ", ".join(allowed_agents)
            parser.error(f"argument agent: invalid choice: {args.agent!r} (choose from {choices})")
        return _run_agent(
            args.agent, args.agent_args, config, legacy_wrapper=args.legacy_wrapper, save_report=args.save_report,
            self_report=args.self_report, with_skill=args.with_skill, skill_dir=args.skill_dir,
        )
    if args.command == "config":
        return _inspect_config(args, config)
    elif args.command == "status":
        return _show_status(config, args.json, protocol_probe=args.protocol_probe)
    else:
        with stack.stack_lock():
            if args.command == "stop":
                stack.stop(config, warn=True, save_stats=args.save_stats)
            else:
                {"start": stack.start, "restart": stack.restart}[args.command](config)
    return 0


def _write_local_stdout(output: str) -> None:
    """Write UTF-8 text to stdout cleanly, flushing unbuffered bytes on failure."""
    buffer = getattr(sys.stdout, "buffer", None)
    if buffer is None:
        print(output, end="", flush=True)
        return
    # A failed write must not leave data queued for a flush at interpreter shutdown.
    stream = getattr(buffer, "raw", buffer)
    remaining = memoryview(output.encode("utf-8"))
    while remaining:
        written = stream.write(remaining)
        if not written:
            raise OSError("Could not write scanner output.")
        remaining = remaining[written:]
    stream.flush()


def _emit_scan(report: ScanReport, *, json_output: bool, batch_id: str = "") -> None:
    if json_output:
        payload = report.to_dict()
        if batch_id:
            payload["input_id"] = batch_id
        _write_local_stdout(json.dumps(payload, sort_keys=True) + "\n")
        return
    prefix = f"{batch_id}: " if batch_id else ""
    message = prefix + format_scan_report(report)
    if report.errors:
        print(message, file=sys.stderr)
    else:
        _write_local_stdout(message + "\n")


def _read_local_input(path: str | None) -> str:
    return read_bounded_stdin(sys.stdin.buffer) if path is None else read_bounded_file(Path(path))


def _scan_one(scanner: Scanner, path: str | None, input_id: str) -> tuple[ScanReport, int]:
    try:
        report = scan_text_input(scanner, _read_local_input(path), input_id=input_id)
    except UnsupportedInputError as exc:
        return error_report(exc.code, str(exc), input_id=input_id), 3
    except Exception:
        return error_report("internal_error", "Local scan or sanitization failed.", input_id=input_id), 2
    if report.status == "error":
        return report, 2
    return report, 0 if report.decision == "allow" else 1


def _finish_batch(summary: ScanSummary, exit_code: int, *, json_output: bool, had_deny: bool = False) -> None:
    finding_decision = "deny" if had_deny else "redact"
    decision = {0: "allow", 1: finding_decision, 2: "indeterminate", 3: "indeterminate"}[exit_code]
    if json_output:
        status = "error" if summary.inputs_failed else "completed"
        _write_local_stdout(
            f'],"status":"{status}","decision":"{decision}","summary":' + json.dumps(asdict(summary)) + "}\n"
        )
    else:
        _write_local_stdout(
            f"Batch: {decision}. {summary.inputs_scanned} scanned, {summary.inputs_failed} failed, "
            f"{summary.findings} finding(s).\n"
        )


def _scan_batch(scanner: Scanner, paths: Sequence[str], *, json_output: bool) -> int:
    """Stream each report before reading the next file. Only counters span the batch."""
    if json_output:
        _write_local_stdout('{"schema_version":2,"inputs":[')
    summary = ScanSummary(0, 0, 0)
    # Execution failures take precedence over input errors, then findings.
    priority = (0, 1, 3, 2)
    exit_code = 0
    had_deny = False
    for index, path in enumerate(paths, 1):
        input_id = f"input-{index}"
        report, code = _scan_one(scanner, path, input_id)
        if json_output and index > 1:
            _write_local_stdout(",")
        _emit_scan(report, json_output=json_output, batch_id=input_id)
        exit_code = max(exit_code, code, key=priority.index)
        had_deny = had_deny or report.decision == "deny"
        summary = ScanSummary(
            summary.inputs_scanned + report.summary.inputs_scanned,
            summary.inputs_failed + report.summary.inputs_failed,
            summary.findings + report.summary.findings,
            summary.truncated or report.summary.truncated,
        )
    _finish_batch(summary, exit_code, json_output=json_output, had_deny=had_deny)
    return exit_code


def _sanitize_to_stdout(scanner: Scanner, text: str) -> int:
    result = sanitize_text_input(scanner, text)
    if result.output is None:
        if result.report.status == "error":
            detail = result.report.errors[0].message if result.report.errors else "Local scan or sanitization failed."
            print(f"agent-dlp: {detail}", file=sys.stderr)
            return 2
        print("agent-dlp: Policy blocked the input.", file=sys.stderr)
        return 1
    _write_local_stdout(result.output)
    return 0


def _inspect_exit_code(report: InspectReport) -> int:
    if report.status == "completed":
        return 0
    code = report.errors[0].code if report.errors else "internal_error"
    if code in {"policy_blocked", "media_blocked", "sensitive_field", "mapping_budget", "request_too_large"}:
        return 1
    if code in {
        "input_too_large", "invalid_utf8", "unsupported_file_type",
        "symlink_rejected", "unreadable_input", "invalid_json",
    }:
        return 3
    return 2


def _emit_inspect(report: InspectReport, *, json_output: bool) -> None:
    if json_output:
        _write_local_stdout(json.dumps(report.to_dict(), sort_keys=True) + "\n")
        return
    message = format_inspect_report(report)
    if report.errors:
        print(f"agent-dlp: {message}", file=sys.stderr)
    else:
        _write_local_stdout(message + "\n")


def _run_inspect(scanner: Scanner, args: argparse.Namespace) -> int:
    strict = bool(args.strict)
    try:
        report = inspect_json_input(scanner, _read_local_input(args.path), strict=strict)
    except UnsupportedInputError as exc:
        report = inspect_error_report(exc.code, str(exc), strict=strict)
    except Exception:
        report = inspect_error_report("internal_error", "Local request inspection failed.", strict=strict)
    _emit_inspect(report, json_output=args.json)
    return _inspect_exit_code(report)


def _scan_or_sanitize(args: argparse.Namespace) -> int:
    try:
        scanner = Scanner(load_policy(local_policy_path(args.config_file, args.dlp_policy_file)), local_models_only=True)
    except (ConfigError, PolicyError):
        print("agent-dlp: Could not load the scan configuration or DLP policy.", file=sys.stderr)
        return 2
    except Exception:
        print("agent-dlp: Could not initialize the local scanner.", file=sys.stderr)
        return 2
    if args.command == "inspect":
        return _run_inspect(scanner, args)
    if args.command == "scan":
        if len(args.paths) > 1:
            return _scan_batch(scanner, args.paths, json_output=args.json)
        report, code = _scan_one(scanner, None if args.stdin else args.paths[0], "input-1")
        _emit_scan(report, json_output=args.json)
        return code
    try:
        return _sanitize_to_stdout(scanner, _read_local_input(args.path))
    except UnsupportedInputError as exc:
        print(f"agent-dlp: {exc}", file=sys.stderr)
        return 3
    except Exception:
        print("agent-dlp: Local scan or sanitization failed.", file=sys.stderr)
        return 2


def _trusted_hook_proxy_session(config_file: str | Path | None) -> Any:
    """Resolve an active proxy session strictly from trusted config files, never env overrides."""
    if not (
        os.environ.get("HTTPS_PROXY")
        or os.environ.get("https_proxy")
        or os.environ.get("HTTP_PROXY")
        or os.environ.get("http_proxy")
    ):
        return None
    from agent_dlp.hooks.session_proof import verify_active_proxy_session

    try:
        trusted = load_runtime_config(
            config_file=str(config_file) if config_file is not None else None,
            environ={},
        )
    except ConfigError:
        return None
    return verify_active_proxy_session(
        trusted_state_dir=trusted.state_dir,
        trusted_proxy_port=trusted.proxy_port,
        processes_path=DEFAULT_CONFIG.state_dir / "processes.json",
        env=os.environ,
    )


def _execute_hook_command(args: argparse.Namespace) -> int:
    from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
    from agent_dlp.hooks.engine import execute_hook_stream
    from agent_dlp.hooks.types import HookMode

    adapter = DEFAULT_HOOK_REGISTRY.get(args.runtime)
    mode = HookMode(args.mode)
    scanner: Scanner | None = None
    policy_error = False
    try:
        policy_path = local_policy_path(args.config_file, args.dlp_policy_file)
        scanner = Scanner(load_policy(policy_path), local_models_only=True)
    except (ConfigError, PolicyError, Exception):
        policy_error = True
    proxy_session = _trusted_hook_proxy_session(args.config_file) if not policy_error else None
    _, wire = execute_hook_stream(
        adapter,
        sys.stdin.buffer,
        scanner=scanner,
        mode=mode,
        policy_error=policy_error,
        metrics_file=args.metrics_file,
        proxy_session=proxy_session,
    )
    if wire.stdout:
        _write_local_stdout(wire.stdout)
    if wire.stderr:
        print(wire.stderr, end="", file=sys.stderr)
    return wire.exit_code


def _emit_hooks_payload(payload: Mapping[str, Any], text: str, *, as_json: bool) -> None:
    if as_json:
        _write_local_stdout(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    else:
        _write_local_stdout(text + "\n")


def _execute_hooks_lifecycle(args: argparse.Namespace) -> int:
    from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
    from agent_dlp.hooks.lifecycle import (
        HookLifecycleError,
        format_hooks_inspection,
        format_lifecycle_action,
        inspect_hooks,
        install_hooks,
        uninstall_hooks,
    )
    from agent_dlp.hooks.types import HookMode

    as_json = bool(args.json or args.format == "json")
    try:
        policy_path = local_policy_path(args.config_file, args.dlp_policy_file)
        if args.hooks_action == "install":
            result = install_hooks(
                DEFAULT_HOOK_REGISTRY.get(args.runtime),
                mode=HookMode(args.mode),
                home=args.home,
                policy_path=policy_path,
                command_options=local_selection_options(args.config_file, args.dlp_policy_file),
                dry_run=args.dry_run,
            )
            _emit_hooks_payload(result, format_lifecycle_action(result), as_json=as_json)
            return 0 if result["probe_passed"] else 1
        if args.hooks_action == "uninstall":
            result = uninstall_hooks(DEFAULT_HOOK_REGISTRY.get(args.runtime), home=args.home, dry_run=args.dry_run)
            _emit_hooks_payload(result, format_lifecycle_action(result), as_json=as_json)
            return 0
        probe = args.hooks_action == "doctor" or bool(getattr(args, "probe", False))
        report = inspect_hooks(
            DEFAULT_HOOK_REGISTRY,
            runtime=args.runtime,
            home=args.home,
            policy_path=policy_path,
            explicit_policy=bool(args.config_file or args.dlp_policy_file),
            probe=probe,
        )
        _emit_hooks_payload(report, format_hooks_inspection(report), as_json=as_json)
        return 0 if (not probe or report["overall_ok"]) else 1
    except (HookLifecycleError, ConfigError, PolicyError) as exc:
        print(f"agent-dlp: {exc}", file=sys.stderr)
        return 2


def _run_hooks_cli(args: argparse.Namespace) -> int:
    try:
        return _execute_hook_command(args) if args.command == "hook" else _execute_hooks_lifecycle(args)
    except (OSError, UnicodeError):
        print("agent-dlp: Could not write hook output.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


def _run_local(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.command == "scan" and args.stdin == bool(args.paths):
        parser.error(LOCAL_USAGE_ERROR)
    try:
        return _scan_or_sanitize(args)
    except (OSError, UnicodeError):
        print("agent-dlp: Could not write scanner output.", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


def _run_stack(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    from agent_dlp.stack.stats import StatsUsageError

    try:
        return _dispatch(args, parser)
    except (StatsUsageError, PolicyError, ConfigError) as exc:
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


def _cli_version() -> str:
    """Read the project version from ``pyproject.toml`` or installed metadata."""
    # Editable installs can retain stale distribution metadata after a version bump.
    try:
        with (ROOT / "pyproject.toml").open("rb") as metadata:
            return tomllib.load(metadata)["project"]["version"]
    except FileNotFoundError:
        from importlib.metadata import version

        return version("agent-dlp-proxy")


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments and dispatch to local, hooks, or stack command handlers."""
    parser = _parser()
    args, unrecognized = parser.parse_known_args(argv)
    if unrecognized:
        parser.error(LOCAL_USAGE_ERROR if args.command in LOCAL_COMMANDS else f"unrecognized arguments: {' '.join(unrecognized)}")
    if args.version:
        print(f"agent-dlp {_cli_version()}")
        return 0
    if args.command in LOCAL_COMMANDS:
        return _run_local(args, parser)
    if args.command in HOOK_COMMANDS:
        return _run_hooks_cli(args)
    if args.command is None:
        parser.error("a command is required")
    if args.dlp_policy_file is not None:
        parser.error("--dlp-policy-file requires scan, sanitize, or inspect")
    if args.command == "detectors":
        return run_detectors(args)
    return _run_stack(args, parser)


if __name__ == "__main__":
    raise SystemExit(main())

"""Start, stop, restart, and lock local loopback proxy services.

Orchestrates the lifecycle of the mitmproxy addon and optional Headroom
backends across Windows, Linux, and macOS. Health evaluation, stats collection,
DLP schema validation, and text rendering live in sibling modules.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, nullcontext, redirect_stdout, suppress
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import TYPE_CHECKING

from agent_dlp.config import DEFAULT_CONFIG, LOOPBACK, ROOT, SNAPSHOT_ENV, ConfigError, RuntimeConfig, load_runtime_config
from agent_dlp.dlp.policy import POLICY_FINGERPRINT_ENV, load_policy
from agent_dlp.proxy.routes import BACKEND_DEFAULT_ORIGINS, RouteRegistry
from agent_dlp.proxy.session import clear_sessions, prepare_session_registry
from agent_dlp.stack import health, stats as stack_stats
from agent_dlp.stack.ca import collect_extra_ca_pem, merge_no_proxy, protect_ca_directory
from agent_dlp.stack.state import Phase, StackState, read_state, write_state

if TYPE_CHECKING:
    from psutil import Process

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
# The process registry and lock stay in the checkout even when service state is redirected (see install.sh).
STATE = DEFAULT_CONFIG.state_dir / "processes.json"


def executable(environment: str, name: str) -> str:
    """Return the platform-specific executable path inside a virtualenv."""
    folder = "Scripts" if os.name == "nt" else "bin"
    return str(ROOT / environment / folder / (name + (".exe" if os.name == "nt" else "")))


@contextmanager
def stack_lock() -> Iterator[None]:
    """Acquire a non-blocking cross-platform lock for stack lifecycle commands."""
    STATE.parent.mkdir(parents=True, exist_ok=True)
    # The OS releases the lock when the command exits, even after a crash.
    with STATE.with_name("stack.lock").open("a+b") as lock_file:
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise RuntimeError("Another stack start or stop is in progress") from exc
            raise
        yield


def _terminate(owners: Sequence[Process], config: RuntimeConfig) -> None:
    """Gracefully terminate owned process trees, escalating to kill if needed."""
    import psutil

    processes: list[Process] = []
    for process in owners:
        processes.append(process)
        try:
            processes.extend(process.children(recursive=True))
        except psutil.NoSuchProcess:
            continue
    for process in reversed(processes):
        try:
            process.terminate()
        except psutil.NoSuchProcess:
            continue
    grace = config.shutdown_timeout_seconds * (8 / 11)
    _, alive = psutil.wait_procs(processes, timeout=grace)
    for process in alive:
        with suppress(psutil.NoSuchProcess):
            process.kill()
    _, alive = psutil.wait_procs(alive, timeout=config.shutdown_timeout_seconds - grace)
    if alive:
        raise RuntimeError("Some stack processes could not be stopped")


def _capture_pre_stop_stats(config: RuntimeConfig, target: Path | None) -> None:
    """Best-effort export of combined stats immediately before shutting down."""
    destination = target if target is not None else config.state_dir / "last-run-stats.json"
    with suppress(Exception):
        stack_stats.write_stats_export(destination, stack_stats.collect_stats(8, config))


def _retire_stack_sessions(state: StackState) -> None:
    """Retire sessions bound to ``state`` without touching unrelated registries."""
    registry = state.session_registry
    if registry is None:
        if state.processes:
            print(
                "agent-dlp: preserved session files because the process record lacks session registry ownership metadata.",
                file=sys.stderr,
            )
        return
    result = clear_sessions(Path(registry["state_dir"]), expected_registry_id=registry["registry_id"])
    if not result.trusted or result.preserved > 0:
        print("agent-dlp: skipped unverified or unowned entries during session cleanup.", file=sys.stderr)


def stop(config: RuntimeConfig = DEFAULT_CONFIG, *, warn: bool = False, save_stats: Path | None = None) -> None:
    """Stop all recorded stack services, optionally export stats, and clear owned sessions."""
    state = read_state(STATE)
    owners = list(health.owned_processes(state).values())
    if (owners and state.phase != Phase.STARTING) or save_stats is not None:
        _capture_pre_stop_stats(config, save_stats)
    if owners:
        stopping = replace(state, phase=Phase.STOPPING, operator=health.process_identity(os.getpid()), failure=None)
        write_state(STATE, stopping)
        if warn:
            print("Stopping services may interrupt active agent sessions.", file=sys.stderr)
        try:
            _terminate(owners, config)
        except BaseException:
            write_state(STATE, replace(stopping, phase=Phase.FAILED, operator=None, failure="STOP_FAILED"))
            raise
    STATE.unlink(missing_ok=True)
    _retire_stack_sessions(state)


def _prepare_service_launch(
    name: str,
    port: int,
    command: list[str],
    state_dir: Path,
    *,
    quiet: bool,
    bounded_logs: bool,
) -> tuple[list[str], Path]:
    """Append port flags for Headroom services and wrap commands with bounded logging."""
    launch_cmd = command if name == "mitmdump" else [*command, "--port", str(port)]
    log_path = state_dir / f"{name}.log"
    if not quiet and bounded_logs:
        launch_cmd = _bounded_command(name, launch_cmd, log_path)
    return launch_cmd, log_path


def launch_services(
    services: Sequence[tuple[str, int, list[str]]], env: dict[str, str], config: RuntimeConfig = DEFAULT_CONFIG,
    *, quiet: bool = False, cwd: Path = ROOT, bounded_logs: bool = True, policy_fingerprint: str | None = None,
    session_registry: dict[str, str] | None = None,
) -> list[tuple[str, int, subprocess.Popen[bytes]]]:
    """Spawn configured stack subprocesses and record their identities in state."""
    creationflags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    children: list[tuple[str, int, subprocess.Popen[bytes]]] = []
    config.state_dir.mkdir(parents=True, exist_ok=True)
    state = StackState(
        config=config.fingerprint(),
        policy=policy_fingerprint if config.mode.dlp_enabled else None,
        phase=Phase.STARTING,
        mode=config.mode,
        operator=health.process_identity(os.getpid()),
        session_registry=session_registry,
    )
    write_state(STATE, state)
    for name, port, command in services:
        launch_cmd, log_path = _prepare_service_launch(
            name, port, command, config.state_dir, quiet=quiet, bounded_logs=bounded_logs,
        )
        output = nullcontext(subprocess.DEVNULL) if quiet or bounded_logs else log_path.open("wb")
        with output as log:
            process = subprocess.Popen(  # noqa: S603
                launch_cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                env=env, cwd=cwd, text=False, creationflags=creationflags, start_new_session=os.name != "nt",
            )
        state = _record_service(state, name, port, process, config)
        children.append((name, port, process))
    return children


def _bounded_command(name: str, command: list[str], log: Path) -> list[str]:
    """Wrap a service command with runner.py so its log output stays bounded."""
    if not Path(command[0]).is_file():
        raise FileNotFoundError
    env, entry_point = (".venvs/runtime", "mitmdump") if name == "mitmdump" else (".venvs/headroom", "headroom")
    return [executable(env, "python"), "-P", str(PACKAGE_ROOT / "stack" / "runner.py"), str(log), entry_point, *command[1:]]


def _record_service(
    state: StackState, name: str, port: int, process: subprocess.Popen[bytes], config: RuntimeConfig,
) -> StackState:
    """Persist a launched service's identity without mutating ``state``, terminating on failure."""
    record = None
    try:
        record = {**health.process_identity(process.pid), "name": name, "port": port}
        updated = replace(state, processes=[*state.processes, record])
        write_state(STATE, updated)
        return updated
    except BaseException:
        owner = health.owned_process(record) if record is not None else None
        if owner is not None:
            _terminate([owner], config)
        elif process.poll() is None:
            process.kill()
            process.wait(timeout=config.shutdown_timeout_seconds)
        raise


def _pending_services(
    children: Sequence[tuple[str, int, subprocess.Popen[bytes]]],
    config: RuntimeConfig,
    deadline: float,
    ready_names: set[str] | None = None,
) -> list[str]:
    """Poll launched services, raising on early exit and returning unready names."""
    pending = []
    done = set() if ready_names is None else ready_names
    for name, port, process in children:
        if process.poll() is not None:
            raise RuntimeError(f"{name} exited. See {config.state_dir / (name + '.log')}")
        if name in done:
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not _service_ready(process.pid, port, config, min(1.0, remaining)):
            pending.append(name)
        else:
            done.add(name)
    return pending


def _service_ready(pid: int, port: int, config: RuntimeConfig, timeout: float) -> bool:
    """Return True when the owned process listens on port and passes health checks."""
    import psutil

    if not health.listening(port, min(0.25, timeout)):
        return False
    try:
        return health.has_listener(psutil.Process(pid), port) and health.ready(port, config, timeout=timeout)
    except psutil.NoSuchProcess:
        return False


def wait_until_ready(
    children: Sequence[tuple[str, int, subprocess.Popen[bytes]]], config: RuntimeConfig = DEFAULT_CONFIG,
) -> None:
    """Wait until all launched services report ready or startup timeout expires."""
    pending = [name for name, _, _ in children]
    ready_names: set[str] = set()
    deadline = time.monotonic() + config.startup_timeout_seconds
    while pending and time.monotonic() < deadline:
        pending = _pending_services(children, config, deadline, ready_names)
        if pending:
            time.sleep(max(0.0, min(0.5, deadline - time.monotonic())))
    if pending:
        raise RuntimeError(f"Startup timed out. Check {', '.join(pending)} logs")


def _sanitized_base_env() -> dict[str, str]:
    """Copy the current process environment with proxy, CA, and policy variables stripped."""
    blocked = {"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}
    return {
        key: value for key, value in os.environ.items()
        if not key.upper().endswith("_PROXY")
        and key.upper() not in blocked
        and key != POLICY_FINGERPRINT_ENV
    }


def service_environment(
    config: RuntimeConfig = DEFAULT_CONFIG,
    routes: RouteRegistry | None = None,
    *,
    policy_fingerprint: str | None = None,
    upstream_ca: Path | None = None,
) -> dict[str, str]:
    """Construct a sanitized subprocess environment with offline, proxy, CA, and snapshot flags."""
    env = _sanitized_base_env()
    env.update(
        HEADROOM_OFFLINE="1", HEADROOM_TELEMETRY="off", HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1", HF_HOME=str(ROOT / "model-cache"),
        HF_HUB_DISABLE_TELEMETRY="1", PYTHONUTF8="1", OMP_NUM_THREADS="2",
        HEADROOM_DISABLE_KOMPRESS="1", HEADROOM_KOMPRESS_WARMUP="0",
    )
    if upstream_ca is not None:
        env["SSL_CERT_FILE"] = str(upstream_ca)
        env["REQUESTS_CA_BUNDLE"] = str(upstream_ca)
    if config.upstream_proxy is not None:
        no_proxy = merge_no_proxy(os.environ.get("NO_PROXY") or os.environ.get("no_proxy"))
        env["HTTP_PROXY"] = config.upstream_proxy
        env["HTTPS_PROXY"] = config.upstream_proxy
        env["NO_PROXY"] = no_proxy
        if sys.platform != "win32":
            env["http_proxy"] = config.upstream_proxy
            env["https_proxy"] = config.upstream_proxy
            env["no_proxy"] = no_proxy
    registry = routes if routes is not None else config.routes
    if registry.allowed_base_urls():
        env["HEADROOM_ALLOWED_BASE_URLS"] = ",".join(registry.allowed_base_urls())
    if config.mode.dlp_enabled and policy_fingerprint is not None:
        env[POLICY_FINGERPRINT_ENV] = policy_fingerprint
    env[SNAPSHOT_ENV] = config.snapshot()
    return env


def _headroom_commands(config: RuntimeConfig) -> list[tuple[str, int, list[str]]]:
    """Build command tuples for the Anthropic, OpenAI, and Google Headroom proxies."""
    headroom = executable(".venvs/headroom", "headroom")
    common = [
        headroom, "proxy", "--host", LOOPBACK, "--no-telemetry",
        "--stateless", "--no-cache", "--no-tray", "--no-subscription-tracking",
    ]
    return [
        ("anthropic", config.anthropic_port, [*common, "--anthropic-api-url", BACKEND_DEFAULT_ORIGINS["anthropic"]]),
        ("openai", config.openai_port, [*common, "--openai-api-url", BACKEND_DEFAULT_ORIGINS["openai"]]),
        ("google", config.google_port, [*common, "--gemini-api-url", BACKEND_DEFAULT_ORIGINS["google"]]),
    ]


def service_commands(
    config: RuntimeConfig = DEFAULT_CONFIG,
    routes: RouteRegistry | None = None,
    *,
    upstream_ca: Path | None = None,
) -> list[tuple[str, int, list[str]]]:
    """Assemble launch commands for mitmdump and any mode-enabled Headroom backends."""
    registry = routes if routes is not None else config.routes
    services = _headroom_commands(config) if config.mode.uses_headroom else []
    hosts = registry.allow_hosts_regex()
    mitm_cmd = [
        executable(".venvs/runtime", "mitmdump"), "-s", str(PACKAGE_ROOT / "proxy" / "addon.py"),
        "--listen-host", LOOPBACK, "--set", f"confdir={config.ca_dir}", "--allow-hosts", hosts,
        "--set", "connection_strategy=lazy", "--set", "ssl_insecure=false", "--set", "flow_detail=0",
        "--set", "termlog_verbosity=warn", "-p", str(config.proxy_port),
    ]
    if upstream_ca is not None:
        mitm_cmd.extend(["--set", f"ssl_verify_upstream_trusted_ca={upstream_ca}"])
    if config.upstream_proxy is not None and not config.mode.uses_headroom:
        mitm_cmd.extend(["--mode", f"upstream:{config.upstream_proxy}"])
    services.append(("mitmdump", config.proxy_port, mitm_cmd))
    return services


def _ensure_ports_free(config: RuntimeConfig, target_state: Path, policy_fp: str | None) -> None:
    """Record PORT_IN_USE and raise if any configured stack port is already bound."""
    for port in config.ports:
        if health.listening(port):
            write_state(target_state, StackState(
                config=config.fingerprint(), policy=policy_fp, mode=config.mode,
                phase=Phase.FAILED, failure="PORT_IN_USE",
            ))
            raise RuntimeError(f"Stack port {port} is already in use. Select another port or free the listener.")


def start(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    """Validate policy and ports, launch stack services, and build the CA bundle."""
    policy_fp = load_policy(config.policy_path).fingerprint() if config.mode.dlp_enabled else None
    import certifi

    state = read_state(STATE)
    owners = health.owned_processes(state)
    if owners:
        if health.evaluate_health(config, state, owners, policy_fp)[0] == Phase.READY:
            print("Stack already ready.")
            return
        raise RuntimeError("The stack has running services. Check status before restarting.")
    _ensure_ports_free(config, STATE, policy_fp)
    try:
        protect_ca_directory(config.ca_dir)
        registry_id, preserved = prepare_session_registry(config.state_dir)
        if preserved:
            print(
                "agent-dlp: preserved unowned entries in the session directory during startup.",
                file=sys.stderr,
            )
        registry_meta = {"state_dir": str(config.state_dir.resolve()), "registry_id": registry_id}
        extra_pem = collect_extra_ca_pem(config, os.environ)
        upstream_bytes = Path(certifi.where()).read_bytes() + (b"\n" + extra_pem + b"\n" if extra_pem else b"")
        upstream_ca: Path | None = None
        if extra_pem:
            config.state_dir.mkdir(parents=True, exist_ok=True)
            upstream_ca = config.state_dir / "upstream-ca-bundle.pem"
            upstream_ca.write_bytes(upstream_bytes)
        env = service_environment(config, policy_fingerprint=policy_fp, upstream_ca=upstream_ca)
        wait_until_ready(
            launch_services(
                service_commands(config, upstream_ca=upstream_ca), env, config,
                policy_fingerprint=policy_fp, session_registry=registry_meta,
            ),
            config,
        )
        ca = (config.ca_dir / "mitmproxy-ca-cert.pem").read_bytes()
        config.ca_bundle.write_bytes(upstream_bytes + b"\n" + ca)
        write_state(STATE, replace(read_state(STATE), phase=Phase.READY, operator=None))
        print(f"Listening on {LOOPBACK} ports", *config.ports)
        print(config.mode.summary)
    except BaseException:
        stop(config)
        write_state(STATE, StackState(
            config=config.fingerprint(), policy=policy_fp, mode=config.mode,
            phase=Phase.FAILED, failure="START_FAILED", session_registry=None,
        ))
        raise


def restart(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    """Verify ports are not held externally, then stop and restart the stack."""
    if config.mode.dlp_enabled:
        load_policy(config.policy_path)
    owners = health.owned_processes(read_state(STATE))
    owner_ports: set[int] | None = None
    for port in config.ports:
        if not health.listening(port):
            continue
        if owner_ports is None:
            owner_ports = {owned for owner in owners.values() for owned in health.listening_ports(owner)}
        if port not in owner_ports:
            raise RuntimeError(f"Stack port {port} is already in use. Select another port or free the listener.")
    stop(config, warn=True)
    start(config)


def status(config: RuntimeConfig = DEFAULT_CONFIG) -> health.StatusReport:
    """Inspect process state, policy, and listeners to produce a structured status report."""
    return health.status(config, state_path=STATE)


def is_ready(config: RuntimeConfig) -> bool:
    """Return True when the stack status phase is READY."""
    return health.is_ready(config, state_path=STATE)


def ensure(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    """Start the stack if stopped, verify it is ready, or raise if degraded/failed."""
    if config.mode.dlp_enabled:
        load_policy(config.policy_path)
    report = status(config)
    if report["state"] == Phase.STOPPED:
        start(config)
    elif report["state"] != Phase.READY:
        raise RuntimeError(
            f"Stack is {report['state']} ({report['reason'] or 'operation in progress'}). Check agent-dlp status.",
        )


def _print_agent_env(config: RuntimeConfig, output_format: str) -> None:
    """Emit the proxy URL and CA bundle path in text or JSON format."""
    if output_format == "json":
        print(json.dumps({"proxy": config.proxy_url, "bundle": str(config.ca_bundle)}))
    else:
        sys.stdout.buffer.write(f"{config.proxy_url}\n{config.ca_bundle}\n".encode())


def _legacy_agent_env(action: str, config: RuntimeConfig) -> None:
    """Ensure or verify stack readiness before emitting legacy launcher environment data."""
    if action == "agent-env":
        load_policy(config.policy_path)
        if not is_ready(config):
            raise RuntimeError("The protected stack is unready. Check agent-dlp status.")
    else:
        with redirect_stdout(sys.stderr):
            ensure(config)


def _legacy_action(args: argparse.Namespace, config: RuntimeConfig) -> None:
    """Dispatch legacy CLI actions invoked via `python -m agent_dlp.stack.manager`."""
    if args.action == "stats":
        stack_stats.stats(
            watch=args.watch, recent=args.recent, config=config, json_output=args.json,
            export_path=getattr(args, "export", None),
        )
        return
    launch_output = args.agent_env or ("text" if args.action == "agent-env" else None)
    if launch_output and not config.mode.dlp_enabled:
        raise ConfigError("Legacy safe-* launchers require DLP. Use agent-dlp run for compression-only mode.")
    if launch_output:
        with stack_lock():
            _legacy_agent_env(args.action, config)
        _print_agent_env(config, launch_output)
        return
    with stack_lock():
        if args.action == "stop":
            stop(config, warn=True, save_stats=getattr(args, "save_stats", None))
        else:
            {"start": start, "ensure": ensure}[args.action](config)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("start", "stop", "ensure", "stats", "agent-env"))
    parser.add_argument("--json", action="store_true", help="Print versioned JSON (stats action only)")
    parser.add_argument("--agent-env", nargs="?", const="text", choices=("text", "json"), help=argparse.SUPPRESS)
    parser.add_argument(
        "--watch", nargs="?", const=2.0, type=float, metavar="SECONDS",
        help="Refresh stats continuously (stats action only; default: 2s)",
    )
    parser.add_argument(
        "--recent", type=int, default=8, metavar="COUNT",
        help="Number of recent redaction events to show (stats action only; default: 8, 0 to hide)",
    )
    parser.add_argument(
        "--export", type=Path, metavar="PATH", help="Atomically export combined stats JSON (stats action only)",
    )
    parser.add_argument(
        "--save-stats", type=Path, metavar="PATH", help="Save stats snapshot before stopping (stop action only)",
    )
    args = parser.parse_args()
    if args.agent_env and args.action not in ("ensure", "agent-env"):
        parser.error("--agent-env requires ensure or agent-env")
    if args.json and args.action != "stats":
        parser.error("--json requires stats")
    if args.export is not None and args.action != "stats":
        parser.error("--export requires stats")
    if args.save_stats is not None and args.action != "stop":
        parser.error("--save-stats requires stop")
    try:
        if args.action == "stats":
            stack_stats.validate_stats_options(args.watch, args.recent, args.json, export_path=args.export)
        _legacy_action(args, load_runtime_config())
    except stack_stats.StatsUsageError as exc:
        parser.exit(2, f"{exc}\n")
    except RuntimeError as exc:
        parser.exit(1, f"{exc}\n")

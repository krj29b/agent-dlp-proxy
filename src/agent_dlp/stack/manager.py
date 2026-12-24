"""Start, stop, monitor, and report on local loopback proxy services.

Manages the lifecycle of the mitmproxy addon and optional Headroom backends
across Windows, Linux, and macOS, including process ownership tracking, health
checks, CA bundle generation, and combined statistics reporting.
"""

from __future__ import annotations

import argparse
from collections.abc import Collection, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, redirect_stdout, suppress
from dataclasses import replace
from datetime import UTC, datetime
import errno
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time
from typing import TYPE_CHECKING, Any, TypedDict
from urllib.request import ProxyHandler, build_opener

from agent_dlp.config import DEFAULT_CONFIG, LOOPBACK, ROOT, SNAPSHOT_ENV, ConfigError, Mode, RoutePolicy, RuntimeConfig, load_runtime_config
from agent_dlp.dlp.policy import POLICY_FINGERPRINT_ENV, PolicyError, load_policy
from agent_dlp.dlp.identity import SCHEMA_VERSION as DETECTOR_SCHEMA_VERSION, layer_identity_fields
from agent_dlp.dlp.provenance import EVALUATION_STATUSES, LAYER_NAMES, ModelIdentity, detector_provenance
from agent_dlp.dlp.usage import usage_by_model, usage_counts
from agent_dlp.proxy.events import explain_reason
from agent_dlp.proxy.routes import BACKEND_DEFAULT_ORIGINS, RouteRegistry
from agent_dlp.proxy.session import SCOPE_ID_RE, clear_sessions
from agent_dlp.stack.ca import protect_ca_directory
from agent_dlp.stack.state import Phase, StackState, StateError, read_state, write_state

if TYPE_CHECKING:
    from psutil import Process

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
STATE = DEFAULT_CONFIG.state_dir / "processes.json"
PERF_RE = re.compile(r"\bPERF\b.*\btok_before=(\d+)\b.*\btotal_saved=(\d+)\b")
STATUS_REMEDIES = {
    "CA_BUNDLE_MISSING": "Restart the stack to regenerate the CA bundle.",
    "COMPONENT_UNREADY": "Check the service logs, then restart the stack.",
    "CONFIG_MISMATCH": "Restart to apply the selected configuration or DLP policy.",
    "OPERATION_INTERRUPTED": "Stop any remaining owned services before starting the stack.",
    "POLICY_INVALID": "Fix the selected DLP policy file before starting or restarting the stack.",
    "PORT_IN_USE": "Free the affected listener or choose a different port.",
    "STALE_STATE": "Start the stack to replace stale process records.",
    "START_FAILED": "Check the service logs and retry startup.",
    "STATE_INVALID": "Check the local process registry before attempting cleanup.",
    "STOP_FAILED": "Check the remaining owned services and retry shutdown.",
}


class ComponentStatus(TypedDict):
    """Health summary for a single managed stack component."""

    name: str
    port: int
    state: str


class StatusReport(TypedDict):
    """Versioned snapshot of the overall stack health and active policy state."""

    schema_version: int
    state: Phase
    mode: Mode | None
    configured_mode: Mode
    configured_route_policy: RoutePolicy
    active_route_policy: RoutePolicy | None
    protection: str
    reason: str | None
    remediation: str
    components: list[ComponentStatus]


def executable(environment, name):
    """Return the platform-specific executable path inside a virtualenv."""
    folder = "Scripts" if os.name == "nt" else "bin"
    return str(ROOT / environment / folder / (name + (".exe" if os.name == "nt" else "")))


def listening(port: int, timeout: float = 0.25) -> bool:
    """Return True if a TCP listener accepts connections on the loopback port."""
    try:
        with socket.create_connection((LOOPBACK, port), timeout=timeout):
            return True
    except OSError:
        return False


def _proxy_log_healthy(log: Path, ready_message: str, *, scanner_started: bool) -> bool:
    """Verify the mitmdump log reports readiness without script or addon errors."""
    try:
        text = log.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return scanner_started
    last_ready = text.rfind(ready_message)
    if last_ready < 0 and not scanner_started:
        return False
    tail = text[last_ready:] if last_ready >= 0 else text
    return "error in script " not in tail and "Addon error:" not in tail


def ready(
    port: int, config: RuntimeConfig = DEFAULT_CONFIG, *, timeout: float = 1.0, scanner_started: bool = False,
) -> bool:
    """Check whether the proxy or a Headroom backend on the given port is ready."""
    try:
        if port == config.proxy_port:
            if not listening(port, min(0.25, timeout)):
                return False
            return _proxy_log_healthy(
                config.state_dir / "mitmdump.log", config.mode.proxy_ready_message, scanner_started=scanner_started,
            )
        with build_opener(ProxyHandler({})).open(f"http://{LOOPBACK}:{port}/health", timeout=timeout) as response:
            return response.status == 200
    except OSError:
        return False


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


def _identity(pid: int) -> dict[str, int | float]:
    """Build a PID and creation-timestamp record to guard against PID reuse."""
    import psutil

    return {"pid": pid, "created": psutil.Process(pid).create_time()}


def _owned_process(item: dict[str, Any]) -> Process | None:
    """Resolve a live non-zombie process matching the recorded PID and start time."""
    import psutil

    try:
        process = psutil.Process(item["pid"])
        if process.create_time() == item["created"] and process.status() != psutil.STATUS_ZOMBIE:
            return process
    except psutil.NoSuchProcess:
        pass
    except psutil.AccessDenied:
        raise StateError("Could not verify ownership of a recorded stack process.") from None
    return None


def _owned_processes(state: StackState) -> dict[int, Process]:
    """Return a PID-to-Process map of all live processes owned by the stack state."""
    return {item["pid"]: process for item in state.processes if (process := _owned_process(item)) is not None}


def _listening_ports(owner: Process) -> set[int]:
    """Collect all loopback TCP ports currently bound by a process or its children."""
    import psutil

    try:
        processes = [owner, *owner.children(recursive=True)]
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return set()
    ports: set[int] = set()
    for process in processes:
        try:
            connections = process.net_connections(kind="tcp")
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
        for connection in connections:
            if (
                connection.status == psutil.CONN_LISTEN
                and isinstance(connection.laddr, tuple)
                and len(connection.laddr) >= 2
                and connection.laddr[0] == LOOPBACK
            ):
                ports.add(connection.laddr[1])
    return ports


def _has_listener(owner: Process, port: int) -> bool:
    """Return True if the process tree is listening on the specified loopback port."""
    return port in _listening_ports(owner)


def _terminate(owners: Sequence[Process], config: RuntimeConfig) -> None:
    """Gracefully terminate owned process trees, escalating to kill if needed."""
    import psutil

    processes = []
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
        _write_stats_export(destination, _collect_stats(8, config))


def stop(config: RuntimeConfig = DEFAULT_CONFIG, *, warn: bool = False, save_stats: Path | None = None) -> None:
    """Stop all recorded stack services, optionally export stats, and clear state."""
    state = read_state(STATE)
    owners = list(_owned_processes(state).values())
    if (owners and state.phase != Phase.STARTING) or save_stats is not None:
        _capture_pre_stop_stats(config, save_stats)
    if owners:
        stopping = replace(state, phase=Phase.STOPPING, operator=_identity(os.getpid()), failure=None)
        write_state(STATE, stopping)
        if warn:
            print("Stopping services may interrupt active agent sessions.", file=sys.stderr)
        try:
            _terminate(owners, config)
        except BaseException:
            write_state(STATE, replace(stopping, phase=Phase.FAILED, operator=None, failure="STOP_FAILED"))
            raise
    STATE.unlink(missing_ok=True)
    clear_sessions(config.state_dir)


def launch_services(
    services: Sequence[tuple[str, int, list[str]]], env: dict[str, str], config: RuntimeConfig = DEFAULT_CONFIG,
    *, quiet: bool = False, cwd: Path = ROOT, bounded_logs: bool = True, policy_fingerprint: str | None = None,
) -> list[tuple[str, int, subprocess.Popen[bytes]]]:
    """Spawn configured stack subprocesses and record their identities in state."""
    creationflags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    children = []
    config.state_dir.mkdir(parents=True, exist_ok=True)
    state = StackState(
        config=config.fingerprint(),
        policy=policy_fingerprint if config.mode.dlp_enabled else None,
        phase=Phase.STARTING,
        mode=config.mode,
        operator=_identity(os.getpid()),
    )
    write_state(STATE, state)
    for name, port, command in services:
        if name != "mitmdump":
            command = [*command, "--port", str(port)]
        log_path = config.state_dir / f"{name}.log"
        if not quiet and bounded_logs:
            command = _bounded_command(name, command, log_path)
        output = nullcontext(subprocess.DEVNULL) if quiet or bounded_logs else log_path.open("wb")
        with output as log:
            process = subprocess.Popen(  # noqa: S603
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                env=env, cwd=cwd, text=False, creationflags=creationflags, start_new_session=os.name != "nt",
            )
        _record_service(state, name, port, process, config)
        children.append((name, port, process))
    return children


def _bounded_command(name: str, command: list[str], log: Path) -> list[str]:
    """Wrap a service command with runner.py so its log output stays bounded."""
    if not Path(command[0]).is_file():
        raise FileNotFoundError
    env, entry_point = (".venvs/runtime", "mitmdump") if name == "mitmdump" else (".venvs/headroom", "headroom")
    return [executable(env, "python"), str(PACKAGE_ROOT / "stack" / "runner.py"), str(log), entry_point, *command[1:]]


def _record_service(
    state: StackState, name: str, port: int, process: subprocess.Popen[bytes], config: RuntimeConfig,
) -> None:
    """Persist a launched service's identity, terminating it if recording fails."""
    record = None
    try:
        record = {**_identity(process.pid), "name": name, "port": port}
        state.processes.append(record)
        write_state(STATE, state)
    except BaseException:
        owner = _owned_process(record) if record is not None else None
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

    if not listening(port, min(0.25, timeout)):
        return False
    try:
        return _has_listener(psutil.Process(pid), port) and ready(port, config, timeout=timeout)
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


def service_environment(
    config: RuntimeConfig = DEFAULT_CONFIG, routes: RouteRegistry | None = None, *, policy_fingerprint: str | None = None,
) -> dict[str, str]:
    """Construct a sanitized subprocess environment with offline and snapshot flags."""
    env = {
        key: value for key, value in os.environ.items()
        if not key.upper().endswith("_PROXY")
        and key.upper() not in {"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}
        and key != POLICY_FINGERPRINT_ENV
    }
    env.update(
        HEADROOM_OFFLINE="1", HEADROOM_TELEMETRY="off", HF_HUB_OFFLINE="1",
        TRANSFORMERS_OFFLINE="1", HF_HOME=str(ROOT / "model-cache"),
        HF_HUB_DISABLE_TELEMETRY="1", PYTHONUTF8="1", OMP_NUM_THREADS="2",
        HEADROOM_DISABLE_KOMPRESS="1", HEADROOM_KOMPRESS_WARMUP="0",
    )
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
    common = [headroom, "proxy", "--host", LOOPBACK, "--no-telemetry",
              "--stateless", "--no-cache", "--no-tray", "--no-subscription-tracking"]
    return [
        ("anthropic", config.anthropic_port, [*common, "--anthropic-api-url", BACKEND_DEFAULT_ORIGINS["anthropic"]]),
        ("openai", config.openai_port, [*common, "--openai-api-url", BACKEND_DEFAULT_ORIGINS["openai"]]),
        ("google", config.google_port, [*common, "--gemini-api-url", BACKEND_DEFAULT_ORIGINS["google"]]),
    ]


def service_commands(config: RuntimeConfig = DEFAULT_CONFIG, routes: RouteRegistry | None = None) -> list[tuple[str, int, list[str]]]:
    """Assemble launch commands for mitmdump and any mode-enabled Headroom backends."""
    registry = routes if routes is not None else config.routes
    services = _headroom_commands(config) if config.mode.uses_headroom else []
    hosts = registry.allow_hosts_regex()
    services.append(("mitmdump", config.proxy_port, [
        executable(".venvs/runtime", "mitmdump"), "-s", str(PACKAGE_ROOT / "proxy" / "addon.py"),
        "--listen-host", LOOPBACK, "--set", f"confdir={config.ca_dir}", "--allow-hosts", hosts,
        "--set", "connection_strategy=lazy", "--set", "ssl_insecure=false", "--set", "flow_detail=0",
        "--set", "termlog_verbosity=warn", "-p", str(config.proxy_port),
    ]))
    return services


def start(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    """Validate policy and ports, launch stack services, and build the CA bundle."""
    policy_fp = load_policy().fingerprint() if config.mode.dlp_enabled else None
    import certifi

    state = read_state(STATE)
    owners = _owned_processes(state)
    if owners:
        if _health(config, state, owners, policy_fp)[0] == Phase.READY:
            print("Stack already ready.")
            return
        raise RuntimeError("The stack has running services. Check status before restarting.")
    for port in config.ports:
        if listening(port):
            write_state(STATE, StackState(config=config.fingerprint(), policy=policy_fp, mode=config.mode,
                                          phase=Phase.FAILED, failure="PORT_IN_USE"))
            raise RuntimeError(f"Stack port {port} is already in use. Select another port or free the listener.")
    try:
        protect_ca_directory(config.ca_dir)
        clear_sessions(config.state_dir)
        env = service_environment(config, policy_fingerprint=policy_fp)
        wait_until_ready(launch_services(service_commands(config), env, config, policy_fingerprint=policy_fp), config)
        ca = (config.ca_dir / "mitmproxy-ca-cert.pem").read_bytes()
        config.ca_bundle.write_bytes(Path(certifi.where()).read_bytes() + b"\n" + ca)
        write_state(STATE, replace(read_state(STATE), phase=Phase.READY, operator=None))
        print(f"Listening on {LOOPBACK} ports", *config.ports)
        print(config.mode.summary)
    except BaseException:
        stop(config)
        write_state(STATE, StackState(config=config.fingerprint(), policy=policy_fp, mode=config.mode,
                                      phase=Phase.FAILED, failure="START_FAILED"))
        raise


def restart(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    """Verify ports are not held externally, then stop and restart the stack."""
    if config.mode.dlp_enabled:
        load_policy()
    owners = _owned_processes(read_state(STATE))
    owner_ports: set[int] | None = None
    for port in config.ports:
        if not listening(port):
            continue
        if owner_ports is None:
            owner_ports = {owned for owner in owners.values() for owned in _listening_ports(owner)}
        if port not in owner_ports:
            raise RuntimeError(f"Stack port {port} is already in use. Select another port or free the listener.")
    stop(config, warn=True)
    start(config)


def _named_processes(ports: dict[str, int], processes: Sequence[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Map recorded process entries to component names, matching unnamed legacy rows."""
    named: dict[str, dict[str, Any]] = {}
    unnamed: list[dict[str, Any]] = []
    for item in processes:
        name = item.get("name")
        if isinstance(name, str):
            named[name] = item
        else:
            unnamed.append(item)
    remaining = [name for name in ports if name not in named]
    for name, item in zip(remaining, unnamed, strict=False):
        named[name] = item
    return named


def _components(
    config: RuntimeConfig, state: StackState, owners: dict[int, Process], *, probe: bool,
) -> list[ComponentStatus]:
    """Build per-component status records for mitmdump and enabled Headroom services."""
    ports = {"mitmdump": config.proxy_port}
    if config.mode.uses_headroom:
        ports = {**config.headroom, **ports}
    named = _named_processes(ports, state.processes)
    return [
        {"name": name, "port": port, "state": _component_state(
            config, state, _component_owner(named.get(name), owners, port), port, probe,
        )}
        for name, port in ports.items()
    ]


def _component_owner(record: dict[str, Any] | None, owners: dict[int, Process], port: int) -> Process | None:
    """Return the owned process for a component record if it matches the expected port."""
    if record is None or record.get("port", port) != port:
        return None
    return owners.get(record["pid"])


def _component_state(
    config: RuntimeConfig, state: StackState, owner: Process | None, port: int, probe: bool,
) -> str:
    """Classify a single component as unverified, stopped, port_conflict, unready, or ready."""
    if not probe:
        return "unverified"
    if owner is None:
        return "port_conflict" if listening(port) else "stopped"
    if _has_listener(owner, port) and ready(port, config, scanner_started=state.phase == Phase.READY):
        return "ready"
    return "unready"


def _matches(config: RuntimeConfig, state: StackState, policy_fingerprint: str | None = None) -> bool:
    """Return True if the running stack state matches the requested config and policy."""
    if state.mode is not None and state.mode != config.mode:
        return False
    config_ok = state.config == config.fingerprint() or (state.config is None and config == DEFAULT_CONFIG)
    if not config_ok:
        return False
    if config.mode.dlp_enabled:
        return state.policy is not None and state.policy == policy_fingerprint
    return True


def _owner_mismatch_reason(
    config: RuntimeConfig, state: StackState, policy_fingerprint: str | None, policy_invalid: bool,
) -> str | None:
    """Return a degradation reason when active policy or config diverges from running state."""
    if config.mode.dlp_enabled and policy_invalid:
        return "POLICY_INVALID"
    if not _matches(config, state, policy_fingerprint):
        return "CONFIG_MISMATCH"
    return None


def _current_policy_fingerprint(config: RuntimeConfig) -> tuple[str | None, bool]:
    """Load the active DLP policy fingerprint, returning (None, True) on policy errors."""
    if not config.mode.dlp_enabled:
        return None, False
    try:
        return load_policy().fingerprint(), False
    except PolicyError:
        return None, True


def _health(
    config: RuntimeConfig, state: StackState, owners: dict[int, Process],
    policy_fingerprint: str | None = None, *, policy_invalid: bool = False,
) -> tuple[Phase, str | None, list[ComponentStatus]]:
    """Evaluate the overall stack phase, failure/degradation reason, and component states."""
    phase = state.phase
    if phase is not None and phase in (Phase.STARTING, Phase.STOPPING):
        components = _components(config, state, owners, probe=False)
        if state.operator is not None and _owned_process(state.operator) is not None:
            return phase, None, components
        return Phase.FAILED, "OPERATION_INTERRUPTED", components
    if state.phase == Phase.FAILED:
        return Phase.FAILED, state.failure, _components(config, state, owners, probe=False)
    if owners and (mismatch := _owner_mismatch_reason(config, state, policy_fingerprint, policy_invalid)):
        return Phase.DEGRADED, mismatch, _components(config, state, owners, probe=False)
    components = _components(config, state, owners, probe=True)
    if not owners and state.phase is None:
        return Phase.STOPPED, _stopped_reason(state, components), components
    phase, reason = _ready_phase(config, components, len(owners))
    return phase, reason, components


def _stopped_reason(state: StackState, components: list[ComponentStatus]) -> str | None:
    """Distinguish clean stops from port conflicts or stale process records."""
    if any(component["state"] == "port_conflict" for component in components):
        return "PORT_IN_USE"
    return "STALE_STATE" if state.processes else None


def _ready_phase(config: RuntimeConfig, components: list[ComponentStatus], owners: int) -> tuple[Phase, str | None]:
    """Return READY only when all components are ready and the CA bundle exists."""
    if owners != len(components) or any(component["state"] != "ready" for component in components):
        return Phase.DEGRADED, "COMPONENT_UNREADY"
    if not config.ca_bundle.is_file():
        return Phase.DEGRADED, "CA_BUNDLE_MISSING"
    return Phase.READY, None


def status(config: RuntimeConfig = DEFAULT_CONFIG) -> StatusReport:
    """Inspect process state, policy, and listeners to produce a structured status report."""
    try:
        state = read_state(STATE)
        owners = _owned_processes(state)
        policy_fp, policy_invalid = _current_policy_fingerprint(config)
        phase, reason, components = _health(config, state, owners, policy_fp, policy_invalid=policy_invalid)
    except (StateError, OSError):
        state, owners = StackState(), {}
        phase, reason, components = Phase.FAILED, "STATE_INVALID", _components(config, state, owners, probe=False)
    mode = state.mode if reason in ("CONFIG_MISMATCH", "POLICY_INVALID") else state.mode or config.mode
    protection = "disabled" if mode is not None and not mode.dlp_enabled else "unverified"
    active_route_policy = None
    if phase == Phase.READY and mode is not None and mode.dlp_enabled:
        protection = "enabled_on_mapped_routes"
        active_route_policy = config.route_policy
    return {
        "schema_version": 1, "state": phase, "mode": mode, "configured_mode": config.mode,
        "configured_route_policy": config.route_policy, "active_route_policy": active_route_policy,
        "protection": protection, "reason": reason, "remediation": STATUS_REMEDIES.get(reason, "") if reason else "",
        "components": components,
    }


def is_ready(config: RuntimeConfig) -> bool:
    """Return True when the stack status phase is READY."""
    return status(config)["state"] == Phase.READY


def ensure(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    """Start the stack if stopped, verify it is ready, or raise if degraded/failed."""
    if config.mode.dlp_enabled:
        load_policy()
    report = status(config)
    if report["state"] == Phase.STOPPED:
        start(config)
    elif report["state"] != Phase.READY:
        raise RuntimeError(f"Stack is {report['state']} ({report['reason'] or 'operation in progress'}). Check agent-dlp status.")


HEADROOM_LIVE_EXTRAS = (
    "mode",
    "new_input_tokens",
    "new_input_savings_pct",
    "cache_read_tokens",
    "cache_hit_rate_pct",
    "cache_busts",
    "cache_savings_usd",
)


def _mapping(value: object) -> Mapping[str, Any]:
    """Return value as a mapping, or an empty dict if it is not a Mapping."""
    return value if isinstance(value, Mapping) else {}


def _opt_str(data: Mapping[str, Any], key: str) -> str | None:
    """Return a non-empty string field value, or None."""
    value = data.get(key)
    return value if isinstance(value, str) and value else None


def _opt_nonneg_int(data: Mapping[str, Any], key: str) -> int | None:
    """Return a non-negative strict int field value (excluding bool), or None."""
    value = data.get(key)
    return value if type(value) is int and value >= 0 else None


def _opt_finite_float(data: Mapping[str, Any], key: str, *, nonneg: bool = False) -> float | None:
    """Return a finite float field value (optionally non-negative), or None."""
    value = data.get(key)
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and (not nonneg or value >= 0):
        return float(value)
    return None


def _headroom_live_extras(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Extract optional mode, new-input, and prefix-cache metrics from live stats."""
    summary = _mapping(payload.get("summary"))
    tokens = _mapping(payload.get("tokens"))
    cache_totals = _mapping(_mapping(payload.get("prefix_cache")).get("totals"))
    return {
        "mode": _opt_str(summary, "mode"),
        "new_input_tokens": _opt_nonneg_int(tokens, "new_input_tokens"),
        "new_input_savings_pct": _opt_finite_float(tokens, "new_input_savings_percent", nonneg=True),
        "cache_read_tokens": _opt_nonneg_int(cache_totals, "cache_read_tokens"),
        "cache_hit_rate_pct": _opt_finite_float(cache_totals, "hit_rate", nonneg=True),
        "cache_busts": _opt_nonneg_int(cache_totals, "bust_count"),
        "cache_savings_usd": _opt_finite_float(cache_totals, "net_savings_usd"),
    }


def _codex_ws_saved(summary: Mapping[str, Any]) -> int:
    """Return positive Codex WebSocket tokens saved from a Headroom summary, or 0."""
    codex_ws = summary.get("codex_ws")
    saved = codex_ws.get("tokens_saved", 0) if isinstance(codex_ws, Mapping) else 0
    return saved if type(saved) is int and saved > 0 else 0


def headroom_live_stats(port: int) -> dict[str, Any] | None:
    """Query a running Headroom proxy's /stats endpoint on localhost."""
    try:
        with build_opener(ProxyHandler({})).open(f"http://127.0.0.1:{port}/stats", timeout=1.5) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(payload, Mapping):
        return None
    summary = _mapping(payload.get("summary"))
    compression = _mapping(summary.get("compression"))
    tokens = _mapping(payload.get("tokens"))
    cost = _mapping(summary.get("cost"))
    ws_saved = _codex_ws_saved(summary)
    before = (compression.get("total_tokens_before") or tokens.get("total_before_compression") or 0) + ws_saved
    saved = (compression.get("total_tokens_saved_all_layers") or compression.get("total_tokens_removed") or 0) + ws_saved
    pct = (saved * 100.0 / before) if before else compression.get("avg_compression_pct", 0.0)
    return {
        "source": "live",
        "requests": summary.get("api_requests", 0),
        "compressed": compression.get("requests_compressed", 0),
        "tokens_before": before,
        "tokens_saved": saved,
        "compression_pct": pct,
        "saved_usd": cost.get("total_saved_usd", 0.0),
        **_headroom_live_extras(payload),
    }


def headroom_log_stats(name: str, config: RuntimeConfig = DEFAULT_CONFIG) -> dict[str, Any] | None:
    """Fallback parser that aggregates PERF token-savings lines from Headroom logs."""
    log = config.state_dir / f"{name}.log"
    requests = compressed = before = saved = 0
    for line in _log_lines(log.with_suffix(".log.1"), log):
        match = PERF_RE.search(line)
        if not match:
            continue
        requests += 1
        req_before, req_saved = int(match[1]), int(match[2])
        before += req_before
        saved += req_saved
        compressed += int(req_saved > 0)
    return {
        "source": "logs",
        "requests": requests,
        "compressed": compressed,
        "tokens_before": before,
        "tokens_saved": saved,
        "compression_pct": (saved * 100.0 / before) if before else 0.0,
        "saved_usd": 0.0,
        **dict.fromkeys(HEADROOM_LIVE_EXTRAS),
    }


def _log_lines(*paths: Path) -> Iterator[str]:
    """Yield lines across existing log files, skipping any missing paths."""
    for path in paths:
        try:
            with path.open(encoding="utf-8", errors="replace") as log:
                yield from log
        except FileNotFoundError:
            continue


def render_table(
    headers: Sequence[str], rows: Sequence[Sequence[str]], align_right: Collection[int] = (),
) -> tuple[list[str], str]:
    """Format aligned plain-text table lines and return them alongside the divider rule."""
    widths = [max(len(header), *(len(row[i]) for row in rows)) for i, header in enumerate(headers)]

    def fmt(row: Sequence[str]) -> str:
        return "  ".join(
            cell.rjust(width) if i in align_right else cell.ljust(width)
            for i, (cell, width) in enumerate(zip(row, widths, strict=True))
        ).rstrip()

    rule = "  ".join("-" * width for width in widths)
    return [fmt(headers), rule, *(fmt(row) for row in rows)], rule


type HeadroomEntry = tuple[str, int, dict[str, Any] | None]


def _sum_optional_ints(items: Sequence[Mapping[str, Any]], key: str) -> int | None:
    """Sum strict integer values for key across items, returning None if none are present."""
    values = [value for item in items if type(value := item.get(key)) is int]
    return sum(values) if values else None


def _sum_optional_floats(items: Sequence[Mapping[str, Any]], key: str) -> float | None:
    """Sum finite numeric values for key across items rounded to 6 decimals, or None."""
    values = [
        float(value) for item in items
        if isinstance(value := item.get(key), (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    ]
    return round(sum(values), 6) if values else None


def _ratio_pct(numerator: int | None, denominator: int) -> float | None:
    """Compute numerator / denominator as a percentage, or None if unavailable."""
    if numerator is None or denominator <= 0:
        return None
    return numerator * 100.0 / denominator


def _headroom_cache_totals(services: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate new-input compression and prefix-cache totals across live Headroom services."""
    live = [item for item in services.values() if item.get("source") == "live"]
    cache_read = _sum_optional_ints(live, "cache_read_tokens")
    new_input = _sum_optional_ints(live, "new_input_tokens")
    cache_busts = _sum_optional_ints(live, "cache_busts")
    cache_savings_usd = _sum_optional_floats(live, "cache_savings_usd")
    hit_denom = (cache_read + new_input) if (cache_read is not None and new_input is not None) else 0
    new_input_saved = sum(int(item.get("tokens_saved", 0)) for item in live if type(item.get("new_input_tokens")) is int)
    comp_denom = (new_input + new_input_saved) if new_input is not None else 0
    return {
        "new_input_tokens": new_input,
        "new_input_savings_pct": _ratio_pct(new_input_saved, comp_denom),
        "cache_read_tokens": cache_read,
        "cache_hit_rate_pct": _ratio_pct(cache_read, hit_denom),
        "cache_busts": cache_busts,
        "cache_savings_usd": cache_savings_usd,
    }


def _headroom_report(entries: Sequence[HeadroomEntry]) -> dict[str, Any]:
    """Combine per-service Headroom stats entries into a report with totals."""
    services: dict[str, dict[str, Any]] = {}
    totals: dict[str, Any] = dict.fromkeys(("requests", "compressed", "tokens_before", "tokens_saved", "saved_usd"), 0)
    extras_default = dict.fromkeys(HEADROOM_LIVE_EXTRAS)
    for name, port, item in entries:
        if item is None:
            services[name] = {
                "port": port, "source": "offline", **dict.fromkeys(totals), "compression_pct": None, **extras_default,
            }
            continue
        services[name] = {"port": port, **extras_default, **item, "saved_usd": float(item.get("saved_usd", 0.0))}
        for field in totals:
            totals[field] += services[name].get(field, 0)
    before = totals["tokens_before"]
    totals["compression_pct"] = totals["tokens_saved"] * 100.0 / before if before else 0.0
    totals.update(_headroom_cache_totals(services))
    return {"services": services, "totals": totals}


def _format_saved_usd(item: Mapping[str, Any]) -> str:
    """Format dollar savings, showing 'n/a' when tokens were saved without pricing."""
    amount = float(item.get("saved_usd") or 0.0)
    if amount <= 0.0 and item.get("tokens_saved", 0) > 0:
        return "n/a"
    return f"${amount:.4f}"


def _headroom_row(name: str, item: dict[str, Any]) -> tuple[str, ...]:
    """Build a display table row for a single Headroom service or total line."""
    if item.get("source") == "offline":
        return (name, str(item["port"]), "offline", "-", "-", "-", "-", "-", "-")
    return (
        name, str(item.get("port", "")), item.get("source", ""), str(item["requests"]),
        str(item["compressed"]), str(item["tokens_before"]), str(item["tokens_saved"]),
        f"{item['compression_pct']:.2f}%", _format_saved_usd(item),
    )


def _format_headroom_cache_summary(totals: Mapping[str, Any]) -> str | None:
    """Format a one-line prefix-cache and new-input compression summary, if available."""
    parts: list[str] = []
    hit_rate = totals.get("cache_hit_rate_pct")
    cached = totals.get("cache_read_tokens")
    new_in = totals.get("new_input_tokens")
    if hit_rate is not None and cached is not None and new_in is not None:
        parts.append(f"Prefix cache: {hit_rate:.1f}% hit ({cached:,} cached / {new_in:,} new)")
    elif cached is not None:
        parts.append(f"Prefix cache: {cached:,} cached")
    if (busts := totals.get("cache_busts")) is not None:
        parts.append(f"{busts} busts")
    if (comp_pct := totals.get("new_input_savings_pct")) is not None:
        parts.append(f"New-input compression: {comp_pct:.1f}%")
    if (saved_usd := totals.get("cache_savings_usd")) is not None:
        parts.append(f"Cache saved: ${saved_usd:.4f}")
    return " | ".join(parts) if parts else None


def _render_headroom(report: dict[str, Any]) -> list[str]:
    """Render the Headroom statistics table and optional prefix-cache summary line."""
    headers = ("Service", "Port", "Source", "Reqs", "Comp", "Tokens In", "Saved", "Ratio", "Saved $")
    rows = [_headroom_row(name, item) for name, item in report["services"].items()]
    rows.append(_headroom_row("total", report["totals"]))
    table, rule = render_table(headers, rows, align_right={1, 3, 4, 5, 6, 7, 8})
    table.insert(-1, rule)
    lines = ["Headroom", *table]
    if summary := _format_headroom_cache_summary(report["totals"]):
        lines.append(summary)
    return lines


def format_headroom_stats(entries: Sequence[HeadroomEntry]) -> list[str]:
    """Build and render a formatted Headroom statistics section from raw entries."""
    return _render_headroom(_headroom_report(entries))


MAX_DISPLAY_TOKENS = 2


def _format_event_tokens(tokens: list[str], total: int) -> str:
    """Format up to MAX_DISPLAY_TOKENS redacted placeholders with an overflow suffix."""
    shown = tokens[:MAX_DISPLAY_TOKENS]
    remaining = max(total - len(shown), 0)
    text = ", ".join(shown) if shown else "-"
    return f"{text} (+{remaining} more)" if remaining else text


def format_recent_redactions(events: list[dict[str, Any]], *, limit: int = 8) -> list[str]:
    """Render a compact table of the most recent redaction events."""
    if not events or limit <= 0:
        return []
    rows = []
    for event in events[-limit:]:
        by_kind = event.get("by_kind", {})
        counts = ", ".join(f"{kind}={count}" for kind, count in sorted(by_kind.items())) or "-"
        tokens = event.get("tokens", [])
        total = int(event.get("total", len(tokens)))
        rows.append((
            str(event.get("ts", "-")),
            str(event.get("endpoint") or "-"),
            counts,
            _format_event_tokens(tokens, total),
        ))
    table, _ = render_table(("Time", "Endpoint", "Categories", "Redacted Tokens"), rows)
    return ["", "Recent Redactions", *table]


DLP_COUNTS = ("requests", "requests_with_redactions", "rejected", "blocked", "secrets_total", "redactions_total")


def _read_text_retry(path: Path) -> str:
    """Read UTF-8 text from path, retrying brief PermissionErrors caused by atomic swaps."""
    for attempt in range(4):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            time.sleep(0.02 * (attempt + 1))
    return path.read_text(encoding="utf-8")


def _read_dlp_report(path: Path, recent_limit: int) -> dict[str, Any]:
    """Load and validate dlp-stats.json, returning an unavailable sentinel if missing."""
    try:
        data = json.loads(_read_text_retry(path))
        return _dlp_report(data, recent_limit)
    except FileNotFoundError:
        return {"available": False}
    except (OSError, ValueError, RecursionError, OverflowError):
        raise RuntimeError("DLP statistics file is unreadable or corrupt (dlp-stats.json).") from None


def _dlp_counts(data: dict[str, Any]) -> dict[str, int]:
    """Extract and validate top-level non-negative integer DLP counters."""
    counts = {key: data.get(key, 0) for key in DLP_COUNTS}
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError
    return counts


def _dlp_report(data: object, recent_limit: int) -> dict[str, Any]:
    """Validate and normalize a parsed dlp-stats.json payload (schema v1 or v2)."""
    if not isinstance(data, dict):
        raise ValueError
    version = data.get("schema_version", 1)
    if type(version) is not int or version not in (1, 2):
        raise ValueError
    recent = data.get("recent", [])
    if not _valid_recent(recent):
        raise ValueError
    rejected_by_reason = _counter_map(data.get("rejected_by_reason", {}))
    blocked_by_reason = _counter_map(data.get("blocked_by_reason", {}))
    return {
        "available": True, "stats_schema_version": version, **_dlp_counts(data),
        "by_kind": _counter_map(data.get("by_kind", {})),
        "rejected_by_reason": rejected_by_reason,
        "blocked_by_reason": blocked_by_reason,
        "reason_explanations": _reason_explanations_map(rejected_by_reason, blocked_by_reason),
        "recent": [_project_event(event) for event in recent[-recent_limit:]] if recent_limit else [],
        **_dlp_extensions(data),
    }


def _reason_explanations_map(
    rejected_by_reason: Mapping[str, int],
    blocked_by_reason: Mapping[str, int],
) -> dict[str, dict[str, str]]:
    """Map active fixed rejection and block reason codes to static explanations."""
    codes = sorted({
        code for mapping in (rejected_by_reason, blocked_by_reason)
        for code, count in mapping.items() if count > 0
    })
    explanations: dict[str, dict[str, str]] = {}
    for code in codes:
        if (info := explain_reason(code)) is not None:
            explanations[code] = {"explanation": info.explanation, "next_step": info.next_step}
    return explanations


def _format_reason_explanations(data: Mapping[str, Any]) -> list[str]:
    """Render static explanation and next-step lines for active reason codes."""
    explanations = data.get("reason_explanations")
    if not isinstance(explanations, Mapping) or not explanations:
        return []
    lines = ["Reason explanations:"]
    for code, entry in sorted(explanations.items()):
        lines.append(f"  {code}: {entry['explanation']} Next: {entry['next_step']}")
    return lines


def _counter_map(value: object) -> dict[str, int]:
    """Validate that value is a dict mapping keys to non-negative strict integers."""
    if not isinstance(value, dict) or any(type(count) is not int or count < 0 for count in value.values()):
        raise ValueError
    return value


def _project_event(event: dict[str, Any]) -> dict[str, Any]:
    """Keep only the public display fields from a recent redaction event."""
    return {key: event[key] for key in ("ts", "endpoint", "total", "by_kind", "tokens") if key in event}


def _valid_recent(recent: object) -> bool:
    """Return True if recent is a list of schema-valid redaction events."""
    return isinstance(recent, list) and all(_valid_event(event) for event in recent)


def _valid_event(event: object) -> bool:
    """Validate the field types of a single recent redaction event record."""
    if not isinstance(event, dict):
        return False
    tokens = event.get("tokens", [])
    _counter_map(event.get("by_kind", {}))
    return (
        isinstance(tokens, list) and all(isinstance(token, str) for token in tokens)
        and _valid_stat(event.get("total", 0), int)
        and isinstance(event.get("endpoint", ""), str)
        and isinstance(event.get("ts", ""), str)
    )


DLP_RECORDS: dict[str, dict[str, Any]] = {
    "blocked_by_status": dict.fromkeys(("413", "422", "503"), int),
    "unmapped_routes": {"allowed": int, "blocked": int},
    "vault": {
        **dict.fromkeys(("entries", "capacity", "minted_total", "reused_total", "evictions_total"), int),
        "occupancy_pct": float,
    },
    "restoration": {
        **dict.fromkeys(("responses_sse", "responses_json", "placeholders_restored_total"), int),
        "fallbacks": {"decode_error": int, "sse_abort": int},
    },
    "performance": {
        "bytes_scanned_total": int,
        "scan_latency_ms": {"count": int, "avg": float, "p95": float, "max": float},
        "span_cache": {**dict.fromkeys(("hits", "misses", "entries", "capacity"), int), "hit_rate_pct": float},
    },
    "policy": {
        **dict.fromkeys(("deny_terms_count", "internal_domains_count", "allow_terms_count"), int),
        **dict.fromkeys(("mask_local_usernames", "mask_private_ips", "prose_ner_enabled"), bool),
    },
}


def _project_stat(value: Any, shape: Any) -> Any:
    """Recursively validate value against a nested type/dict schema definition."""
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            raise ValueError
        return {key: _project_stat(value.get(key), field_type) for key, field_type in shape.items()}
    if not _valid_stat(value, shape):
        raise ValueError
    return value


def _valid_stat(value: Any, shape: type) -> bool:
    """Check whether value matches the expected scalar stat type and constraints."""
    if shape is float:
        return type(value) in (float, int) and math.isfinite(value) and value >= 0
    return type(value) is shape and (shape is not int or value >= 0)


RESOURCE_FIELDS = dict.fromkeys(
    (
        "scans_active", "scans_active_peak", "scans_active_limit",
        "scans_queued", "scans_queued_peak", "scans_queued_limit",
        "pending_scan_bytes", "pending_scan_peak_bytes", "pending_scan_limit_bytes",
        "inflight_mapping_bytes", "inflight_mapping_peak_bytes", "inflight_mapping_limit_bytes",
        "restoration_snapshot_bytes", "restoration_snapshot_peak_bytes", "restoration_snapshot_limit_bytes",
        "overload_rejections",
    ),
    int,
)
BYTE_BUDGET_FIELDS = ("bytes", "max_bytes", "peak_bytes")


def _project_optional_ints(source: Mapping[str, Any], target: dict[str, Any], keys: tuple[str, ...]) -> None:
    """Copy validated optional non-negative integer fields from source into target."""
    for key in keys:
        if key in source:
            target[key] = _project_stat(source[key], int)


def _usage_breakdown(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize aggregate and per-model upstream token usage counts."""
    return {"total": usage_counts(entry.get("total")), "by_model": usage_by_model(entry.get("by_model"))}


def _project_usage(usage: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize upstream usage metrics including valid session-scoped breakdowns."""
    sessions = usage.get("by_session")
    by_session = {
        scope: _usage_breakdown(entry)
        for scope, entry in sessions.items()
        if isinstance(scope, str) and SCOPE_ID_RE.fullmatch(scope) and isinstance(entry, Mapping)
    } if isinstance(sessions, Mapping) else {}
    return {**_usage_breakdown(usage), "by_session": by_session}


def _project_transport(transport: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize HTTP transport and framing telemetry counters."""
    return {
        "client_http": _counter_map(transport.get("client_http", {})),
        "response_framing": _counter_map(transport.get("response_framing", {})),
        "flow_errors": _project_stat(transport.get("flow_errors", 0), int),
        "disconnect_before_terminal": _project_stat(transport.get("disconnect_before_terminal", 0), int),
        "disconnect_after_terminal": _project_stat(transport.get("disconnect_after_terminal", 0), int),
    }


def _valid_layer_list(value: object) -> list[str]:
    """Validate that value is a list of known detector layer names."""
    if not isinstance(value, list) or not all(isinstance(item, str) and item in LAYER_NAMES for item in value):
        raise ValueError
    return list(value)


def _hex_digest(value: Any, length: int = 64) -> str:
    if not isinstance(value, str) or len(value) != length or not re.fullmatch(r"[a-f0-9]+", value):
        raise ValueError
    return value


def _project_model(value: Any) -> dict[str, str | None]:
    if not isinstance(value, dict):
        raise ValueError
    language, backend = value.get("language"), value.get("backend")
    if language not in ("en", "pl") or backend not in ("torch", "onnx"):
        raise ValueError
    revision, digest = value.get("revision"), value.get("model_digest")
    return ModelIdentity(
        language, backend, _hex_digest(revision, 40) if revision is not None else None,
        _hex_digest(digest) if digest is not None else None,
    ).to_dict()


def _project_identity(detector: Mapping[str, Any]) -> dict[str, Any]:
    schema = _project_stat(detector.get("schema_version", 1), int)
    if schema == 1:
        return {}
    count = _project_stat(detector.get("detector_count"), int)
    if schema != DETECTOR_SCHEMA_VERSION or count < 1:
        raise ValueError
    result: dict[str, Any] = {"schema_version": schema, "detector_count": count}
    for key in ("rules_digest", "implementation_digest", "detector_digest"):
        result[key] = _hex_digest(detector.get(key))
    result.update(layer_identity_fields(detector))
    if "models" in detector:
        models = detector["models"]
        if not isinstance(models, list) or len(models) > 2:
            raise ValueError
        result["models"] = [_project_model(model) for model in models]
    return result


def _project_detector(detector: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize detector-set identity and execution provenance."""
    version = _project_stat(detector.get("version"), str)
    digest = _project_stat(detector.get("digest"), str)
    digest_prefix = _project_stat(detector.get("digest_prefix"), str)
    status = _project_stat(detector.get("evaluation_status"), str)
    if status not in EVALUATION_STATUSES:
        raise ValueError
    projected: dict[str, Any] = {
        **_project_identity(detector),
        "version": version,
        "digest": digest,
        "digest_prefix": digest_prefix,
        "enabled_layers": _valid_layer_list(detector.get("enabled_layers")),
        "executed_layers": _valid_layer_list(detector.get("executed_layers")),
        "evaluation_status": status,
    }
    if "incomplete_layers" in detector:
        projected["incomplete_layers"] = _valid_layer_list(detector.get("incomplete_layers"))
    return projected


def _project_policy_and_encoded(data: dict[str, Any], out: dict[str, Any]) -> None:
    """Populate optional policy flags, media policy, and encoded-scanning counters."""
    if out["policy"] is not None:
        raw_policy = data["policy"]
        for key in ("scan_encoded_values", "scan_normalized_values"):
            if key in raw_policy:
                out["policy"][key] = _project_stat(raw_policy[key], bool)
        if "block_terms_count" in raw_policy:
            out["policy"]["block_terms_count"] = _project_stat(raw_policy["block_terms_count"], int)
        if "media_images" in raw_policy:
            media_images = _project_stat(raw_policy["media_images"], str)
            if media_images not in ("allow", "block"):
                raise ValueError
            out["policy"]["media_images"] = media_images
    _project_optional_ints(data, out, ("encoded_detections", "encoded_scan_skipped"))
    _project_optional_ints(data, out, ("normalized_detections", "normalization_incomplete"))


def _apply_optional_extensions(data: dict[str, Any], out: dict[str, Any]) -> None:
    """Populate optional v2 DLP stats sections (limits, budgets, detector, transport, usage)."""
    if out["blocked_by_status"] is not None:
        _project_optional_ints(data["blocked_by_status"], out["blocked_by_status"], ("403",))
    if out["restoration"] is not None:
        count = data["restoration"]["fallbacks"].get("output_limit", 0)
        out["restoration"]["fallbacks"]["output_limit"] = _project_stat(count, int)
        _project_optional_ints(data["restoration"], out["restoration"], ("expected_mapping_misses_total",))
    if out["vault"] is not None:
        _project_optional_ints(data["vault"], out["vault"], BYTE_BUDGET_FIELDS)
    if out["performance"] is not None:
        _project_optional_ints(data["performance"]["span_cache"], out["performance"]["span_cache"], BYTE_BUDGET_FIELDS)
    _project_policy_and_encoded(data, out)
    resources = data.get("resources")
    out["resources"] = _project_stat(resources, RESOURCE_FIELDS) if resources else None
    detector = data.get("detector")
    if isinstance(detector, Mapping):
        out["detector"] = _project_detector(detector)
    elif detector is not None:
        raise ValueError
    if isinstance(transport := data.get("transport"), Mapping):
        out["transport"] = _project_transport(transport)
    if isinstance(usage := data.get("upstream_usage"), Mapping):
        out["upstream_usage"] = _project_usage(usage)


def _dlp_extensions(data: dict[str, Any]) -> dict[str, Any]:
    """Extract and validate extended DLP telemetry records and per-endpoint stats."""
    shapes = {**DLP_RECORDS, "started_at": str, "uptime_seconds": int, "in_flight": int}
    out = {key: _project_stat(value, shape) if (value := data.get(key)) is not None else None
           for key, shape in shapes.items()}
    _apply_optional_extensions(data, out)
    endpoints = data.get("by_endpoint")
    if endpoints is not None and not isinstance(endpoints, dict):
        raise ValueError
    endpoint_shape = dict.fromkeys(("requests", "masked", "redactions"), int)
    out["by_endpoint"] = (
        {label: _project_stat(row, endpoint_shape) for label, row in endpoints.items()}
        if endpoints is not None else None
    )
    return out

def _dlp_summary(data: dict[str, Any]) -> str:
    """Format the DLP section header line with uptime, in-flight count, and policy info."""
    fields = []
    if (uptime := data["uptime_seconds"]) is not None:
        minutes, seconds = divmod(uptime, 60)
        fields.append(f"uptime {minutes}m {seconds:02d}s")
    if data["in_flight"] is not None:
        fields.append(f"in-flight {data['in_flight']}")
    if policy := data["policy"]:
        policy_parts = [f"{policy['deny_terms_count']} deny"]
        if block_count := policy.get("block_terms_count"):
            policy_parts.append(f"{block_count} block")
        policy_parts.append(f"{policy['internal_domains_count']} domains")
        policy_parts.append(f"{policy['allow_terms_count']} allow")
        if policy.get("media_images") == "block":
            policy_parts.append("images=block")
        fields.append(f"policy {', '.join(policy_parts)}")
    return f"DLP ({' | '.join(fields)})" if fields else "DLP"


def _format_transport(transport: Mapping[str, Any]) -> str | None:
    """Format a single-line summary of HTTP transport, framing, and error counts."""
    parts: list[str] = []
    if client := _format_counts(transport.get("client_http", {})):
        parts.append(f"client {client}")
    if framing := _format_counts(transport.get("response_framing", {})):
        parts.append(f"framing {framing}")
    errors = transport.get("flow_errors", 0)
    incomplete = transport.get("disconnect_before_terminal", 0)
    after = transport.get("disconnect_after_terminal", 0)
    if errors or incomplete or after:
        parts.append(f"errors {errors} ({incomplete} before terminal, {after} after terminal)")
    return f"Transport: {' | '.join(parts)}" if parts else None


def _inspection_details(data: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    if data.get("normalized_detections") or data.get("normalization_incomplete"):
        lines.append(
            f"Normalized: {data.get('normalized_detections', 0)} detections, "
            f"{data.get('normalization_incomplete', 0)} incomplete"
        )
    if data.get("encoded_detections") or data.get("encoded_scan_skipped"):
        lines.append(
            f"Encoded: {data.get('encoded_detections', 0)} detections, {data.get('encoded_scan_skipped', 0)} skipped"
        )
    return lines


def _dlp_details(data: dict[str, Any]) -> list[str]:
    """Format detailed vault, restoration, performance, resource, and transport lines."""
    lines = []
    if vault := data["vault"]:
        reuse = vault["reused_total"] / max(1, vault["reused_total"] + vault["minted_total"])
        lines.append(
            f"Vault: {vault['entries']} / {vault['capacity']} ({vault['occupancy_pct']:.2f}%) | "
            f"reused {vault['reused_total']}, minted {vault['minted_total']} ({reuse:.1%} reuse)\n"
            f"  Evictions: {vault['evictions_total']}"
        )
    lines.extend(_inspection_details(data))
    if restoration := data["restoration"]:
        fallbacks = restoration["fallbacks"]
        lines.append(
            f"Restoration: {restoration['responses_sse']} SSE, {restoration['responses_json']} JSON | "
            f"{restoration['placeholders_restored_total']} placeholders restored\n"
            f"  Fallbacks: {fallbacks['decode_error']} decode, {fallbacks['sse_abort']} SSE abort, "
            f"{fallbacks['output_limit']} restoration limits"
        )
        if misses := restoration.get("expected_mapping_misses_total"):
            lines.append(
                f"  {misses} expected mapping misses since startup. Re-send the original input in the active "
                "session or start a fresh conversation."
            )
    if performance := data["performance"]:
        latency, cache = performance["scan_latency_ms"], performance["span_cache"]
        lines.append(
            f"Performance: {performance['bytes_scanned_total']:,} bytes scanned | "
            f"scan avg {latency['avg']:.1f}ms, p95 {latency['p95']:.1f}ms, max {latency['max']:.1f}ms\n"
            f"  Span cache: {cache['hit_rate_pct']:.1f}% ({cache['hits']}/{cache['hits'] + cache['misses']})"
        )
    if resources := data.get("resources"):
        lines.append(
            f"Resources: scans {resources['scans_active']}/{resources['scans_active_limit']} active "
            f"(peak {resources['scans_active_peak']}), {resources['scans_queued']}/{resources['scans_queued_limit']} queued "
            f"(peak {resources['scans_queued_peak']}) | overload rejections {resources['overload_rejections']}\n"
            f"  Budgets (bytes): pending {resources['pending_scan_bytes']:,}/{resources['pending_scan_limit_bytes']:,} "
            f"(peak {resources['pending_scan_peak_bytes']:,}), "
            f"in-flight {resources['inflight_mapping_bytes']:,}/{resources['inflight_mapping_limit_bytes']:,} "
            f"(peak {resources['inflight_mapping_peak_bytes']:,}), "
            f"snapshots {resources['restoration_snapshot_bytes']:,}/{resources['restoration_snapshot_limit_bytes']:,} "
            f"(peak {resources['restoration_snapshot_peak_bytes']:,})"
        )
    if (transport := data.get("transport")) and (line := _format_transport(transport)):
        lines.append(line)
    return lines


def _render_dlp(data: dict[str, Any]) -> list[str]:
    """Render the full DLP statistics section, including tables and recent redactions."""
    if not data["available"]:
        return ["DLP", "No stats file (logs/dlp-stats.json)"]
    statuses = data["blocked_by_status"] or {}
    headers = ("Reqs", "Masked", "415", "403", "413", "422", "503", "Blocked", "Secrets", "Redactions")
    values = (
        data["requests"], data["requests_with_redactions"], data["rejected"],
        *(statuses.get(status, "-") for status in ("403", "413", "422", "503")),
        data["blocked"], data["secrets_total"], data["redactions_total"],
    )
    table, _ = render_table(headers, [tuple(map(str, values))], align_right=range(len(headers)))
    categories = _format_counts(data["by_kind"]) or "none"
    lines = [_dlp_summary(data), *table, f"Categories: {categories}"]
    if reasons := _format_counts(data["rejected_by_reason"]):
        lines.append(f"415 reasons: {reasons}")
    if blocked_reasons := _format_counts(data.get("blocked_by_reason", {})):
        lines.append(f"Blocked reasons: {blocked_reasons}")
    lines.extend(_format_reason_explanations(data))
    lines.extend(_dlp_details(data))
    if unmapped := data["unmapped_routes"]:
        lines.append(
            f"Unmapped requests on intercepted API hosts: {unmapped['allowed']} passed, {unmapped['blocked']} blocked",
        )
    if endpoints := data["by_endpoint"]:
        rows = [(label, str(row["requests"]), str(row["masked"]), str(row["redactions"]))
                for label, row in sorted(endpoints.items())]
        endpoint_table, _ = render_table(("Endpoint", "Reqs", "Masked", "Redactions"), rows, align_right=(1, 2, 3))
        lines.extend(["", "Endpoints", *endpoint_table])
    return lines + format_recent_redactions(data["recent"], limit=len(data["recent"]))


def _format_counts(values: dict[str, int]) -> str:
    """Format a dictionary of counts as a sorted comma-separated 'key=count' string."""
    return ", ".join(f"{key}={count}" for key, count in sorted(values.items()))


def format_dlp_stats(path: Path = DEFAULT_CONFIG.stats_file, *, recent_limit: int = 8) -> list[str]:
    """Read dlp-stats.json and return formatted display lines."""
    return _render_dlp(_read_dlp_report(path, recent_limit))


def _probe_headroom_entry(name: str, port: int, config: RuntimeConfig) -> HeadroomEntry:
    """Fetch live Headroom stats for a service, falling back to log parsing."""
    return (name, port, headroom_live_stats(port) or headroom_log_stats(name, config))


def _collect_stats(recent_limit: int, config: RuntimeConfig) -> dict[str, Any]:
    """Gather combined versioned stats from DLP and enabled Headroom services."""
    dlp = _read_dlp_report(config.stats_file, recent_limit) if config.mode.dlp_enabled else None
    headroom = None
    if config.mode.uses_headroom:
        items = list(config.headroom.items())
        with ThreadPoolExecutor(max_workers=len(items)) as pool:
            entries = list(pool.map(lambda item: _probe_headroom_entry(item[0], item[1], config), items))
        headroom = _headroom_report(entries)
    detector = (
        dlp.get("detector") if isinstance(dlp, Mapping) else None
    ) if config.mode.dlp_enabled else detector_provenance(disabled=True).to_dict()
    return {
        "schema_version": 1, "mode": config.mode.value, "dlp_enabled": config.mode.dlp_enabled,
        "uses_headroom": config.mode.uses_headroom, "detector": detector, "headroom": headroom, "dlp": dlp,
    }


def stats_report(*, recent_limit: int = 0, config: RuntimeConfig = DEFAULT_CONFIG) -> dict[str, Any]:
    """Return the combined versioned statistics report dictionary."""
    return _collect_stats(recent_limit, config)


def _format_stats_report(report: Mapping[str, Any], config: RuntimeConfig) -> str:
    """Render a combined stats report as human-readable text."""
    lines = [config.mode.summary]
    if report["headroom"] is not None:
        lines.extend(["", *_render_headroom(report["headroom"])])
    if report["dlp"] is not None:
        lines.extend(["", *_render_dlp(report["dlp"])])
    return "\n".join(lines)


def format_stats_snapshot(*, recent_limit: int = 8, config: RuntimeConfig = DEFAULT_CONFIG) -> str:
    """Collect and format a single human-readable snapshot of stack statistics."""
    return _format_stats_report(_collect_stats(recent_limit, config), config)


def _replace_export(temporary: Path, target: Path) -> None:
    """Atomically replace target with temporary, retrying brief Windows locks."""
    for attempt in range(5):
        try:
            temporary.replace(target)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.02)


def _write_stats_export(path: Path, report: Mapping[str, Any]) -> None:
    """Write a timestamped JSON stats snapshot atomically via a temp file."""
    payload = {
        **report,
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    body = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as file:
            temporary = Path(file.name)
            file.write(body)
        _replace_export(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


class StatsUsageError(RuntimeError):
    """A statistics option has an invalid value."""


def validate_stats_options(
    watch: float | None, recent: int, json_output: bool, *, export_path: Path | None = None,
) -> None:
    """Validate CLI options for the stats action, raising StatsUsageError on conflicts."""
    if json_output and watch is not None:
        raise StatsUsageError("--json cannot be combined with --watch")
    if export_path is not None and watch is not None:
        raise StatsUsageError("--export cannot be combined with --watch")
    if recent < 0:
        raise StatsUsageError("--recent must be 0 or greater")
    if watch is not None and (not math.isfinite(watch) or watch <= 0):
        raise StatsUsageError("--watch interval must be a positive finite number")


def stats(
    watch: float | None = None, *, recent: int = 8, config: RuntimeConfig = DEFAULT_CONFIG,
    json_output: bool = False, export_path: Path | None = None,
) -> None:
    """Print or continuously watch combined Headroom and DLP statistics."""
    validate_stats_options(watch, recent, json_output, export_path=export_path)
    if watch is None:
        report = _collect_stats(recent, config)
        if export_path is not None:
            _write_stats_export(export_path, report)
        if json_output:
            print(json.dumps(report, allow_nan=False))
        else:
            print(_format_stats_report(report, config))
        return
    clear = "\x1b[2J\x1b[H" if sys.stdout.isatty() else ""
    try:
        while True:
            header = f"agent-dlp-proxy stats ({time.strftime('%H:%M:%S')}, every {watch:g}s — Ctrl+C to stop)"
            print(f"{clear}{header}\n\n{format_stats_snapshot(recent_limit=recent, config=config)}", flush=True)
            time.sleep(watch)
    except KeyboardInterrupt:
        return


def _print_agent_env(config: RuntimeConfig, output_format: str) -> None:
    """Emit the proxy URL and CA bundle path in text or JSON format."""
    if output_format == "json":
        print(json.dumps({"proxy": config.proxy_url, "bundle": str(config.ca_bundle)}))
    else:
        sys.stdout.buffer.write(f"{config.proxy_url}\n{config.ca_bundle}\n".encode())


def _legacy_action(args: argparse.Namespace, config: RuntimeConfig) -> None:
    """Dispatch legacy CLI actions invoked via `python -m agent_dlp.stack.manager`."""
    if args.action == "stats":
        stats(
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


def _legacy_agent_env(action: str, config: RuntimeConfig) -> None:
    """Ensure or verify stack readiness before emitting legacy launcher environment data."""
    if action == "agent-env":
        load_policy()
        if not is_ready(config):
            raise RuntimeError("The protected stack is unready. Check agent-dlp status.")
    else:
        with redirect_stdout(sys.stderr):
            ensure(config)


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
    parser.add_argument("--export", type=Path, metavar="PATH", help="Atomically export combined stats JSON (stats action only)")
    parser.add_argument("--save-stats", type=Path, metavar="PATH", help="Save stats snapshot before stopping (stop action only)")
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
            validate_stats_options(args.watch, args.recent, args.json, export_path=args.export)
        _legacy_action(args, load_runtime_config())
    except StatsUsageError as exc:
        parser.exit(2, f"{exc}\n")
    except RuntimeError as exc:
        parser.exit(1, f"{exc}\n")

"""Start and stop loopback services from Windows, Linux, or macOS."""

from __future__ import annotations

import argparse
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, redirect_stdout, suppress
from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from typing import TYPE_CHECKING, Any, TypedDict
from urllib.request import ProxyHandler, build_opener

from dlp.policy import POLICY_FINGERPRINT_ENV, PolicyError, load_policy
from route_registry import BACKEND_DEFAULT_ORIGINS, RouteRegistry
from runtime_config import DEFAULT_CONFIG, LOOPBACK, SNAPSHOT_ENV, ConfigError, Mode, RuntimeConfig, load_runtime_config
from stack_state import Phase, StackState, StateError, read_state, write_state

if TYPE_CHECKING:
    from psutil import Process

ROOT = Path(__file__).resolve().parent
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
    name: str
    port: int
    state: str


class StatusReport(TypedDict):
    schema_version: int
    state: Phase
    mode: Mode | None
    configured_mode: Mode
    protection: str
    reason: str | None
    remediation: str
    components: list[ComponentStatus]


def executable(environment, name):
    folder = "Scripts" if os.name == "nt" else "bin"
    return str(ROOT / environment / folder / (name + (".exe" if os.name == "nt" else "")))


def listening(port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((LOOPBACK, port), timeout=timeout):
            return True
    except OSError:
        return False


def ready(
    port: int, config: RuntimeConfig = DEFAULT_CONFIG, *, timeout: float = 1.0, scanner_started: bool = False,
) -> bool:
    try:
        if port == config.proxy_port:
            log = config.state_dir / "mitmdump.log"
            if not listening(port, min(0.25, timeout)):
                return False
            return scanner_started or config.mode.proxy_ready_message in log.read_text(encoding="utf-8", errors="replace")
        with build_opener(ProxyHandler({})).open(f"http://{LOOPBACK}:{port}/health", timeout=timeout) as response:
            return response.status == 200
    except OSError:
        return False


@contextmanager
def stack_lock() -> Iterator[None]:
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
    import psutil

    return {"pid": pid, "created": psutil.Process(pid).create_time()}


def _owned_process(item: dict[str, Any]) -> Process | None:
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
    return {item["pid"]: process for item in state.processes if (process := _owned_process(item)) is not None}


def _listening_ports(owner: Process) -> set[int]:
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
    return port in _listening_ports(owner)


def _terminate(owners: Sequence[Process], config: RuntimeConfig) -> None:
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


def stop(config: RuntimeConfig = DEFAULT_CONFIG, *, warn: bool = False) -> None:
    state = read_state(STATE)
    owners = list(_owned_processes(state).values())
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


def launch_services(
    services: Sequence[tuple[str, int, list[str]]], env: dict[str, str], config: RuntimeConfig = DEFAULT_CONFIG,
    *, quiet: bool = False, cwd: Path = ROOT, bounded_logs: bool = True, policy_fingerprint: str | None = None,
) -> list[tuple[str, int, subprocess.Popen[bytes]]]:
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
    if not Path(command[0]).is_file():
        raise FileNotFoundError
    env, entry_point = (".venv", "mitmdump") if name == "mitmdump" else (".headroom-venv", "headroom")
    return [executable(env, "python"), str(ROOT / "service_runner.py"), str(log), entry_point, *command[1:]]


def _record_service(
    state: StackState, name: str, port: int, process: subprocess.Popen[bytes], config: RuntimeConfig,
) -> None:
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
    headroom = executable(".headroom-venv", "headroom")
    common = [headroom, "proxy", "--host", LOOPBACK, "--no-telemetry",
              "--stateless", "--no-cache", "--no-tray", "--no-subscription-tracking"]
    return [
        ("anthropic", config.anthropic_port, [*common, "--anthropic-api-url", BACKEND_DEFAULT_ORIGINS["anthropic"]]),
        ("openai", config.openai_port, [*common, "--openai-api-url", BACKEND_DEFAULT_ORIGINS["openai"]]),
        ("google", config.google_port, [*common, "--gemini-api-url", BACKEND_DEFAULT_ORIGINS["google"]]),
    ]


def service_commands(config: RuntimeConfig = DEFAULT_CONFIG, routes: RouteRegistry | None = None) -> list[tuple[str, int, list[str]]]:
    registry = routes if routes is not None else config.routes
    services = _headroom_commands(config) if config.mode.uses_headroom else []
    hosts = registry.allow_hosts_regex()
    services.append(("mitmdump", config.proxy_port, [
        executable(".venv", "mitmdump"), "-s", str(ROOT / "dlp_headroom_addon.py"),
        "--listen-host", LOOPBACK, "--set", f"confdir={config.ca_dir}", "--allow-hosts", hosts,
        "--set", "connection_strategy=lazy", "--set", "ssl_insecure=false", "--set", "flow_detail=0",
        "--set", "termlog_verbosity=warn", "-p", str(config.proxy_port),
    ]))
    return services


def start(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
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
    if record is None or record.get("port", port) != port:
        return None
    return owners.get(record["pid"])


def _component_state(
    config: RuntimeConfig, state: StackState, owner: Process | None, port: int, probe: bool,
) -> str:
    if not probe:
        return "unverified"
    if owner is None:
        return "port_conflict" if listening(port) else "stopped"
    if _has_listener(owner, port) and ready(port, config, scanner_started=state.phase == Phase.READY):
        return "ready"
    return "unready"


def _matches(config: RuntimeConfig, state: StackState, policy_fingerprint: str | None = None) -> bool:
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
    if config.mode.dlp_enabled and policy_invalid:
        return "POLICY_INVALID"
    if not _matches(config, state, policy_fingerprint):
        return "CONFIG_MISMATCH"
    return None


def _current_policy_fingerprint(config: RuntimeConfig) -> tuple[str | None, bool]:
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
    if any(component["state"] == "port_conflict" for component in components):
        return "PORT_IN_USE"
    return "STALE_STATE" if state.processes else None


def _ready_phase(config: RuntimeConfig, components: list[ComponentStatus], owners: int) -> tuple[Phase, str | None]:
    if owners != len(components) or any(component["state"] != "ready" for component in components):
        return Phase.DEGRADED, "COMPONENT_UNREADY"
    if not config.ca_bundle.is_file():
        return Phase.DEGRADED, "CA_BUNDLE_MISSING"
    return Phase.READY, None


def status(config: RuntimeConfig = DEFAULT_CONFIG) -> StatusReport:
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
    if phase == Phase.READY and mode is not None and mode.dlp_enabled:
        protection = "enabled_on_mapped_routes"
    return {
        "schema_version": 1, "state": phase, "mode": mode, "configured_mode": config.mode,
        "protection": protection, "reason": reason, "remediation": STATUS_REMEDIES.get(reason, "") if reason else "",
        "components": components,
    }


def is_ready(config: RuntimeConfig) -> bool:
    return status(config)["state"] == Phase.READY


def ensure(config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    if config.mode.dlp_enabled:
        load_policy()
    report = status(config)
    if report["state"] == Phase.STOPPED:
        start(config)
    elif report["state"] != Phase.READY:
        raise RuntimeError(f"Stack is {report['state']} ({report['reason'] or 'operation in progress'}). Check agent-dlp status.")


def headroom_live_stats(port):
    try:
        with build_opener(ProxyHandler({})).open(f"http://127.0.0.1:{port}/stats", timeout=1.5) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    summary = payload.get("summary", {})
    compression = summary.get("compression", {})
    tokens = payload.get("tokens", {})
    before = compression.get("total_tokens_before") or tokens.get("total_before_compression") or 0
    saved = compression.get("total_tokens_saved_all_layers") or compression.get("total_tokens_removed") or 0
    pct = (saved * 100.0 / before) if before else compression.get("avg_compression_pct", 0.0)
    return {
        "source": "live",
        "requests": summary.get("api_requests", 0),
        "compressed": compression.get("requests_compressed", 0),
        "tokens_before": before,
        "tokens_saved": saved,
        "compression_pct": pct,
        "saved_usd": summary.get("cost", {}).get("total_saved_usd", 0.0),
    }


def headroom_log_stats(name: str, config: RuntimeConfig = DEFAULT_CONFIG) -> dict[str, Any] | None:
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
    }


def _log_lines(*paths: Path) -> Iterator[str]:
    for path in paths:
        try:
            with path.open(encoding="utf-8", errors="replace") as log:
                yield from log
        except FileNotFoundError:
            continue


def render_table(headers, rows, align_right=()):
    widths = [max(len(header), *(len(row[i]) for row in rows)) for i, header in enumerate(headers)]

    def fmt(row):
        return "  ".join(
            cell.rjust(width) if i in align_right else cell.ljust(width)
            for i, (cell, width) in enumerate(zip(row, widths, strict=True))
        ).rstrip()

    rule = "  ".join("-" * width for width in widths)
    return [fmt(headers), rule, *(fmt(row) for row in rows)], rule


def format_headroom_stats(entries):
    headers = ("Service", "Port", "Source", "Reqs", "Comp", "Tokens In", "Saved", "Ratio", "Saved $")
    rows = []
    total_req = total_comp = total_before = total_saved = 0
    total_usd = 0.0
    for name, port, item in entries:
        if item is None:
            rows.append((name, str(port), "offline", "-", "-", "-", "-", "-", "-"))
            continue
        usd = float(item.get("saved_usd", 0.0))
        total_req += item["requests"]
        total_comp += item["compressed"]
        total_before += item["tokens_before"]
        total_saved += item["tokens_saved"]
        total_usd += usd
        rows.append((
            name, str(port), item["source"], str(item["requests"]), str(item["compressed"]),
            str(item["tokens_before"]), str(item["tokens_saved"]),
            f"{item['compression_pct']:.2f}%", f"${usd:.4f}",
        ))
    total_pct = (total_saved * 100.0 / total_before) if total_before else 0.0
    rows.append((
        "total", "", "", str(total_req), str(total_comp),
        str(total_before), str(total_saved), f"{total_pct:.2f}%", f"${total_usd:.4f}",
    ))
    table, rule = render_table(headers, rows, align_right={1, 3, 4, 5, 6, 7, 8})
    table.insert(-1, rule)
    return ["Headroom", *table]


MAX_DISPLAY_TOKENS = 2


def _format_event_tokens(tokens: list[str], total: int) -> str:
    shown = tokens[:MAX_DISPLAY_TOKENS]
    remaining = max(total - len(shown), 0)
    text = ", ".join(shown) if shown else "-"
    return f"{text} (+{remaining} more)" if remaining else text


def format_recent_redactions(events: list[dict[str, Any]], *, limit: int = 8) -> list[str]:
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


def format_dlp_stats(path: Path = DEFAULT_CONFIG.stats_file, *, recent_limit: int = 8) -> list[str]:
    if not path.is_file():
        return ["DLP", "No stats file (logs/dlp-stats.json)"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        raise RuntimeError(f"DLP statistics file is unreadable or corrupt ({path.name}).") from None
    if not isinstance(data, dict):
        raise RuntimeError(f"DLP statistics file is unreadable or corrupt ({path.name}).")
    headers = ("Reqs", "Masked", "415", "422", "Secrets", "Redactions")
    row = (
        str(data.get("requests", 0)),
        str(data.get("requests_with_redactions", 0)),
        str(data.get("rejected", 0)),
        str(data.get("blocked", 0)),
        str(data.get("secrets_total", 0)),
        str(data.get("redactions_total", 0)),
    )
    table, _ = render_table(headers, [row], align_right={0, 1, 2, 3, 4, 5})
    by_kind = data.get("by_kind", {})
    categories = ", ".join(f"{kind}={count}" for kind, count in sorted(by_kind.items())) or "none"
    by_reason = data.get("rejected_by_reason", {})
    reason_lines = (
        [f"415 reasons: {', '.join(f'{reason}={count}' for reason, count in sorted(by_reason.items()))}"]
        if by_reason else []
    )
    recent = format_recent_redactions(data.get("recent", []), limit=recent_limit)
    return ["DLP", *table, f"Categories: {categories}", *reason_lines, *recent]


def _probe_headroom_entry(name: str, port: int, config: RuntimeConfig) -> tuple[str, int, dict[str, Any] | None]:
    return (name, port, headroom_live_stats(port) or headroom_log_stats(name, config))


def format_stats_snapshot(*, recent_limit: int = 8, config: RuntimeConfig = DEFAULT_CONFIG) -> str:
    lines = [config.mode.summary]
    if config.mode.uses_headroom:
        items = list(config.headroom.items())
        with ThreadPoolExecutor(max_workers=len(items)) as pool:
            entries = list(pool.map(lambda item: _probe_headroom_entry(item[0], item[1], config), items))
        lines.extend(["", *format_headroom_stats(entries)])
    if config.mode.dlp_enabled:
        lines.extend(["", *format_dlp_stats(config.stats_file, recent_limit=recent_limit)])
    return "\n".join(lines)


def stats(watch: float | None = None, *, recent: int = 8, config: RuntimeConfig = DEFAULT_CONFIG) -> None:
    if recent < 0:
        raise RuntimeError("--recent must be 0 or greater")
    if watch is None:
        print(format_stats_snapshot(recent_limit=recent, config=config))
        return
    if watch <= 0:
        raise RuntimeError("--watch interval must be greater than 0")
    clear = "\x1b[2J\x1b[H" if sys.stdout.isatty() else ""
    try:
        while True:
            header = f"agent-dlp-proxy stats ({time.strftime('%H:%M:%S')}, every {watch:g}s — Ctrl+C to stop)"
            print(f"{clear}{header}\n\n{format_stats_snapshot(recent_limit=recent, config=config)}", flush=True)
            time.sleep(watch)
    except KeyboardInterrupt:
        return


def _print_agent_env(config: RuntimeConfig, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps({"proxy": config.proxy_url, "bundle": str(config.ca_bundle)}))
    else:
        sys.stdout.buffer.write(f"{config.proxy_url}\n{config.ca_bundle}\n".encode())


def _legacy_action(args: argparse.Namespace, config: RuntimeConfig) -> None:
    if args.action == "stats":
        stats(watch=args.watch, recent=args.recent, config=config)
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
            stop(config, warn=True)
        else:
            {"start": start, "ensure": ensure}[args.action](config)


def _legacy_agent_env(action: str, config: RuntimeConfig) -> None:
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
    parser.add_argument("--agent-env", nargs="?", const="text", choices=("text", "json"), help=argparse.SUPPRESS)
    parser.add_argument(
        "--watch", nargs="?", const=2.0, type=float, metavar="SECONDS",
        help="Refresh stats continuously (stats action only; default: 2s)",
    )
    parser.add_argument(
        "--recent", type=int, default=8, metavar="COUNT",
        help="Number of recent redaction events to show (stats action only; default: 8, 0 to hide)",
    )
    args = parser.parse_args()
    if args.agent_env and args.action not in ("ensure", "agent-env"):
        parser.error("--agent-env requires ensure or agent-env")
    try:
        _legacy_action(args, load_runtime_config())
    except RuntimeError as exc:
        parser.exit(1, f"{exc}\n")

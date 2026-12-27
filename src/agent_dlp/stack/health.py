"""Network readiness probes, process ownership checks, and stack status evaluation."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
import socket
from typing import TYPE_CHECKING, Any, TypedDict
from urllib.request import ProxyHandler, build_opener

from agent_dlp.config import DEFAULT_CONFIG, LOOPBACK, Mode, RoutePolicy, RuntimeConfig
from agent_dlp.dlp.policy import PolicyError, load_policy
from agent_dlp.stack.state import Phase, StackState, StateError, read_state

if TYPE_CHECKING:
    from psutil import Process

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


def process_identity(pid: int) -> dict[str, int | float | str]:
    """Build a PID and creation-timestamp record (plus monotonic Linux start_id) against PID reuse."""
    import psutil
    from agent_dlp.proxy.session import linux_monotonic_start

    record: dict[str, int | float | str] = {"pid": pid, "created": psutil.Process(pid).create_time()}
    if (start_id := linux_monotonic_start(pid)) is not None:
        record["start_id"] = start_id
    return record


def owned_process(item: dict[str, Any]) -> Process | None:
    """Resolve a live non-zombie process matching the recorded PID and start identity."""
    import psutil
    from agent_dlp.proxy.session import linux_monotonic_start

    try:
        process = psutil.Process(item["pid"])
        actual = process.create_time()
        if process.status() == psutil.STATUS_ZOMBIE:
            return None
        recorded_start = item.get("start_id")
        if isinstance(recorded_start, str) and (actual_start := linux_monotonic_start(item["pid"])) is not None:
            return process if actual_start == recorded_start else None
        if actual == item["created"]:
            return process
    except psutil.NoSuchProcess:
        pass
    except psutil.AccessDenied:
        raise StateError("Could not verify ownership of a recorded stack process.") from None
    return None


def owned_processes(state: StackState) -> dict[int, Process]:
    """Return a PID-to-Process map of all live processes owned by the stack state."""
    return {item["pid"]: process for item in state.processes if (process := owned_process(item)) is not None}


def _process_loopback_ports(process: Process, listen_status: str) -> set[int]:
    """Collect loopback TCP ports bound in ``listen_status`` by a single process."""
    import psutil

    try:
        connections = process.net_connections(kind="tcp")
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return set()
    ports: set[int] = set()
    for connection in connections:
        if (
            connection.status == listen_status
            and isinstance(connection.laddr, tuple)
            and len(connection.laddr) >= 2
            and connection.laddr[0] == LOOPBACK
        ):
            ports.add(connection.laddr[1])
    return ports


def listening_ports(owner: Process) -> set[int]:
    """Collect all loopback TCP ports currently bound by a process or its children."""
    import psutil

    try:
        processes = [owner, *owner.children(recursive=True)]
    except (psutil.AccessDenied, psutil.NoSuchProcess):
        return set()
    ports: set[int] = set()
    for process in processes:
        ports.update(_process_loopback_ports(process, psutil.CONN_LISTEN))
    return ports


def has_listener(owner: Process, port: int) -> bool:
    """Return True if the process tree is listening on the specified loopback port."""
    return port in listening_ports(owner)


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
    if has_listener(owner, port) and ready(port, config, scanner_started=state.phase == Phase.READY):
        return "ready"
    return "unready"


def components(
    config: RuntimeConfig, state: StackState, owners: dict[int, Process], *, probe: bool,
) -> list[ComponentStatus]:
    """Build per-component status records for mitmdump and enabled Headroom services."""
    ports = {"mitmdump": config.proxy_port}
    if config.mode.uses_headroom:
        ports = {**config.headroom, **ports}
    named = _named_processes(ports, state.processes)
    return [
        {
            "name": name,
            "port": port,
            "state": _component_state(config, state, _component_owner(named.get(name), owners, port), port, probe),
        }
        for name, port in ports.items()
    ]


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
        return load_policy(config.policy_path).fingerprint(), False
    except PolicyError:
        return None, True


def _in_progress_health(
    config: RuntimeConfig, state: StackState, owners: dict[int, Process], phase: Phase,
) -> tuple[Phase, str | None, list[ComponentStatus]]:
    """Classify a STARTING or STOPPING state as active or interrupted."""
    items = components(config, state, owners, probe=False)
    if state.operator is not None and owned_process(state.operator) is not None:
        return phase, None, items
    return Phase.FAILED, "OPERATION_INTERRUPTED", items


def _stopped_reason(state: StackState, items: list[ComponentStatus]) -> str | None:
    """Distinguish clean stops from port conflicts or stale process records."""
    if any(component["state"] == "port_conflict" for component in items):
        return "PORT_IN_USE"
    return "STALE_STATE" if state.processes else None


def _ready_phase(config: RuntimeConfig, items: list[ComponentStatus], owners: int) -> tuple[Phase, str | None]:
    """Return READY only when all components are ready and the CA bundle exists."""
    if owners != len(items) or any(component["state"] != "ready" for component in items):
        return Phase.DEGRADED, "COMPONENT_UNREADY"
    if not config.ca_bundle.is_file():
        return Phase.DEGRADED, "CA_BUNDLE_MISSING"
    return Phase.READY, None


def evaluate_health(
    config: RuntimeConfig, state: StackState, owners: dict[int, Process],
    policy_fingerprint: str | None = None, *, policy_invalid: bool = False,
) -> tuple[Phase, str | None, list[ComponentStatus]]:
    """Evaluate the overall stack phase, failure/degradation reason, and component states."""
    if state.phase in (Phase.STARTING, Phase.STOPPING) and state.phase is not None:
        return _in_progress_health(config, state, owners, state.phase)
    if state.phase == Phase.FAILED:
        return Phase.FAILED, state.failure, components(config, state, owners, probe=False)
    if owners and (mismatch := _owner_mismatch_reason(config, state, policy_fingerprint, policy_invalid)):
        return Phase.DEGRADED, mismatch, components(config, state, owners, probe=False)
    items = components(config, state, owners, probe=True)
    reason = _stopped_reason(state, items)
    # A saved READY phase outlives a reboot or crash. Without processes or listeners the stack is stopped.
    if not owners and (state.phase is None or reason != "PORT_IN_USE"):
        return Phase.STOPPED, reason, items
    phase, reason = _ready_phase(config, items, len(owners))
    return phase, reason, items


def _protection_state(config: RuntimeConfig, phase: Phase, mode: Mode | None) -> tuple[str, RoutePolicy | None]:
    """Derive the public protection label and active route policy for a status report."""
    if mode is not None and not mode.dlp_enabled:
        return "disabled", None
    if phase == Phase.READY and mode is not None and mode.dlp_enabled:
        return "enabled_on_mapped_routes", config.route_policy
    return "unverified", None


def status(config: RuntimeConfig = DEFAULT_CONFIG, *, state_path: Path | None = None) -> StatusReport:
    """Inspect process state, policy, and listeners to produce a structured status report."""
    target = state_path if state_path is not None else DEFAULT_CONFIG.state_dir / "processes.json"
    try:
        state = read_state(target)
        owners = owned_processes(state)
        policy_fp, policy_invalid = _current_policy_fingerprint(config)
        phase, reason, items = evaluate_health(config, state, owners, policy_fp, policy_invalid=policy_invalid)
    except (StateError, OSError):
        state, owners = StackState(), {}
        phase, reason, items = Phase.FAILED, "STATE_INVALID", components(config, state, owners, probe=False)
    mode = state.mode if reason in ("CONFIG_MISMATCH", "POLICY_INVALID") else state.mode or config.mode
    protection, active_route_policy = _protection_state(config, phase, mode)
    return {
        "schema_version": 1,
        "state": phase,
        "mode": mode,
        "configured_mode": config.mode,
        "configured_route_policy": config.route_policy,
        "active_route_policy": active_route_policy,
        "protection": protection,
        "reason": reason,
        "remediation": STATUS_REMEDIES.get(reason, "") if reason else "",
        "components": items,
    }


def is_ready(config: RuntimeConfig, *, state_path: Path | None = None) -> bool:
    """Return True when the stack status phase is READY."""
    return status(config, state_path=state_path)["state"] == Phase.READY

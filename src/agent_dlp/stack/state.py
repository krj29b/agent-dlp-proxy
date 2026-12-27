"""Persistent lifecycle state for one checkout.

Defines the serialized process registry schema, phase enumeration, and atomic
read/write helpers with strict validation against tampering or corruption.
"""

from dataclasses import dataclass, field
from enum import StrEnum
import json
from pathlib import Path
from typing import Any

from agent_dlp.config import Mode
from agent_dlp.proxy.session import SCOPE_ID_RE, START_ID_RE
from agent_dlp.stack.fs import replace_atomic

SERVICE_NAMES = {"mitmdump", "anthropic", "openai", "google"}


class Phase(StrEnum):
    """Lifecycle phases recorded for the local proxy stack."""

    STOPPED = "STOPPED"
    STARTING = "STARTING"
    READY = "READY"
    DEGRADED = "DEGRADED"
    STOPPING = "STOPPING"
    FAILED = "FAILED"


class StateError(RuntimeError):
    """A process record could not be trusted."""


@dataclass(frozen=True)
class StackState:
    """Immutable snapshot of persisted stack ownership, config, and lifecycle phase."""

    processes: list[dict[str, Any]] = field(default_factory=list)
    config: str | None = None
    policy: str | None = None
    phase: Phase | None = None
    mode: Mode | None = None
    operator: dict[str, Any] | None = None
    failure: str | None = None
    session_registry: dict[str, str] | None = None


def _valid_identity(record: object) -> bool:
    """Return True if record has a positive integer PID and plausible creation identity."""
    if not (
        isinstance(record, dict)
        and type(record.get("pid")) is int
        and record["pid"] > 0
        and type(record.get("created")) in (int, float)
        and 0 < record["created"] < 1e12
    ):
        return False
    start_id = record.get("start_id")
    return start_id is None or (isinstance(start_id, str) and START_ID_RE.fullmatch(start_id) is not None)


def _process_records(value: object) -> list[dict[str, Any]]:
    """Validate the list of recorded stack processes, enforcing uniqueness and limits."""
    if not isinstance(value, list) or len(value) > 4 or not all(map(_valid_identity, value)):
        raise StateError("Invalid stack process records.")
    if len({item["pid"] for item in value}) != len(value):
        raise StateError("Invalid stack process records.")
    _validate_services(value)
    return value


def _validate_services(value: list[dict[str, Any]]) -> None:
    """Validate optional service name and port fields on recorded process entries."""
    if not _valid_names([item["name"] for item in value if "name" in item]):
        raise StateError("Invalid stack service names.")
    if not all(_valid_port(item["port"]) for item in value if "port" in item):
        raise StateError("Invalid stack service ports.")


def _valid_names(names: list[Any]) -> bool:
    """Return True if all names are unique allowlisted stack service identifiers."""
    return all(isinstance(name, str) and name in SERVICE_NAMES for name in names) and len(set(names)) == len(names)


def _valid_port(port: object) -> bool:
    """Return True if port is a strict integer in the valid TCP port range 1..65535."""
    return type(port) is int and 1 <= port <= 65535


def read_state(path: Path) -> StackState:
    """Read and validate the persisted stack state file, returning defaults if missing."""
    try:
        with path.open(encoding="utf-8") as file:
            saved = file.read(8193)
        if len(saved) > 8192:
            raise StateError("Stack process state exceeds its size limit.")
        return _decode(json.loads(saved) if saved.strip() else [])
    except FileNotFoundError:
        return StackState()
    except (ValueError, TypeError, StateError, UnicodeError):
        raise StateError("Invalid stack process state. Check the local process registry.") from None


def _decode_policy(value: dict[str, Any]) -> str | None:
    """Extract and type-check the optional DLP policy fingerprint field."""
    raw_policy = value.get("policy")
    if raw_policy is not None and not isinstance(raw_policy, str):
        raise StateError("Invalid stack policy fingerprint.")
    return raw_policy


def _decode_failure(value: dict[str, Any]) -> str | None:
    """Return a recognized failure code from value, or None if absent or unknown."""
    failure = value.get("failure")
    return failure if failure in ("START_FAILED", "STOP_FAILED", "PORT_IN_USE") else None


def _decode_operator(value: dict[str, Any]) -> dict[str, Any] | None:
    """Extract and validate the optional operation owner identity record."""
    operator = value.get("operator")
    if operator is not None and not _valid_identity(operator):
        raise StateError("Invalid stack operation owner.")
    return operator


def _decode_session_registry(value: dict[str, Any]) -> dict[str, str] | None:
    """Extract and validate the optional bound session registry metadata."""
    raw = value.get("session_registry")
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"state_dir", "registry_id"}:
        raise StateError("Invalid stack session registry.")
    state_dir = raw.get("state_dir")
    registry_id = raw.get("registry_id")
    if (
        not isinstance(state_dir, str)
        or not state_dir
        or not Path(state_dir).is_absolute()
        or not isinstance(registry_id, str)
        or not SCOPE_ID_RE.fullmatch(registry_id)
    ):
        raise StateError("Invalid stack session registry.")
    return {"state_dir": state_dir, "registry_id": registry_id}


def _decode(value: object) -> StackState:
    """Decode legacy list or current dict JSON payloads into a validated StackState."""
    if isinstance(value, list):
        return StackState(processes=_process_records(value))
    if not isinstance(value, dict) or "config" not in value:
        raise StateError("Invalid stack process state.")
    return StackState(
        processes=_process_records(value.get("processes")),
        config=value.get("config") if isinstance(value.get("config"), str) else None,
        policy=_decode_policy(value),
        phase=None if value.get("phase") is None else Phase(value["phase"]),
        mode=None if value.get("mode") is None else Mode(value["mode"]),
        operator=_decode_operator(value),
        failure=_decode_failure(value),
        session_registry=_decode_session_registry(value),
    )


def write_state(path: Path, state: StackState) -> None:
    """Persist ``state`` atomically to ``path`` via a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    try:
        temporary.write_text(json.dumps({
            "processes": state.processes, "config": state.config, "policy": state.policy,
            "phase": state.phase, "mode": state.mode, "operator": state.operator, "failure": state.failure,
            "session_registry": state.session_registry,
        }), encoding="utf-8")
        replace_atomic(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)

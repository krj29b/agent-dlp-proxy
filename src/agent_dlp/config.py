"""Resolve the checkout's operational settings independently of detection policy.

Loads ``agent-dlp.toml``, environment variable overrides, CLI flags, and child
runtime snapshots into an immutable validated ``RuntimeConfig``.
"""

from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
import hashlib
import json
import math
import os
from pathlib import Path
import tomllib

from agent_dlp.proxy.routes import DEFAULT_ROUTES, RouteError, RouteRegistry, load_route_registry, validate_routes_for_mode


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_FILE = ROOT / "agent-dlp.toml"
LOOPBACK = "127.0.0.1"
SNAPSHOT_ENV = "_AGENT_DLP_RUNTIME_SNAPSHOT"
SECTIONS = {
    "proxy": {"port": "proxy_port", "vault_scope": "vault_scope", "route_policy": "route_policy"},
    "headroom": {"anthropic_port": "anthropic_port", "openai_port": "openai_port", "google_port": "google_port"},
    "lifecycle": {"startup_timeout_seconds": "startup_timeout_seconds", "shutdown_timeout_seconds": "shutdown_timeout_seconds"},
    "observability": {"event_log": "event_log"},
    "paths": {
        "state_dir": "state_dir", "ca_dir": "ca_dir", "routes_files": "routes_files", "dlp_policy_file": "dlp_policy_file",
    },
}
BOOL_KEYS = frozenset({"event_log"})
TRUTHY = frozenset({"1", "true", "yes", "on"})
FALSY = frozenset({"0", "false", "no", "off"})


class ConfigError(RuntimeError):
    """Operational settings could not be resolved safely."""


class VaultScope(StrEnum):
    """Controls whether placeholder vaults are isolated per run or shared across the stack."""

    SESSION = "session"
    SHARED = "shared"


class RoutePolicy(StrEnum):
    """Controls how unregistered paths on intercepted API hosts are handled."""

    COMPATIBLE = "compatible"
    STRICT = "strict"


class Mode(StrEnum):
    """Operational proxy mode combining DLP scanning and Headroom compression."""

    COMBINED = "combined"
    DLP_ONLY = "dlp-only"
    COMPRESSION_ONLY = "compression-only"

    @property
    def dlp_enabled(self) -> bool:
        """Return True if DLP scanning and placeholder restoration are active."""
        return self != Mode.COMPRESSION_ONLY

    @property
    def uses_headroom(self) -> bool:
        """Return True if requests are forwarded through local Headroom backends."""
        return self != Mode.DLP_ONLY

    @property
    def proxy_ready_message(self) -> str:
        """Return the stdout marker logged once the mitmproxy addon is ready."""
        return "DLP scanners ready" if self.dlp_enabled else "Compression routing ready"

    @property
    def summary(self) -> str:
        """Return a concise one-line description of the mode and DLP protection state."""
        protection = "DLP enabled on supported routes" if self.dlp_enabled else "DLP disabled (unprotected)"
        return f"{self.value} mode. {protection}."


def _default_ca_dir() -> Path:
    """Return the default mitmproxy CA directory under the user's home folder."""
    try:
        return Path.home() / ".mitmproxy"
    except RuntimeError:
        # A child with a supplied snapshot never needs to resolve this default.
        return Path("~/.mitmproxy")


@dataclass(frozen=True)
class RuntimeConfig:
    """Immutable validated operational configuration for a local proxy stack instance."""

    mode: Mode = Mode.COMBINED
    vault_scope: VaultScope = VaultScope.SESSION
    route_policy: RoutePolicy = RoutePolicy.COMPATIBLE
    proxy_port: int = 8080
    anthropic_port: int = 8781
    openai_port: int = 8782
    google_port: int = 8783
    startup_timeout_seconds: float = 120.0
    shutdown_timeout_seconds: float = 11.0
    event_log: bool = False
    state_dir: Path = ROOT / "logs"
    ca_dir: Path = field(default_factory=_default_ca_dir)
    routes_files: tuple[Path, ...] = ()
    routes: RouteRegistry = DEFAULT_ROUTES

    @property
    def headroom(self) -> dict[str, int]:
        """Return the backend-name to loopback-port mapping for Headroom services."""
        return {"anthropic": self.anthropic_port, "openai": self.openai_port, "google": self.google_port}

    @property
    def ports(self) -> tuple[int, ...]:
        """Return all loopback TCP ports required by the active mode."""
        headroom_ports = tuple(self.headroom.values()) if self.mode.uses_headroom else ()
        return (*headroom_ports, self.proxy_port)

    @property
    def proxy_url(self) -> str:
        """Return the local HTTP proxy base URL."""
        return f"http://{LOOPBACK}:{self.proxy_port}"

    @property
    def stats_file(self) -> Path:
        """Return the path to ``dlp-stats.json`` under ``state_dir``."""
        return self.state_dir / "dlp-stats.json"

    @property
    def event_log_file(self) -> Path:
        """Return the path to ``dlp-events.jsonl`` under ``state_dir``."""
        return self.state_dir / "dlp-events.jsonl"

    @property
    def ca_bundle(self) -> Path:
        """Return the combined certifi + interception CA bundle path."""
        return (ROOT if self.state_dir == DEFAULT_CONFIG.state_dir else self.state_dir) / "ca-bundle.pem"

    def settings(self) -> dict[str, object]:
        """Return a JSON-serializable dict of scalar settings excluding expanded routes."""
        fields = asdict(self)
        fields.pop("routes", None)
        fields["state_dir"], fields["ca_dir"] = str(self.state_dir), str(self.ca_dir)
        fields["routes_files"] = [str(path) for path in self.routes_files]
        return fields

    def snapshot(self) -> str:
        """Serialize settings and routes for passing to child proxy subprocesses."""
        return json.dumps({**self.settings(), "routes": self.routes.to_dict()}, sort_keys=True)

    def fingerprint(self) -> str:
        """Return a SHA-256 digest uniquely identifying the effective configuration."""
        return hashlib.sha256(self.snapshot().encode("utf-8")).hexdigest()


DEFAULT_CONFIG = RuntimeConfig()
ENV_KEYS = {key: f"DLP_{key.upper()}" for key in DEFAULT_CONFIG.settings()}


def _path(value: object, field: str) -> Path:
    if not isinstance(value, str) or not value.strip() or any(char in value for char in "\0\r\n"):
        raise ConfigError(f"{field} must be a nonempty path on one line.")
    try:
        return (ROOT / Path(value).expanduser()).resolve()
    except (OSError, RuntimeError, ValueError):
        raise ConfigError(f"{field} is not a usable local path.") from None


def _directory(value: object, field: str) -> Path:
    path = _path(value, field)
    try:
        if path.exists() and not path.is_dir():
            raise ConfigError(f"{field} must be a directory.")
    except OSError:
        raise ConfigError(f"{field} is not a usable local directory.") from None
    return path


def _route_files(value: object, field: str) -> tuple[Path, ...]:
    if not isinstance(value, (list, tuple)):
        raise ConfigError(f"{field} must be a list of file paths.")
    return tuple(_path(item, field) for item in value)


def _port(value: object, field: str) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ConfigError(f"{field} must be an integer from 1 to 65535.")
    return value


def _timeout(value: object, field: str) -> float:
    try:
        if type(value) in (float, int) and isinstance(value, (float, int)) and math.isfinite(value) and value > 0:
            return float(value)
    except OverflowError:
        pass
    raise ConfigError(f"{field} must be a positive finite number.")


def _boolean(value: object, field: str) -> bool:
    if type(value) is not bool:
        raise ConfigError(f"{field} must be a boolean.")
    return value


def _parse_bool_override(value: str, field: str) -> bool:
    normalized = value.strip().lower()
    if normalized in TRUTHY:
        return True
    if normalized in FALSY:
        return False
    raise ConfigError(f"{field} must be a boolean.")


def _resolve(values: Mapping[str, object], *, preloaded_routes: RouteRegistry | None = None) -> RuntimeConfig:
    try:
        mode = Mode(values["mode"])
    except ValueError:
        raise ConfigError("mode must be 'combined', 'dlp-only', or 'compression-only'.") from None
    try:
        vault_scope = VaultScope(values["vault_scope"])
    except ValueError:
        raise ConfigError("vault_scope must be 'session' or 'shared'.") from None
    try:
        route_policy = RoutePolicy(values["route_policy"])
    except ValueError:
        raise ConfigError("route_policy must be 'compatible' or 'strict'.") from None
    routes_files = _route_files(values["routes_files"], "paths.routes_files")
    try:
        routes = preloaded_routes if preloaded_routes is not None else load_route_registry(routes_files)
        validate_routes_for_mode(routes, uses_headroom=mode.uses_headroom)
    except RouteError as exc:
        raise ConfigError(str(exc)) from None
    config = RuntimeConfig(
        mode=mode,
        vault_scope=vault_scope,
        route_policy=route_policy,
        proxy_port=_port(values["proxy_port"], "proxy.port"),
        anthropic_port=_port(values["anthropic_port"], "headroom.anthropic_port"),
        openai_port=_port(values["openai_port"], "headroom.openai_port"),
        google_port=_port(values["google_port"], "headroom.google_port"),
        startup_timeout_seconds=_timeout(values["startup_timeout_seconds"], "lifecycle.startup_timeout_seconds"),
        shutdown_timeout_seconds=_timeout(values["shutdown_timeout_seconds"], "lifecycle.shutdown_timeout_seconds"),
        event_log=_boolean(values["event_log"], "observability.event_log"),
        state_dir=_directory(values["state_dir"], "paths.state_dir"),
        ca_dir=_directory(values["ca_dir"], "paths.ca_dir"),
        routes_files=routes_files,
        routes=routes,
    )
    if len(set(config.ports)) != len(config.ports):
        raise ConfigError("The proxy and Headroom ports must be distinct.")
    return config


def _read_toml(path: Path, explicit: bool) -> dict[str, object]:
    try:
        with path.open("rb") as file:
            return tomllib.load(file)
    except FileNotFoundError:
        if not explicit:
            return {}
        raise ConfigError("The selected runtime configuration file is missing.") from None
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise ConfigError("The runtime configuration file must be readable UTF-8 TOML.") from None


def _check_version(data: Mapping[str, object]) -> None:
    version = data.get("schema_version", 1)
    if type(version) is not int or version != 1:
        raise ConfigError("Runtime configuration schema_version must be 1.")


def _flatten(data: Mapping[str, object]) -> dict[str, object]:
    _check_version(data)
    if data.keys() - (SECTIONS.keys() | {"mode", "schema_version"}):
        raise ConfigError("The runtime configuration contains an unknown top-level setting.")
    result = {"mode": data["mode"]} if "mode" in data else {}
    for section, keys in SECTIONS.items():
        contents = data.get(section, {})
        if not isinstance(contents, dict) or contents.keys() - keys.keys():
            raise ConfigError(f"Invalid table or unknown setting in [{section}].")
        result.update({keys[key]: value for key, value in contents.items()})
    return result


def _parse_override_value(key: str, value: str) -> object:
    try:
        if key.endswith("_port"):
            return int(value)
        if key.endswith("_timeout_seconds"):
            return float(value)
    except ValueError:
        raise ConfigError(f"{key} must be numeric.") from None
    if key in BOOL_KEYS:
        return _parse_bool_override(value, key)
    if key == "routes_files":
        return [part for part in value.split(os.pathsep) if part.strip()] if value.strip() else []
    return value


def _parse_overrides(values: Mapping[str, str]) -> dict[str, object]:
    return {key: _parse_override_value(key, value) for key, value in values.items()}


def _config_data(config_file: str | None, env: Mapping[str, str]) -> dict[str, object]:
    selected = config_file if config_file is not None else env.get("DLP_CONFIG_FILE")
    path = DEFAULT_CONFIG_FILE if selected is None else _path(selected, "The config file")
    return _read_toml(path, selected is not None)


def local_policy_path(config_file: str | None, policy_file: str | None) -> Path | None:
    """Resolve the standalone policy selection without loading operational settings."""
    data = _config_data(config_file, os.environ)
    _check_version(data)
    if policy_file is not None:
        if not policy_file.strip():
            raise ConfigError("The policy file must be a nonempty path.")
        return Path(policy_file)
    if os.getenv("DLP_POLICY_FILE", "").strip():
        return None  # Let load_policy resolve its usual environment override.
    paths = data.get("paths", {})
    if not isinstance(paths, dict):
        raise ConfigError("Runtime configuration paths must be a table.")
    if "dlp_policy_file" in paths:
        return _path(paths["dlp_policy_file"], "paths.dlp_policy_file")
    return None


def load_runtime_config(
    *, config_file: str | None = None, overrides: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> RuntimeConfig:
    """Load, merge, and validate runtime configuration from file, env, and CLI overrides."""
    env = os.environ if environ is None else environ
    file_values = _flatten(_config_data(config_file, env))
    env_values = {key: env[name] for key, name in ENV_KEYS.items() if name in env}
    supplied = env_values | dict(overrides or {})
    if supplied.keys() - ENV_KEYS.keys():
        raise ConfigError("The runtime overrides contain an unknown setting.")
    return _resolve(DEFAULT_CONFIG.settings() | file_values | _parse_overrides(supplied))


def child_runtime_config() -> RuntimeConfig:
    """Load the parent-supplied runtime snapshot from env, or fall back to full resolution."""
    snapshot = os.environ.get(SNAPSHOT_ENV)
    if snapshot is None:
        return load_runtime_config()
    try:
        values = json.loads(snapshot)
        if not isinstance(values, dict) or values.keys() != (ENV_KEYS.keys() | {"routes"}):
            raise ValueError
        routes = RouteRegistry.from_dict(values["routes"])
    except (RouteError, TypeError, ValueError):
        raise ConfigError("The stack runtime snapshot is invalid.") from None
    return _resolve(values, preloaded_routes=routes)

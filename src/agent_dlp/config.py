"""Resolve the checkout's operational settings independently of detection policy.

Loads ``agent-dlp.toml``, environment variable overrides, CLI flags, and child
runtime snapshots into an immutable validated ``RuntimeConfig``.
"""

from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
import hashlib
import json
import math
import os
from pathlib import Path
import tomllib
from urllib.parse import SplitResult, urlsplit

from agent_dlp.proxy.routes import DEFAULT_ROUTES, RouteError, RouteRegistry, load_route_registry, validate_routes_for_mode


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_FILE = ROOT / "agent-dlp.toml"
LOOPBACK = "127.0.0.1"
SNAPSHOT_ENV = "_AGENT_DLP_RUNTIME_SNAPSHOT"
SECTIONS = {
    "proxy": {
        "port": "proxy_port",
        "vault_scope": "vault_scope",
        "route_policy": "route_policy",
        "upstream_proxy": "upstream_proxy",
    },
    "headroom": {"anthropic_port": "anthropic_port", "openai_port": "openai_port", "google_port": "google_port"},
    "lifecycle": {"startup_timeout_seconds": "startup_timeout_seconds", "shutdown_timeout_seconds": "shutdown_timeout_seconds"},
    "observability": {"event_log": "event_log"},
    "paths": {
        "state_dir": "state_dir",
        "ca_dir": "ca_dir",
        "routes_files": "routes_files",
        "dlp_policy_file": "dlp_policy_file",
        "extra_ca_bundle": "extra_ca_bundle",
    },
}
BOOL_KEYS = frozenset({"event_log"})
TRUTHY = frozenset({"1", "true", "yes", "on"})
FALSY = frozenset({"0", "false", "no", "off"})
MAX_VALIDATION_ERRORS = 16


class ConfigError(RuntimeError):
    """Operational settings could not be resolved safely."""

    def __init__(self, message: str, *, errors: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.errors: tuple[str, ...] = errors or (message,)


class _ConfigProblems:
    """Collect bounded, safe runtime configuration diagnostics without echoing raw values."""

    def __init__(self, limit: int = MAX_VALIDATION_ERRORS) -> None:
        self._limit = limit
        self._items: list[str] = []
        self.truncated = False

    @property
    def count(self) -> int:
        return len(self._items)

    def add(self, message: str) -> None:
        if len(self._items) < self._limit:
            self._items.append(message)
        else:
            self.truncated = True

    def collect[T](self, check: Callable[[], T], fallback: T) -> T:
        try:
            return check()
        except ConfigError as exc:
            for item in exc.errors:
                self.add(item)
            return fallback

    def raise_if_any(self) -> None:
        if not self._items:
            return
        if len(self._items) == 1 and not self.truncated:
            raise ConfigError(self._items[0], errors=(self._items[0],))
        details = list(self._items)
        if self.truncated:
            details.append(f"Additional configuration errors omitted (limit {self._limit}).")
        raise ConfigError(" ".join(details), errors=tuple(self._items))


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
    dlp_policy_file: Path | None = None
    upstream_proxy: str | None = None
    extra_ca_bundle: Path | None = None

    @property
    def policy_path(self) -> Path | None:
        """Return the configured policy file, or None when ``DLP_POLICY_FILE`` or the default applies."""
        return None if os.getenv("DLP_POLICY_FILE", "").strip() else self.dlp_policy_file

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
        fields["dlp_policy_file"] = None if self.dlp_policy_file is None else str(self.dlp_policy_file)
        fields["extra_ca_bundle"] = None if self.extra_ca_bundle is None else str(self.extra_ca_bundle)
        return fields

    def snapshot(self) -> str:
        """Serialize settings and routes for passing to child proxy subprocesses."""
        return json.dumps({**self.settings(), "routes": self.routes.to_dict()}, sort_keys=True)

    def fingerprint(self) -> str:
        """Return a SHA-256 digest uniquely identifying the effective configuration."""
        return hashlib.sha256(self.snapshot().encode("utf-8")).hexdigest()


DEFAULT_CONFIG = RuntimeConfig()
# DLP_POLICY_FILE already overrides the policy path, and load_policy() reads it directly.
ENV_KEYS = {key: f"DLP_{key.upper()}" for key in DEFAULT_CONFIG.settings() if key != "dlp_policy_file"}


def _path(value: object, field: str) -> Path:
    if not isinstance(value, str) or not value.strip() or any(char in value for char in "\0\r\n"):
        raise ConfigError(f"{field} must be a nonempty path on one line.")
    try:
        return (ROOT / Path(value).expanduser()).resolve()
    except (OSError, RuntimeError, ValueError):
        raise ConfigError(f"{field} is not a usable local path.") from None


def _optional_path(value: object, field: str = "paths.dlp_policy_file") -> Path | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    return _path(value, field)


def _validate_upstream_endpoint(parsed: SplitResult, port: int | None) -> tuple[str, str, int]:
    """Validate scheme, host, port, and absence of path/query/fragment."""
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname or port is None or not (1 <= port <= 65535):
        raise ConfigError("proxy.upstream_proxy must be an http(s)://host:port URL.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ConfigError("proxy.upstream_proxy must be an http(s)://host:port URL.")
    return scheme, parsed.hostname.lower(), port


def _validate_upstream_parts(parsed: SplitResult, port: int | None, proxy_port: int) -> tuple[str, str, int]:
    """Validate parsed ``urlsplit`` components of ``proxy.upstream_proxy``."""
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("proxy.upstream_proxy must not embed credentials.")
    scheme, host, valid_port = _validate_upstream_endpoint(parsed, port)
    if host in (LOOPBACK, "localhost", "::1") and valid_port == proxy_port:
        raise ConfigError("proxy.upstream_proxy must not point to this proxy's own port.")
    return scheme, host, valid_port


def _upstream_proxy(value: object, proxy_port: int) -> str | None:
    """Validate an optional credential-free ``http(s)://host:port`` upstream proxy URL."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str) or any(ch in value for ch in "\0\r\n"):
        raise ConfigError("proxy.upstream_proxy must be a single-line http(s)://host:port URL.")
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError:
        raise ConfigError("proxy.upstream_proxy must be a valid http(s)://host:port URL.") from None
    scheme, host, valid_port = _validate_upstream_parts(parsed, port, proxy_port)
    formatted_host = f"[{host}]" if ":" in host else host
    return f"{scheme}://{formatted_host}:{valid_port}"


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


def _enum_field[E: StrEnum](enum_type: type[E], value: object, message: str) -> E:
    try:
        return enum_type(value)
    except ValueError:
        raise ConfigError(message) from None


def _resolve_enums(
    values: Mapping[str, object], problems: _ConfigProblems, skip: frozenset[str],
) -> tuple[Mode, VaultScope, RoutePolicy, bool]:
    before = problems.count
    mode = (
        DEFAULT_CONFIG.mode
        if "mode" in skip
        else problems.collect(
            lambda: _enum_field(Mode, values["mode"], "mode must be 'combined', 'dlp-only', or 'compression-only'."),
            DEFAULT_CONFIG.mode,
        )
    )
    mode_ok = "mode" not in skip and problems.count == before
    vault_scope = (
        DEFAULT_CONFIG.vault_scope
        if "vault_scope" in skip
        else problems.collect(
            lambda: _enum_field(VaultScope, values["vault_scope"], "vault_scope must be 'session' or 'shared'."),
            DEFAULT_CONFIG.vault_scope,
        )
    )
    route_policy = (
        DEFAULT_CONFIG.route_policy
        if "route_policy" in skip
        else problems.collect(
            lambda: _enum_field(RoutePolicy, values["route_policy"], "route_policy must be 'compatible' or 'strict'."),
            DEFAULT_CONFIG.route_policy,
        )
    )
    return mode, vault_scope, route_policy, mode_ok


def _resolve_ports_and_timeouts(
    values: Mapping[str, object], problems: _ConfigProblems, skip: frozenset[str],
) -> tuple[int, int, int, int, float, float, bool]:
    before = problems.count
    proxy_port = (
        DEFAULT_CONFIG.proxy_port if "proxy_port" in skip
        else problems.collect(lambda: _port(values["proxy_port"], "proxy.port"), DEFAULT_CONFIG.proxy_port)
    )
    anthropic_port = (
        DEFAULT_CONFIG.anthropic_port if "anthropic_port" in skip
        else problems.collect(
            lambda: _port(values["anthropic_port"], "headroom.anthropic_port"), DEFAULT_CONFIG.anthropic_port,
        )
    )
    openai_port = (
        DEFAULT_CONFIG.openai_port if "openai_port" in skip
        else problems.collect(
            lambda: _port(values["openai_port"], "headroom.openai_port"), DEFAULT_CONFIG.openai_port,
        )
    )
    google_port = (
        DEFAULT_CONFIG.google_port if "google_port" in skip
        else problems.collect(
            lambda: _port(values["google_port"], "headroom.google_port"), DEFAULT_CONFIG.google_port,
        )
    )
    port_keys = frozenset({"proxy_port", "anthropic_port", "openai_port", "google_port"})
    ports_ok = not (skip & port_keys) and problems.count == before
    startup = (
        DEFAULT_CONFIG.startup_timeout_seconds if "startup_timeout_seconds" in skip
        else problems.collect(
            lambda: _timeout(values["startup_timeout_seconds"], "lifecycle.startup_timeout_seconds"),
            DEFAULT_CONFIG.startup_timeout_seconds,
        )
    )
    shutdown = (
        DEFAULT_CONFIG.shutdown_timeout_seconds if "shutdown_timeout_seconds" in skip
        else problems.collect(
            lambda: _timeout(values["shutdown_timeout_seconds"], "lifecycle.shutdown_timeout_seconds"),
            DEFAULT_CONFIG.shutdown_timeout_seconds,
        )
    )
    return proxy_port, anthropic_port, openai_port, google_port, startup, shutdown, ports_ok


def _resolve_routes(
    routes_files: tuple[Path, ...] | None,
    mode: Mode,
    mode_ok: bool,
    preloaded_routes: RouteRegistry | None,
    problems: _ConfigProblems,
) -> RouteRegistry:
    if routes_files is None or not mode_ok:
        return DEFAULT_ROUTES
    try:
        routes = preloaded_routes if preloaded_routes is not None else load_route_registry(routes_files)
        validate_routes_for_mode(routes, uses_headroom=mode.uses_headroom)
    except RouteError as exc:
        problems.add(str(exc))
        return DEFAULT_ROUTES
    return routes


def _resolve_paths(
    values: Mapping[str, object],
    mode: Mode,
    mode_ok: bool,
    preloaded_routes: RouteRegistry | None,
    problems: _ConfigProblems,
    skip: frozenset[str],
) -> tuple[bool, Path, Path, tuple[Path, ...], RouteRegistry]:
    event_log = (
        DEFAULT_CONFIG.event_log if "event_log" in skip
        else problems.collect(lambda: _boolean(values["event_log"], "observability.event_log"), DEFAULT_CONFIG.event_log)
    )
    state_dir = (
        DEFAULT_CONFIG.state_dir if "state_dir" in skip
        else problems.collect(lambda: _directory(values["state_dir"], "paths.state_dir"), DEFAULT_CONFIG.state_dir)
    )
    ca_dir = (
        DEFAULT_CONFIG.ca_dir if "ca_dir" in skip
        else problems.collect(lambda: _directory(values["ca_dir"], "paths.ca_dir"), DEFAULT_CONFIG.ca_dir)
    )
    routes_files = (
        None if "routes_files" in skip
        else problems.collect(lambda: _route_files(values["routes_files"], "paths.routes_files"), None)
    )
    routes = _resolve_routes(routes_files, mode, mode_ok, preloaded_routes, problems)
    return event_log, state_dir, ca_dir, routes_files or (), routes


def _resolve(
    values: Mapping[str, object],
    *,
    preloaded_routes: RouteRegistry | None = None,
    problems: _ConfigProblems | None = None,
    skip_keys: frozenset[str] = frozenset(),
) -> RuntimeConfig:
    collector = problems if problems is not None else _ConfigProblems()
    mode, vault_scope, route_policy, mode_ok = _resolve_enums(values, collector, skip_keys)
    proxy_port, anthropic_port, openai_port, google_port, startup, shutdown, ports_ok = _resolve_ports_and_timeouts(
        values, collector, skip_keys,
    )
    event_log, state_dir, ca_dir, routes_files, routes = _resolve_paths(
        values, mode, mode_ok, preloaded_routes, collector, skip_keys,
    )
    dlp_policy_file = collector.collect(lambda: _optional_path(values["dlp_policy_file"]), None)
    extra_ca_bundle = collector.collect(
        lambda: _optional_path(values.get("extra_ca_bundle"), "paths.extra_ca_bundle"), None,
    )
    upstream_proxy = collector.collect(
        lambda: _upstream_proxy(values.get("upstream_proxy"), proxy_port), None,
    )
    if mode_ok and ports_ok:
        active_ports = (anthropic_port, openai_port, google_port, proxy_port) if mode.uses_headroom else (proxy_port,)
        if len(set(active_ports)) != len(active_ports):
            collector.add("The proxy and Headroom ports must be distinct.")
    collector.raise_if_any()
    return RuntimeConfig(
        mode=mode,
        vault_scope=vault_scope,
        route_policy=route_policy,
        proxy_port=proxy_port,
        anthropic_port=anthropic_port,
        openai_port=openai_port,
        google_port=google_port,
        startup_timeout_seconds=startup,
        shutdown_timeout_seconds=shutdown,
        event_log=event_log,
        state_dir=state_dir,
        ca_dir=ca_dir,
        routes_files=routes_files,
        routes=routes,
        dlp_policy_file=dlp_policy_file,
        upstream_proxy=upstream_proxy,
        extra_ca_bundle=extra_ca_bundle,
    )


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


def _flatten(data: Mapping[str, object], problems: _ConfigProblems) -> dict[str, object]:
    problems.collect(lambda: _check_version(data), None)
    if data.keys() - (SECTIONS.keys() | {"mode", "schema_version"}):
        problems.add("The runtime configuration contains an unknown top-level setting.")
    result = {"mode": data["mode"]} if "mode" in data else {}
    for section, keys in SECTIONS.items():
        contents = data.get(section, {})
        if not isinstance(contents, dict):
            problems.add(f"Invalid table or unknown setting in [{section}].")
            continue
        if contents.keys() - keys.keys():
            problems.add(f"Invalid table or unknown setting in [{section}].")
        for key, target in keys.items():
            if key in contents:
                result[target] = contents[key]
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


def _parse_overrides(
    values: Mapping[str, str], problems: _ConfigProblems,
) -> tuple[dict[str, object], frozenset[str]]:
    parsed: dict[str, object] = {}
    failed: set[str] = set()
    for key, value in values.items():
        if key not in ENV_KEYS:
            continue
        try:
            parsed[key] = _parse_override_value(key, value)
        except ConfigError as exc:
            failed.add(key)
            for item in exc.errors:
                problems.add(item)
    return parsed, frozenset(failed)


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


def local_selection_options(config_file: str | None, policy_file: str | None) -> list[str]:
    """Return CLI options that select the same config and policy files from any working directory."""
    options: list[str] = []
    if config_file is not None:
        options += ["--config-file", str(_path(config_file, "The config file"))]
    if policy_file is not None:
        options += ["--dlp-policy-file", str(Path(policy_file).absolute())]
    return options


def load_runtime_config(
    *, config_file: str | None = None, overrides: Mapping[str, str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> RuntimeConfig:
    """Load, merge, and validate runtime configuration from file, env, and CLI overrides."""
    env = os.environ if environ is None else environ
    problems = _ConfigProblems()
    file_values = _flatten(_config_data(config_file, env), problems)
    env_values = {key: env[name] for key, name in ENV_KEYS.items() if name in env}
    supplied = env_values | dict(overrides or {})
    if supplied.keys() - ENV_KEYS.keys():
        problems.add("The runtime overrides contain an unknown setting.")
    parsed_overrides, failed_keys = _parse_overrides(supplied, problems)
    return _resolve(
        DEFAULT_CONFIG.settings() | file_values | parsed_overrides,
        problems=problems,
        skip_keys=failed_keys,
    )


def child_runtime_config() -> RuntimeConfig:
    """Load the parent-supplied runtime snapshot from env, or fall back to full resolution."""
    snapshot = os.environ.get(SNAPSHOT_ENV)
    if snapshot is None:
        return load_runtime_config()
    try:
        values = json.loads(snapshot)
        if not isinstance(values, dict) or values.keys() != (DEFAULT_CONFIG.settings().keys() | {"routes"}):
            raise ValueError
        routes = RouteRegistry.from_dict(values["routes"])
    except (RouteError, TypeError, ValueError):
        raise ConfigError("The stack runtime snapshot is invalid.") from None
    return _resolve(values, preloaded_routes=routes)

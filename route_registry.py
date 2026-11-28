"""Validated provider route and agent registries for dependency injection."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
import ipaddress
from pathlib import Path
import re
import tomllib
from typing import Any, Literal
from urllib.parse import SplitResult, urlsplit


type Backend = Literal["anthropic", "openai", "google"]
type LabelMode = Literal["exact", "gemini_model"]

VALID_BACKENDS: frozenset[str] = frozenset({"anthropic", "openai", "google"})
VALID_LABEL_MODES: frozenset[str] = frozenset({"exact", "gemini_model"})
MAX_ROUTE_FILE_BYTES = 256 * 1024
MAX_ROUTES = 64
MAX_AGENTS = 32
MAX_PATH_PATTERN_LEN = 256

HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
)
HEADROOM_PATH_RE = re.compile(r"^/[A-Za-z0-9_./:-]{1,128}$")
AGENT_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
UNSAFE_REGEX_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?{]|([+*?])\1")

ROUTE_KEYS = frozenset({
    "host",
    "path_pattern",
    "backend",
    "forward_base_url",
    "forward_original_path",
    "headroom_path",
    "label_mode",
})
PACK_KEYS = frozenset({"schema_version", "routes", "agents"})


class RouteError(ValueError):
    """External route or agent configuration is invalid."""


@lru_cache(maxsize=256)
def _compile_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _validate_host(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise RouteError(f"{field} must be a hostname string.")
    host = value.strip().lower().rstrip(".")
    if not host or _is_ip_literal(host) or host == "localhost" or host.endswith((".localhost", ".local")):
        raise RouteError(f"{field} must be a public or internal DNS hostname, not an IP or localhost.")
    if not HOST_RE.fullmatch(host):
        raise RouteError(f"{field} is not a valid DNS hostname.")
    return host


def _validate_path_pattern(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.startswith("/") or len(value) > MAX_PATH_PATTERN_LEN:
        raise RouteError(f"{field} must start with '/' and be at most {MAX_PATH_PATTERN_LEN} characters.")
    if any(ch in value for ch in "\0\r\n") or UNSAFE_REGEX_RE.search(value):
        raise RouteError(f"{field} contains disallowed characters or unsafe regex repetition.")
    try:
        _compile_pattern(value)
    except re.error:
        raise RouteError(f"{field} must be a valid regular expression.") from None
    return value


def _validate_backend(value: object, field: str) -> Backend:
    if value not in VALID_BACKENDS:
        raise RouteError(f"{field} must be one of: anthropic, openai, google.")
    if value == "anthropic":
        return "anthropic"
    if value == "openai":
        return "openai"
    return "google"


def _validate_label_mode(value: object, field: str) -> LabelMode:
    if value not in VALID_LABEL_MODES:
        raise RouteError(f"{field} must be 'exact' or 'gemini_model'.")
    return "gemini_model" if value == "gemini_model" else "exact"


def _origin_port(parsed: SplitResult, field: str) -> int | None:
    try:
        return parsed.port
    except ValueError:
        raise RouteError(f"{field} has an invalid port.") from None


def _validate_origin(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RouteError(f"{field} must be an HTTPS origin URL.")
    parsed = urlsplit(value.strip())
    if any((parsed.scheme != "https", parsed.username, parsed.password, parsed.query, parsed.fragment)):
        raise RouteError(f"{field} must be a plain HTTPS origin without credentials or query.")
    if parsed.path not in ("", "/") or _origin_port(parsed, field) not in (None, 443):
        raise RouteError(f"{field} may only target HTTPS port 443 without a URL path.")
    return f"https://{_validate_host(parsed.hostname, field)}"


def _validate_headroom_path(value: object, field: str) -> str:
    if not isinstance(value, str) or not HEADROOM_PATH_RE.fullmatch(value) or ".." in value.split("/"):
        raise RouteError(f"{field} must be a clean relative API path starting with '/'.")
    return value


def _validate_agent_name(value: object, field: str) -> str:
    if not isinstance(value, str) or not AGENT_NAME_RE.fullmatch(value):
        raise RouteError(f"{field} must be a simple executable name.")
    return value


@dataclass(frozen=True)
class RouteSpec:
    host: str
    path_pattern: str
    backend: Backend
    forward_base_url: str | None = None
    forward_original_path: bool = False
    headroom_path: str | None = None
    label_mode: LabelMode = "exact"

    def compiled(self) -> re.Pattern[str]:
        return _compile_pattern(self.path_pattern)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "path_pattern": self.path_pattern,
            "backend": self.backend,
            "forward_base_url": self.forward_base_url,
            "forward_original_path": self.forward_original_path,
            "headroom_path": self.headroom_path,
            "label_mode": self.label_mode,
        }


@dataclass(frozen=True)
class AgentSpec:
    name: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name}


@dataclass(frozen=True)
class RouteRegistry:
    routes: tuple[RouteSpec, ...] = ()
    agents: tuple[AgentSpec, ...] = ()

    def match(self, host: str, path: str) -> RouteSpec | None:
        normalized_host = host.lower().rstrip(".")
        clean_path = path.split("?", 1)[0]
        for spec in self.routes:
            if spec.host == normalized_host and spec.compiled().fullmatch(clean_path):
                return spec
        return None

    def hosts(self) -> tuple[str, ...]:
        return tuple(sorted({spec.host for spec in self.routes}))

    def allow_hosts_regex(self) -> str:
        return "(?i)^(?:" + "|".join(map(re.escape, self.hosts())) + r")\.?:443$"

    def agent_names(self) -> tuple[str, ...]:
        return tuple(agent.name for agent in self.agents)

    def allowed_base_urls(self) -> tuple[str, ...]:
        return tuple(sorted({spec.forward_base_url for spec in self.routes if spec.forward_base_url is not None}))

    def format_label(self, host: str, path: str, spec: RouteSpec | None = None) -> str:
        normalized_host = host.lower().rstrip(".")
        clean_path = path.split("?", 1)[0]
        matched = spec if spec is not None else self.match(normalized_host, clean_path)
        if matched is not None and matched.label_mode == "gemini_model":
            prefix, sep, resource = clean_path.partition("/models/")
            if sep and ":" in resource:
                _, _, operation = resource.partition(":")
                clean_path = f"{prefix}/models/{{model}}:{operation}"
        return f"{normalized_host}{clean_path}"

    def merge(self, extra_routes: Sequence[RouteSpec], extra_agents: Sequence[AgentSpec]) -> "RouteRegistry":
        seen_routes = {(spec.host, spec.path_pattern) for spec in self.routes}
        merged_routes = list(self.routes)
        for spec in extra_routes:
            key = (spec.host, spec.path_pattern)
            if key in seen_routes:
                raise RouteError(f"Duplicate route for {spec.host}{spec.path_pattern}.")
            seen_routes.add(key)
            merged_routes.append(spec)
        if len(merged_routes) > MAX_ROUTES:
            raise RouteError(f"Configured routes exceed limit of {MAX_ROUTES}.")
        merged_agents = list(self.agents)
        seen_agents = {agent.name for agent in merged_agents}
        for agent in extra_agents:
            if agent.name not in seen_agents:
                seen_agents.add(agent.name)
                merged_agents.append(agent)
        if len(merged_agents) > MAX_AGENTS:
            raise RouteError(f"Configured agents exceed limit of {MAX_AGENTS}.")
        return RouteRegistry(tuple(merged_routes), tuple(merged_agents))

    def to_dict(self) -> dict[str, Any]:
        return {
            "routes": [spec.to_dict() for spec in self.routes],
            "agents": [agent.to_dict() for agent in self.agents],
        }

    @classmethod
    def from_dict(cls, data: object) -> "RouteRegistry":
        if not isinstance(data, Mapping) or data.keys() != {"routes", "agents"}:
            raise RouteError("Route snapshot must contain 'routes' and 'agents'.")
        raw_routes = data["routes"]
        raw_agents = data["agents"]
        if not isinstance(raw_routes, list) or not isinstance(raw_agents, list):
            raise RouteError("Route snapshot entries must be lists.")
        routes = tuple(_parse_route_entry(item, idx) for idx, item in enumerate(raw_routes))
        agents = tuple(_parse_agent_entry(item, idx) for idx, item in enumerate(raw_agents))
        return cls().merge(routes, agents)


def _parse_route_entry(entry: object, index: int) -> RouteSpec:
    prefix = f"routes[{index}]"
    if not isinstance(entry, Mapping):
        raise RouteError(f"{prefix} must be a table.")
    if entry.keys() - ROUTE_KEYS:
        raise RouteError(f"{prefix} contains an unknown setting.")
    forward_original = entry.get("forward_original_path", False)
    if type(forward_original) is not bool:
        raise RouteError(f"{prefix}.forward_original_path must be a boolean.")
    raw_base = entry.get("forward_base_url")
    raw_headroom_path = entry.get("headroom_path")
    return RouteSpec(
        host=_validate_host(entry.get("host"), f"{prefix}.host"),
        path_pattern=_validate_path_pattern(entry.get("path_pattern"), f"{prefix}.path_pattern"),
        backend=_validate_backend(entry.get("backend"), f"{prefix}.backend"),
        forward_base_url=None if raw_base is None else _validate_origin(raw_base, f"{prefix}.forward_base_url"),
        forward_original_path=forward_original,
        headroom_path=None if raw_headroom_path is None else _validate_headroom_path(
            raw_headroom_path, f"{prefix}.headroom_path",
        ),
        label_mode=_validate_label_mode(entry.get("label_mode", "exact"), f"{prefix}.label_mode"),
    )


def _parse_agent_entry(entry: object, index: int) -> AgentSpec:
    prefix = f"agents[{index}]"
    if not isinstance(entry, Mapping) or entry.keys() != {"name"}:
        raise RouteError(f"{prefix} must be a table with a single 'name' key.")
    return AgentSpec(name=_validate_agent_name(entry["name"], f"{prefix}.name"))


def _read_pack_toml(path: Path) -> dict[str, object]:
    try:
        stat = path.stat()
    except OSError:
        raise RouteError(f"Route pack file is missing or unreadable: {path.name}.") from None
    if not path.is_file() or stat.st_size > MAX_ROUTE_FILE_BYTES:
        raise RouteError(f"Route pack must be a regular file of at most {MAX_ROUTE_FILE_BYTES} bytes.")
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise RouteError(f"Route pack must be valid UTF-8 TOML: {path.name}.") from None


def load_route_pack(path: Path) -> tuple[tuple[RouteSpec, ...], tuple[AgentSpec, ...]]:
    """Read and validate one external declarative TOML route pack."""
    data = _read_pack_toml(path)
    version = data.get("schema_version")
    if type(version) is not int or version != 1:
        raise RouteError("Route pack schema_version must be 1.")
    if data.keys() - PACK_KEYS:
        raise RouteError("Route pack contains an unknown top-level key.")
    raw_routes = data.get("routes", [])
    raw_agents = data.get("agents", [])
    if not isinstance(raw_routes, list) or not isinstance(raw_agents, list):
        raise RouteError("Route pack 'routes' and 'agents' must be arrays of tables.")
    return (
        tuple(_parse_route_entry(item, idx) for idx, item in enumerate(raw_routes)),
        tuple(_parse_agent_entry(item, idx) for idx, item in enumerate(raw_agents)),
    )


_ANTHROPIC_PATH = r"/v1/messages(?:/count_tokens)?"
_OPENAI_PATH = r"/v1/(?:chat/completions|responses(?:/compact)?)"
_CODEX_PATH = r"/backend-api/(?:codex/)?responses(?:/compact)?"
_GEMINI_PATH = r"/v1(?:beta)?/models/[A-Za-z0-9_.-]+:(?:streamGenerateContent|generateContent|countTokens)"
_CLOUDCODE_PATH = r"/v1internal:(?:streamGenerateContent|generateContent|countTokens)"

DEFAULT_ROUTES = RouteRegistry(
    routes=(
        RouteSpec("api.anthropic.com", _ANTHROPIC_PATH, "anthropic"),
        RouteSpec("api.openai.com", _OPENAI_PATH, "openai"),
        RouteSpec(
            "chatgpt.com",
            _CODEX_PATH,
            "openai",
            forward_base_url="https://chatgpt.com",
            forward_original_path=True,
        ),
        RouteSpec("generativelanguage.googleapis.com", _GEMINI_PATH, "google", label_mode="gemini_model"),
        RouteSpec("cloudcode-pa.googleapis.com", _CLOUDCODE_PATH, "google"),
        RouteSpec("daily-cloudcode-pa.googleapis.com", _CLOUDCODE_PATH, "google"),
        RouteSpec("autopush-cloudcode-pa.googleapis.com", _CLOUDCODE_PATH, "google"),
    ),
    agents=(AgentSpec("codex"), AgentSpec("claude"), AgentSpec("agy")),
)


def load_route_registry(paths: Sequence[Path], base: RouteRegistry = DEFAULT_ROUTES) -> RouteRegistry:
    """Merge validated external route packs onto a base registry."""
    registry = base
    for path in paths:
        extra_routes, extra_agents = load_route_pack(path)
        registry = registry.merge(extra_routes, extra_agents)
    return registry

"""Validated provider route and agent registries for dependency injection.

Loads built-in and operator TOML route packs, enforces linear-time regex safety
on path patterns, resolves route precedence and ambiguity, and sanitizes metric
endpoint labels without leaking request values.
"""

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
BACKEND_DEFAULT_ORIGINS: dict[Backend, str] = {
    "anthropic": "https://api.anthropic.com",
    "openai": "https://api.openai.com",
    "google": "https://generativelanguage.googleapis.com",
}
MAX_ROUTE_FILE_BYTES = 256 * 1024
MAX_ROUTES = 64
MAX_AGENTS = 32
MAX_PATH_PATTERN_LEN = 256
MAX_PATTERN_CHOICES = 256
MAX_MATCH_PATH_LEN = 2048
MAX_SKILL_ARGS = 16
MAX_SKILL_ARG_LEN = 256

HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
)
HEADROOM_PATH_RE = re.compile(r"^/[A-Za-z0-9_./:-]{1,128}$")
AGENT_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
LABEL_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$")
_QUANTIFIER_RE = re.compile(r"(?:[*+?]|\{(?:\d+|\d*,\d*)\})\??")
_EXACT_QUANTIFIER_RE = re.compile(r"\{\d+\}\??")
_GROUP_OPEN_RE = re.compile(r"\((?:\?:|\?P<[A-Za-z_]\w*>)?")
_CLASS_ESCAPES = frozenset("dDwWsS")
_BUILTIN_FIXED_LABELS: dict[tuple[str, str], str] = {
    ("api.anthropic.com", "/v1/messages"): "api.anthropic.com/v1/messages",
    ("api.anthropic.com", "/v1/messages/count_tokens"): "api.anthropic.com/v1/messages/count_tokens",
    ("api.openai.com", "/v1/chat/completions"): "api.openai.com/v1/chat/completions",
    ("api.openai.com", "/v1/responses"): "api.openai.com/v1/responses",
    ("api.openai.com", "/v1/responses/compact"): "api.openai.com/v1/responses/compact",
}
_GEMINI_LABEL_RE = re.compile(r"^(/v1(?:beta)?)/models/[^/:]+:(generateContent|streamGenerateContent|countTokens)$")
_UNSUPPORTED_HEADROOM_PROBE_PATHS: dict[Backend, tuple[str, ...]] = {
    "openai": (
        "/v1/responses/compact",
        "/v1/codex/responses/compact",
        "/v1/batches",
        "/v1/batches/batch_1",
        "/v1/images/generations",
    ),
    "anthropic": (
        "/v1/messages/batches",
        "/v1/messages/batches/batch_1",
        "/anthropic/v1/messages",
        "/omlx/v1/messages",
    ),
    "google": (
        "/v1internal:streamGenerateContent",
        "/v1/v1internal:streamGenerateContent",
        "/v1beta/models/gemini-2.5-flash:batchGenerateContent",
        "/v1beta/batches/batch_1",
        "/v1beta/projects/p/locations/l/publishers/google/models/gemini-2.5-flash:generateContent",
    ),
}
_UNSUPPORTED_HEADROOM_PATH_RES: dict[Backend, tuple[re.Pattern[str], ...]] = {
    "openai": (
        re.compile(r"^/v1/(?:codex/)?responses/.+"),
        re.compile(r"^/v1/batches(?:/.*)?$"),
        re.compile(r"^/v1/images(?:/.*)?$"),
    ),
    "anthropic": (
        re.compile(r"^/v1/messages/batches(?:/.*)?$"),
        re.compile(r"^/(?:anthropic|omlx)/v1/messages$"),
    ),
    "google": (
        re.compile(r"^/(?:v1/)?v1internal:streamGenerateContent$"),
        re.compile(r"^/v1beta/models/[^/]+:batchGenerateContent$"),
        re.compile(r"^/v1beta/batches/.+"),
        re.compile(r"^/[^/]+/projects/[^/]+/locations/[^/]+/publishers/[^/]+/models/[^/:]+:.+"),
    ),
}
_BACKEND_API_SUBPATH_PROBES = ("/backend-api/responses/compact", "/backend-api/codex/responses/compact")
_BACKEND_API_SUBPATH_RE = re.compile(r"^/backend-api/(?:codex/)?responses/.+")

ROUTE_KEYS = frozenset({
    "host",
    "path_pattern",
    "backend",
    "forward_base_url",
    "forward_original_path",
    "headroom_path",
    "label_mode",
    "label",
    "priority",
})
PACK_KEYS = frozenset({"schema_version", "routes", "agents"})
AGENT_KEYS = frozenset({"name", "skill_args"})
SKILL_PLACEHOLDERS = frozenset({"{skill_dir}", "{skill_file}", "{skill_root}"})
_SKILL_PLACEHOLDER_RE = re.compile("|".join(map(re.escape, sorted(SKILL_PLACEHOLDERS))))
_UNSAFE_SKILL_ARG_RE = re.compile(r"""[\x00-\x1f\x7f{};&|<>`$%!*?~^()"'\\#\[\]]""")


class RouteError(ValueError):
    """External route or agent configuration is invalid."""


class RouteMatchError(RouteError):
    """A request on a registered host cannot be routed safely."""


class AmbiguousRouteError(RouteMatchError):
    """Matching route definitions disagree at the highest priority."""


class RoutePathTooLongError(RouteMatchError):
    """A request path on a registered host exceeds the matching length limit."""


@lru_cache(maxsize=256)
def _compile_pattern(pattern: str) -> re.Pattern[str]:
    """Compile and cache a validated route path regular expression."""
    return re.compile(pattern)


type _TokenKind = Literal["atom", "open", "close", "alt", "quant", "end"]


@dataclass(frozen=True)
class _Token:
    """Single lexical token produced while validating a route path regex."""

    kind: _TokenKind
    text: str
    literal: str | None = None


def _read_escape(pattern: str, pos: int, field: str) -> tuple[_Token, int]:
    """Parse a backslash escape sequence, rejecting unsupported alphanumeric escapes."""
    char = pattern[pos + 1]
    if char in _CLASS_ESCAPES:
        return _Token("atom", pattern[pos:pos + 2]), pos + 2
    if char.isalnum():
        raise RouteError(f"{field} uses an unsupported escape; only \\d, \\w, \\s, their negations, and escaped punctuation are allowed.")
    return _Token("atom", pattern[pos:pos + 2], char), pos + 2


def _read_class(pattern: str, pos: int) -> tuple[_Token, int]:
    """Parse a bracketed character class token starting at ``pos``."""
    end = pos + 1
    end += pattern.startswith("^", end)
    end += pattern.startswith("]", end)
    while pattern[end] != "]":
        end += 2 if pattern[end] == "\\" else 1
    return _Token("atom", pattern[pos:end + 1]), end + 1


def _read_group_open(pattern: str, pos: int, field: str) -> tuple[_Token, int]:
    """Parse a plain, non-capturing, or named group opener; reject lookarounds/flags."""
    opener = _GROUP_OPEN_RE.match(pattern, pos)
    if opener is None or (pattern.startswith("(?", pos) and opener.end() == pos + 1):
        raise RouteError(f"{field} may only use plain, non-capturing, or named groups.")
    return _Token("open", opener[0]), opener.end()


def _read_plain(pattern: str, pos: int, field: str) -> tuple[_Token, int]:
    """Parse a literal, wildcard, anchor, group delimiter, or alternation token."""
    char = pattern[pos]
    if char == "$" and pos == len(pattern) - 1:
        return _Token("end", char), pos + 1
    if char in "^$":
        raise RouteError(f"{field} may only use '$' as the final character and never '^'.")
    kinds: dict[str, _TokenKind] = {"(": "open", ")": "close", "|": "alt"}
    if char in kinds:
        return _Token(kinds[char], char), pos + 1
    return _Token("atom", char, None if char == "." else char), pos + 1


def _next_token(pattern: str, pos: int, field: str) -> tuple[_Token, int]:
    """Read the next regex token starting at ``pos`` and return ``(token, next_pos)``."""
    char = pattern[pos]
    if char == "\\":
        return _read_escape(pattern, pos, field)
    if char == "[":
        return _read_class(pattern, pos)
    if char == "(":
        return _read_group_open(pattern, pos, field)
    if (quantifier := _QUANTIFIER_RE.match(pattern, pos)) is not None:
        if pattern.startswith("+", quantifier.end()):
            raise RouteError(f"{field} must not use possessive or stacked quantifiers.")
        return _Token("quant", quantifier[0]), quantifier.end()
    return _read_plain(pattern, pos, field)


def _tokenize_pattern(pattern: str, field: str) -> list[_Token]:
    """Tokenize a route path pattern for ReDoS and syntax safety verification."""
    tokens: list[_Token] = []
    pos = 0
    while pos < len(pattern):
        token, pos = _next_token(pattern, pos, field)
        tokens.append(token)
    return tokens


def _follower_index(tokens: Sequence[_Token], start: int) -> int:
    """Skip group closes, including optional groups, to the next required token."""
    pos = start
    while pos < len(tokens) and tokens[pos].kind == "close":
        pos += 1
        if pos < len(tokens) and tokens[pos].kind == "quant" and tokens[pos].text.startswith("?"):
            pos += 1
    return pos


def _has_disjoint_follower(tokens: Sequence[_Token], start: int, atom: _Token) -> bool:
    """Return True if a repeated atom is followed by end-of-string or a disjoint literal."""
    pos = _follower_index(tokens, start)
    if pos == len(tokens) or tokens[pos].kind == "end":
        return True
    follower = tokens[pos]
    if follower.kind != "atom" or follower.literal is None:
        return False
    if pos + 1 < len(tokens) and tokens[pos + 1].kind == "quant":
        return False
    return _compile_pattern(atom.text).fullmatch(follower.literal) is None


def _quantifier_choices(tokens: Sequence[_Token], index: int, field: str) -> int:
    """Validate a quantifier against backtracking rules and return its branching factor."""
    target = tokens[index - 1] if index else None
    if target is None or target.kind not in ("atom", "close"):
        raise RouteError(f"{field} must not use possessive or stacked quantifiers.")
    quantifier = tokens[index].text
    if quantifier.startswith("?"):
        return 2
    if target.kind == "close":
        raise RouteError(f"{field} may only make a group optional with '?', not repeat it.")
    if _EXACT_QUANTIFIER_RE.fullmatch(quantifier) is None and not _has_disjoint_follower(tokens, index + 1, target):
        raise RouteError(
            f"{field} must follow each repeated element with a required literal character it cannot match, "
            "or end the pattern there (for example '[^/]+/').",
        )
    return 1


def _check_pattern_safety(pattern: str, field: str) -> None:
    """Accept only patterns whose backtracking stays linear in the request path length."""
    tokens = _tokenize_pattern(pattern, field)
    branches = [1]
    choices = 1
    for index, token in enumerate(tokens):
        if token.kind == "open":
            branches.append(1)
        elif token.kind == "alt":
            branches[-1] += 1
        elif token.kind == "close":
            choices *= branches.pop()
        elif token.kind == "quant":
            choices *= _quantifier_choices(tokens, index, field)
    if choices * branches[0] > MAX_PATTERN_CHOICES:
        raise RouteError(f"{field} has more than {MAX_PATTERN_CHOICES} alternative or optional combinations.")


def _is_ip_literal(host: str) -> bool:
    """Return True if ``host`` parses as an IPv4 or IPv6 literal address."""
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _validate_host(value: object, field: str) -> str:
    """Normalize and validate a DNS hostname, rejecting IPs and localhost names."""
    if not isinstance(value, str):
        raise RouteError(f"{field} must be a hostname string.")
    host = value.strip().lower().rstrip(".")
    if not host or _is_ip_literal(host) or host == "localhost" or host.endswith((".localhost", ".local")):
        raise RouteError(f"{field} must be a public or internal DNS hostname, not an IP or localhost.")
    if not HOST_RE.fullmatch(host):
        raise RouteError(f"{field} is not a valid DNS hostname.")
    return host


def _validate_path_pattern(value: object, field: str) -> str:
    """Validate a leading-slash regex path pattern for syntax and linear-time matching."""
    if not isinstance(value, str) or not value.startswith("/") or len(value) > MAX_PATH_PATTERN_LEN:
        raise RouteError(f"{field} must start with '/' and be at most {MAX_PATH_PATTERN_LEN} characters.")
    if any(ch in value for ch in "\0\r\n"):
        raise RouteError(f"{field} contains disallowed characters.")
    try:
        _compile_pattern(value)
    except re.error:
        raise RouteError(f"{field} must be a valid regular expression.") from None
    _check_pattern_safety(value, field)
    return value


def _validate_backend(value: object, field: str) -> Backend:
    """Validate and narrow a backend identifier to ``anthropic``, ``openai``, or ``google``."""
    if value not in VALID_BACKENDS:
        raise RouteError(f"{field} must be one of: anthropic, openai, google.")
    if value == "anthropic":
        return "anthropic"
    if value == "openai":
        return "openai"
    return "google"


def _validate_label_mode(value: object, field: str) -> LabelMode:
    """Validate and narrow a label mode to ``exact`` or ``gemini_model``."""
    if value not in VALID_LABEL_MODES:
        raise RouteError(f"{field} must be 'exact' or 'gemini_model'.")
    return "gemini_model" if value == "gemini_model" else "exact"


def _origin_port(parsed: SplitResult, field: str) -> int | None:
    """Extract an optional numeric port from a parsed URL, raising RouteError if invalid."""
    try:
        return parsed.port
    except ValueError:
        raise RouteError(f"{field} has an invalid port.") from None


def _validate_origin(value: object, field: str) -> str:
    """Validate and normalize a plain HTTPS origin URL on port 443 without path/query."""
    if not isinstance(value, str) or not value.strip():
        raise RouteError(f"{field} must be an HTTPS origin URL.")
    parsed = urlsplit(value.strip())
    if any((parsed.scheme != "https", parsed.username, parsed.password, parsed.query, parsed.fragment)):
        raise RouteError(f"{field} must be a plain HTTPS origin without credentials or query.")
    if parsed.path not in ("", "/") or _origin_port(parsed, field) not in (None, 443):
        raise RouteError(f"{field} may only target HTTPS port 443 without a URL path.")
    return f"https://{_validate_host(parsed.hostname, field)}"


def _validate_headroom_path(value: object, field: str) -> str:
    """Validate a clean relative Headroom forwarding path without ``..`` segments."""
    if not isinstance(value, str) or not HEADROOM_PATH_RE.fullmatch(value) or ".." in value.split("/"):
        raise RouteError(f"{field} must be a clean relative API path starting with '/'.")
    return value


def _validate_agent_name(value: object, field: str) -> str:
    """Validate an agent executable name against AGENT_NAME_RE."""
    if not isinstance(value, str) or not AGENT_NAME_RE.fullmatch(value):
        raise RouteError(f"{field} must be a simple executable name.")
    return value


def _validate_label(value: object, field: str) -> str:
    """Validate a fixed endpoint telemetry label against LABEL_RE."""
    if not isinstance(value, str) or not LABEL_RE.fullmatch(value):
        raise RouteError(f"{field} must be a fixed label without whitespace or query parameters.")
    return value


@dataclass(frozen=True)
class RouteSpec:
    """Immutable specification mapping a host and path pattern to a provider backend."""

    host: str
    path_pattern: str
    backend: Backend
    forward_base_url: str | None = None
    forward_original_path: bool = False
    headroom_path: str | None = None
    label_mode: LabelMode = "exact"
    label: str | None = None
    priority: int = 0

    @property
    def upstream_override(self) -> str | None:
        """Return the custom upstream origin when it differs from the backend default."""
        origin = self.forward_base_url if self.forward_base_url is not None else f"https://{self.host}"
        if self.forward_base_url is None and origin == BACKEND_DEFAULT_ORIGINS[self.backend]:
            return None
        return origin

    def headroom_origin(self, path: str) -> str | None:
        """Bind Gemini v1 passthrough to its route instead of Headroom's auth-header heuristic."""
        if self.backend == "google" and path.startswith("/v1/models/"):
            return self.upstream_override or BACKEND_DEFAULT_ORIGINS["google"]
        return self.upstream_override

    def compiled(self) -> re.Pattern[str]:
        """Return the cached compiled regex for ``path_pattern``."""
        return _compile_pattern(self.path_pattern)

    def behavior(self) -> tuple[Backend, str | None, bool, str | None, LabelMode, str | None]:
        """Return the tuple of routing fields that must agree across equal-priority matches."""
        return (
            self.backend, self.upstream_override, self.forward_original_path,
            self.headroom_path, self.label_mode, self.label,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize this route specification to a plain dictionary."""
        return {
            "host": self.host,
            "path_pattern": self.path_pattern,
            "backend": self.backend,
            "forward_base_url": self.forward_base_url,
            "forward_original_path": self.forward_original_path,
            "headroom_path": self.headroom_path,
            "label_mode": self.label_mode,
            "label": self.label,
            "priority": self.priority,
        }


@dataclass(frozen=True)
class AgentSpec:
    """Immutable specification of an allowlisted coding agent and optional skill arguments."""

    name: str
    skill_args: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, str | list[str]]:
        """Serialize this agent specification to a plain dictionary."""
        return {"name": self.name, "skill_args": list(self.skill_args)} if self.skill_args else {"name": self.name}


@dataclass(frozen=True)
class RouteRegistry:
    """Immutable collection of validated routes and allowlisted CLI agents."""

    routes: tuple[RouteSpec, ...] = ()
    agents: tuple[AgentSpec, ...] = ()

    def match(self, host: str, path: str) -> RouteSpec | None:
        """Return the highest-priority unambiguous RouteSpec matching ``host`` and ``path``."""
        return _select_route(self._matches(host, path))

    def _matches(self, host: str, path: str) -> list[RouteSpec]:
        """Return all matching routes ordered by descending priority then pattern."""
        normalized_host = host.lower().rstrip(".")
        clean_path = path.split("?", 1)[0]
        candidates = [spec for spec in self.routes if spec.host == normalized_host]
        if candidates and len(clean_path) > MAX_MATCH_PATH_LEN:
            raise RoutePathTooLongError(f"Request path exceeds the {MAX_MATCH_PATH_LEN}-character route matching limit.")
        matches = [spec for spec in candidates if spec.compiled().fullmatch(clean_path)]
        return sorted(matches, key=lambda spec: (-spec.priority, spec.path_pattern))

    def explain(self, host: str, path: str) -> dict[str, Any]:
        """Describe matching definitions without echoing any request values."""
        try:
            matches = self._matches(host, path)
        except RoutePathTooLongError:
            return {"outcome": "path_too_long", "selected": None, "matches": []}
        try:
            selected = _select_route(matches)
        except AmbiguousRouteError:
            selected = None
            outcome = "ambiguous"
        else:
            outcome = "selected" if selected is not None else "unmapped"
        return {
            "outcome": outcome,
            "selected": None if selected is None else selected.to_dict(),
            "matches": [spec.to_dict() for spec in matches],
        }

    def hosts(self) -> tuple[str, ...]:
        """Return sorted unique hostnames covered by registered routes."""
        return tuple(sorted({spec.host for spec in self.routes}))

    def has_host(self, host: str) -> bool:
        """Return True if any registered route targets ``host``."""
        normalized_host = host.lower().rstrip(".")
        return any(spec.host == normalized_host for spec in self.routes)

    def allow_hosts_regex(self) -> str:
        """Build the mitmproxy ``--allow-hosts`` regex matching registered TLS hosts."""
        return "(?i)^(?:" + "|".join(map(re.escape, self.hosts())) + r")\.?:443$"

    def agent_names(self) -> tuple[str, ...]:
        """Return the tuple of registered coding agent executable names."""
        return tuple(agent.name for agent in self.agents)

    def allowed_base_urls(self) -> tuple[str, ...]:
        """Include Gemini passthrough when custom origins enable Headroom's allowlist."""
        origins = {origin for spec in self.routes if (origin := spec.upstream_override) is not None}
        # Leave the default DNS validation and address pinning active without a custom allowlist.
        if origins and any(spec.backend == "google" and spec.upstream_override is None for spec in self.routes):
            origins.add(BACKEND_DEFAULT_ORIGINS["google"])
        return tuple(sorted(origins))

    def format_label(self, host: str, path: str, spec: RouteSpec | None = None) -> str:
        """Format a safe, low-cardinality telemetry label for a matched request path."""
        normalized_host = host.lower().rstrip(".")
        clean_path = path.split("?", 1)[0]
        matched = spec if spec is not None else self.match(normalized_host, clean_path)
        if matched is None:
            return "unmapped"
        if matched.label is not None:
            return matched.label
        if (builtin := _builtin_label(matched, clean_path)) is not None:
            return builtin
        return f"{matched.host}{matched.headroom_path}" if matched.headroom_path else f"{matched.host}/{matched.backend}"

    def merge(self, extra_routes: Sequence[RouteSpec], extra_agents: Sequence[AgentSpec]) -> "RouteRegistry":
        """Return a new registry combining extra routes and agents, enforcing limits."""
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
        merged_agents = {agent.name: agent for agent in self.agents}
        for agent in extra_agents:
            if agent.skill_args or agent.name not in merged_agents:
                merged_agents[agent.name] = agent
        if len(merged_agents) > MAX_AGENTS:
            raise RouteError(f"Configured agents exceed limit of {MAX_AGENTS}.")
        return RouteRegistry(tuple(merged_routes), tuple(merged_agents.values()))

    def to_dict(self) -> dict[str, Any]:
        """Serialize routes and agents to a JSON-compatible dictionary."""
        return {
            "routes": [spec.to_dict() for spec in self.routes],
            "agents": [agent.to_dict() for agent in self.agents],
        }

    @classmethod
    def from_dict(cls, data: object) -> "RouteRegistry":
        """Reconstruct and validate a RouteRegistry from a serialized snapshot."""
        if not isinstance(data, Mapping) or data.keys() != {"routes", "agents"}:
            raise RouteError("Route snapshot must contain 'routes' and 'agents'.")
        raw_routes = data["routes"]
        raw_agents = data["agents"]
        if not isinstance(raw_routes, list) or not isinstance(raw_agents, list):
            raise RouteError("Route snapshot entries must be lists.")
        routes = tuple(_parse_route_entry(item, idx) for idx, item in enumerate(raw_routes))
        agents = tuple(_parse_agent_entry(item, idx) for idx, item in enumerate(raw_agents))
        return cls().merge(routes, agents)


def _select_route(matches: Sequence[RouteSpec]) -> RouteSpec | None:
    """Return the highest-priority route, raising AmbiguousRouteError on conflicts."""
    if not matches:
        return None
    first = matches[0]
    behavior = first.behavior()
    if any(spec.priority == first.priority and spec.behavior() != behavior for spec in matches[1:]):
        raise AmbiguousRouteError("Conflicting route definitions share the highest priority.")
    return first


def _builtin_label(spec: RouteSpec, clean_path: str) -> str | None:
    """Return a built-in fixed or normalized Gemini model label, or None."""
    if (fixed := _BUILTIN_FIXED_LABELS.get((spec.host, clean_path))) is not None:
        return fixed
    if spec.label_mode == "gemini_model":
        match = _GEMINI_LABEL_RE.fullmatch(clean_path)
        if match is not None:
            return f"{spec.host}{match[1]}/models/{{model}}:{match[2]}"
    return None


def _headroom_supports_custom_origin(spec: RouteSpec) -> bool:
    """Return False if Headroom ignores custom upstream origins for this route."""
    override = spec.upstream_override
    if override is None:
        return True
    include_chatgpt = spec.backend == "openai" and override != "https://chatgpt.com"
    if spec.headroom_path is not None:
        patterns = _UNSUPPORTED_HEADROOM_PATH_RES[spec.backend]
        if include_chatgpt:
            patterns = (*patterns, _BACKEND_API_SUBPATH_RE)
        return not any(pattern.fullmatch(spec.headroom_path) for pattern in patterns)
    probes = _UNSUPPORTED_HEADROOM_PROBE_PATHS[spec.backend]
    if include_chatgpt:
        probes = (*probes, *_BACKEND_API_SUBPATH_PROBES)
    compiled = spec.compiled()
    return not any(compiled.fullmatch(probe) for probe in probes)


def validate_routes_for_mode(registry: RouteRegistry, *, uses_headroom: bool) -> None:
    """Reject custom routes whose effective upstream cannot be honored in the selected mode."""
    for spec in registry.routes:
        if not uses_headroom:
            if spec.forward_base_url is not None and spec.forward_base_url != f"https://{spec.host}":
                raise RouteError(
                    f"Route {spec.host}{spec.path_pattern} sets forward_base_url to another origin, "
                    "which dlp-only mode cannot honor.",
                )
        elif not _headroom_supports_custom_origin(spec):
            raise RouteError(
                f"Route {spec.host}{spec.path_pattern} targets a {spec.backend} Headroom path that ignores "
                "custom upstream origins; use dlp-only mode or a supported headroom_path.",
            )


def _parse_route_entry(entry: object, index: int) -> RouteSpec:
    """Validate and construct a RouteSpec from a TOML or snapshot table entry."""
    prefix = f"routes[{index}]"
    if not isinstance(entry, Mapping):
        raise RouteError(f"{prefix} must be a table.")
    if entry.keys() - ROUTE_KEYS:
        raise RouteError(f"{prefix} contains an unknown setting.")
    forward_original = entry.get("forward_original_path", False)
    if type(forward_original) is not bool:
        raise RouteError(f"{prefix}.forward_original_path must be a boolean.")
    priority = entry.get("priority", 0)
    if type(priority) is not int:
        raise RouteError(f"{prefix}.priority must be an integer.")
    host = _validate_host(entry.get("host"), f"{prefix}.host")
    path_pattern = _validate_path_pattern(entry.get("path_pattern"), f"{prefix}.path_pattern")
    backend = _validate_backend(entry.get("backend"), f"{prefix}.backend")
    raw_base = entry.get("forward_base_url")
    if raw_base is not None:
        forward_base_url: str | None = _validate_origin(raw_base, f"{prefix}.forward_base_url")
    elif f"https://{host}" != BACKEND_DEFAULT_ORIGINS[backend]:
        forward_base_url = f"https://{host}"
    else:
        forward_base_url = None
    raw_headroom_path = entry.get("headroom_path")
    raw_label = entry.get("label")
    return RouteSpec(
        host=host,
        path_pattern=path_pattern,
        backend=backend,
        forward_base_url=forward_base_url,
        forward_original_path=forward_original,
        headroom_path=None if raw_headroom_path is None else _validate_headroom_path(
            raw_headroom_path, f"{prefix}.headroom_path",
        ),
        label_mode=_validate_label_mode(entry.get("label_mode", "exact"), f"{prefix}.label_mode"),
        label=None if raw_label is None else _validate_label(raw_label, f"{prefix}.label"),
        priority=priority,
    )


def _validate_skill_args(value: object, field: str) -> tuple[str, ...]:
    """Validate agent skill CLI arguments against length, shell metacharacters, and placeholders."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_SKILL_ARGS:
        raise RouteError(f"{field} must be a nonempty array of at most {MAX_SKILL_ARGS} arguments.")
    for argument in value:
        if not isinstance(argument, str) or not argument.strip() or len(argument) > MAX_SKILL_ARG_LEN:
            raise RouteError(f"{field} arguments must be nonempty strings of at most {MAX_SKILL_ARG_LEN} characters.")
        if _UNSAFE_SKILL_ARG_RE.search(_SKILL_PLACEHOLDER_RE.sub("", argument)):
            raise RouteError(f"{field} arguments contain an unsafe character or an unknown placeholder.")
    return tuple(value)


def _parse_agent_entry(entry: object, index: int) -> AgentSpec:
    """Validate and construct an AgentSpec from a TOML or snapshot table entry."""
    prefix = f"agents[{index}]"
    if not isinstance(entry, Mapping) or "name" not in entry or entry.keys() - AGENT_KEYS:
        raise RouteError(f"{prefix} must be a table with 'name' and optional 'skill_args' keys.")
    name = _validate_agent_name(entry["name"], f"{prefix}.name")
    skill_args = _validate_skill_args(entry["skill_args"], f"{prefix}.skill_args") if "skill_args" in entry else ()
    return AgentSpec(name, skill_args)


def _read_pack_toml(path: Path) -> dict[str, object]:
    """Read and parse a size-bounded regular UTF-8 TOML route pack file."""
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
_GEMINI_PATH = r"/v1(?:beta)?/models/[A-Za-z0-9_.-]+:(?:streamGenerateContent|generateContent|countTokens)"

DEFAULT_ROUTES = RouteRegistry(
    routes=(
        RouteSpec("api.anthropic.com", _ANTHROPIC_PATH, "anthropic"),
        RouteSpec("api.openai.com", _OPENAI_PATH, "openai"),
        RouteSpec("generativelanguage.googleapis.com", _GEMINI_PATH, "google", label_mode="gemini_model"),
    ),
    agents=(AgentSpec("codex"), AgentSpec("claude"), AgentSpec("opencode")),
)


def load_route_registry(paths: Sequence[Path], base: RouteRegistry = DEFAULT_ROUTES) -> RouteRegistry:
    """Merge validated external route packs onto a base registry."""
    registry = base
    for path in paths:
        extra_routes, extra_agents = load_route_pack(path)
        registry = registry.merge(extra_routes, extra_agents)
    return registry

"""Local TOML policy loading and custom deny/domain scanning."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import tomllib
from typing import Any, Literal

from agent_dlp.dlp.types import PRIO_BLOCK, PRIO_POLICY, Span


type MediaImagePolicy = Literal["allow", "block"]

ROOT = Path(__file__).resolve().parents[3]
POLICY_FINGERPRINT_ENV = "_AGENT_DLP_POLICY_FINGERPRINT"
DEFAULT_ALLOW_TERMS = frozenset(
    word.lower()
    for word in (
        "React", "Next.js", "Vue", "Angular", "Docker", "Kubernetes", "Postgres", "PostgreSQL", "MySQL", "MongoDB", "Redis",
        "Linux", "macOS", "Windows", "Python", "TypeScript", "JavaScript", "Node", "Git", "GitHub", "AWS", "GCP", "Azure",
        "Anthropic", "OpenAI", "Google", "Gemini", "Claude", "Codex", "Headroom",
    )
)
TRUTHY = frozenset({"1", "true", "yes", "on"})
FALSY = frozenset({"0", "false", "no", "off"})
MAX_POLICY_BYTES = 256 * 1024
MAX_VALIDATION_ERRORS = 16
POLICY_KEYS = frozenset({
    "mask_local_usernames", "mask_private_ips", "scan_encoded_values", "scan_normalized_values",
    "media_images", "allow_terms", "internal_domains", "deny_terms", "block_terms", "prose_ner",
})
PROSE_KEYS = frozenset({"enabled", "threshold", "use_onnx", "english_model", "polish_model"})
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
DATA_URI_IMAGE_RE = re.compile(
    r"(?i)data:image/[A-Za-z0-9.+-]{1,64}(?:;[^,;\s]{1,64})*,\S",
    re.ASCII,
)


class PolicyError(RuntimeError):
    """Policy configuration error safe to display to the operator."""

    def __init__(self, message: str, *, errors: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.errors: tuple[str, ...] = errors or (message,)


class _PolicyProblems:
    """Collect bounded, safe policy validation diagnostics without echoing raw values."""

    def __init__(self, limit: int = MAX_VALIDATION_ERRORS) -> None:
        self._limit = limit
        self._items: list[str] = []
        self.truncated = False

    def add(self, message: str) -> None:
        if len(self._items) < self._limit:
            self._items.append(message)
        else:
            self.truncated = True

    def collect[T](self, check: Callable[[], T], fallback: T) -> T:
        try:
            return check()
        except PolicyError as exc:
            for item in exc.errors:
                self.add(item)
            return fallback

    def raise_if_any(self) -> None:
        if not self._items:
            return
        if len(self._items) == 1 and not self.truncated:
            raise PolicyError(self._items[0], errors=(self._items[0],))
        details = list(self._items)
        if self.truncated:
            details.append(f"additional validation errors omitted (limit {self._limit})")
        raise PolicyError("; ".join(details), errors=tuple(self._items))


@dataclass(frozen=True)
class ProseNerConfig:
    """Configuration for optional Layer 4 local prose NER scanning."""

    enabled: bool = False
    threshold: float = 0.80
    use_onnx: bool = True
    english_model: str = ""
    polish_model: str = ""


def _terms_by_kind(pairs: Sequence[tuple[str, str]]) -> dict[str, list[str]]:
    by_kind: dict[str, set[str]] = {}
    for kind, term in pairs:
        by_kind.setdefault(kind, set()).add(term)
    return {kind: sorted(terms) for kind, terms in sorted(by_kind.items())}


@dataclass(frozen=True)
class Policy:
    """Validated local DLP policy controlling PII toggles, terms, domains, media, and NER."""

    mask_local_usernames: bool = True
    mask_private_ips: bool = True
    scan_encoded_values: bool = False
    allow_terms: frozenset[str] = DEFAULT_ALLOW_TERMS
    internal_domains: tuple[str, ...] = ()
    deny_terms: tuple[tuple[str, str], ...] = ()
    block_terms: tuple[tuple[str, str], ...] = ()
    media_images: MediaImagePolicy = "allow"
    prose_ner: ProseNerConfig = ProseNerConfig()
    scan_normalized_values: bool = False

    def canonical_dict(self) -> dict[str, Any]:
        """Return a normalized dictionary capturing every setting that affects detection."""
        threshold = 0.0 if self.prose_ner.threshold == 0 else float(self.prose_ner.threshold)
        return {
            "mask_local_usernames": self.mask_local_usernames,
            "mask_private_ips": self.mask_private_ips,
            "scan_normalized_values": self.scan_normalized_values,
            "scan_encoded_values": self.scan_encoded_values,
            "media_images": self.media_images,
            "allow_terms": sorted(self.allow_terms),
            "internal_domains": sorted(set(self.internal_domains)),
            "deny_terms": _terms_by_kind(self.deny_terms),
            "block_terms": _terms_by_kind(self.block_terms),
            "prose_ner": {
                "enabled": self.prose_ner.enabled,
                "threshold": threshold,
                "use_onnx": self.prose_ner.use_onnx,
                "english_model": self.prose_ner.english_model,
                "polish_model": self.prose_ner.polish_model,
            },
        }

    def fingerprint(self) -> str:
        """Return a stable SHA-256 digest of the effective, normalized policy."""
        encoded = json.dumps(self.canonical_dict(), ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _env_bool(name: str, default: bool) -> bool:
    """Parse an optional boolean environment variable override."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    value = raw.strip().lower()
    if value in TRUTHY:
        return True
    if value in FALSY:
        return False
    raise PolicyError(f"{name} must be a boolean")


def _boolean(value: object, field: str) -> bool:
    """Validate that a TOML policy value is a boolean."""
    if not isinstance(value, bool):
        raise PolicyError(f"{field} must be a boolean")
    return value


def _string(value: object, field: str) -> str:
    """Validate and strip a TOML policy string value."""
    if not isinstance(value, str):
        raise PolicyError(f"{field} must be a string")
    return value.strip()


def _table(value: object, field: str) -> dict[str, object]:
    """Validate that a TOML policy section is a table (dict)."""
    if not isinstance(value, dict):
        raise PolicyError(f"{field} must be a table")
    return value


def _terms(values: object, field: str) -> tuple[str, ...]:
    """Validate a TOML array of non-empty strings."""
    if not isinstance(values, list):
        raise PolicyError(f"{field} must be an array of non-empty strings")
    terms = tuple(_string(value, field) for value in values)
    if "" in terms:
        raise PolicyError(f"{field} entries must be non-empty")
    return terms


def _parse_domains(value: object) -> tuple[str, ...]:
    """Normalize and validate literal DNS suffix entries for ``internal_domains``."""
    domains = tuple(term.lstrip(".").lower() for term in _terms(value, "internal_domains"))
    for domain in domains:
        if len(domain) > 253 or not all(DOMAIN_LABEL.fullmatch(label) for label in domain.split(".")):
            raise PolicyError("internal_domains entries must be literal DNS suffixes")
    return domains


def _media_images(value: object, field: str = "media_images") -> MediaImagePolicy:
    """Validate a ``media_images`` policy setting (``allow`` or ``block``)."""
    if not isinstance(value, str):
        raise PolicyError(f"{field} must be 'allow' or 'block'")
    normalized = value.strip().lower()
    if normalized == "allow":
        return "allow"
    if normalized == "block":
        return "block"
    raise PolicyError(f"{field} must be 'allow' or 'block'")


def _env_media_images(name: str, default: MediaImagePolicy) -> MediaImagePolicy:
    """Parse an optional ``media_images`` environment variable override."""
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return _media_images(raw, name)


def _parse_media_images(data: dict[str, object], problems: _PolicyProblems) -> MediaImagePolicy:
    """Parse ``media_images`` and apply any ``DLP_MEDIA_IMAGES`` environment override."""
    configured: MediaImagePolicy = "allow"
    try:
        configured = _media_images(data.get("media_images", "allow"))
    except PolicyError as exc:
        problems.add(exc.errors[0])
    try:
        return _env_media_images("DLP_MEDIA_IMAGES", configured)
    except PolicyError as exc:
        problems.add(exc.errors[0])
        return configured


def _parse_term_table(
    section: dict[str, object], field: str, problems: _PolicyProblems,
) -> tuple[tuple[str, str], ...]:
    """Flatten a term-list category table into ``(UPPER_KIND, term)`` pairs."""
    pairs: list[tuple[str, str]] = []
    for kind, values in section.items():
        clean_kind = re.sub(r"[^A-Z0-9_]", "_", kind.upper()).strip("_") or "CUSTOM"
        entries = problems.collect(lambda values=values, field=field: _terms(values, field), ())
        pairs.extend((clean_kind, term) for term in entries)
    return tuple(pairs)


def _threshold(value: object) -> float:
    """Validate that ``prose_ner.threshold`` is a number in ``[0, 1]``."""
    if not isinstance(value, int | float) or isinstance(value, bool) or not 0 <= value <= 1:
        raise PolicyError("prose_ner.threshold must be a number between 0 and 1")
    return float(value)


def _parse_prose_config(section: dict[str, object], problems: _PolicyProblems) -> ProseNerConfig:
    """Parse ``[prose_ner]`` settings and apply environment variable overrides."""
    if section.keys() - PROSE_KEYS:
        problems.add("prose_ner contains an unknown key. See dlp-policy.example.toml")
    threshold = problems.collect(lambda: _threshold(section.get("threshold", 0.80)), 0.80)
    enabled = problems.collect(lambda: _boolean(section.get("enabled", False), "prose_ner.enabled"), False)
    use_onnx = problems.collect(lambda: _boolean(section.get("use_onnx", True), "prose_ner.use_onnx"), True)
    english = problems.collect(lambda: _string(section.get("english_model", ""), "prose_ner.english_model"), "")
    polish = problems.collect(lambda: _string(section.get("polish_model", ""), "prose_ner.polish_model"), "")
    env_enabled = problems.collect(lambda: _env_bool("DLP_PROSE_NER", enabled), enabled)
    env_onnx = problems.collect(lambda: _env_bool("DLP_ONNX", use_onnx), use_onnx)
    return ProseNerConfig(
        enabled=env_enabled,
        threshold=threshold,
        use_onnx=env_onnx,
        english_model=os.getenv("DLP_PROSE_EN_MODEL", english).strip(),
        polish_model=os.getenv("DLP_PROSE_PL_MODEL", polish).strip(),
    )


def _read_toml(path: Path, source: str, *, optional: bool) -> dict[str, object]:
    """Read and parse a size-bounded UTF-8 TOML policy file."""
    try:
        with path.open("rb") as handle:
            content = handle.read(MAX_POLICY_BYTES + 1)
    except FileNotFoundError:
        if optional and not path.is_symlink():
            return {}
        raise PolicyError(f"{source}: policy file is missing") from None
    except (OSError, ValueError):
        raise PolicyError(f"{source}: cannot read policy file") from None
    if len(content) > MAX_POLICY_BYTES:
        raise PolicyError(f"{source}: policy file exceeds {MAX_POLICY_BYTES} bytes")
    try:
        return tomllib.loads(content.decode("utf-8"))
    except (ValueError, RecursionError):
        raise PolicyError(f"{source}: invalid UTF-8 TOML policy") from None


def _parse_policy(data: dict[str, object]) -> Policy:
    """Validate top-level policy keys and construct a Policy instance."""
    problems = _PolicyProblems()
    if data.keys() - POLICY_KEYS:
        problems.add("Unknown policy key. See dlp-policy.example.toml")
    allow_terms = DEFAULT_ALLOW_TERMS
    if "allow_terms" in data:
        terms = problems.collect(lambda: _terms(data["allow_terms"], "allow_terms"), ())
        allow_terms = frozenset(term.lower() for term in terms)
    mask_local = problems.collect(
        lambda: _boolean(data.get("mask_local_usernames", True), "mask_local_usernames"), True,
    )
    mask_private = problems.collect(
        lambda: _boolean(data.get("mask_private_ips", True), "mask_private_ips"), True,
    )
    normalized_cfg = problems.collect(
        lambda: _boolean(data.get("scan_normalized_values", False), "scan_normalized_values"), False,
    )
    scan_normalized = problems.collect(
        lambda: _env_bool("DLP_SCAN_NORMALIZED_VALUES", normalized_cfg), normalized_cfg,
    )
    scan_encoded_cfg = problems.collect(
        lambda: _boolean(data.get("scan_encoded_values", False), "scan_encoded_values"), False,
    )
    scan_encoded = problems.collect(
        lambda: _env_bool("DLP_SCAN_ENCODED_VALUES", scan_encoded_cfg), scan_encoded_cfg,
    )
    media_images = _parse_media_images(data, problems)
    domains = problems.collect(lambda: _parse_domains(data.get("internal_domains", [])), ())
    deny_table = problems.collect(lambda: _table(data.get("deny_terms", {}), "deny_terms"), None)
    deny_terms = _parse_term_table(deny_table, "deny_terms category", problems) if deny_table is not None else ()
    block_table = problems.collect(lambda: _table(data.get("block_terms", {}), "block_terms"), None)
    block_terms = _parse_term_table(block_table, "block_terms category", problems) if block_table is not None else ()
    prose_table = problems.collect(lambda: _table(data.get("prose_ner", {}), "prose_ner"), None)
    prose_ner = _parse_prose_config(prose_table, problems) if prose_table is not None else ProseNerConfig()
    problems.raise_if_any()
    return Policy(
        mask_local_usernames=mask_local,
        mask_private_ips=mask_private,
        scan_encoded_values=scan_encoded,
        scan_normalized_values=scan_normalized,
        allow_terms=allow_terms,
        internal_domains=domains,
        deny_terms=deny_terms,
        block_terms=block_terms,
        media_images=media_images,
        prose_ner=prose_ner,
    )


def load_policy(path: Path | None = None) -> Policy:
    """Load and validate the selected policy before returning it."""
    if path is not None:
        source = "Explicit policy path"
    elif env_path := os.getenv("DLP_POLICY_FILE", "").strip():
        path = ROOT / env_path
        source = "DLP_POLICY_FILE"
    else:
        path = ROOT / "dlp-policy.toml"
        source = "dlp-policy.toml"
    data = _read_toml(path, source, optional=source == "dlp-policy.toml")
    try:
        return _parse_policy(data)
    except PolicyError as exc:
        raise PolicyError(f"{source}: {exc}", errors=exc.errors) from None


def _compile_term_patterns(pairs: Sequence[tuple[str, str]]) -> list[tuple[str, re.Pattern[str]]]:
    """Precompile literal word-bounded case-insensitive patterns grouped by category."""
    by_kind: dict[str, list[str]] = {}
    for kind, term in pairs:
        by_kind.setdefault(kind, []).append(term)
    patterns: list[tuple[str, re.Pattern[str]]] = []
    for kind, terms in by_kind.items():
        ordered = sorted(set(terms), key=len, reverse=True)
        body = "|".join(map(re.escape, ordered))
        patterns.append((kind, re.compile(rf"(?i)(?<!\w)(?:{body})(?!\w)")))
    return patterns


MAX_DOMAIN_LABELS = 128
_ASCII_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
_ASCII_BOUNDARY_CHARS = _ASCII_LABEL_CHARS | {"_"}


def compile_policy_patterns(policy: Policy) -> tuple[list[tuple[str, re.Pattern[str]]], re.Pattern[str] | None]:
    """Precompile deny-term and suffix-only internal-domain regular expressions for linear scanning."""
    deny_patterns = _compile_term_patterns(policy.deny_terms)
    domain_pattern = None
    if policy.internal_domains:
        ordered_domains = sorted(set(policy.internal_domains), key=len, reverse=True)
        suffixes = "|".join(map(re.escape, ordered_domains))
        domain_pattern = re.compile(
            rf"(?i)(?<![A-Za-z0-9_-])(?:{suffixes})(?![A-Za-z0-9_-]|\.[A-Za-z0-9])"
        )
    return deny_patterns, domain_pattern


def _extend_domain_left(text: str, start: int, floor: int) -> int:
    """Extend a matched internal domain suffix left across up to MAX_DOMAIN_LABELS subdomain labels."""
    best = start
    cursor = start
    for _ in range(MAX_DOMAIN_LABELS):
        if cursor - 2 < floor or text[cursor - 1] != "." or text[cursor - 2] not in _ASCII_LABEL_CHARS:
            break
        pos = cursor - 2
        while pos > floor and text[pos - 1] in _ASCII_LABEL_CHARS:
            pos -= 1
        if pos > 0 and text[pos - 1] in _ASCII_BOUNDARY_CHARS:
            break
        best = pos
        cursor = pos
    return best


def compile_block_patterns(policy: Policy) -> list[tuple[str, re.Pattern[str]]]:
    """Precompile block-term regular expressions for hard-blocking policy enforcement."""
    return _compile_term_patterns(policy.block_terms)


def scan_policy(
    text: str,
    deny_patterns: list[tuple[str, re.Pattern[str]]],
    domain_pattern: re.Pattern[str] | None,
    *,
    block_patterns: Sequence[tuple[str, re.Pattern[str]]] = (),
    block_image_uris: bool = False,
) -> list[Span]:
    """Emit spans for custom policy deny_terms, internal_domains, block_terms, and image data URIs."""
    spans: list[Span] = []
    for kind, pattern in deny_patterns:
        for match in pattern.finditer(text):
            spans.append(Span(match.start(), match.end(), kind, PRIO_POLICY, 1.0))
    if domain_pattern is not None:
        floor = 0
        for match in domain_pattern.finditer(text):
            start = _extend_domain_left(text, match.start(), floor)
            spans.append(Span(start, match.end(), "INTERNAL_DOMAIN", PRIO_POLICY, 1.0))
            floor = match.end()
    for kind, pattern in block_patterns:
        for match in pattern.finditer(text):
            spans.append(Span(match.start(), match.end(), kind, PRIO_BLOCK, 1.0, action="block"))
    if block_image_uris and "data:" in text.lower():
        for match in DATA_URI_IMAGE_RE.finditer(text):
            spans.append(Span(match.start(), match.end(), "IMAGE_MEDIA", PRIO_BLOCK, 1.0, action="block"))
    return spans

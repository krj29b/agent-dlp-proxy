"""Local TOML policy loading and custom deny/domain scanning."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import tomllib

from dlp.types import PRIO_POLICY, Span


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ALLOW_TERMS = frozenset(
    word.lower()
    for word in (
        "React Next.js Vue Angular Docker Kubernetes Postgres PostgreSQL MySQL MongoDB Redis "
        "Linux macOS Windows Python TypeScript JavaScript Node Git GitHub AWS GCP Azure "
        "Anthropic OpenAI Google Gemini Claude Codex Headroom"
    ).split()
)
TRUTHY = frozenset({"1", "true", "yes", "on"})


@dataclass(frozen=True)
class ProseNerConfig:
    enabled: bool = False
    threshold: float = 0.80
    use_onnx: bool = True
    english_model: str = ""
    polish_model: str = ""


@dataclass(frozen=True)
class Policy:
    mask_local_usernames: bool = True
    mask_private_ips: bool = True
    allow_terms: frozenset[str] = DEFAULT_ALLOW_TERMS
    internal_domains: tuple[str, ...] = ()
    deny_terms: tuple[tuple[str, str], ...] = ()
    prose_ner: ProseNerConfig = ProseNerConfig()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in TRUTHY


def _parse_deny_terms(section: dict) -> tuple[tuple[str, str], ...]:
    pairs: list[tuple[str, str]] = []
    for kind, values in section.items():
        if not isinstance(values, list):
            continue
        clean_kind = re.sub(r"[^A-Z0-9_]", "_", str(kind).upper()).strip("_") or "CUSTOM"
        for value in values:
            term = str(value).strip()
            if term:
                pairs.append((clean_kind, term))
    return tuple(pairs)


def _parse_prose_config(data: dict) -> ProseNerConfig:
    section = data.get("prose_ner", {})
    if not isinstance(section, dict):
        section = {}
    enabled = _env_bool("DLP_PROSE_NER", bool(section.get("enabled", False)))
    use_onnx = _env_bool("DLP_ONNX", bool(section.get("use_onnx", True)))
    threshold = float(section.get("threshold", 0.80))
    english = os.getenv("DLP_PROSE_EN_MODEL", str(section.get("english_model", ""))).strip()
    polish = os.getenv("DLP_PROSE_PL_MODEL", str(section.get("polish_model", ""))).strip()
    return ProseNerConfig(
        enabled=enabled,
        threshold=threshold,
        use_onnx=use_onnx,
        english_model=english,
        polish_model=polish,
    )


def _read_toml(path: Path | None) -> dict:
    if path is None:
        env_path = os.getenv("DLP_POLICY_FILE", "").strip()
        candidate = Path(env_path) if env_path else ROOT / "dlp-policy.toml"
        if not candidate.is_file():
            return {}
        path = candidate
    with path.open("rb") as handle:
        return tomllib.load(handle)


def load_policy(path: Path | None = None) -> Policy:
    """Load DLP policy from TOML (if present) merged with environment overrides."""
    data = _read_toml(path)
    raw_allow = data.get("allow_terms")
    if isinstance(raw_allow, list):
        allow_terms = frozenset(str(item).strip().lower() for item in raw_allow if str(item).strip())
    else:
        allow_terms = DEFAULT_ALLOW_TERMS
    raw_domains = data.get("internal_domains", [])
    domains = tuple(
        str(item).strip().lstrip(".").lower()
        for item in (raw_domains if isinstance(raw_domains, list) else [])
        if str(item).strip().lstrip(".")
    )
    raw_deny = data.get("deny_terms", {})
    deny_terms = _parse_deny_terms(raw_deny if isinstance(raw_deny, dict) else {})
    return Policy(
        mask_local_usernames=bool(data.get("mask_local_usernames", True)),
        mask_private_ips=bool(data.get("mask_private_ips", True)),
        allow_terms=allow_terms,
        internal_domains=domains,
        deny_terms=deny_terms,
        prose_ner=_parse_prose_config(data),
    )


def compile_policy_patterns(policy: Policy) -> tuple[list[tuple[str, re.Pattern]], re.Pattern | None]:
    """Precompile deny-term and internal-domain regular expressions for fast scanning."""
    by_kind: dict[str, list[str]] = {}
    for kind, term in policy.deny_terms:
        by_kind.setdefault(kind, []).append(term)
    deny_patterns = []
    for kind, terms in by_kind.items():
        ordered = sorted(set(terms), key=len, reverse=True)
        body = "|".join(map(re.escape, ordered))
        deny_patterns.append((kind, re.compile(rf"(?i)(?<!\w)(?:{body})(?!\w)")))
    domain_pattern = None
    if policy.internal_domains:
        ordered_domains = sorted(set(policy.internal_domains), key=len, reverse=True)
        suffixes = "|".join(map(re.escape, ordered_domains))
        domain_pattern = re.compile(
            rf"(?i)(?<![A-Za-z0-9_-])(?:[A-Za-z0-9-]+\.)*(?:{suffixes})(?![A-Za-z0-9_.-])"
        )
    return deny_patterns, domain_pattern


def scan_policy(
    text: str,
    deny_patterns: list[tuple[str, re.Pattern]],
    domain_pattern: re.Pattern | None,
) -> list[Span]:
    """Emit spans for custom policy deny_terms and internal_domains."""
    spans: list[Span] = []
    for kind, pattern in deny_patterns:
        for match in pattern.finditer(text):
            spans.append(Span(match.start(), match.end(), kind, PRIO_POLICY, 1.0))
    if domain_pattern is not None:
        for match in domain_pattern.finditer(text):
            spans.append(Span(match.start(), match.end(), "INTERNAL_DOMAIN", PRIO_POLICY, 1.0))
    return spans

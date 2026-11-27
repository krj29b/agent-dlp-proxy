"""Layer 1: Code-aware deterministic secret detection (stdlib only)."""

import base64
from collections import Counter
import math
import re

from dlp.types import PRIO_SECRET, Span


PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----")
PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----")
MAX_PEM_LEN = 16384

STRUCTURED_SECRETS = (
    re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_-])pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}"),
    re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9_.-])SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_.-])"),
    re.compile(r"(?<![A-Za-z0-9_-])AGE-SECRET-KEY-1[0-9A-Z]{58}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_.-])hvs\.[A-Za-z0-9_-]{24,}(?![A-Za-z0-9_.-])"),
)
JWT_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])"
)
AUTH_HEADER = re.compile(
    r"(?i)\b(?:Authorization|Proxy-Authorization)[ \t]*[:=][ \t]*[\"']?(?:Bearer|Basic|Token)[ \t]+([A-Za-z0-9._~+/=-]{12,})"
)
URI_PASSWORD = re.compile(
    r"\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,128}:([^/\s@]{3,256})@[^\s/]{1,256}"
)
STRONG_ASSIGN = re.compile(
    r"(?i)(?:^|[\s,({\[;])[\"']?(?:password|passwd|hasło|haslo|api_key|apikey|client_secret|aws_secret_access_key|private_key)[\"']?[ \t]*[:=][ \t]*([^\s,;)\]}]+)"
)
MODERATE_ASSIGN = re.compile(
    r"(?i)(?:^|[\s,({\[;])[\"']?(?:secret|access_token|auth_token|refresh_token|api_token|klucz)[\"']?[ \t]*[:=][ \t]*([^\s,;)\]}]+)"
)
QUOTED_ASSIGN_VALUE = re.compile(r"^([\"'])(.+)\1$")
HEX_SHA = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
NON_SECRET_LITERALS = frozenset({
    "none", "null", "nil", "true", "false", "str", "string", "int", "integer", "float",
    "bool", "boolean", "bytes", "any", "dict", "list", "object", "optional", "required",
    "undefined", "empty", "todo", "changeme", "placeholder", "example", "test", "dummy",
    "secret", "password", "passwd", "token", "redacted", "masked", "hidden", "xxx",
})
ENV_OR_CALL_PREFIX = ("$", "%", "os.getenv", "os.environ", "process.env", "env.", "self.", "config.", "settings.")


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_valid_jwt(candidate: str) -> bool:
    header = candidate.split(".", 1)[0]
    padded = header + "=" * (-len(header) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return False
    return decoded.startswith(b'{"') and b'"alg"' in decoded


def _unwrap_value(raw: str, start: int, end: int) -> tuple[str, int, int]:
    cleaned = raw.rstrip(",;)}]")
    end = start + len(cleaned)
    quoted = QUOTED_ASSIGN_VALUE.match(cleaned)
    if quoted:
        return quoted.group(2), start + 1, end - 1
    if len(cleaned) >= 2 and cleaned[0] in "\"'" and cleaned[-1] == cleaned[0]:
        return cleaned[1:-1], start + 1, end - 1
    return cleaned, start, end


def _is_non_secret_value(raw: str, value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 4:
        return True
    lower = stripped.lower()
    if lower in NON_SECRET_LITERALS:
        return True
    if stripped.startswith(ENV_OR_CALL_PREFIX) or stripped.startswith(("<", "{", "[REDACTED_")):
        return True
    if raw.startswith(("r\"", "r'", "f\"", "f'")) or "(" in stripped or "${" in stripped:
        return True
    return lower.startswith(("your_", "your-", "my_", "<your"))


def _scan_pem_keys(text: str) -> list[Span]:
    if "-----BEGIN " not in text or "-----END " not in text:
        return []
    spans: list[Span] = []
    pos = 0
    while (begin := PEM_BEGIN.search(text, pos)) is not None:
        window_end = min(len(text), begin.end() + MAX_PEM_LEN)
        end = PEM_END.search(text, begin.end(), window_end)
        if end is None:
            pos = begin.end()
            continue
        spans.append(Span(begin.start(), end.end(), "SECRET", PRIO_SECRET, 1.0))
        pos = end.end()
    return spans


def _scan_structured(text: str) -> list[Span]:
    spans: list[Span] = []
    for pattern in STRUCTURED_SECRETS:
        for match in pattern.finditer(text):
            spans.append(Span(match.start(), match.end(), "SECRET", PRIO_SECRET, 1.0))
    return spans


def _scan_jwts(text: str) -> list[Span]:
    if "eyJ" not in text:
        return []
    return [
        Span(match.start(1), match.end(1), "SECRET", PRIO_SECRET, 1.0)
        for match in JWT_PATTERN.finditer(text)
        if _is_valid_jwt(match.group(1))
    ]


def _scan_auth_and_uri(text: str) -> list[Span]:
    spans = [
        Span(match.start(1), match.end(1), "SECRET", PRIO_SECRET, 1.0)
        for match in AUTH_HEADER.finditer(text)
    ]
    if "://" in text:
        for match in URI_PASSWORD.finditer(text):
            if not _is_non_secret_value(match.group(1), match.group(1)):
                spans.append(Span(match.start(1), match.end(1), "SECRET", PRIO_SECRET, 1.0))
    return spans


def _scan_assignments(text: str, pattern: re.Pattern, *, require_entropy: bool) -> list[Span]:
    spans: list[Span] = []
    for match in pattern.finditer(text):
        raw = match.group(1)
        value, start, end = _unwrap_value(raw, match.start(1), match.end(1))
        if _is_non_secret_value(raw, value):
            continue
        if require_entropy and (len(value) < 12 or _shannon_entropy(value) < 3.0 or HEX_SHA.fullmatch(value)):
            continue
        spans.append(Span(start, end, "SECRET", PRIO_SECRET, 1.0))
    return spans


def scan_secrets(text: str) -> list[Span]:
    """Detect structured credentials, private keys, JWTs, URI passwords, and assignment secrets."""
    return [
        *_scan_pem_keys(text),
        *_scan_structured(text),
        *_scan_jwts(text),
        *_scan_auth_and_uri(text),
        *_scan_assignments(text, STRONG_ASSIGN, require_entropy=False),
        *_scan_assignments(text, MODERATE_ASSIGN, require_entropy=True),
    ]

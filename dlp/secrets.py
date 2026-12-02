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
    r"(?i)\b(?:Authorization|Proxy-Authorization)(?:\\?[\"'])?[ \t]*[:=][ \t]*(?:\\?[\"'])?(?:Bearer|Basic|Token)[ \t]+([A-Za-z0-9._~+/=-]{12,})"
)
URI_PASSWORD = re.compile(
    r"\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{0,128}:([^/\s@]{3,256})@[^\s/]{1,256}"
)
_ASSIGN_PREFIX = r"(?i)(?:^|[\s,({\[;]|(?<=[\"'])(?=\\[\"']))(?P<kq>\\?[\"'])?"
_ASSIGN_SEP = r"(?P<kc>\\?[\"'])?[ \t]*[:=][ \t]*"
_ASSIGN_VALUE = (
    r'(?:\\"(?:[^"\\\r\n]|\\[^"\r\n]){1,512}\\"'
    r'|"(?:[^"\\\r\n]|\\[^\r\n]){1,512}"'
    r"|'(?:[^'\\\r\n]|\\[^\r\n]){1,512}'"
    r'|[^\s,;)\]}]+)'
)
STRONG_ASSIGN = re.compile(
    _ASSIGN_PREFIX
    + r"(?:password|passwd|hasło|haslo|x-api-key|api[-_]?key|client_secret|aws_secret_access_key|private_key)"
    + _ASSIGN_SEP
    + f"(?P<val>{_ASSIGN_VALUE})"
)
MODERATE_ASSIGN = re.compile(
    _ASSIGN_PREFIX
    + r"(?:secret|access_token|auth_token|refresh_token|api_token|klucz)"
    + _ASSIGN_SEP
    + f"(?P<val>{_ASSIGN_VALUE})"
)
WINDOWS_ENV_VAR = re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$")
HEX_SHA = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
NON_SECRET_LITERALS = frozenset({
    "none", "null", "nil", "true", "false", "str", "string", "int", "integer", "float",
    "bool", "boolean", "bytes", "any", "dict", "list", "object", "optional", "required",
    "undefined", "empty", "todo", "changeme", "placeholder", "example", "test", "dummy",
    "secret", "password", "passwd", "token", "redacted", "masked", "hidden", "xxx",
})
ENV_OR_CALL_PREFIX = ("$", "os.getenv", "os.environ", "process.env", "env.", "self.", "config.", "settings.")
NON_SECRET_PREFIXES = (*ENV_OR_CALL_PREFIX, "<", "{", "[REDACTED_")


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


def _unwrap_value(
    raw: str,
    start: int,
    end: int,
    *,
    key_open_quote: str | None = None,
    key_close_quote: str | None = None,
) -> tuple[str, int, int, bool]:
    if raw.startswith('\\"') and raw.endswith('\\"') and len(raw) >= 4:
        return raw[2:-2], start + 2, end - 2, True
    if len(raw) >= 2 and raw[0] in "\"'" and raw[-1] == raw[0]:
        return raw[1:-1], start + 1, end - 1, True
    cleaned = raw
    if key_open_quote is not None and key_close_quote is None and cleaned.endswith(key_open_quote):
        cleaned = cleaned[:-len(key_open_quote)]
    cleaned = cleaned.rstrip(",;)}]")
    return cleaned, start, start + len(cleaned), False


def _is_template_or_call(raw: str, stripped: str, *, quoted: bool) -> bool:
    if raw.startswith(('r"', "r'", 'f"', "f'")) or "${" in stripped:
        return True
    return not quoted and "(" in stripped


def _is_non_secret_value(raw: str, value: str, *, quoted: bool = False) -> bool:
    stripped = value.strip()
    if len(stripped) < 4:
        return True
    lower = stripped.lower()
    if lower in NON_SECRET_LITERALS:
        return True
    if stripped.startswith(NON_SECRET_PREFIXES) or WINDOWS_ENV_VAR.fullmatch(stripped) is not None:
        return True
    if _is_template_or_call(raw, stripped, quoted=quoted):
        return True
    return lower.startswith(("your_", "your-", "<your"))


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
            if not _is_non_secret_value(match.group(1), match.group(1), quoted=True):
                spans.append(Span(match.start(1), match.end(1), "SECRET", PRIO_SECRET, 1.0))
    return spans


def _scan_assignments(text: str, pattern: re.Pattern[str], *, require_entropy: bool) -> list[Span]:
    spans: list[Span] = []
    for match in pattern.finditer(text):
        raw = match.group("val")
        start, end = match.span("val")
        value, start, end, quoted = _unwrap_value(
            raw,
            start,
            end,
            key_open_quote=match.group("kq"),
            key_close_quote=match.group("kc"),
        )
        if _is_non_secret_value(raw, value, quoted=quoted):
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

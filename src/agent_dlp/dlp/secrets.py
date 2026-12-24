"""Layer 1: Code-aware deterministic secret detection (stdlib only)."""

import base64
from collections import Counter
import math
import re
from typing import Any

from agent_dlp.dlp.registry import Detector, Prefilter, candidates, pattern_spec
from agent_dlp.dlp.types import PRIO_SECRET, Span


PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----")
PEM_END = re.compile(r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----")
MAX_PEM_LEN = 16384

_WORD_BOUNDARY_SECRETS = (
    r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])",
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}(?![A-Za-z0-9_])",
    r"github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])",
    r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}(?![A-Za-z0-9_])",
    r"hf_[A-Za-z0-9]{30,}(?![A-Za-z0-9_])",
    r"npm_[A-Za-z0-9]{36}(?![A-Za-z0-9_])",
    r"glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}(?![A-Za-z0-9_])",
    r"glc_[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9_+/=])",
    r"dapi[a-f0-9]{32}(?![A-Za-z0-9_])",
    r"phx_[A-Za-z0-9]{43}(?![A-Za-z0-9_])",
    r"gsk_[A-Za-z0-9]{40,}(?![A-Za-z0-9_])",
    r"r8_[A-Za-z0-9]{37}(?![A-Za-z0-9_])",
    r"fw_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])",
    r"sk_[0-9a-f]{48}(?![A-Za-z0-9_])",
    r"dckr_pat_[A-Za-z0-9_-]{27}(?![A-Za-z0-9_-])",
    r"rubygems_[a-f0-9]{48}(?![A-Za-z0-9_])",
    r"oy2[a-z0-9]{43}(?![A-Za-z0-9_])",
    r"ATATT3xFfGF0[A-Za-z0-9_-]{100,}(?![A-Za-z0-9_-])",
    r"ATBB[A-Za-z0-9]{28,}(?![A-Za-z0-9_])",
    r"sntrys_eyJ[A-Za-z0-9+/=_.-]{50,}(?![A-Za-z0-9_])",
    r"sntryu_[a-f0-9]{64}(?![A-Za-z0-9_])",
    r"lin_api_[A-Za-z0-9]{40}(?![A-Za-z0-9_])",
    r"ops_eyJ[A-Za-z0-9+/=]{100,}(?![A-Za-z0-9_+/=])",
    r"do[por]_v1_[a-f0-9]{64}(?![A-Za-z0-9_])",
    r"sbp_[a-f0-9]{40}(?![A-Za-z0-9_])",
    r"sb_secret_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
    r"pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.-]{32,}(?![A-Za-z0-9_.-])",
    r"nfp_[A-Za-z0-9]{40}(?![A-Za-z0-9_])",
    r"fo1_[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])",
    r"fm2_[A-Za-z0-9+/=_-]{40,}(?![A-Za-z0-9+/=_-])",
    r"ntn_[A-Za-z0-9]{40,}(?![A-Za-z0-9_])",
    r"pat[A-Za-z0-9]{14}\.[a-f0-9]{64}(?![A-Za-z0-9_])",
    r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}(?![A-Za-z0-9_])",
)
_DASH_BOUNDARY_SECRETS = (
    r"sk-ant-[A-Za-z0-9_-]{20,}",
    r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}",
    r"gl(?:pat|dt|rt|oas|cbt|agent|ft|imt|ptt|soat)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])",
    r"AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])",
    r"xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9_-])",
    r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}",
    r"AGE-SECRET-KEY-1[0-9A-Z]{58}(?![A-Za-z0-9_-])",
    r"tskey-(?:auth|api|client|apikey)-[0-9A-Za-z_]+-[0-9A-Za-z_]+(?![A-Za-z0-9_-])",
    r"NRAK-[A-Z0-9]{27}(?![A-Za-z0-9_-])",
    r"pplx-[A-Za-z0-9]{48}(?![A-Za-z0-9_-])",
    r"xai-[A-Za-z0-9]{80}(?![A-Za-z0-9_-])",
    r"tvly-(?:dev-|prod-)?[A-Za-z0-9_-]{24,}(?![A-Za-z0-9_-])",
    r"PMAK-[a-f0-9]{24}-[a-f0-9]{34}(?![A-Za-z0-9_-])",
    r"GOCSPX-[A-Za-z0-9_-]{28}(?![A-Za-z0-9_-])",
    r"pul-[a-f0-9]{40}(?![A-Za-z0-9_-])",
    r"xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-f0-9]+(?![A-Za-z0-9_-])",
    r"sq0(?:atp-[0-9A-Za-z_-]{22}|csp-[0-9A-Za-z_-]{43})(?![A-Za-z0-9_-])",
)
_DOT_DASH_BOUNDARY_SECRETS = (
    r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_.-])",
    r"hv[sbr]\.[A-Za-z0-9_-]{24,}(?![A-Za-z0-9_.-])",
    r"dp\.(?:pt|st|sa|scim|audit)\.[A-Za-z0-9]{40,}(?![A-Za-z0-9_.-])",
)
_LEADING_DISALLOWED: dict[str, str] = {
    "no_dash": "-",
    "no_dot_dash": ".-",
}
STRUCTURED_SECRETS_PATTERN = re.compile(
    r"\b(?:"
    + "|".join(_WORD_BOUNDARY_SECRETS)
    + r"|(?P<no_dash>"
    + "|".join(_DASH_BOUNDARY_SECRETS)
    + r")|(?P<no_dot_dash>"
    + "|".join(_DOT_DASH_BOUNDARY_SECRETS)
    + r"))",
    re.ASCII,
)
_WEBHOOK_SECRETS_PATTERN = re.compile(
    r"https://(?:"
    r"hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}(?![A-Za-z0-9_])"
    r"|(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,68}(?![A-Za-z0-9_-])"
    r")",
    re.ASCII,
)
_TELEGRAM_BOT_PATTERN = re.compile(
    r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])",
    re.ASCII,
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
CLI_PROSE_WORDS = frozenset({
    "from", "with", "when", "that", "this", "into", "onto", "than", "then", "instead",
    "option", "options", "flag", "flags", "file", "files", "prompt", "stdin", "stdout",
    "value", "values", "argument", "arguments", "parameter", "parameters", "header",
    "headers", "string", "field", "mode", "type", "format", "default", "using", "used",
    "only", "must", "should", "will", "would", "could", "before", "after", "during",
    "without", "where", "which", "while", "also", "here", "there", "more", "some",
    "each", "both", "such", "your", "their", "other", "either", "neither", "always",
    "never", "below", "above", "under", "over", "between", "through", "about", "against",
    "because", "unless", "until",
})
_CLI_TOOL_NAMES = (
    "mysql", "mariadb", "mysqldump", "sshpass", "redis-cli", "mongosh", "mongo", "sqlcmd",
)
_CLI_VALUE = (
    r'(?:\\"(?:[^"\\\r\n]|\\[^"\r\n]){1,512}\\"'
    r'|"(?:[^"\\\r\n]|\\[^\r\n]){1,512}"'
    r"|'(?:[^'\\\r\n]|\\[^\r\n]){1,512}'"
    r'|[^-\s,;)\]}\'"][^\s,;)\]}\'"]{0,255})'
)
CLI_MYSQL_PASSWORD = re.compile(
    r"(?i)(?:^|[\s;|&(/\\])(?:mysql|mariadb|mysqldump)\b[^\r\n;|&]{0,256}[ \t]+-p"
    + f"(?P<val>{_CLI_VALUE})",
    re.ASCII,
)
CLI_TOOL_PASSWORD = re.compile(
    r"(?:^|[\s;|&(/\\])"
    r"(?:(?i:sshpass|mongosh|mongo|mongodump|mongorestore)\b[^\r\n;|&]{0,256}[ \t]+-p"
    r"|(?i:redis-cli)\b[^\r\n;|&]{0,256}[ \t]+-a"
    r"|sqlcmd\b[^\r\n;|&]{0,256}[ \t]+-P)"
    r"(?:[ \t]+)?"
    + f"(?P<val>{_CLI_VALUE})",
    re.ASCII,
)
CLI_LONG_FLAG = re.compile(
    r"(?i)(?:^|[\s(\[{;,])"
    r"(?P<flag>--(?:password|passwd|pass|api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret|secret[-_]?key|token))"
    r"(?P<sep>=|[ \t]+)"
    + f"(?P<val>{_CLI_VALUE})",
    re.ASCII,
)
PGPASS_LINE = re.compile(
    r"(?m)^[ \t]*(?P<host>\*|[A-Za-z0-9][A-Za-z0-9._-]{0,252})"
    r":(?P<port>\*|[1-9][0-9]{0,4})"
    r":(?P<db>\*|[A-Za-z_][A-Za-z0-9_.-]{0,127})"
    r":(?P<user>\*|[A-Za-z_][A-Za-z0-9_.@-]{0,127})"
    r":(?P<val>(?:\\[:\\]|[^:\s\\\"']){4,256})[ \t]*$",
    re.ASCII,
)
_ISO_HOUR_PREFIX = re.compile(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}", re.ASCII)
NETRC_PASSWORD = re.compile(
    r"(?m)^[ \t]*(?:"
    r"machine[ \t]+\S{1,253}(?:(?:[ \t]+|\r?\n[ \t]*)(?:login|account)[ \t]+\S{1,253}){0,2}"
    r"|default(?:[ \t]+|\r?\n[ \t]*)login[ \t]+\S{1,253}(?:(?:[ \t]+|\r?\n[ \t]*)account[ \t]+\S{1,253})?"
    r")(?:[ \t]+|\r?\n[ \t]*)password[ \t]+(?P<val>"
    r'"(?:[^"\\\r\n]|\\[^\r\n]){1,256}"'
    r"|'(?:[^'\\\r\n]|\\[^\r\n]){1,256}'"
    r"|[^\s\"']{4,256})(?=[ \t]|$)",
    re.ASCII,
)
ENV_OR_CALL_PREFIX = ("$", "os.getenv", "os.environ", "process.env", "env.", "self.", "config.", "settings.")
NON_SECRET_PREFIXES = (*ENV_OR_CALL_PREFIX, "<", "{", "[REDACTED_")


def _shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character for ``value``."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_valid_jwt(candidate: str) -> bool:
    """Return True if the candidate's base64url header decodes to JSON containing ``alg``."""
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
    """Strip surrounding quotes and trailing punctuation, returning adjusted span offsets."""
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
    """Return True if an assignment value looks like a template string or function call."""
    if raw.startswith(('r"', "r'", 'f"', "f'")) or "${" in stripped:
        return True
    return not quoted and "(" in stripped


def _is_non_secret_value(raw: str, value: str, *, quoted: bool = False) -> bool:
    """Filter out placeholders, literals, env references, and code expressions."""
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
    """Detect bounded PEM-encoded private key blocks."""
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


def _has_disallowed_prefix(text: str, start: int, group: str | None) -> bool:
    """Reject dash- or dot-boundary token matches preceded by a disallowed character."""
    if start == 0 or group is None:
        return False
    disallowed = _LEADING_DISALLOWED.get(group)
    return disallowed is not None and text[start - 1] in disallowed


def _is_webhook_boundary_ok(text: str, start: int) -> bool:
    """Verify a webhook URL match does not begin mid-identifier."""
    if start == 0:
        return True
    prev = text[start - 1]
    return not (prev.isascii() and (prev.isalnum() or prev in "_.-"))


def _scan_structured(text: str) -> list[Span]:
    """Detect vendor-prefixed API tokens, Slack/Discord webhooks, and Telegram bot tokens."""
    spans = [
        Span(match.start(), match.end(), "SECRET", PRIO_SECRET, 1.0)
        for match in STRUCTURED_SECRETS_PATTERN.finditer(text)
        if not _has_disallowed_prefix(text, match.start(), match.lastgroup)
    ]
    if "https://" in text:
        spans.extend(
            Span(match.start(), match.end(), "SECRET", PRIO_SECRET, 1.0)
            for match in _WEBHOOK_SECRETS_PATTERN.finditer(text)
            if _is_webhook_boundary_ok(text, match.start())
        )
    if ":AA" in text:
        spans.extend(
            Span(match.start(), match.end(), "SECRET", PRIO_SECRET, 1.0)
            for match in _TELEGRAM_BOT_PATTERN.finditer(text)
        )
    return spans


def _scan_jwts(text: str) -> list[Span]:
    """Detect syntactically valid three-part JSON Web Tokens."""
    if "eyJ" not in text:
        return []
    return [
        Span(match.start(1), match.end(1), "SECRET", PRIO_SECRET, 1.0)
        for match in JWT_PATTERN.finditer(text)
        if _is_valid_jwt(match.group(1))
    ]


def _scan_auth_and_uri(text: str) -> list[Span]:
    """Detect Authorization header credentials and embedded URI passwords."""
    spans = (
        [
            Span(match.start(1), match.end(1), "SECRET", PRIO_SECRET, 1.0)
            for match in AUTH_HEADER.finditer(text)
        ]
        if "authorization" in text.lower()
        else []
    )
    if "://" in text:
        for match in URI_PASSWORD.finditer(text):
            if not _is_non_secret_value(match.group(1), match.group(1), quoted=True):
                spans.append(Span(match.start(1), match.end(1), "SECRET", PRIO_SECRET, 1.0))
    return spans


def _scan_assignments(text: str, pattern: re.Pattern[str], *, require_entropy: bool) -> list[Span]:
    """Detect secret-like key/value assignments, optionally enforcing Shannon entropy."""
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


def _is_cli_long_flag_non_secret(flag: str, sep: str, value: str, *, quoted: bool) -> bool:
    """Reject prose words after space-separated unquoted long credential flags."""
    if sep == "=" or quoted:
        return False
    if value.lower() in CLI_PROSE_WORDS:
        return True
    if flag.lower() not in ("--token", "--pass"):
        return False
    if any(not (ch.isascii() and ch.islower()) for ch in value):
        return False
    return len(value) < 12 or _shannon_entropy(value) < 3.0


def _collect_cli_matches(text: str, pattern: re.Pattern[str], *, check_long_flag: bool = False) -> list[Span]:
    """Extract validated credential spans for one CLI flag pattern."""
    spans: list[Span] = []
    for match in pattern.finditer(text):
        raw = match.group("val")
        start, end = match.span("val")
        value, start, end, quoted = _unwrap_value(raw, start, end)
        if _is_non_secret_value(raw, value, quoted=quoted):
            continue
        if check_long_flag and _is_cli_long_flag_non_secret(match.group("flag"), match.group("sep"), value, quoted=quoted):
            continue
        spans.append(Span(start, end, "SECRET", PRIO_SECRET, 1.0))
    return spans


def _scan_cli_flags(text: str) -> list[Span]:
    """Detect credentials passed via CLI short/long password and token flags."""
    spans = _collect_cli_matches(text, CLI_MYSQL_PASSWORD)
    spans.extend(_collect_cli_matches(text, CLI_TOOL_PASSWORD))
    spans.extend(_collect_cli_matches(text, CLI_LONG_FLAG, check_long_flag=True))
    return spans


def _is_valid_pgpass_match(match: re.Match[str]) -> bool:
    """Reject numeric/timestamp pseudo-hosts, out-of-range ports, and placeholders."""
    host = match.group("host")
    if host != "*" and (host.isdigit() or _ISO_HOUR_PREFIX.fullmatch(host) is not None):
        return False
    port = match.group("port")
    if port != "*" and not (1 <= int(port) <= 65535):
        return False
    value = match.group("val")
    return not _is_non_secret_value(value, value, quoted=True)


def _scan_pgpass(text: str) -> list[Span]:
    """Detect password fields in ``host:port:database:user:password`` lines."""
    if "\n" not in text:
        match = PGPASS_LINE.match(text)
        if match is None or not _is_valid_pgpass_match(match):
            return []
        return [Span(match.start("val"), match.end("val"), "SECRET", PRIO_SECRET, 1.0)]
    return [
        Span(match.start("val"), match.end("val"), "SECRET", PRIO_SECRET, 1.0)
        for match in PGPASS_LINE.finditer(text)
        if _is_valid_pgpass_match(match)
    ]


def _scan_netrc(text: str) -> list[Span]:
    """Detect password fields in GNU/BSD ``.netrc`` machine or default stanzas."""
    if "\n" not in text:
        match = NETRC_PASSWORD.match(text)
        matches = (match,) if match is not None else ()
    else:
        matches = NETRC_PASSWORD.finditer(text)
    spans: list[Span] = []
    for match in matches:
        raw = match.group("val")
        start, end = match.span("val")
        value, start, end, quoted = _unwrap_value(raw, start, end)
        if _is_non_secret_value(raw, value, quoted=quoted):
            continue
        spans.append(Span(start, end, "SECRET", PRIO_SECRET, 1.0))
    return spans


_CLI_FLAG_NEEDLE_RE = re.compile(r"--|-[pPaA]", re.ASCII)


def _may_have_cli_flag(text: str) -> bool:
    """Every ASCII ``re.ASCII`` CLI flag pattern requires '--' or -[pPaA], plus '--' or a tool name."""
    if _CLI_FLAG_NEEDLE_RE.search(text) is None:
        return False
    if "--" in text:
        return True
    lowered = text.lower()
    return any(tool in lowered for tool in _CLI_TOOL_NAMES)


def _may_have_pgpass(text: str) -> bool:
    """A ``.pgpass`` line requires at least four colon separators."""
    return text.count(":") >= 4


def _may_have_netrc(text: str) -> bool:
    """A ``.netrc`` stanza requires lowercase ``password`` and ``machine`` or ``default``."""
    return "password" in text and ("machine" in text or "default" in text)


def _may_have_assignment(text: str) -> bool:
    """Every ASCII key in both assignment patterns contains one of these fragments."""
    if not text.isascii():
        return True  # Unicode IGNORECASE and localized keys require the full regexes.
    lowered = text.lower()
    return any(part in lowered for part in ("pass", "has", "key", "secret", "token", "klucz"))


_ASSIGNMENT = Prefilter("assignment", 1, _may_have_assignment)
_CLI_FLAG = Prefilter("cli_flag", 1, _may_have_cli_flag)
_PGPASS = Prefilter("pgpass", 1, _may_have_pgpass)
_NETRC = Prefilter("netrc", 1, _may_have_netrc)

DETECTORS: tuple[Detector[[str]], ...] = (
    Detector(
        "pem", _scan_pem_keys,
        (("pem_begin", PEM_BEGIN), ("pem_end", PEM_END),),
        categories=("SECRET",),
        constants=("max_pem_len",),
    ),
    Detector(
        "structured", _scan_structured,
        (("structured", STRUCTURED_SECRETS_PATTERN), ("webhooks", _WEBHOOK_SECRETS_PATTERN), ("telegram", _TELEGRAM_BOT_PATTERN),),
        categories=("SECRET",),
        constants=("leading_disallowed",),
    ),
    Detector(
        "jwt", _scan_jwts,
        (("jwt", JWT_PATTERN),),
        categories=("SECRET",),
    ),
    Detector(
        "auth_uri", _scan_auth_and_uri,
        (("auth_header", AUTH_HEADER), ("uri_password", URI_PASSWORD),),
        categories=("SECRET",),
        constants=("non_secret_literals", "non_secret_prefixes", "windows_env_var"),
    ),
    Detector(
        "strong_assign", lambda text: _scan_assignments(text, STRONG_ASSIGN, require_entropy=False),
        (("strong_assign", STRONG_ASSIGN),),
        categories=("SECRET",),
        constants=("non_secret_literals", "non_secret_prefixes", "windows_env_var"),
        prefilter=_ASSIGNMENT,
    ),
    Detector(
        "moderate_assign", lambda text: _scan_assignments(text, MODERATE_ASSIGN, require_entropy=True),
        (("moderate_assign", MODERATE_ASSIGN),),
        categories=("SECRET",),
        constants=("non_secret_literals", "non_secret_prefixes", "windows_env_var", "hex_sha"),
        prefilter=_ASSIGNMENT,
    ),
    Detector(
        "cli_flags", _scan_cli_flags,
        (
            ("cli_mysql_password", CLI_MYSQL_PASSWORD),
            ("cli_tool_password", CLI_TOOL_PASSWORD),
            ("cli_long_flag", CLI_LONG_FLAG),
        ),
        categories=("SECRET",),
        constants=("cli_prose_words", "non_secret_literals", "non_secret_prefixes", "windows_env_var"),
        prefilter=_CLI_FLAG,
    ),
    Detector(
        "pgpass", _scan_pgpass,
        (("pgpass_line", PGPASS_LINE),),
        categories=("SECRET",),
        constants=("iso_hour_prefix", "non_secret_literals", "non_secret_prefixes", "windows_env_var"),
        prefilter=_PGPASS,
    ),
    Detector(
        "netrc", _scan_netrc,
        (("netrc_password", NETRC_PASSWORD),),
        categories=("SECRET",),
        constants=("non_secret_literals", "non_secret_prefixes", "windows_env_var"),
        prefilter=_NETRC,
    ),
)


def detector_spec() -> dict[str, Any]:
    """Return a deterministic descriptor of built-in secret patterns and filter rules."""
    return {
        "max_pem_len": MAX_PEM_LEN,
        "leading_disallowed": dict(sorted(_LEADING_DISALLOWED.items())),
        "non_secret_literals": sorted(NON_SECRET_LITERALS),
        "non_secret_prefixes": list(NON_SECRET_PREFIXES),
        "cli_prose_words": sorted(CLI_PROSE_WORDS),
        "patterns": {
            **pattern_spec(DETECTORS),
            "iso_hour_prefix": [_ISO_HOUR_PREFIX.pattern, int(_ISO_HOUR_PREFIX.flags)],
            "windows_env_var": [WINDOWS_ENV_VAR.pattern, int(WINDOWS_ENV_VAR.flags)],
            "hex_sha": [HEX_SHA.pattern, int(HEX_SHA.flags)],
        },
    }


def scan_secrets(text: str) -> list[Span]:
    """Detect structured credentials, private keys, JWTs, URI passwords, and assignment secrets."""
    return [span for detector in candidates(DETECTORS, text) for span in detector.scan(text)]

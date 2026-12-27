"""Layer 2: Mathematically and structurally validated PII detection (stdlib only)."""

from datetime import date
import ipaddress
import re
from typing import Any

from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.registry import Detector, Prefilter, candidates, pattern_spec
from agent_dlp.dlp.types import PRIO_PII, Span


IPV4_PATTERN = re.compile(r"(?<![A-Za-z0-9_.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_]|\.[A-Za-z0-9])")
IPV6_PATTERN = re.compile(r"(?<![A-Za-z0-9_:])[0-9A-Fa-f:]{4,45}(?![A-Za-z0-9_:])")
IPV4_IGNORED_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
VERSION_PREFIX_OPS = frozenset({"==", ">=", "<=", "~=", "!="})
IPV6_DOC_NET = ipaddress.IPv6Network("2001:db8::/32")
IPV6_TWO_COLON_PREFIXES = ("fe80::", "fc", "fd", "20", "24", "26", "28", "2a", "2c")

EMAIL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24})(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])"
)
IGNORED_EMAIL_DOMAINS = frozenset({
    "example.com", "example.org", "example.net", "localhost", "test.local", "users.noreply.github.com",
})
IMAGE_TLDS = frozenset({"png", "jpg", "jpeg", "gif", "svg", "webp", "ico"})

IBAN_PATTERN = re.compile(r"(?<![A-Za-z0-9])(?=([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30}))")
IBAN_LENGTHS = {
    "AL": 28, "AD": 24, "AT": 20, "AZ": 28, "BH": 22, "BE": 16, "BA": 20, "BR": 29, "BG": 22,
    "CR": 22, "HR": 21, "CY": 28, "CZ": 24, "DK": 18, "DO": 28, "EE": 20, "FO": 18, "FI": 18,
    "FR": 27, "GE": 22, "DE": 22, "GI": 23, "GR": 27, "GL": 18, "GT": 28, "HU": 28, "IS": 26,
    "IE": 22, "IL": 23, "IT": 27, "JO": 30, "KZ": 20, "KW": 30, "LV": 21, "LB": 28, "LI": 21,
    "LT": 20, "LU": 20, "MK": 19, "MT": 31, "MR": 27, "MU": 30, "MC": 27, "MD": 24, "ME": 22,
    "NL": 18, "NO": 15, "PK": 24, "PS": 29, "PL": 28, "PT": 25, "QA": 29, "RO": 24, "SM": 27,
    "SA": 24, "RS": 22, "SK": 24, "SI": 19, "ES": 24, "SE": 24, "CH": 21, "TN": 24, "TR": 26,
    "AE": 23, "GB": 22, "UA": 29, "VG": 24,
}

CC_PATTERN = re.compile(r"(?<![A-Za-z0-9-])(?=((?:\d[ -]?){12,18}\d))")
# Digit groups printed on cards. A shorter number inside a longer digit run must use one of them.
CARD_GROUPS = re.compile(
    r"(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{4}|\d{4}([ -])\d{6}\2\d{5})(?![A-Za-z0-9-])"
)
PESEL_PATTERN = re.compile(r"(?<![A-Za-z0-9_])(\d{11})(?![A-Za-z0-9_])")
NIP_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])(\d{10}|\d{3}-\d{2}-\d{2}-\d{3}|\d{3}-\d{3}-\d{2}-\d{2})(?![A-Za-z0-9_])"
)
NIP_CONTEXT = re.compile(r"(?i)\b(?:nip|vat|tax|podat|regon|faktura|invoice)\b")
US_SSN_PATTERN = re.compile(r"(?<![A-Za-z0-9_-])(\d{3}-\d{2}-\d{4})(?![A-Za-z0-9_-])")
US_ITIN_CONTEXT = re.compile(r"(?i)\b(?:itin|ssn|social[ \t]+security|taxpayer|tax[ \t]*id|tin|podat\w*)\b")
US_ITIN_GROUPS = frozenset({
    *range(50, 66), *range(70, 89), *range(90, 93), *range(94, 100),
})
US_EIN_PATTERN = re.compile(r"(?<![A-Za-z0-9_-])(\d{2}-\d{7})(?![A-Za-z0-9_-])")
US_EIN_CONTEXT = re.compile(r"(?i)\b(?:ein|fein|employer[ \t]+id(?:entification)?|tax[ \t]*id|tin|podat\w*|nip)\b")
US_EIN_PREFIXES = frozenset({
    *range(1, 7), *range(10, 17), *range(20, 28), *range(30, 40), *range(40, 49),
    *range(50, 60), *range(60, 69), *range(71, 78), *range(80, 89), *range(90, 96), 98, 99,
})
US_ABA_PATTERN = re.compile(r"(?<![A-Za-z0-9_])(\d{9})(?![A-Za-z0-9_])")
US_ABA_CONTEXT = re.compile(r"(?i)\b(?:aba|routing|rtn|transit|ach|wire|bank|konto)\b")
US_ABA_PREFIXES = frozenset({*range(13), *range(21, 33), *range(61, 73), 80})
US_NPI_ISSUER = "80840"
US_NPI_PATTERN = re.compile(
    r"(?i)\b(?:npi|national[ \t]+provider[ \t]+identifier)"
    r"(?:[ _-](?:number|no\.?))?(?!\w)['\"]?[ \t]*(?:[:=#][ \t]*)?['\"]?"
    r"([12][0-9]{9})(?!\w|[.-][0-9])"
)
PL_ID_CARD_PATTERN = re.compile(r"(?<![A-Za-z0-9_])([A-Z]{3}[ -]?\d{6})(?![A-Za-z0-9_])")
PL_ID_CARD_CONTEXT = re.compile(
    r"(?i)\b(?:dow[oó]d\w*|osobist\w*|dokument\w*|seria|id[ \t]+card|identity[ \t]+(?:card|document)|licen[cs]e)\b"
)
INTL_PHONE_PATTERN = re.compile(
    r"(?<![A-Za-z0-9+])(\+[1-9]\d{0,2}[ \t.-]?(?:\(\d{1,4}\)[ \t.-]?)?\d{2,4}(?:[ \t.-]?\d{2,4}){1,3})(?![A-Za-z0-9])"
)
LOCAL_PHONE_PATTERN = re.compile(
    r"(?<!\d)(\(\d{2,3}\)[ \t.-]?\d{3}[ \t.-]?\d{3,4}|\d{3}[ \t.-]\d{3}[ \t.-]\d{3,4})(?!\d)"
)
PHONE_CONTEXT = re.compile(r"(?i)\b(?:phone|tel|telephone|telefon|mobile|cell|kom|call|fax)\b")
POLISH_ORG_PATTERN = re.compile(
    r"\b[A-ZĄĆĘŁŃÓŚŹŻ][\w.-]{1,40}(?:[ \t]+[A-ZĄĆĘŁŃÓŚŹŻ][\w.-]{0,40}){0,3}[ \t]+(?i:sp\.[ \t]*z[ \t]*o\.[ \t]*o\.|sp\.[ \t]*k\.|sp\.[ \t]*j\.)"
)
_USER_WORD = r"[^\W_][\w.-]{0,63}"
PATH_USER_PATTERNS = (
    # Accept later words only when the path continues. After a forward slash they must not start in lower case.
    re.compile(rf"(?i)(?:[A-Za-z]:)?\\+Users\\+({_USER_WORD}(?:[ ]{_USER_WORD}){{1,3}})(?=\\)"),
    re.compile(rf"(?i)[\\/]+Users[\\/]+({_USER_WORD}(?:\\?[ ](?-i:(?![a-z])){_USER_WORD}){{1,3}})(?=[\\/])"),
    re.compile(rf"(?i)(?:[A-Za-z]:)?[\\/]+Users[\\/]+({_USER_WORD})(?=[\\/\s\"'`<>|:,;)\]}}]|$)"),
    re.compile(rf"(?<![A-Za-z0-9_])/home/({_USER_WORD})(?=[/\s\"'`<>|:,;)\]}}]|$)"),
)
IGNORED_USERNAMES = frozenset({
    "public", "default", "default user", "all users", "shared", "root", "nobody",
    "runner", "ubuntu", "vscode", "codespace", "node", "admin", "administrator",
})


def _is_version_prefix(text: str, start: int) -> bool:
    """Return True if a dotted quad is preceded by a package/version operator."""
    if start > 0 and text[start - 1] in "vV^~":
        return True
    return start >= 2 and text[start - 2:start] in VERSION_PREFIX_OPS


def _is_masked_ipv4(raw: str, *, mask_private: bool) -> bool:
    """Return True if an IPv4 address should be masked under the active policy."""
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or any(addr in net for net in IPV4_IGNORED_NETS):
        return False
    return mask_private or not addr.is_private


def _scan_ipv4(text: str, *, mask_private: bool) -> list[Span]:
    """Detect maskable IPv4 addresses, excluding versions and documentation ranges."""
    spans: list[Span] = []
    for match in IPV4_PATTERN.finditer(text):
        if _is_version_prefix(text, match.start()):
            continue
        if _is_masked_ipv4(match.group(0), mask_private=mask_private):
            spans.append(Span(match.start(), match.end(), "IP_ADDRESS", PRIO_PII, 1.0))
    return spans


def _has_valid_ipv6_shape(raw: str) -> bool:
    """Quick structural pre-check to reject non-IPv6 colon-separated tokens."""
    colons = raw.count(":")
    if colons < 2:
        return False
    if sum(1 for group in raw.split(":") if group) < 2:
        return False
    return colons >= 3 or raw.lower().startswith(IPV6_TWO_COLON_PREFIXES)


def _is_masked_ipv6(raw: str, *, mask_private: bool) -> bool:
    """Return True if an IPv6 address should be masked under the active policy."""
    if not _has_valid_ipv6_shape(raw):
        return False
    try:
        addr = ipaddress.IPv6Address(raw)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or addr in IPV6_DOC_NET:
        return False
    return mask_private or not addr.is_private


def _scan_ipv6(text: str, *, mask_private: bool) -> list[Span]:
    """Detect maskable IPv6 addresses, excluding loopback and documentation ranges."""
    if text.count(":") < 2:
        return []
    spans: list[Span] = []
    for match in IPV6_PATTERN.finditer(text):
        if _is_masked_ipv6(match.group(0), mask_private=mask_private):
            spans.append(Span(match.start(), match.end(), "IP_ADDRESS", PRIO_PII, 1.0))
    return spans


_URI_SCHEME_TAIL = re.compile(r"(?:^|[^A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,15}\Z")
_URI_USERINFO_BREAK = re.compile(r"[/\s\"'`<>()\[\]{}?#@,;\\]")


def _is_uri_password_host(text: str, start: int) -> bool:
    """Return True when ``text[start:]`` sits right after ``scheme://user:`` in a URI."""
    prefix = text[max(0, start - 420):start]
    scheme_sep = prefix.rfind("://")
    if scheme_sep < 0 or _URI_SCHEME_TAIL.search(prefix[:scheme_sep]) is None:
        return False
    userinfo = prefix[scheme_sep + 3:]
    return ":" in userinfo and _URI_USERINFO_BREAK.search(userinfo) is None


def _scan_emails(text: str) -> list[Span]:
    """Detect email addresses while ignoring example domains, image filenames, and URI hosts."""
    if "@" not in text:
        return []
    spans: list[Span] = []
    for match in EMAIL_PATTERN.finditer(text):
        email = match.group(1)
        domain = email.rsplit("@", 1)[1].lower()
        tld = domain.rsplit(".", 1)[1]
        if domain in IGNORED_EMAIL_DOMAINS or tld in IMAGE_TLDS:
            continue
        if _is_uri_password_host(text, match.start(1)):
            continue
        spans.append(Span(match.start(1), match.end(1), "EMAIL_ADDRESS", PRIO_PII, 1.0))
    return spans


def _valid_iban(raw: str) -> bool:
    """Validate an IBAN against country-specific length and ISO 7064 MOD-97."""
    compact = raw.replace(" ", "").replace("-", "")
    expected = IBAN_LENGTHS.get(compact[:2])
    if expected is None or len(compact) != expected:
        return False
    rearranged = compact[4:] + compact[:4]
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    return int(digits) % 97 == 1


def _valid_luhn(digits: str) -> bool:
    """Validate a numeric string with the Luhn check-digit algorithm."""
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _valid_card_prefix(digits: str) -> bool:
    """Check whether digits match known Visa, Mastercard, Amex, or Discover BIN prefixes."""
    length = len(digits)
    if digits.startswith("4") and length in {13, 16, 19}:
        return True
    if length == 16 and (51 <= int(digits[:2]) <= 55 or 2221 <= int(digits[:4]) <= 2720):
        return True
    if length == 15 and digits[:2] in {"34", "37"}:
        return True
    return length == 16 and digits.startswith(("6011", "65"))


def _valid_pesel(digits: str) -> bool:
    """Validate a Polish PESEL number by encoded birth date and check digit."""
    month_code = int(digits[2:4])
    day = int(digits[4:6])
    century_map = {0: 1900, 20: 2000, 40: 2100, 60: 2200, 80: 1800}
    offset = (month_code // 20) * 20
    month = month_code - offset
    if offset not in century_map or not 1 <= month <= 12:
        return False
    try:
        date(century_map[offset] + int(digits[:2]), month, day)
    except ValueError:
        return False
    weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    checksum = (10 - sum(int(d) * w for d, w in zip(digits[:10], weights, strict=True)) % 10) % 10
    return checksum == int(digits[10])


def _valid_nip(digits: str) -> bool:
    """Validate a Polish NIP tax ID using its weighted MOD-11 checksum."""
    weights = (6, 5, 7, 2, 3, 4, 5, 6, 7)
    rem = sum(int(d) * w for d, w in zip(digits[:9], weights, strict=True)) % 11
    return rem != 10 and rem == int(digits[9])


def _classify_us_ssn(raw: str) -> str | None:
    """Classify a dashed 9-digit candidate as ``US_SSN``, ``US_ITIN``, or None."""
    area = int(raw[:3])
    group = int(raw[4:6])
    serial = int(raw[7:11])
    if group == 0 or serial == 0 or area in {0, 666}:
        return None
    if area < 900:
        return "US_SSN"
    return "US_ITIN" if group in US_ITIN_GROUPS else None


def _valid_us_ein(raw: str) -> bool:
    """Validate a US Employer Identification Number prefix and non-zero serial."""
    return int(raw[:2]) in US_EIN_PREFIXES and raw[3:] != "0000000"


def _valid_us_aba(digits: str) -> bool:
    """Validate a 9-digit US ABA routing number prefix and weighted checksum."""
    if int(digits[:2]) not in US_ABA_PREFIXES:
        return False
    nums = [int(ch) for ch in digits]
    checksum = 3 * (nums[0] + nums[3] + nums[6]) + 7 * (nums[1] + nums[4] + nums[7]) + nums[2] + nums[5] + nums[8]
    return checksum % 10 == 0


def _valid_pl_id_card(raw: str) -> bool:
    """Validate a Polish national ID card serial number checksum."""
    compact = raw.replace(" ", "").replace("-", "")
    weights = (7, 3, 1, 9, 7, 3, 1, 7, 3)
    values = [ord(ch) - 55 if ch.isalpha() else int(ch) for ch in compact]
    return sum(val * weight for val, weight in zip(values, weights, strict=True)) % 10 == 0


def _iban_length(raw: str) -> int | None:
    """Return the length of the prefix of ``raw`` that holds one country-sized IBAN."""
    remaining = IBAN_LENGTHS.get(raw[:2], 0)
    for index, char in enumerate(raw):
        remaining -= char.isalnum()
        if remaining == 0:
            return index + 1
    return None


def _scan_ibans(text: str) -> list[Span]:
    spans: list[Span] = []
    for match in IBAN_PATTERN.finditer(text):
        length = _iban_length(match.group(1))
        if length is None:
            continue
        end = match.start(1) + length
        if not _is_ascii_alnum(text[end:end + 1]) and _valid_iban(text[match.start(1):end]):
            spans.append(Span(match.start(1), end, "IBAN_CODE", PRIO_PII, 1.0))
    return spans


def _is_ascii_alnum(char: str) -> bool:
    return char.isascii() and char.isalnum()


def _is_card(candidate: str) -> bool:
    digits = re.sub(r"[ -]", "", candidate)
    return len(digits) >= 13 and _valid_card_prefix(digits) and _valid_luhn(digits)


def _card_end(text: str, start: int, end: int) -> int | None:
    """Return the end of the card number in ``text[start:end]``, trying the whole digit run first."""
    while not text[end - 1].isdigit() or text[end:end + 1] == "-" or _is_ascii_alnum(text[end:end + 1]):
        end -= 1
        if end - start < 13:
            return None
    if _is_card(text[start:end]):
        return end
    grouped = CARD_GROUPS.match(text, start)
    return grouped.end() if grouped is not None and _is_card(grouped.group()) else None


def _scan_cards(text: str) -> list[Span]:
    spans: list[Span] = []
    covered = 0
    for match in CC_PATTERN.finditer(text):
        if match.start(1) < covered:
            continue
        end = _card_end(text, *match.span(1))
        if end is not None:
            spans.append(Span(match.start(1), end, "CREDIT_CARD", PRIO_PII, 1.0))
            covered = end
    return spans


def _scan_pesels(text: str) -> list[Span]:
    return [
        Span(match.start(1), match.end(1), "PESEL", PRIO_PII, 1.0)
        for match in PESEL_PATTERN.finditer(text)
        if _valid_pesel(match.group(1))
    ]


def _scan_nips(text: str) -> list[Span]:
    spans: list[Span] = []
    for match in NIP_PATTERN.finditer(text):
        raw = match.group(1)
        if not _valid_nip(raw.replace("-", "")):
            continue
        if "-" not in raw:
            window = text[max(0, match.start() - 32):match.end() + 16]
            if not NIP_CONTEXT.search(window):
                continue
        spans.append(Span(match.start(1), match.end(1), "NIP", PRIO_PII, 1.0))
    return spans


def _scan_us_ssns(text: str) -> list[Span]:
    if "-" not in text:
        return []
    spans: list[Span] = []
    for match in US_SSN_PATTERN.finditer(text):
        kind = _classify_us_ssn(match.group(1))
        if kind is None:
            continue
        if kind == "US_ITIN":
            window = text[max(0, match.start() - 40):match.end() + 24]
            if not US_ITIN_CONTEXT.search(window):
                continue
        spans.append(Span(match.start(1), match.end(1), kind, PRIO_PII, 1.0))
    return spans


def _scan_us_eins(text: str) -> list[Span]:
    if "-" not in text or not US_EIN_CONTEXT.search(text):
        return []
    spans: list[Span] = []
    for match in US_EIN_PATTERN.finditer(text):
        if not _valid_us_ein(match.group(1)):
            continue
        window = text[max(0, match.start() - 48):match.end() + 24]
        if US_EIN_CONTEXT.search(window):
            spans.append(Span(match.start(1), match.end(1), "US_EIN", PRIO_PII, 1.0))
    return spans


def _scan_us_npis(text: str) -> list[Span]:
    """CMS computes the check digit as if the issuer prefix were present."""
    return [
        Span(match.start(1), match.end(1), "US_NPI", PRIO_PII, 1.0)
        for match in US_NPI_PATTERN.finditer(text)
        if _valid_luhn(US_NPI_ISSUER + match[1])
    ]


def _scan_us_abas(text: str) -> list[Span]:
    if not US_ABA_CONTEXT.search(text):
        return []
    spans: list[Span] = []
    for match in US_ABA_PATTERN.finditer(text):
        if not _valid_us_aba(match.group(1)):
            continue
        window = text[max(0, match.start() - 40):match.end() + 24]
        if US_ABA_CONTEXT.search(window):
            spans.append(Span(match.start(1), match.end(1), "US_ABA_ROUTING", PRIO_PII, 1.0))
    return spans


def _scan_pl_id_cards(text: str) -> list[Span]:
    if not PL_ID_CARD_CONTEXT.search(text):
        return []
    spans: list[Span] = []
    for match in PL_ID_CARD_PATTERN.finditer(text):
        if not _valid_pl_id_card(match.group(1)):
            continue
        window = text[max(0, match.start() - 48):match.end() + 24]
        if PL_ID_CARD_CONTEXT.search(window):
            spans.append(Span(match.start(1), match.end(1), "PL_ID_CARD", PRIO_PII, 1.0))
    return spans


_E164_TWO_DIGIT_CCS = frozenset({
    "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46", "47", "48", "49",
    "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63", "64", "65", "66",
    "81", "82", "84", "86", "90", "91", "92", "93", "94", "95", "98",
})
_PHONE_ISO_DATE_RE = re.compile(
    r"^\+(?:\d{4}([./-])(?:0?[1-9]|1[0-2])\1(?:0?[1-9]|[12]\d|3[01])|(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))"
)
_PHONE_BAD_TAIL_RE = re.compile(r"^(?::\d|\.\d|T\d{2}:\d{2})")
_PHONE_OFFSET_CONTEXT = re.compile(
    r"(?i)\b(?:offset|bytes?|seek|delta|epoch|timestamp|utc|[mnu]?s|sec(?:onds?)?|hz|[kmg]i?b)\b"
)
_NANP_COMPACT_RE = re.compile(r"^\+1[2-9]\d{2}[2-9]\d{6}$")


def _valid_e164_cc(group: str, digit_count: int) -> bool:
    if group == "1":
        return digit_count >= 11
    if group == "7":
        return digit_count >= 10
    if len(group) == 2:
        return group in _E164_TWO_DIGIT_CCS
    return len(group) == 3 and group[0] in "2345689" and group[:2] not in _E164_TWO_DIGIT_CCS


def _valid_formatted_phone(raw: str, digits: str) -> bool:
    idx = 1
    while idx < len(raw) and raw[idx].isdigit():
        idx += 1
    cc = raw[1:idx]
    if not _valid_e164_cc(cc, len(digits)):
        return False
    if "-" in raw and " " in raw and "(" not in raw:
        tail = raw[idx:]
        if " " in tail.lstrip(" "):
            return False
    return True


def _valid_compact_cc(raw: str, digits: str) -> bool:
    if digits.startswith("1"):
        return _NANP_COMPACT_RE.fullmatch(raw) is not None
    if digits.startswith("7"):
        return len(digits) == 11
    return digits[:2] in _E164_TWO_DIGIT_CCS or digits[0] in "2345689"


def _valid_compact_phone(text: str, start: int, end: int, raw: str, digits: str) -> bool:
    if not _valid_compact_cc(raw, digits) or digits.endswith("000000"):
        return False
    if PHONE_CONTEXT.search(text[max(0, start - 32):end + 16]) is not None:
        return True
    if start == 0 or text[start - 1] in "\r\n":
        return False
    return _PHONE_OFFSET_CONTEXT.search(text[max(0, start - 24):end + 16]) is None


def _valid_intl_phone(text: str, start: int, end: int) -> bool:
    """Reject diff timestamps, signed numeric offsets, IPv4 literals, and invalid E.164 prefixes."""
    raw = text[start:end]
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not (9 <= len(digits) <= 15):
        return False
    if _PHONE_BAD_TAIL_RE.match(text[end:end + 8]) is not None or _PHONE_ISO_DATE_RE.match(raw) is not None:
        return False
    if raw.count(".") == 3:
        try:
            ipaddress.IPv4Address(raw[1:])
            return False
        except ValueError:
            pass
    if len(digits) == len(raw) - 1:
        return _valid_compact_phone(text, start, end, raw, digits)
    return _valid_formatted_phone(raw, digits)


def _scan_phones(text: str) -> list[Span]:
    spans: list[Span] = []
    if "+" in text:
        for match in INTL_PHONE_PATTERN.finditer(text):
            if _valid_intl_phone(text, match.start(1), match.end(1)):
                spans.append(Span(match.start(1), match.end(1), "PHONE_NUMBER", PRIO_PII, 1.0))
    if PHONE_CONTEXT.search(text):
        for match in LOCAL_PHONE_PATTERN.finditer(text):
            window = text[max(0, match.start() - 32):match.end() + 16]
            if PHONE_CONTEXT.search(window):
                spans.append(Span(match.start(1), match.end(1), "PHONE_NUMBER", PRIO_PII, 1.0))
    return spans


def _scan_path_usernames(text: str) -> list[Span]:
    if "users" not in text.casefold() and "/home/" not in text:
        return []
    spans: list[Span] = []
    for pattern in PATH_USER_PATTERNS:
        for match in pattern.finditer(text):
            username = match.group(1)
            if username.lower() in IGNORED_USERNAMES or username.startswith("[REDACTED_"):
                continue
            spans.append(Span(match.start(1), match.end(1), "USERNAME", PRIO_PII, 1.0))
    return spans


def _scan_organizations(text: str) -> list[Span]:
    if "sp." not in text.lower():
        return []
    return [
        Span(match.start(), match.end(), "ORGANIZATION", PRIO_PII, 1.0)
        for match in POLISH_ORG_PATTERN.finditer(text)
    ]


# Cards permit a space or dash between every digit. Other guarded patterns
# require at least two consecutive digits.
# Use the same Unicode semantics as the detector regexes.
_DIGIT_PAIR = re.compile(r"\d[ -]?\d")


def _has_digit_pair(text: str) -> bool:
    return _DIGIT_PAIR.search(text) is not None


_DIGITS = Prefilter("digit_pair", 1, _has_digit_pair)
_PERIOD = Prefilter("period", 1, lambda text: "." in text)

DETECTORS: tuple[Detector[[str, Policy]], ...] = (
    Detector(
        "ipv4", lambda text, policy: _scan_ipv4(text, mask_private=policy.mask_private_ips),
        (("ipv4", IPV4_PATTERN),),
        categories=("IP_ADDRESS",),
        constants=("ipv4_ignored_nets", "version_prefix_ops"),
        prefilter=_PERIOD,
    ),
    Detector(
        "ipv6", lambda text, policy: _scan_ipv6(text, mask_private=policy.mask_private_ips),
        (("ipv6", IPV6_PATTERN),),
        categories=("IP_ADDRESS",),
        constants=("ipv6_doc_net", "ipv6_two_colon_prefixes"),
    ),
    Detector(
        "email", lambda text, _: _scan_emails(text),
        (("email", EMAIL_PATTERN),),
        categories=("EMAIL_ADDRESS",),
        validator_revision=2,
        constants=("ignored_email_domains", "image_tlds"),
    ),
    Detector(
        "iban", lambda text, _: _scan_ibans(text),
        (("iban", IBAN_PATTERN),),
        categories=("IBAN_CODE",),
        validator_revision=2,
        constants=("iban_lengths",),
        prefilter=_DIGITS,
    ),
    Detector(
        "cc", lambda text, _: _scan_cards(text),
        (("cc", CC_PATTERN), ("card_groups", CARD_GROUPS)),
        categories=("CREDIT_CARD",),
        validator_revision=2,
        prefilter=_DIGITS,
    ),
    Detector(
        "pesel", lambda text, _: _scan_pesels(text),
        (("pesel", PESEL_PATTERN),),
        categories=("PESEL",),
        prefilter=_DIGITS,
    ),
    Detector(
        "nip", lambda text, _: _scan_nips(text),
        (("nip", NIP_PATTERN), ("nip_context", NIP_CONTEXT)),
        categories=("NIP",),
        prefilter=_DIGITS,
    ),
    Detector(
        "us_ssn", lambda text, _: _scan_us_ssns(text),
        (("us_ssn", US_SSN_PATTERN), ("us_itin_context", US_ITIN_CONTEXT)),
        categories=("US_SSN", "US_ITIN"),
        constants=("us_itin_groups",),
        prefilter=_DIGITS,
    ),
    Detector(
        "us_ein", lambda text, _: _scan_us_eins(text),
        (("us_ein", US_EIN_PATTERN), ("us_ein_context", US_EIN_CONTEXT)),
        categories=("US_EIN",),
        constants=("us_ein_prefixes",),
        prefilter=_DIGITS,
    ),
    Detector(
        "us_aba", lambda text, _: _scan_us_abas(text),
        (("us_aba", US_ABA_PATTERN), ("us_aba_context", US_ABA_CONTEXT)),
        categories=("US_ABA_ROUTING",),
        constants=("us_aba_prefixes",),
        prefilter=_DIGITS,
    ),
    Detector(
        "us_npi", lambda text, _: _scan_us_npis(text),
        (("us_npi", US_NPI_PATTERN),),
        categories=("US_NPI",),
        constants=("us_npi_issuer",),
        prefilter=_DIGITS,
    ),
    Detector(
        "pl_id_card", lambda text, _: _scan_pl_id_cards(text),
        (("pl_id_card", PL_ID_CARD_PATTERN), ("pl_id_card_context", PL_ID_CARD_CONTEXT)),
        categories=("PL_ID_CARD",),
        prefilter=_DIGITS,
    ),
    Detector(
        "phone", lambda text, _: _scan_phones(text),
        (("intl_phone", INTL_PHONE_PATTERN), ("local_phone", LOCAL_PHONE_PATTERN), ("phone_context", PHONE_CONTEXT)),
        categories=("PHONE_NUMBER",),
        validator_revision=2,
        prefilter=_DIGITS,
    ),
    Detector(
        "polish_org", lambda text, _: _scan_organizations(text),
        (("polish_org", POLISH_ORG_PATTERN),),
        categories=("ORGANIZATION",),
    ),
    Detector(
        "path_user", lambda text, policy: _scan_path_usernames(text) if policy.mask_local_usernames else [], (),
        categories=("USERNAME",),
        validator_revision=2,
        constants=("path_user_patterns", "ignored_usernames"),
    ),
)


def detector_spec() -> dict[str, Any]:
    """Return a deterministic descriptor of built-in structured PII recognizers and constants."""
    return {
        "ipv4_ignored_nets": [str(net) for net in IPV4_IGNORED_NETS],
        "ipv6_doc_net": str(IPV6_DOC_NET),
        "ipv6_two_colon_prefixes": list(IPV6_TWO_COLON_PREFIXES),
        "version_prefix_ops": sorted(VERSION_PREFIX_OPS),
        "ignored_email_domains": sorted(IGNORED_EMAIL_DOMAINS),
        "image_tlds": sorted(IMAGE_TLDS),
        "iban_lengths": dict(sorted(IBAN_LENGTHS.items())),
        "us_itin_groups": sorted(US_ITIN_GROUPS),
        "us_ein_prefixes": sorted(US_EIN_PREFIXES),
        "us_aba_prefixes": sorted(US_ABA_PREFIXES),
        "us_npi_issuer": US_NPI_ISSUER,
        "ignored_usernames": sorted(IGNORED_USERNAMES),
        "path_user_patterns": [[pat.pattern, int(pat.flags)] for pat in PATH_USER_PATTERNS],
        "patterns": pattern_spec(DETECTORS),
    }


def scan_pii(text: str, policy: Policy) -> list[Span]:
    """Run all validated structured PII recognizers."""
    return [span for detector in candidates(DETECTORS, text) for span in detector.scan(text, policy)]

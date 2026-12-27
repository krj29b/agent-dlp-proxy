"""Bounded single-level encoded-value inspection and encoded policy term matching (stdlib only)."""

import base64
import binascii
from bisect import bisect_right
import codecs
from collections.abc import Callable, Sequence
from dataclasses import dataclass
import re
from typing import Any, Literal
from urllib.parse import quote

from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.types import PRIO_BLOCK, PRIO_POLICY, Span, SpanAction


MIN_BASE64_CANDIDATE_LEN = 32
MIN_HEX_CANDIDATE_LEN = 40
MAX_ENCODED_CANDIDATE_BYTES = 256 * 1024
MAX_DECODED_BYTES_PER_REQUEST = 2 * 1024 * 1024
MAX_RESCANNED_RUNS_PER_REQUEST = 256
MAX_RAW_CANDIDATES_PER_REQUEST = 8192
MAX_POLICY_VARIANT_TERMS = 512
MIN_POLICY_TERM_BYTES = 8
MIN_BASE64_VARIANT_LEN = 10
PREFIX_DECODE_B64_CHARS = 48
PREFIX_DECODE_HEX_CHARS = 72
MAX_SLASH_RETRIES = 8
MAX_MULTILINE_LINES = 4096

BINARY_MEDIA_PREFIXES: tuple[str, ...] = (
    "image/",
    "font/",
    "audio/",
    "video/",
    "application/pdf",
)

B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{32,}={0,2}", re.ASCII)
B64_LINE_RE = re.compile(r"[A-Za-z0-9+/_-]+={0,2}", re.ASCII)
HEX_CANDIDATE_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40,}(?![0-9a-fA-F])", re.ASCII)
HEX_ONLY_RE = re.compile(r"[0-9a-fA-F]+", re.ASCII)
DATA_URI_BINARY_RE = re.compile(
    r"(?i)data:(?:(?:image|font|audio|video)/[^,\s;]{1,128}|application/pdf)(?:;[^,\s]{1,64})*,",
    re.ASCII,
)
_B64_CHAR_RE = re.compile(r"[A-Za-z0-9+/_-]", re.ASCII)
_HEX_CHAR_RE = re.compile(r"[0-9a-fA-F]", re.ASCII)
_DATA_URI_PAYLOAD_RE = re.compile(r"[A-Za-z0-9+/_=%-]*", re.ASCII)
_PCT_ESCAPE_RE = re.compile(r"%[0-9A-F]{2}")

type Base64Alphabet = Literal["std", "url"]
type Interval = tuple[int, int]


@dataclass
class EncodedScanBudget:
    """Mutable per-request budget tracking raw candidates, rescanned runs, and decoded bytes."""

    max_decoded_bytes: int = MAX_DECODED_BYTES_PER_REQUEST
    max_rescanned_runs: int = MAX_RESCANNED_RUNS_PER_REQUEST
    max_raw_candidates: int = MAX_RAW_CANDIDATES_PER_REQUEST
    max_encoded_bytes: int = MAX_ENCODED_CANDIDATE_BYTES
    decoded_bytes: int = 0
    rescanned_runs: int = 0
    raw_candidates: int = 0
    skipped: int = 0

    def consume_raw(self) -> bool:
        """Consume one raw candidate slot or record a skip when the raw ceiling is reached."""
        if self.raw_candidates >= self.max_raw_candidates:
            self.skipped += 1
            return False
        self.raw_candidates += 1
        return True

    def can_rescan(self, estimated_decoded_bytes: int) -> bool:
        """Return True if rescanning a printable candidate fits within request budgets."""
        if self.rescanned_runs >= self.max_rescanned_runs:
            self.skipped += 1
            return False
        if self.decoded_bytes + estimated_decoded_bytes > self.max_decoded_bytes:
            self.skipped += 1
            return False
        return True

    def record_rescanned(self, decoded_byte_len: int) -> None:
        """Charge an accepted printable UTF-8 candidate against request budgets."""
        self.rescanned_runs += 1
        self.decoded_bytes += decoded_byte_len

    def record_skip(self) -> None:
        """Increment the skipped-candidate counter for budget exhaustion."""
        self.skipped += 1


@dataclass(frozen=True)
class EncodedPolicyMatcher:
    """Compiled encoded-form patterns for sufficiently long policy deny_terms and block_terms."""

    base64_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    hex_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    percent_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    block_base64_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    block_hex_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    block_percent_patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()

    @property
    def is_empty(self) -> bool:
        """Return True when no encoded policy patterns are compiled."""
        return not (
            self.base64_patterns
            or self.hex_patterns
            or self.percent_patterns
            or self.block_base64_patterns
            or self.block_hex_patterns
            or self.block_percent_patterns
        )


def is_binary_media_type(value: object) -> bool:
    """Return True when ``value`` is a binary multimodal MIME type excluded from encoded scanning."""
    if not isinstance(value, str):
        return False
    mime = value.partition(";")[0].strip().lower()
    return mime.startswith(BINARY_MEDIA_PREFIXES)


def _is_printable_text(text: str) -> bool:
    """Return True when ``text`` has no NUL bytes and is at least 90% printable (including tabs/newlines)."""
    if not text or "\0" in text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\n\r")
    return printable * 10 >= len(text) * 9


def _decode_utf8_prefix(raw: bytes) -> str | None:
    """Decode a short byte prefix as UTF-8, tolerating one incomplete trailing multi-byte sequence."""
    if not raw or b"\0" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        if exc.start >= max(1, len(raw) - 3):
            try:
                return raw[:exc.start].decode("utf-8")
            except UnicodeDecodeError:
                return None
        return None


def _decode_utf8_full(raw: bytes) -> str | None:
    """Decode a complete candidate payload as strict printable UTF-8 without NUL bytes."""
    if not raw or b"\0" in raw:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return decoded if _is_printable_text(decoded) else None


def _base64_alphabet(unpadded: str) -> Base64Alphabet | None:
    """Identify standard vs base64url alphabet, rejecting mixed alphabets."""
    has_std = "+" in unpadded or "/" in unpadded
    has_url = "-" in unpadded or "_" in unpadded
    if has_std and has_url:
        return None
    return "url" if has_url else "std"


def _valid_base64_shape(candidate: str) -> tuple[str, Base64Alphabet] | None:
    """Validate base64/base64url length, padding, non-hex composition, and alphabet."""
    unpadded = candidate.rstrip("=")
    pad = len(candidate) - len(unpadded)
    if pad > 2 or len(unpadded) < MIN_BASE64_CANDIDATE_LEN or len(unpadded) % 4 == 1:
        return None
    if pad and len(candidate) % 4 != 0:
        return None
    if HEX_ONLY_RE.fullmatch(unpadded) is not None:
        return None
    alphabet = _base64_alphabet(unpadded)
    return (unpadded, alphabet) if alphabet is not None else None


def _decode_b64_bytes(unpadded: str, alphabet: Base64Alphabet) -> bytes | None:
    """Strictly decode an unpadded base64 or base64url string."""
    padded = unpadded + ("=" * (-len(unpadded) % 4))
    raw_ascii = padded.encode("ascii")
    try:
        if alphabet == "url":
            return base64.urlsafe_b64decode(raw_ascii)
        return base64.b64decode(raw_ascii, validate=True)
    except (ValueError, binascii.Error):
        return None


def _prefix_is_printable_b64(unpadded: str, alphabet: Base64Alphabet) -> bool:
    """Cheaply validate the prefix of a long base64 candidate before decoding the full run."""
    if len(unpadded) <= PREFIX_DECODE_B64_CHARS:
        return True
    prefix_bytes = _decode_b64_bytes(unpadded[:PREFIX_DECODE_B64_CHARS], alphabet)
    if prefix_bytes is None:
        return False
    prefix_text = _decode_utf8_prefix(prefix_bytes)
    return prefix_text is not None and _is_printable_text(prefix_text)


def _prefix_is_printable_hex(candidate: str) -> bool:
    """Cheaply validate the prefix of a long hex candidate before decoding the full run."""
    if len(candidate) <= PREFIX_DECODE_HEX_CHARS:
        return True
    try:
        prefix_bytes = bytes.fromhex(candidate[:PREFIX_DECODE_HEX_CHARS])
    except ValueError:
        return False
    prefix_text = _decode_utf8_prefix(prefix_bytes)
    return prefix_text is not None and _is_printable_text(prefix_text)


def _resolve_b64_candidate(candidate: str) -> tuple[int, str, str, Base64Alphabet] | None:
    """Validate a base64 candidate, retrying after leading ``/`` path segments on failure."""
    shape = _valid_base64_shape(candidate)
    if shape is not None and _prefix_is_printable_b64(shape[0], shape[1]):
        return 0, candidate, shape[0], shape[1]
    if "/" not in candidate:
        return None
    pos = -1
    for _ in range(MAX_SLASH_RETRIES):
        pos = candidate.find("/", pos + 1)
        if pos == -1:
            break
        sub = candidate[pos + 1:]
        if len(sub) < MIN_BASE64_CANDIDATE_LEN:
            break
        sub_shape = _valid_base64_shape(sub)
        if sub_shape is not None and _prefix_is_printable_b64(sub_shape[0], sub_shape[1]):
            return pos + 1, sub, sub_shape[0], sub_shape[1]
    return None


def _merge_intervals(intervals: Sequence[Interval]) -> tuple[Interval, ...]:
    """Merge overlapping or adjacent intervals into sorted disjoint ranges."""
    if not intervals:
        return ()
    ordered = sorted(intervals)
    merged: list[Interval] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return tuple(merged)


def _is_covered(start: int, end: int, intervals: tuple[Interval, ...], starts: tuple[int, ...]) -> bool:
    """Return True if ``[start, end)`` is fully enclosed by a merged interval."""
    if not intervals:
        return False
    idx = bisect_right(starts, start) - 1
    return idx >= 0 and intervals[idx][1] >= end


def _binary_data_uri_intervals(text: str) -> tuple[Interval, ...]:
    """Locate payload intervals of binary ``data:`` URIs (image/font/audio/video/pdf)."""
    if "data:" not in text.lower():
        return ()
    found: list[Interval] = []
    for match in DATA_URI_BINARY_RE.finditer(text):
        payload = _DATA_URI_PAYLOAD_RE.match(text, match.end())
        end = payload.end() if payload is not None else match.end()
        if end > match.end():
            found.append((match.end(), end))
    return _merge_intervals(found)


def _line_indent(text: str, start: int) -> str | None:
    """Return leading horizontal whitespace on ``start``'s line, or None if non-whitespace precedes it."""
    line_start = text.rfind("\n", 0, start) + 1
    prefix = text[line_start:start]
    return prefix if all(ch in " \t" for ch in prefix) else None


def _next_line_start(text: str, end: int) -> int | None:
    """Return the index after the newline following ``end`` if only spaces/tabs precede EOL."""
    idx = end
    length = len(text)
    while idx < length and text[idx] in " \t":
        idx += 1
    if idx < length and text[idx] == "\r":
        idx += 1
    if idx < length and text[idx] == "\n":
        return idx + 1
    return None


def _alphabet_flags(chunk: str) -> tuple[bool, bool]:
    """Return ``(has_std_chars, has_url_chars)`` for a base64 chunk."""
    return ("+" in chunk or "/" in chunk), ("-" in chunk or "_" in chunk)


def _valid_b64_padding(raw_line: str) -> bool:
    """Return True when base64 padding and unpadded length mod 4 are structurally valid."""
    unpadded = raw_line.rstrip("=")
    pad = len(raw_line) - len(unpadded)
    return len(unpadded) % 4 != 1 and pad <= 2 and (pad == 0 or len(raw_line) % 4 == 0)


def _valid_continuation(raw_line: str, line_len: int, flags: tuple[bool, bool]) -> tuple[bool, bool] | None:
    """Validate one wrapped continuation line and return updated alphabet flags, or None."""
    if not raw_line or len(raw_line) > line_len or B64_LINE_RE.fullmatch(raw_line) is None:
        return None
    if not _valid_b64_padding(raw_line):
        return None
    line_std, line_url = _alphabet_flags(raw_line)
    has_std = flags[0] or line_std
    has_url = flags[1] or line_url
    return None if (has_std and has_url) else (has_std, has_url)


def _line_is_printable_b64(chunk: str) -> bool:
    """Return True if a standalone base64 line prefix decodes to printable UTF-8 text."""
    unpadded = chunk.rstrip("=")
    if len(unpadded) < 4 or len(unpadded) % 4 == 1:
        return False
    alphabet = _base64_alphabet(unpadded)
    return alphabet is not None and _prefix_is_printable_b64(unpadded, alphabet)


def _skip_binary_b64_lines(
    text: str, cursor: int, indent: str, line_len: int, flags: tuple[bool, bool], block_end: int,
) -> int:
    """Advance past contiguous non-printable wrapped base64 lines in O(N) time."""
    for _ in range(MAX_MULTILINE_LINES):
        step = _read_b64_continuation(text, cursor, indent, line_len, flags)
        if step is None:
            break
        raw_line, line_end, next_cursor, flags = step
        if _line_is_printable_b64(raw_line):
            break
        block_end = line_end
        if next_cursor == -1:
            break
        cursor = next_cursor
    return block_end


def _decode_b64_line_utf8(
    raw_line: str, flags: tuple[bool, bool], decoder: codecs.IncrementalDecoder, *, final: bool,
) -> bool:
    """Decode one wrapped base64 line and validate it as NUL-free printable UTF-8."""
    alphabet = "url" if flags[1] else "std"
    decoded = _decode_b64_bytes(raw_line.rstrip("="), alphabet)
    if decoded is None or b"\x00" in decoded:
        return False
    try:
        piece = decoder.decode(decoded, final=final)
    except UnicodeDecodeError:
        return False
    return _is_printable_text(piece) if piece else True


def _read_b64_continuation(
    text: str, cursor: int, indent: str, line_len: int, flags: tuple[bool, bool],
) -> tuple[str, int, int, tuple[bool, bool]] | None:
    """Read one continuation line of a wrapped base64 block."""
    if not text.startswith(indent, cursor):
        return None
    content_start = cursor + len(indent)
    eol = text.find("\n", content_start)
    raw_line = text[content_start : len(text) if eol == -1 else eol].rstrip("\r \t")
    updated = _valid_continuation(raw_line, line_len, flags)
    if updated is None:
        return None
    is_final = len(raw_line) < line_len or raw_line.endswith("=") or eol == -1
    return raw_line, content_start + len(raw_line), -1 if is_final else eol + 1, updated


def _multiline_start(text: str, start: int, end: int) -> tuple[str, str, int] | None:
    """Return ``(first_chunk, indent, next_cursor)`` when a line can start a wrapped base64 block."""
    first = text[start:end]
    if len(first) % 4 != 0 or first.endswith("="):
        return None
    indent = _line_indent(text, start)
    cursor = _next_line_start(text, end) if indent is not None else None
    return (first, indent, cursor) if (indent is not None and cursor is not None) else None


def _collect_multiline_chunks(
    text: str,
    first: str,
    end: int,
    indent: str,
    cursor: int,
    flags: tuple[bool, bool],
    decoder: codecs.IncrementalDecoder,
) -> tuple[int, str | None] | None:
    """Stream-decode continuation lines of a printable wrapped base64 block in O(N) time."""
    line_len = len(first)
    chunks = [first]
    block_end = end
    for _ in range(MAX_MULTILINE_LINES):
        step = _read_b64_continuation(text, cursor, indent, line_len, flags)
        if step is None:
            break
        raw_line, line_end, next_cursor, flags = step
        if not _decode_b64_line_utf8(raw_line, flags, decoder, final=next_cursor == -1):
            skip_end = line_end if next_cursor == -1 else _skip_binary_b64_lines(
                text, next_cursor, indent, line_len, flags, line_end,
            )
            return skip_end, None
        chunks.append(raw_line)
        block_end = line_end
        if next_cursor == -1:
            break
        cursor = next_cursor
    return (block_end, "".join(chunks)) if len(chunks) >= 2 else None


def _extend_multiline_b64(text: str, start: int, end: int) -> tuple[int, str | None] | None:
    """Join a contiguous wrapped base64 block sharing identical indentation in O(N) time."""
    opening = _multiline_start(text, start, end)
    if opening is None:
        return None
    first, indent, cursor = opening
    flags = _alphabet_flags(first)
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    if not _line_is_printable_b64(first) or not _decode_b64_line_utf8(first, flags, decoder, final=False):
        skip_end = _skip_binary_b64_lines(text, cursor, indent, len(first), flags, end)
        return (skip_end, None) if skip_end > end else None
    return _collect_multiline_chunks(text, first, end, indent, cursor, flags, decoder)


def _best_inner_span(spans: Sequence[Span]) -> Span:
    """Select the highest-priority inner finding to represent an encoded run."""
    return min(spans, key=lambda span: (-span.priority, -span.score, span.start - span.end, span.start, span.kind))


def _evaluate_decoded(
    orig_start: int,
    orig_end: int,
    raw_bytes: bytes | None,
    budget: EncodedScanBudget,
    rescan_fn: Callable[[str], list[Span]],
) -> tuple[bool, Span | None]:
    """Validate decoded bytes as printable UTF-8, apply budgets, and rescan once."""
    if raw_bytes is None:
        return False, None
    decoded_text = _decode_utf8_full(raw_bytes)
    if decoded_text is None:
        return False, None
    if not budget.can_rescan(len(raw_bytes)):
        return True, None
    budget.record_rescanned(len(raw_bytes))
    inner = rescan_fn(decoded_text)
    if not inner:
        return True, None
    winner = _best_inner_span(inner)
    return True, Span(orig_start, orig_end, winner.kind, winner.priority, winner.score, encoded=True, action=winner.action)


def _scan_b64_candidate(
    text: str,
    start: int,
    end: int,
    encoded_text: str,
    budget: EncodedScanBudget,
    rescan_fn: Callable[[str], list[Span]],
) -> tuple[bool, Span | None]:
    """Validate, budget-check, decode, and rescan one base64/base64url candidate."""
    if end < len(text) and text[end] == "=":
        return False, None
    resolved = _resolve_b64_candidate(encoded_text)
    if resolved is None:
        return False, None
    offset, _sub_encoded, unpadded, alphabet = resolved
    orig_start = start + offset
    if len(text[orig_start:end].encode("utf-8")) > budget.max_encoded_bytes:
        budget.record_skip()
        return True, None
    estimated = (len(unpadded) * 3) // 4
    if not budget.can_rescan(estimated):
        return True, None
    raw_bytes = _decode_b64_bytes(unpadded, alphabet)
    return _evaluate_decoded(orig_start, end, raw_bytes, budget, rescan_fn)


def _try_multiline_b64(
    text: str,
    start: int,
    end: int,
    skip_intervals: tuple[Interval, ...],
    skip_starts: tuple[int, ...],
    budget: EncodedScanBudget,
    rescan_fn: Callable[[str], list[Span]],
) -> tuple[int, Span | None] | None:
    """Attempt multiline base64 decoding; return ``(advance_pos, span)`` when handled."""
    extended = _extend_multiline_b64(text, start, end)
    if extended is None:
        return None
    ext_end, ext_payload = extended
    if ext_payload is None:
        # Non-printable wrapped block: fall back to line 1 once, then advance past the rejected block.
        _, first_span = _scan_b64_candidate(text, start, end, text[start:end], budget, rescan_fn)
        return ext_end, first_span
    if _is_covered(start, ext_end, skip_intervals, skip_starts):
        return ext_end, None
    accepted, span = _scan_b64_candidate(text, start, ext_end, ext_payload, budget, rescan_fn)
    if accepted:
        return ext_end, span
    _, first_span = _scan_b64_candidate(text, start, end, text[start:end], budget, rescan_fn)
    return ext_end, first_span


def _scan_base64_runs(
    text: str,
    skip_intervals: tuple[Interval, ...],
    skip_starts: tuple[int, ...],
    budget: EncodedScanBudget,
    rescan_fn: Callable[[str], list[Span]],
) -> list[Span]:
    """Scan single-line and wrapped multiline base64/base64url runs under request budgets."""
    spans: list[Span] = []
    has_newline = "\n" in text
    pos = 0
    while (match := B64_CANDIDATE_RE.search(text, pos)) is not None:
        start, end = match.start(), match.end()
        pos = end
        if _is_covered(start, end, skip_intervals, skip_starts):
            continue
        if not budget.consume_raw():
            continue
        if has_newline:
            multi = _try_multiline_b64(text, start, end, skip_intervals, skip_starts, budget, rescan_fn)
            if multi is not None:
                pos, multi_span = multi
                if multi_span is not None:
                    spans.append(multi_span)
                continue
        _, span = _scan_b64_candidate(text, start, end, match.group(0), budget, rescan_fn)
        if span is not None:
            spans.append(span)
    return spans


def _scan_hex_runs(
    text: str,
    skip_intervals: tuple[Interval, ...],
    skip_starts: tuple[int, ...],
    budget: EncodedScanBudget,
    rescan_fn: Callable[[str], list[Span]],
) -> list[Span]:
    """Scan even-length hex runs (excluding 40/64-char hashes) under request budgets."""
    spans: list[Span] = []
    for match in HEX_CANDIDATE_RE.finditer(text):
        start, end = match.start(), match.end()
        length = end - start
        if length % 2 != 0 or length in (40, 64) or _is_covered(start, end, skip_intervals, skip_starts):
            continue
        if not budget.consume_raw():
            continue
        candidate = match.group(0)
        if not _prefix_is_printable_hex(candidate):
            continue
        if length > budget.max_encoded_bytes:
            budget.record_skip()
            continue
        if not budget.can_rescan(length // 2):
            continue
        raw_bytes = bytes.fromhex(candidate)
        _, span = _evaluate_decoded(start, end, raw_bytes, budget, rescan_fn)
        if span is not None:
            spans.append(span)
    return spans


def _b64_alignment_variants(raw: bytes) -> set[str]:
    """Generate stable base64 and base64url cores for all three byte alignments."""
    variants: set[str] = set()
    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        for align in (0, 1, 2):
            encoded = encoder((b"\0" * align) + raw).decode("ascii")
            unpadded = encoded.rstrip("=")
            lead_drop = 0 if align == 0 else align + 1
            trail_drop = 0 if (align + len(raw)) % 3 == 0 else 1
            end_idx = len(unpadded) - trail_drop
            core = unpadded[lead_drop:end_idx]
            if len(core) >= MIN_BASE64_VARIANT_LEN:
                variants.add(core)
    return variants


def _percent_variants(form: str) -> set[str]:
    """Generate percent-encoded variants when ``form`` changes under ``urllib.parse.quote``."""
    variants: set[str] = set()
    for safe in ("/", ""):
        encoded = quote(form, safe=safe)
        if encoded != form:
            variants.add(encoded)
            lowered = _PCT_ESCAPE_RE.sub(lambda match: match.group(0).lower(), encoded)
            variants.add(lowered)
    return variants


def _collect_term_variants(term: str) -> tuple[set[str], set[str], set[str]]:
    """Compute base64/base64url, hex, and percent-encoded variants for one deny term."""
    b64_vars: set[str] = set()
    hex_vars: set[str] = set()
    pct_vars: set[str] = set()
    for form in dict.fromkeys((term, term.lower(), term.upper())):
        raw = form.encode("utf-8")
        if len(raw) < MIN_POLICY_TERM_BYTES:
            continue
        b64_vars.update(_b64_alignment_variants(raw))
        hex_lower = raw.hex()
        hex_vars.add(hex_lower)
        hex_vars.add(hex_lower.upper())
        pct_vars.update(_percent_variants(form))
    return b64_vars, hex_vars, pct_vars


def _compile_alternations(by_kind: dict[str, set[str]]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Compile case-sensitive literal alternation patterns grouped by policy category."""
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for kind in sorted(by_kind):
        ordered = sorted(by_kind[kind], key=lambda item: (-len(item), item))
        if ordered:
            compiled.append((kind, re.compile("|".join(map(re.escape, ordered)))))
    return tuple(compiled)


def _collect_encoded_variants(
    pairs: Sequence[tuple[str, str]],
    remaining: int,
) -> tuple[
    tuple[tuple[str, re.Pattern[str]], ...],
    tuple[tuple[str, re.Pattern[str]], ...],
    tuple[tuple[str, re.Pattern[str]], ...],
    int,
]:
    """Compile encoded-form patterns for up to ``remaining`` eligible term entries."""
    b64_by_kind: dict[str, set[str]] = {}
    hex_by_kind: dict[str, set[str]] = {}
    pct_by_kind: dict[str, set[str]] = {}
    seen: set[tuple[str, str]] = set()
    eligible = 0
    for kind, term in pairs:
        if (kind, term) in seen or len(term.encode("utf-8")) < MIN_POLICY_TERM_BYTES:
            continue
        if eligible >= remaining:
            break
        seen.add((kind, term))
        eligible += 1
        b64_vars, hex_vars, pct_vars = _collect_term_variants(term)
        if b64_vars:
            b64_by_kind.setdefault(kind, set()).update(b64_vars)
        if hex_vars:
            hex_by_kind.setdefault(kind, set()).update(hex_vars)
        if pct_vars:
            pct_by_kind.setdefault(kind, set()).update(pct_vars)
    return (
        _compile_alternations(b64_by_kind),
        _compile_alternations(hex_by_kind),
        _compile_alternations(pct_by_kind),
        remaining - eligible,
    )


def compile_encoded_policy(policy: Policy) -> EncodedPolicyMatcher:
    """Precompile encoded-form patterns for up to 512 eligible ``block_terms`` and ``deny_terms``."""
    block_b64, block_hex, block_pct, remaining = _collect_encoded_variants(
        policy.block_terms, MAX_POLICY_VARIANT_TERMS,
    )
    deny_b64, deny_hex, deny_pct, _ = _collect_encoded_variants(policy.deny_terms, remaining)
    return EncodedPolicyMatcher(
        base64_patterns=deny_b64,
        hex_patterns=deny_hex,
        percent_patterns=deny_pct,
        block_base64_patterns=block_b64,
        block_hex_patterns=block_hex,
        block_percent_patterns=block_pct,
    )


def _extend_clamped(
    text: str,
    start: int,
    end: int,
    char_re: re.Pattern[str],
    max_bytes: int,
    *,
    allow_b64_pad: bool = False,
) -> tuple[int, int]:
    """Extend a match to its enclosing alphabet run while clamping length to ``max_bytes``."""
    left = start
    while left > 0 and char_re.match(text, left - 1) is not None:
        left -= 1
    right = end
    length = len(text)
    while right < length and char_re.match(text, right) is not None:
        right += 1
    if allow_b64_pad:
        tail = text[right:right + 2]
        right += len(tail) - len(tail.lstrip("="))
    if right - left <= max_bytes:
        return left, right
    if end - start >= max_bytes:
        return start, start + max_bytes
    clamped_left = min(start, max(left, end - max_bytes))
    return clamped_left, min(right, clamped_left + max_bytes)


def _scan_policy_group(
    text: str,
    patterns: tuple[tuple[str, re.Pattern[str]], ...],
    skip_intervals: tuple[Interval, ...],
    skip_starts: tuple[int, ...],
    *,
    char_re: re.Pattern[str] | None,
    max_original_bytes: int,
    allow_b64_pad: bool = False,
    priority: int = PRIO_POLICY,
    action: SpanAction = "redact",
) -> list[Span]:
    """Emit encoded policy spans for one encoding family, extending runs only when ``char_re`` is set."""
    spans: list[Span] = []
    for kind, pattern in patterns:
        for match in pattern.finditer(text):
            if _is_covered(match.start(), match.end(), skip_intervals, skip_starts):
                continue
            if char_re is not None:
                start, end = _extend_clamped(
                    text, match.start(), match.end(), char_re, max_original_bytes, allow_b64_pad=allow_b64_pad,
                )
            else:
                start, end = match.start(), match.end()
            spans.append(Span(start, end, kind, priority, 1.0, encoded=True, action=action))
    return spans


def _scan_encoded_policy(
    text: str,
    matcher: EncodedPolicyMatcher,
    skip_intervals: tuple[Interval, ...],
    skip_starts: tuple[int, ...],
    max_original_bytes: int,
) -> list[Span]:
    """Emit policy spans for base64, hex, and percent-encoded ``block_terms`` and ``deny_terms``."""
    if matcher.is_empty:
        return []
    return [
        *_scan_policy_group(
            text, matcher.block_base64_patterns, skip_intervals, skip_starts,
            char_re=_B64_CHAR_RE, max_original_bytes=max_original_bytes, allow_b64_pad=True,
            priority=PRIO_BLOCK, action="block",
        ),
        *_scan_policy_group(
            text, matcher.block_hex_patterns, skip_intervals, skip_starts,
            char_re=_HEX_CHAR_RE, max_original_bytes=max_original_bytes,
            priority=PRIO_BLOCK, action="block",
        ),
        *_scan_policy_group(
            text, matcher.block_percent_patterns, skip_intervals, skip_starts,
            char_re=None, max_original_bytes=max_original_bytes,
            priority=PRIO_BLOCK, action="block",
        ),
        *_scan_policy_group(
            text, matcher.base64_patterns, skip_intervals, skip_starts,
            char_re=_B64_CHAR_RE, max_original_bytes=max_original_bytes, allow_b64_pad=True,
        ),
        *_scan_policy_group(
            text, matcher.hex_patterns, skip_intervals, skip_starts,
            char_re=_HEX_CHAR_RE, max_original_bytes=max_original_bytes,
        ),
        *_scan_policy_group(
            text, matcher.percent_patterns, skip_intervals, skip_starts,
            char_re=None, max_original_bytes=max_original_bytes,
        ),
    ]


def scan_encoded(
    text: str,
    existing_spans: Sequence[Span],
    rescan_fn: Callable[[str], list[Span]],
    *,
    budget: EncodedScanBudget | None = None,
    policy_matcher: EncodedPolicyMatcher | None = None,
    max_original_bytes: int = MAX_ENCODED_CANDIDATE_BYTES,
) -> list[Span]:
    """Scan encoded runs (Proposal A) and encoded policy terms (Proposal B) in one leaf string."""
    active_budget = budget if budget is not None else EncodedScanBudget(max_encoded_bytes=max_original_bytes)
    binary_uris = _binary_data_uri_intervals(text)
    covered_spans = [
        (span.start, span.end)
        for span in existing_spans
        if span.kind in ("SECRET", "LITERAL")
    ]
    decode_skip = _merge_intervals((*binary_uris, *covered_spans))
    decode_starts = tuple(start for start, _ in decode_skip)
    spans = _scan_base64_runs(text, decode_skip, decode_starts, active_budget, rescan_fn)
    spans.extend(_scan_hex_runs(text, decode_skip, decode_starts, active_budget, rescan_fn))
    if policy_matcher is not None and not policy_matcher.is_empty:
        literal_spans = [(span.start, span.end) for span in existing_spans if span.kind == "LITERAL"]
        policy_skip = _merge_intervals((*binary_uris, *literal_spans))
        policy_starts = tuple(start for start, _ in policy_skip)
        spans.extend(_scan_encoded_policy(text, policy_matcher, policy_skip, policy_starts, max_original_bytes))
    return spans


def detector_spec(*, extended: bool = False) -> dict[str, Any]:
    """Return a deterministic descriptor of built-in encoded-value patterns and bounds."""
    patterns = {
        "b64_candidate": B64_CANDIDATE_RE,
        "b64_line": B64_LINE_RE,
        "hex_candidate": HEX_CANDIDATE_RE,
        "hex_only": HEX_ONLY_RE,
        "data_uri_binary": DATA_URI_BINARY_RE,
    }
    # Keep the original RFC-008 specification byte-compatible with legacy reports.
    limits: dict[str, int] = {}
    if extended:
        patterns.update(b64_char=_B64_CHAR_RE, hex_char=_HEX_CHAR_RE,
                        data_uri_payload=_DATA_URI_PAYLOAD_RE, pct_escape=_PCT_ESCAPE_RE)
        limits.update(prefix_decode_b64_chars=PREFIX_DECODE_B64_CHARS,
                      prefix_decode_hex_chars=PREFIX_DECODE_HEX_CHARS,
                      max_slash_retries=MAX_SLASH_RETRIES, max_multiline_lines=MAX_MULTILINE_LINES)
    return {
        **limits,
        "min_base64_candidate_len": MIN_BASE64_CANDIDATE_LEN,
        "min_hex_candidate_len": MIN_HEX_CANDIDATE_LEN,
        "max_encoded_candidate_bytes": MAX_ENCODED_CANDIDATE_BYTES,
        "max_decoded_bytes_per_request": MAX_DECODED_BYTES_PER_REQUEST,
        "max_rescanned_runs_per_request": MAX_RESCANNED_RUNS_PER_REQUEST,
        "max_raw_candidates_per_request": MAX_RAW_CANDIDATES_PER_REQUEST,
        "max_policy_variant_terms": MAX_POLICY_VARIANT_TERMS,
        "min_policy_term_bytes": MIN_POLICY_TERM_BYTES,
        "min_base64_variant_len": MIN_BASE64_VARIANT_LEN,
        "binary_media_prefixes": list(BINARY_MEDIA_PREFIXES),
        "patterns": {name: [pat.pattern, int(pat.flags)] for name, pat in sorted(patterns.items())},
    }

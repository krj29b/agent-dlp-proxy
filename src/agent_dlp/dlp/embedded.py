"""Bounded, span-preserving inspection of embedded and fenced JSON strings (stdlib only)."""

from bisect import bisect_right
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
import json
import re
from typing import Any, Literal

from agent_dlp.dlp.secrets import MAX_PEM_LEN, child_secret_key, is_secret_value, may_hold_secret
from agent_dlp.dlp.types import Span


MAX_EMBEDDED_JSON_DEPTH = 8
MAX_EMBEDDED_JSON_STRUCT_DEPTH = 64
MAX_EMBEDDED_JSON_BYTES = 4 * 1024 * 1024
MAX_EMBEDDED_JSON_NODES = 100_000
MAX_EMBEDDED_JSON_BLOCKS = 64

type EmbeddedPreservedField = Literal["key", "number"]
type EmbeddedValueCallback = Callable[[str, str, int], str]
type EmbeddedPreservedCallback = Callable[[str, str, EmbeddedPreservedField], None]
type EmbeddedRawScanner = Callable[[str], Sequence[Span]]
type EmbeddedSpanMasker = Callable[[str, Span], str]
type TextEdit = tuple[int, int, str]


@dataclass(frozen=True)
class _StringToken:
    """One unedited JSON string token eligible for raw-context span overlay."""

    start: int
    end: int
    inner_start: int
    inner_end: int
    raw_token: str

_JSON_TOKEN = re.compile(r'\s*(?:("(?:[^"\\]|\\.)*")|([{}[\]:,])|([^"\s{}\[\]:,]+))')
_OPEN_JSON_FENCE = re.compile(r"^[ \t]*(`{3,})[ \t]*json[ \t]*\r?\n$", re.IGNORECASE | re.ASCII)
_EMBEDDED_PGPASS_HINT = re.compile(r'"[^"\r\n]*:[^"\r\n]*:[^"\r\n]*:[^"\r\n]*:[^"\r\n]*"')
_ASSIGNMENT_MARK = re.compile(r"[=:,'<{]")
_JSON_LITERALS = frozenset({"true", "false", "null"})
_SECRET_KEY_FRAGMENTS = ("pass", "has", "key", "secret", "auth", "token", "pwd", "credential", "cookie", "identified", "curl")


@dataclass
class EmbeddedJsonBudget:
    """Mutable per-request limits for embedded and fenced JSON inspection."""

    max_depth: int = MAX_EMBEDDED_JSON_DEPTH
    max_struct_depth: int = MAX_EMBEDDED_JSON_STRUCT_DEPTH
    max_bytes: int = MAX_EMBEDDED_JSON_BYTES
    max_nodes: int = MAX_EMBEDDED_JSON_NODES
    max_blocks: int = MAX_EMBEDDED_JSON_BLOCKS
    bytes_used: int = 0
    nodes_used: int = 0
    blocks_used: int = 0
    skip_initial_blocks: int = 0
    skipped: int = 0


@dataclass
class _ContainerFrame:
    """Active JSON container state tracked by the iterative token walker."""

    kind: Literal["object", "array"]
    expecting_key: bool
    current_key: str = ""
    inherited_key: str = ""


@dataclass
class _WalkOptions:
    """Bundled callbacks and context shared across JSON token handlers."""

    depth: int
    transform_value: EmbeddedValueCallback | None
    check_preserved: EmbeddedPreservedCallback | None


# Claude Read prefixes each file line, so the surrounding text is no longer JSON.
_NUMBERED_KEY = re.compile(r'^[ \t]{0,16}[0-9]{1,6}[ ]{0,8}[\t\u2192][ \t]{0,64}"private_key"[ \t]{0,8}:[ \t]{0,8}"\Z', re.M)
_KEY_END = re.compile(r'"[ \t]{0,8},?[ \t]{0,8}\r?$', re.M)
_ESCAPED_PEM = re.compile(
    "-----BEGIN "
    r"PRIVATE KEY-----(?:\\r)?\\n(?:[a-zA-Z0-9+/=]+(?:\\r)?\\n)+"
    "-----END "
    r"PRIVATE KEY-----(?:(?:\\r)?\\n)?"
)


def numbered_key_field(text: str, start: int, end: int) -> bool:
    """Check only the bounded field delimiters around a value or its placeholder."""
    prefix = _NUMBERED_KEY.search(text, max(0, start - 144), start)
    return prefix is not None and _KEY_END.match(text, end) is not None


def logical_secret(text: str, span: Span) -> str:
    """Decode one JSON layer for a complete PEM, preserving literal escapes elsewhere."""
    value = text[span.start:span.end]
    if (len(value) <= MAX_PEM_LEN and _ESCAPED_PEM.fullmatch(value)
            and numbered_key_field(text, span.start, span.end)):
        return value.replace(r"\r", "\r").replace(r"\n", "\n")
    return value


def looks_like_json_container(text: str) -> bool:
    """Return True if the first and last non-whitespace characters delimit a JSON object or array."""
    length = len(text)
    left = 0
    while left < length and text[left].isspace():
        left += 1
    if left >= length:
        return False
    first = text[left]
    if first not in ("{", "["):
        return False
    right = length - 1
    while right > left and text[right].isspace():
        right -= 1
    last = text[right]
    return (first == "{" and last == "}") or (first == "[" and last == "]")


def _mentions_credential(text: str) -> bool:
    lowered = text.lower()
    return any(part in lowered for part in _SECRET_KEY_FRAGMENTS)


def _may_assign_credential(text: str) -> bool:
    return _ASSIGNMENT_MARK.search(text) is not None and _mentions_credential(text)


def _needs_embedded_walk(raw: str) -> bool:
    """Return True when a non-strict JSON string may contain escapes, fences, secret keys, or pgpass."""
    if "\\" in raw or "```" in raw or not raw.isascii():
        return True
    if _mentions_credential(raw):
        return True
    return _EMBEDDED_PGPASS_HINT.search(raw) is not None


def _reject_constant(token: str) -> None:
    """Reject non-standard JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"unsupported JSON constant: {token}")


def _parse_strict_json(raw: str) -> dict[str, Any] | list[Any] | None:
    """Parse strict JSON object or array without propagating decoder errors."""
    try:
        parsed = json.loads(raw, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return None
    if isinstance(parsed, (dict, list)):
        return parsed
    return None


def _push_children(stack: list[tuple[Any, int]], node: Any, next_depth: int) -> None:
    """Append dict values or list items onto the iterative traversal stack."""
    if isinstance(node, dict):
        stack.extend((child, next_depth) for child in node.values())
    elif isinstance(node, list):
        stack.extend((child, next_depth) for child in node)


def _count_nodes_within(root: Any, max_nodes: int, max_struct_depth: int) -> int | None:
    """Iteratively count JSON nodes, returning None when node or depth limits are exceeded."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    count = 0
    while stack:
        node, depth = stack.pop()
        count += 1
        if depth > max_struct_depth or count > max_nodes:
            return None
        _push_children(stack, node, depth + 1)
    return count


def _reserve_json_budget(raw: str, depth: int, budget: EmbeddedJsonBudget) -> bool:
    """Validate container shape, strict JSON syntax, and reserve byte/node budgets."""
    if not looks_like_json_container(raw):
        return False
    if depth >= budget.max_depth:
        budget.skipped += 1
        return False
    remaining_bytes = budget.max_bytes - budget.bytes_used
    if len(raw) > remaining_bytes:
        budget.skipped += 1
        return False
    raw_bytes = len(raw.encode("utf-8"))
    if raw_bytes > remaining_bytes:
        budget.skipped += 1
        return False
    parsed = _parse_strict_json(raw)
    if parsed is None:
        return False
    nodes = _count_nodes_within(parsed, budget.max_nodes - budget.nodes_used, budget.max_struct_depth)
    if nodes is None:
        budget.skipped += 1
        return False
    budget.bytes_used += raw_bytes
    budget.nodes_used += nodes
    return True


def _advance_object_punct(frame: _ContainerFrame, punct: str) -> None:
    """Update object key tracking for ``:`` and ``,`` punctuation tokens."""
    if frame.kind != "object":
        return
    if punct == ":":
        frame.expecting_key = False
    elif punct == ",":
        frame.expecting_key = True
        frame.current_key = ""


def _governing_key(stack: list[_ContainerFrame]) -> str:
    """Return the key that applies to the next value, preferring an enclosing credential key."""
    if not stack:
        return ""
    top = stack[-1]
    if top.kind == "array":
        return top.inherited_key
    return child_secret_key(top.inherited_key, top.current_key) or top.current_key


def _nested_secret_key(stack: list[_ContainerFrame]) -> str:
    """Return the credential key inherited by a container that starts at the current value."""
    key = _governing_key(stack)
    return key if may_hold_secret(key) else ""


def _advance_punct(stack: list[_ContainerFrame], punct: str) -> None:
    """Update the active container stack for one JSON punctuation token."""
    if punct == "{":
        stack.append(_ContainerFrame("object", expecting_key=True, inherited_key=_nested_secret_key(stack)))
    elif punct == "[":
        stack.append(_ContainerFrame("array", expecting_key=False, inherited_key=_nested_secret_key(stack)))
    elif punct in ("}", "]"):
        if stack:
            stack.pop()
    elif stack:
        _advance_object_punct(stack[-1], punct)


def _decode_json_string(token_raw: str) -> str:
    """Decode one validated JSON string literal, fast-pathing escape-free tokens."""
    if "\\" not in token_raw:
        return token_raw[1:-1]
    return str(json.loads(token_raw))


def _is_special_value(decoded: str, parent_key: str, token_raw: str) -> bool:
    """Return True when a JSON value string requires recursive or standalone leaf scanning."""
    if decoded != "" and is_secret_value(parent_key, decoded):
        return True
    # Text that may assign a credential needs its own scan, because the JSON quotes around it hide where it starts and ends.
    if _may_assign_credential(decoded) or "\\" in token_raw or looks_like_json_container(decoded) or "```" in decoded:
        return True
    if decoded.count(":") >= 4:
        return True
    return "password" in decoded and ("machine" in decoded or "default" in decoded)


def _handle_key_token(
    token_raw: str,
    start: int,
    end: int,
    top: _ContainerFrame,
    opts: _WalkOptions,
    edits: list[TextEdit],
    tokens: list[_StringToken],
) -> None:
    """Process one JSON object key token."""
    decoded = _decode_json_string(token_raw)
    top.current_key = decoded
    if opts.check_preserved is not None:
        opts.check_preserved(decoded, "", "key")
        return
    if "\\" in token_raw and opts.transform_value is not None:
        replaced = opts.transform_value(decoded, "", opts.depth + 1)
        if replaced != decoded:
            edits.append((start, end, json.dumps(replaced, ensure_ascii=False)))
        return
    tokens.append(_StringToken(start, end, start + 1, end - 1, token_raw))


def _handle_value_token(
    token_raw: str,
    start: int,
    end: int,
    parent_key: str,
    opts: _WalkOptions,
    edits: list[TextEdit],
    tokens: list[_StringToken],
) -> None:
    """Process one JSON string value token, keeping unedited tokens for raw-context scanning."""
    decoded = _decode_json_string(token_raw)
    if _is_special_value(decoded, parent_key, token_raw) and opts.transform_value is not None:
        replaced = opts.transform_value(decoded, parent_key, opts.depth + 1)
        if replaced != decoded:
            edits.append((start, end, json.dumps(replaced, ensure_ascii=False)))
            return
        if is_secret_value(parent_key, decoded):
            return
    tokens.append(_StringToken(start, end, start + 1, end - 1, token_raw))


def _handle_scalar_token(scalar: str, stack: list[_ContainerFrame], opts: _WalkOptions) -> None:
    """Invoke ``check_preserved`` for non-literal scalar tokens during strict pre-passes."""
    if opts.check_preserved is None or scalar in _JSON_LITERALS:
        return
    in_object = bool(stack) and stack[-1].kind == "object"
    opts.check_preserved(scalar, stack[-1].current_key if in_object else _governing_key(stack), "number")


def _walk_json_tokens(raw: str, opts: _WalkOptions) -> tuple[list[TextEdit], list[_StringToken]]:
    """Scan tokens of validated JSON ``raw``, collecting special-leaf edits and unedited string tokens."""
    stack: list[_ContainerFrame] = []
    edits: list[TextEdit] = []
    tokens: list[_StringToken] = []
    for match in _JSON_TOKEN.finditer(raw):
        kind = match.lastindex
        if kind == 1:
            start, end = match.start(1), match.end(1)
            token_raw = raw[start:end]
            top = stack[-1] if stack else None
            if top is not None and top.kind == "object" and top.expecting_key:
                _handle_key_token(token_raw, start, end, top, opts, edits, tokens)
            else:
                _handle_value_token(token_raw, start, end, _governing_key(stack), opts, edits, tokens)
        elif kind == 2:
            _advance_punct(stack, match.group(2))
        else:
            _handle_scalar_token(match.group(3), stack, opts)
    return edits, tokens


def _escape_unit_len(raw_token: str, pos: int, limit: int) -> int:
    """Return raw char length of one JSON escape or literal unit starting at ``pos``."""
    if raw_token[pos] != "\\" or pos + 1 >= limit:
        return 1
    if raw_token[pos + 1] != "u":
        return 2
    if pos + 12 <= limit and raw_token[pos + 6 : pos + 8] == "\\u":
        high = int(raw_token[pos + 2 : pos + 6], 16)
        low = int(raw_token[pos + 8 : pos + 12], 16)
        if 0xD800 <= high <= 0xDBFF and 0xDC00 <= low <= 0xDFFF:
            return 12
    return 6


def _raw_to_decoded_bounds(raw_token: str, rel_start: int, rel_end: int) -> tuple[int, int]:
    """Map raw offsets inside a JSON string literal to character offsets in its decoded value."""
    pos, dec_pos, limit = 1, 0, len(raw_token) - 1
    d_start: int | None = None
    d_end = 0
    while pos < limit:
        step = _escape_unit_len(raw_token, pos, limit)
        next_pos, next_dec = pos + step, dec_pos + 1
        if d_start is None and next_pos > rel_start:
            d_start = dec_pos
        if next_pos >= rel_end:
            d_end = next_dec if rel_end > pos else dec_pos
            break
        pos, dec_pos = next_pos, next_dec
    if d_start is None:
        return dec_pos, dec_pos
    return d_start, max(d_start, d_end)


def _apply_escaped_token_overlays(
    tok: _StringToken,
    overlays: list[tuple[int, int, Span]],
    edits: list[TextEdit],
    mask_span: EmbeddedSpanMasker,
) -> None:
    """Mask non-overlapping decoded sub-spans inside an escaped JSON string token."""
    decoded = _decode_json_string(tok.raw_token)
    sub_edits: list[TextEdit] = []
    cursor = 0
    for d_start, d_end, span in sorted(overlays, key=lambda item: (item[0], -item[1])):
        d_start = max(d_start, cursor)
        while d_end > d_start and decoded[d_end - 1] in "\r\n":
            d_end -= 1
        if d_start >= d_end or not decoded[d_start:d_end].strip():
            continue
        sub_span = replace(span, start=d_start, end=d_end)
        sub_edits.append((d_start, d_end, mask_span(decoded, sub_span)))
        cursor = d_end
    if sub_edits:
        rebuilt = _splice_replacements(decoded, sub_edits)
        edits.append((tok.start, tok.end, json.dumps(rebuilt, ensure_ascii=False)))


def _record_raw_overlap(
    raw: str,
    idx: int,
    tok: _StringToken,
    span: Span,
    edits: list[TextEdit],
    escaped_overlays: dict[int, list[tuple[int, int, Span]]],
    mask_span: EmbeddedSpanMasker,
) -> None:
    """Record one raw-span overlap against an unescaped or cross-token escaped JSON string."""
    ov_start = max(tok.inner_start, span.start)
    ov_end = min(tok.inner_end, span.end)
    if ov_start >= ov_end:
        return
    if "\\" not in tok.raw_token:
        if raw[ov_start:ov_end].strip():
            edits.append((ov_start, ov_end, mask_span(raw, replace(span, start=ov_start, end=ov_end))))
    elif span.start < tok.start or span.end > tok.end:
        # Single-token escaped strings were already decoded and scanned by transform_value;
        # only raw spans crossing token boundaries (e.g. multi-line PEM arrays) apply here.
        d_start, d_end = _raw_to_decoded_bounds(
            tok.raw_token, ov_start - tok.start, ov_end - tok.start,
        )
        escaped_overlays.setdefault(idx, []).append((d_start, d_end, span))


def _merge_raw_spans(
    raw: str,
    tokens: list[_StringToken],
    edits: list[TextEdit],
    scan_raw: EmbeddedRawScanner,
    mask_span: EmbeddedSpanMasker,
) -> None:
    """Scan original ``raw`` once for label/multi-line detections across all overlapped JSON strings."""
    inner_starts = [tok.inner_start for tok in tokens]
    escaped_overlays: dict[int, list[tuple[int, int, Span]]] = {}
    for span in scan_raw(raw):
        idx = max(0, bisect_right(inner_starts, span.start) - 1)
        while idx < len(tokens) and tokens[idx].inner_start < span.end:
            _record_raw_overlap(raw, idx, tokens[idx], span, edits, escaped_overlays, mask_span)
            idx += 1
    for idx, overlays in escaped_overlays.items():
        _apply_escaped_token_overlays(tokens[idx], overlays, edits, mask_span)


def _splice_replacements(raw: str, replacements: list[TextEdit]) -> str:
    """Apply non-overlapping sorted replacement spans to ``raw``."""
    parts: list[str] = []
    cursor = 0
    for start, end, replacement in sorted(replacements, key=lambda item: item[0]):
        parts.append(raw[cursor:start])
        parts.append(replacement)
        cursor = end
    parts.append(raw[cursor:])
    return "".join(parts)


def transform_embedded_json(
    raw: str,
    *,
    depth: int,
    budget: EmbeddedJsonBudget,
    transform_value: EmbeddedValueCallback | None = None,
    check_preserved: EmbeddedPreservedCallback | None = None,
    scan_raw: EmbeddedRawScanner | None = None,
    mask_span: EmbeddedSpanMasker | None = None,
) -> str | None:
    """Walk and selectively splice a strict JSON object/array string, preserving unchanged bytes."""
    if check_preserved is None and not _needs_embedded_walk(raw):
        return None
    if not _reserve_json_budget(raw, depth, budget):
        return None
    opts = _WalkOptions(depth, transform_value, check_preserved)
    edits, plain_ranges = _walk_json_tokens(raw, opts)
    if check_preserved is None and scan_raw is not None and mask_span is not None and plain_ranges:
        _merge_raw_spans(raw, plain_ranges, edits, scan_raw, mask_span)
    return _splice_replacements(raw, edits) if edits else raw


def _is_closing_fence(line: str, min_ticks: int) -> bool:
    """Return True when ``line`` closes a fenced block opened with ``min_ticks`` backticks."""
    stripped = line.lstrip(" \t")
    ticks = 0
    length = len(stripped)
    while ticks < length and stripped[ticks] == "`":
        ticks += 1
    if ticks < min_ticks:
        return False
    tail = stripped[ticks:].rstrip("\r\n")
    return not tail.strip(" \t")


def find_json_fences(text: str, max_blocks: int | None = None) -> list[tuple[int, int]]:
    """Locate ``(body_start, body_end)`` spans for fenced JSON blocks (up to ``max_blocks`` if given)."""
    if "```" not in text or (max_blocks is not None and max_blocks <= 0):
        return []
    fences: list[tuple[int, int]] = []
    offset = 0
    open_ticks = 0
    body_start = 0
    for line in text.splitlines(keepends=True):
        line_end = offset + len(line)
        if open_ticks == 0:
            match = _OPEN_JSON_FENCE.match(line)
            if match is not None:
                open_ticks = len(match.group(1))
                body_start = line_end
        elif _is_closing_fence(line, open_ticks):
            fences.append((body_start, offset))
            open_ticks = 0
            if max_blocks is not None and len(fences) >= max_blocks:
                break
        offset = line_end
    return fences


def _apply_fallback(slice_text: str, fallback_text: Callable[[str], str] | None) -> str:
    """Apply optional fallback text transformation to non-JSON slices or skipped fence bodies."""
    return fallback_text(slice_text) if fallback_text is not None else slice_text


def _transform_one_fence(
    body: str,
    *,
    depth: int,
    budget: EmbeddedJsonBudget,
    transform_value: EmbeddedValueCallback | None,
    check_preserved: EmbeddedPreservedCallback | None,
    scan_raw: EmbeddedRawScanner | None,
    mask_span: EmbeddedSpanMasker | None,
    fallback_text: Callable[[str], str] | None,
) -> str:
    """Transform one fenced JSON body, falling back to plain-text scanning when unparsed."""
    new_body = transform_embedded_json(
        body,
        depth=depth + 1,
        budget=budget,
        transform_value=transform_value,
        check_preserved=check_preserved,
        scan_raw=scan_raw,
        mask_span=mask_span,
    )
    return new_body if new_body is not None else _apply_fallback(body, fallback_text)


def _select_fences_for_budget(
    all_fences: list[tuple[int, int]], budget: EmbeddedJsonBudget,
) -> list[tuple[int, int]]:
    """Select the newest fenced JSON blocks within ``budget``, skipping oldest excess blocks."""
    fences = all_fences
    if budget.skip_initial_blocks > 0:
        drop = min(len(fences), budget.skip_initial_blocks)
        budget.skip_initial_blocks -= drop
        fences = fences[drop:]
        if not fences:
            return []
    remaining = budget.max_blocks - budget.blocks_used
    if remaining <= 0:
        budget.skipped += len(fences)
        return []
    if len(fences) > remaining:
        budget.skipped += len(fences) - remaining
        fences = fences[-remaining:]
    budget.blocks_used += len(fences)
    return fences


def transform_fenced_json(
    text: str,
    *,
    depth: int,
    budget: EmbeddedJsonBudget,
    transform_value: EmbeddedValueCallback | None = None,
    check_preserved: EmbeddedPreservedCallback | None = None,
    scan_raw: EmbeddedRawScanner | None = None,
    mask_span: EmbeddedSpanMasker | None = None,
    fallback_text: Callable[[str], str] | None = None,
) -> str | None:
    """Transform fenced ``json`` code blocks inside ``text``, preserving unchanged text verbatim."""
    if "```" not in text:
        return None
    all_fences = find_json_fences(text)
    if not all_fences:
        return None
    if depth >= budget.max_depth:
        budget.skipped += len(all_fences)
        return None
    fences = _select_fences_for_budget(all_fences, budget)
    if not fences:
        return None
    parts: list[str] = []
    cursor = 0
    changed = False
    for start, end in fences:
        prefix, body = text[cursor:start], text[start:end]
        new_prefix = _apply_fallback(prefix, fallback_text)
        new_body = _transform_one_fence(
            body,
            depth=depth,
            budget=budget,
            transform_value=transform_value,
            check_preserved=check_preserved,
            scan_raw=scan_raw,
            mask_span=mask_span,
            fallback_text=fallback_text,
        )
        changed = changed or new_prefix != prefix or new_body != body
        parts.extend((new_prefix, new_body))
        cursor = end
    suffix = text[cursor:]
    new_suffix = _apply_fallback(suffix, fallback_text)
    changed = changed or new_suffix != suffix
    parts.append(new_suffix)
    return "".join(parts) if changed else text


def _default_encode_token(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def restore_embedded_json(
    raw: str,
    *,
    depth: int,
    budget: EmbeddedJsonBudget,
    restore_value: Callable[[str, int], str],
    encode_token: Callable[[str], str] | None = None,
) -> str | None:
    """Restore placeholders inside serialized JSON strings while preserving untouched bytes."""
    if "[REDACTED_" not in raw or not _reserve_json_budget(raw, depth, budget):
        return None
    encoder = encode_token if encode_token is not None else _default_encode_token
    edits: list[TextEdit] = []
    for match in _JSON_TOKEN.finditer(raw):
        if match.lastindex != 1:
            continue
        start, end = match.start(1), match.end(1)
        token_raw = raw[start:end]
        if "[REDACTED_" not in token_raw:
            continue
        decoded = _decode_json_string(token_raw)
        restored = restore_value(decoded, depth + 1)
        if restored != decoded:
            edits.append((start, end, encoder(restored)))
    return _splice_replacements(raw, edits) if edits else raw


def _restore_one_fence(
    body: str,
    *,
    depth: int,
    budget: EmbeddedJsonBudget,
    restore_value: Callable[[str, int], str],
    fallback_text: Callable[[str], str],
    encode_token: Callable[[str], str] | None,
) -> str:
    """Restore one fenced JSON body, falling back to plain-text restoration when unparsed."""
    restored_body = restore_embedded_json(
        body, depth=depth + 1, budget=budget, restore_value=restore_value, encode_token=encode_token,
    )
    return restored_body if restored_body is not None else fallback_text(body)


def _select_restore_fences(text: str, depth: int, budget: EmbeddedJsonBudget) -> list[tuple[int, int]]:
    """Select newest fenced JSON blocks within remaining budget when restoration is possible."""
    if depth >= budget.max_depth or "```" not in text or "[REDACTED_" not in text:
        return []
    remaining = budget.max_blocks - budget.blocks_used
    if remaining <= 0:
        return []
    fences = find_json_fences(text)[-remaining:]
    budget.blocks_used += len(fences)
    return fences


def restore_fenced_json(
    text: str,
    *,
    depth: int,
    budget: EmbeddedJsonBudget,
    restore_value: Callable[[str, int], str],
    fallback_text: Callable[[str], str],
    encode_token: Callable[[str], str] | None = None,
) -> str | None:
    """Restore placeholders inside fenced ``json`` blocks and surrounding prose verbatim."""
    fences = _select_restore_fences(text, depth, budget)
    if not fences:
        return None
    parts: list[str] = []
    cursor = 0
    changed = False
    for start, end in fences:
        prefix, body = text[cursor:start], text[start:end]
        new_prefix = fallback_text(prefix)
        new_body = _restore_one_fence(
            body, depth=depth, budget=budget, restore_value=restore_value,
            fallback_text=fallback_text, encode_token=encode_token,
        )
        changed = changed or new_prefix != prefix or new_body != body
        parts.extend((new_prefix, new_body))
        cursor = end
    suffix = text[cursor:]
    new_suffix = fallback_text(suffix)
    changed = changed or new_suffix != suffix
    parts.append(new_suffix)
    return "".join(parts) if changed else text

"""JSON restoration and cross-event SSE delta placeholder restoration."""

import asyncio
from bisect import bisect_right
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from enum import StrEnum
import json
import logging
import re
from threading import BoundedSemaphore
from time import monotonic
from typing import Any

from agent_dlp.dlp.embedded import (
    EmbeddedJsonBudget,
    looks_like_json_container,
    restore_embedded_json,
    restore_fenced_json,
)
from agent_dlp.dlp.types import TOKEN
from agent_dlp.dlp.usage import UsageSnapshot, UsageTracker


LOG = logging.getLogger("ai-dlp")
MAX_BODY = 8 * 1024 * 1024
MAX_PENDING_CHANNELS = 64
MAX_PENDING_BYTES = 64 * 1024
_MASK_PREFIX = "[REDACTED_"
_MASK_PREFIX_BYTES = b"[REDACTED_"
_MASK_PREFIXES = frozenset(_MASK_PREFIX[:i] for i in range(1, len(_MASK_PREFIX) + 1))
_PARTIAL_MASK_TAIL = re.compile(rb'\[(?:R(?:E(?:D(?:A(?:C(?:T(?:E(?:D)?)?)?)?)?)?)?)?"')

ChannelKey = tuple[str, ...]

ANTHROPIC_DELTA_FIELDS = {
    "text_delta": ("text", False),
    "input_json_delta": ("partial_json", True),
}
OPENAI_RESP_DELTA_TYPES = {
    "response.output_text.delta": False,
    "response.refusal.delta": False,
    "response.function_call_arguments.delta": True,
    "response.reasoning_summary_text.delta": False,
    "response.reasoning_text.delta": False,
    "response.custom_tool_call_input.delta": False,
    "response.mcp_call_arguments.delta": True,
    "response.code_interpreter_call_code.delta": False,
}
OPENAI_RESP_DELTA_DONE_MAP = {f"{name.removesuffix('.delta')}.done": name for name in OPENAI_RESP_DELTA_TYPES}
# The provider signs thinking text, so the client must send back exactly what it received.
_SIGNED_THINKING_TYPES = frozenset({"thinking", "thinking_delta"})
OPENAI_RESP_PART_DONE_TYPES = frozenset({
    "response.content_part.done",
    "response.reasoning_summary_part.done",
})
OPENAI_RESP_STREAM_FLUSH_TYPES = frozenset({
    "response.completed",
    "response.incomplete",
    "response.failed",
})
_OPENAI_RESP_META_KEYS = ("type", "item_id", "output_index", "content_index", "summary_index")


def _scalar_value(value: object, default: str | int) -> str | int:
    if isinstance(value, str | int) and not isinstance(value, bool):
        return value
    return default


@dataclass(frozen=True)
class FlushTemplate:
    """Protocol-specific envelope used to emit buffered placeholder fragments on flush."""

    protocol: str
    fields: tuple[tuple[str, str | int | bool], ...]

    def build_payload(self, flushed: str) -> dict[str, Any]:
        """Wrap ``flushed`` text in the synthetic SSE JSON payload for this protocol."""
        meta = dict(self.fields)
        if self.protocol == "anthropic":
            return {
                "type": "content_block_delta",
                "index": meta["index"],
                "delta": {"type": meta["delta_type"], str(meta["field"]): flushed},
            }
        if self.protocol == "openai_resp":
            return {**meta, "delta": flushed}
        if self.protocol == "openai_chat":
            return _chat_chunk_envelope(meta, meta["choice_idx"], {str(meta["field"]): flushed})
        if self.protocol == "openai_chat_tool":
            return _chat_chunk_envelope(
                meta,
                meta["choice_idx"],
                {"tool_calls": [{"index": meta["tool_index"], "function": {"arguments": flushed}}]},
            )
        if self.protocol == "openai_chat_function":
            return _chat_chunk_envelope(meta, meta["choice_idx"], {"function_call": {"arguments": flushed}})
        body: dict[str, Any] = {
            "candidates": [{"index": meta["choice_idx"], "content": {"role": "model", "parts": [{"text": flushed}]}}],
        }
        return {"response": body} if meta["wrapped"] else body


@dataclass(frozen=True)
class DeltaSlot:
    """Mutable string target inside a parsed SSE event carrying incremental delta text."""

    channel: ChannelKey
    text: str
    target: dict[str, Any]
    field: str
    flush_template: FlushTemplate
    json_escaped: bool
    flush_after: bool = False

    def set_text(self, value: str) -> None:
        """Write the transformed delta text back into the parsed JSON payload dict."""
        self.target[self.field] = value


@dataclass
class PendingBuffer:
    """Held trailing prefix of a potential placeholder awaiting subsequent SSE chunks."""

    held: str
    flush_template: FlushTemplate
    event_header: bytes
    json_escaped: bool
    size_bytes: int


def _pending_entry_bytes(
    channel: ChannelKey,
    held: str,
    template: FlushTemplate,
    event_header: bytes,
) -> int:
    total = len(held.encode("utf-8")) + len(event_header) + len(template.protocol.encode("utf-8"))
    total += sum(len(part.encode("utf-8")) for part in channel)
    total += sum(len(k.encode("utf-8")) + len(str(v).encode("utf-8")) for k, v in template.fields)
    return total


class OutputLimit(ValueError):
    """Restoration exceeded the available output capacity."""


MAX_RESTORED_BYTES = MAX_BODY
MAX_ACTIVE_RESTORATIONS = 4
MAX_WAITING_RESTORATIONS = 64
RESTORATION_WAIT_SECONDS = 30.0
_RESTORATION_POLL_SECONDS = 0.01
_RESTORE_SLOTS = BoundedSemaphore(MAX_ACTIVE_RESTORATIONS)
_RESTORE_QUEUE = BoundedSemaphore(MAX_WAITING_RESTORATIONS)


@dataclass
class OutputBudget:
    """Per-operation byte budget guarding against placeholder expansion bombs."""

    limit: int
    replacements: int = 0

    def charge(self, original: str, nested: bool) -> None:
        """Charge the escaped UTF-8 length of ``original`` or raise OutputLimit."""
        if len(original) > self.limit - self.replacements:
            raise OutputLimit("restored text exceeds output limit")
        for offset in range(0, len(original), 4096):
            escaped = json.dumps(original[offset:offset + 4096], ensure_ascii=False)[1:-1]
            if nested:
                escaped = json.dumps(escaped, ensure_ascii=False)[1:-1]
            self.replacements += len(escaped.encode())
            if self.replacements > self.limit:
                raise OutputLimit("restored text exceeds output limit")


_ACTIVE: ContextVar[OutputBudget | None] = ContextVar("restore_budget", default=None)


async def acquire_restoration_slot() -> Callable[[], None]:
    """Wait in a bounded queue for a buffered-response slot and return its release function."""
    if _RESTORE_SLOTS.acquire(blocking=False):
        return _RESTORE_SLOTS.release
    if not _RESTORE_QUEUE.acquire(blocking=False):
        raise OutputLimit("restoration queue is full")
    try:
        deadline = monotonic() + RESTORATION_WAIT_SECONDS
        while not _RESTORE_SLOTS.acquire(blocking=False):
            if monotonic() >= deadline:
                raise OutputLimit("restoration capacity exhausted")
            await asyncio.sleep(_RESTORATION_POLL_SECONDS)
    finally:
        _RESTORE_QUEUE.release()
    return _RESTORE_SLOTS.release


@contextmanager
def output_budget(limit: int) -> Iterator[None]:
    """Activate an OutputBudget of ``limit`` bytes for the enclosed restoration call."""
    token = _ACTIVE.set(OutputBudget(limit))
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def _json_parts(value: Any) -> Iterator[bytes]:
    if isinstance(value, str):
        yield b'"'
        for offset in range(0, len(value), 4096):
            yield json.dumps(value[offset:offset + 4096], ensure_ascii=False)[1:-1].encode()
        yield b'"'
    elif isinstance(value, (list, dict)):
        yield b"{" if isinstance(value, dict) else b"["
        for index, item in enumerate(value):
            if index:
                yield b","
            if isinstance(value, dict):
                yield from _json_parts(item)
                yield b":"
                item = value[item]
            yield from _json_parts(item)
        yield b"}" if isinstance(value, dict) else b"]"
    else:
        yield json.dumps(value, allow_nan=False).encode()


def dump(payload: Any) -> bytes:
    """Serialize ``payload`` to compact UTF-8 JSON, enforcing any active OutputBudget."""
    if budget := _ACTIVE.get():
        result = bytearray()
        for part in _json_parts(payload):
            if len(result) + len(part) > budget.limit:
                raise OutputLimit("restored JSON exceeds output limit")
            result.extend(part)
        return bytes(result)
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


@dataclass
class ReplacementCount:
    """Mutable counter tracking restored placeholders and expected evicted-token misses."""

    total: int = 0
    expected_missing: frozenset[str] = frozenset()
    missing: int = 0


def restore(
    text: str, mapping: dict[str, str], *, json_escaped: bool = False, count: ReplacementCount | None = None,
) -> str:
    """Replace placeholder tokens in ``text`` using ``mapping``, respecting active budgets."""
    if _MASK_PREFIX not in text:
        return text
    if not json_escaped and count is None and _ACTIVE.get() is None:
        return TOKEN.sub(lambda match: mapping.get(match[0], match[0]), text)

    def replace(match: re.Match[str]) -> str:
        original = mapping.get(match[0])
        if original is None:
            if count is not None and match[0] in count.expected_missing:
                count.missing += 1
            return match[0]
        if budget := _ACTIVE.get():
            budget.charge(original, json_escaped)
        if count is not None:
            count.total += 1
        return dump(original)[1:-1].decode() if json_escaped else original

    return TOKEN.sub(replace, text)


def _walk_dict(
    value: dict[str, Any],
    transform: Callable[[str, str], str],
    skip_fields: frozenset[tuple[int, str]],
) -> dict[str, Any]:
    obj_id = id(value)
    signed = value.get("type") in _SIGNED_THINKING_TYPES if isinstance(value.get("type"), str) else False
    out: dict[str, Any] = {}
    for key, item in value.items():
        if isinstance(item, str):
            keep = (obj_id, key) in skip_fields or (signed and key == "thinking")
            out[key] = item if keep else transform(item, key)
        else:
            out[key] = _walk_all(item, transform, skip_fields)
    return out


def _walk_all(
    value: Any,
    transform: Callable[[str, str], str],
    skip_fields: frozenset[tuple[int, str]] = frozenset(),
) -> Any:
    if isinstance(value, str):
        return transform(value, "")
    if isinstance(value, list):
        return [_walk_all(item, transform, skip_fields) for item in value]
    if isinstance(value, dict):
        return _walk_dict(value, transform, skip_fields)
    return value


def _encode_json_token(value: str) -> str:
    """Serialize one restored JSON string token while honoring any active OutputBudget."""
    encoded = json.dumps(value, ensure_ascii=False)
    if (budget := _ACTIVE.get()) is not None and len(encoded.encode("utf-8")) > budget.limit:
        raise OutputLimit("restored JSON token exceeds output limit")
    return encoded


def restore_json(
    payload: Any,
    mapping: dict[str, str],
    *,
    skip_fields: frozenset[tuple[int, str]] = frozenset(),
    count: ReplacementCount | None = None,
) -> Any:
    """Recursively restore placeholders across JSON strings, including embedded/fenced JSON."""
    if not mapping and not (count and count.expected_missing):
        return payload
    budget = EmbeddedJsonBudget()

    def restore_plain(part: str) -> str:
        return restore(part, mapping, count=count)

    def restore_string(text: str, depth: int = 0) -> str:
        if _MASK_PREFIX not in text or TOKEN.search(text) is None:
            return text
        if depth < budget.max_depth:
            if looks_like_json_container(text):
                embedded = restore_embedded_json(
                    text, depth=depth, budget=budget,
                    restore_value=restore_string, encode_token=_encode_json_token,
                )
                if embedded is not None:
                    return embedded
            if "```" in text:
                fenced = restore_fenced_json(
                    text, depth=depth, budget=budget,
                    restore_value=restore_string, fallback_text=restore_plain, encode_token=_encode_json_token,
                )
                if fenced is not None:
                    return fenced
        return restore_plain(text)

    return _walk_all(payload, lambda text, _key: restore_string(text), skip_fields)


def _restore_non_slot_payload(
    payload: dict[str, Any],
    slots: list[DeltaSlot],
    mapping: dict[str, str],
    raw: bytes,
    count: ReplacementCount,
) -> Any:
    if _MASK_PREFIX_BYTES not in raw and b"\\u" not in raw:
        return payload
    skip_fields = frozenset((id(slot.target), slot.field) for slot in slots)
    return restore_json(payload, mapping, skip_fields=skip_fields, count=count)


def _has_sorted_prefix(sorted_keys: Sequence[str], tail: str) -> bool:
    pos = bisect_right(sorted_keys, tail)
    return pos < len(sorted_keys) and sorted_keys[pos].startswith(tail)


def _is_key_prefix(
    tail: str,
    mapping: dict[str, str],
    sorted_keys: Sequence[str] | None,
) -> bool:
    if len(tail) <= len(_MASK_PREFIX):
        if tail not in _MASK_PREFIXES:
            return False
    elif not tail.startswith(_MASK_PREFIX):
        return False
    if sorted_keys is not None:
        return _has_sorted_prefix(sorted_keys, tail)
    return any(len(tail) < len(key) and key.startswith(tail) for key in mapping)


def split_safe_and_hold(
    text: str,
    mapping: dict[str, str],
    max_key_len: int,
    *,
    json_escaped: bool = False,
    sorted_keys: Sequence[str] | None = None,
    count: ReplacementCount | None = None,
) -> tuple[str, str]:
    """Split text into a safe restored prefix and any trailing proper prefix of a mapping key."""
    if not text or not (mapping or (count and count.expected_missing)):
        return text, ""
    scan_start = max(0, len(text) - max_key_len)
    hold_at = -1
    idx = text.find("[", scan_start)
    while idx != -1:
        if _is_key_prefix(text[idx:], mapping, sorted_keys):
            hold_at = idx
            break
        idx = text.find("[", idx + 1)
    if hold_at == -1:
        return restore(text, mapping, json_escaped=json_escaped, count=count), ""
    return restore(text[:hold_at], mapping, json_escaped=json_escaped, count=count), text[hold_at:]


def _extract_anthropic(payload: dict[str, Any]) -> list[DeltaSlot]:
    if payload.get("type") != "content_block_delta":
        return []
    delta = payload.get("delta")
    if not isinstance(delta, dict):
        return []
    delta_type = delta.get("type")
    if not isinstance(delta_type, str):
        return []
    spec = ANTHROPIC_DELTA_FIELDS.get(delta_type)
    if spec is None:
        return []
    field, json_escaped = spec
    value = delta.get(field)
    if not isinstance(value, str):
        return []
    index = _scalar_value(payload.get("index", 0), 0)
    channel = ("anthropic", str(index), str(delta_type))
    template = FlushTemplate("anthropic", (("index", index), ("delta_type", delta_type), ("field", field)))
    return [DeltaSlot(channel, value, delta, field, template, json_escaped)]


def _extract_openai_responses(payload: dict[str, Any]) -> list[DeltaSlot]:
    event_type = payload.get("type")
    if not isinstance(event_type, str) or event_type not in OPENAI_RESP_DELTA_TYPES:
        return []
    value = payload.get("delta")
    if not isinstance(value, str):
        return []
    item_id = payload.get("item_id", "")
    output_idx = payload.get("output_index", 0)
    part_idx = payload.get("content_index", payload.get("summary_index", 0))
    channel = ("openai_resp", str(item_id), str(output_idx), str(part_idx), event_type)
    fields = tuple(
        (key, _scalar_value(payload[key], str(payload[key])))
        for key in _OPENAI_RESP_META_KEYS
        if key in payload
    )
    template = FlushTemplate("openai_resp", fields)
    return [DeltaSlot(channel, value, payload, "delta", template, OPENAI_RESP_DELTA_TYPES[event_type])]


def _chat_chunk_envelope(payload: dict[str, Any], choice_idx: Any, delta_body: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": payload.get("id", ""),
        "object": payload.get("object", "chat.completion.chunk"),
        "choices": [{"index": choice_idx, "delta": delta_body, "finish_reason": None}],
    }


def _extract_chat_tool_slots(payload: dict[str, Any], choice_idx: Any, tool_calls: list[Any], finish: bool) -> list[DeltaSlot]:
    slots: list[DeltaSlot] = []
    msg_id = str(payload.get("id", ""))
    obj_type = str(payload.get("object", "chat.completion.chunk"))
    c_idx = _scalar_value(choice_idx, 0)
    for pos, item in enumerate(tool_calls):
        if not isinstance(item, dict):
            continue
        fn = item.get("function")
        if not isinstance(fn, dict) or not isinstance(fn.get("arguments"), str):
            continue
        tc_idx = _scalar_value(item.get("index", pos), pos)
        channel = ("openai_chat", str(choice_idx), "tool", str(tc_idx))
        template = FlushTemplate(
            "openai_chat_tool",
            (("id", msg_id), ("object", obj_type), ("choice_idx", c_idx), ("tool_index", tc_idx)),
        )
        slots.append(DeltaSlot(channel, fn["arguments"], fn, "arguments", template, True, finish))
    return slots


def _extract_chat_function_slot(
    payload: dict[str, Any], c_idx: str | int, delta: dict[str, Any], finish: bool,
) -> DeltaSlot | None:
    fn_call = delta.get("function_call")
    if not isinstance(fn_call, dict):
        return None
    arguments = fn_call.get("arguments")
    if not isinstance(arguments, str):
        return None
    msg_id = str(payload.get("id", ""))
    obj_type = str(payload.get("object", "chat.completion.chunk"))
    channel = ("openai_chat", str(c_idx), "function_call")
    template = FlushTemplate(
        "openai_chat_function",
        (("id", msg_id), ("object", obj_type), ("choice_idx", c_idx)),
    )
    return DeltaSlot(channel, arguments, fn_call, "arguments", template, True, finish)


def _extract_chat_choice_slots(
    payload: dict[str, Any], pos: int, choice: dict[str, Any],
) -> list[DeltaSlot]:
    delta = choice.get("delta")
    if not isinstance(delta, dict):
        return []
    slots: list[DeltaSlot] = []
    msg_id = str(payload.get("id", ""))
    obj_type = str(payload.get("object", "chat.completion.chunk"))
    c_idx = _scalar_value(choice.get("index", pos), pos)
    finish = choice.get("finish_reason") is not None
    for field in ("content", "refusal", "reasoning_content", "reasoning"):
        value = delta.get(field)
        if isinstance(value, str):
            channel = ("openai_chat", str(c_idx), field)
            template = FlushTemplate(
                "openai_chat",
                (("id", msg_id), ("object", obj_type), ("choice_idx", c_idx), ("field", field)),
            )
            slots.append(DeltaSlot(channel, value, delta, field, template, False, finish))
    tool_calls = delta.get("tool_calls")
    if isinstance(tool_calls, list):
        slots.extend(_extract_chat_tool_slots(payload, c_idx, tool_calls, finish))
    fn_slot = _extract_chat_function_slot(payload, c_idx, delta, finish)
    if fn_slot is not None:
        slots.append(fn_slot)
    return slots


def _extract_openai_chat(payload: dict[str, Any]) -> list[DeltaSlot]:
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return []
    slots: list[DeltaSlot] = []
    for pos, choice in enumerate(choices):
        if isinstance(choice, dict):
            slots.extend(_extract_chat_choice_slots(payload, pos, choice))
    return slots


def _gemini_candidates(payload: dict[str, Any]) -> tuple[list[Any] | None, bool]:
    if isinstance(payload.get("candidates"), list):
        return payload["candidates"], False
    nested = payload.get("response")
    if isinstance(nested, dict) and isinstance(nested.get("candidates"), list):
        return nested["candidates"], True
    return None, False


def _extract_gemini(payload: dict[str, Any]) -> list[DeltaSlot]:
    candidates, wrapped = _gemini_candidates(payload)
    if candidates is None:
        return []
    slots: list[DeltaSlot] = []
    for c_pos, cand in enumerate(candidates):
        if not isinstance(cand, dict):
            continue
        content = cand.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            continue
        c_idx = _scalar_value(cand.get("index", c_pos), c_pos)
        finish = bool(cand.get("finishReason"))
        for p_idx, part in enumerate(parts):
            if not isinstance(part, dict) or not isinstance(part.get("text"), str):
                continue
            channel = ("gemini", str(c_idx), str(p_idx))
            template = FlushTemplate("gemini", (("choice_idx", c_idx), ("wrapped", wrapped)))
            slots.append(DeltaSlot(channel, part["text"], part, "text", template, False, finish))
    return slots


def has_gemini_chunks(payload: Any) -> bool:
    """Return True for the JSON array that Gemini streams when ``alt=sse`` is not requested."""
    return isinstance(payload, list) and any(
        isinstance(item, dict) and _gemini_candidates(item)[0] is not None for item in payload
    )


def extract_delta_slots(payload: Any) -> list[DeltaSlot]:
    """Extract streaming text/argument delta targets for Anthropic, OpenAI, or Gemini events."""
    if not isinstance(payload, dict):
        return []
    return (
        _extract_anthropic(payload)
        or _extract_openai_responses(payload)
        or _extract_openai_chat(payload)
        or _extract_gemini(payload)
    )


def _flush_chat_channels(payload: dict[str, Any], active_channels: list[ChannelKey]) -> list[ChannelKey]:
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return []
    finished = {
        str(choice.get("index", pos))
        for pos, choice in enumerate(choices)
        if isinstance(choice, dict) and choice.get("finish_reason") is not None
    }
    return [ch for ch in active_channels if len(ch) >= 2 and ch[0] == "openai_chat" and ch[1] in finished]


def _flush_gemini_channels(payload: dict[str, Any], active_channels: list[ChannelKey]) -> list[ChannelKey]:
    candidates, _ = _gemini_candidates(payload)
    if candidates is None:
        return []
    finished = {
        str(cand.get("index", pos))
        for pos, cand in enumerate(candidates)
        if isinstance(cand, dict) and cand.get("finishReason")
    }
    return [ch for ch in active_channels if len(ch) >= 2 and ch[0] == "gemini" and ch[1] in finished]


def _matches_resp_channel(ch: ChannelKey, checks: tuple[tuple[int, object], ...]) -> bool:
    if len(ch) != 5 or ch[0] != "openai_resp":
        return False
    return all(expected is None or ch[idx] == str(expected) for idx, expected in checks)


def _resp_part_index(payload: dict[str, Any]) -> object:
    return payload.get("content_index", payload.get("summary_index"))


def _resp_item_id(payload: dict[str, Any]) -> object:
    if "item_id" in payload:
        return payload["item_id"]
    item = payload.get("item")
    return item.get("id") if isinstance(item, dict) else None


def _flush_openai_resp_channels(
    payload: dict[str, Any], event_type: str, active_channels: list[ChannelKey],
) -> list[ChannelKey]:
    if event_type in OPENAI_RESP_STREAM_FLUSH_TYPES:
        return list(active_channels)
    if event_type in OPENAI_RESP_DELTA_DONE_MAP:
        checks: tuple[tuple[int, object], ...] = (
            (4, OPENAI_RESP_DELTA_DONE_MAP[event_type]),
            (1, payload.get("item_id")),
            (2, payload.get("output_index")),
            (3, _resp_part_index(payload)),
        )
    elif event_type in OPENAI_RESP_PART_DONE_TYPES:
        checks = (
            (1, payload.get("item_id")),
            (2, payload.get("output_index")),
            (3, _resp_part_index(payload)),
        )
    elif event_type == "response.output_item.done":
        checks = ((1, _resp_item_id(payload)), (2, payload.get("output_index")))
    else:
        return []
    return [ch for ch in active_channels if _matches_resp_channel(ch, checks)]


def _flush_anthropic_channels(payload: dict[str, Any], active_channels: list[ChannelKey]) -> list[ChannelKey]:
    idx = str(payload.get("index", 0))
    return [ch for ch in active_channels if len(ch) >= 2 and ch[0] == "anthropic" and ch[1] == idx]


def _flush_channels_for_payload(payload: Any, active_channels: list[ChannelKey]) -> list[ChannelKey]:
    if not isinstance(payload, dict) or not active_channels:
        return []
    event_type = payload.get("type")
    if event_type == "content_block_stop":
        return _flush_anthropic_channels(payload, active_channels)
    if event_type in {"message_delta", "message_stop"}:
        return list(active_channels)
    if isinstance(event_type, str) and event_type.startswith("response."):
        return _flush_openai_resp_channels(payload, event_type, active_channels)
    return _flush_chat_channels(payload, active_channels) + _flush_gemini_channels(payload, active_channels)


def _extract_data_lines(lines: list[bytes]) -> list[tuple[int, bytes]]:
    return [
        (i, line[5:].removeprefix(b" "))
        for i, line in enumerate(lines)
        if i % 2 == 0 and line.startswith(b"data:")
    ]


def _extract_event_header(lines: list[bytes]) -> bytes:
    header_parts: list[bytes] = []
    for index in range(0, len(lines), 2):
        if lines[index].startswith(b"event:"):
            header_parts.append(lines[index])
            if index + 1 < len(lines):
                header_parts.append(lines[index + 1])
            else:
                header_parts.append(b"\n")
    return b"".join(header_parts)


class StreamProtocol(StrEnum):
    """Provider-specific SSE framing and terminal-event protocol selectors."""

    GENERIC = "generic"
    ANTHROPIC = "anthropic"
    CHAT = "chat"
    RESPONSES = "responses"
    GEMINI = "gemini"


class MalformedStream(ValueError):
    """Invalid or incomplete upstream SSE data."""


def _failure_frame(protocol: StreamProtocol, code: str, sequence: int) -> bytes:
    message = "DLP restoration failed"
    detail = {"type": "api_error", "code": code, "message": message}
    if protocol == StreamProtocol.GEMINI:
        return b"data: " + dump({"error": {"code": 502, "status": "INTERNAL", "message": code}}) + b"\n\n"
    if protocol == StreamProtocol.CHAT:
        return b"data: " + dump({"error": detail}) + b"\n\n"
    payload: dict[str, Any] = {"type": "error", "error": detail}
    if protocol == StreamProtocol.RESPONSES:
        payload.update(code=code, message=message, param=None, sequence_number=sequence)
    return b"event: error\ndata: " + dump(payload) + b"\n\n"


class SSE:
    """Reassemble chunked SSE events and restore placeholders across delta events."""

    delimiter = re.compile(rb"(?:\r\n|\n)(?:\r\n|\n)")

    def __init__(
        self,
        mapping: dict[str, str],
        *,
        sorted_keys: tuple[str, ...] | None = None,
        max_key_len: int | None = None,
        require_terminal: bool = False,
        protocol: StreamProtocol = StreamProtocol.GENERIC,
        max_pending_channels: int = MAX_PENDING_CHANNELS,
        max_pending_bytes: int = MAX_PENDING_BYTES,
        expected_missing: frozenset[str] = frozenset(),
    ) -> None:
        self.next_sequence = 0
        self.protocol = protocol
        self.failure_code = ""
        self.require_terminal = require_terminal
        self.terminal = False
        self.open_candidates: set[int] = set()
        self.remaining_output = MAX_RESTORED_BYTES
        self.mapping = mapping
        self._sorted_keys: tuple[str, ...] = tuple(sorted(mapping)) if sorted_keys is None else sorted_keys
        if expected_missing:
            self._sorted_keys = tuple(sorted((*self._sorted_keys, *expected_missing)))
            max_key_len = None
        self.max_key_len = (
            max((len(key) for key in self._sorted_keys), default=0) if max_key_len is None else max_key_len
        )
        self.max_pending_channels = max_pending_channels
        self.max_pending_bytes = max_pending_bytes
        self.buffer = bytearray()
        self.search_from = 0
        self.failed = False
        self.pending: dict[ChannelKey, PendingBuffer] = {}
        self.pending_bytes = 0
        self.last_sep = b"\n\n"
        self._replacements = ReplacementCount(expected_missing=expected_missing)
        self.decode_fallbacks: int = 0
        self.aborted: bool = False
        self.limit_exceeded = False
        self._usage = UsageTracker()

    @property
    def usage(self) -> UsageSnapshot:
        """Return the highest normalized upstream token usage observed on this stream."""
        return self._usage.snapshot()

    @property
    def restored_placeholders(self) -> int:
        """Return total placeholders restored across all emitted SSE events."""
        return self._replacements.total

    @property
    def expected_mapping_misses(self) -> int:
        """Return count of evicted placeholder tokens seen without a mapping."""
        return self._replacements.missing

    def __call__(self, chunk: bytes) -> bytes:
        """Transform one streamed chunk, treating an empty chunk as end-of-stream."""
        return self.transform(chunk, final=not chunk)

    def transform(self, chunk: bytes, *, final: bool) -> bytes:
        """Feed ``chunk`` into the SSE frame parser and emit restored output bytes."""
        if self.failed:
            return b""
        output = bytearray()
        try:
            self.buffer.extend(chunk)
            self._read_events(output)
            if final:
                self._finish(output)
        except (ValueError, TypeError, AttributeError, RecursionError) as exc:
            self.limit_exceeded = isinstance(exc, OutputLimit)
            self.decode_fallbacks += int(not self.limit_exceeded)
            output.extend(self.abort(exc))
        return bytes(output)

    def _emit(self, output: bytearray, data: bytes) -> None:
        if len(data) > self.remaining_output:
            raise OutputLimit("stream exceeds output limit")
        output.extend(data)
        self.remaining_output -= len(data)

    def _read_events(self, output: bytearray) -> None:
        start = 0
        while match := self.delimiter.search(self.buffer, self.search_from):
            if match.start() - start > MAX_BODY:
                raise OutputLimit("oversized event")
            self.last_sep = match[0]
            before = self.restored_placeholders
            missing_before = self.expected_mapping_misses
            try:
                with output_budget(min(MAX_BODY, self.remaining_output)):
                    event = self.event(bytes(self.buffer[start:match.start()]), match[0])
                if len(event) > MAX_BODY:
                    raise OutputLimit("oversized output event")
                self._emit(output, event + match[0])
            except (ValueError, TypeError, AttributeError, RecursionError):
                self._replacements.total = before
                self._replacements.missing = missing_before
                raise
            start = self.search_from = match.end()
        del self.buffer[:start]
        self.search_from = max(0, len(self.buffer) - 3)
        if len(self.buffer) > MAX_BODY:
            raise OutputLimit("oversized event")

    def _finish(self, output: bytearray) -> None:
        if self.require_terminal and not self.terminal:
            raise MalformedStream("missing terminal SSE event")
        if self.buffer.strip():
            raise MalformedStream("incomplete SSE frame")
        with output_budget(min(MAX_BODY, self.remaining_output)):
            for frame in self._flush_channels(list(self.pending), self.last_sep):
                self._emit(output, frame)
        self.clear()

    def abort(self, exc: Exception) -> bytes:
        """Transition the stream to failed state, clear buffers, and emit a protocol error frame."""
        self.failed = self.aborted = True
        if isinstance(exc, OutputLimit):
            self.failure_code = "restoration_limit"
        elif isinstance(exc, (MalformedStream, json.JSONDecodeError, UnicodeDecodeError)):
            self.failure_code = "malformed_stream"
        else:
            self.failure_code = "restoration_failed"
        self.clear()
        LOG.warning("DLP stream failure: %s", self.failure_code)
        return _failure_frame(self.protocol, self.failure_code, self.next_sequence)

    def clear(self) -> None:
        """Release all buffered bytes, pending channels, and copied mappings."""
        self.open_candidates.clear()
        self.buffer.clear()
        self._clear_pending()
        self.mapping.clear()
        self._sorted_keys = ()
        self._replacements.expected_missing = frozenset()
        self.search_from = 0

    def _pop_pending(self, channel: ChannelKey) -> PendingBuffer | None:
        pending = self.pending.pop(channel, None)
        if pending is not None:
            self.pending_bytes -= pending.size_bytes
        return pending

    def _clear_pending(self) -> None:
        self.pending.clear()
        self.pending_bytes = 0

    def _store_pending(self, slot: DeltaSlot, held: str, event_header: bytes) -> bool:
        size = _pending_entry_bytes(slot.channel, held, slot.flush_template, event_header)
        if len(self.pending) >= self.max_pending_channels or self.pending_bytes + size > self.max_pending_bytes:
            return False
        self.pending[slot.channel] = PendingBuffer(
            held=held,
            flush_template=slot.flush_template,
            event_header=event_header,
            json_escaped=slot.json_escaped,
            size_bytes=size,
        )
        self.pending_bytes += size
        return True

    def _flush_channels(self, channels: list[ChannelKey], sep: bytes) -> list[bytes]:
        flushed: list[bytes] = []
        for channel in channels:
            pending = self._pop_pending(channel)
            if pending is None or not pending.held:
                continue
            count = ReplacementCount(expected_missing=self._replacements.expected_missing)
            restored = restore(pending.held, self.mapping, json_escaped=pending.json_escaped, count=count)
            payload = pending.flush_template.build_payload(restored)
            flushed.append(pending.event_header + b"data: " + dump(payload) + sep)
            self._replacements.total += count.total
            self._replacements.missing += count.missing
        return flushed

    def _process_slots(self, slots: list[DeltaSlot], event_header: bytes, count: ReplacementCount) -> None:
        for slot in slots:
            prev = self._pop_pending(slot.channel)
            combined = (prev.held if prev is not None else "") + slot.text
            safe, held = split_safe_and_hold(
                combined,
                self.mapping,
                self.max_key_len,
                json_escaped=slot.json_escaped,
                sorted_keys=self._sorted_keys,
                count=count,
            )
            if slot.flush_after and held:
                safe += restore(held, self.mapping, json_escaped=slot.json_escaped, count=count)
                held = ""
            slot.set_text(safe)
            if held and not self._store_pending(slot, held, event_header):
                raise OutputLimit("pending buffer limit")

    def _can_bypass(self, event: bytes) -> bool:
        if not (self.mapping or self._replacements.expected_missing):
            return True
        return (
            not self.pending
            and _MASK_PREFIX_BYTES not in event
            and b"\\u" not in event
            and _PARTIAL_MASK_TAIL.search(event) is None
        )

    def event(self, event: bytes, sep: bytes = b"\n\n") -> bytes:
        """Transform a single complete SSE event frame and return replacement bytes."""
        lines = re.split(rb"(\r?\n)", event)
        data = _extract_data_lines(lines)
        if not data:
            return event
        raw = b"\n".join(value for _, value in data)
        if raw.strip() == b"[DONE]":
            if self.protocol in (StreamProtocol.ANTHROPIC, StreamProtocol.GEMINI):
                raise MalformedStream("unexpected completion sentinel")
            self.terminal = True
            return b"".join(self._flush_channels(list(self.pending), sep)) + event
        return self._transform_json_event(event, lines, data, raw, sep)

    def _transform_slot_event(
        self,
        payload: dict[str, Any],
        lines: list[bytes],
        slots: list[DeltaSlot],
        raw: bytes,
        sep: bytes,
    ) -> tuple[bytes, bytes]:
        count = ReplacementCount(expected_missing=self._replacements.expected_missing)
        self._process_slots(slots, _extract_event_header(lines), count)
        handled = {slot.channel for slot in slots}
        remaining = [ch for ch in _flush_channels_for_payload(payload, list(self.pending)) if ch not in handled]
        prefix_bytes = b"".join(self._flush_channels(remaining, sep))
        restored_payload = _restore_non_slot_payload(payload, slots, self.mapping, raw, count)
        transformed = dump(restored_payload)
        self._replacements.total += count.total
        self._replacements.missing += count.missing
        return prefix_bytes, transformed

    def _transform_plain_event(self, payload: Any, raw: bytes) -> bytes | None:
        if _MASK_PREFIX_BYTES not in raw and b"\\u" not in raw:
            return None
        count = ReplacementCount(expected_missing=self._replacements.expected_missing)
        transformed = dump(restore_json(payload, self.mapping, count=count))
        self._replacements.total += count.total
        self._replacements.missing += count.missing
        return transformed

    def _observe_completion(self, payload: dict[str, Any]) -> None:
        sequence = payload.get("sequence_number")
        if self.protocol == StreamProtocol.RESPONSES and isinstance(sequence, int):
            self.next_sequence = sequence + 1
        kind = payload.get("type")
        if isinstance(payload.get("error"), dict) or kind == "error":
            self.terminal = True
        elif kind in ("response.completed", "response.failed", "response.incomplete"):
            self._provider_terminal(StreamProtocol.RESPONSES)
        elif kind == "message_stop":
            self._provider_terminal(StreamProtocol.ANTHROPIC)
        elif self.protocol in (StreamProtocol.GENERIC, StreamProtocol.GEMINI):
            self._observe_candidates(payload)

    def _provider_terminal(self, expected: StreamProtocol) -> None:
        if self.protocol not in (expected, StreamProtocol.GENERIC):
            raise MalformedStream("unexpected provider terminal")
        self.terminal = True

    def _observe_candidates(self, payload: dict[str, Any]) -> None:
        candidates, wrapped = _gemini_candidates(payload)
        envelope = payload["response"] if wrapped else payload
        if (envelope.get("promptFeedback") or {}).get("blockReason"):
            self.terminal = True
        for position, candidate in enumerate(candidates or []):
            if not isinstance(candidate, dict):
                raise MalformedStream("invalid stream candidate")
            index = candidate.get("index", position)
            if not isinstance(index, int):
                raise MalformedStream("invalid candidate index")
            if candidate.get("finishReason"):
                self.open_candidates.discard(index)
            else:
                self.open_candidates.add(index)
            if len(self.open_candidates) > MAX_PENDING_CHANNELS:
                raise OutputLimit("too many stream candidates")
            self.terminal = not self.open_candidates

    def _transform_json_event(
        self,
        event: bytes,
        lines: list[bytes],
        data: list[tuple[int, bytes]],
        raw: bytes,
        sep: bytes,
    ) -> bytes:
        payload = json.loads(raw)
        if isinstance(payload, dict):
            self._usage.observe(payload)
        if self.require_terminal:
            if not isinstance(payload, dict):
                raise MalformedStream("expected an SSE object")
            self._observe_completion(payload)
        if self._can_bypass(event):
            return event
        slots = extract_delta_slots(payload)
        if slots:
            prefix_bytes, transformed = self._transform_slot_event(payload, lines, slots, raw, sep)
        else:
            prefix_bytes = b"".join(self._flush_channels(_flush_channels_for_payload(payload, list(self.pending)), sep))
            transformed = self._transform_plain_event(payload, raw)
            if transformed is None:
                return prefix_bytes + event
        lines[data[0][0]] = b"data: " + transformed
        for index, _ in reversed(data[1:]):
            del lines[index - 1:index + 1]
        return prefix_bytes + b"".join(lines)

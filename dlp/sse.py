"""JSON restoration and cross-event SSE delta placeholder restoration."""

from collections.abc import Callable
from dataclasses import dataclass
import json
import logging
import re
from typing import Any

from dlp.engine import walk
from dlp.types import TOKEN


LOG = logging.getLogger("ai-dlp")
MAX_BODY = 8 * 1024 * 1024

ChannelKey = tuple[str, ...]

ANTHROPIC_DELTA_FIELDS = {
    "text_delta": ("text", False),
    "input_json_delta": ("partial_json", True),
    "thinking_delta": ("thinking", False),
}
OPENAI_RESP_DELTA_TYPES = {
    "response.output_text.delta": False,
    "response.refusal.delta": False,
    "response.function_call_arguments.delta": True,
    "response.reasoning_summary_text.delta": False,
}
OPENAI_RESP_FLUSH_TYPES = frozenset({
    "response.output_text.done",
    "response.refusal.done",
    "response.function_call_arguments.done",
    "response.content_part.done",
    "response.output_item.done",
    "response.completed",
    "response.incomplete",
    "response.failed",
})


@dataclass(frozen=True)
class DeltaSlot:
    channel: ChannelKey
    text: str
    set_text: Callable[[str], None]
    make_flush_payload: Callable[[str], dict[str, Any]]
    json_escaped: bool
    flush_after: bool = False


@dataclass
class PendingBuffer:
    held: str
    make_flush_payload: Callable[[str], dict[str, Any]]
    event_header: bytes
    json_escaped: bool


def dump(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def restore(text: str, mapping: dict[str, str], *, json_escaped: bool = False) -> str:
    if not json_escaped:
        return TOKEN.sub(lambda match: mapping.get(match[0], match[0]), text)

    def replace_escaped(match: re.Match[str]) -> str:
        original = mapping.get(match[0])
        if original is None:
            return match[0]
        return json.dumps(original, ensure_ascii=False)[1:-1]

    return TOKEN.sub(replace_escaped, text)


def restore_json(payload: Any, mapping: dict[str, str]) -> Any:
    if not mapping:
        return payload

    def transform(text: str, key: str) -> str:
        if TOKEN.search(text) is None:
            return text
        if key in {"arguments", "input"} and text.lstrip().startswith(("{", "[")):
            try:
                decoded = json.loads(text)
            except ValueError:
                return restore(text, mapping)
            restored = restore_json(decoded, mapping)
            return text if restored == decoded else dump(restored).decode()
        return restore(text, mapping)

    return walk(payload, transform)


def split_safe_and_hold(
    text: str,
    mapping: dict[str, str],
    max_key_len: int,
    *,
    json_escaped: bool = False,
) -> tuple[str, str]:
    """Split text into a safe restored prefix and any trailing proper prefix of a mapping key."""
    if not text or not mapping:
        return text, ""
    scan_start = max(0, len(text) - max_key_len)
    hold_at = -1
    idx = text.find("[", scan_start)
    while idx != -1:
        tail = text[idx:]
        if any(len(tail) < len(key) and key.startswith(tail) for key in mapping):
            hold_at = idx
            break
        idx = text.find("[", idx + 1)
    if hold_at == -1:
        return restore(text, mapping, json_escaped=json_escaped), ""
    return restore(text[:hold_at], mapping, json_escaped=json_escaped), text[hold_at:]


def _extract_anthropic(payload: dict[str, Any]) -> list[DeltaSlot]:
    if payload.get("type") != "content_block_delta":
        return []
    delta = payload.get("delta")
    if not isinstance(delta, dict):
        return []
    delta_type = delta.get("type")
    spec = ANTHROPIC_DELTA_FIELDS.get(delta_type) if isinstance(delta_type, str) else None
    if spec is None:
        return []
    field, json_escaped = spec
    value = delta.get(field)
    if not isinstance(value, str):
        return []
    index = payload.get("index", 0)
    channel = ("anthropic", str(index), str(delta_type))

    def set_text(new_val: str) -> None:
        delta[field] = new_val

    def make_flush(flushed: str) -> dict[str, Any]:
        return {"type": "content_block_delta", "index": index, "delta": {"type": delta_type, field: flushed}}

    return [DeltaSlot(channel, value, set_text, make_flush, json_escaped)]


def _extract_openai_responses(payload: dict[str, Any]) -> list[DeltaSlot]:
    event_type = payload.get("type")
    if not isinstance(event_type, str) or event_type not in OPENAI_RESP_DELTA_TYPES:
        return []
    value = payload.get("delta")
    if not isinstance(value, str):
        return []
    item_id = payload.get("item_id", "")
    output_idx = payload.get("output_index", 0)
    content_idx = payload.get("content_index", 0)
    channel = ("openai_resp", str(item_id), str(output_idx), str(content_idx), event_type)
    base_fields = {k: v for k, v in payload.items() if k != "delta"}

    def set_text(new_val: str) -> None:
        payload["delta"] = new_val

    def make_flush(flushed: str) -> dict[str, Any]:
        return {**base_fields, "delta": flushed}

    return [DeltaSlot(channel, value, set_text, make_flush, OPENAI_RESP_DELTA_TYPES[event_type])]


def _chat_chunk_envelope(payload: dict[str, Any], choice_idx: Any, delta_body: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": payload.get("id", ""),
        "object": payload.get("object", "chat.completion.chunk"),
        "choices": [{"index": choice_idx, "delta": delta_body, "finish_reason": None}],
    }


def _extract_chat_tool_slots(payload: dict[str, Any], choice_idx: Any, tool_calls: list[Any], finish: bool) -> list[DeltaSlot]:
    slots: list[DeltaSlot] = []
    for pos, item in enumerate(tool_calls):
        if not isinstance(item, dict):
            continue
        fn = item.get("function")
        if not isinstance(fn, dict) or not isinstance(fn.get("arguments"), str):
            continue
        tc_idx = item.get("index", pos)
        channel = ("openai_chat", str(choice_idx), "tool", str(tc_idx))

        def _setter(new_val: str, target: dict[str, Any] = fn) -> None:
            target["arguments"] = new_val

        def _flusher(flushed: str, idx: Any = tc_idx) -> dict[str, Any]:
            return _chat_chunk_envelope(payload, choice_idx, {"tool_calls": [{"index": idx, "function": {"arguments": flushed}}]})

        slots.append(DeltaSlot(channel, fn["arguments"], _setter, _flusher, True, finish))
    return slots


def _extract_openai_chat(payload: dict[str, Any]) -> list[DeltaSlot]:
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return []
    slots: list[DeltaSlot] = []
    for pos, choice in enumerate(choices):
        if not isinstance(choice, dict):
            continue
        delta = choice.get("delta")
        if not isinstance(delta, dict):
            continue
        c_idx = choice.get("index", pos)
        finish = choice.get("finish_reason") is not None
        for field in ("content", "refusal", "reasoning_content", "reasoning"):
            value = delta.get(field)
            if isinstance(value, str):
                channel = ("openai_chat", str(c_idx), field)

                def _setter(new_val: str, target: dict[str, Any] = delta, key: str = field) -> None:
                    target[key] = new_val

                def _flusher(flushed: str, idx: Any = c_idx, key: str = field) -> dict[str, Any]:
                    return _chat_chunk_envelope(payload, idx, {key: flushed})

                slots.append(DeltaSlot(channel, value, _setter, _flusher, False, finish))
        tool_calls = delta.get("tool_calls")
        if isinstance(tool_calls, list):
            slots.extend(_extract_chat_tool_slots(payload, c_idx, tool_calls, finish))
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
        c_idx = cand.get("index", c_pos)
        finish = bool(cand.get("finishReason"))
        for p_idx, part in enumerate(parts):
            if not isinstance(part, dict) or not isinstance(part.get("text"), str):
                continue
            channel = ("gemini", str(c_idx), str(p_idx))

            def _setter(new_val: str, target: dict[str, Any] = part) -> None:
                target["text"] = new_val

            def _flusher(flushed: str, idx: Any = c_idx, is_wrapped: bool = wrapped) -> dict[str, Any]:
                body: dict[str, Any] = {"candidates": [{"index": idx, "content": {"role": "model", "parts": [{"text": flushed}]}}]}
                return {"response": body} if is_wrapped else body

            slots.append(DeltaSlot(channel, part["text"], _setter, _flusher, False, finish))
    return slots


def extract_delta_slots(payload: Any) -> list[DeltaSlot]:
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


def _flush_channels_for_payload(payload: Any, active_channels: list[ChannelKey]) -> list[ChannelKey]:
    if not isinstance(payload, dict) or not active_channels:
        return []
    event_type = payload.get("type")
    if event_type == "content_block_stop":
        idx = str(payload.get("index", 0))
        return [ch for ch in active_channels if len(ch) >= 2 and ch[0] == "anthropic" and ch[1] == idx]
    if event_type in {"message_delta", "message_stop"} or event_type in OPENAI_RESP_FLUSH_TYPES:
        return list(active_channels)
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


class SSE:
    """Reassemble chunked SSE events and restore placeholders across delta events."""

    delimiter = re.compile(rb"(?:\r\n|\n)(?:\r\n|\n)")

    def __init__(self, mapping: dict[str, str]):
        self.mapping = mapping
        self.max_key_len = max((len(key) for key in mapping), default=0)
        self.buffer = bytearray()
        self.search_from = 0
        self.failed = False
        self.pending: dict[ChannelKey, PendingBuffer] = {}
        self.last_sep = b"\n\n"

    def __call__(self, chunk: bytes) -> bytes:
        if self.failed:
            return b""
        self.buffer.extend(chunk)
        events: list[bytes] = []
        start = 0
        while match := self.delimiter.search(self.buffer, self.search_from):
            if match.start() - start > MAX_BODY:
                return self.abort()
            self.last_sep = match[0]
            events.append(self.event(bytes(self.buffer[start:match.start()]), match[0]))
            events.append(match[0])
            start = self.search_from = match.end()
        del self.buffer[:start]
        self.search_from = max(0, len(self.buffer) - 3)
        if len(self.buffer) > MAX_BODY:
            return self.abort()
        if not chunk:
            events.extend(self._flush_channels(list(self.pending), self.last_sep))
            events.append(bytes(self.buffer))
            self.buffer.clear()
            self.pending.clear()
            self.mapping.clear()
        return b"".join(events)

    def abort(self) -> bytes:
        self.failed = True
        self.buffer.clear()
        self.pending.clear()
        self.mapping.clear()
        LOG.warning("DLP stopped processing an oversized SSE event")
        return b""

    def _flush_channels(self, channels: list[ChannelKey], sep: bytes) -> list[bytes]:
        flushed: list[bytes] = []
        for channel in channels:
            pending = self.pending.pop(channel, None)
            if pending is None or not pending.held:
                continue
            restored = restore(pending.held, self.mapping, json_escaped=pending.json_escaped)
            payload = pending.make_flush_payload(restored)
            flushed.append(pending.event_header + b"data: " + dump(payload) + sep)
        return flushed

    def _process_slots(self, slots: list[DeltaSlot], event_header: bytes) -> None:
        for slot in slots:
            prev = self.pending.pop(slot.channel, None)
            combined = (prev.held if prev is not None else "") + slot.text
            safe, held = split_safe_and_hold(
                combined, self.mapping, self.max_key_len, json_escaped=slot.json_escaped,
            )
            if slot.flush_after and held:
                safe += restore(held, self.mapping, json_escaped=slot.json_escaped)
                held = ""
            slot.set_text(safe)
            if held:
                self.pending[slot.channel] = PendingBuffer(
                    held=held,
                    make_flush_payload=slot.make_flush_payload,
                    event_header=event_header,
                    json_escaped=slot.json_escaped,
                )

    def event(self, event: bytes, sep: bytes = b"\n\n") -> bytes:
        if not self.mapping:
            return event
        lines = re.split(rb"(\r?\n)", event)
        data = _extract_data_lines(lines)
        if not data:
            return event
        raw = b"\n".join(value for _, value in data)
        if raw.strip() == b"[DONE]":
            return b"".join(self._flush_channels(list(self.pending), sep)) + event
        if not self.pending and b"[" not in raw and b"\\u" not in raw:
            return event
        return self._transform_json_event(event, lines, data, raw, sep)

    def _transform_json_event(
        self,
        event: bytes,
        lines: list[bytes],
        data: list[tuple[int, bytes]],
        raw: bytes,
        sep: bytes,
    ) -> bytes:
        try:
            payload = json.loads(raw)
        except (ValueError, RecursionError):
            return event
        slots = extract_delta_slots(payload)
        prefix_bytes = b""
        if slots:
            self._process_slots(slots, _extract_event_header(lines))
            handled = {slot.channel for slot in slots}
            remaining = [ch for ch in _flush_channels_for_payload(payload, list(self.pending)) if ch not in handled]
            prefix_bytes = b"".join(self._flush_channels(remaining, sep))
            transformed = dump(payload)
        else:
            prefix_bytes = b"".join(self._flush_channels(_flush_channels_for_payload(payload, list(self.pending)), sep))
            if b"REDACTED" not in raw and b"\\u" not in raw:
                return prefix_bytes + event
            try:
                transformed = dump(restore_json(payload, self.mapping))
            except (ValueError, RecursionError):
                return prefix_bytes + event
        lines[data[0][0]] = b"data: " + transformed
        for index, _ in reversed(data[1:]):
            del lines[index - 1:index + 1]
        return prefix_bytes + b"".join(lines)

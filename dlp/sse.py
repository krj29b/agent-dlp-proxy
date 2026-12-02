"""JSON restoration and cross-event SSE delta placeholder restoration."""

from collections.abc import Callable
from dataclasses import dataclass
import json
import logging
import re
from typing import Any

from dlp.types import TOKEN


LOG = logging.getLogger("ai-dlp")
MAX_BODY = 8 * 1024 * 1024
MAX_PENDING_CHANNELS = 64
MAX_PENDING_BYTES = 64 * 1024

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
OPENAI_RESP_DELTA_DONE_MAP = {
    "response.output_text.done": "response.output_text.delta",
    "response.refusal.done": "response.refusal.delta",
    "response.function_call_arguments.done": "response.function_call_arguments.delta",
    "response.reasoning_summary_text.done": "response.reasoning_summary_text.delta",
}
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
    protocol: str
    fields: tuple[tuple[str, str | int | bool], ...]

    def build_payload(self, flushed: str) -> dict[str, Any]:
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
        body: dict[str, Any] = {
            "candidates": [{"index": meta["choice_idx"], "content": {"role": "model", "parts": [{"text": flushed}]}}],
        }
        return {"response": body} if meta["wrapped"] else body


@dataclass(frozen=True)
class DeltaSlot:
    channel: ChannelKey
    text: str
    set_text: Callable[[str], None]
    flush_template: FlushTemplate
    json_escaped: bool
    flush_after: bool = False


@dataclass
class PendingBuffer:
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


def dump(payload: Any) -> bytes:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def restore(text: str, mapping: dict[str, str], *, json_escaped: bool = False) -> str:
    if "[REDACTED_" not in text:
        return text
    if not json_escaped:
        return TOKEN.sub(lambda match: mapping.get(match[0], match[0]), text)

    def replace_escaped(match: re.Match[str]) -> str:
        original = mapping.get(match[0])
        if original is None:
            return match[0]
        return json.dumps(original, ensure_ascii=False)[1:-1]

    return TOKEN.sub(replace_escaped, text)


def _walk_all(value: Any, transform: Callable[[str, str], str]) -> Any:
    if isinstance(value, str):
        return transform(value, "")
    if isinstance(value, list):
        return [_walk_all(item, transform) for item in value]
    if isinstance(value, dict):
        return {
            key: transform(item, key) if isinstance(item, str) else _walk_all(item, transform)
            for key, item in value.items()
        }
    return value


def restore_json(payload: Any, mapping: dict[str, str]) -> Any:
    if not mapping:
        return payload

    def transform(text: str, key: str) -> str:
        if "[REDACTED_" not in text or TOKEN.search(text) is None:
            return text
        if key in {"arguments", "input"} and text.lstrip().startswith(("{", "[")):
            try:
                decoded = json.loads(text)
            except ValueError:
                return restore(text, mapping)
            restored = restore_json(decoded, mapping)
            return text if restored == decoded else dump(restored).decode()
        return restore(text, mapping)

    return _walk_all(payload, transform)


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

    def set_text(new_val: str) -> None:
        delta[field] = new_val

    template = FlushTemplate("anthropic", (("index", index), ("delta_type", delta_type), ("field", field)))
    return [DeltaSlot(channel, value, set_text, template, json_escaped)]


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

    def set_text(new_val: str) -> None:
        payload["delta"] = new_val

    template = FlushTemplate("openai_resp", fields)
    return [DeltaSlot(channel, value, set_text, template, OPENAI_RESP_DELTA_TYPES[event_type])]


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

        def _setter(new_val: str, target: dict[str, Any] = fn) -> None:
            target["arguments"] = new_val

        template = FlushTemplate(
            "openai_chat_tool",
            (("id", msg_id), ("object", obj_type), ("choice_idx", c_idx), ("tool_index", tc_idx)),
        )
        slots.append(DeltaSlot(channel, fn["arguments"], _setter, template, True, finish))
    return slots


def _extract_openai_chat(payload: dict[str, Any]) -> list[DeltaSlot]:
    choices = payload.get("choices")
    if not isinstance(choices, list):
        return []
    slots: list[DeltaSlot] = []
    msg_id = str(payload.get("id", ""))
    obj_type = str(payload.get("object", "chat.completion.chunk"))
    for pos, choice in enumerate(choices):
        if not isinstance(choice, dict):
            continue
        delta = choice.get("delta")
        if not isinstance(delta, dict):
            continue
        c_idx = _scalar_value(choice.get("index", pos), pos)
        finish = choice.get("finish_reason") is not None
        for field in ("content", "refusal", "reasoning_content", "reasoning"):
            value = delta.get(field)
            if isinstance(value, str):
                channel = ("openai_chat", str(c_idx), field)

                def _setter(new_val: str, target: dict[str, Any] = delta, key: str = field) -> None:
                    target[key] = new_val

                template = FlushTemplate(
                    "openai_chat",
                    (("id", msg_id), ("object", obj_type), ("choice_idx", c_idx), ("field", field)),
                )
                slots.append(DeltaSlot(channel, value, _setter, template, False, finish))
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
        c_idx = _scalar_value(cand.get("index", c_pos), c_pos)
        finish = bool(cand.get("finishReason"))
        for p_idx, part in enumerate(parts):
            if not isinstance(part, dict) or not isinstance(part.get("text"), str):
                continue
            channel = ("gemini", str(c_idx), str(p_idx))

            def _setter(new_val: str, target: dict[str, Any] = part) -> None:
                target["text"] = new_val

            template = FlushTemplate("gemini", (("choice_idx", c_idx), ("wrapped", wrapped)))
            slots.append(DeltaSlot(channel, part["text"], _setter, template, False, finish))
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


class SSE:
    """Reassemble chunked SSE events and restore placeholders across delta events."""

    delimiter = re.compile(rb"(?:\r\n|\n)(?:\r\n|\n)")

    def __init__(
        self,
        mapping: dict[str, str],
        *,
        max_pending_channels: int = MAX_PENDING_CHANNELS,
        max_pending_bytes: int = MAX_PENDING_BYTES,
    ) -> None:
        self.mapping = mapping
        self.max_key_len = max((len(key) for key in mapping), default=0)
        self.max_pending_channels = max_pending_channels
        self.max_pending_bytes = max_pending_bytes
        self.buffer = bytearray()
        self.search_from = 0
        self.failed = False
        self.pending: dict[ChannelKey, PendingBuffer] = {}
        self.pending_bytes = 0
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
            if self.failed:
                return b""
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
            self._clear_pending()
            self.mapping.clear()
        return b"".join(events)

    def abort(self, reason: str = "DLP stopped processing an oversized SSE event") -> bytes:
        self.failed = True
        self.buffer.clear()
        self._clear_pending()
        self.mapping.clear()
        LOG.warning(reason)
        return b""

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
            restored = restore(pending.held, self.mapping, json_escaped=pending.json_escaped)
            payload = pending.flush_template.build_payload(restored)
            flushed.append(pending.event_header + b"data: " + dump(payload) + sep)
        return flushed

    def _process_slots(self, slots: list[DeltaSlot], event_header: bytes) -> bool:
        for slot in slots:
            prev = self._pop_pending(slot.channel)
            combined = (prev.held if prev is not None else "") + slot.text
            safe, held = split_safe_and_hold(
                combined, self.mapping, self.max_key_len, json_escaped=slot.json_escaped,
            )
            if slot.flush_after and held:
                safe += restore(held, self.mapping, json_escaped=slot.json_escaped)
                held = ""
            slot.set_text(safe)
            if held and not self._store_pending(slot, held, event_header):
                self.abort("DLP stopped processing an SSE stream that exceeded pending buffer limits")
                return False
        return True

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

    def _transform_slot_event(
        self,
        payload: dict[str, Any],
        lines: list[bytes],
        slots: list[DeltaSlot],
        sep: bytes,
    ) -> tuple[bytes, bytes] | None:
        if not self._process_slots(slots, _extract_event_header(lines)):
            return None
        handled = {slot.channel for slot in slots}
        remaining = [ch for ch in _flush_channels_for_payload(payload, list(self.pending)) if ch not in handled]
        return b"".join(self._flush_channels(remaining, sep)), dump(payload)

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
        if slots:
            result = self._transform_slot_event(payload, lines, slots, sep)
            if result is None:
                return b""
            prefix_bytes, transformed = result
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

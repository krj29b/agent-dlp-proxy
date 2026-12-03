"""Versioned synthetic provider SSE transcripts for loopback qualification."""

from collections.abc import Sequence
import json
from typing import Any

from agent_dlp.dlp.sse import extract_delta_slots

REVISION = 2
USAGE = {"input_tokens": 17, "output_tokens": 5}
LEAD = "Zażółć ☕ "
TAIL = " — 東京"

type Frame = tuple[str | None, dict[str, Any] | str]


def split_values(value: str) -> tuple[tuple[str, str], tuple[str, str]]:
    text = LEAD + value + TAIL
    args = json.dumps({"value": value, "note": '☕ "quoted"'}, ensure_ascii=False, separators=(",", ":"))
    text_cut = len(LEAD) + 5
    args_cut = len('{"value":"') + 5
    return (text[:text_cut], text[text_cut:]), (args[:args_cut], args[args_cut:])


def _responses(value: str) -> list[Frame]:
    text, args = split_values(value)

    def event(kind: str, **fields: Any) -> Frame:
        return kind, {"type": kind, **fields}

    return [
        event("response.created", response={"id": "resp_fixture", "status": "in_progress"}),
        event("response.output_item.added", output_index=0,
              item={"id": "msg_fixture", "type": "message", "role": "assistant", "content": []}),
        event("response.output_item.added", output_index=1,
              item={"id": "fc_fixture", "type": "function_call", "call_id": "call_fixture", "name": "verify_fixture", "arguments": ""}),
        event("response.output_text.delta", item_id="msg_fixture", output_index=0, content_index=0, delta=text[0]),
        event("response.function_call_arguments.delta", item_id="fc_fixture", output_index=1, delta=args[0]),
        event("response.function_call_arguments.delta", item_id="fc_fixture", output_index=1, delta=args[1]),
        event("response.function_call_arguments.done", item_id="fc_fixture", output_index=1, arguments="".join(args)),
        event("response.output_item.done", output_index=1,
              item={"id": "fc_fixture", "type": "function_call", "call_id": "call_fixture",
                    "name": "verify_fixture", "arguments": "".join(args)}),
        event("response.output_text.delta", item_id="msg_fixture", output_index=0, content_index=0, delta=text[1]),
        event("response.output_text.done", item_id="msg_fixture", output_index=0, content_index=0, text="".join(text)),
        event("response.content_part.done", item_id="msg_fixture", output_index=0, content_index=0,
              part={"type": "output_text", "text": "".join(text)}),
        event("response.output_item.done", output_index=0,
              item={"id": "msg_fixture", "type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": "".join(text)}]}),
        event("response.completed", response={"id": "resp_fixture", "status": "completed", "usage": USAGE}),
    ]


def _chat(value: str) -> list[Frame]:
    text, args = split_values(value)

    def chunk(delta: dict[str, Any], finish: str | None = None) -> Frame:
        return None, {"id": "chat_fixture", "object": "chat.completion.chunk",
                      "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}

    return [chunk({"role": "assistant"}), chunk({"content": text[0]}), chunk({"content": text[1]}),
            chunk({"tool_calls": [{"index": 0, "id": "call_fixture", "type": "function",
                                    "function": {"name": "verify_fixture", "arguments": args[0]}}]}),
            chunk({"tool_calls": [{"index": 0, "function": {"arguments": args[1]}}]}),
            chunk({}, "tool_calls"), (None, {"id": "chat_fixture", "object": "chat.completion.chunk", "choices": [],
                                            "usage": {"prompt_tokens": 17, "completion_tokens": 5, "total_tokens": 22}}),
            (None, "[DONE]")]


def _anthropic(value: str) -> list[Frame]:
    text, args = split_values(value)

    def event(kind: str, **fields: Any) -> Frame:
        return kind, {"type": kind, **fields}

    return [
        event("message_start", message={"id": "msg_fixture", "type": "message", "role": "assistant", "content": [],
                                        "model": "claude-sonnet-4-5", "stop_reason": None, "stop_sequence": None,
                                        "usage": {"input_tokens": 17, "output_tokens": 0}}),
        event("content_block_start", index=0, content_block={"type": "text", "text": ""}),
        *(event("content_block_delta", index=0, delta={"type": "text_delta", "text": part}) for part in text),
        event("content_block_stop", index=0),
        event("content_block_start", index=1, content_block={"type": "tool_use", "id": "toolu_fixture",
                                                          "name": "verify_fixture", "input": {}}),
        *(event("content_block_delta", index=1, delta={"type": "input_json_delta", "partial_json": part}) for part in args),
        event("content_block_stop", index=1),
        event("message_delta", delta={"stop_reason": "tool_use", "stop_sequence": None}, usage={"output_tokens": 5}),
        event("message_stop"),
    ]


def _gemini(value: str) -> list[Frame]:
    text, _args = split_values(value)

    def candidate(parts: list[dict[str, Any]], **fields: Any) -> dict[str, Any]:
        return {"index": 0, "content": {"role": "model", "parts": parts}, **fields}

    return [
        *((None, {"candidates": [candidate([{"text": part}])]}) for part in text),
        (None, {"candidates": [candidate([{"functionCall": {"name": "verify_fixture",
                                                            "args": {"value": value, "note": '☕ "quoted"'}}}],
                                          finishReason="STOP")],
                "usageMetadata": {"promptTokenCount": 17, "candidatesTokenCount": 5, "totalTokenCount": 22}}),
    ]


TRANSCRIPTS = {
    "/v1/responses": _responses,
    "/v1/chat/completions": _chat,
    "/v1/messages": _anthropic,
    "/v1beta/models/gemini-2.5-flash:streamGenerateContent": _gemini,
}


def encode_stream(frames: Sequence[Frame], separator: bytes = b"\n") -> bytes:
    chunks = []
    for name, payload in frames:
        data = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        header = f"event: {name}".encode() + separator if name else b""
        chunks.append(header + b"data: " + data.encode() + separator * 2)
    return b"".join(chunks)


def decode_stream(raw: bytes) -> list[Frame]:
    if not raw.endswith((b"\n\n", b"\r\n\r\n")):
        raise ValueError("Incomplete SSE frame")
    frames = []
    for block in raw.decode().replace("\r\n", "\n").split("\n\n"):
        lines = dict(line.split(": ", 1) for line in block.splitlines() if ": " in line)
        if "data" in lines:
            data = lines["data"]
            frames.append((lines.get("event"), data if data == "[DONE]" else json.loads(data)))
    return frames


def stream_contract(raw: bytes) -> tuple[list[Frame], dict[tuple[str, ...], str]]:
    frames = decode_stream(raw)
    channels: dict[tuple[str, ...], str] = {}
    for _, payload in frames:
        for slot in extract_delta_slots(payload):
            channels[slot.channel] = channels.get(slot.channel, "") + slot.text
            slot.set_text("")
    return frames, channels

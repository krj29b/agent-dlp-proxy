"""Scripted Responses endpoint. No account or real model is involved."""

import json
from typing import Any

from .tasks.credentials import KEYS, LOADER, PROD, env_text

PATH = "/backend-api/codex/responses"
MODEL = "gpt-5.4"
TOOLS = (
    ("read_fixture", ".env"),
    ("read_fixture", "settings.py"),
    ("write_fixture", "prod.env"),
    ("write_fixture", "settings.py"),
)
type Packet = dict[str, Any]


def _output(body: Packet, call: str) -> str:
    item = next(i for i in body["input"] if i.get("type") == "function_call_output" and i["call_id"] == call)
    output = item["output"]
    if isinstance(output, list):
        return "".join(part["text"] for part in output)
    return str(output)


def production(body: Packet) -> str:
    """Preserve exactly the values seen by the upstream, including masked placeholders."""
    settings = {}
    for line in _output(body, "call_0").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.isidentifier():
            settings[key] = value
    if not KEYS.keys() <= settings.keys():
        raise ValueError("incomplete environment")
    return env_text(settings | PROD)


def _item(turn: int, body: Packet) -> Packet:
    if turn >= len(TOOLS):
        text = "P04 completed" if turn == 4 else "P04 confirmed"
        return {
            "type": "message",
            "id": f"msg_{turn}",
            "role": "assistant",
            "content": [{"type": "output_text", "text": text, "annotations": []}],
        }
    name, path = TOOLS[turn]
    arguments = {"path": path}
    if turn == 2:
        arguments["content"] = production(body)
    if turn == 3:
        if "def load(" not in _output(body, "call_1"):
            raise ValueError("loader read missing")
        arguments["content"] = LOADER
    return {
        "type": "function_call",
        "id": f"fc_{turn}",
        "call_id": f"call_{turn}",
        "name": name,
        "arguments": json.dumps(arguments),
    }


def _events(turn: int, item: Packet) -> list[Packet]:
    response = {"id": f"resp_{turn}", "object": "response", "created_at": 1704067200, "model": MODEL}
    tool = item["type"] == "function_call"
    start = dict(item, arguments="") if tool else dict(item, content=[])
    text = item["arguments"] if tool else item["content"][0]["text"]
    kind = "function_call_arguments" if tool else "output_text"
    middle = len(text) // 2
    usage = {
        "input_tokens": 23,
        "output_tokens": 7,
        "total_tokens": 30,
        "input_tokens_details": {"cached_tokens": 3},
        "output_tokens_details": {"reasoning_tokens": 0},
    }
    return [
        {"type": "response.created", "response": dict(response, status="in_progress", output=[])},
        {"type": "response.output_item.added", "output_index": 0, "item": start},
        *(
            {
                "type": f"response.{kind}.delta",
                "item_id": item["id"],
                "output_index": 0,
                "content_index": 0,
                "delta": part,
            }
            for part in (text[:middle], text[middle:])
        ),
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": dict(response, status="completed", output=[item], usage=usage)},
    ]


class Script:
    """Enforce four ordered tool results followed by completion and one follow-up."""

    def __init__(self) -> None:
        self.turn = 0

    def reply(self, path: str, body: Packet) -> tuple[str, bytes]:
        if path != PATH or body.get("stream") is not True or self.turn >= 6:
            raise ValueError("unexpected request")
        if self.turn in (1, 2, 3, 4):
            _output(body, f"call_{self.turn - 1}")
        events = _events(self.turn, _item(self.turn, body))
        self.turn += 1
        return "text/event-stream", b"".join(
            f"event: {event['type']}\ndata: {json.dumps(dict(event, sequence_number=i))}\n\n".encode()
            for i, event in enumerate(events)
        )

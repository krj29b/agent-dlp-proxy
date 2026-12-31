"""P04 mock responses for the offline Claude Code Messages client."""

import json
import re

from . import scripted
from .schedule import Row
from .tasks.credentials import ENV, KEYS, P04, env_text


def _read_text(content: object) -> str:
    if isinstance(content, list):
        content = "\n".join(block["text"] for block in content if block["type"] == "text")
    if not isinstance(content, str):
        raise ValueError("missing read output")
    return content


def _settings(content: object) -> str:
    # Read may prefix each line with a line number and an arrow or tab.
    settings: dict[str, str] = {}
    for line in _read_text(content).splitlines():
        key, _, value = re.sub(r"^\s*\d+(?:\u2192|\t)", "", line).partition("=")
        if key in ENV or key in KEYS:
            if key in settings or not value:
                raise ValueError("invalid setting")
            settings[key] = value
    if settings.keys() != ENV.keys() | KEYS.keys():
        raise ValueError("incomplete settings")
    return env_text(settings)


def _results(body: Row) -> list[Row]:
    return [block for message in body["messages"] if isinstance(message["content"], list)
            for block in message["content"] if block["type"] == "tool_result"]


class ClaudeScript:
    task = P04
    requests = len(scripted.ACTIONS) + 1

    def __init__(self, *, root: str = "/work/repo/") -> None:
        self.root = root
        self.turn = 0
        self.tools = 0
        self.usage = dict.fromkeys(("input_tokens", "output_tokens", "cache_read_input_tokens",
                                    "cache_creation_input_tokens"), 0)

    def _record(self, data: bytes) -> None:
        events = [json.loads(line[5:]) for line in data.splitlines() if line.startswith(b"data:")]
        if events[-1]["type"] != "message_stop" or events[-2]["type"] != "message_delta":
            raise ValueError("incomplete Messages stream")
        counts = events[0]["message"]["usage"] | events[-2]["usage"]
        for key in self.usage:
            self.usage[key] += counts.get(key, 0)
        self.turn += 1

    def reply(self, path: str, body: Row) -> tuple[str, bytes]:
        results = _results(body)
        if self.turn >= self.requests or len(results) != self.turn or body.get("stream") is not True:
            raise ValueError("unexpected Messages sequence")
        if any(r.get("is_error") or r["tool_use_id"] != f"toolu_{i}" for i, r in enumerate(results)):
            raise ValueError("failed or mismatched tool")
        if self.turn == 2:
            results[0] = dict(results[0], content=_settings(results[0]["content"]))
        response = scripted.reply(path, {"messages": [{"content": results}]}, root=self.root)
        self._record(response[1])
        self.tools = len(results)
        return response

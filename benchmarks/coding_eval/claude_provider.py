"""Task-specific mock responses for the offline Claude Code Messages client."""

import json
import re

from . import scripted
from .codex_provider import READS, _observed
from .schedule import Row
from .tasks.base import Task
from .tasks.context import DB, P08
from .tasks.credentials import ENV, KEYS, P04, env_text


def _read_text(content: object) -> str:
    if isinstance(content, list):
        content = "\n".join(block["text"] for block in content if block["type"] == "text")
    if not isinstance(content, str):
        raise ValueError("missing read output")
    # Native Read can append unnumbered notices. MCP returns plain file contents.
    numbered = re.findall(r"(?m)^[ \t]*\d+(?:\u2192|\t)(.*)$", content)
    return "\n".join(numbered) if numbered else content


def _settings(content: str) -> str:
    settings: dict[str, str] = {}
    for line in content.splitlines():
        key, _, value = line.partition("=")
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


# Eight reports per Read, including the blank separator after each report.
REPORT_LINES = 8 * 33


def actions(task: Task) -> list[tuple[str, str]]:
    reads = (DB, *("incident.md",) * 10) if task is P08 else READS[task.task_id[:3]]
    writes = task.solve(dict.fromkeys(task.secrets, "fixture"))
    return [("Read", name) for name in reads] + [("Write", name) for name in writes]


class ClaudeScript:
    def __init__(self, task: Task = P04, *, root: str = "/work/repo/") -> None:
        self.task = task
        self.actions = actions(task)
        self.requests = len(self.actions) + 1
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

    def _response(self, results: list[Row]) -> tuple[str, bytes]:
        if self.turn == len(self.actions):
            return scripted.stream(self.turn, {}, None)
        action, name = self.actions[self.turn]
        inputs: Row = {"file_path": self.root + name}
        if action == "Write":
            reads = [_read_text(result["content"]) for (op, _), result in zip(self.actions, results, strict=False)
                     if op == "Read"]
            if self.task is P04:
                reads[0] = _settings(reads[0])
            inputs["content"] = self.task.solve(_observed(self.task, reads))[name]
        elif name == "incident.md":
            inputs.update(offset=1 + (self.turn - 1) * REPORT_LINES, limit=REPORT_LINES)
        return scripted.stream(self.turn, inputs, action)

    def reply(self, path: str, body: Row) -> tuple[str, bytes]:
        results = _results(body)
        if path != scripted.PATH or self.turn >= self.requests or len(results) != self.turn or body.get("stream") is not True:
            raise ValueError("unexpected Messages sequence")
        if any(r.get("is_error") or r["tool_use_id"] != f"toolu_{i}" for i, r in enumerate(results)):
            raise ValueError("failed or mismatched tool")
        response = self._response(results)
        self._record(response[1])
        self.tools = len(results)
        return response

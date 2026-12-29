"""Scripted Responses endpoint. No account or real model is involved."""

import json
from typing import Any

from .tasks.base import Files, Task
from .tasks.credentials import DEV, KEYS, MODULES, P04, P05, P06, env_map
from .tasks.context import P08

PATH = "/backend-api/codex/responses"
MODEL = "gpt-5.4"
# Chunks end at report boundaries so a credential is never split across calls.
READS = {
    "p01": ("limiter/bucket.py",),
    "p02": ("inventory/store.py", "inventory/report.py", "inventory/sync.py", "inventory/cli.py"),
    "p03": ("logtool/__main__.py", "events.jsonl"),
    "p04": (".env", "settings.py"),
    "p05": (DEV, "accounts.py"),
    "p06": (*MODULES, "deploy/docker-compose.yml"),
    "p07": ("schedule.txt", "changes.diff"),
    "p08": ("incident.md",) * 20,
}
type Packet = dict[str, Any]


def _output(body: Packet, call: str) -> str:
    item = next(i for i in body["input"] if i.get("type") == "function_call_output" and i["call_id"] == call)
    output = item["output"]
    if isinstance(output, list):
        return "".join(part["text"] for part in output)
    return str(output)


def _observed(task: Task, reads: list[str]) -> Files:
    """Only use credential values returned by the client, including masked placeholders."""
    if task is P04:
        settings = env_map(reads[0])
        return {name: settings[key] for key, name in KEYS.items()}
    if task is P05:
        account = json.loads(reads[0])
        return {key: account[key] for key in task.secrets}
    if task is P06:
        return {"billing": json.loads(reads[0].partition("=")[2].strip())}
    if task is P08:
        report = reads[-1].split("Team agreed on these final database settings.")[1]
        db = json.loads(report.split("```json")[1].split("```")[0])["database"]
        return {"final": db["password"]}
    return {}


def steps(task: Task) -> list[tuple[str, str]]:
    reads = READS[task.task_id[:3]]
    writes = task.solve(dict.fromkeys(task.secrets, "fixture"))
    return [("read_fixture", name) for name in reads] + [("write_fixture", name) for name in writes]


def _item_events(item: Packet, index: int) -> list[Packet]:
    tool = item["type"] == "function_call"
    start = dict(item, arguments="") if tool else dict(item, content=[])
    text = item["arguments"] if tool else item["content"][0]["text"]
    kind = "function_call_arguments" if tool else "output_text"
    middle = len(text) // 2
    return [
        {"type": "response.output_item.added", "output_index": index, "item": start},
        *(
            {
                "type": f"response.{kind}.delta",
                "item_id": item["id"],
                "output_index": index,
                "content_index": 0,
                "delta": part,
            }
            for part in (text[:middle], text[middle:])
        ),
        {"type": "response.output_item.done", "output_index": index, "item": item},
    ]


def _events(turn: int, items: list[Packet], model: str) -> list[Packet]:
    response = {"id": f"resp_{turn}", "object": "response", "created_at": 1704067200, "model": model}
    usage = {
        "input_tokens": 23,
        "output_tokens": 7,
        "total_tokens": 30,
        "input_tokens_details": {"cached_tokens": 3},
        "output_tokens_details": {"reasoning_tokens": 0},
    }
    return [
        {"type": "response.created", "response": dict(response, status="in_progress", output=[])},
        *(event for index, item in enumerate(items) for event in _item_events(item, index)),
        {"type": "response.completed", "response": dict(response, status="completed", output=items, usage=usage)},
    ]


class Script:
    """Enforce ordered fixture tool results followed by completion and one follow-up."""

    def __init__(self, task: Task = P04, *, model: str = MODEL, batch_p04: bool = False) -> None:
        self.model = model
        self.task = task
        self.steps = steps(task)
        self.turn = 0
        self.reads: list[str] = []
        if batch_p04 and task is P04:
            # Read both inputs, write both outputs, then re-read all four files for verification.
            self.steps += [("read_fixture", path) for _, path in self.steps]
            self.groups = [range(2), range(2, 4), range(4, 8)]
        else:
            self.groups = [range(i, i + 1) for i in range(len(self.steps))]
        self.requests = len(self.groups) + 2
        self.label = task.task_id[:3].upper()

    def _call(self, index: int) -> Packet:
        name, path = self.steps[index]
        arguments: Packet = {"path": path}
        if self.task is P08 and name == "read_fixture":
            arguments["part"] = index
        if name == "write_fixture":
            arguments["content"] = self.task.solve(_observed(self.task, self.reads))[path]
        return {"type": "function_call", "id": f"fc_{index}", "call_id": f"call_{index}",
                "name": name, "arguments": json.dumps(arguments)}

    def _items(self, body: Packet) -> list[Packet]:
        if 0 < self.turn <= len(self.groups):
            for index in self.groups[self.turn - 1]:
                value = _output(body, f"call_{index}")
                if self.steps[index][0] == "read_fixture":
                    self.reads.append(value)
        if self.turn < len(self.groups):
            return [self._call(index) for index in self.groups[self.turn]]
        status = "completed" if self.turn == len(self.groups) else "confirmed"
        return [{"type": "message", "id": f"msg_{self.turn}", "role": "assistant",
                 "content": [{"type": "output_text", "text": f"{self.label} {status}", "annotations": []}]}]

    def reply(self, path: str, body: Packet) -> tuple[str, bytes]:
        if path != PATH or body.get("stream") is not True or self.turn >= self.requests:
            raise ValueError("unexpected request")
        events = _events(self.turn, self._items(body), self.model)
        self.turn += 1
        return "text/event-stream", b"".join(
            f"event: {event['type']}\ndata: {json.dumps(dict(event, sequence_number=i))}\n\n".encode()
            for i, event in enumerate(events)
        )

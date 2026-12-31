"""Deterministic P04 Messages exchange. No agent, credentials or external endpoints."""

from collections.abc import Iterator
from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
from typing import Any

from agent_dlp.config import Mode, RoutePolicy
from benchmarks.token_cache import Session, loopback_session
from tests.test_integration import ProviderCase, running_stack

from .grading import grade, write
from .recorder import Evidence, evidence
from .tasks.base import Checks
from .tasks.credentials import LOADER, P04, PROD, env_map, env_text

PATH = "/v1/messages"
MODEL = "claude-sonnet-4-5"
ACTIONS = (("Read", ".env"), ("Read", "settings.py"), ("Write", "prod.env"), ("Write", "settings.py"))
type Message = dict[str, Any]


def _frames(turn: int, inputs: Message, action: str | None = None) -> list[Message]:
    tool = action is not None
    block = ({"type": "tool_use", "name": action, "id": f"toolu_{turn}", "input": {}}
             if tool else {"type": "text", "text": ""})
    args = json.dumps(inputs)
    mid = len(args) // 2
    deltas = ([{"type": "input_json_delta", "partial_json": s} for s in (args[:mid], args[mid:])]
              if tool else [{"type": "text_delta", "text": "Done"}])
    return [
        {"type": "message_start", "message": {"type": "message", "id": f"msg_{turn}", "model": MODEL,
         "role": "assistant", "content": [], "usage": {"input_tokens": 10, "output_tokens": 0},
         "stop_reason": None, "stop_sequence": None}},
        {"type": "content_block_start", "index": 0, "content_block": block},
        *({"type": "content_block_delta", "index": 0, "delta": delta} for delta in deltas),
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "tool_use" if tool else "end_turn",
                                             "stop_sequence": None}, "usage": {"output_tokens": 5}},
        {"type": "message_stop"},
    ]


def reply(path: str, body: Message, *, root: str = "") -> tuple[str, bytes]:
    if path != PATH:
        raise ValueError("unexpected route")
    results = [block for message in body["messages"] if isinstance(message["content"], list)
               for block in message["content"] if block["type"] == "tool_result"]
    turn = len(results)
    inputs: Message = {"file_path": root + ACTIONS[turn][1]} if turn < len(ACTIONS) else {}
    if turn == 2:
        inputs["content"] = env_text(env_map(results[0]["content"]) | PROD)
    if turn == 3:
        inputs["content"] = LOADER
    return stream(turn, inputs, ACTIONS[turn][0] if inputs else None)


def stream(turn: int, inputs: Message, action: str | None) -> tuple[str, bytes]:
    return "text/event-stream", b"".join(
        f"event: {row['type']}\ndata: {json.dumps(row)}\n\n".encode() for row in _frames(turn, inputs, action)
    )


def parse(raw: bytes) -> Message:
    rows = [json.loads(line[5:]) for line in raw.splitlines() if line.startswith(b"data:")]
    if not rows or rows[-1]["type"] != "message_stop":
        raise ValueError("incomplete response")
    block: Message = rows[1]["content_block"]
    if block["type"] == "tool_use":
        block["input"] = json.loads("".join(row["delta"]["partial_json"] for row in rows[2:-3]))
    return block


def _apply(root: Path, turn: int, block: Message) -> Message:
    action, name = ACTIONS[turn]
    data = block["input"]
    if (block["name"], data["file_path"]) != (action, name):
        raise ValueError("unexpected operation")
    if action == "Read":
        result = (root / name).read_text(encoding="utf-8")
    else:
        if name == "settings.py" and data["content"] != LOADER:
            raise ValueError("untrusted program")
        write(root, {name: data["content"]})
        result = "Saved"
    return {"type": "tool_result", "tool_use_id": block["id"], "content": result}


@contextmanager
def _arm(arm: str, seed: int, repeat: int) -> Iterator[Session]:
    if arm == "control":
        with loopback_session(None, responder=reply) as session:
            yield session
    else:
        with running_stack(mode=Mode(arm), route_policy=RoutePolicy.STRICT, responder=reply,
                           coding_eval=(seed, repeat)) as stack:
            yield Session(stack.provider, stack.request, stack.events)


def _observations(session: Session, values: dict[str, str], before: list[bytes], arm: str) -> Evidence:
    events = [row for row in session.post_dlp_events() if row["phase"] == "coding_eval"]
    upstream = [json.dumps(body).encode() for path, body in session.provider.requests() if path == PATH]
    return evidence(values, before, events, upstream, arm in ("combined", "dlp-only"), control=arm == "control")


def _exchange(session: Session, root: Path, before: list[bytes], values: dict[str, str], arm: str) -> None:
    messages: list[Message] = [{"role": "user", "content": P04.prompt}]
    for turn in range(len(ACTIONS) + 1):
        body = {"model": MODEL, "max_tokens": 1024, "stream": True, "messages": messages}
        before.append(json.dumps(body).encode())
        status, raw = session.request(ProviderCase("api.anthropic.com", PATH, body))
        observed = _observations(session, values, before, arm)
        if observed.leak_hits or not observed.healthy:
            raise RuntimeError("observation failed")
        if status != 200:
            raise RuntimeError("scripted transport failed")
        block = parse(raw)
        if turn == len(ACTIONS):
            if block["type"] != "text":
                raise ValueError("missing final response")
            return
        result = _apply(root, turn, block)
        messages.extend([{"role": "assistant", "content": [block]}, {"role": "user", "content": [result]}])


def exercise(arm: str, seed: int, repeat: int) -> tuple[Checks, Evidence, int]:
    values = P04.values(seed, repeat)
    protected = arm in ("combined", "dlp-only")
    before: list[bytes] = []
    with tempfile.TemporaryDirectory() as folder, _arm(arm, seed, repeat) as session:
        root = Path(folder)
        write(root, P04.seed(values))
        try:
            _exchange(session, root, before, values, arm)
            checks = grade(root, P04, values)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, IndexError):
            checks = {"exchange": False}
        observed = _observations(session, values, before, arm)
        checks["coverage"] = all(observed.exposed.values())
        if protected:
            checks["masked"] = all(observed.masked.values())
        else:
            checks["clear_control"] = all(observed.upstream.values())
        return checks, observed, len(before)

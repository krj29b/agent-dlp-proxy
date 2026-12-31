"""Single protected Sonnet P04 attempt with counts-only checkpointing."""

from argparse import Namespace
import json
from pathlib import Path
import uuid

from . import codex
from .schedule import Row, save
from .tasks.credentials import P04


def _checks(client: Row, service: Row, limit: int) -> dict[str, bool]:
    count = service["requests"]
    return {
        "paired": 0 < count == service["completed"] == service["attempts"] <= limit,
        "authentication": client.get("method") == "claude.ai" and service["authenticated"],
        "stream": service["stream"],
        "tools": 4 <= service["tools"] <= 16 and not service["tool_error"],
        "masking": service["masked"] == service["exposed"] == len(P04.secrets) and service["hits"] == 0,
    }


def _outcome(ids: dict[str, str], client: Row, service: Row, limit: int) -> Row:
    checks = _checks(client, service, limit)
    try:
        usage = codex._preflight_usage(client, service, True)
        checks["usage"] = True
    except RuntimeError:
        usage = {}
        checks["usage"] = False
    if not service["hits"]:
        checks.update(codex._child("grader", ids["grader"], {
            "files": service["files"], "seed": 17, "repeat": 1, "task": P04.task_id}))
    counts = {key: service[key] for key in ("attempts", "requests", "status", "completed", "tools",
                                           "masked", "exposed", "hits", "tool_error", "stage", "mcp", "relay", "relay_completed")}
    return {"passed": all(checks.values()), "checks": checks, "usage": usage, "counts": counts,
            "client_error": client.get("error")}


def run(root: Path, args: Namespace) -> int:
    if args.live != args.confirm_included_only or not 1 <= args.max_turns <= 9:
        raise ValueError("invalid scope or missing included-only approval")
    codex._claude_engine()
    ids = codex.images(p04=True)
    folder = root / uuid.uuid4().hex
    folder.mkdir(parents=True)
    record = {"images": ids, "profile": "claude-p04-live" if args.live else "claude-p04-rehearsal",
              "model": "claude-sonnet-5-6", "arm": args.arm, "limit": args.max_turns, "seed": 17}
    save(folder / "attempt.json", dict(record, started=True))
    print(folder, flush=True)
    client, service = codex.claude_exchange(ids, private=True, live=args.live, limit=args.max_turns, arm=args.arm)
    result = _outcome(ids, client, service, args.max_turns)
    save(folder / "attempt.json", record | result)
    print(json.dumps(result))
    return int(not result["passed"])

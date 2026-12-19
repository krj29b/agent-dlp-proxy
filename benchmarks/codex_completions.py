"""Opt-in projection of one ephemeral Codex JSON stream into replay v1."""

import argparse
import hmac
import json
import secrets
import sys
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import BinaryIO

from .session_schema import MAX_BYTES, MAX_RECORDS, Row, local, require


def _object(pairs: list[tuple[str, object]]) -> Row:
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def _identity(value: object, key: bytes, domain: bytes) -> str:
    require(isinstance(value, str) and 0 < len(value) <= 256)
    return hmac.digest(key, domain + str(value).encode(), "sha256").hex()


def _completion(item: Row) -> tuple[str, str] | None:
    if item["type"] == "tool_call":
        name = item.get("tool")
        require(isinstance(name, str) and bool(name))
        family = "shell" if name in ("exec_command", "shell_command") else "tool"
        return family, "unknown"
    if item["type"] == "command_execution":
        return "shell", _command_outcome(item.get("status"), item.get("exit_code"))
    return None


def _command_outcome(status: object, code: object) -> str:
    if type(code) is int and code >= 0:
        if code == 0 and status == "completed":
            return "success"
        if code and status == "failed":
            return "failure"
    return "unknown"


def _events(source: BinaryIO) -> Iterator[Row]:
    # Read a bounded stream and validate it fully before opening any output.
    raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        # Allow a piped producer to finish even when the export is rejected.
        while source.read(65536):
            pass
        raise ValueError("input limit")
    for index, line in enumerate(raw.split(b"\n")):
        if not line.strip():
            continue
        require(index < MAX_RECORDS)
        event = json.loads(line.decode("utf-8"), object_pairs_hook=_object)
        require(isinstance(event, dict))
        yield event


def _exec_rows(events: Iterator[Row], key: bytes) -> Iterator[Row]:
    start = next(events, {})
    require(start.get("type") == "thread.started")
    session = _identity(start["thread_id"], key, b"session:")
    for event in events:
        require(
            isinstance(event.get("type"), str) and event["type"] != "thread.started"
        )
        if event["type"] != "item.completed":
            continue
        item = event["item"]
        require(isinstance(item, dict))
        if not (completion := _completion(item)):
            continue
        eid = _identity(item["id"], key, b"event:")
        family, outcome = completion
        yield {
            "session_id": session,
            "event_id": eid,
            "tool_family": family,
            "outcome": outcome,
        }


def _app_completion(item: Row) -> tuple[str, str] | None:
    status = item.get("status")
    if item["type"] == "commandExecution":
        return "shell", _command_outcome(status, item.get("exitCode"))
    if item["type"] != "dynamicToolCall":
        return None
    if status == "completed" and item.get("success") is True:
        return "dynamic", "success"
    if status == "failed" and item.get("success") is False:
        return "dynamic", "failure"
    return "dynamic", "unknown"


def _utc(milliseconds: object) -> str:
    if type(milliseconds) is not int or not 0 <= milliseconds < 253402300800000:
        raise ValueError("invalid timestamp")
    return (
        datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=milliseconds)
    ).isoformat()


def _app_rows(events: Iterator[Row], key: bytes) -> Iterator[Row]:
    start = next(events, {})
    require(start.get("method") == "thread/started")
    thread = start["params"]["thread"]
    require(isinstance(thread, dict) and thread.get("ephemeral") is True)
    session = _identity(thread["id"], key, b"session:")
    for event in events:
        require(event.get("method") == "item/completed")
        params = event["params"]
        require(params["threadId"] == thread["id"])
        item = params["item"]
        require(isinstance(item, dict))
        if not (completion := _app_completion(item)):
            continue
        turn = _identity(params["turnId"], key, b"turn:")
        yield {
            "session_id": session,
            "event_id": _identity(item["id"], key, turn.encode()),
            "completed_at": _utc(params["completedAtMs"]),
            "tool_family": completion[0],
            "outcome": completion[1],
        }


def collect(source: BinaryIO, *, app_server: bool = False) -> bytes:
    """Project exec JSON or selected app-server notifications from a single session."""
    project = _app_rows if app_server else _exec_rows
    rows: dict[str, Row] = {}
    for row in project(_events(source), secrets.token_bytes(32)):
        eid = row["event_id"]
        if eid in rows:
            require(rows[eid] == row)
        else:
            rows[eid] = row
    require(bool(rows))
    return b"".join(
        json.dumps({"schema_version": 1, "sequence": i, **row}).encode() + b"\n"
        for i, row in enumerate(rows.values(), 1)
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--collect", action="store_true", required=True)
    parser.add_argument("--source", choices=("exec", "app-server"), default="exec")
    parser.add_argument(
        "--output", required=True, help="New file in a private local directory"
    )
    args = parser.parse_args(argv)
    try:
        path = local(args.output)
        data = collect(sys.stdin.buffer, app_server=args.source == "app-server")
        with path.open("xb") as target:
            target.write(data)
    except (KeyError, ValueError, TypeError, RecursionError, OSError):
        print("Cannot export Codex completions.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

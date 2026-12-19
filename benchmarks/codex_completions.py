"""Opt-in projection of one ephemeral Codex JSON stream into replay v1."""

import argparse
import hmac
import json
import secrets
import sys
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import BinaryIO, Literal

from .session_schema import MAX_BYTES, MAX_RECORDS, Row, count, local, require


@dataclass(frozen=True, repr=False)
class NativeRead:
    """Verified contiguous bytes returned unchanged, with an exclusive stop."""

    resource: str
    revision: str
    context: str
    start: int
    stop: int
    purpose: Literal["normal", "verification"]


@dataclass(frozen=True, repr=False)
class NativeTest:
    """Verified test execution. A passing test has no failure identity."""

    operation: str
    state: str
    failure: str | None
    retry_kind: Literal["manual", "automatic"] | None = None
    results: Mapping[str, bool] | None = None


@dataclass(frozen=True, repr=False)
class NativeEdit:
    """Independently confirmed successful edit."""

    operation: str
    resource: str | None = None


type CommandRef = tuple[str, str, str]  # Thread, turn and item, in memory only.
type Observation = NativeRead | NativeTest | NativeEdit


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


def _progress(results: Mapping[str, bool], outcome: str, key: bytes) -> Row:
    """Project complete, independently checked case results without exporting case IDs."""
    require(0 < len(results) <= MAX_RECORDS)
    cases: list[tuple[str, bool]] = []
    for case, passed in results.items():
        require(type(passed) is bool)
        cases.append((_identity(case, key, b"case:"), passed))
    cases.sort()
    require(all(passed for _, passed in cases) == (outcome == "success"))
    return {
        "suite_id": hmac.digest(
            key, b"suite:" + b"".join(case.encode() for case, _ in cases), "sha256"
        ).hex(),
        "progress_id": hmac.digest(
            key, b"results:" + json.dumps(cases).encode(), "sha256"
        ).hex(),
    }


def _verified_fields(observation: Observation, outcome: str, key: bytes) -> Row:
    if isinstance(observation, NativeTest):
        require(outcome == ("success" if observation.failure is None else "failure"))
        fields: Row = {
            "tool_family": "test",
            "operation_id": _identity(observation.operation, key, b"test:"),
            "state_id": _identity(observation.state, key, b"state:"),
        }
        if observation.failure is not None:
            fields["failure_id"] = _identity(observation.failure, key, b"failure:")
        if observation.results is not None:
            fields.update(_progress(observation.results, outcome, key))
        if observation.retry_kind is not None:
            require(observation.retry_kind in ("manual", "automatic"))
            fields["retry_kind"] = observation.retry_kind
        return fields
    require(outcome == "success")
    if isinstance(observation, NativeEdit):
        edit: Row = {
            "tool_family": "edit",
            "operation_id": _identity(observation.operation, key, b"edit:"),
        }
        if observation.resource is not None:
            edit["resource_id"] = _identity(observation.resource, key, b"resource:")
        return edit
    if not isinstance(observation, NativeRead):
        raise ValueError("invalid observation")
    require(observation.purpose in ("normal", "verification"))
    start, stop = count(observation.start), count(observation.stop)
    require(start < stop)
    return {
        "tool_family": "read",
        "resource_id": _identity(observation.resource, key, b"resource:"),
        "revision_id": _identity(observation.revision, key, b"revision:"),
        "context_id": _identity(observation.context, key, b"context:"),
        "range_id": _identity(f"{start}:{stop}", key, b"range:"),
        "output_bytes": stop - start,
        "purpose": observation.purpose,
    }


def _app_rows(
    events: Iterator[Row], key: bytes, observations: Mapping[CommandRef, Observation]
) -> Iterator[Row]:
    start = next(events, {})
    require(start.get("method") == "thread/started")
    thread = start["params"]["thread"]
    require(isinstance(thread, dict) and thread.get("ephemeral") is True)
    session = _identity(thread["id"], key, b"session:")
    unmatched = set(observations)
    for event in events:
        require(event.get("method") == "item/completed")
        params = event["params"]
        require(params["threadId"] == thread["id"])
        item = params["item"]
        require(isinstance(item, dict))
        if not (completion := _app_completion(item)):
            continue
        turn = _identity(params["turnId"], key, b"turn:")
        row = {
            "session_id": session,
            "event_id": _identity(item["id"], key, turn.encode()),
            "completed_at": _utc(params["completedAtMs"]),
            "tool_family": completion[0],
            "outcome": completion[1],
        }
        ref = (thread["id"], params["turnId"], item["id"])
        if ref in observations:
            require(item["type"] == "commandExecution")
            row.update(_verified_fields(observations[ref], completion[1], key))
            unmatched.discard(ref)
        yield row
    require(not unmatched)


def collect(
    source: BinaryIO,
    *,
    app_server: bool = False,
    observations: Mapping[CommandRef, Observation] | None = None,
) -> bytes:
    """Join independently verified app-server evidence, never fields in raw tool output."""
    if observations is not None:
        require(app_server and len(observations) <= MAX_RECORDS)
    events, key = _events(source), secrets.token_bytes(32)
    projected = (
        _app_rows(events, key, observations or {})
        if app_server
        else _exec_rows(events, key)
    )
    rows: dict[str, Row] = {}
    for row in projected:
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

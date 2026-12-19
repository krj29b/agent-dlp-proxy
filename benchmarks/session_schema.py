"""Bounded local readers and v1 session replay validation."""

import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

type Row = dict[str, Any]
MAX_RECORDS = 20_000
MAX_BYTES = 16 * 1024 * 1024
OUTCOMES = (
    "protected",
    "blocked",
    "unsupported",
    "unmapped_allowed",
    "unmapped_blocked",
    "rejected",
    "compression-only",
)
IDS = (
    "operation_id",
    "failure_id",
    "state_id",
    "suite_id",
    "progress_id",
    "resource_id",
    "revision_id",
    "range_id",
    "context_id",
)


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("invalid evidence")


def count(value: Any) -> int:
    require(type(value) is int and 0 <= value < 2**63)
    return value


def identifier(value: Any) -> str:
    require(
        isinstance(value, str) and bool(re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", value))
    )
    return value


def timestamp(value: Any) -> datetime:
    require(isinstance(value, str) and value.endswith(("Z", "+00:00")))
    result = datetime.fromisoformat(value)
    require(result.utcoffset() == timedelta(0))
    return result


def local(name: str) -> Path:
    require(not name.replace("\\", "/").startswith("//") and "://" not in name)
    return Path(name)


def _unique(items: list[tuple[str, Any]]) -> Row:
    row = dict(items)
    require(len(row) == len(items))
    return row


def _parse(data: bytes) -> Row:
    row = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    require(isinstance(row, dict) and count(row["schema_version"]) == 1)
    return row


def load(name: str | None, *, single: bool = False) -> tuple[list[Row], bool]:
    if not name:
        return [], False
    rows: list[Row] = []
    remaining = MAX_BYTES
    with local(name).open("rb") as stream:
        if single:
            data = stream.read(MAX_BYTES + 1)
            require(len(data) <= MAX_BYTES)
            return [_parse(data)], False
        while line := stream.readline(65537):
            remaining -= len(line)
            if remaining < 0 or len(rows) == MAX_RECORDS or len(line) > 65536:
                require(bool(rows))
                return rows, True
            if line.strip():
                rows.append(_parse(line))
    require(bool(rows))
    return rows, False


def _tool(row: Row) -> Row:
    result: Row = {
        "event_id": identifier(row["event_id"]),
        "sequence": count(row["sequence"]),
        "tool_family": identifier(row["tool_family"]),
        "outcome": row["outcome"],
    }
    require(result["outcome"] in ("success", "failure", "unknown"))
    for key in IDS:
        if key in row:
            result[key] = identifier(row[key])
    for key in ("output_tokens", "output_bytes"):
        if key in row:
            result[key] = count(row[key])
    if "completed_at" in row:
        result["completed_at"] = timestamp(row["completed_at"])
    return result


def _normalize(row: Row) -> Row:
    result = _tool(row)
    if "progress_id" in row or "suite_id" in row:
        require(result["tool_family"] == "test")
        require("progress_id" in row and "suite_id" in row)
    for key, choices in (
        ("retry_kind", ("automatic", "manual")),
        ("purpose", ("polling", "verification", "flaky_probe", "normal")),
        ("token_source", ("measured", "estimated")),
    ):
        if key in row:
            require(row[key] in choices)
            result[key] = row[key]
    require(("output_tokens" in row) == ("token_source" in row))
    return result


def replay(rows: list[Row]) -> tuple[list[Row], list[str]]:
    by_id: dict[str, Row] = {}
    seen: set[int] = set()
    for raw in rows:
        row = _normalize(raw)
        key = row["event_id"]
        if key in by_id:
            require(by_id[key] == row)
            continue
        require(row["sequence"] not in seen)
        seen.add(row["sequence"])
        by_id[key] = row
    events = sorted(by_id.values(), key=lambda event: event["sequence"])
    gaps = []
    for index, event in enumerate(events):
        if index and events[index - 1]["sequence"] + 1 != event["sequence"]:
            event["gap"] = True
            gaps = ["Sequence gap in tool completions"]
        event["label"] = f"E{event['sequence']}"
    return events, gaps

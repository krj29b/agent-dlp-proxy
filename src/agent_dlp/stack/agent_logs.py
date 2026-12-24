"""Local agent token-usage readers for Claude Code, Codex CLI, and OpenCode."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import closing
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from agent_dlp.dlp.usage import UsageSnapshot, extract_usage, telemetry_model
from agent_dlp.stack.telemetry_diff import add_snapshot, as_int, empty_bucket, enrich_bucket

MAX_SCAN_LOG_FILES = 32


def _parse_iso_timestamp(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string into a UTC datetime, or return None."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _in_window(ts: datetime | None, started_at: datetime, ended_at: datetime) -> bool:
    """Return True if timestamp is missing or falls within the padded session window."""
    if ts is None:
        return True
    return (started_at - timedelta(seconds=2)) <= ts <= (ended_at + timedelta(seconds=5))


def _recent_jsonl_files(root: Path, *, started_ts: float) -> list[Path]:
    """Find up to MAX_SCAN_LOG_FILES JSONL files under root modified near or after started_ts."""
    if not root.is_dir():
        return []
    candidates: list[tuple[float, Path]] = []
    try:
        for path in root.rglob("*.jsonl"):
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            if mtime >= started_ts - 2.0:
                candidates.append((mtime, path))
    except OSError:
        return []
    candidates.sort(key=lambda item: item[0], reverse=True)
    return [path for _, path in candidates[:MAX_SCAN_LOG_FILES]]


def _iter_jsonl(path: Path) -> Iterable[dict[str, Any]]:
    """Yield parsed JSON object records from a JSONL file, skipping malformed lines."""
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict):
                    yield record
    except OSError:
        return


def _aggregate_snapshots(snapshots: Iterable[UsageSnapshot]) -> tuple[dict[str, int | float], dict[str, dict[str, int | float]]]:
    """Aggregate usage snapshots into enriched total and sorted per-model buckets."""
    total = empty_bucket()
    by_model_raw: dict[str, dict[str, int]] = {}
    for snap in snapshots:
        if not snap.has_tokens:
            continue
        add_snapshot(total, snap)
        model_key = telemetry_model(snap.model)
        add_snapshot(by_model_raw.setdefault(model_key, empty_bucket()), snap)
    by_model = {model: enrich_bucket(bucket) for model, bucket in sorted(by_model_raw.items())}
    return enrich_bucket(total), by_model


def _pinned_files(transcript_paths: Sequence[Path] | None) -> list[Path]:
    """Filter caller-supplied transcript paths down to existing regular files."""
    return [path for path in (transcript_paths or ()) if path.is_file()]


def _usage_summary(source: str, files_matched: int, snapshots: Iterable[UsageSnapshot]) -> dict[str, Any]:
    """Build the standardized agent log usage summary dictionary."""
    total, by_model = _aggregate_snapshots(snapshots)
    return {
        "source": source if files_matched else "unavailable",
        "files_matched": files_matched,
        "total": total,
        "by_model": by_model,
    }


def _claude_message_id(record: Mapping[str, Any], index: int) -> str:
    """Derive a deduplication key for a Claude JSONL record from requestId or message id."""
    req_id = record.get("requestId")
    if isinstance(req_id, str) and req_id:
        return req_id
    message = record.get("message")
    if isinstance(message, Mapping):
        msg_id = message.get("id")
        if isinstance(msg_id, str) and msg_id:
            return msg_id
    return f"_row_{index}"


def _collect_claude_file(
    path: Path, *, started_at: datetime, ended_at: datetime, by_id: dict[str, UsageSnapshot],
) -> bool:
    """Parse one Claude JSONL transcript into ``by_id``, returning True if any usage matched."""
    file_hit = False
    for index, record in enumerate(_iter_jsonl(path)):
        if not _in_window(_parse_iso_timestamp(record.get("timestamp")), started_at, ended_at):
            continue
        snap = extract_usage(record)
        if not snap.has_tokens:
            continue
        file_hit = True
        key = _claude_message_id(record, index)
        prev = by_id.get(key)
        if prev is None or snap.output_tokens >= prev.output_tokens:
            by_id[key] = snap
    return file_hit


def _collect_claude_log_usage(
    *,
    home: Path | None,
    started_at: datetime,
    ended_at: datetime,
    transcript_paths: Sequence[Path] | None,
    session_id: str | None,
) -> dict[str, Any]:
    """Collect deduplicated token usage from Claude Code JSONL transcripts."""
    del session_id
    base_home = home if home is not None else Path.home()
    files = _pinned_files(transcript_paths) or _recent_jsonl_files(
        base_home / ".claude" / "projects", started_ts=started_at.timestamp(),
    )
    by_id: dict[str, UsageSnapshot] = {}
    matched_files = [
        path.name for path in files if _collect_claude_file(path, started_at=started_at, ended_at=ended_at, by_id=by_id)
    ]
    return _usage_summary("claude_jsonl", len(matched_files), by_id.values())


def _codex_event_usage(record: Mapping[str, Any], active_model: str) -> tuple[str, UsageSnapshot]:
    """Extract token usage and track the active model from a Codex JSONL event."""
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return active_model, extract_usage(record)
    model = payload.get("model")
    if isinstance(model, str) and model:
        active_model = model
    if payload.get("type") != "token_count":
        return active_model, extract_usage(payload)
    info = payload.get("info")
    raw_usage = info.get("last_token_usage") if isinstance(info, Mapping) else None
    if not isinstance(raw_usage, Mapping):
        return active_model, UsageSnapshot()
    return active_model, extract_usage({"model": active_model, "usage": raw_usage})


def _extract_codex_pair_fields(record: Mapping[str, Any], payload: Mapping[str, Any]) -> tuple[Any, Any, bool] | None:
    """Extract (per-call usage, cumulative usage, is_direct) from a Codex event."""
    if record.get("type") == "token_usage_record":
        return payload.get("usage"), payload.get("thread_token_usage"), True
    if payload.get("type") == "token_count" and isinstance(info := payload.get("info"), Mapping):
        return info.get("last_token_usage"), info.get("total_token_usage"), False
    return None


def _codex_pair_key(record: Mapping[str, Any]) -> tuple[str, bool] | None:
    """Identify mirrored usage by per-call and cumulative thread totals."""
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return None
    fields = _extract_codex_pair_fields(record, payload)
    if fields is None:
        return None
    usage, cumulative, direct = fields
    if not isinstance(usage, Mapping) or not isinstance(cumulative, Mapping) or not cumulative:
        return None
    return json.dumps([usage, cumulative], sort_keys=True), direct


def _codex_file_snapshots(path: Path, started_at: datetime, ended_at: datetime) -> list[UsageSnapshot]:
    """Read a Codex JSONL session file, deduplicating mirrored token_count/usage pairs."""
    snapshots: list[UsageSnapshot] = []
    pending: dict[tuple[str, bool], list[int]] = {}
    active_model = ""
    for record in _iter_jsonl(path):
        active_model, snap = _codex_event_usage(record, active_model)
        if not snap.has_tokens or not _in_window(_parse_iso_timestamp(record.get("timestamp")), started_at, ended_at):
            continue
        if pair := _codex_pair_key(record):
            key, direct = pair
            if matches := pending.get((key, not direct)):
                index = matches.pop()
                if not snapshots[index].model:
                    snapshots[index] = snap
                continue
            pending.setdefault(pair, []).append(len(snapshots))
        snapshots.append(snap)
    return snapshots


def _codex_session_files(home: Path, *, started_at: datetime, session_id: str | None) -> list[Path]:
    """Locate Codex JSONL session files matching ``session_id`` or recent activity."""
    root = home / ".codex" / "sessions"
    if not root.is_dir():
        return []
    if session_id:
        matched = sorted(
            (p for p in root.rglob("*.jsonl") if session_id in p.name),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if matched:
            return matched[:MAX_SCAN_LOG_FILES]
    return _recent_jsonl_files(root, started_ts=started_at.timestamp())


def _collect_codex_log_usage(
    *,
    home: Path | None,
    started_at: datetime,
    ended_at: datetime,
    transcript_paths: Sequence[Path] | None,
    session_id: str | None,
) -> dict[str, Any]:
    """Collect deduplicated token usage from Codex CLI JSONL session logs."""
    base_home = home if home is not None else Path.home()
    files = _pinned_files(transcript_paths) or _codex_session_files(
        base_home, started_at=started_at, session_id=session_id,
    )
    snapshots: list[UsageSnapshot] = []
    matched_files = 0
    for path in files:
        if file_snapshots := _codex_file_snapshots(path, started_at, ended_at):
            snapshots.extend(file_snapshots)
            matched_files += 1
    return _usage_summary("codex_jsonl", matched_files, snapshots)


def _opencode_db_path(home: Path | None) -> Path:
    """Resolve the OpenCode SQLite database path respecting XDG_DATA_HOME."""
    if home is not None:
        return home / ".local" / "share" / "opencode" / "opencode.db"
    xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
    data_root = Path(xdg_data).expanduser() if xdg_data else Path.home() / ".local" / "share"
    return data_root / "opencode" / "opencode.db"


def _opencode_record_usage(record: Mapping[str, Any]) -> UsageSnapshot:
    """Map an OpenCode session_message JSON record to a UsageSnapshot."""
    tokens = record.get("tokens")
    if not isinstance(tokens, Mapping):
        return UsageSnapshot()
    cache = tokens.get("cache")
    cache_map = cache if isinstance(cache, Mapping) else {}
    raw_model = record.get("model")
    model_id = raw_model.get("id") if isinstance(raw_model, Mapping) else raw_model
    model = model_id if isinstance(model_id, str) else ""
    return UsageSnapshot(
        model=model,
        uncached_input_tokens=max(0, as_int(tokens.get("input", 0))),
        cache_read_tokens=max(0, as_int(cache_map.get("read", 0))),
        cache_write_tokens=max(0, as_int(cache_map.get("write", 0))),
        output_tokens=max(0, as_int(tokens.get("output", 0))),
        reasoning_tokens=max(0, as_int(tokens.get("reasoning", 0))),
    )


def _parse_opencode_row(raw_data: Any) -> UsageSnapshot | None:
    """Decode one SQLite JSON column into a UsageSnapshot if it carries token counts."""
    if not isinstance(raw_data, str) or not raw_data:
        return None
    try:
        record = json.loads(raw_data)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, Mapping):
        return None
    snap = _opencode_record_usage(record)
    return snap if snap.has_tokens else None


def _opencode_db_snapshots(db_path: Path, *, started_at: datetime, ended_at: datetime) -> list[UsageSnapshot]:
    """Query OpenCode's SQLite database read-only for usage rows within the session window."""
    if not db_path.is_file():
        return []
    start_ms = int((started_at - timedelta(seconds=2)).timestamp() * 1000)
    end_ms = int((ended_at + timedelta(seconds=5)).timestamp() * 1000)
    snapshots: list[UsageSnapshot] = []
    try:
        with closing(sqlite3.connect(f"{db_path.as_uri()}?mode=ro", uri=True, timeout=1.0)) as conn:
            rows = conn.execute(
                "SELECT data FROM session_message WHERE time_created BETWEEN ? AND ?",
                (start_ms, end_ms),
            )
            for (raw_data,) in rows:
                if (snap := _parse_opencode_row(raw_data)) is not None:
                    snapshots.append(snap)
    except (OSError, sqlite3.Error):
        return []
    return snapshots


def _collect_opencode_log_usage(
    *,
    home: Path | None,
    started_at: datetime,
    ended_at: datetime,
    transcript_paths: Sequence[Path] | None,
    session_id: str | None,
) -> dict[str, Any]:
    """Collect aggregated token usage from the local OpenCode SQLite database."""
    del transcript_paths, session_id
    snapshots = _opencode_db_snapshots(_opencode_db_path(home), started_at=started_at, ended_at=ended_at)
    return _usage_summary("opencode_sqlite", 1 if snapshots else 0, snapshots)


type _LogCollector = Callable[..., dict[str, Any]]
_LOG_COLLECTORS: dict[str, _LogCollector] = {
    "claude": _collect_claude_log_usage,
    "codex": _collect_codex_log_usage,
    "opencode": _collect_opencode_log_usage,
}


def collect_agent_log_usage(
    agent: str,
    *,
    started_at: datetime,
    ended_at: datetime,
    home: Path | None = None,
    transcript_paths: Sequence[Path] | None = None,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Read numeric token usage from local agent logs or databases for the session window."""
    collector = _LOG_COLLECTORS.get(agent)
    if collector is None:
        return {
            "source": "unsupported",
            "files_matched": 0,
            "total": enrich_bucket(empty_bucket()),
            "by_model": {},
        }
    return collector(
        home=home,
        started_at=started_at,
        ended_at=ended_at,
        transcript_paths=transcript_paths,
        session_id=session_id,
    )

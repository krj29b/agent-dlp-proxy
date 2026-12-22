"""Per-session proxy delta reporting and local agent usage log cross-checks.

Computes before/after deltas for Headroom and DLP telemetry, reads numeric
token usage from local Claude, Codex, and OpenCode session logs, records
non-sensitive lifecycle hook metadata, and writes atomic JSON reports.
"""

import argparse
from collections.abc import Iterable, Mapping, Sequence
from contextlib import closing
from datetime import UTC, datetime, timedelta
import json
import math
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
from tempfile import NamedTemporaryFile
import tomllib
from typing import Any, Literal

from agent_dlp.config import ROOT
from agent_dlp.dlp.usage import USAGE_FIELDS, UsageSnapshot, extract_usage, telemetry_model, usage_by_model


REPORT_SCHEMA_VERSION = 1
type RouteProfile = Literal["built-in", "operator-route-pack"]
MAX_SCAN_LOG_FILES = 32
_MAX_HOOK_STDIN_BYTES = 65536
_HOOK_TYPE_BY_CLI = {
    "claude-stop": "claude_session_end",
    "codex-notify": "codex_notify",
}


def _as_int(value: Any) -> int:
    """Return value if it is a strict int (excluding bool), otherwise 0."""
    return value if type(value) is int else 0


def _empty_bucket() -> dict[str, int]:
    """Return a zero-initialized token usage counter dictionary."""
    return dict.fromkeys(USAGE_FIELDS, 0)


def _enrich_bucket(bucket: Mapping[str, Any]) -> dict[str, int | float]:
    """Clamp usage counters to non-negative ints and derive total input and hit rate."""
    out: dict[str, int | float] = {field: max(0, _as_int(bucket.get(field, 0))) for field in USAGE_FIELDS}
    total_in = int(out["uncached_input_tokens"]) + int(out["cache_read_tokens"]) + int(out["cache_write_tokens"])
    out["total_input_tokens"] = total_in
    out["cache_hit_rate_pct"] = round(int(out["cache_read_tokens"]) * 100.0 / total_in, 2) if total_in else 0.0
    return out


def _add_snapshot(bucket: dict[str, int], snap: UsageSnapshot) -> None:
    """Accumulate a single UsageSnapshot's counters into bucket in place."""
    bucket["calls"] += 1
    bucket["uncached_input_tokens"] += snap.uncached_input_tokens
    bucket["cache_read_tokens"] += snap.cache_read_tokens
    bucket["cache_write_tokens"] += snap.cache_write_tokens
    bucket["output_tokens"] += snap.output_tokens
    bucket["reasoning_tokens"] += snap.reasoning_tokens


def _diff_int_map(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, int]:
    """Return a sorted map of positive integer deltas between two counter mappings."""
    if not isinstance(after, Mapping):
        return {}
    prev = before if isinstance(before, Mapping) else {}
    result: dict[str, int] = {}
    for key, value in after.items():
        delta = max(0, _as_int(value) - _as_int(prev.get(key, 0)))
        if delta:
            result[str(key)] = delta
    return dict(sorted(result.items()))


def _diff_bucket(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, int | float]:
    """Compute a clamped delta between two usage buckets and enrich derived metrics."""
    prev = before if isinstance(before, Mapping) else {}
    curr = after if isinstance(after, Mapping) else {}
    raw = {field: max(0, _as_int(curr.get(field, 0)) - _as_int(prev.get(field, 0))) for field in USAGE_FIELDS}
    return _enrich_bucket(raw)


def _finite_number(value: Any) -> float | None:
    """Return value as a finite float (excluding bool), or None."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        return None
    return float(value)


def _opt_delta_int(prev: Mapping[str, Any], after: Mapping[str, Any], key: str) -> int | None:
    """Return the non-negative int delta for key, or None if after lacks a strict int."""
    val = after.get(key)
    if type(val) is not int:
        return None
    return max(0, val - _as_int(prev.get(key)))


def _delta_int(prev: Mapping[str, Any], after: Mapping[str, Any], key: str) -> int:
    """Return the non-negative integer delta for key, defaulting to 0 when absent."""
    return _opt_delta_int(prev, after, key) or 0


def _opt_delta_float(prev: Mapping[str, Any], after: Mapping[str, Any], key: str) -> float | None:
    """Return the non-negative float delta rounded to 6 decimals, or None if absent."""
    val = _finite_number(after.get(key))
    if val is None:
        return None
    return round(max(0.0, val - (_finite_number(prev.get(key)) or 0.0)), 6)


def _pct(part: int | None, rest: int | None) -> float | None:
    """Return ``part`` as a percentage of ``part + rest``; ``None`` when either is unknown or the sum is zero."""
    if part is None or rest is None or part + rest <= 0:
        return None
    return round(part * 100.0 / (part + rest), 2)


def _diff_headroom_cache(prev: Mapping[str, Any], after: Mapping[str, Any], tokens_saved: int) -> dict[str, Any]:
    """Compute delta prefix-cache and new-input compression metrics for Headroom."""
    new_input = _opt_delta_int(prev, after, "new_input_tokens")
    cache_read = _opt_delta_int(prev, after, "cache_read_tokens")
    cache_busts = _opt_delta_int(prev, after, "cache_busts")
    cache_savings_usd = _opt_delta_float(prev, after, "cache_savings_usd")
    return {
        "new_input_tokens": new_input,
        "new_input_savings_pct": _pct(tokens_saved, new_input),
        "cache_read_tokens": cache_read,
        "cache_hit_rate_pct": _pct(cache_read, new_input),
        "cache_busts": cache_busts,
        "cache_savings_usd": cache_savings_usd,
    }


def _pricing_outcome(tokens_saved: int, raw_saved_usd: float) -> tuple[float | None, str]:
    """Classify dollar savings as no_savings, priced, or unpriced."""
    if tokens_saved == 0:
        return 0.0, "no_savings"
    if raw_saved_usd > 0.0:
        return raw_saved_usd, "priced"
    return None, "unpriced"


def _diff_headroom_row(before: Mapping[str, Any] | None, after: Mapping[str, Any]) -> dict[str, Any]:
    """Compute delta counters, compression ratio, and pricing status for one Headroom row."""
    prev = before if isinstance(before, Mapping) else {}
    tokens_before = _delta_int(prev, after, "tokens_before")
    tokens_saved = _delta_int(prev, after, "tokens_saved")
    raw_saved_usd = _opt_delta_float(prev, after, "saved_usd") or 0.0
    saved_usd, pricing_status = _pricing_outcome(tokens_saved, raw_saved_usd)
    return {
        "source": after.get("source", ""),
        "requests": _delta_int(prev, after, "requests"),
        "compressed": _delta_int(prev, after, "compressed"),
        "tokens_before": tokens_before,
        "tokens_saved": tokens_saved,
        "compression_pct": round(tokens_saved * 100.0 / tokens_before, 2) if tokens_before else 0.0,
        "saved_usd": saved_usd,
        "pricing_status": pricing_status,
        **_diff_headroom_cache(prev, after, tokens_saved),
    }


def _diff_headroom(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Compute per-service and aggregate deltas between two Headroom stats snapshots."""
    if not isinstance(after, Mapping):
        return None
    prev_services = before.get("services", {}) if isinstance(before, Mapping) else {}
    services: dict[str, dict[str, Any]] = {}
    for name, item in after.get("services", {}).items():
        if not isinstance(item, Mapping):
            continue
        prev_item = prev_services.get(name) if isinstance(prev_services, Mapping) else None
        services[str(name)] = _diff_headroom_row(prev_item, item)
    prev_totals = before.get("totals") if isinstance(before, Mapping) else None
    after_totals = after.get("totals", {})
    totals = _diff_headroom_row(prev_totals, after_totals if isinstance(after_totals, Mapping) else {})
    totals.pop("source", None)
    return {"services": services, "totals": totals}


def _diff_endpoints(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, dict[str, int]]:
    """Compute sorted per-endpoint request, masked, and redaction count deltas."""
    if not isinstance(after, Mapping):
        return {}
    prev = before if isinstance(before, Mapping) else {}
    result: dict[str, dict[str, int]] = {}
    for endpoint, row in after.items():
        if not isinstance(row, Mapping):
            continue
        prev_row = prev.get(endpoint, {}) if isinstance(prev.get(endpoint), Mapping) else {}
        delta = {
            field: max(0, _as_int(row.get(field, 0)) - _as_int(prev_row.get(field, 0)))
            for field in ("requests", "masked", "redactions")
        }
        if any(delta.values()):
            result[str(endpoint)] = delta
    return dict(sorted(result.items()))


def _diff_restoration(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, Any]:
    """Compute delta counts for response restoration and fallback events."""
    prev = before if isinstance(before, Mapping) else {}
    curr = after if isinstance(after, Mapping) else {}
    raw_prev_fb = prev.get("fallbacks")
    raw_curr_fb = curr.get("fallbacks")
    prev_fb: Mapping[str, Any] = raw_prev_fb if isinstance(raw_prev_fb, Mapping) else {}
    curr_fb: Mapping[str, Any] = raw_curr_fb if isinstance(raw_curr_fb, Mapping) else {}
    return {
        "responses_json": max(0, _as_int(curr.get("responses_json", 0)) - _as_int(prev.get("responses_json", 0))),
        "responses_sse": max(0, _as_int(curr.get("responses_sse", 0)) - _as_int(prev.get("responses_sse", 0))),
        "placeholders_restored_total": max(
            0, _as_int(curr.get("placeholders_restored_total", 0)) - _as_int(prev.get("placeholders_restored_total", 0)),
        ),
        "fallbacks": {
            key: max(0, _as_int(curr_fb.get(key, 0)) - _as_int(prev_fb.get(key, 0)))
            for key in ("decode_error", "sse_abort", "output_limit")
        },
    }


def _detector_changed(before: Any, after: Any) -> bool | None:
    """Compare like identities only. Missing or mixed-schema endpoints are inconclusive."""
    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        return None
    key = "detector_digest" if "detector_digest" in before or "detector_digest" in after else "digest"
    if not before.get(key) or not after.get(key):
        return None
    return before[key] != after[key]


def _diff_dlp(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Compute session deltas between two DLP statistics snapshots."""
    if not isinstance(after, Mapping):
        return None
    prev = before if isinstance(before, Mapping) else {}
    prev_perf = prev.get("performance", {}) if isinstance(prev.get("performance"), Mapping) else {}
    curr_perf = after.get("performance", {}) if isinstance(after.get("performance"), Mapping) else {}
    return {
        "requests": max(0, _as_int(after.get("requests", 0)) - _as_int(prev.get("requests", 0))),
        "requests_with_redactions": max(
            0, _as_int(after.get("requests_with_redactions", 0)) - _as_int(prev.get("requests_with_redactions", 0)),
        ),
        "rejected": max(0, _as_int(after.get("rejected", 0)) - _as_int(prev.get("rejected", 0))),
        "rejected_by_reason": _diff_int_map(prev.get("rejected_by_reason"), after.get("rejected_by_reason")),
        "blocked": max(0, _as_int(after.get("blocked", 0)) - _as_int(prev.get("blocked", 0))),
        "blocked_by_status": _diff_int_map(prev.get("blocked_by_status"), after.get("blocked_by_status")),
        "unmapped_routes": _diff_int_map(prev.get("unmapped_routes"), after.get("unmapped_routes")),
        "secrets_total": max(0, _as_int(after.get("secrets_total", 0)) - _as_int(prev.get("secrets_total", 0))),
        "redactions_total": max(0, _as_int(after.get("redactions_total", 0)) - _as_int(prev.get("redactions_total", 0))),
        "normalized_detections": max(
            0, _as_int(after.get("normalized_detections", 0)) - _as_int(prev.get("normalized_detections", 0)),
        ),
        "normalization_incomplete": max(
            0, _as_int(after.get("normalization_incomplete", 0)) - _as_int(prev.get("normalization_incomplete", 0)),
        ),
        "encoded_detections": max(
            0, _as_int(after.get("encoded_detections", 0)) - _as_int(prev.get("encoded_detections", 0)),
        ),
        "encoded_scan_skipped": max(
            0, _as_int(after.get("encoded_scan_skipped", 0)) - _as_int(prev.get("encoded_scan_skipped", 0)),
        ),
        "by_kind": _diff_int_map(prev.get("by_kind"), after.get("by_kind")),
        "by_endpoint": _diff_endpoints(prev.get("by_endpoint"), after.get("by_endpoint")),
        "restoration": _diff_restoration(prev.get("restoration"), after.get("restoration")),
        "bytes_scanned_total": max(
            0, _as_int(curr_perf.get("bytes_scanned_total", 0)) - _as_int(prev_perf.get("bytes_scanned_total", 0)),
        ),
        "policy": after.get("policy"),
        "detector": after.get("detector"),
        "detector_changed": _detector_changed(prev.get("detector"), after.get("detector")),
        "vault_snapshot": after.get("vault"),
        "scan_latency_ms": curr_perf.get("scan_latency_ms"),
        "span_cache_snapshot": curr_perf.get("span_cache"),
    }


def _session_upstream_usage(curr: Mapping[str, Any] | None, scope_id: str | None) -> dict[str, Any] | None:
    """Extract session-scoped upstream usage when present for ``scope_id``."""
    if not isinstance(curr, Mapping) or not scope_id:
        return None
    sessions = curr.get("by_session")
    if not isinstance(sessions, Mapping):
        return None
    entry = sessions.get(scope_id)
    if not isinstance(entry, Mapping):
        return None
    raw_models = usage_by_model(entry.get("by_model"))
    by_model = {
        str(model): _enrich_bucket(bucket)
        for model, bucket in sorted(raw_models.items())
    }
    raw_total = entry.get("total")
    return {
        "scope": "session",
        "total": _enrich_bucket(raw_total if isinstance(raw_total, Mapping) else {}),
        "by_model": by_model,
    }


def _delta_model_usage(prev: Mapping[str, Any] | None, curr: Mapping[str, Any] | None) -> dict[str, dict[str, int | float]]:
    """Compute per-model upstream token deltas, omitting models with zero calls."""
    curr_models = usage_by_model(curr.get("by_model")) if isinstance(curr, Mapping) else {}
    prev_models = usage_by_model(prev.get("by_model")) if isinstance(prev, Mapping) else {}
    by_model: dict[str, dict[str, int | float]] = {}
    for model, bucket in sorted(curr_models.items()):
        diff = _diff_bucket(prev_models.get(model), bucket)
        if diff["calls"]:
            by_model[str(model)] = diff
    return by_model


def _extract_upstream_usage(
    before_dlp: Mapping[str, Any] | None,
    after_dlp: Mapping[str, Any] | None,
    *,
    scope_id: str | None,
) -> dict[str, Any]:
    """Prefer session-scoped upstream usage, falling back to stack-wide delta."""
    curr = after_dlp.get("upstream_usage") if isinstance(after_dlp, Mapping) else None
    prev = before_dlp.get("upstream_usage") if isinstance(before_dlp, Mapping) else None
    if (session_block := _session_upstream_usage(curr, scope_id)) is not None:
        return session_block
    return {
        "scope": "stack_delta",
        "total": _diff_bucket(
            prev.get("total") if isinstance(prev, Mapping) else None,
            curr.get("total") if isinstance(curr, Mapping) else None,
        ),
        "by_model": _delta_model_usage(prev, curr),
    }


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
    total = _empty_bucket()
    by_model_raw: dict[str, dict[str, int]] = {}
    for snap in snapshots:
        if not snap.has_tokens:
            continue
        _add_snapshot(total, snap)
        model_key = telemetry_model(snap.model)
        _add_snapshot(by_model_raw.setdefault(model_key, _empty_bucket()), snap)
    by_model = {model: _enrich_bucket(bucket) for model, bucket in sorted(by_model_raw.items())}
    return _enrich_bucket(total), by_model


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
    home: Path, *, started_at: datetime, ended_at: datetime, transcript_paths: Sequence[Path] | None = None,
) -> dict[str, Any]:
    """Collect deduplicated token usage from Claude Code JSONL transcripts."""
    pinned = [path for path in (transcript_paths or ()) if path.is_file()]
    files = pinned if pinned else _recent_jsonl_files(home / ".claude" / "projects", started_ts=started_at.timestamp())
    by_id: dict[str, UsageSnapshot] = {}
    matched_files = [
        path.name for path in files if _collect_claude_file(path, started_at=started_at, ended_at=ended_at, by_id=by_id)
    ]
    total, by_model = _aggregate_snapshots(by_id.values())
    return {
        "source": "claude_jsonl" if matched_files else "unavailable",
        "files_matched": len(matched_files),
        "total": total,
        "by_model": by_model,
    }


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
    if not isinstance(info, Mapping):
        return active_model, UsageSnapshot()
    raw_usage = info.get("last_token_usage")
    if not isinstance(raw_usage, Mapping):
        return active_model, UsageSnapshot()
    wrapped: dict[str, Any] = {"model": active_model, "usage": raw_usage}
    return active_model, extract_usage(wrapped)


def _codex_pair_key(record: Mapping[str, Any]) -> tuple[str, bool] | None:
    """Identify mirrored usage by per-call and cumulative thread totals."""
    payload = record.get("payload")
    if not isinstance(payload, Mapping):
        return None
    direct = record.get("type") == "token_usage_record"
    if direct:
        usage, cumulative = payload.get("usage"), payload.get("thread_token_usage")
    elif payload.get("type") == "token_count" and isinstance(info := payload.get("info"), Mapping):
        usage, cumulative = info.get("last_token_usage"), info.get("total_token_usage")
    else:
        return None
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
    home: Path,
    *,
    started_at: datetime,
    ended_at: datetime,
    transcript_paths: Sequence[Path] | None = None,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Collect deduplicated token usage from Codex CLI JSONL session logs."""
    pinned = [path for path in (transcript_paths or ()) if path.is_file()]
    files = pinned if pinned else _codex_session_files(home, started_at=started_at, session_id=session_id)
    snapshots: list[UsageSnapshot] = []
    matched_files: list[str] = []
    for path in files:
        if file_snapshots := _codex_file_snapshots(path, started_at, ended_at):
            snapshots.extend(file_snapshots)
            matched_files.append(path.name)
    total, by_model = _aggregate_snapshots(snapshots)
    return {
        "source": "codex_jsonl" if matched_files else "unavailable",
        "files_matched": len(matched_files),
        "total": total,
        "by_model": by_model,
    }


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
        uncached_input_tokens=max(0, _as_int(tokens.get("input", 0))),
        cache_read_tokens=max(0, _as_int(cache_map.get("read", 0))),
        cache_write_tokens=max(0, _as_int(cache_map.get("write", 0))),
        output_tokens=max(0, _as_int(tokens.get("output", 0))),
        reasoning_tokens=max(0, _as_int(tokens.get("reasoning", 0))),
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


def _collect_opencode_log_usage(db_path: Path, *, started_at: datetime, ended_at: datetime) -> dict[str, Any]:
    """Collect aggregated token usage from the local OpenCode SQLite database."""
    snapshots = _opencode_db_snapshots(db_path, started_at=started_at, ended_at=ended_at)
    total, by_model = _aggregate_snapshots(snapshots)
    return {
        "source": "opencode_sqlite" if snapshots else "unavailable",
        "files_matched": 1 if snapshots else 0,
        "total": total,
        "by_model": by_model,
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
    base_home = home if home is not None else Path.home()
    if agent == "claude":
        return _collect_claude_log_usage(
            base_home, started_at=started_at, ended_at=ended_at, transcript_paths=transcript_paths,
        )
    if agent == "codex":
        return _collect_codex_log_usage(
            base_home, started_at=started_at, ended_at=ended_at,
            transcript_paths=transcript_paths, session_id=session_id,
        )
    if agent == "opencode":
        return _collect_opencode_log_usage(_opencode_db_path(home), started_at=started_at, ended_at=ended_at)
    return {
        "source": "unsupported",
        "files_matched": 0,
        "total": _enrich_bucket(_empty_bucket()),
        "by_model": {},
    }


def _project_version(root: Path) -> str | None:
    """Read the package version from ``pyproject.toml``, returning None on error."""
    try:
        metadata = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        version = metadata["project"]["version"]
    except (OSError, UnicodeError, tomllib.TOMLDecodeError, KeyError, TypeError):
        return None
    return version if isinstance(version, str) and version else None


def _git_output(root: Path, *args: str) -> str | None:
    """Run a read-only Git query against ``root`` and return stdout, or None if unavailable."""
    git_bin = shutil.which("git")
    git_entry = root / ".git"
    if not git_bin or not (git_entry.exists() or git_entry.is_symlink()):
        return None
    try:
        result = subprocess.run(  # noqa: S603
            [git_bin, "-C", str(root), *args],
            capture_output=True, encoding="utf-8", errors="replace", timeout=2.0, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def route_profile_for(routes_files: Sequence[Path]) -> RouteProfile:
    """Label the active route set without exposing operator route-pack paths."""
    return "operator-route-pack" if routes_files else "built-in"


def collect_provenance(*, route_profile: RouteProfile, root: Path | None = None) -> dict[str, Any]:
    """Collect non-sensitive runtime provenance (version, Git HEAD, dirty status, route profile)."""
    repo_root = root if root is not None else ROOT
    sha = _git_output(repo_root, "rev-parse", "--short=12", "HEAD")
    porcelain = _git_output(repo_root, "status", "--porcelain")
    return {
        "agent_dlp_version": _project_version(repo_root),
        "git_commit": sha.strip() if sha and sha.strip() else None,
        "git_dirty": bool(porcelain.strip()) if porcelain is not None else None,
        "route_profile": route_profile,
    }


def eval_artifacts_dir(scope_id: str, root: Path | None = None) -> Path:
    """Return the eval artifact directory for a session scope."""
    return (root if root is not None else ROOT) / ".build" / "evals" / scope_id


def _safe_str(value: Any, *, limit: int = 256) -> str | None:
    """Strip and truncate a non-empty string value, returning None otherwise."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped[:limit] if stripped else None


def _read_hook_state(hook_file: Path) -> dict[str, Any]:
    """Read JSON hook state from disk, returning an empty dict on error or missing file."""
    try:
        raw = hook_file.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_json_atomic(path: Path, payload: Mapping[str, Any]) -> Path:
    """Write ``payload`` as sorted JSON atomically via a temporary file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(body)
        return temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _merge_unique_strings(existing: Any, candidate: str | None) -> list[str]:
    """Return existing non-empty string entries with ``candidate`` appended if absent."""
    items = [str(item) for item in existing if isinstance(item, str) and item] if isinstance(existing, list) else []
    if candidate and candidate not in items:
        items.append(candidate)
    return items


def _resolve_hook_status(state: Mapping[str, Any], hook_type: str) -> tuple[str, str]:
    """Resolve the normalized hook capture status and effective hook type string."""
    is_live_hook = hook_type in ("claude_session_end", "codex_notify")
    raw_status = "captured" if is_live_hook else state.get("status", "unavailable")
    status = raw_status if raw_status in ("captured", "unavailable", "disabled") else "unavailable"
    resolved_type = hook_type if status == "captured" or not state.get("hook_type") else str(state["hook_type"])
    return status, resolved_type


def record_agent_hook(
    hook_file: Path,
    *,
    hook_type: str,
    payload: Mapping[str, Any] | None = None,
    self_report_path: str | None = None,
) -> dict[str, Any]:
    """Record non-sensitive lifecycle hook metadata for an eval session."""
    state = _read_hook_state(hook_file)
    data = payload if isinstance(payload, Mapping) else {}
    session_id = _safe_str(data.get("session_id") or data.get("thread-id") or data.get("thread_id"), limit=128)
    transcript = _safe_str(data.get("transcript_path") or data.get("transcript-path"), limit=1024)
    stop_reason = _safe_str(data.get("stop_reason") or data.get("reason"), limit=64)
    turns = _as_int(state.get("turns_observed", 0)) + int(hook_type in ("claude_session_end", "codex_notify"))
    status, resolved_type = _resolve_hook_status(state, hook_type)
    updated: dict[str, Any] = {
        "status": status,
        "hook_type": resolved_type,
        "session_id": session_id or state.get("session_id"),
        "transcript_files": _merge_unique_strings(
            state.get("transcript_files"), Path(transcript).name if transcript else None,
        ),
        "transcript_paths": _merge_unique_strings(state.get("transcript_paths"), transcript),
        "stop_reason": stop_reason or state.get("stop_reason"),
        "turns_observed": turns,
        "self_report_path": self_report_path if self_report_path is not None else state.get("self_report_path"),
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    _write_json_atomic(hook_file, updated)
    return updated


def load_agent_hook(hook_file: Path) -> dict[str, Any]:
    """Load recorded agent hook state from disk, returning an empty dict if absent."""
    return _read_hook_state(hook_file)


def _report_agent_hook(hook_state: Mapping[str, Any] | None) -> dict[str, Any]:
    """Project recorded hook state into the public report ``agent_hook`` section."""
    if not isinstance(hook_state, Mapping) or not hook_state:
        return {
            "status": "disabled",
            "hook_type": None,
            "transcript_files": [],
            "turns_observed": 0,
            "self_report_path": None,
        }
    files = hook_state.get("transcript_files")
    transcript_files = [str(f) for f in files if isinstance(f, str) and f] if isinstance(files, list) else []
    status = hook_state.get("status")
    return {
        "status": status if status in ("captured", "unavailable", "disabled") else "unavailable",
        "hook_type": _safe_str(hook_state.get("hook_type"), limit=64),
        "transcript_files": transcript_files,
        "turns_observed": max(0, _as_int(hook_state.get("turns_observed", 0))),
        "self_report_path": _safe_str(hook_state.get("self_report_path"), limit=1024),
    }


def _mutable_compression_pct(headroom: Mapping[str, Any] | None, upstream: Mapping[str, Any]) -> float | None:
    """Estimate compression ratio over uncached/cache-write input when caching is active."""
    if not isinstance(headroom, Mapping):
        return None
    totals = headroom.get("totals")
    up_total = upstream.get("total")
    if not isinstance(totals, Mapping) or not isinstance(up_total, Mapping):
        return None
    if _as_int(up_total.get("cache_read_tokens", 0)) <= 0:
        return None
    tokens_saved = max(0, _as_int(totals.get("tokens_saved", 0)))
    mutable_in = max(0, _as_int(up_total.get("cache_write_tokens", 0))) + max(
        0, _as_int(up_total.get("uncached_input_tokens", 0)),
    )
    denom = mutable_in + tokens_saved
    return round(tokens_saved * 100.0 / denom, 2) if denom > 0 else None


def _hook_log_pins(agent_hook: Mapping[str, Any] | None) -> tuple[list[Path] | None, str | None]:
    """Extract pinned transcript paths and session ID from recorded hook metadata."""
    if not isinstance(agent_hook, Mapping):
        return None, None
    raw_paths = agent_hook.get("transcript_paths")
    pinned = [Path(p) for p in raw_paths if isinstance(p, str) and p] if isinstance(raw_paths, list) else None
    return pinned, _safe_str(agent_hook.get("session_id"), limit=128)


def _attach_mutable_compression(headroom: dict[str, Any] | None, upstream: Mapping[str, Any]) -> None:
    """Attach ``mutable_compression_pct`` to Headroom totals when present."""
    if isinstance(headroom, dict) and isinstance(headroom.get("totals"), dict):
        headroom["totals"]["mutable_compression_pct"] = _mutable_compression_pct(headroom, upstream)


def build_session_report(
    *,
    agent: str,
    mode: str,
    scope_id: str | None,
    exit_code: int,
    started_at: datetime,
    ended_at: datetime,
    before_stats: Mapping[str, Any] | None,
    after_stats: Mapping[str, Any] | None,
    provenance: Mapping[str, Any],
    home: Path | None = None,
    agent_hook: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON-serializable session evaluation report combining proxy deltas and agent logs.

    Callers supply ``provenance`` (see ``collect_provenance``) so report assembly does not run Git.
    """
    before_headroom = before_stats.get("headroom") if isinstance(before_stats, Mapping) else None
    after_headroom = after_stats.get("headroom") if isinstance(after_stats, Mapping) else None
    before_dlp = before_stats.get("dlp") if isinstance(before_stats, Mapping) else None
    after_dlp = after_stats.get("dlp") if isinstance(after_stats, Mapping) else None
    duration_seconds = round(max(0.0, (ended_at - started_at).total_seconds()), 2)
    headroom = _diff_headroom(before_headroom, after_headroom)
    upstream = _extract_upstream_usage(before_dlp, after_dlp, scope_id=scope_id)
    _attach_mutable_compression(headroom, upstream)
    pinned_paths, hook_session_id = _hook_log_pins(agent_hook)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "provenance": dict(provenance),
        "session": {
            "agent": agent,
            "mode": mode,
            "scope_id": scope_id,
            "exit_code": exit_code,
            "started_at": started_at.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "ended_at": ended_at.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "duration_seconds": duration_seconds,
        },
        "proxy": {
            "headroom": headroom,
            "dlp": _diff_dlp(before_dlp, after_dlp),
            "upstream_usage": upstream,
        },
        "agent_log": collect_agent_log_usage(
            agent,
            started_at=started_at,
            ended_at=ended_at,
            home=home,
            transcript_paths=pinned_paths,
            session_id=hook_session_id,
        ),
        "agent_hook": _report_agent_hook(agent_hook),
    }


def _publish_directory_report(temporary: Path, directory: Path, stem: str) -> Path:
    """Move ``temporary`` into ``directory`` under the first free ``stem[_N].json`` name."""
    index = 0
    while True:
        name = f"{stem}_{index}.json" if index else f"{stem}.json"
        index += 1
        destination = directory / name
        reservation = directory / f".{name}.lock"
        try:
            reservation.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            continue
        except PermissionError:
            # Windows NTFS raises PermissionError (STATUS_DELETE_PENDING) when a concurrent unlink is in flight.
            if index >= 64:
                raise
            continue
        try:
            if not destination.exists():
                return temporary.replace(destination)
        finally:
            reservation.unlink()


def write_session_report(target: Path, report: Mapping[str, Any], *, agent: str, ended_at: datetime) -> Path:
    """Atomically persist a session report to disk and return the written path."""
    directory_target = target.is_dir()
    directory = target if directory_target else target.parent
    directory.mkdir(parents=True, exist_ok=True)
    body = json.dumps(report, indent=2, sort_keys=True) + "\n"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory,
            prefix=".report.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(body)
        if directory_target:
            stamp = ended_at.astimezone(UTC).strftime("%Y%m%d_%H%M%S")
            return _publish_directory_report(temporary, directory, f"{agent}_{stamp}")
        return temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _parse_hook_payload(raw: str | None) -> dict[str, Any]:
    """Parse an optional JSON hook payload from ``raw`` or bounded non-TTY stdin."""
    text = raw
    if text is None and not sys.stdin.isatty():
        text = sys.stdin.read(_MAX_HOOK_STDIN_BYTES)
    if not text or not text.strip():
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def main(argv: Sequence[str] | None = None) -> int:
    """Handle deterministic agent lifecycle hook callbacks."""
    parser = argparse.ArgumentParser(prog="agent-dlp-report", description="Record agent lifecycle hook telemetry.")
    parser.add_argument("--hook", required=True, choices=tuple(_HOOK_TYPE_BY_CLI), help="Hook callback type")
    parser.add_argument("--hook-file", type=Path, help="Destination agent_hook.json path")
    parser.add_argument("--scope-id", help="Session scope identifier")
    parser.add_argument("payload", nargs="?", help="Optional JSON payload (defaults to stdin)")
    args = parser.parse_args(list(argv) if argv is not None else None)

    hook_file = args.hook_file
    if hook_file is None:
        env_file = os.environ.get("AGENT_DLP_HOOK_FILE", "").strip()
        scope_id = args.scope_id or os.environ.get("AGENT_DLP_SCOPE_ID", "").strip()
        if env_file:
            hook_file = Path(env_file)
        elif scope_id:
            hook_file = eval_artifacts_dir(scope_id) / "agent_hook.json"
    if hook_file is None:
        return 0
    payload = _parse_hook_payload(args.payload)
    record_agent_hook(hook_file, hook_type=_HOOK_TYPE_BY_CLI[args.hook], payload=payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

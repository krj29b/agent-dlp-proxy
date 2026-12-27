"""Pure before/after delta calculations for Headroom and DLP telemetry snapshots."""

from __future__ import annotations

from collections.abc import Mapping
import math
from typing import Any

from agent_dlp.dlp.usage import USAGE_FIELDS, UsageSnapshot, usage_by_model


def as_int(value: Any) -> int:
    """Return value if it is a strict int (excluding bool), otherwise 0."""
    return value if type(value) is int else 0


def empty_bucket() -> dict[str, int]:
    """Return a zero-initialized token usage counter dictionary."""
    return dict.fromkeys(USAGE_FIELDS, 0)


def enrich_bucket(bucket: Mapping[str, Any]) -> dict[str, int | float]:
    """Clamp usage counters to non-negative ints and derive total input and hit rate."""
    out: dict[str, int | float] = {field: max(0, as_int(bucket.get(field, 0))) for field in USAGE_FIELDS}
    total_in = int(out["uncached_input_tokens"]) + int(out["cache_read_tokens"]) + int(out["cache_write_tokens"])
    out["total_input_tokens"] = total_in
    out["cache_hit_rate_pct"] = round(int(out["cache_read_tokens"]) * 100.0 / total_in, 2) if total_in else 0.0
    return out


def add_snapshot(bucket: dict[str, int], snap: UsageSnapshot) -> None:
    """Accumulate a single UsageSnapshot's counters into bucket in place."""
    bucket["calls"] += 1
    bucket["uncached_input_tokens"] += snap.uncached_input_tokens
    bucket["cache_read_tokens"] += snap.cache_read_tokens
    bucket["cache_write_tokens"] += snap.cache_write_tokens
    bucket["output_tokens"] += snap.output_tokens
    bucket["reasoning_tokens"] += snap.reasoning_tokens


def _as_mapping(value: object) -> Mapping[str, Any]:
    """Return value as a mapping, or an empty dict if it is not a Mapping."""
    return value if isinstance(value, Mapping) else {}


def _diff_int_map(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, int]:
    """Return a sorted map of positive integer deltas between two counter mappings."""
    if not isinstance(after, Mapping):
        return {}
    prev = _as_mapping(before)
    result: dict[str, int] = {}
    for key, value in after.items():
        delta = max(0, as_int(value) - as_int(prev.get(key, 0)))
        if delta:
            result[str(key)] = delta
    return dict(sorted(result.items()))


def _diff_bucket(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, int | float]:
    """Compute a clamped delta between two usage buckets and enrich derived metrics."""
    prev = _as_mapping(before)
    curr = _as_mapping(after)
    raw = {field: max(0, as_int(curr.get(field, 0)) - as_int(prev.get(field, 0))) for field in USAGE_FIELDS}
    return enrich_bucket(raw)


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
    return max(0, val - as_int(prev.get(key)))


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
    """Return ``part`` as a percentage of ``part + rest``; ``None`` when unknown or zero sum."""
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


def diff_headroom_row(before: Mapping[str, Any] | None, after: Mapping[str, Any]) -> dict[str, Any]:
    """Compute delta counters, compression ratio, and pricing status for one Headroom row."""
    prev = _as_mapping(before)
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


def _headroom_window_status(before: Mapping[str, Any] | None, after: Mapping[str, Any]) -> str:
    """Classify the Headroom delta window as ``missing_before``, ``reset``, or ``complete``."""
    prev_totals = before.get("totals") if isinstance(before, Mapping) else None
    curr_totals = after.get("totals")
    if not isinstance(prev_totals, Mapping) or not isinstance(curr_totals, Mapping):
        return "missing_before"
    for key in ("requests", "tokens_before", "tokens_saved"):
        if type(curr_totals.get(key)) is int and type(prev_totals.get(key)) is int and curr_totals[key] < prev_totals[key]:
            return "reset"
    return "complete"


def diff_headroom(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Compute per-service and aggregate deltas between two Headroom stats snapshots."""
    if not isinstance(after, Mapping):
        return None
    prev_services = _as_mapping(_as_mapping(before).get("services"))
    services = {
        str(name): diff_headroom_row(prev_services.get(name), item)
        for name, item in after.get("services", {}).items()
        if isinstance(item, Mapping)
    }
    prev_totals = _as_mapping(before).get("totals")
    totals = diff_headroom_row(prev_totals, _as_mapping(after.get("totals")))
    totals.pop("source", None)
    return {
        "scope": "stack_delta",
        "window_status": _headroom_window_status(before, after),
        "services": services,
        "totals": totals,
    }


def _diff_endpoints(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, dict[str, int]]:
    """Compute sorted per-endpoint request, masked, and redaction count deltas."""
    if not isinstance(after, Mapping):
        return {}
    prev = _as_mapping(before)
    result: dict[str, dict[str, int]] = {}
    for endpoint, row in after.items():
        if not isinstance(row, Mapping):
            continue
        prev_row = _as_mapping(prev.get(endpoint))
        delta = {
            field: max(0, as_int(row.get(field, 0)) - as_int(prev_row.get(field, 0)))
            for field in ("requests", "masked", "redactions")
        }
        if any(delta.values()):
            result[str(endpoint)] = delta
    return dict(sorted(result.items()))


def _diff_restoration(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, Any]:
    """Compute delta counts for response restoration and fallback events."""
    prev = _as_mapping(before)
    curr = _as_mapping(after)
    prev_fb = _as_mapping(prev.get("fallbacks"))
    curr_fb = _as_mapping(curr.get("fallbacks"))
    return {
        "responses_json": max(0, as_int(curr.get("responses_json", 0)) - as_int(prev.get("responses_json", 0))),
        "responses_sse": max(0, as_int(curr.get("responses_sse", 0)) - as_int(prev.get("responses_sse", 0))),
        "placeholders_restored_total": max(
            0, as_int(curr.get("placeholders_restored_total", 0)) - as_int(prev.get("placeholders_restored_total", 0)),
        ),
        "fallbacks": {
            key: max(0, as_int(curr_fb.get(key, 0)) - as_int(prev_fb.get(key, 0)))
            for key in ("decode_error", "sse_abort", "output_limit")
        },
    }


def detector_changed(before: Any, after: Any) -> bool | None:
    """Compare like identities only. Missing or mixed-schema endpoints are inconclusive."""
    if not isinstance(before, Mapping) or not isinstance(after, Mapping):
        return None
    key = "detector_digest" if "detector_digest" in before or "detector_digest" in after else "digest"
    if not before.get(key) or not after.get(key):
        return None
    return before[key] != after[key]


def diff_dlp(before: Mapping[str, Any] | None, after: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Compute session deltas between two DLP statistics snapshots."""
    if not isinstance(after, Mapping):
        return None
    prev = _as_mapping(before)
    prev_perf = _as_mapping(prev.get("performance"))
    curr_perf = _as_mapping(after.get("performance"))
    return {
        "requests": max(0, as_int(after.get("requests", 0)) - as_int(prev.get("requests", 0))),
        "requests_with_redactions": max(
            0, as_int(after.get("requests_with_redactions", 0)) - as_int(prev.get("requests_with_redactions", 0)),
        ),
        "rejected": max(0, as_int(after.get("rejected", 0)) - as_int(prev.get("rejected", 0))),
        "rejected_by_reason": _diff_int_map(prev.get("rejected_by_reason"), after.get("rejected_by_reason")),
        "blocked": max(0, as_int(after.get("blocked", 0)) - as_int(prev.get("blocked", 0))),
        "blocked_by_status": _diff_int_map(prev.get("blocked_by_status"), after.get("blocked_by_status")),
        "unmapped_routes": _diff_int_map(prev.get("unmapped_routes"), after.get("unmapped_routes")),
        "secrets_total": max(0, as_int(after.get("secrets_total", 0)) - as_int(prev.get("secrets_total", 0))),
        "redactions_total": max(0, as_int(after.get("redactions_total", 0)) - as_int(prev.get("redactions_total", 0))),
        "normalized_detections": max(
            0, as_int(after.get("normalized_detections", 0)) - as_int(prev.get("normalized_detections", 0)),
        ),
        "normalization_incomplete": max(
            0, as_int(after.get("normalization_incomplete", 0)) - as_int(prev.get("normalization_incomplete", 0)),
        ),
        "encoded_detections": max(
            0, as_int(after.get("encoded_detections", 0)) - as_int(prev.get("encoded_detections", 0)),
        ),
        "encoded_scan_skipped": max(
            0, as_int(after.get("encoded_scan_skipped", 0)) - as_int(prev.get("encoded_scan_skipped", 0)),
        ),
        "by_kind": _diff_int_map(prev.get("by_kind"), after.get("by_kind")),
        "by_endpoint": _diff_endpoints(prev.get("by_endpoint"), after.get("by_endpoint")),
        "restoration": _diff_restoration(prev.get("restoration"), after.get("restoration")),
        "bytes_scanned_total": max(
            0, as_int(curr_perf.get("bytes_scanned_total", 0)) - as_int(prev_perf.get("bytes_scanned_total", 0)),
        ),
        "policy": after.get("policy"),
        "detector": after.get("detector"),
        "detector_changed": detector_changed(prev.get("detector"), after.get("detector")),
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
    by_model = {str(model): enrich_bucket(bucket) for model, bucket in sorted(raw_models.items())}
    raw_total = entry.get("total")
    return {
        "scope": "session",
        "window_status": "complete",
        "total": enrich_bucket(_as_mapping(raw_total)),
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


def _bucket_decreased(prev: Mapping[str, Any], curr: Mapping[str, Any], keys: tuple[str, ...]) -> bool:
    return any(type(curr.get(key)) is int and type(prev.get(key)) is int and curr[key] < prev[key] for key in keys)


def _upstream_window_status(
    before_dlp: Mapping[str, Any] | None,
    after_dlp: Mapping[str, Any] | None,
) -> str:
    """Classify the stack-wide upstream usage window as ``missing_before``, ``reset``, or ``complete``."""
    prev_bucket = _as_mapping(_as_mapping(before_dlp).get("upstream_usage")).get("total")
    curr_bucket = _as_mapping(_as_mapping(after_dlp).get("upstream_usage")).get("total")
    if not isinstance(before_dlp, Mapping) or not isinstance(prev_bucket, Mapping) or not isinstance(curr_bucket, Mapping):
        return "missing_before"
    prev_start, curr_start = before_dlp.get("session_started_at"), _as_mapping(after_dlp).get("session_started_at")
    if isinstance(prev_start, str) and isinstance(curr_start, str) and prev_start != curr_start:
        return "reset"
    keys = ("calls", "uncached_input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens")
    return "reset" if _bucket_decreased(prev_bucket, curr_bucket, keys) else "complete"


def extract_upstream_usage(
    before_dlp: Mapping[str, Any] | None,
    after_dlp: Mapping[str, Any] | None,
    *,
    scope_id: str | None,
) -> dict[str, Any]:
    """Prefer session-scoped upstream usage, falling back to stack-wide delta."""
    curr = _as_mapping(after_dlp).get("upstream_usage")
    prev = _as_mapping(before_dlp).get("upstream_usage")
    if (session_block := _session_upstream_usage(curr, scope_id)) is not None:
        return session_block
    return {
        "scope": "stack_delta",
        "window_status": _upstream_window_status(before_dlp, after_dlp),
        "total": _diff_bucket(_as_mapping(prev).get("total"), _as_mapping(curr).get("total")),
        "by_model": _delta_model_usage(prev, curr),
    }


def _compatible_compression_scope(
    headroom: Mapping[str, Any], upstream: Mapping[str, Any], *, scope_id: str | None,
) -> bool:
    """Return True only when Headroom and upstream usage share the same population and complete window."""
    if headroom.get("scope") != upstream.get("scope"):
        return False
    if headroom.get("window_status") != "complete" or upstream.get("window_status") != "complete":
        return False
    return not (scope_id is not None and upstream.get("scope") == "stack_delta")


def mutable_compression_pct(
    headroom: Mapping[str, Any] | None,
    upstream: Mapping[str, Any],
    *,
    scope_id: str | None = None,
) -> float | None:
    """Estimate compression ratio over mutable input only for compatible complete scopes."""
    if not isinstance(headroom, Mapping):
        return None
    if not _compatible_compression_scope(headroom, upstream, scope_id=scope_id):
        return None
    totals = headroom.get("totals")
    up_total = upstream.get("total")
    if not isinstance(totals, Mapping) or not isinstance(up_total, Mapping):
        return None
    if as_int(up_total.get("cache_read_tokens", 0)) <= 0:
        return None
    tokens_saved = max(0, as_int(totals.get("tokens_saved", 0)))
    mutable_in = max(0, as_int(up_total.get("cache_write_tokens", 0))) + max(
        0, as_int(up_total.get("uncached_input_tokens", 0)),
    )
    denom = mutable_in + tokens_saved
    return round(tokens_saved * 100.0 / denom, 2) if denom > 0 else None


def attach_mutable_compression(
    headroom: dict[str, Any] | None,
    upstream: Mapping[str, Any],
    *,
    scope_id: str | None = None,
) -> None:
    """Attach ``mutable_compression_pct`` to Headroom totals when present."""
    if isinstance(headroom, dict) and isinstance(headroom.get("totals"), dict):
        headroom["totals"]["mutable_compression_pct"] = mutable_compression_pct(headroom, upstream, scope_id=scope_id)

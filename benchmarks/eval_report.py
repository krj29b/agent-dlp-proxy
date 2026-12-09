"""Summarize opt-in dlp-events.jsonl logs and exported stats snapshots offline."""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import json
import math
from pathlib import Path
import sys
from typing import Any


SIZE_BUCKETS: tuple[tuple[str, int, int | None], ...] = (
    ("<10KB", 0, 10_240),
    ("10-100KB", 10_240, 102_400),
    ("100KB-1MB", 102_400, 1_048_576),
    (">1MB", 1_048_576, None),
)
HEADROOM_COMPARE_FIELDS = (
    ("headroom_requests", "requests"),
    ("headroom_tokens_before", "tokens_before"),
    ("headroom_tokens_saved", "tokens_saved"),
    ("headroom_compression_pct", "compression_pct"),
    ("headroom_new_input_tokens", "new_input_tokens"),
    ("headroom_new_input_savings_pct", "new_input_savings_pct"),
    ("headroom_cache_read_tokens", "cache_read_tokens"),
    ("headroom_cache_hit_rate_pct", "cache_hit_rate_pct"),
    ("headroom_cache_busts", "cache_busts"),
    ("headroom_saved_usd", "saved_usd"),
    ("headroom_cache_savings_usd", "cache_savings_usd"),
)


def _as_nonneg_int(value: object) -> int:
    return value if type(value) is int and value >= 0 else 0


def _as_nonneg_float(value: object) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0:
        return float(value)
    return 0.0


def _as_number(value: object) -> int | float | None:
    if type(value) is int:
        return value
    if type(value) is float and math.isfinite(value):
        return value
    return None


def _size_bucket(size: int) -> str:
    for label, low, high in SIZE_BUCKETS:
        if size >= low and (high is None or size < high):
            return label
    return SIZE_BUCKETS[0][0]


def load_events(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Load valid JSON-object event records from a JSONL file."""
    events: list[dict[str, Any]] = []
    skipped = 0
    with path.open(encoding="utf-8", errors="strict") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                skipped += 1
                continue
            if isinstance(parsed, dict):
                events.append(parsed)
            else:
                skipped += 1
    return events, skipped


def _percentile(ordered: Sequence[float], pct: float) -> float:
    index = max(0, math.ceil((pct / 100.0) * len(ordered)) - 1)
    return round(ordered[index], 2)


def summarize_latency(samples: Sequence[float]) -> dict[str, Any]:
    """Compute count, average, p50, p95, p99, and max latency in milliseconds."""
    if not samples:
        return {"count": 0, "avg": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "avg": round(sum(ordered) / len(ordered), 2),
        "p50": _percentile(ordered, 50.0),
        "p95": _percentile(ordered, 95.0),
        "p99": _percentile(ordered, 99.0),
        "max": round(ordered[-1], 2),
    }


def _collect_redactions_and_endpoints(
    events: Sequence[Mapping[str, Any]],
) -> tuple[dict[str, int], dict[str, dict[str, int]], dict[str, Any]]:
    outcomes: dict[str, int] = {}
    endpoints: dict[str, dict[str, int]] = {}
    by_kind: dict[str, int] = {}
    redactions_total = 0
    masked_requests = 0
    for event in events:
        outcome = str(event.get("outcome") or "unknown")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        endpoint = str(event.get("endpoint") or "_unmapped")
        count = _as_nonneg_int(event.get("redactions_total"))
        redactions_total += count
        masked_requests += int(count > 0)
        row = endpoints.setdefault(endpoint, {"requests": 0, "masked": 0, "redactions": 0})
        row["requests"] += 1
        row["masked"] += int(count > 0)
        row["redactions"] += count
        raw_kinds = event.get("by_kind")
        if isinstance(raw_kinds, Mapping):
            for kind, value in raw_kinds.items():
                by_kind[str(kind)] = by_kind.get(str(kind), 0) + _as_nonneg_int(value)
    return (
        dict(sorted(outcomes.items())),
        dict(sorted(endpoints.items())),
        {"total": redactions_total, "requests_with_redactions": masked_requests, "by_kind": dict(sorted(by_kind.items()))},
    )


def _collect_latency(events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    overall: list[float] = []
    buckets: dict[str, list[float]] = {label: [] for label, _, _ in SIZE_BUCKETS}
    for event in events:
        scan_ms = _as_nonneg_float(event.get("scan_ms"))
        if event.get("outcome") != "protected" and scan_ms <= 0.0:
            continue
        overall.append(scan_ms)
        buckets[_size_bucket(_as_nonneg_int(event.get("request_bytes")))].append(scan_ms)
    return {
        "overall": summarize_latency(overall),
        "by_size": {label: summarize_latency(buckets[label]) for label, _, _ in SIZE_BUCKETS},
    }


def _collect_restoration(events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts = {"json": 0, "sse": 0, "other": 0}
    placeholders = decode_errors = sse_aborts = fallback_events = restored_flows = 0
    for event in events:
        mime = event.get("response_mime")
        if mime in counts:
            counts[str(mime)] += 1
        restored = _as_nonneg_int(event.get("placeholders_restored"))
        placeholders += restored
        restored_flows += int(restored > 0 and mime in ("json", "sse"))
        errs = _as_nonneg_int(event.get("decode_errors"))
        aborted = bool(event.get("sse_abort"))
        decode_errors += errs
        sse_aborts += int(aborted)
        fallback_events += int(errs > 0 or aborted)
    restorable = counts["json"] + counts["sse"]
    return {
        "responses_json": counts["json"],
        "responses_sse": counts["sse"],
        "responses_other": counts["other"],
        "placeholders_restored_total": placeholders,
        "restoration_rate_pct": round(restored_flows * 100.0 / restorable, 2) if restorable else 0.0,
        "decode_errors_total": decode_errors,
        "sse_aborts_total": sse_aborts,
        "fallback_events": fallback_events,
        "fallback_rate_pct": round(fallback_events * 100.0 / restorable, 2) if restorable else 0.0,
    }


def _extract_headroom(snapshot: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(snapshot, Mapping):
        return None
    headroom = snapshot.get("headroom")
    if not isinstance(headroom, Mapping):
        return None
    totals = headroom.get("totals")
    source = totals if isinstance(totals, Mapping) else headroom
    return dict(source)


def _copy_numeric_metrics(source: Mapping[str, Any], fields: Sequence[tuple[str, str]], target: dict[str, int | float]) -> None:
    for out_key, in_key in fields:
        if (val := _as_number(source.get(in_key))) is not None:
            target[out_key] = val


def _comparison_metrics(data: Mapping[str, Any]) -> dict[str, int | float]:
    metrics: dict[str, int | float] = {}
    if isinstance(latency := data.get("latency"), Mapping) and isinstance(overall := latency.get("overall"), Mapping):
        _copy_numeric_metrics(overall, (("scan_avg_ms", "avg"), ("scan_p95_ms", "p95"), ("scan_max_ms", "max")), metrics)
    if isinstance(redactions := data.get("redactions"), Mapping):
        _copy_numeric_metrics(redactions, (("redactions_total", "total"),), metrics)
    if isinstance(restoration := data.get("restoration"), Mapping):
        _copy_numeric_metrics(
            restoration,
            (("placeholders_restored_total", "placeholders_restored_total"), ("fallback_events", "fallback_events")),
            metrics,
        )
    if isinstance(dlp := data.get("dlp"), Mapping) and dlp.get("available") and "redactions_total" not in metrics:
        _copy_numeric_metrics(dlp, (("redactions_total", "redactions_total"),), metrics)
    if (headroom := _extract_headroom(data)) is not None:
        _copy_numeric_metrics(headroom, HEADROOM_COMPARE_FIELDS, metrics)
    return metrics


def _compare_reports(current: Mapping[str, Any], baseline: Mapping[str, Any]) -> dict[str, dict[str, int | float]]:
    curr_metrics = _comparison_metrics(current)
    base_metrics = _comparison_metrics(baseline)
    deltas: dict[str, dict[str, int | float]] = {}
    for key in sorted(curr_metrics.keys() & base_metrics.keys()):
        b_val = base_metrics[key]
        c_val = curr_metrics[key]
        diff = c_val - b_val
        delta: int | float = diff if (type(c_val) is int and type(b_val) is int) else round(float(diff), 4)
        deltas[key] = {"baseline": b_val, "current": c_val, "delta": delta}
    return deltas


def build_eval_report(
    events: Sequence[Mapping[str, Any]],
    *,
    skipped_lines: int = 0,
    stats_snapshot: Mapping[str, Any] | None = None,
    baseline: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a structured evaluation report from per-flow events and optional stats snapshots."""
    outcomes, endpoints, redactions = _collect_redactions_and_endpoints(events)
    report: dict[str, Any] = {
        "schema_version": 1,
        "events_total": len(events),
        "skipped_lines": skipped_lines,
        "outcomes": outcomes,
        "endpoints": endpoints,
        "latency": _collect_latency(events),
        "redactions": redactions,
        "restoration": _collect_restoration(events),
        "headroom": _extract_headroom(stats_snapshot),
    }
    if baseline is not None:
        report["comparison"] = _compare_reports(report, baseline)
    return report


def _format_headroom_lines(headroom: Mapping[str, Any]) -> list[str]:
    lines = [
        "",
        "Headroom",
        (
            f"  requests={headroom.get('requests', 0)} compressed={headroom.get('compressed', 0)} "
            f"tokens_in={headroom.get('tokens_before', 0):,} saved={headroom.get('tokens_saved', 0):,} "
            f"ratio={float(headroom.get('compression_pct') or 0.0):.2f}%"
        ),
    ]
    hit = headroom.get("cache_hit_rate_pct")
    if hit is not None:
        lines.append(
            f"  prefix_cache={float(hit):.1f}% cached={int(headroom.get('cache_read_tokens') or 0):,} "
            f"new_input={int(headroom.get('new_input_tokens') or 0):,} "
            f"new_input_comp={float(headroom.get('new_input_savings_pct') or 0.0):.1f}% "
            f"busts={headroom.get('cache_busts', 0)}"
        )
    return lines


def _format_latency_lines(latency: Mapping[str, Any]) -> list[str]:
    overall = latency["overall"]
    lines = [
        "",
        (
            f"Scan latency (ms): count={overall['count']} avg={overall['avg']:.2f} "
            f"p50={overall['p50']:.2f} p95={overall['p95']:.2f} p99={overall['p99']:.2f} max={overall['max']:.2f}"
        ),
    ]
    for label, _, _ in SIZE_BUCKETS:
        bucket = latency["by_size"][label]
        if bucket["count"]:
            lines.append(
                f"  {label:<10} count={bucket['count']} avg={bucket['avg']:.2f} "
                f"p50={bucket['p50']:.2f} p95={bucket['p95']:.2f} max={bucket['max']:.2f}"
            )
    return lines


def _format_comparison_lines(comparison: Mapping[str, Mapping[str, int | float]]) -> list[str]:
    if not comparison:
        return []
    lines = ["", "Comparison vs baseline"]
    for key, row in comparison.items():
        sign = "+" if row["delta"] > 0 else ""
        lines.append(f"  {key}: {row['baseline']} -> {row['current']} ({sign}{row['delta']})")
    return lines


def format_eval_report(report: Mapping[str, Any]) -> str:
    """Format an evaluation report as human-readable text."""
    outcomes = ", ".join(f"{k}={v}" for k, v in report["outcomes"].items()) or "none"
    redactions = report["redactions"]
    kinds = ", ".join(f"{k}={v}" for k, v in redactions["by_kind"].items()) or "none"
    rest = report["restoration"]
    lines = [
        f"Events: {report['events_total']} (skipped malformed: {report['skipped_lines']})",
        f"Outcomes: {outcomes}",
        f"Redactions: {redactions['total']} across {redactions['requests_with_redactions']} requests ({kinds})",
        (
            f"Restoration: {rest['responses_json']} JSON, {rest['responses_sse']} SSE | "
            f"restored={rest['placeholders_restored_total']} ({rest['restoration_rate_pct']:.1f}% of restorable) | "
            f"fallbacks={rest['fallback_events']} ({rest['fallback_rate_pct']:.1f}%)"
        ),
    ]
    if report["endpoints"]:
        lines.extend(["", "Endpoints"])
        for label, row in report["endpoints"].items():
            lines.append(f"  {label}: reqs={row['requests']} masked={row['masked']} redactions={row['redactions']}")
    lines.extend(_format_latency_lines(report["latency"]))
    if report.get("headroom") is not None:
        lines.extend(_format_headroom_lines(report["headroom"]))
    if "comparison" in report:
        lines.extend(_format_comparison_lines(report["comparison"]))
    return "\n".join(lines)


def _read_json_mapping(path: Path) -> Mapping[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, Mapping):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Summarize agent-dlp-proxy dlp-events.jsonl and stats snapshots.")
    parser.add_argument("events", type=Path, help="Path to dlp-events.jsonl")
    parser.add_argument("--stats", type=Path, metavar="PATH", help="Optional exported stats JSON snapshot")
    parser.add_argument("--compare", type=Path, metavar="PATH", help="Optional baseline stats or eval report JSON")
    parser.add_argument("--json", action="store_true", help="Print JSON report")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        events, skipped = load_events(args.events)
        stats_snapshot = _read_json_mapping(args.stats) if args.stats is not None else None
        baseline = _read_json_mapping(args.compare) if args.compare is not None else None
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"eval_report: {exc}", file=sys.stderr)
        return 2
    report = build_eval_report(events, skipped_lines=skipped, stats_snapshot=stats_snapshot, baseline=baseline)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_eval_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Headroom and DLP statistics collection, aggregation, export, and watch CLI."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
import json
import math
from pathlib import Path
import re
import sys
import time
from typing import Any
from urllib.request import ProxyHandler, build_opener

from agent_dlp.config import DEFAULT_CONFIG, RuntimeConfig
from agent_dlp.dlp.provenance import detector_provenance
from agent_dlp.stack.dlp_stats import read_dlp_report
from agent_dlp.stack.fs import write_json_atomic
from agent_dlp.stack.stats_render import format_stats_report, render_dlp, render_headroom

PERF_RE = re.compile(r"\bPERF\b.*\btok_before=(\d+)\b.*\btotal_saved=(\d+)\b")
HEADROOM_LIVE_EXTRAS = (
    "mode",
    "new_input_tokens",
    "new_input_savings_pct",
    "cache_read_tokens",
    "cache_hit_rate_pct",
    "cache_busts",
    "cache_savings_usd",
)

type HeadroomEntry = tuple[str, int, dict[str, Any] | None]


class StatsUsageError(RuntimeError):
    """A statistics option has an invalid value."""


def _mapping(value: object) -> Mapping[str, Any]:
    """Return value as a mapping, or an empty dict if it is not a Mapping."""
    return value if isinstance(value, Mapping) else {}


def _opt_str(data: Mapping[str, Any], key: str) -> str | None:
    """Return a non-empty string field value, or None."""
    value = data.get(key)
    return value if isinstance(value, str) and value else None


def _opt_nonneg_int(data: Mapping[str, Any], key: str) -> int | None:
    """Return a non-negative strict int field value (excluding bool), or None."""
    value = data.get(key)
    return value if type(value) is int and value >= 0 else None


def _opt_finite_float(data: Mapping[str, Any], key: str, *, nonneg: bool = False) -> float | None:
    """Return a finite float field value (optionally non-negative), or None."""
    value = data.get(key)
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and (not nonneg or value >= 0):
        return float(value)
    return None


def _headroom_live_extras(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Extract optional mode, new-input, and prefix-cache metrics from live stats."""
    summary = _mapping(payload.get("summary"))
    tokens = _mapping(payload.get("tokens"))
    cache_totals = _mapping(_mapping(payload.get("prefix_cache")).get("totals"))
    return {
        "mode": _opt_str(summary, "mode"),
        "new_input_tokens": _opt_nonneg_int(tokens, "new_input_tokens"),
        "new_input_savings_pct": _opt_finite_float(tokens, "new_input_savings_percent", nonneg=True),
        "cache_read_tokens": _opt_nonneg_int(cache_totals, "cache_read_tokens"),
        "cache_hit_rate_pct": _opt_finite_float(cache_totals, "hit_rate", nonneg=True),
        "cache_busts": _opt_nonneg_int(cache_totals, "bust_count"),
        "cache_savings_usd": _opt_finite_float(cache_totals, "net_savings_usd"),
    }


def _codex_ws_saved(summary: Mapping[str, Any]) -> int:
    """Return positive Codex WebSocket tokens saved from a Headroom summary, or 0."""
    codex_ws = summary.get("codex_ws")
    saved = codex_ws.get("tokens_saved", 0) if isinstance(codex_ws, Mapping) else 0
    return saved if type(saved) is int and saved > 0 else 0


def _fetch_headroom_json(port: int) -> Mapping[str, Any] | None:
    """Fetch and parse JSON mapping from a loopback Headroom ``/stats`` endpoint."""
    try:
        with build_opener(ProxyHandler({})).open(f"http://127.0.0.1:{port}/stats", timeout=1.5) as response:
            payload = json.loads(response.read().decode("utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, Mapping) else None


def headroom_live_stats(port: int) -> dict[str, Any] | None:
    """Query a running Headroom proxy's /stats endpoint on localhost."""
    payload = _fetch_headroom_json(port)
    if payload is None:
        return None
    summary = _mapping(payload.get("summary"))
    compression = _mapping(summary.get("compression"))
    tokens = _mapping(payload.get("tokens"))
    cost = _mapping(summary.get("cost"))
    ws_saved = _codex_ws_saved(summary)
    before = (compression.get("total_tokens_before") or tokens.get("total_before_compression") or 0) + ws_saved
    saved = (compression.get("total_tokens_saved_all_layers") or compression.get("total_tokens_removed") or 0) + ws_saved
    pct = (saved * 100.0 / before) if before else compression.get("avg_compression_pct", 0.0)
    return {
        "source": "live",
        "requests": summary.get("api_requests", 0),
        "compressed": compression.get("requests_compressed", 0),
        "tokens_before": before,
        "tokens_saved": saved,
        "compression_pct": pct,
        "saved_usd": cost.get("total_saved_usd", 0.0),
        **_headroom_live_extras(payload),
    }


def _log_lines(*paths: Path) -> Iterator[str]:
    """Yield lines across existing log files, skipping any missing paths."""
    for path in paths:
        try:
            with path.open(encoding="utf-8", errors="replace") as log:
                yield from log
        except FileNotFoundError:
            continue


def headroom_log_stats(name: str, config: RuntimeConfig = DEFAULT_CONFIG) -> dict[str, Any]:
    """Fallback parser that aggregates PERF token-savings lines from Headroom logs."""
    log = config.state_dir / f"{name}.log"
    requests = compressed = before = saved = 0
    for line in _log_lines(log.with_suffix(".log.1"), log):
        match = PERF_RE.search(line)
        if not match:
            continue
        requests += 1
        req_before, req_saved = int(match[1]), int(match[2])
        before += req_before
        saved += req_saved
        compressed += int(req_saved > 0)
    return {
        "source": "logs",
        "requests": requests,
        "compressed": compressed,
        "tokens_before": before,
        "tokens_saved": saved,
        "compression_pct": (saved * 100.0 / before) if before else 0.0,
        "saved_usd": 0.0,
        **dict.fromkeys(HEADROOM_LIVE_EXTRAS),
    }


def _sum_optional_ints(items: Sequence[Mapping[str, Any]], key: str) -> int | None:
    """Sum strict integer values for key across items, returning None if none are present."""
    values = [value for item in items if type(value := item.get(key)) is int]
    return sum(values) if values else None


def _sum_optional_floats(items: Sequence[Mapping[str, Any]], key: str) -> float | None:
    """Sum finite numeric values for key across items rounded to 6 decimals, or None."""
    values = [
        float(value) for item in items
        if isinstance(value := item.get(key), (int, float)) and not isinstance(value, bool) and math.isfinite(value)
    ]
    return round(sum(values), 6) if values else None


def _ratio_pct(numerator: int | None, denominator: int) -> float | None:
    """Compute numerator / denominator as a percentage, or None if unavailable."""
    if numerator is None or denominator <= 0:
        return None
    return numerator * 100.0 / denominator


def _headroom_cache_totals(services: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate new-input compression and prefix-cache totals across live Headroom services."""
    live = [item for item in services.values() if item.get("source") == "live"]
    cache_read = _sum_optional_ints(live, "cache_read_tokens")
    new_input = _sum_optional_ints(live, "new_input_tokens")
    cache_busts = _sum_optional_ints(live, "cache_busts")
    cache_savings_usd = _sum_optional_floats(live, "cache_savings_usd")
    hit_denom = (cache_read + new_input) if (cache_read is not None and new_input is not None) else 0
    new_input_saved = sum(int(item.get("tokens_saved", 0)) for item in live if type(item.get("new_input_tokens")) is int)
    comp_denom = (new_input + new_input_saved) if new_input is not None else 0
    return {
        "new_input_tokens": new_input,
        "new_input_savings_pct": _ratio_pct(new_input_saved, comp_denom),
        "cache_read_tokens": cache_read,
        "cache_hit_rate_pct": _ratio_pct(cache_read, hit_denom),
        "cache_busts": cache_busts,
        "cache_savings_usd": cache_savings_usd,
    }


def headroom_report(entries: Sequence[HeadroomEntry]) -> dict[str, Any]:
    """Combine per-service Headroom stats entries into a report with totals."""
    services: dict[str, dict[str, Any]] = {}
    totals: dict[str, Any] = dict.fromkeys(("requests", "compressed", "tokens_before", "tokens_saved", "saved_usd"), 0)
    extras_default = dict.fromkeys(HEADROOM_LIVE_EXTRAS)
    for name, port, item in entries:
        if item is None:
            services[name] = {
                "port": port, "source": "offline", **dict.fromkeys(totals), "compression_pct": None, **extras_default,
            }
            continue
        services[name] = {"port": port, **extras_default, **item, "saved_usd": float(item.get("saved_usd", 0.0))}
        for field in totals:
            totals[field] += services[name].get(field, 0)
    before = totals["tokens_before"]
    totals["compression_pct"] = totals["tokens_saved"] * 100.0 / before if before else 0.0
    totals.update(_headroom_cache_totals(services))
    return {"services": services, "totals": totals}


def format_headroom_stats(entries: Sequence[HeadroomEntry]) -> list[str]:
    """Build and render a formatted Headroom statistics section from raw entries."""
    return render_headroom(headroom_report(entries))


def format_dlp_stats(path: Path = DEFAULT_CONFIG.stats_file, *, recent_limit: int = 8) -> list[str]:
    """Read dlp-stats.json and return formatted display lines."""
    return render_dlp(read_dlp_report(path, recent_limit))


def _probe_headroom_entry(name: str, port: int, config: RuntimeConfig) -> HeadroomEntry:
    """Fetch live Headroom stats for a service, falling back to log parsing."""
    return (name, port, headroom_live_stats(port) or headroom_log_stats(name, config))


def collect_stats(recent_limit: int, config: RuntimeConfig) -> dict[str, Any]:
    """Gather combined versioned stats from DLP and enabled Headroom services."""
    dlp = read_dlp_report(config.stats_file, recent_limit) if config.mode.dlp_enabled else None
    headroom = None
    if config.mode.uses_headroom:
        items = list(config.headroom.items())
        with ThreadPoolExecutor(max_workers=len(items)) as pool:
            entries = list(pool.map(lambda item: _probe_headroom_entry(item[0], item[1], config), items))
        headroom = headroom_report(entries)
    detector = (
        dlp.get("detector") if isinstance(dlp, Mapping) else None
    ) if config.mode.dlp_enabled else detector_provenance(disabled=True).to_dict()
    return {
        "schema_version": 1,
        "mode": config.mode.value,
        "dlp_enabled": config.mode.dlp_enabled,
        "uses_headroom": config.mode.uses_headroom,
        "detector": detector,
        "headroom": headroom,
        "dlp": dlp,
    }


def stats_report(*, recent_limit: int = 0, config: RuntimeConfig = DEFAULT_CONFIG) -> dict[str, Any]:
    """Return the combined versioned statistics report dictionary."""
    return collect_stats(recent_limit, config)


def format_stats_snapshot(*, recent_limit: int = 8, config: RuntimeConfig = DEFAULT_CONFIG) -> str:
    """Collect and format a single human-readable snapshot of stack statistics."""
    return format_stats_report(collect_stats(recent_limit, config), config)


def write_stats_export(path: Path, report: Mapping[str, Any]) -> None:
    """Write a timestamped JSON stats snapshot atomically via a temp file."""
    payload = {
        **report,
        "collected_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    write_json_atomic(path, payload, allow_nan=False)


def _validate_watch_interval(watch: float | None) -> None:
    """Validate that an optional watch interval is finite and strictly positive."""
    if watch is not None and (not math.isfinite(watch) or watch <= 0):
        raise StatsUsageError("--watch interval must be a positive finite number")


def validate_stats_options(
    watch: float | None, recent: int, json_output: bool, *, export_path: Path | None = None,
) -> None:
    """Validate CLI options for the stats action, raising StatsUsageError on conflicts."""
    if watch is not None and json_output:
        raise StatsUsageError("--json cannot be combined with --watch")
    if watch is not None and export_path is not None:
        raise StatsUsageError("--export cannot be combined with --watch")
    if recent < 0:
        raise StatsUsageError("--recent must be 0 or greater")
    _validate_watch_interval(watch)


def stats(
    watch: float | None = None, *, recent: int = 8, config: RuntimeConfig = DEFAULT_CONFIG,
    json_output: bool = False, export_path: Path | None = None,
) -> None:
    """Print or continuously watch combined Headroom and DLP statistics."""
    validate_stats_options(watch, recent, json_output, export_path=export_path)
    if watch is None:
        report = collect_stats(recent, config)
        if export_path is not None:
            write_stats_export(export_path, report)
        if json_output:
            print(json.dumps(report, allow_nan=False))
        else:
            print(format_stats_report(report, config))
        return
    clear = "\x1b[2J\x1b[H" if sys.stdout.isatty() else ""
    try:
        while True:
            header = f"agent-dlp-proxy stats ({time.strftime('%H:%M:%S')}, every {watch:g}s — Ctrl+C to stop)"
            print(f"{clear}{header}\n\n{format_stats_snapshot(recent_limit=recent, config=config)}", flush=True)
            time.sleep(watch)
    except KeyboardInterrupt:
        return

"""Pure plain-text rendering for Headroom and DLP statistics reports."""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any

from agent_dlp.config import RuntimeConfig

MAX_DISPLAY_TOKENS = 2


def render_table(
    headers: Sequence[str], rows: Sequence[Sequence[str]], align_right: Collection[int] = (),
) -> tuple[list[str], str]:
    """Format aligned plain-text table lines and return them alongside the divider rule."""
    widths = [max(len(header), *(len(row[i]) for row in rows)) for i, header in enumerate(headers)]

    def fmt(row: Sequence[str]) -> str:
        return "  ".join(
            cell.rjust(width) if i in align_right else cell.ljust(width)
            for i, (cell, width) in enumerate(zip(row, widths, strict=True))
        ).rstrip()

    rule = "  ".join("-" * width for width in widths)
    return [fmt(headers), rule, *(fmt(row) for row in rows)], rule


def _format_saved_usd(item: Mapping[str, Any]) -> str:
    """Format dollar savings, showing 'n/a' when tokens were saved without pricing."""
    amount = float(item.get("saved_usd") or 0.0)
    if amount <= 0.0 and item.get("tokens_saved", 0) > 0:
        return "n/a"
    return f"${amount:.4f}"


def _headroom_row(name: str, item: dict[str, Any]) -> tuple[str, ...]:
    """Build a display table row for a single Headroom service or total line."""
    if item.get("source") == "offline":
        return (name, str(item["port"]), "offline", "-", "-", "-", "-", "-", "-")
    return (
        name, str(item.get("port", "")), item.get("source", ""), str(item["requests"]),
        str(item["compressed"]), str(item["tokens_before"]), str(item["tokens_saved"]),
        f"{item['compression_pct']:.2f}%", _format_saved_usd(item),
    )


def _format_prefix_cache_part(totals: Mapping[str, Any]) -> str | None:
    """Format the prefix-cache segment of a Headroom summary line, if available."""
    hit_rate = totals.get("cache_hit_rate_pct")
    cached = totals.get("cache_read_tokens")
    new_in = totals.get("new_input_tokens")
    if hit_rate is not None and cached is not None and new_in is not None:
        return f"Prefix cache: {hit_rate:.1f}% hit ({cached:,} cached / {new_in:,} new)"
    if cached is not None:
        return f"Prefix cache: {cached:,} cached"
    return None


def _format_headroom_cache_summary(totals: Mapping[str, Any]) -> str | None:
    """Format a one-line prefix-cache and new-input compression summary, if available."""
    parts: list[str] = []
    if prefix := _format_prefix_cache_part(totals):
        parts.append(prefix)
    if (busts := totals.get("cache_busts")) is not None:
        parts.append(f"{busts} busts")
    if (comp_pct := totals.get("new_input_savings_pct")) is not None:
        parts.append(f"New-input compression: {comp_pct:.1f}%")
    if (saved_usd := totals.get("cache_savings_usd")) is not None:
        parts.append(f"Cache saved: ${saved_usd:.4f}")
    return " | ".join(parts) if parts else None


def render_headroom(report: dict[str, Any]) -> list[str]:
    """Render the Headroom statistics table and optional prefix-cache summary line."""
    headers = ("Service", "Port", "Source", "Reqs", "Comp", "Tokens In", "Saved", "Ratio", "Saved $")
    rows = [_headroom_row(name, item) for name, item in report["services"].items()]
    rows.append(_headroom_row("total", report["totals"]))
    table, rule = render_table(headers, rows, align_right={1, 3, 4, 5, 6, 7, 8})
    table.insert(-1, rule)
    lines = ["Headroom", *table]
    if summary := _format_headroom_cache_summary(report["totals"]):
        lines.append(summary)
    return lines


def _format_event_tokens(tokens: list[str], total: int) -> str:
    """Format up to MAX_DISPLAY_TOKENS redacted placeholders with an overflow suffix."""
    shown = tokens[:MAX_DISPLAY_TOKENS]
    remaining = max(total - len(shown), 0)
    text = ", ".join(shown) if shown else "-"
    return f"{text} (+{remaining} more)" if remaining else text


def format_recent_redactions(events: list[dict[str, Any]], *, limit: int = 8) -> list[str]:
    """Render a compact table of the most recent redaction events."""
    if not events or limit <= 0:
        return []
    rows = []
    for event in events[-limit:]:
        by_kind = event.get("by_kind", {})
        counts = ", ".join(f"{kind}={count}" for kind, count in sorted(by_kind.items())) or "-"
        tokens = event.get("tokens", [])
        total = int(event.get("total", len(tokens)))
        rows.append((
            str(event.get("ts", "-")),
            str(event.get("endpoint") or "-"),
            counts,
            _format_event_tokens(tokens, total),
        ))
    table, _ = render_table(("Time", "Endpoint", "Categories", "Redacted Tokens"), rows)
    return ["", "Recent Redactions", *table]


def _format_counts(values: dict[str, int]) -> str:
    """Format a dictionary of counts as a sorted comma-separated 'key=count' string."""
    return ", ".join(f"{key}={count}" for key, count in sorted(values.items()))


def _format_reason_explanations(data: Mapping[str, Any]) -> list[str]:
    """Render static explanation and next-step lines for active reason codes."""
    explanations = data.get("reason_explanations")
    if not isinstance(explanations, Mapping) or not explanations:
        return []
    lines = ["Reason explanations:"]
    for code, entry in sorted(explanations.items()):
        lines.append(f"  {code}: {entry['explanation']} Next: {entry['next_step']}")
    return lines


def _dlp_summary(data: dict[str, Any]) -> str:
    """Format the DLP section header line with uptime, in-flight count, and policy info."""
    fields = []
    if (uptime := data["uptime_seconds"]) is not None:
        minutes, seconds = divmod(uptime, 60)
        fields.append(f"uptime {minutes}m {seconds:02d}s")
    if data["in_flight"] is not None:
        fields.append(f"in-flight {data['in_flight']}")
    if policy := data["policy"]:
        policy_parts = [f"{policy['deny_terms_count']} deny"]
        if block_count := policy.get("block_terms_count"):
            policy_parts.append(f"{block_count} block")
        policy_parts.append(f"{policy['internal_domains_count']} domains")
        policy_parts.append(f"{policy['allow_terms_count']} allow")
        if policy.get("media_images") == "block":
            policy_parts.append("images=block")
        fields.append(f"policy {', '.join(policy_parts)}")
    return f"DLP ({' | '.join(fields)})" if fields else "DLP"


def _format_transport(transport: Mapping[str, Any]) -> str | None:
    """Format a single-line summary of HTTP transport, framing, and error counts."""
    parts: list[str] = []
    if client := _format_counts(transport.get("client_http", {})):
        parts.append(f"client {client}")
    if framing := _format_counts(transport.get("response_framing", {})):
        parts.append(f"framing {framing}")
    errors = transport.get("flow_errors", 0)
    incomplete = transport.get("disconnect_before_terminal", 0)
    after = transport.get("disconnect_after_terminal", 0)
    if errors or incomplete or after:
        parts.append(f"errors {errors} ({incomplete} before terminal, {after} after terminal)")
    return f"Transport: {' | '.join(parts)}" if parts else None


def _inspection_details(data: dict[str, Any]) -> list[str]:
    """Format optional normalized and encoded inspection summary lines."""
    lines: list[str] = []
    if data.get("normalized_detections") or data.get("normalization_incomplete"):
        lines.append(
            f"Normalized: {data.get('normalized_detections', 0)} detections, "
            f"{data.get('normalization_incomplete', 0)} incomplete"
        )
    if data.get("encoded_detections") or data.get("encoded_scan_skipped"):
        lines.append(
            f"Encoded: {data.get('encoded_detections', 0)} detections, {data.get('encoded_scan_skipped', 0)} skipped"
        )
    if skipped := data.get("embedded_json_skipped"):
        lines.append(f"Embedded JSON: {skipped} skipped (budget)")
    return lines


def _format_vault(vault: Mapping[str, Any]) -> str:
    """Format session vault occupancy, reuse ratio, and eviction counts."""
    reuse = vault["reused_total"] / max(1, vault["reused_total"] + vault["minted_total"])
    return (
        f"Vault: {vault['entries']} / {vault['capacity']} ({vault['occupancy_pct']:.2f}%) | "
        f"reused {vault['reused_total']}, minted {vault['minted_total']} ({reuse:.1%} reuse)\n"
        f"  Evictions: {vault['evictions_total']}"
    )


def _format_restoration(restoration: Mapping[str, Any]) -> list[str]:
    """Format response restoration counts, fallbacks, and mapping miss advisories."""
    fallbacks = restoration["fallbacks"]
    lines = [
        f"Restoration: {restoration['responses_sse']} SSE, {restoration['responses_json']} JSON | "
        f"{restoration['placeholders_restored_total']} placeholders restored\n"
        f"  Fallbacks: {fallbacks['decode_error']} decode, {fallbacks['sse_abort']} SSE abort, "
        f"{fallbacks['output_limit']} restoration limits"
    ]
    if misses := restoration.get("expected_mapping_misses_total"):
        lines.append(
            f"  {misses} expected mapping misses since startup. Re-send the original input in the active "
            "session or start a fresh conversation."
        )
    return lines


def _format_performance(performance: Mapping[str, Any]) -> str:
    """Format bytes scanned, scan latency quantiles, and span-cache hit rate."""
    latency, cache = performance["scan_latency_ms"], performance["span_cache"]
    return (
        f"Performance: {performance['bytes_scanned_total']:,} bytes scanned | "
        f"scan avg {latency['avg']:.1f}ms, p95 {latency['p95']:.1f}ms, max {latency['max']:.1f}ms\n"
        f"  Span cache: {cache['hit_rate_pct']:.1f}% ({cache['hits']}/{cache['hits'] + cache['misses']})"
    )


def _format_resources(resources: Mapping[str, Any]) -> str:
    """Format scan admission concurrency, queue depth, and byte budget usage."""
    return (
        f"Resources: scans {resources['scans_active']}/{resources['scans_active_limit']} active "
        f"(peak {resources['scans_active_peak']}), {resources['scans_queued']}/{resources['scans_queued_limit']} queued "
        f"(peak {resources['scans_queued_peak']}) | overload rejections {resources['overload_rejections']}\n"
        f"  Budgets (bytes): pending {resources['pending_scan_bytes']:,}/{resources['pending_scan_limit_bytes']:,} "
        f"(peak {resources['pending_scan_peak_bytes']:,}), "
        f"in-flight {resources['inflight_mapping_bytes']:,}/{resources['inflight_mapping_limit_bytes']:,} "
        f"(peak {resources['inflight_mapping_peak_bytes']:,}), "
        f"snapshots {resources['restoration_snapshot_bytes']:,}/{resources['restoration_snapshot_limit_bytes']:,} "
        f"(peak {resources['restoration_snapshot_peak_bytes']:,})"
    )


def _dlp_details(data: dict[str, Any]) -> list[str]:
    """Format detailed vault, restoration, performance, resource, and transport lines."""
    lines: list[str] = []
    if vault := data["vault"]:
        lines.append(_format_vault(vault))
    lines.extend(_inspection_details(data))
    if restoration := data["restoration"]:
        lines.extend(_format_restoration(restoration))
    if performance := data["performance"]:
        lines.append(_format_performance(performance))
    if resources := data.get("resources"):
        lines.append(_format_resources(resources))
    if (transport := data.get("transport")) and (line := _format_transport(transport)):
        lines.append(line)
    return lines


def _render_dlp_reasons(data: dict[str, Any]) -> list[str]:
    """Render 415/blocked reason count lines and their static explanations."""
    lines: list[str] = []
    if reasons := _format_counts(data["rejected_by_reason"]):
        lines.append(f"415 reasons: {reasons}")
    if blocked_reasons := _format_counts(data.get("blocked_by_reason", {})):
        lines.append(f"Blocked reasons: {blocked_reasons}")
    lines.extend(_format_reason_explanations(data))
    return lines


def _render_dlp_endpoints(endpoints: Mapping[str, Any] | None) -> list[str]:
    """Render the per-endpoint DLP breakdown table when endpoint telemetry is present."""
    if not endpoints:
        return []
    rows = [
        (label, str(row["requests"]), str(row["masked"]), str(row["redactions"]))
        for label, row in sorted(endpoints.items())
    ]
    endpoint_table, _ = render_table(("Endpoint", "Reqs", "Masked", "Redactions"), rows, align_right=(1, 2, 3))
    return ["", "Endpoints", *endpoint_table]


def render_dlp(data: dict[str, Any]) -> list[str]:
    """Render the full DLP statistics section, including tables and recent redactions."""
    if not data["available"]:
        return ["DLP", "No stats file (logs/dlp-stats.json)"]
    statuses = data["blocked_by_status"] or {}
    headers = ("Reqs", "Masked", "415", "403", "413", "422", "503", "Blocked", "Secrets", "Redactions")
    values = (
        data["requests"], data["requests_with_redactions"], data["rejected"],
        *(statuses.get(status, "-") for status in ("403", "413", "422", "503")),
        data["blocked"], data["secrets_total"], data["redactions_total"],
    )
    table, _ = render_table(headers, [tuple(map(str, values))], align_right=range(len(headers)))
    categories = _format_counts(data["by_kind"]) or "none"
    lines = [_dlp_summary(data), *table, f"Categories: {categories}"]
    lines.extend(_render_dlp_reasons(data))
    lines.extend(_dlp_details(data))
    if unmapped := data["unmapped_routes"]:
        lines.append(
            f"Unmapped requests on intercepted API hosts: {unmapped['allowed']} passed, {unmapped['blocked']} blocked",
        )
    lines.extend(_render_dlp_endpoints(data["by_endpoint"]))
    return lines + format_recent_redactions(data["recent"], limit=len(data["recent"]))


def format_stats_report(report: Mapping[str, Any], config: RuntimeConfig) -> str:
    """Render a combined stats report as human-readable text."""
    lines = [config.mode.summary]
    if report["headroom"] is not None:
        lines.extend(["", *render_headroom(report["headroom"])])
    if report["dlp"] is not None:
        lines.extend(["", *render_dlp(report["dlp"])])
    return "\n".join(lines)

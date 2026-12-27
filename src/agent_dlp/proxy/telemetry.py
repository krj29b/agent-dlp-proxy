"""Metadata-only DLP statistics, restoration summaries, and redaction counters."""

import asyncio
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
import json
import logging
import math
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import Lock
import time
from typing import Any

from agent_dlp.config import DEFAULT_CONFIG
from agent_dlp.dlp.engine import (
    DEFAULT_SCOPE,
    MAX_CACHE,
    MAX_CACHE_BYTES,
    MAX_SESSION_MAPPINGS,
    MAX_TOTAL_VAULT_BYTES,
    CacheMetrics,
    IncompleteEvaluation,
    Scanner,
    VaultMetrics,
)
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import SSE
from agent_dlp.dlp.usage import USAGE_FIELDS, UsageSnapshot, telemetry_model
from agent_dlp.proxy.events import (
    MAX_EVENT_LOG_BYTES,
    EventLogWriter,
    FlowEvent,
    RequestOutcome,
    event_mime,
    is_restorable_mime,
    replace_file,
    serialize_event,
    utc_now_iso,
)


LOG = logging.getLogger("ai-dlp")
STATS_FILE = DEFAULT_CONFIG.stats_file
MAX_RECENT_EVENTS = 15
MAX_EVENT_TOKENS = 8
MAX_ENDPOINT_ENTRIES = 64
SCAN_WINDOW = 256
MAX_USAGE_SESSIONS = 32
EMPTY_USAGE = UsageSnapshot()


@dataclass(frozen=True)
class TransportOutcome:
    """HTTP transport and framing metadata recorded when a flow finishes."""

    response_framing: str = ""
    flow_error: bool = False
    terminal_at_disconnect: bool | None = None


EMPTY_TRANSPORT = TransportOutcome()


@dataclass(frozen=True)
class Restoration:
    """Summary of placeholder restoration, fallback counts, and upstream token usage."""

    placeholders: int = 0
    decode_errors: int = 0
    sse_abort: bool = False
    output_limit: bool = False
    usage: UsageSnapshot = EMPTY_USAGE
    expected_mapping_misses: int = 0

    @classmethod
    def from_stream(cls, stream: SSE) -> "Restoration":
        """Build a Restoration summary from a completed or aborted SSE transformer."""
        return cls(
            stream.restored_placeholders,
            stream.decode_fallbacks,
            stream.aborted,
            stream.limit_exceeded,
            stream.usage,
            stream.expected_mapping_misses,
        )


def _empty_transport() -> dict[str, Any]:
    return {
        "client_http": {},
        "response_framing": {},
        "flow_errors": 0,
        "disconnect_before_terminal": 0,
        "disconnect_after_terminal": 0,
    }


def _empty_usage_bucket() -> dict[str, int]:
    return dict.fromkeys(USAGE_FIELDS, 0)


def _add_usage_bucket(bucket: dict[str, int], usage: UsageSnapshot) -> None:
    bucket["calls"] += 1
    bucket["uncached_input_tokens"] += usage.uncached_input_tokens
    bucket["cache_read_tokens"] += usage.cache_read_tokens
    bucket["cache_write_tokens"] += usage.cache_write_tokens
    bucket["output_tokens"] += usage.output_tokens
    bucket["reasoning_tokens"] += usage.reasoning_tokens


def _policy_summary(policy: Policy) -> dict[str, str | int | bool]:
    return {
        "deny_terms_count": len(policy.deny_terms),
        "block_terms_count": len(policy.block_terms),
        "internal_domains_count": len(policy.internal_domains),
        "allow_terms_count": len(policy.allow_terms),
        "media_images": policy.media_images,
        "mask_local_usernames": policy.mask_local_usernames,
        "mask_private_ips": policy.mask_private_ips,
        "scan_normalized_values": policy.scan_normalized_values,
        "scan_encoded_values": policy.scan_encoded_values,
        "prose_ner_enabled": policy.prose_ner.enabled,
    }


def _placeholder_kind(placeholder: str) -> str:
    return placeholder.removeprefix("[REDACTED_").rsplit("_", 1)[0]


def count_redactions(mapping: Mapping[str, str]) -> dict[str, int]:
    """Count non-LITERAL placeholder categories present in ``mapping``."""
    counts: dict[str, int] = {}
    for placeholder in mapping:
        kind = _placeholder_kind(placeholder)
        if kind != "LITERAL":
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def recent_placeholders(mapping: Mapping[str, str], limit: int = MAX_EVENT_TOKENS) -> list[str]:
    """Return up to ``limit`` non-LITERAL placeholder tokens for recent-event display."""
    tokens = [placeholder for placeholder in mapping if _placeholder_kind(placeholder) != "LITERAL"]
    return tokens[:limit]


def build_flow_meta(
    *,
    endpoint: str,
    request_bytes: int,
    scan_ms: float,
    mapping: Mapping[str, str],
) -> dict[str, Any]:
    """Build sanitized per-flow metadata retained until the terminal event is emitted."""
    counts = count_redactions(mapping)
    return {
        "endpoint": endpoint,
        "request_bytes": request_bytes,
        "scan_ms": scan_ms,
        "redactions_total": sum(counts.values()),
        "by_kind": dict(sorted(counts.items())),
    }


def build_terminal_event(
    owned: bool,
    meta: Mapping[str, Any] | None,
    *,
    status: int,
    mime: str,
    result: Restoration,
    reason: str | None = None,
) -> FlowEvent | None:
    """Build the terminal ``FlowEvent`` for an owned protected flow, or None."""
    if not owned:
        return None
    info = meta if isinstance(meta, Mapping) else {}
    return FlowEvent(
        outcome=RequestOutcome.PROTECTED.value,
        endpoint=str(info.get("endpoint", "")),
        status=status,
        reason=reason,
        request_bytes=int(info.get("request_bytes", 0)),
        scan_ms=float(info.get("scan_ms", 0.0)),
        redactions_total=int(info.get("redactions_total", 0)),
        by_kind=dict(info.get("by_kind", {})),
        response_mime=event_mime(mime),
        placeholders_restored=result.placeholders,
        decode_errors=result.decode_errors,
        sse_abort=result.sse_abort,
    )


class DLPStats:
    """Persist only counts, categories, and placeholder metadata for the active session, never values."""

    def __init__(
        self,
        path: Path | str = STATS_FILE,
        *,
        event_log: Path | str | None = None,
        max_event_log_bytes: int = MAX_EVENT_LOG_BYTES,
    ) -> None:
        self.path = Path(path)
        self.lock = Lock()
        self._io_lock = Lock()
        self.data: dict[str, Any] = self._empty()
        self._warned = False
        self._generation = 0
        self._written_generation = 0
        self._pending_snapshot: tuple[int, str] | None = None
        self._background_flush: asyncio.Task[None] | None = None
        self._scanner: Scanner | None = None
        self._resources_provider: Callable[[], dict[str, int]] | None = None
        self._started = time.monotonic()
        self._scan_samples: deque[float] = deque(maxlen=SCAN_WINDOW)
        self._scan_sum = 0.0
        self._event_writer = (
            EventLogWriter(Path(event_log), max_bytes=max_event_log_bytes) if event_log is not None else None
        )

    @staticmethod
    def _empty() -> dict[str, Any]:
        return {
            "schema_version": 2,
            "started_at": utc_now_iso(),
            "uptime_seconds": 0,
            "in_flight": 0,
            "event_log_dropped": 0,
            "requests": 0,
            "requests_with_redactions": 0,
            "rejected": 0,
            "rejected_by_reason": {},
            "blocked": 0,
            "blocked_by_status": {"403": 0, "413": 0, "422": 0, "503": 0},
            "blocked_by_reason": {},
            "unmapped_routes": {"allowed": 0, "blocked": 0},
            "secrets_total": 0,
            "redactions_total": 0,
            "normalized_detections": 0,
            "normalization_incomplete": 0,
            "encoded_detections": 0,
            "encoded_scan_skipped": 0,
            "embedded_json_skipped": 0,
            "by_kind": {},
            "by_endpoint": {},
            "vault": {},
            "restoration": {
                "responses_json": 0,
                "responses_sse": 0,
                "placeholders_restored_total": 0,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0},
            },
            "performance": {
                "bytes_scanned_total": 0,
                "scan_latency_ms": {"count": 0, "avg": 0.0, "p95": 0.0, "max": 0.0},
                "span_cache": {},
            },
            "resources": {},
            "policy": None,
            "detector": None,
            "transport": _empty_transport(),
            "upstream_usage": {"total": _empty_usage_bucket(), "by_model": {}, "by_session": {}},
            "recent": [],
        }

    def _warn_write_failure(self) -> None:
        if not self._warned:
            self._warned = True
            LOG.warning("DLP could not update local statistics")

    def _apply_request(
        self,
        mapping: Mapping[str, str],
        *,
        endpoint: str,
        client_http: str = "",
        normalized_detections: int = 0,
        encoded_detections: int = 0,
        encoded_scan_skipped: int = 0,
        embedded_json_skipped: int = 0,
    ) -> None:
        counts = count_redactions(mapping)
        total = sum(counts.values())
        self.data["requests"] += 1
        self.data["normalized_detections"] += normalized_detections
        self.data["encoded_detections"] = self.data.get("encoded_detections", 0) + encoded_detections
        self.data["encoded_scan_skipped"] = self.data.get("encoded_scan_skipped", 0) + encoded_scan_skipped
        self.data["embedded_json_skipped"] = self.data.get("embedded_json_skipped", 0) + embedded_json_skipped
        self._apply_endpoint(endpoint, total)
        if client_http:
            versions: dict[str, int] = self.data.setdefault("transport", _empty_transport())["client_http"]
            versions[client_http] = versions.get(client_http, 0) + 1
        if total:
            self.data["requests_with_redactions"] += 1
            self.data["redactions_total"] += total
            self.data["secrets_total"] += counts.get("SECRET", 0)
            by_kind = self.data["by_kind"]
            for kind, count in counts.items():
                by_kind[kind] = by_kind.get(kind, 0) + count
            recent: list[dict[str, Any]] = self.data.setdefault("recent", [])
            recent.append({
                "ts": time.strftime("%H:%M:%S"),
                "endpoint": endpoint,
                "total": total,
                "by_kind": dict(sorted(counts.items())),
                "tokens": recent_placeholders(mapping),
            })
            if len(recent) > MAX_RECENT_EVENTS:
                del recent[:-MAX_RECENT_EVENTS]

    def _apply_endpoint(self, endpoint: str, total: int) -> None:
        endpoints = self.data["by_endpoint"]
        labels = len(endpoints) - int("_other" in endpoints)
        if not endpoint or (endpoint not in endpoints and labels >= MAX_ENDPOINT_ENTRIES - 1):
            endpoint = "_other"
        row = endpoints.setdefault(endpoint, {"requests": 0, "masked": 0, "redactions": 0})
        row["requests"] += 1
        row["masked"] += int(total > 0)
        row["redactions"] += total

    def _apply_outcome(self, field: str, *, reason: str | None, status: int) -> None:
        if field in (RequestOutcome.UNMAPPED_ALLOWED, RequestOutcome.UNMAPPED_BLOCKED):
            self.data["unmapped_routes"][field.removeprefix("unmapped_")] += 1
            return
        self.data[field] += 1
        if field == RequestOutcome.FAILED:
            statuses: dict[str, int] = self.data["blocked_by_status"]
            key = str(status)
            statuses[key] = statuses.get(key, 0) + 1
            if reason:
                blocked_reasons: dict[str, int] = self.data.setdefault("blocked_by_reason", {})
                blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
        if field == RequestOutcome.REJECTED and reason:
            reasons: dict[str, int] = self.data.setdefault("rejected_by_reason", {})
            reasons[reason] = reasons.get(reason, 0) + 1

    def begin_flow(self, scanner: Scanner) -> None:
        """Register an active protected flow and bind the current scanner."""
        with self.lock:
            self._scanner = scanner
            self.data["in_flight"] += 1

    def end_flow(self) -> None:
        """Decrement the active protected flow count."""
        with self.lock:
            self.data["in_flight"] -= 1

    def record_incomplete(self, exc: Exception) -> None:
        """Increment incomplete-normalization counters when applicable."""
        if isinstance(exc, IncompleteEvaluation) and "normalized" in exc.incomplete_layers:
            with self.lock:
                self.data["normalization_incomplete"] += 1

    def record_scan(self, size: int, elapsed_ms: float) -> None:
        """Record scanned byte count and latency sample."""
        with self.lock:
            performance = self.data["performance"]
            performance["bytes_scanned_total"] += size
            latency = performance["scan_latency_ms"]
            latency["count"] += 1
            self._scan_sum += elapsed_ms
            self._scan_samples.append(elapsed_ms)
            latency["max"] = max(latency["max"], elapsed_ms)

    def _sample_metrics(self) -> None:
        self.data["uptime_seconds"] = int(time.monotonic() - self._started)
        scanner = self._scanner
        vault = (
            scanner.vault_metrics()
            if scanner
            else VaultMetrics(0, MAX_SESSION_MAPPINGS, 0, 0, 0, 0, MAX_TOTAL_VAULT_BYTES, 0)
        )
        cache = (
            scanner.cache_metrics()
            if scanner
            else CacheMetrics(0, 0, 0, MAX_CACHE, 0, MAX_CACHE_BYTES, 0)
        )
        self.data["vault"] = {**asdict(vault), "occupancy_pct": vault.occupancy_pct}
        performance = self.data["performance"]
        performance["span_cache"] = {**asdict(cache), "hit_rate_pct": cache.hit_rate_pct}
        self.data["resources"] = self._resources_provider() if self._resources_provider is not None else {}
        if scanner is not None:
            self.data["detector"] = scanner.detector_provenance().to_dict()
        latency = performance["scan_latency_ms"]
        samples = sorted(self._scan_samples)
        if samples:
            latency["avg"] = self._scan_sum / latency["count"]
            latency["p95"] = samples[math.ceil(0.95 * len(samples)) - 1]

    def _stage_snapshot(self) -> bool:
        try:
            self._sample_metrics()
            snapshot = json.dumps(self.data, indent=2, sort_keys=True)
        except Exception:
            self._warn_write_failure()
            return False
        self._generation += 1
        self._pending_snapshot = (self._generation, snapshot)
        return True

    def _stage_event(self, event: FlowEvent | None) -> bool:
        if event is None or self._event_writer is None:
            return False
        try:
            vault_entries = (
                event.vault_entries
                if event.vault_entries is not None
                else (self._scanner.vault_metrics().entries if self._scanner is not None else 0)
            )
            line = serialize_event(
                event,
                session_started_at=self.data["started_at"],
                vault_entries=vault_entries,
            )
        except Exception:
            self._warn_write_failure()
            return False
        if not self._event_writer.enqueue(line):
            self.data["event_log_dropped"] += 1
            return False
        self._generation += 1
        return True

    def _stage_snapshot_and_event(self, event: FlowEvent | None) -> bool:
        event_ok = self._stage_event(event)
        snapshot_ok = self._stage_snapshot()
        return snapshot_ok or event_ok

    def _take_pending(self) -> tuple[int, str] | None:
        with self.lock:
            pending = self._pending_snapshot
            if pending is None or pending[0] <= self._written_generation:
                return None
            return pending

    def _flush_snapshot(self) -> None:
        pending = self._take_pending()
        if pending is None:
            return
        generation, snapshot = pending
        try:
            self._write(snapshot)
        except Exception:
            with self.lock:
                self._warn_write_failure()
            return
        with self.lock:
            self._written_generation = max(self._written_generation, generation)
            if self._pending_snapshot is not None and self._pending_snapshot[0] <= self._written_generation:
                self._pending_snapshot = None
            self._warned = False

    def _flush_pending(self) -> None:
        with self._io_lock:
            self._flush_snapshot()
            if self._event_writer is None:
                return
            with self.lock:
                remaining = self._event_writer.pending_count
            while remaining > 0:
                with self.lock:
                    lines = self._event_writer.drain()
                remaining -= len(lines)
                self._event_writer.write_lines(lines)

    async def _flush_async(self) -> None:
        if self._event_writer is None:
            await asyncio.to_thread(self._flush_pending)
            return
        # Share a single writer under load. A slow disk must not stall flows.
        if self._background_flush is not None and not self._background_flush.done():
            return
        self._schedule_flush()
        if self._background_flush is not None:
            await asyncio.wait((self._background_flush,), timeout=0.05)

    def reset(
        self,
        *,
        policy: Policy | None = None,
        scanner: Scanner | None = None,
        resources: Callable[[], dict[str, int]] | None = None,
    ) -> None:
        """Reset session statistics and schedule an initial snapshot write."""
        with self.lock:
            self.data = self._empty()
            self.data["policy"] = _policy_summary(policy) if policy is not None else None
            self._scanner = scanner
            self._resources_provider = resources
            self._started = time.monotonic()
            self._scan_samples.clear()
            self._scan_sum = 0.0
            staged = self._stage_snapshot()
        if staged:
            self._schedule_flush()

    def record_request(
        self,
        mapping: Mapping[str, str],
        *,
        endpoint: str = "",
        client_http: str = "",
        normalized_detections: int = 0,
        encoded_detections: int = 0,
        encoded_scan_skipped: int = 0,
        embedded_json_skipped: int = 0,
    ) -> None:
        """Record a sanitized request synchronously and flush pending telemetry."""
        with self.lock:
            self._apply_request(
                mapping,
                endpoint=endpoint,
                client_http=client_http,
                normalized_detections=normalized_detections,
                encoded_detections=encoded_detections,
                encoded_scan_skipped=encoded_scan_skipped,
                embedded_json_skipped=embedded_json_skipped,
            )
            staged = self._stage_snapshot()
        if staged:
            self._flush_pending()

    async def record_request_async(
        self,
        mapping: Mapping[str, str],
        *,
        endpoint: str = "",
        client_http: str = "",
        normalized_detections: int = 0,
        encoded_detections: int = 0,
        encoded_scan_skipped: int = 0,
        embedded_json_skipped: int = 0,
    ) -> None:
        """Record a sanitized request and flush pending telemetry asynchronously."""
        with self.lock:
            self._apply_request(
                mapping,
                endpoint=endpoint,
                client_http=client_http,
                normalized_detections=normalized_detections,
                encoded_detections=encoded_detections,
                encoded_scan_skipped=encoded_scan_skipped,
                embedded_json_skipped=embedded_json_skipped,
            )
            staged = self._stage_snapshot()
        if staged:
            await self._flush_async()

    def record_outcome(
        self,
        field: str,
        *,
        reason: str | None = None,
        status: int = 422,
        event: FlowEvent | None = None,
    ) -> None:
        """Record a request outcome synchronously and flush pending telemetry."""
        with self.lock:
            self._apply_outcome(field, reason=reason, status=status)
            staged = self._stage_snapshot_and_event(event)
        if staged:
            self._flush_pending()

    def record_outcome_deferred(
        self,
        field: str,
        *,
        reason: str | None = None,
        status: int = 422,
        event: FlowEvent | None = None,
    ) -> None:
        """Record a request outcome and schedule a deferred background flush."""
        with self.lock:
            self._apply_outcome(field, reason=reason, status=status)
            staged = self._stage_snapshot_and_event(event)
        if staged:
            self._schedule_flush()

    async def record_outcome_async(
        self,
        field: str,
        *,
        reason: str | None = None,
        status: int = 422,
        event: FlowEvent | None = None,
    ) -> None:
        """Record a request outcome and flush pending telemetry asynchronously."""
        with self.lock:
            self._apply_outcome(field, reason=reason, status=status)
            staged = self._stage_snapshot_and_event(event)
        if staged:
            await self._flush_async()

    def _apply_usage(self, usage: UsageSnapshot, *, scope: str | None) -> None:
        if not usage.has_tokens:
            return
        block = self.data.setdefault("upstream_usage", {"total": _empty_usage_bucket(), "by_model": {}, "by_session": {}})
        _add_usage_bucket(block["total"], usage)
        model_key = telemetry_model(usage.model)
        _add_usage_bucket(block["by_model"].setdefault(model_key, _empty_usage_bucket()), usage)
        if not scope or scope == DEFAULT_SCOPE:
            return
        sessions: dict[str, dict[str, Any]] = block["by_session"]
        if scope not in sessions and len(sessions) >= MAX_USAGE_SESSIONS:
            sessions.pop(next(iter(sessions)))
        entry = sessions.setdefault(scope, {"total": _empty_usage_bucket(), "by_model": {}})
        _add_usage_bucket(entry["total"], usage)
        _add_usage_bucket(entry["by_model"].setdefault(model_key, _empty_usage_bucket()), usage)

    def _apply_transport_terminal(self, transport: TransportOutcome) -> None:
        if not (transport.response_framing or transport.flow_error):
            return
        block: dict[str, Any] = self.data.setdefault("transport", _empty_transport())
        if transport.response_framing:
            framing: dict[str, int] = block["response_framing"]
            framing[transport.response_framing] = framing.get(transport.response_framing, 0) + 1
        if transport.flow_error:
            block["flow_errors"] += 1
            if transport.terminal_at_disconnect is not None:
                key = "disconnect_after_terminal" if transport.terminal_at_disconnect else "disconnect_before_terminal"
                block[key] = block.get(key, 0) + 1

    def _stage_terminal(
        self,
        mime: str,
        result: Restoration,
        *,
        scope: str | None = None,
        transport: TransportOutcome = EMPTY_TRANSPORT,
        event: FlowEvent | None = None,
    ) -> bool:
        with self.lock:
            if is_restorable_mime(mime):
                stats = self.data["restoration"]
                field = "responses_sse" if mime == "text/event-stream" else "responses_json"
                stats[field] += 1
                stats["placeholders_restored_total"] += result.placeholders
                stats["expected_mapping_misses_total"] += result.expected_mapping_misses
                stats["fallbacks"]["decode_error"] += result.decode_errors
                stats["fallbacks"]["output_limit"] += int(result.output_limit)
                stats["fallbacks"]["sse_abort"] += int(result.sse_abort)
            self._apply_usage(result.usage, scope=scope)
            self._apply_transport_terminal(transport)
            return self._stage_snapshot_and_event(event)

    async def record_terminal_async(
        self,
        mime: str = "",
        result: Restoration = Restoration(),
        *,
        scope: str | None = None,
        transport: TransportOutcome = EMPTY_TRANSPORT,
        event: FlowEvent | None = None,
    ) -> None:
        """Record terminal response restoration and transport metrics asynchronously."""
        if self._stage_terminal(mime, result, scope=scope, transport=transport, event=event):
            await self._flush_async()

    async def _flush_background(self) -> None:
        while True:
            with self.lock:
                generation = self._generation
            await asyncio.to_thread(self._flush_pending)
            with self.lock:
                if self._generation == generation:
                    return

    def record_terminal(
        self,
        mime: str,
        result: Restoration,
        *,
        scope: str | None = None,
        transport: TransportOutcome = EMPTY_TRANSPORT,
        event: FlowEvent | None = None,
    ) -> None:
        """Record terminal response restoration and transport metrics with deferred flush."""
        if self._stage_terminal(mime, result, scope=scope, transport=transport, event=event):
            self._schedule_flush()

    def refresh_deferred(self) -> None:
        """Stage and asynchronously flush a refreshed metrics snapshot when bound to a scanner."""
        with self.lock:
            if self._scanner is None:
                return
            staged = self._stage_snapshot()
        if staged:
            self._schedule_flush()

    def _schedule_flush(self) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._flush_pending()
        else:
            if self._background_flush is None or self._background_flush.done():
                self._background_flush = loop.create_task(self._flush_background())

    def _write(self, snapshot: str | None = None) -> None:
        if snapshot is None:
            with self.lock:
                snapshot = json.dumps(self.data, indent=2, sort_keys=True)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary: Path | None = None
        try:
            with NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.path.parent,
                prefix=f".{self.path.name}.",
                suffix=".tmp",
                delete=False,
            ) as file:
                temporary = Path(file.name)
                file.write(snapshot)
            replace_file(temporary, self.path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

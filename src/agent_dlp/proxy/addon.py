"""Local HTTP JSON and SSE DLP for explicitly mapped model endpoints.

Implements the mitmproxy ``DLP`` addon that intercepts mapped HTTPS provider
requests, enforces admission and memory budgets, sanitizes JSON bodies via
``Scanner``, forwards traffic to Headroom (or directly to the origin in
``dlp-only`` mode), restores per-request placeholders on JSON and streaming SSE
responses, and writes metadata-only session statistics and optional JSONL logs.
"""

import asyncio
from collections import OrderedDict, deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import json
import logging
import math
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from threading import Lock
import time
from typing import Any
import zlib

from backports import zstd as zstd_codec
from mitmproxy import connection, ctx, exceptions, http

from agent_dlp.config import DEFAULT_CONFIG, LOOPBACK, Mode, RoutePolicy, RuntimeConfig, VaultScope, child_runtime_config
from agent_dlp.dlp.engine import (
    BudgetExceeded, DEFAULT_SCOPE, MAX_CACHE, MAX_CACHE_BYTES, MAX_SESSION_MAPPINGS, MAX_TOTAL_VAULT_BYTES,
    CacheMetrics, IncompleteEvaluation, RequestScanTelemetry, Scanner, SensitiveJsonField, VaultMetrics, mapping_bytes,
)
from agent_dlp.dlp.policy import POLICY_FINGERPRINT_ENV, Policy, PolicyError, load_policy
from agent_dlp.dlp.sse import MAX_BODY, MAX_RESTORED_BYTES, SSE, MalformedStream, OutputLimit, ReplacementCount, StreamProtocol, dump, output_budget, restoration_slot, restore_json
from agent_dlp.dlp.usage import USAGE_FIELDS, UsageSnapshot, extract_usage, telemetry_model
from agent_dlp.proxy.routes import DEFAULT_ROUTES, RouteMatchError, RoutePathTooLongError, RouteRegistry, RouteSpec
from agent_dlp.proxy.session import session_exists, verify_proxy_authorization


LOG = logging.getLogger("ai-dlp")
ENDPOINTS: dict[str, tuple[re.Pattern[str], str]] = {
    spec.host: (spec.compiled(), spec.backend) for spec in DEFAULT_ROUTES.routes
}
STATS_FILE = DEFAULT_CONFIG.stats_file
MAX_EVENT_LOG_BYTES = 5 * 1024 * 1024
MAX_PENDING_EVENTS = 1024
MAX_PENDING_EVENT_BYTES = 1024 * 1024
MAX_EVENT_BATCH_BYTES = 64 * 1024
FLOW_EVENT_META = "agent_dlp_flow_event"
MAX_RECENT_EVENTS = 15
MAX_EVENT_TOKENS = 8
MAX_ENDPOINT_ENTRIES = 64
SCAN_WINDOW = 256
COMPRESSION_FLOW = "agent_dlp_compression_only"
PROTECTED_FLOW = "agent_dlp_protected"
SUPPORTED_REQUEST_ENCODINGS = frozenset({"identity", "gzip", "deflate", "zstd"})
RESPONSE_OFFLOAD_BYTES = 32 * 1024
MAX_ACTIVE_SCANS = 8
MAX_QUEUED_SCANS = 16
MAX_PENDING_SCAN_BYTES = 32 * 1024 * 1024
MAX_INFLIGHT_MAPPING_BYTES = 32 * 1024 * 1024
MAX_RESTORATION_SNAPSHOT_BYTES = 32 * 1024 * 1024
STREAM_PROTOCOL = "dlp_stream_protocol"
SNAPSHOT_LIMIT_FLOW = "agent_dlp_snapshot_limit"


class RequestOutcome(StrEnum):
    """Classification outcomes assigned to intercepted HTTP requests."""

    UNSUPPORTED = "unsupported"
    UNMAPPED_ALLOWED = "unmapped_allowed"
    UNMAPPED_BLOCKED = "unmapped_blocked"
    REJECTED = "rejected"
    FAILED = "blocked"
    PROTECTED = "protected"
    COMPRESSION_ONLY = "compression-only"


class RequestTooLarge(ValueError):
    """A request body exceeds the DLP size limit."""


class BodyEncodingError(ValueError):
    """A fixed, safe reason for rejecting an encoded body."""


class CapacityExceeded(RuntimeError):
    """A process-wide DLP capacity budget was exhausted."""


class ResourceBudget:
    """Thread-safe logical byte budget with current, peak, and rejection counters."""

    def __init__(self, limit: int) -> None:
        self.limit = max(1, limit)
        self._lock = Lock()
        self.current = 0
        self.peak = 0
        self.rejections = 0

    def reserve(self, amount: int) -> bool:
        """Reserve ``amount`` bytes if within ``limit``, recording rejections on overflow."""
        size = max(0, amount)
        with self._lock:
            if self.current + size > self.limit:
                self.rejections += 1
                return False
            self.current += size
            self.peak = max(self.peak, self.current)
            return True

    def release(self, amount: int) -> None:
        """Release ``amount`` bytes back to the budget, floored at zero."""
        size = max(0, amount)
        if not size:
            return
        with self._lock:
            self.current = max(0, self.current - size)

    def reset(self) -> None:
        """Zero out current usage, peak watermark, and rejection counters."""
        with self._lock:
            self.current = 0
            self.peak = 0
            self.rejections = 0

    def snapshot(self) -> tuple[int, int, int, int]:
        """Return ``(current, peak, limit, rejections)`` atomically."""
        with self._lock:
            return self.current, self.peak, self.limit, self.rejections


class ScanAdmission:
    """Bound active worker-thread scans, queued scan waiters, and pending raw request bytes."""

    def __init__(
        self,
        *,
        max_active: int = MAX_ACTIVE_SCANS,
        max_queued: int = MAX_QUEUED_SCANS,
        max_pending_bytes: int = MAX_PENDING_SCAN_BYTES,
    ) -> None:
        self.max_active = max(1, max_active)
        self.max_queued = max(0, max_queued)
        self.max_pending_bytes = max(1, max_pending_bytes)
        self.active = 0
        self.peak_active = 0
        self.peak_queued = 0
        self.pending_bytes = 0
        self.peak_pending_bytes = 0
        self.rejections = 0
        self._waiters: OrderedDict[asyncio.Future[None], int] = OrderedDict()

    @property
    def queued(self) -> int:
        """Return the number of coroutines currently waiting for a scan slot."""
        return len(self._waiters)

    async def acquire(self, size: int) -> None:
        """Reserve pending bytes and wait for an active scan slot, or raise CapacityExceeded."""
        raw_bytes = max(0, size)
        if self.pending_bytes + raw_bytes > self.max_pending_bytes:
            self.rejections += 1
            raise CapacityExceeded("Pending scan byte budget exceeded")
        if self.active < self.max_active and not self._waiters:
            self.active += 1
            self.pending_bytes += raw_bytes
            self.peak_active = max(self.peak_active, self.active)
            self.peak_pending_bytes = max(self.peak_pending_bytes, self.pending_bytes)
            return
        if len(self._waiters) >= self.max_queued:
            self.rejections += 1
            raise CapacityExceeded("Scan queue capacity exceeded")
        self.pending_bytes += raw_bytes
        self.peak_pending_bytes = max(self.peak_pending_bytes, self.pending_bytes)
        waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._waiters[waiter] = raw_bytes
        self.peak_queued = max(self.peak_queued, len(self._waiters))
        try:
            await waiter
        except BaseException:
            # Only a successfully resolved future has inherited an active slot.
            if not waiter.cancelled():
                self.release(raw_bytes)
            else:
                self.pending_bytes -= self._waiters.pop(waiter, 0)
            raise

    def release(self, size: int) -> None:
        """Release pending bytes and hand the active slot to the next live waiter."""
        self.pending_bytes = max(0, self.pending_bytes - max(0, size))
        while self._waiters:
            waiter, queued_bytes = self._waiters.popitem(last=False)
            if not waiter.done():
                waiter.set_result(None)
                return
            self.pending_bytes -= queued_bytes
        self.active = max(0, self.active - 1)

    def reset(self) -> None:
        """Cancel queued waiters and reset all counters and watermarks."""
        for waiter in self._waiters:
            waiter.cancel()
        self._waiters.clear()
        self.active = 0
        self.peak_active = 0
        self.peak_queued = 0
        self.pending_bytes = 0
        self.peak_pending_bytes = 0
        self.rejections = 0


EMPTY_USAGE = UsageSnapshot()
CLIENT_HTTP_VERSIONS = frozenset({"HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3"})


@dataclass(frozen=True)
class TransportOutcome:
    """HTTP transport and framing metadata recorded when a flow finishes."""

    response_framing: str = ""
    flow_error: bool = False
    disconnect_before_terminal: bool = False


EMPTY_TRANSPORT = TransportOutcome()


def _client_http_version(request: http.Request) -> str:
    """Normalize a client request's HTTP version label for telemetry."""
    raw = getattr(request, "http_version", "")
    if not isinstance(raw, str):
        return "other"
    version = raw.strip().upper()
    if version == "HTTP/2":
        return "HTTP/2.0"
    return version if version in CLIENT_HTTP_VERSIONS else "other"


def _response_framing(response: http.Response | None) -> str:
    """Classify response framing as ``h2``, ``chunked``, ``content_length``, or ``eof``."""
    if response is None:
        return ""
    version = getattr(response, "http_version", "")
    if isinstance(version, str) and version.strip().upper().startswith(("HTTP/2", "HTTP/3")):
        return "h2"
    if "chunked" in response.headers.get("transfer-encoding", "").lower():
        return "chunked"
    if "content-length" in response.headers:
        return "content_length"
    return "eof"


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
            stream.restored_placeholders, stream.decode_fallbacks, stream.aborted, stream.limit_exceeded, stream.usage,
            stream.expected_mapping_misses,
        )


MAX_USAGE_SESSIONS = 32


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
        "internal_domains_count": len(policy.internal_domains),
        "allow_terms_count": len(policy.allow_terms),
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


def _replace_file(temporary: Path, target: Path) -> None:
    for attempt in range(5):
        try:
            temporary.replace(target)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.02)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _event_mime(mime: str) -> str | None:
    if not mime:
        return None
    if mime == "text/event-stream":
        return "sse"
    if mime == "application/json" or mime.endswith("+json"):
        return "json"
    return "other"


@dataclass(frozen=True)
class DiscardedFlow:
    """Per-flow state released by ``DLP._discard_protection``."""

    owned: bool
    scope: str | None
    meta: Mapping[str, Any] | None


@dataclass(frozen=True)
class FlowEvent:
    """Metadata-only telemetry record emitted to the optional JSONL event log."""

    outcome: str
    endpoint: str = ""
    status: int = 0
    reason: str | None = None
    request_bytes: int = 0
    scan_ms: float = 0.0
    redactions_total: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)
    response_mime: str | None = None
    placeholders_restored: int = 0
    decode_errors: int = 0
    sse_abort: bool = False
    vault_entries: int | None = None


class EventLogWriter:
    """Persist metadata-only per-flow JSONL events with bounded single-backup rotation."""

    def __init__(self, path: Path, *, max_bytes: int = MAX_EVENT_LOG_BYTES) -> None:
        self.path = path
        self.max_bytes = max(1, max_bytes)
        self._pending: deque[bytes] = deque()
        self._pending_bytes = 0
        self._batch_limit = min(self.max_bytes, MAX_EVENT_BATCH_BYTES)
        self._warned = False

    def enqueue(self, line: str) -> bool:
        """Buffer one serialized JSONL event line if pending count and byte limits allow."""
        entry = line.encode("utf-8")
        if (len(entry) > self._batch_limit or len(self._pending) >= MAX_PENDING_EVENTS
                or self._pending_bytes + len(entry) > MAX_PENDING_EVENT_BYTES):
            return False
        self._pending.append(entry)
        self._pending_bytes += len(entry)
        return True

    def drain(self) -> list[bytes]:
        """Pop up to one batch-limit worth of queued event lines for disk flushing."""
        lines: list[bytes] = []
        size = 0
        while self._pending and size + len(self._pending[0]) <= self._batch_limit:
            entry = self._pending.popleft()
            lines.append(entry)
            size += len(entry)
        self._pending_bytes -= size
        return lines

    def write_lines(self, lines: Sequence[bytes]) -> None:
        """Append event lines to disk, rotating to ``.1`` before exceeding ``max_bytes``."""
        if not lines:
            return
        payload = b"".join(lines)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                size = self.path.stat().st_size
                if size > 0 and (size >= self.max_bytes or size + len(payload) > self.max_bytes):
                    _replace_file(self.path, self.path.with_name(f"{self.path.name}.1"))
            with self.path.open("ab") as file:
                file.write(payload)
        except Exception:
            if not self._warned:
                self._warned = True
                LOG.warning("DLP could not update local event log")
        else:
            self._warned = False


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
            "started_at": _utc_now_iso(),
            "uptime_seconds": 0,
            "in_flight": 0,
            "event_log_dropped": 0,
            "requests": 0,
            "requests_with_redactions": 0,
            "rejected": 0,
            "rejected_by_reason": {},
            "blocked": 0,
            "blocked_by_status": {"413": 0, "422": 0, "503": 0},
            "unmapped_routes": {"allowed": 0, "blocked": 0},
            "secrets_total": 0,
            "redactions_total": 0,
            "normalized_detections": 0,
            "normalization_incomplete": 0,
            "encoded_detections": 0,
            "encoded_scan_skipped": 0,
            "by_kind": {},
            "by_endpoint": {},
            "vault": {},
            "restoration": {
                "responses_json": 0, "responses_sse": 0, "placeholders_restored_total": 0,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0},
            },
            "performance": {
                "bytes_scanned_total": 0, "scan_latency_ms": {"count": 0, "avg": 0.0, "p95": 0.0, "max": 0.0},
                "span_cache": {},
            },
            "resources": {},
            "policy": None,
            "detector": None,
            "transport": {
                "client_http": {},
                "response_framing": {},
                "flow_errors": 0,
                "disconnect_before_terminal": 0,
            },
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
    ) -> None:
        counts = count_redactions(mapping)
        total = sum(counts.values())
        self.data["requests"] += 1
        self.data["normalized_detections"] += normalized_detections
        self.data["encoded_detections"] = self.data.get("encoded_detections", 0) + encoded_detections
        self.data["encoded_scan_skipped"] = self.data.get("encoded_scan_skipped", 0) + encoded_scan_skipped
        self._apply_endpoint(endpoint, total)
        if client_http:
            versions: dict[str, int] = self.data.setdefault(
                "transport", {"client_http": {}, "response_framing": {}, "flow_errors": 0, "disconnect_before_terminal": 0},
            )["client_http"]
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
            self.data["blocked_by_status"][str(status)] += 1
        if field == RequestOutcome.REJECTED and reason:
            reasons: dict[str, int] = self.data.setdefault("rejected_by_reason", {})
            reasons[reason] = reasons.get(reason, 0) + 1

    def begin_flow(self, scanner: Scanner) -> None:
        with self.lock:
            self._scanner = scanner
            self.data["in_flight"] += 1

    def end_flow(self) -> None:
        with self.lock:
            self.data["in_flight"] -= 1

    def record_incomplete(self, exc: Exception) -> None:
        if isinstance(exc, IncompleteEvaluation) and "normalized" in exc.incomplete_layers:
            with self.lock:
                self.data["normalization_incomplete"] += 1

    def record_scan(self, size: int, elapsed_ms: float) -> None:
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
        vault = scanner.vault_metrics() if scanner else VaultMetrics(
            0, MAX_SESSION_MAPPINGS, 0, 0, 0, 0, MAX_TOTAL_VAULT_BYTES, 0,
        )
        cache = scanner.cache_metrics() if scanner else CacheMetrics(0, 0, 0, MAX_CACHE, 0, MAX_CACHE_BYTES, 0)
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
            record = {
                "schema_version": 1,
                "ts": _utc_now_iso(),
                "session_started_at": self.data["started_at"],
                "outcome": event.outcome,
                "endpoint": event.endpoint,
                "status": event.status,
                "reason": event.reason,
                "request_bytes": event.request_bytes,
                "scan_ms": round(event.scan_ms, 2),
                "redactions_total": event.redactions_total,
                "by_kind": dict(sorted(event.by_kind.items())),
                "response_mime": event.response_mime,
                "placeholders_restored": event.placeholders_restored,
                "decode_errors": event.decode_errors,
                "sse_abort": event.sse_abort,
                "vault_entries": vault_entries,
            }
            line = json.dumps(record, separators=(",", ":")) + "\n"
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
                remaining = len(self._event_writer._pending)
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
    ) -> None:
        with self.lock:
            self._apply_request(
                mapping,
                endpoint=endpoint,
                client_http=client_http,
                normalized_detections=normalized_detections,
                encoded_detections=encoded_detections,
                encoded_scan_skipped=encoded_scan_skipped,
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
    ) -> None:
        with self.lock:
            self._apply_request(
                mapping,
                endpoint=endpoint,
                client_http=client_http,
                normalized_detections=normalized_detections,
                encoded_detections=encoded_detections,
                encoded_scan_skipped=encoded_scan_skipped,
            )
            staged = self._stage_snapshot()
        if staged:
            await self._flush_async()

    def record_outcome(
        self, field: str, *, reason: str | None = None, status: int = 422, event: FlowEvent | None = None,
    ) -> None:
        with self.lock:
            self._apply_outcome(field, reason=reason, status=status)
            staged = self._stage_snapshot_and_event(event)
        if staged:
            self._flush_pending()

    def record_outcome_deferred(
        self, field: str, *, reason: str | None = None, status: int = 422, event: FlowEvent | None = None,
    ) -> None:
        with self.lock:
            self._apply_outcome(field, reason=reason, status=status)
            staged = self._stage_snapshot_and_event(event)
        if staged:
            self._schedule_flush()

    async def record_outcome_async(
        self, field: str, *, reason: str | None = None, status: int = 422, event: FlowEvent | None = None,
    ) -> None:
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
        if not (transport.response_framing or transport.flow_error or transport.disconnect_before_terminal):
            return
        block: dict[str, Any] = self.data.setdefault(
            "transport", {"client_http": {}, "response_framing": {}, "flow_errors": 0, "disconnect_before_terminal": 0},
        )
        if transport.response_framing:
            framing: dict[str, int] = block["response_framing"]
            framing[transport.response_framing] = framing.get(transport.response_framing, 0) + 1
        if transport.flow_error:
            block["flow_errors"] += 1
        if transport.disconnect_before_terminal:
            block["disconnect_before_terminal"] += 1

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
            if _is_restorable_mime(mime):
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
        if self._stage_terminal(mime, result, scope=scope, transport=transport, event=event):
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
                mode="w", encoding="utf-8", dir=self.path.parent,
                prefix=f".{self.path.name}.", suffix=".tmp", delete=False,
            ) as file:
                temporary = Path(file.name)
                file.write(snapshot)
            _replace_file(temporary, self.path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


def route(host: str, path: str, config: RuntimeConfig = DEFAULT_CONFIG, routes: RouteRegistry | None = None) -> int | None:
    """Return the local Headroom backend port for a matching route, or None."""
    registry = routes if routes is not None else config.routes
    spec = registry.match(host, path)
    return config.headroom[spec.backend] if spec is not None else None


def content_type(message: http.Message) -> str:
    """Return the normalized lowercase MIME type of an HTTP message without parameters."""
    return message.headers.get("content-type", "").partition(";")[0].lower().strip()


def is_json(message: http.Message) -> bool:
    """Return True if the message's MIME type is ``application/json`` or ``*+json``."""
    mime = content_type(message)
    return mime == "application/json" or mime.endswith("+json")


def message_encoding(message: http.Message) -> str:
    """Return the normalized ``Content-Encoding`` header value, defaulting to ``identity``."""
    return message.headers.get("content-encoding", "identity").strip().lower() or "identity"


def is_supported_request(request: http.Request) -> bool:
    """Return True if the request uses HTTPS POST on 443 with JSON and a supported encoding."""
    return (
        request.method == "POST"
        and is_json(request)
        and request.scheme == "https"
        and request.port == 443
        and message_encoding(request) in SUPPORTED_REQUEST_ENCODINGS
    )


def rejection_reason(request: http.Request) -> str:
    """Return a fixed, sanitized 415 rejection category (never raw header values)."""
    if request.headers.get("upgrade", "").strip().lower() == "websocket":
        return "websocket_upgrade"
    if request.method != "POST":
        return "method"
    if request.scheme != "https" or request.port != 443:
        return "transport"
    if not is_json(request):
        return "content_type"
    if message_encoding(request) not in SUPPORTED_REQUEST_ENCODINGS:
        return "content_encoding"
    if request.trailers:
        return "trailers"
    return "unsupported"


def classify_request(
    request: http.Request, config: RuntimeConfig = DEFAULT_CONFIG, routes: RouteRegistry | None = None,
) -> tuple[RequestOutcome, int | None]:
    """Classify an incoming request and return ``(outcome, backend_port)``."""
    registry = routes if routes is not None else config.routes
    return _classify_request(request, config, registry, route(request.host, request.path, config, registry))


def _unmapped_outcome(host: str, config: RuntimeConfig, routes: RouteRegistry) -> RequestOutcome:
    if not config.mode.dlp_enabled or not routes.has_host(host):
        return RequestOutcome.UNSUPPORTED
    if config.route_policy == RoutePolicy.STRICT:
        return RequestOutcome.UNMAPPED_BLOCKED
    return RequestOutcome.UNMAPPED_ALLOWED


def _classify_request(
    request: http.Request, config: RuntimeConfig, routes: RouteRegistry, port: int | None,
) -> tuple[RequestOutcome, int | None]:
    if port is None:
        return _unmapped_outcome(request.host, config, routes), None
    if not is_supported_request(request) or request.trailers:
        return RequestOutcome.REJECTED, port
    outcome = RequestOutcome.PROTECTED if config.mode.dlp_enabled else RequestOutcome.COMPRESSION_ONLY
    return outcome, port


def _check_stream_end(eof: bool, unused_data: bytes) -> None:
    if not eof:
        raise BodyEncodingError("truncated_compressed_body")
    if unused_data:
        raise BodyEncodingError("trailing_compressed_data")


def _decompress_zlib(body: bytes, wbits: int) -> bytes:
    decompressor = zlib.decompressobj(wbits)
    decoded = decompressor.decompress(body, MAX_BODY + 1)
    if len(decoded) > MAX_BODY or decompressor.unconsumed_tail:
        raise RequestTooLarge
    decoded += decompressor.flush(MAX_BODY + 1 - len(decoded))
    if len(decoded) > MAX_BODY:
        raise RequestTooLarge
    _check_stream_end(decompressor.eof, decompressor.unused_data)
    return decoded


def _decompress_zstd(body: bytes) -> bytes:
    decompressor = zstd_codec.ZstdDecompressor()
    decoded = decompressor.decompress(body, max_length=MAX_BODY + 1)
    if len(decoded) > MAX_BODY:
        raise RequestTooLarge
    _check_stream_end(decompressor.eof, decompressor.unused_data)
    return decoded


def _checked_body(body: bytes | None, encoding: str = "identity") -> bytes:
    if body is None:
        raise ValueError("Missing DLP request body")
    if len(body) > MAX_BODY:
        raise RequestTooLarge
    if encoding == "identity":
        return body
    try:
        if encoding == "gzip":
            return _decompress_zlib(body, 16 + zlib.MAX_WBITS)
        if encoding == "deflate":
            return _decompress_zlib(body, zlib.MAX_WBITS)
        if encoding == "zstd":
            return _decompress_zstd(body)
    except (zlib.error, zstd_codec.ZstdError):
        raise BodyEncodingError("invalid_compressed_body") from None
    raise BodyEncodingError("unsupported_content_encoding")


def _json_body(body: bytes) -> dict[str, Any]:
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise ValueError("DLP request body must be a JSON object")
    return payload


def sanitize_request(
    scanner: Scanner, body: bytes | None, encoding: str = "identity", *, commit: bool = True, scope: str | None = DEFAULT_SCOPE,
) -> tuple[bytes, dict[str, str]]:
    """Decode, validate, and sanitize a JSON request body, returning ``(bytes, mapping)``."""
    return _sanitize_body(scanner, _checked_body(body, encoding), commit=commit, scope=scope)


def _sanitize_body(
    scanner: Scanner,
    body: bytes,
    *,
    commit: bool,
    scope: str | None = DEFAULT_SCOPE,
    strict: bool = False,
    telemetry: RequestScanTelemetry | None = None,
) -> tuple[bytes, dict[str, str]]:
    clean, mapping = scanner.sanitize(_json_body(body), commit=commit, scope=scope, strict=strict, telemetry=telemetry)
    try:
        content = dump(clean)
        if len(content) > MAX_BODY:
            raise RequestTooLarge
    except Exception:
        mapping.clear()
        raise
    return content, mapping


type ScanResult = tuple[bytes, dict[str, str], int]


def _scan_uncommitted(
    scanner: Scanner,
    body: bytes | None,
    encoding: str,
    scope: str | None,
    *,
    strict: bool = False,
    telemetry: RequestScanTelemetry | None = None,
) -> ScanResult:
    decoded = _checked_body(body, encoding)
    content, mapping = _sanitize_body(scanner, decoded, commit=False, scope=scope, strict=strict, telemetry=telemetry)
    return content, mapping, len(decoded)


def _discard_scan(task: asyncio.Task[ScanResult]) -> None:
    if not task.cancelled() and task.exception() is None:
        _, mapping, _ = task.result()
        mapping.clear()


async def _scan_request(
    scanner: Scanner,
    body: bytes | None,
    encoding: str = "identity",
    *,
    scope: str | None = DEFAULT_SCOPE,
    admission: ScanAdmission | None = None,
    strict: bool = False,
    telemetry: RequestScanTelemetry | None = None,
) -> ScanResult:
    raw_size = len(body) if body is not None else 0
    if admission is not None:
        await admission.acquire(raw_size)
    released = False

    def release_once() -> None:
        nonlocal released
        if not released and admission is not None:
            released = True
            admission.release(raw_size)

    def on_cancelled_done(done_task: asyncio.Task[ScanResult]) -> None:
        try:
            _discard_scan(done_task)
        finally:
            release_once()

    scan_kwargs: dict[str, Any] = {"strict": strict}
    if telemetry is not None:
        scan_kwargs["telemetry"] = telemetry
    try:
        task = asyncio.create_task(
            asyncio.to_thread(_scan_uncommitted, scanner, body, encoding, scope, **scan_kwargs)
        )
    except BaseException:
        release_once()
        raise
    try:
        result = await asyncio.shield(task)
    except asyncio.CancelledError:
        # The thread can finish after the request hook has already been cancelled.
        task.add_done_callback(on_cancelled_done)
        raise
    except BaseException:
        release_once()
        raise
    release_once()
    return result


def _invalidate_body_headers(message: http.Message) -> None:
    for name in ("content-md5", "digest", "content-digest", "repr-digest", "signature", "signature-input"):
        message.headers.pop(name, None)
    if isinstance(message, http.Response) and not message.headers.get("etag", "").startswith("W/"):
        message.headers.pop("etag", None)


def _replace_body(message: http.Message, content: bytes) -> None:
    if message.raw_content != content or message_encoding(message) != "identity":
        _invalidate_body_headers(message)
    message.headers.pop("content-encoding", None)
    message.content = content


def prepare_origin(request: http.Request, _port: int, content: bytes, _spec: RouteSpec | None = None) -> None:
    """Replace the request body and strip Headroom headers for direct ``dlp-only`` forwarding."""
    _replace_body(request, content)
    request.headers.pop("x-headroom-base-url", None)
    request.headers.pop("x-headroom-original-path", None)
    request.headers["accept-encoding"] = "identity"


def prepare_forwarding(request: http.Request, port: int, content: bytes, spec: RouteSpec | None = None) -> None:
    """Rewrite a sanitized request to target the local Headroom backend on ``port``."""
    prepare_origin(request, port, content, spec)
    if spec is not None:
        if override := spec.upstream_override:
            request.headers["x-headroom-base-url"] = override
        if spec.forward_original_path:
            request.headers["x-headroom-original-path"] = request.path.split("?", 1)[0]
        if spec.headroom_path:
            _, sep, query = request.path.partition("?")
            request.path = f"{spec.headroom_path}{sep}{query}"
    request.scheme = "http"
    request.host = LOOPBACK
    request.port = port
    request.host_header = f"{LOOPBACK}:{port}"


def endpoint_label(request: http.Request, spec: RouteSpec | None = None, routes: RouteRegistry | None = None) -> str:
    """Return a sanitized low-cardinality telemetry label for the request endpoint."""
    registry = routes if routes is not None else DEFAULT_ROUTES
    return registry.format_label(request.host, request.path, spec)


def _is_restorable_mime(mime: str) -> bool:
    return mime == "application/json" or mime.endswith("+json") or mime == "text/event-stream"


def _should_offload_response(raw: bytes | None, encoding: str) -> bool:
    return raw is not None and (encoding != "identity" or len(raw) >= RESPONSE_OFFLOAD_BYTES)


def _stream_protocol(spec: RouteSpec | None, path: str) -> StreamProtocol:
    if spec is None:
        return StreamProtocol.GENERIC
    if spec.backend == "openai":
        endpoint = spec.headroom_path or path.partition("?")[0]
        if endpoint.endswith("/chat/completions"):
            return StreamProtocol.CHAT
        if "responses" in endpoint.split("/"):
            return StreamProtocol.RESPONSES
        return StreamProtocol.GENERIC
    return StreamProtocol.GEMINI if spec.backend == "google" else StreamProtocol.ANTHROPIC


def _restore_response_body(
    raw: bytes | None,
    encoding: str,
    mime: str,
    mapping: dict[str, str],
    sorted_keys: tuple[str, ...] | None = None,
    max_key_len: int | None = None,
    protocol: StreamProtocol = StreamProtocol.GENERIC,
    expected_missing: frozenset[str] = frozenset(),
) -> tuple[bytes, Restoration]:
    body = _checked_body(raw, encoding)
    if mime == "text/event-stream":
        stream = SSE(
            mapping, require_terminal=True, protocol=protocol, sorted_keys=sorted_keys,
            max_key_len=max_key_len, expected_missing=expected_missing,
        )
        restored = stream.transform(body, final=True)
        if stream.limit_exceeded:
            raise OutputLimit("buffered SSE limit")
        if stream.failed:
            raise MalformedStream(stream.failure_code)
        return restored, Restoration.from_stream(stream)
    count = ReplacementCount(expected_missing=expected_missing)
    with restoration_slot(), output_budget(MAX_RESTORED_BYTES):
        parsed = json.loads(body)
        usage = extract_usage(parsed)
        restored = dump(restore_json(parsed, mapping, count=count))
    return restored, Restoration(placeholders=count.total, usage=usage, expected_mapping_misses=count.missing)


def _inspect_json(raw: bytes, encoding: str, expected_missing: frozenset[str]) -> Restoration:
    try:
        body = _checked_body(raw, encoding)
    except RequestTooLarge:
        # Usage inspection is optional when no placeholders need restoring.
        return Restoration()
    try:
        parsed = json.loads(body)
        count = ReplacementCount(expected_missing=expected_missing)
        restore_json(parsed, {}, count=count)
        return Restoration(usage=extract_usage(parsed), expected_mapping_misses=count.missing)
    except (ValueError, TypeError, RecursionError):
        return Restoration()


async def _inspect_unmapped_response(
    response: http.Response, expected_missing: frozenset[str],
) -> Restoration:
    encoding = message_encoding(response)
    raw = response.raw_content or b""
    if len(raw) > MAX_BODY:
        return Restoration()
    if _should_offload_response(raw, encoding):
        return await asyncio.to_thread(_inspect_json, raw, encoding, expected_missing)
    return _inspect_json(raw, encoding, expected_missing)


class _SSEStream:
    """Adapt SSE to mitmproxy's response.stream iterable contract.

    mitmproxy wraps a ``bytes`` return from ``response.stream(chunk)`` as
    ``[chunk]`` without filtering ``b""``, which emits a premature ``0\\r\\n\\r\\n``
    chunked terminator on HTTP/1.1 responses whenever a partial SSE frame is
    buffered. Returning ``()`` omits empty ResponseData events.
    """

    def __init__(self, inner: SSE, authorized: Callable[[], bool]) -> None:
        self.inner = inner
        self.authorized = authorized

    def __call__(self, chunk: bytes) -> tuple[bytes, ...]:
        if not self.inner.failed and not self.authorized():
            return (self.inner.abort(ValueError("session revoked")),)
        output = self.inner(chunk)
        return (output,) if output else ()


def _unwrap_stream(response: http.Response | None) -> SSE | None:
    if response is None:
        return None
    stream = response.stream.inner if isinstance(response.stream, _SSEStream) else response.stream
    return stream if isinstance(stream, SSE) else None


def _finish_stream(response: http.Response | None) -> Restoration:
    stream = _unwrap_stream(response)
    if stream is not None:
        result = Restoration.from_stream(stream)
        stream.clear()
        return result
    return Restoration()


def _client_conn_id(flow: http.HTTPFlow) -> str | None:
    client_conn = getattr(flow, "client_conn", None)
    conn_id = getattr(client_conn, "id", None)
    return conn_id if isinstance(conn_id, str) and conn_id else None


def _declared_content_length(request: http.Request) -> int | None:
    raw = request.headers.get("content-length", "").strip()
    if not raw or not raw.isdigit():
        return None
    return int(raw)


def _write_restoration_error(response: http.Response, reason: str) -> None:
    response.status_code = 502
    response.headers.clear()
    response.headers["content-type"] = "application/json"
    response.content = dump({"error": {"code": reason}})


def _disable_script_reload() -> None:
    """Stop mitmproxy from hot-reloading addon.py against stale sys.modules."""
    addons = getattr(getattr(ctx, "master", None), "addons", None)
    if addons is None:
        return
    loader = addons.get("scriptloader")
    for script in getattr(loader, "addons", ()):
        task = getattr(script, "reloadtask", None)
        if task is not None and not task.done():
            task.cancel()


def _classify_protection_failure(exc: Exception) -> tuple[int, bytes | None, str]:
    """Map a request-protection exception to (http_status, body_or_none, reason_code)."""
    if isinstance(exc, RequestTooLarge):
        return 413, b"DLP request body exceeds the size limit", "request_too_large"
    if isinstance(exc, (BodyEncodingError, SensitiveJsonField)):
        reason = "body_encoding" if isinstance(exc, BodyEncodingError) else "sensitive_field"
        return 422, str(exc).encode("ascii"), reason
    if isinstance(exc, BudgetExceeded):
        return 413, b"DLP request exceeds the mapping budget", "mapping_budget"
    if isinstance(exc, CapacityExceeded):
        return 503, b"DLP capacity exceeded; retry later", "capacity_exceeded"
    if isinstance(exc, IncompleteEvaluation) and exc.status == "incomplete":
        return 422, b"DLP evaluation did not complete", "incomplete_evaluation"
    return 422, None, "sanitize_error"


SCOPE_SWEEP_SECONDS = 0.5


class DLP:
    """mitmproxy addon enforcing request DLP sanitization and response restoration."""

    # mitmproxy dispatches these hooks by name.
    def configure(self, updated: set[str]) -> None:
        """Reject ``stream_large_bodies`` because DLP requires buffered request bodies."""
        if "stream_large_bodies" in updated and ctx.options.stream_large_bodies:
            raise exceptions.OptionsError("DLP requires buffered request bodies")

    def running(self) -> None:
        """Initialize configuration, policy, scanner, and stats when mitmproxy starts."""
        self._cancel_sweep()
        self.scanner = None
        self._conn_scopes.clear()
        self._flow_scopes.clear()
        self._flow_mapping_bytes.clear()
        self._stream_snapshot_bytes.clear()
        self._admission.reset()
        self._inflight_budget.reset()
        self._snapshot_budget.reset()
        config = child_runtime_config()
        self.routes = self._injected_routes if self._injected_routes is not None else config.routes
        self.forward = prepare_origin if config.mode == Mode.DLP_ONLY else prepare_forwarding
        if config.mode.dlp_enabled:
            policy = load_policy()
            expected = os.environ.get(POLICY_FINGERPRINT_ENV)
            if expected and policy.fingerprint() != expected:
                raise PolicyError("Policy changed during stack startup; restart the stack.")
            self.stats = DLPStats(
                self.stats_file if self.stats_file is not None else config.stats_file,
                event_log=self._resolve_event_log_path(config),
            )
            scanner = Scanner(policy)
            scanner.sanitize({"text": "Przykładowe zdanie. Sample sentence."}, commit=False)
            scanner.clear_vault()
            scanner.reset_metrics()
            self.stats.reset(policy=policy, scanner=scanner, resources=self.resource_metrics)
            self.scanner = scanner
        self.config = config
        _disable_script_reload()
        print(config.mode.proxy_ready_message, flush=True)

    def _resolve_event_log_path(self, config: RuntimeConfig) -> Path | None:
        if self.event_log_file is not None:
            return self.event_log_file
        return config.event_log_file if config.event_log else None

    def _store_flow_meta(
        self, flow: http.HTTPFlow, *, endpoint: str, request_bytes: int, scan_ms: float, mapping: Mapping[str, str],
    ) -> None:
        counts = count_redactions(mapping)
        flow.metadata[FLOW_EVENT_META] = {
            "endpoint": endpoint,
            "request_bytes": request_bytes,
            "scan_ms": scan_ms,
            "redactions_total": sum(counts.values()),
            "by_kind": dict(sorted(counts.items())),
        }

    def _terminal_event(
        self,
        owned: bool,
        meta: Mapping[str, Any] | None,
        *,
        response: http.Response | None,
        mime: str,
        result: Restoration,
        reason: str | None = None,
    ) -> FlowEvent | None:
        if not owned:
            return None
        info = meta if isinstance(meta, Mapping) else {}
        return FlowEvent(
            outcome=RequestOutcome.PROTECTED.value,
            endpoint=str(info.get("endpoint", "")),
            status=int(getattr(response, "status_code", 0)) if response is not None else 0,
            reason=reason,
            request_bytes=int(info.get("request_bytes", 0)),
            scan_ms=float(info.get("scan_ms", 0.0)),
            redactions_total=int(info.get("redactions_total", 0)),
            by_kind=dict(info.get("by_kind", {})),
            response_mime=_event_mime(mime),
            placeholders_restored=result.placeholders,
            decode_errors=result.decode_errors,
            sse_abort=result.sse_abort,
        )

    def _reject_oversize_headers(self, flow: http.HTTPFlow, spec: RouteSpec | None, declared: int) -> None:
        prefix = b"DLP" if self.config.mode.dlp_enabled else b"Proxy"
        flow.response = http.Response.make(413, prefix + b" request body exceeds the size limit")
        if self.config.mode.dlp_enabled:
            event = FlowEvent(
                outcome=RequestOutcome.FAILED.value,
                endpoint=endpoint_label(flow.request, spec, self.routes),
                status=413,
                reason="request_too_large",
                request_bytes=declared,
            )
            self.stats.record_outcome_deferred(RequestOutcome.FAILED, status=413, event=event)

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        """Early-reject strict unmapped hosts and oversized declared Content-Length bodies."""
        request = flow.request
        try:
            spec = self.routes.match(request.host, request.path)
        except RouteMatchError:
            return  # The request hook rejects requests that cannot be routed safely.
        if spec is None:
            if _unmapped_outcome(request.host, self.config, self.routes) == RequestOutcome.UNMAPPED_BLOCKED:
                self._handle_unmapped(flow, RequestOutcome.UNMAPPED_BLOCKED)
            return
        declared = _declared_content_length(request)
        if declared is None or declared <= MAX_BODY:
            return
        self._reject_oversize_headers(flow, spec, declared)

    def _handle_unmapped(self, flow: http.HTTPFlow, outcome: RequestOutcome) -> None:
        if outcome == RequestOutcome.UNSUPPORTED:
            return
        if outcome == RequestOutcome.UNMAPPED_BLOCKED:
            flow.response = http.Response.make(403, b"DLP strict route policy blocks unregistered API routes")
        self.stats.record_outcome_deferred(outcome)

    async def request(self, flow: http.HTTPFlow) -> None:
        """Classify, sanitize, and forward intercepted requests or reject unsupported traffic."""
        if flow.response is not None:
            return
        request = flow.request
        try:
            spec = self.routes.match(request.host, request.path)
        except RoutePathTooLongError:
            await self._reject(
                flow, RequestOutcome.REJECTED, 414, b"Proxy request path exceeds the route length limit",
                reason="path_length",
            )
            return
        except RouteMatchError:
            await self._reject(
                flow, RequestOutcome.FAILED, 503, b"Proxy route configuration is ambiguous",
                reason="ambiguous_route",
            )
            return
        port = self.config.headroom[spec.backend] if spec is not None else None
        outcome, port = _classify_request(request, self.config, self.routes, port)
        if port is None:
            self._handle_unmapped(flow, outcome)
            return
        if outcome is RequestOutcome.REJECTED:
            component = b"DLP" if self.config.mode.dlp_enabled else b"Proxy"
            await self._reject(
                flow, outcome, 415,
                component + b" requires HTTPS POST with JSON (identity/gzip/deflate/zstd) and no trailers",
                reason=rejection_reason(request),
                endpoint=endpoint_label(request, spec, self.routes),
            )
            return
        if outcome is RequestOutcome.COMPRESSION_ONLY:
            await self._compress(flow, port, spec)
            return
        if self.scanner is None:
            await self._reject(
                flow, RequestOutcome.FAILED, 503, b"DLP scanner unavailable",
                reason="scanner_unavailable",
                endpoint=endpoint_label(request, spec, self.routes),
            )
            return
        await self._protect(flow, port, self.scanner, spec)

    async def _compress(self, flow: http.HTTPFlow, port: int, spec: RouteSpec | None) -> None:
        request = flow.request
        flow.response = http.Response.make(422, b"Compression router could not process the request")
        try:
            body = _checked_body(request.raw_content, message_encoding(request))
            await asyncio.to_thread(_json_body, body)
            self.forward(request, port, body, spec)
        except RequestTooLarge:
            flow.response = http.Response.make(413, b"Proxy request body exceeds the size limit")
        except BodyEncodingError as exc:
            flow.response = http.Response.make(422, str(exc).encode("ascii"))
        except Exception:
            return
        else:
            flow.metadata[COMPRESSION_FLOW] = True
            flow.response = None

    async def _protect(self, flow: http.HTTPFlow, port: int, scanner: Scanner, spec: RouteSpec | None) -> None:
        # mitmproxy forwards when the request hook returns without a response.
        flow.response = http.Response.make(422, b"DLP could not sanitize the request")
        flow.metadata[STREAM_PROTOCOL] = _stream_protocol(spec, flow.request.path)
        flow.metadata[PROTECTED_FLOW] = True
        self.stats.begin_flow(scanner)
        try:
            await self._forward_protected(flow, port, scanner, spec)
        except asyncio.CancelledError:
            discarded = self._discard_protection(flow)
            if discarded.owned:
                endpoint = (
                    str(discarded.meta.get("endpoint", ""))
                    if discarded.meta is not None
                    else endpoint_label(flow.request, spec, self.routes)
                )
                event = FlowEvent(outcome=RequestOutcome.FAILED.value, endpoint=endpoint, status=0, reason="cancelled")
                self.stats.record_terminal("", Restoration(), event=event)
            raise

    def http_connect(self, flow: http.HTTPFlow) -> None:
        """Authenticate Proxy-Authorization on CONNECT tunnels and bind session vault scope."""
        auth = flow.request.headers.pop("proxy-authorization", None)
        conn_id = _client_conn_id(flow)
        if conn_id is None or not self.config.mode.dlp_enabled or self.config.vault_scope != VaultScope.SESSION:
            return
        scope_id = verify_proxy_authorization(self.config.state_dir, auth)
        if scope_id is not None:
            self._conn_scopes[conn_id] = scope_id
        else:
            self._conn_scopes.pop(conn_id, None)

    def client_disconnected(self, client: connection.Client) -> None:
        """Check only the disconnecting session. The timer handles unrelated scopes."""
        self._scope_live(self._conn_scopes.pop(client.id, None))

    def done(self) -> None:
        """Clear all vaults, active flow mappings, scope maps, and capacity budgets on shutdown."""
        self._cancel_sweep()
        if self.scanner is not None:
            self.scanner.clear_vault()
        for mapping in self.mappings.values():
            mapping.clear()
        self.mappings.clear()
        self._flow_scopes.clear()
        self._conn_scopes.clear()
        self._flow_mapping_bytes.clear()
        self._stream_snapshot_bytes.clear()
        self._admission.reset()
        self._inflight_budget.reset()
        self._snapshot_budget.reset()

    def _cancel_sweep(self) -> None:
        if self._sweep_timer is not None:
            self._sweep_timer.cancel()
            self._sweep_timer = None

    def _schedule_sweep(self) -> None:
        if self._sweep_timer is None:
            self._sweep_timer = asyncio.get_running_loop().call_later(SCOPE_SWEEP_SECONDS, self._on_sweep)

    def _on_sweep(self) -> None:
        self._sweep_timer = None
        try:
            self._sweep_deleted_scopes()
        finally:
            self._schedule_sweep()

    def _scope_live(self, scope: str | None) -> bool:
        if scope is None or scope == DEFAULT_SCOPE or session_exists(self.config.state_dir, scope):
            return True
        if self.scanner is not None:
            self.scanner.delete_scope(scope)
        return False

    def _sweep_deleted_scopes(self) -> None:
        if self.scanner is None or self.config.vault_scope != VaultScope.SESSION:
            return
        for scope_id in self.scanner.active_scopes():
            self._scope_live(scope_id)

    def _resolve_flow_scope(self, flow: http.HTTPFlow) -> str | None:
        if self.config.vault_scope == VaultScope.SHARED:
            return DEFAULT_SCOPE
        conn_id = _client_conn_id(flow)
        if conn_id is None:
            return None
        scope_id = self._conn_scopes.get(conn_id)
        if scope_id is None:
            return None
        if self._scope_live(scope_id):
            return scope_id
        self._conn_scopes.pop(conn_id, None)
        return None

    def _release_flow_budgets(self, flow_id: str) -> None:
        self._inflight_budget.release(self._flow_mapping_bytes.pop(flow_id, 0))
        self._snapshot_budget.release(self._stream_snapshot_bytes.pop(flow_id, 0))

    def _discard_protection(self, flow: http.HTTPFlow) -> DiscardedFlow:
        scope = self._flow_scopes.pop(flow.id, None)
        meta = flow.metadata.pop(FLOW_EVENT_META, None)
        self._release_flow_budgets(flow.id)
        mapping = self.mappings.pop(flow.id, None)
        if mapping is not None:
            mapping.clear()
        owned = bool(flow.metadata.pop(PROTECTED_FLOW, False))
        if owned:
            self.stats.end_flow()
        return DiscardedFlow(owned=owned, scope=scope, meta=meta if isinstance(meta, Mapping) else None)

    async def _fail_protected(
        self,
        flow: http.HTTPFlow,
        status: int,
        message: bytes | None = None,
        *,
        reason: str | None = None,
        endpoint: str = "",
        request_bytes: int = 0,
        scan_ms: float = 0.0,
    ) -> None:
        if not self._discard_protection(flow).owned:
            return
        if message is not None:
            await self._reject(
                flow, RequestOutcome.FAILED, status, message,
                reason=reason, endpoint=endpoint, request_bytes=request_bytes, scan_ms=scan_ms,
            )
            return
        event = FlowEvent(
            outcome=RequestOutcome.FAILED.value, endpoint=endpoint, status=status,
            reason=reason, request_bytes=request_bytes, scan_ms=scan_ms,
        )
        await self.stats.record_outcome_async(RequestOutcome.FAILED, status=status, event=event)

    async def _forward_protected(
        self, flow: http.HTTPFlow, port: int, scanner: Scanner, spec: RouteSpec | None,
    ) -> None:
        request = flow.request
        request.headers.pop("proxy-authorization", None)
        mapping: dict[str, str] = {}
        endpoint = endpoint_label(request, spec, self.routes)
        req_bytes = len(request.raw_content or b"")
        started = time.perf_counter()
        telemetry = RequestScanTelemetry()
        try:
            scope = self._resolve_flow_scope(flow)
            if scope is not None and scope != DEFAULT_SCOPE:
                self._schedule_sweep()
            content, mapping, size = await _scan_request(
                scanner, request.raw_content, message_encoding(request), scope=scope, admission=self._admission,
                strict=self.config.route_policy == RoutePolicy.STRICT, telemetry=telemetry,
            )
            req_bytes = size
            scan_ms = (time.perf_counter() - started) * 1000
            self.stats.record_scan(size, scan_ms)
            if not flow.metadata.get(PROTECTED_FLOW):
                mapping.clear()
                await self.stats.record_terminal_async()
                return
            map_bytes = mapping_bytes(mapping)
            if not self._inflight_budget.reserve(map_bytes):
                raise CapacityExceeded("In-flight mapping byte budget exceeded")
            self._flow_mapping_bytes[flow.id] = map_bytes
            self.forward(request, port, content, spec)
            if self._scope_live(scope):
                scanner.commit_mappings(mapping, scope=scope)
            self.mappings[flow.id] = mapping
            self._flow_scopes[flow.id] = scope
            self._store_flow_meta(flow, endpoint=endpoint, request_bytes=size, scan_ms=scan_ms, mapping=mapping)
            flow.response = None
        except Exception as exc:
            mapping.clear()
            self.stats.record_incomplete(exc)
            status, body, reason = _classify_protection_failure(exc)
            await self._fail_protected(
                flow, status, body,
                reason=reason, endpoint=endpoint, request_bytes=req_bytes,
                scan_ms=(time.perf_counter() - started) * 1000,
            )
        else:
            await self.stats.record_request_async(
                mapping,
                endpoint=endpoint,
                client_http=_client_http_version(request),
                normalized_detections=telemetry.normalized_detections,
                encoded_detections=telemetry.encoded_detections,
                encoded_scan_skipped=telemetry.encoded_scan_skipped,
            )

    async def _reject(
        self,
        flow: http.HTTPFlow,
        outcome: RequestOutcome,
        status: int,
        message: bytes,
        *,
        reason: str | None = None,
        endpoint: str = "",
        request_bytes: int = 0,
        scan_ms: float = 0.0,
    ) -> None:
        flow.response = http.Response.make(status, message)
        if self.config.mode.dlp_enabled:
            event = FlowEvent(
                outcome=outcome.value, endpoint=endpoint, status=status,
                reason=reason, request_bytes=request_bytes, scan_ms=scan_ms,
            )
            await self.stats.record_outcome_async(outcome, reason=reason, status=status, event=event)

    def __init__(
        self,
        stats_file: Path | None = None,
        routes: RouteRegistry | None = None,
        *,
        event_log_file: Path | None = None,
        max_active_scans: int = MAX_ACTIVE_SCANS,
        max_queued_scans: int = MAX_QUEUED_SCANS,
        max_pending_scan_bytes: int = MAX_PENDING_SCAN_BYTES,
        max_inflight_mapping_bytes: int = MAX_INFLIGHT_MAPPING_BYTES,
        max_restoration_snapshot_bytes: int = MAX_RESTORATION_SNAPSHOT_BYTES,
    ) -> None:
        self.scanner: Scanner | None = None
        self.mappings: dict[str, dict[str, str]] = {}
        self._sweep_timer: asyncio.TimerHandle | None = None
        self._conn_scopes: dict[str, str] = {}
        self._flow_scopes: dict[str, str | None] = {}
        self._flow_mapping_bytes: dict[str, int] = {}
        self._stream_snapshot_bytes: dict[str, int] = {}
        self._admission = ScanAdmission(
            max_active=max_active_scans,
            max_queued=max_queued_scans,
            max_pending_bytes=max_pending_scan_bytes,
        )
        self._inflight_budget = ResourceBudget(max_inflight_mapping_bytes)
        self._snapshot_budget = ResourceBudget(max_restoration_snapshot_bytes)
        self.config: RuntimeConfig = DEFAULT_CONFIG
        self._injected_routes: RouteRegistry | None = routes
        self.routes: RouteRegistry = routes if routes is not None else DEFAULT_ROUTES
        self.forward: Callable[[http.Request, int, bytes, RouteSpec | None], None] = prepare_forwarding
        self.stats_file: Path | None = stats_file
        self.event_log_file: Path | None = event_log_file
        self.stats: DLPStats = DLPStats(
            stats_file if stats_file is not None else STATS_FILE,
            event_log=event_log_file,
        )
        self.stats._resources_provider = self.resource_metrics

    def resource_metrics(self) -> dict[str, int]:
        """Return current, peak, limit, and rejection counters for all DLP budgets."""
        inflight, inflight_peak, inflight_limit, inflight_rej = self._inflight_budget.snapshot()
        snap, snap_peak, snap_limit, snap_rej = self._snapshot_budget.snapshot()
        return {
            "scans_active": self._admission.active,
            "scans_active_peak": self._admission.peak_active,
            "scans_active_limit": self._admission.max_active,
            "scans_queued": self._admission.queued,
            "scans_queued_peak": self._admission.peak_queued,
            "scans_queued_limit": self._admission.max_queued,
            "pending_scan_bytes": self._admission.pending_bytes,
            "pending_scan_peak_bytes": self._admission.peak_pending_bytes,
            "pending_scan_limit_bytes": self._admission.max_pending_bytes,
            "inflight_mapping_bytes": inflight,
            "inflight_mapping_peak_bytes": inflight_peak,
            "inflight_mapping_limit_bytes": inflight_limit,
            "restoration_snapshot_bytes": snap,
            "restoration_snapshot_peak_bytes": snap_peak,
            "restoration_snapshot_limit_bytes": snap_limit,
            "overload_rejections": self._admission.rejections + inflight_rej + snap_rej,
        }

    def _restoration_snapshot(
        self, flow_mapping: Mapping[str, str], *, scope: str | None = DEFAULT_SCOPE,
        lost: set[str] | None = None,
    ) -> tuple[dict[str, str], tuple[str, ...], int]:
        if self.scanner is not None:
            return self.scanner.restoration_snapshot(flow_mapping, scope=scope, lost=lost)
        copied = dict(flow_mapping)
        sorted_keys = tuple(sorted(copied))
        return copied, sorted_keys, max((len(key) for key in sorted_keys), default=0)

    def _reserve_snapshot(self, mapping: Mapping[str, str], lost: set[str]) -> int:
        size = mapping_bytes(mapping)
        if not self._snapshot_budget.reserve(size):
            raise OutputLimit("restoration snapshot budget")
        diagnostic_size = sum(len(token.encode()) for token in lost)
        if diagnostic_size and not self._snapshot_budget.reserve(diagnostic_size):
            lost.clear()
            return size
        return size + diagnostic_size

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        """Attach streaming SSE restoration before body bytes arrive when eligible."""
        if flow.response is None or content_type(flow.response) != "text/event-stream":
            return
        if not self.config.mode.dlp_enabled and flow.metadata.get(COMPRESSION_FLOW):
            flow.response.stream = True
            return
        if flow.id in self.mappings and message_encoding(flow.response) == "identity":
            scope = self._flow_scopes.get(flow.id)
            if not self._scope_live(scope):
                _write_restoration_error(flow.response, "session_revoked")
                return
            lost: set[str] = set()
            mapping, sorted_keys, max_key_len = self._restoration_snapshot(self.mappings[flow.id], scope=scope, lost=lost)
            try:
                snap_bytes = self._reserve_snapshot(mapping, lost)
            except OutputLimit:
                mapping.clear()
                flow.metadata[SNAPSHOT_LIMIT_FLOW] = True
                _write_restoration_error(flow.response, "restoration_limit")
                return
            self._stream_snapshot_bytes[flow.id] = snap_bytes
            _invalidate_body_headers(flow.response)
            flow.response.headers.pop("content-length", None)
            protocol = flow.metadata.get(STREAM_PROTOCOL, StreamProtocol.GENERIC)
            flow.response.stream = _SSEStream(SSE(
                mapping, require_terminal=True, protocol=protocol, sorted_keys=sorted_keys,
                max_key_len=max_key_len, expected_missing=frozenset(lost),
            ), lambda: self._scope_live(scope))

    async def _restore_buffered(
        self,
        cleanup: ExitStack,
        response: http.Response,
        mime: str,
        mapping: dict[str, str],
        sorted_keys: tuple[str, ...],
        max_key_len: int,
        protocol: StreamProtocol,
        expected_missing: frozenset[str],
        scope: str | None,
    ) -> Restoration:
        encoding = message_encoding(response)
        raw = response.raw_content
        if _should_offload_response(raw, encoding):
            worker = asyncio.create_task(asyncio.to_thread(
                _restore_response_body, raw, encoding, mime, mapping, sorted_keys, max_key_len, protocol, expected_missing,
            ))
            try:
                restored, result = await asyncio.shield(worker)
            except asyncio.CancelledError:
                deferred = cleanup.pop_all()

                def finish(task: asyncio.Task[tuple[bytes, Restoration]]) -> None:
                    deferred.close()
                    if not task.cancelled():
                        task.exception()

                worker.add_done_callback(finish)
                raise
        else:
            restored, result = _restore_response_body(
                raw, encoding, mime, mapping, sorted_keys, max_key_len, protocol, expected_missing,
            )
        if not self._scope_live(scope):
            raise ValueError("session revoked")
        _replace_body(response, restored)
        return result

    async def _restore_flow_response(
        self, response: http.Response, mime: str, flow_mapping: dict[str, str], *, scope: str | None, protocol: StreamProtocol,
    ) -> Restoration:
        cleanup = ExitStack()
        try:
            if not self._scope_live(scope):
                raise ValueError("session revoked")
            lost: set[str] = set()
            mapping, sorted_keys, max_key_len = self._restoration_snapshot(flow_mapping, scope=scope, lost=lost)
            cleanup.callback(mapping.clear)
            snap_bytes = self._reserve_snapshot(mapping, lost)
            cleanup.callback(self._snapshot_budget.release, snap_bytes)
            expected_missing = frozenset(lost)
            if not mapping and mime != "text/event-stream":
                return await _inspect_unmapped_response(response, expected_missing)
            return await self._restore_buffered(
                cleanup, response, mime, mapping, sorted_keys, max_key_len, protocol, expected_missing, scope,
            )
        except (ValueError, TypeError, RecursionError) as exc:
            LOG.warning("DLP response restoration failed")
            limited = isinstance(exc, (OutputLimit, RequestTooLarge))
            reason = "restoration_limit" if limited else "restoration_failed"
            if isinstance(exc, (BodyEncodingError, MalformedStream)):
                reason = str(exc)
            _write_restoration_error(response, reason)
            return Restoration(
                decode_errors=int(not limited), sse_abort=mime == "text/event-stream", output_limit=limited,
            )
        finally:
            cleanup.close()

    async def response(self, flow: http.HTTPFlow) -> None:
        """Restore placeholders on buffered responses, release budgets, and record telemetry."""
        owned = bool(flow.metadata.pop(PROTECTED_FLOW, False))
        meta = flow.metadata.pop(FLOW_EVENT_META, None)
        snapshot_limited = bool(flow.metadata.pop(SNAPSHOT_LIMIT_FLOW, False))
        flow_mapping = self.mappings.pop(flow.id, None)
        flow_scope = self._flow_scopes.pop(flow.id, None)
        if not owned and flow_mapping is None:
            return
        response = flow.response
        mime = "text/event-stream" if snapshot_limited else (content_type(response) if response is not None else "")
        result = Restoration(sse_abort=True, output_limit=True) if snapshot_limited else Restoration()
        try:
            if response is not None and not snapshot_limited:
                protocol = flow.metadata.get(STREAM_PROTOCOL, StreamProtocol.GENERIC)
                result = await self._response_result(response, mime, flow_mapping, scope=flow_scope, protocol=protocol)
        finally:
            self._release_flow_budgets(flow.id)
            if flow_mapping is not None:
                flow_mapping.clear()
            if owned:
                self.stats.end_flow()
            event = self._terminal_event(owned, meta, response=response, mime=mime, result=result)
            await self.stats.record_terminal_async(
                mime, result, scope=flow_scope, transport=TransportOutcome(response_framing=_response_framing(response)),
                event=event,
            )

    async def _response_result(
        self, response: http.Response, mime: str, mapping: dict[str, str] | None, *, scope: str | None, protocol: StreamProtocol,
    ) -> Restoration:
        if response.stream:
            return _finish_stream(response)
        if mapping is not None and _is_restorable_mime(mime):
            return await self._restore_flow_response(response, mime, mapping, scope=scope, protocol=protocol)
        return Restoration()

    def error(self, flow: http.HTTPFlow) -> None:
        """Clean up protection state and record transport errors when a flow aborts."""
        tracked = flow.id in self.mappings
        discarded = self._discard_protection(flow)
        if discarded.owned or tracked:
            response = flow.response
            mime = content_type(response) if tracked and response is not None else ""
            stream = _unwrap_stream(response)
            incomplete = bool(stream is not None and stream.require_terminal and not stream.terminal and not stream.aborted)
            transport = TransportOutcome(
                response_framing=_response_framing(response),
                flow_error=True,
                disconnect_before_terminal=incomplete,
            )
            restoration = _finish_stream(response)
            event = self._terminal_event(
                discarded.owned, discarded.meta, response=response, mime=mime, result=restoration, reason="flow_error",
            )
            self.stats.record_terminal(mime, restoration, scope=discarded.scope, transport=transport, event=event)


addons = [DLP()]

if __name__ == "__main__":
    addons[0].running()

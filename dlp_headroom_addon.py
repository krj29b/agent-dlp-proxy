"""Local HTTP JSON and SSE DLP for explicitly mapped model endpoints."""

import asyncio
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
import json
import logging
import math
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile
from threading import Lock
import time
from typing import Any
import zlib

from backports import zstd as zstd_codec
from mitmproxy import connection, ctx, exceptions, http


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dlp.engine import DEFAULT_SCOPE, MAX_CACHE, MAX_SESSION_MAPPINGS, CacheMetrics, Scanner, VaultMetrics  # noqa: E402
from dlp.policy import POLICY_FINGERPRINT_ENV, Policy, PolicyError, load_policy  # noqa: E402
from dlp.sse import MAX_BODY, MAX_RESTORED_BYTES, SSE, OutputLimit, ReplacementCount, dump, output_budget, restoration_slot, restore_json  # noqa: E402
from route_registry import DEFAULT_ROUTES, AmbiguousRouteError, RouteRegistry, RouteSpec  # noqa: E402
from runtime_config import DEFAULT_CONFIG, LOOPBACK, Mode, RuntimeConfig, VaultScope, child_runtime_config  # noqa: E402
from session_scope import session_exists, verify_proxy_authorization  # noqa: E402


LOG = logging.getLogger("ai-dlp")
ENDPOINTS: dict[str, tuple[re.Pattern[str], str]] = {
    spec.host: (spec.compiled(), spec.backend) for spec in DEFAULT_ROUTES.routes
}
STATS_FILE = DEFAULT_CONFIG.stats_file
MAX_RECENT_EVENTS = 15
MAX_EVENT_TOKENS = 8
MAX_ENDPOINT_ENTRIES = 64
SCAN_WINDOW = 256
COMPRESSION_FLOW = "agent_dlp_compression_only"
PROTECTED_FLOW = "agent_dlp_protected"
SUPPORTED_REQUEST_ENCODINGS = frozenset({"identity", "gzip", "deflate", "zstd"})
RESPONSE_OFFLOAD_BYTES = 32 * 1024


class RequestOutcome(StrEnum):
    UNSUPPORTED = "unsupported"
    REJECTED = "rejected"
    FAILED = "blocked"
    PROTECTED = "protected"
    COMPRESSION_ONLY = "compression-only"


class RequestTooLarge(ValueError):
    """A request body exceeds the DLP size limit."""


@dataclass(frozen=True)
class Restoration:
    placeholders: int = 0
    decode_errors: int = 0
    sse_abort: bool = False
    output_limit: bool = False

    @classmethod
    def from_stream(cls, stream: SSE) -> "Restoration":
        return cls(stream.restored_placeholders, stream.decode_fallbacks, stream.aborted, stream.limit_exceeded)


def _policy_summary(policy: Policy) -> dict[str, str | int | bool]:
    return {
        "fingerprint_prefix": policy.fingerprint()[:12],
        "deny_terms_count": len(policy.deny_terms),
        "internal_domains_count": len(policy.internal_domains),
        "allow_terms_count": len(policy.allow_terms),
        "mask_local_usernames": policy.mask_local_usernames,
        "mask_private_ips": policy.mask_private_ips,
        "prose_ner_enabled": policy.prose_ner.enabled,
    }


def _placeholder_kind(placeholder: str) -> str:
    return placeholder.removeprefix("[REDACTED_").rsplit("_", 1)[0]


def count_redactions(mapping: Mapping[str, str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for placeholder in mapping:
        kind = _placeholder_kind(placeholder)
        if kind != "LITERAL":
            counts[kind] = counts.get(kind, 0) + 1
    return counts


def recent_placeholders(mapping: Mapping[str, str], limit: int = MAX_EVENT_TOKENS) -> list[str]:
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


class DLPStats:
    """Persist only counts, categories, and placeholder metadata for the active session, never values."""

    def __init__(self, path: Path | str = STATS_FILE) -> None:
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
        self._started = time.monotonic()
        self._scan_samples: deque[float] = deque(maxlen=SCAN_WINDOW)
        self._scan_sum = 0.0

    @staticmethod
    def _empty() -> dict[str, Any]:
        return {
            "schema_version": 2,
            "started_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "uptime_seconds": 0,
            "in_flight": 0,
            "requests": 0,
            "requests_with_redactions": 0,
            "rejected": 0,
            "rejected_by_reason": {},
            "blocked": 0,
            "blocked_by_status": {"413": 0, "422": 0, "503": 0},
            "secrets_total": 0,
            "redactions_total": 0,
            "by_kind": {},
            "by_endpoint": {},
            "vault": {},
            "restoration": {
                "responses_json": 0, "responses_sse": 0, "placeholders_restored_total": 0,
                "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0},
            },
            "performance": {
                "bytes_scanned_total": 0, "scan_latency_ms": {"count": 0, "avg": 0.0, "p95": 0.0, "max": 0.0},
                "span_cache": {},
            },
            "policy": None,
            "recent": [],
        }

    def _warn_write_failure(self) -> None:
        if not self._warned:
            self._warned = True
            LOG.warning("DLP could not update local statistics")

    def _apply_request(self, mapping: Mapping[str, str], *, endpoint: str) -> None:
        counts = count_redactions(mapping)
        total = sum(counts.values())
        self.data["requests"] += 1
        self._apply_endpoint(endpoint, total)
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
        vault = scanner.vault_metrics() if scanner else VaultMetrics(0, MAX_SESSION_MAPPINGS, 0, 0, 0)
        cache = scanner.cache_metrics() if scanner else CacheMetrics(0, 0, 0, MAX_CACHE)
        self.data["vault"] = {**asdict(vault), "occupancy_pct": vault.occupancy_pct}
        performance = self.data["performance"]
        performance["span_cache"] = {**asdict(cache), "hit_rate_pct": cache.hit_rate_pct}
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

    def _take_pending(self) -> tuple[int, str] | None:
        with self.lock:
            pending = self._pending_snapshot
            if pending is None or pending[0] <= self._written_generation:
                return None
            return pending

    def _flush_pending(self) -> None:
        with self._io_lock:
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

    def reset(self, *, policy: Policy | None = None, scanner: Scanner | None = None) -> None:
        with self.lock:
            self.data = self._empty()
            self.data["policy"] = _policy_summary(policy) if policy is not None else None
            self._scanner = scanner
            self._started = time.monotonic()
            self._scan_samples.clear()
            self._scan_sum = 0.0
            staged = self._stage_snapshot()
        if staged:
            self._schedule_flush()

    def record_request(self, mapping: Mapping[str, str], *, endpoint: str = "") -> None:
        with self.lock:
            self._apply_request(mapping, endpoint=endpoint)
            staged = self._stage_snapshot()
        if staged:
            self._flush_pending()

    async def record_request_async(self, mapping: Mapping[str, str], *, endpoint: str = "") -> None:
        with self.lock:
            self._apply_request(mapping, endpoint=endpoint)
            staged = self._stage_snapshot()
        if staged:
            await asyncio.to_thread(self._flush_pending)

    def record_outcome(self, field: str, *, reason: str | None = None, status: int = 422) -> None:
        with self.lock:
            self._apply_outcome(field, reason=reason, status=status)
            staged = self._stage_snapshot()
        if staged:
            self._flush_pending()

    async def record_outcome_async(self, field: str, *, reason: str | None = None, status: int = 422) -> None:
        with self.lock:
            self._apply_outcome(field, reason=reason, status=status)
            staged = self._stage_snapshot()
        if staged:
            await asyncio.to_thread(self._flush_pending)

    def _stage_terminal(self, mime: str, result: Restoration) -> bool:
        with self.lock:
            if _is_restorable_mime(mime):
                stats = self.data["restoration"]
                field = "responses_sse" if mime == "text/event-stream" else "responses_json"
                stats[field] += 1
                stats["placeholders_restored_total"] += result.placeholders
                stats["fallbacks"]["decode_error"] += result.decode_errors
                stats["fallbacks"]["output_limit"] += int(result.output_limit)
                stats["fallbacks"]["sse_abort"] += int(result.sse_abort)
            return self._stage_snapshot()

    async def record_terminal_async(self, mime: str = "", result: Restoration = Restoration()) -> None:
        if self._stage_terminal(mime, result):
            await asyncio.to_thread(self._flush_pending)

    async def _flush_background(self) -> None:
        while True:
            with self.lock:
                generation = self._generation
            await asyncio.to_thread(self._flush_pending)
            with self.lock:
                if self._generation == generation:
                    return

    def record_terminal(self, mime: str, result: Restoration) -> None:
        if self._stage_terminal(mime, result):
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
    registry = routes if routes is not None else config.routes
    spec = registry.match(host, path)
    return config.headroom[spec.backend] if spec is not None else None


def content_type(message: http.Message) -> str:
    return message.headers.get("content-type", "").partition(";")[0].lower().strip()


def is_json(message: http.Message) -> bool:
    mime = content_type(message)
    return mime == "application/json" or mime.endswith("+json")


def message_encoding(message: http.Message) -> str:
    return message.headers.get("content-encoding", "identity").strip().lower() or "identity"


def is_supported_request(request: http.Request) -> bool:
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
    return _classify_request(request, config, route(request.host, request.path, config, routes))


def _classify_request(
    request: http.Request, config: RuntimeConfig, port: int | None,
) -> tuple[RequestOutcome, int | None]:
    if port is None:
        return RequestOutcome.UNSUPPORTED, None
    if not is_supported_request(request) or request.trailers:
        return RequestOutcome.REJECTED, port
    outcome = RequestOutcome.PROTECTED if config.mode.dlp_enabled else RequestOutcome.COMPRESSION_ONLY
    return outcome, port


def _decompress_zlib(body: bytes, wbits: int) -> bytes:
    decompressor = zlib.decompressobj(wbits)
    decoded = decompressor.decompress(body, MAX_BODY + 1)
    if len(decoded) > MAX_BODY or decompressor.unconsumed_tail:
        raise RequestTooLarge
    decoded += decompressor.flush(MAX_BODY + 1 - len(decoded))
    if len(decoded) > MAX_BODY:
        raise RequestTooLarge
    if not decompressor.eof:
        raise ValueError("Truncated compressed request body")
    return decoded


def _decompress_zstd(body: bytes) -> bytes:
    decompressor = zstd_codec.ZstdDecompressor()
    decoded = decompressor.decompress(body, max_length=MAX_BODY + 1)
    if len(decoded) > MAX_BODY or (not decompressor.eof and len(decoded) >= MAX_BODY):
        raise RequestTooLarge
    if not decompressor.eof:
        raise ValueError("Truncated zstd request body")
    return decoded


def _checked_body(body: bytes | None, encoding: str = "identity") -> bytes:
    if body is None:
        raise ValueError("Missing DLP request body")
    if len(body) > MAX_BODY:
        raise RequestTooLarge
    if encoding == "identity":
        return body
    if encoding == "gzip":
        return _decompress_zlib(body, 16 + zlib.MAX_WBITS)
    if encoding == "deflate":
        return _decompress_zlib(body, zlib.MAX_WBITS)
    if encoding == "zstd":
        return _decompress_zstd(body)
    raise ValueError("Unsupported request encoding")


def _json_body(body: bytes) -> dict[str, Any]:
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise ValueError("DLP request body must be a JSON object")
    return payload


def sanitize_request(
    scanner: Scanner, body: bytes | None, encoding: str = "identity", *, commit: bool = True, scope: str | None = DEFAULT_SCOPE,
) -> tuple[bytes, dict[str, str]]:
    return _sanitize_body(scanner, _checked_body(body, encoding), commit=commit, scope=scope)


def _sanitize_body(
    scanner: Scanner, body: bytes, *, commit: bool, scope: str | None = DEFAULT_SCOPE,
) -> tuple[bytes, dict[str, str]]:
    clean, mapping = scanner.sanitize(_json_body(body), commit=commit, scope=scope)
    try:
        content = dump(clean)
        if len(content) > MAX_BODY:
            raise RequestTooLarge
    except Exception:
        mapping.clear()
        raise
    return content, mapping


type ScanResult = tuple[bytes, dict[str, str], int]


def _scan_uncommitted(scanner: Scanner, body: bytes | None, encoding: str, scope: str | None) -> ScanResult:
    decoded = _checked_body(body, encoding)
    content, mapping = _sanitize_body(scanner, decoded, commit=False, scope=scope)
    return content, mapping, len(decoded)


def _discard_scan(task: asyncio.Task[ScanResult]) -> None:
    if not task.cancelled() and task.exception() is None:
        _, mapping, _ = task.result()
        mapping.clear()


async def _scan_request(
    scanner: Scanner, body: bytes | None, encoding: str = "identity", *, scope: str | None = DEFAULT_SCOPE,
) -> ScanResult:
    task = asyncio.create_task(asyncio.to_thread(_scan_uncommitted, scanner, body, encoding, scope))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        # The thread can finish after the request hook has already been cancelled.
        task.add_done_callback(_discard_scan)
        raise


def prepare_origin(request: http.Request, _port: int, content: bytes, _spec: RouteSpec | None = None) -> None:
    request.headers.pop("content-encoding", None)
    request.content = content
    request.headers.pop("x-headroom-base-url", None)
    request.headers.pop("x-headroom-original-path", None)
    request.headers["accept-encoding"] = "identity"


def prepare_forwarding(request: http.Request, port: int, content: bytes, spec: RouteSpec | None = None) -> None:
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
    registry = routes if routes is not None else DEFAULT_ROUTES
    return registry.format_label(request.host, request.path, spec)


def _is_restorable_mime(mime: str) -> bool:
    return mime == "application/json" or mime.endswith("+json") or mime == "text/event-stream"


def _should_offload_response(raw: bytes | None, encoding: str) -> bool:
    return raw is not None and (encoding != "identity" or len(raw) >= RESPONSE_OFFLOAD_BYTES)


def _restore_response_body(
    raw: bytes | None,
    encoding: str,
    mime: str,
    mapping: dict[str, str],
    sorted_keys: tuple[str, ...] | None = None,
    max_key_len: int | None = None,
) -> tuple[bytes, Restoration]:
    body = _checked_body(raw, encoding)
    if mime == "text/event-stream":
        stream = SSE(mapping, require_terminal=True, sorted_keys=sorted_keys, max_key_len=max_key_len)
        restored = stream.transform(body, final=True)
        if stream.limit_exceeded:
            raise OutputLimit("buffered SSE limit")
        if stream.failed:
            raise ValueError("buffered SSE restoration failed")
        return restored, Restoration.from_stream(stream)
    count = ReplacementCount()
    with restoration_slot(), output_budget(MAX_RESTORED_BYTES):
        restored = dump(restore_json(json.loads(body), mapping, count=count))
    return restored, Restoration(placeholders=count.total)


def _finish_stream(response: http.Response | None) -> Restoration:
    if response is not None and isinstance(response.stream, SSE):
        result = Restoration.from_stream(response.stream)
        response.stream.clear()
        return result
    return Restoration()


def _client_conn_id(flow: http.HTTPFlow) -> str | None:
    client_conn = getattr(flow, "client_conn", None)
    conn_id = getattr(client_conn, "id", None)
    return conn_id if isinstance(conn_id, str) and conn_id else None


class DLP:
    # mitmproxy dispatches these hooks by name.
    def configure(self, updated: set[str]) -> None:
        if "stream_large_bodies" in updated and ctx.options.stream_large_bodies:
            raise exceptions.OptionsError("DLP requires buffered request bodies")

    def running(self) -> None:
        self.scanner = None
        self._conn_scopes.clear()
        self._flow_scopes.clear()
        config = child_runtime_config()
        self.routes = self._injected_routes if self._injected_routes is not None else config.routes
        self.forward = prepare_origin if config.mode == Mode.DLP_ONLY else prepare_forwarding
        if config.mode.dlp_enabled:
            policy = load_policy()
            expected = os.environ.get(POLICY_FINGERPRINT_ENV)
            if expected and policy.fingerprint() != expected:
                raise PolicyError("Policy changed during stack startup; restart the stack.")
            self.stats = DLPStats(self.stats_file if self.stats_file is not None else config.stats_file)
            scanner = Scanner(policy)
            scanner.sanitize({"text": "Przykładowe zdanie. Sample sentence."}, commit=False)
            scanner.clear_vault()
            scanner.reset_metrics()
            self.stats.reset(policy=policy, scanner=scanner)
            self.scanner = scanner
        self.config = config
        print(config.mode.proxy_ready_message, flush=True)

    async def request(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        try:
            spec = self.routes.match(request.host, request.path)
        except AmbiguousRouteError:
            await self._reject(
                flow, RequestOutcome.FAILED, 503, b"Proxy route configuration is ambiguous",
            )
            return
        outcome, port = _classify_request(request, self.config, self.config.headroom[spec.backend] if spec else None)
        if port is None:
            return
        if outcome is RequestOutcome.REJECTED:
            component = b"DLP" if self.config.mode.dlp_enabled else b"Proxy"
            await self._reject(
                flow, outcome, 415,
                component + b" requires HTTPS POST with JSON (identity/gzip/deflate/zstd) and no trailers",
                reason=rejection_reason(request),
            )
            return
        if outcome is RequestOutcome.COMPRESSION_ONLY:
            await self._compress(flow, port, spec)
            return
        if self.scanner is None:
            await self._reject(flow, RequestOutcome.FAILED, 503, b"DLP scanner unavailable")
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
        except Exception:
            return
        else:
            flow.metadata[COMPRESSION_FLOW] = True
            flow.response = None

    async def _protect(self, flow: http.HTTPFlow, port: int, scanner: Scanner, spec: RouteSpec | None) -> None:
        # mitmproxy forwards when the request hook returns without a response.
        flow.response = http.Response.make(422, b"DLP could not sanitize the request")
        flow.metadata[PROTECTED_FLOW] = True
        self.stats.begin_flow(scanner)
        try:
            await self._forward_protected(flow, port, scanner, spec)
        except asyncio.CancelledError:
            if self._discard_protection(flow):
                self.stats.record_terminal("", Restoration())
            raise

    def http_connect(self, flow: http.HTTPFlow) -> None:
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
        self._conn_scopes.pop(client.id, None)
        self._sweep_deleted_scopes()

    def done(self) -> None:
        if self.scanner is not None:
            self.scanner.clear_vault()
        for mapping in self.mappings.values():
            mapping.clear()
        self.mappings.clear()
        self._flow_scopes.clear()
        self._conn_scopes.clear()

    def _sweep_deleted_scopes(self) -> None:
        if self.scanner is None or self.config.vault_scope != VaultScope.SESSION:
            return
        for scope_id in self.scanner.active_scopes():
            if not session_exists(self.config.state_dir, scope_id):
                self.scanner.delete_scope(scope_id)

    def _resolve_flow_scope(self, flow: http.HTTPFlow) -> str | None:
        if self.config.vault_scope == VaultScope.SHARED:
            return DEFAULT_SCOPE
        conn_id = _client_conn_id(flow)
        if conn_id is None:
            return None
        scope_id = self._conn_scopes.get(conn_id)
        if scope_id is None:
            return None
        if session_exists(self.config.state_dir, scope_id):
            return scope_id
        self._conn_scopes.pop(conn_id, None)
        if self.scanner is not None:
            self.scanner.delete_scope(scope_id)
        return None

    def _discard_protection(self, flow: http.HTTPFlow) -> bool:
        self._flow_scopes.pop(flow.id, None)
        mapping = self.mappings.pop(flow.id, None)
        if mapping is not None:
            mapping.clear()
        if flow.metadata.pop(PROTECTED_FLOW, False):
            self.stats.end_flow()
            return True
        return False

    async def _forward_protected(
        self, flow: http.HTTPFlow, port: int, scanner: Scanner, spec: RouteSpec | None,
    ) -> None:
        request = flow.request
        request.headers.pop("proxy-authorization", None)
        mapping: dict[str, str] = {}
        try:
            self._sweep_deleted_scopes()
            scope = self._resolve_flow_scope(flow)
            started = time.perf_counter()
            content, mapping, size = await _scan_request(
                scanner, request.raw_content, message_encoding(request), scope=scope,
            )
            self.stats.record_scan(size, (time.perf_counter() - started) * 1000)
            if not flow.metadata.get(PROTECTED_FLOW):
                mapping.clear()
                await self.stats.record_terminal_async()
                return
            endpoint = endpoint_label(request, spec, self.routes)
            self.forward(request, port, content, spec)
            scanner.commit_mappings(mapping, scope=scope)
            self.mappings[flow.id] = mapping
            self._flow_scopes[flow.id] = scope
            flow.response = None
        except RequestTooLarge:
            mapping.clear()
            if self._discard_protection(flow):
                await self._reject(flow, RequestOutcome.FAILED, 413, b"DLP request body exceeds the size limit")
        except Exception:
            mapping.clear()
            if self._discard_protection(flow):
                await self.stats.record_outcome_async(RequestOutcome.FAILED, status=422)
        else:
            await self.stats.record_request_async(mapping, endpoint=endpoint)

    async def _reject(
        self, flow: http.HTTPFlow, outcome: RequestOutcome, status: int, message: bytes, *, reason: str | None = None,
    ) -> None:
        flow.response = http.Response.make(status, message)
        if self.config.mode.dlp_enabled:
            await self.stats.record_outcome_async(outcome, reason=reason, status=status)

    def __init__(self, stats_file: Path | None = None, routes: RouteRegistry | None = None) -> None:
        self.scanner: Scanner | None = None
        self.mappings: dict[str, dict[str, str]] = {}
        self._conn_scopes: dict[str, str] = {}
        self._flow_scopes: dict[str, str | None] = {}
        self.config: RuntimeConfig = DEFAULT_CONFIG
        self._injected_routes: RouteRegistry | None = routes
        self.routes: RouteRegistry = routes if routes is not None else DEFAULT_ROUTES
        self.forward: Callable[[http.Request, int, bytes, RouteSpec | None], None] = prepare_forwarding
        self.stats_file: Path | None = stats_file
        self.stats: DLPStats = DLPStats(stats_file if stats_file is not None else STATS_FILE)

    def _restoration_snapshot(
        self, flow_mapping: Mapping[str, str], *, scope: str | None = DEFAULT_SCOPE,
    ) -> tuple[dict[str, str], tuple[str, ...], int]:
        if self.scanner is not None:
            return self.scanner.restoration_snapshot(flow_mapping, scope=scope)
        copied = dict(flow_mapping)
        sorted_keys = tuple(sorted(copied))
        return copied, sorted_keys, max((len(key) for key in sorted_keys), default=0)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        if flow.response is None or content_type(flow.response) != "text/event-stream":
            return
        if not self.config.mode.dlp_enabled and flow.metadata.get(COMPRESSION_FLOW):
            flow.response.stream = True
            return
        if flow.id in self.mappings and message_encoding(flow.response) == "identity":
            scope = self._flow_scopes.get(flow.id)
            mapping, sorted_keys, max_key_len = self._restoration_snapshot(self.mappings[flow.id], scope=scope)
            flow.response.headers.pop("content-length", None)
            flow.response.stream = SSE(mapping, require_terminal=True, sorted_keys=sorted_keys, max_key_len=max_key_len)

    async def _restore_buffered(
        self,
        response: http.Response,
        mime: str,
        mapping: dict[str, str],
        sorted_keys: tuple[str, ...],
        max_key_len: int,
    ) -> Restoration:
        encoding = message_encoding(response)
        raw = response.raw_content
        if _should_offload_response(raw, encoding):
            restored, result = await asyncio.to_thread(
                _restore_response_body, raw, encoding, mime, mapping, sorted_keys, max_key_len,
            )
        else:
            restored, result = _restore_response_body(raw, encoding, mime, mapping, sorted_keys, max_key_len)
        response.headers.pop("content-encoding", None)
        response.content = restored
        return result

    async def _restore_flow_response(
        self, response: http.Response, mime: str, flow_mapping: dict[str, str], *, scope: str | None,
    ) -> Restoration:
        mapping: dict[str, str] = {}
        try:
            mapping, sorted_keys, max_key_len = self._restoration_snapshot(flow_mapping, scope=scope)
            if not mapping and mime != "text/event-stream":
                return Restoration()
            return await self._restore_buffered(response, mime, mapping, sorted_keys, max_key_len)
        except (ValueError, TypeError, RecursionError, zlib.error, zstd_codec.ZstdError) as exc:
            LOG.warning("DLP response restoration failed")
            response.status_code = 502
            response.headers.clear()
            response.headers["content-type"] = "application/json"
            reason = "restoration_limit" if isinstance(exc, OutputLimit) else "restoration_failed"
            response.content = dump({"error": {"code": reason}})
            return Restoration(
                decode_errors=int(not isinstance(exc, OutputLimit)), sse_abort=mime == "text/event-stream",
                output_limit=isinstance(exc, OutputLimit),
            )
        finally:
            mapping.clear()

    async def response(self, flow: http.HTTPFlow) -> None:
        owned = bool(flow.metadata.pop(PROTECTED_FLOW, False))
        flow_mapping = self.mappings.pop(flow.id, None)
        flow_scope = self._flow_scopes.pop(flow.id, None)
        if not owned and flow_mapping is None:
            return
        response = flow.response
        mime = content_type(response) if response is not None else ""
        result = Restoration()
        try:
            if response is not None:
                result = await self._response_result(response, mime, flow_mapping, scope=flow_scope)
        finally:
            if flow_mapping is not None:
                flow_mapping.clear()
            if owned:
                self.stats.end_flow()
            await self.stats.record_terminal_async(mime, result)

    async def _response_result(
        self, response: http.Response, mime: str, mapping: dict[str, str] | None, *, scope: str | None,
    ) -> Restoration:
        if response.stream:
            return _finish_stream(response)
        if mapping is not None and _is_restorable_mime(mime):
            return await self._restore_flow_response(response, mime, mapping, scope=scope)
        return Restoration()

    def error(self, flow: http.HTTPFlow) -> None:
        tracked = flow.id in self.mappings
        if self._discard_protection(flow) or tracked:
            response = flow.response
            mime = content_type(response) if tracked and response is not None else ""
            self.stats.record_terminal(mime, _finish_stream(response))


addons = [DLP()]

if __name__ == "__main__":
    addons[0].running()

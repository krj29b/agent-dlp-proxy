"""Local HTTP JSON and SSE DLP for explicitly mapped model endpoints."""

import asyncio
from collections.abc import Callable, Mapping
from enum import StrEnum
import json
import logging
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
from mitmproxy import ctx, exceptions, http


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dlp.engine import Scanner  # noqa: E402
from dlp.policy import POLICY_FINGERPRINT_ENV, PolicyError, load_policy  # noqa: E402
from dlp.sse import MAX_BODY, SSE, dump, restore_json  # noqa: E402
from route_registry import DEFAULT_ROUTES, RouteRegistry, RouteSpec  # noqa: E402
from runtime_config import DEFAULT_CONFIG, LOOPBACK, Mode, RuntimeConfig, child_runtime_config  # noqa: E402


LOG = logging.getLogger("ai-dlp")
ENDPOINTS: dict[str, tuple[re.Pattern[str], str]] = {
    spec.host: (spec.compiled(), spec.backend) for spec in DEFAULT_ROUTES.routes
}
STATS_FILE = DEFAULT_CONFIG.stats_file
MAX_RECENT_EVENTS = 15
MAX_EVENT_TOKENS = 8
COMPRESSION_FLOW = "agent_dlp_compression_only"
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

    @staticmethod
    def _empty() -> dict[str, Any]:
        return {
            "requests": 0,
            "requests_with_redactions": 0,
            "rejected": 0,
            "rejected_by_reason": {},
            "blocked": 0,
            "secrets_total": 0,
            "redactions_total": 0,
            "by_kind": {},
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

    def _apply_outcome(self, field: str, *, reason: str | None) -> None:
        self.data[field] += 1
        if field == RequestOutcome.REJECTED and reason:
            reasons: dict[str, int] = self.data.setdefault("rejected_by_reason", {})
            reasons[reason] = reasons.get(reason, 0) + 1

    def _stage_snapshot(self) -> bool:
        try:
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

    def reset(self) -> None:
        with self.lock:
            self.data = self._empty()
            staged = self._stage_snapshot()
        if staged:
            self._flush_pending()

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

    def record_outcome(self, field: str, *, reason: str | None = None) -> None:
        with self.lock:
            self._apply_outcome(field, reason=reason)
            staged = self._stage_snapshot()
        if staged:
            self._flush_pending()

    async def record_outcome_async(self, field: str, *, reason: str | None = None) -> None:
        with self.lock:
            self._apply_outcome(field, reason=reason)
            staged = self._stage_snapshot()
        if staged:
            await asyncio.to_thread(self._flush_pending)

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
    port = route(request.host, request.path, config, routes)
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
    scanner: Scanner, body: bytes | None, encoding: str = "identity", *, commit: bool = True,
) -> tuple[bytes, dict[str, str]]:
    clean, mapping = scanner.sanitize(_json_body(_checked_body(body, encoding)), commit=commit)
    try:
        content = dump(clean)
        if len(content) > MAX_BODY:
            raise RequestTooLarge
    except Exception:
        mapping.clear()
        raise
    return content, mapping


def _scan_uncommitted(scanner: Scanner, body: bytes | None, encoding: str) -> tuple[bytes, dict[str, str]]:
    return sanitize_request(scanner, body, encoding, commit=False)


def _discard_scan(task: asyncio.Task[tuple[bytes, dict[str, str]]]) -> None:
    if not task.cancelled() and task.exception() is None:
        _, mapping = task.result()
        mapping.clear()


async def _scan_request(
    scanner: Scanner, body: bytes | None, encoding: str = "identity",
) -> tuple[bytes, dict[str, str]]:
    task = asyncio.create_task(asyncio.to_thread(_scan_uncommitted, scanner, body, encoding))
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
) -> bytes:
    body = _checked_body(raw, encoding)
    if mime == "text/event-stream":
        stream = SSE(mapping, sorted_keys=sorted_keys, max_key_len=max_key_len)
        return stream(body) + stream(b"")
    return dump(restore_json(json.loads(body), mapping))


def _clear_stream_mapping(response: http.Response | None) -> None:
    if response is not None and isinstance(response.stream, SSE):
        response.stream.mapping.clear()


class DLP:
    # mitmproxy dispatches these hooks by name.
    def configure(self, updated: set[str]) -> None:
        if "stream_large_bodies" in updated and ctx.options.stream_large_bodies:
            raise exceptions.OptionsError("DLP requires buffered request bodies")

    def running(self) -> None:
        self.scanner = None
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
            self.stats.reset()
            self.scanner = scanner
        self.config = config
        print(config.mode.proxy_ready_message, flush=True)

    async def request(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        outcome, port = classify_request(request, self.config, self.routes)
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
        spec = self.routes.match(request.host, request.path)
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
        request = flow.request
        # mitmproxy forwards when the request hook returns without a response.
        flow.response = http.Response.make(422, b"DLP could not sanitize the request")
        mapping: dict[str, str] = {}
        try:
            content, mapping = await _scan_request(scanner, request.raw_content, message_encoding(request))
            endpoint = endpoint_label(request, spec, self.routes)
            self.forward(request, port, content, spec)
            scanner.commit_mappings(mapping)
            self.mappings[flow.id] = mapping
            flow.response = None
        except RequestTooLarge:
            await self._reject(flow, RequestOutcome.FAILED, 413, b"DLP request body exceeds the size limit")
        except Exception:
            await self.stats.record_outcome_async(RequestOutcome.FAILED)
        else:
            await self.stats.record_request_async(mapping, endpoint=endpoint)
        finally:
            if flow.response is not None:
                self.mappings.pop(flow.id, None)
                mapping.clear()

    async def _reject(
        self, flow: http.HTTPFlow, outcome: RequestOutcome, status: int, message: bytes, *, reason: str | None = None,
    ) -> None:
        flow.response = http.Response.make(status, message)
        if self.config.mode.dlp_enabled:
            await self.stats.record_outcome_async(outcome, reason=reason)

    def __init__(self, stats_file: Path | None = None, routes: RouteRegistry | None = None) -> None:
        self.scanner: Scanner | None = None
        self.mappings: dict[str, dict[str, str]] = {}
        self.config: RuntimeConfig = DEFAULT_CONFIG
        self._injected_routes: RouteRegistry | None = routes
        self.routes: RouteRegistry = routes if routes is not None else DEFAULT_ROUTES
        self.forward: Callable[[http.Request, int, bytes, RouteSpec | None], None] = prepare_forwarding
        self.stats_file: Path | None = stats_file
        self.stats: DLPStats = DLPStats(stats_file if stats_file is not None else STATS_FILE)

    def _restoration_snapshot(
        self, flow_mapping: Mapping[str, str],
    ) -> tuple[dict[str, str], tuple[str, ...], int]:
        if self.scanner is not None:
            return self.scanner.restoration_snapshot(flow_mapping)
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
            mapping, sorted_keys, max_key_len = self._restoration_snapshot(self.mappings[flow.id])
            flow.response.headers.pop("content-length", None)
            flow.response.stream = SSE(mapping, sorted_keys=sorted_keys, max_key_len=max_key_len)

    async def _restore_buffered(
        self,
        response: http.Response,
        mime: str,
        mapping: dict[str, str],
        sorted_keys: tuple[str, ...],
        max_key_len: int,
    ) -> None:
        encoding = message_encoding(response)
        raw = response.raw_content
        if _should_offload_response(raw, encoding):
            restored = await asyncio.to_thread(
                _restore_response_body, raw, encoding, mime, mapping, sorted_keys, max_key_len,
            )
        else:
            restored = _restore_response_body(raw, encoding, mime, mapping, sorted_keys, max_key_len)
        response.headers.pop("content-encoding", None)
        response.content = restored

    async def _restore_flow_response(
        self, response: http.Response, flow_mapping: dict[str, str],
    ) -> None:
        mime = content_type(response)
        mapping: dict[str, str] = {}
        try:
            if not _is_restorable_mime(mime):
                return
            mapping, sorted_keys, max_key_len = self._restoration_snapshot(flow_mapping)
            if not mapping:
                return
            await self._restore_buffered(response, mime, mapping, sorted_keys, max_key_len)
        except (ValueError, TypeError, RecursionError, zlib.error, zstd_codec.ZstdError):
            LOG.warning("DLP could not decode the response")
        finally:
            flow_mapping.clear()
            mapping.clear()

    async def response(self, flow: http.HTTPFlow) -> None:
        flow_mapping = self.mappings.pop(flow.id, None)
        if flow_mapping is None:
            return
        response = flow.response
        if response is None or response.stream:
            _clear_stream_mapping(response)
            flow_mapping.clear()
            return
        await self._restore_flow_response(response, flow_mapping)

    def error(self, flow: http.HTTPFlow) -> None:
        mapping = self.mappings.pop(flow.id, None)
        if mapping is not None:
            mapping.clear()
        _clear_stream_mapping(flow.response)


addons = [DLP()]

if __name__ == "__main__":
    addons[0].running()

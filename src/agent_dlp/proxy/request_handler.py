"""Request classification, sanitization scanning, and failure mapping."""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from mitmproxy import http

from agent_dlp.config import DEFAULT_CONFIG, RoutePolicy, RuntimeConfig
from agent_dlp.dlp.engine import (
    DEFAULT_SCOPE,
    BudgetExceeded,
    IncompleteEvaluation,
    PolicyBlocked,
    RequestScanTelemetry,
    Scanner,
    SensitiveJsonField,
)
from agent_dlp.dlp.sse import MAX_BODY, dump
from agent_dlp.proxy.events import RequestOutcome
from agent_dlp.proxy.resource_budget import CapacityExceeded, ScanAdmission
from agent_dlp.proxy.routes import RouteRegistry, RouteSpec
from agent_dlp.proxy.transport import (
    SUPPORTED_REQUEST_ENCODINGS,
    BodyEncodingError,
    RequestTooLarge,
    decode_body,
    is_json,
    is_supported_request,
    message_encoding,
    parse_json_object,
    route,
)


@dataclass(frozen=True, repr=False)
class ScanResult:
    content: bytes
    mapping: dict[str, str]
    decoded_size: int
    stream_requested: bool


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


def unmapped_outcome(host: str, config: RuntimeConfig, routes: RouteRegistry) -> RequestOutcome:
    """Return the outcome for an unmatched request path on a registered or unknown host."""
    if not config.mode.dlp_enabled or not routes.has_host(host):
        return RequestOutcome.UNSUPPORTED
    if config.route_policy == RoutePolicy.STRICT:
        return RequestOutcome.UNMAPPED_BLOCKED
    return RequestOutcome.UNMAPPED_ALLOWED


def classify_request(
    request: http.Request,
    config: RuntimeConfig = DEFAULT_CONFIG,
    routes: RouteRegistry | None = None,
) -> tuple[RequestOutcome, int | None]:
    """Classify an incoming request and return ``(outcome, backend_port)``."""
    registry = routes if routes is not None else config.routes
    return classify_request_for_port(request, config, registry, route(request.host, request.path, config, registry))


def classify_request_for_port(
    request: http.Request,
    config: RuntimeConfig,
    routes: RouteRegistry,
    port: int | None,
) -> tuple[RequestOutcome, int | None]:
    """Classify an incoming request using an already-resolved backend ``port``."""
    if port is None:
        return unmapped_outcome(request.host, config, routes), None
    if not is_supported_request(request) or request.trailers:
        return RequestOutcome.REJECTED, port
    outcome = RequestOutcome.PROTECTED if config.mode.dlp_enabled else RequestOutcome.COMPRESSION_ONLY
    return outcome, port


def sanitize_request(
    scanner: Scanner,
    body: bytes | None,
    encoding: str = "identity",
    *,
    commit: bool = True,
    scope: str | None = DEFAULT_SCOPE,
) -> tuple[bytes, dict[str, str]]:
    """Decode, validate, and sanitize a JSON request body, returning ``(bytes, mapping)``."""
    decoded = decode_body(body, encoding, max_body=MAX_BODY)
    return _sanitize_body(scanner, parse_json_object(decoded), commit=commit, scope=scope)


def _sanitize_body(
    scanner: Scanner,
    body: dict[str, Any],
    *,
    commit: bool,
    scope: str | None = DEFAULT_SCOPE,
    strict: bool = False,
    telemetry: RequestScanTelemetry | None = None,
) -> tuple[bytes, dict[str, str]]:
    clean, mapping = scanner.sanitize(
        body,
        commit=commit,
        scope=scope,
        strict=strict,
        telemetry=telemetry,
    )
    try:
        content = dump(clean)
        if len(content) > MAX_BODY:
            raise RequestTooLarge
    except Exception:
        mapping.clear()
        raise
    return content, mapping


def scan_uncommitted(
    scanner: Scanner,
    body: bytes | None,
    encoding: str,
    scope: str | None,
    *,
    strict: bool = False,
    telemetry: RequestScanTelemetry | None = None,
) -> ScanResult:
    """Decode and sanitize a request body without committing mappings to the vault."""
    decoded = decode_body(body, encoding, max_body=MAX_BODY)
    payload = parse_json_object(decoded)
    content, mapping = _sanitize_body(
        scanner,
        payload,
        commit=False,
        scope=scope,
        strict=strict,
        telemetry=telemetry,
    )
    return ScanResult(content, mapping, len(decoded), payload.get("stream") is True)


def _discard_scan(task: asyncio.Task[ScanResult]) -> None:
    if not task.cancelled() and task.exception() is None:
        task.result().mapping.clear()


async def scan_request(
    scanner: Scanner,
    body: bytes | None,
    encoding: str = "identity",
    *,
    scope: str | None = DEFAULT_SCOPE,
    admission: ScanAdmission | None = None,
    strict: bool = False,
    telemetry: RequestScanTelemetry | None = None,
) -> ScanResult:
    """Run an uncommitted request scan in a worker thread under optional admission control."""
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
            asyncio.to_thread(scan_uncommitted, scanner, body, encoding, scope, **scan_kwargs)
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


def classify_protection_failure(exc: Exception) -> tuple[int, bytes | None, str]:
    """Map a request-protection exception to ``(http_status, body_or_none, reason_code)``."""
    if isinstance(exc, PolicyBlocked):
        return 403, str(exc).encode("ascii"), exc.reason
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


async def prepare_compression_only(
    request: http.Request,
    port: int,
    spec: RouteSpec | None,
    forward: Callable[[http.Request, int, bytes, RouteSpec | None], None],
) -> http.Response | None:
    """Decode, validate, and forward a compression-only request, returning an error response on failure."""
    try:
        body = decode_body(request.raw_content, message_encoding(request), max_body=MAX_BODY)
        await asyncio.to_thread(parse_json_object, body)
        forward(request, port, body, spec)
    except RequestTooLarge:
        return http.Response.make(413, b"Proxy request body exceeds the size limit")
    except BodyEncodingError as exc:
        return http.Response.make(422, str(exc).encode("ascii"))
    except Exception:
        return http.Response.make(422, b"Compression router could not process the request")
    return None

"""HTTP framing, compression codecs, header inspection, and forwarding rewrites."""

import json
import re
from typing import Any
import zlib

from backports import zstd as zstd_codec
from mitmproxy import http

from agent_dlp.config import DEFAULT_CONFIG, LOOPBACK, RuntimeConfig
from agent_dlp.dlp.sse import MAX_BODY, StreamProtocol, dump
from agent_dlp.proxy.routes import DEFAULT_ROUTES, RouteRegistry, RouteSpec


ENDPOINTS: dict[str, tuple[re.Pattern[str], str]] = {
    spec.host: (spec.compiled(), spec.backend) for spec in DEFAULT_ROUTES.routes
}
SUPPORTED_REQUEST_ENCODINGS = frozenset({"identity", "gzip", "deflate", "zstd"})
CLIENT_HTTP_VERSIONS = frozenset({"HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3"})


class RequestTooLarge(ValueError):
    """A request body exceeds the DLP size limit."""


class BodyEncodingError(ValueError):
    """A fixed, safe reason for rejecting an encoded body."""


def route(
    host: str,
    path: str,
    config: RuntimeConfig = DEFAULT_CONFIG,
    routes: RouteRegistry | None = None,
) -> int | None:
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


def client_http_version(request: http.Request) -> str:
    """Normalize a client request's HTTP version label for telemetry."""
    raw = getattr(request, "http_version", "")
    if not isinstance(raw, str):
        return "other"
    version = raw.strip().upper()
    if version == "HTTP/2":
        return "HTTP/2.0"
    return version if version in CLIENT_HTTP_VERSIONS else "other"


def response_framing(response: http.Response | None) -> str:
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


def declared_content_length(request: http.Request) -> int | None:
    """Parse a valid numeric ``Content-Length`` request header, or return None."""
    raw = request.headers.get("content-length", "").strip()
    if not raw or not raw.isdigit():
        return None
    return int(raw)


def endpoint_label(
    request: http.Request,
    spec: RouteSpec | None = None,
    routes: RouteRegistry | None = None,
) -> str:
    """Return a sanitized low-cardinality telemetry label for the request endpoint."""
    registry = routes if routes is not None else DEFAULT_ROUTES
    return registry.format_label(request.host, request.path, spec)


def stream_protocol(spec: RouteSpec | None, path: str) -> StreamProtocol:
    """Determine the SSE streaming protocol dialect for a matched route and path."""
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


def _check_stream_end(eof: bool, unused_data: bytes) -> None:
    if not eof:
        raise BodyEncodingError("truncated_compressed_body")
    if unused_data:
        raise BodyEncodingError("trailing_compressed_data")


def _decompress_zlib(body: bytes, wbits: int, max_body: int) -> bytes:
    decompressor = zlib.decompressobj(wbits)
    decoded = decompressor.decompress(body, max_body + 1)
    if len(decoded) > max_body or decompressor.unconsumed_tail:
        raise RequestTooLarge
    decoded += decompressor.flush(max_body + 1 - len(decoded))
    if len(decoded) > max_body:
        raise RequestTooLarge
    _check_stream_end(decompressor.eof, decompressor.unused_data)
    return decoded


def _decompress_zstd(body: bytes, max_body: int) -> bytes:
    decompressor = zstd_codec.ZstdDecompressor()
    decoded = decompressor.decompress(body, max_length=max_body + 1)
    if len(decoded) > max_body:
        raise RequestTooLarge
    _check_stream_end(decompressor.eof, decompressor.unused_data)
    return decoded


def decode_body(body: bytes | None, encoding: str = "identity", *, max_body: int | None = None) -> bytes:
    """Validate body size and decode a single-stream ``identity``, ``gzip``, ``deflate``, or ``zstd`` body."""
    limit = MAX_BODY if max_body is None else max_body
    if body is None:
        raise ValueError("Missing DLP request body")
    if len(body) > limit:
        raise RequestTooLarge
    if encoding == "identity":
        return body
    try:
        if encoding == "gzip":
            return _decompress_zlib(body, 16 + zlib.MAX_WBITS, limit)
        if encoding == "deflate":
            return _decompress_zlib(body, zlib.MAX_WBITS, limit)
        if encoding == "zstd":
            return _decompress_zstd(body, limit)
    except (zlib.error, zstd_codec.ZstdError):
        raise BodyEncodingError("invalid_compressed_body") from None
    raise BodyEncodingError("unsupported_content_encoding")


def parse_json_object(body: bytes) -> dict[str, Any]:
    """Decode ``body`` as JSON and require a top-level object."""
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise ValueError("DLP request body must be a JSON object")
    return payload


def invalidate_body_headers(message: http.Message) -> None:
    """Remove integrity and strong ETag headers invalidated by body mutation."""
    for name in ("content-md5", "digest", "content-digest", "repr-digest", "signature", "signature-input"):
        message.headers.pop(name, None)
    if isinstance(message, http.Response) and not message.headers.get("etag", "").startswith("W/"):
        message.headers.pop("etag", None)


def replace_body(message: http.Message, content: bytes) -> None:
    """Replace message content with decoded bytes, invalidating stale integrity headers if changed."""
    if message.raw_content != content or message_encoding(message) != "identity":
        invalidate_body_headers(message)
    message.headers.pop("content-encoding", None)
    message.content = content


def prepare_origin(request: http.Request, _port: int, content: bytes, _spec: RouteSpec | None = None) -> None:
    """Replace the request body and strip Headroom headers for direct ``dlp-only`` forwarding."""
    replace_body(request, content)
    request.headers.pop("x-headroom-base-url", None)
    request.headers.pop("x-headroom-original-path", None)
    request.headers["accept-encoding"] = "identity"


def prepare_forwarding(request: http.Request, port: int, content: bytes, spec: RouteSpec | None = None) -> None:
    """Rewrite a sanitized request to target the local Headroom backend on ``port``."""
    prepare_origin(request, port, content, spec)
    if spec is not None:
        if override := spec.headroom_origin(spec.headroom_path or request.path):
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


def write_restoration_error(response: http.Response, reason: str) -> None:
    """Overwrite ``response`` with a fixed JSON 502 error carrying only a safe reason code."""
    response.status_code = 502
    response.headers.clear()
    response.headers["content-type"] = "application/json"
    response.content = dump({"error": {"code": reason}})

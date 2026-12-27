"""Buffered JSON restoration, streaming SSE restoration, and response inspection."""

import asyncio
from collections.abc import Callable, Mapping
from contextlib import ExitStack
import json
import logging

from mitmproxy import http

from agent_dlp.dlp.engine import DEFAULT_SCOPE, Scanner
from agent_dlp.dlp.sse import (
    MAX_BODY,
    MAX_RESTORED_BYTES,
    SSE,
    MalformedStream,
    OutputLimit,
    ReplacementCount,
    StreamProtocol,
    acquire_restoration_slot,
    dump,
    has_gemini_chunks,
    output_budget,
    restore_json,
)
from agent_dlp.dlp.usage import extract_usage
from agent_dlp.proxy.resource_budget import ResourceBudget, reserve_snapshot_budget
from agent_dlp.proxy.telemetry import Restoration
from agent_dlp.proxy.transport import (
    BodyEncodingError,
    RequestTooLarge,
    decode_body,
    invalidate_body_headers,
    message_encoding,
    replace_body,
    write_restoration_error,
)


LOG = logging.getLogger("ai-dlp")
RESPONSE_OFFLOAD_BYTES = 32 * 1024


def should_offload_response(raw: bytes | None, encoding: str) -> bool:
    """Return True if response decoding/restoration should run on a worker thread."""
    return raw is not None and (encoding != "identity" or len(raw) >= RESPONSE_OFFLOAD_BYTES)


def restoration_snapshot(
    scanner: Scanner | None,
    flow_mapping: Mapping[str, str],
    *,
    scope: str | None = DEFAULT_SCOPE,
    lost: set[str] | None = None,
) -> tuple[dict[str, str], tuple[str, ...], int]:
    """Snapshot the active session vault combined with ``flow_mapping`` for restoration."""
    if scanner is not None:
        return scanner.restoration_snapshot(flow_mapping, scope=scope, lost=lost)
    copied = dict(flow_mapping)
    sorted_keys = tuple(sorted(copied))
    return copied, sorted_keys, max((len(key) for key in sorted_keys), default=0)


def _restore_chunk_array(
    chunks: list[object],
    mapping: dict[str, str],
    expected_missing: frozenset[str],
    on_restore: Callable[[str], None] | None = None,
) -> tuple[bytes, Restoration]:
    """Restore a streamed JSON array, joining placeholders that are split between its chunks."""
    stream = SSE(mapping, protocol=StreamProtocol.GEMINI, expected_missing=expected_missing, on_restore=on_restore)
    frames = stream.transform(b"".join(b"data: " + dump(chunk) + b"\n\n" for chunk in chunks), final=True)
    if stream.limit_exceeded:
        raise OutputLimit("buffered chunk array limit")
    if stream.failed:
        raise MalformedStream(stream.failure_code)
    restored = [frame.removeprefix(b"data: ") for frame in frames.split(b"\n\n") if frame]
    return b"[" + b",".join(restored) + b"]", Restoration.from_stream(stream)


def restore_response_body(
    raw: bytes | None,
    encoding: str,
    mime: str,
    mapping: dict[str, str],
    sorted_keys: tuple[str, ...] | None = None,
    max_key_len: int | None = None,
    protocol: StreamProtocol = StreamProtocol.GENERIC,
    expected_missing: frozenset[str] = frozenset(),
    on_restore: Callable[[str], None] | None = None,
) -> tuple[bytes, Restoration]:
    """Decode and restore placeholders in a buffered JSON or SSE response body."""
    body = decode_body(raw, encoding, max_body=MAX_BODY)
    if mime == "text/event-stream":
        stream = SSE(
            mapping,
            require_terminal=True,
            protocol=protocol,
            sorted_keys=sorted_keys,
            max_key_len=max_key_len,
            expected_missing=expected_missing,
            on_restore=on_restore,
        )
        restored = stream.transform(body, final=True)
        if stream.limit_exceeded:
            raise OutputLimit("buffered SSE limit")
        if stream.failed:
            raise MalformedStream(stream.failure_code)
        return restored, Restoration.from_stream(stream)
    count = ReplacementCount(expected_missing=expected_missing, on_restore=on_restore)
    parsed = json.loads(body)
    if has_gemini_chunks(parsed):
        return _restore_chunk_array(parsed, mapping, expected_missing, on_restore=on_restore)
    with output_budget(MAX_RESTORED_BYTES):
        usage = extract_usage(parsed)
        restored = dump(restore_json(parsed, mapping, count=count))
    return restored, Restoration(placeholders=count.total, usage=usage, expected_mapping_misses=count.missing)


def inspect_json(raw: bytes, encoding: str, expected_missing: frozenset[str]) -> Restoration:
    """Inspect a JSON response for usage metadata and expected mapping misses without mutation."""
    try:
        body = decode_body(raw, encoding, max_body=MAX_BODY)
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


async def inspect_unmapped_response(
    response: http.Response,
    expected_missing: frozenset[str],
) -> Restoration:
    """Inspect an unmapped JSON response with bounded size and optional worker offloading."""
    encoding = message_encoding(response)
    raw = response.raw_content or b""
    if len(raw) > MAX_BODY:
        return Restoration()
    if should_offload_response(raw, encoding):
        return await asyncio.to_thread(inspect_json, raw, encoding, expected_missing)
    return inspect_json(raw, encoding, expected_missing)


class SSEStream:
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


def unwrap_stream(response: http.Response | None) -> SSE | None:
    """Return the underlying ``SSE`` transformer attached to ``response``, if any."""
    if response is None:
        return None
    stream = response.stream.inner if isinstance(response.stream, SSEStream) else response.stream
    return stream if isinstance(stream, SSE) else None


def finish_stream(response: http.Response | None) -> Restoration:
    """Collect final metrics from an attached ``SSE`` stream and clear its mapping state."""
    stream = unwrap_stream(response)
    if stream is not None:
        result = Restoration.from_stream(stream)
        stream.clear()
        return result
    return Restoration()


def terminal_at_disconnect(response: http.Response | None) -> bool | None:
    """Return the required marker state, or None for aborted or unclassified streams."""
    stream = unwrap_stream(response)
    if stream is None or not stream.require_terminal or stream.aborted:
        return None
    return stream.terminal


def attach_sse_stream(
    response: http.Response,
    *,
    scanner: Scanner | None,
    flow_mapping: Mapping[str, str],
    snapshot_budget: ResourceBudget,
    scope: str | None,
    protocol: StreamProtocol,
    is_scope_live: Callable[[], bool],
    on_restore: Callable[[str], None] | None = None,
) -> int | None:
    """Attach a budgeted ``SSEStream`` to ``response``, returning reserved snapshot bytes or None."""
    if not is_scope_live():
        write_restoration_error(response, "session_revoked")
        return None
    lost: set[str] = set()
    mapping, sorted_keys, max_key_len = restoration_snapshot(scanner, flow_mapping, scope=scope, lost=lost)
    try:
        snap_bytes = reserve_snapshot_budget(snapshot_budget, mapping, lost)
    except OutputLimit:
        mapping.clear()
        write_restoration_error(response, "restoration_limit")
        raise
    invalidate_body_headers(response)
    response.headers.pop("content-length", None)
    response.stream = SSEStream(
        SSE(
            mapping,
            require_terminal=True,
            protocol=protocol,
            sorted_keys=sorted_keys,
            max_key_len=max_key_len,
            expected_missing=frozenset(lost),
            on_restore=on_restore,
        ),
        is_scope_live,
    )
    return snap_bytes


async def restore_buffered(
    cleanup: ExitStack,
    response: http.Response,
    mime: str,
    mapping: dict[str, str],
    sorted_keys: tuple[str, ...],
    max_key_len: int,
    protocol: StreamProtocol,
    expected_missing: frozenset[str],
    *,
    is_scope_live: Callable[[], bool],
    on_restore: Callable[[str], None] | None = None,
) -> Restoration:
    """Restore a buffered response body inline or on a worker thread, preserving cleanup on cancel."""
    encoding = message_encoding(response)
    raw = response.raw_content
    if should_offload_response(raw, encoding):
        cleanup.callback(await acquire_restoration_slot())
        worker = asyncio.create_task(
            asyncio.to_thread(
                restore_response_body,
                raw,
                encoding,
                mime,
                mapping,
                sorted_keys,
                max_key_len,
                protocol,
                expected_missing,
                on_restore,
            )
        )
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
        restored, result = restore_response_body(
            raw,
            encoding,
            mime,
            mapping,
            sorted_keys,
            max_key_len,
            protocol,
            expected_missing,
            on_restore,
        )
    if not is_scope_live():
        raise ValueError("session revoked")
    replace_body(response, restored)
    return result


async def restore_flow_response(
    response: http.Response,
    mime: str,
    flow_mapping: dict[str, str],
    *,
    scanner: Scanner | None,
    snapshot_budget: ResourceBudget,
    scope: str | None,
    protocol: StreamProtocol,
    is_scope_live: Callable[[], bool],
    on_restore: Callable[[str], None] | None = None,
) -> Restoration:
    """Snapshot, budget, and restore a buffered response, writing a safe 502 on failure."""
    cleanup = ExitStack()
    try:
        if not is_scope_live():
            raise ValueError("session revoked")
        lost: set[str] = set()
        mapping, sorted_keys, max_key_len = restoration_snapshot(scanner, flow_mapping, scope=scope, lost=lost)
        cleanup.callback(mapping.clear)
        snap_bytes = reserve_snapshot_budget(snapshot_budget, mapping, lost)
        cleanup.callback(snapshot_budget.release, snap_bytes)
        expected_missing = frozenset(lost)
        if not mapping and mime != "text/event-stream":
            return await inspect_unmapped_response(response, expected_missing)
        return await restore_buffered(
            cleanup,
            response,
            mime,
            mapping,
            sorted_keys,
            max_key_len,
            protocol,
            expected_missing,
            is_scope_live=is_scope_live,
            on_restore=on_restore,
        )
    except (ValueError, TypeError, RecursionError) as exc:
        LOG.warning("DLP response restoration failed")
        limited = isinstance(exc, (OutputLimit, RequestTooLarge))
        reason = "restoration_limit" if limited else "restoration_failed"
        if isinstance(exc, (BodyEncodingError, MalformedStream)):
            reason = str(exc)
        write_restoration_error(response, reason)
        return Restoration(
            decode_errors=int(not limited),
            sse_abort=mime == "text/event-stream",
            output_limit=limited,
        )
    finally:
        cleanup.close()

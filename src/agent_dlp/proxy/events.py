"""Metadata-only flow event types, serialization, and bounded JSONL logging."""

from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import json
import logging
from pathlib import Path
import time
from types import MappingProxyType
from typing import Any


LOG = logging.getLogger("ai-dlp")
MAX_EVENT_LOG_BYTES = 5 * 1024 * 1024
MAX_PENDING_EVENTS = 1024
MAX_PENDING_EVENT_BYTES = 1024 * 1024
MAX_EVENT_BATCH_BYTES = 64 * 1024


@dataclass(frozen=True)
class ReasonExplanation:
    """Static operator-facing explanation and remediation for a fixed reason code."""

    explanation: str
    next_step: str


REASON_EXPLANATIONS: Mapping[str, ReasonExplanation] = MappingProxyType({
    "request_too_large": ReasonExplanation(
        "The request body or serialized sanitized output exceeded the 8 MiB DLP limit.",
        "Reduce the prompt, tool output, or attachment size and resend the request.",
    ),
    "body_encoding": ReasonExplanation(
        "The request Content-Encoding could not be decoded safely.",
        "Send an identity, gzip, deflate, or zstd body with valid single-stream framing.",
    ),
    "sensitive_field": ReasonExplanation(
        "Strict route policy detected sensitive data in a preserved JSON key, number, or metadata field.",
        "Remove sensitive values from preserved fields or review strict route policy settings.",
    ),
    "mapping_budget": ReasonExplanation(
        "The request exceeded the DLP mapping count or byte budget.",
        "Split the request into smaller turns or remove oversized secret-like blobs.",
    ),
    "capacity_exceeded": ReasonExplanation(
        "Active scan, queue, or in-flight mapping capacity is temporarily exhausted.",
        "Wait briefly and retry the request, or reduce concurrent agent requests.",
    ),
    "incomplete_evaluation": ReasonExplanation(
        "At least one required DLP detection layer failed or hit its evaluation budget.",
        "Retry after reducing input size, or run agent-dlp doctor to check optional layers.",
    ),
    "sanitize_error": ReasonExplanation(
        "The proxy could not safely parse or sanitize the request payload.",
        "Confirm the request body is a valid UTF-8 JSON object and preview it with agent-dlp inspect.",
    ),
    "websocket_upgrade": ReasonExplanation(
        "WebSocket upgrade requests are not supported on inspected API routes.",
        "Configure the client to use HTTP/SSE transport instead of WebSockets.",
    ),
    "method": ReasonExplanation(
        "Only HTTP POST requests are accepted on inspected API routes.",
        "Send the request using POST or verify the route configuration.",
    ),
    "transport": ReasonExplanation(
        "Inspected API routes require HTTPS on port 443.",
        "Use HTTPS on port 443 when routing requests through the proxy.",
    ),
    "content_type": ReasonExplanation(
        "Inspected API routes require a JSON Content-Type header.",
        "Send application/json or a +json Content-Type header.",
    ),
    "content_encoding": ReasonExplanation(
        "The request used an unsupported Content-Encoding header.",
        "Use identity, gzip, deflate, or zstd request compression.",
    ),
    "trailers": ReasonExplanation(
        "Requests with HTTP trailers are rejected on inspected API routes.",
        "Disable HTTP request trailers in the client.",
    ),
    "unsupported": ReasonExplanation(
        "The request did not satisfy the supported protocol requirements for this route.",
        "Verify method, scheme, port, Content-Type, Content-Encoding, and headers.",
    ),
    "path_length": ReasonExplanation(
        "The request path exceeded the route matcher length limit.",
        "Shorten the request path or check for runaway client URL construction.",
    ),
    "ambiguous_route": ReasonExplanation(
        "Multiple configured routes matched the request host and path.",
        "Update the route pack so each API endpoint matches a single route rule.",
    ),
    "scanner_unavailable": ReasonExplanation(
        "The DLP scanner is not initialized in the running proxy addon.",
        "Check agent-dlp status and restart the stack.",
    ),
    "cancelled": ReasonExplanation(
        "The client or proxy cancelled the request while DLP protection was in progress.",
        "Retry the request if it was interrupted unintentionally.",
    ),
    "flow_error": ReasonExplanation(
        "The upstream or client connection failed before the response finished.",
        "Check network connectivity and retry the request.",
    ),
    "session_revoked": ReasonExplanation(
        "The authenticated session credential was removed before response restoration finished.",
        "Start a new agent-dlp run session to continue sending requests.",
    ),
    "restoration_limit": ReasonExplanation(
        "Response restoration exceeded the snapshot, channel, or 8 MiB output budget.",
        "Retry with a smaller response or reduce the number of active mappings.",
    ),
    "restoration_failed": ReasonExplanation(
        "Placeholder restoration failed unexpectedly while processing the response.",
        "Retry the request; check agent-dlp stats and restart if the issue persists.",
    ),
    "malformed_stream": ReasonExplanation(
        "The upstream SSE stream was invalid, incomplete, or lacked its terminal event.",
        "Retry the request and check upstream provider stream compatibility.",
    ),
    "truncated_compressed_body": ReasonExplanation(
        "The compressed HTTP body ended before its stream terminator.",
        "Ensure the client or upstream sends a complete compressed stream.",
    ),
    "trailing_compressed_data": ReasonExplanation(
        "The compressed HTTP body contained unexpected bytes after its stream terminator.",
        "Send a single valid compressed stream without trailing bytes.",
    ),
    "invalid_compressed_body": ReasonExplanation(
        "The compressed HTTP body could not be decompressed.",
        "Verify the payload matches its declared Content-Encoding header.",
    ),
    "unsupported_content_encoding": ReasonExplanation(
        "The HTTP message used an unsupported Content-Encoding value.",
        "Use identity, gzip, deflate, or zstd encoding.",
    ),
    "policy_blocked": ReasonExplanation(
        "The request matched a configured block_terms policy rule.",
        "Remove the restricted term from the prompt or tool output, or review [block_terms] in dlp-policy.toml.",
    ),
    "media_blocked": ReasonExplanation(
        'The request contained inline or referenced image media blocked by media_images = "block".',
        'Remove image attachments or set media_images = "allow" in dlp-policy.toml if images are permitted.',
    ),
})


def explain_reason(reason: str | None) -> ReasonExplanation | None:
    """Return the fixed operator explanation for ``reason``, or None if absent/unknown."""
    if not reason:
        return None
    return REASON_EXPLANATIONS.get(reason)


class RequestOutcome(StrEnum):
    """Classification outcomes assigned to intercepted HTTP requests."""

    UNSUPPORTED = "unsupported"
    UNMAPPED_ALLOWED = "unmapped_allowed"
    UNMAPPED_BLOCKED = "unmapped_blocked"
    REJECTED = "rejected"
    FAILED = "blocked"
    PROTECTED = "protected"
    COMPRESSION_ONLY = "compression-only"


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


def replace_file(temporary: Path, target: Path) -> None:
    """Atomically replace ``target`` with ``temporary``, retrying transient locks."""
    for attempt in range(5):
        try:
            temporary.replace(target)
            return
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.02)


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with a trailing ``Z``."""
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def event_mime(mime: str) -> str | None:
    """Classify a response MIME type for event logs as ``sse``, ``json``, or ``other``."""
    if not mime:
        return None
    if mime == "text/event-stream":
        return "sse"
    if mime == "application/json" or mime.endswith("+json"):
        return "json"
    return "other"


def is_restorable_mime(mime: str) -> bool:
    """Return True if ``mime`` represents a JSON or SSE payload eligible for restoration."""
    return mime == "application/json" or mime.endswith("+json") or mime == "text/event-stream"


def serialize_event(event: FlowEvent, *, session_started_at: str, vault_entries: int) -> str:
    """Serialize one metadata-only ``FlowEvent`` as a schema-v1 JSONL line."""
    record: dict[str, Any] = {
        "schema_version": 1,
        "ts": utc_now_iso(),
        "session_started_at": session_started_at,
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
    if (info := explain_reason(event.reason)) is not None:
        record["reason_explanation"] = info.explanation
        record["reason_next_step"] = info.next_step
    return json.dumps(record, separators=(",", ":")) + "\n"


class EventLogWriter:
    """Persist metadata-only per-flow JSONL events with bounded single-backup rotation."""

    def __init__(self, path: Path, *, max_bytes: int = MAX_EVENT_LOG_BYTES) -> None:
        self.path = path
        self.max_bytes = max(1, max_bytes)
        self._pending: deque[bytes] = deque()
        self._pending_bytes = 0
        self._batch_limit = min(self.max_bytes, MAX_EVENT_BATCH_BYTES)
        self._warned = False

    @property
    def pending_count(self) -> int:
        """Return the number of queued event lines awaiting disk flush."""
        return len(self._pending)

    def enqueue(self, line: str) -> bool:
        """Buffer one serialized JSONL event line if pending count and byte limits allow."""
        entry = line.encode("utf-8")
        if (
            len(entry) > self._batch_limit
            or len(self._pending) >= MAX_PENDING_EVENTS
            or self._pending_bytes + len(entry) > MAX_PENDING_EVENT_BYTES
        ):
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
                    replace_file(self.path, self.path.with_name(f"{self.path.name}.1"))
            with self.path.open("ab") as file:
                file.write(payload)
        except Exception:
            if not self._warned:
                self._warned = True
                LOG.warning("DLP could not update local event log")
        else:
            self._warned = False

"""Metadata-only flow event types, serialization, and bounded JSONL logging."""

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
import json
import logging
from pathlib import Path
import time


LOG = logging.getLogger("ai-dlp")
MAX_EVENT_LOG_BYTES = 5 * 1024 * 1024
MAX_PENDING_EVENTS = 1024
MAX_PENDING_EVENT_BYTES = 1024 * 1024
MAX_EVENT_BATCH_BYTES = 64 * 1024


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
    record = {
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

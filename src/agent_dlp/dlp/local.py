"""Bounded local text input, safe scan reports, and irreversible redaction."""

from array import array
from bisect import bisect_right
from dataclasses import asdict, dataclass
import errno
import os
from pathlib import Path
import re
import stat
from typing import Any, BinaryIO, Literal

from agent_dlp.dlp.engine import IncompleteEvaluation, Scanner
from agent_dlp.dlp.provenance import DetectorProvenance
from agent_dlp.dlp.types import Span, apply_spans


SCHEMA_VERSION = 1
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_REPORTED_FINDINGS = 10_000
_READ_CHUNK_BYTES = 64 * 1024
_NEWLINE = re.compile("\n")

type Action = Literal["redact", "block"]
type Decision = Literal["allow", "redact", "deny", "indeterminate"]
type ScanStatus = Literal["completed", "error"]


@dataclass(frozen=True)
class Finding:
    """Single non-sensitive finding record reporting category, action, and line number."""

    input_id: str
    category: str
    action: Action
    line: int


@dataclass(frozen=True)
class ScanError:
    """Input rejection record with a stable error code and safe message."""

    input_id: str
    code: str
    message: str


@dataclass(frozen=True)
class ScanSummary:
    """Aggregate counts describing a completed or failed local scan."""

    inputs_scanned: int
    inputs_failed: int
    findings: int
    truncated: bool = False


@dataclass(frozen=True)
class ScanReport:
    """Versioned, JSON-serializable local scan report containing no raw secret values."""

    schema_version: int
    status: ScanStatus
    decision: Decision
    summary: ScanSummary
    findings: tuple[Finding, ...]
    errors: tuple[ScanError, ...]
    detector: DetectorProvenance | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this scan report to a plain dictionary."""
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "status": self.status,
            "decision": self.decision,
            "summary": asdict(self.summary),
            "findings": [asdict(finding) for finding in self.findings],
            "errors": [asdict(error) for error in self.errors],
        }
        if self.detector is not None:
            payload["detector"] = self.detector.to_dict()
        return payload


@dataclass(frozen=True)
class SanitizeResult:
    """Combined scan report and irreversibly redacted text (or None when denied)."""

    report: ScanReport
    output: str | None


class UnsupportedInputError(Exception):
    """Input rejected with a stable code and a diagnostic safe to publish."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code: str = code


def read_bounded_stdin(stream: BinaryIO, max_bytes: int = MAX_INPUT_BYTES) -> str:
    """Read UTF-8 text from ``stream`` up to ``max_bytes``, rejecting NUL bytes."""
    content = bytearray()
    try:
        while chunk := stream.read(min(_READ_CHUNK_BYTES, max_bytes + 1 - len(content))):
            content.extend(chunk)
            if len(content) > max_bytes:
                raise UnsupportedInputError("input_too_large", f"Input exceeds {max_bytes} bytes.")
    except (OSError, ValueError):
        raise UnsupportedInputError("unreadable_input", "Could not read the input.") from None
    if b"\0" in content:
        raise UnsupportedInputError("unsupported_file_type", "Input contains a NUL byte.")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise UnsupportedInputError("invalid_utf8", "Input must be valid UTF-8.") from None


def _check_file_type(info: os.stat_result) -> None:
    """Reject symlinks, Windows reparse points, and non-regular files."""
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise UnsupportedInputError("symlink_rejected", "Input links and reparse points are unsupported.")
    if not stat.S_ISREG(info.st_mode):
        raise UnsupportedInputError("unsupported_file_type", "Input must be a regular file.")


def read_bounded_file(path: Path, max_bytes: int = MAX_INPUT_BYTES) -> str:
    """Safely open a regular non-symlink file and decode up to ``max_bytes`` of UTF-8."""
    # Windows path inspection is best-effort because it precedes the open.
    # On POSIX, reject final-component symlink swaps and open raced FIFOs without blocking.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        _check_file_type(path.lstat())
        fd = os.open(path, flags)
        try:
            _check_file_type(os.fstat(fd))
            with open(fd, "rb", closefd=False) as stream:
                return read_bounded_stdin(stream, max_bytes)
        finally:
            os.close(fd)
    except (OSError, ValueError) as exc:
        if isinstance(exc, OSError) and exc.errno == errno.ELOOP:
            raise UnsupportedInputError("symlink_rejected", "Input links and reparse points are unsupported.") from None
        raise UnsupportedInputError("unreadable_input", "Could not read the input.") from None


def error_report(
    code: str,
    message: str,
    *,
    input_id: str = "input-1",
    detector: DetectorProvenance | None = None,
) -> ScanReport:
    """Construct an indeterminate error ScanReport with a single safe ScanError."""
    return ScanReport(
        SCHEMA_VERSION, "error", "indeterminate", ScanSummary(0, 1, 0), (), (ScanError(input_id, code, message),),
        detector=detector,
    )


def format_scan_report(report: ScanReport) -> str:
    """Render a ScanReport as concise human-readable text."""
    if report.errors:
        return "\n".join(f"{error.code}: {error.message}" for error in report.errors)
    summary = f"{report.decision.capitalize()}. {report.summary.findings} finding(s)."
    if report.summary.truncated:
        summary += f" Showing the first {MAX_REPORTED_FINDINGS}."
    return "\n".join([summary, *(f"{item.line}: {item.category} ({item.action})" for item in report.findings)])


def _decision(spans: tuple[Span, ...]) -> Decision:
    """Map resolved detection spans to a scan decision."""
    # Evaluate all resolved spans here when policy actions are added.
    return "redact" if spans else "allow"


def _report(
    text: str,
    spans: tuple[Span, ...],
    input_id: str,
    *,
    detector: DetectorProvenance | None = None,
) -> ScanReport:
    """Build a ScanReport with 1-based line numbers capped at MAX_REPORTED_FINDINGS."""
    shown = spans[:MAX_REPORTED_FINDINGS]
    end = shown[-1].start if shown else 0
    # Offset of the first character on each subsequent line. CRLF counts once.
    newlines = array("L", (match.end() for match in _NEWLINE.finditer(text, 0, end)))
    findings = tuple(Finding(input_id, span.kind, "redact", bisect_right(newlines, span.start) + 1) for span in shown)
    return ScanReport(
        SCHEMA_VERSION, "completed", _decision(spans),
        ScanSummary(1, 0, len(spans), len(spans) > len(shown)), findings, (), detector=detector,
    )


def _incomplete_report(scanner: Scanner, exc: IncompleteEvaluation, input_id: str) -> ScanReport:
    """Build an indeterminate error report when required detection layers did not complete."""
    detector = scanner.detector_provenance(
        executed_layers=exc.executed_layers,
        evaluation_status=exc.status,
        incomplete_layers=exc.incomplete_layers,
    )
    if exc.status == "incomplete":
        return error_report(
            "incomplete_evaluation",
            "DLP evaluation did not complete across all required layers.",
            input_id=input_id,
            detector=detector,
        )
    return error_report(
        "internal_error",
        "Local scan or sanitization failed.",
        input_id=input_id,
        detector=detector,
    )


def scan_text_input(scanner: Scanner, text: str, *, input_id: str = "input-1") -> ScanReport:
    """Scan plain text and return a metadata-only ScanReport."""
    try:
        spans = scanner.detect_text(text)
    except IncompleteEvaluation as exc:
        return _incomplete_report(scanner, exc, input_id)
    return _report(text, spans, input_id, detector=scanner.detector_provenance(executed=True))


def sanitize_text_input(scanner: Scanner, text: str, *, input_id: str = "input-1") -> SanitizeResult:
    """Scan plain text and replace detected spans with irreversible ``[REDACTED:KIND]`` tokens."""
    try:
        spans = scanner.detect_text(text)
    except IncompleteEvaluation as exc:
        return SanitizeResult(_incomplete_report(scanner, exc, input_id), None)
    report = _report(text, spans, input_id, detector=scanner.detector_provenance(executed=True))
    if report.decision == "deny":
        return SanitizeResult(report, None)
    return SanitizeResult(report, apply_spans(text, list(spans), lambda kind, _original: f"[REDACTED:{kind}]"))

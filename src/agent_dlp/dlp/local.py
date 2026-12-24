"""Bounded local text input, safe scan reports, and irreversible redaction."""

from array import array
from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import asdict, dataclass
import errno
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, BinaryIO, Literal

from agent_dlp.dlp.engine import (
    BudgetExceeded,
    IncompleteEvaluation,
    PolicyBlocked,
    RequestScanTelemetry,
    Scanner,
    SensitiveJsonField,
)
from agent_dlp.dlp.provenance import DetectorProvenance
from agent_dlp.dlp.sse import MAX_BODY, dump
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
    if any(span.action == "block" for span in spans):
        return "deny"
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
    findings = tuple(
        Finding(input_id, span.kind, span.action, bisect_right(newlines, span.start) + 1)
        for span in shown
    )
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


@dataclass(frozen=True)
class InspectReport:
    """Offline proxy-walker request preview containing no reverse mappings."""

    schema_version: int
    status: ScanStatus
    strict: bool
    transformed: bool
    blocked: bool
    matches: int
    categories: dict[str, int]
    warnings: tuple[str, ...]
    transformed_request: dict[str, Any] | None
    errors: tuple[ScanError, ...]
    detector: DetectorProvenance | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize this inspection report to a plain JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "status": self.status,
            "strict": self.strict,
            "transformed": self.transformed,
            "blocked": self.blocked,
            "matches": self.matches,
            "categories": dict(sorted(self.categories.items())),
            "warnings": list(self.warnings),
            "transformed_request": self.transformed_request,
            "errors": [asdict(error) for error in self.errors],
        }
        if self.detector is not None:
            payload["detector"] = self.detector.to_dict()
        return payload


def inspect_error_report(
    code: str,
    message: str,
    *,
    strict: bool = False,
    blocked: bool = True,
    input_id: str = "input-1",
    detector: DetectorProvenance | None = None,
) -> InspectReport:
    """Construct an error InspectReport with a fixed safe diagnostic and no request body."""
    return InspectReport(
        SCHEMA_VERSION, "error", strict, False, blocked, 0, {}, (), None,
        (ScanError(input_id, code, message),), detector=detector,
    )


def _parse_inspect_object(text: str) -> dict[str, Any]:
    """Parse ``text`` as a JSON object or raise a safe ``UnsupportedInputError``."""
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError):
        raise UnsupportedInputError("invalid_json", "Input must be a valid UTF-8 JSON object.") from None
    if not isinstance(payload, dict):
        raise UnsupportedInputError("invalid_json", "Input must be a valid UTF-8 JSON object.")
    return payload


def _mapping_categories(mapping: Mapping[str, str]) -> tuple[dict[str, int], bool]:
    """Count non-LITERAL placeholder categories and report whether a LITERAL token was seen."""
    counts: dict[str, int] = {}
    had_literal = False
    for placeholder in mapping:
        kind = placeholder.removeprefix("[REDACTED_").rsplit("_", 1)[0]
        if kind == "LITERAL":
            had_literal = True
        else:
            counts[kind] = counts.get(kind, 0) + 1
    return dict(sorted(counts.items())), had_literal


def _inspect_warnings(telemetry: RequestScanTelemetry, *, had_literal: bool) -> tuple[str, ...]:
    """Return fixed non-sensitive warnings describing proxy-walker caveats."""
    warnings: list[str] = []
    if telemetry.encoded_scan_skipped > 0:
        warnings.append("Encoded inspection skipped one or more values due to scan budgets or binary media rules.")
    if had_literal:
        warnings.append("Input contained placeholder-like literal text that was isolated as LITERAL.")
    return tuple(warnings)


def _inspect_failure_report(scanner: Scanner, exc: Exception, *, strict: bool, input_id: str) -> InspectReport:
    """Map an offline proxy-walker exception to a fixed-text InspectReport."""
    if isinstance(exc, PolicyBlocked):
        return inspect_error_report(
            exc.reason,
            f"{exc}.",
            strict=strict,
            input_id=input_id,
            detector=scanner.detector_provenance(executed=True),
        )
    if isinstance(exc, SensitiveJsonField):
        raw = str(exc)
        prefix = "DLP detected sensitive data in a JSON "
        message = raw if raw.startswith(prefix) else "DLP detected sensitive data in a preserved JSON field."
        return inspect_error_report("sensitive_field", message, strict=strict, input_id=input_id)
    if isinstance(exc, BudgetExceeded) or (isinstance(exc, ValueError) and "Too many DLP mappings" in str(exc)):
        return inspect_error_report(
            "mapping_budget", "DLP request exceeds the mapping budget.", strict=strict, input_id=input_id,
        )
    if isinstance(exc, IncompleteEvaluation):
        detector = scanner.detector_provenance(
            executed_layers=exc.executed_layers,
            evaluation_status=exc.status,
            incomplete_layers=exc.incomplete_layers,
        )
        if exc.status == "incomplete":
            return inspect_error_report(
                "incomplete_evaluation",
                "DLP evaluation did not complete across all required layers.",
                strict=strict,
                input_id=input_id,
                detector=detector,
            )
        return inspect_error_report(
            "internal_error", "Local request inspection failed.", strict=strict, input_id=input_id, detector=detector,
        )
    return inspect_error_report("internal_error", "Local request inspection failed.", strict=strict, input_id=input_id)


def inspect_json_input(
    scanner: Scanner,
    text: str,
    *,
    strict: bool = False,
    input_id: str = "input-1",
) -> InspectReport:
    """Preview the proxy JSON walker offline without committing mappings or printing them."""
    payload = _parse_inspect_object(text)
    telemetry = RequestScanTelemetry()
    mapping: dict[str, str] = {}
    try:
        sanitized, mapping = scanner.sanitize(payload, commit=False, scope=None, strict=strict, telemetry=telemetry)
        if len(dump(sanitized)) > MAX_BODY:
            return inspect_error_report(
                "request_too_large",
                "Transformed request exceeds the proxy size limit.",
                strict=strict,
                input_id=input_id,
                detector=scanner.detector_provenance(executed=True),
            )
        categories, had_literal = _mapping_categories(mapping)
        warnings = _inspect_warnings(telemetry, had_literal=had_literal)
        return InspectReport(
            SCHEMA_VERSION,
            "completed",
            strict,
            sanitized != payload,
            False,
            sum(categories.values()),
            categories,
            warnings,
            sanitized,
            (),
            detector=scanner.detector_provenance(executed=True),
        )
    except Exception as exc:
        return _inspect_failure_report(scanner, exc, strict=strict, input_id=input_id)
    finally:
        mapping.clear()
        scanner.clear_vault()


def format_inspect_report(report: InspectReport) -> str:
    """Render an InspectReport as concise human-readable text."""
    if report.errors:
        return "\n".join(f"{error.code}: {error.message}" for error in report.errors)
    mode = "strict" if report.strict else "compatible"
    state = "transformed" if report.transformed else "unchanged"
    lines = [f"Inspect ({mode}): {state}, {report.matches} match(es)."]
    categories = ", ".join(f"{key}={count}" for key, count in sorted(report.categories.items())) or "none"
    lines.append(f"Categories: {categories}")
    for warning in report.warnings:
        lines.append(f"Warning: {warning}")
    lines.append("Transformed request:")
    lines.append(json.dumps(report.transformed_request, indent=2, ensure_ascii=False))
    return "\n".join(lines)

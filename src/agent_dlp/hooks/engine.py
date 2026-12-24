"""Bounded hook event parsing, policy evaluation, and privacy-safe aggregate metrics."""

from contextlib import suppress
import json
import logging
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import time
from typing import Any, BinaryIO, Literal

from agent_dlp.dlp.normalization import NormalizationBudget
from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.local import UnsupportedInputError, read_bounded_stdin
from agent_dlp.hooks.types import (
    HOOK_SCHEMA_VERSION,
    MAX_DIAGNOSTIC_BYTES,
    MAX_EVENT_STDIN_BYTES,
    MAX_JSON_DEPTH,
    DecisionKind,
    EventCapability,
    EventKind,
    HookAdapter,
    HookMode,
    NormalizedDecision,
    NormalizedEvent,
    ReasonCode,
    WireResponse,
)


_SAFE_PATH_BASENAMES = frozenset({
    "ca-bundle.pem",
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.test.example",
})
_RESTRICTED_BASENAMES = frozenset({
    "dlp-policy.toml",
    "mitmproxy-ca.pem",
    "mitmproxy-ca-cert.pem",
    "mitmproxy-ca-cert.key",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".npmrc",
    ".pypirc",
    ".netrc",
})
_RESTRICTED_SUFFIXES = (".key", ".p12", ".pfx")
_RESTRICTED_DIR_SEGMENTS = frozenset({".mitmproxy", ".ssh", ".gnupg"})
_DURATION_BUCKET_BOUNDS = (
    (5.0, "le_5ms"),
    (25.0, "le_25ms"),
    (100.0, "le_100ms"),
    (500.0, "le_500ms"),
)


class HookInputError(Exception):
    """Input event failed bounded validation with a fixed safe reason code."""

    def __init__(self, reason_code: ReasonCode) -> None:
        super().__init__(reason_code.value)
        self.reason_code: ReasonCode = reason_code


def _check_json_depth(root: Any, max_depth: int) -> None:
    """Iteratively reject JSON objects or arrays nested deeper than ``max_depth``."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            if depth > max_depth:
                raise HookInputError(ReasonCode.NESTING_TOO_DEEP)
            for child in value.values():
                if isinstance(child, dict | list):
                    stack.append((child, depth + 1))
        elif isinstance(value, list):
            if depth > max_depth:
                raise HookInputError(ReasonCode.NESTING_TOO_DEEP)
            for child in value:
                if isinstance(child, dict | list):
                    stack.append((child, depth + 1))


def parse_event_bytes(
    stream: BinaryIO,
    max_bytes: int = MAX_EVENT_STDIN_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> dict[str, Any]:
    """Read and strictly parse a bounded JSON object from ``stream``."""
    try:
        raw = read_bounded_stdin(stream, max_bytes)
    except UnsupportedInputError as exc:
        code = ReasonCode.INPUT_TOO_LARGE if exc.code == "input_too_large" else ReasonCode.INVALID_EVENT
        raise HookInputError(code) from None
    try:
        parsed = json.loads(raw)
    except RecursionError:
        raise HookInputError(ReasonCode.NESTING_TOO_DEEP) from None
    except json.JSONDecodeError:
        raise HookInputError(ReasonCode.INVALID_EVENT) from None
    _check_json_depth(parsed, max_depth)
    if not isinstance(parsed, dict):
        raise HookInputError(ReasonCode.INVALID_EVENT)
    return parsed


def _has_restricted_segment(segments: list[str]) -> bool:
    """Return True if path segments include sensitive credential directories."""
    if any(seg in _RESTRICTED_DIR_SEGMENTS for seg in segments):
        return True
    return any(segments[i] == ".aws" and segments[i + 1] == "credentials" for i in range(len(segments) - 1))


def _is_restricted_basename(basename: str) -> bool:
    """Return True if a lowercased filename matches restricted secret/config patterns."""
    if basename in _SAFE_PATH_BASENAMES:
        return False
    if basename == ".env" or basename.startswith(".env."):
        return True
    return basename in _RESTRICTED_BASENAMES or basename.endswith(_RESTRICTED_SUFFIXES)


def is_restricted_path(raw_path: str) -> bool:
    """Evaluate explicit path arguments conservatively without touching the filesystem."""
    if any(ord(ch) < 32 for ch in raw_path):
        return True
    segments = [seg.lower() for seg in raw_path.replace("\\", "/").split("/") if seg and seg != "."]
    if not segments:
        return False
    return _has_restricted_segment(segments) or _is_restricted_basename(segments[-1])


def _error_can_block(adapter: HookAdapter, event: NormalizedEvent | None) -> bool:
    """Return whether validation or scanner errors may block for this event."""
    if event is None:
        return True
    cap = adapter.capabilities().event_capability(event.event)
    if cap is not None:
        return cap.can_block
    return event.event not in (EventKind.SESSION_START, EventKind.SESSION_END, EventKind.UNSUPPORTED)


def evaluate_error(
    adapter: HookAdapter,
    event: NormalizedEvent | None,
    *,
    mode: HookMode,
    reason_code: ReasonCode,
) -> NormalizedDecision:
    """Translate a bounded validation or scanner error into a safe normalized decision."""
    can_block = _error_can_block(adapter, event)
    if mode == HookMode.MONITOR or not can_block:
        action = "allow"
    elif event is not None and event.event == EventKind.POST_TOOL_USE:
        action = "withhold"
    else:
        action = "deny"
    return NormalizedDecision(
        schema_version=HOOK_SCHEMA_VERSION,
        status="error",
        decision=DecisionKind.INDETERMINATE,
        enforced_action=action,
        mode=mode,
        reason_code=reason_code,
        categories=(),
        coverage="error",
    )


def _reported_categories(event: NormalizedEvent, categories: tuple[str, ...]) -> tuple[str, ...]:
    """Add credentials found by argument name and drop home-folder names from local tool calls."""
    found = set(categories)
    if event.has_secret_field:
        found.add("SECRET")
    if event.event == EventKind.PRE_TOOL_USE:
        found.discard("USERNAME")
    return tuple(sorted(found))


def _scan_texts(scanner: Scanner, texts: tuple[str, ...]) -> tuple[tuple[str, ...], ReasonCode | None]:
    """Scan extracted text fields and return unique categories plus any hard-block reason."""
    categories: set[str] = set()
    saw_policy_block = False
    saw_media_block = False
    budget = NormalizationBudget()
    for text in texts:
        if not text:
            continue
        for span in scanner.detect_text(text, normalization_budget=budget):
            categories.add(span.kind)
            if span.action == "block":
                if span.kind == "IMAGE_MEDIA":
                    saw_media_block = True
                else:
                    saw_policy_block = True
    block_reason = (
        ReasonCode.POLICY_BLOCKED if saw_policy_block
        else (ReasonCode.MEDIA_BLOCKED if saw_media_block else None)
    )
    return tuple(sorted(categories)), block_reason


def _finding_action(event: NormalizedEvent, *, can_block: bool, mode: HookMode) -> Literal["allow", "deny", "withhold"]:
    """Map a finding on ``event`` to ``allow``, ``deny``, or ``withhold`` for ``mode``."""
    if mode == HookMode.MONITOR or not can_block:
        return "allow"
    return "withhold" if event.event == EventKind.POST_TOOL_USE else "deny"


def _preflight_decision(
    adapter: HookAdapter, event: NormalizedEvent, *, mode: HookMode,
) -> tuple[EventCapability | None, NormalizedDecision | None]:
    """Handle strict-mode gating, lifecycle events, and unsupported events before scanning."""
    manifest = adapter.capabilities()
    if mode == HookMode.STRICT and not manifest.supports_strict():
        return None, NormalizedDecision(
            HOOK_SCHEMA_VERSION, "error", DecisionKind.INDETERMINATE,
            "deny", mode, ReasonCode.POLICY_ERROR, (), "strict_unavailable",
        )
    cap = manifest.event_capability(event.event)
    if event.event in (EventKind.SESSION_START, EventKind.SESSION_END):
        coverage = cap.coverage if cap is not None else "lifecycle"
        return None, NormalizedDecision(
            HOOK_SCHEMA_VERSION, "completed", DecisionKind.ALLOW, "allow", mode, ReasonCode.NONE, (), coverage,
        )
    if event.event == EventKind.UNSUPPORTED or cap is None:
        return None, NormalizedDecision(
            HOOK_SCHEMA_VERSION, "completed", DecisionKind.UNSUPPORTED,
            "allow", mode, ReasonCode.UNSUPPORTED_EVENT, (), "unsupported",
        )
    return cap, None


def _restricted_path_decision(
    cap: EventCapability, event: NormalizedEvent, *, mode: HookMode,
) -> NormalizedDecision | None:
    """Return a RESTRICTED_PATH decision for PreToolUse events touching sensitive paths."""
    if event.event != EventKind.PRE_TOOL_USE or not any(is_restricted_path(path) for path in event.paths):
        return None
    action: Literal["allow", "deny"] = "deny" if (mode != HookMode.MONITOR and cap.can_block) else "allow"
    return NormalizedDecision(
        HOOK_SCHEMA_VERSION, "completed", DecisionKind.DENY,
        action, mode, ReasonCode.RESTRICTED_PATH, ("RESTRICTED_PATH",), cap.coverage,
    )


def evaluate_event(
    scanner: Scanner,
    adapter: HookAdapter,
    event: NormalizedEvent,
    *,
    mode: HookMode,
) -> NormalizedDecision:
    """Evaluate a normalized hook event using the shared scanner and restricted-path policy."""
    cap, preflight = _preflight_decision(adapter, event, mode=mode)
    if preflight is not None or cap is None:
        return preflight or evaluate_error(adapter, event, mode=mode, reason_code=ReasonCode.UNSUPPORTED_EVENT)
    if (blocked := _restricted_path_decision(cap, event, mode=mode)) is not None:
        return blocked
    try:
        categories, block_reason = _scan_texts(scanner, event.texts)
    except Exception:
        return evaluate_error(adapter, event, mode=mode, reason_code=ReasonCode.SCANNER_ERROR)
    categories = _reported_categories(event, categories)
    if not categories:
        return NormalizedDecision(
            HOOK_SCHEMA_VERSION, "completed", DecisionKind.ALLOW, "allow", mode, ReasonCode.NONE, (), cap.coverage,
        )
    decision_kind = DecisionKind.DENY if block_reason is not None else DecisionKind.REDACT
    reason_code = block_reason if block_reason is not None else ReasonCode.SENSITIVE_CONTENT
    return NormalizedDecision(
        HOOK_SCHEMA_VERSION,
        "completed",
        decision_kind,
        _finding_action(event, can_block=cap.can_block, mode=mode),
        mode,
        reason_code,
        categories,
        cap.coverage,
    )


def _duration_bucket(elapsed_ms: float) -> str:
    """Map a hook execution duration in milliseconds to a coarse histogram bucket label."""
    for limit, label in _DURATION_BUCKET_BOUNDS:
        if elapsed_ms <= limit:
            return label
    return "gt_500ms"


def _bump_counter(bucket: dict[str, Any], key: str) -> None:
    """Increment an integer counter under ``key``, resetting non-int values to 0."""
    current = bucket.get(key, 0)
    bucket[key] = (current if type(current) is int else 0) + 1


def _load_metrics(metrics_file: Path) -> dict[str, Any]:
    """Read existing hook metrics JSON from disk, or return a fresh schema skeleton."""
    try:
        loaded = json.loads(metrics_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            return loaded
    except (OSError, UnicodeError, json.JSONDecodeError):
        pass
    return {"schema_version": HOOK_SCHEMA_VERSION, "total_events": 0}


def _lock_metrics(file: BinaryIO) -> None:
    """Acquire a non-blocking exclusive lock on the metrics lock file."""
    if os.name == "nt":
        import msvcrt

        file.seek(0)
        msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _wait_for_metrics_lock(file: BinaryIO) -> None:
    """Retry acquiring the metrics lock for up to 1 second before raising."""
    deadline = time.monotonic() + 1
    while True:
        try:
            _lock_metrics(file)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def record_hook_metric(
    metrics_file: Path,
    *,
    runtime: str,
    event_name: str,
    decision: NormalizedDecision,
    elapsed_ms: float,
) -> None:
    """Acquire a sibling lockfile and record aggregate metrics for one hook execution."""
    # Lock a stable sibling because replacing the JSON changes its file identity.
    metrics_file.parent.mkdir(parents=True, exist_ok=True)
    with metrics_file.with_name(f".{metrics_file.name}.lock").open("a+b") as lock:
        _wait_for_metrics_lock(lock)
        _update_metrics(metrics_file, runtime=runtime, event_name=event_name, decision=decision, elapsed_ms=elapsed_ms)


def _update_metrics(
    metrics_file: Path,
    *,
    runtime: str,
    event_name: str,
    decision: NormalizedDecision,
    elapsed_ms: float,
) -> None:
    """Persist aggregate-only hook counters atomically without raw payloads or paths."""
    data = _load_metrics(metrics_file)
    for group in ("by_runtime", "by_event", "by_action", "by_reason", "duration_buckets_ms", "by_category"):
        if not isinstance(data.get(group, {}), dict):
            logging.getLogger(__name__).warning("Reset invalid hook metrics group")
            data[group] = {}
    total = data.get("total_events", 0)
    data["schema_version"] = HOOK_SCHEMA_VERSION
    data["total_events"] = (total if type(total) is int else 0) + 1
    _bump_counter(data.setdefault("by_runtime", {}), runtime)
    _bump_counter(data.setdefault("by_event", {}), event_name or "unknown")
    _bump_counter(data.setdefault("by_action", {}), decision.enforced_action)
    _bump_counter(data.setdefault("by_reason", {}), decision.reason_code.value)
    _bump_counter(data.setdefault("duration_buckets_ms", {}), _duration_bucket(elapsed_ms))
    by_category = data.setdefault("by_category", {})
    for category in decision.categories:
        _bump_counter(by_category, category)
    _write_metrics_atomic(metrics_file, data)


def _write_metrics_atomic(metrics_file: Path, data: dict[str, Any]) -> None:
    """Atomically replace ``metrics_file`` with sorted owner-only JSON."""
    body = json.dumps(data, indent=2, sort_keys=True) + "\n"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=metrics_file.parent,
            prefix=f".{metrics_file.name}.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(body)
        with suppress(OSError):
            temporary.chmod(0o600)
        temporary.replace(metrics_file)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _bound_stderr(wire: WireResponse) -> WireResponse:
    """Truncate stderr output in ``wire`` to MAX_DIAGNOSTIC_BYTES UTF-8 bytes."""
    encoded = wire.stderr.encode("utf-8", errors="replace")
    if len(encoded) <= MAX_DIAGNOSTIC_BYTES:
        return wire
    bounded = encoded[:MAX_DIAGNOSTIC_BYTES].decode("utf-8", errors="ignore")
    return WireResponse(wire.exit_code, wire.stdout, bounded)


def execute_hook_stream(
    adapter: HookAdapter,
    stream: BinaryIO,
    *,
    scanner: Scanner | None,
    mode: HookMode,
    policy_error: bool = False,
    metrics_file: Path | None = None,
) -> tuple[NormalizedDecision, WireResponse]:
    """Read, validate, evaluate, and format one runtime hook event from ``stream``."""
    started = time.monotonic()
    event: NormalizedEvent | None = None
    input_error = ReasonCode.INVALID_EVENT
    try:
        event = adapter.parse_event(parse_event_bytes(stream))
    except HookInputError as exc:
        input_error = exc.reason_code
    except Exception:
        event = None
    if policy_error or scanner is None:
        # The denial has to match the event, so report the policy error after reading it.
        decision = evaluate_error(adapter, event, mode=mode, reason_code=ReasonCode.POLICY_ERROR)
    elif event is None:
        decision = evaluate_error(adapter, None, mode=mode, reason_code=input_error)
    else:
        decision = evaluate_event(scanner, adapter, event, mode=mode)
    if metrics_file is not None:
        elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
        try:
            record_hook_metric(
                metrics_file,
                runtime=adapter.runtime,
                event_name=event.event.value if event is not None else "Invalid",
                decision=decision,
                elapsed_ms=elapsed_ms,
            )
        except Exception:
            logging.getLogger(__name__).warning("Could not update hook metrics")
    return decision, _bound_stderr(adapter.format_response(event, decision))

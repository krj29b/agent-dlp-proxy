"""Non-sensitive lifecycle hook metadata persistence and CLI callback entrypoint."""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import sys
from typing import Any

from agent_dlp.config import ROOT
from agent_dlp.stack.fs import write_json_atomic
from agent_dlp.stack.telemetry_diff import as_int

_MAX_HOOK_STDIN_BYTES = 65536
_HOOK_TYPE_BY_CLI = {
    "claude-stop": "claude_session_end",
    "codex-notify": "codex_notify",
}
_VALID_HOOK_STATUSES = ("captured", "unavailable", "disabled")


def eval_artifacts_dir(scope_id: str, root: Path | None = None) -> Path:
    """Return the eval artifact directory for a session scope."""
    return (root if root is not None else ROOT) / ".build" / "evals" / scope_id


def _safe_str(value: Any, *, limit: int = 256) -> str | None:
    """Strip and truncate a non-empty string value, returning None otherwise."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped[:limit] if stripped else None


def _read_hook_state(hook_file: Path) -> dict[str, Any]:
    """Read JSON hook state from disk, returning an empty dict on error or missing file."""
    try:
        raw = hook_file.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _merge_unique_strings(existing: Any, candidate: str | None) -> list[str]:
    """Return existing non-empty string entries with ``candidate`` appended if absent."""
    items = [str(item) for item in existing if isinstance(item, str) and item] if isinstance(existing, list) else []
    if candidate and candidate not in items:
        items.append(candidate)
    return items


def _resolve_hook_status(state: Mapping[str, Any], hook_type: str) -> tuple[str, str]:
    """Resolve the normalized hook capture status and effective hook type string."""
    is_live_hook = hook_type in ("claude_session_end", "codex_notify")
    raw_status = "captured" if is_live_hook else state.get("status", "unavailable")
    status = raw_status if raw_status in _VALID_HOOK_STATUSES else "unavailable"
    resolved_type = hook_type if status == "captured" or not state.get("hook_type") else str(state["hook_type"])
    return status, resolved_type


def _extract_hook_fields(payload: Mapping[str, Any] | None) -> tuple[str | None, str | None, str | None]:
    """Extract normalized (session_id, transcript_path, stop_reason) from a hook payload."""
    data = payload if isinstance(payload, Mapping) else {}
    session_id = _safe_str(data.get("session_id") or data.get("thread-id") or data.get("thread_id"), limit=128)
    transcript = _safe_str(data.get("transcript_path") or data.get("transcript-path"), limit=1024)
    stop_reason = _safe_str(data.get("stop_reason") or data.get("reason"), limit=64)
    return session_id, transcript, stop_reason


def record_agent_hook(
    hook_file: Path,
    *,
    hook_type: str,
    payload: Mapping[str, Any] | None = None,
    self_report_path: str | None = None,
) -> dict[str, Any]:
    """Record non-sensitive lifecycle hook metadata for an eval session."""
    state = _read_hook_state(hook_file)
    session_id, transcript, stop_reason = _extract_hook_fields(payload)
    turns = as_int(state.get("turns_observed", 0)) + int(hook_type in ("claude_session_end", "codex_notify"))
    status, resolved_type = _resolve_hook_status(state, hook_type)
    updated: dict[str, Any] = {
        "status": status,
        "hook_type": resolved_type,
        "session_id": session_id or state.get("session_id"),
        "transcript_files": _merge_unique_strings(
            state.get("transcript_files"), Path(transcript).name if transcript else None,
        ),
        "transcript_paths": _merge_unique_strings(state.get("transcript_paths"), transcript),
        "stop_reason": stop_reason or state.get("stop_reason"),
        "turns_observed": turns,
        "self_report_path": self_report_path if self_report_path is not None else state.get("self_report_path"),
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    write_json_atomic(hook_file, updated)
    return updated


def attach_self_report_path(hook_file: Path, self_report_path: str) -> dict[str, Any]:
    """Attach ``self_report_path`` without altering status, hook_type, or ``turns_observed``."""
    state = _read_hook_state(hook_file)
    if not state:
        state = {
            "status": "unavailable",
            "hook_type": "process_exit",
            "session_id": None,
            "transcript_files": [],
            "transcript_paths": [],
            "stop_reason": None,
            "turns_observed": 0,
        }
    updated = {
        **state,
        "self_report_path": self_report_path,
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    write_json_atomic(hook_file, updated)
    return updated


def load_agent_hook(hook_file: Path) -> dict[str, Any]:
    """Load recorded agent hook state from disk, returning an empty dict if absent."""
    return _read_hook_state(hook_file)


def _clean_string_list(value: Any) -> list[str]:
    """Return non-empty string entries from ``value`` when it is a list."""
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, str) and item]


def project_agent_hook(hook_state: Mapping[str, Any] | None) -> dict[str, Any]:
    """Project recorded hook state into the public report ``agent_hook`` section."""
    if not isinstance(hook_state, Mapping) or not hook_state:
        return {
            "status": "disabled",
            "hook_type": None,
            "transcript_files": [],
            "turns_observed": 0,
            "self_report_path": None,
        }
    status = hook_state.get("status")
    return {
        "status": status if status in _VALID_HOOK_STATUSES else "unavailable",
        "hook_type": _safe_str(hook_state.get("hook_type"), limit=64),
        "transcript_files": _clean_string_list(hook_state.get("transcript_files")),
        "turns_observed": max(0, as_int(hook_state.get("turns_observed", 0))),
        "self_report_path": _safe_str(hook_state.get("self_report_path"), limit=1024),
    }


def hook_log_pins(agent_hook: Mapping[str, Any] | None) -> tuple[list[Path] | None, str | None]:
    """Extract pinned transcript paths and session ID from recorded hook metadata."""
    if not isinstance(agent_hook, Mapping):
        return None, None
    raw_paths = agent_hook.get("transcript_paths")
    pinned = [Path(p) for p in raw_paths if isinstance(p, str) and p] if isinstance(raw_paths, list) else None
    return pinned, _safe_str(agent_hook.get("session_id"), limit=128)


def parse_hook_payload(raw: str | None) -> dict[str, Any]:
    """Parse an optional JSON hook payload from ``raw`` or bounded non-TTY stdin."""
    text = raw
    if text is None and not sys.stdin.isatty():
        text = sys.stdin.read(_MAX_HOOK_STDIN_BYTES)
    if not text or not text.strip():
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _resolve_hook_file(args: argparse.Namespace) -> Path | None:
    """Resolve the destination hook metadata file from CLI args or environment."""
    if args.hook_file is not None:
        return args.hook_file
    env_file = os.environ.get("AGENT_DLP_HOOK_FILE", "").strip()
    if env_file:
        return Path(env_file)
    scope_id = args.scope_id or os.environ.get("AGENT_DLP_SCOPE_ID", "").strip()
    return eval_artifacts_dir(scope_id) / "agent_hook.json" if scope_id else None


def main(argv: Sequence[str] | None = None) -> int:
    """Handle deterministic agent lifecycle hook callbacks."""
    parser = argparse.ArgumentParser(prog="agent-dlp-report", description="Record agent lifecycle hook telemetry.")
    parser.add_argument("--hook", required=True, choices=tuple(_HOOK_TYPE_BY_CLI), help="Hook callback type")
    parser.add_argument("--hook-file", type=Path, help="Destination agent_hook.json path")
    parser.add_argument("--scope-id", help="Session scope identifier")
    parser.add_argument("payload", nargs="?", help="Optional JSON payload (defaults to stdin)")
    args = parser.parse_args(list(argv) if argv is not None else None)

    hook_file = _resolve_hook_file(args)
    if hook_file is None:
        return 0
    payload = parse_hook_payload(args.payload)
    record_agent_hook(hook_file, hook_type=_HOOK_TYPE_BY_CLI[args.hook], payload=payload)
    return 0

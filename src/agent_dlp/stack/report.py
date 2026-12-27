"""Session evaluation report assembly, provenance capture, and atomic publishing.

Pure delta math lives in ``telemetry_diff.py``, local agent usage log readers
live in ``agent_logs.py``, and hook metadata persistence lives in ``hook_state.py``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import NamedTemporaryFile
import tomllib
from typing import Any, Literal

from agent_dlp.config import ROOT
from agent_dlp.stack.agent_logs import collect_agent_log_usage
from agent_dlp.stack.fs import replace_atomic
from agent_dlp.stack.hook_state import hook_log_pins, main as hook_main, project_agent_hook
from agent_dlp.stack.telemetry_diff import (
    attach_mutable_compression,
    diff_dlp,
    diff_headroom,
    extract_upstream_usage,
)

REPORT_SCHEMA_VERSION = 1
type RouteProfile = Literal["built-in", "operator-route-pack"]


def _project_version(root: Path) -> str | None:
    """Read the package version from ``pyproject.toml``, returning None on error."""
    try:
        metadata = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        version = metadata["project"]["version"]
    except (OSError, UnicodeError, tomllib.TOMLDecodeError, KeyError, TypeError):
        return None
    return version if isinstance(version, str) and version else None


def _git_output(root: Path, *args: str) -> str | None:
    """Run a read-only Git query against ``root`` and return stdout, or None if unavailable."""
    git_bin = shutil.which("git")
    git_entry = root / ".git"
    if not git_bin or not (git_entry.exists() or git_entry.is_symlink()):
        return None
    try:
        result = subprocess.run(  # noqa: S603
            [git_bin, "-C", str(root), *args],
            capture_output=True, encoding="utf-8", errors="replace", timeout=2.0, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def route_profile_for(routes_files: Sequence[Path]) -> RouteProfile:
    """Label the active route set without exposing operator route-pack paths."""
    return "operator-route-pack" if routes_files else "built-in"


def collect_provenance(*, route_profile: RouteProfile, root: Path | None = None) -> dict[str, Any]:
    """Collect non-sensitive runtime provenance (version, Git HEAD, dirty status, route profile)."""
    repo_root = root if root is not None else ROOT
    sha = _git_output(repo_root, "rev-parse", "--short=12", "HEAD")
    porcelain = _git_output(repo_root, "status", "--porcelain")
    return {
        "agent_dlp_version": _project_version(repo_root),
        "git_commit": sha.strip() if sha and sha.strip() else None,
        "git_dirty": bool(porcelain.strip()) if porcelain is not None else None,
        "route_profile": route_profile,
    }


def _stats_section(stats: Mapping[str, Any] | None, key: str) -> Any:
    """Read an optional section from a combined stats snapshot mapping."""
    return stats.get(key) if isinstance(stats, Mapping) else None


def build_session_report(
    *,
    agent: str,
    mode: str,
    scope_id: str | None,
    exit_code: int,
    started_at: datetime,
    ended_at: datetime,
    before_stats: Mapping[str, Any] | None,
    after_stats: Mapping[str, Any] | None,
    provenance: Mapping[str, Any],
    home: Path | None = None,
    agent_hook: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON-serializable session evaluation report combining proxy deltas and agent logs.

    Callers supply ``provenance`` (see ``collect_provenance``) so report assembly does not run Git.
    """
    before_dlp = _stats_section(before_stats, "dlp")
    after_dlp = _stats_section(after_stats, "dlp")
    duration_seconds = round(max(0.0, (ended_at - started_at).total_seconds()), 2)
    headroom = diff_headroom(_stats_section(before_stats, "headroom"), _stats_section(after_stats, "headroom"))
    upstream = extract_upstream_usage(before_dlp, after_dlp, scope_id=scope_id)
    attach_mutable_compression(headroom, upstream, scope_id=scope_id)
    pinned_paths, hook_session_id = hook_log_pins(agent_hook)
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "provenance": dict(provenance),
        "session": {
            "agent": agent,
            "mode": mode,
            "scope_id": scope_id,
            "exit_code": exit_code,
            "started_at": started_at.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "ended_at": ended_at.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "duration_seconds": duration_seconds,
        },
        "proxy": {
            "headroom": headroom,
            "dlp": diff_dlp(before_dlp, after_dlp),
            "upstream_usage": upstream,
        },
        "agent_log": collect_agent_log_usage(
            agent,
            started_at=started_at,
            ended_at=ended_at,
            home=home,
            transcript_paths=pinned_paths,
            session_id=hook_session_id,
        ),
        "agent_hook": project_agent_hook(agent_hook),
    }


def _publish_directory_report(temporary: Path, directory: Path, stem: str) -> Path:
    """Move ``temporary`` into ``directory`` under the first free ``stem[_N].json`` name."""
    index = 0
    while True:
        name = f"{stem}_{index}.json" if index else f"{stem}.json"
        index += 1
        destination = directory / name
        reservation = directory / f".{name}.lock"
        try:
            reservation.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            continue
        except PermissionError:
            # Windows NTFS raises PermissionError (STATUS_DELETE_PENDING) when a concurrent unlink is in flight.
            if index >= 64:
                raise
            continue
        try:
            if not destination.exists():
                return replace_atomic(temporary, destination)
        finally:
            reservation.unlink()


def write_session_report(target: Path, report: Mapping[str, Any], *, agent: str, ended_at: datetime) -> Path:
    """Atomically persist a session report to disk and return the written path."""
    directory_target = target.is_dir()
    directory = target if directory_target else target.parent
    directory.mkdir(parents=True, exist_ok=True)
    body = json.dumps(report, indent=2, sort_keys=True) + "\n"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory,
            prefix=".report.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(body)
        if directory_target:
            stamp = ended_at.astimezone(UTC).strftime("%Y%m%d_%H%M%S")
            return _publish_directory_report(temporary, directory, f"{agent}_{stamp}")
        return replace_atomic(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(hook_main())

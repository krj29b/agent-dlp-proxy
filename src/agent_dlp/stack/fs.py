"""Atomic filesystem helpers with Windows PermissionError retry."""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
import time
from typing import Any


def replace_atomic(temporary: Path, target: Path, *, attempts: int = 5, delay_seconds: float = 0.02) -> Path:
    """Replace ``target`` with ``temporary``, retrying brief Windows PermissionErrors."""
    last_attempt = max(1, attempts) - 1
    for attempt in range(max(1, attempts)):
        try:
            return temporary.replace(target)
        except PermissionError:
            if attempt == last_attempt:
                raise
            time.sleep(delay_seconds)
    return target  # pragma: no cover


def write_text_atomic(path: Path, body: str, *, prefix: str | None = None) -> Path:
    """Write UTF-8 text atomically to ``path`` via a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=prefix if prefix is not None else f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(body)
        return replace_atomic(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_json_atomic(path: Path, payload: Mapping[str, Any], *, allow_nan: bool = True) -> Path:
    """Serialize ``payload`` as sorted indented JSON and persist it atomically."""
    body = json.dumps(payload, indent=2, sort_keys=True, allow_nan=allow_nan) + "\n"
    return write_text_atomic(path, body)


def read_text_retry(path: Path, *, retries: int = 4, base_delay: float = 0.02) -> str:
    """Read UTF-8 text from ``path``, retrying brief PermissionErrors during atomic swaps."""
    for attempt in range(retries):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            time.sleep(base_delay * (attempt + 1))
    return path.read_text(encoding="utf-8")

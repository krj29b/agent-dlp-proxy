"""Run an installed service entry point with size-limited Python logs.

Redirects ``stdout`` and ``stderr`` through a thread-safe rolling binary log
stream that retains one backup file (``.log.1``) capped at ``LOG_LIMIT`` bytes.
"""

from collections.abc import Sequence
from importlib.metadata import entry_points
from io import RawIOBase, TextIOWrapper
from pathlib import Path
import sys
from threading import Lock
from typing import Any


LOG_LIMIT = 1024 * 1024


class RollingLog(RawIOBase):
    """Thread-safe write-only binary stream that rotates once output reaches LOG_LIMIT."""

    def __init__(self, path: Path, native_fd: int) -> None:
        """Open ``path`` for logging and remove any stale ``.log.1`` backup."""
        self.name: str = str(path)
        self._native_fd = native_fd
        self._backup = path.with_suffix(".log.1")
        self._backup.unlink(missing_ok=True)
        self._log = path.open("w+b", buffering=0)
        self._lock = Lock()

    def writable(self) -> bool:
        """Return True because this stream supports writing."""
        return True

    def fileno(self) -> int:
        """Return the underlying native file descriptor for non-Python writers."""
        # Native writers such as the Headroom watchdog keep a valid descriptor
        # without bypassing rotation in the Python log stream.
        return self._native_fd

    def write(self, b: Any) -> int:
        """Write buffer bytes in chunks, rotating the log file before exceeding LOG_LIMIT."""
        data = memoryview(b)
        with self._lock:
            for offset in range(0, len(data), LOG_LIMIT):
                chunk = data[offset:offset + LOG_LIMIT]
                if self._log.tell() + len(chunk) > LOG_LIMIT:
                    self._rotate()
                self._log.write(chunk)
        return len(data)

    def _rotate(self) -> None:
        """Copy the current log contents to the ``.log.1`` backup and truncate."""
        with self._backup.open("wb") as previous:
            self._log.seek(0)
            previous.write(self._log.read(LOG_LIMIT))
        self._log.seek(0)
        self._log.truncate()

    def close(self) -> None:
        """Close the backing log file and mark the stream closed."""
        self._log.close()
        super().close()


def run_service(path: Path, name: str, arguments: Sequence[str]) -> Any:
    """Execute a ``console_scripts`` entry point with stdout/stderr routed to a RollingLog."""
    service = next(iter(entry_points(group="console_scripts", name=name)))
    sys.argv = [name, *arguments]
    stdout, stderr = sys.stdout, sys.stderr
    buffer = RollingLog(path, stderr.fileno())
    with TextIOWrapper(buffer, encoding="utf-8", errors="backslashreplace", write_through=True) as log:
        sys.stdout = sys.stderr = log
        try:
            return service.load()()
        finally:
            sys.stdout, sys.stderr = stdout, stderr


if __name__ == "__main__":
    raise SystemExit(run_service(Path(sys.argv[1]), sys.argv[2], sys.argv[3:]))

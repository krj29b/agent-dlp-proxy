"""Run an installed service entry point with size-limited Python logs."""

from collections.abc import Sequence
from importlib.metadata import entry_points
from io import RawIOBase, TextIOWrapper
from pathlib import Path
import sys
from threading import Lock
from typing import Any


LOG_LIMIT = 1024 * 1024


class RollingLog(RawIOBase):
    def __init__(self, path: Path, native_fd: int) -> None:
        self.name: str = str(path)
        self._native_fd = native_fd
        self._backup = path.with_suffix(".log.1")
        self._backup.unlink(missing_ok=True)
        self._log = path.open("w+b", buffering=0)
        self._lock = Lock()

    def writable(self) -> bool:
        return True

    def fileno(self) -> int:
        # Native writers such as the Headroom watchdog keep a valid descriptor
        # without bypassing rotation in the Python log stream.
        return self._native_fd

    def write(self, b: Any) -> int:
        data = memoryview(b)
        with self._lock:
            for offset in range(0, len(data), LOG_LIMIT):
                chunk = data[offset:offset + LOG_LIMIT]
                if self._log.tell() + len(chunk) > LOG_LIMIT:
                    self._rotate()
                self._log.write(chunk)
        return len(data)

    def _rotate(self) -> None:
        with self._backup.open("wb") as previous:
            self._log.seek(0)
            previous.write(self._log.read(LOG_LIMIT))
        self._log.seek(0)
        self._log.truncate()

    def close(self) -> None:
        self._log.close()
        super().close()


def run_service(path: Path, name: str, arguments: Sequence[str]) -> Any:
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

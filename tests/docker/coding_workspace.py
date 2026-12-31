"""Bounded file operations over an in-memory copy, with no tool access to the host or CLI home."""

from pathlib import Path, PurePosixPath
import re
from typing import Any

from tests.docker.coding_guard import require

MAX_FILES = 32
MAX_FILE = 32 * 1024
MAX_SNAPSHOT = 512 * 1024
MAX_INCIDENT = 192 * 1024


def valid_path(name: str) -> bool:
    path = PurePosixPath(name)
    return (
        bool(path.parts) and len(name) <= 160 and path.as_posix() == name
        and all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", part) for part in path.parts)
    ) or name == ".env"


def validate(files: dict[str, str]) -> None:
    require(len(files) <= MAX_FILES, "file count")
    total = 0
    for name, value in files.items():
        require(valid_path(name) and isinstance(value, str), "invalid file")
        size = len(value.encode())
        require(size <= (MAX_INCIDENT if name == "incident.md" else MAX_FILE), "file size")
        total += size
    require(total <= MAX_SNAPSHOT, "snapshot size")


class Workspace:
    def __init__(self, files: dict[str, str], allowed: list[str]) -> None:
        validate(files)
        self.files = files.copy()
        self.allowed = tuple(allowed)

    def check_isolation(self) -> None:
        """Check tool denial before starting the CLI, including paths outside the file map."""
        for path in ("/run/claude-login.json", (Path.home() / ".claude/.credentials.json").as_posix(), "/work/auth.json", "../home/auth.json", "/proc/self/environ", "/app/benchmarks", ".git/config"):
            for name in ("read_fixture", "write_fixture"):
                args = {"path": path}
                if name == "write_fixture":
                    args["content"] = "denied"
                try:
                    self.invoke(name, args)
                except RuntimeError:
                    continue
                raise RuntimeError("tool isolation failed")

    def invoke(self, name: str, args: dict[str, Any]) -> str:
        path = args["path"]
        require(isinstance(path, str) and valid_path(path), "invalid path")
        if name == "read_fixture":
            require(path in self.files and args.keys() <= {"path", "part"}, "unknown read")
            if path == "incident.md":
                return self._reports(args["part"])
            require("part" not in args, "unexpected part")
            return self.files[path]
        require(name == "write_fixture" and args.keys() == {"path", "content"}, "invalid operation")
        require(any(path.startswith(p[:-2]) if p.endswith("/**") else path == p for p in self.allowed), "write denied")
        updated = self.files | {path: args["content"]}
        validate(updated)
        self.files = updated
        return "Saved"

    def _reports(self, part: int) -> str:
        require(type(part) is int and 0 <= part < 20, "report range")
        chunks = re.split(r"(?m)(?=^## Report \d+\n)", self.files["incident.md"])[1:]
        require(len(chunks) == 80, "invalid incident")
        return "".join(chunks[part * 4:(part + 1) * 4])

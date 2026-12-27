"""Grade only a bounded copy in a fresh container with no network or shared volumes."""

import json
from pathlib import Path
import sys

from benchmarks.coding_eval.grading import grade, write
from benchmarks.coding_eval.tasks.credentials import P04
from tests.docker.coding_guard import isolated, require


def main() -> None:
    isolated()
    payload = json.load(sys.stdin)
    root = Path("/work/repo")
    files = payload["files"]
    require(len(files) <= 16, "file count")
    for name, value in files.items():
        path = Path(name)
        require(not path.is_absolute() and ".." not in path.parts and path.as_posix() == name, "path")
        require(isinstance(value, str) and len(value) <= 8192, "file")
    root.mkdir()
    write(root, files)
    checks = grade(root, P04, P04.values(payload["seed"], payload["repeat"]))
    json.dump(checks, sys.stdout)


if __name__ == "__main__":
    main()

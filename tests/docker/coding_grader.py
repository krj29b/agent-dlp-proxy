"""Grade only a bounded copy in a fresh container with no network or shared volumes."""

import json
from pathlib import Path
import sys

from benchmarks.coding_eval.grading import grade, write
from benchmarks.coding_eval.tasks import TASKS
from tests.docker.coding_workspace import validate
from tests.docker.coding_guard import isolated, require


def main() -> None:
    isolated()
    payload = json.load(sys.stdin)
    root = Path("/work/repo")
    files = payload["files"]
    task = TASKS[payload["task"]]
    validate(files)
    require(not Path("/work/auth.json").exists(), "unexpected login")
    root.mkdir()
    write(root, files)
    checks = grade(root, task, task.values(payload["seed"], payload["repeat"]))
    json.dump(checks, sys.stdout)


if __name__ == "__main__":
    main()

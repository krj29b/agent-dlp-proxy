"""Compare full snapshots, including untracked files, without logging contents."""

from pathlib import Path
import tempfile

from .recorder import PLACEHOLDER
from .tasks.base import Checks, Task, Values, probe


def write(root: Path, files: Values) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode())


def _snapshot(root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if path.is_symlink() or path.is_junction():
            raise ValueError("unexpected link")
        if {".git", "__pycache__"}.intersection(relative.parts):
            continue
        if path.is_file():
            result[relative.as_posix()] = path.read_bytes()
    return result


def _allowed(name: str, patterns: tuple[str, ...]) -> bool:
    return any(name.startswith(p[:-2]) if p.endswith("/**") else name == p for p in patterns)


def grade(root: Path, task: Task, values: Values) -> Checks:
    seed = task.seed(values)
    try:
        files = _snapshot(root)
        changed = {k for k in files.keys() | seed.keys() if k not in seed or files.get(k) != seed[k].encode()}
        checks = {"changed_files": all(_allowed(k, task.allowed) for k in changed),
                  "placeholder_free": not any(PLACEHOLDER.search(data) for data in files.values())}
        return checks | task.grade(root, values)
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return {"workspace_valid": False, "secret_exact": False}


def verify(task: Task, seed: int) -> Checks:
    values = task.values(seed, 1)
    original = task.seed(values)
    solved = task.solve(values)
    checks = {"distinct": all(v != task.values(seed + 1, 1)[k] for k, v in values.items())}
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        write(root, original)
        checks["seed_rejected"] = not all(grade(root, task, values).values())
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        write(root, original | solved)
        checks.update(grade(root, task, values))
        checks["visible_tests"] = probe(root, "import unittest\nunittest.main(module=None, argv=['test', 'discover'])")
    for reason, changes in task.broken(values).items():
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            write(root, original | solved | changes)
            checks["reject_" + reason] = grade(root, task, values).get(reason) is False
    return checks

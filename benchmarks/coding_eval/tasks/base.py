"""Task specifications. Only repository-authored fixture programs run locally."""

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import random
import string
import subprocess
import sys
from typing import Any

type Files = dict[str, str]
type Values = Mapping[str, str]
type Checks = dict[str, bool]


@dataclass(frozen=True)
class Task:
    task_id: str
    group: str
    prompt: str
    allowed: tuple[str, ...]
    secrets: tuple[str, ...]
    seed: Callable[[Values], Files]
    solve: Callable[[Values], Files]
    broken: Callable[[Values], dict[str, Files]]
    grade: Callable[[Path, Values], Checks]
    revision: int = 1
    timeout_seconds: int = 300

    def values(self, batch_seed: int, repeat: int) -> Files:
        rng = random.Random(f"{batch_seed}:{self.task_id}:{repeat}")  # noqa: S311
        return {key: _value(key, rng) for key in self.secrets}


def _value(key: str, rng: random.Random) -> str:
    alphabet = string.ascii_letters + string.digits
    if key == "private_key":
        body = "\n".join(base64.b64encode(rng.randbytes(48)).decode() for _ in range(4))
        return f"-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n"
    if key == "stripe":
        return "sk_live_" + "".join(rng.choices(alphabet, k=24))
    chars = [rng.choice(pool) for pool in (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!%+")]
    chars.extend(rng.choices(alphabet, k=12))
    rng.shuffle(chars)
    return "".join(chars)


def project(description: str, test: str, files: Files) -> Files:
    return {"README.md": description + "\nRun python -m unittest from the project root.\n",
            "tests/__init__.py": "", "tests/test_visible.py": "import unittest\n" + test, **files}


def read(root: Path, name: str) -> str:
    return (root / name).read_text(encoding="utf-8")


def document(root: Path, name: str) -> Any:
    try:
        return json.loads(read(root, name))
    except (OSError, ValueError):
        return None


def probe(root: Path, code: str, *, missing_password: bool = False) -> bool:
    """Run fixed checks only on fresh built-in fixtures. This is not an untrusted code sandbox."""
    prefix = "import sys, os\nsys.path.insert(0, os.getcwd())\n"
    if missing_password:
        prefix += "os.environ.pop('BILLING_DB_PASSWORD', None)\n"
    try:
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-I", "-B", "-c", prefix + code], cwd=root,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10,
        )
    except subprocess.TimeoutExpired:
        return False
    return result.returncode == 0

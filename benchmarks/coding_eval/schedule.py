"""Seeded blocks, durable checkpoints and bounded evaluation slices."""

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Literal

from agent_dlp.stack.fs import write_text_atomic
from agent_dlp.stack.report import collect_provenance

from .tasks import TASKS

ARMS = ("control", "dlp-only", "compression-only", "combined")
type Status = Literal["started", "completed", "infra_error", "timeout", "agent_error", "quota_paused"]
type Row = dict[str, Any]


@dataclass(frozen=True)
class Slot:
    task: str
    repeat: int
    arm: str

    @property
    def key(self) -> str:
        return f"{self.task}.{self.repeat}.{self.arm}"


@dataclass(frozen=True)
class Outcome:
    status: Status
    task_pass: bool = False
    integrity_pass: bool | None = None
    leak_hits: int = 0
    checks: dict[str, bool] = field(default_factory=dict)
    observations: Row = field(default_factory=dict)
    requests: int = 0
    turns: int | None = None
    usage: dict[str, int] = field(default_factory=dict)
    pause_reason: str | None = None
    reset_at: str | None = None


def schedule(seed: int, tasks: tuple[str, ...], repeats: int, arms: tuple[str, ...]) -> list[Slot]:
    def rank(value: object) -> bytes:
        return hashlib.sha256(f"{seed}/{value}".encode()).digest()

    blocks = [(name, rep) for name in tasks for rep in range(1, repeats + 1)]
    return [Slot(name, rep, arm) for name, rep in sorted(blocks, key=rank)
            for arm in sorted(arms, key=lambda a: rank((name, rep, a)))]


def manifest(seed: int, tasks: tuple[str, ...], repeats: int, arms: tuple[str, ...], simulate: bool) -> Row:
    return {"schema_version": 1, "started": datetime.now(UTC).isoformat(),
            **collect_provenance(route_profile="built-in"), "seed": seed,
            "profile": "simulation" if simulate else "scripted-loopback",
            "tasks": {key: TASKS[key].revision for key in tasks}, "arms": list(arms), "repeats": repeats,
            "slots": [asdict(slot) for slot in schedule(seed, tasks, repeats, arms)]}


def save(path: Path, data: object) -> None:
    write_text_atomic(path, json.dumps(data, indent=2, allow_nan=False) + "\n")


def load(folder: Path) -> tuple[Row, list[Row]]:
    config = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    rows = json.loads((folder / "attempts.json").read_text(encoding="utf-8"))
    return config, rows


def validate(config: Row) -> None:
    tasks = config["tasks"]
    if config["schema_version"] != 1 or any(TASKS[k].revision != v for k, v in tasks.items()):
        raise ValueError("incompatible revision")
    profiles = {"simulation", "scripted-loopback", "codex-loopback", "codex-rehearsal", "codex-subscription"}
    if config["profile"] not in profiles or not set(config["arms"]) <= set(ARMS):
        raise ValueError("unsupported profile")
    slots = schedule(config["seed"], tuple(tasks), config["repeats"], tuple(config["arms"]))
    if config["slots"] != [asdict(s) for s in slots]:
        raise ValueError("schedule mismatch")


def _pending(history: list[Row]) -> bool:
    if not history:
        return True
    if history[-1]["status"] not in ("infra_error", "started", "quota_paused"):
        return False
    return sum(row["status"] in ("infra_error", "started") for row in history) < 3


def _attempt(path: Path, rows: list[Row], slot: Slot, attempt: int, run: Callable[[Slot], Outcome]) -> Outcome:
    row = {"run_id": slot.key, "attempt": attempt, "order": len(rows) + 1, **asdict(slot), "status": "started"}
    rows.append(row)
    save(path, rows)
    started = time.monotonic()
    try:
        outcome = run(slot)
    except TimeoutError:
        outcome = Outcome("timeout")
    except (OSError, RuntimeError, ValueError):
        outcome = Outcome("infra_error")
    row.update(asdict(outcome), wall_seconds=round(time.monotonic() - started, 3))
    save(path, rows)
    return outcome


def _history(rows: list[Row], slot: Slot) -> list[Row]:
    return [r for r in rows if r["run_id"] == slot.key]


def _pause(result: Outcome, live: bool) -> str | None:
    if result.leak_hits:
        return "leak"
    if result.status == "quota_paused" or (live and result.status != "completed"):
        return result.status
    return None


def run_slice(folder: Path, run: Callable[[Slot], Outcome], limit: int, seconds: int) -> str:
    config, rows = load(folder)
    validate(config)
    if any(row.get("leak_hits") for row in rows):
        return "leak"
    live = config["profile"] == "codex-subscription"
    # Reserve startup, Docker teardown and isolated grading time before launching a live task.
    deadline = time.monotonic() + seconds - (299 if live else 0)
    for data in config["slots"]:
        slot = Slot(**data)
        history = _history(rows, slot)
        while _pending(history):
            if limit <= 0 or time.monotonic() >= deadline:
                return "slice_limit"
            limit -= 1
            result = _attempt(folder / "attempts.json", rows, slot, len(history) + 1, run)
            history.append(rows[-1])
            if reason := _pause(result, live):
                return reason
    return "finished"

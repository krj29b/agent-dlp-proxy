"""Seeded blocks, durable checkpoints and bounded evaluation slices."""

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import subprocess
import time
from typing import Any, Literal

from agent_dlp.stack.fs import write_text_atomic
from agent_dlp.stack.report import collect_provenance

from .tasks import TASKS

ARMS = ("control", "dlp-only", "compression-only", "combined")
TERMINAL = {"completed", "timeout", "agent_error", "infra_error", "quota_paused"}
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
    profiles = {"simulation", "scripted-loopback", "claude-loopback", "codex-loopback", "codex-rehearsal", "codex-subscription"}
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
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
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


def _remaining(config: Row, rows: list[Row]) -> list[Slot]:
    validate(config)
    slots = [Slot(**item) for item in config["slots"]]
    if len({s.key for s in slots}) != len(slots) or len(rows) > len(slots):
        raise ValueError("invalid batch schedule")
    for index, row in enumerate(rows):
        if row["run_id"] != slots[index].key or row["status"] not in TERMINAL:
            raise ValueError("batch requires an uninterrupted terminal prefix")
    return slots[len(rows):]


def _progress(rows: list[Row], start: int, total: int) -> None:
    block = rows[max(start, len(rows) - 4):]
    print(json.dumps({"attempts": len(rows) - start, "checkpoint": len(rows), "planned": total,
                      "recent": [{"slot": r["run_id"], "status": r["status"], "passed": r["task_pass"],
                                  "leaks": r["leak_hits"]} for r in block]}), flush=True)


def _serial(folder: Path, slots: list[Slot], rows: list[Row], run: Callable[[Slot], Outcome],
            limit: int, deadline: float) -> str:
    start = len(rows)
    total = start + len(slots)
    for index, slot in enumerate(slots):
        if index >= limit or time.monotonic() >= deadline:
            return "batch_limit"
        result = _attempt(folder / "attempts.json", rows, slot, 1, run)
        reason = _pause(result, live=True)
        if (index + 1) % 4 == 0 or reason or len(rows) == total:
            _progress(rows, start, total)
        if reason:
            return reason
    return "finished"


def _prior_batch_elapsed(folder: Path) -> float:
    elapsed = 0.0
    for path in folder.glob("batch-*.json"):
        record = json.loads(path.read_text(encoding="utf-8"))
        if "elapsed" in record:
            elapsed += max(0.0, float(record["elapsed"]))
        elif record.get("status") == "started":
            started = datetime.fromisoformat(record["started"])
            elapsed += max(0.0, (datetime.now(UTC) - started).total_seconds())
    return elapsed


def run_batch(folder: Path, config: Row, rows: list[Row], run: Callable[[Slot], Outcome],
              limit: int, seconds: int) -> str:
    """Spend one approval once. Never infer permission from a previous receipt."""
    if any(row.get("leak_hits") for row in rows):
        return "leak"
    slots = _remaining(config, rows)
    lock = folder / ".batch-active"
    lock.mkdir()
    try:
        if load(folder) != (config, rows):
            raise ValueError("batch changed during confirmation")
        prior_elapsed = _prior_batch_elapsed(folder)
        remaining_seconds = max(0, seconds - int(prior_elapsed + 0.999))
        started = time.monotonic()
        receipt = folder / f"batch-{time.time_ns()}.json"
        record: Row = {"batch": folder.name, "profile": config["profile"], "started": datetime.now(UTC).isoformat(),
                       "prior": len(rows), "max_attempts": limit, "seconds": seconds,
                       "prior_elapsed_seconds": round(prior_elapsed, 3), "remaining_seconds": remaining_seconds,
                       "status": "started",
                       "images": config.get("images", {}), "parent_batch": config.get("parent_batch"),
                       "interaction_seconds": config.get("interaction_seconds")}
        save(receipt, record)
        # Include the isolated gateway, client, grader and network teardown in one budget.
        status = _serial(folder, slots, rows, run, limit, started + remaining_seconds - 540)
        record.update(status=status, attempts=len(rows) - record["prior"], elapsed=time.monotonic() - started)
        save(receipt, record)
        return status
    finally:
        lock.rmdir()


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

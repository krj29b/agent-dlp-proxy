"""Coding evaluation with separate offline, rehearsal and subscription profiles."""

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import uuid

from .grading import verify
from . import codex, qualification
from .report import report
from .schedule import ARMS, Outcome, Row, Slot, load, manifest, run_slice, save
from .tasks import TASKS
from .tasks.credentials import P04

ROOT = Path(__file__).resolve().parents[2] / ".build" / "coding-eval"


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("list")
    check = actions.add_parser("check")
    check.add_argument("--task", choices=TASKS)
    check.add_argument("--seed", type=int, default=1)
    run = actions.add_parser("run", allow_abbrev=False)
    mode = run.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline", action="store_true", help="scripted tasks on loopback")
    mode.add_argument("--simulate", action="store_true", help="exercise scheduling with synthetic results only")
    mode.add_argument("--rehearse", action="store_true", help="exercise the guarded gateway without egress or login")
    mode.add_argument("--live", action="store_true", help="interactive subscription slice")
    run.add_argument("--model")
    run.add_argument("--auth", choices=("subscription",))
    run.add_argument("--max-turns", type=_positive, help="maximum model POSTs per task")
    run.add_argument("--max-tool-calls", type=_positive, help="fixture calls per gateway task (1-32, default 32)")
    run.add_argument("--client", choices=("scripted", "codex"), default="scripted")
    run.add_argument("--task", choices=(*TASKS, "all"))
    run.add_argument("--arm", choices=ARMS)
    run.add_argument("--seed", type=int)
    run.add_argument("--repeats", type=_positive)
    run.add_argument("--max-attempts", type=_positive)
    run.add_argument("--max-minutes", type=_positive)
    run.add_argument("--resume", type=Path)
    actions.add_parser("report").add_argument("folder", type=Path)
    return parser


def _scripted(slot: Slot, seed: int) -> Outcome:
    from .scripted import exercise

    if slot.task != P04.task_id:
        raise ValueError("only P04 has a scripted provider")
    checks, evidence, count = exercise(slot.arm, seed, slot.repeat)
    integrity = all(ok for name, ok in checks.items() if name.startswith(("secret_exact", "placeholder")))
    valid = evidence.healthy and "exchange" not in checks
    return Outcome("completed" if valid else "infra_error", valid and all(checks.values()),
                   integrity if valid else None, evidence.leak_hits, checks, asdict(evidence), count, count)


def _tasks(args: argparse.Namespace) -> tuple[str, ...]:
    tasks = tuple(TASKS) if args.task == "all" or (args.simulate and not args.task) else (args.task or P04.task_id,)
    if args.offline and args.client != "codex" and tasks != (P04.task_id,):
        raise ValueError("only P04 has a scripted provider")
    return tasks


def _new(args: argparse.Namespace) -> tuple[Path, Row]:
    tasks = _tasks(args)
    arms = (args.arm,) if args.arm else ARMS
    seed = args.seed if args.seed is not None else 1
    config = manifest(seed, tasks, args.repeats or (2 if args.simulate else 1), arms, args.simulate)
    config.update(_profile(args))
    folder = ROOT / uuid.uuid4().hex
    folder.mkdir(parents=True)
    save(folder / "manifest.json", config)
    save(folder / "attempts.json", [])
    return folder, config


def _resume(args: argparse.Namespace) -> tuple[Path, Row]:
    folder = args.resume.resolve()
    if folder.parent != ROOT.resolve() or any(v is not None for v in (args.task, args.seed, args.arm, args.repeats)):
        raise ValueError("resume requires the original batch directory and no schedule overrides")
    config, _ = load(folder)
    expected = _profile(args)
    if not expected:
        expected = {"profile": "simulation" if args.simulate else "scripted-loopback"}
    if any(config.get(k) != value for k, value in expected.items()):
        raise ValueError("profile, limit or image mismatch")
    return folder, config


def _profile(args: argparse.Namespace) -> Row:
    if args.live or args.rehearse:
        return qualification.profile(args.live, args.max_turns or 32, args.max_tool_calls or 32)
    return codex.profile() if args.client == "codex" else {}


def _validate_gateway(args: argparse.Namespace) -> None:
    gateway = args.live or args.rehearse
    if gateway and args.client != "codex":
        raise ValueError("gateway requires --client codex")
    if args.max_tool_calls and (not gateway or args.max_tool_calls > 32):
        raise ValueError("expected 1 to 32 fixture calls in live or rehearsal mode")


def _validate(args: argparse.Namespace) -> None:
    if args.simulate and args.client != "scripted":
        raise ValueError("simulation has no client")
    _validate_gateway(args)
    if args.live:
        qualification.validate_options(args)
    elif any((args.auth, args.model, args.max_turns and not args.rehearse)):
        raise ValueError("unexpected subscription options")


def _run(args: argparse.Namespace) -> int:
    _validate(args)
    folder, config = _resume(args) if args.resume else _new(args)
    print(folder, flush=True)

    if args.live:
        qualification.confirm(config, load(folder)[1], args.max_attempts, args.max_minutes)

    def perform(slot: Slot) -> Outcome:
        if args.rehearse or args.live:
            return qualification.evaluate(slot, config)
        if args.simulate:
            return Outcome("completed", True)
        if args.client == "codex":
            return codex.evaluate(slot, config["seed"], config["images"])
        return _scripted(slot, config["seed"])

    status = run_slice(folder, perform, args.max_attempts or 64, (args.max_minutes or 30) * 60)
    summary = report(*load(folder))
    print(json.dumps({"stop": status, **summary}, indent=2))
    if status != "finished":
        return 2
    return int(bool(summary["missing"]) or any(a["passed"] != a["terminal"] for a in summary["arms"].values()))


def _check(args: argparse.Namespace) -> int:
    results = {k: verify(t, args.seed) for k, t in TASKS.items() if args.task in (None, k)}
    for key, checks in results.items():
        failed = [k for k, ok in checks.items() if not ok]
        print(key, "FAIL " + ", ".join(failed) if failed else "PASS")
    return int(not all(all(c.values()) for c in results.values()))


def main() -> int:
    parser = _parser()
    args = parser.parse_args()
    if args.action == "list":
        for task in TASKS.values():
            print(task.task_id, task.group, task.revision)
        return 0
    if args.action == "check":
        return _check(args)
    try:
        if args.action == "report":
            print(json.dumps(report(*load(args.folder)), indent=2))
            return 0
        return _run(args)
    except (ValueError, KeyError, OSError, TypeError, EOFError):
        parser.error("invalid or inaccessible batch or options")
    except RuntimeError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())

"""Coding evaluation with separate offline, rehearsal and subscription profiles."""

import argparse
from dataclasses import asdict
from datetime import UTC, datetime
import json
from pathlib import Path
import uuid

from .grading import verify
from . import codex, qualification
from .report import report
from .schedule import ARMS, Outcome, Row, Slot, _remaining, load, manifest, run_batch, run_slice, save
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
    p04 = actions.add_parser("claude-p04", allow_abbrev=False, help="one P04 subscription task or private rehearsal")
    p04.add_argument("--arm", choices=ARMS, default="dlp-only")
    p04.add_argument("--live", action="store_true")
    p04.add_argument("--confirm-included-only", action="store_true")
    p04.add_argument("--confirm-clear-synthetic", action="store_true",
                     help="approve sending unmasked synthetic P04 credentials in a live clear arm")
    p04.add_argument("--max-turns", type=int, required=True, choices=range(1, 10))
    smoke = actions.add_parser("claude-preflight", allow_abbrev=False, help="one no-tools Sonnet 5.6 request")
    smoke_mode = smoke.add_mutually_exclusive_group()
    smoke_mode.add_argument("--private-rehearsal", action="store_true")
    smoke_mode.add_argument("--live", action="store_true")
    smoke.add_argument("--confirm-included-only", action="store_true",
                       help="approve one subscription request with capacity remaining and overages disabled")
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
    run.add_argument("--client", choices=("scripted", "codex", "claude"), default="scripted")
    run.add_argument("--task", choices=(*TASKS, "all"))
    run.add_argument("--arm", choices=ARMS)
    run.add_argument("--seed", type=int)
    run.add_argument("--repeats", type=_positive)
    run.add_argument("--max-attempts", type=_positive)
    run.add_argument("--max-minutes", type=_positive)
    run.add_argument("--resume", type=Path)
    run.add_argument("--continue-from", type=Path, help="copy the terminal prefix into a new image-versioned batch")
    run.add_argument("--batch-approval", action="store_true", help="one bounded serial pass over untouched slots")
    run.add_argument("--timed-images", action="store_true", help="select separate timed client and gateway tags")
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
    if args.offline and args.client == "scripted" and tasks != (P04.task_id,):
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
        return qualification.profile(args.live, args.max_turns or 32, args.max_tool_calls or 32, timed=args.timed_images)
    if args.client == "claude":
        return codex.claude_profile()
    return codex.profile() if args.client == "codex" else {}


def _validate_batch(args: argparse.Namespace) -> None:
    _validate_batch_scope(args)
    if (args.max_minutes or 0) <= 9:
        raise ValueError("batch approval requires a gateway batch, attempt cap and at least ten minutes")
    _validate_batch_continuation(args)


def _validate_batch_scope(args: argparse.Namespace) -> None:
    if not (args.live or args.rehearse):
        raise ValueError("batch approval requires a gateway batch, attempt cap and at least ten minutes")
    if not (args.resume or args.continue_from) or not args.max_attempts:
        raise ValueError("batch approval requires a gateway batch, attempt cap and at least ten minutes")


def _validate_batch_continuation(args: argparse.Namespace) -> None:
    if args.continue_from and (args.resume or not args.timed_images):
        raise ValueError("new image continuation requires timed images and cannot also resume")


def _validate_continuation(args: argparse.Namespace, gateway: bool) -> None:
    if args.continue_from and not args.batch_approval:
        raise ValueError("versioned continuation requires one bounded batch invocation")
    if args.timed_images and not gateway:
        raise ValueError("timed images require a Codex gateway")


def _validate_gateway_client(args: argparse.Namespace, gateway: bool) -> None:
    if gateway and args.client != "codex":
        raise ValueError("gateway requires --client codex")
    if args.max_tool_calls and (not gateway or args.max_tool_calls > 32):
        raise ValueError("expected 1 to 32 fixture calls in live or rehearsal mode")


def _validate_gateway(args: argparse.Namespace) -> None:
    gateway = args.live or args.rehearse
    _validate_continuation(args, gateway)
    if args.batch_approval:
        _validate_batch(args)
    _validate_gateway_client(args, gateway)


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
    folder, config = (_continuation(args) if args.continue_from else
                      _resume(args) if args.resume else _new(args))
    print(folder, flush=True)
    if args.batch_approval:
        return _batch(args, folder, config)

    if args.live:
        qualification.confirm(config, load(folder)[1], args.max_attempts, args.max_minutes)

    def perform(slot: Slot) -> Outcome:
        if args.rehearse or args.live:
            return qualification.evaluate(slot, config)
        if args.simulate:
            return Outcome("completed", True)
        if args.client in ("codex", "claude"):
            return codex.evaluate(slot, config["seed"], config["images"], claude=args.client == "claude")
        return _scripted(slot, config["seed"])

    status = run_slice(folder, perform, args.max_attempts or 64, (args.max_minutes or 30) * 60)
    return _finish(folder, status)


def _continuation(args: argparse.Namespace) -> tuple[Path, Row]:
    source = args.continue_from.resolve()
    if source.parent != ROOT.resolve() or any(v is not None for v in (args.task, args.seed, args.arm, args.repeats)):
        raise ValueError("continuation requires a local parent batch and its original schedule")
    parent, rows = load(source)
    if parent["profile"] != qualification.LIVE or any(row.get("leak_hits") for row in rows):
        raise ValueError("unsafe parent batch")
    if parent["images"] != codex.images():
        raise ValueError("parent images are missing or changed")
    pending = _remaining(parent, rows)
    if not pending:
        raise ValueError("parent batch has no untouched slots")
    config = dict(parent)
    config.update(_profile(args), parent_batch=source.name, parent_images=parent["images"],
                  parent_interaction_seconds=parent.get("interaction_seconds", 65), inherited_attempts=len(rows),
                  continuation_started=datetime.now(UTC).isoformat(),
                  git_dirty=True)
    folder = ROOT / uuid.uuid4().hex
    folder.mkdir(parents=True)
    save(folder / "manifest.json", config)
    save(folder / "attempts.json", rows)
    return folder, config


def _batch(args: argparse.Namespace, folder: Path, config: Row) -> int:
    rows = load(folder)[1]
    if args.live:
        qualification.confirm(config, rows, args.max_attempts, args.max_minutes, batch=folder.name)
    status = run_batch(folder, config, rows, lambda slot: qualification.evaluate(slot, config),
                       args.max_attempts, args.max_minutes * 60)
    return _finish(folder, status)


def _finish(folder: Path, status: str) -> int:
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
        if args.action == "claude-p04":
            from .claude_task import run

            return run(ROOT, args)
        if args.action == "claude-preflight":
            if args.live != args.confirm_included_only:
                raise ValueError("live requires fresh included-only approval")
            print(json.dumps(codex.claude_preflight(private=args.private_rehearsal, live=args.live), indent=2))
            return 0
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

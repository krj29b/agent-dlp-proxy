"""Long-running stability, concurrency, bounded-state, and fault-recovery suite (P2-07)."""

import argparse
import asyncio
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import tempfile
import time
import tracemalloc
from typing import Any, Literal, cast

from mitmproxy.http import Headers, HTTPFlow, Request, Response

from agent_dlp.dlp.engine import MAX_CACHE, MAX_SESSION_MAPPINGS, Scanner
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import MAX_BODY, SSE, dump, restore_json
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.telemetry import MAX_RECENT_EVENTS
from agent_dlp.stack import manager as stack
from agent_dlp.stack import runner as service_runner
from agent_dlp.stack.state import Phase, StackState, read_state, write_state


SCHEMA_VERSION = 1
type StabilityProfile = Literal["smoke", "soak"]


@dataclass(frozen=True)
class StabilityConfig:
    profile: StabilityProfile = "smoke"
    seed: int = 20261129
    workers: int = 4
    rounds: int = 40
    sse_streams: int = 24
    lifecycle_cycles: int = 12
    output_dir: Path | None = None


def _git_head_sha() -> str:
    root = Path(__file__).resolve().parent.parent
    try:
        ref = (root / ".git" / "HEAD").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    if not ref.startswith("ref: "):
        return ref[:40] or "unknown"
    try:
        return (root / ".git" / ref.removeprefix("ref: ").strip()).read_text(encoding="utf-8").strip()[:40] or "unknown"
    except OSError:
        return "unknown"


def _synthetic_session_payload(seed: int, session_id: int) -> tuple[dict[str, Any], str, str]:
    digest = hashlib.sha256(f"{seed}:stab:{session_id}".encode()).hexdigest()
    token = "sk-proj-" + digest[:24] + "SYNTHETIC00000000000000"
    email = f"stab.{digest[24:32]}@example-corp.internal"
    payload = {
        "model": "gpt-5-codex",
        "input": [{"role": "user", "content": f"session={session_id} owner={email} key={token}"}],
    }
    return payload, token, email


def _rss_kib() -> float | None:
    try:
        import psutil

        return round(psutil.Process().memory_info().rss / 1024.0, 2)
    except Exception:
        return None


def _run_one_session(scanner: Scanner, seed: int, session_id: int) -> tuple[bool, bool]:
    payload, token, email = _synthetic_session_payload(seed, session_id)
    masked, mapping = scanner.sanitize(payload)
    masked_text = json.dumps(masked)
    sanitized_ok = token not in masked_text and email not in masked_text and len(mapping) >= 2
    restored = restore_json(masked, mapping)
    mapping.clear()
    return sanitized_ok, restored == payload


def _memory_checkpoint(completed: int, scanner: Scanner) -> dict[str, Any]:
    curr_b, peak_b = tracemalloc.get_traced_memory()
    return {
        "completed": completed,
        "cache_entries": len(scanner.sanitize_cache),
        "heap_current_kib": round(curr_b / 1024.0, 2),
        "heap_peak_kib": round(peak_b / 1024.0, 2),
        "rss_kib": _rss_kib(),
    }


def _run_soak_rounds(
    scanner: Scanner, config: StabilityConfig, checkpoints: set[int],
) -> tuple[int, int, list[dict[str, Any]]]:
    trend: list[dict[str, Any]] = []
    contamination = 0
    failures = 0
    completed = 0
    with ThreadPoolExecutor(max_workers=config.workers) as pool:
        for round_idx in range(config.rounds):
            base_id = round_idx * config.workers
            batch = list(pool.map(
                lambda offset, b=base_id: _run_one_session(scanner, config.seed, b + offset),
                range(config.workers),
            ))
            for sanitized_ok, restored_ok in batch:
                completed += 1
                failures += not sanitized_ok
                contamination += not restored_ok
                if completed in checkpoints:
                    trend.append(_memory_checkpoint(completed, scanner))
    return failures, contamination, trend


def run_concurrent_soak(config: StabilityConfig) -> dict[str, Any]:
    """Exercise concurrent independent sessions and verify isolation + bounded cache/memory."""
    scanner = Scanner(Policy())
    total_requests = config.rounds * config.workers
    checkpoints = {max(1, (total_requests * pct) // 100) for pct in (25, 50, 75, 100)}
    started_trace = not tracemalloc.is_tracing()
    if started_trace:
        tracemalloc.start()
    else:
        tracemalloc.reset_peak()
    start = time.perf_counter()
    try:
        failures, contamination, trend = _run_soak_rounds(scanner, config, checkpoints)
    finally:
        if started_trace:
            tracemalloc.stop()
    duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
    cache_bounded = len(scanner.sanitize_cache) <= MAX_CACHE
    vault_bounded = len(scanner.vault) <= MAX_SESSION_MAPPINGS
    passed = failures == 0 and contamination == 0 and cache_bounded and vault_bounded
    return {
        "passed": passed,
        "requests": total_requests,
        "workers": config.workers,
        "duration_ms": duration_ms,
        "failures": failures,
        "cross_session_contamination": contamination,
        "final_cache_entries": len(scanner.sanitize_cache),
        "max_cache_entries": MAX_CACHE,
        "final_vault_entries": len(scanner.vault),
        "max_vault_entries": MAX_SESSION_MAPPINGS,
        "memory_trend": trend,
    }


def _run_one_sse_stream(seed: int, idx: int, *, disconnect_early: bool) -> bool:
    digest = hashlib.sha256(f"{seed}:sse:{idx}".encode()).hexdigest()
    secret = "sk-proj-" + digest[:24] + "SYNTHETIC00000000000000"
    placeholder = f"[REDACTED_SECRET_{idx:08d}00000]"
    mapping = {placeholder: secret}
    events = [
        {"type": "response.output_text.delta", "delta": f"Start {placeholder[:14]}"},
        {"type": "response.output_text.delta", "delta": f"{placeholder[14:]} end"},
    ]
    wire = "".join(f"data: {json.dumps(ev)}\n\n" for ev in events).encode("utf-8")
    if not disconnect_early:
        wire += b"data: [DONE]\n\n"
    else:
        wire = wire[: len(wire) // 2]
    restorer = SSE(mapping)
    out = bytearray()
    for offset in range(0, len(wire), 19):
        out.extend(restorer(wire[offset:offset + 19]))
    out.extend(restorer(b""))
    if disconnect_early:
        return True
    decoded = out.decode("utf-8", errors="replace")
    return secret in decoded and placeholder not in decoded


def run_sse_churn(config: StabilityConfig) -> dict[str, Any]:
    """Verify concurrent SSE stream restoration and mid-stream disconnect cleanup."""
    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=config.workers) as pool:
        results = list(pool.map(
            lambda idx: _run_one_sse_stream(config.seed, idx, disconnect_early=(idx % 4 == 3)),
            range(config.sse_streams),
        ))
    failures = sum(not ok for ok in results)
    return {
        "passed": failures == 0,
        "streams": config.sse_streams,
        "early_disconnects": sum(idx % 4 == 3 for idx in range(config.sse_streams)),
        "failures": failures,
        "duration_ms": round((time.perf_counter() - start) * 1000.0, 2),
    }


def _make_flow(body: bytes, *, content_type: str = "application/json", method: str = "POST") -> HTTPFlow:
    req = Request.make(
        method,
        "https://api.openai.com/v1/responses",
        body,
        Headers(host="api.openai.com", content_type=content_type),
    )
    flow = HTTPFlow(cast(Any, None), cast(Any, None))
    flow.request = req
    return flow


def _check_fail_closed_4xx(addon: DLP, raw_body: bytes) -> bool:
    cases = (
        (_make_flow(raw_body, content_type="text/plain"), 415),
        (_make_flow(b"{broken-json"), 422),
        (_make_flow(b"x" * (MAX_BODY + 1)), 413),
    )
    for flow, expected in cases:
        asyncio.run(addon.request(flow))
        if flow.response is None or flow.response.status_code != expected:
            return False
    return True


def _exercise_addon_faults_in_dir(root: Path, seed: int) -> dict[str, Any]:
    addon = DLP(root / "dlp-stats.json")
    addon.scanner = Scanner(Policy())
    payload, token, _ = _synthetic_session_payload(seed, 0)
    raw_body = dump(payload)

    ok_flow = _make_flow(raw_body)
    asyncio.run(addon.request(ok_flow))
    flow_map = addon.mappings.get(ok_flow.id, {})
    placeholder = next(iter(flow_map), "")
    expected_val = flow_map.get(placeholder, "")
    ok_flow.response = Response.make(200, dump({"text": placeholder}), Headers(content_type="application/json"))
    asyncio.run(addon.response(ok_flow))
    normal_clean = (
        bool(expected_val)
        and ok_flow.id not in addon.mappings
        and expected_val.encode() in (ok_flow.response.content or b"")
    )

    err_flow = _make_flow(raw_body)
    asyncio.run(addon.request(err_flow))
    had_map = err_flow.id in addon.mappings
    addon.error(err_flow)
    error_clean = had_map and err_flow.id not in addon.mappings

    fail_closed_ok = _check_fail_closed_4xx(addon, raw_body)

    unwritable = DLP(root / "stats_dir_as_file")
    (root / "stats_dir_as_file").mkdir(exist_ok=True)
    unwritable.scanner = addon.scanner
    stats_flow = _make_flow(raw_body)
    asyncio.run(unwritable.request(stats_flow))
    stats_protected = (
        stats_flow.response is None
        and token.encode() not in (stats_flow.request.content or b"")
        and stats_flow.id in unwritable.mappings
    )
    unwritable.error(stats_flow)
    stats_fault_ok = stats_protected and len(unwritable.mappings) == 0

    leaked_mappings = len(addon.mappings) + len(unwritable.mappings)
    recent_bounded = len(addon.stats.data.get("recent", [])) <= MAX_RECENT_EVENTS
    passed = all((normal_clean, error_clean, fail_closed_ok, stats_fault_ok, leaked_mappings == 0, recent_bounded))
    return {
        "passed": passed,
        "normal_completion_cleanup": normal_clean,
        "error_hook_cleanup": error_clean,
        "fail_closed_413_415_422": fail_closed_ok,
        "unwritable_stats_preserves_protection": stats_fault_ok,
        "leaked_mappings": leaked_mappings,
    }


def run_addon_faults(config: StabilityConfig) -> dict[str, Any]:
    """Exercise DLP addon lifecycle, fault injection, and telemetry failure isolation."""
    with tempfile.TemporaryDirectory() as folder:
        return _exercise_addon_faults_in_dir(Path(folder), config.seed)


def run_log_churn() -> dict[str, Any]:
    """Verify RollingLog bounds disk usage to two segments with no temp-file leaks."""
    limit = 4096
    orig_limit = service_runner.LOG_LIMIT
    service_runner.LOG_LIMIT = limit
    try:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            log_path = root / "service.log"
            with Path(os.devnull).open("wb") as sink, service_runner.RollingLog(log_path, sink.fileno()) as rolling:
                for _ in range(16):
                    rolling.write(b"a" * 1024)
                rolling.write(b"end")
            files = sorted(p.name for p in root.iterdir())
            total_bytes = sum(p.stat().st_size for p in root.iterdir())
            passed = files == ["service.log", "service.log.1"] and total_bytes <= 2 * limit
            return {
                "passed": passed,
                "segment_limit_bytes": limit,
                "files": files,
                "total_bytes": total_bytes,
            }
    finally:
        service_runner.LOG_LIMIT = orig_limit


def run_lifecycle_cycles(config: StabilityConfig) -> dict[str, Any]:
    """Verify repeated state transitions and concurrent stack_lock contention."""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        state_path = root / "processes.json"
        cycles_ok = True
        for cycle in range(config.lifecycle_cycles):
            cfg_hash = hashlib.sha256(f"cycle-{cycle}".encode()).hexdigest()
            for phase in (Phase.STARTING, Phase.READY, Phase.STOPPING, Phase.STOPPED):
                write_state(state_path, StackState(config=cfg_hash, phase=phase))
                loaded = read_state(state_path)
                if loaded.phase != phase or loaded.config != cfg_hash:
                    cycles_ok = False
        orig_state = stack.STATE
        stack.STATE = state_path
        contention_rejected = False
        try:
            with stack.stack_lock():
                try:
                    with stack.stack_lock():
                        contention_rejected = False
                except RuntimeError:
                    contention_rejected = True
        finally:
            stack.STATE = orig_state
        temp_leftovers = [p.name for p in root.glob("*.tmp")]
        passed = cycles_ok and contention_rejected and not temp_leftovers
        return {
            "passed": passed,
            "cycles": config.lifecycle_cycles,
            "state_transitions_ok": cycles_ok,
            "lock_contention_rejected": contention_rejected,
            "temp_leftovers": len(temp_leftovers),
        }


def run_stability(config: StabilityConfig) -> dict[str, Any]:
    """Run all P2-07 stability, concurrency, bounded-state, and fault-recovery suites."""
    start = time.perf_counter()
    soak = run_concurrent_soak(config)
    sse = run_sse_churn(config)
    faults = run_addon_faults(config)
    logs = run_log_churn()
    lifecycle = run_lifecycle_cycles(config)
    all_passed = all(section["passed"] for section in (soak, sse, faults, logs, lifecycle))
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_sha": _git_head_sha(),
        "passed": all_passed,
        "duration_ms": round((time.perf_counter() - start) * 1000.0, 2),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "rss_kib": _rss_kib(),
        },
        "config": {
            "profile": config.profile,
            "seed": config.seed,
            "workers": config.workers,
            "rounds": config.rounds,
            "sse_streams": config.sse_streams,
            "lifecycle_cycles": config.lifecycle_cycles,
        },
        "suites": {
            "concurrent_soak": soak,
            "sse_churn": sse,
            "addon_faults": faults,
            "log_churn": logs,
            "lifecycle_cycles": lifecycle,
        },
    }


def render_stability_markdown(report: Mapping[str, Any]) -> str:
    """Render a sanitized Markdown summary of a P2-07 stability run."""
    suites = report["suites"]
    soak = suites["concurrent_soak"]
    sse = suites["sse_churn"]
    faults = suites["addon_faults"]
    logs = suites["log_churn"]
    life = suites["lifecycle_cycles"]
    lines = [
        "# Stability, Concurrency, and Recovery Report (`P2-07`)",
        "",
        f"- **Overall:** `{'PASS' if report['passed'] else 'FAIL'}` ({report['duration_ms']} ms)",
        f"- **Git SHA:** `{report['git_sha']}`",
        f"- **Profile / Python:** `{report['config']['profile']}` on Python `{report['environment']['python']}`",
        "",
        "| Suite | Result | Key Metrics |",
        "| --- | --- | --- |",
        f"| `concurrent_soak` | `{'pass' if soak['passed'] else 'fail'}` | "
        f"{soak['requests']} reqs, {soak['workers']} workers, contamination={soak['cross_session_contamination']}, "
        f"cache={soak['final_cache_entries']}/{soak['max_cache_entries']}, "
        f"vault={soak['final_vault_entries']}/{soak['max_vault_entries']} |",
        f"| `sse_churn` | `{'pass' if sse['passed'] else 'fail'}` | "
        f"{sse['streams']} streams ({sse['early_disconnects']} early disconnects), failures={sse['failures']} |",
        f"| `addon_faults` | `{'pass' if faults['passed'] else 'fail'}` | "
        f"leaked_mappings={faults['leaked_mappings']}, stats_fault_ok={faults['unwritable_stats_preserves_protection']} |",
        f"| `log_churn` | `{'pass' if logs['passed'] else 'fail'}` | "
        f"files={len(logs['files'])}, total_bytes={logs['total_bytes']}/{2 * logs['segment_limit_bytes']} |",
        f"| `lifecycle_cycles` | `{'pass' if life['passed'] else 'fail'}` | "
        f"cycles={life['cycles']}, lock_rejected={life['lock_contention_rejected']}, tmp={life['temp_leftovers']} |",
    ]
    return "\n".join(lines) + "\n"


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run P2-07 stability, concurrency, and recovery checks.")
    parser.add_argument("--profile", choices=("smoke", "soak"), default="smoke")
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--rounds", type=int, default=None)
    parser.add_argument("--output-dir", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    default_rounds = 200 if args.profile == "soak" else 40
    config = StabilityConfig(
        profile=args.profile,
        seed=args.seed,
        workers=max(1, args.workers),
        rounds=max(1, args.rounds if args.rounds is not None else default_rounds),
        sse_streams=80 if args.profile == "soak" else 24,
        lifecycle_cycles=30 if args.profile == "soak" else 12,
        output_dir=args.output_dir,
    )
    report = run_stability(config)
    summary = render_stability_markdown(report)
    if config.output_dir is not None:
        config.output_dir.mkdir(parents=True, exist_ok=True)
        (config.output_dir / "stability-results.json").write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
        )
        (config.output_dir / "stability-summary.md").write_text(summary, encoding="utf-8")
    print(summary, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

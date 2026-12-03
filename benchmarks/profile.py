"""Latency, throughput, stage breakdown, and resource profiler (P2-03)."""

import argparse
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
import cProfile
from dataclasses import dataclass
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import platform
import pstats
import time
import tracemalloc
from typing import Any, Literal

from benchmarks.corpus import CLEAN_SNIPPET
from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import SSE, dump, restore_json


SCHEMA_VERSION = 1
MIN_STABLE_TAIL_SAMPLES = 20
DEFAULT_SIZE_KIB: tuple[int, ...] = (1, 16, 64, 256)
DEFAULT_CONCURRENCY: tuple[int, ...] = (1, 2, 4, 8)
type TrialOutcome = Literal["ok", "error", "timeout"]


@dataclass(frozen=True)
class ProfileConfig:
    seed: int = 20261129
    samples: int = 12
    warmup: int = 2
    timeout_seconds: float = 5.0
    sizes_kib: tuple[int, ...] = DEFAULT_SIZE_KIB
    concurrency_levels: tuple[int, ...] = DEFAULT_CONCURRENCY
    enable_cprofile: bool = False
    output_dir: Path | None = None


@dataclass(frozen=True)
class StageSample:
    outcome: TrialOutcome
    wall_ms: float
    cpu_ms: float
    peak_alloc_kib: float = 0.0
    error_type: str = ""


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


def _percentile(sorted_values: Sequence[float], ratio: float) -> float:
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, max(0, round((len(sorted_values) - 1) * ratio)))
    return round(sorted_values[index], 4)


def _process_rss_kib() -> tuple[float | None, str]:
    try:
        import psutil

        rss = psutil.Process().memory_info().rss / 1024.0
        return round(rss, 2), "psutil.Process.memory_info().rss (includes shared pages)"
    except Exception:
        return None, "psutil unavailable; tracemalloc Python heap allocations reported only"


def _throughput_bps(size_bytes: int, ok_count: int, total_wall_ms: float) -> float:
    if size_bytes <= 0 or total_wall_ms <= 0:
        return 0.0
    return round((size_bytes * ok_count) / (total_wall_ms / 1000.0), 2)


def summarize_samples(samples: Sequence[StageSample], size_bytes: int = 0) -> dict[str, Any]:
    """Summarize monotonic latency, CPU time, allocations, and explicit failure counts."""
    wall: list[float] = []
    cpu: list[float] = []
    peak_kib = 0.0
    errors = 0
    timeouts = 0
    for item in samples:
        if item.outcome == "ok":
            wall.append(item.wall_ms)
            cpu.append(item.cpu_ms)
            peak_kib = max(peak_kib, item.peak_alloc_kib)
        elif item.outcome == "error":
            errors += 1
        else:
            timeouts += 1
    wall.sort()
    cpu.sort()
    tail_reliable = len(wall) >= MIN_STABLE_TAIL_SAMPLES
    tail_note = "" if tail_reliable else f"sample count {len(wall)} < {MIN_STABLE_TAIL_SAMPLES}; p95/p99 indicative only"
    return {
        "samples": len(samples),
        "ok": len(wall),
        "errors": errors,
        "timeouts": timeouts,
        "p50_ms": _percentile(wall, 0.50),
        "p95_ms": _percentile(wall, 0.95),
        "p99_ms": _percentile(wall, 0.99),
        "min_ms": round(wall[0], 4) if wall else 0.0,
        "max_ms": round(wall[-1], 4) if wall else 0.0,
        "cpu_p50_ms": _percentile(cpu, 0.50),
        "peak_alloc_kib": round(peak_kib, 2),
        "throughput_bytes_per_sec": _throughput_bps(size_bytes, len(wall), sum(wall)),
        "tail_percentiles_reliable": tail_reliable,
        "tail_note": tail_note,
    }


def measure_stage(fn: Callable[[], Any], timeout_seconds: float, *, track_memory: bool = False) -> StageSample:
    """Measure one stage with monotonic wall clock, process CPU clock, and optional tracemalloc peak."""
    peak_kib = 0.0
    started_trace = False
    if track_memory and not tracemalloc.is_tracing():
        tracemalloc.start()
        started_trace = True
    elif track_memory:
        tracemalloc.reset_peak()
    wall_start = time.perf_counter_ns()
    cpu_start = time.process_time_ns()
    try:
        fn()
    except Exception as exc:
        wall_ms = (time.perf_counter_ns() - wall_start) / 1_000_000.0
        cpu_ms = (time.process_time_ns() - cpu_start) / 1_000_000.0
        if started_trace:
            tracemalloc.stop()
        return StageSample("error", round(wall_ms, 4), round(cpu_ms, 4), 0.0, type(exc).__name__)
    wall_ms = (time.perf_counter_ns() - wall_start) / 1_000_000.0
    cpu_ms = (time.process_time_ns() - cpu_start) / 1_000_000.0
    if track_memory:
        _, peak_bytes = tracemalloc.get_traced_memory()
        peak_kib = peak_bytes / 1024.0
        if started_trace:
            tracemalloc.stop()
    if wall_ms > timeout_seconds * 1000.0:
        return StageSample("timeout", round(wall_ms, 4), round(cpu_ms, 4), round(peak_kib, 2), "TimeoutExceeded")
    return StageSample("ok", round(wall_ms, 4), round(cpu_ms, 4), round(peak_kib, 2))


def synthetic_payload_for_size(seed: int, size_kib: int) -> tuple[bytes, tuple[str, ...]]:
    """Build a deterministic synthetic JSON request body of approximately size_kib KiB."""
    digest = hashlib.sha256(f"{seed}:size:{size_kib}".encode()).hexdigest()
    email = f"prof.{digest[:6]}@example-corp.internal"
    ip_addr = f"10.88.{(int(digest[6:8], 16) % 250) + 1}.{(int(digest[8:10], 16) % 250) + 2}"
    token = "sk-proj-" + digest[10:34] + "SYNTHETIC00000000000000"
    header = f"Review service for {email} at {ip_addr} token={token}\n"
    target_chars = max(256, size_kib * 1024 - len(header) - 96)
    repeats = max(1, target_chars // len(CLEAN_SNIPPET))
    body_text = (header + CLEAN_SNIPPET * repeats)[: max(len(header), target_chars)]
    payload = {"model": "gpt-5-codex", "input": [{"role": "user", "content": body_text}]}
    return dump(payload), (email, ip_addr, token)


def _measure_readiness(timeout_seconds: float) -> dict[str, Any]:
    cold = measure_stage(
        lambda: Scanner(Policy()).sanitize({"text": "Warmup synthetic sentence."}),
        timeout_seconds,
        track_memory=True,
    )
    scanner = Scanner(Policy())
    scanner.sanitize({"text": "Warmup synthetic sentence."})
    warm = measure_stage(
        lambda: scanner.sanitize({"text": "Warmup synthetic sentence."}),
        timeout_seconds,
    )
    return {
        "cold_init_ms": cold.wall_ms,
        "cold_cpu_ms": cold.cpu_ms,
        "cold_peak_alloc_kib": cold.peak_alloc_kib,
        "warm_ready_ms": warm.wall_ms,
        "cold_outcome": cold.outcome,
        "warm_outcome": warm.outcome,
    }


def _measure_sse_stages(seed: int, samples: int, warmup: int, timeout_seconds: float) -> dict[str, Any]:
    digest = hashlib.sha256(f"{seed}:sse".encode()).hexdigest()
    secret = "sk-proj-" + digest[:24] + "SYNTHETIC00000000000000"
    placeholder = "[REDACTED_SECRET_2222222222222222222222222222200000]"
    mapping = {placeholder: secret}
    events = [
        {"type": "response.output_text.delta", "delta": f"Prefix {placeholder[:19]}"},
        {"type": "response.output_text.delta", "delta": f"{placeholder[19:]} suffix "},
        {"type": "response.function_call_arguments.delta", "delta": '{"k":"' + placeholder[:14]},
        {"type": "response.function_call_arguments.delta", "delta": placeholder[14:] + '"}'},
    ]
    wire = "".join(f"data: {json.dumps(ev)}\n\n" for ev in events).encode("utf-8") + b"data: [DONE]\n\n"
    chunks = [wire[idx:idx + 31] for idx in range(0, len(wire), 31)]

    def run_stream() -> tuple[float, float]:
        restorer = SSE(mapping)
        start = time.perf_counter_ns()
        ttfb_ms = 0.0
        for chunk in chunks:
            out = restorer(chunk)
            if out and ttfb_ms == 0.0:
                ttfb_ms = (time.perf_counter_ns() - start) / 1_000_000.0
        restorer(b"")
        total_ms = (time.perf_counter_ns() - start) / 1_000_000.0
        return round(ttfb_ms, 4), round(total_ms, 4)

    for _ in range(warmup):
        run_stream()
    ttfb_samples: list[StageSample] = []
    complete_samples: list[StageSample] = []
    for _ in range(samples):
        ttfb, complete = run_stream()
        outcome: TrialOutcome = "timeout" if complete > timeout_seconds * 1000.0 else "ok"
        ttfb_samples.append(StageSample(outcome, ttfb, 0.0))
        complete_samples.append(StageSample(outcome, complete, 0.0))
    return {
        "stream_bytes": len(wire),
        "chunks": len(chunks),
        "ttfb": summarize_samples(ttfb_samples, len(wire)),
        "complete": summarize_samples(complete_samples, len(wire)),
    }


def _measure_size_sweep(config: ProfileConfig) -> list[dict[str, Any]]:
    scanner = Scanner(Policy())
    rows: list[dict[str, Any]] = []
    for size_kib in config.sizes_kib:
        raw_bytes, _ = synthetic_payload_for_size(config.seed, size_kib)
        parsed = json.loads(raw_bytes)
        sanitized, mapping = scanner.sanitize(parsed)

        def sanitize_once(body: bytes = raw_bytes) -> bytes:
            scanner.sanitize_cache.clear()
            clean, flow_map = scanner.sanitize(json.loads(body))
            flow_map.clear()
            return dump(clean)

        def restore_once(payload: Any = sanitized, flow_map: dict[str, str] = mapping) -> bytes:
            return dump(restore_json(payload, flow_map))

        for _ in range(config.warmup):
            sanitize_once()
            restore_once()

        san_samples = [
            measure_stage(sanitize_once, config.timeout_seconds, track_memory=(idx == 0))
            for idx in range(config.samples)
        ]
        res_samples = [
            measure_stage(restore_once, config.timeout_seconds, track_memory=(idx == 0))
            for idx in range(config.samples)
        ]
        rows.append({
            "size_kib": size_kib,
            "size_bytes": len(raw_bytes),
            "request_sanitize": summarize_samples(san_samples, len(raw_bytes)),
            "response_restore": summarize_samples(res_samples, len(raw_bytes)),
        })
    return rows


def _measure_concurrency_sweep(config: ProfileConfig) -> list[dict[str, Any]]:
    scanner = Scanner(Policy())
    raw_bytes, _ = synthetic_payload_for_size(config.seed, 16)
    payload = json.loads(raw_bytes)
    rows: list[dict[str, Any]] = []
    for workers in config.concurrency_levels:
        def batch(count: int = workers) -> int:
            scanner.sanitize_cache.clear()
            with ThreadPoolExecutor(max_workers=count) as pool:
                done = list(pool.map(scanner.sanitize, [payload] * count))
            return sum(len(m) for _, m in done)

        for _ in range(config.warmup):
            batch()
        samples = [measure_stage(batch, config.timeout_seconds) for _ in range(config.samples)]
        rows.append({
            "concurrency": workers,
            "batch_bytes": len(raw_bytes) * workers,
            "stats": summarize_samples(samples, len(raw_bytes) * workers),
        })
    return rows


def _top_cprofile_hotspots(seed: int, limit: int = 10) -> list[dict[str, Any]]:
    scanner = Scanner(Policy())
    raw_bytes, _ = synthetic_payload_for_size(seed, 64)
    profiler = cProfile.Profile()
    profiler.enable()
    for _ in range(5):
        scanner.sanitize_cache.clear()
        clean, mapping = scanner.sanitize(json.loads(raw_bytes))
        dump(clean)
        mapping.clear()
    profiler.disable()
    stats = pstats.Stats(profiler)
    raw_stats: dict[Any, Any] = getattr(stats, "stats", {})
    entries = sorted(raw_stats.items(), key=lambda item: item[1][3], reverse=True)[:limit]
    return [
        {
            "file": Path(file_name).name,
            "line": line_no,
            "function": func_name,
            "calls": int(ncalls),
            "cumtime_ms": round(float(cumtime) * 1000.0, 4),
        }
        for (file_name, line_no, func_name), (_cc, ncalls, _tt, cumtime, _callers) in entries
    ]


def run_interleaved_trials(
    baseline_fn: Callable[[], Any],
    candidate_fn: Callable[[], Any],
    *,
    trials: int = 10,
    seed: int = 20261129,
    timeout_seconds: float = 5.0,
) -> dict[str, Any]:
    """Run baseline and candidate in deterministic randomized interleaved order per trial."""
    base_samples: list[StageSample] = []
    cand_samples: list[StageSample] = []
    order_log: list[str] = []
    for trial in range(trials):
        digest = hashlib.sha256(f"{seed}:trial:{trial}".encode()).digest()
        candidate_first = bool(digest[0] & 1)
        order_log.append("CB" if candidate_first else "BC")
        if candidate_first:
            cand_samples.append(measure_stage(candidate_fn, timeout_seconds))
            base_samples.append(measure_stage(baseline_fn, timeout_seconds))
        else:
            base_samples.append(measure_stage(baseline_fn, timeout_seconds))
            cand_samples.append(measure_stage(candidate_fn, timeout_seconds))
    base_summary = summarize_samples(base_samples)
    cand_summary = summarize_samples(cand_samples)
    base_p50 = float(base_summary["p50_ms"])
    cand_p50 = float(cand_summary["p50_ms"])
    delta_pct = round(((cand_p50 - base_p50) / base_p50) * 100.0, 2) if base_p50 > 0 else 0.0
    return {
        "trials": trials,
        "seed": seed,
        "order": order_log,
        "baseline": base_summary,
        "candidate": cand_summary,
        "delta_p50_pct": delta_pct,
    }


def run_profile(config: ProfileConfig) -> dict[str, Any]:
    """Run the P2-03 latency, throughput, and resource profiling suite."""
    rss_before, rss_note = _process_rss_kib()
    readiness = _measure_readiness(config.timeout_seconds)
    size_sweep = _measure_size_sweep(config)
    sse_stages = _measure_sse_stages(config.seed, config.samples, config.warmup, config.timeout_seconds)
    concurrency_sweep = _measure_concurrency_sweep(config)
    hotspots = _top_cprofile_hotspots(config.seed) if config.enable_cprofile else []
    rss_after, _ = _process_rss_kib()
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_sha": _git_head_sha(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
            "memory_metric": rss_note,
            "rss_before_kib": rss_before,
            "rss_after_kib": rss_after,
        },
        "config": {
            "seed": config.seed,
            "samples": config.samples,
            "warmup": config.warmup,
            "timeout_seconds": config.timeout_seconds,
            "sizes_kib": list(config.sizes_kib),
            "concurrency_levels": list(config.concurrency_levels),
            "enable_cprofile": config.enable_cprofile,
        },
        "readiness": readiness,
        "size_sweep": size_sweep,
        "sse_stages": sse_stages,
        "concurrency_sweep": concurrency_sweep,
        "cprofile_hotspots": hotspots,
    }


def render_profile_markdown(report: Mapping[str, Any]) -> str:
    """Render a sanitized Markdown summary of a P2-03 profiling run."""
    env = report["environment"]
    rdy = report["readiness"]
    sse = report["sse_stages"]
    lines = [
        "# Latency, Throughput, and Resource Profile (`P2-03`)",
        "",
        f"- **Git SHA:** `{report['git_sha']}`",
        f"- **Python / Platform:** `{env['python']}` on `{env['platform']}`",
        f"- **Memory metric:** {env['memory_metric']} (before: `{env['rss_before_kib']} KiB`, after: `{env['rss_after_kib']} KiB`)",
        f"- **Readiness:** cold init `{rdy['cold_init_ms']} ms` (peak alloc `{rdy['cold_peak_alloc_kib']} KiB`), warm `{rdy['warm_ready_ms']} ms`",
        f"- **SSE stages ({sse['stream_bytes']} B, {sse['chunks']} chunks):** TTFB p50 `{sse['ttfb']['p50_ms']} ms`, complete p50 `{sse['complete']['p50_ms']} ms`",
        "",
        "## Payload Size Sweep (Sanitize vs. Restore)",
        "",
        "| Size (KiB) | Sanitize p50 (ms) | Sanitize p95 (ms) | Sanitize B/s | Peak Alloc (KiB) | Restore p50 (ms) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in report["size_sweep"]:
        san = row["request_sanitize"]
        res = row["response_restore"]
        lines.append(
            f"| {row['size_kib']} | {san['p50_ms']} | {san['p95_ms']} | {san['throughput_bytes_per_sec']} | "
            f"{san['peak_alloc_kib']} | {res['p50_ms']} |"
        )
    lines.extend([
        "",
        "## Concurrency Sweep (16 KiB Payload)",
        "",
        "| Workers | Samples (OK/Err/TO) | Batch p50 (ms) | Batch p95 (ms) | Aggregate B/s |",
        "| --- | --- | --- | --- | --- |",
    ])
    for row in report["concurrency_sweep"]:
        st = row["stats"]
        lines.append(
            f"| {row['concurrency']} | {st['ok']}/{st['errors']}/{st['timeouts']} | "
            f"{st['p50_ms']} | {st['p95_ms']} | {st['throughput_bytes_per_sec']} |"
        )
    return "\n".join(lines) + "\n"


def _parse_int_csv(raw: str) -> tuple[int, ...]:
    values = tuple(int(part.strip()) for part in raw.split(",") if part.strip())
    if not values or any(v <= 0 for v in values):
        raise argparse.ArgumentTypeError("Expected positive comma-separated integers.")
    return values


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run P2-03 latency, throughput, and resource profiling.")
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--samples", type=int, default=12)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--sizes-kib", type=_parse_int_csv, default=DEFAULT_SIZE_KIB)
    parser.add_argument("--concurrency", type=_parse_int_csv, default=DEFAULT_CONCURRENCY)
    parser.add_argument("--cprofile", action="store_true", help="Include opt-in cProfile top hotspots")
    parser.add_argument("--output-dir", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    config = ProfileConfig(
        seed=args.seed,
        samples=max(1, args.samples),
        warmup=max(0, args.warmup),
        timeout_seconds=max(0.001, args.timeout),
        sizes_kib=args.sizes_kib,
        concurrency_levels=args.concurrency,
        enable_cprofile=args.cprofile,
        output_dir=args.output_dir,
    )
    report = run_profile(config)
    summary = render_profile_markdown(report)
    if config.output_dir is not None:
        config.output_dir.mkdir(parents=True, exist_ok=True)
        (config.output_dir / "profile-results.json").write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
        )
        (config.output_dir / "profile-summary.md").write_text(summary, encoding="utf-8")
    print(summary, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

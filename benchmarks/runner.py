"""Reproducible offline benchmark runner and comparison engine (P2-01)."""

import argparse
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
import json
from pathlib import Path
import platform
import time
from typing import Any, Literal

from benchmarks.corpus import Workload, build_corpus, corpus_manifest
from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import SSE


ROOT = Path(__file__).resolve().parent.parent


SCHEMA_VERSION = 1
type PhaseKind = Literal["cold", "warm", "cached"]
type SampleOutcome = Literal["ok", "error", "timeout"]


@dataclass(frozen=True)
class BenchmarkConfig:
    suite: str = "all"
    seed: int = 20261129
    samples: int = 10
    warmup: int = 2
    timeout_seconds: float = 5.0
    output_dir: Path | None = None


@dataclass(frozen=True)
class SampleResult:
    outcome: SampleOutcome
    duration_ms: float
    redactions: int = 0
    error_type: str = ""


def git_head_sha(root: Path = ROOT) -> str:
    head = root / ".git" / "HEAD"
    try:
        ref = head.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    if not ref.startswith("ref: "):
        return ref[:40] or "unknown"
    target = root / ".git" / ref.removeprefix("ref: ").strip()
    try:
        return target.read_text(encoding="utf-8").strip()[:40] or "unknown"
    except OSError:
        return "unknown"


def _percentile(sorted_values: Sequence[float], ratio: float) -> float:
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, max(0, round((len(sorted_values) - 1) * ratio)))
    return round(sorted_values[index], 4)


def _summarize_samples(samples: Sequence[SampleResult], size_bytes: int) -> dict[str, Any]:
    ok_times = sorted(item.duration_ms for item in samples if item.outcome == "ok")
    errors = sum(item.outcome == "error" for item in samples)
    timeouts = sum(item.outcome == "timeout" for item in samples)
    total_ms = sum(ok_times)
    throughput_bps = round((size_bytes * len(ok_times)) / (total_ms / 1000.0), 2) if total_ms > 0 else 0.0
    return {
        "samples": len(samples),
        "ok": len(ok_times),
        "errors": errors,
        "timeouts": timeouts,
        "p50_ms": _percentile(ok_times, 0.50),
        "p95_ms": _percentile(ok_times, 0.95),
        "p99_ms": _percentile(ok_times, 0.99),
        "min_ms": round(ok_times[0], 4) if ok_times else 0.0,
        "max_ms": round(ok_times[-1], 4) if ok_times else 0.0,
        "throughput_bytes_per_sec": throughput_bps,
        "redactions_last": next((item.redactions for item in reversed(samples) if item.outcome == "ok"), 0),
    }


def measure_sample(fn: Callable[[], int], timeout_seconds: float) -> SampleResult:
    """Execute one timed sample with monotonic clock and explicit outcome classification."""
    start = time.perf_counter_ns()
    try:
        count = fn()
    except Exception as exc:
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000.0
        return SampleResult("error", round(elapsed_ms, 4), 0, type(exc).__name__)
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000.0
    if elapsed_ms > timeout_seconds * 1000.0:
        return SampleResult("timeout", round(elapsed_ms, 4), count, "TimeoutExceeded")
    return SampleResult("ok", round(elapsed_ms, 4), count)


def _measure_harness_overhead_ms(iterations: int = 200) -> float:
    timings: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter_ns()
        timings.append((time.perf_counter_ns() - start) / 1_000_000.0)
    timings.sort()
    return _percentile(timings, 0.50)


def _run_sse_once(payload: Mapping[str, Any]) -> int:
    raw = str(payload["stream"]).encode("utf-8")
    mapping: dict[str, str] = dict(payload["mapping"])
    chunk_size = int(payload["chunk_size"])
    restorer = SSE(mapping)
    out = bytearray()
    for offset in range(0, len(raw), chunk_size):
        out.extend(restorer(raw[offset:offset + chunk_size]))
    out.extend(restorer(b""))
    return len(mapping) if out else 0


def _run_concurrent_once(scanner: Scanner, payload: Mapping[str, Any]) -> int:
    sessions: list[Any] = list(payload["sessions"])
    with ThreadPoolExecutor(max_workers=len(sessions)) as pool:
        results = list(pool.map(scanner.sanitize, sessions))
    return sum(len(mapping) for _, mapping in results)


def _execute_workload(workload: Workload, scanner: Scanner, phase: PhaseKind) -> int:
    if workload.suite == "sse":
        return _run_sse_once(workload.payload)
    if phase == "cold":
        active = Scanner(Policy())
    else:
        active = scanner
        if phase == "warm":
            active.sanitize_cache.clear()
    if workload.suite == "concurrent":
        return _run_concurrent_once(active, workload.payload)
    _, mapping = active.sanitize(workload.payload)
    return len(mapping)


def _benchmark_workload(workload: Workload, config: BenchmarkConfig) -> dict[str, Any]:
    scanner = Scanner(Policy())
    phases: tuple[PhaseKind, ...] = ("warm",) if workload.suite == "sse" else ("cold", "warm", "cached")
    phase_results: dict[str, Any] = {}
    for phase in phases:
        if phase in ("warm", "cached"):
            for _ in range(config.warmup):
                _execute_workload(workload, scanner, phase)
        count = 1 if phase == "cold" else config.samples
        samples = [
            measure_sample(lambda p=phase: _execute_workload(workload, scanner, p), config.timeout_seconds)
            for _ in range(count)
        ]
        phase_results[phase] = _summarize_samples(samples, workload.size_bytes)
    return {
        "name": workload.name,
        "suite": workload.suite,
        "protocol": workload.protocol,
        "size_bytes": workload.size_bytes,
        "digest": workload.digest,
        "phases": phase_results,
    }


def _select_workloads(workloads: tuple[Workload, ...], suite: str) -> tuple[Workload, ...]:
    if suite == "all":
        return workloads
    selected = tuple(item for item in workloads if item.suite == suite)
    if not selected:
        raise ValueError(f"Unknown benchmark suite: {suite}")
    return selected


def run_benchmarks(config: BenchmarkConfig) -> dict[str, Any]:
    """Run selected offline benchmark suites and return a sanitized JSON-compatible report."""
    workloads = _select_workloads(build_corpus(config.seed), config.suite)
    manifest = corpus_manifest(workloads, seed=config.seed)
    results = [_benchmark_workload(item, config) for item in workloads]
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_sha": git_head_sha(),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "machine": platform.machine(),
        },
        "config": {
            "suite": config.suite,
            "seed": config.seed,
            "samples": config.samples,
            "warmup": config.warmup,
            "timeout_seconds": config.timeout_seconds,
        },
        "harness_overhead_p50_ms": _measure_harness_overhead_ms(),
        "manifest": manifest,
        "results": results,
    }


def _workload_deltas(base_item: Mapping[str, Any], cand_item: Mapping[str, Any]) -> list[dict[str, Any]]:
    deltas: list[dict[str, Any]] = []
    name = cand_item["name"]
    for phase, cand_stats in cand_item.get("phases", {}).items():
        base_stats = base_item.get("phases", {}).get(phase)
        if base_stats is None:
            continue
        base_p50 = float(base_stats["p50_ms"])
        cand_p50 = float(cand_stats["p50_ms"])
        delta_pct = round(((cand_p50 - base_p50) / base_p50) * 100.0, 2) if base_p50 > 0 else 0.0
        deltas.append({
            "workload": name,
            "phase": phase,
            "baseline_p50_ms": base_p50,
            "candidate_p50_ms": cand_p50,
            "delta_p50_pct": delta_pct,
        })
    return deltas


def compare_reports(baseline: Mapping[str, Any], candidate: Mapping[str, Any]) -> dict[str, Any]:
    """Compare two benchmark reports after validating workload manifest compatibility."""
    base_manifest = baseline.get("manifest", {})
    cand_manifest = candidate.get("manifest", {})
    issues = [
        f"Mismatch in manifest.{key}: {base_manifest.get(key)} != {cand_manifest.get(key)}"
        for key in ("corpus_revision", "seed", "manifest_digest")
        if base_manifest.get(key) != cand_manifest.get(key)
    ]
    if issues:
        return {"compatible": False, "issues": issues, "deltas": []}
    base_map = {item["name"]: item for item in baseline.get("results", [])}
    deltas = [
        delta
        for item in candidate.get("results", [])
        if item["name"] in base_map
        for delta in _workload_deltas(base_map[item["name"]], item)
    ]
    return {"compatible": True, "issues": [], "deltas": deltas}


def _render_comparison(comparison: Mapping[str, Any]) -> list[str]:
    lines = ["", "## Baseline Comparison", ""]
    if not comparison["compatible"]:
        lines.append("**Incompatible comparison:** " + "; ".join(comparison["issues"]))
        return lines
    lines.extend([
        "| Workload | Phase | Baseline p50 (ms) | Candidate p50 (ms) | Delta (%) |",
        "| --- | --- | --- | --- | --- |",
    ])
    for row in comparison["deltas"]:
        lines.append(
            f"| `{row['workload']}` | `{row['phase']}` | {row['baseline_p50_ms']} | "
            f"{row['candidate_p50_ms']} | {row['delta_p50_pct']:+.2f}% |"
        )
    return lines


def render_markdown_summary(report: Mapping[str, Any], comparison: Mapping[str, Any] | None = None) -> str:
    """Render a sanitized human-readable Markdown summary of a benchmark report."""
    lines = [
        "# Offline Benchmark Summary (`P2-01`)",
        "",
        f"- **Git SHA:** `{report['git_sha']}`",
        f"- **Python / Platform:** `{report['environment']['python']}` on `{report['environment']['platform']}`",
        f"- **Manifest digest:** `{report['manifest']['manifest_digest'][:16]}` "
        f"(revision `{report['manifest']['corpus_revision']}`, seed `{report['manifest']['seed']}`)",
        f"- **Harness overhead p50:** `{report['harness_overhead_p50_ms']} ms`",
        "",
        "| Workload | Suite | Phase | Samples (OK/Err/TO) | p50 (ms) | p95 (ms) | Throughput (B/s) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in report["results"]:
        for phase, stats in item["phases"].items():
            counts = f"{stats['ok']}/{stats['errors']}/{stats['timeouts']}"
            lines.append(
                f"| `{item['name']}` | `{item['suite']}` | `{phase}` | {counts} | "
                f"{stats['p50_ms']} | {stats['p95_ms']} | {stats['throughput_bytes_per_sec']} |"
            )
    if comparison is not None:
        lines.extend(_render_comparison(comparison))
    return "\n".join(lines) + "\n"


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run deterministic offline P2-01 DLP benchmarks.")
    parser.add_argument("--suite", choices=("all", "scanner", "sse", "concurrent"), default="all")
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--samples", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--compare", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    config = BenchmarkConfig(
        suite=args.suite,
        seed=args.seed,
        samples=max(1, args.samples),
        warmup=max(0, args.warmup),
        timeout_seconds=max(0.001, args.timeout),
        output_dir=args.output_dir,
    )
    report = run_benchmarks(config)
    comparison: dict[str, Any] | None = None
    if args.compare is not None:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        comparison = compare_reports(baseline, report)
    summary = render_markdown_summary(report, comparison)
    if config.output_dir is not None:
        config.output_dir.mkdir(parents=True, exist_ok=True)
        (config.output_dir / "benchmark-results.json").write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8"
        )
        (config.output_dir / "benchmark-summary.md").write_text(summary, encoding="utf-8")
    print(summary, end="")
    return 0 if comparison is None or comparison["compatible"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

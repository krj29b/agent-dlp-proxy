"""Evaluate deterministic smoke results and controlled warm-latency evidence."""

import argparse
from collections.abc import Mapping, Sequence
import json
import math
from pathlib import Path
from statistics import median
import tomllib
from typing import Any

from benchmarks.runner import BenchmarkConfig, run_benchmarks
from benchmarks.stability import StabilityConfig, run_stability


BASELINE_PATH = Path(__file__).with_name("regression-baseline.toml")


def _baseline() -> dict[str, Any]:
    return tomllib.loads(BASELINE_PATH.read_text(encoding="utf-8"))


def _phases(report: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    phases = {}
    for row in report["results"]:
        for phase, stats in row["phases"].items():
            key = f"{row['name']}.{phase}"
            if key in phases:
                raise ValueError("Duplicate benchmark result")
            phases[key] = stats
    return phases


def _matches_baseline(report: Mapping[str, Any], baseline: Mapping[str, Any]) -> bool:
    return report.get("schema_version") == baseline["report_schema"] and all(
        report.get("manifest", {}).get(key) == baseline[key] for key in ("corpus_revision", "seed", "manifest_digest")
    )


def smoke_result(report: Mapping[str, Any]) -> dict[str, Any]:
    baseline = _baseline()
    if not _matches_baseline(report, baseline):
        return {"status": "INCONCLUSIVE", "reason": "baseline_mismatch"}
    phases = _phases(report)
    expected = baseline["redactions"]
    if phases.keys() != expected.keys():
        return {"status": "FAIL", "reason": "phase_inventory_mismatch"}
    failed = [key for key, stats in phases.items() if not _smoke_phase(stats, expected[key])]
    return {"status": "FAIL" if failed else "PASS", "failed_phases": failed}


def _smoke_phase(stats: Mapping[str, Any], expected: int) -> bool:
    return (stats["samples"] > 0 and stats["ok"] == stats["samples"] and stats["errors"] == stats["timeouts"] == 0
            and stats["redactions_last"] == expected)


def run_smoke() -> dict[str, Any]:
    benchmark = smoke_result(run_benchmarks(BenchmarkConfig(samples=2, warmup=1)))
    stability = run_stability(StabilityConfig(rounds=4, sse_streams=4, lifecycle_cycles=2))
    return {"benchmark": benchmark, "stability": "PASS" if stability["passed"] else "FAIL"}


def _comparable(reports: Sequence[Mapping[str, Any]], baseline: Mapping[str, Any]) -> bool:
    first = reports[0]
    fields = ("environment", "config", "manifest")
    return all(_matches_baseline(report, baseline) and all(report.get(key) == first.get(key) for key in fields)
               for report in reports) and bool(first.get("environment")) and bool(first.get("config"))


def _independent(reports: Sequence[Mapping[str, Any]]) -> bool:
    timestamps = {report.get("timestamp_utc") for report in reports}
    return None not in timestamps and len(timestamps) == len(reports)


def _trial_values(reports: Sequence[Mapping[str, Any]], key: str, minimum: int) -> list[float]:
    values = []
    for report in reports:
        stats = _phases(report).get(key)
        if stats is None or stats["ok"] < minimum or not _smoke_phase(stats, stats["redactions_last"]):
            return []
        value = float(stats["p95_ms"])
        if value <= 0 or not math.isfinite(value):
            return []
        values.append(value)
    return values


def _timing_row(before: list[float], after: list[float], budget: Mapping[str, Any]) -> dict[str, Any]:
    if not before or not after:
        return {"status": "INCONCLUSIVE", "reason": "insufficient_valid_samples"}
    base, candidate = median(before), median(after)
    tolerance = max(base * budget["p95_relative_tolerance"], budget["p95_absolute_ms"])
    lower = min(after) - max(before)
    upper = max(after) - min(before)
    status = "FAIL" if lower > tolerance else "PASS" if upper <= tolerance else "INCONCLUSIVE"
    return {"status": status, "baseline_p95_ms": base, "candidate_p95_ms": candidate, "tolerance_ms": tolerance,
            "delta_range_ms": [lower, upper]}


def assess_timing(
    baseline_trials: Sequence[Mapping[str, Any]], candidate_trials: Sequence[Mapping[str, Any]], *, controlled: bool,
) -> dict[str, Any]:
    budget = _baseline()
    minimum = budget["minimum_trials"]
    if not baseline_trials or not candidate_trials:
        return {"status": "NOT_RUN", "reason": "missing_trials"}
    if not controlled or min(len(baseline_trials), len(candidate_trials)) < minimum:
        return {"status": "INCONCLUSIVE", "reason": "runner_or_trial_count"}
    if not _comparable((*baseline_trials, *candidate_trials), budget):
        return {"status": "INCONCLUSIVE", "reason": "incompatible_reports"}
    if not _independent((*baseline_trials, *candidate_trials)):
        return {"status": "INCONCLUSIVE", "reason": "duplicate_or_missing_trial_timestamp"}
    smoke = [smoke_result(report)["status"] for report in (*baseline_trials, *candidate_trials)]
    if "FAIL" in smoke:
        return {"status": "FAIL", "reason": "deterministic_contract_failed"}
    return _timing_report(baseline_trials, candidate_trials, budget)


def _timing_report(
    baseline_trials: Sequence[Mapping[str, Any]], candidate_trials: Sequence[Mapping[str, Any]], budget: Mapping[str, Any],
) -> dict[str, Any]:
    minimum = budget["minimum_warm_samples"]
    rows = {key: _timing_row(_trial_values(baseline_trials, key, minimum),
                              _trial_values(candidate_trials, key, minimum), budget)
            for key in budget["redactions"] if key.endswith(".warm")}
    statuses = {row["status"] for row in rows.values()}
    status = next(state for state in ("FAIL", "INCONCLUSIVE", "PASS") if state in statuses)
    return {"status": status, "baseline_revision": budget["revision"], "warm_p95": rows}


def _load_trials(paths: Sequence[Path]) -> list[Mapping[str, Any]]:
    return [json.loads(path.read_text(encoding="utf-8")) for path in paths]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, action="append", default=[])
    parser.add_argument("--candidate", type=Path, action="append", default=[])
    parser.add_argument("--controlled-runner", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = assess_timing(_load_trials(args.baseline), _load_trials(args.candidate), controlled=args.controlled_runner)
    except OSError:
        report = {"status": "NOT_RUN", "reason": "trial_file_unavailable"}
    except (KeyError, TypeError, ValueError):
        report = {"status": "INCONCLUSIVE", "reason": "invalid_trial_report"}
    print(json.dumps(report, indent=2))
    return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2, "NOT_RUN": 3}[report["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

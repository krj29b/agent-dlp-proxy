"""Compare clean-input stage reports from a controlled runner."""

import argparse
from collections.abc import Sequence
import json
import math
from pathlib import Path
from statistics import median

from benchmarks.qualification import Row
from benchmarks.regression import _baseline, _timing_row


_REQUIRED = {"json_parse", "secrets", "pii", "policy", "overlap", "cached_sanitize", "serialize", "restore", "fresh_request"}


def _clean_rows(report: Row) -> dict[tuple[str, str], Row]:
    if report["schema_version"] != 1 or report["suite"] != "stages":
        raise ValueError("expected stage measurements")
    rows = {}
    for row in report["rows"]:
        if not row["workload"].startswith("clean/"):
            continue
        key = row["workload"], row["metric"]
        if key in rows or row["ok"] < 100 or row["samples"] != row["ok"]:
            raise ValueError("expected unique rows with at least 100 successful samples")
        rows[key] = row
    _check_stages(rows)
    return rows


def _check_stages(rows: dict[tuple[str, str], Row]) -> None:
    if not rows:
        raise ValueError("missing clean request measurements")
    for workload in {name for name, _ in rows}:
        if not _REQUIRED.issubset({metric for name, metric in rows if name == workload}):
            raise ValueError("missing clean stages")


def _values(rows: list[Row], field: str) -> list[float]:
    values = [float(row[field]) for row in rows]
    if any(not math.isfinite(value) or value <= 0 for value in values):
        raise ValueError("invalid measurement")
    return values


def _peak(before: list[float], after: list[float]) -> Row:
    budget = max(64.0, median(before) * 0.10)
    lower = min(after) - max(before)
    upper = max(after) - min(before)
    return {
        "status": "FAIL" if lower > budget else "PASS" if upper <= budget else "INCONCLUSIVE",
        "tolerance_kib": budget, "delta_range_kib": [lower, upper],
    }


def _trial_set(reports: Sequence[Row]) -> list[dict[tuple[str, str], Row]]:
    if len({r["commit"] for r in reports}) != 1 or reports[0]["commit"] == "unknown":
        raise ValueError("one known commit required per set")
    return [_clean_rows(r) for r in reports]


def compare(before: list[Row], after: list[Row]) -> Row:
    """Refuse unmatched workloads and environments. Never use hosted timing as a CI gate."""
    budget = _baseline()
    if min(len(before), len(after)) < budget["minimum_trials"]:
        raise ValueError("insufficient trials")
    reports = before + after
    fields = ("platform", "machine", "logical_cpus", "python")
    if len({tuple(report[k] for k in fields) for report in reports}) != 1:
        raise ValueError("different environments")
    trials = _trial_set(before) + _trial_set(after)
    if any(t.keys() != trials[0].keys() for t in trials):
        raise ValueError("different clean workloads")
    results = []
    for key in sorted(trials[0]):
        rows = [t[key] for t in trials]
        results.extend(_compare_rows(rows, len(before), budget))
    return _verdict(results)


def _verdict(results: list[Row]) -> Row:
    statuses = {row["status"] for row in results}
    status = "FAIL" if "FAIL" in statuses else "INCONCLUSIVE" if "INCONCLUSIVE" in statuses else "PASS"
    return {"status": status, "rows": results}


def _compare_rows(rows: list[Row], split: int, budget: Row) -> list[Row]:
    if len({row["ok"] for row in rows}) != 1:
        raise ValueError("different sample counts")
    label = {"workload": rows[0]["workload"], "metric": rows[0]["metric"]}
    peaks = _values(rows, "peak_alloc_kib")
    results = [{**label, "measure": "peak", **_peak(peaks[:split], peaks[split:])}]
    if label["metric"] == "fresh_request":
        times = _values(rows, "p95_ms")
        results.append({**label, "measure": "p95", **_timing_row(times[:split], times[split:], budget)})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, nargs="+", required=True)
    parser.add_argument("--candidate", type=Path, nargs="+", required=True)
    parser.add_argument("--controlled-runner", action="store_true", required=True)
    args = parser.parse_args()
    paths = args.baseline + args.candidate
    try:
        blobs = [path.read_bytes() for path in paths]
        if len(set(blobs)) != len(blobs):
            raise ValueError("duplicate trial")
        trials = [json.loads(blob) for blob in blobs]
        result = compare(trials[:len(args.baseline)], trials[len(args.baseline):])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        print(json.dumps({"status": "INCONCLUSIVE", "reason": "invalid or unmatched trials"}))
        return 2
    print(json.dumps(result, indent=2))
    return {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

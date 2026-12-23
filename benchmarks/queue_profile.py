"""Measure synthetic bursts through the proxy's real scan admission and worker."""

import argparse
import asyncio
from collections.abc import Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
import time
from unittest.mock import patch

from agent_dlp.dlp.engine import DEFAULT_SCOPE, Scanner
from agent_dlp.dlp.policy import Policy
from agent_dlp.proxy import request_handler, resource_budget
from benchmarks.qualification import KINDS, Fixture, Row, distribution, fixture, save


@dataclass
class Timing:
    start: int = 0
    admitted: int = 0
    dispatched: int = 0
    finished: int = 0
    cpu: int = 0
    end: int = 0


_CURRENT = ContextVar[Timing]("request_timing")
_SCAN = request_handler.scan_uncommitted


class TimedAdmission(resource_budget.ScanAdmission):
    async def acquire(self, size: int) -> None:
        await super().acquire(size)
        _CURRENT.get().admitted = time.perf_counter_ns()


def _worker(
    scanner: Scanner, body: bytes | None, encoding: str, scope: str | None, *, strict: bool = False,
) -> request_handler.ScanResult:
    # asyncio.to_thread propagates the request's ContextVar to this worker.
    timing = _CURRENT.get()
    timing.dispatched = time.perf_counter_ns()
    cpu = time.thread_time_ns()
    result = _SCAN(scanner, body, encoding, scope, strict=strict)
    timing.cpu = time.thread_time_ns() - cpu
    timing.finished = time.perf_counter_ns()
    return result


async def _request(
    case: Fixture, scanner: Scanner, admission: TimedAdmission,
) -> tuple[Timing, request_handler.ScanResult] | None:
    timing = Timing()
    _CURRENT.set(timing)
    timing.start = time.perf_counter_ns()
    try:
        result = await request_handler.scan_request(scanner, case.body, admission=admission)
    except resource_budget.CapacityExceeded:
        return None
    timing.end = time.perf_counter_ns()
    return timing, result


def _capacity(size: int) -> int:
    return min(
        resource_budget.MAX_PENDING_SCAN_BYTES // size,
        resource_budget.MAX_ACTIVE_SCANS + resource_budget.MAX_QUEUED_SCANS,
    )


async def burst(cases: Sequence[Fixture], warm: bool) -> list[Timing]:
    """Run one burst on a fresh scanner, checking results outside all timed regions."""
    scanner = Scanner(Policy())
    admission = TimedAdmission()
    expected = min(len(cases), _capacity(len(cases[0].body)))
    if warm:
        for case in cases[:expected]:
            _SCAN(scanner, case.body, "identity", DEFAULT_SCOPE)
        scanner.reset_metrics()
    # The offline process has no other proxy traffic. Use a function replacement
    # rather than a recording mock, which would retain entire request arguments.
    with patch.object(request_handler, "scan_uncommitted", _worker):
        results = await asyncio.gather(*(_request(case, scanner, admission) for case in cases))
    timings: list[Timing] = []
    for case, result in zip(cases, results, strict=True):
        if result is not None:
            timing, (content, mapping, _) = result
            case.verify(content, mapping)
            timings.append(timing)
    _check_counts(scanner, admission, expected, len(cases) - expected, len(timings), warm)
    return timings


def _check_counts(
    scanner: Scanner, admission: TimedAdmission, expected: int, rejected: int, completed: int, warm: bool,
) -> None:
    if completed != expected or admission.rejections != rejected:
        raise RuntimeError("unexpected burst admission")
    if admission.active or admission.pending_bytes or admission.queued:
        raise RuntimeError("scan capacity leaked")
    metrics = scanner.cache_metrics()
    if (metrics.hits, metrics.misses) != ((expected, 0) if warm else (0, expected)):
        raise RuntimeError("unexpected cache behavior")


def _summaries(timings: list[Timing]) -> list[Row]:
    return [
        distribution("admission", [(t.admitted - t.start) / 1e6 for t in timings]),
        distribution("dispatch", [(t.dispatched - t.admitted) / 1e6 for t in timings]),
        distribution("worker_wall", [(t.finished - t.dispatched) / 1e6 for t in timings]),
        distribution("worker_cpu", [t.cpu / 1e6 for t in timings]),
        distribution("completion", [(t.end - t.finished) / 1e6 for t in timings]),
        distribution("total", [(t.end - t.start) / 1e6 for t in timings]),
    ]


async def measure(kind: str, kib: int, workers: int, samples: int) -> list[Row]:
    if not 1 <= workers <= 32 or samples < 1:
        raise ValueError("use 1-32 requests and positive samples")
    first = fixture(kind, kib)
    capacity = _capacity(len(first.body))
    cases = [first, *(fixture(kind, kib, i) if i < capacity else first for i in range(1, workers))]
    rows = []
    for warm in (False, True):
        # Warm the executor, never the next cold scanner.
        await burst(cases, warm)
        timings: list[Timing] = []
        for _ in range(samples):
            timings.extend(await burst(cases, warm))
        rejected = samples * workers - len(timings)
        label = f"{kind}/{kib}KiB/{workers}/{'warm' if warm else 'cold'}/{rejected} rejected"
        rows.extend({"workload": label, "rejected": rejected, **row} for row in _summaries(timings))
    return rows


async def _run(args: argparse.Namespace) -> None:
    rows = []
    for level in args.concurrency:
        rows.extend(await measure(args.kind, args.kib, level, args.samples))
    save(args.out, "queue", rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 2, 4, 8, 16, 24, 25])
    parser.add_argument("--kib", type=int, default=64)
    parser.add_argument("--kind", choices=KINDS, default="mixed")
    asyncio.run(_run(parser.parse_args()))


if __name__ == "__main__":
    main()

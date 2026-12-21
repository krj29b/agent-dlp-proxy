"""Measure full sweeps, coalesced checks and idle cleanup on a synthetic registry."""

import argparse
import asyncio
from collections.abc import Callable
from pathlib import Path
import tempfile
import time

from agent_dlp.config import RuntimeConfig
from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import Policy
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.session import create_session, delete_session
from benchmarks.qualification import Row, distribution, save


def _populate(root: Path, scanner: Scanner) -> str:
    scope = create_session(root).scope_id
    scanner.sanitize({"input": "synthetic.sweep@example-corp.internal"}, scope=scope)
    if not scanner.restoration_snapshot(scope=scope)[0]:
        raise RuntimeError("empty fixture vault")
    return scope


async def _sample(check: Callable[[], None]) -> tuple[float, float]:
    """Capture synchronous blocking and the delay of an already-ready callback."""
    loop = asyncio.get_running_loop()
    tick: asyncio.Future[int] = loop.create_future()

    def resume() -> None:
        if not tick.done():
            tick.set_result(time.perf_counter_ns())

    loop.call_soon(resume)
    start = time.perf_counter_ns()
    check()
    elapsed = time.perf_counter_ns() - start
    return elapsed / 1e6, (await tick - start) / 1e6


def _check_survivors(root: Path, scanner: Scanner, active: set[str], removed: str | None) -> None:
    if set(scanner.active_scopes()) != active:
        raise RuntimeError("sweep did not preserve exactly the live scopes")
    if removed:
        if scanner.restoration_snapshot(scope=removed)[0]:
            raise RuntimeError("deleted scope still restores")
        active.add(_populate(root, scanner))


async def measure(count: int, samples: int, *, churn: bool) -> list[Row]:
    if count not in (1, 16, 64, 256) or samples < 1:
        raise ValueError("use a supported scope count and positive samples")
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        addon = DLP(root / "stats.json")
        addon.config = RuntimeConfig(state_dir=root)
        scanner = Scanner(Policy())
        addon.scanner = scanner
        active = {_populate(root, scanner) for _ in range(count)}
        sweeps: list[float] = []
        delays: list[float] = []
        for iteration in range(samples + 1):
            removed = active.pop() if churn else None
            if removed:
                delete_session(root, removed)
            elapsed, delay = await _sample(addon._sweep_deleted_scopes)
            _check_survivors(root, scanner, active, removed)
            if iteration:
                sweeps.append(elapsed)
                delays.append(delay)
        label = f"{count}/{'one_deleted' if churn else 'live'}"
        return [
            {"workload": label, **distribution("sweep", sweeps)},
            {"workload": label, **distribution("callback_delay", delays)},
        ]


async def measure_coalesced(count: int, samples: int) -> list[Row]:
    """Time a burst against one live session, then observe an idle deletion."""
    swept = asyncio.Event()

    class ObservedDLP(DLP):
        def _sweep_deleted_scopes(self) -> None:
            super()._sweep_deleted_scopes()
            swept.set()

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        addon = ObservedDLP(root / "stats.json")
        addon.config = RuntimeConfig(state_dir=root)
        scanner = Scanner(Policy())
        addon.scanner = scanner
        active = {_populate(root, scanner) for _ in range(count)}
        current = next(iter(active))

        def check() -> None:
            if not addon._scope_live(current):
                raise RuntimeError("live session revoked")
            addon._schedule_sweep()

        try:
            await _sample(check)
            burst = [await _sample(check) for _ in range(samples)]
            removed = active.pop()
            swept.clear()
            delete_session(root, removed)
            start = time.perf_counter_ns()
            async with asyncio.timeout(5):
                await swept.wait()
            lag = (time.perf_counter_ns() - start) / 1e6
            _check_survivors(root, scanner, active, removed)
            return [
                {"workload": f"{count}/burst", **distribution("current_check", [t for t, _ in burst])},
                {"workload": f"{count}/burst", **distribution("callback_delay", [d for _, d in burst])},
                {"workload": f"{count}/idle", **distribution("cleanup_lag", [lag])},
            ]
        finally:
            addon.done()


async def _run(samples: int, folder: Path) -> None:
    rows = []
    for count in (1, 16, 64, 256):
        for churn in (False, True):
            rows.extend(await measure(count, samples, churn=churn))
        rows.extend(await measure_coalesced(count, samples))
    save(folder, "scopes", rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=200)
    args = parser.parse_args()
    asyncio.run(_run(args.samples, args.out))


if __name__ == "__main__":
    main()

"""Logical byte budgets and worker-thread scan admission control."""

import asyncio
from collections import OrderedDict
from collections.abc import Mapping
from threading import Lock

from agent_dlp.dlp.engine import mapping_bytes
from agent_dlp.dlp.sse import OutputLimit


MAX_ACTIVE_SCANS = 8
MAX_QUEUED_SCANS = 16
MAX_PENDING_SCAN_BYTES = 32 * 1024 * 1024
MAX_INFLIGHT_MAPPING_BYTES = 32 * 1024 * 1024
MAX_RESTORATION_SNAPSHOT_BYTES = 32 * 1024 * 1024


class CapacityExceeded(RuntimeError):
    """A process-wide DLP capacity budget was exhausted."""


class ResourceBudget:
    """Thread-safe logical byte budget with current, peak, and rejection counters."""

    def __init__(self, limit: int) -> None:
        self.limit = max(1, limit)
        self._lock = Lock()
        self.current = 0
        self.peak = 0
        self.rejections = 0

    def reserve(self, amount: int) -> bool:
        """Reserve ``amount`` bytes if within ``limit``, recording rejections on overflow."""
        size = max(0, amount)
        with self._lock:
            if self.current + size > self.limit:
                self.rejections += 1
                return False
            self.current += size
            self.peak = max(self.peak, self.current)
            return True

    def release(self, amount: int) -> None:
        """Release ``amount`` bytes back to the budget, floored at zero."""
        size = max(0, amount)
        if not size:
            return
        with self._lock:
            self.current = max(0, self.current - size)

    def reset(self) -> None:
        """Zero out current usage, peak watermark, and rejection counters."""
        with self._lock:
            self.current = 0
            self.peak = 0
            self.rejections = 0

    def snapshot(self) -> tuple[int, int, int, int]:
        """Return ``(current, peak, limit, rejections)`` atomically."""
        with self._lock:
            return self.current, self.peak, self.limit, self.rejections


class ScanAdmission:
    """Bound active worker-thread scans, queued scan waiters, and pending raw request bytes."""

    def __init__(
        self,
        *,
        max_active: int = MAX_ACTIVE_SCANS,
        max_queued: int = MAX_QUEUED_SCANS,
        max_pending_bytes: int = MAX_PENDING_SCAN_BYTES,
    ) -> None:
        self.max_active = max(1, max_active)
        self.max_queued = max(0, max_queued)
        self.max_pending_bytes = max(1, max_pending_bytes)
        self.active = 0
        self.peak_active = 0
        self.peak_queued = 0
        self.pending_bytes = 0
        self.peak_pending_bytes = 0
        self.rejections = 0
        self._waiters: OrderedDict[asyncio.Future[None], int] = OrderedDict()

    @property
    def queued(self) -> int:
        """Return the number of coroutines currently waiting for a scan slot."""
        return len(self._waiters)

    async def acquire(self, size: int) -> None:
        """Reserve pending bytes and wait for an active scan slot, or raise CapacityExceeded."""
        raw_bytes = max(0, size)
        if self.pending_bytes + raw_bytes > self.max_pending_bytes:
            self.rejections += 1
            raise CapacityExceeded("Pending scan byte budget exceeded")
        if self.active < self.max_active and not self._waiters:
            self.active += 1
            self.pending_bytes += raw_bytes
            self.peak_active = max(self.peak_active, self.active)
            self.peak_pending_bytes = max(self.peak_pending_bytes, self.pending_bytes)
            return
        if len(self._waiters) >= self.max_queued:
            self.rejections += 1
            raise CapacityExceeded("Scan queue capacity exceeded")
        self.pending_bytes += raw_bytes
        self.peak_pending_bytes = max(self.peak_pending_bytes, self.pending_bytes)
        waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._waiters[waiter] = raw_bytes
        self.peak_queued = max(self.peak_queued, len(self._waiters))
        try:
            await waiter
        except BaseException:
            # Only a successfully resolved future has inherited an active slot.
            if not waiter.cancelled():
                self.release(raw_bytes)
            else:
                self.pending_bytes -= self._waiters.pop(waiter, 0)
            raise

    def release(self, size: int) -> None:
        """Release pending bytes and hand the active slot to the next live waiter."""
        self.pending_bytes = max(0, self.pending_bytes - max(0, size))
        while self._waiters:
            waiter, queued_bytes = self._waiters.popitem(last=False)
            if not waiter.done():
                waiter.set_result(None)
                return
            self.pending_bytes -= queued_bytes
        self.active = max(0, self.active - 1)

    def reset(self) -> None:
        """Cancel queued waiters and reset all counters and watermarks."""
        for waiter in self._waiters:
            waiter.cancel()
        self._waiters.clear()
        self.active = 0
        self.peak_active = 0
        self.peak_queued = 0
        self.pending_bytes = 0
        self.peak_pending_bytes = 0
        self.rejections = 0


def reserve_snapshot_budget(budget: ResourceBudget, mapping: Mapping[str, str], lost: set[str]) -> int:
    """Reserve logical bytes for a restoration snapshot and optional lost-token diagnostics."""
    size = mapping_bytes(mapping)
    if not budget.reserve(size):
        raise OutputLimit("restoration snapshot budget")
    diagnostic_size = sum(len(token.encode()) for token in lost)
    if diagnostic_size and not budget.reserve(diagnostic_size):
        lost.clear()
        return size
    return size + diagnostic_size


def format_resource_metrics(
    admission: ScanAdmission,
    inflight_budget: ResourceBudget,
    snapshot_budget: ResourceBudget,
) -> dict[str, int]:
    """Return current, peak, limit, and rejection counters for all DLP budgets."""
    inflight, inflight_peak, inflight_limit, inflight_rej = inflight_budget.snapshot()
    snap, snap_peak, snap_limit, snap_rej = snapshot_budget.snapshot()
    return {
        "scans_active": admission.active,
        "scans_active_peak": admission.peak_active,
        "scans_active_limit": admission.max_active,
        "scans_queued": admission.queued,
        "scans_queued_peak": admission.peak_queued,
        "scans_queued_limit": admission.max_queued,
        "pending_scan_bytes": admission.pending_bytes,
        "pending_scan_peak_bytes": admission.peak_pending_bytes,
        "pending_scan_limit_bytes": admission.max_pending_bytes,
        "inflight_mapping_bytes": inflight,
        "inflight_mapping_peak_bytes": inflight_peak,
        "inflight_mapping_limit_bytes": inflight_limit,
        "restoration_snapshot_bytes": snap,
        "restoration_snapshot_peak_bytes": snap_peak,
        "restoration_snapshot_limit_bytes": snap_limit,
        "overload_rejections": admission.rejections + inflight_rej + snap_rej,
    }

"""Qualify DLP-02 with synthetic requests against the deployed loopback fixture."""

import argparse
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from contextlib import contextmanager, nullcontext
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory
from threading import Barrier
import time
from typing import Any
from unittest.mock import patch

from agent_dlp.dlp.sse import MAX_BODY
from agent_dlp.proxy.resource_budget import MAX_ACTIVE_SCANS, MAX_PENDING_SCAN_BYTES, MAX_QUEUED_SCANS
from tests import test_integration
from tests.test_integration import CANARY, Mode, ProviderCase, RunningStack, provider_cases, running_stack

MIB = 1024**2
FILLER = "The fixture checks project source and keeps all provider traffic local. "
PRESSURE_BODY = 7 * MIB
SCAN_GATE = """
from pathlib import Path
import time

from agent_dlp.proxy import request_handler
from tests.test_integration import addons

release = Path(__file__).with_name("release-scans")
original_scan = request_handler.scan_uncommitted


def scan(scanner, body, *args, **kwargs):
    if body is not None and len(body) == {body_size}:
        deadline = time.monotonic() + 16
        while not release.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("Pressure fixture did not reach admission capacity")
            time.sleep(0.02)
    return original_scan(scanner, body, *args, **kwargs)


request_handler.scan_uncommitted = scan
"""


@contextmanager
def hold_pressure_scans() -> Iterator[Path]:
    # Control scan timing without changing admission limits or simulating HTTP failures.
    with TemporaryDirectory(prefix="dlp02-") as directory:
        script = Path(directory, "pressure_addon.py")
        script.write_text(SCAN_GATE.format(body_size=PRESSURE_BODY), encoding="utf-8")
        local_services = test_integration.local_services

        def commands(*args: Any, **kwargs: Any) -> list[tuple[str, int, list[str]]]:
            entries = local_services(*args, **kwargs)
            for name, _, command in entries:
                if name == "mitmdump":
                    command[2] = str(script)
            return entries

        with patch.object(test_integration, "local_services", side_effect=commands):
            yield script.with_name("release-scans")


def request_body(size: int, *, padding: bool = False) -> tuple[ProviderCase, bytes]:
    case = provider_cases(CANARY)[0]
    base = json.dumps(case.body, separators=(",", ":")).encode()
    extra = size - len(base)
    if padding:
        return case, base + b" " * extra
    case.body["input"] += (FILLER * (extra // len(FILLER) + 1))[:extra]
    return case, json.dumps(case.body, separators=(",", ":")).encode()


def checked_request(services: RunningStack, case: ProviderCase, body: bytes) -> tuple[int, bool]:
    status, payload = services.request(case, body)
    return status, CANARY.encode() in payload


def verify_boundary(services: RunningStack, mode: Mode) -> dict[str, Any]:
    padding = mode == Mode.COMBINED
    accepted = checked_request(services, *request_body(MAX_BODY - 4096, padding=padding))
    oversize = checked_request(services, *request_body(MAX_BODY + 1, padding=padding))
    recovered = checked_request(services, *request_body(4096))
    if (accepted, oversize, recovered) != ((200, True), (413, False), (200, True)):
        raise RuntimeError(f"Unexpected boundary results: {accepted}, {oversize}, {recovered}")
    return {"statuses": [accepted[0], oversize[0], recovered[0]], "transport_padding": padding}


def verify_large_input(services: RunningStack) -> list[dict[str, int | float]]:
    measurements = []
    for size in (MIB // 4, MIB):
        case, body = request_body(size)
        started = time.monotonic()
        result = checked_request(services, case, body)
        forwarded = services.provider.requests()
        upstream = forwarded[-1][1] if forwarded else {}
        upstream_text = upstream.get("input", "")
        if result != (200, True) or FILLER not in upstream_text:
            raise RuntimeError(f"Large input failed fidelity check: {size} bytes, result {result}")
        measurements.append({"body_bytes": len(body), "seconds": time.monotonic() - started})
    return measurements


def settled_resources(services: RunningStack) -> dict[str, int]:
    stats_path = services.folder / "logs" / "dlp-stats.json"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if stats_path.is_file():
            resources = json.loads(stats_path.read_text(encoding="utf-8"))["resources"]
            if resources["overload_rejections"] and all(
                resources[key] == 0 for key in (
                    "scans_active", "scans_queued", "pending_scan_bytes",
                    "inflight_mapping_bytes", "restoration_snapshot_bytes",
                )
            ):
                return resources
        time.sleep(0.1)
    raise AssertionError("Missing overload telemetry or admission resources did not drain")


def release_after_rejections(
    requests: list[Future[tuple[int, bool]]], release: Path, expected: int,
) -> None:
    rejected = 0
    try:
        for request in as_completed(requests, timeout=15):
            if request.result() == (503, False):
                rejected += 1
            if rejected == expected:
                return
        raise RuntimeError(f"Expected {expected} admission rejections, received {rejected}")
    finally:
        release.touch()


def verify_pressure(services: RunningStack, release: Path) -> dict[str, Any]:
    clients = MAX_PENDING_SCAN_BYTES // PRESSURE_BODY + 1
    expected_rejected = clients - MAX_PENDING_SCAN_BYTES // PRESSURE_BODY
    barrier = Barrier(clients)
    case, body = request_body(PRESSURE_BODY, padding=True)

    def submit() -> tuple[int, bool]:
        barrier.wait(timeout=10)
        return checked_request(services, case, body)

    with ThreadPoolExecutor(max_workers=clients) as pool:
        requests = [pool.submit(submit) for _ in range(clients)]
        release_after_rejections(requests, release, expected_rejected)
        counts = Counter(request.result() for request in requests)
    accepted, rejected = counts[(200, True)], counts[(503, False)]
    if rejected != expected_rejected or accepted + rejected != clients:
        raise RuntimeError(f"Unexpected production-limit pressure results: {dict(counts)}")
    recovered = checked_request(services, *request_body(4096))
    if recovered != (200, True):
        raise RuntimeError(f"Protected request failed after overload: {recovered}")
    resources = settled_resources(services)
    verify_admission_metrics(resources, rejected)
    return {
        "body_bytes": PRESSURE_BODY, "clients": clients, "accepted": accepted, "rejected": rejected,
        "scan_timing_controlled": True, "transport_padding": True, "resources": resources,
    }


def verify_admission_metrics(resources: dict[str, int], rejected: int) -> None:
    for peak, limit, default in (
        ("scans_active_peak", "scans_active_limit", MAX_ACTIVE_SCANS),
        ("scans_queued_peak", "scans_queued_limit", MAX_QUEUED_SCANS),
        ("pending_scan_peak_bytes", "pending_scan_limit_bytes", MAX_PENDING_SCAN_BYTES),
    ):
        if not resources[peak] <= resources[limit] == default:
            raise RuntimeError(f"Unexpected production admission metrics: {resources}")
    if resources["overload_rejections"] != rejected:
        raise RuntimeError(f"Overload telemetry did not match HTTP 503 count: {resources}")
    if resources["pending_scan_peak_bytes"] + PRESSURE_BODY <= MAX_PENDING_SCAN_BYTES:
        raise RuntimeError(f"Pending scan bytes did not reach the tested admission boundary: {resources}")


def run(mode: Mode, *, pressure: bool) -> dict[str, Any]:
    with (
        hold_pressure_scans() if pressure else nullcontext() as release,
        running_stack(mode=mode) as services,
    ):
        report: dict[str, Any] = {"mode": mode.value, "boundary": verify_boundary(services, mode)}
        expected = 2
        if mode == Mode.COMBINED:
            report["large_input"] = verify_large_input(services)
            expected += len(report["large_input"])
        if release is not None:
            report["pressure"] = verify_pressure(services, release)
            expected += report["pressure"]["accepted"] + 1
        forwarded = services.provider.requests()
        if len(forwarded) != expected:
            raise RuntimeError(f"Expected {expected} provider requests, received {len(forwarded)}")
        if any(CANARY in json.dumps(body) for _, body in forwarded):
            raise RuntimeError("The mock provider received an unmasked marker")
    return report | {"provider_requests": expected}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=(Mode.DLP_ONLY.value, Mode.COMBINED.value), required=True)
    parser.add_argument("--pressure", action="store_true", help="Require a 503 under production admission limits")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = {"platform": platform.platform()} | run(Mode(args.mode), pressure=args.pressure)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()

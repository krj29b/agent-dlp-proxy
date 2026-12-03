"""Compare prompt size and prefix reuse through the isolated proxy stack (P2-04)."""

import argparse
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
import http.client
from importlib.metadata import distributions, version
import json
from pathlib import Path
import platform
from threading import Thread
import time
from typing import Any

from benchmarks.runner import ROOT, git_head_sha
from benchmarks.token_metrics import ESTIMATOR, prompt_units, read_usage, reduction, shared_prefix
from agent_dlp.config import Mode
from tests.test_integration import CANARY, MockProvider, ProviderCase, provider_cases, running_stack


WORKLOAD_REVISION = 1
SCHEMA_VERSION = 1
TURN_NAMES = ("initial", "stable_context", "growing_context", "edited_context")


def workload() -> tuple[tuple[ProviderCase, ...], ...]:
    log = "\n".join(f"INFO worker={i % 8} task=checksum status=ok attempt={i % 3}" for i in range(480))
    stable = f"Review this CI log. Synthetic fixture credential: {CANARY}\n\n{log}"
    turns = (
        (stable + "\n\nExplain the checksum job.",),
        (stable + "\n\nSummarize the worker assignments.",),
        (stable + "\n\nSummarize the worker assignments.", "The jobs finished successfully.", "Check for retries."),
        (stable.replace("attempt=0", "attempt=1", 1) + "\n\nSummarize the worker assignments.",
         "The jobs finished successfully.", "Check for retries."),
    )
    cases = provider_cases("")
    return tuple(tuple(_with_prompt(case, messages) for messages in turns) for case in cases)


def _with_prompt(case: ProviderCase, texts: tuple[str, ...]) -> ProviderCase:
    messages = [{"role": "assistant" if i % 2 else "user", "content": text} for i, text in enumerate(texts)]
    body = case.body.copy()
    if "contents" in body:
        body["contents"] = [
            {"role": "model" if i % 2 else "user", "parts": [{"text": text}]}
            for i, text in enumerate(texts)
        ]
    elif "input" in body:
        body["input"] = messages
    else:
        body["messages"] = messages
    return replace(case, body=body)


@dataclass(frozen=True)
class Session:
    provider: MockProvider
    request: Callable[[ProviderCase], tuple[int, bytes]]
    post_dlp_events: Callable[[], list[dict[str, Any]]]


@contextmanager
def loopback_session(
    mode: Mode | None, *, responder: Callable[[str, dict[str, Any]], tuple[str, bytes]] | None = None,
) -> Iterator[Session]:
    if mode is not None:
        with running_stack(mode=mode, token_fixture=responder is None, responder=responder) as services:
            yield Session(services.provider, services.request, services.events)
        return
    with MockProvider(quiet=True, token_fixture=responder is None, responder=responder) as provider:
        thread = Thread(target=provider.serve_forever, daemon=True)
        thread.start()
        try:
            yield Session(provider, lambda case: _direct_request(provider.server_port, case), list)
        finally:
            provider.shutdown()
            thread.join()


def _direct_request(port: int, case: ProviderCase) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request("POST", case.path, json.dumps(case.body), {"Content-Type": "application/json"})
        with connection.getresponse() as response:
            return response.status, response.read()
    finally:
        connection.close()


def _exchange(session: Session, case: ProviderCase) -> tuple[Mapping[str, Any], Mapping[str, Any], float]:
    previous = len(session.provider.requests())
    started = time.perf_counter_ns()
    status, raw = session.request(case)
    latency_ms = round((time.perf_counter_ns() - started) / 1_000_000, 3)
    if status != 200:
        raise RuntimeError(f"Synthetic provider request returned HTTP {status} for {case.path}")
    requests = session.provider.requests()[previous:]
    if len(requests) != 1 or requests[0][0] != case.path:
        raise RuntimeError(f"Expected one upstream request for {case.path}")
    return requests[0][1], json.loads(raw), latency_ms


def _measure_turns(session: Session, cases: Sequence[ProviderCase], mode: Mode | None) -> list[dict[str, Any]]:
    previous_original = previous_upstream = None
    rows = []
    for name, case in zip(TURN_NAMES, cases, strict=True):
        upstream, response, latency_ms = _exchange(session, case)
        if mode is not None and mode.dlp_enabled and CANARY in json.dumps(upstream):
            raise RuntimeError(f"Synthetic canary reached the upstream request for {case.path}")
        original_units, upstream_units = prompt_units(case.body), prompt_units(upstream)
        rows.append({
            "turn": name, "host": case.host, "path": case.path, "model": case.body.get("model", "gemini-2.5-flash"),
            "original": {"tokens": len(original_units), "prefix": shared_prefix(previous_original, original_units)},
            "upstream": {"tokens": len(upstream_units), "prefix": shared_prefix(previous_upstream, upstream_units)},
            "post_dlp": None, "post_compression": None,
            "net_reduction": reduction(len(original_units), len(upstream_units)),
            "compression_reduction": None, "latency_ms": latency_ms,
            "stub_usage": asdict(read_usage(case.path, response)), "cost_estimate_usd": None,
        })
        previous_original, previous_upstream = original_units, upstream_units
    _add_stage_results(rows, session, mode)
    return rows


def _add_stage_results(rows: list[dict[str, Any]], session: Session, mode: Mode | None) -> None:
    if mode is None:
        return
    if mode.dlp_enabled:
        path = rows[0]["path"]
        events = [event for event in session.post_dlp_events() if event["phase"] == "post_dlp" and event["path"] == path]
        for row, event in zip(rows, events, strict=True):
            row["post_dlp"] = {"tokens": event["tokens"], "prefix": event["prefix"]}
    if mode.uses_headroom:
        for row in rows:
            row["post_compression"] = row["upstream"]
            before = row["post_dlp"] or row["original"]
            row["compression_reduction"] = reduction(before["tokens"], row["upstream"]["tokens"])


def _headroom_version() -> str | None:
    environment = ROOT / ".venvs/headroom"
    locations = [str(folder) for folder in environment.glob("*/site-packages")]
    locations.extend(str(folder) for folder in environment.glob("lib/python*/site-packages"))
    return next((item.version for item in distributions(path=locations) if item.name == "headroom-ai"), None)


def run_token_cache() -> dict[str, Any]:
    cases = workload()
    modes: dict[str, list[dict[str, Any]]] = {}
    for mode in (None, *Mode):
        with loopback_session(mode) as session:
            modes[mode.value if mode is not None else "direct-stub"] = [
                row for turns in cases for row in _measure_turns(session, turns, mode)
            ]
    return {
        "schema_version": SCHEMA_VERSION, "workload_revision": WORKLOAD_REVISION,
        "source_commit": git_head_sha(), "python": platform.python_version(), "platform": platform.platform(),
        "architecture": platform.machine(), "mitmproxy": version("mitmproxy"),
        "headroom": _headroom_version(), "samples_per_route_and_mode": len(TURN_NAMES), "warmup_requests": 0,
        "estimator": ESTIMATOR, "usage_source": "loopback-stub", "live_cache_verified": False,
        "headroom_profile": "offline, stateless, response cache disabled, Kompress disabled",
        "modes": modes,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write the sanitized JSON report to this file.")
    args = parser.parse_args(argv)
    report = json.dumps(run_token_cache(), indent=2) + "\n"
    if args.output is None:
        print(report, end="")
    else:
        args.output.write_text(report, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

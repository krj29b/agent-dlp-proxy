"""Offline DLP qualification. Emit measurements only, never payloads or mappings."""

import argparse
from collections.abc import Callable, Iterator
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import time
import tracemalloc
from typing import Any

from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.identity import detector_identity
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import MAX_BODY, dump, restore_json
from agent_dlp.dlp.types import resolve_spans
from benchmarks.corpus import CLEAN_SNIPPET
from benchmarks.profile import StageSample, _git_head_sha, measure_stage, summarize_samples


KINDS = ("clean", "secret", "pii", "mixed")
type Row = dict[str, Any]


@dataclass(frozen=True)
class Fixture:
    body: bytes
    expected: frozenset[str]
    occurrences: int

    def verify(self, content: bytes, mapping: dict[str, str]) -> None:
        if frozenset(mapping.values()) != self.expected or len(mapping) != len(self.expected):
            raise ValueError("unexpected synthetic detections")
        if sum(content.count(key.encode()) for key in mapping) != self.occurrences:
            raise ValueError("wrong number of replacements")
        if dump(restore_json(json.loads(content), mapping)) != self.body:
            raise ValueError("synthetic round trip failed")


def fixture(kind: str, kib: int, index: int = 0) -> Fixture:
    """One cacheable leaf of unique code with up to 256 repeated canary groups."""
    if kind not in KINDS or not 1 <= kib <= MAX_BODY // 1024:
        raise ValueError("unsupported workload or size")
    suffix = hashlib.sha256(str(index).encode()).hexdigest()[:16]
    email = f"synthetic.profile.{suffix}@example-corp.internal"
    token = "sk-proj-" + suffix + "SYNTHETIC0000000000000000000000"
    values = {"clean": (), "secret": (token,), "pii": (email,), "mixed": (email, token)}[kind]
    prefix = f"# sample {index} "
    copies = min(256, max(1, kib // 4))
    code = CLEAN_SNIPPET.replace("\n", " ")
    unit = " ".join((*values, code))
    size = kib * 1024 - len(dump({"input": ""})) - len(prefix)
    padding = size - copies * len(unit)
    text = prefix + unit * copies + (code * (padding // len(code) + 1))[:padding]
    return Fixture(dump({"input": text}), frozenset(values), copies * len(values))


def _stage(name: str, run: Callable[[], Any], samples: int, size: int) -> Row:
    # Separate instrumented pass: tracing can substantially change detector timing.
    peak = measure_stage(run, 120, track_memory=True)
    trials = [measure_stage(run, 120) for _ in range(samples)]
    if any(t.outcome != "ok" for t in (peak, *trials)):
        raise RuntimeError(f"stage failed or exceeded time budget: {name}")
    stats = summarize_samples(trials, size)
    stats["tail_percentiles_reliable"] = samples >= 100
    stats["tail_note"] = "" if samples >= 100 else "below 100 samples, indicative only"
    stats["peak_alloc_kib"] = peak.peak_alloc_kib
    return {"metric": name, **stats}


def stages(case: Fixture, samples: int) -> Iterator[Row]:
    """Isolate layer costs and compare warm sanitization to the complete uncached path."""
    if tracemalloc.is_tracing():
        raise RuntimeError("run in a fresh interpreter without allocation tracing")
    size = len(case.body)
    payload = json.loads(case.body)
    text = payload["input"]
    scanner = Scanner(Policy())
    clean, mapping = scanner.sanitize(payload, commit=False)
    case.verify(dump(clean), mapping)
    yield _stage("json_parse", lambda: json.loads(case.body), samples, size)
    spans = []
    for name, detect in scanner._configured_layers(text):
        spans.extend(detect())
        yield _stage(name, detect, samples, size)
    yield _stage("overlap", lambda: resolve_spans(text, spans, scanner.policy.allow_terms), samples, size)
    yield _stage("cached_sanitize", lambda: scanner.sanitize(payload, commit=False), samples, size)
    yield _stage("serialize", lambda: dump(clean), samples, size)
    yield _stage("restore", lambda: restore_json(clean, mapping), samples, size)

    def uncached() -> None:
        fresh = Scanner(Policy())
        masked, _ = fresh.sanitize(json.loads(case.body), commit=False)
        dump(masked)

    yield _stage("fresh_request", uncached, samples, size)


def distribution(metric: str, values: list[float]) -> Row:
    stats = summarize_samples([StageSample("ok", value, 0) for value in values])
    return {
        "metric": metric, "tail_percentiles_reliable": len(values) >= 100,
        **{k: stats[k] for k in ("ok", "p50_ms", "p95_ms", "p99_ms", "max_ms")},
    }


def save(folder: Path, suite: str, rows: list[Row]) -> None:
    meta = {
        "detector": detector_identity().to_dict(),
        "schema_version": 1, "suite": suite, "commit": _git_head_sha(),
        "platform": platform.platform(), "machine": platform.machine(),
        "python": platform.python_version(), "logical_cpus": os.cpu_count(),
        "cpu_clock_resolution_ms": round(time.get_clock_info("process_time").resolution * 1000, 7),
        "thread_clock_resolution_ms": round(time.get_clock_info("thread_time").resolution * 1000, 7),
    }
    lines = [
        f"# {suite} measurements", "", *(f"- {k} = {v}" for k, v in meta.items()), "",
        "Times in milliseconds. Tails below 100 samples are indicative. A dash means unmeasured.", "",
        "| Workload | Metric | n | p50 | p95 | p99 | Max | CPU p50 | Peak KiB |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    columns = ("workload", "metric", "ok", "p50_ms", "p95_ms", "p99_ms", "max_ms", "cpu_p50_ms", "peak_alloc_kib")
    lines.extend("| " + " | ".join(str(row.get(k, "-")) for k in columns) + " |" for row in rows)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{suite}.json").write_text(json.dumps({**meta, "rows": rows}, indent=2) + "\n", encoding="utf-8")
    (folder / f"{suite}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--kib", type=int, nargs="+", default=[4, 64, 256, 1024, 4096, 8192])
    parser.add_argument("--kind", choices=KINDS, nargs="+", default=KINDS)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("samples must be positive")
    rows = [
        {"workload": f"{kind}/{kib}KiB", **row}
        for kib in args.kib for kind in args.kind
        for row in stages(fixture(kind, kib), args.samples)
    ]
    save(args.out, "stages", rows)


if __name__ == "__main__":
    main()

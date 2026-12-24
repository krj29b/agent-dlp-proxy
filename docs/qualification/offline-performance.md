# Offline DLP performance qualification

The [2026-12-24 repeat](evidence/2026-12-24/proxy-qualification.md#performance-and-integration) covers the modular proxy at `11c49dc`. The [Windows and Linux baseline](evidence/2026-12-21/offline-performance.md) includes the measured costs, follow-up decisions and the separate v0.10.0 DLP-02 checks.

Use the project runtime from the repository root. These commands use synthetic data, the default deterministic scanner and no provider API. Run one command at a time on an idle machine. Do not start a proxy. The queue benchmark temporarily instruments the worker function in its own process.

```bash
python -m benchmarks.qualification --out .build/small --samples 100 --kib 64
python -m benchmarks.qualification --out .build/large --samples 3 --kib 2048
python -m benchmarks.queue_profile --out .build/small --samples 5 --kib 64
python -m benchmarks.queue_profile --out .build/large --samples 3 --kib 2048 --concurrency 1 8
python -m benchmarks.scope_profile --out .build --samples 200
```

The [manual workflow](../../.github/workflows/performance-qualification.yml) runs the same matrix on Windows and Linux. Each command writes a JSON report and a Markdown table. Use separate directories for different runs. Record the exact commit, OS, CPU, interpreter, dependency lock and any load on the machine. Run from a clean checkout. Reported clock resolution comes from Python. Short CPU intervals can round to zero, particularly on Windows.

## Stages

The default size sweep covers 4, 64, 256, 1024, 4096 and 8192 KiB. Choose one or more using `--kib`, and select `--kind clean secret pii mixed` as needed. Each request has one ASCII input leaf with repeated synthetic code. The marker density is one group per 4 KiB up to 256 groups. Repetitions share values, so this measures repeated replacements rather than vault cardinality. Exact byte size includes JSON framing.

- `json_parse` and `serialize` measure parsing and serialization.
- `secrets`, `pii` and `policy` run the configured detectors independently. The default policy has no custom patterns.
- `overlap` resolves precomputed candidates. `cached_sanitize` includes the JSON walk, cache lookup, masking and placeholder generation. `restore` restores the resulting object.
- `fresh_request` constructs a new scanner, parses, sanitizes without committing and serializes. It excludes admission and network work. The isolated stages overlap with this measurement. Do not add their percentiles.

Each stage has a separate traced invocation before the timed trials. Peak KiB covers new Python allocations during that invocation, including the output. It excludes previously allocated inputs and cannot establish process RSS or native memory limits. CPU times use the process clock. Throughput uses the original body size. An exception, a stage taking over 120 seconds on return, unexpected replacements or an inexact round trip invalidates the run.

## Comparing clean scans

Before expanding detector coverage, collect at least three independent stage reports per revision on the same controlled machine. Alternate baseline and candidate runs with matching workloads, Python, dependencies and machine load. Use at least 100 samples per run for each clean size, including a representative multi-MiB input for changes affecting large requests. A short run can use `--kind clean --kib 64 --samples 100`. Give each run its own output directory.

```bash
python -m benchmarks.qualification_compare --controlled-runner \
  --baseline a1/stages.json a2/stages.json a3/stages.json \
  --candidate b1/stages.json b2/stages.json b3/stages.json
```

The comparison requires all clean stages, matching recorded environments and sample counts, and a single known commit in each set. The flag attests to matching hardware, load, dependencies and independent runs, which the reports alone cannot establish. The check rejects identical files. Keep the fixture constant and rebaseline if its definition changes.

- Clean fresh-request p95 uses the existing [timing budget](performance-regressions.md) of 10% or 0.25 ms, whichever is larger.
- The initial peak Python allocation budget for each clean stage is 10% or 64 KiB, whichever is larger. The absolute floor avoids treating small allocator changes as significant on stages with very low peaks.
- For each metric, compare the fastest or lowest candidate against the highest baseline and the highest candidate against the lowest baseline. Fail when the whole observed change range exceeds the tolerance, pass when the entire range fits, and repeat ambiguous trials. Exit codes are 0 for pass, 1 for a regression and 2 for inconclusive or incompatible evidence.

Use the controlled result for review before merging detector changes. Hosted timings are descriptive. The normal PR gate checks the synthetic outcomes, reporting, admission and cleanup invariants and comparison logic without relying on runner speed.

## Concurrent requests

Each sample is a burst, with one unreported warmup burst per scenario. The default levels are 1, 2, 4, 8, 16, 24 and 25. An individual accepted request contributes one observation. Cold requests use distinct inputs on a fresh scanner. Warm requests prefill the same scanner with those exact inputs. The harness checks cache hits and misses, the expected rejection count, resource release and restoration outside timed intervals.

`total` starts when a request coroutine begins and ends when the scan returns. It includes admission wait, worker dispatch, worker wall time and completion scheduling. `worker_cpu` uses the worker thread clock and overlaps worker wall time. The admission interval includes slot acquisition even without contention. The worker parses and sanitizes the body. Provider traffic, Headroom, streaming and session maintenance are outside this measurement.

The burst schedules every request before the first worker result is consumed. The existing active, queued and byte budgets bound admission. With 25 small requests the 25th should be rejected. Rejections are reported separately and excluded from latency. For example, 5 bursts of 25 contribute 120 accepted latencies and 5 rejections per cache condition. Latencies within a burst are correlated. Treat tails based on few bursts as exploratory even when the observation count exceeds 100.

## Session sweeps

The fixture creates a temporary private registry, one synthetic mapping per scope and a real proxy addon. Each sweep starts with 1, 16, 64 or 256 vaults. In `live` all records exist. In `one_deleted` one registry record disappears just before each sweep. The harness verifies the surviving scope set and absence of deleted mappings, then replenishes the registry. Creation, deletion, verification and the first warmup sweep are outside the samples.

`sweep` measures synchronous blocking in the full cleanup call. `callback_delay` measures time until an already scheduled callback runs on the same event loop, including the measured operation. The 1 ms investigation threshold at 64 or 256 scopes triggered the [coalescing follow-up](evidence/2026-12-21/offline-performance.md#coalesced-session-checks).

The `burst` workload measures one live registry check and timer scheduling per iteration after warmup. It excludes scanning, network traffic and response checks. After the burst, the fixture deletes one record and waits without issuing requests. Each `idle` row reports a single observation from deletion to the next completed sweep, including scheduling delay. Repeat runs to sample other timer phases. The fixture verifies the exact surviving vaults and absence of deleted mappings. See [ADR-006](../development/adr/ADR-006-session-scoped-vault-isolation.md) for revocation guarantees.

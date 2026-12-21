# Detector, admission and session baselines

On 2026-12-21, [qualification run 50704319324](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50704319324) measured `c8bfcb9762da2808cb4f03f12ccc1d047081d593`. Both GitHub-hosted runners reported four logical CPUs. [Linux x64](linux.json) used Python 3.12.15 and [Windows Server 2025 x64](windows.json) used Python 3.12.10. The JSON files preserve all 196 rows per runner, grouped by artifact path with shared metadata. The [workflow](../../../../.github/workflows/performance-qualification.yml) installed the locked DLP runtime. See the [method and comparison rules](../../offline-performance.md) for reproduction.

## Detector performance (F10)

The strongest candidate for a prefilter experiment is the clean-input detector path. Secret and PII scans dominated the isolated stage measurements on both hosts. Test required-literal prefilters against the conformance and accuracy suites before considering adoption. Require identical resolved spans and at least 10% lower cold-scan latency on controlled multi-MiB clean code. The current run establishes the baseline only.

| Clean workload | Host | Samples | Fresh p50 ms | Fresh p95 ms | Secret p50 ms | PII p50 ms | Fresh peak KiB |
|---|---|---:|---:|---:|---:|---:|---:|
| 64 KiB | Linux | 100 | 23.46 | 24.11 | 9.05 | 13.00 | 211.49 |
| 64 KiB | Windows | 100 | 38.63 | 41.07 | 14.16 | 23.66 | 227.35 |
| 2 MiB | Linux | 3 | 756.76 | — | 296.30 | 418.42 | 6659.67 |
| 2 MiB | Windows | 3 | 1185.92 | — | 434.22 | 721.68 | 7171.77 |

The 2 MiB clean request allocated about 3.25 times the input size on Linux and 3.50 times on Windows at the traced peak. Each peak comes from a single separate invocation. The large-input sample count is too small to characterize the tail.

## Detector prefilters (F06 and F07)

Local Windows Python 3.12 experiment on the feature branch based on `ee2b862`. Each pair alternated which variant ran first. Both used the same `benchmarks.qualification.fixture("clean", kib)` body. The baseline called every registered scanner in order, preserving earlier guards. The candidate used the same scanners with the new registry checks. Timing covered fresh scanner construction, JSON parsing, sanitization with `commit=False` and serialization. Each result had to equal the original body with an empty mapping.

| Size | Pairs | Baseline median ms | Filtered median ms | Reduction |
|---|---:|---:|---:|---:|
| 64 KiB | 100 | 52.09 | 8.17 | 84.3% |
| 2 MiB | 20 | 1734.95 | 267.25 | 84.6% |

The large clean fixture passed the 10% median improvement threshold. The repeated code lacks assignment key fragments, periods and qualifying digit pairs. A 64 KiB control replaced the prefix `# sample 0 ` with `# key. 123 ` to trigger every new check. Across 20 pairs the medians were 54.58 and 53.74 ms, a 1.5% difference too small to claim a benefit. These local medians do not establish tail latency, cross-platform budgets or a typical speedup on real repositories.

Ordered raw spans matched the original implementation across 157 synthetic inputs. Differential tests compare raw and resolved spans with both policy switches enabled and disabled, including individually separated card digits, Unicode digits and assignment keys. The version-one detector digest stayed unchanged.

## Admission and concurrency (F10)

Five bursts of 24 mixed 64 KiB inputs yielded 120 observations for each cache condition. Cold admission delays were substantial at capacity. The 25-request control consistently rejected one request per burst and released all capacity. The checks verified masking, restoration and the expected cache counters.

| Host | Cache | Admission p95 ms | Worker CPU p50 ms | Total p95 ms |
|---|---|---:|---:|---:|
| Linux | Cold | 492.86 | 23.77 | 574.31 |
| Linux | Warm | 7.66 | 0.37 | 10.06 |
| Windows | Cold | 858.12 | 46.88 | 980.21 |
| Windows | Warm | 15.54 | Below clock granularity | 20.51 |

For three bursts of eight mixed 2 MiB requests, median total cold latency was 5.67 seconds on Linux and 9.61 seconds on Windows. The corresponding warm medians were 57 and 95 ms. These measurements cover the local scan path. The synthetic repetition pattern does not establish a cache hit rate for real agents.

## Session maintenance (F09)

Each cell is p95 in milliseconds over 200 sweeps. The callback was ready before the synchronous sweep began.

| Scopes | Linux live | Linux callback | Linux one deleted | Windows live | Windows callback | Windows one deleted |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.011 | 0.013 | 0.020 | 0.086 | 0.103 | 0.127 |
| 16 | 0.164 | 0.167 | 0.193 | 0.713 | 0.722 | 0.839 |
| 64 | 0.632 | 0.636 | 0.658 | 3.166 | 3.177 | 3.031 |
| 256 | 2.526 | 2.531 | 2.574 | 10.731 | 10.743 | 11.307 |

Windows exceeded the 1 ms investigation threshold at 64 scopes and both hosts exceeded it at 256. This baseline retains the original synchronous behavior.

### Coalesced session checks

Local Windows 10 AMD64, Python 3.12.15, four logical CPUs, F09 working tree based on `a3e4842`. Run `python -m benchmarks.scope_profile --out .build/f09 --samples 200`. The table compares operations within this run. Timing columns are p95 in milliseconds over 200 samples except for one idle deletion per size.

| Vaults | Full live sweep | Full callback delay | Current check and timer | Burst callback delay | Idle cleanup lag |
|---:|---:|---:|---:|---:|---:|
| 1 | 0.170 | 0.189 | 0.130 | 0.140 | 473.9 |
| 16 | 2.097 | 2.111 | 0.157 | 0.171 | 486.9 |
| 64 | 7.751 | 7.783 | 0.130 | 0.139 | 498.9 |
| 256 | 30.299 | 30.328 | 0.186 | 0.202 | 518.9 |

Current checks stayed below 1 ms at p95 across all sizes. The periodic full sweep still blocks the event loop when it runs. The 500 ms interval trades less frequent blocking for delayed retirement of idle vaults. The observed 518.9 ms includes the sweep and scheduling delay. Immediate request and response checks enforce revocation independently. These measurements exclude the per-chunk cost of streaming revocation checks and do not establish end-to-end latency.

## DLP-02 release check

The [v0.10.0 release](https://github.com/krj29b/agent-dlp-proxy/releases/tag/v0.10.0) points to `b56590e09d5c710ed790963e524fa2fbec25dcb9`. The [hosted workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50701488628) ran the release tag on Linux x64 and macOS ARM64. The Windows x64 check used the already [verified public archive](../../release-evidence.md#v0100-release-verification) with Python 3.12.15. All runs used the pinned runtime and synthetic loopback providers.

Both modes on each platform produced HTTP 200, 413 and 200 for the boundary and recovery sequence. With worker timing controlled, four of five concurrent 7 MiB requests were accepted and one received HTTP 503. Each test verified recovery and matched admission telemetry against the production limits. The combined fixture also restored token-bearing requests of 256 KiB and 1 MiB. The larger transport-padding cases exercise byte limits separately from detector cost.

The Linux run included three trials per mode, each with three 60-second sustained windows. The following counts cover the sustained windows only. The peak memory figures cover all measured phases of each trial.

| Mode | Restored by trial | Highest sampled memory per trial (MiB) | Unmasked markers |
|---|---|---|---:|
| DLP-only | 1,308 / 1,296 / 1,296 | 224.32 / 254.70 / 216.16 | 0 |
| Combined | 144 / 144 / 144 | 1,245.38 / 1,245.09 / 1,245.20 | 0 |

All trials stayed within the 1,536 MiB fixture limit. Combined traffic was paced to stay within the local Headroom rate limit. The counts cannot establish relative throughput or cost. Only Linux ran the sustained workload in this refresh.

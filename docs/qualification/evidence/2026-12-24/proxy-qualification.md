# Modular proxy qualification, 24 December 2026

This record covers the runtime at [`11c49dc`](https://github.com/krj29b/agent-dlp-proxy/commit/11c49dc99436d58cc923b51f53a583010cda5f8c) after the stream diagnostics change. [PR #145](https://github.com/krj29b/agent-dlp-proxy/pull/145) extended the probe and CLI tests at `6aa3cac` and merged as `ff9f526`. The two trees match. The PR left runtime code and dependency locks unchanged. Repeat affected checks if those inputs change before release.

## Resource limits and recovery

[Hosted DLP-02](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51477657586) passed on Linux and macOS. GitHub assigned no macOS runner on the first attempt. The individual job passed on retry. Local Windows checks used the same [boundary and pressure harness](../../../../benchmarks/dlp02.py) with `--pressure` in both modes.

On all three platforms, DLP-only and combined returned HTTP 200, 413 and 200 across the boundary sequence. With scan timing controlled, four of five concurrent 7 MiB requests entered the scanner. The fifth received HTTP 503 at a peak of 28 MiB against the 32 MiB pending limit. Recovery succeeded. This test exercises admission policy under a deliberate hold. Actual concurrency depends on arrival timing.

Linux ran three repetitions per mode with three 60-second load windows per repetition.

| Mode | Successful requests in load windows | Successful requests across all phases |
| --- | ---: | ---: |
| DLP-only | 3,888 | 3,906 |
| Combined | 432 | 450 |

The totals include warmup, session recycling and near-limit requests. Both declared and chunked oversize cases returned 413. No unmasked canary reached the fixture. The separate controlled admission phases recorded 356 successful requests and 436 overload responses. Recovery returned 200 after each phase. Resource peaks stayed within configured limits and in-flight state returned to zero.

## OpenCode stream completion

Two runs of the [isolated Docker probe](../../../development/dockerized-tests.md#opencode-file-read-and-follow-up) exercised OpenCode 2.4.5 on Linux x64 against a scripted Responses provider. Each run used seven fresh sessions. One was direct and each protected mode used three framing conditions. All 14 sessions completed the read and same-session follow-up with the expected answers and three provider requests per session.

Each cell counts transport errors after the required SSE terminal marker per three requests in one session. Both runs produced the same counts.

| Mode | Default framing | Immediate final HTTP chunk | Final chunk delayed one second |
| --- | ---: | ---: | ---: |
| DLP-only | 0 | 0 | 3 |
| Combined | 1 | 1 | 3 |

The proxy counters agreed with the fixture's independent error-hook observations. Cleanup completed with zero premature disconnects, mapping misses or restoration fallbacks. Treat counts as timing-dependent. Verify client answers separately from the marker state. This experiment provides no live provider, model quality or cost evidence.

## Performance and integration

The [offline run](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51477661516) produced 208 rows each on Windows and Linux. All stage rows reported zero errors and timeouts. At 256 live scopes, the full sweep still exceeded the [1 ms investigation threshold](../../offline-performance.md) on both hosts. The burst measurement times a current-session check and scheduling.

| Platform | Full sweep p95 | Burst current check p95 |
| --- | ---: | ---: |
| Linux | 3.2088 ms | 0.0183 ms |
| Windows | 12.2011 ms | 0.0590 ms |

The hosted machines provide descriptive timings. A release-to-release regression claim requires a [controlled comparison](../../performance-regressions.md#controlled-timing-comparison).

[PR CI](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51479750550) passed full-stack integration and the upgrade matrix. The Windows quality gate ran 350 tests with three skips and measured 90.47% core and 86.38% overall branch coverage. The new file-based `inspect` test checked both output channels for a detected synthetic secret and filename with valid and malformed input in text and JSON modes.

The first local Windows integration run passed 28 of 29 tests. The combined OpenCode gateway case timed out waiting for the HTTP response. Two isolated repeats passed with the same 20-second timeout. The cause remains unconfirmed. Keep this failure visible when reviewing the frozen candidate.

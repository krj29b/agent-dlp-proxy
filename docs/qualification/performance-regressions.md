# Performance regression qualification

See [offline performance qualification](offline-performance.md) for detector allocations, cold request timing, scan admission, and session sweeps.

PR CI runs the deterministic smoke check through `test_dlp.py`. It compares every phase in the fixed P2 corpus with [baseline revision 1](../../benchmarks/regression-baseline.toml) and requires all samples to succeed with the expected redaction count. A short stability run checks concurrent isolation, stream cleanup, addon fault handling, bounded logs, and lifecycle locking. Existing accuracy, protocol, and coding-task suites provide independent correctness checks. Review corpus or budget changes with the evidence for the new baseline.

The [December 5, 2026 Windows measurement archive](evidence/2026-12-05/README.md) contains DLP-02 loopback latency, throughput, and working-set results and DLP-11 detector accuracy and scanner timings. The [Audit 004 evidence index](audit-004-evidence.md) links those measurements to the other findings and records the remaining checks.

## Controlled timing comparison

On one dedicated machine, alternate fresh baseline and candidate processes with the same Python and dependency versions, machine settings, and benchmark arguments. Save each trial to its own directory. Run at least three independent trials per revision, each with 30 or more warm samples.

```sh
python -m benchmarks.runner --samples 30 --warmup 3 --output-dir trial-a1
python -m benchmarks.regression --controlled-runner \
  --baseline trial-a1/benchmark-results.json --baseline trial-a2/benchmark-results.json --baseline trial-a3/benchmark-results.json \
  --candidate trial-b1/benchmark-results.json --candidate trial-b2/benchmark-results.json --candidate trial-b3/benchmark-results.json
```

The evaluator requires matching report schemas, corpus manifests, environments, and benchmark configurations. The warm p95 budget is the greater of 10% of baseline median p95 and 0.25 ms. Each workload's observed change spans the fastest candidate minus the slowest baseline through the slowest candidate minus the fastest baseline. A range entirely beyond the budget fails. A range within the budget passes, and a range that crosses the budget is inconclusive. These are observed ranges. The runner flag attests to conditions outside the report, such as machine load and identical dependencies.

Exit codes are `0` for `PASS`, `1` for `FAIL`, `2` for `INCONCLUSIVE`, and `3` for `NOT_RUN`. Memory, throughput, p99, and live provider quality retain the reporting and review process in their respective suites. The timing evaluator runs separately from mandatory PR checks.

## Span resolver evidence

On 2026-11-30, a Windows Python 3.12 component profile attributed 311 ms cumulatively to detector work across five calls in the profiler workload. The representative workload did not make the span resolver a top hotspot. A dense disjoint-span fixture exposed the resolver's repeated full-list scans. The change checks only the two neighbors at the insertion point and preserves the original ranking and greedy acceptance. Differential tests compare the results against the previous algorithm with invalid, allowlisted, tied, and overlapping spans.

Median milliseconds per resolve, five alternating trials with three calls per trial on the same Windows machine. The input used `n` disjoint `Span(i * 2, i * 2 + 1, "SECRET", 90)` instances and no allowlist. The baseline was `b0148a0`.

| Spans | Baseline (ms) | Candidate (ms) |
| --- | ---: | ---: |
| 32 | 0.0674 | 0.0217 |
| 128 | 0.6982 | 0.0854 |
| 512 | 10.1634 | 0.3589 |
| 2,048 | 161.3650 | 1.5502 |

This isolates the resolver on a synthetic dense workload. Insertion into Python lists can still move existing elements. Representative end-to-end proxy timing and release soak evidence remain separate. See the [protocol compatibility matrix](protocol-compatibility.md) for verified transport scope.

An exploratory run on the development machine used three interleaved trials per revision and 30 warm samples per trial. Four of seven workload ranges fit the warm p95 budget, three crossed it, and none stayed entirely beyond it. The result was inconclusive overall. Other verification was running on the machine, so this run does not qualify as controlled release evidence.

# Latency, Throughput, and Resource Profile (`P2-03`)

- **Git SHA:** `d5504871e64042ddd13b7e44a73a9789e9ef733f`
- **Python / Platform:** `3.12.15` on `Windows-10-10.0.19045-SP0`
- **Memory metric:** psutil.Process.memory_info().rss (includes shared pages) (before: `23768.0 KiB`, after: `24460.0 KiB`)
- **Readiness:** cold init `0.3546 ms` (peak alloc `4.79 KiB`), warm `0.0302 ms`
- **SSE stages (405 B, 14 chunks):** TTFB p50 `0.0377 ms`, complete p50 `0.1736 ms`

## Payload Size Sweep (Sanitize vs. Restore)

| Size (KiB) | Sanitize p50 (ms) | Sanitize p95 (ms) | Sanitize B/s | Peak Alloc (KiB) | Restore p50 (ms) |
| --- | --- | --- | --- | --- | --- |
| 1 | 0.7313 | 1.3022 | 1093246.19 | 5.88 | 0.0201 |
| 16 | 10.4211 | 12.2184 | 1572938.24 | 59.12 | 0.1141 |
| 64 | 42.6854 | 53.317 | 1510539.87 | 230.54 | 0.4105 |
| 256 | 165.5617 | 240.4702 | 1553552.55 | 917.92 | 2.4232 |

## Concurrency Sweep (16 KiB Payload)

| Workers | Samples (OK/Err/TO) | Batch p50 (ms) | Batch p95 (ms) | Aggregate B/s |
| --- | --- | --- | --- | --- |
| 1 | 40/0/0 | 10.4979 | 17.4262 | 1448994.29 |
| 2 | 40/0/0 | 10.677 | 13.7553 | 2976248.56 |
| 4 | 40/0/0 | 11.3521 | 22.7304 | 5140510.93 |
| 8 | 40/0/0 | 11.9023 | 20.5303 | 10188841.5 |

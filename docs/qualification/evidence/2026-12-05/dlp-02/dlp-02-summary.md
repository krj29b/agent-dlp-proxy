# DLP-02 Windows loopback measurements

The measured workload stayed beneath the pilot memory threshold and released its logical DLP resources. Full release qualification remains open for near-limit body sizes, sustained admission overload, and long-duration memory and vault churn.

## End-to-end performance

Each timing starts before HTTP CONNECT and TLS and ends after reading the response body. Each request opens a fresh connection through mitmdump to an isolated local mock. Combined mode also includes Headroom. Values are the medians of the three run-level statistics. Latencies include only responses that contained the restored marker. Throughput divides successful responses by the full phase duration.

| Workload | Mode | Restored / attempted | Median latency | p95 latency | Successful requests/s |
| --- | --- | ---: | ---: | ---: | ---: |
| 17,006-byte JSON, one client | DLP-only | 72/72 | 38.0 ms | 49.3 ms | 24.39 |
| 17,006-byte JSON, one client | Combined | 72/72 | 51.1 ms | 73.6 ms | 17.27 |
| 273,006-byte declared-length JSON, eight clients, first window | DLP-only | 72/72 | 1.18 s | 1.67 s | 4.99 |
| 273,006-byte declared-length JSON, eight clients, first window | Combined | 72/72 | 1.35 s | 1.43 s | 4.80 |
| 273,006-byte chunked JSON, eight clients, first window | DLP-only | 72/72 | 1.29 s | 1.77 s | 4.96 |
| 273,006-byte chunked JSON, eight clients, first window | Combined | 55/72 | 1.20 s | 1.33 s | 4.59 |
| 17,005-byte SSE request, one client | DLP-only | 72/72 | 40.6 ms | 82.8 ms | 20.48 |
| 17,005-byte SSE request, eight clients | DLP-only | 72/72 | 244.6 ms | 815.6 ms | 11.29 |

Across all measured phases excluding warmup and the follow-up checks, DLP-only restored 504/504 requests. Combined mode restored 230/504, with 274 HTTP 429 responses before those requests reached the mock provider. The proxy recorded zero DLP admission rejections. Headroom's installed OpenAI Responses handler can return HTTP 429 from its own rate limiter. The harness recorded status codes and upstream counts, so the exact limiter reason was not captured.

A separate combined-mode run on a fresh stack measured the SSE phases without preceding large JSON windows. It restored 48/48 requests, with no HTTP 429 responses. The serial phase measured 50.0 ms median, 76.9 ms p95, and 15.37 successful requests/s. With eight clients, it measured 267.8 ms median, 352.8 ms p95, and 24.77 successful requests/s. Each phase had 24 requests.

## Memory and cleanup

| Peak or range across the three trials | DLP-only | Combined |
| --- | ---: | ---: |
| Process-tree working-set peak | 121.46–122.34 MiB | 1,257.12–1,258.11 MiB |
| Peak during declared-length phases | 111.59–114.00 MiB | 1,256.28–1,257.96 MiB |
| Peak during chunked phases | 120.31–122.27 MiB | 1,256.88–1,258.11 MiB |
| Idle phase peak | 86.87–86.96 MiB | 1,132.48–1,133.52 MiB |
| Recovery phase peak | 121.46–122.34 MiB | 1,253.08–1,255.10 MiB |
| Highest pending scan bytes | 1,911,042 | 2,184,048 |
| Highest active scans | 7 | 8 |

The maximum within-trial working-set spread after warmup was 32.45 MiB for DLP-only and 53.97 MiB for combined mode. All trials stayed under the 1,536 MiB sampling stop threshold and the 128 MiB post-warmup tolerance. Working sets stayed above the initial idle level during the short recovery window.

All six trials had zero queued scans at peak and zero active scans, queued scans, pending bytes, in-flight mapping bytes, restoration snapshot bytes, and vault bytes in the last recorded stats. The highest in-flight mapping, snapshot, and vault counters were 592, 74, and 80 bytes respectively. Each fresh protected follow-up restored its marker and the clean follow-up returned HTTP 200. No synthetic original was observed at the mock provider.

## Envelope and provenance

- Source checkout `d5504871e64042ddd13b7e44a73a9789e9ef733f`, project version 0.6.1. The pending PII benchmark edits were present and do not enter the loopback implementation.
- Windows 10 build 19045, 4 logical CPUs, 32,696 MiB host RAM. Proxy Python 3.12.15, mitmproxy 12.3.1, psutil 7.2.2. Headroom Python 3.11.17, Headroom 0.45.0.
- Three fresh stacks per mode with compatible routing and synthetic OpenAI Responses traffic. Each trial had four warmups, seven 24-request windows, and a four-second recovery window, followed by session close and follow-up checks. DLP-only trials took 36–40 seconds and combined trials took 48–67 seconds.
- Working sets were sampled every 100 ms from launched service processes and descendants, with duplicate PIDs excluded. Shared pages may appear in multiple processes. The driver and mock provider are outside the totals. A sample above the 1,536 MiB threshold or a run beyond the 150-second limit would stop scheduling new batches.
- Lockfile SHA-256 values were `14005e1b2c35aba011178999afbe09908f91989cab952379823a3279a244b997` for `constraints/dlp.txt`, `6f34ae2774f7f0193a0eb4beabf7bfff06ed302f7170281a03ff4f16d55efbaa` for `constraints/headroom.txt`, and `1d552ea5b32835d74c5e6c0ae517668b4f7ef4542ab98c6c177b960432424619` for `uv.lock`.

The working-set run covered requests up to approximately 267 KiB encoded and eight concurrent clients. It did not reach the 8 MiB request boundary or exercise measured DLP queue overload, long-duration steady state, or vault eviction.

Five focused admission, budget, cancellation, and body-size unit tests passed. Three loopback integration tests passed for concurrent session isolation, stalled-provider timeout cleanup, and parallel streaming with disconnect and telemetry failures. These checks ran separately from the timed workload.

[DLP-only metrics](dlp-02-dlp-only.json) · [Combined metrics](dlp-02-combined.json) · [Fresh combined SSE metrics](dlp-02-combined-sse.json) · [Loopback harness](dlp-02-loopback.py.txt)

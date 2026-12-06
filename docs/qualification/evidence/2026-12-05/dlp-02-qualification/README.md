# DLP-02 boundary and recovery qualification

The [initial loopback measurements](../dlp-02/dlp-02-summary.md) established end-to-end timing and memory for sub-1 MiB payloads. This follow-up covers the Windows 8 MiB request boundary, repeated session turnover, and controlled admission and recovery on the same host.

## Workload and acceptance criteria

The tested source was `97614a6de9e2fe26d826160b7fb13226415a8f9b`. Windows 10 build 19045 had four logical CPUs and 32,696 MiB of RAM. The runtime used Python 3.12.15 and mitmproxy 12.3.1. Combined mode also used Python 3.11.17 and Headroom 0.45.0. The dependency lockfiles are unchanged from the [initial measurements](../dlp-02/dlp-02-summary.md).

Each mode uses three fresh stacks. Each trial runs three 15-second windows with new sessions for each window. DLP-only uses 12 clients with 128 KiB bodies. Combined uses two paced clients with 16 KiB bodies. Boundary probes run serially with declared length and chunked transfer at 8,384,512 bytes and 8,388,609 bytes. DLP-only uses text inside the JSON value. Combined uses trailing JSON whitespace for the boundary probes, which exercises wire buffering without creating a correspondingly large token input for Headroom.

The expected outcome is exact local restoration for accepted protected requests, HTTP 413 with no upstream forwarding above the limit, and zero logical resource counters after the final session closes. The harness stops scheduling batches after a process-tree working-set sample above 1,536 MiB or a trial duration above 180 seconds. The post-warmup tolerance is 128 MiB across the three sustained windows, following the initial measurement plan. Working sets are sampled every 100 ms and summed across the proxy service processes and descendants. Shared pages may be counted multiple times. The request driver and mock provider are outside the sum.

The separate admission check uses a fixture with one active scan slot, one queued slot, and a 1 MiB pending-byte budget. Three eight-second windows check that valid traffic is rejected when those fixture limits are reached, that the counters stay within the limits, and that a protected follow-up succeeds after each window. This setting exercises the admission path without changing production defaults.

## Results

All six default-budget trials passed the criteria for this Windows workload.

| Measurement across three trials | DLP-only | Combined |
| --- | ---: | ---: |
| Sustained-window requests restored | 1,080/1,080 | 272/272 |
| Near-limit requests restored across both transfer modes | 6/6 | 6/6 |
| Over-limit requests rejected with HTTP 413 before upstream | 6/6 | 6/6 |
| Highest process-tree working set | 204.30 MiB | 1,210.68 MiB |
| Largest within-trial working-set spread across sustained windows | 73.29 MiB | 7.54 MiB |
| Highest pending scan bytes | 8,388,609 | 8,388,609 |
| Highest concurrent scans / queued scans | 7 / 0 | 2 / 0 |
| Vault mappings minted across trials | 1,200 | 302 |

The last stats in every trial reported zero active and queued scans, pending scan bytes, in-flight mappings, restoration snapshots, and vault bytes. The mock provider saw zero unmasked markers. Each clean recovery request returned HTTP 200. No trial reached the stop threshold. Working sets stayed above initial idle in some recovery windows. Peak sampling may miss transient allocations shorter than 100 ms.

The reduced-budget fixture restored 209 requests and returned HTTP 503 for 205. Each pressure window reached the queue limit, the logical admission counters drained, and each protected follow-up restored its marker. The observed process-tree working-set peak was 133.74 MiB.

The results qualify the measured Windows envelope. Release sign-off still needs a candidate-specific decision about the duration and platform coverage of the soak, admission overload at production defaults, and large token-bearing combined-mode requests. The production-budget runs exercised session turnover, with zero observed vault evictions.

[DLP-only trials](dlp-02-qualification-dlp-only.json) · [Combined trials](dlp-02-qualification-combined.json) · [Controlled admission check](dlp-02-qualification-admission.json) · [Initial pilot](dlp-02-qualification-pilot.json)

## Reproduce

Run the archived Python sources from the repository root in PowerShell with the project runtime and Headroom environments installed. The commands place new outputs in `.build/` and leave this archive intact.

```powershell
$evidence = 'docs/qualification/evidence/2026-12-05/dlp-02-qualification'
$output = '.build/dlp-02-qualification-rerun'
$env:PYTHONPATH = (Get-Location).Path
New-Item -ItemType Directory -Force $output | Out-Null
.venvs/runtime/Scripts/python.exe "$evidence/dlp-02-qualification.py.txt" --mode dlp-only --runs 3 --output "$output/dlp-02-qualification-dlp-only.json"
.venvs/runtime/Scripts/python.exe "$evidence/dlp-02-qualification.py.txt" --mode combined --runs 3 --output "$output/dlp-02-qualification-combined.json"
.venvs/runtime/Scripts/python.exe "$evidence/dlp-02-admission-check.py.txt" --output "$output/dlp-02-qualification-admission.json"
Copy-Item -LiteralPath "$evidence/dlp-02-qualification-summary.py.txt" -Destination $output
.venvs/runtime/Scripts/python.exe "$output/dlp-02-qualification-summary.py.txt"
```

## December 6 follow-up: production admission and large input

The [follow-up harness](../../../../../benchmarks/dlp02.py) passed locally on Windows 10 build 19045 in DLP-only and combined mode, using application source at `40de6e17995fd736085f7937be88ec0838c9d561` and the working-tree harness. The installed dependency sets matched `constraints/dlp.txt` and `constraints/headroom.txt` at that revision. The runtime used Python 3.12.15 and mitmproxy 12.3.1; combined mode additionally used Python 3.11.17 and Headroom 0.45.0 in the offline fixture.

- In each mode, five 7 MiB requests exercised the default 32 MiB pending-scan budget. The fixture held scans long enough to make them overlap. Four were admitted and restored, the fifth returned HTTP 503 without reaching the provider, and a protected follow-up succeeded. Pending scan bytes peaked at 28 MiB; admission, in-flight mapping, and restoration snapshot counters drained to zero.
- In combined mode, requests with 256 KiB and 1 MiB of token-bearing JSON restored the synthetic marker and delivered sanitized content to the mock provider. The combined-mode 8 MiB transport boundary probe still uses whitespace padding.
- The archived pilot was also rerun against that source. In each mode, declared-length and chunked near-limit probes restored their markers, and oversized probes returned HTTP 413.

Run the short follow-up on Linux or macOS with the pinned environments installed:

```sh
.venvs/runtime/bin/python -m benchmarks.dlp02 --mode dlp-only --pressure --output .build/dlp-02/dlp-only.json
.venvs/runtime/bin/python -m benchmarks.dlp02 --mode combined --pressure --output .build/dlp-02/combined.json
```

The [hosted qualification workflow](../../../../../.github/workflows/dlp-02-qualification.yml) runs these checks on macOS and Ubuntu and retains JSON results with the tested revision, constraint hashes, and Python versions. The [first macOS run](https://github.com/krj29b/agent-dlp-proxy/actions/runs/47631923043) passed in both modes. The Ubuntu job also runs the sustained-load harness with three 60-second windows in each of three trials per mode. The short pressure check exercises the default pending-byte rejection path; it does not measure sustained throughput or saturate the separate active-scan and queue limits.

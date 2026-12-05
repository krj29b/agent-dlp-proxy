# December 5, 2026 Windows measurements

| Measurement | Summary | Raw data |
| --- | --- | --- |
| DLP-02 end-to-end loopback and memory | [Run report](dlp-02/dlp-02-summary.md) | [Pilot](dlp-02/dlp-02-pilot.json), [DLP-only](dlp-02/dlp-02-dlp-only.json), [combined](dlp-02/dlp-02-combined.json), [fresh combined SSE](dlp-02/dlp-02-combined-sse.json) |
| DLP-02 request boundary and recovery | [Qualification report and reproduction commands](dlp-02-qualification/README.md) | [DLP-only](dlp-02-qualification/dlp-02-qualification-dlp-only.json), [combined](dlp-02-qualification/dlp-02-qualification-combined.json), [controlled admission](dlp-02-qualification/dlp-02-qualification-admission.json) |
| DLP-11 accuracy before Polish fixture additions | [Summary](dlp-11/before/accuracy-summary.md) | [JSON](dlp-11/before/accuracy-results.json) |
| DLP-11 accuracy after Polish fixture additions | [Summary](dlp-11/after/accuracy-summary.md) | [JSON](dlp-11/after/accuracy-results.json) |
| DLP-11 accuracy with additional international fixtures | [Summary](dlp-11/international/accuracy-summary.md) | [JSON](dlp-11/international/accuracy-results.json) |
| DLP-11 scanner performance | [Summary](dlp-11/profile/profile-summary.md) | [JSON](dlp-11/profile/profile-results.json) |

## Reproduce the measurements

Run these commands from the repository root in PowerShell with the project runtime and Headroom environments installed. The [loopback harness](dlp-02/dlp-02-loopback.py.txt) and [report summarizer](dlp-02/dlp-02-summarize.py.txt) are archived Python source. Python can run the files directly. New runs write to `.build/` so these dated results remain intact.

```powershell
$evidence = 'docs/qualification/evidence/2026-12-05/dlp-02'
$output = '.build/dlp-02-rerun'
$env:PYTHONPATH = (Get-Location).Path
New-Item -ItemType Directory -Force $output | Out-Null
.venvs/runtime/Scripts/python.exe "$evidence/dlp-02-loopback.py.txt" --mode dlp-only --runs 3 --output "$output/dlp-02-dlp-only.json"
.venvs/runtime/Scripts/python.exe "$evidence/dlp-02-loopback.py.txt" --mode combined --runs 3 --output "$output/dlp-02-combined.json"
.venvs/runtime/Scripts/python.exe "$evidence/dlp-02-loopback.py.txt" --mode combined --sse-only --runs 1 --output "$output/dlp-02-combined-sse.json"
Copy-Item -LiteralPath "$evidence/dlp-02-summarize.py.txt" -Destination $output
.venvs/runtime/Scripts/python.exe "$output/dlp-02-summarize.py.txt"
```

The [accuracy benchmark](../../../../benchmarks/accuracy.py) and [scanner profiler](../../../../benchmarks/profile.py) are repository modules. The archived accuracy variants came from successive fixture revisions. Running the current module evaluates the current corpus.

```powershell
.venvs/runtime/Scripts/python.exe -m benchmarks.accuracy --output-dir .build/dlp-11-accuracy-rerun
.venvs/runtime/Scripts/python.exe -m benchmarks.profile --samples 40 --warmup 4 --sizes-kib 1,16,64,256 --concurrency 1,2,4,8 --output-dir .build/dlp-11-profile-rerun
```

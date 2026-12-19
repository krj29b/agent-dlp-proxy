# Dead Ends: failed approaches log

This file records approaches that failed and must **never** be repeated. Add a row whenever an
approach is abandoned, with enough detail that the next agent won't try it again.

| Date | Approach Tried | Why It Failed | Files Touched |
|------|----------------|---------------|---------------|
| 2026-12-19 | Infer whole-process isolation from an ephemeral Codex home and a loopback model provider. | Background plugin Git activity outlived the app server and prevented temporary directory cleanup. Verify network containment for the process tree and wait for descendants before cleanup. | Synthetic pilot harness |
| 2026-12-19 | Package a mitmproxy script with a zero modification time in a generated Docker build archive. | The script watcher starts at zero and loads only newer files. The proxy listened without loading the addon. Use a positive timestamp and verify scanner readiness. | Synthetic pilot image builder |
| 2026-11-28 | Resolve the prose profile with Transformers 5.10 or newer while retaining `optimum[onnxruntime]`. | PyPI resolution failed. Published Optimum and Optimum ONNX combinations require Transformers below 4.58. | `pyproject.toml` (resolver input only) |
| 2026-11-28 | Assert that Headroom's ordinary service log records the stalled OpenAI Responses request as `ReadTimeout`. | The request returned HTTP 502 without that log entry. Observe the timeout in the existing test-only HTTP client wrapper. | `test_integration.py` |
| 2026-11-28 | Run services behind a separate subprocess whose only job is to cap logs. | An unexpected exit of the recorded log process can strand an unregistered service child. Run the installed entry point and bounded log sink in the same process. | `service_runner.py`, `stack.py` |
| 2026-12-02 | Postpone annotations on a dataclass defined in the mitmdump addon script. | The script loader executes the module before registering it in `sys.modules`, so Python 3.12 cannot resolve the dataclass field annotations. Evaluate the field annotations when the class is defined. | `dlp_headroom_addon.py` |
| 2026-12-06 | Require an HTTP 503 from an ungated burst of sixteen 4 MiB requests in the short DLP-02 check. | All sixteen restored on Windows; concurrent client starts did not guarantee overlap at scan admission. Use a bounded scan hold at the default budgets for the functional rejection check, and measure natural pressure separately. | `benchmarks/dlp02.py` |
| 2026-12-08 | Reject unsafe route `path_pattern` values with one regex over the pattern text (`\([^)]*[+*][^)]*\)[+*?{]`). | A single-level text heuristic misses nested groups (`/((a+))+`), quantified alternation (`/(a\|aa)+$`), and polynomial chains (`/.*.*.*x`); a 27-character path took 2.5 s. Tokenize the compiled pattern and require each repeated atom to end at a disjoint required literal. | `src/agent_dlp/proxy/routes.py` |

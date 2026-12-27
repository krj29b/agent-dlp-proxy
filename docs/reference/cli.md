# CLI reference

[Documentation index](../README.md) · [Project overview](../../README.md)

## Detector inventory

These local commands work without starting the proxy or loading a model.

```bash
agent-dlp detectors list
agent-dlp detectors provenance
agent-dlp detectors provenance --json > before.json
# After upgrading, export the second inventory.
agent-dlp detectors provenance --json > after.json
agent-dlp detectors compare before.json after.json --json
```

The list shows each detector group in execution order, its declared validator revision, shared prefilter and categories. Both list and provenance support `--json` for full schema 2 inventories. Compare accepts two local inventory exports up to 1 MiB each. It reports added and removed IDs, rule and implementation changes, and changes in relative order. A successful comparison exits 0 even when differences exist. Invalid input exits 2. Compare uses reported digests and does not authenticate exports.

Use `agent-dlp detectors provenance --include-policy` only for local diagnostics. It reads the effective default policy or the file selected through `DLP_POLICY_FILE`. The fingerprint can reveal whether configurations match. Keep it private. The comparison command considers built-in detectors only. It reports encoded rule and revision changes separately from changes to the 21 detector groups.

The nested detector record in scan reports and stats preserves the legacy digest. Schema 2 adds `rules_digest`, `implementation_digest`, `detector_digest` and `detector_count`. The `encoded_rules_digest` and `encoded_revision` fields identify installed encoded inspection rules and behavior even when disabled. The `normalization_rules_digest` and `normalization_revision` fields identify the installed Unicode rules, Unicode database version, limits and implementation revision. Check `enabled_layers` for runtime settings. Proxy and session statistics count `normalized_detections` (unique placeholders per successful request) and `normalization_incomplete` (requests with an unsuccessful normalization layer). When available, optional model identities describe locally loaded weights. Session `detector_changed` compares endpoint identities and is null when they cannot be compared. See [ADR-007](../development/adr/ADR-007-detector-provenance.md) for version semantics and limitations.

## Command behavior and legacy wrappers

Management commands return `0` on success, `1` for a stack or local I/O failure, `2` for invalid usage or policy, and `3` for a missing stack runtime. Before launching a child, `run` returns `127` for an unavailable agent. Once launched, the child supplies the exit status. An interrupted CLI returns `130`. Use `agent-dlp stats --help` for the refresh and recent-event options.

The installer also provides the legacy `safe-*` wrappers. The agent wrappers auto-start the stack, print session statistics to stderr on exit, and leave the stack running:

```bash
safe-codex                # or safe-claude / safe-opencode from any directory
safe-ai-stats             # session tokens, compression, saved $, DLP counts, and recent redacted tokens
safe-ai-stats --watch     # live-refreshing dashboard (default 2s; pass e.g. --watch 1)
safe-ai-stop
```

After updating an existing checkout, rerun `bash ./install-wrappers.sh` with your usual wrapper directory to refresh the installed launchers and add `safe-opencode`. For a direct PowerShell launch from the checkout, run `& .\.venvs\runtime\Scripts\python.exe -m agent_dlp run codex` or substitute `claude` or `opencode`.

You can also use the unified CLI directly from the checkout:

```bash
cd ~/agent-dlp-proxy
bash ./agent-dlp.sh start
bash ./agent-dlp.sh run codex   # or run claude
bash ./agent-dlp.sh stats
bash ./agent-dlp.sh stop
```

If your shell startup file sources `safe-ai.sh`, remove that line and use `agent-dlp run codex` or `agent-dlp run claude`.

From PowerShell without Cygwin:

```powershell
Set-Location "$HOME\agent-dlp-proxy"
.\.venvs\runtime\Scripts\python.exe -m agent_dlp run codex -- --help
.\.venvs\runtime\Scripts\python.exe -m agent_dlp stats
.\.venvs\runtime\Scripts\python.exe -m agent_dlp stop
```

## OpenCode V2

Install [OpenCode V2](https://opencode.ai/docs/) on `PATH`. The launcher starts a private OpenCode server so model requests inherit the proxy and its CA bundle. Use the launcher for interactive, `mini`, or `run` sessions:

```bash
agent-dlp run opencode
agent-dlp run opencode -- run --model openai/gpt-4o "Summarize this project"
```

Select a model that uses a registered HTTPS API route. The built-in routes cover the direct Anthropic, OpenAI, and Gemini APIs. OpenCode Go/Console, ChatGPT sign-in, and other gateways require their own route configuration. Unregistered hosts may pass through without scanning. For OpenAI, set `providers.openai.settings.transport` to `"http"` in `opencode.jsonc` so requests use the proxy's supported HTTP/SSE path.

### OpenAPI

For an [OpenCode API](https://opencode.ai/docs/api) client that makes multiple requests, keep the server running in the foreground:

```bash
agent-dlp run opencode -- serve --hostname 127.0.0.1 --port 4096
```

In another terminal, fetch the OpenAPI document or call the API directly. Use the password printed by `serve` when the client needs authentication; with `curl -u opencode`, curl prompts for it.

```bash
curl -u opencode http://127.0.0.1:4096/openapi.json
curl -u opencode http://127.0.0.1:4096/api/info
```

The local API calls go directly to OpenCode. The server's outbound requests to mapped model endpoints go through the proxy for as long as the launcher is running. For a one-off call with a new private server, use `agent-dlp run opencode -- api get /api/info`.

## Lifecycle and status

```bash
agent-dlp status
agent-dlp status --json
agent-dlp restart
```

`start` leaves a ready stack running when it already matches the selected configuration. `stop` can be repeated. `restart` stops owned services and starts the selected configuration. Stopping or restarting rotates the in-memory placeholder HMAC key and clears active session mappings, so placeholders from earlier turns cannot be restored after a restart. Stop and restart warn before interrupting an owned stack. Finish active agent sessions before either command, including sessions launched through the legacy wrappers. Launches and health checks never stop a degraded stack automatically.

Status reports the lifecycle state, running or last-recorded mode when known, configured mode, and protection separately. It lists each configured component and its readiness or port conflict. JSON output uses schema version 1 and includes a fixed reason code and remediation when available. A status report can be read successfully even when the stack is degraded or failed.

| State | Meaning |
| --- | --- |
| `STOPPED` | No managed services are active. Status can still report a stale registry or occupied port. |
| `STARTING` | A lifecycle command is bringing up the selected services. |
| `READY` | Required listeners belong to the recorded services, readiness checks pass, and the client CA bundle exists. |
| `DEGRADED` | A required component is unhealthy, a trust bundle is missing, or the running and requested configurations differ. |
| `STOPPING` | A lifecycle command is shutting down owned services. |
| `FAILED` | A lifecycle operation failed or was interrupted, or the process registry could not be verified. |

Process ownership uses a PID and its creation time. Lifecycle commands use a checkout-level lock to keep concurrent invocations from starting duplicate stacks. Startup and shutdown use the configured timeouts. Each managed service keeps up to two 1 MiB segments of Python output. Native writes to the inherited descriptor, such as Headroom watchdog dumps, go to the discard stream. The watchdog remains enabled. Statistics use live counters when available and can fall back to the retained logs.

## Scanning local files and stdin

`agent-dlp scan` reports detections in one or more UTF-8 files or on stdin. `agent-dlp sanitize` writes UTF-8 text with detected spans replaced by markers such as `[REDACTED:EMAIL_ADDRESS]`. Both commands work with the stack stopped and use the local DLP policy without requiring a CA or proxy.

```bash
agent-dlp scan --json config.py
agent-dlp scan --json config.py settings.py deployment.yaml
agent-dlp scan --stdin < input.txt
agent-dlp --dlp-policy-file team-policy.toml sanitize input.txt > sanitized.txt
agent-dlp sanitize -- --leading-dash.txt
```

Use explicit paths or `--stdin`, never both. Sanitization accepts only one input. Each input is limited to 8 MiB and must be strict UTF-8. An optional UTF-8 BOM is removed. File input must be a regular file. Final-component symlinks, Windows reparse points, and input containing NUL bytes are rejected. Sanitization preserves other text and line endings, and the command never rewrites the input file.

Policy selection uses `--dlp-policy-file` (relative to the working directory), then `DLP_POLICY_FILE`, then the optional `dlp_policy_file` key under `[paths]` in the selected runtime TOML. The proxy uses the same key, so local scans and forwarded requests follow one policy. Relative paths from the environment or TOML resolve from the checkout root. Select the runtime TOML with `--config-file` or `DLP_CONFIG_FILE`; the default is the checkout's optional `agent-dlp.toml`. When there is no policy override, the commands use the optional checkout policy and built-in defaults described above. The optional prose NER profile is excluded from the supported release; see the [dependency audit](../security/dependency-audit.md).

| Exit code | Meaning |
|---|---|
| `0` | Scan completed with decision `allow`, or sanitization succeeded. |
| `1` | Scan found data to redact (`redact`) or block (`deny`), or sanitization was blocked by policy. |
| `2` | Usage, configuration, policy, or execution error. |
| `3` | Input cannot be read, is unsupported, or exceeds the size limit. |

### Multiple files

With two or more paths, `scan` reads each file in argument order, including repeated paths. It continues after a rejected input or scan failure. Match `input-1`, `input-2` and subsequent IDs to the original argument list. Text output labels each result and ends with batch totals. Input diagnostics go to stderr.

`scan --json` streams a single schema v2 object to stdout. Its `inputs` array contains a schema v1 report for each file with an additional `input_id` field, including for clean files. Each report has its own 10,000-finding display limit. The top-level `summary` totals `inputs_scanned`, `inputs_failed` and all `findings` across files. Its `truncated` flag is true if any report omitted findings.

The final `status` and `decision` describe the whole batch. Any failure yields `error` and `indeterminate`. Execution errors (exit 2) take precedence over input errors (exit 3). Otherwise the status is `completed` and the decision is `deny` (exit 1) if any file matched a block rule, `redact` (exit 1) if any file has redaction findings, or `allow` (exit 0) if all are clean. Consumers should check the exit code and parse the complete document before acting. An interrupted write can leave partial JSON.

### Single file or stdin

`scan --json` writes a single schema v1 report for a completed scan or a scan-time error. Usage and policy-loading errors write a diagnostic to stderr. Here is a report for one detection on line 2.

```json
{
  "schema_version": 1,
  "status": "completed",
  "decision": "redact",
  "summary": {
    "inputs_scanned": 1,
    "inputs_failed": 0,
    "findings": 1,
    "truncated": false
  },
  "findings": [
    {"input_id": "input-1", "category": "EMAIL_ADDRESS", "action": "redact", "line": 2}
  ],
  "errors": []
}
```

With zero detections, the decision is `allow`. Completed reports also include a metadata-only `detector` provenance object (`version`, `digest`, `digest_prefix`, `enabled_layers`, `executed_layers`, `evaluation_status` — `complete`, `incomplete`, `failed`, or `disabled`, plus `incomplete_layers` when non-empty). A scan-time error sets `status` to `error` and `decision` to `indeterminate`. Its `errors` array contains a fixed `input_id`, a stable `code`, and a diagnostic `message`. Error codes are `input_too_large`, `invalid_utf8`, `unsupported_file_type`, `symlink_rejected`, `unreadable_input`, `incomplete_evaluation`, and `internal_error`. Reports omit source paths and matched values. The findings array shows up to 10,000 entries. The summary retains the full count and sets `truncated` when entries are omitted. Findings truncation does not change `evaluation_status`.

`sanitize` applies every resolved detection and buffers the result before writing it to stdout. Usage, policy, input, and scanning errors produce a diagnostic on stderr and leave stdout empty. The commands process the supplied text as plain text, so sanitization can change the syntax of structured files. Their coverage depends on the configured detectors and is limited to the supplied input. See the [standalone scanner trust boundary](../security/threat-model.md#standalone-local-scanner).

### Offline proxy-walker preview (`inspect`)

`agent-dlp inspect` runs the exact proxy JSON request walker (`Scanner.sanitize(..., commit=False, scope=None)`) offline against a single UTF-8 JSON object without starting `mitmdump`, touching the network, writing proxy logs/stats, or outputting reverse mappings.

```bash
agent-dlp inspect request.json
agent-dlp inspect --stdin --json < request.json
agent-dlp --dlp-policy-file team-policy.toml inspect --strict --json request.json
```

> **Warning:** `transformed_request` prints any **undetected** sensitive input text to stdout. Never run `inspect` on live captures in shared logs, and treat stdout as potentially sensitive. Reverse placeholder mappings and raw policy literals are never emitted in metadata or errors.

The JSON report (`--json`, `schema_version: 1`) includes `status` (`"completed"` or `"error"`), `strict`, `transformed`, `blocked`, `matches`, `categories` (counts of non-`LITERAL` placeholder kinds), `warnings`, `transformed_request` (`null` on error or block), `errors` (`input_id`, fixed `code`, safe `message`), and metadata-only `detector` provenance. Exit codes are `0` (completed), `1` (blocked by policy or budget: `policy_blocked`, `media_blocked`, `sensitive_field`, `mapping_budget`, `request_too_large`), `2` (usage, policy, or execution error: `incomplete_evaluation`, `internal_error`), and `3` (input error: `input_too_large`, `invalid_utf8`, `unsupported_file_type`, `symlink_rejected`, `unreadable_input`, `invalid_json`).

## Agent-native runtime hooks

`agent-dlp hook` runs a synchronous, stdlib-only local runtime adapter on stdin without starting the proxy, Headroom, or consulting a local CA. `agent-dlp hooks` manages opt-in user-settings installation, inspection, and readiness verification.

```bash
agent-dlp [--config-file FILE] [--dlp-policy-file FILE] hook <runtime> [--mode monitor|enforce|strict] [--metrics-file PATH]
agent-dlp hooks status [--runtime RUNTIME] [--probe] [--json | --format json]
agent-dlp hooks doctor [--runtime RUNTIME] [--json | --format json]
agent-dlp [--config-file FILE] [--dlp-policy-file FILE] hooks install --runtime RUNTIME [--mode monitor|enforce|strict] [--dry-run] [--json | --format json]
agent-dlp hooks uninstall --runtime RUNTIME [--dry-run] [--json | --format json]
```

Built-in runtimes are `claude-code`, `codex`, `cursor`, `gemini-cli`, and `opencode`. The `hook` adapter reads a bounded UTF-8 JSON object from stdin (`8 MiB` max, `64` max JSON nesting depth, NUL-byte rejection), resolves the local DLP policy (`--dlp-policy-file`, `DLP_POLICY_FILE`, or `[paths].dlp_policy_file`), and translates the shared `Scanner` decision to the target runtime's wire JSON without echoing matched values or tracebacks. Default `hooks install` registers prompt, pre-tool, and blocking post-tool events where the runtime has a native JSON loader:

- `claude-code`: `UserPromptSubmit`, `PreToolUse`, `PostToolUse`
- `codex`: `UserPromptSubmit`, `PreToolUse`, `PostToolUse`
- `gemini-cli`: `BeforeAgent`, `BeforeTool`, `AfterTool`
- `cursor`: `beforeSubmitPrompt`, `beforeShellExecution`, `beforeReadFile`, `beforeMCPExecution` (Cursor's post-tool hooks are diagnostic-only and are not installed by default)
- `opencode`: automatic `hooks install` is **unsupported** (OpenCode has no native JSON command-hook loader; `hooks status`/`doctor` never report `verified` for `opencode` and flag any legacy `agent-dlp-hooks.json` as `degraded`). Use `agent-dlp run opencode` or invoke `agent-dlp hook opencode` from an operator plugin.

- **Pre-tool restricted paths & envelope isolation:** At `PreToolUse`, explicit path arguments targeting `.env`, `.env.*` (except `.env.example`, `.env.sample`, `.env.template`, and `.env.test.example`), `dlp-policy.toml`, `.mitmproxy/`, `.ssh/`, `.gnupg/`, `.kube/`, `.aws/credentials`, `.docker/config.json`, `gcloud/` credential stores (`application_default_credentials.json`, `credentials.db`, `access_tokens.db`), `gh/hosts.yml`, `.azure/` token caches, `.git-credentials`, `.pgpass`, `_netrc`/`.netrc`, `.npmrc`, `.pypirc`, or `*.key` / `*.pem` / `*.p12` / `*.pfx` / `*.ppk` / `*.jks` / `*.keystore` / `*.kdbx` (except public CA bundle names `ca-bundle.pem`, `cacert.pem`, `ca-certificates.pem`, `roots.pem`) are denied with `RESTRICTED_PATH` without opening or stating files on disk. Envelope metadata (`cwd`, `transcript_path`) and non-restricted workspace file-path arguments are isolated from free-text scanning to prevent `USERNAME` false positives. A home-folder name alone does not deny or withhold a tool call. A value under a credential argument such as `password` is denied as `SECRET`.
- **Layered proxy session proof:** When `agent-dlp hook <runtime>` runs inside a verified active `agent-dlp run` session (authenticated via loopback `HTTPS_PROXY`/`HTTP_PROXY` credentials against trusted config files, never environment path overrides), local file-write/edit `PreToolUse` checks allow values whose domain-keyed HMAC-SHA256 matches the proxy's owner-only `.restored` proof for that session (while still denying new unrestored secrets, `Bash`/MCP/URL exfiltration, `RESTRICTED_PATH`, `POLICY_BLOCKED`, and `MEDIA_BLOCKED`), and `PostToolUse` allows redactable tool outputs through so the proxy masks them into `SessionVault`.
- **Modes:** `monitor` observes and counts findings while allowing execution. `enforce` denies sensitive prompts, restricted paths, `[block_terms]` (`POLICY_BLOCKED`), blocked `data:image/` media (`MEDIA_BLOCKED`), and sensitive pre-tool inputs, and withholds supported post-tool results (standalone). `strict` additionally requires verified runtime-side crash/timeout fail-closed behavior (supported for `claude-code` via `onFailure: "block"`, and refused on unverified runtimes).
- **Aggregate metrics:** Passing `--metrics-file PATH` atomically updates aggregate counters and duration buckets (disabled by default; never stores prompts, paths, tool names, or matched values).

`hooks install`, `hooks uninstall`, `hooks status`, and `hooks doctor` reject symlink or reparse-point settings files, write settings atomically (`0600`) while preserving unrelated user hooks and environment entries, record minimal rollback state in `~/.agent-dlp/hooks-state.json`, and withhold existing user settings and credentials from `--dry-run` output. Inspection validates every required registration (missing/duplicate events, narrowing matchers, command shape, timeout bounds, required `onFailure: "block"`, cross-event mode/policy/command consistency, and explicit policy drift) before executing any probe, classifying absent installations as `unconfigured`, partial or inconsistent installations as `degraded`, complete unprobed installations as `configured`, and fully probed installations as `verified`. Direct synthetic command probes (`probe_kind: "direct_synthetic"`) run benign and sensitive events for every required registration and are distinct from evidence that a live agent invoked the hook (`runtime_invocation_verified: false`). `hooks install` writes the selected `--config-file` and `--dlp-policy-file` as absolute paths into that command.

| Command / outcome | Exit code |
| --- | --- |
| `hook <runtime>` | `0` (writes runtime wire JSON to stdout when blocking or required by the runtime protocol), or `2` when Claude Code or Codex input is unreadable and the mode blocks |
| `hooks status`, `hooks doctor`, `hooks install`, `hooks uninstall` success | `0` |
| `hooks doctor` / `hooks status --probe` / `hooks install` degraded or probe failure | `1` |
| Invalid policy, invalid/symlink settings, or unsupported `--mode strict` | `2` |

## Statistics output

Use `agent-dlp stats` or `./stats.sh` to see Headroom compression totals (including live prefix-cache hit rate, cache busts, and new-input compression when Headroom reports them) and the current DLP session's request, rejection, restoration, and scan metrics. `--watch [SECONDS]` refreshes the report. `--recent COUNT` defaults to eight events and accepts zero to hide them. `--export PATH` atomically writes the combined JSON snapshot with a `collected_at` timestamp (incompatible with `--watch`).

Use `agent-dlp stats --json` or `python -m agent_dlp.stack.manager stats --json` for a single JSON document with envelope `schema_version: 1`. The DLP section reports the saved file's `stats_schema_version` (2 for new snapshots and 1 for legacy files) and includes metadata-only `detector` provenance (reporting `evaluation_status: "disabled"` in `compression-only` mode). Disabled sections are null. A missing DLP file produces `"dlp": {"available": false}` in a DLP-enabled mode. A corrupt or unreadable file exits with status 1. Combining `--json` and `--watch` exits with status 2.

The transport summary counts all flow errors in `flow_errors`. For SSE streams that require a terminal marker, `disconnect_before_terminal` and `disconnect_after_terminal` count errors according to whether the parser had seen that marker. Aborted streams and errors without a tracked terminal marker contribute to neither breakdown. A client can close after the last event while HTTP framing is still in progress. This timing alone cannot confirm delivery or identify which peer closed the connection.

DLP uptime and in-flight counts reflect the latest saved snapshot. The proxy resets the snapshot at startup and updates it after request processing and response or transport completion. Headroom statistics use live service probes with local logs as a fallback. When running services are stopped with `agent-dlp stop`, the CLI best-effort freezes a combined snapshot to `<state_dir>/last-run-stats.json` (or `--save-stats PATH`) before terminating Headroom.

To record a bounded per-flow metadata timeline during workload evaluation, pass `--event-log` before the command (or set `DLP_EVENT_LOG=1` or `[observability] event_log = true`) to write `<state_dir>/dlp-events.jsonl` (rotated at 5 MiB to `dlp-events.jsonl.1`), and summarize runs offline with `python -m benchmarks.eval_report <events.jsonl> [--stats <exported.json>] [--compare <baseline.json>]`.

When a rejection or block carries a fixed proxy reason code, `agent-dlp stats` tracks `blocked_by_reason` alongside `rejected_by_reason` and adds static `reason_explanations` (`explanation` and `next_step`) in both text and JSON output. Event log records with a known reason code include matching static `reason_explanation` and `reason_next_step` fields (omitted when `reason` is `null`). These strings never include provider error text, headers, or request values.

## Session reports

Use `--save-report` before the agent name to write an optional JSON report when a launched agent exits:

```bash
agent-dlp run --save-report session-report.json [--self-report] codex
```

Pass an existing directory to generate a timestamped report filename. Runs that finish in the same second get separate files. An explicit filename is replaced on a successful write. When running `claude` or `codex`, `--save-report` automatically attaches deterministic, zero-token eval lifecycle hook overlays (`--settings` `Stop`/`SessionEnd` hooks for `claude`, `-c notify=...` for `codex`) invoking `python -m agent_dlp.stack.report --hook <claude-stop|codex-notify>` to record non-sensitive session metadata in `.build/evals/<scope_id>/agent_hook.json` (falling back to `process_exit` when no hook fires) and pin exact transcript files 1:1 across concurrent sessions.

The report uses schema version 1 and includes non-sensitive `provenance` (`agent_dlp_version`, `git_commit`, `git_dirty`, `route_profile`), the session metadata, proxy counter deltas (including the `detector` provenance snapshot, Headroom `pricing_status` reporting `"unpriced"` and `saved_usd: null` when savings lack model pricing, additive `scope` and `window_status` fields on `proxy.headroom` and `proxy.upstream_usage`, plus `mutable_compression_pct`), upstream usage, `agent_hook` metadata (`status`, `hook_type`, `transcript_files`, `turns_observed`, `self_report_path`), and numeric token usage collected from local Codex/Claude JSONL logs or OpenCode SQLite session records. `mutable_compression_pct` is computed only when `proxy.headroom` and `proxy.upstream_usage` share the same population (`scope`), both have `window_status == "complete"` (no missing baseline snapshot or counter reset), `scope_id` does not fall back to stack-wide deltas, and `cache_read_tokens > 0`; otherwise it is JSON `null` while raw totals remain labeled with their scope. Only recognized public model labels (including `gpt-6.2-sol` and `gpt-6.2-astra`) are recorded individually: `_other` combines unrecognized names and `_unknown` denotes a missing name. Report writing errors are printed to stderr without changing the child's exit status.

Pass opt-in `--self-report` (requires `--save-report`) to run one bounded post-task turn instructing `claude` or `codex` to write qualitative notes to `.build/evals/<scope_id>/self_report.md`. Task end time, proxy deltas, `agent_log` usage, and `agent_hook.turns_observed` are frozen immediately when the main child exits before the reporting turn runs; `--self-report` only attaches `agent_hook.self_report_path` via a metadata-only update and preserves the main child's exit status on reporting errors, timeouts, or missing output.

Proxy deltas and time-window log totals may include overlapping activity. Treat the report as local diagnostic data, review it before sharing, and do not interpret it as exact provider billing. See the [implementation](../../src/agent_dlp/stack/report.py).

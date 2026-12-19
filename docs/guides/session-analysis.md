# Offline session analysis

Use the repository runtime from the checkout root. These commands exercise the three skills with synthetic inputs.

```sh
python -m benchmarks.session_analysis retrospective --events tests/fixtures/session_analysis/events.jsonl --stats tests/fixtures/session_analysis/stats.json --tools tests/fixtures/session_analysis/tools.jsonl --format md
python -m benchmarks.session_analysis dead-ends --tools tests/fixtures/session_analysis/tools.jsonl
python -m benchmarks.session_analysis token-waste --tools tests/fixtures/session_analysis/tools.jsonl
```

JSON is the default. Markdown uses the same result. Use `--output` with a new filename to save the report. Exit 0 includes partial reports, 2 means invalid input or ambiguous scope, and 1 means an I/O failure. Check paths, permissions and existing output files on exit 1. Errors omit input text.

## What counts as evidence

All files use UTF-8 and integer `schema_version` 1. Each JSONL row carries its own version. Use `--session demo` to select one session from mixed exports. Each selected source must cover that session. Missing metrics are null (unknown). Zero requires evidence. Flow counts cover recorded rows only. A truncated run can omit later recovery or additional requests.

| Input | Scope and units | Limits |
| --- | --- | --- |
| `--events` proxy JSONL | One terminal flow per row. Counts by outcome, sum of redactions_total and decode_errors, count of true sse_abort flags | A missing field leaves its total unknown. The native session_started_at identifies the proxy lifetime. Rotation or concurrent agents can invalidate attribution. |
| `--stats` eval report | session.scope_id and session.duration_seconds | Stack deltas may clamp resets to zero. Only duration is used. Goals, hook text and task success remain unverified. |
| `--stats` stack snapshot | Cumulative DLP and Headroom counters | Ignored with a warning alongside scoped evidence. Insufficient on its own. |
| `--stats` normalized interval | See [stats.json](../../tests/fixtures/session_analysis/stats.json). Subtract before from after for tokens_before and tokens_saved separately | Requires session_id, isolated true, reset false, matching counter epoch IDs and monotonic totals. Change the epoch on any restart. Never attest isolation for shared traffic. |
| `--tools` replay | One completion per sequence number. Verification outcomes describe only the recorded checks | Hook metrics count decisions. Even post-tool hooks lack a qualified source for all required state and revision IDs. Live collection stays disabled. |

For a native proxy log use `--events logs/dlp-events.jsonl --session demo --isolated` only if you verified that the file covers a single isolated run. Multiple stack starts are rejected. Alternatively, supply scoped rows with a trusted session_id. Native logs have no event ID, so use one non-overlapping export. Scoped rows may all include unique event_id values to deduplicate. The analyzer never adds snapshot counts to flow counts. The existing `benchmarks.eval_report` remains available for unscoped workload summaries.

## Replay contract

See [tools.jsonl](../../tests/fixtures/session_analysis/tools.jsonl). Each completion needs session_id, event_id, nonnegative integer sequence, tool_family and outcome (success, failure or unknown). IDs use 1 to 128 ASCII letters, digits, underscores, dots or hyphens. Generate opaque random identifiers locally for each session. Never derive them from raw paths or commands without a fresh, memory-only session key. Omit unsupported optional fields.

Identical normalized completions deduplicate. Conflicting IDs or sequences fail validation. Sequence gaps clear both histories. E labels identify sequence numbers and R labels identify repeated resources in first-repeat order. Imported strings are never used as instructions or displayed as resource names.

* **Dead ends** require operation_id, failure_id, state_id and UTC completed_at. Change state_id whenever relevant code or environment changes. Three matching failures within 600 seconds start one finding. Override with `--threshold` and `--window-seconds`. Success on the same operation records recovery. An unobserved recovery remains unknown. Automatic retry_kind and polling or flaky_probe purpose are excluded. Explicit verification outcomes remain scoped to their events.
* **Repeated reads** require successful read completions with resource_id, revision_id, range_id and context_id. Change context_id after compaction. Verification reads are excluded. Only subsequent identical spans count. Rank by measured output_tokens, then estimates, bytes and repeat count. Use token_source measured or estimated with output_tokens. Without tokens, include output_bytes if known. Each size bucket covers only its own records. Candidate repeat volume may include useful rereads. Caching, retention and compression affect costs.

The example yields four failures followed by recovery at E5 and two repeated reads totaling 800 measured tokens. A changed state between two pairs of failures suppresses the finding. Missing revisions can hide genuine repeats. A justified reread without a verification label can be flagged.

## Privacy and limits

Keep exports and reports under a private, access-controlled directory such as a private subdirectory of ignored `.build/`. Never store raw commands, prompts, tool output, credentials, mappings or reasoning in replay files. Delete files after review according to local retention requirements. Only synthetic examples belong in Git.

The analyzer runs separately from hooks and forwarding. It has no telemetry destination, provider requests, background collector or automatic edits. Use regular local files. JSONL processing stops at 20,000 rows, 16 MiB per file or a line over 64 KiB. A usable prefix requires an explicit session and is marked partial. A single stats document must fit within 16 MiB. No live runtime has been qualified. A consented isolated pilot is still required before claiming live coverage.

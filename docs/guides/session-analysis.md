# Offline session analysis

Run `python scripts/analyze_session.py` from the checkout with Python 3.12+ for a Polish summary.
It reads `.build/private/tools.jsonl` if present and otherwise shows a labeled synthetic demo.
Pass a normalized export directly with `python scripts/analyze_session.py path/to/tools.jsonl`.
Use `--demo` to force the example or `--output report.txt` to create a new UTF-8 file.
The launcher does not record sessions or read Codex chat history.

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

### Repeated edit cycles

Try the [synthetic example](../../tests/fixtures/session_analysis/edit-cycles.jsonl)
to see one finding from E1 through E9. The two resources were edited in
different orders. The test outcomes stayed the same.

```sh
python -m benchmarks.session_analysis dead-ends --tools tests/fixtures/session_analysis/edit-cycles.jsonl --format md
```

The `dead-ends` and `retrospective` commands add `dead_ends.edit_cycles` when a
test event supplies both `suite_id` and `progress_id`. Older replays keep their
existing output. The original unchanged-state rule still runs independently.

A candidate starts when three failed checks of the same operation and test
suite within 600 seconds have identical per-case outcomes. Each consecutive
check must see a changed relevant state after successful edits to the same
set of resources. Reads may occur between edits. File order and the number
of edits to each file can differ. The rule uses `--window-seconds` and
`--threshold` with a minimum of three checks, since two checks only establish
one round of edits.

Changed outcomes, a different suite or operation, missing or reversed times,
sequence gaps, unverified actions and automatic test retries break the run.
A later comparable passing check after verified edits records recovery.
The report counts comparable pairs, including pairs where the results changed.
Zero comparisons means the evidence was insufficient. A finding identifies
unchanged test outcomes. Inspect the changes before deciding whether work was
wasted. A useful refactor can leave the same tests failing.

The [independent review](../qualification/evidence/2026-12-19/independent-edit-cycles.md)
shows two limits of this evidence. Progress can happen and be undone between
visible checks. Editing and restoring an extra file can also break the match.
Run `python -m benchmarks.edit_cycle_review` to reproduce the controlled scores offline.

## Opt-in Codex export

For a consented, isolated synthetic session, feed a single ephemeral Codex JSON
stream directly to the exporter. Prepare a private local directory first.
The example assumes the model provider and workspace are already isolated.
The exporter does not configure Codex, the provider, hooks or the proxy.

```sh
codex exec --ephemeral --json --sandbox read-only "Check the synthetic fixture" | python -m benchmarks.codex_completions --collect --output .build/private/tools.jsonl
python -m benchmarks.session_analysis retrospective --tools .build/private/tools.jsonl --format md
```

Keep stderr separate and check both process statuses. Avoid teeing or saving
the raw stream. The exporter waits for EOF before writing a new file and
refuses overwrites. It rejects malformed JSON, multiple thread starts,
conflicting projections, empty exports and streams over 16 MiB or 20,000
lines. For a post-run integration, pass an isolated in-memory binary stream
to `benchmarks.codex_completions.collect`. Keep it outside forwarding and
hook decisions. The CLI has no retention scheduler.

Each export gets a fresh memory-only key. It projects thread and item IDs
into opaque identifiers, deduplicates matching completions and assigns
sequence numbers in observed order. These numbers cannot reveal upstream
loss. In exec mode only the schema version, IDs, sequence, coarse tool family and outcome
are exported. A valid prefix ending after a complete event can yield a
partial report even when Codex exits unsuccessfully.

Codex CLI 0.179.0 on Windows emitted compact `tool_call` items for shell
attempts that the runtime blocked. Their outcomes remain unknown even if
the turn completes. The alternate `command_execution` shape requires both
a matching status and exit code for success or failure. That mapping has
synthetic test coverage only. No command parsing, output inspection or
turn-level token allocation is used. Neither shape supplies qualified
state, timing, read span or context evidence for behavioral findings.

### App-server notifications

An existing [app-server client](https://developers.openai.com/codex/app-server/)
can opt in by selecting the `thread/started` notification for one ephemeral
thread followed by its `item/completed` notifications. Send these as UTF-8
JSON lines to the exporter with `--source app-server --collect --output`
or pass the in-memory stream to `collect(stream, app_server=True)`.
The client must handle the bidirectional protocol and keep other messages
out of this input. The exporter never connects to a server. Keep raw
notifications in memory because they can include commands, paths and output.
Avoid depending on the exporter for any reply to the server.

This mode checks thread scope, keys item identities by turn, and converts
`completedAtMs` to UTC. It projects only these two item types.

| Item | Evidence used | Limit |
|---|---|---|
| `dynamicToolCall` | `completed` with boolean true or `failed` with boolean false | Describes the tool result. It cannot establish the enclosing task outcome. |
| `commandExecution` | `completed` with exit code zero or `failed` with a positive exit code | Declined or inconsistent results stay unknown. A blocked attempt can be absent altogether. |

Shell failure can describe sandbox startup. In the [Linux pilot](../qualification/evidence/2026-12-19/agent-self-analysis.md#native-execution),
two failed command items had exit code 101 even though the turn completed.
In the [external Docker sandbox](../qualification/evidence/2026-12-19/agent-self-analysis.md#native-execution-follow-up),
a program deliberately returned the same code after emitting a verified marker.
Treat the exported outcome as the shell item's status. Establish execution independently.

Other items, including assistant text and compaction, produce no tool rows.
Completion timestamps describe item lifecycles. The exporter infers no resource,
state, failure, span, purpose or context identities. Without independent
observations the behavioral reports remain partial.

### Verified native command observations

For an isolated, consented synthetic run, a trusted app-server client can pass
observations directly to the Python exporter. The CLI accepts no sidecar or
behavioral labels from the notification stream. Keep the lookup and original
identifiers in memory. Join by the exact thread, turn and item IDs from a
completed native command. Never match by sequence position alone.

```python
from benchmarks.codex_completions import NativeRead, collect

# The client already checked the bytes against a stable fixture snapshot.
observations = {
    (thread_id, turn_id, item_id): NativeRead(
        resource_id, revision_id, context_id, start, stop, purpose="normal"
    )
}
replay_bytes = collect(stream, app_server=True, observations=observations)
```

| Observation | Evidence the client must verify |
| --- | --- |
| `NativeRead` | Successful unchanged byte slice with an inclusive start and exclusive stop. Identify the resource, full content revision and current context. Use `verification` only for an explicitly designated check. Change the context after confirmed compaction. |
| `NativeTest` | Actual test execution, stable operation and relevant state. Provide a failure identity for a failed assertion or `None` for success. Supply `retry_kind` only when known. |
| `NativeEdit` | Successful change independently confirmed by the client. An edit preserves unrelated test history. Supply updated state on subsequent affected tests. |

For edit-cycle analysis, pass a stable opaque `resource` to `NativeEdit`.
Pass `results` to `NativeTest` only when the client independently verified
the complete set of executed cases. Map stable, session-local case IDs to
booleans (`True` for pass). Omit the mapping for incomplete, skipped or
ambiguous runs. The client must check completeness against the expected
suite. The exporter rejects empty mappings and results that contradict the
overall outcome.

```python
from benchmarks.codex_completions import NativeEdit, NativeTest

change = NativeEdit(edit_operation_id, resource=resource_id)
check = NativeTest(
    test_operation_id, state_id, failure_id,
    results={case_a: True, case_b: False},
)
```

The exporter emits only a keyed identity for suite membership and another for
the complete case outcomes. Swapping which case fails changes `progress_id`
even when the failure count stays constant. Case IDs and individual results
stay in memory. A replay producer must maintain the same identity semantics.

Supply short session-local identifiers, never file paths, commands or output.
The exporter keys each identity by field with a fresh in-memory key per call.
An unmatched reference or conflicting outcome rejects the export. An unannotated
command stays a shell item. Omit an observation if execution, purpose, revision
or returned bytes are uncertain. Byte counts cover the verified payload only.
They exclude shell framing and cannot establish token savings.

An ephemeral home and a loopback model URL alone cannot establish network
isolation for background processes. For live qualification, verify the
network boundary for the entire process tree before starting a session.
Native [PostToolUse hooks](https://developers.openai.com/codex/hooks/) need
separate trust review and can receive sensitive tool output. This exporter
does not install or trust hooks.

## Privacy and limits

Keep exports and reports under a private, access-controlled directory such as a private subdirectory of ignored `.build/`. Never store raw commands, prompts, tool output, credentials, mappings or reasoning in replay files. Delete files after review according to local retention requirements. Only synthetic examples belong in Git.

The analyzer runs separately from hooks and forwarding. It has no telemetry destination, provider requests, background collector or automatic edits. Use regular local files. JSONL processing stops at 20,000 rows, 16 MiB per file or a line over 64 KiB. A usable prefix requires an explicit session and is marked partial. A single stats document must fit within 16 MiB. No live runtime has been qualified. A consented isolated pilot is still required before claiming live coverage.

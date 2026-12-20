# Agent self-analysis qualification

**Decision on 19 December 2026.** The three analysis tools passed the controlled checks with both client-provided tools and native shell commands verified by an instrumented fixture. Codex CLI 0.179.0 notifications alone provided insufficient evidence for general live use. Keep collection opt-in and retain the current detection thresholds.

The [dated evidence](evidence/2026-12-19/agent-self-analysis.md) covers the original six isolated Linux sessions and a [Docker integration follow-up](evidence/2026-12-19/agent-self-analysis.md#docker-integration-follow-up-at-280fff1) with a scripted provider. The [offline guide](../guides/session-analysis.md) describes the replay contract and the commands for analyzing synthetic examples.

## What the evidence supports

| Capability | Verified with the instrumented fixture | Limits on live use |
| --- | --- | --- |
| Session retrospective | All 27 controlled outcomes agreed with the independent checks. An interrupted turn preserved a partial report. | A completed turn cannot establish that a command ran or a task succeeded. Discard counter intervals when independent totals disagree. |
| Dead-end detection | Two repeated-failure sequences were found. One recovered on the fifth attempt. A change in relevant state separated two shorter sequences. | The client supplied stable operation, failure and state identities. Missing evidence for an intervening edit can leave recovery unknown. A later success does not prove which edit caused it. |
| Repeated-read analysis | Three identical reads yielded two candidates totaling 86 bytes. A confirmed compaction separated two otherwise identical reads. | The client recorded the resource, content revision, returned range, purpose and context. Per-tool token counts were unavailable. Repeated bytes cannot establish cost or savings. |

## Choosing an evidence source

The [native execution follow-up](evidence/2026-12-19/agent-self-analysis.md#native-execution-follow-up) verified five shell operations with Codex 0.179.0 under external Docker isolation. Independent fixture checks distinguished actual command failures from launcher failures. Ordinary shell notifications alone still lack that distinction.

The [native behavioral follow-up](evidence/2026-12-19/agent-self-analysis.md#native-behavioral-evidence) reproduced P01–P09 with 29 native command completions. A trusted client supplied [verified observations](../guides/session-analysis.md#verified-native-command-observations) for specific commands. The client knew which tests and files were relevant and when verification was intended. General shell use lacks that independent evidence.

## Autonomous evaluation

In [two paired Docker trials](evidence/2026-12-19/autonomous-session.md), a local Qwen2.5-Coder 3B model chose actions through Codex 0.179.0. Both instrumented turns ended with failing tests. One stopped after a targeted pass. The other reached the command limit after ten content-changing edits. Neither produced a detector alert.

An empty report cannot establish progress. The rules distinguish unchanged retries and exact repeated reads, but a model can repeatedly edit files without resolving the task. These trials supplied no natural positive examples for estimating precision or recall. Keep independent task verification and the existing opt-in defaults.

A [fresh paired evaluation](evidence/2026-12-19/autonomous-session.md#follow-up-with-verified-edit-cycles) verified one edit-cycle candidate across three revisions. The same six cases failed after two rounds of edits to the same three modules. The next check improved to four failures and ended the sequence. The rule requires independently verified case outcomes and edit identities. The same task informed its design, so wider accuracy remains unknown.

The compact Codex export recorded tool calls even when the runtime rejected shell commands. Those items carried no reliable execution result. The app server supplied completion times and outcomes for client-provided tools. The client matched the results against its own fixture assertions before adding behavioral metadata.

The same controlled session was analyzed twice, first with only the projected notifications and again with the independent metadata. The first analysis correctly reported insufficient evidence. Only the second could identify repeated failures and reads. An empty finding list from an unsupported source must not be interpreted as a clean session.

## Independent edit-cycle review

The [independent evaluation](evidence/2026-12-19/independent-edit-cycles.md) crossed two local models with new text and interval tasks. Five eligible sequences were correctly left unflagged. No qualifying positive occurred, so the model trials cannot establish edit-cycle precision or recall. The unchanged-state detector separately identified three groups of six failed checks without an edit.

In the controlled enumeration, intermediate improvements could be undone before the next visible check, and editing then restoring an extra resource could hide a cycle. Keep the finding scoped to the visible checks. Use independent tests to establish progress and task success.

The [follow-up comparison](evidence/2026-12-20/edit-cycle-signals.md) recovered 432 additional synthetic positives by ignoring restored files. This also tripled false positives unless intermediate checks were available. The combined variant missed 216 cycles across different files.

## Delivery and privacy

The instrumented client completed all six reads with a stalled sink and again with an unavailable sink. All 12 submissions were lost. Hook engine decisions and forwarding counts matched the collection-disabled baseline. No discarded marker appeared in the projections or the 12 reports. The analysis process opened no temporary files for writing during projection or rendering.

These results qualify the isolated test client only. A complete turn can coexist with complete telemetry loss. Treat missing evidence as unknown.

## Conditions for wider use

1. Recheck execution under each additional runtime and sandbox policy. Verify any native hook under its normal trust settings.
2. Verify that a real tool can supply the required identities and distinguish verification reads, retries and changes in state or context. Keep missing observations unknown.
3. Repeat delivery and privacy checks for any deployed collector, including its queue limits, loss accounting and native temporary files.
4. Review naturally occurring edit-cycle positives on additional tasks before changing thresholds. The independent model trials supplied positive examples for unchanged-state retries only.

## Retention

Keep the qualification decision and reviewed aggregate results in version control. Keep session exports, step records, generated reports and temporary runtime state in private storage subject to the agreed expiry. A new pilot requires its own consent and retention terms. Do not copy session files into the evidence directory.

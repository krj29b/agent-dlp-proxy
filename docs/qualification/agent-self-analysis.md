# Agent self-analysis qualification

**Decision on 19 December 2026.** The three analysis tools passed the controlled checks for a synthetic tool that recorded its own operations. Codex CLI 0.179.0 notifications alone provided insufficient evidence for general live use. Keep collection opt-in and retain the current detection thresholds.

The [dated evidence](evidence/2026-12-19/agent-self-analysis.md) covers six isolated Linux sessions with a scripted provider. The [offline guide](../guides/session-analysis.md) describes the replay contract and the commands for analyzing synthetic examples.

## What the evidence supports

| Capability | Verified with the instrumented fixture | Limits on live use |
| --- | --- | --- |
| Session retrospective | All 27 controlled outcomes agreed with the independent checks. An interrupted turn preserved a partial report. | A completed turn cannot establish that a command ran or a task succeeded. Discard counter intervals when independent totals disagree. |
| Dead-end detection | Two repeated-failure sequences were found. One recovered on the fifth attempt. A change in relevant state separated two shorter sequences. | The client supplied stable operation, failure and state identities. Missing evidence for an intervening edit can leave recovery unknown. A later success does not prove which edit caused it. |
| Repeated-read analysis | Three identical reads yielded two candidates totaling 86 bytes. A confirmed compaction separated two otherwise identical reads. | The client recorded the resource, content revision, returned range, purpose and context. Per-tool token counts were unavailable. Repeated bytes cannot establish cost or savings. |

## Choosing an evidence source

The compact Codex export recorded tool calls even when the runtime rejected shell commands. Those items carried no reliable execution result. The app server supplied completion times and outcomes for client-provided tools. The client matched the results against its own fixture assertions before adding behavioral metadata.

The same controlled session was analyzed twice, first with only the projected notifications and again with the independent metadata. The first analysis correctly reported insufficient evidence. Only the second could identify repeated failures and reads. An empty finding list from an unsupported source must not be interpreted as a clean session.

## Conditions for wider use

1. Establish command execution independently of shell startup and policy failures. Verify any native hook under its normal trust settings.
2. Verify that a real tool can supply the required identities and distinguish verification reads, retries and changes in state or context. Keep missing observations unknown.
3. Test slow and unavailable delivery during active work, check transient files for disclosures, and verify that enforcement and forwarding remain unchanged.
4. Review both flagged and unflagged actions from an isolated autonomous session before changing thresholds. Scripted responses cannot establish natural false-positive or miss rates.

## Retention

Keep the qualification decision and reviewed aggregate results in version control. Keep session exports, step records, generated reports and temporary runtime state in private storage subject to the agreed expiry. A new pilot requires its own consent and retention terms. Do not copy session files into the evidence directory.

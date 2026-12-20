# Intermediate checks and restored files

Run `python -m benchmarks.edit_cycle_review --signals` from the repository root.
Omit the flag to reproduce the [previous review](../2026-12-19/independent-edit-cycles.md).
This experiment uses synthetic histories only. It does not collect shell events or run a model.

## Design

Keep the previous reference rule and the production detector fixed. Each task has
three files with three implementations apiece. Start at all 27 configurations.
Change one file per edit, with one or three edits before the middle check and
one after it. Exclude 1,944 histories that return to the initial state before
the middle check. Weight the remaining 69,984 histories equally.

The number task tests squaring, clamping to [0, 1] and evenness. Only squaring
has two incorrect implementations with identical results. The list task tests
sorting, reversing and finding the minimum. Both sorting and reversing have
such pairs, so a cycle can span different files. The [fixture tests](../../../../tests/test_session_analysis.py)
recompute the failure patterns from concrete inputs.

The reference counts a cycle when the same nonempty failure set appears at
all three visible checks and no intermediate state has fewer failures than
the initial state. The baseline uses the original three checks and 600-second
window. The intermediate variant suppresses findings when any hidden check
shows fewer failures. The net variant removes edits to files restored by the
next visible check before replay. The combined variant applies both changes.

## Results

| Evidence | True positives | False positives | Misses | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 108 | 108 | 648 | 50% | 14.3% |
| Intermediate | 108 | 0 | 648 | 100% | 14.3% |
| Net | 540 | 324 | 216 | 62.5% | 71.4% |
| Both | 540 | 0 | 216 | 100% | 71.4% |

With one edit per interval all variants agree. With three edits before the
middle check, ignoring restored files recovers 432 positives but also hides
temporary repairs. The intermediate check eliminates these false positives
by construction. It uses the same complete outcomes as the reference.

All 216 remaining misses involve different net file sets in the list task.
For example, switch between two incorrect sorting implementations, then
between two incorrect reversing implementations. Neither edit changes the
failed cases. The reference allows this sequence while the detector requires
matching file sets.

Keep the current advisory behavior. These results assume perfect observations
after every edit and do not estimate accuracy on autonomous sessions. Before
changing the detector, review naturally occurring positives with independent
outcomes and snapshots. Treat gaps in those observations as unknown.

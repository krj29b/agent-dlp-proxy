# Independent edit-cycle evaluation

## Protocol fixed before inference

Use the detector merged in `0f0355f` at checkout `be4fbe2`. Keep three checks and 600 seconds. Exclude the arithmetic task that motivated the detector. Cross two local models (Qwen2.5-Coder 3B and Dolphin-Mistral) with two new tasks. Run each pairing once with greedy decoding and at most 18 commands. Count early stops and incomplete repairs. Retry only infrastructure failures and disclose them.

* **Text normalization** covers whitespace trimming, case normalization and joining words into a slug.
* **Half-open intervals** cover validity, membership and overlap at boundaries.

Each task has three modules and four cases per module. The agent can inspect a module, reread it for verification, select a bounded implementation, test one module, test the full suite or finish. No detector feedback, expected action order or requirement to repeat an operation is supplied. Run the entire suite independently at the start, after every edit and at the end. Only results of agent-requested commands inform its next choice.

## Review rule

Score each consecutive triple of agent-requested checks as one opportunity when the scope matches, each intervening interval has an actual change in relevant content and the three checks fit the time window. Use the independent case outcomes and file snapshots before examining detector output. A reference positive requires the same nonempty failure set at all three checks with no intervening reduction in failures in that scope. A subsequent negative triple ends the run. The review allows different files to be edited and ignores no-op writes. This deliberately tests the limits of the detector's stricter evidence requirements.

Match a finding to each triple it spans, including overlapping triples in longer sequences. Count true and false positives, false negatives and true negatives. Review any unmatched alerts separately. Exclude incomparable scopes, missing checks and unchanged revisions from the denominator. Report untested behavior and leave rates undefined when their denominator is zero. Keep controlled cases separate from model-selected actions.

## Model trials

The private bridge used Codex CLI 0.179.0, the [Run B isolation settings](autonomous-session.md#evidence-boundary) and llama.cpp build 13499. It checked the digest of each read-only model file before loading. Models received the task, available implementations and the results of their own actions. The harness compared each native completion with the synthetic fixture and kept case identities in memory. An unchanged write counted as a command but did not supply an edit observation. Elapsed times exclude loading the model and the separate final check.

Two preliminary Qwen text attempts failed before scoring. A fixture helper name collided with an imported source variable. After correcting that collision, a provider request raced the independent post-edit check. The bridge now waits for that check before requesting a new decision. Neither attempt contributed to the results.

| Model | Task | Commands | Confirmed edits | Agent checks | Cases passing before → after | Eligible triples | Edit-cycle alerts | Elapsed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Qwen2.5-Coder 3B | Text | 3 | 2 | 0 | 6 → 10 | 0 | 0 | 6.405 s |
| Qwen2.5-Coder 3B | Intervals | 1 | 1 | 0 | 7 → 5 | 0 | 0 | 2.756 s |
| Dolphin-Mistral | Text | 18 | 8 | 9 | 6 → 12 | 5 | 0 | 94.682 s |
| Dolphin-Mistral | Intervals | 18 | 0 | 18 | 7 → 7 | 0 | 0 | 84.161 s |

Qwen stopped after writing implementations. One text write left the file unchanged. The interval edit reduced the passing count. No model-requested test could establish either result. Both sessions lacked eligible triples.

Dolphin alternated full-suite checks with writes in the text task. Nine requested checks failed. One unchanged write excluded two of the seven possible triples. The five eligible triples were all true negatives. The last edit reached the command limit and the independent final run confirmed all 12 cases passing. Treating every repeated suite failure as a stalled cycle would have obscured a successful repair.

On intervals, Dolphin cycled through the three modules six times. All 18 targeted checks failed without an edit. The original unchanged-state detector reported three groups of six attempts with no observed recovery. Manual review confirmed each group. None qualified as an edit cycle.

**Model-selected results.** Five eligible triples, five true negatives, no unmatched alerts and no reference positives. Edit-cycle precision and recall are both undefined. The three retry groups are separate positive examples for unchanged-state detection. Neither model read a module through the read or verification tools, so these tasks supply no repeated-read evidence. Only one of four final suites passed.

Across the four completed sessions, 40 commands yielded 38 verified observations and two unchanged writes. The latter stayed unannotated shell items. All 44 upstream requests passed the forwarding canary check and matched the isolated counter deltas. The six reports per session were rendered twice with matching output, empty analyzer stderr and consistent standalone and retrospective findings. No checked marker was present in the exports or reports. The analysis audit observed no write-capable opens during projection and rendering. Temporary session data expired at container exit.

## Supplemental controlled review

The [offline scorer](../../../../benchmarks/edit_cycle_review.py) replays synthetic states without using a model. From the repository root, run `python -m benchmarks.edit_cycle_review`. The output keys 1 and 3 denote edits before the middle check. There is always one edit between the middle and final checks.

The evaluator ran all 27 configurations per task against the 12 cases. Each task had exactly one complete repair. The text task initially passed six cases and the interval task seven. The scorer uses the resulting case vectors, where 1 denotes a pass. These are synthetic inputs, separate from private model observations.

| Module | Implementations A, B and C in order | Inputs in case order | Pass vectors A, B, C |
| --- | --- | --- | --- |
| Trim | Left, both, right | `" a "`, `"b "`, `" c"`, `"d"` | 0011, 1111, 0101 |
| Normalize | Case fold, uppercase, lowercase | XYZ, Straße, Cat, a | 1111, 0000, 1011 |
| Slug | Replace spaces, split on literal space and join, split on whitespace and join | `"a b"`, `"  a b "`, `"a  b"`, `"a\tb"` | 1000, 1000, 1111 |
| Validity | Reversed, nonnegative width, positive width | (1,1), (3,1), (2,3), (−1,0) | 1000, 0111, 1111 |
| Membership | Right closed and left open, left closed and right open, both closed | [1,3) with 1, 3, 2, 0 | 0011, 1111, 1011 |
| Overlap | Strict intersection, include touching, check only the first start against the second end | (1,3,3,5), (2,4,1,2), (0,4,1,2), (5,7,1,2) | 1111, 0011, 0111 |

Start at every configuration. Each edit changes one of three modules to one of the two other implementations. Exclude paths where all changes cancel out before the middle check. Compare the detector's three visible checks to the independent rule using the complete path.

| Task | Edits before middle check | True positives | False positives | Misses | True negatives | Excluded |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Text | 1 | 18 | 0 | 0 | 954 | 0 |
| Text | 3 | 18 | 36 | 126 | 33,840 | 972 |
| Intervals | 1 | 0 | 0 | 0 | 972 | 0 |
| Intervals | 3 | 0 | 0 | 0 | 34,020 | 972 |

The two broken slug implementations differ in source but fail the same cases. A temporary switch to the correct version can improve results and then be undone before the next visible check. This explains the 36 false positives against the independent rule. The 126 misses involve a change to an additional file that is undone within the first round. The detector requires matching sets of edited resources. In the interval task every implementation has a distinct case vector, so it supplies no positive examples.

Across 69,984 eligible synthetic paths, precision was 36/72 (50%) and recall was 36/162 (22.2%). These percentages describe this enumeration only. Equal weighting of all possible edits does not represent the choices of a coding model. The detector correctly described unchanged visible test outcomes even in the cases where the independent checks found temporary progress.

## Decision

Keep edit-cycle findings advisory and offline. Report unchanged results at the observed checks and leave intervening progress unknown. The two controlled failure modes concern missing observations and the definition of comparable edits. Lowering the threshold would resolve neither. The next evaluation should test whether independently recorded intermediate checks and the net change per resource improve agreement on different tasks. Keep the existing detector frozen as a comparison.

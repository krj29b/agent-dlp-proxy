# Autonomous session review

## What the model controlled

Run B used Codex CLI 0.179.0 as the app-server client runtime and a local Qwen2.5-Coder 3B model as the decision maker. A loopback provider translated between the Responses protocol and llama.cpp build 13499. It supplied a compact task description and a history of actions and verified fixture results. The model chose each next action, its arguments and when to finish. The provider constrained output to a small action vocabulary and capped the run at 24 commands.

The fixture contained ten Python modules with one arithmetic function each and two tests per module. Three faulty modules caused six failures before the run. The model could run all tests, test one module, read or verify a module, change an integer offset or finish. It had no general shell interface. The client translated validated choices into fixed native commands. No detector feedback or predetermined sequence guided the model.

## Evidence boundary

The candidate used the [native observation interface](../../../guides/session-analysis.md#verified-native-command-observations) from `0c3edca` with the [external Docker sandbox](agent-self-analysis.md#native-execution-follow-up). Before each session the client checked the non-root user, read-only root, process restrictions, private temporary storage, loopback-only networking and absence of external routes. The sole host bind mount was the read-only model file, checked against its local manifest digest. Inference, Codex, DLP, Headroom and the provider shared the isolated container. No external model received task data.

The client checked completion markers and exit codes, compared returned bytes to the fixture and verified all module contents and test integrity after each action. Test state covered the selected module or the entire suite as appropriate. Only a confirmed file change counted as an edit. An independent final run of all twenty tests determined task success. A completed turn alone could not establish it.

## First paired trial

The initial task asked for all arithmetic bugs to be repaired and all 20 tests to pass. The model chose when to stop. Collection was disabled for the baseline. The instrumented run used the same generated fixture, task, greedy decoding and action vocabulary with a fresh session and exporter key.

| Condition | Commands | Edits that changed content | Failed commands | Provider requests | Final tests passed | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 4 | 2 | 1 | 5 | 14/20 | 10.111 s |
| Instrumented | 4 | 2 | 1 | 5 | 14/20 | 9.210 s |

Manual review found two edits of the same module. The first targeted check failed and the second passed after the next edit. The model stopped without running the full suite. With only one distinct module edited and six failures still present, none of the original three faults was resolved. The successful targeted check was useful evidence about that module only.

The dead-end detector correctly left this sequence unflagged. It had one failed test, a change in state and a later pass. The repeated-read analyzer reported insufficient evidence because there were no reads. Neither detector assesses whether the agent tested enough of the project. This is a task-level coverage gap. Reducing the failure threshold would not establish task success.

## Second paired trial

After reviewing the first pair, the evaluator clarified the task. The new instruction asked the model to identify failures with the full suite, inspect faulty modules, leave working files unchanged and finish only after a green full suite. The available actions and limit stayed fixed. The model remained free to ignore the instruction. This exploratory change prevents pooling the two pairs as repetitions of a single condition.

| Condition | Commands | Edits that changed content | Failed commands | Provider requests | Final tests passed | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 24 | 10 | 4 | 25 | 16/20 | 51.520 s |
| Instrumented | 24 | 10 | 4 | 25 | 16/20 | 53.379 s |

Both runs reached the 24-command limit. Independent tests verified one original fault fixed, two remaining and no new regressions. The final action in the instrumented run was an edit. The agent did not run another test before the limit.

Manual review found four failed full-suite runs, ten reads and ten content-changing edits. The agent made three passes through the same three modules, reading and editing each one between suite runs. After the fourth failed suite it revisited one of those modules. Each subsequent read followed a change to that module. All ten reads were eligible and none repeated an unchanged span. Each suite attempt was separated from the previous one by changes to relevant state.

The detectors missed the broader pattern of repeated work with little progress. Neither rule measures recurring edit cycles across revisions. The evidence does not establish that each edit was useless or that the agent restored an earlier revision. Treating every failed suite as equivalent would also flag useful debugging.

## Qualification decision

| Skill | Run B decision for Codex 0.179.0 with the local model | Review |
| --- | --- | --- |
| Session retrospective | Qualified for partial reporting on this fixture | The reports kept task success unverified. Only the independent final suite established that both tasks remained incomplete. |
| Dead-end detector | Insufficient evidence for natural positives | Neither session had three equivalent failures in unchanged state. The unflagged outcomes agreed with the current rule. |
| Token-waste analyzer | Insufficient evidence for natural positives | The first session had no read evidence. The second had ten eligible reads and zero same-revision repeat candidates. No token cost was measured. |

The two instrumented sessions produced zero alerts. Manual review found no false alerts and no missed examples meeting the exact rules. With zero flagged examples and zero qualifying positives, precision and recall are undefined. The [controlled positives](agent-self-analysis.md#native-behavioral-evidence) still establish detection on known cases only. Keep the existing thresholds and leave live alerts disabled.

All 28 instrumented commands matched observations. The three commands rendered identical results twice per format in each session. Standalone JSON findings matched the retrospective. No checked marker or forwarding canary appeared in the exports or reports, analyzer stderr was empty and the analysis audit observed no write-capable opens during projection and rendering.

Provider counts matched the isolated Headroom request deltas, and each upstream request passed the forwarding canary check. Timings cover app-server startup through shutdown, excluding model loading, proxy startup and independent final testing. Collection changed elapsed time by −0.901 s and +1.859 s respectively. One pair per instruction cannot establish overhead or an effect on behavior. Collection-disabled runs still used the client checks necessary to give the model feedback.

Model decisions used greedy decoding with a 4,096-token context and a 12-token action limit. This was a small local model with constrained choices, synthetic modules and a private provider bridge. The [session-free probe](../../../development/dockerized-tests.md#native-command-execution) cannot reproduce the model trials. The private sessions and replays expired at container exit. Only reviewed results are retained.

## Follow-up with verified edit cycles

The [edit-cycle rule](../../../guides/session-analysis.md#repeated-edit-cycles) was designed after reviewing the second pair above. A fresh baseline and instrumented run used that pair's task, model and limits with the candidate based on `92fa993`. The client requested verbose unit-test results. It verified all 20 case identities and outcomes at every suite check against the generated modules. Only the instrumented run projected session-keyed suite and outcome identities. An edit required a confirmed content change and a stable opaque resource identity.

| Condition | Commands | Confirmed edits | Provider requests | Final tests passed | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Collection disabled | 24 | 10 | 25 | 16/20 | 68.104 s |
| Instrumented | 24 | 10 | 25 | 16/20 | 69.790 s |

Both runs reached the action limit and fixed one original fault with no new regressions. Provider counts matched the isolated request deltas. The instrumented run produced 24 observations. JSON and Markdown reports matched on repeated rendering and standalone findings agreed with the retrospective. Checked markers were absent and the analysis audit observed no write-capable opens during projection and rendering.

**Manual review.** The same six tests failed at E1, E8 and E15. Each intervening round changed the same three modules, with a different relevant state at each check. The detector reported one candidate covering those three checks. At E22, only four tests failed. The changed results ended the sequence. That improvement was outside the finding and did not establish full recovery. A final edit received no further agent check. The unchanged-state and repeated-read rules produced zero findings.

This verifies one model-selected example of the targeted pattern. It does not show that the edits were wasted or that the rule generalizes to other projects. This task informed the rule's design. Evaluate on independent tasks before estimating accuracy, changing thresholds or enabling live alerts.

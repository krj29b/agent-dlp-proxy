# Codex synthetic pilot evidence, 19 December 2026

This record supports the [agent self-analysis qualification decision](../../agent-self-analysis.md). It summarizes the Linux pilot and excludes private session records. The test checkout used base revision `479c683` plus a local opt-in adapter and pilot harness. The base revision alone does not reproduce this run.

## Test boundary

Docker Desktop ran six disposable Linux amd64 containers with Codex CLI 0.179.0, Python 3.12.16, mitmproxy 12.3.2 and Headroom 0.45.0. The runtime and Headroom had separate Python environments. A scripted loopback provider supplied model responses. No autonomous model participated.

The fixture contained ten synthetic modules and twenty unit tests. Six assertions failed by design across three faulty modules. Each phase checked the same fixture digest and initial test result. The client ran a targeted unit test for each arithmetic check and compared the outcome with a separate assertion.

### Isolation and readiness checks

1. Fetch dependencies separately. Build the final image from an explicit list of source files with networking disabled. Give addon scripts positive modification times so the mitmproxy watcher loads them.
2. Start a fresh non-root container for each phase. Disable external networking and Docker logging. Use a read-only root, temporary in-memory storage, no host mounts, no Docker socket, no capabilities, seccomp and no privilege escalation.
3. Before starting Codex, check that only loopback exists in the container and a child process. Confirm that loopback works, the IPv4 route table is empty and an external address is unreachable. Stop on any failed check.
4. Require the DLP scanner readiness signal and healthy Headroom services before sending synthetic requests. Start each counter interval at zero. Compare service counts with the independent provider count and verify container removal after each phase.

All six scored or diagnostic phases passed the isolation checks and cleanup verification. Early image builds that failed scanner readiness never reached Codex. Earlier Windows probes are excluded because a loopback provider alone could not establish network isolation for background processes.

## Forwarding and counter attribution

| Phase | Mock provider requests | Headroom requests | Interpretation |
| --- | ---: | ---: | --- |
| Collection disabled | 28 | 28 | Baseline with 27 actions and 16 successes |
| Controlled | 28 | 28 | Same action count and success count. All 27 outcomes checked individually. |
| Native shell | 3 | 3 | Two failed command items. The sandbox was unavailable, so no successful native read was verified. |
| Interrupted turn | 5 | 4 | Counter interval rejected. Retained the tool evidence for partial analysis. |
| Post-exit delivery simulation | 7 | 7 | All six reads completed before the simulated losses. |
| Compaction | 5 | 5 | One confirmed compaction between two reads |

The mock checked all 76 received requests for absence of the injected synthetic marker and presence of a placeholder. This check covered the upstream request boundary. It did not independently verify every redaction or response restoration.

Baseline and controlled Headroom intervals each recorded 148,988 input tokens and zero saved tokens. The session measurements excluded startup and post-exit export. A single pair of measurements cannot establish exporter overhead.

## Behavioral checks

The fixture recorded identities, state, read boundaries, sizes and purpose independently of the analyzer. The client correlated those observations with app-server completions in memory. The expected results were set before execution and used only for scoring.

| Scenario | Expected check | Observed with fixture metadata |
| --- | --- | --- |
| P01 | Count only subsequent identical reads | Two candidates of 43 bytes each |
| P02 | Reset after a content revision | Zero repeats |
| P03 | Distinguish ranges in the same revision | Zero repeats |
| P04 | Group four matching failures | One finding with four attempts |
| P05 | Recognize a later successful check | Recovery on the fifth attempt |
| P06 | Separate failures across a relevant change | Two failures on each side, no finding |
| P07 | Exclude explicit verification reads | Three reads, zero candidates |
| P08 | Preserve history across unrelated operations | One finding with three attempts, recovery unknown |
| P09 | Reset after confirmed compaction | Two eligible reads, zero repeats. The client changed context identity after confirming the completion belonged to the requested turn and thread. |
| P10 | Preserve observed work after interruption | Partial report with three failures and unknown recovery |
| P11 | Check delivery failures | Three delayed and three immediate losses simulated after exit. Live responsiveness remains unverified. |
| P12 | Check discarded fields and reports | Marker absent from the projection and rendered output. Analyzer stderr was empty. Transient runtime files were not exhaustively audited. |

**Score for P01 through P09.** All four positive checks matched. None of the five negative checks produced a false positive. P04 and P05 test different properties of the same sequence. P10 through P12 are separate resilience and privacy observations.

The controlled run had 16 successful and 11 failed tool results. The notification-only replay lacked enough evidence for either behavioral detector. For every available replay, the three analyzers each produced identical results on two runs per format. Standalone JSON findings matched those embedded in the retrospective. The collection-disabled baseline produced no replay.

The native post-tool hook remained untrusted and inactive. No live sink or natural coding session was evaluated. These results apply only to the tested fixture and runtime.

## Docker integration follow-up at `280fff1`

The follow-up used the [integration image](../../../development/dockerized-tests.md) with the cached Linux amd64 Codex 0.179.0 executable and a private scripted app-server client. The stock integration target alone does not run this pilot. Each fresh container ran as a non-root user with a read-only root, a private tmpfs, no host mounts, no capabilities, no privilege escalation and Docker logging disabled. Before starting Codex, the client checked the process restrictions, loopback-only interfaces in parent and child, empty IPv4 routing table and unreachable external test address. Container exit discarded session data.

### P01–P10 · Controlled replay

The controlled, compaction and interruption runs each started with the same generated fixture and six expected failures in 20 tests. The client matched the ordered tool completions to its own assertions before enriching the replay. The controlled turn completed 27 operations (16 successes and 11 failures). Review against the scenario table found both expected failure groups, four attempts with recovery and three without observed recovery. The two pairs separated by a state change did not form a third group. The two repeat candidates totaled 86 bytes. Verification reads contributed no extra candidates. The two reads separated by compaction produced zero repeats. The interrupted turn retained three failures with recovery unknown.

The controlled checks showed no unexpected findings or missed groups. The six identical reads in each delivery test illustrate the limit of interpreting repeat volume. Those reads were required to test the sink. Without purpose metadata, identical reads alone cannot distinguish useful work from waste.

### P11 · Active delivery failures

The scripted provider requested six identical reads per turn. The client checked one clean and one synthetic sensitive prompt through the Codex hook engine after each read. For the two fault runs it projected the accumulated notifications in memory and submitted the newest row to a single background worker. The slow sink held the first delivery until the turn finished, then failed all six. The unavailable sink failed each delivery immediately.

| Condition | Turn completed | Provider requests | Allow / deny | Lost / submitted | Session elapsed |
| --- | --- | ---: | ---: | ---: | ---: |
| Collection disabled | Yes | 7 | 6 / 6 | 0 / 0 | 973 ms |
| Stalled sink | Yes | 7 | 6 / 6 | 6 / 6 | 633 ms |
| Unavailable sink | Yes | 7 | 6 / 6 | 6 / 6 | 612 ms |

All 21 requests reached the scripted provider with a placeholder and without the raw forwarding canary. Headroom request deltas matched provider counts. All 18 reads completed. Elapsed time includes app-server startup and shutdown. One observation per condition cannot establish a latency budget or speedup.

The test demonstrates continued progress with a separate delivery worker. It exercises hook decisions directly, without installing a trusted hook. Loss counts come from the client. The analyzer cannot infer them from an empty sink. Each projection uses a fresh key, so individual submissions cannot be combined into a stable replay. No production delivery service was enabled.

### P12 · Disclosure checks

Both fault runs included a random marker and synthetic canary in discarded item fields. The client also checked that the final assistant marker appeared in the source notifications. Neither value appeared in the projections or in any of the 12 rendered reports (three commands, JSON and Markdown, two runs). Analyzer stderr was empty. A Python audit hook observed zero write-capable file opens during projection and rendering. The client explicitly wrote the checked projection to tmpfs between those steps. This check covers Python analysis operations and excludes native runtime internals.

### Native execution

Both native command items reported failure with exit code 101 and sandbox unavailability. The turn completed, but neither the file read nor the fixture test could be verified. PostToolUse remained untrusted. Count these as two failed shell items and zero verified fixture operations. No autonomous model participated, so natural false positives and misses remain unknown.

### Native execution follow-up

The original Linux image lacked Bubblewrap. A direct Codex sandbox check reproduced the launcher failure. Adding Bubblewrap 0.12.0 exposed a second constraint. Under the container's existing restrictions, Bubblewrap could not create a nested namespace. In a fresh read-only control turn, Codex returned one failed command with exit 1. The expected file contents never arrived. The turn still completed.

The follow-up used Codex 0.179.0 with the integration image built at `280fff1`, a private scripted provider and freshly generated synthetic fixtures. For the second turn the client explicitly selected the app-server's `externalSandbox` policy with restricted networking. Docker supplied the isolation boundary for the entire process tree. Both runs retained the non-root user, read-only container root, private writable tmpfs, disabled external networking, default seccomp filter, zero capabilities and no privilege escalation. No host paths were mounted. The Codex home was separate from the temporary directory.

| Native operation | Exit | Independent check |
| --- | ---: | --- |
| Read a synthetic module | 0 | Tool output contained the generated module text |
| Run a passing unit test | 0 | One test ran and passed |
| Run a failing unit test | 1 | One test ran and produced the expected assertion failure |
| Exit deliberately after printing a marker | 101 | The marker reached the client |
| Check the child environment | 0 | The command verified its user, read-only root and loopback-only interfaces before emitting a marker |

All five command completions included timestamps. The exporter reported three successes and two failures in order. All six provider requests passed the forwarding canary check. The control had two requests. For both turns, the three analyzers rendered JSON and Markdown without the synthetic marker or canary. Only aggregates were retained.

**Decision.** Native command execution is verified for these operations in this external Docker sandbox. Exit 1 occurred both before execution and inside a running test. Exit 101 also occurred at startup and in a running program. Neither code identifies the failure stage. The client checked synthetic output in memory and discarded it. The exporter cannot infer equivalent operations, relevant state or actual read ranges from these notifications. PostToolUse remained untrusted and unused.

The [session-free Docker probe](../../../development/dockerized-tests.md#native-command-execution) repeats the command checks via `command/exec`. It does not replay the scripted provider, exercise forwarding or capture model sessions.

### Native behavioral evidence

Two fresh isolated Docker runs used the external sandbox above, Codex CLI 0.179.0 and the candidate Python exporter on top of `90753b2`. The client supplied the candidate module in memory to the existing integration image. Both runs started with the same generated ten-module fixture and six expected failures in twenty tests. The provider scripted native shell commands. No trusted hook or autonomous model participated.

The client checked a unique per-command marker in the completed item's output before associating an observation with its thread, turn and item. It compared each read with the expected bytes from the actual fixture, checked edited files against independent expectations and required a single test result with the expected assertion or success. The fixture supplied explicit purpose and operation identities. The relevant state for each arithmetic test was its module content under fixed tests and environment. The client changed context only after confirming compaction for the requested thread and turn.

| Run | Observed completions | Result with independent observations |
| --- | --- | --- |
| P01–P08 | 27 commands, 16 successes and 11 failures | Four matching failures followed by recovery, plus three interleaved failures with recovery unknown. Two repeat candidates totaling 86 bytes. |
| P09 | Two successful reads separated by one confirmed compaction | Zero repeats across contexts. |

The changed revision, separate ranges, changed test state and verification reads produced no extra findings. The provider received 28 and five requests respectively. The forwarding canary checks passed. Without the separate observations, all 29 completions projected as shell items. No raw command parsing was added to the exporter.

The projections excluded the command markers and checked synthetic identifiers. All three commands produced JSON and Markdown in each run, with empty analyzer stderr and no discarded assistant marker or forwarding canary in the reports. The analysis audit observed no write-capable opens during projection or rendering. Temporary data expired on container exit.

These results qualify the [in-memory observation interface](../../../guides/session-analysis.md#verified-native-command-observations) for this scripted fixture. The client verified payload bytes after removing command framing. They are not token estimates. Retry exclusion has unit coverage only. No natural false-positive rate or savings estimate follows from these runs.

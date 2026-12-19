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

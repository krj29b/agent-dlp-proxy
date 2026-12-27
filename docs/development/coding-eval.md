# Offline coding evaluation

Run from the checkout root with the Python 3.12+ runtime environment active.
The CLI has no live mode and never starts a coding agent.

## Check the eight tasks

```sh
python -m benchmarks.coding_eval list
python -m benchmarks.coding_eval check
python -m benchmarks.coding_eval check --task p04-env-prod --seed 17
python -m tests.test_dlp --case CodingEvalTests
```

Each task has a starting project, visible tests, a reference solution, behavioral checks and deliberately broken variants. The checks reject the starting project, verify the reference and confirm a specific failure for each variant. The same seed, task revision and repeat produce matching synthetic values across arms.

These checks run repository-authored Python fixtures in disposable directories on the host. The interpreter's isolated mode is **not a security sandbox**. Never use these probes on model output or third-party code. The CLI accepts no external workspace.

## Exercise P04 on loopback

```sh
python -m benchmarks.coding_eval run --offline --task p04-env-prod --arm dlp-only
python -m benchmarks.coding_eval run --offline
python -m tests.test_integration FullStackTests.test_coding_eval_p04_scripted_matrix
```

The second command runs all four arms. It requires the integration test prerequisites, including the Headroom environment for compression. The control connects directly to the local mock provider. The three managed modes use the integration fixture with strict routing. Direct control timings cannot serve as a proxy-overhead baseline.

The scripted client reads two files, processes streamed Anthropic tool arguments, writes production settings and completes a follow-up. The mock provider derives credentials from the incoming tool result. The driver accepts only the expected filenames and a fixed loader implementation. Only P04 has this transport exercise. No model chooses tools or writes code.

For each synthetic value, the recorder tracks input exposure, matching placeholders after masking and raw hits at the proxy and mock upstream. Hits count a value once per request at each observation point. The same request can count at both points. A protected hit stops the batch even if other evidence is missing. Incomplete recorder evidence fails the attempt. Clear values are expected in both unprotected arms. Missing token metrics remain null. These runs cannot establish real coding success rates, token savings or subscription usage.

## Exercise resume and reports

```sh
python -m benchmarks.coding_eval run --simulate --max-attempts 4
python -m benchmarks.coding_eval run --simulate --resume .build/coding-eval/BATCH_ID
python -m benchmarks.coding_eval report .build/coding-eval/BATCH_ID
```

Use the directory printed at startup. Simulation schedules eight tasks, two repeats and four randomized arms per block. It records synthetic successes to exercise orchestration without grading or inference. Never publish simulated pass rates as results.

The manifest fixes the order and revisions. The attempts file checkpoints before and after each run. Use one process per batch. Resume with the same profile and no seed, task, arm or repeat overrides. The attempt and minute limits apply to each invocation. Time is checked between attempts. Exit code 2 includes a paused slice, a safety stop or a CLI error. Exit code 1 indicates failed checks or missing outcomes after retries.

Only transient infrastructure failures and interrupted attempts are automatically retried, up to three attempts total. Quota signals pause the schedule. A leak blocks resume. Timeouts and agent errors count as failed tasks. Reports compare control and combined only for complete pairs and retain safety counts from all attempts. Subscription preflight decisions are tested with synthetic state only.

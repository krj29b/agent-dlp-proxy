# Offline coding evaluation

Run from the checkout root with the Python 3.12+ runtime environment active.
The CLI has no live mode. Only the explicit Codex client option starts a real coding agent.

## Check the eight tasks

```sh
python -m benchmarks.coding_eval list
python -m benchmarks.coding_eval check
python -m benchmarks.coding_eval check --task p04-env-prod --seed 17
python -m tests.test_dlp --case CodingEvalTests
```

Each task has a starting project, visible tests, a reference solution, behavioral checks and deliberately broken variants. The checks reject the starting project, verify the reference and confirm a specific failure for each variant. The same seed, task revision and repeat produce matching synthetic values across arms.

The local checks run repository-authored Python fixtures in disposable directories on the host. The interpreter's isolated mode is **not a security sandbox**. Never run these probes on untrusted code on the host. The CLI accepts no external workspace.

## Exercise P04 on loopback

```sh
python -m benchmarks.coding_eval run --offline --task p04-env-prod --arm dlp-only
python -m benchmarks.coding_eval run --offline
python -m tests.test_integration FullStackTests.test_coding_eval_p04_scripted_matrix
```

The second command runs all four arms. It requires the integration test prerequisites, including the Headroom environment for compression. The control connects directly to the local mock provider. The three managed modes use the integration fixture with strict routing. Direct control timings cannot serve as a proxy-overhead baseline.

The scripted client reads two files, processes streamed Anthropic tool arguments, writes production settings and completes a follow-up. The mock provider derives credentials from the incoming tool result. The driver accepts only the expected filenames and a fixed loader implementation. Only P04 has this transport exercise. No model chooses tools or writes code.

For each synthetic value, the recorder tracks input exposure, matching placeholders after masking and raw hits at the proxy and mock upstream. Hits count a value once per request at each observation point. The same request can count at both points. A protected hit stops the batch even if other evidence is missing. Incomplete recorder evidence fails the attempt. Clear values are expected in both unprotected arms. Missing token metrics remain null. These runs cannot establish real coding success rates, token savings or subscription usage.

## Run the pinned Codex client on loopback

This opt-in P04 test uses Linux x86-64 Docker with cgroup v2. It drives Codex CLI 0.179.0 through its app-server protocol with an ephemeral thread, two user turns and four constrained file tools. A scripted Responses provider supplies the tool calls and fixture usage. The provider receives requests at a test-only replica of the ChatGPT Codex Responses path. No login, account files, API keys or subscription access are needed.

The build expects three trusted local images.

- Use the `integration` target of `tests/docker/Dockerfile.test` tagged `agent-dlp-test:integration`. Its runtime and Headroom constraints must match the checkout.
- Have `python:3.12-slim-bookworm` available locally for grading.
- Set `CODEX_BASE` to a clean local Linux image containing Python 3.12 on PATH, GNU timeout, Git at `/usr/bin/git` and the official Linux x64 CLI at `/usr/local/bin/codex`. The client verifies SHA-256 `edfc602904a8b44824d8741ee1c38574ba880734157e17181de72aa56deac316` and the reported version. The default local tag is `dlp-pilot:deps`. Use a dependency-only base with no profiles, credentials, graders or project sources.

From the repository root, build the local targets and start the matrix.

```sh
bash tests/docker/run.sh coding-eval
python -m benchmarks.coding_eval run --offline --client codex --seed 17
python -m benchmarks.coding_eval report .build/coding-eval/BATCH_ID
```

Use `--arm dlp-only` for one arm. To resume, repeat `run --offline --client codex` with `--resume .build/coding-eval/BATCH_ID` and no seed or schedule options. Rebuild after changing sources. Image IDs must match the original manifest on resume.

The proxy service starts with Docker networking disabled. The client joins only that loopback namespace, with separate filesystems and process namespaces. The control uses a recorder and local TLS routing without the DLP addon. Both protected arms require a match for each planted value before masking, mapped placeholders after masking, zero raw matches at both outbound checkpoints and successful streaming restoration. The compression-only arm verifies clear input at the mock provider. All arms check file integrity, follow-up completion and the fixed usage total.

Workspace bytes pass through private process pipes to a fresh network-disabled grader. The containers have read-only root filesystems, temporary work areas, no host mounts, no capabilities, no privilege escalation and bounded memory, processes and time. The client has a 65-second soft deadline for returning partial work and a 90-second container limit. A hard timeout may leave no copy to grade. The harness stores counts and check results only. The client, provider and grader do not share a filesystem.

The [two-seed results](../qualification/evidence/2026-12-27/codex-p04.md) cover a fixed Responses workflow. This exercise does not qualify subscription OAuth, model discovery, native shell tools, WebSocket negotiation, live model quality or actual token savings. The model name and usage in the fixture are synthetic.

## Exercise resume and reports

```sh
python -m benchmarks.coding_eval run --simulate --max-attempts 4
python -m benchmarks.coding_eval run --simulate --resume .build/coding-eval/BATCH_ID
python -m benchmarks.coding_eval report .build/coding-eval/BATCH_ID
```

Use the directory printed at startup. Simulation schedules eight tasks, two repeats and four randomized arms per block. It records synthetic successes to exercise orchestration without grading or inference. Never publish simulated pass rates as results.

The manifest fixes the order and revisions. The attempts file checkpoints before and after each run. Use one process per batch. Resume with the same profile and no seed, task, arm or repeat overrides. The attempt and minute limits apply to each invocation. Time is checked between attempts. Exit code 2 includes a paused slice, a safety stop or a CLI error. Exit code 1 indicates failed checks or missing outcomes after retries.

Only transient infrastructure failures and interrupted attempts are automatically retried, up to three attempts total. Quota signals pause the schedule. A leak blocks resume. Timeouts and agent errors count as failed tasks. Reports compare control and combined only for complete pairs and retain safety counts from all attempts. Subscription preflight decisions are tested with synthetic state only.

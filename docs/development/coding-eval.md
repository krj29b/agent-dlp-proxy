# Coding evaluation

Run from the checkout root with the Python 3.12+ runtime environment active.
The explicit Codex and Claude client options start real coding agents. Subscription traffic requires the separate `--live` mode and interactive approval.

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

## Prepare the offline Claude Code matrix

The experimental `--offline --client claude` profile supports all eight tasks. Omitting `--task` selects P04. Choose `--task all` for one complete four-arm matrix or specify a single task ID. It requires Linux x86-64 Docker with cgroup v2 and the trusted local integration and grader bases described below. Supply a clean, credential-free local `agent-dlp-eval:claude-deps` image containing the official native Linux x64 Claude Code 2.1.358 executable at `/usr/local/bin/claude`. The Dockerfile pins the Linux x64 digest from the [official release manifest](https://storage.googleapis.com/claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases/2.1.358/manifest.json). The build copies only the binary into the clean Python base and verifies its digest. The runner checks the Docker platform, cgroup version and resource limit support before creating a batch. The client checks the reported version, and the manifest pins all three image IDs for resume.

```sh
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target claude-client -t agent-dlp-eval:claude-client .
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target service -t agent-dlp-eval:claude-service .
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target grader -t agent-dlp-eval:claude-grader .
python -m benchmarks.coding_eval run --offline --client claude --seed 17 --task all
python -m benchmarks.coding_eval report .build/coding-eval/BATCH_ID
```

Only loopback is available. The print client uses a synthetic API key and the existing P04 fixture model label. The mock Messages endpoint streams one Read or Write per turn, then a final answer. It checks ordered tool results and derives credential values from returned file contents. P08 reads the current database configuration and all 80 incident reports in ten chunks before writing two files. The manifest records a per-task turn limit from 3 to 14. Each turn contributes 10 input and 5 output fixture tokens. The harness compares the client counts, including cache reads and writes, with the usage from the emitted SSE events. The grader checks a separate copy of the workspace. A hard container timeout may leave no copy. The client has no shell tool or login mount. Live and rehearsal modes reject this profile.

On 2027-01-01 Claude Code 2.1.358 passed all 32 seed-17 slots on the first attempt. All 180 tool calls and 212 Messages requests completed. Usage reconciled to 2,120 input and 1,060 output fixture tokens. The protected arms recorded zero raw matches at both checkpoints. Each clear arm recorded 51 matches at each checkpoint. The saved artifacts contained no planted values or synthetic API key.

P05 passed all four arms with exact private-key restoration. DLP-only and combined recorded zero raw matches for the private key and client secret. Control and compression-only each recorded both credentials on all four follow-up requests.

In the initial 2026-12-31 seed-17 matrix, Claude Code 2.1.358 passed 30 of 32 slots. Control and compression-only each passed eight tasks. DLP-only and combined each passed seven. Both protected P05 runs exhausted the three-attempt limit. The scanner stored the JSON-escaped private key from a numbered Read, so the restored staging file contained literal newline escapes. The grader rejected the value and the observer could not confirm an exact mapping. Neither protected arm exposed raw fixture values. The repair decodes a complete PEM in a numbered JSON `private_key` field before assigning a placeholder. Restoration escapes the logical value according to the destination, including nested JSON in streamed Write arguments.

Across all 36 attempts, 196 tool calls and 232 Messages requests reconciled with the fixture usage. Both clear arms recorded 51 credential matches each at each checkpoint. The count includes at most one match per credential per request. Artifact scans found no fixture credentials. An earlier batch stopped during P06 after two timeouts. Its results are excluded. The revised parser separates numbered lines from CLI notices.

The [two-seed matrix](../qualification/evidence/2026-12-30/claude-p04.md) passed all eight sessions with Claude Code 2.1.358. A passing fixture run covers CLI transport and file restoration only. It cannot establish subscription compatibility, model quality or real usage.

## Rehearse Claude authentication offline

Use the same trusted bases and cgroup v2 engine as the Claude P04 matrix. Build separate tags to preserve the original batch images.

```sh
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target claude-client -t agent-dlp-eval:claude-preflight-client .
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target service -t agent-dlp-eval:claude-preflight-service .
python -m benchmarks.coding_eval claude-preflight
python -m benchmarks.coding_eval claude-preflight --private-rehearsal
```

Both rehearsals use synthetic authentication and a local TLS origin. The default uses loopback. The private rehearsal places the client and gateway on an isolated internal network without an external route. The client verifies direct egress is unavailable and probes an unauthorized proxy destination before authentication. The client creates a synthetic subscription login in its empty temporary home. It checks `claude auth status` for `claude.ai` before sending a one-turn prompt with tools disabled through the DLP-only proxy. The loopback mock requires the synthetic bearer, rejects an API key or advertised tools, and returns a streamed answer. The report includes only the image IDs, fixture authentication method, usage and completion evidence.

On 2026-12-30 Claude Code 2.1.358 passed with one Messages request, zero tools, 10 input and 5 output fixture tokens. The mock cannot validate a real account, plan eligibility, billing settings or live provider access. The private rehearsal also passed with the Sonnet 5.6 model identifier.

### One approved Claude subscription smoke test

Obtain fresh operator approval for one Sonnet 5.6 request. Confirm included plan capacity and disabled paid overages. Use the existing subscription sign-in from `claude auth login --claudeai`. The client receives only `~/.claude/.credentials.json` as a read-only mount linked into a fresh temporary home. Host settings and other profile files stay outside Docker. The harness requires a standalone `claudeAiOauth` entry with more than five minutes remaining. If the access credential is expired, renew it with the official CLI before starting the test. No setup token or API key is required.

After the private rehearsal passes on the same images, run `python -m benchmarks.coding_eval claude-preflight --live --confirm-included-only`. The client verifies OAuth selection before the fixed prompt. The gateway allows one streamed Messages POST for `claude-sonnet-5-6` without tools. It blocks other destinations and additional model requests. The harness compares the client and gateway usage counters. The client and gateway have 90-second and 120-second container limits respectively. A failure ends this invocation. Obtain new approval before any retry. The full Claude coding pilot remains disabled.

## Qualify Claude P04 with protected file tools

The `claude-p04` command runs a single seed-17 task with Claude Code 2.1.358 and Sonnet 5.6. Use the same clean bases as the offline matrix. Build these separate image tags and rehearse each arm before a live attempt.

```sh
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target claude-client -t agent-dlp-eval:claude-p04-client .
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target service -t agent-dlp-eval:claude-p04-service .
docker build --network=none -f tests/docker/Dockerfile.coding-eval --target grader -t agent-dlp-eval:claude-p04-grader .
python -m benchmarks.coding_eval claude-p04 --arm dlp-only --max-turns 9
python -m benchmarks.coding_eval claude-p04 --arm combined --max-turns 6
python -m benchmarks.coding_eval claude-p04 --arm control --max-turns 6
python -m benchmarks.coding_eval claude-p04 --arm compression-only --max-turns 6
```

The client has no native tools. A private MCP server in the gateway container exposes two file operations over an in-memory project. Only `prod.env` and `settings.py` are writable. The grader runs on a separate network-disabled copy. The control records traffic without modifying the body. Both compression arms use the Headroom relay. The gateway counts requests containing each synthetic value after the masking stage (`post_mask`) and immediately before forwarding to the provider (`upstream`). These points coincide for direct requests. Protected arms block any raw match at either point. Control and compression-only require positive counts for every value at both points. The `hits` counter counts protected violations only. Headroom runs with `HEADROOM_CCR_TOOL_INJECTION=lazy` to keep the tool list limited to the two fixture functions. A third tool stops the attempt.

The default uses a mock TLS origin and synthetic login. A live invocation requires the subscription smoke prerequisites, approval for the selected arm and request budget, and the same image IDs as the rehearsal. Add `--live --confirm-included-only` only after checking those conditions. Set `--max-turns` to the approved remaining Messages request count, from 1 through 9. Each invocation has a 16-operation limit and no automatic retry. Review `attempt.json` in the printed directory before continuing. A started-only checkpoint needs operator review. Stop on any failure, unexpected exposure or billing uncertainty.

Control and compression-only send all three unmasked synthetic credentials to Anthropic. Obtain explicit permission for that exposure before adding `--confirm-clear-synthetic` alongside the two live flags. The CLI rejects this extra flag for rehearsals and protected arms.

### Sonnet 5.6 live P04 results on 2026-12-31

All four arms passed one seed-17 task each on Linux x86-64 with cgroup v2. Each completed three streamed Messages requests and four file calls. The independent grader verified all three credentials, both loader behaviors and the absence of leftover placeholders. The client and gateway agreed on all four usage counters.

| Arm | Uncached input | Cache read | Cache write | Output | Total | Requests carrying each raw value upstream |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Control | 6 | 7,762 | 4,509 | 787 | 13,064 | 2 |
| DLP-only | 6 | 7,815 | 4,778 | 1,053 | 13,652 | 0 |
| Compression-only | 6 | 12,271 | 0 | 744 | 13,021 | 2 |
| Combined | 6 | 11,167 | 1,353 | 1,177 | 13,703 | 0 |

Each live run used the same images as its private rehearsal. The client and grader stayed fixed across arms. The gateway changed to add the combined relay and then the two clear arms. With one run per arm, different cache states and different gateway builds, these results cannot establish compression savings or billing impact.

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

Workspace bytes pass through private process pipes to a fresh network-disabled grader. The containers have read-only root filesystems, temporary work areas, no host mounts, no capabilities, no privilege escalation and bounded memory, processes and time. The current client has an 80-second interaction deadline and a 90-second container limit. The alarm includes initialization and all tool follow-ups. A hard timeout may leave no copy to grade. The client, provider and grader do not share a filesystem.

### Timing diagnostics

Older client images use 65 seconds. Preserve their image IDs and checkpoints. To test newer images alongside them, build the client and service targets as `agent-dlp-eval:timed-client` and `agent-dlp-eval:timed-service`. Keep the original grader. Add `--timed-images` to a new Codex gateway rehearsal or an approved live run and keep that option on resume. The harness still rejects mismatched image IDs. Record a change of images in a separate continuation with the prior batch ID, original image IDs and inherited terminal prefix. Flag comparisons spanning versions.

Client `turn_start_ms` and `interaction_ms` are relative to the start of the client interaction. A client failure of `interaction_deadline` identifies the cumulative alarm. Other timeout exceptions retain `timeout`. Gateway `request_timings` uses a separate monotonic clock starting at gateway readiness. Each admitted model or relay leg records offsets for admission, headers, response completion or error. Missing headers have a null status. Measure differences within one clock. Overall wall time includes setup and grading.

A model-side client disconnect increments `client_disconnects` in the Headroom relay summary. A disconnect on the relay leg counts as a relay error. Neither establishes the underlying source of latency. Failed pairing still stops a live batch. Diagnostics exclude exception text, URLs, request bodies and credentials.

The [two-seed results](../qualification/evidence/2026-12-27/codex-p04.md) cover a fixed Responses workflow. This exercise does not qualify subscription OAuth, model discovery, native shell tools, WebSocket negotiation, live model quality or actual token savings. The model name and usage in the fixture are synthetic.

## Rehearse the subscription gateway offline

Build the same three images as above. Both Codex modes support `--task all`. The default task is P04. The following commands run the pinned app-server against a scripted TLS origin with Docker networking disabled and no account mount.

```sh
python -m benchmarks.coding_eval run --rehearse --client codex --seed 17 --max-attempts 4
python -m benchmarks.coding_eval run --rehearse --client codex --seed 17 --task all --arm dlp-only --max-attempts 8
python -m benchmarks.coding_eval run --rehearse --client codex --seed 17 --task all --arm combined --max-attempts 8
```

In compression modes the rehearsal supplies a synthetic ChatGPT account header to exercise Headroom's subscription route. The relay checks that header and the mock origin checks the synthetic bearer. The gateway counts planted values before masking, after processing and at the final outbound boundary. Protected rehearsals require mapped placeholders for all planted values. Control and compression-only require clear values at the origin.

Each task has one user turn. A model response can request several fixture calls. The gateway buffers each SSE response to check the model, terminal event and tool names before release. Only `read_fixture` and `write_fixture` can access the in-memory file map. P08 splits its long incident report into 20 parts. A separate offline grader checks the returned files. See the [earlier single-call rehearsal results](../qualification/evidence/2026-12-29/codex-c-rehearsal.md).

### Headroom relay diagnostics

Headroom selects the ChatGPT endpoint for account-authenticated Codex requests even when a different base URL is configured. The evaluation service sets `HEADROOM_HTTP_PROXY` to a private CONNECT listener on loopback and supplies its temporary CA through `HEADROOM_CA_BUNDLE`. Headroom's direct network access remains restricted to loopback. The listener requires its own proxy session and accepts only the ChatGPT HTTPS destination. It validates the Responses POST, bearer, model, tools and outbound boundary before forwarding. In a rehearsal, the gateway sends that traffic to the local TLS mock.

The `relay` object in each compression attempt records tunnel, request, admission, reply and transport error counts, the last stage reached and the latest HTTP status from each hop. A Headroom 502 with zero received requests indicates failure before relay HTTP processing. A missing origin status means the relay has no upstream HTTP response to report. Successful runs require matching request, admission, reply and completion counts. A tunnel can carry multiple requests. Diagnostics omit header values, bodies and exception text.

### Independent request and tool limits

For `--rehearse` and `--live`, `--max-turns` caps model POSTs and `--max-tool-calls` caps fixture operations per task. Each accepts 1 through 32. The fixture cap defaults to 32. The manifest records both limits. Repeat the same limits on resume.

The P04 gateway rehearsal now reads two inputs, writes two outputs and reads all four files for verification. A fourth POST returns the final answer. Run the following offline regression with the rebuilt images.

```sh
python -m benchmarks.coding_eval run --rehearse --client codex --seed 17 --task p04-env-prod --arm dlp-only --max-attempts 1 --max-turns 4 --max-tool-calls 8
```

Reducing only the fixture cap to seven should stop the eighth call before the operation runs. Look for `client_failure=tool_limit`, eight `tool_attempts` and seven `tool_calls` in the attempt observations. Reducing only the POST cap to three should yield `request_stage=request_limit`. Both negative checks intentionally fail the task. The observations retain the latest cumulative `client_tokens` and the number of `usage_updates`. If the client stops during a group of tools, its latest token count can lag the gateway. Live usage reconciliation still requires an exact match.

### Luna tool compatibility

The gateway rehearsal and subscription modes use the same Luna model identifier and tool configuration. The pinned client reads its bundled model catalog before linking the login. It creates a temporary single-model catalog on tmpfs, preserving Luna's identity and instructions while disabling Responses Lite and removing the Code Mode restriction. Both changes are necessary for the pinned client to advertise standalone functions. The gateway admits only the two fixture functions and rejects executable tools. This test profile does not qualify the default Luna tool configuration.

The rehearsal exercises blocked WebSocket upgrades before HTTPS fallback. The adapter waits through explicit retry notifications for its active thread. It sends no additional user turn. Terminal errors and mismatched threads still stop the task. Reports include counts of upgrades, retry notifications, model requests reaching the final boundary and completed responses, plus the last request validation stage. A counted request can fail before forwarding.

## Subscription qualification

Obtain approval for each live invocation, either a slice or a bounded batch. Confirm the selected account has included usage remaining and paid overages disabled. The operator verifies billing settings manually. Only the client receives a read-only mount of the local Codex login file. The client must report ChatGPT authentication and have no default route. A temporary isolated Docker network connects it to the gateway. The gateway permits the account check and the Codex Responses route. There is no API fallback.

For a single serial pass over untouched slots, use `--batch-approval` with `--resume`, explicit attempt and minute limits, and the original profile. Test with `--rehearse` on a separate rehearsal batch first. To evaluate updated timeout diagnostics, build images with separate tags and create a distinct continuation manifest with `--continue-from PARENT_BATCH --timed-images`. It copies the parent terminal prefix and records the parent batch, image digests and deadline. It refuses to create a continuation when parent images are missing, the schedule is interrupted or a protected leak exists. Report the new image version as a separate cohort.

```bash
python -m benchmarks.coding_eval run --live --client codex --auth subscription --model gpt-5.6-luna --continue-from .build/coding-eval/PARENT_ID --timed-images --batch-approval --max-attempts 44 --max-minutes 240 --max-turns 32 --max-tool-calls 32
```

Confirm the batch ID, limits and exposure of synthetic values in the two clear arms. The existing recorded attempts must form a prefix of the schedule. The cumulative batch clock reserves nine minutes for the last attempt and teardown; resumed invocations subtract elapsed time from earlier `batch-*.json` receipts. Checkpoints bracket every attempt. Progress prints every four attempts and at the final slot. A local receipt records the budget and outcome. Each invocation requires fresh approval. Never reuse a receipt as approval. A safety stop, timeout, agent error or budget limit ends the invocation. No automatic retries. An interrupted or infrastructure-failed checkpoint needs operator review before a separate recovery attempt. A protected leak blocks resume.

An example live slice uses `run --live --client codex --auth subscription --model gpt-5.6-luna --task p04-env-prod --arm dlp-only --seed 17 --max-attempts 1 --max-turns 8 --max-tool-calls 16 --max-minutes 5`. This allows up to eight model POSTs and sixteen fixture operations. The 90-second client limit still applies. The slice clock reserves time for startup, grading and teardown. Live runs stop on an unsuccessful attempt and require fresh approval to resume. A protected leak blocks resume. Control and compression-only would send raw synthetic values to the provider.

## Exercise resume and reports

```sh
python -m benchmarks.coding_eval run --simulate --max-attempts 4
python -m benchmarks.coding_eval run --simulate --resume .build/coding-eval/BATCH_ID
python -m benchmarks.coding_eval report .build/coding-eval/BATCH_ID
```

Use the directory printed at startup. Simulation schedules eight tasks, two repeats and four randomized arms per block. It records synthetic successes to exercise orchestration without grading or inference. Never publish simulated pass rates as results.

The manifest fixes the order and revisions. The attempts file checkpoints before and after each run. Use one process per batch. Resume with the same profile and no seed, task, arm or repeat overrides. The attempt and minute limits apply to each invocation. Time is checked between attempts. Exit code 2 includes a paused slice, a safety stop or a CLI error. Exit code 1 indicates failed checks or missing outcomes after retries.

Offline runs retry transient infrastructure failures and interrupted attempts up to three attempts total. Quota signals pause the schedule. A leak blocks resume. Timeouts and agent errors count as failed tasks. Reports compare control and combined only for complete pairs and retain safety counts from all attempts.

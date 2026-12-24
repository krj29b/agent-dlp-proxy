# P1 installation and lifecycle qualification

STAB-07 covers installation and local operation of the code-first runtime. The clean-install workflow checks DLP-only, combined and compression-only on Windows x64, Linux x64, Linux ARM64 and macOS. The workflow must pass on the immutable release candidate before this task can be marked verified.

## Reproduce the checks

From a fresh, disposable checkout of the candidate, run one smoke command per checkout in Bash (Git Bash on Windows) with `uv` on PATH, access to the package repositories and no DLP configuration overrides in the environment.

```bash
git rev-parse HEAD
bash tests/test_install.sh dlp-only
# In separate fresh checkouts:
bash tests/test_install.sh combined
bash tests/test_install.sh compression-only
```

The test uses an empty managed Python directory, disables uv's package cache and config discovery, and installs wrappers into a checkout-local directory with a space in its name. It uses test CA and state directories, ports `28080` and `28781–28783` on loopback, and synthetic JSON and SSE traffic. Leave these ports free. The script prints OS and runtime versions, integer exit codes for unexpected failures, readiness and protection status, and the diagnostic reports. CI retains the live command output under the `Clean install` jobs.

## Evidence

| STAB-07 criterion | Evidence |
| --- | --- |
| Fresh install on declared platforms and deployment modes | [Smoke test](../../tests/test_install.sh) and [CI matrix](../../.github/workflows/ci.yml). See the platform results below. |
| Management, legacy launchers, precedence, mode, status, stats and shutdown | The smoke test uses the installed management CLI and legacy stats and stop launchers. `AgentCliTests` and `RuntimeConfigTests` exercise legacy agent arguments and exit codes, configuration precedence and mode selection. |
| Missing runtime, invalid config, occupied ports and unavailable services | The smoke test expects exit `3` for the absent runtime and exit `2` with `CONFIG_INVALID` for invalid mode. `RuntimeConfigTests.test_occupied_port_prevents_launch` and `LifecycleTests.test_status_detects_unowned_listener_and_dependency_crash` cover port conflicts and service failure. Lifecycle status supplies the service diagnostic, and doctor supplies preflight diagnostics. |
| Partial startup, repeated start/stop, ownership and cleanup | The smoke test requires matching start to leave the stack ready, repeated stop to succeed and the process registry to be removed. `LifecycleTests` covers lock contention, stale and reused process identities and shutdown failure. `FullStackTests` checks real loopback readiness, partial-start cleanup and restart. |
| Recovery and data preservation | The DLP-only smoke test rebuilds the runtime on the same revision and compares the configuration and user-data file after repair. It also verifies that a shutdown failure aborts recreation and leaves the running stack ready. See the [removal and recovery instructions](../guides/getting-started.md#check-readiness-recover-or-remove-the-installation). |
| Protection mode never silently changes on failure | The smoke test asserts the configured mode and protection when ready and stopped. `AgentCliTests` covers unready protected launch gating and compression-only rejection by legacy wrappers. `LifecycleTests` covers explicit recovery following a failed start. |

The smoke suite uses the wrapper configuration that leaves PATH edits to the operator. Persistent shell profile and Windows User PATH changes, system trust-store changes, live coding clients, and live providers require separate evidence. Same-revision recreation is the recovery path covered here. Cross-version upgrade and rollback, the optional developer tool environment, and prose NER are outside this qualification.

### Platform results

The local run used Windows x64 build 19045, Git Bash from Git `2.42.0.windows.2` and uv `0.13.5`. Hosted CI clean-install verification passed across all 12 platform × mode combinations on `89e970a3277ad9f0b985cdfa39356a51f8193973` ([CI run `46207177873`](https://github.com/krj29b/agent-dlp-proxy/actions/runs/46207177873)):

| Platform | DLP-only | Combined | Compression-only |
| --- | --- | --- | --- |
| Windows x64 | `pass` (CI job `141172439924` + local CPython 3.12.15) | `pass` (CI job `141172439956` + local CPython 3.12.15 / 3.11.17) | `pass` (CI job `141172439893` + local) |
| Linux x64 | `pass` (CI job `141172439941`) | `pass` (CI job `141172439937`) | `pass` (CI job `141172439997`) |
| Linux ARM64 | `pass` (CI job `141172439917`) | `pass` (CI job `141172439816`) | `pass` (CI job `141172439989`) |
| macOS | `pass` (CI job `141172439991`) | `pass` (CI job `141172439860`) | `pass` (CI job `141172440003`) |

On Windows, `.venv/Scripts/python.exe test_dlp.py` ran 78 tests and `.venv/Scripts/python.exe test_integration.py` ran 11 tests. Both completed with `OK`. The first `.quality-venv/Scripts/python.exe quality_gate.py` run exceeded the existing 1.5-second scanner latency budget while install checks were running. After those checks finished, the isolated quality-gate rerun returned `0` with `Quality gate: PASS` and 90% total reported coverage.

The DLP-only rerun deliberately supplied an invalid mode to the recreation command. It returned `1` and status stayed `READY` in DLP-only mode. Same-revision recreation then completed with `STOPPED` status and a passing preflight. A separate manual removal check moved the runtime and all ten Bash and Windows wrapper files out of that installation's paths and preserved the configuration, CA, user data and an unrelated file in the wrapper directory.

A Windows interrupted-installation fixture with an empty runtime reached environment recreation when the registry was absent. With an invalid registry present, the installer returned `1` before recreation.

In the DLP-only checkout, a test-owned TCP listener occupied a free loopback port before invoking `agent-dlp --proxy-port PORT start`. Startup returned `1` and status reported `FAILED`, `PORT_IN_USE`, and protection `unverified` with DLP-only still selected. The listener still accepted a connection after `agent-dlp --proxy-port PORT stop`.

The early Headroom smoke used the original uv environment command, which warned about the root project's Python 3.12 requirement. A separate Windows check of `uv venv --no-project --python 3.11 --python-preference only-managed` created the isolated environment with CPython 3.11.17 and no project-version warning.

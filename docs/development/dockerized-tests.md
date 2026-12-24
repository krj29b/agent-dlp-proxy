# Dockerized tests

Optional Docker-based test targets provide Linux parity from Windows/macOS, clean-room lockfile installs, hermetic network-isolation E2E checks, and disposable Layer 4 prose NER runs without modifying host `.venvs/`.

Native runs remain the default for fast unit tests (`tests.test_dlp`), Windows CA ACL tests (`tests/test_windows_ca_access.ps1`), and platform-specific dependency audits.

## Prerequisites

- Docker Engine / Docker Desktop with BuildKit and `docker compose` enabled (`docker info` must succeed).
- Bash (Git Bash on Windows).

## Commands

Run from the repository root via `tests/docker/run.sh`. The OpenCode and native command probes print their results to the terminal. Other targets write logs under `.build/docker-tests/`.

```bash
bash tests/docker/run.sh unit                            # full default unit suite
bash tests/docker/run.sh unit --case SessionReportTests  # one test class
bash tests/docker/run.sh clean-install dlp-only          # clean checkout install + POSIX CA access check
bash tests/docker/run.sh clean-install combined          # clean checkout install in combined mode
bash tests/docker/run.sh clean-install compression-only  # clean checkout install in compression-only mode
bash tests/docker/run.sh integration                     # transport + loopback TLS/Headroom integration suite
bash tests/docker/run.sh e2e combined                    # hermetic two-container E2E (combined or dlp-only)
bash tests/docker/run.sh all                             # clean-install (dlp-only), integration, and e2e
```

## Unit tests with loopback only

Use `unit` when the host sandbox blocks local connections needed by Python's asyncio event loop. Docker must be reachable from the shell. On Windows, the launcher checks Docker Desktop's standard installation directory if the CLI is missing from PATH.

The image build may download base images, Python and locked dependencies. The test container runs as the image's unprivileged user with `--network none`, no host mounts, all capabilities dropped and privilege escalation disabled. Loopback remains available inside the container.

Repeat `--case` to select multiple classes or individual `Class.test_method` names. The launcher writes a summary and failure details to `.build/docker-tests/unit-*.log` and returns a nonzero status on failure. The `all` target already runs the default suite through the clean installer.

## OpenCode file read and follow-up

Supply a trusted Linux OpenCode 2.4.5 binary matching the container architecture. Keep it outside the build context or in the excluded `.build/` directory.

```bash
bash tests/docker/run.sh opencode /path/to/linux/opencode
```

The integration image build may download dependencies. The test mounts the executable read-only and verifies isolation before starting the client. Each session gets a new temporary home and one synthetic file. The scripted provider uses loopback only. No account or provider key is needed.

The [probe](../../tests/docker/opencode_probe.py) compares direct, DLP-only and combined runs. It checks the read result at the provider, restoration in both answers, session continuity, request count and stream completion. For each protected mode, two more sessions send the last HTTP chunk immediately or after one second. The probe checks the post-terminal error count against independent error-hook observations and requires cleanup for every affected flow. See the [timing experiment](../qualification/evidence/2026-12-20/opencode-loopback.md#combined-mode-finding).

## Native command execution

The optional `native-exec` target requires a trusted Codex CLI 0.179.0 Linux executable matching the container architecture. Supply a directory containing only `usr/local/bin/codex` under its root, or replace the named build context value with `docker-image://` followed by a trusted image reference containing the same path. The probe was verified on Linux amd64. Build from the repository root.

```bash
docker build --build-context codex-source=./.build/codex-source \
    -f tests/docker/Dockerfile.native -t agent-dlp-qualification:native-probe tests/docker
bash tests/docker/run.sh native-exec
```

The build installs Bubblewrap and copies only the executable from the supplied source. The offline run passes the probe on stdin without mounting the checkout. It starts no model session and needs no credentials. It checks the nested read-only sandbox first. A verified read or a Bubblewrap namespace denial is a known control outcome. The second check requires actual execution under the app-server's restricted external sandbox policy. Docker provides that boundary. Use the launcher with its isolation flags intact.

The probe checks exact file contents, a passing test, an assertion failure and a deliberate exit 101 with a marker. Only check summaries are printed on success. A missing dependency, unexpected control result or failed external check exits nonzero. See the [native execution evidence](../qualification/evidence/2026-12-19/agent-self-analysis.md#native-execution-follow-up) for the separate scripted turn.

## Targets and isolation model

| Target | Definition | What it verifies |
| --- | --- | --- |
| `unit` | `tests/docker/Dockerfile.test` (integration stage) | Default `tests.test_dlp` suite or selected cases with loopback only. Optional prose models are excluded. |
| `clean-install` | `tests/docker/Dockerfile.test` | Fresh checkout (`.dockerignore` excludes `.venvs/`, local config, and secrets), `tests/test_install.sh`, and `tests/test_posix_ca_access.sh` (`dlp-only` mode). |
| `integration` | `tests/docker/Dockerfile.test` | Hash-locked `.venvs/runtime` + `.venvs/headroom` install using a BuildKit `uv` cache mount (`--mount=type=cache,target=/home/tester/.cache/uv`), followed by `tests.test_dlp --transport-only` and `tests.test_integration`. |
| `e2e` | `tests/docker/compose.e2e.yml` | Two containers (`proxy-under-test` and stdlib-only `synthetic-client`) on an `internal: true` Docker network (`dlp-e2e-internal`) with zero internet egress. |
| `prose` (opt-in) | `tests/docker/Dockerfile.prose` | Offline Layer 4 prose NER tests (`tests.test_dlp --with-prose-ner`, `DLP_ONNX=0`) with `--network none` and `model-cache/` mounted read-only at `/opt/model-cache`. |

### Hermetic E2E invariants (`e2e`)

- `proxy-under-test` (`tests/docker/e2e_proxy.py`) runs `running_stack` and shares **only** the public `ca-bundle.pem` and `ready.json` via a read-only volume (`ca-share`); `mitmproxy-ca.pem` stays private inside `proxy-under-test`.
- `synthetic-client` (`tests/docker/e2e_client.py`) verifies:
  1. No private key files are present in `/shared-ca`.
  2. Direct outbound TCP connections (internet `1.1.1.1:443` and direct mock-provider access) fail closed.
  3. Synthetic canary secrets round-trip losslessly through both JSON and chunked SSE responses over HTTPS via the proxy.
  4. Upstream mock-provider payloads and `dlp-stats.json` contain zero raw canary substrings while recording `redactions >= 1`.

### Opt-in Layer 4 prose NER (`prose`)

```bash
bash tests/docker/run.sh prose
```

Requires local Hugging Face models under `model-cache/` and runs completely offline (`--network none`, `HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`). The optional prose NER profile remains excluded from releases and default CI (see [dependency audit](../security/dependency-audit.md)).

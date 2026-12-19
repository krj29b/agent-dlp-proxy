# Dockerized tests

Optional Docker-based test targets provide Linux parity from Windows/macOS, clean-room lockfile installs, hermetic network-isolation E2E checks, and disposable Layer 4 prose NER runs without modifying host `.venvs/`.

Native runs remain the default for fast unit tests (`tests.test_dlp`), Windows CA ACL tests (`tests/test_windows_ca_access.ps1`), and platform-specific dependency audits.

## Prerequisites

- Docker Engine / Docker Desktop with BuildKit and `docker compose` enabled (`docker info` must succeed).
- Bash (Git Bash on Windows).

## Commands

Run from the repository root via `tests/docker/run.sh`. Output logs are written under `.build/docker-tests/`.

```bash
bash tests/docker/run.sh clean-install dlp-only          # clean checkout install + POSIX CA access check
bash tests/docker/run.sh clean-install combined          # clean checkout install in combined mode
bash tests/docker/run.sh clean-install compression-only  # clean checkout install in compression-only mode
bash tests/docker/run.sh integration                     # transport + loopback TLS/Headroom integration suite
bash tests/docker/run.sh e2e combined                    # hermetic two-container E2E (combined or dlp-only)
bash tests/docker/run.sh all                             # clean-install (dlp-only), integration, and e2e
```

## Targets and isolation model

| Target | Definition | What it verifies |
| --- | --- | --- |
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

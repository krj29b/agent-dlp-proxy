# Release qualification evidence

## v0.12.0 release verification

GitHub published [v0.12.0](https://github.com/krj29b/agent-dlp-proxy/releases/tag/v0.12.0) on 2026-12-24 at `c3cf8f6772335700859ce1d99647b77a2da4c985`. The [main workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51493124019) and [tag workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/51495286520) passed. See the [modular proxy results](evidence/2026-12-24/proxy-qualification.md) and [upgrade notes](upgrade-rollback.md#upgrading-from-v0110).

GitHub CLI verified the public manifest against the repository, workflow, tag, commit and hosted runner requirement. Its SHA-256 digest was `b04e4d3b37dff7eb8027f205d1722d053a276268ac0917bd6a9a8ba62916c7b2`. All eight listed assets matched.

On Windows, the verified source archive installed in a disposable directory with `--no-wrappers --no-start --skip-tests`. The CLI reported `0.12.0`. After sandbox timeouts and a CA directory ownership error, the DLP-only stack started with fresh account-owned state and CA directories on a separate loopback port. All three synthetic doctor protocol probes passed, status reported `READY` and stop exited successfully. This smoke check excluded live providers and combined mode.

## v0.11.0 release verification

GitHub published [v0.11.0](https://github.com/krj29b/agent-dlp-proxy/releases/tag/v0.11.0) on 2026-12-22 at `0d9c9472cad8bb78f2f46461ecbdcaea22fbdab8`. The [tag workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50955730496) passed, including upgrade and rollback on all four platforms and release attestation. The separate [main workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50955653668) at that commit reported macOS clean-install failures.

On 2026-12-24, GitHub CLI verified the published manifest against the repository, CI workflow, tag, source commit and hosted runner requirement. All eight listed files matched their SHA-256 digests. The manifest digest was `415d7c326201f6c2263cce3848ece15180fa8cc37dec8fbea978518ef7a38637`. This retrospective check covered published assets only. It did not repeat the draft download or clean-install smoke test.

## v0.10.0 release verification

On 2026-12-20, GitHub published [v0.10.0](https://github.com/krj29b/agent-dlp-proxy/releases/tag/v0.10.0) at `b56590e09d5c710ed790963e524fa2fbec25dcb9`. The [version policy](../reference/release-verification.md) calls for a minor release because JSON reports gained optional detector metadata. The published notes matched the reviewed upgrade guidance and changelog.

| Check | Result |
| --- | --- |
| [Release PR #127](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50687905958) | All 19 required checks passed before merge. |
| [Merged candidate](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50688594555) | 27 jobs passed, including quality, installation, full-stack integration, dependency audits, reproducible builds, upgrades and rollback. The generated notes listed no active audit exceptions. |
| [Tag workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50689845050) | 28 jobs passed, including signing and draft staging. The weekly job was skipped by design. |
| Draft and public assets | GitHub CLI verified the bundled attestation for `SHA256SUMS` against the repository, workflow, tag, commit and hosted runner requirement. All eight file hashes matched on both downloads. Both license reports passed the repository checker. The DLP and Headroom inventories contained 43 and 96 components respectively. |

The SHA-256 digest of both manifests was `fb655254073b2bbcc90d2dfce0f5d8ccb11819e08e54e18875c4a885b01ec4f2`.

### Windows public archive smoke test

The verified public source archive installed in a fresh directory with uv 0.13.5 and Python 3.12.15 using `--no-wrappers --no-start --skip-tests`. The installed CLI reported `agent-dlp 0.10.0`. The combined stack used a separate home and four dedicated loopback ports. The synthetic `doctor --protocol-probe --json` passed. Status reported `READY` with protection enabled on mapped routes and `STOPPED` after shutdown. [Live-provider qualification](protocol-compatibility.md) remains separate.

## v0.9.2 release verification

On 2026-12-20 the local and GitHub tags for [v0.9.2](https://github.com/krj29b/agent-dlp-proxy/releases/tag/v0.9.2) resolved to `581a3b2a743817f12d315ad56f95ad73ec9a7b38`. The project metadata and installed CLI both reported `0.9.2`. The maintainer confirmed approval of the published release notes.

The [tag workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50554743911) passed 28 jobs. The weekly job was skipped on the tag by design.

| Area | Evidence for this revision |
| --- | --- |
| Dependency integrity | Lock verification, actionlint, zizmor and both installed dependency audits passed. The candidate had no configured audit exceptions. The downloaded CycloneDX inventories contained 43 DLP and 96 Headroom components. Both downloaded license reports passed the repository checker. |
| Release artifacts | The reproducible build, archive installation, wheel check and signing job passed. GitHub CLI verified the bundled attestation for `SHA256SUMS` using the [release verification policy](../reference/release-verification.md#verify-a-tagged-release), including the workflow, tag, commit and hosted runner requirement. All eight listed files matched. |
| Installation and recovery | Clean installs, full-stack integration and [upgrade and rollback](upgrade-rollback.md) passed in the tag workflow. The rollback matrix covered Windows, macOS and Linux x64 and ARM64. |
| Compatibility and security | The [compatibility policy](../reference/compatibility-policy.md), [disclosure policy](../../.github/SECURITY.md) and [threat model](../security/threat-model.md) define the supported scope. The [PR #114 workflow](https://github.com/krj29b/agent-dlp-proxy/actions/runs/50552470952) passed the Gitleaks scan of the release PR commits. |
| Contribution and documentation | The [contributor guide](../../.github/CONTRIBUTING.md) covers the optional hook and dependency license checks. The four hosted quality gates passed, including local Markdown links and heading anchors. |
| Maintenance | The [weekly checks](../development/maintenance.md) ran separately on Windows with Python 3.12.15. Stability smoke, the five-sample benchmark with one warmup, 500 property cases per suite and the stability and profile unit tests passed. |

The verified manifest had SHA-256 digest `4ca09859ec22947f332628d9cf14b9974017b0bd2f666ec7600e89883d101120`.

### Public archive smoke test

On Windows, the published source archive installed in a fresh directory with uv 0.13.5 and Python 3.12.15. The installer used `--no-wrappers --no-start --skip-tests`. The combined stack started separately with a dedicated home and four loopback ports. The synthetic `doctor --protocol-probe --json` exited successfully, status reported `READY`, and status after `stop` reported `STOPPED`. This check covered local protocol behavior without live providers.

### Docker regression checks

The [Docker integration image](../development/dockerized-tests.md) built from the release revision with the evidence edits passed all 284 default unit tests and 28 full-stack integration tests on Linux with Python 3.12.15. The test container ran as UID 1000 with only loopback networking, no host mounts and all Linux capabilities dropped. The optional prose NER suite was excluded.

## Historical baseline (`v0.2.0`)

- **Project:** `agent-dlp-proxy`
- **Proposed version:** `0.2.0` (per [pyproject.toml](../../pyproject.toml); tag published after this PR passes all 19 CI checks and merges to `main`)
- **Verified baseline SHA:** `32f9f1ba0ae61d75a4d4a397d858b73cbe2c1251` (`32f9f1b`)
- **Hosted CI run:** [`46489771595`](https://github.com/krj29b/agent-dlp-proxy/actions/runs/46489771595) (`success` — 19/19 jobs passed)
- **Branch governance:** Active GitHub ruleset [`Protect main` (`28316991`)](https://github.com/krj29b/agent-dlp-proxy/rules/28316991) on `main` (blocks deletions/force pushes, requires PR + all 19 GitHub Actions checks on up-to-date branch, zero bypass actors)
- **Date:** 2026-11-30
- **Status:** `Verified` (ready for maintainer merge & `v0.2.0` tag once PR CI passes)

---

## 1. Reproducible Runtime Inputs and Inventory

| Input | Role | SHA-256 |
| --- | --- | --- |
| [constraints/dlp.txt](https://github.com/krj29b/agent-dlp-proxy/blob/32f9f1ba0ae61d75a4d4a397d858b73cbe2c1251/constraints/dlp.txt) | Universal constraint file for `.venv` (Python 3.12+) | `8124fb4b3cbb248d5fa9498a173515ad673e176ad5662437196c8000e0e3da9e` |
| [constraints/headroom.txt](https://github.com/krj29b/agent-dlp-proxy/blob/32f9f1ba0ae61d75a4d4a397d858b73cbe2c1251/constraints/headroom.txt) | Universal constraint file for `.headroom-venv` (Python 3.11) | `4dc1f275118382a5fe74562d409b99efcfc359136c264c3f9e3d51aa82be6e30` |

### Retained CI resolved-package inventories (`run 46489771595`)

| Profile | Runtime | CI Artifact | Artifact ID | Audit Findings |
| --- | --- | --- | --- | --- |
| Default DLP + `mitmdump` | `.venv` (Python 3.12) | `runtime-packages-dlp` | `15411711210` | `0` unapproved findings (time-bounded `LEDGER-03` exception for unreachable Tornado `6.5.10` CVEs, expires `2026-12-31`; see [dependency-audit.md](../security/dependency-audit.md)) |
| Headroom proxy | `.headroom-venv` (Python 3.11) | `runtime-packages-headroom` | `15410023976` | `0` findings |
| Prose NER (`prose` extra) | — | — | — | **Excluded** from release |

---

## 2. Linked Qualification and Evidence Records

- **P0 Security & Correctness (`INV-01`–`INV-08`, `P0-01`–`P0-06`):** [p0-requirements.md](p0-requirements.md)
- **P1 Installation & Lifecycle (`STAB-07`, 12 clean-install CI jobs):** [p1-qualification.md](p1-qualification.md)
- **P2 Protocol Compatibility & Streaming (`P2-06`):** [protocol-compatibility.md](protocol-compatibility.md)
- **P2 Performance & Regression Gates (`P2-08`):** [performance-regressions.md](performance-regressions.md)
- **Threat Model & Protection Boundary:** [threat-model.md](../security/threat-model.md)
- **System Architecture & ADRs:** [architecture.md](../development/architecture.md) · [ADR-001](../development/adr/ADR-001-independent-operating-modes.md) · [ADR-002](../development/adr/ADR-002-isolated-synthetic-diagnostics.md) · [ADR-003](../development/adr/ADR-003-route-registry-di.md) · [ADR-004](../development/adr/ADR-004-quality-gate-tier1.md)

---

## 3. Supported Scope, Changes Since `v0.1.0`, and Known Limitations

### Major additions in `v0.2.0`
- **Complete P2 Performance & Reliability suite (`P2-01`–`P2-08`):** Deterministic offline benchmark harness (`benchmarks/runner.py`), detector accuracy & restoration fidelity (`benchmarks/accuracy.py`), latency/throughput/resource profiler (`benchmarks/profile.py`), token & prompt-cache efficiency (`benchmarks/token_cache.py`), coding-task fidelity (`benchmarks/coding_fidelity.py`), provider protocol/streaming contract qualification (`benchmarks/protocol_fixtures.py`), stability/concurrency/fault-recovery suite (`benchmarks/stability.py`), and bounded overlap optimization + automated regression gates (`benchmarks/regression.py`).
- **Bounded compressed request support & diagnostics:** `dlp_headroom_addon.py` now supports `gzip`, `deflate`, and `zstd` request bodies with a strict 8 MiB decompression cap (`413` on bombs), records fixed sanitized `415` rejection reasons in `DLPStats`, and `agent_dlp.py` exports `CODEX_CA_CERTIFICATE`.
- **DLP accuracy fix:** Email detector now masks emails followed by sentence punctuation (PR #17).
- **Quality gate Tier 1 hardening (`ADR-004`):** Stdlib AST zero-ML import boundary check on `dlp/`, local Markdown link integrity check, two-tier branch coverage (`>= 85%` core DLP, `>= 80%` combined), Pyright `standard` mode, and expanded Ruff rules (`RUF,PTH,SIM,C4,PIE,ASYNC`).
- **CLI cleanup:** Retired redundant legacy shell entry points in favor of `agent-dlp` (PR #16).

### Explicitly excluded / limitations
- **Prose NER (`prose` extra):** Excluded due to upstream Transformers/Optimum ONNX advisories ([dependency-audit.md](../security/dependency-audit.md)).
- **Consumer OAuth / Antigravity routes:** Excluded from built-in core (`ADR-003`; operator-owned external TOML route packs supported).
- **Baseline exception (`LEDGER-03`, recorded expiry `2026-12-31`):** Time-bounded exception for unreachable `tornado==6.5.10` CVEs in the v0.2.0 `.venv` (`mitmdump` only). See the [dependency audit](../security/dependency-audit.md) for the current exception and expiry.
- **Test scope:** Automated qualification uses synthetic offline fixtures; live provider APIs, real commercial agent binaries, signed provenance/SBOM (P3), and cross-version upgrade/rollback automation remain deferred to P3.

---

## 4. Reconstructing and Verifying `v0.2.0`

For new releases, use the [release checklist](../development/release-checklist.md) and [upgrade and rollback qualification](upgrade-rollback.md).

This historical baseline predates signed build provenance. Subsequent tags built by the P3-02 workflow carry a checksum manifest and Sigstore bundle. Verification commands and the archive installation procedure are in the [release verification guide](../reference/release-verification.md).

```bash
git clone https://github.com/krj29b/agent-dlp-proxy.git
cd agent-dlp-proxy
git checkout v0.2.0
./install.sh                   # or: ./install.sh --mode dlp-only
agent-dlp doctor --protocol-probe
```

To repair an installation on the same revision while preserving local config and CA material: `agent-dlp stop && ./install.sh --recreate`.

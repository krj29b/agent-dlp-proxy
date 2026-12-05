# Release Baseline Qualification Evidence (`v0.2.0`)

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

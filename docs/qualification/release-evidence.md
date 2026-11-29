# Release Baseline Qualification Evidence (`STAB-08`)

- **Project:** `agent-dlp-proxy`
- **Proposed version:** `0.1.0` (per [pyproject.toml](../../pyproject.toml); tag not yet published pending maintainer authorization)
- **Verified baseline SHA:** `89e970a3277ad9f0b985cdfa39356a51f8193973` (`89e970a`)
- **Hosted CI run:** [`46207177873`](https://github.com/krj29b/agent-dlp-proxy/actions/runs/46207177873) (`success` — 19/19 jobs passed)
- **Branch governance:** Active GitHub ruleset [`Protect main` (`28316991`)](https://github.com/krj29b/agent-dlp-proxy/rules/28316991) on `main` (blocks deletions/force pushes, requires PR + all 19 GitHub Actions checks on up-to-date branch, zero bypass actors)
- **Date:** 2026-11-29
- **Status:** `Verified` (ready for maintainer release sign-off and tagging once this PR passes all 19 required CI checks)

---

## 1. Reproducible Runtime Inputs and Inventory

| Input | Role | SHA-256 |
| --- | --- | --- |
| [pyproject.toml](../../pyproject.toml) | Project metadata, direct pins (`mitmproxy==12.3.1`, `psutil==7.2.2`, `certifi==2026.11.20`, `headroom-ai[proxy]==0.45.0`), quality/audit config | `e035502fcad0e5ba2d05144db8348e442b28b4713a4d85dc3d75b2df04397014` |
| [constraints/dlp.txt](../../constraints/dlp.txt) | Universal constraint file for `.venv` (Python 3.12+) | `8124fb4b3cbb248d5fa9498a173515ad673e176ad5662437196c8000e0e3da9e` |
| [constraints/headroom.txt](../../constraints/headroom.txt) | Universal constraint file for `.headroom-venv` (Python 3.11) | `4dc1f275118382a5fe74562d409b99efcfc359136c264c3f9e3d51aa82be6e30` |

### Retained CI resolved-package inventories (`run 46207177873`)

| Profile | Runtime | CI Artifact | Artifact ID | Audit Findings |
| --- | --- | --- | --- | --- |
| Default DLP + `mitmdump` | `.venv` (Python 3.12) | `runtime-packages-dlp` | `15288006931` | `0` unapproved findings (time-bounded `LEDGER-03` exception for unreachable Tornado `6.5.10` CVEs, expires `2026-12-31`; see [dependency-audit.md](../dependency-audit.md)) |
| Headroom proxy | `.headroom-venv` (Python 3.11) | `runtime-packages-headroom` | `15288116548` | `0` findings |
| Prose NER (`prose` extra) | — | — | — | **Excluded** from initial qualified release |

---

## 2. Mandatory CI Verification Matrix (`89e970a`, Run `46207177873`)

All 19 required checks passed with zero skips, cancellations, or failures:

| Category | Job Name | Job ID | Result |
| --- | --- | --- | --- |
| Quality gate | `Quality gate (ubuntu-latest)` | `141172439899` | `pass` |
| Quality gate | `Quality gate (ubuntu-24.04-arm)` | `141172439847` | `pass` |
| Quality gate | `Quality gate (macos-latest)` | `141172439922` | `pass` |
| Quality gate | `Quality gate (windows-latest)` | `141172439947` | `pass` |
| Integration | `Full-stack integration` | `141172439900` | `pass` |
| Dependency audit | `Dependency audit (dlp)` | `141172439966` | `pass` |
| Dependency audit | `Dependency audit (headroom)` | `141172439661` | `pass` |
| Clean install | `Clean install (ubuntu-latest, combined)` | `141172439937` | `pass` |
| Clean install | `Clean install (ubuntu-latest, dlp-only)` | `141172439941` | `pass` |
| Clean install | `Clean install (ubuntu-latest, compression-only)` | `141172439997` | `pass` |
| Clean install | `Clean install (ubuntu-24.04-arm, combined)` | `141172439816` | `pass` |
| Clean install | `Clean install (ubuntu-24.04-arm, dlp-only)` | `141172439917` | `pass` |
| Clean install | `Clean install (ubuntu-24.04-arm, compression-only)` | `141172439989` | `pass` |
| Clean install | `Clean install (macos-latest, combined)` | `141172439860` | `pass` |
| Clean install | `Clean install (macos-latest, dlp-only)` | `141172439991` | `pass` |
| Clean install | `Clean install (macos-latest, compression-only)` | `141172440003` | `pass` |
| Clean install | `Clean install (windows-latest, combined)` | `141172439956` | `pass` |
| Clean install | `Clean install (windows-latest, dlp-only)` | `141172439924` | `pass` |
| Clean install | `Clean install (windows-latest, compression-only)` | `141172439893` | `pass` |

### Linked qualification records

- **P0 Security & Correctness (`INV-01`–`INV-08`, `P0-01`–`P0-06`):** [p0-requirements.md](p0-requirements.md)
- **P1 Installation & Lifecycle (`STAB-07`):** [p1-qualification.md](p1-qualification.md)
- **Threat Model & Protection Boundary:** [threat-model.md](../threat-model.md)
- **System Architecture & ADRs:** [architecture.md](../architecture.md) · [ADR-001](../adr/ADR-001-independent-operating-modes.md) · [ADR-002](../adr/ADR-002-isolated-synthetic-diagnostics.md) · [ADR-003](../adr/ADR-003-route-registry-di.md)

---

## 3. Supported Scope, Exclusions, and Known Limitations

### Supported in `0.1.0`
- **Platforms:** Linux x86-64, Linux ARM64, macOS, Windows x64 (Git Bash / PowerShell).
- **Modes:** `combined` (default), `dlp-only` (no Headroom runtime required), `compression-only` (explicitly unprotected).
- **Built-in routes:** `api.anthropic.com` (Messages & token count), `api.openai.com` (Chat Completions & Responses), `generativelanguage.googleapis.com` (Gemini generation & token count), plus operator-supplied declarative TOML route packs (`paths.routes_files` / `DLP_ROUTES_FILES`).
- **Built-in CLI agents:** `codex`, `claude` (extensible via external route packs).

### Explicitly excluded / unsupported
- **Prose NER (`prose` extra / `./install.sh --with-prose`):** Excluded due to upstream Transformers/Optimum ONNX advisories ([dependency-audit.md](../dependency-audit.md)).
- **Consumer OAuth / Antigravity routes (`chatgpt.com/backend-api/`, `v1internal`, `agy`):** Excluded from built-in core (`STAB-06`).
- **Live upstream & live client compatibility:** All CI and local qualification runs use synthetic offline mock providers. Live provider APIs and real commercial agent binaries are outside automated CI coverage.
- **Full-stack integration OS matrix:** `Full-stack integration` runs on Ubuntu x86-64 in CI and locally on Windows x64; macOS and Linux ARM64 are covered by `Quality gate` and `Clean install` (which runs `doctor --probe-protocol` in all 3 modes).
- **Independent second-party code review:** Currently a solo-maintained repository (`required_approving_review_count: 0` on `Protect main`).
- **Deferred P3 guarantees:** Signed release provenance (SLSA/Sigstore), full SBOM generation, automated cross-version upgrade/rollback testing, and long-running soak/benchmark harnesses (P2) remain deferred.

---

## 4. Reconstructing and Verifying the Candidate

```bash
git clone https://github.com/krj29b/agent-dlp-proxy.git
cd agent-dlp-proxy
git checkout <candidate-sha>   # verify with: git rev-parse HEAD
./install.sh                   # or: ./install.sh --mode dlp-only
agent-dlp doctor --probe-protocol
```

- **Identity verification:** Compare `git rev-parse HEAD` against the published release commit SHA (and optional signed tag once published).
- **Recovery / repair:** Re-run `./install.sh --recreate` on the same revision after stopping the stack (`agent-dlp stop`). User configuration (`agent-dlp.toml`, `dlp-policy.toml`) and CA material (`~/.mitmproxy`) are preserved. See [README.md](../../README.md#check-readiness-recover-or-remove-the-installation).

---

## 5. Draft Release Notes (`v0.1.0`)

- **Code-first DLP engine (`dlp/`):** Stdlib-only Python 3.12+ secret, PII, and policy scanner with per-request 96-bit placeholder isolation, offset-only SHA-256 caching, and cross-event SSE restoration.
- **DLP-before-compression architecture:** Fail-closed `mitmdump` addon (`413`/`415`/`422`/`503`) routing sanitized JSON to loopback Headroom (`8781`–`8783`) in `combined` mode, or directly to verified HTTPS providers in `dlp-only` mode.
- **Unified CLI & hardened lifecycle (`agent-dlp`):** `start`, `ensure`, `stop`, `restart`, `status` (human + JSON), `stats`, `doctor` (with offline synthetic `--probe-protocol`), and `run`, with PID+creation-time ownership checks and bounded 2 × 1 MiB rolling logs.
- **Extensible routing (`RouteRegistry`):** Strict built-in API-key scope with opt-in external declarative TOML route packs (`ADR-003`).
- **Active exception:** Time-bounded `LEDGER-03` exception for unreachable `tornado==6.5.10` CVEs in `.venv` (`mitmdump` only; expires `2026-12-31`).

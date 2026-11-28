# Stabilization Status and Failure Ledger

**Project:** `agent-dlp-proxy`  
**Tracking:** [NEXT_ACTIONS_PLAN.md](NEXT_ACTIONS_PLAN.md)  
**Updated:** 2026-11-28  

## 1. Repository Baseline

| Field | Value |
| --- | --- |
| Branch | `main` (tracking `origin/main`) |
| Full HEAD SHA | `e66c8961bf503297ec251b12df522ac6b0d1856c` (`e66c896`, `fix(audit): add time-bounded Tornado 6.5.10 exception (LEDGER-03)`) |
| Tags | None (`git tag -l` empty) |
| Latest CI run on `e66c896` | `46191312363` (`CI`, conclusion: `success` — all 7/7 jobs passed) |
| Preceding CI runs | `46180828598` (`758b88d`, `failure`), `46132424177` (`0d96327`, `failure`), `46131323368` (`f5f7d2e`, `failure`), `46130015458` (`ac58f2a`, `failure`), `46124567907` (`7c0d184`, `failure`), `46102473083` (`531f9ed`, `success`) |

### Access & Evidence Limitations

- Local `gh` CLI is unauthenticated (`GH_TOKEN` / `gh auth login` not configured), so raw GitHub Actions job logs (`actions/jobs/{id}/logs`) could not be downloaded.
- Job statuses, failed step names, and check-run annotations were retrieved via the public GitHub REST API (`api.github.com/repos/krj29b/agent-dlp-proxy`).
- Local verification ran on Windows (`.venv` and `.quality-venv` Python 3.12, `.headroom-venv` Python 3.11).

## 2. CI Job Matrix (`e66c896`, Run `46191312363`)

| Job ID | Job Name | Result | Failed Step | Notes |
| --- | --- | --- | --- | --- |
| `141122481696` | `Full-stack integration` | `pass` | — | Ubuntu loopback pipeline |
| `141122481374` | `Dependency audit (headroom)` | `pass` | — | `0` findings |
| `141122481733` | `Quality gate (ubuntu-latest)` | `pass` | — | |
| `141122481610` | `Quality gate (ubuntu-24.04-arm)` | `pass` | — | |
| `141122481646` | `Quality gate (windows-latest)` | `pass` | — | Resolved by `eca37a7` (`LEDGER-01`) |
| `141122481725` | `Quality gate (macos-latest)` | `pass` | — | Resolved by `eca37a7` (`LEDGER-02`) |
| `141122481660` | `Dependency audit (dlp)` | `pass` | — | `LEDGER-03` time-bounded exception active (`expires 2026-12-31`) |

## 3. Failure Ledger

| ID | Classification | Affected Configurations | Status | Owner | Evidence | Proposed Action |
| --- | --- | --- | --- | --- | --- | --- |
| `LEDGER-01` | Test defect (platform path canonicalization) | `Quality gate (windows-latest)` | `Verified` | Maintainer | Fixed in `eca37a7` (`test_dlp.py`: `Path(folder).resolve()`). Passing on CI run `46191312363` (job `141122481646`). | Closed. |
| `LEDGER-02` | Test defect (platform path canonicalization) | `Quality gate (macos-latest)` | `Verified` | Maintainer | Passing on CI run `46191312363` (job `141122481725`) after `eca37a7` resolved `/var` -> `/private/var` temp path canonicalization. | Closed. |
| `LEDGER-03` | Dependency advisory | `Dependency audit (dlp)` (`.venv`, Python 3.12) | `Approved exception` (expires `2026-12-31`) | Maintainer | `tornado==6.5.10` (via `mitmproxy==12.3.1` in `constraints/dlp.txt`) reports 4 Low/Medium CVEs (`CVE-2026-116577`, `CVE-2026-115927`, `CVE-2026-116578`, `CVE-2026-126347`; fixed in `6.6`/`6.6.1`). `mitmdump` does not import `tornado`. Maintainer-approved time-bounded, expiry-enforced exception landed in `e66c896`; passing on CI run `46191312363` (job `141122481660`). See [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md). | Remove exception once `mitmproxy` allows `tornado>=6.6.1` or before `2026-12-31`. |
| `LEDGER-04` | Dependency advisory | `Dependency audit (prose)` (`.venv` + `prose` extra) | `Out of scope` | Maintainer | Excluded in `84698dc` (`prose` extra, `constraints/prose.txt`, `./install.sh --with-prose`, and CI `prose` audit job removed for first qualified release). | Closed for initial release. |
| `LEDGER-05` | Infrastructure / workflow deprecation (non-blocking) | All CI jobs (`.github/workflows/ci.yml`) | `Verified` | Maintainer | Upgraded to `actions/checkout@v7`, `actions/upload-artifact@v7`, `astral-sh/setup-uv@v10.4.0` with per-job `cache-dependency-glob` (`84698dc`, `758b88d`). All 7/7 jobs passed cleanly on run `46191312363`. | Closed. |

## 4. Stabilization Task Status

| Task | State | Notes |
| --- | --- | --- |
| `STAB-01` Baseline & failure ledger | `Verified` | Refreshed to `main` (`e66c896`, CI run `46191312363`). |
| `STAB-02` Stable integration boundaries | `Not started` | Requires maintainer confirmation of branch protection or manual merge gate on `main`. |
| `STAB-03` Cross-platform quality gates | `Verified` | All 4 OS quality gates + `Full-stack integration` passed on CI run `46191312363` (`e66c896`). |
| `STAB-04` Dependency audit blockers | `Verified` | `prose` excluded (`84698dc`), `headroom` green (`0` findings, job `141122481374`), `dlp` green with time-bounded `LEDGER-03` exception (`expires 2026-12-31`, job `141122481660`) on CI run `46191312363` (`e66c896`). |
| `STAB-05` Qualify P0 security & correctness | `Verified` | Matrix in [p0-requirements.md](qualification/p0-requirements.md); `P0-01`–`P0-06` and `INV-01`–`INV-08` verified on `e66c896` (CI run `46191312363`). Final release qualification remains gated on `STAB-08`. |
| `STAB-06` Provider compliance & auth scope | `Verified` | Landed in `84698dc` and verified on CI run `46191312363` (`e66c896`). Core narrowed to documented API-key routes and `codex`/`claude`. |
| `STAB-07` Qualify P1 installation & lifecycle | `In progress` | [Local evidence and clean-install matrix](qualification/p1-qualification.md). Release qualification awaits the matrix on the immutable candidate. |
| `STAB-08` Qualified release baseline | `Not started` | Final gate after `STAB-02`–`STAB-07`. |

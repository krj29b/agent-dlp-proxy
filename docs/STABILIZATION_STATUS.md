# Stabilization Status and Failure Ledger

**Project:** `agent-dlp-proxy`  
**Tracking:** [NEXT_ACTIONS_PLAN.md](NEXT_ACTIONS_PLAN.md)  
**Updated:** 2026-11-28  

## 1. Repository Baseline

| Field | Value |
| --- | --- |
| Branch | `main` (tracking `origin/main`) |
| Full HEAD SHA | `758b88d` (`fix(ci): pin astral-sh/setup-uv to v10.4.0`) |
| Tags | None (`git tag -l` empty) |
| Latest CI run on `758b88d` | `46180828598` (`CI`, conclusion: `failure` — 6/7 jobs passed; only `Dependency audit (dlp)` failed on `LEDGER-03` before maintainer-approved exception) |
| Preceding CI runs | `46132424177` (`0d96327`, `failure`), `46131323368` (`f5f7d2e`, `failure`), `46130015458` (`ac58f2a`, `failure`), `46124567907` (`7c0d184`, `failure`), `46102473083` (`531f9ed`, `success`) |

### Access & Evidence Limitations

- Local `gh` CLI is unauthenticated (`GH_TOKEN` / `gh auth login` not configured), so raw GitHub Actions job logs (`actions/jobs/{id}/logs`) could not be downloaded.
- Job statuses, failed step names, and check-run annotations were retrieved via the public GitHub REST API (`api.github.com/repos/krj29b/agent-dlp-proxy`).
- Local verification ran on Windows (`.venv` and `.quality-venv` Python 3.12, `.headroom-venv` Python 3.11).

## 2. CI Job Matrix (`758b88d`, Run `46180828598`)

| Job ID | Job Name | Result | Failed Step | Notes |
| --- | --- | --- | --- | --- |
| `141089737114` | `Full-stack integration` | `pass` | — | Ubuntu loopback pipeline |
| `141089737363` | `Dependency audit (headroom)` | `pass` | — | `0` findings |
| `141089737354` | `Quality gate (ubuntu-latest)` | `pass` | — | |
| `141089737381` | `Quality gate (ubuntu-24.04-arm)` | `pass` | — | |
| `141089737403` | `Quality gate (windows-latest)` | `pass` | — | Resolved by `eca37a7` (`LEDGER-01`) |
| `141089737395` | `Quality gate (macos-latest)` | `pass` | — | Resolved by `eca37a7` (`LEDGER-02`) |
| `141089737388` | `Dependency audit (dlp)` | `fail` | `Audit installed dependencies` | `LEDGER-03` — time-bounded exception approved (`expires 2026-12-31`), pending CI rerun |

## 3. Failure Ledger

| ID | Classification | Affected Configurations | Status | Owner | Evidence | Proposed Action |
| --- | --- | --- | --- | --- | --- | --- |
| `LEDGER-01` | Test defect (platform path canonicalization) | `Quality gate (windows-latest)` | `Verified` | Maintainer | Fixed in `eca37a7` (`test_dlp.py`: `Path(folder).resolve()`). Passing on CI run `46177047488` (job `141078006618`). | Closed. |
| `LEDGER-02` | Test defect (platform path canonicalization) | `Quality gate (macos-latest)` | `Verified` | Maintainer | Passing on CI run `46177047488` (job `141078006632`) after `eca37a7` resolved `/var` -> `/private/var` temp path canonicalization. | Closed. |
| `LEDGER-03` | Dependency advisory | `Dependency audit (dlp)` (`.venv`, Python 3.12) | `Approved exception` (expires `2026-12-31`) | Maintainer | `tornado==6.5.10` (via `mitmproxy==12.3.1` in `constraints/dlp.txt`) reports 4 Low/Medium CVEs (`CVE-2026-116577`, `CVE-2026-115927`, `CVE-2026-116578`, `CVE-2026-126347`; fixed in `6.6`/`6.6.1`). `mitmdump` does not import `tornado`. Maintainer approved a time-bounded, expiry-enforced exception in `pyproject.toml` / `quality_gate.py`. See [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md). | Verify green `Dependency audit (dlp)` on next CI run; remove exception once `mitmproxy` allows `tornado>=6.6.1` or before `2026-12-31`. |
| `LEDGER-04` | Dependency advisory | `Dependency audit (prose)` (`.venv` + `prose` extra) | `Out of scope` | Maintainer | Excluded in `84698dc` (`prose` extra, `constraints/prose.txt`, `./install.sh --with-prose`, and CI `prose` audit job removed for first qualified release). | Closed for initial release. |
| `LEDGER-05` | Infrastructure / workflow deprecation (non-blocking) | All CI jobs (`.github/workflows/ci.yml`) | `Verified` | Maintainer | Upgraded to `actions/checkout@v7`, `actions/upload-artifact@v7`, `astral-sh/setup-uv@v10.4.0` with per-job `cache-dependency-glob` (`84698dc`, `758b88d`). All 6 non-Tornado jobs passed cleanly on run `46180828598`. | Closed. |

## 4. Stabilization Task Status

| Task | State | Notes |
| --- | --- | --- |
| `STAB-01` Baseline & failure ledger | `Verified` | Refreshed to `main` (`758b88d`, CI run `46180828598`). |
| `STAB-02` Stable integration boundaries | `Not started` | Requires maintainer confirmation of branch protection or manual merge gate on `main`. |
| `STAB-03` Cross-platform quality gates | `Verified` | All 4 OS quality gates + `Full-stack integration` passed on CI run `46180828598` (`758b88d`). |
| `STAB-04` Dependency audit blockers | `In progress` | `prose` excluded (`84698dc`), `headroom` green (`0` findings), `LEDGER-03` time-bounded exception (`expires 2026-12-31`) implemented; pending CI run. |
| `STAB-05` Qualify P0 security & correctness | `In progress` | Matrix in [p0-requirements.md](qualification/p0-requirements.md); `P0-01`–`P0-04`/`P0-06` verified; `P0-05` pending green `Dependency audit (dlp)` CI run. |
| `STAB-06` Provider compliance & auth scope | `Verified` | Landed in `84698dc` and verified on CI (`758b88d`). Core narrowed to documented API-key routes and `codex`/`claude`. |
| `STAB-07` Qualify P1 installation & lifecycle | `In progress` | Lifecycle and `RouteRegistry` tests pass; clean-install qualification pending. |
| `STAB-08` Qualified release baseline | `Not started` | Final gate after `STAB-02`–`STAB-07`. |

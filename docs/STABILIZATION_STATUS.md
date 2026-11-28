# Stabilization Status and Failure Ledger

**Project:** `agent-dlp-proxy`  
**Tracking:** [NEXT_ACTIONS_PLAN.md](NEXT_ACTIONS_PLAN.md)  
**Updated:** 2026-11-28  

## 1. Repository Baseline

| Field | Value |
| --- | --- |
| Branch | `main` (tracking `origin/main`) |
| Full HEAD SHA | `98db820` (`Inject provider routes and external TOML route packs via RouteRegistry`, plus uncommitted stabilization changes in working tree) |
| Tags | None (`git tag -l` empty) |
| Latest CI run on `98db820` | `46177047488` (`CI`, `2026-11-28T18:39:34Z`, conclusion: `failure` — only `Dependency audit (dlp)` and `Dependency audit (prose)` failed) |
| Preceding CI runs | `46132424177` (`0d96327`, `failure`), `46131323368` (`f5f7d2e`, `failure`), `46130015458` (`ac58f2a`, `failure`), `46124567907` (`7c0d184`, `failure`), `46102473083` (`531f9ed`, `success`) |

### Access & Evidence Limitations

- Local `gh` CLI is unauthenticated (`GH_TOKEN` / `gh auth login` not configured), so raw GitHub Actions job logs (`actions/jobs/{id}/logs`) could not be downloaded.
- Job statuses, failed step names, and check-run annotations were retrieved via the public GitHub REST API (`api.github.com/repos/krj29b/agent-dlp-proxy`).
- Local verification ran on Windows (`.venv` and `.quality-venv` Python 3.12, `.headroom-venv` Python 3.11).

## 2. CI Job Matrix (`98db820`, Run `46177047488`)

| Job ID | Job Name | Result | Failed Step | Notes |
| --- | --- | --- | --- | --- |
| `141078006555` | `Full-stack integration` | `pass` | — | Ubuntu loopback pipeline |
| `141078006323` | `Dependency audit (headroom)` | `pass` | — | Confirmed locally (`EXIT_HEADROOM=0`) |
| `141078006631` | `Quality gate (ubuntu-latest)` | `pass` | — | |
| `141078006671` | `Quality gate (ubuntu-24.04-arm)` | `pass` | — | |
| `141078006618` | `Quality gate (windows-latest)` | `pass` | — | Resolved by `eca37a7` (`LEDGER-01`) |
| `141078006632` | `Quality gate (macos-latest)` | `pass` | — | Resolved by `eca37a7` (`LEDGER-02`) |
| `141078006729` | `Dependency audit (dlp)` | `fail` | `Audit installed dependencies` | See `LEDGER-03` |
| `141078006591` | `Dependency audit (prose)` | `fail` | `Audit installed dependencies` | See `LEDGER-04` (`Out of scope` in working tree) |

## 3. Failure Ledger

| ID | Classification | Affected Configurations | Status | Owner | Evidence | Proposed Action |
| --- | --- | --- | --- | --- | --- | --- |
| `LEDGER-01` | Test defect (platform path canonicalization) | `Quality gate (windows-latest)` | `Verified` | Maintainer | Fixed in `eca37a7` (`test_dlp.py`: `Path(folder).resolve()`). Passing on CI run `46177047488` (job `141078006618`). | Closed. |
| `LEDGER-02` | Test defect (platform path canonicalization) | `Quality gate (macos-latest)` | `Verified` | Maintainer | Passing on CI run `46177047488` (job `141078006632`) after `eca37a7` resolved `/var` -> `/private/var` temp path canonicalization. | Closed. |
| `LEDGER-03` | Dependency advisory | `Dependency audit (dlp)` (`.venv`, Python 3.12) | `Blocked` | Maintainer | `tornado==6.5.10` (via `mitmproxy==12.3.1` in `constraints/dlp.txt`) reports 4 Low/Medium CVEs (`CVE-2026-116577`, `CVE-2026-115927`, `CVE-2026-116578`, `CVE-2026-126347`; fixed in `6.6`/`6.6.1`). PyPI confirms `mitmproxy==12.3.1` is latest and requires `tornado<=6.5.10,>=6.5.0`; `mitmdump` does not import `tornado`. See [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md). | Wait for upstream `mitmproxy` supporting `tornado>=6.6.1`, or record a time-bounded, maintainer-approved exception for `mitmdump`-only deployment. |
| `LEDGER-04` | Dependency advisory | `Dependency audit (prose)` (`.venv` + `prose` extra) | `Out of scope` (uncommitted; locally verified) | Maintainer | `constraints/prose.txt` pinned `transformers==4.57.6` due to `optimum-onnx==0.1.0` (`transformers<4.58.0`), flagging 9 records across 6 `PYSEC` IDs. Per `STAB-04`, excluded the `prose` extra, `constraints/prose.txt`, `./install.sh --with-prose`, and the CI `prose` audit job from the first qualified release. | Commit working-tree exclusion and confirm `dependency-audit` CI runs cleanly on `dlp` and `headroom` (subject to `LEDGER-03`). |
| `LEDGER-05` | Infrastructure / workflow deprecation (non-blocking) | All CI jobs (`.github/workflows/ci.yml`) | `Implemented` (uncommitted on `main`; pending CI run) | Maintainer | Check-run annotations reported Node.js 20 deprecation warnings and `setup-uv` cache glob mismatch. Upgraded `actions/checkout@v7`, `actions/upload-artifact@v7`, `astral-sh/setup-uv@v10.4.0` and configured per-job `cache-dependency-glob` in [.github/workflows/ci.yml](../.github/workflows/ci.yml). | Commit and verify clean annotations on the next CI run. |

## 4. Stabilization Task Status

| Task | State | Notes |
| --- | --- | --- |
| `STAB-01` Baseline & failure ledger | `Verified` | Refreshed to `main` (`98db820`, CI run `46177047488`). |
| `STAB-02` Stable integration boundaries | `Not started` | Requires maintainer confirmation of branch protection or manual merge gate on `main`. |
| `STAB-03` Cross-platform quality gates | `In progress` | `LEDGER-01` & `LEDGER-02` verified green on CI (`46177047488`); `LEDGER-05` + `pyproject.toml` `[dependency-groups].dev` config migration ready to verify on next CI run. |
| `STAB-04` Dependency audit blockers | `In progress` | `prose` profile (`LEDGER-04`) excluded and enforced; `LEDGER-03` (`tornado==6.5.10`) awaiting maintainer exception or upstream `mitmproxy` update. |
| `STAB-05` Qualify P0 security & correctness | `In progress` | Matrix in [p0-requirements.md](qualification/p0-requirements.md); `P0-01`–`P0-04`/`P0-06` verified locally on Windows; `P0-05` blocked on `LEDGER-03`. |
| `STAB-06` Provider compliance & auth scope | `Verified` (local; uncommitted) | Core narrowed to documented API-key routes (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`) and `codex`/`claude`; non-API-key client routes moved to `.build/external_route_pack/client-routes.toml` via `RouteRegistry` DI. |
| `STAB-07` Qualify P1 installation & lifecycle | `In progress` | Lifecycle and `RouteRegistry` tests pass locally; clean-install qualification pending `STAB-04` resolution. |
| `STAB-08` Qualified release baseline | `Not started` | Final gate after `STAB-02`–`STAB-07`. |

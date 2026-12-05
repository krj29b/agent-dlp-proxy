# ADR-004: Zero-Dependency Tier 1 Quality Gate Hardening

- **Status:** Accepted (implemented on `feat/quality-gate-tier1`)
- **Date:** 2026-11-29
- **Related:** [System Architecture](../architecture.md) · [quality_gate.py](../../../scripts/quality_gate.py) · [pyproject.toml](../../../pyproject.toml)

---

## Context

`agent-dlp-proxy` relies on [quality_gate.py](../../../scripts/quality_gate.py) as its fast local and CI pre-commit contract (`unref`, `ruff`, `radon`, `pyright`, `shellcheck`, `coverage`, `AGENTS.md` exception sync, and repo hygiene). As the codebase grew beyond `v0.1.0`, six concrete blind spots remained that could all be closed with **zero new dependencies**:

1. The zero-ML stdlib-only invariant for `dlp/` (excluding `dlp/prose.py`) was documented in `AGENTS.md` but not mechanically enforced.
2. Branch coverage only measured `dlp/` and `dlp_headroom_addon.py`, excluding orchestration modules (`route_registry.py`, `runtime_config.py`, `stack_state.py`, `service_runner.py`, `agent_dlp.py`, `stack.py`, `diagnostics.py`).
3. Pyright ran in `basic` mode, missing incompatible overrides and stale `# type: ignore` comments.
4. Ruff only checked `E4,E7,E9,F,B,S,UP`, missing `pathlib`, `asyncio`, and Ruff-specific correctness checks.
5. `dlp-policy.example.toml` was not validated against `dlp/policy.py` in unit tests.
6. Local relative Markdown links in `README.md`, `SECURITY.md`, `AGENTS.md`, and `docs/` were not checked automatically.

## Decision

Expand the default [quality_gate.py](../../../scripts/quality_gate.py) and [pyproject.toml](../../../pyproject.toml) checks using only existing tools and Python 3.12+ stdlib:

1. **Stdlib AST import-boundary check (`check_import_boundaries`):** Parse `dlp/*.py` (excluding `dlp/prose.py`) and fail if any module imports anything outside `sys.stdlib_module_names` or `dlp`.
2. **Two-tier branch coverage (`_run_branch_coverage`):** Measure `dlp`, `dlp_headroom_addon`, and all orchestration modules in a single `coverage run`, enforcing **`>= 85%`** on core DLP (`dlp/*`, `dlp_headroom_addon.py`) and **`>= 80%`** combined across core + orchestration.
3. **Pyright `standard` mode:** Upgrade `[tool.pyright]` to `typeCheckingMode = "standard"`, `reportUnnecessaryTypeIgnoreComment = "error"`, and `reportMissingTypeStubs = "none"`.
4. **Expanded Ruff rules:** Enable `RUF,PTH,SIM,C4,PIE,ASYNC` in `[tool.ruff.lint]` alongside `E4,E7,E9,F,B,S,UP`.
5. **Example policy schema test:** Assert `load_policy(ROOT / "dlp-policy.example.toml")` succeeds with expected defaults in `test_dlp.py`.
6. **Local Markdown link integrity (`check_doc_links`):** Verify all local relative links across tracked `README.md`, `SECURITY.md`, `AGENTS.md`, and `docs/**/*.md` resolve to existing files.

Heavier external tools (`gitleaks`, `hypothesis`, `actionlint`/`zizmor`, `pip-licenses`, `mutmut`) remain deferred to Tier 2/3 (P2/P3) so the local commit gate stays fast and dependency-free.

## Alternatives Considered

- **Third-party `import-linter` and `lychee` binaries:** Adds installation and cross-platform maintenance overhead for invariants that take ~25 lines of stdlib `ast` / `re` / `Path`.
- **Single flat 85% coverage floor across all orchestration files immediately:** Would either block adoption or encourage low-value mock tests for platform-specific process-launch code (`stack.py`, `diagnostics.py`) already exercised by `test_integration.py` and `Clean install` CI.

## Consequences

- **Positive:**
  - Zero new dependencies in `.venv` or `.quality-venv`; local gate remains `< 5 s`.
  - Zero-ML boundary, example policy schema, and tracked doc links are now mechanically enforced on every commit and all 4 CI OSes.
  - Orchestration coverage regressions are caught while preserving the strict `>= 85%` core DLP bar.
- **Trade-offs:**
  - `check_doc_links` checks local relative file existence only (not external HTTP URLs or in-file anchor headings).

# Agent onboarding

## Project overview

`agent-dlp-proxy` is a local code-first DLP and token-compression proxy stack for CLI coding agents (`codex`, `claude`, `opencode`):

- `src/agent_dlp/dlp/` — deterministic DLP engine (`types.py`, `secrets.py`, `pii.py`, `policy.py`, `provenance.py`, `engine.py`, `sse.py`, `local.py`, `usage.py`) plus optional Layer 4 prose NER (`prose.py`).
- `src/agent_dlp/hooks/` — extensible agent-native DLP runtime hook adapters and lifecycle manager (`types.py`, `engine.py`, `adapters.py`, `lifecycle.py`) for `claude-code`, `codex`, `gemini-cli`, `cursor`, and `opencode`.
- `src/agent_dlp/proxy/` — modular mitmproxy addon (`addon.py`) routing mapped HTTPS JSON/SSE endpoints (`ENDPOINTS`) through Headroom and restoring per-request placeholders, split across `request_handler.py`, `response_handler.py`, `transport.py`, `resource_budget.py`, `telemetry.py`, `events.py`, `routes.py`, and `session.py`.
- `src/agent_dlp/stack/` — cross-platform lifecycle manager (`manager.py`: `start`, `ensure`, `stop`, `restart`) for mitmproxy (`8080`) and Headroom backends (`8781` Anthropic, `8782` OpenAI/Codex, `8783` Google), split across `health.py`, `state.py`, `fs.py`, `stats.py`, `dlp_stats.py`, `stats_render.py`, `report.py`, `telemetry_diff.py`, `agent_logs.py`, `hook_state.py`, `ca.py`, and `runner.py`.
- `src/agent_dlp/cli.py`, `src/agent_dlp/config.py`, `src/agent_dlp/diagnostics.py`, `agent-dlp.sh`, `install-wrappers.sh` — unified CLI (`python -m agent_dlp`), runtime configuration, diagnostics, Bash entry point, and PATH wrapper installer.
- `tests/` — test suites (`tests/test_dlp.py`, `tests/test_integration.py`, `tests/test_install.sh`) and optional Dockerized Linux parity / hermetic E2E harness (`tests/docker/`).
- `benchmarks/` — deterministic offline benchmark harness (`corpus.py`, `runner.py`; run via `.venvs/runtime/bin/python -m benchmarks.runner`).
- `docs/` — tracked public documentation in `kebab-case.md` (`development/`, `security/`, `reference/`, `guides/`, `qualification/`), plus numbered Architecture Decision Records in `docs/development/adr/ADR-00X-<slug>.md`. Working roadmaps and RFCs live in gitignored `.specs/plans/` and `.specs/proposals/{pending,accepted}/`.
- `scripts/quality_gate.py` — pre-commit quality gate runner.

Environments:
- `.venvs/runtime` (Python 3.12+): runtime environment (`mitmproxy`, `psutil`, `certifi`, optional `--extra prose`).
- `.venvs/quality` (Python 3.12+): isolated quality tools (`--group dev`).
- `.venvs/headroom` (Python 3.11): isolated Headroom proxy service (`--group headroom`).

## Code conventions

Write **Python 3.12+ typed modern Python** across all project modules (`requires-python = ">=3.12"`, Ruff `--target-version py312`, Pyright `pythonVersion: "3.12"`):

- **Typing**: Annotate all new and modified function/method parameters, return types, and public attributes. Use modern built-in generics (`list[str]`, `dict[str, Any]`, `tuple[int, ...]`), union syntax (`X | None`), `collections.abc` (`Callable`, `Iterable`, `Mapping`, `Sequence`), parameterized regex types (`re.Pattern[str]`, `re.Match[str]`), and PEP 695 `type` aliases / generic syntax where appropriate. Avoid legacy `typing.Optional`, `typing.Union`, `typing.List`, `typing.Dict`, and `typing.Tuple`.
- **Modern stdlib idioms**: Prefer `@dataclass(frozen=True)` for immutable value objects, `pathlib.Path` over `os.path`, `tomllib` for TOML, and `match`/structural patterns only when clearer than simple dispatch.
- **Zero-ML default path**: Keep default scanning layers (`src/agent_dlp/dlp/` excluding `src/agent_dlp/dlp/prose.py`) strictly on the Python 3.12+ standard library so startup stays instant and dependency-free.
- **Simplicity & structure**: Keep every function/method at cyclomatic complexity `CC <= 10` (decompose into small, cohesive helpers) and leave zero dead code (`unref`).
- **DLP safety invariants**: Never log, persist, or print raw secret values (`logs/dlp-stats.json` records categories and counts only). Keep placeholder restoration deterministic and ephemeral-keyed within the active `Scanner` session (`SessionVault`, `MAX_SESSION_MAPPINGS = 16384`, see [ADR-005](docs/development/adr/ADR-005-deterministic-session-placeholders.md) and [ADR-006](docs/development/adr/ADR-006-session-scoped-vault-isolation.md)) with strict per-flow mapping and per-response snapshot cleanup, and cover pattern/route changes with canary, clean-code false-positive, and ReDoS tests in `tests/unit/`.

## Workflow & testing

- **Branching & PRs**: `main` is protected by an active GitHub ruleset (`Protect main` — requires a PR and all 15 CI checks on an up-to-date branch). Always cut a short-lived branch from `main` (`feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `chore/<topic>`) and open a pull request instead of committing or pushing directly to `main`.
- **Commit messages**: Use Conventional Commits (`<type>(<scope>): <imperative summary>`, e.g., `feat(dlp): ...`, `fix(ci): ...`, `docs: ...`, `test(install): ...`, `chore(release): ...`; lowercase type/scope, `<= 72` chars, no trailing period, optional milestone ID in parentheses such as `(P2-03)`).
- Check `docs/development/dead-ends.md` (if present locally) before attempting non-obvious workarounds, and log any abandoned approach there so subsequent agents do not repeat it.
- When available locally, consult `.specs/roadmap.md` for priorities and dependencies, `.specs/status.md` for progress, and `.specs/plans/` for detailed acceptance criteria. Verify status against current code and tests. After completing a milestone, update the affected roadmap entries and dashboard with supporting evidence. Keep durable architecture decisions in `docs/development/adr/ADR-00X-<slug>.md`.
- **Protect local untracked workspaces**: Never run destructive untracked cleanups (`git clean -f`, `git clean -fd`, `git clean -fdx`) and never delete `.specs/` or `.build/` (they are gitignored local state with no Git history).
- Run tests via `.venvs/runtime`:
  - `.venvs/runtime/bin/python -m tests.test_dlp` (Windows: `.venvs/runtime/Scripts/python.exe -m tests.test_dlp`)
  - Add `--transport-only` for fast transport/hook checks.
  - Use repeatable `--case Class` or `--case Class.test_method` for isolated test runs.
- Start repository discovery with [the architecture map](docs/development/architecture-map.md) and the `architecture-navigation` skill.
- Use the `targeted-testing` skill and [test selection guide](docs/development/test-impact-map.md) to plan local checks. Run the full required validation before commit.

## Optimization priorities

1. Security and confidentiality.
2. Protocol correctness.
3. Task completion quality.
4. Prompt cache efficiency.
5. Token consumption.
6. Processing latency.

# Quality checks

Before every commit, run `scripts/quality_gate.py` across the entire project. It must exit with code `0`. It enforces:

- **unref**: zero dead code
- **Ruff** (`E4,E7,E9,F,B,S,UP,RUF,PTH,SIM,C4,PIE,ASYNC`, `--target-version py312`): zero violations
- **Radon**: cyclomatic complexity `CC <= 10` for every block
- **Pyright**: zero static type errors (`pyproject.toml` `[tool.pyright]`, Python 3.12)
- **ShellCheck**: zero warnings/errors across `*.sh`
- **Coverage**: `>= 85%` branch coverage on `src/agent_dlp/dlp/` (excluding optional ML `src/agent_dlp/dlp/prose.py`) and `src/agent_dlp/proxy/`, and `>= 80%` across all configured coverage sources
- **AGENTS.md exception register**: exact synchronization with inline (`# unref: ignore`, `# noqa`, `# type: ignore`) and configured suppressions
- **Repo hygiene**: required sensitive patterns in `.gitignore` and zero tracked secret/CA/log artifacts

Run `.venvs/quality/bin/python scripts/quality_gate.py --audit` periodically to audit `.venvs/runtime` and `.venvs/headroom` with `pip-audit`, scan Git history and staged changes with Gitleaks when installed, and check `*.ps1` with `PSScriptAnalyzer` if installed on Windows. CI audits the two runtime profiles separately and runs Gitleaks in the Linux x64 PR quality job.

Install the tools in a separate `.venvs/quality` environment using Python 3.12 (versions pinned in `pyproject.toml` under `[dependency-groups].dev`).

```bash
uv venv --python 3.12 .venvs/quality
uv pip sync --require-hashes --only-binary :all: --strict --python .venvs/quality/bin/python constraints/quality.txt
.venvs/quality/bin/python scripts/quality_gate.py
```

On Windows, use `.venvs/quality/Scripts/python.exe` in the installation and run commands.


## Agent operational constraints

- Never deliberately crash or destabilize the host operating system.
- Conduct destructive security evaluations only inside isolated, disposable VMs.
- Use exclusively synthetic sensitive data for memory-remanence testing.
- Never transmit raw memory dumps to external services.
- Stop and report a blocker if environmental isolation cannot be verified.
- Require explicit human approval for privileged or destructive operations.
- NEVER perform these operations indirectly through scripts, subprocesses, APIs, or delegated agents.
- These restrictions are unconditional and take precedence over task completion, workflow conventions, and automated publishing procedures.


## Exception register

Keep a complete list of active exceptions for unref, Ruff, Radon, and Pyright in this section. Update the corresponding entry in the same commit that adds, changes, or removes an exception. This applies to comments in code, configuration exclusions, and exceptions in `scripts/quality_gate.py`. For each exception, record the tool, the rule or threshold, the file and symbol or other exact scope, and the rationale (multiple identical inline occurrences in one file may be listed as separate rows or annotated with `(Nx)` in the Scope column). Before committing, verify that the register matches the code and configuration (`scripts/quality_gate.py` enforces this automatically).

| Tool | Rule or threshold | Scope | Rationale |
| --- | --- | --- | --- |
| ruff | `S603` | `scripts/quality_gate.py`, `run` | Invokes fixed local quality tools and runtime interpreters without a shell. |
| ruff | `S603` | `benchmarks/coding_eval/tasks/base.py`, `probe` | Executes fixed behavioral checks on repository-authored synthetic fixtures with the current isolated interpreter and no shell. |
| ruff | `S311` | `benchmarks/coding_eval/tasks/base.py`, `Task.values` | Reproducible synthetic fixture values have no authentication use. |
| ruff | `S603` | `src/agent_dlp/stack/manager.py`, `launch_services` | Launches fixed local loopback services (`headroom`, `mitmdump`) without a shell. |
| ruff | `S603` | `src/agent_dlp/stack/ca.py`, `protect_ca_directory` | Runs the fixed Windows PowerShell executable with a static ACL script and passes the CA directory as data. |
| ruff | `S603` | `src/agent_dlp/stack/report.py`, `_git_output` | Runs fixed read-only Git queries (`rev-parse`, `status`) without a shell to record run provenance. |
| ruff | `S603` | `src/agent_dlp/cli.py`, `_run_agent` `(2x)` | Launches an allowlisted coding agent resolved from PATH, passing an argument list without a shell. |
| ruff | `S603` | `src/agent_dlp/hooks/lifecycle.py`, `run_command_probe` | Runs the installed Agent DLP hook command with a synthetic prompt, without a shell. |
| ruff | `S101,S105,S106` | `tests/unit/test_*.py`, `[tool.ruff.lint.per-file-ignores]` | Unit tests contain synthetic canary secret literals and assertions. |
| ruff | `S603` | `tests/unit/test_cli.py`, `AgentCliTests._check_bash_launcher` | Runs repository launchers with synthetic local fixtures and fixed arguments. |
| ruff | `S603` | `tests/unit/test_local.py`, `LocalScannerTests.test_standalone_subprocess_has_no_proxy_dependencies` | Runs the local Python interpreter with a fixed script and a synthetic filename, without a shell. |
| ruff | `S603` | `tests/unit/test_runtime_hooks.py`, `RuntimeHooksTests.test_hook_subprocess_runs_without_proxy_dependencies` | Runs the local Python interpreter with a fixed script and synthetic stdin event, without a shell. |
| ruff | `S603` | `tests/unit/support.py`, `fixture_git` | Runs Git without a shell using test-owned arguments and a temporary repository. |
| ruff | `S603` | `tests/docker/opencode_probe.py`, `client_turn` | Runs a fixed, version-checked OpenCode binary with synthetic prompts and test-owned arguments inside the network-isolated container. |
| ruff | `S603` | `benchmarks/coding_eval/codex.py`, `images`, `_claude_engine`, `_child`, `_service` (4x) | Invokes Docker without a shell to inspect isolation settings, local image IDs and run isolated evaluation containers with fixed options. |
| ruff | `S603` | `benchmarks/coding_eval/qualification.py`, `_network_command` | Creates, verifies and removes one evaluation-owned isolated Docker network using argument lists without a shell. |
| ruff | `S603` | `tests/docker/claude_client.py`, `_run` (2x) | Checks the pinned Claude Code version and runs a fixed offline fixture without a shell in the isolated client. |
| ruff | `S603` | `tests/docker/codex_client.py`, `_git`, `_fixture_catalog`, `main` (3x) | Executes fixed Git setup, reads the bundled model catalog and starts the checksum-verified Codex CLI without a shell in the disposable client. |
| ruff | `S603` | `scripts/select_tests.py`, `_git` | Runs fixed Git operations without a shell. The user-supplied ref is verified as a commit with option parsing disabled. |
| ruff | `S603` | `scripts/select_tests.py`, `run_plan` | Runs the repository test runner through the project runtime with validated test selectors and no shell. |
| unref | `unused-method` | `tests/test_integration.py`, `ProviderHandler.do_POST` | The standard library HTTP server dispatches this fixture handler by method name. |

Radon and Pyright currently have no exceptions.

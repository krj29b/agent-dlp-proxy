# Contributing

Thank you for helping improve `agent-dlp-proxy`. This guide covers everything needed to set up a checkout, make a change, and get a pull request merged. [AGENTS.md](../AGENTS.md) holds the same rules in the form used by coding agents, including the exception register.

## Ground rules

- Use synthetic data in code, tests, issues, and pull requests. Never include real credentials, personal data, CA private keys, raw provider payloads, or restoration mappings.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues or pull requests.
- Keep changes within the documented compatibility policy (`docs/reference/compatibility-policy.md`). Changes to supported platforms, documented commands, configuration keys, or JSON output follow its deprecation lifecycle.

## Set up a checkout

Ruff and uv use `.build/.cache/ruff/` and `.build/.cache/uv/` for this checkout. Run uv
from the repository root or pass `uv --directory <repo-root>` before its subcommand
so the cache path resolves from the root.

You need Git, Bash (Git Bash on Windows), and [`uv`](https://docs.astral.sh/uv/) on `PATH`. The project uses three isolated environments:

| Environment | Python | Purpose |
| --- | --- | --- |
| `.venvs/runtime` | 3.12 | DLP runtime and test suites |
| `.venvs/headroom` | 3.12 | Headroom service, needed for integration tests in `combined` and `compression-only` modes |
| `.venvs/quality` | 3.12 | Quality gate tools |

The quickest setup creates the runtime environments and the quality tools together:

```bash
./install.sh --with-quality --no-start --no-wrappers
```

To create the quality environment on its own:

```bash
uv venv --python 3.12 .venvs/quality
uv pip sync --require-hashes --only-binary :all: --strict --python .venvs/quality/bin/python constraints/quality.txt
```

On Windows, replace `bin/python` with `Scripts/python.exe` in every command in this guide. The manual runtime setup is described in the [installation guide](../docs/guides/getting-started.md#installation-from-scratch).

### Optional pre-commit hook

The repository includes an opt-in hook that runs the quality gate before each commit:

```bash
git config core.hooksPath scripts/githooks
```

The hook checks the working tree, including unstaged edits. Disable it with `git config --unset core.hooksPath`.

On Windows, set `git config core.autocrlf false` in this checkout. Otherwise Git checks out shell scripts with CRLF line endings and ShellCheck reports `SC1017`.

## Make a change

1. Cut a short-lived branch from an up-to-date `main`: `feat/<topic>`, `fix/<topic>`, `docs/<topic>`, `test/<topic>`, or `chore/<topic>`. `main` is protected and accepts changes only through pull requests.
2. Write typed Python 3.12+ code that follows the conventions in [AGENTS.md](../AGENTS.md#code-conventions). Keep cyclomatic complexity at 10 or below and leave no dead code. The default DLP layers in `src/agent_dlp/dlp/` (excluding `src/agent_dlp/dlp/prose.py`) use only the standard library.
3. Never log, persist, or print raw secret values. Keep placeholder restoration scoped to the active session vault and per-flow mapping (see [ADR-005](../docs/development/adr/ADR-005-deterministic-session-placeholders.md)).
4. Add tests with the change. Detector or route changes need canary round-trip, clean-code false-positive, and ReDoS latency tests in `tests/test_dlp.py`.
5. Before trying a non-obvious workaround, check [dead-ends.md](../docs/development/dead-ends.md). Record any approach you abandon there.

## Test and check

```bash
.venvs/runtime/bin/python -m tests.test_dlp                    # unit, transport, canary, and policy tests
.venvs/runtime/bin/python -m tests.test_dlp --transport-only   # fast transport and hook checks
.venvs/runtime/bin/python -m tests.test_integration            # loopback TLS and Headroom (needs both runtimes)
.venvs/quality/bin/python scripts/quality_gate.py              # required before every commit; must exit 0
bash tests/docker/run.sh unit                                  # Linux unit tests with loopback only
bash tests/docker/run.sh all                                   # optional Linux parity, integration, and hermetic E2E in Docker
```

See [dockerized tests](../docs/development/dockerized-tests.md) for individual Docker targets (`unit`, `clean-install`, `integration`, `e2e`, and opt-in offline `prose`).

The quality gate runs `unref`, Ruff, Radon, Pyright, ShellCheck, branch coverage, the import boundary check, local Markdown link and heading-anchor checks, the exception register sync, and repository hygiene checks. Run `scripts/quality_gate.py --audit` to also audit the installed runtimes with `pip-audit` and scan Git history reachable from `HEAD` and staged changes when Gitleaks is on PATH. See [maintenance operations and cadence](../docs/development/maintenance.md) for scheduled weekly CI checks, dependency lock refreshes, and baseline maintenance. CI scans the pull request commit range with a checksum-pinned Gitleaks binary and redacted output. Keep any [scanner allowlist](../.gitleaks.toml) entry limited to an exact synthetic value, fixture path, and rule. Revoke a detected real credential through its issuing provider and report it privately. [Security policy](SECURITY.md)

Suppressions such as `# noqa`, `# type: ignore`, and `# unref: ignore` must be listed in the [AGENTS.md exception register](../AGENTS.md#exception-register) in the same commit, with the tool, rule, exact scope, and rationale. The gate fails if the register and the code disagree.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) with a single subject line:

```text
<type>(<scope>): <imperative summary>
```

- Use a lowercase type and scope, at most 72 characters, and no trailing period.
- Common types are `feat`, `fix`, `docs`, `test`, `perf`, `chore`, and `ci`.
- Add a milestone ID in parentheses when one applies, for example `feat(release): qualify upgrades (P3-03)`.
- Mark a breaking change with `!` after the type or scope, for example `feat(cli)!: rename stats flag`. The release notes generator groups commits by type and lists breaking changes first.

## Open a pull request

1. Push your branch and open a pull request against `main`.
2. Describe what changed, why, and how you tested it. Link the relevant milestone, ADR, or issue.
3. All 19 required CI checks must pass on a branch that is up to date with `main`. They cover the quality gate on four platforms, clean installs in every mode, full-stack integration, dependency audits, upgrade and rollback, and the reproducible release build.
4. Update documentation in the same pull request when behavior changes. Public claims in `README.md` should link to the test, benchmark, or ADR that backs them.

## Architecture decisions and proposals

Record durable architecture decisions as numbered ADRs in `docs/development/adr/ADR-00X-<slug>.md`. Follow the structure of the existing records: status, date, related links, context, decision, alternatives considered, and consequences. Open a proposal in an issue or a draft pull request before starting a change that adds a dependency, a new route family, a new operating mode, or a change to the protection boundary.

## Dependencies and licenses

Runtime dependencies are pinned exactly in `pyproject.toml` and hash-locked in `constraints/`. Regenerate the locks with `bash scripts/compile-locks.sh update` after changing a pin, and follow the [dependency audit](../docs/security/dependency-audit.md) process. A new runtime dependency must use a license accepted by `scripts/check-licenses.py`. Adding a license label to that list needs maintainer review in the pull request. See [third-party licenses](../docs/security/dependency-audit.md#third-party-licenses-and-attribution) for distribution obligations.

By contributing, you agree that your contributions are licensed under the project's [MIT License](../LICENSE).

## Review and maintainership

The project currently has a single maintainer. The `Protect main` ruleset requires a pull request and all required CI checks, but no approving review, because a sole maintainer cannot approve their own pull requests. CI therefore acts as the mandatory reviewer, and the maintainer reviews external contributions before merging.

When a second maintainer joins, the ruleset will require at least one approving review from someone other than the author, and stale approvals will be dismissed on new pushes. Release publication and audit exception approval will then also need a second maintainer.

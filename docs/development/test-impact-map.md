# Targeted testing

Run these examples from the repository root with Python 3.12 or newer.

```sh
python scripts/select_tests.py --dry-run
python scripts/select_tests.py --base main --dry-run
python scripts/select_tests.py --base main --run
```

Planning is the default. The selector checks staged, unstaged, and non-ignored
untracked paths. With `--base`, it also includes commits on the current branch
since the merge base with the specified ref. A rename contributes both paths.

For a changed unit test module, the selector reads its Python syntax tree and
selects every top-level class declared with `unittest.TestCase` as a base.
For example, editing `tests/unit/test_sse.py` selects `CrossEventSseTests`
and `StreamCoverageTests`. The runner, shared fixtures, integration tests and
deleted modules fall back to the full unit suite.

[The TOML mapping](../../scripts/tests-impact.toml) adds source-to-test rules. Each
`[impact]` key is an exact repository-relative path or a directory prefix
ending in `/`. Values are nonempty lists of `Class` or `Class.test_method`
selectors. Matching entries are combined in sorted order. An unmapped path,
invalid mapping, or Git error reports its reason and selects the full default
unit suite. A clean change set selects zero tests. Add a rule when introducing
a production Python module under `src/agent_dlp/`. Package initializers are
exempt from the mapping completeness check.

Changes selecting `ProseNerTests` automatically add `--with-prose-ner`,
including when another unmapped file widens the plan to the full suite.
The dry run reports this requirement. Executing these tests needs a runtime
with the optional models and dependencies, which are
[excluded from the qualified runtime](../security/dependency-audit.md).

Execution uses the project's `.venvs/runtime` and the test runner's isolated
configuration. On Windows, use `.venvs/runtime/Scripts/python.exe` for direct runs. On
Unix, use `.venvs/runtime/bin/python`.

```sh
.venvs/runtime/bin/python -m tests.test_dlp --case TransportTests --case RepositoryToolTests.test_dry_run_and_failure_propagation
```

`--case` is repeatable and can be combined with `--transport-only` for
transport classes. The optional prose suite requires `--with-prose-ner`.
Use `--quiet` for a summary with full failure diagnostics.

Run the full quality gate before commit and the required CI, integration, and
release checks for the change. Integration and installer checks run separately.

## Adding a unit suite

Put new classes in `tests/unit/test_<topic>.py` and shared fixtures in
`tests/unit/support.py`. Import each class in `tests/test_dlp.py` and add it
to exactly one of `STANDARD`, `TRANSPORT` or `PROSE`. Keep class names unique
because selectors use the class name without the module path.

Before applying any filters, the runner checks all modules in `tests/unit/`
and top-level `tests/test_*.py` files except `test_integration.py` for
unregistered module-level `unittest.TestCase` subclasses. The impact map
validates selectors against the same files without importing them.

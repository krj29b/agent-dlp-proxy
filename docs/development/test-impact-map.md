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

[The TOML mapping](../../scripts/tests-impact.toml) is the source of truth. Each
`[impact]` key is an exact repository-relative path or a directory prefix
ending in `/`. Values are nonempty lists of `Class` or `Class.test_method`
selectors. Matching entries are combined in sorted order. An unmapped path,
invalid mapping, or Git error reports its reason and selects the full default
unit suite. A clean change set selects zero tests.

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
release checks for the change. The automatic fallback covers the default unit
suite only.

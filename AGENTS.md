# Quality checks

Before every commit, run `quality_gate.py` across the entire project. It must exit with code `0`. It enforces:

- **unref**: zero dead code
- **Ruff** (`E4,E7,E9,F,B,S,UP`): zero violations
- **Radon**: cyclomatic complexity `CC <= 10` for every block
- **Pyright**: zero static type errors (`pyrightconfig.json`)
- **ShellCheck**: zero warnings/errors across `*.sh`
- **Coverage**: `>= 85%` branch coverage on `dlp/` (excluding optional ML `dlp/prose.py`) and `dlp_headroom_addon.py`
- **AGENTS.md exception register**: exact synchronization with inline (`# unref: ignore`, `# noqa`, `# type: ignore`) and configured suppressions
- **Repo hygiene**: required sensitive patterns in `.gitignore` and zero tracked secret/CA/log artifacts

Run `.quality-venv/bin/python quality_gate.py --audit` periodically (or in CI) to also run `pip-audit` against `.venv` and `PSScriptAnalyzer` on `*.ps1` (if installed on Windows).

Install the tools in a separate `.quality-venv` environment using Python 3.11.

```bash
uv venv --python 3.11 .quality-venv
uv pip install --python .quality-venv/bin/python \
  'unref==0.3.2' 'ruff==0.17.6' 'radon==6.0.1' \
  'pyright==1.1.414' 'coverage==7.17.5' 'shellcheck-py==0.11.0.1' 'pip-audit==2.10.1'
.quality-venv/bin/python quality_gate.py
```

On Windows, use `.quality-venv/Scripts/python.exe` in the installation and run commands.

## Exception register

Keep a complete list of active exceptions for unref, Ruff, Radon, and Pyright in this section. Update the corresponding entry in the same commit that adds, changes, or removes an exception. This applies to comments in code, configuration exclusions, and exceptions in `quality_gate.py`. For each exception, record the tool, the rule or threshold, the file and symbol or other exact scope, and the rationale. Before committing, verify that the register matches the code and configuration (`quality_gate.py` enforces this automatically).

| Tool | Rule or threshold | Scope | Rationale |
| --- | --- | --- | --- |
| ruff | `E402` | `dlp_headroom_addon.py`, module imports | Ensures repository root is on `sys.path` before importing `dlp.*` when launched via `mitmdump -s` from another cwd. |
| ruff | `S603` | `quality_gate.py`, `run` | Invokes fixed local quality-tool binaries (`unref`, `ruff`, `pyright`, `shellcheck`, `coverage`, `pip-audit`, `git`) without a shell. |
| ruff | `S603` | `stack.py`, `launch_services` | Launches fixed local loopback services (`headroom`, `mitmdump`) without a shell. |
| ruff | `S101,S105,S106` | `test_dlp.py`, `RUFF_PER_FILE_IGNORES` | Unit tests contain synthetic canary secret literals and assertions. |

unref, Radon, and Pyright currently have no exceptions.

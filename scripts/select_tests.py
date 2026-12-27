"""Plan or run focused tests for local Git changes."""

import argparse
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
from shutil import which
import subprocess
import sys
import tomllib

if __package__:
    from .repo_map import read_symbols, unit_sources
else:
    from repo_map import read_symbols, unit_sources


ROOT = Path(__file__).resolve().parents[1]
MAPPING = ROOT / "scripts" / "tests-impact.toml"


@dataclass(frozen=True)
class TestPlan:
    cases: tuple[str, ...] = ()
    fallback: str = ""
    fallback_prose: bool = False

    @property
    def with_prose_ner(self) -> bool:
        return self.fallback_prose or _needs_prose(self.cases)


def _needs_prose(cases: tuple[str, ...] | set[str]) -> bool:
    return any(case.partition(".")[0] == "ProseNerTests" for case in cases)


def _git_env() -> dict[str, str] | None:
    if os.name != "nt":
        return None
    env = dict(os.environ)
    for key in ("MSYS", "CYGWIN"):
        existing = env.get(key, "").strip()
        env[key] = f"{existing} noglob".strip()
    return env


def _git(root: Path, *args: str) -> bytes:
    executable = which("git")
    if executable is None:
        raise FileNotFoundError("Git executable not found")
    result = subprocess.run(  # noqa: S603
        [str(Path(executable).resolve()), *args], cwd=root, env=_git_env(), capture_output=True, check=False,
    )
    if result.returncode:
        raise ValueError(result.stderr.decode(errors="replace").strip() or f"Git exited {result.returncode}")
    return result.stdout


def changed_paths(root: Path, base: str | None) -> set[str]:
    diff = ("diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", "--ignore-submodules=none")
    outputs = [
        _git(root, *diff, "--"),
        _git(root, *diff, "--cached", "--"),
        _git(root, "ls-files", "--others", "--exclude-standard", "-z"),
    ]
    if base is not None:
        ref = _git(root, "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").decode().strip()
        merge_base = _git(root, "merge-base", ref, "HEAD").decode().strip()
        outputs.append(_git(root, *diff, merge_base, "HEAD", "--"))
    return {os.fsdecode(path) for output in outputs for path in output.split(b"\0") if path}


def _valid_path(pattern: str) -> bool:
    path = PurePosixPath(pattern)
    return (
        bool(path.parts) and not path.is_absolute()
        and ".." not in path.parts and "\\" not in pattern
        and path.as_posix() == pattern.removesuffix("/")
    )


def _validate_entry(pattern: str, cases: object, known: set[str]) -> tuple[str, ...]:
    if not _valid_path(pattern) or not isinstance(cases, list) or not cases:
        raise ValueError(f"invalid impact entry for {pattern!r}")
    if any(not isinstance(case, str) or case not in known for case in cases):
        raise ValueError(f"invalid test selector in impact entry for {pattern!r}")
    return tuple(cases)


def _unit_index(runner: Path) -> tuple[set[str], dict[str, tuple[str, ...]]]:
    """Index selectors without importing tests or optional runtime dependencies."""
    known: set[str] = set()
    modules: dict[str, tuple[str, ...]] = {}
    for path in unit_sources(runner):
        tests = [symbol for symbol in read_symbols(path) if symbol.is_test]
        known.update(symbol.name for symbol in tests)
        classes = tuple(symbol.name for symbol in tests if symbol.kind == "class")
        if classes and path != runner and path.name.startswith("test_"):
            modules[path.relative_to(runner.parents[1]).as_posix()] = classes
    return known, modules


def load_impact(mapping: Path, runner: Path) -> dict[str, tuple[str, ...]]:
    with mapping.open("rb") as stream:
        data = tomllib.load(stream)
    impact = data.get("impact")
    if set(data) != {"impact"} or not isinstance(impact, dict) or not impact:
        raise ValueError("expected a nonempty [impact] table")
    known, modules = _unit_index(runner)
    for pattern, cases in impact.items():
        modules[pattern] = (*modules.get(pattern, ()), *_validate_entry(pattern, cases, known))
    return modules


def _matching_cases(path: str, impact: dict[str, tuple[str, ...]]) -> set[str]:
    return {
        case for pattern, selectors in impact.items()
        if pattern == path or (pattern.endswith("/") and path.startswith(pattern))
        for case in selectors
    }


def select_tests(paths: set[str], impact: dict[str, tuple[str, ...]]) -> TestPlan:
    cases: set[str] = set()
    unknown: list[str] = []
    for path in sorted(paths):
        matched = _matching_cases(path, impact)
        if matched:
            cases.update(matched)
        else:
            unknown.append(repr(path))
    if unknown:
        return TestPlan(fallback="unmapped changes: " + ", ".join(unknown), fallback_prose=_needs_prose(cases))
    whole_classes = {case for case in cases if "." not in case}
    methods = {case for case in cases - whole_classes if case.split(".", 1)[0] not in whole_classes}
    return TestPlan(tuple(sorted(whole_classes | methods)))


def build_plan(root: Path, mapping: Path, base: str | None) -> TestPlan:
    try:
        paths = changed_paths(root, base)
    except (OSError, ValueError) as error:
        return TestPlan(fallback=f"Git change detection failed: {error}")
    try:
        impact = load_impact(mapping, root / "tests" / "test_dlp.py")
    except (OSError, ValueError) as error:
        return TestPlan(fallback=f"impact mapping unavailable or invalid: {error}")
    return select_tests(paths, impact)


def run_plan(root: Path, plan: TestPlan, *, execute: bool) -> int:
    if plan.fallback:
        print(f"Full unit suite ({plan.fallback})", flush=True)
    elif plan.cases:
        print("Selected: " + ", ".join(plan.cases), flush=True)
    else:
        print("No changes detected.")
        return 0
    if plan.with_prose_ner:
        print("Including optional prose tests (--with-prose-ner)", flush=True)
    if not execute:
        return 0
    venv_python = root / ".venvs/runtime" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    command = [str(venv_python), "-m", "tests.test_dlp", "--quiet"]
    if plan.with_prose_ner:
        command.append("--with-prose-ner")
    for case in plan.cases:
        command.extend(("--case", case))
    try:
        code = subprocess.run(command, cwd=root, check=False).returncode  # noqa: S603
    except OSError as error:
        print(f"Could not run tests: {error}", file=sys.stderr)
        return 1
    return code if code >= 0 else 128 - code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Print the plan (default)")
    mode.add_argument("--run", action="store_true", help="Execute the plan in .venvs/runtime")
    parser.add_argument("--base", help="Include committed changes since the merge base with this ref")
    args = parser.parse_args(argv)
    return run_plan(ROOT, build_plan(ROOT, MAPPING, args.base), execute=args.run)


if __name__ == "__main__":
    raise SystemExit(main())

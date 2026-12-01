"""Run the project's static, type, coverage, script, and hygiene quality checks."""

import argparse
import ast
from dataclasses import dataclass
from datetime import UTC, date, datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import tokenize
import tomllib
from typing import Any, Literal


ROOT = Path(__file__).resolve().parent
PYPROJECT = ROOT / "pyproject.toml"
TOOL_CONFIG: dict[str, Any] = tomllib.loads(PYPROJECT.read_text(encoding="utf-8")).get("tool", {})
GATE_CONFIG: dict[str, Any] = TOOL_CONFIG.get("quality-gate", {})
MAX_CC = int(GATE_CONFIG["max_cc"])
SHELLCHECK_SEVERITY = str(GATE_CONFIG["shellcheck_severity"])
REQUIRED_GITIGNORE = tuple(str(item) for item in GATE_CONFIG["required_gitignore"])
AUDITED_RUNTIMES = tuple(str(item) for item in GATE_CONFIG["audited_runtimes"])
RUFF_CONFIG: dict[str, Any] = TOOL_CONFIG.get("ruff", {})
RUFF_LINT: dict[str, Any] = RUFF_CONFIG.get("lint", {})
RUFF_PER_FILE_IGNORES: dict[str, tuple[str, ...]] = {
    file: tuple(codes) for file, codes in RUFF_LINT.get("per-file-ignores", {}).items()
}
MIN_BRANCH_COVERAGE = int(TOOL_CONFIG.get("coverage", {}).get("report", {}).get("fail_under", 80))
MIN_CORE_BRANCH_COVERAGE = int(GATE_CONFIG.get("core_branch_coverage", 85))
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
FORBIDDEN_TRACKED_RE = re.compile(r"(?i)(?:^|/)(?:dlp-policy\.toml|ca-bundle\.pem|mitmproxy-ca\.pem|logs/|\.mitmproxy/|.*\.key$)")
UNREF_INLINE_RE = re.compile(r"#\s*unref:\s*ignore\[([^\]]+)\]")
NOQA_INLINE_RE = re.compile(r"#[ \t]*noqa:[ \t]*([A-Z0-9, \t]+)")
TYPE_IGNORE_RE = re.compile(r"#[ \t]*type:[ \t]*ignore(?:\[([^\]]+)\])?")
BACKTICK_RE = re.compile(r"`([^`]+)`")


def tool(name: str) -> str | None:
    scripts = Path(sysconfig.get_path("scripts"))
    binary = scripts / (f"{name}.exe" if sys.platform == "win32" else name)
    return str(binary) if binary.is_file() else shutil.which(name)


def venv_python(env_name: str) -> Path:
    folder = "Scripts" if sys.platform == "win32" else "bin"
    binary = "python.exe" if sys.platform == "win32" else "python"
    return ROOT / env_name / folder / binary


def run(command, *, capture: bool = False, env: dict[str, str] | None = None):
    try:
        result = subprocess.run(  # noqa: S603
            command, cwd=ROOT, capture_output=capture, encoding="utf-8",
            errors="replace", check=False, env=env,
        )
    except OSError as exc:
        print(f"{command[0]}: {exc}", file=sys.stderr)
        return None
    if capture and result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    return result


def _passed_proc(result) -> bool:
    return result is not None and result.returncode == 0


def check_complexity(files, visit, add_inner_blocks) -> bool:
    print(f"\n[Radon] CC <= {MAX_CC}", flush=True)
    failed = False
    for file in files:
        try:
            with tokenize.open(ROOT / file) as source:
                blocks = add_inner_blocks(visit(source.read()))
        except (OSError, SyntaxError, UnicodeError) as exc:
            print(f"{file}: {exc}", file=sys.stderr)
            failed = True
            continue
        for block in sorted(blocks, key=lambda item: item.lineno):
            if block.complexity > MAX_CC:
                print(f"{file}:{block.lineno}: {block.fullname}: CC {block.complexity} > {MAX_CC}")
                failed = True
    if not failed:
        print(f"PASS: all blocks have CC <= {MAX_CC}")
    return not failed


def _normalize_path(raw: str) -> str:
    return raw.replace("\\", "/").lstrip("./")


def _extract_inline(text: str, norm: str) -> set[tuple[str, str, str]]:
    found: set[tuple[str, str, str]] = set()
    for tool_name, pattern in (("unref", UNREF_INLINE_RE), ("ruff", NOQA_INLINE_RE)):
        for match in pattern.finditer(text):
            for code in match.group(1).split(","):
                if code.strip():
                    found.add((tool_name, code.strip(), norm))
    for match in TYPE_IGNORE_RE.finditer(text):
        codes = match.group(1) or "type-ignore"
        for code in codes.split(","):
            if code.strip():
                found.add(("pyright", code.strip(), norm))
    return found


def _collect_active_exceptions(files: list[str]) -> set[tuple[str, str, str]]:
    active: set[tuple[str, str, str]] = set()
    for file in files:
        text = (ROOT / file).read_text(encoding="utf-8", errors="replace")
        active.update(_extract_inline(text, _normalize_path(file)))
    for file, codes in RUFF_PER_FILE_IGNORES.items():
        norm = _normalize_path(file)
        active.update(("ruff", code, norm) for code in codes)
    return active


def _parse_register_row(line: str) -> set[tuple[str, str, str]]:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    if len(cells) < 4 or cells[0].lower() == "tool" or set(cells[0]) <= {"-", " "}:
        return set()
    rules = BACKTICK_RE.findall(cells[1])
    scopes = BACKTICK_RE.findall(cells[2])
    if not rules or not scopes:
        return set()
    tool_name = cells[0].lower()
    file_scope = _normalize_path(scopes[0])
    return {
        (tool_name, code.strip(), file_scope)
        for group in rules
        for code in group.split(",")
        if code.strip()
    }


def _parse_exception_register(agents_path: Path) -> set[tuple[str, str, str]]:
    registered: set[tuple[str, str, str]] = set()
    in_section = False
    for line in agents_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            in_section = line.strip().lower() == "## exception register"
        elif in_section and line.startswith("|"):
            registered.update(_parse_register_row(line))
    return registered


def check_exception_register(files: list[str]) -> bool:
    print("\n[AGENTS.md] Exception register sync", flush=True)
    agents_path = ROOT / "AGENTS.md"
    if not agents_path.is_file():
        print("AGENTS.md not found.", file=sys.stderr)
        return False
    active = _collect_active_exceptions(files)
    registered = _parse_exception_register(agents_path)
    missing = sorted(active - registered)
    stale = sorted(registered - active)
    for item in missing:
        print(f"MISSING in AGENTS.md: {item[0]} {item[1]} in {item[2]}")
    for item in stale:
        print(f"STALE in AGENTS.md: {item[0]} {item[1]} in {item[2]}")
    if not missing and not stale:
        print(f"PASS: {len(active)} active exception(s) match AGENTS.md")
        return True
    return False


def _run_ruff(ruff: str, files: list[str]) -> bool:
    rules = ",".join(RUFF_LINT.get("select", ()))
    target = str(RUFF_CONFIG.get("target-version", "py312"))
    print(f"\n[Ruff] {rules} ({target})", flush=True)
    cmd = [ruff, "check", "--config", str(PYPROJECT), "--no-fix", "--no-cache", "--", *files]
    return _passed_proc(run(cmd))


def _run_pyright(pyright: str) -> bool:
    print("\n[Pyright] Static type check", flush=True)
    cmd = [pyright, "--project", str(PYPROJECT)]
    runtime_py = venv_python(".venv")
    if runtime_py.is_file():
        cmd.extend(["--pythonpath", str(runtime_py)])
    return _passed_proc(run(cmd))


def _run_shellcheck(shellcheck: str) -> bool:
    print("\n[ShellCheck] *.sh", flush=True)
    scripts = sorted(str(path.relative_to(ROOT)) for base in (ROOT, ROOT / "scripts") for path in base.glob("*.sh"))
    scripts += sorted(str(path.relative_to(ROOT)) for path in (ROOT / ".githooks").glob("*") if path.is_file())
    if not scripts:
        print("PASS: no shell scripts found")
        return True
    ok = _passed_proc(run([shellcheck, "-S", SHELLCHECK_SEVERITY, *scripts]))
    if ok:
        print(f"PASS: {len(scripts)} shell script(s) clean")
    return ok


@dataclass(frozen=True)
class BranchCoverageResult:
    scope: str
    covered: int
    total: int
    target_percent: int

    @property
    def passed(self) -> bool:
        return self.total > 0 and self.covered * 100 >= self.total * self.target_percent

    @property
    def percent(self) -> float:
        return (self.covered * 100.0 / self.total) if self.total > 0 else 0.0


def _evaluate_branch_totals(scope: str, payload: object, target_percent: int) -> BranchCoverageResult | None:
    if not isinstance(payload, dict):
        return None
    totals = payload.get("totals")
    if not isinstance(totals, dict):
        return None
    covered = totals.get("covered_branches")
    total = totals.get("num_branches")
    if type(covered) is not int or type(total) is not int:
        return None
    if total <= 0 or covered < 0 or covered > total:
        return None
    return BranchCoverageResult(scope=scope, covered=covered, total=total, target_percent=target_percent)


def _check_branch_scope(
    runtime_py: Path,
    env: dict[str, str],
    scope: str,
    target_percent: int,
    json_path: Path,
    *,
    include: str | None = None,
) -> bool:
    report_cmd = [str(runtime_py), "-m", "coverage", "report", f"--rcfile={PYPROJECT}", "--fail-under=0"]
    json_cmd = [str(runtime_py), "-m", "coverage", "json", f"--rcfile={PYPROJECT}", "-o", str(json_path)]
    if include is not None:
        include_flag = f"--include={include}"
        report_cmd.append(include_flag)
        json_cmd.append(include_flag)
    run(report_cmd, env=env)
    json_proc = run(json_cmd, capture=True, env=env)
    result: BranchCoverageResult | None = None
    if _passed_proc(json_proc):
        try:
            payload: object = json.loads(json_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        result = _evaluate_branch_totals(scope, payload, target_percent)
    if result is None:
        print(f"FAIL: {scope} branch coverage data unavailable", file=sys.stderr)
        return False
    status = "PASS" if result.passed else "FAIL"
    comparator = ">=" if result.passed else "<"
    print(
        f"{status}: {result.scope} branch coverage "
        f"{result.covered}/{result.total} ({result.percent:.2f}% {comparator} {result.target_percent}%)"
    )
    return result.passed


def _run_branch_coverage() -> bool:
    print(
        f"\n[Coverage] Core DLP >= {MIN_CORE_BRANCH_COVERAGE}%, combined >= {MIN_BRANCH_COVERAGE}%",
        flush=True,
    )
    runtime_py = venv_python(".venv")
    if not runtime_py.is_file():
        print("Runtime .venv not found; cannot run coverage.", file=sys.stderr)
        return False
    quality_site = sysconfig.get_path("purelib")
    cov_file = ROOT / ".coverage.quality-gate"
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{quality_site}{os.pathsep}{existing_pp}" if existing_pp else quality_site
    env["COVERAGE_FILE"] = str(cov_file)
    try:
        ran = _passed_proc(run(
            [str(runtime_py), "-m", "coverage", "run", f"--rcfile={PYPROJECT}", "test_dlp.py"],
            capture=True, env=env,
        ))
        if not ran:
            print("FAIL: test_dlp.py failed under coverage", file=sys.stderr)
            return False
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            core_ok = _check_branch_scope(
                runtime_py,
                env,
                "Core DLP and addon",
                MIN_CORE_BRANCH_COVERAGE,
                tmp_path / "core.json",
                include="dlp/*,dlp_headroom_addon.py",
            )
            total_ok = _check_branch_scope(
                runtime_py,
                env,
                "All configured sources",
                MIN_BRANCH_COVERAGE,
                tmp_path / "total.json",
                include=None,
            )
            return core_ok and total_ok
    finally:
        cov_file.unlink(missing_ok=True)


def _file_top_imports(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((node.lineno, alias.name.split(".", 1)[0]) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.lineno, node.module.split(".", 1)[0]))
    return found


def check_import_boundaries() -> bool:
    print("\n[Architecture] Zero-ML stdlib import boundary (dlp/)", flush=True)
    allowed = sys.stdlib_module_names | {"dlp"}
    violations: list[str] = []
    for path in sorted((ROOT / "dlp").glob("*.py")):
        if path.name == "prose.py":
            continue
        for lineno, module in _file_top_imports(path):
            if module not in allowed:
                violations.append(f"dlp/{path.name}:{lineno}: disallowed import '{module}'")
    for item in violations:
        print(f"FAIL: {item}")
    if not violations:
        print("PASS: default dlp/ scanning layers import stdlib and dlp.* only")
    return not violations


def check_doc_links() -> bool:
    print("\n[Docs] Local Markdown link integrity", flush=True)
    doc_files = [
        *(ROOT / name for name in ("README.md", "SECURITY.md", "AGENTS.md", "CONTRIBUTING.md") if (ROOT / name).is_file()),
        *sorted((ROOT / "docs").rglob("*.md")),
    ]
    broken: list[str] = []
    for doc in doc_files:
        text = doc.read_text(encoding="utf-8")
        for match in MD_LINK_RE.finditer(text):
            target = match.group(1).strip()
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            if not (doc.parent / target).resolve().exists():
                broken.append(f"{doc.relative_to(ROOT).as_posix()}: broken link -> {target}")
    for item in broken:
        print(f"FAIL: {item}")
    if not broken:
        print(f"PASS: {len(doc_files)} tracked Markdown file(s) have zero broken local links")
    return not broken


@dataclass(frozen=True)
class GitInventoryResult:
    status: Literal["ok", "not_a_checkout", "failed"]
    tracked_count: int = 0
    forbidden: tuple[str, ...] = ()
    error: str = ""


def _is_git_checkout(root: Path) -> bool:
    git_entry = root / ".git"
    return git_entry.exists() or git_entry.is_symlink()


def _check_git_tracked(root: Path = ROOT) -> GitInventoryResult:
    if not _is_git_checkout(root):
        return GitInventoryResult("not_a_checkout")
    git_bin = shutil.which("git")
    if not git_bin:
        return GitInventoryResult(
            "failed",
            error="Git executable not found; cannot enumerate tracked files in this checkout.",
        )
    result = run([git_bin, "-C", str(root), "ls-files", "-z"], capture=True)
    if result is None:
        return GitInventoryResult(
            "failed",
            error="Could not launch git to enumerate tracked files.",
        )
    if result.returncode != 0:
        return GitInventoryResult(
            "failed",
            error=f"git ls-files failed (exit {result.returncode}); check Git repository ownership or state.",
        )
    files = [path for path in result.stdout.split("\0") if path]
    bad = [path for path in files if FORBIDDEN_TRACKED_RE.search(path)]
    return GitInventoryResult("ok", tracked_count=len(files), forbidden=tuple(bad))


def _check_gitignore(root: Path) -> list[str] | None:
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        print("FAIL: .gitignore missing", file=sys.stderr)
        return None
    entries = {line.strip() for line in gitignore.read_text(encoding="utf-8").splitlines()}
    missing = [item for item in REQUIRED_GITIGNORE if item not in entries]
    for item in missing:
        print(f"MISSING in .gitignore: {item}")
    return missing


def check_repo_hygiene(root: Path = ROOT) -> bool:
    print("\n[Hygiene] Sensitive artifacts & .gitignore", flush=True)
    missing = _check_gitignore(root)
    if missing is None:
        return False
    inventory = _check_git_tracked(root)
    if inventory.status == "failed":
        print(f"FAIL: {inventory.error}", file=sys.stderr)
        return False
    for path in inventory.forbidden:
        print(f"FORBIDDEN tracked file: {path}")
    if missing or inventory.forbidden:
        return False
    if inventory.status == "not_a_checkout":
        print("PASS: .gitignore rules verified (Git tracked-file inventory unavailable outside a Git checkout)")
        return True
    print(f"PASS: sensitive files protected ({inventory.tracked_count} tracked files checked)")
    return True


def _venv_site_packages(env_name: str) -> list[Path]:
    python = venv_python(env_name)
    if not python.is_file():
        return []
    query = "import sysconfig; print(sysconfig.get_path('purelib')); print(sysconfig.get_path('platlib'))"
    result = run([str(python), "-I", "-c", query], capture=True)
    if result is None or result.returncode:
        return []
    root = (ROOT / env_name).resolve()
    paths = list(dict.fromkeys(Path(line).resolve() for line in result.stdout.splitlines()))
    return paths if all(path.is_dir() and path.is_relative_to(root) for path in paths) else []


def _active_audit_ignores(environment: str) -> list[str] | None:
    today = datetime.now(UTC).date()
    ignores: list[str] = []
    for entry in GATE_CONFIG.get("audit_exceptions", ()):
        if entry.get("runtime") != environment:
            continue
        expires = date.fromisoformat(str(entry["expires"]))
        ids = [str(item) for item in entry.get("ids", ())]
        if today > expires:
            print(f"FAIL: expired pip-audit exception for {environment} ({', '.join(ids)}) expired {expires}", file=sys.stderr)
            return None
        ignores.extend(ids)
    return ignores


def _audit_runtime(environment: str) -> bool:
    print(f"\n[Audit] pip-audit ({environment})", flush=True)
    pip_audit = tool("pip-audit")
    site_packages = _venv_site_packages(environment)
    if not pip_audit or not site_packages:
        print(f"pip-audit or {environment} site-packages unavailable.", file=sys.stderr)
        return False
    ignores = _active_audit_ignores(environment)
    if ignores is None:
        return False
    command = [pip_audit, "--strict", "--progress-spinner", "off"]
    for vuln_id in ignores:
        command.extend(("--ignore-vuln", vuln_id))
    for path in site_packages:
        command.extend(("--path", str(path)))
    return _passed_proc(run(command))


def _audit_secrets() -> bool:
    scanner = tool("gitleaks")
    if not scanner:
        print("\n[Gitleaks] Skipped (install Gitleaks to scan Git history and staged changes)")
        return True
    print("\n[Gitleaks] Git history and staged changes", flush=True)
    git_bin = shutil.which("git")
    if not git_bin or not _passed_proc(run([git_bin, "rev-parse", "--verify", "HEAD"], capture=True)):
        print("Gitleaks requires a Git checkout with a valid HEAD.", file=sys.stderr)
        return False
    command = [scanner, "git", "--config", ".gitleaks.toml", "--no-banner", "--ignore-gitleaks-allow", "--redact=100"]
    checks = [run([*command, *options, "."]) for options in (
        ("--log-opts=--diff-merges=first-parent HEAD",), ("--pre-commit", "--staged"),
    )]
    return all(map(_passed_proc, checks))


def _run_pssa() -> bool:
    if sys.platform != "win32":
        return True
    ps = shutil.which("powershell.exe") or shutil.which("pwsh")
    if not ps:
        return True
    check_cmd = "if (Get-Module -ListAvailable PSScriptAnalyzer) { exit 0 } else { exit 3 }"
    probe = run([ps, "-NoProfile", "-Command", check_cmd], capture=True)
    if probe is None or probe.returncode == 3:
        print("\n[PSScriptAnalyzer] Skipped (module not installed)")
        return True
    print("\n[PSScriptAnalyzer] *.ps1", flush=True)
    lint_cmd = (
        "$r = Get-ChildItem -Filter *.ps1 | ForEach-Object { Invoke-ScriptAnalyzer -Path $_.FullName -Severity Error,Warning }; "
        "if ($r) { $r | Format-Table -AutoSize; exit 1 } else { Write-Output 'PASS: *.ps1 clean' }"
    )
    return _passed_proc(run([ps, "-NoProfile", "-Command", lint_cmd]))


def discover_files(unref: str) -> list[str]:
    result = run([unref, "--show-files"], capture=True)
    if result is None or result.returncode or not result.stdout.strip():
        print("Could not discover Python sources with unref.", file=sys.stderr)
        return []
    return result.stdout.splitlines()


def _resolve_tools():
    raw_tools = {name: tool(name) for name in ("unref", "ruff", "pyright", "shellcheck")}
    try:
        from radon.complexity import add_inner_blocks, cc_visit
    except ImportError:
        print("Radon is unavailable. See AGENTS.md for setup.", file=sys.stderr)
        return None
    missing = [name for name, path in raw_tools.items() if not path]
    if missing:
        print(f"Missing quality tool(s): {', '.join(missing)}. See AGENTS.md for setup.", file=sys.stderr)
        return None
    tools: dict[str, str] = {name: path for name, path in raw_tools.items() if path}
    return tools, add_inner_blocks, cc_visit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--audit", action="store_true", help="Also run pip-audit and available Gitleaks/PSScriptAnalyzer checks")
    parser.add_argument("--audit-runtime", choices=AUDITED_RUNTIMES, help="Audit one installed runtime and exit")
    args = parser.parse_args()
    if args.audit_runtime:
        return 0 if _audit_runtime(args.audit_runtime) else 1

    resolved = _resolve_tools()
    if resolved is None:
        return 1
    tools, add_inner_blocks, cc_visit = resolved
    files = discover_files(tools["unref"])
    if not files:
        return 1

    print("[unref] Dead code", flush=True)
    checks = [
        _passed_proc(run([tools["unref"], "--show-transitive"])),
        _run_ruff(tools["ruff"], files),
        check_complexity(files, cc_visit, add_inner_blocks),
        _run_pyright(tools["pyright"]),
        _run_shellcheck(tools["shellcheck"]),
        _run_branch_coverage(),
        check_import_boundaries(),
        check_doc_links(),
        check_exception_register(files),
        check_repo_hygiene(),
    ]
    if args.audit:
        checks.extend(_audit_runtime(env) for env in AUDITED_RUNTIMES)
        checks.append(_audit_secrets())
        checks.append(_run_pssa())
    passed = all(checks)
    print("\nQuality gate: " + ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Run the project's static, type, coverage, script, and hygiene quality checks."""

import argparse
import ast
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, date, datetime
import io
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


ROOT = Path(__file__).resolve().parents[1]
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
MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)#\s]*)(?:#([^)\s]+))?\)")
MD_HEADING_RE = re.compile(r"^#{1,6}[ \t]+(.+?)[ \t]*#*[ \t]*$")
MD_FENCE_RE = re.compile(r"^[ \t]*(```|~~~)")
MD_INLINE_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
MD_SLUG_STRIP_RE = re.compile(r"[^\w\s-]")
FORBIDDEN_TRACKED_RE = re.compile(r"(?i)(?:^|/)(?:dlp-policy\.toml|ca-bundle\.pem|mitmproxy-ca\.pem|logs/|\.mitmproxy/|.*\.key$)")
UNREF_INLINE_RE = re.compile(r"#[ \t]*unref[ \t]*:[ \t]*ignore(?![A-Za-z0-9_])(?:\[([^\]]+)\])?")
NOQA_INLINE_RE = re.compile(
    r"#[ \t]*(?:(?P<file>(?i:ruff|flake8))[ \t]*:[ \t]*)?(?i:noqa)(?![A-Za-z0-9_])"
    r"(?:[ \t]*:[ \t]*(?P<codes>[A-Z]+[0-9]+(?:[ \t,]+[A-Z]+[0-9]+)*))?"
)
TYPE_IGNORE_RE = re.compile(r"#[ \t]*type[ \t]*:[ \t]*ignore(?![A-Za-z0-9_])(?:\[([^\]]+)\])?")
PYRIGHT_IGNORE_RE = re.compile(r"#[ \t]*pyright[ \t]*:[ \t]*ignore(?![A-Za-z0-9_])(?:\[([^\]]+)\])?")
PYRIGHT_DIRECTIVE_RE = re.compile(r"#[ \t]*pyright[ \t]*:[ \t]*([^#]+)")
PYRIGHT_REPORT_DISABLE_RE = re.compile(r"^(report[A-Za-z0-9_]+)[ \t]*=[ \t]*(?:false|none)$", re.IGNORECASE)
BACKTICK_RE = re.compile(r"`([^`]+)`")
SCOPE_COUNT_RE = re.compile(r"\((\d+)x\)", re.IGNORECASE)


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


def _iter_comments(text: str) -> list[str]:
    comments: list[str] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                comments.append(tok.string)
        return comments
    except (tokenize.TokenError, IndentationError):
        return [line[idx:] for line in text.splitlines() if (idx := line.find("#")) != -1]


def _extract_bracketed(
    comment: str,
    pattern: re.Pattern[str],
    tool_name: str,
    default_code: str,
    norm: str,
) -> Counter[tuple[str, str, str]]:
    found: Counter[tuple[str, str, str]] = Counter()
    for match in pattern.finditer(comment):
        raw_codes = match.group(1) or default_code
        codes = [code.strip() for code in raw_codes.split(",") if code.strip()] or [default_code]
        for code in codes:
            found[(tool_name, code, norm)] += 1
    return found


def _noqa_codes(match: re.Match[str]) -> list[str]:
    prefix = "ruff:noqa" if match.group("file") else None
    raw_codes = match.group("codes")
    if not raw_codes:
        return [prefix or "noqa"]
    codes = re.split(r"[ \t,]+", raw_codes.strip())
    return [f"{prefix}:{code}" if prefix else code for code in codes if code]


def _extract_noqa(comment: str, norm: str) -> Counter[tuple[str, str, str]]:
    found: Counter[tuple[str, str, str]] = Counter()
    for match in NOQA_INLINE_RE.finditer(comment):
        for code in _noqa_codes(match):
            found[("ruff", code, norm)] += 1
    return found


def _extract_pyright_directives(comment: str, norm: str) -> Counter[tuple[str, str, str]]:
    found: Counter[tuple[str, str, str]] = Counter()
    for match in PYRIGHT_DIRECTIVE_RE.finditer(comment):
        body = match.group(1).strip()
        if body.lower().startswith("ignore"):
            continue
        for raw_part in body.split(","):
            part = raw_part.strip()
            low = part.lower()
            if low in ("off", "basic"):
                found[("pyright", f"pyright:{low}", norm)] += 1
            elif PYRIGHT_REPORT_DISABLE_RE.match(part):
                found[("pyright", f"pyright:{part.replace(' ', '')}", norm)] += 1
    return found


def _extract_inline(text: str, norm: str) -> Counter[tuple[str, str, str]]:
    found: Counter[tuple[str, str, str]] = Counter()
    for comment in _iter_comments(text):
        found.update(_extract_bracketed(comment, UNREF_INLINE_RE, "unref", "unref-ignore", norm))
        found.update(_extract_noqa(comment, norm))
        found.update(_extract_bracketed(comment, TYPE_IGNORE_RE, "pyright", "type-ignore", norm))
        found.update(_extract_bracketed(comment, PYRIGHT_IGNORE_RE, "pyright", "pyright-ignore", norm))
        found.update(_extract_pyright_directives(comment, norm))
    return found


def _collect_active_exceptions(
    files: list[str],
    *,
    root: Path = ROOT,
    per_file_ignores: Mapping[str, Sequence[str]] = RUFF_PER_FILE_IGNORES,
) -> Counter[tuple[str, str, str]]:
    active: Counter[tuple[str, str, str]] = Counter()
    for file in files:
        text = (root / file).read_text(encoding="utf-8", errors="replace")
        active.update(_extract_inline(text, _normalize_path(file)))
    for file, codes in per_file_ignores.items():
        norm = _normalize_path(file)
        for code in codes:
            active[("ruff", code, norm)] += 1
    return active


def _scope_count(scope_cell: str) -> int:
    match = SCOPE_COUNT_RE.search(scope_cell)
    return max(1, int(match.group(1))) if match else 1


def _parse_register_row(line: str) -> Counter[tuple[str, str, str]]:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    if len(cells) < 4 or cells[0].lower() == "tool" or set(cells[0]) <= {"-", " "}:
        return Counter()
    rules = BACKTICK_RE.findall(cells[1])
    scopes = BACKTICK_RE.findall(cells[2])
    if not rules or not scopes:
        return Counter()
    tool_name = cells[0].lower()
    file_scope = _normalize_path(scopes[0])
    count = _scope_count(cells[2])
    found: Counter[tuple[str, str, str]] = Counter()
    for group in rules:
        for code in group.split(","):
            if code.strip():
                found[(tool_name, code.strip(), file_scope)] += count
    return found


def _parse_exception_register(agents_path: Path) -> Counter[tuple[str, str, str]]:
    registered: Counter[tuple[str, str, str]] = Counter()
    in_section = False
    for line in agents_path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            in_section = line.strip().lower() == "## exception register"
        elif in_section and line.startswith("|"):
            registered.update(_parse_register_row(line))
    return registered


def check_exception_register(
    files: list[str],
    *,
    root: Path = ROOT,
    per_file_ignores: Mapping[str, Sequence[str]] = RUFF_PER_FILE_IGNORES,
) -> bool:
    print("\n[AGENTS.md] Exception register sync", flush=True)
    agents_path = root / "AGENTS.md"
    if not agents_path.is_file():
        print("AGENTS.md not found.", file=sys.stderr)
        return False
    active = _collect_active_exceptions(files, root=root, per_file_ignores=per_file_ignores)
    registered = _parse_exception_register(agents_path)
    missing = active - registered
    stale = registered - active
    for item in sorted(missing):
        suffix = f" ({missing[item]}x)" if missing[item] > 1 else ""
        print(f"MISSING in AGENTS.md: {item[0]} {item[1]} in {item[2]}{suffix}")
    for item in sorted(stale):
        suffix = f" ({stale[item]}x)" if stale[item] > 1 else ""
        print(f"STALE in AGENTS.md: {item[0]} {item[1]} in {item[2]}{suffix}")
    if not missing and not stale:
        print(f"PASS: {sum(active.values())} active exception(s) match AGENTS.md")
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
    runtime_py = venv_python(".venvs/runtime")
    if runtime_py.is_file():
        cmd.extend(["--pythonpath", str(runtime_py)])
    return _passed_proc(run(cmd))


def _run_shellcheck(shellcheck: str) -> bool:
    print("\n[ShellCheck] *.sh", flush=True)
    scripts = sorted(
        str(path.relative_to(ROOT))
        for base in (ROOT, ROOT / "scripts", ROOT / "tests", ROOT / "tests" / "docker")
        for path in base.glob("*.sh")
    )
    scripts += sorted(str(path.relative_to(ROOT)) for path in (ROOT / "scripts" / "githooks").glob("*") if path.is_file())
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
    runtime_py = venv_python(".venvs/runtime")
    if not runtime_py.is_file():
        print("Runtime .venvs/runtime not found; cannot run coverage.", file=sys.stderr)
        return False
    quality_site = sysconfig.get_path("purelib")
    cov_file = ROOT / ".build" / ".coverage.quality-gate"
    cov_file.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    extra_paths = [quality_site, str(ROOT / "src")]
    if existing_pp:
        extra_paths.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(extra_paths)
    env["COVERAGE_FILE"] = str(cov_file)
    try:
        ran = _passed_proc(run(
            [str(runtime_py), "-m", "coverage", "run", f"--rcfile={PYPROJECT}", "-m", "tests.test_dlp"],
            capture=True, env=env,
        ))
        if not ran:
            print("FAIL: tests/test_dlp.py failed under coverage", file=sys.stderr)
            return False
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            core_ok = _check_branch_scope(
                runtime_py,
                env,
                "Core DLP and proxy",
                MIN_CORE_BRANCH_COVERAGE,
                tmp_path / "core.json",
                include="src/agent_dlp/dlp/*,src/agent_dlp/proxy/*",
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


def _file_imports(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.extend((node.lineno, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.append((node.lineno, node.module))
    return found


def _is_allowed_dlp_import(module: str) -> bool:
    return module.split(".", 1)[0] in sys.stdlib_module_names or module == "agent_dlp.dlp" or module.startswith("agent_dlp.dlp.")


def check_import_boundaries() -> bool:
    print("\n[Architecture] Zero-ML stdlib import boundary (src/agent_dlp/dlp/)", flush=True)
    violations: list[str] = []
    for path in sorted((ROOT / "src" / "agent_dlp" / "dlp").glob("*.py")):
        if path.name == "prose.py":
            continue
        for lineno, module in _file_imports(path):
            if not _is_allowed_dlp_import(module):
                violations.append(f"src/agent_dlp/dlp/{path.name}:{lineno}: disallowed import '{module}'")
    for item in violations:
        print(f"FAIL: {item}")
    if not violations:
        print("PASS: default src/agent_dlp/dlp/ scanning layers import stdlib and agent_dlp.dlp.* only")
    return not violations


def _strip_fenced_lines(text: str) -> list[str]:
    lines: list[str] = []
    fence: str | None = None
    for line in text.splitlines():
        match = MD_FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if fence is None:
                fence = marker
            elif fence == marker:
                fence = None
            continue
        if fence is None:
            lines.append(line)
    return lines


def _heading_slug(raw_heading: str) -> str:
    cleaned = MD_INLINE_LINK_RE.sub(r"\1", raw_heading)
    cleaned = cleaned.replace("`", "").replace("*", "").strip().lower()
    cleaned = MD_SLUG_STRIP_RE.sub("", cleaned)
    return cleaned.replace(" ", "-")


def _extract_heading_anchors(text: str) -> frozenset[str]:
    counts: Counter[str] = Counter()
    anchors: set[str] = set()
    for line in _strip_fenced_lines(text):
        match = MD_HEADING_RE.match(line)
        if not match:
            continue
        slug = _heading_slug(match.group(1))
        if not slug:
            continue
        seen = counts[slug]
        counts[slug] = seen + 1
        anchors.add(slug if seen == 0 else f"{slug}-{seen}")
    return frozenset(anchors)


def _doc_markdown_files(root: Path) -> list[Path]:
    return [
        *(
            root / name
            for name in ("README.md", "AGENTS.md", ".github/SECURITY.md", ".github/CONTRIBUTING.md")
            if (root / name).is_file()
        ),
        *sorted((root / "docs").rglob("*.md")),
        *sorted((root / "skills").rglob("*.md")),
    ]


def _check_doc_anchor(
    rel: str, target: str, anchor: str, resolved: Path, anchor_cache: dict[Path, frozenset[str]],
) -> str | None:
    if not anchor or not resolved.is_file() or resolved.suffix.lower() != ".md":
        return None
    anchors = anchor_cache.get(resolved)
    if anchors is None:
        anchors = _extract_heading_anchors(resolved.read_text(encoding="utf-8"))
        anchor_cache[resolved] = anchors
    if anchor.lower() not in anchors:
        return f"{rel}: broken anchor -> {target}#{anchor}"
    return None


def _check_doc_file_links(
    doc: Path, root: Path, anchor_cache: dict[Path, frozenset[str]],
) -> list[str]:
    broken: list[str] = []
    rel = doc.relative_to(root).as_posix()
    text = "\n".join(_strip_fenced_lines(doc.read_text(encoding="utf-8")))
    for match in MD_LINK_RE.finditer(text):
        target = match.group(1).strip()
        anchor = (match.group(2) or "").strip()
        if target.startswith(("http://", "https://", "mailto:")) or (not target and not anchor):
            continue
        resolved = doc.resolve() if not target else (doc.parent / target).resolve()
        if not resolved.exists():
            broken.append(f"{rel}: broken link -> {target}")
            continue
        anchor_error = _check_doc_anchor(rel, target, anchor, resolved, anchor_cache)
        if anchor_error is not None:
            broken.append(anchor_error)
    return broken


def check_doc_links(root: Path = ROOT) -> bool:
    print("\n[Docs] Local Markdown link and heading-anchor integrity", flush=True)
    doc_files = _doc_markdown_files(root)
    anchor_cache: dict[Path, frozenset[str]] = {}
    broken: list[str] = []
    for doc in doc_files:
        broken.extend(_check_doc_file_links(doc, root, anchor_cache))
    for item in broken:
        print(f"FAIL: {item}")
    if not broken:
        print(f"PASS: {len(doc_files)} tracked Markdown file(s) have zero broken local links or anchors")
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


def _active_audit_ignores(environment: str, *, today: date | None = None) -> list[str] | None:
    current_day = today if today is not None else datetime.now(UTC).date()
    ignores: list[str] = []
    for entry in GATE_CONFIG.get("audit_exceptions", ()):
        if entry.get("runtime") != environment:
            continue
        expires = date.fromisoformat(str(entry["expires"]))
        ids = [str(item) for item in entry.get("ids", ())]
        if current_day > expires:
            print(f"FAIL: expired pip-audit exception for {environment} ({', '.join(ids)}) expired {expires}", file=sys.stderr)
            return None
        days_left = (expires - current_day).days
        if days_left <= 14:
            print(
                f"WARN: pip-audit exception for {environment} ({', '.join(ids)}) expires on {expires} ({days_left} day(s) left)",
                file=sys.stderr,
            )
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


def _run_unref(unref: str) -> bool:
    print("[unref] Dead code", flush=True)
    return _passed_proc(run([unref, "--show-transitive"]))


def _run_in_process_checks(files: list[str], cc_visit: Any, add_inner_blocks: Any) -> bool:
    return all((
        check_complexity(files, cc_visit, add_inner_blocks),
        check_import_boundaries(),
        check_doc_links(),
        check_exception_register(files),
        check_repo_hygiene(),
    ))


def _run_checks_concurrently(tasks: Sequence[Callable[[], bool]]) -> list[bool]:
    workers = min(len(tasks), max(2, os.cpu_count() or 2))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(task) for task in tasks]
        return [future.result() for future in futures]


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

    checks = _run_checks_concurrently((
        _run_branch_coverage,
        lambda: _run_pyright(tools["pyright"]),
        lambda: _run_unref(tools["unref"]),
        lambda: _run_ruff(tools["ruff"], files),
        lambda: _run_shellcheck(tools["shellcheck"]),
        lambda: _run_in_process_checks(files, cc_visit, add_inner_blocks),
    ))
    if args.audit:
        checks.extend(_audit_runtime(env) for env in AUDITED_RUNTIMES)
        checks.append(_audit_secrets())
        checks.append(_run_pssa())
    passed = all(checks)
    print("\nQuality gate: " + ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

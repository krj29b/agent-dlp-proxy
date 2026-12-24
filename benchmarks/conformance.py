"""Project-owned synthetic detector conformance suite across all DLP surfaces.

Run: python -m benchmarks.conformance [--corpus-dir DIR] [--output REPORT.json]
Validates exact per-case spans, categories, decisions, evaluation completeness,
sanitization structure, hook verdicts, and proxy JSON round-trip restoration
without recording raw input strings or matched values in reports.
"""

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any, Literal, TypeGuard

from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.local import sanitize_text_input, scan_text_input
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.secrets import is_secret_key
from agent_dlp.dlp.sse import restore_json
from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
from agent_dlp.hooks.engine import evaluate_event
from agent_dlp.hooks.types import DecisionKind, EventKind, HookMode, NormalizedEvent


SCHEMA_VERSION = 1
DEFAULT_CORPUS_DIR = Path(__file__).resolve().parent / "conformance"

type SurfaceName = Literal["scanner", "local", "hooks", "proxy"]
type DecisionLabel = Literal["allow", "redact"]

ALL_SURFACES: tuple[SurfaceName, ...] = ("scanner", "local", "hooks", "proxy")
CONFORMANCE_POLICIES: Mapping[str, Policy] = {
    "default": Policy(),
    "custom": Policy(
        mask_private_ips=False,
        mask_local_usernames=False,
        allow_terms=frozenset({"azure", "openai", "sandbox-pass-88"}),
        deny_terms=(
            ("PROJECT", "Northwind Fixture"),
            ("PROJECT", "Azure OpenAI"),
            ("PROJECT", "sandbox-pass-88"),
            ("POLICY_CONTACT", "ops@fixture.invalid"),
        ),
        internal_domains=("fixture.internal",),
    ),
}


@dataclass(frozen=True)
class ExpectedSpan:
    """Half-open Unicode character span expected in the original case text."""

    start: int
    end: int
    category: str

    def to_dict(self) -> dict[str, int | str]:
        """Serialize span offsets and category without raw text."""
        return {"start": self.start, "end": self.end, "category": self.category}


@dataclass(frozen=True)
class ConformanceCase:
    """Single synthetic detector conformance case loaded from JSONL."""

    id: str
    text: str
    profile: str
    field: str
    surfaces: tuple[SurfaceName, ...]
    decision: DecisionLabel
    categories: tuple[str, ...]
    spans: tuple[ExpectedSpan, ...]
    include_literals: bool = False
    sanitized_template: str | None = None


@dataclass(frozen=True)
class CaseFailure:
    """Metadata-only failure record containing zero raw input or secret substrings."""

    case_id: str
    surface: SurfaceName
    reason: str
    expected: dict[str, Any]
    actual: dict[str, Any]


@dataclass(frozen=True)
class ConformanceReport:
    """Metadata-only conformance report bound to the active built-in detector digest."""

    schema_version: int
    detector: dict[str, Any]
    cases_total: int
    checks_total: int
    cases_passed: int
    cases_failed: int
    failures: tuple[CaseFailure, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize report to a plain JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "detector": self.detector,
            "cases_total": self.cases_total,
            "checks_total": self.checks_total,
            "cases_passed": self.cases_passed,
            "cases_failed": self.cases_failed,
            "failures": [asdict(item) for item in self.failures],
        }


def _expand_part(part: Any, where: str) -> str:
    """Expand one literal or bounded repeat fragment from ``input_parts``."""
    if isinstance(part, str):
        return part
    if isinstance(part, dict) and set(part) == {"repeat"}:
        spec = part["repeat"]
        if (
            isinstance(spec, list)
            and len(spec) == 2
            and isinstance(spec[0], str)
            and type(spec[1]) is int
            and 0 <= spec[1] <= 1024
        ):
            return spec[0] * spec[1]
    raise ValueError(f"{where}: invalid input_parts item")


def _assemble_input(raw: Mapping[str, Any], where: str) -> str:
    """Build case input text from ``input`` or Gitleaks-safe ``input_parts``."""
    has_input = "input" in raw
    has_parts = "input_parts" in raw
    if has_input == has_parts:
        raise ValueError(f"{where}: provide exactly one of 'input' or 'input_parts'")
    if has_input:
        value = raw["input"]
        if not isinstance(value, str):
            raise ValueError(f"{where}: 'input' must be a string")
        return value
    parts = raw["input_parts"]
    if not isinstance(parts, list) or not parts:
        raise ValueError(f"{where}: 'input_parts' must be a non-empty list")
    return "".join(_expand_part(part, where) for part in parts)


def _parse_surfaces(raw: Mapping[str, Any], where: str) -> tuple[SurfaceName, ...]:
    """Validate optional target surface list for a conformance case."""
    if "surfaces" not in raw:
        return ALL_SURFACES
    items = raw["surfaces"]
    if not isinstance(items, list) or not items:
        raise ValueError(f"{where}: 'surfaces' must be a non-empty list")
    result: list[SurfaceName] = []
    for item in items:
        if item not in ALL_SURFACES or item in result:
            raise ValueError(f"{where}: invalid or duplicate surface {item!r}")
        result.append(item)
    return tuple(result)


def _is_plain_int(value: Any) -> TypeGuard[int]:
    """Return True when ``value`` is an ``int`` and not a ``bool``."""
    return type(value) is int


def _parse_one_span(item: Any, cursor: int, text_len: int, where: str) -> ExpectedSpan:
    """Validate one span entry and verify bounds against ``cursor`` and ``text_len``."""
    if not isinstance(item, dict):
        raise ValueError(f"{where}: span entry must be an object")
    start, end, category = item.get("start"), item.get("end"), item.get("category")
    if not _is_plain_int(start) or not _is_plain_int(end) or not isinstance(category, str) or not category:
        raise ValueError(f"{where}: span requires integer start/end and non-empty category")
    if start < cursor or start >= end or end > text_len:
        raise ValueError(f"{where}: span [{start}, {end}) out of bounds or overlapping")
    return ExpectedSpan(start, end, category)


def _parse_spans(raw_spans: Any, text_len: int, where: str) -> tuple[ExpectedSpan, ...]:
    """Validate sorted, non-overlapping expected character spans."""
    if not isinstance(raw_spans, list):
        raise ValueError(f"{where}: 'expect.spans' must be a list")
    parsed: list[ExpectedSpan] = []
    cursor = 0
    for item in raw_spans:
        span = _parse_one_span(item, cursor, text_len, where)
        parsed.append(span)
        cursor = span.end
    return tuple(parsed)


def _parse_categories(raw_categories: Any, where: str) -> tuple[str, ...]:
    """Validate sorted, distinct expected category names."""
    if not isinstance(raw_categories, list) or not all(isinstance(cat, str) and cat for cat in raw_categories):
        raise ValueError(f"{where}: 'expect.categories' must be a list of strings")
    if raw_categories != sorted(set(raw_categories)):
        raise ValueError(f"{where}: 'expect.categories' must be sorted and distinct")
    return tuple(raw_categories)


def _parse_expect(
    raw_expect: Any, text_len: int, where: str,
) -> tuple[DecisionLabel, tuple[str, ...], tuple[ExpectedSpan, ...], str | None]:
    """Validate the ``expect`` block of a conformance case."""
    if not isinstance(raw_expect, dict):
        raise ValueError(f"{where}: 'expect' must be an object")
    decision = raw_expect.get("decision")
    if decision not in ("allow", "redact"):
        raise ValueError(f"{where}: 'expect.decision' must be 'allow' or 'redact'")
    categories = _parse_categories(raw_expect.get("categories"), where)
    spans = _parse_spans(raw_expect.get("spans", []), text_len, where)
    if categories != tuple(sorted({span.category for span in spans})):
        raise ValueError(f"{where}: 'expect.categories' must match unique categories in 'expect.spans'")
    sanitized = raw_expect.get("sanitized_template")
    if sanitized is not None and not isinstance(sanitized, str):
        raise ValueError(f"{where}: 'expect.sanitized_template' must be a string")
    return decision, categories, spans, sanitized


def _parse_case(raw: Any, where: str) -> ConformanceCase:
    """Validate one parsed JSON object into a ConformanceCase."""
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: case must be a JSON object")
    case_id = raw.get("id")
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError(f"{where}: 'id' must be a non-empty string")
    profile = raw.get("profile", "default")
    if not isinstance(profile, str) or profile not in CONFORMANCE_POLICIES:
        raise ValueError(f"{where}: unknown profile {profile!r}")
    field = raw.get("field", "text")
    if not isinstance(field, str) or not field:
        raise ValueError(f"{where}: 'field' must be a non-empty string")
    include_literals = raw.get("include_literals", False)
    if not isinstance(include_literals, bool):
        raise ValueError(f"{where}: 'include_literals' must be a boolean")
    text = _assemble_input(raw, where)
    surfaces = _parse_surfaces(raw, where)
    decision, categories, spans, sanitized = _parse_expect(raw.get("expect"), len(text), where)
    return ConformanceCase(
        id=case_id,
        text=text,
        profile=profile,
        field=field,
        surfaces=surfaces,
        decision=decision,
        categories=categories,
        spans=spans,
        include_literals=include_literals,
        sanitized_template=sanitized,
    )


def load_conformance_cases(directory: Path = DEFAULT_CORPUS_DIR) -> tuple[ConformanceCase, ...]:
    """Load and validate all ``*.jsonl`` conformance files in deterministic filename order."""
    cases: list[ConformanceCase] = []
    seen_ids: set[str] = set()
    files = sorted(directory.glob("*.jsonl"), key=lambda path: path.name)
    if not files:
        raise ValueError(f"No conformance *.jsonl files found in {directory}")
    for path in files:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            where = f"{path.name}:{line_no}"
            case = _parse_case(json.loads(stripped), where)
            if case.id in seen_ids:
                raise ValueError(f"{where}: duplicate case id {case.id!r}")
            seen_ids.add(case.id)
            cases.append(case)
    return tuple(cases)


def _check_scanner(scanner: Scanner, case: ConformanceCase) -> CaseFailure | None:
    """Verify Scanner.evaluate_text exact spans, categories, and completeness."""
    evaluation = scanner.evaluate_text(case.text, include_literals=case.include_literals)
    actual_spans = tuple(ExpectedSpan(s.start, s.end, s.kind) for s in evaluation.spans)
    actual_categories = tuple(sorted({s.category for s in actual_spans}))
    actual_decision: DecisionLabel = "redact" if actual_spans else "allow"
    if (
        evaluation.status != "complete"
        or actual_spans != case.spans
        or actual_categories != case.categories
        or actual_decision != case.decision
    ):
        return CaseFailure(
            case_id=case.id,
            surface="scanner",
            reason="scanner_mismatch",
            expected={
                "status": "complete",
                "decision": case.decision,
                "categories": list(case.categories),
                "spans": [span.to_dict() for span in case.spans],
            },
            actual={
                "status": evaluation.status,
                "decision": actual_decision,
                "categories": list(actual_categories),
                "spans": [span.to_dict() for span in actual_spans],
            },
        )
    return None


def _check_local(scanner: Scanner, case: ConformanceCase) -> CaseFailure | None:
    """Verify standalone scan_text_input and sanitize_text_input contract."""
    report = scan_text_input(scanner, case.text)
    sanitized = sanitize_text_input(scanner, case.text)
    detector_status = report.detector.evaluation_status if report.detector is not None else None
    template_ok = case.sanitized_template is None or sanitized.output == case.sanitized_template
    expected = {
        "status": "completed",
        "evaluation_status": "complete",
        "decision": case.decision,
        "categories": list(case.categories),
        "findings": len(case.spans),
        "output_present": True,
        "template_matched": True,
    }
    actual = {
        "status": report.status,
        "evaluation_status": detector_status,
        "decision": report.decision,
        "categories": sorted({item.category for item in report.findings}),
        "findings": report.summary.findings,
        "output_present": sanitized.output is not None,
        "template_matched": template_ok,
    }
    if actual != expected:
        return CaseFailure(case.id, "local", "local_mismatch", expected, actual)
    return None


def _check_hooks(scanner: Scanner, case: ConformanceCase) -> CaseFailure | None:
    """Verify runtime hook evaluation categories and enforce-mode decision."""
    adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
    if adapter is None:
        raise RuntimeError("Missing built-in claude-code hook adapter")
    event = NormalizedEvent(
        runtime="claude-code",
        event=EventKind.USER_PROMPT_SUBMIT,
        raw_event_name="UserPromptSubmit",
        texts=(case.text,),
        paths=(),
    )
    result = evaluate_event(scanner, adapter, event, mode=HookMode.ENFORCE)
    expected_decision = DecisionKind.REDACT if case.categories else DecisionKind.ALLOW
    expected_action = "deny" if case.categories else "allow"
    if (
        result.status != "completed"
        or result.decision != expected_decision
        or result.categories != case.categories
        or result.enforced_action != expected_action
    ):
        return CaseFailure(
            case_id=case.id,
            surface="hooks",
            reason="hooks_mismatch",
            expected={
                "status": "completed",
                "decision": expected_decision.value,
                "categories": list(case.categories),
                "enforced_action": expected_action,
            },
            actual={
                "status": result.status,
                "decision": result.decision.value,
                "categories": list(result.categories),
                "enforced_action": result.enforced_action,
            },
        )
    return None


def _proxy_payload(case: ConformanceCase) -> dict[str, Any]:
    """Construct a representative provider JSON payload for proxy walker verification."""
    if case.field != "text":
        return {case.field: case.text}
    return {"messages": [{"role": "user", "content": [{"type": "text", "text": case.text}]}]}


def _mapped_categories(mapping: Mapping[str, str]) -> tuple[str, ...]:
    """Extract sorted distinct placeholder categories from a proxy mapping."""
    kinds: set[str] = set()
    for placeholder in mapping:
        inner = placeholder[len("[REDACTED_"):-1]
        kind, _, _ = inner.rpartition("_")
        kinds.add(kind)
    return tuple(sorted(kinds))


def _check_proxy(scanner: Scanner, case: ConformanceCase) -> CaseFailure | None:
    """Verify proxy JSON walking, category masking, and lossless restoration."""
    payload = _proxy_payload(case)
    sanitized, mapping = scanner.sanitize(payload, commit=False)
    restored = restore_json(sanitized, mapping)
    actual_categories = _mapped_categories(mapping)
    expected_categories = ("SECRET",) if is_secret_key(case.field) and case.text else case.categories
    changed = sanitized != payload
    expected_changed = bool(expected_categories)
    if restored != payload or actual_categories != expected_categories or changed != expected_changed:
        return CaseFailure(
            case_id=case.id,
            surface="proxy",
            reason="proxy_mismatch",
            expected={
                "round_trip": True,
                "categories": list(expected_categories),
                "changed": expected_changed,
            },
            actual={
                "round_trip": restored == payload,
                "categories": list(actual_categories),
                "changed": changed,
            },
        )
    return None


_SURFACE_RUNNERS = {
    "scanner": _check_scanner,
    "local": _check_local,
    "hooks": _check_hooks,
    "proxy": _check_proxy,
}


def run_conformance(
    directory: Path = DEFAULT_CORPUS_DIR,
    *,
    cases: Sequence[ConformanceCase] | None = None,
) -> ConformanceReport:
    """Execute all conformance cases across configured surfaces and build a safe report."""
    loaded = tuple(cases) if cases is not None else load_conformance_cases(directory)
    scanners = {name: Scanner(policy) for name, policy in CONFORMANCE_POLICIES.items()}
    failures: list[CaseFailure] = []
    failed_ids: set[str] = set()
    checks_total = 0
    for case in loaded:
        scanner = scanners[case.profile]
        for surface in case.surfaces:
            checks_total += 1
            failure = _SURFACE_RUNNERS[surface](scanner, case)
            if failure is not None:
                failures.append(failure)
                failed_ids.add(case.id)
    provenance = scanners["default"].detector_provenance(executed=bool(loaded)).to_dict()
    return ConformanceReport(
        schema_version=SCHEMA_VERSION,
        detector=provenance,
        cases_total=len(loaded),
        checks_total=checks_total,
        cases_passed=len(loaded) - len(failed_ids),
        cases_failed=len(failed_ids),
        failures=tuple(failures),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for offline detector conformance checks."""
    parser = argparse.ArgumentParser(description="Run synthetic detector conformance checks.")
    parser.add_argument("--corpus-dir", type=Path, default=DEFAULT_CORPUS_DIR)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    report = run_conformance(args.corpus_dir)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    status = "PASS" if report.cases_failed == 0 else "FAIL"
    print(
        f"Conformance {status}: {report.cases_passed}/{report.cases_total} cases "
        f"({report.checks_total} surface checks, detector {report.detector['digest_prefix']})"
    )
    return 0 if report.cases_failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

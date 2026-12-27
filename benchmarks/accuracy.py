"""Offline detector accuracy and transformation fidelity on synthetic fixtures.

Run: python -m benchmarks.accuracy --output-dir .build/accuracy
The fixed evaluation corpus and the tuning/regression corpus are versioned
independently. Bump the corresponding revision when its fixtures change.
"""

import argparse
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
from statistics import fmean
from typing import TypedDict

from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.identity import detector_identity
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import restore_json
from agent_dlp.dlp.types import TOKEN


SCHEMA_VERSION = 1
CORPUS_REVISIONS = {"evaluation": 3, "regression": 7}
ANNOTATION = re.compile(r"⟦([A-Z][A-Z0-9_]*):([^⟦⟧]+)⟧")
DEFAULT_CATEGORIES = frozenset({
    "SECRET", "IP_ADDRESS", "EMAIL_ADDRESS", "IBAN_CODE", "CREDIT_CARD", "PESEL",
    "NIP", "US_SSN", "US_ITIN", "US_EIN", "US_ABA_ROUTING", "US_NPI", "PL_ID_CARD",
    "PHONE_NUMBER", "ORGANIZATION", "USERNAME", "LITERAL",
})
POLICIES = {
    "default": Policy(),
    "custom": Policy(
        mask_private_ips=False,
        mask_local_usernames=False,
        allow_terms=frozenset({"azure", "openai", "sandbox-pass-88"}),
        deny_terms=(
            ("PROJECT", "Northwind Fixture"), ("PROJECT", "Azure OpenAI"),
            ("PROJECT", "sandbox-pass-88"), ("POLICY_CONTACT", "ops@fixture.invalid"),
        ),
        internal_domains=("fixture.internal",),
    ),
}


@dataclass(frozen=True)
class Annotation:
    start: int
    end: int
    category: str


@dataclass(frozen=True)
class Fixture:
    name: str
    format: str
    text: str
    expected: tuple[Annotation, ...]
    profile: str
    field: str


def fixture(
    name: str, format_: str, marked: str, *, profile: str = "default", field: str = "text",
) -> Fixture:
    """Convert labeled fragments to half-open Unicode offsets in the original text."""
    spans: list[Annotation] = []
    parts: list[str] = []
    cursor = offset = 0
    for match in ANNOTATION.finditer(marked):
        prefix = marked[cursor:match.start()]
        category, value = match.groups()
        start = offset + len(prefix)
        offset = start + len(value)
        parts.extend((prefix, value))
        spans.append(Annotation(start, offset, category))
        cursor = match.end()
    parts.append(marked[cursor:])
    text = "".join(parts)
    if "⟦" in text or "⟧" in text:
        raise ValueError(f"Malformed annotation in fixture {name}")
    return Fixture(name, format_, text, tuple(spans), profile, field)


def _evaluation_secrets() -> tuple[Fixture, ...]:
    # The JWT signature and PEM body are fabricated fixture strings.
    tokens = {
        "anthropic": "sk-ant-" + "fixture" * 5,
        "openai": "sk-proj-" + "fixture" * 5,
        "aws": "AKIA" + "Z" * 16,
        "github-classic": "ghp_" + "z" * 36,
        "github-fine-grained": "github_pat_" + "z" * 30,
        "gitlab": "glpat-" + "z" * 20,
        "google": "AIza" + "z" * 35,
        "slack": "xoxb-" + "z" * 20,
        "stripe": "sk_test_" + "z" * 20,
        "huggingface": "hf_" + "z" * 30,
        "pypi": "pypi-AgEIcHlwaS5vcmc" + "z" * 40,
        "npm": "npm_" + "z" * 36,
        "sendgrid": "SG." + "z" * 22 + "." + "z" * 43,
        "age": "AGE-SECRET-KEY-1" + "Z" * 58,
        "vault": "hvs." + "z" * 24,
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.synthetic",
    }
    return (
        *(fixture(f"credential-{name}", "env", f'FIXTURE = "⟦SECRET:{token}⟧"') for name, token in tokens.items()),
        fixture("pem", "pem", "⟦SECRET:-----BEGIN PRIVATE KEY-----\nfixture-only\n-----END PRIVATE KEY-----⟧"),
        fixture("auth-header", "log", "Authorization: Bearer ⟦SECRET:FixtureAuthCanary72⟧"),
        fixture("connection-uri", "toml", 'dsn = "postgres://app:⟦SECRET:fixture-dsn-42⟧@db.invalid/store"'),
        fixture("moderate-assignment", "python", 'refresh_token = "⟦SECRET:Fixture-89AbCd72⟧"'),
        fixture("strong-assignment", "yaml", "password: '⟦SECRET:fixture-password-51⟧'"),
        fixture("structured-secret", "json", "⟦SECRET:fixture \"quoted\" \\\\ key⟧", field="api_key"),
        fixture("literal-placeholder", "text", "Copy ⟦LITERAL:[REDACTED_FIXTURE_123]⟧ unchanged."),
    )


def _evaluation_pii() -> tuple[Fixture, ...]:
    return (
        fixture("private-network", "toml", 'host = "⟦IP_ADDRESS:10.43.12.7⟧"'),
        fixture("ipv6", "log", "listening on [⟦IP_ADDRESS:fd42:1234::7⟧]:443"),
        fixture("email", "prose", "Fixture contact: ⟦EMAIL_ADDRESS:sample@fixture.invalid⟧."),
        fixture("email-delimited", "yaml", 'contact: "⟦EMAIL_ADDRESS:editor@fixture.invalid⟧"'),
        fixture("iban", "text", "Fixture IBAN: ⟦IBAN_CODE:GB05 TEST 0000 0000 0000 00⟧"),
        fixture("card", "json", '{"number":"⟦CREDIT_CARD:4242 4242 4242 4242⟧"}'),
        fixture("pesel", "text", "Fixture PESEL: ⟦PESEL:99510100007⟧"),
        fixture("nip", "text", "Fixture NIP: ⟦NIP:012-345-67-89⟧"),
        fixture("us-ssn", "text", "Fixture SSN: ⟦US_SSN:123-45-6789⟧"),
        fixture("us-itin", "text", "Fixture ITIN: ⟦US_ITIN:900-70-0001⟧"),
        fixture("us-ein", "text", "Employer ID (EIN): ⟦US_EIN:12-3456789⟧"),
        fixture("us-aba", "text", "Bank routing ABA: ⟦US_ABA_ROUTING:021000021⟧"),
        fixture("us-npi", "text", "NPI: ⟦US_NPI:1234567893⟧"),
        fixture("pl-id-card", "text", "Dowód osobisty: ⟦PL_ID_CARD:ABA300000⟧"),
        fixture("international-phone", "prose", "Fixture phone: ⟦PHONE_NUMBER:+1 202 555 0135⟧."),
        fixture("local-phone", "text", "Phone: ⟦PHONE_NUMBER:202-555-0174⟧"),
        fixture("organization", "prose", "Fixture vendor: ⟦ORGANIZATION:Zefir Testowy Sp. z o.o.⟧"),
        fixture("linux-user", "shell", 'cd "/home/⟦USERNAME:fixture_dev⟧/src"'),
        fixture("mac-user", "shell", 'cd "/Users/⟦USERNAME:fixture_mac⟧/src"'),
        fixture("mixed-case-windows-user", "log", r"Opened C:\USERS\⟦USERNAME:fixture_ops⟧\repo\main.py"),
        fixture("tool-arguments", "json", '{"path":"/home/⟦USERNAME:fixture_tool⟧/src","mode":"read"}', field="arguments"),
    )


def _evaluation_controls() -> tuple[Fixture, ...]:
    return (
        fixture("clean-python", "python", "def auth(password: str) -> bool:\n    return bool(password)\n"),
        fixture("clean-typescript", "typescript", "const accessToken = process.env.ACCESS_TOKEN;\n"),
        fixture("clean-rust", "rust", "fn parse(input: &str) -> Vec<&str> { input.split(':').collect() }"),
        fixture("clean-shell", "shell", 'export api_token="$API_TOKEN"\ncd /home/runner/src\n'),
        fixture("clean-sql", "sql", "SELECT display_name FROM users WHERE user_id = 42;"),
        fixture("clean-json", "json", '{"query":"list_items","limit":10,"host":"192.0.2.10"}', field="arguments"),
        fixture("clean-diff", "diff", "diff --git a/app.py b/app.py\n@@ -1 +1 @@\n-parts[::2]\n+parts[1::2]"),
        fixture("clean-prose", "prose", "Send the docs to docs@example.org and run on 127.0.0.1."),
        fixture("clean-checksums", "text", "Invalid PESEL 99510100008, NIP 012-345-67-80, card 4242424242424243."),
        fixture("clean-version", "toml", 'version = "v1.2.3.4"'),
        fixture("clean-npi-log", "log", "NPI lookup failed at epoch=1234567893"),
        fixture("clean-npi-code", "python", "npi_enabled = True\nrevision = 2345678900"),
        fixture("custom-label", "prose", "Work on ⟦PROJECT:Northwind Fixture⟧.", profile="custom"),
        fixture("custom-domain", "toml", 'host = "⟦INTERNAL_DOMAIN:db.fixture.internal⟧"', profile="custom"),
        fixture("custom-overlap", "prose", "Mail ⟦POLICY_CONTACT:ops@fixture.invalid⟧.", profile="custom"),
    )


def _polish_pii_regressions() -> tuple[Fixture, ...]:
    # Offline synthetic examples based on Gov.pl's PESEL guide and SWIFT's IBAN registry.
    iban = "PL04 0000 0000 0000 0000 0000 0000"
    return (
        fixture("pl-iban-grouped", "text", f"IBAN: ⟦IBAN_CODE:{iban}⟧"),
        fixture("pl-iban-wrong-checksum", "text", f"IBAN: PL05{iban[4:]}"),
        fixture("pl-iban-short", "text", f"IBAN: {iban[:-1]}"),
        fixture("pl-pesel-leap-day", "text", "PESEL: ⟦PESEL:00222900009⟧"),
        fixture("pl-pesel-impossible-date", "text", "PESEL: 00223000005"),
        fixture("pl-nip-compact-with-context", "text", "NIP: ⟦NIP:0123456789⟧"),
        fixture("pl-nip-compact-without-context", "log", "Build number: 0123456789"),
        fixture("pl-postal-code-lookalike", "text", "Kod pocztowy: 00-001"),
    )


def _international_pii_regressions() -> tuple[Fixture, ...]:
    # Synthetic IBANs exercise the country lengths and checksum without using bank records.
    gb_iban = "GB05-TEST-0000-0000-0000-00"
    fr_iban = "FR64" + "0" * 10 + "TEST" + "0" * 9
    ae_iban = "AE63" + "0" * 19
    return (
        fixture("gb-iban-hyphenated", "text", f"IBAN: ⟦IBAN_CODE:{gb_iban}⟧"),
        fixture("gb-iban-wrong-checksum", "text", f"IBAN: GB06{gb_iban[4:]}"),
        fixture("fr-iban-alphanumeric", "text", f"IBAN: ⟦IBAN_CODE:{fr_iban}⟧"),
        fixture("fr-iban-wrong-checksum", "text", f"IBAN: FR65{fr_iban[4:]}"),
        fixture("ae-iban-compact", "text", f"IBAN: ⟦IBAN_CODE:{ae_iban}⟧"),
        fixture("ae-iban-short", "text", f"IBAN: {ae_iban[:-1]}"),
        # Ofcom, ACMA, and NANPA publish numbers for fictional use.
        fixture("gb-phone-mobile", "prose", "Fixture mobile: ⟦PHONE_NUMBER:+44 7700 900123⟧."),
        fixture("au-phone-mobile", "prose", "Fixture mobile: ⟦PHONE_NUMBER:+61 491 570 006⟧."),
        fixture("us-phone-parenthesized", "prose", "Fixture telephone: ⟦PHONE_NUMBER:+1 (202) 555-0100⟧."),
        fixture("intl-phone-short", "log", "Dial prefix: +61 12 345."),
        fixture("intl-phone-build-id", "log", "Build tag: release+447700900123"),
        fixture("diff-iso-timestamp", "log", "+2024-01-16 14:02:11 job ok"),
        fixture("diff-unix-epoch", "log", "+1700000000"),
        fixture("signed-byte-offset", "log", "offset +1234567890 bytes"),
    )


def _regression_cases() -> tuple[Fixture, ...]:
    return (
        *_polish_pii_regressions(),
        *_international_pii_regressions(),
        fixture("npi-quoted", "json", '{"npi_number":"⟦US_NPI:2345678900⟧"}', field="arguments"),
        fixture("npi-invalid", "text", "NPI: 1234567894"),
        fixture("policy-deny-over-allow", "prose", "Use ⟦PROJECT:Azure OpenAI⟧ carefully.", profile="custom"),
        fixture("policy-toggle", "text", r"IP 10.57.6.9; path C:\Users\policy_tester\repo", profile="custom"),
        fixture("policy-secret-priority", "python", 'password = "⟦SECRET:sandbox-pass-88⟧"', profile="custom"),
        fixture("policy-public-ip", "text", "IP ⟦IP_ADDRESS:233.252.0.42⟧", profile="custom"),
        fixture("literal-repeat", "text", "⟦LITERAL:[REDACTED_REPLAY_321]⟧ then ⟦LITERAL:[REDACTED_REPLAY_321]⟧"),
        fixture("unicode-offset-repeat", "text", "Żółć: ⟦EMAIL_ADDRESS:test@local.fixture.invalid⟧, "
                "then <⟦EMAIL_ADDRESS:test@local.fixture.invalid⟧>."),
        fixture("windows-separators", "log", r"Opened D:\Users\⟦USERNAME:dev_fixture⟧\src"),
        fixture("windows-users-uppercase", "log", r"Opened C:\USERS\⟦USERNAME:fixture_ops⟧\repo\main.py"),
        fixture("windows-users-mixed-case", "log", r"Opened C:\UsErS\⟦USERNAME:fixture_ops⟧\repo\main.py"),
        fixture("connection-uri-domain", "toml", 'dsn = "postgres://app:⟦SECRET:fixture-dsn-42⟧@db.invalid/store"'),
        fixture(
            "connection-uri-nearby-email", "log",
            'dsn="postgres://app:⟦SECRET:fixture-dsn-42⟧@db.invalid/store" mail=⟦EMAIL_ADDRESS:ops@corp.invalid⟧',
        ),
        fixture("mailto-uri-email", "text", "mailto:⟦EMAIL_ADDRESS:ops@corp.invalid⟧"),
        fixture("clean-tool-input", "json", '{"command":"git status","args":["--short"]}', field="arguments"),
        fixture("secret-pii-overlap", "python", 'password = "⟦SECRET:mail@canary.invalid⟧"'),
    )


def evaluation_corpus() -> tuple[Fixture, ...]:
    return (*_evaluation_secrets(), *_evaluation_pii(), *_evaluation_controls())


@dataclass(frozen=True)
class Counts:
    tp: int
    fp: int
    fn: int

    def scores(self) -> dict[str, float | None]:
        return {
            "precision": rate(self.tp, self.tp + self.fp),
            "recall": rate(self.tp, self.tp + self.fn),
            "f1": rate(2 * self.tp, 2 * self.tp + self.fp + self.fn),
        }

    def report(self) -> dict[str, int | float | None]:
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn, **self.scores()}


def rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _match_count(expected: Sequence[Annotation], predicted: Sequence[Annotation]) -> int:
    """Count same-category overlaps one to one in two sorted, disjoint sequences."""
    left = right = matched = 0
    while left < len(expected) and right < len(predicted):
        target, actual = expected[left], predicted[right]
        if target.end <= actual.start:
            left += 1
        elif actual.end <= target.start:
            right += 1
        else:
            matched += 1
            left += 1
            right += 1
    return matched


def score_spans(
    expected: Sequence[Annotation], predicted: Sequence[Annotation], *, overlap: bool,
) -> dict[str, Counts]:
    by_category = {}
    categories = sorted({span.category for span in (*expected, *predicted)})
    for category in categories:
        targets = [span for span in expected if span.category == category]
        guesses = [span for span in predicted if span.category == category]
        hits = _match_count(targets, guesses) if overlap else len(set(targets) & set(guesses))
        by_category[category] = Counts(hits, len(guesses) - hits, len(targets) - hits)
    return by_category


def _prediction_spans(original: str, masked: str, mapping: dict[str, str]) -> tuple[Annotation, ...]:
    """Locate emitted placeholders in original text coordinates without exporting the mapping."""
    offset = cursor = 0
    spans: list[Annotation] = []
    for match in TOKEN.finditer(masked):
        token = match[0]
        if token not in mapping:
            continue
        start = offset + match.start() - cursor
        value = mapping[token]
        end = start + len(value)
        if original[offset:start] != masked[cursor:match.start()] or original[start:end] != value:
            raise ValueError("Masked output cannot be projected onto original text")
        category = token.removeprefix("[REDACTED_")[:-1].rsplit("_", 1)[0]
        spans.append(Annotation(start, end, category))
        offset, cursor = end, match.end()
    if original[offset:] != masked[cursor:]:
        raise ValueError("Masked output altered text outside redaction spans")
    return tuple(spans)


@dataclass(frozen=True)
class Outcome:
    name: str
    format: str
    profile: str
    expected: tuple[Annotation, ...]
    predicted: tuple[Annotation, ...]
    changed: bool
    restored: bool
    projection_ok: bool


def _evaluate(case: Fixture, scanner: Scanner) -> Outcome:
    payload = {"messages": [{case.field: case.text}]}
    masked, mapping = scanner.sanitize(payload)
    restored = restore_json(masked, mapping) == payload
    try:
        predicted = _prediction_spans(case.text, masked["messages"][0][case.field], mapping)
    except ValueError:
        return Outcome(case.name, case.format, case.profile, case.expected, (), masked != payload, restored, False)
    return Outcome(case.name, case.format, case.profile, case.expected, predicted, masked != payload, restored, True)


def _sum_counts(rows: Sequence[Counts]) -> Counts:
    return Counts(sum(row.tp for row in rows), sum(row.fp for row in rows), sum(row.fn for row in rows))


def _macro(rows: Sequence[Counts]) -> dict[str, float | None]:
    macro = {}
    scores = [row.scores() for row in rows]
    for metric in ("precision", "recall", "f1"):
        defined = [value for score in scores if (value := score[metric]) is not None]
        macro[metric] = fmean(defined) if defined else None
    return macro


type MetricValue = int | float | None


class Metrics(TypedDict):
    categories: dict[str, dict[str, MetricValue]]
    micro: dict[str, MetricValue]
    macro: dict[str, float | None]


def _metrics(outcomes: Sequence[Outcome], *, overlap: bool) -> Metrics:
    counts: dict[str, list[Counts]] = {}
    example_counts: Counter[str] = Counter()
    for outcome in outcomes:
        for category, row in score_spans(outcome.expected, outcome.predicted, overlap=overlap).items():
            counts.setdefault(category, []).append(row)
            example_counts[category] += int(row.tp + row.fn > 0)
    totals = {category: _sum_counts(rows) for category, rows in sorted(counts.items())}
    aggregate = list(totals.values())
    return {
        "categories": {
            category: {"fixtures": example_counts[category], "expected_spans": row.tp + row.fn, **row.report()}
            for category, row in totals.items()
        },
        "micro": _sum_counts(aggregate).report(),
        "macro": _macro(aggregate),
    }


@dataclass(frozen=True)
class FixtureResult:
    name: str
    format: str
    profile: str
    clean: bool
    changed: bool
    exact_spans: bool
    round_trip: bool
    projection_ok: bool
    expected_categories: tuple[str, ...]
    predicted_categories: tuple[str, ...]


def _fixture_result(outcome: Outcome) -> FixtureResult:
    return FixtureResult(
        outcome.name, outcome.format, outcome.profile, not outcome.expected, outcome.changed,
        outcome.expected == outcome.predicted and outcome.projection_ok, outcome.restored, outcome.projection_ok,
        tuple(sorted({span.category for span in outcome.expected})),
        tuple(sorted({span.category for span in outcome.predicted})),
    )


class CleanSummary(TypedDict):
    modified: int
    total: int
    rate: float | None


class RoundTrips(TypedDict):
    exact: int
    total: int


class ProfileSummary(TypedDict):
    fixtures: int
    clean: CleanSummary
    round_trip: RoundTrips
    positive_masking_round_trip: RoundTrips
    strict: Metrics
    overlap: Metrics


def _summary(outcomes: Sequence[Outcome]) -> ProfileSummary:
    clean = [outcome for outcome in outcomes if not outcome.expected]
    modified = sum(outcome.changed for outcome in clean)
    restored = sum(outcome.restored for outcome in outcomes)
    positive = [outcome for outcome in outcomes if outcome.expected]
    positive_restored = sum(outcome.changed and outcome.restored for outcome in positive)
    return {
        "fixtures": len(outcomes),
        "clean": {"modified": modified, "total": len(clean), "rate": rate(modified, len(clean))},
        "round_trip": {"exact": restored, "total": len(outcomes)},
        "positive_masking_round_trip": {"exact": positive_restored, "total": len(positive)},
        "strict": _metrics(outcomes, overlap=False),
        "overlap": _metrics(outcomes, overlap=True),
    }


@dataclass(frozen=True)
class SuiteResult:
    revision: int
    profiles: dict[str, ProfileSummary]
    fixtures: list[FixtureResult]


def run_accuracy() -> dict[str, SuiteResult]:
    """Score the fixed evaluation and mandatory regression sets in separate policy profiles."""
    scanners = {name: Scanner(policy) for name, policy in POLICIES.items()}
    suites = {}
    for name, cases in (("evaluation", evaluation_corpus()), ("regression", _regression_cases())):
        outcomes = [_evaluate(case, scanners[case.profile]) for case in cases]
        suites[name] = SuiteResult(
            CORPUS_REVISIONS[name],
            {profile: _summary([row for row in outcomes if row.profile == profile]) for profile in scanners},
            [_fixture_result(row) for row in outcomes],
        )
    return suites


def _format_metric(value: MetricValue) -> str:
    if value is None:
        return "—"
    return f"{value:.3f}" if isinstance(value, float) else str(value)


def _metric_table(metrics: Metrics) -> list[str]:
    lines = [
        "| Category | Fixtures | Expected spans | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for category, row in (*metrics["categories"].items(), ("Micro", metrics["micro"]), ("Macro", metrics["macro"])):
        values = [row.get(key) for key in ("fixtures", "expected_spans", "tp", "fp", "fn", "precision", "recall", "f1")]
        lines.append(f"| {category} | " + " | ".join(map(_format_metric, values)) + " |")
    return lines


def _profile_markdown(name: str, profile: ProfileSummary) -> list[str]:
    clean = profile["clean"]
    trip = profile["round_trip"]
    positive = profile["positive_masking_round_trip"]
    clean_rate = f"{clean['rate']:.1%}" if clean["rate"] is not None else "—"
    return [
        f"### {name} policy", "",
        f"- Clean files changed · {clean['modified']}/{clean['total']} ({clean_rate})",
        f"- Exact local round trips · {trip['exact']}/{trip['total']}",
        f"- Positive fixtures changed and restored exactly · {positive['exact']}/{positive['total']}",
        "", "#### Strict spans", "", *_metric_table(profile["strict"]),
        "", "#### Overlapping spans", "", *_metric_table(profile["overlap"]), "",
    ]


def _passed(row: FixtureResult) -> bool:
    return row.exact_spans and row.round_trip and row.clean != row.changed


def _markdown(suites: dict[str, SuiteResult]) -> str:
    lines = [
        "# Detector accuracy and transformation fidelity", "",
        "These scores describe a small synthetic corpus. They do not estimate real-world accuracy.",
        "Layer 4 prose NER is disabled. Prose controls exercise Layers 1 through 3.",
        "Strict matches require identical category and Unicode offsets. Overlap matches require the",
        "same category and a nonempty intersection, with at most one match per span.",
        "Annotations reflect the intended policy winner. Macro averages omit undefined values (—).",
        "The regression set is the correctness gate. Evaluation differences are reported for review.", "",
    ]
    for name, suite in suites.items():
        lines.extend((f"## {name.title()} corpus, revision {suite.revision}", ""))
        for profile_name, profile in suite.profiles.items():
            lines.extend(_profile_markdown(profile_name, profile))
        differences = [row.name for row in suite.fixtures if not _passed(row)]
        lines.extend(("### Fixture differences", "", *(f"- {name}" for name in differences or ["None"]), ""))
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path(".build/accuracy"))
    args = parser.parse_args(argv)
    suites = run_accuracy()
    passed = all(_passed(row) for row in suites["regression"].fixtures)
    report = {
        "detector": detector_identity().to_dict(),
        "schema_version": SCHEMA_VERSION,
        "prose_ner": "disabled",
        "regression_passed": passed,
        "suites": {name: asdict(suite) for name, suite in suites.items()},
    }
    output_dir: Path = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "accuracy-results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (output_dir / "accuracy-summary.md").write_text(_markdown(suites), encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

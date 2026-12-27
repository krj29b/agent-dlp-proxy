import json
import tempfile
import unittest
from collections.abc import Callable
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import (
    Policy,
    ProseNerConfig,
)
from agent_dlp.dlp.provenance import detector_provenance, detector_set_digest
from agent_dlp.dlp.secrets import scan_secrets
from agent_dlp.dlp.types import PRIO_PII, Span, resolve_spans
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from benchmarks import accuracy, conformance, leak_corpus


class DetectorAccuracyTests(unittest.TestCase):
    def test_corpus_annotations_and_layer_coverage(self) -> None:
        cases = accuracy.evaluation_corpus()
        self.assertEqual(cases, accuracy.evaluation_corpus())
        self.assertEqual(len({case.name for case in cases}), len(cases))
        categories = {
            span.category for case in cases if case.profile == "default" for span in case.expected
        }
        self.assertEqual(categories, accuracy.DEFAULT_CATEGORIES)
        self.assertGreaterEqual(len({case.format for case in cases if not case.expected}), 8)
        for case in cases:
            with self.subTest(fixture=case.name):
                cursor = 0
                for span in case.expected:
                    self.assertLessEqual(cursor, span.start)
                    self.assertLess(span.start, span.end)
                    self.assertLessEqual(span.end, len(case.text))
                    cursor = span.end
        marked = accuracy.fixture("example", "text", "é ⟦SECRET:abcd⟧!")
        self.assertEqual(marked.text, "é abcd!")
        self.assertEqual(marked.expected, (accuracy.Annotation(2, 6, "SECRET"),))
        with self.assertRaisesRegex(ValueError, "malformed-case"):
            accuracy.fixture("malformed-case", "text", "⟦SECRET:⟧")

    def test_exact_and_overlap_matching_count_each_span_once(self) -> None:
        span = accuracy.Annotation
        expected = (span(0, 4, "A"), span(6, 10, "A"), span(12, 16, "B"))
        predicted = (span(1, 9, "A"), span(10, 12, "A"), span(12, 16, "C"))
        self.assertEqual(
            accuracy.score_spans(expected, predicted, overlap=False),
            {"A": accuracy.Counts(0, 2, 2), "B": accuracy.Counts(0, 0, 1), "C": accuracy.Counts(0, 1, 0)},
        )
        self.assertEqual(
            accuracy.score_spans(expected, predicted, overlap=True),
            {"A": accuracy.Counts(1, 1, 1), "B": accuracy.Counts(0, 0, 1), "C": accuracy.Counts(0, 1, 0)},
        )
        self.assertEqual(accuracy.Counts(2, 1, 2).scores(), {"precision": 2 / 3, "recall": 0.5, "f1": 4 / 7})
        self.assertEqual(accuracy.Counts(0, 0, 1).scores(), {"precision": None, "recall": 0.0, "f1": 0.0})

    def test_round_trip_preservation_and_policy_precedence(self) -> None:
        suites = accuracy.run_accuracy()
        evaluation, regression = suites["evaluation"], suites["regression"]
        for row in regression.fixtures:
            with self.subTest(fixture=row.name):
                self.assertTrue(row.exact_spans)
                self.assertTrue(row.round_trip)
                self.assertEqual(row.changed, not row.clean)
        for profile in evaluation.profiles.values():
            self.assertEqual(profile["round_trip"], {"exact": profile["fixtures"], "total": profile["fixtures"]})
            self.assertEqual(profile["clean"]["modified"], 0)
        strict = evaluation.profiles["default"]["strict"]
        self.assertEqual(set(strict["categories"]), accuracy.DEFAULT_CATEGORIES)
        self.assertEqual(strict["micro"]["tp"], sum(cast("int", row["tp"]) for row in strict["categories"].values()))
        recalls = [float(row["recall"] or 0) for row in strict["categories"].values()]
        self.assertAlmostEqual(strict["macro"]["recall"] or 0, sum(recalls) / len(recalls))
        rows = {row.name: row for row in evaluation.fixtures + regression.fixtures}
        self.assertEqual(len(rows), len(evaluation.fixtures) + len(regression.fixtures))
        self.assertEqual(rows["custom-overlap"].predicted_categories, ("POLICY_CONTACT",))
        self.assertEqual(rows["policy-secret-priority"].predicted_categories, ("SECRET",))
        self.assertFalse(rows["policy-toggle"].changed)
        self.assertTrue(rows["tool-arguments"].round_trip)

    def test_offline_reports_do_not_export_annotated_values(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(StringIO()) as stdout:
            self.assertEqual(accuracy.main(["--output-dir", folder]), 0)
            raw_json = (Path(folder) / "accuracy-results.json").read_text(encoding="utf-8")
            markdown = (Path(folder) / "accuracy-summary.md").read_text(encoding="utf-8")
        reports = raw_json + markdown + stdout.getvalue()
        for case in (*accuracy.evaluation_corpus(), *accuracy._regression_cases()):
            with self.subTest(fixture=case.name):
                for span in case.expected:
                    value = case.text[span.start:span.end]
                    self.assertFalse(value in reports)
                    self.assertFalse(json.dumps(value, ensure_ascii=False)[1:-1] in reports)
        report = json.loads(raw_json)
        self.assertTrue(report["regression_passed"])
        self.assertEqual(report["prose_ner"], "disabled")
        self.assertEqual(report["suites"]["evaluation"]["revision"], accuracy.CORPUS_REVISIONS["evaluation"])
        self.assertNotIn("[REDACTED_", reports)
        self.assertIn("Overlapping spans", markdown)


class DetectorIdentityTests(unittest.TestCase):
    def test_identity_golden_and_order(self) -> None:
        from agent_dlp.dlp.identity import aggregate, detector_identity, inventory

        identity = detector_identity()
        self.assertEqual(detector_set_digest(), "aa9f6ddf88825b9a8f4eb3e04c3f5a2e8ce09f478fad60c33e14790a274a38cf")
        with patch("agent_dlp.dlp.normalization.ud.unidata_version", "15.0.0"):
            golden = aggregate(inventory())
        self.assertEqual(golden.detector_digest, "d840c418ee0d025c9a1fb3eed0c61274e83dbcd8c4990fa7b2b8587a5401cb13")
        self.assertEqual(identity.detector_count, 28)
        swapped = aggregate(inventory()[::-1])
        self.assertEqual(identity.rules_digest, swapped.rules_digest)
        self.assertNotEqual(identity.implementation_digest, swapped.implementation_digest)
        self.assertNotEqual(identity.detector_digest, swapped.detector_digest)
        with patch("agent_dlp.dlp.identity.canonical_digest", side_effect=AssertionError):
            data = detector_provenance().to_dict()
        self.assertEqual(data["schema_version"], 2)
        self.assertEqual(data["detector_digest"], identity.detector_digest)
        self.assertLess(len(json.dumps(identity.to_dict())), 1024)

    def test_encoded_layer_identity_and_limits(self) -> None:
        from agent_dlp.detectors import _compare, _export
        from agent_dlp.dlp import encoded, identity

        original = _export()
        groups = identity.inventory()
        with patch.object(encoded, "MAX_DECODED_BYTES_PER_REQUEST", 123):
            changed = identity.aggregate(groups).to_dict()
        diff = _compare(original, {**original, **changed})
        self.assertTrue(diff["encoded_rules_changed"])
        self.assertTrue(diff["rules_changed"])
        self.assertFalse(diff["implementation_changed"])
        self.assertFalse(diff["rules_modified"])
        with patch.object(identity, "ENCODED_REVISION", identity.ENCODED_REVISION + 1):
            changed = identity.aggregate(groups).to_dict()
        diff = _compare(original, {**original, **changed})
        self.assertTrue(diff["encoded_revision_changed"])
        self.assertTrue(diff["implementation_changed"])
        self.assertFalse(diff["rules_changed"])
        with patch.object(encoded, "MAX_MULTILINE_LINES", 100):
            self.assertNotEqual(identity.aggregate(groups).encoded_rules_digest, original["encoded_rules_digest"])

    def test_encoded_execution_and_projection(self) -> None:
        active = Scanner(Policy(scan_encoded_values=True))
        idle = active.detector_provenance().to_dict()
        default = Scanner(Policy()).detector_provenance().to_dict()
        self.assertEqual(default["detector_digest"], idle["detector_digest"])
        self.assertNotIn("encoded", default["enabled_layers"])
        self.assertIn("encoded", idle["enabled_layers"])
        active.evaluate_text("clean", skip_encoded=True)
        self.assertNotIn("encoded", active.detector_provenance().executed_layers)
        result = active.evaluate_text("clean")
        self.assertIn("encoded", result.executed_layers)
        self.assertEqual(active.detector_provenance().executed_layers, result.executed_layers)
        active.reset_metrics()
        self.assertEqual(active.detector_provenance().executed_layers, ())
        self.assertEqual(stack_dlp_stats.project_detector(idle), idle)
        for key in ("encoded_rules_digest", "encoded_revision"):
            with self.assertRaises(ValueError):
                stack_dlp_stats.project_detector({**idle, key: 0})

    def test_rule_and_shared_dependencies(self) -> None:
        from agent_dlp.dlp import identity, pii, secrets

        spec = pii.detector_spec()
        original = {group.id: group for group in identity.inventory()}
        spec["iban_lengths"]["PL"] += 1
        changed = [g.id for g in pii.DETECTORS if identity.group_identity("pii", g, spec) != original[g.id]]
        self.assertEqual(changed, ["iban"])
        spec = secrets.detector_spec()
        spec["non_secret_literals"].append("synthetic")
        changed = [g.id for g in secrets.DETECTORS if identity.group_identity("secrets", g, spec) != original[g.id]]
        self.assertEqual(changed, ["auth_uri", "strong_assign", "moderate_assign", "code_values", "named_fields", "loose_values", "cli_flags", "pgpass", "netrc"])
        group = secrets.DETECTORS[0]
        updated = identity.group_identity("secrets", replace(group, validator_revision=group.validator_revision + 1), spec)
        self.assertEqual(updated.rules_digest, original[group.id].rules_digest)
        self.assertNotEqual(updated.implementation_digest, original[group.id].implementation_digest)

    def test_dependency_inventory_and_patterns(self) -> None:
        from agent_dlp.dlp import identity, pii, secrets

        for layer in (pii, secrets):
            spec = layer.detector_spec()
            registered = {name for group in layer.DETECTORS for name, _ in group.patterns}
            declared = {name for group in layer.DETECTORS for name in group.constants}
            self.assertEqual(registered | declared, set(spec["patterns"]) | (set(spec) - {"patterns"}))
        spec = pii.detector_spec()
        group = pii.DETECTORS[0]
        before = identity.group_identity("pii", group, spec)
        spec["patterns"]["ipv4"][0] += "fixture"
        after = identity.group_identity("pii", group, spec)
        self.assertNotEqual(before.rules_digest, after.rules_digest)
        self.assertEqual(before.implementation_digest, after.implementation_digest)

    def test_registry_validation_and_revision(self) -> None:
        from agent_dlp.dlp import identity, pii

        group = pii.DETECTORS[0]
        assert group.prefilter is not None
        guard = replace(group.prefilter, revision=2)
        updated = replace(group, prefilter=guard)
        spec = pii.detector_spec()
        old = identity.group_identity("pii", group, spec)
        new = identity.group_identity("pii", updated, spec)
        self.assertEqual(old.rules_digest, new.rules_digest)
        self.assertNotEqual(old.implementation_digest, new.implementation_digest)
        for invalid in (
            group, replace(group, id="bad", categories=()), replace(group, id="bad", validator_revision=0),
            replace(group, id="bad", prefilter=guard),
        ):
            with self.assertRaises(ValueError):
                identity._validate_groups((group, invalid))

    def test_old_reports_and_changed_identity(self) -> None:
        from agent_dlp.dlp.identity import detector_identity
        from agent_dlp.stack.telemetry_diff import detector_changed as _detector_changed

        data = detector_provenance(executed=True).to_dict()
        legacy = {key: value for key, value in data.items() if key not in detector_identity().to_dict()}
        self.assertEqual(stack_dlp_stats.project_detector(legacy), legacy)
        self.assertEqual(stack_dlp_stats.project_detector(data), data)
        self.assertIsNone(_detector_changed(legacy, data))
        self.assertFalse(_detector_changed(legacy, legacy))
        self.assertTrue(_detector_changed(data, {**data, "detector_digest": "0" * 64}))
        for invalid in ({"schema_version": 3}, {"rules_digest": "bad"}, {"models": [{"language": "bad"}]}):
            with self.assertRaises(ValueError):
                stack_dlp_stats.project_detector({**data, **invalid})

    def test_optional_model_metadata_is_local_and_cached(self) -> None:
        from agent_dlp.dlp import prose

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.onnx"
            path.write_bytes(b"synthetic model")
            english = SimpleNamespace(model=SimpleNamespace(model_path=path))
            polish = SimpleNamespace(model=SimpleNamespace(config=SimpleNamespace(_commit_hash="private/path")))
            with (
                patch.object(prose, "_load_english_pipeline", return_value=english),
                patch.object(prose, "_load_polish_pipeline", return_value=polish),
            ):
                config = ProseNerConfig(enabled=True, use_onnx=True, polish_model="private/path")
                scanner = Scanner(Policy(prose_ner=config, scan_encoded_values=True))
                evaluation = scanner.evaluate_text("")
                self.assertEqual(evaluation.executed_layers, scanner.detector_provenance().enabled_layers)
            with patch.object(prose, "_artifact_digest", side_effect=AssertionError):
                data = scanner.detector_provenance().to_dict()
            self.assertEqual(stack_dlp_stats.project_detector(data), data)
            self.assertEqual(data["models"][0]["identity_status"], "hashed")
            self.assertEqual(data["models"][1]["identity_status"], "unverified")
            self.assertNotIn("private/path", json.dumps(data))
            self.assertNotIn(path.name, json.dumps(data))
            self.assertNotIn("models", detector_provenance().to_dict())


class LeakCorpusTests(unittest.TestCase):
    def test_nothing_leaks_except_known_gaps(self) -> None:
        report = leak_corpus.run_leak_corpus()
        self.assertEqual(report.leaks, ())
        self.assertEqual(report.outdated_gaps, ())
        self.assertEqual(report.broken_round_trips, ())
        self.assertEqual(report.false_positives, ())
        self.assertTrue(report.passed)
        self.assertGreater(min(report.checks_by_section.values()), 0)

    def test_corpus_is_deterministic_with_unique_names(self) -> None:
        corpus = leak_corpus.load_corpus()
        self.assertEqual(corpus, leak_corpus.load_corpus())
        names = [case.name for case in (*corpus.text_cases, *(case for case, _ in corpus.argument_cases))]
        self.assertEqual(len(set(names)), len(names))
        for case in corpus.text_cases:
            self.assertTrue(any(fragment in case.text for fragment in case.fragments), case.name)
            self.assertNotIn("{v}", case.text, case.name)

    def test_partly_masked_value_counts_as_a_leak(self) -> None:
        fragments = leak_corpus.fragments_of("Tr0ub4dorZeta9")
        for text, expected in (
            ("password=[REDACTED_SECRET_1]", False),
            ("password=[REDACTED_SECRET_1]orZeta9", True),
            ("password=Tr0ub4[REDACTED_SECRET_1]", True),
        ):
            with self.subTest(text=text):
                self.assertEqual(leak_corpus.leaks({"messages": [{"content": text}]}, fragments), expected)

    def test_new_leaks_and_outdated_gaps_fail_without_exposing_values(self) -> None:
        value = "Tr0ub4dorZeta9"
        fragments = leak_corpus.fragments_of(value)
        corpus = replace(
            leak_corpus.load_corpus(),
            text_cases=(
                leak_corpus.LeakCase("singles/open/text", f"remember {value} please", fragments),
                leak_corpus.LeakCase("singles/closed/text", f"host=db password={value} port=1", fragments),
            ),
            argument_cases=(), replay_values=(), clean=(("masked", f"password={value}"),),
            known_gaps=(leak_corpus.KnownGap(("singles/closed/*@message", "singles/absent/*@*"), "fixture"),),
        )
        report = leak_corpus.run_leak_corpus(corpus)
        self.assertFalse(report.passed)
        self.assertEqual(report.leaks, tuple(f"singles/open/text@{route}" for route in leak_corpus.ROUTES))
        self.assertEqual(report.outdated_gaps, ("singles/closed/*@message", "singles/absent/*@*"))
        self.assertIn("clean/masked@message", report.false_positives)
        output = StringIO()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(leak_corpus, "load_corpus", return_value=corpus),
            redirect_stdout(output),
        ):
            path = Path(directory) / "nested" / "report.json"
            self.assertEqual(leak_corpus.main(["--output", str(path)]), 1)
            self.assertEqual(leak_corpus.main(["--list-gaps"]), 0)
            written = path.read_text(encoding="utf-8")
        self.assertIn("singles/open/text@message", written)
        self.assertNotIn(value, written + output.getvalue())


class DetectorConformanceTests(unittest.TestCase):
    def test_registry_order_and_conformance_coverage(self) -> None:
        from agent_dlp.dlp import pii, secrets

        self.assertEqual(
            [rule.id for rule in secrets.DETECTORS],
            ["pem", "structured", "jwt", "auth_uri", "strong_assign", "moderate_assign", "code_values", "named_fields", "loose_values",
             "cookies", "cli_flags", "pgpass", "netrc"],
        )
        self.assertEqual(
            [rule.id for rule in pii.DETECTORS],
            ["ipv4", "ipv6", "email", "iban", "cc", "pesel", "nip", "us_ssn", "us_ein", "us_aba", "us_npi", "pl_id_card", "phone", "polish_org", "path_user"],
        )
        cases = conformance.load_conformance_cases()
        positives = [case.text for case in cases if case.spans]
        negatives = [case.text for case in cases if case.id.startswith("control.clean_")]
        self.assertTrue(negatives)

        def check(name: str, categories: tuple[str, ...], scan: Callable[[str], list[Span]]) -> None:
            with self.subTest(detector=name):
                self.assertEqual({span.kind for text in positives for span in scan(text)}, set(categories))
                self.assertFalse(any(scan(text) for text in negatives))

        for secret in secrets.DETECTORS:
            check(secret.id, secret.categories, secret.scan)
        for rule in pii.DETECTORS:
            check(rule.id, rule.categories, lambda text, scan=rule.scan: scan(text, Policy()))

    def test_prefilters_skip_impossible_groups_on_clean_code(self) -> None:
        from agent_dlp.dlp import pii, secrets
        from agent_dlp.dlp.registry import candidates, pattern_spec

        text = "def add(a, b): return a + b"
        self.assertEqual(
            [rule.id for rule in candidates(pii.DETECTORS, text)],
            ["ipv6", "email", "polish_org", "path_user"],
        )
        self.assertEqual(
            [rule.id for rule in candidates(secrets.DETECTORS, text)],
            ["pem", "structured", "jwt", "auth_uri"],
        )
        with self.assertRaisesRegex(ValueError, "duplicate detector pattern"):
            pattern_spec((pii.DETECTORS[0], pii.DETECTORS[0]))

    def test_card_prefilter_preserves_individually_separated_digits(self) -> None:
        from agent_dlp.dlp.pii import scan_pii

        for separator in (" ", "-"):
            text = separator.join("42" * 8)
            self.assertEqual(scan_pii(text, Policy()), [Span(0, len(text), "CREDIT_CARD", PRIO_PII, 1.0)])

    def test_prefilter_equivalence(self) -> None:
        from agent_dlp.dlp import pii, secrets

        cases = (*conformance.load_conformance_cases(), *accuracy.evaluation_corpus(), *accuracy._regression_cases())
        texts = [case.text for case in cases]
        texts.extend([" ".join("42" * 8), "-".join("42" * 8), "1.1.1.1", "a" * 200_000, "a1 " * 4096])
        unicode_phone = "phone: \u0661\u0662\u0663 \u0664\u0665\u0666 \u0667\u0668\u0669"
        self.assertTrue(pii.scan_pii(unicode_phone, Policy()))
        texts.append(unicode_phone)
        keys = (
            "password", "passwd", "haslo", "has\u0142o", "x-api-key", "apikey", "api_key", "api-key",
            "client_secret", "aws_secret_access_key", "private_key", "secret", "access_token",
            "auth_token", "refresh_token", "api_token", "klucz",
        )
        # Keep the long s intact. Uppercasing it would only test ASCII matching.
        assignment_keys = [key.upper() for key in keys] + ["pa\u017fsword"]
        texts.extend(f'{key} = "Fixture-89AbCd72"' for key in assignment_keys)
        for policy in (Policy(), Policy(mask_private_ips=False, mask_local_usernames=False)):
            for index, text in enumerate(texts):
                with self.subTest(index=index, private=policy.mask_private_ips):
                    expected = [span for secret in secrets.DETECTORS for span in secret.scan(text)]
                    expected.extend(span for rule in pii.DETECTORS for span in rule.scan(text, policy))
                    actual = scan_secrets(text) + pii.scan_pii(text, policy)
                    self.assertEqual(actual, expected)
                    self.assertEqual(
                        resolve_spans(text, actual, policy.allow_terms),
                        resolve_spans(text, expected, policy.allow_terms),
                    )

    def test_corpus_passes_all_surfaces_and_covers_default_categories(self) -> None:
        cases = conformance.load_conformance_cases()
        self.assertGreaterEqual(len(cases), 60)
        covered_default = {
            span.category for case in cases if case.profile == "default" for span in case.spans
        }
        self.assertEqual(covered_default, accuracy.DEFAULT_CATEGORIES)
        report = conformance.run_conformance(cases=cases)
        self.assertEqual(report.cases_failed, 0, report.to_dict()["failures"])
        self.assertEqual(report.cases_passed, len(cases))
        self.assertEqual(report.detector["digest"], detector_set_digest())
        self.assertEqual(report.detector["evaluation_status"], "complete")

    def test_conformance_failure_report_omits_raw_values_and_cli_exit_codes(self) -> None:
        canary = "canary-conformance-secret@fixture.invalid"
        mismatched = conformance.ConformanceCase(
            id="synthetic.mismatch",
            text=f"Mail {canary}",
            profile="default",
            field="text",
            surfaces=conformance.ALL_SURFACES,
            decision="allow",
            categories=(),
            spans=(),
            sanitized_template="Mail untouched",
        )
        report = conformance.run_conformance(cases=(mismatched,))
        self.assertEqual(report.cases_failed, 1)
        self.assertEqual({item.surface for item in report.failures}, set(conformance.ALL_SURFACES))
        serialized = json.dumps(report.to_dict())
        self.assertNotIn(canary, serialized)
        self.assertNotIn("Mail ", serialized)

        with tempfile.TemporaryDirectory() as folder:
            out_path = Path(folder) / "conformance.json"
            stdout = StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(conformance.main(["--output", str(out_path)]), 0)
            self.assertIn("Conformance PASS:", stdout.getvalue())
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["cases_failed"], 0)

            bad_dir = Path(folder) / "bad_corpus"
            bad_dir.mkdir()
            (bad_dir / "fail.jsonl").write_text(
                json.dumps({
                    "id": "bad.expect",
                    "input": f"Mail {canary}",
                    "expect": {"decision": "allow", "categories": [], "spans": []},
                }) + "\n",
                encoding="utf-8",
            )
            fail_out = StringIO()
            with redirect_stdout(fail_out):
                self.assertEqual(conformance.main(["--corpus-dir", str(bad_dir)]), 1)
            self.assertIn("Conformance FAIL:", fail_out.getvalue())
            self.assertNotIn(canary, fail_out.getvalue())

    def test_conformance_loader_rejects_malformed_cases(self) -> None:
        bad_payloads = [
            "[]",
            json.dumps({"id": "", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "profile": "missing", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "field": "", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "include_literals": "yes", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "input_parts": ["x"], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": 123, "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input_parts": [], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input_parts": [{"repeat": ["x", -1]}], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "surfaces": ["unknown"], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "surfaces": ["scanner", "scanner"], "expect": {"decision": "allow", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "expect": "bad"}),
            json.dumps({"id": "a", "input": "x", "expect": {"decision": "deny", "categories": [], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "expect": {"decision": "allow", "categories": ["B", "A"], "spans": []}}),
            json.dumps({"id": "a", "input": "x", "expect": {"decision": "allow", "categories": ["A"], "spans": []}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "redact", "categories": ["A"], "spans": [{"start": 0, "end": 5, "category": "A"}]}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "redact", "categories": ["A"], "spans": ["bad"]}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "redact", "categories": ["A"], "spans": [{"start": "0", "end": 1, "category": "A"}]}}),
            json.dumps({"id": "a", "input": "xy", "expect": {"decision": "allow", "categories": [], "spans": [], "sanitized_template": 5}}),
        ]
        with tempfile.TemporaryDirectory() as folder:
            empty_dir = Path(folder) / "empty"
            empty_dir.mkdir()
            with self.assertRaises(ValueError):
                conformance.load_conformance_cases(empty_dir)

            for index, raw in enumerate(bad_payloads):
                case_dir = Path(folder) / f"bad_{index}"
                case_dir.mkdir()
                (case_dir / "cases.jsonl").write_text(raw + "\n", encoding="utf-8")
                with self.subTest(index=index), self.assertRaises(ValueError):
                    conformance.load_conformance_cases(case_dir)

            dup_dir = Path(folder) / "dup"
            dup_dir.mkdir()
            line = json.dumps({"id": "same", "input": "x", "expect": {"decision": "allow", "categories": [], "spans": []}})
            (dup_dir / "cases.jsonl").write_text(f"{line}\n\n{line}\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate case id"):
                conformance.load_conformance_cases(dup_dir)

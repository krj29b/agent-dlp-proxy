import errno
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from subprocess import run
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent_dlp import cli as agent_dlp
from agent_dlp.dlp import engine as engine_module
from agent_dlp.dlp import local as local_dlp
from agent_dlp.dlp.engine import (
    BudgetExceeded,
    IncompleteEvaluation,
    Scanner,
)
from agent_dlp.dlp.local import (
    MAX_INPUT_BYTES,
    MAX_REPORTED_FINDINGS,
    UnsupportedInputError,
    read_bounded_file,
    read_bounded_stdin,
    sanitize_text_input,
    scan_text_input,
)
from agent_dlp.dlp.policy import (
    Policy,
    ProseNerConfig,
    load_policy,
)
from agent_dlp.dlp.sse import restore_json
from agent_dlp.dlp.types import PRIO_PROSE, Span
from tests.unit.support import ROOT


class LocalScannerTests(unittest.TestCase):
    SECRET = "sk-ant-" + "fixture" * 5
    EMAIL = "fixture-contact" + "@" + "company-canary.pl"
    LITERAL = "[REDACTED_EMAIL_00001]"

    def _invoke(self, *args: str, data: bytes = b"") -> tuple[int, str, str]:
        with (
            patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO(data))),
            redirect_stdout(out := StringIO()), redirect_stderr(err := StringIO()),
        ):
            status = agent_dlp.main(args)
        return status, out.getvalue(), err.getvalue()

    def test_batch_reports_every_input_without_paths_or_values(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            clean, sensitive, invalid = root / "clean", root / self.SECRET, root / "invalid"
            clean.write_bytes(b"ordinary code")
            sensitive.write_text(f"first line\n{self.EMAIL}\n{self.SECRET}", encoding="utf-8")
            invalid.write_bytes(b"\xff")
            paths = [str(p) for p in (clean, root / "missing", sensitive, invalid, clean)]
            status, out, err = self._invoke("scan", "--json", *paths)
            human_status, human, diagnostic = self._invoke("scan", *paths)
            single = json.loads(self._invoke("scan", str(sensitive), "--json")[1])
        self.assertEqual((status, err, human_status), (3, "", 3))
        for value in (root.name, self.EMAIL, self.SECRET):
            self.assertNotIn(value, out + human + diagnostic)
        batch = json.loads(out)
        self.assertEqual((batch["schema_version"], batch["status"], batch["decision"]), (2, "error", "indeterminate"))
        self.assertEqual(batch["summary"], {"inputs_scanned": 3, "inputs_failed": 2, "findings": 2, "truncated": False})
        items = batch["inputs"]
        self.assertEqual([item["input_id"] for item in items], [f"input-{i}" for i in range(1, 6)])
        self.assertEqual([item["summary"]["findings"] for item in items], [0, 0, 2, 0, 0])
        self.assertEqual([items[i]["errors"][0]["code"] for i in (1, 3)], ["unreadable_input", "invalid_utf8"])
        self.assertEqual(items[1]["errors"][0]["input_id"], "input-2")
        self.assertEqual([(f["input_id"], f["line"]) for f in items[2]["findings"]], [("input-3", 2), ("input-3", 3)])
        self.assertEqual(items[2]["detector"], single["detector"])
        self.assertEqual(single["schema_version"], 1)
        self.assertNotIn("input_id", single)
        self.assertIn("input-3: Redact", human)
        self.assertIn("input-4: invalid_utf8", diagnostic)
        self.assertIn("Batch: indeterminate. 3 scanned, 2 failed, 2 finding(s).", human)

    def test_batch_decision_and_per_file_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture"
            path.write_bytes(b"clean")
            args = ("scan", str(path), str(path), "--json")
            status, out, _ = self._invoke(*args)
            self.assertEqual((status, json.loads(out)["decision"]), (0, "allow"))
            path.write_text(f"{self.EMAIL}\n{self.EMAIL}", encoding="utf-8")
            with patch.object(local_dlp, "MAX_REPORTED_FINDINGS", 1):
                status, out, err = self._invoke(*args)
        batch = json.loads(out)
        self.assertEqual((status, err, batch["status"], batch["decision"]), (1, "", "completed", "redact"))
        self.assertEqual(batch["summary"], {"inputs_scanned": 2, "inputs_failed": 0, "findings": 4, "truncated": True})
        self.assertEqual([len(item["findings"]) for item in batch["inputs"]], [1, 1])

    def test_batch_execution_errors_take_precedence_and_continue(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture"
            path.write_bytes(b"fixture")
            missing = str(path.with_name(self.SECRET))
            failures = [IncompleteEvaluation(self.SECRET), RuntimeError(self.SECRET), ()]
            with patch.object(Scanner, "detect_text", side_effect=failures):
                status, out, err = self._invoke("scan", "--json", missing, *([str(path)] * 3), missing)
        self.assertEqual((status, err), (2, ""))
        self.assertNotIn(self.SECRET, out)
        batch = json.loads(out)
        self.assertEqual(batch["decision"], "indeterminate")
        self.assertEqual(batch["summary"]["inputs_failed"], 4)
        self.assertEqual(batch["inputs"][3]["decision"], "allow")
        self.assertEqual([e["code"] for item in batch["inputs"] for e in item["errors"]], [
            "unreadable_input", "incomplete_evaluation", "internal_error", "unreadable_input",
        ])

    def test_batch_streams_and_releases_reports_before_reading_ahead(self) -> None:
        import weakref

        previous: weakref.ReferenceType[local_dlp.ScanReport] | None = None
        emitted = 0

        def emit(report: local_dlp.ScanReport, *, json_output: bool, batch_id: str) -> None:
            nonlocal previous, emitted
            self.assertTrue(json_output)
            self.assertIsNone(previous() if previous else None)
            previous = weakref.ref(report)
            emitted += 1
            self.assertEqual(batch_id, f"input-{emitted}")

        def read(path: Path) -> str:
            self.assertEqual(path.name, str(emitted))
            return "clean"

        with patch.object(agent_dlp, "_emit_scan", emit), patch.object(agent_dlp, "read_bounded_file", read):
            status, _, _ = self._invoke("scan", "--json", *map(str, range(64)))
        self.assertEqual((status, emitted), (0, 64))

    def test_detector_inventory_commands(self) -> None:
        self.assertIn("digit_pair", self._invoke("detectors", "list")[1])
        self.assertIn("rules_digest", self._invoke("detectors", "provenance")[1])
        with patch("agent_dlp.detectors.load_policy") as loader:
            baseline = json.loads(self._invoke("detectors", "provenance", "--json")[1])
            loader.assert_not_called()
            self.assertNotIn("policy_fingerprint", baseline)
            policy = Policy(internal_domains=("private.invalid",))
            loader.return_value = policy
            output = self._invoke("detectors", "provenance", "--json", "--include-policy")[1]
            self.assertEqual(json.loads(output)["policy_fingerprint"], policy.fingerprint())
            self.assertNotIn("private.invalid", output)
        with tempfile.TemporaryDirectory() as folder:
            previous = Path(folder) / "previous.json"
            current = Path(folder) / "current.json"
            previous.write_text(json.dumps(baseline), encoding="utf-8")
            current.write_text(output, encoding="utf-8")
            command = ("detectors", "compare", str(previous), str(current), "--json")
            self.assertFalse(any(json.loads(self._invoke(*command)[1]).values()))
            baseline["groups"][0]["rules_digest"] = "0" * 64
            baseline["groups"].reverse()
            current.write_text(json.dumps(baseline), encoding="utf-8")
            diff = json.loads(self._invoke(*command)[1])
            self.assertEqual(diff["rules_modified"], ["pem"])
            self.assertTrue(diff["order_changed"])
            self.assertTrue(diff["rules_changed"])
            self.assertTrue(diff["implementation_changed"])
            current.write_text("invalid private fixture", encoding="utf-8")
            code, out, err = self._invoke(*command)
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn("private", err)
            self.assertNotIn(folder, err)

    def test_detector_parity_overlap_and_literal_protection(self) -> None:
        scanner = Scanner(Policy(deny_terms=(("PROJECT", "Project Canary"), ("DUPLICATE", self.SECRET))))
        text = f"żółć\r\n{self.SECRET}\n{self.EMAIL} Project Canary\r\n{self.LITERAL}"
        detected = scanner.detect_text(text)
        self.assertEqual(scanner.cache_metrics().entries, 0)
        self.assertEqual(len(scanner.vault), 0)
        self.assertEqual(scanner._detect(text), list(scanner.detect_text(text, include_literals=True)))
        self.assertEqual(scanner._detect(text)[-1].kind, "LITERAL")
        masked, mapping = scanner.sanitize({"text": text})
        proxy_categories = [token.removeprefix("[REDACTED_").rsplit("_", 1)[0] for token in mapping]
        self.assertEqual([span.kind for span in detected], proxy_categories[:-1])
        self.assertNotIn("DUPLICATE", proxy_categories)
        self.assertEqual(restore_json(masked, mapping), {"text": text})
        report = scan_text_input(scanner, text)
        self.assertEqual([finding.line for finding in report.findings], [2, 3, 3])
        self.assertEqual([finding.category for finding in report.findings], proxy_categories[:-1])
        result = sanitize_text_input(scanner, text)
        self.assertEqual(result.report, report)
        self.assertEqual(
            result.output,
            f"żółć\r\n[REDACTED:{proxy_categories[0]}]\n"
            f"[REDACTED:{proxy_categories[1]}] [REDACTED:PROJECT]\r\n{self.LITERAL}",
        )

    def test_allow_and_literal_only_inputs(self) -> None:
        for text in ("", " \r\n\t", "żółć", self.LITERAL):
            with self.subTest(text=text):
                result = sanitize_text_input(Scanner(Policy()), text)
                self.assertEqual(result.output, text)
                self.assertEqual(result.report.decision, "allow")
                self.assertEqual(result.report.findings, ())

    def test_partial_policy_email_overlap_and_contained_literal(self) -> None:
        policy = Policy(deny_terms=(("PROJECT", "Canary fixture-contact"), ("TAG", f"tag {self.LITERAL}!")))
        scanner = Scanner(policy)
        text = f"🔒 Canary {self.EMAIL} / tag {self.LITERAL}!."
        spans = scanner.detect_text(text, include_literals=True)
        self.assertEqual([(span.kind, text[span.start:span.end]) for span in spans], [
            ("PROJECT", "Canary fixture-contact"), ("EMAIL_ADDRESS", "@company-canary.pl"),
            ("TAG", "tag "), ("LITERAL", self.LITERAL), ("TAG", "!"),
        ])
        masked, mapping = scanner.sanitize({"text": text})
        self.assertEqual(restore_json(masked, mapping), {"text": text})

    def test_finding_cap_does_not_limit_redaction(self) -> None:
        count = MAX_REPORTED_FINDINGS + 1
        scanner = Scanner(Policy(deny_terms=(("PROJECT", "Canary term"),)))
        text = "Canary term\n" * count
        result = sanitize_text_input(scanner, text)
        report = result.report
        self.assertEqual(report.summary.findings, count)
        self.assertTrue(report.summary.truncated)
        self.assertEqual(len(report.findings), MAX_REPORTED_FINDINGS)
        self.assertEqual(report.findings[-1].line, MAX_REPORTED_FINDINGS)
        self.assertIn(f"first {MAX_REPORTED_FINDINGS}", local_dlp.format_scan_report(report))
        self.assertEqual(result.output, "[REDACTED:PROJECT]\n" * count)

    def test_cli_metadata_and_canary_leakage(self) -> None:
        data = (f"\ufeffżółć\r\n{self.SECRET}\n{self.EMAIL}").encode()
        status, out, err = self._invoke("scan", "--stdin", "--json", data=data)
        self.assertEqual((status, err), (1, ""))
        report = json.loads(out)
        self.assertEqual(out, json.dumps(report, sort_keys=True) + "\n")
        self.assertEqual((report["schema_version"], report["status"], report["decision"]), (1, "completed", "redact"))
        self.assertEqual(report["summary"], {"inputs_scanned": 1, "inputs_failed": 0, "findings": 2, "truncated": False})
        self.assertEqual([(item["input_id"], item["line"], item["action"]) for item in report["findings"]],
                         [("input-1", 2, "redact"), ("input-1", 3, "redact")])
        human = self._invoke("scan", "--stdin", data=data)
        self.assertIn(f"2: {report['findings'][0]['category']} (redact)", human[1])
        clean = self._invoke("sanitize", "--stdin", data=data)
        self.assertEqual((clean[0], clean[2]), (0, ""))
        self.assertTrue(clean[1].startswith("żółć\r\n[REDACTED:"))
        for canary in (self.SECRET, self.EMAIL):
            self.assertNotIn(canary, out + err + human[1] + human[2] + clean[1] + clean[2])
        self.assertEqual(self._invoke("scan", "--stdin"), (0, "Allow. 0 finding(s).\n", ""))

    def _assert_input_error(self, code: str, *args: str, data: bytes = b"") -> None:
        status, out, err = self._invoke("scan", "--json", *args, data=data)
        self.assertEqual((status, err), (3, ""))
        report = json.loads(out)
        self.assertEqual((report["status"], report["decision"], report["findings"]), ("error", "indeterminate", []))
        self.assertEqual(report["summary"], {"inputs_scanned": 0, "inputs_failed": 1, "findings": 0, "truncated": False})
        self.assertEqual(report["errors"][0]["code"], code)
        status, out, err = self._invoke("sanitize", *args, data=data)
        self.assertEqual((status, out), (3, ""))
        self.assertTrue(err)
        self.assertNotIn(self.SECRET, json.dumps(report) + err)

    def test_rejects_bad_encoding_and_oversize_stdin_and_files(self) -> None:
        self.assertEqual(read_bounded_stdin(BytesIO(b"a" * MAX_INPUT_BYTES)), "a" * MAX_INPUT_BYTES)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / self.SECRET
            for code, data in (
                ("invalid_utf8", b"fixture\xff"),
                ("unsupported_file_type", b"fixture\0"),
                ("input_too_large", b"a" * (MAX_INPUT_BYTES + 1)),
            ):
                with self.subTest(code=code):
                    self._assert_input_error(code, "--stdin", data=data)
                    path.write_bytes(data)
                    self._assert_input_error(code, str(path))

    def test_rejects_special_missing_and_unreadable_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / self.SECRET
            self._assert_input_error("unsupported_file_type", str(root))
            self._assert_input_error("unreadable_input", str(path))
            path.write_bytes(b"fixture")
            with patch.object(os, "open", side_effect=PermissionError(errno.EACCES, self.SECRET)):
                self._assert_input_error("unreadable_input", str(path))
            with patch.object(os, "open", side_effect=OSError(errno.ELOOP, self.SECRET)):
                self._assert_input_error("symlink_rejected", str(path))
            self.assertEqual(self._invoke("scan", str(path)), (0, "Allow. 0 finding(s).\n", ""))
            if sys.platform != "win32":
                fifo = root / "pipe"
                os.mkfifo(fifo)
                self._assert_input_error("unsupported_file_type", str(fifo))

    def test_rejects_link_to_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "source"
            source.write_bytes(b"fixture")
            link = root / "link"
            try:
                link.symlink_to(source)
            except OSError:
                self.skipTest("Creating symlinks requires local OS permissions.")
            self._assert_input_error("symlink_rejected", str(link))
            status, out, _ = self._invoke("scan", "--json", str(link), str(source))
            items = json.loads(out)["inputs"]
            self.assertEqual((status, items[0]["errors"][0]["code"], items[1]["decision"]), (3, "symlink_rejected", "allow"))

    def test_read_failures_use_fixed_diagnostics(self) -> None:
        broken = Mock(spec=BytesIO)
        broken.read.side_effect = OSError(self.SECRET)
        with self.assertRaises(UnsupportedInputError) as exc:
            read_bounded_stdin(broken)
        self.assertEqual(exc.exception.code, "unreadable_input")
        self.assertNotIn(self.SECRET, str(exc.exception))
        with self.assertRaises(UnsupportedInputError):
            read_bounded_file(Path("\0"))

    def test_policy_file_and_config_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy = root / "policy.toml"
            override = root / "override.toml"
            config = root / "runtime.toml"
            policy.write_text("mask_private_ips = false\n[deny_terms]\nPROJECT = ['Project Canary']", encoding="utf-8")
            override.write_text("mask_local_usernames = false", encoding="utf-8")
            config.write_text(
                f'mode = "unused"\n[paths]\ndlp_policy_file = {json.dumps(str(policy))}\nroutes_files = ["absent.toml"]',
                encoding="utf-8",
            )
            private_ip = "10." + "22.33.44"
            data = f"{private_ip}\nProject Canary".encode()
            options = ("--config-file", str(config))
            command = ("sanitize", "--stdin")
            self.assertEqual(self._invoke(*options, *command, data=data), (0, f"{private_ip}\n[REDACTED:PROJECT]", ""))
            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(override)}):
                status, out, err = self._invoke(*options, *command, data=data)
                self.assertEqual((status, err), (0, ""))
                self.assertNotIn(private_ip, out)
                self.assertIn("Project Canary", out)
                self.assertIn("[REDACTED:PROJECT]", self._invoke(*options, "--dlp-policy-file", str(policy), *command, data=data)[1])

    def test_prose_policy_allow_terms_and_local_loading(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch("agent_dlp.dlp.prose.ProseNerScanner") as prose:
            path = Path(folder) / "policy.toml"
            path.write_text('allow_terms = ["Allowed Name"]\n[prose_ner]\nenabled = true', encoding="utf-8")
            prose.return_value.scan.return_value = [Span(0, 12, "PERSON", PRIO_PROSE)]
            self.assertEqual(
                self._invoke("--dlp-policy-file", str(path), "sanitize", "--stdin", data=b"Allowed Name"),
                (0, "Allowed Name", ""),
            )
            prose.assert_called_once_with(ProseNerConfig(enabled=True), local_files_only=True)
            prose.side_effect = RuntimeError(self.SECRET)
            status, out, err = self._invoke("--dlp-policy-file", str(path), "sanitize", "--stdin", data=self.SECRET.encode())
            self.assertEqual((status, out), (2, ""))
            self.assertNotIn(self.SECRET, err)

    def test_usage_and_invalid_policy_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bad = root / self.SECRET
            bad.write_text(f'allow_terms = ["{self.SECRET}"', encoding="utf-8")
            for flag in ("--dlp-policy-file", "--config-file"):
                for command in (("sanitize", "--stdin"), ("scan", "--stdin", "--json")):
                    status, out, err = self._invoke(flag, str(bad), *command, data=self.SECRET.encode())
                    self.assertEqual((status, out), (2, ""))
                    self.assertIn("policy", err)
                    self.assertNotIn(self.SECRET, err)
        for argv in (
            ["scan"], ["scan", "--stdin", self.SECRET], ["scan", "--stdin", self.SECRET, self.SECRET],
            ["sanitize", self.SECRET, self.SECRET], ["sanitize", "--stdin", "--" + self.SECRET],
        ):
            with redirect_stderr(err := StringIO()), redirect_stdout(out := StringIO()), self.assertRaises(SystemExit) as exc:
                agent_dlp.main(argv)
            self.assertEqual((exc.exception.code, out.getvalue()), (2, ""))
            self.assertNotIn(self.SECRET, err.getvalue())

    def test_internal_failure_is_sanitized(self) -> None:
        with patch.object(Scanner, "detect_text", side_effect=RuntimeError(self.SECRET)):
            status, out, err = self._invoke("scan", "--stdin", "--json")
            self.assertEqual((status, err), (2, ""))
            self.assertEqual(json.loads(out)["errors"][0]["code"], "internal_error")
            status, sanitized, diagnostic = self._invoke("sanitize", "--stdin")
            self.assertEqual((status, sanitized), (2, ""))
            self.assertNotIn(self.SECRET, out + diagnostic)

    def test_binary_stdout_handles_short_writes_and_output_errors(self) -> None:
        with patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO("żółć".encode()))):
            output = BytesIO()
            stream = Mock(spec=BytesIO)
            stream.write.side_effect = lambda value: output.write(value[:2])
            with patch.object(sys, "stdout", SimpleNamespace(buffer=SimpleNamespace(raw=stream))):
                self.assertEqual(agent_dlp.main(["sanitize", "--stdin"]), 0)
            self.assertEqual(output.getvalue(), "żółć".encode())
        stream.write.side_effect = BrokenPipeError(self.SECRET)
        with (
            patch.object(sys, "stdin", SimpleNamespace(buffer=BytesIO())),
            patch.object(sys, "stdout", SimpleNamespace(buffer=SimpleNamespace(raw=stream))),
            redirect_stderr(err := StringIO()),
        ):
            self.assertEqual(agent_dlp.main(["scan", "--stdin", "--json"]), 2)
        self.assertNotIn(self.SECRET, err.getvalue())

    def test_inspect_matches_scanner_sanitize_compatible_and_strict(self) -> None:
        payload = {
            "model": f"gpt-4o-{self.EMAIL}",
            "password": "short-password-value",
            "messages": [{"role": "user", "content": f"Contact {self.EMAIL} and {self.SECRET} Project Canary"}],
        }
        raw = json.dumps(payload).encode("utf-8")
        with tempfile.TemporaryDirectory() as folder:
            policy_path = Path(folder) / "policy.toml"
            policy_path.write_text('[deny_terms]\nPROJECT = ["Project Canary"]\n', encoding="utf-8")
            scanner = Scanner(load_policy(policy_path))
            expected, expected_map = scanner.sanitize(payload, commit=False, scope=None)
            status, out, err = self._invoke("--dlp-policy-file", str(policy_path), "inspect", "--stdin", "--json", data=raw)
            strict_status, strict_out, strict_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "inspect", "--stdin", "--strict", "--json", data=raw,
            )
            text_status, text_out, text_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "inspect", "--stdin", "--strict", data=raw,
            )
        self.assertEqual((status, err), (0, ""))
        report = json.loads(out)
        self.assertEqual((report["schema_version"], report["status"], report["strict"]), (1, "completed", False))
        self.assertEqual((report["transformed"], report["blocked"]), (True, False))
        self.assertEqual(report["matches"], len(expected_map))
        self.assertIn("PROJECT", report["categories"])
        self.assertIn("SECRET", report["categories"])
        self.assertEqual(report["transformed_request"]["model"], expected["model"])
        self.assertNotIn("short-password-value", out)
        self.assertNotIn(self.SECRET, out)
        self.assertEqual((strict_status, strict_err), (1, ""))
        strict_report = json.loads(strict_out)
        self.assertEqual((strict_report["status"], strict_report["blocked"]), ("error", True))
        self.assertIsNone(strict_report["transformed_request"])
        self.assertEqual(strict_report["errors"][0]["code"], "sensitive_field")
        self.assertNotIn(self.EMAIL, strict_out)
        self.assertNotIn(self.SECRET, strict_out)
        self.assertNotIn("Project Canary", strict_out)
        self.assertEqual((text_status, text_out), (1, ""))
        self.assertIn("sensitive_field:", text_err)

    def test_inspect_omits_reverse_mappings_and_policy_literals_and_handles_warnings(self) -> None:
        raw_policy_term = "UltraSecretProjectCodename"
        payload = {"messages": [{"role": "user", "content": f"See {self.LITERAL} and {raw_policy_term}"}]}
        scanner = Scanner(Policy(deny_terms=(("PROJECT", raw_policy_term),), scan_encoded_values=True))
        with patch.object(engine_module, "EncodedScanBudget") as budget_cls:
            budget_cls.return_value.skipped = 2
            report = local_dlp.inspect_json_input(scanner, json.dumps(payload))
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.categories, {"PROJECT": 1})
        self.assertEqual(len(report.warnings), 2)
        self.assertEqual(scanner.vault_metrics().entries, 0)
        rendered = local_dlp.format_inspect_report(report)
        self.assertIn("Warning:", rendered)
        self.assertIn("Inspect (compatible): transformed, 1 match(es).", rendered)
        self.assertNotIn(raw_policy_term, json.dumps(report.to_dict()) + rendered)
        # Clean unchanged text report
        clean = local_dlp.inspect_json_input(Scanner(Policy()), '{"messages": [{"role": "user", "content": "hi"}]}')
        self.assertFalse(clean.transformed)
        self.assertIn("unchanged, 0 match(es).", local_dlp.format_inspect_report(clean))

    def test_inspect_file_keeps_paths_and_detected_values_out_of_both_channels(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "private-request-canary.json"
            payload = json.dumps({"input": self.SECRET})
            for content, expected in ((payload, 0), (payload[:-1], 3)):
                source.write_text(content, encoding="utf-8")
                for flags in ((), ("--json",)):
                    with self.subTest(status=expected, flags=flags):
                        status, out, err = self._invoke("inspect", str(source), *flags)
                        self.assertEqual(status, expected)
                        self.assertNotIn(source.name, out + err)
                        self.assertNotIn(self.SECRET, out + err)
                        if expected == 0:
                            self.assertIn("[REDACTED_SECRET_", out)
                        elif flags:
                            self.assertEqual(json.loads(out)["errors"][0]["code"], "invalid_json")
                        else:
                            self.assertTrue(err)
                            self.assertEqual(out, "")

    def test_scan_sanitize_and_inspect_block_terms_and_media_images(self) -> None:
        block_term = "UltraBlockedCodename"
        image_uri = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy_path = root / "block-policy.toml"
            policy_path.write_text(
                f'media_images = "block"\n[block_terms]\nRESTRICTED = ["{block_term}"]\n',
                encoding="utf-8",
            )
            term_file = root / "private-term-canary.txt"
            clean_file = root / "clean.txt"
            term_file.write_text(f"line 1\nMention {block_term}\n", encoding="utf-8")
            clean_file.write_text("clean text\n", encoding="utf-8")

            scan_status, scan_out, scan_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "scan", "--json", str(term_file),
            )
            self.assertEqual((scan_status, scan_err), (1, ""))
            scan_report = json.loads(scan_out)
            self.assertEqual(scan_report["decision"], "deny")
            self.assertEqual(scan_report["findings"][0]["action"], "block")
            self.assertEqual(scan_report["findings"][0]["category"], "RESTRICTED")
            self.assertNotIn(block_term, scan_out)

            batch_status, batch_out, batch_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "scan", "--json", str(clean_file), str(term_file),
            )
            self.assertEqual((batch_status, batch_err), (1, ""))
            self.assertEqual(json.loads(batch_out)["decision"], "deny")

            san_status, san_out, san_err = self._invoke(
                "--dlp-policy-file", str(policy_path), "sanitize", str(term_file),
            )
            self.assertEqual((san_status, san_out), (1, ""))
            self.assertIn("blocked", san_err.lower())
            self.assertNotIn(block_term, san_err)

            term_json = root / "private-block-req.json"
            term_json.write_text(json.dumps({"input": f"Discuss {block_term}"}), encoding="utf-8")
            img_json = root / "private-img-req.json"
            img_json.write_text(json.dumps({
                "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": image_uri}}]}],
            }), encoding="utf-8")
            for src, expected_code, marker in (
                (term_json, "policy_blocked", block_term),
                (img_json, "media_blocked", image_uri),
            ):
                for flags in ((), ("--json",)):
                    with self.subTest(code=expected_code, flags=flags):
                        st, out, err = self._invoke(
                            "--dlp-policy-file", str(policy_path), "inspect", str(src), *flags,
                        )
                        self.assertEqual(st, 1)
                        self.assertNotIn(src.name, out + err)
                        self.assertNotIn(marker, out + err)
                        if flags:
                            rep = json.loads(out)
                            self.assertEqual((rep["status"], rep["blocked"], rep["transformed_request"]), ("error", True, None))
                            self.assertEqual(rep["errors"][0]["code"], expected_code)
                        else:
                            self.assertEqual(out, "")
                            self.assertIn(expected_code, err)

    def test_inspect_rejects_oversize_symlink_invalid_json_and_budget_errors(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.assertEqual(self._invoke("inspect", "--stdin", "--json", data=b"{not-json")[0], 3)
            bad_json = json.loads(self._invoke("inspect", "--stdin", "--json", data=f'["{self.SECRET}"]'.encode())[1])
            self.assertEqual((bad_json["status"], bad_json["errors"][0]["code"]), ("error", "invalid_json"))
            self.assertNotIn(self.SECRET, json.dumps(bad_json))
            oversize = json.loads(self._invoke("inspect", "--stdin", "--json", data=b"a" * (MAX_INPUT_BYTES + 1))[1])
            self.assertEqual(oversize["errors"][0]["code"], "input_too_large")
            self.assertEqual(self._invoke("inspect", str(root), "--json")[0], 3)
            bad_utf8 = json.loads(self._invoke("inspect", "--stdin", "--json", data=b"\xff\xfe")[1])
            self.assertEqual(bad_utf8["errors"][0]["code"], "invalid_utf8")
            with patch.object(local_dlp, "MAX_BODY", 10):
                too_big = local_dlp.inspect_json_input(Scanner(Policy()), '{"text":"hello world"}')
                self.assertEqual((too_big.status, too_big.errors[0].code), ("error", "request_too_large"))
        scanner = Scanner(Policy())
        cases = (
            (BudgetExceeded(self.SECRET), "mapping_budget"),
            (ValueError("Too many DLP mappings"), "mapping_budget"),
            (IncompleteEvaluation(self.SECRET, status="incomplete"), "incomplete_evaluation"),
            (IncompleteEvaluation(self.SECRET, status="failed"), "internal_error"),
            (RuntimeError(self.SECRET), "internal_error"),
        )
        for exc, expected_code in cases:
            with patch.object(Scanner, "sanitize", side_effect=exc):
                report = local_dlp.inspect_json_input(scanner, '{"a": 1}')
            self.assertEqual((report.status, report.errors[0].code), ("error", expected_code))
            self.assertNotIn(self.SECRET, json.dumps(report.to_dict()))
        with patch.object(Scanner, "sanitize", side_effect=RuntimeError(self.SECRET)):
            status, out, err = self._invoke("inspect", "--stdin", "--json", data=b'{"a":1}')
        self.assertEqual((status, err), (2, ""))
        self.assertEqual(json.loads(out)["errors"][0]["code"], "internal_error")
        self.assertNotIn(self.SECRET, out)

    def test_standalone_subprocess_has_no_proxy_dependencies(self) -> None:
        script = (
            "import sys; from agent_dlp import cli; "
            "assert cli.main(['--ca-dir', 'unused', 'sanitize', '--', sys.argv[1]]) == 0; "
            "assert cli.main(['--ca-dir', 'unused', 'inspect', '--json', '--', sys.argv[2]]) == 0; "
            "assert not {'agent_dlp.stack', 'agent_dlp.stack.manager', 'agent_dlp.diagnostics', 'psutil', 'mitmproxy'} & sys.modules.keys()"
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "-fixture"
            path.write_bytes("\ufeffżółć\r\n".encode())
            json_path = Path(folder) / "req.json"
            json_path.write_text('{"text":"clean"}', encoding="utf-8")
            env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
            env.pop("DLP_CONFIG_FILE", None)
            result = run(  # noqa: S603
                [sys.executable, "-S", "-c", script, path.name, json_path.name],
                input=b"", capture_output=True, check=False, cwd=folder, env=env, timeout=15,
            )
            self.assertEqual((result.returncode, result.stderr), (0, b""))
            prefix = "żółć\r\n".encode()
            self.assertTrue(result.stdout.startswith(prefix))
            report = json.loads(result.stdout[len(prefix):].decode("utf-8"))
            self.assertEqual((report["status"], report["transformed"], report["matches"]), ("completed", False, 0))

    def test_inspect_preserves_caller_owned_vaults_on_all_exit_paths(self) -> None:
        from agent_dlp.dlp.engine import DEFAULT_SCOPE

        policy = Policy(block_terms=(("RESTRICTED", "InspectBlockedTerm"),), media_images="block")
        scanner = Scanner(policy, max_original_bytes=256)
        seeded = {
            "scope_a": "sk-proj-" + ("A" * 24),
            "scope_b": "sk-proj-" + ("B" * 24),
            DEFAULT_SCOPE: "sk-proj-" + ("C" * 24),
        }
        expected_tokens: dict[str, str] = {}
        for scope, secret in seeded.items():
            masked, mapping = scanner.sanitize({"input": secret}, scope=scope)
            self.assertEqual(len(mapping), 1)
            expected_tokens[scope] = masked["input"]

        entries_before = scanner.vault_metrics().entries
        fresh_secret = "sk-proj-" + ("D" * 24)
        inputs = [
            '{"text":"harmless"}',
            json.dumps({"text": fresh_secret}),
            "{invalid-json",
            '["array-root"]',
            '{"text":"InspectBlockedTerm"}',
            '{"messages":[{"content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AA=="}}]}]}',
            json.dumps({"password": "x" * 300}),
        ]
        for index, raw in enumerate(inputs):
            with self.subTest(case=index):
                try:
                    report = local_dlp.inspect_json_input(scanner, raw)
                    serialized = json.dumps(report.to_dict())
                except local_dlp.UnsupportedInputError as exc:
                    self.assertEqual(exc.code, "invalid_json")
                    serialized = ""
                self.assertEqual(set(scanner.active_scopes()), {"scope_a", "scope_b"})
                self.assertEqual(scanner.vault_metrics().entries, entries_before)
                # Ensure no reverse mapping or stored original leaks in the report.
                for scope, secret in seeded.items():
                    snap, _, _ = scanner.restoration_snapshot(scope=scope)
                    tok = expected_tokens[scope]
                    self.assertTrue(tok in snap and snap[tok] == secret, f"vault lost for {scope}")
                    self.assertFalse(secret in serialized, f"report leaked secret for {scope}")
                    for other_scope, other_tok in expected_tokens.items():
                        if other_scope != scope:
                            self.assertFalse(other_tok in snap, f"cross-scope leak {other_scope} -> {scope}")
                self.assertFalse(fresh_secret in serialized)
                for scope in seeded:
                    snap, _, _ = scanner.restoration_snapshot(scope=scope)
                    self.assertFalse(fresh_secret in snap.values())

        # Fresh-scanner CLI control still works cleanly.
        status, out, err = self._invoke("inspect", "--stdin", "--json", data=b'{"text":"clean"}')
        self.assertEqual((status, err), (0, ""))
        self.assertEqual(json.loads(out)["status"], "completed")

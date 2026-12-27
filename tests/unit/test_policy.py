import argparse
import asyncio
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import Any, cast
from unittest.mock import Mock, patch

from mitmproxy.http import HTTPFlow

from agent_dlp import cli as agent_dlp
from agent_dlp.config import (
    DEFAULT_CONFIG,
    SNAPSHOT_ENV,
    Mode,
)
from agent_dlp.dlp import engine as engine_module
from agent_dlp.dlp import local as local_dlp
from agent_dlp.dlp import policy as policy_module
from agent_dlp.dlp.engine import (
    IncompleteEvaluation,
    Scanner,
)
from agent_dlp.dlp.local import (
    sanitize_text_input,
    scan_text_input,
)
from agent_dlp.dlp.policy import (
    MAX_POLICY_BYTES,
    POLICY_FINGERPRINT_ENV,
    Policy,
    PolicyError,
    ProseNerConfig,
    load_policy,
)
from agent_dlp.dlp.policy import (
    MAX_VALIDATION_ERRORS as MAX_POLICY_ERRORS,
)
from agent_dlp.dlp.provenance import (
    DETECTOR_SET_VERSION,
    detector_provenance,
    detector_set_digest,
)
from agent_dlp.dlp.types import Span
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.telemetry import (
    DLPStats,
)
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from agent_dlp.stack import health as stack_health
from agent_dlp.stack import manager as stack
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack.state import Phase, StackState, write_state
from tests.unit.support import ROOT, FakeFlow, FakeRequest


class PolicyLoadingTests(unittest.TestCase):
    def test_optional_default_and_explicit_path_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            root = Path(folder)
            with patch.object(policy_module, "ROOT", root):
                self.assertEqual(load_policy(), Policy())
                default = root / "dlp-policy.toml"
                default.write_text("mask_private_ips = false", encoding="utf-8")
                self.assertFalse(load_policy().mask_private_ips)
                with patch.dict(os.environ, {"DLP_POLICY_FILE": "missing.toml"}):
                    with self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"):
                        load_policy()
                    self.assertFalse(load_policy(default).mask_private_ips)
                with self.assertRaisesRegex(PolicyError, "Explicit policy path.*missing"):
                    load_policy(root / "missing.toml")

    def test_unreadable_explicit_policy(self) -> None:
        with (
            patch.object(Path, "open", side_effect=PermissionError("private-path")),
            self.assertRaisesRegex(PolicyError, "^Explicit policy path: cannot read policy file$"),
        ):
            load_policy(Path("private-path"))

    def test_example_policy_file_matches_current_schema(self) -> None:
        example_path = ROOT / "dlp-policy.example.toml"
        loaded = load_policy(example_path)
        self.assertTrue(loaded.mask_private_ips)
        self.assertTrue(loaded.mask_local_usernames)
        self.assertFalse(loaded.prose_ner.enabled)

    def test_invalid_policy_reports_only_safe_configuration_details(self) -> None:
        cases = (
            (b'deny_terms = ["private-value"', "invalid UTF-8 TOML"),
            (b"\xff", "invalid UTF-8 TOML"),
            (b" " * (MAX_POLICY_BYTES + 1), "exceeds"),
            (b'mask_private_ips = "false"', "mask_private_ips must be a boolean"),
            (b"allow_terms = [42]", "allow_terms must be a string"),
            (b'allow_terms = ["  "]', "allow_terms entries must be non-empty"),
            (b'internal_domains = ["*.private-value"]', "literal DNS suffixes"),
            (b"deny_terms = 42", "deny_terms must be a table"),
            (b"[deny_terms]\nprivate-value = 42", "deny_terms category must be an array"),
            (b"prose_ner = 42", "prose_ner must be a table"),
            (b"[prose_ner]\nthreshold = true", "threshold must be a number"),
            (b"[prose_ner]\nthreshold = nan", "threshold must be a number"),
            (b"[prose_ner]\nthreshold = 1.1", "threshold must be a number"),
            (b"private-value = true", "Unknown policy key"),
            (b"[prose_ner]\nprivate-value = true", "prose_ner contains an unknown key"),
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.toml"
            for content, message in cases:
                with self.subTest(message=message):
                    path.write_bytes(content)
                    with self.assertRaisesRegex(PolicyError, message) as error:
                        load_policy(path)
                    self.assertNotIn("private-value", str(error.exception))

    def test_valid_prose_overrides_and_invalid_boolean(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {
            "DLP_PROSE_NER": " ON ", "DLP_ONNX": "no",
            "DLP_PROSE_EN_MODEL": " custom-model ", "DLP_PROSE_PL_MODEL": " ",
        }, clear=True):
            path = Path(folder) / "policy.toml"
            path.write_text(
                '[prose_ner]\nenabled = false\nthreshold = 1\npolish_model = "original"\n',
                encoding="utf-8",
            )
            self.assertEqual(load_policy(path).prose_ner, ProseNerConfig(True, 1.0, False, "custom-model"))
            with patch.dict(os.environ, {"DLP_ONNX": "invalid"}), self.assertRaisesRegex(PolicyError, "DLP_ONNX must be a boolean"):
                load_policy(path)
            path.write_text("[prose_ner]\nenabled = 1", encoding="utf-8")
            with self.assertRaisesRegex(PolicyError, "prose_ner.enabled must be a boolean"):
                load_policy(path)

    def test_invalid_policy_prevents_stack_and_addon_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(root / "missing.toml")}):
                with patch.object(stack, "launch_services") as launch:
                    with self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"):
                        stack.start()
                    launch.assert_not_called()
                with (
                    patch.object(stack, "status", return_value={"state": Phase.READY}),
                    self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"),
                ):
                    stack.ensure()
                addon = DLP(root / "dlp-stats.json")
                with patch("builtins.print") as output:
                    with self.assertRaisesRegex(PolicyError, "DLP_POLICY_FILE.*missing"):
                        addon.running()
                    output.assert_not_called()
                self.assertIsNone(addon.scanner)

    def test_policy_fingerprint_equivalence_and_change_sensitivity(self) -> None:
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            root = Path(folder)
            p1 = root / "p1.toml"
            p2 = root / "p2.toml"
            p1.write_text(
                '# comment\n'
                'allow_terms = ["React", "Postgres"]\n'
                'internal_domains = [".corp.internal", "dev.internal", "corp.internal"]\n'
                '[deny_terms]\n'
                'PROJECT = ["Apollo", "Zeus", "Apollo"]\n'
                'ORG = ["SecretBank"]\n'
                '[prose_ner]\n'
                'threshold = 1\n',
                encoding="utf-8",
            )
            p2.write_text(
                'internal_domains = ["dev.internal", "corp.internal"]\n'
                'allow_terms = ["postgres", "react"]\n'
                '[prose_ner]\n'
                'threshold = 1.0\n'
                '[deny_terms]\n'
                'ORG = ["SecretBank"]\n'
                'PROJECT = ["Zeus", "Apollo"]\n',
                encoding="utf-8",
            )
            fp1 = load_policy(p1).fingerprint()
            self.assertEqual(fp1, load_policy(p2).fingerprint())
            self.assertNotIn("Apollo", fp1)
            self.assertNotIn("SecretBank", fp1)

            p2.write_text(p2.read_text(encoding="utf-8").replace("Zeus", "Hera"), encoding="utf-8")
            self.assertNotEqual(fp1, load_policy(p2).fingerprint())

            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(p1)}, clear=True):
                env_fp = load_policy().fingerprint()
                self.assertEqual(env_fp, fp1)
            with patch.dict(os.environ, {"DLP_POLICY_FILE": str(p2)}, clear=True):
                self.assertNotEqual(load_policy().fingerprint(), env_fp)

            for key, value in (
                ("DLP_PROSE_NER", "1"),
                ("DLP_ONNX", "0"),
                ("DLP_PROSE_EN_MODEL", "custom-en"),
                ("DLP_PROSE_PL_MODEL", "custom-pl"),
            ):
                with patch.dict(os.environ, {"DLP_POLICY_FILE": str(p1), key: value}, clear=True):
                    self.assertNotEqual(load_policy().fingerprint(), fp1)

    def test_policy_change_legacy_record_and_invalid_policy_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy_path = root / "policy.toml"
            policy_path.write_text('[deny_terms]\nPROJECT = ["Apollo"]\n', encoding="utf-8")
            state_path = root / "processes.json"
            config = replace(DEFAULT_CONFIG, state_dir=root, mode=Mode.DLP_ONLY)
            record = {"pid": 42, "created": 100.0, "name": "mitmdump", "port": config.proxy_port}
            config.ca_bundle.touch()

            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack_health, "has_listener", return_value=True),
                patch.object(stack_health, "ready", return_value=True),
                patch.dict(os.environ, {"DLP_POLICY_FILE": str(policy_path)}),
            ):
                initial_fp = load_policy().fingerprint()
                write_state(state_path, StackState(
                    processes=[record], config=config.fingerprint(), policy=initial_fp, mode=config.mode, phase=Phase.READY,
                ))
                self.assertEqual(stack.status(config)["state"], Phase.READY)

                # Equivalent rewrite stays READY.
                policy_path.write_text('  [deny_terms]\nPROJECT = ["Apollo", "Apollo"]\n', encoding="utf-8")
                self.assertEqual(stack.status(config)["state"], Phase.READY)

                # Adding a deny term triggers CONFIG_MISMATCH and blocks launch + legacy wrapper.
                policy_path.write_text('[deny_terms]\nPROJECT = ["Apollo", "Athena"]\n', encoding="utf-8")
                report = stack.status(config)
                self.assertEqual((report["state"], report["reason"]), (Phase.DEGRADED, "CONFIG_MISMATCH"))
                with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH"):
                    stack.ensure(config)
                with (
                    redirect_stderr(StringIO()),
                    patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
                    patch.object(agent_dlp.subprocess, "Popen") as launch,
                ):
                    self.assertEqual(agent_dlp.main(["--mode", "dlp-only", "--state-dir", str(root), "run", "codex"]), 1)
                    launch.assert_not_called()
                for action in ("ensure", "agent-env"):
                    with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH|unready"):
                        stack._legacy_action(argparse.Namespace(action=action, agent_env="text"), config)

                # Legacy state record lacking policy identity requires restart.
                write_state(state_path, StackState(
                    processes=[record], config=config.fingerprint(), policy=None, mode=config.mode, phase=Phase.READY,
                ))
                legacy_report = stack.status(config)
                self.assertEqual((legacy_report["state"], legacy_report["reason"]), (Phase.DEGRADED, "CONFIG_MISMATCH"))
                with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH"):
                    stack.ensure(config)

                # Invalid policy reports POLICY_INVALID in status without crashing and fails ensure().
                policy_path.write_text("unknown_setting = true\n", encoding="utf-8")
                invalid_report = stack.status(config)
                self.assertEqual((invalid_report["state"], invalid_report["reason"]), (Phase.DEGRADED, "POLICY_INVALID"))
                with self.assertRaises(PolicyError):
                    stack.ensure(config)

                # Compression-only mode has no policy dependency.
                comp_cfg = replace(config, mode=Mode.COMPRESSION_ONLY)
                comp_records = [
                    {"pid": 1, "created": 100.0, "name": "anthropic", "port": comp_cfg.anthropic_port},
                    {"pid": 2, "created": 100.0, "name": "openai", "port": comp_cfg.openai_port},
                    {"pid": 3, "created": 100.0, "name": "google", "port": comp_cfg.google_port},
                    {"pid": 42, "created": 100.0, "name": "mitmdump", "port": comp_cfg.proxy_port},
                ]
                write_state(state_path, StackState(
                    processes=comp_records, config=comp_cfg.fingerprint(), policy=None, mode=Mode.COMPRESSION_ONLY, phase=Phase.READY,
                ))
                with patch.object(stack_health, "owned_processes", return_value={1: Mock(), 2: Mock(), 3: Mock(), 42: Mock()}):
                    self.assertEqual(stack.status(comp_cfg)["state"], Phase.READY)

                # TOCTOU startup guard in DLP.running(): mismatch between expected and loaded policy fails closed.
                policy_path.write_text('[deny_terms]\nPROJECT = ["Apollo"]\n', encoding="utf-8")
                addon = DLP(root / "dlp-stats.json")
                with patch.dict(os.environ, {SNAPSHOT_ENV: config.snapshot(), POLICY_FINGERPRINT_ENV: "0" * 64}):
                    with patch("builtins.print") as output, self.assertRaisesRegex(PolicyError, "changed during stack startup"):
                        addon.running()
                    output.assert_not_called()
                    self.assertIsNone(addon.scanner)

    def test_block_terms_and_media_images_validation_and_fingerprint(self) -> None:
        default = Policy()
        self.assertEqual((default.block_terms, default.media_images), ((), "allow"))
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {}, clear=True):
            root = Path(folder)
            p1 = root / "p1.toml"
            p2 = root / "p2.toml"
            p1.write_text('media_images = "block"\n[block_terms]\nPROJECT = ["Falcon", "Eagle", "Falcon"]\n', encoding="utf-8")
            p2.write_text('media_images = "BLOCK"\n[block_terms]\nPROJECT = ["Eagle", "Falcon"]\n', encoding="utf-8")
            pol1, pol2 = load_policy(p1), load_policy(p2)
            self.assertEqual(pol1.fingerprint(), pol2.fingerprint())
            self.assertNotEqual(pol1.fingerprint(), default.fingerprint())
            self.assertEqual(pol1.media_images, "block")
            with patch.dict(os.environ, {"DLP_MEDIA_IMAGES": "allow"}, clear=True):
                overridden = load_policy(p1)
                self.assertEqual(overridden.media_images, "allow")
                self.assertNotEqual(overridden.fingerprint(), pol1.fingerprint())
            for bad_content, expected in (
                (b'media_images = "warn"\n', "media_images must be 'allow' or 'block'"),
                (b"media_images = true\n", "media_images must be 'allow' or 'block'"),
                (b"block_terms = 42\n", "block_terms must be a table"),
                (b"[block_terms]\nsecret-cat = 123\n", "block_terms category must be an array"),
            ):
                p2.write_bytes(bad_content)
                with self.assertRaisesRegex(PolicyError, expected) as err:
                    load_policy(p2)
                self.assertNotIn("warn", str(err.exception))
                self.assertNotIn("secret-cat", str(err.exception))
            with patch.dict(os.environ, {"DLP_MEDIA_IMAGES": "private-invalid"}, clear=True):
                with self.assertRaisesRegex(PolicyError, "DLP_MEDIA_IMAGES must be 'allow' or 'block'") as err:
                    load_policy(p1)
                self.assertNotIn("private-invalid", str(err.exception))
        # Ensure manager projection validates optional media_images and block_terms_count cleanly.
        raw_policy = {
            "deny_terms_count": 0, "block_terms_count": 2, "internal_domains_count": 0, "allow_terms_count": 0,
            "media_images": "block", "mask_local_usernames": True, "mask_private_ips": True, "prose_ner_enabled": False,
        }
        out: dict[str, Any] = {"policy": dict(raw_policy)}
        stack_dlp_stats._project_policy_and_encoded({"policy": raw_policy}, out)
        self.assertEqual(out["policy"]["media_images"], "block")
        self.assertEqual(out["policy"]["block_terms_count"], 2)
        with self.assertRaises(ValueError):
            stack_dlp_stats._project_policy_and_encoded({"policy": {**raw_policy, "media_images": "invalid"}}, {"policy": dict(raw_policy)})

    def test_policy_aggregates_multiple_safe_errors_and_bounds_count(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "multi.toml"
            path.write_text(
                'canary_unknown = true\n'
                'mask_private_ips = "canary-val"\n'
                'internal_domains = ["*.canary-val"]\n'
                '[prose_ner]\n'
                'canary_nested = 1\n'
                'threshold = 2.5\n'
                'enabled = "canary-val"\n',
                encoding="utf-8",
            )
            with self.assertRaises(PolicyError) as exc_info:
                load_policy(path)
            exc = exc_info.exception
            message = str(exc)
            self.assertGreaterEqual(len(exc.errors), 6)
            for snippet in (
                "Unknown policy key",
                "mask_private_ips must be a boolean",
                "internal_domains entries must be literal DNS suffixes",
                "prose_ner contains an unknown key",
                "prose_ner.threshold must be a number",
                "prose_ner.enabled must be a boolean",
            ):
                self.assertIn(snippet, message)
            self.assertNotIn("canary", message)

            many_lines = ["[deny_terms]"] + [f"private_cat_{idx} = 42" for idx in range(MAX_POLICY_ERRORS + 4)]
            path.write_text("\n".join(many_lines) + "\n", encoding="utf-8")
            with self.assertRaises(PolicyError) as bounded_info:
                load_policy(path)
            self.assertEqual(len(bounded_info.exception.errors), MAX_POLICY_ERRORS)
            self.assertIn(f"additional validation errors omitted (limit {MAX_POLICY_ERRORS})", str(bounded_info.exception))
            self.assertNotIn("private_cat", str(bounded_info.exception))

    def test_detector_provenance_identity_execution_and_reports(self) -> None:
        from agent_dlp.stack.telemetry_diff import diff_dlp as _diff_dlp

        digest = detector_set_digest()
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, detector_set_digest())

        base_scanner = Scanner(Policy())
        custom_policy = Policy(deny_terms=(("PROJECT", "PrivateCodename"),), internal_domains=("corp.internal",))
        custom_scanner = Scanner(custom_policy)
        self.assertNotEqual(base_scanner.policy.fingerprint(), custom_policy.fingerprint())
        self.assertEqual(base_scanner.detector_provenance().digest, custom_scanner.detector_provenance().digest)

        idle = custom_scanner.detector_provenance()
        self.assertEqual(idle.version, DETECTOR_SET_VERSION)
        self.assertEqual(idle.digest_prefix, digest[:12])
        self.assertEqual(idle.enabled_layers, ("secrets", "pii", "policy"))
        self.assertEqual(idle.executed_layers, ())
        self.assertEqual(idle.evaluation_status, "complete")

        report = scan_text_input(custom_scanner, "Contact PrivateCodename")
        serialized = report.to_dict()
        self.assertEqual(serialized["detector"]["executed_layers"], ["secrets", "pii", "policy"])
        self.assertEqual(serialized["detector"]["digest"], digest)
        self.assertNotIn("PrivateCodename", json.dumps(serialized))
        self.assertNotIn("detector", local_dlp.error_report("invalid_utf8", "bad").to_dict())

        custom_scanner.reset_metrics()
        self.assertEqual(custom_scanner.detector_provenance().executed_layers, ())
        disabled = detector_provenance(disabled=True)
        self.assertEqual((disabled.enabled_layers, disabled.executed_layers, disabled.evaluation_status), ((), (), "disabled"))

        with tempfile.TemporaryDirectory() as folder, patch.object(stack_stats, "headroom_live_stats", return_value=None):
            root = Path(folder)
            stats = DLPStats(root / "dlp-stats.json")
            stats.reset(policy=custom_policy, scanner=custom_scanner)
            stats._flush_pending()
            cfg = replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=root)
            live = stack_stats.stats_report(config=cfg)
            self.assertEqual(live["detector"]["digest_prefix"], digest[:12])
            self.assertEqual(live["detector"]["detector_digest"], serialized["detector"]["detector_digest"])
            self.assertNotIn(custom_policy.fingerprint()[:12], json.dumps(live))
            self.assertEqual(live["detector"]["executed_layers"], [])
            self.assertEqual(live["dlp"]["detector"], live["detector"])
            diff = _diff_dlp(None, live["dlp"])
            assert diff is not None
            self.assertEqual(diff["detector"], live["detector"])

            comp_cfg = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY, state_dir=root)
            comp = stack_stats.stats_report(config=comp_cfg)
            self.assertIsNone(comp["dlp"])
            self.assertEqual(comp["detector"]["evaluation_status"], "disabled")
            self.assertEqual(comp["detector"]["enabled_layers"], [])

            bad_payload = json.loads((root / "dlp-stats.json").read_text(encoding="utf-8"))
            bad_payload["detector"]["enabled_layers"] = ["unknown_layer"]
            (root / "dlp-stats.json").write_text(json.dumps(bad_payload), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "unreadable or corrupt"):
                stack_dlp_stats.read_dlp_report(root / "dlp-stats.json", 4)

    def test_explicit_incomplete_and_failed_evaluation_semantics(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import evaluate_event
        from agent_dlp.hooks.types import (
            DecisionKind,
            EventKind,
            HookMode,
            NormalizedEvent,
            ReasonCode,
        )

        scanner = Scanner(Policy())
        text = "Contact sample@fixture.invalid with key AKIA" + "Z" * 16

        def raise_incomplete(_text: str, _policy: Policy) -> list[Span]:
            raise IncompleteEvaluation("budget exhausted", status="incomplete")

        def raise_failed(_text: str, _deny: Any, _dom: Any) -> list[Span]:
            raise RuntimeError("boom")

        with patch.object(engine_module, "scan_pii", side_effect=raise_incomplete):
            ev = scanner.evaluate_text(text)
            self.assertFalse(ev.is_complete)
            self.assertEqual(ev.status, "incomplete")
            self.assertEqual(ev.executed_layers, ("secrets", "policy"))
            self.assertEqual(ev.incomplete_layers, ("pii",))
            self.assertEqual([span.kind for span in ev.spans], ["SECRET"])
            with self.assertRaises(IncompleteEvaluation) as info:
                scanner.detect_text(text)
            self.assertEqual(info.exception.status, "incomplete")
            self.assertEqual(info.exception.incomplete_layers, ("pii",))

            # Incomplete evaluation must never populate sanitize_cache.
            with self.assertRaises(IncompleteEvaluation):
                scanner.sanitize({"text": "clean text"}, commit=False)
            self.assertEqual(scanner.cache_metrics().entries, 0)

            local_rep = scan_text_input(scanner, text)
            self.assertEqual((local_rep.status, local_rep.decision), ("error", "indeterminate"))
            self.assertEqual(local_rep.errors[0].code, "incomplete_evaluation")
            assert local_rep.detector is not None
            self.assertEqual(local_rep.detector.evaluation_status, "incomplete")
            self.assertEqual(local_rep.detector.incomplete_layers, ("pii",))
            self.assertEqual(local_rep.to_dict()["detector"]["incomplete_layers"], ["pii"])
            self.assertNotIn("sample@fixture.invalid", json.dumps(local_rep.to_dict()))
            self.assertIsNone(sanitize_text_input(scanner, text).output)

            adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
            assert adapter is not None
            hook_event = NormalizedEvent("claude-code", EventKind.USER_PROMPT_SUBMIT, "UserPromptSubmit", texts=(text,))
            hook_res = evaluate_event(scanner, adapter, hook_event, mode=HookMode.ENFORCE)
            self.assertEqual((hook_res.status, hook_res.decision, hook_res.enforced_action), ("error", DecisionKind.INDETERMINATE, "deny"))
            self.assertEqual(hook_res.reason_code, ReasonCode.SCANNER_ERROR)

            with tempfile.TemporaryDirectory() as folder:
                src = Path(folder) / "sample.txt"
                src.write_text(text, encoding="utf-8")
                out, err = StringIO(), StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(agent_dlp.main(["scan", "--json", str(src)]), 2)
                parsed = json.loads(out.getvalue())
                self.assertEqual(parsed["errors"][0]["code"], "incomplete_evaluation")
                self.assertEqual(parsed["detector"]["evaluation_status"], "incomplete")
                out2, err2 = StringIO(), StringIO()
                with redirect_stdout(out2), redirect_stderr(err2):
                    self.assertEqual(agent_dlp.main(["sanitize", str(src)]), 2)
                self.assertEqual(out2.getvalue(), "")
                self.assertIn("did not complete", err2.getvalue())

        # Subsequent call after transient incomplete failure scans fresh and caches normally.
        sanitized, mapping = scanner.sanitize({"text": "clean text"}, commit=False)
        self.assertEqual((sanitized, mapping), ({"text": "clean text"}, {}))
        self.assertEqual(scanner.cache_metrics().entries, 1)

        # Failed layer takes precedence over incomplete layer.
        with (
            patch.object(engine_module, "scan_pii", side_effect=raise_incomplete),
            patch.object(engine_module, "scan_policy", side_effect=raise_failed),
        ):
            ev_failed = scanner.evaluate_text(text)
            self.assertEqual(ev_failed.status, "failed")
            self.assertEqual(ev_failed.incomplete_layers, ("pii", "policy"))
            rep_failed = scan_text_input(scanner, text)
            self.assertEqual(rep_failed.errors[0].code, "internal_error")
            assert rep_failed.detector is not None
            self.assertEqual(rep_failed.detector.evaluation_status, "failed")

        # Findings truncation stays orthogonal to evaluation completeness.
        with patch.object(local_dlp, "MAX_REPORTED_FINDINGS", 1):
            trunc_rep = scan_text_input(scanner, "a@fixture.invalid b@fixture.invalid")
            self.assertTrue(trunc_rep.summary.truncated)
            self.assertEqual(trunc_rep.summary.findings, 2)
            assert trunc_rep.detector is not None
            self.assertEqual(trunc_rep.detector.evaluation_status, "complete")

        # Stack stats projection validates optional incomplete_layers.
        projected = stack_dlp_stats.project_detector(detector_provenance(incomplete_layers=("pii",)).to_dict())
        self.assertEqual(projected["incomplete_layers"], ["pii"])
        with self.assertRaises(ValueError):
            stack_dlp_stats.project_detector({**detector_provenance().to_dict(), "incomplete_layers": ["bogus"]})

    def test_proxy_incomplete_and_failed_evaluation_fail_closed(self) -> None:
        async def scenario(exc: IncompleteEvaluation, expected_reason: str, expected_body: bytes) -> None:
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                events_path = root / "dlp-events.jsonl"
                addon = DLP(root / "dlp-stats.json")
                addon.stats = DLPStats(root / "dlp-stats.json", event_log=events_path)
                addon.scanner = Scanner(Policy())
                flow = FakeFlow(request=FakeRequest(content=json.dumps({"input": "hello"}).encode("utf-8")))
                with patch.object(engine_module, "scan_pii", side_effect=exc):
                    await addon.request(cast(HTTPFlow, flow))
                addon.stats._flush_pending()
                assert flow.response is not None
                self.assertEqual(flow.response.status_code, 422)
                self.assertEqual(flow.response.raw_content, expected_body)
                self.assertEqual(addon.stats.data["blocked"], 1)
                self.assertEqual(addon.stats.data["blocked_by_status"]["422"], 1)
                self.assertEqual(addon.stats.data["requests"], 0)
                self.assertEqual(addon.scanner.cache_metrics().entries, 0)
                logged = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line]
                self.assertEqual(logged[-1]["reason"], expected_reason)

        asyncio.run(scenario(
            IncompleteEvaluation("budget", status="incomplete"),
            "incomplete_evaluation",
            b"DLP evaluation did not complete",
        ))
        asyncio.run(scenario(
            IncompleteEvaluation("boom", status="failed"),
            "sanitize_error",
            b"DLP could not sanitize the request",
        ))

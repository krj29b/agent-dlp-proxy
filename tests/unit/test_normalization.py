import asyncio
import json
import os
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from typing import cast
from unittest.mock import patch

from mitmproxy.http import HTTPFlow

from agent_dlp.dlp.engine import (
    IncompleteEvaluation,
    RequestScanTelemetry,
    Scanner,
    SensitiveJsonField,
)
from agent_dlp.dlp.local import (
    sanitize_text_input,
)
from agent_dlp.dlp.policy import (
    Policy,
    PolicyError,
    load_policy,
)
from agent_dlp.dlp.sse import SSE, restore_json
from agent_dlp.dlp.types import PRIO_SECRET, Span
from agent_dlp.proxy.addon import DLP
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from benchmarks import conformance
from tests.unit.support import FakeFlow, FakeRequest, encode_sse


class NormalizationTests(unittest.TestCase):
    @staticmethod
    def _scanner() -> Scanner:
        return Scanner(Policy(scan_normalized_values=True, deny_terms=(("PROJECT", "office"),)))

    def test_projection_and_round_trip(self) -> None:
        from agent_dlp.dlp.normalization import INVISIBLE

        scanner = self._scanner()
        for value in ["o\ufb03ce", "\uff4fffice", *("of" + c + "fice" for c in INVISIBLE)]:
            payload = {"input": "prefix " + value + " suffix"}
            for _ in range(2):
                counts = RequestScanTelemetry()
                masked, mapping = scanner.sanitize(payload, telemetry=counts)
                self.assertEqual(counts.normalized_detections, 1)
                self.assertEqual(list(mapping.values()), [value])
                self.assertEqual(restore_json(masked, mapping), payload)
                token = next(iter(mapping))
                self.assertEqual(masked["input"], f"prefix {token} suffix")
                self.assertNotIn(value, repr(scanner.sanitize_cache))
        self.assertIn("normalized", scanner.detector_provenance().executed_layers)

    def test_composition_order_and_expansion(self) -> None:
        from agent_dlp.dlp.normalization import NormalizationBudget, inspection_view

        for source, expected, offsets in (
            ("x\ufb03!", "xffi!", [(0, 1), (1, 2), (1, 2), (1, 2), (2, 3)]),
            ("e\u200b\u0301!", "\xe9!", [(0, 3), (3, 4)]),
            ("\u1100\u1161\u11a8", "\uac01", [(0, 3)]),
            ("q\u0315\u0300", "q\u0300\u0315", [(0, 1), (2, 3), (1, 2)]),
        ):
            view = inspection_view(source, NormalizationBudget())
            assert view is not None
            self.assertEqual(view.text, expected)
            self.assertEqual(list(zip(view.starts, view.ends, strict=True)), offsets)
            span = view.project(Span(0, len(expected), "TEST", PRIO_SECRET))
            self.assertEqual((span.start, span.end), (0, len(source)))

    def test_differential(self) -> None:
        import hashlib
        import unicodedata

        from agent_dlp.dlp.normalization import (
            INVISIBLE,
            NormalizationBudget,
            inspection_view,
        )

        chars = "AB12 !\u0301\u0327\u0315\u1100\u1161\u11a8\ufb03\uff21\u212b\u00e9\u09c7\u09be" + INVISIBLE
        for seed in range(500):
            sample = hashlib.sha256(seed.to_bytes(2)).digest()
            text = "".join(chars[b % len(chars)] for b in sample)
            view = inspection_view(text, NormalizationBudget())
            expected = unicodedata.normalize("NFKC", "".join(c for c in text if c not in INVISIBLE))
            self.assertEqual(view.text if view else text, expected)
            if view:
                self.assertEqual(len(view.starts), len(expected))
                for start, end in zip(view.starts, view.ends, strict=True):
                    self.assertTrue(0 <= start < end <= len(text))

    def test_clean_code_and_ascii_identity(self) -> None:
        from agent_dlp.dlp.normalization import NormalizationBudget, inspection_view

        with patch("agent_dlp.dlp.normalization._Builder", side_effect=AssertionError):
            self.assertIsNone(inspection_view("ascii " * 5000, NormalizationBudget()))
        view = inspection_view("\uff41bc", NormalizationBudget(map_bytes=0))
        assert view is not None
        self.assertIsInstance(view.starts, range)
        for text in ("print('hello')", "def caf\xe9(): return '\u65e5\u672c'", "x = '\u200d'", "\uff21 = 42"):
            self.assertEqual(Scanner(Policy()).detect_text(text), self._scanner().detect_text(text))

    def test_conformance_and_raw_coverage(self) -> None:
        raw = Scanner(Policy())
        active = Scanner(Policy(scan_normalized_values=True))
        for case in conformance.load_conformance_cases():
            if case.text.isascii() or not case.spans:
                self.assertEqual(raw.detect_text(case.text), active.detect_text(case.text), case.id)
        # A raw suffix can match independently after a zero-width separator.
        address = "first\u200blast@company.invalid"
        masked, mapping = active.sanitize({"input": address})
        self.assertNotIn("first", masked["input"])
        self.assertEqual(restore_json(masked, mapping), {"input": address})

    def test_secret_pii_and_sse(self) -> None:
        scanner = self._scanner()
        for text in ("alice\uff20company.invalid", "sk-\u200bproj-SyntheticTokenValue1234567890abcd"):
            clean, mapping = scanner.sanitize({"input": text})
            self.assertEqual(list(mapping.values()), [text])
            token = clean["input"]
            wire = encode_sse([
                (None, {"type": "response.output_text.delta", "delta": token[:14]}),
                (None, {"type": "response.output_text.delta", "delta": token[14:]}),
                (None, "[DONE]"),
            ])
            stream = SSE(mapping)
            restored = (stream(wire) + stream(b"")).decode()
            self.assertIn(text, restored)

    def test_overlap_preserved_and_exclusions(self) -> None:
        scanner = self._scanner()
        token = next(iter(scanner.sanitize({"input": "office"})[1]))
        payload = {"input": token + " of\u200bfice office"}
        masked, mapping = scanner.sanitize(payload)
        self.assertEqual(restore_json(masked, mapping), payload)
        self.assertIn(token, mapping.values())
        with self.assertRaises(SensitiveJsonField):
            scanner.sanitize({"model": "of\u200bfice"}, strict=True)
        for obj in ({"type": "thinking", "signature": "of\u200bfice"},
                    {"media_type": "image/png", "data": "of\u200bfice"}):
            self.assertTrue(scanner.sanitize(obj)[1])
            payload = {"messages": [{"role": "user", "content": [obj]}]}
            self.assertEqual(scanner.sanitize(payload), (payload, {}))

    def test_budgets_and_no_negative_cache(self) -> None:
        from agent_dlp.dlp.normalization import NormalizationBudget

        scanner = self._scanner()
        for limits in (NormalizationBudget(input_bytes=1), NormalizationBudget(map_bytes=2),
                       NormalizationBudget(output_bytes=2)):
            result = scanner.evaluate_text("of\u200bfice", normalization_budget=limits)
            self.assertEqual((result.status, result.incomplete_layers), ("incomplete", ("normalized",)))
        for text in ("\ufdfa" * 1000, "x" + "\u0300" * 257):
            with self.assertRaises(IncompleteEvaluation):
                scanner.sanitize({"input": text})
            self.assertIsNone(sanitize_text_input(scanner, text).output)
        self.assertFalse(scanner.sanitize_cache)
        with (
            patch("agent_dlp.dlp.engine.NormalizationBudget", return_value=NormalizationBudget(input_bytes=10)),
            self.assertRaises(IncompleteEvaluation),
        ):
            scanner.sanitize({"input": ["\uff41bc", "of\u200bfice"]})
        self.assertTrue(scanner.sanitize({"input": "of\u200bfice"})[1])

    def test_expansion_peak_and_failure_classification(self) -> None:
        import tracemalloc

        from agent_dlp.dlp.normalization import (
            NormalizationBudget,
            NormalizationLimit,
            inspection_view,
        )

        text = "\ufdfa" * 100_000
        tracemalloc.start()
        try:
            with self.assertRaises(NormalizationLimit):
                inspection_view(text, NormalizationBudget(output_bytes=4096))
            self.assertLess(tracemalloc.get_traced_memory()[1], 1024 * 1024)
        finally:
            tracemalloc.stop()
        with patch("agent_dlp.dlp.engine.inspection_view", side_effect=RuntimeError):
            self.assertEqual(self._scanner().evaluate_text("clean").status, "failed")

    def test_config_legacy_inventory_and_execution(self) -> None:
        from agent_dlp.detectors import _compare, _export

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "policy.toml"
            path.write_text("scan_normalized_values = true\n", encoding="utf-8")
            policy = load_policy(path)
            self.assertTrue(policy.scan_normalized_values)
            self.assertNotEqual(policy.fingerprint(), Policy().fingerprint())
            with patch.dict(os.environ, {"DLP_SCAN_NORMALIZED_VALUES": "0"}):
                self.assertFalse(load_policy(path).scan_normalized_values)
            with patch.dict(os.environ, {"DLP_SCAN_NORMALIZED_VALUES": "invalid"}), self.assertRaises(PolicyError):
                load_policy(path)
        inventory = _export()
        older = {k: v for k, v in inventory.items() if not k.startswith("normalization_")}
        self.assertTrue(_compare(older, inventory)["normalization_rules_changed"])
        scanner = Scanner(Policy(scan_encoded_values=True, scan_normalized_values=True))
        self.assertEqual(scanner.evaluate_text("clean").executed_layers[-2:], ("encoded", "normalized"))
        record = scanner.detector_provenance().to_dict()
        self.assertEqual(stack_dlp_stats.project_detector(record), record)
        with self.assertRaises(ValueError):
            stack_dlp_stats.project_detector({**record, "normalization_revision": 0})

    def test_proxy_and_hook_limits(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import execute_hook_stream
        from agent_dlp.hooks.types import HookMode

        scanner = self._scanner()
        excessive = "z" + "\u0301" * 300
        adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
        assert adapter is not None
        raw = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": excessive}).encode()
        decision, _ = execute_hook_stream(adapter, BytesIO(raw), scanner=scanner, mode=HookMode.ENFORCE)
        self.assertEqual(decision.enforced_action, "deny")

        async def scenario(folder: Path) -> None:
            addon = DLP(folder / "dlp-stats.json")
            addon.scanner = scanner
            addon.stats.reset(policy=scanner.policy, scanner=scanner)
            for value in ("of\u200bfice", "of\u200bfice", excessive):
                flow = FakeFlow(request=FakeRequest(content=json.dumps({"input": value}).encode()))
                await addon.request(cast(HTTPFlow, flow))
                if value == excessive:
                    assert flow.response is not None
                    self.assertEqual(flow.response.status_code, 422)
                    self.assertNotIn(flow.id, addon.mappings)
                else:
                    self.assertIsNone(flow.response)
            addon.stats._flush_pending()
            self.assertEqual(addon.stats.data["normalized_detections"], 2)
            self.assertEqual(addon.stats.data["normalization_incomplete"], 1)

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(scenario(Path(folder)))

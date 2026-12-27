import asyncio
import base64
import json
import os
import tempfile
import time
import unittest
from dataclasses import replace
from io import BytesIO
from pathlib import Path
from typing import Any, cast
from unittest.mock import patch

from mitmproxy.http import HTTPFlow

from agent_dlp.config import (
    DEFAULT_CONFIG,
)
from agent_dlp.dlp import encoded as encoded_module
from agent_dlp.dlp.encoded import (
    MAX_DECODED_BYTES_PER_REQUEST,
    MAX_ENCODED_CANDIDATE_BYTES,
    MAX_POLICY_VARIANT_TERMS,
    MAX_RAW_CANDIDATES_PER_REQUEST,
    MAX_RESCANNED_RUNS_PER_REQUEST,
    EncodedScanBudget,
)
from agent_dlp.dlp.engine import (
    PolicyBlocked,
    RequestScanTelemetry,
    Scanner,
)
from agent_dlp.dlp.local import (
    sanitize_text_input,
    scan_text_input,
)
from agent_dlp.dlp.policy import (
    Policy,
    PolicyError,
    load_policy,
)
from agent_dlp.dlp.sse import SSE, restore_json
from agent_dlp.proxy.addon import DLP
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from agent_dlp.stack import stats as stack_stats
from tests.unit.support import FakeFlow, FakeRequest, encode_sse


class EncodedScanningTests(unittest.TestCase):
    """RFC-008 encoded-value detection, encoded policy terms, budgets, and safety invariants."""

    @staticmethod
    def _synthetic_pem() -> str:
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        body = "\n".join(["MIIE" + ("A" * 60) for _ in range(4)])
        footer = "-----END " + "RSA PRIVATE KEY-----"
        return f"{header}\n{body}\n{footer}\n"

    @staticmethod
    def _synthetic_provider_token() -> str:
        return "sk-" + "proj-" + "SyntheticTokenValue1234567890abcd"

    @staticmethod
    def _wrap_b64(encoded: str, width: int, indent: str = "") -> str:
        lines = [encoded[idx:idx + width] for idx in range(0, len(encoded), width)]
        return "\n".join(f"{indent}{line}" for line in lines)

    def test_proposal_a_canaries_and_json_sse_restoration(self) -> None:
        pem_b64 = base64.b64encode(self._synthetic_pem().encode("utf-8")).decode("ascii")
        env_blob = "password\t=\tSup3rS3cretV4lue!\r\n\t\r\n\t\r\n"
        env_b64 = base64.b64encode(env_blob.encode("utf-8")).decode("ascii")
        token_raw = ("token: " + self._synthetic_provider_token() + "\n").encode("utf-8")
        token_b64url = base64.urlsafe_b64encode(token_raw).decode("ascii").rstrip("=")
        hex_secret = ("api_key=" + "SyntheticHexSecret9876543210").encode("utf-8").hex()

        payload = {
            "messages": [{
                "role": "user",
                "content": (
                    f"client-key-data: {pem_b64}\n"
                    f"env_blob: {env_b64}\n"
                    f"url_token: https://host.example/api/v1/secrets/{token_b64url}\n"
                    f"hex_cfg: {hex_secret}"
                ),
            }],
        }

        # Off by default.
        default_scanner = Scanner(Policy())
        clean_off, map_off = default_scanner.sanitize(payload)
        self.assertEqual(map_off, {})
        self.assertEqual(clean_off, payload)

        # Enabled: all four encoded canaries detected and restored verbatim.
        scanner = Scanner(Policy(scan_encoded_values=True))
        telemetry = RequestScanTelemetry()
        masked, mapping = scanner.sanitize(payload, telemetry=telemetry)
        self.assertEqual(len(mapping), 4)
        self.assertEqual(telemetry.encoded_detections, 4)
        self.assertEqual(telemetry.encoded_scan_skipped, 0)
        rendered = masked["messages"][0]["content"]
        for raw_encoded in (pem_b64, env_b64, token_b64url, hex_secret):
            self.assertNotIn(raw_encoded, rendered)
        self.assertIn("https://host.example/api/v1/secrets/[REDACTED_SECRET_", rendered)
        self.assertEqual(restore_json(masked, mapping), payload)

        # SSE stream restoration returns the exact original encoded runs.
        snap_map, snap_keys, snap_max = scanner.restoration_snapshot(mapping)
        sse_wire = encode_sse([
            (None, {"type": "response.output_text.delta", "delta": rendered[:40]}),
            (None, {"type": "response.output_text.delta", "delta": rendered[40:]}),
            (None, "[DONE]"),
        ])
        stream = SSE(snap_map, sorted_keys=snap_keys, max_key_len=snap_max)
        sse_out = (stream(sse_wire) + stream(b"")).decode("utf-8")
        for raw_encoded in (pem_b64, env_b64, token_b64url, hex_secret):
            self.assertIn(raw_encoded, sse_out)

    def test_multiline_base64_and_url_slash_and_non_recursive_boundaries(self) -> None:
        pem_b64 = base64.b64encode(self._synthetic_pem().encode("utf-8")).decode("ascii")
        wrapped_64 = self._wrap_b64(pem_b64, 64)
        wrapped_76_yaml = "client-key-data: |\n" + self._wrap_b64(pem_b64, 76, indent="  ")
        single_token = base64.b64encode(
            ("password=" + "SingleLineSecretValue123456789012345678901").encode("utf-8"),
        ).decode("ascii")
        next_line_ident = "some_benign_snake_case_identifier_in_source_file_1234"
        adjacent_text = f"{single_token}\n{next_line_ident}"
        # Standard base64 containing '/' inside payload after a URL path prefix.
        slash_payload = base64.b64encode(
            ("api_key=" + "Token??WithSlashes??1234567890").encode("utf-8"),
        ).decode("ascii")
        self.assertIn("/", slash_payload)
        url_with_slash = f"https://example.invalid/a/b/c/{slash_payload}"
        # Double-encoded secret must NOT be decoded recursively.
        double_b64 = base64.b64encode(single_token.encode("utf-8")).decode("ascii")
        # Layer 2 PII (public IP) inside base64 must NOT trigger Proposal A.
        pii_b64 = base64.b64encode(b"release server 8.8.8.8 version 1.2.3.4 build metadata").decode("ascii")

        scanner = Scanner(Policy(scan_encoded_values=True))
        for sample, expected_original in (
            (wrapped_64, wrapped_64),
            (wrapped_76_yaml, self._wrap_b64(pem_b64, 76, indent="  ").lstrip()),
            (adjacent_text, single_token),
            (url_with_slash, slash_payload),
        ):
            masked, mapping = scanner.sanitize({"text": sample})
            self.assertEqual(len(mapping), 1, f"Expected 1 redaction for sample: {sample[:40]}")
            self.assertEqual(next(iter(mapping.values())), expected_original)
            self.assertEqual(restore_json(masked, mapping)["text"], sample)

        self.assertEqual(scanner.detect_text(double_b64), ())
        self.assertEqual(scanner.detect_text(pii_b64), ())

    def test_proposal_b_encoded_policy_terms_alignments_hex_percent_and_clamping(self) -> None:
        policy = Policy(
            scan_encoded_values=True,
            deny_terms=(("PROJECT", "Project Apollo"), ("CODE", "short")),
        )
        scanner = Scanner(policy)
        # All 3 base64 alignments (k = 0, 1, 2) plus case variants.
        for align in (0, 1, 2):
            for variant in ("Project Apollo", "project apollo", "PROJECT APOLLO"):
                raw = (b"X" * align) + variant.encode("utf-8") + b" trailing bytes!"
                for encoder in (base64.b64encode, base64.urlsafe_b64encode):
                    blob = encoder(raw).decode("ascii")
                    spans = scanner.detect_text(f"blob={blob}")
                    self.assertEqual(len(spans), 1)
                    self.assertEqual((spans[0].kind, spans[0].encoded), ("PROJECT", True))
                    self.assertEqual(f"blob={blob}"[spans[0].start:spans[0].end], blob)

        # Short (< 8 bytes) deny term does not generate encoded variants.
        short_b64 = base64.b64encode(b"prefix short suffix").decode("ascii")
        self.assertEqual(scanner.detect_text(short_b64), ())

        # Hex (lower + upper) extends to enclosing hex run.
        hex_blob = ("0011" + b"Project Apollo".hex() + "2233")
        for sample in (hex_blob, hex_blob.upper()):
            spans = scanner.detect_text(f"hex={sample}")
            self.assertEqual(len(spans), 1)
            self.assertEqual(f"hex={sample}"[spans[0].start:spans[0].end], sample)

        # Percent-encoding masks ONLY the matched variant span, not the whole URL/query string.
        url = "https://example.invalid/search?q=Project%20Apollo&page=2&sort=asc"
        masked, mapping = scanner.sanitize({"text": url})
        self.assertEqual(list(mapping.values()), ["Project%20Apollo"])
        self.assertIn("?q=[REDACTED_PROJECT_", masked["text"])
        self.assertTrue(masked["text"].endswith("&page=2&sort=asc"))
        self.assertEqual(restore_json(masked, mapping)["text"], url)

        # Oversized base64 blob containing a policy term is clamped to <= max_original_bytes (no HTTP 422).
        small_scanner = Scanner(policy, max_original_bytes=128)
        core_b64 = base64.b64encode(b"Project Apollo").decode("ascii").rstrip("=")
        huge_blob = ("A" * 200) + core_b64 + ("B" * 200)
        masked_huge, map_huge = small_scanner.sanitize({"text": huge_blob})
        self.assertEqual(len(map_huge), 1)
        self.assertLessEqual(len(next(iter(map_huge.values())).encode("utf-8")), 128)
        self.assertEqual(restore_json(masked_huge, map_huge)["text"], huge_blob)

    def test_clean_code_and_multimodal_false_positives_zero_findings(self) -> None:
        png_bytes = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) + b"tEXtAuthor\x00Project Apollo"
        png_b64 = base64.b64encode(png_bytes).decode("ascii")
        pdf_b64 = base64.b64encode(b"%PDF-1.7\n%Project Apollo\n" + bytes(range(128, 256))).decode("ascii")
        sha1 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        sha256 = "0123456789abcdef" * 4
        sha512_b64 = base64.b64encode(bytes(range(64))).decode("ascii")
        benign_utf8 = base64.b64encode(("Zażółć gęślą jaźń " * 8).encode("utf-8")).decode("ascii")
        source_map = "AAAA,SAAS,IAAI,CAAC,IAAI,EAAE,CAAC,IAAI,CAAC,IAAI,EAAE,CAAC"
        clean_samples = [
            f"data:image/png;base64,{png_b64}",
            f"data:font/woff2;base64,{png_b64}",
            f"data:audio/mpeg;base64,{png_b64}",
            f"data:application/pdf;base64,{pdf_b64}",
            f"integrity = \"sha512-{sha512_b64}\"",
            f"commit {sha1} tree {sha256}",
            "550e8400-e29b-41d4-a716-446655440000 6ba7b810-9dad-11d1-80b4-00c04fd430c8",
            f"//# sourceMappingURL=data:application/json;base64,{benign_utf8}",
            source_map,
            "function min(a,b){return a.map(x=>x.toString(36)).join('_');}",
        ]
        policy = Policy(scan_encoded_values=True, deny_terms=(("PROJECT", "Project Apollo"),))
        scanner = Scanner(policy)
        for sample in clean_samples:
            telemetry = RequestScanTelemetry()
            masked, mapping = scanner.sanitize({"text": sample}, telemetry=telemetry)
            self.assertEqual(mapping, {}, f"Unexpected redaction on clean sample: {sample[:40]}")
            self.assertEqual(telemetry.encoded_scan_skipped, 0)
            self.assertEqual(masked["text"], sample)

        # Multimodal Anthropic/Gemini binary media containers + thinking signature are skipped safely.
        text_secret_b64 = base64.b64encode(("api_key=" + "SyntheticTextMediaSecret12345").encode("utf-8")).decode("ascii")
        multimodal_payload = {
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": png_b64}},
                    {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": pdf_b64}},
                    {"type": "thinking", "thinking": "safe note", "signature": png_b64},
                    {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": text_secret_b64}},
                ],
            }],
            "contents": [{
                "parts": [
                    {"inlineData": {"mimeType": "image/png", "data": png_b64}},
                    {"inline_data": {"mime_type": "audio/mpeg", "data": png_b64}},
                ],
            }],
        }
        telemetry = RequestScanTelemetry()
        masked_mm, map_mm = scanner.sanitize(multimodal_payload, telemetry=telemetry)
        self.assertEqual(list(map_mm.values()), [text_secret_b64])
        self.assertEqual(telemetry.encoded_detections, 1)
        self.assertEqual(telemetry.encoded_scan_skipped, 0)
        self.assertEqual(masked_mm["messages"][0]["content"][0]["source"]["data"], png_b64)
        self.assertEqual(masked_mm["messages"][0]["content"][1]["source"]["data"], pdf_b64)
        self.assertEqual(masked_mm["messages"][0]["content"][2]["signature"], png_b64)
        self.assertEqual(masked_mm["contents"][0]["parts"][0]["inlineData"]["data"], png_b64)
        self.assertEqual(masked_mm["contents"][0]["parts"][1]["inline_data"]["data"], png_b64)

    def test_budget_exhaustion_does_not_poison_cache_and_isolates_strict_and_raw_noise(self) -> None:
        scanner = Scanner(Policy(scan_encoded_values=True))
        secret_b64 = base64.b64encode(("password=" + "TrailingBudgetSecret123456").encode("utf-8")).decode("ascii")
        benign_printable = base64.b64encode(b"benign printable text run for budget test 0123456789").decode("ascii")

        # 1. Non-printable binary/hash noise (>256 raw matches) must NOT starve genuine secret at the end.
        noisy_binary = base64.b64encode(bytes(range(128, 176))).decode("ascii")
        sha256_noise = "0123456789abcdef" * 4
        noisy_payload = {
            "messages": [
                {"role": "user", "content": " ".join([noisy_binary, sha256_noise] * 200)},
                {"role": "user", "content": f"tail={secret_b64}"},
            ],
        }
        t_noise = RequestScanTelemetry()
        _, map_noise = scanner.sanitize(noisy_payload, telemetry=t_noise)
        self.assertEqual(list(map_noise.values()), [secret_b64])
        self.assertEqual(t_noise.encoded_scan_skipped, 0)

        # 2. Exhausting rescanned-run budget skips tail leaf without poisoning sanitize_cache.
        scanner2 = Scanner(Policy(scan_encoded_values=True))
        tail_leaf = f"important_tail={secret_b64}"
        exhausting_payload = {
            "messages": [
                {"role": "user", "content": " ".join([benign_printable] * (MAX_RESCANNED_RUNS_PER_REQUEST + 2))},
                {"role": "user", "content": tail_leaf},
            ],
        }
        t1 = RequestScanTelemetry()
        _, map1 = scanner2.sanitize(exhausting_payload, telemetry=t1)
        self.assertEqual(map1, {})
        self.assertGreater(t1.encoded_scan_skipped, 0)

        # Turn 2 resends the exact same tail leaf with ample budget: must NOT hit a poisoned empty cache.
        t2 = RequestScanTelemetry()
        _, map2 = scanner2.sanitize({"messages": [{"role": "user", "content": tail_leaf}]}, telemetry=t2)
        self.assertEqual(list(map2.values()), [secret_b64])
        self.assertEqual(t2.encoded_detections, 1)
        self.assertEqual(t2.encoded_scan_skipped, 0)

        # 3. Oversized printable candidate (> max_encoded_bytes) is skipped via encoded_scan_skipped, not BudgetExceeded.
        oversized_printable = base64.b64encode(b"A" * 210_000).decode("ascii")
        self.assertGreater(len(oversized_printable), MAX_ENCODED_CANDIDATE_BYTES)
        t_big = RequestScanTelemetry()
        _, map_big = scanner2.sanitize({"text": oversized_printable}, telemetry=t_big)
        self.assertEqual(map_big, {})
        self.assertEqual(t_big.encoded_scan_skipped, 1)

        # 4. strict=True _check_preserved pre-pass is isolated from leaf sanitization budget.
        strict_payload = {
            "messages": [
                {"role": "user", "content": " ".join([benign_printable] * 200)},
                {"role": "user", "content": f"strict_tail={secret_b64}"},
            ],
        }
        _, map_strict = Scanner(Policy(scan_encoded_values=True)).sanitize(strict_payload, strict=True)
        self.assertEqual(list(map_strict.values()), [secret_b64])

    def test_policy_env_provenance_cli_hooks_and_proxy_stats_plumbing(self) -> None:
        # Policy TOML, env override, fingerprint, and provenance.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pol_path = root / "dlp-policy.toml"
            pol_path.write_text("scan_encoded_values = true\n", encoding="utf-8")
            pol_on = load_policy(pol_path)
            self.assertTrue(pol_on.scan_encoded_values)
            self.assertNotEqual(pol_on.fingerprint(), Policy().fingerprint())
            with patch.dict(os.environ, {"DLP_SCAN_ENCODED_VALUES": "0"}):
                self.assertFalse(load_policy(pol_path).scan_encoded_values)
            with patch.dict(os.environ, {"DLP_SCAN_ENCODED_VALUES": "notabool"}), self.assertRaises(PolicyError):
                load_policy(pol_path)

            scanner = Scanner(pol_on)
            self.assertIn("encoded", scanner.detector_provenance().enabled_layers)
            self.assertNotIn("encoded", Scanner(Policy()).detector_provenance().enabled_layers)

            # Standalone CLI fails closed as indeterminate on encoded budget exhaustion.
            benign_run = base64.b64encode(b"benign printable text run for cli exhaustion 0123456").decode("ascii")
            exhaust_text = " ".join([benign_run] * (MAX_RESCANNED_RUNS_PER_REQUEST + 3))
            rep = scan_text_input(scanner, exhaust_text)
            self.assertEqual((rep.status, rep.decision), ("error", "indeterminate"))
            self.assertEqual(rep.errors[0].code, "incomplete_evaluation")
            assert rep.detector is not None
            self.assertEqual(rep.detector.incomplete_layers, ("encoded",))
            projected = stack_dlp_stats.project_detector(rep.detector.to_dict())
            self.assertEqual(projected["incomplete_layers"], ["encoded"])
            self.assertNotIn("encoded", projected["executed_layers"])
            self.assertIsNone(sanitize_text_input(scanner, exhaust_text).output)

            # Runtime hooks fail closed on encoded budget exhaustion in enforce mode.
            from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
            from agent_dlp.hooks.engine import execute_hook_stream
            from agent_dlp.hooks.types import DecisionKind, HookMode

            adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
            assert adapter is not None
            raw_event = json.dumps({"hook_event_name": "UserPromptSubmit", "prompt": exhaust_text}).encode("utf-8")
            decision, _ = execute_hook_stream(adapter, BytesIO(raw_event), scanner=scanner, mode=HookMode.ENFORCE)
            self.assertEqual((decision.status, decision.decision, decision.enforced_action), ("error", DecisionKind.INDETERMINATE, "deny"))

            # Proxy DLPStats counts encoded_detections on both cache miss AND cache hit, not on failed flows.
            async def run_proxy_turns() -> tuple[dict[str, Any], dict[str, Any]]:
                stats_file = root / "dlp-stats.json"
                addon = DLP(stats_file)
                addon.scanner = Scanner(pol_on)
                addon.stats.reset(policy=pol_on, scanner=addon.scanner)
                secret_b64 = base64.b64encode(("password=" + "ProxyEncodedSecret12345").encode("utf-8")).decode("ascii")
                body = json.dumps({"input": f"cfg={secret_b64}"}).encode("utf-8")
                for _ in range(2):
                    flow = FakeFlow(request=FakeRequest(content=body))
                    await addon.request(cast(HTTPFlow, flow))
                    self.assertIsNone(flow.response)
                # Failed flow must not increment encoded_detections.
                bad_flow = FakeFlow(request=FakeRequest(content=body))
                with patch.object(addon, "forward", side_effect=RuntimeError("boom")):
                    await addon.request(cast(HTTPFlow, bad_flow))
                addon.stats._flush_pending()
                cfg = replace(DEFAULT_CONFIG, state_dir=root)
                return dict(addon.stats.data), stack_stats.stats_report(config=cfg)

            raw_stats, report = asyncio.run(run_proxy_turns())
            self.assertEqual(raw_stats["encoded_detections"], 2)
            self.assertEqual(raw_stats["encoded_scan_skipped"], 0)
            self.assertTrue(raw_stats["policy"]["scan_encoded_values"])
            self.assertEqual(report["dlp"]["encoded_detections"], 2)
            self.assertTrue(report["dlp"]["policy"]["scan_encoded_values"])

            from agent_dlp.stack.telemetry_diff import diff_dlp as _diff_dlp

            diff = _diff_dlp(None, report["dlp"])
            assert diff is not None
            self.assertEqual(diff["encoded_detections"], 2)

    def test_encoded_redos_and_budget_limits_stay_within_latency_budget(self) -> None:
        many_terms = tuple(("TERM", f"SensitiveTerm_{idx:04d}") for idx in range(MAX_POLICY_VARIANT_TERMS + 20))
        scanner = Scanner(Policy(scan_encoded_values=True, deny_terms=many_terms))
        self.assertEqual(len(scanner._encoded_policy.base64_patterns), 1)
        adversarial = [
            ("A" * 50_000) + "====",
            ("A+" * 10_000) + ("_-" * 10_000),
            "a" * 100_001,
            ("Zm9vYmFy" * 4 + " ") * (MAX_RAW_CANDIDATES_PER_REQUEST + 500),
            ("  " + ("A" * 64) + "\n") * 200 + "  not_base64!\n",
            base64.b64encode(b"B" * 220_000).decode("ascii"),
            base64.b64encode(b"C" * 10_000).decode("ascii") + " " * 2,
        ]
        start = time.perf_counter()
        skipped_total = 0
        for blob in adversarial:
            telemetry = RequestScanTelemetry()
            scanner.sanitize({"text": blob}, telemetry=telemetry)
            skipped_total += telemetry.encoded_scan_skipped
        elapsed = time.perf_counter() - start
        self.assertGreater(skipped_total, 0)
        self.assertLess(elapsed, 1.5, f"Encoded adversarial scan exceeded 1.5s budget: {elapsed:.3f}s")
        self.assertEqual(
            (
                MAX_DECODED_BYTES_PER_REQUEST,
                MAX_ENCODED_CANDIDATE_BYTES,
                MAX_RESCANNED_RUNS_PER_REQUEST,
                MAX_RAW_CANDIDATES_PER_REQUEST,
            ),
            (2 * 1024 * 1024, 256 * 1024, 256, 8192),
        )
        # Direct budget unit check for decoded-byte cap and invalid prefix.
        tiny_budget = EncodedScanBudget(max_decoded_bytes=16)
        self.assertFalse(tiny_budget.can_rescan(32))
        self.assertEqual(tiny_budget.skipped, 1)
        self.assertIsNone(encoded_module._decode_utf8_prefix(b"\xff\xfe\xfd\xfc"))

    def test_encoded_block_terms_prioritized_and_block(self) -> None:
        import base64

        block_term = "UltraBlockedEncodedTerm"
        encoded_b64 = base64.b64encode(block_term.encode("utf-8")).decode("ascii")
        filler_deny = tuple(("PROJECT", f"FillerTermNumber{i:04d}") for i in range(MAX_POLICY_VARIANT_TERMS))
        scanner = Scanner(Policy(
            scan_encoded_values=True,
            block_terms=(("RESTRICTED", block_term),),
            deny_terms=filler_deny,
        ))
        with self.assertRaises(PolicyBlocked) as err:
            scanner.sanitize({"messages": [{"role": "user", "content": f"Blob {encoded_b64}"}]})
        self.assertEqual(err.exception.reason, "policy_blocked")
        self.assertNotIn(block_term, str(err.exception))
        self.assertEqual(scanner.vault_metrics().minted_total, 0)
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({"password": encoded_b64})

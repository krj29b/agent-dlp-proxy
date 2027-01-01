import json
import re
import sys
import tempfile
import time
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from agent_dlp import cli as agent_dlp
from agent_dlp.dlp.engine import (
    MediaBlocked,
    PolicyBlocked,
    Scanner,
    SensitiveJsonField,
)
from agent_dlp.dlp.policy import (
    DATA_URI_IMAGE_RE,
    Policy,
    load_policy,
)
from agent_dlp.dlp.prose import extract_prose_segments
from agent_dlp.dlp.secrets import _scan_structured, scan_secrets
from agent_dlp.dlp.sse import SSE, restore_json
from agent_dlp.dlp.types import (
    PRIO_BLOCK,
    PRIO_LITERAL,
    PRIO_PROSE,
    PRIO_SECRET,
    Span,
    resolve_spans,
)
from agent_dlp.proxy.telemetry import (
    DLPStats,
)
from benchmarks import accuracy
from tests.unit.support import ROOT, encode_sse


class CodeFirstScannerTests(unittest.TestCase):
    def setUp(self):
        self.scanner = Scanner(Policy())

    def test_legacy_function_call_and_tool_description_round_trip(self) -> None:
        canary = "sk-test-function-fixture-value"
        payload = {
            "messages": [{"role": "assistant", "function_call": {
                "name": "lookup", "arguments": json.dumps({"query": canary}, separators=(",", ":")),
            }}],
            "tools": [{"type": "function", "function": {"name": "lookup", "description": canary}}],
        }
        sanitized, mapping = self.scanner.sanitize(payload)
        function_call = sanitized["messages"][0]["function_call"]
        placeholder = json.loads(function_call["arguments"])["query"]
        self.assertEqual(mapping, {placeholder: canary})
        self.assertEqual(function_call["name"], "lookup")
        self.assertEqual(sanitized["tools"][0]["function"]["description"], placeholder)
        self.assertEqual(restore_json(sanitized, mapping), payload)

    def test_nested_secret_key_values_use_regular_detectors(self) -> None:
        direct_value = "fixture-value"
        nested_canary = "sk-test-nested-fixture-value"
        payload = {"api_key": direct_value, "password": {"label": direct_value, "value": nested_canary}}
        sanitized, mapping = self.scanner.sanitize(payload)
        self.assertEqual(mapping[sanitized["api_key"]], direct_value)
        self.assertEqual(sanitized["password"]["label"], direct_value)
        self.assertEqual(mapping[sanitized["password"]["value"]], nested_canary)
        self.assertEqual(restore_json(sanitized, mapping), payload)

    def test_canary_secrets_pii_round_trip_and_stats_privacy(self):
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        )
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAnFakeKeyBody==\n-----END RSA PRIVATE KEY-----"
        canaries = [
            "sk-test1234567890abcdefghij",
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_abcdefghijklmnopqrstuvwxyz1234567890",
            jwt,
            pem,
            "superSecretDbPass99",
            "BearerTopSecretToken98765",
            'Tajne"Haslo123',
            "192.168.1.55",
            "2606:4700:4700::1111",
            "alice.smith@acme-corp.pl",
            "PL61109010140000071219812874",
            "4532-0151-1283-0366",
            "44051401359",
            "526-025-09-95",
            "+48 601 234 567",
            "Polmex Sp. z o.o.",
            "alice_dev",
            "bob_ops",
        ]
        content = (
            f"OpenAI: sk-test1234567890abcdefghij\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
            f"GH=ghp_abcdefghijklmnopqrstuvwxyz1234567890\nJWT={jwt}\n{pem}\n"
            f"DB=postgres://admin:superSecretDbPass99@db.internal/app\n"
            f"Authorization: Bearer BearerTopSecretToken98765\n"
            f'Hasło: Tajne"Haslo123\nIPv4: 192.168.1.55 IPv6: 2606:4700:4700::1111\n'
            f"Email: alice.smith@acme-corp.pl IBAN: PL61109010140000071219812874\n"
            f"CC: 4532-0151-1283-0366 PESEL: 44051401359 NIP: 526-025-09-95\n"
            f"Phone: +48 601 234 567 Firma: Polmex Sp. z o.o.\n"
            r"Win: C:\Users\alice_dev\repo\app.py Linux: /home/bob_ops/app.py"
        )
        payload = {"messages": [{"role": "user", "content": content}], "api_key": "direct-key-value"}
        masked, mapping = self.scanner.sanitize(payload)
        sanitized = masked["messages"][0]["content"]
        for canary in canaries:
            self.assertNotIn(canary, sanitized, f"Canary leaked: {canary}")
        self.assertNotIn("direct-key-value", masked["api_key"])
        self.assertEqual(restore_json(masked, mapping), payload)

        with tempfile.TemporaryDirectory() as folder:
            stats_path = Path(folder) / "dlp-stats.json"
            stats = DLPStats(stats_path)
            stats.reset()
            stats.record_request(mapping)
            raw_stats = stats_path.read_text(encoding="utf-8")
            for canary in (*canaries, "direct-key-value"):
                self.assertNotIn(canary, raw_stats)

    def test_negative_technical_patterns_produce_zero_redactions(self):
        samples = [
            'revision = "8770e1d2b8c273e4dababfaa7d30a7443005ff70"',
            'sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"',
            "def login(password: str, token: Optional[str] = None) -> bool:\n    password = None\n    token = os.getenv('API_TOKEN')",
            "Loopback 127.0.0.1, 0.0.0.0, ::1, doc 192.0.2.10 and 2001:db8::1, version v1.2.3.4",
            "Python slices: parts[::2] = words[375::375] and C++ std::vector<int>",
            "Bad IDs: PESEL 44051401350 NIP 526-025-09-99 IBAN PL00109010140000071219812874 CC 4532-0151-1283-0360",
            "Unix timestamp: 1732728000 and doc email user@example.com and icon@2x.png",
            r"System paths: C:\Users\Public\Documents and /home/root/bin and React Next.js PostgreSQL",
        ]
        for sample in samples:
            with self.subTest(sample=sample[:45]):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redactions for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_email_followed_by_sentence_punctuation_is_masked(self):
        canary = "a.kowalski" + "@" + "company-canary.pl"
        samples = [
            f"The user's email address is {canary}. Use this address only for attribution.",
            f"Contact {canary}.",
            f"Contact {canary}..",
            f"Contact {canary}.\nNext line",
            f"Contact ({canary}).",
        ]
        for sample in samples:
            with self.subTest(sample=sample[-30:]):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertNotIn(canary, masked["text"])
                self.assertEqual(list(mapping.values()), [canary])
                self.assertEqual(restore_json(masked, mapping), {"text": sample})

    def test_email_like_dotted_suffix_is_not_truncated(self):
        canary = "ops" + "@" + "company-canary.pl"
        masked, mapping = self.scanner.sanitize({"text": f"host {canary}.internal and {canary}.v2"})
        self.assertEqual(list(mapping.values()), [f"{canary}.internal"])
        self.assertIn(f"{canary}.v2", masked["text"])

    def test_email_trailing_dot_scan_latency(self):
        payload = "a" * 64 + "@" + ".".join(["b" * 63] * 200) + "." * 5000
        started = time.perf_counter()
        self.scanner.sanitize({"text": payload})
        self.assertLess(time.perf_counter() - started, 1.0)

    @staticmethod
    def _clean_code_files() -> list[Path]:
        return [
            *sorted((ROOT / "src" / "agent_dlp" / "proxy").glob("*.py")),
            *sorted((ROOT / "src" / "agent_dlp" / "stack").glob("*.py")),
            ROOT / "scripts" / "quality_gate.py",
            ROOT / "pyproject.toml",
            ROOT / "README.md",
            *sorted((ROOT / "src" / "agent_dlp" / "dlp").glob("*.py")),
        ]

    def test_clean_code_corpus_zero_false_positives(self) -> None:
        for path in self._clean_code_files():
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                masked, mapping = self.scanner.sanitize({"text": text})
                self.assertFalse(mapping, f"False positives in {path.name}")
                self.assertFalse(Scanner(Policy(scan_normalized_values=True)).detect_text(text), path.name)
                self.assertEqual(masked["text"], text)

    def test_identifier_profile_tradeoffs(self) -> None:
        """F08 study only. Keep experimental rules out of the detector registry."""
        candidates = {
            "PASSPORT": re.compile(r"(?i:\bpassport(?: number)?)[ \t]*[:=][ \t]*([A-Z][0-9]{8})\b"),
            "MRN": re.compile(r"(?i:\b(?:mrn|medical record number))[ \t]*[:=][ \t]*(H-[0-9]{6})\b"),
            "CUI": re.compile(r"(?m)^[ \t]*(CUI)[ \t]*\r?$"),
        }
        cases = [
            ("code", "NPI=⟦US_NPI:1234567893⟧"),
            ("prose", "Provider NPI: ⟦US_NPI:2345678900⟧."),
            ("code", "passport=⟦PASSPORT:A12345678⟧"),
            ("prose", "US passport number: ⟦PASSPORT:B23456789⟧."),
            ("prose", "Passport no. ⟦PASSPORT:C34567890⟧"),
            ("code", "mrn=⟦MRN:H-123456⟧"),
            ("prose", "Medical record number: ⟦MRN:H-234567⟧."),
            ("prose", "Hospital chart ID: ⟦MRN:H-345678⟧"),
            ("code", 'document = """\n⟦CUI:CUI⟧\nSynthetic report\n"""'),
            ("prose", "⟦CUI:CUI⟧\r\nSynthetic memo"),
            ("prose", "⟦CUI:CUI⟧//EXAMPLE\nSynthetic marked memo"),
            ("clean", "NPI=1234567894  # invalid checksum"),
            ("clean", "passport=A12345678  # build target alias"),
            ("clean", "mrn=H-123456  # maintenance request number"),
            ("clean", "enum UiMode {\n    GUI,\n    CUI\n}"),
            ("clean", "passport_count = mrn_count = CUI_COUNT = 0"),
            ("prose", "The passport, MRN and CUI examples are placeholders."),
        ]
        self.assertEqual(sum(format_ == "clean" for format_, _ in cases), 5)
        totals = self._profile_counts(candidates, cases)
        self.assertEqual(totals["US_NPI"], Counter(tp=2))
        for kind, pattern in candidates.items():
            with self.subTest(candidate=kind):
                self.assertEqual(totals[kind], Counter(tp=2, fp=1, fn=1, clean_hits=1))
                for path in self._clean_code_files():
                    self.assertFalse(pattern.search(path.read_text(encoding="utf-8")), path.name)
                start = time.perf_counter()
                for label in ("passport", "MRN", "CUI"):
                    self.assertFalse(pattern.search(label + " " * 100_000 + ":invalid"))
                self.assertLess(time.perf_counter() - start, 1.0)

    def _profile_counts(
        self, candidates: dict[str, re.Pattern[str]], cases: list[tuple[str, str]],
    ) -> dict[str, Counter[str]]:
        totals: dict[str, Counter[str]] = {}
        for index, (format_, marked) in enumerate(cases):
            case = accuracy.fixture(str(index), format_, marked)
            predicted = [
                accuracy.Annotation(span.start, span.end, span.kind)
                for span in self.scanner.detect_text(case.text) if span.kind == "US_NPI"
            ]
            for kind, pattern in candidates.items():
                predicted.extend(accuracy.Annotation(*m.span(1), kind) for m in pattern.finditer(case.text))
            for kind, counts in accuracy.score_spans(case.expected, predicted, overlap=False).items():
                total = totals.setdefault(kind, Counter())
                total.update(tp=counts.tp, fp=counts.fp, fn=counts.fn)
                if format_ == "clean" and counts.fp:
                    total["clean_hits"] += 1
        return totals

    def test_custom_toml_policy_deny_domains_and_allow_terms(self):
        toml_text = (
            'mask_local_usernames = false\n'
            'mask_private_ips = false\n'
            'allow_terms = ["React", "Next.js", "Acme"]\n'
            'internal_domains = ["corp.internal"]\n'
            '[deny_terms]\n'
            'ORGANIZATION = ["SecretBank", "Acme"]\n'
            'PROJECT = ["Project Apollo"]\n'
        )
        with tempfile.TemporaryDirectory() as folder:
            policy_path = Path(folder) / "dlp-policy.toml"
            policy_path.write_text(toml_text, encoding="utf-8")
            policy = load_policy(policy_path)
            scanner = Scanner(policy)
        content = (
            r"Host db.corp.internal, org SecretBank, project Project Apollo, "
            r"denied Acme and React Next.js, IP 192.168.1.55, path C:\Users\alice\repo"
        )
        masked, mapping = scanner.sanitize({"text": content})
        out = masked["text"]
        self.assertNotIn("db.corp.internal", out)
        self.assertNotIn("SecretBank", out)
        self.assertNotIn("Project Apollo", out)
        self.assertNotIn("Acme", out)
        self.assertIn("React Next.js", out)
        self.assertIn("192.168.1.55", out)
        self.assertIn("alice", out)
        self.assertEqual(restore_json(masked, mapping), {"text": content})

        # Default allow_terms must not suppress explicit deny_terms, while still suppressing Layer 4 prose NER.
        azure_scanner = Scanner(Policy(deny_terms=(("PROJECT", "Azure OpenAI"),)))
        masked_azure, map_azure = azure_scanner.sanitize({"text": "Deploy on Azure OpenAI today."})
        self.assertNotIn("Azure OpenAI", masked_azure["text"])
        self.assertEqual(list(map_azure.values()), ["Azure OpenAI"])
        self.assertEqual(
            resolve_spans("Azure OpenAI", [Span(0, 12, "ORGANIZATION", PRIO_PROSE, 0.9)], Policy().allow_terms),
            [],
        )

    def test_block_terms_precedence_secret_keys_normalized_and_literal_isolation(self) -> None:
        term = "Project Falcon"
        secret_canary = "sk-ant-blockoverlap1234567890abcdef"
        policy = Policy(
            allow_terms=frozenset({"project falcon"}),
            deny_terms=(("DENY_CAT", term),),
            block_terms=(("RESTRICTED", term), ("RESTRICTED", secret_canary)),
            scan_normalized_values=True,
        )
        scanner = Scanner(policy)
        # PRIO_BLOCK beats PRIO_SECRET, PRIO_POLICY, and allow_terms; PRIO_LITERAL still beats PRIO_BLOCK.
        resolved = resolve_spans(
            term,
            [Span(0, len(term), "SECRET", PRIO_SECRET), Span(0, len(term), "RESTRICTED", PRIO_BLOCK, action="block")],
            policy.allow_terms,
        )
        self.assertEqual((resolved[0].kind, resolved[0].action), ("RESTRICTED", "block"))
        lit_resolved = resolve_spans(
            "[REDACTED_SECRET_1]",
            [
                Span(0, 19, "RESTRICTED", PRIO_BLOCK, action="block"),
                Span(0, 19, "LITERAL", PRIO_LITERAL),
            ],
            frozenset(),
        )
        self.assertEqual((lit_resolved[0].kind, lit_resolved[0].action), ("LITERAL", "redact"))

        for payload in (
            {"messages": [{"role": "user", "content": f"Working on {term}"}]},
            {"messages": [{"role": "user", "content": f"Token {secret_canary}"}]},
            {"password": f"prefix {term}"},
            {"messages": [{"role": "user", "content": "Pro\u200bject Falcon"}]},
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(PolicyBlocked) as err:
                    scanner.sanitize(payload)
                self.assertEqual(err.exception.reason, "policy_blocked")
                self.assertNotIn(term, str(err.exception))
                self.assertEqual(scanner.vault_metrics().minted_total, 0)

        # Second call hits sanitize_cache and must still raise PolicyBlocked.
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({"messages": [{"role": "user", "content": f"Working on {term}"}]})
        # Strict preserved field raises PolicyBlocked rather than SensitiveJsonField.
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({"model": term}, strict=True)
        # Earlier secret in same request must NOT be committed when blocked later.
        with self.assertRaises(PolicyBlocked):
            scanner.sanitize({
                "messages": [
                    {"role": "user", "content": "sk-ant-uncommitted9999999999abcdef"},
                    {"role": "user", "content": f"Restricted {term}"},
                ],
            })
        self.assertEqual(scanner.vault_metrics().minted_total, 0)

    def test_media_images_allow_vs_block_across_providers_and_redos(self) -> None:
        image_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        image_uri = f"data:image/png;base64,{image_b64}"
        image_payloads = (
            ("anthropic_base64", {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": image_b64}}]}]}),
            ("anthropic_url", {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "https://img.example.invalid/a.png"}}]}]}),
            ("anthropic_file", {"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "file", "file_id": "file-123"}}]}]}),
            ("anthropic_tool_result", {"messages": [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": image_b64}}]}]}]}),
            ("openai_chat_data", {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": image_uri}}]}]}),
            ("openai_chat_url", {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://img.example.invalid/b.png"}}]}]}),
            ("openai_responses_data", {"input": [{"role": "user", "content": [{"type": "input_image", "image_url": image_uri}]}]}),
            ("openai_responses_file", {"input": [{"role": "user", "content": [{"type": "input_image", "file_id": "file-456"}]}]}),
            ("openai_responses_output", {"input": [{"type": "function_call_output", "call_id": "c1", "output": [{"type": "input_image", "image_url": "https://img.example.invalid/c.png"}]}]}),
            ("gemini_inlineData", {"contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": "image/png", "data": image_b64}}]}]}),
            ("gemini_inline_data", {"contents": [{"role": "user", "parts": [{"inline_data": {"mime_type": "image/webp", "data": image_b64}}]}]}),
            ("gemini_fileData", {"contents": [{"role": "user", "parts": [{"fileData": {"mimeType": "image/png", "fileUri": "gs://bucket/a.png"}}]}]}),
            ("gemini_nested", {"generateContentRequest": {"contents": [{"parts": [{"inlineData": {"mimeType": "image/gif", "data": image_b64}}]}]}}),
            ("b64_json", {"data": [{"b64_json": image_b64}]}),
            ("inline_data_uri", {"messages": [{"role": "user", "content": f"See {image_uri}"}]}),
            ("data_uri_secret_key", {"password": image_uri}),
        )
        default_scanner = Scanner(Policy())
        block_scanner = Scanner(Policy(media_images="block"))
        for label, payload in image_payloads:
            with self.subTest(case=label):
                sanitized, mapping = default_scanner.sanitize(payload, commit=False)
                if label == "data_uri_secret_key":
                    self.assertNotIn(image_uri, str(sanitized))
                    self.assertEqual(list(mapping.values()), [image_uri])
                else:
                    self.assertEqual(sanitized, payload)
                with self.assertRaises(MediaBlocked) as err:
                    block_scanner.sanitize(payload)
                self.assertEqual(err.exception.reason, "media_blocked")
                self.assertNotIn(image_b64, str(err.exception))
        # Tool schemas mentioning image_url and non-image PDF/audio payloads remain allowed.
        non_image_payloads = (
            {
                "tools": [{
                    "name": "fetch",
                    "input_schema": {
                        "type": "object",
                        "properties": {
                            "image_url": {"type": "string", "description": "URL"},
                            "kind": {"type": "string", "enum": ["image", "text"]},
                        },
                    },
                }],
            },
            {"messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0xLjQ="}}]}]},
            {"contents": [{"parts": [{"inlineData": {"mimeType": "audio/wav", "data": "UklGRg=="}}]}]},
        )
        for payload in non_image_payloads:
            sanitized, mapping = block_scanner.sanitize(payload, commit=False)
            self.assertEqual((sanitized, mapping), (payload, {}))
        # ReDoS linearity check on DATA_URI_IMAGE_RE.
        started = time.perf_counter()
        self.assertIsNone(DATA_URI_IMAGE_RE.search("data:image/png" + ";" * 20000))
        self.assertLess(time.perf_counter() - started, 0.2)

    def test_nip_and_pesel_require_non_alnum_boundaries_and_context(self) -> None:
        clean_samples = [
            "0123456789abcdef0123456789abcdef",
            "commit_44051401359_rev",
            "id_5260250995_hex",
            "order number 5260250995",
        ]
        for sample in clean_samples:
            with self.subTest(sample=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

        contextual = "Faktura NIP: 5260250995"
        masked_ctx, map_ctx = self.scanner.sanitize({"text": contextual})
        self.assertNotIn("5260250995", masked_ctx["text"])
        self.assertEqual(list(map_ctx.values()), ["5260250995"])
        self.assertEqual(restore_json(masked_ctx, map_ctx), {"text": contextual})

    def test_us_and_pl_structured_ids_round_trip_and_false_positives(self) -> None:
        positive_cases = [
            ("SSN: 123-45-6789", "123-45-6789", "US_SSN"),
            ("Podatkowy (ITIN): 900-70-0001", "900-70-0001", "US_ITIN"),
            ("Employer ID (EIN): 12-3456789", "12-3456789", "US_EIN"),
            ("ABA: 021000021", "021000021", "US_ABA_ROUTING"),
            ("Bank routing 121000358", "121000358", "US_ABA_ROUTING"),
            ("NPI: 1234567893", "1234567893", "US_NPI"),
            ('"npi_number": "2345678900"', "2345678900", "US_NPI"),
            ("National Provider Identifier #1234567893", "1234567893", "US_NPI"),
            ("npi No. 2345678900", "2345678900", "US_NPI"),
            ("Dowód osobisty: ABA300000", "ABA300000", "PL_ID_CARD"),
            ("Dokument: ABA 300000", "ABA 300000", "PL_ID_CARD"),
        ]
        for sample, raw_value, expected_kind in positive_cases:
            with self.subTest(positive=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertNotIn(raw_value, masked["text"])
                self.assertEqual(list(mapping.values()), [raw_value])
                self.assertTrue(any(f"[REDACTED_{expected_kind}_" in token for token in mapping))
                self.assertEqual(restore_json(masked, mapping), {"text": sample})

        clean_cases = [
            "000-45-6789 666-45-6789 123-00-6789 123-45-0000",
            "ITIN: 900-69-0001",
            "unlabeled 900-70-0001",
            "EIN: 00-1234567 EIN: 12-0000000",
            "ticket 12-3456789 build_12-3456789_ok",
            "ABA: 991000021 ABA: 021000022",
            "nanoseconds=021000021 count=121000358",
            "NPI: 1234567894 NPI: 3234567899",
            "NPI: 12345678930 NPI: 1234567893_rev NPI: 1234567893.0",
            "const npiEnabled = true; const epoch = 1234567893;",
            "provider_npi_count=1234567893 NPI\n1234567893",
            "NPI1234567893 NPI: \uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19\uff13",
            "Dowód osobisty: ABC123456",
            "code ABA300000 jira ABA-300000 id_ABA300000_rev",
        ]
        for sample in clean_cases:
            with self.subTest(clean=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_npi_check_digit_and_label_scope(self) -> None:
        for stem, check in (("123456789", 3), ("234567890", 0)):
            for digit in range(10):
                number = f"{stem}{digit}"
                with self.subTest(prefix=stem[0], digit=digit):
                    sample = {"text": f"NPI={number}", "unrelated": f"epoch={number}"}
                    masked, mapping = self.scanner.sanitize(sample)
                    self.assertEqual(list(mapping.values()), [number] if digit == check else [])
                    self.assertEqual(masked["unrelated"], sample["unrelated"])
                    self.assertEqual(restore_json(masked, mapping), sample)

    def test_redos_and_large_payload_latency_budget(self) -> None:
        adversarial = [
            "1" * 150_000,
            ":" * 80_000,
            "-----BEGIN RSA PRIVATE KEY-----\n" * 3_000,
            'password="' + ("a" * 100_000),
            'password=\\"' + ("a" * 100_000),
            'password="' + ("\\a" * 50_000),
            "redis://:" + ("a" * 100_000),
            "glc_" + ("A" * 50_000) + "===",
            "tskey-auth-" + ("A" * 50_000),
            "https://hooks.slack.com/services/T" + ("A" * 50_000),
            "123456789:AA" + ("A" * 50_000),
            ("dp.st." + ("A" * 30) + " ") * 2_000,
            "EIN: " + ("12-" * 20_000),
            "ABA: " + ("02100002" * 15_000),
            "NPI" + (" " * 100_000) + "1234567894",
            "Dowód osobisty: " + ("ABA " * 20_000),
            json.dumps([{"line": f"item_{i}", "val": i} for i in range(12_000)]),
        ]
        start = time.perf_counter()
        for blob in adversarial:
            self.scanner.sanitize({"tools": [{"type": "function", "description": blob}]})
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 1.5, f"Adversarial scan exceeded latency budget: {elapsed:.3f}s")

        clean_sources = "\n".join(
            (ROOT / name).read_text(encoding="utf-8")
            for name in (
                "src/agent_dlp/proxy/addon.py",
                "src/agent_dlp/stack/manager.py",
                "scripts/quality_gate.py",
                "src/agent_dlp/cli.py",
            )
        )
        clean_200k = (clean_sources * ((200_000 // len(clean_sources)) + 1))[:200_000]
        structured_start = time.perf_counter()
        structured_spans = _scan_structured(clean_200k)
        structured_elapsed = time.perf_counter() - structured_start
        self.assertEqual(structured_spans, [])
        self.assertLess(structured_elapsed, 0.15, f"200 KB structured scan regressed: {structured_elapsed:.3f}s")

    def test_vendor_structured_secret_patterns_positive_and_offsets(self) -> None:
        fixtures: tuple[tuple[str, str], ...] = (
            ("tailscale-auth", "tskey-auth-" + "A" * 8 + "-" + "b" * 16),
            ("tailscale-api", "tskey-api-" + "A" * 8 + "-" + "b" * 16),
            ("tailscale-client", "tskey-client-" + "A" * 8 + "-" + "b" * 16),
            ("tailscale-apikey", "tskey-apikey-" + "A" * 8 + "-" + "b" * 16),
            ("grafana-sa", "glsa_" + "A" * 32 + "_" + "a" * 8),
            ("grafana-cloud-0", "glc_" + "A" * 30 + "+/"),
            ("grafana-cloud-1", "glc_" + "A" * 30 + "+/="),
            ("grafana-cloud-2", "glc_" + "A" * 30 + "+/=="),
            ("databricks", "dapi" + "a" * 32),
            ("newrelic", "NRAK-" + "A" * 27),
            ("posthog", "phx_" + "A" * 43),
            ("groq", "gsk_" + "A" * 40),
            ("perplexity", "pplx-" + "A" * 48),
            ("xai", "xai-" + "A" * 80),
            ("replicate", "r8_" + "A" * 37),
            ("fireworks", "fw_" + "A" * 24),
            ("elevenlabs", "sk_" + "a" * 48),
            ("tavily-bare", "tvly-" + "A" * 24),
            ("tavily-dev", "tvly-dev-" + "A" * 24),
            ("tavily-prod", "tvly-prod-" + "A" * 24),
            ("gitlab-pat", "glpat-" + "A" * 20),
            ("gitlab-dt", "gldt-" + "A" * 20),
            ("gitlab-rt", "glrt-" + "A" * 20),
            ("gitlab-oas", "gloas-" + "A" * 20),
            ("gitlab-cbt", "glcbt-" + "A" * 20),
            ("gitlab-agent", "glagent-" + "A" * 20),
            ("gitlab-ft", "glft-" + "A" * 20),
            ("gitlab-imt", "glimt-" + "A" * 20),
            ("gitlab-ptt", "glptt-" + "A" * 20),
            ("gitlab-soat", "glsoat-" + "A" * 20),
            ("dockerhub", "dckr_pat_" + "A" * 27),
            ("rubygems", "rubygems_" + "a" * 48),
            ("nuget", "oy2" + "a" * 43),
            ("atlassian", "ATATT3xFfGF0" + "A" * 100),
            ("bitbucket", "ATBB" + "A" * 28),
            ("postman", "PMAK-" + "a" * 24 + "-" + "b" * 34),
            ("sentry-user", "sntrys_eyJ" + "A" * 50),
            ("sentry-org", "sntryu_" + "a" * 64),
            ("linear", "lin_api_" + "A" * 40),
            ("doppler-pt", "dp.pt." + "A" * 40),
            ("doppler-st", "dp.st." + "A" * 40),
            ("doppler-sa", "dp.sa." + "A" * 40),
            ("doppler-scim", "dp.scim." + "A" * 40),
            ("doppler-audit", "dp.audit." + "A" * 40),
            ("1password", "ops_eyJ" + "A" * 100),
            ("vault-hvs", "hvs." + "A" * 24),
            ("vault-hvb", "hvb." + "A" * 24),
            ("vault-hvr", "hvr." + "A" * 24),
            ("google-oauth", "GOCSPX-" + "A" * 28),
            ("digitalocean-pat", "dop_v1_" + "a" * 64),
            ("digitalocean-oauth", "doo_v1_" + "a" * 64),
            ("digitalocean-refresh", "dor_v1_" + "a" * 64),
            ("supabase-pat", "sbp_" + "a" * 40),
            ("supabase-secret", "sb_secret_" + "A" * 24),
            ("planetscale-tkn", "pscale_tkn_" + "A" * 32),
            ("planetscale-pw", "pscale_pw_" + "A" * 32),
            ("planetscale-oauth", "pscale_oauth_" + "A" * 32),
            ("netlify", "nfp_" + "A" * 40),
            ("fly-org", "fo1_" + "A" * 43),
            ("fly-machine", "fm2_" + "A" * 40),
            ("pulumi", "pul-" + "a" * 40),
            ("slack-xapp", "xapp-1-A0123456789-1234567890-" + "a" * 32),
            ("slack-webhook", "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 24),
            ("discord-main", "https://discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("discord-app", "https://discordapp.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("discord-ptb", "https://ptb.discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("discord-canary", "https://canary.discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 64),
            ("telegram-8", "12345678:AA" + "A" * 33),
            ("telegram-9", "123456789:AA" + "A" * 33),
            ("telegram-10", "1234567890:AA" + "A" * 33),
            ("notion", "ntn_" + "A" * 40),
            ("airtable", "pat" + "A" * 14 + "." + "a" * 64),
            ("shopify-at", "shpat_" + "a" * 32),
            ("shopify-ca", "shpca_" + "A" * 32),
            ("shopify-pa", "shppa_" + "a" * 32),
            ("shopify-ss", "shpss_" + "a" * 32),
            ("square-atp", "sq0atp-" + "A" * 22),
            ("square-csp", "sq0csp-" + "A" * 43),
        )
        allow_terms = Policy().allow_terms
        for label, token in fixtures:
            with self.subTest(vendor=label):
                bare_spans = resolve_spans(token, scan_secrets(token), allow_terms)
                self.assertEqual(len(bare_spans), 1)
                self.assertEqual((bare_spans[0].kind, bare_spans[0].start, bare_spans[0].end), ("SECRET", 0, len(token)))

                quoted = f'output="{token}"'
                quoted_spans = resolve_spans(quoted, scan_secrets(quoted), allow_terms)
                self.assertEqual(len(quoted_spans), 1)
                self.assertEqual(
                    (quoted_spans[0].kind, quoted_spans[0].start, quoted_spans[0].end),
                    ("SECRET", 8, 8 + len(token)),
                )

    def test_vendor_structured_secret_patterns_negative_and_boundaries(self) -> None:
        near_misses = (
            "glsa_" + "A" * 31 + "_" + "a" * 8,
            "glc_" + "A" * 31 + "==",
            "glc_" + "A" * 32 + "===",
            "dapi" + "a" * 31,
            "dapi" + "a" * 33,
            "xdapi" + "a" * 32,
            "DAPI" + "a" * 32,
            "NRAK-" + "A" * 26,
            "NRAK-" + "A" * 28,
            "nrak-" + "A" * 27,
            "phx_" + "A" * 42,
            "gsk_" + "A" * 39,
            "GSK_" + "A" * 40,
            "pplx-" + "A" * 47,
            "pplx-" + "A" * 49,
            "xai-" + "A" * 79,
            "prefix-xai-" + "A" * 80,
            "r8_" + "A" * 36,
            "fw_" + "A" * 19,
            "sk_" + "a" * 47,
            "tvly-" + "A" * 23,
            "glrt-" + "A" * 19,
            "prefix-glrt-" + "A" * 20,
            "GLRT-" + "A" * 20,
            "dckr_pat_" + "A" * 26,
            "rubygems_" + "a" * 47,
            "oy2" + "a" * 42,
            "ATATT3xFfGF0" + "A" * 99,
            "ATBB" + "A" * 27,
            "PMAK-" + "a" * 23 + "-" + "b" * 34,
            "PMAK-" + "a" * 24,
            "sntrys_eyJ" + "A" * 49,
            "sntryu_" + "a" * 63,
            "lin_api_" + "A" * 39,
            "dp.st." + "A" * 39,
            "foo.dp.st." + "A" * 40,
            "ops_eyJ" + "A" * 99,
            "hvb." + "A" * 23,
            "foo-hvb." + "A" * 24,
            "HVB." + "A" * 24,
            "GOCSPX-" + "A" * 27,
            "dop_v1_" + "a" * 63,
            "sbp_" + "a" * 39,
            "sb_secret_" + "A" * 19,
            "pscale_tkn_" + "A" * 31,
            "nfp_" + "A" * 39,
            "fo1_" + "A" * 42,
            "fo1_" + "A" * 44,
            "fm2_" + "A" * 39,
            "pul-" + "a" * 39,
            "prefix-pul-" + "a" * 40,
            "tskey-auth-" + "A" * 8,
            "tskey-invalid-" + "A" * 8 + "-" + "b" * 16,
            "prefix-tskey-auth-" + "A" * 8 + "-" + "b" * 16,
            "xapp-1-A0123456789-1234567890",
            "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 23,
            "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 25,
            "foo.https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 24,
            "https://discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 59,
            "https://discord.com/api/webhooks/" + "1" * 18 + "/" + "A" * 69,
            "1234567:AA" + "A" * 33,
            "12345678901:AA" + "A" * 33,
            "123456789:AA" + "A" * 32,
            "123456789:AA" + "A" * 34,
            "123456789:aa" + "A" * 33,
            "ntn_" + "A" * 39,
            "pat" + "A" * 13 + "." + "a" * 64,
            "pat" + "A" * 14 + "." + "a" * 63,
            "shpat_" + "a" * 31,
            "sq0atp-" + "A" * 21,
            "sq0atp-" + "A" * 23,
            "sq0csp-" + "A" * 42,
            "re_" + "A" * 30,
            "key-" + "a" * 32,
            "phc_" + "A" * 43,
            "secret_" + "A" * 43,
        )
        for sample in near_misses:
            with self.subTest(sample=sample[:48]):
                self.assertEqual(scan_secrets(sample), [], f"Unexpected match for: {sample}")
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_quoted_and_punctuated_secret_assignments_round_trip(self) -> None:
        pw_space = "correct horse " + "battery staple"
        pw_punct = "xK9)mP2" + "!qR7"
        pw_semi = "a;b_fixture_" + "12345"
        pw_paren = "MyFixture" + "(2026)!"
        mod_val = "Fixture-" + "89Ab)Cd;72(Ef"
        cases = [
            f'password = "{pw_space}"',
            f'password = "{pw_punct}"',
            f'password = "{pw_semi}"',
            f"password = '{pw_paren}'",
            f'password = "{pw_paren}"',
            f'access_token = "{mod_val}"',
        ]
        values = [pw_space, pw_punct, pw_semi, pw_paren, mod_val]
        for line in cases:
            with self.subTest(line=line):
                masked, mapping = self.scanner.sanitize({"text": line})
                out = masked["text"]
                self.assertTrue(mapping, f"Missed fixture in: {line}")
                for item in values:
                    self.assertNotIn(item, out)
                self.assertIn("[REDACTED_SECRET_", out)
                self.assertEqual(out.count('"'), line.count('"'))
                self.assertEqual(out.count("'"), line.count("'"))
                self.assertEqual(restore_json(masked, mapping), {"text": line})

    def test_embedded_json_masks_secret_keys_and_preserves_formatting(self) -> None:
        raw_compact = '{"output":"{\\"password\\":\\"s3cr3t\\"}"}'
        payload = json.loads(raw_compact)
        masked, mapping = self.scanner.sanitize(payload)
        self.assertEqual(list(mapping.values()), ["s3cr3t"])
        self.assertNotIn("s3cr3t", masked["output"])
        self.assertIn("[REDACTED_SECRET_", masked["output"])
        self.assertEqual(restore_json(masked, mapping), payload)

        pretty_clean = '{\n  "service": "worker",\n  "retries": 3,\n  "enabled": true\n}'
        clean_masked, clean_mapping = self.scanner.sanitize({"output": pretty_clean})
        self.assertEqual(clean_mapping, {})
        self.assertEqual(clean_masked["output"], pretty_clean)

        pretty_secret = '{\n  "host": "db.internal",\n  "password":  "s3cr3t-pw",\n  "port": 5432\n}'
        pm, pm_map = self.scanner.sanitize({"output": pretty_secret})
        self.assertEqual(list(pm_map.values()), ["s3cr3t-pw"])
        self.assertIn('  "password":  "[REDACTED_SECRET_', pm["output"])
        self.assertIn('  "port": 5432\n', pm["output"])
        self.assertEqual(restore_json(pm, pm_map), {"output": pretty_secret})

        # Compatible mode masks secret-looking embedded keys.
        sk_tok = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90"
        km, km_map = self.scanner.sanitize({"output": json.dumps({sk_tok: 1})})
        self.assertEqual(list(km_map.values()), [sk_tok])
        self.assertNotIn(sk_tok, km["output"])
        self.assertEqual(restore_json(km, km_map), {"output": json.dumps({sk_tok: 1})})

        # Hybrid walk preserves labeled raw context (US_NPI) alongside SECRET_KEYS, .pgpass, and .netrc.
        combo = {"output": '{"npi_number":"2345678900","password":"pw"}'}
        cm, cm_map = self.scanner.sanitize(combo)
        self.assertEqual(set(cm_map.values()), {"2345678900", "pw"})
        self.assertIn("[REDACTED_US_NPI_", cm["output"])
        self.assertIn("[REDACTED_SECRET_", cm["output"])
        self.assertEqual(restore_json(cm, cm_map), combo)

        pg_payload = {"output": '{"pg":"db.invalid:5432:appdb:pguser:PgPass42"}'}
        pgm, pgm_map = self.scanner.sanitize(pg_payload)
        self.assertEqual(list(pgm_map.values()), ["PgPass42"])
        self.assertEqual(restore_json(pgm, pgm_map), pg_payload)

        netrc_payload = {"output": '{"cfg":"machine api.invalid login deploy password Netrc42"}'}
        nm, nm_map = self.scanner.sanitize(netrc_payload)
        self.assertEqual(list(nm_map.values()), ["Netrc42"])
        self.assertEqual(restore_json(nm, nm_map), netrc_payload)

    def test_fenced_json_and_nested_depth_limits(self) -> None:
        md_secret = 'Result:\n```json\n{\n  "password": "fence-pw"\n}\n```\nDone.'
        masked, mapping = self.scanner.sanitize({"output": md_secret})
        self.assertEqual(list(mapping.values()), ["fence-pw"])
        self.assertNotIn("fence-pw", masked["output"])
        self.assertEqual(restore_json(masked, mapping), {"output": md_secret})

        md_clean = 'Doc:\n```json\n{\n  "ok": true\n}\n```\nEnd.'
        cm, cm_map = self.scanner.sanitize({"output": md_clean})
        self.assertEqual(cm_map, {})
        self.assertEqual(cm["output"], md_clean)

        # Malformed and unclosed fences fall back to plain-text scanning.
        pw = "fallback-pw-99"
        md_bad = f'```json\n{{not json password="{pw}"\n```'
        bm, bm_map = self.scanner.sanitize({"output": md_bad})
        self.assertEqual(list(bm_map.values()), [pw])
        self.assertEqual(restore_json(bm, bm_map), {"output": md_bad})

        md_open = f'```json\npassword="{pw}"'
        om, om_map = self.scanner.sanitize({"output": md_open})
        self.assertEqual(list(om_map.values()), [pw])
        self.assertEqual(restore_json(om, om_map), {"output": md_open})

        # Depth 8 inspects innermost SECRET_KEYS; depth 9 falls back cleanly.
        inner_ok = '{"password":"pw"}'
        nested_ok = inner_ok
        for _ in range(7):
            nested_ok = json.dumps({"nested": nested_ok})
        ok_masked, ok_map = self.scanner.sanitize({"output": nested_ok})
        self.assertEqual(list(ok_map.values()), ["pw"])
        self.assertNotIn('"pw"', ok_masked["output"])

        nested_deep = inner_ok
        for _ in range(8):
            nested_deep = json.dumps({"nested": nested_deep})
        deep_masked, deep_map = self.scanner.sanitize({"output": nested_deep})
        self.assertEqual(deep_map, {})
        self.assertIn("pw", deep_masked["output"])

    def test_embedded_json_malformed_and_budgets_fail_safe(self) -> None:
        from agent_dlp.dlp import embedded

        pw = "bad-json-pw-42"
        for sample in (
            f'{{bad password="{pw}"',
            f'{{"a": NaN, "password": "{pw}"}}',
            f'{{"a": Infinity, "password": "{pw}"}}',
            "{" + '"a":' * 70 + "1" + "}" * 70,
            '"bare-string"',
            "   ",
        ):
            with self.subTest(sample=sample[:32]):
                masked, _ = self.scanner.sanitize({"output": sample})
                self.assertIsInstance(masked["output"], str)

        self.assertFalse(embedded.looks_like_json_container("   "))
        self.assertFalse(embedded.looks_like_json_container("plain text"))
        self.assertFalse(embedded.looks_like_json_container("{mismatched]"))
        self.assertEqual(embedded.find_json_fences("```json\n{}\n```", 0), [])

        budget_bytes = embedded.EmbeddedJsonBudget(max_bytes=8)
        self.assertIsNone(embedded.transform_embedded_json('{"password":"long"}', depth=0, budget=budget_bytes))
        budget_utf8 = embedded.EmbeddedJsonBudget(max_bytes=12)
        self.assertIsNone(embedded.transform_embedded_json('{"k":"żółć"}', depth=0, budget=budget_utf8))
        budget_nodes = embedded.EmbeddedJsonBudget(max_nodes=2)
        self.assertIsNone(embedded.transform_embedded_json('{"password":"a","b":2}', depth=0, budget=budget_nodes))
        budget_struct = embedded.EmbeddedJsonBudget(max_struct_depth=2)
        self.assertIsNone(embedded.transform_embedded_json('{"password":{"b":{"c":1}}}', depth=0, budget=budget_struct))

        fence_budget = embedded.EmbeddedJsonBudget(max_blocks=1)
        two_fences = '```json\n{"a":1}\n```\n```json\n{"b":2}\n```'
        self.assertEqual(embedded.find_json_fences(two_fences, 1), [(8, 16)])
        self.assertIsNotNone(embedded.transform_fenced_json(two_fences, depth=0, budget=fence_budget))
        self.assertIsNone(embedded.transform_fenced_json(two_fences, depth=0, budget=fence_budget))

    def test_embedded_json_strict_and_block_policies(self) -> None:
        sk_tok = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90"
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": json.dumps({sk_tok: 1})}, strict=True)
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": '{"password": 123456}'}, strict=True)
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": '```json\n{"password": 123456}\n```'}, strict=True)
        with self.assertRaises(SensitiveJsonField):
            self.scanner.sanitize({"output": json.dumps({"nested": '{"password": 123456}'})}, strict=True)
        # Strict passes when embedded JSON has no sensitive keys or numeric SECRET_KEYS.
        safe = {"output": '{"password": "secret-string"}'}
        masked, mapping = self.scanner.sanitize(safe, strict=True)
        self.assertEqual(list(mapping.values()), ["secret-string"])
        self.assertEqual(restore_json(masked, mapping), safe)

        block_scanner = Scanner(Policy(block_terms=(("FORBIDDEN", "ProjectObsidian"),)))
        with self.assertRaises(PolicyBlocked):
            block_scanner.sanitize({"output": '{"note": "ProjectObsidian"}'})
        with self.assertRaises(PolicyBlocked):
            block_scanner.sanitize({"output": '{"ProjectObsidian": "x"}'}, strict=True)

        media_scanner = Scanner(Policy(media_images="block"))
        with self.assertRaises(MediaBlocked):
            media_scanner.sanitize({"output": '{"img": "data:image/png;base64,iVBORw0KGgo="}'})

    def test_embedded_json_round_trip_across_fields_and_escapes(self) -> None:
        values = (
            ("plain", "fixture-plain-value-42"),
            ("quote", 'fixture "quoted" value'),
            ("backslash", r"fixture\backslash\value"),
            ("newline", "fixture-line-1\nfixture-line-2"),
            ("unicode", 'zażółć "quoted" \\ path\nline2'),
        )
        for field in ("input", "arguments", "text"):
            for label, value in values:
                with self.subTest(field=field, label=label):
                    inner = {"api_key": value}
                    payload = {field: json.dumps(inner, ensure_ascii=False)}
                    masked, mapping = self.scanner.sanitize(payload, commit=False)
                    self.assertTrue(mapping)
                    self.assertNotIn(value, json.dumps(masked, ensure_ascii=False))
                    self.assertNotIn(json.dumps(value, ensure_ascii=False)[1:-1], masked[field])
                    restored = restore_json(masked, mapping)
                    self.assertEqual(json.loads(restored[field]), inner)

        # Placeholder minted from embedded JSON in `input` must restore cleanly in every field shape.
        secret = 'zażółć "quoted" \\ path\nline2'
        _, mapping = self.scanner.sanitize({"input": json.dumps({"api_key": secret})}, commit=False)
        (token,) = mapping.keys()
        self.assertEqual(mapping[token], secret)
        cross = {
            "content": f"seen {token}",
            "tool_use": {"input": {"api_key": token}},
            "arguments": json.dumps({"api_key": token}),
            "nested": json.dumps({"inner": json.dumps({"api_key": token})}),
            "pretty": '{\n  "keep": 1,\n  "api_key": "' + token + '"\n}',
        }
        restored_cross = restore_json(cross, mapping)
        self.assertEqual(restored_cross["content"], f"seen {secret}")
        self.assertEqual(restored_cross["tool_use"]["input"]["api_key"], secret)
        self.assertEqual(json.loads(restored_cross["arguments"]), {"api_key": secret})
        self.assertEqual(json.loads(json.loads(restored_cross["nested"])["inner"]), {"api_key": secret})
        self.assertEqual(json.loads(restored_cross["pretty"]), {"keep": 1, "api_key": secret})
        self.assertIn('\n  "keep": 1,\n', restored_cross["pretty"])

        # Clean formatted embedded JSON stays byte-for-byte identical.
        clean = {"input": '{\n  "status": "ok",\n  "count": 2\n}'}
        self.assertEqual(restore_json(clean, mapping), clean)

        # OutputBudget must reject oversized restored embedded JSON tokens and preserve literal tokens.
        from agent_dlp.dlp.sse import OutputLimit, output_budget

        with output_budget(16), self.assertRaises(OutputLimit):
            restore_json({"input": json.dumps({"api_key": token})}, {token: 'x"' * 20})
        fenced = f'note\n```json\n{{"api_key": "{token}"}}\n```\ntail'
        restored_fenced = restore_json({"input": fenced}, mapping)["input"]
        self.assertIn(json.dumps(secret, ensure_ascii=False), restored_fenced)
        self.assertTrue(restored_fenced.startswith("note\n```json\n"))
        self.assertTrue(restored_fenced.endswith("\n```\ntail"))

    def test_audit_006_core_findings_2_3_4_7(self) -> None:
        import base64
        import hashlib
        from agent_dlp.dlp.engine import RequestScanTelemetry

        # Finding 2: Private keys split across JSON string arrays and notebook source lines.
        key_lines = [
            "-----BEGIN " + "RSA PRIVATE KEY-----",
            *[
                base64.b64encode(
                    hashlib.sha256(f"pem-a-{i}".encode()).digest() + hashlib.sha256(f"pem-b-{i}".encode()).digest()[:16],
                ).decode()
                for i in range(6)
            ],
            "-----END RSA PRIVATE KEY-----",
        ]
        for label, payload_obj in (
            ("line_array", {"lines": key_lines}),
            ("notebook", {"cells": [{"cell_type": "code", "source": [f"{line}\n" for line in key_lines]}]}),
        ):
            with self.subTest(finding2=label):
                raw = json.dumps(payload_obj)
                masked, mapping = self.scanner.sanitize({"messages": [{"role": "user", "content": raw}]}, commit=False)
                out = masked["messages"][0]["content"]
                for body_line in key_lines[1:-1]:
                    self.assertNotIn(body_line, out)
                self.assertEqual(json.loads(restore_json(masked, mapping)["messages"][0]["content"]), payload_obj)

        # Finding 3: Common names (DB_PASS, REDIS_AUTH, SECRET_KEY_BASE, ENCRYPTION_KEY, JWT_SIGNING_KEY) & suffixes.
        val = "Zx9kQw72LmPqaa"
        for name in (
            "DB_PASS", "SMTP_PASS", "REDIS_AUTH", "SECRET_KEY_BASE", "ENCRYPTION_KEY",
            "JWT_SIGNING_KEY", "DB_PASSWORD_PROD", "password_old", "OPENAI_API_KEY_2",
        ):
            with self.subTest(finding3_pos=name):
                masked, _ = self.scanner.sanitize({"text": f"{name}={val}\nPORT=1\n"}, commit=False)
                self.assertNotIn(val, masked["text"])
        for clean in (
            "PASSWORD_FILE=/etc/passwd", "TOKEN_TTL=3600", "API_KEY_HEADER=X-Api-Key",
            'DB_PASS="true"', 'REDIS_AUTH="disabled"', 'auth="basic"',
        ):
            with self.subTest(finding3_neg=clean):
                masked, mapping = self.scanner.sanitize({"text": clean}, commit=False)
                self.assertEqual(masked["text"], clean)
                self.assertEqual(mapping, {})

        # Finding 4: Secret appearing before its label in the same request is masked in both places with same token.
        pw = "Zx9!kQw72Lm"
        fresh = Scanner()
        masked, mapping = fresh.sanitize({
            "messages": [
                {"role": "user", "content": f"log: connecting with {pw} now"},
                {"role": "user", "content": f"password={pw}"},
            ],
        }, commit=False)
        self.assertNotIn(pw, masked["messages"][0]["content"])
        self.assertNotIn(pw, masked["messages"][1]["content"])
        self.assertEqual(len(mapping), 1)

        # Finding 7: >64 old fenced JSON blocks still leave budget for newest fenced JSON blocks & count skips.
        old = '```json\n{"key": "a"}\n```\n'
        new = '```json\n{"password": {"current": "hunter-Blue-22x"}}\n```'
        telemetry = RequestScanTelemetry()
        masked7, _ = Scanner().sanitize({
            "messages": [
                {"role": "user", "content": old * 64},
                {"role": "user", "content": new},
            ],
        }, commit=False, telemetry=telemetry)
        self.assertNotIn("hunter-Blue-22x", masked7["messages"][1]["content"])
        self.assertGreaterEqual(telemetry.embedded_json_skipped, 1)

    def test_audit_006_precision_and_performance_14_15_16_17(self) -> None:
        import base64
        import hashlib
        import time
        import tracemalloc

        # Finding 14: Diff timestamps, Unix epochs, and numeric offsets are not masked as phone numbers.
        for clean_line in (
            "+2024-01-16 14:02:11 job ok",
            "+1700000000",
            "offset +1234567890 bytes",
            "+192.0.2.100",
        ):
            with self.subTest(finding14_neg=clean_line):
                masked, mapping = self.scanner.sanitize({"text": clean_line}, commit=False)
                self.assertEqual(masked["text"], clean_line)
                self.assertEqual(mapping, {})
        for phone in ("+1 202 555 0135", "+48 601 234 567", "+44 7700 900123", "+1 (202) 555-0100"):
            with self.subTest(finding14_pos=phone):
                masked, _ = self.scanner.sanitize({"text": phone}, commit=False)
                self.assertNotIn(phone, masked["text"])

        # Finding 15: >64 known secrets (and >200 prefix-trie path) avoid 300+ MB window allocation.
        from agent_dlp.dlp.known import KnownSecrets

        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#"
        secrets_list = [
            "".join(alphabet[b % len(alphabet)] for b in hashlib.sha256(f"secret-{i}".encode()).digest()[:16])
            for i in range(240)
        ]
        ks = KnownSecrets(secrets_list)
        haystack = ("ordinary log line without secrets\n" * 6000) + secrets_list[120]
        tracemalloc.start()
        try:
            spans = ks.find_cached(haystack)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual([haystack[s.start:s.end] for s in spans], [secrets_list[120]])
        self.assertLess(peak, 5 * 1024 * 1024)

        # Finding 16: internal_domains is linear on long dotted runs.
        dom_scanner = Scanner(Policy(internal_domains=("corp.example",)))
        t0 = time.perf_counter()
        dom_out, _ = dom_scanner.sanitize({"text": "a." * 20_000 + "db.corp.example"}, commit=False)
        self.assertLess(time.perf_counter() - t0, 0.5)
        self.assertNotIn("corp.example", dom_out["text"])

        # Finding 17: wrapped binary base64 is linear when scan_encoded_values=True.
        binary_sample = bytes((idx * 73 + 19) % 256 for idx in range(57 * 3000))
        blob = base64.b64encode(binary_sample).decode()
        wrapped = "\n".join(blob[i:i + 76] for i in range(0, len(blob), 76))
        enc_scanner = Scanner(Policy(scan_encoded_values=True))
        t1 = time.perf_counter()
        enc_scanner.sanitize({"text": wrapped}, commit=False)
        self.assertLess(time.perf_counter() - t1, 1.0)

    def test_cli_flags_pgpass_and_netrc_detectors(self) -> None:
        long_pw = "Fixture" + "Long42"
        key_val = "Fixture" + "Key42"
        tok_val = "tok_" + "abc12345"
        pass_val = "My" + "Secret1"
        tok_eq = "mysecret" + "value"
        positives = [
            ("mysql -u root -pFixturePass42 appdb", "FixturePass42"),
            ("mariadb -p'Quoted Pass 42' appdb", "Quoted Pass 42"),
            ('mysqldump -u admin -p"DbDump42!" store', "DbDump42!"),
            ("sshpass -p FixtureSsh42 ssh deploy@db.invalid", "FixtureSsh42"),
            ("sshpass -pFixtureSsh42 ssh deploy@db.invalid", "FixtureSsh42"),
            ("redis-cli -h 10.0.0.5 -a FixtureRedis42", "FixtureRedis42"),
            ("mongosh -u app -p FixtureMongo42", "FixtureMongo42"),
            ("sqlcmd -S db.invalid -U sa -P FixtureSql42", "FixtureSql42"),
            (f"tool --password={long_pw} --verbose", long_pw),
            (f"tool --password {long_pw}", long_pw),
            (f"tool --api-key={key_val}", key_val),
            (f"tool --token {tok_val}", tok_val),
            (f"tool --pass {pass_val}", pass_val),
            (f"tool --token={tok_eq}", tok_eq),
            ("db.invalid:5432:appdb:pguser:FixturePgPass42", "FixturePgPass42"),
            ("*:5432:*:pguser:escaped\\:pass\\\\word", "escaped\\:pass\\\\word"),
            ("machine api.invalid login deploy password FixtureNetrc42", "FixtureNetrc42"),
            ("machine api.invalid\n  login deploy\n  account main\n  password FixtureNetrc42", "FixtureNetrc42"),
            ("default\nlogin deploy\npassword 'Fixture Def 42'", "Fixture Def 42"),
        ]
        for text, secret in positives:
            with self.subTest(case=text):
                spans = scan_secrets(text)
                matched = [text[s.start:s.end] for s in spans if s.kind == "SECRET"]
                self.assertIn(secret, matched, f"Missed {secret!r} in {text!r}: {matched}")

        negatives = [
            "mysql -u root -p appdb",
            "sqlcmd -S db.invalid -U sa -p lowercase",
            "Pass --password when connecting to the database.",
            "Provide --token carefully in production.",
            "tool --password $DB_PASSWORD",
            "tool --password <your_password>",
            "tool --password changeme",
            "tool --password --other-flag",
            "2026-12-24T10:20:30:info:completed",
            "12:34:56:foo:bar",
            "db.invalid:0:appdb:pguser:FixturePgPass42",
            "db.invalid:65536:appdb:pguser:FixturePgPass42",
            "db.invalid:05:appdb:pguser:FixturePgPass42",
            "db.invalid:5432:appdb:pguser:example",
            "machine api.invalid login deploy password changeme",
            "machine api.invalid password secret login deploy",
        ]
        for text in negatives:
            with self.subTest(negative=text):
                self.assertEqual(scan_secrets(text), [], f"False positive in {text!r}")

    def test_cmp001_redos_and_inspect_embedded_json(self) -> None:
        adversarial = [
            "mysql " * 10_000,
            "--password " * 10_000,
            "a:5432:b:c:" + "x" * 50_000,
            "machine a login b " * 5_000,
            "```json\n" * 5_000,
            "[" * 2_000 + "]" * 2_000,
        ]
        start = time.perf_counter()
        for blob in adversarial:
            self.scanner.sanitize({"output": blob})
        self.assertLess(time.perf_counter() - start, 2.0)

        payload = '{"output":"{\\"password\\":\\"inspect-pw-42\\"}"}'
        exit_code, out, err = self._run_inspect_cli(["--stdin", "--json"], payload)
        self.assertEqual(exit_code, 0, err)
        data = json.loads(out)
        self.assertTrue(data["transformed"])
        self.assertFalse(data["blocked"])
        self.assertEqual(data["categories"], {"SECRET": 1})
        self.assertNotIn("inspect-pw-42", out)
        self.assertIn("[REDACTED_SECRET_", data["transformed_request"]["output"])

    def _run_inspect_cli(self, args: list[str], stdin_text: str) -> tuple[int, str, str]:
        stdout = StringIO()
        stderr = StringIO()
        fake_stdin = SimpleNamespace(buffer=BytesIO(stdin_text.encode("utf-8")))
        with patch.object(sys, "stdin", fake_stdin), redirect_stdout(stdout), redirect_stderr(stderr):
            code = agent_dlp.main(["inspect", *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_uri_passwords_escaped_json_and_api_key_headers(self) -> None:
        redis_val = "my_redis_" + "fixture_pass"
        pct_val = "%40utoFixture" + "Pass123"
        uri_paren = "Pass(2026)" + "!"
        esc_pw = "my_escaped_json_" + "fixture_123"
        esc_space = "correct horse; " + "(2026)"
        esc_tok = "Fixture" + "89AbCd72Ef34"
        bearer_val = "BearerFixture" + "Value98765"
        hex_val = "0123456789abcdef" * 2
        positive_cases = [
            (f"redis://:{redis_val}@db.internal:6379/0", redis_val),
            (f"postgres://admin:{pct_val}@db.internal:5432/prod", pct_val),
            (f"postgres://admin:{uri_paren}@db.internal:5432/prod", uri_paren),
            (rf'{{\"password\": \"{esc_pw}\"}}', esc_pw),
            (rf'{{\"password\": \"{esc_space}\"}}', esc_space),
            (rf'{{\"access_token\": \"{esc_tok}\"}}', esc_tok),
            (rf'{{\"Authorization\": \"Bearer {bearer_val}\"}}', bearer_val),
            (f'curl -H "x-api-key: {hex_val}"', hex_val),
            (f"curl -H 'api-key: {hex_val}'", hex_val),
            (rf'curl -H \"x-api-key: {hex_val}\"', hex_val),
        ]
        for text, *expected_values in positive_cases:
            with self.subTest(text=text):
                masked, mapping = self.scanner.sanitize({"text": text})
                for expected in expected_values:
                    self.assertNotIn(expected, masked["text"])
                self.assertEqual(list(mapping.values()), expected_values)
                self.assertEqual(masked["text"].count('"'), text.count('"'))
                self.assertEqual(masked["text"].count("'"), text.count("'"))
                self.assertEqual(restore_json(masked, mapping), {"text": text})

        hdr_a = "direct-header-" + "fixture"
        hdr_b = "direct-azure-" + "fixture"
        header_payload = {"x-api-key": hdr_a, "api-key": hdr_b}
        masked_hdr, map_hdr = self.scanner.sanitize(header_payload)
        self.assertEqual(set(map_hdr.values()), {hdr_a, hdr_b})
        self.assertEqual(restore_json(masked_hdr, map_hdr), header_payload)

    def test_assignment_and_uri_false_positive_controls(self) -> None:
        safe_samples = [
            "password = get_secret()",
            'password = "%DB_PASSWORD%"',
            'password = f"hello {x}"',
            'password = ""',
            'password = "placeholder"',
            "postgres://admin:%DB_PASS%@example.com:5432/prod",
            'curl -H "x-api-key: $ANTHROPIC_API_KEY"',
        ]
        for sample in safe_samples:
            with self.subTest(sample=sample):
                masked, mapping = self.scanner.sanitize({"text": sample})
                self.assertEqual(mapping, {}, f"Unexpected redaction for: {sample}")
                self.assertEqual(masked["text"], sample)

    def test_cache_stores_no_raw_secrets_and_isolates_prefixes(self) -> None:
        payload = {"text": "Key: sk-test1234567890abcdefghij"}
        masked_a, map_a = self.scanner.sanitize(payload)
        masked_b, map_b = self.scanner.sanitize(payload)
        other_scanner = Scanner(Policy())
        masked_c, map_c = other_scanner.sanitize(payload)
        self.assertEqual(masked_a, masked_b)
        self.assertEqual(map_a, map_b)
        self.assertNotEqual(masked_a["text"], masked_c["text"])
        self.assertEqual(restore_json(masked_a, map_a), payload)
        self.assertEqual(restore_json(masked_b, map_b), payload)
        self.assertEqual(restore_json(masked_c, map_c), payload)
        cache_dump = repr(list(self.scanner.sanitize_cache.values()))
        self.assertNotIn("sk-test1234567890abcdefghij", cache_dump)

    def test_literal_placeholder_in_client_input_cannot_dereference_session_vault(self) -> None:
        secret = "sk-test9999999999abcdefghij"
        masked_turn1, map_turn1 = self.scanner.sanitize({"text": secret})
        p1 = masked_turn1["text"]
        self.assertEqual(map_turn1, {p1: secret})

        turn2_payload = {"text": f"Untrusted literal {p1}", "nested": [p1]}
        masked_turn2, map_turn2 = self.scanner.sanitize(turn2_payload)
        self.assertNotIn(p1, json.dumps(masked_turn2))
        (p2,) = list(map_turn2)
        self.assertTrue(p2.startswith("[REDACTED_LITERAL_"))
        self.assertEqual(map_turn2[p2], p1)

        snap_map, snap_keys, snap_max = self.scanner.restoration_snapshot(map_turn2)
        self.assertEqual(snap_map[p1], secret)
        self.assertEqual(snap_map[p2], p1)

        restored_doc = restore_json(
            {"text": masked_turn2["text"], "arguments": json.dumps({"literal": p2})},
            snap_map,
        )
        self.assertEqual(restored_doc["text"], f"Untrusted literal {p1}")
        self.assertEqual(json.loads(restored_doc["arguments"]), {"literal": p1})
        self.assertNotIn(secret, json.dumps(restored_doc))

        sse_wire = encode_sse([
            (None, {"type": "response.output_text.delta", "delta": f"Echo {p2[:16]}"}),
            (None, {"type": "response.output_text.delta", "delta": p2[16:]}),
            (None, "[DONE]"),
        ])
        stream = SSE(snap_map, sorted_keys=snap_keys, max_key_len=snap_max)
        sse_out = (stream(sse_wire) + stream(b"")).decode("utf-8")
        self.assertIn(p1, sse_out)
        self.assertNotIn(secret, sse_out)

    def test_prose_segmenter_excludes_code_blocks_diffs_and_numbered_files(self):
        doc = (
            "Jan Kowalski sent a message.\n"
            "```python\ndef helper(x):\n    return x[::2]\n```\n"
            "Use `OrderedDict` here.\n"
        )
        segments = [doc[s:e] for s, e in extract_prose_segments(doc)]
        joined = "\n".join(segments)
        self.assertIn("Jan Kowalski sent a message.", joined)
        self.assertNotIn("def helper", joined)
        self.assertNotIn("OrderedDict", joined)
        self.assertEqual(extract_prose_segments('{"a": 1, "b": 2}'), [])
        self.assertEqual(extract_prose_segments("1: import os\n2: import re\n3: x = 1\n"), [])
        self.assertEqual(extract_prose_segments("diff --git a/x.py b/x.py\n@@ -1 +1 @@\n-old\n+new"), [])


class CredentialCoverageTests(unittest.TestCase):
    """Credentials and identifiers that must be masked in every common spelling."""

    VALUE = "Tr0ub4dorZeta9"

    def setUp(self) -> None:
        self.scanner = Scanner(Policy())

    def _masked(self, payload: Any, *leaked: str) -> dict[str, str]:
        clean, mapping = self.scanner.sanitize(payload, commit=False)
        for value in leaked:
            self.assertNotIn(value, json.dumps(clean, ensure_ascii=False))
        self.assertEqual(restore_json(clean, mapping), payload)
        return mapping

    def test_rejected_assignment_does_not_hide_the_next_one(self) -> None:
        for text in (
            f'token = dict(access_token="{self.VALUE}")', f"password=$NAME&password={self.VALUE}",
            f"password: None, password: {self.VALUE}",
        ):
            with self.subTest(text=text):
                self._masked({"input": text}, self.VALUE)

    def test_ambiguous_names_need_a_random_value(self) -> None:
        for name in ("token", "pwd", "credentials", "csrfToken"):
            for value, masked in ((self.VALUE, True), ("next-page", False), ("/srv/App2Go-v3b", False)):
                for item in (value, [value], {"value": value}):
                    payload = {"messages": [{"content": [{"type": "tool_use", "name": "x", "input": {name: item}}]}]}
                    with self.subTest(name=name, item=item):
                        self.assertEqual(bool(self._masked(payload, *([value] if masked else []))), masked)
        self._masked({"content": [{"type": "tool_use", "name": "x", "input": {"password": {"token": "ordinary"}}}]}, "ordinary")

    def test_terminal_codes_separate_words_for_every_layer(self) -> None:
        scanner = Scanner(Policy(deny_terms=(("PROJECT", "Northwind"),)))
        for code in ("\x1b[32m", "\\x1b[1;31m", "\\u001b[0m"):
            text = f"{code}Northwind{code} {code}10.43.12.7{code} password={code}{self.VALUE}{code}"
            clean, mapping = scanner.sanitize({"content": text}, commit=False)
            with self.subTest(code=code):
                self.assertEqual(sorted(mapping.values()), ["10.43.12.7", "Northwind", self.VALUE])
                self.assertEqual(restore_json(clean, mapping), {"content": text})

    def test_name_and_value_fields_in_tool_arguments(self) -> None:
        from agent_dlp.hooks.adapters import DEFAULT_HOOK_REGISTRY
        from agent_dlp.hooks.engine import evaluate_event
        from agent_dlp.hooks.types import HookMode

        adapter = DEFAULT_HOOK_REGISTRY.get("claude-code")
        for name, value, masked in (
            ("DB_PASSWORD", self.VALUE, True), ("GITHUB_TOKEN", self.VALUE, True),
            ("NEXT_TOKEN", "next-page", False), ("LOG_LEVEL", self.VALUE, False),
        ):
            arguments = {"env": [{"value": value, "name": name}]}
            payload = {"messages": [{"content": [{"type": "tool_use", "name": "x", "input": arguments}]}]}
            event = adapter.parse_event({"hook_event_name": "PreToolUse", "tool_name": "x", "tool_input": arguments})
            action = evaluate_event(self.scanner, adapter, event, mode=HookMode.ENFORCE).enforced_action
            with self.subTest(name=name):
                self.assertEqual(bool(self._masked(payload, *([value] if masked else []))), masked)
                self.assertEqual(action == "deny", masked)

    def test_repeated_credential_names_scan_in_linear_time(self) -> None:
        from agent_dlp.dlp.secrets import scan_secrets

        for unit in ("&token=a", "password=", "set('password','", "password or ", "curl -u a", "name: password\n", "docker login ", "A" * 20 + "\n"):
            text = unit * (200_000 // len(unit)) + "-----END PRIVATE KEY-----"
            started = time.process_time()
            scan_secrets(text)
            with self.subTest(unit=unit):
                self.assertLess(time.process_time() - started, 5)

    @staticmethod
    def _synthetic_pem(character: str, newline: str) -> str:
        # Construct the delimiters at runtime so source scans see no PEM block.
        label = "PRIVATE KEY"
        return newline.join((f"-----BEGIN {label}-----", character * 64, f"-----END {label}-----", ""))

    def test_numbered_json_private_key_round_trip(self) -> None:
        for separator in ("\t", "\u2192"):
            for newline in ("\n", "\r\n"):
                key = self._synthetic_pem("A", newline)
                line = '  "private_key": ' + json.dumps(key) + ","
                text = f"1{separator}{{\n   2{separator}{line}\n3{separator}\"active\":true\n4{separator}}}\nnotice"
                mapping = self._masked({"content": text}, "A" * 64)
                self.assertTrue(list(mapping.values()) == [key])

    def test_numbered_json_private_key_non_matches(self) -> None:
        value = self._synthetic_pem("B", r"\n")
        for prefix in ("", "step2\u2192", "1234567\t", "1\t" + " " * 100000):
            text = prefix + '"private_key": "' + value + '"'
            mapping = self._masked({"content": text}, "B" * 64)
            self.assertTrue(all("\n" not in item for item in mapping.values()))
        malformed = value.replace("B" * 64, "B" * 63 + "!")
        self._masked({"content": '1\t"private_key": "' + malformed + '"'}, "B" * 63)
        clean = '1\t  "private_key": null,\n2\t  "description": "example"'
        self.assertFalse(self._masked({"content": clean}))

    def test_numbered_read_assignment_boundaries(self) -> None:
        for name in ("DB_PASSWORD", "SMTP_PASSWORD", "access_token"):
            for prefix in ("1\u2192", "  123456\u2192", "header\r\n  42 \u2192"):
                text = f"{prefix}{name}={self.VALUE}\n"
                mapping = self._masked({"content": [{"type": "tool_result", "content": text}]}, self.VALUE)
                self.assertEqual(list(mapping.values()), [self.VALUE])
        for clean in ("step1\u2192password=label", "node\u2192password=label", "1\u2192password=getpass()",
                      "2\u2192DB_PASSWORD=$DB_PASSWORD", "3\u2192password: str"):
            self.assertFalse(scan_secrets(clean))

    def test_numbered_read_malformed_prefix_latency(self) -> None:
        text = (" " * 50000 + "1" * 50000 + "\u2192password=$NAME\n") * 2
        started = time.monotonic()
        self.assertFalse(scan_secrets(text))
        self.assertLess(time.monotonic() - started, 1.5)

    def test_assignment_names_and_operators(self) -> None:
        value = self.VALUE
        for text in (
            f"DB_PASSWORD={value}", f"export PGPASSWORD={value}", f"MYSQL_ROOT_PASSWORD: {value}",
            f"spring.datasource.password={value}", f'"db_password": "{value}"', f"self.db_password = '{value}'",
            f"$password = '{value}'", f":password => '{value}'", f'password := "{value}"',
            f'password: str = "{value}"', f'password?: string = "{value}"', f"password: str | None = '{value}'",
            f"password: Optional[str] = '{value}'", f"AWS_SECRET_ACCESS_KEY={value}", f"DJANGO_SECRET_KEY='{value}'",
        ):
            with self.subTest(text=text):
                self._masked({"input": text}, value)

    def test_values_that_resemble_references(self) -> None:
        for value in ("$ecretPa55w0rd!", "$2b$12$abcdefghijklmnopqrstuuabcdefghij", "<Xk29fjQ81", "{Xk29fjQ81"):
            with self.subTest(value=value):
                self._masked({"input": f"password={value}"}, value)
        for text in (
            "password=$DB_PASS", "password=${DB_PASS}", "DB_PASSWORD=${DB_PASSWORD:-}", "password=$(cat /run/x)",
            "password: {{ vault_password }}", "password: ${{ secrets.DB_PASSWORD }}", "password=<your-password>",
            "password: { type: 'string' }", "password = get_password()", "password = getpass.getpass('Password: ')",
            "self.api_key = args.api_key", "self.password = password", 'password = config["password"]',
            "password = $_POST['password'];", "this.password = this.form.password", "db_password: !vault |",
            "max_token = 4096", "secret_name: prod-db-creds", "forgot_password: 'Forgot your password?'",
            "password: str", "if password == None:",
        ):
            with self.subTest(text=text):
                self.assertEqual(self._masked({"input": text}), {})
        self.assertEqual(self._masked({"metadata": {"forgot_password": "Forgot your password?"}}), {})

    def test_secret_json_keys_and_nested_values(self) -> None:
        value = self.VALUE
        for name in ("access_token", "accessToken", "client-secret", "private_key", "secretAccessKey", "dbPassword", "aPi_KeY"):
            for arguments in ({name: value}, {name: [value]}, {name: {"value": value}}, {name: [{"current": [value]}]}):
                with self.subTest(arguments=arguments):
                    self._masked({"messages": [{"content": [{"type": "tool_use", "name": "x", "input": arguments}]}]}, value)
                    self._masked({"content": json.dumps(arguments)}, value)
        for name in ("token_count", "tokenizer", "secret_name", "max_tokens", "password_hint"):
            with self.subTest(name=name):
                self.assertEqual(self._masked({"metadata": {name: "plain words"}}), {})
        schema = {"password": {"type": "string", "description": "Login phrase", "minLength": 8}}
        payload = {"messages": [{"content": [{"type": "tool_use", "name": "x", "input": schema}]}]}
        self.assertEqual(self.scanner.sanitize(payload, commit=False, strict=True), (payload, {}))

    def test_truncated_private_keys(self) -> None:
        begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
        lines = ("MIIEowIBAAKCAQEAnFakeKeyBody01", "Zm9vYmFy" + "YmF6cXV4c3ludGhldGlj", "c2hvcnQ=")
        for text in (
            "\n".join((begin, *lines)), "\\n".join((begin, *lines)), f"  1\t{begin}\n  2\t{lines[0]}\n  3\t{lines[1]}",
            f"+{begin}\n+Proc-Type: 4,ENCRYPTED\n+DEK-Info: AES-128-CBC,00\n+\n+{lines[0]}\n+{lines[1]}",
        ):
            with self.subTest(text=text):
                self._masked({"input": text}, *(line for line in lines[:2]))
        self.assertEqual(self._masked({"input": f"The header is {begin} in every file."}), {})

    def test_urls_next_to_email_addresses(self) -> None:
        for text in (
            '{"url":"http://localhost","email":"jane.doe@corp.com"}',
            '[{"site":"https://acme.io","owner":"jane.doe@corp.com"},{"site":"https://b.io","owner":"bob.smith@corp.com"}]',
        ):
            with self.subTest(text=text):
                clean, mapping = self.scanner.sanitize({"input": text}, commit=False)
                self.assertNotIn("jane.doe", clean["input"])
                json.loads(clean["input"])
                self.assertEqual({key.split("_")[1] for key in mapping}, {"EMAIL"})
        self._masked({"input": f"postgres://app:{self.VALUE}@db.corp/x"}, self.VALUE)

    def test_numbers_next_to_other_data(self) -> None:
        for text, value in (
            ("card 4111 1111 1111 1111 12/26 123", "4111 1111 1111 1111"), ("1 4111 1111 1111 1111", "4111 1111 1111 1111"),
            ("4111-1111-1111-1111 123", "4111-1111-1111-1111"), ("4111111111111111 5555555555554444", "5555555555554444"),
            ("DE89 3704 0044 0532 0130 00 BIC COBADEFF", "DE89 3704 0044 0532 0130 00"),
            ("AB12 PL61109010140000071219812874 EUR", "PL61109010140000071219812874"),
            ("Connect to 10.20.30.40.", "10.20.30.40"), ("Connect to 10.20.30.40. Then restart", "10.20.30.40"),
        ):
            with self.subTest(text=text):
                self.assertIn(value, self._masked({"input": text}, value).values())
        for text in ("build 10.20.30.40.5", "id 4111-1111-1111-1111-2"):
            self.assertEqual(self._masked({"input": text}), {})
        internal = Scanner(Policy(internal_domains=("corp.internal",)))
        clean, _ = internal.sanitize({"input": "Open wiki.corp.internal."})
        self.assertRegex(clean["input"], r"^Open \[REDACTED_INTERNAL_DOMAIN_\d+\]\.$")

    def test_path_user_names_with_spaces_and_accents(self) -> None:
        for path, name in (
            (r"C:\Users\Jan Kowalski\Documents", "Jan Kowalski"), ("/Users/Jan Kowalski/x", "Jan Kowalski"),
            ("/Users/Jan\\ Kowalski/x", "Jan\\ Kowalski"), ("/Users/Żaneta/x", "Żaneta"), ("/home/łukasz/x", "łukasz"),
            ("/Users/jan and /tmp/x", "jan"),
            (r"C:\USERS\fixture_ops\repo\main.py", "fixture_ops"),
            (r"C:\UsErS\fixture_ops\repo\main.py", "fixture_ops"),
            ("C:\\U\u017fers\\fixture_ops\\repo\\main.py", "fixture_ops"),
        ):
            with self.subTest(path=path):
                self.assertEqual(list(self._masked({"input": path}).values()), [name])

    def test_path_username_early_check_matches_direct_patterns(self) -> None:
        from agent_dlp.dlp import pii

        samples = (
            r"C:\Users\alice\a.py",
            r"C:\users\alice\a.py",
            r"C:\USERS\alice\a.py",
            r"C:\UsErS\alice\a.py",
            "C:\\U\u017fers\\alice\\a.py",
            "/Users/Jan Kowalski/src",
            "/home/łukasz/src",
            r"C:\Users\runner\src",
            "def add(a, b): return a + b",
        )
        for text in samples:
            with self.subTest(text=text):
                direct = [
                    pii.Span(m.start(1), m.end(1), "USERNAME", pii.PRIO_PII, 1.0)
                    for pattern in pii.PATH_USER_PATTERNS
                    for m in pattern.finditer(text)
                    if m.group(1).lower() not in pii.IGNORED_USERNAMES and not m.group(1).startswith("[REDACTED_")
                ]
                self.assertEqual(pii._scan_path_usernames(text), direct)

    def test_uri_password_host_is_not_email_and_nearby_emails_still_match(self) -> None:
        dsn_pw = "fixture-dsn-42"
        dsn_text = f'dsn = "postgres://app:{dsn_pw}@db.invalid/store"'
        fresh = Scanner(Policy())
        reused = Scanner(Policy())
        for label, scanner in (("fresh", fresh), ("reused", reused)):
            with self.subTest(label=label):
                _, mapping = scanner.sanitize({"input": dsn_text}, commit=False)
                self.assertEqual(list(mapping.values()), [dsn_pw])
                self.assertEqual({k.split("_")[1] for k in mapping}, {"SECRET"})
                # Genuine nearby email, mailto, query email, and ssh user@host remain masked.
                mixed = f'{dsn_text} contact ops@corp.invalid'
                _, mixed_map = scanner.sanitize({"input": mixed}, commit=False)
                self.assertEqual(sorted(mixed_map.values()), [dsn_pw, "ops@corp.invalid"])
                for email_ctx in ("mailto:alice@corp.invalid", "email:alice@corp.invalid", "https://api.invalid/u?email=alice@corp.invalid", "ssh deploy@db.invalid"):
                    _, email_map = scanner.sanitize({"input": email_ctx}, commit=False)
                    self.assertIn("alice@corp.invalid" if "alice" in email_ctx else "deploy@db.invalid", email_map.values())
                # Special characters in URI password before @host still suppress the email FP.
                special_pw = "p$w-42"
                _, sp_map = scanner.sanitize({"input": f"postgres://app:{special_pw}@db.invalid/store"}, commit=False)
                self.assertEqual(list(sp_map.values()), [special_pw])

    def test_new_patterns_stay_linear(self) -> None:
        size = 40_000
        for text in (
            "a_" * size, "4 " * size, "PL61 " * (size // 5), "/Users/" + "A " * size, r"\Users\a " * (size // 5),
            "-----BEGIN PRIVATE KEY-----" + "\n" * size, "-----BEGIN PRIVATE KEY-----\n" * (size // 10),
            "password: a" + "|a" * size, "password=${a" * (size // 6), "password=a( " * (size // 6), "a://b" * (size // 4),
        ):
            with self.subTest(prefix=text[:30]):
                started = time.perf_counter()
                self.scanner.sanitize({"input": text}, commit=False)
                self.assertLess(time.perf_counter() - started, 3.0)

    def test_restored_secrets_stay_masked_on_the_next_turn(self) -> None:
        for value in (self.VALUE, 'Tr0ub"4dor\\Zeta9', "correct horse battery staple"):
            with self.subTest(value=value):
                scanner = Scanner(Policy())
                first, mapping = scanner.sanitize({"input": [{"metadata": {"password": value}}]})
                placeholder = first["input"][0]["metadata"]["password"]
                reply = restore_json({"output": f"Connect as admin with {placeholder}."}, mapping)["output"]
                self.assertIn(value, reply)
                for turn in (reply, f"PGCONN='{value}' psql", json.dumps({"command": f"login {value}"})):
                    clean, _ = scanner.sanitize({"input": turn})
                    self.assertNotIn(value, json.dumps(clean))
                    self.assertNotIn(json.dumps(value)[1:-1], clean["input"])
                    self.assertIn("[REDACTED_SECRET_", clean["input"])
        same_request, _ = self.scanner.sanitize({"input": [f"password: {self.VALUE}", f"I will use {self.VALUE} now"]})
        self.assertNotIn(self.VALUE, json.dumps(same_request))
        # Ordinary words that once served as a password are not masked everywhere.
        common = Scanner(Policy())
        common.sanitize({"input": [{"metadata": {"password": "production"}}]})
        self.assertEqual(common.sanitize({"input": "Deploy to production"})[0]["input"], "Deploy to production")

    def test_many_known_secrets_and_overlaps(self) -> None:
        from agent_dlp.dlp.known import MAX_DIRECT_SEARCHES, KnownSecrets, merge_known

        values = [f"synthetic-{index:04d}-value" for index in range(MAX_DIRECT_SEARCHES + 5)]
        known = KnownSecrets(values)
        text = f"a {values[3]} b {values[-1]} c"
        self.assertEqual([text[span.start:span.end] for span in known.find(text)], [values[3], values[-1]])
        self.assertEqual(known.find("short"), [])
        self.assertEqual(KnownSecrets(["12345678", "password", "short1"]).find("12345678 password short1"), [])
        whole = Span(5, 20, "SECRET", 0)
        for existing, expected in (
            ([], [(5, 20)]), ([(8, 12)], [(5, 20)]), ([(5, 20)], [(5, 20)]), ([(0, 30)], [(0, 30)]),
            ([(0, 8)], [(0, 8), (8, 20)]), ([(15, 25)], [(5, 15), (15, 25)]),
        ):
            with self.subTest(existing=existing):
                merged = merge_known([Span(start, end, "EMAIL_ADDRESS", 0) for start, end in existing], [whole])
                self.assertEqual([(span.start, span.end) for span in merged], expected)

    def test_json_text_keeps_its_escaping(self) -> None:
        for value in ('Tr0ub"4dorZ', "Tr0ub\\4dorZ", "line1Zeta\nline2"):
            document = json.dumps({"password": value}, separators=(",", ":"))
            for text in (document, f"```json\n{document}\n```", json.dumps({"file": document}), f"cfg: {document}"):
                with self.subTest(text=text):
                    self._masked({"content": text})
            arguments = {"type": "function_call", "name": "x", "arguments": document}
            self._masked({"input": [arguments]})

    def test_signed_thinking_changes_only_for_credentials(self) -> None:
        def block(text: str) -> dict[str, Any]:
            return {"messages": [{"role": "assistant", "content": [
                {"type": "thinking", "thinking": text, "signature": "c2ln"}]}]}

        payload = block("Mail jane.doe@corp.com at 10.0.0.5")
        self.assertEqual(self.scanner.sanitize(payload, commit=False), (payload, {}))
        clean, _ = self.scanner.sanitize(block(f"password={self.VALUE}"), commit=False)
        self.assertNotIn(self.VALUE, json.dumps(clean))
        unsigned = {"messages": [{"content": [{"type": "thinking", "thinking": "Mail jane.doe@corp.com"}]}]}
        self.assertNotIn("jane.doe@corp.com", json.dumps(self.scanner.sanitize(unsigned, commit=False)[0]))
        with self.assertRaises(PolicyBlocked):
            Scanner(Policy(block_terms=(("PROJECT", "Falcon"),))).sanitize(block("About Falcon"))

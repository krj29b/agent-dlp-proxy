import argparse
import asyncio
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

from dlp.policy import Policy, ProseNerConfig, load_policy
from dlp.prose import extract_prose_segments
from dlp_headroom_addon import (
    DLP,
    DLPStats,
    MAX_BODY,
    SSE,
    Scanner,
    count_redactions,
    restore_json,
    route,
    walk,
)
import stack
from stack import format_dlp_stats, format_headroom_stats


ROOT = Path(__file__).resolve().parent


class FakeMessage:
    def __init__(self, content: bytes | None = b"", headers=None):
        self.content = content
        self.headers = dict(headers or {})
        self.stream: Any = None

    def get_content(self):
        return self.content


class FakeRequest(FakeMessage):
    def __init__(self, *, method="POST", scheme="https", host="api.openai.com", port=443,
                 path="/v1/responses", content: bytes | None = b"{}", headers=None):
        super().__init__(content=content, headers=headers or {"content-type": "application/json"})
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path
        self.host_header = f"{host}:{port}"


class FakeFlow:
    def __init__(self, flow_id="flow-1", request=None, response: Any = None):
        self.id = flow_id
        self.request = request or FakeRequest()
        self.response: Any = response


class TransportTests(unittest.TestCase):
    def test_sse_all_network_boundaries(self):
        person = "[REDACTED_PERSON_1]"
        secret = "[REDACTED_SECRET_2]"
        originals = {person: "Jan Kowalski", secret: 'Tajne"Haslo123\\folder'}
        event = (
            b": heartbeat\r\nevent: delta\r\n"
            + f'data: {{"text":"Łódź {person}",\r\ndata: "secret":"{secret}"}}'.encode()
            + b"\r\n\r\ndata: [DONE]\n\n"
        )
        for split in range(len(event) + 1):
            with self.subTest(split=split):
                stream = SSE(originals.copy())
                parts = [part for part in (event[:split], event[split:]) if part]
                output = b"".join(map(stream, parts)) + stream(b"")
                data = output.split(b"data: ", 2)[1].splitlines()[0]
                self.assertEqual(json.loads(data), {
                    "text": "Łódź Jan Kowalski", "secret": originals[secret],
                })
                self.assertTrue(output.endswith(b"data: [DONE]\n\n"))
                self.assertFalse(stream.mapping)

    def test_response_arguments_and_scope(self):
        token = "[REDACTED_SECRET_22]"
        original = 'string "with" \\'
        response = {"arguments": json.dumps({"text": token}), "id": token}
        restored = restore_json(response, {token: original})
        self.assertEqual(json.loads(restored["arguments"]), {"text": original})
        self.assertEqual(restored["id"], token)
        self.assertEqual(restore_json(response, {}), response)

    def test_exact_routes(self):
        self.assertEqual(route("api.anthropic.com", "/v1/messages"), 8781)
        self.assertEqual(route("chatgpt.com", "/backend-api/codex/responses"), 8782)
        self.assertEqual(route("cloudcode-pa.googleapis.com", "/v1internal:streamGenerateContent?alt=sse"), 8783)
        self.assertIsNone(route("evil.chatgpt.com", "/backend-api/codex/responses"))
        self.assertIsNone(route("auth.openai.com", "/oauth/token"))

    def test_walk_skips_tool_schemas(self):
        seen = []
        payload = {
            "tools": [{"name": "shell", "description": "Run command on Windows"}],
            "input": [{"role": "user", "content": "Hello"}],
            "prompt_cache_key": "abc-123",
        }
        result = walk(payload, lambda text, key: (seen.append((key, text)), text)[1])
        self.assertEqual(result, payload)
        self.assertEqual(seen, [("content", "Hello")])

    def test_dlp_stats_counts_categories_without_values(self):
        mapping = {
            "[REDACTED_SECRET_1]": "sk-super-secret",
            "[REDACTED_PERSON_2]": "Jan Kowalski",
            "[REDACTED_LITERAL_3]": "[REDACTED_FAKE_1]",
        }
        self.assertEqual(count_redactions(mapping), {"SECRET": 1, "PERSON": 1})
        with tempfile.TemporaryDirectory() as folder:
            stats_path = Path(folder) / "dlp-stats.json"
            stats = DLPStats(stats_path)
            stats.reset()
            stats.record_request(mapping)
            stats.record_request({})
            stats.record_outcome("rejected")
            raw = stats_path.read_text(encoding="utf-8")
            self.assertNotIn("sk-super-secret", raw)
            self.assertNotIn("Jan Kowalski", raw)
            saved = json.loads(raw)
            self.assertEqual(saved["requests"], 2)
            self.assertEqual(saved["requests_with_redactions"], 1)
            self.assertEqual(saved["secrets_total"], 1)
            self.assertEqual(saved["redactions_total"], 2)
            self.assertEqual(saved["rejected"], 1)
            self.assertEqual(saved["by_kind"], {"PERSON": 1, "SECRET": 1})
            dlp_text = "\n".join(format_dlp_stats(stats_path))
            self.assertIn("Secrets", dlp_text)
            self.assertIn("Categories: PERSON=1, SECRET=1", dlp_text)
        headroom_text = "\n".join(format_headroom_stats([
            ("openai", 8782, {
                "source": "live", "requests": 2, "compressed": 2,
                "tokens_before": 1000, "tokens_saved": 250, "compression_pct": 25.0,
            }),
        ]))
        self.assertIn("Tokens In", headroom_text)
        self.assertIn("25.00%", headroom_text)

    def test_stack_ensure_starts_only_when_not_ready(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with patch.object(stack, "ROOT", root), patch.object(stack, "ready", return_value=True), patch.object(stack, "start") as start_mock:
                stack.ensure()
                start_mock.assert_called_once()
                (root / "ca-bundle.pem").write_text("cert", encoding="utf-8")
                start_mock.reset_mock()
                stack.ensure()
                start_mock.assert_not_called()


class DlpHookTests(unittest.TestCase):
    def _make_addon(self, folder: str) -> DLP:
        addon = DLP(Path(folder) / "dlp-stats.json")
        addon.scanner = Scanner(Policy())
        return addon

    def test_request_rejects_non_https_non_post_non_json_with_415(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            bad_cases = [
                FakeRequest(method="GET"),
                FakeRequest(scheme="http"),
                FakeRequest(port=8443),
                FakeRequest(headers={"content-type": "text/plain"}),
            ]
            for req in bad_cases:
                flow = FakeFlow(request=req)
                asyncio.run(addon.request(flow))
                self.assertEqual(flow.response.status_code, 415)
            self.assertEqual(addon.stats.data["rejected"], 4)

    def test_request_blocks_oversized_and_invalid_json_with_422(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for content in (b"{not-json", b"x" * (MAX_BODY + 1), None):
                flow = FakeFlow(request=FakeRequest(content=content))
                asyncio.run(addon.request(flow))
                self.assertEqual(flow.response.status_code, 422)
            self.assertEqual(addon.stats.data["blocked"], 3)

    def test_request_routes_chatgpt_sanitizes_and_restores_json_response(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            secret = "sk-test1234567890abcdefghij"
            req = FakeRequest(
                host="chatgpt.com",
                path="/backend-api/codex/responses?foo=1",
                content=json.dumps({"input": f"key={secret}"}).encode(),
                headers={
                    "content-type": "application/json",
                    "x-headroom-base-url": "https://evil.example",
                },
            )
            flow = FakeFlow(flow_id="f-codex", request=req)
            asyncio.run(addon.request(flow))
            self.assertIsNone(flow.response)
            self.assertEqual((req.scheme, req.host, req.port), ("http", "127.0.0.1", 8782))
            self.assertEqual(req.host_header, "127.0.0.1:8782")
            self.assertEqual(req.headers["x-headroom-base-url"], "https://chatgpt.com")
            self.assertEqual(req.headers["x-headroom-original-path"], "/backend-api/codex/responses")
            assert req.content is not None
            sanitized = json.loads(req.content)
            self.assertNotIn(secret, sanitized["input"])
            placeholder = sanitized["input"].removeprefix("key=")

            flow.response = FakeMessage(
                content=json.dumps({"output": placeholder}).encode(),
                headers={"content-type": "application/json"},
            )
            addon.response(flow)
            self.assertEqual(json.loads(flow.response.content), {"output": secret})
            self.assertNotIn("f-codex", addon.mappings)

    def test_responseheaders_sets_sse_stream_and_error_clears_mapping(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            mapping = {"[REDACTED_SECRET_1]": "sk-live-secret"}
            addon.mappings["f-sse"] = mapping
            sse_resp = FakeMessage(headers={"content-type": "text/event-stream", "content-length": "99"})
            flow = FakeFlow(flow_id="f-sse", response=sse_resp)
            addon.responseheaders(flow)
            self.assertIsInstance(sse_resp.stream, SSE)
            self.assertNotIn("content-length", sse_resp.headers)
            addon.error(SimpleNamespace(id="f-sse"))
            self.assertNotIn("f-sse", addon.mappings)
            self.assertFalse(mapping)


class CodeFirstScannerTests(unittest.TestCase):
    def setUp(self):
        self.scanner = Scanner(Policy())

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

    def test_clean_code_corpus_zero_false_positives(self):
        corpus_files = [
            ROOT / "dlp_headroom_addon.py",
            ROOT / "stack.py",
            ROOT / "quality_gate.py",
            ROOT / "pyproject.toml",
            ROOT / "README.md",
            *sorted((ROOT / "dlp").glob("*.py")),
        ]
        for path in corpus_files:
            with self.subTest(file=path.name):
                text = path.read_text(encoding="utf-8")
                masked, mapping = self.scanner.sanitize({"text": text})
                self.assertEqual(mapping, {}, f"False positives in {path.name}: {mapping}")
                self.assertEqual(masked["text"], text)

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
            scanner = Scanner(load_policy(policy_path))
        content = (
            r"Host db.corp.internal, org SecretBank, project Project Apollo, "
            r"allowed Acme and React Next.js, IP 192.168.1.55, path C:\Users\alice\repo"
        )
        masked, mapping = scanner.sanitize({"text": content})
        out = masked["text"]
        self.assertNotIn("db.corp.internal", out)
        self.assertNotIn("SecretBank", out)
        self.assertNotIn("Project Apollo", out)
        self.assertIn("Acme", out)
        self.assertIn("React Next.js", out)
        self.assertIn("192.168.1.55", out)
        self.assertIn("alice", out)
        self.assertEqual(restore_json(masked, mapping), {"text": content})

    def test_redos_and_large_payload_latency_budget(self):
        adversarial = [
            "1" * 150_000,
            ":" * 80_000,
            "-----BEGIN RSA PRIVATE KEY-----\n" * 3_000,
            'password="' + ("a" * 100_000),
            json.dumps([{"line": f"item_{i}", "val": i} for i in range(12_000)]),
        ]
        start = time.perf_counter()
        for blob in adversarial:
            self.scanner.sanitize({"text": blob})
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 1.5, f"Adversarial scan exceeded latency budget: {elapsed:.3f}s")

    def test_cache_stores_no_raw_secrets_and_isolates_prefixes(self):
        payload = {"text": "Key: sk-test1234567890abcdefghij"}
        masked_a, map_a = self.scanner.sanitize(payload)
        masked_b, map_b = self.scanner.sanitize(payload)
        self.assertNotEqual(masked_a["text"], masked_b["text"])
        self.assertEqual(restore_json(masked_a, map_a), payload)
        self.assertEqual(restore_json(masked_b, map_b), payload)
        cache_dump = repr(list(self.scanner.sanitize_cache.values()))
        self.assertNotIn("sk-test1234567890abcdefghij", cache_dump)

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


class ProseNerTests(unittest.TestCase):
    def test_prose_ner_masks_names_in_prose_but_skips_code(self):
        policy = Policy(prose_ner=ProseNerConfig(enabled=True, threshold=0.80))
        start = time.perf_counter()
        scanner = Scanner(policy)
        print(f"Prose NER load: {time.perf_counter() - start:.3f} s")
        content = (
            "Jan Kowalski z Warszawy pracuje w Polmex Sp. z o.o.\n"
            "Technologie: React, PostgreSQL.\n"
            "```python\nfrom collections import OrderedDict\nparts[::2] = words[375::375]\n```\n"
        )
        payload = {"messages": [{"role": "user", "content": content}]}
        masked, mapping = scanner.sanitize(payload)
        text = masked["messages"][0]["content"]
        for value in ("Jan", "Kowalski", "Warszawy", "Polmex"):
            self.assertNotIn(value, text)
            self.assertTrue(any(value in original for original in mapping.values()), value)
        for kept in ("React", "PostgreSQL", "OrderedDict", "parts[::2]"):
            self.assertIn(kept, text)
        self.assertEqual(restore_json(masked, mapping), payload)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport-only", action="store_true")
    parser.add_argument("--with-prose-ner", action="store_true")
    args = parser.parse_args()
    loader = unittest.defaultTestLoader
    tests = loader.loadTestsFromTestCase(TransportTests)
    tests.addTests(loader.loadTestsFromTestCase(DlpHookTests))
    if not args.transport_only:
        tests.addTests(loader.loadTestsFromTestCase(CodeFirstScannerTests))
    if args.with_prose_ner:
        tests.addTests(loader.loadTestsFromTestCase(ProseNerTests))
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(tests).wasSuccessful())

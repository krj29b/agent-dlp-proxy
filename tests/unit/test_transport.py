import asyncio
import gzip
import json
import sys
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from runpy import run_path
from subprocess import Popen
from threading import BoundedSemaphore
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import Mock, patch

from mitmproxy.http import HTTPFlow

from agent_dlp import cli as agent_dlp
from agent_dlp import config as runtime_config
from agent_dlp.config import (
    DEFAULT_CONFIG,
    Mode,
)
from agent_dlp.dlp import sse as sse_module
from agent_dlp.dlp.engine import (
    Scanner,
    SensitiveJsonField,
    SessionVault,
    walk,
)
from agent_dlp.dlp.policy import (
    Policy,
)
from agent_dlp.dlp.sse import SSE, restore_json
from agent_dlp.proxy import addon as dlp_headroom_addon
from agent_dlp.proxy import (
    response_handler as proxy_response_handler,
)
from agent_dlp.proxy import (
    transport as proxy_transport,
)
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.request_handler import sanitize_request
from agent_dlp.proxy.routes import (
    DEFAULT_ROUTES,
)
from agent_dlp.proxy.telemetry import (
    MAX_ENDPOINT_ENTRIES,
    MAX_EVENT_TOKENS,
    MAX_RECENT_EVENTS,
    DLPStats,
    count_redactions,
)
from agent_dlp.proxy.transport import route
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from agent_dlp.stack import fs as stack_fs
from agent_dlp.stack import health as stack_health
from agent_dlp.stack import manager as stack
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack import stats_render as stack_stats_render
from agent_dlp.stack.state import Phase, StackState, read_state, write_state
from agent_dlp.stack.stats import format_dlp_stats, format_headroom_stats
from benchmarks.protocol_fixtures import TRANSCRIPTS, encode_stream
from tests.unit.support import ROOT, FakeFlow, FakeMessage


class TransportTests(unittest.TestCase):
    def test_scanner_metrics_exclude_uncommitted_mappings_and_count_empty_cache_hits(self) -> None:
        scanner = Scanner(Policy())
        scanner.vault = SessionVault(max_entries=1)
        for _ in range(2):
            sanitize_request(scanner, b'{"input":"Plain fixture"}', commit=False)
        clean = scanner.cache_metrics()
        self.assertEqual((clean.hits, clean.misses, clean.entries, clean.hit_rate_pct), (1, 1, 1, 50))
        _, mapping = sanitize_request(scanner, b'{"password":"first fixture"}', commit=False)
        self.assertEqual(scanner.vault.metrics().reuse_pct, 0)
        self.assertEqual(scanner.vault.metrics().minted_total, 0)
        scanner.commit_mappings(mapping)
        scanner.commit_mappings(mapping)
        sanitize_request(scanner, b'{"password":"second fixture"}')
        vault = scanner.vault.metrics()
        self.assertEqual((vault.entries, vault.capacity, vault.minted_total, vault.reused_total, vault.evictions_total),
                         (1, 1, 2, 1, 1))
        self.assertEqual(vault.occupancy_pct, 100)
        self.assertAlmostEqual(vault.reuse_pct, 100 / 3)
        scanner.clear_vault()
        scanner.reset_metrics()
        self.assertEqual(scanner.vault.metrics().occupancy_pct, 0)
        self.assertEqual(scanner.vault.metrics().minted_total, 0)
        self.assertEqual(scanner.cache_metrics().hit_rate_pct, 0)

    def test_stats_latency_window_and_endpoint_capacity(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "dlp-stats.json")
            stats.reset()
            latency = stats.data["performance"]["scan_latency_ms"]
            self.assertEqual(latency, {"count": 0, "avg": 0.0, "p95": 0.0, "max": 0.0})
            stats.record_scan(5, 1000)
            stats.record_request({}, endpoint="api.example/v1/first")
            self.assertEqual(latency, {"count": 1, "avg": 1000, "p95": 1000, "max": 1000})
            for value in range(1, 257):
                stats.record_scan(5, float(value))
            for index in range(MAX_ENDPOINT_ENTRIES + 1):
                stats.record_request({}, endpoint=f"api.example/v1/static-{index}")
            self.assertEqual(latency, {"count": 257, "avg": (1000 + sum(range(1, 257))) / 257,
                                       "p95": 244, "max": 1000})
            self.assertEqual(stats.data["performance"]["bytes_scanned_total"], 1285)
            endpoints = stats.data["by_endpoint"]
            self.assertEqual((len(endpoints), endpoints["_other"]["requests"]), (64, 3))
            self.assertEqual(sum(row["requests"] for row in endpoints.values()), stats.data["requests"])

    def test_restored_wire_byte_limits(self) -> None:
        token = "[REDACTED_SECRET_123]"
        original = chr(0x2615) + chr(10) + chr(34)
        payload = {"arguments": json.dumps({"key": token}), "other": token}
        expected = sse_module.dump(restore_json(payload, {token: original}))
        body = json.dumps(payload).encode()
        with patch("agent_dlp.proxy.response_handler.MAX_RESTORED_BYTES", len(expected)):
            restored, result = proxy_response_handler.restore_response_body(body, "identity", "application/json", {token: original})
            self.assertEqual((restored, result.placeholders), (expected, 2))
        with patch("agent_dlp.proxy.response_handler.MAX_RESTORED_BYTES", len(expected) - 1), self.assertRaises(sse_module.OutputLimit):
            proxy_response_handler.restore_response_body(body, "identity", "application/json", {token: original})

    def test_restoration_capacity_recovers_after_overload(self) -> None:
        from contextlib import ExitStack

        token = "[REDACTED_SECRET_123]"
        wire = b'data: {"choices":[{"index":0,"delta":{"content":"[REDACTED_SECRET_123]"}}]}\n\ndata: [DONE]\n\n'

        async def exercise() -> None:
            with ExitStack() as active:
                for _ in range(sse_module.MAX_ACTIVE_RESTORATIONS):
                    active.callback(await sse_module.acquire_restoration_slot())
                # A live stream keeps working while every buffered slot is busy.
                live = sse_module.SSE({token: "synthetic"})
                self.assertIn(b"synthetic", live.transform(wire, final=True))
                self.assertFalse(live.failed)
                with (patch.object(sse_module, "RESTORATION_WAIT_SECONDS", 0.02),
                      self.assertRaises(sse_module.OutputLimit)):
                    await sse_module.acquire_restoration_slot()
                waiting = asyncio.create_task(sse_module.acquire_restoration_slot())
                await asyncio.sleep(0.02)
                self.assertFalse(waiting.done())
            (await asyncio.wait_for(waiting, 5))()
            with ExitStack() as active:
                for _ in range(sse_module.MAX_ACTIVE_RESTORATIONS):
                    active.callback(await sse_module.acquire_restoration_slot())
                cancelled = asyncio.create_task(sse_module.acquire_restoration_slot())
                await asyncio.sleep(0.02)
                cancelled.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await cancelled
            with (patch.object(sse_module, "_RESTORE_SLOTS", BoundedSemaphore(1)) as slots,
                  patch.object(sse_module, "_RESTORE_QUEUE", BoundedSemaphore(1)) as queue):
                slots.acquire()
                queue.acquire()
                with self.assertRaisesRegex(sse_module.OutputLimit, "queue is full"):
                    await sse_module.acquire_restoration_slot()

        asyncio.run(exercise())

    def test_over_budget_substitution_bounds_peak_allocation(self) -> None:
        import tracemalloc

        token = "[REDACTED_SECRET_123]"
        limit = 64 * 1024
        raw = json.dumps([token] * 100).encode()
        mapping = {token: "x" * (limit // 2)}
        tracemalloc.start()
        try:
            with patch("agent_dlp.proxy.response_handler.MAX_RESTORED_BYTES", limit), self.assertRaises(sse_module.OutputLimit):
                proxy_response_handler.restore_response_body(raw, "identity", "application/json", mapping)
            _, peak = tracemalloc.get_traced_memory()
            self.assertLess(peak, 8 * limit)
        finally:
            tracemalloc.stop()

    def test_buffered_sse_failure_replaces_entire_response(self) -> None:
        token = "[REDACTED_SECRET_123]"
        with tempfile.TemporaryDirectory() as folder:
            addon = DLP(Path(folder) / "stats.json")
            wire = b'data: {"text":"[REDACTED_SECRET_123]"}\n\ndata: [DONE]\n\n'
            message = FakeMessage(gzip.compress(wire), {"content-type": "text/event-stream", "content-encoding": "gzip"})
            flow = FakeFlow(response=message)
            addon.mappings[flow.id] = {token: "synthetic" * 20}
            with patch("agent_dlp.dlp.sse.MAX_RESTORED_BYTES", len(wire)):
                asyncio.run(addon.response(cast(HTTPFlow, flow)))
            response = cast(HTTPFlow, flow).response
            assert response is not None
            self.assertEqual(response.status_code, 502)
            assert message.content is not None
            self.assertEqual(json.loads(message.content), {"error": {"code": "restoration_limit"}})
            self.assertNotIn("content-encoding", message.headers)

    def test_stream_budget_includes_prior_events_and_terminal_frame(self) -> None:
        data = b'data: {"text":"fixture"}\n\n'
        end = b"data: [DONE]\n\n"
        for split in range(1, len(data + end)):
            with patch("agent_dlp.dlp.sse.MAX_RESTORED_BYTES", len(data + end) - 1):
                stream = SSE({}, require_terminal=True)
            wire = data + end
            result = stream(wire[:split]) + stream(wire[split:]) + stream(b"")
            self.assertTrue(result.startswith(data + b"event: error"))
            self.assertNotIn(end, result)
            self.assertTrue(stream.limit_exceeded)

    def test_provider_streams_require_completion(self) -> None:
        for transcript in TRANSCRIPTS.values():
            frames = transcript("example")
            stream = SSE({}, require_terminal=True)
            stream(encode_stream(frames[:-1]))
            self.assertIn(b"event: error", stream(b""))
            complete = SSE({}, require_terminal=True)
            wire = encode_stream(frames)
            self.assertEqual(complete(wire) + complete(b""), wire)

    def test_provider_failure_with_fragmented_and_buffered_sse(self) -> None:
        token = "[REDACTED_SECRET_123]"
        for path, transcript in TRANSCRIPTS.items():
            spec = next(route for route in DEFAULT_ROUTES.routes if route.compiled().fullmatch(path))
            protocol = proxy_transport.stream_protocol(spec, path)
            delta = encode_stream(transcript(token)[:1])
            wrong = b'data: {"type":"message_stop"}\n\n'
            if protocol == sse_module.StreamProtocol.ANTHROPIC:
                wrong = b"data: [DONE]\n\n"
            if protocol == sse_module.StreamProtocol.RESPONSES:
                delta = encode_stream([("response.output_text.delta", {
                    "type": "response.output_text.delta", "item_id": "m", "delta": token[:8], "sequence_number": 41,
                })])
            for tail in (wrong, b"data: {broken}\n\n"):
                stream = SSE({token: "fixture"}, require_terminal=True, protocol=protocol)
                wire = delta + tail
                output = b"".join(stream(bytes([c])) for c in wire) + stream(b"")
                self.assertIn(b"malformed_stream", output)
                if protocol == sse_module.StreamProtocol.RESPONSES:
                    self.assertIn(b'"sequence_number":42', output)
                self.assertNotIn(wrong, output)
                self.assertFalse(stream.pending)
                with self.assertRaisesRegex(sse_module.MalformedStream, "malformed_stream"):
                    proxy_response_handler.restore_response_body(
                        wire, "identity", "text/event-stream", {token: "fixture"}, protocol=protocol,
                    )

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
        unknown = "[REDACTED_OTHER_99]"
        original = 'string "with" \\'
        response = {
            "arguments": json.dumps({"text": token, "include": token, "name": token, "status": token}),
            "id": token,
            "unknown": unknown,
        }
        restored = restore_json(response, {token: original})
        self.assertEqual(
            json.loads(restored["arguments"]),
            {"text": original, "include": original, "name": original, "status": original},
        )
        self.assertEqual(restored["id"], original)
        self.assertEqual(restored["unknown"], unknown)
        self.assertEqual(restore_json(response, {}), response)

    def test_exact_routes(self):
        self.assertEqual(route("api.anthropic.com", "/v1/messages"), 8781)
        self.assertEqual(route("api.openai.com", "/v1/responses"), 8782)
        self.assertEqual(
            route("generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"),
            8783,
        )
        self.assertIsNone(route("chatgpt.com", "/backend-api/codex/responses"))
        self.assertIsNone(route("cloudcode-pa.googleapis.com", "/v1internal:streamGenerateContent?alt=sse"))
        self.assertIsNone(route("evil.api.openai.com", "/v1/responses"))
        self.assertIsNone(route("auth.openai.com", "/oauth/token"))

    def test_walk_scans_tool_content_and_preserves_protocol_metadata(self) -> None:
        seen: list[tuple[str, str]] = []
        payload = {
            "tools": [{
                "type": "function",
                "function": {"name": "shell", "description": "Run command on Windows", "parameters": {
                    "type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"],
                }},
            }],
            "input": [{"role": "user", "content": "Hello"}],
            "prompt_cache_key": "abc-123",
        }
        result = walk(payload, lambda text, key: (seen.append((key, text)), text)[1])
        self.assertEqual(result, payload)
        self.assertEqual(seen, [("description", "Run command on Windows"), ("", "command"), ("content", "Hello")])
        self.assertEqual(Scanner(Policy()).sanitize(payload), (payload, {}))

    def test_strict_json_rejects_sensitive_preserved_fields_before_creating_a_vault(self) -> None:
        scanner = Scanner(Policy())
        canary = "sk-ant-" + "strict-fixture" * 4
        card = int("41" + "1" * 14)
        cases = (
            ("key", {"metadata": {canary: "fixture"}}),
            ("key", {"tools": [{"parameters": {"properties": {canary: {"type": "string"}}}}]}),
            ("number", {"messages": [{"content": [{"input": {"numbers": [card]}}]}]}),
            ("number", {"metadata": {"aPi_KeY": 123.5}}),
            ("metadata field", {"tools": [{"type": "function", "name": canary}]}),
            ("metadata field", {"prompt_cache_key": canary}),
            ("metadata field", {"input": [{"type": "compaction", "encrypted_content": canary}]}),
        )
        for field, payload in cases:
            with self.subTest(field=field):
                with self.assertRaisesRegex(SensitiveJsonField, f"^DLP detected sensitive data in a JSON {field}$"):
                    scanner.sanitize({"password": "earlier fixture", **payload}, scope="strict-test", strict=True)
                self.assertEqual(scanner.active_scopes(), ())
                self.assertEqual(scanner.sanitize(payload, commit=False), (payload, {}))

    def test_schema_metadata_skips_do_not_apply_to_nested_examples_or_tool_payloads(self) -> None:
        scanner = Scanner(Policy())
        canary = "sk-ant-" + "schema-fixture" * 4
        schema = {
            "type": "object",
            "properties": {"type": {"type": "string"}, "children": {"items": {"type": "string"}}},
            "default": {"type": canary},
            "examples": [{"type": canary}],
        }
        cases = (
            {"tools": [{"name": "lookup", "input_schema": schema}]},
            {"tools": [{"type": "function", "function": {"name": "lookup", "parameters": schema}}]},
            {"text": {"format": {"type": "json_schema", "name": "fixture", "schema": schema}}},
            {"tools": [{"functionDeclarations": [{"name": "lookup", "parametersJsonSchema": schema}]}]},
            {"generationConfig": {"responseJsonSchema": schema}},
            {"contents": [{"parts": [{"functionCall": {"name": "lookup", "args": {"type": canary}}}]}]},
        )
        for strict in (False, True):
            for index, payload in enumerate(cases):
                with self.subTest(strict=strict, case=index):
                    clean, mapping = scanner.sanitize(payload, commit=False, strict=strict)
                    self.assertNotIn(canary, json.dumps(clean))
                    self.assertEqual(set(mapping.values()), {canary})
                    self.assertEqual(restore_json(clean, mapping), payload)

    def test_walk_scopes_skips_to_scalar_protocol_leaves_and_scans_nested_payloads(self) -> None:
        scanner = Scanner(Policy())
        ant_canary = "sk-ant-" + "fixture" * 5
        dsn_pass = "fixture-dsn-" + "99"
        dsn = f"postgres://admin:{dsn_pass}@10.0.0.8:5432/db"
        user_path = "/Users/Alice/secrets.txt"
        reasoning_canary = "sk-test1234567890abcdefghij"
        payload = {
            "model": "gpt-5-codex",
            "reasoning": {"effort": "high", "summary": "auto"},
            "systemInstruction": {"role": "system", "parts": [{"text": "Follow instructions"}]},
            "generationConfig": {
                "responseMimeType": "application/json",
                "responseSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
            },
            "tool_choice": {"type": "function", "function": {"name": "lookup"}},
            "client_metadata": {"api_key": ant_canary, "status": dsn},
            "tool_output": {"status": dsn, "include": [user_path], "id": ant_canary},
            "messages": [
                {"role": "assistant", "reasoning": f"Using key {reasoning_canary}"},
                {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": "toolu_01",
                            "name": "grep",
                            "input": {
                                "include": [user_path],
                                "name": ant_canary,
                                "id": dsn,
                                "status": "ok",
                            },
                        }
                    ],
                },
            ],
            "contents": [
                {
                    "role": "model",
                    "parts": [
                        {"functionCall": {"name": "read_file", "args": {"include": user_path, "id": ant_canary}}},
                        {"functionResponse": {"name": "read_file", "response": {"status": dsn}}},
                    ],
                }
            ],
        }
        sanitized, mapping = scanner.sanitize(payload)
        dumped = json.dumps(sanitized)
        for canary in (ant_canary, dsn_pass, dsn, user_path, reasoning_canary):
            self.assertNotIn(canary, dumped)
        self.assertEqual(sanitized["reasoning"]["effort"], "high")
        self.assertEqual(sanitized["tool_choice"]["function"]["name"], "lookup")
        self.assertEqual(sanitized["messages"][1]["content"][0]["id"], "toolu_01")
        self.assertEqual(sanitized["messages"][1]["content"][0]["name"], "grep")
        self.assertEqual(sanitized["contents"][0]["parts"][0]["functionCall"]["name"], "read_file")
        self.assertEqual(restore_json(sanitized, mapping), payload)

    def test_restore_json_restores_tool_calls_and_snapshots_with_protocol_named_keys(self) -> None:
        scanner = Scanner(Policy())
        user_path = "/Users/Alice/app.py"
        canary = "sk-test1234567890abcdefghij"
        request_payload = {"messages": [{"role": "user", "content": f"Check {user_path} with {canary}"}]}
        _, mapping = scanner.sanitize(request_payload)
        by_orig = {orig: tok for tok, orig in mapping.items()}
        tok_path = f"/Users/{by_orig['Alice']}/app.py"
        tok_canary = by_orig[canary]
        response_payload = {
            "id": "resp_01",
            "status": "completed",
            "output": [
                {
                    "type": "function_call",
                    "id": "fc_01",
                    "name": "grep",
                    "arguments": json.dumps({
                        "include": tok_path,
                        "name": tok_canary,
                        "id": tok_path,
                        "status": tok_canary,
                    }),
                }
            ],
        }
        restored = restore_json(response_payload, mapping)
        args = json.loads(restored["output"][0]["arguments"])
        self.assertEqual(args, {"include": user_path, "name": canary, "id": user_path, "status": canary})
        self.assertEqual(restored["id"], "resp_01")
        self.assertEqual(restored["status"], "completed")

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
                "saved_usd": 0.125,
            }),
        ]))
        self.assertIn("Tokens In", headroom_text)
        self.assertIn("25.00%", headroom_text)
        self.assertIn("Saved $", headroom_text)
        self.assertIn("$0.1250", headroom_text)

    def test_format_headroom_stats_renders_na_for_unpriced_savings(self) -> None:
        lines = format_headroom_stats([
            ("anthropic", 8781, {
                "source": "live", "requests": 0, "compressed": 0,
                "tokens_before": 0, "tokens_saved": 0, "compression_pct": 0.0,
                "saved_usd": 0.0,
            }),
            ("openai", 8782, {
                "source": "live", "requests": 62, "compressed": 62,
                "tokens_before": 5045919, "tokens_saved": 786588, "compression_pct": 15.59,
                "saved_usd": 0.0,
            }),
        ])
        by_name = {line.split()[0]: line for line in lines[3:] if line.strip() and not line.startswith("-")}
        self.assertTrue(by_name["anthropic"].endswith("$0.0000"))
        self.assertTrue(by_name["openai"].endswith("n/a"))
        self.assertTrue(by_name["total"].endswith("n/a"))

        log_lines = format_headroom_stats([
            ("openai", 8782, {
                "source": "logs", "requests": 2, "compressed": 1,
                "tokens_before": 100, "tokens_saved": 10, "compression_pct": 10.0,
                "saved_usd": 0.0,
            }),
        ])
        log_by_name = {line.split()[0]: line for line in log_lines[3:] if line.strip() and not line.startswith("-")}
        self.assertTrue(log_by_name["openai"].endswith("n/a"))
        self.assertTrue(log_by_name["total"].endswith("n/a"))

    def test_stack_stats_watch_validates_and_stops_on_interrupt(self):
        with self.assertRaises(RuntimeError):
            stack_stats.stats(watch=0)
        printed: list[str] = []
        with (
            patch.object(stack_stats, "format_stats_snapshot", return_value="SNAPSHOT"),
            patch.object(stack_stats.time, "sleep", side_effect=KeyboardInterrupt),
            patch("builtins.print", side_effect=lambda *a, **kw: printed.append(str(a[0]))),
        ):
            stack_stats.stats(watch=1.5)
        self.assertEqual(len(printed), 1)
        self.assertIn("SNAPSHOT", printed[0])
        self.assertIn("every 1.5s", printed[0])

    def test_headroom_live_stats_includes_codex_ws_savings(self) -> None:
        payload = json.dumps({
            "summary": {
                "api_requests": 10,
                "compression": {"requests_compressed": 10, "total_tokens_before": 3000, "total_tokens_saved_all_layers": 100},
                "codex_ws": {"units_total": 50, "units_modified": 10, "tokens_saved": 900},
                "cost": {"total_saved_usd": 0.0},
            },
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: payload))))):
            live = stack_stats.headroom_live_stats(8782)
        assert live is not None
        self.assertEqual((live["tokens_before"], live["tokens_saved"]), (3900, 1000))
        self.assertAlmostEqual(live["compression_pct"], 1000 * 100.0 / 3900, places=4)

        invalid_ws = json.dumps({
            "summary": {
                "api_requests": 1,
                "compression": {"requests_compressed": 1, "total_tokens_before": 100, "total_tokens_saved_all_layers": 20},
                "codex_ws": {"tokens_saved": -5},
            },
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: invalid_ws))))):
            live_invalid = stack_stats.headroom_live_stats(8782)
        assert live_invalid is not None
        self.assertEqual((live_invalid["tokens_before"], live_invalid["tokens_saved"]), (100, 20))

    def test_headroom_live_stats_enriched_and_aggregation(self) -> None:
        full_payload = json.dumps({
            "summary": {
                "mode": "token",
                "api_requests": 12,
                "compression": {"requests_compressed": 10, "total_tokens_before": 100000, "total_tokens_saved_all_layers": 12000},
                "cost": {"total_saved_usd": 0.30},
            },
            "tokens": {"new_input_tokens": 80000, "new_input_savings_percent": 13.04},
            "prefix_cache": {
                "totals": {"cache_read_tokens": 1200000, "hit_rate": 93.75, "bust_count": 0, "net_savings_usd": 0.21},
            },
        }).encode("utf-8")
        second_payload = json.dumps({
            "summary": {
                "mode": "token",
                "api_requests": 4,
                "compression": {"requests_compressed": 4, "total_tokens_before": 20000, "total_tokens_saved_all_layers": 2500},
                "cost": {"total_saved_usd": 0.05},
            },
            "tokens": {"new_input_tokens": 18239, "new_input_savings_percent": 12.05},
            "prefix_cache": {
                "totals": {"cache_read_tokens": 250752, "hit_rate": 93.22, "bust_count": 1, "net_savings_usd": 0.0511},
            },
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: full_payload))))):
            live = stack_stats.headroom_live_stats(8782)
        assert live is not None
        self.assertEqual(live["mode"], "token")
        self.assertEqual((live["new_input_tokens"], live["cache_read_tokens"], live["cache_busts"]), (80000, 1200000, 0))
        self.assertAlmostEqual(live["new_input_savings_pct"], 13.04)
        self.assertAlmostEqual(live["cache_hit_rate_pct"], 93.75)
        self.assertAlmostEqual(live["cache_savings_usd"], 0.21)

        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: second_payload))))):
            live2 = stack_stats.headroom_live_stats(8781)
        assert live2 is not None
        report = stack_stats.headroom_report([("anthropic", 8781, live2), ("openai", 8782, live), ("google", 8783, None)])
        totals = report["totals"]
        self.assertEqual((totals["cache_read_tokens"], totals["new_input_tokens"], totals["cache_busts"]), (1450752, 98239, 1))
        self.assertAlmostEqual(totals["cache_hit_rate_pct"], 1450752 * 100.0 / (1450752 + 98239), places=4)
        self.assertAlmostEqual(totals["new_input_savings_pct"], 14500 * 100.0 / (98239 + 14500), places=4)
        self.assertAlmostEqual(totals["cache_savings_usd"], 0.2611, places=4)
        rendered = "\n".join(stack_stats_render.render_headroom(report))
        self.assertIn("Prefix cache: 93.7% hit (1,450,752 cached / 98,239 new) | 1 busts | New-input compression: 12.9% | Cache saved: $0.2611", rendered)

        # Partial/invalid types and zero denominators stay None and render cleanly.
        bad_payload = json.dumps({
            "summary": {"api_requests": 1, "mode": 123},
            "tokens": {"new_input_tokens": 0, "new_input_savings_percent": -1.0},
            "prefix_cache": {"totals": {"cache_read_tokens": 0, "hit_rate": float("nan") if False else "bad", "bust_count": True, "net_savings_usd": "nope"}},
        }).encode("utf-8")
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: bad_payload))))):
            zero_live = stack_stats.headroom_live_stats(8782)
        assert zero_live is not None
        self.assertIsNone(zero_live["mode"])
        self.assertIsNone(zero_live["cache_busts"])
        zero_report = stack_stats.headroom_report([("openai", 8782, zero_live)])
        self.assertIsNone(zero_report["totals"]["cache_hit_rate_pct"])
        self.assertIsNone(zero_report["totals"]["new_input_savings_pct"])
        zero_rendered = "\n".join(stack_stats_render.render_headroom(zero_report))
        self.assertIn("Prefix cache: 0 cached", zero_rendered)

        offline_rendered = "\n".join(format_headroom_stats([("openai", 8782, None)]))
        self.assertNotIn("Prefix cache:", offline_rendered)
        with patch.object(stack_stats, "build_opener", return_value=Mock(open=Mock(return_value=nullcontext(SimpleNamespace(read=lambda: b"[]"))))):
            self.assertIsNone(stack_stats.headroom_live_stats(8782))

    def test_stats_export_and_pre_stop_capture(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cfg = runtime_config.RuntimeConfig(mode=Mode.DLP_ONLY, state_dir=root)
            dlp_stats = DLPStats(cfg.stats_file)
            dlp_stats.reset()
            dlp_stats.record_request({"[REDACTED_SECRET_1]": "synthetic fixture"}, endpoint="api.openai.com/v1/responses")
            export_path = root / "exports" / "run-01.json"

            with redirect_stdout(out := StringIO()):
                self.assertEqual(agent_dlp.main(["--mode", "dlp-only", "--state-dir", str(root), "stats", "--export", str(export_path)]), 0)
            self.assertIn("DLP", out.getvalue())
            exported = json.loads(export_path.read_text(encoding="utf-8"))
            self.assertIn("collected_at", exported)
            self.assertEqual(exported["dlp"]["requests"], 1)
            self.assertEqual([p.name for p in export_path.parent.iterdir()], ["run-01.json"])

            with redirect_stdout(json_out := StringIO()):
                stack_stats.stats(recent=0, config=cfg, json_output=True, export_path=export_path)
            self.assertEqual(json.loads(json_out.getvalue())["dlp"]["requests"], 1)

            # Invalid CLI combinations on stack/manager.py entry point.
            for bad_argv in (["--export", str(export_path)], ["--save-stats", str(export_path)]):
                with (
                    patch.object(sys, "argv", [str(ROOT / "src" / "agent_dlp" / "stack" / "manager.py"), "start", *bad_argv]),
                    redirect_stderr(StringIO()),
                    self.assertRaises(SystemExit) as exc,
                ):
                    run_path(sys.argv[0], run_name="__main__")
                self.assertEqual(exc.exception.code, 2)

            # Pre-stop automatic capture when owned processes are running.
            state_path = root / "processes.json"
            write_state(state_path, StackState(
                config=cfg.fingerprint(), mode=Mode.DLP_ONLY, phase=Phase.READY,
                processes=[{"pid": 42, "created": 100.0, "name": "mitmdump", "port": cfg.proxy_port}],
            ))
            events_order: list[str] = []

            def fake_terminate(owners: object, stop_cfg: object) -> None:
                events_order.append("terminate")
                self.assertTrue((root / "last-run-stats.json").is_file())

            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack, "_terminate", side_effect=fake_terminate),
            ):
                stack.stop(cfg)
            self.assertEqual(events_order, ["terminate"])
            captured = json.loads((root / "last-run-stats.json").read_text(encoding="utf-8"))
            self.assertIn("collected_at", captured)
            self.assertEqual(captured["dlp"]["requests"], 1)

            # Repeated stop when already stopped does not overwrite last-run-stats.json.
            (root / "last-run-stats.json").write_text('{"marker": "keep"}', encoding="utf-8")
            with patch.object(stack, "STATE", state_path), patch.object(stack_health, "owned_processes", return_value={}):
                stack.stop(cfg)
            self.assertEqual(json.loads((root / "last-run-stats.json").read_text(encoding="utf-8")), {"marker": "keep"})

            # --save-stats writes to explicit path and fails open if probe raises.
            custom_save = root / "custom-stop.json"
            write_state(state_path, StackState(
                config=cfg.fingerprint(), mode=Mode.DLP_ONLY, phase=Phase.READY,
                processes=[{"pid": 42, "created": 100.0, "name": "mitmdump", "port": cfg.proxy_port}],
            ))
            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack, "_terminate") as term_mock,
            ):
                stack.stop(cfg, save_stats=custom_save)
            term_mock.assert_called_once()
            self.assertTrue(custom_save.is_file())

            with (
                patch.object(stack, "STATE", state_path),
                patch.object(stack_health, "owned_processes", return_value={42: Mock()}),
                patch.object(stack_stats, "collect_stats", side_effect=OSError("probe failed")),
                patch.object(stack, "_terminate") as term_fail_open,
            ):
                stack.stop(cfg, save_stats=root / "missing.json")
            term_fail_open.assert_called_once()
            self.assertFalse((root / "missing.json").exists())

    def test_read_dlp_report_retries_transient_permission_error(self) -> None:
        body = json.dumps({"schema_version": 2, "requests": 3})
        calls = 0

        def flaky_read(self_path: Path, *args: Any, **kwargs: Any) -> str:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise PermissionError("sharing violation")
            return body

        with patch.object(Path, "read_text", autospec=True, side_effect=flaky_read), patch.object(stack_fs.time, "sleep") as sleep_mock:
            report = stack_dlp_stats.read_dlp_report(Path("dlp-stats.json"), 8)
        self.assertTrue(report["available"])
        self.assertEqual(report["requests"], 3)
        self.assertEqual(calls, 3)
        self.assertEqual(sleep_mock.call_count, 2)

        with (
            patch.object(Path, "read_text", side_effect=PermissionError("locked")),
            patch.object(stack_fs.time, "sleep") as sleep_fail,
            self.assertRaisesRegex(RuntimeError, "unreadable or corrupt"),
        ):
            stack_dlp_stats.read_dlp_report(Path("dlp-stats.json"), 8)
        self.assertEqual(sleep_fail.call_count, 4)

    def test_stack_registry_stays_checkout_scoped_and_atomic_io_retries(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            registry = root / "checkout-logs" / "processes.json"
            cfg = replace(DEFAULT_CONFIG, state_dir=root / "custom-state")
            with patch.object(stack, "STATE", registry):
                with stack.stack_lock():
                    self.assertTrue((registry.parent / "stack.lock").is_file())
                    self.assertFalse((cfg.state_dir / "stack.lock").exists())
                self.assertEqual(stack.status(cfg)["state"], Phase.STOPPED)

                original = StackState(config=cfg.fingerprint(), phase=Phase.STARTING, processes=[])
                fake_proc = Mock(pid=4242, poll=Mock(return_value=None))
                with patch.object(stack_health, "process_identity", return_value={"pid": 4242, "created": 100.0}):
                    updated = stack._record_service(original, "mitmdump", cfg.proxy_port, fake_proc, cfg)
                self.assertEqual(original.processes, [])
                self.assertEqual(len(updated.processes), 1)
                self.assertEqual(read_state(registry).processes, updated.processes)
                self.assertFalse((cfg.state_dir / "processes.json").exists())

            target = root / "export.json"
            with (
                patch.object(Path, "replace", autospec=True, side_effect=[PermissionError("busy"), target]) as replace_mock,
                patch.object(stack_fs.time, "sleep") as sleep_mock,
            ):
                written = stack_fs.write_json_atomic(target, {"ok": True}, allow_nan=False)
            self.assertEqual(written, target)
            self.assertEqual(replace_mock.call_count, 2)
            self.assertEqual(sleep_mock.call_count, 1)

    def test_disable_script_reload_cancels_active_watchers(self) -> None:
        active_task = Mock(done=Mock(return_value=False))
        finished_task = Mock(done=Mock(return_value=True))
        loader = SimpleNamespace(addons=[
            SimpleNamespace(reloadtask=active_task),
            SimpleNamespace(reloadtask=finished_task),
            SimpleNamespace(reloadtask=None),
        ])
        addons = Mock(get=Mock(return_value=loader))
        fake_ctx = SimpleNamespace(master=SimpleNamespace(addons=addons))
        with patch.object(dlp_headroom_addon, "ctx", fake_ctx):
            dlp_headroom_addon._disable_script_reload()
        addons.get.assert_called_once_with("scriptloader")
        active_task.cancel.assert_called_once()
        finished_task.cancel.assert_not_called()

        with patch.object(dlp_headroom_addon, "ctx", SimpleNamespace(master=None)):
            dlp_headroom_addon._disable_script_reload()

    def test_ready_rejects_proxy_after_addon_script_error(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            cfg = runtime_config.RuntimeConfig(state_dir=Path(folder))
            log = cfg.state_dir / "mitmdump.log"
            with patch.object(stack_health, "listening", return_value=True):
                self.assertFalse(stack_health.ready(cfg.proxy_port, cfg, scanner_started=False))
                self.assertTrue(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("DLP scanners ready\n", encoding="utf-8")
                self.assertTrue(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("DLP scanners ready\nerror in script addon.py\n", encoding="utf-8")
                self.assertFalse(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("DLP scanners ready\nAddon error: duplicate\n", encoding="utf-8")
                self.assertFalse(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))
                log.write_text("error in script addon.py\nDLP scanners ready\n", encoding="utf-8")
                self.assertTrue(stack_health.ready(cfg.proxy_port, cfg, scanner_started=True))

    def test_stack_ensure_starts_only_when_not_ready(self):
        with (patch.object(stack, "status", side_effect=[{"state": Phase.STOPPED}, {"state": Phase.READY}]),
              patch.object(stack, "start") as start_mock):
            stack.ensure()
            start_mock.assert_called_once_with(DEFAULT_CONFIG)
            start_mock.reset_mock()
            stack.ensure()
            start_mock.assert_not_called()

    def test_stack_detects_exit_of_previously_ready_service(self) -> None:
        ready_child = cast(Popen[bytes], Mock(poll=Mock(side_effect=[None, 1])))
        pending_child = cast(Popen[bytes], Mock(poll=Mock(return_value=None)))
        children = [("openai", 8782, ready_child), ("mitmdump", 8080, pending_child)]
        with (
            patch.object(stack, "_service_ready", side_effect=lambda pid, port, config, timeout: port == 8782) as ready_mock,
            patch.object(stack.time, "sleep"),
            self.assertRaisesRegex(RuntimeError, "openai exited"),
        ):
            stack.wait_until_ready(children)
        self.assertEqual(ready_mock.call_count, 2)

    def test_recent_redactions_feed_caps_events_tokens_and_hides_values(self):
        with tempfile.TemporaryDirectory() as folder:
            stats_path = Path(folder) / "dlp-stats.json"
            dlp_stats = DLPStats(stats_path)
            dlp_stats.reset()
            for idx in range(MAX_RECENT_EVENTS + 3):
                mapping = {
                    f"[REDACTED_SECRET_{idx}_{slot}]": f"raw-secret-{idx}-{slot}"
                    for slot in range(MAX_EVENT_TOKENS + 2)
                }
                mapping[f"[REDACTED_LITERAL_{idx}]"] = "literal-placeholder"
                dlp_stats.record_request(mapping, endpoint=f"api.openai.com/v1/responses-{idx}")
            dlp_stats.record_request({}, endpoint="api.openai.com/v1/clean")

            raw = stats_path.read_text(encoding="utf-8")
            self.assertNotIn("raw-secret-", raw)
            self.assertNotIn("literal-placeholder", raw)
            saved = json.loads(raw)
            recent = saved["recent"]
            self.assertEqual(len(recent), MAX_RECENT_EVENTS)
            self.assertEqual(recent[0]["endpoint"], "api.openai.com/v1/responses-3")
            self.assertEqual(recent[-1]["endpoint"], f"api.openai.com/v1/responses-{MAX_RECENT_EVENTS + 2}")
            self.assertEqual(recent[-1]["total"], MAX_EVENT_TOKENS + 2)
            self.assertEqual(len(recent[-1]["tokens"]), MAX_EVENT_TOKENS)
            self.assertTrue(all("_LITERAL_" not in tok for tok in recent[-1]["tokens"]))

            rendered = "\n".join(format_dlp_stats(stats_path, recent_limit=2))
            self.assertIn("Recent Redactions", rendered)
            self.assertIn(f"api.openai.com/v1/responses-{MAX_RECENT_EVENTS + 2}", rendered)
            self.assertNotIn("api.openai.com/v1/responses-3", rendered.split("Recent Redactions")[1])
            self.assertIn(f"(+{MAX_EVENT_TOKENS} more)", rendered)
            self.assertNotIn("raw-secret-", rendered)

            hidden = "\n".join(format_dlp_stats(stats_path, recent_limit=0))
            self.assertNotIn("Recent Redactions", hidden)
            with self.assertRaises(RuntimeError):
                stack_stats.stats(recent=-1)

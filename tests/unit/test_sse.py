import json
import time
import unittest
from typing import Any
from unittest.mock import patch

from agent_dlp.dlp import sse as sse_module
from agent_dlp.dlp.sse import MAX_BODY, SSE, restore_json, split_safe_and_hold
from agent_dlp.proxy import (
    response_handler as proxy_response_handler,
)
from benchmarks.protocol_fixtures import TRANSCRIPTS, encode_stream, stream_contract
from tests.unit.support import encode_sse, parse_sse_events


class CrossEventSseTests(unittest.TestCase):
    def test_expected_missing_placeholder_split_across_delta_events(self) -> None:
        token = "[REDACTED_PROJECT_12345]"
        literal = "[REDACTED_PROJECT_123]"
        payloads = [
            (None, {"choices": [{"index": 0, "delta": {"content": part}}]})
            for part in (token[:12], token[12:] + literal)
        ]
        stream = SSE({}, expected_missing=frozenset({token}))
        wire = stream(encode_sse([*payloads, (None, "[DONE]")])) + stream(b"")
        observed = "".join(
            event["choices"][0]["delta"]["content"]
            for event in parse_sse_events(wire)
            if isinstance(event, dict)
        )
        self.assertEqual(observed, token + literal)
        self.assertEqual(stream.expected_mapping_misses, 1)
        self.assertEqual(stream.restored_placeholders, 0)

    def test_provider_transcripts_are_invariant_under_byte_fragmentation(self) -> None:
        from itertools import pairwise

        placeholder = "[REDACTED_SECRET_123456]"
        original = 'fixture-☕-"quoted"'
        for path, transcript in TRANSCRIPTS.items():
            expected = stream_contract(encode_stream(transcript(original)))
            for separator in (b"\n", b"\r\n"):
                wire = encode_stream(transcript(placeholder), separator)
                for seed in range(5):
                    with self.subTest(path=path, separator=separator, seed=seed):
                        stream = SSE({placeholder: original})
                        offsets = (0, *range(1 + seed, len(wire), 11 + seed * 2), len(wire))
                        restored = b"".join(stream(wire[left:right]) for left, right in pairwise(offsets))
                        self.assertEqual(stream_contract(restored + stream(b"")), expected)

    @staticmethod
    def _join_chat_tool_args(events: list[Any], tool_index: int) -> str:
        out: list[str] = []
        for ev in events:
            if not isinstance(ev, dict):
                continue
            for tc in ev["choices"][0]["delta"].get("tool_calls", []):
                if tc["index"] == tool_index:
                    out.append(tc["function"]["arguments"])
        return "".join(out)

    def test_anthropic_text_thinking_and_escaped_input_json_deltas(self):
        tok_user = "[REDACTED_USERNAME_11100000]"
        tok_sec = "[REDACTED_SECRET_11100001]"
        secret_val = 'Tajne"Haslo\\123\nline2'
        mapping = {tok_user: "alice_dev", tok_sec: secret_val}

        text_full = rf"Path C:\Users\{tok_user}\app.py ready"
        json_full = f'{{"secret":"{tok_sec}","ok":true}}'
        for step in (1, 2, 5):
            with self.subTest(step=step):
                payloads: list[tuple[str | None, Any]] = []
                for idx in range(0, len(text_full), step):
                    payloads.append(("content_block_delta", {
                        "type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": text_full[idx:idx + step]},
                    }))
                payloads.append(("content_block_stop", {"type": "content_block_stop", "index": 0}))
                for idx in range(0, len(json_full), step):
                    payloads.append(("content_block_delta", {
                        "type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": json_full[idx:idx + step]},
                    }))
                payloads.append(("content_block_stop", {"type": "content_block_stop", "index": 1}))
                wire = encode_sse(payloads)
                stream = SSE(mapping.copy())
                out = stream(wire) + stream(b"")
                self.assertEqual(stream.restored_placeholders, 2)
                self.assertEqual(stream.decode_fallbacks, 0)
                events = parse_sse_events(out)
                rebuilt_text = "".join(
                    ev["delta"]["text"] for ev in events
                    if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "text_delta"
                )
                rebuilt_json = "".join(
                    ev["delta"]["partial_json"] for ev in events
                    if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "input_json_delta"
                )
                self.assertEqual(rebuilt_text, r"Path C:\Users\alice_dev\app.py ready")
                self.assertEqual(json.loads(rebuilt_json), {"secret": secret_val, "ok": True})

    def test_openai_chat_interleaved_tool_calls_and_finish_flush(self):
        tok_a = "[REDACTED_SECRET_22200000]"
        tok_b = "[REDACTED_IP_ADDRESS_22200001]"
        mapping = {tok_a: 'val"A\\1', tok_b: "192.168.1.55"}
        arg_a = f'{{"k":"{tok_a}"}}'
        arg_b = f'{{"ip":"{tok_b}"}}'
        payloads: list[tuple[str | None, Any]] = [
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"content": "Hi [RED"}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": arg_a[:12]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "function": {"arguments": arg_b[:14]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": arg_a[12:]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 1, "function": {"arguments": arg_b[14:]}}]}, "finish_reason": None}]}),
            (None, {"id": "c1", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]}),
            (None, "[DONE]"),
        ]
        stream = SSE(mapping.copy())
        events = parse_sse_events(stream(encode_sse(payloads)) + stream(b""))
        content_out = "".join(
            ev["choices"][0]["delta"].get("content", "") for ev in events if isinstance(ev, dict)
        )
        tool_0 = self._join_chat_tool_args(events, 0)
        tool_1 = self._join_chat_tool_args(events, 1)
        self.assertEqual(content_out, "Hi [RED")
        self.assertEqual(json.loads(tool_0), {"k": 'val"A\\1'})
        self.assertEqual(json.loads(tool_1), {"ip": "192.168.1.55"})

    def test_anthropic_thinking_delta_done_flush_and_edge_cases(self):
        tok = "[REDACTED_SECRET_77700000]"
        mapping = {tok: "secret-thought"}
        payloads: list[tuple[str | None, Any]] = [
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Check [RED"}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "ACTED_SECRET_77700000] tail [RED"}}),
            ("message_stop", {"type": "message_stop"}),
        ]
        stream = SSE(mapping.copy())
        events = parse_sse_events(stream(encode_sse(payloads)) + stream(b""))
        thought = "".join(ev["delta"]["thinking"] for ev in events if ev.get("delta", {}).get("type") == "thinking_delta")
        # Thinking text is signed, so the client must receive exactly what it has to send back.
        self.assertEqual(thought, f"Check {tok} tail [RED")
        block = {"type": "thinking", "thinking": f"Check {tok}", "signature": "c2ln"}
        self.assertEqual(restore_json({"content": [block, {"type": "text", "text": tok}]}, mapping),
                         {"content": [block, {"type": "text", "text": "secret-thought"}]})

        # [DONE] flushes unflushed OpenAI delta buffer; empty mapping & invalid JSON pass through.
        done_wire = encode_sse([
            (None, {"id": "c2", "choices": [{"index": 0, "delta": {"content": "Hi [RED"}, "finish_reason": None}]}),
            (None, "[DONE]"),
        ])
        done_stream = SSE(mapping.copy())
        done_events = parse_sse_events(done_stream(done_wire) + done_stream(b""))
        self.assertEqual("".join(ev["choices"][0]["delta"].get("content", "") for ev in done_events if isinstance(ev, dict)), "Hi [RED")
        self.assertEqual(SSE({})(done_wire), done_wire)
        bad_json = b"data: {not-json}\n\n"
        self.assertIn(b"event: error", SSE(mapping.copy())(bad_json))
        oversized = SSE(mapping.copy())
        self.assertIn(b"event: error", oversized(b"x" * (MAX_BODY + 1)))
        self.assertTrue(oversized.failed)
        self.assertEqual(oversized(b"more"), b"")

    def test_openai_responses_text_args_and_done_snapshot(self):
        tok = "[REDACTED_SECRET_33300000]"
        secret = 'pw="abc\\def"'
        mapping = {tok: secret}
        full_text = f"Use {tok} now"
        full_args = f'{{"pw":"{tok}"}}'
        payloads: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[:10]}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[10:20]}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[20:]}),
            ("response.output_text.done", {"type": "response.output_text.done", "item_id": "m1", "output_index": 0, "content_index": 0, "text": full_text}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[:14]}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[14:]}),
            ("response.function_call_arguments.done", {"type": "response.function_call_arguments.done", "item_id": "f1", "output_index": 1, "arguments": full_args}),
        ]
        stream = SSE(mapping.copy())
        events = parse_sse_events(stream(encode_sse(payloads)) + stream(b""))
        delta_text = "".join(ev["delta"] for ev in events if ev.get("type") == "response.output_text.delta")
        done_text = next(ev["text"] for ev in events if ev.get("type") == "response.output_text.done")
        delta_args = "".join(ev["delta"] for ev in events if ev.get("type") == "response.function_call_arguments.delta")
        done_args = next(ev["arguments"] for ev in events if ev.get("type") == "response.function_call_arguments.done")
        self.assertEqual(delta_text, f"Use {secret} now")
        self.assertEqual(done_text, f"Use {secret} now")
        self.assertEqual(json.loads(delta_args), {"pw": secret})
        self.assertEqual(json.loads(done_args), {"pw": secret})

    def test_gemini_and_cloudcode_envelope_with_finish_reason(self):
        tok = "[REDACTED_EMAIL_ADDRESS_44400000]"
        mapping = {tok: "dev@acme.pl"}
        msg = f"Mail {tok} or [RED"
        for wrapped in (False, True):
            with self.subTest(wrapped=wrapped):
                chunks_txt = [msg[:10], msg[10:25], msg[25:]]
                payloads: list[tuple[str | None, Any]] = []
                for idx, piece in enumerate(chunks_txt):
                    cand: dict[str, Any] = {"index": 0, "content": {"role": "model", "parts": [{"text": piece}]}}
                    if idx == len(chunks_txt) - 1:
                        cand["finishReason"] = "STOP"
                    body: dict[str, Any] = {"candidates": [cand]}
                    payloads.append((None, {"response": body} if wrapped else body))
                stream = SSE(mapping.copy())
                events = parse_sse_events(stream(encode_sse(payloads)) + stream(b""))
                parts = [
                    (ev["response"] if wrapped else ev)["candidates"][0]["content"]["parts"][0]["text"]
                    for ev in events
                ]
                self.assertEqual("".join(parts), "Mail dev@acme.pl or [RED")

    def test_false_alarm_literal_and_combined_tcp_chunk_fuzz(self):
        tok_lit = "[REDACTED_LITERAL_55500000]"
        tok_sec = "[REDACTED_SECRET_55500001]"
        mapping = {tok_lit: "[REDACTED_FAKE_1]", tok_sec: "arr[0]"}
        full = f"Literal {tok_lit} then [RED] and {tok_sec} end [RED"
        payloads: list[tuple[str | None, Any]] = [
            ("content_block_delta", {
                "type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": full[idx:idx + 4]},
            })
            for idx in range(0, len(full), 4)
        ]
        wire = encode_sse(payloads)
        for tcp_step in (1, 3, 17, len(wire)):
            with self.subTest(tcp_step=tcp_step):
                stream = SSE(mapping.copy())
                out = b"".join(stream(wire[i:i + tcp_step]) for i in range(0, len(wire), tcp_step)) + stream(b"")
                events = parse_sse_events(out)
                rebuilt = "".join(ev["delta"]["text"] for ev in events)
                self.assertEqual(rebuilt, "Literal [REDACTED_FAKE_1] then [RED] and arr[0] end [RED")
                self.assertFalse(stream.pending)
                self.assertFalse(stream.mapping)

    def test_openai_chat_reasoning_content_and_reasoning_deltas(self):
        tok_rc = "[REDACTED_SECRET_88800001]"
        tok_rs = "[REDACTED_EMAIL_ADDRESS_88800002]"
        mapping = {tok_rc: "sk-reason-1", tok_rs: "dev@acme.pl"}
        payloads = [
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning_content": f"Think {tok_rc[:9]}"}, "finish_reason": None}]}),
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning_content": f"{tok_rc[9:]}!"}, "finish_reason": None}]}),
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning": f"Who {tok_rs[:12]}"}, "finish_reason": None}]}),
            (None, {"id": "r1", "choices": [{"index": 0, "delta": {"reasoning": tok_rs[12:], "content": "ok"}, "finish_reason": "stop"}]}),
        ]
        stream = SSE(mapping.copy())
        events = parse_sse_events(stream(encode_sse(payloads)) + stream(b""))
        reasoning_content = "".join(ev["choices"][0]["delta"].get("reasoning_content", "") for ev in events)
        reasoning = "".join(ev["choices"][0]["delta"].get("reasoning", "") for ev in events)
        self.assertEqual(reasoning_content, "Think sk-reason-1!")
        self.assertEqual(reasoning, "Who dev@acme.pl")

    def test_adversarial_brackets_keep_pending_bounded_and_fast(self):
        tok = "[REDACTED_SECRET_66600000]"
        mapping = {tok: "real-secret"}
        payloads = [
            (None, {"type": "response.output_text.delta", "item_id": "x", "output_index": 0, "content_index": 0, "delta": "[" * 10})
            for _ in range(500)
        ]
        wire = encode_sse(payloads)
        stream = SSE(mapping.copy())
        start = time.perf_counter()
        out = stream(wire) + stream(b"")
        elapsed = time.perf_counter() - start
        events = parse_sse_events(out)
        self.assertEqual("".join(ev["delta"] for ev in events), "[" * 5000)
        self.assertLess(elapsed, 0.5)

    def test_openai_responses_scoped_completion_preserves_interleaved_pending_channels(self) -> None:
        tok_text = "[REDACTED_SECRET_77700001]"
        tok_args = "[REDACTED_SECRET_77700002]"
        secret_text = "alpha-secret"
        secret_args = 'arg"with\\slash'
        mapping = {tok_text: secret_text, tok_args: secret_args}
        full_text = f"Lead {tok_text} tail"
        full_args = json.dumps({"pw": tok_args}, separators=(",", ":"))

        text_done_first: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[:12]}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[:14]}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": full_text[12:]}),
            ("response.output_text.done", {"type": "response.output_text.done", "item_id": "m1", "output_index": 0, "content_index": 0, "text": full_text}),
            ("response.content_part.done", {"type": "response.content_part.done", "item_id": "m1", "output_index": 0, "content_index": 0}),
            ("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": {"id": "m1"}}),
            ("response.function_call_arguments.delta", {"type": "response.function_call_arguments.delta", "item_id": "f1", "output_index": 1, "delta": full_args[14:]}),
            ("response.function_call_arguments.done", {"type": "response.function_call_arguments.done", "item_id": "f1", "output_index": 1, "arguments": full_args}),
            ("response.output_item.done", {"type": "response.output_item.done", "output_index": 1, "item": {"id": "f1"}}),
            ("response.completed", {"type": "response.completed", "response": {"id": "r1", "status": "completed"}}),
        ]
        wire = encode_sse(text_done_first)
        for step in (1, 3, 7, 19, len(wire)):
            with self.subTest(step=step):
                stream = SSE(mapping.copy())
                out = b"".join(stream(wire[i:i + step]) for i in range(0, len(wire), step)) + stream(b"")
                events = parse_sse_events(out)
                self._assert_responses_reconstructed(events, secret_text, secret_args)

    def _assert_responses_reconstructed(self, events: list[Any], secret_text: str, secret_args: str) -> None:
        delta_text = "".join(ev["delta"] for ev in events if ev.get("type") == "response.output_text.delta")
        delta_args = "".join(ev["delta"] for ev in events if ev.get("type") == "response.function_call_arguments.delta")
        self.assertEqual(delta_text, f"Lead {secret_text} tail")
        self.assertEqual(json.loads(delta_args), {"pw": secret_args})
        self.assertEqual(next(ev["text"] for ev in events if ev.get("type") == "response.output_text.done"), delta_text)
        self.assertEqual(
            json.loads(next(ev["arguments"] for ev in events if ev.get("type") == "response.function_call_arguments.done")),
            {"pw": secret_args},
        )

    def test_openai_responses_part_done_and_terminal_stream_flushing(self) -> None:
        tok_text = "[REDACTED_SECRET_77700001]"
        secret_text = "alpha-secret"
        mapping = {tok_text: secret_text}
        full_text = f"Lead {tok_text} tail"

        # Same item with two content parts: content_part.done on part 0 must not flush part 1.
        part_payloads: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": "part0"}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 1, "delta": full_text[:12]}),
            ("response.content_part.done", {"type": "response.content_part.done", "item_id": "m1", "output_index": 0, "content_index": 0}),
            ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 1, "delta": full_text[12:]}),
            ("response.completed", {"type": "response.completed"}),
        ]
        part_stream = SSE(mapping.copy())
        part_events = parse_sse_events(part_stream(encode_sse(part_payloads)) + part_stream(b""))
        part1_text = "".join(
            ev["delta"] for ev in part_events
            if ev.get("type") == "response.output_text.delta" and ev.get("content_index") == 1
        )
        self.assertEqual(part1_text, f"Lead {secret_text} tail")
        self.assertEqual(part_stream.restored_placeholders, 1)

        # Terminal stream events drain remaining partial prefixes exactly once.
        for term_type in ("response.completed", "response.incomplete", "response.failed"):
            with self.subTest(term_type=term_type):
                term_stream = SSE(mapping.copy())
                partial = encode_sse([
                    ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "output_index": 0, "content_index": 0, "delta": "Hi [RED"}),
                    (term_type, {"type": term_type}),
                ])
                out = term_stream(partial)
                eof_out = term_stream(b"")
                self.assertEqual(eof_out, b"")
                term_events = parse_sse_events(out)
                self.assertEqual(
                    "".join(ev["delta"] for ev in term_events if ev.get("type") == "response.output_text.delta"),
                    "Hi [RED",
                )
                self.assertEqual(term_stream.pending_bytes, 0)
                self.assertEqual(term_stream.restored_placeholders, 0)

    def test_sse_pending_channel_and_byte_limits_and_cleanup(self) -> None:
        tok = "[REDACTED_SECRET_99900001]"
        mapping = {tok: "secret-val"}

        def delta_wire(item_id: str, delta: str) -> bytes:
            return encode_sse([
                ("response.output_text.delta", {
                    "type": "response.output_text.delta", "item_id": item_id, "output_index": 0, "content_index": 0, "delta": delta,
                }),
            ])

        # Channel count boundary: 2 allowed, 3rd aborts stream and isolates concurrent stream.
        limited_channels = SSE(mapping.copy(), max_pending_channels=2, max_pending_bytes=4096)
        concurrent = SSE(mapping.copy(), max_pending_channels=2, max_pending_bytes=4096)
        self.assertTrue(limited_channels(delta_wire("c1", tok[:6])))
        self.assertTrue(limited_channels(delta_wire("c2", tok[:6])))
        self.assertEqual(len(limited_channels.pending), 2)
        self.assertTrue(concurrent(delta_wire("ok1", tok[:8])))
        with self.assertLogs("ai-dlp", level="WARNING") as logs:
            overflow_out = limited_channels(delta_wire("c3", tok[:6]))
        self.assertIn(b"event: error", overflow_out)
        self.assertTrue(limited_channels.failed)
        self.assertEqual(limited_channels.pending, {})
        self.assertEqual(limited_channels.pending_bytes, 0)
        self.assertEqual(limited_channels.mapping, {})
        self.assertEqual(limited_channels.buffer, bytearray())
        self.assertNotIn("c3", logs.output[0])
        self.assertNotIn("secret-val", logs.output[0])
        self.assertEqual(limited_channels(delta_wire("c4", "ignored")), b"")

        # Concurrent stream still completes normally.
        concurrent_out = concurrent(delta_wire("ok1", tok[8:])) + concurrent(b"")
        self.assertEqual(parse_sse_events(concurrent_out)[0]["delta"], "secret-val")
        self.assertEqual(concurrent.pending_bytes, 0)

        # Replacing or completing a pending channel returns its exact budget.
        budget_probe = SSE(mapping.copy())
        budget_probe(delta_wire("b1", tok[:6]))
        one_entry_bytes = budget_probe.pending_bytes
        self.assertGreater(one_entry_bytes, 0)
        budget_probe(delta_wire("b1", tok[6:]))
        self.assertEqual(budget_probe.pending_bytes, 0)

        # Byte limit boundary: exact capacity passes, +1 byte aborts.
        exact_bytes = SSE(mapping.copy(), max_pending_channels=10, max_pending_bytes=one_entry_bytes)
        self.assertTrue(exact_bytes(delta_wire("b1", tok[:6])))
        self.assertEqual(exact_bytes.pending_bytes, one_entry_bytes)
        self.assertTrue(exact_bytes(delta_wire("b1", tok[6:])))
        self.assertEqual(exact_bytes.pending_bytes, 0)
        self.assertTrue(exact_bytes(delta_wire("b1", tok[:6])))
        exact_bytes(b"")
        self.assertEqual(exact_bytes.pending_bytes, 0)

        too_small = SSE(mapping.copy(), max_pending_channels=10, max_pending_bytes=one_entry_bytes - 1)
        with self.assertLogs("ai-dlp", level="WARNING"):
            self.assertIn(b"event: error", too_small(delta_wire("b1", tok[:6])))
        self.assertTrue(too_small.failed)
        self.assertEqual(too_small.pending_bytes, 0)

        # [DONE] + EOF terminal path also releases all pending state.
        done_stream = SSE(mapping.copy())
        done_stream(delta_wire("d1", tok[:6]) + b"data: [DONE]\n\n")
        self.assertEqual(done_stream.pending_bytes, 0)
        self.assertEqual(done_stream.pending, {})
        done_stream(b"")
        self.assertEqual(done_stream.mapping, {})

    def test_gemini_mixed_text_and_non_text_parts_restore_without_double_processing(self) -> None:
        tok_user = "[REDACTED_USERNAME_44500001]"
        tok_lit = "[REDACTED_LITERAL_44500002]"
        tok_sec = "[REDACTED_SECRET_44500003]"
        mapping = {tok_user: "alice_dev", tok_lit: tok_user, tok_sec: "s3cr3t-code"}

        for wrapped in (False, True):
            with self.subTest(wrapped=wrapped):
                mixed = {
                    "candidates": [{
                        "index": 0,
                        "content": {
                            "role": "model",
                            "parts": [
                                {"text": f"Keep literal {tok_lit}"},
                                {
                                    "functionCall": {
                                        "name": "read_file",
                                        "args": {"include": f"/Users/{tok_user}/secret.py"},
                                    },
                                },
                            ],
                        },
                        "finishReason": "STOP",
                    }],
                }
                wire = encode_sse([(None, {"response": mixed} if wrapped else mixed)])
                stream = SSE(mapping.copy())
                events = parse_sse_events(stream(wire) + stream(b""))
                parts = (events[0]["response"] if wrapped else events[0])["candidates"][0]["content"]["parts"]
                self.assertEqual(parts[0]["text"], f"Keep literal {tok_user}")
                self.assertEqual(parts[1]["functionCall"]["args"]["include"], "/Users/alice_dev/secret.py")

        split_payloads: list[tuple[str | None, Any]] = [
            (None, {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": f"Run {tok_sec[:8]}"}]}}]}),
            (None, {"candidates": [{
                "index": 0,
                "content": {
                    "role": "model",
                    "parts": [
                        {"text": tok_sec[8:]},
                        {"executableCode": {"language": "PYTHON", "code": f"print('{tok_user}')"}},
                    ],
                },
                "finishReason": "STOP",
            }]}),
        ]
        stream = SSE(mapping.copy())
        split_events = parse_sse_events(stream(encode_sse(split_payloads)) + stream(b""))
        rebuilt = "".join(
            part["text"]
            for ev in split_events
            for part in ev["candidates"][0]["content"]["parts"]
            if "text" in part
        )
        self.assertEqual(rebuilt, "Run s3cr3t-code")
        self.assertEqual(split_events[1]["candidates"][0]["content"]["parts"][1]["executableCode"]["code"], "print('alice_dev')")

        escaped_wire = (
            b'data: {"candidates":[{"index":0,"content":{"role":"model","parts":'
            b'[{"text":"ok"},{"functionCall":{"name":"read","args":{"path":"\\u005bREDACTED_USERNAME_44500001]"}}}]'
            b'},"finishReason":"STOP"}]}\n\n'
        )
        esc_stream = SSE(mapping.copy())
        esc_events = parse_sse_events(esc_stream(escaped_wire) + esc_stream(b""))
        self.assertEqual(
            esc_events[0]["candidates"][0]["content"]["parts"][1]["functionCall"]["args"]["path"],
            "alice_dev",
        )

    def test_openai_chat_legacy_function_call_and_mixed_non_slot_fields(self) -> None:
        tok_sec = "[REDACTED_SECRET_44600001]"
        tok_user = "[REDACTED_USERNAME_44600002]"
        secret = 'pw="a\\b"'
        mapping = {tok_sec: secret, tok_user: "alice_dev"}
        full_args = f'{{"pw":"{tok_sec}"}} [RED'
        cut = len(full_args) // 2
        payloads: list[tuple[str | None, Any]] = [
            (None, {"id": "fc1", "choices": [{"index": 0, "delta": {"content": "", "function_call": {"name": "run", "arguments": full_args[:cut]}}, "finish_reason": None}]}),
            (None, {"id": "fc1", "choices": [{"index": 0, "delta": {"content": "", "function_call": {"arguments": full_args[cut:]}}, "finish_reason": "function_call"}]}),
            (None, {"id": "fc1", "choices": [{"index": 0, "delta": {"content": "ok", "audio": {"transcript": f"say {tok_user}"}}, "finish_reason": "stop"}]}),
            (None, "[DONE]"),
        ]
        stream = SSE(mapping.copy())
        events = parse_sse_events(stream(encode_sse(payloads)) + stream(b""))
        fn_args = "".join(
            ev["choices"][0]["delta"]["function_call"]["arguments"]
            for ev in events
            if isinstance(ev, dict) and "function_call" in ev["choices"][0]["delta"]
        )
        self.assertEqual(fn_args, f'{{"pw":{json.dumps(secret)}}} [RED')
        self.assertEqual(events[2]["choices"][0]["delta"]["audio"]["transcript"], "say alice_dev")

    def test_openai_responses_flush_omits_duplicate_sequence_number(self) -> None:
        tok = "[REDACTED_SECRET_44700001]"
        mapping = {tok: "secret-val"}
        payloads: list[tuple[str | None, Any]] = [
            ("response.output_text.delta", {
                "type": "response.output_text.delta",
                "item_id": "m1",
                "output_index": 0,
                "content_index": 0,
                "sequence_number": 1,
                "delta": "Hi [RED",
            }),
            ("response.output_text.done", {
                "type": "response.output_text.done",
                "item_id": "m1",
                "output_index": 0,
                "content_index": 0,
                "sequence_number": 2,
                "text": "Hi [RED",
            }),
        ]
        stream = SSE(mapping.copy())
        events = parse_sse_events(stream(encode_sse(payloads)) + stream(b""))
        self.assertEqual(len(events), 3)
        flushed_ev = events[1]
        self.assertEqual(flushed_ev["delta"], "[RED")
        self.assertNotIn("sequence_number", flushed_ev)
        seq_nums = [ev["sequence_number"] for ev in events if "sequence_number" in ev]
        self.assertEqual(seq_nums, [1, 2])

    def test_split_safe_and_hold_prefix_index_and_large_mapping_speed(self) -> None:
        mapping = {
            f"[REDACTED_IP_ADDRESS_12345678901234567890123456789{i:05d}]": f"10.0.{i // 256}.{i % 256}"
            for i in range(4096)
        }
        sorted_keys = tuple(sorted(mapping))
        max_len = max(len(key) for key in sorted_keys)
        sample_key = sorted_keys[0]
        cases = (
            ("items[0] = arr[idx]", "items[0] = arr[idx]", ""),
            ("lead [", "lead ", "["),
            ("lead [RED", "lead ", "[RED"),
            ("lead [REDACTED_", "lead ", "[REDACTED_"),
            (f"lead {sample_key[:24]}", "lead ", sample_key[:24]),
            ("lead [REDACTED_FAKE_999", "lead [REDACTED_FAKE_999", ""),
            (f"lead {sample_key}", "lead 10.0.0.0", ""),
        )
        for text, exp_safe, exp_held in cases:
            self.assertEqual(split_safe_and_hold(text, mapping, max_len), (exp_safe, exp_held))
            self.assertEqual(split_safe_and_hold(text, mapping, max_len, sorted_keys=sorted_keys), (exp_safe, exp_held))

        deltas = [f"items[{i}][idx] = values[{i % 7}] + list[str]" for i in range(500)]
        adv_deltas = [f"text [REDACTED_FAKE_{i:05d}" for i in range(500)]
        start = time.perf_counter()
        for delta in deltas + adv_deltas:
            split_safe_and_hold(delta, mapping, max_len, sorted_keys=sorted_keys)
        self.assertLess(time.perf_counter() - start, 0.5)

    def test_sse_fast_path_bypass_for_chat_and_gemini_streams(self) -> None:
        tok = "[REDACTED_SECRET_44800001]"
        mapping = {tok: "top-secret"}
        chat_chunk = encode_sse([(
            None,
            {"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": "items[0] = arr[1]"}, "finish_reason": None}]},
        )])
        gemini_chunk = encode_sse([(
            None,
            {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": "list[str]"}]}}]},
        )])
        with patch.object(sse_module.json, "loads", wraps=json.loads) as mock_loads:
            stream = SSE(mapping.copy())
            start = time.perf_counter()
            out = stream(chat_chunk * 1000 + gemini_chunk * 1000) + stream(b"")
            elapsed = time.perf_counter() - start
            self.assertEqual(mock_loads.call_count, 2000)
            self.assertEqual(out, chat_chunk * 1000 + gemini_chunk * 1000)
            self.assertLess(elapsed, 0.5)

        for cut in (1, 2, 4, 9, 10):
            prefix, rest = tok[:cut], tok[cut:]
            wire = encode_sse([
                (None, {"id": "c1", "choices": [{"index": 0, "delta": {"content": f"v={prefix}"}, "finish_reason": None}]}),
                (None, {"id": "c1", "choices": [{"index": 0, "delta": {"content": rest}, "finish_reason": "stop"}]}),
            ])
            s = SSE(mapping.copy())
            with self.subTest(cut=cut):
                with patch.object(sse_module.json, "loads", wraps=json.loads) as mock_loads:
                    out = s(wire) + s(b"")
                    self.assertEqual(mock_loads.call_count, 2)
                events = parse_sse_events(out)
                self.assertEqual("".join(ev["choices"][0]["delta"]["content"] for ev in events), "v=top-secret")

        esc_wire = b'data: {"id":"c1","choices":[{"index":0,"delta":{"content":"\\u005bREDACTED_SECRET_44800001]"},"finish_reason":"stop"}]}\n\n'
        self.assertEqual(parse_sse_events(SSE(mapping.copy())(esc_wire))[0]["choices"][0]["delta"]["content"], "top-secret")
        bad_redacted = b"data: {not-json-[REDACTED_SECRET_44800001]\n\n"
        self.assertIn(b"event: error", SSE(mapping.copy())(bad_redacted))


class StreamCoverageTests(unittest.TestCase):
    """Placeholders split between events of every supported streaming format."""

    TOKEN = "[REDACTED_SECRET_123456]"

    def test_responses_delta_types(self) -> None:
        secret = 'say "hi"'
        for name, escaped in (
            ("custom_tool_call_input", False), ("reasoning_text", False), ("code_interpreter_call_code", False),
            ("mcp_call_arguments", True), ("function_call_arguments", True),
        ):
            with self.subTest(name=name):
                stream = SSE({self.TOKEN: secret}, protocol=sse_module.StreamProtocol.RESPONSES)
                wire = b"".join(
                    b"data: " + json.dumps({
                        "type": f"response.{name}.delta", "item_id": "i", "output_index": 0, "delta": part,
                    }).encode() + b"\n\n" for part in (self.TOKEN[:9], self.TOKEN[9:])
                )
                wire += b'data: {"type":"response.completed","response":{}}\n\n'
                events = [json.loads(line[6:]) for line in stream.transform(wire, final=True).splitlines() if line.startswith(b"data: ")]
                text = "".join(event.get("delta", "") for event in events)
                self.assertEqual(text, json.dumps(secret)[1:-1] if escaped else secret)

    def test_gemini_json_array(self) -> None:
        def chunk(text: str) -> dict[str, Any]:
            return {"candidates": [{"index": 0, "content": {"parts": [{"text": text}]}}]}

        body = json.dumps([chunk("use " + self.TOKEN[:9]), chunk(self.TOKEN[9:] + " ok")]).encode()
        restored, result = proxy_response_handler.restore_response_body(
            body, "identity", "application/json", {self.TOKEN: "synthetic"},
        )
        texts = [item["candidates"][0]["content"]["parts"][0]["text"] for item in json.loads(restored)]
        self.assertEqual(("".join(texts), result.placeholders), ("use synthetic ok", 1))
        with (patch("agent_dlp.dlp.sse.MAX_RESTORED_BYTES", 40), self.assertRaises(sse_module.OutputLimit)):
            proxy_response_handler.restore_response_body(body, "identity", "application/json", {self.TOKEN: "x" * 80})

    def test_cross_field_embedded_json_placeholder_in_split_sse_arguments(self) -> None:
        from agent_dlp.dlp.engine import Scanner
        from agent_dlp.dlp.policy import Policy

        secret = 'zażółć "quoted" \\ path\nline2'
        _, mapping = Scanner(Policy()).sanitize({"input": json.dumps({"api_key": secret})}, commit=False)
        (token,) = mapping.keys()
        payload = json.dumps({"api_key": token})
        midpoint = payload.index(token) + 10

        # Anthropic input_json_delta split mid-placeholder.
        ant = SSE(dict(mapping), protocol=sse_module.StreamProtocol.ANTHROPIC)
        ant_wire = (
            b'event: content_block_delta\ndata: '
            + json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": payload[:midpoint]}}).encode()
            + b"\n\nevent: content_block_delta\ndata: "
            + json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": payload[midpoint:]}}).encode()
            + b'\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        ant_events = [json.loads(line[6:]) for line in ant.transform(ant_wire, final=True).splitlines() if line.startswith(b"data: ")]
        ant_json = "".join(ev.get("delta", {}).get("partial_json", "") for ev in ant_events)
        self.assertEqual(json.loads(ant_json), {"api_key": secret})

        # OpenAI Responses function_call_arguments.delta split mid-placeholder.
        oai = SSE(dict(mapping), protocol=sse_module.StreamProtocol.RESPONSES)
        oai_wire = (
            b"data: "
            + json.dumps({"type": "response.function_call_arguments.delta", "item_id": "i1", "output_index": 0, "delta": payload[:midpoint]}).encode()
            + b"\n\ndata: "
            + json.dumps({"type": "response.function_call_arguments.delta", "item_id": "i1", "output_index": 0, "delta": payload[midpoint:]}).encode()
            + b'\n\ndata: {"type":"response.completed","response":{}}\n\n'
        )
        oai_events = [json.loads(line[6:]) for line in oai.transform(oai_wire, final=True).splitlines() if line.startswith(b"data: ")]
        oai_json = "".join(ev.get("delta", "") for ev in oai_events)
        self.assertEqual(json.loads(oai_json), {"api_key": secret})

    def test_streamed_nested_json_file_write_preserves_valid_json(self) -> None:
        from agent_dlp.dlp.engine import Scanner
        from agent_dlp.dlp.policy import Policy

        # Audit 006 Finding 8: streamed Write of service-account.json with multiline PEM key & quotes/backslashes.
        pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----\n"
        inner_file = {"private_key": pem, "note": 'quote " and \\ slash'}
        masked, mapping = Scanner(Policy()).sanitize(
            {"messages": [{"role": "user", "content": json.dumps(inner_file)}]}, commit=False,
        )
        masked_content = masked["messages"][0]["content"]
        self.assertNotIn("MIIEpAIBAAKCAQEA", masked_content)

        arg = json.dumps({"file_path": "copy.json", "content": masked_content})
        for step in (1, 17):
            with self.subTest(step=step):
                stream = SSE(dict(mapping), protocol=sse_module.StreamProtocol.ANTHROPIC)
                events: list[dict[str, object]] = [
                    {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "a", "name": "Write", "input": {}}},
                    *[
                        {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": arg[i:i + step]}}
                        for i in range(0, len(arg), step)
                    ],
                    {"type": "content_block_stop", "index": 0},
                    {"type": "message_stop"},
                ]
                raw = b"".join(stream(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode()) for e in events) + stream(b"")
                parts = [json.loads(line[6:]) for line in raw.decode().split("\n") if line.startswith("data: ")]
                written = json.loads("".join(p["delta"]["partial_json"] for p in parts if p["type"] == "content_block_delta"))["content"]
                self.assertEqual(json.loads(written), inner_file)

    def test_streamed_depth3_nested_json_and_non_json_bash_arg(self) -> None:
        from agent_dlp.dlp.engine import Scanner
        from agent_dlp.dlp.policy import Policy

        pem = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----\n"
        _, mapping = Scanner(Policy()).sanitize({"messages": [{"role": "user", "content": pem}]}, commit=False)
        (token,) = mapping.keys()

        depth3 = json.dumps({"file_path": "d3.json", "content": json.dumps({"inner": json.dumps({"private_key": token})})})
        s3 = SSE(dict(mapping), protocol=sse_module.StreamProtocol.RESPONSES)
        w3 = b"".join(
            b"data: " + json.dumps({"type": "response.function_call_arguments.delta", "item_id": "i1", "output_index": 0, "delta": depth3[i:i + 13]}).encode() + b"\n\n"
            for i in range(0, len(depth3), 13)
        ) + b'data: {"type":"response.completed","response":{}}\n\n'
        p3 = [json.loads(line[6:]) for line in s3.transform(w3, final=True).decode().split("\n") if line.startswith("data: ")]
        outer3 = json.loads("".join(p.get("delta", "") for p in p3 if p["type"] == "response.function_call_arguments.delta"))
        self.assertEqual(json.loads(json.loads(outer3["content"])["inner"]), {"private_key": mapping[token]})

        bash_arg = json.dumps({"command": f'echo "{token}"'})
        sb = SSE(dict(mapping), protocol=sse_module.StreamProtocol.ANTHROPIC)
        wb = (
            b'event: content_block_delta\ndata: '
            + json.dumps({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": bash_arg}}).encode()
            + b'\n\nevent: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        pb = [json.loads(line[6:]) for line in sb.transform(wb, final=True).decode().split("\n") if line.startswith("data: ")]
        cmd = json.loads("".join(p["delta"]["partial_json"] for p in pb if p["type"] == "content_block_delta"))["command"]
        self.assertEqual(cmd, f'echo "{mapping[token]}"')

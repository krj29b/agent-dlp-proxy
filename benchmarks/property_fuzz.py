"""Deterministic property-based fuzz checks for dlp/types.py, dlp/sse.py, and error hygiene."""

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
import gzip
import hashlib
import json
from pathlib import Path
from typing import Any
import zlib

from backports import zstd as zstd_codec

from agent_dlp.dlp.engine import IncompleteEvaluation, Scanner
from agent_dlp.dlp.local import UnsupportedInputError, inspect_json_input
from agent_dlp.dlp.policy import Policy
from agent_dlp.dlp.sse import SSE, StreamProtocol, restore_json
from agent_dlp.dlp.types import (
    PRIO_BLOCK,
    PRIO_LITERAL,
    PRIO_PII,
    PRIO_POLICY,
    PRIO_PROSE,
    PRIO_SECRET,
    Span,
    apply_spans,
    resolve_spans,
)
from agent_dlp.proxy.events import REASON_EXPLANATIONS, explain_reason
from agent_dlp.proxy.request_handler import classify_protection_failure, scan_uncommitted


PRIORITIES = (PRIO_LITERAL, PRIO_BLOCK, PRIO_SECRET, PRIO_POLICY, PRIO_PII, PRIO_PROSE)
KINDS = ("LITERAL", "BLOCK", "SECRET", "POLICY", "PII", "PROSE")
ALPHABET = "abcxyz0123 []\"'\\n_"
SSE_DIALECTS = (
    "chat_content",
    "chat_tool_args",
    "anthropic_input_json",
    "responses_function_args",
    "gemini_text",
)
_ALLOWED_ERROR_STATUSES = frozenset({403, 413, 422, 503})


class _SeededRng:
    """Deterministic SHA-256 counter PRNG (avoids stdlib random S311 warnings)."""

    def __init__(self, seed: int) -> None:
        self._seed = seed.to_bytes(16, "big", signed=True)
        self._counter = 0

    def next_int(self, limit: int) -> int:
        if limit <= 1:
            return 0
        block = hashlib.sha256(self._seed + self._counter.to_bytes(8, "big")).digest()
        self._counter += 1
        return int.from_bytes(block[:8], "big") % limit

    def choice[T](self, items: Sequence[T]) -> T:
        return items[self.next_int(len(items))]


@dataclass(frozen=True)
class FuzzConfig:
    seed: int = 20261219
    cases: int = 200
    output_dir: Path | None = None


def _random_text(rng: _SeededRng, length: int) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(length))


def _random_spans(rng: _SeededRng, length: int, count: int) -> list[Span]:
    spans: list[Span] = []
    for _ in range(count):
        start = rng.next_int(length + 1)
        end = rng.next_int(length + 1)
        if rng.next_int(4) != 0 and start > end:
            start, end = end, start
        idx = rng.next_int(len(PRIORITIES))
        score = round(0.5 + (rng.next_int(51) / 100.0), 2)
        priority = PRIORITIES[idx]
        spans.append(Span(start, end, KINDS[idx], priority, score, action="block" if priority == PRIO_BLOCK else "redact"))
    return spans


def _check_span_ordering(resolved: list[Span], text_len: int) -> str | None:
    prev_end = 0
    for span in resolved:
        if not (0 <= span.start < span.end <= text_len):
            return f"invalid_bounds:{span}"
        if span.start < prev_end:
            return f"overlap:{prev_end}>{span.start}"
        prev_end = span.end
    return None


def _check_required_coverage(raw: list[Span], resolved: list[Span]) -> str | None:
    covered = {pos: span.priority for span in resolved for pos in range(span.start, span.end)}
    for span in raw:
        if span.end <= span.start or span.priority <= PRIO_PROSE:
            continue
        for pos in range(span.start, span.end):
            if covered.get(pos, -1) < span.priority:
                return f"dropped_or_weakened_required_pos:{pos}"
    return None


def _verify_span_invariants(text: str, raw: list[Span], allow: frozenset[str]) -> str | None:
    resolved = resolve_spans(text, raw, allow)
    ordering_error = _check_span_ordering(resolved, len(text))
    if ordering_error is not None:
        return ordering_error
    if resolve_spans(text, resolved, allow) != resolved:
        return "not_idempotent"
    coverage_error = _check_required_coverage(raw, resolved)
    if coverage_error is not None:
        return coverage_error
    masked = apply_spans(text, resolved, lambda kind, _: f"[{kind}]")
    return None if isinstance(masked, str) else "mask_not_str"


def _fuzz_types(rng: _SeededRng, cases: int) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    allow = frozenset({"abc", "xyz"})
    for idx in range(cases):
        length = 1 + rng.next_int(64)
        text = _random_text(rng, length)
        spans = _random_spans(rng, length, rng.next_int(20))
        error = _verify_span_invariants(text, spans, allow)
        if error is not None:
            failures.append({"case": idx, "error": error})
    return {"cases": cases, "failures": len(failures), "sample_failures": failures[:5], "passed": not failures}


def _split_bytes(rng: _SeededRng, payload: bytes) -> list[bytes]:
    chunks: list[bytes] = []
    pos = 0
    while pos < len(payload):
        step = 1 + rng.next_int(min(17, len(payload) - pos))
        chunks.append(payload[pos : pos + step])
        pos += step
    return chunks


@dataclass(frozen=True)
class _SseCase:
    dialect: str
    protocol: StreamProtocol
    stream: bytes
    mapping: dict[str, str]
    expected_text: str
    expected_obj: dict[str, Any] | None


def _split_text(rng: _SeededRng, text: str) -> list[str]:
    chunks: list[str] = []
    pos = 0
    while pos < len(text):
        step = 1 + rng.next_int(min(11, len(text) - pos))
        chunks.append(text[pos : pos + step])
        pos += step
    return chunks


def _sse_frame(payload: dict[str, Any], event_name: str | None = None) -> bytes:
    prefix = f"event: {event_name}\n" if event_name else ""
    return f"{prefix}data: {json.dumps(payload, ensure_ascii=False, separators=(',', ':'))}\n\n".encode()


def _build_sse_payloads(rng: _SeededRng, case_id: int) -> tuple[dict[str, str], str, str, dict[str, Any], str, str]:
    token_a = f"[REDACTED_SECRET_{1000 + case_id}]"
    token_b = f"[REDACTED_EMAIL_{2000 + case_id}]"
    secret_a = f'val"{case_id}\\a\n\tż'
    secret_b = f"user{case_id}@example.invalid"
    mapping = {token_a: secret_a, token_b: secret_b}
    prefix = _random_text(rng, 4 + rng.next_int(12))
    middle = _random_text(rng, 2 + rng.next_int(8))
    suffix = _random_text(rng, 4 + rng.next_int(10))
    masked_obj: dict[str, Any] = {
        "prefix": prefix,
        "secret_a": token_a,
        "partial": "[REDACTED_PARTIAL",
        "middle": middle,
        "secret_b": token_b,
        "suffix": suffix,
    }
    expected_obj: dict[str, Any] = {
        **masked_obj,
        "secret_a": secret_a,
        "secret_b": secret_b,
    }
    masked_text = f"{prefix}{token_a}[REDACTED_PARTIAL{middle}{token_b}{suffix}"
    expected_text = masked_text.replace(token_a, secret_a).replace(token_b, secret_b)
    masked_json = json.dumps(masked_obj, ensure_ascii=False, separators=(",", ":"))
    expected_json = json.dumps(expected_obj, ensure_ascii=False, separators=(",", ":"))
    return mapping, masked_text, expected_text, expected_obj, masked_json, expected_json


def _build_chat_content_case(
    rng: _SeededRng, mapping: dict[str, str], masked_text: str, expected_text: str,
) -> _SseCase:
    frames = [
        _sse_frame({
            "id": "c1",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"content": part}, "finish_reason": None}],
        })
        for part in _split_text(rng, masked_text)
    ]
    frames.append(b"data: [DONE]\n\n")
    return _SseCase("chat_content", StreamProtocol.CHAT, b"".join(frames), mapping, expected_text, None)


def _build_chat_tool_case(
    rng: _SeededRng,
    mapping: dict[str, str],
    masked_json: str,
    expected_json: str,
    expected_obj: dict[str, Any],
) -> _SseCase:
    frames = [
        _sse_frame({
            "id": "c1",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": part}}]}, "finish_reason": None}],
        })
        for part in _split_text(rng, masked_json)
    ]
    frames.append(_sse_frame({
        "id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
    }))
    frames.append(b"data: [DONE]\n\n")
    return _SseCase("chat_tool_args", StreamProtocol.CHAT, b"".join(frames), mapping, expected_json, expected_obj)


def _build_anthropic_tool_case(
    rng: _SeededRng,
    mapping: dict[str, str],
    masked_json: str,
    expected_json: str,
    expected_obj: dict[str, Any],
) -> _SseCase:
    frames = [
        _sse_frame(
            {"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": part}},
            "content_block_delta",
        )
        for part in _split_text(rng, masked_json)
    ]
    frames.append(_sse_frame({"type": "content_block_stop", "index": 0}, "content_block_stop"))
    frames.append(_sse_frame({"type": "message_stop"}, "message_stop"))
    return _SseCase("anthropic_input_json", StreamProtocol.ANTHROPIC, b"".join(frames), mapping, expected_json, expected_obj)


def _build_responses_tool_case(
    rng: _SeededRng,
    mapping: dict[str, str],
    masked_json: str,
    expected_json: str,
    expected_obj: dict[str, Any],
) -> _SseCase:
    frames = [
        _sse_frame({
            "type": "response.function_call_arguments.delta",
            "item_id": "fc_1", "output_index": 0, "content_index": 0, "delta": part,
        }, "response.function_call_arguments.delta")
        for part in _split_text(rng, masked_json)
    ]
    frames.append(_sse_frame({
        "type": "response.function_call_arguments.done",
        "item_id": "fc_1", "output_index": 0, "content_index": 0, "arguments": masked_json,
    }, "response.function_call_arguments.done"))
    frames.append(_sse_frame({"type": "response.completed", "sequence_number": len(frames) + 1}, "response.completed"))
    return _SseCase("responses_function_args", StreamProtocol.RESPONSES, b"".join(frames), mapping, expected_json, expected_obj)


def _build_gemini_case(
    rng: _SeededRng, case_id: int, mapping: dict[str, str], masked_text: str, expected_text: str,
) -> _SseCase:
    wrapped = case_id % 2 == 1
    frames = []
    for part in _split_text(rng, masked_text):
        body: dict[str, Any] = {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": part}]}}]}
        frames.append(_sse_frame({"response": body} if wrapped else body))
    stop_body: dict[str, Any] = {"candidates": [{"index": 0, "content": {"role": "model", "parts": []}, "finishReason": "STOP"}]}
    frames.append(_sse_frame({"response": stop_body} if wrapped else stop_body))
    return _SseCase("gemini_text", StreamProtocol.GEMINI, b"".join(frames), mapping, expected_text, None)


def _build_sse_case(rng: _SeededRng, case_id: int, dialect: str) -> _SseCase:
    mapping, masked_text, expected_text, expected_obj, masked_json, expected_json = _build_sse_payloads(rng, case_id)
    if dialect == "chat_content":
        return _build_chat_content_case(rng, mapping, masked_text, expected_text)
    if dialect == "chat_tool_args":
        return _build_chat_tool_case(rng, mapping, masked_json, expected_json, expected_obj)
    if dialect == "anthropic_input_json":
        return _build_anthropic_tool_case(rng, mapping, masked_json, expected_json, expected_obj)
    if dialect == "responses_function_args":
        return _build_responses_tool_case(rng, mapping, masked_json, expected_json, expected_obj)
    return _build_gemini_case(rng, case_id, mapping, masked_text, expected_text)


def _iter_sse_events(stream_bytes: bytes) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for raw_line in stream_bytes.decode("utf-8").splitlines():
        if not raw_line.startswith("data: "):
            continue
        body = raw_line[6:]
        if body != "[DONE]":
            events.append(json.loads(body))
    return events


def _first_delta(event: dict[str, Any]) -> dict[str, Any]:
    choices = event.get("choices") or []
    return (choices[0].get("delta") or {}) if choices else {}


def _gemini_fragment(event: dict[str, Any]) -> str:
    envelope = event.get("response", event)
    candidates = envelope.get("candidates") or []
    if not candidates:
        return ""
    parts = (candidates[0].get("content") or {}).get("parts") or []
    return str(parts[0].get("text", "")) if parts else ""


def _chat_tool_fragment(event: dict[str, Any]) -> str:
    tools = _first_delta(event).get("tool_calls") or []
    return str((tools[0].get("function") or {}).get("arguments", "")) if tools else ""


def _event_fragment(dialect: str, event: dict[str, Any]) -> str:
    if dialect == "chat_content":
        return str(_first_delta(event).get("content", ""))
    if dialect == "chat_tool_args":
        return _chat_tool_fragment(event)
    if dialect == "anthropic_input_json":
        return str((event.get("delta") or {}).get("partial_json", "")) if event.get("type") == "content_block_delta" else ""
    if dialect == "responses_function_args":
        return str(event.get("delta", "")) if event.get("type") == "response.function_call_arguments.delta" else ""
    return _gemini_fragment(event)


def _reassemble_sse(dialect: str, stream_bytes: bytes) -> tuple[str, list[dict[str, Any]]]:
    events = _iter_sse_events(stream_bytes)
    return "".join(_event_fragment(dialect, event) for event in events), events


def _run_sse_once(case: _SseCase, chunks: Sequence[bytes]) -> tuple[bytes, bool, bool]:
    restorer = SSE(dict(case.mapping), require_terminal=True, protocol=case.protocol)
    out = bytearray()
    for chunk in chunks:
        out.extend(restorer(chunk))
    out.extend(restorer(b""))
    return bytes(out), restorer.aborted, restorer.terminal


def _check_responses_done(events: Sequence[dict[str, Any]], expected_obj: dict[str, Any]) -> str | None:
    done_events = [e for e in events if e.get("type") == "response.function_call_arguments.done"]
    if len(done_events) != 1:
        return "responses_done_count"
    try:
        parsed = json.loads(str(done_events[0].get("arguments", "")))
    except ValueError:
        return "responses_done_invalid_json"
    return None if parsed == expected_obj else "responses_done_mismatch"


def _check_sse_tool_json(
    dialect: str,
    split_text: str,
    split_events: Sequence[dict[str, Any]],
    expected_obj: dict[str, Any],
) -> str | None:
    try:
        if json.loads(split_text) != expected_obj:
            return f"{dialect}:tool_json_mismatch"
    except ValueError:
        return f"{dialect}:tool_json_invalid"
    if dialect == "responses_function_args":
        return _check_responses_done(split_events, expected_obj)
    return None


def _check_sse_outputs(
    case: _SseCase,
    single_text: str,
    split_text: str,
    split_events: Sequence[dict[str, Any]],
) -> str | None:
    if single_text != case.expected_text or split_text != single_text:
        return f"{case.dialect}:sse_content_mismatch"
    if any(token in split_text for token in case.mapping):
        return f"{case.dialect}:sse_unrestored_token"
    if case.expected_obj is not None:
        return _check_sse_tool_json(case.dialect, split_text, split_events, case.expected_obj)
    return None


def _verify_sse_case(rng: _SeededRng, case_id: int, dialect: str) -> str | None:
    case = _build_sse_case(rng, case_id, dialect)
    tokens = list(case.mapping)
    single_out, single_aborted, single_terminal = _run_sse_once(case, (case.stream,))
    split_out, split_aborted, split_terminal = _run_sse_once(case, _split_bytes(rng, case.stream))
    if single_aborted or split_aborted or not single_terminal or not split_terminal:
        return f"{dialect}:stream_incomplete_or_aborted"
    single_text, _ = _reassemble_sse(dialect, single_out)
    split_text, split_events = _reassemble_sse(dialect, split_out)
    if (output_err := _check_sse_outputs(case, single_text, split_text, split_events)) is not None:
        return output_err
    chained = {tokens[0]: tokens[1], tokens[1]: "final-secret"}
    nested = {"a": [tokens[0], {"b": tokens[1]}]}
    if restore_json(nested, chained) != {"a": [tokens[1], {"b": "final-secret"}]}:
        return "restore_json_recursive_violation"
    return None


def _fuzz_sse(rng: _SeededRng, cases: int) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    by_dialect = dict.fromkeys(SSE_DIALECTS, 0)
    for idx in range(cases):
        dialect = SSE_DIALECTS[idx % len(SSE_DIALECTS)]
        by_dialect[dialect] += 1
        error = _verify_sse_case(rng, idx, dialect)
        if error is not None:
            failures.append({"case": idx, "dialect": dialect, "error": error})
    return {
        "cases": cases,
        "by_dialect": by_dialect,
        "failures": len(failures),
        "sample_failures": failures[:5],
        "passed": not failures,
    }


def _check_proxy_error_hygiene(exc: Exception, markers: Sequence[str], label: str) -> str | None:
    status, body, reason = classify_protection_failure(exc)
    if status not in _ALLOWED_ERROR_STATUSES:
        return f"{label}:unexpected_status:{status}"
    explanation = explain_reason(reason)
    if reason not in REASON_EXPLANATIONS or explanation is None:
        return f"{label}:unknown_reason:{reason}"
    decoded = ""
    if body is not None:
        try:
            decoded = body.decode("ascii")
        except UnicodeDecodeError:
            return f"{label}:non_ascii_body"
    haystack = "\n".join((reason, decoded, explanation.explanation, explanation.next_step))
    for marker in markers:
        if marker in haystack:
            return f"{label}:marker_leaked"
    return None


def _compressed_hygiene_input(case_id: int, canary: str, raw_marker: str) -> tuple[bytes, str]:
    payload = json.dumps({"input": f"{canary} {raw_marker}"}).encode("utf-8")
    variant = case_id % 7
    if variant == 0:
        return gzip.compress(payload)[:-2], "gzip"
    if variant == 1:
        return gzip.compress(payload) + b"tail", "gzip"
    if variant == 2:
        return zlib.compress(payload)[:-2], "deflate"
    if variant == 3:
        return zlib.compress(payload) + b"tail", "deflate"
    if variant == 4:
        return zstd_codec.compress(payload)[:-2], "zstd"
    if variant == 5:
        return b"not-zstd-" + raw_marker.encode("utf-8"), "zstd"
    return payload, f"x-{raw_marker}"


def _malformed_json_bytes(case_id: int, canary: str, raw_marker: str) -> bytes:
    variant = case_id % 6
    if variant == 0:
        return f'{{"input": "{canary}'.encode()
    if variant == 1:
        return f'{{"input": "\\x{raw_marker}"}}'.encode()
    if variant == 2:
        return f'{{"input": "{canary}"}} trailing {raw_marker}'.encode()
    if variant == 3:
        return b'\xff\xfe{"input":"' + canary.encode() + b'"}'
    if variant == 4:
        return json.dumps([canary, raw_marker]).encode()
    return (b'{"a":' * 1200) + json.dumps(canary).encode() + (b"}" * 1200)


def _check_scan_failure(
    scanner: Scanner,
    raw: bytes,
    encoding: str,
    markers: Sequence[str],
    label: str,
    *,
    strict: bool = False,
) -> str | None:
    try:
        _, mapping, _ = scan_uncommitted(scanner, raw, encoding, None, strict=strict)
        mapping.clear()
    except Exception as exc:
        return _check_proxy_error_hygiene(exc, markers, label)
    return f"{label}:expected_failure"


def _check_inspect_hygiene(
    scanner: Scanner,
    text: str,
    markers: Sequence[str],
    label: str,
    *,
    strict: bool = False,
) -> str | None:
    try:
        report = inspect_json_input(scanner, text, strict=strict)
    except UnsupportedInputError as exc:
        if exc.code != "invalid_json":
            return f"{label}:unexpected_input_code:{exc.code}"
        return f"{label}:marker_leaked" if any(m in str(exc) for m in markers) else None
    if report.status != "error" or report.transformed_request is not None:
        return f"{label}:expected_error_report"
    serialized = json.dumps(report.to_dict(), sort_keys=True)
    return f"{label}:marker_leaked" if any(m in serialized for m in markers) else None


def _verify_policy_block_hygiene(
    case_id: int,
    block_scanner: Scanner,
    markers: Sequence[str],
) -> str | None:
    term, image_b64, image_url = markers
    payloads = (
        {"messages": [{"role": "user", "content": f"Discussing {term}"}]},
        {"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": image_url}}]}]},
        {"contents": [{"parts": [{"inlineData": {"mimeType": "image/png", "data": image_b64}}]}]},
    )
    payload = payloads[case_id % len(payloads)]
    raw = json.dumps(payload).encode("utf-8")
    if err := _check_scan_failure(block_scanner, raw, "identity", markers, "policy_or_media_block"):
        return err
    return _check_inspect_hygiene(block_scanner, raw.decode("utf-8"), markers, "inspect_block")


def _verify_hygiene_case(
    case_id: int,
    default_scanner: Scanner,
    norm_scanner: Scanner,
    tight_scanner: Scanner,
    block_scanner: Scanner,
) -> str | None:
    canary = f"sk-ant-fuzzcanary{case_id:06d}abcdefghijklmnopqrstuvwxyz"
    pii_canary = f"fuzz{case_id}@corp-canary.invalid"
    raw_marker = f"RAWMARKER{case_id:06d}"
    markers = (canary, pii_canary, raw_marker)
    scenario = case_id % 7
    if scenario == 0:
        raw = _malformed_json_bytes(case_id, canary, raw_marker)
        scanner = norm_scanner if case_id % 14 == 0 else default_scanner
        return _check_scan_failure(scanner, raw, "identity", markers, "malformed_json")
    if scenario == 1:
        raw, encoding = _compressed_hygiene_input(case_id, canary, raw_marker)
        return _check_scan_failure(default_scanner, raw, encoding, markers, "bad_compression")
    if scenario == 2:
        strict_variants = (
            {canary: "value", "note": raw_marker},
            {"model": f"{pii_canary} {raw_marker}"},
            {"password": 100000 + case_id, "note": canary},
        )
        raw = json.dumps(strict_variants[case_id % 3]).encode("utf-8")
        return _check_scan_failure(default_scanner, raw, "identity", markers, "strict_field", strict=True)
    if scenario == 3:
        raw = json.dumps({"input": f"{canary} {raw_marker}"}).encode("utf-8")
        return _check_scan_failure(tight_scanner, raw, "identity", markers, "mapping_budget")
    if scenario == 4:
        exceptions: tuple[Exception, ...] = (
            IncompleteEvaluation(f"{canary} {raw_marker}", status="incomplete"),
            IncompleteEvaluation(f"{pii_canary} {raw_marker}", status="failed"),
            RuntimeError(f"{canary} {pii_canary} {raw_marker}"),
        )
        return _check_proxy_error_hygiene(exceptions[case_id % 3], markers, "direct_exception")
    if scenario == 5:
        block_markers = ("FuzzBlockedCodename", f"imgb64{case_id:06d}", f"https://img.example.invalid/{case_id}.png")
        return _verify_policy_block_hygiene(case_id, block_scanner, block_markers)
    inspect_variants = (
        (default_scanner, f'{{"input": "{canary}', False),
        (default_scanner, json.dumps([canary, raw_marker]), False),
        (default_scanner, json.dumps({canary: "v", "note": raw_marker}), True),
        (tight_scanner, json.dumps({"input": f"{canary} {raw_marker}"}), False),
    )
    scanner, text, strict = inspect_variants[case_id % 4]
    return _check_inspect_hygiene(scanner, text, markers, "inspect_error", strict=strict)


def _fuzz_error_hygiene(cases: int) -> dict[str, Any]:
    default_scanner = Scanner(Policy())
    norm_scanner = Scanner(Policy(scan_normalized_values=True))
    tight_scanner = Scanner(Policy(), max_original_bytes=32, max_request_mapping_bytes=48)
    block_scanner = Scanner(Policy(block_terms=(("PROJECT", "FuzzBlockedCodename"),), media_images="block"))
    failures: list[dict[str, Any]] = []
    for idx in range(cases):
        error = _verify_hygiene_case(idx, default_scanner, norm_scanner, tight_scanner, block_scanner)
        if error is not None:
            failures.append({"case": idx, "error": error})
    default_scanner.clear_vault()
    norm_scanner.clear_vault()
    tight_scanner.clear_vault()
    block_scanner.clear_vault()
    return {"cases": cases, "failures": len(failures), "sample_failures": failures[:5], "passed": not failures}


def run_property_fuzz(config: FuzzConfig) -> dict[str, Any]:
    """Run deterministic property-based fuzz checks for types, SSE splits, and error hygiene."""
    rng = _SeededRng(config.seed)
    types_result = _fuzz_types(rng, config.cases)
    sse_result = _fuzz_sse(rng, config.cases)
    hygiene_result = _fuzz_error_hygiene(config.cases)
    passed = bool(types_result["passed"] and sse_result["passed"] and hygiene_result["passed"])
    return {
        "schema_version": 1,
        "seed": config.seed,
        "cases": config.cases,
        "types": types_result,
        "sse": sse_result,
        "error_hygiene": hygiene_result,
        "passed": passed,
    }


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run property-based fuzz checks for dlp/types.py and dlp/sse.py.")
    parser.add_argument("--seed", type=int, default=20261219)
    parser.add_argument("--cases", type=int, default=200)
    parser.add_argument("--output-dir", type=Path, default=None)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    config = FuzzConfig(seed=args.seed, cases=max(1, args.cases), output_dir=args.output_dir)
    report = run_property_fuzz(config)
    if config.output_dir is not None:
        config.output_dir.mkdir(parents=True, exist_ok=True)
        (config.output_dir / "property-fuzz-results.json").write_text(
            json.dumps(report, indent=2, sort_keys=True), encoding="utf-8",
        )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

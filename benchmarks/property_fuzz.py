"""Deterministic property-based fuzz checks for dlp/types.py and dlp/sse.py (P3-08)."""

import argparse
from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from agent_dlp.dlp.sse import SSE, restore_json
from agent_dlp.dlp.types import (
    PRIO_LITERAL,
    PRIO_PII,
    PRIO_POLICY,
    PRIO_PROSE,
    PRIO_SECRET,
    Span,
    apply_spans,
    resolve_spans,
)


PRIORITIES = (PRIO_LITERAL, PRIO_SECRET, PRIO_POLICY, PRIO_PII, PRIO_PROSE)
KINDS = ("LITERAL", "SECRET", "POLICY", "PII", "PROSE")
ALPHABET = "abcxyz0123 []\"'\\n_"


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
        spans.append(Span(start, end, KINDS[idx], PRIORITIES[idx], score))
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


def _build_sse_case(rng: _SeededRng, case_id: int) -> tuple[bytes, dict[str, str], str]:
    token_a = f"[REDACTED_SECRET_{1000 + case_id}]"
    token_b = f"[REDACTED_EMAIL_{2000 + case_id}]"
    secret_a = f'val"{case_id}\\a'
    secret_b = f"user{case_id}@example.invalid"
    mapping = {token_a: secret_a, token_b: secret_b}

    pieces = [
        _random_text(rng, 4 + rng.next_int(12)),
        token_a,
        "[REDACTED_PARTIAL",
        _random_text(rng, 2 + rng.next_int(8)),
        token_b,
        _random_text(rng, 4 + rng.next_int(10)),
    ]
    masked_full = "".join(pieces)
    expected_full = masked_full.replace(token_a, secret_a).replace(token_b, secret_b)

    frames: list[bytes] = []
    pos = 0
    while pos < len(masked_full):
        step = 1 + rng.next_int(min(11, len(masked_full) - pos))
        delta = masked_full[pos : pos + step]
        pos += step
        event = {"choices": [{"index": 0, "delta": {"content": delta}}]}
        frames.append(f"data: {json.dumps(event)}\n\n".encode())
    frames.append(b"data: [DONE]\n\n")
    return b"".join(frames), mapping, expected_full


def _reassemble_sse_content(stream_bytes: bytes) -> str:
    parts: list[str] = []
    for raw_line in stream_bytes.decode("utf-8").splitlines():
        if not raw_line.startswith("data: "):
            continue
        body = raw_line[6:]
        if body == "[DONE]":
            continue
        event = json.loads(body)
        parts.append(event["choices"][0]["delta"]["content"])
    return "".join(parts)


def _verify_sse_case(rng: _SeededRng, case_id: int) -> str | None:
    raw_stream, mapping, expected = _build_sse_case(rng, case_id)
    tokens = list(mapping)
    restorer = SSE(dict(mapping))
    out = bytearray()
    for chunk in _split_bytes(rng, raw_stream):
        out.extend(restorer(chunk))
    out.extend(restorer(b""))
    restored = _reassemble_sse_content(bytes(out))
    if restored != expected:
        return "sse_content_mismatch"
    for token in tokens:
        if token in restored:
            return "sse_unrestored_token"

    # Non-recursive single-pass check on restore_json
    chained = {tokens[0]: tokens[1], tokens[1]: "final-secret"}
    nested = {"a": [tokens[0], {"b": tokens[1]}]}
    if restore_json(nested, chained) != {"a": [tokens[1], {"b": "final-secret"}]}:
        return "restore_json_recursive_violation"
    return None


def _fuzz_sse(rng: _SeededRng, cases: int) -> dict[str, Any]:
    failures: list[dict[str, Any]] = []
    for idx in range(cases):
        error = _verify_sse_case(rng, idx)
        if error is not None:
            failures.append({"case": idx, "error": error})
    return {"cases": cases, "failures": len(failures), "sample_failures": failures[:5], "passed": not failures}


def run_property_fuzz(config: FuzzConfig) -> dict[str, Any]:
    """Run deterministic property-based fuzz checks for dlp/types.py and dlp/sse.py."""
    rng = _SeededRng(config.seed)
    types_result = _fuzz_types(rng, config.cases)
    sse_result = _fuzz_sse(rng, config.cases)
    passed = bool(types_result["passed"] and sse_result["passed"])
    return {
        "schema_version": 1,
        "seed": config.seed,
        "cases": config.cases,
        "types": types_result,
        "sse": sse_result,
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

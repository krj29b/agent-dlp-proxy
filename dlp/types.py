"""Core span types, conflict resolution, and single-pass masking."""

from bisect import bisect_left
from collections.abc import Callable
from dataclasses import dataclass
import re


TOKEN = re.compile(r"\[REDACTED_[A-Z0-9_]+_\d+\]")
STRIP_CHARS = " \t\r\n`\"'()[]{}<>,.;:!?"

PRIO_LITERAL = 100
PRIO_SECRET = 90
PRIO_POLICY = 80
PRIO_PII = 70
PRIO_PROSE = 50


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    kind: str
    priority: int
    score: float = 1.0


def is_allowed(snippet: str, allow_terms: frozenset[str]) -> bool:
    """Return True if the span or every whitespace token in it is allowlisted."""
    if not allow_terms:
        return False
    cleaned = snippet.strip(STRIP_CHARS).lower()
    if not cleaned:
        return True
    if cleaned in allow_terms:
        return True
    parts = [part.strip(STRIP_CHARS) for part in cleaned.split()]
    non_empty = [part for part in parts if part]
    return bool(non_empty) and all(part in allow_terms for part in non_empty)


def resolve_spans(text: str, spans: list[Span], allow_terms: frozenset[str]) -> list[Span]:
    """Filter allowlisted spans and greedily resolve overlaps by priority, score, and length."""
    candidates: list[Span] = []
    for span in spans:
        if span.end <= span.start:
            continue
        if span.priority < PRIO_SECRET and is_allowed(text[span.start:span.end], allow_terms):
            continue
        candidates.append(span)
    candidates.sort(key=lambda s: (-s.priority, -s.score, -(s.end - s.start), s.start))
    starts: list[int] = []
    accepted: list[Span] = []
    for span in candidates:
        index = bisect_left(starts, span.start)
        # Accepted spans are sorted and disjoint, so only the two neighbors can overlap.
        if index > 0 and accepted[index - 1].end > span.start:
            continue
        if index < len(starts) and starts[index] < span.end:
            continue
        starts.insert(index, span.start)
        accepted.insert(index, span)
    return accepted


def apply_spans(text: str, spans: list[Span], mask_fn: Callable[[str, str], str]) -> str:
    """Replace resolved non-overlapping spans in a single forward pass."""
    if not spans:
        return text
    parts = []
    cursor = 0
    for span in spans:
        parts.append(text[cursor:span.start])
        parts.append(mask_fn(span.kind, text[span.start:span.end]))
        cursor = span.end
    parts.append(text[cursor:])
    return "".join(parts)

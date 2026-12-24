"""Core span types, conflict resolution, and single-pass masking."""

from bisect import bisect_left
from collections.abc import Callable
from dataclasses import dataclass, replace
from heapq import heappop, heappush
from itertools import pairwise
import re
from typing import Literal


TOKEN = re.compile(r"\[REDACTED_[A-Z0-9_]+_\d+\]")
STRIP_CHARS = " \t\r\n`\"'()[]{}<>,.;:!?"

PRIO_LITERAL = 100
PRIO_BLOCK = 95
PRIO_SECRET = 90
PRIO_POLICY = 80
PRIO_PII = 70
PRIO_PROSE = 50

type SpanAction = Literal["redact", "block"]


@dataclass(frozen=True)
class Span:
    """Detected sensitive text interval with category, resolution priority, and confidence."""

    start: int
    end: int
    kind: str
    priority: int
    score: float = 1.0
    encoded: bool = False
    normalized: bool = False
    action: SpanAction = "redact"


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


def _rank(span: Span) -> tuple[int, float, int, int, str]:
    """Return a sort key preferring higher priority, higher score, and longer spans."""
    return -span.priority, -span.score, span.start - span.end, span.start, span.kind


def _required_coverage(ranked: list[Span]) -> list[Span]:
    """Assign each covered interval to the strongest active detection."""
    if len(ranked) <= 1:
        return ranked
    starts: dict[int, list[int]] = {}
    boundaries: set[int] = set()
    for rank, span in enumerate(ranked):
        starts.setdefault(span.start, []).append(rank)
        boundaries.update((span.start, span.end))

    active: list[int] = []
    accepted: list[Span] = []
    previous_rank: int | None = None
    for start, end in pairwise(sorted(boundaries)):
        for rank in starts.get(start, ()):
            heappush(active, rank)
        while active and ranked[active[0]].end <= start:
            heappop(active)
        if active:
            winner = active[0]
            if winner == previous_rank:
                accepted[-1] = replace(accepted[-1], end=end)
            else:
                accepted.append(replace(ranked[winner], start=start, end=end))
            previous_rank = winner
    return accepted


def resolve_spans(text: str, spans: list[Span], allow_terms: frozenset[str]) -> list[Span]:
    """Cover structured detections fully and accept disjoint prose detections whole."""
    required: list[Span] = []
    prose: list[Span] = []
    for span in spans:
        if span.end <= span.start:
            continue
        if span.priority > PRIO_PROSE:
            required.append(span)
        elif not is_allowed(text[span.start:span.end], allow_terms):
            prose.append(span)
    return _add_disjoint_prose(_required_coverage(sorted(required, key=_rank)), prose)


def _add_disjoint_prose(accepted: list[Span], prose: list[Span]) -> list[Span]:
    """Insert prose spans that do not overlap any already-accepted span."""
    starts = [span.start for span in accepted]
    for span in sorted(prose, key=_rank):
        index = bisect_left(starts, span.start)
        # Either neighbor suffices to detect a conflict in this ordered list.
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

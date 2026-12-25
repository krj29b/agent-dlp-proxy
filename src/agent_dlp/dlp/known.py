"""Match credentials that a session already masked, wherever they appear again."""

from collections.abc import Iterable
from contextlib import suppress
import json

from agent_dlp.dlp.secrets import NON_SECRET_LITERALS
from agent_dlp.dlp.types import PRIO_SECRET, Span


MIN_KNOWN_LENGTH = 8
MIN_PASSPHRASE_LENGTH = 16
MAX_DIRECT_SEARCHES = 64
_AUTH_SCHEMES = ("bearer", "basic", "token")


def is_distinctive(value: str) -> bool:
    """Return True if ``value`` is unlikely to occur as an ordinary word or number."""
    if len(value) < MIN_KNOWN_LENGTH or value.lower() in NON_SECRET_LITERALS or not value.strip():
        return False
    if value.isdigit():
        return False
    if len(value) >= MIN_PASSPHRASE_LENGTH or any(char.isdigit() for char in value):
        return True
    return not value.isalnum() and value.lower() != value and value.upper() != value


def _spellings(value: str) -> Iterable[str]:
    """Yield ``value``, its JSON-escaped and unescaped forms, and the bare token of an auth header."""
    yield value
    yield json.dumps(value, ensure_ascii=False)[1:-1]
    if "\\" in value:
        with suppress(ValueError):
            yield str(json.loads(f'"{value}"'))
    scheme, _, token = value.partition(" ")
    if scheme.lower() in _AUTH_SCHEMES:
        yield token.strip()


class KnownSecrets:
    """Search text for exact copies of credentials already held in a session vault."""

    def __init__(self, values: Iterable[str]) -> None:
        self._by_prefix: dict[str, set[str]] = {}
        self._count = 0
        for value in values:
            self.add(value)

    def add(self, value: str) -> None:
        """Register every spelling of ``value`` that is distinctive enough to match alone."""
        if not is_distinctive(value):
            return
        for spelling in _spellings(value):
            if not is_distinctive(spelling):
                continue
            bucket = self._by_prefix.setdefault(spelling[:MIN_KNOWN_LENGTH], set())
            self._count += spelling not in bucket
            bucket.add(spelling)

    def _candidates(self, text: str) -> list[str]:
        """Return the credentials whose first characters occur in ``text``."""
        prefixes: Iterable[str] = self._by_prefix
        if self._count > MAX_DIRECT_SEARCHES:
            windows = {text[pos:pos + MIN_KNOWN_LENGTH] for pos in range(len(text) - MIN_KNOWN_LENGTH + 1)}
            prefixes = windows & self._by_prefix.keys()
        return [value for prefix in prefixes for value in self._by_prefix[prefix] if value in text]

    def find(self, text: str) -> list[Span]:
        """Return spans for every known credential in ``text``, longest values first."""
        spans: list[Span] = []
        for value in sorted(self._candidates(text), key=lambda item: (-len(item), item)):
            start = text.find(value)
            while start != -1:
                spans.append(Span(start, start + len(value), "SECRET", PRIO_SECRET))
                start = text.find(value, start + len(value))
        return spans


def _uncovered(item: Span, spans: list[Span]) -> Span | None:
    """Return the part of ``item`` that ``spans`` leave unmasked at its edges, or None."""
    start, end = item.start, item.end
    for span in spans:
        if span.start <= item.start < span.end:
            start = max(start, span.end)
        if span.start < item.end <= span.end:
            end = min(end, span.start)
    return Span(start, end, item.kind, item.priority) if start < end else None


def merge_known(spans: list[Span], known: list[Span]) -> list[Span]:
    """Add known credentials to resolved spans, replacing detections that cover only part of one."""
    merged = list(spans)
    for item in known:
        remaining = _uncovered(item, merged)
        if remaining is not None:
            merged = [span for span in merged if span.end <= remaining.start or span.start >= remaining.end]
            merged.append(remaining)
    return sorted(merged, key=lambda span: span.start)

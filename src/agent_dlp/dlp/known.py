"""Match credentials that a session already masked, wherever they appear again."""

from collections import OrderedDict
from collections.abc import Iterable
from contextlib import suppress
import hashlib
import json
import re
from threading import Lock
from typing import Any

from agent_dlp.dlp.secrets import NON_SECRET_LITERALS
from agent_dlp.dlp.types import PRIO_SECRET, Span


MIN_KNOWN_LENGTH = 8
MIN_PASSPHRASE_LENGTH = 16
MAX_DIRECT_SEARCHES = 200
MAX_KNOWN_CACHE_ENTRIES = 256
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


def _emit_trie_node(node: dict[str, Any]) -> str:
    """Emit a compact factorized regex for a fixed-depth character trie node."""
    if not node:
        return ""
    if len(node) == 1:
        ch, child = next(iter(node.items()))
        return re.escape(ch) + _emit_trie_node(child)
    alts: list[str] = []
    singles: list[str] = []
    for ch, child in sorted(node.items()):
        sub = _emit_trie_node(child)
        if sub:
            alts.append(re.escape(ch) + sub)
        else:
            singles.append(re.escape(ch))
    if singles:
        alts.append("[" + "".join(singles) + "]" if len(singles) > 1 else singles[0])
    return "(?:" + "|".join(alts) + ")"


def _compile_prefix_trie(prefixes: Iterable[str]) -> re.Pattern[str]:
    root: dict[str, Any] = {}
    for prefix in prefixes:
        node = root
        for ch in prefix:
            node = node.setdefault(ch, {})
    return re.compile(_emit_trie_node(root))


class KnownSecrets:
    """Search text for exact copies of credentials already held in a session vault."""

    def __init__(self, values: Iterable[str]) -> None:
        self._by_prefix: dict[str, set[str]] = {}
        self._canonical: dict[str, str] = {}
        self._count = 0
        self._prefix_re: re.Pattern[str] | None = None
        self._cache: OrderedDict[bytes, tuple[Span, ...]] = OrderedDict()
        self._lock = Lock()
        for value in values:
            self.add(value)

    @property
    def count(self) -> int:
        """Return the number of distinct credential spellings registered."""
        return self._count

    def canonical(self, spelling: str) -> str:
        """Return the original raw credential value associated with ``spelling``."""
        return self._canonical.get(spelling, spelling)

    def add(self, value: str) -> None:
        """Register every spelling of ``value`` that is distinctive enough to match alone."""
        if not is_distinctive(value):
            return
        added = False
        for spelling in _spellings(value):
            if not is_distinctive(spelling):
                continue
            bucket = self._by_prefix.setdefault(spelling[:MIN_KNOWN_LENGTH], set())
            if spelling not in bucket:
                self._count += 1
                bucket.add(spelling)
                added = True
            self._canonical.setdefault(spelling, value)
        if added:
            self._prefix_re = None
            self._cache.clear()

    def _matched_prefixes(self, text: str) -> Iterable[str]:
        if len(self._by_prefix) <= MAX_DIRECT_SEARCHES:
            return [prefix for prefix in self._by_prefix if prefix in text]
        pattern = self._prefix_re
        if pattern is None:
            pattern = _compile_prefix_trie(self._by_prefix)
            self._prefix_re = pattern
        return {match.group(0) for match in pattern.finditer(text)}

    def _candidates(self, text: str) -> list[str]:
        """Return the credentials whose first characters occur in ``text``."""
        if not self._by_prefix or len(text) < MIN_KNOWN_LENGTH:
            return []
        return [
            value
            for prefix in self._matched_prefixes(text)
            for value in self._by_prefix[prefix]
            if value in text
        ]

    def find(self, text: str) -> list[Span]:
        """Return spans for every known credential in ``text``, longest values first."""
        spans: list[Span] = []
        for value in sorted(self._candidates(text), key=lambda item: (-len(item), item)):
            start = text.find(value)
            while start != -1:
                spans.append(Span(start, start + len(value), "SECRET", PRIO_SECRET))
                start = text.find(value, start + len(value))
        return spans

    def find_cached(self, text: str, *, digest: bytes | None = None) -> list[Span]:
        """Return known-secret spans for ``text``, caching results by SHA-256 digest."""
        if not self._by_prefix or len(text) < MIN_KNOWN_LENGTH:
            return []
        key = digest if digest is not None else hashlib.sha256(text.encode("utf-8")).digest()
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                return list(cached)
        found = tuple(self.find(text))
        with self._lock:
            self._cache[key] = found
            self._cache.move_to_end(key)
            while len(self._cache) > MAX_KNOWN_CACHE_ENTRIES:
                self._cache.popitem(last=False)
        return list(found)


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

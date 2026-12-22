"""Bounded NFKC inspection with original Python string offsets."""

from array import array
from collections.abc import Iterator
from dataclasses import dataclass, replace
from io import StringIO
import re
import unicodedata as ud

from agent_dlp.dlp.types import Span

INVISIBLE = "\u200b\u200c\u200d\u2060\ufeff"
_REMOVE = str.maketrans("", "", INVISIBLE)
MAX_INPUT = 2 << 20
MAX_OUTPUT = 4 << 20
MAX_MAP = 8 << 20
_INDEX_BYTES = array("I").itemsize
MAX_SEGMENT = 256
EXPANSION = 4
FLOOR = 256
_ASCII = re.compile(r"[\x00-\x7f]+")
type Unit = tuple[str, int, int]
type Offsets = range | array[int]


def detector_spec() -> dict[str, object]:
    return {
        "form": "NFKC", "unicode": ud.unidata_version, "remove": INVISIBLE,
        "input": MAX_INPUT, "output": MAX_OUTPUT, "map": MAX_MAP,
        "segment": MAX_SEGMENT, "expansion": EXPANSION, "floor": FLOOR,
    }


class NormalizationLimit(Exception):
    """No complete, bounded inspection view is available."""


@dataclass
class NormalizationBudget:
    input_bytes: int = MAX_INPUT
    output_bytes: int = MAX_OUTPUT
    map_bytes: int = MAX_MAP


@dataclass(frozen=True)
class View:
    text: str
    starts: Offsets
    ends: Offsets

    def project(self, span: Span) -> Span:
        # Combining marks can reorder, so endpoints alone are insufficient.
        if isinstance(self.starts, range):
            return replace(span, normalized=True)
        indices = range(span.start, span.end)
        return replace(
            span, start=min(self.starts[i] for i in indices),
            end=max(self.ends[i] for i in indices), normalized=True,
        )


def _compose(units: list[Unit]) -> list[Unit]:
    """Canonically order one decomposed run, then compose unblocked pairs."""
    ordered = sorted(units, key=lambda unit: ud.combining(unit[0]))
    result = ordered[:1]
    last = 0
    for char, start, end in ordered[1:]:
        cls = ud.combining(char)
        base, left, right = result[0]
        if last < cls and not ud.combining(base):
            pair = ud.normalize("NFC", base + char)
            if len(pair) == 1:
                result[0] = pair, min(left, start), max(right, end)
                continue
        result.append((char, start, end))
        last = cls
    return result


def _starter(pending: list[Unit], unit: Unit) -> tuple[list[Unit], list[Unit]]:
    """Allow adjacent starters to compose, including Hangul Jamo."""
    if not pending:
        return [], [unit]
    ready = _compose(pending)
    if len(ready) == 1:
        pair = ud.normalize("NFC", ready[0][0] + unit[0])
        if len(pair) == 1:
            return [], [(pair, ready[0][1], unit[2])]
    return ready, [unit]


def _units(text: str) -> Iterator[Unit]:
    pending: list[Unit] = []
    pos = 0
    while pos < len(text):
        run = _ASCII.match(text, pos)
        if run:
            yield from _compose(pending)
            pending = []
            if run.end() > pos + 1:
                yield text[pos:run.end() - 1], pos, run.end() - 1
            pos = run.end() - 1
        char = text[pos]
        if char not in INVISIBLE:
            for part in ud.normalize("NFKD", char):
                unit = part, pos, pos + 1
                if ud.combining(part):
                    pending.append(unit)
                else:
                    ready, pending = _starter(pending, unit)
                    yield from ready
                if pos - pending[0][1] >= MAX_SEGMENT or len(pending) > MAX_SEGMENT:
                    raise NormalizationLimit
        pos += 1
    yield from _compose(pending)


class _Builder:
    def __init__(self, budget: NormalizationBudget, size: int) -> None:
        self.budget = budget
        self.remaining = min(budget.output_bytes, max(FLOOR, size * EXPANSION))
        self.output = StringIO()
        self.offsets: tuple[array[int], array[int]] | None = None

    def append(self, value: str, left: int, right: int) -> None:
        size = len(value.encode("utf-8"))
        self.remaining -= size
        if self.remaining < 0:
            raise NormalizationLimit
        self.budget.output_bytes -= size
        offset = self.output.tell()
        if self.offsets is not None or left != offset or right != offset + len(value):
            count = len(value) if self.offsets is not None else offset + len(value)
            self.budget.map_bytes -= count * 2 * _INDEX_BYTES
            if self.budget.map_bytes < 0:
                raise NormalizationLimit
            if self.offsets is None:
                self.offsets = array("I", range(offset)), array("I", range(1, offset + 1))
            starts, ends = self.offsets
            starts.extend(range(left, left + len(value)))
            ends.extend(range(right - len(value) + 1, right + 1))
        self.output.write(value)


def inspection_view(text: str, budget: NormalizationBudget) -> View | None:
    if text.isascii():
        return None
    if len(text) > budget.input_bytes:
        raise NormalizationLimit
    size = sum(len(text[i:i + 16384].encode("utf-8")) for i in range(0, len(text), 16384))
    budget.input_bytes -= size
    if budget.input_bytes < 0:
        raise NormalizationLimit
    builder = _Builder(budget, size)
    for unit in _units(text):
        builder.append(*unit)
    normalized = builder.output.getvalue()
    if normalized != ud.normalize("NFKC", text.translate(_REMOVE)):
        raise NormalizationLimit
    if normalized == text:
        return None
    if builder.offsets is not None:
        return View(normalized, *builder.offsets)
    return View(normalized, range(len(normalized)), range(1, len(normalized) + 1))

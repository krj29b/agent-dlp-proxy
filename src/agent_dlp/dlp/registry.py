"""Ordered built-in detector descriptors shared by scanning and provenance."""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
import re

from agent_dlp.dlp.types import Span

# A colour or cursor code, either raw or spelled out as in ``\\x1b[32m``.
TERMINAL_CODE = re.compile(r"(?:\x1b|\\(?:u001[bB]|x1[bB]|033|e))\[[0-9;:?]{0,32}[A-Za-z]")


def blank_terminal_codes(text: str) -> str:
    """Replace terminal codes with spaces, so that they separate words and every offset stays valid."""
    if "\x1b" not in text and "\\" not in text:
        return text
    return TERMINAL_CODE.sub(lambda match: " " * len(match.group()), text)


@dataclass(frozen=True)
class Prefilter:
    """Named necessary condition shared by one or more scanner groups."""

    id: str
    revision: int
    check: Callable[[str], bool]


@dataclass(frozen=True)
class Detector[**P]:
    """One scanner and its named patterns, including context and validation rules."""

    id: str
    scan: Callable[P, list[Span]]
    patterns: tuple[tuple[str, re.Pattern[str]], ...]
    categories: tuple[str, ...]
    constants: tuple[str, ...] = ()
    validator_revision: int = 1
    prefilter: Prefilter | None = None


def candidates[**P](registry: tuple[Detector[P], ...], text: str) -> Iterator[Detector[P]]:
    """Evaluate each necessary condition once per input, preserving registry order."""
    results: dict[Callable[[str], bool], bool] = {}
    for detector in registry:
        check = detector.prefilter.check if detector.prefilter else None
        if check is not None:
            if check not in results:
                results[check] = check(text)
            if not results[check]:
                continue
        yield detector


def pattern_spec[**P](registry: tuple[Detector[P], ...]) -> dict[str, list[str | int]]:
    """Preserve the version-one pattern representation and reject ambiguous names."""
    patterns: dict[str, list[str | int]] = {}
    for detector in registry:
        for name, pattern in detector.patterns:
            if name in patterns:
                raise ValueError(f"duplicate detector pattern: {name}")
            patterns[name] = [pattern.pattern, int(pattern.flags)]
    return dict(sorted(patterns.items()))

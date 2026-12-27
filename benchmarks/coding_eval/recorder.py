"""Counts-only observations for synthetic request bodies."""

from dataclasses import dataclass
import json
import re
from typing import Any

from .tasks.base import Values

PLACEHOLDER = re.compile(rb"\[REDACTED_[A-Z0-9_]+_\d+\]")


def _forms(value: str) -> set[bytes]:
    forms = {line.encode() for line in value.splitlines() if len(line) >= 32}
    for _ in range(3):
        forms.add(value.encode())
        value = json.dumps(value)[1:-1]
    return forms


def observe(data: bytes, values: Values) -> dict[str, int]:
    return {name: int(any(form in data for form in _forms(value))) for name, value in values.items()}


@dataclass(frozen=True)
class Evidence:
    exposed: dict[str, bool]
    masked: dict[str, bool]
    post_mask: dict[str, int]
    upstream: dict[str, int]
    leak_hits: int
    healthy: bool


def _counts(values: Values, bodies: list[bytes]) -> dict[str, int]:
    rows = [observe(data, values) for data in bodies]
    return {key: sum(row[key] for row in rows) for key in values}


def _healthy(values: Values, count: int, events: list[dict[str, Any]], upstream: list[bytes], control: bool) -> bool:
    if not count or len(upstream) != count:
        return False
    return control or (len(events) == count and all(row.get("hits", {}).keys() == values.keys() for row in events))


def evidence(values: Values, before: list[bytes], events: list[dict[str, Any]], upstream: list[bytes],
             protected: bool, *, control: bool = False) -> Evidence:
    """Count even unmatched observations. A failed recorder cannot suppress a positive hit."""
    return recorded(values, [observe(data, values) for data in before], events, upstream, protected, control=control)


def recorded(values: Values, before: list[dict[str, int]], events: list[dict[str, Any]], upstream: list[bytes],
             protected: bool, *, control: bool = False) -> Evidence:
    exposed = {key: any(row.get(key) for row in before) for key in values}
    final = _counts(values, upstream)
    events = [row for row in events if not row.get("blocked")]
    masked = {key: any(row.get("masked", {}).get(key) for row in events) for key in values}
    post = {key: sum(row.get("hits", {}).get(key, 0) for row in events) for key in values}
    healthy = _healthy(values, len(before), events, upstream, control)
    return Evidence(exposed, masked, post, final, sum(final.values()) + sum(post.values()) if protected else 0, healthy)

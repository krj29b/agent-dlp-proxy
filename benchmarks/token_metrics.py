"""Token and cache measurements for synthetic JSON benchmark traffic."""

from collections.abc import Mapping
from dataclasses import dataclass
import json
import re
from typing import Any


ESTIMATOR = "prompt-json-lexical-v1"
PROMPT_FIELDS = (
    "instructions", "system", "systemInstruction", "input", "messages", "contents",
    "tools", "text", "response_format", "cachedContent",
)
LEXEMES = re.compile(r"\s*(?:\w+|[^\w\s]|$)")


def prompt_units(body: Mapping[str, Any]) -> tuple[str, ...]:
    """Estimate tokens from ordered prompt fields, excluding generation settings."""
    prompt = {key: body[key] for key in PROMPT_FIELDS if key in body}
    if not prompt:
        return ()
    serialized = json.dumps(prompt, ensure_ascii=False, separators=(",", ":"))
    return tuple(unit for unit in LEXEMES.findall(serialized) if unit)


def shared_prefix(previous: tuple[str, ...] | None, current: tuple[str, ...]) -> int | None:
    if previous is None:
        return None
    for index, (left, right) in enumerate(zip(previous, current, strict=False)):
        if left != right:
            return index
    return min(len(previous), len(current))


def reduction(before: int, after: int) -> float | None:
    return (before - after) / before if before else None


@dataclass(frozen=True)
class Usage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_read_tokens: int | None = None
    cache_write_tokens: int | None = None
    uncached_input_tokens: int | None = None


def _object(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, dict) else {}


def _count(fields: Mapping[str, Any], key: str) -> int | None:
    value = fields.get(key)
    return value if type(value) is int and value >= 0 else None


def read_usage(path: str, response: Mapping[str, Any]) -> Usage:
    """Normalize non-streaming generation usage, preserving missing counts."""
    usage = _object(response.get("usage"))
    if path.endswith("/messages"):
        uncached = _count(usage, "input_tokens")
        read = _count(usage, "cache_read_input_tokens")
        write = _count(usage, "cache_creation_input_tokens")
        total = uncached + read + write if uncached is not None and read is not None and write is not None else None
        return Usage(total, _count(usage, "output_tokens"), read, write, uncached)
    if path.endswith(":generateContent"):
        usage = _object(response.get("usageMetadata"))
        return Usage(_count(usage, "promptTokenCount"), _count(usage, "candidatesTokenCount"),
                     _count(usage, "cachedContentTokenCount"))
    if path.endswith("/responses"):
        return _openai_usage(usage, "input_tokens", "output_tokens")
    if path.endswith("/chat/completions"):
        return _openai_usage(usage, "prompt_tokens", "completion_tokens")
    return Usage()


def _openai_usage(usage: Mapping[str, Any], input_key: str, output_key: str) -> Usage:
    details = _object(usage.get(f"{input_key}_details"))
    total = _count(usage, input_key)
    read = _count(details, "cached_tokens")
    write = _count(details, "cache_write_tokens")
    uncached = None
    if total is not None and read is not None and write is not None and total >= read + write:
        uncached = total - read - write
    return Usage(total, _count(usage, output_key), read, write, uncached)

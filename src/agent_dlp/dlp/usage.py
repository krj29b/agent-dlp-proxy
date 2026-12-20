"""Provider-agnostic upstream token usage extraction for JSON and SSE responses."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


USAGE_FIELDS = (
    "calls", "uncached_input_tokens", "cache_read_tokens", "cache_write_tokens", "output_tokens", "reasoning_tokens",
)
# Exact labels only: custom deployment names can contain confidential identifiers.
_PUBLIC_MODELS = frozenset({
    "claude-opus-5-5", "claude-sonnet-4-5", "gemini-2.5-flash", "gemini-2.5-pro",
    "gpt-4o", "gpt-4o-mini", "gpt-6.2-astra", "gpt-6.2-sol",
})


def telemetry_model(model: str) -> str:
    """Map a model name to an allowlisted public label, ``_unknown``, or ``_other``."""
    if not model or model == "_unknown":
        return "_unknown"
    return model if model in _PUBLIC_MODELS else "_other"


def _nonneg_int(value: Any) -> int:
    """Return value if it is a non-negative strict int (excluding bool), otherwise 0."""
    return value if type(value) is int and value >= 0 else 0


def usage_counts(bucket: object) -> dict[str, int]:
    """Normalize a token usage bucket to non-negative ints for all USAGE_FIELDS."""
    fields = bucket if isinstance(bucket, Mapping) else {}
    return {field: _nonneg_int(fields.get(field)) for field in USAGE_FIELDS}


def usage_by_model(models: object) -> dict[str, dict[str, int]]:
    """Project legacy and current snapshot keys before exposing model breakdowns."""
    grouped: dict[str, dict[str, int]] = {}
    if isinstance(models, Mapping):
        for model, bucket in models.items():
            if isinstance(model, str) and isinstance(bucket, Mapping):
                counts = grouped.setdefault(telemetry_model(model), dict.fromkeys(USAGE_FIELDS, 0))
                for field, value in usage_counts(bucket).items():
                    counts[field] += value
    return grouped


def _nested_int(mapping: Mapping[str, Any], parent: str, key: str) -> int:
    """Read a non-negative strict int from ``mapping[parent][key]``, defaulting to 0."""
    child = mapping.get(parent)
    return _nonneg_int(child.get(key)) if isinstance(child, Mapping) else 0


def _extract_model(payload: Mapping[str, Any]) -> str:
    """Extract the model identifier from top-level or nested message/response fields."""
    for candidate in (payload.get("model"), payload.get("modelVersion")):
        if isinstance(candidate, str) and candidate:
            return candidate
    for container_key in ("message", "response"):
        container = payload.get(container_key)
        if isinstance(container, Mapping):
            model = container.get("model")
            if isinstance(model, str) and model:
                return model
    return ""


def _is_anthropic_usage(payload: Mapping[str, Any], usage: Mapping[str, Any]) -> bool:
    """Return True if a response payload follows Anthropic's usage schema."""
    if "cache_read_input_tokens" in usage or "cache_creation_input_tokens" in usage:
        return True
    kind = payload.get("type")
    return kind in ("message", "message_start", "message_delta") or isinstance(payload.get("message"), Mapping)


def _usage_mapping(payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Locate the ``usage`` mapping at top level or inside ``message`` / ``response``."""
    direct = payload.get("usage")
    if isinstance(direct, Mapping):
        return direct
    for container_key in ("message", "response"):
        container = payload.get(container_key)
        if isinstance(container, Mapping) and isinstance(container.get("usage"), Mapping):
            return container["usage"]
    return None


def _gemini_metadata(payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Locate Gemini's ``usageMetadata`` mapping at top level or inside ``response``."""
    direct = payload.get("usageMetadata")
    if isinstance(direct, Mapping):
        return direct
    response = payload.get("response")
    if isinstance(response, Mapping) and isinstance(response.get("usageMetadata"), Mapping):
        return response["usageMetadata"]
    return None


@dataclass(frozen=True)
class UsageSnapshot:
    """Normalized upstream token usage for a single model response."""

    model: str = ""
    uncached_input_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0

    @property
    def has_tokens(self) -> bool:
        """Return True if any token counter in this snapshot is non-zero."""
        return bool(
            self.uncached_input_tokens
            or self.cache_read_tokens
            or self.cache_write_tokens
            or self.output_tokens
            or self.reasoning_tokens
        )


class UsageTracker:
    """Incrementally observe provider response events and keep the final normalized usage."""

    def __init__(self) -> None:
        self._model = ""
        self._uncached_input = 0
        self._cache_read = 0
        self._cache_write = 0
        self._output = 0
        self._reasoning = 0

    def clear(self) -> None:
        """Reset all tracked model and token counters."""
        self._model = ""
        self._uncached_input = 0
        self._cache_read = 0
        self._cache_write = 0
        self._output = 0
        self._reasoning = 0

    def snapshot(self) -> UsageSnapshot:
        """Return an immutable UsageSnapshot of the highest observed counters."""
        return UsageSnapshot(
            model=self._model,
            uncached_input_tokens=self._uncached_input,
            cache_read_tokens=self._cache_read,
            cache_write_tokens=self._cache_write,
            output_tokens=self._output,
            reasoning_tokens=self._reasoning,
        )

    def observe(self, payload: Mapping[str, Any]) -> None:
        """Merge model and token usage counters from one JSON response or SSE event."""
        if model := _extract_model(payload):
            self._model = model
        if (usage := _usage_mapping(payload)) is not None:
            if _is_anthropic_usage(payload, usage):
                self._observe_anthropic(usage)
            else:
                self._observe_openai(usage)
            return
        if (meta := _gemini_metadata(payload)) is not None:
            self._observe_gemini(meta)

    def _observe_anthropic(self, usage: Mapping[str, Any]) -> None:
        self._uncached_input = max(self._uncached_input, _nonneg_int(usage.get("input_tokens")))
        self._cache_read = max(self._cache_read, _nonneg_int(usage.get("cache_read_input_tokens")))
        self._cache_write = max(self._cache_write, _nonneg_int(usage.get("cache_creation_input_tokens")))
        self._output = max(self._output, _nonneg_int(usage.get("output_tokens")))

    def _observe_openai(self, usage: Mapping[str, Any]) -> None:
        total_in = _nonneg_int(usage.get("input_tokens")) or _nonneg_int(usage.get("prompt_tokens"))
        cached = (
            _nested_int(usage, "input_tokens_details", "cached_tokens")
            or _nested_int(usage, "prompt_tokens_details", "cached_tokens")
            or _nonneg_int(usage.get("cached_input_tokens"))
        )
        cache_write = _nonneg_int(usage.get("cache_write_input_tokens"))
        uncached = max(0, total_in - cached - cache_write)
        output = _nonneg_int(usage.get("output_tokens")) or _nonneg_int(usage.get("completion_tokens"))
        reasoning = (
            _nested_int(usage, "output_tokens_details", "reasoning_tokens")
            or _nested_int(usage, "completion_tokens_details", "reasoning_tokens")
            or _nonneg_int(usage.get("reasoning_output_tokens"))
        )
        self._uncached_input = max(self._uncached_input, uncached)
        self._cache_read = max(self._cache_read, cached)
        self._cache_write = max(self._cache_write, cache_write)
        self._output = max(self._output, output)
        self._reasoning = max(self._reasoning, reasoning)

    def _observe_gemini(self, meta: Mapping[str, Any]) -> None:
        total_in = _nonneg_int(meta.get("promptTokenCount"))
        cached = _nonneg_int(meta.get("cachedContentTokenCount"))
        self._uncached_input = max(self._uncached_input, max(0, total_in - cached))
        self._cache_read = max(self._cache_read, cached)
        self._output = max(self._output, _nonneg_int(meta.get("candidatesTokenCount")))
        self._reasoning = max(self._reasoning, _nonneg_int(meta.get("thoughtsTokenCount")))


def extract_usage(payload: Any) -> UsageSnapshot:
    """Extract normalized upstream token usage from a single JSON response object."""
    if not isinstance(payload, Mapping):
        return UsageSnapshot()
    tracker = UsageTracker()
    tracker.observe(payload)
    return tracker.snapshot()

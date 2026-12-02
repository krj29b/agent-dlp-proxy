"""Orchestrator combining Layers 1-4 with single-pass masking and offset-only caching."""

from collections import OrderedDict
from collections.abc import Callable
import hashlib
import secrets
from threading import Lock
from typing import Any, Literal

from dlp.pii import scan_pii
from dlp.policy import Policy, compile_policy_patterns, load_policy, scan_policy
from dlp.secrets import scan_secrets
from dlp.types import PRIO_LITERAL, Span, TOKEN, apply_spans, resolve_spans


type WalkContext = Literal["root", "envelope", "tool_def", "schema", "config", "payload"]

ROOT_SKIP = frozenset({
    "model", "id", "object", "service_tier", "truncation", "prompt_cache_key",
    "previous_response_id", "conversation_id", "tool_choice", "status",
    "stop_reason", "finish_reason", "effort", "verbosity", "mimeType",
})
ENVELOPE_SKIP = frozenset({
    "role", "type", "id", "name", "tool_use_id", "tool_call_id", "call_id",
    "status", "stop_reason", "finish_reason", "object", "mimeType", "encrypted_content",
})
TOOL_DEF_SKIP = frozenset({"type", "name"})
SCHEMA_SKIP = frozenset({"type"})
CONFIG_SKIP = frozenset({"type", "name", "effort", "verbosity"})

_CONTEXT_SKIP: dict[WalkContext, frozenset[str]] = {
    "root": ROOT_SKIP,
    "envelope": ENVELOPE_SKIP,
    "tool_def": TOOL_DEF_SKIP,
    "schema": SCHEMA_SKIP,
    "config": CONFIG_SKIP,
    "payload": frozenset(),
}
_ROOT_LIST_ENVELOPES = frozenset({"messages", "input", "contents", "system", "choices", "candidates"})
_ROOT_DICT_ENVELOPES = frozenset({"systemInstruction", "system_instruction"})
_ROOT_TOOL_DEFS = frozenset({"tools", "functions"})
_ROOT_CONFIGS = frozenset({
    "tool_choice", "reasoning", "text", "response_format",
    "cache_control", "generationConfig", "generation_config",
})
_ENVELOPE_LIST_CONTAINERS = frozenset({"content", "parts", "summary", "tool_calls"})
_ENVELOPE_DICT_CONTAINERS = frozenset({
    "function", "function_call", "functionCall", "functionResponse",
    "message", "delta", "inlineData", "fileData", "source", "cache_control",
})
_TOOL_DEF_CONTAINERS = frozenset({"function", "functionDeclarations", "function_declarations"})
_SCHEMA_KEYS = frozenset({"parameters", "input_schema", "schema", "responseSchema", "response_schema"})
_CONFIG_CONTAINERS = frozenset({"function", "format", "json_schema"})

SECRET_KEYS = frozenset({
    "password", "passwd", "hasło", "haslo", "api_key", "apikey",
    "x-api-key", "api-key", "client_secret", "authorization",
})
MAX_CACHE = 1024
MAX_MAPPINGS = 8192


def _root_child_context(key: str, value: Any) -> WalkContext:
    if isinstance(value, list):
        if key in _ROOT_LIST_ENVELOPES:
            return "envelope"
        return "tool_def" if key in _ROOT_TOOL_DEFS else "payload"
    if isinstance(value, dict):
        if key in _ROOT_DICT_ENVELOPES:
            return "envelope"
        if key in _ROOT_TOOL_DEFS:
            return "tool_def"
        return "config" if key in _ROOT_CONFIGS else "payload"
    return "payload"


def _envelope_child_context(key: str, value: Any) -> WalkContext:
    if key in _ENVELOPE_LIST_CONTAINERS and isinstance(value, list):
        return "envelope"
    if key in _ENVELOPE_DICT_CONTAINERS and isinstance(value, dict):
        return "envelope"
    return "payload"


def _tool_def_child_context(key: str, value: Any) -> WalkContext:
    if key in _TOOL_DEF_CONTAINERS and isinstance(value, (list, dict)):
        return "tool_def"
    if key in _SCHEMA_KEYS and isinstance(value, dict):
        return "schema"
    return "payload"


def _config_child_context(key: str, value: Any) -> WalkContext:
    if not isinstance(value, dict):
        return "payload"
    if key in _CONFIG_CONTAINERS:
        return "config"
    return "schema" if key in _SCHEMA_KEYS else "payload"


def _child_context(context: WalkContext, key: str, value: Any) -> WalkContext:
    if context == "root":
        return _root_child_context(key, value)
    if context == "envelope":
        return _envelope_child_context(key, value)
    if context == "tool_def":
        return _tool_def_child_context(key, value)
    if context == "config":
        return _config_child_context(key, value)
    if context == "schema" and isinstance(value, (dict, list)):
        return "schema"
    return "payload"


def _walk_entry(
    key: str,
    item: Any,
    transform: Callable[[str, str], str],
    context: WalkContext,
    skip: frozenset[str],
) -> Any:
    if isinstance(item, str):
        return item if key in skip else transform(item, key)
    return _walk(item, transform, _child_context(context, key, item))


def _walk(value: Any, transform: Callable[[str, str], str], context: WalkContext) -> Any:
    if isinstance(value, str):
        return transform(value, "")
    if isinstance(value, list):
        return [_walk(item, transform, context) for item in value]
    if isinstance(value, dict):
        skip = _CONTEXT_SKIP[context]
        return {key: _walk_entry(key, item, transform, context, skip) for key, item in value.items()}
    return value


def walk(value: Any, transform: Callable[[str, str], str]) -> Any:
    """Recursively transform JSON string values while skipping only known scalar protocol metadata."""
    return _walk(value, transform, "root")


class Scanner:
    """Code-first DLP scanner with deterministic Layers 1-3 and opt-in Layer 4 prose NER."""

    def __init__(self, policy: Policy | None = None):
        self.policy = policy if policy is not None else load_policy()
        self.lock = Lock()
        self.sanitize_cache: OrderedDict[bytes, tuple[tuple[int, int, str], ...]] = OrderedDict()
        self._deny_patterns, self._domain_pattern = compile_policy_patterns(self.policy)
        self.prose_ner = None
        if self.policy.prose_ner.enabled:
            from dlp.prose import ProseNerScanner

            self.prose_ner = ProseNerScanner(self.policy.prose_ner)

    def _remember(self, digest: bytes, spans: list[Span]) -> None:
        compact = tuple((span.start, span.end, span.kind) for span in spans)
        self.sanitize_cache[digest] = compact
        self.sanitize_cache.move_to_end(digest)
        if len(self.sanitize_cache) > MAX_CACHE:
            self.sanitize_cache.popitem(last=False)

    def _detect(self, text: str) -> list[Span]:
        spans = (
            [Span(m.start(), m.end(), "LITERAL", PRIO_LITERAL, 1.0) for m in TOKEN.finditer(text)]
            if "[REDACTED_" in text
            else []
        )
        spans.extend(scan_secrets(text))
        spans.extend(scan_pii(text, self.policy))
        spans.extend(scan_policy(text, self._deny_patterns, self._domain_pattern))
        if self.prose_ner is not None:
            spans.extend(self.prose_ner.scan(text))
        return resolve_spans(text, spans, self.policy.allow_terms)

    def _resolve_cached(self, text: str) -> list[Span]:
        digest = hashlib.sha256(text.encode("utf-8")).digest()
        with self.lock:
            cached = self.sanitize_cache.get(digest)
            if cached is not None:
                self.sanitize_cache.move_to_end(digest)
                return [Span(start, end, kind, 0) for start, end, kind in cached]
        resolved = self._detect(text)
        with self.lock:
            self._remember(digest, resolved)
        return resolved

    def sanitize(self, payload: Any) -> tuple[Any, dict[str, str]]:
        """Sanitize a JSON payload, returning (sanitized_payload, mapping)."""
        prefix = secrets.randbits(96)
        mapping: dict[str, str] = {}
        by_value: dict[tuple[str, str], str] = {}

        def mask(kind: str, original: str) -> str:
            key = (kind, original)
            if key not in by_value:
                if len(mapping) >= MAX_MAPPINGS:
                    raise ValueError("Too many DLP mappings")
                placeholder = f"[REDACTED_{kind}_{prefix}{len(mapping):05d}]"
                by_value[key] = placeholder
                mapping[placeholder] = original
            return by_value[key]

        def sanitize_text(text: str, key: str) -> str:
            if key.lower() in SECRET_KEYS and text:
                return mask("SECRET", text)
            if not text.strip():
                return text
            spans = self._resolve_cached(text)
            return apply_spans(text, spans, mask)

        return walk(payload, sanitize_text), mapping

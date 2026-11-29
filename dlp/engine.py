"""Orchestrator combining Layers 1-4 with single-pass masking and offset-only caching."""

from collections import OrderedDict
from collections.abc import Callable
import hashlib
import secrets
from threading import Lock
from typing import Any

from dlp.pii import scan_pii
from dlp.policy import Policy, compile_policy_patterns, load_policy, scan_policy
from dlp.secrets import scan_secrets
from dlp.types import PRIO_LITERAL, Span, TOKEN, apply_spans, resolve_spans


SKIP = frozenset({
    "role", "type", "model", "id", "tool_use_id", "tool_call_id", "name", "mimeType", "function_call",
    "tools", "tool_choice", "call_id", "status", "prompt_cache_key", "encrypted_content",
    "service_tier", "truncation", "include", "previous_response_id", "conversation_id",
    "cache_control", "stop_reason", "finish_reason", "object", "created_at", "usage", "effort", "verbosity",
    "client_metadata", "internal_chat_message_metadata_passthrough", "access_programs", "reasoning",
})
SECRET_KEYS = frozenset({"password", "passwd", "hasło", "haslo", "api_key", "apikey", "client_secret"})
MAX_CACHE = 1024
MAX_MAPPINGS = 8192


def walk(value: Any, transform: Callable[[str, str], str]) -> Any:
    if isinstance(value, str):
        return transform(value, "")
    if isinstance(value, list):
        return [walk(item, transform) for item in value]
    if isinstance(value, dict):
        return {
            key: item if key in SKIP else (
                transform(item, key) if isinstance(item, str) else walk(item, transform)
            )
            for key, item in value.items()
        }
    return value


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
        spans = [Span(m.start(), m.end(), "LITERAL", PRIO_LITERAL, 1.0) for m in TOKEN.finditer(text)]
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

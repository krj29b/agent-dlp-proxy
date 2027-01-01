"""Orchestrator combining Layers 1-4 with single-pass masking and offset-only caching."""

from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import secrets
from threading import Lock
from time import monotonic
from typing import Any, Literal

from agent_dlp.dlp.embedded import (
    EmbeddedJsonBudget,
    find_json_fences,
    logical_secret,
    looks_like_json_container,
    transform_embedded_json,
    transform_fenced_json,
)
from agent_dlp.dlp.encoded import (
    EncodedPolicyMatcher,
    EncodedScanBudget,
    compile_encoded_policy,
    is_binary_media_type,
    scan_encoded,
)
from agent_dlp.dlp.normalization import NormalizationBudget, NormalizationLimit, inspection_view
from agent_dlp.dlp.pii import scan_pii
from agent_dlp.dlp.policy import Policy, compile_block_patterns, compile_policy_patterns, load_policy, scan_policy
from agent_dlp.dlp.provenance import (
    LAYER_NAMES, ActiveEvaluationStatus, DetectorProvenance, EvaluationStatus, LayerName, detector_provenance,
)
from agent_dlp.dlp.known import KnownSecrets, is_distinctive, merge_known
from agent_dlp.dlp.registry import blank_terminal_codes
from agent_dlp.dlp.secrets import entry_secret_key, is_secret_key, is_secret_value, may_hold_secret, scan_secrets
from agent_dlp.dlp.types import PRIO_LITERAL, Span, TOKEN, resolve_spans


type WalkContext = Literal["root", "envelope", "tool_def", "schema", "schema_map", "config", "payload"]
type PreservedField = Literal["key", "number", "metadata field"]
type CheckPreserved = Callable[[str, str, PreservedField], None]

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
    "schema_map": frozenset(),
    "config": CONFIG_SKIP,
    "payload": frozenset(),
}
_ROOT_LIST_ENVELOPES = frozenset({"messages", "input", "contents", "system", "choices", "candidates"})
_ROOT_DICT_ENVELOPES = frozenset({"systemInstruction", "system_instruction"})
_ROOT_TOOL_DEFS = frozenset({"tools", "functions"})
_ROOT_CONFIGS = frozenset({
    "tool_choice", "reasoning", "text", "response_format",
    "cache_control", "generationConfig", "generation_config", "output_config",
})
_ENVELOPE_LIST_CONTAINERS = frozenset({"content", "parts", "summary", "tool_calls"})
_ENVELOPE_DICT_CONTAINERS = frozenset({
    "function", "function_call", "functionCall", "functionResponse",
    "message", "delta", "inlineData", "inline_data", "fileData", "source", "cache_control",
})
_TOOL_DEF_CONTAINERS = frozenset({"function", "functionDeclarations", "function_declarations"})
_SCHEMA_KEYS = frozenset({
    "parameters", "input_schema", "schema",
    "parametersJsonSchema", "parameters_json_schema",
    "responseSchema", "response_schema", "responseJsonSchema", "response_json_schema",
})
_SCHEMA_MAP_KEYS = frozenset({"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"})
_SCHEMA_CHILD_KEYS = frozenset({
    "items", "prefixItems", "additionalItems", "additionalProperties", "unevaluatedItems",
    "unevaluatedProperties", "propertyNames", "contains", "not", "if", "then", "else",
    "allOf", "anyOf", "oneOf", "contentSchema",
})
_CONFIG_CONTAINERS = frozenset({"function", "format", "json_schema"})

MAX_CACHE = 1024
MAX_CACHE_BYTES = 2 * 1024 * 1024
MAX_MAPPINGS = 8192
MAX_ORIGINAL_BYTES = 256 * 1024
MAX_REQUEST_MAPPING_BYTES = 4 * 1024 * 1024
MAX_SESSION_MAPPINGS = 16384
MAX_SCOPE_VAULT_BYTES = 16 * 1024 * 1024
MAX_TOTAL_VAULT_BYTES = 64 * 1024 * 1024
MAX_VAULT_SCOPES = 256
MAX_LOST_MAPPINGS = 256
MAX_LOST_TOKEN_BYTES = 128
LOST_MAPPING_TTL_SECONDS = 3600
DEFAULT_SCOPE = "default"
_HMAC_BYTES = 12


class BudgetExceeded(ValueError):
    """A DLP logical byte or entry budget was exceeded."""


class SensitiveJsonField(ValueError):
    """A strict request contains a detection in a field that must stay intact."""


class PolicyBlocked(ValueError):
    """A request matched a configured hard-blocking policy rule."""

    def __init__(
        self,
        message: str = "DLP policy blocked the request",
        *,
        reason: Literal["policy_blocked", "media_blocked"] = "policy_blocked",
    ) -> None:
        super().__init__(message)
        self.reason: Literal["policy_blocked", "media_blocked"] = reason


class MediaBlocked(PolicyBlocked):
    """A request contained image media blocked by ``media_images = 'block'``."""

    def __init__(self, message: str = "DLP policy blocked image media in the request") -> None:
        super().__init__(message, reason="media_blocked")


class IncompleteEvaluation(RuntimeError):
    """A required detection layer failed or exhausted its evaluation budget."""

    def __init__(
        self,
        message: str,
        *,
        status: Literal["incomplete", "failed"] = "incomplete",
        incomplete_layers: tuple[LayerName, ...] = (),
        executed_layers: tuple[LayerName, ...] = (),
    ) -> None:
        super().__init__(message)
        self.status: Literal["incomplete", "failed"] = status
        self.incomplete_layers: tuple[LayerName, ...] = incomplete_layers
        self.executed_layers: tuple[LayerName, ...] = executed_layers


@dataclass(frozen=True)
class DetectionEvaluation:
    """Result of evaluating one text input across configured detection layers."""

    spans: tuple[Span, ...]
    status: ActiveEvaluationStatus
    executed_layers: tuple[LayerName, ...]
    incomplete_layers: tuple[LayerName, ...] = ()

    @property
    def is_complete(self) -> bool:
        """Return True only when every configured detection layer completed."""
        return self.status == "complete"


@dataclass
class RequestScanTelemetry:
    """Per-request metadata-only scanning counters committed alongside mappings."""

    encoded_detections: int = 0
    encoded_scan_skipped: int = 0
    normalized_detections: int = 0
    embedded_json_skipped: int = 0


def _utf8_len(text: str) -> int:
    """Return the UTF-8 encoded byte length of ``text``."""
    return len(text.encode("utf-8"))


def entry_bytes(placeholder: str, kind: str, original: str) -> int:
    """Logical UTF-8 byte cost of a single vault mapping entry."""
    return _utf8_len(placeholder) + _utf8_len(kind) + _utf8_len(original)


def mapping_bytes(mapping: Mapping[str, str]) -> int:
    """Logical UTF-8 byte cost of a placeholder-to-original mapping."""
    return sum(_utf8_len(placeholder) + _utf8_len(original) for placeholder, original in mapping.items())


def _cache_entry_bytes(digest: bytes, compact: tuple[tuple[int, int, str, bool, bool, bool], ...]) -> int:
    """Estimate logical byte cost of one offset-only span cache entry."""
    return len(digest) + sum(19 + _utf8_len(kind) for _, _, kind, _, _, _ in compact)


def _token_kind(placeholder: str) -> str:
    """Extract the category name embedded inside a ``[REDACTED_<KIND>_<ID>]`` token."""
    return placeholder.removeprefix("[REDACTED_").rsplit("_", 1)[0]


def _derive_placeholder(key: bytes, kind: str, original: str, counter: int) -> str:
    """Derive a deterministic keyed HMAC placeholder token for ``(kind, original)``."""
    digest = hmac.digest(key, f"{kind}\0{counter}\0{original}".encode(), "sha256")
    tag = int.from_bytes(digest[:_HMAC_BYTES], "big")
    return f"[REDACTED_{kind}_{tag:029d}]"


def _percentage(count: int, total: int) -> float:
    """Compute ``count / total`` as a percentage, returning 0.0 when ``total`` is 0."""
    return count * 100.0 / total if total else 0.0


def _mapping_snapshot(mapping: Mapping[str, str] | None) -> tuple[dict[str, str], tuple[str, ...], int]:
    """Copy a mapping and precompute its sorted keys and maximum key length."""
    out = dict(mapping) if mapping else {}
    sorted_keys = tuple(sorted(out))
    return out, sorted_keys, max((len(key) for key in sorted_keys), default=0)


@dataclass(frozen=True)
class VaultMetrics:
    """Snapshot of vault entry counts, byte usage, reuse, and eviction statistics."""

    entries: int
    capacity: int
    minted_total: int
    reused_total: int
    evictions_total: int
    bytes: int = 0
    max_bytes: int = MAX_TOTAL_VAULT_BYTES
    peak_bytes: int = 0

    @property
    def occupancy_pct(self) -> float:
        """Percentage of entry capacity currently occupied."""
        return _percentage(self.entries, self.capacity)

    @property
    def reuse_pct(self) -> float:
        """Percentage of placeholder lookups satisfied by reusing an existing token."""
        return _percentage(self.reused_total, self.minted_total + self.reused_total)


@dataclass(frozen=True)
class CacheMetrics:
    """Snapshot of offset-only span cache hit/miss counts and byte occupancy."""

    hits: int
    misses: int
    entries: int
    capacity: int
    bytes: int = 0
    max_bytes: int = MAX_CACHE_BYTES
    peak_bytes: int = 0

    @property
    def hit_rate_pct(self) -> float:
        """Percentage of span cache lookups that were hits."""
        return _percentage(self.hits, self.hits + self.misses)


class SessionVault:
    """Thread-safe bounded LRU vault for deterministic session-scoped DLP placeholders."""

    def __init__(
        self,
        max_entries: int = MAX_SESSION_MAPPINGS,
        key: bytes | None = None,
        *,
        max_bytes: int = MAX_SCOPE_VAULT_BYTES,
    ) -> None:
        self.max_entries = max(1, max_entries)
        self.max_bytes = max(1, max_bytes)
        self._hmac_key = secrets.token_bytes(32) if key is None else bytes(key)
        self._lock = Lock()
        self._by_placeholder: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._by_value: dict[tuple[str, str], str] = {}
        self._entry_sizes: dict[str, int] = {}
        self._bytes = 0
        self._peak_bytes = 0
        self._snapshot_cache: tuple[dict[str, str], tuple[str, ...], int] | None = None
        self._secret_cache: tuple[str, ...] | None = None
        self._known_cache: KnownSecrets | None = None
        self._minted_total = 0
        self._reused_total = 0
        self._evictions_total = 0
        self._lost: OrderedDict[str, float] = OrderedDict()

    def _expire_lost(self, now: float) -> None:
        while self._lost and next(iter(self._lost.values())) <= now:
            self._lost.popitem(last=False)

    def _remember_loss(self, placeholder: str) -> None:
        if len(placeholder) > MAX_LOST_TOKEN_BYTES or not TOKEN.fullmatch(placeholder):
            return
        if _utf8_len(placeholder) > MAX_LOST_TOKEN_BYTES:
            return
        now = monotonic()
        self._expire_lost(now)
        self._lost.pop(placeholder, None)
        self._lost[placeholder] = now + LOST_MAPPING_TTL_SECONDS
        if len(self._lost) > MAX_LOST_MAPPINGS:
            self._lost.popitem(last=False)

    def _has_collision(
        self,
        candidate: str,
        pair: tuple[str, str],
        local_reverse: Mapping[str, tuple[str, str]],
    ) -> bool:
        committed = self._by_placeholder.get(candidate)
        if committed is not None and committed != pair:
            return True
        inflight = local_reverse.get(candidate)
        return inflight is not None and inflight != pair

    def resolve(
        self,
        kind: str,
        original: str,
        local_reverse: Mapping[str, tuple[str, str]],
    ) -> str:
        """Return an existing or newly derived collision-free placeholder for ``(kind, original)``."""
        pair = (kind, original)
        with self._lock:
            existing = self._by_value.get(pair)
            if existing is not None:
                return existing
            counter = 0
            while True:
                candidate = _derive_placeholder(self._hmac_key, kind, original, counter)
                if not self._has_collision(candidate, pair, local_reverse):
                    return candidate
                counter += 1

    def _evict_one(self) -> int:
        token, evicted_pair = self._by_placeholder.popitem(last=False)
        self._by_value.pop(evicted_pair, None)
        freed = self._entry_sizes.pop(token, 0)
        self._bytes = max(0, self._bytes - freed)
        self._evictions_total += 1
        self._remember_loss(token)
        return freed

    def _upsert_entry(self, placeholder: str, original: str) -> bool:
        kind = _token_kind(placeholder)
        pair = (kind, original)
        if self._by_placeholder.get(placeholder) == pair:
            self._by_placeholder.move_to_end(placeholder)
            self._reused_total += 1
            return False
        size = entry_bytes(placeholder, kind, original)
        if size > self.max_bytes:
            self._evictions_total += 1
            self._remember_loss(placeholder)
            return False
        self._lost.pop(placeholder, None)
        previous = self._entry_sizes.pop(placeholder, 0)
        if previous:
            self._bytes = max(0, self._bytes - previous)
        self._by_placeholder[placeholder] = pair
        self._by_value[pair] = placeholder
        self._entry_sizes[placeholder] = size
        self._bytes += size
        self._minted_total += 1
        return True

    def _evict_overflow(self) -> bool:
        evicted = False
        while len(self._by_placeholder) > self.max_entries or self._bytes > self.max_bytes:
            self._evict_one()
            evicted = True
        self._peak_bytes = max(self._peak_bytes, self._bytes)
        return evicted

    def evict_oldest(self) -> int:
        """Evict the least-recently-used entry and return the logical bytes freed."""
        with self._lock:
            if not self._by_placeholder:
                return 0
            freed = self._evict_one()
            self._invalidate()
            return freed

    def current_bytes(self) -> int:
        """Return current logical UTF-8 bytes stored in this vault."""
        with self._lock:
            return self._bytes

    def commit(self, mapping: Mapping[str, str]) -> None:
        """Insert or refresh mappings in the vault and evict overflow entries."""
        if not mapping:
            return
        with self._lock:
            changed = False
            for placeholder, original in mapping.items():
                if self._upsert_entry(placeholder, original):
                    changed = True
            if self._evict_overflow():
                changed = True
            if changed:
                self._invalidate()

    def _invalidate(self) -> None:
        self._snapshot_cache = None
        self._secret_cache = None
        self._known_cache = None

    def secret_values(self) -> tuple[str, ...]:
        """Return the committed credentials that are distinctive enough to match without context."""
        with self._lock:
            if self._secret_cache is None:
                self._secret_cache = tuple(
                    original for kind, original in self._by_placeholder.values()
                    if kind == "SECRET" and is_distinctive(original)
                )
            return self._secret_cache

    def known_secrets(self) -> KnownSecrets:
        """Return a cached KnownSecrets matcher bound to this vault's committed secrets."""
        with self._lock:
            if self._known_cache is None:
                if self._secret_cache is None:
                    self._secret_cache = tuple(
                        original for kind, original in self._by_placeholder.values()
                        if kind == "SECRET" and is_distinctive(original)
                    )
                self._known_cache = KnownSecrets(self._secret_cache)
            return self._known_cache

    def _ensure_cache(self) -> tuple[dict[str, str], tuple[str, ...], int]:
        if self._snapshot_cache is None:
            base_map = {tok: orig for tok, (_, orig) in self._by_placeholder.items()}
            sorted_keys = tuple(sorted(base_map))
            max_key_len = max((len(key) for key in sorted_keys), default=0)
            self._snapshot_cache = (base_map, sorted_keys, max_key_len)
        return self._snapshot_cache

    def snapshot(
        self, extra: Mapping[str, str] | None = None, *, lost: set[str] | None = None,
    ) -> tuple[dict[str, str], tuple[str, ...], int]:
        """Return a copied restoration map, sorted keys, and max key length."""
        with self._lock:
            base_map, sorted_keys, max_key_len = self._ensure_cache()
            out = base_map.copy()
            if lost is not None:
                self._expire_lost(monotonic())
                lost.update(self._lost.keys() - base_map.keys())
        if lost is not None and extra:
            lost.difference_update(extra)
        if not extra:
            return out, sorted_keys, max_key_len
        has_unseen = any(key not in out for key in extra)
        out.update(extra)
        if not has_unseen:
            return out, sorted_keys, max_key_len
        merged_keys = tuple(sorted(out))
        return out, merged_keys, max((len(key) for key in merged_keys), default=0)

    def metrics(self) -> VaultMetrics:
        """Return a point-in-time VaultMetrics snapshot."""
        with self._lock:
            return VaultMetrics(
                entries=len(self._by_placeholder),
                capacity=self.max_entries,
                minted_total=self._minted_total,
                reused_total=self._reused_total,
                evictions_total=self._evictions_total,
                bytes=self._bytes,
                max_bytes=self.max_bytes,
                peak_bytes=self._peak_bytes,
            )

    def clear(self) -> None:
        """Remove all mappings, loss markers, and counters from this vault."""
        with self._lock:
            self._by_placeholder.clear()
            self._by_value.clear()
            self._lost.clear()
            self._entry_sizes.clear()
            self._bytes = 0
            self._peak_bytes = 0
            self._invalidate()
            self._minted_total = 0
            self._reused_total = 0
            self._evictions_total = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_placeholder)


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


def _schema_child_context(context: WalkContext, key: str, value: Any) -> WalkContext:
    if context == "schema_map":
        return "schema" if isinstance(value, dict) else "payload"
    if key in _SCHEMA_MAP_KEYS and isinstance(value, dict):
        return "schema_map"
    if key in _SCHEMA_CHILD_KEYS and isinstance(value, (dict, list)):
        return "schema"
    return "payload"


def _child_context(context: WalkContext, key: str, value: Any) -> WalkContext:
    if context == "root":
        return _root_child_context(key, value)
    if context == "envelope":
        return _envelope_child_context(key, value)
    if context == "tool_def":
        return _tool_def_child_context(key, value)
    if context == "config":
        return _config_child_context(key, value)
    if context in ("schema", "schema_map"):
        return _schema_child_context(context, key, value)
    return "payload"


_IMAGE_NON_PAYLOAD_CONTEXTS: frozenset[WalkContext] = frozenset({"tool_def", "schema", "schema_map", "config"})


def _is_image_media_type(value: object) -> bool:
    """Return True when ``value`` is an ``image/*`` MIME type."""
    if not isinstance(value, str):
        return False
    return value.partition(";")[0].strip().lower().startswith("image/")


def _has_image_url_value(value: object) -> bool:
    """Return True when an ``image_url`` field carries a non-empty URL string or ``{url}`` dict."""
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, Mapping):
        url = value.get("url")
        return isinstance(url, str) and bool(url.strip())
    return False


def _is_image_type_block(container: Mapping[str, Any], context: WalkContext) -> bool:
    """Return True for explicit image content-block ``type`` markers."""
    block_type = container.get("type")
    if block_type in ("image_url", "input_image"):
        return True
    return block_type == "image" and (context == "envelope" or isinstance(container.get("source"), Mapping))


def _is_image_block_container(container: Mapping[str, Any], context: WalkContext) -> bool:
    """Return True for inline or referenced image blocks outside tool/schema definitions."""
    if context in _IMAGE_NON_PAYLOAD_CONTEXTS:
        return False
    if any(_is_image_media_type(container.get(field)) for field in ("media_type", "mimeType", "mime_type")):
        return True
    if _is_image_type_block(container, context):
        return True
    if "image_url" in container and _has_image_url_value(container["image_url"]):
        return True
    b64 = container.get("b64_json")
    return isinstance(b64, str) and bool(b64.strip())


def _is_opaque_field(context: WalkContext, container: Mapping[str, Any], key: str) -> bool:
    """Return True for binary media, signatures, and signed thinking text."""
    if context != "envelope":
        return False
    if key == "data":
        return any(is_binary_media_type(container.get(field)) for field in ("media_type", "mimeType", "mime_type"))
    if key == "signature":
        return container.get("type") in ("thinking", "redacted_thinking")
    return key == "thinking" and container.get("type") == "thinking" and bool(container.get("signature"))


def _walk_entry(
    container: Mapping[str, Any],
    key: str,
    item: Any,
    transform: Callable[[str, str], str],
    context: WalkContext,
    check_preserved: CheckPreserved | None,
    on_binary: Callable[[str, str], str] | None,
    on_dict: Callable[[Mapping[str, Any], WalkContext], None] | None,
    secret_key: str,
) -> Any:
    """Transform one object entry. ``secret_key`` is the credential key governing it, if any."""
    if check_preserved is not None:
        check_preserved(key, "", "key")
    if isinstance(item, str):
        if key not in _CONTEXT_SKIP[context]:
            if on_binary is not None and _is_opaque_field(context, container, key):
                return on_binary(item, key)
            return transform(item, secret_key or key)
        if check_preserved is not None:
            check_preserved(item, key, "metadata field")
        return item
    child = _child_context(context, key, item)
    # Schemas and protocol containers describe fields, so only payload values inherit a credential key.
    governing = secret_key if child == "payload" and isinstance(item, (list, dict)) else key
    return _walk(item, transform, child, check_preserved, on_binary, on_dict, key=governing)


def _walk_dict(
    value: Mapping[str, Any],
    transform: Callable[[str, str], str],
    context: WalkContext,
    check_preserved: CheckPreserved | None,
    on_binary: Callable[[str, str], str] | None,
    on_dict: Callable[[Mapping[str, Any], WalkContext], None] | None,
    inherited: str,
) -> dict[str, Any]:
    """Transform one object whose enclosing credential key is ``inherited``."""
    if on_dict is not None:
        on_dict(value, context)
    return {
        name: _walk_entry(
            value, name, item, transform, context, check_preserved, on_binary, on_dict,
            entry_secret_key(inherited, value, name),
        )
        for name, item in value.items()
    }


def _walk(
    value: Any,
    transform: Callable[[str, str], str],
    context: WalkContext,
    check_preserved: CheckPreserved | None,
    on_binary: Callable[[str, str], str] | None = None,
    on_dict: Callable[[Mapping[str, Any], WalkContext], None] | None = None,
    *,
    key: str = "",
) -> Any:
    if isinstance(value, str):
        return transform(value, key)
    inherited = key if context == "payload" and may_hold_secret(key) else ""
    if isinstance(value, list):
        return [_walk(item, transform, context, check_preserved, on_binary, on_dict, key=inherited) for item in value]
    if isinstance(value, dict):
        return _walk_dict(value, transform, context, check_preserved, on_binary, on_dict, inherited)
    if check_preserved is not None and isinstance(value, (int, float)) and not isinstance(value, bool):
        check_preserved(str(value), key, "number")
    return value


def walk(
    value: Any, transform: Callable[[str, str], str], *, check_preserved: CheckPreserved | None = None,
) -> Any:
    """Transform eligible JSON strings and optionally check fields whose values are preserved."""
    return _walk(value, transform, "root", check_preserved)


class _RequestMasker:
    """Per-request placeholder mapping, byte budgets, and known-secret matching."""

    def __init__(self, vault: SessionVault, *, max_original_bytes: int, max_mapping_bytes: int) -> None:
        self.mapping: dict[str, str] = {}
        self.normalized: set[str] = set()
        self.encoded: set[str] = set()
        self._vault = vault
        self._max_original_bytes = max_original_bytes
        self._max_mapping_bytes = max_mapping_bytes
        self._by_value: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, tuple[str, str]] = {}
        self._bytes = 0
        self._initial_secrets: frozenset[str] = frozenset(vault.secret_values())
        self._vault_known = vault.known_secrets()
        self._new_known = KnownSecrets(())

    def mask(self, kind: str, value: str) -> str:
        """Return the placeholder for ``value``, always storing the raw unescaped logical value."""
        original = value
        key = (kind, original)
        existing = self._by_value.get(key)
        if existing is not None:
            return existing
        if len(self.mapping) >= MAX_MAPPINGS:
            raise ValueError("Too many DLP mappings")
        original_size = _utf8_len(original)
        if original_size > self._max_original_bytes:
            raise BudgetExceeded("Masked value exceeds DLP byte budget")
        placeholder = self._vault.resolve(kind, original, self._reverse)
        pair_size = _utf8_len(placeholder) + original_size
        if self._bytes + pair_size > self._max_mapping_bytes:
            raise BudgetExceeded("Request DLP mappings exceed byte budget")
        self._by_value[key] = placeholder
        self._reverse[placeholder] = key
        self.mapping[placeholder] = original
        self._bytes += pair_size
        if kind == "SECRET" and original not in self._initial_secrets:
            self._new_known.add(original)
        return placeholder

    def has_new_known(self) -> bool:
        """Return True if this request discovered at least one distinctive secret not already in the vault."""
        return self._new_known.count > 0

    def find_new_known(self, text: str) -> list[Span]:
        """Return spans for secrets newly discovered during Pass 1 of this request."""
        return self._new_known.find(text)

    def mask_known_span(self, text: str, span: Span) -> str:
        """Mask a span matched by ``_new_known`` using its canonical raw secret value."""
        return self.mask("SECRET", self._new_known.canonical(text[span.start:span.end]))

    def apply_new_known_plain(self, text: str) -> str:
        """Mask newly discovered secrets in plain ``text`` while preserving existing placeholders."""
        known = self._new_known.find(text)
        if not known:
            return text
        literals = (
            [Span(m.start(), m.end(), "LITERAL", PRIO_LITERAL, 1.0) for m in TOKEN.finditer(text)]
            if "[REDACTED_" in text
            else []
        )
        merged = merge_known(literals, known)
        targets = [span for span in merged if span.kind != "LITERAL"]
        if not targets:
            return text
        parts: list[str] = []
        cursor = 0
        for span in targets:
            parts.append(text[cursor:span.start])
            parts.append(self.mask_known_span(text, span))
            cursor = span.end
        parts.append(text[cursor:])
        return "".join(parts)

    def add_known(self, text: str, spans: list[Span], *, digest: bytes | None = None) -> list[Span]:
        """Add spans for credentials that this session has already masked elsewhere."""
        known = self._vault_known.find_cached(text, digest=digest)
        if self._new_known.count:
            extra = self._new_known.find(text)
            if extra:
                known = known + extra
        return merge_known(spans, known) if known else spans

    def mask_span(self, text: str, span: Span) -> str:
        """Mask one detected span and record how it was found."""
        value = logical_secret(text, span) if span.kind == "SECRET" else text[span.start:span.end]
        placeholder = self.mask(span.kind, value)
        if span.normalized:
            self.normalized.add(placeholder)
        if span.encoded:
            self.encoded.add(placeholder)
        return placeholder

    def apply(self, text: str, spans: Sequence[Span]) -> str:
        """Replace ``spans`` in ``text`` with placeholders."""
        if not spans:
            return text
        parts: list[str] = []
        cursor = 0
        for span in spans:
            parts.append(text[cursor:span.start])
            parts.append(self.mask_span(text, span))
            cursor = span.end
        parts.append(text[cursor:])
        return "".join(parts)


class Scanner:
    """Code-first DLP scanner with deterministic Layers 1-3 and opt-in Layer 4 prose NER."""

    def __init__(
        self,
        policy: Policy | None = None,
        *,
        local_models_only: bool = False,
        max_original_bytes: int = MAX_ORIGINAL_BYTES,
        max_request_mapping_bytes: int = MAX_REQUEST_MAPPING_BYTES,
        max_scope_vault_bytes: int = MAX_SCOPE_VAULT_BYTES,
        max_total_vault_bytes: int = MAX_TOTAL_VAULT_BYTES,
        max_cache_bytes: int = MAX_CACHE_BYTES,
        max_cache_entries: int = MAX_CACHE,
    ) -> None:
        self.policy = policy if policy is not None else load_policy()
        self.max_original_bytes = max(1, max_original_bytes)
        self.max_request_mapping_bytes = max(1, max_request_mapping_bytes)
        self.max_total_vault_bytes = max(1, max_total_vault_bytes)
        self.max_scope_vault_bytes = min(max(1, max_scope_vault_bytes), self.max_total_vault_bytes)
        self.max_cache_bytes = max(1, max_cache_bytes)
        self.max_cache_entries = max(1, max_cache_entries)
        self.lock = Lock()
        self._vault_lock = Lock()
        self.vault = SessionVault(max_bytes=self.max_scope_vault_bytes)
        self._vaults: OrderedDict[str, SessionVault] = OrderedDict()
        self._vault_peak_bytes = 0
        self._retired_minted = 0
        self._retired_reused = 0
        self._retired_evictions = 0
        self.sanitize_cache: OrderedDict[bytes, tuple[tuple[int, int, str, bool, bool, bool], ...]] = OrderedDict()
        self._plain_digests: set[bytes] = set()
        self._cache_sizes: dict[bytes, int] = {}
        self._cache_bytes = 0
        self._cache_peak_bytes = 0
        self._cache_hits = 0
        self._cache_misses = 0
        self._completed_layers: set[LayerName] = set()
        self._deny_patterns, self._domain_pattern = compile_policy_patterns(self.policy)
        self._block_patterns = compile_block_patterns(self.policy)
        self._encoded_policy: EncodedPolicyMatcher = (
            compile_encoded_policy(self.policy) if self.policy.scan_encoded_values else EncodedPolicyMatcher()
        )
        self.prose_ner = None
        if self.policy.prose_ner.enabled:
            from agent_dlp.dlp.prose import ProseNerScanner

            self.prose_ner = ProseNerScanner(self.policy.prose_ner, local_files_only=local_models_only)

    def _vault_for(self, scope: str, *, create: bool) -> SessionVault | None:
        if scope == DEFAULT_SCOPE:
            return self.vault
        evicted: list[SessionVault] = []
        with self._vault_lock:
            vault = self._vaults.get(scope)
            if vault is not None:
                self._vaults.move_to_end(scope)
                return vault
            if not create:
                return None
            vault = SessionVault(max_bytes=self.max_scope_vault_bytes)
            self._vaults[scope] = vault
            while len(self._vaults) > MAX_VAULT_SCOPES:
                _, victim = self._vaults.popitem(last=False)
                evicted.append(victim)
        for victim in evicted:
            self._retire_vault(victim)
        return vault

    def _resolve_vault(self, scope: str | None) -> SessionVault:
        if not scope:
            return SessionVault(max_bytes=self.max_scope_vault_bytes)
        vault = self._vault_for(scope, create=True)
        return vault if vault is not None else SessionVault(max_bytes=self.max_scope_vault_bytes)

    def _all_vaults(self) -> list[tuple[str | None, SessionVault]]:
        with self._vault_lock:
            return [(None, self.vault), *self._vaults.items()]

    def _evict_victim_vault(self, protected: SessionVault) -> int:
        candidates = self._all_vaults()
        ordered = [item for item in candidates if item[1] is not protected] + [
            item for item in candidates if item[1] is protected
        ]
        for _, candidate in ordered:
            freed = candidate.evict_oldest()
            if freed:
                return freed
        return 0

    def _enforce_total_vault_budget(self, protected: SessionVault) -> None:
        total = sum(vault.current_bytes() for _, vault in self._all_vaults())
        with self._vault_lock:
            self._vault_peak_bytes = max(self._vault_peak_bytes, total)
        while total > self.max_total_vault_bytes:
            freed = self._evict_victim_vault(protected)
            if not freed:
                break
            total = max(0, total - freed)

    def commit_mappings(self, mapping: Mapping[str, str], *, scope: str | None = DEFAULT_SCOPE) -> None:
        """Commit request mappings into the scoped vault and enforce the global byte cap."""
        if not mapping or not scope:
            return
        vault = self._vault_for(scope, create=True)
        if vault is not None:
            vault.commit(mapping)
            self._enforce_total_vault_budget(vault)

    def restoration_snapshot(
        self, extra: Mapping[str, str] | None = None, *, scope: str | None = DEFAULT_SCOPE,
        lost: set[str] | None = None,
    ) -> tuple[dict[str, str], tuple[str, ...], int]:
        """Build a restoration snapshot merging the scoped vault with per-request mappings."""
        if not scope:
            return _mapping_snapshot(extra)
        vault = self._vault_for(scope, create=False)
        if vault is None:
            return _mapping_snapshot(extra)
        return vault.snapshot(extra, lost=lost)

    def delete_scope(self, scope: str) -> bool:
        """Delete and retire the vault associated with ``scope``; return True if it existed."""
        with self._vault_lock:
            if scope == DEFAULT_SCOPE:
                had_entries = len(self.vault) > 0
                self.vault.clear()
                return had_entries
            vault = self._vaults.pop(scope, None)
        if vault is None:
            return False
        self._retire_vault(vault)
        return True

    def _retire_vault(self, vault: SessionVault) -> None:
        metrics = vault.metrics()
        vault.clear()
        with self._vault_lock:
            self._retired_minted += metrics.minted_total
            self._retired_reused += metrics.reused_total
            self._retired_evictions += metrics.evictions_total

    def active_scopes(self) -> tuple[str, ...]:
        """Return identifiers of all currently active non-default session vaults."""
        with self._vault_lock:
            return tuple(self._vaults)

    @staticmethod
    def _has_activity(metrics: VaultMetrics) -> bool:
        return bool(metrics.entries or metrics.minted_total or metrics.reused_total or metrics.evictions_total)

    def vault_metrics(self) -> VaultMetrics:
        """Return aggregate VaultMetrics across active and retired session vaults."""
        with self._vault_lock:
            vaults = [self.vault, *self._vaults.values()]
            retired = (self._retired_minted, self._retired_reused, self._retired_evictions)
            peak_bytes = self._vault_peak_bytes
        active = [m for vault in vaults if self._has_activity(m := vault.metrics())]
        entries = sum(item.entries for item in active)
        capacity = sum(item.capacity for item in active) if active else self.vault.max_entries
        minted = retired[0] + sum(item.minted_total for item in active)
        reused = retired[1] + sum(item.reused_total for item in active)
        evictions = retired[2] + sum(item.evictions_total for item in active)
        current_bytes = sum(item.bytes for item in active)
        peak_bytes = max(peak_bytes, current_bytes)
        return VaultMetrics(
            entries, capacity, minted, reused, evictions,
            bytes=current_bytes, max_bytes=self.max_total_vault_bytes, peak_bytes=peak_bytes,
        )

    def clear_vault(self) -> None:
        """Clear and forget all session vaults and retired metrics."""
        with self._vault_lock:
            vaults = [self.vault, *self._vaults.values()]
            self._vaults.clear()
            self._vault_peak_bytes = 0
            self._retired_minted = 0
            self._retired_reused = 0
            self._retired_evictions = 0
        for vault in vaults:
            vault.clear()

    def cache_metrics(self) -> CacheMetrics:
        """Return a point-in-time CacheMetrics snapshot for the span cache."""
        with self.lock:
            return CacheMetrics(
                self._cache_hits, self._cache_misses, len(self.sanitize_cache), self.max_cache_entries,
                bytes=self._cache_bytes, max_bytes=self.max_cache_bytes, peak_bytes=self._cache_peak_bytes,
            )

    def reset_metrics(self) -> None:
        """Reset span cache hit/miss counters and set peak bytes to current usage."""
        with self.lock:
            self._cache_hits = 0
            self._cache_misses = 0
            self._cache_peak_bytes = self._cache_bytes
            self._completed_layers.clear()

    def detector_provenance(
        self,
        *,
        executed: bool | None = None,
        executed_layers: tuple[LayerName, ...] | None = None,
        evaluation_status: EvaluationStatus | None = None,
        incomplete_layers: tuple[LayerName, ...] = (),
    ) -> DetectorProvenance:
        """Return built-in detector-set identity and execution layer provenance."""
        if executed is None and executed_layers is None:
            with self.lock:
                executed_layers = tuple(name for name in LAYER_NAMES if name in self._completed_layers)
        return detector_provenance(
            prose_ner_enabled=self.prose_ner is not None,
            scan_normalized_values=self.policy.scan_normalized_values,
            scan_encoded_values=self.policy.scan_encoded_values,
            models=self.prose_ner.identities if self.prose_ner is not None else (),
            executed=bool(executed),
            executed_layers=executed_layers,
            evaluation_status=evaluation_status,
            incomplete_layers=incomplete_layers,
        )

    def _unpack_cached(
        self,
        cached: tuple[tuple[int, int, str, bool, bool, bool], ...],
    ) -> list[Span]:
        return [
            Span(
                start, end, kind, 0,
                encoded=encoded, normalized=normalized, action="block" if blocked else "redact",
            )
            for start, end, kind, encoded, normalized, blocked in cached
        ]

    def _lookup_plain_cached(self, digest: bytes) -> list[Span] | None:
        with self.lock:
            if digest not in self._plain_digests:
                return None
            cached = self.sanitize_cache.get(digest)
            if cached is None:
                return None
            self._cache_hits += 1
            self.sanitize_cache.move_to_end(digest)
            return self._unpack_cached(cached)

    def _remember(self, digest: bytes, spans: list[Span], *, plain_only: bool = False) -> None:
        compact = tuple(
            (span.start, span.end, span.kind, span.encoded, span.normalized, span.action == "block")
            for span in spans
        )
        size = _cache_entry_bytes(digest, compact)
        if size > self.max_cache_bytes:
            return
        previous = self._cache_sizes.pop(digest, 0)
        if previous:
            self._cache_bytes = max(0, self._cache_bytes - previous)
        self.sanitize_cache[digest] = compact
        self.sanitize_cache.move_to_end(digest)
        if plain_only:
            self._plain_digests.add(digest)
        else:
            self._plain_digests.discard(digest)
        self._cache_sizes[digest] = size
        self._cache_bytes += size
        while len(self.sanitize_cache) > self.max_cache_entries or self._cache_bytes > self.max_cache_bytes:
            old_digest, _ = self.sanitize_cache.popitem(last=False)
            self._plain_digests.discard(old_digest)
            self._cache_bytes = max(0, self._cache_bytes - self._cache_sizes.pop(old_digest, 0))
        self._cache_peak_bytes = max(self._cache_peak_bytes, self._cache_bytes)

    def _scan_policy(self, text: str) -> list[Span]:
        return scan_policy(
            text,
            self._deny_patterns,
            self._domain_pattern,
            block_patterns=self._block_patterns,
            block_image_uris=self.policy.media_images == "block",
        )

    def _configured_layers(self, text: str) -> tuple[tuple[LayerName, Callable[[], list[Span]]], ...]:
        """Return ordered (layer_name, scan_fn) pairs for all configured detection layers."""
        text = blank_terminal_codes(text)
        layers: list[tuple[LayerName, Callable[[], list[Span]]]] = [
            ("secrets", lambda: scan_secrets(text)),
            ("pii", lambda: scan_pii(text, self.policy)),
            ("policy", lambda: self._scan_policy(text)),
        ]
        if self.prose_ner is not None:
            prose = self.prose_ner
            layers.append(("prose_ner", lambda: prose.scan(text)))
        return tuple(layers)

    @staticmethod
    def _raise_if_blocked(spans: Sequence[Span]) -> None:
        """Raise PolicyBlocked or MediaBlocked when any resolved span carries ``action='block'``."""
        saw_media = False
        for span in spans:
            if span.action != "block":
                continue
            if span.kind != "IMAGE_MEDIA":
                raise PolicyBlocked()
            saw_media = True
        if saw_media:
            raise MediaBlocked()

    @staticmethod
    def _check_media_dict(container: Mapping[str, Any], context: WalkContext) -> None:
        if _is_image_block_container(container, context):
            raise MediaBlocked()

    @staticmethod
    def _run_layer(
        scan_fn: Callable[[], list[Span]],
    ) -> tuple[list[Span], Literal["complete", "incomplete", "failed"]]:
        """Run one detection layer, classifying budget exhaustion separately from errors."""
        try:
            return scan_fn(), "complete"
        except NormalizationLimit:
            return [], "incomplete"
        except IncompleteEvaluation as exc:
            return [], exc.status
        except Exception:
            return [], "failed"

    def _normalized_spans(self, text: str, budget: NormalizationBudget | None) -> list[Span]:
        view = inspection_view(text, budget or NormalizationBudget())
        if view is None:
            return []
        findings = [
            *scan_secrets(view.text),
            *scan_pii(view.text, self.policy),
            *self._scan_policy(view.text),
        ]
        return [view.project(span) for span in findings]

    def _rescan_decoded(self, decoded: str) -> list[Span]:
        """Run deterministic Layers 1 and 3 on decoded text without recursion or PII scanning."""
        return [
            *scan_secrets(decoded),
            *self._scan_policy(decoded),
        ]

    def _run_encoded_layer(
        self,
        text: str,
        existing_spans: list[Span],
        *,
        encoded_budget: EncodedScanBudget | None,
        fail_on_encoded_budget: bool,
    ) -> tuple[list[Span], Literal["complete", "incomplete", "failed"]]:
        """Run single-level encoded scanning and classify budget exhaustion per caller contract."""
        budget = encoded_budget if encoded_budget is not None else EncodedScanBudget(max_encoded_bytes=self.max_original_bytes)
        skipped_before = budget.skipped
        layer_spans, layer_status = self._run_layer(
            lambda: scan_encoded(
                text,
                existing_spans,
                self._rescan_decoded,
                budget=budget,
                policy_matcher=self._encoded_policy,
                max_original_bytes=self.max_original_bytes,
            )
        )
        if layer_status == "complete" and fail_on_encoded_budget and budget.skipped > skipped_before:
            return [], "incomplete"
        return layer_spans, layer_status

    @staticmethod
    def _record_layer_outcome(
        name: LayerName,
        layer_spans: list[Span],
        layer_status: ActiveEvaluationStatus,
        *,
        spans: list[Span],
        executed: list[LayerName],
        incomplete: list[LayerName],
        status: ActiveEvaluationStatus,
    ) -> ActiveEvaluationStatus:
        """Merge one layer's spans and status into the running evaluation accumulators."""
        if layer_status == "complete":
            executed.append(name)
            spans.extend(layer_spans)
            return status
        incomplete.append(name)
        return layer_status if (layer_status == "failed" or status == "complete") else status

    def evaluate_text(
        self,
        text: str,
        *,
        include_literals: bool = False,
        normalization_budget: NormalizationBudget | None = None,
        encoded_budget: EncodedScanBudget | None = None,
        fail_on_encoded_budget: bool = True,
        skip_encoded: bool = False,
    ) -> DetectionEvaluation:
        """Evaluate ``text`` across configured layers and report explicit completeness status."""
        spans = (
            [Span(m.start(), m.end(), "LITERAL", PRIO_LITERAL, 1.0) for m in TOKEN.finditer(text)]
            if include_literals and "[REDACTED_" in text
            else []
        )
        executed: list[LayerName] = []
        incomplete: list[LayerName] = []
        status: ActiveEvaluationStatus = "complete"
        for name, scan_fn in self._configured_layers(text):
            layer_spans, layer_status = self._run_layer(scan_fn)
            status = self._record_layer_outcome(
                name, layer_spans, layer_status,
                spans=spans, executed=executed, incomplete=incomplete, status=status,
            )
        if self.policy.scan_encoded_values and not skip_encoded:
            enc_spans, enc_status = self._run_encoded_layer(
                text, spans, encoded_budget=encoded_budget, fail_on_encoded_budget=fail_on_encoded_budget,
            )
            status = self._record_layer_outcome(
                "encoded", enc_spans, enc_status,
                spans=spans, executed=executed, incomplete=incomplete, status=status,
            )
        if self.policy.scan_normalized_values and not skip_encoded:
            normalized, outcome = self._run_layer(lambda: self._normalized_spans(text, normalization_budget))
            status = self._record_layer_outcome(
                "normalized", normalized, outcome,
                spans=spans, executed=executed, incomplete=incomplete, status=status,
            )
        with self.lock:
            self._completed_layers.update(executed)
        resolved = tuple(resolve_spans(text, spans, self.policy.allow_terms))
        return DetectionEvaluation(resolved, status, tuple(executed), tuple(incomplete))

    def _require_complete(self, evaluation: DetectionEvaluation) -> tuple[Span, ...]:
        """Return resolved spans or raise IncompleteEvaluation when any layer did not complete."""
        if evaluation.status != "complete":
            raise IncompleteEvaluation(
                "DLP evaluation did not complete across all required layers",
                status=evaluation.status,
                incomplete_layers=evaluation.incomplete_layers,
                executed_layers=evaluation.executed_layers,
            )
        return evaluation.spans

    def detect_text(
        self, text: str, *, include_literals: bool = False, normalization_budget: NormalizationBudget | None = None,
    ) -> tuple[Span, ...]:
        """Resolve detections without updating the vault or the span cache (fails closed)."""
        return self._require_complete(self.evaluate_text(
            text, include_literals=include_literals, normalization_budget=normalization_budget,
        ))

    def _detect(self, text: str) -> list[Span]:
        return list(self.detect_text(text, include_literals=True))

    def _resolve_cached(
        self,
        text: str,
        *,
        normalization_budget: NormalizationBudget | None = None,
        encoded_budget: EncodedScanBudget | None = None,
        skip_encoded: bool = False,
        precomputed_digest: bytes | None = None,
        plain_only: bool = False,
    ) -> list[Span]:
        if skip_encoded:
            evaluation = self.evaluate_text(text, include_literals=True, skip_encoded=True)
            return list(self._require_complete(evaluation))
        digest = precomputed_digest if precomputed_digest is not None else hashlib.sha256(text.encode("utf-8")).digest()
        with self.lock:
            cached = self.sanitize_cache.get(digest)
            if cached is not None:
                self._cache_hits += 1
                self.sanitize_cache.move_to_end(digest)
                return self._unpack_cached(cached)
            self._cache_misses += 1
        skipped_before = encoded_budget.skipped if encoded_budget is not None else 0
        evaluation = self.evaluate_text(
            text, include_literals=True, encoded_budget=encoded_budget, fail_on_encoded_budget=False,
            normalization_budget=normalization_budget,
        )
        resolved = list(self._require_complete(evaluation))
        if encoded_budget is None or encoded_budget.skipped == skipped_before:
            with self.lock:
                self._remember(digest, resolved, plain_only=plain_only)
        return resolved

    def _check_preserved(self, text: str, key: str, field: PreservedField, limits: NormalizationBudget) -> None:
        if field == "number" and is_secret_key(key):
            raise SensitiveJsonField(f"DLP detected sensitive data in a JSON {field}")
        budget = EncodedScanBudget(max_encoded_bytes=self.max_original_bytes) if self.policy.scan_encoded_values else None
        evaluation = self.evaluate_text(
            text, encoded_budget=budget, fail_on_encoded_budget=False, normalization_budget=limits,
        )
        spans = self._require_complete(evaluation)
        if spans:
            self._raise_if_blocked(spans)
            raise SensitiveJsonField(f"DLP detected sensitive data in a JSON {field}")

    def _has_block_rules(self) -> bool:
        return bool(self._block_patterns) or self.policy.media_images == "block"

    @staticmethod
    def _record_sanitize_telemetry(
        telemetry: RequestScanTelemetry | None,
        normalized_count: int,
        encoded_count: int,
        encoded_budget: EncodedScanBudget | None,
        embedded_budget: EmbeddedJsonBudget | None = None,
    ) -> None:
        if telemetry is None:
            return
        telemetry.normalized_detections = normalized_count
        telemetry.encoded_detections = encoded_count
        telemetry.encoded_scan_skipped = encoded_budget.skipped if encoded_budget is not None else 0
        telemetry.embedded_json_skipped = embedded_budget.skipped if embedded_budget is not None else 0

    def _commit_if_requested(self, vault: SessionVault, mapping: Mapping[str, str], *, commit: bool, scope: str | None) -> None:
        if commit and scope:
            vault.commit(mapping)
            self._enforce_total_vault_budget(vault)

    def _check_strict_string(
        self,
        text: str,
        key: str,
        depth: int,
        limits: NormalizationBudget,
        embedded_budget: EmbeddedJsonBudget,
    ) -> str:
        if not text.strip() or is_secret_value(key, text):
            return text
        if depth >= embedded_budget.max_depth:
            return text

        def check_preserved(value: str, parent_key: str, field: Literal["key", "number"]) -> None:
            self._check_preserved(value, parent_key, field, limits)

        def check_nested(value: str, parent_key: str, next_depth: int) -> str:
            return self._check_strict_string(value, parent_key, next_depth, limits, embedded_budget)

        result = transform_embedded_json(
            text,
            depth=depth,
            budget=embedded_budget,
            transform_value=check_nested,
            check_preserved=check_preserved,
        )
        if result is None:
            transform_fenced_json(
                text,
                depth=depth,
                budget=embedded_budget,
                transform_value=check_nested,
                check_preserved=check_preserved,
            )
        return text

    def _run_strict_prepass(self, payload: Any) -> None:
        limits = NormalizationBudget()
        embedded_budget = EmbeddedJsonBudget()
        walk(
            payload,
            lambda text, key: self._check_strict_string(text, key, 0, limits, embedded_budget),
            check_preserved=lambda t, k, f: self._check_preserved(t, k, f, limits),
        )

    def _sanitize_embedded_text(
        self,
        text: str,
        *,
        depth: int,
        embedded_budget: EmbeddedJsonBudget,
        sanitize_value: Callable[[str, str, int], str],
        sanitize_plain: Callable[[str], str],
        scan_raw: Callable[[str], list[Span]],
        mask_span: Callable[[str, Span], str],
    ) -> tuple[str | None, bool]:
        if depth >= embedded_budget.max_depth:
            return None, False
        is_json = looks_like_json_container(text)
        if is_json:
            embedded = transform_embedded_json(
                text,
                depth=depth,
                budget=embedded_budget,
                transform_value=sanitize_value,
                scan_raw=scan_raw,
                mask_span=mask_span,
            )
            if embedded is not None:
                return embedded, False
        has_fence = "```" in text
        if has_fence:
            fenced = transform_fenced_json(
                text,
                depth=depth,
                budget=embedded_budget,
                transform_value=sanitize_value,
                scan_raw=scan_raw,
                mask_span=mask_span,
                fallback_text=sanitize_plain,
            )
            if fenced is not None:
                return fenced, False
        return None, depth == 0 and not is_json and not has_fence

    @staticmethod
    def _count_payload_json_fences(payload: Any) -> int:
        """Iteratively count fenced JSON blocks across ``payload`` strings so newest blocks take priority."""
        total = 0
        stack: list[Any] = [payload]
        while stack:
            node = stack.pop()
            if isinstance(node, str):
                if "```" in node:
                    total += len(find_json_fences(node))
            elif isinstance(node, dict):
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
        return total

    @classmethod
    def _backfill_string(
        cls, text: str, masker: _RequestMasker, budget: EmbeddedJsonBudget, depth: int = 0,
    ) -> str:
        if not text or not masker.find_new_known(text):
            return text
        if depth < budget.max_depth:
            if looks_like_json_container(text):
                embedded = transform_embedded_json(
                    text,
                    depth=depth,
                    budget=budget,
                    transform_value=lambda val, _k, d: cls._backfill_string(val, masker, budget, d),
                    scan_raw=masker.find_new_known,
                    mask_span=masker.mask_known_span,
                )
                if embedded is not None:
                    return embedded
            if "```" in text:
                fenced = transform_fenced_json(
                    text,
                    depth=depth,
                    budget=budget,
                    transform_value=lambda val, _k, d: cls._backfill_string(val, masker, budget, d),
                    scan_raw=masker.find_new_known,
                    mask_span=masker.mask_known_span,
                    fallback_text=masker.apply_new_known_plain,
                )
                if fenced is not None:
                    return fenced
        return masker.apply_new_known_plain(text)

    @classmethod
    def _backfill_new_known(cls, sanitized: Any, masker: _RequestMasker) -> Any:
        """Second-pass backfill masking secrets discovered later in the same request."""
        budget = EmbeddedJsonBudget()

        def backfill(text: str, _key: str) -> str:
            return cls._backfill_string(text, masker, budget)

        def backfill_opaque(text: str, key: str) -> str:
            return cls._backfill_string(text, masker, budget) if key == "thinking" else text

        return _walk(sanitized, backfill, "root", None, backfill_opaque)

    def sanitize(
        self,
        payload: Any,
        *,
        commit: bool = True,
        scope: str | None = DEFAULT_SCOPE,
        strict: bool = False,
        telemetry: RequestScanTelemetry | None = None,
    ) -> tuple[Any, dict[str, str]]:
        """Sanitize a JSON payload, returning (sanitized_payload, mapping)."""
        if strict:
            self._run_strict_prepass(payload)
        vault = self._resolve_vault(scope)
        masker = _RequestMasker(
            vault,
            max_original_bytes=self.max_original_bytes,
            max_mapping_bytes=self.max_request_mapping_bytes,
        )
        normalization_budget = NormalizationBudget() if self.policy.scan_normalized_values else None
        embedded_budget = EmbeddedJsonBudget()
        total_fences = self._count_payload_json_fences(payload)
        if total_fences > embedded_budget.max_blocks:
            excess = total_fences - embedded_budget.max_blocks
            embedded_budget.skip_initial_blocks = excess
            embedded_budget.skipped += excess
        encoded_budget = (
            EncodedScanBudget(max_encoded_bytes=self.max_original_bytes)
            if self.policy.scan_encoded_values
            else None
        )

        has_block_rules = self._has_block_rules()

        def check_secret_key_blocks(text: str, *, skip_encoded: bool) -> None:
            if not (has_block_rules and text.strip()):
                return
            spans = self._resolve_cached(
                text, encoded_budget=encoded_budget, skip_encoded=skip_encoded,
                normalization_budget=normalization_budget,
            )
            self._raise_if_blocked(spans)

        def sanitize_plain(
            text: str,
            *,
            skip_encoded: bool = False,
            precomputed_digest: bytes | None = None,
            plain_only: bool = False,
        ) -> str:
            if not text.strip():
                return text
            spans = self._resolve_cached(
                text,
                encoded_budget=encoded_budget,
                skip_encoded=skip_encoded,
                normalization_budget=normalization_budget,
                precomputed_digest=precomputed_digest,
                plain_only=plain_only,
            )
            self._raise_if_blocked(spans)
            return masker.apply(
                text, spans if skip_encoded else masker.add_known(text, spans, digest=precomputed_digest),
            )

        def scan_raw(raw_json: str) -> list[Span]:
            spans = self._resolve_cached(
                raw_json,
                encoded_budget=encoded_budget,
                normalization_budget=normalization_budget,
            )
            self._raise_if_blocked(spans)
            return masker.add_known(raw_json, spans)

        def sanitize_opaque(text: str, key: str) -> str:
            if key != "thinking":
                return sanitize_text(text, key, skip_encoded=True)
            # The provider wrote this text and checks its signature. Change it only to remove a credential.
            secrets_only = [span for span in scan_raw(text) if span.kind == "SECRET"]
            return masker.apply(text, secrets_only)

        def sanitize_text(
            text: str, key: str, *, skip_encoded: bool = False, depth: int = 0,
        ) -> str:
            if text and is_secret_value(key, text):
                check_secret_key_blocks(text, skip_encoded=skip_encoded)
                return masker.mask("SECRET", text)
            if not text.strip():
                return text
            digest: bytes | None = None
            if not skip_encoded and depth == 0:
                digest = hashlib.sha256(text.encode("utf-8")).digest()
                cached_spans = self._lookup_plain_cached(digest)
                if cached_spans is not None:
                    self._raise_if_blocked(cached_spans)
                    return masker.apply(text, masker.add_known(text, cached_spans, digest=digest))
            plain_only = False
            if not skip_encoded:
                nested, plain_only = self._sanitize_embedded_text(
                    text,
                    depth=depth,
                    embedded_budget=embedded_budget,
                    sanitize_value=lambda val, k, d: sanitize_text(val, k, depth=d),
                    sanitize_plain=sanitize_plain,
                    scan_raw=scan_raw,
                    mask_span=masker.mask_span,
                )
                if nested is not None:
                    return nested
            return sanitize_plain(
                text, skip_encoded=skip_encoded, precomputed_digest=digest, plain_only=plain_only,
            )

        on_dict = self._check_media_dict if self.policy.media_images == "block" else None
        try:
            sanitized = _walk(
                payload,
                sanitize_text,
                "root",
                None,
                sanitize_opaque,
                on_dict,
            )
            if masker.has_new_known():
                sanitized = self._backfill_new_known(sanitized, masker)
        except Exception:
            masker.mapping.clear()
            raise
        self._record_sanitize_telemetry(
            telemetry, len(masker.normalized), len(masker.encoded), encoded_budget, embedded_budget,
        )
        self._commit_if_requested(vault, masker.mapping, commit=commit, scope=scope)
        return sanitized, masker.mapping

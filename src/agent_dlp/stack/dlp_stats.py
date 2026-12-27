"""Schema validation and projection for persisted ``dlp-stats.json`` reports."""

from __future__ import annotations

from collections.abc import Mapping
import json
import math
from pathlib import Path
import re
from typing import Any

from agent_dlp.dlp.identity import SCHEMA_VERSION as DETECTOR_SCHEMA_VERSION, layer_identity_fields
from agent_dlp.dlp.provenance import EVALUATION_STATUSES, LAYER_NAMES, ModelIdentity
from agent_dlp.dlp.usage import usage_by_model, usage_counts
from agent_dlp.proxy.events import explain_reason
from agent_dlp.proxy.session import SCOPE_ID_RE
from agent_dlp.stack.fs import read_text_retry

DLP_COUNTS = ("requests", "requests_with_redactions", "rejected", "blocked", "secrets_total", "redactions_total")
DLP_RECORDS: dict[str, dict[str, Any]] = {
    "blocked_by_status": dict.fromkeys(("413", "422", "503"), int),
    "unmapped_routes": {"allowed": int, "blocked": int},
    "vault": {
        **dict.fromkeys(("entries", "capacity", "minted_total", "reused_total", "evictions_total"), int),
        "occupancy_pct": float,
    },
    "restoration": {
        **dict.fromkeys(("responses_sse", "responses_json", "placeholders_restored_total"), int),
        "fallbacks": {"decode_error": int, "sse_abort": int},
    },
    "performance": {
        "bytes_scanned_total": int,
        "scan_latency_ms": {"count": int, "avg": float, "p95": float, "max": float},
        "span_cache": {**dict.fromkeys(("hits", "misses", "entries", "capacity"), int), "hit_rate_pct": float},
    },
    "policy": {
        **dict.fromkeys(("deny_terms_count", "internal_domains_count", "allow_terms_count"), int),
        **dict.fromkeys(("mask_local_usernames", "mask_private_ips", "prose_ner_enabled"), bool),
    },
}
RESOURCE_FIELDS = dict.fromkeys(
    (
        "scans_active", "scans_active_peak", "scans_active_limit",
        "scans_queued", "scans_queued_peak", "scans_queued_limit",
        "pending_scan_bytes", "pending_scan_peak_bytes", "pending_scan_limit_bytes",
        "inflight_mapping_bytes", "inflight_mapping_peak_bytes", "inflight_mapping_limit_bytes",
        "restoration_snapshot_bytes", "restoration_snapshot_peak_bytes", "restoration_snapshot_limit_bytes",
        "overload_rejections",
    ),
    int,
)
BYTE_BUDGET_FIELDS = ("bytes", "max_bytes", "peak_bytes")


def read_dlp_report(path: Path, recent_limit: int) -> dict[str, Any]:
    """Load and validate dlp-stats.json, returning an unavailable sentinel if missing."""
    try:
        data = json.loads(read_text_retry(path))
        return parse_dlp_report(data, recent_limit)
    except FileNotFoundError:
        return {"available": False}
    except (OSError, ValueError, RecursionError, OverflowError):
        raise RuntimeError("DLP statistics file is unreadable or corrupt (dlp-stats.json).") from None


def _dlp_counts(data: dict[str, Any]) -> dict[str, int]:
    """Extract and validate top-level non-negative integer DLP counters."""
    counts = {key: data.get(key, 0) for key in DLP_COUNTS}
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError
    return counts


def parse_dlp_report(data: object, recent_limit: int) -> dict[str, Any]:
    """Validate and normalize a parsed dlp-stats.json payload (schema v1 or v2)."""
    if not isinstance(data, dict):
        raise ValueError
    version = data.get("schema_version", 1)
    if type(version) is not int or version not in (1, 2):
        raise ValueError
    recent = data.get("recent", [])
    if not _valid_recent(recent):
        raise ValueError
    rejected_by_reason = _counter_map(data.get("rejected_by_reason", {}))
    blocked_by_reason = _counter_map(data.get("blocked_by_reason", {}))
    return {
        "available": True,
        "stats_schema_version": version,
        **_dlp_counts(data),
        "by_kind": _counter_map(data.get("by_kind", {})),
        "rejected_by_reason": rejected_by_reason,
        "blocked_by_reason": blocked_by_reason,
        "reason_explanations": _reason_explanations_map(rejected_by_reason, blocked_by_reason),
        "recent": [_project_event(event) for event in recent[-recent_limit:]] if recent_limit else [],
        **_dlp_extensions(data),
    }


def _reason_explanations_map(
    rejected_by_reason: Mapping[str, int],
    blocked_by_reason: Mapping[str, int],
) -> dict[str, dict[str, str]]:
    """Map active fixed rejection and block reason codes to static explanations."""
    codes = sorted({
        code for mapping in (rejected_by_reason, blocked_by_reason)
        for code, count in mapping.items() if count > 0
    })
    explanations: dict[str, dict[str, str]] = {}
    for code in codes:
        if (info := explain_reason(code)) is not None:
            explanations[code] = {"explanation": info.explanation, "next_step": info.next_step}
    return explanations


def _counter_map(value: object) -> dict[str, int]:
    """Validate that value is a dict mapping keys to non-negative strict integers."""
    if not isinstance(value, dict) or any(type(count) is not int or count < 0 for count in value.values()):
        raise ValueError
    return value


def _project_event(event: dict[str, Any]) -> dict[str, Any]:
    """Keep only the public display fields from a recent redaction event."""
    return {key: event[key] for key in ("ts", "endpoint", "total", "by_kind", "tokens") if key in event}


def _valid_recent(recent: object) -> bool:
    """Return True if recent is a list of schema-valid redaction events."""
    return isinstance(recent, list) and all(_valid_event(event) for event in recent)


def _valid_event(event: object) -> bool:
    """Validate the field types of a single recent redaction event record."""
    if not isinstance(event, dict):
        return False
    tokens = event.get("tokens", [])
    _counter_map(event.get("by_kind", {}))
    return (
        isinstance(tokens, list) and all(isinstance(token, str) for token in tokens)
        and _valid_stat(event.get("total", 0), int)
        and isinstance(event.get("endpoint", ""), str)
        and isinstance(event.get("ts", ""), str)
    )


def _project_stat(value: Any, shape: Any) -> Any:
    """Recursively validate value against a nested type/dict schema definition."""
    if isinstance(shape, dict):
        if not isinstance(value, dict):
            raise ValueError
        return {key: _project_stat(value.get(key), field_type) for key, field_type in shape.items()}
    if not _valid_stat(value, shape):
        raise ValueError
    return value


def _valid_stat(value: Any, shape: type) -> bool:
    """Check whether value matches the expected scalar stat type and constraints."""
    if shape is float:
        return type(value) in (float, int) and math.isfinite(value) and value >= 0
    return type(value) is shape and (shape is not int or value >= 0)


def _project_optional_ints(source: Mapping[str, Any], target: dict[str, Any], keys: tuple[str, ...]) -> None:
    """Copy validated optional non-negative integer fields from source into target."""
    for key in keys:
        if key in source:
            target[key] = _project_stat(source[key], int)


def _usage_breakdown(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize aggregate and per-model upstream token usage counts."""
    return {"total": usage_counts(entry.get("total")), "by_model": usage_by_model(entry.get("by_model"))}


def _project_usage(usage: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize upstream usage metrics including valid session-scoped breakdowns."""
    sessions = usage.get("by_session")
    by_session = {
        scope: _usage_breakdown(entry)
        for scope, entry in sessions.items()
        if isinstance(scope, str) and SCOPE_ID_RE.fullmatch(scope) and isinstance(entry, Mapping)
    } if isinstance(sessions, Mapping) else {}
    return {**_usage_breakdown(usage), "by_session": by_session}


def _project_transport(transport: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize HTTP transport and framing telemetry counters."""
    return {
        "client_http": _counter_map(transport.get("client_http", {})),
        "response_framing": _counter_map(transport.get("response_framing", {})),
        "flow_errors": _project_stat(transport.get("flow_errors", 0), int),
        "disconnect_before_terminal": _project_stat(transport.get("disconnect_before_terminal", 0), int),
        "disconnect_after_terminal": _project_stat(transport.get("disconnect_after_terminal", 0), int),
    }


def _valid_layer_list(value: object) -> list[str]:
    """Validate that value is a list of known detector layer names."""
    if not isinstance(value, list) or not all(isinstance(item, str) and item in LAYER_NAMES for item in value):
        raise ValueError
    return list(value)


def _hex_digest(value: Any, length: int = 64) -> str:
    """Validate a fixed-length lowercase hexadecimal digest string."""
    if not isinstance(value, str) or len(value) != length or not re.fullmatch(r"[a-f0-9]+", value):
        raise ValueError
    return value


def _project_model(value: Any) -> dict[str, str | None]:
    """Validate and normalize a single optional prose-NER model identity record."""
    if not isinstance(value, dict):
        raise ValueError
    language, backend = value.get("language"), value.get("backend")
    if language not in ("en", "pl") or backend not in ("torch", "onnx"):
        raise ValueError
    revision, digest = value.get("revision"), value.get("model_digest")
    return ModelIdentity(
        language, backend, _hex_digest(revision, 40) if revision is not None else None,
        _hex_digest(digest) if digest is not None else None,
    ).to_dict()


def _project_models(models: object) -> list[dict[str, str | None]]:
    """Validate at most two model identity entries."""
    if not isinstance(models, list) or len(models) > 2:
        raise ValueError
    return [_project_model(model) for model in models]


def _project_identity(detector: Mapping[str, Any]) -> dict[str, Any]:
    """Validate schema-2 detector identity fields when present."""
    schema = _project_stat(detector.get("schema_version", 1), int)
    if schema == 1:
        return {}
    count = _project_stat(detector.get("detector_count"), int)
    if schema != DETECTOR_SCHEMA_VERSION or count < 1:
        raise ValueError
    result: dict[str, Any] = {"schema_version": schema, "detector_count": count}
    for key in ("rules_digest", "implementation_digest", "detector_digest"):
        result[key] = _hex_digest(detector.get(key))
    result.update(layer_identity_fields(detector))
    if "models" in detector:
        result["models"] = _project_models(detector["models"])
    return result


def project_detector(detector: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and normalize detector-set identity and execution provenance."""
    version = _project_stat(detector.get("version"), str)
    digest = _project_stat(detector.get("digest"), str)
    digest_prefix = _project_stat(detector.get("digest_prefix"), str)
    status = _project_stat(detector.get("evaluation_status"), str)
    if status not in EVALUATION_STATUSES:
        raise ValueError
    projected: dict[str, Any] = {
        **_project_identity(detector),
        "version": version,
        "digest": digest,
        "digest_prefix": digest_prefix,
        "enabled_layers": _valid_layer_list(detector.get("enabled_layers")),
        "executed_layers": _valid_layer_list(detector.get("executed_layers")),
        "evaluation_status": status,
    }
    if "incomplete_layers" in detector:
        projected["incomplete_layers"] = _valid_layer_list(detector.get("incomplete_layers"))
    return projected


def _project_policy_and_encoded(data: dict[str, Any], out: dict[str, Any]) -> None:
    """Populate optional policy flags, media policy, and encoded-scanning counters."""
    if out["policy"] is not None:
        raw_policy = data["policy"]
        for key in ("scan_encoded_values", "scan_normalized_values"):
            if key in raw_policy:
                out["policy"][key] = _project_stat(raw_policy[key], bool)
        if "block_terms_count" in raw_policy:
            out["policy"]["block_terms_count"] = _project_stat(raw_policy["block_terms_count"], int)
        if "media_images" in raw_policy:
            media_images = _project_stat(raw_policy["media_images"], str)
            if media_images not in ("allow", "block"):
                raise ValueError
            out["policy"]["media_images"] = media_images
    _project_optional_ints(data, out, ("encoded_detections", "encoded_scan_skipped"))
    _project_optional_ints(data, out, ("normalized_detections", "normalization_incomplete"))
    _project_optional_ints(data, out, ("embedded_json_skipped",))


def _apply_budget_extensions(data: dict[str, Any], out: dict[str, Any]) -> None:
    """Populate optional v2 block status, restoration fallback, and byte budget fields."""
    if out["blocked_by_status"] is not None:
        _project_optional_ints(data["blocked_by_status"], out["blocked_by_status"], ("403",))
    if out["restoration"] is not None:
        count = data["restoration"]["fallbacks"].get("output_limit", 0)
        out["restoration"]["fallbacks"]["output_limit"] = _project_stat(count, int)
        _project_optional_ints(data["restoration"], out["restoration"], ("expected_mapping_misses_total",))
    if out["vault"] is not None:
        _project_optional_ints(data["vault"], out["vault"], BYTE_BUDGET_FIELDS)
    if out["performance"] is not None:
        _project_optional_ints(data["performance"]["span_cache"], out["performance"]["span_cache"], BYTE_BUDGET_FIELDS)


def _apply_telemetry_extensions(data: dict[str, Any], out: dict[str, Any]) -> None:
    """Populate optional v2 resource, detector, transport, and upstream usage sections."""
    resources = data.get("resources")
    out["resources"] = _project_stat(resources, RESOURCE_FIELDS) if resources else None
    detector = data.get("detector")
    if isinstance(detector, Mapping):
        out["detector"] = project_detector(detector)
    elif detector is not None:
        raise ValueError
    if isinstance(transport := data.get("transport"), Mapping):
        out["transport"] = _project_transport(transport)
    if isinstance(usage := data.get("upstream_usage"), Mapping):
        out["upstream_usage"] = _project_usage(usage)


def _dlp_extensions(data: dict[str, Any]) -> dict[str, Any]:
    """Extract and validate extended DLP telemetry records and per-endpoint stats."""
    shapes = {**DLP_RECORDS, "started_at": str, "uptime_seconds": int, "in_flight": int}
    out = {
        key: _project_stat(value, shape) if (value := data.get(key)) is not None else None
        for key, shape in shapes.items()
    }
    _apply_budget_extensions(data, out)
    _project_policy_and_encoded(data, out)
    _apply_telemetry_extensions(data, out)
    endpoints = data.get("by_endpoint")
    if endpoints is not None and not isinstance(endpoints, dict):
        raise ValueError
    endpoint_shape = dict.fromkeys(("requests", "masked", "redactions"), int)
    out["by_endpoint"] = (
        {label: _project_stat(row, endpoint_shape) for label, row in endpoints.items()}
        if endpoints is not None else None
    )
    return out

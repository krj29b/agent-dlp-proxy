"""Built-in detector-set identity and metadata-only execution provenance (stdlib only)."""

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
from typing import Any, Literal

from agent_dlp.dlp import encoded, pii, secrets
from agent_dlp.dlp.types import PRIO_LITERAL, PRIO_PII, PRIO_POLICY, PRIO_PROSE, PRIO_SECRET


DETECTOR_SET_VERSION = "1"
LAYER_NAMES: tuple[str, ...] = ("secrets", "pii", "policy", "encoded", "prose_ner")
EVALUATION_STATUSES: tuple[str, ...] = ("complete", "incomplete", "failed", "disabled")

type LayerName = Literal["secrets", "pii", "policy", "encoded", "prose_ner"]
type ActiveEvaluationStatus = Literal["complete", "incomplete", "failed"]
type EvaluationStatus = Literal["complete", "incomplete", "failed", "disabled"]

_BASE_LAYERS: tuple[LayerName, ...] = ("secrets", "pii", "policy")


@dataclass(frozen=True)
class DetectorProvenance:
    """Stable, metadata-only provenance describing the built-in detector set and execution state."""

    version: str
    digest: str
    digest_prefix: str
    enabled_layers: tuple[LayerName, ...]
    executed_layers: tuple[LayerName, ...]
    evaluation_status: EvaluationStatus
    incomplete_layers: tuple[LayerName, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize detector provenance to a JSON-compatible dictionary."""
        payload: dict[str, Any] = {
            "version": self.version,
            "digest": self.digest,
            "digest_prefix": self.digest_prefix,
            "enabled_layers": list(self.enabled_layers),
            "executed_layers": list(self.executed_layers),
            "evaluation_status": self.evaluation_status,
        }
        if self.incomplete_layers:
            payload["incomplete_layers"] = list(self.incomplete_layers)
        return payload


@lru_cache(maxsize=1)
def detector_set_digest() -> str:
    """Return a deterministic SHA-256 hex digest of the built-in detector ruleset."""
    spec = {
        "version": DETECTOR_SET_VERSION,
        "priorities": {
            "literal": PRIO_LITERAL,
            "secret": PRIO_SECRET,
            "policy": PRIO_POLICY,
            "pii": PRIO_PII,
            "prose": PRIO_PROSE,
        },
        "secrets": secrets.detector_spec(),
        "pii": pii.detector_spec(),
        "encoded": encoded.detector_spec(),
    }
    serialized = json.dumps(spec, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def detector_provenance(
    *,
    prose_ner_enabled: bool = False,
    scan_encoded_values: bool = False,
    executed: bool = False,
    disabled: bool = False,
    executed_layers: tuple[LayerName, ...] | None = None,
    evaluation_status: EvaluationStatus | None = None,
    incomplete_layers: tuple[LayerName, ...] = (),
) -> DetectorProvenance:
    """Build a DetectorProvenance record without dynamic policy terms or raw input data."""
    digest = detector_set_digest()
    if disabled:
        return DetectorProvenance(
            version=DETECTOR_SET_VERSION,
            digest=digest,
            digest_prefix=digest[:12],
            enabled_layers=(),
            executed_layers=(),
            evaluation_status="disabled",
        )
    enabled_list: list[LayerName] = list(_BASE_LAYERS)
    if scan_encoded_values:
        enabled_list.append("encoded")
    if prose_ner_enabled:
        enabled_list.append("prose_ner")
    enabled: tuple[LayerName, ...] = tuple(enabled_list)
    ran = executed_layers if executed_layers is not None else (enabled if executed else ())
    status: EvaluationStatus = evaluation_status or ("incomplete" if incomplete_layers else "complete")
    return DetectorProvenance(
        version=DETECTOR_SET_VERSION,
        digest=digest,
        digest_prefix=digest[:12],
        enabled_layers=enabled,
        executed_layers=ran,
        evaluation_status=status,
        incomplete_layers=incomplete_layers,
    )

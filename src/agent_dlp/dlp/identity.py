"""Canonical built-in detector identities. Never include policy or scanned content."""

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
import hashlib
import json
import re
from typing import Any

from agent_dlp.dlp import encoded, normalization, pii, secrets
from agent_dlp.dlp.registry import Detector, Prefilter
from agent_dlp.dlp.types import PRIO_LITERAL, PRIO_PII, PRIO_POLICY, PRIO_PROSE, PRIO_SECRET


SCHEMA_VERSION = 2
PRIORITIES = {
    "literal": PRIO_LITERAL, "secret": PRIO_SECRET, "policy": PRIO_POLICY,
    "pii": PRIO_PII, "prose": PRIO_PROSE,
}
# Increment when shared code changes behavior independently of individual validators.
ENCODED_REVISION = 2
NORMALIZATION_REVISION = 1
ALGORITHMS = {"overlap": 1, "dispatch": 1, "policy_matching": 2, "terminal_codes": 1}


def _layer_fields(data: Mapping[str, Any], layer: str) -> dict[str, int | str]:
    """Accept earlier inventories without layer fields or validate the complete pair."""
    if f"{layer}_rules_digest" not in data and f"{layer}_revision" not in data:
        return {}
    revision, digest = data.get(f"{layer}_revision"), data.get(f"{layer}_rules_digest")
    if type(revision) is not int or revision < 1:
        raise ValueError("invalid layer revision")
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid layer rules digest")
    return {f"{layer}_rules_digest": digest, f"{layer}_revision": revision}


def layer_identity_fields(data: Mapping[str, Any]) -> dict[str, int | str]:
    return {**_layer_fields(data, "encoded"), **_layer_fields(data, "normalization")}


def canonical_digest(spec: object) -> str:
    encoded = json.dumps(spec, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class GroupIdentity:
    id: str
    layer: str
    categories: tuple[str, ...]
    validator_revision: int
    prefilter_id: str | None
    prefilter_revision: int | None
    rules_digest: str
    implementation_digest: str


def _validate_revision(name: str, revision: int) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", name) or type(revision) is not int or revision < 1:
        raise ValueError("invalid built-in ID or revision")


def _validate_groups(groups: tuple[Detector[...], ...]) -> None:
    ids: set[str] = set()
    guards: dict[str, Prefilter] = {}
    for group in groups:
        _validate_revision(group.id, group.validator_revision)
        if group.id in ids:
            raise ValueError("duplicate detector ID")
        ids.add(group.id)
        if not group.categories or any(not re.fullmatch(r"[A-Z][A-Z0-9_]*", c) for c in group.categories):
            raise ValueError("invalid detector category")
        if guard := group.prefilter:
            _validate_revision(guard.id, guard.revision)
            if guards.setdefault(guard.id, guard) is not guard:
                raise ValueError("conflicting prefilter ID")


def group_identity(layer: str, group: Detector[...], spec: dict[str, Any]) -> GroupIdentity:
    patterns = {key: spec["patterns"][key] for key, _ in group.patterns}
    constants = {key: spec[key] if key in spec else spec["patterns"][key] for key in group.constants}
    rules = canonical_digest([layer, group.id, sorted(group.categories), patterns, constants])
    guard = group.prefilter
    name = guard.id if guard else None
    revision = guard.revision if guard else None
    implementation = canonical_digest([layer, group.id, group.validator_revision, name, revision])
    return GroupIdentity(
        group.id, layer, group.categories, group.validator_revision, name, revision, rules, implementation,
    )


@cache
def inventory() -> tuple[GroupIdentity, ...]:
    _validate_groups((*secrets.DETECTORS, *pii.DETECTORS))
    secret_spec, pii_spec = secrets.detector_spec(), pii.detector_spec()
    return (
        *(group_identity("secrets", group, secret_spec) for group in secrets.DETECTORS),
        *(group_identity("pii", group, pii_spec) for group in pii.DETECTORS),
    )


@dataclass(frozen=True)
class Identity:
    rules_digest: str
    implementation_digest: str
    detector_count: int
    detector_digest: str
    encoded_rules_digest: str
    encoded_revision: int
    normalization_rules_digest: str
    normalization_revision: int

    def to_dict(self) -> dict[str, str | int]:
        return {
            "schema_version": SCHEMA_VERSION, "rules_digest": self.rules_digest,
            "implementation_digest": self.implementation_digest, "detector_digest": self.detector_digest,
            "detector_count": self.detector_count,
            "normalization_rules_digest": self.normalization_rules_digest,
            "normalization_revision": self.normalization_revision,
            "encoded_rules_digest": self.encoded_rules_digest, "encoded_revision": self.encoded_revision,
        }


def aggregate(groups: tuple[GroupIdentity, ...]) -> Identity:
    # Decoding invokes existing groups and has independent limits and matching semantics.
    encoded_rules = canonical_digest(encoded.detector_spec(extended=True))
    normalized_rules = canonical_digest(normalization.detector_spec())
    rules = canonical_digest([PRIORITIES, {group.id: group.rules_digest for group in groups}, encoded_rules, normalized_rules])
    execution = canonical_digest([ALGORITHMS, [group.implementation_digest for group in groups], ENCODED_REVISION, NORMALIZATION_REVISION])
    return Identity(
        rules, execution, len(groups), canonical_digest([rules, execution]), encoded_rules, ENCODED_REVISION,
        normalized_rules, NORMALIZATION_REVISION,
    )


@cache
def detector_identity() -> Identity:
    return aggregate(inventory())

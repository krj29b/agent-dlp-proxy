"""Offline detector inventory and comparisons. No scanner or model initialization."""

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import re
import sys
from typing import Any

from agent_dlp.config import ConfigError, local_policy_path
from agent_dlp.dlp.identity import SCHEMA_VERSION, detector_identity, layer_identity_fields, inventory
from agent_dlp.dlp.policy import PolicyError, load_policy
from agent_dlp.dlp.provenance import DETECTOR_SET_VERSION, detector_set_digest


def add_detector_commands(commands: Any) -> None:
    parser = commands.add_parser("detectors", help="Inspect built-in detectors offline")
    actions = parser.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list", help="Show detector groups in execution order")
    provenance = actions.add_parser("provenance", help="Export detector identities and inventory")
    provenance.add_argument("--include-policy", action="store_true", help="Show the local policy fingerprint")
    compare = actions.add_parser("compare", help="Compare two provenance JSON exports")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    for action in (listing, provenance, compare):
        action.add_argument("--json", action="store_true")


def _export() -> dict[str, Any]:
    digest = detector_set_digest()
    return {
        "version": DETECTOR_SET_VERSION, "digest": digest, "digest_prefix": digest[:12],
        **detector_identity().to_dict(), "groups": [asdict(group) for group in inventory()],
    }


def _read_export(path: Path) -> dict[str, Any]:
    limit = 1024 * 1024
    if not path.is_file():
        raise ValueError
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError
    if type(data.get("detector_count")) is not int:
        raise ValueError
    _digest(data, "detector_digest")
    groups = data.get("groups")
    if not isinstance(groups, list) or not groups or len(groups) != data.get("detector_count"):
        raise ValueError
    return data


def _digest(row: dict[str, Any], key: str) -> str:
    value = row.get(key)
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise ValueError
    return value


def _index(data: dict[str, Any]) -> dict[str, tuple[str, str]]:
    result: dict[str, tuple[str, str]] = {}
    for row in data["groups"]:
        if not isinstance(row, dict):
            raise ValueError
        name = row.get("id")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", name) or name in result:
            raise ValueError
        result[name] = (_digest(row, "rules_digest"), _digest(row, "implementation_digest"))
    return result


def _compare(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    left, right = _index(before), _index(after)
    old, new = layer_identity_fields(before), layer_identity_fields(after)
    encoded_rules = old.get("encoded_rules_digest") != new.get("encoded_rules_digest")
    encoded_revision = old.get("encoded_revision") != new.get("encoded_revision")
    norm_rules = old.get("normalization_rules_digest") != new.get("normalization_rules_digest")
    norm_revision = old.get("normalization_revision") != new.get("normalization_revision")
    common = sorted(left.keys() & right.keys())
    rule_changes = [key for key in common if left[key][0] != right[key][0]]
    code_changes = [key for key in common if left[key][1] != right[key][1]]
    reordered = [k for k in left if k in right] != [k for k in right if k in left]
    rules_changed = _digest(before, "rules_digest") != _digest(after, "rules_digest")
    code_changed = _digest(before, "implementation_digest") != _digest(after, "implementation_digest")
    return {
        "added": sorted(right.keys() - left.keys()),
        "removed": sorted(left.keys() - right.keys()),
        "rules_modified": rule_changes,
        "implementation_modified": code_changes,
        "order_changed": reordered,
        "normalization_rules_changed": norm_rules,
        "normalization_revision_changed": norm_revision,
        "encoded_rules_changed": encoded_rules,
        "encoded_revision_changed": encoded_revision,
        "rules_changed": any((rules_changed, rule_changes, encoded_rules, norm_rules, left.keys() != right.keys())),
        "implementation_changed": any((code_changed, code_changes, encoded_revision, norm_revision, reordered, left.keys() != right.keys())),
    }


def _result(args: argparse.Namespace) -> dict[str, Any]:
    if args.action == "compare":
        return _compare(_read_export(args.before), _read_export(args.after))
    result = _export()
    if args.action == "provenance" and args.include_policy:
        result["policy_fingerprint"] = load_policy(local_policy_path(args.config_file, args.dlp_policy_file)).fingerprint()
    return result


def run_detectors(args: argparse.Namespace) -> int:
    try:
        result = _result(args)
    except (OSError, ValueError, RecursionError, PolicyError, ConfigError):
        print("Cannot read detector inventory or policy.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    elif args.action == "list":
        print("ID                 LAYER    REV  PREFILTER     CATEGORIES")
        for group in inventory():
            print(f"{group.id:18} {group.layer:8} {group.validator_revision:3}  "
                  f"{group.prefilter_id or '-':13} {', '.join(group.categories)}")
    else:
        for key, value in result.items():
            if key != "groups":
                print(f"{key:24} {value}")
    return 0

#!/usr/bin/env python3
"""Render draft notes from NUL-delimited git log fields and the release audit ledger."""

from datetime import UTC, datetime
from pathlib import Path
import re
import sys
import tomllib

CONVENTIONAL = re.compile(r"^(?P<kind>[a-z]+)(?:\([^()]+\))?(?P<breaking>!)?: .+$")
BREAKING_FOOTER = re.compile(r"^(?:BREAKING CHANGE|BREAKING-CHANGE): \S", re.MULTILINE)
SECTIONS = (
    "Breaking changes", "Features", "Fixes", "Performance", "Other changes",
)
TYPES = {"feat": "Features", "fix": "Fixes", "perf": "Performance"}


def section(subject: str, body: str) -> str:
    match = CONVENTIONAL.fullmatch(subject)
    if BREAKING_FOOTER.search(body) or (match and match["breaking"]):
        return "Breaking changes"
    if match is None:
        return "Other changes"
    return TYPES.get(match["kind"], "Other changes")


def markdown(text: str) -> str:
    return re.sub(r"([\\`*_{}\[\]<>|])", r"\\\1", text)


def print_changes() -> None:
    changes: dict[str, list[str]] = {heading: [] for heading in SECTIONS}
    log = sys.stdin.read()
    if log:
        fields = iter(log.removesuffix("\0").split("\0"))
        for subject, body in zip(fields, fields, strict=True):
            if subject:
                changes[section(subject, body)].append(markdown(subject))
    for heading, subjects in changes.items():
        if subjects:
            print(f"\n## {heading}\n")
            for subject in subjects:
                print(f"- {subject}")


def print_exceptions() -> None:
    path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    with path.open("rb") as metadata:
        exceptions = tomllib.load(metadata)["tool"]["quality-gate"].get("audit_exceptions", [])
    today = datetime.now(UTC).date().isoformat()
    print("\n## Active dependency-audit exceptions\n")
    active = [entry for entry in exceptions if entry["expires"] >= today]
    for entry in active:
        ids = ", ".join(entry["ids"])
        print(f"- {entry['package']} in {entry['runtime']} through {entry['expires']} ({ids}). "
              f"{markdown(entry['rationale'])}")
    if not active:
        print("None.")


def main() -> None:
    base, commit, version, run_url = sys.argv[1:]
    root = "https://github.com/krj29b/agent-dlp-proxy"
    print(f"Built from `{commit}`. [Changes since {base}]({root}/compare/{base}...{commit}).")
    print_changes()
    print_exceptions()
    docs = f"{root}/blob/{commit}/docs"
    print(f"\n## Install and verify {version}\n")
    print(f"- [Verify the checksums and signed provenance]({docs}/release-verification.md)")
    print(f"- [Release qualification evidence]({docs}/qualification/release-evidence.md)")
    print(f"- [Upgrade and rollback]({docs}/qualification/upgrade-rollback.md)")
    print(f"- [Candidate CI results]({run_url})")


if __name__ == "__main__":
    main()

"""Deterministic synthetic workload corpus and manifest verification (P2-01)."""

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from typing import Any, Literal


CORPUS_REVISION = 1
type SuiteKind = Literal["scanner", "sse", "concurrent"]

CLEAN_SNIPPET = (
    "def compute_checksum(items: list[int]) -> int:\n"
    "    total = 0\n"
    "    for idx, value in enumerate(items, start=1):\n"
    "        total += idx * value\n"
    "    return total\n"
)


@dataclass(frozen=True)
class Workload:
    """One deterministic synthetic benchmark workload."""

    name: str
    suite: SuiteKind
    protocol: str
    payload: Any
    expected_categories: tuple[str, ...]
    synthetic_values: tuple[str, ...]
    size_bytes: int
    digest: str

    def manifest_entry(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "suite": self.suite,
            "protocol": self.protocol,
            "expected_categories": list(self.expected_categories),
            "size_bytes": self.size_bytes,
            "digest": self.digest,
        }


def _digest_payload(payload: Any) -> tuple[int, str]:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return len(raw), hashlib.sha256(raw).hexdigest()


def _synthetic_fixtures(seed: int, tag: str) -> dict[str, str]:
    digest = hashlib.sha256(f"{seed}:{tag}".encode()).hexdigest()
    digits = str(int(digest[:8], 16) % 10000).zfill(4)
    octet_a = (int(digest[8:10], 16) % 250) + 1
    octet_b = (int(digest[10:12], 16) % 250) + 2
    return {
        "api_token": "sk-proj-" + digest[12:36] + "SYNTHETIC00000000000000",
        "email": f"bench.user{digits}@example-corp.internal",
        "private_ip": f"10.42.{octet_a}.{octet_b}",
    }


def _make_workload(
    name: str,
    suite: SuiteKind,
    protocol: str,
    payload: Any,
    expected_categories: tuple[str, ...],
    synthetic_values: tuple[str, ...],
) -> Workload:
    size_bytes, digest = _digest_payload(payload)
    return Workload(
        name=name,
        suite=suite,
        protocol=protocol,
        payload=payload,
        expected_categories=expected_categories,
        synthetic_values=synthetic_values,
        size_bytes=size_bytes,
        digest=digest,
    )


def _small_coding(fixtures: Mapping[str, str]) -> Workload:
    payload = {
        "model": "gpt-5-codex",
        "input": [
            {
                "role": "user",
                "content": (
                    f"Refactor this helper for {fixtures['email']} on host {fixtures['private_ip']}:\n\n"
                    f"```python\n{CLEAN_SNIPPET}```"
                ),
            }
        ],
    }
    return _make_workload(
        "small_coding",
        "scanner",
        "openai.responses",
        payload,
        ("EMAIL", "IP"),
        (fixtures["email"], fixtures["private_ip"]),
    )


def _multi_file_context(fixtures: Mapping[str, str]) -> Workload:
    files = [
        f"# file_{index}.py\n{CLEAN_SNIPPET}\n"
        for index in range(12)
    ]
    files.append(f"# config_note\nowner = '{fixtures['email']}'\nendpoint = '{fixtures['private_ip']}'\n")
    files.append(f"# synthetic_fixture\nclient_key = '{fixtures['api_token']}'\n")
    payload = {
        "model": "claude-sonnet-4-6",
        "messages": [{"role": "user", "content": "\n".join(files)}],
    }
    return _make_workload(
        "multi_file_context",
        "scanner",
        "anthropic.messages",
        payload,
        ("EMAIL", "IP", "SECRET"),
        (fixtures["email"], fixtures["private_ip"], fixtures["api_token"]),
    )


def _large_logs(fixtures: Mapping[str, str]) -> Workload:
    lines = [
        f"2026-11-28T10:00:{i % 60:02d}Z INFO worker={i % 8} status=200 duration_ms={(i * 7) % 120}"
        for i in range(420)
    ]
    lines.insert(100, f"2026-11-28T10:01:40Z WARN upstream={fixtures['private_ip']} actor={fixtures['email']}")
    lines.insert(300, f"2026-11-28T10:05:00Z DEBUG header=Bearer {fixtures['api_token']}")
    payload = {
        "model": "gpt-5-codex",
        "input": [{"role": "user", "content": "\n".join(lines)}],
    }
    return _make_workload(
        "large_logs",
        "scanner",
        "openai.responses",
        payload,
        ("EMAIL", "IP", "SECRET"),
        (fixtures["email"], fixtures["private_ip"], fixtures["api_token"]),
    )


def _repeated_turns(fixtures: Mapping[str, str]) -> Workload:
    shared_block = "\n".join(f"# module_{i}.py\n{CLEAN_SNIPPET}" for i in range(6))
    payload = {
        "model": "gpt-5-codex",
        "input": [
            {"role": "user", "content": shared_block},
            {"role": "assistant", "content": f"Checked {fixtures['email']} and {fixtures['private_ip']}."},
            {"role": "user", "content": shared_block},
            {"role": "user", "content": f"Follow up on {fixtures['email']} with {fixtures['api_token']}."},
        ],
    }
    return _make_workload(
        "repeated_turns",
        "scanner",
        "openai.responses",
        payload,
        ("EMAIL", "IP", "SECRET"),
        (fixtures["email"], fixtures["private_ip"], fixtures["api_token"]),
    )


def _tool_call_json(fixtures: Mapping[str, str]) -> Workload:
    payload = {
        "model": "gpt-5-codex",
        "tools": [
            {
                "type": "function",
                "name": "read_file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
            }
        ],
        "input": [
            {
                "type": "function_call_output",
                "call_id": "call_bench_001",
                "output": json.dumps({
                    "owner": fixtures["email"],
                    "host": fixtures["private_ip"],
                    "token_sample": fixtures["api_token"],
                }),
            }
        ],
    }
    return _make_workload(
        "tool_call_json",
        "scanner",
        "openai.responses",
        payload,
        ("EMAIL", "IP", "SECRET"),
        (fixtures["email"], fixtures["private_ip"], fixtures["api_token"]),
    )


def _sse_stream(fixtures: Mapping[str, str]) -> Workload:
    placeholder_a = "[REDACTED_EMAIL_1111111111111111111111111111100000]"
    placeholder_b = "[REDACTED_SECRET_1111111111111111111111111111100001]"
    mapping = {placeholder_a: fixtures["email"], placeholder_b: fixtures["api_token"]}
    events = [
        {"type": "response.output_text.delta", "delta": "Contact " + placeholder_a[:18]},
        {"type": "response.output_text.delta", "delta": placeholder_a[18:] + " using key "},
        {"type": "response.output_text.delta", "delta": placeholder_b[:20]},
        {"type": "response.output_text.delta", "delta": placeholder_b[20:] + "."},
        {"type": "response.function_call_arguments.delta", "delta": '{"target":"' + placeholder_a[:15]},
        {"type": "response.function_call_arguments.delta", "delta": placeholder_a[15:] + '"}'},
    ]
    raw_lines = [f"data: {json.dumps(event)}\n\n" for event in events]
    raw_lines.append("data: [DONE]\n\n")
    payload = {"stream": "".join(raw_lines), "mapping": mapping, "chunk_size": 37}
    return _make_workload(
        "sse_stream",
        "sse",
        "openai.responses.sse",
        payload,
        ("EMAIL", "SECRET"),
        (fixtures["email"], fixtures["api_token"]),
    )


def _concurrent_sessions(seed: int) -> Workload:
    sessions: list[dict[str, Any]] = []
    values: list[str] = []
    for index in range(4):
        session_fix = _synthetic_fixtures(seed, f"session-{index}")
        values.extend((session_fix["email"], session_fix["private_ip"], session_fix["api_token"]))
        sessions.append({
            "model": "gpt-5-codex",
            "input": [
                {
                    "role": "user",
                    "content": (
                        f"Session {index} for {session_fix['email']} at {session_fix['private_ip']} "
                        f"token={session_fix['api_token']}\n{CLEAN_SNIPPET}"
                    ),
                }
            ],
        })
    return _make_workload(
        "concurrent_sessions",
        "concurrent",
        "openai.responses",
        {"sessions": sessions},
        ("EMAIL", "IP", "SECRET"),
        tuple(values),
    )


def build_corpus(seed: int = 20261129) -> tuple[Workload, ...]:
    """Generate the deterministic synthetic workload corpus for a given seed."""
    fixtures = _synthetic_fixtures(seed, "primary")
    return (
        _small_coding(fixtures),
        _multi_file_context(fixtures),
        _large_logs(fixtures),
        _repeated_turns(fixtures),
        _tool_call_json(fixtures),
        _sse_stream(fixtures),
        _concurrent_sessions(seed),
    )


def corpus_manifest(workloads: tuple[Workload, ...], *, seed: int) -> dict[str, Any]:
    """Return a sanitized, versioned manifest describing the corpus (zero raw values)."""
    entries = [item.manifest_entry() for item in workloads]
    manifest_digest = hashlib.sha256(
        json.dumps({"revision": CORPUS_REVISION, "seed": seed, "workloads": entries}, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "corpus_revision": CORPUS_REVISION,
        "seed": seed,
        "manifest_digest": manifest_digest,
        "workloads": entries,
    }

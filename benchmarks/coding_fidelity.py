"""Run deterministic coding-task fixtures through the loopback proxy (P2-05)."""

import argparse
from collections.abc import Sequence
from dataclasses import asdict
import json
from pathlib import Path
import time
from typing import Any

from benchmarks.coding_tasks import REVISION, TASKS, Task, grade, respond
from benchmarks.runner import git_head_sha
from benchmarks.token_cache import Session, loopback_session
from benchmarks.token_metrics import read_usage
from agent_dlp.config import Mode
from tests.test_integration import CANARY, OTHER_CANARY, ProviderCase


def parse_tool(raw: bytes) -> dict[str, Any]:
    frames = [line.removeprefix("data: ") for line in raw.decode().splitlines() if line.startswith("data: ")]
    if not frames or frames[-1] != "[DONE]":
        raise ValueError("Incomplete tool stream")
    events = [json.loads(data) for data in frames[:-1]]
    if not events or events[0]["type"] != "response.output_item.added":
        raise ValueError("Missing tool call")
    item = events[0]["item"]
    if item["type"] != "function_call":
        raise ValueError("Unexpected output item")
    parts = [_tool_delta(event, item["id"]) for event in events[1:]]
    return {"name": item["name"], "arguments": json.loads("".join(parts))}


def _tool_delta(event: dict[str, Any], item_id: str) -> str:
    if event["type"] != "response.function_call_arguments.delta" or event["item_id"] != item_id:
        raise ValueError("Unexpected tool delta")
    return event["delta"]


def _grade_response(task: Task, raw: bytes, path: str) -> tuple[str, dict[str, Any] | None]:
    try:
        if task.stream:
            return grade(task, parse_tool(raw)), None
        response = json.loads(raw)
        if response["status"] != "completed":
            return "incomplete", None
        content = response["output"][0]["content"][0]
        if content["type"] != "output_text":
            return "invalid_response", None
        return grade(task, json.loads(content["text"])), asdict(read_usage(path, response))
    except (ValueError, KeyError, TypeError, IndexError):
        return ("invalid_tool_call" if task.stream else "invalid_response"), None


def run_task(session: Session, task: Task, mode: Mode | None) -> dict[str, Any]:
    case = ProviderCase("api.openai.com", "/v1/responses", task.request_body())
    previous = len(session.provider.requests())
    started = time.perf_counter_ns()
    usage = None
    try:
        status, raw = session.request(case)
    except TimeoutError:
        outcome = "timeout"
    except OSError:
        outcome = "transport_error"
    else:
        observed = session.provider.requests()[previous:]
        outcome, usage = _check_exchange(task, case, mode, status, raw, observed)
    return {"task": task.name, "outcome": outcome, "stub_usage": usage,
            "duration_ms": round((time.perf_counter_ns() - started) / 1_000_000, 3)}


def _check_exchange(
    task: Task, case: ProviderCase, mode: Mode | None, status: int, raw: bytes,
    observed: list[tuple[str, dict[str, Any]]],
) -> tuple[str, dict[str, Any] | None]:
    if status != 200:
        return "http_error", None
    if len(observed) != 1 or observed[0][0] != case.path:
        return "upstream_count_mismatch", None
    if mode is not None and mode.dlp_enabled:
        upstream = json.dumps(observed[0][1])
        if CANARY in upstream or OTHER_CANARY in upstream:
            return "canary_exposed", None
    return _grade_response(task, raw, case.path)


def summarize(rows: Sequence[dict[str, Any]]) -> dict[str, float | int | None]:
    count = len(rows)
    outcomes = [row["outcome"] for row in rows]
    completed = sum(outcome in {"pass", "patch_mismatch", "patch_not_applicable", "test_failed", "fact_mismatch"}
                    for outcome in outcomes)
    tool_rows = [row for row in rows if row["task"] == "tool_call"]
    return {"attempted": count, "completion_rate": completed / count if count else None,
            "deterministic_pass_rate": outcomes.count("pass") / count if count else None,
            "timeout_rate": outcomes.count("timeout") / count if count else None,
            "invalid_tool_call_rate": (sum(row["outcome"] == "invalid_tool_call" for row in tool_rows) / len(tool_rows)
                                       if tool_rows else None)}


def run_fidelity() -> dict[str, Any]:
    results = {}
    for mode in (None, *Mode):
        with loopback_session(mode, responder=respond) as session:
            rows = [run_task(session, task, mode) for task in TASKS]
        results["direct-stub" if mode is None else mode.value] = {"summary": summarize(rows), "tasks": rows}
    return {"schema_version": 1, "task_revision": REVISION, "source_commit": git_head_sha(),
            "usage_source": "loopback-stub", "modes": results}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="Write the sanitized report to this file.")
    args = parser.parse_args(argv)
    report = run_fidelity()
    serialized = json.dumps(report, indent=2) + "\n"
    if args.output is None:
        print(serialized, end="")
    else:
        args.output.write_text(serialized, encoding="utf-8")
    return int(any(mode["summary"]["deterministic_pass_rate"] != 1 for mode in report["modes"].values()))


if __name__ == "__main__":
    raise SystemExit(main())

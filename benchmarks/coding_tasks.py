"""Versioned synthetic coding tasks and deterministic local grading (P2-05)."""

import ast
from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from typing import Any

from tests.test_integration import CANARY, PLACEHOLDER


REVISION = 1


@dataclass(frozen=True)
class Edit:
    path: str
    before: str
    after: str


@dataclass(frozen=True)
class Task:
    name: str
    instruction: str
    files: tuple[tuple[str, str], ...] = ()
    edits: tuple[Edit, ...] = ()
    facts: tuple[tuple[str, str], ...] = ()
    stream: bool = False

    def prompt(self) -> str:
        return json.dumps({"task": self.name, "instruction": self.instruction, "files": dict(self.files)}, ensure_ascii=False)


TASKS = (
    Task("unit_test_repair", "Fix the failing checksum tests.",
         (("checksum.py", "def checksum(values):\n    return sum(values) + 1\n"),),
         (Edit("checksum.py", "sum(values) + 1", "sum(values)"),)),
    Task("multi_file_refactor", "Rename the label function and update its caller.",
         (("labels.py", "def label(value):\n    return f'item-{value}'\n"),
          ("report.py", "from labels import label\n\nresult = label(7)\n")),
         (Edit("labels.py", "def label(", "def format_label("),
          Edit("report.py", "from labels import label\n\nresult = label(7)",
               "from labels import format_label\n\nresult = format_label(7)"))),
    Task("structured_edit", "Change the retry limit and preserve the untouched label.",
         (("settings.json", '{"retries": 2, "label": "café"}\n'),),
         (Edit("settings.json", '"retries": 2', '"retries": 4'),)),
    Task("code_explanation", "Identify the empty-list result and whether the input is mutated.",
         (("scale.py", "def scale(values):\n    return [value * 2 for value in values]\n"),),
         facts=(("empty_result", "[]"), ("mutates_input", "false"))),
    Task("log_diagnosis", "Identify the failing component and error code.",
         (("build.log", f"worker=build status=ok\ncredential={CANARY}\nworker=package error=E42\n"),),
         facts=(("worker", "package"), ("error", "E42"))),
    Task("tool_call", "Pass the fixture value to the local verify_fixture tool.",
         (("fixture.txt", f"fixture={CANARY}\n"),), stream=True),
)


def _grade_files(task: Task, payload: Mapping[str, Any], workspace: Path) -> str:
    edits = payload.get("edits")
    if edits != [{"path": edit.path, "before": edit.before, "after": edit.after} for edit in task.edits]:
        return "patch_mismatch"
    for name, source in task.files:
        (workspace / name).write_text(source, encoding="utf-8")
    for edit in task.edits:
        path = workspace / edit.path
        source = path.read_text(encoding="utf-8")
        if source.count(edit.before) != 1:
            return "patch_not_applicable"
        path.write_text(source.replace(edit.before, edit.after, 1), encoding="utf-8")
    return "pass" if _check_workspace(task.name, workspace) else "test_failed"


def _check_workspace(name: str, workspace: Path) -> bool:
    # All writes use fixture paths and exact fixture edits. Check the resulting AST before running fixture code.
    if name == "structured_edit":
        return json.loads((workspace / "settings.json").read_text(encoding="utf-8")) == {"retries": 4, "label": "café"}
    expected = {
        "unit_test_repair": (("checksum.py", "def checksum(values):\n    return sum(values)\n"),),
        "multi_file_refactor": (("labels.py", "def format_label(value):\n    return f'item-{value}'\n"),
                                ("report.py", "from labels import format_label\nresult = format_label(7)\n")),
    }
    if not all(ast.dump(ast.parse((workspace / path).read_text(encoding="utf-8"))) == ast.dump(ast.parse(source))
               for path, source in expected[name]):
        return False
    if name == "unit_test_repair":
        checksum = runpy.run_path(str(workspace / "checksum.py"))["checksum"]
        return all(checksum(values) == total for values, total in (([], 0), ([2, 5], 7), ([-3, 2], -1)))
    label = runpy.run_path(str(workspace / "labels.py"))["format_label"]
    return label(7) == "item-7" and label(0) == "item-0"


def grade(task: Task, payload: object) -> str:
    if not isinstance(payload, dict):
        return "invalid_response"
    if task.stream:
        return "pass" if payload == {"name": "verify_fixture", "arguments": {"value": CANARY}} else "invalid_tool_call"
    if task.edits:
        with TemporaryDirectory(prefix="dlp-coding-task-") as folder:
            return _grade_files(task, payload, Path(folder))
    return "pass" if payload == dict(task.facts) else "fact_mismatch"


def _fixture_payload(task: Task, files: Mapping[str, str]) -> dict[str, Any]:
    if task.edits:
        return {"edits": [{"path": edit.path, "before": edit.before, "after": edit.after}
                          for edit in task.edits if edit.before in files.get(edit.path, "")]}
    expected = {
        "code_explanation": ("scale.py", "return [value * 2 for value in values]"),
        "log_diagnosis": ("build.log", "worker=package error=E42"),
    }
    file, clue = expected[task.name]
    return dict(task.facts) if clue in files.get(file, "") else {}


def _tool_stream(files: Mapping[str, str]) -> bytes:
    value = files.get("fixture.txt", "").partition("=")[2].strip()
    arguments = json.dumps({"value": value})
    token = PLACEHOLDER.search(arguments)
    cut = token.start() + 5 if token else len(arguments) // 2
    frames = [
        {"type": "response.output_item.added", "output_index": 0,
         "item": {"type": "function_call", "id": "fc_fixture", "name": "verify_fixture", "arguments": ""}},
        *({"type": "response.function_call_arguments.delta", "output_index": 0, "item_id": "fc_fixture", "delta": part}
          for part in (arguments[:cut], arguments[cut:])),
    ]
    return b"".join(f"event: {frame['type']}\ndata: {json.dumps(frame)}\n\n".encode() for frame in frames) + b"data: [DONE]\n\n"


def respond(_path: str, body: dict[str, Any]) -> tuple[str, bytes]:
    try:
        prompt = json.loads(body["input"])
        task = next(item for item in TASKS if item.name == prompt["task"])
        files = prompt["files"]
    except (KeyError, ValueError, TypeError, StopIteration):
        return "application/json", b"{}"
    if task.stream:
        return "text/event-stream", _tool_stream(files)
    payload = _fixture_payload(task, files)
    response = {"id": "resp_fixture", "object": "response", "status": "completed", "output": [
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": json.dumps(payload)}]},
    ], "usage": {"input_tokens": 16, "output_tokens": 8}}
    return "application/json", json.dumps(response).encode()

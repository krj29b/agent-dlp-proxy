"""Versioned synthetic coding tasks and deterministic local grading (P2-05)."""

import ast
from collections.abc import Mapping
from dataclasses import dataclass
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from typing import Any

from tests.test_integration import CANARY, OTHER_CANARY, PLACEHOLDER


REVISION = 2


def _history_request() -> dict[str, Any]:
    settings = {"primary": CANARY, "backup": OTHER_CANARY, "path": 'src/"fixture"\\config'}
    messages = [{"role": "user", "content": "settings=" + json.dumps(settings)}]
    for index in range(32):
        messages.extend((
            {"role": "assistant", "content": f"Checking module {index}."},
            {"role": "user", "content": f"Module {index} build output:\n" + "compiled successfully\n" * 24},
        ))
    messages.append({"role": "user", "content": "Verify the original settings against the tool schema."})
    schema = {"type": "object", "properties": {"credential": {"type": "string", "description": "Use " + OTHER_CANARY}},
              "required": ["credential"]}
    return {"model": "gpt-4o", "input": messages, "tools": [
        {"type": "function", "name": "verify_settings", "parameters": schema},
    ]}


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

    def request_body(self) -> dict[str, Any]:
        if self.name == "history_schema":
            return _history_request()
        return {"model": "gpt-4o", "input": self.prompt(), "stream": self.stream}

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
    Task("history_schema", "Verify retained settings and tool semantics.", facts=(
        ("primary", CANARY), ("backup", OTHER_CANARY), ("path", 'src/"fixture"\\config'),
        ("schema_credential", OTHER_CANARY),
    )),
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


def _history_facts(body: dict[str, Any]) -> dict[str, Any]:
    # Read the provider-visible content. Intermediate build logs may be shortened.
    message = next(msg["content"] for msg in body["input"]
                   if msg["role"] == "user" and msg["content"].startswith("settings="))
    facts = json.loads(message.removeprefix("settings="))
    tool, = body["tools"]
    schema = tool["parameters"]
    field = schema["properties"]["credential"]
    if (tool["type"], tool["name"], schema["type"], schema["required"], field["type"]) != (
        "function", "verify_settings", "object", ["credential"], "string",
    ):
        return {}
    return {**facts, "schema_credential": field["description"].removeprefix("Use ")}


def _coding_reply(body: dict[str, Any]) -> tuple[str, bytes]:
    prompt = json.loads(body["input"])
    task = next(item for item in TASKS if item.name == prompt["task"])
    files = prompt["files"]
    if task.stream:
        return "text/event-stream", _tool_stream(files)
    return _json_reply(_fixture_payload(task, files))


def respond(_path: str, body: dict[str, Any]) -> tuple[str, bytes]:
    try:
        if isinstance(body["input"], list):
            return _json_reply(_history_facts(body))
        return _coding_reply(body)
    except (KeyError, ValueError, TypeError, StopIteration, AttributeError):
        return "application/json", b"{}"


def _json_reply(payload: dict[str, Any]) -> tuple[str, bytes]:
    response = {"id": "resp_fixture", "object": "response", "status": "completed", "output": [
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": json.dumps(payload)}]},
    ], "usage": {"input_tokens": 16, "output_tokens": 8}}
    return "application/json", json.dumps(response).encode()

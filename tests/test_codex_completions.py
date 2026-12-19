"""Privacy and evidence checks for the opt-in Codex projection."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from benchmarks import codex_completions as adapter
from benchmarks.behavioral_metrics import dead_ends, repeated_reads
from benchmarks.session_schema import Row, replay

START = {"type": "thread.started", "thread_id": "PRIVATE_MARKER"}
CALL = {"type": "tool_call", "tool": "exec_command", "id": "PRIVATE_MARKER"}
APP_START = {
    "method": "thread/started",
    "params": {"thread": {"id": "PRIVATE_MARKER", "ephemeral": True}},
}


def _stream(*events: Row) -> io.BytesIO:
    return io.BytesIO(b"\n".join(json.dumps(e).encode() for e in events))


def _done(item: Row) -> Row:
    return {"type": "item.completed", "item": item}


def _app_event(item: Row, **params: object) -> Row:
    return {
        "method": "item/completed",
        "params": {
            "threadId": "PRIVATE_MARKER",
            "turnId": "turn1",
            "completedAtMs": 1767225600123,
            "item": {"id": "PRIVATE_MARKER", **item},
            **params,
        },
    }


class CodexCompletionTests(unittest.TestCase):
    def test_app_server_dynamic_evidence(self) -> None:
        item = {
            "type": "dynamicToolCall",
            "status": "completed",
            "success": True,
            "tool": "PRIVATE_MARKER",
            "arguments": {"action": "PRIVATE_MARKER"},
            "contentItems": [{"type": "inputText", "text": "PRIVATE_MARKER"}],
        }
        success = _app_event(item)
        failure = _app_event(
            item | {"status": "failed", "success": False}, turnId="turn2"
        )
        stream = _stream(
            APP_START,
            success,
            success,
            _app_event({"type": "agentMessage", "text": "PRIVATE_MARKER"}),
            failure,
            _app_event(item | {"success": 1}, turnId="turn3"),
        )
        data = adapter.collect(stream, app_server=True)
        self.assertNotIn(b"PRIVATE_MARKER", data)
        rows = [json.loads(line) for line in data.splitlines()]
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["completed_at"], "2026-01-01T00:00:00.123000+00:00")
        self.assertEqual(rows[0]["tool_family"], "dynamic")
        events, gaps = replay(rows)
        self.assertFalse(gaps)
        self.assertEqual(
            [e["outcome"] for e in events], ["success", "failure", "unknown"]
        )
        self.assertFalse(dead_ends(events, 3, 600)["available"])
        self.assertFalse(repeated_reads(events)["available"])

    def test_app_server_shell_evidence(self) -> None:
        for status, code, outcome in (
            ("completed", 0, "success"),
            ("failed", 1, "failure"),
            ("failed", 101, "failure"),
            ("completed", 101, "unknown"),
            ("declined", None, "unknown"),
            ("failed", 0, "unknown"),
        ):
            event = _app_event(
                {
                    "type": "commandExecution",
                    "status": status,
                    "exitCode": code,
                    "command": "PRIVATE_MARKER",
                    "aggregatedOutput": "PRIVATE_MARKER",
                }
            )
            data = adapter.collect(_stream(APP_START, event), app_server=True)
            self.assertNotIn(b"PRIVATE_MARKER", data)
            self.assertEqual(json.loads(data)["outcome"], outcome)

    def test_shell_failures_do_not_establish_repeated_operations(self) -> None:
        # A launcher failure and a program exit can carry the same status.
        item = {
            "type": "commandExecution",
            "status": "failed",
            "exitCode": 101,
            "command": "PRIVATE_MARKER",
        }
        notifications = [
            _app_event(item | {"id": str(index), "aggregatedOutput": output})
            for index, output in enumerate(("startup", "startup", "program"))
        ]
        data = adapter.collect(_stream(APP_START, *notifications), app_server=True)
        rows = [json.loads(line) for line in data.splitlines()]
        events, gaps = replay(rows)
        self.assertFalse(gaps)
        self.assertEqual([event["outcome"] for event in events], ["failure"] * 3)
        self.assertFalse(dead_ends(events, 3, 600)["available"])
        self.assertFalse(repeated_reads(events)["available"])
        for field in ("command", "aggregatedOutput", "exitCode", "operation_id", "state_id"):
            self.assertTrue(all(field not in row for row in rows))

    def test_app_server_rejects_bad_scope_and_time(self) -> None:
        item = {"type": "dynamicToolCall", "status": "completed", "success": True}
        event = _app_event(item)
        for stream in (
            _stream(APP_START, _app_event(item, threadId="other")),
            _stream(APP_START, event, APP_START),
            _stream(APP_START, event, _app_event(item, completedAtMs=1)),
            _stream(APP_START, event, _done(CALL)),
            _stream(APP_START | {"params": {"thread": {"ephemeral": False}}}, event),
            _stream(APP_START, _app_event(item, completedAtMs=True)),
            _stream(APP_START, _app_event(item, completedAtMs=2**63)),
        ):
            with self.assertRaises(ValueError):
                adapter.collect(stream, app_server=True)

    def test_compact_events_are_unverified(self) -> None:
        events = [
            START,
            {"type": "item.started", "item": CALL},
            _done({"type": "agent_message", "text": "PRIVATE_MARKER"}),
            _done(CALL),
            _done(CALL),
            _done(CALL | {"id": "2", "tool": "PRIVATE_MARKER"}),
            {"type": "turn.completed", "usage": {"output_tokens": 400}},
        ]
        data = adapter.collect(_stream(*events))
        self.assertNotIn(b"PRIVATE_MARKER", data)
        rows = [json.loads(line) for line in data.splitlines()]
        self.assertEqual(len(rows), 2)
        first = rows[0]
        self.assertEqual(
            set(first),
            {
                "schema_version",
                "session_id",
                "event_id",
                "sequence",
                "tool_family",
                "outcome",
            },
        )
        self.assertNotEqual(first["event_id"], first["session_id"])
        self.assertEqual(first["session_id"], rows[1]["session_id"])
        self.assertNotEqual(data, adapter.collect(_stream(*events)))
        tools, gaps = replay(rows)
        self.assertFalse(gaps)
        self.assertEqual([e["sequence"] for e in tools], [1, 2])
        self.assertEqual([e["tool_family"] for e in tools], ["shell", "tool"])
        self.assertEqual([e["outcome"] for e in tools], ["unknown", "unknown"])
        self.assertFalse(dead_ends(tools, 3, 600)["available"])
        self.assertFalse(repeated_reads(tools)["available"])

    def test_explicit_command_evidence_only(self) -> None:
        for status, code, expected in (
            ("completed", 0, "success"),
            ("failed", 1, "failure"),
            ("completed", 1, "unknown"),
            ("failed", None, "unknown"),
            ("failed", -1, "unknown"),
            ("completed", False, "unknown"),
            ("declined", 1, "unknown"),
        ):
            item = {
                "type": "command_execution",
                "id": "a",
                "exit_code": code,
                "status": status,
                "command": "PRIVATE_MARKER",
                "aggregated_output": "PRIVATE_MARKER",
            }
            data = adapter.collect(_stream(START, _done(item)))
            self.assertNotIn(b"PRIVATE_MARKER", data)
            self.assertEqual(json.loads(data)["outcome"], expected)

    def test_invalid_or_mixed_stream(self) -> None:
        for source in (
            _stream(),
            _stream(START),
            _stream(_done(CALL)),
            _stream(START, _done(CALL), START),
            _stream(START, _done(CALL), _done(CALL | {"tool": "different"})),
            _stream(START, _done(CALL | {"id": ""})),
            io.BytesIO(b'{"type":"thread.started","type":"duplicate"}'),
        ):
            with self.assertRaises(ValueError):
                adapter.collect(source)
        with patch.object(adapter, "MAX_BYTES", 8), self.assertRaises(ValueError):
            adapter.collect(_stream(START, _done(CALL)))

    def test_explicit_export_is_exclusive_and_quiet(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tools.jsonl"
            args = ["--output", str(path)]
            err = io.StringIO()
            with (
                redirect_stdout(out := io.StringIO()),
                redirect_stderr(err),
                patch("sys.stdin", new=io.TextIOWrapper(_stream(START, _done(CALL)))),
                self.assertRaises(SystemExit),
            ):
                adapter.main(args)
            self.assertFalse(path.exists())
            for data, code in (
                (io.BytesIO(b"PRIVATE_MARKER"), 1),
                (_stream(START, _done(CALL)), 0),
                (_stream(START, _done(CALL)), 1),
            ):
                with (
                    redirect_stdout(out),
                    redirect_stderr(err),
                    patch("sys.stdin", new=io.TextIOWrapper(data)),
                ):
                    self.assertEqual(adapter.main(["--collect", *args]), code)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("PRIVATE_MARKER", err.getvalue() + path.read_text())
            self.assertEqual(json.loads(path.read_bytes())["sequence"], 1)

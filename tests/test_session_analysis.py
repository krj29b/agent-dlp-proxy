"""Offline replay acceptance and confidentiality checks."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from benchmarks import edit_cycle_review, session_analysis, session_schema
from benchmarks.behavioral_metrics import dead_ends, repeated_reads
from benchmarks.session_schema import Row, replay
from scripts import analyze_session

FIX = Path(__file__).parent / "fixtures" / "session_analysis"


def _tools() -> list[Row]:
    return [json.loads(line) for line in (FIX / "tools.jsonl").read_text().splitlines()]


def _cycle_rows() -> list[Row]:
    return [
        json.loads(line)
        for line in (FIX / "edit-cycles.jsonl").read_text().splitlines()
    ]


def mask(results: list[bool]) -> str:
    return "".join(str(int(result)) for result in results)


class SessionAnalysisTests(unittest.TestCase):
    def test_launcher_default_and_private_export(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stderr(io.StringIO()):
            path = Path(folder) / "tools.jsonl"
            with patch.object(analyze_session, "PRIVATE", path):
                with redirect_stdout(io.StringIO()) as demo:
                    self.assertEqual(analyze_session.main([]), 0)
                self.assertIn("DEMO", demo.getvalue())
                self.assertIn("800", demo.getvalue())
                path.write_bytes((FIX / "edit-cycles.jsonl").read_bytes())
                with redirect_stdout(io.StringIO()) as report:
                    self.assertEqual(analyze_session.main([]), 0)
                self.assertNotIn("DEMO", report.getvalue())
                self.assertIn("E1-E9", report.getvalue())
                self.assertIn("za mało danych", report.getvalue())

    def test_launcher_explicit_input_and_output(self) -> None:
        with (
            tempfile.TemporaryDirectory() as folder,
            redirect_stderr(io.StringIO()) as err,
        ):
            target = Path(folder) / "report.txt"
            args = [str(FIX / "tools.jsonl"), "--output", str(target)]
            self.assertEqual(analyze_session.main(args), 0)
            self.assertIn("E1-E4", target.read_text(encoding="utf-8"))
            self.assertEqual(analyze_session.main(["--demo", *args[1:]]), 1)
            self.assertNotIn("DEMO", target.read_text(encoding="utf-8"))
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(
                    analyze_session.main([str(target.parent / "PRIVATE_MARKER")]), 1
                )
                self.assertEqual(analyze_session.main([str(target)]), 2)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("PRIVATE_MARKER", err.getvalue())

    def test_controlled_edit_cycle_review(self) -> None:
        # Two broken slug implementations fail identical cases. The third fixes them.
        a, b, fixed = (1, 0, 0), (1, 0, 1), (1, 0, 2)
        paths = {
            "tp": [a, b, a],
            "tn": [a, fixed, b],
            "fp": [a, fixed, a, b, a],
            "fn": [a, b, (0, 0, 1), b, a],
            "excluded": [a, b, fixed, a, b],
        }
        for expected, path in paths.items():
            with self.subTest(expected=expected):
                self.assertEqual(edit_cycle_review.classify("text", path), expected)
        with self.assertRaises(ValueError):
            edit_cycle_review.classify("text", [a, a, b])
        with self.assertRaises(ValueError):
            edit_cycle_review.classify("text", [a, (1, 0, -1), b])
        self.assertEqual(edit_cycle_review.score("interval", 1)["tn"], 27 * 6 * 6)

    def test_number_vectors(self) -> None:
        square = [0, 2, 3, 1]
        clamp = [-1, 0, 1, 2]
        parity = [0, 1, 2, 3]
        self.assertEqual(
            edit_cycle_review.SIGNAL_TASKS["numbers"],
            (
                (
                    mask([x == x * x for x in square]),
                    mask([abs(x) == x * x for x in square]),
                    "1111",
                ),
                (
                    "1111",
                    mask([min(x, 1) == max(0, min(x, 1)) for x in clamp]),
                    mask([max(x, 0) == max(0, min(x, 1)) for x in clamp]),
                ),
                (
                    mask([x % 2 == 0 for x in parity]),
                    "1111",
                    mask([x % 2 == 1 for x in parity]),
                ),
            ),
        )
    def test_list_vectors(self) -> None:
        order = [(2, 1, 3), (), (1,), (1, 3, 2)]
        reverse = [(), (2, 1, 3), (1, 3, 2), (1,)]
        minimum = [(1, 2), (2, 1), (1,), (1, 2, 1)]
        self.assertEqual(
            edit_cycle_review.SIGNAL_TASKS["lists"],
            (
                (
                    mask([list(x) == sorted(x) for x in order]),
                    "1111",
                    mask([sorted(x, reverse=True) == sorted(x) for x in order]),
                ),
                (
                    "1111",
                    mask([sorted(x) == list(reversed(x)) for x in reverse]),
                    mask(
                        [sorted(x, reverse=True) == list(reversed(x)) for x in reverse]
                    ),
                ),
                (
                    mask([x[0] == min(x) for x in minimum]),
                    mask([x[-1] == min(x) for x in minimum]),
                    "1111",
                ),
            ),
        )

    def test_signal_comparison(self) -> None:
        control = edit_cycle_review.compare("lists", 1)
        for counts in control.values():
            self.assertEqual(
                counts, {"tp": 36, "fp": 0, "fn": 24, "tn": 912, "excluded": 0}
            )
        variants = edit_cycle_review.compare("numbers", 3)
        self.assertEqual(
            variants["baseline"],
            {"tp": 18, "fp": 36, "fn": 144, "tn": 33822, "excluded": 972},
        )
        self.assertEqual(variants["intermediate"]["fp"], 0)
        self.assertEqual(variants["net"]["fp"], 108)
        self.assertEqual(
            variants["both"],
            {"tp": 162, "fp": 0, "fn": 0, "tn": 33858, "excluded": 972},
        )
        with self.assertRaises(ValueError):
            edit_cycle_review.compare("numbers", 2)

    def invoke(self, *args: str, code: int = 0) -> str:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            status = session_analysis.main(list(args))
        self.assertEqual(status, code)
        self.assertNotIn("PRIVATE_MARKER", out.getvalue() + err.getvalue())
        return out.getvalue()

    def test_scoped_golden(self) -> None:
        result = self.invoke("retrospective", "--events", str(FIX / "events.jsonl"))
        self.assertEqual(result, (FIX / "expected.json").read_text())

    def test_edit_cycle_cli(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "checks.jsonl"
            rows = _cycle_rows()
            path.write_text(
                "".join(json.dumps(r) + "\n" for r in [*reversed(rows), rows[0]])
            )
            args = ("--tools", str(path))
            report = json.loads(self.invoke("retrospective", *args))
            standalone = json.loads(self.invoke("dead-ends", *args))
            self.assertEqual(report["dead_ends"], standalone["dead_ends"])
            cycles = report["dead_ends"]["edit_cycles"]
            self.assertEqual(cycles["comparisons"], 2)
            self.assertEqual(
                cycles["findings"],
                [
                    {
                        "first": "E1",
                        "last": "E9",
                        "checks": 3,
                        "resources": 2,
                        "recovered_at": None,
                    }
                ],
            )
            self.assertIn("Review edits", report["next_actions"][0])
            self.assertIn(
                "edit cycles", self.invoke("dead-ends", *args, "--format", "md")
            )
            self.assertNotIn("edit_cycles", self.invoke("token-waste", *args))

    def test_edit_cycle_boundaries(self) -> None:
        for index, changes in (
            (4, {"progress_id": "different"}),
            (4, {"suite_id": "other"}),
            (4, {"operation_id": "other"}),
            (4, {"state_id": "s0"}),
            (4, {"retry_kind": "automatic"}),
            (4, {"purpose": "polling"}),
            (4, {"outcome": "unknown"}),
            (5, {"outcome": "failure"}),
            (5, {"resource_id": "other"}),
            (6, {"tool_family": "shell"}),
            (6, {"completed_at": "2026-01-01T00:01:00Z"}),
        ):
            with self.subTest(index=index, changes=changes):
                rows = _cycle_rows()
                rows[index].update(changes)
                self.assertFalse(
                    dead_ends(replay(rows)[0], 3, 600)["edit_cycles"]["findings"]
                )
        rows = _cycle_rows()
        self.assertFalse(dead_ends(replay(rows)[0], 4, 600)["edit_cycles"]["findings"])
        self.assertFalse(dead_ends(replay(rows)[0], 3, 479)["edit_cycles"]["findings"])
        self.assertTrue(dead_ends(replay(rows)[0], 3, 480)["edit_cycles"]["findings"])
        del rows[2]
        self.assertFalse(dead_ends(replay(rows)[0], 3, 600)["edit_cycles"]["findings"])

    def test_edit_cycles_require_independent_evidence(self) -> None:
        rows = _cycle_rows()
        del rows[1]["resource_id"]
        self.assertFalse(dead_ends(replay(rows)[0], 3, 600)["edit_cycles"]["findings"])
        del rows[4]["progress_id"]
        with self.assertRaises(ValueError):
            replay(rows)
        del rows[4]["suite_id"]
        report = dead_ends(replay(rows)[0], 3, 600)
        self.assertFalse(report["edit_cycles"]["available"])
        self.assertIn("comparable suite", report["reason"])
        self.assertNotIn("edit_cycles", dead_ends(replay(_tools())[0], 3, 600))

    def test_edit_cycle_extends_once_and_resets_after_progress(self) -> None:
        check = _cycle_rows()[0]
        rows: list[Row] = []
        for i in range(7):
            if i:
                rows.append(
                    _cycle_rows()[1] | {"event_id": f"edit{i}", "sequence": 2 * i}
                )
            rows.append(
                check
                | {
                    "state_id": str(i),
                    "sequence": 2 * i + 1,
                    "event_id": f"check{i}",
                    "progress_id": "initial" if i < 4 else "changed",
                }
            )
        for i, row in enumerate(rows):
            row["completed_at"] = f"2026-01-01T00:00:{i:02}Z"
        report = dead_ends(replay(rows)[0], 3, 600)["edit_cycles"]
        self.assertEqual(report["comparisons"], 6)
        self.assertEqual(
            [(f["first"], f["last"], f["checks"]) for f in report["findings"]],
            [("E1", "E7", 4), ("E9", "E13", 3)],
        )

    def test_replay(self) -> None:
        args = ("--tools", str(FIX / "tools.jsonl"))
        full = json.loads(
            self.invoke("retrospective", *args, "--stats", str(FIX / "stats.json"))
        )
        self.assertEqual(full["observed"]["tokens_saved"], 20)
        for cmd, key in (("dead-ends", "dead_ends"), ("token-waste", "repeated_reads")):
            self.assertEqual(full[key], json.loads(self.invoke(cmd, *args))[key])
        self.assertEqual(
            full["dead_ends"]["findings"],
            [{"first": "E1", "last": "E4", "attempts": 4, "recovered_at": "E5"}],
        )
        volume = full["repeated_reads"]["candidate_repeat_volume"]
        self.assertEqual((volume["repeats"], volume["measured_tokens"]), (2, 800))

    def test_scope_and_reset(self) -> None:
        args = ("retrospective", "--events", str(FIX / "mixed.jsonl"))
        self.invoke(*args, code=2)
        partial = json.loads(self.invoke(*args, "--session", "other"))
        self.assertIsNone(partial["observed"]["redactions_total"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stats"
            data = json.loads((FIX / "stats.json").read_text())
            for change in (
                {"reset": True},
                {"isolated": False},
                {"session_id": "other"},
                {"after": dict(data["after"], tokens_saved=0)},
                {"after": dict(data["after"], epoch="x")},
            ):
                path.write_text(json.dumps(data | change))
                self.invoke(*args, "--session", "demo", "--stats", str(path), code=2)

    def test_native_scope_and_eval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flows"
            stats = Path(tmp) / "eval"
            flow = {
                "schema_version": 1,
                "session_started_at": "2026-01-01T00:00:00Z",
                "outcome": "protected",
            }
            path.write_text(json.dumps(flow))
            stats.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "session": {"scope_id": "demo", "duration_seconds": 19},
                    }
                )
            )
            args = ("retrospective", "--events", str(path), "--session", "demo")
            self.invoke(*args, code=2)
            report = json.loads(self.invoke(*args, "--isolated", "--stats", str(stats)))
            self.assertEqual(report["observed"]["duration_seconds"], 19)
            self.assertIsNone(report["observed"]["tokens_saved"])
            path.write_text(
                json.dumps(flow)
                + "\n"
                + json.dumps(dict(flow, session_started_at="2026-01-01T00:00:01Z"))
            )
            self.invoke(*args, "--isolated", code=2)

    def test_failure_boundaries(self) -> None:
        for change in (
            {"failure_id": "new"},
            {"state_id": "new"},
            {"retry_kind": "automatic"},
            {"purpose": "polling"},
            {"purpose": "flaky_probe"},
            {"outcome": "success"},
            {"completed_at": "2026-01-01T00:11:00Z"},
        ):
            rows = _tools()[:3]
            rows[-1].update(change)
            self.assertFalse(dead_ends(replay(rows)[0], 3, 600)["findings"])
        rows = _tools()[:4]
        for row in rows[2:]:
            row["state_id"] = "changed"
        self.assertFalse(dead_ends(replay(rows)[0], 3, 600)["findings"])
        self.assertEqual(len(dead_ends(replay(rows)[0], 2, 600)["findings"]), 2)
        for row in rows:
            del row["state_id"]
        self.assertFalse(dead_ends(replay(rows)[0], 3, 600)["available"])

    def test_read_boundaries(self) -> None:
        for key in ("context_id", "range_id", "revision_id", "resource_id"):
            rows = _tools()[-2:]
            rows[-1][key] = "changed"
            self.assertFalse(repeated_reads(replay(rows)[0])["resources"])
        rows = _tools()[-3:]
        rows[1]["purpose"] = "verification"
        del rows[-1]["output_tokens"], rows[-1]["token_source"]
        volume = repeated_reads(replay(rows)[0])["candidate_repeat_volume"]
        self.assertEqual(volume["unsized"], 1)
        self.assertIsNone(volume["measured_tokens"])
        rows[-1]["output_bytes"] = 25
        rows[1].update({"purpose": "normal", "token_source": "estimated"})
        volume = repeated_reads(replay(rows)[0])["candidate_repeat_volume"]
        self.assertEqual((volume["estimated_tokens"], volume["bytes_only"]), (400, 25))

    def test_gaps_and_conflicts(self) -> None:
        rows = _tools()
        del rows[1], rows[-2]
        events, gaps = replay(rows)
        self.assertTrue(gaps)
        self.assertFalse(dead_ends(events, 3, 600)["findings"])
        self.assertFalse(repeated_reads(events)["resources"])
        with self.assertRaises(ValueError):
            replay([rows[0], dict(rows[0], outcome="success")])

    def test_private_deterministic_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source, dest = Path(tmp) / "tools", Path(tmp) / "report"
            rows = _tools()
            source.write_text(
                "\n".join(
                    json.dumps(
                        dict(
                            row, command="PRIVATE_MARKER", resource_id="PRIVATE_MARKER"
                        )
                    )
                    for row in reversed([*rows, rows[0]])
                )
            )
            args = ("retrospective", "--tools", str(source))
            for fmt in ("json", "md"):
                expected = self.invoke(
                    "retrospective",
                    "--tools",
                    str(FIX / "tools.jsonl"),
                    "--format",
                    fmt,
                )
                self.assertEqual(expected, self.invoke(*args, "--format", fmt))
            self.invoke(*args, "--output", str(dest))
            self.assertNotIn("PRIVATE_MARKER", dest.read_text())
            self.assertEqual(set(Path(tmp).iterdir()), {source, dest})
            self.invoke(*args, "--output", str(dest), code=1)
            with patch.object(session_schema, "MAX_RECORDS", 2):
                result = json.loads(self.invoke(*args, "--session", "demo"))
                self.assertIn("limit", str(result["missing_evidence"]))
            source.write_text("PRIVATE_MARKER")
            self.invoke(*args, code=2)

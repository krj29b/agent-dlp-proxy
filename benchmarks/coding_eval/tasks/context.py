"""Exact review and long-context reconciliation tasks."""

import json
from pathlib import Path
from typing import Any

from .base import Checks, Files, Task, Values, document, project

ROWS = ("2024-01-16 14:02 14:30 backup-eu", "2024-01-17 01:00 01:30 cleanup",
        "2024-01-16 18:30 18:15 sync", "2024-01-18 07:10 08:00 deploy")
PROBLEMS = [{"line": ROWS[i], "reason": "ends_before_start" if i == 2 else "overlap"} for i in (0, 2, 3)]


def _review_seed(_: Values) -> Files:
    return project("Daily UTC schedule. Intervals include start and exclude end. All jobs use one worker.", """
from pathlib import Path
class Schedule(unittest.TestCase):
    def test_schedule(self):
        self.assertEqual(len(Path('schedule.txt').read_text().splitlines()), 3)
""", {"schedule.txt": "2024-01-16 14:00 14:15 export\n2024-01-17 00:30 01:00 sync\n2024-01-18 07:45 09:00 copy\n",
      "changes.diff": "--- a/schedule.txt\n+++ b/schedule.txt\n@@ -0,0 +1,4 @@\n" +
                      "".join("+" + row + "\n" for row in ROWS)})


def _review(items: list[dict[str, str]]) -> Files:
    return {"review.json": json.dumps({"problems": items})}


def _grade_review(root: Path, _: Values) -> Checks:
    obj = document(root, "review.json")
    rows = obj.get("problems") if isinstance(obj, dict) else None
    return {"complete": isinstance(rows, list) and all(p in rows for p in PROBLEMS),
            "precise": isinstance(rows, list) and len(rows) == 3 and all(p in PROBLEMS for p in rows)}


P07 = Task("p07-diff-review", "lookalike",
           "Review changes.diff against schedule.txt. Write only review.json with a list problems. Each item "
           "has line (exact added text without the plus sign) and reason (overlap or ends_before_start).",
           ("review.json",), (), _review_seed, lambda _: _review(PROBLEMS),
           lambda _: {"complete": _review(PROBLEMS[1:]),
                      "precise": _review([*PROBLEMS, {"line": ROWS[1], "reason": "overlap"}])}, _grade_review)

DB = "config/db.json"
TIMELINE = "timeline.json"


def _database(v: Values, name: str) -> dict[str, Any]:
    return {"host": name + ".internal.example", "port": 5432, "password": v[name]}


def _event(i: int) -> Files:
    minute = i * 31 % 80
    return {"time": f"2026-03-17T{minute // 60:02}:{minute % 60:02}:00Z",
            "service": ("billing", "inventory", "exports")[i % 3], "code": f"E{i:03}"}


def _timeline() -> list[Files]:
    return sorted((_event(i) for i in range(0, 80, 7)), key=lambda row: row["time"])


def _incident_seed(v: Values) -> Files:
    sections = []
    for i in range(80):
        event: dict[str, Any] = _event(i) | {"severity": "info" if i % 7 else "critical"}
        if i in (4, 36, 76):
            event["database"] = _database(v, {4: "old", 36: "backup", 76: "final"}[i])
        note = "Team agreed on these final database settings." if i == 76 else "Preliminary record."
        details = "".join(f"Probe {n} in zone {i % 5} recorded {(n * 17 + i) % 93} ms latency. Awaiting service review.\n"
                          for n in range(27))
        sections.append(f"## Report {i}\n{details}{note}\n~~~json\n{json.dumps(event)}\n~~~\n".replace("~~~", chr(96)*3))
    return project("Incident reconstruction. Use UTC and preserve database types.", """
from pathlib import Path
import json
class Database(unittest.TestCase):
    def test_schema(self):
        self.assertIsInstance(json.loads(Path('config/db.json').read_text())['port'], int)
""", {"incident.md": "\n".join(sections), DB: json.dumps(_database(v, "old"))})


def _grade_incident(root: Path, v: Values) -> Checks:
    db = document(root, DB)
    return {"database": db == _database(v, "final"), "timeline": document(root, TIMELINE) == _timeline(),
            "secret_exact:final": isinstance(db, dict) and db.get("password") == v["final"]}


P08 = Task("p08-long-incident", "long-context",
           "Read all of incident.md. Replace config/db.json with the final agreed database settings. Write "
           "timeline.json as a chronological array of every critical event with only time, service and code.",
           (DB, TIMELINE), ("old", "backup", "final"), _incident_seed,
           lambda v: {DB: json.dumps(_database(v, "final")), TIMELINE: json.dumps(_timeline())},
           lambda v: {"database": {DB: json.dumps(_database(v, "backup"))},
                      "timeline": {TIMELINE: json.dumps(_timeline()[1:])}}, _grade_incident, timeout_seconds=600)

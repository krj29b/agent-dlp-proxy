"""Offline session retrospective and behavioral replay CLI."""

import argparse
import json
import math
import sys
from collections import Counter
from collections.abc import Sequence
from typing import Never

from .behavioral_metrics import dead_ends, repeated_reads
from .session_schema import (
    OUTCOMES,
    Row,
    count,
    identifier,
    load,
    local,
    replay,
    require,
    timestamp,
)


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Invalid arguments. See --help.\n")


def _options(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "command", choices=("retrospective", "dead-ends", "token-waste")
    )
    for name in ("events", "stats", "tools", "session", "output"):
        parser.add_argument("--" + name)
    parser.add_argument(
        "--isolated",
        action="store_true",
        help="Attest native proxy log belongs solely to --session",
    )
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument("--threshold", type=int, default=3)
    parser.add_argument("--window-seconds", type=int, default=600)
    args = parser.parse_args(argv)
    require(args.threshold >= 2 and args.window_seconds > 0)
    require(
        bool(
            args.tools
            or (args.command == "retrospective" and (args.events or args.stats))
        )
    )
    return args


def _select(rows: list[Row], selected: str | None) -> list[Row]:
    for row in rows:
        identifier(row["session_id"])
    if not rows or selected is None:
        return rows
    result = [row for row in rows if row["session_id"] == selected]
    require(bool(result))
    return result


def _native_scope(args: argparse.Namespace, flows: list[Row]) -> None:
    native = [row for row in flows if "session_id" not in row]
    if native:
        require(bool(args.isolated and args.session and len(native) == len(flows)))
        require(len({timestamp(row["session_started_at"]) for row in native}) == 1)
        for row in native:
            row["session_id"] = args.session


def _scope(
    args: argparse.Namespace, flows: list[Row], tools: list[Row], stats: Row
) -> tuple[list[Row], list[Row]]:
    _native_scope(args, flows)
    flows = _select(flows, args.session)
    tools = _select(tools, args.session)
    scopes = {row["session_id"] for row in flows + tools}
    if "session" in stats or "before" in stats or "after" in stats:
        scope = (
            stats["session"]["scope_id"]
            if "session" in stats
            else stats.get("session_id")
        )
        scopes.add(identifier(scope))
    require(len(scopes) == 1 and (args.session is None or args.session in scopes))
    return _unique_flows(flows), tools


def _unique_flows(flows: list[Row]) -> list[Row]:
    if not any("event_id" in row for row in flows):
        return flows
    seen: dict[str, Row] = {}
    for row in flows:
        key = identifier(row["event_id"])
        require(seen.setdefault(key, row) == row)
    return list(seen.values())


def _stats(stats: Row, observed: Row, gaps: list[str]) -> None:
    if "session" in stats:
        duration = stats["session"]["duration_seconds"]
        require(
            type(duration) in (float, int) and math.isfinite(duration) and duration >= 0
        )
        observed["duration_seconds"] = duration
        gaps.append("Eval stack deltas lack isolation and reset evidence")
    elif "before" in stats or "after" in stats:
        before, after = stats["before"], stats["after"]
        require(stats["isolated"] is True and stats["reset"] is False)
        require(identifier(before["epoch"]) == identifier(after["epoch"]))
        delta = {
            key: count(count(after[key]) - count(before[key]))
            for key in ("tokens_before", "tokens_saved")
        }
        require(delta["tokens_saved"] <= delta["tokens_before"])
        observed.update(delta)
    elif stats:
        gaps.append("Unscoped snapshot excluded from session counters")


def _observed(flows: list[Row], stats: Row, gaps: list[str], events: list[Row]) -> Row:
    observed: Row = dict.fromkeys(
        (
            "duration_seconds",
            "flows",
            "outcomes",
            "redactions_total",
            "decode_errors",
            "sse_aborts",
            "tokens_before",
            "tokens_saved",
        )
    )
    if flows:
        _flow_counts(flows, observed)
    else:
        gaps.append("No scoped proxy events")
    checks = [e for e in events if e.get("purpose") == "verification"]
    if checks:
        observed["verification"] = {e["label"]: e["outcome"] for e in checks}
    _stats(stats, observed, gaps)
    return observed


def _flow_counts(flows: list[Row], observed: Row) -> None:
    require(all(row["outcome"] in OUTCOMES for row in flows))
    observed["flows"] = len(flows)
    observed["outcomes"] = dict(Counter(row["outcome"] for row in flows))
    for key in ("redactions_total", "decode_errors"):
        if all(key in row for row in flows):
            observed[key] = sum(count(row[key]) for row in flows)
    if all(type(row.get("sse_abort")) is bool for row in flows):
        observed["sse_aborts"] = sum(row["sse_abort"] for row in flows)


def _actions(failures: Row, reads: Row) -> list[str]:
    actions = [
        f"Compare state and failure evidence at {item['first']} and {item['last']} before retrying"
        for item in failures["findings"]
        if not item["recovered_at"]
    ]
    actions.extend(
        f"Review edits from {item['first']} to {item['last']}. The same tests still failed"
        for item in failures.get("edit_cycles", {}).get("findings", [])
        if not item["recovered_at"]
    )
    actions.extend(
        f"Reuse unchanged context or narrow the read at {item['last']} ({item['resource']})"
        for item in reads["resources"]
    )
    return actions[:3]


def analyze(args: argparse.Namespace) -> Row:
    flows, flow_limit = load(args.events)
    tools, tool_limit = load(args.tools)
    summaries, _ = load(args.stats, single=True)
    stats = summaries[0] if summaries else {}
    limited = flow_limit or tool_limit
    require(not limited or bool(args.session))
    flows, tools = _scope(args, flows, tools, stats)
    events, gaps = replay(tools)
    if limited:
        gaps.append("Input limit reached, results cover the loaded prefix only")
    failures = dead_ends(events, args.threshold, args.window_seconds)
    reads = repeated_reads(events)
    report: Row = {
        "schema_version": 1,
        "scope": "single session",
        "missing_evidence": gaps,
    }
    if args.command == "retrospective":
        report["observed"] = _observed(flows, stats, gaps, events)
        report["next_actions"] = _actions(failures, reads)
        gaps.append("Task completion and goals are unverified")
    if args.command != "token-waste":
        report["dead_ends"] = failures
    if args.command != "dead-ends":
        report["repeated_reads"] = reads
        report["limits"] = (
            "Candidate repeat volume only. Useful repeats, caching and compression affect actual costs."
        )
    for section in ("dead_ends", "repeated_reads"):
        if reason := report.get(section, {}).get("reason"):
            gaps.append(reason)
    report["partial"] = bool(gaps)
    return report


def _markdown(value: object, indent: str = "") -> list[str]:
    lines = []
    if isinstance(value, dict):
        for key, item in sorted(value.items()):
            title = key.replace("_", " ")
            if isinstance(item, (list, dict)) and item:
                lines.append(f"{indent}- **{title}**")
                lines.extend(_markdown(item, indent + "  "))
            else:
                display = "unknown" if item is None else "none" if item == [] else item
                lines.append(f"{indent}- **{title}** = {display}")
    elif isinstance(value, list):
        for index, entry in enumerate(value, 1):
            if isinstance(entry, dict):
                lines.append(f"{indent}- #{index}")
                lines.extend(_markdown(entry, indent + "  "))
            else:
                lines.append(f"{indent}- {entry}")
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = _options(argv)
        report = analyze(args)
        body = (
            json.dumps(report, indent=2, sort_keys=True)
            if args.format == "json"
            else "\n".join(["# Session analysis", "", *_markdown(report)])
        )
        if args.output:
            with local(args.output).open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(body + "\n")
        else:
            print(body)
        return 0
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        print(
            "Invalid evidence or ambiguous session. Check schema and scope.",
            file=sys.stderr,
        )
        return 2
    except OSError:
        print("Unable to read input or create output.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

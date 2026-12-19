"""Conservative behavioral findings from validated ordered completions."""

from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime

from .session_schema import Row


@dataclass
class _Attempts:
    signature: tuple[str, str]
    times: deque[tuple[datetime, str]] = field(default_factory=deque)
    finding: Row | None = None

    def add(
        self, event: Row, threshold: int, seconds: int, findings: list[Row]
    ) -> None:
        now = event["completed_at"]
        if self.times and (now - self.times[-1][0]).total_seconds() > seconds:
            self.times.clear()
            self.finding = None
        self.times.append((now, event["label"]))
        while (now - self.times[0][0]).total_seconds() > seconds:
            self.times.popleft()
        if self.finding is None and len(self.times) >= threshold:
            self.finding = {
                "first": self.times[0][1],
                "attempts": threshold - 1,
                "recovered_at": None,
            }
            findings.append(self.finding)
        if self.finding is not None:
            self.finding.update(
                last=event["label"], attempts=self.finding["attempts"] + 1
            )


def _excluded(event: Row) -> bool:
    if (
        event["tool_family"] == "read"
        and "operation_id" not in event
        and event["outcome"] == "success"
    ):
        return True
    return event.get("retry_kind") == "automatic" or event.get("purpose") in (
        "polling",
        "flaky_probe",
    )


def _attempt(
    event: Row,
    active: dict[str, _Attempts],
    findings: list[Row],
    threshold: int,
    seconds: int,
) -> bool:
    op = event.get("operation_id")
    if not op:
        active.clear()
        return False
    previous = active.pop(op, None)
    if event["outcome"] == "success":
        if previous and previous.finding:
            previous.finding["recovered_at"] = event["label"]
        return True
    if event["outcome"] != "failure" or not all(
        k in event for k in ("failure_id", "state_id", "completed_at")
    ):
        return False
    signature = (event["failure_id"], event["state_id"])
    if previous is None or previous.signature != signature:
        previous = _Attempts(signature)
    previous.add(event, threshold, seconds, findings)
    active[op] = previous
    return True


def _verified_check(event: Row) -> bool:
    return (
        event["tool_family"] == "test"
        and event["outcome"] in ("success", "failure")
        and all(
            event.get(k)
            for k in ("operation_id", "state_id", "suite_id", "progress_id")
        )
        and not _excluded(event)
    )


def _edit_batch(event: Row, resources: set[str]) -> bool:
    """Only verified edits and successful reads may separate comparable checks."""
    if event["outcome"] != "success":
        return False
    if event["tool_family"] == "read":
        return True
    if event["tool_family"] == "edit" and event.get("resource_id"):
        resources.add(event["resource_id"])
        return True
    return False


def _discontinuity(event: Row, last: datetime | None) -> bool:
    now = event.get("completed_at")
    return bool(event.get("gap") or now is None or (last and now < last))


def _edited_checks(
    events: list[Row], seconds: int
) -> Iterator[tuple[Row, Row, set[str]]]:
    previous: Row | None = None
    last = None
    resources: set[str] = set()
    for event in events:
        now = event.get("completed_at")
        if _discontinuity(event, last):
            previous = None
            resources = set()
        last = now
        if now is None or _edit_batch(event, resources):
            continue
        check = event if _verified_check(event) else None
        if previous and check and resources and _comparable(previous, check, seconds):
            yield previous, check, resources
        previous, resources = check, set()


def _comparable(before: Row, after: Row, seconds: int) -> bool:
    return (
        before["outcome"] == "failure"
        and before["operation_id"] == after["operation_id"]
        and before["suite_id"] == after["suite_id"]
        and before["state_id"] != after["state_id"]
        and (after["completed_at"] - before["completed_at"]).total_seconds() <= seconds
    )


@dataclass
class _EditRun:
    targets: set[str]
    checks: deque[Row]
    finding: Row | None = None

    def add(
        self, check: Row, threshold: int, seconds: int, findings: list[Row]
    ) -> None:
        self.checks.append(check)
        while (
            check["completed_at"] - self.checks[0]["completed_at"]
        ).total_seconds() > seconds:
            self.checks.popleft()
        if self.finding is None and len(self.checks) >= threshold:
            self.finding = {
                "first": self.checks[0]["label"],
                "checks": threshold - 1,
                "resources": len(self.targets),
                "recovered_at": None,
            }
            findings.append(self.finding)
        if self.finding:
            self.finding.update(last=check["label"], checks=self.finding["checks"] + 1)


def _edit_cycles(events: list[Row], threshold: int, seconds: int) -> Row:
    """Count repeated edit batches only while the complete test outcomes are unchanged."""
    findings: list[Row] = []
    run: _EditRun | None = None
    comparisons = 0
    for before, after, edited in _edited_checks(events, seconds):
        comparisons += 1
        if run and run.checks[-1] is not before:
            run = None
        if after["outcome"] == "success":
            if run and run.finding:
                run.finding["recovered_at"] = after["label"]
            run = None
            continue
        if before["progress_id"] != after["progress_id"]:
            run = None
            continue
        if not run or run.targets != edited:
            run = _EditRun(edited, deque([before]))
        run.add(after, threshold, seconds, findings)
    return {
        "available": bool(comparisons),
        "comparisons": comparisons,
        "threshold": threshold,
        "findings": findings,
    }


def _repeated_failures(events: list[Row], threshold: int, seconds: int) -> Row:
    findings: list[Row] = []
    active: dict[str, _Attempts] = {}
    supported = missing = 0
    last = None
    for event in events:
        if event.get("gap"):
            active.clear()
            last = None
        if _excluded(event):
            continue
        now = event.get("completed_at")
        if now is not None:
            if last and now < last:
                active.clear()
                missing += 1
            last = now
        if _attempt(event, active, findings, threshold, seconds):
            supported += 1
        else:
            missing += 1
    return {
        "available": bool(supported),
        "threshold": threshold,
        "window_seconds": seconds,
        "findings": findings,
        "incomplete": missing,
        "reason": None
        if supported and not missing
        else "Need ordered attempts with operation, failure, state and UTC time",
    }


def dead_ends(events: list[Row], threshold: int, seconds: int) -> Row:
    result = _repeated_failures(events, threshold, seconds)
    if any("progress_id" in event for event in events):
        result["edit_cycles"] = _edit_cycles(events, max(3, threshold), seconds)
        if not result["edit_cycles"]["available"] and not result["reason"]:
            result["reason"] = "Need comparable suite results separated by verified edits"
    return result


def _volume(group: Row, event: Row) -> None:
    group["repeats"] += 1
    group["last"] = event["label"]
    source = event.get("token_source")
    if source:
        key = source + "_tokens"
        group[key] = (group[key] or 0) + event["output_tokens"]
    elif "output_bytes" in event:
        group["bytes_only"] = (group["bytes_only"] or 0) + event["output_bytes"]
    else:
        group["unsized"] += 1


def _group(label: str) -> Row:
    return {
        "resource": label,
        "repeats": 0,
        "measured_tokens": None,
        "estimated_tokens": None,
        "bytes_only": None,
        "unsized": 0,
    }


def _baseline(
    event: Row, revisions: dict[str, str], spans: dict[str, dict[str, str]]
) -> str | None:
    resource = event["resource_id"]
    revision = event["revision_id"]
    if revisions.get(resource) != revision:
        revisions[resource] = revision
        spans[resource] = {}
    ranges = spans[resource]
    first = ranges.get(event["range_id"])
    ranges.setdefault(event["range_id"], event["label"])
    return first


def _eligible(event: Row) -> bool:
    return (
        event["tool_family"] == "read"
        and event["outcome"] == "success"
        and event.get("purpose") != "verification"
    )


def _complete(event: Row) -> bool:
    return all(
        key in event for key in ("resource_id", "revision_id", "range_id", "context_id")
    )


def repeated_reads(events: list[Row]) -> Row:
    groups: dict[str, Row] = {}
    totals = _group("all")
    revisions: dict[str, str] = {}
    spans: dict[str, dict[str, str]] = {}
    context = None
    counts: Counter[str] = Counter()
    for event in events:
        if event.get("gap") or event.get("context_id", context) != context:
            revisions.clear()
            spans.clear()
        context = event.get("context_id", context)
        if not _eligible(event):
            continue
        if not _complete(event):
            revisions.clear()
            spans.clear()
            counts["missing"] += 1
            continue
        counts["eligible"] += 1
        if first := _baseline(event, revisions, spans):
            group = groups.setdefault(
                event["resource_id"], _group(f"R{len(groups) + 1}")
            )
            group.setdefault("baseline", first)
            _volume(group, event)
            _volume(totals, event)
    return _summary(groups, totals, counts)


def _summary(groups: dict[str, Row], totals: Row, counts: Counter[str]) -> Row:
    ranked = sorted(
        groups.values(),
        key=lambda g: (
            g["measured_tokens"] or 0,
            g["estimated_tokens"] or 0,
            g["bytes_only"] or 0,
            g["repeats"],
        ),
        reverse=True,
    )
    return {
        "available": bool(counts["eligible"]),
        "eligible_reads": counts["eligible"],
        "candidate_repeat_volume": totals if counts["eligible"] else None,
        "resources": ranked,
        "incomplete": counts["missing"],
        "reason": None
        if counts["eligible"] and not counts["missing"]
        else "Need successful reads with resource, revision, range and context",
    }

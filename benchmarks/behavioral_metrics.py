"""Conservative behavioral findings from validated ordered completions."""

from collections import Counter, deque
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


def dead_ends(events: list[Row], threshold: int, seconds: int) -> Row:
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

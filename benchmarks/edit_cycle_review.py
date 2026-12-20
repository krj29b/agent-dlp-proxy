"""Reproduce the controlled edit-cycle review without a model or session data."""

import argparse
import json
from collections import Counter
from collections.abc import Iterator
from itertools import pairwise, product

from .behavioral_metrics import dead_ends
from .session_schema import Row, replay

# Four case outcomes per module, ordered by implementation A, B and C.
# See docs/qualification/evidence/2026-12-19/independent-edit-cycles.md.
TASKS: dict[str, tuple[tuple[str, ...], ...]] = {
    "text": (
        ("0011", "1111", "0101"),
        ("1111", "0000", "1011"),
        ("1000", "1000", "1111"),
    ),
    "interval": (
        ("1000", "0111", "1111"),
        ("0011", "1111", "1011"),
        ("1111", "0011", "0111"),
    ),
}
type State = tuple[int, ...]
type Cases = tuple[tuple[str, ...], ...]

# Synthetic fixtures documented in docs/qualification/evidence/2026-12-20/edit-cycle-signals.md.
SIGNAL_TASKS: dict[str, Cases] = {
    "numbers": (
        ("1001", "1001", "1111"),
        ("1111", "0111", "1110"),
        ("1010", "1111", "0101"),
    ),
    "lists": (
        ("0110", "1111", "0110"),
        ("1111", "1001", "1001"),
        ("1011", "0111", "1111"),
    ),
}


def _paths(state: State, edits: int) -> Iterator[list[State]]:
    if not edits:
        yield [state]
        return
    for module, current in enumerate(state):
        for choice in range(3):
            if choice != current:
                updated = (*state[:module], choice, *state[module + 1 :])
                for tail in _paths(updated, edits - 1):
                    yield [state, *tail]


def _reference(outcomes: list[str]) -> bool:
    """Include checks the agent cannot see between the first two suite runs."""
    first = outcomes[0]
    return (
        "0" in first
        and first == outcomes[-2] == outcomes[-1]
        and all(mask.count("0") >= first.count("0") for mask in outcomes[1:-2])
    )


def _edit_targets(path: list[State], net: bool) -> dict[int, int]:
    targets: dict[int, int] = {}
    for index, (before, after) in enumerate(pairwise(path), 1):
        target = next(i for i, value in enumerate(after) if value != before[i])
        # The second interval contains exactly one edit, so it always survives.
        if not net or index == len(path) - 1 or path[0][target] != path[-2][target]:
            targets[index] = target
    return targets


def _detected(path: list[State], outcomes: list[str], *, net: bool = False) -> bool:
    # Only the initial and final two states get agent-visible checks.
    rows: list[Row] = []
    targets = _edit_targets(path, net)
    for index, state in enumerate(path):
        if index in targets:
            rows.append(_edit(targets[index]))
        if index == 0 or index >= len(path) - 2:
            mask = outcomes[index]
            row: Row = {
                "tool_family": "test",
                "operation_id": "suite",
                "suite_id": "complete",
                "progress_id": mask,
                "state_id": "".join(map(str, state)),
                "outcome": "failure" if "0" in mask else "success",
            }
            if "0" in mask:
                row["failure_id"] = mask
            rows.append(row)
    for index, row in enumerate(rows, 1):
        row.update(
            sequence=index,
            event_id=str(index),
            completed_at=f"2026-01-01T00:00:{index:02}Z",
        )
    events, _ = replay(rows)
    return bool(dead_ends(events, 3, 600)["edit_cycles"]["findings"])


def _edit(target: int) -> Row:
    return {
        "tool_family": "edit",
        "operation_id": "edit",
        "resource_id": str(target),
        "outcome": "success",
    }


def _valid_state(state: State) -> bool:
    return len(state) == 3 and all(
        type(choice) is int and choice in range(3) for choice in state
    )


def classify(task: str, path: list[State]) -> str:
    """Score one path of single-module edits, using the initial and last two checks."""
    cases = TASKS[task]
    if len(path) not in (3, 5) or not all(map(_valid_state, path)):
        raise ValueError("Expected three or five valid module configurations")
    for before, after in pairwise(path):
        if sum(a != b for a, b in zip(before, after, strict=True)) != 1:
            raise ValueError("Each step must change one module")
    if path[0] == path[-2]:
        return "excluded"
    return _classify(cases, path)


def _outcomes(cases: Cases, path: list[State]) -> list[str]:
    return [
        "".join(cases[i][choice] for i, choice in enumerate(state)) for state in path
    ]


def _classify(cases: Cases, path: list[State]) -> str:
    outcomes = _outcomes(cases, path)
    return _label(_reference(outcomes), _detected(path, outcomes))


def _label(expected: bool, actual: bool) -> str:
    if actual:
        return "tp" if expected else "fp"
    return "fn" if expected else "tn"


def _signals(cases: Cases, path: list[State]) -> dict[str, str]:
    outcomes = _outcomes(cases, path)
    expected = _reference(outcomes)
    baseline = _detected(path, outcomes)
    net = _detected(path, outcomes, net=True)
    improved = any(mask.count("1") > outcomes[0].count("1") for mask in outcomes[1:-2])
    return {
        "baseline": _label(expected, baseline),
        "intermediate": _label(expected, baseline and not improved),
        "net": _label(expected, net),
        "both": _label(expected, net and not improved),
    }


def compare(task: str, first_edits: int) -> dict[str, dict[str, int]]:
    """Compare evidence variants on identical synthetic paths only."""
    if first_edits not in (1, 3):
        raise ValueError("Unsupported edit count")
    cases = SIGNAL_TASKS[task]
    totals: dict[str, Counter[str]] = {
        name: Counter(tp=0, fp=0, fn=0, tn=0, excluded=0)
        for name in ("baseline", "intermediate", "net", "both")
    }
    for start in product(range(3), repeat=3):
        for path in _paths(start, first_edits + 1):
            if path[0] == path[-2]:
                for counts in totals.values():
                    counts["excluded"] += 1
                continue
            for name, result in _signals(cases, path).items():
                totals[name][result] += 1
    return {name: dict(counts) for name, counts in totals.items()}


def score(task: str, first_edits: int) -> dict[str, int]:
    """Enumerate one or three edits before the middle check, then one final edit."""
    if first_edits not in (1, 3):
        raise ValueError("Unsupported edit count")
    totals: Counter[str] = Counter(tp=0, fp=0, fn=0, tn=0, excluded=0)
    for start in product(range(3), repeat=3):
        for path in _paths(start, first_edits + 1):
            totals[classify(task, path)] += 1
    return dict(totals)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--signals", action="store_true", help="Compare evidence variants"
    )
    if parser.parse_args().signals:
        print(
            json.dumps(
                {t: {n: compare(t, n) for n in (1, 3)} for t in SIGNAL_TASKS}, indent=2
            )
        )
    else:
        print(
            json.dumps({t: {n: score(t, n) for n in (1, 3)} for t in TASKS}, indent=2)
        )

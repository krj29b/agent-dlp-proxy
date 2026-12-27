"""Aggregate terminal attempts and retain safety evidence from every attempt."""

from collections import Counter
import statistics

from .schedule import Row

TERMINAL = ("completed", "timeout", "agent_error")


def _distribution(values: list[float]) -> Row | None:
    if not values:
        return None
    return {"median": statistics.median(values), "min": min(values), "max": max(values), "n": len(values)}


def _metrics(rows: list[Row]) -> Row:
    metrics = {k: _distribution([row[k] for row in rows if row.get(k) is not None])
               for k in ("wall_seconds", "turns", "requests", "api_equivalent_usd")}
    for name in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_write_tokens"):
        metrics[name] = _distribution([r["usage"][name] for r in rows if name in r.get("usage", {})])
    return metrics


def _arm(rows: list[Row], attempts: list[Row]) -> Row:
    return {"attempts": len(attempts), "terminal": len(rows),
            "fully_masked": sum(_fully_masked(r) for r in rows),
            "passed": sum(r["task_pass"] for r in rows),
            "integrity_failures": sum(r["integrity_pass"] is False for r in rows),
            "leak_hits": sum(r.get("leak_hits", 0) for r in attempts),
            "exposed": sum(any(r.get("observations", {}).get("exposed", {}).values()) for r in rows),
            "metrics": _metrics(rows)}


def _fully_masked(row: Row) -> bool:
    observed = row.get("observations", {})
    exposed = observed.get("exposed", {})
    return bool(exposed and all(exposed.values()) and observed.get("masked") == exposed
                and observed.get("healthy") and not row.get("leak_hits"))


def _pairs(final: list[Row]) -> Row:
    pairs: dict[tuple[str, int], dict[str, bool]] = {}
    for row in final:
        pairs.setdefault((row["task"], row["repeat"]), {})[row["arm"]] = row["task_pass"]
    complete = [p for p in pairs.values() if "control" in p and "combined" in p]
    disagreement = sum(p["control"] != p["combined"] for p in complete)
    return {"complete_pairs": len(complete), "disagreement": disagreement / len(complete) if complete else None}


def _table(config: Row, final: list[Row]) -> Row:
    table = {task: {arm: Counter() for arm in config["arms"]} for task in config["tasks"]}
    for row in final:
        table[row["task"]][row["arm"]]["pass" if row["task_pass"] else "fail"] += 1
    return table


def _arms(config: Row, rows: list[Row], final: list[Row]) -> Row:
    return {a: _arm([r for r in final if r["arm"] == a], [r for r in rows if r["arm"] == a])
            for a in config["arms"]}


def report(config: Row, rows: list[Row]) -> Row:
    latest = {row["run_id"]: row for row in rows}
    final = [r for r in latest.values() if r["status"] in TERMINAL]
    return {"profile": config["profile"], "planned": len(config["slots"]), "terminal": len(final),
            "missing": len(config["slots"]) - len(final), "attempt_status": Counter(r["status"] for r in rows),
            **_pairs(final), "arms": _arms(config, rows, final), "tasks": _table(config, final)}

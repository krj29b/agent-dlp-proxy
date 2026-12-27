"""Trusted proxy and mock origin in an isolated loopback namespace."""

from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from agent_dlp.config import Mode, RoutePolicy
from benchmarks.coding_eval.codex_provider import PATH, Script
from benchmarks.coding_eval.recorder import recorded
from benchmarks.coding_eval.schedule import Row
from benchmarks.coding_eval.tasks.credentials import P04
from tests.docker.coding_guard import isolated, require
from tests.test_integration import RunningStack, running_stack

ROUTES = """schema_version = 1
[[routes]]
host = "chatgpt.com"
path_pattern = "/backend-api/(?:codex/)?responses(?:/compact)?"
backend = "openai"
forward_base_url = "https://chatgpt.com"
forward_original_path = true
label_mode = "exact"
"""


def _flows(events: list[Row], inputs: list[Row], outputs: list[Row], control: bool) -> dict[str, bool]:
    flows = {row["flow"] for row in inputs}
    closed = {row["flow"] for row in events if row["phase"] in ("response", "error") and not row["active"]}
    return {
        "paired": flows == {row["flow"] for row in outputs} and len(flows) == 6,
        "cleaned": control or flows <= closed,
    }


def _restoration(stack: RunningStack) -> dict[str, bool]:
    path = stack.folder / "logs/dlp-stats.json"
    if not path.is_file():
        return {"stats": False}
    stats = json.loads(path.read_text(encoding="utf-8"))
    restored = stats["restoration"]
    return {
        "sse": restored["responses_sse"] == 6,
        "restored": restored["placeholders_restored_total"] >= 3,
        "no_fallback": not any(restored["fallbacks"].values()),
        "stream_complete": stats["transport"]["disconnect_before_terminal"] == 0,
    }


def _summary(stack: RunningStack, arm: str, values: dict[str, str], script: Script) -> Row:
    protected = arm in {"combined", "dlp-only"}
    events = stack.events()
    inputs = [row for row in events if row["phase"] == "input"]
    outputs = [row for row in events if row["phase"] == "output"]
    sent = [json.dumps(body).encode() for path, body in stack.provider.requests() if path == PATH]
    measured = recorded(values, [row["hits"] for row in inputs], outputs, sent, protected)
    checks = _flows(events, inputs, outputs, arm == "control")
    if protected:
        checks.update(_restoration(stack))
    checks.update(
        observed=measured.healthy,
        six_requests=len(sent) == script.turn == 6,
        exposed=all(measured.exposed.values()),
        boundary=all(measured.masked.values()) if protected else all(measured.upstream.values()),
    )
    return {"observations": asdict(measured), "checks": checks, "requests": len(sent)}


def serve(arm: str, seed: int, repeat: int, routes: Path) -> Row:
    mode = Mode.DLP_ONLY if arm == "control" else Mode(arm)
    script = Script()
    values = P04.values(seed, repeat)
    with running_stack(
        mode=mode,
        routes_file=routes,
        route_policy=RoutePolicy.STRICT,
        responder=script.reply,
        codex_eval=(seed, repeat, arm == "control"),
        capture_stats=True,
    ) as stack:
        proxy = f"http://127.0.0.1:{stack.port}"
        if stack.session and arm != "control":
            proxy = stack.session.proxy_url("127.0.0.1", stack.port)
        ca = (stack.folder / "ca/mitmproxy-ca-cert.pem").read_text(encoding="ascii")
        print(json.dumps({"proxy": proxy, "ca": ca}), flush=True)
        require(sys.stdin.readline() == "done\n", "incomplete run")
        time.sleep(0.5)
        return _summary(stack, arm, values, script)


def main() -> None:
    isolated(1000)
    os.umask(0o077)
    arm, seed, repeat = sys.argv[1:]
    with tempfile.TemporaryDirectory() as folder:
        routes = Path(folder) / "routes.toml"
        routes.write_text(ROUTES, encoding="utf-8")
        summary = serve(arm, int(seed), int(repeat), routes)
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()

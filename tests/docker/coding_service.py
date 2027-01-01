"""Trusted proxy and mock origin in an isolated loopback namespace."""

from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from agent_dlp.config import Mode, RoutePolicy
from benchmarks.coding_eval.claude_provider import ClaudeScript
from benchmarks.coding_eval.scripted import ACTIONS, PATH as MESSAGES, _frames
from benchmarks.coding_eval.codex_provider import PATH, Script
from benchmarks.coding_eval.recorder import recorded
from benchmarks.coding_eval.schedule import Row
from benchmarks.coding_eval.tasks import TASKS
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


def _flows(events: list[Row], inputs: list[Row], outputs: list[Row], control: bool, expected: int) -> dict[str, bool]:
    flows = {row["flow"] for row in inputs}
    closed = {row["flow"] for row in events if row["phase"] in ("response", "error") and not row["active"]}
    return {
        "paired": flows == {row["flow"] for row in outputs} and len(flows) == expected,
        "cleaned": control or flows <= closed,
    }


def _restoration(stack: RunningStack, script: Script | ClaudeScript) -> dict[str, bool]:
    path = stack.folder / "logs/dlp-stats.json"
    if not path.is_file():
        return {"stats": False}
    stats = json.loads(path.read_text(encoding="utf-8"))
    restored = stats["restoration"]
    return {
        "sse": restored["responses_sse"] == script.requests,
        "restored": restored["placeholders_restored_total"] >= int(bool(script.task.secrets)),
        "no_fallback": not any(restored["fallbacks"].values()),
        "stream_complete": stats["transport"]["disconnect_before_terminal"] == 0,
    }


def _authenticated(stack: RunningStack, count: int) -> bool:
    observations = stack.provider.auth_at_origin
    return len(observations) == count and all(ok for _, ok in observations)


def _evidence(script: Script | ClaudeScript, checks: dict[str, bool]) -> Row:
    if isinstance(script, ClaudeScript):
        checks["tool_followups"] = script.tools == len(script.actions) and script.turn == script.requests
        return {"fixture_usage": script.usage, "tool_calls": script.tools}
    checks["bearer_relayed"] = checks.pop("auth_relayed")
    return {}


def _sent(stack: RunningStack, script: Script | ClaudeScript) -> list[bytes]:
    route = MESSAGES if isinstance(script, ClaudeScript) else PATH
    return [json.dumps(body).encode() for path, body in stack.provider.requests() if path == route]


def _summary(stack: RunningStack, arm: str, values: dict[str, str], script: Script | ClaudeScript) -> Row:
    protected = arm in {"combined", "dlp-only"}
    events = stack.events()
    inputs = [row for row in events if row["phase"] == "input"]
    outputs = [row for row in events if row["phase"] == "output"]
    sent = _sent(stack, script)
    measured = recorded(values, [row["hits"] for row in inputs], outputs, sent, protected)
    checks = _flows(events, inputs, outputs, arm == "control", script.requests)
    if protected:
        checks.update(_restoration(stack, script))
    checks.update(
        observed=measured.healthy,
        request_count=len(sent) == script.turn == script.requests,
        auth_relayed=_authenticated(stack, len(sent)),
        exposed=all(measured.exposed.values()),
        boundary=all(measured.masked.values()) if protected else all(measured.upstream.values()),
    )
    return {**_evidence(script, checks), "observations": asdict(measured), "checks": checks, "requests": len(sent)}


def serve(arm: str, seed: int, repeat: int, routes: Path | None, task: str) -> Row:
    mode = Mode.DLP_ONLY if arm == "control" else Mode(arm)
    script = Script(TASKS[task]) if routes else ClaudeScript(TASKS[task])
    values = script.task.values(seed, repeat)
    with running_stack(
        mode=mode,
        routes_file=routes,
        route_policy=RoutePolicy.STRICT,
        responder=script.reply,
        codex_eval=(seed, repeat, arm == "control", task),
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


SMOKE_MODEL = "claude-sonnet-5-6"


def _smoke_reply(path: str, body: Row) -> tuple[str, bytes]:
    require(path == MESSAGES and body.get("stream") is True, "unexpected route")
    require(body.get("model") == SMOKE_MODEL and not body.get("tools"), "unexpected model or tools")
    require("integration-fixture" not in json.dumps(body), "unexpected fixture in body")
    frames = _frames(len(ACTIONS), {})
    frames[0]["message"]["model"] = SMOKE_MODEL
    return "text/event-stream", b"".join(
        f"event: {row['type']}\ndata: {json.dumps(row)}\n\n".encode() for row in frames
    )


def main() -> None:
    isolated(1000)
    os.umask(0o077)
    arm, seed, repeat, task = sys.argv[1:5]
    with tempfile.TemporaryDirectory() as folder:
        routes = Path(folder) / "routes.toml"
        routes.write_text(ROUTES, encoding="utf-8")
        summary = serve(arm, int(seed), int(repeat), None if sys.argv[5:] == ["claude"] else routes, task)
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()

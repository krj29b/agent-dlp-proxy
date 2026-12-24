"""Run a real OpenCode client against scripted Responses events on loopback."""

from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
from threading import Thread
from typing import Any

from agent_dlp.config import Mode, RoutePolicy
from benchmarks.protocol_fixtures import Frame, encode_stream
from tests import test_integration as fixture
from tests.docker.native_probe import require, verify_isolation

MODEL = "gpt-4.1-mini"
PROMPTS = ("Read note.txt once and return the value.", "SECOND_CHECK repeat the value.")


def stream(number: int, item: dict[str, Any]) -> bytes:
    frames: list[Frame] = []

    def emit(kind: str, **fields: Any) -> None:
        name = "response." + kind
        frames.append((name, {"type": name, "sequence_number": len(frames), **fields}))

    response = {"id": f"resp_{number}", "object": "response", "model": MODEL, "created_at": 1,
                "usage": {"input_tokens": 50, "output_tokens": 10, "total_tokens": 60}}
    emit("created", response={**response, "status": "in_progress", "output": []})
    slot = {"item_id": item["id"], "output_index": 0}
    if item["type"] == "function_call":
        emit("output_item.added", output_index=0, item={**item, "arguments": ""})
        emit("function_call_arguments.delta", **slot, delta=item["arguments"])
        emit("function_call_arguments.done", **slot, arguments=item["arguments"])
    else:
        part = item["content"][0]
        emit("output_item.added", output_index=0, item={**item, "content": []})
        emit("content_part.added", **slot, content_index=0, part={**part, "text": ""})
        emit("output_text.delta", **slot, content_index=0, delta=part["text"])
        emit("output_text.done", **slot, content_index=0, text=part["text"])
        emit("content_part.done", **slot, content_index=0, part=part)
    emit("output_item.done", output_index=0, item=item)
    emit("completed", response={**response, "status": "completed", "output": [item]})
    return encode_stream(frames)


def tool_result(body: dict[str, Any]) -> str:
    return json.dumps([entry.get("output") for entry in body["input"]
                       if entry.get("type") == "function_call_output" and entry.get("call_id") == "call_1"])


class Script:
    """Only echo a value that actually arrived in the read tool result."""

    def __init__(self, note: Path, protected: bool) -> None:
        self.note = note
        self.protected = protected
        self.checks: list[bool] = []

    def reply(self, path: str, body: dict[str, Any]) -> tuple[str, bytes]:
        number = len(self.checks) + 1
        self.checks.append(False)
        valid = path == "/v1/responses" and body.get("stream") is True and body.get("model") == MODEL
        valid &= ("SECOND_CHECK" in json.dumps(body["input"])) == (number == 3)
        valid &= (fixture.CANARY in json.dumps(body)) == (number > 1 and not self.protected)
        if number == 1:
            item = {"type": "function_call", "name": "read", "call_id": "call_1", "id": "fc_1",
                    "arguments": json.dumps({"path": str(self.note)})}
        else:
            result = tool_result(body)
            token = fixture.PLACEHOLDER.search(result)
            valid &= bool(token) if self.protected else fixture.CANARY in result
            value = token.group() if token else fixture.CANARY if fixture.CANARY in result else "missing"
            text = ("FIRST " if number == 2 else "FINAL ") + value
            item = {"type": "message", "id": f"msg_{number}", "role": "assistant",
                    "content": [{"type": "output_text", "text": text, "annotations": []}]}
        self.checks[number - 1] = valid
        return "text/event-stream", stream(number, item)


def client_turn(work: Path, env: dict[str, str], turn: int) -> str:
    resume = ["--continue"] if turn else []
    result = subprocess.run(  # noqa: S603
        ["/usr/local/bin/opencode", "--standalone", "run", "--model", "openai/" + MODEL,
         "--format", "json", "--title", "Synthetic check", *resume, PROMPTS[turn]],
        cwd=work, env=env, timeout=40, capture_output=True,
    )
    require(result.returncode == 0, "OpenCode failed")
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    require(all(row["type"] != "error" for row in rows), "OpenCode error event")
    sessions = {row["sessionID"] for row in rows if row.get("sessionID")}
    require(len(sessions) == 1, "Missing or inconsistent client session")
    check_answer(rows, turn)
    return sessions.pop()


def check_answer(rows: list[dict[str, Any]], turn: int) -> None:
    tools = [row["part"]["tool"] for row in rows if row["type"] == "tool_use"]
    require(tools == ([] if turn else ["read"]), "Unexpected tool sequence")
    answers = [row["part"]["text"] for row in rows if row["type"] == "text"]
    require(answers == [("FINAL " if turn else "FIRST ") + fixture.CANARY], "Wrong restored answer")


def check_transport(services: fixture.RunningStack) -> None:
    stats = json.loads((services.folder / "logs/dlp-stats.json").read_text())
    transport, restoration = stats["transport"], stats["restoration"]
    require(stats["requests"] == restoration["responses_sse"] == 3, "Missing response or extra request")
    require(not any(restoration["fallbacks"].values()), "Restoration fallback")
    require(restoration["expected_mapping_misses_total"] == 0, "Mapping loss")
    require(transport["disconnect_before_terminal"] == 0, "Premature disconnect")
    errors = [event for event in services.events() if event["phase"] == "error"]
    require(len(errors) == transport["flow_errors"], "Unaccounted transport error")
    require(all(e["terminal"] and not e["active"] for e in errors), "Incomplete flow cleanup")
    require(transport["disconnect_after_terminal"] == len(errors), "Post-terminal count mismatch")
    print(f"post-terminal errors={len(errors)}", flush=True)


def exercise(mode: Mode | None, delay: float | None = None) -> None:
    print(f"mode={mode or 'direct'} chunk_end_delay={delay}", flush=True)
    with tempfile.TemporaryDirectory() as home, ExitStack() as stack:
        work = Path(home) / "work"
        work.mkdir()
        note = work / "note.txt"
        note.write_text(fixture.CANARY)
        script = Script(note, mode is not None)
        env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "OPENCODE_DISABLE_AUTOUPDATE": "1",
               "OPENCODE_DISABLE_MODELS_FETCH": "1", "NO_PROXY": "localhost,127.0.0.1"}
        services = None
        if mode is None:
            provider = stack.enter_context(fixture.MockProvider(quiet=True, responder=script.reply))
            Thread(target=provider.serve_forever, daemon=True).start()
            stack.callback(provider.shutdown)
            base = f"http://127.0.0.1:{provider.server_port}/v1"
        else:
            services = stack.enter_context(fixture.running_stack(
                mode=mode, route_policy=RoutePolicy.STRICT, responder=script.reply, capture_stats=True,
            ))
            services.provider.chunk_end_delay = delay
            if services.session is None:
                raise RuntimeError("Missing proxy session")
            proxy = services.session.proxy_url("127.0.0.1", services.port)
            ca = str(services.folder / "ca/mitmproxy-ca-cert.pem")
            env.update(HTTPS_PROXY=proxy, HTTP_PROXY=proxy, NODE_EXTRA_CA_CERTS=ca, SSL_CERT_FILE=ca)
            base = "https://api.openai.com/v1"
        model = {"name": "GPT 4.1 Mini", "limit": {"context": 128000, "output": 8000}}
        config = {"provider": {"openai": {"options": {"baseURL": base, "apiKey": "integration-fixture"},
                                          "models": {MODEL: model}}}, "permission": {"*": "deny", "read": "allow"}}
        (work / "opencode.json").write_text(json.dumps(config))
        first = client_turn(work, env, 0)
        require(client_turn(work, env, 1) == first, "Follow-up session changed")
        require(script.checks == [True] * 3, "Incorrect provider boundary or unexpected retry")
        if services:
            check_transport(services)


def main() -> None:
    verify_isolation()
    version = subprocess.check_output(["/usr/local/bin/opencode", "--version"], timeout=10, stderr=subprocess.DEVNULL)
    require(version.strip() == b"opencode v2.4.5", "Expected OpenCode 2.4.5")
    exercise(None)
    exercise(Mode.DLP_ONLY)
    exercise(Mode.COMBINED)
    for mode in (Mode.DLP_ONLY, Mode.COMBINED):
        exercise(mode, 0)
        exercise(mode, 1)
    print("OpenCode loopback checks passed")


if __name__ == "__main__":
    main()

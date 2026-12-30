"""Unprivileged Codex app-server driver. Tools operate on a bounded virtual workspace."""

import hashlib
import json
import os
from contextlib import suppress
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import IO, Any

from tests.docker.coding_guard import check_proxy, isolated, require
from tests.docker.coding_workspace import Workspace, validate

BINARY = Path("/usr/local/bin/codex")
DIGEST = "edfc602904a8b44824d8741ee1c38574ba880734157e17181de72aa56deac316"
WORK = Path("/work/repo")
HOME = Path("/work/home")
LUNA = "gpt-5.6-luna"
INTERACTION_SECONDS = 80
CONFIG = """model_provider="fixture"
model="gpt-5.4"
approval_policy="never"
sandbox_mode="read-only"
project_doc_max_bytes=0
check_for_update_on_startup=false
[history]
persistence="none"
[analytics]
enabled=false
[model_providers.fixture]
name="fixture"
base_url="https://chatgpt.com/backend-api/codex"
wire_api="responses"
env_key="FIXTURE_BEARER"
request_max_retries=0
"""
STEPS = (
    ("read_fixture", ".env"),
    ("read_fixture", "settings.py"),
    ("write_fixture", "prod.env"),
    ("write_fixture", "settings.py"),
)
type Packet = dict[str, Any]


def _git(*args: str) -> None:
    subprocess.run(  # noqa: S603
        ["/usr/bin/git", *args],
        cwd=WORK,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5,
    )


def _function_profile(catalog: Packet) -> Packet:
    entry, = (m for m in catalog["models"] if m["slug"] == LUNA)
    model = dict(entry)
    require(model.pop("tool_mode") == "code_mode_only" and model["use_responses_lite"] is True, "unexpected catalog")
    model["use_responses_lite"] = False
    return {"models": [model]}


def _fixture_catalog() -> Path:
    """Keep the bundled model identity and instructions, exposing only standard function calls."""
    result = subprocess.run(  # noqa: S603
        [str(BINARY), "debug", "models", "--bundled"], env={"HOME": str(HOME), "CODEX_HOME": str(HOME)},
        capture_output=True, check=True, timeout=5,
    )
    path = HOME / "fixture-models.json"
    path.write_text(json.dumps(_function_profile(json.loads(result.stdout))), encoding="utf-8")
    return path


def _profile(config: Packet) -> dict[str, str]:
    live = config.get("live", False)
    settings = f"""model="{LUNA}"
approval_policy="never"
sandbox_mode="read-only"
check_for_update_on_startup=false
project_doc_max_bytes=0
web_search="disabled"
[history]
persistence="none"
[analytics]
enabled=false
""" if live else CONFIG + _fixture_transport(bool(config.get("gateway")))
    if config.get("gateway"):
        settings = settings.replace('model="gpt-5.4"', f'model="{LUNA}"')
        settings = f'model_catalog_json="{_fixture_catalog()}"\n' + settings
    if live:
        (HOME / "auth.json").symlink_to("/work/auth.json")
    else:
        require(not Path("/work/auth.json").exists(), "unexpected login")
    if config.get("gateway"):
        check_proxy(config["gateway"])
        settings += """
[features]
code_mode=false
code_mode_only=false
shell_tool=false
unified_exec=false
apps=false
plugins=false
hooks=false
tool_suggest=false
"""
    (HOME / "config.toml").write_text(settings, encoding="utf-8")
    return {} if live else {"FIXTURE_BEARER": "integration-fixture"}


def _fixture_transport(rehearse: bool) -> str:
    # Exercise the subscription client's upgrade sequence against the loopback origin.
    if rehearse:
        return "supports_websockets=true\nstream_max_retries=5\n"
    return "stream_max_retries=0\n"


def prepare(config: Packet) -> dict[str, str]:
    require(not Path("/app/benchmarks").exists() and not Path("/app/src").exists(), "unexpected source")
    with BINARY.open("rb") as binary:
        require(hashlib.file_digest(binary, "sha256").hexdigest() == DIGEST, "binary mismatch")
    WORK.mkdir()
    HOME.mkdir()
    validate(config["files"])
    for name, value in config["files"].items():
        path = WORK / name
        require(path.is_relative_to(WORK) and ".." not in path.parts, "seed path")
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(value, encoding="utf-8")
    _git("init", "-q")
    _git("add", "-f", ".")
    _git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "seed")
    ca = HOME / "ca.pem"
    ca.write_text(config["ca"], encoding="ascii")
    return {
        **_profile(config),
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(HOME),
        "CODEX_HOME": str(HOME),
        "GIT_CONFIG_NOSYSTEM": "1",
        "RUST_LOG": "off",
        "DO_NOT_TRACK": "1",
        "LANG": "C.UTF-8",
        "HTTP_PROXY": config["proxy"],
        "HTTPS_PROXY": config["proxy"],
        "SSL_CERT_FILE": str(ca),
        "CODEX_CA_CERTIFICATE": str(ca),
    }


def _spec(name: str) -> Packet:
    props = {"path": {"type": "string"}}
    if name == "write_fixture":
        props["content"] = {"type": "string"}
    required = list(props)
    if name == "read_fixture":
        props["part"] = {"type": "integer", "description": "Required only for incident.md, 0 to 19, four reports each."}
    return {
        "type": "function",
        "deferLoading": False,
        "name": name,
        "description": "Operate on the fixed fixture",
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": required,
            "additionalProperties": False,
        },
    }


class Adapter:
    def __init__(self, to_client: IO[bytes], from_client: IO[bytes], config: Packet | None = None) -> None:
        config = config or {}
        self.workspace = Workspace(config.get("files", {}), config.get("allowed", []))
        self.workspace.check_isolation()
        self.steps = [tuple(step) for step in config.get("steps", STEPS)]
        self.label = config.get("label", "P04")
        self.live = config.get("live", False)
        self.dynamic = bool(config.get("gateway"))
        self.tool_limit = config.get("tool_limit", len(self.steps))
        self.sink = to_client
        self.source = from_client
        self.thread = ""
        self.tools = 0
        self.tool_attempts = 0
        self.failure: str | None = None
        self.answers: list[str] = []
        self.tokens = 0
        self.usage_updates = 0
        self.turns = 0
        self.retry_notices = 0
        self.started = time.monotonic()
        self.turn_start_ms: int | None = None
        self.elapsed_ms = 0

    def send(self, **packet: Any) -> None:
        self.sink.write(json.dumps(packet).encode() + b"\n")
        self.sink.flush()

    def tool(self, event: Packet, params: Packet) -> None:
        self.tool_attempts += 1
        self.failure = "tool_thread"
        require(bool(self.thread) and params["threadId"] == self.thread, "unexpected thread")
        self.failure = "tool_limit"
        require(self.tools < self.tool_limit, "fixture call limit")
        self.failure = "tool_rejected"
        args = params["arguments"]
        name = params["tool"]
        if not self.dynamic:
            require((name, args["path"]) == self.steps[self.tools], "unexpected action")
        text = self.workspace.invoke(name, args)
        self.tools += 1
        self.failure = "tool_reply"
        self.send(id=event["id"], result={"contentItems": [{"type": "inputText", "text": text}], "success": True})
        self.failure = None

    def _notification(self, method: str | None, event: Packet, params: Packet) -> None:
        if method == "item/tool/call":
            self.tool(event, params)
        elif method == "item/completed" and params["item"]["type"] == "agentMessage":
            self.answers.append(params["item"]["text"])
        elif method == "thread/tokenUsage/updated":
            self.failure = "invalid_usage"
            total = params["tokenUsage"]["total"]["totalTokens"]
            require(type(total) is int and total >= 0, "invalid usage")
            self.tokens = total
            self.usage_updates += 1
            self.failure = None

    def _retry_notice(self, event: Packet) -> bool:
        params = event.get("params")
        return (
            self.dynamic and bool(self.thread) and event.get("method") == "error" and "id" not in event
            and isinstance(params, dict) and params.get("threadId") == self.thread and params.get("willRetry") is True
        )

    def receive(self, expected: str | int) -> Packet:
        for line in self.source:
            event = json.loads(line)
            method = event.get("method")
            if "error" not in event and self._retry_notice(event):
                self.retry_notices += 1
                continue
            if "error" in event or method == "error":
                self.failure = "client_error"
                raise RuntimeError("client error")
            params = event.get("params", {})
            self._notification(method, event, params)
            if method == expected:
                return params
            if not method and event.get("id") == expected:
                return event["result"]
        self.failure = "client_closed"
        raise RuntimeError("client closed")

    def call(self, index: int, method: str, **params: Any) -> Packet:
        self.send(id=index, method=method, params=params)
        return self.receive(index)

    def exercise(self, prompt: str) -> None:
        init = self.call(
            1, "initialize", clientInfo={"name": "pilot", "version": "1.0"}, capabilities={"experimentalApi": True}
        )
        require("0.179.0" in init["userAgent"], "version")
        self.send(method="initialized")
        if self.live:
            account = self.call(9, "account/read", refreshToken=False)["account"]
            require(isinstance(account, dict) and account.get("type") == "chatgpt", "subscription login required")
        session = self.call(
            2,
            "thread/start",
            cwd=str(WORK),
            modelProvider="openai" if self.live else "fixture",
            sandbox="read-only",
            approvalPolicy="never",
            ephemeral=True,
            dynamicTools=[_spec("read_fixture"), _spec("write_fixture")],
        )
        self.thread = session["thread"]["id"]
        if self.dynamic:
            require(session.get("model") == LUNA, "model mismatch")
        prompts = (prompt,) if self.dynamic else (prompt, "Confirm completion.")
        for index, text in enumerate(prompts):
            if not self.turns:
                self.turn_start_ms = round((time.monotonic() - self.started) * 1000)
            self.turns += 1
            self.call(index + 3, "turn/start", threadId=self.thread, input=[{"type": "text", "text": text}])
            completed = self.receive("turn/completed")
            self.failure = "turn_failed"
            require(completed["turn"]["status"] == "completed", "turn")
            self.failure = None
        if self.dynamic:
            self.failure = "missing_answer"
            require(bool(self.answers), "missing answer")
            self.failure = None
        else:
            require(self.tools == len(self.steps) and self.answers == [
                f"{self.label} completed", f"{self.label} confirmed"
            ], "tool sequence")


class InteractionDeadline(TimeoutError):
    """The cumulative interaction alarm expired inside the client container."""


def _deadline(_signal: int, _frame: object) -> None:
    raise InteractionDeadline


def _exercise(driver: Adapter, prompt: str) -> str:
    alarm = getattr(signal, "alarm", None)
    if alarm is None:
        raise RuntimeError("Linux alarm unavailable")
    signal.signal(getattr(signal, "SIGALRM", 0), _deadline)
    driver.started = time.monotonic()
    alarm(INTERACTION_SECONDS)
    try:
        driver.exercise(prompt)
    except InteractionDeadline:
        driver.failure = "interaction_deadline"
        return "timeout"
    except TimeoutError:
        driver.failure = "timeout"
        return "timeout"
    except (RuntimeError, ValueError, KeyError, OSError, TypeError):
        driver.failure = driver.failure or "protocol_error"
        return "agent_error"
    finally:
        alarm(0)
        driver.elapsed_ms = round((time.monotonic() - driver.started) * 1000)
    return "completed"


def _close_server(proc: subprocess.Popen[bytes]) -> None:
    """Bound shutdown so a deadline can still return the partial workspace."""
    if proc.stdin is not None:
        with suppress(OSError):
            proc.stdin.close()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        with suppress(OSError):
            proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def main() -> None:
    config = json.load(sys.stdin)
    isolated(network="client" if config.get("live") else "none")
    env = prepare(config)
    command = [str(BINARY), "app-server", "--stdio"]
    with subprocess.Popen(  # noqa: S603
        command,
        cwd=WORK,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        if proc.stdin is None or proc.stdout is None:
            raise RuntimeError("pipes")
        driver = Adapter(proc.stdin, proc.stdout, config)
        try:
            status = _exercise(driver, config["prompt"])
        finally:
            _close_server(proc)
        if proc.returncode and status == "completed":
            driver.failure = "client_exit"
            status = "agent_error"
    json.dump(
        {
            "files": driver.workspace.files,
            "tokens": driver.tokens,
            "tools": driver.tools,
            "tool_attempts": driver.tool_attempts,
            "client_failure": driver.failure,
            "interaction_ms": driver.elapsed_ms,
            "turn_start_ms": driver.turn_start_ms,
            "usage_updates": driver.usage_updates,
            "turns": driver.turns,
            "retry_notices": driver.retry_notices,
            "status": status,
        },
        sys.stdout,
    )


if __name__ == "__main__":
    os.umask(0o077)
    main()

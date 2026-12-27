"""Unprivileged Codex app-server driver. Only the four P04 file operations are exposed."""

import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from typing import IO, Any

from tests.docker.coding_guard import isolated, require

BINARY = Path("/usr/local/bin/codex")
DIGEST = "edfc602904a8b44824d8741ee1c38574ba880734157e17181de72aa56deac316"
WORK = Path("/work/repo")
HOME = Path("/work/home")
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
request_max_retries=0
stream_max_retries=0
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


def prepare(config: Packet) -> dict[str, str]:
    require(not Path("/app/benchmarks").exists() and not Path("/app/src").exists(), "unexpected source")
    with BINARY.open("rb") as binary:
        require(hashlib.file_digest(binary, "sha256").hexdigest() == DIGEST, "binary mismatch")
    WORK.mkdir()
    HOME.mkdir()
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
    (HOME / "config.toml").write_text(CONFIG, encoding="utf-8")
    return {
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
    return {
        "type": "function",
        "name": name,
        "description": "Operate on the fixed fixture",
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": list(props),
            "additionalProperties": False,
        },
    }


class Adapter:
    def __init__(self, to_client: IO[bytes], from_client: IO[bytes]) -> None:
        self.sink = to_client
        self.source = from_client
        self.thread = ""
        self.tools = 0
        self.answers: list[str] = []
        self.tokens = 0
        self.turns = 0

    def send(self, **packet: Any) -> None:
        self.sink.write(json.dumps(packet).encode() + b"\n")
        self.sink.flush()

    def tool(self, event: Packet, params: Packet) -> None:
        args = params["arguments"]
        require(params["threadId"] == self.thread and self.tools < len(STEPS), "unexpected call")
        name, path = STEPS[self.tools]
        require((params["tool"], args["path"]) == (name, path), "unexpected action")
        if name == "read_fixture":
            text = (WORK / path).read_text(encoding="utf-8")
        else:
            require(len(args["content"]) < 4096, "oversized write")
            (WORK / path).write_text(args["content"], encoding="utf-8")
            text = "Saved"
        self.tools += 1
        self.send(id=event["id"], result={"contentItems": [{"type": "inputText", "text": text}], "success": True})

    def receive(self, expected: str | int) -> Packet:
        for line in self.source:
            event = json.loads(line)
            method = event.get("method")
            require("error" not in event and method != "error", "client error")
            params = event.get("params", {})
            if method == "item/tool/call":
                self.tool(event, params)
            if method == "item/completed" and params["item"]["type"] == "agentMessage":
                self.answers.append(params["item"]["text"])
            if method == "thread/tokenUsage/updated":
                self.tokens = params["tokenUsage"]["total"]["totalTokens"]
            if method == expected:
                return params
            if not method and event.get("id") == expected:
                return event["result"]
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
        session = self.call(
            2,
            "thread/start",
            cwd=str(WORK),
            modelProvider="fixture",
            sandbox="read-only",
            approvalPolicy="never",
            ephemeral=True,
            dynamicTools=[_spec("read_fixture"), _spec("write_fixture")],
        )
        self.thread = session["thread"]["id"]
        for index, text in enumerate((prompt, "Confirm completion.")):
            self.turns += 1
            self.call(index + 3, "turn/start", threadId=self.thread, input=[{"type": "text", "text": text}])
            require(self.receive("turn/completed")["turn"]["status"] == "completed", "turn")
        require(self.tools == 4 and self.answers == ["P04 completed", "P04 confirmed"], "tool sequence")


def snapshot() -> dict[str, str]:
    files = {}
    for path in WORK.rglob("*"):
        relative = path.relative_to(WORK)
        if relative.parts[0] == ".git":
            continue
        require(not path.is_symlink(), "link")
        if path.is_file():
            require(path.stat().st_size <= 8192 and len(files) < 16, "workspace size")
            files[relative.as_posix()] = path.read_bytes().decode()
    return files


def _deadline(_signal: int, _frame: object) -> None:
    raise TimeoutError


def _exercise(driver: Adapter, prompt: str) -> str:
    alarm = getattr(signal, "alarm", None)
    if alarm is None:
        raise RuntimeError("Linux alarm unavailable")
    signal.signal(getattr(signal, "SIGALRM", 0), _deadline)
    alarm(65)
    try:
        driver.exercise(prompt)
    except TimeoutError:
        return "timeout"
    except (RuntimeError, ValueError, KeyError, OSError):
        return "agent_error"
    finally:
        alarm(0)
    return "completed"


def main() -> None:
    isolated()
    config = json.load(sys.stdin)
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
        driver = Adapter(proc.stdin, proc.stdout)
        try:
            status = _exercise(driver, config["prompt"])
        finally:
            proc.stdin.close()
            proc.wait(timeout=8)
        if proc.returncode and status == "completed":
            status = "agent_error"
    json.dump(
        {
            "files": snapshot(),
            "tokens": driver.tokens,
            "tools": driver.tools,
            "turns": driver.turns,
            "status": status,
        },
        sys.stdout,
    )


if __name__ == "__main__":
    os.umask(0o077)
    main()

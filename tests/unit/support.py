import json
from collections.abc import Sequence
from pathlib import Path
from shutil import which
from subprocess import run
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


class FakeMessage:
    def __init__(self, content: bytes | None = b"", headers=None):
        self.content = content
        self.headers = dict(headers or {})
        self.stream: Any = None
        self.http_version: Any = "HTTP/1.1"

    @property
    def raw_content(self) -> bytes | None:
        return self.content


class FakeRequest(FakeMessage):
    def __init__(self, *, method="POST", scheme="https", host="api.openai.com", port=443,
                 path="/v1/responses", content: bytes | None = b"{}", headers=None):
        super().__init__(content=content, headers=headers or {"content-type": "application/json"})
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path
        self.host_header = f"{host}:{port}"
        self.trailers: dict[str, str] | None = None


class FakeFlow:
    def __init__(self, flow_id="flow-1", request=None, response: Any = None, client_conn: Any = None):
        self.id = flow_id
        self.request = request or FakeRequest()
        self.response: Any = response
        self.client_conn: Any = client_conn
        self.metadata: dict[str, Any] = {}


def encode_sse(payloads: Sequence[tuple[str | None, Any]]) -> bytes:
    parts: list[bytes] = []
    for event_name, payload in payloads:
        head = f"event: {event_name}\n".encode() if event_name else b""
        body = b"[DONE]" if payload == "[DONE]" else json.dumps(payload, ensure_ascii=False).encode()
        parts.append(head + b"data: " + body + b"\n\n")
    return b"".join(parts)


def parse_sse_events(wire: bytes) -> list[Any]:
    events: list[Any] = []
    for block in wire.split(b"\n\n"):
        if not block.strip():
            continue
        data_lines = [line[5:].lstrip(b" ") for line in block.splitlines() if line.startswith(b"data:")]
        if not data_lines:
            continue
        raw = b"\n".join(data_lines)
        events.append("[DONE]" if raw.strip() == b"[DONE]" else json.loads(raw))
    return events


def fixture_git(root: Path, *args: str) -> None:
    executable = which("git")
    if executable is None:
        raise FileNotFoundError("Git executable not found")
    run([executable, *args], cwd=root, capture_output=True, check=True)  # noqa: S603

"""P04 file tools over private HTTP MCP. Only an in-memory fixture is addressable."""

import asyncio
import json

from benchmarks.coding_eval.claude_provider import ClaudeScript
from benchmarks.coding_eval.recorder import observe
from benchmarks.coding_eval.schedule import Row
from benchmarks.coding_eval.tasks.credentials import P04
from tests.docker.coding_guard import require
from tests.docker.coding_service import SMOKE_MODEL
from tests.docker.coding_workspace import Workspace

PREFIX = "mcp__fixture__"
NAMES = ("read_fixture", "write_fixture")
TOOLS = {PREFIX + name for name in NAMES}
PORT = 8181


def _schema(name: str) -> Row:
    fields = ["file_path"] if name == "read_fixture" else ["file_path", "content"]
    return {"name": name, "description": "Read a project file" if len(fields) == 1 else "Write an entire project file",
            "inputSchema": {"type": "object", "properties": {k: {"type": "string"} for k in fields},
                            "required": fields, "additionalProperties": False}}


class Fixture:
    def __init__(self, arm: str = "dlp-only") -> None:
        self.arm = arm
        self.values = P04.values(17, 1)
        self.workspace = Workspace(P04.seed(self.values), ["prod.env", "settings.py"])
        self.workspace.check_isolation()
        self.script = ClaudeScript(root="")
        self.calls = 0
        self.failed = False
        self.exposed: set[str] = set()
        self.masked: set[str] = set()
        self.post_mask = dict.fromkeys(self.values, 0)
        self.upstream = dict.fromkeys(self.values, 0)
        self.hits = 0
        self.completed = 0
        self.stage = "initial"

    def reply(self, path: str, body: Row) -> tuple[str, bytes]:
        kind, data = self.script.reply(path, body)
        data = data.replace(b"claude-sonnet-4-5", SMOKE_MODEL.encode())
        for action, name in zip(("Read", "Write"), NAMES, strict=True):
            data = data.replace(f'"name": "{action}"'.encode(), f'"name": "{PREFIX}{name}"'.encode())
        return kind, data

    def inspect(self, data: bytes, mapping: dict[str, str] | None = None, *, relay: bool = False) -> None:
        hits = {key for key, count in observe(data, self.values).items() if count}
        if mapping is None:
            self.exposed.update(hits)
            return
        for key in hits:
            if not relay:
                self.post_mask[key] += 1
            if relay or self.arm in ("control", "dlp-only"):
                self.upstream[key] += 1
        if self.arm in ("control", "compression-only"):
            require(not mapping, "unexpected masking")
            return
        self._protected(data, mapping, hits)

    def _protected(self, data: bytes, mapping: dict[str, str], hits: set[str]) -> None:
        self.hits += len(hits)
        require(not self.hits, "protected exposure")
        for key, value in self.values.items():
            if any(raw == value and token.encode() in data for token, raw in mapping.items()):
                self.masked.add(key)

    def dispatch(self, packet: Row) -> Row:
        method = packet["method"]
        if method == "initialize":
            return {"protocolVersion": packet["params"]["protocolVersion"], "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fixture", "version": "1.0.0"}}
        if method == "tools/list":
            return {"tools": [_schema(name) for name in NAMES]}
        if method == "ping":
            return {}
        require(method == "tools/call" and not self.failed and self.calls < 16, "tool denied")
        params = packet["params"]
        self.calls += 1
        args = dict(params["arguments"])
        require("path" not in args, "unexpected tool argument")
        args["path"] = args.pop("file_path")
        data = self.workspace.invoke(params["name"], args)
        return {"content": [{"type": "text", "text": data}]}

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            async with asyncio.timeout(5):
                status, body = await self._receive(reader)
        except Exception:
            self.failed = True
            self.stage = "failed-" + self.stage
            status, body = "400 Bad Request", b""
        writer.write(f"HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\n"
                     f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        try:
            await writer.drain()
        finally:
            writer.close()

    async def _receive(self, reader: asyncio.StreamReader) -> tuple[str, bytes]:
        self.stage = "headers"
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin1").split("\r\n")
        if head[0] != "POST /mcp HTTP/1.1":
            return "405 Method Not Allowed", b""
        fields = {k.lower(): v.strip() for k, _, v in (line.partition(":") for line in head[1:])}
        self.stage = "length"
        length = int(fields["content-length"])
        require(0 < length <= 131072 and "authorization" not in fields, "invalid request")
        self.stage = "json"
        packet = json.loads(await reader.readexactly(length))
        if "id" not in packet:
            return "202 Accepted", b""
        method = packet.get("method")
        self.stage = method if method in ("initialize", "tools/list", "tools/call", "ping") else "other"
        if self.stage == "other":
            return "200 OK", json.dumps({"jsonrpc": "2.0", "id": packet["id"],
                                          "error": {"code": -32601, "message": "Unsupported"}}).encode()
        response = {"jsonrpc": "2.0", "id": packet["id"], "result": self.dispatch(packet)}
        return "200 OK", json.dumps(response).encode()

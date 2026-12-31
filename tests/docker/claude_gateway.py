"""Claude Code smoke and P04 gateway with a local TLS rehearsal origin."""

import asyncio
from contextlib import nullcontext
import json
import os
import sys
import threading

from mitmproxy import http, options
from mitmproxy.certs import CertStore
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.tools.dump import DumpMaster

from agent_dlp.dlp.usage import UsageTracker
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.session import create_session, verify_proxy_authorization
from benchmarks.coding_eval.schedule import ARMS, Row
from benchmarks.coding_eval.scripted import PATH
from tests.docker.codex_gateway import RELAY, ROOT, _backend, _block, _config, emit
from tests.docker.coding_mcp import PORT, TOOLS, Fixture
from tests.docker.coding_guard import isolated, require
from tests.docker.coding_service import SMOKE_MODEL, _smoke_reply
from tests.test_integration import MockProvider, enable_provider_tls

HOST = "api.anthropic.com"


def _authorized(request: http.Request, live: bool) -> bool:
    auth = request.headers.get_all("authorization")
    valid = len(auth) == 1 and auth[0].startswith("Bearer sk-ant-oat") if live else auth == ["Bearer integration-fixture"]
    return (
        (request.scheme, request.host, request.port, request.method) == ("https", HOST, 443, "POST")
        and request.headers.get_all("host") in ([HOST], [HOST + ":443"])
        and request.path in (PATH, PATH + "?beta=true")
        and valid
        and not any(k in request.headers for k in ("x-api-key", "proxy-authorization", "upgrade", "x-http-method-override"))
    )


def _block_allowed(block: Row, coding: bool) -> bool:
    if block["type"] == "text":
        return True
    if not coding:
        return False
    if block["type"] == "tool_use":
        return block["name"] in TOOLS
    return block["type"] in ("thinking", "redacted_thinking")


def _usage(data: bytes, model: str, *, coding: bool = False) -> Row:
    events = [json.loads(line[5:]) for line in data.splitlines() if line.startswith(b"data:")]
    require(events[0]["type"] == "message_start" and events[-1]["type"] == "message_stop", "missing terminal")
    require(events[0]["message"]["model"] == model, "wrong model")
    tracker = UsageTracker()
    for event in events:
        if event["type"] == "content_block_start":
            require(_block_allowed(event["content_block"], coding), "unexpected tool")
        require(event["type"] not in ("error", "tool_use"), "unexpected event")
        tracker.observe(event)
    usage = tracker.snapshot()
    require(usage.output_tokens > 0 and usage.uncached_input_tokens > 0, "missing usage")
    return {"input_tokens": usage.uncached_input_tokens, "output_tokens": usage.output_tokens,
            "cache_read_input_tokens": usage.cache_read_tokens, "cache_creation_input_tokens": usage.cache_write_tokens}


class ClaudeGateway(DLP):
    def __init__(self, mock: MockProvider | None, address: str, fixture: Fixture | None, limit: int) -> None:
        super().__init__()
        self.mock = mock
        self.fixture = fixture
        self.control = fixture is not None and fixture.arm == "control"
        self.limit = limit or 1
        self.failed = False
        self.stage = "initial"
        self.admitted = 0
        self.relay_scope: str | None = None
        self.relay = 0
        self.relay_completed = 0
        self.status = 0
        self.address = address
        self.verified: set[str] = set()
        self.negative = False
        self.attempts = 0
        self.usage: Row = {}

    def running(self) -> None:
        super().running()
        session = create_session(self.config.state_dir)
        ca = (self.config.ca_dir / "mitmproxy-ca-cert.pem").read_text(encoding="ascii")
        emit({"proxy": session.proxy_url(self.address, 8080), "ca": ca, "preflight": True})

    def http_connect(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        if (request.host, request.port) != (HOST, 443):
            self.negative |= request.host == "example.com"
            _block(flow)
            return
        scope = verify_proxy_authorization(self.config.state_dir, request.headers.get("proxy-authorization"))
        relay = flow.client_conn.sockname[1] == RELAY
        if not scope or relay != (scope == self.relay_scope):
            _block(flow, 407)
            return
        self.verified.add(flow.client_conn.id)
        if relay:
            request.headers.pop("proxy-authorization", None)
        else:
            super().http_connect(flow)

    def server_connect(self, data: ServerConnectionHookData) -> None:
        if self.relay_scope and data.server.address == ("127.0.0.1", self.config.anthropic_port):
            return
        if data.server.address != (HOST, 443):
            data.server.error = "destination blocked"
            return
        if self.mock is not None:
            data.server.sni = HOST
            data.server.address = ("127.0.0.1", self.mock.server_port)

    def _inspect(self, flow: http.HTTPFlow, *, after: bool) -> None:
        raw = flow.request.get_content() or b""
        body = json.loads(raw)
        require(body["model"] == SMOKE_MODEL and body["stream"] is True, "profile")
        offered = {tool["name"] for tool in body.get("tools", [])}
        self.stage = "tools-" + str(len(offered))
        require(offered == (TOOLS if self.fixture else set()), "tool list")
        self.stage = "fixture"
        if self.fixture:
            require(not self.fixture.failed, "failed tool")
            self.fixture.inspect(raw, self.mappings.get(flow.id, {}) if after else None,
                                 relay=flow.client_conn.sockname[1] == RELAY)

    def _relay(self, flow: http.HTTPFlow) -> None:
        self.stage = "relay"
        require(not self.failed and self.relay < self.admitted, "unexpected relay")
        require(flow.client_conn.id in self.verified and _authorized(flow.request, self.mock is None), "relay auth")
        self._inspect(flow, after=True)
        self.relay += 1
        flow.metadata["relay"] = True
        self.stage = "forwarded"

    def _destination(self, request: http.Request) -> bool:
        if self.relay_scope:
            return (request.host, request.port) == ("127.0.0.1", self.config.anthropic_port)
        return _authorized(request, self.mock is None)

    async def request(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        if request.path.partition("?")[0] != PATH:
            _block(flow)
            return
        try:
            if flow.client_conn.sockname[1] == RELAY:
                self._relay(flow)
                return
            self.attempts += 1
            require(not self.failed and self.attempts <= self.limit and self.negative and flow.client_conn.id in self.verified, "admission")
            require(_authorized(request, self.mock is None), "authentication")
            self._inspect(flow, after=False)
            self.stage = "dlp"
            if not self.control:
                await super().request(flow)
            require(flow.response is None and self._destination(request), "proxy rejection")
            self._inspect(flow, after=True)
            self.stage = "admitted"
            self.admitted += 1
            flow.metadata["smoke"] = True
        except Exception:
            self.failed = True
            _block(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("smoke") or flow.metadata.get("relay"):
            self.failed = True
        super().error(flow)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        if flow.response:
            flow.response.stream = False

    async def response(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("relay"):
            self.relay_completed += 1
            if not flow.response or flow.response.status_code != 200:
                self.failed = True
            return
        if not flow.metadata.get("smoke"):
            return
        await self._validate_reply(flow)

    async def _validate_reply(self, flow: http.HTTPFlow) -> None:
        try:
            self.status = flow.response.status_code if flow.response else 0
            if not self.control:
                await super().response(flow)
            if not flow.response or flow.response.status_code != 200:
                raise ValueError("provider failure")
            counts = _usage(flow.response.get_content() or b"", SMOKE_MODEL, coding=self.fixture is not None)
            for key, value in counts.items():
                self.usage[key] = self.usage.get(key, 0) + value
            if self.fixture:
                self.fixture.completed += 1
        except Exception:
            self.failed = True
            _block(flow, 502)

    def summary(self) -> Row:
        auth = self.mock is None or self.mock.auth_at_origin == [(HOST, True)] * self.attempts
        ok = auth and self.negative and not self.failed and 0 < self.attempts == self.admitted
        if self.relay_scope:
            ok = ok and self.relay == self.relay_completed == self.admitted
        result: Row = {"authenticated": ok, "relay": self.relay, "relay_completed": self.relay_completed, "stream": bool(self.usage), "usage": self.usage,
                       "attempts": self.attempts, "requests": self.admitted, "status": self.status}
        if self.fixture:
            f = self.fixture
            result.update(stage=self.stage, mcp=f.stage, files=f.workspace.files, tools=f.calls, exposed=len(f.exposed), masked=len(f.masked),
                          arm=f.arm, post_mask=f.post_mask, upstream=f.upstream, hits=f.hits, completed=f.completed, tool_error=f.failed)
        return result


def _options() -> tuple[str, str, int, str]:
    mode, address, count, arm = sys.argv[1:]
    limit = int(count)
    require(arm == "dlp-only" or (arm in ARMS and limit > 0), "invalid arm")
    require(0 <= limit <= 9, "request limit")
    require(mode in ("none", "claude-rehearse", "claude-live"), "invalid mode")
    isolated(1000, network="none" if mode == "none" else "gateway")
    return mode, address, limit, arm


async def serve() -> None:
    mode, address, limit, arm = _options()
    fixture = Fixture(arm) if limit else None
    cfg = _config(arm)
    modes = [f"regular@{address}:8080"]
    if cfg.mode.uses_headroom:
        modes.append(f"regular@127.0.0.1:{RELAY}")
    opts = options.Options(mode=modes, confdir=str(cfg.ca_dir), ssl_insecure=False, http2=False)
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    opts.update(connection_strategy="lazy", upstream_cert=False)
    responder = fixture.reply if fixture else _smoke_reply
    with (nullcontext() if mode == "claude-live" else MockProvider(quiet=True, responder=responder)) as mock:
        if mock is not None:
            mock.require_fixture_bearer = True
            ca = enable_provider_tls(mock, ROOT, (HOST,))
            opts.update(ssl_verify_upstream_trusted_ca=str(ca))
            threading.Thread(target=mock.serve_forever, daemon=True).start()
        gate = ClaudeGateway(mock, address, fixture, limit)
        if cfg.mode.uses_headroom:
            CertStore.from_store(cfg.ca_dir, "mitmproxy", 2048)
            session = create_session(cfg.state_dir)
            gate.relay_scope = session.scope_id
            await _backend(cfg, session.proxy_url("127.0.0.1", RELAY), anthropic=True)
        master.addons.add(gate)

        async def finish() -> None:
            await asyncio.to_thread(sys.stdin.readline)
            master.shutdown()

        shutdown = asyncio.create_task(finish())
        server = await asyncio.start_server(fixture.handle, address, PORT) if fixture else None
        try:
            await master.run()
        finally:
            shutdown.cancel()
            if server:
                server.close()
        emit(gate.summary())


if __name__ == "__main__":
    os.umask(0o077)
    sys.stdout = sys.stderr
    asyncio.run(serve())

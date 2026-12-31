"""Disposable subscription gateway. Offline rehearsal substitutes only the TLS origin and login."""

import asyncio
from dataclasses import asdict, dataclass
from inspect import getsource
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time

from mitmproxy import http, options
from mitmproxy.certs import CertStore
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.tools.dump import DumpMaster

from agent_dlp.config import SNAPSHOT_ENV, RuntimeConfig, load_runtime_config
from agent_dlp.proxy.addon import DLP
from agent_dlp.stack import manager
from agent_dlp.proxy.session import create_session, prepare_session_registry, verify_proxy_authorization
from benchmarks.coding_eval.codex_provider import PATH, Script
from benchmarks.coding_eval.exchange import ACCOUNT, LUNA, TOOLS, Exchange, terminal
from benchmarks.coding_eval.schedule import Row
from benchmarks.coding_eval.tasks import TASKS
from tests.docker.coding_guard import isolated, require
from tests.docker.coding_service import ROUTES
from tests.test_integration import MockProvider, child_environment, enable_provider_tls, restrict_network

HOST = "chatgpt.com"
RELAY = 8081
ORIGIN = f"https://{HOST}"
ROOT = Path("/work")


def emit(row: Row) -> None:
    print(json.dumps(row), file=sys.__stdout__, flush=True)


def _account(request: http.Request) -> bool:
    return (
        request.method == "GET" and request.path == ACCOUNT and request.raw_content == b""
        and request.trailers is None and request.headers.get_all("content-length") in ([], ["0"])
        and not any(k in request.headers for k in ("transfer-encoding", "upgrade", "x-http-method-override"))
    )


def _authorized(request: http.Request) -> bool:
    auth = request.headers.get_all("authorization")
    return (
        (request.scheme, request.host, request.port) == ("https", HOST, 443)
        and len(auth) == 1 and auth[0].startswith("Bearer ") and len(auth[0]) > 7
        and not any(header in request.headers for header in ("x-api-key", "proxy-authorization", "x-http-method-override"))
    )


def _block(flow: http.HTTPFlow, status: int = 403) -> None:
    flow.response = http.Response.make(status, b"blocked")


@dataclass
class RequestTiming:
    leg: str
    admitted_ms: int
    headers_ms: int | None = None
    status: int | None = None
    completed_ms: int | None = None
    error_ms: int | None = None
    error_kind: str | None = None


@dataclass
class RelayEvidence:
    """Fixed stage labels, counts and HTTP status codes only."""

    received: int = 0
    tunnels: int = 0
    admitted: int = 0
    replies: int = 0
    stage: str = "waiting"
    origin_status: int | None = None
    headroom_status: int | None = None
    relay_errors: int = 0
    headroom_errors: int = 0
    client_disconnects: int = 0

    def paired(self, completed: int) -> bool:
        return (self.tunnels > 0 and self.received == self.admitted == self.replies == completed > 0
                and self.origin_status == self.headroom_status == 200
                and self.relay_errors == self.headroom_errors == self.client_disconnects == 0)


class Gateway(DLP):
    def __init__(self, address: str, arm: str, exchange: Exchange, mock: MockProvider | None) -> None:
        super().__init__()
        self.address = address
        self.control = arm == "control"
        self.exchange = exchange
        self.mock = mock
        self.model = LUNA
        self.stage = "initial"
        self.fixture_tools = 0
        self.verified: set[str] = set()
        self.negative = False
        self.accounts = 0
        self.upgrades = 0
        self.relay = RelayEvidence()
        self.relay_scope: str | None = None
        self.started = time.monotonic()
        self.timings: list[RequestTiming] = []

    def _offset(self) -> int:
        return round((time.monotonic() - self.started) * 1000)

    def _admit(self, flow: http.HTTPFlow, leg: str) -> None:
        require(len(self.timings) < 2 * self.exchange.limit, "timing limit")
        flow.metadata["timing_index"] = len(self.timings)
        self.timings.append(RequestTiming(leg, self._offset()))

    def _timing(self, flow: http.HTTPFlow) -> RequestTiming | None:
        index = flow.metadata.get("timing_index")
        return self.timings[index] if index is not None else None

    def running(self) -> None:
        super().running()
        session = create_session(self.config.state_dir)
        ca = (self.config.ca_dir / "mitmproxy-ca-cert.pem").read_text(encoding="ascii")
        self.started = time.monotonic()
        emit({"proxy": session.proxy_url(self.address, 8080), "ca": ca, "gateway": self.address})

    def http_connect(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        relay = flow.client_conn.sockname[1] == RELAY
        if (request.host, request.port) != (HOST, 443):
            self.negative |= not relay and request.host == "example.com"
            _block(flow)
            return
        scope = verify_proxy_authorization(self.config.state_dir, request.headers.get("proxy-authorization"))
        if not scope or relay != (scope == self.relay_scope):
            _block(flow, 407)
            return
        self.verified.add(flow.client_conn.id)
        if relay:
            request.headers.pop("proxy-authorization", None)
            self.relay.tunnels += 1
            self.relay.stage = "tunnel"
            return
        super().http_connect(flow)

    def server_connect(self, data: ServerConnectionHookData) -> None:
        if data.server.address == (HOST, 443):
            if self.mock:
                data.server.sni = HOST
                data.server.address = ("127.0.0.1", self.mock.server_port)
        elif data.server.address != ("127.0.0.1", self.config.openai_port):
            data.server.error = "destination blocked"

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        if flow.client_conn.sockname[1] == RELAY:
            self.relay.received += 1
            self.relay.stage = "headers"
            flow.metadata["relay_entry"] = True
        if flow.request.path != ACCOUNT:
            super().requestheaders(flow)

    def _relay(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        self.relay.stage = "authorization"
        require(self.negative and _authorized(request), "authentication")
        if self.mock:
            require(request.headers.get_all("chatgpt-account-id") == ["synthetic-account"], "fixture account")
        self.relay.stage = "route"
        require(self.config.mode.uses_headroom and request.method == "POST" and request.path == PATH, "relay")
        self.relay.stage = "boundary"
        raw = request.get_content() or b""
        require(self.exchange.inspect(raw), "outbound boundary")
        self.relay.stage = "body"
        body = json.loads(raw)
        require(body["model"] == self.model and body["stream"] is True, "changed model")
        self.relay.stage = "tools"
        require({t.get("name") for t in body["tools"]} == TOOLS, "fixture tools")
        require(all(t.get("type") == "function" for t in body["tools"]), "tools")
        self.relay.admitted += 1
        self.relay.origin_status = None
        self._admit(flow, "relay")
        self.relay.stage = "admitted"
        flow.metadata["relay"] = True

    async def _model(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        raw = request.get_content() or b""
        require(self.exchange.start(raw), "attempt limit")
        self.stage = "decode"
        body = json.loads(raw)
        self.stage = "model"
        require(body["model"] == self.model and body["stream"] is True, "model")
        self.stage = "tools"
        # No model-directed shell, network, plugin, patch or built-in tool is admitted.
        body["tools"] = [t for t in body.get("tools", []) if t.get("type") == "function" and t.get("name") in TOOLS]
        self.fixture_tools = len({t["name"] for t in body["tools"]})
        require(self.fixture_tools == len(TOOLS), "missing file tools")
        self.stage = "encode"
        request.set_content(json.dumps(body).encode())
        self.stage = "proxy"
        if not self.control:
            await super().request(flow)
        require(flow.response is None, "proxy rejection")
        self.stage = "inspect"
        data = request.get_content() or b""
        require(self.exchange.inspect(data, self.mappings.get(flow.id, {})), "post mask")
        if self.config.mode.uses_headroom:
            self._headroom(request)
        else:
            require(self.exchange.inspect(data), "outbound")
        flow.metadata["model"] = True
        self.relay.headroom_status = None
        self._admit(flow, "model")
        self.stage = "admitted"

    def _headroom(self, request: http.Request) -> None:
        require((request.host, request.port) == ("127.0.0.1", self.config.openai_port), "backend")
        request.headers.pop("x-headroom-base-url", None)
        if self.mock:
            require(request.headers["authorization"] == "Bearer integration-fixture", "fixture authentication")
            request.headers["chatgpt-account-id"] = "synthetic-account"

    async def _route(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        require(flow.client_conn.id in self.verified, "session")
        require(request.headers.get("host") in (HOST, HOST + ":443"), "host")
        if flow.client_conn.sockname[1] == RELAY:
            self._relay(flow)
            return
        require(self.negative and _authorized(request), "authentication")
        if _account(request) and not self.mock and self.accounts < 2:
            self.accounts += 1
            flow.metadata["account"] = True
        elif request.method == "POST" and request.path == PATH:
            await self._model(flow)
        else:
            _block(flow)

    async def request(self, flow: http.HTTPFlow) -> None:
        if "upgrade" in flow.request.headers:
            self.upgrades += 1
            _block(flow, 415)
            return
        try:
            await self._route(flow)
        except Exception:
            if flow.request.method == "POST":
                self.exchange.failures += 1
            _block(flow)

    def error(self, flow: http.HTTPFlow) -> None:
        disconnected = bool(flow.error and "client disconnected" in flow.error.msg.lower())
        if timing := self._timing(flow):
            timing.error_ms = self._offset()
            timing.error_kind = "client_disconnect" if disconnected else "transport"
        if flow.metadata.get("relay_entry"):
            self.relay.relay_errors += 1
        elif flow.metadata.get("model") and disconnected:
            self.relay.client_disconnects += 1
        elif flow.metadata.get("model") and self.config.mode.uses_headroom:
            self.relay.headroom_errors += 1
        super().error(flow)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Validate all tool items before releasing the buffered SSE to the app-server.
        if flow.response:
            flow.response.stream = False
            if timing := self._timing(flow):
                timing.headers_ms = self._offset()
                timing.status = flow.response.status_code
            if flow.metadata.get("relay"):
                self.relay.origin_status = flow.response.status_code
            elif flow.metadata.get("model") and self.config.mode.uses_headroom:
                self.relay.headroom_status = flow.response.status_code

    async def response(self, flow: http.HTTPFlow) -> None:
        if not flow.response:
            return
        status = flow.response.status_code
        if timing := self._timing(flow):
            timing.completed_ms = self._offset()
        if flow.metadata.get("account"):
            self._account_response(flow, status)
            return
        if flow.metadata.get("relay"):
            self.relay.replies += 1
            self.relay.stage = "response"
            if status != 200:
                self.exchange.pause = status
                _block(flow)
        if flow.metadata.get("model"):
            await self._validate_model(flow, status)

    async def _validate_model(self, flow: http.HTTPFlow, status: int) -> None:
        try:
            if status != 200 and not self.exchange.pause:
                self.exchange.pause = status
            if not self.control:
                await super().response(flow)
            if not flow.response or status != 200 or flow.response.status_code != 200:
                raise ValueError("upstream")
            self.exchange.finish(terminal(flow.response.get_content() or b"", self.model))
        except Exception:
            self.exchange.failures += 1
            _block(flow, 502)

    def _account_response(self, flow: http.HTTPFlow, status: int) -> None:
        if status != 200 or not flow.response or flow.response.headers.get("content-type", "").split(";")[0] != "application/json":
            self.exchange.pause = status
            _block(flow)

    def summary(self) -> Row:
        row = self.exchange.summary()
        row["observations"].update(upgrades=self.upgrades, accounts=self.accounts)
        row["observations"]["request_timings"] = [asdict(item) for item in self.timings]
        stage = "request_limit" if self.exchange.limit_reached else self.stage
        row["observations"].update(request_stage=stage, fixture_tools=self.fixture_tools,
                                   forwarded=self.exchange.forwarded, completed=self.exchange.completed)
        row["checks"].update(negative=self.negative, cleaned=not self.mappings)
        if self.config.mode.uses_headroom:
            row["observations"]["relay"] = asdict(self.relay)
            row["checks"]["relay_paired"] = self.relay.paired(self.exchange.completed)
        if self.exchange.protected:
            restored = self.stats.data["restoration"]
            row["checks"].update(sse=restored["responses_sse"] == self.exchange.completed,
                                 no_fallback=not any(restored["fallbacks"].values()))
        if self.mock:
            auth = self.mock.auth_at_origin
            row["checks"]["fixture_observed"] = self.exchange.fixture_observed()
            row["checks"]["native_auth"] = len(auth) == self.exchange.completed and all(ok for _, ok in auth)
        return row


async def _backend(cfg: RuntimeConfig, proxy: str, *, anthropic: bool = False) -> None:
    origin = "https://api.anthropic.com" if anthropic else ORIGIN
    backend = "anthropic" if anthropic else "openai"
    port = cfg.headroom[backend]
    # Account-authenticated Codex selects the ChatGPT URL independently of base URL
    # overrides. Route its HTTPS client through the private loopback CONNECT listener.
    env = child_environment(ROOT, cfg, RELAY, 45)
    env.update(HOME=str(Path.home()), OPENBLAS_NUM_THREADS="1", PYTHONDONTWRITEBYTECODE="1",
               HEADROOM_ALLOWED_BASE_URLS=origin, HEADROOM_HTTP_PROXY=proxy,
               HEADROOM_CA_BUNDLE=str(cfg.ca_dir / "mitmproxy-ca-cert.pem"))
    if anthropic:
        env["HEADROOM_CCR_TOOL_INJECTION"] = "lazy"
    command = next(cmd for name, _, cmd in manager.service_commands(cfg) if name == backend)
    entry = ("import os, sys\nfrom pathlib import Path\nfrom typing import Any\n" + getsource(restrict_network)
             + "\nsys.addaudithook(restrict_network)\nfrom headroom.cli.main import main\nmain()")
    child = await asyncio.create_subprocess_exec(
        manager.executable(".venvs/headroom", "python"), "-c", entry, *command[1:-1], origin,
        "--port", str(port), env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    for _ in range(400):
        require(child.returncode is None, "backend unavailable")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.1):
                return
        except OSError:
            await asyncio.sleep(.1)
    raise TimeoutError


def _config(arm: str) -> RuntimeConfig:
    routes = ROOT / "routes.toml"
    routes.write_text(ROUTES, encoding="utf-8")
    cfg = load_runtime_config(environ={}, overrides={
        "mode": "dlp-only" if arm == "control" else arm, "route_policy": "strict", "routes_files": str(routes),
        "state_dir": str(ROOT / "state"), "ca_dir": str(ROOT / "ca"),
    })
    cfg.state_dir.mkdir(mode=0o700)
    cfg.ca_dir.mkdir(mode=0o700)
    os.environ[SNAPSHOT_ENV] = cfg.snapshot()
    prepare_session_registry(cfg.state_dir)
    return cfg


async def serve() -> None:
    mode, address, arm, task_id, seed, repeat, limit = sys.argv[1:]
    require(mode in {"rehearse", "live"}, "mode")
    isolated(1000, network="gateway" if mode == "live" else "none")
    task = TASKS[task_id]
    cfg = _config(arm)
    modes = [f"regular@{address}:8080"]
    if cfg.mode.uses_headroom:
        modes.append(f"regular@127.0.0.1:{RELAY}")
    opts = options.Options(mode=modes, confdir=str(cfg.ca_dir), ssl_insecure=False, http2=False)
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    opts.update(connection_strategy="lazy", upstream_cert=False)
    mock = None
    if mode == "rehearse":
        mock = MockProvider(quiet=True, responder=Script(task, model=LUNA, batch_p04=True).reply)
        ca = enable_provider_tls(mock, ROOT, (HOST,))
        opts.update(ssl_verify_upstream_trusted_ca=str(ca))
        threading.Thread(target=mock.serve_forever, daemon=True).start()
    exchange = Exchange(task.values(int(seed), int(repeat)), arm in {"combined", "dlp-only"}, int(limit))
    gate = Gateway(address, arm, exchange, mock)
    if cfg.mode.uses_headroom:
        CertStore.from_store(cfg.ca_dir, "mitmproxy", 2048)
        session = create_session(cfg.state_dir)
        gate.relay_scope = session.scope_id
        await _backend(cfg, session.proxy_url("127.0.0.1", RELAY))
    master.addons.add(gate)

    async def finish() -> None:
        await asyncio.to_thread(sys.stdin.readline)
        master.shutdown()

    shutdown = asyncio.create_task(finish())
    await master.run()
    shutdown.cancel()
    emit(gate.summary())


if __name__ == "__main__":
    os.umask(0o077)
    sys.stdout = sys.stderr
    asyncio.run(serve())

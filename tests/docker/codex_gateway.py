"""Disposable subscription gateway. Offline rehearsal substitutes only the TLS origin and login."""

import asyncio
from inspect import getsource
import json
import os
from pathlib import Path
import socket
import sys
import threading

from mitmproxy import http, options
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
ORIGIN = f"http://127.0.0.1:{RELAY}"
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

    def running(self) -> None:
        super().running()
        session = create_session(self.config.state_dir)
        ca = (self.config.ca_dir / "mitmproxy-ca-cert.pem").read_text(encoding="ascii")
        emit({"proxy": session.proxy_url(self.address, 8080), "ca": ca, "gateway": self.address})

    def http_connect(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        if (request.host, request.port) != (HOST, 443):
            self.negative |= request.host == "example.com"
            _block(flow)
            return
        if not verify_proxy_authorization(self.config.state_dir, request.headers.get("proxy-authorization")):
            _block(flow, 407)
            return
        self.verified.add(flow.client_conn.id)
        super().http_connect(flow)

    def server_connect(self, data: ServerConnectionHookData) -> None:
        if data.server.address == (HOST, 443):
            if self.mock:
                data.server.sni = HOST
                data.server.address = ("127.0.0.1", self.mock.server_port)
        elif data.server.address != ("127.0.0.1", self.config.openai_port):
            data.server.error = "destination blocked"

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        if flow.request.path != ACCOUNT:
            super().requestheaders(flow)

    def _relay(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        require(self.config.mode.uses_headroom and request.method == "POST" and request.path == PATH, "relay")
        raw = request.get_content() or b""
        require(self.exchange.inspect(raw), "outbound boundary")
        body = json.loads(raw)
        require(body["model"] == self.model and body["stream"] is True, "changed model")
        require(all(tool.get("name") in TOOLS and tool.get("type") == "function" for tool in body["tools"]), "tools")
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
            require((request.host, request.port) == ("127.0.0.1", self.config.openai_port), "backend")
            request.headers["x-headroom-base-url"] = ORIGIN
        else:
            require(self.exchange.inspect(data), "outbound")
        flow.metadata["model"] = True
        self.stage = "admitted"

    async def _route(self, flow: http.HTTPFlow) -> None:
        request = flow.request
        require(self.negative and _authorized(request), "authentication")
        if flow.client_conn.sockname[1] == RELAY:
            self._relay(flow)
            return
        require(flow.client_conn.id in self.verified, "session")
        require(request.headers.get("host") in (HOST, HOST + ":443"), "host")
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

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Validate all tool items before releasing the buffered SSE to the app-server.
        if flow.response:
            flow.response.stream = False

    async def response(self, flow: http.HTTPFlow) -> None:
        if not flow.response:
            return
        status = flow.response.status_code
        if flow.metadata.get("account"):
            self._account_response(flow, status)
            return
        if flow.metadata.get("relay") and status != 200:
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
        stage = "request_limit" if self.exchange.limit_reached else self.stage
        row["observations"].update(request_stage=stage, fixture_tools=self.fixture_tools,
                                   forwarded=self.exchange.forwarded, completed=self.exchange.completed)
        row["checks"].update(negative=self.negative, cleaned=not self.mappings)
        if self.exchange.protected:
            restored = self.stats.data["restoration"]
            row["checks"].update(sse=restored["responses_sse"] == self.exchange.completed,
                                 no_fallback=not any(restored["fallbacks"].values()))
        if self.mock:
            auth = self.mock.auth_at_origin
            row["checks"]["fixture_observed"] = self.exchange.fixture_observed()
            row["checks"]["native_auth"] = len(auth) == self.exchange.completed and all(ok for _, ok in auth)
        return row


async def _backend(cfg: RuntimeConfig) -> None:
    # Only loopback is reachable by Headroom. Its complete HTTP request and SSE reply
    # pass through the gateway's private reverse listener, including the bearer header.
    env = child_environment(ROOT, cfg, RELAY, 45)
    env.update(HOME=str(Path.home()), OPENBLAS_NUM_THREADS="1", PYTHONDONTWRITEBYTECODE="1",
               HEADROOM_ALLOWED_BASE_URLS=ORIGIN)
    command = next(cmd for name, _, cmd in manager.service_commands(cfg) if name == "openai")
    entry = ("import os, sys\nfrom pathlib import Path\nfrom typing import Any\n" + getsource(restrict_network)
             + "\nsys.addaudithook(restrict_network)\nfrom headroom.cli.main import main\nmain()")
    child = await asyncio.create_subprocess_exec(
        manager.executable(".venvs/headroom", "python"), "-c", entry, *command[1:-1], ORIGIN,
        "--port", str(cfg.openai_port), env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )
    for _ in range(400):
        require(child.returncode is None, "backend unavailable")
        try:
            with socket.create_connection(("127.0.0.1", cfg.openai_port), timeout=.1):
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
        await _backend(cfg)
        modes.append(f"reverse:https://{HOST}@127.0.0.1:{RELAY}")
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

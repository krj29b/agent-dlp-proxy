"""Run the deployed proxy binaries against synthetic provider fixtures on loopback."""

from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import dataclass, replace
import faulthandler
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from inspect import getsource
from io import StringIO
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
from subprocess import Popen
import sys
import tempfile
from threading import Event, Lock, Thread
import time
from typing import Any
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from mitmproxy import certs
from mitmproxy import http as mitm_http
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

from benchmarks.token_metrics import prompt_units, shared_prefix
from benchmarks.protocol_fixtures import REVISION, TRANSCRIPTS, decode_stream, encode_stream, stream_contract
from agent_dlp import cli as agent_dlp
from agent_dlp.config import DEFAULT_CONFIG, LOOPBACK, SNAPSHOT_ENV, Mode, RoutePolicy, RuntimeConfig
from agent_dlp.dlp.policy import POLICY_FINGERPRINT_ENV, PolicyError, load_policy
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.response_handler import unwrap_stream
from agent_dlp.proxy.transport import ENDPOINTS, route
from agent_dlp.proxy.routes import load_route_registry
from agent_dlp.proxy.session import (
    SessionCredentials,
    create_session,
    delete_session,
    prepare_session_registry,
    session_exists,
)
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from agent_dlp.stack import fs as stack_fs
from agent_dlp.stack import health as stack_health
from agent_dlp.stack import manager as stack
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack.state import Phase


SOURCE = Path(__file__).resolve()
CANARY = "sk-test1234567890abcdefghij"
OTHER_CANARY = "sk-test2345678901abcdefghij"
PLACEHOLDER = re.compile(r"\[REDACTED_SECRET_\d+\]")


def privacy_markers(original: str) -> tuple[bytes, ...]:
    return tuple(original.encode(codec) for codec in ("utf-8", "utf-16-le", "utf-16-be"))


def inspect_transient_artifact(
    folder: Path, markers: tuple[bytes, ...], event: str, args: tuple[Any, ...],
) -> None:
    # Inspect unlinks and overwritten destinations while the old file still exists.
    if event == "os.remove":
        candidate, dir_fd = args
    elif event == "os.rename":
        _, candidate, _, dir_fd = args
    else:
        return
    if dir_fd not in (-1, None):
        return
    folder = folder.resolve()
    path = Path(os.fsdecode(candidate)).resolve()
    if not path.is_relative_to(folder) or not path.is_file():
        return
    data = path.read_bytes()
    if any(marker in data for marker in markers):
        (folder / "transient-privacy-failure").touch()


def install_privacy_check() -> None:
    if original := os.environ.get("DLP_TEST_PRIVACY_CANARY"):
        folder = Path(os.environ["DLP_TEST_PRIVACY_DIR"])
        markers = privacy_markers(original)
        sys.addaudithook(lambda event, args: inspect_transient_artifact(folder, markers, event, args))


def restrict_network(event: str, args: tuple[Any, ...]) -> None:
    if event == "socket.connect" and isinstance(args[1], tuple):
        host = args[1][0]
    elif event == "socket.getaddrinfo":
        host = args[0]
    else:
        return
    if isinstance(host, bytes):
        host = host.decode("ascii")
    if host not in (None, "127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost"):
        if folder := os.environ.get("DLP_TEST_PRIVACY_DIR"):
            # Only synthetic traffic reaches this isolated fixture. Include blocked
            # lookup targets in the post-shutdown privacy check.
            with Path(folder, "blocked-targets.log").open("a", encoding="utf-8") as report:
                report.write(str(host) + "\n")
        raise OSError("Integration subprocess attempted non-loopback networking")


HEADROOM_ENTRY = "from typing import Any\nfrom pathlib import Path\nimport json, os, sys\n" + "\n".join(map(getsource, (
    restrict_network, privacy_markers, inspect_transient_artifact, install_privacy_check,
))) + """
sys.addaudithook(restrict_network)
install_privacy_check()
import httpx
from headroom.cli.main import main

_HOST_MAP = json.loads(os.environ.get("DLP_TEST_HOST_MAP", "{}"))
send = httpx.AsyncClient.send
async def send_to_fixture(client, request, **kwargs):
    orig_host = request.url.host
    if orig_host in _HOST_MAP:
        if "host" not in request.headers:
            request.headers["host"] = orig_host
        request.url = request.url.copy_with(scheme="http", host="127.0.0.1", port=_HOST_MAP[orig_host])
    try:
        return await send(client, request, **kwargs)
    except httpx.ReadTimeout:
        print('Integration fixture upstream read timed out', flush=True)
        raise

httpx.AsyncClient.send = send_to_fixture
main()
"""


class IntegrationDLP(DLP):
    def __init__(self, folder: Path) -> None:
        unavailable = folder / "statistics"
        super().__init__(unavailable / "dlp-stats.json" if unavailable.is_file() else None)
        self.events_path = folder / "addon-events.jsonl"
        self.probe = os.environ.get("DLP_TEST_PROTOCOL_PROBE") == "1"
        self.fail_scan = os.environ.get("DLP_TEST_FAIL_SCAN") == "1"
        self.measure_tokens = os.environ.get("DLP_TEST_MEASURE_TOKENS") == "1"
        self.previous_prompts: dict[str, tuple[str, ...]] = {}

    def running(self) -> None:
        super().running()
        if self.probe or self.measure_tokens:
            marker = self.config.state_dir / "mitmdump.log"
            marker.write_text(self.config.mode.proxy_ready_message, encoding="utf-8")

    def server_connect(self, data: ServerConnectionHookData) -> None:
        super().server_connect(data)
        target = data.server.address
        if self.config.mode == Mode.DLP_ONLY and target and target[0] in self.routes.hosts() and target[1] == 443:
            # Keep the original TLS server name and Host while routing the test socket locally.
            host_map = json.loads(os.environ.get("DLP_TEST_HOST_MAP", "{}"))
            port = host_map.get(target[0], int(os.environ["DLP_TEST_PROVIDER_PORT"]))
            data.server.sni = target[0]
            data.server.address = (LOOPBACK, port)

    def _observe(self, phase: str, flow: mitm_http.HTTPFlow, **fields: object) -> None:
        with self.events_path.open("a", encoding="utf-8") as events:
            events.write(json.dumps({"phase": phase, "flow": flow.id, "active": flow.id in self.mappings, **fields}) + "\n")

    def _observe_coding(self, flow: mitm_http.HTTPFlow) -> bool:
        if spec := os.environ.get("DLP_TEST_CODING_EVAL"):
            from benchmarks.coding_eval.recorder import observe
            from benchmarks.coding_eval.tasks.credentials import P04

            values = P04.values(*json.loads(spec))
            data = flow.request.get_content() or b""
            mapping = self.mappings.get(flow.id, {})
            masked = {key: any(raw == value and token.encode() in data for token, raw in mapping.items())
                      for key, value in values.items()}
            self._observe("coding_eval", flow, hits=observe(data, values), masked=masked,
                          blocked=flow.response is not None)
            return True
        return False

    def _measure_prompt(self, flow: mitm_http.HTTPFlow) -> None:
        path = flow.request.path
        units = prompt_units(json.loads(flow.request.raw_content or b"{}"))
        prefix = shared_prefix(self.previous_prompts.get(path), units)
        self.previous_prompts[path] = units
        self._observe("post_dlp", flow, path=path, tokens=len(units), prefix=prefix)

    def _capture_failure_trace(self, flow: mitm_http.HTTPFlow) -> None:
        if flow.response is not None and (folder := os.environ.get("DLP_TEST_PRIVACY_DIR")):
            with Path(folder, "failure-trace.txt").open("wb") as output:
                faulthandler.dump_traceback(file=output)

    async def request(self, flow: mitm_http.HTTPFlow) -> None:
        if self.probe:
            request = flow.request
            recognized = route(request.host, request.path, self.config) is not None
            if self.fail_scan and self.scanner is not None:
                with patch.object(self.scanner, "sanitize", side_effect=RuntimeError("synthetic scan failure")):
                    await super().request(flow)
            else:
                await super().request(flow)
            with self.events_path.open("a", encoding="utf-8") as events:
                events.write(json.dumps({"recognized": recognized, "accepted": recognized and flow.response is None}) + "\n")
            return
        await super().request(flow)
        self._capture_failure_trace(flow)
        self._observe_request(flow)

    def _observe_request(self, flow: mitm_http.HTTPFlow) -> None:
        if self._observe_coding(flow):
            return
        if self.measure_tokens and flow.id in self.mappings:
            self._measure_prompt(flow)
        elif flow.id in self.mappings:
            # Retain only boundary assertions and identifiers, even for this synthetic traffic.
            data = (flow.request.raw_content or b"").decode()
            self._observe("sanitized", flow, raw=CANARY in data or OTHER_CANARY in data,
                          placeholders=PLACEHOLDER.findall(data), path=flow.request.path)

    async def response(self, flow: mitm_http.HTTPFlow) -> None:
        await super().response(flow)
        if not self.probe:
            self._observe("response", flow)

    def error(self, flow: mitm_http.HTTPFlow) -> None:
        stream = unwrap_stream(flow.response)
        terminal = bool(stream and stream.terminal)
        super().error(flow)
        if not self.probe:
            self._observe("error", flow, terminal=terminal)


addons: list[object] = []
if os.environ.get("DLP_TEST_ADDON") == "1":
    sys.addaudithook(restrict_network)
    install_privacy_check()
    fixture_folder = Path(os.environ["DLP_TEST_FOLDER"])
    if codex_spec := os.environ.get("DLP_TEST_CODEX_EVAL"):
        from tests.docker.codex_observer import observers

        addons.extend(observers(fixture_folder, json.loads(codex_spec), IntegrationDLP))
    else:
        addons.append(IntegrationDLP(fixture_folder))


@dataclass(frozen=True)
class ProviderCase:
    host: str
    path: str
    body: dict[str, Any]


def provider_cases(text: str) -> tuple[ProviderCase, ...]:
    messages = [{"role": "user", "content": text}]
    contents = [{"role": "user", "parts": [{"text": text}]}]
    return (
        ProviderCase("api.openai.com", "/v1/responses", {"model": "gpt-4o", "input": text}),
        ProviderCase("api.openai.com", "/v1/chat/completions", {"model": "gpt-4o", "messages": messages}),
        ProviderCase("api.anthropic.com", "/v1/messages", {"model": "claude-sonnet-4-5", "max_tokens": 32, "messages": messages}),
        ProviderCase("generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-flash:generateContent", {"contents": contents}),
    )


class MockProvider(ThreadingHTTPServer):
    def __init__(self, *, quiet: bool = False, token_fixture: bool = False,
                 responder: Callable[[str, dict[str, Any]], tuple[str, bytes]] | None = None) -> None:
        super().__init__(("127.0.0.1", 0), ProviderHandler)
        self.quiet = quiet
        self.token_fixture = token_fixture
        self.responder = responder
        self.chunk_end_delay: float | None = None
        self.lock = Lock()
        self.observed: list[tuple[str, dict[str, Any]]] = []
        self.release_stream = Event()
        self.release_stalled_request = Event()
        self.stream_finished = Event()
        self.require_fixture_bearer = False
        self.auth_at_origin: list[tuple[str, bool]] = []

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not self.quiet:
            super().handle_error(request, client_address)

    def observe(self, path: str, body: dict[str, Any], host: str, authenticated: bool) -> None:
        with self.lock:
            self.observed.append((path, body))
            self.auth_at_origin.append((host, authenticated))

    def requests(self) -> list[tuple[str, dict[str, Any]]]:
        with self.lock:
            return self.observed.copy()


def fixture_response(path: str, text: str) -> dict[str, Any]:
    if path.endswith("/messages"):
        return {"type": "message", "id": "msg_fixture", "role": "assistant", "content": [{"type": "text", "text": text}], "usage": {"input_tokens": 8, "output_tokens": 8}}
    if path.endswith("/chat/completions"):
        return {"id": "chatcmpl_fixture", "choices": [{"message": {"role": "assistant", "content": text}}]}
    if path.endswith(":generateContent"):
        return {"candidates": [{"content": {"parts": [{"text": text}], "role": "model"}}]}
    return {"id": "resp_fixture", "object": "response", "status": "completed", "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": text}]}]}


def fixture_usage(path: str) -> dict[str, Any]:
    if path.endswith("/messages"):
        return {"usage": {"input_tokens": 11, "output_tokens": 3, "cache_read_input_tokens": 5,
                          "cache_creation_input_tokens": 0}}
    if path.endswith("/chat/completions"):
        return {"usage": {"prompt_tokens": 16, "completion_tokens": 3, "prompt_tokens_details": {"cached_tokens": 5}}}
    if path.endswith(":generateContent"):
        return {"usageMetadata": {"promptTokenCount": 16, "candidatesTokenCount": 3, "cachedContentTokenCount": 5}}
    return {"usage": {"input_tokens": 16, "output_tokens": 3, "input_tokens_details": {"cached_tokens": 5}}}


def provider_protocol_stream(path: str, body: dict[str, Any]) -> tuple[str, bytes]:
    payload = json.dumps(body)
    placeholder = PLACEHOLDER.search(payload)
    value = placeholder.group() if placeholder else CANARY if CANARY in payload else "missing fixture"
    return "text/event-stream", encode_stream(TRANSCRIPTS[path](value))


def fixture_sse(text: str) -> bytes:
    midpoint = len(text) // 2
    arguments = json.dumps({"value": text})
    frames = [
        {"type": "response.output_text.delta", "item_id": "msg_fixture", "delta": text[:midpoint]},
        {"type": "response.output_text.delta", "item_id": "msg_fixture", "delta": text[midpoint:]},
        {"type": "response.function_call_arguments.delta", "item_id": "fc_fixture", "delta": arguments[:midpoint]},
        {"type": "response.function_call_arguments.delta", "item_id": "fc_fixture", "delta": arguments[midpoint:]},
    ]
    return b"".join(f"event: {frame['type']}\ndata: {json.dumps(frame)}\n\n".encode() for frame in frames) + b"data: [DONE]\n\n"


class ProviderHandler(BaseHTTPRequestHandler):
    @property
    def _provider(self) -> MockProvider:
        if not isinstance(self.server, MockProvider):
            raise TypeError("Expected MockProvider server")
        return self.server

    def log_message(self, format: str, *args: object) -> None:
        pass

    def _fixture_auth(self, path: str) -> bool:
        if self._provider.require_fixture_bearer and "x-api-key" in self.headers:
            return False
        if path == "/v1/messages" and self.headers.get("x-api-key"):
            return self.headers.get("x-api-key") == "integration-fixture"
        return self.headers.get("Authorization") == "Bearer integration-fixture"

    def do_POST(self) -> None:  # unref: ignore[unused-method]
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        path = self.path.partition("?")[0]
        self._provider.observe(
            path, body, self.headers.get("Host", ""), self._fixture_auth(path),
        )
        payload = json.dumps(body)
        token = PLACEHOLDER.search(payload)
        value = token.group() if token else next(
            (canary for canary in (CANARY, OTHER_CANARY) if canary in payload), "Clean synthetic fixture",
        )
        scenario = body.get("metadata", {}).get("scenario")
        if self._handle_stream_scenario(scenario, value):
            return
        if self._provider.responder is not None:
            content_type, content = self._provider.responder(path, body)
        elif scenario == "malformed":
            content_type, content = "application/json", b"{malformed"
        elif body.get("stream"):
            content_type, content = "text/event-stream", fixture_sse(value)
        else:
            response = fixture_response(path, value)
            if self._provider.token_fixture:
                response.update(fixture_usage(path))
            content_type, content = "application/json", json.dumps(response).encode()
        self._send_body(content_type, content)

    def _send_body(self, content_type: str, content: bytes) -> None:
        delay = self._provider.chunk_end_delay
        if delay is not None:
            self.protocol_version = "HTTP/1.1"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if delay is None:
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        chunk = f"{len(content):x}\r\n".encode() + content + b"\r\n"
        if delay:
            self.wfile.write(chunk)
            self.wfile.flush()
            time.sleep(delay)
            chunk = b""
        self.wfile.write(chunk + b"0\r\n\r\n")

    def _handle_stream_scenario(self, scenario: object, value: str) -> bool:
        if scenario == "stall":
            self._provider.release_stalled_request.wait(timeout=30)
            return True
        if scenario == "disconnect":
            self._hold_stream(value)
            return True
        if scenario == "chunked_split":
            self._send_chunked_split_sse(value)
            return True
        return False

    def _hold_stream(self, value: str) -> None:
        first = b": fixture connected\n\n" + fixture_sse(value).split(b"\n\n", 1)[0] + b"\n\n"
        rest = fixture_sse(value) * 1024
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(first) + len(rest)))
        self.end_headers()
        self.wfile.write(first)
        self.wfile.flush()
        self._provider.release_stream.wait(timeout=15)
        try:
            self.wfile.write(rest)
        except ConnectionError:
            return
        finally:
            self._provider.stream_finished.set()

    def _send_chunked_split_sse(self, value: str) -> None:
        stream = fixture_sse(value)
        parts = (stream[:25], stream[25:])
        self.protocol_version = "HTTP/1.1"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for index, part in enumerate(parts):
            self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
            self.wfile.flush()
            if index == 0:
                time.sleep(0.05)
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()


def enable_provider_tls(provider: MockProvider, folder: Path, hosts: Sequence[str] = tuple(ENDPOINTS)) -> Path:
    key, ca = certs.create_ca("DLP integration fixture", "DLP integration fixture", key_size=2048)
    leaf = certs.dummy_cert(key, ca, "DLP integration provider", [x509.DNSName(host) for host in hosts])
    root_cert = folder / "provider-ca.pem"
    root_cert.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    chain = folder / "provider-chain.pem"
    chain.write_bytes(leaf.to_pem() + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain)
    provider.socket = context.wrap_socket(provider.socket, server_side=True)
    return root_cert


def free_ports(count: int) -> list[int]:
    sockets = [socket.socket() for _ in range(count)]
    try:
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]
    finally:
        for sock in sockets:
            sock.close()


def child_environment(
    folder: Path, config: RuntimeConfig, provider_port: int, upstream_timeout_seconds: int | None,
    *, policy_file: Path | None = None, host_map: dict[str, int] | None = None,
) -> dict[str, str]:
    policy = policy_file if policy_file is not None else folder / "policy.toml"
    if not policy.exists():
        policy.touch()
    policy_fp = load_policy(policy).fingerprint() if config.mode.dlp_enabled else None
    allowed = {
        "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "PYTHONUTF8",
        "HEADROOM_OFFLINE", "HEADROOM_TELEMETRY", "HEADROOM_DISABLE_KOMPRESS", "HEADROOM_KOMPRESS_WARMUP",
        "HEADROOM_ALLOWED_BASE_URLS", "HF_HUB_OFFLINE", "HF_HUB_DISABLE_TELEMETRY", "TRANSFORMERS_OFFLINE",
        "OMP_NUM_THREADS", SNAPSHOT_ENV, POLICY_FINGERPRINT_ENV,
    }
    env = {
        key: value for key, value in stack.service_environment(config, policy_fingerprint=policy_fp).items()
        if key in allowed
    }
    env.update(
        PYTHONPATH=os.pathsep.join((str(SOURCE.parents[1]), str(SOURCE.parents[1] / "src"))), PYTHONUNBUFFERED="1", DLP_TEST_ADDON="1", DLP_TEST_FOLDER=str(folder),
        DLP_TEST_PROVIDER_PORT=str(provider_port), DLP_POLICY_FILE=str(policy),
        HEADROOM_WORKSPACE_DIR=str(folder / "headroom"), HEADROOM_CONFIG_DIR=str(folder / "headroom-config"),
        HF_HOME=str(folder / "models"),
    )
    if host_map:
        env["DLP_TEST_HOST_MAP"] = json.dumps(host_map)
        # Explicit fixture origins resolve through send_to_fixture, never public DNS.
        env.setdefault("HEADROOM_ALLOWED_BASE_URLS", ",".join(f"https://{host}" for host in host_map))
    if upstream_timeout_seconds is not None:
        env["HEADROOM_REQUEST_TIMEOUT"] = str(upstream_timeout_seconds)
    return env


def local_services(config: RuntimeConfig, provider_port: int, upstream_ca: Path | None) -> list[tuple[str, int, list[str]]]:
    services = []
    for name, port, command in stack.service_commands(config):
        if name == "mitmdump":
            command[2] = str(SOURCE)
            if upstream_ca is not None:
                command.extend(["--set", f"ssl_verify_upstream_trusted_ca={upstream_ca}"])
        else:
            command = [stack.executable(".venvs/headroom", "python"), "-c", HEADROOM_ENTRY, *command[1:]]
            command = [f"http://127.0.0.1:{provider_port}" if arg.startswith("https://") else arg for arg in command]
        services.append((name, port, command))
    return services


@dataclass(frozen=True)
class RunningStack:
    folder: Path
    port: int
    provider: MockProvider
    processes: dict[str, Popen[bytes]]
    session: SessionCredentials | None = None

    def open_session(self) -> SessionCredentials:
        return create_session(self.folder / "logs")

    def close_session(self, session: SessionCredentials) -> None:
        delete_session(self.folder / "logs", session.scope_id)

    @contextmanager
    def response(
        self, case: ProviderCase, body: bytes | None = None, *, proxy_auth: str | None = None,
        method: str = "POST", provider_headers: dict[str, str] | None = None,
    ) -> Iterator[http.client.HTTPResponse]:
        context = ssl.create_default_context(cafile=str(self.folder / "ca" / "mitmproxy-ca-cert.pem"))
        connection = http.client.HTTPSConnection("127.0.0.1", self.port, context=context, timeout=20)
        auth = proxy_auth if proxy_auth is not None else (self.session.proxy_auth_header() if self.session else "")
        tunnel_headers = {"Proxy-Authorization": auth} if auth else None
        connection.set_tunnel(case.host, 443, headers=tunnel_headers)
        try:
            headers = provider_headers if provider_headers is not None else {
                "Authorization": "Bearer integration-fixture",
                "x-api-key": "integration-fixture", "anthropic-version": "2023-06-01",
            }
            connection.request(method, case.path, body if body is not None else json.dumps(case.body),
                               {"Content-Type": "application/json", **headers})
            with connection.getresponse() as response:
                yield response
        finally:
            connection.close()

    def request(
        self, case: ProviderCase, body: bytes | None = None, *, proxy_auth: str | None = None,
    ) -> tuple[int, bytes]:
        with self.response(case, body, proxy_auth=proxy_auth) as response:
            return response.status, response.read()

    def events(self) -> list[dict[str, Any]]:
        path = self.folder / "addon-events.jsonl"
        try:
            complete, _, _ = path.read_text(encoding="utf-8").rpartition("\n")
        except FileNotFoundError:
            return []
        return [json.loads(line) for line in complete.splitlines()]

    def wait_for_cleanup(self, flow: str) -> dict[str, Any]:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            for event in self.events():
                if event["flow"] == flow and event["phase"] in {"error", "response"}:
                    return event
            time.sleep(0.05)
        raise AssertionError("Flow did not produce a terminal cleanup event")


def fixture_config(
    folder: Path, mode: Mode, stats_unavailable: bool, routes_file: Path | None = None, *, event_log: bool = False,
) -> RuntimeConfig:
    if stats_unavailable:
        (folder / "statistics").touch()
    anthropic, openai, google, proxy = free_ports(4)
    routes = load_route_registry((routes_file,)) if routes_file is not None else DEFAULT_CONFIG.routes
    return replace(
        DEFAULT_CONFIG, mode=mode, anthropic_port=anthropic, openai_port=openai, google_port=google,
        proxy_port=proxy, ca_dir=folder / "ca", state_dir=folder / "logs",
        routes_files=(routes_file,) if routes_file is not None else (), routes=routes,
        event_log=event_log,
    )


def wait_for_fixture(processes: list[tuple[str, int, Popen[bytes]]], config: RuntimeConfig) -> None:
    try:
        stack.wait_until_ready(processes, config)
    except RuntimeError as exc:
        failed = [config.state_dir / f"{name}.log" for name, _, process in processes if process.poll() is not None]
        diagnostics = "\n".join(path.read_text(encoding="utf-8", errors="replace")[-2000:] for path in failed if path.is_file())
        raise RuntimeError(f"{exc}\n{diagnostics}") from exc


def _prepare_upstream_tls(
    folder: Path,
    config: RuntimeConfig,
    provider: MockProvider,
    extra_provider: tuple[MockProvider, Sequence[str]] | None,
) -> Path | None:
    if config.mode != Mode.DLP_ONLY:
        return None
    upstream_ca = enable_provider_tls(provider, folder, (*config.routes.hosts(), "localhost"))
    if extra_provider is not None:
        extra_folder = folder / "extra-tls"
        extra_folder.mkdir()
        extra_ca_path = enable_provider_tls(extra_provider[0], extra_folder, extra_provider[1])
        upstream_ca.write_bytes(upstream_ca.read_bytes() + b"\n" + extra_ca_path.read_bytes())
    return upstream_ca


def _default_session(config: RuntimeConfig, *, protocol_probe: bool) -> SessionCredentials | None:
    return create_session(config.state_dir) if config.mode.dlp_enabled and not protocol_probe else None


def _session_registry(config: RuntimeConfig, *, protocol_probe: bool) -> dict[str, str]:
    registry_id = secrets.token_hex(16) if protocol_probe else prepare_session_registry(config.state_dir)[0]
    return {"state_dir": str(config.state_dir.resolve()), "registry_id": registry_id}


def fixture_directory(privacy_dir: Path | None) -> nullcontext[str] | tempfile.TemporaryDirectory[str]:
    if privacy_dir is None:
        return tempfile.TemporaryDirectory(prefix="dlp-integration-")
    return nullcontext(str(privacy_dir))


def _stats_disabled(stats_unavailable: bool, quiet: bool, capture_stats: bool) -> bool:
    return stats_unavailable or (quiet and not capture_stats)


@contextmanager
def running_stack(
    *, stats_unavailable: bool = False, invalid_policy: bool = False, upstream_timeout_seconds: int | None = None,
    mode: Mode = Mode.COMBINED, trusted_upstream: bool = True, protocol_probe: bool = False,
    routes_file: Path | None = None, token_fixture: bool = False,
    policy_file: Path | None = None,
    route_policy: RoutePolicy = RoutePolicy.COMPATIBLE,
    responder: Callable[[str, dict[str, Any]], tuple[str, bytes]] | None = None,
    extra_provider: tuple[MockProvider, Sequence[str]] | None = None,
    scanner_failure: bool = False,
    privacy_dir: Path | None = None, privacy_canary: str = "",
    event_log: bool = False, capture_stats: bool = False,
    coding_eval: tuple[int, int] | None = None,
    codex_eval: tuple[int, int, bool, str] | None = None,
) -> Iterator[RunningStack]:
    quiet = any((protocol_probe, token_fixture, responder is not None))
    with (
        fixture_directory(privacy_dir) as temp,
        MockProvider(quiet=quiet, token_fixture=token_fixture, responder=responder) as provider,
    ):
        folder = Path(temp)
        config = replace(
            fixture_config(
                folder, mode, _stats_disabled(stats_unavailable, quiet, capture_stats),
                routes_file=routes_file, event_log=event_log,
            ),
            route_policy=route_policy,
        )
        host_map = dict.fromkeys(extra_provider[1], extra_provider[0].server_port) if extra_provider else None
        upstream_ca = _prepare_upstream_tls(folder, config, provider, extra_provider)
        commands = local_services(config, provider.server_port, upstream_ca if trusted_upstream else None)
        thread = Thread(target=provider.serve_forever, daemon=True)
        thread.start()
        with patch.object(stack, "STATE", config.state_dir / "processes.json"):
            processes: list[tuple[str, int, Popen[bytes]]] = []
            try:
                if codex_eval:
                    host_map = {"chatgpt.com": provider.server_port}
                env = child_environment(
                    folder, config, provider.server_port, upstream_timeout_seconds, policy_file=policy_file, host_map=host_map,
                )
                configure_fixture(env, invalid_policy=invalid_policy, protocol_probe=protocol_probe, privacy_dir=privacy_dir)
                if privacy_canary:
                    env["DLP_TEST_PRIVACY_CANARY"] = privacy_canary
                env["DLP_TEST_MEASURE_TOKENS"] = str(int(quiet))
                _configure_observers(env, coding_eval, codex_eval)
                env["DLP_TEST_FAIL_SCAN"] = str(int(scanner_failure))
                processes = stack.launch_services(
                    commands, env, config, quiet=quiet, cwd=folder if quiet else privacy_dir or stack.ROOT,
                    bounded_logs=False, session_registry=_session_registry(config, protocol_probe=protocol_probe),
                )
                wait_for_fixture(processes, config)
                yield RunningStack(
                    folder, config.proxy_port, provider,
                    {name: process for name, _port, process in processes},
                    session=_default_session(config, protocol_probe=protocol_probe),
                )
            finally:
                try:
                    stack.stop(config)
                    for _name, _port, process in processes:
                        process.wait(timeout=5)
                    if any(map(stack_health.listening, config.ports)):
                        raise AssertionError("A proxy service remained listening after cleanup")
                finally:
                    provider.release_stream.set()
                    provider.release_stalled_request.set()
                    provider.shutdown()
                    thread.join()


def _configure_observers(
    env: dict[str, str], coding_eval: tuple[int, int] | None, codex_eval: tuple[int, int, bool, str] | None,
) -> None:
    if coding_eval is not None:
        env["DLP_TEST_CODING_EVAL"] = json.dumps(coding_eval)
    if codex_eval:
        env["DLP_TEST_CODEX_EVAL"] = json.dumps(codex_eval)


def configure_fixture(env: dict[str, str], *, invalid_policy: bool, protocol_probe: bool, privacy_dir: Path | None) -> None:
    if privacy_dir is not None:
        env.update(TEMP=str(privacy_dir), TMP=str(privacy_dir), TMPDIR=str(privacy_dir), DLP_TEST_PRIVACY_DIR=str(privacy_dir))
    if invalid_policy:
        Path(env["DLP_POLICY_FILE"]).write_text("unknown_key = true\n", encoding="utf-8")
    if protocol_probe:
        env["DLP_TEST_PROTOCOL_PROBE"] = "1"


class FullStackTests(unittest.TestCase):
    def test_transient_artifact_detector_flags_discarded_canaries(self) -> None:
        original = "AKIA" + secrets.token_hex(8).upper()
        for event in ("os.remove", "os.rename"):
            with self.subTest(event=event), tempfile.TemporaryDirectory() as temp:
                folder = Path(temp)
                aliased_folder = folder / ".." / folder.name
                path = folder / "temporary-file"
                args = (str(path), -1) if event == "os.remove" else ("replacement", str(path), -1, -1)
                failure = folder / "transient-privacy-failure"
                path.write_bytes(b"public fixture")
                inspect_transient_artifact(aliased_folder, privacy_markers(original), event, args)
                self.assertFalse(failure.exists())
                path.write_bytes(original.encode("utf-16-le"))
                inspect_transient_artifact(aliased_folder, privacy_markers(original), event, args)
                self.assertTrue(failure.is_file())

    def test_diagnostic_artifacts_exclude_original_after_shutdown(self) -> None:
        for mode in (Mode.DLP_ONLY, Mode.COMBINED):
            with self.subTest(mode=mode):
                self._check_diagnostic_artifacts(mode)

    def _check_diagnostic_artifacts(self, mode: Mode) -> None:
        original = "AKIA" + secrets.token_hex(8).upper()
        case = provider_cases(original)[0]
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            with running_stack(mode=mode, privacy_dir=folder, privacy_canary=original) as services:
                status, restored = services.request(case)
                self.assertEqual(status, 200)
                self.assertTrue(original.encode() in restored, "Expected local restoration")
                status, error = services.request(case, b"{" + original.encode())
                self.assertEqual((status, error), (422, b"DLP could not sanitize the request"))
                self.assertEqual(len(services.provider.requests()), 1)
                self.assertFalse(original in json.dumps(services.provider.requests()))
            self.assertTrue((folder / "logs" / "dlp-stats.json").is_file())
            self.assertGreater((folder / "failure-trace.txt").stat().st_size, 0)
            for name in services.processes:
                self.assertTrue((folder / "logs" / f"{name}.log").is_file())
            self.assertFalse((folder / "transient-privacy-failure").exists(), "Private marker in a discarded artifact")
            markers = privacy_markers(original)
            for path in folder.rglob("*"):
                if path.is_file():
                    data = path.read_bytes()
                    self.assertFalse(any(marker in data for marker in markers), "Private marker in fixture artifact")

    def test_strict_route_policy_blocks_unmapped_requests_before_forwarding(self) -> None:
        mapped = provider_cases(CANARY)[0]
        unknown = replace(mapped, path="/v1/synthetic-unregistered?marker=private-query")
        sensitive_key = replace(mapped, body={**mapped.body, "metadata": {CANARY: "fixture"}})
        for policy in RoutePolicy:
            with self.subTest(policy=policy), running_stack(mode=Mode.DLP_ONLY, route_policy=policy) as services:
                status, restored = services.request(mapped)
                self.assertEqual(status, 200)
                self.assertIn(CANARY.encode(), restored)
                with services.response(mapped, method="GET") as invalid:
                    self.assertEqual(invalid.status, 415)
                status, body = services.request(unknown)
                strict = policy == RoutePolicy.STRICT
                self.assertEqual(status, 403 if strict else 200)
                if strict:
                    self.assertNotIn(b"private-query", body)
                status, body = services.request(sensitive_key)
                self.assertEqual(status, 422 if strict else 200)
                if strict:
                    self.assertEqual(body, b"DLP detected sensitive data in a JSON key")
                upstream = services.provider.requests()
                self.assertEqual([path for path, _ in upstream], [mapped.path] if strict else [
                    mapped.path, unknown.path.partition("?")[0], mapped.path,
                ])
                self.assertNotIn(CANARY, json.dumps(upstream[0]))
                self._assert_unmapped_stats(services, strict=strict)
                self._assert_unintercepted_auth(services)
                self._assert_unmapped_stats(services, strict=strict)

    def _assert_unmapped_stats(self, services: RunningStack, *, strict: bool) -> None:
        stats_path = services.folder / "logs" / "dlp-stats.json"
        expected = {"allowed": int(not strict), "blocked": int(strict)}
        deadline = time.monotonic() + 8
        raw = stack_fs.read_text_retry(stats_path)
        while time.monotonic() < deadline:
            if json.loads(raw)["unmapped_routes"] == expected:
                break
            time.sleep(0.05)
            raw = stack_fs.read_text_retry(stats_path)
        self.assertEqual(json.loads(raw)["unmapped_routes"], expected)
        report = stack_dlp_stats.read_dlp_report(stats_path, 0)
        self.assertEqual(report["unmapped_routes"], expected)
        for marker in ("synthetic-unregistered", "private-query", CANARY):
            self.assertNotIn(marker, raw)

    def _assert_unintercepted_auth(self, services: RunningStack) -> None:
        # Trust only the origin fixture CA. Intercepting this tunnel would fail TLS.
        context = ssl.create_default_context(cafile=str(services.folder / "provider-ca.pem"))
        with closing(http.client.HTTPSConnection(LOOPBACK, services.port, context=context, timeout=20)) as connection:
            connection.set_tunnel("localhost", services.provider.server_port)
            connection.request("POST", "/oauth/token", b"{}", {"Content-Type": "application/json"})
            with connection.getresponse() as response:
                self.assertEqual(response.status, 200)
                response.read()
        self.assertEqual(services.provider.requests()[-1][0], "/oauth/token")

    def test_provider_stream_protocols_in_all_modes(self) -> None:
        for mode in Mode:
            with running_stack(mode=mode, responder=provider_protocol_stream) as services:
                for case in self._provider_stream_cases():
                    with self.subTest(mode=mode, path=case.path, fixture_revision=REVISION):
                        self._assert_provider_stream(services, case, mode)

    def test_clients_receive_explicit_errors_on_truncated_provider_streams(self) -> None:
        def truncated(path: str, body: dict[str, Any]) -> tuple[str, bytes]:
            mime, wire = provider_protocol_stream(path, body)
            frames = decode_stream(wire)
            return mime, encode_stream(frames[:-1])

        with running_stack(mode=Mode.DLP_ONLY, responder=truncated) as services:
            for case in self._provider_stream_cases():
                with self.subTest(path=case.path):
                    status, raw = services.request(case)
                    self.assertEqual(status, 200)
                    frames = decode_stream(raw)
                    event, payload = frames[-1]
                    if not isinstance(payload, dict):
                        self.fail("expected a provider error object")
                    if case.path.endswith("/messages"):
                        self.assertEqual((event, payload["type"]), ("error", "error"))
                        self.assertEqual(payload["error"]["code"], "malformed_stream")
                    elif case.path.endswith("/responses"):
                        self.assertEqual((event, payload["code"]), ("error", "malformed_stream"))
                    elif case.path.endswith("/completions"):
                        self.assertEqual((event, payload["error"]["code"]), (None, "malformed_stream"))
                    else:
                        self.assertEqual((event, payload["error"]["status"]), (None, "INTERNAL"))
                        self.assertEqual(payload["error"]["code"], 502)

    def _provider_stream_cases(self) -> list[ProviderCase]:
        cases = []
        for case in provider_cases(CANARY):
            if case.path.endswith(":generateContent"):
                cases.append(replace(case, path=case.path.replace(":generateContent", ":streamGenerateContent") + "?alt=sse"))
            else:
                body = {**case.body, "stream": True}
                if case.path.endswith("/chat/completions"):
                    body["stream_options"] = {"include_usage": True}
                cases.append(replace(case, body=body))
        return cases

    def _assert_provider_stream(self, services: RunningStack, case: ProviderCase, mode: Mode) -> None:
        path = case.path.partition("?")[0]
        with services.response(case) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers.get_content_type(), "text/event-stream")
            actual = stream_contract(response.read())
        self.assertTrue(actual == stream_contract(encode_stream(TRANSCRIPTS[path](CANARY))),
                        "Stream events or reconstructed channels differ from the fixture")
        upstream_path, upstream_body = services.provider.requests()[-1]
        self.assertEqual(upstream_path, path)
        self.assertEqual(CANARY in json.dumps(upstream_body), not mode.dlp_enabled)

    def test_offline_coding_task_fidelity(self) -> None:
        from benchmarks.coding_fidelity import run_fidelity

        report = run_fidelity()
        for mode, result in report["modes"].items():
            for task in result["tasks"]:
                with self.subTest(mode=mode, task=task["task"]):
                    self.assertEqual(task["outcome"], "pass")

    def test_coding_eval_p04_scripted_matrix(self) -> None:
        from benchmarks.coding_eval.schedule import ARMS
        from benchmarks.coding_eval.scripted import exercise

        for arm in ARMS:
            with self.subTest(arm=arm):
                checks, observed, requests = exercise(arm, 17, 1)
                self.assertEqual(requests, 5)
                self.assertTrue(observed.healthy)
                self.assertEqual(observed.leak_hits, 0)
                self.assertTrue(all(checks.values()), [k for k, ok in checks.items() if not ok])
                self.assertEqual(all(observed.masked.values()), arm in ("combined", "dlp-only"))

    def test_managed_lifecycle_is_idempotent_and_restarts_only_owned_services(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlp-lifecycle-") as temp:
            folder = Path(temp)
            config = fixture_config(folder, Mode.DLP_ONLY, stats_unavailable=False)
            env = child_environment(folder, config, 0, None)
            with (patch.object(stack, "STATE", folder / "processes.json"),
                  patch.object(stack, "service_environment", return_value=env),
                  patch.dict(os.environ, {"DLP_POLICY_FILE": env["DLP_POLICY_FILE"]}),
                  redirect_stdout(StringIO()), redirect_stderr(warning := StringIO()), stack.stack_lock()):
                self._assert_lifecycle_cycle(config, warning)

    def _assert_lifecycle_cycle(self, config: RuntimeConfig, warning: StringIO) -> None:
        try:
            self.assertEqual(stack.status(config)["state"], "STOPPED")
            stack.start(config)
            current = stack.read_state(stack.STATE).processes
            self.assertEqual(stack.status(config)["state"], "READY")
            stack.start(config)
            self.assertEqual(stack.read_state(stack.STATE).processes, current)
            stack.restart(config)
            self.assertIn("may interrupt active agent sessions", warning.getvalue())
            self.assertNotEqual(stack.read_state(stack.STATE).processes, current)
            self.assertEqual(stack.status(config)["state"], "READY")
        finally:
            stack.stop(config)
        self.assertEqual(stack.status(config)["state"], "STOPPED")
        self.assertFalse(stack.STATE.exists())

    def test_doctor_observes_json_and_sse_in_the_selected_mode(self) -> None:
        from agent_dlp import cli as agent_dlp

        profiles = ((Mode.DLP_ONLY, RoutePolicy.STRICT), (Mode.COMPRESSION_ONLY, RoutePolicy.COMPATIBLE))
        for mode, policy in profiles:
            with (self.subTest(mode=mode, policy=policy), tempfile.TemporaryDirectory() as folder,
                  redirect_stdout(output := StringIO()), redirect_stderr(errors := StringIO())):
                user_state = Path(folder) / "processes.json"
                user_state.write_text("user stack fixture", encoding="utf-8")
                with patch.object(stack, "STATE", user_state):
                    status = agent_dlp.main(["--mode", mode, "--route-policy", policy, "doctor", "--protocol-probe", "--json"])
                self.assertEqual(user_state.read_text(encoding="utf-8"), "user stack fixture")
                self.assertEqual(status, 0, output.getvalue())
                self.assertEqual(errors.getvalue(), "")
                self._assert_probe_report(output.getvalue(), mode)
                self._assert_strict_probe(json.loads(output.getvalue())["diagnostics"], policy)

    def test_status_reports_combined_strict_probe_separately_from_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(output := StringIO()):
            with patch.object(stack, "STATE", Path(folder) / "processes.json"):
                code = agent_dlp.main([
                    "--state-dir", folder, "--mode", Mode.COMBINED, "--route-policy", RoutePolicy.STRICT,
                    "status", "--protocol-probe", "--json",
                ])
            self.assertEqual(list(Path(folder).iterdir()), [])
        self.assertEqual(code, 0, output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual(report["state"], "STOPPED")
        health = report["functional_health"]
        self.assertEqual((health["status"], health["scope"]), ("pass", "isolated_synthetic"))
        self.assertEqual((health["mode"], health["route_policy"]), (Mode.COMBINED, RoutePolicy.STRICT))
        self.assertEqual([result["transport"] for result in health["routes"]], ["json", "sse", "sse_chunked_split"])
        self._assert_strict_probe(health["diagnostics"], RoutePolicy.STRICT)
        self._assert_private_probe_output(output.getvalue())

    def _assert_strict_probe(self, checks: list[dict[str, Any]], policy: RoutePolicy) -> None:
        strict = [(item["status"], item["count"]) for item in checks if item["id"] == "PROBE_STRICT_ROUTE_POLICY"]
        self.assertEqual(strict, [("pass", 0)] if policy == RoutePolicy.STRICT else [])

    def _assert_probe_report(self, payload: str, mode: Mode) -> None:
        report = json.loads(payload)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["mode"], mode)
        self.assertIs(report["dlp_enabled"], mode.dlp_enabled)
        self.assertEqual([result["transport"] for result in report["routes"]], ["json", "sse", "sse_chunked_split"])
        for result in report["routes"]:
            self.assertEqual(result["route"], "openai.responses")
            stages = result["stages"]
            self.assertEqual(len(stages), 5)
            self.assertEqual([(stage["status"], stage["count"]) for stage in stages[:4]], [("pass", 1)] * 4)
            expected = ("pass", 1) if mode.dlp_enabled else ("not_applicable", 0)
            self.assertEqual((stages[4]["status"], stages[4]["count"]), expected)
        self._assert_private_probe_output(payload)

    def test_doctor_classifies_malformed_response_and_keeps_probe_artifacts_private(self) -> None:
        from agent_dlp import cli as agent_dlp
        from agent_dlp import diagnostics

        with running_stack(mode=Mode.DLP_ONLY, protocol_probe=True) as services:
            case = diagnostics._probe_sample("json")
            case.body["metadata"]["scenario"] = "malformed"
            result = diagnostics.probe_route(services, case, "json", Mode.DLP_ONLY)
            self.assertEqual([stage.status for stage in result.stages], ["pass", "pass", "pass", "fail", "not_run"])
            self.assertEqual(services.events(), [{"recognized": True, "accepted": True}])
            self.assertEqual(sorted(path.name for path in (services.folder / "logs").iterdir()),
                             ["mitmdump.log", "processes.json"])
            self._assert_private_probe_output((services.folder / "addon-events.jsonl").read_text(encoding="utf-8"))
        fixture = diagnostics.Diagnostic("PROBE_FIXTURE", "pass", 1)
        with patch.object(diagnostics, "_protocol_probe", return_value=([fixture], [result])):
            for options in ([], ["--json"]):
                with redirect_stdout(output := StringIO()), redirect_stderr(errors := StringIO()):
                    self.assertEqual(agent_dlp.main(["--mode", Mode.DLP_ONLY, "doctor", "--protocol-probe", *options]), 1)
                self.assertEqual(errors.getvalue(), "")
                self.assertIn("PROBE_RESPONSE_COMPLETION", output.getvalue())
                self._assert_private_probe_output(output.getvalue())

    def test_doctor_distinguishes_unavailable_route_and_scanner_failure(self) -> None:
        from agent_dlp import diagnostics

        case = diagnostics._probe_sample("json")
        with running_stack(mode=Mode.DLP_ONLY, route_policy=RoutePolicy.STRICT,
                           protocol_probe=True, scanner_failure=True) as services:
            unknown = replace(case, path="/v1/synthetic-unregistered")
            unmapped = diagnostics.probe_route(services, unknown, "json", Mode.DLP_ONLY)
            scan_failed = diagnostics.probe_route(services, case, "json", Mode.DLP_ONLY)
            self.assertEqual(services.provider.requests(), [])
        self.assertEqual([stage.id for stage in unmapped.stages if stage.status == "fail"], ["PROBE_ROUTE_RECOGNITION"])
        self.assertEqual([stage.id for stage in scan_failed.stages if stage.status == "fail"], ["PROBE_REQUEST_ACCEPTANCE"])

    def test_doctor_distinguishes_restoration_failure_from_response_completion(self) -> None:
        from agent_dlp import diagnostics

        def responder(path: str, _body: dict[str, Any]) -> tuple[str, bytes]:
            return "application/json", json.dumps(fixture_response(path, "unexpected synthetic echo")).encode()

        with running_stack(mode=Mode.DLP_ONLY, protocol_probe=True, responder=responder) as services:
            result = diagnostics.probe_route(services, diagnostics._probe_sample("json"), "json", Mode.DLP_ONLY)
            strict = diagnostics._strict_route_probe(services)
        self.assertEqual([stage.status for stage in result.stages[:-1]], ["pass"] * 4)
        self.assertEqual((result.stages[-1].id, result.stages[-1].status), ("PROBE_PLACEHOLDER_RESTORATION", "fail"))
        self.assertEqual((strict.id, strict.status, strict.count), ("PROBE_STRICT_ROUTE_POLICY", "fail", 1))

    def _assert_private_probe_output(self, payload: str) -> None:
        from agent_dlp.diagnostics import PROBE_KEY, PROBE_QUERY

        for fragment in (CANARY, OTHER_CANARY, PROBE_KEY, PROBE_QUERY, "integration-fixture", "[REDACTED_", "/v1/responses"):
            self.assertNotIn(fragment, payload)

    def test_dlp_only_restores_json_and_streams_without_headroom(self) -> None:
        with running_stack(mode=Mode.DLP_ONLY) as services:
            self.assertEqual(set(services.processes), {"mitmdump"})
            self._assert_json_round_trips(services)
            cases = provider_cases(CANARY)
            self.assertEqual(services.provider.auth_at_origin, [(case.host, True) for case in cases])
            case = cases[0]
            case.body["stream"] = True
            status, body = services.request(case)
            self.assertEqual(status, 200)
            self._assert_stream(body, CANARY)
            status, _ = services.request(case, b"{" + CANARY.encode())
            self.assertEqual(status, 422)
            received = json.dumps(services.provider.requests())
            self.assertNotIn(CANARY, received)
            placeholders = PLACEHOLDER.findall(received)
            self.assertEqual(len(placeholders), len(cases) + 1)
            self.assertEqual(len(set(placeholders)), 1)
            self._assert_stateful_multi_turn_restoration(services, placeholders[0])

    def test_extended_stats_from_loopback_json_and_sse(self) -> None:
        literal = "synthetic-project-literal"
        model = "synthetic-private-model"
        query = "synthetic-private-query"
        with tempfile.TemporaryDirectory() as temp:
            policy = Path(temp) / "policy.toml"
            policy.write_text(f'[deny_terms]\nPROJECT = ["{literal}"]\n', encoding="utf-8")
            with running_stack(mode=Mode.DLP_ONLY, policy_file=policy) as services:
                self._send_stats_fixtures(services, literal, model, query)
                path = services.folder / "logs" / "dlp-stats.json"
                raw, saved = self._await_stats_snapshot(path)
                with redirect_stdout(output := StringIO()):
                    self.assertEqual(agent_dlp.main([
                        "--mode", "dlp-only", "--state-dir", str(path.parent), "stats", "--json",
                    ]), 0)
                report = json.loads(output.getvalue())["dlp"]
                self.assertEqual(report["stats_schema_version"], 2)
                self.assertEqual(report["policy"]["deny_terms_count"], 1)
                self.assertEqual(report["vault"]["minted_total"], 2)
                self.assertEqual(report["vault"]["reused_total"], 1)
                self.assertEqual(report["requests"], 2)
                self.assertEqual(report["restoration"], saved["restoration"])
                self.assertEqual(report["restoration"], {
                    "responses_json": 1, "responses_sse": 1, "placeholders_restored_total": 3,
                    "expected_mapping_misses_total": 0,
                    "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0},
                })
                self.assertIn("generativelanguage.googleapis.com/v1beta/models/{model}:generateContent", report["by_endpoint"])
                for content in (raw, output.getvalue()):
                    for private in (CANARY, literal, model, query):
                        self.assertNotIn(private, content)

    def _send_stats_fixtures(self, services: RunningStack, literal: str, model: str, query: str) -> None:
        gemini = ProviderCase(
            "generativelanguage.googleapis.com", f"/v1beta/models/{model}:generateContent?key={query}",
            {"contents": [{"role": "user", "parts": [{"text": f"{CANARY} {literal}"}]}]},
        )
        streaming = provider_cases(CANARY)[0]
        streaming.body["stream"] = True
        for case in (gemini, streaming):
            status, body = services.request(case)
            self.assertEqual(status, 200)
            self.assertIn(CANARY.encode(), body)
        upstream = json.dumps(services.provider.requests())
        self.assertNotIn(CANARY, upstream)
        self.assertNotIn(literal, upstream)

    def _await_stats_snapshot(self, path: Path) -> tuple[str, dict[str, Any]]:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            raw = path.read_text(encoding="utf-8")
            snapshot = json.loads(raw)
            if snapshot["requests"] == 2 and snapshot["in_flight"] == 0:
                return raw, snapshot
            time.sleep(0.05)
        raise AssertionError("DLP statistics did not record terminal cleanup")

    def _await_event_lines(self, path: Path, expected: int) -> list[str]:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if path.is_file():
                lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
                if len(lines) == expected:
                    return lines
            time.sleep(0.05)
        raise AssertionError(f"Expected {expected} lines in {path}")

    def _assert_no_private_markers(self, text: str, markers: Sequence[str]) -> None:
        for private in markers:
            self.assertNotIn(private, text)

    def _assert_exported_snapshot(self, path: Path, expected_redactions: int, markers: Sequence[str]) -> None:
        self.assertTrue(path.is_file())
        raw = path.read_text(encoding="utf-8")
        self._assert_no_private_markers(raw, markers)
        data = json.loads(raw)
        self.assertIn("collected_at", data)
        self.assertEqual(data["dlp"]["redactions_total"], expected_redactions)

    def test_event_log_and_stats_export_from_loopback(self) -> None:
        literal = "synthetic-project-literal"
        model = "synthetic-private-model"
        query = "synthetic-private-query"
        markers = (CANARY, literal, model, query)
        with tempfile.TemporaryDirectory() as temp:
            temp_dir = Path(temp)
            policy = temp_dir / "policy.toml"
            policy.write_text(f'[deny_terms]\nPROJECT = ["{literal}"]\n', encoding="utf-8")
            export_path = temp_dir / "exported-stats.json"
            stack_dir = temp_dir / "stack"
            stack_dir.mkdir()
            with running_stack(mode=Mode.DLP_ONLY, policy_file=policy, event_log=True, privacy_dir=stack_dir) as services:
                self._send_stats_fixtures(services, literal, model, query)
                rejected_case = ProviderCase("api.openai.com", "/v1/responses", {})
                with services.response(rejected_case, b"", method="GET") as resp:
                    self.assertEqual(resp.status, 415)
                    resp.read()
                logs_dir = services.folder / "logs"
                _, saved = self._await_stats_snapshot(logs_dir / "dlp-stats.json")
                events_path = logs_dir / "dlp-events.jsonl"
                lines = self._await_event_lines(events_path, 3)
                self._assert_no_private_markers(events_path.read_text(encoding="utf-8"), markers)
                events = [json.loads(line) for line in lines]
                self.assertEqual(sorted(e["outcome"] for e in events), ["protected", "protected", "rejected"])
                self.assertEqual(sorted(str(e["response_mime"]) for e in events), ["None", "json", "sse"])
                self.assertEqual(sum(e["redactions_total"] for e in events), saved["redactions_total"])
                self.assertEqual(sum(e["placeholders_restored"] for e in events), saved["restoration"]["placeholders_restored_total"])
                with redirect_stdout(StringIO()):
                    self.assertEqual(agent_dlp.main([
                        "--mode", "dlp-only", "--state-dir", str(logs_dir), "stats", "--export", str(export_path),
                    ]), 0)
                self._assert_exported_snapshot(export_path, saved["redactions_total"], markers)
                stack.write_state(stack.STATE, replace(stack.read_state(stack.STATE), phase=Phase.READY, operator=None))
            self._assert_exported_snapshot(logs_dir / "last-run-stats.json", saved["redactions_total"], markers)

    def _usage_sse_responder(self, path: str, body: dict[str, Any]) -> tuple[str, bytes]:
        if path == "/v1/responses":
            frames = [
                ("response.created", {"type": "response.created", "response": {"id": "r1", "status": "in_progress"}}),
                ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "m1", "delta": "ok"}),
                (
                    "response.completed",
                    {
                        "type": "response.completed",
                        "response": {
                            "id": "r1",
                            "status": "completed",
                            "model": "gpt-6.2-sol",
                            "usage": {
                                "input_tokens": 1000,
                                "input_tokens_details": {"cached_tokens": 800},
                                "output_tokens": 60,
                                "output_tokens_details": {"reasoning_tokens": 15},
                            },
                        },
                    },
                ),
            ]
            return "text/event-stream", encode_stream(frames)
        frames = [
            (
                "message_start",
                {
                    "type": "message_start",
                    "message": {
                        "id": "msg_1",
                        "type": "message",
                        "role": "assistant",
                        "model": "claude-opus-5-5",
                        "usage": {"input_tokens": 120, "cache_read_input_tokens": 3000, "cache_creation_input_tokens": 200},
                    },
                },
            ),
            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}}),
            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 90}}),
            ("message_stop", {"type": "message_stop"}),
        ]
        return "text/event-stream", encode_stream(frames)

    def test_upstream_usage_sse_reconciliation_for_openai_and_anthropic(self) -> None:
        from datetime import UTC, datetime

        from agent_dlp.stack.report import build_session_report

        started = datetime.now(UTC)
        with tempfile.TemporaryDirectory() as temp:
            temp_dir = Path(temp)
            policy = temp_dir / "policy.toml"
            policy.write_text("", encoding="utf-8")
            with running_stack(
                mode=Mode.DLP_ONLY, policy_file=policy, responder=self._usage_sse_responder, capture_stats=True,
            ) as services:
                self.assertIsNotNone(services.session)
                scope_id = services.session.scope_id if services.session is not None else ""
                openai_case = ProviderCase("api.openai.com", "/v1/responses", {"input": CANARY, "stream": True})
                anthropic_case = ProviderCase("api.anthropic.com", "/v1/messages", {"messages": [{"role": "user", "content": CANARY}], "stream": True})
                for case in (openai_case, anthropic_case):
                    status, _ = services.request(case)
                    self.assertEqual(status, 200)
                stats_path = services.folder / "logs" / "dlp-stats.json"
                raw, _ = self._await_stats_snapshot(stats_path)
                self.assertNotIn(CANARY, raw)
                cfg = replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=services.folder / "logs")
                after = stack_stats.stats_report(config=cfg)
                report = build_session_report(
                    agent="codex", mode="dlp-only", scope_id=scope_id, exit_code=0,
                    started_at=started, ended_at=datetime.now(UTC), before_stats=None, after_stats=after, home=temp_dir,
                    provenance={},
                )
                upstream = report["proxy"]["upstream_usage"]
                self.assertEqual(upstream["scope"], "session")
                self.assertEqual(upstream["total"]["calls"], 2)
                self.assertEqual(upstream["total"]["uncached_input_tokens"], 320)
                self.assertEqual(upstream["total"]["cache_read_tokens"], 3800)
                self.assertEqual(upstream["total"]["cache_write_tokens"], 200)
                self.assertEqual(upstream["total"]["output_tokens"], 150)
                self.assertEqual(upstream["total"]["reasoning_tokens"], 15)
                self.assertEqual(upstream["by_model"]["gpt-6.2-sol"]["reasoning_tokens"], 15)
                self.assertEqual(upstream["by_model"]["claude-opus-5-5"]["cache_read_tokens"], 3000)

    def _assert_stateful_multi_turn_restoration(self, services: RunningStack, expected_placeholder: str) -> None:
        turn1 = provider_cases(CANARY)[0]
        status1, resp1 = services.request(turn1)
        self.assertEqual(status1, 200, resp1)
        self.assertIn(CANARY.encode(), resp1)
        (turn1_placeholder,) = PLACEHOLDER.findall(json.dumps(services.provider.requests()[-1][1]))
        self.assertEqual(turn1_placeholder, expected_placeholder)

        def echo_turn1(path: str, body: dict[str, Any]) -> tuple[str, bytes]:
            if body.get("stream"):
                return "text/event-stream", fixture_sse(turn1_placeholder)
            return "application/json", json.dumps(fixture_response(path, turn1_placeholder)).encode()

        services.provider.responder = echo_turn1
        try:
            clean_json = provider_cases("Clean follow-up delta with zero sensitive values")[0]
            status_json, body_json = services.request(clean_json)
            self.assertEqual(status_json, 200, body_json)
            self.assertIn(CANARY.encode(), body_json)
            self.assertNotIn(b"[REDACTED_SECRET_", body_json)
            self.assertEqual(PLACEHOLDER.findall(json.dumps(services.provider.requests()[-1][1])), [])

            clean_sse = provider_cases("Clean streaming follow-up delta")[0]
            clean_sse.body["stream"] = True
            status_sse, body_sse = services.request(clean_sse)
            self.assertEqual(status_sse, 200, body_sse)
            self._assert_stream(body_sse, CANARY)
            self.assertEqual(PLACEHOLDER.findall(json.dumps(services.provider.requests()[-1][1])), [])
        finally:
            services.provider.responder = None

    def test_stack_restart_invalidates_historical_restoration_mappings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlp-vault-restart-") as temp, MockProvider() as provider:
            folder = Path(temp)
            config = fixture_config(folder, Mode.DLP_ONLY, stats_unavailable=False)
            upstream_ca = enable_provider_tls(provider, folder, config.routes.hosts())
            env = child_environment(folder, config, provider.server_port, None)
            commands = local_services(config, provider.server_port, upstream_ca)
            server = Thread(target=provider.serve_forever, daemon=True)
            server.start()
            try:
                with (
                    patch.object(stack, "STATE", config.state_dir / "processes.json"),
                    patch.object(stack, "service_environment", return_value=env),
                    patch.object(stack, "service_commands", return_value=commands),
                    patch.dict(os.environ, {"DLP_POLICY_FILE": env["DLP_POLICY_FILE"]}),
                    redirect_stdout(StringIO()), redirect_stderr(StringIO()), stack.stack_lock(),
                ):
                    try:
                        stack.start(config)
                        services = RunningStack(folder, config.proxy_port, provider, {})
                        self._assert_vault_restart(config, services)
                    finally:
                        stack.stop(config)
                self.assertFalse(stack_health.listening(config.proxy_port))
            finally:
                provider.shutdown()
                server.join()

    def _assert_vault_restart(self, config: RuntimeConfig, services: RunningStack) -> None:
        seed = provider_cases(CANARY)[0]
        clean = provider_cases("Continue the conversation")[0]
        old_session = services.open_session()
        previous = replace(services, session=old_session)
        status, response = previous.request(seed)
        self.assertEqual(status, 200)
        self.assertIn(CANARY.encode(), response)
        (old_token,) = PLACEHOLDER.findall(json.dumps(services.provider.requests()[-1][1]))
        services.provider.responder = (
            lambda path, _body: ("application/json", json.dumps(fixture_response(path, old_token)).encode())
        )
        status, response = previous.request(clean)
        self.assertEqual(status, 200)
        self.assertIn(CANARY.encode(), response)

        stack.restart(config)
        self.assertFalse(session_exists(config.state_dir, old_session.scope_id))
        current = replace(services, session=services.open_session())
        status, response = current.request(clean)
        self.assertEqual(status, 200)
        self.assertIn(old_token.encode(), response)
        self.assertNotIn(CANARY.encode(), response)

        services.provider.responder = None
        status, response = current.request(seed)
        self.assertEqual(status, 200)
        self.assertIn(CANARY.encode(), response)
        (new_token,) = PLACEHOLDER.findall(json.dumps(services.provider.requests()[-1][1]))
        self.assertNotEqual(new_token, old_token)
        raw_stats = config.stats_file.read_text(encoding="utf-8")
        self.assertNotIn(CANARY, raw_stats)
        restoration = json.loads(raw_stats)["restoration"]
        self.assertEqual(restoration["expected_mapping_misses_total"], 0)
        for token in (old_token, new_token):
            self.assertNotIn(token, json.dumps(restoration))

    def test_session_vault_isolation_across_concurrent_conversations(self) -> None:
        with running_stack(mode=Mode.DLP_ONLY) as services:
            session_a = services.open_session()
            session_b = services.open_session()
            case = provider_cases(CANARY)[0]
            with ThreadPoolExecutor(max_workers=2) as pool:
                fut_a = pool.submit(services.request, case, proxy_auth=session_a.proxy_auth_header())
                fut_b = pool.submit(services.request, case, proxy_auth=session_b.proxy_auth_header())
                status_a, body_a = fut_a.result()
                status_b, body_b = fut_b.result()
            self.assertEqual((status_a, status_b), (200, 200))
            self.assertIn(CANARY.encode(), body_a)
            self.assertIn(CANARY.encode(), body_b)
            tokens = [PLACEHOLDER.findall(json.dumps(req[1]))[0] for req in services.provider.requests()]
            self.assertEqual(len(set(tokens)), 2)

            # Determine Session A's token via a single clean probe echoing each token.
            probe = provider_cases("Clean stateful follow-up")[0]
            tok_a = self._identify_scope_token(services, probe, session_a, tokens)

            def echo_tok_a(path: str, body: dict[str, Any]) -> tuple[str, bytes]:
                if body.get("stream"):
                    return "text/event-stream", fixture_sse(tok_a)
                return "application/json", json.dumps(fixture_response(path, tok_a)).encode()

            services.provider.responder = echo_tok_a
            try:
                # Session B, unauthenticated, and forged sessions cannot restore Session A's token.
                forged = replace(session_a, token=session_b.token).proxy_auth_header()
                for auth in (session_b.proxy_auth_header(), "", forged):
                    status_json, resp_json = services.request(probe, proxy_auth=auth)
                    self.assertEqual(status_json, 200)
                    self.assertNotIn(CANARY.encode(), resp_json)
                    self.assertIn(tok_a.encode(), resp_json)
                    sse_probe = provider_cases("Clean SSE follow-up")[0]
                    sse_probe.body["stream"] = True
                    status_sse, resp_sse = services.request(sse_probe, proxy_auth=auth)
                    self.assertEqual(status_sse, 200)
                    self.assertNotIn(CANARY.encode(), resp_sse)
                    self._assert_stream(resp_sse, tok_a)

                # Deleting Session A invalidates its restoration vault.
                services.close_session(session_a)
                status_after, resp_after = services.request(probe, proxy_auth=session_a.proxy_auth_header())
                self.assertEqual(status_after, 200)
                self.assertNotIn(CANARY.encode(), resp_after)
                self.assertIn(tok_a.encode(), resp_after)
            finally:
                services.provider.responder = None

    def _identify_scope_token(
        self, services: RunningStack, probe: ProviderCase, session: SessionCredentials, tokens: Sequence[str],
    ) -> str:
        for candidate in tokens:
            services.provider.responder = (
                lambda path, _body, tok=candidate: ("application/json", json.dumps(fixture_response(path, tok)).encode())
            )
            status, resp = services.request(probe, proxy_auth=session.proxy_auth_header())
            self.assertEqual(status, 200)
            if CANARY.encode() in resp:
                return candidate
        raise AssertionError("Session A did not restore any minted token")

    def test_dlp_only_rejects_untrusted_upstream_certificate(self) -> None:
        with running_stack(mode=Mode.DLP_ONLY, trusted_upstream=False) as services:
            status, response = services.request(provider_cases(CANARY)[0])
            self.assertEqual(status, 502)
            self.assertNotIn(CANARY.encode(), response)
            self.assertEqual(services.provider.requests(), [])

    def test_compression_only_routes_json_and_streams_without_dlp(self) -> None:
        with running_stack(mode=Mode.COMPRESSION_ONLY, invalid_policy=True) as services:
            self._assert_json_round_trips(services)
            case = provider_cases(CANARY)[0]
            case.body["stream"] = True
            status, body = services.request(case)
            self.assertEqual(status, 200)
            self._assert_stream(body, CANARY)
            self.assertIn(CANARY, json.dumps(services.provider.requests()))
            self.assertNotIn("[REDACTED_SECRET_", json.dumps(services.provider.requests()))
            self.assertFalse((services.folder / "logs" / "dlp-stats.json").exists())
            self.assertFalse(any(event["active"] for event in services.events()))
            self._assert_progressive_passthrough(services, case)
            self._assert_backend_unavailable(services, Mode.COMPRESSION_ONLY)

    def _assert_json_round_trips(self, services: RunningStack) -> None:
        for case in provider_cases(CANARY):
            with self.subTest(host=case.host, path=case.path):
                status, response = services.request(case)
                self.assertEqual(status, 200, response)
                self.assertIn(CANARY.encode(), response)
                self.assertNotIn(b"[REDACTED_SECRET_", response)

    def _assert_progressive_passthrough(self, services: RunningStack, case: ProviderCase) -> None:
        case.body["metadata"] = {"scenario": "disconnect"}
        try:
            with services.response(case) as response:
                self.assertEqual(response.status, 200)
                self.assertEqual(response.readline(), b": fixture connected\n")
                self.assertFalse(services.provider.stream_finished.is_set())
        finally:
            services.provider.release_stream.set()

    def test_stalled_provider_request_times_out_and_clears_mapping(self) -> None:
        with running_stack(upstream_timeout_seconds=2) as services:
            case = provider_cases(CANARY)[0]
            case.body["metadata"] = {"scenario": "stall"}
            with services.response(case) as response:
                self.assertEqual(response.status, 502)
                self.assertNotIn(CANARY.encode(), response.read())
                logs = (services.folder / "logs" / "openai.log").read_text(encoding="utf-8")
                self.assertTrue("Integration fixture upstream read timed out" in logs,
                                "Headroom did not observe an upstream read timeout")
                self.assertNotIn(CANARY, logs)
                (boundary,) = [event for event in services.events() if event["phase"] == "sanitized"]
                self.assertTrue(boundary["active"])
                self.assertFalse(services.wait_for_cleanup(boundary["flow"])["active"])

            forwarded = json.dumps(services.provider.requests())
            self.assertNotIn(CANARY, forwarded)
            self.assertEqual(set(PLACEHOLDER.findall(forwarded)), set(boundary["placeholders"]))
            self.assertTrue(boundary["placeholders"])

    def test_provider_json_round_trips(self) -> None:
        with running_stack() as services:
            self._assert_json_round_trips(services)
            observed = services.provider.requests()
            self.assertEqual(len(observed), len(provider_cases(CANARY)))
            forwarded = json.dumps(observed)
            self.assertNotIn(CANARY, forwarded)
            self.assertEqual(len(PLACEHOLDER.findall(forwarded)), len(observed))
            clean = provider_cases("Clean synthetic fixture")[0]
            status, response = services.request(clean)
            self.assertEqual(status, 200, response)
            self.assertEqual(services.provider.requests()[-1][1]["input"], clean.body["input"])
            self.assertNotIn(CANARY, (services.folder / "logs" / "dlp-stats.json").read_text(encoding="utf-8"))
            self._assert_backend_unavailable(services)

    def _assert_backend_unavailable(self, services: RunningStack, mode: Mode = Mode.COMBINED) -> None:
        backend = services.processes["openai"]
        backend.terminate()
        backend.wait(timeout=8)
        observed = services.provider.requests()
        status, _response = services.request(provider_cases(CANARY)[0])
        self.assertEqual(status, 502)
        self.assertEqual(services.provider.requests(), observed)
        if mode.dlp_enabled:
            flow = [event["flow"] for event in services.events() if event["phase"] == "sanitized"][-1]
            self.assertFalse(services.wait_for_cleanup(flow)["active"])

    def test_streaming_parallel_and_telemetry_failure(self) -> None:
        with running_stack(stats_unavailable=True) as services:
            cases = [provider_cases(secret)[0] for secret in (CANARY, OTHER_CANARY)]
            for case in cases:
                case.body["stream"] = True
            with ThreadPoolExecutor(max_workers=2) as workers:
                results = list(workers.map(services.request, cases))
            for (status, response), secret in zip(results, (CANARY, OTHER_CANARY), strict=True):
                self.assertEqual(status, 200, response)
                self._assert_stream(response, secret)
            status, response = services.request(cases[0], b"{invalid " + CANARY.encode())
            self.assertEqual((status, response), (422, b"DLP could not sanitize the request"))
            self.assertEqual(len(services.provider.requests()), 2)
            self._assert_parallel_boundaries(services)
            self._assert_stream_disconnect(services)
            self._assert_malformed_response(services)
            logs = "".join(path.read_text(encoding="utf-8") for path in (services.folder / "logs").glob("*.log"))
            self.assertNotIn(CANARY, logs)
            self.assertNotIn(OTHER_CANARY, logs)
            self.assertEqual(logs.count("DLP could not update local statistics"), 1)

    def _assert_stream(self, response: bytes, secret: str) -> None:
        frames = [json.loads(line[6:]) for line in response.splitlines() if line.startswith(b"data: {")]
        deltas = [frame["delta"] for frame in frames if frame["type"] == "response.output_text.delta"]
        args = [frame["delta"] for frame in frames if frame["type"] == "response.function_call_arguments.delta"]
        self.assertEqual("".join(deltas), secret)
        self.assertEqual(json.loads("".join(args)), {"value": secret})

    def _assert_parallel_boundaries(self, services: RunningStack) -> None:
        boundaries = [event for event in services.events() if event["phase"] == "sanitized"]
        self.assertEqual(len(boundaries), 2)
        self.assertTrue(all(not event["raw"] for event in boundaries))
        tokens = {token for event in boundaries for token in event["placeholders"]}
        forwarded = json.dumps(services.provider.requests())
        self.assertNotIn(CANARY, forwarded)
        self.assertNotIn(OTHER_CANARY, forwarded)
        self.assertEqual(set(PLACEHOLDER.findall(forwarded)), tokens)
        self.assertEqual(len(tokens), 2)
        for event in boundaries:
            self.assertFalse(services.wait_for_cleanup(event["flow"])["active"])

    def _assert_stream_disconnect(self, services: RunningStack) -> None:
        case = provider_cases(CANARY)[0]
        case.body.update(stream=True, metadata={"scenario": "disconnect"})
        with services.response(case) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.readline(), b": fixture connected\n")
        flow = [event["flow"] for event in services.events() if event["phase"] == "sanitized"][-1]
        try:
            terminal = services.wait_for_cleanup(flow)
            self.assertEqual(terminal["phase"], "error")
            self.assertFalse(terminal["active"])
        finally:
            services.provider.release_stream.set()

    def _assert_malformed_response(self, services: RunningStack) -> None:
        case = provider_cases(CANARY)[0]
        case.body["metadata"] = {"scenario": "malformed"}
        _status, response = services.request(case)
        self.assertNotIn(CANARY.encode(), response)
        flow = [event["flow"] for event in services.events() if event["phase"] == "sanitized"][-1]
        self.assertFalse(services.wait_for_cleanup(flow)["active"])

    def test_invalid_policy_prevents_partial_stack_readiness(self) -> None:
        with (
            self.assertRaisesRegex(RuntimeError, r"(?s)mitmdump exited.*Unknown policy key"),
            running_stack(invalid_policy=True),
        ):
            self.fail("Invalid policy let the stack become ready")

    def test_gemini_v1_preserves_google_destination_across_auth_profiles(self) -> None:
        case = provider_cases(CANARY)[3]

        def reply(path: str, body: dict[str, Any]) -> tuple[str, bytes]:
            if path.endswith(":streamGenerateContent"):
                return provider_protocol_stream(path.replace("/v1/", "/v1beta/"), body)
            if path.endswith(":countTokens"):
                return "application/json", b'{"totalTokens":15}'
            token = PLACEHOLDER.search(json.dumps(body))
            return "application/json", json.dumps(fixture_response(path, token.group() if token else CANARY)).encode()

        for mode in Mode:
            with self.subTest(mode=mode), MockProvider(quiet=True, responder=reply) as google:
                worker = Thread(target=google.serve_forever, daemon=True)
                worker.start()
                try:
                    with running_stack(mode=mode, extra_provider=(google, (case.host,)), responder=reply) as services:
                        self._check_gemini_v1(services, google, case, mode)
                        self.assertFalse(services.provider.requests())
                finally:
                    google.shutdown()
                    worker.join()

    def _check_gemini_v1(
        self, services: RunningStack, google: MockProvider, case: ProviderCase, mode: Mode,
    ) -> None:
        prefix = case.path.replace("/v1beta/", "/v1/").partition(":")[0]
        for headers in ({"Authorization": "Bearer integration-fixture"}, {"x-goog-api-key": "integration-fixture"}, None):
            for operation in ("generateContent", "streamGenerateContent?alt=sse", "countTokens"):
                path = f"{prefix}:{operation}"
                with self.subTest(operation=operation, headers=sorted(headers or {})):
                    before = len(google.requests())
                    with services.response(replace(case, path=path), provider_headers=headers) as response:
                        self.assertEqual(response.status, 200)
                        wire = response.read()
                    self.assertEqual(len(google.requests()), before + 1)
                    actual_path, body = google.requests()[-1]
                    self.assertEqual(actual_path, path.partition("?")[0])
                    payload = json.dumps(body)
                    self.assertEqual(CANARY in payload, not mode.dlp_enabled)
                    self.assertEqual(bool(PLACEHOLDER.search(payload)), mode.dlp_enabled)
                    self._assert_gemini_v1_response(actual_path, wire)

    def _assert_gemini_v1_response(self, path: str, wire: bytes) -> None:
        if path.endswith(":streamGenerateContent"):
            expected = encode_stream(TRANSCRIPTS[path.replace("/v1/", "/v1beta/")](CANARY))
            self.assertTrue(stream_contract(wire) == stream_contract(expected))
        elif path.endswith(":countTokens"):
            self.assertEqual(json.loads(wire), {"totalTokens": 15})
        else:
            self.assertTrue(json.loads(wire) == fixture_response(path, CANARY))

    def test_opencode_prefixed_chat_stream_keeps_original_gateway_path(self) -> None:
        host = "opencode.ai"
        path = "/inference/openai/v1/chat/completions"
        chat = "/v1/chat/completions"
        case = ProviderCase(host, path, {
            "model": "deepseek-v4.1-flash-free", "stream": True,
            "messages": [{"role": "tool", "tool_call_id": "read_1", "content": CANARY}],
        })

        def reply(_path: str, body: dict[str, Any]) -> tuple[str, bytes]:
            return provider_protocol_stream(chat, body)

        with tempfile.TemporaryDirectory() as temp:
            pack = Path(temp) / "opencode.toml"
            pack.write_text(
                f'schema_version = 1\n[[routes]]\nhost = "{host}"\npath_pattern = "{path}"\n'
                f'backend = "openai"\nforward_base_url = "https://{host}"\n'
                f'forward_original_path = true\nheadroom_path = "{chat}"\nlabel_mode = "exact"\n',
                encoding="utf-8",
            )
            # DLP-only wraps the provider socket in TLS. Headroom's loopback stub uses HTTP.
            for mode in (Mode.DLP_ONLY, Mode.COMBINED):
                with self.subTest(mode=mode), MockProvider(quiet=True, responder=reply) as gateway:
                    self._check_prefixed_stream(case, mode, gateway, pack)

    def _check_prefixed_stream(self, case: ProviderCase, mode: Mode, gateway: MockProvider, pack: Path) -> None:
        worker = Thread(target=gateway.serve_forever, daemon=True)
        worker.start()
        try:
            with running_stack(
                mode=mode, routes_file=pack, route_policy=RoutePolicy.STRICT,
                extra_provider=(gateway, (case.host,)), responder=gateway.responder,
            ) as services:
                status, wire = services.request(case)
                self.assertEqual(status, 200)
                self.assertFalse(services.provider.requests())
                self.assertEqual(len(gateway.requests()), 1)
                actual_path, body = gateway.requests()[0]
                self.assertEqual(actual_path, case.path)
                self.assertFalse(CANARY in json.dumps(body))
                self.assertTrue(PLACEHOLDER.search(body["messages"][-1]["content"]))
                expected = encode_stream(TRANSCRIPTS["/v1/chat/completions"](CANARY))
                self.assertTrue(stream_contract(wire) == stream_contract(expected))
        finally:
            gateway.shutdown()
            worker.join()

    def test_external_route_pack_dlp_only_round_trip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlp-route-pack-") as temp:
            pack = Path(temp) / "custom-routes.toml"
            pack.write_text(
                'schema_version = 1\n'
                '[[routes]]\nhost = "gateway.internal.example"\n'
                'path_pattern = "/api/paas/v4/chat/completions"\n'
                'backend = "openai"\n',
                encoding="utf-8",
            )
            case = ProviderCase(
                "gateway.internal.example",
                "/api/paas/v4/chat/completions",
                {"model": "glm-4", "messages": [{"role": "user", "content": f"token={CANARY}"}]},
            )
            with running_stack(mode=Mode.DLP_ONLY, routes_file=pack) as services:
                status, response = services.request(case)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(response)["choices"][0]["message"]["content"], CANARY)
                observed = services.provider.requests()
                self.assertEqual(len(observed), 1)
                self.assertEqual(observed[0][0], case.path)
                self.assertNotIn(CANARY, json.dumps(observed[0][1]))

    def test_policy_edit_blocks_launch_until_explicit_restart(self) -> None:
        import argparse

        synthetic_term = "SyntheticAuditDenyTerm"
        with (
            tempfile.TemporaryDirectory(prefix="dlp-policy-reload-") as temp,
            MockProvider(
                responder=lambda path, body: ("application/json", json.dumps(fixture_response(path, body["input"])).encode()),
            ) as provider,
        ):
            folder = Path(temp)
            config = fixture_config(folder, Mode.DLP_ONLY, stats_unavailable=False)
            policy_file = folder / "policy.toml"
            policy_file.write_text('[deny_terms]\nPROJECT = ["InitialTerm"]\n', encoding="utf-8")
            upstream_ca = enable_provider_tls(provider, folder, config.routes.hosts())
            thread = Thread(target=provider.serve_forever, daemon=True)
            thread.start()
            orig_service_env = stack.service_environment
            orig_service_cmds = stack.service_commands

            def build_env(cfg: RuntimeConfig, *_args: object, **kwargs: object) -> dict[str, str]:
                fp = kwargs.get("policy_fingerprint")
                base = orig_service_env(cfg, policy_fingerprint=str(fp) if fp is not None else None)
                base.update(
                    PYTHONPATH=os.pathsep.join((str(SOURCE.parents[1]), str(SOURCE.parents[1] / "src"))), DLP_TEST_ADDON="1", DLP_TEST_FOLDER=str(folder),
                    DLP_TEST_PROVIDER_PORT=str(provider.server_port), DLP_POLICY_FILE=str(policy_file),
                )
                return base

            def build_commands(cfg: RuntimeConfig, *_args: object, **_kwargs: object) -> list[tuple[str, int, list[str]]]:
                commands = orig_service_cmds(cfg)
                for name, _port, cmd in commands:
                    if name == "mitmdump":
                        cmd[2] = str(SOURCE)
                        cmd.extend(["--set", f"ssl_verify_upstream_trusted_ca={upstream_ca}"])
                return commands

            try:
                with (
                    patch.object(stack, "STATE", config.state_dir / "processes.json"),
                    patch.object(stack, "service_environment", side_effect=build_env),
                    patch.object(stack, "service_commands", side_effect=build_commands),
                    patch.dict(os.environ, {"DLP_POLICY_FILE": str(policy_file)}),
                    redirect_stdout(StringIO()),
                    redirect_stderr(StringIO()),
                ):
                    try:
                        with stack.stack_lock():
                            stack.start(config)
                        self.assertEqual(stack.status(config)["state"], Phase.READY)

                        policy_file.write_text(
                            f'[deny_terms]\nPROJECT = ["InitialTerm", "{synthetic_term}"]\n',
                            encoding="utf-8",
                        )
                        mismatch = stack.status(config)
                        self.assertEqual((mismatch["state"], mismatch["reason"]), (Phase.DEGRADED, "CONFIG_MISMATCH"))
                        with self.assertRaisesRegex(RuntimeError, "CONFIG_MISMATCH"):
                            stack.ensure(config)
                        with (
                            patch.object(agent_dlp, "_agent_command", return_value=["codex"]),
                            patch.object(agent_dlp.subprocess, "run") as launch,
                        ):
                            rc = agent_dlp.main([
                                "--mode", "dlp-only", "--state-dir", str(config.state_dir),
                                "--ca-dir", str(config.ca_dir), "--proxy-port", str(config.proxy_port),
                                "run", "codex",
                            ])
                            self.assertEqual(rc, 1)
                            launch.assert_not_called()
                        with self.assertRaisesRegex(RuntimeError, "unready"):
                            stack._legacy_action(argparse.Namespace(action="agent-env", agent_env="text"), config)

                        with stack.stack_lock():
                            stack.restart(config)
                        self.assertEqual(stack.status(config)["state"], Phase.READY)

                        services = RunningStack(folder, config.proxy_port, provider, {})
                        case = ProviderCase("api.openai.com", "/v1/responses", {"model": "gpt-4o", "input": synthetic_term})
                        status, body = services.request(case)
                        self.assertEqual(status, 200)
                        upstream_input = provider.requests()[-1][1]["input"]
                        self.assertNotEqual(upstream_input, synthetic_term)
                        self.assertRegex(upstream_input, r"^\[REDACTED_PROJECT_\d+\]$")
                        self.assertEqual(json.loads(body)["output"][0]["content"][0]["text"], synthetic_term)
                    finally:
                        with stack.stack_lock():
                            stack.stop(config)
            finally:
                provider.shutdown()
                thread.join()

    def test_custom_gateway_routes_to_gateway_not_default_provider_in_all_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dlp-gateway-routing-") as temp:
            root = Path(temp)
            omitted_pack = root / "gateway-omitted.toml"
            omitted_pack.write_text(
                'schema_version = 1\n'
                '[[routes]]\nhost = "gateway.internal.example"\n'
                'path_pattern = "/v1/chat/completions"\n'
                'backend = "openai"\n',
                encoding="utf-8",
            )
            gateway_case = ProviderCase(
                "gateway.internal.example",
                "/v1/chat/completions",
                {"model": "glm-4", "messages": [{"role": "user", "content": f"token={CANARY}"}]},
            )
            openai_case = ProviderCase(
                "api.openai.com",
                "/v1/chat/completions",
                {"model": "gpt-4o", "messages": [{"role": "user", "content": f"token={CANARY}"}]},
            )
            for mode in Mode:
                with self.subTest(mode=mode), MockProvider() as gateway_provider:
                    gw_thread = Thread(target=gateway_provider.serve_forever, daemon=True)
                    gw_thread.start()
                    try:
                        with running_stack(
                            mode=mode,
                            routes_file=omitted_pack,
                            extra_provider=(gateway_provider, ("gateway.internal.example",)),
                        ) as services:
                            status, response = services.request(gateway_case)
                            self.assertEqual(status, 200, response)
                            self.assertEqual(json.loads(response)["choices"][0]["message"]["content"], CANARY)
                            self.assertEqual(len(gateway_provider.requests()), 1)
                            self.assertEqual(len(services.provider.requests()), 0)
                            gw_payload = json.dumps(gateway_provider.requests()[0][1])
                            self.assertEqual(CANARY in gw_payload, not mode.dlp_enabled)
                            if mode.dlp_enabled:
                                self.assertRegex(gw_payload, PLACEHOLDER)

                            status2, response2 = services.request(openai_case)
                            self.assertEqual(status2, 200, response2)
                            self.assertEqual(json.loads(response2)["choices"][0]["message"]["content"], CANARY)
                            self.assertEqual(len(services.provider.requests()), 1)
                            self.assertEqual(len(gateway_provider.requests()), 1)
                    finally:
                        gateway_provider.shutdown()
                        gw_thread.join()

            override_pack = root / "gateway-override.toml"
            override_pack.write_text(
                'schema_version = 1\n'
                '[[routes]]\nhost = "gateway.internal.example"\n'
                'path_pattern = "/v1/chat/completions"\n'
                'backend = "openai"\n'
                'forward_base_url = "https://override.internal.example"\n',
                encoding="utf-8",
            )
            for mode in (Mode.COMBINED, Mode.COMPRESSION_ONLY):
                with self.subTest(override_mode=mode), MockProvider() as override_provider:
                    ov_thread = Thread(target=override_provider.serve_forever, daemon=True)
                    ov_thread.start()
                    try:
                        with running_stack(
                            mode=mode,
                            routes_file=override_pack,
                            extra_provider=(override_provider, ("override.internal.example",)),
                        ) as services:
                            status, response = services.request(gateway_case)
                            self.assertEqual(status, 200, response)
                            self.assertEqual(json.loads(response)["choices"][0]["message"]["content"], CANARY)
                            self.assertEqual(len(override_provider.requests()), 1)
                            self.assertEqual(len(services.provider.requests()), 0)
                    finally:
                        override_provider.shutdown()
                        ov_thread.join()

    def test_chunked_http1_split_sse_frame_does_not_terminate_stream(self) -> None:
        case = ProviderCase(
            "api.openai.com",
            "/v1/responses",
            {"model": "gpt-4o", "input": f"token={CANARY}", "stream": True, "metadata": {"scenario": "chunked_split"}},
        )
        with running_stack(mode=Mode.DLP_ONLY) as services:
            status, response = services.request(case)
            self.assertEqual(status, 200, response)
            self.assertIn(b"data: [DONE]", response)
            self._assert_stream(response, CANARY)
            stats = json.loads((services.folder / "logs" / "dlp-stats.json").read_text(encoding="utf-8"))
            self.assertEqual(stats["transport"], {
                "client_http": {"HTTP/1.1": 1},
                "response_framing": {"chunked": 1},
                "flow_errors": 0,
                "disconnect_before_terminal": 0,
                "disconnect_after_terminal": 0,
            })

    def test_policy_block_terms_and_media_images_block_before_forwarding(self) -> None:
        block_term = "IntegrationBlockedCodename"
        image_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        image_uri = f"data:image/png;base64,{image_b64}"
        control = ProviderCase("api.openai.com", "/v1/responses", {"model": "gpt-4o", "input": "clean control"})
        blocked_cases = (
            (
                ProviderCase(
                    "api.openai.com",
                    "/v1/responses",
                    {"model": "gpt-4o", "input": f"{CANARY} {block_term}"},
                ),
                "policy_blocked",
            ),
            (
                ProviderCase(
                    "api.anthropic.com",
                    "/v1/messages",
                    {
                        "model": "claude-sonnet-4",
                        "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": image_b64}}]}],
                    },
                ),
                "media_blocked",
            ),
            (
                ProviderCase(
                    "api.openai.com",
                    "/v1/chat/completions",
                    {
                        "model": "gpt-4o",
                        "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": image_uri}}]}],
                    },
                ),
                "media_blocked",
            ),
            (
                ProviderCase(
                    "api.openai.com",
                    "/v1/responses",
                    {
                        "model": "gpt-4o",
                        "input": [{"role": "user", "content": [{"type": "input_image", "image_url": image_uri}]}],
                    },
                ),
                "media_blocked",
            ),
            (
                ProviderCase(
                    "generativelanguage.googleapis.com",
                    "/v1beta/models/gemini-2.5-pro:generateContent",
                    {"contents": [{"role": "user", "parts": [{"inlineData": {"mimeType": "image/png", "data": image_b64}}]}]},
                ),
                "media_blocked",
            ),
        )
        with tempfile.TemporaryDirectory(prefix="dlp-block-policy-") as temp:
            policy_path = Path(temp) / "policy.toml"
            policy_path.write_text(
                f'media_images = "block"\n[block_terms]\nRESTRICTED = ["{block_term}"]\n',
                encoding="utf-8",
            )
            with running_stack(
                mode=Mode.DLP_ONLY, policy_file=policy_path, capture_stats=True, event_log=True,
            ) as services:
                for case, _reason in blocked_cases:
                    status, body = services.request(case)
                    self.assertEqual(status, 403, body)
                    self.assertNotIn(block_term.encode("utf-8"), body)
                    self.assertNotIn(image_b64.encode("utf-8"), body)
                    self.assertNotIn(CANARY.encode("utf-8"), body)
                status, response = services.request(control)
                self.assertEqual(status, 200, response)
                self.assertEqual([path for path, _ in services.provider.requests()], [control.path])
                self._assert_blocked_policy_artifacts(services, len(blocked_cases), (block_term, image_b64, CANARY))
            # Invalid media_images value prevents stack startup.
            bad_policy = Path(temp) / "bad-media.toml"
            bad_policy.write_text('media_images = "invalid"\n', encoding="utf-8")
            with self.assertRaises(PolicyError), running_stack(mode=Mode.DLP_ONLY, policy_file=bad_policy):
                pass

    def _assert_blocked_policy_artifacts(
        self, services: RunningStack, expected_count: int, markers: tuple[str, ...],
    ) -> None:
        stats_path = services.folder / "logs" / "dlp-stats.json"
        events_path = services.folder / "logs" / "dlp-events.jsonl"
        deadline = time.monotonic() + 8
        stats = json.loads(stack_fs.read_text_retry(stats_path))
        while time.monotonic() < deadline and stats["blocked_by_status"].get("403", 0) < expected_count:
            time.sleep(0.05)
            stats = json.loads(stack_fs.read_text_retry(stats_path))
        self.assertEqual(stats["blocked_by_status"]["403"], expected_count)
        self.assertEqual(stats["blocked_by_reason"], {"policy_blocked": 1, "media_blocked": 4})
        self.assertEqual(stats["vault"]["minted_total"], 0)
        stats_raw = stack_fs.read_text_retry(stats_path)
        events_raw = stack_fs.read_text_retry(events_path)
        for marker in markers:
            self.assertNotIn(marker, stats_raw)
            self.assertNotIn(marker, events_raw)
        parsed_events = [json.loads(line) for line in events_raw.splitlines() if line]
        blocked_events = [ev for ev in parsed_events if ev.get("status") == 403]
        self.assertEqual(len(blocked_events), expected_count)
        for ev in blocked_events:
            self.assertIn(ev["reason"], ("policy_blocked", "media_blocked"))
            self.assertTrue(ev["reason_explanation"])
            self.assertTrue(ev["reason_next_step"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

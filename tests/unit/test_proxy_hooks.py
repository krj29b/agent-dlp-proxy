import asyncio
import gzip
import json
import os
import stat
import tempfile
import unittest
import zlib
from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

from backports import zstd as zstd_codec
from mitmproxy import connection, ctx, exceptions, options
from mitmproxy.http import HTTPFlow, Request, Response
from mitmproxy.proxy import commands, events
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.layers import http as proxy_http
from mitmproxy.proxy.layers.http._events import (
    RequestData,
    RequestEndOfMessage,
    RequestHeaders,
)
from mitmproxy.proxy.layers.http._hooks import HttpErrorHook, HttpRequestHook

from agent_dlp import config as runtime_config
from agent_dlp.config import (
    DEFAULT_CONFIG,
    SNAPSHOT_ENV,
    ConfigError,
    Mode,
    RoutePolicy,
    VaultScope,
    load_runtime_config,
)
from agent_dlp.dlp import engine as engine_module
from agent_dlp.dlp import sse as sse_module
from agent_dlp.dlp.engine import (
    DEFAULT_SCOPE,
    MAX_MAPPINGS,
    MAX_SESSION_MAPPINGS,
    BudgetExceeded,
    Scanner,
    SessionVault,
)
from agent_dlp.dlp.policy import (
    Policy,
)
from agent_dlp.dlp.sse import MAX_BODY, SSE, restore_json
from agent_dlp.proxy import (
    events as proxy_events,
)
from agent_dlp.proxy import (
    request_handler as proxy_request_handler,
)
from agent_dlp.proxy import (
    resource_budget as proxy_resource_budget,
)
from agent_dlp.proxy import (
    response_handler as proxy_response_handler,
)
from agent_dlp.proxy import (
    telemetry as proxy_telemetry,
)
from agent_dlp.proxy import (
    transport as proxy_transport,
)
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.events import RequestOutcome
from agent_dlp.proxy.request_handler import classify_request
from agent_dlp.proxy.request_handler import scan_uncommitted as _scan_uncommitted
from agent_dlp.proxy.routes import (
    DEFAULT_ROUTES,
    RouteSpec,
)
from agent_dlp.proxy.session import (
    clear_sessions,
    create_session,
    delete_session,
    session_exists,
    sessions_dir,
    verify_proxy_authorization,
)
from agent_dlp.proxy.telemetry import (
    MAX_RECENT_EVENTS,
    DLPStats,
)
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack.stats import format_dlp_stats
from tests.unit.support import (
    FakeFlow,
    FakeMessage,
    FakeRequest,
    encode_sse,
    parse_sse_events,
)


class DlpHookTests(unittest.TestCase):
    def test_cancelled_response_keeps_snapshot_until_worker_done(self) -> None:
        async def scenario(folder: str, fail: bool) -> None:
            addon = self._make_addon(folder)
            started, resume = Event(), Event()
            snapshots: list[dict[str, str]] = []

            def paused(*args: Any) -> tuple[bytes, proxy_telemetry.Restoration]:
                snapshots.append(args[3])
                started.set()
                if not resume.wait(5) or fail:
                    raise ValueError("fixture")
                return b"{}", proxy_telemetry.Restoration()

            response = Response.make(200, b"{}")
            response.encode("gzip")
            with patch.object(proxy_response_handler, "restore_response_body", side_effect=paused):
                task = asyncio.create_task(addon._restore_flow_response(
                    response, "application/json", {"placeholder": "fixture"}, scope=None,
                    protocol=sse_module.StreamProtocol.GENERIC,
                ))
                try:
                    self.assertTrue(await asyncio.to_thread(started.wait, 3))
                    charged = addon.resource_metrics()["restoration_snapshot_bytes"]
                    self.assertGreater(charged, 0)
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                    self.assertEqual(addon.resource_metrics()["restoration_snapshot_bytes"], charged)
                    self.assertEqual(snapshots[0]["placeholder"], "fixture")
                finally:
                    resume.set()
                for _ in range(100):
                    if not snapshots[0]:
                        break
                    await asyncio.sleep(0.01)
                self.assertFalse(snapshots[0])
                self.assertEqual(addon.resource_metrics()["restoration_snapshot_bytes"], 0)

        with tempfile.TemporaryDirectory() as folder:
            for fail in (True, False):
                asyncio.run(scenario(folder, fail))

    def test_stalled_event_writer_does_not_block_flows(self) -> None:
        async def scenario(root: Path) -> None:
            path = root / "events.jsonl"
            stats = DLPStats(root / "stats.json", event_log=path)
            started, resume = Event(), Event()
            writer = proxy_events.EventLogWriter
            write = writer.write_lines

            def paused(target: proxy_events.EventLogWriter, lines: Sequence[bytes]) -> None:
                started.set()
                if not resume.wait(5):
                    raise TimeoutError
                write(target, lines)

            with patch.object(writer, "write_lines", paused), patch.object(proxy_events, "MAX_PENDING_EVENTS", 2):
                event = proxy_events.FlowEvent(outcome="protected")
                try:
                    await asyncio.wait_for(stats.record_outcome_async("requests", event=event), 1)
                    self.assertTrue(await asyncio.to_thread(started.wait, 1))
                    for _ in range(4):
                        await stats.record_outcome_async("requests", event=event)
                    self.assertEqual(stats.data["event_log_dropped"], 2)
                finally:
                    resume.set()
                    if stats._background_flush is not None:
                        await stats._background_flush
                self.assertEqual(len(path.read_bytes().splitlines()), 3)

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(scenario(Path(folder)))

    def test_event_log_backlog_limits_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "events.jsonl"
            stats = DLPStats(root / "stats.json", event_log=path, max_event_log_bytes=600)
            event = proxy_events.FlowEvent(outcome="protected")
            with (
                patch.object(proxy_events, "MAX_PENDING_EVENTS", 2),
                patch.object(stats, "_schedule_flush"),
            ):
                for _ in range(4):
                    stats.record_outcome_deferred("requests", event=event)
                self.assertEqual(stats.data["event_log_dropped"], 2)
            stats._flush_pending()
            self.assertLessEqual(path.stat().st_size, 600)
            self.assertTrue(path.with_name("events.jsonl.1").exists())
            with patch.object(proxy_events, "MAX_PENDING_EVENT_BYTES", 10):
                stats.record_outcome("requests", event=event)
            stats.record_outcome("requests", event=replace(event, endpoint="recovered"))
            self.assertIn("recovered", path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(stats.path.read_text(encoding="utf-8"))["event_log_dropped"], 3)

    def test_rewrites_invalidate_body_metadata_only_when_changed(self) -> None:
        headers = dict.fromkeys(("Content-Digest", "Content-MD5", "Signature", "Signature-Input"), "fixture")
        request = Request.make("POST", "https://example.invalid/", b"before", {**headers})
        proxy_transport.prepare_origin(request, 443, b"before")
        self.assertTrue(all(name in request.headers for name in headers))
        proxy_transport.prepare_origin(request, 443, b"after")
        self.assertFalse(any(name in request.headers for name in headers))
        response = Response.make(200, b"before", {**headers, "ETag": '"original"'})
        proxy_transport.replace_body(response, b"before")
        self.assertIn("etag", response.headers)
        proxy_transport.replace_body(response, b"after")
        self.assertNotIn("etag", response.headers)
        self.assertFalse(any(name in response.headers for name in headers))
        self.assertEqual(response.headers["content-length"], "5")

    def test_session_chmod_failure_checks_actual_permissions(self) -> None:
        from agent_dlp.proxy import session

        path = Path("sessions")
        with (
            patch.object(session, "os", SimpleNamespace(name="posix", geteuid=lambda: 42)),
            patch.object(Path, "chmod", side_effect=PermissionError),
            patch.object(Path, "lstat") as info,
        ):
            info.return_value = SimpleNamespace(st_uid=42, st_mode=0o40700)
            session._chmod_owner(path, 0o700)
            info.return_value.st_mode = 0o40755
            with self.assertRaisesRegex(PermissionError, "owner-only"):
                session._chmod_owner(path, 0o700)
            info.return_value.st_uid = 77
            with self.assertRaisesRegex(PermissionError, "owner"):
                session._chmod_owner(path, 0o700)

    def test_stats_warmup_and_overlapping_terminal_hooks(self) -> None:
        async def exercise(addon: DLP) -> None:
            body = b'{"password":"synthetic fixture"}'
            first = FakeFlow("stream", FakeRequest(content=gzip.compress(body), headers={
                "content-type": "application/json", "content-encoding": "gzip",
            }))
            second = FakeFlow("clean", FakeRequest(content=b"{}"))
            await asyncio.gather(*(addon.request(cast(HTTPFlow, flow)) for flow in (first, second)))
            self.assertEqual(addon.stats.data["in_flight"], 2)
            token = next(iter(addon.mappings[first.id]))
            first.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, first))
            stream = first.response.stream
            cut = len(token) // 2
            self.assertNotIn(token[:cut].encode(), b"".join(stream(self._stats_delta(token[:cut]))))
            output = b"".join(stream(self._stats_delta(token[cut:], extra=token)))
            self.assertEqual(output.count(b"synthetic fixture"), 2)
            malformed = f"data: {{ {token}\n\n".encode()
            self.assertIn(b"event: error", b"".join(stream(malformed)))
            addon.error(cast(HTTPFlow, first))
            addon.error(cast(HTTPFlow, first))
            await addon.response(cast(HTTPFlow, first))
            self.assertEqual(addon.stats.data["in_flight"], 1)
            self.assertEqual(stream.inner.mapping, {})
            second.response = FakeMessage(content=b'{"output":"clean"}', headers={"content-type": "application/json"})
            await addon.response(cast(HTTPFlow, second))
            self.assertEqual(second.response.content, b'{"output":"clean"}')
            self.assertFalse(addon.mappings)
            persisted = json.loads(addon.stats.path.read_bytes())
            self.assertEqual(persisted["in_flight"], 0)
            self.assertEqual(persisted["performance"]["bytes_scanned_total"], len(body) + 2)
            self.assertEqual(persisted["restoration"], {
                "responses_json": 1, "responses_sse": 1, "placeholders_restored_total": 2,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 1, "sse_abort": 1, "output_limit": 0},
            })

        with tempfile.TemporaryDirectory() as folder:
            addon = DLP(Path(folder) / "dlp-stats.json")
            addon.running()
            baseline = json.loads(addon.stats.path.read_bytes())
            self.assertEqual(baseline["schema_version"], 2)
            self.assertNotIn("fingerprint_prefix", baseline["policy"])
            self.assertEqual(baseline["requests"], 0)
            self.assertEqual(baseline["vault"]["minted_total"], 0)
            cache = baseline["performance"]["span_cache"]
            self.assertEqual((cache["hits"], cache["misses"]), (0, 0))
            asyncio.run(exercise(addon))

    @staticmethod
    def _stats_delta(text: str, *, extra: str = "") -> bytes:
        frame = {"type": "response.output_text.delta", "item_id": "item", "delta": text, "extra": extra}
        return b"data: " + json.dumps(frame).encode() + b"\n\n"

    def test_sse_discards_substitutions_from_aborted_chunk(self) -> None:
        token = "[REDACTED_SECRET_123]"
        frame = self._stats_delta(token)
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for overflow in (b"x" * (len(frame) + 1), self._stats_delta(token[:12])):
                self._assert_aborted_stream(addon, token, frame, overflow)
            self.assertEqual(addon.stats.data["restoration"], {
                "responses_json": 0, "responses_sse": 2, "placeholders_restored_total": 4,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 0, "sse_abort": 2, "output_limit": 2},
            })

    def _assert_aborted_stream(self, addon: DLP, token: str, frame: bytes, overflow: bytes) -> None:
        stream = SSE({token: "synthetic fixture"}, max_pending_channels=0)
        response = FakeMessage(headers={"content-type": "text/event-stream"})
        response.stream = stream
        flow = cast(HTTPFlow, FakeFlow(response=response))
        addon.mappings[flow.id] = {}
        with patch("agent_dlp.dlp.sse.MAX_BODY", len(frame)), self.assertLogs("ai-dlp"):
            self.assertIn(b"synthetic fixture", stream(frame))
            failed = stream(frame + overflow)
            self.assertIn(b"synthetic fixture", failed)
            self.assertIn(b"event: error", failed)
            self.assertEqual(stream(frame), b"")
        addon.error(flow)
        asyncio.run(addon.response(flow))
        self.assertTrue(stream.aborted)
        self.assertEqual(stream.restored_placeholders, 2)
        self.assertFalse(stream.mapping or stream.pending or stream.buffer or addon.mappings)

    def _make_addon(self, folder: str) -> DLP:
        addon = DLP(Path(folder) / "dlp-stats.json")
        addon.scanner = Scanner(Policy())
        return addon

    def _run_http_request(
        self, addon: DLP, body: bytes, *, connection_error: str | None = None,
    ) -> tuple[HTTPFlow, list[tuple[str, int]], list[bytes]]:
        """Run mitmproxy's HTTP state machine with an in-memory downstream."""
        config = options.Options()
        config.add_option("stream_large_bodies", str | None, None, "")
        config.add_option("body_size_limit", str | None, None, "")
        config.add_option("validate_inbound_headers", bool, True, "")
        context = Context(connection.Client(peername=("127.0.0.1", 1), sockname=("127.0.0.1", 8080)), config)
        proxy_http.HttpLayer(context, proxy_http.HTTPMode.regular)
        stream = proxy_http.HttpStream(context, 1)
        request = Request.make("POST", "https://api.openai.com/v1/responses", body, {
            "content-type": "application/json",
        })
        pending: deque[events.Event] = deque([
            events.Start(), RequestHeaders(1, request, end_stream=False),
            RequestData(1, body), RequestEndOfMessage(1),
        ])
        destinations: list[tuple[str, int]] = []
        downstream: list[bytes] = []
        while pending:
            for command in stream.handle_event(pending.popleft()):
                match command:
                    case HttpRequestHook(flow=flow):
                        asyncio.run(addon.request(flow))
                        pending.appendleft(events.HookCompleted(command))
                    case HttpErrorHook(flow=flow):
                        addon.error(flow)
                        pending.appendleft(events.HookCompleted(command))
                    case commands.StartHook():
                        pending.appendleft(events.HookCompleted(command))
                    case proxy_http.GetHttpConnection(address=address):
                        destinations.append(address)
                        reply = (None, connection_error) if connection_error else (context.server, None)
                        pending.appendleft(proxy_http.GetHttpConnectionCompleted(command, reply))
                    case proxy_http.SendHttp(event=RequestData(data=data)):
                        downstream.append(data)
        return stream.flow, destinations, downstream

    def test_configure_requires_buffered_requests(self) -> None:
        addon = DLP()
        options = SimpleNamespace(stream_large_bodies=None)
        with patch.object(ctx, "options", options, create=True):
            addon.configure({"stream_large_bodies"})
            options.stream_large_bodies = 1024
            addon.configure({"unrelated"})
            with self.assertRaises(exceptions.OptionsError):
                addon.configure({"stream_large_bodies"})

    def test_classify_request_distinguishes_unmapped_and_rejected(self) -> None:
        request = Request.make("POST", "https://api.openai.com/v1/responses", b"{}", {
            "content-type": "application/json",
        })
        self.assertEqual(classify_request(request), (RequestOutcome.PROTECTED, 8782))
        request.method = "GET"
        self.assertEqual(classify_request(request), (RequestOutcome.REJECTED, 8782))
        request.path = "/v1/models"
        self.assertEqual(classify_request(request), (RequestOutcome.UNMAPPED_ALLOWED, None))
        strict = load_runtime_config(environ={"DLP_ROUTE_POLICY": "strict"})
        self.assertEqual(classify_request(request, strict), (RequestOutcome.UNMAPPED_BLOCKED, None))
        compression_only = replace(strict, mode=Mode.COMPRESSION_ONLY)
        self.assertEqual(classify_request(request, compression_only), (RequestOutcome.UNSUPPORTED, None))
        request.host = "auth.openai.com"
        self.assertEqual(classify_request(request, strict), (RequestOutcome.UNSUPPORTED, None))
        self.assertEqual(classify_request(request), (RequestOutcome.UNSUPPORTED, None))

    def test_mapped_request_is_blocked_without_ready_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = DLP(Path(folder) / "dlp-stats.json")
            request = FakeRequest(content=b'{"input":"sample"}')
            flow = FakeFlow(request=request)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertEqual(flow.response.status_code, 503)
            self.assertEqual(request.host, "api.openai.com")
            self.assertEqual(request.content, b'{"input":"sample"}')
            self.assertFalse(addon.mappings)
            self.assertEqual(addon.stats.data["blocked_by_status"], {"403": 0, "413": 0, "422": 0, "503": 1})

    def test_request_rejects_unsupported_formats_with_415(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            with_trailers = FakeRequest()
            with_trailers.trailers = {"x-extra": "sample"}
            bad_cases = [
                FakeRequest(method="GET", headers={"upgrade": "websocket"}),
                FakeRequest(method="GET"),
                FakeRequest(scheme="http"),
                FakeRequest(port=8443),
                FakeRequest(headers={"content-type": "text/plain"}),
                FakeRequest(headers={"content-type": "application/json", "content-encoding": "br"}),
                with_trailers,
            ]
            for req in bad_cases:
                flow = FakeFlow(request=req)
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                self.assertEqual(flow.response.status_code, 415)
            self.assertEqual(addon.stats.data["rejected"], len(bad_cases))
            self.assertEqual(
                addon.stats.data["rejected_by_reason"],
                {
                    "websocket_upgrade": 1,
                    "method": 1,
                    "transport": 2,
                    "content_type": 1,
                    "content_encoding": 1,
                    "trailers": 1,
                },
            )
            rendered = "\n".join(stack_stats.format_dlp_stats(addon.stats.path))
            self.assertIn("415 reasons:", rendered)
            self.assertIn("websocket_upgrade=1", rendered)
            self.assertIn("content_encoding=1", rendered)
            self.assertNotIn("br", rendered)

    def test_compressed_request_bodies_decompress_sanitize_and_block_bombs(self) -> None:
        secret = "sk-ant-api03-compressedBodyCanary1234567890"
        raw_json = json.dumps({"input": f"key={secret}"}).encode("utf-8")
        encoded_cases = [
            ("gzip", gzip.compress(raw_json)),
            ("deflate", zlib.compress(raw_json)),
            ("zstd", zstd_codec.compress(raw_json)),
        ]
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for encoding_name, compressed in encoded_cases:
                req = FakeRequest(
                    headers={"content-type": "application/json", "content-encoding": encoding_name},
                    content=compressed,
                )
                flow = FakeFlow(request=req)
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                self.assertIsNone(flow.response, encoding_name)
                self.assertNotIn("content-encoding", req.headers)
                self.assertNotIn(secret.encode(), req.content or b"")
                self.assertIn(b"[REDACTED_SECRET_", req.content or b"")

            bomb = gzip.compress(b"a" * (MAX_BODY + 1024))
            bomb_req = FakeRequest(
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                content=bomb,
            )
            bomb_flow = FakeFlow(request=bomb_req)
            asyncio.run(addon.request(cast(HTTPFlow, bomb_flow)))
            self.assertEqual(bomb_flow.response.status_code, 413)
            self.assertNotIn(bomb_flow.id, addon.mappings)

            zstd_bomb = zstd_codec.compress(b"a" * (MAX_BODY + 1024))
            zstd_req = FakeRequest(
                headers={"content-type": "application/json", "content-encoding": "zstd"},
                content=zstd_bomb,
            )
            zstd_flow = FakeFlow(request=zstd_req)
            asyncio.run(addon.request(cast(HTTPFlow, zstd_flow)))
            self.assertEqual(zstd_flow.response.status_code, 413)
            self.assertNotIn(zstd_flow.id, addon.mappings)

    def test_single_stream_codec_boundaries(self) -> None:
        limit = 1024
        with patch.object(proxy_transport, "MAX_BODY", limit):
            for encoding, compress in (("gzip", gzip.compress), ("deflate", zlib.compress), ("zstd", zstd_codec.compress)):
                with self.subTest(encoding=encoding):
                    decode = proxy_transport.decode_body
                    for payload in (b"", b"x" * limit):
                        self.assertEqual(decode(compress(payload), encoding), payload)
                    with self.assertRaises(proxy_transport.RequestTooLarge):
                        decode(compress(b"x" * (limit + 1)), encoding)
                    for wire, reason in (
                        (b"", "truncated_compressed_body"),
                        (compress(b"body")[:-1], "truncated_compressed_body"),
                        (b"invalid framing", "invalid_compressed_body"),
                        (compress(b"body") + b"suffix", "trailing_compressed_data"),
                        (compress(b"x" * limit) + compress(b"more"), "trailing_compressed_data"),
                    ):
                        with self.assertRaisesRegex(proxy_transport.BodyEncodingError, reason):
                            decode(wire, encoding)

    def test_trailing_compressed_data_rejected_by_proxy_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for encoding, compress in (("gzip", gzip.compress), ("deflate", zlib.compress), ("zstd", zstd_codec.compress)):
                with self.subTest(encoding=encoding):
                    headers = {"content-type": "application/json", "content-encoding": encoding}
                    content = compress(b"{}") + compress(b"{}")
                    flow = FakeFlow(request=FakeRequest(content=content, headers=headers))
                    with patch.object(addon, "forward") as forward:
                        asyncio.run(addon.request(cast(HTTPFlow, flow)))
                        forward.assert_not_called()
                    self.assertEqual((flow.response.status_code, flow.response.content), (422, b"trailing_compressed_data"))
                    self.assertNotIn(flow.id, addon.mappings)
                    for mime in ("application/json", "text/event-stream"):
                        flow.response = FakeMessage(content, {**headers, "content-type": mime})
                        addon.mappings[flow.id] = {}
                        with self.assertLogs("ai-dlp", level="WARNING"):
                            asyncio.run(addon.response(cast(HTTPFlow, flow)))
                        self.assertEqual(flow.response.status_code, 502)
                        self.assertEqual(json.loads(flow.response.content)["error"]["code"], "trailing_compressed_data")
                        self.assertNotIn(flow.id, addon.mappings)

    def test_request_blocks_oversized_and_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for content, status in ((b"{not-json", 422), (b"x" * (MAX_BODY + 1), 413), (b"[]", 422)):
                flow, destinations, downstream = self._run_http_request(addon, content)
                self.assertEqual((destinations, downstream), ([], []))
                self.assertEqual(flow.response and flow.response.status_code, status)
                self.assertFalse(addon.mappings)

            missing_body = FakeFlow(request=FakeRequest(content=None))
            asyncio.run(addon.request(cast(HTTPFlow, missing_body)))
            self.assertEqual(missing_body.response.status_code, 422)
            self.assertEqual(addon.stats.data["blocked"], 4)
            self.assertEqual(addon.stats.data["blocked_by_status"], {"403": 0, "413": 1, "422": 3, "503": 0})
            self.assertEqual(addon.stats.data["in_flight"], 0)

    def test_policy_block_terms_and_media_images_return_403_without_vault_commits(self) -> None:
        block_term = "SampleBlockedCodename"
        image_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            policy_path = root / "policy.toml"
            policy_path.write_text(
                f'media_images = "block"\n[block_terms]\nRESTRICTED = ["Sample", "{block_term}"]\n',
                encoding="utf-8",
            )
            stats_path = root / "dlp-stats.json"
            events_path = root / "dlp-events.jsonl"
            addon = DLP(stats_path, event_log_file=events_path)
            with (
                patch.dict(os.environ, {"DLP_POLICY_FILE": str(policy_path), "DLP_MODE": "dlp-only"}),
                redirect_stdout(StringIO()),
            ):
                addon.running()
            assert addon.scanner is not None
            cases = (
                (
                    json.dumps({"input": f"sk-ant-firstsecret1234567890abcdef {block_term}"}).encode("utf-8"),
                    "policy_blocked",
                    block_term,
                ),
                (
                    json.dumps({
                        "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": f"data:image/png;base64,{image_b64}"}}]}],
                    }).encode("utf-8"),
                    "media_blocked",
                    image_b64,
                ),
            )
            for raw, expected_reason, marker in cases:
                flow, destinations, downstream = self._run_http_request(addon, raw)
                self.assertEqual((destinations, downstream), ([], []))
                assert flow.response is not None
                self.assertEqual(flow.response.status_code, 403)
                self.assertNotIn(marker.encode("utf-8"), flow.response.content or b"")
                self.assertNotIn(marker, stats_path.read_text(encoding="utf-8"))
                self.assertNotIn(expected_reason + marker, events_path.read_text(encoding="utf-8"))
            self.assertEqual(addon.scanner.vault_metrics().minted_total, 0)
            self.assertEqual(addon.stats.data["blocked_by_status"]["403"], 2)
            self.assertEqual(addon.stats.data["blocked_by_reason"], {"policy_blocked": 1, "media_blocked": 1})
            rendered = "\n".join(stack_stats.format_dlp_stats(stats_path))
            self.assertIn("2 block", rendered)
            self.assertIn("images=block", rendered)
            self.assertIn("403", rendered)
            self.assertIn("policy_blocked", rendered)
            self.assertIn("media_blocked", rendered)
            event_lines = [json.loads(line) for line in events_path.read_text(encoding="utf-8").splitlines() if line]
            self.assertEqual([e["reason"] for e in event_lines], ["policy_blocked", "media_blocked"])
            for entry in event_lines:
                self.assertTrue(entry["reason_explanation"])
                self.assertTrue(entry["reason_next_step"])

    def test_forwarding_failure_blocks_request_and_clears_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            mapping = {"[REDACTED_SECRET_1]": "synthetic-secret"}
            with (
                patch.object(addon.scanner, "sanitize", return_value=({}, mapping)),
                patch.object(addon, "forward", side_effect=ValueError("synthetic-secret")),
            ):
                flow, destinations, downstream = self._run_http_request(addon, b'{"input":"synthetic-secret"}')
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(flow.response and flow.response.status_code, 422)
            self.assertFalse(addon.mappings)
            self.assertFalse(mapping)
            self.assertEqual(addon.stats.data["blocked"], 1)
            self.assertEqual(addon.stats.data["requests"], 0)
            self.assertEqual(addon.stats.data["vault"]["minted_total"], 0)
            self.assertEqual(addon.stats.data["performance"]["scan_latency_ms"]["count"], 1)
            self.assertNotIn("synthetic-secret", addon.stats.path.read_text(encoding="utf-8"))

    def test_http_layer_sanitizes_tools_before_forwarding(self) -> None:
        description_canary = "sk-test-tool-description-fixture"
        authorization = "Bearer fixture-credential"
        payload = {"tools": [
            {"type": "function", "name": "lookup", "description": f"Fixture {description_canary}"},
            {"type": "mcp", "server_label": "fixture", "headers": {"aUtHoRiZaTiOn": authorization}},
        ]}
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow, destinations, downstream = self._run_http_request(addon, json.dumps(payload).encode())
            self.assertEqual(destinations, [("127.0.0.1", 8782)])
            forwarded = json.loads(b"".join(downstream))
            description = forwarded["tools"][0]["description"]
            header = forwarded["tools"][1]["headers"]["aUtHoRiZaTiOn"]
            self.assertRegex(description, r"^Fixture \[REDACTED_SECRET_\d+\]$")
            self.assertRegex(header, r"^\[REDACTED_SECRET_\d+\]$")
            self.assertEqual(restore_json(forwarded, addon.mappings[flow.id]), payload)
            addon.error(flow)

    def test_http_layer_rejects_strict_json_fields_before_forwarding(self) -> None:
        canary = "sk-ant-" + "strict-fixture" * 4
        body = json.dumps({"input": [{"type": "function_call", "name": canary}]}).encode()
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            addon.config = replace(addon.config, route_policy=RoutePolicy.STRICT)
            flow, destinations, downstream = self._run_http_request(addon, body)
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(flow.response and flow.response.status_code, 422)
            self.assertEqual(flow.response and flow.response.raw_content, b"DLP detected sensitive data in a JSON metadata field")
            self.assertFalse(addon.mappings)
            self.assertNotIn(canary, addon.stats.path.read_text(encoding="utf-8"))

    def test_http_strict_json_preserves_clean_protocol_fields_and_authorization(self) -> None:
        canary = "sk-ant-" + "strict-fixture" * 4
        payload = {
            "model": "claude-sonnet-4-6", "max_tokens": 1024, "temperature": 0.5, "stream": False,
            "messages": [{"role": "user", "content": [{"type": "text", "text": canary}]}],
            "tools": [{"name": "lookup", "input_schema": {"type": "object"}}],
        }
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            addon.config = replace(addon.config, mode=Mode.DLP_ONLY, route_policy=RoutePolicy.STRICT)
            addon.forward = proxy_transport.prepare_origin
            authorization = "Bearer " + canary
            request = Request.make("POST", "https://api.anthropic.com/v1/messages", json.dumps(payload).encode(), {
                "content-type": "application/json", "authorization": authorization,
            })
            flow = FakeFlow(request=request)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertIsNone(flow.response)
            self.assertEqual(request.headers["authorization"], authorization)
            self.assertNotIn(canary.encode(), request.content or b"")
            self.assertEqual(restore_json(json.loads(request.content or b""), addon.mappings[flow.id]), payload)

    def test_http_layer_sends_only_sanitized_request_data(self) -> None:
        secret = "sk-test1234567890abcdefghij"
        body = json.dumps({"input": secret}).encode()
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow, destinations, downstream = self._run_http_request(addon, body)
            self.assertEqual(destinations, [("127.0.0.1", 8782)])
            sanitized = b"".join(downstream)
            self.assertNotIn(secret.encode(), sanitized)
            placeholder = json.loads(sanitized)["input"]
            self.assertRegex(placeholder, r"^\[REDACTED_SECRET_\d+\]$")
            self.assertEqual(addon.mappings[flow.id], {placeholder: secret})
            addon.error(flow)

            with patch.object(addon.scanner, "sanitize", side_effect=RuntimeError("synthetic scanner failure")):
                flow, destinations, downstream = self._run_http_request(addon, body)
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(flow.response and flow.response.status_code, 422)
            self.assertFalse(addon.mappings)

    def test_http_layer_blocks_serialization_failure_and_oversized_output(self) -> None:
        body = b'{"input":"synthetic fixture"}'
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for transformed, status in ((object(), 422), ("x" * 64, 413)):
                with self.subTest(status=status):
                    mapping = {"[REDACTED_SECRET_1]": "synthetic fixture"}
                    with (
                        patch.object(addon.scanner, "sanitize", return_value=({"input": transformed}, mapping)),
                        patch("agent_dlp.proxy.request_handler.MAX_BODY", 64),
                    ):
                        flow, destinations, downstream = self._run_http_request(addon, body)
                    self.assertEqual((destinations, downstream), ([], []))
                    self.assertEqual(flow.response and flow.response.status_code, status)
                    self.assertFalse(addon.mappings)
                    self.assertFalse(mapping)

    def test_http_layer_does_not_fall_back_on_downstream_connect_failure(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow, destinations, downstream = self._run_http_request(
                addon, b'{"input":"sk-test1234567890abcdefghij"}', connection_error="Connection refused",
            )
            self.assertEqual(destinations, [("127.0.0.1", 8782)])
            self.assertEqual(downstream, [])
            self.assertIsNotNone(flow.error)
            self.assertFalse(addon.mappings)
            self.assertEqual(addon.stats.data["in_flight"], 0)
            self.assertEqual(addon.stats.data["restoration"]["responses_json"], 0)

    def test_cancelled_request_discards_late_restoration_mapping(self) -> None:
        async def cancel_request(addon: DLP) -> None:
            flow = FakeFlow()
            mapping = {"[REDACTED_SECRET_1]": "synthetic fixture"}
            started: asyncio.Future[asyncio.Task[Any]] = asyncio.get_running_loop().create_future()
            release = asyncio.Event()

            async def finish_scan(function: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
                if function is not _scan_uncommitted:
                    return await real_to_thread(function, *args, **kwargs)
                worker = asyncio.current_task()
                assert worker is not None
                started.set_result(worker)
                await release.wait()
                return proxy_request_handler.ScanResult(b"{}", mapping, 2, False)

            real_to_thread = asyncio.to_thread
            with patch("agent_dlp.proxy.request_handler.asyncio.to_thread", new=finish_scan):
                request = asyncio.create_task(addon.request(cast(HTTPFlow, flow)))
                worker = await asyncio.wait_for(started, timeout=2)
                request.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await request
                release.set()
                await worker
            self.assertFalse(mapping)
            self.assertFalse(addon.mappings)
            self.assertEqual(flow.response.status_code, 422)
            self.assertEqual(flow.request.host, "api.openai.com")
            self.assertEqual(addon.stats.data["in_flight"], 0)
            self.assertEqual(addon.stats.data["vault"]["minted_total"], 0)
            self.assertEqual(addon.stats.data["performance"]["scan_latency_ms"]["count"], 0)

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(cancel_request(self._make_addon(folder)))

    def test_gemini_v1_forwarding_uses_route_origin_and_preserves_input(self) -> None:
        host = "generativelanguage.googleapis.com"
        path = "/v1/models/gemini-2.5-flash:generateContent?alt=json"
        spec = DEFAULT_ROUTES.match(host, path)
        assert spec is not None
        gateway = replace(spec, forward_base_url="https://gateway.example")
        self.assertEqual(gateway.headroom_origin(path), "https://gateway.example")
        self.assertIsNone(spec.headroom_origin(path.replace("/v1/", "/v1beta/")))
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for text in ("print('hello')", "sk-test1234567890abcdefghij"):
                request = FakeRequest(
                    host=host, path=path, content=json.dumps({"contents": [{"parts": [{"text": text}]}]}).encode(),
                    headers={"content-type": "application/json", "x-headroom-base-url": "https://wrong.invalid",
                             "x-headroom-original-path": "/other"},
                )
                flow = FakeFlow(request=request)
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                self.assertIsNone(flow.response)
                self.assertEqual(request.headers["x-headroom-base-url"], f"https://{host}")
                self.assertNotIn("x-headroom-original-path", request.headers)
                self.assertEqual(request.path, path)
                self.assertEqual(text.encode() in (request.content or b""), text.startswith("print"))

    def test_stats_omit_gemini_model_identifier(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            request = FakeRequest(
                host="generativelanguage.googleapis.com",
                path="/v1beta/models/private-model:generateContent?key=synthetic-key",
                content=b'{"input":"sk-test1234567890abcdefghij"}',
            )
            flow = FakeFlow(request=request)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertIsNone(flow.response)
            self.assertEqual(request.path, "/v1beta/models/private-model:generateContent?key=synthetic-key")
            stats = addon.stats.path.read_text(encoding="utf-8")
            self.assertIn("generativelanguage.googleapis.com/v1beta/models/{model}:generateContent", stats)
            self.assertEqual(json.loads(stats)["by_endpoint"], {
                "generativelanguage.googleapis.com/v1beta/models/{model}:generateContent": {
                    "requests": 1, "masked": 1, "redactions": 1,
                },
            })
            self.assertNotIn("private-model", stats)
            self.assertNotIn("synthetic-key", stats)

    def test_unwritable_stats_keep_scanner_ready_and_decisions_intact(self) -> None:
        secret = "sk-test1234567890abcdefghij"
        with tempfile.TemporaryDirectory() as folder:
            parent = Path(folder) / "not-a-directory"
            parent.touch()
            addon = DLP(parent / "stats.json")
            with patch("agent_dlp.proxy.addon.Scanner", return_value=Scanner(Policy())), self.assertLogs("ai-dlp") as logs:
                addon.running()
                flow, destinations, downstream = self._run_http_request(addon, json.dumps({"input": secret}).encode())
                self.assertEqual(destinations, [("127.0.0.1", 8782)])
                self.assertEqual(len(downstream), 1)
                self.assertNotIn(secret.encode(), downstream[0])
                addon.error(flow)
                invalid, destinations, downstream = self._run_http_request(addon, secret.encode())
            self.assertEqual((destinations, downstream), ([], []))
            self.assertEqual(invalid.response and invalid.response.raw_content, b"DLP could not sanitize the request")
            self.assertEqual(logs.output, ["WARNING:ai-dlp:DLP could not update local statistics"])

    def test_stats_preserve_snapshot_on_failure_and_recover_from_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "stats.json"
            path.write_text("corrupt", encoding="utf-8")
            stats = DLPStats(path)
            stats.reset()
            previous = path.read_bytes()
            with self.assertLogs("ai-dlp") as logs:
                with patch.object(Path, "replace", side_effect=InterruptedError("synthetic private diagnostic")):
                    stats.record_request({"[REDACTED_SECRET_1]": "synthetic fixture"})
                with patch("agent_dlp.proxy.telemetry.json.dumps", side_effect=TypeError("synthetic private diagnostic")):
                    stats.record_outcome("blocked")
            self.assertEqual(path.read_bytes(), previous)
            self.assertEqual(list(path.parent.iterdir()), [path])
            self.assertEqual(logs.output, ["WARNING:ai-dlp:DLP could not update local statistics"])
            stats.record_outcome("rejected")
            recovered = path.read_text(encoding="utf-8")
            self.assertNotIn("synthetic fixture", recovered)
            self.assertEqual(json.loads(recovered)["blocked"], 1)

    def test_concurrent_stats_updates_keep_counts_and_recent_limit(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "stats.json")
            mapping = {"[REDACTED_SECRET_1]": "synthetic fixture"}
            with ThreadPoolExecutor(max_workers=4) as workers:
                list(workers.map(stats.record_request, [mapping] * 32))
            snapshot = stats.path.read_text(encoding="utf-8")
            self.assertNotIn("synthetic fixture", snapshot)
            payload = json.loads(snapshot)
            self.assertEqual(payload["requests"], 32)
            self.assertEqual(payload["by_kind"], {"SECRET": 32})
            self.assertEqual(len(payload["recent"]), MAX_RECENT_EVENTS)

    def test_stats_retries_newer_generation_after_concurrent_write_failure(self) -> None:
        with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(max_workers=2) as workers:
            stats = DLPStats(Path(folder) / "dlp-stats.json")
            stats.reset()
            started, release, staged = Event(), Event(), Event()
            real_write = stats._write
            real_stage = stats._stage_snapshot

            def write(snapshot: str) -> None:
                if json.loads(snapshot)["requests"] == 1:
                    started.set()
                    if not release.wait(5):
                        raise TimeoutError
                    raise OSError("synthetic write failure")
                real_write(snapshot)

            def stage() -> bool:
                result = real_stage()
                if stats.data["requests"] == 2:
                    staged.set()
                return result

            with (
                patch.object(stats, "_write", side_effect=write),
                patch.object(stats, "_stage_snapshot", side_effect=stage),
                self.assertLogs("ai-dlp"),
            ):
                first = workers.submit(stats.record_request, {})
                self.assertTrue(started.wait(5))
                second = workers.submit(stats.record_request, {})
                try:
                    self.assertTrue(staged.wait(5))
                finally:
                    release.set()
                first.result(timeout=5)
                second.result(timeout=5)
            self.assertEqual(json.loads(stats.path.read_bytes())["requests"], 2)

    def test_event_log_disabled_by_default_and_enabled_lifecycle(self) -> None:
        secret = "sk-test1234567890abcdefghij"
        query_marker = "private-query-value"
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Disabled by default: zero event log file created.
            default_addon = self._make_addon(folder)
            req = FakeRequest(path=f"/v1/responses?k={query_marker}", content=json.dumps({"input": secret}).encode())
            flow = FakeFlow("f-default", req)
            asyncio.run(default_addon.request(cast(HTTPFlow, flow)))
            flow.response = FakeMessage(content=json.dumps({"output": next(iter(default_addon.mappings[flow.id]))}).encode(), headers={"content-type": "application/json"})
            asyncio.run(default_addon.response(cast(HTTPFlow, flow)))
            self.assertFalse((root / "dlp-events.jsonl").exists())

            # Enabled via event_log_file.
            events_path = root / "enabled" / "dlp-events.jsonl"
            addon = DLP(root / "enabled" / "dlp-stats.json", event_log_file=events_path)
            addon.scanner = Scanner(Policy())
            addon.stats.reset(policy=Policy(), scanner=addon.scanner, resources=addon.resource_metrics)

            # 1. Protected JSON flow.
            json_flow = FakeFlow("f-json", FakeRequest(path=f"/v1/responses?secret={query_marker}", content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, json_flow)))
            token = next(iter(addon.mappings[json_flow.id]))
            json_flow.response = FakeMessage(content=json.dumps({"output": token}).encode(), headers={"content-type": "application/json"})
            json_flow.response.status_code = 200
            asyncio.run(addon.response(cast(HTTPFlow, json_flow)))
            # Duplicate error hook after response does not double-emit.
            addon.error(cast(HTTPFlow, json_flow))

            # 2. Protected SSE flow.
            sse_flow = FakeFlow("f-sse", FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, sse_flow)))
            sse_token = next(iter(addon.mappings[sse_flow.id]))
            sse_flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            sse_flow.response.status_code = 200
            addon.responseheaders(cast(HTTPFlow, sse_flow))
            b"".join(sse_flow.response.stream(self._stats_delta(sse_token)))
            b"".join(sse_flow.response.stream(b"data: [DONE]\n\n"))
            asyncio.run(addon.response(cast(HTTPFlow, sse_flow)))

            # 3. Error terminal flow followed by duplicate response hook emits once.
            err_flow = FakeFlow("f-err", FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, err_flow)))
            err_flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, err_flow))
            addon.error(cast(HTTPFlow, err_flow))
            asyncio.run(addon.response(cast(HTTPFlow, err_flow)))

            # 4. Rejected 415, 414 path_length, 413 oversize headers, 422 bad encoding, 503 scanner unavailable.
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-415", FakeRequest(method="GET")))))
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-414", FakeRequest(path="/v1/responses/" + ("a" * 2100))))))
            oversize_headers = FakeFlow("f-413h", FakeRequest(headers={"content-type": "application/json", "content-length": str(MAX_BODY + 1)}))
            addon.requestheaders(cast(HTTPFlow, oversize_headers))
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-422", FakeRequest(content=b"not-gzip", headers={"content-type": "application/json", "content-encoding": "gzip"})))))
            saved_scanner = addon.scanner
            addon.scanner = None
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-503", FakeRequest(content=b"{}")))))
            addon.scanner = saved_scanner

            # 5. Compression-only mode emits zero DLP events.
            addon.config = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY)
            asyncio.run(addon.request(cast(HTTPFlow, FakeFlow("f-comp", FakeRequest(content=b"{}")))))
            addon.config = DEFAULT_CONFIG

            raw = events_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw)
            self.assertNotIn(query_marker, raw)
            records = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual(len(records), 8)
            self.assertEqual([r["outcome"] for r in records], [
                "protected", "protected", "protected", "rejected", "rejected", "blocked", "blocked", "blocked",
            ])
            self.assertEqual(records[0]["schema_version"], 1)
            self.assertEqual((records[0]["status"], records[0]["response_mime"], records[0]["placeholders_restored"]), (200, "json", 1))
            self.assertEqual((records[0]["redactions_total"], records[0]["by_kind"]), (1, {"SECRET": 1}))
            self.assertEqual((records[1]["response_mime"], records[1]["placeholders_restored"]), ("sse", 1))
            self.assertEqual(records[2]["reason"], "flow_error")
            self.assertEqual((records[3]["status"], records[3]["reason"]), (415, "method"))
            self.assertEqual((records[4]["status"], records[4]["reason"]), (414, "path_length"))
            self.assertEqual((records[5]["status"], records[5]["reason"]), (413, "request_too_large"))
            self.assertEqual((records[6]["status"], records[6]["reason"]), (422, "body_encoding"))
            self.assertEqual((records[7]["status"], records[7]["reason"]), (503, "scanner_unavailable"))

    def test_event_log_rotation_and_fail_open(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            events_path = root / "dlp-events.jsonl"
            stats = DLPStats(root / "dlp-stats.json", event_log=events_path, max_event_log_bytes=600)
            stats.reset()
            for idx in range(5):
                event = proxy_events.FlowEvent(
                    outcome="protected", endpoint=f"api.openai.com/v1/responses-{idx}", status=200,
                    request_bytes=128, scan_ms=1.2, redactions_total=1, by_kind={"SECRET": 1},
                    response_mime="json", placeholders_restored=1,
                )
                stats.record_outcome("requests", event=event)
            backup = root / "dlp-events.jsonl.1"
            self.assertTrue(events_path.is_file())
            self.assertTrue(backup.is_file())
            all_lines = backup.read_text(encoding="utf-8").splitlines() + events_path.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(all_lines), 2)
            self.assertLessEqual(events_path.stat().st_size, 600)

            # Fail-open when event log parent is a file: warns once, preserves stats, recovers.
            blocker = root / "blocked-dir"
            blocker.write_text("file", encoding="utf-8")
            fail_stats = DLPStats(root / "stats2.json", event_log=blocker / "dlp-events.jsonl")
            fail_stats.reset()
            sample_event = proxy_events.FlowEvent(outcome="rejected", endpoint="api.openai.com/v1/responses", status=415, reason="method")
            with self.assertLogs("ai-dlp") as logs:
                fail_stats.record_outcome("rejected", reason="method", status=415, event=sample_event)
                fail_stats.record_outcome("rejected", reason="method", status=415, event=sample_event)
            self.assertEqual(logs.output, ["WARNING:ai-dlp:DLP could not update local event log"])
            self.assertEqual(json.loads((root / "stats2.json").read_text(encoding="utf-8"))["rejected"], 2)
            blocker.unlink()
            fail_stats.record_outcome("rejected", reason="method", status=415, event=sample_event)
            self.assertTrue((blocker / "dlp-events.jsonl").is_file())

    def test_request_routes_openai_sanitizes_and_restores_json_response(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            secret = "sk-test1234567890abcdefghij"
            req = FakeRequest(
                host="api.openai.com",
                path="/v1/responses?foo=1",
                content=json.dumps({"input": f"key={secret}"}).encode(),
                headers={
                    "content-type": "application/json",
                    "x-headroom-base-url": "https://evil.example",
                    "x-headroom-original-path": "/evil",
                },
            )
            flow = FakeFlow(flow_id="f-openai", request=req)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            self.assertIsNone(flow.response)
            self.assertEqual((req.scheme, req.host, req.port), ("http", "127.0.0.1", 8782))
            self.assertEqual(req.host_header, "127.0.0.1:8782")
            self.assertNotIn("x-headroom-base-url", req.headers)
            self.assertNotIn("x-headroom-original-path", req.headers)
            assert req.content is not None
            sanitized = json.loads(req.content)
            self.assertNotIn(secret, sanitized["input"])
            placeholder = sanitized["input"].removeprefix("key=")

            flow.response = FakeMessage(
                content=json.dumps({"output": placeholder}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow)))
            self.assertEqual(json.loads(flow.response.content), {"output": secret})
            self.assertNotIn("f-openai", addon.mappings)
            recent = addon.stats.data["recent"]
            self.assertEqual(len(recent), 1)
            self.assertEqual(recent[0]["endpoint"], "api.openai.com/v1/responses")
            self.assertEqual(recent[0]["tokens"], [placeholder])
            self.assertNotIn("foo=1", json.dumps(recent))
            self.assertNotIn(secret, json.dumps(recent))

    def _codex_request(
        self, addon: DLP, *, stream: object = True, path: str = "/backend-api/codex/responses",
        host: str = "chatgpt.com", text: str = "clean",
    ) -> HTTPFlow:
        route = RouteSpec("chatgpt.com", "/backend-api/codex/responses(?:/compact)?", "openai",
                          forward_base_url="https://chatgpt.com", forward_original_path=True)
        addon.routes = DEFAULT_ROUTES.merge([route], [])
        body = json.dumps({"input": text, "stream": stream}).encode()
        request = FakeRequest(host=host, path=path, content=body)
        flow = cast(HTTPFlow, FakeFlow(request=request))
        asyncio.run(addon.request(flow))
        self.assertIsNone(flow.response)
        return flow

    def test_untyped_codex_stream_restores_and_records_usage(self) -> None:
        secret = "sk-test1234567890abcdefghij"
        for buffered in (False, True):
            with self.subTest(buffered=buffered), tempfile.TemporaryDirectory() as folder:
                addon = self._make_addon(folder)
                flow = self._codex_request(addon, text=f"key={secret}")
                token, = addon.mappings[flow.id]
                usage = {"input_tokens": 23, "output_tokens": 7}
                wire = encode_sse([
                    ("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "a", "delta": token}),
                    ("response.completed", {"type": "response.completed", "response": {
                        "status": "completed", "model": "fixture", "usage": usage,
                    }}),
                ])
                response = Response.make(200, wire)
                flow.response = response
                if buffered:
                    asyncio.run(addon.response(flow))
                    output = response.content
                else:
                    addon.responseheaders(flow)
                    stream_fn = response.stream
                    assert callable(stream_fn)
                    chunks, tail = stream_fn(wire), stream_fn(b"")
                    assert not isinstance(chunks, bytes) and not isinstance(tail, bytes)
                    output = b"".join((*chunks, *tail))
                    asyncio.run(addon.response(flow))
                assert output is not None
                self.assertIn(secret.encode(), output)
                self.assertNotIn(token.encode(), output)
                self.assertNotIn(flow.id, addon.mappings)
                stats = json.loads(addon.stats.path.read_text(encoding="utf-8"))
                self.assertEqual(stats["restoration"]["responses_sse"], 1)
                self.assertEqual(stats["upstream_usage"]["total"]["output_tokens"], 7)
                self.assertNotIn("content-type", response.headers)

    def test_untyped_codex_stream_counts_disconnect_once(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow = self._codex_request(addon)
            response = Response.make(200, b"")
            flow.response = response
            addon.responseheaders(flow)
            stream_fn = response.stream
            assert callable(stream_fn)
            stream_fn(encode_sse([("response.completed", {"type": "response.completed", "response": {"status": "completed"}})]))
            addon.error(flow)
            addon.error(flow)
            self.assertEqual(addon.stats.data["restoration"]["responses_sse"], 1)
            self.assertEqual(addon.stats.data["transport"]["disconnect_after_terminal"], 1)
            self.assertNotIn(flow.id, addon.mappings)

    def test_codex_sse_inference_requires_exact_route_stream_and_missing_header(self) -> None:
        cases: list[tuple[dict[str, Any], int, dict[str, str]]] = [
            ({"stream": False}, 200, {}), ({"stream": "true"}, 200, {}),
            ({"path": "/backend-api/codex/responses/compact"}, 200, {}),
            ({"host": "api.openai.com", "path": "/v1/responses"}, 200, {}),
            ({}, 403, {}), ({}, 200, {"content-type": "application/json"}),
            ({}, 200, {"content-type": "application/octet-stream"}),
        ]
        for request_args, status, headers in cases:
            with self.subTest(request_args=request_args, status=status, headers=headers), tempfile.TemporaryDirectory() as folder:
                addon = self._make_addon(folder)
                flow = self._codex_request(addon, **request_args)
                flow.response = Response.make(status, b"{}", headers)
                addon.responseheaders(flow)
                self.assertFalse(flow.response.stream)
                asyncio.run(addon.response(flow))
                self.assertEqual(addon.stats.data["restoration"]["responses_sse"], 0)

    def test_responseheaders_sets_sse_stream_and_error_clears_mapping(self):
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            mapping = {"[REDACTED_SECRET_1]": "sk-live-secret"}
            addon.mappings["f-sse"] = mapping
            sse_resp = FakeMessage(headers={"content-type": "text/event-stream", "content-length": "99"})
            flow = FakeFlow(flow_id="f-sse", response=sse_resp)
            addon.responseheaders(cast(HTTPFlow, flow))
            self.assertIsInstance(sse_resp.stream.inner, SSE)
            self.assertEqual(sse_resp.stream(b"data: {\"partial\":"), ())
            self.assertNotIn("content-length", sse_resp.headers)
            addon.error(cast(HTTPFlow, flow))
            self.assertNotIn("f-sse", addon.mappings)
            self.assertFalse(mapping)

    def test_passive_transport_diagnostics_record_protocol_framing_and_incomplete_disconnects(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            req = FakeRequest(content=b'{"input":"clean"}')
            req.http_version = "HTTP/1.1"
            flow = FakeFlow(flow_id="f-disc", request=req)
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            resp = FakeMessage(headers={"content-type": "text/event-stream", "transfer-encoding": "chunked"})
            resp.http_version = "HTTP/1.1"
            flow.response = resp
            addon.responseheaders(cast(HTTPFlow, flow))
            self.assertEqual(resp.stream(b'event: response.created\ndata: {"type":"response.created"}\n\n'),
                             (b'event: response.created\ndata: {"type":"response.created"}\n\n',))
            addon.error(cast(HTTPFlow, flow))

            h2_req = FakeRequest(content=b'{"input":"clean"}')
            h2_req.http_version = "HTTP/2"
            h2_flow = FakeFlow(flow_id="f-h2", request=h2_req)
            asyncio.run(addon.request(cast(HTTPFlow, h2_flow)))
            h2_resp = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json"})
            h2_resp.http_version = "HTTP/2.0"
            h2_flow.response = h2_resp
            asyncio.run(addon.response(cast(HTTPFlow, h2_flow)))

            other_req = FakeRequest(content=b'{"input":"clean"}')
            other_req.http_version = "WEIRD/9"
            other_flow = FakeFlow(flow_id="f-other", request=other_req)
            asyncio.run(addon.request(cast(HTTPFlow, other_flow)))
            other_resp = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json", "content-length": "15"})
            other_resp.http_version = "HTTP/1.1"
            other_flow.response = other_resp
            asyncio.run(addon.response(cast(HTTPFlow, other_flow)))

            eof_req = FakeRequest(content=b'{"input":"clean"}')
            eof_req.http_version = 123
            eof_flow = FakeFlow(flow_id="f-eof", request=eof_req)
            asyncio.run(addon.request(cast(HTTPFlow, eof_flow)))
            eof_resp = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json"})
            eof_flow.response = eof_resp
            asyncio.run(addon.response(cast(HTTPFlow, eof_flow)))

            persisted = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["transport"], {
                "client_http": {"HTTP/1.1": 1, "HTTP/2.0": 1, "other": 2},
                "response_framing": {"chunked": 1, "h2": 1, "content_length": 1, "eof": 1},
                "flow_errors": 1,
                "disconnect_before_terminal": 1,
                "disconnect_after_terminal": 0,
            })
            rendered = stack_stats.format_stats_snapshot(
                config=replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=Path(folder)),
            )
            self.assertIn("Transport: client HTTP/1.1=1, HTTP/2.0=1, other=2", rendered)
            self.assertIn("framing chunked=1, content_length=1, eof=1, h2=1", rendered)
            self.assertIn("errors 1 (1 before terminal, 0 after terminal)", rendered)

    def test_unclassified_flow_errors_do_not_count_as_stream_disconnects(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            for name in ("no-response", "optional", "aborted"):
                flow = FakeFlow(flow_id=name, request=FakeRequest(content=b'{"input":"clean"}'))
                asyncio.run(addon.request(cast(HTTPFlow, flow)))
                if name != "no-response":
                    response = FakeMessage(headers={"content-type": "text/event-stream"})
                    stream = SSE({}, require_terminal=name == "aborted")
                    if name == "aborted":
                        stream(b"")
                        self.assertTrue(stream.aborted)
                    response.stream = stream
                    flow.response = response
                addon.error(cast(HTTPFlow, flow))
            transport = json.loads(addon.stats.path.read_text(encoding="utf-8"))["transport"]
            self.assertEqual(transport["flow_errors"], 3)
            self.assertEqual(transport["disconnect_before_terminal"], 0)
            self.assertEqual(transport["disconnect_after_terminal"], 0)

    def test_client_close_after_responses_terminal_before_http_end(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            flow = FakeFlow(flow_id="tool-call", request=FakeRequest(content=b'{"input":"clean","stream":true}'))
            asyncio.run(addon.request(cast(HTTPFlow, flow)))
            response = FakeMessage(headers={"content-type": "text/event-stream", "transfer-encoding": "chunked"})
            response.http_version = "HTTP/1.1"
            flow.response = response
            addon.responseheaders(cast(HTTPFlow, flow))
            terminal = b'event: response.completed\ndata: {"type":"response.completed","response":{"status":"completed"}}\n\n'
            self.assertEqual(response.stream(terminal), (terminal,))
            # The consumer closes after the application event, before the final HTTP chunk.
            addon.error(cast(HTTPFlow, flow))
            stats = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(stats["transport"]["flow_errors"], 1)
            self.assertEqual(stats["transport"]["disconnect_before_terminal"], 0)
            self.assertEqual(stats["transport"]["disconnect_after_terminal"], 1)
            rendered = stack_stats.format_stats_snapshot(
                config=replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=Path(folder)),
            )
            self.assertIn("errors 1 (0 before terminal, 1 after terminal)", rendered)
            self.assertEqual(stats["restoration"]["fallbacks"]["sse_abort"], 0)
            self.assertNotIn(flow.id, addon.mappings)

    def test_compress_mode_limits_and_buffered_sse_response_handling(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            addon = DLP(root / "dlp-stats.json")
            comp_cfg = replace(DEFAULT_CONFIG, mode=Mode.COMPRESSION_ONLY, state_dir=root)
            with patch.dict(os.environ, {SNAPSHOT_ENV: comp_cfg.snapshot()}):
                addon.running()

            oversized = FakeFlow(flow_id="comp-big", request=FakeRequest(content=b"x" * (MAX_BODY + 1)))
            asyncio.run(addon.request(cast(HTTPFlow, oversized)))
            self.assertEqual(oversized.response.status_code, 413)

            invalid = FakeFlow(flow_id="comp-bad", request=FakeRequest(content=b"{not-json"))
            asyncio.run(addon.request(cast(HTTPFlow, invalid)))
            self.assertEqual(invalid.response.status_code, 422)

            stream_flow = FakeFlow(
                flow_id="comp-sse",
                request=FakeRequest(content=b'{"input":"ok"}'),
            )
            asyncio.run(addon.request(cast(HTTPFlow, stream_flow)))
            self.assertTrue(stream_flow.metadata.get("agent_dlp_compression_only"))
            stream_flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, stream_flow))
            self.assertIs(stream_flow.response.stream, True)
            asyncio.run(addon.response(cast(HTTPFlow, stream_flow)))
            self.assertFalse((root / "dlp-stats.json").exists())

            # Buffered SSE response restoration & malformed response warning paths.
            dlp_addon = self._make_addon(folder)
            secret = "sk-test1234567890abcdefghij"
            tok = "[REDACTED_SECRET_12345]"
            dlp_addon.mappings["buf-sse"] = {tok: secret}
            sse_body = f'data: {{"text":"{tok}"}}\n\ndata: [DONE]\n\n'.encode()
            buf_flow = FakeFlow(
                flow_id="buf-sse",
                response=FakeMessage(
                    content=gzip.compress(sse_body),
                    headers={"content-type": "text/event-stream", "content-encoding": "gzip"},
                ),
            )
            asyncio.run(dlp_addon.response(cast(HTTPFlow, buf_flow)))
            self.assertIn(secret.encode(), buf_flow.response.content)

            dlp_addon.mappings["missing-sse"] = {tok: secret}
            missing_flow = FakeFlow(
                flow_id="missing-sse",
                response=FakeMessage(content=None, headers={"content-type": "text/event-stream"}),
            )
            with self.assertLogs("ai-dlp", level="WARNING"):
                asyncio.run(dlp_addon.response(cast(HTTPFlow, missing_flow)))
            self.assertNotIn("missing-sse", dlp_addon.mappings)

            # Gzip response restoration, >32 KiB async offload, content-encoding normalization, and response bomb guard.
            gzip_payload = gzip.compress(json.dumps({"output": tok, "pad": "x" * (40 * 1024)}).encode())
            dlp_addon.mappings["gzip-ok"] = {tok: secret}
            gzip_flow = FakeFlow(
                flow_id="gzip-ok",
                response=FakeMessage(
                    content=gzip_payload,
                    headers={"content-type": "application/json", "content-encoding": " gzip "},
                ),
            )
            asyncio.run(dlp_addon.response(cast(HTTPFlow, gzip_flow)))
            self.assertNotIn("content-encoding", gzip_flow.response.headers)
            self.assertEqual(json.loads(gzip_flow.response.content)["output"], secret)

            bomb_payload = gzip.compress(b"a" * (MAX_BODY + 64))
            dlp_addon.mappings["gzip-bomb"] = {tok: secret}
            bomb_flow = FakeFlow(
                flow_id="gzip-bomb",
                response=FakeMessage(
                    content=bomb_payload,
                    headers={"content-type": "application/json", "content-encoding": "gzip"},
                ),
            )
            with self.assertLogs("ai-dlp", level="WARNING"):
                asyncio.run(dlp_addon.response(cast(HTTPFlow, bomb_flow)))
            self.assertEqual(json.loads(bomb_flow.response.content)["error"]["code"], "restoration_limit")
            self.assertNotIn("gzip-bomb", dlp_addon.mappings)
            self.assertEqual(dlp_addon.stats.data["restoration"], {
                "responses_json": 2, "responses_sse": 2, "placeholders_restored_total": 2,
                "expected_mapping_misses_total": 0,
                "fallbacks": {"decode_error": 1, "sse_abort": 1, "output_limit": 1},
            })

            dlp_addon.mappings["plain-resp"] = {tok: secret}
            plain_flow = FakeFlow(
                flow_id="plain-resp",
                response=FakeMessage(content=b"error text", headers={"content-type": "text/plain"}),
            )
            asyncio.run(dlp_addon.response(cast(HTTPFlow, plain_flow)))
            self.assertNotIn("plain-resp", dlp_addon.mappings)

            for enc in (" identity ", ""):
                dlp_addon.mappings["sse-enc"] = {tok: secret}
                enc_flow = FakeFlow(
                    flow_id="sse-enc",
                    response=FakeMessage(headers={"content-type": "text/event-stream", "content-encoding": enc}),
                )
                dlp_addon.responseheaders(cast(HTTPFlow, enc_flow))
                self.assertIsInstance(enc_flow.response.stream.inner, SSE)
                self.assertEqual(enc_flow.response.stream(b"event: response.in_progress\ndata: {\"type\":"), ())

    def test_dlp_stats_retries_windows_permission_error_and_resets_warning_on_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "stats.json")
            real_replace = Path.replace
            attempts = 0

            def flaky_replace(self_path: Path, target: Path) -> Path:
                nonlocal attempts
                attempts += 1
                if attempts < 3:
                    raise PermissionError("locked")
                return real_replace(self_path, target)

            with patch.object(Path, "replace", autospec=True, side_effect=flaky_replace), patch("agent_dlp.proxy.events.time.sleep"):
                stats.record_outcome("blocked")
            self.assertEqual(attempts, 3)
            self.assertEqual(json.loads(stats.path.read_text(encoding="utf-8"))["blocked"], 1)
            self.assertFalse(stats._warned)

    def _stream_anthropic_placeholder_edit(
        self, addon: DLP, placeholder: str, *, client_conn: Any = None, flow_id: str = "f-turn3-sse",
    ) -> tuple[str, dict[str, Any]]:
        flow = FakeFlow(
            flow_id=flow_id,
            request=FakeRequest(
                host="api.anthropic.com",
                path="/v1/messages",
                content=json.dumps({"messages": [{"role": "user", "content": "Stream edit"}], "stream": True}).encode(),
            ),
            client_conn=client_conn,
        )
        asyncio.run(addon.request(cast(HTTPFlow, flow)))
        self.assertEqual(addon.mappings[flow.id], {})
        flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
        addon.responseheaders(cast(HTTPFlow, flow))
        stream = flow.response.stream
        self.assertIsInstance(stream.inner, SSE)
        cut = len(placeholder) // 2
        arg_json = f'{{"new_string":"project = \\"{placeholder}\\""}}'
        arg_cut = arg_json.index(placeholder) + cut
        events = [
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": f"Apply {placeholder[:cut]}"}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                     "delta": {"type": "text_delta", "text": f"{placeholder[cut:]} done"}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 0}),
            ("content_block_delta", {"type": "content_block_delta", "index": 1,
                                     "delta": {"type": "input_json_delta", "partial_json": arg_json[:arg_cut]}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 1,
                                     "delta": {"type": "input_json_delta", "partial_json": arg_json[arg_cut:]}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ]
        wire = encode_sse(events)
        first_chunks = stream(wire[:37])
        self.assertEqual(first_chunks, ())
        rest_chunks = (*first_chunks, *stream(wire[37:]), *stream(b""))
        parsed = parse_sse_events(b"".join(rest_chunks))
        asyncio.run(addon.response(cast(HTTPFlow, flow)))
        self.assertNotIn(flow.id, addon.mappings)
        rebuilt_text = "".join(
            ev["delta"]["text"] for ev in parsed
            if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "text_delta"
        )
        rebuilt_json = "".join(
            ev["delta"]["partial_json"] for ev in parsed
            if isinstance(ev, dict) and ev.get("delta", {}).get("type") == "input_json_delta"
        )
        return rebuilt_text, json.loads(rebuilt_json)

    def test_multi_turn_stateful_restoration_across_requests(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            addon = DLP(state_dir / "dlp-stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=state_dir)
            addon.scanner = Scanner(Policy(deny_terms=(("PROJECT", "ProjectPhoenix"),)))
            self.assertEqual(addon.scanner.vault.max_entries, MAX_SESSION_MAPPINGS)
            session = create_session(state_dir)
            conn = SimpleNamespace(id="conn-multi-turn")
            connect_flow = FakeFlow(
                flow_id="f-connect",
                request=FakeRequest(headers={"proxy-authorization": session.proxy_auth_header()}),
                client_conn=conn,
            )
            addon.http_connect(cast(HTTPFlow, connect_flow))
            self.assertNotIn("proxy-authorization", connect_flow.request.headers)

            flow1 = FakeFlow(
                flow_id="f-turn1",
                request=FakeRequest(
                    host="api.anthropic.com",
                    path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "Inspect ProjectPhoenix"}]}).encode(),
                ),
                client_conn=conn,
            )
            asyncio.run(addon.request(cast(HTTPFlow, flow1)))
            assert flow1.request.content is not None
            turn1_text = json.loads(flow1.request.content)["messages"][0]["content"]
            placeholder = turn1_text.removeprefix("Inspect ")
            self.assertRegex(placeholder, r"^\[REDACTED_PROJECT_\d{29}\]$")
            flow1.response = FakeMessage(
                content=json.dumps({"content": [{"type": "text", "text": f"Ack {placeholder}"}]}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow1)))
            self.assertNotIn(flow1.id, addon.mappings)
            self.assertEqual(json.loads(flow1.response.content)["content"][0]["text"], "Ack ProjectPhoenix")

            flow2 = FakeFlow(
                flow_id="f-turn2-json",
                request=FakeRequest(
                    host="api.anthropic.com",
                    path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "Apply follow-up"}]}).encode(),
                ),
                client_conn=conn,
            )
            asyncio.run(addon.request(cast(HTTPFlow, flow2)))
            self.assertEqual(addon.mappings[flow2.id], {})
            flow2.response = FakeMessage(
                content=json.dumps({
                    "type": "message",
                    "content": [
                        {"type": "text", "text": f"Edited {placeholder}"},
                        {"type": "tool_use", "id": "t1", "name": "Edit", "input": {"new_string": placeholder}},
                    ],
                }).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow2)))
            self.assertNotIn(flow2.id, addon.mappings)
            restored_turn2 = json.loads(flow2.response.content)
            self.assertEqual(restored_turn2["content"][0]["text"], "Edited ProjectPhoenix")
            self.assertEqual(restored_turn2["content"][1]["input"]["new_string"], "ProjectPhoenix")

            rebuilt_text, rebuilt_args = self._stream_anthropic_placeholder_edit(addon, placeholder, client_conn=conn)
            self.assertEqual(rebuilt_text, "Apply ProjectPhoenix done")
            self.assertEqual(rebuilt_args, {"new_string": 'project = "ProjectPhoenix"'})
            self.assertEqual(addon.scanner.vault_metrics().entries, 1)
            self.assertEqual(len(addon.scanner.vault), 0)

            headless = DLP(Path(folder) / "headless.json")
            headless.mappings["f-headless"] = {"[REDACTED_SECRET_1]": "headless-secret"}
            hl_flow = FakeFlow(
                flow_id="f-headless",
                response=FakeMessage(
                    content=b'{"text":"[REDACTED_SECRET_1]"}',
                    headers={"content-type": "application/json"},
                ),
            )
            asyncio.run(headless.response(cast(HTTPFlow, hl_flow)))
            self.assertEqual(json.loads(hl_flow.response.content), {"text": "headless-secret"})

    def _assert_vault_lru_and_collision(self) -> None:
        vault = SessionVault(max_entries=3, key=b"k" * 32)
        p1 = vault.resolve("SECRET", "val-1", {})
        p2 = vault.resolve("SECRET", "val-2", {})
        p3 = vault.resolve("SECRET", "val-3", {})
        vault.commit({p1: "val-1", p2: "val-2", p3: "val-3"})
        self.assertEqual(len(vault), 3)
        _, keys_before, _ = vault.snapshot()
        vault.commit({})
        vault.commit({p1: "val-1"})
        _, keys_after, _ = vault.snapshot()
        self.assertIs(keys_before, keys_after)

        p4 = vault.resolve("SECRET", "val-4", {})
        vault.commit({p4: "val-4"})
        snap_map, _, _ = vault.snapshot()
        self.assertEqual(len(vault), 3)
        self.assertNotIn(p2, snap_map)
        self.assertEqual(snap_map, {p1: "val-1", p3: "val-3", p4: "val-4"})

        coll_vault = SessionVault(max_entries=4, key=b"c" * 32)
        digests = [b"\xaa" * 32, b"\xaa" * 32, b"\xbb" * 32, b"\xbb" * 32, b"\xcc" * 32]
        with patch("agent_dlp.dlp.engine.hmac.digest", side_effect=digests):
            first = coll_vault.resolve("SECRET", "one", {})
            coll_vault.commit({first: "one"})
            second = coll_vault.resolve("SECRET", "two", {})
            third = coll_vault.resolve("SECRET", "three", {second: ("SECRET", "two")})
        self.assertEqual(len({first, second, third}), 3)

    async def _cancel_inflight_scan(self, addon: DLP, raw_body: bytes) -> None:
        flow = FakeFlow(flow_id="f-cancel", request=FakeRequest(content=raw_body))
        started: asyncio.Future[asyncio.Task[Any]] = asyncio.get_running_loop().create_future()
        release = asyncio.Event()

        real_to_thread = asyncio.to_thread

        async def slow_scan(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            if fn is not _scan_uncommitted:
                return await real_to_thread(fn, *args, **kwargs)
            worker = asyncio.current_task()
            assert worker is not None
            started.set_result(worker)
            await release.wait()
            return fn(*args, **kwargs)

        with patch("agent_dlp.proxy.request_handler.asyncio.to_thread", new=slow_scan):
            req_task = asyncio.create_task(addon.request(cast(HTTPFlow, flow)))
            worker = await asyncio.wait_for(started, timeout=2)
            req_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await req_task
            release.set()
            await worker

    def test_session_vault_lru_eviction_collision_probe_and_rejected_request_isolation(self) -> None:
        self._assert_vault_lru_and_collision()
        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            addon.config = replace(DEFAULT_CONFIG, vault_scope=VaultScope.SHARED)
            assert addon.scanner is not None
            addon.scanner.vault = SessionVault(max_entries=2, key=b"s" * 32)
            for idx, secret in enumerate(("sk-test1111111111abcdefghij", "sk-test2222222222abcdefghij")):
                ok_flow = FakeFlow(
                    flow_id=f"seed-{idx}",
                    request=FakeRequest(content=json.dumps({"input": secret}).encode()),
                )
                asyncio.run(addon.request(cast(HTTPFlow, ok_flow)))
                addon.error(cast(HTTPFlow, ok_flow))
            baseline, _, _ = addon.scanner.vault.snapshot()
            self.assertEqual(len(baseline), 2)

            big_raw = FakeFlow(
                flow_id="f-413-raw",
                request=FakeRequest(content=b'{"input":"' + b"x" * (MAX_BODY + 16) + b'"}'),
            )
            asyncio.run(addon.request(cast(HTTPFlow, big_raw)))
            self.assertEqual(big_raw.response.status_code, 413)

            big_out = FakeFlow(
                flow_id="f-413-out",
                request=FakeRequest(content=b'{"i":"sk-test3333333333abcdefghij"}'),
            )
            with patch("agent_dlp.proxy.request_handler.MAX_BODY", 42):
                asyncio.run(addon.request(cast(HTTPFlow, big_out)))
            self.assertEqual(big_out.response.status_code, 413)

            too_many = FakeFlow(
                flow_id="f-422-cap",
                request=FakeRequest(
                    content=b'{"input":"sk-test4444444444abcdefghij and sk-test5555555555abcdefghij"}',
                ),
            )
            with patch("agent_dlp.dlp.engine.MAX_MAPPINGS", 1), patch.object(addon.scanner, "vault", addon.scanner.vault):
                asyncio.run(addon.request(cast(HTTPFlow, too_many)))
            self.assertEqual(too_many.response.status_code, 422)
            self.assertEqual(MAX_MAPPINGS, 8192)

            asyncio.run(self._cancel_inflight_scan(
                addon, b'{"input":"sk-test6666666666abcdefghij"}',
            ))
            after, _, _ = addon.scanner.vault.snapshot()
            self.assertEqual(after, baseline)

    def test_vendor_secrets_proxy_round_trip_and_stats_privacy(self) -> None:
        vendor_tokens = (
            "tskey-auth-" + "A" * 8 + "-" + "b" * 16,
            "glc_" + "A" * 30 + "+/==",
            "glrt-" + "A" * 20,
            "dp.st." + "A" * 40,
            "https://hooks.slack.com/services/T" + "A" * 8 + "/B" + "B" * 8 + "/" + "c" * 24,
            "123456789:AA" + "A" * 33,
        )
        assigned_token = "gsk_" + "A" * 40
        content = "\n".join((*vendor_tokens, f'api_key = "{assigned_token}"'))
        payload = {"messages": [{"role": "user", "content": content}]}
        raw_request = json.dumps(payload).encode("utf-8")

        async def exercise(addon: DLP) -> None:
            flow = FakeFlow(
                flow_id="f-vendor-rt",
                request=FakeRequest(content=raw_request, headers={"content-type": "application/json"}),
            )
            await addon.request(cast(HTTPFlow, flow))
            assert flow.request.content is not None
            upstream_body = flow.request.content.decode("utf-8")
            all_tokens = (*vendor_tokens, assigned_token)
            for token in all_tokens:
                self.assertNotIn(token, upstream_body)
            self.assertEqual(len(addon.mappings[flow.id]), len(all_tokens))
            self.assertEqual(addon.stats.data["by_kind"].get("SECRET"), len(all_tokens))

            flow.response = FakeMessage(
                content=flow.request.content,
                headers={"content-type": "application/json"},
            )
            await addon.response(cast(HTTPFlow, flow))
            assert flow.response.content is not None
            self.assertEqual(json.loads(flow.response.content.decode("utf-8")), payload)
            raw_stats = addon.stats.path.read_text(encoding="utf-8")
            for token in all_tokens:
                self.assertNotIn(token, raw_stats)

        with tempfile.TemporaryDirectory() as folder:
            addon = self._make_addon(folder)
            asyncio.run(exercise(addon))

    @unittest.skipUnless(os.name == "posix", "Requires Unix filesystem permissions")
    def test_session_directory_chmod_failure_uses_disk_mode(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            directory = sessions_dir(root)
            directory.mkdir()
            directory.chmod(0o755)
            with patch.object(Path, "chmod", autospec=True, side_effect=PermissionError) as chmod:
                with self.assertRaisesRegex(PermissionError, "owner-only"):
                    create_session(root)
                chmod.assert_called_once_with(directory, 0o700)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o755)
            self.assertEqual(list(directory.iterdir()), [])

            directory.chmod(0o700)
            with patch.object(Path, "chmod", autospec=True, side_effect=PermissionError) as chmod:
                credentials = create_session(root)
                chmod.assert_any_call(directory, 0o700)
            record = directory / f"{credentials.scope_id}.json"
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)

    @unittest.skipUnless(os.name == "posix", "Requires Unix filesystem permissions")
    def test_session_record_chmod_failure_uses_disk_mode(self) -> None:
        from agent_dlp.proxy import session

        with tempfile.TemporaryDirectory() as folder:
            record = Path(folder) / "fixture.json"
            record.touch()
            for mode in (0o600, 0o644):
                with self.subTest(mode=oct(mode)):
                    record.chmod(mode)
                    expected = nullcontext() if mode == 0o600 else self.assertRaisesRegex(PermissionError, "owner-only")
                    with patch.object(Path, "chmod", autospec=True, side_effect=PermissionError) as chmod, expected:
                        session._chmod_owner(record, 0o600)
                    chmod.assert_called_once_with(record, 0o600)
                    self.assertEqual(stat.S_IMODE(record.stat().st_mode), mode)

    @unittest.skipUnless(os.name == "posix", "Requires Unix filesystem permissions")
    def test_session_repairs_directory_and_record_permissions(self) -> None:
        from agent_dlp.proxy import session

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            directory = sessions_dir(root)
            directory.mkdir()
            directory.chmod(0o755)
            credentials = create_session(root)
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            record = directory / f"{credentials.scope_id}.json"
            self.assertEqual(stat.S_IMODE(record.stat().st_mode), 0o600)
            fixture = directory / "fixture.json"
            fixture.touch()
            fixture.chmod(0o644)
            session._chmod_owner(fixture, 0o600)
            self.assertEqual(stat.S_IMODE(fixture.stat().st_mode), 0o600)

    def test_session_scope_registry_auth_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            creds = create_session(state_dir)
            self.assertTrue(session_exists(state_dir, creds.scope_id))
            self.assertEqual(verify_proxy_authorization(state_dir, creds.proxy_auth_header()), creds.scope_id)
            self.assertIn(f"dlp-{creds.scope_id}:{creds.token}@127.0.0.1:8080", creds.proxy_url("127.0.0.1", 8080))
            stored = (sessions_dir(state_dir) / f"{creds.scope_id}.json").read_text(encoding="utf-8")
            self.assertNotIn(creds.token, stored)
            wrong = replace(creds, token="wrong-token-value")
            self.assertIsNone(verify_proxy_authorization(state_dir, wrong.proxy_auth_header()))
            for bad in (None, "", "Bearer abc", "Basic !!!", "Basic " + "YWJj", "Basic dXNlcjpwYXNz"):
                self.assertIsNone(verify_proxy_authorization(state_dir, bad))
            self.assertFalse(session_exists(state_dir, "../escape"))
            delete_session(state_dir, "../escape")
            corrupt_id = "a" * 32
            (sessions_dir(state_dir) / f"{corrupt_id}.json").write_text("{bad", encoding="utf-8")
            self.assertIsNone(verify_proxy_authorization(
                state_dir, replace(creds, scope_id=corrupt_id).proxy_auth_header(),
            ))
            (sessions_dir(state_dir) / f"{corrupt_id}.json").write_text(
                json.dumps({"scope_id": corrupt_id, "token_hash": 123}), encoding="utf-8",
            )
            self.assertIsNone(verify_proxy_authorization(
                state_dir, replace(creds, scope_id=corrupt_id).proxy_auth_header(),
            ))
            delete_session(state_dir, creds.scope_id)
            self.assertFalse(session_exists(state_dir, creds.scope_id))
            self.assertIsNone(verify_proxy_authorization(state_dir, creds.proxy_auth_header()))
            # The corrupt non-owned record is preserved while owned records are removed.
            clear_sessions(state_dir)
            self.assertTrue((sessions_dir(state_dir) / f"{corrupt_id}.json").exists())
            (sessions_dir(state_dir) / f"{corrupt_id}.json").unlink()
            create_session(state_dir)
            clear_sessions(state_dir)
            self.assertFalse(sessions_dir(state_dir).exists())
            clear_sessions(state_dir)

    def test_session_cleanup_preserves_unowned_entries_and_rejects_links(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            directory = sessions_dir(state_dir)
            creds = create_session(state_dir)
            valid_path = directory / f"{creds.scope_id}.json"
            unrelated = directory / "notes.json"
            unrelated_bytes = b'{"keep":"unrelated"}'
            unrelated.write_bytes(unrelated_bytes)
            malformed = directory / f"{'b' * 32}.json"
            malformed_bytes = b"{not-json"
            malformed.write_bytes(malformed_bytes)
            mismatch_id = "c" * 32
            mismatch = directory / f"{mismatch_id}.json"
            mismatch_data = json.loads(valid_path.read_text(encoding="utf-8"))
            mismatch_data["scope_id"] = "d" * 32
            mismatch_bytes = json.dumps(mismatch_data).encode("utf-8")
            mismatch.write_bytes(mismatch_bytes)
            legacy_id = "e" * 32
            legacy = directory / f"{legacy_id}.json"
            legacy_bytes = json.dumps({"scope_id": legacy_id, "token_hash": "0" * 64, "pid": os.getpid()}).encode("utf-8")
            legacy.write_bytes(legacy_bytes)
            reparse_id = "f" * 32
            reparse = directory / f"{reparse_id}.json"
            reparse_data = json.loads(valid_path.read_text(encoding="utf-8"))
            reparse_data["scope_id"] = reparse_id
            reparse_bytes = json.dumps(reparse_data).encode("utf-8")
            reparse.write_bytes(reparse_bytes)

            # Authentication must reject mismatched and legacy records.
            self.assertIsNone(verify_proxy_authorization(
                state_dir, replace(creds, scope_id=mismatch_id).proxy_auth_header(),
            ))
            self.assertFalse(session_exists(state_dir, mismatch_id))
            self.assertFalse(session_exists(state_dir, legacy_id))

            # Mock Path.unlink to verify exact selection including reparse-point rejection.
            selected: list[Path] = []
            real_lstat = Path.lstat

            def fake_lstat(path_self: Path) -> os.stat_result:
                info = real_lstat(path_self)
                if path_self == reparse:
                    return cast(os.stat_result, SimpleNamespace(
                        st_mode=info.st_mode,
                        st_uid=info.st_uid,
                        st_size=info.st_size,
                        st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
                    ))
                return info

            def fake_unlink(path_self: Path, missing_ok: bool = False) -> None:
                del missing_ok
                selected.append(path_self)

            with (
                patch.object(Path, "lstat", autospec=True, side_effect=fake_lstat),
                patch.object(Path, "unlink", autospec=True, side_effect=fake_unlink),
            ):
                result = clear_sessions(state_dir)
            self.assertEqual(selected, [valid_path, directory / ".agent-dlp-sessions.json"])
            self.assertEqual((result.removed, result.preserved, result.trusted), (1, 5, True))

            # Real deletion preserves unrelated/malformed/mismatched/legacy files byte-for-byte.
            with patch.object(Path, "lstat", autospec=True, side_effect=fake_lstat):
                clear_sessions(state_dir)
            self.assertFalse(valid_path.exists())
            self.assertEqual(unrelated.read_bytes(), unrelated_bytes)
            self.assertEqual(malformed.read_bytes(), malformed_bytes)
            self.assertEqual(mismatch.read_bytes(), mismatch_bytes)
            self.assertEqual(legacy.read_bytes(), legacy_bytes)
            self.assertEqual(reparse.read_bytes(), reparse_bytes)
            # Repeated cleanup is idempotent and leaves unowned files untouched.
            second = clear_sessions(state_dir)
            self.assertEqual((second.removed, second.trusted), (0, False))
            self.assertEqual(unrelated.read_bytes(), unrelated_bytes)

            # Symlink rejection where the platform allows creating symlinks.
            link_id = "1" * 32
            target = Path(folder) / "outside.json"
            target.write_text(json.dumps(reparse_data | {"scope_id": link_id}), encoding="utf-8")
            link = directory / f"{link_id}.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                return
            self.assertFalse(session_exists(state_dir, link_id))
            delete_session(state_dir, link_id)
            self.assertTrue(link.is_symlink())
            self.assertTrue(target.exists())

    def test_scanner_scoped_vaults_isolate_keys_restoration_eviction_and_deletion(self) -> None:
        scanner = Scanner(Policy())
        secret = "sk-test1234567890abcdefghij"
        _, map_a = scanner.sanitize({"input": secret}, scope="scope-a")
        _, map_b = scanner.sanitize({"input": secret}, scope="scope-b")
        (tok_a,) = map_a.keys()
        (tok_b,) = map_b.keys()
        self.assertNotEqual(tok_a, tok_b)
        snap_a, _, _ = scanner.restoration_snapshot(scope="scope-a")
        snap_b, _, _ = scanner.restoration_snapshot(scope="scope-b")
        self.assertEqual(snap_a, {tok_a: secret})
        self.assertEqual(snap_b, {tok_b: secret})
        self.assertNotIn(tok_a, snap_b)
        _, map_ephemeral = scanner.sanitize({"input": secret}, scope=None)
        (tok_eph,) = map_ephemeral.keys()
        self.assertNotIn(tok_eph, snap_a)
        self.assertEqual(scanner.restoration_snapshot(map_ephemeral, scope=None)[0], map_ephemeral)
        self.assertEqual(scanner.restoration_snapshot(scope="unknown-scope")[0], {})
        scanner.commit_mappings(map_ephemeral, scope=None)
        self.assertEqual(scanner.vault_metrics().minted_total, 2)
        self.assertTrue(scanner.delete_scope("scope-a"))
        self.assertFalse(scanner.delete_scope("scope-a"))
        self.assertEqual(scanner.restoration_snapshot(scope="scope-a")[0], {})
        self.assertEqual(scanner.restoration_snapshot(scope="scope-b")[0], {tok_b: secret})
        self.assertEqual(scanner.vault_metrics().minted_total, 2)
        with patch.object(engine_module, "MAX_VAULT_SCOPES", 2):
            scanner.sanitize({"input": secret}, scope="scope-c")
            scanner.sanitize({"input": secret}, scope="scope-d")
        self.assertNotIn("scope-b", scanner.active_scopes())
        self.assertEqual(set(scanner.active_scopes()), {"scope-c", "scope-d"})
        scanner.sanitize({"input": secret}, scope=DEFAULT_SCOPE)
        self.assertTrue(scanner.delete_scope(DEFAULT_SCOPE))
        self.assertEqual(len(scanner.vault), 0)

    def _connect_scope(self, addon: DLP, state_dir: Path, conn_id: str) -> tuple[Any, Any]:
        session = create_session(state_dir)
        conn = SimpleNamespace(id=conn_id)
        connect = FakeFlow(
            flow_id=f"connect-{conn_id}",
            request=FakeRequest(headers={"proxy-authorization": session.proxy_auth_header()}),
            client_conn=conn,
        )
        addon.http_connect(cast(HTTPFlow, connect))
        self.assertNotIn("proxy-authorization", connect.request.headers)
        return session, conn

    def _roundtrip_json(
        self, addon: DLP, flow_id: str, request_text: str, response_text: str, *, conn: Any = None,
    ) -> tuple[str, str]:
        flow = FakeFlow(
            flow_id=flow_id,
            request=FakeRequest(
                host="api.anthropic.com",
                path="/v1/messages",
                content=json.dumps({"messages": [{"role": "user", "content": request_text}]}).encode(),
            ),
            client_conn=conn,
        )
        asyncio.run(addon.request(cast(HTTPFlow, flow)))
        assert flow.request.content is not None
        sent = json.loads(flow.request.content)["messages"][0]["content"]
        flow.response = FakeMessage(
            content=json.dumps({"content": [{"type": "text", "text": response_text}]}).encode(),
            headers={"content-type": "application/json"},
        )
        asyncio.run(addon.response(cast(HTTPFlow, flow)))
        return sent, json.loads(flow.response.content)["content"][0]["text"]

    def test_follow_up_restores_retained_mapping_after_scoped_eviction(self) -> None:
        older, newer = "ProjectAlpha", "ProjectBravo"
        policy = Policy(deny_terms=(("PROJECT", older), ("PROJECT", newer)))
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            addon = DLP(state_dir / "dlp-stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=state_dir)
            # Fit one PROJECT mapping per scope and keep aggregate capacity available.
            addon.scanner = Scanner(policy, max_scope_vault_bytes=80)
            _, owner = self._connect_scope(addon, state_dir, "owner")
            _, other = self._connect_scope(addon, state_dir, "other")

            old_token, _ = self._roundtrip_json(addon, "old", older, "Acknowledged", conn=owner)
            self.assertRegex(old_token, r"^\[REDACTED_PROJECT_\d{29}\]$")
            _, reply = self._roundtrip_json(addon, "before", "Continue", old_token, conn=owner)
            self.assertEqual(reply, older)

            new_token, _ = self._roundtrip_json(addon, "new", newer, "Acknowledged", conn=owner)
            self.assertRegex(new_token, r"^\[REDACTED_PROJECT_\d{29}\]$")
            self.assertEqual(addon.scanner.vault_metrics().evictions_total, 1)
            literal = "[REDACTED_PROJECT_123]"
            echo = f"{old_token} / {new_token} / {literal}"
            sent, reply = self._roundtrip_json(addon, "after", "Continue", echo, conn=owner)
            self.assertEqual((sent, reply), ("Continue", f"{old_token} / {newer} / {literal}"))
            _, other_reply = self._roundtrip_json(addon, "other", "Continue", echo, conn=other)
            self.assertEqual(other_reply, echo)
            reminted, recovered = self._roundtrip_json(addon, "recover", older, old_token, conn=owner)
            self.assertEqual((reminted, recovered), (old_token, older))
            self.assertFalse(addon.mappings)
            stats = addon.stats.path.read_text(encoding="utf-8")
            self.assertNotIn(older, stats)
            self.assertNotIn(newer, stats)
            restoration = json.loads(stats)["restoration"]
            self.assertEqual(restoration["expected_mapping_misses_total"], 1)
            for token in (old_token, new_token, literal):
                self.assertNotIn(token, json.dumps(restoration))

    def test_mapping_loss_after_total_budget_eviction_and_scope_deletion(self) -> None:
        scanner = Scanner(Policy(), max_total_vault_bytes=80)
        token = "[REDACTED_SECRET_68934404934950295731328178034]"
        other = "[REDACTED_SECRET_66932896049075714478049826545]"
        scanner.commit_mappings({token: "synthetic fixture"}, scope="owner")
        scanner.commit_mappings({other: "synthetic fixture"}, scope="other")
        lost: set[str] = set()
        mapping, _, _ = scanner.restoration_snapshot(scope="owner", lost=lost)
        self.assertEqual((mapping, lost), ({}, {token}))
        self.assertTrue(scanner.delete_scope("owner"))
        lost.clear()
        mapping, _, _ = scanner.restoration_snapshot(scope="owner", lost=lost)
        self.assertEqual((mapping, lost), ({}, set()))

    def test_mapping_loss_history_is_bounded_and_expires(self) -> None:
        vault = SessionVault(max_entries=1)
        tokens = [f"[REDACTED_PROJECT_{index}]" for index in range(5)]
        lost: set[str] = set()
        with (
            patch("agent_dlp.dlp.engine.MAX_LOST_MAPPINGS", 2),
            patch("agent_dlp.dlp.engine.monotonic", return_value=100) as clock,
        ):
            for token in tokens:
                vault.commit({token: "synthetic fixture"})
            vault.snapshot(lost=lost)
            self.assertEqual(lost, set(tokens[2:4]))
            lost.clear()
            vault.snapshot({tokens[2]: "in-flight fixture"}, lost=lost)
            self.assertEqual(lost, {tokens[3]})
            lost.clear()
            clock.return_value += 3600
            vault.snapshot(lost=lost)
            self.assertEqual(lost, set())

    def test_session_cleanup_coalesces_and_runs_while_idle(self) -> None:
        async def exercise(root: Path) -> None:
            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            scanner = Scanner(Policy())
            addon.scanner = scanner
            live, conn = self._connect_scope(addon, root, "live")
            other, _ = self._connect_scope(addon, root, "other")
            for session in (live, other):
                scanner.commit_mappings({"synthetic": "fixture"}, scope=session.scope_id)
            delete_session(root, other.scope_id)
            swept = asyncio.Event()
            original = addon._sweep_deleted_scopes

            def observe() -> None:
                original()
                swept.set()

            with (
                patch("agent_dlp.proxy.addon.SCOPE_SWEEP_SECONDS", 60.0),
                patch.object(addon, "_sweep_deleted_scopes", side_effect=observe) as sweep,
            ):
                timers: list[asyncio.TimerHandle | None] = []
                for index in range(3):
                    flow = FakeFlow(str(index), FakeRequest(content=b'{"input":"clean"}'), client_conn=conn)
                    await addon.request(cast(HTTPFlow, flow))
                    addon.error(cast(HTTPFlow, flow))
                    timers.append(addon._sweep_timer)
                first_timer = timers[0]
                assert first_timer is not None
                self.assertTrue(all(handle is first_timer for handle in timers))
                addon.client_disconnected(conn)
                sweep.assert_not_called()
                self.assertIn(other.scope_id, scanner.active_scopes())
                addon._cancel_sweep()
                with patch("agent_dlp.proxy.addon.SCOPE_SWEEP_SECONDS", 0.01):
                    addon._schedule_sweep()
                async with asyncio.timeout(5):
                    await swept.wait()
                sweep.assert_called_once()
                self.assertEqual(scanner.active_scopes(), (live.scope_id,))
                timer = addon._sweep_timer
                assert timer is not None
                self.assertIsNot(timer, first_timer)
                addon.done()
                self.assertTrue(timer.cancelled())

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(exercise(Path(folder)))

    def test_orphaned_launcher_sessions_and_unverifiable_owner_policy(self) -> None:
        from agent_dlp.proxy import session as session_mod

        now = [100.0]
        statuses: dict[tuple[int, float], session_mod.OwnerStatus] = {}
        liveness_calls: list[tuple[int, float]] = []

        def fake_liveness(pid: int, created: float, *, start_id: str | None = None) -> session_mod.OwnerStatus:
            del start_id
            liveness_calls.append((pid, created))
            return statuses.get((pid, created), session_mod.OwnerStatus.DEAD)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            addon._clock = lambda: now[0]
            scanner = Scanner(Policy())
            addon.scanner = scanner

            with patch.object(session_mod, "check_owner_liveness", side_effect=fake_liveness):
                healthy = create_session(root, pid=101, created=10.0)
                dead_vault = create_session(root, pid=102, created=20.0)
                dead_no_vault = create_session(root, pid=103, created=30.0)
                reused_pid = create_session(root, pid=104, created=40.0)
                unverifiable = create_session(root, pid=105, created=50.0)
                statuses[(101, 10.0)] = session_mod.OwnerStatus.ALIVE
                statuses[(102, 20.0)] = session_mod.OwnerStatus.DEAD
                statuses[(103, 30.0)] = session_mod.OwnerStatus.DEAD
                statuses[(104, 40.0)] = session_mod.OwnerStatus.DEAD  # simulates PID reuse
                statuses[(105, 50.0)] = session_mod.OwnerStatus.UNVERIFIABLE

                for creds in (healthy, dead_vault, reused_pid, unverifiable):
                    scanner.commit_mappings({f"[REDACTED_SECRET_{creds.scope_id[:4]}]": "synthetic"}, scope=creds.scope_id)

                # Admission rejects dead and unverifiable; dead record is deleted, unverifiable is preserved.
                self.assertEqual(verify_proxy_authorization(root, healthy.proxy_auth_header()), healthy.scope_id)
                self.assertIsNone(verify_proxy_authorization(root, dead_no_vault.proxy_auth_header()))
                self.assertFalse(session_exists(root, dead_no_vault.scope_id))
                self.assertIsNone(verify_proxy_authorization(root, unverifiable.proxy_auth_header()))
                self.assertTrue(session_exists(root, unverifiable.scope_id))

                # Recreate no-vault orphan so the sweep itself retires it.
                orphan_only = create_session(root, pid=106, created=60.0)
                statuses[(106, 60.0)] = session_mod.OwnerStatus.DEAD

                addon._sweep_deleted_scopes()
                self.assertIn(healthy.scope_id, scanner.active_scopes())
                self.assertTrue(session_exists(root, healthy.scope_id))
                self.assertNotIn(dead_vault.scope_id, scanner.active_scopes())
                self.assertFalse(session_exists(root, dead_vault.scope_id))
                self.assertNotIn(reused_pid.scope_id, scanner.active_scopes())
                self.assertFalse(session_exists(root, reused_pid.scope_id))
                self.assertFalse(session_exists(root, orphan_only.scope_id))

                # Unverifiable owner: withheld immediately, disk file preserved.
                self.assertFalse(addon._scope_live(unverifiable.scope_id))
                self.assertTrue(session_exists(root, unverifiable.scope_id))

                # Temporary lookup failure can recover if ALIVE returns before retry limit.
                statuses[(105, 50.0)] = session_mod.OwnerStatus.ALIVE
                now[0] += 2.0
                addon._sweep_deleted_scopes()
                self.assertTrue(addon._scope_live(unverifiable.scope_id))

                # Persistent UNVERIFIABLE retires in-memory vault after bounded retries while keeping disk file.
                statuses[(105, 50.0)] = session_mod.OwnerStatus.UNVERIFIABLE
                for _ in range(3):
                    now[0] += 2.0
                    addon._sweep_deleted_scopes()
                self.assertNotIn(unverifiable.scope_id, scanner.active_scopes())
                self.assertTrue(session_exists(root, unverifiable.scope_id))
                self.assertTrue(addon._scope_live(healthy.scope_id))

                # Per-chunk _scope_live checks must NOT invoke check_owner_liveness.
                before_calls = len(liveness_calls)
                for _ in range(10):
                    self.assertTrue(addon._scope_live(healthy.scope_id))
                self.assertEqual(len(liveness_calls), before_calls)

                # Long healthy run across many intervals keeps healthy session alive.
                for _ in range(5):
                    now[0] += 10.0
                    addon._sweep_deleted_scopes()
                self.assertIn(healthy.scope_id, scanner.active_scopes())
                self.assertTrue(session_exists(root, healthy.scope_id))

            # Direct check_owner_liveness coverage with mocked psutil.Process.
            import psutil

            with patch.object(psutil, "Process", return_value=SimpleNamespace(create_time=lambda: 12.0, status=lambda: psutil.STATUS_RUNNING)):
                self.assertEqual(session_mod.check_owner_liveness(1, 12.0), session_mod.OwnerStatus.ALIVE)
                self.assertEqual(session_mod.check_owner_liveness(1, 99.0), session_mod.OwnerStatus.DEAD)
            with patch.object(psutil, "Process", return_value=SimpleNamespace(create_time=lambda: 12.0, status=lambda: psutil.STATUS_ZOMBIE)):
                self.assertEqual(session_mod.check_owner_liveness(1, 12.0), session_mod.OwnerStatus.DEAD)
            with patch.object(psutil, "Process", side_effect=psutil.NoSuchProcess(1)):
                self.assertEqual(session_mod.check_owner_liveness(1, 12.0), session_mod.OwnerStatus.DEAD)
            with patch.object(psutil, "Process", side_effect=psutil.AccessDenied(1)):
                self.assertEqual(session_mod.check_owner_liveness(1, 12.0), session_mod.OwnerStatus.UNVERIFIABLE)

            # Audit 006 Finding 9: 2-arg tolerance (+1s clock step) and Linux /proc boot_id:ticks (+3600s clock step).
            with patch.object(psutil, "Process", return_value=SimpleNamespace(create_time=lambda: 13.0, status=lambda: psutil.STATUS_RUNNING)):
                self.assertEqual(session_mod.check_owner_liveness(1, 12.0), session_mod.OwnerStatus.ALIVE)
            proc_root = root / "fake_proc"
            (proc_root / "sys" / "kernel" / "random").mkdir(parents=True)
            (proc_root / "sys" / "kernel" / "random" / "boot_id").write_text("11111111-2222-3333-4444-555555555555\n", encoding="ascii")
            (proc_root / "4242").mkdir()
            (proc_root / "4242" / "stat").write_text(
                "4242 (my (app) name) S " + " ".join(["0"] * 18) + " 987654 0 0\n", encoding="ascii",
            )
            start_id = session_mod.linux_monotonic_start(4242, proc_root=proc_root)
            self.assertEqual(start_id, "11111111-2222-3333-4444-555555555555:987654")
            with (
                patch.object(psutil, "Process", return_value=SimpleNamespace(create_time=lambda: 3612.0, status=lambda: psutil.STATUS_RUNNING)),
                patch.object(session_mod, "linux_monotonic_start", return_value=start_id),
            ):
                self.assertEqual(
                    session_mod.check_owner_liveness(4242, 12.0, start_id=start_id),
                    session_mod.OwnerStatus.ALIVE,
                )
                self.assertEqual(
                    session_mod.check_owner_liveness(4242, 12.0, start_id="11111111-2222-3333-4444-555555555555:111111"),
                    session_mod.OwnerStatus.DEAD,
                )

    def test_transient_unverifiable_owner_preserves_connection_scope(self) -> None:
        # Audit 006 Finding 13: one failed owner check must not permanently unbind a connection.
        from agent_dlp.proxy import session as session_mod

        now = [1000.0]
        state_holder = [session_mod.OwnerStatus.ALIVE]

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            addon._clock = lambda: now[0]
            addon.scanner = Scanner(Policy())
            with patch.object(session_mod, "check_owner_liveness", side_effect=lambda *a, **k: state_holder[0]):
                creds = create_session(root, pid=202, created=50.0)
                conn = SimpleNamespace(id="conn-transient")
                flow = SimpleNamespace(client_conn=conn, request=SimpleNamespace(headers={"proxy-authorization": creds.proxy_auth_header()}))
                addon.http_connect(cast(Any, flow))
                self.assertEqual(addon._resolve_flow_scope(cast(Any, flow)), creds.scope_id)

                # One transient UNVERIFIABLE sweep withholds scope for this request without unbinding conn.
                state_holder[0] = session_mod.OwnerStatus.UNVERIFIABLE
                now[0] += 10.0
                addon._sweep_deleted_scopes()
                self.assertIsNone(addon._resolve_flow_scope(cast(Any, flow)))
                self.assertEqual(addon._conn_scopes.get("conn-transient"), creds.scope_id)

                # Next sweep succeeds -> connection immediately resolves its bound scope again.
                state_holder[0] = session_mod.OwnerStatus.ALIVE
                now[0] += 1.0
                addon._sweep_deleted_scopes()
                self.assertEqual(addon._resolve_flow_scope(cast(Any, flow)), creds.scope_id)

    def test_scope_eviction_refreshes_stats_snapshot(self) -> None:
        async def flush(stats: DLPStats) -> None:
            if stats._background_flush is not None:
                await stats._background_flush

        async def exercise(root: Path) -> None:
            unbound = DLPStats(root / "unbound-stats.json")
            unbound.refresh_deferred()
            self.assertFalse(unbound.path.exists())

            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            scanner = Scanner(Policy())
            addon.scanner = scanner
            addon.stats.reset(scanner=scanner)
            await flush(addon.stats)

            swept_session, _ = self._connect_scope(addon, root, "swept")
            scanner.commit_mappings({"[REDACTED_SECRET_1]": "synthetic-swept"}, scope=swept_session.scope_id)
            addon.stats.refresh_deferred()
            await flush(addon.stats)
            before = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertGreater(before["vault"]["bytes"], 0)
            self.assertEqual(before["vault"]["entries"], 1)

            delete_session(root, swept_session.scope_id)
            addon._sweep_deleted_scopes()
            await flush(addon.stats)
            after_sweep = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(after_sweep["vault"]["bytes"], 0)
            self.assertEqual(after_sweep["vault"]["entries"], 0)

            disc_session, disc_conn = self._connect_scope(addon, root, "disc")
            scanner.commit_mappings({"[REDACTED_SECRET_2]": "synthetic-disc"}, scope=disc_session.scope_id)
            addon.stats.refresh_deferred()
            await flush(addon.stats)
            self.assertGreater(json.loads(addon.stats.path.read_text(encoding="utf-8"))["vault"]["bytes"], 0)

            delete_session(root, disc_session.scope_id)
            addon.client_disconnected(disc_conn)
            await flush(addon.stats)
            after_disc = json.loads(addon.stats.path.read_text(encoding="utf-8"))
            self.assertEqual(after_disc["vault"]["bytes"], 0)
            self.assertEqual(after_disc["vault"]["entries"], 0)
            addon.done()

        with tempfile.TemporaryDirectory() as folder:
            asyncio.run(exercise(Path(folder)))

    def test_revocation_blocks_inflight_json_and_open_stream(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            addon = DLP(root / "stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=root)
            addon.scanner = Scanner(Policy())
            session, conn = self._connect_scope(addon, root, "active")
            buffered = FakeFlow("json", FakeRequest(), client_conn=conn)
            stream = FakeFlow("sse", FakeRequest(), client_conn=conn)
            for flow in (buffered, stream):
                addon._flow_scopes[flow.id] = session.scope_id
                addon.mappings[flow.id] = {"[REDACTED_PROJECT_1]": "ProjectAlpha"}
            buffered.response = FakeMessage(b'{"text":"[REDACTED_PROJECT_1]"}', {"content-type": "application/json"})
            stream.response = FakeMessage(headers={"content-type": "text/event-stream"})
            addon.responseheaders(cast(HTTPFlow, stream))
            delete_session(root, session.scope_id)
            output = b"".join(stream.response.stream(b'data: {"text":"[REDACTED_PROJECT_1]"}\n\n'))
            self.assertIn(b"restoration_failed", output)
            self.assertNotIn(b"ProjectAlpha", output)
            asyncio.run(addon.response(cast(HTTPFlow, stream)))
            asyncio.run(addon.response(cast(HTTPFlow, buffered)))
            self.assertEqual(getattr(buffered.response, "status_code", None), 502)
            self.assertFalse(addon.mappings)
            self.assertFalse(addon._stream_snapshot_bytes)

    def test_vault_scope_isolation_concurrent_turns_deletion_untrusted_and_shutdown(self) -> None:
        with self.assertRaises(ConfigError):
            load_runtime_config(overrides={"vault_scope": "invalid"})
        with tempfile.TemporaryDirectory() as folder:
            state_dir = Path(folder)
            addon = DLP(state_dir / "dlp-stats.json")
            addon.config = replace(DEFAULT_CONFIG, state_dir=state_dir)
            addon.scanner = Scanner(Policy(deny_terms=(("PROJECT", "ProjectAlpha"),)))
            sess_a, conn_a = self._connect_scope(addon, state_dir, "conn-a")
            _, conn_b = self._connect_scope(addon, state_dir, "conn-b")

            # Seed two independent conversations concurrently with the same sensitive value.
            flow_a = FakeFlow(
                flow_id="f-a1",
                request=FakeRequest(
                    host="api.anthropic.com", path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "ProjectAlpha"}]}).encode(),
                ),
                client_conn=conn_a,
            )
            flow_b = FakeFlow(
                flow_id="f-b1",
                request=FakeRequest(
                    host="api.anthropic.com", path="/v1/messages",
                    content=json.dumps({"messages": [{"role": "user", "content": "ProjectAlpha"}]}).encode(),
                ),
                client_conn=conn_b,
            )

            async def run_concurrent() -> None:
                await asyncio.gather(
                    addon.request(cast(HTTPFlow, flow_a)),
                    addon.request(cast(HTTPFlow, flow_b)),
                )

            asyncio.run(run_concurrent())
            assert flow_a.request.content is not None and flow_b.request.content is not None
            tok_a = json.loads(flow_a.request.content)["messages"][0]["content"]
            tok_b = json.loads(flow_b.request.content)["messages"][0]["content"]
            self.assertNotEqual(tok_a, tok_b)
            flow_a.response = FakeMessage(
                content=json.dumps({"content": [{"type": "text", "text": tok_b}]}).encode(),
                headers={"content-type": "application/json"},
            )
            flow_b.response = FakeMessage(
                content=json.dumps({"content": [{"type": "text", "text": tok_a}]}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, flow_a)))
            asyncio.run(addon.response(cast(HTTPFlow, flow_b)))
            self.assertEqual(json.loads(flow_a.response.content)["content"][0]["text"], tok_b)
            self.assertEqual(json.loads(flow_b.response.content)["content"][0]["text"], tok_a)

            # Session B cannot restore Session A's placeholder in SSE either; Session A Turn 2 CAN.
            b_sse_text, b_sse_args = self._stream_anthropic_placeholder_edit(addon, tok_a, client_conn=conn_b, flow_id="f-b-sse")
            self.assertEqual(b_sse_text, f"Apply {tok_a} done")
            self.assertEqual(b_sse_args, {"new_string": f'project = "{tok_a}"'})
            a_sse_text, a_sse_args = self._stream_anthropic_placeholder_edit(addon, tok_a, client_conn=conn_a, flow_id="f-a-sse")
            self.assertEqual(a_sse_text, "Apply ProjectAlpha done")
            self.assertEqual(a_sse_args, {"new_string": 'project = "ProjectAlpha"'})

            # Untrusted / forged and missing sessions cannot access Session A's vault.
            forged_conn = SimpleNamespace(id="conn-forged")
            addon.http_connect(cast(HTTPFlow, FakeFlow(
                flow_id="f-forged-connect",
                request=FakeRequest(headers={"proxy-authorization": replace(sess_a, token="forged").proxy_auth_header()}),
                client_conn=forged_conn,
            )))
            _, forged_reply = self._roundtrip_json(addon, "f-forged", "clean", tok_a, conn=forged_conn)
            self.assertEqual(forged_reply, tok_a)
            _, anon_reply = self._roundtrip_json(addon, "f-anon", "clean", tok_a, conn=None)
            self.assertEqual(anon_reply, tok_a)

            # Deleting Session A releases its mappings immediately.
            delete_session(state_dir, sess_a.scope_id)
            _, after_delete = self._roundtrip_json(addon, "f-a-after-del", "clean", tok_a, conn=conn_a)
            self.assertEqual(after_delete, tok_a)
            self.assertNotIn(sess_a.scope_id, addon.scanner.active_scopes())
            addon.client_disconnected(conn_a)

            # Stack shutdown releases all remaining scopes.
            addon.done()
            self.assertEqual(addon.scanner.active_scopes(), ())
            self.assertEqual(addon.scanner.vault_metrics().entries, 0)
            self.assertFalse(addon.mappings)
            self.assertNotIn("ProjectAlpha", (state_dir / "dlp-stats.json").read_text(encoding="utf-8"))

    def test_byte_budgets_bound_original_values_vault_churn_and_span_cache(self) -> None:
        scanner = Scanner(
            Policy(),
            max_original_bytes=64,
            max_request_mapping_bytes=160,
            max_scope_vault_bytes=260,
            max_total_vault_bytes=420,
            max_cache_bytes=180,
        )
        with self.assertRaises(BudgetExceeded):
            scanner.sanitize({"password": "X" * 65})
        with self.assertRaises(BudgetExceeded):
            scanner.sanitize({"messages": [
                {"password": "A" * 40},
                {"api_key": "B" * 40},
                {"client_secret": "C" * 40},
            ]})
        for idx in range(12):
            scope = f"scope-{idx % 4}"
            secret = f"sk-budget-{idx:02d}-" + ("Q" * 24)
            scanner.sanitize({"messages": [{"role": "user", "content": secret}]}, scope=scope)
            vault_stats = scanner.vault_metrics()
            cache_stats = scanner.cache_metrics()
            self.assertLessEqual(vault_stats.bytes, 420)
            self.assertLessEqual(cache_stats.bytes, 180)
        self.assertGreater(scanner.vault_metrics().evictions_total, 0)
        self.assertGreater(scanner.vault_metrics().peak_bytes, 0)
        self.assertGreater(scanner.cache_metrics().peak_bytes, 0)
        scanner.clear_vault()
        self.assertEqual(scanner.vault_metrics().bytes, 0)

    def test_requestheaders_rejects_oversized_content_length_early(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            addon = DLP(stats_file=Path(tmp) / "stats.json")
            addon.scanner = Scanner(Policy())
            big = FakeFlow(
                flow_id="f-early-413",
                request=FakeRequest(headers={
                    "content-type": "application/json",
                    "content-length": str(MAX_BODY + 1),
                }),
            )
            addon.requestheaders(cast(HTTPFlow, big))
            self.assertEqual(big.response.status_code, 413)
            self.assertIn(b"DLP", big.response.content)
            asyncio.run(addon.request(cast(HTTPFlow, big)))
            self.assertEqual(addon.stats.data["blocked_by_status"]["413"], 1)

            unmapped = FakeFlow(
                flow_id="f-unmapped-big",
                request=FakeRequest(
                    host="example.com",
                    path="/upload",
                    headers={"content-length": str(MAX_BODY + 100)},
                ),
            )
            addon.requestheaders(cast(HTTPFlow, unmapped))
            self.assertIsNone(unmapped.response)

            addon.config = replace(runtime_config.DEFAULT_CONFIG, mode=runtime_config.Mode.COMPRESSION_ONLY)
            comp_big = FakeFlow(
                flow_id="f-comp-413",
                request=FakeRequest(headers={"content-length": str(MAX_BODY + 1)}),
            )
            addon.requestheaders(cast(HTTPFlow, comp_big))
            self.assertEqual(comp_big.response.status_code, 413)
            self.assertIn(b"Proxy", comp_big.response.content)

    def test_scan_admission_bounds_active_queued_pending_bytes_and_cancellation(self) -> None:
        async def scenario() -> tuple[DLP, list[FakeFlow]]:
            with tempfile.TemporaryDirectory() as tmp:
                addon = DLP(
                    stats_file=Path(tmp) / "stats.json",
                    max_active_scans=1,
                    max_queued_scans=1,
                    max_pending_scan_bytes=200,
                )
                addon.scanner = Scanner(Policy())
                addon.config = replace(runtime_config.DEFAULT_CONFIG, vault_scope=runtime_config.VaultScope.SHARED)
                entered, release = Event(), Event()
                real_scan = proxy_request_handler.scan_uncommitted

                def blocked_scan(*args: Any, **kwargs: Any) -> Any:
                    entered.set()
                    release.wait(timeout=5)
                    return real_scan(*args, **kwargs)

                body = b'{"input":"sk-admit1111111111abcdefghij"}'
                f1 = FakeFlow(flow_id="f-a1", request=FakeRequest(content=body))
                f2 = FakeFlow(flow_id="f-a2", request=FakeRequest(content=body))
                f3 = FakeFlow(flow_id="f-a3", request=FakeRequest(content=body))
                with patch("agent_dlp.proxy.request_handler.scan_uncommitted", side_effect=blocked_scan):
                    t1 = asyncio.create_task(addon.request(cast(HTTPFlow, f1)))
                    await asyncio.to_thread(entered.wait, 5)
                    t2 = asyncio.create_task(addon.request(cast(HTTPFlow, f2)))
                    await asyncio.sleep(0.02)
                    await addon.request(cast(HTTPFlow, f3))
                    self.assertEqual(f3.response.status_code, 503)
                    self.assertEqual(addon.resource_metrics()["scans_active"], 1)
                    self.assertEqual(addon.resource_metrics()["scans_queued"], 1)
                    # Cancel queued waiter f2 and active worker f1.
                    t2.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await t2
                    self.assertEqual(addon.resource_metrics()["scans_queued"], 0)
                    t1.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await t1
                    self.assertEqual(addon.resource_metrics()["scans_active"], 1)
                    release.set()
                    for _ in range(50):
                        if addon.resource_metrics()["scans_active"] == 0:
                            break
                        await asyncio.sleep(0.01)
                self.assertEqual(addon.resource_metrics()["scans_active"], 0)
                self.assertEqual(addon.resource_metrics()["pending_scan_bytes"], 0)
                # Pending byte budget rejects a single request exceeding max_pending_scan_bytes.
                f_big = FakeFlow(flow_id="f-big", request=FakeRequest(content=b'{"input":"' + (b"x" * 220) + b'"}'))
                await addon.request(cast(HTTPFlow, f_big))
                self.assertEqual(f_big.response.status_code, 503)
                return addon, [f1, f2, f3, f_big]

        addon, _ = asyncio.run(scenario())
        metrics = addon.resource_metrics()
        self.assertGreaterEqual(metrics["overload_rejections"], 2)
        self.assertEqual(addon.stats.data["blocked_by_status"]["503"], 2)

    def test_scan_admission_cancel_during_handoff(self) -> None:
        async def scenario(cancel_before_release: bool) -> None:
            admission = proxy_resource_budget.ScanAdmission(max_active=1)
            await admission.acquire(1)
            first = asyncio.create_task(admission.acquire(2))
            second = asyncio.create_task(admission.acquire(4))
            third = asyncio.create_task(admission.acquire(8))
            await asyncio.sleep(0)
            if cancel_before_release:
                first.cancel()
                admission.release(1)
            else:
                admission.release(1)
                first.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await first
            await second
            self.assertEqual((admission.active, admission.queued, admission.pending_bytes), (1, 1, 12))
            admission.release(4)
            await third
            admission.release(8)
            self.assertEqual((admission.active, admission.pending_bytes), (0, 0))

        for before in (True, False):
            asyncio.run(scenario(before))

    def test_optional_response_inspection_is_bounded_and_offloaded(self) -> None:
        async def scenario() -> None:
            config = proxy_response_handler
            body = b'{"usage":{"output_tokens":5}}'
            for encoding in ("identity", "gzip"):
                for size in (127, 128, 129):
                    padded = body.ljust(size)
                    raw = gzip.compress(padded) if encoding == "gzip" else padded
                    response = proxy_response_handler.http.Response.make(200, raw)
                    response.headers["content-encoding"] = encoding
                    with (patch.object(config, "MAX_BODY", 128), patch.object(config, "RESPONSE_OFFLOAD_BYTES", 128),
                          patch.object(asyncio, "to_thread", wraps=asyncio.to_thread) as worker):
                        result = await config.inspect_unmapped_response(response, frozenset())
                    self.assertEqual(result.usage.output_tokens, 5 if size <= 128 else 0)
                    self.assertEqual(worker.await_count, int(encoding == "gzip" or size == 128))
                    self.assertEqual(response.raw_content, raw)
                    self.assertEqual(response.headers["content-encoding"], encoding)

        asyncio.run(scenario())

    def test_inflight_and_snapshot_budgets_enforce_limits_and_export_sanitized_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stats_path = Path(tmp) / "dlp-stats.json"
            addon = DLP(
                stats_file=stats_path,
                max_inflight_mapping_bytes=120,
                max_restoration_snapshot_bytes=120,
            )
            addon.scanner = Scanner(Policy(), max_original_bytes=48)
            addon.config = replace(runtime_config.DEFAULT_CONFIG, vault_scope=runtime_config.VaultScope.SHARED)
            secret = "sk-inflight11111111abcdefghij"
            f1 = FakeFlow(flow_id="f-if-1", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            f2 = FakeFlow(flow_id="f-if-2", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, f1)))
            self.assertIsNone(f1.response)
            # Slow upstream holds f1's mapping; second concurrent request hits in-flight byte budget.
            asyncio.run(addon.request(cast(HTTPFlow, f2)))
            self.assertEqual(f2.response.status_code, 503)
            self.assertGreater(addon.resource_metrics()["inflight_mapping_bytes"], 0)

            # Oversized single value fails closed with 413.
            f_val = FakeFlow(flow_id="f-val-413", request=FakeRequest(content=json.dumps({"password": "P" * 60}).encode()))
            asyncio.run(addon.request(cast(HTTPFlow, f_val)))
            self.assertEqual(f_val.response.status_code, 413)

            # Complete f1 even after scope vault is cleared (response outlives vault state).
            placeholder = next(iter(addon.mappings[f1.id]))
            addon.scanner.clear_vault()
            f1.response = FakeMessage(
                content=json.dumps({"output": placeholder}).encode(),
                headers={"content-type": "application/json"},
            )
            asyncio.run(addon.response(cast(HTTPFlow, f1)))
            self.assertEqual(json.loads(f1.response.content)["output"], secret)
            self.assertEqual(addon.resource_metrics()["inflight_mapping_bytes"], 0)
            self.assertEqual(addon.resource_metrics()["restoration_snapshot_bytes"], 0)

            # Snapshot budget exhaustion fails buffered and SSE responses with 502 restoration_limit.
            tight = DLP(stats_file=stats_path, max_restoration_snapshot_bytes=10)
            tight.scanner = Scanner(Policy())
            tight.config = replace(runtime_config.DEFAULT_CONFIG, vault_scope=runtime_config.VaultScope.SHARED)
            f_buf = FakeFlow(flow_id="f-snap-buf", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(tight.request(cast(HTTPFlow, f_buf)))
            f_buf.response = FakeMessage(content=b'{"output":"ok"}', headers={"content-type": "application/json"})
            asyncio.run(tight.response(cast(HTTPFlow, f_buf)))
            self.assertEqual(f_buf.response.status_code, 502)
            self.assertEqual(json.loads(f_buf.response.content), {"error": {"code": "restoration_limit"}})

            f_sse = FakeFlow(flow_id="f-snap-sse", request=FakeRequest(content=json.dumps({"input": secret}).encode()))
            asyncio.run(tight.request(cast(HTTPFlow, f_sse)))
            f_sse.response = FakeMessage(content=b"", headers={"content-type": "text/event-stream"})
            tight.responseheaders(cast(HTTPFlow, f_sse))
            self.assertEqual(f_sse.response.status_code, 502)
            # mitmproxy replaces the error body with the upstream one before the response hook.
            f_sse.response.content = b'data: {"type":"ping"}\n\n'
            asyncio.run(tight.response(cast(HTTPFlow, f_sse)))
            self.assertEqual(json.loads(f_sse.response.content), {"error": {"code": "restoration_limit"}})
            self.assertEqual(f_sse.response.headers["content-type"], "application/json")
            self.assertEqual(tight.resource_metrics()["restoration_snapshot_bytes"], 0)

            # Exported stats & CLI report include resources and contain zero secret values.
            raw_stats = stats_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_stats)
            rendered = "\n".join(format_dlp_stats(stats_path))
            self.assertIn("Resources:", rendered)
            self.assertIn("Budgets (bytes):", rendered)

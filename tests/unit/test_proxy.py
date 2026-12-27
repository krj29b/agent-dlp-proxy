import asyncio
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from mitmproxy.http import Request, Response

from agent_dlp.config import (
    DEFAULT_CONFIG,
    Mode,
)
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
from agent_dlp.proxy.events import RequestOutcome
from agent_dlp.proxy.telemetry import (
    DLPStats,
)
from agent_dlp.stack import stats as stack_stats
from agent_dlp.stack.stats import format_dlp_stats


class ProxyModuleTests(unittest.TestCase):
    def test_events_helpers_and_serialization(self) -> None:
        self.assertIsNone(proxy_events.event_mime(""))
        self.assertEqual(proxy_events.event_mime("text/event-stream"), "sse")
        self.assertEqual(proxy_events.event_mime("application/json"), "json")
        self.assertEqual(proxy_events.event_mime("application/problem+json"), "json")
        self.assertEqual(proxy_events.event_mime("text/plain"), "other")
        self.assertIsNone(proxy_events.explain_reason(None))
        self.assertIsNone(proxy_events.explain_reason("unknown_reason"))
        required_codes = (
            "request_too_large", "body_encoding", "sensitive_field", "mapping_budget",
            "capacity_exceeded", "incomplete_evaluation", "sanitize_error",
            "websocket_upgrade", "method", "transport", "content_type",
            "content_encoding", "trailers", "unsupported",
            "path_length", "ambiguous_route", "scanner_unavailable", "cancelled", "flow_error",
            "session_revoked", "restoration_limit", "restoration_failed", "malformed_stream",
            "truncated_compressed_body", "trailing_compressed_data",
            "invalid_compressed_body", "unsupported_content_encoding",
            "policy_blocked", "media_blocked",
        )
        for code in required_codes:
            info = proxy_events.explain_reason(code)
            self.assertIsNotNone(info, code)
            assert info is not None
            self.assertTrue(info.explanation)
            self.assertTrue(info.next_step)
        event = proxy_events.FlowEvent(
            outcome=RequestOutcome.PROTECTED.value,
            endpoint="api.openai.com/v1/responses",
            status=200,
            request_bytes=64,
            scan_ms=1.234,
            redactions_total=2,
            by_kind={"SECRET": 1, "EMAIL": 1},
            response_mime="sse",
            placeholders_restored=2,
        )
        raw = proxy_events.serialize_event(event, session_started_at="2026-12-23T00:00:00Z", vault_entries=5)
        self.assertTrue(raw.endswith("\n"))
        parsed = json.loads(raw)
        self.assertEqual(parsed["schema_version"], 1)
        self.assertEqual(parsed["scan_ms"], 1.23)
        self.assertEqual(parsed["by_kind"], {"EMAIL": 1, "SECRET": 1})
        self.assertEqual(parsed["vault_entries"], 5)
        self.assertNotIn("reason_explanation", parsed)
        self.assertNotIn("reason_next_step", parsed)
        blocked_event = proxy_events.FlowEvent(
            outcome=RequestOutcome.FAILED.value,
            endpoint="api.openai.com/v1/responses",
            status=422,
            reason="sensitive_field",
        )
        blocked_parsed = json.loads(
            proxy_events.serialize_event(blocked_event, session_started_at="2026-12-23T00:00:00Z", vault_entries=0)
        )
        self.assertEqual(blocked_parsed["reason_explanation"], proxy_events.REASON_EXPLANATIONS["sensitive_field"].explanation)
        self.assertEqual(blocked_parsed["reason_next_step"], proxy_events.REASON_EXPLANATIONS["sensitive_field"].next_step)

    def test_stats_tracks_blocked_by_reason_and_renders_explanations(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stats_path = root / "dlp-stats.json"
            stats = DLPStats(stats_path)
            stats.record_outcome(RequestOutcome.REJECTED, reason="method", status=415)
            stats.record_outcome(RequestOutcome.FAILED, reason="mapping_budget", status=413)
            self.assertEqual(stats.data["blocked_by_reason"], {"mapping_budget": 1})
            rendered = "\n".join(format_dlp_stats(stats_path))
            self.assertIn("Blocked reasons: mapping_budget=1", rendered)
            self.assertIn("Reason explanations:", rendered)
            self.assertIn("mapping_budget:", rendered)
            self.assertIn("method:", rendered)
            cfg = replace(DEFAULT_CONFIG, mode=Mode.DLP_ONLY, state_dir=root)
            report = stack_stats.stats_report(config=cfg)
            self.assertEqual(report["dlp"]["blocked_by_reason"], {"mapping_budget": 1})
            self.assertEqual(set(report["dlp"]["reason_explanations"]), {"mapping_budget", "method"})
            # Legacy stats files without blocked_by_reason remain valid.
            legacy = dict(stats.data)
            legacy.pop("blocked_by_reason", None)
            stats_path.write_text(json.dumps(legacy), encoding="utf-8")
            legacy_report = stack_stats.stats_report(config=cfg)
            self.assertEqual(legacy_report["dlp"]["blocked_by_reason"], {})
            self.assertEqual(set(legacy_report["dlp"]["reason_explanations"]), {"method"})

    def test_resource_budget_and_metrics_formatting(self) -> None:
        admission = proxy_resource_budget.ScanAdmission(max_active=2, max_queued=3, max_pending_bytes=500)
        inflight = proxy_resource_budget.ResourceBudget(100)
        snapshots = proxy_resource_budget.ResourceBudget(60)
        self.assertTrue(inflight.reserve(40))
        self.assertFalse(inflight.reserve(70))
        inflight.release(0)
        inflight.release(10)
        lost = {"[REDACTED_SECRET_1]"}
        reserved = proxy_resource_budget.reserve_snapshot_budget(snapshots, {"[REDACTED_SECRET_2]": "val"}, lost)
        self.assertGreater(reserved, 0)
        metrics = proxy_resource_budget.format_resource_metrics(admission, inflight, snapshots)
        self.assertEqual(metrics["inflight_mapping_bytes"], 30)
        self.assertEqual(metrics["inflight_mapping_peak_bytes"], 40)
        self.assertEqual(metrics["restoration_snapshot_bytes"], reserved)
        self.assertEqual(metrics["overload_rejections"], 1)
        inflight.reset()
        snapshots.reset()
        self.assertEqual(inflight.snapshot(), (0, 0, 100, 0))

    def test_telemetry_flow_meta_and_terminal_event_helpers(self) -> None:
        mapping = {"[REDACTED_SECRET_1]": "s1", "[REDACTED_LITERAL_1]": "lit"}
        meta = proxy_telemetry.build_flow_meta(
            endpoint="api.openai.com/v1/responses",
            request_bytes=128,
            scan_ms=2.5,
            mapping=mapping,
        )
        self.assertEqual(meta["redactions_total"], 1)
        self.assertEqual(meta["by_kind"], {"SECRET": 1})
        self.assertIsNone(
            proxy_telemetry.build_terminal_event(False, meta, status=200, mime="application/json", result=proxy_telemetry.Restoration())
        )
        event = proxy_telemetry.build_terminal_event(
            True, meta, status=200, mime="text/event-stream", result=proxy_telemetry.Restoration(placeholders=1),
        )
        assert event is not None
        self.assertEqual(event.response_mime, "sse")
        self.assertEqual(event.placeholders_restored, 1)

    def test_request_handler_failure_classification_and_compression_only(self) -> None:
        cases = (
            (proxy_transport.RequestTooLarge(), 413, "request_too_large"),
            (proxy_transport.BodyEncodingError("bad"), 422, "body_encoding"),
            (proxy_resource_budget.CapacityExceeded("full"), 503, "capacity_exceeded"),
            (RuntimeError("boom"), 422, "sanitize_error"),
        )
        for exc, status, reason in cases:
            got_status, _, got_reason = proxy_request_handler.classify_protection_failure(exc)
            self.assertEqual((got_status, got_reason), (status, reason))

        req = Request.make("POST", "https://api.openai.com/v1/responses", b'{"ok":true}', {"content-type": "application/json"})
        err = asyncio.run(proxy_request_handler.prepare_compression_only(req, 8782, None, proxy_transport.prepare_origin))
        self.assertIsNone(err)
        bad_req = Request.make("POST", "https://api.openai.com/v1/responses", b"{not-json", {"content-type": "application/json"})
        bad_err = asyncio.run(proxy_request_handler.prepare_compression_only(bad_req, 8782, None, proxy_transport.prepare_origin))
        assert bad_err is not None
        self.assertEqual(bad_err.status_code, 422)

    def test_transport_and_response_handler_helpers(self) -> None:
        req = Request.make("POST", "https://api.openai.com/v1/responses", b"{}", {"content-length": "2"})
        self.assertEqual(proxy_transport.declared_content_length(req), 2)
        req.headers["content-length"] = "invalid"
        self.assertIsNone(proxy_transport.declared_content_length(req))
        self.assertEqual(proxy_transport.client_http_version(req), "HTTP/1.1")
        req.http_version = "HTTP/2"
        self.assertEqual(proxy_transport.client_http_version(req), "HTTP/2.0")
        resp = Response.make(200, b"{}")
        proxy_transport.write_restoration_error(resp, "session_revoked")
        self.assertEqual(resp.status_code, 502)
        self.assertEqual(json.loads(resp.content or b""), {"error": {"code": "session_revoked"}})
        self.assertIsNone(proxy_response_handler.terminal_at_disconnect(resp))
        self.assertEqual(proxy_response_handler.finish_stream(resp), proxy_telemetry.Restoration())
        copied, keys, max_len = proxy_response_handler.restoration_snapshot(None, {"b": "2", "aa": "1"})
        self.assertEqual((copied, keys, max_len), ({"b": "2", "aa": "1"}, ("aa", "b"), 2))

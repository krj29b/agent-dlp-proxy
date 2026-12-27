import asyncio
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stderr
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

from mitmproxy.http import HTTPFlow

from agent_dlp import cli as agent_dlp
from agent_dlp import config as runtime_config
from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import (
    Policy,
)
from agent_dlp.proxy import addon as dlp_headroom_addon
from agent_dlp.proxy.addon import DLP
from agent_dlp.proxy.telemetry import (
    DLPStats,
)
from agent_dlp.stack import dlp_stats as stack_dlp_stats
from agent_dlp.stack import hook_state as stack_hook_state
from agent_dlp.stack import manager as stack
from agent_dlp.stack import stats as stack_stats
from tests.unit.support import FakeFlow, FakeMessage, FakeRequest, fixture_git


class SessionReportTests(unittest.TestCase):
    def test_private_models_are_grouped_in_stats_and_reports(self) -> None:
        from datetime import UTC, datetime

        from agent_dlp.dlp.usage import UsageSnapshot
        from agent_dlp.proxy.telemetry import Restoration
        from agent_dlp.stack.report import build_session_report, write_session_report

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stats_path = root / "dlp-stats.json"
            stats = DLPStats(stats_path)
            scope = "b" * 32
            now = datetime.now(UTC)
            logs = root / ".claude" / "projects"
            logs.mkdir(parents=True)
            names = ("private-deployment-A", "gpt-4o-private-deployment-B")
            with (logs / "session.jsonl").open("w", encoding="utf-8") as log:
                for model in names:
                    usage = UsageSnapshot(model=model, output_tokens=5)
                    asyncio.run(stats.record_terminal_async("application/json", Restoration(usage=usage), scope=scope))
                    print(json.dumps({"message": {"model": model, "usage": {"output_tokens": 5}}}), file=log)
            stats_text = stats_path.read_text(encoding="utf-8")
            for model in names:
                self.assertNotIn(model, stats_text)
            # A pre-upgrade snapshot may still have raw model names.
            legacy = json.loads(stats_text)
            upstream = legacy["upstream_usage"]
            for block in (upstream, upstream["by_session"][scope]):
                self.assertEqual(block["by_model"]["_other"]["output_tokens"], 10)
                block["by_model"] = {model: {"calls": 1, "output_tokens": 5} for model in names}
            after = {"dlp": stack_dlp_stats.parse_dlp_report(legacy, 0)}
            for session in (scope, None):
                report = build_session_report(agent="claude", mode="combined", scope_id=session, exit_code=0,
                                              started_at=now, ended_at=now, before_stats=None, after_stats=after, home=root,
                                              provenance={})
                saved = write_session_report(root, report, agent="claude", ended_at=now).read_text(encoding="utf-8")
                for model in names:
                    self.assertNotIn(model, saved)
                for block in (report["proxy"]["upstream_usage"], report["agent_log"]):
                    self.assertEqual(block["by_model"]["_other"]["output_tokens"], 10)
                    self.assertEqual(block["total"]["calls"], 2)

    def test_usage_extraction_normalizes_anthropic_openai_and_gemini(self) -> None:
        from agent_dlp.dlp.usage import UsageSnapshot, UsageTracker, extract_usage

        tracker = UsageTracker()
        tracker.observe({
            "type": "message_start",
            "message": {
                "model": "claude-opus-5-5",
                "usage": {
                    "input_tokens": 120,
                    "cache_read_input_tokens": 5000,
                    "cache_creation_input_tokens": 300,
                    "output_tokens": 10,
                },
            },
        })
        tracker.observe({"type": "message_delta", "usage": {"output_tokens": 250}})
        self.assertEqual(
            tracker.snapshot(),
            UsageSnapshot(
                model="claude-opus-5-5",
                uncached_input_tokens=120,
                cache_read_tokens=5000,
                cache_write_tokens=300,
                output_tokens=250,
            ),
        )
        tracker.clear()
        self.assertFalse(tracker.snapshot().has_tokens)

        openai_resp = extract_usage({
            "type": "response.completed",
            "response": {
                "model": "gpt-6.2-sol",
                "usage": {
                    "input_tokens": 1000,
                    "input_tokens_details": {"cached_tokens": 900},
                    "output_tokens": 80,
                    "output_tokens_details": {"reasoning_tokens": 20},
                },
            },
        })
        self.assertEqual(
            openai_resp,
            UsageSnapshot(
                model="gpt-6.2-sol",
                uncached_input_tokens=100,
                cache_read_tokens=900,
                output_tokens=80,
                reasoning_tokens=20,
            ),
        )

        chat_resp = extract_usage({
            "model": "gpt-4o",
            "usage": {
                "prompt_tokens": 500,
                "prompt_tokens_details": {"cached_tokens": 200},
                "completion_tokens": 40,
                "completion_tokens_details": {"reasoning_tokens": 5},
            },
        })
        self.assertEqual((chat_resp.uncached_input_tokens, chat_resp.cache_read_tokens, chat_resp.output_tokens), (300, 200, 40))

        codex_flat = extract_usage({
            "model": "gpt-6.2-sol",
            "usage": {
                "input_tokens": 1200,
                "cached_input_tokens": 900,
                "cache_write_input_tokens": 100,
                "output_tokens": 80,
                "reasoning_output_tokens": 30,
            },
        })
        self.assertEqual(
            codex_flat,
            UsageSnapshot(
                model="gpt-6.2-sol",
                uncached_input_tokens=200,
                cache_read_tokens=900,
                cache_write_tokens=100,
                output_tokens=80,
                reasoning_tokens=30,
            ),
        )

        gemini = extract_usage({
            "modelVersion": "gemini-2.5-pro",
            "response": {
                "usageMetadata": {
                    "promptTokenCount": 400,
                    "cachedContentTokenCount": 100,
                    "candidatesTokenCount": 50,
                    "thoughtsTokenCount": 15,
                },
            },
        })
        self.assertEqual(
            gemini,
            UsageSnapshot(
                model="gemini-2.5-pro",
                uncached_input_tokens=300,
                cache_read_tokens=100,
                output_tokens=50,
                reasoning_tokens=15,
            ),
        )
        self.assertFalse(extract_usage("not-a-dict").has_tokens)
        self.assertFalse(extract_usage({"usage": {"input_tokens": True, "output_tokens": -5}}).has_tokens)

    def test_sse_and_dlp_stats_record_per_session_upstream_usage(self) -> None:
        from agent_dlp.dlp.sse import SSE, StreamProtocol
        from agent_dlp.dlp.usage import UsageSnapshot
        from agent_dlp.proxy.telemetry import Restoration

        stream = SSE({}, require_terminal=True, protocol=StreamProtocol.ANTHROPIC)
        chunk = (
            b'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-opus-5-5",'
            b'"usage":{"input_tokens":50,"cache_read_input_tokens":1000,"cache_creation_input_tokens":20}}}\n\n'
            b'event: message_delta\ndata: {"type":"message_delta","usage":{"output_tokens":75}}\n\n'
            b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
        )
        stream.transform(chunk, final=True)
        self.assertEqual(stream.usage.model, "claude-opus-5-5")
        self.assertEqual(stream.usage.output_tokens, 75)
        self.assertEqual(stream.usage.cache_read_tokens, 1000)

        with tempfile.TemporaryDirectory() as folder:
            stats = DLPStats(Path(folder) / "dlp-stats.json")
            res = Restoration.from_stream(stream)
            asyncio.run(stats.record_terminal_async("text/event-stream", res, scope="a" * 32))
            asyncio.run(
                stats.record_terminal_async(
                    "application/json",
                    Restoration(usage=UsageSnapshot(model="", uncached_input_tokens=10, output_tokens=5)),
                    scope=None,
                ),
            )
            upstream = stats.data["upstream_usage"]
            self.assertEqual(upstream["total"]["calls"], 2)
            self.assertEqual(upstream["by_model"]["claude-opus-5-5"]["cache_read_tokens"], 1000)
            self.assertEqual(upstream["by_model"]["_unknown"]["uncached_input_tokens"], 10)
            self.assertEqual(upstream["by_session"]["a" * 32]["total"]["output_tokens"], 75)

            for idx in range(35):
                asyncio.run(
                    stats.record_terminal_async(
                        "application/json",
                        Restoration(usage=UsageSnapshot(model="m", uncached_input_tokens=1)),
                        scope=f"{idx:032x}",
                    ),
                )
            self.assertLessEqual(len(stats.data["upstream_usage"]["by_session"]), 32)

    def test_build_session_report_deltas_and_local_agent_logs(self) -> None:
        from datetime import UTC, datetime, timedelta

        from agent_dlp.stack.agent_logs import collect_agent_log_usage
        from agent_dlp.stack.report import build_session_report, write_session_report

        started = datetime(2026, 12, 4, 16, 0, 0, tzinfo=UTC)
        ended = started + timedelta(seconds=120)
        scope = "b" * 32
        before = {
            "headroom": {
                "services": {
                    "anthropic": {"source": "live", "requests": 10, "compressed": 5, "tokens_before": 1000, "tokens_saved": 100, "saved_usd": 0.1},
                },
                "totals": {"requests": 10, "compressed": 5, "tokens_before": 1000, "tokens_saved": 100, "saved_usd": 0.1},
            },
            "dlp": {
                "requests": 10, "requests_with_redactions": 8, "rejected": 0, "rejected_by_reason": {},
                "blocked": 0, "blocked_by_status": {"413": 0, "422": 0, "503": 0},
                "unmapped_routes": {"allowed": 5, "blocked": 0}, "secrets_total": 0, "redactions_total": 20,
                "by_kind": {"USERNAME": 8}, "by_endpoint": {"api.anthropic.com/v1/messages": {"requests": 10, "masked": 8, "redactions": 20}},
                "restoration": {"responses_json": 1, "responses_sse": 9, "placeholders_restored_total": 4, "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0}},
                "performance": {"bytes_scanned_total": 5000, "scan_latency_ms": {"count": 10, "avg": 5.0, "p95": 10.0, "max": 12.0}, "span_cache": {}},
                "upstream_usage": {"total": {"calls": 10, "uncached_input_tokens": 500, "cache_read_tokens": 1000, "cache_write_tokens": 0, "output_tokens": 200, "reasoning_tokens": 0}, "by_model": {}, "by_session": {}},
            },
        }
        after = {
            "headroom": {
                "services": {
                    "anthropic": {"source": "live", "requests": 15, "compressed": 9, "tokens_before": 3000, "tokens_saved": 500, "saved_usd": 0.35},
                },
                "totals": {"requests": 15, "compressed": 9, "tokens_before": 3000, "tokens_saved": 500, "saved_usd": 0.35},
            },
            "dlp": {
                "requests": 15, "requests_with_redactions": 13, "rejected": 1, "rejected_by_reason": {"websocket_upgrade": 1},
                "blocked": 0, "blocked_by_status": {"413": 0, "422": 0, "503": 0},
                "unmapped_routes": {"allowed": 8, "blocked": 0}, "secrets_total": 2, "redactions_total": 35,
                "by_kind": {"USERNAME": 13, "SECRET": 2},
                "by_endpoint": {"api.anthropic.com/v1/messages": {"requests": 15, "masked": 13, "redactions": 35}},
                "restoration": {"responses_json": 1, "responses_sse": 14, "placeholders_restored_total": 9, "fallbacks": {"decode_error": 0, "sse_abort": 0, "output_limit": 0}},
                "performance": {"bytes_scanned_total": 12000, "scan_latency_ms": {"count": 15, "avg": 6.0, "p95": 12.0, "max": 15.0}, "span_cache": {}},
                "upstream_usage": {
                    "total": {"calls": 15, "uncached_input_tokens": 700, "cache_read_tokens": 4000, "cache_write_tokens": 100, "output_tokens": 450, "reasoning_tokens": 0},
                    "by_model": {"claude-opus-5-5": {"calls": 5, "uncached_input_tokens": 200, "cache_read_tokens": 3000, "cache_write_tokens": 100, "output_tokens": 250, "reasoning_tokens": 0}},
                    "by_session": {
                        scope: {
                            "total": {"calls": 5, "uncached_input_tokens": 200, "cache_read_tokens": 3000, "cache_write_tokens": 100, "output_tokens": 250, "reasoning_tokens": 0},
                            "by_model": {"claude-opus-5-5": {"calls": 5, "uncached_input_tokens": 200, "cache_read_tokens": 3000, "cache_write_tokens": 100, "output_tokens": 250, "reasoning_tokens": 0}},
                        },
                    },
                },
            },
        }

        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            claude_dir = home / ".claude" / "projects" / "demo"
            claude_dir.mkdir(parents=True)
            claude_log = claude_dir / "session.jsonl"
            claude_log.write_text(
                "\n".join([
                    "{bad json",
                    json.dumps({
                        "timestamp": "2026-12-04T15:00:00Z", "requestId": "old",
                        "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 999, "output_tokens": 99}},
                    }),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:30Z", "requestId": "req-1",
                        "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 200, "cache_read_input_tokens": 3000, "cache_creation_input_tokens": 100, "output_tokens": 20}},
                    }),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:31Z", "requestId": "req-1",
                        "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 200, "cache_read_input_tokens": 3000, "cache_creation_input_tokens": 100, "output_tokens": 250}},
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            os.utime(claude_log, (ended.timestamp(), ended.timestamp()))

            report = build_session_report(
                agent="claude", mode="combined", scope_id=scope, exit_code=0,
                started_at=started, ended_at=ended, before_stats=before, after_stats=after, home=home, provenance={},
            )
            self.assertEqual(report["proxy"]["headroom"]["totals"]["tokens_saved"], 400)
            self.assertEqual(report["proxy"]["headroom"]["totals"]["compression_pct"], 20.0)
            self.assertEqual(report["proxy"]["dlp"]["requests"], 5)
            self.assertEqual(report["proxy"]["dlp"]["by_kind"], {"SECRET": 2, "USERNAME": 5})
            self.assertEqual(report["proxy"]["upstream_usage"]["scope"], "session")
            self.assertEqual(report["proxy"]["upstream_usage"]["total"]["output_tokens"], 250)
            self.assertEqual(report["agent_log"]["source"], "claude_jsonl")
            self.assertEqual(report["agent_log"]["total"]["calls"], 1)
            self.assertEqual(report["agent_log"]["total"]["output_tokens"], 250)

            fallback_report = build_session_report(
                agent="other", mode="combined", scope_id=None, exit_code=0,
                started_at=started, ended_at=ended, before_stats=before, after_stats=after, home=home, provenance={},
            )
            self.assertEqual(fallback_report["proxy"]["upstream_usage"]["scope"], "stack_delta")
            self.assertEqual(fallback_report["proxy"]["upstream_usage"]["total"]["calls"], 5)
            self.assertEqual(fallback_report["agent_log"]["source"], "unsupported")

            codex_dir = home / ".codex" / "sessions" / "2026" / "12" / "04"
            codex_dir.mkdir(parents=True)
            codex_log = codex_dir / "rollout-1.jsonl"
            codex_log.write_text(
                "\n".join([
                    json.dumps({"timestamp": "2026-12-04T16:00:05Z", "payload": {"type": "turn_context", "model": "gpt-6.2-sol"}}),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:10Z",
                        "payload": {
                            "type": "token_count",
                            "info": {"last_token_usage": {"input_tokens": 1000, "input_tokens_details": {"cached_tokens": 800}, "output_tokens": 60, "output_tokens_details": {"reasoning_tokens": 10}}},
                        },
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            os.utime(codex_log, (ended.timestamp(), ended.timestamp()))
            codex_usage = collect_agent_log_usage("codex", started_at=started, ended_at=ended, home=home)
            self.assertEqual(codex_usage["source"], "codex_jsonl")
            self.assertEqual(codex_usage["by_model"]["gpt-6.2-sol"]["cache_read_tokens"], 800)
            self.assertEqual(codex_usage["total"]["uncached_input_tokens"], 200)

            records = [json.loads(line) for line in codex_log.read_text(encoding="utf-8").splitlines()]
            event = records[-1]
            info = event["payload"]["info"]
            info["total_token_usage"] = info["last_token_usage"]
            direct = {
                "type": "token_usage_record", "timestamp": event["timestamp"],
                "payload": {"usage": info["last_token_usage"], "thread_token_usage": info["total_token_usage"]},
            }
            # Two mirrored pairs in opposite orders, followed by one standalone record.
            records.extend([direct, direct, event, direct])
            codex_log.write_text("\n".join(map(json.dumps, records)), encoding="utf-8")
            os.utime(codex_log, (ended.timestamp(), ended.timestamp()))
            paired = collect_agent_log_usage("codex", started_at=started, ended_at=ended, home=home)
            self.assertEqual(paired["total"]["calls"], 3)
            self.assertEqual(paired["by_model"]["gpt-6.2-sol"]["calls"], 2)
            self.assertEqual(paired["total"]["cache_read_tokens"], 2400)

            flat_codex = home / ".codex" / "sessions" / "2026" / "12" / "04" / "rollout-flat.jsonl"
            flat_codex.write_text(
                "\n".join([
                    json.dumps({"timestamp": "2026-12-04T16:00:05Z", "payload": {"type": "turn_context", "model": "gpt-6.2-sol"}}),
                    json.dumps({
                        "timestamp": "2026-12-04T16:00:15Z",
                        "payload": {
                            "type": "token_count",
                            "info": {"last_token_usage": {
                                "input_tokens": 2000, "cached_input_tokens": 1500, "cache_write_input_tokens": 100,
                                "output_tokens": 75, "reasoning_output_tokens": 25,
                            }},
                        },
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            os.utime(flat_codex, (ended.timestamp(), ended.timestamp()))
            flat_usage = collect_agent_log_usage("codex", started_at=started, ended_at=ended, home=home)
            self.assertEqual(flat_usage["total"]["cache_read_tokens"], 3900)
            self.assertEqual(flat_usage["total"]["cache_write_tokens"], 100)
            self.assertEqual(flat_usage["total"]["reasoning_tokens"], 55)
            self.assertGreater(flat_usage["total"]["cache_hit_rate_pct"], 0.0)

            out_dir = home / "reports"
            out_dir.mkdir()
            written_dir = write_session_report(out_dir, report, agent="claude", ended_at=ended)
            self.assertEqual(written_dir.name, "claude_20261204_160200.json")
            self.assertEqual(json.loads(written_dir.read_text(encoding="utf-8"))["schema_version"], 1)
            with ThreadPoolExecutor(max_workers=2) as pool:
                paths = list(pool.map(lambda i: write_session_report(out_dir, {"run": i}, agent="claude", ended_at=ended), (1, 2)))
            self.assertEqual([json.loads(path.read_text(encoding="utf-8")) for path in paths], [{"run": 1}, {"run": 2}])
            self.assertEqual(json.loads(written_dir.read_text(encoding="utf-8")), report)

            explicit = home / "nested" / "custom.json"
            written_file = write_session_report(explicit, report, agent="claude", ended_at=ended)
            self.assertEqual(written_file, explicit)
            self.assertTrue(explicit.is_file())

    def test_opencode_sqlite_log_usage_respects_window_privacy_and_fallbacks(self) -> None:
        import sqlite3
        from datetime import UTC, datetime

        from agent_dlp.stack.agent_logs import collect_agent_log_usage

        started = datetime(2026, 12, 4, 16, 0, 0, tzinfo=UTC)
        ended = datetime(2026, 12, 4, 16, 2, 0, tzinfo=UTC)
        with tempfile.TemporaryDirectory() as folder:
            home = Path(folder)
            # Missing database degrades cleanly to unavailable.
            missing = collect_agent_log_usage("opencode", started_at=started, ended_at=ended, home=home)
            self.assertEqual(missing["source"], "unavailable")
            self.assertEqual(missing["files_matched"], 0)
            self.assertEqual(missing["total"]["calls"], 0)

            db_path = home / ".local" / "share" / "opencode" / "opencode.db"
            db_path.parent.mkdir(parents=True)
            # Corrupt database degrades cleanly to unavailable.
            db_path.write_text("not a sqlite database", encoding="utf-8")
            corrupt = collect_agent_log_usage("opencode", started_at=started, ended_at=ended, home=home)
            self.assertEqual(corrupt["source"], "unavailable")
            db_path.unlink()

            in_window_ms = int(datetime(2026, 12, 4, 16, 0, 30, tzinfo=UTC).timestamp() * 1000)
            out_of_window_ms = int(datetime(2026, 12, 4, 15, 0, 0, tzinfo=UTC).timestamp() * 1000)
            conn = sqlite3.connect(db_path)
            try:
                conn.execute("CREATE TABLE session_message (id TEXT PRIMARY KEY, type TEXT, time_created INTEGER, data TEXT)")
                rows = [
                    (
                        "m-old", "assistant", out_of_window_ms,
                        json.dumps({"model": {"id": "gpt-4o"}, "tokens": {"input": 999, "output": 99, "reasoning": 0, "cache": {"read": 0, "write": 0}}}),
                    ),
                    (
                        "m-user", "user", in_window_ms,
                        json.dumps({"text": "user prompt without tokens"}),
                    ),
                    (
                        "m-bad-json", "assistant", in_window_ms,
                        "{not valid json",
                    ),
                    (
                        "m-non-dict", "assistant", in_window_ms,
                        json.dumps(["unexpected", "list"]),
                    ),
                    (
                        "m-assistant", "assistant", in_window_ms,
                        json.dumps({
                            "model": {"id": "gpt-4o", "providerID": "openai"},
                            "tokens": {"input": 1500, "output": 60, "reasoning": 10, "cache": {"read": 8000, "write": 200}},
                        }),
                    ),
                    (
                        "m-compaction", "compaction", in_window_ms + 1000,
                        json.dumps({
                            "model": {"id": "private-deployment-internal", "providerID": "custom"},
                            "tokens": {"input": 500, "output": 40, "reasoning": 0, "cache": {"read": 1000, "write": 0}},
                        }),
                    ),
                ]
                conn.executemany("INSERT INTO session_message VALUES (?, ?, ?, ?)", rows)
                conn.commit()
            finally:
                conn.close()

            usage = collect_agent_log_usage("opencode", started_at=started, ended_at=ended, home=home)
            self.assertEqual(usage["source"], "opencode_sqlite")
            self.assertEqual(usage["files_matched"], 1)
            self.assertEqual(usage["total"]["calls"], 2)
            self.assertEqual(usage["total"]["uncached_input_tokens"], 2000)
            self.assertEqual(usage["total"]["cache_read_tokens"], 9000)
            self.assertEqual(usage["total"]["cache_write_tokens"], 200)
            self.assertEqual(usage["total"]["output_tokens"], 100)
            self.assertEqual(usage["total"]["reasoning_tokens"], 10)
            self.assertEqual(usage["by_model"]["gpt-4o"]["calls"], 1)
            self.assertEqual(usage["by_model"]["gpt-4o"]["cache_read_tokens"], 8000)
            self.assertEqual(usage["by_model"]["_other"]["calls"], 1)
            self.assertNotIn("private-deployment-internal", json.dumps(usage))

            # Respects XDG_DATA_HOME when home is not explicitly overridden.
            xdg_dir = home / "xdg-data"
            xdg_db = xdg_dir / "opencode" / "opencode.db"
            xdg_db.parent.mkdir(parents=True)
            xdg_db.write_bytes(db_path.read_bytes())
            with patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg_dir)}):
                xdg_usage = collect_agent_log_usage("opencode", started_at=started, ended_at=ended)
            self.assertEqual(xdg_usage["source"], "opencode_sqlite")
            self.assertEqual(xdg_usage["total"]["calls"], 2)

    def test_cli_run_save_report_writes_json_and_preserves_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report_path = root / "out" / "session.json"
            cfg = runtime_config.RuntimeConfig(
                mode=runtime_config.Mode.COMBINED,
                state_dir=root / "state",
            )
            cfg.ca_bundle.parent.mkdir(parents=True, exist_ok=True)
            cfg.ca_bundle.write_text("dummy", encoding="utf-8")
            sample_stats = {"uses_headroom": True, "headroom": None, "dlp": None}
            import subprocess as real_subprocess
            real_popen = real_subprocess.Popen

            def fake_popen(rc: int) -> Any:
                def _popen(cmd: list[str], *a: Any, **k: Any) -> Any:
                    if cmd and cmd[0] == "claude":
                        return SimpleNamespace(wait=lambda: rc, poll=lambda: rc)
                    return real_popen(cmd, *a, **k)
                return _popen

            with (
                patch.object(agent_dlp, "_agent_command", return_value=["claude"]),
                patch.object(stack, "stack_lock", return_value=nullcontext()),
                patch.object(stack, "ensure"),
                patch.object(stack_stats, "stats_report", return_value=sample_stats),
                patch.object(agent_dlp.subprocess, "Popen", side_effect=fake_popen(7)),
                redirect_stderr(err_out := StringIO()),
            ):
                rc = agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=report_path)
            self.assertEqual(rc, 7)
            self.assertTrue(report_path.is_file())
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["session"]["agent"], "claude")
            self.assertEqual(payload["session"]["exit_code"], 7)
            self.assertIn("saved session report", err_out.getvalue())

            with (
                patch.object(agent_dlp, "_agent_command", return_value=["claude"]),
                patch.object(stack, "stack_lock", return_value=nullcontext()),
                patch.object(stack, "ensure"),
                patch.object(stack_stats, "stats_report", side_effect=OSError("unavailable")),
                patch("agent_dlp.stack.report.write_session_report", side_effect=OSError("disk full")),
                patch.object(agent_dlp.subprocess, "Popen", side_effect=fake_popen(3)),
                redirect_stderr(fail_err := StringIO()),
            ):
                rc_fail = agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=report_path)
            self.assertEqual(rc_fail, 3)
            self.assertIn("could not save session report", fail_err.getvalue())

    def test_session_report_provenance_unpriced_deltas_and_error_scope(self) -> None:
        from datetime import UTC, datetime

        from agent_dlp.dlp.sse import SSE, StreamProtocol
        from agent_dlp.stack.report import (
            build_session_report,
            collect_provenance,
            route_profile_for,
        )
        from agent_dlp.stack.telemetry_diff import (
            diff_headroom_row as _diff_headroom_row,
        )

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            non_git = collect_provenance(route_profile="built-in", root=root)
            self.assertEqual(non_git, {
                "agent_dlp_version": None, "git_commit": None, "git_dirty": None, "route_profile": "built-in",
            })

            repo = root / "repo"
            repo.mkdir()
            (repo / "pyproject.toml").write_text('[project]\nname = "agent-dlp-proxy"\nversion = "9.8.7"\n', encoding="utf-8")
            fixture_git(repo, "init")
            fixture_git(repo, "config", "user.email", "test@example.invalid")
            fixture_git(repo, "config", "user.name", "Test")
            fixture_git(repo, "add", "pyproject.toml")
            fixture_git(repo, "commit", "-m", "init")

            clean_prov = collect_provenance(route_profile="operator-route-pack", root=repo)
            self.assertEqual(clean_prov["agent_dlp_version"], "9.8.7")
            self.assertIsNotNone(clean_prov["git_commit"])
            self.assertFalse(clean_prov["git_dirty"])
            self.assertEqual(clean_prov["route_profile"], "operator-route-pack")

            (repo / "pyproject.toml").write_text('[project]\nname = "agent-dlp-proxy"\nversion = "9.8.7"\n# dirty\n', encoding="utf-8")
            dirty_prov = collect_provenance(route_profile="operator-route-pack", root=repo)
            self.assertTrue(dirty_prov["git_dirty"])

            now = datetime(2026, 12, 9, 1, 0, 0, tzinfo=UTC)
            unpriced = _diff_headroom_row(
                {"requests": 1, "compressed": 1, "tokens_before": 1000, "tokens_saved": 100, "saved_usd": 0.0,
                 "new_input_tokens": 500, "cache_read_tokens": 1000, "cache_busts": 0, "cache_savings_usd": 0.05},
                {"source": "live", "requests": 3, "compressed": 3, "tokens_before": 5000, "tokens_saved": 600, "saved_usd": 0.0,
                 "new_input_tokens": 2000, "cache_read_tokens": 9000, "cache_busts": 1, "cache_savings_usd": 0.25},
            )
            self.assertIsNone(unpriced["saved_usd"])
            self.assertEqual(unpriced["pricing_status"], "unpriced")
            self.assertEqual((unpriced["new_input_tokens"], unpriced["cache_read_tokens"], unpriced["cache_busts"]), (1500, 8000, 1))
            self.assertEqual(unpriced["cache_hit_rate_pct"], 84.21)
            self.assertEqual(unpriced["new_input_savings_pct"], 25.0)
            self.assertEqual(unpriced["cache_savings_usd"], 0.2)

            no_savings = _diff_headroom_row(None, {"source": "live", "requests": 1, "compressed": 0, "tokens_before": 100, "tokens_saved": 0, "saved_usd": 0.0})
            self.assertEqual((no_savings["saved_usd"], no_savings["pricing_status"]), (0.0, "no_savings"))
            self.assertIsNone(no_savings["cache_hit_rate_pct"])

            report = build_session_report(
                agent="codex", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=None, after_stats=None, home=root,
                provenance=dirty_prov,
            )
            self.assertEqual(report["provenance"], dirty_prov)
            self.assertIsNot(report["provenance"], dirty_prov)
            self.assertEqual(route_profile_for(()), "built-in")
            self.assertEqual(route_profile_for((root / "custom.toml",)), "operator-route-pack")

            # CLI _persist_session_report selects operator-route-pack when routes_files is configured.
            cfg = runtime_config.RuntimeConfig(
                mode=runtime_config.Mode.COMBINED,
                state_dir=root / "state",
                routes_files=(root / "custom.toml",),
            )
            with (
                patch.object(stack_stats, "stats_report", return_value=None),
                redirect_stderr(StringIO()),
            ):
                agent_dlp._persist_session_report(
                    root / "cli-report.json",
                    agent="codex", config=cfg, scope_id=None, exit_code=0, started_at=now, before_stats=None,
                )
            cli_payload = json.loads((root / "cli-report.json").read_text(encoding="utf-8"))
            self.assertEqual(cli_payload["provenance"]["route_profile"], "operator-route-pack")

            # DLP.error() retains session scope for upstream_usage recorded before disconnect.
            addon = DLP(root / "err-stats.json")
            addon.scanner = Scanner(Policy())
            addon.stats.reset(policy=Policy(), scanner=addon.scanner)
            flow = FakeFlow("err-usage", FakeRequest(content=b"{}"))
            scope = "c" * 32
            flow.metadata[dlp_headroom_addon.PROTECTED_FLOW] = True
            addon._flow_scopes[flow.id] = scope
            addon.mappings[flow.id] = {}
            stream = SSE({}, require_terminal=True, protocol=StreamProtocol.ANTHROPIC)
            stream.transform(
                b'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-sonnet-4-5",'
                b'"usage":{"input_tokens":40,"cache_read_input_tokens":500,"output_tokens":12}}}\n\n',
                final=False,
            )
            flow.response = FakeMessage(headers={"content-type": "text/event-stream"})
            flow.response.stream = stream
            addon.error(cast(HTTPFlow, flow))
            session_usage = addon.stats.data["upstream_usage"]["by_session"][scope]
            self.assertEqual(session_usage["total"]["cache_read_tokens"], 500)
            self.assertEqual(session_usage["by_model"]["claude-sonnet-4-5"]["output_tokens"], 12)

    def test_agent_hook_cli_transcript_pinning_and_mutable_compression(self) -> None:
        from datetime import UTC, datetime
        from io import StringIO

        from agent_dlp.stack import report as stack_report

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            hook_file = root / "evals" / "scope-1" / "agent_hook.json"
            claude_dir = root / ".claude" / "projects" / "proj"
            claude_dir.mkdir(parents=True)
            pinned_claude = claude_dir / "pinned.jsonl"
            other_claude = claude_dir / "other.jsonl"
            now = datetime.now(UTC)
            ts = now.isoformat(timespec="seconds").replace("+00:00", "Z")
            pinned_claude.write_text(
                json.dumps({
                    "timestamp": ts, "requestId": "req-pin",
                    "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 50, "output_tokens": 120}},
                }) + "\n",
                encoding="utf-8",
            )
            other_claude.write_text(
                json.dumps({
                    "timestamp": ts, "requestId": "req-other",
                    "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 999, "output_tokens": 888}},
                }) + "\n",
                encoding="utf-8",
            )

            # Claude hook via stdin strips raw prompts/messages and pins transcript_path.
            claude_payload = json.dumps({
                "session_id": "sess-claude-1",
                "transcript_path": str(pinned_claude),
                "stop_reason": "end_turn",
                "last-assistant-message": "RAW_SECRET_SHOULD_NOT_PERSIST",
            })
            with patch.object(stack_hook_state.sys, "stdin", StringIO(claude_payload)):
                rc = stack_hook_state.main(["--hook", "claude-stop", "--hook-file", str(hook_file)])
            self.assertEqual(rc, 0)
            self.assertNotIn("RAW_SECRET_SHOULD_NOT_PERSIST", hook_file.read_text(encoding="utf-8"))

            hook_state = stack_hook_state.load_agent_hook(hook_file)
            before_stats = {
                "headroom": {
                    "services": {},
                    "totals": {"requests": 0, "compressed": 0, "tokens_before": 0, "tokens_saved": 0, "saved_usd": 0.0},
                },
                "dlp": {
                    "session_started_at": "2026-12-16T00:00:00Z",
                    "upstream_usage": {
                        "total": {
                            "calls": 0, "uncached_input_tokens": 0, "cache_read_tokens": 0,
                            "cache_write_tokens": 0, "output_tokens": 0, "reasoning_tokens": 0,
                        },
                        "by_model": {},
                    },
                },
            }
            after_stats = {
                "headroom": {
                    "services": {},
                    "totals": {"requests": 1, "compressed": 1, "tokens_before": 1000, "tokens_saved": 200, "saved_usd": 0.01},
                },
                "dlp": {
                    "session_started_at": "2026-12-16T00:00:00Z",
                    "upstream_usage": {
                        "total": {
                            "calls": 1, "uncached_input_tokens": 100, "cache_read_tokens": 3000,
                            "cache_write_tokens": 100, "output_tokens": 120, "reasoning_tokens": 0,
                        },
                        "by_model": {"gpt-6.2-astra": {"calls": 1, "uncached_input_tokens": 100, "output_tokens": 120}},
                    },
                },
            }
            report = stack_report.build_session_report(
                agent="claude", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=before_stats, after_stats=after_stats,
                home=root, provenance={}, agent_hook=hook_state,
            )
            self.assertEqual(report["agent_hook"]["status"], "captured")
            self.assertEqual(report["agent_hook"]["hook_type"], "claude_session_end")
            self.assertEqual(report["agent_hook"]["transcript_files"], ["pinned.jsonl"])
            self.assertEqual(report["agent_hook"]["turns_observed"], 1)
            self.assertEqual(report["agent_log"]["total"]["output_tokens"], 120)
            self.assertEqual(report["proxy"]["headroom"]["scope"], "stack_delta")
            self.assertEqual(report["proxy"]["headroom"]["window_status"], "complete")
            self.assertEqual(report["proxy"]["upstream_usage"]["scope"], "stack_delta")
            self.assertEqual(report["proxy"]["upstream_usage"]["window_status"], "complete")
            self.assertEqual(report["proxy"]["headroom"]["totals"]["mutable_compression_pct"], 50.0)
            self.assertIn("gpt-6.2-astra", report["proxy"]["upstream_usage"]["by_model"])

            # Mixed scope (stack_delta headroom vs session upstream) must yield null.
            session_after = json.loads(json.dumps(after_stats))
            session_after["dlp"]["upstream_usage"]["by_session"] = {
                "a" * 32: {
                    "total": session_after["dlp"]["upstream_usage"]["total"],
                    "by_model": session_after["dlp"]["upstream_usage"]["by_model"],
                },
            }
            mixed_report = stack_report.build_session_report(
                agent="claude", mode="combined", scope_id="a" * 32, exit_code=0,
                started_at=now, ended_at=now, before_stats=before_stats, after_stats=session_after,
                home=root, provenance={}, agent_hook=hook_state,
            )
            self.assertEqual(mixed_report["proxy"]["headroom"]["scope"], "stack_delta")
            self.assertEqual(mixed_report["proxy"]["upstream_usage"]["scope"], "session")
            self.assertIsNone(mixed_report["proxy"]["headroom"]["totals"]["mutable_compression_pct"])

            # Overlapping concurrent session lacking by_session entry must NOT inherit stack savings.
            overlap_report = stack_report.build_session_report(
                agent="claude", mode="combined", scope_id="b" * 32, exit_code=0,
                started_at=now, ended_at=now, before_stats=before_stats, after_stats=session_after,
                home=root, provenance={}, agent_hook=hook_state,
            )
            self.assertIsNone(overlap_report["proxy"]["headroom"]["totals"]["mutable_compression_pct"])

            # Missing before snapshot yields window_status=missing_before and null.
            missing_before = stack_report.build_session_report(
                agent="claude", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=None, after_stats=after_stats,
                home=root, provenance={}, agent_hook=hook_state,
            )
            self.assertEqual(missing_before["proxy"]["headroom"]["window_status"], "missing_before")
            self.assertIsNone(missing_before["proxy"]["headroom"]["totals"]["mutable_compression_pct"])

            # Counter reset (lower after or changed session_started_at) yields reset and null.
            reset_before = json.loads(json.dumps(after_stats))
            reset_before["headroom"]["totals"]["tokens_saved"] = 999
            reset_before["dlp"]["session_started_at"] = "2026-12-15T00:00:00Z"
            reset_report = stack_report.build_session_report(
                agent="claude", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=reset_before, after_stats=after_stats,
                home=root, provenance={}, agent_hook=hook_state,
            )
            self.assertEqual(reset_report["proxy"]["headroom"]["window_status"], "reset")
            self.assertEqual(reset_report["proxy"]["upstream_usage"]["window_status"], "reset")
            self.assertIsNone(reset_report["proxy"]["headroom"]["totals"]["mutable_compression_pct"])

            # Empty cache_read_tokens yields null.
            no_cache = json.loads(json.dumps(after_stats))
            no_cache["dlp"]["upstream_usage"]["total"]["cache_read_tokens"] = 0
            empty_cache_report = stack_report.build_session_report(
                agent="claude", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=before_stats, after_stats=no_cache,
                home=root, provenance={}, agent_hook=hook_state,
            )
            self.assertIsNone(empty_cache_report["proxy"]["headroom"]["totals"]["mutable_compression_pct"])

            # Codex notify hook pins concurrent session by thread-id.
            codex_dir = root / ".codex" / "sessions" / "2026" / "12" / "16"
            codex_dir.mkdir(parents=True)
            codex_target = codex_dir / "rollout-2026-12-16-thread-abc.jsonl"
            codex_other = codex_dir / "rollout-2026-12-16-thread-xyz.jsonl"
            codex_target.write_text(
                json.dumps({
                    "timestamp": ts, "type": "event_msg",
                    "payload": {
                        "type": "token_count", "model": "gpt-6.2-astra",
                        "info": {"last_token_usage": {"input_tokens": 40, "output_tokens": 30}},
                    },
                }) + "\n",
                encoding="utf-8",
            )
            codex_other.write_text(
                json.dumps({
                    "timestamp": ts, "type": "event_msg",
                    "payload": {
                        "type": "token_count", "model": "gpt-6.2-astra",
                        "info": {"last_token_usage": {"input_tokens": 900, "output_tokens": 900}},
                    },
                }) + "\n",
                encoding="utf-8",
            )
            codex_hook = root / "evals" / "scope-2" / "agent_hook.json"
            codex_payload = json.dumps({"type": "agent-turn-complete", "thread-id": "thread-abc", "last-assistant-message": "SECRET"})
            rc_codex = stack_hook_state.main(["--hook", "codex-notify", "--hook-file", str(codex_hook), codex_payload])
            self.assertEqual(rc_codex, 0)
            codex_state = stack_hook_state.load_agent_hook(codex_hook)
            codex_report = stack_report.build_session_report(
                agent="codex", mode="combined", scope_id=None, exit_code=0,
                started_at=now, ended_at=now, before_stats=None, after_stats=None,
                home=root, provenance={}, agent_hook=codex_state,
            )
            self.assertEqual(codex_report["agent_hook"]["hook_type"], "codex_notify")
            self.assertEqual(codex_report["agent_log"]["total"]["output_tokens"], 30)

    def test_cli_eval_hook_overlays_and_self_report(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cfg = runtime_config.RuntimeConfig(mode=runtime_config.Mode.COMBINED, state_dir=root / "state")
            cfg.ca_bundle.parent.mkdir(parents=True, exist_ok=True)
            cfg.ca_bundle.write_text("dummy", encoding="utf-8")

            with self.assertRaises(runtime_config.ConfigError):
                agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=None, self_report=True)

            eval_dir = root / "evals" / "s1"
            hook_file = eval_dir / "agent_hook.json"
            claude_args, claude_env = agent_dlp._prepare_eval_hooks("claude", ["-p", "hi"], eval_dir, hook_file)
            self.assertEqual(claude_args[0], "--settings")
            self.assertTrue(Path(claude_args[1]).is_file())
            self.assertEqual(claude_env["AGENT_DLP_HOOK_FILE"], str(hook_file))

            codex_args, _ = agent_dlp._prepare_eval_hooks("codex", ["exec", "hi"], eval_dir, hook_file)
            self.assertEqual(codex_args[0], "-c")
            self.assertTrue(codex_args[1].startswith("notify="))

            # Compare self-report enabled vs disabled with changing counters, a follow-up log entry, and 1 real callback.
            from datetime import UTC, datetime

            def stats_seq(tag: str) -> list[dict[str, Any]]:
                del tag
                return [
                    {"uses_headroom": True, "headroom": None, "dlp": {"requests": 0}},
                    {"uses_headroom": True, "headroom": None, "dlp": {"requests": 1}},
                    {"uses_headroom": True, "headroom": None, "dlp": {"requests": 2}},
                ]

            def run_case(name: str, *, with_sr: bool, sr_side_effect: Any = None, main_rc: int = 0) -> dict[str, Any]:
                case_dir = root / name
                case_hook = case_dir / "agent_hook.json"
                case_report = case_dir / "report.json"
                case_sr = case_dir / "self_report.md"
                case_home = case_dir / "home"
                log_dir = case_home / ".claude" / "projects" / "p"
                log_dir.mkdir(parents=True)
                transcript = log_dir / "t.jsonl"
                seq = iter(stats_seq(name))
                calls = [0]

                def fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
                    if cmd[0] != "claude":
                        return SimpleNamespace(returncode=0, stdout="")
                    calls[0] += 1
                    ts_now = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
                    if calls[0] == 1:
                        stack_hook_state.record_agent_hook(
                            case_hook,
                            hook_type="claude_session_end",
                            payload={"session_id": "s1", "transcript_path": str(transcript)},
                        )
                        transcript.write_text(
                            json.dumps({"timestamp": ts_now, "requestId": "r1", "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 50, "output_tokens": 10}}}) + "\n",
                            encoding="utf-8",
                        )
                        return SimpleNamespace(returncode=main_rc, stdout="")
                    # Follow-up self-report turn appends a log entry and (optionally) fails/times out.
                    with transcript.open("a", encoding="utf-8") as handle:
                        handle.write(
                            json.dumps({"timestamp": ts_now, "requestId": "r2", "message": {"model": "claude-opus-5-5", "usage": {"input_tokens": 900, "output_tokens": 900}}}) + "\n",
                        )
                    if sr_side_effect is not None:
                        raise sr_side_effect
                    case_sr.write_text("# Outcome\nOK\n", encoding="utf-8")
                    return SimpleNamespace(returncode=0, stdout="")

                def _popen_claude(*args: Any, **kwargs: Any) -> Any:
                    res = fake_run(*args, **kwargs)
                    return SimpleNamespace(wait=lambda: res.returncode, poll=lambda: 0)

                with (
                    patch("agent_dlp.stack.hook_state.eval_artifacts_dir", return_value=case_dir),
                    patch.object(agent_dlp, "_agent_command", return_value=["claude"]),
                    patch.object(stack, "stack_lock", return_value=nullcontext()),
                    patch.object(stack, "ensure"),
                    patch.object(stack_stats, "stats_report", side_effect=lambda **_kw: next(seq)),
                    patch.object(agent_dlp.subprocess, "Popen", side_effect=_popen_claude) as popen_mock,
                    patch.object(agent_dlp.subprocess, "run", side_effect=fake_run) as run_mock,
                    patch.object(Path, "home", return_value=case_home),
                    redirect_stderr(StringIO()),
                ):
                    rc = agent_dlp._run_agent("claude", [], cfg, legacy_wrapper=False, save_report=case_report, self_report=with_sr)
                self.assertEqual(rc, main_rc)
                total_claude = len([c for c in [*popen_mock.call_args_list, *run_mock.call_args_list] if c.args[0][0] == "claude"])
                self.assertEqual(total_claude, 2 if with_sr else 1)
                return json.loads(case_report.read_text(encoding="utf-8"))

            import subprocess

            disabled = run_case("disabled", with_sr=False)
            enabled = run_case("enabled", with_sr=True)
            timeout_case = run_case(
                "timeout", with_sr=True, sr_side_effect=subprocess.TimeoutExpired(["claude"], 60), main_rc=5,
            )
            self.assertEqual(enabled["proxy"]["dlp"]["requests"], 1)
            self.assertEqual(disabled["proxy"]["dlp"]["requests"], 1)
            self.assertEqual(enabled["agent_log"]["total"]["output_tokens"], 10)
            self.assertEqual(enabled["agent_log"]["total"], disabled["agent_log"]["total"])
            self.assertEqual(enabled["agent_hook"]["turns_observed"], 1)
            self.assertEqual(disabled["agent_hook"]["turns_observed"], 1)
            self.assertEqual(enabled["agent_hook"]["self_report_path"], str(root / "enabled" / "self_report.md"))
            self.assertIsNone(disabled["agent_hook"]["self_report_path"])
            self.assertEqual(timeout_case["session"]["exit_code"], 5)
            self.assertIsNone(timeout_case["agent_hook"]["self_report_path"])

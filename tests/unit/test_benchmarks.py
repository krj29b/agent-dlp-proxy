import asyncio
import json
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from itertools import groupby
from pathlib import Path
from typing import Any

import benchmarks.runner as benchmark_runner
from agent_dlp.dlp.sse import restore_json
from agent_dlp.dlp.types import (
    PRIO_PII,
    PRIO_POLICY,
    PRIO_PROSE,
    PRIO_SECRET,
    Span,
    apply_spans,
    is_allowed,
    resolve_spans,
)
from benchmarks import eval_report
from benchmarks.coding_fidelity import parse_tool, run_task, summarize
from benchmarks.coding_tasks import TASKS, grade, respond
from benchmarks.corpus import build_corpus, corpus_manifest
from benchmarks.regression import assess_timing, run_smoke, smoke_result
from benchmarks.token_cache import Session, loopback_session
from benchmarks.token_metrics import (
    Usage,
    prompt_units,
    read_usage,
    reduction,
    shared_prefix,
)


class RegressionGateTests(unittest.TestCase):
    def test_deterministic_smoke(self) -> None:
        self.assertEqual(run_smoke(), {"benchmark": {"status": "PASS", "failed_phases": []}, "stability": "PASS"})

    def test_timing_classification_and_incompatible_manifest(self) -> None:
        report = benchmark_runner.run_benchmarks(benchmark_runner.BenchmarkConfig(samples=1, warmup=1))
        trial_ids = iter(range(100))

        def trial(value: float) -> dict[str, Any]:
            return {**report, "timestamp_utc": f"fixture-{next(trial_ids)}", "results": [
                {**item, "phases": {phase: {**stats, "samples": 30, "ok": 30, "p95_ms": value}
                                    for phase, stats in item["phases"].items()}}
                for item in report["results"]
            ]}

        before = [trial(value) for value in (9.9, 10.0, 10.1)]
        for values, expected in (((10, 10, 10), "PASS"), ((11.5, 12, 13), "FAIL"), ((10, 11, 12), "INCONCLUSIVE")):
            with self.subTest(expected=expected):
                self.assertEqual(assess_timing(before, [trial(value) for value in values], controlled=True)["status"], expected)
        self.assertEqual(assess_timing([], before, controlled=True)["status"], "NOT_RUN")
        self.assertEqual(assess_timing(before, before, controlled=False)["status"], "INCONCLUSIVE")
        incompatible = {**report, "manifest": {}}
        self.assertEqual(smoke_result(incompatible)["status"], "INCONCLUSIVE")
        self.assertEqual(assess_timing(before, [incompatible] * 3, controlled=True)["status"], "INCONCLUSIVE")
        self.assertEqual(smoke_result({**report, "results": []})["status"], "FAIL")

    def test_span_resolver_matches_reference(self) -> None:
        text = "allow exact secret " * 20
        allow = frozenset({"allow"})
        for offset in range(24):
            starts = [(i * 37 + offset * 13) % len(text) for i in range(96)]
            prios = (PRIO_PROSE, PRIO_PII, PRIO_POLICY, PRIO_SECRET)
            spans = [Span(start, min(len(text), start + (i + offset) % 12), f"K{i}", prios[i % 4], i % 4)
                     for i, start in enumerate(starts)]
            spans.extend((
                Span(0, 5, "ALLOW_PROSE", PRIO_PROSE),
                Span(0, 5, "ALLOW_POLICY", PRIO_POLICY),
                Span(0, 5, "SECRET", PRIO_SECRET),
            ))
            spans.extend(spans[:3])
            resolved = resolve_spans(text, spans, allow)
            self.assertEqual(resolved, self._reference(text, spans, allow))
            self.assertEqual(resolve_spans(text, list(reversed(spans)), allow), resolved)
            self._assert_round_trip(text, resolved)

    def _assert_round_trip(self, text: str, resolved: list[Span]) -> None:
        mapping: dict[str, str] = {}

        def mask(kind: str, original: str) -> str:
            token = f"[REDACTED_{kind}_{len(mapping)}]"
            mapping[token] = original
            return token

        self.assertEqual(restore_json(apply_spans(text, resolved, mask), mapping), text)

    def _reference(self, text: str, spans: list[Span], allow: frozenset[str]) -> list[Span]:
        candidates = [span for span in spans if span.end > span.start
                      and (span.priority > PRIO_PROSE or not is_allowed(text[span.start:span.end], allow))]
        owners: list[Span | None] = [None] * len(text)
        for span in sorted(candidates, key=lambda s: (-s.priority, -s.score, s.start - s.end, s.start, s.kind)):
            if span.priority <= PRIO_PROSE and any(owners[span.start:span.end]):
                continue
            for index in range(span.start, span.end):
                owners[index] = owners[index] or span
        return self._owner_spans(owners)

    def _owner_spans(self, owners: list[Span | None]) -> list[Span]:
        result: list[Span] = []
        start = 0
        for owner, group in groupby(owners):
            end = start + len(list(group))
            if owner:
                result.append(replace(owner, start=start, end=end))
            start = end
        return result


class BenchmarkHarnessTests(unittest.TestCase):
    def test_controlled_stage_budgets_and_incompatible_trials(self) -> None:
        from copy import deepcopy

        from benchmarks.qualification_compare import compare

        report: dict[str, Any] = {
            "schema_version": 1, "suite": "stages", "platform": "test", "python": "3.12",
            "logical_cpus": 4, "machine": "local", "commit": "abc",
            "rows": [
                {"workload": "clean/64KiB", "metric": name, "ok": 100, "samples": 100,
                 "peak_alloc_kib": 1024, "p95_ms": 10}
                for name in ("fresh_request", "json_parse", "secrets", "pii", "policy", "overlap",
                             "cached_sanitize", "serialize", "restore")
            ],
        }
        baseline = [deepcopy(report) for _ in range(3)]
        candidate = deepcopy(baseline)
        self.assertEqual(compare(baseline, candidate)["status"], "PASS")
        candidate[0]["rows"][0]["p95_ms"] = 12
        self.assertEqual(compare(baseline, candidate)["status"], "INCONCLUSIVE")
        for trial in candidate:
            trial["rows"][0]["p95_ms"] = 12
        self.assertEqual(compare(baseline, candidate)["status"], "FAIL")
        for trial in candidate:
            trial["rows"][0]["p95_ms"] = 10
            trial["rows"][2]["peak_alloc_kib"] = 1200
        self.assertEqual(compare(baseline, candidate)["status"], "FAIL")
        candidate[0]["rows"].pop()
        with self.assertRaises(ValueError):
            compare(baseline, candidate)
        with self.assertRaises(ValueError):
            compare(baseline, baseline[:2])
        candidate[0]["machine"] = "other"
        with self.assertRaises(ValueError):
            compare(baseline, candidate)

    def test_scope_profile_checks_live_and_deleted_scopes(self) -> None:
        from benchmarks.scope_profile import measure

        for churn in (False, True):
            for count in (1, 16):
                sweep, delay = asyncio.run(measure(count, 3, churn=churn))
                self.assertEqual((sweep["metric"], delay["metric"]), ("sweep", "callback_delay"))
                self.assertEqual(sweep["ok"], 3)
                self.assertGreaterEqual(delay["p50_ms"], sweep["p50_ms"])
                self.assertFalse(delay["tail_percentiles_reliable"])
        with self.assertRaises(ValueError):
            asyncio.run(measure(0, 3, churn=False))

    def test_queue_profile_burst_and_overload(self) -> None:
        from benchmarks.queue_profile import measure

        rows = asyncio.run(measure("mixed", 1, 25, 1))
        self.assertEqual(len(rows), 12)
        self.assertEqual({row["metric"] for row in rows}, {
            "admission", "dispatch", "worker_wall", "worker_cpu", "completion", "total",
        })
        self.assertTrue(all(row["ok"] == 24 and row["rejected"] == 1 for row in rows))
        self.assertTrue(all(0 <= row["p50_ms"] <= row["p95_ms"] <= row["p99_ms"] for row in rows))
        self.assertTrue(all(row["max_ms"] > 0 for row in rows if row["metric"] == "admission"))
        with self.assertRaises(ValueError):
            asyncio.run(measure("mixed", 1, 0, 1))

    def test_qualification_stage_matrix_and_safe_artifacts(self) -> None:
        from benchmarks.qualification import KINDS, fixture, save, stages

        for kind in KINDS:
            case = fixture(kind, 4)
            self.assertEqual(len(case.body), 4096)
            self.assertNotEqual(case.body, fixture(kind, 4, 1).body)
            rows = [{"workload": kind, **row} for row in stages(case, 2)]
            self.assertEqual({row["metric"] for row in rows}, {
                "json_parse", "secrets", "pii", "policy", "overlap", "cached_sanitize",
                "serialize", "restore", "fresh_request",
            })
            self.assertTrue(all(row["ok"] == 2 and row["peak_alloc_kib"] >= 0 for row in rows))
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                save(root, "stages", rows)
                self.assertEqual(json.loads((root / "stages.json").read_bytes())["rows"], rows)
                for path in root.iterdir():
                    report = path.read_text(encoding="utf-8")
                    self.assertNotIn("compute_checksum", report)
                    self.assertFalse(any(value in report for value in case.expected))
        with self.assertRaises(ValueError):
            fixture("clean", 8193)
        with self.assertRaisesRegex(ValueError, "detections"):
            fixture("mixed", 4).verify(b"{}", {})
        with self.assertRaisesRegex(ValueError, "round trip"):
            fixture("clean", 4).verify(b"{}", {})

    def test_corpus_is_deterministic_and_manifest_verified(self) -> None:
        first = build_corpus(seed=42)
        second = build_corpus(seed=42)
        other = build_corpus(seed=99)
        self.assertEqual([w.digest for w in first], [w.digest for w in second])
        m1 = corpus_manifest(first, seed=42)
        m2 = corpus_manifest(second, seed=42)
        m3 = corpus_manifest(other, seed=99)
        self.assertEqual(m1["manifest_digest"], m2["manifest_digest"])
        self.assertNotEqual(m1["manifest_digest"], m3["manifest_digest"])
        self.assertEqual(
            [w.name for w in first],
            [
                "small_coding",
                "multi_file_context",
                "large_logs",
                "repeated_turns",
                "tool_call_json",
                "sse_stream",
                "concurrent_sessions",
            ],
        )

    def test_runner_records_cold_warm_cached_and_excludes_sensitive_values(self) -> None:
        workloads = build_corpus(seed=7)
        with tempfile.TemporaryDirectory() as folder:
            out_dir = Path(folder)
            buf = StringIO()
            with redirect_stdout(buf):
                rc = benchmark_runner.main([
                    "--suite", "all", "--seed", "7", "--samples", "2", "--warmup", "1",
                    "--output-dir", str(out_dir),
                ])
            self.assertEqual(rc, 0)
            json_text = (out_dir / "benchmark-results.json").read_text(encoding="utf-8")
            md_text = (out_dir / "benchmark-summary.md").read_text(encoding="utf-8")
            report = json.loads(json_text)
            self.assertEqual(report["schema_version"], benchmark_runner.SCHEMA_VERSION)
            self.assertIn("harness_overhead_p50_ms", report)
            by_name = {item["name"]: item for item in report["results"]}
            self.assertEqual(set(by_name["small_coding"]["phases"]), {"cold", "warm", "cached"})
            self.assertEqual(set(by_name["sse_stream"]["phases"]), {"warm"})
            self.assertGreaterEqual(by_name["small_coding"]["phases"]["warm"]["redactions_last"], 2)
            for workload in workloads:
                for value in workload.synthetic_values:
                    self.assertNotIn(value, json_text)
                    self.assertNotIn(value, md_text)

    def test_measure_sample_records_errors_and_timeouts(self) -> None:
        err = benchmark_runner.measure_sample(lambda: (_ for _ in ()).throw(RuntimeError("boom")), 1.0)
        self.assertEqual(err.outcome, "error")
        self.assertEqual(err.error_type, "RuntimeError")

        def slow() -> int:
            time.sleep(0.015)
            return 1

        timeout_res = benchmark_runner.measure_sample(slow, 0.001)
        self.assertEqual(timeout_res.outcome, "timeout")
        self.assertEqual(timeout_res.error_type, "TimeoutExceeded")

    def test_compare_reports_flags_incompatible_manifests_and_computes_deltas(self) -> None:
        base_cfg = benchmark_runner.BenchmarkConfig(suite="sse", seed=11, samples=2, warmup=0)
        base = benchmark_runner.run_benchmarks(base_cfg)
        same = benchmark_runner.run_benchmarks(base_cfg)
        comp_ok = benchmark_runner.compare_reports(base, same)
        self.assertTrue(comp_ok["compatible"])
        self.assertEqual(len(comp_ok["deltas"]), 1)

        with tempfile.TemporaryDirectory() as folder:
            base_file = Path(folder) / "base.json"
            base_file.write_text(json.dumps(base), encoding="utf-8")
            buf = StringIO()
            with redirect_stdout(buf):
                rc = benchmark_runner.main([
                    "--suite", "sse", "--seed", "12", "--samples", "1", "--warmup", "0",
                    "--compare", str(base_file),
                ])
            self.assertEqual(rc, 2)
            self.assertIn("Incompatible comparison", buf.getvalue())


class CodingFidelityTests(unittest.TestCase):
    def test_history_schema_detects_swapped_credentials_after_log_compression(self) -> None:
        task = next(item for item in TASKS if item.name == "history_schema")
        body = task.request_body()
        body["input"] = [body["input"][0], body["input"][-1]]
        for swap in (False, True):
            if swap:
                message = body["input"][0]
                settings = json.loads(message["content"].removeprefix("settings="))
                settings["primary"], settings["backup"] = settings["backup"], settings["primary"]
                message["content"] = "settings=" + json.dumps(settings)
            _, raw = respond("/v1/responses", body)
            facts = json.loads(json.loads(raw)["output"][0]["content"][0]["text"])
            self.assertEqual(grade(task, facts), "fact_mismatch" if swap else "pass")

    def test_fixtures_pass_on_direct_loopback(self) -> None:
        with loopback_session(None, responder=respond) as session:
            rows = [run_task(session, task, None) for task in TASKS]
        self.assertIn("history_schema", [row["task"] for row in rows])
        self.assertEqual([row["outcome"] for row in rows], ["pass"] * len(TASKS))

    def test_grader_rejects_unexpected_edits_and_tool_arguments(self) -> None:
        self.assertEqual(grade(TASKS[0], {"edits": [{"path": "../outside.py"}]}), "patch_mismatch")
        self.assertEqual(grade(TASKS[-1], {"name": "verify_fixture", "arguments": {}}), "invalid_tool_call")
        with self.assertRaises(ValueError):
            parse_tool(b'data: {"type":"response.output_item.added"}\n\n')

    def test_timeout_and_incomplete_response_count_as_attempts(self) -> None:
        def timeout(_case: object) -> tuple[int, bytes]:
            raise TimeoutError

        with loopback_session(None, responder=respond) as live:
            session = Session(live.provider, timeout, list)
            timed_out = run_task(session, TASKS[0], None)
        self.assertEqual(timed_out["outcome"], "timeout")
        summary = summarize([timed_out, {"task": "structured_edit", "outcome": "incomplete"}])
        self.assertEqual(summary["completion_rate"], 0)
        self.assertEqual(summary["timeout_rate"], 0.5)
        self.assertIsNone(summary["invalid_tool_call_rate"])


class TokenMetricTests(unittest.TestCase):
    def test_estimates_compare_prompt_prefixes_without_generation_settings(self) -> None:
        original = prompt_units({"input": "common prefix end", "max_output_tokens": 32})
        same = prompt_units({"max_output_tokens": 64, "input": "common prefix end"})
        changed = prompt_units({"input": "common prefix changed"})
        self.assertEqual(original, same)
        self.assertEqual(shared_prefix(original, same), len(original))
        self.assertLess(shared_prefix(original, changed) or 0, len(original))
        self.assertIsNone(shared_prefix(None, original))
        self.assertIsNone(reduction(0, 0))
        self.assertEqual(reduction(4, 5), -0.25)

    def test_usage_normalizes_provider_shapes_and_keeps_missing_counts_unknown(self) -> None:
        for path, response, expected in (
            ("/v1/responses", {"usage": {"input_tokens": 12, "output_tokens": 2,
                                         "input_tokens_details": {"cached_tokens": 4, "cache_write_tokens": 0}}},
             Usage(12, 2, 4, 0, 8)),
            ("/v1/chat/completions", {"usage": {"prompt_tokens": 12, "completion_tokens": 2}}, Usage(12, 2)),
            ("/v1/messages", {"usage": {"input_tokens": 5, "output_tokens": 2,
                                        "cache_read_input_tokens": 4, "cache_creation_input_tokens": 3}},
             Usage(12, 2, 4, 3, 5)),
            ("/v1/messages", {"usage": {"input_tokens": 0, "output_tokens": 0}}, Usage(None, 0, None, None, 0)),
            ("/v1beta/models/gemini:generateContent", {"usageMetadata": {"promptTokenCount": 12,
                                                                         "candidatesTokenCount": 2,
                                                                         "cachedContentTokenCount": 0}}, Usage(12, 2, 0)),
            ("/v1/responses", {"usage": {"input_tokens": True, "output_tokens": -1}}, Usage()),
        ):
            with self.subTest(path=path, expected=expected):
                self.assertEqual(read_usage(path, response), expected)


class EvalReportTests(unittest.TestCase):
    def test_eval_report_buckets_percentiles_headroom_and_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            events_file = root / "dlp-events.jsonl"
            rows = [
                {"outcome": "protected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 500, "scan_ms": 2.0, "redactions_total": 2, "by_kind": {"SECRET": 2}, "response_mime": "json", "placeholders_restored": 2, "decode_errors": 0, "sse_abort": False},
                {"outcome": "protected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 50_000, "scan_ms": 12.5, "redactions_total": 1, "by_kind": {"EMAIL_ADDRESS": 1}, "response_mime": "sse", "placeholders_restored": 1, "decode_errors": 0, "sse_abort": False},
                {"outcome": "protected", "endpoint": "api.anthropic.com/v1/messages", "request_bytes": 250_000, "scan_ms": 40.0, "redactions_total": 0, "by_kind": {}, "response_mime": "sse", "placeholders_restored": 0, "decode_errors": 0, "sse_abort": True},
                {"outcome": "protected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 2_000_000, "scan_ms": 80.0, "redactions_total": 3, "by_kind": {"SECRET": 3}, "response_mime": "other", "placeholders_restored": 0, "decode_errors": 1, "sse_abort": False},
                {"outcome": "rejected", "endpoint": "api.openai.com/v1/responses", "request_bytes": 0, "scan_ms": 0.0, "redactions_total": 0, "by_kind": {}, "response_mime": None, "placeholders_restored": 0, "decode_errors": 0, "sse_abort": False},
            ]
            events_file.write_text(
                "\n".join([*(json.dumps(r) for r in rows), "corrupt-json", "[1,2,3]", ""]) + "\n",
                encoding="utf-8",
            )
            stats_file = root / "stats.json"
            stats_file.write_text(json.dumps({
                "headroom": {"totals": {
                    "requests": 10, "compressed": 8, "tokens_before": 10000, "tokens_saved": 1500,
                    "compression_pct": 15.0, "cache_hit_rate_pct": 90.0, "cache_read_tokens": 9000,
                    "new_input_tokens": 1000, "new_input_savings_pct": 12.0, "cache_busts": 0,
                    "saved_usd": 0.12, "cache_savings_usd": 0.08,
                }},
            }), encoding="utf-8")
            baseline_file = root / "baseline.json"
            baseline_file.write_text(json.dumps({
                "latency": {"overall": {"avg": 30.0, "p95": 70.0, "max": 75.0}},
                "redactions": {"total": 4},
                "restoration": {"placeholders_restored_total": 2, "fallback_events": 1},
                "headroom": {"totals": {"requests": 8, "tokens_saved": 1000, "cache_hit_rate_pct": 85.0}},
            }), encoding="utf-8")

            with redirect_stdout(json_out := StringIO()):
                rc = eval_report.main([str(events_file), "--stats", str(stats_file), "--compare", str(baseline_file), "--json"])
            self.assertEqual(rc, 0)
            report = json.loads(json_out.getvalue())
            self.assertEqual((report["events_total"], report["skipped_lines"]), (5, 2))
            self.assertEqual(report["outcomes"], {"protected": 4, "rejected": 1})
            self.assertEqual(report["redactions"]["total"], 6)
            self.assertEqual(report["redactions"]["by_kind"], {"EMAIL_ADDRESS": 1, "SECRET": 5})
            self.assertEqual(report["latency"]["overall"]["count"], 4)
            self.assertEqual(report["latency"]["overall"]["max"], 80.0)
            self.assertEqual(report["latency"]["by_size"]["<10KB"]["count"], 1)
            self.assertEqual(report["latency"]["by_size"]["10-100KB"]["count"], 1)
            self.assertEqual(report["latency"]["by_size"]["100KB-1MB"]["count"], 1)
            self.assertEqual(report["latency"]["by_size"][">1MB"]["count"], 1)
            self.assertEqual((report["restoration"]["placeholders_restored_total"], report["restoration"]["fallback_events"]), (3, 2))
            self.assertEqual(report["comparison"]["redactions_total"], {"baseline": 4, "current": 6, "delta": 2})
            self.assertEqual(report["comparison"]["headroom_cache_hit_rate_pct"]["delta"], 5.0)

            with redirect_stdout(text_out := StringIO()):
                self.assertEqual(eval_report.main([str(events_file), "--stats", str(stats_file), "--compare", str(baseline_file)]), 0)
            rendered = text_out.getvalue()
            self.assertIn("Events: 5 (skipped malformed: 2)", rendered)
            self.assertIn("Comparison vs baseline", rendered)
            self.assertIn("prefix_cache=90.0%", rendered)

            with redirect_stderr(err_out := StringIO()):
                self.assertEqual(eval_report.main([str(root / "missing.jsonl")]), 2)
            self.assertIn("eval_report:", err_out.getvalue())

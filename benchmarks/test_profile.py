"""Regression tests for the P2-03 latency, throughput, and resource profiler."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import time
import unittest

import benchmarks.profile as profiler


class ProfileHarnessTests(unittest.TestCase):
    def test_stage_measurement_records_error_timeout_and_memory(self) -> None:
        ok = profiler.measure_stage(lambda: bytearray(16_384), 1.0, track_memory=True)
        self.assertEqual(ok.outcome, "ok")
        self.assertGreaterEqual(ok.wall_ms, 0.0)
        self.assertGreaterEqual(ok.peak_alloc_kib, 0.0)

        err = profiler.measure_stage(lambda: (_ for _ in ()).throw(ValueError("bad")), 1.0)
        self.assertEqual(err.outcome, "error")
        self.assertEqual(err.error_type, "ValueError")

        def slow() -> None:
            time.sleep(0.015)

        timeout_sample = profiler.measure_stage(slow, 0.001)
        self.assertEqual(timeout_sample.outcome, "timeout")
        self.assertEqual(timeout_sample.error_type, "TimeoutExceeded")

    def test_percentile_reporting_flags_small_sample_tail_uncertainty(self) -> None:
        small = [profiler.StageSample("ok", float(i), 0.1) for i in range(1, 6)]
        summary_small = profiler.summarize_samples(small, size_bytes=1024)
        self.assertFalse(summary_small["tail_percentiles_reliable"])
        self.assertIn("indicative only", summary_small["tail_note"])

        large = [profiler.StageSample("ok", float(i), 0.1) for i in range(1, 25)]
        summary_large = profiler.summarize_samples(large, size_bytes=1024)
        self.assertTrue(summary_large["tail_percentiles_reliable"])
        self.assertEqual(summary_large["tail_note"], "")

    def test_profile_cli_sweeps_cold_warm_sse_cprofile_and_sanitizes_output(self) -> None:
        _, synth_values = profiler.synthetic_payload_for_size(seed=17, size_kib=1)
        with tempfile.TemporaryDirectory() as folder:
            out_dir = Path(folder)
            buf = StringIO()
            with redirect_stdout(buf):
                rc = profiler.main([
                    "--seed", "17",
                    "--samples", "2",
                    "--warmup", "1",
                    "--sizes-kib", "1,4",
                    "--concurrency", "1,2",
                    "--cprofile",
                    "--output-dir", str(out_dir),
                ])
            self.assertEqual(rc, 0)
            json_text = (out_dir / "profile-results.json").read_text(encoding="utf-8")
            md_text = (out_dir / "profile-summary.md").read_text(encoding="utf-8")
            report = json.loads(json_text)
            self.assertEqual(report["schema_version"], profiler.SCHEMA_VERSION)
            self.assertEqual(report["readiness"]["cold_outcome"], "ok")
            self.assertEqual(report["readiness"]["warm_outcome"], "ok")
            self.assertEqual([row["size_kib"] for row in report["size_sweep"]], [1, 4])
            self.assertEqual([row["concurrency"] for row in report["concurrency_sweep"]], [1, 2])
            self.assertGreater(len(report["cprofile_hotspots"]), 0)
            self.assertLessEqual(
                report["sse_stages"]["ttfb"]["p50_ms"],
                report["sse_stages"]["complete"]["p50_ms"] + 0.5,
            )
            for value in synth_values:
                self.assertNotIn(value, json_text)
                self.assertNotIn(value, md_text)

    def test_interleaved_trials_are_deterministic_and_randomized(self) -> None:
        first = profiler.run_interleaved_trials(lambda: 1, lambda: 2, trials=8, seed=101)
        second = profiler.run_interleaved_trials(lambda: 1, lambda: 2, trials=8, seed=101)
        self.assertEqual(first["order"], second["order"])
        self.assertEqual(len(first["order"]), 8)
        self.assertEqual(set(first["order"]), {"BC", "CB"})
        self.assertEqual(first["baseline"]["ok"], 8)
        self.assertEqual(first["candidate"]["ok"], 8)


if __name__ == "__main__":
    unittest.main()

"""Regression tests for the P2-07 stability, concurrency, and fault-recovery suite."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest

import benchmarks.property_fuzz as property_fuzz
import benchmarks.stability as stability


class StabilitySuiteTests(unittest.TestCase):
    def test_smoke_cli_passes_all_suites_and_excludes_sensitive_values(self) -> None:
        _, sample_token, sample_email = stability._synthetic_session_payload(seed=33, session_id=0)
        with tempfile.TemporaryDirectory() as folder:
            out_dir = Path(folder)
            buf = StringIO()
            with redirect_stdout(buf):
                rc = stability.main([
                    "--profile", "smoke",
                    "--seed", "33",
                    "--workers", "2",
                    "--rounds", "6",
                    "--output-dir", str(out_dir),
                ])
            self.assertEqual(rc, 0)
            json_text = (out_dir / "stability-results.json").read_text(encoding="utf-8")
            md_text = (out_dir / "stability-summary.md").read_text(encoding="utf-8")
            report = json.loads(json_text)
            self.assertEqual(report["schema_version"], stability.SCHEMA_VERSION)
            self.assertTrue(report["passed"])
            for name, suite in report["suites"].items():
                self.assertTrue(suite["passed"], name)
            self.assertEqual(report["suites"]["concurrent_soak"]["cross_session_contamination"], 0)
            self.assertEqual(report["suites"]["addon_faults"]["leaked_mappings"], 0)
            self.assertGreaterEqual(len(report["suites"]["concurrent_soak"]["memory_trend"]), 1)
            self.assertNotIn(sample_token, json_text)
            self.assertNotIn(sample_email, json_text)
            self.assertNotIn(sample_token, md_text)
            self.assertNotIn(sample_email, md_text)

    def test_concurrent_soak_caps_scanner_cache_and_tracks_trend(self) -> None:
        cfg = stability.StabilityConfig(profile="smoke", seed=77, workers=4, rounds=10)
        result = stability.run_concurrent_soak(cfg)
        self.assertTrue(result["passed"])
        self.assertEqual(result["requests"], 40)
        self.assertLessEqual(result["final_cache_entries"], result["max_cache_entries"])
        self.assertEqual(result["max_vault_entries"], stability.MAX_SESSION_MAPPINGS)
        self.assertGreater(result["final_vault_entries"], 0)
        self.assertLessEqual(result["final_vault_entries"], result["max_vault_entries"])
        self.assertEqual(len(result["memory_trend"]), 4)

    def test_addon_faults_log_churn_and_lifecycle_cycles_pass(self) -> None:
        cfg = stability.StabilityConfig(profile="smoke", seed=88, workers=2, rounds=2, lifecycle_cycles=4)
        self.assertTrue(stability.run_addon_faults(cfg)["passed"])
        self.assertTrue(stability.run_log_churn()["passed"])
        self.assertTrue(stability.run_lifecycle_cycles(cfg)["passed"])

    def test_property_fuzz_cli_passes_types_and_sse_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            out_dir = Path(folder)
            with redirect_stdout(StringIO()):
                rc = property_fuzz.main(["--seed", "42", "--cases", "25", "--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            report = json.loads((out_dir / "property-fuzz-results.json").read_text(encoding="utf-8"))
            self.assertTrue(report["passed"])
            self.assertEqual(report["types"]["cases"], 25)
            self.assertEqual(report["sse"]["cases"], 25)
            self.assertEqual(set(report["sse"]["by_dialect"]), set(property_fuzz.SSE_DIALECTS))
            self.assertTrue(report["error_hygiene"]["passed"])
            self.assertEqual(report["error_hygiene"]["cases"], 25)


if __name__ == "__main__":
    unittest.main()

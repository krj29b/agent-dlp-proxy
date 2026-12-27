import json
import sys
import tempfile
import unittest
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from datetime import date, timedelta
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from scripts import quality_gate


class QualityGateTests(unittest.TestCase):
    def test_repo_hygiene_fails_closed_on_inventory_errors_and_forbidden_files(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Exported source archive (no .git) passes with explicit unavailable-inventory note.
            (root / ".gitignore").write_text("\n".join(quality_gate.REQUIRED_GITIGNORE) + "\n", encoding="utf-8")
            with redirect_stdout(archive_out := StringIO()):
                self.assertTrue(quality_gate.check_repo_hygiene(root))
            self.assertIn("unavailable outside a Git checkout", archive_out.getvalue())

            # Regular .git directory and linked worktree (.git file) must both be treated as checkouts.
            for setup_git in (lambda p: (p / ".git").mkdir(exist_ok=True), lambda p: ((p / ".git").rmdir(), (p / ".git").write_text("gitdir: ../real\n", encoding="utf-8"))):
                setup_git(root)
                with (
                    patch.object(quality_gate.shutil, "which", return_value="git"),
                    patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0, stdout="README.md\0dlp/engine.py\0")),
                    redirect_stdout(clean_out := StringIO()),
                ):
                    self.assertTrue(quality_gate.check_repo_hygiene(root))
                self.assertIn("2 tracked files checked", clean_out.getvalue())

                for forbidden in ("dlp-policy.toml", "sub/secret.key", "ca-bundle.pem"):
                    with (
                        patch.object(quality_gate.shutil, "which", return_value="git"),
                        patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0, stdout=f"README.md\0{forbidden}\0")),
                        redirect_stdout(bad_out := StringIO()),
                    ):
                        self.assertFalse(quality_gate.check_repo_hygiene(root))
                    self.assertIn(f"FORBIDDEN tracked file: {forbidden}", bad_out.getvalue())

                with (
                    patch.object(quality_gate.shutil, "which", return_value=None),
                    redirect_stderr(no_git_err := StringIO()),
                ):
                    self.assertFalse(quality_gate.check_repo_hygiene(root))
                self.assertIn("Git executable not found", no_git_err.getvalue())

                with (
                    patch.object(quality_gate.shutil, "which", return_value="git"),
                    patch.object(quality_gate, "run", return_value=None),
                    redirect_stderr(launch_err := StringIO()),
                ):
                    self.assertFalse(quality_gate.check_repo_hygiene(root))
                self.assertIn("Could not launch git", launch_err.getvalue())

                with (
                    patch.object(quality_gate.shutil, "which", return_value="git"),
                    patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=128, stdout="")),
                    redirect_stderr(fail_err := StringIO()),
                ):
                    self.assertFalse(quality_gate.check_repo_hygiene(root))
                self.assertIn("git ls-files failed (exit 128)", fail_err.getvalue())

        # A hygiene failure must cause quality_gate.main() to exit non-zero.
        with (
            patch.object(quality_gate, "_resolve_tools", return_value=({"unref": "u", "ruff": "r", "pyright": "p", "shellcheck": "s"}, Mock(), Mock())),
            patch.object(quality_gate, "discover_files", return_value=["stack.py"]),
            patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0)),
            patch.object(quality_gate, "_run_ruff", return_value=True),
            patch.object(quality_gate, "check_complexity", return_value=True),
            patch.object(quality_gate, "_run_pyright", return_value=True),
            patch.object(quality_gate, "_run_shellcheck", return_value=True),
            patch.object(quality_gate, "_run_branch_coverage", return_value=True),
            patch.object(quality_gate, "check_import_boundaries", return_value=True),
            patch.object(quality_gate, "check_doc_links", return_value=True),
            patch.object(quality_gate, "check_exception_register", return_value=True),
            patch.object(quality_gate, "check_repo_hygiene", return_value=False),
            patch.object(sys, "argv", ["quality_gate.py"]),
            redirect_stdout(StringIO()),
        ):
            self.assertEqual(quality_gate.main(), 1)

    def test_branch_coverage_gate_uses_exact_branch_counts_not_statement_blend(self) -> None:
        # High statement coverage (99%) must not mask below-target branch coverage (79/100 < 80%).
        high_stmt_low_branch = {"totals": {"percent_covered": 95.0, "covered_lines": 99, "num_statements": 100, "covered_branches": 79, "num_branches": 100}}
        res_fail = quality_gate._evaluate_branch_totals("All configured sources", high_stmt_low_branch, 80)
        assert res_fail is not None
        self.assertFalse(res_fail.passed)

        # Just below threshold that rounds up on display (654/818 = 79.95% < 80%, 799/1000 = 79.90% < 80%) must FAIL.
        for covered, total, target in ((654, 818, 80), (799, 1000, 80), (849, 1000, 85)):
            below = quality_gate._evaluate_branch_totals("scope", {"totals": {"covered_branches": covered, "num_branches": total}}, target)
            assert below is not None
            self.assertFalse(below.passed, f"{covered}/{total} should fail {target}%")

        # Exact threshold (80/100, 85/100) must PASS.
        for covered, total, target in ((80, 100, 80), (85, 100, 85)):
            exact = quality_gate._evaluate_branch_totals("scope", {"totals": {"covered_branches": covered, "num_branches": total}}, target)
            assert exact is not None
            self.assertTrue(exact.passed, f"{covered}/{total} should pass {target}%")

        # Invalid or missing branch data returns None.
        for bad in (None, {}, {"totals": {}}, {"totals": {"covered_branches": True, "num_branches": 10}}, {"totals": {"covered_branches": 1, "num_branches": 0}}, {"totals": {"covered_branches": 11, "num_branches": 10}}):
            self.assertIsNone(quality_gate._evaluate_branch_totals("scope", bad, 80))

        with tempfile.TemporaryDirectory() as folder:
            json_path = Path(folder) / "cov.json"
            json_path.write_text(json.dumps(high_stmt_low_branch), encoding="utf-8")
            with (
                patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0)),
                redirect_stdout(out := StringIO()),
            ):
                self.assertFalse(quality_gate._check_branch_scope(Path("python"), {}, "All configured sources", 80, json_path))
            self.assertIn("FAIL: All configured sources branch coverage 79/100 (79.00% < 80%)", out.getvalue())

            json_path.write_text(json.dumps({"totals": {"covered_branches": 85, "num_branches": 100}}), encoding="utf-8")
            with (
                patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=0)),
                redirect_stdout(pass_out := StringIO()),
            ):
                self.assertTrue(quality_gate._check_branch_scope(Path("python"), {}, "Core DLP and addon", 85, json_path, include="dlp/*"))
            self.assertIn("PASS: Core DLP and addon branch coverage 85/100 (85.00% >= 85%)", pass_out.getvalue())

            with (
                patch.object(quality_gate, "run", return_value=SimpleNamespace(returncode=1)),
                redirect_stderr(missing_err := StringIO()),
            ):
                self.assertFalse(quality_gate._check_branch_scope(Path("python"), {}, "Core DLP and addon", 85, json_path))
            self.assertIn("branch coverage data unavailable", missing_err.getvalue())

    def test_exception_register_catches_bare_noqa_file_noqa_pyright_and_duplicates(self) -> None:
        norm = "sample.py"
        cases = (
            ("x = 1  # noqa\n", Counter({("ruff", "noqa", norm): 1})),
            ("x = 1  # NOQA\n", Counter({("ruff", "noqa", norm): 1})),
            ("x = 1  # noqa F401\n", Counter({("ruff", "noqa", norm): 1})),
            ("x = 1  # noqa: S603, E402\n", Counter({("ruff", "S603", norm): 1, ("ruff", "E402", norm): 1})),
            ("x = 1  # note  # noqa: S603\n", Counter({("ruff", "S603", norm): 1})),
            ("# ruff: noqa\nx = 1\n", Counter({("ruff", "ruff:noqa", norm): 1})),
            ("# flake8: noqa\nx = 1\n", Counter({("ruff", "ruff:noqa", norm): 1})),
            ("# ruff: noqa: E402, F401\nx = 1\n", Counter({("ruff", "ruff:noqa:E402", norm): 1, ("ruff", "ruff:noqa:F401", norm): 1})),
            ("# flake8: noqa: E402\nx = 1\n", Counter({("ruff", "ruff:noqa:E402", norm): 1})),
            ("x = 1  # pyright: ignore\n", Counter({("pyright", "pyright-ignore", norm): 1})),
            (
                "x = 1  # pyright: ignore[reportGeneralTypeIssues, reportUnknownMemberType]\n",
                Counter({("pyright", "reportGeneralTypeIssues", norm): 1, ("pyright", "reportUnknownMemberType", norm): 1}),
            ),
            (
                "# pyright: reportPrivateUsage=false, reportUnknownMemberType=none\nx = 1\n",
                Counter({("pyright", "pyright:reportPrivateUsage=false", norm): 1, ("pyright", "pyright:reportUnknownMemberType=none", norm): 1}),
            ),
            ("# pyright: basic\nx = 1\n", Counter({("pyright", "pyright:basic", norm): 1})),
            ("# pyright: off\nx = 1\n", Counter({("pyright", "pyright:off", norm): 1})),
            ("x = 1  # type: ignore\n", Counter({("pyright", "type-ignore", norm): 1})),
            ("x = 1  # type: ignore[arg-type]\n", Counter({("pyright", "arg-type", norm): 1})),
            ("def f():  # unref: ignore\n    pass\n", Counter({("unref", "unref-ignore", norm): 1})),
            ("def f():  # unref: ignore[unused-method]\n    pass\n", Counter({("unref", "unused-method", norm): 1})),
        )
        for snippet, expected in cases:
            with self.subTest(snippet=snippet):
                self.assertEqual(quality_gate._extract_inline(snippet, norm), expected)

        ignored_cases = (
            'text = "# noqa: S603"\n',
            'text = "# pyright: ignore[reportGeneralTypeIssues]"\n',
            "# do not use noqa here\n",
            "# pyright: strict\n",
        )
        for snippet in ignored_cases:
            with self.subTest(ignored=snippet):
                self.assertEqual(quality_gate._extract_inline(snippet, norm), Counter())

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "sample.py").write_text("a = 1  # noqa: S603\nb = 2  # noqa: S603\n", encoding="utf-8")
            agents = root / "AGENTS.md"
            agents.write_text(
                "## Exception register\n\n"
                "| Tool | Rule or threshold | Scope | Rationale |\n"
                "| --- | --- | --- | --- |\n"
                "| ruff | `S603` | `sample.py`, calls | Fixture |\n",
                encoding="utf-8",
            )
            with redirect_stdout(dup_out := StringIO()):
                self.assertFalse(quality_gate.check_exception_register(["sample.py"], root=root, per_file_ignores={}))
            self.assertIn("MISSING in AGENTS.md: ruff S603 in sample.py", dup_out.getvalue())

            agents.write_text(
                "## Exception register\n\n"
                "| Tool | Rule or threshold | Scope | Rationale |\n"
                "| --- | --- | --- | --- |\n"
                "| ruff | `S603` | `sample.py`, calls (2x) | Fixture |\n",
                encoding="utf-8",
            )
            with redirect_stdout(ok_out := StringIO()):
                self.assertTrue(quality_gate.check_exception_register(["sample.py"], root=root, per_file_ignores={}))
            self.assertIn("PASS: 2 active exception(s) match AGENTS.md", ok_out.getvalue())

            (root / "sample.py").write_text("a = 1  # noqa: S603\n", encoding="utf-8")
            with redirect_stdout(stale_out := StringIO()):
                self.assertFalse(quality_gate.check_exception_register(["sample.py"], root=root, per_file_ignores={}))
            self.assertIn("STALE in AGENTS.md: ruff S603 in sample.py", stale_out.getvalue())

        expires = date(2027, 3, 31)
        expected_ids = ["CVE-2026-000001"]
        fixture_exceptions = [
            {
                "runtime": ".venvs/runtime",
                "package": "example",
                "expires": expires.isoformat(),
                "ids": expected_ids,
            }
        ]
        with patch.dict(quality_gate.GATE_CONFIG, {"audit_exceptions": fixture_exceptions}):
            with redirect_stderr(active_err := StringIO()):
                self.assertEqual(
                    quality_gate._active_audit_ignores(".venvs/runtime", today=expires - timedelta(days=30)),
                    expected_ids,
                )
            self.assertEqual(active_err.getvalue(), "")

            with redirect_stderr(warn_err := StringIO()):
                self.assertEqual(
                    quality_gate._active_audit_ignores(".venvs/runtime", today=expires - timedelta(days=7)),
                    expected_ids,
                )
            self.assertIn("WARN: pip-audit exception for .venvs/runtime", warn_err.getvalue())
            self.assertIn("7 day(s) left", warn_err.getvalue())

            with redirect_stderr(exp_err := StringIO()):
                self.assertIsNone(quality_gate._active_audit_ignores(".venvs/runtime", today=expires + timedelta(days=1)))
            self.assertIn("FAIL: expired pip-audit exception for .venvs/runtime", exp_err.getvalue())

    def test_check_doc_links_validates_files_and_heading_anchors(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "docs").mkdir()
            (root / "docs" / "guide.md").write_text(
                "# Guide\n\n## `API` Setup\n\n## Repeated\n\n## Repeated\n\n```md\n# Fake Heading\n```\n",
                encoding="utf-8",
            )
            readme = root / "README.md"
            readme.write_text(
                "# Intro\n\n"
                "[Self](#intro)\n"
                "[Code heading](docs/guide.md#api-setup)\n"
                "[Second](docs/guide.md#repeated-1)\n"
                "```md\n[Ignored](missing.md#nope)\n```\n",
                encoding="utf-8",
            )
            with redirect_stdout(ok_out := StringIO()):
                self.assertTrue(quality_gate.check_doc_links(root))
            self.assertIn("2 tracked Markdown file(s) have zero broken local links or anchors", ok_out.getvalue())

            readme.write_text(
                "# Intro\n\n[Bad self](#missing)\n[Bad target](docs/guide.md#fake-heading)\n[Bad file](docs/none.md)\n",
                encoding="utf-8",
            )
            with redirect_stdout(bad_out := StringIO()):
                self.assertFalse(quality_gate.check_doc_links(root))
            output = bad_out.getvalue()
            self.assertIn("README.md: broken anchor -> #missing", output)
            self.assertIn("README.md: broken anchor -> docs/guide.md#fake-heading", output)
            self.assertIn("README.md: broken link -> docs/none.md", output)

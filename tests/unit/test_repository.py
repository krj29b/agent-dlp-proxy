import argparse
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from shutil import which
from types import SimpleNamespace
from unittest.mock import patch

from ruamel.yaml import YAML

from agent_dlp import config as runtime_config
from agent_dlp.dlp import policy as policy_module
from scripts import quality_gate, repo_map, select_tests
from tests.unit.support import ROOT, fixture_git


class RepositoryToolTests(unittest.TestCase):
    def test_registry_rejects_omitted_and_duplicate_classes(self) -> None:
        from tests import test_dlp

        registered = (*test_dlp.TRANSPORT, *test_dlp.STANDARD, *test_dlp.PROSE)
        for omitted in (test_dlp.TransportTests, RepositoryToolTests, test_dlp.ProseNerTests):
            with self.subTest(omitted=omitted.__name__), self.assertRaisesRegex(ValueError, omitted.__name__):
                test_dlp._validate_registry([cls for cls in registered if cls is not omitted])
        with self.assertRaisesRegex(ValueError, "duplicate.*RepositoryToolTests"):
            test_dlp._validate_registry((*registered, RepositoryToolTests))

    def test_selects_class_and_method_once_in_suite_order(self) -> None:
        from tests.test_dlp import _selected_suite

        cls = RepositoryToolTests
        method = "RepositoryToolTests.test_selects_class_and_method_once_in_suite_order"
        suite = _selected_suite([cls], [method, cls.__name__, method], argparse.ArgumentParser())
        self.assertEqual(suite.countTestCases(), len(unittest.defaultTestLoader.getTestCaseNames(cls)))
        suite = _selected_suite([cls], [method, method], argparse.ArgumentParser())
        self.assertEqual(list(suite), [cls(method.split(".", 1)[1])])

    def test_rejects_unknown_selector_and_non_test_method(self) -> None:
        from tests.test_dlp import _selected_suite

        for case in ("UnknownTest", "RepositoryToolTests.setUp"):
            with self.subTest(case=case), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as raised:
                _selected_suite([RepositoryToolTests], [case], argparse.ArgumentParser())
            self.assertEqual(raised.exception.code, 2)

    def test_selected_runner_keeps_configuration_isolated(self) -> None:
        from tests.test_dlp import main

        def verify_isolation(suite: unittest.TestSuite) -> unittest.TestResult:
            self.assertEqual(suite.countTestCases(), 1)
            self.assertNotIn("DLP_POLICY_FILE", os.environ)
            self.assertNotEqual(policy_module.ROOT, ROOT)
            self.assertEqual(runtime_config.DEFAULT_CONFIG_FILE.parent, policy_module.ROOT)
            return unittest.TestResult()

        with (
            patch.dict(os.environ, {"DLP_POLICY_FILE": "fixture-policy.toml"}),
            patch.object(unittest.TextTestRunner, "run", side_effect=verify_isolation),
        ):
            self.assertEqual(main(["--case", "RepositoryToolTests.test_selected_runner_keeps_configuration_isolated"]), 0)
            self.assertEqual(os.environ["DLP_POLICY_FILE"], "fixture-policy.toml")

    def test_runner_rejects_default_ca_directory_mutation(self) -> None:
        from tests.test_dlp import main

        with tempfile.TemporaryDirectory() as folder:
            isolated = replace(runtime_config.DEFAULT_CONFIG, ca_dir=Path(folder) / ".mitmproxy")

            def mutate_ca(_suite: unittest.TestSuite) -> unittest.TestResult:
                isolated.ca_dir.mkdir(parents=True, exist_ok=True)
                (isolated.ca_dir / "mitmproxy-ca-cert.pem").write_text("cert", encoding="utf-8")
                return unittest.TestResult()

            with (
                patch.object(runtime_config, "DEFAULT_CONFIG", isolated),
                patch.object(unittest.TextTestRunner, "run", side_effect=mutate_ca),
                redirect_stderr(stderr := StringIO()),
            ):
                code = main(["--case", "RepositoryToolTests.test_runner_rejects_default_ca_directory_mutation"])
            self.assertEqual(code, 1)
            self.assertIn("default CA directory", stderr.getvalue())

    def test_mapping_validates_selectors_and_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            mapping = Path(folder) / "impact.toml"
            for entry in ("bad toml", '[impact]\n"x" = []', '[impact]\n"x" = ["NonexistentTests"]'):
                with self.subTest(entry=entry), self.assertRaises(ValueError):
                    mapping.write_text(entry, encoding="utf-8")
                    select_tests.load_impact(mapping, ROOT / "tests" / "test_dlp.py")
            mapping.write_text('[impact]\n"x" = ["RepositoryToolTests.test_mapping_validates_selectors_and_syntax"]',
                               encoding="utf-8")
            self.assertEqual(len(select_tests.load_impact(mapping, ROOT / "tests" / "test_dlp.py")["x"]), 1)

    def test_changed_modules_select_all_their_registered_classes(self) -> None:
        from tests import test_dlp

        impact = select_tests.load_impact(select_tests.MAPPING, ROOT / "tests/test_dlp.py")
        for cls in (*test_dlp.TRANSPORT, *test_dlp.STANDARD, *test_dlp.PROSE):
            path = cls.__module__.replace(".", "/") + ".py"
            with self.subTest(path=path):
                self.assertIn(cls.__name__, select_tests.select_tests({path}, impact).cases)
        paths = {"tests/unit/test_sse.py", "tests/test_codex_completions.py"}
        self.assertEqual(select_tests.select_tests(paths, impact).cases, (
            "CodexCompletionTests", "CrossEventSseTests", "StreamCoverageTests",
        ))
        for shared in ("tests/test_dlp.py", "tests/unit/support.py", "tests/test_integration.py"):
            self.assertTrue(select_tests.select_tests({shared}, impact).fallback)

    def test_production_modules_have_impact_rules(self) -> None:
        impact = select_tests.load_impact(select_tests.MAPPING, ROOT / "tests/test_dlp.py")
        for path in (ROOT / "src/agent_dlp").rglob("*.py"):
            if path.name != "__init__.py":
                source = path.relative_to(ROOT).as_posix()
                with self.subTest(source=source):
                    self.assertTrue(select_tests.select_tests({source}, impact).cases)
        self.assertIn("EncodedScanningTests", impact["src/agent_dlp/dlp/encoded.py"])
        self.assertIn("NormalizationTests", impact["src/agent_dlp/dlp/normalization.py"])

    def test_prose_selection_survives_full_suite_fallback(self) -> None:
        impact = select_tests.load_impact(select_tests.MAPPING, ROOT / "tests/test_dlp.py")
        for path in ("tests/unit/test_prose.py", "src/agent_dlp/dlp/prose.py"):
            for paths in ({path}, {path, "unknown.md"}):
                plan = select_tests.select_tests(paths, impact)
                with (
                    self.subTest(paths=paths),
                    patch.object(select_tests.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as child,
                    redirect_stdout(StringIO()) as output,
                ):
                    self.assertEqual(select_tests.run_plan(ROOT, plan, execute=True), 0)
                    command = child.call_args.args[0]
                    self.assertIn("--with-prose-ner", output.getvalue())
                    self.assertIn("--with-prose-ner", command)
                    self.assertEqual("ProseNerTests" in command, len(paths) == 1)
                    self.assertEqual("--case" in command, len(paths) == 1)

    def test_known_paths_are_sorted_and_unknown_paths_widen_scope(self) -> None:
        impact = {"folder/": ("TransportTests.test_example", "TransportTests"), "folder/a": ("DlpHookTests",)}
        known = select_tests.select_tests({"folder/z", "folder/a"}, impact)
        self.assertEqual(known.cases, ("DlpHookTests", "TransportTests"))
        unknown = select_tests.select_tests({"folder/a", "other.py"}, impact)
        self.assertEqual(unknown.cases, ())
        self.assertIn("other.py", unknown.fallback)

    @unittest.skipUnless(which("git"), "Git is required for the change detection fixture")
    def test_git_finds_base_staged_unstaged_and_untracked_changes(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            git = fixture_git
            git(root, "init", "-q")
            git(root, "config", "user.email", "fixture@example.invalid")
            git(root, "config", "user.name", "Fixture")
            git(root, "config", "commit.gpgsign", "false")
            (root / "old.py").touch()
            (root / "unstaged.py").touch()
            git(root, "add", "old.py", "unstaged.py")
            git(root, "commit", "-qm", "base")
            git(root, "mv", "old.py", "new.py")
            git(root, "commit", "-qm", "rename")
            (root / "new.py").write_text("# staged edit\n", encoding="utf-8")
            git(root, "add", "new.py")
            (root / "new.py").write_bytes(b"")
            (root / "staged.py").touch()
            git(root, "add", "staged.py")
            (root / "unstaged.py").write_text("# local edit\n", encoding="utf-8")
            (root / "old.py").touch()
            (root / "untracked file.py").touch()
            self.assertEqual(
                select_tests.changed_paths(root, None),
                {"staged.py", "new.py", "old.py", "unstaged.py", "untracked file.py"},
            )
            (root / "old.py").unlink()
            self.assertEqual(
                select_tests.changed_paths(root, "HEAD~1"),
                {"old.py", "new.py", "staged.py", "unstaged.py", "untracked file.py"},
            )
            with patch.dict(os.environ, {"MSYS": "glob", "CYGWIN": "glob"}):
                self.assertEqual(
                    select_tests.changed_paths(root, "HEAD~1"),
                    {"old.py", "new.py", "staged.py", "unstaged.py", "untracked file.py"},
                )
            plan = select_tests.build_plan(root, root / "missing.toml", "invalid-ref")
            self.assertIn("Git change detection failed", plan.fallback)
            plan = select_tests.build_plan(root, root / "missing.toml", None)
            self.assertIn("impact mapping unavailable", plan.fallback)

    def test_git_env_disables_msys_and_cygwin_globbing_on_windows(self) -> None:
        with patch.object(select_tests.os, "name", "posix"):
            self.assertIsNone(select_tests._git_env())
        with (
            patch.object(select_tests.os, "name", "nt"),
            patch.dict(os.environ, {"MSYS": "winsymlinks:nativestrict", "CYGWIN": ""}, clear=True),
        ):
            env = select_tests._git_env()
        self.assertIsNotNone(env)
        assert env is not None
        self.assertEqual(env["MSYS"], "winsymlinks:nativestrict noglob")
        self.assertEqual(env["CYGWIN"], "noglob")

    def test_dry_run_and_failure_propagation(self) -> None:
        with patch.object(select_tests.subprocess, "run", return_value=SimpleNamespace(returncode=7)) as child:
            with redirect_stdout(StringIO()):
                plan = select_tests.TestPlan(("TransportTests",))
                self.assertEqual(select_tests.run_plan(ROOT, plan, execute=False), 0)
                child.assert_not_called()
                self.assertEqual(select_tests.run_plan(ROOT, plan, execute=True), 7)
            command = child.call_args.args[0]
            self.assertEqual(Path(command[0]).parents[1], ROOT / ".venvs/runtime")
            self.assertEqual(command[1:], ["-m", "tests.test_dlp", "--quiet", "--case", "TransportTests"])

    def test_ast_reports_locations_without_source_or_imports(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "fixture.py"
            source.write_text("raise RuntimeError\nclass Example:\n    async def method(self): ...\n", encoding="utf-8")
            symbols = repo_map.read_symbols(source)
            self.assertEqual([(item.name, item.line) for item in symbols], [("Example", 2), ("Example.method", 3)])
            source.write_text("invalid_fixture_text = (", encoding="utf-8")
            with self.assertRaises(ValueError) as raised:
                repo_map.read_symbols(source)
            self.assertNotIn("invalid_fixture_text", str(raised.exception))


class SkillPackageTests(unittest.TestCase):
    def test_manifest_and_invocation_policy(self) -> None:
        skill = ROOT / "skills" / "agent-dlp"
        document = (skill / "SKILL.md").read_text(encoding="utf-8")
        opening, frontmatter, body = document.split("---\n", 2)
        self.assertEqual(opening, "")
        self.assertLess(len(document.splitlines()), 150)
        yaml = YAML(typ="safe")
        manifest = yaml.load(frontmatter)
        self.assertEqual(manifest["name"], skill.name)
        self.assertIs(manifest["disable-model-invocation"], True)
        self.assertIn("Manual-only", manifest["description"])
        self.assertIn("explicitly", manifest["description"])
        policy = yaml.load((skill / "agents" / "openai.yaml").read_text(encoding="utf-8"))
        self.assertIs(policy["policy"]["allow_implicit_invocation"], False)
        links = [target for target, _ in quality_gate.MD_LINK_RE.findall(body)]
        self.assertCountEqual(links, ["references/scanner-contract.md", "references/safe-workflows.md"])
        for link in links:
            self.assertTrue((skill / link).is_file())

    def test_skill_is_outside_workspace_discovery(self) -> None:
        skill = (ROOT / "skills" / "agent-dlp").resolve()
        for directory in (".agents/skills", ".claude/skills", ".gemini/antigravity/skills"):
            discovery_root = ROOT / directory
            self.assertFalse(skill.is_relative_to(discovery_root.resolve()))
            self.assertFalse((discovery_root / skill.name).exists())

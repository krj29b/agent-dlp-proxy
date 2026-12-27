import argparse
import os
import sys
import tempfile
import unittest
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

from agent_dlp import config as runtime_config
from agent_dlp.config import (
    ENV_KEYS,
    SNAPSHOT_ENV,
)
from agent_dlp.dlp import policy as policy_module
from agent_dlp.dlp.policy import (
    POLICY_FINGERPRINT_ENV,
)
from scripts.repo_map import unit_sources
from tests.test_codex_completions import CodexCompletionTests
from tests.test_session_analysis import SessionAnalysisTests
from tests.unit.test_benchmarks import (
    BenchmarkHarnessTests,
    CodingFidelityTests,
    EvalReportTests,
    RegressionGateTests,
    TokenMetricTests,
)
from tests.unit.test_cli import AgentCliTests
from tests.unit.test_coding_eval import CodingEvalTests
from tests.unit.test_config import RuntimeConfigTests
from tests.unit.test_detectors import (
    DetectorAccuracyTests,
    DetectorConformanceTests,
    DetectorIdentityTests,
    LeakCorpusTests,
)
from tests.unit.test_encoded import EncodedScanningTests
from tests.unit.test_lifecycle import LifecycleTests
from tests.unit.test_local import LocalScannerTests
from tests.unit.test_normalization import NormalizationTests
from tests.unit.test_policy import PolicyLoadingTests
from tests.unit.test_prose import ProseNerTests
from tests.unit.test_proxy import ProxyModuleTests
from tests.unit.test_proxy_hooks import DlpHookTests
from tests.unit.test_quality import QualityGateTests
from tests.unit.test_reports import SessionReportTests
from tests.unit.test_repository import RepositoryToolTests, SkillPackageTests
from tests.unit.test_routes import RouteRegistryTests
from tests.unit.test_runtime_hooks import RuntimeHooksTests
from tests.unit.test_scanner import CodeFirstScannerTests, CredentialCoverageTests
from tests.unit.test_sse import CrossEventSseTests, StreamCoverageTests
from tests.unit.test_transport import TransportTests

type Case = type[unittest.TestCase]

TRANSPORT: tuple[Case, ...] = (
    ProxyModuleTests, TransportTests, CrossEventSseTests, StreamCoverageTests, DlpHookTests,
)
STANDARD: tuple[Case, ...] = (
    AgentCliTests, LocalScannerTests, RuntimeConfigTests, RouteRegistryTests, LifecycleTests,
    CodeFirstScannerTests, CredentialCoverageTests, NormalizationTests, EncodedScanningTests,
    PolicyLoadingTests, BenchmarkHarnessTests, RegressionGateTests, TokenMetricTests,
    CodingEvalTests, CodingFidelityTests, DetectorAccuracyTests, DetectorIdentityTests, DetectorConformanceTests,
    LeakCorpusTests, QualityGateTests, RepositoryToolTests, SessionReportTests, SkillPackageTests,
    EvalReportTests, SessionAnalysisTests, CodexCompletionTests, RuntimeHooksTests,
)
PROSE: tuple[Case, ...] = (ProseNerTests,)


def _discover_classes() -> set[Case]:
    runner = Path(__file__).resolve()
    found: set[Case] = set()
    for path in unit_sources(runner):
        name = ".".join(path.relative_to(runner.parents[1]).with_suffix("").parts).removesuffix(".__init__")
        module = sys.modules[__name__] if path == runner else import_module(name)
        for obj in vars(module).values():
            if isinstance(obj, type) and obj.__module__ == module.__name__ and issubclass(obj, unittest.TestCase):
                found.add(obj)
    return found


def _validate_registry(classes: Sequence[Case]) -> None:
    """Check all profiles before filtering, including modules the runner never imported."""
    seen: set[str] = set()
    for cls in classes:
        if cls.__name__ in seen:
            raise ValueError(f"duplicate test class name: {cls.__name__}")
        seen.add(cls.__name__)
    missing = _discover_classes().difference(classes)
    if missing:
        names = sorted(f"{cls.__module__}.{cls.__name__}" for cls in missing)
        raise ValueError(f"unregistered test classes: {', '.join(names)}")


def _selected_suite(
    classes: Sequence[Case], selectors: Sequence[str], parser: argparse.ArgumentParser,
) -> unittest.TestSuite:
    loader = unittest.defaultTestLoader
    requested = set(selectors)
    remaining = set(requested)
    suite = unittest.TestSuite()
    for cls in classes:
        remaining.discard(cls.__name__)
        for method in loader.getTestCaseNames(cls):
            qualified = f"{cls.__name__}.{method}"
            remaining.discard(qualified)
            if not requested or cls.__name__ in requested or qualified in requested:
                suite.addTest(cls(method))
    if remaining:
        parser.error(f"unknown or unavailable --case: {', '.join(sorted(remaining))}")
    return suite


def _ca_dir_snapshot(path: Path) -> tuple[bool, dict[str, tuple[int, int]]]:
    if not (path.exists() or path.is_symlink()):
        return False, {}
    entries: dict[str, tuple[int, int]] = {}
    if path.is_dir() and not path.is_symlink():
        for child in sorted(path.iterdir()):
            try:
                stat = child.lstat()
            except OSError:
                continue
            entries[child.name] = (stat.st_mtime_ns, stat.st_size)
    return True, entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--transport-only", action="store_true")
    parser.add_argument("--with-prose-ner", action="store_true")
    parser.add_argument("--quiet", action="store_true", help="Summarize results and show failing test output")
    parser.add_argument(
        "--case",
        action="append",
        default=[],
        metavar="TEST",
        help="Run Class or Class.test_method (repeatable)",
    )
    args = parser.parse_args(argv)
    try:
        _validate_registry((*TRANSPORT, *STANDARD, *PROSE))
    except ValueError as error:
        parser.error(str(error))
    classes = list(TRANSPORT)
    if not args.transport_only:
        classes.extend(STANDARD)
    if args.with_prose_ner:
        classes.extend(PROSE)
    tests = _selected_suite(classes, args.case, parser)
    operational_keys = {
        *ENV_KEYS.values(), "DLP_CONFIG_FILE", SNAPSHOT_ENV, POLICY_FINGERPRINT_ENV,
        "DLP_POLICY_FILE", "DLP_SCAN_NORMALIZED_VALUES", "DLP_SCAN_ENCODED_VALUES", "DLP_PROSE_NER", "DLP_ONNX",
        "DLP_PROSE_EN_MODEL", "DLP_PROSE_PL_MODEL",
    }
    env = {key: value for key, value in os.environ.items() if key not in operational_keys}
    default_ca = runtime_config.DEFAULT_CONFIG.ca_dir
    ca_before = _ca_dir_snapshot(default_ca)
    with (
        tempfile.TemporaryDirectory() as folder,
        patch.dict(os.environ, env, clear=True),
        patch.object(runtime_config, "DEFAULT_CONFIG_FILE", Path(folder) / "agent-dlp.toml"),
        patch.object(policy_module, "ROOT", Path(folder)),
    ):
        runner = unittest.TextTestRunner(verbosity=0 if args.quiet else 2, buffer=args.quiet)
        passed = runner.run(tests).wasSuccessful()
    if _ca_dir_snapshot(default_ca) != ca_before:
        print(
            f"ERROR: unit tests modified default CA directory {default_ca}; override ca_dir to a temporary directory.",
            file=sys.stderr,
        )
        return 1
    return int(not passed)


if __name__ == "__main__":
    raise SystemExit(main())

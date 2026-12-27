"""Read-only preflight and opt-in loopback protocol diagnostics.

Checks runtime virtualenv executables, dependencies, and DLP policy validity,
and optionally executes isolated synthetic JSON/SSE probes against a local
fixture stack to verify routing, forwarding, and placeholder restoration.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from http.client import HTTPException, HTTPResponse
from importlib.util import find_spec
import json
from pathlib import Path
import sys
from typing import TYPE_CHECKING, Literal

from agent_dlp.dlp.policy import PolicyError, load_policy
from agent_dlp.config import ROOT, ConfigError, Mode, RoutePolicy, RuntimeConfig, load_runtime_config
from agent_dlp.stack import manager as stack

if TYPE_CHECKING:
    from tests.test_integration import ProviderCase, RunningStack


type Transport = Literal["json", "sse", "sse_chunked_split"]
PROBE_TRANSPORTS: tuple[Transport, ...] = ("json", "sse", "sse_chunked_split")
ROUTE_LABEL = "openai.responses"
SSE_MIME = "text/event-stream"
JSON_MIME = "application/json"
DELTA_TYPES = ("response.output_text.delta", "response.function_call_arguments.delta")
PROBE_QUERY = "diagnostic-query-fixture"
PROBE_KEY = "diagnostic-arbitrary-key"


@dataclass(frozen=True)
class Diagnostic:
    """Single preflight or protocol-probe diagnostic check result."""

    id: str
    status: str
    count: int
    remediation: str = ""


@dataclass(frozen=True)
class RouteResult:
    """Ordered stage diagnostics for one probed route and transport format."""

    route: str
    transport: Transport
    stages: tuple[Diagnostic, ...]


@dataclass(frozen=True)
class FunctionalHealth:
    """Aggregate functional health summary returned by ``status`` checks."""

    status: Literal["pass", "fail", "not_run", "not_applicable"]
    mode: Mode
    route_policy: RoutePolicy
    diagnostics: tuple[Diagnostic, ...] = ()
    routes: tuple[RouteResult, ...] = ()
    scope: Literal["isolated_synthetic"] = "isolated_synthetic"


def _check(id: str, passed: bool, count: int, remedy: str) -> Diagnostic:
    """Build a passing or failing Diagnostic record with optional remediation text."""
    return Diagnostic(id, "pass" if passed else "fail", count, "" if passed else remedy)


def _stage(id: str, reached: bool, passed: bool, count: int, remedy: str) -> Diagnostic:
    """Build a stage Diagnostic, reporting ``not_run`` when an earlier stage stopped the flow."""
    return _check(id, passed, count, remedy) if reached else Diagnostic(id, "not_run", 0)


def _has_module(name: str) -> bool:
    """Return True if module ``name`` can be located without importing it."""
    try:
        return find_spec(name) is not None
    except ModuleNotFoundError:
        return False


def _runtime(config: RuntimeConfig) -> Diagnostic:
    """Verify required virtualenv executables and core Python packages are installed."""
    executables = [stack.executable(".venvs/runtime", name) for name in ("mitmdump", "python")]
    if config.mode.uses_headroom:
        executables.extend(stack.executable(".venvs/headroom", name) for name in ("headroom", "python"))
    try:
        missing = sum(not Path(executable).is_file() for executable in executables)
        missing += sum(not _has_module(name) for name in ("mitmproxy", "certifi", "psutil", "backports.zstd"))
    except (ImportError, OSError, ValueError):
        return _check("RUNTIME_MISSING", False, 0, "Check the selected mode's runtime installation.")
    return _check("RUNTIME_MISSING", missing == 0, missing, "Run the installer for the selected mode.")


def _policy(config: RuntimeConfig) -> Diagnostic:
    """Validate the selected DLP policy file when DLP is enabled."""
    if not config.mode.dlp_enabled:
        return Diagnostic("POLICY_INVALID", "not_applicable", 0)
    try:
        load_policy(config.policy_path)
    except PolicyError:
        return _check("POLICY_INVALID", False, 0, "Check the selected DLP policy file and its settings.")
    return _check("POLICY_INVALID", True, 1, "")


def _stream_echo(body: bytes) -> tuple[str, str]:
    events = [line[6:] for line in body.splitlines() if line.startswith(b"data: ")]
    if not events or events.pop() != b"[DONE]":
        raise ValueError
    deltas: dict[str, list[str]] = {kind: [] for kind in DELTA_TYPES}
    for event in events:
        frame = json.loads(event)
        deltas[frame["type"]].append(frame["delta"])
    text, arguments = ("".join(deltas[kind]) for kind in DELTA_TYPES)
    value = json.loads(arguments)["value"]
    if not text or not isinstance(value, str):
        raise ValueError
    return text, value


def _read_probe_body(response: HTTPResponse, transport: Transport) -> bytes | None:
    expected_mime = SSE_MIME if transport in ("sse", "sse_chunked_split") else JSON_MIME
    mime = (response.getheader("Content-Type") or "").partition(";")[0].strip().lower()
    if response.status != 200 or mime != expected_mime:
        return None
    if transport == "sse_chunked_split" and not response.chunked:
        return None
    limit = 64 * 1024
    body = response.read(limit + 1)
    return None if len(body) > limit or response.length not in (0, None) else body


def _response_echo(services: RunningStack, case: ProviderCase, transport: Transport) -> tuple[str, ...] | None:
    try:
        with services.response(case) as response:
            body = _read_probe_body(response, transport)
        if body is None:
            return None
        if transport in ("sse", "sse_chunked_split"):
            return _stream_echo(body)
        text = json.loads(body)["output"][0]["content"][0]["text"]
        return (text,) if isinstance(text, str) else None
    except (HTTPException, OSError, ValueError, KeyError, IndexError, TypeError):
        return None


def _forwarded(services: RunningStack, path: str, before: int, mode: Mode) -> tuple[bool, int]:
    from tests.test_integration import CANARY, PLACEHOLDER

    requests = services.provider.requests()[before:]
    if len(requests) != 1 or requests[0][0] != path:
        return False, len(requests)
    body = requests[0][1]
    value = body.get("input")
    if not isinstance(value, str):
        return False, 1
    if mode.dlp_enabled:
        return PLACEHOLDER.fullmatch(value) is not None and CANARY not in json.dumps(body), 1
    return value == CANARY, 1


def _restoration(mode: Mode, forwarded: bool, echo: tuple[str, ...] | None) -> Diagnostic:
    from tests.test_integration import CANARY

    id = "PROBE_PLACEHOLDER_RESTORATION"
    if not mode.dlp_enabled:
        return Diagnostic(id, "not_applicable", 0)
    if not forwarded or echo is None:
        return Diagnostic(id, "not_run", 0)
    restored = all(value == CANARY for value in echo)
    return _check(id, restored, int(restored), "Check restoration for the selected response format.")


def probe_route(services: RunningStack, case: ProviderCase, transport: Transport, mode: Mode) -> RouteResult:
    """Execute one synthetic fixture request and record per-stage diagnostic outcomes."""
    event_offset, provider_offset = len(services.events()), len(services.provider.requests())
    echo = _response_echo(services, case, transport)
    events = services.events()[event_offset:]
    recognized = sum(event["recognized"] is True for event in events)
    accepted = sum(event["accepted"] is True for event in events)
    forwarded, count = _forwarded(services, case.path.partition("?")[0], provider_offset, mode)
    stages = (
        _check("PROBE_ROUTE_RECOGNITION", recognized == 1, recognized, "Check that the proxy recognizes the fixture route."),
        _stage("PROBE_REQUEST_ACCEPTANCE", recognized > 0, accepted == 1, accepted,
               "Check HTTPS JSON request handling and the scanner in protected modes."),
        _stage("PROBE_FORWARDING", accepted > 0 or count > 0, forwarded and accepted == 1, count,
               "Check the selected mode's upstream routing and request handling."),
        _stage("PROBE_RESPONSE_COMPLETION", count > 0, echo is not None, int(echo is not None),
               "Check response framing and format."),
        _restoration(mode, forwarded, echo),
    )
    return RouteResult(ROUTE_LABEL, transport, stages)


def _probe_sample(transport: Transport) -> ProviderCase:
    from tests.test_integration import CANARY, ProviderCase, provider_cases

    source = provider_cases(CANARY)[0]
    metadata: dict[str, object] = {PROBE_KEY: True}
    if transport == "sse_chunked_split":
        metadata["scenario"] = "chunked_split"
    body = {**source.body, "stream": transport in ("sse", "sse_chunked_split"), "metadata": metadata}
    return ProviderCase(source.host, f"{source.path}?probe={PROBE_QUERY}", body)


def _strict_route_probe(services: RunningStack) -> Diagnostic:
    unknown = replace(_probe_sample("json"), path="/v1/synthetic-unregistered")
    before = len(services.provider.requests())
    try:
        with services.response(unknown) as response:
            blocked = response.status == 403
    except (HTTPException, OSError):
        blocked = False
    forwarded = len(services.provider.requests()) - before
    return _check("PROBE_STRICT_ROUTE_POLICY", blocked and forwarded == 0, forwarded,
                  "Check that strict route policy blocks unregistered requests before forwarding.")


def _ensure_checkout_root_on_path() -> None:
    """Expose the trusted checkout root for ``tests.test_integration`` under ``python -P``."""
    root = str(ROOT)
    if (ROOT / "tests" / "test_integration.py").is_file() and root not in sys.path:
        sys.path.append(root)


def _protocol_probe(config: RuntimeConfig) -> tuple[list[Diagnostic], list[RouteResult]]:
    checks: list[Diagnostic] = []
    results: list[RouteResult] = []
    try:
        _ensure_checkout_root_on_path()
        from tests.test_integration import running_stack

        with running_stack(mode=config.mode, route_policy=config.route_policy, protocol_probe=True) as services:
            for transport in PROBE_TRANSPORTS:
                results.append(probe_route(services, _probe_sample(transport), transport, config.mode))
            if config.mode.dlp_enabled and config.route_policy == RoutePolicy.STRICT:
                checks.append(_strict_route_probe(services))
    except Exception:
        # A subprocess or protocol exception can contain fixture data or local paths.
        fixture = _check("PROBE_FIXTURE", False, 0, "Check the local runtimes and retry the isolated probe.")
    else:
        fixture = _check("PROBE_FIXTURE", True, 1, "")
    return [fixture, *checks], results


def _probe_failed(checks: list[Diagnostic], routes: list[RouteResult]) -> bool:
    return any(check.status == "fail" for check in checks) or any(
        stage.status == "fail" for result in routes for stage in result.stages
    )


def status_health(config: RuntimeConfig, *, protocol_probe: bool) -> FunctionalHealth:
    """Evaluate functional DLP health for ``status``, running the isolated probe when requested."""
    mode, policy = config.mode, config.route_policy
    if not mode.dlp_enabled:
        return FunctionalHealth("not_applicable", mode, policy)
    if not protocol_probe:
        return FunctionalHealth("not_run", mode, policy)
    checks = [_runtime(config), _policy(config)]
    routes: list[RouteResult] = []
    if not _probe_failed(checks, routes):
        probe_checks, routes = _protocol_probe(config)
        checks.extend(probe_checks)
    status = "fail" if _probe_failed(checks, routes) else "pass"
    return FunctionalHealth(status, mode, policy, tuple(checks), tuple(routes))


def _emit(
    mode: Mode | None, protocol_probe: bool, json_output: bool, status: int,
    checks: list[Diagnostic], routes: list[RouteResult],
) -> None:
    if json_output:
        print(json.dumps({
            "schema_version": 1,
            "check": "protocol-probe" if protocol_probe else "preflight",
            "mode": mode,
            "dlp_enabled": None if mode is None else mode.dlp_enabled,
            "status": "fail" if status else "pass",
            "diagnostics": [asdict(check) for check in checks],
            "routes": [asdict(result) for result in routes],
        }))
    else:
        _emit_text(mode, checks, routes)


def _emit_text(mode: Mode | None, checks: list[Diagnostic], routes: list[RouteResult]) -> None:
    if mode is None:
        print("Mode unavailable.")
    else:
        print(f"Mode {mode.value}")
        print("DLP enabled on mapped routes in the selected mode." if mode.dlp_enabled else "DLP disabled (unprotected).")
    _print_probe_results(checks, routes)


def print_status_health(health: FunctionalHealth) -> None:
    """Render a human-readable summary of ``FunctionalHealth`` diagnostics."""
    label = health.status.replace("_", " ")
    if health.status == "not_run":
        print(f"Functional DLP health {label}. Use status --protocol-probe for the isolated check.")
    elif health.status == "not_applicable":
        print(f"Functional DLP health {label} ({health.mode}).")
    else:
        print(f"Functional DLP health {label} (isolated synthetic probe, {health.mode}, {health.route_policy}).")
        _print_probe_results(health.diagnostics, health.routes)


def _print_probe_results(checks: Sequence[Diagnostic], routes: Sequence[RouteResult]) -> None:
    for check in checks:
        _print_check(check)
    for result in routes:
        print(f"{result.route} ({result.transport})")
        for stage in result.stages:
            _print_check(stage)


def _print_check(check: Diagnostic) -> None:
    detail = f" {check.remediation}" if check.remediation else ""
    print(f"  {check.id} {check.status} ({check.count}){detail}")


def doctor(
    *, config_file: str | None, overrides: Mapping[str, str], protocol_probe: bool, json_output: bool,
) -> int:
    """Run preflight checks and optional loopback probes, returning a CLI exit code."""
    try:
        config = load_runtime_config(config_file=config_file, overrides=overrides)
    except ConfigError:
        check = _check("CONFIG_INVALID", False, 0, "Check runtime settings and the selected TOML file.")
        _emit(None, protocol_probe, json_output, 2, [check], [])
        return 2
    runtime = _runtime(config)
    policy = _policy(config)
    checks = [runtime, policy]
    routes: list[RouteResult] = []
    status = 0 if runtime.status == "pass" else 3
    if policy.status == "fail":
        status = 2
    if protocol_probe and status == 0:
        probe_checks, routes = _protocol_probe(config)
        checks.extend(probe_checks)
        status = int(_probe_failed(probe_checks, routes))
    _emit(config.mode, protocol_probe, json_output, status, checks, routes)
    return status

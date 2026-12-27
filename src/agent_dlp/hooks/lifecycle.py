"""Safe opt-in installation, rollback, status, and readiness probing for runtime hooks."""

from collections.abc import Mapping, Sequence
from contextlib import suppress
import json
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import NamedTemporaryFile
from typing import Any, cast

from agent_dlp.config import ConfigError, local_policy_path
from agent_dlp.dlp.engine import Scanner
from agent_dlp.dlp.policy import PolicyError, load_policy
from agent_dlp.hooks.adapters import (
    DEFAULT_HOOK_REGISTRY,
    HookRegistry,
    InstallationReport,
    ParsedHookCommand,
    build_hook_command,
    parse_trusted_hook_command,
    split_hook_command,
)
from agent_dlp.hooks.engine import evaluate_event
from agent_dlp.hooks.types import (
    DEFAULT_HOOK_TIMEOUT_SECONDS,
    HOOK_SCHEMA_VERSION,
    DecisionKind,
    EventKind,
    HookAdapter,
    HookMode,
)


class HookLifecycleError(RuntimeError):
    """Safe operator-facing error raised by hook installation or inspection."""


def resolve_hook_command_prefix(executable: Path | None = None) -> list[str]:
    """Resolve an absolute trusted executable prefix for hook settings."""
    if executable is not None:
        if not executable.is_absolute() or not executable.is_file():
            raise HookLifecycleError("Hook executable must be an existing absolute file path.")
        return [str(executable)]
    # A virtual environment is found through its own python link, so keep the link.
    py_path = Path(sys.executable).absolute()
    names = ("agent-dlp.exe", "agent-dlp") if sys.platform == "win32" else ("agent-dlp",)
    for name in names:
        candidate = py_path.parent / name
        if candidate.is_file():
            return [str(candidate)]
    return [str(py_path), "-P", "-m", "agent_dlp"]


def _reject_symlink(path: Path) -> None:
    """Raise HookLifecycleError if ``path`` exists and is a symlink or reparse point."""
    if not (path.exists() or path.is_symlink()):
        return
    try:
        info = path.lstat()
    except OSError:
        raise HookLifecycleError("Could not inspect hook settings path.") from None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise HookLifecycleError("Settings path must not be a symlink or reparse point.")


def _read_json_object(path: Path) -> dict[str, Any]:
    """Read a non-symlink JSON object settings file, returning ``{}`` if absent."""
    _reject_symlink(path)
    if not path.exists():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise HookLifecycleError("Settings file does not contain a valid JSON object.") from None
    if not isinstance(loaded, dict):
        raise HookLifecycleError("Settings file does not contain a valid JSON object.")
    return loaded


def _write_json_atomic(path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically write a JSON object to a non-symlink settings path with 0o600 mode."""
    _reject_symlink(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as handle:
            temporary = Path(handle.name)
            handle.write(body)
        with suppress(OSError):
            temporary.chmod(0o600)
        temporary.replace(path)
    except OSError:
        raise HookLifecycleError("Could not update hook settings atomically.") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _update_rollback_state(
    base_home: Path,
    runtime: str,
    entry: dict[str, Any] | None,
) -> None:
    """Record or remove a runtime's hook installation entry in ``hooks-state.json``."""
    state_path = base_home / ".agent-dlp" / "hooks-state.json"
    state = _read_json_object(state_path) if state_path.exists() else {}
    if entry is None:
        if runtime not in state:
            return
        state.pop(runtime, None)
    else:
        state["schema_version"] = HOOK_SCHEMA_VERSION
        state[runtime] = entry
    _write_json_atomic(state_path, state)


def _adapter_probe_cases(
    adapter: HookAdapter, canary: str,
) -> tuple[tuple[str, dict[str, Any], dict[str, Any]], ...]:
    """Return benign/sensitive probe pairs for every installed event on ``adapter``."""
    builder = getattr(adapter, "probe_cases", None)
    if callable(builder):
        return cast(tuple[tuple[str, dict[str, Any], dict[str, Any]], ...], builder(canary))
    return (
        ("prompt", adapter.sample_prompt_payload("Explain merge sort."), adapter.sample_prompt_payload(f"Auth {canary}")),
    )


def _adapter_installed_events(adapter: HookAdapter) -> tuple[str, ...]:
    """Return the default-installed event list when provided by ``adapter``."""
    getter = getattr(adapter, "installed_events", None)
    return tuple(cast(Any, getter())) if callable(getter) else ()


def _adapter_installation_report(adapter: HookAdapter, settings: Mapping[str, Any]) -> InstallationReport:
    """Inspect all required registrations when supported, else fall back to custom adapters."""
    inspector = getattr(adapter, "inspect_installation", None)
    if callable(inspector):
        return cast(InstallationReport, inspector(settings))
    installed, mode, command = adapter.inspect_installed(settings)
    return InstallationReport(installed, mode, command, (), (), ())


def _command_probe_matches(
    result: subprocess.CompletedProcess[bytes], expected_exit: int, expected_stdout: str, canary: str,
) -> bool:
    """Verify exit code, normalized stdout, and absence of canary in subprocess output."""
    output = result.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")
    stderr = result.stderr.decode("utf-8", errors="replace")
    return (result.returncode, output) == (expected_exit, expected_stdout) and canary not in output and canary not in stderr


def run_command_probe(
    adapter: HookAdapter, scanner: Scanner, argv: Sequence[str], *, mode: HookMode, cwd: Path,
) -> str | None:
    """Run the installed hook command across all required registrations."""
    if adapter.runtime not in DEFAULT_HOOK_REGISTRY.runtimes():
        return None  # The command line serves only the built-in runtimes.
    canary = "ghp_" + ("A1b2C3d4E5f6" * 3)
    payloads = [p for _, benign, sensitive in _adapter_probe_cases(adapter, canary) for p in (benign, sensitive)]
    for payload in payloads:
        event = adapter.parse_event(payload)
        expected = adapter.format_response(event, evaluate_event(scanner, adapter, event, mode=mode))
        try:
            result = subprocess.run(  # noqa: S603
                list(argv), input=json.dumps(payload).encode(), capture_output=True, check=False,
                timeout=DEFAULT_HOOK_TIMEOUT_SECONDS, cwd=cwd,
            )
        except (OSError, subprocess.SubprocessError):
            return "command_failed"
        if not _command_probe_matches(result, expected.exit_code, expected.stdout, canary):
            return "command_failed"
    return None


def _probe_one_case(
    adapter: HookAdapter,
    scanner: Scanner,
    benign_payload: dict[str, Any],
    sensitive_payload: dict[str, Any],
    canary: str,
    *,
    mode: HookMode,
) -> bool:
    """Verify one benign/sensitive readiness probe pair for ``adapter``."""
    benign_event = adapter.parse_event(benign_payload)
    benign_decision = evaluate_event(scanner, adapter, benign_event, mode=mode)
    benign_wire = adapter.format_response(benign_event, benign_decision)
    if (
        benign_decision.decision != DecisionKind.ALLOW
        or benign_decision.enforced_action != "allow"
        or benign_wire.exit_code != 0
    ):
        return False
    sensitive_event = adapter.parse_event(sensitive_payload)
    expected_action = (
        "allow" if mode == HookMode.MONITOR
        else ("withhold" if sensitive_event.event == EventKind.POST_TOOL_USE else "deny")
    )
    sensitive_decision = evaluate_event(scanner, adapter, sensitive_event, mode=mode)
    sensitive_wire = adapter.format_response(sensitive_event, sensitive_decision)
    return (
        sensitive_decision.decision in (DecisionKind.REDACT, DecisionKind.DENY)
        and sensitive_decision.enforced_action == expected_action
        and canary not in sensitive_wire.stdout
        and canary not in sensitive_wire.stderr
    )


def run_readiness_probe(adapter: HookAdapter, scanner: Scanner, *, mode: HookMode) -> tuple[bool, str | None]:
    """Run synthetic benign and sensitive probes for every required registration."""
    canary = "ghp_" + ("A1b2C3d4E5f6" * 3)
    for _, benign_payload, sensitive_payload in _adapter_probe_cases(adapter, canary):
        if not _probe_one_case(adapter, scanner, benign_payload, sensitive_payload, canary, mode=mode):
            return False, "readiness_probe_failed"
    return True, None


def _load_local_scanner(policy_path: Path | None) -> Scanner | None:
    """Construct a local-only Scanner from ``policy_path``, returning None on error."""
    try:
        return Scanner(load_policy(policy_path), local_models_only=True)
    except (PolicyError, Exception):
        return None


def install_hooks(
    adapter: HookAdapter,
    *,
    mode: HookMode,
    home: Path | None = None,
    policy_path: Path | None = None,
    executable: Path | None = None,
    command_options: Sequence[str] = (),
    dry_run: bool = False,
) -> dict[str, Any]:
    """Install Agent DLP runtime hooks atomically with opt-in rollback metadata."""
    manifest = adapter.capabilities()
    if not manifest.install_supported:
        raise HookLifecycleError(
            f"Runtime '{adapter.runtime}' has no native JSON hook loader; automatic installation is unsupported. "
            f"Use 'agent-dlp run {adapter.runtime}' or invoke 'agent-dlp hook {adapter.runtime}' from a custom plugin.",
        )
    if mode == HookMode.STRICT and not manifest.supports_strict():
        raise HookLifecycleError(f"Runtime '{adapter.runtime}' does not support strict fail-closed enforcement.")
    scanner = _load_local_scanner(policy_path)
    if scanner is None:
        raise HookLifecycleError("Could not load DLP policy for hook installation.")
    base_home = home if home is not None else Path.home()
    settings_path = base_home.joinpath(*manifest.settings_relpath)
    cmd_prefix = [*resolve_hook_command_prefix(executable), *command_options]
    command = build_hook_command(cmd_prefix, adapter.runtime, mode)
    existing = _read_json_object(settings_path)
    merged = adapter.merge_install_settings(existing, cmd_prefix, mode)
    changed = merged != existing
    probe_ok, probe_issue = run_readiness_probe(adapter, scanner, mode=mode)
    if not dry_run:
        _write_json_atomic(settings_path, merged)
        _update_rollback_state(
            base_home,
            adapter.runtime,
            {"mode": mode.value, "settings_path": str(settings_path), "executable": cmd_prefix[0]},
        )
        if probe_ok:
            probe_issue = run_command_probe(
                adapter, scanner, split_hook_command(command), mode=mode, cwd=base_home,
            )
            probe_ok = probe_issue is None
        state = "verified" if probe_ok else "degraded"
    else:
        state = "planned"
    return {
        "schema_version": HOOK_SCHEMA_VERSION,
        "action": "install",
        "runtime": adapter.runtime,
        "mode": mode.value,
        "dry_run": dry_run,
        "changed": changed,
        "settings_path": str(settings_path),
        "state": state,
        "probe_passed": probe_ok,
        "issues": [probe_issue] if probe_issue else [],
        "command": command,
        "qualification_tier": manifest.qualification_tier,
        "crash_fail_closed": manifest.crash_fail_closed,
    }


def uninstall_hooks(
    adapter: HookAdapter,
    *,
    home: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Remove Agent DLP hook entries while preserving unrelated user settings."""
    base_home = home if home is not None else Path.home()
    settings_path = base_home.joinpath(*adapter.capabilities().settings_relpath)
    if settings_path.exists() or settings_path.is_symlink():
        existing = _read_json_object(settings_path)
        cleaned, changed = adapter.remove_install_settings(existing)
    else:
        cleaned, changed = {}, False
    if not dry_run:
        if changed:
            _write_json_atomic(settings_path, cleaned)
        _update_rollback_state(base_home, adapter.runtime, None)
        state = "unconfigured"
    else:
        state = "planned"
    return {
        "schema_version": HOOK_SCHEMA_VERSION,
        "action": "uninstall",
        "runtime": adapter.runtime,
        "dry_run": dry_run,
        "changed": changed,
        "settings_path": str(settings_path),
        "state": state,
    }


def _probe_installed(
    adapter: HookAdapter, scanner: Scanner, argv: Sequence[str], *, mode: HookMode, cwd: Path,
) -> list[str]:
    """Probe the adapter in this process, then the installed command unless ``argv`` is empty."""
    _, issue = run_readiness_probe(adapter, scanner, mode=mode)
    if issue is None and argv:
        issue = run_command_probe(adapter, scanner, argv, mode=mode, cwd=cwd)
    return [] if issue is None else [issue]


def _has_policy_drift(
    installed_policy: Path | None,
    requested_policy_path: Path | None,
    *,
    explicit_policy: bool,
) -> bool:
    """Return True when an explicit caller policy differs from the installed command policy."""
    if not explicit_policy or requested_policy_path is None:
        return False
    return installed_policy is None or installed_policy.resolve() != requested_policy_path.resolve()


def _resolve_installed_policy(
    parsed: ParsedHookCommand | None,
    *,
    requested_policy_path: Path | None,
    explicit_policy: bool,
    fallback_scanner: Scanner | None,
) -> tuple[Scanner | None, list[str]]:
    """Resolve the installed command's policy scanner and detect drift from explicit flags."""
    if parsed is None or (parsed.config_file is None and parsed.policy_file is None):
        return fallback_scanner, []
    try:
        installed_policy = local_policy_path(parsed.config_file, parsed.policy_file)
    except ConfigError:
        return None, ["invalid_policy"]
    issues = ["policy_drift"] if _has_policy_drift(
        installed_policy, requested_policy_path, explicit_policy=explicit_policy,
    ) else []
    if installed_policy is None:
        return fallback_scanner, issues
    installed_scanner = _load_local_scanner(installed_policy)
    if installed_scanner is None:
        issues.append("invalid_policy")
    return installed_scanner, issues


def _base_installed_issues(
    adapter: HookAdapter,
    report: InstallationReport,
    parsed: ParsedHookCommand | None,
    argv: list[str],
) -> list[str]:
    """Collect structural, executable, and strict-mode issues before policy lookup."""
    issues = list(report.issues)
    if not argv or not Path(argv[0]).is_file():
        issues.append("missing_executable")
    if report.mode == HookMode.STRICT and not adapter.capabilities().supports_strict():
        issues.append("strict_unsupported")
    if parsed is None and "invalid_command" not in issues and report.command:
        issues.append("invalid_command")
    return issues


def _collect_installed_issues(
    adapter: HookAdapter,
    report: InstallationReport,
    *,
    scanner: Scanner | None,
    requested_policy_path: Path | None,
    explicit_policy: bool,
    probe: bool,
    base_home: Path,
) -> list[str]:
    """Check every installed registration structurally before probing the command."""
    inst_command = report.command or ""
    parsed = parse_trusted_hook_command(inst_command, adapter.runtime) if inst_command else None
    argv = list(parsed.argv) if parsed is not None else split_hook_command(inst_command)
    issues = _base_installed_issues(adapter, report, parsed, argv)
    effective_scanner, policy_issues = _resolve_installed_policy(
        parsed, requested_policy_path=requested_policy_path,
        explicit_policy=explicit_policy, fallback_scanner=scanner,
    )
    issues.extend(policy_issues)
    if effective_scanner is None and "invalid_policy" not in issues:
        issues.append("invalid_policy")
    unique = sorted(set(issues))
    if unique or not probe or effective_scanner is None:
        return unique
    return _probe_installed(adapter, effective_scanner, argv, mode=report.mode or HookMode.ENFORCE, cwd=base_home)


def _inspect_installed_entry(
    adapter: HookAdapter,
    report: InstallationReport,
    *,
    scanner: Scanner | None,
    requested_policy_path: Path | None,
    explicit_policy: bool,
    probe: bool,
    base_home: Path,
) -> tuple[str, list[str]]:
    """Classify an installed runtime hook as ``verified``, ``configured``, or ``degraded``."""
    issues = _collect_installed_issues(
        adapter, report,
        scanner=scanner,
        requested_policy_path=requested_policy_path,
        explicit_policy=explicit_policy,
        probe=probe,
        base_home=base_home,
    )
    if issues:
        return "degraded", issues
    return ("verified" if probe else "configured"), []


def _inspect_unsupported_runtime(adapter: HookAdapter, settings_path: Path) -> tuple[str, HookMode | None, list[str]]:
    """Classify a runtime with no native JSON loader, flagging any legacy install as degraded."""
    try:
        settings = _read_json_object(settings_path)
    except HookLifecycleError:
        return "degraded", None, ["invalid_settings", "unsupported_runtime_install"]
    report = _adapter_installation_report(adapter, settings)
    if report.installed or report.issues:
        return "degraded", report.mode, sorted({"unsupported_runtime_install", *report.issues})
    return "unsupported", None, []


def _inspect_one_runtime(
    adapter: HookAdapter,
    *,
    base_home: Path,
    scanner: Scanner | None,
    requested_policy_path: Path | None,
    explicit_policy: bool,
    probe: bool,
) -> dict[str, Any]:
    """Inspect a single runtime's settings file, installation state, and optional probe."""
    manifest = adapter.capabilities()
    settings_path = base_home.joinpath(*manifest.settings_relpath)
    issues: list[str] = []
    inst_mode: HookMode | None = None
    if not manifest.install_supported:
        state, inst_mode, issues = _inspect_unsupported_runtime(adapter, settings_path)
    else:
        try:
            settings = _read_json_object(settings_path)
        except HookLifecycleError:
            state, issues = "degraded", ["invalid_settings"]
        else:
            report = _adapter_installation_report(adapter, settings)
            inst_mode = report.mode
            if report.installed:
                state, issues = _inspect_installed_entry(
                    adapter, report,
                    scanner=scanner,
                    requested_policy_path=requested_policy_path,
                    explicit_policy=explicit_policy,
                    probe=probe,
                    base_home=base_home,
                )
            elif probe:
                state, issues = _probe_unconfigured(adapter, scanner)
            else:
                state = "unconfigured"
    return {
        "runtime": adapter.runtime,
        "display_name": manifest.display_name,
        "state": state,
        "mode": inst_mode.value if inst_mode is not None else None,
        "settings_path": str(settings_path),
        "installed_events": list(_adapter_installed_events(adapter)) if manifest.install_supported else [],
        "probe_kind": "direct_synthetic" if (probe and manifest.install_supported) else None,
        "runtime_invocation_verified": False,
        "install_supported": manifest.install_supported,
        "qualification_tier": manifest.qualification_tier,
        "crash_fail_closed": manifest.crash_fail_closed,
        "supports_strict": manifest.supports_strict(),
        "issues": issues,
    }


def _probe_unconfigured(adapter: HookAdapter, scanner: Scanner | None) -> tuple[str, list[str]]:
    """Run readiness probing for an unconfigured runtime to verify policy and adapter health."""
    if scanner is None:
        return "degraded", ["invalid_policy"]
    probe_ok, probe_issue = run_readiness_probe(adapter, scanner, mode=HookMode.ENFORCE)
    if not probe_ok and probe_issue:
        return "degraded", [probe_issue]
    return "unconfigured", []


def inspect_hooks(
    registry: HookRegistry,
    *,
    runtime: str | None = None,
    home: Path | None = None,
    policy_path: Path | None = None,
    explicit_policy: bool = False,
    probe: bool = False,
) -> dict[str, Any]:
    """Inspect configuration, capability tier, and optional readiness probes for hooks."""
    adapters = (registry.get(runtime),) if runtime is not None else registry.all()
    base_home = home if home is not None else Path.home()
    scanner = _load_local_scanner(policy_path)
    runtimes = [
        _inspect_one_runtime(
            adapter,
            base_home=base_home,
            scanner=scanner,
            requested_policy_path=policy_path,
            explicit_policy=explicit_policy,
            probe=probe,
        )
        for adapter in adapters
    ]
    overall_ok = all(item["state"] != "degraded" for item in runtimes)
    if runtime is not None and any(item["state"] == "unsupported" for item in runtimes):
        overall_ok = False
    return {
        "schema_version": HOOK_SCHEMA_VERSION,
        "policy_valid": scanner is not None,
        "overall_ok": overall_ok,
        "runtimes": runtimes,
    }


def format_hooks_inspection(report: Mapping[str, Any]) -> str:
    """Format a human-readable status/doctor summary without sensitive values."""
    lines = [f"Policy valid: {'yes' if report.get('policy_valid') else 'no'}"]
    for item in report.get("runtimes", ()):
        mode_part = f" mode={item['mode']}" if item.get("mode") else ""
        issues = f" issues={','.join(item['issues'])}" if item.get("issues") else ""
        lines.append(
            f"  {item['runtime']}: state={item['state']}{mode_part} "
            f"tier={item['qualification_tier']} fail_closed={item['crash_fail_closed']}{issues}",
        )
    return "\n".join(lines)


def format_lifecycle_action(result: Mapping[str, Any]) -> str:
    """Format a concise install/uninstall summary."""
    prefix = "[dry-run] " if result.get("dry_run") else ""
    mode = f" mode={result['mode']}" if result.get("mode") else ""
    return (
        f"{prefix}{result['action']} {result['runtime']}: "
        f"state={result['state']}{mode} changed={result['changed']} path={result['settings_path']}"
    )

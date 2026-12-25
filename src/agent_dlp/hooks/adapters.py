"""Pluggable runtime hook adapters, wire translators, and HookRegistry."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shlex
import subprocess
from typing import Any

from agent_dlp.dlp.secrets import entry_secret_key, is_credential_value, is_secret_value
from agent_dlp.hooks.types import (
    DEFAULT_HOOK_TIMEOUT_SECONDS,
    DENY_REASON_TEXT,
    ERROR_DENY_REASON_TEXT,
    HOOK_SCHEMA_VERSION,
    WITHHOLD_REASON_TEXT,
    CapabilityManifest,
    EventCapability,
    EventKind,
    HookAdapter,
    HookMode,
    NormalizedDecision,
    NormalizedEvent,
    WireResponse,
)


# Compared without separators or case, so file_path and filePath are the same key.
_PATH_KEYS = frozenset({
    "filepath", "path", "paths", "notebookpath", "targetfile", "absolutepath", "dirpath", "filename",
    "cwd", "directory", "workdir",
})
_SELECTION_OPTIONS = frozenset({"--config-file", "--dlp-policy-file"})
_PROMPT_KEYS = ("prompt", "user_message", "message", "input", "text")
_TOOL_INPUT_KEYS = ("tool_input", "arguments", "args", "input")
_TOOL_OUTPUT_KEYS = ("tool_response", "tool_output", "toolResult", "output", "result")
_CLAUDE_CODEX_EVENTS = {
    "sessionstart": EventKind.SESSION_START,
    "userpromptsubmit": EventKind.USER_PROMPT_SUBMIT,
    "pretooluse": EventKind.PRE_TOOL_USE,
    "posttooluse": EventKind.POST_TOOL_USE,
    "sessionend": EventKind.SESSION_END,
    "stop": EventKind.SESSION_END,
}
_GEMINI_EVENTS = {
    "sessionstart": EventKind.SESSION_START,
    "beforeagent": EventKind.USER_PROMPT_SUBMIT,
    "userpromptsubmit": EventKind.USER_PROMPT_SUBMIT,
    "beforetool": EventKind.PRE_TOOL_USE,
    "pretooluse": EventKind.PRE_TOOL_USE,
    "aftertool": EventKind.POST_TOOL_USE,
    "posttooluse": EventKind.POST_TOOL_USE,
    "sessionend": EventKind.SESSION_END,
}
_CURSOR_EVENTS = {
    "beforesubmitprompt": EventKind.USER_PROMPT_SUBMIT,
    "beforeshellexecution": EventKind.PRE_TOOL_USE,
    "beforereadfile": EventKind.PRE_TOOL_USE,
    "beforemcpexecution": EventKind.PRE_TOOL_USE,
    "afterfileedit": EventKind.POST_TOOL_USE,
    "aftermcpexecution": EventKind.POST_TOOL_USE,
    "stop": EventKind.SESSION_END,
}
_OPENCODE_EVENTS = {
    "sessionstart": EventKind.SESSION_START,
    "userpromptsubmit": EventKind.USER_PROMPT_SUBMIT,
    "chat.message": EventKind.USER_PROMPT_SUBMIT,
    "pretooluse": EventKind.PRE_TOOL_USE,
    "tool.execute.before": EventKind.PRE_TOOL_USE,
    "posttooluse": EventKind.POST_TOOL_USE,
    "tool.execute.after": EventKind.POST_TOOL_USE,
    "sessionend": EventKind.SESSION_END,
}


def _str_field(mapping: Mapping[str, Any], *keys: str) -> str:
    """Return the first non-empty string value found among ``keys``, or ``""``."""
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def _is_http_url(value: str) -> bool:
    """Return True if ``value`` starts with an ``http://`` or ``https://`` scheme."""
    lowered = value.lstrip().lower()
    return lowered.startswith(("http://", "https://"))


@dataclass
class _ToolStrings:
    """Strings extracted from a tool payload, grouped by how the engine checks them."""

    texts: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    has_secret_field: bool = False

    def add(self, value: str, *, in_path_key: bool, secret_key: str) -> None:
        """Record one string found under a path key, a credential key, or any other key."""
        if in_path_key:
            self.paths.append(value)
        if not in_path_key or _is_http_url(value):
            self.texts.append(value)
        if secret_key and is_secret_value(secret_key, value) and is_credential_value(value):
            self.has_secret_field = True


def _is_path_key(name: str) -> bool:
    """Return True if a tool argument name denotes a filesystem path in any naming style."""
    return name.lower().replace("_", "").replace("-", "") in _PATH_KEYS


def _push_container_children(
    stack: list[tuple[Any, bool, str]], value: Any, in_path_key: bool, secret_key: str,
) -> None:
    """Push mapping or sequence children onto the traversal stack, flagging path and credential keys."""
    if isinstance(value, Mapping):
        for key, child in value.items():
            name = str(key)
            stack.append((child, in_path_key or _is_path_key(name), entry_secret_key(secret_key, value, name)))
    elif isinstance(value, list | tuple):
        for child in value:
            stack.append((child, in_path_key, secret_key))


def _collect_container_strings(root: Any, found: _ToolStrings) -> None:
    """Iteratively extract text strings and path arguments from nested tool payloads."""
    stack: list[tuple[Any, bool, str]] = [(root, False, "")]
    while stack:
        value, in_path_key, secret_key = stack.pop()
        if isinstance(value, str) and value:
            found.add(value, in_path_key=in_path_key, secret_key=secret_key)
        elif isinstance(value, Mapping | list | tuple):
            _push_container_children(stack, value, in_path_key, secret_key)


def _extract_prompt_texts(payload: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract the first non-empty user prompt string from known prompt keys."""
    texts: list[str] = []
    for key in _PROMPT_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value:
            texts.append(value)
            break
    return tuple(texts)


def _extract_tool_fields(
    payload: Mapping[str, Any], *, keys: tuple[str, ...], include_top_level: bool,
) -> _ToolStrings:
    """Extract text and path strings from tool input/output fields and optional top-level keys."""
    found = _ToolStrings()
    for key in keys:
        if key in payload:
            _collect_container_strings(payload[key], found)
    if include_top_level:
        for key in ("command", "content", "url", "patch", "query"):
            value = payload.get(key)
            if isinstance(value, str) and value:
                found.texts.append(value)
        for key in ("file_path", "path", "paths"):
            if key in payload:
                _collect_container_strings({key: payload[key]}, found)
    return found


def _parse_standard_event(
    runtime: str, payload: Mapping[str, Any], event_map: Mapping[str, EventKind],
) -> NormalizedEvent:
    """Translate a runtime hook JSON payload into a NormalizedEvent using ``event_map``."""
    raw_name = _str_field(payload, "hook_event_name", "event", "hookEventName", "type")
    kind = event_map.get(raw_name.lower(), EventKind.UNSUPPORTED)
    tool_name = _str_field(payload, "tool_name", "toolName", "tool")
    if kind == EventKind.USER_PROMPT_SUBMIT:
        return NormalizedEvent(runtime, kind, raw_name, tool_name, _extract_prompt_texts(payload), ())
    if kind == EventKind.PRE_TOOL_USE:
        found = _extract_tool_fields(payload, keys=_TOOL_INPUT_KEYS, include_top_level=True)
    elif kind == EventKind.POST_TOOL_USE:
        found = _extract_tool_fields(payload, keys=_TOOL_OUTPUT_KEYS, include_top_level=False)
    else:
        found = _ToolStrings()
    return NormalizedEvent(
        runtime, kind, raw_name, tool_name, tuple(found.texts), tuple(found.paths), found.has_secret_field,
    )


def _reason_message(decision: NormalizedDecision) -> str:
    """Return the fixed operator-facing denial or withhold message for ``decision``."""
    if decision.status == "error":
        return ERROR_DENY_REASON_TEXT
    if decision.enforced_action == "withhold":
        return WITHHOLD_REASON_TEXT
    return DENY_REASON_TEXT


def build_hook_command(command_argv: Sequence[str], runtime: str, mode: HookMode) -> str:
    """Format an invocation command string for an agent hook settings file."""
    argv = [*command_argv, "hook", runtime, "--mode", mode.value]
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


def _is_agent_dlp_prefix(prefix: Sequence[str]) -> bool:
    """Return True if argv tokens before ``hook`` invoke the ``agent-dlp`` CLI."""
    while len(prefix) > 2 and prefix[-2] in _SELECTION_OPTIONS:
        prefix = prefix[:-2]
    if not prefix:
        return False
    tail = Path(prefix[-1]).name.lower()
    if tail in {"agent-dlp", "agent-dlp.exe"}:
        return True
    return len(prefix) >= 3 and prefix[-2] == "-m" and prefix[-1] == "agent_dlp"


def split_hook_command(command: str) -> list[str]:
    """Split an installed hook command into argv, or return an empty list if it is malformed."""
    try:
        raw_tokens = shlex.split(command, posix=(os.name != "nt"))
    except ValueError:
        return []
    return [tok.strip('"') for tok in raw_tokens if tok.strip('"')]


def parse_hook_command(command: str, runtime: str) -> tuple[str, HookMode] | None:
    """Return ``(command, mode)`` if ``command`` is an Agent DLP hook command for ``runtime``."""
    tokens = split_hook_command(command)
    for idx in range(len(tokens) - 1):
        if tokens[idx] == "hook" and tokens[idx + 1] == runtime and _is_agent_dlp_prefix(tokens[:idx]):
            mode = _extract_mode_flag(tokens[idx + 2 :])
            return command, mode
    return None


def _extract_mode_flag(args: Sequence[str]) -> HookMode:
    """Parse ``--mode <value>`` or ``--mode=<value>`` from hook command args."""
    for pos, item in enumerate(args):
        if item == "--mode" and pos + 1 < len(args):
            with_mode = args[pos + 1]
            if with_mode in (HookMode.MONITOR, HookMode.ENFORCE, HookMode.STRICT):
                return HookMode(with_mode)
        if item.startswith("--mode="):
            value = item.partition("=")[2]
            if value in (HookMode.MONITOR, HookMode.ENFORCE, HookMode.STRICT):
                return HookMode(value)
    return HookMode.ENFORCE


def _is_owned_entry(entry: object, runtime: str) -> tuple[str, HookMode] | None:
    """Return ``(command, mode)`` if ``entry`` is an Agent DLP hook for ``runtime``."""
    if not isinstance(entry, Mapping):
        return None
    command = entry.get("command")
    if not isinstance(command, str):
        return None
    return parse_hook_command(command, runtime)


def _filter_matcher_blocks(blocks: object, runtime: str) -> list[dict[str, Any]]:
    """Strip Agent DLP hook entries from matcher-grouped hook blocks, preserving others."""
    kept: list[dict[str, Any]] = []
    if not isinstance(blocks, list):
        return kept
    for block in blocks:
        if not isinstance(block, Mapping):
            continue
        inner = block.get("hooks")
        if not isinstance(inner, list):
            kept.append(dict(block))
            continue
        remaining = [item for item in inner if _is_owned_entry(item, runtime) is None]
        if remaining:
            updated_block = dict(block)
            updated_block["hooks"] = remaining
            kept.append(updated_block)
    return kept


def _merge_matcher_hooks(
    existing: Mapping[str, Any],
    events: tuple[str, ...],
    entry: dict[str, Any],
    runtime: str,
) -> dict[str, Any]:
    """Install or replace an Agent DLP entry inside matcher-grouped hook settings."""
    out = dict(existing)
    raw_hooks = existing.get("hooks")
    hooks = dict(raw_hooks) if isinstance(raw_hooks, Mapping) else {}
    for event_name in events:
        preserved = _filter_matcher_blocks(hooks.get(event_name), runtime)
        preserved.append({"hooks": [dict(entry)]})
        hooks[event_name] = preserved
    out["hooks"] = hooks
    return out


def _remove_matcher_hooks(existing: Mapping[str, Any], events: tuple[str, ...], runtime: str) -> tuple[dict[str, Any], bool]:
    """Remove Agent DLP entries from matcher-grouped hook settings."""
    raw_hooks = existing.get("hooks")
    if not isinstance(raw_hooks, Mapping):
        return dict(existing), False
    hooks = dict(raw_hooks)
    changed = False
    for event_name in events:
        current = hooks.get(event_name)
        if not isinstance(current, list):
            continue
        filtered = _filter_matcher_blocks(current, runtime)
        if filtered != current:
            changed = True
            if filtered:
                hooks[event_name] = filtered
            else:
                hooks.pop(event_name, None)
    if not changed:
        return dict(existing), False
    out = dict(existing)
    if hooks:
        out["hooks"] = hooks
    else:
        out.pop("hooks", None)
    return out, True


def _inspect_matcher_hooks(
    settings: Mapping[str, Any], events: tuple[str, ...], runtime: str,
) -> tuple[bool, HookMode | None, str | None]:
    """Locate an installed Agent DLP entry inside matcher-grouped hook settings."""
    raw_hooks = settings.get("hooks")
    if not isinstance(raw_hooks, Mapping):
        return False, None, None
    for event_name in events:
        blocks = raw_hooks.get(event_name)
        if not isinstance(blocks, list):
            continue
        for block in blocks:
            inner = block.get("hooks") if isinstance(block, Mapping) else None
            if not isinstance(inner, list):
                continue
            for item in inner:
                if (found := _is_owned_entry(item, runtime)) is not None:
                    return True, found[1], found[0]
    return False, None, None


def _merge_flat_hooks(
    existing: Mapping[str, Any],
    events: tuple[str, ...],
    entry: dict[str, Any],
    runtime: str,
    *,
    extra_top: Mapping[str, Any],
) -> dict[str, Any]:
    """Install or replace an Agent DLP entry inside flat per-event hook lists."""
    out = dict(existing)
    for key, value in extra_top.items():
        out.setdefault(key, value)
    raw_hooks = existing.get("hooks")
    hooks = dict(raw_hooks) if isinstance(raw_hooks, Mapping) else {}
    for event_name in events:
        current = hooks.get(event_name)
        preserved = [item for item in current if _is_owned_entry(item, runtime) is None] if isinstance(current, list) else []
        preserved.append(dict(entry))
        hooks[event_name] = preserved
    out["hooks"] = hooks
    return out


def _remove_flat_hooks(existing: Mapping[str, Any], events: tuple[str, ...], runtime: str) -> tuple[dict[str, Any], bool]:
    """Remove Agent DLP entries from flat per-event hook lists."""
    raw_hooks = existing.get("hooks")
    if not isinstance(raw_hooks, Mapping):
        return dict(existing), False
    hooks = dict(raw_hooks)
    changed = False
    for event_name in events:
        current = hooks.get(event_name)
        if not isinstance(current, list):
            continue
        filtered = [item for item in current if _is_owned_entry(item, runtime) is None]
        if filtered != current:
            changed = True
            if filtered:
                hooks[event_name] = filtered
            else:
                hooks.pop(event_name, None)
    if not changed:
        return dict(existing), False
    out = dict(existing)
    if hooks:
        out["hooks"] = hooks
    else:
        out.pop("hooks", None)
    return out, True


def _inspect_flat_hooks(
    settings: Mapping[str, Any], events: tuple[str, ...], runtime: str,
) -> tuple[bool, HookMode | None, str | None]:
    """Locate an installed Agent DLP entry inside flat per-event hook lists."""
    raw_hooks = settings.get("hooks")
    if not isinstance(raw_hooks, Mapping):
        return False, None, None
    for event_name in events:
        entries = raw_hooks.get(event_name)
        if not isinstance(entries, list):
            continue
        for item in entries:
            if (found := _is_owned_entry(item, runtime)) is not None:
                return True, found[1], found[0]
    return False, None, None


def _format_claude_codex_response(event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse:
    """Format a normalized decision into the Claude Code / Codex CLI hook JSON contract."""
    if decision.enforced_action == "allow":
        return WireResponse(0, "")
    reason = _reason_message(decision)
    if event is not None and event.event in (EventKind.USER_PROMPT_SUBMIT, EventKind.POST_TOOL_USE):
        payload: dict[str, Any] = {"decision": "block", "reason": reason}
    else:
        payload = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            },
        }
    stdout = json.dumps(payload, separators=(",", ":")) + "\n"
    if event is None:
        # The event is unknown, and exit code 2 blocks both a prompt and a tool call.
        return WireResponse(2, stdout, f"{reason}\n")
    return WireResponse(0, stdout)


class ClaudeCodeAdapter:
    """Qualified Claude Code runtime hook adapter."""

    runtime = "claude-code"
    _INSTALL_EVENTS = ("UserPromptSubmit", "PreToolUse")

    def capabilities(self) -> CapabilityManifest:
        return CapabilityManifest(
            runtime=self.runtime,
            display_name="Claude Code",
            qualification_tier="qualified",
            min_qualified_version="2.1.295",
            crash_fail_closed="supported",
            settings_relpath=(".claude", "settings.json"),
            events=(
                EventCapability(EventKind.SESSION_START, can_block=False, coverage="lifecycle"),
                EventCapability(EventKind.USER_PROMPT_SUBMIT, can_block=True, coverage="qualified_prompt"),
                EventCapability(EventKind.PRE_TOOL_USE, can_block=True, coverage="qualified_pre_tool"),
                EventCapability(EventKind.POST_TOOL_USE, can_block=True, coverage="qualified_post_tool"),
                EventCapability(EventKind.SESSION_END, can_block=False, coverage="lifecycle"),
            ),
        )

    def parse_event(self, payload: Mapping[str, Any]) -> NormalizedEvent:
        return _parse_standard_event(self.runtime, payload, _CLAUDE_CODEX_EVENTS)

    def format_response(self, event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse:
        return _format_claude_codex_response(event, decision)

    def sample_prompt_payload(self, prompt: str) -> dict[str, Any]:
        return {"hook_event_name": "UserPromptSubmit", "prompt": prompt}

    def merge_install_settings(
        self, existing: Mapping[str, Any], command_argv: Sequence[str], mode: HookMode,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "type": "command",
            "command": build_hook_command(command_argv, self.runtime, mode),
            "timeout": DEFAULT_HOOK_TIMEOUT_SECONDS,
        }
        if mode != HookMode.MONITOR:
            entry["onFailure"] = "block"
        return _merge_matcher_hooks(existing, self._INSTALL_EVENTS, entry, self.runtime)

    def remove_install_settings(self, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        return _remove_matcher_hooks(existing, self._INSTALL_EVENTS, self.runtime)

    def inspect_installed(self, settings: Mapping[str, Any]) -> tuple[bool, HookMode | None, str | None]:
        return _inspect_matcher_hooks(settings, self._INSTALL_EVENTS, self.runtime)


class CodexAdapter:
    """Qualified Codex CLI runtime hook adapter (crash/timeout fail-closed unverified)."""

    runtime = "codex"
    _INSTALL_EVENTS = ("UserPromptSubmit", "PreToolUse")

    def capabilities(self) -> CapabilityManifest:
        return CapabilityManifest(
            runtime=self.runtime,
            display_name="Codex CLI",
            qualification_tier="qualified",
            min_qualified_version="0.1.0",
            crash_fail_closed="unverified",
            settings_relpath=(".codex", "hooks.json"),
            events=(
                EventCapability(EventKind.SESSION_START, can_block=False, coverage="lifecycle"),
                EventCapability(EventKind.USER_PROMPT_SUBMIT, can_block=True, coverage="qualified_prompt"),
                EventCapability(EventKind.PRE_TOOL_USE, can_block=True, coverage="qualified_pre_tool"),
                EventCapability(EventKind.POST_TOOL_USE, can_block=True, coverage="qualified_post_tool"),
                EventCapability(EventKind.SESSION_END, can_block=False, coverage="lifecycle"),
            ),
        )

    def parse_event(self, payload: Mapping[str, Any]) -> NormalizedEvent:
        return _parse_standard_event(self.runtime, payload, _CLAUDE_CODEX_EVENTS)

    def format_response(self, event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse:
        return _format_claude_codex_response(event, decision)

    def sample_prompt_payload(self, prompt: str) -> dict[str, Any]:
        return {"hook_event_name": "UserPromptSubmit", "prompt": prompt}

    def merge_install_settings(
        self, existing: Mapping[str, Any], command_argv: Sequence[str], mode: HookMode,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "type": "command",
            "command": build_hook_command(command_argv, self.runtime, mode),
            "timeout": DEFAULT_HOOK_TIMEOUT_SECONDS,
        }
        return _merge_matcher_hooks(existing, self._INSTALL_EVENTS, entry, self.runtime)

    def remove_install_settings(self, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        return _remove_matcher_hooks(existing, self._INSTALL_EVENTS, self.runtime)

    def inspect_installed(self, settings: Mapping[str, Any]) -> tuple[bool, HookMode | None, str | None]:
        return _inspect_matcher_hooks(settings, self._INSTALL_EVENTS, self.runtime)


class GeminiCliAdapter:
    """Candidate Gemini CLI runtime hook adapter."""

    runtime = "gemini-cli"
    _INSTALL_EVENTS = ("BeforeAgent", "BeforeTool")

    def capabilities(self) -> CapabilityManifest:
        return CapabilityManifest(
            runtime=self.runtime,
            display_name="Gemini CLI",
            qualification_tier="candidate",
            min_qualified_version=None,
            crash_fail_closed="unverified",
            settings_relpath=(".gemini", "settings.json"),
            events=(
                EventCapability(EventKind.SESSION_START, can_block=False, coverage="lifecycle"),
                EventCapability(EventKind.USER_PROMPT_SUBMIT, can_block=True, coverage="candidate_prompt"),
                EventCapability(EventKind.PRE_TOOL_USE, can_block=True, coverage="candidate_pre_tool"),
                EventCapability(EventKind.POST_TOOL_USE, can_block=True, coverage="candidate_post_tool"),
                EventCapability(EventKind.SESSION_END, can_block=False, coverage="lifecycle"),
            ),
        )

    def parse_event(self, payload: Mapping[str, Any]) -> NormalizedEvent:
        return _parse_standard_event(self.runtime, payload, _GEMINI_EVENTS)

    def format_response(self, event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse:
        if decision.enforced_action == "allow":
            return WireResponse(0, "{}\n")
        payload = {"decision": "deny", "reason": _reason_message(decision)}
        return WireResponse(0, json.dumps(payload, separators=(",", ":")) + "\n")

    def sample_prompt_payload(self, prompt: str) -> dict[str, Any]:
        return {"hook_event_name": "BeforeAgent", "prompt": prompt}

    def merge_install_settings(
        self, existing: Mapping[str, Any], command_argv: Sequence[str], mode: HookMode,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "name": "agent-dlp",
            "type": "command",
            "command": build_hook_command(command_argv, self.runtime, mode),
            "timeout": DEFAULT_HOOK_TIMEOUT_SECONDS * 1000,
        }
        return _merge_matcher_hooks(existing, self._INSTALL_EVENTS, entry, self.runtime)

    def remove_install_settings(self, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        return _remove_matcher_hooks(existing, self._INSTALL_EVENTS, self.runtime)

    def inspect_installed(self, settings: Mapping[str, Any]) -> tuple[bool, HookMode | None, str | None]:
        return _inspect_matcher_hooks(settings, self._INSTALL_EVENTS, self.runtime)


class CursorAdapter:
    """Candidate Cursor runtime hook adapter."""

    runtime = "cursor"
    _INSTALL_EVENTS = ("beforeSubmitPrompt", "beforeShellExecution", "beforeReadFile", "beforeMCPExecution")

    def capabilities(self) -> CapabilityManifest:
        return CapabilityManifest(
            runtime=self.runtime,
            display_name="Cursor",
            qualification_tier="candidate",
            min_qualified_version=None,
            crash_fail_closed="unverified",
            settings_relpath=(".cursor", "hooks.json"),
            events=(
                EventCapability(EventKind.USER_PROMPT_SUBMIT, can_block=True, coverage="candidate_prompt"),
                EventCapability(EventKind.PRE_TOOL_USE, can_block=True, coverage="candidate_pre_tool"),
                EventCapability(EventKind.POST_TOOL_USE, can_block=False, coverage="diagnostic_only"),
                EventCapability(EventKind.SESSION_END, can_block=False, coverage="lifecycle"),
            ),
        )

    def parse_event(self, payload: Mapping[str, Any]) -> NormalizedEvent:
        return _parse_standard_event(self.runtime, payload, _CURSOR_EVENTS)

    def format_response(self, event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse:
        if decision.enforced_action == "allow":
            return WireResponse(0, "{}\n")
        payload = {"continue": False, "permission": "deny", "user_message": _reason_message(decision)}
        return WireResponse(0, json.dumps(payload, separators=(",", ":")) + "\n")

    def sample_prompt_payload(self, prompt: str) -> dict[str, Any]:
        return {"hook_event_name": "beforeSubmitPrompt", "prompt": prompt}

    def merge_install_settings(
        self, existing: Mapping[str, Any], command_argv: Sequence[str], mode: HookMode,
    ) -> dict[str, Any]:
        entry = {
            "command": build_hook_command(command_argv, self.runtime, mode),
            "timeout": DEFAULT_HOOK_TIMEOUT_SECONDS,
        }
        return _merge_flat_hooks(
            existing, self._INSTALL_EVENTS, entry, self.runtime, extra_top={"version": existing.get("version", 1)},
        )

    def remove_install_settings(self, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        return _remove_flat_hooks(existing, self._INSTALL_EVENTS, self.runtime)

    def inspect_installed(self, settings: Mapping[str, Any]) -> tuple[bool, HookMode | None, str | None]:
        return _inspect_flat_hooks(settings, self._INSTALL_EVENTS, self.runtime)


class OpenCodeAdapter:
    """Candidate OpenCode runtime hook adapter."""

    runtime = "opencode"
    _INSTALL_EVENTS = ("UserPromptSubmit", "tool.execute.before")

    def capabilities(self) -> CapabilityManifest:
        return CapabilityManifest(
            runtime=self.runtime,
            display_name="OpenCode",
            qualification_tier="candidate",
            min_qualified_version=None,
            crash_fail_closed="unverified",
            settings_relpath=(".config", "opencode", "agent-dlp-hooks.json"),
            events=(
                EventCapability(EventKind.SESSION_START, can_block=False, coverage="lifecycle"),
                EventCapability(EventKind.USER_PROMPT_SUBMIT, can_block=True, coverage="candidate_prompt"),
                EventCapability(EventKind.PRE_TOOL_USE, can_block=True, coverage="candidate_pre_tool"),
                EventCapability(EventKind.POST_TOOL_USE, can_block=True, coverage="candidate_post_tool"),
                EventCapability(EventKind.SESSION_END, can_block=False, coverage="lifecycle"),
            ),
        )

    def parse_event(self, payload: Mapping[str, Any]) -> NormalizedEvent:
        return _parse_standard_event(self.runtime, payload, _OPENCODE_EVENTS)

    def format_response(self, event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse:
        reason = None if decision.enforced_action == "allow" else _reason_message(decision)
        payload = {
            "schema_version": HOOK_SCHEMA_VERSION,
            "action": decision.enforced_action,
            "decision": decision.decision.value,
            "reason_code": decision.reason_code.value,
            "reason": reason,
        }
        return WireResponse(0, json.dumps(payload, separators=(",", ":")) + "\n")

    def sample_prompt_payload(self, prompt: str) -> dict[str, Any]:
        return {"hook_event_name": "UserPromptSubmit", "prompt": prompt}

    def merge_install_settings(
        self, existing: Mapping[str, Any], command_argv: Sequence[str], mode: HookMode,
    ) -> dict[str, Any]:
        entry = {
            "type": "command",
            "command": build_hook_command(command_argv, self.runtime, mode),
            "timeout": DEFAULT_HOOK_TIMEOUT_SECONDS,
        }
        return _merge_flat_hooks(
            existing, self._INSTALL_EVENTS, entry, self.runtime, extra_top={"schema_version": HOOK_SCHEMA_VERSION},
        )

    def remove_install_settings(self, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]:
        return _remove_flat_hooks(existing, self._INSTALL_EVENTS, self.runtime)

    def inspect_installed(self, settings: Mapping[str, Any]) -> tuple[bool, HookMode | None, str | None]:
        return _inspect_flat_hooks(settings, self._INSTALL_EVENTS, self.runtime)


@dataclass(frozen=True)
class HookRegistry:
    """Immutable registry of pluggable runtime hook adapters."""

    adapters: tuple[HookAdapter, ...] = ()

    def runtimes(self) -> tuple[str, ...]:
        """Return sorted registered runtime identifiers."""
        return tuple(sorted(adapter.runtime for adapter in self.adapters))

    def all(self) -> tuple[HookAdapter, ...]:
        """Return registered adapters sorted by runtime identifier."""
        return tuple(sorted(self.adapters, key=lambda adapter: adapter.runtime))

    def get(self, runtime: str) -> HookAdapter:
        """Look up a registered adapter by ``runtime`` name."""
        for adapter in self.adapters:
            if adapter.runtime == runtime:
                return adapter
        raise KeyError(f"Unknown hook runtime: {runtime}")

    def with_adapter(self, adapter: HookAdapter) -> "HookRegistry":
        """Return a new registry with ``adapter`` registered or replacing its runtime slot."""
        merged = {item.runtime: item for item in self.adapters}
        merged[adapter.runtime] = adapter
        return HookRegistry(tuple(merged[name] for name in sorted(merged)))


DEFAULT_HOOK_REGISTRY = HookRegistry((
    ClaudeCodeAdapter(),
    CodexAdapter(),
    CursorAdapter(),
    GeminiCliAdapter(),
    OpenCodeAdapter(),
))

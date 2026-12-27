"""Normalized contract, capability manifest, and adapter protocol for runtime DLP hooks."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, Protocol


HOOK_SCHEMA_VERSION = 1
MAX_EVENT_STDIN_BYTES = 8 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_DIAGNOSTIC_BYTES = 4096
DEFAULT_HOOK_TIMEOUT_SECONDS = 5

DENY_REASON_TEXT = "Agent DLP: restricted content or operation."
WITHHOLD_REASON_TEXT = "Agent DLP: tool result withheld by local policy."
ERROR_DENY_REASON_TEXT = "Agent DLP: check failed; blocked by enforce policy."


class HookMode(StrEnum):
    """Enforcement modes controlling whether hook findings block or only report."""

    MONITOR = "monitor"
    ENFORCE = "enforce"
    STRICT = "strict"


class EventKind(StrEnum):
    """Normalized runtime hook lifecycle event categories."""

    SESSION_START = "SessionStart"
    USER_PROMPT_SUBMIT = "UserPromptSubmit"
    PRE_TOOL_USE = "PreToolUse"
    POST_TOOL_USE = "PostToolUse"
    SESSION_END = "SessionEnd"
    UNSUPPORTED = "Unsupported"


class DecisionKind(StrEnum):
    """Internal DLP evaluation outcome for a hook event."""

    ALLOW = "allow"
    REDACT = "redact"
    DENY = "deny"
    INDETERMINATE = "indeterminate"
    UNSUPPORTED = "unsupported"


class ReasonCode(StrEnum):
    """Fixed, privacy-safe reason codes emitted with hook decisions."""

    NONE = "NONE"
    SENSITIVE_CONTENT = "SENSITIVE_CONTENT"
    POLICY_BLOCKED = "POLICY_BLOCKED"
    MEDIA_BLOCKED = "MEDIA_BLOCKED"
    RESTRICTED_PATH = "RESTRICTED_PATH"
    INVALID_EVENT = "INVALID_EVENT"
    INPUT_TOO_LARGE = "INPUT_TOO_LARGE"
    NESTING_TOO_DEEP = "NESTING_TOO_DEEP"
    UNSUPPORTED_EVENT = "UNSUPPORTED_EVENT"
    SCANNER_ERROR = "SCANNER_ERROR"
    POLICY_ERROR = "POLICY_ERROR"


@dataclass(frozen=True)
class EventCapability:
    """Per-event enforcement capability for a runtime hook adapter."""

    event: EventKind
    can_block: bool
    coverage: str = "qualified"


@dataclass(frozen=True)
class CapabilityManifest:
    """Declared runtime capability profile for status/doctor and strict-mode gating."""

    runtime: str
    display_name: str
    qualification_tier: Literal["qualified", "candidate"]
    min_qualified_version: str | None
    crash_fail_closed: Literal["supported", "unverified", "unsupported"]
    settings_relpath: tuple[str, ...]
    events: tuple[EventCapability, ...]
    install_supported: bool = True

    def supports_strict(self) -> bool:
        """Return whether this runtime verifies fail-closed crash/timeout enforcement."""
        return self.install_supported and self.qualification_tier == "qualified" and self.crash_fail_closed == "supported"

    def event_capability(self, event: EventKind) -> EventCapability | None:
        """Return the declared capability for ``event``, or ``None`` if unsupported."""
        for item in self.events:
            if item.event == event:
                return item
        return None

    def to_dict(self) -> dict[str, Any]:
        """Serialize capability metadata without filesystem paths or credentials."""
        return {
            "runtime": self.runtime,
            "display_name": self.display_name,
            "qualification_tier": self.qualification_tier,
            "min_qualified_version": self.min_qualified_version,
            "crash_fail_closed": self.crash_fail_closed,
            "install_supported": self.install_supported,
            "supports_strict": self.supports_strict(),
            "events": [
                {"event": item.event.value, "can_block": item.can_block, "coverage": item.coverage}
                for item in self.events
            ],
        }


@dataclass(frozen=True)
class NormalizedEvent:
    """Runtime-agnostic payload extracted from an incoming hook event."""

    runtime: str
    event: EventKind
    raw_event_name: str
    tool_name: str = ""
    texts: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    has_secret_field: bool = False
    secret_field_values: tuple[str, ...] = ()


@dataclass(frozen=True)
class NormalizedDecision:
    """Internal DLP hook decision prior to runtime-specific wire translation."""

    schema_version: int
    status: Literal["completed", "error"]
    decision: DecisionKind
    enforced_action: Literal["allow", "deny", "withhold"]
    mode: HookMode
    reason_code: ReasonCode
    categories: tuple[str, ...]
    coverage: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize safe decision fields without raw matches or excerpts."""
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "decision": self.decision.value,
            "enforced_action": self.enforced_action,
            "mode": self.mode.value,
            "reason_code": self.reason_code.value,
            "categories": list(self.categories),
            "coverage": self.coverage,
        }


@dataclass(frozen=True)
class WireResponse:
    """Formatted stdout, stderr, and exit code expected by the calling agent runtime."""

    exit_code: int
    stdout: str
    stderr: str = ""


class HookAdapter(Protocol):
    """Pluggable adapter translating between a runtime's hook protocol and normalized DLP."""

    runtime: str

    def capabilities(self) -> CapabilityManifest: ...

    def parse_event(self, payload: Mapping[str, Any]) -> NormalizedEvent: ...

    def format_response(self, event: NormalizedEvent | None, decision: NormalizedDecision) -> WireResponse: ...

    def sample_prompt_payload(self, prompt: str) -> dict[str, Any]: ...

    def merge_install_settings(
        self, existing: Mapping[str, Any], command_argv: Sequence[str], mode: HookMode,
    ) -> dict[str, Any]: ...

    def remove_install_settings(self, existing: Mapping[str, Any]) -> tuple[dict[str, Any], bool]: ...

    def inspect_installed(self, settings: Mapping[str, Any]) -> tuple[bool, HookMode | None, str | None]: ...

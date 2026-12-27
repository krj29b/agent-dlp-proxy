"""Pure policy decisions for simulated subscription events. No credential handling."""

from dataclasses import dataclass

from .schedule import Outcome

OVERRIDES = frozenset({
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "ANTHROPIC_CUSTOM_HEADERS",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_MANTLE", "apiKeyHelper", "fallbackModel",
})


@dataclass(frozen=True)
class Preflight:
    method: str
    authenticated: bool
    included_usage: bool
    paid_overages: bool | None
    isolated: bool
    overrides: frozenset[str] = frozenset()

    def ready(self) -> bool:
        return (self.method in {"oauth_token", "claude.ai"} and self.authenticated and self.included_usage
                and self.paid_overages is False and self.isolated and self.overrides.isdisjoint(OVERRIDES))


def interruption(http_status: int, *, quota_signal: bool = False, reset_epoch: int | None = None) -> Outcome:
    """Only numeric time and fixed reason codes may enter the checkpoint."""
    if http_status in (401, 402, 403):
        return Outcome("quota_paused", pause_reason="auth_or_billing")
    if http_status == 429 or quota_signal:
        return Outcome("quota_paused", pause_reason="quota",
                       reset_at=str(reset_epoch) if reset_epoch is not None else None)
    if http_status >= 500:
        return Outcome("infra_error")
    return Outcome("agent_error")

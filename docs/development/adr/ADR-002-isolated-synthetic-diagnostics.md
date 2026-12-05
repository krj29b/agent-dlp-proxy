# ADR-002: Read-Only `doctor` Preflight and Isolated Synthetic Protocol Diagnostics

- **Status:** Accepted (implemented in `0d96327`)
- **Date:** 2026-11-28
- **Related:** [System Architecture](../architecture.md#bounded-service-logs-and-telemetry) · [Threat Model](../../security/threat-model.md) · [diagnostics.py](../../../src/agent_dlp/diagnostics.py)

---

## Context

When a coding agent fails to communicate through `agent-dlp-proxy`, operators need to determine whether the fault is a missing runtime, invalid policy/config, port conflict, TLS/routing mismatch, or JSON/SSE restoration bug.

A naive diagnostic or "debug mode" that logs raw live agent traffic or inspects active sessions would violate core DLP privacy invariants (`INV-06`) by risking disclosure of real prompts, secrets, or provider credentials into local logs or bug reports.

## Decision

Implement diagnostics in `diagnostics.py` (`agent-dlp doctor`) as two strictly separated, privacy-preserving layers:

1. **Read-only preflight *(default `agent-dlp doctor`)*:** Checks runtime executables and imports for the selected mode, runtime configuration validity, DLP policy validity (`not_applicable` in `compression-only`), and port availability without mutating any running stack or state files.
2. **Opt-in isolated synthetic protocol probe (`agent-dlp doctor --protocol-probe`):** Spins up a completely isolated temporary loopback stack (ephemeral ports, temporary state/CA directories, and a local mock OpenAI Responses JSON + SSE provider) using a synthetic canary fixture (`PROBE_QUERY` / `PROBE_KEY`), verifies recognition, acceptance, forwarding, completion, and mode-appropriate restoration, and cleans up all temporary artifacts afterward.
3. **Sanitized diagnostic schema:** Emit only fixed stage/check IDs, `pass` / `fail` / `not_run` / `not_applicable` statuses, counts, and generic remediation strings — never raw request/response payloads, canary values, headers, or local secrets.
4. **Functional health in `status`:** Plain `status` reports `not_run` in protected modes. `status --protocol-probe` uses the same temporary fixture and reports its result separately from lifecycle readiness. In protected strict mode, the fixture verifies that an unregistered request receives a local 403 with zero upstream requests. The check uses the selected mode and route policy with a fixed route registry and fixture settings.

## Alternatives Considered

- **Live-traffic debug/trace mode on the active proxy:** High risk of persisting real user secrets, prompts, or bearer tokens into diagnostic logs; deferred as an explicit, strictly opt-in P2 design (`P2-06`) only if bounded redaction guarantees can be proven.
- **Probing the user's running stack in place:** Could interfere with active agent sessions, pollute session statistics (`dlp-stats.json`), or require real provider credentials and network access.

## Consequences

- **Positive:**
  - Works offline with zero real provider credentials, zero network calls, and zero interference with an already running stack.
  - Preserves `INV-06`: diagnostic output is safe to share in issue reports.
  - Classifies failures by pipeline stage (runtime, policy, route recognition, request acceptance, forwarding, JSON/SSE completion and restoration).
- **Trade-offs:**
  - Exercises a synthetic OpenAI Responses JSON/SSE fixture rather than live upstream providers or real agent binaries; live-provider quirks remain outside the offline probe's scope.

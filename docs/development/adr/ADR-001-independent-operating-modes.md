# ADR-001: Independent DLP and Compression Operating Modes

- **Status:** Accepted (implemented in `f5f7d2e`)
- **Date:** 2026-11-28
- **Related:** [System Architecture](../architecture.md#2-operating-modes-and-route-scope) · [Threat Model](../../security/threat-model.md) · [runtime_config.py](../../../src/agent_dlp/config.py)

---

## Context

Initially, `agent-dlp-proxy` always launched both `mitmdump` (DLP scanning) and the three Headroom compression backends (`8781`–`8783`) as a single coupled pipeline. That coupling made it difficult to:
- deploy or install DLP protection without the separate Python 3.11 `.headroom-venv` runtime;
- isolate whether a request/streaming failure originated in DLP scanning or in Headroom compression; and
- allow operators who explicitly want token compression without DLP to run Headroom through the same managed proxy lifecycle.

## Decision

Introduce three explicit, mutually exclusive operating modes in `runtime_config.Mode`:

1. **`combined` *(default)*:** Runs `mitmdump` with DLP enabled and Headroom backends (`8781`–`8783`), strictly preserving **DLP-before-compression** ordering (`mitmdump` sanitizes -> Headroom compresses -> provider).
2. **`dlp-only`:** Runs `mitmdump` with DLP enabled and **does not require or launch Headroom** (or `.headroom-venv` during installation). Sanitized requests are forwarded directly to the upstream provider over verified HTTPS (`prepare_origin`).
3. **`compression-only`:** Runs `mitmdump` as a format-validating router into Headroom with **DLP scanning and restoration disabled**.

Safety invariants enforced across all modes:
- **No silent downgrade:** A Headroom or scanner failure never falls back to another mode or unprotected forwarding; the stack stays in the selected mode and fails closed.
- **Explicit opt-in for unprotected operation:** `compression-only` must be selected explicitly (`--mode`, `DLP_MODE`, or `agent-dlp.toml`), is rejected by legacy `safe-*` wrappers, and is reported separately as `DLP disabled (unprotected)` in startup, launch, `config show`, `status`, and `stats` output.
- **Explicit restart to switch modes:** Because `mode` is part of `RuntimeConfig.fingerprint()`, an active stack rejects launches requesting a different mode until explicitly restarted.

## Alternatives Considered

- **Independent boolean toggles (`enable_dlp`, `enable_compression`)**: Allows a nonsensical `false`/`false` no-op proxy state and makes protection status harder to report unambiguously. A closed 3-value `Mode` enum keeps valid states explicit.
- **Automatic fallback from `combined` to `dlp-only` on Headroom failure**: Risks silently changing runtime behavior and hiding backend outages; explicit mode selection with fail-closed error handling is safer and easier to diagnose.

## Consequences

- **Positive:**
  - Operators can install and run `dlp-only` with zero Headroom dependency (`./install.sh --mode dlp-only`).
  - Troubleshooting can isolate DLP (`dlp-only`) vs compression (`compression-only`) cleanly on the same mapped routes.
  - Protection state is reported distinctly from lifecycle readiness in both human and JSON status output.
- **Trade-offs:**
  - Switching modes requires draining active agent sessions and running `agent-dlp restart` (no hot-swap).
  - Full-stack integration tests and qualification matrices must cover all three modes.

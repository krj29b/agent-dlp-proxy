# ADR-003: Typed `RouteRegistry` Dependency Injection and Declarative TOML Route Packs

- **Status:** Accepted (Phase 1 implemented in `98db820`)
- **Date:** 2026-11-28
- **Related:** [System Architecture](../architecture.md#2-operating-modes-and-route-scope) · [Threat Model](../../security/threat-model.md) · [route_registry.py](../../../src/agent_dlp/proxy/routes.py)

---

## Context

Previously, provider routing and CLI agent allowlists were coupled across four modules (`ENDPOINTS` in `dlp_headroom_addon.py`, `--allow-hosts` and Headroom origins in `stack.py`, `AGENTS` in `agent_dlp.py`, and provider SSE parsers in `dlp/sse.py`).

Two requirements conflicted under that hardcoded model:
1. The core repository must remain narrowly scoped to documented, commercial API-key endpoints (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`) and default agents (`codex`, `claude`).
2. Operators still need a safe way to route internal LLM gateways, OpenAI-/Anthropic-compatible third-party providers (e.g., DeepSeek, Mistral, Qwen, GLM), or local test routes without forking or patching core source files.

## Decision

1. **Typed, immutable DI boundary (`route_registry.py`)**: Consolidate provider routes and allowed CLI agents into frozen value objects (`RouteSpec`, `AgentSpec`, `RouteRegistry`) using only the Python 3.12+ standard library, and inject `RouteRegistry` explicitly into `DLP`, `stack`, and `agent_dlp` (defaulting to `DEFAULT_ROUTES`).
2. **External declarative TOML route packs**: Allow operators to extend routes and agents explicitly via `paths.routes_files` (`agent-dlp.toml`) or `DLP_ROUTES_FILES` / `--routes-files`. Packs are schema-versioned (`schema_version = 1`) and strictly validated at startup (DNS hostnames only, no IP literals or `localhost`, HTTPS port 443 origins, regex safety checks, bounded route/agent counts).
3. **Cross-process propagation & config drift detection**: `RuntimeConfig` resolves packs once in the parent process, serializes the normalized `RouteRegistry` into `_AGENT_DLP_RUNTIME_SNAPSHOT` for child `mitmdump` processes, and includes it in `RuntimeConfig.fingerprint()` so route changes trigger `CONFIG_MISMATCH` detection.
4. **OpenAI-/Anthropic-compatible path rewriting & reasoning SSE**: Support optional `headroom_path` rewriting in `combined` mode (while stripping any client-supplied `x-headroom-base-url` / `x-headroom-original-path` headers in `prepare_origin()`), and restore `reasoning_content` / `reasoning` streaming deltas in `dlp/sse.py`.
5. **Defer Python code plugins**: Do not load arbitrary third-party Python route plugins unless a concrete provider requires wire/SSE framing that `dlp/sse.py` cannot support declaratively.
6. **Explicit priority and request-time ambiguity checks**: Built-in routes and entries without a priority use zero. The highest matching priority wins. Tied definitions must agree on forwarding and label settings or the proxy returns HTTP 503. See [Route precedence](../../reference/configuration.md#route-precedence) for the selection rules and local diagnostic.

## Alternatives Considered

- **Hardcoding additional providers or consumer OAuth routes in core**: Violates provider-compliance scope (`STAB-06`) and expands maintenance surface for non-commercial or unstable endpoints.
- **Python `importlib.metadata` / dynamic code plugins first**: Introduces arbitrary code execution into the proxy's trusted computing base (which holds plaintext prompts, detected secrets, and the interception CA private key) and complicates cross-process serialization between CLI, `mitmdump`, and Headroom.

## Consequences

- **Positive:**
  - Zero arbitrary code execution enters the proxy TCB; stdlib-only core startup remains instant.
  - Invalid, missing, or SSRF-prone route packs fail closed before protected readiness (`INV-02`), and linear-time path pattern rules plus a 2,048-character match limit prevent ReDoS on hot request paths (`INV-08`). An earlier single-level repetition heuristic missed nested groups and quantified alternation and was replaced.
  - Unit and integration tests can inject isolated `RouteRegistry` fixtures without mutating module globals.
- **Trade-offs / Deferred:**
  - Providers with non-standard JSON/SSE envelopes not yet supported by `dlp/sse.py` still require a core parser addition (or a future opt-in Phase 2 plugin protocol).
  - External route packs are operator-owned; routing restricted or non-standard provider endpoints remains subject to the provider's terms and server-side enforcement.

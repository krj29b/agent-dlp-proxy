# ADR-006: Launcher-Session Vault Isolation and Multi-Scope Resource Budgets

- **Status:** Accepted (amends vault scoping in [ADR-005](ADR-005-deterministic-session-placeholders.md))
- **Date:** 2026-12-20
- **Related:** [ADR-005](ADR-005-deterministic-session-placeholders.md) · [System Architecture](../architecture.md) · [Threat Model](../../security/threat-model.md) · [proxy/session.py](../../../src/agent_dlp/proxy/session.py) · [dlp/engine.py](../../../src/agent_dlp/dlp/engine.py) · [proxy/addon.py](../../../src/agent_dlp/proxy/addon.py) · [config.py](../../../src/agent_dlp/config.py)

---

## Context

[ADR-005](ADR-005-deterministic-session-placeholders.md) introduced ephemeral-keyed deterministic placeholders (`SessionVault`) to preserve multi-turn stateful protocol restoration and prompt-cache prefix stability. Under ADR-005's original scoping decision, a single stack-wide `SessionVault` served all flows routed through the running `Scanner` instance.

When multiple coding-agent runs or unrelated local clients share one running loopback proxy stack, a stack-wide vault creates two risks:

1. **Cross-session restoration and correlation:** A placeholder minted in Agent Run A shares the same HMAC key and committed restoration table as Agent Run B, allowing an unrelated client or concurrent session on the same loopback port to observe identical placeholder tags or restore mappings committed by another session.
2. **Retention beyond session lifetime:** Mappings from a finished agent run remain resident in RAM until the entire stack stops or LRU eviction removes them.

To strengthen `INV-04` (local, authorized, session-scoped restoration) and `INV-08` (bounded state and timely cleanup) without breaking multi-turn stateful protocols or legacy setups, vault scoping was upgraded to isolate each `agent-dlp run` launcher session by default.

## Decision

Amend [ADR-005](ADR-005-deterministic-session-placeholders.md) to replace the stack-wide default vault with launcher-session-scoped vaults (`proxy.vault_scope = "session"`), while keeping ADR-005's deterministic 96-bit HMAC placeholder format, deferred commit, single-pass `PRIO_LITERAL` guard, and per-flow cleanup intact:

1. **Launcher-session authentication (`proxy/session.py`, `cli.py`, `proxy/addon.py`):**
   - `agent-dlp run` calls `create_session(config.state_dir)` before spawning the child agent, generating a 128-bit hex `scope_id` (`SCOPE_ID_RE = ^[0-9a-f]{32}$`) and a random bearer token.
   - Each session directory is anchored by a versioned private ownership marker (`.agent-dlp-sessions.json`, `kind = "agent_dlp_session_registry"`, `schema_version = 2`, `registry_id`).
   - Only the SHA-256 hash (`token_hash`), `scope_id`, `registry_id`, `kind`, `schema_version`, launcher `pid`, and process creation timestamp (`created`) are written atomically to `<state_dir>/sessions/<scope_id>.json` (never the raw token). Both authentication and deletion/bulk cleanup share the same record validator, rejecting symlinks, Windows reparse points, oversized files, schema mismatches, filename/scope mismatches, and foreign `registry_id` values. On POSIX, `0700` directory and `0600` file permissions plus `O_NOFOLLOW` descriptor checks are enforced.
   - Owner liveness checks compare PID plus `psutil.Process(pid).create_time()` and exclude zombies (matching `stack/health.py`). Confirmed dead or PID-reused owners are retired from both disk and memory. Temporary lookup errors (`AccessDenied`/`OSError`) are classified `UNVERIFIABLE`: access to historical mappings is immediately withheld while the disk record is preserved; repeated failures retire the in-memory vault after a bounded retry/time limit (`UNVERIFIED_RETRY_LIMIT = 3`, `UNVERIFIED_RETIRE_SECONDS = 15.0`). Periodic owner checks run in bounded round-robin batches (`OWNER_CHECK_INTERVAL_SECONDS = 1.0`, `MAX_OWNER_CHECKS_PER_SWEEP = 32`) on the existing sweep timer, never per SSE chunk.
   - The launcher passes HTTP Basic proxy credentials (`http://dlp-<scope_id>:<token>@127.0.0.1:<port>`) to the child process.
   - On `CONNECT`, `DLP.http_connect()` pops the `Proxy-Authorization` header (ensuring credentials are never forwarded upstream), validates it via `verify_proxy_authorization()` using constant-time `hmac.compare_digest()`, and binds `conn_id -> scope_id` in `_conn_scopes`.
2. **Default session-scoped vaults (`VaultScope.SESSION`):**
   - `proxy.vault_scope` defaults to `"session"` (`config.py`, `DLP_VAULT_SCOPE`).
   - Each authenticated `scope_id` receives its own `SessionVault` inside `Scanner._vaults` with an independent ephemeral 256-bit CSPRNG HMAC key. Identical sensitive values across two concurrent sessions produce distinct placeholders and cannot restore across scope boundaries.
   - All requests from the same launcher session (including subagent processes inheriting `HTTPS_PROXY` and stateful delta turns with zero new redactions) share that session's `SessionVault`.
3. **Explicit shared compatibility mode (`VaultScope.SHARED`):**
   - Operators running clients outside `agent-dlp run` that cannot supply launcher-managed `Proxy-Authorization` credentials may explicitly opt into `proxy.vault_scope = "shared"` (or `DLP_VAULT_SCOPE=shared`).
   - In `shared` mode, `_resolve_flow_scope()` resolves all flows to `DEFAULT_SCOPE` (`Scanner.vault`), preserving ADR-005's original stack-wide behavior.
4. **Unauthenticated flow isolation:**
   - In `session` mode, requests arriving without valid `Proxy-Authorization` credentials (or after their session record has been deleted) resolve to `scope = None`.
   - `Scanner._resolve_vault(None)` allocates a throwaway ephemeral `SessionVault` for that flow only. `commit_mappings(..., scope=None)` is a no-op, and `restoration_snapshot(..., scope=None)` returns only the flow's own `mappings[flow.id]` snapshot. Unauthenticated flows can neither read from nor write to any committed session vault.
5. **Session deletion and cleanup:**
   - When the launched agent exits, `agent-dlp run` calls `delete_session(config.state_dir, scope_id)` in its `finally` block to remove `<state_dir>/sessions/<scope_id>.json`.
   - The addon checks the current session on protected request entry, before committing mappings and on disconnect. A missing record causes immediate vault retirement via `Scanner.delete_scope`. Subsequent requests on the revoked binding use ephemeral mappings.
   - Buffered responses recheck before taking a snapshot and before replacing the body. Streaming responses check at headers and on each chunk. Revocation fails closed even when a per-flow copy survives vault deletion. Bytes already delivered cannot be recalled.
   - The first authenticated protected request starts one event-loop timer. It sweeps unrelated vaults after 500 ms and rearms after each sweep, including while idle. Cleanup can take longer by the sweep duration and event-loop delay. New requests never postpone the timer. Shutdown and reinitialization cancel it.
   - Stack startup rotates the session registry via `prepare_session_registry(state_dir)`, retiring owned records from any prior owned marker, preserving unknown or legacy files untouched, and writing a fresh `registry_id` so stale or legacy v1 records can never authorize the new stack. `processes.json` records `session_registry = {state_dir, registry_id}`, and stack shutdown retires only that bound registry (`clear_sessions` never speculatively cleans an unowned `config.state_dir` or legacy process record lacking `session_registry`). `DLP.done()` calls `Scanner.clear_vault()` and clears all active flow/connection scope tables and capacity budgets.
6. **Resource limits across scopes (`dlp/engine.py`, `proxy/addon.py`):**
   - Active scopes are bounded to `MAX_VAULT_SCOPES = 256` (LRU eviction of the least-recently-used scope vault).
   - Each scope vault is bounded to `MAX_SESSION_MAPPINGS = 16,384` entries and `MAX_SCOPE_VAULT_BYTES = 16 MiB`.
   - Aggregate retained vault data across all scopes is bounded to `MAX_TOTAL_VAULT_BYTES = 64 MiB` with cross-scope LRU eviction (`Scanner._enforce_total_vault_budget()`).
   - Per-request and transport bounds remain in force: `MAX_MAPPINGS = 8,192` mappings, `MAX_ORIGINAL_BYTES = 256 KiB` per masked value, `MAX_REQUEST_MAPPING_BYTES = 4 MiB` per request, `32 MiB` aggregate in-flight `mappings[flow.id]`, and `32 MiB` aggregate active restoration snapshots.

## Relationship to ADR-005

[ADR-005](ADR-005-deterministic-session-placeholders.md) remains preserved as historical context and continues to govern:

- Ephemeral 256-bit HMAC-SHA256 deterministic 96-bit placeholder derivation (`[REDACTED_<KIND>_<29d>]`).
- Deferred vault commit after serialization, size limits, and forwarding preparation succeed.
- Cached restoration snapshot reuse (`SessionVault.snapshot()`).
- Single-pass `PRIO_LITERAL = 100` literal-oracle isolation and `INV-08` per-flow cleanup.

This ADR amends only ADR-005's vault-scoping choice (replacing Alternative 1's stack-wide default with authenticated launcher-session vaults while retaining stack-wide scoping as explicit `vault_scope = "shared"` compatibility mode).

## Consequences

- **Positive:**
  - Enforces cryptographic and storage isolation between concurrent coding-agent runs sharing one proxy stack, preventing cross-session restoration and placeholder correlation.
  - Bounds memory across multi-session workloads via per-scope (`16 MiB` / `16,384` entries), scope-count (`256`), and aggregate (`64 MiB`) budgets, and releases session vaults promptly when an agent exits.
  - Fails closed for unauthenticated local traffic by isolating it to ephemeral single-flow restoration only.
- **Trade-offs:**
  - Clients connecting directly to the proxy without `agent-dlp run` do not get multi-turn vault persistence in default `session` mode and must either launch via `agent-dlp run` or explicitly configure `vault_scope = "shared"`.
  - Session revocation checks inspect `<state_dir>/sessions/` on the local filesystem; housekeeping overhead at high active-scope counts should be monitored and benchmarked independently.

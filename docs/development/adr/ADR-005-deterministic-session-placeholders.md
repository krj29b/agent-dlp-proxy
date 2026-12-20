# ADR-005: Deterministic Session-Scoped DLP Placeholders

- **Status:** Accepted — vault scoping amended by [ADR-006](ADR-006-session-scoped-vault-isolation.md) (implemented on `feat/deterministic-session-placeholders`)
- **Date:** 2026-12-02 (amended 2026-12-20)
- **Related:** [ADR-006](ADR-006-session-scoped-vault-isolation.md) · [System Architecture](../architecture.md) · [Threat Model](../../security/threat-model.md) · [P0 Requirements](../../qualification/p0-requirements.md) · [dlp/engine.py](../../../src/agent_dlp/dlp/engine.py) · [dlp/sse.py](../../../src/agent_dlp/dlp/sse.py) · [dlp_headroom_addon.py](../../../src/agent_dlp/proxy/addon.py)

> **Amendment note ([ADR-006](ADR-006-session-scoped-vault-isolation.md)):** Deterministic HMAC placeholder derivation, deferred commit, cached snapshots, single-pass `PRIO_LITERAL` isolation, and per-flow cleanup remain in effect. Vault scoping was amended to default to authenticated launcher-session isolation (`proxy.vault_scope = "session"`), with stack-wide scoping retained as an explicit compatibility option (`proxy.vault_scope = "shared"`). This document is preserved below as historical context.

---

## Context

During multi-turn `agent-dlp run claude` operation, a placeholder minted in an earlier request failed to remap on a later turn and leaked verbatim (`[REDACTED_PROJECT_...]`) into edited file text. Two coupled assumptions in the original per-request design caused this failure and degraded prompt-cache efficiency:

1. **Per-request random prefixes (`dlp/engine.py`):** `Scanner.sanitize()` generated a fresh `secrets.randbits(96)` prefix on every HTTP request, assigning a different placeholder to identical sensitive strings on each turn and invalidating provider prompt-cache prefixes on full-history requests.
2. **Single-flow mapping lifetime (`dlp_headroom_addon.py`, `dlp/sse.py`):** `DLP.mappings[flow.id]` was popped and cleared as soon as its single HTTP response ended, and responses whose request had zero new redactions (`mapping == {}`) skipped buffered restoration altogether.

Modern coding-agent and provider protocols routinely retain earlier turns server-side or inside compression stores without re-submitting raw plaintext through `Scanner.sanitize()`:

- **Claude Code (`anthropic-beta: message-threads-2026-08-12`):** Sends full context on Turn 1 and delta messages (`in_msg_count=1`) on subsequent turns while Anthropic retains prior turns and their Turn-1 placeholders server-side. When a later turn edits code referencing a Turn-1 `[REDACTED_PROJECT_...]` placeholder and the Turn-N request itself contains zero new redactions, the Turn-N restorer had no mapping for Turn 1's placeholder.
- **OpenAI Responses (`codex`):** Chains server-side state via `previous_response_id` / `conversation_id` (and `/v1/responses/compact`).
- **Opaque reasoning (`redacted_thinking`, `encrypted_content`) and Headroom `CCR`:** Carry prior-turn placeholders across requests without re-sending the underlying plaintext.

## Decision

Replace per-request random placeholder generation with an ephemeral-keyed, session-scoped deterministic placeholder vault (`SessionVault`) scoped to the running `Scanner` instance, while preserving per-request counting, single-pass literal-oracle isolation, and per-flow response cleanup:

1. **Ephemeral 256-bit CSPRNG HMAC key and 96-bit tags (`dlp/engine.py`):**
   - `SessionVault.__init__()` generates an in-memory 256-bit key `_hmac_key = secrets.token_bytes(32)` (never persisted to disk and rotated on every `agent-dlp stop` / `restart`).
   - `_derive_placeholder(key, kind, original, counter)` computes `hmac.digest(key, f"{kind}\0{counter}\0{original}".encode(), "sha256")[:_HMAC_BYTES]` with `_HMAC_BYTES = 12` (96-bit tag) and formats `[REDACTED_{kind}_{tag:029d}]`, preserving exact compatibility with `TOKEN` in `dlp/types.py`.
   - `SessionVault.resolve(kind, original, local_reverse)` checks existing committed `_by_value` entries first and otherwise uses deterministic linear collision probing (`counter = 0, 1, ...`) against both committed `_by_placeholder` and in-flight per-request `local_reverse` to guarantee strict injectivity.
2. **Bounded bidirectional LRU and cached restoration snapshot (`SessionVault`):**
   - `SessionVault` maintains bidirectional `_by_placeholder` (`OrderedDict`) and `_by_value` dictionaries under a lock, bounded at `MAX_SESSION_MAPPINGS = 16384`.
   - `SessionVault.snapshot(extra=None)` returns `(mapping_dict, sorted_keys, max_key_len)` from a cached `_snapshot_cache` tuple that is invalidated only when vault membership changes (insert, update, eviction, or `clear()`), not on MRU promotion or snapshot reads. `SSE(..., sorted_keys=..., max_key_len=...)` in `dlp/sse.py` reuses the pre-sorted keys in $O(1)$ whenever `extra` adds no unseen keys.
3. **Separation of per-request `mapping` from session restoration & deferred commit (`dlp/engine.py`, `dlp_headroom_addon.py`):**
   - `Scanner.sanitize(payload, *, commit=True)` retains the `MAX_MAPPINGS = 8192` per-request limit and returns only the request's `mapping`, keeping `DLPStats` per-request redaction counts and benchmark baselines unchanged.
   - `_scan_request()` calls `_scan_uncommitted()` (`sanitize_request(..., commit=False)`), and `DLP._protect()` commits mappings via `scanner.commit_mappings(mapping)` only after `dump()`, `MAX_BODY` (`413`), and `self.forward()` preparation succeed (preventing cancelled, `413`, or `422` requests from inserting into or evicting `SessionVault`). Startup warmup in `DLP.running()` also scans with `commit=False` and calls `scanner.clear_vault()`.
   - `DLP.responseheaders()` and `DLP._restore_flow_response()` (via `DLP.response()`) build per-response copies from `DLP._restoration_snapshot(self.mappings[flow.id])` even when `flow_mapping == {}`.
4. **Single-pass `PRIO_LITERAL = 100` literal-oracle guard:**
   - Existing `[REDACTED_...]` tokens in untrusted client input are tagged `LITERAL` (`PRIO_LITERAL = 100`) in `Scanner._detect()` and masked outbound as `P2 = [REDACTED_LITERAL_<tag_P1>]` (`P2 -> P1`).
   - Because `restore()` and `restore_json()` (`dlp/sse.py`) perform a single non-recursive substitution pass per leaf string, an echoed `P2` restores strictly to literal `P1` and never dereferences `SessionVault` to any underlying secret.
5. **Refined `INV-04` scoping and `INV-08` per-flow cleanup:**
   - `INV-04` guarantees local, session-scoped (`SessionVault`, RAM-only), literal-oracle-isolated restoration across stateful turns within a running stack instance.
   - `INV-08` per-flow cleanup remains unchanged: `DLP.mappings[flow.id]` and per-response `SSE` / buffered snapshot `mapping` copies are popped and cleared on every response completion, cancellation, or error (`DLP._protect()`, `DLP.response()`, `DLP.error()`, `_clear_stream_mapping()`).

## Alternatives Considered

| Scoping Option | Multi-Turn `message-threads` / `previous_response_id` | Auxiliary / Subagent / `claude --resume` / Headroom `CCR` | Prompt-Cache Prefix Reuse | Cross-Session Guess Resistance | Decision |
| --- | --- | --- | --- | --- | --- |
| **1. Stack-instance (`Scanner`) in-memory HMAC vault** | Works across all turns (including 0-redaction delta turns) | Works with zero brittle header/body heuristics | 100% across turns and auxiliary calls | $2^{-96}$ HMAC tag + `PRIO_LITERAL` single-pass guard | **Selected** (single-user loopback proxy) |
| **2. Header/body session-ID partitioned vaults** | Breaks on OpenAI `previous_response_id` (no shared ID on Turn 1; ID rotates every turn) | Breaks when auxiliary/subagent calls omit or rotate session headers or hit shared Headroom `CCR` | Partial (misses across subagents) | Partitioned + $2^{-96}$ HMAC | **Rejected** (brittle across protocols) |
| **3. Disk-persisted vault across stack restarts** | Works across `agent-dlp restart` | Works | 100% | Violates `INV-06` (persists sensitive values/mappings on disk) | **Rejected** (`INV-06` violation) |
| **4. Unkeyed deterministic SHA-256 hashes** | Works if paired with vault | Works | 100% | Vulnerable to offline rainbow-table correlation of low-entropy PII or project names | **Rejected** (correlation risk) |

## Consequences

- **Positive:**
  - Restores placeholders reliably across multi-turn stateful protocols (`message-threads-2026-08-12`, `previous_response_id`, `conversation_id`, opaque reasoning blocks, and Headroom `CCR`), including turns with zero new redactions.
  - Preserves 100% prompt-cache prefix stability for repeated sensitive tokens across requests and subagent calls within the active stack session.
  - Keeps vault memory bounded (`MAX_SESSION_MAPPINGS = 16384` LRU in RAM only), isolates rejected/cancelled requests from vault state, and maintains $O(1)$ SSE startup snapshot reuse.
- **Trade-offs:**
  - Stopping or restarting the stack (`agent-dlp stop` / `restart`) rotates the in-memory `_hmac_key` and clears `SessionVault`; active stateful agent sessions should be finished before restarting the stack.
  - If more than `MAX_SESSION_MAPPINGS = 16384` distinct `(kind, original)` values are committed during a single stack lifetime, oldest LRU entries are evicted and cannot be restored if echoed on later turns.

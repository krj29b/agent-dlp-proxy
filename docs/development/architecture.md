# System Architecture

`agent-dlp-proxy` is a local, loopback-only DLP and token-compression proxy for CLI coding agents (`codex`, `claude`, `opencode`). Its core invariant is **DLP-before-compression**: sensitive values in supported HTTPS JSON requests are replaced with ephemeral-keyed, session-scoped deterministic placeholders inside `mitmdump` (within the running `Scanner` process) before the request ever reaches Headroom or an upstream model provider, and restored locally on the way back.

For security assumptions and verified invariant evidence, see [threat-model.md](../security/threat-model.md) and [p0-requirements.md](../qualification/p0-requirements.md).

---

## 1. System Topology and Trust Boundaries

All proxy and compression services bind to `127.0.0.1`. The agent trusts a locally generated CA bundle (`ca-bundle.pem` = `certifi` roots + local mitmproxy CA) so `mitmdump` can inspect mapped HTTPS endpoints while leaving unmapped hosts untouched via `--allow-hosts`.

```mermaid
flowchart LR
    subgraph Local["Local Trust Boundary (127.0.0.1)"]
        Agent["Coding Agent CLI (codex / claude / opencode)"]
        CA["Local CA Bundle (ca-bundle.pem)"]
        subgraph Mitm["mitmdump :8080 (.venvs/runtime, Python 3.12)"]
            Addon["DLP Addon (proxy/addon.py)"]
            Routes["RouteRegistry (proxy/routes.py)"]
            Scanner["Scanner Layers 1-3 (dlp/)"]
            SSE["JSON / SSE Restorer (dlp/sse.py)"]
            Stats["DLPStats (logs/dlp-stats.json)"]
        end
        subgraph Headroom["Headroom Backends (.venvs/headroom, Python 3.12)"]
            HAnth["Anthropic :8781"]
            HOpen["OpenAI :8782"]
            HGoog["Google :8783"]
        end
    end

    subgraph Upstream["External Provider APIs (HTTPS :443)"]
        Anth["api.anthropic.com"]
        Open["api.openai.com"]
        Goog["generativelanguage.googleapis.com"]
    end

    Agent -->|"HTTPS POST via HTTP_PROXY"| Addon
    CA -.->|"TLS trust"| Agent
    Addon --> Routes
    Addon -->|"Sanitize request"| Scanner
    Addon -.->|"Counts & metadata only"| Stats
    Addon -->|"combined / compression-only"| HAnth
    Addon -->|"combined / compression-only"| HOpen
    Addon -->|"combined / compression-only"| HGoog
    Addon -->|"dlp-only (verified HTTPS)"| Anth
    Addon -->|"dlp-only (verified HTTPS)"| Open
    Addon -->|"dlp-only (verified HTTPS)"| Goog
    HAnth -->|"Compressed HTTPS"| Anth
    HOpen -->|"Compressed HTTPS"| Open
    HGoog -->|"Compressed HTTPS"| Goog
    Addon -->|"Restore placeholders"| SSE
    SSE -->|"Restored JSON / SSE"| Agent
```

### Runtime isolation

| Environment | Python | Purpose |
| --- | --- | --- |
| `.venvs/runtime` | 3.12+ | `agent-dlp` CLI, `src/agent_dlp/stack/`, `mitmdump`, and stdlib-only `dlp/` scanner (`constraints/dlp.txt`). |
| `.venvs/headroom` | 3.12 | Isolated Headroom compression proxy services on `:8781`–`:8783` (`constraints/headroom.txt`). |
| `.venvs/quality` | 3.12+ | Development and pre-commit checks (`scripts/quality_gate.py`, Ruff, Pyright, Radon, unref, coverage, import/link checks; see [ADR-004](adr/ADR-004-quality-gate-tier1.md)). |

---

## 2. Operating Modes and Route Scope

Runtime modes are defined in [config.py](../../src/agent_dlp/config.py) (`Mode`; see [ADR-001](adr/ADR-001-independent-operating-modes.md)):

| Mode | DLP Scanning & Restoration | Headroom Compression | Upstream Transport |
| --- | --- | --- | --- |
| `combined` *(default)* | Enabled | Enabled (`:8781`–`:8783`) | `mitmdump` -> loopback Headroom -> HTTPS provider |
| `dlp-only` | Enabled | Disabled (not started) | `mitmdump` -> verified HTTPS provider directly |
| `compression-only` | **Disabled (unprotected)** | Enabled (`:8781`–`:8783`) | `mitmdump` -> loopback Headroom -> HTTPS provider |

### Built-in routes and external route packs

[proxy/routes.py](../../src/agent_dlp/proxy/routes.py) (`DEFAULT_ROUTES`) is the single source of truth for default intercepted hosts, path patterns, and allowlisted agents (`codex`, `claude`, `opencode`):

| Host | Path Pattern | Backend | Label Mode |
| --- | --- | --- | --- |
| `api.anthropic.com` | `/v1/messages(?:/count_tokens)?` | `anthropic` (`:8781`) | `exact` |
| `api.openai.com` | `/v1/(?:chat/completions\|responses(?:/compact)?)` | `openai` (`:8782`) | `exact` |
| `generativelanguage.googleapis.com` | `/v1(?:beta)?/models/[A-Za-z0-9_.-]+:(?:streamGenerateContent\|generateContent\|countTokens)` | `google` (`:8783`) | `gemini_model` |

Operators can extend routes and agent names via declarative TOML route packs (`paths.routes_files` / `DLP_ROUTES_FILES`). Route packs are validated at startup (DNS hostnames only, no IPs or `localhost`, HTTPS port 443 origins, regex safety checks, max 64 routes / 32 agents). Invalid packs prevent stack readiness. See [ADR-003](adr/ADR-003-route-registry-di.md) for the design rationale.

---

## 3. DLP Scanning Engine (`dlp/`)

Default scanning runs strictly on the Python 3.12+ standard library for instant startup and zero ML dependencies.

1. **JSON walker (`dlp/engine.py`)**: Recursively traverses request JSON string values, including `tools`, `function_call`, `reasoning`, `client_metadata`, and nested tool payloads. It skips only known scalar protocol-metadata leaf fields at explicit envelope/schema positions (never skipping nested `dict`/`list` subtrees or user payload keys inside tool inputs/outputs). Nonempty string values under credential names (`is_secret_key()` in `dlp/secrets.py`, e.g., `password`, `api_key`, `accessToken`, `db_password`, `client_secret`, `authorization`) are masked in full. Lists and nested objects in payloads inherit the credential key, except for descriptive fields such as `type`, `description`, and `label`. `dlp/known.py` then masks distinctive credentials that the session has already masked elsewhere. On inbound responses, `restore_json()` (`dlp/sse.py`) traverses all JSON strings across every key to restore active session placeholders from the per-response restoration snapshot.
2. **Detection layers (single-pass span resolution)**:
   - **Literal guard**: Existing `[REDACTED_...]` tokens in user text are tagged `LITERAL` (`PRIO_LITERAL`) so they are never confused with synthetic placeholders.
   - **Layer 1 (`dlp/secrets.py`)**: Deterministic secret patterns (API keys, tokens, PEM blocks, credentials).
   - **Layer 2 (`dlp/pii.py`)**: Structured PII detectors (emails, IPs, IBAN/PESEL/cards, phone numbers, etc.).
   - **Layer 3 (`dlp/policy.py`)**: User policy (`dlp-policy.toml`) deny patterns, deny domains, and allowlisted terms.
   - **Layer 4 (`dlp/prose.py`)**: Optional prose NER, excluded from the initial qualified release (`STAB-04`).
3. **Offset-only cache**: `Scanner.sanitize_cache` is an LRU (`MAX_CACHE = 1024`) keyed by SHA-256 digest of input text, storing only `(start, end, kind)` tuples — never raw secret values.
4. **Session-scoped deterministic placeholders & bounded vault**: In the default `vault_scope = "session"` mode, each authenticated `agent-dlp run` session receives an isolated `SessionVault` (bounded to `MAX_VAULT_SCOPES = 256` active scopes and `MAX_TOTAL_VAULT_BYTES = 64 MiB` aggregate; explicit `vault_scope = "shared"` opts into a stack-wide vault — see [ADR-005](adr/ADR-005-deterministic-session-placeholders.md) and [ADR-006](adr/ADR-006-session-scoped-vault-isolation.md)). Each `SessionVault` generates an ephemeral in-memory 256-bit CSPRNG `_hmac_key` (never persisted to disk and rotated on session deletion or stack stop/restart) and derives 96-bit HMAC-SHA256 tags (`_HMAC_BYTES = 12`, formatted as `[REDACTED_<KIND>_<29d_hmac>]` with deterministic linear collision probing) so identical sensitive strings keep stable placeholders across stateful turns and prompt caches. Active bidirectional mappings live in memory in a thread-safe bounded LRU (`MAX_SESSION_MAPPINGS = 16384`, `MAX_SCOPE_VAULT_BYTES = 16 MiB` per scope), while each request remains capped at `MAX_MAPPINGS = 8192`.

---

### Standalone text scanning

The CLI dispatches `scan` and `sanitize` directly to [the local scanner service](../../src/agent_dlp/dlp/local.py). The command resolves the DLP policy independently of route packs and stack lifecycle settings. The input adapter reads up to 8 MiB, checks UTF-8 encoding, and validates file types before passing text to `Scanner.detect_text()`.

The local service uses the same detectors, allowlist rules, and overlap resolution as the proxy. Secret, policy, and structured PII detections receive full coverage. Each overlapping portion takes the highest-priority category. Ties favor higher confidence, longer matches, earlier starts, then alphabetical category order. The proxy's literal-placeholder guard has highest priority and keeps each input placeholder intact for single-pass restoration. Allowlisted prose is skipped. Other prose detections are masked whole when disjoint from accepted spans. Text covered only by a rejected prose detection can remain visible.

The proxy's JSON field rules run on the proxy path. The local service reports categories and one-based line numbers or applies category markers directly to the text. Local calls leave the scanner cache and vault empty and produce no restoration mapping. The metadata report caps displayed findings at 10,000. Sanitization applies all resolved spans. See [the standalone CLI contract](../reference/cli.md#scanning-local-files-and-stdin).

### Agent-native runtime hooks (`hooks/`)

The extensible runtime hooks package (`src/agent_dlp/hooks/`) brings deterministic local policy checks directly into coding-agent lifecycle events (`UserPromptSubmit`, `PreToolUse`, and supported `PostToolUse`) without starting the proxy, Headroom, or consulting a local CA:

- **`HookAdapter` & `HookRegistry` (`hooks/types.py`, `hooks/adapters.py`)**: Translates runtime-specific JSON payloads and decisions (`claude-code`, `codex`, `gemini-cli`, `cursor`, `opencode`, plus custom adapters registered via `HookRegistry.with_adapter`) to a shared `NormalizedEvent` / `NormalizedDecision` contract, isolating envelope metadata (`cwd`, `transcript_path`) and workspace path arguments from free-text scanning.
- **Bounded evaluation (`hooks/engine.py`)**: Enforces `8 MiB` stdin limits, `64`-level JSON nesting bounds, restricted-path checks without filesystem reads, and invokes `Scanner.detect_text()` in-process on the stdlib-only `dlp/` layers (`python -S` verified with zero `mitmproxy`/`psutil`/`stack` imports).
- **Lifecycle & probes (`hooks/lifecycle.py`)**: Provides `agent-dlp hooks install|uninstall|status|doctor` with symlink/reparse checks, atomic `0600` settings updates, rollback state, `strict` mode gating, and synthetic canary readiness probes.

## 4. Request, Forwarding, and Restoration Flow

```mermaid
sequenceDiagram
    participant Agent as "Agent CLI"
    participant Addon as "mitmdump DLP Addon"
    participant Scan as "dlp.Scanner + SessionVault (worker thread)"
    participant HR as "Headroom (combined mode)"
    participant API as "Upstream Provider"

    Agent->>Addon: HTTPS POST (JSON)
    Addon->>Addon: classify_request()
    alt Unmapped host/path
        Addon-->>API: Pass through unmodified
    else Unsupported format / trailers / non-POST
        Addon-->>Agent: 415 Unsupported Media Type
    else Scanner not ready (protected mode)
        Addon-->>Agent: 503 Service Unavailable
    else Protected request
        Addon->>Scan: _scan_request() calls sanitize(..., commit=False) in asyncio.to_thread()
        Note over Addon,Scan: Cancelled hook attaches _discard_scan() callback
        alt Body > 8 MiB (raw or sanitized)
            Addon-->>Agent: 413 Payload Too Large
        else JSON / scan / mapping error
            Addon-->>Agent: 422 Unprocessable Entity
        else Sanitized OK
            Scan-->>Addon: (sanitized_bytes, flow_mapping)
            Addon->>Addon: Prepare forward(); call scanner.commit_mappings(flow_mapping)
            Addon->>Addon: Store mappings[flow.id] (even when empty), record stats (counts only)
            alt combined mode
                Addon->>HR: Forward sanitized JSON to 127.0.0.1:<backend_port>
                HR->>API: Compressed HTTPS request
                API-->>HR: JSON or SSE response
                HR-->>Addon: Response
            else dlp-only mode
                Addon->>API: Forward sanitized JSON over verified HTTPS
                API-->>Addon: JSON or SSE response
            end
            alt SSE stream (text/event-stream, identity)
                Addon->>Scan: _restoration_snapshot(mappings[flow.id])
                Addon->>Addon: responseheaders() attaches SSE(mapping, sorted_keys, max_key_len)
                loop Each TCP/SSE chunk
                    Addon-->>Agent: Incrementally restored SSE chunk
                end
            else Buffered JSON / non-streamed SSE
                Addon->>Addon: response() builds _restoration_snapshot(mappings[flow.id]) and restores
                Addon-->>Agent: Restored response
            end
            Addon->>Addon: Pop & clear mappings[flow.id] and per-response snapshot copy (response / error hook)
        end
    end
```

### Fail-closed error handling

`DLP._protect()` initializes `flow.response` to `422` before scanning uncommitted (`commit=False`) in worker threads, and only calls `scanner.commit_mappings(mapping)`, stores `self.mappings[flow.id]`, and clears `flow.response` once sanitization and `prepare_forwarding` / `prepare_origin` succeed. Any exception, `413`/`422` rejection, or cancellation leaves `SessionVault` untouched and clears the per-flow mapping in `finally`. On response completion or transport error (`response()` / `error()`), `mappings[flow.id]` and per-response `SSE` / snapshot `mapping` copies are popped and cleared without mutating `SessionVault`, while `responseheaders()` and `response()` still restore prior-turn placeholders via `_restoration_snapshot(flow_mapping)` even when `flow_mapping == {}`.

| Status | Trigger |
| --- | --- |
| `403` | Unregistered path on an intercepted API host under `proxy.route_policy = "strict"`. |
| `413` | Declared `Content-Length` (`requestheaders`), original/decompressed (`identity`/`gzip`/`deflate`/`zstd` capped at 8 MiB)/sanitized JSON body exceeds `MAX_BODY` (8 MiB), single masked value exceeds `MAX_ORIGINAL_BYTES` (256 KiB), or per-request unique mappings exceed `MAX_REQUEST_MAPPING_BYTES` (4 MiB). |
| `414` | Request path exceeds the route length limit. |
| `415` | Mapped route uses non-POST, non-HTTPS, non-JSON, unsupported encoding, or HTTP trailers. |
| `422` | Invalid JSON, non-object root, a detection in a preserved JSON field under strict policy, > 8,192 mappings, or unexpected sanitization/forwarding error. [Request JSON field coverage](../reference/request-field-coverage.md) |
| `503` | Mapped protected request arrives before `Scanner` finishes startup warmup, or scan admission / in-flight mapping capacity is exhausted. |

### Resource budgets and admission control

Logical UTF-8 byte budgets and concurrency limits bound retained state across concurrent and long-running sessions:

- **Per-value & per-request (`dlp/engine.py`)**: `MAX_ORIGINAL_BYTES` (256 KiB per masked value), `MAX_REQUEST_MAPPING_BYTES` (4 MiB per request), `MAX_MAPPINGS` (8,192 distinct mappings per request).
- **Vault & span cache (`dlp/engine.py`)**: `MAX_SCOPE_VAULT_BYTES` (16 MiB per scope), `MAX_TOTAL_VAULT_BYTES` (64 MiB aggregate across all active scopes with cross-scope LRU eviction), `MAX_CACHE_BYTES` (2 MiB offset-only span cache metadata).
- **Admission & in-flight state (`proxy/resource_budget.py`)**: `MAX_ACTIVE_SCANS` (8 concurrent worker-thread scans), `MAX_QUEUED_SCANS` (16 queued waiters), `MAX_PENDING_SCAN_BYTES` (32 MiB queued + active raw request bytes), `MAX_INFLIGHT_MAPPING_BYTES` (32 MiB active `mappings[flow.id]` entries), and `MAX_RESTORATION_SNAPSHOT_BYTES` (32 MiB active restoration snapshots; overflow fails the response with `502 restoration_limit`).
- **Transport & RSS distinction**: `requestheaders()` rejects mapped requests declaring `Content-Length > MAX_BODY` before full buffering; chunked or unknown-length requests are still buffered by mitmproxy before `decode_body()` enforces `MAX_BODY`. Logical byte budgets measure retained UTF-8 payloads and metadata deterministically and do not equal measured process RSS, which additionally includes Python object headers, decoded JSON trees, worker thread stacks, and mitmproxy transport buffers. Current and peak logical budget usage (without raw values) is exported under `resources`, `vault`, and `performance.span_cache` in `logs/dlp-stats.json`.

### Cross-event SSE restoration (`dlp/sse.py`)

Streaming responses can split a single `[REDACTED_...]` placeholder across arbitrary TCP chunks or JSON `delta` events (including escaped JSON strings inside tool-call arguments). `SSE` buffers only the bounded pending suffix needed to complete a potential placeholder match, flushes non-matching text immediately, scopes delta/part/item completion events to their protocol identifiers, caps per-stream pending state at 64 channels and 64 KiB, and flushes remaining buffered channels at protocol completion.

Protected restoration limits each buffered JSON response, SSE event, and cumulative SSE response to 8 MiB of UTF-8 output. The count includes JSON escaping, SSE framing, and flushed fragments. Up to four buffered responses are restored in worker threads at a time, and up to 64 more wait for at most 30 seconds. Live SSE events and small bodies do not use these slots. A buffered failure returns HTTP 502 with a fixed error code. After streaming headers have been sent, completed events remain visible and one fixed SSE error frame signals failure. This control frame can exceed the remaining data allowance. The proxy discards later upstream bytes and releases pending mappings. A truncated frame or EOF before provider completion also produces an error.

---

## 5. Configuration Propagation and Stack Lifecycle

Operational settings (`agent-dlp.toml`, `DLP_*` env vars, CLI flags) are resolved once by [config.py](../../src/agent_dlp/config.py) into a frozen `RuntimeConfig`. The parent process serializes an immutable JSON snapshot (`_AGENT_DLP_RUNTIME_SNAPSHOT`) into child `mitmdump` processes and records both its SHA-256 fingerprint and the normalized DLP policy SHA-256 fingerprint (`_AGENT_DLP_POLICY_FINGERPRINT`) in the stack state file (`processes.json`) so operational or policy drift is detected before agent launches and verified at scanner startup.

### Lifecycle state machine (`stack/manager.py`, `stack/health.py` & `stack/state.py`)

Managed services (`mitmdump`, plus `anthropic`, `openai`, `google` Headroom instances when `mode.uses_headroom` is true) are tracked in `<state_dir>/processes.json` with `(pid, created)` process identities so reused PIDs or unrelated listeners are never signaled.

```mermaid
stateDiagram-v2
    [*] --> STOPPED
    STOPPED --> STARTING : start / ensure
    STARTING --> READY : all required ports listening & proxy ready
    STARTING --> FAILED : port in use / policy invalid / startup timeout
    READY --> DEGRADED : managed process exits or unowned listener detected
    READY --> STOPPING : stop / restart
    DEGRADED --> STOPPING : stop / restart
    FAILED --> STOPPING : stop (explicit recovery)
    STOPPING --> STOPPED : all owned PIDs terminated
    STOPPING --> FAILED : shutdown timeout (STOP_FAILED)
```

### Bounded service logs and telemetry

- **Service logs (`stack/runner.py`)**: Each managed service runs its console script entry point in-process behind `RollingLog`, capping Python stdout/stderr to two 1 MiB segments (`<service>.log` and `<service>.log.1`) opened afresh at launch.
- **DLP statistics (`DLPStats`)**: Written atomically to `<state_dir>/dlp-stats.json`. Records only request counts, category totals, fixed endpoint labels, and up to 15 recent events (max 8 placeholder IDs each) — never raw values. Statistics write failures log one warning per process and never block or weaken request protection.
- **Diagnostics (`diagnostics.py`)**: `agent-dlp doctor` validates runtime configuration, environments, ports, and (optionally) runs an isolated loopback protocol probe without retaining sensitive artifacts (see [ADR-002](adr/ADR-002-isolated-synthetic-diagnostics.md)).

---

## 6. Module Map

See the [repository architecture map](architecture-map.md) for module ownership
and documentation routing.
